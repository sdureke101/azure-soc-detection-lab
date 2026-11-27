#!/usr/bin/env python3
"""Runs every case in cases.py through a live Wazuh manager and checks which rule matched.

Run it ON a Wazuh manager, as root:
    sudo /var/ossec/framework/python/bin/python3 run_logtest.py

Two paths, because Wazuh has two:
  * Linux / network / JSON cases go through wazuh-logtest, the engine's own test socket.
  * Windows cases can't: Wazuh converts Windows event XML in its agent-ingestion path, which logtest
    never uses. So they are injected into the manager's event queue exactly as an agent's events
    arrive, and the result is read back from alerts.json (rules) and archives.json (decoder).
    archives.json needs <logall_json>yes</logall_json> in ossec.conf (CI turns it on). Without it,
    only Windows cases that must fire can be checked; the others are reported as SKIP.

Exit code 0 = no failures, 1 = at least one failure (CI uses this).
Options:
    --markdown FILE   also write the results as Markdown (for the CI summary / portfolio)
    --verbose         print the decoder and rule for every case, not just failures
"""
import argparse
import json
import os
import re
import socket
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cases import CASES  # noqa: E402

LOGTEST_SOCKET = "/var/ossec/queue/sockets/logtest"
QUEUE_SOCKET = "/var/ossec/queue/sockets/queue"
ALERTS = "/var/ossec/logs/alerts/alerts.json"
ARCHIVES = "/var/ossec/logs/archives/archives.json"


# ---------------------------------------------------------------- path 1: wazuh-logtest

def logtest(event: dict, token: str | None) -> dict:
    """One request to wazuh-logtest over its Unix socket (4-byte little-endian length + JSON)."""
    params = {"event": event["event"], "log_format": event["log_format"], "location": event["location"]}
    if token:
        params["token"] = token
    payload = json.dumps({"version": 1, "origin": {"name": "soc-lab-tests", "module": "tests"},
                          "command": "log_processing", "parameters": params}).encode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(LOGTEST_SOCKET)
        s.sendall(struct.pack("<I", len(payload)) + payload)
        size = struct.unpack("<I", _recv(s, 4))[0]
        reply = json.loads(_recv(s, size))
    if reply.get("error"):
        raise RuntimeError(f"logtest error {reply.get('error')}: {reply.get('message')}")
    return reply["data"]


def _recv(s: socket.socket, n: int) -> bytes:
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("logtest socket closed")
        buf += chunk
    return buf


def logtest_results(case: dict) -> list[tuple[str, str, dict]]:
    """[(decoder, rule_id, output)] for each event in the case, sent in one logtest session."""
    token, results = None, []
    for event in case.get("sequence") or [case]:
        data = logtest(event, token)
        token = data.get("token", token)
        out = data.get("output", {})
        results.append((out.get("decoder", {}).get("name", "-"), str(out.get("rule", {}).get("id", "-")), out))
    return results


# ---------------------------------------------------------------- path 2: agent event queue (Windows)

def _size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def _read_from(path: str, offset: int) -> list[dict]:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            f.seek(offset)
            return [json.loads(line) for line in f if line.strip().startswith("{")]
    except OSError:
        return []


def _record_id(doc: dict) -> str | None:
    return doc.get("data", {}).get("win", {}).get("system", {}).get("eventRecordID")


def queue_results(cases: list) -> tuple[dict, bool]:
    """Inject every Windows event the way an agent's events arrive, then collect what Wazuh did.
    Returns ({case_index: [(decoder, rule_id, alert)]}, archives_available)."""
    alerts_off, archives_off = _size(ALERTS), _size(ARCHIVES)   # a missing file counts as size 0
    plan, next_id = {}, 50000

    with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as q:
        q.connect(QUEUE_SOCKET)
        for idx, case in enumerate(cases):
            if case.get("path") != "queue":
                continue
            ids = []
            for event in case.get("sequence") or [case]:
                next_id += 1
                body = json.loads(event["event"])
                body["Event"] = re.sub(r"<EventRecordID>\d+</EventRecordID>",
                                       f"<EventRecordID>{next_id}</EventRecordID>", body["Event"])
                # "f" = Windows eventchannel queue, as used by agents' logcollector
                q.send(f"f:EventChannel:{json.dumps(body)}".encode())
                ids.append(str(next_id))
                time.sleep(0.2)   # keeps the sequence in order for the correlation rule
            plan[idx] = ids

    wanted = {i for ids in plan.values() for i in ids}
    decoders, rules, alert_docs = {}, {}, {}
    deadline = time.time() + 45
    archives_on = False
    while time.time() < deadline:
        time.sleep(3)
        archives_on = os.path.exists(ARCHIVES)   # created lazily by Wazuh on the first archived event
        for doc in _read_from(ARCHIVES, archives_off):
            rid = _record_id(doc)
            if rid in wanted:
                decoders[rid] = doc.get("decoder", {}).get("name", "-")
        for doc in _read_from(ALERTS, alerts_off):
            rid = _record_id(doc)
            if rid in wanted:
                # a sequence event can raise more than one alert over time; keep the highest-level one
                if rid not in alert_docs or doc["rule"]["level"] > alert_docs[rid]["rule"]["level"]:
                    rules[rid], alert_docs[rid] = str(doc["rule"]["id"]), doc
                decoders.setdefault(rid, doc.get("decoder", {}).get("name", "-"))
        if (not archives_on or wanted <= decoders.keys()) and len(alert_docs) >= len(wanted) * 0.5:
            time.sleep(3)   # let late correlation alerts land
            break

    out = {}
    for idx, ids in plan.items():
        out[idx] = [(decoders.get(i, "?" if not archives_on else "-"), rules.get(i, "-"), alert_docs.get(i, {}))
                    for i in ids]
    return out, archives_on


# ---------------------------------------------------------------- evaluation

def evaluate(case: dict, results: list, archives_on: bool) -> tuple[str, str]:
    """-> (status PASS/FAIL/SKIP, what was matched)"""
    matched = [r for _, r, _ in results]
    want_decoder = (case.get("sequence") or [case])[0].get("decoder")
    for decoder, _, _ in results:
        # "?" = decoder unknown (no archives); only a positive match then proves the decoding worked
        if decoder not in ("?",) and want_decoder and decoder != want_decoder:
            return "FAIL", f"decoder {decoder} (want {want_decoder})"
    got = ",".join(matched) if case.get("sequence") else matched[-1]
    if "expect" in case:
        expected = case["expect"] if isinstance(case["expect"], list) else [case["expect"]]
        return ("PASS" if any(e in matched for e in expected) else "FAIL"), got
    if results[-1][0] == "?" and not archives_on:
        return "SKIP", f"{got} (decoder unverified: enable logall_json)"
    return ("PASS" if matched[-1] != case["not_rule"] else "FAIL"), got


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--markdown")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    for case in CASES:   # Windows events take the agent-queue path
        case["path"] = "queue" if (case.get("sequence") or [case])[0]["log_format"] == "eventchannel" else "logtest"

    try:
        queued, archives_on = queue_results(CASES)
    except OSError as exc:
        print(f"Could not use the agent event queue ({exc}); Windows cases will fail.")
        queued, archives_on = {}, os.path.exists(ARCHIVES)

    rows, counts, details = [], {"PASS": 0, "FAIL": 0, "SKIP": 0}, []
    for idx, case in enumerate(CASES):
        exp = case.get("expect")
        want = (f"= {' or '.join(exp) if isinstance(exp, list) else exp}" if "expect" in case
                else f"!= {case['not_rule']}")
        try:
            results = queued.get(idx) if case["path"] == "queue" else logtest_results(case)
            if not results:
                raise RuntimeError("no result (event not processed)")
            status, got = evaluate(case, results, archives_on)
        except Exception as exc:  # report and keep going so one broken case doesn't hide the rest
            status, got, results = "FAIL", f"error: {exc}", [("-", "-", {})]
        counts[status] += 1
        decoder, rule_id, output = results[-1]
        rows.append((case["name"], case["path"], want, got, decoder, status))
        print(f"{status}  {case['name']:<48} want {want:<9} got {got}  [{decoder}, {case['path']}]")
        if status == "FAIL" or args.verbose:
            rule = output.get("rule", {})
            line = (f"decoder={decoder} rule={rule.get('id', rule_id)} lvl={rule.get('level')} "
                    f"groups={rule.get('groups')} \"{rule.get('description')}\"")
            print("      " + line)
            if status == "FAIL":
                fields = {k: v for k, v in output.items() if k not in ("full_log", "rule", "decoder", "location",
                                                                    "timestamp", "predecoder", "id", "agent", "manager")}
                details.append((case["name"], line, json.dumps(fields, indent=1)[:3000]))

    checked = counts["PASS"] + counts["FAIL"]
    summary = f"{counts['PASS']}/{checked} passed" + (f", {counts['SKIP']} skipped" if counts["SKIP"] else "")
    print(f"\n{summary}")

    if args.markdown:
        icon = {"PASS": "✅", "FAIL": "❌", "SKIP": "⏭️"}
        with open(args.markdown, "w", encoding="utf-8") as f:
            f.write("| Case | Path | Expected rule | Matched | Decoder | Result |\n|---|---|---|---|---|---|\n")
            for name, path, want, got, decoder, status in rows:
                f.write(f"| {name} | {path} | {want} | {got} | {decoder} | {icon[status]} {status} |\n")
            f.write(f"\n**{summary}**\n")
            for name, line, fields in details:
                f.write(f"\n<details><summary>Failure: {name}</summary>\n\n```\n{line}\n{fields}\n```\n</details>\n")
    return 1 if counts["FAIL"] else 0


if __name__ == "__main__":
    sys.exit(main())
