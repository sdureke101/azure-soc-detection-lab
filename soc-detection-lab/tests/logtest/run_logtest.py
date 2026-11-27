#!/usr/bin/env python3
"""Runs every case in cases.py through a live Wazuh analysis engine and checks which rule matched.

Run it ON a Wazuh manager (as root), so it can reach the logtest socket:
    sudo /var/ossec/framework/python/bin/python3 run_logtest.py
It talks to the same engine that processes real alerts, so a pass here means the rule logic and the
decoders agree. Exit code 0 = all passed, 1 = at least one failure (CI uses this).

Options:
    --markdown FILE   also write the results table as Markdown (for the repo / portfolio)
    --verbose         print the decoder output for every case, not just failures
"""
import argparse
import json
import os
import socket
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from cases import CASES  # noqa: E402

SOCKET = "/var/ossec/queue/sockets/logtest"


def logtest(event: dict, token: str | None) -> dict:
    """One request to wazuh-logtest over its Unix socket (4-byte little-endian length + JSON)."""
    params = {"event": event["event"], "log_format": event["log_format"], "location": event["location"]}
    if token:
        params["token"] = token
    payload = json.dumps({"version": 1, "origin": {"name": "soc-lab-tests", "module": "tests"},
                          "command": "log_processing", "parameters": params}).encode()
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
        s.connect(SOCKET)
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


def run_case(case: dict) -> tuple[bool, str, dict]:
    events = case.get("sequence") or [case]
    token, matched, last_output = None, [], {}
    for event in events:
        data = logtest(event, token)
        token = data.get("token", token)
        last_output = data.get("output", {})
        matched.append(str(last_output.get("rule", {}).get("id", "-")))

    if "expect" in case:
        ok = case["expect"] in matched
        got = matched[-1] if not case.get("sequence") else ",".join(matched)
    else:
        ok = matched[-1] != case["not_rule"]
        got = matched[-1]
    return ok, got, last_output


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--markdown")
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    rows, failures = [], 0
    for case in CASES:
        want = f"= {case['expect']}" if "expect" in case else f"!= {case['not_rule']}"
        try:
            ok, got, output = run_case(case)
        except Exception as exc:  # report and keep going so one broken case doesn't hide the rest
            ok, got, output = False, f"error: {exc}", {}
        failures += not ok
        rows.append((case["name"], want, got, "PASS" if ok else "FAIL"))
        print(f"{'PASS' if ok else 'FAIL'}  {case['name']:<48} want {want:<9} got {got}")
        if (not ok or args.verbose) and output:
            rule = output.get("rule", {})
            print(f"      decoder={output.get('decoder', {}).get('name')}  rule={rule.get('id')} "
                  f"lvl={rule.get('level')} groups={rule.get('groups')}  \"{rule.get('description')}\"")

    total = len(rows)
    print(f"\n{total - failures}/{total} passed")

    if args.markdown:
        with open(args.markdown, "w", encoding="utf-8") as f:
            f.write(f"| Case | Expected rule | Matched | Result |\n|---|---|---|---|\n")
            for name, want, got, res in rows:
                f.write(f"| {name} | {want} | {got} | {'✅' if res == 'PASS' else '❌'} {res} |\n")
            f.write(f"\n**{total - failures}/{total} passed**\n")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
