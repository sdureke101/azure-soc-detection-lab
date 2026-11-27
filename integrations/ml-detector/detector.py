#!/usr/bin/env python3
"""Live syscall-based malware detector (the thesis model, running on the Ubuntu endpoint).

    detector.py watch                 # service mode: trace new processes started from writable dirs
    detector.py scan -- CMD [ARGS]    # sandbox mode: run CMD under strace from its first syscall
    detector.py score TRACE_FILE      # score an existing strace / thesis-format trace

Watch mode polls /proc for new processes whose executable lives in a writable location (default:
/tmp, /var/tmp, /dev/shm, /home), where dropped malware typically runs from. It attaches strace to
each one for TRACE_SECONDS, counts the syscalls with the same parser and features used in training,
scores them with the thesis model, and writes malicious verdicts as JSON lines for the Wazuh agent
(rule 100140). Processes that exit before strace attaches are missed: use scan mode for those.

Environment:
    MODEL_PATH      model bundle from train.py (default: ./model.joblib)
    ML_THRESHOLD    malware probability needed to alert (default 0.7)
    WATCH_DIRS      comma-separated prefixes (default /tmp,/var/tmp,/dev/shm,/home)
    TRACE_SECONDS   how long to trace each process (default 20)
    MIN_SYSCALLS    ignore traces shorter than this (default 20)
    ALERT_PATH      default /var/log/ml-detector/alerts.json
"""
from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from datetime import datetime, timezone

from model_adapter import SyscallModel
from syscall_features import parse

try:
    import pwd
except ImportError:  # not on Linux (e.g. unit tests on Windows); user names are then left blank
    pwd = None


def _user_name(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name if pwd else str(uid)
    except KeyError:
        return str(uid)

ALERT_PATH = os.environ.get("ALERT_PATH", "/var/log/ml-detector/alerts.json")
WATCH_DIRS = tuple(d.rstrip("/") + "/" for d in os.environ.get("WATCH_DIRS", "/tmp,/var/tmp,/dev/shm,/home").split(","))
TRACE_SECONDS = int(os.environ.get("TRACE_SECONDS", "20"))
MIN_SYSCALLS = int(os.environ.get("MIN_SYSCALLS", "20"))
_write_lock = threading.Lock()
running = True


def log(msg: str) -> None:
    print(f"{datetime.now(timezone.utc).isoformat(timespec='seconds')} {msg}", flush=True)


def process_info(pid: int) -> dict:
    info = {"pid": pid, "exe": "", "cmdline": "", "user": ""}
    try:
        info["exe"] = os.readlink(f"/proc/{pid}/exe")
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            info["cmdline"] = f.read().replace(b"\0", b" ").decode(errors="replace").strip()[:500]
        info["user"] = _user_name(os.stat(f"/proc/{pid}").st_uid)
    except OSError:
        pass
    return info


def report(model: SyscallModel, counts: Counter, info: dict, source: str) -> dict | None:
    total = sum(counts.values())
    if total < MIN_SYSCALLS:
        log(f"skip pid={info.get('pid')} exe={info.get('exe')}: only {total} syscalls")
        return None
    verdict, label, score = model.score(counts)
    record = {"ml_detector": {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "model": model.name, "parser": model.mode, "source": source,
        "verdict": verdict, "label": label, "score": score,
        "pid": info.get("pid"), "exe": info.get("exe"), "cmdline": info.get("cmdline"),
        "user": info.get("user"), "syscalls": total, "distinct_syscalls": len(counts),
        "top_syscalls": ", ".join(f"{k}:{v}" for k, v in counts.most_common(8)),
    }}
    log(f"{verdict} p={score} pid={info.get('pid')} exe={info.get('exe')} syscalls={total}")
    if verdict == "malicious":
        os.makedirs(os.path.dirname(ALERT_PATH), exist_ok=True)
        with _write_lock, open(ALERT_PATH, "a", encoding="utf-8") as out:
            out.write(json.dumps(record) + "\n")
    return record


def strace_counts(cmd: list[str], timeout: int) -> Counter:
    """Run strace with the given target arguments and return the syscall counts."""
    with tempfile.NamedTemporaryFile(prefix="mldet-", suffix=".trace", delete=False) as tmp:
        out = tmp.name
    try:
        subprocess.run(["timeout", "--signal=INT", str(timeout), "strace", "-f", "-qq", "-o", out, *cmd],
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        with open(out, "r", errors="ignore") as f:
            return parse(f, model_mode)
    finally:
        try:
            os.unlink(out)
        except OSError:
            pass


def trace_pid(model: SyscallModel, pid: int, info: dict) -> None:
    try:
        report(model, strace_counts(["-p", str(pid)], TRACE_SECONDS), info, "watch")
    except Exception as exc:  # one bad trace must never stop the service
        log(f"error tracing pid={pid}: {exc}")


def watch(model: SyscallModel) -> int:
    log(f"watching {', '.join(WATCH_DIRS)} | model={model.name} threshold={model.threshold} "
        f"trace={TRACE_SECONDS}s metrics={json.dumps(model.metrics)}")
    seen: set[int] = set()
    me = os.getpid()
    while running:
        live = set()
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            pid = int(entry)
            live.add(pid)
            if pid in seen or pid == me:
                continue
            seen.add(pid)
            try:
                exe = os.readlink(f"/proc/{pid}/exe")
            except OSError:
                continue
            if exe.startswith(WATCH_DIRS):
                threading.Thread(target=trace_pid, args=(model, pid, process_info(pid)), daemon=True).start()
        seen &= live
        time.sleep(0.5)
    return 0


def stop(*_):
    global running
    running = False


model_mode = "fixed"


def main(argv: list[str]) -> int:
    global model_mode
    if not argv or argv[0] not in ("watch", "scan", "score"):
        print(__doc__)
        return 2
    model = SyscallModel()
    model_mode = model.mode

    if argv[0] == "watch":
        signal.signal(signal.SIGTERM, stop)
        signal.signal(signal.SIGINT, stop)
        return watch(model)

    if argv[0] == "scan":
        cmd = argv[2:] if len(argv) > 1 and argv[1] == "--" else argv[1:]
        if not cmd:
            print("usage: detector.py scan -- CMD [ARGS]")
            return 2
        info = {"pid": None, "exe": cmd[0], "cmdline": " ".join(cmd)[:500], "user": _user_name(os.getuid())}
        record = report(model, strace_counts(["--", *cmd], TRACE_SECONDS), info, "scan")
        print(json.dumps(record, indent=2) if record else "trace too short to score")
        return 0

    with open(argv[1], "r", errors="ignore") as f:
        counts = parse(f, model_mode)
    record = report(model, counts, {"pid": None, "exe": argv[1], "cmdline": "", "user": ""}, "score")
    print(json.dumps(record, indent=2) if record else "trace too short to score")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
