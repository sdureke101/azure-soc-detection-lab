#!/usr/bin/env python3
"""Live ML detector: tails Suricata's eve.json, scores every finished flow, and writes malicious
verdicts as JSON lines that the Wazuh agent ships to the manager (rule 100140).

    EVE_PATH      default /var/log/suricata/eve.json
    ALERT_PATH    default /var/log/ml-detector/alerts.json
    MODEL_PATH    path to a joblib model (see model_adapter.py); unset = demo IsolationForest
"""
from __future__ import annotations

import json
import os
import signal
import sys
import time
from datetime import datetime, timezone

from model_adapter import ModelAdapter, featurize

EVE_PATH = os.environ.get("EVE_PATH", "/var/log/suricata/eve.json")
ALERT_PATH = os.environ.get("ALERT_PATH", "/var/log/ml-detector/alerts.json")
running = True


def stop(*_):
    global running
    running = False


def follow(path: str):
    """Yield new lines from a file, surviving log rotation (like `tail -F`)."""
    f, inode = None, None
    while running:
        if f is None:
            try:
                f = open(path, "r", encoding="utf-8", errors="replace")
                inode = os.fstat(f.fileno()).st_ino
                f.seek(0, os.SEEK_END)
            except FileNotFoundError:
                time.sleep(2)
                continue
        line = f.readline()
        if line:
            yield line
            continue
        time.sleep(0.5)
        try:
            if os.stat(path).st_ino != inode:   # rotated: reopen from the start of the new file
                f.close()
                f = open(path, "r", encoding="utf-8", errors="replace")
                inode = os.fstat(f.fileno()).st_ino
        except FileNotFoundError:
            pass


def main() -> int:
    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    model = ModelAdapter()
    print(f"ml-detector: model={model.name} demo={model.demo} eve={EVE_PATH}", flush=True)

    os.makedirs(os.path.dirname(ALERT_PATH), exist_ok=True)
    with open(ALERT_PATH, "a", encoding="utf-8") as out:
        for line in follow(EVE_PATH):
            try:
                event = json.loads(line)
            except json.JSONDecodeError:
                continue
            if event.get("event_type") != "flow":
                continue

            result = model.predict(featurize(event))
            if result is None:
                continue
            verdict, label, score = result
            if verdict != "malicious":
                continue

            out.write(json.dumps({
                "ml_detector": {
                    "timestamp": datetime.now(timezone.utc).isoformat(),
                    "model": model.name,
                    "verdict": verdict,
                    "label": label,
                    "score": score,
                    "src_ip": event.get("src_ip"),
                    "src_port": event.get("src_port"),
                    "dest_ip": event.get("dest_ip"),
                    "dest_port": event.get("dest_port"),
                    "proto": event.get("proto"),
                    "community_id": event.get("community_id"),
                    "flow_id": event.get("flow_id"),
                }
            }) + "\n")
            out.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main())
