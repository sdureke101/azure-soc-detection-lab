"""Adapter between Suricata flow records and a scikit-learn style model.

This is the ONE file to change to plug in your thesis model:
  1. FEATURES / featurize(): build the same feature vector, in the same order, your model was trained on.
  2. Save your trained model (or a Pipeline including its scaler) with joblib and set MODEL_PATH.
  3. If your labels are not 0 = benign / 1 = malicious, adjust LABELS and predict().

With no MODEL_PATH, a demo IsolationForest trains itself on the first WARMUP flows it sees and then
flags outliers, so the whole pipeline can be tested end to end before the thesis model is wired in.
"""
from __future__ import annotations

import os
from datetime import datetime

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest

PROTO = {"TCP": 6, "UDP": 17, "ICMP": 1}

FEATURES = [
    "dest_port", "proto", "duration_s",
    "pkts_toserver", "pkts_toclient", "bytes_toserver", "bytes_toclient",
    "bytes_per_pkt_toserver", "bytes_per_pkt_toclient",
]

LABELS = {0: "benign", 1: "malicious"}


def _seconds(start: str, end: str) -> float:
    fmt = "%Y-%m-%dT%H:%M:%S.%f%z"
    try:
        return max((datetime.strptime(end, fmt) - datetime.strptime(start, fmt)).total_seconds(), 0.0)
    except (TypeError, ValueError):
        return 0.0


def featurize(event: dict) -> list[float]:
    """Suricata eve.json `flow` event -> feature vector (order must match FEATURES)."""
    flow = event.get("flow", {})
    pts, ptc = flow.get("pkts_toserver", 0), flow.get("pkts_toclient", 0)
    bts, btc = flow.get("bytes_toserver", 0), flow.get("bytes_toclient", 0)
    return [
        float(event.get("dest_port", 0) or 0),
        float(PROTO.get(str(event.get("proto", "")).upper(), 0)),
        _seconds(flow.get("start", ""), flow.get("end", "")),
        float(pts), float(ptc), float(bts), float(btc),
        bts / pts if pts else 0.0,
        btc / ptc if ptc else 0.0,
    ]


class ModelAdapter:
    WARMUP = 300

    def __init__(self) -> None:
        self.threshold = float(os.environ.get("ML_THRESHOLD", "0.8"))
        path = os.environ.get("MODEL_PATH", "")
        if path and os.path.exists(path):
            self.model = joblib.load(path)
            self.name = os.environ.get("MODEL_NAME", os.path.basename(path))
            self.demo = False
        else:
            self.model = IsolationForest(contamination=0.02, random_state=42)
            self.name = "demo-isolation-forest"
            self.demo = True
            self._warmup: list[list[float]] = []
            self._fitted = False

    def predict(self, features: list[float]) -> tuple[str, str, float] | None:
        """Return (verdict, label, score), or None while the demo model is still warming up."""
        x = np.asarray([features], dtype=float)

        if self.demo:
            if not self._fitted:
                self._warmup.append(features)
                if len(self._warmup) >= self.WARMUP:
                    self.model.fit(np.asarray(self._warmup, dtype=float))
                    self._fitted = True
                return None
            outlier = self.model.predict(x)[0] == -1
            score = float(-self.model.score_samples(x)[0])
            return ("malicious" if outlier else "benign", "anomaly" if outlier else "normal", round(score, 4))

        if hasattr(self.model, "predict_proba"):
            proba = self.model.predict_proba(x)[0]
            classes = list(getattr(self.model, "classes_", range(len(proba))))
            best = int(np.argmax(proba))
            label_value = classes[best]
            label = LABELS.get(label_value, str(label_value))
            benign = label_value in (0, "benign", "BENIGN")
            verdict = "malicious" if (not benign and proba[best] >= self.threshold) else "benign"
            return verdict, label, round(float(proba[best]), 4)

        label_value = self.model.predict(x)[0]
        label = LABELS.get(label_value, str(label_value))
        benign = label_value in (0, "benign", "BENIGN")
        return ("benign" if benign else "malicious", label, 1.0)
