"""Loads the model bundle written by train.py and scores a syscall trace.

The bundle is built on the lab VM itself from the thesis traces (see train.py), so this only ever
unpickles a file the lab created, never a downloaded one.
"""
from __future__ import annotations

import os
from collections import Counter

import joblib

from syscall_features import build_features, vector

LABELS = {0: "benign", 1: "malware"}


class SyscallModel:
    def __init__(self, path: str | None = None) -> None:
        path = path or os.environ.get("MODEL_PATH", os.path.join(os.path.dirname(__file__), "model.joblib"))
        bundle = joblib.load(path)
        self.pipeline = bundle["pipeline"]
        self.columns = bundle["columns"]
        self.mode = bundle["mode"]
        self.name = bundle["name"]
        self.metrics = bundle.get("metrics", {})
        self.threshold = float(os.environ.get("ML_THRESHOLD", "0.7"))

    def score(self, counts: Counter) -> tuple[str, str, float]:
        """-> (verdict "malicious"/"benign", label, probability of malware)"""
        x = [vector(build_features(counts), self.columns)]
        proba = self.pipeline.predict_proba(x)[0]
        classes = list(self.pipeline.classes_)
        p_malware = float(proba[classes.index(1)]) if 1 in classes else 0.0
        verdict = "malicious" if p_malware >= self.threshold else "benign"
        return verdict, LABELS[1 if p_malware >= 0.5 else 0], round(p_malware, 4)
