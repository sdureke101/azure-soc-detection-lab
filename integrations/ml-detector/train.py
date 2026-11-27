#!/usr/bin/env python3
"""Train the thesis malware model from the raw thesis traces, inside the lab.

Reproduces the thesis pipeline (train_model.py): 50/50 stratified split with random_state 42, the
thesis's 30 selected features, StandardScaler, RandomForest(200 trees, random_state 42), 5-fold
stratified CV on the training half. The model is rebuilt from text traces instead of loading the
thesis .pkl files, so no third-party pickle is ever unpickled and scikit-learn versions can't clash.

    python train.py                      # fixed parser (default), writes model.joblib
    python train.py --mode thesis        # thesis-exact parser, for comparison
    python train.py --compare            # print both, write nothing
"""
from __future__ import annotations

import argparse
import csv
import json
import os
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import StratifiedKFold, cross_val_score, train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler

from syscall_features import build_features, parse_file, vector

HERE = Path(__file__).resolve().parent
THESIS = HERE / "thesis"
RANDOM_STATE = 42


def selected_features() -> list[str]:
    with open(THESIS / "selected_features.csv", newline="") as f:
        return [row["selected_feature"] for row in csv.DictReader(f)]


def load_traces(mode: str, columns: list[str]) -> tuple[np.ndarray, np.ndarray, list[str]]:
    X, y, names = [], [], []
    for folder in sorted((THESIS / "cleaned").iterdir()):
        label = 0 if "benign" in folder.name else 1 if folder.name in ("mirai", "gafgyt") else None
        if label is None:
            continue
        for trace in sorted(folder.glob("*.txt")):
            X.append(vector(build_features(parse_file(trace, mode)), columns))
            y.append(label)
            names.append(f"{folder.name}/{trace.name}")
    return np.asarray(X), np.asarray(y), names


def train(mode: str) -> dict:
    columns = selected_features()
    X, y, names = load_traces(mode, columns)
    X_tr, X_te, y_tr, y_te = train_test_split(X, y, test_size=0.5, stratify=y, random_state=RANDOM_STATE)

    pipe = make_pipeline(StandardScaler(), RandomForestClassifier(n_estimators=200, random_state=RANDOM_STATE))
    cv = StratifiedKFold(n_splits=5, shuffle=True, random_state=RANDOM_STATE)
    cv_scores = cross_val_score(pipe, X_tr, y_tr, cv=cv)
    pipe.fit(X_tr, y_tr)
    pred = pipe.predict(X_te)

    metrics = {
        "samples": int(len(y)), "malware": int(y.sum()), "benign": int((y == 0).sum()),
        "test_accuracy": round(float(accuracy_score(y_te, pred)), 4),
        "test_precision": round(float(precision_score(y_te, pred, zero_division=0)), 4),
        "test_recall": round(float(recall_score(y_te, pred, zero_division=0)), 4),
        "test_f1": round(float(f1_score(y_te, pred, zero_division=0)), 4),
        "cv_mean_accuracy": round(float(cv_scores.mean()), 4),
    }
    return {"pipeline": pipe, "columns": columns, "mode": mode, "metrics": metrics,
            "name": f"thesis-rf-{mode}"}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--mode", choices=["fixed", "thesis"], default="fixed")
    ap.add_argument("--out", default=str(HERE / "model.joblib"))
    ap.add_argument("--compare", action="store_true")
    args = ap.parse_args()

    if args.compare:
        for mode in ("thesis", "fixed"):
            print(f"{mode:>7}: {json.dumps(train(mode)['metrics'])}")
        return 0

    bundle = train(args.mode)
    joblib.dump(bundle, args.out)
    os.chmod(args.out, 0o640)
    print(f"saved {args.out}  ({bundle['name']})  {json.dumps(bundle['metrics'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
