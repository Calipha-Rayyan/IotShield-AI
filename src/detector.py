"""ML detector wrapper: loads the saved Random Forest and scores one telemetry window."""
from __future__ import annotations

import json
import time
from datetime import datetime
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

MODEL_FILE = "ransomware_rf.joblib"
FEATURE_FILE = "feature_order.json"
BASELINE_FILE = "baseline_stats.json"


class ModelNotTrainedError(FileNotFoundError):
    pass


class Detector:
    def __init__(self, model, feature_order, baseline, threshold: float = 0.5):
        self.model = model
        if hasattr(model, "n_jobs"):
            model.n_jobs = 1  # one window at a time: multi-threading only adds start-up delay (large on Windows)
        self.features = list(feature_order)
        self.baseline = baseline  # {device_id: {feature: {"mean":..,"std":..}}} from NORMAL training windows
        self.threshold = threshold
        self.importances = dict(zip(self.features, map(float, model.feature_importances_)))

    @classmethod
    def load(cls, models_dir, threshold: float = 0.5) -> "Detector":
        d = Path(models_dir)
        if not (d / MODEL_FILE).exists():
            raise ModelNotTrainedError(f"No trained model in {d}. Run: python train_model.py")
        model = joblib.load(d / MODEL_FILE)
        feats = json.loads((d / FEATURE_FILE).read_text(encoding="utf-8"))
        base = json.loads((d / BASELINE_FILE).read_text(encoding="utf-8"))
        return cls(model, feats, base, threshold)

    def predict_proba_frame(self, df: pd.DataFrame) -> np.ndarray:
        return self.model.predict_proba(df[self.features])[:, 1]

    def predict_window(self, record: dict, device_id: str | None = None) -> dict:
        """Score one window. Returns predicted class, ransomware-like probability, behaviour deviation, and top features."""
        t0 = time.perf_counter()
        x = pd.DataFrame([[record[f] for f in self.features]], columns=self.features)
        prob = float(self.model.predict_proba(x)[0, 1])
        ms = (time.perf_counter() - t0) * 1000.0
        beh = self.behaviour_check(record, device_id)
        return dict(
            predicted_class="RANSOMWARE_LIKE" if prob >= self.threshold else "NORMAL",
            probability=round(prob, 4),
            behaviour_deviation=beh,
            top_features=self.explain(record, device_id),
            inference_ms=round(ms, 3),
            timestamp=datetime.now().isoformat(timespec="milliseconds"),
        )

    def behaviour_check(self, record: dict, device_id: str | None = None) -> dict:
        """Step 4: Compare current window against the device's own normal baseline (z-scores).
        Provides a second signal and plain-language deviation indicators."""
        base = self.baseline.get(device_id or "", None)
        if base is None:
            return dict(deviation_score=0.0, max_z=0.0, anomalous_features=[], summary="No baseline available")
        z_scores: dict[str, float] = {}
        for f in self.features:
            if f in base and f in record:
                m, s = base[f]["mean"], max(base[f]["std"], 1e-9)
                z = (record[f] - m) / s
                z_scores[f] = round(float(z), 2)
        positive_z = [max(0.0, z) for z in z_scores.values()]
        max_z = max(positive_z) if positive_z else 0.0
        # Normalized deviation score in [0, 1] where z >= 6 saturates near 1.0
        deviation_score = round(min(1.0, max_z / 6.0), 4)
        anomalous = [f for f, z in sorted(z_scores.items(), key=lambda kv: kv[1], reverse=True) if z >= 2.5]
        if anomalous:
            summary = f"Elevated {', '.join(anomalous[:3])} (max z={max_z:.2f})"
        else:
            summary = "Within normal device baseline"
        return dict(
            deviation_score=deviation_score,
            max_z=round(max_z, 2),
            anomalous_features=anomalous,
            summary=summary,
        )

    def explain(self, record: dict, device_id: str | None, k: int = 3) -> list[dict]:
        """Simple, transparent explanation: global RF importance x how far the value is above this
        device's normal training baseline (z-score). It is a heuristic ranking, not a causal explanation."""
        base = self.baseline.get(device_id or "", None)
        out = []
        for f in self.features:
            if base is None:
                continue
            m, s = base[f]["mean"], max(base[f]["std"], 1e-9)
            z = (record[f] - m) / s
            if z > 0:
                out.append(dict(feature=f, value=record[f], normal_mean=round(m, 3), z_score=round(z, 2),
                                importance=round(self.importances[f], 4), rank_score=self.importances[f] * z))
        out.sort(key=lambda d: d["rank_score"], reverse=True)
        for d in out:
            d["rank_score"] = round(d["rank_score"], 3)
        return out[:k]