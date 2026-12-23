"""Offline evaluation utility for NETRAXIS detection engines.

Strictly separates prediction from evaluation:
- Predictions (ML anomaly, behavioral baseline, lateral movement, risk score)
  are produced WITHOUT reading the `Label` column.
- `Label` is read ONLY afterwards as ground-truth metadata to compute binary
  and per-class metrics (confusion matrix, precision, recall, F1, accuracy,
  FPR, FNR, and detection rates for Normal, Anomaly, Potential_Lateral_Movement).
"""

from __future__ import annotations

import json
import os
import sys
from typing import Any

import numpy as np
import pandas as pd

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from preprocessing import clean_data, transform_and_encode
from src.anomaly_detector import AnomalyDetector
from src.evaluation import evaluate_predictions
from src.feature_engineering import generate_behavioral_features
from src.lateral_movement import LateralMovementDetector, build_baselines
from src.risk_scoring import RiskScorer


def evaluate_dataset_offline(
    df: pd.DataFrame,
    *,
    model_path: str | None = None,
    alert_threshold: float = 25.0,
) -> dict[str, Any]:
    """Run independent detection over `df` (Label stripped during inference) and evaluate against `Label`."""
    if "Label" not in df.columns:
        raise ValueError("Offline evaluation requires a 'Label' ground-truth column.")

    working = df.copy()
    if "Batch_ID" not in working.columns:
        working["Batch_ID"] = 1

    cleaned, stats = clean_data(working)
    cleaned = transform_and_encode(cleaned)

    # Extract ground-truth labels and DROP them before feature engineering & detection!
    labels_series = cleaned["Label"].astype(str).reset_index(drop=True)
    inference_df = cleaned.drop(columns=["Label"]).reset_index(drop=True)

    # Keep Label aligned after sorting in generate_behavioral_features via original row id
    inference_df["_eval_row_id"] = np.arange(len(inference_df))
    engineered = generate_behavioral_features(inference_df)
    aligned_labels = labels_series.iloc[engineered["_eval_row_id"].to_numpy()].to_numpy()
    engineered = engineered.drop(columns=["_eval_row_id"])

    resolved_model = model_path or os.path.join(os.path.dirname(__file__), "anomaly_detector.pkl")
    detector = AnomalyDetector.load(resolved_model)
    ml_scores, ml_flags = detector.predict_arrays(engineered)

    # Fit baselines chronologically on first 30% per host (never reading Label!)
    baselines = build_baselines(engineered, train_fraction=0.3)
    lm_detector = LateralMovementDetector(baselines)
    risk_scorer = RiskScorer()

    n = len(engineered)
    lm_flags = np.zeros(n, dtype=bool)
    high_crit_flags = np.zeros(n, dtype=bool)
    alert_flags = np.zeros(n, dtype=bool)
    risk_levels = np.empty(n, dtype=object)

    ts_arr = engineered["Timestamp"].astype(str).to_numpy()
    src_arr = engineered["Source_IP"].astype(str).to_numpy()
    dst_arr = engineered["Destination_IP"].astype(str).to_numpy()
    dport_arr = engineered["Destination_Port"].to_numpy()
    cols = {
        c: engineered[c].to_numpy(dtype=np.float64, na_value=0.0)
        for c in (
            "Connection_Count_15m",
            "Unique_Destinations_15m",
            "Unique_Ports_15m",
            "New_Destinations_15m",
            "Internal_Connection_Count_15m",
            "Connection_Frequency_15m",
            "Average_Bytes_15m",
            "Average_Flow_Duration_15m",
            "Destination_Diversity_15m",
        )
    }

    for i in range(n):
        src = src_arr[i]
        event = {
            "Timestamp": ts_arr[i],
            "Source_IP": src,
            "Destination_IP": dst_arr[i],
            "Destination_Port": dport_arr[i],
            **{k: float(v[i]) for k, v in cols.items()},
        }
        bl = baselines.get(src)
        b_eval = bl.evaluate(event) if bl else {"score": 0.0}
        lm_eval = lm_detector.evaluate_event(event)
        score, level = risk_scorer.calculate_risk(bool(ml_flags[i]), float(b_eval["score"]), float(lm_eval["score"]))
        lm_flags[i] = bool(lm_eval["is_lm"])
        risk_levels[i] = level
        high_crit_flags[i] = level in ("HIGH", "CRITICAL")
        alert_flags[i] = bool(score >= alert_threshold or ml_flags[i] or lm_eval["is_lm"])

    y_true_binary = (aligned_labels != "Normal").astype(int)
    ml_metrics = evaluate_predictions(y_true_binary, ml_scores, detector.threshold if detector.threshold is not None else 0.0)

    def _binary_metrics(pred_flags: np.ndarray) -> dict[str, Any]:
        tn = int(np.sum((y_true_binary == 0) & (~pred_flags)))
        fp = int(np.sum((y_true_binary == 0) & pred_flags))
        fn = int(np.sum((y_true_binary == 1) & (~pred_flags)))
        tp = int(np.sum((y_true_binary == 1) & pred_flags))
        prec = tp / (tp + fp) if (tp + fp) else 0.0
        rec = tp / (tp + fn) if (tp + fn) else 0.0
        f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
        acc = (tp + tn) / len(y_true_binary) if len(y_true_binary) else 0.0
        fpr = fp / (fp + tn) if (fp + tn) else 0.0
        fnr = fn / (fn + tp) if (fn + tp) else 0.0
        return {
            "confusion_matrix": {"TN": tn, "FP": fp, "FN": fn, "TP": tp},
            "accuracy": round(acc, 4),
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1_score": round(f1, 4),
            "false_positive_rate": round(fpr, 4),
            "false_negative_rate": round(fnr, 4),
        }

    per_class = {}
    for cls in ("Normal", "Anomaly", "Potential_Lateral_Movement"):
        mask = aligned_labels == cls
        if not mask.any():
            continue
        per_class[cls] = {
            "count": int(mask.sum()),
            "ml_flagged_rate": round(float(ml_flags[mask].mean()), 4),
            "lm_flagged_rate": round(float(lm_flags[mask].mean()), 4),
            "alert_rate": round(float(alert_flags[mask].mean()), 4),
            "high_critical_rate": round(float(high_crit_flags[mask].mean()), 4),
            "normal_classified_rate": round(float((~alert_flags[mask]).mean()), 4),
        }

    return {
        "total_records": int(n),
        "cleaning_stats": stats,
        "ml_score_diagnostics": AnomalyDetector.score_diagnostics(ml_scores, ml_flags),
        "ml_binary_metrics": ml_metrics,
        "combined_alert_metrics": _binary_metrics(alert_flags),
        "per_class_rates": per_class,
        "risk_distribution": {lvl: int((risk_levels == lvl).sum()) for lvl in ("LOW", "MEDIUM", "HIGH", "CRITICAL")},
        "summary_counts": {
            "normal_predicted": int((~alert_flags).sum()),
            "ml_anomalies": int(ml_flags.sum()),
            "potential_lm": int(lm_flags.sum()),
            "high_critical": int(high_crit_flags.sum()),
        },
    }


def main() -> None:
    backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    csv_path = sys.argv[1] if len(sys.argv) > 1 else os.path.join(backend_dir, "data", "processed", "processed_dataset.csv")
    df = pd.read_csv(csv_path, low_memory=False)
    report = evaluate_dataset_offline(df)
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
