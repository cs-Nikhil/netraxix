"""Reproducible chronological evaluation utilities for the IDS.

The split is performed independently for each source host after sorting by
timestamp. This preserves the production model's per-host temporal ordering
and ensures that hosts with sufficient history occur in all three partitions.
"""

from dataclasses import dataclass
from typing import Dict, Iterable, Tuple

import numpy as np
import pandas as pd

try:
    from src.timestamp_utils import parse_timestamps
except ModuleNotFoundError:
    from timestamp_utils import parse_timestamps


@dataclass(frozen=True)
class SplitConfig:
    train_fraction: float = 0.60
    validation_fraction: float = 0.20
    min_rows_per_host: int = 3


def chronological_host_split(df: pd.DataFrame, config: SplitConfig = SplitConfig()) -> Dict[str, pd.DataFrame]:
    """Return deterministic train/validation/test partitions without row overlap.

    Rows are sorted by ``Source_IP`` and ``Timestamp``. For each host, floor
    boundaries are used, with at least one row in every partition when the host
    has enough rows. Hosts with fewer than ``min_rows_per_host`` rows are
    rejected because they cannot support the stated three-way protocol.
    """
    if not 0 < config.train_fraction < 1:
        raise ValueError("train_fraction must be between 0 and 1")
    if not 0 < config.validation_fraction < 1:
        raise ValueError("validation_fraction must be between 0 and 1")
    if config.train_fraction + config.validation_fraction >= 1:
        raise ValueError("train_fraction + validation_fraction must be less than 1")
    required = {"Source_IP", "Timestamp"}
    missing = required - set(df.columns)
    if missing:
        raise ValueError(f"Missing split columns: {sorted(missing)}")

    ordered = df.copy()
    ordered["Timestamp"] = parse_timestamps(ordered["Timestamp"])
    if ordered["Timestamp"].isna().any():
        raise ValueError("Invalid timestamps encountered while splitting dataset")
    ordered = ordered.sort_values(["Source_IP", "Timestamp"], kind="mergesort")

    parts = {"train": [], "validation": [], "test": []}
    for host, group in ordered.groupby("Source_IP", sort=True):
        n = len(group)
        if n < config.min_rows_per_host:
            raise ValueError(f"Host {host} has {n} rows; need at least {config.min_rows_per_host}")
        train_end = max(1, int(np.floor(n * config.train_fraction)))
        validation_end = max(train_end + 1, int(np.floor(n * (config.train_fraction + config.validation_fraction))))
        validation_end = min(validation_end, n - 1)
        parts["train"].append(group.iloc[:train_end])
        parts["validation"].append(group.iloc[train_end:validation_end])
        parts["test"].append(group.iloc[validation_end:])

    return {name: pd.concat(groups, ignore_index=False).sort_index() for name, groups in parts.items()}


def evaluate_predictions(y_true: Iterable[int], anomaly_scores: Iterable[float], threshold: float) -> Dict[str, object]:
    """Calculate binary IDS metrics; lower Isolation Forest scores are anomalous."""
    y_true = np.asarray(list(y_true), dtype=int)
    scores = np.asarray(list(anomaly_scores), dtype=float)
    if len(y_true) != len(scores):
        raise ValueError("y_true and anomaly_scores must have equal length")
    y_pred = (scores <= threshold).astype(int)
    tn = int(np.sum((y_true == 0) & (y_pred == 0)))
    fp = int(np.sum((y_true == 0) & (y_pred == 1)))
    fn = int(np.sum((y_true == 1) & (y_pred == 0)))
    tp = int(np.sum((y_true == 1) & (y_pred == 1)))
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    accuracy = (tp + tn) / len(y_true) if len(y_true) else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    fnr = fn / (fn + tp) if fn + tp else 0.0
    return {
        "threshold": float(threshold),
        "confusion_matrix": {"TN": tn, "FP": fp, "FN": fn, "TP": tp},
        "TN": tn, "FP": fp, "FN": fn, "TP": tp,
        "precision": precision, "recall": recall, "f1_score": f1,
        "accuracy": accuracy, "false_positive_rate": fpr,
        "false_negative_rate": fnr,
    }


def sweep_thresholds(y_true: Iterable[int], anomaly_scores: Iterable[float], thresholds: Iterable[float]) -> pd.DataFrame:
    """Produce the complete validation threshold table."""
    return pd.DataFrame([evaluate_predictions(y_true, anomaly_scores, t) for t in thresholds])


def select_threshold(validation_metrics: pd.DataFrame, max_fpr: float = 0.05) -> float:
    """Select the highest-recall operating point subject to a documented FPR cap.

    Recall is prioritized because false negatives are costly. Precision, F1,
    and then the threshold provide deterministic tie-breakers. If no candidate
    meets the cap, the candidate with the smallest FPR is selected.
    """
    eligible = validation_metrics[validation_metrics["false_positive_rate"] <= max_fpr]
    if eligible.empty:
        eligible = validation_metrics.sort_values(["false_positive_rate", "recall", "precision"], ascending=[True, False, False]).head(1)
    else:
        eligible = eligible.sort_values(["recall", "precision", "f1_score", "threshold"], ascending=[False, False, False, True]).head(1)
    return float(eligible.iloc[0]["threshold"])
