# Phase 1 ML Evaluation Report

This report records the reproducible evaluation produced by `python src/anomaly_detector.py` on the controlled synthetic flow dataset. It does not claim real-attack detection.

## Old methodology

The old code used a random stratified 70/30 split, trained Isolation Forest on the normal rows in the random training portion, selected the estimator's built-in contamination behavior, and reported metrics on the random test portion. Production instead used chronological per-host behavior: baselines were fit on the first 30% of each host and the remaining 70% was scored. There was no validation set or validation threshold selection. The prior saved pickle could not be loaded without a `__main__.AnomalyDetector` shim.

## New methodology

Rows are sorted by `Source_IP`, then `Timestamp`, and split independently per host into 60% TRAIN, 20% VALIDATION, and 20% TEST. Hosts need at least three rows and appear in all three partitions; partitions are disjoint and deterministic. The current dataset produced 59,991 / 20,000 / 20,009 rows. Isolation Forest is fit only on the 55,760 normal TRAIN rows, using the existing ten-feature contract, `contamination=0.01`, `n_estimators=100`, and `random_state=42`.

Lower `decision_function` values are treated as more anomalous. A 101-point threshold sweep is run on VALIDATION only. The criterion maximizes recall subject to validation FPR <= 5%, then uses precision, F1, and threshold as deterministic tie-breakers. The selected threshold was **0.0673857926**.

## Validation and final TEST metrics

| Set | TN | FP | FN | TP | Precision | Recall | F1 | Accuracy | FPR | FNR |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Validation | 4,437 | 223 | 13,554 | 1,786 | 0.8890 | 0.1164 | 0.2059 | 0.3112 | 0.0479 | 0.8836 |
| TEST (one final run) | 5,404 | 270 | 13,243 | 1,092 | 0.8018 | 0.0762 | 0.1391 | 0.3247 | 0.0476 | 0.9238 |

The TEST confusion matrix is TN=5,404, FP=270, FN=13,243, TP=1,092. Recall remains low; no test result was used to tune the threshold.

Threshold sweep output is saved to `data/processed/ml_threshold_sweep.csv`; metrics are saved to `data/processed/ml_metrics.json`.

## Error and feature analysis

There were 13,243 TEST false negatives: 7,714 Potential_Lateral_Movement and 5,529 Anomaly. Their medians were Connection_Count_15m=2, Unique_Destinations_15m=2, New_Destinations_15m=0, and Internal_Connection_Count_15m=1. The requested pattern (2, 2, 0, 0) is therefore present in the false negatives but is not the median across all of them. False negatives were 98.7% TCP; common destination ports included 135, 139, 3389, 445, 22, and 5985. Their median flow duration was 0.107, packets 32, and bytes 28,223, showing that many are behaviorally close to ordinary low-volume flows under the current feature contract.

Across all rows, missing values in the analyzed fields were zero. Label correlations for current ML features were strongest for Average_Flow_Duration_15m (-0.650), Average_Bytes_15m (0.762), and Internal_Connection_Count_15m (0.422). Connection count had near-zero label correlation (-0.002), while New_Destinations_15m was modest (0.073). These are descriptive associations, not a feature redesign. `Unique_Destinations_1h` and `Unique_Ports_1h` remain excluded because they were identified as raw label-leakage indicators.

## Persistence and tests

`src/anomaly_detector.py` now saves a versioned artifact containing the sklearn Isolation Forest object, feature list, configuration, selected threshold, and version metadata. It does not pickle the detector wrapper, so it has no `__main__` class dependency. `AnomalyDetector.load()` reconstructs the wrapper and validates feature order. The production pipeline loads this artifact and uses the persisted threshold.

Added deterministic tests cover split correctness, chronological ordering, no overlap, metric calculation including FNR, candidate selection, normal-only fitting inputs, save/load, and feature-order consistency. The complete test suite passes: **10 passed**.

Remaining limitations: the dataset is controlled synthetic data; recall is poor; the feature set has not been redesigned; and MongoDB/dashboard startup requires the project's external services and was not changed in this phase.
