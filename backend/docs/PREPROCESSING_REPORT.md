# Phase 2: Data Cleaning and Preprocessing Report

## Project: Behavioral Intrusion Detection for Identifying Lateral Movement in Enterprise Networks

---

### 1. Overview
This report outlines the steps taken during **Phase 2: Data Cleaning and Preprocessing**. Following the analysis from Phase 1, the dataset batches were systematically loaded, combined, and validated to ensure high data quality prior to any future machine learning phases.

The raw batch files have been preserved completely unmodified in the `data/raw/` directory. The cleaned and validated data has been compiled into `data/processed/processed_dataset.csv`.

---

### 2. Preprocessing Steps Performed

A reusable preprocessing pipeline was established in `preprocessing.py`. The following structured transformations and validations were applied:

1.  **Batch Aggregation & Traceability:**
    *   Loaded all 10 CSV batches.
    *   Combined them into a single consistent DataFrame.
    *   Added a `Batch_ID` column to preserve the origin of each record for future analysis and potential time-series validation.
2.  **Missing Value & Duplicate Cleaning:**
    *   Scanned for `NaN` (Not a Number) and `Null` values.
    *   Scanned for identical duplicate rows.
3.  **Data Integrity Validations:**
    *   **IP Addresses:** Validated `Source_IP` and `Destination_IP` against valid IPv4/IPv6 standards.
    *   **Ports:** Validated `Source_Port` and `Destination_Port` bounds (0 to 65535).
    *   **Protocols:** Validated `Protocol` to ensure only legitimate transport protocols ('TCP', 'UDP') were present.
    *   **Timestamps:** Converted `Timestamp` to a proper `datetime` object, flagging and removing any corrupted dates.
    *   **Numerical Bounds:** Checked for and handled infinite (`inf`, `-inf`) values resulting from division-by-zero artifacts during flow generation. Verified `Flow_Duration` and `Total_Bytes` were strictly non-negative.
4.  **Careful Feature Transformation & Encoding:**
    *   **Normalization Strategy:** *No blind normalization was applied.* Normalization (like MinMax or StandardScaler) is highly model-dependent. Tree-based models (Random Forest, XGBoost) do not require it, whereas distance-based models (SVM, Neural Networks) do. Normalizing early risks data leakage across train/test splits. Normalization will be deferred to the ML pipeline.
    *   **Categorical Encoding:** `Label` was converted to a pandas `category` datatype for memory efficiency. Other categorical encoding (like One-Hot Encoding for `Protocol`) has been deferred to Phase 3, allowing different models to use optimal encoding strategies.
    *   **Preserved Features:** `Source_IP` and `Destination_IP` were strictly preserved as requested. They are crucial for topological analysis and East-West flow detection related to lateral movement.

---

### 3. Cleaning Results & Summary Metrics

*   **Original Row Count:** 100,000 rows
*   **Final Row Count:** 100,000 rows
*   **Removed Rows:** 0
*   **Reason for Removal:** No rows required removal. The synthetic dataset generation resulted in perfectly complete and bounded data. There were no missing values, duplicates, infinite flow rates, or out-of-bounds IPs/Ports.

#### Remaining Columns (19 total)
1. `Timestamp` (datetime64)
2. `Source_IP` (object)
3. `Destination_IP` (object)
4. `Source_Port` (int64)
5. `Destination_Port` (int64)
6. `Protocol` (object)
7. `Flow_Duration` (float64)
8. `Total_Fwd_Packets` (int64)
9. `Total_Bwd_Packets` (int64)
10. `Total_Length_Fwd_Packets` (int64)
11. `Total_Length_Bwd_Packets` (int64)
12. `Total_Packets` (int64)
13. `Total_Bytes` (int64)
14. `Flow_Bytes_per_s` (float64)
15. `Flow_Packets_per_s` (float64)
16. `Unique_Destinations_1h` (int64)
17. `Unique_Ports_1h` (int64)
18. `Label` (category)
19. **`Batch_ID` (int64) [NEW]**

#### Class Imbalance Check (Label Distribution)
The dataset exhibits a moderate class imbalance typical of cybersecurity datasets, though less severe than real-world distributions.
*   **Normal:** 66,094 (66.1%)
*   **Anomaly:** 21,954 (22.0%)
*   **Potential_Lateral_Movement:** 11,952 (12.0%)

---

### 4. Remaining Data-Quality Problems

While the data is structurally sound (no nulls, no bad strings), the **logical and behavioral artifacts identified in Phase 1 persist** because we purposefully did not drop features in this phase:

1.  **Synthetic Leakage Features:** `Unique_Destinations_1h` and `Unique_Ports_1h` are still perfectly correlated with the target labels due to artificial step-function generation.
2.  **Transport Protocol Inconsistencies:** There are still TCP-oriented services (e.g., SMB on 445, RDP on 3389) falsely labeled as UDP traffic.
3.  **Target IP Partitioning:** The specific workstation IP ranges (.31-.60) uniquely isolate the lateral movement class.

These are not "dirty data" problems in a structural sense, but they are *cybersecurity fidelity* problems. They must be addressed during the Feature Engineering phase (Phase 3) by dropping the leaked columns, re-calculating true sliding windows, and abstracting IPs into topological roles before training an ML model.

---
*End of Phase 2 Report*
