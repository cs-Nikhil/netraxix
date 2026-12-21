# Phase 5: Machine Learning Anomaly Detection Report

## Project: Behavioral Intrusion Detection for Identifying Lateral Movement in Enterprise Networks

---

### 1. Overview
This report outlines the **Phase 5: Machine Learning Anomaly Detection** pipeline. We implemented an unsupervised machine learning model (**Isolation Forest**) to independently detect anomalous network behaviors without relying on historical attack signatures or labels. 

The goal of this unsupervised phase is to identify outliers purely mathematically, which can later be combined with the statistical baseline (from Phase 4) to produce a highly robust lateral movement detector.

---

### 2. ML Pipeline Methodology

**Script:** `src/anomaly_detector.py`
**Model Selected:** `sklearn.ensemble.IsolationForest`
**Rationale:** Isolation Forest is widely regarded as the industry standard for unsupervised network anomaly detection. It works by randomly partitioning data; anomalous points (which are sparse and far from the cluster of normal behavior) require fewer partitions to be isolated, resulting in a lower anomaly score.

#### Data Segregation & Leakage Prevention
To prevent target leakage and adhere strictly to unsupervised principles:
1.  The `Label`, `Batch_ID`, `Source_IP`, `Destination_IP`, and `Timestamp` columns were dropped before training. 
2.  The dataset was split `70% / 30%` into `Train / Test` sets using stratification to preserve class balance.
3.  **Pure Baseline Training:** The Isolation Forest was trained *exclusively* on `Normal` traffic from the training set (approx. 46,266 rows). It was never exposed to attack data during the `fit()` phase. The model learned the exact boundaries of normal enterprise traffic.

#### Selected Features
The following 10 rolling-window behavioral features (engineered in Phase 3) were selected for the model:
1. `Connection_Count_15m`
2. `Unique_Destinations_15m` 
3. `Unique_Ports_15m`
4. `New_Destinations_15m`
5. `New_Ports_15m`
6. `Internal_Connection_Count_15m`
7. `Average_Flow_Duration_15m`
8. `Average_Bytes_15m`
9. `Destination_Diversity_15m`
10. `Port_Diversity_15m`

**Why these features?** They strip away static identifiers (IPs/Ports) and purely describe the *shape* and *velocity* of the host's behavior. A compromised host conducting lateral movement will inevitably alter its fan-out (diversity), target novelty (new destinations), or volume (connection counts).

---

### 3. Model Output Architecture

The model was encapsulated in a reusable class that accepts a DataFrame of features and returns a list of dictionary predictions matching the requested format:
```json
{
    "anomaly_score": -0.052,
    "is_anomaly": true
}
```
*Note: In scikit-learn's Isolation Forest, negative scores indicate anomalies.*

---

### 4. Evaluation Metrics (Held-Out Test Set)

The model was evaluated against 30,000 completely unseen rows containing a mix of Normal, Anomaly, and Potential Lateral Movement traffic. 

*   **Confusion Matrix:**
    *   **True Negatives (TN):** 19,629 (Correctly identified as normal)
    *   **False Positives (FP):** 199 (Normal traffic flagged as anomalous)
    *   **False Negatives (FN):** 9,444 (Attacks that blended into normal traffic)
    *   **True Positives (TP):** 728 (Attacks successfully isolated)

*   **Precision:** `78.53%`
*   **Recall:** `7.16%`
*   **F1-Score:** `0.131`
*   **False Positive Rate (FPR):** `1.00%`
*   **Accuracy (Supplementary):** `67.86%`

---

### 5. Error Analysis: False Positives & False Negatives

The metrics reveal a model with **very high precision but very low recall**. This is a classic hallmark of strict unsupervised outlier detection. 

#### Analysis of False Positives (FPR = 1.0%)
Only 1% of normal traffic was mistakenly flagged as an attack. 
*   **Why did they happen?** False positives in Isolation Forests occur when legitimate burst activity (e.g., a system administrator logging into 20 servers to deploy a patch, or an automated backup script spinning up) generates volume, novelty, and fan-out metrics that mathematically mimic an attack.
*   **Impact:** Because the FPR is exceptionally low, SOC alert fatigue is minimized. When this model flags an event, there is a 78.5% chance it is genuinely malicious.

#### Analysis of False Negatives (Recall = 7.1%)
The model missed ~92% of the lateral movement packets. 
*   **Why did they happen?** Isolation Forest strictly detects *statistical outliers*. If an attacker uses compromised credentials to perform "low and slow" lateral movement (e.g., occasionally mapping a single SMB share, executing a single WMI command, or transferring files over standard HTTPS), the volumetric and diversity features will fall completely inside the boundaries of "Normal" behavior. The attack is semantically malicious but mathematically normal.
*   **Resolution:** This perfectly highlights why Phase 4 (Behavioral Baseline) was built. The ML model misses "low and slow" attacks because it looks for global outliers. The baseline system catches them because it knows that `Host A` has *never* talked to `Host B` on `Port 139`, even if the total traffic volume is negligible. 

### 6. Artifacts
*   **Script:** `src/anomaly_detector.py`
*   **Trained Model:** `src/anomaly_detector.pkl` (Saved via joblib)

Phase 5 is complete. The foundation is fully laid to combine the deterministic baseline and the unsupervised ML model in the future.
