# Phase 3: Behavioral Feature Engineering Report

## Project: Behavioral Intrusion Detection for Identifying Lateral Movement in Enterprise Networks

---

### 1. Overview
This report documents the steps and logic used in **Phase 3: Behavioral Feature Engineering**. The primary goal was to transition the dataset from raw packet/flow-level metrics into **host-centric behavioral profiles**. 

Crucially, we avoided any target leakage by dropping the flawed `Unique_Destinations_1h` and `Unique_Ports_1h` features identified in Phase 1, which contained synthetic labels. Every new engineered feature computes actual historical rolling-window behaviors strictly based on the flow timestamp and topology prior to the event.

---

### 2. Implementation Methodology

**Script:** `src/feature_engineering.py`
**Aggregation Level:** `Source_IP` grouped by `Batch_ID`.
**Temporal Window:** We selected a **15-minute rolling window** because lateral movement attacks (e.g., port scanning, credential spraying, pass-the-hash) tend to generate dense bursts of activity in short timeframes. A 15-minute window is long enough to establish a baseline connection rate but short enough to isolate anomalous bursts without diluting them into a 24-hour average.

#### 2.1 Feature Definitions and Cybersecurity Justifications

**1. `Connection_Count_15m`**
*   **Formula:** Count of total flows originating from `Source_IP` in the last 15 minutes.
*   **Purpose:** Measures overall activity volume.
*   **IDS/Lateral Movement Relevance:** High connection counts from a single host often indicate automated scanning or scripted spreading behavior rather than interactive human activity.

**2. `Unique_Destinations_15m`**
*   **Formula:** Count of unique `Destination_IP` addresses contacted by `Source_IP` in the last 15 minutes.
*   **Purpose:** Measures the "fan-out" footprint of a host.
*   **IDS/Lateral Movement Relevance:** An endpoint that normally talks to 1-2 servers suddenly talking to 20 endpoints is a prime indicator of internal reconnaissance (network mapping) or lateral propagation.

**3. `Unique_Ports_15m`**
*   **Formula:** Count of unique `Destination_Port` numbers targeted by `Source_IP` in the last 15 minutes.
*   **Purpose:** Measures service target diversity.
*   **IDS/Lateral Movement Relevance:** Spikes in unique ports signify horizontal or vertical port scanning (e.g., searching for open RPC/SMB/RDP services across the subnet).

**4. `New_Destinations_15m`**
*   **Formula:** Sum of `Dst_IP_First_Seen` flags in the last 15 minutes (a destination is "first seen" if it was never contacted previously by this `Source_IP` within the batch context).
*   **Purpose:** Identifies deviation from established behavioral baselines.
*   **IDS/Lateral Movement Relevance:** Users typically have highly stable "working sets" of destinations. Contacting several previously unseen destinations in rapid succession is highly anomalous and implies a pivoting attacker.

**5. `New_Ports_15m`**
*   **Formula:** Sum of `Dst_Port_First_Seen` flags in the last 15 minutes.
*   **Purpose:** Identifies the first use of a new service protocol by an endpoint.
*   **IDS/Lateral Movement Relevance:** An endpoint that normally only uses port 80/443 suddenly initiating port 445 (SMB) or 5985 (WinRM) connections strongly suggests compromised credentials being used for remote execution.

**6. `Internal_Connection_Count_15m`**
*   **Formula:** Sum of flows where the target IP belongs to the internal workstation pool (`.10-.39` and `.45-.60`).
*   **Purpose:** Differentiates East-West (peer-to-peer) traffic from North-South (client-to-server/gateway) traffic.
*   **IDS/Lateral Movement Relevance:** Standard enterprise workstations rarely communicate directly with other workstations. An increase in East-West internal traffic is the defining characteristic of lateral movement.

**7. `Connection_Frequency_15m`**
*   **Formula:** `Connection_Count_15m` / 900 seconds.
*   **Purpose:** Calculates the exact per-second connection initiation rate.
*   **IDS/Lateral Movement Relevance:** Detects rapid, programmatic connection loops (like brute-forcing tools).

**8. `Average_Flow_Duration_15m`**
*   **Formula:** Rolling mean of `Flow_Duration` in the last 15 minutes.
*   **Purpose:** Computes the typical session length for the host.
*   **IDS/Lateral Movement Relevance:** Sudden drops in average duration suggest failed connection attempts (TCP RSTs) indicative of scanning.

**9. `Average_Bytes_15m` & `Average_Packets_15m`**
*   **Formula:** Rolling mean of `Total_Bytes` and `Total_Packets` over 15 minutes.
*   **Purpose:** Computes the typical payload size.
*   **IDS/Lateral Movement Relevance:** Significant changes in payload size can indicate the staging of attacker tools or data exfiltration.

**10. `Bytes_per_Second_15m` & `Packets_per_Second_15m`**
*   **Formula:** Sum of `Total_Bytes` (or Packets) in the last 15 minutes / 900 seconds.
*   **Purpose:** Evaluates bandwidth consumption and packet intensity.
*   **IDS/Lateral Movement Relevance:** Detects volumetric anomalies, data staging, and DoS-like internal floods.

**11. `Destination_Diversity_15m`**
*   **Formula:** `Unique_Destinations_15m` / `Connection_Count_15m`.
*   **Purpose:** A ratio indicating how widespread the connections are. (1.0 = every connection is to a different host; close to 0.0 = all connections go to a single host).
*   **IDS/Lateral Movement Relevance:** High diversity strongly correlates with subnet sweeping.

**12. `Port_Diversity_15m`**
*   **Formula:** `Unique_Ports_15m` / `Connection_Count_15m`.
*   **Purpose:** A ratio indicating the spread of services targeted.
*   **IDS/Lateral Movement Relevance:** High diversity correlates with service discovery/port scanning against a target.

**13. `Destination_Change_Rate_15m`**
*   **Formula:** `New_Destinations_15m` / `Unique_Destinations_15m`.
*   **Purpose:** Quantifies the proportion of current activity that is entirely novel to the host.
*   **IDS/Lateral Movement Relevance:** Even if a host makes many connections, if the change rate spikes, the host has completely shifted its behavioral target profile.

**14. `Off_Hours_Activity`**
*   **Formula:** Binary flag (1 if Timestamp hour < 08:00 or >= 18:00, else 0).
*   **Purpose:** Contextual time-of-day risk marker.
*   **IDS/Lateral Movement Relevance:** Attackers frequently operate outside standard business hours to avoid detection by SOC analysts or to exploit unattended endpoints.

---

### 3. Summary of Execution

*   **Input Dataset:** `data/processed/processed_dataset.csv`
*   **Output Dataset:** `data/processed/engineered_dataset.csv`
*   **Original Columns:** 19 (including the 2 dropped leaky features)
*   **Engineered Columns:** 34
*   **Feature Growth:** 16 new, context-aware behavioral features were successfully merged with the original flow statistics. 

#### Feature Allocation for ML Phase (Phase 4 Planning)

When we move to baseline modeling, the feature set will be partitioned as follows:

*   **To be dropped during training:** `Batch_ID`, `Source_IP`, `Destination_IP`, `Timestamp`. (These are identifiers and will cause overfitting).
*   **Core Flow Features to retain:** `Flow_Duration`, `Total_Fwd_Packets`, `Total_Bwd_Packets`, `Total_Length_Fwd_Packets`, `Total_Length_Bwd_Packets`, `Protocol` (Encoded), `Destination_Port` (Encoded/Binned).
*   **Engineered Behavioral Features to utilize:** All 16 newly generated 15-minute rolling aggregates. These features encapsulate the actual temporal context necessary for an ML model to recognize an endpoint acting "out of character".

The dataset is now mathematically robust, behaviorally enriched, and completely free of artificial label leakage. We are ready for Phase 4: Model Training.
