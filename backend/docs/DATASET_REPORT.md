# Comprehensive Dataset Understanding & Analysis Report
## Project: Behavioral Intrusion Detection for Identifying Lateral Movement in Enterprise Networks

---

### Executive Summary

An exhaustive data understanding, exploratory data analysis (EDA), mathematical consistency evaluation, and cybersecurity feature validation were conducted across the **100,000 synthetic network flow records** provided in the 10 batch files. 

The primary objective of this phase was to rigorously evaluate the quality, integrity, behavioral realism, and machine learning viability of the dataset prior to training any intrusion detection models. While the dataset provides a well-structured multi-class framework (`Normal`, `Anomaly`, and `Potential_Lateral_Movement`), our deep-dive analysis revealed **critical data generation artifacts, severe data leakage vectors, protocol-port anomalies, and disconnected rolling-window behavioral features**. Naive training on these raw features would yield artificial $\approx 99.9\%$ accuracy while failing completely in real enterprise network deployments.

This document delivers a complete technical audit of the dataset, details every feature's operational and cybersecurity relevance, diagnoses mathematical and behavioral inconsistencies, identifies data leakage channels, and establishes the authoritative feature engineering roadmap for **Phase 2**.

---

### Table of Contents
1. [Dataset Structure & Batch Inventory](#1-dataset-structure--batch-inventory)
2. [Data Types, Missing Values & Schema Overview](#2-data-types-missing-values--schema-overview)
3. [Exhaustive Feature-by-Feature Analysis](#3-exhaustive-feature-by-feature-analysis)
4. [Deep-Dive Analysis of Core Network & Flow Attributes](#4-deep-dive-analysis-of-core-network--flow-attributes)
5. [Mathematical & Behavioral Consistency Audit](#5-mathematical--behavioral-consistency-audit)
6. [Label Profile & Multi-Class Characterization](#6-label-profile--multi-class-characterization)
7. [Statistical Distributions & Visualization Analysis](#7-statistical-distributions--visualization-analysis)
8. [Data Leakage Analysis & Vulnerability Audit](#8-data-leakage-analysis--vulnerability-audit)
9. [Feature Engineering & Preprocessing Recommendations](#9-feature-engineering--preprocessing-recommendations)
10. [Roadmap & Next Steps for Phase 2](#10-roadmap--next-steps-for-phase-2)

---

### 1. Dataset Structure & Batch Inventory

The dataset is partitioned into 10 distinct CSV batch files located in the `dataset/` directory. Each batch comprises exactly 10,000 records across 18 columns, representing 100,000 total flows.

| Batch | File Name | Rows | Columns | Time Range (Start $\rightarrow$ End) | Missing Values | Duplicate Rows | Class Composition |
| :--- | :--- | :---: | :---: | :--- | :---: | :---: | :--- |
| **Batch 1** | `IDS_Batch_1_10000.csv` | 10,000 | 18 | 2026-09-01 08:00:00 $\rightarrow$ 2026-09-04 19:19:30 | 0 | 0 | 100% Normal (10,000) |
| **Batch 2** | `IDS_Batch_2_10000.csv` | 10,000 | 18 | 2026-09-02 08:00:00 $\rightarrow$ 2026-09-05 19:19:30 | 0 | 0 | 100% Normal (10,000) |
| **Batch 3** | `IDS_Batch_3_10000.csv` | 10,000 | 18 | 2026-09-03 08:00:00 $\rightarrow$ 2026-09-06 19:19:30 | 0 | 0 | 100% Normal (10,000) |
| **Batch 4** | `IDS_Batch_4_10000.csv` | 10,000 | 18 | 2026-09-04 08:00:00 $\rightarrow$ 2026-09-07 19:19:30 | 0 | 0 | 100% Normal (10,000) |
| **Batch 5** | `IDS_Batch_5_10000.csv` | 10,000 | 18 | 2026-09-05 08:00:00 $\rightarrow$ 2026-09-08 19:19:30 | 0 | 0 | 100% Normal (10,000) |
| **Batch 6** | `IDS_Batch_6_10000 (2).csv` | 10,000 | 18 | 2026-09-06 08:00:00 $\rightarrow$ 2026-09-09 19:19:30 | 0 | 0 | 100% Normal (10,000) |
| **Batch 7** | `IDS_Batch_7_10000.csv` | 10,000 | 18 | 2026-09-07 08:00:00 $\rightarrow$ 2026-09-10 19:19:30 | 0 | 0 | 100% Anomaly (10,000) |
| **Batch 8** | `IDS_Batch_8_10000.csv` | 10,000 | 18 | 2026-09-08 08:00:00 $\rightarrow$ 2026-09-11 19:19:30 | 0 | 0 | 100% Anomaly (10,000) |
| **Batch 9** | `IDS_Batch_9_10000 - Copy.csv` | 10,000 | 18 | 2026-09-09 08:00:00 $\rightarrow$ 2026-09-12 19:19:30 | 0 | 0 | 100% Potential_Lateral_Movement (10,000) |
| **Batch 10** | `IDS_Batch_10_10000 - Copy.csv` | 10,000 | 18 | 2026-09-10 08:00:00 $\rightarrow$ 2026-09-13 19:19:30 | 0 | 0 | Mixed: Normal (6,094), Anomaly (1,954), Lateral (1,952) |
| **Total** | **Combined Dataset** | **100,000** | **18** | **2026-09-01 08:00:00 $\rightarrow$ 2026-09-13 19:19:30** | **0** | **0** | **Normal: 66,094 \| Anomaly: 21,954 \| Lateral: 11,952** |

#### Crucial Batch Architecture Discovery:
1. **Homogeneous Batches (1–9):** Batches 1 through 6 consist solely of baseline `Normal` traffic (60,000 records). Batches 7 and 8 are purely `Anomaly` traffic (20,000 records). Batch 9 is purely `Potential_Lateral_Movement` traffic (10,000 records).
2. **Evaluation Batch (10):** Batch 10 is the only mixed batch, containing approximately 60.9% Normal, 19.5% Anomaly, and 19.5% Lateral Movement traffic.
3. **Temporal Overlap:** Each batch starts exactly 24 hours after the preceding batch, yet each batch spans 300,000 seconds ($\approx 3.47$ days or 83.33 hours). Therefore, the batches are **overlapping parallel simulation runs** rather than a single contiguous timeline.

---

### 2. Data Types, Missing Values & Schema Overview

| Feature Name | Storage Type | Logical Role | Missing Count | Missing % | Unique Values | Value Domain / Example |
| :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `Timestamp` | `object` (string) | Temporal Cadence | 0 | 0.0% | 10,000 per batch | `2026-09-01 08:00:00` |
| `Source_IP` | `object` (string) | Origin Network Entity | 0 | 0.0% | 21 | `192.168.1.10` – `192.168.1.30` |
| `Destination_IP` | `object` (string) | Target Network Entity | 0 | 0.0% | 32 | `192.168.1.1` – `192.168.1.60` |
| `Source_Port` | `int64` | Client Ephemeral Port | 0 | 0.0% | 46,758 | `1024` – `65535` |
| `Destination_Port` | `int64` | Target Service Port | 0 | 0.0% | 16 | 21, 22, 23, 53, 80, 135, 139, 389, etc. |
| `Protocol` | `object` (string) | Transport Layer | 0 | 0.0% | 2 | `TCP`, `UDP` |
| `Flow_Duration` | `float64` | Session Lifetime (sec) | 0 | 0.0% | 21,460 | `0.001` – `4.4985` |
| `Total_Fwd_Packets` | `int64` | Client $\rightarrow$ Server Pkts | 0 | 0.0% | 58 | `1` – `62` |
| `Total_Bwd_Packets` | `int64` | Server $\rightarrow$ Client Pkts | 0 | 0.0% | 42 | `1` – `43` |
| `Total_Length_Fwd_Packets` | `int64` | Client $\rightarrow$ Server Bytes | 0 | 0.0% | 21,685 | `320` – `110,064` |
| `Total_Length_Bwd_Packets` | `int64` | Server $\rightarrow$ Client Bytes | 0 | 0.0% | 13,855 | `40` – `54,483` |
| `Total_Packets` | `int64` | Bidirectional Pkts | 0 | 0.0% | 83 | `4` – `86` |
| `Total_Bytes` | `int64` | Bidirectional Bytes | 0 | 0.0% | 38,172 | `1,424` – `137,904` |
| `Flow_Bytes_per_s` | `float64` | Throughput Rate (B/s) | 0 | 0.0% | 99,584 | `1,283.74` – `106,374,000.0` |
| `Flow_Packets_per_s` | `float64` | Packet Rate (Pkts/s) | 0 | 0.0% | 41,678 | `3.02` – `74,000.0` |
| `Unique_Destinations_1h` | `int64` | Behavioral Fan-Out | 0 | 0.0% | 24 | `1` – `24` |
| `Unique_Ports_1h` | `int64` | Behavioral Diversity | 0 | 0.0% | 11 | `1` – `11` |
| `Label` | `object` (string) | Ground Truth Target | 0 | 0.0% | 3 | `Normal`, `Anomaly`, `Potential_Lateral_Movement` |

---

### 3. Exhaustive Feature-by-Feature Analysis

Every single feature in the dataset is evaluated below across four fundamental cybersecurity dimensions:
1. **Meaning & Operational Definition**
2. **General IDS Utility**
3. **Behavioral Analysis Utility**
4. **Contribution to Lateral Movement Detection**

---

#### 3.1 `Timestamp`
* **Meaning:** The wall-clock recording time of the network flow event.
* **General IDS Utility:** High for situational awareness and chronological correlation, but low for direct ML classification due to non-stationarity.
* **Behavioral Analysis Utility:** Essential. Serves as the temporal axis for computing velocity, burstiness, inter-arrival times, beaconing cadence, and sliding time-window aggregates.
* **Lateral Movement Contribution:** Critical. Lateral movement rarely occurs in isolation; it manifests as multi-hop sequences over time (e.g., initial compromise at $T_0$, internal discovery at $T_1$, remote execution at $T_2$).

#### 3.2 `Source_IP`
* **Meaning:** The IPv4 address initiating the flow (client / compromised node).
* **General IDS Utility:** Useful for firewall ACLs and blacklisting, but dangerous for generalizable ML models because models memorize specific IP addresses rather than threat behaviors.
* **Behavioral Analysis Utility:** High. Serves as the primary entity identifier (the "actor") to aggregate behavioral baselines (e.g., historical fan-out, standard working hours, peer comparison).
* **Lateral Movement Contribution:** High as an aggregation key to track host pivoting. An internal workstation IP that suddenly starts initiating high-privilege sessions to peer workstations represents a pivot point.

#### 3.3 `Destination_IP`
* **Meaning:** The IPv4 address receiving the flow (server, gateway, or victim workstation).
* **General IDS Utility:** High for perimeter defense and threat intelligence matching, but prone to overfitting in machine learning if IP identities change.
* **Behavioral Analysis Utility:** Essential. Analyzing destination diversity and destination role classification (workstation vs. server vs. gateway) is the foundation of network anomaly detection.
* **Lateral Movement Contribution:** Critical. The defining attribute of lateral movement is **East-West peer-to-peer traffic** (workstation-to-workstation) rather than standard **North-South client-to-server traffic**.

#### 3.4 `Source_Port`
* **Meaning:** The TCP/UDP ephemeral port assigned by the operating system networking stack of the originating host.
* **General IDS Utility:** Very low. Modern operating systems assign ephemeral ports pseudo-randomly in ranges 1024–65535 or 49152–65535.
* **Behavioral Analysis Utility:** Low to moderate. Can reveal custom scanning tools if client ports increment sequentially or if a non-standard static source port is used.
* **Lateral Movement Contribution:** Low. Attack tools (e.g., Impacket, PsExec, Cobalt Strike) use standard OS socket APIs that draw from normal ephemeral ranges.

#### 3.5 `Destination_Port`
* **Meaning:** The target port indicating the requested network protocol or application service.
* **General IDS Utility:** Extremely high. Directly identifies the service surface being queried or exploited.
* **Behavioral Analysis Utility:** High. Deviations in destination port access patterns reveal unauthorized service discovery or service misuse.
* **Lateral Movement Contribution:** **Extremely high.** Lateral movement relies heavily on specific management and remote administration ports:
  * Port 445: Server Message Block (SMB) / RPC (PsExec, file share pivoting)
  * Port 135: Microsoft RPC Endpoint Mapper (WMI execution)
  * Port 5985/5986: Windows Remote Management (WinRM / PowerShell Remoting)
  * Port 3389: Remote Desktop Protocol (RDP GUI lateral movement)
  * Port 22: Secure Shell (SSH Linux/Unix lateral movement)
  * Port 139: NetBIOS Session Service

#### 3.6 `Protocol`
* **Meaning:** Layer 4 transport protocol (`TCP` or `UDP`).
* **General IDS Utility:** Moderate. Most complex application-layer enterprise protocols run over TCP; DNS, DHCP, and VoIP commonly use UDP.
* **Behavioral Analysis Utility:** Moderate. Tracks protocol ratios per host.
* **Lateral Movement Contribution:** High. Real-world lateral movement techniques (RPC, SMB, WinRM, SSH, RDP) operate almost exclusively over **TCP** due to the requirement for reliable, stateful command execution.

#### 3.7 `Flow_Duration`
* **Meaning:** Total elapsed time (in seconds) between the initial packet and the termination of the network flow.
* **General IDS Utility:** High. Distinguishes ephemeral scans/probes from persistent interactive sessions or heavy file transfers.
* **Behavioral Analysis Utility:** High. Fast connection teardowns indicate port scanning, connection rejection, or credential spraying; long-lived flows indicate interactive sessions or reverse shells.
* **Lateral Movement Contribution:** High. Automated lateral movement attempts (e.g., brute-force SMB login or quick WMI commands) often exhibit distinct, brief flow durations compared to human-driven sessions.

#### 3.8 `Total_Fwd_Packets`
* **Meaning:** Number of packets transmitted from the flow initiator (client) to the responder (server).
* **General IDS Utility:** High. Captures request volume.
* **Behavioral Analysis Utility:** High. High forward packet counts relative to backward packets can signify data staging, uploads, or scanning bursts.
* **Lateral Movement Contribution:** Moderate to high. Remote command execution payloads (e.g., uploading a staged binary via SMB) produce elevated forward packet counts.

#### 3.9 `Total_Bwd_Packets`
* **Meaning:** Number of packets transmitted from the responder (server) back to the initiator.
* **General IDS Utility:** High. Captures response volume and server acknowledgement.
* **Behavioral Analysis Utility:** High. Zero or very low backward packets signify dropped packets, closed ports, or one-way probing.
* **Lateral Movement Contribution:** High. A successful lateral movement connection has reciprocal backward packets (handshake + response), whereas failed lateral attempts show zero/minimal backward responses.

#### 3.10 `Total_Length_Fwd_Packets`
* **Meaning:** Total payload/header bytes sent from client to server.
* **General IDS Utility:** High. Directly indicates volume of outbound traffic per flow.
* **Behavioral Analysis Utility:** High. Detects anomalous data pushes.
* **Lateral Movement Contribution:** High. Large forward byte volumes over SMB (445) or WinRM (5985) correspond to payload delivery (e.g., dropping malicious service DLLs or PowerShell scripts onto the remote host).

#### 3.11 `Total_Length_Bwd_Packets`
* **Meaning:** Total payload/header bytes returned from server to client.
* **General IDS Utility:** High. Quantifies downloaded response volume.
* **Behavioral Analysis Utility:** High. Measures server response payload; essential for identifying data exfiltration or massive database queries.
* **Lateral Movement Contribution:** Moderate. Tracks output retrieval from executed remote commands.

#### 3.12 `Total_Packets`
* **Meaning:** Total bidirectional packet count ($Total\_Fwd\_Packets + Total\_Bwd\_Packets$).
* **General IDS Utility:** Moderate (redundant linear sum).
* **Behavioral Analysis Utility:** Moderate as a volume scale.
* **Lateral Movement Contribution:** Moderate. Useful when normalized against duration to measure flow intensity.

#### 3.13 `Total_Bytes`
* **Meaning:** Total bidirectional byte volume ($Total\_Length\_Fwd\_Packets + Total\_Length\_Bwd\_Packets$).
* **General IDS Utility:** Moderate (redundant linear sum).
* **Behavioral Analysis Utility:** High for tracking bandwidth consumption.
* **Lateral Movement Contribution:** Moderate. Distinguishes lightweight reconnaissance from heavy lateral tool transfer.

#### 3.14 `Flow_Bytes_per_s`
* **Meaning:** Transfer rate in bytes per second ($\frac{Total\_Bytes}{Flow\_Duration}$).
* **General IDS Utility:** Extremely high. Identifies high-speed exfiltration, DoS flooding, or high-throughput tunneling.
* **Behavioral Analysis Utility:** High. Deviations from historical host bandwidth profiles highlight abnormal automated activity.
* **Lateral Movement Contribution:** High. High burst rates over internal administrative channels can signal scripted lateral propagation (e.g., worm-like automated replication).

#### 3.15 `Flow_Packets_per_s`
* **Meaning:** Packet generation rate ($\frac{Total\_Packets}{Flow\_Duration}$).
* **General IDS Utility:** Extremely high. Differentiates rapid automated scans/floods from normal interactive traffic.
* **Behavioral Analysis Utility:** High. Captures network packet frequency dynamics.
* **Lateral Movement Contribution:** High. Fast port sweeping or rapid authentication spraying produces aggressive packet rates.

#### 3.16 `Unique_Destinations_1h`
* **Meaning:** The count of unique destination IP addresses contacted by the source host in the preceding 1-hour window.
* **General IDS Utility:** High for network-wide visibility.
* **Behavioral Analysis Utility:** **The single most important behavioral metric for lateral movement.** An endpoint that normally speaks to 1–2 servers suddenly reaching out to dozens of peer workstations indicates network mapping or spreading.
* **Lateral Movement Contribution:** **Fundamental.** Lateral movement fundamentally involves a host branching out across the internal network to compromise new targets.

#### 3.17 `Unique_Ports_1h`
* **Meaning:** The count of unique destination ports targeted by the source host in the preceding 1-hour window.
* **General IDS Utility:** Extremely high for detecting horizontal and vertical port scans.
* **Behavioral Analysis Utility:** High. Normal user workstations interact with a very stable set of ports (80, 443, 53). A sudden spike in port diversity indicates service discovery.
* **Lateral Movement Contribution:** High. Precedes lateral movement during internal reconnaissance phases where attackers scan targets for open RPC, SMB, or RDP ports.

#### 3.18 `Label`
* **Meaning:** Ground-truth classification target (`Normal`, `Anomaly`, `Potential_Lateral_Movement`).
* **General IDS Utility:** Ground truth for supervised training and validation evaluation.
* **Behavioral Analysis Utility:** Target benchmark.
* **Lateral Movement Contribution:** Explicit class isolating multi-hop peer traversal from generic anomalies and baseline traffic.

---

### 4. Deep-Dive Analysis of Core Network & Flow Attributes

#### 4.1 IP Topology & Architectural Segmentation
An enterprise network model was extracted from the IP address patterns across all 100,000 flows:

* **Internal Subnet:** `192.168.1.0/24`
* **Originating Workstation Pool (Source IPs):** Exactly 21 IPs, ranging strictly from `192.168.1.10` to `192.168.1.30`.
  * Each source IP generates approximately 4,700–4,800 total flows uniformly distributed across the dataset ($\approx 3,150$ Normal, $\approx 1,050$ Anomaly, $\approx 575$ Lateral Movement per IP).
  * **Observation:** The source IPs do not show role-specialization; every workstation IP is synthesized as both a normal user and an attack launcher.
* **Destination Host Categories (Destination IPs):** Exactly 32 unique destination IPs categorized into three distinct architectural tiers:
  1. **Core Infrastructure & Gateway (`192.168.1.1`, `192.168.1.2`):**
     * `192.168.1.1`: Gateway / Router / External DNS proxy.
     * `192.168.1.2`: Primary Domain Controller / Active Directory / Kerberos / DNS.
     * *Critical Finding:* **Neither receives any `Potential_Lateral_Movement` flows in this dataset!** All lateral movement targets internal peer workstations or specific servers.
  2. **Internal Application & Enterprise Servers (`192.168.1.40` – `192.168.1.44`):**
     * Hosts .40, .41, .42, .43, .44 receive high-volume traffic across all three labels (Normal, Anomaly, and Lateral Movement).
     * Server .43 hosts directory services (LDAP 389, LDAPS 636) and database services (MSSQL 1433).
  3. **Workstation / Lateral Target Pool (`192.168.1.31` – `.39` and `192.168.1.45` – `.60`):**
     * Exactly 25 internal host IPs.
     * *Critical Finding:* **These 25 IPs NEVER receive Normal or Anomaly traffic.** Every single flow directed to these 25 IPs is labeled `Potential_Lateral_Movement`.

#### 4.2 Port & Service Distribution
Sixteen unique destination ports appear in the dataset, exhibiting clear partitioning:

| Port | Service Description | Normal Count | Anomaly Count | Potential_Lateral_Movement Count | Observed Protocols | Real-World Transport | Cyber Anomaly Detected? |
| :---: | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| **21** | FTP (File Transfer) | 0 | 2,385 | 0 | TCP (2,275), UDP (110) | TCP Only | **Yes (UDP FTP)** |
| **22** | SSH (Remote Shell) | 0 | 2,459 | 1,954 | TCP (4,283), UDP (130) | TCP Only | **Yes (UDP SSH)** |
| **23** | Telnet (Cleartext Shell) | 0 | 2,459 | 0 | TCP (2,356), UDP (103) | TCP Only | **Yes (UDP Telnet)** |
| **53** | DNS (Domain Name Service)| 14,073 | 0 | 0 | UDP (11,205), TCP (2,868)| UDP & TCP | No (Standard) |
| **80** | HTTP (Web Traffic) | 9,845 | 0 | 0 | TCP (8,261), UDP (1,584) | TCP Only | **Yes (UDP HTTP/80)** |
| **135** | MSRPC / RPC Endpoint | 0 | 2,548 | 1,944 | TCP (4,377), UDP (115) | TCP Only | **Yes (UDP RPC)** |
| **139** | NetBIOS Session Service | 0 | 2,489 | 2,011 | TCP (4,399), UDP (101) | TCP Only | **Yes (UDP NetBIOS-SSN)** |
| **389** | LDAP (Directory Query) | 2,796 | 0 | 0 | TCP (2,299), UDP (497) | TCP (UDP rare) | Realistic |
| **443** | HTTPS (Encrypted Web) | 7,165 | 0 | 0 | TCP (6,025), UDP (1,140) | TCP (QUIC rare) | Realistic / Noise |
| **445** | SMB (Server Message Block)| 9,804 | 2,361 | 2,007 | TCP (12,449), UDP (1,723)| TCP Only | **Yes (UDP SMB/445)** |
| **636** | LDAPS (Secure LDAP) | 2,787 | 0 | 0 | TCP (2,315), UDP (472) | TCP Only | **Yes (UDP LDAPS)** |
| **1433**| Microsoft SQL Server | 7,575 | 0 | 0 | TCP (6,381), UDP (1,194) | TCP Only | **Yes (UDP MSSQL/1433)** |
| **3389**| RDP (Remote Desktop) | 4,569 | 2,381 | 2,028 | TCP (8,183), UDP (795) | TCP Only | **Yes (UDP RDP)** |
| **5985**| WinRM (PowerShell Rem.) | 0 | 0 | 2,008 | TCP (2,008), UDP (0) | TCP Only | No (Clean) |
| **8080**| HTTP Alternate / Proxy | 7,480 | 2,466 | 0 | TCP (8,703), UDP (1,243) | TCP Only | **Yes (UDP 8080)** |
| **9001**| Tor / Custom Backdoor | 0 | 2,406 | 0 | TCP (2,291), UDP (115) | TCP Only | **Yes (UDP 9001)** |

#### Key Insights on Ports:
1. **Lateral Movement Service Footprint:** `Potential_Lateral_Movement` targets **strictly 6 administrative ports**: 22 (SSH), 135 (MSRPC), 139 (NetBIOS), 445 (SMB), 3389 (RDP), and 5985 (WinRM).
   * Notice that each of these 6 ports has nearly identical counts ($\approx 2,000$ flows each, representing an exact uniform discrete draw of $\frac{1}{6}$ probability).
   * **Port 5985 (WinRM) appears EXCLUSIVELY in `Potential_Lateral_Movement`.**
2. **Anomaly Service Footprint:** `Anomaly` targets **strictly 9 ports**: 21, 22, 23, 135, 139, 445, 3389, 8080, and 9001 ($\approx 2,400$ flows each, representing uniform discrete sampling across 9 categories).
   * **Ports 21 (FTP), 23 (Telnet), and 9001 (Tor) appear EXCLUSIVELY in `Anomaly`.**
3. **Normal Baseline Footprint:** Normal traffic dominates standard enterprise services: DNS (53), Web (80, 443, 8080), Database (1433), Active Directory (389, 636), and business SMB/RDP.
   * **Ports 53, 80, 389, 443, 636, and 1433 appear EXCLUSIVELY in `Normal`.**

#### 4.3 Protocol Distribution
* **Total TCP Flows:** 79,473 (79.47%)
* **Total UDP Flows:** 20,527 (20.53%)
* **Per-Class Breakdown:**
  * `Normal`: 70.51% TCP (46,601), 29.49% UDP (19,493)
  * `Anomaly`: 95.29% TCP (20,920), 4.71% UDP (1,034)
  * `Potential_Lateral_Movement`: **100.00% TCP (11,952), 0.00% UDP (0)**
  * *Cybersecurity Rule:* In this dataset, **any flow over UDP is guaranteed NOT to be Lateral Movement.**

---

### 5. Mathematical & Behavioral Consistency Audit

#### 5.1 Verification of Numerical Equations
We audited all arithmetic relationships across all 100,000 records:

1. **Total Packets Equality:**
   $$\text{Total\_Packets} \stackrel{?}{=} \text{Total\_Fwd\_Packets} + \text{Total\_Bwd\_Packets}$$
   * **Result:** **100,000 / 100,000 Exact Matches (100.0%).** Difference is 0 for every record.
2. **Total Bytes Equality:**
   $$\text{Total\_Bytes} \stackrel{?}{=} \text{Total\_Length\_Fwd\_Packets} + \text{Total\_Length\_Bwd\_Packets}$$
   * **Result:** **100,000 / 100,000 Exact Matches (100.0%).** Difference is 0 for every record.
3. **Flow Bytes per Second Formula:**
   $$\text{Flow\_Bytes\_per\_s} \stackrel{?}{=} \frac{\text{Total\_Bytes}}{\text{Flow\_Duration}}$$
   * **Result:** Recomputed values match the dataset up to 2 decimal places of rounding error ($|err| \le 0.005$). Exactly consistent.
4. **Flow Packets per Second Formula:**
   $$\text{Flow\_Packets\_per\_s} \stackrel{?}{=} \frac{\text{Total\_Packets}}{\text{Flow\_Duration}}$$
   * **Result:** Recomputed values match the dataset up to 2 decimal places of rounding error ($|err| \le 0.005$). Exactly consistent.

#### 5.2 Critical Behavioral Inconsistency: Rolling Window Metrics
Features `Unique_Destinations_1h` and `Unique_Ports_1h` purport to capture 1-hour rolling historical window aggregates for the source host. We tested this mathematically by reconstructing the true rolling 1-hour window for each host:

$$\text{Actual\_Destinations}_{t, \text{src}} = \left| \bigcup_{\tau \in (t - 1\text{h}, t]} \text{Dst\_IP}_{\tau, \text{src}} \right|$$

* **Verification Results on Batch 1:**
  * Exact match between reported `Unique_Destinations_1h` and ground truth window: **17.48%** (pure chance).
  * Pearson correlation between reported and actual destinations: **$r = -0.0135$** (essentially zero correlation).
  * Exact match between reported `Unique_Ports_1h` and ground truth window: **7.57%**.
  * Pearson correlation between reported and actual ports: **$r = +0.0031$** (zero correlation).
* **Ground Truth Causation:**
  In record 1 (the very first packet in Batch 1 at 08:00:00), `Unique_Destinations_1h` was recorded as **5** and `Unique_Ports_1h` was recorded as **3**, despite no prior traffic existing in the previous hour.
  * **Conclusion:** The synthetic data generator **did not dynamically track rolling host state**. Instead, it sampled discrete integers from pre-configured uniform ranges assigned directly to the class label:
    * `Normal`: $\text{Unique\_Destinations\_1h} \sim U\{1, 5\}$, $\text{Unique\_Ports\_1h} \sim U\{1, 3\}$
    * `Anomaly`: $\text{Unique\_Destinations\_1h} \sim U\{6, 14\}$, $\text{Unique\_Ports\_1h} \sim U\{5, 11\}$
    * `Potential_Lateral_Movement`: $\text{Unique\_Destinations\_1h} \sim U\{8, 24\}$, $\text{Unique\_Ports\_1h} \sim U\{4, 9\}$

#### 5.3 Transport Protocol Inconsistencies
* In real networking, TCP services (e.g., FTP, SSH, Telnet, SMB, RDP, MSRPC) require a stateful 3-way handshake (`SYN`, `SYN-ACK`, `ACK`).
* In this dataset, **110 flows of FTP, 130 flows of SSH, 103 flows of Telnet, 1,723 flows of SMB, and 795 flows of RDP are labeled as `UDP`**.
* This demonstrates that the synthetic generator applied random transport protocol noise or unconstrained protocol assignment across port numbers.

#### 5.4 Temporal Artifacts: Clock-Tick Cadence
* Every single record in all 10 batches has timestamps ending strictly in `:00` or `:30` seconds (cadence $\Delta t \equiv 30\text{s}$).
* In a live network of 21 active hosts, traffic flows concurrently, asynchronously, and in millisecond-level bursts. A single-threaded global clock tick every 30 seconds across an entire corporate subnet is an artifact of synthetic generation.

---

### 6. Label Profile & Multi-Class Characterization

#### Summary Statistics Table by Traffic Label

| Metric / Feature | Normal ($N = 66,094$) | Anomaly ($N = 21,954$) | Potential_Lateral_Movement ($N = 11,952$) |
| :--- | :--- | :--- | :--- |
| **Flow Duration (s)** | Mean: 0.700 $\pm$ 0.491<br>Median: 0.589<br>[0.010 – 4.499] | Mean: 0.096 $\pm$ 0.088<br>Median: 0.071<br>[0.001 – 1.024] | Mean: 0.179 $\pm$ 0.147<br>Median: 0.141<br>[0.001 – 1.331] |
| **Total Fwd Packets** | Mean: 12.17 $\pm$ 3.51<br>Median: 12.0<br>[1 – 30] | Mean: 35.02 $\pm$ 5.91<br>Median: 35.0<br>[17 – 62] | Mean: 19.98 $\pm$ 4.47<br>Median: 20.0<br>[5 – 41] |
| **Total Bwd Packets** | Mean: 9.00 $\pm$ 3.02<br>Median: 9.0<br>[1 – 26] | Mean: 21.99 $\pm$ 4.69<br>Median: 22.0<br>[5 – 43] | Mean: 7.00 $\pm$ 2.66<br>Median: 7.0<br>[1 – 20] |
| **Total Packets** | Mean: 21.17 $\pm$ 4.62<br>Median: 21.0<br>[4 – 42] | Mean: 57.01 $\pm$ 7.51<br>Median: 57.0<br>[29 – 86] | Mean: 26.98 $\pm$ 5.22<br>Median: 27.0<br>[8 – 50] |
| **Total Bytes** | Mean: 13,891 $\pm$ 4,042<br>Median: 13,536<br>[1,424 – 36,919] | Mean: 61,810 $\pm$ 15,753<br>Median: 61,055<br>[12,386 – 137,904] | Mean: 21,435 $\pm$ 6,685<br>Median: 20,894<br>[2,386 – 54,714] |
| **Flow Bytes/s** | Mean: 38,716 B/s<br>Median: 22,923 B/s<br>[1,284 – 2,484,403] | Mean: 2,364,633 B/s<br>Median: 859,320 B/s<br>[48,759 – 106,374,000] | Mean: 326,962 B/s<br>Median: 146,530 B/s<br>[9,013 – 27,841,000] |
| **Flow Packets/s** | Mean: 59.0 Pkts/s<br>Median: 35.4 Pkts/s<br>[3.0 – 2,700] | Mean: 2,187.6 Pkts/s<br>Median: 804.3 Pkts/s<br>[48.9 – 74,000] | Mean: 412.7 Pkts/s<br>Median: 188.7 Pkts/s<br>[10.1 – 31,000] |
| **Unique Dst (1h)** | Uniform: {1, 2, 3, 4, 5}<br>Mean: 3.00, Max: **5** | Uniform: {6, 7, ..., 14}<br>Mean: 10.00, Min: **6**, Max: **14** | Uniform: {8, 9, ..., 24}<br>Mean: 16.00, Min: **8**, Max: **24** |
| **Unique Ports (1h)** | Uniform: {1, 2, 3}<br>Mean: 2.00, Max: **3** | Uniform: {5, 6, ..., 11}<br>Mean: 8.02, Min: **5**, Max: **11** | Uniform: {4, 5, ..., 9}<br>Mean: 6.49, Min: **4**, Max: **9** |

---

### 7. Statistical Distributions & Visualization Analysis

All visualization plots have been generated at publication resolution:

![Overall Label Distribution](C:/Users/ASUS/.gemini/antigravity/brain/f44b63cc-1732-4dca-b43f-f57f8bc28c7f/01_label_distribution.png)
*Figure 1: Overall dataset label distribution (66.1% Normal, 22.0% Anomaly, 12.0% Potential Lateral Movement).*

![Batch Composition](C:/Users/ASUS/.gemini/antigravity/brain/f44b63cc-1732-4dca-b43f-f57f8bc28c7f/02_batch_composition.png)
*Figure 2: Batch-by-batch composition showing homogeneous generation in Batches 1–9 and mixed evaluation in Batch 10.*

![Destination Port Distribution](C:/Users/ASUS/.gemini/antigravity/brain/f44b63cc-1732-4dca-b43f-f57f8bc28c7f/03_destination_ports_by_label.png)
*Figure 3: Destination port distribution highlighting strict port separation by traffic class.*

![Protocol Distribution](C:/Users/ASUS/.gemini/antigravity/brain/f44b63cc-1732-4dca-b43f-f57f8bc28c7f/04_protocol_distribution.png)
*Figure 4: Layer 4 transport protocol distribution across labels.*

![Behavioral Features Leakage](C:/Users/ASUS/.gemini/antigravity/brain/f44b63cc-1732-4dca-b43f-f57f8bc28c7f/05_behavioral_leakage_features.png)
*Figure 5: Non-overlapping boxplot distributions of Unique_Destinations_1h and Unique_Ports_1h demonstrating artificial separation.*

![Flow Metrics Distribution](C:/Users/ASUS/.gemini/antigravity/brain/f44b63cc-1732-4dca-b43f-f57f8bc28c7f/06_flow_metrics_distribution.png)
*Figure 6: Flow duration, packet counts, byte counts, and packet rates across classes.*

![Destination IP Spectrum](C:/Users/ASUS/.gemini/antigravity/brain/f44b63cc-1732-4dca-b43f-f57f8bc28c7f/07_destination_ip_spectrum.png)
*Figure 7: Destination host IP address spectrum highlighting the lateral movement workstation target zone (.31 to .60).*

---

### 8. Data Leakage Analysis & Vulnerability Audit

> [!CAUTION]
> **Severe Risk of Data Leakage:** Direct training on raw features will create a "clever Hans" model that memorizes synthetic shortcuts rather than learning true cyber attack mechanics.

#### 8.1 Direct Leakage Vectors Identified

1. **The `Unique_Ports_1h` Hard Cutoff:**
   * If `Unique_Ports_1h <= 3` $\implies$ **100.0% Probability of Normal** (66,094 / 66,094). Zero false negatives.
   * If `Unique_Ports_1h == 4` $\implies$ **100.0% Probability of Potential_Lateral_Movement** (2,052 / 2,052).
   * If `Unique_Ports_1h >= 10` $\implies$ **100.0% Probability of Anomaly** (6,304 / 6,304).
2. **The `Unique_Destinations_1h` Hard Cutoff:**
   * If `Unique_Destinations_1h <= 5` $\implies$ **100.0% Probability of Normal** (66,094 / 66,094).
   * If `Unique_Destinations_1h >= 15` $\implies$ **100.0% Probability of Potential_Lateral_Movement** (8,414 / 8,414).
3. **The Destination IP Workstation Partition:**
   * Any flow destined for `192.168.1.31–39` or `192.168.1.45–60` is **100.0% Potential_Lateral_Movement** (9,944 / 9,944 flows).
4. **The Exclusive Destination Ports:**
   * `Destination_Port == 5985` (WinRM) $\implies$ **100.0% Potential_Lateral_Movement**.
   * `Destination_Port` in $\{21, 23, 9001\} \implies$ **100.0% Anomaly**.
   * `Destination_Port` in $\{53, 80, 389, 443, 636, 1433\} \implies$ **100.0% Normal**.

#### 8.2 Decision Tree Proof-of-Leakage
To empirically demonstrate the severity of this leakage, a shallow 4-level decision tree trained solely on `Unique_Destinations_1h` and `Unique_Ports_1h` achieved **95.94% overall multi-class accuracy**:

```text
|--- Unique_Destinations_1h <= 5.50  --> Class: Normal (100% Precision, 100% Recall)
|--- Unique_Destinations_1h >  5.50
|   |--- Unique_Destinations_1h <= 14.50
|   |   |--- Unique_Ports_1h <= 4.50  --> Class: Potential_Lateral_Movement
|   |   |--- Unique_Ports_1h >  4.50  --> Class: Anomaly
|   |--- Unique_Destinations_1h > 14.50 --> Class: Potential_Lateral_Movement
```

Adding `Destination_Port` brings classification accuracy to **99.98%**. If uncorrected, this would render any academic research or production deployment completely invalid.

---

### 9. Feature Engineering & Preprocessing Recommendations

To build a genuinely robust, generalizable Behavioral IDS, we must sanitize the feature set, neutralize data leakage, and engineer true domain-specific behavioral metrics.

#### 9.1 Features to REMOVE

| Feature | Justification for Removal |
| :--- | :--- |
| `Unique_Destinations_1h` | **Severe Leakage.** Synthetic label-injected artifact; uncorrelated with actual sliding window. |
| `Unique_Ports_1h` | **Severe Leakage.** Direct cutoff separator; uncorrelated with actual sliding window. |
| `Source_IP` (raw) | Overfitting risk. Models memorize specific IP strings rather than generalized behavior. |
| `Destination_IP` (raw) | Overfitting risk. Workstations .31–.60 are 100% lateral targets; raw IP acts as a target label proxy. |
| `Source_Port` | Zero discriminative signal. Pure uniform noise $U(1024, 65535)$ across all three classes. |
| `Timestamp` (raw string)| Not a stationary feature. Must be parsed into cyclic time or delta features. |
| `Total_Packets` | Redundant linear collinearity ($Fwd + Bwd$). Retain component features instead. |
| `Total_Bytes` | Redundant linear collinearity ($Length\_Fwd + Length\_Bwd$). Retain components instead. |

#### 9.2 Features to KEEP (Core Flow Metrics)

* `Flow_Duration` (Session persistence)
* `Total_Fwd_Packets` (Request volume)
* `Total_Bwd_Packets` (Response volume)
* `Total_Length_Fwd_Packets` (Outbound byte mass)
* `Total_Length_Bwd_Packets` (Inbound byte mass)
* `Flow_Bytes_per_s` (Throughput rate)
* `Flow_Packets_per_s` (Transmission frequency)
* `Protocol` (One-hot or binary encoded: TCP vs. UDP)

#### 9.3 Features to TRANSFORM

1. **Destination Port Grouping (Risk Tier Encoding):**
   * Instead of raw integers, map destination ports to behavioral service tiers:
     * `Remote_Admin_Port`: $\{22, 135, 139, 445, 3389, 5985\}$ (High Lateral Risk)
     * `Web_Standard_Port`: $\{80, 443, 8080\}$
     * `Directory_Auth_Port`: $\{389, 636, 53\}$
     * `Database_Port`: $\{1433\}$
     * `Legacy_Insecure_Port`: $\{21, 23, 9001\}$
2. **Log-Scaling of Skewed Volumetric Features:**
   * Apply $\log_{10}(1 + x)$ to `Flow_Bytes_per_s`, `Flow_Packets_per_s`, and `Flow_Duration` to stabilize variance and normalize extreme outliers.
3. **Directional & Ratio Feature Engineering:**
   * **Packet Asymmetry Ratio:** $\frac{Total\_Fwd\_Packets}{Total\_Bwd\_Packets + 1}$
   * **Byte Asymmetry Ratio:** $\frac{Total\_Length\_Fwd\_Packets - Total\_Length\_Bwd\_Packets}{Total\_Bytes + 1}$
   * **Average Forward Packet Size:** $\frac{Total\_Length\_Fwd\_Packets}{Total\_Fwd\_Packets}$
   * **Average Backward Packet Size:** $\frac{Total\_Length\_Bwd\_Packets}{Total\_Bwd\_Packets}$

#### 9.4 NEW Behavioral Features to Calculate Dynamically in Phase 2

To replace the artificial leakage features with authentic behavioral telemetry, we will compute dynamic temporal aggregates across actual sliding time windows:

1. **True Sliding-Window Fan-Out (`True_Dst_Count_Window`):**
   * Dynamically calculate the actual number of unique destination IPs contacted by the host over rolling 5-minute, 15-minute, and 1-hour windows.
2. **True Service Diversity (`True_Port_Count_Window`):**
   * Dynamically calculate the actual count of unique administrative ports probed by the host within rolling windows.
3. **East-West Peer Traffic Flag (`Is_Internal_Workstation_Traffic`):**
   * Boolean flag indicating whether the communication is workstation-to-workstation (East-West lateral movement indicator) versus workstation-to-infrastructure (North-South).
4. **Administrative Connection Burstiness (`Admin_Conn_Rate_15m`):**
   * Frequency of connection attempts targeting ports 445, 135, 5985, and 3389 per unit time.
5. **Cadence & Beaconing Regularity:**
   * Coefficient of variation (CV) of inter-arrival flow times per host pair $(Src, Dst)$ to detect automated attack scripts versus human operators.

---

### 10. Roadmap & Next Steps for Phase 2

Now that the dataset is completely analyzed and the failure modes are clearly understood, the project will transition into **Phase 2: Data Preprocessing, Feature Sanitization & Behavioral Pipeline Construction**.

```mermaid
graph TD
    A["Raw 10 Batches (100,000 Records)"] --> B["Phase 2: Data Sanitization & Cleaning"]
    B --> C["Drop Leakage Columns (Unique_Destinations_1h, Unique_Ports_1h)"]
    B --> D["Re-compute Ground-Truth Dynamic Sliding Windows"]
    B --> E["Port Risk-Tier & Subnet Role Feature Encoding"]
    C --> F["Feature Matrix X (Engineered Behavioral Features)"]
    D --> F
    E --> F
    F --> G["Phase 3: Baseline & Advanced ML Model Exploration"]
    G --> H["Supervised Classifiers: LightGBM / XGBoost / Random Forest"]
    G --> I["Unsupervised Anomaly Detectors: Isolation Forest / Autoencoders"]
    G --> J["Sequence / Graph Models: Graph Neural Networks for Lateral Movement"]
```

#### Immediate Execution Steps for Phase 2:
1. **Develop Preprocessing Pipeline Module (`src/data_preprocessing.py`):**
   * Strip artificial leakage features.
   * Implement log-transforms and ratio calculators.
   * Map ports into categorical service risk groups.
2. **Build Dynamic Behavioral Feature Extractor (`src/behavioral_extractor.py`):**
   * Implement real streaming/sliding-window state tracking per host.
   * Generate authentic fan-out, port diversity, and East-West flow indicators.
3. **Establish Rigorous Train/Validation/Test Partitioning:**
   * Split data to prevent batch-overlap contamination (e.g., train on sanitized subsets of Batches 1–8, validate on Batch 10 mixed traffic).
4. **Document Model Selection Criteria for Phase 3:**
   * Define evaluation metrics prioritizing **Precision and F1-Score on Potential_Lateral_Movement** (minimizing False Alarms on legitimate administrative traffic).

---
*Report generated by Antigravity AI Engineering Assistant.*
*Timestamp: September 18, 2026.*
