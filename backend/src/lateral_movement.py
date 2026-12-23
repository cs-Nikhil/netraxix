import pandas as pd
import numpy as np
import joblib
import sys
import os
import json

# Ensure we can import from src
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from src.baseline import HostBaseline, safe_mad_floor
from src.anomaly_detector import AnomalyDetector
from src.timestamp_utils import parse_timestamps

class LateralMovementDetector:
    # Common lateral movement / administrative pivoting ports
    LM_ADMIN_PORTS = {445, 135, 139, 3389, 5985, 5986, 22, 88}

    def __init__(self, baselines, lm_threshold=25.0):
        # Threshold 25.0 ensures NO single isolated heuristic rule (max 20.0 pts)
        # can trigger Potential Lateral Movement without corroborating evidence.
        self.baselines = baselines
        self.lm_threshold = lm_threshold

    def evaluate_event(self, event):
        source_ip = event['Source_IP']
        baseline = self.baselines.get(source_ip)

        reasons = []
        lm_score = 0.0

        if not baseline:
            return {"source_ip": source_ip, "is_lm": False, "score": 0.0, "reasons": ["No historical baseline available."]}

        # Score lateral-movement-specific behavior (requires corroborating multi-signal evidence):

        # 1. Multiple New Internal Destinations (East-West Pivot) — max 20 pts (below threshold 25 alone)
        new_dests = float(event.get('New_Destinations_15m', 0) or 0)
        internal_conns = float(event.get('Internal_Connection_Count_15m', 0) or 0)
        if new_dests >= 2 and internal_conns >= 2:
            lm_score += 20.0
            reasons.append(f"East-West Pivot: Contacted {int(new_dests)} new internal destinations simultaneously.")

        # 2. Administrative / Lateral Movement Ports (only flag unusual destination/port or elevated activity)
        dest_ip = event.get('Destination_IP')
        dest_port = event.get('Destination_Port')
        try:
            dest_port_int = int(dest_port) if pd.notnull(dest_port) else None
        except (ValueError, TypeError):
            dest_port_int = None
        normal_dsts = getattr(baseline, 'normal_destinations', set()) or set()
        normal_ports = getattr(baseline, 'normal_ports', set()) or set()
        dest_is_unusual = bool(dest_ip and normal_dsts and str(dest_ip) not in normal_dsts)
        port_is_unusual = bool(dest_port_int is not None and normal_ports and dest_port_int not in normal_ports)
        if dest_port_int in self.LM_ADMIN_PORTS and internal_conns >= 1 and (dest_is_unusual or port_is_unusual or (not normal_dsts and not normal_ports)):
            lm_score += 15.0
            reasons.append(f"Administrative pivoting vector: unusual internal communication targeting port {dest_port_int}.")

        # 3. Rapid Increase in Internal Connections (using safe MAD floor)
        baseline_internal = float(baseline.stats.get('Internal_Connection_Count_15m', {}).get('median', 0))
        raw_mad = float(baseline.stats.get('Internal_Connection_Count_15m', {}).get('mad', 1))
        baseline_mad = safe_mad_floor('Internal_Connection_Count_15m', baseline_internal, raw_mad)
        if internal_conns > (baseline_internal + (3 * baseline_mad)) and internal_conns > 10:
            lm_score += 15.0
            reasons.append(f"Rapid increase in internal connections ({int(internal_conns)} vs normal {int(baseline_internal)}).")

        # 4. High Destination Diversity (Scanning/Sweeping)
        diversity = float(event.get('Destination_Diversity_15m', 0) or 0)
        conn_count = float(event.get('Connection_Count_15m', 0) or 0)
        if diversity > 0.6 and conn_count > 5:
            lm_score += 15.0
            reasons.append(f"High destination diversity ratio ({diversity:.2f}), indicative of network sweeping.")

        # 5. Connection Bursts
        baseline_conn = float(baseline.stats.get('Connection_Count_15m', {}).get('median', 0))
        if conn_count > (max(baseline_conn, 1.0) * 5) and conn_count > 20:
            lm_score += 10.0
            reasons.append(f"Connection burst: {int(conn_count)} total connections (usually {int(baseline_conn)}).")

        # Flag as lateral movement only when multi-signal score reaches threshold
        is_lm = bool(lm_score >= self.lm_threshold)

        # Deduplicate reasons
        reasons = list(dict.fromkeys(reasons))

        return {
            "source_ip": source_ip,
            "is_lm": is_lm,
            "score": round(lm_score, 2),
            "reasons": reasons
        }

def build_baselines(df, train_fraction=0.3):
    baselines = {}
    df = df.copy()
    df['Timestamp'] = parse_timestamps(df['Timestamp'])
    df = df.dropna(subset=['Timestamp']).sort_values(by=['Source_IP', 'Timestamp'], kind='mergesort')
    grouped = df.groupby('Source_IP')

    for source_ip, group in grouped:
        if len(group) == 0:
            continue
        train_size = max(1, int(len(group) * train_fraction))
        df_train = group.iloc[:train_size]

        baseline = HostBaseline(source_ip)
        baseline.fit(df_train)
        baselines[source_ip] = baseline

    return baselines

def main():
    backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    processed_dir = os.path.join(backend_dir, "data", "processed")
    input_path = os.path.join(processed_dir, "engineered_dataset.csv")
    model_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "anomaly_detector.pkl")
    
    print("Loading engineered dataset...")
    df = pd.read_csv(input_path)
    df['Timestamp'] = pd.to_datetime(df['Timestamp'])
    
    print("Loading ML model and batch-predicting anomalies...")
    ml_model = joblib.load(model_path)
    # Batch predict ML anomalies to save time
    ml_preds = ml_model.predict(df)
    df['ml_is_anomaly'] = [p['is_anomaly'] for p in ml_preds]
    
    print("Rebuilding host baselines (First 30% of traffic)...")
    baselines = build_baselines(df, train_fraction=0.3)
    
    print("Initializing Lateral Movement Detector...")
    detector = LateralMovementDetector(baselines)
    
    # We will evaluate the test segment (last 70% of traffic)
    test_rows = []
    df_sorted = df.sort_values(by=['Source_IP', 'Timestamp'])
    grouped = df_sorted.groupby('Source_IP')
    for source_ip, group in grouped:
        if len(group) < 10:
            continue
        train_size = max(5, int(len(group) * 0.3))
        test_rows.append(group.iloc[train_size:])
        
    df_test = pd.concat(test_rows)
    print(f"Testing detector on {len(df_test)} held-out records...")
    
    results = {
        'Normal': {'Total': 0, 'Flagged_LM': 0},
        'Anomaly': {'Total': 0, 'Flagged_LM': 0},
        'Potential_Lateral_Movement': {'Total': 0, 'Flagged_LM': 0}
    }
    
    sample_output = None
    
    for _, row in df_test.iterrows():
        label = row['Label']
        if label not in results:
            label = 'Normal'
        results[label]['Total'] += 1
        
        eval_dict = detector.evaluate_event(row.to_dict())
        
        if eval_dict['is_lm']:
            results[label]['Flagged_LM'] += 1
            if label == 'Potential_Lateral_Movement' and sample_output is None:
                sample_output = eval_dict

    print("\n--- Detection Statistics ---")
    for category, stats in results.items():
        total = stats['Total']
        flagged = stats['Flagged_LM']
        rate = (flagged / total * 100) if total > 0 else 0
        print(f"[{category}] - Total: {total} | Flagged: {flagged} | Rate: {rate:.2f}%")

    if sample_output:
        print("\n--- Example Alert Output ---")
        print(f"Source: {sample_output['source_ip']}")
        print(f"Potential Lateral Movement: {sample_output['is_lm']}")
        print(f"Score: {sample_output['score']}")
        print("Reasons:")
        for r in sample_output['reasons']:
            print(f" * {r}")
            
    with open(os.path.join(processed_dir, "lm_sample.json"), "w") as f:
        json.dump(sample_output, f, indent=4)

if __name__ == "__main__":
    main()
