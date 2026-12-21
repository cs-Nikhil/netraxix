import os
import sys
import joblib
import pandas as pd
import json

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.database import Database
from preprocessing import load_batches, clean_data, transform_and_encode
from src.feature_engineering import generate_behavioral_features
from src.baseline import HostBaseline
from src.anomaly_detector import AnomalyDetector
from src.evaluation import chronological_host_split
from src.lateral_movement import LateralMovementDetector, build_baselines
from src.risk_scoring import RiskScorer
from src.alert_manager import AlertManager

ALERT_THRESHOLD = 25.0

def run_pipeline():
    print("Initializing Database...")
    db = Database()
    db.clear_all()
    
    print("Loading Raw Data...")
    backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    raw_dir = os.path.join(backend_dir, "data", "raw")
    df = load_batches(raw_dir)
    
    print("Phase 2: Cleaning Data...")
    df, _ = clean_data(df)
    df = transform_and_encode(df)
    
    print("Phase 3: Feature Engineering (This takes a moment)...")
    df = generate_behavioral_features(df)
    
    print("Phase 4: Building Baselines...")
    # Match the evaluation protocol: baselines learn from chronological TRAIN.
    baselines = build_baselines(df, train_fraction=0.6)
    
    # Optional: Save baseline info to DB (e.g. median stats for dashboard)
    baseline_docs = []
    for ip, baseline_obj in baselines.items():
        baseline_docs.append({
            "Source_IP": ip,
            "Normal_Destinations": list(baseline_obj.normal_destinations),
            "Normal_Ports": [int(p) for p in baseline_obj.normal_ports if pd.notnull(p)],
            "Stats": baseline_obj.stats
        })
    db.insert_baselines(baseline_docs)
    
    print("Phase 5: ML Anomaly Detection...")
    model_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "anomaly_detector.pkl")
    ml_model = AnomalyDetector.load(model_path)
    ml_preds = ml_model.predict(df)
    df['ml_is_anomaly'] = [p['is_anomaly'] for p in ml_preds]
    
    print("Phases 6 & 7: Lateral Movement Detection and Risk Scoring...")
    lm_detector = LateralMovementDetector(baselines)
    risk_scorer = RiskScorer()
    alert_manager = AlertManager()
    
    # Only the final chronological TEST partition is used for evaluation/alerts.
    
    events_to_insert = []
    
    df_sorted = df.sort_values(by=['Source_IP', 'Timestamp'])
    
    total_processed = 0
    print("Evaluating events and generating alerts...")
    
    # Optimization: Convert DF to dicts first
    records = df_sorted.assign(_original_index=df_sorted.index).to_dict('records')
    
    # We need to track the train/test boundary per IP to only alert on test
    split_indices = set(chronological_host_split(df)['test'].index)
    for row in records:
        source_ip = row['Source_IP']

        is_test_phase = row.get('_original_index', None) in split_indices
        
        if is_test_phase:
            # 1. LM Detection
            lm_eval = lm_detector.evaluate_event(row)
            
            # 2. Extract independent scores
            ml_anomaly = row.get('ml_is_anomaly', False)
            baseline_eval = baselines.get(source_ip).evaluate(row) if baselines.get(source_ip) else {"score": 0, "reasons": []}
            base_score = baseline_eval['score']
            pure_lm_score = lm_eval['score']
            
            # 3. Risk Scoring
            risk_score, risk_level = risk_scorer.calculate_risk(
                ml_is_anomaly=ml_anomaly,
                baseline_score=base_score,
                lm_score=pure_lm_score
            )
            
            row['Risk_Score'] = risk_score
            row['Risk_Level'] = risk_level
            
            # 4. Alert Generation
            if risk_score >= ALERT_THRESHOLD:
                reasons = list(dict.fromkeys(baseline_eval['reasons'] + lm_eval['reasons']))
                if ml_anomaly:
                    reasons.append("ML anomaly detector flagged structural aberration.")
                
                alert_manager.generate_alert(
                    event=row,
                    risk_score=risk_score,
                    risk_level=risk_level,
                    ml_score=ml_anomaly,
                    baseline_score=base_score,
                    lm_score=pure_lm_score,
                    reasons=reasons
                )
        
        # Clean up row for MongoDB insertion
        row['Timestamp'] = str(row['Timestamp'])
        row.pop('_original_index', None)
        # Drop excessive internal calculation columns for storage efficiency if needed, but keeping them is fine for the prototype
        events_to_insert.append(row)
        
        total_processed += 1
        if total_processed % 10000 == 0:
            print(f"Processed {total_processed} / {len(records)} events...")

    print("Writing to MongoDB...")
    # Write events in batches to avoid massive memory spikes
    batch_size = 10000
    for i in range(0, len(events_to_insert), batch_size):
        db.insert_events_bulk(events_to_insert[i:i+batch_size])
        
    db.insert_alerts_bulk(alert_manager.alerts)
    
    print(f"Pipeline Complete! Inserted {len(events_to_insert)} events and {len(alert_manager.alerts)} alerts.")

if __name__ == "__main__":
    run_pipeline()
