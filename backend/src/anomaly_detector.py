import os
import pandas as pd
import numpy as np
from sklearn.ensemble import IsolationForest
import joblib
import json

try:
    from src.evaluation import chronological_host_split, evaluate_predictions as calculate_metrics, select_threshold, sweep_thresholds
except ModuleNotFoundError:  # Support: python src/anomaly_detector.py
    from evaluation import chronological_host_split, evaluate_predictions as calculate_metrics, select_threshold, sweep_thresholds

class AnomalyDetector:
    VERSION = "phase1-1"

    def __init__(self, contamination=0.01, random_state=42, n_estimators=100):
        # Isolation Forest is an unsupervised model. 
        # Contamination handles the expected proportion of outliers.
        # We use a small contamination during training since we train on mostly normal data.
        self.model = IsolationForest(
            n_estimators=n_estimators,
            max_samples='auto', 
            contamination=contamination, 
            random_state=random_state,
            n_jobs=-1
        )
        self.features = [
            'Connection_Count_15m', 
            'Unique_Destinations_15m', 
            'Unique_Ports_15m',
            'New_Destinations_15m', 
            'New_Ports_15m', 
            'Internal_Connection_Count_15m',
            'Average_Flow_Duration_15m', 
            'Average_Bytes_15m', 
            'Destination_Diversity_15m', 
            'Port_Diversity_15m'
        ]
        self.threshold = None
        self.config = {
            "contamination": contamination,
            "random_state": random_state,
            "n_estimators": n_estimators,
        }

    def fit(self, X):
        """Fit the Isolation Forest model on the provided features."""
        self.model.fit(X[self.features])
        return self

    def decision_function(self, X):
        return self.model.decision_function(X[self.features])

    def predict(self, X):
        """
        Predict anomalies. 
        Returns a list of dictionaries with score and boolean flag.
        """
        # decision_function: The anomaly score of the input samples.
        # Lower scores indicate higher abnormality.
        scores = self.decision_function(X)
        
        # predict: +1 for normal, -1 for anomaly
        if self.threshold is None:
            preds = self.model.predict(X[self.features])
        else:
            preds = np.where(scores <= self.threshold, -1, 1)
        
        results = []
        for i in range(len(preds)):
            results.append({
                "anomaly_score": float(scores[i]),
                # True if anomaly (-1), False if normal (1)
                "is_anomaly": bool(preds[i] == -1) 
            })
            
        return results

    def save(self, path):
        """Save a module-stable artifact with model contract and metadata."""
        joblib.dump({"artifact_type": "ids_anomaly_detector", "version": self.VERSION,
                     "model": self.model, "features": self.features,
                     "config": self.config, "threshold": self.threshold}, path)

    @classmethod
    def load(cls, path):
        artifact = joblib.load(path)
        if isinstance(artifact, cls):
            return artifact
        if not isinstance(artifact, dict) or "model" not in artifact:
            raise ValueError("Unsupported anomaly detector artifact")
        detector = cls(contamination=artifact.get("config", {}).get("contamination", 0.01),
                       random_state=artifact.get("config", {}).get("random_state", 42),
                       n_estimators=artifact.get("config", {}).get("n_estimators", 100))
        detector.model = artifact["model"]
        if artifact.get("features") != detector.features:
            raise ValueError("Artifact feature contract does not match detector")
        detector.threshold = artifact.get("threshold")
        return detector

def evaluate_predictions(y_true, predictions):
    """Calculate all required classification metrics."""
    return calculate_metrics(y_true, [p["anomaly_score"] for p in predictions], 0.0)

def main():
    backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    processed_dir = os.path.join(backend_dir, "data", "processed")
    input_path = os.path.join(processed_dir, "engineered_dataset.csv")
    print(f"Loading data from {input_path}...")
    df = pd.read_csv(input_path)
    
    # 1. Prepare target variable for EVALUATION ONLY
    # Map Normal -> 0, Anomaly & Lateral Movement -> 1
    df['Ground_Truth'] = np.where(df['Label'] == 'Normal', 0, 1)
    
    # 2. Chronological per-host train/validation/test split.
    splits = chronological_host_split(df)
    df_train, df_validation, df_test = splits['train'], splits['validation'], splits['test']
    
    # 3. Train primarily on NORMAL behavior
    # Filter the training set to only contain normal traffic (Label == 0)
    # This prevents the Isolation Forest from learning that attacks are "normal" due to high frequency
    df_train_normal = df_train[df_train['Ground_Truth'] == 0]
    
    print(f"Total Test Set size: {len(df_test)} rows.")
    print(f"Training Isolation Forest on {len(df_train_normal)} NORMAL-only rows...")
    
    # Initialize and train
    # Setting contamination very low (0.01) because the training set is theoretically pure normal traffic
    detector = AnomalyDetector(contamination=0.01, random_state=42, n_estimators=100)
    detector.fit(df_train_normal)

    # 4. Sweep and select using validation only. Test is untouched until now.
    validation_scores = detector.decision_function(df_validation)
    thresholds = np.linspace(float(validation_scores.min()), float(validation_scores.max()), 101)
    validation_table = sweep_thresholds(df_validation['Ground_Truth'], validation_scores, thresholds)
    detector.threshold = select_threshold(validation_table, max_fpr=0.05)
    validation_metrics = calculate_metrics(df_validation['Ground_Truth'], validation_scores, detector.threshold)

    # 5. One final test evaluation after threshold selection.
    test_scores = detector.decision_function(df_test)
    metrics = calculate_metrics(df_test['Ground_Truth'], test_scores, detector.threshold)
    metrics['validation_metrics'] = validation_metrics
    metrics['split_sizes'] = {name: int(len(part)) for name, part in splits.items()}
    
    print("\n--- Evaluation Results ---")
    print(json.dumps(metrics, indent=4))
    
    # 6. Save the model
    model_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "anomaly_detector.pkl")
    detector.save(model_path)
    print(f"\nModel saved to {model_path}")
    
    # Save metrics to a file for reporting
    with open(os.path.join(processed_dir, "ml_metrics.json"), "w") as f:
        json.dump(metrics, f, indent=4)
    validation_table.to_csv(os.path.join(processed_dir, "ml_threshold_sweep.csv"), index=False)

if __name__ == "__main__":
    main()
