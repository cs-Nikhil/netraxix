import pandas as pd
import numpy as np
import json
import os

class HostBaseline:
    def __init__(self, source_ip):
        self.source_ip = source_ip
        # Sets for categorical behavioral baselines
        self.normal_destinations = set()
        self.normal_ports = set()
        
        # Dictionaries for continuous behavioral baselines (Median & MAD)
        # Using Median/MAD instead of Mean/StdDev because they are robust to outliers (attacks)
        self.stats = {}

    def fit(self, df_train):
        """Learn normal behavior from a baseline period."""
        # Learn known destinations and ports
        self.normal_destinations = set(df_train['Destination_IP'].unique())
        self.normal_ports = set(df_train['Destination_Port'].unique())
        
        # Learn continuous distributions
        metrics = [
            'Connection_Count_15m', 
            'Unique_Destinations_15m', 
            'Unique_Ports_15m',
            'Internal_Connection_Count_15m',
            'Connection_Frequency_15m',
            'Average_Bytes_15m',
            'Average_Flow_Duration_15m'
        ]
        
        for metric in metrics:
            if metric in df_train.columns:
                median = df_train[metric].median()
                # Median Absolute Deviation (MAD)
                mad = np.median(np.abs(df_train[metric] - median))
                
                # If MAD is 0 (constant feature), use a small epsilon to prevent division by zero
                if mad == 0:
                    mad = 0.01 
                
                self.stats[metric] = {
                    'median': median,
                    'mad': mad
                }

    def evaluate(self, event):
        """
        Evaluate a single network event (a row) against the host's baseline.
        Returns a deviation score, severity, and explainable reasons.
        """
        score = 0.0
        reasons = []
        
        # 1. Categorical Checks (Novelty Detection)
        dest_ip = event.get('Destination_IP')
        if dest_ip and dest_ip not in self.normal_destinations:
            score += 2.0
            reasons.append(f"Destination {dest_ip} was never contacted during the baseline period.")
            
        dest_port = event.get('Destination_Port')
        if pd.notnull(dest_port) and dest_port not in self.normal_ports:
            score += 2.0
            reasons.append(f"Port {int(dest_port)} is unusual for this host.")
            
        # 2. Continuous Checks (Robust Z-Score)
        # A robust Z-score > 3 is a standard statistical anomaly threshold.
        for metric, stat in self.stats.items():
            val = event.get(metric)
            if pd.notnull(val):
                # Calculate Robust Z-score: (Value - Median) / (MAD * 1.4826) 
                # (1.4826 scales MAD to approximate standard deviation for normal distributions)
                z_robust = (val - stat['median']) / (stat['mad'] * 1.4826)
                
                if z_robust > 3.0:
                    deviation_weight = z_robust - 3.0
                    # Cap extreme spikes so one feature doesn't completely eclipse the others
                    deviation_weight = min(deviation_weight, 5.0) 
                    score += deviation_weight
                    
                    if metric == 'Connection_Count_15m':
                        reasons.append(f"Connection count ({val}) is exceptionally high compared to normal ({stat['median']}).")
                    elif metric == 'Unique_Destinations_15m':
                        reasons.append(f"Fan-out behavior: contacting {val} unique destinations (normally {stat['median']}).")
                    elif metric == 'Internal_Connection_Count_15m':
                        reasons.append(f"High East-West lateral traffic: {val} internal connections (normally {stat['median']}).")
                    else:
                        reasons.append(f"{metric} ({val:.2f}) deviated significantly from baseline median ({stat['median']:.2f}).")

        # 3. Classify Severity
        if score < 3.0:
            severity = "LOW"
        elif score < 7.0:
            severity = "MEDIUM"
        else:
            severity = "HIGH"
            
        return {
            'score': round(score, 2),
            'severity': severity,
            'reasons': reasons
        }

def build_and_evaluate(df, train_fraction=0.3):
    """
    Builds baselines using the chronologically first X% of each host's traffic.
    Then evaluates the remaining traffic.
    """
    baselines = {}
    evaluations = []
    
    # Sort chronologically
    df = df.sort_values(by=['Source_IP', 'Timestamp'])
    
    grouped = df.groupby('Source_IP')
    
    print("Building baselines and evaluating events...")
    
    for source_ip, group in grouped:
        # We need enough events to build a baseline
        if len(group) < 10:
            continue
            
        train_size = max(5, int(len(group) * train_fraction))
        df_train = group.iloc[:train_size]
        df_test = group.iloc[train_size:]
        
        # Fit baseline
        baseline = HostBaseline(source_ip)
        baseline.fit(df_train)
        baselines[source_ip] = baseline
        
        # Evaluate test set
        for idx, row in df_test.iterrows():
            eval_result = baseline.evaluate(row)
            eval_result['Timestamp'] = row['Timestamp']
            eval_result['Source_IP'] = source_ip
            eval_result['Destination_IP'] = row['Destination_IP']
            eval_result['Destination_Port'] = row['Destination_Port']
            eval_result['Label'] = row.get('Label', 'Unknown')
            evaluations.append(eval_result)
            
    return baselines, pd.DataFrame(evaluations)

def main():
    backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    processed_dir = os.path.join(backend_dir, "data", "processed")
    input_path = os.path.join(processed_dir, "engineered_dataset.csv")
    print(f"Loading engineered dataset from {input_path}...")
    df = pd.read_csv(input_path)
    
    # Convert Timestamp for proper sorting
    df['Timestamp'] = pd.to_datetime(df['Timestamp'])
    
    # Build baselines and score all test events
    baselines, results_df = build_and_evaluate(df, train_fraction=0.3)
    
    # Save results
    output_path = os.path.join(processed_dir, "baseline_evaluation_results.csv")
    results_df.to_csv(output_path, index=False)
    print(f"Evaluations saved to {output_path}.")
    
    # Extract some highly anomalous examples for the report
    high_anomalies = results_df[results_df['severity'] == 'HIGH']
    print(f"Found {len(high_anomalies)} HIGH severity deviations.")
    
    # Save a JSON sample of one normal and one high deviation for reporting
    normal_sample = results_df[results_df['severity'] == 'LOW'].iloc[0].to_dict()
    high_sample = results_df[results_df['severity'] == 'HIGH'].iloc[0].to_dict()
    
    report_samples = {
        "normal_example": normal_sample,
        "high_deviation_example": high_sample
    }
    
    with open(os.path.join(processed_dir, "baseline_samples.json"), "w") as f:
        json.dump(report_samples, f, indent=4, default=str)

if __name__ == "__main__":
    main()
