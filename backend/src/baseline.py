import pandas as pd
import numpy as np
import json
import os

try:
    from src.timestamp_utils import parse_timestamps
except ModuleNotFoundError:
    from timestamp_utils import parse_timestamps

BASELINE_METRICS = [
    'Connection_Count_15m',
    'Unique_Destinations_15m',
    'Unique_Ports_15m',
    'Internal_Connection_Count_15m',
    'Connection_Frequency_15m',
    'Average_Bytes_15m',
    'Average_Flow_Duration_15m',
]

COUNT_METRICS = {
    'Connection_Count_15m',
    'Unique_Destinations_15m',
    'Unique_Ports_15m',
    'Internal_Connection_Count_15m',
}


def safe_mad_floor(metric: str, median: float, raw_mad: float, values: np.ndarray | None = None) -> float:
    """Return a numerically safe, domain-scaled MAD floor when variance is zero or degenerate.

    Previously replacing zero MAD with `0.01` caused a single normal connection
    (e.g., Internal_Connection_Count_15m = 1 vs median 0) to produce a robust
    Z-score of `67.45`, capping out the deviation penalty on normal traffic.
    """
    mad = float(raw_mad) if np.isfinite(raw_mad) and raw_mad > 0 else 0.0
    iqr_scale = 0.0
    if values is not None and len(values) >= 4:
        q75, q25 = np.percentile(values, [75, 25])
        iqr_scale = float((q75 - q25) / 1.349)

    if metric in COUNT_METRICS:
        floor = 1.0
    elif metric == 'Connection_Frequency_15m':
        floor = 1.0 / 900.0
    elif metric == 'Average_Bytes_15m':
        floor = max(abs(float(median)) * 0.10, 512.0)
    elif metric == 'Average_Flow_Duration_15m':
        floor = max(abs(float(median)) * 0.10, 0.10)
    else:
        floor = max(abs(float(median)) * 0.10, 0.5)

    # Also protect legacy saved MongoDB baselines that stored the old 0.01 sentinel.
    if mad <= 0.01 and metric in COUNT_METRICS:
        return max(iqr_scale, floor)
    if metric == 'Connection_Frequency_15m' and mad <= 1e-4:
        return max(iqr_scale, floor)
    return max(mad, iqr_scale, floor)


class HostBaseline:
    MIN_HIGH_CONFIDENCE_OBS = 10
    MIN_LOW_CONFIDENCE_OBS = 5

    def __init__(self, source_ip):
        self.source_ip = source_ip
        # Sets for categorical behavioral baselines
        self.normal_destinations = set()
        self.normal_ports = set()

        # Dictionaries for continuous behavioral baselines (Median & safe MAD)
        self.stats = {}
        self.sample_count = 0
        self.confidence = "unavailable"

    def fit(self, df_train):
        """Learn normal behavior robustly from a baseline period."""
        n = len(df_train)
        self.sample_count = int(n)
        if n == 0:
            self.confidence = "unavailable"
            return

        if n < self.MIN_LOW_CONFIDENCE_OBS:
            self.confidence = "low"
        elif n < self.MIN_HIGH_CONFIDENCE_OBS:
            self.confidence = "medium"
        else:
            self.confidence = "high"

        # For sufficiently large baselines, require recurring destinations/ports (>=2 hits)
        # so isolated rare anomalies in the baseline window are not learned as normal.
        if 'Destination_IP' in df_train.columns:
            dst_counts = df_train['Destination_IP'].astype(str).value_counts()
            recurring_dsts = set(dst_counts[dst_counts >= 2].index.tolist()) if n >= 20 else set()
            self.normal_destinations = recurring_dsts or set(dst_counts.index.tolist())

        if 'Destination_Port' in df_train.columns:
            port_series = pd.to_numeric(df_train['Destination_Port'], errors='coerce').dropna().astype(int)
            port_counts = port_series.value_counts()
            recurring_ports = set(port_counts[port_counts >= 2].index.tolist()) if n >= 20 else set()
            self.normal_ports = recurring_ports or set(port_counts.index.tolist())

        for metric in BASELINE_METRICS:
            if metric in df_train.columns:
                vals = pd.to_numeric(df_train[metric], errors='coerce').dropna().to_numpy(dtype=np.float64)
                if len(vals) == 0:
                    continue
                median = float(np.median(vals))
                raw_mad = float(np.median(np.abs(vals - median)))
                mad = safe_mad_floor(metric, median, raw_mad, vals)
                self.stats[metric] = {
                    'median': median,
                    'mad': mad,
                }

    def evaluate(self, event):
        """Evaluate a single network event against the host's baseline with cold-start safety."""
        score = 0.0
        reasons = []

        # Cold-start dampening prevents small/unverified baselines from flagging normal hosts as high risk.
        if self.confidence == "low":
            novelty_weight = 0.5
        elif self.confidence == "medium":
            novelty_weight = 1.0
        else:
            novelty_weight = 2.0

        # 1. Categorical Checks (Novelty Detection)
        dest_ip = event.get('Destination_IP')
        if dest_ip and self.normal_destinations and str(dest_ip) not in self.normal_destinations:
            score += novelty_weight
            reasons.append(f"Destination {dest_ip} was never contacted during the baseline period.")

        dest_port = event.get('Destination_Port')
        try:
            dest_port_int = int(dest_port) if pd.notnull(dest_port) else None
        except (ValueError, TypeError):
            dest_port_int = None
        if dest_port_int is not None and self.normal_ports and dest_port_int not in self.normal_ports:
            score += novelty_weight
            reasons.append(f"Port {dest_port_int} is unusual for this host.")

        # 2. Continuous Checks (Robust Z-Score with safe MAD floor)
        for metric, stat in self.stats.items():
            val = event.get(metric)
            if val is not None and pd.notnull(val):
                median = float(stat['median'])
                effective_mad = safe_mad_floor(metric, median, float(stat['mad']))
                z_robust = (float(val) - median) / (effective_mad * 1.4826)

                if z_robust > 3.0:
                    deviation_weight = min(z_robust - 3.0, 5.0)
                    if self.confidence == "low":
                        deviation_weight *= 0.25
                    score += deviation_weight

                    if metric == 'Connection_Count_15m':
                        reasons.append(f"Connection count ({val}) is exceptionally high compared to normal ({median}).")
                    elif metric == 'Unique_Destinations_15m':
                        reasons.append(f"Fan-out behavior: contacting {val} unique destinations (normally {median}).")
                    elif metric == 'Internal_Connection_Count_15m':
                        reasons.append(f"High East-West lateral traffic: {val} internal connections (normally {median}).")
                    else:
                        reasons.append(f"{metric} ({float(val):.2f}) deviated significantly from baseline median ({median:.2f}).")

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
            'reasons': reasons,
        }


def build_and_evaluate(df, train_fraction=0.3):
    """Builds baselines using the chronologically first X% of each host's traffic."""
    baselines = {}
    evaluations = []

    df = df.copy()
    df['Timestamp'] = parse_timestamps(df['Timestamp'])
    df = df.dropna(subset=['Timestamp']).sort_values(by=['Source_IP', 'Timestamp'], kind='mergesort')

    grouped = df.groupby('Source_IP')

    print("Building baselines and evaluating events...")

    for source_ip, group in grouped:
        if len(group) < 10:
            continue

        train_size = max(5, int(len(group) * train_fraction))
        df_train = group.iloc[:train_size]
        df_test = group.iloc[train_size:]

        baseline = HostBaseline(source_ip)
        baseline.fit(df_train)
        baselines[source_ip] = baseline

        for _, row in df_test.iterrows():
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
    df['Timestamp'] = parse_timestamps(df['Timestamp'])

    baselines, results_df = build_and_evaluate(df, train_fraction=0.3)

    output_path = os.path.join(processed_dir, "baseline_evaluation_results.csv")
    results_df.to_csv(output_path, index=False)
    print(f"Evaluations saved to {output_path}.")

    high_anomalies = results_df[results_df['severity'] == 'HIGH']
    print(f"Found {len(high_anomalies)} HIGH severity deviations.")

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
