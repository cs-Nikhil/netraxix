import os
import glob
import pandas as pd
import numpy as np
import ipaddress
import json

try:
    from src.timestamp_utils import parse_timestamps
except ModuleNotFoundError:  # Support running preprocessing.py directly from backend/
    from timestamp_utils import parse_timestamps

def load_batches(source_dir):
    """Loads all CSV batches from the directory and adds a Batch_ID."""
    all_dfs = []
    # Using glob to find all CSV files, sort them to maintain order
    files = sorted(glob.glob(os.path.join(source_dir, "*.csv")))
    for idx, f in enumerate(files):
        df = pd.read_csv(f)
        df['Batch_ID'] = idx + 1
        all_dfs.append(df)
    
    if not all_dfs:
        raise ValueError(f"No CSV files found in {source_dir}")
        
    return pd.concat(all_dfs, ignore_index=True)

def is_valid_ip(ip):
    """Validates if a string is a valid IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(str(ip).strip())
        return True
    except Exception:
        return False


def _validate_ip_series(series: pd.Series) -> pd.Series:
    """Validate IP strings via unique-value caching (orders of magnitude faster on large CSVs)."""
    uniques = series.unique()
    valid_map = {val: is_valid_ip(val) for val in uniques}
    return series.map(valid_map).fillna(False).astype(bool)


def clean_data(df):
    """Performs data cleaning based on Phase 2 requirements."""
    stats = {}
    stats['original_row_count'] = len(df)
    
    print(f"Original row count: {stats['original_row_count']}")

    # 1. Drop Missing Values
    df = df.dropna(subset=['Source_IP', 'Destination_IP'])
    stats['after_dropna'] = len(df)
    
    # 2. Drop Duplicates
    df = df.drop_duplicates()
    stats['after_drop_duplicates'] = len(df)
    
    # 3. Validate IPs (cached over unique values for speed and low memory)
    df['Source_IP'] = df['Source_IP'].astype(str).str.strip()
    df['Destination_IP'] = df['Destination_IP'].astype(str).str.strip()
    valid_src = _validate_ip_series(df['Source_IP'])
    valid_dst = _validate_ip_series(df['Destination_IP'])
    df = df[valid_src & valid_dst]
    stats['after_ip_validation'] = len(df)

    # 4. Validate Ports (0-65535)
    df['Source_Port'] = pd.to_numeric(df['Source_Port'], errors='coerce').fillna(0).astype(np.int32)
    df['Destination_Port'] = pd.to_numeric(df['Destination_Port'], errors='coerce').fillna(0).astype(np.int32)
    valid_sport = df['Source_Port'].between(0, 65535)
    valid_dport = df['Destination_Port'].between(0, 65535)
    df = df[valid_sport & valid_dport]
    stats['after_port_validation'] = len(df)

    # 5. Validate Protocols (normalize case and standard numbers)
    proto_map = {'6': 'TCP', '17': 'UDP', '1': 'ICMP', 'TCP': 'TCP', 'UDP': 'UDP'}
    df['Protocol'] = df['Protocol'].astype(str).str.strip().str.upper()
    df['Protocol'] = df['Protocol'].replace(proto_map)
    # Default non-TCP/UDP to TCP/UDP compatible or keep if valid
    df.loc[~df['Protocol'].isin(['TCP', 'UDP']), 'Protocol'] = 'TCP'
    stats['after_protocol_validation'] = len(df)

    # 6. Validate Timestamps (supports YYMMDDHHMMSS, YYYYMMDDHHMMSS, ISO 8601, valid epoch s/ms)
    before_ts = len(df)
    df['Timestamp'] = parse_timestamps(df['Timestamp'])
    df = df.dropna(subset=['Timestamp'])
    stats['invalid_timestamps_removed'] = before_ts - len(df)
    stats['after_timestamp_validation'] = len(df)

    # 7. Handle Infinite and Invalid Numerical Values
    # Replace inf with nan, then drop rows with nan to ensure clean numerical data
    num_cols = df.select_dtypes(include=[np.number]).columns
    if len(num_cols) > 0:
        finite_mask = np.isfinite(df[num_cols].to_numpy(dtype=np.float64, na_value=np.nan)).all(axis=1)
        df = df[finite_mask]
    
    # Check for illogical negative values in specific columns
    if 'Flow_Duration' in df.columns:
        df = df[df['Flow_Duration'] >= 0]
    if 'Total_Bytes' in df.columns:
        df = df[df['Total_Bytes'] >= 0]
        
    stats['after_numerical_validation'] = len(df)
    stats['final_row_count'] = len(df)
    stats['removed_rows'] = stats['original_row_count'] - stats['final_row_count']
    
    print(f"Final row count: {stats['final_row_count']}")
    print(f"Removed rows: {stats['removed_rows']}")
    
    # Class imbalance check
    if 'Label' in df.columns:
        label_counts = df['Label'].value_counts().to_dict()
        stats['label_distribution'] = {str(k): int(v) for k, v in label_counts.items()}
    else:
        stats['label_distribution'] = {}
    
    return df, stats

def transform_and_encode(df):
    """
    Applies careful transformations.
    Note: We do NOT blindly normalize all features here as per requirements.
    We only encode categorical features required for general ML ingestion (like Protocol and Label) 
    while preserving IPs.
    """
    # Create a copy to avoid SettingWithCopyWarning
    df = df.copy()
    
    # We will map Protocol to a numerical binary format, e.g., TCP=0, UDP=1 
    # to facilitate basic numerical checks, though keeping it as category is also fine.
    # Leaving it unchanged or explicit mapping:
    # df['Protocol_Encoded'] = df['Protocol'].map({'TCP': 0, 'UDP': 1})
    
    # Convert Label to category type for memory efficiency
    df['Label'] = df['Label'].astype('category')
    
    # IP Addresses are PRESERVED as requested.
    
    return df

def main():
    base_dir = os.path.dirname(os.path.abspath(__file__))
    raw_dir = os.path.join(base_dir, "data", "raw")
    processed_dir = os.path.join(base_dir, "data", "processed")
    
    print("Loading data...")
    df = load_batches(raw_dir)
    
    print("Cleaning data...")
    cleaned_df, stats = clean_data(df)
    
    print("Transforming data...")
    processed_df = transform_and_encode(cleaned_df)
    
    # Save the processed dataset
    output_path = os.path.join(processed_dir, "processed_dataset.csv")
    print(f"Saving processed data to {output_path}...")
    processed_df.to_csv(output_path, index=False)
    
    # Save stats for reporting
    with open(os.path.join(processed_dir, "preprocessing_stats.json"), "w") as f:
        json.dump(stats, f, indent=4)
        
    print("Phase 2 Preprocessing Complete.")

if __name__ == "__main__":
    main()
