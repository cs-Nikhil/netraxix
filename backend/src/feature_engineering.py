import os
import pandas as pd
import numpy as np

import ipaddress

try:
    from src.timestamp_utils import parse_timestamps
except ModuleNotFoundError:
    from timestamp_utils import parse_timestamps

WINDOW_SECONDS = 900.0
WINDOW_NS = 15 * 60 * 1_000_000_000

ENGINEERED_FEATURE_COLUMNS = [
    'Connection_Count_15m', 'Unique_Destinations_15m', 'Unique_Ports_15m',
    'New_Destinations_15m', 'New_Ports_15m', 'Internal_Connection_Count_15m',
    'Connection_Frequency_15m', 'Average_Flow_Duration_15m', 'Average_Bytes_15m',
    'Average_Packets_15m', 'Bytes_per_Second_15m', 'Packets_per_Second_15m',
    'Destination_Diversity_15m', 'Port_Diversity_15m', 'Destination_Change_Rate_15m'
]


def identify_target_type(ip):
    """Classify private workstation/peer targets (1) vs external or core-infra targets (0).

    Public IPs always return 0. Within private RFC 1918 IPv4 space, last octets
    10-39 and 45-60 are treated as workstation/peer targets (1), while core
    infrastructure targets (e.g. .1 gateway, .2 DNS, .40-.44 servers) return 0.
    This matches the exact feature contract used to train `anomaly_detector.pkl`
    and avoids marking every routine internal server connection as lateral target traffic.
    """
    try:
        ip_obj = ipaddress.ip_address(str(ip).strip())
        if not ip_obj.is_private:
            return 0
        if ip_obj.version == 4:
            last_octet = int(str(ip_obj).split('.')[-1])
            return 1 if ((10 <= last_octet <= 39) or (45 <= last_octet <= 60)) else 0
        return 1
    except ValueError:
        return 0


def _map_target_type(series: pd.Series) -> np.ndarray:
    """Cache identify_target_type across unique destination IPs."""
    uniques = series.unique()
    lookup = {ip: identify_target_type(ip) for ip in uniques}
    return series.map(lookup).to_numpy(dtype=np.int8, na_value=0)


def is_off_hours(dt):
    if dt.hour < 8 or dt.hour >= 18:
        return 1
    return 0


def _fast_unique(x):
    if len(x) > 1000:
        return float(len(set(x[-1000:])))
    return float(len(set(x)))


def _compute_sliding_window_arrays(
    ts_ns: np.ndarray,
    dst_codes: np.ndarray,
    port_codes: np.ndarray,
    dst_first: np.ndarray,
    port_first: np.ndarray,
    is_internal: np.ndarray,
    flow_duration: np.ndarray,
    total_bytes: np.ndarray,
    total_packets: np.ndarray,
    window_ns: int = WINDOW_NS,
) -> dict[str, np.ndarray]:
    """Single-pass O(N) sliding window matching pandas `.rolling('15min', closed='right')`.

    For each row `right`, includes all preceding rows `j <= right` in the same
    group where `ts_ns[right] - ts_ns[j] < window_ns`. Uses incremental
    frequency dicts for exact unique destination/port counts and guards against
    floating-point cancellation drift on running sums.
    """
    n = len(ts_ns)
    conn_count = np.empty(n, dtype=np.float64)
    uniq_dst = np.empty(n, dtype=np.float64)
    uniq_port = np.empty(n, dtype=np.float64)
    new_dst_sum = np.empty(n, dtype=np.float64)
    new_port_sum = np.empty(n, dtype=np.float64)
    internal_sum = np.empty(n, dtype=np.float64)
    avg_dur = np.empty(n, dtype=np.float64)
    avg_bytes = np.empty(n, dtype=np.float64)
    avg_pkts = np.empty(n, dtype=np.float64)
    sum_bytes_arr = np.empty(n, dtype=np.float64)
    sum_pkts_arr = np.empty(n, dtype=np.float64)

    ts_list = ts_ns.tolist()
    dst_list = dst_codes.tolist()
    port_list = port_codes.tolist()
    dfirst_list = dst_first.tolist()
    pfirst_list = port_first.tolist()
    intl_list = is_internal.tolist()
    dur_list = flow_duration.tolist()
    bytes_list = total_bytes.tolist()
    pkts_list = total_packets.tolist()

    dst_freq: dict[int, int] = {}
    port_freq: dict[int, int] = {}

    left = 0
    s_new_dst = 0
    s_new_port = 0
    s_internal = 0
    s_dur = 0.0
    s_bytes = 0.0
    s_pkts = 0.0
    max_dur_seen = 0.0
    max_bytes_seen = 0.0
    max_pkts_seen = 0.0
    needs_dur_recompute = False
    needs_bytes_recompute = False
    needs_pkts_recompute = False

    for right in range(n):
        t_cur = ts_list[right]
        cutoff = t_cur - window_ns

        while left < right and ts_list[left] <= cutoff:
            old_dst = dst_list[left]
            c_d = dst_freq[old_dst]
            if c_d == 1:
                del dst_freq[old_dst]
            else:
                dst_freq[old_dst] = c_d - 1

            old_port = port_list[left]
            c_p = port_freq[old_port]
            if c_p == 1:
                del port_freq[old_port]
            else:
                port_freq[old_port] = c_p - 1

            s_new_dst -= dfirst_list[left]
            s_new_port -= pfirst_list[left]
            s_internal -= intl_list[left]

            old_dur = dur_list[left]
            old_b = bytes_list[left]
            old_pk = pkts_list[left]
            s_dur -= old_dur
            s_bytes -= old_b
            s_pkts -= old_pk

            if old_dur > 0.0 and old_dur >= max_dur_seen:
                needs_dur_recompute = True
            if old_b > 0.0 and old_b >= max_bytes_seen:
                needs_bytes_recompute = True
            if old_pk > 0.0 and old_pk >= max_pkts_seen:
                needs_pkts_recompute = True

            left += 1

        if left == right:
            s_dur = 0.0
            s_bytes = 0.0
            s_pkts = 0.0
            max_dur_seen = 0.0
            max_bytes_seen = 0.0
            max_pkts_seen = 0.0
            needs_dur_recompute = False
            needs_bytes_recompute = False
            needs_pkts_recompute = False

        cur_dst = dst_list[right]
        dst_freq[cur_dst] = dst_freq.get(cur_dst, 0) + 1
        cur_port = port_list[right]
        port_freq[cur_port] = port_freq.get(cur_port, 0) + 1

        s_new_dst += dfirst_list[right]
        s_new_port += pfirst_list[right]
        s_internal += intl_list[right]

        v_dur = dur_list[right]
        v_b = bytes_list[right]
        v_pk = pkts_list[right]

        if v_dur > max_dur_seen:
            max_dur_seen = v_dur
        if v_b > max_bytes_seen:
            max_bytes_seen = v_b
        if v_pk > max_pkts_seen:
            max_pkts_seen = v_pk

        s_dur += v_dur
        s_bytes += v_b
        s_pkts += v_pk

        if needs_dur_recompute and s_dur < max_dur_seen * 1e-6:
            s_dur = float(flow_duration[left:right + 1].sum())
            max_dur_seen = float(flow_duration[left:right + 1].max())
            needs_dur_recompute = False
        if needs_bytes_recompute and s_bytes < max_bytes_seen * 1e-6:
            s_bytes = float(total_bytes[left:right + 1].sum())
            max_bytes_seen = float(total_bytes[left:right + 1].max())
            needs_bytes_recompute = False
        if needs_pkts_recompute and s_pkts < max_pkts_seen * 1e-6:
            s_pkts = float(total_packets[left:right + 1].sum())
            max_pkts_seen = float(total_packets[left:right + 1].max())
            needs_pkts_recompute = False

        cnt = float(right - left + 1)
        conn_count[right] = cnt
        uniq_dst[right] = float(len(dst_freq))
        uniq_port[right] = float(len(port_freq))
        new_dst_sum[right] = float(s_new_dst)
        new_port_sum[right] = float(s_new_port)
        internal_sum[right] = float(s_internal)
        avg_dur[right] = s_dur / cnt
        avg_bytes[right] = s_bytes / cnt
        avg_pkts[right] = s_pkts / cnt
        sum_bytes_arr[right] = s_bytes
        sum_pkts_arr[right] = s_pkts

    conn_freq = conn_count / WINDOW_SECONDS
    bytes_per_s = sum_bytes_arr / WINDOW_SECONDS
    pkts_per_s = sum_pkts_arr / WINDOW_SECONDS
    dst_div = np.divide(uniq_dst, conn_count, out=np.zeros(n, dtype=np.float64), where=conn_count > 0)
    port_div = np.divide(uniq_port, conn_count, out=np.zeros(n, dtype=np.float64), where=conn_count > 0)
    dst_chg = np.divide(new_dst_sum, uniq_dst, out=np.zeros(n, dtype=np.float64), where=uniq_dst > 0)

    return {
        'Connection_Count_15m': conn_count,
        'Unique_Destinations_15m': uniq_dst,
        'Unique_Ports_15m': uniq_port,
        'New_Destinations_15m': new_dst_sum,
        'New_Ports_15m': new_port_sum,
        'Internal_Connection_Count_15m': internal_sum,
        'Connection_Frequency_15m': conn_freq,
        'Average_Flow_Duration_15m': avg_dur,
        'Average_Bytes_15m': avg_bytes,
        'Average_Packets_15m': avg_pkts,
        'Bytes_per_Second_15m': bytes_per_s,
        'Packets_per_Second_15m': pkts_per_s,
        'Destination_Diversity_15m': dst_div,
        'Port_Diversity_15m': port_div,
        'Destination_Change_Rate_15m': dst_chg,
    }


def _compute_first_seen_flags(values: np.ndarray, seen: set | None = None) -> np.ndarray:
    """Compute exact first-seen flags with optional cross-chunk `seen` set."""
    local_seen = seen if seen is not None else set()
    out = np.zeros(len(values), dtype=np.int8)
    for idx, val in enumerate(values):
        if val not in local_seen:
            local_seen.add(val)
            out[idx] = 1
    return out


def compute_host_features_chunk(
    chunk_df: pd.DataFrame,
    *,
    seen_dsts: set[str],
    seen_ports: set[int],
    prev_tail: pd.DataFrame | None = None,
    assume_sorted: bool = False,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Compute exact 15-minute rolling features for one chronological chunk of a single (Batch_ID, Source_IP).

    Carries forward:
    - `seen_dsts` and `seen_ports` so `New_Destinations_15m` / `New_Ports_15m` stay exact across chunks.
    - `prev_tail` containing the previous <=15 minutes of events so rolling windows stay exact across boundaries.

    Returns `(engineered_chunk, next_tail)`.
    """
    leaky_cols = ['Unique_Destinations_15m_tmp', 'Unique_Destinations_1h', 'Unique_Ports_1h']
    chunk = chunk_df.drop(columns=[c for c in leaky_cols if c in chunk_df.columns], errors='ignore')
    if len(chunk) == 0:
        return chunk.copy(), (prev_tail if prev_tail is not None else pd.DataFrame())
    if not assume_sorted:
        chunk = chunk.copy()
        chunk['Timestamp'] = parse_timestamps(chunk['Timestamp'])
        chunk = chunk.dropna(subset=['Timestamp'])
        chunk = chunk.sort_values(by='Timestamp', kind='mergesort').reset_index(drop=True)
    else:
        chunk = chunk.reset_index(drop=True)
        if not pd.api.types.is_datetime64_any_dtype(chunk['Timestamp']):
            chunk['Timestamp'] = parse_timestamps(chunk['Timestamp'])
            chunk = chunk.dropna(subset=['Timestamp']).reset_index(drop=True)
    if len(chunk) == 0:
        return chunk, (prev_tail if prev_tail is not None else pd.DataFrame())

    # Compute row-level flags for new rows only (prev_tail already has them)
    chunk_dst_vals = chunk['Destination_IP'].astype(str).to_numpy()
    chunk_port_vals = pd.to_numeric(chunk['Destination_Port'], errors='coerce').fillna(0).astype(np.int32).to_numpy()

    chunk_is_internal = _map_target_type(chunk['Destination_IP'])
    chunk_off_hours = ((chunk['Timestamp'].dt.hour < 8) | (chunk['Timestamp'].dt.hour >= 18)).to_numpy(dtype=np.int8)
    chunk_dst_first = _compute_first_seen_flags(chunk_dst_vals, seen_dsts)
    chunk_port_first = _compute_first_seen_flags(chunk_port_vals.tolist(), seen_ports)
    chunk_ts_ns = chunk['Timestamp'].to_numpy(dtype='datetime64[ns]').view('int64')
    chunk_dur = pd.to_numeric(chunk['Flow_Duration'], errors='coerce').fillna(0.0).to_numpy(dtype=np.float64)
    chunk_bytes = pd.to_numeric(chunk['Total_Bytes'], errors='coerce').fillna(0.0).to_numpy(dtype=np.float64)
    chunk_pkts = pd.to_numeric(chunk['Total_Packets'], errors='coerce').fillna(0.0).to_numpy(dtype=np.float64)

    chunk['Is_Workstation_Target'] = chunk_is_internal
    chunk['Off_Hours_Activity'] = chunk_off_hours

    tail_len = 0
    if prev_tail is not None and len(prev_tail) > 0:
        # Keep only previous records that can still fall inside the first row's 15-min window
        first_new_ts = int(chunk_ts_ns[0])
        tail_ts_ns = prev_tail['_ts_ns'].to_numpy(dtype=np.int64)
        keep_mask = tail_ts_ns > (first_new_ts - WINDOW_NS)
        if keep_mask.any():
            active_tail = prev_tail.loc[keep_mask]
            tail_len = len(active_tail)
            ts_ns = np.concatenate([active_tail['_ts_ns'].to_numpy(dtype=np.int64), chunk_ts_ns])
            dst_all = np.concatenate([active_tail['_dst_str'].to_numpy(), chunk_dst_vals])
            port_all = np.concatenate([active_tail['_port_int'].to_numpy(dtype=np.int32), chunk_port_vals])
            dst_first = np.concatenate([active_tail['_dst_first'].to_numpy(dtype=np.int8), chunk_dst_first])
            port_first = np.concatenate([active_tail['_port_first'].to_numpy(dtype=np.int8), chunk_port_first])
            is_internal = np.concatenate([active_tail['_is_internal'].to_numpy(dtype=np.int8), chunk_is_internal])
            flow_duration = np.concatenate([active_tail['_dur'].to_numpy(dtype=np.float64), chunk_dur])
            total_bytes = np.concatenate([active_tail['_bytes'].to_numpy(dtype=np.float64), chunk_bytes])
            total_packets = np.concatenate([active_tail['_pkts'].to_numpy(dtype=np.float64), chunk_pkts])
        else:
            ts_ns, dst_all, port_all = chunk_ts_ns, chunk_dst_vals, chunk_port_vals
            dst_first, port_first, is_internal = chunk_dst_first, chunk_port_first, chunk_is_internal
            flow_duration, total_bytes, total_packets = chunk_dur, chunk_bytes, chunk_pkts
    else:
        ts_ns, dst_all, port_all = chunk_ts_ns, chunk_dst_vals, chunk_port_vals
        dst_first, port_first, is_internal = chunk_dst_first, chunk_port_first, chunk_is_internal
        flow_duration, total_bytes, total_packets = chunk_dur, chunk_bytes, chunk_pkts

    # Encode destination IPs and ports locally as compact ints for fast dict counters
    dst_codes = pd.factorize(dst_all, sort=False)[0].astype(np.int32)
    port_codes = port_all.astype(np.int32)

    features = _compute_sliding_window_arrays(
        ts_ns=ts_ns,
        dst_codes=dst_codes,
        port_codes=port_codes,
        dst_first=dst_first,
        port_first=port_first,
        is_internal=is_internal,
        flow_duration=flow_duration,
        total_bytes=total_bytes,
        total_packets=total_packets,
    )

    for col in ENGINEERED_FEATURE_COLUMNS:
        chunk[col] = np.nan_to_num(features[col][tail_len:], nan=0.0)

    # Carry forward only the rows needed for the next chunk's opening 15-min window
    last_ts = int(ts_ns[-1])
    next_mask = ts_ns > (last_ts - WINDOW_NS)
    next_tail = pd.DataFrame({
        '_ts_ns': ts_ns[next_mask],
        '_dst_str': dst_all[next_mask],
        '_port_int': port_all[next_mask],
        '_dst_first': dst_first[next_mask],
        '_port_first': port_first[next_mask],
        '_is_internal': is_internal[next_mask],
        '_dur': flow_duration[next_mask],
        '_bytes': total_bytes[next_mask],
        '_pkts': total_packets[next_mask],
    })
    return chunk, next_tail


def generate_behavioral_features(df):
    """Generate exact 15-minute rolling behavioral features per (Batch_ID, Source_IP).

    Uses a single-pass O(N) sliding window instead of 11 pandas rolling passes
    and Python `.apply()` callbacks, eliminating the 512 MB OOM crash on 200k+
    rows while producing mathematically identical features.
    """
    leaky_cols = ['Unique_Destinations_1h', 'Unique_Ports_1h']
    work = df.drop(columns=[c for c in leaky_cols if c in df.columns], errors='ignore').copy()

    if 'Batch_ID' not in work.columns:
        work['Batch_ID'] = 1

    if not pd.api.types.is_datetime64_any_dtype(work['Timestamp']):
        work['Timestamp'] = parse_timestamps(work['Timestamp'])
        work = work.dropna(subset=['Timestamp'])

    work = work.sort_values(by=['Batch_ID', 'Source_IP', 'Timestamp'], kind='mergesort').reset_index(drop=True)
    n = len(work)
    if n == 0:
        work['Is_Workstation_Target'] = np.empty(0, dtype=np.int8)
        work['Off_Hours_Activity'] = np.empty(0, dtype=np.int8)
        for col in ENGINEERED_FEATURE_COLUMNS:
            work[col] = np.empty(0, dtype=np.float64)
        return work

    print("Pre-calculating row-level flags...")
    is_internal_all = _map_target_type(work['Destination_IP'])
    off_hours_all = ((work['Timestamp'].dt.hour < 8) | (work['Timestamp'].dt.hour >= 18)).to_numpy(dtype=np.int8)
    work['Is_Workstation_Target'] = is_internal_all
    work['Off_Hours_Activity'] = off_hours_all

    # Compact numeric encodings for exact O(1) rolling unique counts
    dst_codes_all = pd.factorize(work['Destination_IP'].astype(str), sort=False)[0].astype(np.int32)
    port_codes_all = pd.to_numeric(work['Destination_Port'], errors='coerce').fillna(0).astype(np.int32).to_numpy()
    ts_ns_all = work['Timestamp'].to_numpy(dtype='datetime64[ns]').view('int64')
    dur_all = pd.to_numeric(work['Flow_Duration'], errors='coerce').fillna(0.0).to_numpy(dtype=np.float64)
    bytes_all = pd.to_numeric(work['Total_Bytes'], errors='coerce').fillna(0.0).to_numpy(dtype=np.float64)
    pkts_all = pd.to_numeric(work['Total_Packets'], errors='coerce').fillna(0.0).to_numpy(dtype=np.float64)

    print("Identifying new behavioral patterns...")
    dst_first_all = (~work.duplicated(subset=['Batch_ID', 'Source_IP', 'Destination_IP'])).to_numpy(dtype=np.int8)
    port_first_all = (~work.duplicated(subset=['Batch_ID', 'Source_IP', 'Destination_Port'])).to_numpy(dtype=np.int8)

    print("Computing 15-minute rolling window features...")
    # Pre-allocate output columns once (no MultiIndex copies, minimal RAM)
    out_arrays = {col: np.zeros(n, dtype=np.float64) for col in ENGINEERED_FEATURE_COLUMNS}

    # Find contiguous group boundaries in the sorted dataframe
    batch_codes = pd.factorize(work['Batch_ID'], sort=False)[0]
    src_codes = pd.factorize(work['Source_IP'].astype(str), sort=False)[0]
    change_points = np.flatnonzero((batch_codes[1:] != batch_codes[:-1]) | (src_codes[1:] != src_codes[:-1])) + 1
    starts = np.concatenate(([0], change_points))
    ends = np.concatenate((change_points, [n]))

    for start, end in zip(starts.tolist(), ends.tolist()):
        group_feats = _compute_sliding_window_arrays(
            ts_ns=ts_ns_all[start:end],
            dst_codes=dst_codes_all[start:end],
            port_codes=port_codes_all[start:end],
            dst_first=dst_first_all[start:end],
            port_first=port_first_all[start:end],
            is_internal=is_internal_all[start:end],
            flow_duration=dur_all[start:end],
            total_bytes=bytes_all[start:end],
            total_packets=pkts_all[start:end],
        )
        for col in ENGINEERED_FEATURE_COLUMNS:
            out_arrays[col][start:end] = group_feats[col]

    for col in ENGINEERED_FEATURE_COLUMNS:
        work[col] = np.nan_to_num(out_arrays[col], nan=0.0)

    return work

def main():
    backend_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    processed_dir = os.path.join(backend_dir, "data", "processed")
    input_path = os.path.join(processed_dir, "processed_dataset.csv")
    output_path = os.path.join(processed_dir, "engineered_dataset.csv")
    
    print(f"Loading {input_path}...")
    df = pd.read_csv(input_path)
    
    original_cols = len(df.columns)
    
    print("Executing Behavioral Feature Engineering...")
    df_engineered = generate_behavioral_features(df)
    
    new_cols = len(df_engineered.columns)
    
    print(f"Original Columns: {original_cols}")
    print(f"Engineered Columns: {new_cols}")
    
    print(f"Saving engineered dataset to {output_path}...")
    df_engineered.to_csv(output_path, index=False)
    
    sample_cols = [
        'Source_IP', 'Timestamp', 'Connection_Count_15m', 'Unique_Destinations_15m',
        'New_Destinations_15m', 'Internal_Connection_Count_15m', 'Port_Diversity_15m', 'Label'
    ]
    df_engineered[sample_cols].head(10).to_csv(os.path.join(processed_dir, "engineered_sample.csv"), index=False)

    print("Phase 3 Complete.")

if __name__ == "__main__":
    main()
