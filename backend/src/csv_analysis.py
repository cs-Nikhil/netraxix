"""Safe, memory-bounded, non-persistent analysis of uploaded network-flow CSVs.

Reuses the existing cleaning, behavioral feature engineering, Isolation Forest,
baseline, lateral movement, risk scoring, and alert modules without inserting
offline CSV rows into production MongoDB collections.

Designed for Render 512 MB instances and 200,000+ row uploads:
- Streams uploads directly to a temporary file on disk (no full-file RAM buffer).
- Cleans and deduplicates in 25,000-row chunks and partitions rows into hash
  shards by `(Batch_ID, Source_IP)` so every host's full timeline stays together.
- Computes 15-minute rolling windows via a single-pass O(N) sliding window and
  carries forward seen sets + previous 15-minute tail records across chunk
  boundaries so results remain exact for arbitrarily large hosts.
- Caches the trained Isolation Forest model once per process with `n_jobs=1`.
- Uses running scalar accumulators instead of storing 200,000 row/event dicts.
- Executes analyses asynchronously via `CsvJobManager` and deletes all temp
  files in `finally:` blocks on completion or failure.
"""

from __future__ import annotations

import csv
import gc
import hashlib
import ipaddress
import logging
import os
import re
import shutil
import tempfile
import threading
import time
import uuid
import zlib
from collections import Counter
from dataclasses import dataclass, field
from datetime import datetime, timezone
from io import BytesIO
from typing import Any, Callable

import numpy as np
import pandas as pd

from preprocessing import clean_data, transform_and_encode
from src.alert_manager import AlertManager
from src.anomaly_detector import AnomalyDetector
from src.baseline import HostBaseline, safe_mad_floor
from src.feature_engineering import (
    ENGINEERED_FEATURE_COLUMNS,
    compute_host_features_chunk,
    generate_behavioral_features,
)
from src.lateral_movement import LateralMovementDetector, build_baselines
from src.risk_scoring import RiskScorer
from src.timestamp_utils import parse_timestamps

logger = logging.getLogger("netraxis.csv_analysis")

MAX_UPLOAD_BYTES = int(os.getenv("IDS_MAX_CSV_UPLOAD_BYTES", str(100 * 1024 * 1024)))
MAX_ANALYSIS_ROWS = int(os.getenv("IDS_MAX_CSV_ROWS", "500000"))
READ_CHUNK_ROWS = max(1000, int(os.getenv("IDS_CSV_CHUNK_SIZE", "25000")))
HOST_CHUNK_ROWS = max(1000, int(os.getenv("IDS_CSV_HOST_CHUNK_SIZE", "25000")))
NUM_SHARDS = max(1, min(64, int(os.getenv("IDS_CSV_SHARDS", "32"))))
MAX_RETAINED_JOBS = max(1, int(os.getenv("IDS_CSV_MAX_JOBS", "5")))
JOB_TTL_SECONDS = max(60, int(os.getenv("IDS_CSV_JOB_TTL_SECONDS", "1800")))
MAX_UNIQUE_REASONS_PER_HOST = 500
ALERT_THRESHOLD = 25.0
SUPPORTED_MODES = {"historical", "file-only"}
RISK_LEVEL_ORDER = ("LOW", "MEDIUM", "HIGH", "CRITICAL")
RISK_LEVEL_RANK = {lvl: idx for idx, lvl in enumerate(RISK_LEVEL_ORDER)}

REQUIRED_COLUMNS = {
    "Timestamp", "Source_IP", "Destination_IP", "Source_Port",
    "Destination_Port", "Protocol", "Flow_Duration", "Total_Packets",
    "Total_Bytes",
}

CANONICAL_COLUMNS = [
    "Timestamp", "Source_IP", "Destination_IP", "Source_Port",
    "Destination_Port", "Protocol", "Flow_Duration", "Total_Packets",
    "Total_Bytes", "Batch_ID", "Label",
]

COLUMN_ALIASES: dict[str, list[str]] = {
    "Source_IP": [
        "source_ip", "src_ip", "sourceip", "srcip", "source_address", "src_addr",
        "source", "src", "ip_src", "source ip", "src ip", "source_host", "src_host"
    ],
    "Destination_IP": [
        "destination_ip", "dst_ip", "dest_ip", "destip", "dstip", "destination_address",
        "dst_addr", "dest_addr", "destination", "dst", "dest", "ip_dst", "destination ip",
        "dst ip", "dest ip", "target_ip", "destination_host", "dst_host"
    ],
    "Source_Port": [
        "source_port", "src_port", "sport", "srcport", "sourceport", "src_pt",
        "source port", "src port", "src_prt"
    ],
    "Destination_Port": [
        "destination_port", "dst_port", "dest_port", "dport", "destport", "dstport",
        "dst_pt", "destination port", "dst port", "target_port", "dst_prt"
    ],
    "Protocol": [
        "protocol", "proto", "proto_name", "protocol_name", "ip_proto", "transport_protocol"
    ],
    "Timestamp": [
        "timestamp", "time", "date", "datetime", "date_time", "event_timestamp",
        "ts", "flow_start", "start_time"
    ],
    "Flow_Duration": [
        "flow_duration", "duration", "flow duration", "flow_time", "duration_ms",
        "duration_s", "flow_duration_ms"
    ],
    "Total_Packets": [
        "total_packets", "packets", "packet_count", "pkts", "tot_pkts", "total packets",
        "total_packet_count", "tot_packets"
    ],
    "Total_Bytes": [
        "total_bytes", "bytes", "byte_count", "octets", "tot_bytes", "total bytes",
        "length", "total_length", "tot_len"
    ],
}

# Process-wide cached Isolation Forest artifact so uploads never reload repeatedly.
_DETECTOR_LOCK = threading.Lock()
_DETECTOR_CACHE: dict[str, tuple[float, AnomalyDetector]] = {}


class CsvAnalysisError(ValueError):
    """An expected, user-correctable upload or analysis error."""


class CsvArtifactError(RuntimeError):
    """The saved model artifact is not available or is incompatible."""


class CsvJobCancelled(RuntimeError):
    """Raised cooperatively when a running CSV analysis job is cancelled by its owner."""


def _resolve_model_path(model_path: str | None = None) -> str:
    return model_path or os.getenv("IDS_MODEL_PATH", os.path.join(os.path.dirname(__file__), "anomaly_detector.pkl"))


def get_cached_detector(model_path: str | None = None) -> AnomalyDetector:
    """Load and cache the trained Isolation Forest model once per worker process."""
    artifact = os.path.abspath(_resolve_model_path(model_path))
    if not os.path.exists(artifact):
        raise CsvArtifactError(
            "The saved Isolation Forest model artifact is unavailable. Run the model training phase before analyzing uploads."
        )
    try:
        mtime = os.path.getmtime(artifact)
        with _DETECTOR_LOCK:
            cached = _DETECTOR_CACHE.get(artifact)
            if cached is not None and cached[0] == mtime:
                return cached[1]
            detector = AnomalyDetector.load(artifact)
            _DETECTOR_CACHE[artifact] = (mtime, detector)
            return detector
    except CsvArtifactError:
        raise
    except Exception as exc:
        raise CsvArtifactError(
            f"The saved Isolation Forest model artifact could not be loaded for this schema: {exc}"
        ) from exc


def _normalize_frame_columns(frame: pd.DataFrame, *, chunk_offset: int = 0) -> pd.DataFrame:
    """Map column aliases to canonical names and auto-derive missing optional metrics."""
    raw_columns = {str(col).strip(): col for col in frame.columns}
    lower_raw = {k.lower(): v for k, v in raw_columns.items()}
    normalized_cols: dict[str, str] = {}

    for target_col, aliases in COLUMN_ALIASES.items():
        if target_col in raw_columns:
            normalized_cols[target_col] = raw_columns[target_col]
            continue
        if target_col.lower() in lower_raw:
            normalized_cols[target_col] = lower_raw[target_col.lower()]
            continue
        for alias in aliases:
            if alias in lower_raw:
                normalized_cols[target_col] = lower_raw[alias]
                break

    rename_dict = {orig: target for target, orig in normalized_cols.items()}
    frame = frame.rename(columns=rename_dict)

    # Auto-derive missing optional metrics when possible
    if "Total_Packets" not in frame.columns:
        fwd_p = next((col for col in frame.columns if "fwd_packet" in str(col).lower()), None)
        bwd_p = next((col for col in frame.columns if "bwd_packet" in str(col).lower()), None)
        if fwd_p and bwd_p:
            frame["Total_Packets"] = (
                pd.to_numeric(frame[fwd_p], errors="coerce").fillna(0)
                + pd.to_numeric(frame[bwd_p], errors="coerce").fillna(0)
            )
        else:
            frame["Total_Packets"] = 1

    if "Total_Bytes" not in frame.columns:
        fwd_b = next(
            (col for col in frame.columns if "fwd" in str(col).lower() and ("byte" in str(col).lower() or "length" in str(col).lower())),
            None,
        )
        bwd_b = next(
            (col for col in frame.columns if "bwd" in str(col).lower() and ("byte" in str(col).lower() or "length" in str(col).lower())),
            None,
        )
        if fwd_b and bwd_b:
            frame["Total_Bytes"] = (
                pd.to_numeric(frame[fwd_b], errors="coerce").fillna(0)
                + pd.to_numeric(frame[bwd_b], errors="coerce").fillna(0)
            )
        else:
            frame["Total_Bytes"] = 64

    if "Flow_Duration" not in frame.columns:
        frame["Flow_Duration"] = 0.0
    if "Source_Port" not in frame.columns:
        frame["Source_Port"] = 0
    if "Protocol" not in frame.columns:
        frame["Protocol"] = "TCP"
    if "Timestamp" not in frame.columns:
        start_ts = pd.Timestamp("2026-09-01 08:00:00") + pd.Timedelta(seconds=chunk_offset)
        frame["Timestamp"] = pd.date_range(start_ts, periods=len(frame), freq="1s")

    missing = sorted(REQUIRED_COLUMNS.difference(frame.columns))
    if missing:
        raise CsvAnalysisError(f"Missing required columns in CSV: {', '.join(missing)}")

    return frame


def validate_csv_bytes(filename: str | None, content: bytes) -> pd.DataFrame:
    """Validate the upload envelope and return a dataframe with canonical columns."""
    if not filename or not filename.lower().endswith(".csv"):
        raise CsvAnalysisError("Only .csv files are supported.")
    if not content or not content.strip():
        raise CsvAnalysisError("The uploaded CSV is empty.")
    if len(content) > MAX_UPLOAD_BYTES:
        raise CsvAnalysisError(f"The uploaded file exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit.")

    try:
        frame = pd.read_csv(BytesIO(content), low_memory=False)
    except UnicodeDecodeError as exc:
        raise CsvAnalysisError("The CSV must use UTF-8 encoding.") from exc
    except pd.errors.EmptyDataError as exc:
        raise CsvAnalysisError("The uploaded CSV has no header or records.") from exc
    except pd.errors.ParserError as exc:
        raise CsvAnalysisError("The CSV is malformed and could not be parsed.") from exc
    except Exception as exc:
        raise CsvAnalysisError("The uploaded file could not be read as CSV.") from exc

    if len(frame) == 0:
        raise CsvAnalysisError("The uploaded CSV contains no records.")
    if len(frame) > MAX_ANALYSIS_ROWS:
        raise CsvAnalysisError(f"The CSV contains {len(frame):,} rows; the limit is {MAX_ANALYSIS_ROWS:,} rows.")

    return _normalize_frame_columns(frame)


def validate_csv_file_envelope(filename: str | None, file_path: str) -> int:
    """Validate a streamed CSV file on disk and return its approximate data row count without loading it into RAM."""
    if not filename or not filename.lower().endswith(".csv"):
        raise CsvAnalysisError("Only .csv files are supported.")
    size = os.path.getsize(file_path)
    if size == 0:
        raise CsvAnalysisError("The uploaded CSV is empty.")
    if size > MAX_UPLOAD_BYTES:
        raise CsvAnalysisError(f"The uploaded file exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB limit.")

    try:
        header_df = pd.read_csv(file_path, nrows=5, low_memory=False)
    except UnicodeDecodeError as exc:
        raise CsvAnalysisError("The CSV must use UTF-8 encoding.") from exc
    except pd.errors.EmptyDataError as exc:
        raise CsvAnalysisError("The uploaded CSV has no header or records.") from exc
    except pd.errors.ParserError as exc:
        raise CsvAnalysisError("The CSV is malformed and could not be parsed.") from exc
    except Exception as exc:
        raise CsvAnalysisError("The uploaded file could not be read as CSV.") from exc

    if len(header_df.columns) == 0:
        raise CsvAnalysisError("The uploaded CSV has no header row.")
    if len(header_df) == 0:
        raise CsvAnalysisError("The uploaded CSV contains no records.")
    _normalize_frame_columns(header_df)

    # Stream raw bytes to count lines quickly with constant memory.
    newline_count = 0
    last_byte = b""
    with open(file_path, "rb") as fh:
        while True:
            buf = fh.read(1024 * 1024)
            if not buf:
                break
            newline_count += buf.count(b"\n")
            last_byte = buf[-1:]
    if last_byte and last_byte != b"\n":
        newline_count += 1
    data_rows = max(0, newline_count - 1)
    if data_rows == 0:
        raise CsvAnalysisError("The uploaded CSV contains no records.")
    if data_rows > MAX_ANALYSIS_ROWS:
        raise CsvAnalysisError(f"The CSV contains {data_rows:,} rows; the limit is {MAX_ANALYSIS_ROWS:,} rows.")
    return data_rows


def load_baselines(db: Any, source_ips: set[str]) -> dict[str, HostBaseline]:
    """Rehydrate saved HostBaseline objects without changing the database."""
    if not source_ips:
        return {}
    documents = db.baselines.find({"Source_IP": {"$in": list(source_ips)}}, {"_id": 0})
    result: dict[str, HostBaseline] = {}
    for document in documents:
        source_ip = document.get("Source_IP")
        if not source_ip:
            continue
        baseline = HostBaseline(source_ip)
        baseline.normal_destinations = set(document.get("Normal_Destinations", []))
        baseline.normal_ports = set(document.get("Normal_Ports", []))
        baseline.stats = document.get("Stats", {}) or {}
        baseline.confidence = "high" if (baseline.normal_destinations or baseline.stats) else "unavailable"
        result[source_ip] = baseline
    return result


def _safe_value(value: Any) -> Any:
    if isinstance(value, (pd.Timestamp, pd.Timedelta)):
        return str(value)
    if isinstance(value, (bool, np.bool_)):
        return bool(value)
    if isinstance(value, (int, np.integer)):
        return int(value)
    if isinstance(value, (float, np.floating)):
        if np.isnan(value) or np.isinf(value):
            return None
        return float(value)
    if isinstance(value, np.generic):
        return value.item()
    if value is None or isinstance(value, str):
        return value
    if pd.isna(value):
        return None
    if isinstance(value, dict):
        return {str(key): _safe_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_safe_value(item) for item in value]
    return str(value)


def _safe_record(row: dict[str, Any]) -> dict[str, Any]:
    return {str(key): _safe_value(value) for key, value in row.items()}


def _is_internal_cached(ip: str, cache: dict[str, bool]) -> bool:
    cached = cache.get(ip)
    if cached is not None:
        return cached
    try:
        val = ipaddress.ip_address(str(ip).strip()).is_private
    except ValueError:
        val = False
    cache[ip] = val
    return val


def _unique(values: list[Any]) -> list[Any]:
    return list(dict.fromkeys(values))


def _summarize_source_reasons(reasons: list[str]) -> list[str]:
    """Collapse repeated event-level explanations into analyst-readable groups."""
    destinations: list[str] = []
    ports: list[str] = []
    east_west: list[str] = []
    bytes_deviations: list[str] = []
    pivots: list[str] = []
    other: list[str] = []
    ml_detected = False

    for reason in reasons:
        destination = re.match(r"Destination (.+) was never contacted during the baseline period\.", reason)
        unusual_port = re.match(r"Port (\d+) is unusual for this host\.", reason)
        east_west_match = re.match(r"High East-West lateral traffic: ([\d.]+) internal connections \(normally ([\d.]+)\)\.", reason)
        bytes_match = re.match(r"Average_Bytes_15m \(([^)]+)\) deviated significantly from baseline median \(([^)]+)\)\.", reason)
        pivot = re.match(r"East-West Pivot: (.+)", reason)

        if destination:
            destinations.append(destination.group(1))
        elif unusual_port:
            ports.append(unusual_port.group(1))
        elif east_west_match:
            east_west.append(f"{east_west_match.group(1)} observed vs {east_west_match.group(2)} baseline")
        elif bytes_match:
            bytes_deviations.append(f"{bytes_match.group(1)} observed vs {bytes_match.group(2)} baseline")
        elif pivot:
            pivots.append(pivot.group(1).rstrip('.'))
        elif "ML anomaly" in reason or "structural" in reason:
            ml_detected = True
        else:
            other.append(reason)

    summary: list[str] = []
    if destinations:
        uniq_dests = _unique(destinations)
        destination_list = ", ".join(uniq_dests[:8])
        remaining = len(uniq_dests) - min(8, len(uniq_dests))
        suffix = f" (+{remaining} more)" if remaining else ""
        summary.append(f"New destinations ({len(uniq_dests)}): {destination_list}{suffix}.")
    if ports:
        summary.append(f"Unusual destination ports: {', '.join(sorted(set(ports), key=int))}.")
    if east_west:
        summary.append(f"Elevated East-West traffic: {', '.join(_unique(east_west)[:3])}.")
    if bytes_deviations:
        summary.append(f"Average byte volume deviated from baseline ({', '.join(_unique(bytes_deviations)[:3])}).")
    for pivot_text in _unique(pivots):
        summary.append(f"Lateral movement indicator: {pivot_text}.")
    if ml_detected:
        summary.append("ML anomaly detected: structural traffic pattern deviates from normal baseline.")
    summary.extend(_unique(other))
    return summary


def _shard_index(batch_id: Any, source_ip: str, num_shards: int = NUM_SHARDS) -> int:
    key = f"{batch_id}|{source_ip}".encode("utf-8", errors="replace")
    return zlib.crc32(key) % num_shards


def _row_digest(row_values: tuple[Any, ...]) -> bytes:
    """Compact 12-byte digest for cross-chunk exact deduplication (~15 MB for 200k rows)."""
    h = hashlib.blake2b(digest_size=12)
    h.update("\x1f".join("" if v is None else str(v) for v in row_values).encode("utf-8", errors="replace"))
    return h.digest()


class _AnalysisAccumulator:
    """Bounded-memory streaming aggregator producing the exact CsvAnalysisResponse contract."""

    def __init__(self, *, filename: str, mode: str, include_detail_data: bool) -> None:
        self.filename = filename
        self.mode = mode
        self.include_detail_data = include_detail_data

        self.risk_scorer = RiskScorer()
        self.alert_manager = AlertManager()
        self.internal_cache: dict[str, bool] = {}

        self.source_acc: dict[str, dict[str, Any]] = {}
        self.destination_acc: dict[str, dict[str, Any]] = {}
        self.edge_acc: dict[str, dict[str, Any]] = {}
        self.risk_counts: Counter[str] = Counter()
        self.port_counts: Counter[int] = Counter()
        self.timeline_buckets: dict[str, list[int]] = {}
        self.result_rows: list[dict[str, Any]] = []

        self.total_records = 0
        self.normal_records = 0
        self.anomaly_records = 0
        self.lm_records = 0
        self.unclassified = 0
        self.high_critical = 0
        self.removed_rows = 0
        self.ml_score_min: float | None = None
        self.ml_score_max: float | None = None
        self.ml_score_sum = 0.0
        self.source_ips: set[str] = set()
        self.host_baseline_sources: dict[str, str] = {}

        # Post-hoc ground-truth evaluation accumulators (Label is NEVER read during detection)
        self.eval_label_counts: Counter[str] = Counter()
        self.eval_ml_cm: dict[str, int] = {"TN": 0, "FP": 0, "FN": 0, "TP": 0}
        self.eval_alert_cm: dict[str, int] = {"TN": 0, "FP": 0, "FN": 0, "TP": 0}
        self.eval_per_class: dict[str, list[int]] = {}  # [count, ml_flag, lm_flag, alert_flag, high_crit]

    def ingest_chunk(
        self,
        engineered: pd.DataFrame,
        ml_scores: np.ndarray,
        ml_flags: np.ndarray,
        baselines: dict[str, HostBaseline],
        lm_detector: LateralMovementDetector,
        baseline_sources: dict[str, str],
    ) -> int:
        n = len(engineered)
        if n == 0:
            return 0

        self.host_baseline_sources.update(baseline_sources)

        col_names = list(engineered.columns)
        ts_arr = engineered["Timestamp"].astype(str).to_numpy()
        src_arr = engineered["Source_IP"].astype(str).to_numpy()
        dst_arr = engineered["Destination_IP"].astype(str).to_numpy()
        dport_arr = engineered["Destination_Port"].to_numpy()
        proto_arr = engineered["Protocol"].astype(str).to_numpy()
        # Label is read strictly AFTER all independent detection/scoring decisions below.
        label_arr = engineered["Label"].astype(str).to_numpy() if "Label" in engineered.columns else None

        # Pre-extract only the columns read by HostBaseline.evaluate & LateralMovementDetector.evaluate_event
        new_dest_arr = engineered["New_Destinations_15m"].to_numpy(dtype=np.float64, na_value=0.0)
        intl_arr = engineered["Internal_Connection_Count_15m"].to_numpy(dtype=np.float64, na_value=0.0)
        div_arr = engineered["Destination_Diversity_15m"].to_numpy(dtype=np.float64, na_value=0.0)
        conn_arr = engineered["Connection_Count_15m"].to_numpy(dtype=np.float64, na_value=0.0)
        uniq_dst_arr = engineered["Unique_Destinations_15m"].to_numpy(dtype=np.float64, na_value=0.0)
        uniq_port_arr = engineered["Unique_Ports_15m"].to_numpy(dtype=np.float64, na_value=0.0)
        conn_freq_arr = engineered["Connection_Frequency_15m"].to_numpy(dtype=np.float64, na_value=0.0)
        avg_bytes_arr = engineered["Average_Bytes_15m"].to_numpy(dtype=np.float64, na_value=0.0)
        avg_dur_arr = engineered["Average_Flow_Duration_15m"].to_numpy(dtype=np.float64, na_value=0.0)

        need_full_rows = self.include_detail_data and len(self.result_rows) < 5000
        full_matrix = engineered.to_numpy() if need_full_rows else None

        risk_scorer = self.risk_scorer
        alert_manager = self.alert_manager
        internal_cache = self.internal_cache
        source_acc = self.source_acc
        destination_acc = self.destination_acc
        edge_acc = self.edge_acc
        risk_counts = self.risk_counts
        port_counts = self.port_counts
        timeline_buckets = self.timeline_buckets

        for i in range(n):
            source_ip = src_arr[i]
            destination_ip = dst_arr[i]
            ts_str = ts_arr[i]
            dport_raw = dport_arr[i]
            proto = proto_arr[i] or "TCP"
            try:
                dport_int = int(dport_raw)
            except (ValueError, TypeError):
                dport_int = None

            self.source_ips.add(source_ip)
            baseline = baselines.get(source_ip)
            baseline_available = baseline is not None
            baseline_source = baseline_sources.get(source_ip, "unavailable") if baseline_available else "unavailable"
            baseline_confidence = getattr(baseline, "confidence", "high" if baseline_available else "unavailable") if baseline_available else "unavailable"

            event = {
                "Timestamp": ts_str,
                "Source_IP": source_ip,
                "Destination_IP": destination_ip,
                "Destination_Port": dport_int if dport_int is not None else dport_raw,
                "Protocol": proto,
                "Connection_Count_15m": float(conn_arr[i]),
                "Unique_Destinations_15m": float(uniq_dst_arr[i]),
                "Unique_Ports_15m": float(uniq_port_arr[i]),
                "New_Destinations_15m": float(new_dest_arr[i]),
                "Internal_Connection_Count_15m": float(intl_arr[i]),
                "Connection_Frequency_15m": float(conn_freq_arr[i]),
                "Average_Bytes_15m": float(avg_bytes_arr[i]),
                "Average_Flow_Duration_15m": float(avg_dur_arr[i]),
                "Destination_Diversity_15m": float(div_arr[i]),
            }

            baseline_eval = baseline.evaluate(event) if baseline else {"score": 0.0, "severity": "UNAVAILABLE", "reasons": []}
            lm_eval = lm_detector.evaluate_event(event)
            ml_score_val = float(ml_scores[i])
            ml_anomaly = bool(ml_flags[i])
            lm_is_flag = bool(lm_eval.get("is_lm", False))
            lm_score_val = float(lm_eval["score"])
            baseline_score_val = float(baseline_eval["score"])

            risk_score, risk_level = risk_scorer.calculate_risk(ml_anomaly, baseline_score_val, lm_score_val)
            risk_score_f = float(risk_score)
            risk_level_s = str(risk_level)
            risk_rank = RISK_LEVEL_RANK.get(risk_level_s, 0)

            reasons = list(baseline_eval.get("reasons", []))
            if lm_eval.get("reasons"):
                reasons.extend(lm_eval["reasons"])
            if ml_anomaly:
                reasons.append("ML anomaly detector flagged structural aberration.")
            reasons = _unique(reasons)

            is_suspicious = bool(risk_score_f >= ALERT_THRESHOLD or ml_anomaly or lm_is_flag)

            # Inline timeline aggregation (no 200k list)
            bucket = ts_str[:13] if len(ts_str) >= 13 else ts_str
            if bucket:
                tb = timeline_buckets.get(bucket)
                if tb is None:
                    tb = [0, 0, 0, 0]
                    timeline_buckets[bucket] = tb
                tb[0] += 1
                if ml_anomaly:
                    tb[1] += 1
                if lm_is_flag:
                    tb[2] += 1
                if risk_level_s in ("HIGH", "CRITICAL"):
                    tb[3] += 1

            if is_suspicious and len(alert_manager.alerts) < 500:
                alert_manager.generate_alert(
                    event=event,
                    risk_score=risk_score_f,
                    risk_level=risk_level_s,
                    ml_score=ml_anomaly,
                    baseline_score=baseline_score_val,
                    lm_score=lm_score_val,
                    reasons=list(reasons),
                )

            if self.include_detail_data and len(self.result_rows) < 5000 and full_matrix is not None:
                row_vals = full_matrix[i]
                enriched = {col_names[j]: _safe_value(row_vals[j]) for j in range(len(col_names))}
                enriched.update({
                    "record_number": int(self.total_records + i + 1),
                    "ml_anomaly_score": round(ml_score_val, 6),
                    "ml_is_anomaly": ml_anomaly,
                    "baseline_available": baseline_available,
                    "baseline_source": baseline_source,
                    "baseline_score": baseline_score_val,
                    "baseline_severity": str(baseline_eval["severity"]),
                    "is_lateral_movement": lm_is_flag,
                    "lateral_movement_score": lm_score_val,
                    "risk_score": risk_score_f,
                    "risk_level": risk_level_s,
                    "is_suspicious": is_suspicious,
                    "detection_reasons": list(reasons),
                })
                self.result_rows.append(enriched)

            risk_counts[risk_level_s] += 1
            if dport_int is not None:
                port_counts[dport_int] += 1

            if ml_anomaly:
                self.anomaly_records += 1
            if self.ml_score_min is None or ml_score_val < self.ml_score_min:
                self.ml_score_min = ml_score_val
            if self.ml_score_max is None or ml_score_val > self.ml_score_max:
                self.ml_score_max = ml_score_val
            self.ml_score_sum += ml_score_val
            if lm_is_flag:
                self.lm_records += 1
            if not baseline_available:
                self.unclassified += 1
            if risk_level_s in ("HIGH", "CRITICAL"):
                self.high_critical += 1
            if not ml_anomaly and not lm_is_flag and risk_score_f < ALERT_THRESHOLD:
                self.normal_records += 1

            # Post-hoc evaluation only (never influences any prediction or score above)
            if label_arr is not None:
                raw_lbl = label_arr[i].strip()
                if raw_lbl and raw_lbl.lower() not in ("unknown", "nan", "none"):
                    self.eval_label_counts[raw_lbl] += 1
                    is_true_threat = raw_lbl.lower() != "normal"
                    ml_key = ("TP" if ml_anomaly else "FN") if is_true_threat else ("FP" if ml_anomaly else "TN")
                    self.eval_ml_cm[ml_key] += 1
                    alert_key = ("TP" if is_suspicious else "FN") if is_true_threat else ("FP" if is_suspicious else "TN")
                    self.eval_alert_cm[alert_key] += 1
                    pc = self.eval_per_class.get(raw_lbl)
                    if pc is None:
                        pc = [0, 0, 0, 0, 0]
                        self.eval_per_class[raw_lbl] = pc
                    pc[0] += 1
                    if ml_anomaly:
                        pc[1] += 1
                    if lm_is_flag:
                        pc[2] += 1
                    if is_suspicious:
                        pc[3] += 1
                    if risk_level_s in ("HIGH", "CRITICAL"):
                        pc[4] += 1

            # Streaming source aggregation (no unbounded per-row lists)
            source = source_acc.get(source_ip)
            if source is None:
                source = {
                    "source_ip": source_ip,
                    "total_connections": 0,
                    "suspicious_connections": 0,
                    "destinations": set(),
                    "new_destinations": set(),
                    "ml_anomaly_count": 0,
                    "ml_min_anomaly_score": None,
                    "lateral_movement_score": 0.0,
                    "overall_risk_score": 0.0,
                    "max_risk_rank": 0,
                    "reason_set": set(),
                    "reason_order": [],
                    "baseline_available": baseline_available,
                    "baseline_source": baseline_source,
                    "baseline_confidence": baseline_confidence,
                }
                source_acc[source_ip] = source
            source["total_connections"] += 1
            if is_suspicious:
                source["suspicious_connections"] += 1
            source["destinations"].add(destination_ip)
            if ml_anomaly:
                source["ml_anomaly_count"] += 1
            if source["ml_min_anomaly_score"] is None or ml_score_val < source["ml_min_anomaly_score"]:
                source["ml_min_anomaly_score"] = ml_score_val
            if lm_score_val > source["lateral_movement_score"]:
                source["lateral_movement_score"] = lm_score_val
            if risk_score_f > source["overall_risk_score"]:
                source["overall_risk_score"] = risk_score_f
            if risk_rank > source["max_risk_rank"]:
                source["max_risk_rank"] = risk_rank
            if (is_suspicious or reasons) and len(source["reason_order"]) < MAX_UNIQUE_REASONS_PER_HOST:
                rset = source["reason_set"]
                rorder = source["reason_order"]
                for r in reasons:
                    if r not in rset:
                        rset.add(r)
                        rorder.append(r)
                        if len(rorder) >= MAX_UNIQUE_REASONS_PER_HOST:
                            break
            if baseline and destination_ip not in baseline.normal_destinations:
                source["new_destinations"].add(destination_ip)

            # Destination aggregation
            destination = destination_acc.get(destination_ip)
            if destination is None:
                destination = {
                    "destination_ip": destination_ip,
                    "connection_count": 0,
                    "suspicious_connections": 0,
                    "source_ips": set(),
                    "ports": set(),
                    "protocols": set(),
                    "internal": _is_internal_cached(destination_ip, internal_cache),
                }
                destination_acc[destination_ip] = destination
            destination["connection_count"] += 1
            if is_suspicious:
                destination["suspicious_connections"] += 1
            destination["source_ips"].add(source_ip)
            if dport_int is not None:
                destination["ports"].add(dport_int)
            destination["protocols"].add(proto)

            # Edge aggregation (running max risk, no per-row lists)
            edge_key = f"{source_ip}→{destination_ip}"
            edge = edge_acc.get(edge_key)
            if edge is None:
                edge = {
                    "source_ip": source_ip,
                    "destination_ip": destination_ip,
                    "connection_count": 0,
                    "suspicious_connections": 0,
                    "ports": set(),
                    "protocols": set(),
                    "max_risk_score": 0.0,
                    "max_risk_rank": 0,
                    "internal_destination": _is_internal_cached(destination_ip, internal_cache),
                }
                edge_acc[edge_key] = edge
            edge["connection_count"] += 1
            if is_suspicious:
                edge["suspicious_connections"] += 1
            if dport_int is not None:
                edge["ports"].add(dport_int)
            edge["protocols"].add(proto)
            if risk_score_f > edge["max_risk_score"]:
                edge["max_risk_score"] = risk_score_f
            if risk_rank > edge["max_risk_rank"]:
                edge["max_risk_rank"] = risk_rank

        self.total_records += n
        return n

    def finalize(self) -> dict[str, Any]:
        source_rows = []
        for item in self.source_acc.values():
            new_dests = sorted(item.pop("new_destinations"))
            reasons = _summarize_source_reasons(item.pop("reason_order"))
            item.pop("reason_set")
            max_rank = item.pop("max_risk_rank")
            min_ml = item.pop("ml_min_anomaly_score")
            source_rows.append({
                "source_ip": item["source_ip"],
                "total_connections": item["total_connections"],
                "suspicious_connections": item["suspicious_connections"],
                "unique_destination_ips": len(item["destinations"]),
                "new_destinations": new_dests,
                "new_destination_count": len(new_dests),
                "ml_anomaly_count": item["ml_anomaly_count"],
                "ml_min_anomaly_score": round(min_ml, 6) if min_ml is not None else None,
                "lateral_movement_score": item["lateral_movement_score"],
                "overall_risk_score": round(item["overall_risk_score"], 1),
                "risk_level": RISK_LEVEL_ORDER[max_rank],
                "detection_reasons": reasons,
                "baseline_available": item["baseline_available"],
                "baseline_source": item["baseline_source"],
                "baseline_confidence": item["baseline_confidence"],
            })
        source_rows.sort(
            key=lambda item: (item["overall_risk_score"], item["suspicious_connections"], item["total_connections"]),
            reverse=True,
        )

        destination_rows = [
            {
                "destination_ip": item["destination_ip"],
                "connection_count": item["connection_count"],
                "suspicious_connections": item["suspicious_connections"],
                "source_ips": sorted(item["source_ips"]),
                "ports": sorted(item["ports"]),
                "protocols": sorted(item["protocols"]),
                "internal": item["internal"],
            }
            for item in self.destination_acc.values()
        ]
        destination_rows.sort(key=lambda item: item["connection_count"], reverse=True)

        edge_rows = [
            {
                "source_ip": item["source_ip"],
                "destination_ip": item["destination_ip"],
                "connection_count": item["connection_count"],
                "suspicious_connections": item["suspicious_connections"],
                "ports": sorted(item["ports"]),
                "protocols": sorted(item["protocols"]),
                "max_risk_score": round(item["max_risk_score"], 1),
                "risk_level": RISK_LEVEL_ORDER[item.pop("max_risk_rank")],
                "internal_destination": item["internal_destination"],
            }
            for item in self.edge_acc.values()
        ]
        edge_rows.sort(key=lambda item: item["connection_count"], reverse=True)

        warnings: list[str] = []
        if self.removed_rows:
            warnings.append(
                f"{self.removed_rows:,} row(s) were removed by validation (invalid/missing values, IPs, ports, protocols, or timestamps)."
            )

        historical_hosts_found = sum(1 for src in self.host_baseline_sources.values() if src == "historical")
        derived_hosts_count = sum(1 for src in self.host_baseline_sources.values() if src == "file-derived")
        if self.mode == "historical":
            if derived_hosts_count > 0 and historical_hosts_found > 0:
                warnings.append(
                    f"Hybrid baselines active: {historical_hosts_found} host(s) matched historical profiles; "
                    f"{derived_hosts_count} new host(s) were dynamically baselined from uploaded traffic."
                )
            elif derived_hosts_count > 0 and historical_hosts_found == 0:
                warnings.append(
                    f"New data detected: {derived_hosts_count} new host(s) were dynamically baselined from the uploaded traffic."
                )
        else:
            warnings.append(
                f"File-only mode active: baselines for {len(self.source_ips)} host(s) were dynamically derived from uploaded traffic."
            )

        timeline_data = [
            {
                "timestamp": bucket,
                "total_records": counts[0],
                "anomaly_records": counts[1],
                "potential_lateral_movement_records": counts[2],
                "high_critical_alerts": counts[3],
            }
            for bucket, counts in sorted(self.timeline_buckets.items())
        ]

        def _metrics_from_cm(cm: dict[str, int]) -> dict[str, Any]:
            tn, fp, fn, tp = cm["TN"], cm["FP"], cm["FN"], cm["TP"]
            total_eval = tn + fp + fn + tp
            prec = tp / (tp + fp) if (tp + fp) else 0.0
            rec = tp / (tp + fn) if (tp + fn) else 0.0
            f1 = 2 * prec * rec / (prec + rec) if (prec + rec) else 0.0
            acc = (tp + tn) / total_eval if total_eval else 0.0
            fpr = fp / (fp + tn) if (fp + tn) else 0.0
            fnr = fn / (fn + tp) if (fn + tp) else 0.0
            return {
                "confusion_matrix": {"TN": tn, "FP": fp, "FN": fn, "TP": tp},
                "accuracy": round(acc, 4),
                "precision": round(prec, 4),
                "recall": round(rec, 4),
                "f1_score": round(f1, 4),
                "false_positive_rate": round(fpr, 4),
                "false_negative_rate": round(fnr, 4),
            }

        eval_total = sum(self.eval_label_counts.values())
        if eval_total > 0:
            per_class_rows = [
                {
                    "label": lbl,
                    "count": counts[0],
                    "ml_flagged_rate": round(counts[1] / counts[0], 4),
                    "lm_flagged_rate": round(counts[2] / counts[0], 4),
                    "alert_rate": round(counts[3] / counts[0], 4),
                    "high_critical_rate": round(counts[4] / counts[0], 4),
                    "normal_classified_rate": round((counts[0] - counts[3]) / counts[0], 4),
                }
                for lbl, counts in sorted(self.eval_per_class.items(), key=lambda kv: (-kv[1][0], kv[0]))
            ]
            ground_truth_evaluation: dict[str, Any] = {
                "available": True,
                "evaluated_rows": eval_total,
                "label_counts": dict(self.eval_label_counts),
                "ml_binary_metrics": _metrics_from_cm(self.eval_ml_cm),
                "combined_alert_metrics": _metrics_from_cm(self.eval_alert_cm),
                "per_class_rates": per_class_rows,
                "note": "Offline evaluation only: the CSV Label column was NOT used during feature engineering, Isolation Forest scoring, baseline evaluation, or lateral movement detection.",
            }
        else:
            ground_truth_evaluation = {
                "available": False,
                "evaluated_rows": 0,
                "label_counts": {},
                "ml_binary_metrics": None,
                "combined_alert_metrics": None,
                "per_class_rates": [],
                "note": "No ground-truth Label column values were present in this CSV.",
            }

        suspicious_sources = sum(1 for row in source_rows if row["suspicious_connections"] > 0)
        return {
            "analysis_id": str(uuid.uuid4()),
            "filename": os.path.basename(self.filename),
            "status": "completed",
            "mode": self.mode,
            "baseline_mode": (
                "hybrid"
                if (historical_hosts_found and derived_hosts_count)
                else ("historical" if historical_hosts_found else "file-derived")
            ),
            "summary": {
                "total_records": self.total_records,
                "normal_records": self.normal_records,
                "anomaly_records": self.anomaly_records,
                "potential_lateral_movement_records": self.lm_records,
                "high_critical_alerts": self.high_critical,
                "unique_source_ips": len(self.source_ips),
                "suspicious_source_ips": suspicious_sources,
                "unclassified_records": self.unclassified,
            },
            "classification_distribution": {
                "normal": self.normal_records,
                "anomaly": self.anomaly_records,
                "potential_lateral_movement": self.lm_records,
                "unclassified": self.unclassified,
            },
            "source_ip_analysis": source_rows,
            "destination_analysis": destination_rows[:100],
            "communication_edges": edge_rows[:500],
            "risk_distribution": {level: self.risk_counts.get(level, 0) for level in RISK_LEVEL_ORDER},
            "top_source_ips": [
                {"ip": row["source_ip"], "count": row["total_connections"], "suspicious_count": row["suspicious_connections"]}
                for row in source_rows[:10]
            ],
            "top_destination_ips": [
                {"ip": row["destination_ip"], "count": row["connection_count"]}
                for row in destination_rows[:15]
            ],
            "port_distribution": [
                {"port": port, "count": count}
                for port, count in self.port_counts.most_common(25)
            ],
            "timeline": timeline_data,
            "score_diagnostics": {
                "ml_min_score": round(self.ml_score_min, 6) if self.ml_score_min is not None else None,
                "ml_max_score": round(self.ml_score_max, 6) if self.ml_score_max is not None else None,
                "ml_mean_score": round(self.ml_score_sum / self.total_records, 6) if self.total_records else None,
                "ml_flagged_rate": round(self.anomaly_records / self.total_records, 6) if self.total_records else 0.0,
            },
            "ground_truth_evaluation": ground_truth_evaluation,
            "records": self.result_rows if self.include_detail_data else [],
            "alerts": self.alert_manager.alerts,
            "warnings": warnings,
        }


def analyze_dataframe(
    frame: pd.DataFrame,
    *,
    filename: str,
    mode: str,
    historical_baselines: dict[str, HostBaseline] | None = None,
    model_path: str | None = None,
    include_detail_data: bool = False,
) -> dict[str, Any]:
    """Run the detection engines synchronously over one in-memory dataframe (kept for unit tests & small callers)."""
    if mode not in SUPPORTED_MODES:
        raise CsvAnalysisError("Analysis mode must be 'historical' or 'file-only'.")

    working = frame.copy()
    if "Batch_ID" not in working.columns:
        working["Batch_ID"] = 1
    if "Label" not in working.columns:
        working["Label"] = "Unknown"

    try:
        cleaned, cleaning_stats = clean_data(working)
        if cleaned.empty:
            raise CsvAnalysisError(
                "No valid records remained after CSV validation. Check IPs, ports, protocols, timestamps, and numeric fields."
            )
        engineered = generate_behavioral_features(transform_and_encode(cleaned))
    except CsvAnalysisError:
        raise
    except KeyError as exc:
        raise CsvAnalysisError(f"The CSV is missing a detector input column: {exc.args[0]}") from exc
    except (ValueError, TypeError) as exc:
        raise CsvAnalysisError(f"The CSV could not be prepared for analysis: {exc}") from exc

    detector = get_cached_detector(model_path)
    try:
        ml_scores, ml_flags = detector.predict_arrays(engineered)
    except Exception as exc:
        raise CsvArtifactError(f"The saved Isolation Forest model artifact could not score this schema: {exc}") from exc

    source_ips = set(engineered["Source_IP"].astype(str).unique())
    baselines: dict[str, HostBaseline] = {}
    host_baseline_sources: dict[str, str] = {}

    if mode == "historical" and historical_baselines:
        for ip, bl in historical_baselines.items():
            baselines[ip] = bl
            host_baseline_sources[ip] = "historical"

    missing_ips = source_ips - set(baselines.keys())
    if missing_ips:
        derived_baselines = build_baselines(
            engineered[engineered["Source_IP"].astype(str).isin(missing_ips)],
            train_fraction=0.3,
        )
        for ip, bl in derived_baselines.items():
            baselines[ip] = bl
            host_baseline_sources[ip] = "file-derived"

    lm_detector = LateralMovementDetector(baselines)
    acc = _AnalysisAccumulator(filename=filename, mode=mode, include_detail_data=include_detail_data)
    acc.removed_rows = int(cleaning_stats.get("removed_rows", 0))
    acc.ingest_chunk(engineered, ml_scores, ml_flags, baselines, lm_detector, host_baseline_sources)
    return acc.finalize()


def _fit_host_baseline_chunked(host_df: pd.DataFrame, source_ip: str, train_fraction: float = 0.3) -> HostBaseline:
    """Fit a HostBaseline on the chronologically first `train_fraction` of a host's rows using bounded chunks."""
    total_rows = len(host_df)
    train_size = max(1, int(total_rows * train_fraction))
    if train_size <= HOST_CHUNK_ROWS:
        eng_train, _ = compute_host_features_chunk(
            host_df.iloc[:train_size],
            seen_dsts=set(),
            seen_ports=set(),
            prev_tail=None,
            assume_sorted=True,
        )
        baseline = HostBaseline(source_ip)
        baseline.fit(eng_train)
        return baseline

    # Mega-host (>25k training rows): keep only the 7 continuous baseline columns + dest/port in compact arrays
    seen_dsts: set[str] = set()
    seen_ports: set[int] = set()
    prev_tail: pd.DataFrame | None = None
    dst_counts: Counter[str] = Counter()
    port_counts: Counter[int] = Counter()
    metrics = [
        "Connection_Count_15m",
        "Unique_Destinations_15m",
        "Unique_Ports_15m",
        "Internal_Connection_Count_15m",
        "Connection_Frequency_15m",
        "Average_Bytes_15m",
        "Average_Flow_Duration_15m",
    ]
    metric_chunks: dict[str, list[np.ndarray]] = {m: [] for m in metrics}
    for start in range(0, train_size, HOST_CHUNK_ROWS):
        end = min(start + HOST_CHUNK_ROWS, train_size)
        eng_part, prev_tail = compute_host_features_chunk(
            host_df.iloc[start:end],
            seen_dsts=seen_dsts,
            seen_ports=seen_ports,
            prev_tail=prev_tail,
            assume_sorted=True,
        )
        dst_counts.update(eng_part["Destination_IP"].astype(str).tolist())
        port_counts.update(pd.to_numeric(eng_part["Destination_Port"], errors="coerce").dropna().astype(int).tolist())
        for m in metrics:
            metric_chunks[m].append(eng_part[m].to_numpy(dtype=np.float64))

    baseline = HostBaseline(source_ip)
    baseline.sample_count = int(train_size)
    baseline.confidence = "low" if train_size < 5 else ("medium" if train_size < 10 else "high")
    recurring_dsts = {ip for ip, cnt in dst_counts.items() if cnt >= 2} if train_size >= 20 else set()
    recurring_ports = {p for p, cnt in port_counts.items() if cnt >= 2} if train_size >= 20 else set()
    baseline.normal_destinations = recurring_dsts or set(dst_counts.keys())
    baseline.normal_ports = recurring_ports or set(port_counts.keys())
    for m in metrics:
        arr = np.concatenate(metric_chunks[m]) if metric_chunks[m] else np.zeros(0, dtype=np.float64)
        median = float(np.median(arr)) if len(arr) else 0.0
        raw_mad = float(np.median(np.abs(arr - median))) if len(arr) else 0.0
        mad = safe_mad_floor(m, median, raw_mad, arr)
        baseline.stats[m] = {"median": median, "mad": mad}
    return baseline


def analyze_csv_file_streaming(
    file_path: str,
    *,
    filename: str,
    mode: str,
    total_rows_hint: int | None = None,
    historical_baselines_loader: Callable[[set[str]], dict[str, HostBaseline]] | None = None,
    model_path: str | None = None,
    include_detail_data: bool = False,
    progress_callback: Callable[[str, int, int, float], None] | None = None,
    cancel_event: threading.Event | None = None,
) -> dict[str, Any]:
    """Stream a CSV file from disk in bounded memory with exact cross-chunk rolling windows.

    Phase 1 (0–30%): Read CSV in chunks, normalize columns, clean, deduplicate globally
    with 12-byte blake2b digests, and write canonical rows into `NUM_SHARDS` hash shards.
    Phase 2 (30–98%): Process each shard independently (sorted chronologically by
    `(Batch_ID, Source_IP, Timestamp)`), sub-chunking any single host > `HOST_CHUNK_ROWS`
    while carrying forward `seen_dsts`, `seen_ports`, and the previous 15-min tail window.
    """
    if mode not in SUPPORTED_MODES:
        raise CsvAnalysisError("Analysis mode must be 'historical' or 'file-only'.")

    def check_cancelled() -> None:
        if cancel_event is not None and cancel_event.is_set():
            raise CsvJobCancelled("Analysis job was cancelled.")

    def report(stage: str, processed: int, total: int, pct: float) -> None:
        if progress_callback:
            progress_callback(stage, processed, total, round(max(0.0, min(100.0, pct)), 1))

    est_total = max(1, int(total_rows_hint or 1))
    shard_dir = tempfile.mkdtemp(prefix="netraxis_shards_")

    try:
        # --- Phase 1: Chunked read, clean, cross-chunk dedup, shard partition ---
        report("Validating & partitioning CSV", 0, est_total, 2.0)
        shard_paths = [os.path.join(shard_dir, f"shard_{idx:02d}.csv") for idx in range(NUM_SHARDS)]
        shard_handles: dict[int, Any] = {}
        shard_writers: dict[int, csv.writer] = {}
        shard_counts = [0] * NUM_SHARDS
        seen_digests: set[bytes] = set()
        all_source_ips: set[str] = set()
        total_raw_rows = 0
        total_valid_rows = 0
        removed_rows = 0

        try:
            reader = pd.read_csv(file_path, chunksize=READ_CHUNK_ROWS, low_memory=False)
        except UnicodeDecodeError as exc:
            raise CsvAnalysisError("The CSV must use UTF-8 encoding.") from exc
        except pd.errors.EmptyDataError as exc:
            raise CsvAnalysisError("The uploaded CSV has no header or records.") from exc
        except pd.errors.ParserError as exc:
            raise CsvAnalysisError("The CSV is malformed and could not be parsed.") from exc
        except Exception as exc:
            raise CsvAnalysisError("The uploaded file could not be read as CSV.") from exc

        try:
            for chunk_raw in reader:
                check_cancelled()
                chunk_len = len(chunk_raw)
                if chunk_len == 0:
                    continue
                if total_raw_rows + chunk_len > MAX_ANALYSIS_ROWS:
                    raise CsvAnalysisError(
                        f"The CSV exceeds the maximum limit of {MAX_ANALYSIS_ROWS:,} rows."
                    )

                normalized = _normalize_frame_columns(chunk_raw, chunk_offset=total_raw_rows)
                total_raw_rows += chunk_len
                if "Batch_ID" not in normalized.columns:
                    normalized["Batch_ID"] = 1
                if "Label" not in normalized.columns:
                    normalized["Label"] = "Unknown"

                # Keep only canonical columns to slash disk/RAM for wide CSVs.
                normalized = normalized[CANONICAL_COLUMNS]

                cleaned, stats = clean_data(normalized)
                removed_rows += int(stats.get("removed_rows", 0))

                if len(cleaned) > 0:
                    # Exact cross-chunk deduplication via compact 12-byte digest
                    vals_matrix = cleaned[CANONICAL_COLUMNS].to_numpy()
                    keep_indices: list[int] = []
                    for r_idx in range(len(vals_matrix)):
                        digest = _row_digest(tuple(vals_matrix[r_idx]))
                        if digest in seen_digests:
                            removed_rows += 1
                            continue
                        seen_digests.add(digest)
                        keep_indices.append(r_idx)

                    if keep_indices:
                        batch_col = vals_matrix[:, 9]
                        src_col = vals_matrix[:, 1]
                        for r_idx in keep_indices:
                            row_vals = vals_matrix[r_idx]
                            src_str = str(src_col[r_idx])
                            all_source_ips.add(src_str)
                            s_idx = _shard_index(batch_col[r_idx], src_str)
                            writer = shard_writers.get(s_idx)
                            if writer is None:
                                fh = open(shard_paths[s_idx], "w", newline="", encoding="utf-8")
                                shard_handles[s_idx] = fh
                                writer = csv.writer(fh)
                                writer.writerow(CANONICAL_COLUMNS)
                                shard_writers[s_idx] = writer
                            writer.writerow(row_vals.tolist())
                            shard_counts[s_idx] += 1
                        total_valid_rows += len(keep_indices)

                del chunk_raw, normalized, cleaned
                pct = 2.0 + 28.0 * min(1.0, total_raw_rows / max(est_total, total_raw_rows))
                report("Validating & partitioning CSV", total_raw_rows, max(est_total, total_raw_rows), pct)
        finally:
            for fh in shard_handles.values():
                try:
                    fh.close()
                except Exception:
                    pass
            shard_handles.clear()
            shard_writers.clear()

        # Free cross-chunk dedup digest set before ML/scoring phase!
        seen_digests.clear()
        del seen_digests
        gc.collect()

        if total_valid_rows == 0:
            raise CsvAnalysisError(
                "No valid records remained after CSV validation. Check IPs, ports, protocols, timestamps, and numeric fields."
            )

        # --- Phase 2: Load cached model & read-only historical baselines ---
        report("Loading detection model & baselines", 0, total_valid_rows, 31.0)
        detector = get_cached_detector(model_path)

        historical_baselines: dict[str, HostBaseline] = {}
        if mode == "historical" and historical_baselines_loader and all_source_ips:
            historical_baselines = historical_baselines_loader(all_source_ips)

        acc = _AnalysisAccumulator(filename=filename, mode=mode, include_detail_data=include_detail_data)
        acc.removed_rows = removed_rows

        # --- Phase 3: Process each shard independently in chronological order ---
        processed_valid = 0
        for s_idx, s_count in enumerate(shard_counts):
            check_cancelled()
            if s_count == 0:
                continue
            s_path = shard_paths[s_idx]
            try:
                shard_df = pd.read_csv(s_path, low_memory=False)
                shard_df["Timestamp"] = parse_timestamps(shard_df["Timestamp"])
                shard_df = shard_df.dropna(subset=["Timestamp"])
                shard_df = transform_and_encode(shard_df)
                shard_df = shard_df.sort_values(
                    by=["Batch_ID", "Source_IP", "Timestamp"],
                    kind="mergesort",
                ).reset_index(drop=True)

                # Identify contiguous (Batch_ID, Source_IP) host slices inside this shard
                batch_codes = pd.factorize(shard_df["Batch_ID"], sort=False)[0]
                src_codes = pd.factorize(shard_df["Source_IP"].astype(str), sort=False)[0]
                n_shard = len(shard_df)
                if n_shard > 0:
                    cps = np.flatnonzero((batch_codes[1:] != batch_codes[:-1]) | (src_codes[1:] != src_codes[:-1])) + 1
                    starts = np.concatenate(([0], cps))
                    ends = np.concatenate((cps, [n_shard]))

                    for start, end in zip(starts.tolist(), ends.tolist()):
                        host_df = shard_df.iloc[start:end]
                        source_ip = str(host_df["Source_IP"].iloc[0])

                        if mode == "historical" and source_ip in historical_baselines:
                            baseline = historical_baselines[source_ip]
                            baseline_src = "historical"
                        else:
                            baseline = _fit_host_baseline_chunked(host_df, source_ip, train_fraction=0.3)
                            baseline_src = "file-derived"

                        host_baselines = {source_ip: baseline}
                        host_baseline_sources = {source_ip: baseline_src}
                        lm_detector = LateralMovementDetector(host_baselines)

                        seen_dsts: set[str] = set()
                        seen_ports: set[int] = set()
                        prev_tail: pd.DataFrame | None = None

                        host_len = len(host_df)
                        for h_start in range(0, host_len, HOST_CHUNK_ROWS):
                            check_cancelled()
                            h_end = min(h_start + HOST_CHUNK_ROWS, host_len)
                            eng_chunk, prev_tail = compute_host_features_chunk(
                                host_df.iloc[h_start:h_end],
                                seen_dsts=seen_dsts,
                                seen_ports=seen_ports,
                                prev_tail=prev_tail,
                                assume_sorted=True,
                            )
                            ml_scores, ml_flags = detector.predict_arrays(eng_chunk)
                            ingested = acc.ingest_chunk(
                                eng_chunk,
                                ml_scores,
                                ml_flags,
                                host_baselines,
                                lm_detector,
                                host_baseline_sources,
                            )
                            processed_valid += ingested
                            pct = 32.0 + 66.0 * (processed_valid / total_valid_rows)
                            report(
                                "Engineering 15-min windows & scoring",
                                processed_valid,
                                total_valid_rows,
                                pct,
                            )
                            del eng_chunk, ml_scores, ml_flags

                        del seen_dsts, seen_ports, prev_tail, host_df

                del shard_df
            finally:
                try:
                    os.remove(s_path)
                except OSError:
                    pass
            gc.collect()

        report("Finalizing report", total_valid_rows, total_valid_rows, 99.0)
        result = acc.finalize()
        report("Completed", total_valid_rows, total_valid_rows, 100.0)
        return result
    finally:
        shutil.rmtree(shard_dir, ignore_errors=True)


# --- Background Job Manager (single-worker semaphore for Render 512 MB safety) ---

def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


@dataclass
class CsvJobRecord:
    job_id: str
    owner_user_id: str
    filename: str
    mode: str
    include_records: bool
    status: str = "queued"
    stage: str = "Queued"
    progress_pct: float = 0.0
    processed_rows: int = 0
    total_rows: int = 0
    error: str | None = None
    error_code: int | None = None
    created_at: str = field(default_factory=_utcnow_iso)
    updated_at: str = field(default_factory=_utcnow_iso)
    completed_at: str | None = None
    finished_monotonic: float | None = None
    result: dict[str, Any] | None = None
    cancel_event: threading.Event = field(default_factory=threading.Event)

    def to_status_dict(self) -> dict[str, Any]:
        return {
            "job_id": self.job_id,
            "filename": self.filename,
            "mode": self.mode,
            "status": self.status,
            "stage": self.stage,
            "progress_pct": self.progress_pct,
            "processed_rows": self.processed_rows,
            "total_rows": self.total_rows,
            "error": self.error,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "completed_at": self.completed_at,
        }


class CsvJobManager:
    """In-memory background job runner with bounded concurrency, TTL eviction, and temp cleanup."""

    def __init__(self, *, max_retained: int = MAX_RETAINED_JOBS, ttl_seconds: int = JOB_TTL_SECONDS) -> None:
        self._lock = threading.Lock()
        self._worker_semaphore = threading.Semaphore(1)
        self._jobs: dict[str, CsvJobRecord] = {}
        self._max_retained = max_retained
        self._ttl_seconds = ttl_seconds

    def _prune_locked(self) -> None:
        now_m = time.monotonic()
        expired = [
            jid
            for jid, rec in self._jobs.items()
            if rec.finished_monotonic is not None and (now_m - rec.finished_monotonic) > self._ttl_seconds
        ]
        for jid in expired:
            del self._jobs[jid]

        finished = sorted(
            (rec for rec in self._jobs.values() if rec.finished_monotonic is not None),
            key=lambda r: r.finished_monotonic or 0.0,
        )
        while len(finished) > self._max_retained:
            oldest = finished.pop(0)
            self._jobs.pop(oldest.job_id, None)

    def submit(
        self,
        *,
        owner_user_id: str,
        filename: str,
        mode: str,
        include_records: bool,
        upload_path: str,
        upload_dir: str,
        total_rows: int,
        db: Any,
        model_path: str | None = None,
    ) -> dict[str, Any]:
        job_id = str(uuid.uuid4())
        record = CsvJobRecord(
            job_id=job_id,
            owner_user_id=owner_user_id,
            filename=os.path.basename(filename),
            mode=mode,
            include_records=include_records,
            total_rows=total_rows,
        )
        with self._lock:
            self._prune_locked()
            self._jobs[job_id] = record
            snapshot = record.to_status_dict()

        thread = threading.Thread(
            target=self._run_job,
            args=(record, upload_path, upload_dir, total_rows, db, model_path),
            name=f"netraxis-csv-{job_id[:8]}",
            daemon=True,
        )
        thread.start()
        return snapshot

    def _update(
        self,
        record: CsvJobRecord,
        *,
        status: str | None = None,
        stage: str | None = None,
        processed_rows: int | None = None,
        total_rows: int | None = None,
        progress_pct: float | None = None,
        error: str | None = None,
        error_code: int | None = None,
        result: dict[str, Any] | None = None,
    ) -> None:
        with self._lock:
            if status is not None:
                record.status = status
            if stage is not None:
                record.stage = stage
            if processed_rows is not None:
                record.processed_rows = int(processed_rows)
            if total_rows is not None:
                record.total_rows = int(total_rows)
            if progress_pct is not None:
                record.progress_pct = round(max(0.0, min(100.0, float(progress_pct))), 1)
            if error is not None:
                record.error = error
            if error_code is not None:
                record.error_code = error_code
            if result is not None:
                record.result = result
            record.updated_at = _utcnow_iso()
            if record.status in ("completed", "failed", "cancelled"):
                record.completed_at = record.updated_at
                record.finished_monotonic = time.monotonic()
                self._prune_locked()

    def _run_job(
        self,
        record: CsvJobRecord,
        upload_path: str,
        upload_dir: str,
        total_rows: int,
        db: Any,
        model_path: str | None,
    ) -> None:
        with self._worker_semaphore:
            try:
                if record.cancel_event.is_set():
                    raise CsvJobCancelled("Analysis job was cancelled before starting.")
                self._update(record, status="running", stage="Starting analysis", progress_pct=1.0)

                def on_progress(stage: str, processed: int, total: int, pct: float) -> None:
                    if record.cancel_event.is_set():
                        return
                    self._update(
                        record,
                        status="running",
                        stage=stage,
                        processed_rows=processed,
                        total_rows=total,
                        progress_pct=pct,
                    )

                loader = (lambda ips: load_baselines(db, ips)) if (record.mode == "historical" and db is not None) else None
                result = analyze_csv_file_streaming(
                    upload_path,
                    filename=record.filename,
                    mode=record.mode,
                    total_rows_hint=total_rows,
                    historical_baselines_loader=loader,
                    model_path=model_path,
                    include_detail_data=record.include_records,
                    progress_callback=on_progress,
                    cancel_event=record.cancel_event,
                )
                if record.cancel_event.is_set():
                    raise CsvJobCancelled("Analysis job was cancelled.")
                self._update(
                    record,
                    status="completed",
                    stage="Completed",
                    processed_rows=result["summary"]["total_records"],
                    total_rows=result["summary"]["total_records"],
                    progress_pct=100.0,
                    result=result,
                )
            except CsvJobCancelled:
                logger.info("CSV job %s cancelled by user.", record.job_id[:8])
                self._update(record, status="cancelled", stage="Cancelled", error="Analysis cancelled by user.", error_code=409)
            except CsvAnalysisError as exc:
                logger.warning("CSV job %s rejected: %s", record.job_id[:8], exc)
                self._update(record, status="failed", stage="Failed", error=str(exc), error_code=422)
            except CsvArtifactError as exc:
                logger.error("CSV job %s model artifact error: %s", record.job_id[:8], type(exc).__name__)
                self._update(record, status="failed", stage="Failed", error=str(exc), error_code=503)
            except Exception as exc:
                logger.error("CSV job %s failed unexpectedly: %s", record.job_id[:8], type(exc).__name__)
                self._update(
                    record,
                    status="failed",
                    stage="Failed",
                    error="CSV analysis could not be completed. Check the file schema and server logs.",
                    error_code=500,
                )
            finally:
                shutil.rmtree(upload_dir, ignore_errors=True)
                gc.collect()

    def cancel(self, job_id: str, owner_user_id: str) -> dict[str, Any] | None:
        with self._lock:
            self._prune_locked()
            rec = self._jobs.get(job_id)
            if rec is None or rec.owner_user_id != owner_user_id:
                return None
            if rec.status in ("queued", "running"):
                rec.cancel_event.set()
                rec.status = "cancelled"
                rec.stage = "Cancelling"
                rec.error = "Analysis cancelled by user."
                rec.error_code = 409
                rec.updated_at = _utcnow_iso()
                rec.completed_at = rec.updated_at
                rec.finished_monotonic = time.monotonic()
            return rec.to_status_dict()

    def get_status(self, job_id: str, owner_user_id: str) -> dict[str, Any] | None:
        with self._lock:
            self._prune_locked()
            rec = self._jobs.get(job_id)
            if rec is None or rec.owner_user_id != owner_user_id:
                return None
            return rec.to_status_dict()

    def get_record(self, job_id: str, owner_user_id: str) -> CsvJobRecord | None:
        with self._lock:
            self._prune_locked()
            rec = self._jobs.get(job_id)
            if rec is None or rec.owner_user_id != owner_user_id:
                return None
            return rec
