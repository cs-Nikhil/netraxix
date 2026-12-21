"""Safe, non-persistent analysis of an uploaded network-flow CSV.

This module deliberately does not use Database.insert_* methods. It reuses the
same cleaning, feature engineering, model, baseline, LM, and risk components as
the production pipeline while keeping uploaded-file results in the response.
"""

from __future__ import annotations

import ipaddress
import os
import re
import uuid
from collections import Counter
from io import BytesIO
from typing import Any

import numpy as np
import pandas as pd

from preprocessing import clean_data, transform_and_encode
from src.alert_manager import AlertManager
from src.anomaly_detector import AnomalyDetector
from src.baseline import HostBaseline
from src.lateral_movement import LateralMovementDetector, build_baselines
from src.feature_engineering import generate_behavioral_features
from src.risk_scoring import RiskScorer


MAX_UPLOAD_BYTES = int(os.getenv("IDS_MAX_CSV_UPLOAD_BYTES", str(100 * 1024 * 1024)))
MAX_ANALYSIS_ROWS = int(os.getenv("IDS_MAX_CSV_ROWS", "500000"))
ALERT_THRESHOLD = 25.0
SUPPORTED_MODES = {"historical", "file-only"}

REQUIRED_COLUMNS = {
    "Timestamp", "Source_IP", "Destination_IP", "Source_Port",
    "Destination_Port", "Protocol", "Flow_Duration", "Total_Packets",
    "Total_Bytes",
}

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


class CsvAnalysisError(ValueError):
    """An expected, user-correctable upload or analysis error."""


class CsvArtifactError(RuntimeError):
    """The saved model artifact is not available or is incompatible."""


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

    # Clean and match column headers tolerance
    raw_columns = {str(col).strip(): col for col in frame.columns}
    normalized_cols: dict[str, str] = {}
    lower_raw = {k.lower(): v for k, v in raw_columns.items()}

    for target_col, aliases in COLUMN_ALIASES.items():
        if target_col in raw_columns:
            normalized_cols[target_col] = raw_columns[target_col]
            continue
        # Check canonical lowercase match
        if target_col.lower() in lower_raw:
            normalized_cols[target_col] = lower_raw[target_col.lower()]
            continue
        # Check alias matches
        for alias in aliases:
            if alias in lower_raw:
                normalized_cols[target_col] = lower_raw[alias]
                break

    # Rename matched columns
    rename_dict = {orig: target for target, orig in normalized_cols.items()}
    frame = frame.rename(columns=rename_dict)

    # Auto-derive missing optional metrics when possible
    if "Total_Packets" not in frame.columns:
        # Check for Fwd + Bwd packets
        fwd_p = next((col for col in frame.columns if "fwd_packet" in str(col).lower()), None)
        bwd_p = next((col for col in frame.columns if "bwd_packet" in str(col).lower()), None)
        if fwd_p and bwd_p:
            frame["Total_Packets"] = pd.to_numeric(frame[fwd_p], errors='coerce').fillna(0) + pd.to_numeric(frame[bwd_p], errors='coerce').fillna(0)
        else:
            frame["Total_Packets"] = 1

    if "Total_Bytes" not in frame.columns:
        # Check for Fwd + Bwd bytes / length
        fwd_b = next((col for col in frame.columns if "fwd" in str(col).lower() and ("byte" in str(col).lower() or "length" in str(col).lower())), None)
        bwd_b = next((col for col in frame.columns if "bwd" in str(col).lower() and ("byte" in str(col).lower() or "length" in str(col).lower())), None)
        if fwd_b and bwd_b:
            frame["Total_Bytes"] = pd.to_numeric(frame[fwd_b], errors='coerce').fillna(0) + pd.to_numeric(frame[bwd_b], errors='coerce').fillna(0)
        else:
            frame["Total_Bytes"] = 64

    if "Flow_Duration" not in frame.columns:
        frame["Flow_Duration"] = 0.0

    if "Source_Port" not in frame.columns:
        frame["Source_Port"] = 0

    if "Protocol" not in frame.columns:
        frame["Protocol"] = "TCP"

    if "Timestamp" not in frame.columns:
        # Provide sequential timestamps if absent so analysis can proceed
        frame["Timestamp"] = pd.date_range("2026-09-01 08:00:00", periods=len(frame), freq="1s")

    # Verify essential columns
    missing = sorted(REQUIRED_COLUMNS.difference(frame.columns))
    if missing:
        raise CsvAnalysisError(f"Missing required columns in CSV: {', '.join(missing)}")

    return frame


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


def _is_internal(ip: str) -> bool:
    try:
        return ipaddress.ip_address(str(ip).strip()).is_private
    except ValueError:
        return False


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
        destination_list = ", ".join(_unique(destinations)[:8])
        remaining = len(_unique(destinations)) - min(8, len(_unique(destinations)))
        suffix = f" (+{remaining} more)" if remaining else ""
        summary.append(f"New destinations ({len(_unique(destinations))}): {destination_list}{suffix}.")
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


def _risk_distribution(levels_list: list[str]) -> dict[str, int]:
    counts = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    for lvl in levels_list:
        lvl_up = str(lvl).upper()
        if lvl_up in counts:
            counts[lvl_up] += 1
    return counts


def _build_timeline(events: list[dict[str, Any]]) -> list[dict[str, Any]]:
    buckets: dict[str, dict[str, int]] = {}
    for event in events:
        ts = str(event.get("Timestamp", ""))
        bucket = ts[:13] if len(ts) >= 13 else ts
        if not bucket:
            continue
        entry = buckets.setdefault(bucket, {
            "total_records": 0,
            "anomaly_records": 0,
            "potential_lateral_movement_records": 0,
            "high_critical_alerts": 0
        })
        entry["total_records"] += 1
        entry["anomaly_records"] += int(bool(event.get("ml_is_anomaly")))
        entry["potential_lateral_movement_records"] += int(bool(event.get("is_lateral_movement")))
        entry["high_critical_alerts"] += int(event.get("risk_level") in {"HIGH", "CRITICAL"})
    return [{"timestamp": b, **buckets[b]} for b in sorted(buckets)]


def analyze_dataframe(
    frame: pd.DataFrame,
    *,
    filename: str,
    mode: str,
    historical_baselines: dict[str, HostBaseline] | None = None,
    model_path: str | None = None,
    include_detail_data: bool = False,
) -> dict[str, Any]:
    """Run the detection engines over one uploaded dataframe with adaptive baselines."""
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
            raise CsvAnalysisError("No valid records remained after CSV validation. Check IPs, ports, protocols, timestamps, and numeric fields.")
        engineered = generate_behavioral_features(transform_and_encode(cleaned))
    except CsvAnalysisError:
        raise
    except KeyError as exc:
        raise CsvAnalysisError(f"The CSV is missing a detector input column: {exc.args[0]}") from exc
    except (ValueError, TypeError) as exc:
        raise CsvAnalysisError(f"The CSV could not be prepared for analysis: {exc}") from exc

    artifact = model_path or os.getenv("IDS_MODEL_PATH", os.path.join(os.path.dirname(__file__), "anomaly_detector.pkl"))
    if not os.path.exists(artifact):
        raise CsvArtifactError("The saved Isolation Forest model artifact is unavailable. Run the model training phase before analyzing uploads.")
    try:
        detector = AnomalyDetector.load(artifact)
        predictions = detector.predict(engineered)
    except Exception as exc:
        raise CsvArtifactError(f"The saved Isolation Forest model artifact could not be loaded for this schema: {exc}") from exc

    source_ips = set(engineered["Source_IP"].astype(str).unique())
    baselines: dict[str, HostBaseline] = {}
    host_baseline_sources: dict[str, str] = {}

    # 1. First populate known historical baselines from DB if requested
    if mode == "historical" and historical_baselines:
        for ip, bl in historical_baselines.items():
            baselines[ip] = bl
            host_baseline_sources[ip] = "historical"

    # 2. For any source IP without a baseline (new hosts in new data), adaptively build baseline from this file!
    missing_ips = source_ips - set(baselines.keys())
    if missing_ips:
        derived_baselines = build_baselines(engineered[engineered["Source_IP"].astype(str).isin(missing_ips)], train_fraction=0.3)
        for ip, bl in derived_baselines.items():
            baselines[ip] = bl
            host_baseline_sources[ip] = "file-derived"

    lm_detector = LateralMovementDetector(baselines)
    risk_scorer = RiskScorer()
    alert_manager = AlertManager()

    result_rows: list[dict[str, Any]] = []
    source_acc: dict[str, dict[str, Any]] = {}
    destination_acc: dict[str, dict[str, Any]] = {}
    edge_acc: dict[str, dict[str, Any]] = {}
    risk_counts: Counter[str] = Counter()
    port_counts: Counter[int] = Counter()
    timeline_events: list[dict[str, Any]] = []

    normal_records = anomaly_records = lm_records = unclassified = high_critical = 0

    records = engineered.to_dict('records')
    for position, row in enumerate(records):
        source_ip = str(row.get("Source_IP"))
        destination_ip = str(row.get("Destination_IP"))
        baseline = baselines.get(source_ip)
        baseline_available = baseline is not None
        baseline_source = host_baseline_sources.get(source_ip, "unavailable") if baseline_available else "unavailable"

        baseline_eval = baseline.evaluate(row) if baseline else {"score": 0.0, "severity": "UNAVAILABLE", "reasons": []}
        lm_eval = lm_detector.evaluate_event(row)
        ml_prediction = predictions[position]
        ml_anomaly = bool(ml_prediction["is_anomaly"])

        risk_score, risk_level = risk_scorer.calculate_risk(ml_anomaly, baseline_eval["score"], lm_eval["score"])
        reasons = list(dict.fromkeys(list(baseline_eval.get("reasons", [])) + list(lm_eval.get("reasons", []))))
        if ml_anomaly:
            reasons.append("ML anomaly detector flagged structural aberration.")
        reasons = _unique(reasons)
        is_suspicious = bool(risk_score >= ALERT_THRESHOLD or ml_anomaly or bool(lm_eval.get("is_lm", False)))

        # Keep lightweight event dict for timeline and alerts
        timeline_events.append({
            "Timestamp": str(row.get("Timestamp", "")),
            "ml_is_anomaly": bool(ml_anomaly),
            "is_lateral_movement": bool(lm_eval.get("is_lm", False)),
            "risk_level": str(risk_level),
        })

        if is_suspicious and len(alert_manager.alerts) < 500:
            alert_manager.generate_alert(
                event=_safe_record(row),
                risk_score=float(risk_score),
                risk_level=str(risk_level),
                ml_score=bool(ml_anomaly),
                baseline_score=float(baseline_eval["score"]),
                lm_score=float(lm_eval["score"]),
                reasons=list(reasons)
            )

        if include_detail_data and len(result_rows) < 5000:
            enriched = _safe_record(row)
            enriched.update({
                "record_number": int(position + 1),
                "ml_anomaly_score": round(float(ml_prediction["anomaly_score"]), 6),
                "ml_is_anomaly": bool(ml_anomaly),
                "baseline_available": bool(baseline_available),
                "baseline_source": str(baseline_source),
                "baseline_score": float(baseline_eval["score"]),
                "baseline_severity": str(baseline_eval["severity"]),
                "is_lateral_movement": bool(lm_eval.get("is_lm", False)),
                "lateral_movement_score": float(lm_eval["score"]),
                "risk_score": float(risk_score),
                "risk_level": str(risk_level),
                "is_suspicious": bool(is_suspicious),
                "detection_reasons": list(reasons),
            })
            result_rows.append(enriched)

        risk_counts[risk_level] += 1
        try:
            port_counts[int(row["Destination_Port"])] += 1
        except (ValueError, TypeError):
            pass

        anomaly_records += int(ml_anomaly)
        lm_records += int(lm_eval.get("is_lm", False))
        unclassified += int(not baseline_available)
        high_critical += int(risk_level in {"HIGH", "CRITICAL"})
        normal_records += int(not ml_anomaly and not lm_eval.get("is_lm", False) and risk_score < ALERT_THRESHOLD)

        # Source host aggregation
        source = source_acc.setdefault(source_ip, {
            "source_ip": source_ip,
            "total_connections": 0,
            "suspicious_connections": 0,
            "destinations": set(),
            "new_destinations": set(),
            "ml_anomaly_count": 0,
            "ml_scores": [],
            "lateral_movement_score": 0.0,
            "risk_scores": [],
            "risk_levels": [],
            "detection_reasons": [],
            "baseline_available": baseline_available,
            "baseline_source": baseline_source,
        })
        source["total_connections"] += 1
        source["suspicious_connections"] += int(is_suspicious)
        source["destinations"].add(destination_ip)
        source["ml_anomaly_count"] += int(ml_anomaly)
        source["ml_scores"].append(float(ml_prediction["anomaly_score"]))
        source["lateral_movement_score"] = max(source["lateral_movement_score"], float(lm_eval["score"]))
        source["risk_scores"].append(float(risk_score))
        source["risk_levels"].append(risk_level)
        if is_suspicious or reasons:
            source["detection_reasons"].extend(reasons)
        if baseline and destination_ip not in baseline.normal_destinations:
            source["new_destinations"].add(destination_ip)

        # Destination aggregation
        destination = destination_acc.setdefault(destination_ip, {
            "destination_ip": destination_ip,
            "connection_count": 0,
            "suspicious_connections": 0,
            "source_ips": set(),
            "ports": set(),
            "protocols": set(),
            "internal": _is_internal(destination_ip),
        })
        destination["connection_count"] += 1
        destination["suspicious_connections"] += int(is_suspicious)
        destination["source_ips"].add(source_ip)
        try:
            destination["ports"].add(int(row["Destination_Port"]))
        except (ValueError, TypeError):
            pass
        destination["protocols"].add(str(row.get("Protocol", "TCP")))

        # Edge aggregation
        edge_key = f"{source_ip}→{destination_ip}"
        edge = edge_acc.setdefault(edge_key, {
            "source_ip": source_ip,
            "destination_ip": destination_ip,
            "connection_count": 0,
            "suspicious_connections": 0,
            "ports": set(),
            "protocols": set(),
            "risk_scores": [],
            "risk_levels": [],
            "internal_destination": _is_internal(destination_ip),
        })
        edge["connection_count"] += 1
        edge["suspicious_connections"] += int(is_suspicious)
        try:
            edge["ports"].add(int(row["Destination_Port"]))
        except (ValueError, TypeError):
            pass
        edge["protocols"].add(str(row.get("Protocol", "TCP")))
        edge["risk_scores"].append(float(risk_score))
        edge["risk_levels"].append(risk_level)

    def finish_source(item: dict[str, Any]) -> dict[str, Any]:
        levels = item.pop("risk_levels")
        reasons = _summarize_source_reasons(item.pop("detection_reasons"))
        scores = item.pop("risk_scores")
        ml_scores = item.pop("ml_scores")
        item["unique_destination_ips"] = len(item.pop("destinations"))
        item["new_destinations"] = sorted(item.pop("new_destinations"))
        item["new_destination_count"] = len(item["new_destinations"])
        item["ml_min_anomaly_score"] = round(min(ml_scores), 6) if ml_scores else None
        item["overall_risk_score"] = round(max(scores), 1) if scores else 0.0
        item["risk_level"] = max(levels, key=lambda level: ("LOW", "MEDIUM", "HIGH", "CRITICAL").index(level)) if levels else "LOW"
        item["detection_reasons"] = reasons
        return item

    source_rows = [finish_source(item) for item in source_acc.values()]
    source_rows.sort(key=lambda item: (item["overall_risk_score"], item["suspicious_connections"], item["total_connections"]), reverse=True)

    destination_rows = []
    for item in destination_acc.values():
        item["source_ips"] = sorted(item["source_ips"])
        item["ports"] = sorted(item["ports"])
        item["protocols"] = sorted(item["protocols"])
        destination_rows.append(item)
    destination_rows.sort(key=lambda item: item["connection_count"], reverse=True)

    edge_rows = []
    for item in edge_acc.values():
        scores = item.pop("risk_scores")
        levels = item.pop("risk_levels")
        item["ports"] = sorted(item["ports"])
        item["protocols"] = sorted(item["protocols"])
        item["max_risk_score"] = round(max(scores), 1) if scores else 0.0
        item["risk_level"] = max(levels, key=lambda level: ("LOW", "MEDIUM", "HIGH", "CRITICAL").index(level)) if levels else "LOW"
        edge_rows.append(item)
    edge_rows.sort(key=lambda item: item["connection_count"], reverse=True)

    warnings: list[str] = []
    removed = int(cleaning_stats.get("removed_rows", 0))
    if removed:
        warnings.append(f"{removed:,} row(s) were removed by validation (invalid/missing values, IPs, ports, protocols, or timestamps).")

    historical_hosts_found = sum(1 for src in host_baseline_sources.values() if src == "historical")
    derived_hosts_count = sum(1 for src in host_baseline_sources.values() if src == "file-derived")
    if mode == "historical":
        if derived_hosts_count > 0 and historical_hosts_found > 0:
            warnings.append(f"Hybrid baselines active: {historical_hosts_found} host(s) matched historical profiles; {derived_hosts_count} new host(s) were dynamically baselined from uploaded traffic.")
        elif derived_hosts_count > 0 and historical_hosts_found == 0:
            warnings.append(f"New data detected: {derived_hosts_count} new host(s) were dynamically baselined from the uploaded traffic.")
    else:
        warnings.append(f"File-only mode active: baselines for {len(source_ips)} host(s) were dynamically derived from uploaded traffic.")

    suspicious_sources = sum(1 for row in source_rows if row["suspicious_connections"] > 0)
    timeline_data = _build_timeline(timeline_events)

    return {
        "analysis_id": str(uuid.uuid4()),
        "filename": os.path.basename(filename),
        "status": "completed",
        "mode": mode,
        "baseline_mode": "hybrid" if (historical_hosts_found and derived_hosts_count) else ("historical" if historical_hosts_found else "file-derived"),
        "summary": {
            "total_records": len(engineered),
            "normal_records": normal_records,
            "anomaly_records": anomaly_records,
            "potential_lateral_movement_records": lm_records,
            "high_critical_alerts": high_critical,
            "unique_source_ips": len(source_ips),
            "suspicious_source_ips": suspicious_sources,
            "unclassified_records": unclassified,
        },
        "classification_distribution": {
            "normal": normal_records,
            "anomaly": anomaly_records,
            "potential_lateral_movement": lm_records,
            "unclassified": unclassified,
        },
        "source_ip_analysis": source_rows,
        "destination_analysis": destination_rows[:100],
        "communication_edges": edge_rows[:500],
        "risk_distribution": {level: risk_counts.get(level, 0) for level in ("LOW", "MEDIUM", "HIGH", "CRITICAL")},
        "top_source_ips": [{"ip": row["source_ip"], "count": row["total_connections"], "suspicious_count": row["suspicious_connections"]} for row in source_rows[:10]],
        "top_destination_ips": [{"ip": row["destination_ip"], "count": row["connection_count"]} for row in destination_rows[:15]],
        "port_distribution": [{"port": port, "count": count} for port, count in port_counts.most_common(25)],
        "timeline": timeline_data,
        "records": result_rows if include_detail_data else [],
        "alerts": alert_manager.alerts,
        "warnings": warnings,
    }
