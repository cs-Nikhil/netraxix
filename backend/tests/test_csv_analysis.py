import io
import os
import shutil
import sys
import tempfile
import time
import unittest

import numpy as np
import pandas as pd

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.csv_analysis import (
    CsvAnalysisError,
    CsvArtifactError,
    CsvJobManager,
    _summarize_source_reasons,
    analyze_csv_file_streaming,
    analyze_dataframe,
    get_cached_detector,
    validate_csv_bytes,
    validate_csv_file_envelope,
)
from src.feature_engineering import (
    ENGINEERED_FEATURE_COLUMNS,
    compute_host_features_chunk,
    generate_behavioral_features,
)


def csv_bytes(rows=None):
    rows = rows or [
        {"Timestamp": "2026-09-01 08:00:00", "Source_IP": "192.168.1.11", "Destination_IP": "192.168.1.40", "Source_Port": 29776, "Destination_Port": 80, "Protocol": "UDP", "Flow_Duration": 1.1, "Total_Packets": 26, "Total_Bytes": 17268, "Label": "Normal"},
        {"Timestamp": "2026-09-01 08:00:30", "Source_IP": "192.168.1.11", "Destination_IP": "192.168.1.41", "Source_Port": 29777, "Destination_Port": 443, "Protocol": "TCP", "Flow_Duration": 1.2, "Total_Packets": 28, "Total_Bytes": 18000, "Label": "Normal"},
    ]
    return pd.DataFrame(rows).to_csv(index=False).encode("utf-8")


class TestCsvAnalysisValidation(unittest.TestCase):
    def test_valid_csv_is_read(self):
        frame = validate_csv_bytes("traffic.csv", csv_bytes())
        self.assertEqual(len(frame), 2)
        self.assertIn("Source_IP", frame.columns)

    def test_invalid_extension_is_rejected(self):
        with self.assertRaises(CsvAnalysisError):
            validate_csv_bytes("traffic.txt", csv_bytes())

    def test_missing_required_column_is_rejected(self):
        frame = pd.read_csv(io.BytesIO(csv_bytes())).drop(columns=["Destination_Port"])
        with self.assertRaisesRegex(CsvAnalysisError, "Destination_Port"):
            validate_csv_bytes("traffic.csv", frame.to_csv(index=False).encode())

    def test_empty_csv_is_rejected(self):
        with self.assertRaises(CsvAnalysisError):
            validate_csv_bytes("traffic.csv", b"")


class TestCsvAnalysisExecution(unittest.TestCase):
    def test_source_reasons_are_grouped_for_analysts(self):
        reasons = _summarize_source_reasons([
            "Destination 192.168.1.53 was never contacted during the baseline period.",
            "Destination 192.168.1.57 was never contacted during the baseline period.",
            "Port 139 is unusual for this host.",
            "High East-West lateral traffic: 3.0 internal connections (normally 0.0).",
            "Average_Bytes_15m (25866.00) deviated significantly from baseline median (13804.33).",
            "East-West Pivot: Contacted 2 new internal destinations simultaneously.",
            "ML anomaly detector flagged structural aberration.",
        ])
        self.assertEqual(len(reasons), 6)
        self.assertIn("New destinations (2): 192.168.1.53, 192.168.1.57.", reasons)
        self.assertIn("Unusual destination ports: 139.", reasons)
        self.assertIn("ML anomaly detected: structural behavior differs from learned traffic patterns.", reasons)

    def test_missing_model_artifact_is_explicit(self):
        frame = validate_csv_bytes("traffic.csv", csv_bytes())
        with self.assertRaises(CsvArtifactError):
            analyze_dataframe(frame, filename="traffic.csv", mode="historical", historical_baselines={}, model_path="missing-model.pkl")

    def test_small_file_returns_structured_analysis(self):
        frame = validate_csv_bytes("traffic.csv", csv_bytes())
        result = analyze_dataframe(
            frame,
            filename="traffic.csv",
            mode="historical",
            historical_baselines={},
            model_path=os.path.join(os.path.dirname(__file__), "..", "src", "anomaly_detector.pkl"),
            include_detail_data=True,
        )
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["summary"]["total_records"], 2)
        self.assertIn("summary", result)
        self.assertIn("records", result)
        self.assertIn("communication_edges", result)
        self.assertTrue(result["warnings"])
        self.assertEqual(len(result["communication_edges"]), 2)
        self.assertTrue(all("risk_score" in record for record in result["records"]))


class TestOptimizedRollingAndStreaming(unittest.TestCase):
    def _sample_flows(self):
        base = pd.Timestamp("2026-09-01 07:50:00")
        rows = []
        for idx in range(120):
            # Include unsorted insertion, tied timestamps, two hosts, internal/external IPs, and >15m gaps
            host = "192.168.1.11" if idx % 2 == 0 else "192.168.1.12"
            step_seconds = (idx // 2) * (150 if idx % 10 != 0 else 0)
            if idx == 60:
                step_seconds += 1200  # Force window expiry gap
            rows.append({
                "Timestamp": (base + pd.Timedelta(seconds=step_seconds)).strftime("%Y-%m-%d %H:%M:%S"),
                "Source_IP": host,
                "Destination_IP": f"192.168.1.{40 + (idx % 7)}" if idx % 5 != 0 else f"8.8.8.{idx % 4}",
                "Source_Port": 30000 + idx,
                "Destination_Port": [80, 443, 445, 53, 139][idx % 5],
                "Protocol": "TCP" if idx % 2 == 0 else "UDP",
                "Flow_Duration": float(1.0 + (idx % 9) * 0.5),
                "Total_Packets": int(5 + (idx % 20)),
                "Total_Bytes": int(500 + (idx % 13) * 250),
                "Batch_ID": 1,
                "Label": "Normal",
            })
        # Deliberately shuffle to test chronological ordering
        return pd.DataFrame(rows).sample(frac=1.0, random_state=42).reset_index(drop=True)

    def test_sliding_window_matches_pandas_rolling_exactly(self):
        df = self._sample_flows()
        fast_out = generate_behavioral_features(df)

        # Reference pandas implementation matching original rolling('15min') semantics
        ref = df.copy()
        ref["Timestamp"] = pd.to_datetime(ref["Timestamp"])
        ref = ref.sort_values(by=["Batch_ID", "Source_IP", "Timestamp"], kind="mergesort").reset_index(drop=True)
        ref["Dst_Code"] = pd.factorize(ref["Destination_IP"], sort=False)[0]
        ref["Port_Code"] = ref["Destination_Port"].astype(int)
        ref["Dst_First"] = (~ref.duplicated(subset=["Batch_ID", "Source_IP", "Destination_IP"])).astype(int)
        ref["Port_First"] = (~ref.duplicated(subset=["Batch_ID", "Source_IP", "Destination_Port"])).astype(int)
        ref["Is_Int"] = ref["Is_Workstation_Target"] if "Is_Workstation_Target" in ref else fast_out["Is_Workstation_Target"].to_numpy()
        ref_idx = ref.set_index("Timestamp")
        grp = ref_idx.groupby(["Batch_ID", "Source_IP"])

        expected = {
            "Connection_Count_15m": grp["Dst_Code"].rolling("15min").count().reset_index(level=[0, 1], drop=True).to_numpy(),
            "Unique_Destinations_15m": grp["Dst_Code"].rolling("15min").apply(lambda x: float(len(set(x))), raw=True).reset_index(level=[0, 1], drop=True).to_numpy(),
            "Unique_Ports_15m": grp["Port_Code"].rolling("15min").apply(lambda x: float(len(set(x))), raw=True).reset_index(level=[0, 1], drop=True).to_numpy(),
            "New_Destinations_15m": grp["Dst_First"].rolling("15min").sum().reset_index(level=[0, 1], drop=True).to_numpy(),
            "New_Ports_15m": grp["Port_First"].rolling("15min").sum().reset_index(level=[0, 1], drop=True).to_numpy(),
            "Internal_Connection_Count_15m": grp["Is_Int"].rolling("15min").sum().reset_index(level=[0, 1], drop=True).to_numpy(),
            "Average_Flow_Duration_15m": grp["Flow_Duration"].rolling("15min").mean().reset_index(level=[0, 1], drop=True).to_numpy(),
            "Average_Bytes_15m": grp["Total_Bytes"].rolling("15min").mean().reset_index(level=[0, 1], drop=True).to_numpy(),
            "Average_Packets_15m": grp["Total_Packets"].rolling("15min").mean().reset_index(level=[0, 1], drop=True).to_numpy(),
        }
        for col, exp_vals in expected.items():
            np.testing.assert_allclose(fast_out[col].to_numpy(), exp_vals, rtol=1e-9, atol=1e-9, err_msg=f"Mismatch in {col}")

    def test_chunked_host_rolling_preserves_window_across_boundaries(self):
        df = self._sample_flows()
        single_host = df[df["Source_IP"] == "192.168.1.11"].copy()
        single_host["Timestamp"] = pd.to_datetime(single_host["Timestamp"])
        single_host = single_host.sort_values("Timestamp", kind="mergesort").reset_index(drop=True)

        full_out = generate_behavioral_features(single_host)
        seen_dsts, seen_ports, prev_tail = set(), set(), None
        parts = []
        for start in range(0, len(single_host), 11):
            part, prev_tail = compute_host_features_chunk(
                single_host.iloc[start:start + 11],
                seen_dsts=seen_dsts,
                seen_ports=seen_ports,
                prev_tail=prev_tail,
                assume_sorted=True,
            )
            parts.append(part)
        chunked_out = pd.concat(parts, ignore_index=True)

        for col in ENGINEERED_FEATURE_COLUMNS:
            np.testing.assert_allclose(chunked_out[col].to_numpy(), full_out[col].to_numpy(), rtol=1e-9, atol=1e-9, err_msg=f"Boundary mismatch in {col}")

    def test_streaming_matches_in_memory_and_cleans_up_temp_files(self):
        df = self._sample_flows()
        model_path = os.path.join(os.path.dirname(__file__), "..", "src", "anomaly_detector.pkl")
        in_mem = analyze_dataframe(df, filename="sample.csv", mode="file-only", model_path=model_path)

        tmp_dir = tempfile.mkdtemp(prefix="test_csv_stream_")
        csv_path = os.path.join(tmp_dir, "sample.csv")
        try:
            df.to_csv(csv_path, index=False)
            row_count = validate_csv_file_envelope("sample.csv", csv_path)
            self.assertEqual(row_count, len(df))

            streamed = analyze_csv_file_streaming(
                csv_path,
                filename="sample.csv",
                mode="file-only",
                total_rows_hint=row_count,
                model_path=model_path,
            )
            self.assertEqual(streamed["summary"], in_mem["summary"])
            self.assertEqual(streamed["risk_distribution"], in_mem["risk_distribution"])
            self.assertEqual(streamed["classification_distribution"], in_mem["classification_distribution"])
            self.assertEqual(len(streamed["source_ip_analysis"]), len(in_mem["source_ip_analysis"]))
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def test_cached_detector_reuses_instance_with_single_thread(self):
        model_path = os.path.join(os.path.dirname(__file__), "..", "src", "anomaly_detector.pkl")
        d1 = get_cached_detector(model_path)
        d2 = get_cached_detector(model_path)
        self.assertIs(d1, d2)
        self.assertEqual(d1.model.n_jobs, 1)

    def test_job_manager_lifecycle_owner_scope_and_cleanup(self):
        df = self._sample_flows()
        model_path = os.path.join(os.path.dirname(__file__), "..", "src", "anomaly_detector.pkl")
        upload_dir = tempfile.mkdtemp(prefix="test_job_upload_")
        upload_path = os.path.join(upload_dir, "upload.csv")
        df.to_csv(upload_path, index=False)

        mgr = CsvJobManager()
        job = mgr.submit(
            owner_user_id="user-a",
            filename="sample.csv",
            mode="file-only",
            include_records=False,
            upload_path=upload_path,
            upload_dir=upload_dir,
            total_rows=len(df),
            db=None,
            model_path=model_path,
        )
        job_id = job["job_id"]
        self.assertIsNone(mgr.get_status(job_id, "user-b"))

        deadline = time.time() + 15.0
        status = job
        while time.time() < deadline and status["status"] not in ("completed", "failed"):
            time.sleep(0.05)
            status = mgr.get_status(job_id, "user-a")

        self.assertEqual(status["status"], "completed")
        self.assertEqual(status["progress_pct"], 100.0)
        self.assertEqual(status["processed_rows"], len(df))
        self.assertFalse(os.path.exists(upload_dir))
        rec = mgr.get_record(job_id, "user-a")
        self.assertEqual(rec.result["summary"]["total_records"], len(df))


if __name__ == "__main__":
    unittest.main()
