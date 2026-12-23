"""Focused regression tests for NETRAXIS IDS detection accuracy & pipeline fixes."""

import os
import shutil
import sys
import tempfile
import unittest

import numpy as np
import pandas as pd

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from preprocessing import clean_data
from src.anomaly_detector import AnomalyDetector
from src.baseline import HostBaseline, safe_mad_floor
from src.csv_analysis import CsvAnalysisError, analyze_csv_file_streaming, validate_csv_bytes, validate_csv_file_envelope
from src.evaluate_offline import evaluate_dataset_offline
from src.feature_engineering import generate_behavioral_features, identify_target_type
from src.lateral_movement import LateralMovementDetector
from src.risk_scoring import RiskScorer
from src.timestamp_utils import parse_single_timestamp, parse_timestamps


class TestTimestampParser(unittest.TestCase):
    def test_yymmddhhmmss_int_float_and_str(self):
        expected = pd.Timestamp("2026-09-10 08:04:05")
        self.assertEqual(parse_single_timestamp(260910080405), expected)
        self.assertEqual(parse_single_timestamp(260910080405.0), expected)
        self.assertEqual(parse_single_timestamp("260910080405"), expected)
        self.assertEqual(parse_single_timestamp("260910080405.0"), expected)

        s_int = parse_timestamps(pd.Series([260910080405, 260910091905], dtype="int64"))
        self.assertEqual(s_int.iloc[0], expected)
        self.assertEqual(s_int.iloc[1], pd.Timestamp("2026-09-10 09:19:05"))
        self.assertEqual((s_int.iloc[1] - s_int.iloc[0]).total_seconds(), 4500.0)

    def test_yyyymmddhhmmss_and_iso_and_timezones(self):
        self.assertEqual(parse_single_timestamp("20260910080405"), pd.Timestamp("2026-09-10 08:04:05"))
        s = parse_timestamps(pd.Series([
            "2026-09-10 08:04:05",
            "2026-09-10T08:04:05Z",
            "2026-09-10T13:34:05+05:30",
        ]))
        expected = pd.Timestamp("2026-09-10 08:04:05")
        for idx in range(3):
            self.assertEqual(s.iloc[idx], expected)
        self.assertIsNone(s.dt.tz)

    def test_valid_unix_epoch_seconds_and_millis(self):
        s_sec = parse_timestamps(pd.Series([1789027445]))  # 2026-09-10 08:04:05 UTC
        self.assertEqual(s_sec.iloc[0], pd.Timestamp("2026-09-10 08:04:05"))
        s_ms = parse_timestamps(pd.Series([1789027445000]))
        self.assertEqual(s_ms.iloc[0], pd.Timestamp("2026-09-10 08:04:05"))

    def test_invalid_timestamps_become_nat_never_1970(self):
        s_bad_int = parse_timestamps(pd.Series([12345, 9999999, 261345999999]))
        self.assertTrue(s_bad_int.isna().all())

        s_bad_str = parse_timestamps(pd.Series(["not-a-date", "261345999999", "12345", "", None]))
        self.assertTrue(s_bad_str.isna().all())


class TestTargetTypeAndFeatureEngineering(unittest.TestCase):
    def test_identify_target_type_distinguishes_infra_workstation_and_public(self):
        self.assertEqual(identify_target_type("192.168.1.1"), 0)    # Gateway
        self.assertEqual(identify_target_type("192.168.1.2"), 0)    # DNS
        self.assertEqual(identify_target_type("192.168.1.40"), 0)   # Core server
        self.assertEqual(identify_target_type("192.168.1.44"), 0)   # Core server
        self.assertEqual(identify_target_type("192.168.1.25"), 1)   # Workstation peer
        self.assertEqual(identify_target_type("192.168.1.53"), 1)   # Workstation peer
        self.assertEqual(identify_target_type("8.8.8.50"), 0)       # Public IP
        self.assertEqual(identify_target_type("1.1.1.15"), 0)       # Public IP

    def test_new_dest_and_port_no_future_leak_with_duplicate_timestamps(self):
        df = pd.DataFrame([
            {"Timestamp": 260910080000, "Source_IP": "192.168.1.10", "Destination_IP": "192.168.1.40", "Source_Port": 40000, "Destination_Port": 80, "Protocol": "TCP", "Flow_Duration": 0.5, "Total_Packets": 10, "Total_Bytes": 1000, "Batch_ID": 1, "Label": "Normal"},
            {"Timestamp": 260910080000, "Source_IP": "192.168.1.10", "Destination_IP": "192.168.1.40", "Source_Port": 40001, "Destination_Port": 80, "Protocol": "TCP", "Flow_Duration": 0.5, "Total_Packets": 10, "Total_Bytes": 1000, "Batch_ID": 1, "Label": "Normal"},
            {"Timestamp": 260910082000, "Source_IP": "192.168.1.10", "Destination_IP": "192.168.1.40", "Source_Port": 40002, "Destination_Port": 80, "Protocol": "TCP", "Flow_Duration": 0.5, "Total_Packets": 10, "Total_Bytes": 1000, "Batch_ID": 1, "Label": "Normal"},
        ])
        out = generate_behavioral_features(df)
        self.assertEqual(out["Connection_Count_15m"].tolist(), [1.0, 2.0, 1.0])
        self.assertEqual(out["New_Destinations_15m"].tolist(), [1.0, 1.0, 0.0])
        self.assertEqual(out["New_Ports_15m"].tolist(), [1.0, 1.0, 0.0])
        self.assertEqual(out["Unique_Destinations_15m"].tolist(), [1.0, 1.0, 1.0])
        self.assertNotIn("Unique_Destinations_1h", out.columns)
        self.assertNotIn("Unique_Ports_1h", out.columns)


class TestBaselineLateralMovementAndRisk(unittest.TestCase):
    def test_zero_mad_does_not_explode_scores_including_legacy_001(self):
        self.assertGreaterEqual(safe_mad_floor("Internal_Connection_Count_15m", 0.0, 0.0), 1.0)
        self.assertGreaterEqual(safe_mad_floor("Internal_Connection_Count_15m", 0.0, 0.01), 1.0)
        self.assertGreaterEqual(safe_mad_floor("Connection_Frequency_15m", 0.0, 0.0), 1.0 / 900.0)

        train = pd.DataFrame([
            {"Destination_IP": "192.168.1.40", "Destination_Port": 80,
             "Connection_Count_15m": 2.0, "Unique_Destinations_15m": 2.0, "Unique_Ports_15m": 2.0,
             "Internal_Connection_Count_15m": 0.0, "Connection_Frequency_15m": 2 / 900.0,
             "Average_Bytes_15m": 12000.0, "Average_Flow_Duration_15m": 0.6}
            for _ in range(30)
        ])
        bl = HostBaseline("192.168.1.10")
        bl.fit(train)
        ev = bl.evaluate({
            "Destination_IP": "192.168.1.40", "Destination_Port": 80,
            "Connection_Count_15m": 2.0, "Unique_Destinations_15m": 2.0, "Unique_Ports_15m": 2.0,
            "Internal_Connection_Count_15m": 1.0, "Connection_Frequency_15m": 2 / 900.0,
            "Average_Bytes_15m": 12000.0, "Average_Flow_Duration_15m": 0.6,
        })
        self.assertEqual(ev["score"], 0.0)
        self.assertEqual(ev["severity"], "LOW")

    def test_single_lm_rule_and_routine_admin_port_do_not_trigger(self):
        bl = HostBaseline("192.168.1.10")
        bl.normal_destinations = {"192.168.1.40"}
        bl.normal_ports = {445, 80}
        bl.stats = {
            "Internal_Connection_Count_15m": {"median": 0.0, "mad": 1.0},
            "Connection_Count_15m": {"median": 2.0, "mad": 1.0},
        }
        lm = LateralMovementDetector({"192.168.1.10": bl})

        # Routine SMB (445) to known server in baseline -> 0.0
        routine = lm.evaluate_event({
            "Source_IP": "192.168.1.10", "Destination_IP": "192.168.1.40", "Destination_Port": 445,
            "New_Destinations_15m": 0, "Internal_Connection_Count_15m": 1,
            "Destination_Diversity_15m": 0.5, "Connection_Count_15m": 2,
        })
        self.assertEqual(routine["score"], 0.0)
        self.assertFalse(routine["is_lm"])

        # Isolated 2 new internal destinations alone (20.0 < 25.0) -> not proven LM
        single_signal = lm.evaluate_event({
            "Source_IP": "192.168.1.10", "Destination_IP": "192.168.1.50", "Destination_Port": 80,
            "New_Destinations_15m": 2, "Internal_Connection_Count_15m": 2,
            "Destination_Diversity_15m": 0.5, "Connection_Count_15m": 4,
        })
        self.assertEqual(single_signal["score"], 20.0)
        self.assertFalse(single_signal["is_lm"])

        # Corroborated pivot + unusual admin port -> 35.0 -> LM TRUE
        corroborated = lm.evaluate_event({
            "Source_IP": "192.168.1.10", "Destination_IP": "192.168.1.50", "Destination_Port": 445,
            "New_Destinations_15m": 3, "Internal_Connection_Count_15m": 3,
            "Destination_Diversity_15m": 0.5, "Connection_Count_15m": 4,
        })
        self.assertEqual(corroborated["score"], 35.0)
        self.assertTrue(corroborated["is_lm"])

    def test_uncorroborated_ml_anomaly_stays_low_risk(self):
        scorer = RiskScorer()
        score, level = scorer.calculate_risk(True, 0.0, 0.0)
        self.assertEqual(score, 20.0)
        self.assertEqual(level, "LOW")

    def test_detector_handles_missing_and_inf_values_safely(self):
        det = AnomalyDetector(n_estimators=10)
        data = pd.DataFrame(np.ones((8, len(det.features))), columns=det.features)
        det.fit(data)
        dirty = data.copy()
        dirty.iloc[0, 0] = np.nan
        dirty.iloc[1, 1] = np.inf
        scores, flags = det.predict_arrays(dirty)
        self.assertEqual(len(scores), 8)
        self.assertTrue(np.isfinite(scores).all())
        diag = AnomalyDetector.score_diagnostics(scores, flags)
        self.assertEqual(diag["count"], 8)


class TestCleaningAndSyntheticBalancedDataset(unittest.TestCase):
    def test_cleaning_removes_invalid_timestamps_missing_and_duplicates(self):
        df = pd.DataFrame([
            {"Timestamp": 260910080000, "Source_IP": "192.168.1.10", "Destination_IP": "192.168.1.40", "Source_Port": 40000, "Destination_Port": 80, "Protocol": "TCP", "Flow_Duration": 0.5, "Total_Packets": 10, "Total_Bytes": 1000, "Batch_ID": 1, "Label": "Normal"},
            {"Timestamp": 260910080000, "Source_IP": "192.168.1.10", "Destination_IP": "192.168.1.40", "Source_Port": 40000, "Destination_Port": 80, "Protocol": "TCP", "Flow_Duration": 0.5, "Total_Packets": 10, "Total_Bytes": 1000, "Batch_ID": 1, "Label": "Normal"},
            {"Timestamp": "bad-ts", "Source_IP": "192.168.1.10", "Destination_IP": "192.168.1.40", "Source_Port": 40001, "Destination_Port": 80, "Protocol": "TCP", "Flow_Duration": 0.5, "Total_Packets": 10, "Total_Bytes": 1000, "Batch_ID": 1, "Label": "Normal"},
            {"Timestamp": 260910080030, "Source_IP": None, "Destination_IP": "192.168.1.40", "Source_Port": 40002, "Destination_Port": 80, "Protocol": "TCP", "Flow_Duration": 0.5, "Total_Packets": 10, "Total_Bytes": 1000, "Batch_ID": 1, "Label": "Normal"},
        ])
        cleaned, stats = clean_data(df)
        self.assertEqual(len(cleaned), 1)
        self.assertEqual(stats["removed_rows"], 3)
        self.assertEqual(cleaned["Timestamp"].iloc[0], pd.Timestamp("2026-09-10 08:00:00"))

    def test_synthetic_50_25_25_with_yymmddhhmmss_recognizes_normal_and_detects_attacks(self):
        rng = np.random.default_rng(42)
        base = pd.Timestamp("2026-09-10 08:00:00")
        rows = []
        hosts = [f"192.168.1.{10 + i}" for i in range(10)]
        normal_servers = ["192.168.1.1", "192.168.1.2", "192.168.1.40", "192.168.1.41", "192.168.1.42"]

        # 50% Normal (2000 rows), 25% Anomaly (1000 rows), 25% Potential_Lateral_Movement (1000 rows)
        for i in range(2000):
            ts = base + pd.Timedelta(seconds=i * 120)
            rows.append({
                "Timestamp": int(ts.strftime("%y%m%d%H%M%S")),
                "Source_IP": hosts[i % len(hosts)],
                "Destination_IP": normal_servers[i % len(normal_servers)],
                "Source_Port": int(rng.integers(30000, 60000)),
                "Destination_Port": int([53, 80, 443][i % 3]),
                "Protocol": "TCP" if i % 3 != 0 else "UDP",
                "Flow_Duration": float(rng.uniform(0.4, 1.2)),
                "Total_Packets": int(rng.integers(15, 30)),
                "Total_Bytes": int(rng.uniform(10000, 18000)),
                "Label": "Normal",
            })

        start_attack = base + pd.Timedelta(seconds=2000 * 120 + 3600)
        for i in range(1000):
            ts = start_attack + pd.Timedelta(seconds=i * 60)
            rows.append({
                "Timestamp": int(ts.strftime("%y%m%d%H%M%S")),
                "Source_IP": hosts[i % len(hosts)],
                "Destination_IP": normal_servers[i % len(normal_servers)],
                "Source_Port": int(rng.integers(30000, 60000)),
                "Destination_Port": int([80, 443, 8080][i % 3]),
                "Protocol": "TCP",
                "Flow_Duration": float(rng.uniform(0.01, 0.1)),
                "Total_Packets": int(rng.integers(80, 200)),
                "Total_Bytes": int(rng.uniform(60000, 120000)),
                "Label": "Anomaly",
            })

        start_lm = start_attack + pd.Timedelta(seconds=1000 * 60 + 3600)
        for i in range(1000):
            ts = start_lm + pd.Timedelta(seconds=i * 15)
            rows.append({
                "Timestamp": int(ts.strftime("%y%m%d%H%M%S")),
                "Source_IP": hosts[i % len(hosts)],
                "Destination_IP": f"192.168.1.{45 + (i % 16)}",
                "Source_Port": int(rng.integers(30000, 60000)),
                "Destination_Port": int([445, 139, 3389, 22][i % 4]),
                "Protocol": "TCP",
                "Flow_Duration": float(rng.uniform(0.05, 0.3)),
                "Total_Packets": int(rng.integers(15, 40)),
                "Total_Bytes": int(rng.uniform(15000, 35000)),
                "Label": "Potential_Lateral_Movement",
            })

        df = pd.DataFrame(rows)
        model_path = os.path.join(os.path.dirname(__file__), "..", "src", "anomaly_detector.pkl")
        report = evaluate_dataset_offline(df, model_path=model_path)

        self.assertEqual(report["total_records"], 4000)
        # Normal traffic must NOT be flagged near 100% (previously 100% due to YYMMDDHHMMSS collapse!)
        self.assertLess(report["per_class_rates"]["Normal"]["alert_rate"], 0.15)
        self.assertGreater(report["per_class_rates"]["Normal"]["normal_classified_rate"], 0.85)
        # Genuine LM traffic must be detected strongly
        self.assertGreater(report["per_class_rates"]["Potential_Lateral_Movement"]["lm_flagged_rate"], 0.50)

        # Also verify streaming CSV pipeline matches on YYMMDDHHMMSS integer timestamps!
        tmp_dir = tempfile.mkdtemp(prefix="test_yymmdd_csv_")
        csv_path = os.path.join(tmp_dir, "bal.csv")
        try:
            df.to_csv(csv_path, index=False)
            n_rows = validate_csv_file_envelope("bal.csv", csv_path)
            streamed = analyze_csv_file_streaming(
                csv_path, filename="bal.csv", mode="file-only", total_rows_hint=n_rows, model_path=model_path
            )
            self.assertEqual(streamed["summary"]["total_records"], 4000)
            self.assertGreater(streamed["summary"]["normal_records"], 1500)
            self.assertLess(streamed["summary"]["potential_lateral_movement_records"], 1200)
            gt = streamed["ground_truth_evaluation"]
            self.assertTrue(gt["available"])
            self.assertEqual(gt["evaluated_rows"], 4000)
            self.assertIn("combined_alert_metrics", gt)
            self.assertIn("ml_binary_metrics", gt)
            self.assertEqual(len(gt["per_class_rates"]), 3)

            # Confirm dropping Label produces IDENTICAL detection summaries (zero leakage!)
            no_label_path = os.path.join(tmp_dir, "no_label.csv")
            df.drop(columns=["Label"]).to_csv(no_label_path, index=False)
            streamed_nl = analyze_csv_file_streaming(
                no_label_path, filename="no_label.csv", mode="file-only", total_rows_hint=n_rows, model_path=model_path
            )
            self.assertEqual(streamed_nl["summary"], streamed["summary"])
            self.assertEqual(streamed_nl["risk_distribution"], streamed["risk_distribution"])
            self.assertFalse(streamed_nl["ground_truth_evaluation"]["available"])
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

    def test_job_manager_cooperative_cancel_cleans_temp_files(self):
        import threading
        from src.csv_analysis import CsvJobCancelled, CsvJobManager

        df = pd.DataFrame([
            {"Timestamp": 260910080000 + i, "Source_IP": "192.168.1.10", "Destination_IP": "192.168.1.40",
             "Source_Port": 40000 + (i % 100), "Destination_Port": 80, "Protocol": "TCP",
             "Flow_Duration": 0.5, "Total_Packets": 10, "Total_Bytes": 1000}
            for i in range(50)
        ])
        tmp_dir = tempfile.mkdtemp(prefix="test_cancel_")
        csv_path = os.path.join(tmp_dir, "cancel.csv")
        df.to_csv(csv_path, index=False)
        try:
            evt = threading.Event()
            evt.set()
            with self.assertRaises(CsvJobCancelled):
                analyze_csv_file_streaming(
                    csv_path,
                    filename="cancel.csv",
                    mode="file-only",
                    total_rows_hint=50,
                    model_path=os.path.join(os.path.dirname(__file__), "..", "src", "anomaly_detector.pkl"),
                    cancel_event=evt,
                )
        finally:
            shutil.rmtree(tmp_dir, ignore_errors=True)

        mgr = CsvJobManager()
        up_dir = tempfile.mkdtemp(prefix="test_cancel_mgr_")
        up_path = os.path.join(up_dir, "upload.csv")
        df.to_csv(up_path, index=False)
        mgr._worker_semaphore.acquire()
        try:
            job = mgr.submit(
                owner_user_id="owner-1",
                filename="cancel.csv",
                mode="file-only",
                include_records=False,
                upload_path=up_path,
                upload_dir=up_dir,
                total_rows=50,
                db=None,
                model_path=os.path.join(os.path.dirname(__file__), "..", "src", "anomaly_detector.pkl"),
            )
            self.assertIsNone(mgr.cancel(job["job_id"], "other-user"))
            cancelled = mgr.cancel(job["job_id"], "owner-1")
            self.assertEqual(cancelled["status"], "cancelled")
        finally:
            mgr._worker_semaphore.release()
            import time
            deadline = time.time() + 5
            while os.path.exists(up_dir) and time.time() < deadline:
                time.sleep(0.05)
            self.assertFalse(os.path.exists(up_dir))


if __name__ == "__main__":
    unittest.main()
