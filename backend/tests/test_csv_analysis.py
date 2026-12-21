import io
import os
import sys
import unittest

import pandas as pd

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))

from src.csv_analysis import CsvAnalysisError, CsvArtifactError, _summarize_source_reasons, analyze_dataframe, validate_csv_bytes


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


if __name__ == "__main__":
    unittest.main()
