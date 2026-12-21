import os
import sys
import tempfile
import unittest

import numpy as np
import pandas as pd

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from src.anomaly_detector import AnomalyDetector
from src.evaluation import chronological_host_split, evaluate_predictions, select_threshold, sweep_thresholds


class TestEvaluationProtocol(unittest.TestCase):
    def setUp(self):
        rows = []
        for host in ("a", "b"):
            for i in range(10):
                rows.append({"Source_IP": host, "Timestamp": pd.Timestamp("2026-01-01") + pd.Timedelta(minutes=i), "value": i})
        self.df = pd.DataFrame(rows)

    def test_split_is_chronological_and_disjoint(self):
        parts = chronological_host_split(self.df)
        self.assertEqual([len(parts[name]) for name in ("train", "validation", "test")], [12, 4, 4])
        for host in ("a", "b"):
            ends = [parts[name].loc[parts[name].Source_IP == host, "Timestamp"] for name in ("train", "validation", "test")]
            self.assertLess(ends[0].max(), ends[1].min())
            self.assertLess(ends[1].max(), ends[2].min())
        self.assertEqual(len(set(parts["train"].index) & set(parts["test"].index)), 0)

    def test_metric_calculation_includes_fnr(self):
        result = evaluate_predictions([0, 0, 1, 1], [0.5, -0.5, -0.2, 0.5], -0.1)
        self.assertEqual((result["TN"], result["FP"], result["FN"], result["TP"]), (1, 1, 1, 1))
        self.assertEqual(result["false_negative_rate"], 0.5)

    def test_threshold_selection_uses_only_candidates(self):
        table = sweep_thresholds([0, 0, 1, 1], [0.5, 0.4, -0.2, -0.3], [-0.3, 0.0, 0.4])
        selected = select_threshold(table, max_fpr=0.5)
        self.assertIn(selected, {-0.3, 0.0, 0.4})

    def test_model_trains_on_supplied_rows_and_round_trips(self):
        features = AnomalyDetector().features
        data = pd.DataFrame(np.ones((4, len(features))), columns=features)
        detector = AnomalyDetector(n_estimators=10).fit(data)
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "model.pkl")
            detector.save(path)
            loaded = AnomalyDetector.load(path)
            self.assertEqual(loaded.features, detector.features)
            self.assertEqual(loaded.config, detector.config)
            self.assertEqual(loaded.predict(data), detector.predict(data))


if __name__ == "__main__":
    unittest.main()
