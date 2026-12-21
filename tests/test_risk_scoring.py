import unittest
import sys
import os

# Add src to path
sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))
from src.risk_scoring import RiskScorer
from src.alert_manager import AlertManager
from src.lateral_movement import LateralMovementDetector

class TestRiskScoring(unittest.TestCase):
    def setUp(self):
        # Default weights: ML=0.2, Behav=0.3, LM=0.5
        # Max baseline=20.0, Max LM=60.0
        self.scorer = RiskScorer()

    def test_low_risk(self):
        # Normal behavior, no anomaly, 0 LM score
        ml_is_anomaly = False
        baseline_score = 2.0  # (2/20)*100 = 10 -> * 0.3 = 3.0 pts
        lm_score = 0.0
        
        score, level = self.scorer.calculate_risk(ml_is_anomaly, baseline_score, lm_score)
        self.assertEqual(score, 3.0)
        self.assertEqual(level, "LOW")

    def test_high_risk_bounds(self):
        # Severe anomaly capping out the metrics
        ml_is_anomaly = True # 100 * 0.2 = 20 pts
        baseline_score = 25.0 # Caps at 20 -> 100 * 0.3 = 30 pts
        lm_score = 70.0 # Caps at 60 -> 100 * 0.5 = 50 pts
        
        score, level = self.scorer.calculate_risk(ml_is_anomaly, baseline_score, lm_score)
        
        # Max score shouldn't exceed 100
        self.assertEqual(score, 100.0)
        self.assertEqual(level, "CRITICAL")

    def test_medium_risk(self):
        # ML anomaly but no LM indicators
        ml_is_anomaly = True # 20 pts
        baseline_score = 10.0 # 50% of max -> 15 pts
        lm_score = 5.0 # ~8% of max -> ~4 pts
        # Total ~39 pts -> MEDIUM
        
        score, level = self.scorer.calculate_risk(ml_is_anomaly, baseline_score, lm_score)
        
        self.assertTrue(25.0 <= score < 50.0)
        self.assertEqual(level, "MEDIUM")

class TestAlertManager(unittest.TestCase):
    def setUp(self):
        self.manager = AlertManager()

    def test_alert_generation(self):
        mock_event = {
            "Timestamp": "2026-09-10 10:00:00",
            "Source_IP": "192.168.1.50",
            "Destination_IP": "192.168.1.100"
        }
        
        alert = self.manager.generate_alert(
            event=mock_event,
            risk_score=60.0,
            risk_level="HIGH",
            ml_score=True,
            baseline_score=10.0,
            lm_score=35.0,
            reasons=["Unusual port"]
        )
        
        self.assertEqual(alert["Risk_Score"], 60.0)
        self.assertEqual(alert["Risk_Level"], "HIGH")
        self.assertEqual(alert["Status"], "NEW")
        self.assertIn("Alert_ID", alert)
        self.assertEqual(alert["Alert_Type"], "Potential Lateral Movement")

class TestLateralMovementDetector(unittest.TestCase):
    def test_lm_score_excludes_ml_and_baseline_scores(self):
        class MockBaseline:
            stats = {
                "Internal_Connection_Count_15m": {"median": 0, "mad": 1},
                "Connection_Count_15m": {"median": 2, "mad": 1},
            }

            def evaluate(self, event):
                return {"score": 10.0, "reasons": ["Generic baseline deviation"]}

        detector = LateralMovementDetector({"192.168.1.10": MockBaseline()})
        event = {
            "Source_IP": "192.168.1.10",
            "ml_is_anomaly": True,
            "New_Destinations_15m": 0,
            "Internal_Connection_Count_15m": 0,
            "Destination_Diversity_15m": 0.0,
            "Connection_Count_15m": 2,
        }

        result = detector.evaluate_event(event)

        self.assertEqual(result["score"], 0.0)
        self.assertFalse(result["is_lm"])
        self.assertNotIn("Generic baseline deviation", result["reasons"])

    def test_combined_lm_rules_cross_decoupled_threshold(self):
        class MockBaseline:
            stats = {
                "Internal_Connection_Count_15m": {"median": 2, "mad": 1},
                "Connection_Count_15m": {"median": 2, "mad": 1},
            }

        detector = LateralMovementDetector({"192.168.1.10": MockBaseline()})
        event = {
            "Source_IP": "192.168.1.10",
            "New_Destinations_15m": 2,
            "Internal_Connection_Count_15m": 12,
            "Destination_Diversity_15m": 0.5,
            "Connection_Count_15m": 12,
        }

        result = detector.evaluate_event(event)

        self.assertEqual(result["score"], 35.0)
        self.assertTrue(result["is_lm"])

if __name__ == "__main__":
    unittest.main()
