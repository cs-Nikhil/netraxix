class RiskScorer:
    def __init__(self, ml_weight=0.2, behavioral_weight=0.3, lm_weight=0.5):
        """
        Initializes the Risk Scorer with configurable weights for the prototype.
        These weights are NOT universal cybersecurity standards, but calibrated 
        for this specific synthetic dataset where Lateral Movement signatures 
        (East-West pivoting) are the most critical threat vectors.
        """
        self.ml_weight = ml_weight
        self.behavioral_weight = behavioral_weight
        self.lm_weight = lm_weight
        
        # Calibration thresholds based on Phase 4 and Phase 6 maximums
        self.max_expected_baseline = 20.0
        self.max_expected_lm = 60.0

    def calculate_risk(self, ml_is_anomaly, baseline_score, lm_score):
        """
        Generates a normalized risk score from 0-100 based on the three pipeline engines.
        """
        # 1. Normalize ML Component (Binary flag to 100/0)
        ml_comp = 100.0 if ml_is_anomaly else 0.0
        
        # 2. Normalize Behavioral Component (Caps at 100)
        beh_comp = min(100.0, (baseline_score / self.max_expected_baseline) * 100.0)
        
        # 3. Normalize Lateral Movement Component (Caps at 100)
        lm_comp = min(100.0, (lm_score / self.max_expected_lm) * 100.0)
        
        # 4. Compute Weighted Total
        raw_risk = (self.ml_weight * ml_comp) + (self.behavioral_weight * beh_comp) + (self.lm_weight * lm_comp)
        
        # When an ML anomaly is confirmed by the Isolation Forest detector, ensure minimum actionable triage risk (MEDIUM: >= 30.0)
        if ml_is_anomaly and raw_risk < 30.0:
            raw_risk = 30.0

        # Ensure hard bounds between 0 and 100
        risk_score = round(max(0.0, min(100.0, raw_risk)), 1)
        
        # 5. Determine Explainable Risk Level
        # These are prototype thresholds calibrated for proof-of-concept alert triage.
        if risk_score < 25.0:
            risk_level = "LOW"
        elif risk_score < 50.0:
            risk_level = "MEDIUM"
        elif risk_score < 75.0:
            risk_level = "HIGH"
        else:
            risk_level = "CRITICAL"
            
        return risk_score, risk_level
