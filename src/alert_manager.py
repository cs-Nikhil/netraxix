import uuid
from datetime import datetime, timezone

class AlertManager:
    def __init__(self):
        self.alerts = []
        self.lm_alert_threshold = 30.0
        
    def generate_alert(self, event, risk_score, risk_level, ml_score, baseline_score, lm_score, reasons):
        """
        Constructs a standardized alert object containing all required forensic context.
        """
        # Determine Alert Type based on leading indicators
        if lm_score >= self.lm_alert_threshold or risk_level in ["HIGH", "CRITICAL"]:
            alert_type = "Potential Lateral Movement"
        elif baseline_score > 5.0 or ml_score:
            alert_type = "Behavioral Anomaly"
        else:
            alert_type = "Informational / Baseline Deviation"
            
        alert = {
            "Alert_ID": str(uuid.uuid4()),
            "Event_Timestamp": str(event.get('Timestamp', 'N/A')),
            "Source_IP": event.get('Source_IP', 'Unknown'),
            "Destination_IP": event.get('Destination_IP', 'Multiple'),
            "Alert_Type": alert_type,
            "Risk_Score": risk_score,
            "Risk_Level": risk_level,
            "Anomaly_Score": ml_score,
            "Behavioral_Score": baseline_score,
            "Lateral_Movement_Score": lm_score,
            "Reasons": reasons,
            "Status": "NEW",
            "Created_Timestamp": datetime.now(timezone.utc).isoformat()
        }
        
        self.alerts.append(alert)
        return alert

    def format_alert_string(self, alert):
        """
        Formats the alert into a highly readable block for analysts.
        """
        output = [
            f"{alert['Risk_Level']} RISK IDS ALERT",
            f"{alert['Alert_Type']}",
            "",
            "Source:",
            f"{alert['Source_IP']}",
            "",
            "Risk Score:",
            f"{alert['Risk_Score']}/100",
            "",
            "Reasons:"
        ]
        
        for reason in alert['Reasons']:
            output.append(f"* {reason}")
            
        output.extend([
            "",
            f"Alert ID: {alert['Alert_ID']}",
            f"Event Time: {alert['Event_Timestamp']}",
            f"Target: {alert['Destination_IP']}",
            "---"
        ])
        
        return "\n".join(output)

if __name__ == "__main__":
    # Quick demonstration of the format
    manager = AlertManager()
    
    mock_event = {
        "Timestamp": "2026-09-10 08:51:00",
        "Source_IP": "192.168.1.15",
        "Destination_IP": "192.168.1.45"
    }
    
    reasons = [
        "Multiple new internal destinations",
        "Unusual port activity",
        "Connection frequency above baseline",
        "ML anomaly detected"
    ]
    
    alert = manager.generate_alert(
        event=mock_event,
        risk_score=87.5,
        risk_level="CRITICAL",
        ml_score=True,
        baseline_score=15.0,
        lm_score=55.0,
        reasons=reasons
    )
    
    print(manager.format_alert_string(alert))
