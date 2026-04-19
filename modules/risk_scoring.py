class RiskScorer:
    def __init__(self, header_results, ioc_results, threat_intel_results):
        self.header_results = header_results
        self.ioc_results = ioc_results
        self.threat_intel_results = threat_intel_results
        self.total_score = 0
        self.reasons = []
        
    def calculate(self):
        # Base scoring off headers
        score_mod = self.header_results.get("risk_score_modifier", 0)
        if score_mod > 0:
            self.total_score += score_mod
            self.reasons.append(f"Header anomalies detected (Modifiers: +{score_mod})")
            
        # Scoring off IOCs
        suspicious_flags = self.ioc_results.get("suspicious_flags", [])
        if suspicious_flags:
            self.total_score += len(suspicious_flags) * 15
            self.reasons.append(f"Suspicious URL patterns detected ({len(suspicious_flags)} flags)")
            
        # Scoring off Intel
        ti_score = self.threat_intel_results.get("summary_risk", 0)
        if ti_score > 0:
            self.total_score += ti_score
            self.reasons.append(f"Threat Intelligence found malicious/suspicious indicators (Score: +{ti_score})")
            
        # Cap score at 100
        self.total_score = min(self.total_score, 100)
        
        # Classification
        classification = "Safe"
        if self.total_score >= 70:
            classification = "Phishing"
        elif self.total_score >= 30:
            classification = "Suspicious"
            
        # Remediation Steps based on classification
        remediation_steps = []
        if classification == "Phishing":
            remediation_steps = [
                "DO NOT click on any links or download any attachments.",
                "Delete the email immediately from your inbox.",
                "Block the sender's email address.",
                "If you interacted with any links or attachments, disconnect your device from the network immediately and run a full antivirus scan.",
                "Report this incident to your IT or security team."
            ]
        elif classification == "Suspicious":
            remediation_steps = [
                "Verify the sender's identity through a secondary communication channel (e.g., phone call).",
                "Do not click links; manually type the expected URL into your browser.",
                "Inspect attachments carefully. Do not open unexpected files.",
                "If unsure, contact your IT support desk before interacting with the email."
            ]
        else:
            remediation_steps = [
                "No immediate action required.",
                "Standard security awareness: always verify sender email and hover over links before clicking."
            ]
            
        return {
            "score": self.total_score,
            "classification": classification,
            "reasons": self.reasons,
            "remediation_steps": remediation_steps
        }
