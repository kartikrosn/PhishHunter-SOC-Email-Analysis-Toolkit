import re

class HeaderAnalyzer:
    def __init__(self, headers):
        # Headers should be a dictionary. Values might be strings or lists of strings.
        self.headers = {k.lower(): v for k, v in headers.items()}
        self.results = {
            "authentication": {
                "spf": "Not Found",
                "dkim": "Not Found",
                "dmarc": "Not Found"
            },
            "spoofing": {
                "from_replyto_mismatch": False,
                "msg_id_domain_mismatch": False,
                "domain_impersonation": False
            },
            "routing": [],
            "risk_score_modifier": 0
        }
        
    def _get_header_string(self, key):
        """Safely gets a single string regardless of if header logic stored a list or string"""
        val = self.headers.get(key, "")
        if isinstance(val, list):
            return " ".join(str(v) for v in val)
        return str(val)
        
    def analyze(self):
        self._check_authentication()
        self._check_spoofing()
        self._analyze_routing()
        return self.results
        
    def _check_authentication(self):
        auth_str = self._get_header_string("authentication-results")
        if not auth_str:
            auth_str = self._get_header_string("received-spf")
            
        auth_str = auth_str.lower()
        if not auth_str:
            return # Keep "Not Found"

        # Safe regex mapping values over raw string match
        spf_match = re.search(r'spf=(\w+)', auth_str)
        if spf_match:
            val = spf_match.group(1)
            self.results["authentication"]["spf"] = val.capitalize()
            if val in ["fail", "softfail"]:
                self.results["risk_score_modifier"] += 20
        else:
            self.results["authentication"]["spf"] = "Unknown Form"
            
        dkim_match = re.search(r'dkim=(\w+)', auth_str)
        if dkim_match:
            val = dkim_match.group(1)
            self.results["authentication"]["dkim"] = val.capitalize()
            if val == "fail":
                self.results["risk_score_modifier"] += 20
        else:
            self.results["authentication"]["dkim"] = "Unknown Form"
            
        dmarc_match = re.search(r'dmarc=(\w+)', auth_str)
        if dmarc_match:
            val = dmarc_match.group(1)
            self.results["authentication"]["dmarc"] = val.capitalize()
            if val == "fail":
                self.results["risk_score_modifier"] += 30
        else:
            self.results["authentication"]["dmarc"] = "Unknown Form"

    def _check_spoofing(self):
        from_raw = self._get_header_string("from")
        from_email = self._extract_email(from_raw)
        reply_to_email = self._extract_email(self._get_header_string("reply-to"))
        msg_id = self._get_header_string("message-id")
        
        # 1. Domain Impersonation (Display Name Spoofing / Brand Impersonation)
        if from_email and from_raw:
            # Isolate the display name by removing the actual email address and angle brackets
            display_name = from_raw.replace(from_email, "").replace("<", "").replace(">", "").strip()
            from_domain = from_email.split("@")[1].lower() if "@" in from_email else ""
            
            # Condition A: Email address in display name (e.g. "CEO@company.com" <spammer@evil.com>)
            if "@" in display_name:
                self.results["spoofing"]["domain_impersonation"] = True
                self.results["risk_score_modifier"] += 35
            else:
                # Condition B: High-profile brand in display name but not in actual sending domain
                brands = ["paypal", "microsoft", "google", "apple", "amazon", "netflix", "bank"]
                for brand in brands:
                    if brand in display_name.lower() and brand not in from_domain:
                        self.results["spoofing"]["domain_impersonation"] = True
                        self.results["risk_score_modifier"] += 35
                        break

        
        if from_email and reply_to_email and from_email.lower() != reply_to_email.lower():
            self.results["spoofing"]["from_replyto_mismatch"] = True
            self.results["risk_score_modifier"] += 25
            
        if from_email and "@" in from_email and msg_id and "@" in msg_id:
            from_domain = from_email.split("@")[1].lower().strip()
            msg_id_domain = msg_id.split("@")[1].lower().strip(">")
            if from_domain != msg_id_domain:
                self.results["spoofing"]["msg_id_domain_mismatch"] = True
                self.results["risk_score_modifier"] += 15

    def _analyze_routing(self):
        received = self._get_header_string("received").lower()
        if "dynamic" in received or "broadband" in received:
            self.results["routing"].append("Suspicious routing indicating dynamic residential IP.")
            self.results["risk_score_modifier"] += 10
            
    def _extract_email(self, text):
        match = re.search(r'[\w\.-]+@[\w\.-]+', str(text))
        return match.group(0) if match else None
