import os
import pickle
import numpy as np
import re
from typing import List, Dict, Any
from app.ml.trainer import train_and_save_model

# Map label index to label name
LABEL_MAP = {
    0: "Normal Traffic",
    1: "Brute Force",
    2: "Port Scan",
    3: "DDoS",
    4: "SQL Injection",
    5: "Botnet Activity"
}

SEVERITY_MAP = {
    "Normal Traffic": "Low",
    "Brute Force": "High",
    "Port Scan": "Medium",
    "DDoS": "Critical",
    "SQL Injection": "High",
    "Botnet Activity": "Critical"
}

class SecurityClassifier:
    def __init__(self):
        self.model_path = os.path.join(os.path.dirname(__file__), "models", "classifier.pkl")
        self.model = None
        self._load_model()
        
    def _load_model(self):
        # Auto-train if model does not exist
        if not os.path.exists(self.model_path):
            print("ML model pickle not found. Auto-training model...")
            try:
                train_and_save_model()
            except Exception as e:
                print(f"Error training model: {e}")
                
        if os.path.exists(self.model_path):
            try:
                with open(self.model_path, "rb") as f:
                    self.model = pickle.load(f)
            except Exception as e:
                print(f"Failed to load ML model: {e}")
                
    def extract_features(self, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Extract statistical features from parsed log list.
        """
        if not events:
            return {
                "event_count": 0, "unique_ips": 0, "unique_ports": 0,
                "failure_rate": 0.0, "payload_score": 0.0,
                "avg_packet_size": 0.0, "alert_count": 0
            }
            
        event_count = len(events)
        
        # Unique IPs
        src_ips = set()
        for e in events:
            sip = e.get("source_ip")
            if sip:
                src_ips.add(sip)
        unique_ips = len(src_ips) if src_ips else 1
        
        # Unique Ports
        ports = set()
        for e in events:
            dp = e.get("dest_port") or e.get("source_port")
            if dp:
                ports.add(dp)
        unique_ports = len(ports) if ports else 1
        
        # Failure Rate
        failures = 0
        for e in events:
            stat = str(e.get("status") or "").lower()
            act = str(e.get("action") or "").lower()
            msg = str(e.get("message") or "").lower()
            
            if (any(x in stat for x in ["fail", "block", "deny", "drop", "reject"]) or 
                any(x in act for x in ["fail", "block", "deny", "drop", "reject"]) or
                any(x in msg for x in ["failed", "denied", "blocked", "dropped", "failure", "invalid user"])):
                failures += 1
        failure_rate = failures / event_count
        
        # Payload Score
        # Look for SQL or commands or signatures in message and raw
        suspicious_patterns = [
            r"union\s+select", r"select\s+.*\s+from", r"drop\s+table", 
            r"insert\s+into", r"xp_cmdshell", r"or\s+1\s*=\s*1", 
            r"etc/passwd", r"bin/sh", r"cmd\.exe", r"/etc/shadow", 
            r"<script>", r"eval\(", r"base64_decode"
        ]
        payload_hits = 0
        for e in events:
            raw = str(e.get("raw") or "").lower()
            msg = str(e.get("message") or "").lower()
            if any(re.search(pat, raw) or re.search(pat, msg) for pat in suspicious_patterns):
                payload_hits += 1
        payload_score = payload_hits / event_count
        
        # Average Packet Size
        sizes = []
        for e in events:
            raw = str(e.get("raw") or "")
            # Try to find length or size in bytes
            len_match = re.search(r"(?:len|length|size|bytes)[:= ]*(\d+)", raw, re.IGNORECASE)
            if len_match:
                sizes.append(int(len_match.group(1)))
        
        # Fallbacks for average packet size based on logs characteristics
        if sizes:
            avg_packet_size = float(np.mean(sizes))
        else:
            # Simulated based on attack indicators
            if payload_score > 0.1:
                avg_packet_size = 250.0  # Web requests
            elif unique_ports > 30:
                avg_packet_size = 54.0   # TCP port scans (SYN packets are small)
            elif event_count > 1000:
                avg_packet_size = 1000.0 # Flood
            else:
                avg_packet_size = 84.0   # Standard network packets
                
        # Alert Count
        alerts = 0
        for e in events:
            user = str(e.get("user") or "").lower()
            act = str(e.get("action") or "").lower()
            if user == "ids" or "alert" in act or "priority" in str(e.get("status") or "").lower():
                alerts += 1
        alert_count = alerts
        
        return {
            "event_count": event_count,
            "unique_ips": unique_ips,
            "unique_ports": unique_ports,
            "failure_rate": failure_rate,
            "payload_score": payload_score,
            "avg_packet_size": avg_packet_size,
            "alert_count": alert_count
        }

    def predict(self, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Classifies the event collection and returns prediction dict.
        """
        features = self.extract_features(events)
        
        # Fallback to standard rule-based prediction if ML model couldn't load
        if self.model is None:
            return self._predict_rule_based(features)
            
        # Format feature array
        feat_arr = np.array([[
            features["event_count"],
            features["unique_ips"],
            features["unique_ports"],
            features["failure_rate"],
            features["payload_score"],
            features["avg_packet_size"],
            features["alert_count"]
        ]])
        
        try:
            probs = self.model.predict_proba(feat_arr)[0]
            pred_class_idx = int(np.argmax(probs))
            probability = float(probs[pred_class_idx])
            
            attack_type = LABEL_MAP[pred_class_idx]
            severity = SEVERITY_MAP[attack_type]
            
            # Confidence rating based on prediction probability
            if probability > 0.85:
                confidence = "High"
            elif probability > 0.60:
                confidence = "Medium"
            else:
                confidence = "Low"
                
            return {
                "attack_type": attack_type,
                "probability": probability,
                "confidence": confidence,
                "severity": severity,
                "features": features
            }
        except Exception as e:
            print(f"Prediction failed, falling back to heuristics: {e}")
            return self._predict_rule_based(features)

    def _predict_rule_based(self, features: Dict[str, Any]) -> Dict[str, Any]:
        """
        Deterministic fallback classifier based on extracted features.
        """
        attack_type = "Normal Traffic"
        probability = 0.90
        
        if features["payload_score"] > 0.15:
            attack_type = "SQL Injection"
            probability = 0.80 + (features["payload_score"] * 0.15)
        elif features["event_count"] > 1000 and features["unique_ports"] < 5:
            attack_type = "DDoS"
            probability = 0.85
        elif features["unique_ports"] > 30 and features["failure_rate"] > 0.5:
            attack_type = "Port Scan"
            probability = 0.88
        elif features["failure_rate"] > 0.70 and features["unique_ips"] <= 2:
            attack_type = "Brute Force"
            probability = 0.92
        elif features["alert_count"] > 10 and features["unique_ips"] > 3:
            attack_type = "Botnet Activity"
            probability = 0.78
            
        severity = SEVERITY_MAP[attack_type]
        
        if probability > 0.85:
            confidence = "High"
        elif probability > 0.60:
            confidence = "Medium"
        else:
            confidence = "Low"
            
        return {
            "attack_type": attack_type,
            "probability": min(probability, 1.0),
            "confidence": confidence,
            "severity": severity,
            "features": features
        }
# Singleton instance
classifier = SecurityClassifier()
