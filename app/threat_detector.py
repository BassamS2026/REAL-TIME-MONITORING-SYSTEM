import math
from datetime import datetime, timedelta
from typing import Dict, Any, List, Optional

class ThreatDetector:
    # In-memory sliding window trackers (for production, use Redis)
    auth_failure_tracker: Dict[str, List[datetime]] = {}
    ip_traffic_tracker: Dict[str, List[datetime]] = {}
    
    # Example mock blacklist
    BLACKLISTED_IPS = {"198.51.100.42", "203.0.113.99"}

    @classmethod
    def evaluate_log(cls, parsed_log: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """
        Evaluates a parsed log against threat detection rules and computes score.
        """
        score = 0
        rules_triggered = []
        src_ip = parsed_log.get("source_ip")
        event_type = parsed_log.get("event_type", "").lower()
        now = datetime.utcnow()

        # 1. Network Traffic Rules: Blacklisted IP
        if src_ip in cls.BLACKLISTED_IPS:
            score += 50
            rules_triggered.append("Blacklisted IP Activity")

        # 2. Authentication Rules: 5+ failed logins in 1 minute
        if "login_failure" in event_type and src_ip:
            cls.auth_failure_tracker.setdefault(src_ip, [])
            # Keep only timestamps within the last 60 seconds
            cls.auth_failure_tracker[src_ip] = [
                t for t in cls.auth_failure_tracker[src_ip] if now - t < timedelta(minutes=1)
            ]
            cls.auth_failure_tracker[src_ip].append(now)
            
            if len(cls.auth_failure_tracker[src_ip]) >= 5:
                score += 30
                rules_triggered.append("Brute Force / Multiple Auth Failures (>=5 in 1m)")

        # 3. Firewall Rules: Firewall blocks
        if "firewall_block" in event_type:
            score += 20
            rules_triggered.append("Firewall Block Event")

        # 4. Code-Based Anomaly Detection (Step 9): > 3 standard deviations from rolling mean
        if src_ip and cls._check_anomaly(src_ip, now):
            score += 40
            rules_triggered.append("Statistical Traffic Anomaly (>3 StdDev)")

        # Cap score at 100 max
        score = min(score, 100)

        if score > 0:
            severity = cls._get_severity_level(score)
            return {
                "threat_type": " | ".join(rules_triggered),
                "threat_score": float(score),
                "severity": severity,
                "description": f"Triggered rules: {', '.join(rules_triggered)} from IP {src_ip or 'unknown'}"
            }

        return None

    @classmethod
    def _check_anomaly(cls, ip: str, current_time: datetime) -> bool:
        """Sliding window tracking for traffic spikes."""
        cls.ip_traffic_tracker.setdefault(ip, [])
        # Keep window of last 10 minutes
        cls.ip_traffic_tracker[ip] = [
            t for t in cls.ip_traffic_tracker[ip] if current_time - t < timedelta(minutes=10)
        ]
        cls.ip_traffic_tracker[ip].append(current_time)
        
        history = [len(timestamps) for timestamps in cls.ip_traffic_tracker.values()]
        if len(history) < 3:
            return False

        mean = sum(history) / len(history)
        variance = sum((x - mean) ** 2 for x in history) / len(history)
        std_dev = math.sqrt(variance)

        current_count = len(cls.ip_traffic_tracker[ip])
        if std_dev > 0 and (current_count - mean) / std_dev > 3.0:
            return True
        return False

    @staticmethod
    def _get_severity_level(score: float) -> str:
        if score <= 30:
            return "Low"
        elif score <= 60:
            return "Medium"
        elif score <= 80:
            return "High"
        else:
            return "Critical"