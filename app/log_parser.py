import re
import json
from datetime import datetime
from typing import Dict, Any

class LogParser:
    @staticmethod
    def parse_log(raw_message: str, log_format: str) -> Dict[str, Any]:
        parsers = {
            "pfsense": LogParser.parse_pfsense,
            "auth": LogParser.parse_auth,
            "network": LogParser.parse_network,
            "custom": LogParser.parse_custom
        }
        parser = parsers.get(log_format.lower())
        if not parser:
            raise ValueError(f"Unsupported log format: {log_format}")
        return parser(raw_message)

    @staticmethod
    def parse_pfsense(raw: str) -> Dict[str, Any]:
        is_blocked = "block" in raw.lower()
        ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', raw)
        return {
            "timestamp": datetime.utcnow(),
            "source_ip": ips[0] if len(ips) > 0 else None,
            "destination_ip": ips[1] if len(ips) > 1 else None,
            "event_type": "firewall_block" if is_blocked else "firewall_pass",
            "severity": "high" if is_blocked else "info",
            "parsed_data": {"format": "pfsense"}
        }

    @staticmethod
    def parse_auth(raw: str) -> Dict[str, Any]:
        is_failed = "failed" in raw.lower()
        ip_match = re.search(r'from\s+([\d\.]+)', raw)
        return {
            "timestamp": datetime.utcnow(),
            "source_ip": ip_match.group(1) if ip_match else None,
            "destination_ip": None,
            "event_type": "login_failure" if is_failed else "login_success",
            "severity": "medium" if is_failed else "low",
            "parsed_data": {"format": "auth"}
        }

    @staticmethod
    def parse_network(raw: str) -> Dict[str, Any]:
        ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', raw)
        return {
            "timestamp": datetime.utcnow(),
            "source_ip": ips[0] if len(ips) > 0 else None,
            "destination_ip": ips[1] if len(ips) > 1 else None,
            "event_type": "connection",
            "severity": "low",
            "parsed_data": {"format": "network"}
        }

    @staticmethod
    def parse_custom(raw: str) -> Dict[str, Any]:
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            data = {}
        return {
            "timestamp": datetime.utcnow(),
            "source_ip": data.get("src"),
            "destination_ip": data.get("dst"),
            "event_type": data.get("event", "custom_event"),
            "severity": data.get("sev", "low"),
            "parsed_data": data
        }