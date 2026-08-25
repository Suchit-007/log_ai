"""Detection engine orchestrator — wires parsed fields to ML + rules."""
import logging
from datetime import datetime
from .models.ensemble import EnsembleDetector
from normalization.schema import UnifiedEvent

logger = logging.getLogger(__name__)

# Known sensitive ports
SENSITIVE_PORTS = {22, 23, 3389, 445, 135, 139, 3306, 5432, 27017, 6379, 1433}

# Private IP ranges
PRIVATE_PREFIXES = ("10.", "172.16.", "172.17.", "172.18.", "172.19.",
                    "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
                    "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
                    "172.30.", "172.31.", "192.168.", "127.", "0.")


def is_external_ip(ip: str | None) -> bool:
    if not ip:
        return False
    return not any(ip.startswith(p) for p in PRIVATE_PREFIXES)


class DetectionEngine:
    """Orchestrates detection across ML models and rule-based checks."""

    def __init__(self):
        self.ensemble = EnsembleDetector()

    def initialize(self):
        self.ensemble.initialize()
        logger.info("Detection engine initialized")

    def analyze_event(self, event: UnifiedEvent) -> UnifiedEvent:
        """Analyze event, update threat_score + anomaly_flags + MITRE mapping."""
        # Build feature dict from whatever fields the parser populated
        feature_dict = self._build_features(event)
        threat_score, anomaly_flags = self.ensemble.detect(feature_dict)

        # Boost score for brute-force patterns (multiple failures = higher score)
        if event.event_action in ("login_failed", "denied", "failure"):
            threat_score = max(threat_score, 40)
            if "auth_failure" not in anomaly_flags:
                anomaly_flags.append("auth_failure")

        # Boost for external + sensitive port
        if is_external_ip(event.source_ip) and event.dest_port in SENSITIVE_PORTS:
            threat_score = max(threat_score, 55)
            if "external_source" not in anomaly_flags:
                anomaly_flags.append("external_source")
            if "sensitive_port" not in anomaly_flags:
                anomaly_flags.append("sensitive_port")

        # External source
        if is_external_ip(event.source_ip):
            if "external_source" not in anomaly_flags:
                anomaly_flags.append("external_source")

        # Off-hours
        hour = event.timestamp.hour if event.timestamp else 12
        if hour < 6 or hour > 22:
            threat_score = max(threat_score, threat_score + 10)
            if "off_hours" not in anomaly_flags:
                anomaly_flags.append("off_hours")

        # High severity from parser
        if event.severity >= 70:
            threat_score = max(threat_score, 60)
            if "high_severity" not in anomaly_flags:
                anomaly_flags.append("high_severity")

        event.threat_score = min(100, threat_score)
        event.anomaly_flags = anomaly_flags
        mitre = self._map_mitre(event, anomaly_flags)
        event.mitre_technique = mitre["technique"]
        event.mitre_tactic = mitre["tactic"]
        return event

    def _build_features(self, event: UnifiedEvent) -> dict:
        """Build feature dict for ensemble detector from event fields."""
        return {
            "source_port": event.source_port or 0,
            "dest_port": event.dest_port or 0,
            "severity": event.severity or 0,
            "bytes_sent": 0,
            "bytes_received": 0,
            "packets": 0,
            "hour_of_day": event.timestamp.hour if event.timestamp else 12,
            "is_external": is_external_ip(event.source_ip),
            "event_action": event.event_action or "",
        }

    def _map_mitre(self, event: UnifiedEvent, flags: list) -> dict:
        """Map event to MITRE ATT&CK technique."""
        if "auth_failure" in flags:
            return {"technique": "T1110", "tactic": "Credential Access"}
        if "sensitive_port" in flags:
            return {"technique": "T1046", "tactic": "Discovery"}
        if "off_hours" in flags and "high_severity" in flags:
            return {"technique": "T1078", "tactic": "Persistence"}
        if event.event_action in ("denied", "blocked"):
            if is_external_ip(event.source_ip):
                return {"technique": "T1190", "tactic": "Initial Access"}
            return {"technique": "T1046", "tactic": "Discovery"}
        if "external_source" in flags:
            return {"technique": "T1071", "tactic": "Command and Control"}
        return {"technique": "T1071", "tactic": "Command and Control"}
