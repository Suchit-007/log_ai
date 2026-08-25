"""Explainable AI module — translates model decisions to plain English."""
from normalization.schema import UnifiedEvent


class XAIExplainer:
    """Generates human-readable explanations for ML detections."""

    def explain(self, event: UnifiedEvent) -> str:
        """Generate a plain-English explanation of why this event was flagged."""
        parts = []

        # Source info
        if event.source_ip:
            source_desc = self._describe_source(event.source_ip)
            parts.append(f"Source: {event.source_ip} ({source_desc})")

        # Destination
        if event.dest_ip and event.dest_port:
            parts.append(f"Target: {event.dest_ip}:{event.dest_port}")

        # What happened
        if event.event_action:
            action_desc = self._describe_action(event.event_action)
            parts.append(f"Action: {action_desc}")

        # Anomaly flags
        if event.anomaly_flags:
            flag_descriptions = [self._describe_flag(f) for f in event.anomaly_flags]
            parts.append(f"Anomalies detected: {', '.join(flag_descriptions)}")

        # MITRE mapping
        if event.mitre_technique:
            parts.append(f"MITRE ATT&CK: {event.mitre_technique} ({event.mitre_tactic})")

        # Score context
        score = event.threat_score
        if score >= 70:
            parts.append(f"Threat level: HIGH ({score:.0f}/100) — immediate investigation recommended")
        elif score >= 40:
            parts.append(f"Threat level: MEDIUM ({score:.0f}/100) — should be reviewed")
        else:
            parts.append(f"Threat level: LOW ({score:.0f}/100) — monitor")

        return ". ".join(parts) + "."

    def _describe_source(self, ip: str) -> str:
        """Describe the source IP."""
        if ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("172."):
            return "internal network"
        return "external (untrusted)"

    def _describe_action(self, action: str) -> str:
        """Describe the event action."""
        action_map = {
            "login_failed": "Failed login attempt",
            "denied": "Access denied",
            "failure": "Operation failed",
            "success": "Operation succeeded",
            "created": "Resource created",
            "deleted": "Resource deleted",
            "modified": "Resource modified",
            "blocked": "Traffic blocked",
        }
        return action_map.get(action, action.replace("_", " ").title())

    def _describe_flag(self, flag: str) -> str:
        """Describe an anomaly flag."""
        flag_map = {
            "isolation_forest_anomaly": "statistical anomaly (Isolation Forest)",
            "high_severity_anomaly": "unusually high severity for this source",
            "off_hours_activity": "activity outside normal business hours",
            "auth_failure": "authentication failure",
            "high_severity": "high severity event",
            "medium_severity": "medium severity event",
            "off_hours": "off-hours activity",
            "external_source": "external/untrusted source",
            "sensitive_port": "targeting sensitive service port",
        }
        return flag_map.get(flag, flag.replace("_", " "))


# Singleton
xai_explainer = XAIExplainer()
