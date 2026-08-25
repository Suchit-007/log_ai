"""YAML-based rules engine for detection and auto-mitigation."""
import yaml
from pathlib import Path
from typing import Optional
from normalization.schema import UnifiedEvent

RULES_DIR = Path(__file__).parent / "rules"


class RulesEngine:
    """Evaluates detection rules and suggests mitigations."""

    def __init__(self):
        self.rules = []
        self._load_rules()

    def _load_rules(self):
        """Load YAML detection rules."""
        rules_file = RULES_DIR / "detection_rules.yaml"
        if rules_file.exists():
            with open(rules_file) as f:
                data = yaml.safe_load(f)
                self.rules = data.get("rules", []) if data else []

    def evaluate(self, event: UnifiedEvent) -> dict:
        """Evaluate event against all rules.

        Returns:
            dict with triggered_rules and suggested_mitigations
        """
        triggered = []
        mitigations = []

        for rule in self.rules:
            if self._matches_rule(event, rule):
                triggered.append(rule["id"])
                if "mitigation" in rule:
                    mitigations.append({
                        "rule": rule["id"],
                        "action": rule["mitigation"],
                        "description": rule.get("description", ""),
                    })

        return {
            "triggered_rules": triggered,
            "mitigations": mitigations,
        }

    def _matches_rule(self, event: UnifiedEvent, rule: dict) -> bool:
        """Check if event matches a rule's conditions."""
        conditions = rule.get("conditions", {})

        # Check severity
        if "min_severity" in conditions:
            if event.severity < conditions["min_severity"]:
                return False

        # Check threat score
        if "min_threat_score" in conditions:
            if event.threat_score < conditions["min_threat_score"]:
                return False

        # Check event action
        if "event_action" in conditions:
            if event.event_action != conditions["event_action"]:
                return False

        # Check event category
        if "event_category" in conditions:
            if event.event_category != conditions["event_category"]:
                return False

        # Check MITRE technique
        if "mitre_technique" in conditions:
            if event.mitre_technique != conditions["mitre_technique"]:
                return False

        # Check anomaly flags
        if "anomaly_flags" in conditions:
            required_flags = conditions["anomaly_flags"]
            if not any(f in (event.anomaly_flags or []) for f in required_flags):
                return False

        return True


# Singleton
rules_engine = RulesEngine()
