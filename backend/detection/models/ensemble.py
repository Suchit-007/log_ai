"""Ensemble detector combining multiple ML models."""
import numpy as np
import logging
from .isolation_forest import IsolationForestDetector
from .random_forest import RandomForestDetector

logger = logging.getLogger(__name__)


class EnsembleDetector:
    """Combines Isolation Forest + Random Forest + rules for robust detection."""

    def __init__(self):
        self.isolation_forest = IsolationForestDetector()
        self.random_forest = RandomForestDetector()
        self.models_loaded = False

    def initialize(self):
        if_loaded = self.isolation_forest.load()
        rf_loaded = self.random_forest.load()
        if if_loaded or rf_loaded:
            self.models_loaded = True
            logger.info(f"Ensemble: IF={'ready' if if_loaded else 'absent'}, RF={'ready' if rf_loaded else 'absent'}")
        else:
            logger.warning("No pre-trained models. Using rule-based detection only.")

    def extract_features(self, event: dict) -> np.ndarray:
        return np.array([
            float(event.get("source_port", 0) or 0),
            float(event.get("dest_port", 0) or 0),
            float(event.get("severity", 0) or 0),
            float(event.get("bytes_sent", 0) or 0),
            float(event.get("bytes_received", 0) or 0),
            float(event.get("packets", 0) or 0),
            float(event.get("hour_of_day", 12)),
            1.0 if event.get("is_external", False) else 0.0,
        ])

    def detect(self, event: dict) -> tuple[float, list[str]]:
        features = self.extract_features(event)
        scores = []
        all_flags = []

        # Isolation Forest
        if self.isolation_forest.is_trained:
            score, flags = self.isolation_forest.predict(features)
            scores.append(score)
            all_flags.extend(flags)

        # Random Forest
        if self.random_forest.is_trained:
            attack_type, confidence = self.random_forest.predict(features)
            if attack_type != "normal" and confidence > 0.5:
                scores.append(confidence * 100)
                all_flags.append(f"rf:{attack_type}")

        # Rule-based (always runs)
        rule_score, rule_flags = self._rule_based_detection(event)
        scores.append(rule_score)
        all_flags.extend(rule_flags)

        final_score = sum(scores) / len(scores) if scores else rule_score
        return min(100, max(0, final_score)), list(set(all_flags))

    def _rule_based_detection(self, event: dict) -> tuple[float, list[str]]:
        score = 0.0
        flags = []

        severity = event.get("severity", 0)
        if severity >= 80:
            score += 30
            flags.append("high_severity")
        elif severity >= 50:
            score += 15
            flags.append("medium_severity")

        if event.get("event_action") in ["login_failed", "denied", "failure"]:
            score += 25
            flags.append("auth_failure")

        hour = event.get("hour_of_day", 12)
        if hour < 6 or hour > 22:
            score += 10
            flags.append("off_hours")

        if event.get("is_external"):
            score += 15
            flags.append("external_source")

        if event.get("dest_port") in [22, 23, 3389, 445, 135, 139]:
            score += 20
            flags.append("sensitive_port")

        return min(100, score), flags
