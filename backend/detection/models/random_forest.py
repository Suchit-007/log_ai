"""Random Forest classifier for known attack pattern detection."""
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
import joblib
from pathlib import Path
import logging

logger = logging.getLogger(__name__)

MODEL_DIR = Path(__file__).parent.parent.parent / "data" / "models"
MODEL_DIR.mkdir(parents=True, exist_ok=True)


class RandomForestDetector:
    """Supervised classifier for known attack patterns."""

    def __init__(self):
        self.model = None
        self.label_encoder = LabelEncoder()
        self.is_trained = False
        self.attack_labels = [
            "normal", "brute_force", "port_scan", "data_exfiltration",
            "privilege_escalation", "lateral_movement", "c2_communication",
        ]

    def train(self, features: np.ndarray, labels: np.ndarray):
        """Train on labeled attack data."""
        if len(features) < 10:
            logger.warning("Not enough data to train Random Forest")
            return

        self.label_encoder.fit(labels)
        encoded_labels = self.label_encoder.transform(labels)

        self.model = RandomForestClassifier(
            n_estimators=100,
            max_depth=10,
            random_state=42,
            class_weight="balanced",
        )
        self.model.fit(features, encoded_labels)
        self.is_trained = True

        joblib.dump(self.model, MODEL_DIR / "random_forest.pkl")
        joblib.dump(self.label_encoder, MODEL_DIR / "rf_label_encoder.pkl")
        logger.info(f"Random Forest trained on {len(features)} samples")

    def load(self):
        """Load pre-trained model."""
        model_path = MODEL_DIR / "random_forest.pkl"
        encoder_path = MODEL_DIR / "rf_label_encoder.pkl"
        if model_path.exists() and encoder_path.exists():
            self.model = joblib.load(model_path)
            self.label_encoder = joblib.load(encoder_path)
            self.is_trained = True
            return True
        return False

    def predict(self, features: np.ndarray) -> tuple[str, float]:
        """Predict attack type and confidence.

        Returns:
            tuple: (predicted_attack_type, confidence 0-1)
        """
        if not self.is_trained or self.model is None:
            return "unknown", 0.0

        scaled = features.reshape(1, -1) if features.ndim == 1 else features
        prediction = self.model.predict(scaled)
        proba = self.model.predict_proba(scaled)

        attack_type = self.label_encoder.inverse_transform(prediction)[0]
        confidence = float(np.max(proba))

        return attack_type, confidence
