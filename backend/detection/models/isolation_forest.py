"""Isolation Forest for anomaly detection."""
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
import joblib
from pathlib import Path
import logging

logger = logging.getLogger(__name__)

MODEL_DIR = Path(__file__).parent.parent.parent / "data" / "models"
MODEL_DIR.mkdir(parents=True, exist_ok=True)


class IsolationForestDetector:
    """Unsupervised anomaly detector using Isolation Forest."""

    def __init__(self):
        self.model = None
        self.scaler = StandardScaler()
        self.is_trained = False
        self.feature_names = [
            "source_port", "dest_port", "severity", "bytes_sent",
            "bytes_received", "packets", "hour_of_day", "is_external",
        ]

    def train(self, features: np.ndarray):
        """Train the model on baseline data."""
        if len(features) < 10:
            logger.warning("Not enough data to train Isolation Forest")
            return

        scaled = self.scaler.fit_transform(features)
        self.model = IsolationForest(
            n_estimators=100,
            contamination=0.1,
            max_samples="auto",
            random_state=42,
        )
        self.model.fit(scaled)
        self.is_trained = True

        # Save model
        joblib.dump(self.model, MODEL_DIR / "isolation_forest.pkl")
        joblib.dump(self.scaler, MODEL_DIR / "scaler.pkl")
        logger.info(f"Isolation Forest trained on {len(features)} samples")

    def load(self):
        """Load pre-trained model."""
        model_path = MODEL_DIR / "isolation_forest.pkl"
        scaler_path = MODEL_DIR / "scaler.pkl"
        if model_path.exists() and scaler_path.exists():
            self.model = joblib.load(model_path)
            self.scaler = joblib.load(scaler_path)
            self.is_trained = True
            return True
        return False

    def predict(self, features: np.ndarray) -> tuple[float, list[str]]:
        """Predict anomaly score and flags.

        Returns:
            tuple: (score 0-100, list of anomaly flags)
        """
        if not self.is_trained or self.model is None:
            return 0.0, []

        scaled = self.scaler.transform(features.reshape(1, -1) if features.ndim == 1 else features)
        prediction = self.model.predict(scaled)
        score_raw = self.model.score_samples(scaled)[0]

        # Convert score to 0-100 (lower score = more anomalous)
        score = max(0, min(100, (1 - (score_raw + 0.5)) * 200))

        flags = []
        if prediction[0] == -1:
            flags.append("isolation_forest_anomaly")
            if features[2] > 70:  # severity > 70
                flags.append("high_severity_anomaly")
            if features[6] < 6 or features[6] > 22:  # off-hours
                flags.append("off_hours_activity")

        return float(score), flags
