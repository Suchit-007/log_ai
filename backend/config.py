"""ULFP Configuration"""
import os
from pathlib import Path

BASE_DIR = Path(__file__).parent.parent
DATA_DIR = BASE_DIR / "data"
DATA_DIR.mkdir(exist_ok=True)

# Database
DATABASE_URL = os.getenv("DATABASE_URL", f"sqlite+aiosqlite:///{DATA_DIR}/ulpf.db")

# Ingestion
SYSLOG_HOST = os.getenv("SYSLOG_HOST", "0.0.0.0")
SYSLOG_PORT = int(os.getenv("SYSLOG_PORT", "514"))
API_HOST = os.getenv("API_HOST", "0.0.0.0")
API_PORT = int(os.getenv("API_PORT", "8000"))

# Detection
ANOMALY_THRESHOLD = float(os.getenv("ANOMALY_THRESHOLD", "0.7"))
THREAT_SCORE_HIGH = 70
THREAT_SCORE_MEDIUM = 40
THREAT_SCORE_LOW = 10

# Blockchain
HASH_ALGORITHM = "sha256"
MERKLE_BATCH_SIZE = 100

# Retention
DEFAULT_RETENTION_DAYS = 180

# Logging
LOG_LEVEL = os.getenv("LOG_LEVEL", "INFO")
