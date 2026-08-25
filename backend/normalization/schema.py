"""OCSF-Inspired Unified Event Schema"""
from datetime import datetime
from typing import Optional, Any
from pydantic import BaseModel, Field
import uuid


class UnifiedEvent(BaseModel):
    """Canonical event schema normalized from any log source."""
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime
    received_at: datetime = Field(default_factory=datetime.utcnow)

    # Source identification
    source_ip: Optional[str] = None
    source_port: Optional[int] = None
    source_name: Optional[str] = None
    source_type: Optional[str] = None

    # Destination
    dest_ip: Optional[str] = None
    dest_port: Optional[int] = None

    # User
    user_name: Optional[str] = None
    user_domain: Optional[str] = None

    # Event classification
    event_category: str = "unknown"  # network, authentication, process, system, web
    event_action: Optional[str] = None  # login, denied, created, deleted, etc.
    event_outcome: Optional[str] = None  # success, failure, error
    severity: int = 0  # 0-100

    # Network
    protocol: Optional[str] = None
    bytes_sent: Optional[int] = None
    bytes_received: Optional[int] = None
    packets: Optional[int] = None

    # Process
    process_name: Optional[str] = None
    process_id: Optional[int] = None
    command_line: Optional[str] = None

    # Web
    http_method: Optional[str] = None
    http_url: Optional[str] = None
    http_status: Optional[int] = None
    http_user_agent: Optional[str] = None

    # File
    file_name: Optional[str] = None
    file_path: Optional[str] = None
    file_hash: Optional[str] = None

    # Raw data preservation
    original_event: dict = Field(default_factory=dict)
    raw_format: Optional[str] = None
    raw_source: Optional[str] = None

    # ML outputs
    threat_score: float = 0.0
    anomaly_flags: list = Field(default_factory=list)
    mitre_technique: Optional[str] = None
    mitre_tactic: Optional[str] = None

    # Blockchain
    event_hash: Optional[str] = None

    # Enrichment
    geo_country: Optional[str] = None
    geo_city: Optional[str] = None
    geo_lat: Optional[float] = None
    geo_lon: Optional[float] = None
    threat_intel: Optional[dict] = None

    # Metadata
    parser_version: str = "1.0"
    schema_version: str = "1.0"
    tags: list = Field(default_factory=list)

    class Config:
        json_encoders = {
            datetime: lambda v: v.isoformat()
        }
