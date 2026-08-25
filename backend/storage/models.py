"""Database models."""
from datetime import datetime
from sqlalchemy import Column, String, Integer, Float, DateTime, JSON, Text, Index
from .database import Base


class Event(Base):
    __tablename__ = "events"

    id = Column(String(36), primary_key=True)
    timestamp = Column(DateTime, nullable=False, index=True)
    received_at = Column(DateTime, default=datetime.utcnow)

    # Source
    source_ip = Column(String(45), index=True)
    source_port = Column(Integer)
    source_name = Column(String(255))
    source_type = Column(String(100))

    # Destination
    dest_ip = Column(String(45))
    dest_port = Column(Integer)

    # User
    user_name = Column(String(255))

    # Event
    event_category = Column(String(50), index=True)
    event_action = Column(String(100))
    event_outcome = Column(String(50))
    severity = Column(Integer, default=0, index=True)

    # Network
    protocol = Column(String(20))

    # Raw data
    original_event = Column(JSON, nullable=False)
    raw_format = Column(String(50))
    raw_source = Column(String(255))

    # ML outputs
    threat_score = Column(Float, default=0.0, index=True)
    anomaly_flags = Column(JSON, default=list)
    mitre_technique = Column(String(20))
    mitre_tactic = Column(String(100))

    # Blockchain
    event_hash = Column(String(64))

    # Enrichment
    geo_country = Column(String(50))
    geo_city = Column(String(100))

    # Metadata
    parser_version = Column(String(20), default="1.0")
    schema_version = Column(String(20), default="1.0")

    __table_args__ = (
        Index("idx_events_time_severity", "timestamp", "severity"),
        Index("idx_events_threat_score", "threat_score"),
    )


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(String(36), primary_key=True)
    event_id = Column(String(36), index=True)
    timestamp = Column(DateTime, default=datetime.utcnow, index=True)
    severity = Column(String(20), index=True)
    title = Column(String(255))
    description = Column(Text)
    mitre_technique = Column(String(20))
    mitre_tactic = Column(String(100))
    threat_score = Column(Float)
    status = Column(String(20), default="active")  # active, investigating, resolved
    xai_explanation = Column(Text)
    auto_mitigation = Column(JSON)
    acknowledged = Column(String(36), default=None)


class AuditChain(Base):
    __tablename__ = "audit_chain"

    id = Column(Integer, primary_key=True, autoincrement=True)
    batch_id = Column(String(36), index=True)
    merkle_root = Column(String(64))
    event_count = Column(Integer)
    timestamp = Column(DateTime, default=datetime.utcnow)
    previous_hash = Column(String(64))
    chain_hash = Column(String(64))
    verified = Column(Integer, default=1)  # 1=valid, 0=tampered
