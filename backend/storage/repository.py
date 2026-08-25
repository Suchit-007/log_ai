"""Repository for database operations."""
from datetime import datetime, timedelta
from typing import Optional
from sqlalchemy import select, func, desc
from sqlalchemy.ext.asyncio import AsyncSession
from .models import Event, Alert, AuditChain
from normalization.schema import UnifiedEvent


class EventRepository:
    def __init__(self, session: AsyncSession):
        self.session = session

    async def save_event(self, event: UnifiedEvent) -> Event:
        """Save a unified event to the database."""
        db_event = Event(
            id=event.id,
            timestamp=event.timestamp,
            received_at=event.received_at,
            source_ip=event.source_ip,
            source_port=event.source_port,
            source_name=event.source_name,
            source_type=event.source_type,
            dest_ip=event.dest_ip,
            dest_port=event.dest_port,
            user_name=event.user_name,
            event_category=event.event_category,
            event_action=event.event_action,
            event_outcome=event.event_outcome,
            severity=event.severity,
            protocol=event.protocol,
            original_event=event.original_event,
            raw_format=event.raw_format,
            raw_source=event.raw_source,
            threat_score=event.threat_score,
            anomaly_flags=event.anomaly_flags,
            mitre_technique=event.mitre_technique,
            mitre_tactic=event.mitre_tactic,
            event_hash=event.event_hash,
            geo_country=event.geo_country,
            geo_city=event.geo_city,
        )
        self.session.add(db_event)
        await self.session.commit()
        return db_event

    async def save_events_bulk(self, events: list[UnifiedEvent]) -> int:
        """Save multiple events in bulk."""
        db_events = []
        for event in events:
            db_events.append(Event(
                id=event.id, timestamp=event.timestamp, received_at=event.received_at,
                source_ip=event.source_ip, source_port=event.source_port,
                source_name=event.source_name, source_type=event.source_type,
                dest_ip=event.dest_ip, dest_port=event.dest_port,
                user_name=event.user_name, event_category=event.event_category,
                event_action=event.event_action, event_outcome=event.event_outcome,
                severity=event.severity, protocol=event.protocol,
                original_event=event.original_event, raw_format=event.raw_format,
                raw_source=event.raw_source, threat_score=event.threat_score,
                anomaly_flags=event.anomaly_flags, mitre_technique=event.mitre_technique,
                mitre_tactic=event.mitre_tactic, event_hash=event.event_hash,
                geo_country=event.geo_country, geo_city=event.geo_city,
            ))
        self.session.add_all(db_events)
        await self.session.commit()
        return len(db_events)

    async def get_events(self, limit: int = 100, offset: int = 0,
                         min_severity: int = 0, category: str = None) -> list[Event]:
        """Query events with filters."""
        query = select(Event).where(Event.severity >= min_severity)
        if category:
            query = query.where(Event.event_category == category)
        query = query.order_by(desc(Event.timestamp)).limit(limit).offset(offset)
        result = await self.session.execute(query)
        return result.scalars().all()

    async def get_event_count(self) -> int:
        """Get total event count."""
        result = await self.session.execute(select(func.count(Event.id)))
        return result.scalar()

    async def get_threat_stats(self) -> dict:
        """Get threat distribution statistics."""
        total = await self.get_event_count()

        high_result = await self.session.execute(
            select(func.count(Event.id)).where(Event.threat_score >= 70))
        high = high_result.scalar() or 0

        medium_result = await self.session.execute(
            select(func.count(Event.id)).where(Event.threat_score.between(40, 69)))
        medium = medium_result.scalar() or 0

        low_result = await self.session.execute(
            select(func.count(Event.id)).where(Event.threat_score.between(10, 39)))
        low = low_result.scalar() or 0

        return {
            "total": total,
            "high": high,
            "medium": medium,
            "low": low,
            "clean": total - high - medium - low,
        }

    async def get_events_by_category(self) -> dict:
        """Get event count grouped by category."""
        result = await self.session.execute(
            select(Event.event_category, func.count(Event.id))
            .group_by(Event.event_category)
        )
        return {row[0]: row[1] for row in result.all()}

    async def get_events_by_source(self) -> dict:
        """Get event count grouped by source type."""
        result = await self.session.execute(
            select(Event.source_type, func.count(Event.id))
            .group_by(Event.source_type)
        )
        return {row[0]: row[1] for row in result.all()}

    async def get_recent_alerts(self, limit: int = 20) -> list[Event]:
        """Get recent high-severity events."""
        result = await self.session.execute(
            select(Event)
            .where(Event.threat_score >= 40)
            .order_by(desc(Event.timestamp))
            .limit(limit)
        )
        return result.scalars().all()

    async def get_time_series(self, hours: int = 24) -> list[dict]:
        """Get event count per hour for time series chart."""
        cutoff = datetime.utcnow() - timedelta(hours=hours)
        result = await self.session.execute(
            select(Event.timestamp, Event.threat_score)
            .where(Event.timestamp >= cutoff)
            .order_by(Event.timestamp)
        )
        return [{"timestamp": r[0].isoformat(), "threat_score": r[1]} for r in result.all()]
