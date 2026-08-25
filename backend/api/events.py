"""Events API endpoints."""
from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession
from storage.database import get_session
from storage.repository import EventRepository

router = APIRouter(prefix="/api/v1/events", tags=["events"])


@router.get("")
async def list_events(
    limit: int = Query(100, ge=1, le=1000),
    offset: int = Query(0, ge=0),
    min_severity: int = Query(0, ge=0, le=100),
    category: str = Query(None),
    session: AsyncSession = Depends(get_session),
):
    """List events with optional filters."""
    repo = EventRepository(session)
    events = await repo.get_events(limit, offset, min_severity, category)
    total = await repo.get_event_count()
    return {
        "events": [
            {
                "id": e.id,
                "timestamp": e.timestamp.isoformat() if e.timestamp else None,
                "source_ip": e.source_ip,
                "dest_ip": e.dest_ip,
                "dest_port": e.dest_port,
                "source_type": e.source_type,
                "event_category": e.event_category,
                "event_action": e.event_action,
                "event_outcome": e.event_outcome,
                "severity": e.severity,
                "threat_score": e.threat_score,
                "mitre_technique": e.mitre_technique,
                "mitre_tactic": e.mitre_tactic,
                "user_name": e.user_name,
                "protocol": e.protocol,
            }
            for e in events
        ],
        "total": total,
        "limit": limit,
        "offset": offset,
    }


@router.get("/{event_id}")
async def get_event(event_id: str, session: AsyncSession = Depends(get_session)):
    """Get a single event with full details."""
    from sqlalchemy import select
    from storage.models import Event
    result = await session.execute(select(Event).where(Event.id == event_id))
    event = result.scalar_one_or_none()
    if not event:
        return {"error": "Event not found"}
    return {
        "id": event.id,
        "timestamp": event.timestamp.isoformat() if event.timestamp else None,
        "source_ip": event.source_ip,
        "source_port": event.source_port,
        "source_name": event.source_name,
        "source_type": event.source_type,
        "dest_ip": event.dest_ip,
        "dest_port": event.dest_port,
        "user_name": event.user_name,
        "event_category": event.event_category,
        "event_action": event.event_action,
        "event_outcome": event.event_outcome,
        "severity": event.severity,
        "protocol": event.protocol,
        "threat_score": event.threat_score,
        "anomaly_flags": event.anomaly_flags or [],
        "mitre_technique": event.mitre_technique,
        "mitre_tactic": event.mitre_tactic,
        "event_hash": event.event_hash,
        "original_event": event.original_event,
        "raw_format": event.raw_format,
        "geo_country": event.geo_country,
        "geo_city": event.geo_city,
    }
