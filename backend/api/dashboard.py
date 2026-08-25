"""Dashboard API endpoints."""
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from storage.database import get_session
from storage.repository import EventRepository
from blockchain.chain import hash_chain

router = APIRouter(prefix="/api/v1/dashboard", tags=["dashboard"])


@router.get("")
async def get_dashboard(session: AsyncSession = Depends(get_session)):
    """Get aggregated dashboard data."""
    repo = EventRepository(session)
    threat_stats = await repo.get_threat_stats()
    by_category = await repo.get_events_by_category()
    by_source = await repo.get_events_by_source()
    recent_alerts = await repo.get_recent_alerts(limit=10)
    chain_summary = hash_chain.get_chain_summary()

    return {
        "threat_stats": threat_stats,
        "by_category": by_category,
        "by_source": by_source,
        "recent_alerts": [
            {
                "id": a.id,
                "timestamp": a.timestamp.isoformat() if a.timestamp else None,
                "source_ip": a.source_ip,
                "threat_score": a.threat_score,
                "event_action": a.event_action,
                "mitre_technique": a.mitre_technique,
                "event_category": a.event_category,
            }
            for a in recent_alerts
        ],
        "audit_chain": chain_summary,
    }


@router.get("/time-series")
async def get_time_series(
    hours: int = 24,
    session: AsyncSession = Depends(get_session),
):
    """Get time series data for charts."""
    repo = EventRepository(session)
    data = await repo.get_time_series(hours)
    return {"time_series": data, "hours": hours}
