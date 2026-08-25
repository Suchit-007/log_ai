"""ULPF — Universal Log Pre-processing Framework"""
import logging
from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse
from pathlib import Path

from storage.database import init_db, async_session
from api.events import router as events_router
from api.dashboard import router as dashboard_router
from api.ingest import router as ingest_router

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(name)s: %(message)s")
logger = logging.getLogger("ulpf")

FRONTEND_DIR = Path(__file__).parent.parent / "frontend"


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("Initializing ULPF database...")
    await init_db()

    # Auto-generate demo data if empty
    async with async_session() as session:
        from sqlalchemy import select, func
        from storage.models import Event
        result = await session.execute(select(func.count(Event.id)))
        count = result.scalar()
        if count == 0:
            logger.info("Database empty — generating 200 demo events...")
            from api.ingest import _generate_demo_logs, IngestRequest, ingest_event
            logs = _generate_demo_logs(200)
            ingested = 0
            for raw in logs:
                try:
                    req = IngestRequest(raw_data=raw, source_name="startup-generator")
                    await ingest_event(req, session)
                    ingested += 1
                except Exception:
                    pass
            logger.info(f"Generated {ingested} demo events.")
        else:
            logger.info(f"Database has {count} events — skipping generation.")

    yield
    logger.info("ULPF shutting down.")


app = FastAPI(
    title="ULPF — Universal Log Pre-processing Framework",
    description="Enterprise-grade AI-powered log intelligence platform",
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(events_router)
app.include_router(dashboard_router)
app.include_router(ingest_router)
app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/")
async def root():
    return FileResponse(str(FRONTEND_DIR / "index.html"))


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "ULPF", "version": "1.0.0"}
