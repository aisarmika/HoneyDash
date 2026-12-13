"""HoneyDash API: FastAPI application, routers and background tasks."""

from __future__ import annotations

import asyncio
import logging
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text

from .auth import require_admin, require_analyst, require_viewer
from .config import insecure_settings, settings
from .database import AsyncSessionLocal, run_migrations
from .routes import (
    alert_rules,
    alerts,
    attacker,
    auth,
    dashboard,
    events,
    ingest,
    malware,
    notifications,
    public,
    remediation,
    reports,
    retention,
    sensors,
    sessions,
    system,
    upload,
    users,
    ws,
)
from .services.alerting import seed_default_rules, start_sensor_watch
from .services.broadcaster import start_stats_broadcaster
from .services.cowrie_collector import start_cowrie_collector
from .services.dionaea_collector import start_dionaea_collector
from .services.enrichment import start_enrichment_workers
from .services.ml_detector import start_ml_scheduler
from .services.retention import start_retention_scheduler

VERSION = "3.0.0"

logging.basicConfig(
    level=settings.log_level.upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logging.getLogger("alembic.runtime.plugins").setLevel(logging.WARNING)
logger = logging.getLogger("honeydash")

BACKGROUND_JOBS = (
    start_cowrie_collector,
    start_dionaea_collector,
    start_enrichment_workers,
    start_stats_broadcaster,
    start_retention_scheduler,
    start_ml_scheduler,
    start_sensor_watch,
)


@asynccontextmanager
async def lifespan(app: FastAPI):
    problems = insecure_settings(settings)
    if problems:
        for problem in problems:
            logger.critical("Insecure configuration: %s", problem)
        raise RuntimeError(
            "Refusing to start with insecure configuration. "
            "Run `python3 scripts/init_env.py` to generate a .env with random secrets."
        )

    await run_migrations()
    async with AsyncSessionLocal() as db:
        await users.seed_admin_user(db)
        await seed_default_rules(db)

    tasks: list[asyncio.Task] = []
    if settings.background_tasks_enabled:
        tasks = [asyncio.create_task(job(), name=job.__name__) for job in BACKGROUND_JOBS]
    logger.info("HoneyDash %s started", VERSION)
    try:
        yield
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)


app = FastAPI(
    title="HoneyDash API",
    version=VERSION,
    lifespan=lifespan,
    docs_url="/api/docs" if settings.api_docs_enabled else None,
    redoc_url=None,
    openapi_url="/api/openapi.json" if settings.api_docs_enabled else None,
)

if settings.cors_origin_list:
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["Authorization", "Content-Type", "X-Sensor-Key"],
    )


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "no-referrer")
    if request.url.path.startswith(("/api/", "/auth/")) and not request.url.path.startswith("/api/docs"):
        response.headers.setdefault("Cache-Control", "no-store")
        response.headers.setdefault("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
    return response


viewer = [Depends(require_viewer)]
analyst = [Depends(require_analyst)]
admin = [Depends(require_admin)]

# Unauthenticated
app.include_router(auth.router, prefix="/auth", tags=["auth"])
app.include_router(public.router, prefix="/api/public", tags=["public"])
app.include_router(ingest.router, prefix="/api/ingest", tags=["ingest"])  # X-Sensor-Key
app.include_router(ws.router, tags=["websocket"])  # token in first message

# Any logged-in user (viewer responses are redacted)
app.include_router(users.router, prefix="/api/users", tags=["users"])  # per-route roles
app.include_router(dashboard.router, prefix="/api/dashboard", tags=["dashboard"], dependencies=viewer)
app.include_router(events.router, prefix="/api/events", tags=["events"], dependencies=viewer)
app.include_router(sessions.router, prefix="/api/sessions", tags=["sessions"], dependencies=viewer)
app.include_router(alerts.router, prefix="/api/alerts", tags=["alerts"], dependencies=viewer)
app.include_router(reports.router, prefix="/api/reports", tags=["reports"], dependencies=viewer)
app.include_router(malware.router, prefix="/api/malware", tags=["malware"], dependencies=viewer)

# Analysts and admins
app.include_router(attacker.router, prefix="/api/attacker", tags=["attacker"], dependencies=analyst)
app.include_router(remediation.router, prefix="/api/remediation", tags=["remediation"], dependencies=analyst)
app.include_router(alert_rules.router, prefix="/api/alert-rules", tags=["alert-rules"], dependencies=analyst)
app.include_router(system.router, prefix="/api/system", tags=["system"], dependencies=analyst)
app.include_router(
    sensors.router, prefix="/api/sensors", tags=["sensors"], dependencies=analyst
)  # changes: admin

# Admins only
app.include_router(
    notifications.router, prefix="/api/notifications", tags=["notifications"], dependencies=admin
)
app.include_router(retention.router, prefix="/api/retention", tags=["retention"], dependencies=admin)
app.include_router(upload.router, prefix="/api/upload", tags=["upload"], dependencies=admin)


@app.get("/health", tags=["health"])
async def health():
    try:
        async with AsyncSessionLocal() as db:
            await db.execute(text("SELECT 1"))
        database = "ok"
    except Exception:
        database = "unavailable"
    return {"status": "ok" if database == "ok" else "degraded", "database": database, "version": VERSION}
