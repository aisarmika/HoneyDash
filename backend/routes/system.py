"""Pipeline health for the Configuration page (replaces the old, unused
honeypot-connection form): what each collector is doing and whether
enrichment is configured."""

from __future__ import annotations

import os

from fastapi import APIRouter, Depends
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..config import settings
from ..database import get_db
from ..models import CollectorState, Sensor
from ..services import enrichment

router = APIRouter()  # mounted with require_analyst in main.py


def _iso(dt):
    return dt.isoformat() + "Z" if dt else None


@router.get("/status")
async def system_status(db: AsyncSession = Depends(get_db)):
    states = {s.name: s for s in (await db.execute(select(CollectorState))).scalars()}

    def collector(name: str, path: str, sensor: str) -> dict:
        state = states.get(name)
        return {
            "enabled": bool(path),
            "sensor": sensor,
            "source": os.path.basename(path) if path else None,
            "source_present": bool(path) and os.path.exists(path),
            "events_processed": state.events_processed if state else 0,
            "last_event_at": _iso(state.last_event_at) if state else None,
            "last_error": state.last_error if state else None,
        }

    vt = enrichment.vt_client()
    registered = await db.scalar(select(func.count(Sensor.id)).where(Sensor.revoked_at.is_(None))) or 0
    return {
        "collectors": {
            "cowrie": collector("cowrie", settings.cowrie_log_path, settings.cowrie_sensor_name),
            "dionaea": collector("dionaea", settings.dionaea_db_path, settings.dionaea_sensor_name),
        },
        "ingest": {
            "enabled": bool(settings.sensor_api_key) or registered > 0,
            "endpoint": "/api/ingest/batch",
            "registered_sensors": registered,
            "shared_key_enabled": bool(settings.sensor_api_key),
        },
        "enrichment": {
            "geoip_available": enrichment.geoip().available,
            "virustotal_enabled": not vt.disabled,
            "virustotal_used_today": vt.limiter.used_today,
            "virustotal_daily_quota": settings.vt_daily_quota,
            "queues": enrichment.queue_sizes(),
        },
        "public_dashboard_enabled": settings.public_dashboard_enabled,
    }
