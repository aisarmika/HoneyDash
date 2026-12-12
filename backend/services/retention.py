"""Daily retention purge.

Order matters less now that events cascade with their session, but we still
delete old events first so long-lived sessions keep only recent events.
Alerts keep their row (session_id becomes NULL) until they are resolved and
older than the session retention period.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import timedelta

from sqlalchemy import delete

from ..database import AsyncSessionLocal
from ..models import Alert, Event, IPEnrichment, RetentionConfig, Session
from .normalizer import utcnow

logger = logging.getLogger(__name__)


async def run_purge() -> dict:
    async with AsyncSessionLocal() as db:
        cfg = await db.get(RetentionConfig, 1)
        if cfg is None:
            cfg = RetentionConfig(id=1, events_days=60, sessions_days=90, enrichment_days=90)
            db.add(cfg)
            await db.flush()

        now = utcnow()
        events_cutoff = now - timedelta(days=cfg.events_days)
        sessions_cutoff = now - timedelta(days=max(cfg.sessions_days, cfg.events_days))
        enrichment_cutoff = now - timedelta(days=cfg.enrichment_days)

        deleted_events = (
            await db.execute(delete(Event).where(Event.timestamp < events_cutoff))
        ).rowcount
        deleted_sessions = (
            await db.execute(delete(Session).where(Session.start_time < sessions_cutoff))
        ).rowcount
        deleted_alerts = (
            await db.execute(
                delete(Alert).where(Alert.status == "resolved", Alert.created_at < sessions_cutoff)
            )
        ).rowcount
        deleted_enrichments = (
            await db.execute(
                delete(IPEnrichment).where(
                    IPEnrichment.enriched_at < enrichment_cutoff,
                    IPEnrichment.geo_source.is_distinct_from("demo"),
                )
            )
        ).rowcount
        cfg.last_purge_at = now
        await db.commit()

    summary = {
        "deleted_events": deleted_events,
        "deleted_sessions": deleted_sessions,
        "deleted_alerts": deleted_alerts,
        "deleted_enrichments": deleted_enrichments,
        "events_cutoff": events_cutoff.isoformat() + "Z",
        "sessions_cutoff": sessions_cutoff.isoformat() + "Z",
        "purged_at": now.isoformat() + "Z",
    }
    logger.info("Retention purge complete: %s", summary)
    return summary


async def start_retention_scheduler() -> None:
    await asyncio.sleep(60)
    while True:
        try:
            await run_purge()
        except Exception:
            logger.exception("Scheduled retention purge failed")
        await asyncio.sleep(24 * 60 * 60)
