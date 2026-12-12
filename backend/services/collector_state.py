"""Persisted collector positions (so restarts resume instead of skipping)."""

from __future__ import annotations

from datetime import datetime

from sqlalchemy.dialects.postgresql import insert as pg_insert

from ..database import AsyncSessionLocal
from ..models import CollectorState


async def load(name: str) -> CollectorState | None:
    async with AsyncSessionLocal() as db:
        return await db.get(CollectorState, name)


async def save(
    name: str,
    *,
    file_id: str | None = None,
    position: int = 0,
    position2: int = 0,
    processed_delta: int = 0,
    last_event_at: datetime | None = None,
    last_error: str | None = None,
) -> None:
    values = {
        "name": name,
        "file_id": file_id,
        "position": position,
        "position2": position2,
        "events_processed": processed_delta,
        "last_event_at": last_event_at,
        "last_error": last_error,
    }
    stmt = pg_insert(CollectorState).values(**values)
    update = {
        "file_id": stmt.excluded.file_id,
        "position": stmt.excluded.position,
        "position2": stmt.excluded.position2,
        "events_processed": CollectorState.events_processed + processed_delta,
        "last_error": stmt.excluded.last_error,
    }
    if last_event_at is not None:
        update["last_event_at"] = stmt.excluded.last_event_at
    async with AsyncSessionLocal() as db:
        await db.execute(stmt.on_conflict_do_update(index_elements=["name"], set_=update))
        await db.commit()
