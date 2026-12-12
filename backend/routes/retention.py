"""Data retention settings and manual purge (admin only)."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field, model_validator
from sqlalchemy.ext.asyncio import AsyncSession

from ..database import get_db
from ..models import RetentionConfig
from ..services.retention import run_purge

logger = logging.getLogger(__name__)
router = APIRouter()  # mounted with require_admin in main.py


class RetentionPayload(BaseModel):
    events_days: int = Field(60, ge=1, le=3650)
    sessions_days: int = Field(90, ge=1, le=3650)
    enrichment_days: int = Field(90, ge=1, le=3650)

    @model_validator(mode="after")
    def _sessions_outlive_events(self):
        if self.sessions_days < self.events_days:
            raise ValueError("sessions_days must be >= events_days (events belong to sessions)")
        return self


@router.get("")
async def get_retention(db: AsyncSession = Depends(get_db)):
    cfg = await db.get(RetentionConfig, 1)
    if cfg is None:
        return {**RetentionPayload().model_dump(), "last_purge_at": None}
    return {
        "events_days": cfg.events_days,
        "sessions_days": cfg.sessions_days,
        "enrichment_days": cfg.enrichment_days,
        "last_purge_at": cfg.last_purge_at.isoformat() + "Z" if cfg.last_purge_at else None,
    }


@router.post("")
async def save_retention(payload: RetentionPayload, db: AsyncSession = Depends(get_db)):
    cfg = await db.get(RetentionConfig, 1)
    if cfg is None:
        cfg = RetentionConfig(id=1)
        db.add(cfg)
    cfg.events_days = payload.events_days
    cfg.sessions_days = payload.sessions_days
    cfg.enrichment_days = payload.enrichment_days
    await db.commit()
    return {"saved": True}


@router.post("/purge")
async def trigger_purge():
    try:
        summary = await run_purge()
    except Exception as exc:
        logger.exception("Manual purge failed")
        raise HTTPException(status_code=500, detail="Purge failed; see server logs") from exc
    return {"success": True, **summary}
