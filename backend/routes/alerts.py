"""Alerts = persisted rule hits (see services/alerting.py).

Workflow: new -> acknowledged -> resolved (and back to new if reopened).
Viewers can list alerts (redacted); analysts and admins triage them.
"""

from __future__ import annotations

from datetime import timedelta
from typing import Literal

from fastapi import Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth import require_analyst
from ..database import get_db
from ..models import Alert, Event, IPEnrichment, Session, User
from ..rbac import data_router
from ..services.alerting import alert_to_dict
from ..services.normalizer import utcnow

router = data_router()

STATUSES = ("new", "acknowledged", "resolved")


class StatusChange(BaseModel):
    status: Literal["new", "acknowledged", "resolved"]
    note: str | None = Field(None, max_length=4000)


class NoteChange(BaseModel):
    note: str = Field(max_length=4000)


def _with_geo(alert: Alert, geo: IPEnrichment | None) -> dict:
    data = alert_to_dict(alert)
    data["country"] = geo.country if geo else None
    data["country_code"] = geo.country_code if geo else None
    return data


@router.get("")
async def list_alerts(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    status: Literal["", "new", "acknowledged", "resolved", "open"] = Query(""),
    severity: Literal["", "low", "medium", "high"] = Query(""),
    sensor: str = Query("", max_length=64),
    zone: Literal["", "internal", "external"] = Query(""),
    db: AsyncSession = Depends(get_db),
):
    filters = []
    if zone:
        filters.append(Alert.zone == zone)
    if status == "open":
        filters.append(Alert.status != "resolved")
    elif status:
        filters.append(Alert.status == status)
    if severity:
        filters.append(Alert.severity == severity)
    if sensor:
        filters.append(Alert.sensor == sensor)

    total = await db.scalar(select(func.count(Alert.id)).where(*filters))
    rows = (
        await db.execute(
            select(Alert, IPEnrichment)
            .outerjoin(IPEnrichment, IPEnrichment.ip_address == Alert.src_ip)
            .where(*filters)
            .order_by(Alert.created_at.desc(), Alert.id.desc())
            .limit(limit)
            .offset(offset)
        )
    ).all()
    return {
        "total": total or 0,
        "limit": limit,
        "offset": offset,
        "items": [_with_geo(a, g) for a, g in rows],
    }


@router.get("/stats")
async def alert_stats(sensor: str = Query("", max_length=64), db: AsyncSession = Depends(get_db)):
    filters = [Alert.sensor == sensor] if sensor else []
    by_status = dict(
        (
            await db.execute(
                select(Alert.status, func.count(Alert.id)).where(*filters).group_by(Alert.status)
            )
        ).all()
    )
    by_severity = dict(
        (
            await db.execute(
                select(Alert.severity, func.count(Alert.id))
                .where(*filters, Alert.status != "resolved")
                .group_by(Alert.severity)
            )
        ).all()
    )
    last_24h = await db.scalar(
        select(func.count(Alert.id)).where(*filters, Alert.created_at >= utcnow() - timedelta(hours=24))
    )
    return {
        **{s: by_status.get(s, 0) for s in STATUSES},
        "open": by_status.get("new", 0) + by_status.get("acknowledged", 0),
        "last_24h": last_24h or 0,
        "open_by_severity": {s: by_severity.get(s, 0) for s in ("high", "medium", "low")},
    }


@router.get("/{alert_id}")
async def get_alert(alert_id: int, db: AsyncSession = Depends(get_db)):
    row = (
        await db.execute(
            select(Alert, IPEnrichment)
            .outerjoin(IPEnrichment, IPEnrichment.ip_address == Alert.src_ip)
            .where(Alert.id == alert_id)
        )
    ).first()
    if not row:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert, geo = row
    data = _with_geo(alert, geo)
    data["isp"] = geo.isp if geo else None
    data["vt_malicious"] = geo.vt_malicious if geo else None
    data["session"] = None
    data["events"] = []
    if alert.session_id:
        sess = await db.scalar(select(Session).where(Session.session_id == alert.session_id))
        if sess:
            data["session"] = {
                "session_id": sess.session_id,
                "start_time": sess.start_time.isoformat() + "Z",
                "end_time": sess.end_time.isoformat() + "Z" if sess.end_time else None,
                "protocol": sess.protocol,
                "dst_port": sess.dst_port,
                "login_attempts": sess.login_attempts,
                "login_success": sess.login_success,
                "commands_run": sess.commands_run,
                "files_downloaded": sess.files_downloaded,
                "severity": sess.severity,
                "attack_type": sess.attack_type,
            }
            events = (
                await db.execute(
                    select(Event)
                    .where(Event.session_id == alert.session_id)
                    .order_by(Event.timestamp)
                    .limit(200)
                )
            ).scalars()
            data["events"] = [
                {
                    "id": e.id,
                    "event_id": e.event_id,
                    "timestamp": e.timestamp.isoformat() + "Z",
                    "username": e.username,
                    "password": e.password,
                    "command_input": e.command_input,
                    "download_url": e.download_url,
                    "severity": e.severity,
                    "attack_type": e.attack_type,
                }
                for e in events
            ]
    return data


@router.post("/{alert_id}/status")
async def change_status(
    alert_id: int,
    body: StatusChange,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(require_analyst),
):
    alert = await db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    now = utcnow()
    if body.status == "acknowledged":
        alert.acknowledged_at, alert.acknowledged_by = now, user.email
    elif body.status == "resolved":
        if alert.acknowledged_at is None:
            alert.acknowledged_at, alert.acknowledged_by = now, user.email
        alert.resolved_at, alert.resolved_by = now, user.email
    else:  # reopened
        alert.resolved_at = alert.resolved_by = None
    alert.status = body.status
    if body.note is not None:
        alert.note = body.note.strip() or None
    await db.commit()
    await db.refresh(alert)
    return alert_to_dict(alert)


@router.post("/{alert_id}/note")
async def set_note(
    alert_id: int,
    body: NoteChange,
    db: AsyncSession = Depends(get_db),
    _user: User = Depends(require_analyst),
):
    alert = await db.get(Alert, alert_id)
    if not alert:
        raise HTTPException(status_code=404, detail="Alert not found")
    alert.note = body.note.strip() or None
    await db.commit()
    await db.refresh(alert)
    return alert_to_dict(alert)
