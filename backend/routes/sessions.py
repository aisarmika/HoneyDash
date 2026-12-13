from __future__ import annotations

from datetime import datetime
from typing import Literal

from fastapi import Depends, HTTPException, Query
from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth import get_current_user, has_role
from ..database import get_db
from ..models import Event, IPEnrichment, Session, User
from ..rbac import data_router

router = data_router()


def _duration_display(secs: float | None) -> str:
    if secs is None:
        return "-"
    mins = int(secs // 60)
    s = int(secs % 60)
    if mins > 0:
        return f"{mins} min {s} sec"
    return f"{s} sec"


def _session_to_dict(sess: Session, enrich: IPEnrichment | None) -> dict:
    return {
        "id": sess.id,
        "session_id": sess.session_id,
        "src_ip": sess.src_ip,
        "src_port": sess.src_port,
        "dst_port": sess.dst_port,
        "start_time": sess.start_time.isoformat() + "Z" if sess.start_time else None,
        "end_time": sess.end_time.isoformat() + "Z" if sess.end_time else None,
        "duration_secs": sess.duration_secs,
        "duration_display": _duration_display(sess.duration_secs),
        "login_attempts": sess.login_attempts,
        "login_success": sess.login_success,
        "commands_run": sess.commands_run,
        "files_downloaded": sess.files_downloaded,
        "severity": sess.severity,
        "attack_type": sess.attack_type,
        "sensor": sess.sensor,
        "zone": sess.zone,
        "country": enrich.country if enrich else None,
        "country_code": enrich.country_code if enrich else None,
        "city": enrich.city if enrich else None,
        "region": enrich.region if enrich else None,
        "lat": enrich.latitude if enrich else None,
        "lng": enrich.longitude if enrich else None,
        "isp": enrich.isp if enrich else None,
        "vt_malicious": enrich.vt_malicious if enrich else None,
        "vt_total": enrich.vt_total if enrich else None,
        "vt_reputation": enrich.vt_reputation if enrich else None,
        "enrichment_status": enrich.enrichment_status if enrich else "pending",
        "protocol": sess.protocol,
        "is_anomaly": sess.is_anomaly,
        "anomaly_score": sess.anomaly_score,
    }


@router.get("")
async def list_sessions(
    limit: int = Query(25, ge=1, le=500),
    offset: int = Query(0, ge=0),
    severity: str = Query("", max_length=10),
    attack_type: str = Query("", max_length=64),
    protocol: str = Query("", max_length=20),
    sensor: str = Query("", max_length=64),
    zone: Literal["", "internal", "external"] = Query(""),
    src_ip: str = Query("", max_length=64),
    search: str = Query("", alias="q", max_length=200),
    start: str = Query(""),  # ISO date, e.g. 2025-01-01
    end: str = Query(""),  # ISO date, e.g. 2025-12-31
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    analyst = has_role(user, "analyst")
    if src_ip and not analyst:
        raise HTTPException(status_code=403, detail="Filtering by IP requires the analyst role")
    query = select(Session, IPEnrichment).outerjoin(IPEnrichment, IPEnrichment.ip_address == Session.src_ip)
    filters = []
    if severity:
        filters.append(func.lower(Session.severity) == severity.lower())
    if attack_type:
        filters.append(Session.attack_type.ilike(f"%{attack_type}%"))
    if protocol:
        filters.append(func.lower(Session.protocol) == protocol.lower())
    if sensor:
        filters.append(func.lower(Session.sensor) == sensor.lower())
    if zone:
        filters.append(Session.zone == zone)
    if src_ip:
        filters.append(Session.src_ip.ilike(f"%{src_ip}%"))
    if search:
        like = f"%{search}%"
        clauses = [
            Session.session_id.ilike(like),
            Session.sensor.ilike(like),
            Session.protocol.ilike(like),
            Session.attack_type.ilike(like),
        ]
        if analyst:  # viewers must not be able to probe redacted content via search
            matching_event_sessions = select(Event.session_id).where(
                or_(
                    Event.event_id.ilike(like),
                    Event.username.ilike(like),
                    Event.command_input.ilike(like),
                    Event.download_url.ilike(like),
                )
            )
            clauses += [Session.src_ip.ilike(like), Session.session_id.in_(matching_event_sessions)]
        filters.append(or_(*clauses))
    try:
        if start:
            filters.append(Session.start_time >= datetime.fromisoformat(start))
        if end:
            filters.append(Session.start_time <= datetime.fromisoformat(end + "T23:59:59"))
    except ValueError as exc:
        raise HTTPException(status_code=422, detail="start/end must be YYYY-MM-DD") from exc
    if filters:
        query = query.where(*filters)

    total = await db.scalar(select(func.count(Session.id)).where(*filters))

    query = query.order_by(Session.start_time.desc()).limit(limit).offset(offset)
    result = await db.execute(query)
    rows = result.fetchall()

    items = [_session_to_dict(sess, enrich) for sess, enrich in rows]
    return {"total": total or 0, "limit": limit, "offset": offset, "items": items}


@router.get("/{session_id}")
async def get_session(
    session_id: str,
    db: AsyncSession = Depends(get_db),
):
    result = await db.execute(
        select(Session, IPEnrichment)
        .outerjoin(IPEnrichment, IPEnrichment.ip_address == Session.src_ip)
        .where(Session.session_id == session_id)
    )
    row = result.first()
    if not row:
        raise HTTPException(status_code=404, detail="Session not found")
    sess, enrich = row

    events_result = await db.execute(
        select(Event).where(Event.session_id == session_id).order_by(Event.timestamp)
    )
    events = events_result.scalars().all()

    event_list = [
        {
            "id": ev.id,
            "event_id": ev.event_id,
            "timestamp": ev.timestamp.isoformat() + "Z" if ev.timestamp else None,
            "username": ev.username,
            "password": ev.password,
            "command_input": ev.command_input,
            "download_url": ev.download_url,
            "severity": ev.severity,
            "attack_type": ev.attack_type,
        }
        for ev in events
    ]

    return {
        "session": _session_to_dict(sess, enrich),
        "events": event_list,
    }
