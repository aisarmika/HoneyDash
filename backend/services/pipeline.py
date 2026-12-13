"""Store normalised events: session upsert -> event insert -> counters -> malware.

Idempotent by design: the event row is inserted first (``uq_event_dedup``),
and session counters only change when that insert actually created a row.
Re-reading a log file or re-uploading it therefore changes nothing.

After the transaction commits, alert rules are evaluated and live clients
are notified (when ``live``).
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from ..database import AsyncSessionLocal
from ..models import Event, IPEnrichment, MalwareSample, Session
from . import normalizer as n
from . import zones

logger = logging.getLogger(__name__)


@dataclass
class StoreResult:
    event_db_id: int | None  # None = duplicate or session-only update
    session_id: str


async def store_event(
    ev: n.NormalizedEvent,
    *,
    live: bool = True,
    enrich: bool = True,
    evaluate_rules: bool = True,
) -> StoreResult:
    """Persist one event.

    ``live`` controls notifications/WebSocket pushes; bulk loaders can pass
    ``evaluate_rules=False`` and call ``alerting.evaluate`` once per session.
    """
    if ev.zone is None:
        ev.zone = zones.zone_for(ev.sensor)
    if ev.zone == zones.INTERNAL:
        ev.severity = "high"  # nobody legitimate touches a decoy
    async with AsyncSessionLocal() as db, db.begin():
        event_db_id = await _store(db, ev)

    if event_db_id is not None:
        if evaluate_rules:
            from . import alerting

            await alerting.evaluate(ev.session_id, ev.src_ip, at=ev.timestamp, live=live)
        if live:
            await _broadcast(ev, event_db_id)
        if enrich:
            from .enrichment import enqueue_file, enqueue_ip

            await enqueue_ip(ev.src_ip)
            if ev.counter == n.DOWNLOAD and (ev.sha256 or ev.md5):
                await enqueue_file(ev.sha256 or ev.md5)
    return StoreResult(event_db_id=event_db_id, session_id=ev.session_id)


async def _store(db: AsyncSession, ev: n.NormalizedEvent) -> int | None:
    await db.execute(
        pg_insert(Session)
        .values(
            session_id=ev.session_id,
            src_ip=ev.src_ip,
            src_port=ev.src_port,
            dst_port=ev.dst_port,
            start_time=ev.timestamp,
            sensor=ev.sensor,
            protocol=ev.protocol,
            severity="low",
            attack_type=None,
            zone=ev.zone,
        )
        .on_conflict_do_nothing(index_elements=["session_id"])
    )
    sess = (
        await db.execute(select(Session).where(Session.session_id == ev.session_id).with_for_update())
    ).scalar_one()

    if not ev.stored:  # session closed
        if sess.end_time is None or ev.timestamp > sess.end_time:
            sess.end_time = ev.timestamp
        if ev.duration is not None:
            sess.duration_secs = ev.duration
        return None

    new_id = (
        await db.execute(
            pg_insert(Event)
            .values(
                event_id=ev.event_id,
                session_id=ev.session_id,
                src_ip=ev.src_ip,
                src_port=ev.src_port if ev.src_port is not None else sess.src_port,
                dst_port=ev.dst_port if ev.dst_port is not None else sess.dst_port,
                timestamp=ev.timestamp,
                sensor=ev.sensor,
                protocol=ev.protocol or sess.protocol,
                username=ev.username,
                password=ev.password,
                command_input=ev.command,
                download_url=ev.url,
                download_path=ev.outfile,
                duration=ev.duration,
                raw_json=ev.raw_json,
                severity=ev.severity,
                attack_type=ev.attack_type,
                zone=ev.zone,
            )
            .on_conflict_do_nothing(constraint="uq_event_dedup")
            .returning(Event.id)
        )
    ).scalar_one_or_none()
    if new_id is None:
        return None  # duplicate: nothing else changes

    _apply_to_session(sess, ev)
    if ev.counter == n.DOWNLOAD and (ev.sha256 or ev.md5):
        await _upsert_malware(db, ev)
    return new_id


def _apply_to_session(sess: Session, ev: n.NormalizedEvent) -> None:
    if ev.timestamp < sess.start_time:
        sess.start_time = ev.timestamp
    sess.src_port = sess.src_port if sess.src_port is not None else ev.src_port
    sess.dst_port = sess.dst_port if sess.dst_port is not None else ev.dst_port
    sess.protocol = sess.protocol or ev.protocol

    severity = n.max_severity(sess.severity, ev.severity)
    if ev.counter == n.LOGIN_FAILED:
        sess.login_attempts = (sess.login_attempts or 0) + 1
        if sess.login_attempts >= 5:
            severity = n.max_severity(severity, "medium")
    elif ev.counter == n.LOGIN_SUCCESS:
        sess.login_attempts = (sess.login_attempts or 0) + 1
        sess.login_success = True
        severity = "high"
    elif ev.counter == n.COMMAND:
        sess.commands_run = (sess.commands_run or 0) + 1
    elif ev.counter == n.DOWNLOAD:
        sess.files_downloaded = (sess.files_downloaded or 0) + 1
        severity = "high"
    sess.severity = severity

    if n.attack_priority(ev.attack_type) > n.attack_priority(sess.attack_type):
        sess.attack_type = ev.attack_type


async def _upsert_malware(db: AsyncSession, ev: n.NormalizedEvent) -> None:
    conditions = []
    if ev.sha256:
        conditions.append(MalwareSample.sha256 == ev.sha256)
    if ev.md5:
        conditions.append(MalwareSample.md5 == ev.md5)

    for attempt in range(2):
        existing = None
        for cond in conditions:
            existing = (
                await db.execute(select(MalwareSample).where(cond).with_for_update())
            ).scalar_one_or_none()
            if existing:
                break
        if existing:
            existing.download_count = (existing.download_count or 0) + 1
            existing.first_seen = min(existing.first_seen, ev.timestamp)
            existing.last_seen = max(existing.last_seen, ev.timestamp)
            existing.sha256 = existing.sha256 or ev.sha256
            existing.md5 = existing.md5 or ev.md5
            existing.file_size = existing.file_size or ev.file_size
            return
        try:
            async with db.begin_nested():
                db.add(
                    MalwareSample(
                        sha256=ev.sha256,
                        md5=ev.md5,
                        file_size=ev.file_size,
                        first_seen=ev.timestamp,
                        last_seen=ev.timestamp,
                        download_count=1,
                        src_ip=ev.src_ip,
                        download_url=ev.url,
                        protocol=ev.protocol,
                        sensor=ev.sensor,
                    )
                )
            return
        except IntegrityError:
            if attempt:
                raise  # pragma: no cover - two concurrent inserts lost twice


async def _broadcast(ev: n.NormalizedEvent, event_db_id: int) -> None:
    from .broadcaster import manager

    if not manager.active:
        return
    async with AsyncSessionLocal() as db:
        geo = (
            await db.execute(select(IPEnrichment).where(IPEnrichment.ip_address == ev.src_ip))
        ).scalar_one_or_none()
    await manager.broadcast(
        {
            "type": "new_event",
            "data": {
                "id": event_db_id,
                "event_id": ev.event_id,
                "session_id": ev.session_id,
                "src_ip": ev.src_ip,
                "dst_port": ev.dst_port,
                "timestamp": ev.timestamp.isoformat() + "Z",
                "sensor": ev.sensor,
                "protocol": ev.protocol,
                "username": ev.username,
                "password": ev.password,
                "command_input": ev.command,
                "download_url": ev.url,
                "severity": ev.severity,
                "attack_type": ev.attack_type,
                "zone": ev.zone,
                "country": geo.country if geo else None,
                "country_code": geo.country_code if geo else None,
                "city": geo.city if geo else None,
                "lat": geo.latitude if geo else None,
                "lng": geo.longitude if geo else None,
                "vt_malicious": geo.vt_malicious if geo else None,
            },
        }
    )
