"""Alert rule evaluation.

A rule hit becomes a row in ``alerts`` (status new -> acknowledged ->
resolved). ``alerts.dedup_key`` guarantees one alert per rule and session
(or per rule, source and time window for source-level rules), so
re-processing data never duplicates alerts or notifications.
"""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.dialects.postgresql import insert as pg_insert

from ..database import AsyncSessionLocal
from ..models import Alert, AlertRule, Session
from . import zones
from .normalizer import utcnow

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Condition:
    label: str
    scope: str  # "session" | "source"
    uses_threshold: bool = True


CONDITIONS: dict[str, Condition] = {
    "login_attempts_gt": Condition("Login attempts >", "session"),
    "login_success": Condition("Any successful login", "session", uses_threshold=False),
    "commands_run_gt": Condition("Commands run >", "session"),
    "files_downloaded_gt": Condition("Files downloaded >", "session"),
    "distinct_ports_gt": Condition("Distinct ports from one source (in window) >", "source"),
    "internal_decoy_contact": Condition(
        "Any contact with an internal decoy", "session", uses_threshold=False
    ),
}

DEFAULT_PORT_SCAN_WINDOW = 10  # minutes

DEFAULT_RULES = [
    {"name": "Login Brute Force", "condition": "login_attempts_gt", "threshold": 10, "severity": "high"},
    {"name": "Successful Login", "condition": "login_success", "threshold": 1, "severity": "high"},
    {"name": "Command Execution", "condition": "commands_run_gt", "threshold": 0, "severity": "medium"},
    {"name": "Malware Download", "condition": "files_downloaded_gt", "threshold": 0, "severity": "high"},
    {
        "name": "Port Scan",
        "condition": "distinct_ports_gt",
        "threshold": 4,
        "window_minutes": DEFAULT_PORT_SCAN_WINDOW,
        "severity": "medium",
    },
    {
        "name": "Internal Decoy Contact",
        "condition": "internal_decoy_contact",
        "threshold": 0,
        "severity": "high",
    },
]

_RULE_CACHE_SECONDS = 5.0
_rule_cache: tuple[float, list[AlertRule]] | None = None


def invalidate_rule_cache() -> None:
    global _rule_cache
    _rule_cache = None


async def _enabled_rules(db) -> list[AlertRule]:
    global _rule_cache
    now = time.monotonic()
    if _rule_cache and now - _rule_cache[0] < _RULE_CACHE_SECONDS:
        return _rule_cache[1]
    rules = list((await db.execute(select(AlertRule).where(AlertRule.enabled.is_(True)))).scalars())
    _rule_cache = (now, rules)
    return rules


def session_rule_hit(rule: AlertRule, sess: Session) -> str | None:
    """Return a human-readable reason if a session-level rule fires."""
    t = rule.threshold or 0
    if rule.condition == "login_attempts_gt" and (sess.login_attempts or 0) > t:
        return f"{sess.login_attempts} login attempts (threshold {t})"
    if rule.condition == "login_success" and sess.login_success:
        return "successful login"
    if rule.condition == "commands_run_gt" and (sess.commands_run or 0) > t:
        return f"{sess.commands_run} commands executed (threshold {t})"
    if rule.condition == "files_downloaded_gt" and (sess.files_downloaded or 0) > t:
        return f"{sess.files_downloaded} files downloaded (threshold {t})"
    if rule.condition == "internal_decoy_contact" and sess.zone == zones.INTERNAL:
        what = sess.attack_type or (sess.protocol or "unknown").upper() + " contact"
        return f"internal decoy {sess.sensor} touched: {what}"
    return None


async def evaluate(
    session_id: str, src_ip: str, *, at: datetime | None = None, live: bool = True
) -> list[Alert]:
    """Evaluate enabled rules for a session and its source. Returns new alerts.

    ``at`` is the time of the triggering event; time-window rules look back
    from it, so replayed or uploaded history is judged by its own clock.
    """
    at = at or utcnow()
    created: list[Alert] = []
    async with AsyncSessionLocal() as db:
        sess = (
            await db.execute(select(Session).where(Session.session_id == session_id))
        ).scalar_one_or_none()
        if sess is None:
            return created
        rules = await _enabled_rules(db)
        for rule in rules:
            cond = CONDITIONS.get(rule.condition)
            if cond is None:
                continue
            if cond.scope == "session":
                reason = session_rule_hit(rule, sess)
                key = f"rule:{rule.id}:session:{session_id}"
            else:
                reason, key = await _source_rule_hit(db, rule, src_ip, at)
            if not reason:
                continue
            alert_id = (
                await db.execute(
                    pg_insert(Alert)
                    .values(
                        dedup_key=key,
                        rule_id=rule.id,
                        rule_name=rule.name,
                        session_id=session_id,
                        src_ip=src_ip,
                        sensor=sess.sensor,
                        zone=sess.zone,
                        attack_type=sess.attack_type,
                        severity=rule.severity,
                        details=reason,
                        status="new",
                        created_at=utcnow(),
                    )
                    .on_conflict_do_nothing(index_elements=["dedup_key"])
                    .returning(Alert.id)
                )
            ).scalar_one_or_none()
            if alert_id is not None:
                created.append(await db.get(Alert, alert_id))
        await db.commit()

    for alert in created:
        logger.info(
            "Rule %r fired for %s (session %s): %s",
            alert.rule_name,
            alert.src_ip,
            alert.session_id,
            alert.details,
        )
        if live:
            await _announce(alert)
    return created


async def _source_rule_hit(db, rule: AlertRule, src_ip: str, at: datetime) -> tuple[str | None, str]:
    window = rule.window_minutes or DEFAULT_PORT_SCAN_WINDOW
    bucket = int(at.replace(tzinfo=UTC).timestamp()) // (window * 60)
    key = f"rule:{rule.id}:src:{src_ip}:{bucket}"
    if rule.condition != "distinct_ports_gt":
        return None, key
    ports = await db.scalar(
        select(func.count(func.distinct(Session.dst_port))).where(
            Session.src_ip == src_ip,
            Session.dst_port.isnot(None),
            Session.start_time > at - timedelta(minutes=window),
            Session.start_time <= at,
        )
    )
    if (ports or 0) > (rule.threshold or 0):
        return f"{ports} distinct ports probed within {window} min (threshold {rule.threshold})", key
    return None, key


def alert_to_dict(a: Alert) -> dict:
    def iso(dt):
        return dt.isoformat() + "Z" if dt else None

    return {
        "id": a.id,
        "rule_id": a.rule_id,
        "rule_name": a.rule_name,
        "session_id": a.session_id,
        "src_ip": a.src_ip,
        "sensor": a.sensor,
        "zone": a.zone or zones.zone_for(a.sensor),
        "attack_type": a.attack_type,
        "severity": a.severity,
        "details": a.details,
        "status": a.status,
        "note": a.note,
        "created_at": iso(a.created_at),
        "acknowledged_at": iso(a.acknowledged_at),
        "acknowledged_by": a.acknowledged_by,
        "resolved_at": iso(a.resolved_at),
        "resolved_by": a.resolved_by,
    }


async def _announce(alert: Alert) -> None:
    from .broadcaster import manager
    from .notifier import notify_alert

    await manager.broadcast({"type": "new_alert", "data": alert_to_dict(alert)})
    try:
        await notify_alert(
            rule_name=alert.rule_name,
            session_id=alert.session_id or "",
            src_ip=alert.src_ip,
            severity=alert.severity,
            attack_type=alert.attack_type,
            details=alert.details or "",
        )
    except Exception:
        logger.exception("Sending notifications for alert %s failed", alert.id)


async def seed_default_rules(db) -> None:
    """Insert the default rules if the table is empty."""
    if await db.scalar(select(AlertRule.id).limit(1)) is not None:
        return
    for rule in DEFAULT_RULES:
        db.add(AlertRule(**rule))
    await db.commit()
    logger.info("Seeded %d default alert rules", len(DEFAULT_RULES))
