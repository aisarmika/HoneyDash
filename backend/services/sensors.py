"""Registered sensors and their ingest keys.

Each registered sensor has its own key. The key, not the payload, decides
which sensor an event comes from and which zone it is in, so a stolen key can
only speak for its own sensor, and one key can be rotated or revoked without
touching the others.

Keys look like ``hds_<43 url-safe characters>`` (256 bits of randomness).
Only their SHA-256 is stored: the keys are random, so a fast hash is enough,
and lookups by hash need no per-row comparison.

The shared ``SENSOR_API_KEY`` still works for sensors that are not
registered (the demo simulator, existing forwarders), but it can never report
under the name of a registered sensor.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import re
import secrets
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import func, select, update

from ..config import settings
from ..database import AsyncSessionLocal
from ..models import Sensor
from .normalizer import utcnow
from .zones import ZONES

logger = logging.getLogger(__name__)

KEY_PREFIX = "hds_"
NAME_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")


@dataclass(frozen=True)
class Identity:
    """Who sent an ingest request."""

    sensor_id: int | None  # None: the shared SENSOR_API_KEY
    name: str | None
    zone: str | None

    @property
    def registered(self) -> bool:
        return self.sensor_id is not None


SHARED = Identity(None, None, None)


def new_key() -> str:
    return KEY_PREFIX + secrets.token_urlsafe(32)


def hash_key(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def key_prefix(key: str) -> str:
    return key[: len(KEY_PREFIX) + 6]


def local_collector_names() -> set[str]:
    """Names used by the collectors inside HoneyDash; a remote sensor may not take them."""
    return {settings.cowrie_sensor_name, settings.dionaea_sensor_name}


def name_problem(name: str) -> str | None:
    if not NAME_RE.match(name or ""):
        return "Sensor names use 1-64 letters, digits, dots, dashes or underscores"
    if name in local_collector_names():
        return f"{name!r} is the name of a built-in collector"
    return None


async def authenticate(key: str | None) -> Identity | None:
    """The sender of a request, or None if the key is unknown or revoked."""
    if not key:
        return None
    if key.startswith(KEY_PREFIX):
        async with AsyncSessionLocal() as db:
            row = (
                await db.execute(
                    select(Sensor.id, Sensor.name, Sensor.zone).where(
                        Sensor.key_hash == hash_key(key), Sensor.revoked_at.is_(None)
                    )
                )
            ).first()
        if row is not None:
            return Identity(row.id, row.name, row.zone)
    shared = settings.sensor_api_key
    if shared and hmac.compare_digest(key.encode(), shared.encode()):
        return SHARED
    return None


async def any_active() -> bool:
    async with AsyncSessionLocal() as db:
        return await db.scalar(select(Sensor.id).where(Sensor.revoked_at.is_(None)).limit(1)) is not None


async def registered_names() -> set[str]:
    """Every registered name, revoked ones included: the shared key may use none of them."""
    async with AsyncSessionLocal() as db:
        return set((await db.execute(select(Sensor.name))).scalars())


async def touch(sensor_id: int, *, heartbeat: bool = False, at: datetime | None = None) -> None:
    at = at or utcnow()
    values = {"last_seen_at": at}
    if heartbeat:
        values["last_heartbeat_at"] = at
    async with AsyncSessionLocal() as db:
        await db.execute(update(Sensor).where(Sensor.id == sensor_id).values(**values))
        await db.commit()


# ── management (admin API and CLI) ──────────────────────────────────────────


class SensorError(ValueError):
    """A request the caller can fix (bad name, duplicate, revoked)."""


def _check_zone(zone: str) -> None:
    if zone not in ZONES:
        raise SensorError(f"zone must be one of: {', '.join(ZONES)}")


async def create(
    db, name: str, zone: str, description: str | None, created_by: str | None
) -> tuple[Sensor, str]:
    problem = name_problem(name)
    if problem:
        raise SensorError(problem)
    _check_zone(zone)
    if await db.scalar(select(Sensor.id).where(func.lower(Sensor.name) == name.lower())) is not None:
        raise SensorError(f"A sensor named {name!r} already exists")
    key = new_key()
    sensor = Sensor(
        name=name,
        zone=zone,
        description=description or None,
        key_hash=hash_key(key),
        key_prefix=key_prefix(key),
        created_by=created_by,
    )
    db.add(sensor)
    await db.commit()
    await db.refresh(sensor)
    logger.info("Sensor %s registered (%s zone) by %s", name, zone, created_by or "cli")
    return sensor, key


async def rotate(db, sensor: Sensor, by: str | None) -> str:
    if sensor.revoked_at is not None:
        raise SensorError("A revoked sensor cannot get a new key; register it under a new name")
    key = new_key()
    sensor.key_hash = hash_key(key)
    sensor.key_prefix = key_prefix(key)
    sensor.key_rotated_at = utcnow()
    await db.commit()
    await db.refresh(sensor)
    logger.info("Key for sensor %s rotated by %s", sensor.name, by or "cli")
    return key


async def revoke(db, sensor: Sensor, by: str | None) -> None:
    if sensor.revoked_at is None:
        sensor.revoked_at = utcnow()
        await db.commit()
        await db.refresh(sensor)
        logger.info("Sensor %s revoked by %s", sensor.name, by or "unknown")


async def update_details(db, sensor: Sensor, zone: str | None, description: str | None) -> None:
    if zone is not None:
        _check_zone(zone)
        sensor.zone = zone
    if description is not None:
        sensor.description = description or None
    await db.commit()
    await db.refresh(sensor)


def to_dict(s: Sensor) -> dict:
    def iso(dt):
        return dt.isoformat() + "Z" if dt else None

    return {
        "id": s.id,
        "name": s.name,
        "zone": s.zone,
        "description": s.description,
        "key_prefix": s.key_prefix,
        "status": "revoked" if s.revoked_at else "active",
        "created_at": iso(s.created_at),
        "created_by": s.created_by,
        "key_rotated_at": iso(s.key_rotated_at),
        "last_seen_at": iso(s.last_seen_at),
        "last_heartbeat_at": iso(s.last_heartbeat_at),
        "revoked_at": iso(s.revoked_at),
    }
