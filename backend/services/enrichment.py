"""IP and malware enrichment workers.

Two independent queues so slow VirusTotal lookups never delay geolocation:

* geo worker  - local MaxMind lookups (milliseconds), writes ip_enrichments
* vt worker   - VirusTotal IP reports and malware hash reports, strictly
                rate limited (see virustotal.RateLimiter)

Only public IPs are looked up. Results are cached for
ENRICHMENT_CACHE_HOURS. On startup, IPs still missing enrichment are
re-queued (the queues are in memory).
"""

from __future__ import annotations

import asyncio
import logging
from datetime import timedelta

from sqlalchemy import case, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from ..config import settings
from ..database import AsyncSessionLocal
from ..demo.geo import demo_geo, is_demo_ip
from ..models import Event, IPEnrichment, MalwareSample, Session
from .geoip import GeoIPLookup, GeoResult
from .normalizer import is_public_ip, utcnow
from .virustotal import (
    NOT_FOUND,
    RateLimiter,
    VirusTotalClient,
    parse_file_report,
    parse_ip_report,
)

logger = logging.getLogger(__name__)

_geo_queue: asyncio.Queue[str] = asyncio.Queue(maxsize=50_000)
_vt_queue: asyncio.Queue[tuple[str, str]] = asyncio.Queue(maxsize=5_000)
_geo_pending: set[str] = set()
_vt_pending: set[tuple[str, str]] = set()

_geoip: GeoIPLookup | None = None
_vt: VirusTotalClient | None = None


def geoip() -> GeoIPLookup:
    global _geoip
    if _geoip is None:
        _geoip = GeoIPLookup(settings.geoip_city_db, settings.geoip_asn_db)
    return _geoip


def vt_client() -> VirusTotalClient:
    global _vt
    if _vt is None:
        _vt = VirusTotalClient(
            settings.virustotal_api_key,
            RateLimiter(settings.vt_requests_per_minute, settings.vt_daily_quota),
        )
    return _vt


def configure(geo: GeoIPLookup | None = None, vt: VirusTotalClient | None = None) -> None:
    """Swap the providers (used by tests)."""
    global _geoip, _vt
    if geo is not None:
        _geoip = geo
    if vt is not None:
        _vt = vt


def queue_sizes() -> dict[str, int]:
    return {"geo": _geo_queue.qsize(), "virustotal": _vt_queue.qsize()}


# ── queueing ────────────────────────────────────────────────────────────────


async def enqueue_ip(ip: str) -> None:
    if ip in _geo_pending or not (is_public_ip(ip) or is_demo_ip(ip)):
        return
    try:
        _geo_queue.put_nowait(ip)
        _geo_pending.add(ip)
    except asyncio.QueueFull:
        logger.warning("Geo enrichment queue full; dropping %s (retried on restart)", ip)


async def enqueue_file(file_hash: str) -> None:
    if settings.virustotal_api_key:
        _put_vt(("file", file_hash))


def _put_vt(job: tuple[str, str]) -> None:
    if job in _vt_pending:
        return
    try:
        _vt_queue.put_nowait(job)
        _vt_pending.add(job)
    except asyncio.QueueFull:
        logger.warning("VirusTotal queue full; dropping %s", job)


# ── geo ─────────────────────────────────────────────────────────────────────


def _geo_values(geo: GeoResult) -> dict:
    return {
        "country": geo.country,
        "country_code": geo.country_code,
        "city": geo.city,
        "region": geo.region,
        "latitude": geo.latitude,
        "longitude": geo.longitude,
        "asn": geo.asn,
        "isp": geo.as_org,
        "geo_source": "maxmind",
    }


async def _get_row(db, ip: str) -> IPEnrichment | None:
    return (
        await db.execute(select(IPEnrichment).where(IPEnrichment.ip_address == ip))
    ).scalar_one_or_none()


async def enrich_geo(ip: str) -> IPEnrichment | None:
    """Look up one IP and store the result. Returns the row, or None if cached."""
    now = utcnow()
    cutoff = now - timedelta(hours=settings.enrichment_cache_hours)
    async with AsyncSessionLocal() as db:
        row = await _get_row(db, ip)
        if row and row.geo_source == "demo":
            return None  # seeded demo data stays as it is
        fresh = bool(row and row.enriched_at and row.enriched_at > cutoff)
        if fresh and row.enrichment_status in ("complete", "not_found", "private"):
            return None

        if is_demo_ip(ip):
            # RFC 5737/3849 documentation ranges: demo data, fictional location
            values = {**demo_geo(ip), "enrichment_status": "complete", "enriched_at": now}
        elif not is_public_ip(ip):
            values = {"enrichment_status": "private", "enriched_at": now}
        else:
            geo = geoip().lookup(ip)
            if geo is None:
                values = {"enrichment_status": "unavailable"}
            elif not geo.found:
                values = {"enrichment_status": "not_found", "enriched_at": now}
            else:
                values = {**_geo_values(geo), "enrichment_status": "complete", "enriched_at": now}

        stmt = pg_insert(IPEnrichment).values(ip_address=ip, **values)
        await db.execute(stmt.on_conflict_do_update(index_elements=["ip_address"], set_=values))
        await db.commit()
        row = await _get_row(db, ip)

    if row.enrichment_status == "complete":
        await _broadcast_enrichment(row)
    if settings.virustotal_api_key and is_public_ip(ip):
        if row.vt_checked_at is None or row.vt_checked_at < cutoff:
            _put_vt(("ip", ip))
    return row


# ── VirusTotal ──────────────────────────────────────────────────────────────


async def enrich_vt_ip(ip: str) -> None:
    data = await vt_client().ip_report(ip)
    if data is None:
        return
    values = {"vt_checked_at": utcnow()}
    if data is not NOT_FOUND:
        values.update(parse_ip_report(data))
    async with AsyncSessionLocal() as db:
        stmt = pg_insert(IPEnrichment).values(ip_address=ip, **values)
        await db.execute(stmt.on_conflict_do_update(index_elements=["ip_address"], set_=values))
        await db.commit()
        row = await _get_row(db, ip)
    sev = severity_from_vt(row.vt_malicious)
    if sev:
        await upgrade_severity(ip, sev)
    await _broadcast_enrichment(row)


async def enrich_vt_file(file_hash: str) -> None:
    data = await vt_client().file_report(file_hash)
    if data is None:
        return
    values = {"vt_checked_at": utcnow()}
    if data is not NOT_FOUND:
        values.update({k: v for k, v in parse_file_report(data).items() if v is not None})
    column = MalwareSample.sha256 if len(file_hash) == 64 else MalwareSample.md5
    async with AsyncSessionLocal() as db:
        await db.execute(update(MalwareSample).where(column == file_hash).values(**values))
        await db.commit()


def severity_from_vt(vt_malicious: int | None) -> str | None:
    if vt_malicious is None:
        return None
    if vt_malicious >= 3:
        return "high"
    if vt_malicious >= 1:
        return "medium"
    return None


async def upgrade_severity(ip: str, new_sev: str) -> None:
    """Raise (never lower) the severity of this IP's events and sessions."""
    lower = ["low"] if new_sev == "medium" else ["low", "medium"]
    async with AsyncSessionLocal() as db:
        for model in (Event, Session):
            await db.execute(
                update(model)
                .where(model.src_ip == ip, model.severity.in_(lower))
                .values(severity=new_sev)
            )
        await db.commit()


async def _broadcast_enrichment(row: IPEnrichment) -> None:
    from .broadcaster import manager

    await manager.broadcast(
        {
            "type": "enrichment_update",
            "data": {
                "src_ip": row.ip_address,
                "country": row.country,
                "country_code": row.country_code,
                "city": row.city,
                "region": row.region,
                "lat": row.latitude,
                "lng": row.longitude,
                "isp": row.isp,
                "vt_malicious": row.vt_malicious,
                "vt_total": row.vt_total,
                "vt_reputation": row.vt_reputation,
            },
        }
    )


# ── workers ─────────────────────────────────────────────────────────────────


async def requeue_missing(limit: int = 5000) -> int:
    """Queue IPs/hashes that were never enriched (the queues live in memory)."""
    async with AsyncSessionLocal() as db:
        ips = list(
            (
                await db.execute(
                    select(Session.src_ip)
                    .outerjoin(IPEnrichment, IPEnrichment.ip_address == Session.src_ip)
                    .where(
                        or_(
                            IPEnrichment.id.is_(None),
                            IPEnrichment.enrichment_status.in_(("pending", "unavailable")),
                        )
                    )
                    .group_by(Session.src_ip)
                    .limit(limit)
                )
            ).scalars()
        )
        hashes: list[str] = []
        if settings.virustotal_api_key:
            hashes = list(
                (
                    await db.execute(
                        select(
                            case(
                                (MalwareSample.sha256.isnot(None), MalwareSample.sha256),
                                else_=MalwareSample.md5,
                            )
                        )
                        .where(MalwareSample.vt_checked_at.is_(None))
                        .limit(limit)
                    )
                ).scalars()
            )
    for ip in ips:
        await enqueue_ip(ip)
    for h in hashes:
        if h:
            await enqueue_file(h)
    return len(ips)


async def geo_worker() -> None:
    while True:
        ip = await _geo_queue.get()
        try:
            await enrich_geo(ip)
        except Exception:
            logger.exception("Geo enrichment failed for %s", ip)
        finally:
            _geo_pending.discard(ip)
            _geo_queue.task_done()


async def vt_worker() -> None:
    while True:
        job = await _vt_queue.get()
        kind, value = job
        try:
            if kind == "ip":
                await enrich_vt_ip(value)
            else:
                await enrich_vt_file(value)
        except Exception:
            logger.exception("VirusTotal enrichment failed for %s %s", kind, value)
        finally:
            _vt_pending.discard(job)
            _vt_queue.task_done()


async def start_enrichment_workers() -> None:
    geoip()  # logs whether the GeoLite2 databases were found
    requeued = await requeue_missing()
    if requeued:
        logger.info("Re-queued %d IPs for enrichment", requeued)
    tasks = [asyncio.create_task(geo_worker())]
    if settings.virustotal_api_key:
        logger.info(
            "VirusTotal enabled (%d req/min, %d/day)",
            settings.vt_requests_per_minute,
            settings.vt_daily_quota,
        )
        tasks.append(asyncio.create_task(vt_worker()))
    else:
        logger.info("VIRUSTOTAL_API_KEY not set; VirusTotal lookups disabled")
    await asyncio.gather(*tasks)
