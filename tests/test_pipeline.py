"""Storing events: session counters, idempotency, malware samples."""

from __future__ import annotations

from sqlalchemy import func, select

from backend.database import AsyncSessionLocal
from backend.models import Event, MalwareSample, Session
from backend.services.normalizer import from_cowrie_line, from_ingest
from backend.services.pipeline import store_event


async def counts():
    async with AsyncSessionLocal() as db:
        return (
            await db.scalar(select(func.count(Event.id))),
            await db.scalar(select(func.count(Session.id))),
        )


async def session(sid: str) -> Session:
    async with AsyncSessionLocal() as db:
        return (await db.execute(select(Session).where(Session.session_id == sid))).scalar_one()


async def test_sample_is_stored_with_correct_counters(loaded):
    assert await counts() == (14, 3)  # session.closed updates the session, it is not a row

    a = await session("a1b2c3d4e5f6")
    assert (a.login_attempts, a.login_success, a.commands_run, a.files_downloaded) == (4, True, 2, 1)
    assert a.severity == "high" and a.attack_type == "Malware Download"
    assert a.duration_secs == 20.5 and a.end_time is not None
    assert (a.protocol, a.dst_port) == ("ssh", 2222)

    b = await session("0f1e2d3c4b5a")
    assert (b.login_attempts, b.login_success, b.severity) == (2, False, "low")
    assert (b.protocol, b.dst_port) == ("telnet", 2223)


async def test_replaying_the_same_log_changes_nothing(loaded, cowrie_lines):
    before = await counts()
    a_before = await session("a1b2c3d4e5f6")
    for line in cowrie_lines:
        ev = from_cowrie_line(line, "cowrie-01")
        if ev is not None:
            result = await store_event(ev, live=False, enrich=False)
            assert result.event_db_id is None  # nothing new
    assert await counts() == before
    a_after = await session("a1b2c3d4e5f6")
    assert (a_after.login_attempts, a_after.commands_run, a_after.files_downloaded) == (
        a_before.login_attempts,
        a_before.commands_run,
        a_before.files_downloaded,
    )


async def test_download_creates_one_malware_sample(loaded):
    async with AsyncSessionLocal() as db:
        samples = (await db.execute(select(MalwareSample))).scalars().all()
    assert len(samples) == 1
    s = samples[0]
    assert s.sha256 == "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    assert s.src_ip == "203.0.113.10"


async def test_same_file_from_two_sources_is_one_sample(rules):
    for i, ip in enumerate(("203.0.113.20", "203.0.113.21")):
        ev = from_ingest(
            {
                "eventid": "dionaea.download.complete",
                "src_ip": ip,
                "session": f"s{i}",
                "md5": "c" * 32,
                "dst_port": 445,
            }
        )
        await store_event(ev, live=False, enrich=False)
    async with AsyncSessionLocal() as db:
        assert await db.scalar(select(func.count(MalwareSample.id))) == 1


async def test_events_from_different_sensors_with_same_session_id_do_not_merge_counts(rules):
    base = {"eventid": "web.login.failed", "src_ip": "203.0.113.30", "username": "a", "password": "b"}
    await store_event(
        from_ingest({**base, "session": "x1", "timestamp": "2026-12-01T10:00:00Z"}), live=False, enrich=False
    )
    await store_event(
        from_ingest({**base, "session": "x1", "timestamp": "2026-12-01T10:00:01Z"}), live=False, enrich=False
    )
    s = await session("x1")
    assert s.login_attempts == 2


async def test_store_event_enqueues_enrichment_for_public_ips_only(rules):
    from backend.services import enrichment

    for ip in ("8.8.8.8", "10.0.0.5"):
        ev = from_ingest({"eventid": "web.request", "src_ip": ip, "session": f"s-{ip}"})
        await store_event(ev, live=False)
    assert enrichment._geo_pending == {"8.8.8.8"}
