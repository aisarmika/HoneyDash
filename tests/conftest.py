"""Shared fixtures.

Tests run against a real PostgreSQL database (the app relies on Postgres
features such as ON CONFLICT and FOR UPDATE). Point TEST_DATABASE_URL at a
throwaway database; scripts/test.sh starts one in Docker. The schema is
dropped and re-created from the Alembic migrations once per run, and every
table is truncated before each test.

No test talks to the network: VirusTotal is disabled by default and replaced
with httpx.MockTransport where it is tested, and GeoIP uses fakes.
"""

from __future__ import annotations

import asyncio
import os
from datetime import timedelta
from pathlib import Path

import pytest

TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL")
if not TEST_DATABASE_URL:
    raise pytest.UsageError(
        "Set TEST_DATABASE_URL to a disposable PostgreSQL database "
        "(postgresql+asyncpg://...), or run ./scripts/test.sh"
    )

# Settings are read at import time, so configure them before importing the app.
# Real environment values (or a developer's .env) must never leak into tests.
os.environ.update(
    {
        "DATABASE_URL": TEST_DATABASE_URL,
        "SECRET_KEY": "test-only-secret-key-that-is-long-enough-0123456789",
        "SENSOR_API_KEY": "test-sensor-key-0123456789abcdef",
        "ADMIN_INITIAL_PASSWORD": "",
        "ADMIN_PASSWORD_HASH": "",
        "BACKGROUND_TASKS_ENABLED": "false",
        "COWRIE_LOG_PATH": "",
        "DIONAEA_DB_PATH": "",
        "DIONAEA_BINARIES_DIR": "",
        "GEOIP_CITY_DB": "/nonexistent/GeoLite2-City.mmdb",
        "GEOIP_ASN_DB": "/nonexistent/GeoLite2-ASN.mmdb",
        "VIRUSTOTAL_API_KEY": "",
        "PUBLIC_DASHBOARD_ENABLED": "true",
        "CORS_ORIGINS": "",
        "NOTIFY_ALLOW_PRIVATE_TARGETS": "false",
        "LOG_CATCHUP_ON_START": "false",
    }
)

import httpx  # noqa: E402
from sqlalchemy import text  # noqa: E402

from backend.auth import create_access_token, hash_password, login_throttle  # noqa: E402
from backend.database import AsyncSessionLocal, engine, run_migrations  # noqa: E402
from backend.models import Base, User  # noqa: E402
from backend.services import alerting, enrichment  # noqa: E402

SAMPLES = Path(__file__).parent / "samples"
PASSWORD = "correct-horse-battery"


@pytest.fixture(scope="session")
def _schema() -> None:
    async def build() -> None:
        async with engine.begin() as conn:
            await conn.execute(text("DROP SCHEMA IF EXISTS public CASCADE"))
            await conn.execute(text("CREATE SCHEMA public"))
        await run_migrations()
        await engine.dispose()

    asyncio.run(build())


@pytest.fixture(autouse=True)
async def clean_state(_schema):
    tables = ", ".join(t.name for t in Base.metadata.sorted_tables)
    async with engine.begin() as conn:
        await conn.execute(text(f"TRUNCATE {tables} RESTART IDENTITY CASCADE"))
    alerting.invalidate_rule_cache()
    login_throttle._failures.clear()
    _reset_enrichment()
    yield
    _reset_enrichment()
    await engine.dispose()  # asyncpg connections belong to this test's event loop


def _reset_enrichment() -> None:
    for queue in (enrichment._geo_queue, enrichment._vt_queue):
        while not queue.empty():
            queue.get_nowait()
    enrichment._geo_pending.clear()
    enrichment._vt_pending.clear()
    enrichment._geoip = None
    enrichment._vt = None


@pytest.fixture(scope="session")
def password_hash() -> str:
    return hash_password(PASSWORD)  # bcrypt is slow: hash once per run


@pytest.fixture
async def users(password_hash) -> dict[str, User]:
    async with AsyncSessionLocal() as db:
        made = {
            role: User(email=f"{role}@example.test", password_hash=password_hash, role=role)
            for role in ("admin", "analyst", "viewer")
        }
        db.add_all(made.values())
        await db.commit()
        for u in made.values():
            await db.refresh(u)
    return made


@pytest.fixture
def tokens(users) -> dict[str, str]:
    return {role: create_access_token(u) for role, u in users.items()}


@pytest.fixture
def auth(tokens):
    def headers(role: str) -> dict[str, str]:
        return {"Authorization": f"Bearer {tokens[role]}"}

    return headers


@pytest.fixture
async def client():
    from backend.main import app

    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as c:
        yield c


@pytest.fixture
async def rules():
    async with AsyncSessionLocal() as db:
        await alerting.seed_default_rules(db)
    alerting.invalidate_rule_cache()


@pytest.fixture
def cowrie_lines() -> list[str]:
    return (SAMPLES / "cowrie.json").read_text().splitlines()


@pytest.fixture
async def loaded(cowrie_lines, rules):
    """The Cowrie sample stored through the real pipeline."""
    from backend.services.normalizer import from_cowrie_line
    from backend.services.pipeline import store_event

    for line in cowrie_lines:
        ev = from_cowrie_line(line, "cowrie-01")
        if ev is not None:
            await store_event(ev, live=False, enrich=False)
    return cowrie_lines


async def shift_to_now(age: timedelta = timedelta(minutes=5)) -> None:
    """Move the stored sample (dated 2026-12-01) so its last event is ``age`` ago."""
    from sqlalchemy import func, select, update

    from backend.models import Event, Session
    from backend.services.normalizer import utcnow

    async with AsyncSessionLocal() as db:
        newest = await db.scalar(select(func.max(Event.timestamp)))
        delta = utcnow() - age - newest
        await db.execute(update(Event).values(timestamp=Event.timestamp + delta))
        await db.execute(
            update(Session).values(
                start_time=Session.start_time + delta,
                end_time=Session.end_time + delta,
            )
        )
        await db.commit()
