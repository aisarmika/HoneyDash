"""Load realistic demo data through the real pipeline.

    python -m backend.demo.seed [--days 7] [--per-day 160] [--force]

Skips if the database already contains events (unless --force). No
notifications are sent and no external lookups are made: documentation-range
IPs get fictional locations from backend.demo.geo.
"""

from __future__ import annotations

import argparse
import asyncio
import logging
import random
import time

from sqlalchemy import func, select

from ..database import AsyncSessionLocal, run_migrations
from ..models import Event
from ..services import alerting, normalizer
from ..services.alerting import seed_default_rules
from ..services.enrichment import enrich_geo
from ..services.ml_detector import run_ml_detection
from ..services.pipeline import store_event
from . import generator

logger = logging.getLogger("honeydash.seed")


def to_events(records: list[dict]):
    for rec in records:
        if rec["eventid"].startswith("cowrie."):
            ev = normalizer.from_cowrie(rec, generator.COWRIE_SENSOR)
        else:
            ev = normalizer.from_ingest(rec)
        if ev is not None:
            yield ev


async def _store_scenario(records: list[dict], sem: asyncio.Semaphore) -> int:
    async with sem:
        stored = 0
        last: dict[str, normalizer.NormalizedEvent] = {}
        for ev in to_events(records):
            result = await store_event(ev, live=False, enrich=False, evaluate_rules=False)
            stored += result.event_db_id is not None
            last[ev.session_id] = ev
        for ev in last.values():  # rules once per session, at its last event
            await alerting.evaluate(ev.session_id, ev.src_ip, at=ev.timestamp, live=False)
        return stored


async def seed(days: int, per_day: int, force: bool, rng_seed: int) -> None:
    await run_migrations()
    async with AsyncSessionLocal() as db:
        await seed_default_rules(db)
        existing = await db.scalar(select(func.count(Event.id)))
    if existing and not force:
        logger.info("Database already has %d events; skipping (use --force to add more)", existing)
        return

    rng = random.Random(rng_seed)
    scenarios = generator.history(rng, normalizer.utcnow(), days, per_day)
    started = time.monotonic()
    sem = asyncio.Semaphore(8)
    counts = await asyncio.gather(*(_store_scenario(s, sem) for s in scenarios))

    ips = {rec["src_ip"] for s in scenarios for rec in s}
    for ip in ips:
        await enrich_geo(ip)
    flagged = await run_ml_detection()
    logger.info(
        "Seeded %d events in %d sessions from %d sources in %.1fs (ML flagged %s)",
        sum(counts),
        len(scenarios),
        len(ips),
        time.monotonic() - started,
        flagged,
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Load demo honeypot data")
    parser.add_argument("--days", type=int, default=7)
    parser.add_argument("--per-day", type=int, default=160, help="attack sessions per day")
    parser.add_argument("--force", action="store_true", help="seed even if data exists")
    parser.add_argument("--seed", type=int, default=1337, help="random seed")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("backend.services.alerting").setLevel(logging.WARNING)
    asyncio.run(seed(args.days, args.per_day, args.force, args.seed))


if __name__ == "__main__":
    main()
