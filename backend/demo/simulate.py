"""Post a live trickle of synthetic attacks to the ingest API.

    python -m backend.demo.simulate --url http://backend:8000 --rate 0.2

Uses the same /api/ingest/batch endpoint (and X-Sensor-Key) as a real remote
sensor, so it exercises the full live path: ingest -> pipeline -> rules ->
WebSocket feed. Events are posted when they "happen" (timestamps are now).
"""

from __future__ import annotations

import argparse
import logging
import os
import random
import time
from datetime import UTC, datetime

import httpx

from . import generator

logger = logging.getLogger("honeydash.simulate")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--url", default=os.getenv("BACKEND_URL", "http://localhost:8000"))
    parser.add_argument(
        "--rate",
        type=float,
        default=float(os.getenv("SIM_SESSIONS_PER_MIN", "6")),
        help="attack sessions per minute",
    )
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)

    key = os.environ.get("SENSOR_API_KEY", "")
    if not key:
        raise SystemExit("SENSOR_API_KEY must be set (the simulator posts to /api/ingest)")
    rng = random.Random()
    client = httpx.Client(base_url=args.url, headers={"X-Sensor-Key": key}, timeout=15)
    logger.info("Simulating ~%.1f attack sessions/min against %s", args.rate, args.url)
    while True:
        records = generator.scenario(rng, datetime.now(UTC).replace(tzinfo=None))
        for rec in records:
            due = datetime.fromisoformat(rec["timestamp"].replace("Z", "+00:00"))
            time.sleep(min(max((due - datetime.now(UTC)).total_seconds(), 0), 45))
            rec.setdefault("sensor", generator.COWRIE_SENSOR)
            try:
                client.post("/api/ingest/event", json=rec).raise_for_status()
            except httpx.HTTPError as exc:
                logger.warning("Ingest failed: %s", exc)
                time.sleep(5)
        logger.info(
            "Simulated %s from %s (%d events)", records[0]["eventid"], records[0]["src_ip"], len(records)
        )
        time.sleep(rng.expovariate(args.rate / 60))


if __name__ == "__main__":
    main()
