"""Command-line administration.

    python -m backend.cli sensors list
    python -m backend.cli sensors ensure decoy-nas-01:internal decoy-db-01:internal --key-dir /keys

``ensure`` is idempotent, for provisioning scripts: it registers each sensor
that does not exist yet and writes its key to ``<key-dir>/<name>/sensor.key``
(mode 600). A sensor that exists keeps its key if the file still holds it;
otherwise the key is rotated and the file rewritten. Keys are never printed.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
from pathlib import Path

from sqlalchemy import select

from .database import AsyncSessionLocal, engine
from .models import Sensor
from .services import sensors
from .services.zones import ZONES


def _write_key(path: Path, key: str) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(key + "\n")
    tmp.replace(path)


def _parse_spec(spec: str) -> tuple[str, str]:
    name, _, zone = spec.partition(":")
    zone = zone or "external"
    if zone not in ZONES:
        raise SystemExit(f"{spec}: zone must be one of {', '.join(ZONES)}")
    problem = sensors.name_problem(name)
    if problem:
        raise SystemExit(f"{spec}: {problem}")
    return name, zone


async def ensure(specs: list[str], key_dir: Path) -> int:
    wanted = [_parse_spec(s) for s in specs]
    status = 0
    async with AsyncSessionLocal() as db:
        for name, zone in wanted:
            path = key_dir / name / "sensor.key"
            sensor = (await db.execute(select(Sensor).where(Sensor.name == name))).scalar_one_or_none()
            if sensor is None:
                sensor, key = await sensors.create(db, name, zone, "provisioned from the command line", None)
                _write_key(path, key)
                print(f"{name}: registered ({zone}), key written to {path}")
                continue
            if sensor.revoked_at is not None:
                print(f"{name}: revoked; register it under a new name", file=sys.stderr)
                status = 1
                continue
            if sensor.zone != zone:
                await sensors.update_details(db, sensor, zone, None)
                print(f"{name}: zone changed to {zone}")
            current = path.read_text().strip() if path.is_file() else ""
            if current and sensors.hash_key(current) == sensor.key_hash:
                print(f"{name}: up to date")
                continue
            key = await sensors.rotate(db, sensor, None)
            _write_key(path, key)
            print(f"{name}: key rotated and written to {path}")
    return status


async def list_sensors() -> int:
    async with AsyncSessionLocal() as db:
        rows = (await db.execute(select(Sensor).order_by(Sensor.name))).scalars().all()
    for s in rows:
        state = "revoked" if s.revoked_at else "active"
        seen = s.last_seen_at.isoformat(timespec="seconds") if s.last_seen_at else "never"
        print(f"{s.name:<32} {s.zone:<9} {state:<8} {s.key_prefix}…  last seen {seen}")
    if not rows:
        print("No registered sensors.")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m backend.cli")
    groups = parser.add_subparsers(dest="group", required=True)
    sensor_cmd = groups.add_parser("sensors", help="registered sensors and their keys")
    actions = sensor_cmd.add_subparsers(dest="action", required=True)
    actions.add_parser("list", help="list registered sensors")
    ens = actions.add_parser("ensure", help="register sensors and write their key files")
    ens.add_argument("specs", nargs="+", metavar="NAME[:ZONE]")
    ens.add_argument("--key-dir", type=Path, required=True)
    args = parser.parse_args(argv)

    async def run() -> int:
        try:
            if args.action == "list":
                return await list_sensors()
            return await ensure(args.specs, args.key_dir)
        finally:
            await engine.dispose()

    return asyncio.run(run())


if __name__ == "__main__":
    sys.exit(main())
