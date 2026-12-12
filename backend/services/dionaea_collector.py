"""Poll Dionaea's logsql SQLite database and feed new rows through the pipeline.

* The database is opened read-only (``mode=ro``); HoneyDash never writes to it.
* Last processed ``connections.connection`` / ``downloads.download`` ids are
  stored in ``collector_state``, so restarts resume where they stopped.
* Every login row becomes its own event (a connection can carry many).
* If Dionaea's binaries directory is mounted, the SHA-256 of each captured
  file is computed so it can be looked up on VirusTotal.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import sqlite3
from pathlib import Path
from typing import Any

from ..config import settings
from . import collector_state
from .normalizer import (
    from_dionaea_connection,
    from_dionaea_download,
    from_dionaea_login,
    utcnow,
)
from .pipeline import store_event

logger = logging.getLogger(__name__)

STATE_NAME = "dionaea"
POLL_SECONDS = 10
BATCH = 500


def _connect(db_path: str) -> sqlite3.Connection:
    conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True, timeout=5)
    conn.row_factory = sqlite3.Row
    return conn


def _max_ids(db_path: str) -> tuple[int, int]:
    with _connect(db_path) as conn:
        c = conn.execute("SELECT COALESCE(MAX(connection), 0) FROM connections").fetchone()[0]
        try:
            d = conn.execute("SELECT COALESCE(MAX(download), 0) FROM downloads").fetchone()[0]
        except sqlite3.OperationalError:
            d = 0
    return int(c), int(d)


def _fetch(db_path: str, last_conn: int, last_dl: int):
    with _connect(db_path) as conn:
        connections = [
            dict(r)
            for r in conn.execute(
                "SELECT * FROM connections WHERE connection > ? ORDER BY connection LIMIT ?",
                (last_conn, BATCH),
            )
        ]
        logins: dict[int, list[dict[str, Any]]] = {}
        if connections:
            ids = [c["connection"] for c in connections]
            marks = ",".join("?" * len(ids))
            try:
                for r in conn.execute(
                    f"SELECT * FROM logins WHERE connection IN ({marks}) ORDER BY login",  # noqa: S608
                    ids,
                ):
                    logins.setdefault(r["connection"], []).append(dict(r))
            except sqlite3.OperationalError:
                pass
        try:
            downloads = [
                dict(r)
                for r in conn.execute(
                    """
                    SELECT d.download, d.connection, d.download_url, d.download_md5_hash,
                           c.connection_timestamp, c.connection_protocol, c.local_port,
                           c.remote_host, c.remote_port
                    FROM downloads d JOIN connections c ON c.connection = d.connection
                    WHERE d.download > ? ORDER BY d.download LIMIT ?
                    """,
                    (last_dl, BATCH),
                )
            ]
        except sqlite3.OperationalError:
            downloads = []
    return connections, logins, downloads


def _sha256_of_binary(md5: str | None) -> tuple[str | None, int | None]:
    if not md5 or not settings.dionaea_binaries_dir:
        return None, None
    path = Path(settings.dionaea_binaries_dir) / md5
    try:
        h = hashlib.sha256()
        with path.open("rb") as fh:
            for block in iter(lambda: fh.read(65536), b""):
                h.update(block)
        return h.hexdigest(), path.stat().st_size
    except OSError:
        return None, None


async def poll_once(
    db_path: str, sensor: str, last_conn: int, last_dl: int
) -> tuple[int, int, int, bool]:
    """Process one batch of new rows.

    Returns (last_conn, last_dl, events_stored, more_rows_pending).
    """
    connections, logins, downloads = await asyncio.to_thread(_fetch, db_path, last_conn, last_dl)
    stored = 0
    for row in connections:
        events = [from_dionaea_connection(row, sensor)]
        events += [
            from_dionaea_login(row, login, i, sensor)
            for i, login in enumerate(logins.get(row["connection"], []))
        ]
        for ev in events:
            if ev is not None and (await store_event(ev)).event_db_id is not None:
                stored += 1
        last_conn = max(last_conn, int(row["connection"]))

    for row in downloads:
        sha256, size = await asyncio.to_thread(_sha256_of_binary, row.get("download_md5_hash"))
        ev = from_dionaea_download(row, sensor, sha256=sha256, file_size=size)
        if ev is not None and (await store_event(ev)).event_db_id is not None:
            stored += 1
        last_dl = max(last_dl, int(row["download"]))
    more = len(connections) >= BATCH or len(downloads) >= BATCH
    return last_conn, last_dl, stored, more


async def start_dionaea_collector() -> None:
    db_path = settings.dionaea_db_path
    if not db_path:
        logger.info("DIONAEA_DB_PATH not set; Dionaea collector disabled")
        return
    sensor = settings.dionaea_sensor_name
    logger.info("Dionaea collector watching %s", db_path)

    state = await collector_state.load(STATE_NAME)
    last_conn = state.position if state else 0
    last_dl = state.position2 if state else 0
    waiting_logged = False

    while True:
        try:
            if not os.path.exists(db_path):
                if not waiting_logged:
                    logger.info("Waiting for Dionaea database at %s", db_path)
                    waiting_logged = True
                await asyncio.sleep(30)
                continue
            if state is None:
                if not settings.log_catchup_on_start:
                    last_conn, last_dl = await asyncio.to_thread(_max_ids, db_path)
                    logger.info(
                        "First run: skipping existing Dionaea history (connection>%d, download>%d)",
                        last_conn,
                        last_dl,
                    )
                await collector_state.save(STATE_NAME, position=last_conn, position2=last_dl)
                state = await collector_state.load(STATE_NAME)

            more = True
            while more:
                prev = (last_conn, last_dl)
                last_conn, last_dl, stored, more = await poll_once(
                    db_path, sensor, last_conn, last_dl
                )
                if (last_conn, last_dl) != prev:
                    await collector_state.save(
                        STATE_NAME,
                        position=last_conn,
                        position2=last_dl,
                        processed_delta=stored,
                        last_event_at=utcnow() if stored else None,
                    )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.exception("Dionaea collector error")
            await collector_state.save(
                STATE_NAME, position=last_conn, position2=last_dl, last_error=str(exc)[:500]
            )
        await asyncio.sleep(POLL_SECONDS)
