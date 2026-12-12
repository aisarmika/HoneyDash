"""Cowrie log tailing (rotation, truncation, partial lines) and Dionaea polling."""

from __future__ import annotations

import os
import sqlite3

from sqlalchemy import func, select

from backend.database import AsyncSessionLocal
from backend.models import Event, MalwareSample, Session
from backend.services.cowrie_collector import CowrieTailer
from backend.services.dionaea_collector import poll_once


async def event_count() -> int:
    async with AsyncSessionLocal() as db:
        return await db.scalar(select(func.count(Event.id)))


# ── Cowrie ──────────────────────────────────────────────────────────────────


async def test_first_run_skips_history_unless_catchup(tmp_path, cowrie_lines, rules):
    log = tmp_path / "cowrie.json"
    log.write_text("\n".join(cowrie_lines[:5]) + "\n")

    tailer = CowrieTailer(str(log), "cowrie-01", catchup=False)
    assert await tailer.open_current(None, 0, first_run=True)
    assert tailer.position == log.stat().st_size
    assert await tailer.read_available() == 0
    tailer.close()

    catchup = CowrieTailer(str(log), "cowrie-01", catchup=True)
    await catchup.open_current(None, 0, first_run=True)
    assert await catchup.read_available() == 5
    catchup.close()


async def test_partial_lines_wait_for_newline(tmp_path, cowrie_lines, rules):
    log = tmp_path / "cowrie.json"
    log.write_text("")
    tailer = CowrieTailer(str(log), "cowrie-01")
    await tailer.open_current(None, 0, first_run=True)

    first = cowrie_lines[0]
    with log.open("a") as fh:
        fh.write(first[:40])
    assert await tailer.read_available() == 0
    assert await event_count() == 0
    with log.open("a") as fh:
        fh.write(first[40:] + "\n")
    assert await tailer.read_available() == 1
    assert await event_count() == 1
    assert tailer.position == log.stat().st_size
    tailer.close()


async def test_rotation_and_resume_from_saved_position(tmp_path, cowrie_lines, rules):
    log = tmp_path / "cowrie.json"
    log.write_text("")
    tailer = CowrieTailer(str(log), "cowrie-01")
    await tailer.open_current(None, 0, first_run=True)
    with log.open("a") as fh:
        fh.write("\n".join(cowrie_lines[:4]) + "\n")
    await tailer.read_available()
    saved_id, saved_pos = tailer.file_id, tailer.position

    # logrotate: move the file away, keep writing to the old handle, start a new file
    os.rename(log, tmp_path / "cowrie.json.1")
    with (tmp_path / "cowrie.json.1").open("a") as fh:
        fh.write(cowrie_lines[4] + "\n")
    log.write_text(cowrie_lines[6] + "\n")
    assert tailer.rotated_or_truncated() == "rotated"
    assert await tailer.read_available() == 1  # drain the old file first
    tailer.close()

    # Restart: saved id no longer matches -> new file read from the start
    resumed = CowrieTailer(str(log), "cowrie-01")
    await resumed.open_current(saved_id, saved_pos, first_run=False)
    assert resumed.position == 0
    assert await resumed.read_available() == 1
    resumed.close()

    # Restart on an unchanged file resumes exactly where it stopped
    again = CowrieTailer(str(log), "cowrie-01")
    await again.open_current(resumed.file_id, resumed.position, first_run=False)
    assert await again.read_available() == 0
    again.close()


async def test_truncation_is_detected(tmp_path, cowrie_lines, rules):
    log = tmp_path / "cowrie.json"
    log.write_text("\n".join(cowrie_lines[:3]) + "\n")
    tailer = CowrieTailer(str(log), "cowrie-01", catchup=True)
    await tailer.open_current(None, 0, first_run=True)
    await tailer.read_available()
    log.write_text("")  # copytruncate
    assert tailer.rotated_or_truncated() == "truncated"
    tailer.close()


# ── Dionaea ─────────────────────────────────────────────────────────────────


def make_dionaea_db(path) -> sqlite3.Connection:
    db = sqlite3.connect(path)
    db.executescript(
        """
        CREATE TABLE connections (
            connection INTEGER PRIMARY KEY, connection_type TEXT, connection_transport TEXT,
            connection_protocol TEXT, connection_timestamp INTEGER, connection_root INTEGER,
            connection_parent INTEGER, local_host TEXT, local_port INTEGER,
            remote_host TEXT, remote_hostname TEXT, remote_port INTEGER);
        CREATE TABLE logins (
            login INTEGER PRIMARY KEY, connection INTEGER,
            login_username TEXT, login_password TEXT);
        CREATE TABLE downloads (
            download INTEGER PRIMARY KEY, connection INTEGER,
            download_url TEXT, download_md5_hash TEXT);
        """
    )
    return db


def add_connection(db, conn_id, proto, port, ip, ts=1764583200):
    db.execute(
        "INSERT INTO connections VALUES (?, 'accept', 'tcp', ?, ?, NULL, NULL, '172.20.0.6', ?, ?, '', 40000)",
        (conn_id, proto, ts + conn_id, port, ip),
    )


async def test_dionaea_poll_maps_logins_and_downloads_once(tmp_path, rules):
    path = tmp_path / "dionaea.sqlite"
    db = make_dionaea_db(path)
    add_connection(db, 1, "mssqld", 1433, "203.0.113.70")
    add_connection(db, 2, "smbd", 445, "203.0.113.71")
    db.executemany(
        "INSERT INTO logins (connection, login_username, login_password) VALUES (1, 'sa', ?)",
        [("",), ("sa",), ("password",)],
    )
    db.execute("INSERT INTO downloads VALUES (1, 2, 'smb://203.0.113.71/x.exe', ?)", ("d" * 32,))
    db.commit()

    last_conn, last_dl, stored, more = await poll_once(str(path), "dionaea-01", 0, 0)
    assert (last_conn, last_dl, more) == (2, 1, False)
    assert stored == 2 + 3 + 1  # two connections, three logins, one download

    async with AsyncSessionLocal() as s:
        mssql = (await s.execute(select(Session).where(Session.src_ip == "203.0.113.70"))).scalar_one()
        assert mssql.login_attempts == 3 and mssql.attack_type == "MSSQL Brute Force"
        sample = (await s.execute(select(MalwareSample))).scalar_one()
        assert sample.md5 == "d" * 32 and sample.sha256 is None

    # Nothing new: no duplicates even if polled from zero again (idempotent store)
    assert (await poll_once(str(path), "dionaea-01", 2, 1))[2] == 0
    assert (await poll_once(str(path), "dionaea-01", 0, 0))[2] == 0
    assert await event_count() == 6

    add_connection(db, 3, "httpd", 80, "203.0.113.72")
    db.commit()
    db.close()
    last_conn, _, stored, _ = await poll_once(str(path), "dionaea-01", 2, 1)
    assert (last_conn, stored) == (3, 1)


async def test_dionaea_database_is_opened_read_only(tmp_path, rules):
    path = tmp_path / "dionaea.sqlite"
    db = make_dionaea_db(path)
    add_connection(db, 1, "ftpd", 21, "203.0.113.73")
    db.commit()
    mode = db.execute("PRAGMA journal_mode").fetchone()[0]
    db.close()
    os.chmod(path, 0o444)
    await poll_once(str(path), "dionaea-01", 0, 0)
    check = sqlite3.connect(path)
    assert check.execute("PRAGMA journal_mode").fetchone()[0] == mode  # not switched to WAL
    check.close()
