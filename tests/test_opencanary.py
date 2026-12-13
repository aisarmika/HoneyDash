"""OpenCanary decoys: forwarder envelope, normaliser mapping and the full ingest path."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
from sqlalchemy import select

from backend.database import AsyncSessionLocal
from backend.models import Alert, Event, Session
from backend.services import normalizer as n

KEY = {"X-Sensor-Key": "test-sensor-key-0123456789abcdef"}

_spec = importlib.util.spec_from_file_location(
    "forwarder", Path(__file__).resolve().parents[1] / "sensor" / "forwarder.py"
)
forwarder = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(forwarder)


def canary(logtype: int, logdata: dict | None = None, dst_port: int = 22, **over) -> dict:
    """A record as OpenCanary 0.9 writes it (one JSON object per log line)."""
    record = {
        "dst_host": "10.66.20.30",
        "dst_port": dst_port,
        "local_time": "2026-12-01 10:00:00.123456",
        "local_time_adjusted": "2026-12-01 11:00:00.123456",
        "logdata": logdata or {},
        "logtype": logtype,
        "node_id": "decoy-srv-01",
        "src_host": "10.66.20.23",
        "src_port": 51234,
        "utc_time": "2026-12-01 10:00:00.123456",
    }
    record.update(over)
    return record


def normalise(record: dict) -> n.NormalizedEvent | None:
    event = forwarder.opencanary_event(record, "decoy-srv-01")
    return n.from_ingest(event) if event else None


# ── forwarder ───────────────────────────────────────────────────────────────


def test_forwarder_wraps_opencanary_records():
    event = forwarder.opencanary_event(canary(4002, {"USERNAME": "root", "PASSWORD": "toor"}), "decoy-srv-01")
    assert event == {
        "eventid": "opencanary.4002",
        "src_ip": "10.66.20.23",
        "sensor": "decoy-srv-01",
        "logtype": 4002,
        "logdata": {"USERNAME": "root", "PASSWORD": "toor"},
        "dst_host": "10.66.20.30",
        "node_id": "decoy-srv-01",
        "timestamp": "2026-12-01T10:00:00.123456Z",
        "src_port": 51234,
        "dst_port": 22,
    }
    # Port scans report -1 for unknown ports; the ingest schema wants 0-65535 or nothing.
    assert "src_port" not in forwarder.opencanary_event(canary(5001, src_port=-1), "d")


@pytest.mark.parametrize(
    "record",
    [
        canary(1001, {"msg": {"logdata": "Canary running!!!"}}, src_host="", dst_port=-1),
        canary(1004, src_host=""),  # heartbeat
        {"logdata": "[ERR] not a canary event"},
        canary("x"),
        canary(4002, src_host=None),
    ],
)
def test_forwarder_skips_service_chatter(record):
    assert forwarder.opencanary_event(record, "decoy-srv-01") is None


def test_forwarder_cowrie_mode_unchanged():
    rec = {"eventid": "cowrie.login.failed", "src_ip": "198.51.100.4"}
    assert forwarder.cowrie_event(rec, "cowrie-vps")["sensor"] == "cowrie-vps"
    assert forwarder.cowrie_event({"eventid": "web.request"}, "cowrie-vps") is None


def test_forwarder_requires_a_known_format_and_sensor_name(monkeypatch, tmp_path):
    monkeypatch.setenv("HONEYDASH_URL", "https://honeydash.example.test")
    monkeypatch.setenv("SENSOR_API_KEY", "x" * 32)
    monkeypatch.setenv("LOG_PATH", str(tmp_path / "opencanary.log"))
    monkeypatch.delenv("SENSOR_NAME", raising=False)
    monkeypatch.setenv("LOG_FORMAT", "syslog")
    with pytest.raises(SystemExit, match="LOG_FORMAT"):
        forwarder.Forwarder()
    monkeypatch.setenv("LOG_FORMAT", "opencanary")
    with pytest.raises(SystemExit, match="SENSOR_NAME"):
        forwarder.Forwarder()  # a decoy must be named, or it would not count as internal
    monkeypatch.setenv("SENSOR_NAME", "decoy-srv-01")
    assert forwarder.Forwarder().convert is forwarder.opencanary_event


def test_forwarder_reads_an_opencanary_log(monkeypatch, tmp_path):
    import json

    log = tmp_path / "opencanary.log"
    lines = [
        canary(1001, {"msg": {"logdata": "Canary running!!!"}}, src_host=""),
        canary(4000, {"SESSION": "3"}),
        canary(4002, {"USERNAME": "admin", "PASSWORD": "admin"}),
    ]
    log.write_text("".join(json.dumps(r) + "\n" for r in lines) + '{"partial":')
    for k, v in {
        "HONEYDASH_URL": "https://honeydash.example.test",
        "SENSOR_API_KEY": "x" * 32,
        "LOG_FORMAT": "opencanary",
        "LOG_PATH": str(log),
        "SENSOR_NAME": "decoy-srv-01",
        "STATE_FILE": str(tmp_path / "state.json"),
        "FORWARD_EXISTING": "1",
    }.items():
        monkeypatch.setenv(k, v)
    f = forwarder.Forwarder()
    assert f.open_log()
    events, pos = f.read_batch()
    assert [e["eventid"] for e in events] == ["opencanary.4000", "opencanary.4002"]
    assert pos == log.stat().st_size - len('{"partial":')  # an unfinished line waits
    f.fh.close()


# ── normaliser ──────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    ("logtype", "logdata", "port", "expected"),
    [
        (4000, {"SESSION": "1"}, 22, ("opencanary.ssh.connect", "ssh", "SSH Connect", None)),
        (
            4002,
            {"USERNAME": "root", "PASSWORD": "toor", "REMOTEVERSION": "SSH-2.0-libssh"},
            22,
            ("opencanary.ssh.login", "ssh", "SSH Brute Force", n.LOGIN_FAILED),
        ),
        (
            2000,
            {"USERNAME": "ftp", "PASSWORD": "x"},
            21,
            ("opencanary.ftp.login", "ftp", "FTP Brute Force", n.LOGIN_FAILED),
        ),
        (
            3000,
            {"PATH": "/index.html", "SKIN": "nasLogin"},
            80,
            ("opencanary.http.request", "http", "Web Probe", None),
        ),
        (
            3001,
            {"USERNAME": "admin", "PASSWORD": "admin", "PATH": "/index.html"},
            443,
            ("opencanary.https.login", "https", "Web Brute Force", n.LOGIN_FAILED),
        ),
        (
            8001,
            {"USERNAME": "root", "PASSWORD": "9d7f"},
            3306,
            ("opencanary.mysql.login", "mysql", "MySQL Brute Force", n.LOGIN_FAILED),
        ),
        (9003, {}, 3306, ("opencanary.mysql.connect", "mysql", "MySQL Probe", None)),
        (
            17001,
            {"CMD": "CONFIG", "ARGS": "GET *"},
            6379,
            ("opencanary.redis.command", "redis", "Redis Command", n.COMMAND),
        ),
        (14001, {}, 3389, ("opencanary.rdp.connect", "rdp", "RDP Probe", None)),
        (
            14001,
            {"USERNAME": "CORP\\svc_backup"},
            3389,
            ("opencanary.rdp.connect", "rdp", "RDP Brute Force", n.LOGIN_FAILED),
        ),
        (
            16001,
            {"HOST": "git.corp", "REPO": "infra.git"},
            9418,
            ("opencanary.git.clone", "git", "Git Repository Access", None),
        ),
        (18001, {"BANNER_ID": "1"}, 8080, ("opencanary.http.connect", "http", "HTTP Probe", None)),
        (18001, {"BANNER_ID": "1"}, 8001, ("opencanary.tcp.connect", "tcp", "TCP Probe", None)),
        (5001, {}, 445, ("opencanary.tcp.portscan", "tcp", "Port Scan", None)),
        (
            19001,
            {"QUERY_NAME": "DC03"},
            5355,
            ("opencanary.llmnr.poisoning", "llmnr", "LLMNR Poisoning", None),
        ),
        (99001, {"msg": "custom"}, 7000, ("opencanary.tcp.interaction", "tcp", "Decoy Interaction", None)),
    ],
)
def test_opencanary_mapping(logtype, logdata, port, expected):
    ev = normalise(canary(logtype, logdata, dst_port=port))
    assert (ev.event_id, ev.protocol, ev.attack_type, ev.counter) == expected
    assert ev.src_ip == "10.66.20.23" and ev.sensor == "decoy-srv-01"
    assert ev.timestamp.isoformat() == "2026-12-01T10:00:00.123456"


def test_opencanary_fields():
    ssh = normalise(canary(4002, {"USERNAME": "root", "PASSWORD": "toor"}))
    assert (ssh.username, ssh.password, ssh.src_port, ssh.dst_port) == ("root", "toor", 51234, 22)
    redis = normalise(canary(17001, {"CMD": "CONFIG", "ARGS": "SET dir /var/spool/cron"}, dst_port=6379))
    assert redis.command == "CONFIG SET dir /var/spool/cron"
    web = normalise(canary(3000, {"PATH": "/admin/backup.zip"}, dst_port=80))
    assert web.url == "/admin/backup.zip"
    probe = normalise(canary(17001, {"CMD": "", "ARGS": ""}, dst_port=6379))  # nmap -sV
    assert (probe.attack_type, probe.counter, probe.command) == ("Redis Probe", None, None)
    mysql = normalise(canary(8001, {"USERNAME": "root", "PASSWORD": "c2e96b96"}, dst_port=3306))
    assert (mysql.username, mysql.password) == ("root", None)  # only a salted hash is sent
    git = normalise(canary(16001, {"REPO": "infra.git"}, dst_port=9418))
    assert git.url == "infra.git"
    snmp = normalise(canary(13001, {"COMMUNITY_STRING": "public"}, dst_port=161))
    assert snmp.password == "public"
    # VNC hides passwords that are not in its common list behind a placeholder.
    vnc = normalise(canary(12001, {"VNC Password": "<Password was not in the common list>"}, dst_port=5900))
    assert vnc.password is None and vnc.counter == n.LOGIN_FAILED
    assert normalise(canary(12001, {"VNC Password": "password"}, dst_port=5900)).password == "password"
    # A login form posted without fields.
    form = normalise(canary(3001, {"USERNAME": "<not supplied>", "PASSWORD": "<not supplied>"}, dst_port=80))
    assert (form.username, form.password, form.counter) == (None, None, n.LOGIN_FAILED)


@pytest.mark.parametrize("logtype", [1000, 1001, 1004, 2001, 3003, 4001])
def test_opencanary_service_chatter_is_ignored(logtype):
    assert n.from_ingest({"eventid": f"opencanary.{logtype}", "src_ip": "10.66.20.23"}) is None


def test_opencanary_event_id_must_be_numeric():
    assert n.from_ingest({"eventid": "opencanary.ssh.login", "src_ip": "10.66.20.23"}) is None


# ── end to end: OpenCanary log line -> forwarder -> ingest API -> alert ─────


async def test_decoy_attack_end_to_end(client, rules):
    attack = [
        canary(4000, {"SESSION": "1"}, utc_time="2026-12-01 10:00:00.000001"),
        *(
            canary(4002, {"USERNAME": u, "PASSWORD": p}, utc_time=f"2026-12-01 10:00:0{i + 1}.000000")
            for i, (u, p) in enumerate([("root", "toor"), ("admin", "admin"), ("svc_backup", "Winter2026!")])
        ),
        canary(17001, {"CMD": "INFO", "ARGS": ""}, dst_port=6379, utc_time="2026-12-01 10:00:09.000000"),
    ]
    batch = [forwarder.opencanary_event(r, "decoy-srv-01") for r in attack]
    r = await client.post("/api/ingest/batch", json=batch, headers=KEY)
    assert r.json()["accepted"] == 5
    # The forwarder resends a batch after a failure; nothing is counted twice.
    assert (await client.post("/api/ingest/batch", json=batch, headers=KEY)).status_code == 202

    async with AsyncSessionLocal() as db:
        sess = (await db.execute(select(Session))).scalar_one()
        events = (await db.execute(select(Event).order_by(Event.timestamp))).scalars().all()
        alerts = (await db.execute(select(Alert))).scalars().all()
    assert (sess.zone, sess.severity, sess.sensor, sess.src_ip) == (
        "internal",
        "high",
        "decoy-srv-01",
        "10.66.20.23",
    )
    assert (sess.login_attempts, sess.commands_run) == (3, 1)
    assert sess.attack_type == "Redis Command"  # the most serious thing that happened
    assert len(events) == 5
    assert {e.severity for e in events} == {"high"} and {e.zone for e in events} == {"internal"}
    # The Redis command also trips the existing command rule; the decoy rule fired first.
    by_rule = {a.rule_name: a for a in alerts}
    assert sorted(by_rule) == ["Command Execution", "Internal Decoy Contact"]
    assert by_rule["Internal Decoy Contact"].details == "internal decoy decoy-srv-01 touched: SSH Connect"
