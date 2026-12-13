"""Heartbeats and the Sensor Silent rule: a quiet decoy is fine, a dead one is not."""

from __future__ import annotations

import importlib.util
import io
import json
import urllib.error
from datetime import timedelta
from pathlib import Path

import pytest
from sqlalchemy import select, update

from backend.database import AsyncSessionLocal
from backend.models import Alert, AlertRule, Sensor
from backend.services import alerting, sensors
from backend.services.normalizer import utcnow

SHARED = {"X-Sensor-Key": "test-sensor-key-0123456789abcdef"}

_spec = importlib.util.spec_from_file_location(
    "forwarder_hb", Path(__file__).resolve().parents[1] / "sensor" / "forwarder.py"
)
forwarder = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(forwarder)


async def make_sensor(name="decoy-db-01", zone="internal") -> tuple[int, str]:
    async with AsyncSessionLocal() as db:
        sensor, key = await sensors.create(db, name, zone, None, "test")
        return sensor.id, key


async def set_times(sensor_id: int, *, seen_ago=None, heartbeat_ago=None, revoked=False) -> None:
    now = utcnow()
    values = {
        "last_seen_at": now - seen_ago if seen_ago is not None else None,
        "last_heartbeat_at": now - heartbeat_ago if heartbeat_ago is not None else None,
    }
    if revoked:
        values["revoked_at"] = now
    async with AsyncSessionLocal() as db:
        await db.execute(update(Sensor).where(Sensor.id == sensor_id).values(**values))
        await db.commit()


async def all_alerts() -> list[Alert]:
    async with AsyncSessionLocal() as db:
        return list((await db.execute(select(Alert).order_by(Alert.id))).scalars())


# ── endpoint ────────────────────────────────────────────────────────────────


async def test_heartbeat_endpoint(client):
    sensor_id, key = await make_sensor()
    r = await client.post("/api/ingest/heartbeat", headers={"X-Sensor-Key": key})
    assert r.json() == {"recorded": True, "sensor": "decoy-db-01"}
    async with AsyncSessionLocal() as db:
        sensor = await db.get(Sensor, sensor_id)
    assert sensor.last_heartbeat_at is not None and sensor.last_seen_at == sensor.last_heartbeat_at

    assert (await client.post("/api/ingest/heartbeat", headers=SHARED)).json()["recorded"] is False
    assert (
        await client.post("/api/ingest/heartbeat", headers={"X-Sensor-Key": "hds_nope"})
    ).status_code == 401


async def test_a_quiet_decoy_with_heartbeats_is_online(client, auth):
    _, key = await make_sensor()
    await client.post("/api/ingest/heartbeat", headers={"X-Sensor-Key": key})
    listing = (await client.get("/api/dashboard/sensors", headers=auth("viewer"))).json()["sensors"]
    decoy = next(s for s in listing if s["name"] == "decoy-db-01")
    assert (decoy["online"], decoy["event_count_24h"], decoy["zone"]) == (True, 0, "internal")


# ── Sensor Silent rule ──────────────────────────────────────────────────────


async def test_silent_sensor_raises_one_alert_per_silence(client, auth, rules):
    sensor_id, _ = await make_sensor()
    await set_times(sensor_id, seen_ago=timedelta(minutes=20), heartbeat_ago=timedelta(minutes=20))
    created = await alerting.check_silent_sensors(live=False)
    assert len(created) == 1
    alert = created[0]
    assert (alert.rule_name, alert.sensor, alert.zone, alert.src_ip) == (
        "Sensor Silent",
        "decoy-db-01",
        "internal",
        None,
    )
    assert alert.severity == "high" and "nothing from decoy-db-01 for 20 min" in alert.details

    assert await alerting.check_silent_sensors(live=False) == []  # same silence, no repeat
    await set_times(sensor_id, seen_ago=timedelta(minutes=1), heartbeat_ago=timedelta(minutes=1))
    assert await alerting.check_silent_sensors(live=False) == []  # back
    await set_times(sensor_id, seen_ago=timedelta(minutes=45), heartbeat_ago=timedelta(minutes=45))
    assert len(await alerting.check_silent_sensors(live=False)) == 1  # a new silence

    # The alert has no attacker address; the API and the viewer redaction cope.
    for role in ("viewer", "analyst"):
        items = (await client.get("/api/alerts", headers=auth(role))).json()["items"]
        assert {i["src_ip"] for i in items} == {None}
    detail = (await client.get(f"/api/alerts/{alert.id}", headers=auth("analyst"))).json()
    assert detail["session"] is None and detail["events"] == []


@pytest.mark.parametrize(
    "case",
    ["never_sent_a_heartbeat", "revoked", "recent_events", "rule_disabled"],
)
async def test_sensors_that_are_not_watched(rules, case):
    sensor_id, _ = await make_sensor()
    if case == "never_sent_a_heartbeat":
        await set_times(sensor_id, seen_ago=timedelta(hours=2))
    elif case == "revoked":
        await set_times(
            sensor_id, seen_ago=timedelta(hours=2), heartbeat_ago=timedelta(hours=2), revoked=True
        )
    elif case == "recent_events":  # heartbeats stopped, but events keep coming
        await set_times(sensor_id, seen_ago=timedelta(minutes=2), heartbeat_ago=timedelta(hours=2))
    else:
        await set_times(sensor_id, seen_ago=timedelta(hours=2), heartbeat_ago=timedelta(hours=2))
        async with AsyncSessionLocal() as db:
            await db.execute(
                update(AlertRule).where(AlertRule.condition == "sensor_silent_gt").values(enabled=False)
            )
            await db.commit()
        alerting.invalidate_rule_cache()
    assert await alerting.check_silent_sensors(live=False) == []


async def test_session_rules_ignore_sensor_rules(client, rules):
    _, key = await make_sensor(zone="external")
    await client.post(
        "/api/ingest/event",
        json={"eventid": "web.request", "src_ip": "10.1.2.3"},
        headers={"X-Sensor-Key": key},
    )
    assert await all_alerts() == []


# ── forwarder ───────────────────────────────────────────────────────────────


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


@pytest.fixture
def fwd(monkeypatch, tmp_path):
    log = tmp_path / "opencanary.log"
    log.write_text("")
    for k, v in {
        "HONEYDASH_URL": "https://honeydash.example.test",
        "SENSOR_API_KEY": "hds_" + "x" * 40,
        "LOG_FORMAT": "opencanary",
        "LOG_PATH": str(log),
        "SENSOR_NAME": "decoy-db-01",
        "STATE_FILE": str(tmp_path / "state.json"),
        "HEARTBEAT_SECONDS": "60",
    }.items():
        monkeypatch.setenv(k, v)
    return forwarder.Forwarder()


def test_forwarder_sends_heartbeats(fwd, monkeypatch):
    sent = []

    def fake_urlopen(req, timeout):
        sent.append(req)
        return FakeResponse(json.dumps({"recorded": True}).encode())

    monkeypatch.setattr(forwarder.urllib.request, "urlopen", fake_urlopen)
    fwd.maybe_heartbeat()
    fwd.maybe_heartbeat()  # within the interval: nothing
    assert len(sent) == 1
    req = sent[0]
    assert req.full_url == "https://honeydash.example.test/api/ingest/heartbeat"
    assert req.get_header("X-sensor-key") == "hds_" + "x" * 40
    assert json.loads(req.data) == {"forwarder": forwarder.VERSION, "log_format": "opencanary"}

    fwd.last_heartbeat -= 61
    fwd.log_path.unlink()  # no log, no heartbeat: the silence should raise the alarm
    fwd.maybe_heartbeat()
    assert len(sent) == 1


@pytest.mark.parametrize("reply", ["404", "shared"])
def test_forwarder_stops_heartbeats_the_server_cannot_use(fwd, monkeypatch, reply):
    def fake_urlopen(req, timeout):
        if reply == "404":
            raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)
        return FakeResponse(json.dumps({"recorded": False, "reason": "shared key"}).encode())

    monkeypatch.setattr(forwarder.urllib.request, "urlopen", fake_urlopen)
    fwd.maybe_heartbeat()
    assert fwd.heartbeat_every == 0


def test_forwarder_heartbeats_can_be_disabled(monkeypatch, fwd):
    monkeypatch.setenv("HEARTBEAT_SECONDS", "0")
    quiet = forwarder.Forwarder()
    monkeypatch.setattr(forwarder.urllib.request, "urlopen", lambda *a, **k: pytest.fail("sent"))
    quiet.maybe_heartbeat()
