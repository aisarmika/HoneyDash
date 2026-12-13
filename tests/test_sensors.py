"""Registered sensors: one key each, deciding the sensor's name and zone."""

from __future__ import annotations

import stat

import pytest
from alembic import command
from sqlalchemy import select, text

from backend import cli
from backend.config import settings
from backend.database import AsyncSessionLocal, engine
from backend.models import Alert, Event, Sensor, Session
from backend.services import sensors

SHARED = {"X-Sensor-Key": "test-sensor-key-0123456789abcdef"}


def key_header(key: str) -> dict[str, str]:
    return {"X-Sensor-Key": key}


async def register(client, auth, name: str, zone: str = "external", **extra) -> tuple[dict, str]:
    r = await client.post("/api/sensors", headers=auth("admin"), json={"name": name, "zone": zone, **extra})
    assert r.status_code == 201, r.text
    body = r.json()
    return body["sensor"], body["key"]


def web_event(sensor: str | None = None, ip: str = "10.20.0.5", **extra) -> dict:
    ev = {"eventid": "web.request", "src_ip": ip, **extra}
    if sensor:
        ev["sensor"] = sensor
    return ev


# ── management API ──────────────────────────────────────────────────────────


async def test_register_returns_the_key_once_and_stores_only_its_hash(client, auth):
    sensor, key = await register(client, auth, "files-02", "internal", description="file server VLAN")
    assert key.startswith("hds_") and len(key) > 40
    assert sensor["key_prefix"] == key[:10] and sensor["status"] == "active"
    assert (sensor["zone"], sensor["created_by"]) == ("internal", "admin@example.test")

    listing = (await client.get("/api/sensors", headers=auth("analyst"))).json()
    assert [s["name"] for s in listing["items"]] == ["files-02"]
    assert "key" not in listing["items"][0] and listing["shared_key_enabled"] is True
    async with AsyncSessionLocal() as db:
        stored = (await db.execute(select(Sensor))).scalar_one()
    assert stored.key_hash == sensors.hash_key(key) and key not in stored.key_hash


@pytest.mark.parametrize(
    ("name", "code"),
    [("bad name", 422), ("x" * 65, 422), ("cowrie-01", 422), ("dionaea-01", 422)],
)
async def test_register_rejects_bad_or_reserved_names(client, auth, name, code):
    r = await client.post("/api/sensors", headers=auth("admin"), json={"name": name})
    assert r.status_code == code


async def test_register_rejects_duplicates_case_insensitively(client, auth):
    await register(client, auth, "edge-01")
    r = await client.post("/api/sensors", headers=auth("admin"), json={"name": "EDGE-01"})
    assert r.status_code == 409


async def test_only_admins_change_sensors(client, auth):
    sensor, _ = await register(client, auth, "edge-01")
    sid = sensor["id"]
    assert (await client.get("/api/sensors", headers=auth("viewer"))).status_code == 403
    for method, path in [
        ("POST", "/api/sensors"),
        ("PUT", f"/api/sensors/{sid}"),
        ("POST", f"/api/sensors/{sid}/rotate"),
        ("POST", f"/api/sensors/{sid}/revoke"),
    ]:
        r = await client.request(method, path, headers=auth("analyst"), json={"name": "x"})
        assert r.status_code == 403, (method, path)


# ── ingest with a sensor's own key ──────────────────────────────────────────


async def test_the_key_decides_name_and_zone(client, auth, rules):
    _, key = await register(client, auth, "files-02", "internal")
    # The payload claims another name: the key wins. The name does not match
    # INTERNAL_SENSORS, but the registration says internal.
    r = await client.post("/api/ingest/event", json=web_event("cowrie-01"), headers=key_header(key))
    assert r.status_code == 202
    async with AsyncSessionLocal() as db:
        ev = (await db.execute(select(Event))).scalar_one()
        alert = (await db.execute(select(Alert))).scalar_one()
        seen = await db.scalar(select(Sensor.last_seen_at))
    assert (ev.sensor, ev.zone, ev.severity) == ("files-02", "internal", "high")
    assert (alert.rule_name, alert.zone) == ("Internal Decoy Contact", "internal")
    assert seen is not None


async def test_a_registered_external_sensor_stays_external(client, auth, rules):
    _, key = await register(client, auth, "decoy-but-external", "external")
    await client.post("/api/ingest/event", json=web_event(), headers=key_header(key))
    async with AsyncSessionLocal() as db:
        ev = (await db.execute(select(Event))).scalar_one()
    assert (ev.sensor, ev.zone, ev.severity) == ("decoy-but-external", "external", "low")


async def test_shared_key_cannot_speak_for_a_registered_sensor(client, auth, rules):
    await register(client, auth, "decoy-db-01", "internal")
    r = await client.post("/api/ingest/event", json=web_event("decoy-db-01"), headers=SHARED)
    assert r.status_code == 422 and "registered" in r.json()["detail"]
    batch = [web_event("decoy-db-01"), web_event("web-07")]
    body = (await client.post("/api/ingest/batch", json=batch, headers=SHARED)).json()
    assert (body["accepted"], body["rejected"]) == (1, 1)
    async with AsyncSessionLocal() as db:
        assert list((await db.execute(select(Event.sensor))).scalars()) == ["web-07"]


async def test_rotate_and_revoke(client, auth, rules):
    sensor, old = await register(client, auth, "edge-01")
    sid = sensor["id"]
    r = await client.post(f"/api/sensors/{sid}/rotate", headers=auth("admin"))
    new = r.json()["key"]
    assert new != old and r.json()["sensor"]["key_rotated_at"]
    assert (
        await client.post("/api/ingest/event", json=web_event(), headers=key_header(old))
    ).status_code == 401
    assert (
        await client.post("/api/ingest/event", json=web_event(), headers=key_header(new))
    ).status_code == 202

    r = await client.post(f"/api/sensors/{sid}/revoke", headers=auth("admin"))
    assert r.json()["status"] == "revoked"
    assert (
        await client.post("/api/ingest/event", json=web_event(), headers=key_header(new))
    ).status_code == 401
    assert (await client.post(f"/api/sensors/{sid}/rotate", headers=auth("admin"))).status_code == 409
    # A revoked name stays reserved: the shared key cannot take it over.
    r = await client.post("/api/ingest/event", json=web_event("edge-01"), headers=SHARED)
    assert r.status_code == 422


async def test_ingest_is_unavailable_without_any_key(client, auth, monkeypatch):
    monkeypatch.setattr(settings, "sensor_api_key", "")
    assert (await client.post("/api/ingest/event", json=web_event(), headers=SHARED)).status_code == 503
    _, key = await register(client, auth, "edge-01")
    # Registered sensors work without a shared key; anything else is refused.
    assert (
        await client.post("/api/ingest/event", json=web_event(), headers=key_header(key))
    ).status_code == 202
    assert (await client.post("/api/ingest/event", json=web_event(), headers=SHARED)).status_code == 401
    status = (await client.get("/api/system/status", headers=auth("analyst"))).json()["ingest"]
    assert status == {
        "enabled": True,
        "endpoint": "/api/ingest/batch",
        "registered_sensors": 1,
        "shared_key_enabled": False,
    }


async def test_update_zone_and_description(client, auth):
    sensor, _ = await register(client, auth, "edge-01")
    r = await client.put(
        f"/api/sensors/{sensor['id']}", headers=auth("admin"), json={"zone": "internal", "description": "lab"}
    )
    assert (r.json()["zone"], r.json()["description"]) == ("internal", "lab")
    assert (await client.put("/api/sensors/999", headers=auth("admin"), json={})).status_code == 404


# ── dashboard and filters ───────────────────────────────────────────────────


async def test_sensor_list_shows_registered_sensors(client, auth, rules):
    _, key = await register(client, auth, "files-02", "internal")
    await register(client, auth, "edge-01", "external")
    await client.post("/api/ingest/event", json=web_event(), headers=key_header(key))
    sensors_out = (await client.get("/api/dashboard/sensors", headers=auth("viewer"))).json()["sensors"]
    by_name = {s["name"]: s for s in sensors_out}
    assert by_name["files-02"]["zone"] == "internal" and by_name["files-02"]["online"] is True
    assert by_name["edge-01"]["registered"] is True and by_name["edge-01"]["event_count_24h"] == 0
    assert by_name["cowrie-01"]["registered"] is False


async def test_zone_filters(client, auth, rules):
    _, key = await register(client, auth, "files-02", "internal")
    await client.post("/api/ingest/event", json=web_event(), headers=key_header(key))
    await client.post("/api/ingest/event", json=web_event("web-07", ip="203.0.113.9"), headers=SHARED)
    for path in ("/api/events", "/api/sessions", "/api/alerts"):
        internal = (await client.get(path + "?zone=internal", headers=auth("viewer"))).json()["items"]
        external = (await client.get(path + "?zone=external", headers=auth("viewer"))).json()["items"]
        assert {i["sensor"] for i in internal} == {"files-02"}, path
        assert all(i["zone"] == "external" for i in external), path
    assert (await client.get("/api/alerts?zone=dmz", headers=auth("viewer"))).status_code == 422


# ── CLI ─────────────────────────────────────────────────────────────────────


async def test_cli_ensure_is_idempotent(tmp_path, capsys):
    key_file = tmp_path / "decoy-nas-01" / "sensor.key"
    assert await cli.ensure(["decoy-nas-01:internal", "edge-01"], tmp_path) == 0
    first = key_file.read_text().strip()
    assert first.startswith("hds_") and stat.S_IMODE(key_file.stat().st_mode) == 0o600
    assert first not in capsys.readouterr().out  # keys are never printed

    assert await cli.ensure(["decoy-nas-01:internal"], tmp_path) == 0
    assert key_file.read_text().strip() == first and "up to date" in capsys.readouterr().out

    key_file.write_text("lost\n")
    assert await cli.ensure(["decoy-nas-01:internal"], tmp_path) == 0
    rotated = key_file.read_text().strip()
    identity = await sensors.authenticate(rotated)
    assert rotated != first and (identity.name, identity.zone) == ("decoy-nas-01", "internal")
    assert await sensors.authenticate(first) is None


async def test_cli_refuses_revoked_and_bad_specs(tmp_path):
    await cli.ensure(["edge-01"], tmp_path)
    async with AsyncSessionLocal() as db:
        sensor = (await db.execute(select(Sensor))).scalar_one()
        await sensors.revoke(db, sensor, "test")
    assert await cli.ensure(["edge-01"], tmp_path) == 1
    with pytest.raises(SystemExit):
        await cli.ensure(["edge-02:dmz"], tmp_path)
    with pytest.raises(SystemExit):
        await cli.ensure(["cowrie-01"], tmp_path)


# ── migration ───────────────────────────────────────────────────────────────


def _alembic(sync_conn, fn, rev):
    from alembic.config import Config

    from backend.database import ALEMBIC_INI

    cfg = Config(str(ALEMBIC_INI))
    cfg.attributes["connection"] = sync_conn
    cfg.attributes["configure_logger"] = False
    fn(cfg, rev)


async def test_migration_gives_existing_alerts_their_session_zone():
    async with engine.begin() as conn:
        await conn.run_sync(_alembic, command.downgrade, "0002")
        await conn.execute(
            text(
                "INSERT INTO sessions (session_id, src_ip, start_time, sensor, zone, severity) "
                "VALUES ('s1', '10.0.0.9', now(), 'decoy-x', 'internal', 'high')"
            )
        )
        await conn.execute(
            text(
                "INSERT INTO alerts (dedup_key, rule_name, session_id, src_ip, sensor, severity, status) "
                "VALUES ('k1', 'Internal Decoy Contact', 's1', '10.0.0.9', 'decoy-x', 'high', 'new')"
            )
        )
        await conn.run_sync(_alembic, command.upgrade, "head")
    async with AsyncSessionLocal() as db:
        assert await db.scalar(select(Alert.zone)) == "internal"
        assert await db.scalar(select(Session.zone)) == "internal"
