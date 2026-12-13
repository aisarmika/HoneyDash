"""Network zones: internal decoys are high severity, alert, and stay off the public page."""

from __future__ import annotations

from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.migration import MigrationContext
from sqlalchemy import func, select, text

from backend.config import settings
from backend.database import ALEMBIC_INI, AsyncSessionLocal, Base, engine
from backend.models import Alert, AlertRule, Event, Session
from backend.services import alerting, zones

KEY = {"X-Sensor-Key": "test-sensor-key-0123456789abcdef"}


def test_zone_patterns(monkeypatch):
    assert zones.zone_for("decoy-files-03") == zones.INTERNAL  # default pattern decoy-*
    assert zones.zone_for("cowrie-01") == zones.EXTERNAL
    assert zones.zone_for(None) == zones.EXTERNAL
    monkeypatch.setattr(settings, "internal_sensors", " canary-hr , files-0? ")
    assert zones.zone_for("canary-hr") == zones.INTERNAL
    assert zones.zone_for("files-07") == zones.INTERNAL
    assert zones.zone_for("files-007") == zones.EXTERNAL
    assert zones.zone_for("decoy-files-03") == zones.EXTERNAL
    monkeypatch.setattr(settings, "internal_sensors", "")
    assert zones.zone_for("decoy-files-03") == zones.EXTERNAL


async def ingest(client, sensor: str, src_ip: str, eventid: str = "web.request", **extra):
    ev = {"eventid": eventid, "src_ip": src_ip, "sensor": sensor, **extra}
    r = await client.post("/api/ingest/event", json=ev, headers=KEY)
    assert r.status_code == 202, r.text


async def test_internal_contact_is_high_severity_and_alerts(client, rules):
    # A harmless-looking page view: low severity on an internet honeypot ...
    await ingest(client, "web-01", "203.0.113.20")
    # ... but on an internal decoy it is an intrusion.
    await ingest(client, "decoy-intranet", "10.66.10.23")

    async with AsyncSessionLocal() as db:
        ext = (await db.execute(select(Session).where(Session.sensor == "web-01"))).scalar_one()
        dec = (await db.execute(select(Session).where(Session.sensor == "decoy-intranet"))).scalar_one()
        dec_event = (await db.execute(select(Event).where(Event.sensor == "decoy-intranet"))).scalar_one()
        alerts = (await db.execute(select(Alert))).scalars().all()
    assert (ext.zone, ext.severity) == ("external", "low")
    assert (dec.zone, dec.severity) == ("internal", "high")
    assert (dec_event.zone, dec_event.severity) == ("internal", "high")

    assert [a.rule_name for a in alerts] == ["Internal Decoy Contact"]
    alert = alerts[0]
    assert (alert.src_ip, alert.sensor, alert.severity) == ("10.66.10.23", "decoy-intranet", "high")
    assert alert.details == "internal decoy decoy-intranet touched: Web Probe"

    # More activity in the same session does not raise a second alert.
    await ingest(client, "decoy-intranet", "10.66.10.23", eventid="web.login.failed", username="admin")
    async with AsyncSessionLocal() as db:
        assert await db.scalar(select(func.count(Alert.id))) == 1


async def test_decoy_rule_can_be_disabled(client, rules):
    async with AsyncSessionLocal() as db:
        rule = (
            await db.execute(select(AlertRule).where(AlertRule.condition == "internal_decoy_contact"))
        ).scalar_one()
        rule.enabled = False
        await db.commit()
    alerting.invalidate_rule_cache()
    await ingest(client, "decoy-intranet", "10.66.10.23")
    async with AsyncSessionLocal() as db:
        assert await db.scalar(select(func.count(Alert.id))) == 0


async def test_public_api_never_shows_internal_activity(client, rules):
    await ingest(client, "web-01", "203.0.113.20", eventid="web.exploit")
    for i in range(3):
        await ingest(client, "decoy-files-03", f"10.66.20.{i + 5}", eventid="web.login.failed")

    stats = (await client.get("/api/public/stats")).json()
    assert (stats["total_attacks_24h"], stats["unique_sources_24h"], stats["total_sessions"]) == (1, 1, 1)
    assert stats["high_severity_24h"] == 1  # the external exploit only

    types = (await client.get("/api/public/attack-types")).json()
    assert types["labels"] == ["Web Exploit Attempt"] and types["data"] == [1]
    recent = (await client.get("/api/public/recent-activity")).json()["items"]
    assert [i["attack_type"] for i in recent] == ["Web Exploit Attempt"]
    assert sum((await client.get("/api/public/hourly")).json()["data"]) == 1
    for rng in ("24h", "7d", "30d"):
        assert sum((await client.get(f"/api/public/timeline?range={rng}")).json()["data"]) == 1


async def test_sensor_list_reports_zone(client, auth, rules):
    await ingest(client, "decoy-files-03", "10.66.20.5", eventid="web.request", protocol="ftp")
    sensors = (await client.get("/api/dashboard/sensors", headers=auth("viewer"))).json()["sensors"]
    by_name = {s["name"]: s for s in sensors}
    assert by_name["decoy-files-03"]["zone"] == "internal"
    assert by_name["decoy-files-03"]["protocols"] == "FTP"
    assert by_name["cowrie-01"]["zone"] == "external"


# ── migrations ──────────────────────────────────────────────────────────────


def _alembic(sync_conn, fn, rev):
    cfg = Config(str(ALEMBIC_INI))
    cfg.attributes["connection"] = sync_conn
    cfg.attributes["configure_logger"] = False
    fn(cfg, rev)


async def test_models_match_migrations():
    def diff(sync_conn):
        return compare_metadata(MigrationContext.configure(sync_conn), Base.metadata)

    async with engine.connect() as conn:
        assert await conn.run_sync(diff) == []


async def test_migration_adds_decoy_rule_to_existing_installs():
    async with engine.begin() as conn:
        await conn.run_sync(_alembic, command.downgrade, "0001")
    # An install from before this release: rules already seeded, without the decoy rule.
    async with engine.begin() as conn:
        await conn.execute(
            text(
                "INSERT INTO alert_rules (name, condition, threshold, severity, enabled) "
                "VALUES ('SSH Brute Force', 'login_attempts_gt', 10, 'high', true)"
            )
        )
        await conn.run_sync(_alembic, command.upgrade, "head")
    async with AsyncSessionLocal() as db:
        conditions = sorted((await db.execute(select(AlertRule.condition))).scalars())
    assert conditions == ["internal_decoy_contact", "login_attempts_gt", "sensor_silent_gt"]


async def test_fresh_install_seeds_decoy_rule_once(rules):
    async with AsyncSessionLocal() as db:
        await alerting.seed_default_rules(db)  # second call is a no-op
        n = await db.scalar(
            select(func.count(AlertRule.id)).where(AlertRule.condition == "internal_decoy_contact")
        )
    assert n == 1


async def test_lists_report_zone(client, auth, rules):
    await ingest(client, "decoy-files-03", "10.66.20.5", eventid="web.login.failed", username="admin")
    await ingest(client, "web-01", "203.0.113.20")
    for path in ("/api/events", "/api/sessions", "/api/alerts"):
        items = (await client.get(path, headers=auth("viewer"))).json()["items"]
        zones_by_sensor = {i["sensor"]: i["zone"] for i in items}
        assert zones_by_sensor["decoy-files-03"] == "internal", path
        if path != "/api/alerts":  # the external page view raises no alert
            assert zones_by_sensor["web-01"] == "external", path
