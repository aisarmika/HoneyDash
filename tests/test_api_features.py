"""Endpoint behaviour: ingest, public API, alerts workflow, exports, settings."""

from __future__ import annotations

import csv
import io
import re
from datetime import timedelta

import pytest
from sqlalchemy import func, select, update

from backend.config import settings
from backend.database import AsyncSessionLocal
from backend.models import Event, NotificationConfig, Session
from backend.routes.reports import csv_safe
from backend.services import secretbox
from backend.services.netguard import UnsafeDestination, check_url
from backend.services.normalizer import utcnow  # noqa: F401
from tests.conftest import shift_to_now

KEY = {"X-Sensor-Key": "test-sensor-key-0123456789abcdef"}


# ── ingest ──────────────────────────────────────────────────────────────────


async def test_ingest_requires_key_and_can_be_disabled(client, monkeypatch):
    ev = {"eventid": "web.request", "src_ip": "203.0.113.5"}
    assert (await client.post("/api/ingest/event", json=ev)).status_code == 401
    bad = {"X-Sensor-Key": "test-sensor-key-0123456789abcdeX"}
    assert (await client.post("/api/ingest/event", json=ev, headers=bad)).status_code == 401
    monkeypatch.setattr(settings, "sensor_api_key", "")
    assert (await client.post("/api/ingest/event", json=ev, headers=KEY)).status_code == 503


async def test_ingest_validation_and_dedup(client, rules):
    ev = {
        "eventid": "web.login.failed",
        "src_ip": "203.0.113.5",
        "session": "w1",
        "timestamp": "2026-12-01T10:00:00Z",
        "username": "admin",
        "password": "admin",
    }
    first = await client.post("/api/ingest/event", json=ev, headers=KEY)
    assert first.status_code == 202 and first.json()["duplicate"] is False
    again = await client.post("/api/ingest/event", json=ev, headers=KEY)
    assert again.json()["duplicate"] is True

    for bad in (
        {**ev, "src_ip": "not-an-ip"},
        {**ev, "dst_port": 70000},
        {**ev, "eventid": "Bad Event"},
        {**ev, "sensor": "x y"},
        {**ev, "severity": "critical"},
    ):
        assert (await client.post("/api/ingest/event", json=bad, headers=KEY)).status_code == 422

    async with AsyncSessionLocal() as db:
        assert await db.scalar(select(func.count(Event.id))) == 1
        s = (await db.execute(select(Session).where(Session.session_id == "w1"))).scalar_one()
        assert s.login_attempts == 1


async def test_ingest_batch_reports_each_item(client, rules):
    batch = [
        {"eventid": "cowrie.session.connect", "src_ip": "203.0.113.6", "session": "b1"},
        {"eventid": "cowrie.client.kex", "src_ip": "203.0.113.6", "session": "b1"},
        {"eventid": "web.request", "src_ip": "nope"},
        "not an object",
    ]
    r = await client.post("/api/ingest/batch", json=batch, headers=KEY)
    body = r.json()
    assert r.status_code == 202
    assert (body["accepted"], body["ignored"], body["rejected"], body["total"]) == (1, 1, 2, 4)
    assert [e["index"] for e in body["errors"]] == [2, 3]

    assert (await client.post("/api/ingest/batch", json={"a": 1}, headers=KEY)).status_code == 400
    too_many = [{"eventid": "web.request", "src_ip": "203.0.113.7"}] * 501
    assert (await client.post("/api/ingest/batch", json=too_many, headers=KEY)).status_code == 413
    raw = await client.post("/api/ingest/batch", content=b"{not json", headers=KEY)
    assert raw.status_code == 400


# ── public (anonymous) API ──────────────────────────────────────────────────


async def test_public_api_is_aggregated_and_anonymous(client, loaded):
    await shift_to_now()  # make the sample recent so it shows up
    from backend.services import enrichment

    for ip in ("203.0.113.10", "198.51.100.7", "192.0.2.66"):
        await enrichment.enrich_geo(ip)  # documentation IPs: offline demo locations

    for path in ("stats", "timeline", "attack-types", "map", "hourly", "recent-activity"):
        r = await client.get(f"/api/public/{path}")
        assert r.status_code == 200, path
        text = r.text
        assert not re.search(r"\b(203\.0\.113|198\.51\.100|192\.0\.2)\.\d+", text), path
        for secret in ("123456", "uname", "<img", "a1b2c3d4e5f6"):
            assert secret not in text, (secret, path)

    items = (await client.get("/api/public/recent-activity")).json()["items"]
    assert items and all(i["timestamp"].endswith(":00Z") for i in items)
    assert all("city" not in i for i in items)
    markers = (await client.get("/api/public/map")).json()["markers"]
    assert markers and len({m["country"] for m in markers}) == len(markers)  # one per country


async def test_public_api_can_be_disabled(client, monkeypatch):
    monkeypatch.setattr(settings, "public_dashboard_enabled", False)
    assert (await client.get("/api/public/stats")).status_code == 404


# ── alerts workflow ─────────────────────────────────────────────────────────


async def test_alert_status_workflow(client, auth, loaded):
    listing = (await client.get("/api/alerts", headers=auth("viewer"))).json()
    assert listing["total"] == 5
    alert_id = listing["items"][0]["id"]

    r = await client.post(
        f"/api/alerts/{alert_id}/status", headers=auth("analyst"), json={"status": "acknowledged"}
    )
    assert r.status_code == 200 and r.json()["acknowledged_by"] == "analyst@example.test"
    r = await client.post(
        f"/api/alerts/{alert_id}/status",
        headers=auth("admin"),
        json={"status": "resolved", "note": "blocked"},
    )
    assert r.json()["status"] == "resolved" and r.json()["resolved_by"] == "admin@example.test"
    bad = await client.post(f"/api/alerts/{alert_id}/status", headers=auth("admin"), json={"status": "x"})
    assert bad.status_code == 422

    stats = (await client.get("/api/alerts/stats", headers=auth("viewer"))).json()
    assert (stats["new"], stats["resolved"], stats["open"]) == (4, 1, 4)
    open_only = (await client.get("/api/alerts?status=open", headers=auth("viewer"))).json()
    assert open_only["total"] == 4

    viewer_detail = await client.get(f"/api/alerts/{alert_id}", headers=auth("viewer"))
    assert "blocked" not in viewer_detail.text  # notes are analyst-only


# ── reports ─────────────────────────────────────────────────────────────────


def test_csv_safe():
    assert csv_safe("=cmd|' /C calc'!A0") == "'=cmd|' /C calc'!A0"
    for prefix in "=+-@\t\r":
        assert csv_safe(prefix + "x").startswith("'")
    assert csv_safe("root") == "root" and csv_safe(None) == ""


async def test_csv_export_escapes_formulas(client, auth, loaded):
    await shift_to_now()
    r = await client.get("/api/reports/export/csv?days=1", headers=auth("analyst"))
    assert r.status_code == 200 and r.headers["content-type"].startswith("text/csv")
    assert re.match(r'attachment; filename="?honeydash_[\w.-]+\.csv"?$', r.headers["content-disposition"])
    rows = list(csv.reader(io.StringIO(r.text)))
    commands = [row[10] for row in rows[1:] if row[10]]
    assert "'=cmd|' /C calc'!A0" in commands
    assert not any(cell.startswith(("=", "+", "@")) for row in rows[1:] for cell in row)


async def test_dashboard_timeline_ranges(client, auth, loaded):
    await shift_to_now()
    for rng, buckets in (("24h", 24), ("7d", 7), ("30d", 30)):
        r = await client.get(f"/api/dashboard/timeline?range={rng}", headers=auth("viewer"))
        assert r.status_code == 200, rng
        body = r.json()
        assert len(body["labels"]) == len(body["data"]) == buckets, rng
        assert sum(body["data"]) == 14, rng  # every stored event, no gaps dropped
    assert (await client.get("/api/dashboard/timeline?range=1y", headers=auth("viewer"))).status_code == 422


# ── notifications: SSRF and secrets ─────────────────────────────────────────


@pytest.mark.parametrize(
    "url",
    [
        "http://127.0.0.1:8000/api/users",
        "http://10.0.0.5/hook",
        "http://169.254.169.254/latest/meta-data/",
        "http://[::1]/",
        "http://user:pw@93.184.216.34/",
        "file:///etc/passwd",
        "gopher://93.184.216.34/",
        "http://93.184.216.34:99999/",
    ],
)
async def test_unsafe_webhook_targets_are_refused(url):
    with pytest.raises(UnsafeDestination):
        await check_url(url)


async def test_public_webhook_target_is_allowed():
    assert await check_url("https://93.184.216.34/hook") == "https://93.184.216.34/hook"


async def test_notification_secrets_are_encrypted_and_never_returned(client, auth):
    token = "123456789:" + "A" * 35
    payload = {
        "webhook_url": "https://93.184.216.34/secret-path?token=abc",
        "webhook_enabled": True,
        "email_host": "93.184.216.34",
        "email_user": "alerts",
        "email_pass": "smtp-password-1",
        "tg_bot_token": token,
        "tg_chat_id": "42",
    }
    r = await client.post("/api/notifications", headers=auth("admin"), json=payload)
    assert r.status_code == 200, r.text
    for secret in ("secret-path", "token=abc", "smtp-password-1", token):
        assert secret not in r.text
    got = (await client.get("/api/notifications", headers=auth("admin"))).json()
    assert got["email_pass_set"] and got["tg_bot_token_set"] and got["webhook_url_set"]
    assert got["webhook_url_masked"] == "https://93.184.216.34/…"

    async with AsyncSessionLocal() as db:
        cfg = await db.get(NotificationConfig, 1)
        assert cfg.email_pass.startswith("enc:v1:") and cfg.tg_bot_token.startswith("enc:v1:")
        assert secretbox.decrypt(cfg.email_pass) == "smtp-password-1"

    # Re-saving without the secret keeps it; pointing at another server drops it.
    keep = {k: v for k, v in payload.items() if k not in ("email_pass", "tg_bot_token", "webhook_url")}
    await client.post("/api/notifications", headers=auth("admin"), json=keep)
    assert (await client.get("/api/notifications", headers=auth("admin"))).json()["email_pass_set"]
    moved = {**keep, "email_host": "93.184.216.35"}
    await client.post("/api/notifications", headers=auth("admin"), json=moved)
    assert not (await client.get("/api/notifications", headers=auth("admin"))).json()["email_pass_set"]

    bad = await client.post(
        "/api/notifications", headers=auth("admin"), json={**keep, "webhook_url": "http://127.0.0.1/"}
    )
    assert bad.status_code == 422


def test_secretbox_roundtrip_and_legacy_plaintext():
    stored = secretbox.encrypt("p@ss")
    assert stored != "p@ss" and secretbox.decrypt(stored) == "p@ss"
    assert secretbox.decrypt("legacy-plain") == "legacy-plain"
    assert secretbox.encrypt(None) is None


# ── retention ───────────────────────────────────────────────────────────────


async def test_retention_validation_and_purge(client, auth, loaded):
    bad = await client.post(
        "/api/retention", headers=auth("admin"), json={"events_days": 30, "sessions_days": 7}
    )
    assert bad.status_code == 422
    assert (
        await client.post(
            "/api/retention", headers=auth("admin"), json={"events_days": 0, "sessions_days": 7}
        )
    ).status_code == 422
    ok = await client.post(
        "/api/retention",
        headers=auth("admin"),
        json={"events_days": 7, "sessions_days": 14, "enrichment_days": 30},
    )
    assert ok.status_code == 200, ok.text

    # The sample is dated 2026-12-01; make one session old and leave the rest recent.
    await shift_to_now()
    old = timedelta(days=30)
    async with AsyncSessionLocal() as db:
        await db.execute(
            update(Event).where(Event.session_id == "0f1e2d3c4b5a").values(timestamp=Event.timestamp - old)
        )
        await db.execute(
            update(Session)
            .where(Session.session_id == "0f1e2d3c4b5a")
            .values(start_time=Session.start_time - old)
        )
        await db.commit()

    r = await client.post("/api/retention/purge", headers=auth("admin"))
    assert r.status_code == 200
    assert (r.json()["deleted_events"], r.json()["deleted_sessions"]) == (3, 1)
    async with AsyncSessionLocal() as db:
        assert await db.scalar(select(func.count(Session.id))) == 2


# ── users ───────────────────────────────────────────────────────────────────


async def test_user_management_rules(client, auth, users):
    weak = await client.post(
        "/api/users",
        headers=auth("admin"),
        json={"email": "new@example.test", "password": "short", "role": "viewer"},
    )
    assert weak.status_code == 422
    bad_role = await client.post(
        "/api/users",
        headers=auth("admin"),
        json={"email": "new@example.test", "password": "long-enough-pass", "role": "root"},
    )
    assert bad_role.status_code == 422
    made = await client.post(
        "/api/users",
        headers=auth("admin"),
        json={"email": "New@Example.test", "password": "long-enough-pass", "role": "viewer"},
    )
    assert made.status_code == 201 and made.json()["email"] == "new@example.test"
    assert "password_hash" not in made.text and "$2b$" not in made.text

    last_admin = await client.put(
        f"/api/users/{users['admin'].id}", headers=auth("admin"), json={"role": "viewer"}
    )
    assert last_admin.status_code == 400
    self_delete = await client.delete(f"/api/users/{users['admin'].id}", headers=auth("admin"))
    assert self_delete.status_code == 400


async def test_password_change_issues_new_token(client, auth):
    from tests.conftest import PASSWORD

    r = await client.post(
        "/api/users/me/password",
        headers=auth("viewer"),
        json={"current_password": PASSWORD, "new_password": "a-brand-new-password"},
    )
    assert r.status_code == 200
    assert r.json()["role"] == "viewer" and r.json()["expires_in"] > 0
    new_token = r.json()["access_token"]
    assert (await client.get("/api/users/me", headers=auth("viewer"))).status_code == 401
    ok = await client.get("/api/users/me", headers={"Authorization": f"Bearer {new_token}"})
    assert ok.status_code == 200
