"""Alert rules: session rules, the port-scan rule, de-duplication."""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import select, update

from backend.database import AsyncSessionLocal
from backend.models import Alert, AlertRule
from backend.services import alerting
from backend.services.normalizer import from_ingest
from backend.services.pipeline import store_event


async def alerts() -> list[Alert]:
    async with AsyncSessionLocal() as db:
        return list((await db.execute(select(Alert).order_by(Alert.id))).scalars())


async def test_sample_triggers_expected_rules_once(loaded):
    names = sorted(a.rule_name for a in await alerts())
    # a1b2...: success + commands + download; c0ffee...: success + command
    assert names == [
        "Command Execution",
        "Command Execution",
        "Malware Download",
        "Successful Login",
        "Successful Login",
    ]
    assert all(a.status == "new" for a in await alerts())


async def test_evaluating_again_does_not_duplicate(loaded):
    before = len(await alerts())
    new = await alerting.evaluate("a1b2c3d4e5f6", "203.0.113.10", live=False)
    assert new == [] and len(await alerts()) == before


async def test_brute_force_threshold(rules):
    t0 = datetime(2026, 12, 1, 12, 0, 0)
    for i in range(11):
        ev = from_ingest(
            {
                "eventid": "cowrie.login.failed",
                "src_ip": "203.0.113.80",
                "session": "brute01",
                "username": "root",
                "password": f"pw{i}",
                "timestamp": (t0 + timedelta(seconds=i)).isoformat() + "Z",
            }
        )
        await store_event(ev, live=False, enrich=False)
        if i == 9:
            assert not [a for a in await alerts() if a.rule_name == "Login Brute Force"]
    hits = [a for a in await alerts() if a.rule_name == "Login Brute Force"]
    assert len(hits) == 1 and hits[0].session_id == "brute01" and hits[0].severity == "high"


async def _probe(ip: str, port: int, when: datetime, n: int) -> None:
    ev = from_ingest(
        {
            "eventid": "dionaea.connection.tcp",
            "src_ip": ip,
            "session": f"scan-{ip}-{n}",
            "dst_port": port,
            "timestamp": when.isoformat() + "Z",
        }
    )
    await store_event(ev, live=False, enrich=False)


async def test_port_scan_within_window(rules):
    t0 = datetime(2026, 12, 1, 12, 0, 0)
    for n, port in enumerate((21, 23, 80, 443, 445)):
        await _probe("203.0.113.90", port, t0 + timedelta(seconds=30 * n), n)
    scans = [a for a in await alerts() if a.rule_name == "Port Scan"]
    assert len(scans) == 1
    assert scans[0].src_ip == "203.0.113.90"
    assert "5 distinct ports" in scans[0].details


async def test_slow_scan_outside_window_is_not_flagged(rules):
    t0 = datetime(2026, 12, 1, 12, 0, 0)
    for n, port in enumerate((21, 23, 80, 443, 445)):
        await _probe("203.0.113.91", port, t0 + timedelta(minutes=30 * n), n)
    assert not [a for a in await alerts() if a.rule_name == "Port Scan"]


async def test_disabled_rule_does_not_fire(rules, cowrie_lines):
    async with AsyncSessionLocal() as db:
        await db.execute(update(AlertRule).values(enabled=False))
        await db.commit()
    alerting.invalidate_rule_cache()
    from backend.services.normalizer import from_cowrie_line

    for line in cowrie_lines:
        if ev := from_cowrie_line(line, "cowrie-01"):
            await store_event(ev, live=False, enrich=False)
    assert await alerts() == []
