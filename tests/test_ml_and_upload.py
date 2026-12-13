"""Anomaly detection (Isolation Forest) and the admin log upload."""

from __future__ import annotations

from datetime import datetime, timedelta

from sqlalchemy import func, select

from backend.database import AsyncSessionLocal
from backend.models import Event, Session
from backend.routes import upload as upload_route
from backend.services import ml_detector
from tests.conftest import SAMPLES

# ── ML ──────────────────────────────────────────────────────────────────────


def test_feature_matrix_shape_and_fail_ratio():
    X = ml_detector.feature_matrix([(4, True, 2, 1, 20.5), (0, False, None, None, None)])
    assert X.shape == (2, len(ml_detector.FEATURES))
    assert list(X[0]) == [4.0, 1.0, 2.0, 1.0, 20.5, 0.75]  # 3 failed of 4 attempts
    assert list(X[1]) == [0.0, 0.0, 0.0, 0.0, 0.0, 0.0]  # no attempts: no division by zero


async def add_sessions(rows):
    start = datetime(2026, 12, 1, 12, 0, 0)
    async with AsyncSessionLocal() as db:
        for i, (attempts, success, commands, files, duration) in enumerate(rows):
            db.add(
                Session(
                    session_id=f"ml-{i:03d}",
                    src_ip=f"198.51.100.{i % 250 + 1}",
                    start_time=start + timedelta(minutes=i),
                    login_attempts=attempts,
                    login_success=success,
                    commands_run=commands,
                    files_downloaded=files,
                    duration_secs=duration,
                )
            )
        await db.commit()


async def test_ml_skips_until_there_is_enough_data():
    await add_sessions([(3, False, 0, 0, 5.0)] * (ml_detector.MIN_SESSIONS - 1))
    assert await ml_detector.run_ml_detection() is None
    async with AsyncSessionLocal() as db:
        assert await db.scalar(select(func.count()).where(Session.anomaly_score.is_not(None))) == 0


async def test_ml_flags_the_unusual_session_and_scores_all():
    # 59 near-identical scanner sessions and one hands-on-keyboard intrusion.
    normal = [(3 + i % 3, False, 0, 0, 4.0 + i % 5) for i in range(59)]
    await add_sessions([*normal, (1, True, 60, 4, 1800.0)])

    flagged = await ml_detector.run_ml_detection()
    assert flagged is not None and 1 <= flagged <= 6  # contamination is 5 %

    async with AsyncSessionLocal() as db:
        outlier = (await db.execute(select(Session).where(Session.session_id == "ml-059"))).scalar_one()
        unscored = await db.scalar(select(func.count()).where(Session.anomaly_score.is_(None)))
        lowest = await db.scalar(select(func.min(Session.anomaly_score)))
    assert outlier.is_anomaly is True
    assert outlier.anomaly_score == lowest  # lower score = more anomalous
    assert unscored == 0


# ── log upload ──────────────────────────────────────────────────────────────


def cowrie_file(name="cowrie.json", content=None):
    data = content if content is not None else (SAMPLES / "cowrie.json").read_bytes()
    return {"file": (name, data, "application/json")}


async def test_upload_imports_through_the_pipeline_once(client, auth, rules):
    first = await client.post("/api/upload/logs", headers=auth("admin"), files=cowrie_file())
    assert first.status_code == 200, first.text
    body = first.json()
    assert (body["total_lines"], body["stored"], body["duplicates"], body["skipped"]) == (21, 14, 0, 5)

    again = (await client.post("/api/upload/logs", headers=auth("admin"), files=cowrie_file())).json()
    assert (again["stored"], again["duplicates"]) == (0, 14)

    async with AsyncSessionLocal() as db:
        assert await db.scalar(select(func.count(Event.id))) == 14
        assert await db.scalar(select(func.count(Session.id))) == 3


async def test_upload_rejects_wrong_type_and_oversized_files(client, auth, monkeypatch):
    bad = await client.post("/api/upload/logs", headers=auth("admin"), files=cowrie_file("payload.exe"))
    assert bad.status_code == 400

    monkeypatch.setattr(upload_route, "MAX_BYTES", 100)
    big = await client.post("/api/upload/logs", headers=auth("admin"), files=cowrie_file(content=b"x" * 101))
    assert big.status_code == 413


async def test_upload_is_admin_only(client, auth):
    for role in ("viewer", "analyst"):
        r = await client.post("/api/upload/logs", headers=auth(role), files=cowrie_file())
        assert r.status_code == 403
