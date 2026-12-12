"""Unsupervised anomaly detection over sessions (scikit-learn Isolation Forest).

Every 10 minutes the model is fitted on all sessions and each session gets
``is_anomaly`` (the ~5% most isolated) and ``anomaly_score`` (lower = more
anomalous). Features describe behaviour, not identity, so no IPs are used.
"""

from __future__ import annotations

import asyncio
import logging

import numpy as np
from sqlalchemy import bindparam, select, update

from ..database import AsyncSessionLocal
from ..models import Session

logger = logging.getLogger(__name__)

MIN_SESSIONS = 10
FEATURES = (
    "login_attempts",
    "login_success",
    "commands_run",
    "files_downloaded",
    "duration_secs",
    "login_fail_ratio",
)


def feature_matrix(rows) -> np.ndarray:
    """Rows of (login_attempts, login_success, commands_run, files_downloaded, duration)."""
    data = []
    for attempts, success, commands, files, duration in rows:
        attempts = float(attempts or 0)
        success_f = 1.0 if success else 0.0
        fail_ratio = max(attempts - success_f, 0.0) / max(attempts, 1.0)
        data.append(
            [attempts, success_f, float(commands or 0), float(files or 0), float(duration or 0), fail_ratio]
        )
    return np.array(data, dtype=float).reshape(-1, len(FEATURES))


def score(X: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    from sklearn.ensemble import IsolationForest

    model = IsolationForest(n_estimators=100, contamination=0.05, random_state=42)
    model.fit(X)
    return model.predict(X) == -1, model.score_samples(X)


async def run_ml_detection() -> int | None:
    """Fit and score all sessions. Returns the number flagged (None if skipped)."""
    async with AsyncSessionLocal() as db:
        rows = (
            await db.execute(
                select(
                    Session.id,
                    Session.login_attempts,
                    Session.login_success,
                    Session.commands_run,
                    Session.files_downloaded,
                    Session.duration_secs,
                )
            )
        ).all()
        if len(rows) < MIN_SESSIONS:
            logger.info("ML: %d sessions, need at least %d; skipping", len(rows), MIN_SESSIONS)
            return None
        X = feature_matrix([r[1:] for r in rows])
        flags, scores = await asyncio.to_thread(score, X)
        params = [
            {"sid": r.id, "flag": bool(f), "score": float(s)}
            for r, f, s in zip(rows, flags, scores, strict=True)
        ]
        await db.execute(
            update(Session)
            .where(Session.id == bindparam("sid"))
            .values(is_anomaly=bindparam("flag"), anomaly_score=bindparam("score"))
            .execution_options(synchronize_session=False),
            params,
        )
        await db.commit()
    flagged = int(flags.sum())
    logger.info("ML: %d/%d sessions flagged as anomalous", flagged, len(rows))
    return flagged


async def start_ml_scheduler() -> None:
    await asyncio.sleep(30)
    while True:
        try:
            await run_ml_detection()
        except Exception:
            logger.exception("ML detection failed")
        await asyncio.sleep(600)
