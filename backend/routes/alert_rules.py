"""Alert rule management. Analysts can read rules; only admins change them."""

from __future__ import annotations

from typing import Literal

from fastapi import Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth import require_admin
from ..database import get_db
from ..models import AlertRule
from ..rbac import data_router
from ..services.alerting import CONDITIONS, DEFAULT_PORT_SCAN_WINDOW, invalidate_rule_cache

router = data_router()

ConditionName = Literal[
    "login_attempts_gt",
    "login_success",
    "commands_run_gt",
    "files_downloaded_gt",
    "distinct_ports_gt",
    "internal_decoy_contact",
    "sensor_silent_gt",
]
assert set(ConditionName.__args__) == set(CONDITIONS)  # keep the two lists in sync


def _rule_to_dict(r: AlertRule) -> dict:
    cond = CONDITIONS.get(r.condition)
    return {
        "id": r.id,
        "name": r.name,
        "condition": r.condition,
        "condition_label": cond.label if cond else r.condition,
        "scope": cond.scope if cond else None,
        "threshold": r.threshold,
        "window_minutes": r.window_minutes,
        "severity": r.severity,
        "enabled": r.enabled,
        "created_at": r.created_at.isoformat() + "Z" if r.created_at else None,
    }


class RuleCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    condition: ConditionName
    threshold: int = Field(1, ge=0, le=1_000_000)
    window_minutes: int | None = Field(None, ge=1, le=1440)
    severity: Literal["low", "medium", "high"] = "high"
    enabled: bool = True


class RuleUpdate(BaseModel):
    name: str | None = Field(None, min_length=1, max_length=255)
    condition: ConditionName | None = None
    threshold: int | None = Field(None, ge=0, le=1_000_000)
    window_minutes: int | None = Field(None, ge=1, le=1440)
    severity: Literal["low", "medium", "high"] | None = None
    enabled: bool | None = None


@router.get("")
async def list_rules(db: AsyncSession = Depends(get_db)):
    rules = (await db.execute(select(AlertRule).order_by(AlertRule.id))).scalars()
    return {
        "rules": [_rule_to_dict(r) for r in rules],
        "conditions": {
            k: {"label": c.label, "scope": c.scope, "uses_threshold": c.uses_threshold}
            for k, c in CONDITIONS.items()
        },
    }


@router.post("", status_code=201, dependencies=[Depends(require_admin)])
async def create_rule(body: RuleCreate, db: AsyncSession = Depends(get_db)):
    values = body.model_dump()
    if CONDITIONS[body.condition].scope == "source" and not values["window_minutes"]:
        values["window_minutes"] = DEFAULT_PORT_SCAN_WINDOW
    rule = AlertRule(**values)
    db.add(rule)
    await db.commit()
    await db.refresh(rule)
    invalidate_rule_cache()
    return _rule_to_dict(rule)


@router.put("/{rule_id}", dependencies=[Depends(require_admin)])
async def update_rule(rule_id: int, body: RuleUpdate, db: AsyncSession = Depends(get_db)):
    rule = await db.get(AlertRule, rule_id)
    if not rule:
        raise HTTPException(404, "Rule not found")
    for key, value in body.model_dump(exclude_unset=True).items():
        setattr(rule, key, value)
    await db.commit()
    await db.refresh(rule)
    invalidate_rule_cache()
    return _rule_to_dict(rule)


@router.delete("/{rule_id}", dependencies=[Depends(require_admin)])
async def delete_rule(rule_id: int, db: AsyncSession = Depends(get_db)):
    rule = await db.get(AlertRule, rule_id)
    if not rule:
        raise HTTPException(404, "Rule not found")
    await db.delete(rule)
    await db.commit()
    invalidate_rule_cache()
    return {"deleted": True}
