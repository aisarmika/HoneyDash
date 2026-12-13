"""Registered sensors: list (analyst+), register, rotate, revoke, edit (admin).

A key is returned exactly once, by register and rotate. HoneyDash keeps only
its SHA-256, so a lost key cannot be recovered, only replaced.
"""

from __future__ import annotations

from typing import Literal

from fastapi import Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth import require_admin
from ..config import settings
from ..database import get_db
from ..models import Sensor, User
from ..rbac import data_router
from ..services import sensors

router = data_router()

Zone = Literal["internal", "external"]


class SensorCreate(BaseModel):
    name: str = Field(..., min_length=1, max_length=64)
    zone: Zone = "external"
    description: str | None = Field(None, max_length=255)


class SensorUpdate(BaseModel):
    zone: Zone | None = None
    description: str | None = Field(None, max_length=255)


async def _get(db: AsyncSession, sensor_id: int) -> Sensor:
    sensor = await db.get(Sensor, sensor_id)
    if sensor is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Sensor not found")
    return sensor


def _conflict(exc: sensors.SensorError) -> HTTPException:
    return HTTPException(status.HTTP_409_CONFLICT, str(exc))


@router.get("")
async def list_sensors(db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(Sensor).order_by(Sensor.revoked_at.is_not(None), Sensor.name))).scalars()
    return {
        "items": [sensors.to_dict(s) for s in rows],
        # Anyone holding the shared key can report as any unregistered sensor.
        "shared_key_enabled": bool(settings.sensor_api_key),
    }


@router.post("", status_code=201)
async def register_sensor(
    body: SensorCreate, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
):
    problem = sensors.name_problem(body.name)
    if problem:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, problem)
    try:
        sensor, key = await sensors.create(db, body.name, body.zone, body.description, user.email)
    except sensors.SensorError as exc:
        raise _conflict(exc) from exc
    return {"sensor": sensors.to_dict(sensor), "key": key}


@router.put("/{sensor_id}", dependencies=[Depends(require_admin)])
async def update_sensor(sensor_id: int, body: SensorUpdate, db: AsyncSession = Depends(get_db)):
    sensor = await _get(db, sensor_id)
    await sensors.update_details(db, sensor, body.zone, body.description)
    return sensors.to_dict(sensor)


@router.post("/{sensor_id}/rotate")
async def rotate_key(sensor_id: int, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)):
    sensor = await _get(db, sensor_id)
    try:
        key = await sensors.rotate(db, sensor, user.email)
    except sensors.SensorError as exc:
        raise _conflict(exc) from exc
    return {"sensor": sensors.to_dict(sensor), "key": key}


@router.post("/{sensor_id}/revoke")
async def revoke_sensor(
    sensor_id: int, db: AsyncSession = Depends(get_db), user: User = Depends(require_admin)
):
    sensor = await _get(db, sensor_id)
    await sensors.revoke(db, sensor, user.email)
    return sensors.to_dict(sensor)
