"""Remote sensor ingest.

POST /api/ingest/event   one JSON event
POST /api/ingest/batch   JSON array of up to 500 events

Authentication: ``X-Sensor-Key: <SENSOR_API_KEY>`` (ingest is disabled when
the key is not configured). Payloads use Cowrie's field names; see
docs/ingest-api.md for the accepted event families (cowrie.*, dionaea.*,
web.*, and custom ids from authenticated sensors).
"""

from __future__ import annotations

import hmac
import json
from typing import Any, Literal

from fastapi import APIRouter, Header, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field, IPvAnyAddress, ValidationError

from ..config import settings
from ..services.normalizer import from_ingest
from ..services.pipeline import store_event

router = APIRouter()

MAX_BATCH = 500
MAX_BODY_BYTES = 5 * 1024 * 1024


class IngestEvent(BaseModel):
    """Validated envelope. Unknown extra fields are kept in raw_json."""

    model_config = ConfigDict(extra="allow")

    eventid: str = Field(pattern=r"^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+){1,4}$", max_length=64)
    src_ip: IPvAnyAddress
    timestamp: str | float | None = None
    src_port: int | None = Field(None, ge=0, le=65535)
    dst_port: int | None = Field(None, ge=0, le=65535)
    session: str | None = Field(None, max_length=128)
    session_id: str | None = Field(None, max_length=128)
    sensor: str | None = Field(None, pattern=r"^[A-Za-z0-9._-]{1,64}$")
    protocol: str | None = Field(None, max_length=20)
    severity: Literal["low", "medium", "high"] | None = None
    attack_type: str | None = Field(None, max_length=64)


def _check_key(x_sensor_key: str | None) -> None:
    if not settings.ingest_enabled:
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "Ingest is disabled")
    if not x_sensor_key or not hmac.compare_digest(
        x_sensor_key.encode(), settings.sensor_api_key.encode()
    ):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or missing X-Sensor-Key header")


async def _read_json(request: Request) -> Any:
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_BODY_BYTES:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "Body too large")
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY_BYTES:
            raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "Body too large")
    try:
        return json.loads(body)
    except ValueError as exc:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Body must be valid JSON") from exc


def _validate(item: Any) -> dict[str, Any]:
    if not isinstance(item, dict):
        raise ValueError("event must be a JSON object")
    model = IngestEvent.model_validate(item)
    data = {**item, **model.model_dump(exclude_unset=True)}
    data["src_ip"] = str(model.src_ip)
    return data


def _error_text(exc: Exception) -> str:
    if isinstance(exc, ValidationError):
        first = exc.errors()[0]
        loc = ".".join(str(p) for p in first.get("loc", ())) or "event"
        return f"{loc}: {first.get('msg')}"
    return str(exc)


@router.post("/event", status_code=202)
async def ingest_event(request: Request, x_sensor_key: str | None = Header(default=None)):
    _check_key(x_sensor_key)
    body = await _read_json(request)
    try:
        data = _validate(body)
    except (ValidationError, ValueError) as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, _error_text(exc)) from exc
    ev = from_ingest(data)
    if ev is None:  # valid, but a type HoneyDash does not record (e.g. cowrie.client.kex)
        return {"accepted": 0, "ignored": 1, "duplicate": False}
    result = await store_event(ev)
    return {"accepted": 1, "ignored": 0, "duplicate": result.event_db_id is None and ev.stored}


@router.post("/batch", status_code=202)
async def ingest_batch(request: Request, x_sensor_key: str | None = Header(default=None)):
    _check_key(x_sensor_key)
    body = await _read_json(request)
    if not isinstance(body, list):
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Expected a JSON array")
    if len(body) > MAX_BATCH:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, f"Max {MAX_BATCH} events")

    accepted = rejected = ignored = 0
    errors: list[dict[str, Any]] = []
    for index, item in enumerate(body):
        try:
            ev = from_ingest(_validate(item))
            if ev is None:
                ignored += 1
                continue
            await store_event(ev)
            accepted += 1
        except (ValidationError, ValueError) as exc:
            rejected += 1
            if len(errors) < 10:
                errors.append({"index": index, "error": _error_text(exc)})
    return {
        "accepted": accepted,
        "ignored": ignored,
        "rejected": rejected,
        "total": len(body),
        "errors": errors,
    }
