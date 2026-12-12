"""Server-side redaction for the viewer role.

Viewers get a read-only, privacy-preserving view: no captured credentials,
commands, payloads or download URLs; source IPs masked to their /24 (IPv4)
or /48 (IPv6); no city-level location. Analysts and admins see everything.

Data routers use ``RedactingRoute`` so every JSON response passes through
``redact_for_viewer`` when the caller is a viewer. The WebSocket broadcaster
uses the same function.
"""

from __future__ import annotations

import ipaddress
import json
from collections.abc import Callable
from typing import Any

from fastapi import APIRouter, Request, Response
from fastapi.responses import JSONResponse
from fastapi.routing import APIRoute

REDACTED = "[redacted]"

SENSITIVE_KEYS = frozenset(
    {
        "username",
        "password",
        "command_input",
        "command",
        "input",
        "download_url",
        "url",
        "download_path",
        "outfile",
        "raw_json",
        "note",
        "credentials",
        "commands",
        "downloads",
    }
)
IP_KEYS = frozenset({"src_ip", "ip", "ip_address", "remote_host", "source_ip"})
DROP_KEYS = frozenset({"city", "region"})
ROUND_KEYS = frozenset({"lat", "lng", "latitude", "longitude"})


def mask_ip(value: Any) -> Any:
    if not isinstance(value, str) or not value:
        return value
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return REDACTED
    if ip.version == 4:
        a, b, c, _ = value.split(".")
        return f"{a}.{b}.{c}.x"
    hextets = ip.exploded.split(":")[:3]
    return ":".join(h.lstrip("0") or "0" for h in hextets) + ":x"


def _redact_value(key: str, value: Any) -> Any:
    if key in SENSITIVE_KEYS:
        return REDACTED if value not in (None, "", [], {}) else value
    if key in IP_KEYS:
        return mask_ip(value) if isinstance(value, str) else redact_for_viewer(value)
    if key in DROP_KEYS:
        return None
    if key in ROUND_KEYS:
        return round(value) if isinstance(value, int | float) else value
    return redact_for_viewer(value)


def redact_for_viewer(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {k: _redact_value(k, v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact_for_viewer(v) for v in obj]
    return obj


def redact_for(role: str | None, obj: Any) -> Any:
    return obj if role in ("analyst", "admin") else redact_for_viewer(obj)


class RedactingRoute(APIRoute):
    """Applies viewer redaction to JSON responses after the endpoint runs."""

    def get_route_handler(self) -> Callable:
        original = super().get_route_handler()

        async def handler(request: Request) -> Response:
            response = await original(request)
            user = getattr(request.state, "user", None)
            if (
                user is not None
                and user.role not in ("analyst", "admin")
                and isinstance(response, JSONResponse)
            ):
                data = redact_for_viewer(json.loads(response.body))
                headers = {
                    k: v for k, v in response.headers.items() if k.lower() != "content-length"
                }
                return JSONResponse(data, status_code=response.status_code, headers=headers)
            return response

        return handler


def data_router() -> APIRouter:
    """Router for authenticated data endpoints (viewer responses get redacted)."""
    return APIRouter(route_class=RedactingRoute)
