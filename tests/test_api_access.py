"""Authentication, role checks and viewer redaction across the whole API."""

from __future__ import annotations

import re
import time

import jwt
import pytest
from fastapi.routing import APIRoute
from sqlalchemy import update

from backend.database import AsyncSessionLocal
from backend.main import app
from backend.models import User
from backend.rbac import RedactingRoute

OPEN_PREFIXES = ("/auth/", "/api/public/", "/api/ingest/", "/health", "/ws", "/api/docs", "/openapi")

# Minimum role per router prefix (see main.py). Per-route exceptions are below.
PREFIX_ROLE = {
    "/api/dashboard": "viewer",
    "/api/events": "viewer",
    "/api/sessions": "viewer",
    "/api/alerts": "viewer",
    "/api/reports": "viewer",
    "/api/malware": "viewer",
    "/api/attacker": "analyst",
    "/api/remediation": "analyst",
    "/api/alert-rules": "analyst",
    "/api/system": "analyst",
    "/api/sensors": "analyst",
    "/api/notifications": "admin",
    "/api/retention": "admin",
    "/api/upload": "admin",
    "/api/users": "admin",
}
ROUTE_ROLE = {
    ("GET", "/api/users/me"): "viewer",
    ("POST", "/api/users/me/password"): "viewer",
    ("GET", "/api/dashboard/top-credentials"): "analyst",
    ("GET", "/api/dashboard/credential-analysis"): "analyst",
    ("GET", "/api/events/search"): "analyst",
    ("GET", "/api/reports/export/csv"): "analyst",
    ("POST", "/api/alerts/{alert_id}/status"): "analyst",
    ("POST", "/api/alerts/{alert_id}/note"): "analyst",
    ("POST", "/api/alert-rules"): "admin",
    ("PUT", "/api/alert-rules/{rule_id}"): "admin",
    ("DELETE", "/api/alert-rules/{rule_id}"): "admin",
    ("POST", "/api/sensors"): "admin",
    ("PUT", "/api/sensors/{sensor_id}"): "admin",
    ("POST", "/api/sensors/{sensor_id}/rotate"): "admin",
    ("POST", "/api/sensors/{sensor_id}/revoke"): "admin",
}
RANK = {"viewer": 0, "analyst": 1, "admin": 2}


class Route:
    def __init__(self, path: str, methods: set[str], route: APIRoute):
        self.path, self.methods, self.route = path, methods, route


def all_routes() -> list[Route]:
    """Every API route with its full path (FastAPI >= 0.16x keeps included routers nested)."""
    try:
        from fastapi.routing import iter_route_contexts
    except ImportError:  # older FastAPI flattens include_router()
        return [Route(r.path, r.methods, r) for r in app.routes if isinstance(r, APIRoute)]
    found = []
    for ctx in iter_route_contexts(app.routes):
        original = ctx.original_route
        if isinstance(original, APIRoute):
            found.append(Route(ctx.path, set(ctx.methods or ()), original))
    return found


def protected_routes():
    for route in all_routes():
        if route.path.startswith(OPEN_PREFIXES):
            continue
        for method in sorted(route.methods - {"HEAD", "OPTIONS"}):
            yield method, route


def test_route_discovery_finds_the_api():
    paths = {r.path for r in all_routes()}
    assert {"/api/sessions/{session_id}", "/api/users", "/api/ingest/batch"} <= paths
    assert len(paths) > 60


def required_role(method: str, path: str) -> str:
    if (method, path) in ROUTE_ROLE:
        return ROUTE_ROLE[(method, path)]
    prefix = next(p for p in PREFIX_ROLE if path == p or path.startswith(p + "/"))
    return PREFIX_ROLE[prefix]


def concrete(path: str) -> str:
    return re.sub(r"\{(\w+)\}", lambda m: "203.0.113.1" if m.group(1) == "ip" else "1", path)


def test_every_api_route_is_classified():
    unknown = [
        (m, r.path)
        for m, r in protected_routes()
        if not any(r.path == p or r.path.startswith(p + "/") for p in PREFIX_ROLE)
    ]
    assert unknown == [], "new route: add it to PREFIX_ROLE/ROUTE_ROLE and protect it"


async def test_anonymous_requests_are_rejected(client):
    for method, route in protected_routes():
        r = await client.request(method, concrete(route.path))
        assert r.status_code == 401, f"{method} {route.path} -> {r.status_code}"


async def test_roles_below_minimum_get_403(client, auth):
    checked = 0
    for method, route in protected_routes():
        need = required_role(method, route.path)
        for role in ("viewer", "analyst"):
            if RANK[role] < RANK[need]:
                r = await client.request(method, concrete(route.path), headers=auth(role), json={})
                assert r.status_code == 403, f"{role} {method} {route.path} -> {r.status_code}"
                checked += 1
    assert checked > 30


def test_viewer_visible_routes_redact():
    for method, route in protected_routes():
        if required_role(method, route.path) == "viewer" and not route.path.startswith("/api/users"):
            assert isinstance(route.route, RedactingRoute), f"{route.path} must use rbac.data_router()"


# ── tokens ──────────────────────────────────────────────────────────────────


async def test_forged_and_expired_tokens(client, users):
    now = int(time.time())
    claims = {"sub": str(users["admin"].id), "role": "admin", "ver": 0, "iat": now, "exp": now + 600}
    forged = jwt.encode(claims, "change-this-to-a-random-secret-in-production", algorithm="HS256")
    none_alg = jwt.encode(claims, key=None, algorithm="none")
    from backend.config import settings

    expired = jwt.encode({**claims, "exp": now - 10}, settings.secret_key, algorithm="HS256")
    for token in (forged, none_alg, expired, "garbage"):
        r = await client.get("/api/users", headers={"Authorization": f"Bearer {token}"})
        assert r.status_code == 401


async def test_role_in_token_is_not_trusted(client, users):
    """The role is read from the database on every request."""
    from backend.config import settings

    now = int(time.time())
    claims = {"sub": str(users["viewer"].id), "role": "admin", "ver": 0, "iat": now, "exp": now + 600}
    token = jwt.encode(claims, settings.secret_key, algorithm="HS256")
    r = await client.get("/api/users", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 403


async def test_deactivated_user_and_revoked_tokens(client, auth, users):
    assert (await client.get("/api/users/me", headers=auth("analyst"))).status_code == 200
    async with AsyncSessionLocal() as db:
        await db.execute(update(User).where(User.id == users["analyst"].id).values(is_active=False))
        await db.execute(update(User).where(User.id == users["viewer"].id).values(token_version=1))
        await db.commit()
    assert (await client.get("/api/users/me", headers=auth("analyst"))).status_code == 401
    assert (await client.get("/api/users/me", headers=auth("viewer"))).status_code == 401


async def test_role_change_revokes_existing_tokens(client, auth, users):
    r = await client.put(f"/api/users/{users['analyst'].id}", headers=auth("admin"), json={"role": "viewer"})
    assert r.status_code == 200
    assert (await client.get("/api/users/me", headers=auth("analyst"))).status_code == 401


# ── login ───────────────────────────────────────────────────────────────────


async def test_login_and_throttle(client, users):
    from tests.conftest import PASSWORD

    ok = await client.post("/auth/login", json={"email": "Viewer@Example.test", "password": PASSWORD})
    assert ok.status_code == 200 and ok.json()["role"] == "viewer"

    codes = [
        (
            await client.post("/auth/login", json={"email": "viewer@example.test", "password": "nope"})
        ).status_code
        for _ in range(6)
    ]
    assert codes[:5] == [401] * 5 and codes[5] == 429
    locked = await client.post("/auth/login", json={"email": "viewer@example.test", "password": PASSWORD})
    assert locked.status_code == 429 and int(locked.headers["retry-after"]) > 0


async def test_unknown_user_and_wrong_password_look_the_same(client, users):
    a = await client.post("/auth/login", json={"email": "ghost@example.test", "password": "whatever-123"})
    b = await client.post("/auth/login", json={"email": "admin@example.test", "password": "whatever-123"})
    assert a.status_code == b.status_code == 401 and a.json() == b.json()


# ── redaction ───────────────────────────────────────────────────────────────

SECRETS = ("123456", "xc3511", "uname -a", "wget", "<img", "203.0.113.10", "198.51.100.7", "192.0.2.66")


async def test_viewer_sees_masked_session_detail(client, auth, loaded):
    r = await client.get("/api/sessions/a1b2c3d4e5f6", headers=auth("viewer"))
    assert r.status_code == 200
    body = r.text
    for secret in SECRETS:
        assert secret not in body, secret
    data = r.json()
    assert data["session"]["src_ip"] == "203.0.113.x"
    assert {e["password"] for e in data["events"]} <= {None, "[redacted]"}

    full = await client.get("/api/sessions/a1b2c3d4e5f6", headers=auth("analyst"))
    assert "123456" in full.text and "203.0.113.10" in full.text


@pytest.mark.parametrize(
    "path",
    [
        "/api/sessions",
        "/api/events",
        "/api/alerts",
        "/api/dashboard/top-attackers",
        "/api/dashboard/map",
        "/api/dashboard/cowrie-deep",
        "/api/dashboard/heatmap",
        "/api/dashboard/repeat-attackers",
        "/api/malware",
        "/api/reports/top-attackers",
    ],
)
async def test_viewer_lists_leak_nothing(client, auth, loaded, path):
    r = await client.get(path, headers=auth("viewer"))
    assert r.status_code == 200, r.text
    for secret in SECRETS:
        assert secret not in r.text, f"{secret} leaked by {path}"


async def test_viewer_cannot_query_by_ip(client, auth, loaded):
    r = await client.get("/api/sessions", params={"src_ip": "203.0.113.10"}, headers=auth("viewer"))
    assert r.status_code == 403
    r = await client.get("/api/sessions", params={"src_ip": "203.0.113.10"}, headers=auth("analyst"))
    assert r.status_code == 200 and r.json()["total"] == 1


def test_ip_masking():
    from backend.rbac import mask_ip, redact_for

    assert mask_ip("203.0.113.77") == "203.0.113.x"
    assert mask_ip("2001:db8:1:2::5").startswith("2001:db8:1:")
    assert "5" not in mask_ip("2001:db8:1:2::5").split(":")[-1]
    nested = {"items": [{"src_ip": "198.51.100.4", "password": "p", "city": "X", "count": 3}]}
    out = redact_for("viewer", nested)
    assert out["items"][0] == {"src_ip": "198.51.100.x", "password": "[redacted]", "city": None, "count": 3}
    assert redact_for("analyst", nested) == nested


# ── smoke: every read endpoint works on real data ───────────────────────────


async def test_every_get_endpoint_answers_with_data(client, auth, loaded):
    from tests.conftest import shift_to_now

    await shift_to_now()
    params = {
        "/api/sessions/{session_id}": "/api/sessions/a1b2c3d4e5f6",
        "/api/remediation/session/{session_id}": "/api/remediation/session/a1b2c3d4e5f6",
        "/api/attacker/{ip}": "/api/attacker/203.0.113.10",
        "/api/events/{event_id}": "/api/events/1",
        "/api/alerts/{alert_id}": "/api/alerts/1",
        "/api/malware/{sample_id}": "/api/malware/1",
        "/api/events/search": "/api/events/search?q=root",
    }
    failures = []
    for method, route in protected_routes():
        if method != "GET":
            continue
        path = params.get(route.path, route.path)
        if "{" in path:
            failures.append((route.path, "no example"))
            continue
        for role in ("admin", "viewer"):
            if RANK[role] < RANK[required_role(method, route.path)]:
                continue
            r = await client.get(path, headers=auth(role))
            if r.status_code != 200:
                failures.append((role, path, r.status_code, r.text[:200]))
    assert failures == []
