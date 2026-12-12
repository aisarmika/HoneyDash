"""Authentication (JWT) and role-based access control.

Roles, lowest to highest: viewer < analyst < admin.

* Every request re-loads the user: deactivated users and tokens issued before
  a password/role change (``users.token_version``) are rejected immediately.
* ``require_role("analyst")`` etc. are FastAPI dependencies; the matching user
  is stored on ``request.state.user`` for response redaction (see rbac.py).
"""

from __future__ import annotations

import time
from collections import OrderedDict, deque
from datetime import UTC, datetime, timedelta

import bcrypt
import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.ext.asyncio import AsyncSession

from .config import settings
from .database import get_db
from .models import User

ALGORITHM = "HS256"
ROLES = ("viewer", "analyst", "admin")
ROLE_RANK = {role: rank for rank, role in enumerate(ROLES)}

# bcrypt only looks at the first 72 bytes and bcrypt>=5 raises on longer input.
MAX_PASSWORD_BYTES = 72
MIN_PASSWORD_LENGTH = 10

bearer_scheme = HTTPBearer(auto_error=False)


# ── passwords ───────────────────────────────────────────────────────────────


def hash_password(plain: str) -> str:
    raw = plain.encode()
    if len(raw) > MAX_PASSWORD_BYTES:
        raise ValueError(f"Password must be at most {MAX_PASSWORD_BYTES} bytes")
    return bcrypt.hashpw(raw, bcrypt.gensalt()).decode()


def verify_password(plain: str, hashed: str) -> bool:
    raw = plain.encode()
    if len(raw) > MAX_PASSWORD_BYTES:
        return False
    try:
        return bcrypt.checkpw(raw, hashed.encode())
    except ValueError:
        return False


def password_problem(plain: str) -> str | None:
    if len(plain) < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters"
    if len(plain.encode()) > MAX_PASSWORD_BYTES:
        return f"Password must be at most {MAX_PASSWORD_BYTES} bytes"
    return None


# Compared against when the e-mail is unknown, so timing does not reveal
# which accounts exist.
DUMMY_HASH = bcrypt.hashpw(b"timing-equaliser", bcrypt.gensalt()).decode()


# ── tokens ──────────────────────────────────────────────────────────────────


def create_access_token(user: User) -> str:
    now = datetime.now(UTC)
    payload = {
        "sub": str(user.id),
        "role": user.role,
        "ver": user.token_version,
        "iat": now,
        "exp": now + timedelta(minutes=settings.access_token_minutes),
    }
    return jwt.encode(payload, settings.secret_key, algorithm=ALGORITHM)


def _unauthorized(detail: str = "Not authenticated") -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers={"WWW-Authenticate": "Bearer"},
    )


def decode_token(token: str) -> dict:
    try:
        return jwt.decode(
            token,
            settings.secret_key,
            algorithms=[ALGORITHM],
            options={"require": ["exp", "iat", "sub"]},
        )
    except jwt.PyJWTError as exc:
        raise _unauthorized("Invalid or expired token") from exc


async def user_from_token(db: AsyncSession, token: str) -> User:
    payload = decode_token(token)
    try:
        user_id = int(payload["sub"])
    except (TypeError, ValueError) as exc:
        raise _unauthorized("Invalid token") from exc
    user = await db.get(User, user_id)
    if user is None or not user.is_active or payload.get("ver") != user.token_version:
        raise _unauthorized("Invalid or expired token")
    return user


async def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    db: AsyncSession = Depends(get_db),
) -> User:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise _unauthorized()
    user = await user_from_token(db, credentials.credentials)
    request.state.user = user
    return user


def has_role(user: User, minimum: str) -> bool:
    return ROLE_RANK.get(user.role, -1) >= ROLE_RANK[minimum]


def require_role(minimum: str):
    if minimum not in ROLE_RANK:
        raise ValueError(f"unknown role {minimum!r}")

    async def dependency(user: User = Depends(get_current_user)) -> User:
        if not has_role(user, minimum):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"{minimum.capitalize()} role required",
            )
        return user

    dependency.__name__ = f"require_{minimum}"
    return dependency


require_viewer = require_role("viewer")
require_analyst = require_role("analyst")
require_admin = require_role("admin")


# ── login throttling ────────────────────────────────────────────────────────


class LoginThrottle:
    """Sliding-window failure counter per client IP and per account.

    In-memory (single process). Accounts lock after ``max_failures`` failures
    within the window; an IP gets four times that budget so a shared NAT is
    not locked out by one user.
    """

    def __init__(self, max_failures: int, window_seconds: int, clock=time.monotonic):
        self.max_failures = max_failures
        self.window = window_seconds
        self._clock = clock
        self._failures: OrderedDict[str, deque[float]] = OrderedDict()

    def _limit(self, key: str) -> int:
        return self.max_failures * 4 if key.startswith("ip:") else self.max_failures

    def _recent(self, key: str) -> deque[float]:
        q = self._failures.get(key)
        if q is None:
            return deque()
        cutoff = self._clock() - self.window
        while q and q[0] <= cutoff:
            q.popleft()
        if not q:
            self._failures.pop(key, None)
        return q

    def retry_after(self, keys: list[str]) -> int:
        wait = 0.0
        for key in keys:
            q = self._recent(key)
            if len(q) >= self._limit(key):
                wait = max(wait, q[0] + self.window - self._clock())
        return int(wait) + 1 if wait > 0 else 0

    def record_failure(self, keys: list[str]) -> None:
        now = self._clock()
        for key in keys:
            self._failures.setdefault(key, deque()).append(now)
            self._failures.move_to_end(key)
        while len(self._failures) > 10_000:
            self._failures.popitem(last=False)

    def reset(self, keys: list[str]) -> None:
        for key in keys:
            self._failures.pop(key, None)


login_throttle = LoginThrottle(settings.login_max_failures, settings.login_lockout_minutes * 60)
