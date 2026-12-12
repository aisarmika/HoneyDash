"""User management (admin only) and self-service endpoints."""

from __future__ import annotations

import logging
import re
import secrets
from typing import Literal

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth import (
    create_access_token,
    get_current_user,
    hash_password,
    password_problem,
    require_admin,
    verify_password,
)
from ..config import settings
from ..database import get_db
from ..models import User

logger = logging.getLogger(__name__)
router = APIRouter()

Role = Literal["admin", "analyst", "viewer"]
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+$")


def _user_out(u: User) -> dict:
    return {
        "id": u.id,
        "email": u.email,
        "full_name": u.full_name,
        "role": u.role,
        "is_active": u.is_active,
        "created_at": u.created_at.isoformat() + "Z" if u.created_at else None,
    }


def _check_password(plain: str) -> None:
    problem = password_problem(plain)
    if problem:
        raise HTTPException(status_code=422, detail=problem)


# ── seeder ─────────────────────────────────────────────────────────────────


async def seed_admin_user(db: AsyncSession) -> None:
    """Create the first admin account if the users table is empty.

    Uses ADMIN_PASSWORD_HASH (bcrypt) or ADMIN_INITIAL_PASSWORD from the
    environment. If neither is set, a random password is generated and
    logged once. There is no built-in default password.
    """
    if await db.scalar(select(func.count(User.id))):
        return

    generated: str | None = None
    if settings.admin_password_hash:
        if not settings.admin_password_hash.startswith(("$2a$", "$2b$", "$2y$")):
            raise RuntimeError("ADMIN_PASSWORD_HASH must be a bcrypt hash")
        password_hash = settings.admin_password_hash
    elif settings.admin_initial_password:
        password_hash = hash_password(settings.admin_initial_password)
    else:
        generated = secrets.token_urlsafe(18)
        password_hash = hash_password(generated)

    email = settings.admin_email.strip().lower()
    db.add(
        User(
            email=email,
            password_hash=password_hash,
            role="admin",
            full_name="Administrator",
            is_active=True,
        )
    )
    await db.commit()
    if generated:
        logger.warning(
            "Created initial admin %s with a generated password: %s "
            "(log in and change it; set ADMIN_INITIAL_PASSWORD to choose your own)",
            email,
            generated,
        )
    else:
        logger.info("Created initial admin account %s", email)


# ── schemas ────────────────────────────────────────────────────────────────


class CreateUserRequest(BaseModel):
    email: str = Field(max_length=255)
    password: str = Field(max_length=256)
    full_name: str | None = Field(None, max_length=255)
    role: Role = "analyst"

    @field_validator("email")
    @classmethod
    def _email(cls, v: str) -> str:
        v = v.strip().lower()
        if not _EMAIL_RE.match(v):
            raise ValueError("invalid email address")
        return v


class UpdateUserRequest(BaseModel):
    full_name: str | None = Field(None, max_length=255)
    role: Role | None = None
    is_active: bool | None = None
    password: str | None = Field(None, max_length=256)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(max_length=256)
    new_password: str = Field(max_length=256)


async def _other_active_admins(db: AsyncSession, exclude_id: int) -> int:
    return await db.scalar(
        select(func.count(User.id)).where(
            User.role == "admin", User.is_active.is_(True), User.id != exclude_id
        )
    )


# ── self-service ───────────────────────────────────────────────────────────


@router.get("/me")
async def get_me(user: User = Depends(get_current_user)):
    return _user_out(user)


@router.post("/me/password")
async def change_own_password(
    body: ChangePasswordRequest,
    db: AsyncSession = Depends(get_db),
    user: User = Depends(get_current_user),
):
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(status_code=400, detail="Current password is incorrect")
    _check_password(body.new_password)
    user.password_hash = hash_password(body.new_password)
    user.token_version += 1
    await db.commit()
    await db.refresh(user)
    # Bumping token_version signed out every other session; hand this one a fresh token.
    return {
        "changed": True,
        "access_token": create_access_token(user),
        "token_type": "bearer",
        "role": user.role,
        "expires_in": settings.access_token_minutes * 60,
    }


# ── admin ──────────────────────────────────────────────────────────────────


@router.get("", dependencies=[Depends(require_admin)])
async def list_users(db: AsyncSession = Depends(get_db)):
    users = (await db.execute(select(User).order_by(User.created_at))).scalars().all()
    return [_user_out(u) for u in users]


@router.post("", status_code=status.HTTP_201_CREATED, dependencies=[Depends(require_admin)])
async def create_user(body: CreateUserRequest, db: AsyncSession = Depends(get_db)):
    _check_password(body.password)
    if await db.scalar(select(User).where(func.lower(User.email) == body.email)):
        raise HTTPException(status_code=409, detail="Email already registered")
    user = User(
        email=body.email,
        password_hash=hash_password(body.password),
        full_name=body.full_name,
        role=body.role,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return _user_out(user)


@router.put("/{user_id}")
async def update_user(
    user_id: int,
    body: UpdateUserRequest,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    user = await db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")

    loses_admin = (body.role is not None and body.role != "admin") or body.is_active is False
    if user.role == "admin" and loses_admin and not await _other_active_admins(db, user.id):
        raise HTTPException(status_code=400, detail="Cannot remove the last active admin")

    revoke = False
    if body.full_name is not None:
        user.full_name = body.full_name
    if body.role is not None and body.role != user.role:
        user.role, revoke = body.role, True
    if body.is_active is not None and body.is_active != user.is_active:
        user.is_active, revoke = body.is_active, True
    if body.password:
        _check_password(body.password)
        user.password_hash, revoke = hash_password(body.password), True
    if revoke:
        user.token_version += 1
    await db.commit()
    await db.refresh(user)
    logger.info("Admin %s updated user %s", admin.email, user.email)
    return _user_out(user)


@router.delete("/{user_id}", status_code=204)
async def delete_user(
    user_id: int,
    db: AsyncSession = Depends(get_db),
    admin: User = Depends(require_admin),
):
    if user_id == admin.id:
        raise HTTPException(status_code=400, detail="Cannot delete your own account")
    user = await db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    await db.delete(user)
    await db.commit()
