from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from ..auth import DUMMY_HASH, create_access_token, login_throttle, verify_password
from ..config import settings
from ..database import get_db
from ..models import User

logger = logging.getLogger(__name__)
router = APIRouter()


class LoginRequest(BaseModel):
    email: str = Field(max_length=255)
    password: str = Field(max_length=256)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105 (OAuth token type, not a secret)
    role: str
    expires_in: int


@router.post("/login", response_model=TokenResponse)
async def login(body: LoginRequest, request: Request, db: AsyncSession = Depends(get_db)):
    email = body.email.strip().lower()
    client_ip = request.client.host if request.client else "unknown"
    keys = [f"ip:{client_ip}", f"user:{email}"]

    wait = login_throttle.retry_after(keys)
    if wait:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many failed login attempts. Try again later.",
            headers={"Retry-After": str(wait)},
        )

    user = await db.scalar(select(User).where(func.lower(User.email) == email))
    valid = verify_password(body.password, user.password_hash if user else DUMMY_HASH)
    if not user or not valid or not user.is_active:
        login_throttle.record_failure(keys)
        logger.info("Failed login for %r from %s", email, client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
        )

    login_throttle.reset([f"user:{email}"])
    return TokenResponse(
        access_token=create_access_token(user),
        role=user.role,
        expires_in=settings.access_token_minutes * 60,
    )
