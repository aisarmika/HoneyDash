"""Notification settings (admin only).

Secrets (SMTP password, Telegram bot token) are encrypted at rest and never
returned; the webhook URL is returned masked because it often embeds a token.
For secret fields: omit/null = keep, "" = clear, value = replace.
"""

from __future__ import annotations

from typing import Literal
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from ..database import get_db
from ..models import NotificationConfig
from ..services import secretbox
from ..services.netguard import UnsafeDestination, check_host, check_url
from ..services.notifier import TELEGRAM_TOKEN_RE, send_email, send_telegram, send_webhook

router = APIRouter()  # mounted with require_admin in main.py


class NotifPayload(BaseModel):
    webhook_url: str | None = Field(None, max_length=500)
    webhook_enabled: bool = False
    email_to: str | None = Field(None, max_length=255)
    email_host: str | None = Field(None, max_length=255)
    email_port: int = Field(587, ge=1, le=65535)
    email_user: str | None = Field(None, max_length=255)
    email_pass: str | None = Field(None, max_length=255)
    email_enabled: bool = False
    min_severity: Literal["low", "medium", "high"] = "high"
    tg_bot_token: str | None = Field(None, max_length=100)
    tg_chat_id: str | None = Field(None, max_length=100)
    tg_enabled: bool = False


def _mask_url(url: str | None) -> str | None:
    if not url:
        return None
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.hostname}/…" if parts.hostname else "…"


def _cfg_out(cfg: NotificationConfig | None) -> dict:
    cfg = cfg or NotificationConfig(id=1)
    return {
        "webhook_url_masked": _mask_url(cfg.webhook_url),
        "webhook_url_set": bool(cfg.webhook_url),
        "webhook_enabled": bool(cfg.webhook_enabled),
        "email_to": cfg.email_to,
        "email_host": cfg.email_host,
        "email_port": cfg.email_port or 587,
        "email_user": cfg.email_user,
        "email_pass_set": bool(cfg.email_pass),
        "email_enabled": bool(cfg.email_enabled),
        "min_severity": cfg.min_severity or "high",
        "tg_bot_token_set": bool(cfg.tg_bot_token),
        "tg_chat_id": cfg.tg_chat_id,
        "tg_enabled": bool(cfg.tg_enabled),
    }


async def _load(db: AsyncSession) -> NotificationConfig | None:
    return await db.get(NotificationConfig, 1)


@router.get("")
async def get_config(db: AsyncSession = Depends(get_db)):
    return _cfg_out(await _load(db))


@router.post("")
async def save_config(payload: NotifPayload, db: AsyncSession = Depends(get_db)):
    cfg = await _load(db)
    if cfg is None:
        cfg = NotificationConfig(id=1)
        db.add(cfg)
    fields = payload.model_fields_set

    try:
        if "webhook_url" in fields and payload.webhook_url is not None:
            cfg.webhook_url = await check_url(payload.webhook_url) if payload.webhook_url else None
        if payload.email_host:
            await check_host(payload.email_host, payload.email_port)
    except UnsafeDestination as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    if "tg_bot_token" in fields and payload.tg_bot_token is not None:
        if payload.tg_bot_token and not TELEGRAM_TOKEN_RE.match(payload.tg_bot_token):
            raise HTTPException(status_code=422, detail="Telegram bot token format is invalid")
        cfg.tg_bot_token = secretbox.encrypt(payload.tg_bot_token)

    server_changed = (payload.email_host or None, payload.email_user or None) != (
        cfg.email_host,
        cfg.email_user,
    )
    if "email_pass" in fields and payload.email_pass is not None:
        cfg.email_pass = secretbox.encrypt(payload.email_pass)
    elif server_changed:
        # Never send a stored password to a different server/account.
        cfg.email_pass = None

    cfg.webhook_enabled = payload.webhook_enabled
    cfg.email_to = payload.email_to or None
    cfg.email_host = payload.email_host or None
    cfg.email_port = payload.email_port
    cfg.email_user = payload.email_user or None
    cfg.email_enabled = payload.email_enabled
    cfg.min_severity = payload.min_severity
    cfg.tg_chat_id = payload.tg_chat_id or None
    cfg.tg_enabled = payload.tg_enabled
    await db.commit()
    return {"saved": True, **_cfg_out(cfg)}


@router.post("/test-webhook")
async def test_webhook(db: AsyncSession = Depends(get_db)):
    cfg = await _load(db)
    if not cfg or not cfg.webhook_url:
        raise HTTPException(status_code=400, detail="No webhook URL configured")
    ok, msg = await send_webhook(
        cfg.webhook_url, {"source": "HoneyDash", "type": "test", "message": "Webhook test"}
    )
    return {"success": ok, "message": msg}


@router.post("/test-telegram")
async def test_telegram(db: AsyncSession = Depends(get_db)):
    cfg = await _load(db)
    token = secretbox.decrypt(cfg.tg_bot_token) if cfg else None
    if not cfg or not token or not cfg.tg_chat_id:
        raise HTTPException(status_code=400, detail="Telegram is not configured")
    ok, msg = await send_telegram(token, cfg.tg_chat_id, "<b>HoneyDash</b>: Telegram test")
    return {"success": ok, "message": msg}


@router.post("/test-email")
async def test_email(db: AsyncSession = Depends(get_db)):
    cfg = await _load(db)
    if not cfg or not cfg.email_to or not cfg.email_host:
        raise HTTPException(status_code=400, detail="Email recipient or SMTP host not configured")
    ok, msg = await send_email(cfg, "HoneyDash email test", "HoneyDash email test.")
    return {"success": ok, "message": msg}
