"""Send alert notifications (webhook, Telegram, e-mail).

All destinations are configured by an admin and checked with netguard
before every request; redirects are not followed.
"""

from __future__ import annotations

import asyncio
import html
import logging
import re
import smtplib
import ssl
from datetime import UTC, datetime
from email.message import EmailMessage

import httpx
from sqlalchemy import select

from ..database import AsyncSessionLocal
from ..models import NotificationConfig
from . import secretbox
from .netguard import UnsafeDestination, check_host, check_url

logger = logging.getLogger(__name__)

TELEGRAM_TOKEN_RE = re.compile(r"^\d{5,15}:[A-Za-z0-9_-]{20,64}$")
SEVERITY_RANK = {"low": 0, "medium": 1, "high": 2}


async def get_config() -> NotificationConfig | None:
    async with AsyncSessionLocal() as db:
        return (
            await db.execute(select(NotificationConfig).where(NotificationConfig.id == 1))
        ).scalar_one_or_none()


async def send_webhook(url: str, payload: dict) -> tuple[bool, str]:
    try:
        await check_url(url)
        async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
            resp = await client.post(url, json=payload)
        return resp.status_code < 300, f"HTTP {resp.status_code}"
    except UnsafeDestination as exc:
        return False, str(exc)
    except httpx.HTTPError as exc:
        return False, f"Request failed: {type(exc).__name__}"


async def send_telegram(bot_token: str, chat_id: str, text: str) -> tuple[bool, str]:
    if not TELEGRAM_TOKEN_RE.match(bot_token or ""):
        return False, "Telegram bot token has an unexpected format"
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=False) as client:
            resp = await client.post(url, json={"chat_id": chat_id, "text": text, "parse_mode": "HTML"})
        return resp.status_code < 300, f"HTTP {resp.status_code}"
    except httpx.HTTPError as exc:
        return False, f"Request failed: {type(exc).__name__}"


def _send_email_sync(cfg: NotificationConfig, password: str | None, subject: str, body: str):
    sender = cfg.email_user or cfg.email_to
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = cfg.email_to
    msg["Subject"] = subject
    msg.set_content(body)
    port = int(cfg.email_port or 587)
    context = ssl.create_default_context()
    try:
        if port == 465:
            with smtplib.SMTP_SSL(cfg.email_host, port, timeout=15, context=context) as smtp:
                if cfg.email_user and password:
                    smtp.login(cfg.email_user, password)
                smtp.send_message(msg)
        else:
            with smtplib.SMTP(cfg.email_host, port, timeout=15) as smtp:
                smtp.starttls(context=context)
                if cfg.email_user and password:
                    smtp.login(cfg.email_user, password)
                smtp.send_message(msg)
        return True, f"SMTP {cfg.email_host}:{port} accepted the message"
    except (smtplib.SMTPException, OSError) as exc:
        return False, f"SMTP error: {type(exc).__name__}"


async def send_email(cfg: NotificationConfig, subject: str, body: str) -> tuple[bool, str]:
    if not cfg.email_to or not cfg.email_host:
        return False, "Email recipient or SMTP host is missing"
    try:
        await check_host(cfg.email_host, int(cfg.email_port or 587))
    except UnsafeDestination as exc:
        return False, str(exc)
    password = secretbox.decrypt(cfg.email_pass)
    return await asyncio.to_thread(_send_email_sync, cfg, password, subject, body)


async def notify_alert(
    rule_name: str,
    session_id: str,
    src_ip: str | None,
    severity: str,
    attack_type: str | None,
    details: str = "",
    sensor: str | None = None,
) -> None:
    """Fan an alert out to every enabled channel (called for new alerts only)."""
    cfg = await get_config()
    if not cfg:
        return
    if SEVERITY_RANK.get(severity, 0) < SEVERITY_RANK.get(cfg.min_severity, 2):
        return

    now = datetime.now(UTC).isoformat()
    attack = attack_type or "Unknown"
    source = src_ip or "-"
    origin = f"from {src_ip}" if src_ip else f"on {sensor or 'a sensor'}"
    payload = {
        "source": "HoneyDash",
        "timestamp": now,
        "rule": rule_name,
        "session_id": session_id,
        "src_ip": src_ip,
        "sensor": sensor,
        "severity": severity,
        "attack_type": attack,
        "details": details,
    }

    if cfg.webhook_enabled and cfg.webhook_url:
        ok, msg = await send_webhook(cfg.webhook_url, payload)
        logger.info("Webhook notification: %s", msg)

    token = secretbox.decrypt(cfg.tg_bot_token)
    if cfg.tg_enabled and token and cfg.tg_chat_id:
        e = html.escape
        text = (
            f"[{e(severity.upper())}] <b>HoneyDash alert</b>\n"
            f"<b>Rule:</b> {e(rule_name)}\n"
            f"<b>Source:</b> <code>{e(source)}</code>\n"
            f"<b>Sensor:</b> {e(sensor or '-')}\n"
            f"<b>Attack:</b> {e(attack)}\n"
            f"<b>Details:</b> {e(details or '-')}\n"
            f"<b>Time:</b> {e(now)}"
        )
        ok, msg = await send_telegram(token, cfg.tg_chat_id, text)
        logger.info("Telegram notification: %s", msg)

    if cfg.email_enabled and cfg.email_to and cfg.email_host:
        subject = f"HoneyDash alert: {severity.upper()} {rule_name} {origin}"
        body = (
            "HoneyDash alert\n"
            "===============\n"
            f"Rule:      {rule_name}\n"
            f"Severity:  {severity.upper()}\n"
            f"Source IP: {source}\n"
            f"Sensor:    {sensor or '-'}\n"
            f"Attack:    {attack}\n"
            f"Session:   {session_id}\n"
            f"Details:   {details or '-'}\n"
            f"Time:      {now}\n"
        )
        ok, msg = await send_email(cfg, subject, body)
        logger.info("Email notification: %s", msg)
