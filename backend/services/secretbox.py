"""Encrypt small secrets (SMTP password, Telegram bot token) at rest.

The key is derived from SECRET_KEY; if SECRET_KEY changes, stored secrets can
no longer be decrypted and must be entered again.
"""

from __future__ import annotations

import base64
import hashlib
import logging

from cryptography.fernet import Fernet, InvalidToken

from ..config import settings

logger = logging.getLogger(__name__)
PREFIX = "enc:v1:"


def _fernet() -> Fernet:
    digest = hashlib.sha256(b"honeydash-secretbox:" + settings.secret_key.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def encrypt(plain: str | None) -> str | None:
    if not plain:
        return None
    return PREFIX + _fernet().encrypt(plain.encode()).decode()


def decrypt(stored: str | None) -> str | None:
    if not stored:
        return None
    if not stored.startswith(PREFIX):
        return stored  # value saved before encryption was introduced
    try:
        return _fernet().decrypt(stored[len(PREFIX) :].encode()).decode()
    except InvalidToken:
        logger.warning("Stored notification secret cannot be decrypted (SECRET_KEY changed?)")
        return None
