"""Minimal VirusTotal v3 client with a strict, retry-aware rate limiter.

Only hash and IP *lookups* are made; files are never uploaded.
The public API allows 4 requests/minute and 500/day; every HTTP request,
including retries, goes through ``RateLimiter.acquire``.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import deque
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime

import httpx

logger = logging.getLogger(__name__)

VT_BASE_URL = "https://www.virustotal.com/api/v3"
NOT_FOUND = {"not_found": True}


class RateLimiter:
    def __init__(
        self,
        per_minute: int,
        per_day: int,
        *,
        clock: Callable[[], float] = time.monotonic,
        sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
        today: Callable[[], str] = lambda: datetime.now(UTC).date().isoformat(),
    ):
        self.per_minute = max(1, per_minute)
        self.per_day = max(0, per_day)
        self._clock, self._sleep, self._today = clock, sleep, today
        self._recent: deque[float] = deque()
        self._day = today()
        self._day_count = 0
        self._blocked_until = 0.0
        self._lock = asyncio.Lock()

    @property
    def used_today(self) -> int:
        return self._day_count

    def penalize(self, seconds: float) -> None:
        """Back off after a 429 from the server."""
        self._blocked_until = max(self._blocked_until, self._clock() + seconds)

    async def acquire(self) -> bool:
        """Wait for a request slot. Returns False when the daily quota is spent."""
        async with self._lock:
            if self._today() != self._day:
                self._day, self._day_count = self._today(), 0
            if self._day_count >= self.per_day:
                return False
            while True:
                now = self._clock()
                while self._recent and now - self._recent[0] >= 60:
                    self._recent.popleft()
                wait = self._blocked_until - now
                if len(self._recent) >= self.per_minute:
                    wait = max(wait, 60 - (now - self._recent[0]))
                if wait <= 0:
                    break
                await self._sleep(wait)
            self._recent.append(self._clock())
            self._day_count += 1
            return True


class VirusTotalClient:
    def __init__(
        self,
        api_key: str,
        limiter: RateLimiter,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
        base_url: str = VT_BASE_URL,
    ):
        self.api_key = api_key
        self.limiter = limiter
        self.disabled = not api_key
        self._client = httpx.AsyncClient(
            base_url=base_url,
            headers={"x-apikey": api_key, "accept": "application/json"},
            timeout=20,
            transport=transport,
        )

    async def aclose(self) -> None:
        await self._client.aclose()

    async def _get(self, path: str) -> dict | None:
        if self.disabled:
            return None
        for _attempt in range(3):
            if not await self.limiter.acquire():
                logger.warning("VirusTotal daily quota reached; skipping lookups until tomorrow")
                return None
            try:
                r = await self._client.get(path)
            except httpx.HTTPError as exc:
                logger.warning("VirusTotal request failed: %s", exc)
                continue
            if r.status_code == 404:
                return NOT_FOUND
            if r.status_code == 429:
                self.limiter.penalize(60)
                continue
            if r.status_code in (401, 403):
                logger.error("VirusTotal rejected the API key (HTTP %s); disabling", r.status_code)
                self.disabled = True
                return None
            if r.status_code >= 400:
                logger.warning("VirusTotal HTTP %s for %s", r.status_code, path)
                return None
            return r.json()
        return None

    async def ip_report(self, ip: str) -> dict | None:
        return await self._get(f"/ip_addresses/{ip}")

    async def file_report(self, file_hash: str) -> dict | None:
        return await self._get(f"/files/{file_hash}")


def parse_ip_report(data: dict) -> dict:
    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats") or {}
    return {
        "vt_malicious": stats.get("malicious"),
        "vt_suspicious": stats.get("suspicious"),
        "vt_harmless": (stats.get("harmless") or 0) + (stats.get("undetected") or 0),
        "vt_total": sum(v for v in stats.values() if isinstance(v, int)) if stats else None,
        "vt_reputation": attrs.get("reputation"),
    }


def parse_file_report(data: dict) -> dict:
    attrs = data.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats") or {}
    family = (attrs.get("popular_threat_classification") or {}).get("suggested_threat_label")
    return {
        "vt_detections": stats.get("malicious"),
        "vt_total": sum(v for v in stats.values() if isinstance(v, int)) if stats else None,
        "vt_family": (family or None) and str(family)[:100],
        "file_type": (attrs.get("type_description") or None) and str(attrs["type_description"])[:50],
        "file_size": attrs.get("size"),
    }
