"""WebSocket fan-out with per-role redaction."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import time
from dataclasses import dataclass

from fastapi import WebSocket

from ..rbac import redact_for

logger = logging.getLogger(__name__)


@dataclass(eq=False)
class Client:
    ws: WebSocket
    role: str
    expires_at: float  # unix time when the token expires


class ConnectionManager:
    def __init__(self):
        self.active: set[Client] = set()

    def add(self, client: Client) -> None:
        self.active.add(client)

    def remove(self, client: Client) -> None:
        self.active.discard(client)

    async def broadcast(self, message: dict) -> None:
        if not self.active:
            return
        now = time.time()
        encoded: dict[str, str] = {}
        dead: list[Client] = []
        for client in list(self.active):
            if client.expires_at <= now:
                dead.append(client)
                with contextlib.suppress(Exception):  # already gone
                    await client.ws.close(code=4401)
                continue
            if client.role not in encoded:
                encoded[client.role] = json.dumps(redact_for(client.role, message), default=str)
            try:
                await client.ws.send_text(encoded[client.role])
            except Exception:
                dead.append(client)
        for client in dead:
            self.active.discard(client)


manager = ConnectionManager()


async def start_stats_broadcaster() -> None:
    """Push aggregate stats to connected clients every 30 seconds."""
    from ..database import AsyncSessionLocal
    from ..routes.dashboard import compute_stats

    while True:
        await asyncio.sleep(30)
        if not manager.active:
            continue
        try:
            async with AsyncSessionLocal() as db:
                stats = await compute_stats(db)
            await manager.broadcast({"type": "stats_update", "data": stats})
        except Exception:
            logger.exception("Stats broadcast failed")
