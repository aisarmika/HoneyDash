"""Live feed WebSocket.

Authentication happens in the first message, not the URL, so tokens never
end up in proxy access logs:

    -> {"type": "auth", "token": "<JWT>"}
    <- {"type": "connected", ...}

Messages are redacted per role (viewers get the same view as the REST API).
"""

from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime

from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect

from ..auth import decode_token, user_from_token
from ..database import AsyncSessionLocal
from ..rbac import redact_for
from ..services.broadcaster import Client, manager

router = APIRouter()
AUTH_TIMEOUT_SECONDS = 10


async def _authenticate(websocket: WebSocket):
    raw = await asyncio.wait_for(websocket.receive_text(), timeout=AUTH_TIMEOUT_SECONDS)
    msg = json.loads(raw)
    if not isinstance(msg, dict) or msg.get("type") != "auth" or not isinstance(msg.get("token"), str):
        raise ValueError("expected an auth message")
    token = msg["token"]
    async with AsyncSessionLocal() as db:
        user = await user_from_token(db, token)
    return user, float(decode_token(token)["exp"])


@router.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await websocket.accept()
    try:
        user, expires_at = await _authenticate(websocket)
    except (TimeoutError, ValueError, HTTPException, WebSocketDisconnect):
        await websocket.close(code=4401)
        return

    client = Client(ws=websocket, role=user.role, expires_at=expires_at)
    manager.add(client)
    try:
        await websocket.send_text(
            json.dumps(
                {
                    "type": "connected",
                    "data": {"role": user.role, "server_time": datetime.now(UTC).isoformat()},
                }
            )
        )
        from .dashboard import compute_stats

        async with AsyncSessionLocal() as db:
            stats = await compute_stats(db)
        await websocket.send_text(
            json.dumps(redact_for(user.role, {"type": "stats_update", "data": stats}), default=str)
        )
        while True:
            await websocket.receive_text()  # ignore client messages; keeps the socket open
    except WebSocketDisconnect:
        pass
    finally:
        manager.remove(client)
