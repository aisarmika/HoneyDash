"""Import a Cowrie JSON log file (admin only).

Lines go through the normal pipeline with live=False: rules still create
alerts, but no notifications or live-feed pushes are sent for historical data.
Re-importing the same file is a no-op (events are de-duplicated).
"""

from __future__ import annotations

from fastapi import APIRouter, File, HTTPException, UploadFile

from ..config import settings
from ..services.normalizer import from_cowrie_line
from ..services.pipeline import store_event

router = APIRouter()  # mounted with require_admin in main.py

ALLOWED_EXTENSIONS = {".json", ".log", ".txt"}
MAX_BYTES = 50 * 1024 * 1024


@router.post("/logs")
async def upload_logs(file: UploadFile = File(...)):
    name = file.filename or ""
    ext = ("." + name.rsplit(".", 1)[-1].lower()) if "." in name else ""
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(400, "Unsupported file type. Accepted: .json, .log, .txt")

    content = await file.read(MAX_BYTES + 1)
    if len(content) > MAX_BYTES:
        raise HTTPException(413, "File too large (max 50 MB)")

    lines = content.decode("utf-8", errors="replace").splitlines()
    stored = duplicates = skipped = 0
    for line in lines:
        ev = from_cowrie_line(line, settings.cowrie_sensor_name)
        if ev is None:
            skipped += 1
            continue
        result = await store_event(ev, live=False)
        if result.event_db_id is not None:
            stored += 1
        elif ev.stored:
            duplicates += 1
    return {
        "filename": name[:255],
        "total_lines": len(lines),
        "stored": stored,
        "duplicates": duplicates,
        "skipped": skipped,
        "message": f"Imported {stored} new events ({duplicates} already present, {skipped} lines ignored)",
    }
