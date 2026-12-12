"""Tail Cowrie's JSON log (cowrie.json) and feed it through the pipeline.

* Position (device:inode + byte offset) is stored in ``collector_state`` so a
  restart resumes where it stopped instead of skipping or replaying.
* The first time a file is seen, history is skipped unless
  LOG_CATCHUP_ON_START=true.
* Rotation: when the path points at a new inode, the old handle is drained to
  EOF first, then the new file is read from the start. Truncation resets to 0.
* Lines are processed only once complete (ending in a newline).
"""

from __future__ import annotations

import asyncio
import logging
import os
from typing import BinaryIO

from ..config import settings
from . import collector_state
from .normalizer import from_cowrie_line, utcnow
from .pipeline import store_event

logger = logging.getLogger(__name__)

STATE_NAME = "cowrie"
CHUNK_BYTES = 256 * 1024
IDLE_SECONDS = 1.0


def _file_id(st: os.stat_result) -> str:
    return f"{st.st_dev}:{st.st_ino}"


class CowrieTailer:
    def __init__(self, path: str, sensor: str, catchup: bool = False):
        self.path = path
        self.sensor = sensor
        self.catchup = catchup
        self.fh: BinaryIO | None = None
        self.file_id: str | None = None
        self.position = 0
        self.buffer = b""

    async def open_current(self, saved_id: str | None, saved_pos: int, first_run: bool) -> bool:
        try:
            fh = await asyncio.to_thread(open, self.path, "rb")  # kept open while tailing
        except FileNotFoundError:
            return False
        st = os.fstat(fh.fileno())
        file_id = _file_id(st)
        if file_id == saved_id and saved_pos <= st.st_size:
            pos = saved_pos
        elif first_run and not self.catchup:
            pos = st.st_size  # never seen any file: skip existing history
        else:
            pos = 0  # rotated (or catch-up requested): read the new file fully
        fh.seek(pos)
        self.fh, self.file_id, self.position, self.buffer = fh, file_id, pos, b""
        logger.info("Tailing %s from byte %d", self.path, pos)
        return True

    async def read_available(self) -> int:
        """Read and process everything currently in the open file. Returns lines handled."""
        assert self.fh is not None
        handled = 0
        while True:
            chunk = await asyncio.to_thread(self.fh.read, CHUNK_BYTES)
            if not chunk:
                return handled
            data = self.buffer + chunk
            *lines, self.buffer = data.split(b"\n")
            for raw in lines:
                self.position += len(raw) + 1
                await self._handle(raw)
                handled += 1

    async def _handle(self, raw: bytes) -> None:
        line = raw.decode("utf-8", errors="replace")
        try:
            ev = from_cowrie_line(line, self.sensor)
            if ev is not None:
                await store_event(ev)
        except Exception:
            logger.exception("Failed to process Cowrie line at byte %d", self.position)

    def rotated_or_truncated(self) -> str | None:
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            return None
        if _file_id(st) != self.file_id:
            return "rotated"
        if st.st_size < self.position:
            return "truncated"
        return None

    def close(self) -> None:
        if self.fh:
            self.fh.close()
        self.fh = None


async def run_tailer(tailer: CowrieTailer, *, stop: asyncio.Event | None = None) -> None:
    state = await collector_state.load(STATE_NAME)
    first_run = state is None
    saved_id = state.file_id if state else None
    saved_pos = state.position if state else 0

    while stop is None or not stop.is_set():
        if tailer.fh is None:
            if not await tailer.open_current(saved_id, saved_pos, first_run):
                await asyncio.sleep(5)
                continue
            first_run = False
            await collector_state.save(STATE_NAME, file_id=tailer.file_id, position=tailer.position)

        handled = await tailer.read_available()
        change = tailer.rotated_or_truncated()
        if change == "rotated":
            handled += await tailer.read_available()  # drain the old file
            logger.info("Cowrie log rotated; switching to the new file")
            tailer.close()
            saved_id, saved_pos = None, 0
        elif change == "truncated":
            logger.info("Cowrie log truncated; restarting from the beginning")
            tailer.fh.seek(0)
            tailer.position, tailer.buffer = 0, b""

        if handled:
            await collector_state.save(
                STATE_NAME,
                file_id=tailer.file_id,
                position=tailer.position,
                processed_delta=handled,
                last_event_at=utcnow(),
            )
        elif tailer.fh is not None:
            await asyncio.sleep(IDLE_SECONDS)


async def start_cowrie_collector() -> None:
    path = settings.cowrie_log_path
    if not path:
        logger.info("COWRIE_LOG_PATH not set; Cowrie collector disabled")
        return
    logger.info("Cowrie collector watching %s", path)
    tailer = CowrieTailer(path, settings.cowrie_sensor_name, settings.log_catchup_on_start)
    while True:
        try:
            await run_tailer(tailer)
        except asyncio.CancelledError:
            tailer.close()
            raise
        except Exception:
            logger.exception("Cowrie collector crashed; restarting in 5s")
            tailer.close()
            await asyncio.sleep(5)
