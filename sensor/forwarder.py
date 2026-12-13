#!/usr/bin/env python3
"""Forward a sensor's JSON log to HoneyDash.

Runs on the sensor host, tails a JSON-lines log and POSTs batches to
/api/ingest/batch with the X-Sensor-Key header. Standard library only, so it
runs on a minimal VM without pip. Two log formats are understood:

* ``cowrie`` (default): a Cowrie honeypot's cowrie.json
* ``opencanary``: an OpenCanary decoy's log file

    export HONEYDASH_URL=https://honeydash.example.org
    export SENSOR_API_KEY_FILE=/etc/honeydash/sensor.key   # or SENSOR_API_KEY
    export LOG_FORMAT=cowrie                               # or opencanary
    export LOG_PATH=/home/cowrie/cowrie/var/log/cowrie/cowrie.json
    export SENSOR_NAME=cowrie-vps-01                       # decoys: decoy-<name>
    python3 forwarder.py

With a registered sensor's own key, HoneyDash takes the sensor's name and
zone from the key, and the forwarder also sends a heartbeat every
HEARTBEAT_SECONDS (default 60, 0 to disable) while the log file exists, so a
quiet sensor is not mistaken for a dead one.

Delivery is at-least-once: the read position is saved only after a batch is
accepted, and the server de-duplicates replays, so restarts and network
outages lose nothing and double-count nothing.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

log = logging.getLogger("honeydash-forwarder")

VERSION = "2"
BATCH_MAX = 200  # server accepts up to 500
READ_CHUNK = 256 * 1024
FORMATS = ("cowrie", "opencanary")


def env(name: str, default: str | None = None) -> str:
    value = os.environ.get(name, default)
    if value is None or value == "":
        sys.exit(f"{name} is required")
    return value


def load_key() -> str:
    path = os.environ.get("SENSOR_API_KEY_FILE")
    key = Path(path).read_text().strip() if path else os.environ.get("SENSOR_API_KEY", "")
    if len(key) < 24:
        sys.exit("SENSOR_API_KEY (or SENSOR_API_KEY_FILE) must hold the dashboard's sensor key")
    return key


def cowrie_event(record: dict, sensor: str) -> dict | None:
    if not str(record.get("eventid", "")).startswith("cowrie."):
        return None
    record["sensor"] = sensor
    return record


def opencanary_event(record: dict, sensor: str) -> dict | None:
    """OpenCanary log record -> HoneyDash ingest event (None for service chatter).

    HoneyDash interprets the ``logtype`` and ``logdata``; the forwarder only
    wraps the record so it passes the ingest schema.
    """
    try:
        logtype = int(record.get("logtype"))
    except (TypeError, ValueError):
        return None
    src = record.get("src_host")
    if logtype < 2000 or not isinstance(src, str) or not src:
        return None  # start-up/heartbeat messages carry no attacker
    event = {
        "eventid": f"opencanary.{logtype}",
        "src_ip": src,
        "sensor": sensor,
        "logtype": logtype,
        "logdata": record.get("logdata") if isinstance(record.get("logdata"), dict) else {},
        "dst_host": record.get("dst_host"),
        "node_id": record.get("node_id"),
    }
    utc = record.get("utc_time")
    if isinstance(utc, str) and utc:
        event["timestamp"] = utc.replace(" ", "T", 1) + "Z"  # OpenCanary writes naive UTC
    for key in ("src_port", "dst_port"):
        port = record.get(key)
        if isinstance(port, int) and 0 <= port <= 65535:  # port scans report -1
            event[key] = port
    return event


CONVERTERS = {"cowrie": cowrie_event, "opencanary": opencanary_event}


class Forwarder:
    def __init__(self) -> None:
        url = env("HONEYDASH_URL").rstrip("/")
        if not url.startswith("https://") and os.environ.get("ALLOW_HTTP") != "1":
            sys.exit("HONEYDASH_URL must use https:// (set ALLOW_HTTP=1 only for a local test)")
        self.url = url + "/api/ingest/batch"
        self.heartbeat_url = url + "/api/ingest/heartbeat"
        self.heartbeat_every = float(os.environ.get("HEARTBEAT_SECONDS", "60") or 0)
        self.last_heartbeat = 0.0
        self.key = load_key()
        self.format = os.environ.get("LOG_FORMAT", "cowrie").strip().lower()
        if self.format not in FORMATS:
            sys.exit(f"LOG_FORMAT must be one of: {', '.join(FORMATS)}")
        self.convert = CONVERTERS[self.format]
        self.sensor = env("SENSOR_NAME", "remote-cowrie" if self.format == "cowrie" else None)
        self.log_path = Path(env("LOG_PATH", os.environ.get("COWRIE_LOG_PATH")))
        self.state_path = Path(os.environ.get("STATE_FILE", "forwarder.state.json"))
        self.from_start = os.environ.get("FORWARD_EXISTING") == "1"
        self.fh = None
        self.file_id = ""
        self.pos = 0
        self.buffer = b""

    # ── position ────────────────────────────────────────────────────────────
    def load_state(self) -> tuple[str, int]:
        try:
            data = json.loads(self.state_path.read_text())
            return data.get("file_id", ""), int(data.get("pos", 0))
        except (OSError, ValueError):
            return "", 0

    def save_state(self) -> None:
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps({"file_id": self.file_id, "pos": self.pos}))
        tmp.replace(self.state_path)

    @staticmethod
    def identity(st: os.stat_result) -> str:
        return f"{st.st_dev}:{st.st_ino}"

    def open_log(self) -> bool:
        try:
            fh = open(self.log_path, "rb")  # noqa: SIM115 - kept open while tailing
        except FileNotFoundError:
            return False
        st = os.fstat(fh.fileno())
        saved_id, saved_pos = self.load_state()
        fid = self.identity(st)
        if saved_id == fid and saved_pos <= st.st_size:
            pos = saved_pos
        elif saved_id or self.from_start:
            pos = 0  # rotated since last run, or asked to send history
        else:
            pos = st.st_size  # first run: only new events
        fh.seek(pos)
        self.fh, self.file_id, self.pos, self.buffer = fh, fid, pos, b""
        log.info("Tailing %s from byte %d", self.log_path, pos)
        return True

    def rotated(self) -> bool:
        try:
            st = self.log_path.stat()
        except FileNotFoundError:
            return False
        return self.identity(st) != self.file_id or st.st_size < self.pos

    # ── reading and sending ─────────────────────────────────────────────────
    def read_batch(self) -> tuple[list[dict], int]:
        """Complete JSON lines from the current position; returns events and the new offset."""
        events: list[dict] = []
        pos = self.pos
        while len(events) < BATCH_MAX:
            if b"\n" not in self.buffer:
                chunk = self.fh.read(READ_CHUNK)
                if not chunk:
                    break
                self.buffer += chunk
                continue
            line, _, self.buffer = self.buffer.partition(b"\n")
            pos += len(line) + 1
            try:
                record = json.loads(line)
            except ValueError:
                continue
            event = self.convert(record, self.sensor) if isinstance(record, dict) else None
            if event is not None:
                events.append(event)
        return events, pos

    def send(self, events: list[dict]) -> bool:
        body = json.dumps(events).encode()
        req = urllib.request.Request(  # noqa: S310 - scheme validated in __init__
            self.url,
            data=body,
            method="POST",
            headers={"Content-Type": "application/json", "X-Sensor-Key": self.key},
        )
        try:
            # The scheme is restricted to https (or http with ALLOW_HTTP) in __init__.
            with urllib.request.urlopen(req, timeout=20) as resp:  # noqa: S310
                result = json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            if exc.code in (401, 403, 503):
                log.error(
                    "Rejected by HoneyDash (%s): check the sensor's key (revoked or replaced?)", exc.code
                )
            else:
                log.warning("HoneyDash returned HTTP %s", exc.code)
            return False
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            log.warning("Cannot reach HoneyDash: %s", exc)
            return False
        if result.get("rejected"):
            log.warning("%s event(s) rejected: %s", result["rejected"], result.get("errors", [])[:3])
        return True

    def maybe_heartbeat(self) -> None:
        """Tell HoneyDash this sensor is alive, at most every HEARTBEAT_SECONDS.

        Only while the log file exists: a missing log means the sensor is
        broken, and the resulting silence is what should raise the alarm.
        """
        if self.heartbeat_every <= 0 or time.monotonic() - self.last_heartbeat < self.heartbeat_every:
            return
        self.last_heartbeat = time.monotonic()
        if not self.log_path.exists():
            return
        body = json.dumps({"forwarder": VERSION, "log_format": self.format}).encode()
        req = urllib.request.Request(  # noqa: S310 - scheme validated in __init__
            self.heartbeat_url,
            data=body,
            method="POST",
            headers={"Content-Type": "application/json", "X-Sensor-Key": self.key},
        )
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310
                result = json.loads(resp.read() or b"{}")
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                log.info("This HoneyDash does not accept heartbeats; not sending them")
                self.heartbeat_every = 0
            else:
                log.warning("Heartbeat refused (HTTP %s)", exc.code)
            return
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            log.warning("Heartbeat failed: %s", exc)
            return
        if not result.get("recorded"):
            log.info(
                "Heartbeats are ignored with the shared key (%s); not sending them", result.get("reason")
            )
            self.heartbeat_every = 0

    def run(self) -> None:
        backoff = 2.0
        while True:
            self.maybe_heartbeat()
            if self.fh is None and not self.open_log():
                time.sleep(5)
                continue
            events, new_pos = self.read_batch()
            if events:
                if not self.send(events):
                    # Rewind so the same lines are re-read and resent.
                    self.fh.seek(self.pos)
                    self.buffer = b""
                    time.sleep(backoff)
                    backoff = min(backoff * 2, 300)
                    continue
                backoff = 2.0
                log.info("Forwarded %d event(s)", len(events))
            if new_pos != self.pos:
                self.pos = new_pos
                self.save_state()
            if not events:
                if self.rotated():
                    log.info("Log rotated or truncated; reopening")
                    self.drain_and_reopen()
                else:
                    time.sleep(1)

    def drain_and_reopen(self) -> None:
        # Anything written to the old file after our last read is sent first.
        events, new_pos = self.read_batch()
        while events:
            if not self.send(events):
                time.sleep(5)
                self.fh.seek(self.pos)
                self.buffer = b""
            else:
                self.pos = new_pos
            events, new_pos = self.read_batch()
        self.fh.close()
        self.fh = None
        self.file_id = ""
        self.state_path.unlink(missing_ok=True)
        self.from_start = True  # the new file starts after rotation: send all of it


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    with contextlib.suppress(KeyboardInterrupt):
        Forwarder().run()


if __name__ == "__main__":
    main()
