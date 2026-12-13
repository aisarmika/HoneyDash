"""Turn raw honeypot records into one ``NormalizedEvent`` shape.

Every source goes through this module:

* Cowrie JSON log lines           -> ``from_cowrie_line``
* Dionaea logsql rows             -> ``from_dionaea_connection`` / ``_login`` / ``_download``
* Remote sensors (``/api/ingest``) -> ``from_ingest``
  (including OpenCanary decoys, sent as ``opencanary.<logtype>`` by the forwarder)

Event ids are namespaced by family (``cowrie.*``, ``dionaea.*``, ``web.*``,
``opencanary.*``).
The ``web.*`` family is meant for a web-application honeypot posting to the
ingest API; unknown families are accepted from authenticated sensors and
classified from the fields they carry.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

SEVERITIES = ("low", "medium", "high")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Session counters an event can bump.
LOGIN_FAILED = "login_failed"
LOGIN_SUCCESS = "login_success"
COMMAND = "command"
DOWNLOAD = "download"
CLOSE = "close"

MAX_RAW_BYTES = 64 * 1024
_LIMITS = {"username": 256, "password": 256, "command": 4096, "url": 2048, "outfile": 512}

DANGEROUS_CMDS = re.compile(
    r"\b(wget|curl|tftp|chmod|bash|/bin/sh|python3?|perl|ruby|php|nc|netcat|base64|"
    r"crontab|useradd|passwd|iptables|rm\s+-rf)\b",
    re.IGNORECASE,
)
_SESSION_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_SENSOR_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
_HEX64 = re.compile(r"^[0-9a-fA-F]{64}$")
_HEX32 = re.compile(r"^[0-9a-fA-F]{32}$")
_LABEL_RE = re.compile(r"[^A-Za-z0-9 ./()&+-]")


@dataclass(frozen=True)
class EventSpec:
    attack_type: str | None
    severity: str
    counter: str | None = None


# Known event ids. Cowrie ids are Cowrie's own; web.* is HoneyDash's
# contract for HTTP/web honeypots (see docs/ingest-api.md).
EVENT_SPECS: dict[str, EventSpec] = {
    "cowrie.session.connect": EventSpec("SSH Connect", "low"),
    "cowrie.login.failed": EventSpec("SSH Brute Force", "low", LOGIN_FAILED),
    "cowrie.login.success": EventSpec("SSH Login", "high", LOGIN_SUCCESS),
    "cowrie.command.input": EventSpec("Command Execution", "medium", COMMAND),
    "cowrie.command.failed": EventSpec("Command Execution", "medium", COMMAND),
    "cowrie.session.file_download": EventSpec("Malware Download", "high", DOWNLOAD),
    "cowrie.session.file_upload": EventSpec("Malware Upload", "high", DOWNLOAD),
    "cowrie.direct-tcpip.request": EventSpec("SSH Tunnel Request", "medium"),
    "cowrie.session.closed": EventSpec(None, "low", CLOSE),
    "web.request": EventSpec("Web Probe", "low"),
    "web.login.failed": EventSpec("Web Brute Force", "low", LOGIN_FAILED),
    "web.login.success": EventSpec("Web Login", "high", LOGIN_SUCCESS),
    "web.form.submit": EventSpec("Web Form Submission", "medium"),
    "web.exploit": EventSpec("Web Exploit Attempt", "high"),
    "web.upload": EventSpec("Malware Upload", "high", DOWNLOAD),
    "web.command": EventSpec("Command Execution", "high", COMMAND),
}

# Dionaea protocol names (connection_protocol / port) -> HoneyDash protocol.
DIONAEA_PROTOCOLS = {
    "smbd": "smb",
    "epmapper": "smb",
    "httpd": "http",
    "mysqld": "mysql",
    "mssqld": "mssql",
    "ftpd": "ftp",
    "tftpd": "tftp",
    "telnetd": "telnet",
    "sipd": "sip",
    "sipsession": "sip",
    "pptpd": "pptp",
    "pptp": "pptp",
    "memcached": "memcached",
    "mqttd": "mqtt",
    "upnpd": "upnp",
    "nfsd": "nfs",
}
PORT_PROTOCOLS = {
    21: "ftp",
    23: "telnet",
    42: "wins",
    69: "tftp",
    80: "http",
    443: "https",
    445: "smb",
    135: "smb",
    1433: "mssql",
    1723: "pptp",
    1883: "mqtt",
    3306: "mysql",
    5060: "sip",
    5061: "sip",
    8080: "http",
    8443: "https",
    11211: "memcached",
}
PROTOCOL_LABELS = {
    "ftp": "FTP",
    "tftp": "TFTP",
    "telnet": "Telnet",
    "http": "HTTP",
    "https": "HTTPS",
    "smb": "SMB",
    "mssql": "MSSQL",
    "mysql": "MySQL",
    "sip": "SIP",
    "pptp": "PPTP",
    "memcached": "Memcached",
    "mqtt": "MQTT",
    "upnp": "UPnP",
    "nfs": "NFS",
    "wins": "WINS",
    "redis": "Redis",
    "mongodb": "MongoDB",
    "git": "Git",
}
# Connection-only severity per protocol (exploit-prone services rank higher).
_PROBE_SEVERITY = {"smb": "medium", "mssql": "medium"}

# When a session sees several kinds of activity, the most significant label wins.
_ATTACK_PRIORITY = {
    "Malware Download": 6,
    "Malware Upload": 6,
    "Command Execution": 5,
    "Web Exploit Attempt": 5,
    "LLMNR Poisoning": 5,
    "SMB File Access": 4,
    "Git Repository Access": 4,
    "Redis Command": 4,
    "SSH Login": 4,
    "Web Login": 4,
    "Malware Download Attempt": 3,
    "SSH Tunnel Request": 3,
    "Web Form Submission": 3,
}


def attack_priority(label: str | None) -> int:
    if not label:
        return 0
    if label in _ATTACK_PRIORITY:
        return _ATTACK_PRIORITY[label]
    if label.endswith("Brute Force"):
        return 2
    return 1


def max_severity(a: str | None, b: str | None) -> str:
    a = a if a in SEVERITY_RANK else "low"
    b = b if b in SEVERITY_RANK else "low"
    return a if SEVERITY_RANK[a] >= SEVERITY_RANK[b] else b


@dataclass
class NormalizedEvent:
    event_id: str
    timestamp: datetime  # naive UTC
    src_ip: str
    session_id: str
    sensor: str
    protocol: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    username: str | None = None
    password: str | None = None
    command: str | None = None
    url: str | None = None
    outfile: str | None = None
    sha256: str | None = None
    md5: str | None = None
    file_size: int | None = None
    duration: float | None = None
    attack_type: str | None = None
    severity: str = "low"
    counter: str | None = None
    raw_json: str = "{}"
    zone: str | None = None  # a registered sensor's zone, else INTERNAL_SENSORS (pipeline)
    extra: dict[str, Any] = field(default_factory=dict)

    @property
    def stored(self) -> bool:
        """``session.closed`` only updates the session; it is not an event row."""
        return self.counter != CLOSE


# ── helpers ─────────────────────────────────────────────────────────────────


def utcnow() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


def parse_timestamp(value: Any) -> datetime:
    """ISO-8601 / unix seconds -> naive UTC. Missing, invalid or far-future -> now."""
    now = utcnow()
    dt: datetime | None = None
    if isinstance(value, int | float) and not isinstance(value, bool):
        try:
            dt = datetime.fromtimestamp(float(value), tz=UTC).replace(tzinfo=None)
        except (OverflowError, OSError, ValueError):
            dt = None
    elif isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value.strip().replace("Z", "+00:00"))
            if parsed.tzinfo is not None:
                parsed = parsed.astimezone(UTC).replace(tzinfo=None)
            dt = parsed
        except ValueError:
            dt = None
    if dt is None or dt > now + timedelta(minutes=5):
        return now
    return dt


def normalize_ip(value: Any) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


def is_public_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _int(value: Any, lo: int = 0, hi: int = 65535) -> int | None:
    try:
        n = int(value)
    except (TypeError, ValueError):
        return None
    return n if lo <= n <= hi else None


def _float(value: Any) -> float | None:
    try:
        f = float(value)
    except (TypeError, ValueError):
        return None
    return f if f >= 0 else None


def _text(value: Any, kind: str) -> str | None:
    if value is None:
        return None
    text = value if isinstance(value, str) else json.dumps(value)
    text = text.replace("\x00", "")
    return text[: _LIMITS[kind]] if text else None


def _hash(value: Any, pattern: re.Pattern[str]) -> str | None:
    if isinstance(value, str) and pattern.match(value):
        return value.lower()
    return None


def clean_label(value: Any) -> str | None:
    """Sanitise a free-text attack label coming from a remote sensor."""
    if not isinstance(value, str):
        return None
    label = _LABEL_RE.sub("", value).strip()[:64]
    return label or None


def clean_sensor(value: Any, default: str) -> str:
    if isinstance(value, str) and _SENSOR_RE.match(value):
        return value
    return default


def _raw(data: Any) -> str:
    raw = data if isinstance(data, str) else json.dumps(data, default=str)
    return raw[:MAX_RAW_BYTES]


def derived_session_id(sensor: str, src_ip: str, ts: datetime, bucket_minutes: int = 30) -> str:
    """Group sessionless events (e.g. web requests) per source and time bucket.

    The IP is hashed so session ids never reveal it.
    """
    bucket = int(ts.replace(tzinfo=UTC).timestamp()) // (bucket_minutes * 60)
    digest = hashlib.sha256(f"{sensor}|{src_ip}|{bucket}".encode()).hexdigest()[:16]
    return f"{sensor}-{digest}"


def _severity_for(spec: EventSpec | None, counter: str | None, command: str | None) -> str:
    if counter == COMMAND and command and DANGEROUS_CMDS.search(command):
        return "high"
    return spec.severity if spec else "low"


# ── Cowrie ──────────────────────────────────────────────────────────────────


def from_cowrie(data: dict[str, Any], default_sensor: str, raw_line: str | None = None):
    """Cowrie log record -> NormalizedEvent, or None for ids we don't track."""
    eid = data.get("eventid")
    spec = EVENT_SPECS.get(eid) if isinstance(eid, str) else None
    if spec is None or not eid.startswith("cowrie."):
        return None
    src_ip = normalize_ip(data.get("src_ip"))
    if not src_ip:
        return None
    ts = parse_timestamp(data.get("timestamp"))
    sensor = clean_sensor(data.get("sensor"), default_sensor)
    session = data.get("session")
    session_id = (
        session
        if isinstance(session, str) and _SESSION_RE.match(session)
        else derived_session_id(sensor, src_ip, ts)
    )
    command = _text(data.get("input"), "command")
    protocol = data.get("protocol") if data.get("protocol") in ("ssh", "telnet") else None
    return NormalizedEvent(
        event_id=eid,
        timestamp=ts,
        src_ip=src_ip,
        session_id=session_id,
        sensor=sensor,
        protocol=protocol,
        src_port=_int(data.get("src_port")),
        dst_port=_int(data.get("dst_port")),
        username=_text(data.get("username"), "username"),
        password=_text(data.get("password"), "password"),
        command=command,
        url=_text(data.get("url"), "url"),
        outfile=_text(data.get("outfile") or data.get("filename"), "outfile"),
        sha256=_hash(data.get("shasum"), _HEX64),
        file_size=_int(data.get("size") or data.get("filesize"), 0, 2**62),
        duration=_float(data.get("duration")),
        attack_type=spec.attack_type,
        severity=_severity_for(spec, spec.counter, command),
        counter=spec.counter,
        raw_json=_raw(raw_line if raw_line is not None else data),
    )


def from_cowrie_line(line: str, default_sensor: str) -> NormalizedEvent | None:
    line = line.strip()
    if not line:
        return None
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    return from_cowrie(data, default_sensor, raw_line=line)


# ── Dionaea (logsql) ────────────────────────────────────────────────────────


def dionaea_protocol(connection_protocol: str | None, local_port: int | None) -> str:
    if connection_protocol:
        mapped = DIONAEA_PROTOCOLS.get(connection_protocol.lower().strip())
        if mapped:
            return mapped
    if local_port in PORT_PROTOCOLS:
        return PORT_PROTOCOLS[local_port]
    return "unknown"


def _proto_label(proto: str) -> str:
    return PROTOCOL_LABELS.get(proto, proto.upper() if proto != "unknown" else "Unknown")


def dionaea_session_id(connection_id: int, connection_ts: datetime) -> str:
    # Include the timestamp: Dionaea restarts its ids if its SQLite file is recreated.
    epoch = int(connection_ts.replace(tzinfo=UTC).timestamp())
    return f"dionaea-{connection_id}-{epoch}"


def _dionaea_base(row: dict[str, Any], sensor: str) -> dict[str, Any] | None:
    src_ip = normalize_ip(row.get("remote_host"))
    if not src_ip:
        return None
    ts = parse_timestamp(row.get("connection_timestamp"))
    proto = dionaea_protocol(row.get("connection_protocol"), _int(row.get("local_port")))
    return {
        "timestamp": ts,
        "src_ip": src_ip,
        "session_id": dionaea_session_id(int(row["connection"]), ts),
        "sensor": sensor,
        "protocol": proto,
        "src_port": _int(row.get("remote_port")),
        "dst_port": _int(row.get("local_port")),
    }


def from_dionaea_connection(row: dict[str, Any], sensor: str) -> NormalizedEvent | None:
    base = _dionaea_base(row, sensor)
    if base is None:
        return None
    proto = base["protocol"]
    return NormalizedEvent(
        event_id=f"dionaea.connection.{proto}",
        attack_type=f"{_proto_label(proto)} Probe",
        severity=_PROBE_SEVERITY.get(proto, "low"),
        raw_json=_raw(row),
        **base,
    )


def from_dionaea_login(
    row: dict[str, Any], login: dict[str, Any], index: int, sensor: str
) -> NormalizedEvent | None:
    base = _dionaea_base(row, sensor)
    if base is None:
        return None
    proto = base["protocol"]
    # logsql has no per-login timestamp; offset by the login's position so
    # several attempts on one connection stay distinct (and idempotent).
    base["timestamp"] = base["timestamp"] + timedelta(milliseconds=index + 1)
    return NormalizedEvent(
        event_id=f"dionaea.login.{proto}",
        username=_text(login.get("login_username"), "username"),
        password=_text(login.get("login_password"), "password"),
        attack_type=f"{_proto_label(proto)} Brute Force",
        severity="medium",
        counter=LOGIN_FAILED,
        raw_json=_raw({**row, **login}),
        **base,
    )


def from_dionaea_download(
    row: dict[str, Any], sensor: str, sha256: str | None = None, file_size: int | None = None
) -> NormalizedEvent | None:
    base = _dionaea_base(row, sensor)
    if base is None:
        return None
    md5 = _hash(row.get("download_md5_hash"), _HEX32)
    base["timestamp"] = base["timestamp"] + timedelta(seconds=1)
    return NormalizedEvent(
        event_id="dionaea.download.complete",
        url=_text(row.get("download_url"), "url"),
        md5=md5,
        sha256=sha256,
        file_size=file_size,
        attack_type="Malware Download",
        severity="high",
        counter=DOWNLOAD,
        raw_json=_raw(row),
        **base,
    )


# Dionaea events as posted by remote sensors / the simulator (already flattened).
_DIONAEA_EVENT_RE = re.compile(r"^dionaea\.(connection|login|download)\.([a-z0-9_]+)(?:\.[a-z]+)?$")


def _from_dionaea_payload(data: dict[str, Any], base: dict[str, Any]) -> NormalizedEvent | None:
    m = _DIONAEA_EVENT_RE.match(base["event_id"])
    if not m:
        return None
    kind, tail = m.groups()
    proto = data.get("protocol") if isinstance(data.get("protocol"), str) else None
    if kind != "download":
        proto = proto or tail
    proto = (proto or dionaea_protocol(None, base["dst_port"])).lower()[:20]
    base["protocol"] = proto
    if kind == "connection":
        base.update(
            event_id=f"dionaea.connection.{proto}",
            attack_type=f"{_proto_label(proto)} Probe",
            severity=_PROBE_SEVERITY.get(proto, "low"),
        )
    elif kind == "login":
        base.update(
            event_id=f"dionaea.login.{proto}",
            attack_type=f"{_proto_label(proto)} Brute Force",
            severity="medium",
            counter=LOGIN_FAILED,
        )
    elif tail == "offer":
        base.update(
            event_id="dionaea.download.offer",
            attack_type="Malware Download Attempt",
            severity="medium",
        )
    else:  # complete / captured
        base.update(
            event_id="dionaea.download.complete",
            attack_type="Malware Download",
            severity="high",
            counter=DOWNLOAD,
        )
    return NormalizedEvent(**base)


# ── OpenCanary (decoys) ─────────────────────────────────────────────────────


@dataclass(frozen=True)
class CanarySpec:
    protocol: str
    action: str
    attack_type: str
    severity: str
    counter: str | None = None


# OpenCanary ``logtype`` codes (opencanary/logger.py, 0.9.x). Labels reuse
# HoneyDash's existing attack types so charts and ATT&CK badges line up.
OPENCANARY_TYPES: dict[int, CanarySpec] = {
    2000: CanarySpec("ftp", "login", "FTP Brute Force", "medium", LOGIN_FAILED),
    3000: CanarySpec("http", "request", "Web Probe", "low"),
    3001: CanarySpec("http", "login", "Web Brute Force", "medium", LOGIN_FAILED),
    3002: CanarySpec("http", "request", "Web Probe", "low"),
    4000: CanarySpec("ssh", "connect", "SSH Connect", "low"),
    4002: CanarySpec("ssh", "login", "SSH Brute Force", "medium", LOGIN_FAILED),
    5000: CanarySpec("smb", "file_open", "SMB File Access", "high"),
    5001: CanarySpec("tcp", "portscan", "Port Scan", "medium"),
    5002: CanarySpec("tcp", "portscan", "Nmap OS Fingerprint Scan", "medium"),
    5003: CanarySpec("tcp", "portscan", "Nmap NULL Scan", "medium"),
    5004: CanarySpec("tcp", "portscan", "Nmap XMAS Scan", "medium"),
    5005: CanarySpec("tcp", "portscan", "Nmap FIN Scan", "medium"),
    6001: CanarySpec("telnet", "login", "Telnet Brute Force", "medium", LOGIN_FAILED),
    6002: CanarySpec("telnet", "connect", "Telnet Probe", "low"),
    7001: CanarySpec("http-proxy", "login", "Proxy Brute Force", "medium", LOGIN_FAILED),
    8001: CanarySpec("mysql", "login", "MySQL Brute Force", "medium", LOGIN_FAILED),
    9001: CanarySpec("mssql", "login", "MSSQL Brute Force", "medium", LOGIN_FAILED),
    9002: CanarySpec("mssql", "login", "MSSQL Brute Force", "medium", LOGIN_FAILED),
    9003: CanarySpec("mysql", "connect", "MySQL Probe", "low"),
    10001: CanarySpec("tftp", "request", "TFTP Probe", "low"),
    11001: CanarySpec("ntp", "monlist", "NTP Monlist Probe", "medium"),
    12001: CanarySpec("vnc", "login", "VNC Brute Force", "medium", LOGIN_FAILED),
    13001: CanarySpec("snmp", "request", "SNMP Probe", "low"),
    14001: CanarySpec("rdp", "connect", "RDP Probe", "low"),
    15001: CanarySpec("sip", "request", "SIP Scanning", "low"),
    16001: CanarySpec("git", "clone", "Git Repository Access", "medium"),
    17001: CanarySpec("redis", "command", "Redis Command", "medium", COMMAND),
    18001: CanarySpec("tcp", "connect", "TCP Probe", "low"),
    18002: CanarySpec("tcp", "connect", "TCP Probe", "low"),
    18003: CanarySpec("tcp", "data", "TCP Probe", "low"),
    18004: CanarySpec("tcp", "data", "TCP Probe", "low"),
    18005: CanarySpec("tcp", "data", "TCP Probe", "low"),
    19001: CanarySpec("llmnr", "poisoning", "LLMNR Poisoning", "high"),
    20001: CanarySpec("mongodb", "login", "MongoDB Brute Force", "medium", LOGIN_FAILED),
}
# Service chatter, not attacker actions: canary start-up/heartbeat messages,
# the SSH version banner (always followed by a login or nothing), the FTP
# "auth started" line (followed by the login) and HTTP skin redirects.
OPENCANARY_IGNORED = frozenset({1000, 1001, 1002, 1003, 1004, 1005, 1006, 2001, 3003, 4001})
_OPENCANARY_EVENT_RE = re.compile(r"^opencanary\.(\d{1,6})$")


# Placeholders OpenCanary writes instead of a value.
_CANARY_PLACEHOLDERS = frozenset({"<not supplied>", "<Password was not in the common list>"})


def _canary_value(value: Any) -> Any:
    return None if value in _CANARY_PLACEHOLDERS else value


def _from_opencanary_payload(data: dict[str, Any], base: dict[str, Any]) -> NormalizedEvent | None:
    m = _OPENCANARY_EVENT_RE.match(base["event_id"])
    if not m:
        return None
    logtype = int(m.group(1))
    if logtype in OPENCANARY_IGNORED:
        return None
    spec = OPENCANARY_TYPES.get(logtype)
    if spec is None:  # a newer OpenCanary module or a user module: keep it, generically
        spec = CanarySpec("tcp", "interaction", "Decoy Interaction", "medium")
    logdata = data.get("logdata") if isinstance(data.get("logdata"), dict) else {}

    protocol, attack_type = spec.protocol, spec.attack_type
    if protocol == "tcp" and spec.action != "portscan" and base["dst_port"] in PORT_PROTOCOLS:
        # A generic TCP banner decoy dressed up as a known service.
        protocol = PORT_PROTOCOLS[base["dst_port"]]
        attack_type = f"{_proto_label(protocol)} Probe"
    elif protocol == "http" and base["dst_port"] == 443:
        protocol = "https"

    username = _canary_value(logdata.get("USERNAME"))
    password = _canary_value(logdata.get("PASSWORD") or logdata.get("VNC Password"))
    password = password or logdata.get("COMMUNITY_STRING")
    if logtype == 8001:
        password = None  # MySQL sends a salted hash, never the password itself
    command = None
    counter = spec.counter
    if counter == COMMAND:
        command = " ".join(str(logdata.get(k) or "") for k in ("CMD", "ARGS")).strip() or None
        if command is None:  # an empty line, e.g. from a scanner's probe
            counter, attack_type = None, f"{_proto_label(protocol)} Probe"
    url = logdata.get("PATH") or logdata.get("REPO")
    if logtype == 14001 and username:  # RDP connection that carried a user name
        counter, attack_type = LOGIN_FAILED, "RDP Brute Force"

    base.update(
        event_id=f"opencanary.{protocol}.{spec.action}",
        protocol=protocol,
        username=_text(username, "username"),
        password=_text(password, "password"),
        command=_text(command, "command"),
        url=_text(url, "url"),
        outfile=_text(logdata.get("FILENAME"), "outfile"),
        attack_type=attack_type,
        severity=spec.severity,
        counter=counter,
    )
    return NormalizedEvent(**base)


# ── Remote ingest (/api/ingest) ─────────────────────────────────────────────


def from_ingest(data: dict[str, Any], default_sensor: str = "remote") -> NormalizedEvent | None:
    """Payload from an authenticated remote sensor (already schema-validated)."""
    eid = data.get("eventid")
    if not isinstance(eid, str):
        return None
    if eid.startswith("cowrie."):
        return from_cowrie(data, default_sensor)

    src_ip = normalize_ip(data.get("src_ip"))
    if not src_ip:
        return None
    ts = parse_timestamp(data.get("timestamp"))
    sensor = clean_sensor(data.get("sensor"), default_sensor)
    session = data.get("session") or data.get("session_id")
    session_id = (
        session
        if isinstance(session, str) and _SESSION_RE.match(session)
        else derived_session_id(sensor, src_ip, ts)
    )
    command = _text(data.get("input") or data.get("command"), "command")
    url = _text(data.get("url") or data.get("download_url"), "url")
    username = _text(data.get("username"), "username")
    password = _text(data.get("password"), "password")
    protocol = data.get("protocol") if isinstance(data.get("protocol"), str) else None

    base: dict[str, Any] = {
        "event_id": eid,
        "timestamp": ts,
        "src_ip": src_ip,
        "session_id": session_id,
        "sensor": sensor,
        "protocol": protocol.lower()[:20] if protocol else None,
        "src_port": _int(data.get("src_port")),
        "dst_port": _int(data.get("dst_port")),
        "username": username,
        "password": password,
        "command": command,
        "url": url,
        "outfile": _text(data.get("outfile"), "outfile"),
        "sha256": _hash(data.get("shasum") or data.get("sha256"), _HEX64),
        "md5": _hash(data.get("md5") or data.get("download_md5"), _HEX32),
        "file_size": _int(data.get("size"), 0, 2**62),
        "duration": _float(data.get("duration")),
        "raw_json": _raw(data),
    }

    if eid.startswith("dionaea."):
        return _from_dionaea_payload(data, base)
    if eid.startswith("opencanary."):
        return _from_opencanary_payload(data, base)

    spec = EVENT_SPECS.get(eid)
    if spec is not None:
        counter = spec.counter
        attack_type = spec.attack_type
        severity = _severity_for(spec, counter, command)
        if eid.startswith("web.") and not base["protocol"]:
            base["protocol"] = "https" if base["dst_port"] == 443 else "http"
    else:
        # Unknown family from an authenticated sensor: classify from fields.
        if data.get("success") is True and (username or password):
            counter = LOGIN_SUCCESS
        elif username or password:
            counter = LOGIN_FAILED
        elif command:
            counter = COMMAND
        elif base["sha256"] or base["md5"]:
            counter = DOWNLOAD
        else:
            counter = None
        attack_type = clean_label(data.get("attack_type")) or clean_label(
            eid.replace(".", " ").replace("_", " ").title()
        )
        inferred = {
            LOGIN_SUCCESS: "high",
            COMMAND: "high",
            DOWNLOAD: "high",
            LOGIN_FAILED: "medium",
        }.get(counter or "", "low")
        severity = inferred

    explicit = data.get("severity")
    if isinstance(explicit, str) and explicit.lower() in SEVERITY_RANK:
        severity = explicit.lower()

    return NormalizedEvent(attack_type=attack_type, severity=severity, counter=counter, **base)
