"""SQLAlchemy models. The schema itself is managed by Alembic (backend/migrations).

All timestamps are stored as naive UTC.
"""

from sqlalchemy import (
    BigInteger,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.orm import relationship

from .database import Base

# Naive UTC, matching what the application writes (datetime.utcnow-style values).
UTC_NOW = text("timezone('utc', now())")


class IPEnrichment(Base):
    __tablename__ = "ip_enrichments"

    id = Column(Integer, primary_key=True, autoincrement=True)
    ip_address = Column(String, unique=True, nullable=False, index=True)

    # GeoIP (MaxMind GeoLite2 City + ASN)
    country = Column(String, nullable=True)
    country_code = Column(String(2), nullable=True)
    city = Column(String, nullable=True)
    region = Column(String, nullable=True)
    latitude = Column(Float, nullable=True)
    longitude = Column(Float, nullable=True)
    asn = Column(Integer, nullable=True)
    isp = Column(String, nullable=True)  # autonomous system organisation
    geo_source = Column(String(20), nullable=True)  # maxmind | demo

    # VirusTotal (IP report)
    vt_malicious = Column(Integer, nullable=True)
    vt_suspicious = Column(Integer, nullable=True)
    vt_harmless = Column(Integer, nullable=True)
    vt_total = Column(Integer, nullable=True)
    vt_reputation = Column(Integer, nullable=True)
    vt_checked_at = Column(DateTime, nullable=True)

    # pending | complete | not_found | private | unavailable
    enrichment_status = Column(String(20), nullable=False, default="pending")
    enriched_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, server_default=UTC_NOW)
    updated_at = Column(DateTime, server_default=UTC_NOW, onupdate=UTC_NOW)


class Session(Base):
    __tablename__ = "sessions"

    id = Column(Integer, primary_key=True, autoincrement=True)
    session_id = Column(String, unique=True, nullable=False, index=True)
    src_ip = Column(String, nullable=False, index=True)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, nullable=True)
    start_time = Column(DateTime, nullable=False, index=True)
    end_time = Column(DateTime, nullable=True)
    duration_secs = Column(Float, nullable=True)
    sensor = Column(String, nullable=True)
    protocol = Column(String(20), nullable=True)  # ssh|telnet|http|smb|ftp|mysql|mssql|sip|...
    login_attempts = Column(Integer, nullable=False, default=0, server_default="0")
    login_success = Column(Boolean, nullable=False, default=False, server_default="false")
    commands_run = Column(Integer, nullable=False, default=0, server_default="0")
    files_downloaded = Column(Integer, nullable=False, default=0, server_default="0")
    severity = Column(String(10), nullable=False, default="low", server_default="low")
    attack_type = Column(String, nullable=True)
    is_anomaly = Column(Boolean, nullable=False, default=False, server_default="false")
    anomaly_score = Column(Float, nullable=True)
    zone = Column(String(10), nullable=False, default="external", server_default="external")
    created_at = Column(DateTime, server_default=UTC_NOW)
    updated_at = Column(DateTime, server_default=UTC_NOW, onupdate=UTC_NOW)

    __table_args__ = (
        Index("ix_sessions_sensor_start", "sensor", "start_time"),
        Index("ix_sessions_anomaly", "sensor", postgresql_where=text("is_anomaly")),
        Index("ix_sessions_active", "sensor", postgresql_where=text("end_time IS NULL")),
    )

    events = relationship("Event", back_populates="session", passive_deletes=True)


class Event(Base):
    __tablename__ = "events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    event_id = Column(String, nullable=False)
    session_id = Column(
        String,
        ForeignKey("sessions.session_id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    src_ip = Column(String, nullable=False, index=True)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, nullable=True)
    timestamp = Column(DateTime, nullable=False, index=True)
    sensor = Column(String, nullable=True)
    protocol = Column(String(20), nullable=True)
    username = Column(String, nullable=True)
    password = Column(String, nullable=True)
    command_input = Column(String, nullable=True)
    download_url = Column(String, nullable=True)
    download_path = Column(String, nullable=True)
    duration = Column(Float, nullable=True)
    raw_json = Column(Text, nullable=False)
    severity = Column(String(10), nullable=False, default="low", index=True)
    attack_type = Column(String, nullable=True)
    zone = Column(String(10), nullable=False, default="external", server_default="external")
    created_at = Column(DateTime, server_default=UTC_NOW)

    __table_args__ = (
        UniqueConstraint("session_id", "event_id", "timestamp", name="uq_event_dedup"),
        Index("ix_events_sensor_ts", "sensor", "timestamp"),
    )

    session = relationship("Session", back_populates="events")


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, autoincrement=True)
    email = Column(String(255), unique=True, nullable=False, index=True)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(20), nullable=False, default="analyst")  # admin | analyst | viewer
    full_name = Column(String(255), nullable=True)
    is_active = Column(Boolean, default=True, nullable=False)
    # Bumped on password/role/status change so existing JWTs stop working.
    token_version = Column(Integer, nullable=False, default=0, server_default="0")
    created_at = Column(DateTime, server_default=UTC_NOW)
    updated_at = Column(DateTime, server_default=UTC_NOW, onupdate=UTC_NOW)


class RetentionConfig(Base):
    __tablename__ = "retention_config"

    id = Column(Integer, primary_key=True, default=1)
    events_days = Column(Integer, nullable=False, default=60)
    sessions_days = Column(Integer, nullable=False, default=90)
    enrichment_days = Column(Integer, nullable=False, default=90)
    last_purge_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, server_default=UTC_NOW)
    updated_at = Column(DateTime, server_default=UTC_NOW, onupdate=UTC_NOW)


class AlertRule(Base):
    __tablename__ = "alert_rules"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(255), nullable=False)
    condition = Column(String(50), nullable=False)
    threshold = Column(Integer, nullable=False, default=1)
    window_minutes = Column(Integer, nullable=True)  # only for source-level rules
    severity = Column(String(10), nullable=False, default="high")
    enabled = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, server_default=UTC_NOW)
    updated_at = Column(DateTime, server_default=UTC_NOW, onupdate=UTC_NOW)


class Alert(Base):
    """A rule hit. One row per (rule, session) or (rule, source, time window)."""

    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    dedup_key = Column(String(255), nullable=False, unique=True)
    rule_id = Column(Integer, ForeignKey("alert_rules.id", ondelete="SET NULL"), nullable=True)
    rule_name = Column(String(255), nullable=False)
    session_id = Column(
        String,
        ForeignKey("sessions.session_id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    src_ip = Column(String, nullable=True, index=True)  # None for sensor-health alerts
    sensor = Column(String, nullable=True)
    attack_type = Column(String, nullable=True)
    severity = Column(String(10), nullable=False, index=True)
    details = Column(Text, nullable=True)
    status = Column(String(20), nullable=False, default="new", index=True)  # new|acknowledged|resolved
    note = Column(Text, nullable=True)
    created_at = Column(DateTime, nullable=False, server_default=UTC_NOW, index=True)
    acknowledged_at = Column(DateTime, nullable=True)
    acknowledged_by = Column(String(255), nullable=True)
    resolved_at = Column(DateTime, nullable=True)
    resolved_by = Column(String(255), nullable=True)
    zone = Column(String(10), nullable=False, default="external", server_default="external")
    updated_at = Column(DateTime, server_default=UTC_NOW, onupdate=UTC_NOW)


class NotificationConfig(Base):
    __tablename__ = "notification_config"

    id = Column(Integer, primary_key=True, default=1)
    webhook_url = Column(String(500), nullable=True)
    webhook_enabled = Column(Boolean, nullable=False, default=False)
    email_to = Column(String(255), nullable=True)
    email_host = Column(String(255), nullable=True)
    email_port = Column(Integer, nullable=False, default=587)
    email_user = Column(String(255), nullable=True)
    email_pass = Column(Text, nullable=True)  # encrypted at rest (services/secretbox.py)
    email_enabled = Column(Boolean, nullable=False, default=False)
    min_severity = Column(String(10), nullable=False, default="high")
    tg_bot_token = Column(Text, nullable=True)  # encrypted at rest
    tg_chat_id = Column(String(100), nullable=True)
    tg_enabled = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, server_default=UTC_NOW)
    updated_at = Column(DateTime, server_default=UTC_NOW, onupdate=UTC_NOW)


class CollectorState(Base):
    """Restart-safe position of each collector (file offset / last row id)."""

    __tablename__ = "collector_state"

    name = Column(String(100), primary_key=True)
    file_id = Column(String(100), nullable=True)  # "<device>:<inode>" for tailed files
    position = Column(BigInteger, nullable=False, default=0)
    position2 = Column(BigInteger, nullable=False, default=0)
    events_processed = Column(BigInteger, nullable=False, default=0)
    last_event_at = Column(DateTime, nullable=True)
    last_error = Column(Text, nullable=True)
    updated_at = Column(DateTime, server_default=UTC_NOW, onupdate=UTC_NOW)


class MalwareSample(Base):
    """Files dropped or fetched by attackers (Cowrie downloads, Dionaea captures)."""

    __tablename__ = "malware_samples"

    id = Column(Integer, primary_key=True, autoincrement=True)
    sha256 = Column(String(64), unique=True, nullable=True)
    md5 = Column(String(32), unique=True, nullable=True)
    file_size = Column(BigInteger, nullable=True)
    file_type = Column(String(50), nullable=True)
    first_seen = Column(DateTime, nullable=False, server_default=UTC_NOW)
    last_seen = Column(DateTime, nullable=False, server_default=UTC_NOW)
    download_count = Column(Integer, nullable=False, default=1)
    src_ip = Column(String, nullable=True, index=True)
    download_url = Column(String(2048), nullable=True)
    protocol = Column(String(20), nullable=True)
    sensor = Column(String(100), nullable=True)
    # VirusTotal file report (hash lookup only; files are never uploaded)
    vt_detections = Column(Integer, nullable=True)
    vt_total = Column(Integer, nullable=True)
    vt_family = Column(String(100), nullable=True)
    vt_checked_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, server_default=UTC_NOW)


class Sensor(Base):
    """A registered remote sensor with its own ingest key.

    The key decides the sensor's name and zone: events sent with it are
    recorded under ``name`` whatever the payload says. Only a SHA-256 of the
    key is stored; the key itself is shown once, when created or rotated.
    """

    __tablename__ = "sensors"

    id = Column(Integer, primary_key=True, autoincrement=True)
    name = Column(String(64), nullable=False, unique=True)
    zone = Column(String(10), nullable=False, default="external", server_default="external")
    description = Column(String(255), nullable=True)
    key_hash = Column(String(64), nullable=False, unique=True)
    key_prefix = Column(String(16), nullable=False)  # shown in the UI to tell keys apart
    created_at = Column(DateTime, nullable=False, server_default=UTC_NOW)
    created_by = Column(String(255), nullable=True)
    key_rotated_at = Column(DateTime, nullable=True)
    last_seen_at = Column(DateTime, nullable=True)  # last accepted request of any kind
    last_heartbeat_at = Column(DateTime, nullable=True)
    revoked_at = Column(DateTime, nullable=True)
