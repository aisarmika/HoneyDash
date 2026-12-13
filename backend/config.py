"""Application settings, loaded from environment variables / .env.

The app refuses to start with missing or well-known secrets (see
``insecure_settings``). Run ``python3 scripts/init_env.py`` to generate a
local ``.env`` with random values.
"""

from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

_HERE = Path(__file__).resolve().parent
_REPO_ROOT = _HERE.parent

# Values that have shipped in this repository (or are obvious placeholders).
# Any of these means "not configured".
_KNOWN_WEAK_SECRETS = {
    "",
    "change-this-to-a-random-secret-in-production",
    "honeydash-sensor-key-change-me",
    "change-this-sensor-key",
    "change-me",
    "changeme",
    "secret",
    "admin",
    "honeydash_pass",
}

MIN_SECRET_KEY_LENGTH = 32
MIN_SENSOR_KEY_LENGTH = 24
MIN_ADMIN_PASSWORD_LENGTH = 12


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(str(_REPO_ROOT / ".env"), str(_HERE / ".env")),
        extra="ignore",
    )

    # ── Core ────────────────────────────────────────────────────────────────
    database_url: str = "postgresql+asyncpg://honeydash@localhost:5432/honeydash"
    secret_key: str = ""
    access_token_minutes: int = 120
    log_level: str = "INFO"

    # ── First admin account (only used while the users table is empty) ──────
    admin_email: str = "admin@honeydash.local"
    admin_password_hash: str = ""
    admin_initial_password: str = ""

    # ── Login throttling ────────────────────────────────────────────────────
    login_max_failures: int = 5
    login_lockout_minutes: int = 15

    # ── Web / API ───────────────────────────────────────────────────────────
    cors_origins: str = ""  # comma separated; empty = same-origin only
    api_docs_enabled: bool = False
    public_dashboard_enabled: bool = True

    # ── Collectors ──────────────────────────────────────────────────────────
    cowrie_log_path: str = ""  # empty disables the Cowrie tailer
    cowrie_sensor_name: str = "cowrie-01"
    dionaea_db_path: str = ""  # empty disables the Dionaea poller
    dionaea_binaries_dir: str = ""
    dionaea_sensor_name: str = "dionaea-01"
    log_catchup_on_start: bool = False

    # ── Remote sensors (/api/ingest) ────────────────────────────────────────
    sensor_api_key: str = ""  # empty disables ingest
    # Sensors inside the organisation's network (decoys). Comma-separated names
    # or shell-style patterns. Their activity is always high severity, raises
    # the "Internal Decoy Contact" rule and never appears on the public page.
    internal_sensors: str = "decoy-*"

    # ── Enrichment ──────────────────────────────────────────────────────────
    geoip_city_db: str = "/usr/share/GeoIP/GeoLite2-City.mmdb"
    geoip_asn_db: str = "/usr/share/GeoIP/GeoLite2-ASN.mmdb"
    virustotal_api_key: str = ""
    vt_requests_per_minute: int = 4
    vt_daily_quota: int = 500
    enrichment_cache_hours: int = 24

    # ── Notifications ───────────────────────────────────────────────────────
    notify_allow_private_targets: bool = False  # allow webhooks/SMTP on private IPs

    # ── Background jobs (disabled in tests) ─────────────────────────────────
    background_tasks_enabled: bool = True

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def ingest_enabled(self) -> bool:
        return bool(self.sensor_api_key)

    @property
    def internal_sensor_patterns(self) -> list[str]:
        return [p.strip() for p in self.internal_sensors.split(",") if p.strip()]


def insecure_settings(s: Settings) -> list[str]:
    """Return a list of problems that must be fixed before the app may start."""
    problems: list[str] = []
    if s.secret_key in _KNOWN_WEAK_SECRETS or len(s.secret_key) < MIN_SECRET_KEY_LENGTH:
        problems.append(
            f"SECRET_KEY is missing, a known default, or shorter than {MIN_SECRET_KEY_LENGTH} characters"
        )
    if s.sensor_api_key and (
        s.sensor_api_key in _KNOWN_WEAK_SECRETS or len(s.sensor_api_key) < MIN_SENSOR_KEY_LENGTH
    ):
        problems.append(
            f"SENSOR_API_KEY is a known default or shorter than {MIN_SENSOR_KEY_LENGTH} "
            "characters (leave it empty to disable /api/ingest)"
        )
    if s.admin_initial_password and (
        s.admin_initial_password in _KNOWN_WEAK_SECRETS
        or len(s.admin_initial_password) < MIN_ADMIN_PASSWORD_LENGTH
    ):
        problems.append(f"ADMIN_INITIAL_PASSWORD must be at least {MIN_ADMIN_PASSWORD_LENGTH} characters")
    if "*" in s.cors_origin_list:
        problems.append("CORS_ORIGINS must list explicit origins, not '*'")
    return problems


settings = Settings()
