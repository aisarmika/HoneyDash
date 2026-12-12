# HoneyDash: project design compliance checklist

Maps the STIZK3993 Project Design functional requirements (HD_UC_01–15) to where they are
implemented and how they are verified. "Tests" are in `tests/` and run with `make test`
(PostgreSQL, no network). "Manual" steps assume `make demo` and <http://127.0.0.1:8090>.

## Functional requirements

| ID | Requirement | Implementation | Automated tests | Manual check |
| --- | --- | --- | --- | --- |
| HD_UC_01 | Admin / analyst login | `POST /auth/login` (`backend/routes/auth.py`), JWT with role and token version, bcrypt, per-IP and per-account throttling; `frontend/login.html`; roles viewer < analyst < admin enforced per router (`backend/main.py`, `backend/rbac.py`) | `test_api_access.py`: `test_login_and_throttle`, `test_forged_and_expired_tokens`, `test_role_in_token_is_not_trusted`, `test_roles_below_minimum_get_403`, `test_every_api_route_is_classified` | Sign in with the account printed by `make env`; a viewer is redirected away from Configuration and Users |
| HD_UC_02 | Public viewer dashboard | `/api/public/*` (`backend/routes/public.py`): aggregated counts, country-level map, no IPs, usernames, passwords or commands; `frontend/public.html`; can be turned off with `PUBLIC_DASHBOARD_ENABLED=false` | `test_public_api_is_aggregated_and_anonymous`, `test_public_api_can_be_disabled` | Open `/public.html` without signing in |
| HD_UC_03 | Connect / ingest live honeypot logs | Cowrie tailer (`services/cowrie_collector.py`, rotation- and truncation-safe), Dionaea SQLite poller (`services/dionaea_collector.py`, read-only), remote ingest `POST /api/ingest/event` and `/batch` with `X-Sensor-Key` (`routes/ingest.py`, [ingest-api.md](ingest-api.md)), remote forwarder `sensor/forwarder.py` | `test_collectors.py` (6 tests), `test_ingest_requires_key_and_can_be_disabled`, `test_ingest_validation_and_dedup`, `test_ingest_batch_reports_each_item` | Configuration → Data sources shows each collector's status; `make demo` runs the simulator through the ingest API |
| HD_UC_04 | Process and normalise logs | One normaliser for every source (`services/normalizer.py`) → idempotent event store (`services/pipeline.py`, unique event key, counters only on new rows) | `test_normalizer.py` (16 tests), `test_pipeline.py` (6 tests), e.g. `test_replaying_the_same_log_changes_nothing` | Re-import the same log: counts do not change |
| HD_UC_05 | Upload static log file | `POST /api/upload/logs` (admin, 50 MB limit, same pipeline as live data); Configuration → Import log file | Covered through the pipeline tests; no dedicated upload test yet | Upload a `cowrie.json`; the result shows new / duplicate / ignored lines |
| HD_UC_06 | Attack timeline chart | `GET /api/dashboard/timeline?range=24h|7d|30d` with zero-filled buckets; dashboard and public timeline charts | `test_dashboard_timeline_ranges` | Switch the dashboard range selector |
| HD_UC_07 | Attack geo-map | `GET /api/dashboard/map`, `/api/public/map` (country level), Leaflet map and globe.gl 3D globe | `test_every_get_endpoint_answers_with_data`, `test_public_api_is_aggregated_and_anonymous` | Dashboard map, 3D globe page |
| HD_UC_08 | Session viewer / search | `GET /api/sessions` (filters, analyst-only IP search), `GET /api/sessions/{id}` with event timeline; `frontend/sessions.html`; attacker profile `GET /api/attacker/{ip}` (analyst) | `test_viewer_sees_masked_session_detail`, `test_viewer_lists_leak_nothing`, `test_viewer_cannot_query_by_ip` | Filter sessions, open a session, open an attacker profile |
| HD_UC_09 | GeoIP enrichment | MaxMind GeoLite2 local databases (`services/geoip.py`, `services/enrichment.py`), cached in `ip_enrichments`; private IPs skipped; downloaded with `make geoip` | `test_geo_lookup_is_stored_and_cached`, `test_private_and_unknown_ips`, `test_missing_geoip_database_marks_unavailable_and_retries_later` | Data sources panel shows whether the database is loaded |
| HD_UC_10 | VirusTotal enrichment | `services/virustotal.py`: queue with a 4-per-minute limiter and daily quota, IP and file-hash lookups, raises severity for malicious sources | `test_rate_limiter_spaces_requests`, `test_rate_limiter_daily_quota`, `test_malicious_ip_raises_severity`, `test_malware_hash_lookup`, `test_no_key_means_no_requests` (all mocked; no real API calls) | Set `VIRUSTOTAL_API_KEY`; Data sources shows today's usage |
| HD_UC_11 | Configure alert rules | `/api/alert-rules` (analysts read, admins change); session and source-window conditions including port scans; Configuration → Alert rules | `test_alerting.py` (6 tests), e.g. `test_port_scan_within_window`, `test_disabled_rule_does_not_fire` | Add, disable and delete a rule |
| HD_UC_12 | Alert notification | Alerts stored once per rule and session/window (`services/alerting.py`), broadcast live over WebSocket, triaged *new → acknowledged → resolved* with notes (`routes/alerts.py`), delivered by webhook / email / Telegram (`services/notifier.py`) with SSRF protection and encrypted secrets | `test_alert_status_workflow`, `test_evaluating_again_does_not_duplicate`, `test_unsafe_webhook_targets_are_refused`, `test_notification_secrets_are_encrypted_and_never_returned` | Alerts page: acknowledge, resolve, add a note; use "Test" on a notification channel |
| HD_UC_13 | Remediation suggestions | `GET /api/remediation` and `/session/{id}` (analyst): playbooks per attack type plus context warnings (successful login, downloads, ML flag) | `test_every_get_endpoint_answers_with_data` | Sessions → open a session → Remediation |
| HD_UC_14 | Persist telemetry | PostgreSQL 16; schema managed by Alembic (`backend/migrations`): `events`, `sessions`, `alerts`, `ip_enrichments`, `malware_samples`, configuration tables | Whole suite runs against PostgreSQL with migrations applied | `docker compose exec db psql -U honeydash -c '\dt'` |
| HD_UC_15 | Data retention | `/api/retention` (admin), daily purge scheduler (`services/retention.py`): old events and sessions are deleted, resolved alerts past the cutoff are removed, open alerts are kept; Configuration → Data retention | `test_retention_validation_and_purge` | Save a policy, run "Purge old data now" |

## Beyond the original design

| Area | Implementation | Tests |
| --- | --- | --- |
| Viewer redaction | Viewer responses redact credentials, commands, payloads and URLs, mask IPs to /24 (/48 for IPv6), drop city/region; applies to REST and WebSocket | `test_viewer_visible_routes_redact`, `test_ip_masking` |
| Anomaly detection | Isolation Forest over session features every 10 minutes (`services/ml_detector.py`) | Not unit-tested; exercised by the demo seed |
| Web security | Output escaping on every page, strict CSP (`script-src 'self'`), vendored libraries, security headers in `frontend/nginx.conf`, CSV formula escaping | `test_csv_safe`, `test_csv_export_escapes_formulas`; browser check (see `docs/STATUS.md`) |
| Safe deployment | Every port bound to `127.0.0.1`; honeypots opt-in; backend refuses default secrets; non-root containers | — |

## Smoke test

```bash
make env && make demo
curl -s http://127.0.0.1:8090/health
curl -s http://127.0.0.1:8090/api/public/stats

# Authenticated (reads the first-start password from .env):
EMAIL=$(grep ^ADMIN_EMAIL= .env | cut -d= -f2-)
PASS=$(grep ^ADMIN_INITIAL_PASSWORD= .env | cut -d= -f2-)
TOKEN=$(curl -s -X POST http://127.0.0.1:8090/auth/login -H 'Content-Type: application/json' \
  -d "{\"email\":\"$EMAIL\",\"password\":\"$PASS\"}" | python3 -c 'import sys,json; print(json.load(sys.stdin)["access_token"])')
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8090/api/dashboard/stats
curl -s -H "Authorization: Bearer $TOKEN" http://127.0.0.1:8090/api/alerts/stats
```
