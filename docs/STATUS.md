# HoneyDash — Project Status

## Current status (2026-12-13)

Phases 2–5 of the plan in §8 are done, merged into `main` and pushed (the rewritten history
replaced the old one on GitHub). P6, internal decoys, was merged through pull request #1; CI is
green on `main`. P7, a key per sensor and heartbeats, is done on the branch
`feature/sensor-keys` (local, not pushed yet). Everything below the line
(§0–§8) is the original Phase 1 audit, kept as the record of what was found; commit IDs quoted
there refer to the history before it was rewritten.

| Phase | Result | Commits |
| --- | --- | --- |
| P0 Safe to run | Secrets untracked, `.env.example` + `make env` generate random secrets, backend refuses default/placeholder secrets, no default admin password, hash-pinned lockfiles, compose bound to `127.0.0.1`, honeypots/GeoIP/demo as opt-in profiles, healthchecks, non-root containers, demo seed + live simulator | `f687c26` `c45d271` `8ae1037` `da38739` `03261b9` |
| P1 Security | `require_role` on every router, viewer redaction (REST and WebSocket), token versioning, login throttling, CORS allow-list, security headers, SSRF guard, encrypted write-only notification secrets, Pydantic ingest schema with constant-time key check, CSV formula escaping; frontend escapes every value, no inline scripts, strict CSP, vendored libraries | `644a661` `d7cf153` `f648995` `c7b15e5` |
| P2 Pipeline | One normaliser, idempotent event store, rotation-safe Cowrie tailer, Dionaea multi-login and downloads → `malware_samples`, `web.*` family for future web honeypots, gap-free timelines, MaxMind GeoLite2, VirusTotal queue (4/min + daily quota), Alembic, Redis dropped | `ce80ea6` `855a8a0` `cfb07f0` `5c006ea` |
| P3 Tests | 100 pytest tests against PostgreSQL, no network (GeoIP/VT mocked): parsers, idempotency, collectors, enrichment, rules, full RBAC/redaction route matrix, API features, public anonymisation, ML detector, log upload. Coverage 76 % | `fdea42b` `18632f2` `a07d616` |
| P4 Finish or cut | Alert triage new → acknowledged → resolved with notes, port-scan rule, attacker profile page, collector status panel (replaces the non-functional honeypot-config form), one sensor forwarder, AdminLTE pruned (~120 MB, 2,300 files), dead code removed, ruff + pre-commit | `62cff2a` `83e5fc3` `33eda77` `c7b15e5` `46bed58` |
| P5 Docs & CI | README (architecture diagram, quick start, connecting a honeypot safely, limitations, screenshots, future web honeypot), refreshed compliance checklist, GitHub Actions (ruff, tests on PostgreSQL, pip-audit, Trivy image + secret scan) | `46bed58` `7292b64` |
| P6 Internal decoys (PR #1) | Zones: sensors matching `INTERNAL_SENSORS` (default `decoy-*`) are internal, always high severity, raise a new *Internal Decoy Contact* rule, are marked in the UI and never reach the public page (migration `0002`). OpenCanary support: `opencanary.*` event family, forwarder `LOG_FORMAT=opencanary`, forwarder image. `make lab`: staff and server networks with no route out, two OpenCanary decoys with forwarders, `make lab-attack` scripted intruder. CI builds and scans the sensor images, validates both compose setups, shellchecks scripts | `a0cdf3d` `0c4bf85` `5885d0a` `e7c6a9f` `a3395cf` `5f45abc` `48587db` `f70643c` `3eb0dbd` |
| P7 Sensor keys and heartbeats (branch `feature/sensor-keys`) | Each registered sensor has its own key (`hds_…`, only its SHA-256 stored, shown once), which decides its name and zone; keys are replaced or revoked one at a time from *Data sources → Sensors and keys* or `python -m backend.cli sensors ensure`. The shared `SENSOR_API_KEY` still works for unregistered sensors but cannot use a registered name. Alerts store their zone (migration `0003`); alerts, sessions and events filter by zone. `POST /api/ingest/heartbeat`, sent by the forwarder every minute; the new *Sensor Silent* rule alerts once per silence when a sensor that sends heartbeats goes quiet (migration `0004` makes `alerts.src_ip` optional and adds the rule to existing installs). The lab provisions one key per decoy and no longer uses the shared key. Also: Telnet attacks mapped to T1110, decoy labels on Sessions, *SSH Brute Force* rule renamed *Login Brute Force* for new installs | `709527f` `455d0bd` `66f5a78` `efa176a` `83d262e` |
| After publishing | First CI run caught a test fixture hidden by `.gitignore` (fixed); Trivy cache moved to a Docker volume; Node 24 actions; gitleaks allowlist for the fixed test keys; OpenStreetMap maps fixed (they showed "Access blocked" tiles because pages send no Referer) with attribution and a dark dashboard basemap; public-page country bars fixed; last charts moved to Chart.js 4 and Chart.js 2 removed | `9b52c97` `c99c74a` `81a568d` `0cac8bc` `b233583` `bd6b59c` `60d9543` |

### Audit blockers (§0) → resolution

| # | Blocker | Now |
| --- | --- | --- |
| 1 | Backend didn't boot from a fresh build | Hash-pinned lockfile; verified from a fresh clone (below) |
| 2 | Stored XSS from honeypot data | All rendering escaped, URLs defanged, strict CSP `script-src 'self'`; checked in a browser with hostile sample data |
| 3 | Committed JWT secret | `.env` untracked and purged from history; startup refuses default or short secrets |
| 4 | Default `admin`/`admin` | Random first-run password from `make env`; no fallback |
| 5 | Real secrets in git history | History rewritten (filter-repo) and force-pushed; a gitleaks scan of the full new history finds nothing. The VPS that used the old key has been deleted, so there is nothing left to rotate; you decided not to ask GitHub to purge old commits that are still reachable by ID |
| 6 | RBAC mostly missing | Every route has a minimum role; a test walks all routes and fails if one is unclassified |
| 7 | Ingestion stopped at log rotation | Inode/truncation-aware tailer with saved position; tested |

### How it was verified

- **P7 (branch)**: `make test`: 173 passed (30 new: registration, key shown once and stored
  hashed, RBAC on every sensor route, the key overriding the payload's name and zone, rotation,
  revocation, the shared key refused for registered names, ingest off only without any key,
  zone filters, the sensor list, migration `0003` back-filling alert zones, the CLI's
  idempotency and file modes, heartbeats, *Sensor Silent* firing once per silence and not for
  unwatched or revoked sensors, the forwarder's heartbeats). The lab was run end to end in a
  scratch copy with the shared key **empty**: `lab-keys` registered both decoys, each forwarder
  saw only its own key (read-only), heartbeats arrived, `make lab-attack` raised the usual
  alerts under the registered names, and stopping one forwarder raised *Sensor Silent* (with a
  1-minute test rule) with no source address. `make lab`'s `up --wait` exits 0 with the
  one-shot container, re-runs keep the keys, and a first run with no backend image works.
  Headless Firefox: 28 page loads as admin, analyst and viewer with no console errors, CSP
  violations or failed requests; registering, showing the key once and revoking through the
  panel; zone filters on Alerts and Sessions. Trivy: no fixable HIGH/CRITICAL in the backend or
  forwarder images. ESLint: no errors (37 warnings, all unused `catch (e)` bindings, as before).
- **P6**: `make test`: 143 passed (43 new: zones, migration `0002` on fresh and
  existing installs, models match migrations, OpenCanary mapping, forwarder, decoy attack from
  log line to alert, public page excludes internal data). The lab was run end to end in a
  scratch copy: `make lab` → `make lab-attack` produced SSH/MySQL/FTP/web brute force, Redis
  commands and probes from both decoys, one *Internal Decoy Contact* alert per decoy session, no
  public-page data, and no address for the host on the lab networks. Trivy: no fixable
  HIGH/CRITICAL in the forwarder or decoy images (after overriding OpenCanary's pinned Twisted,
  pyasn1, urllib3 and zope.interface). Headless Firefox: decoy badges on the dashboard, alerts and
  sessions pages and in the live feed, no console errors. CI passed on the pull request and
  on `main` after the merge.
- `make test` on `main`: 100 passed, also from a clean clone. `ruff check` / `ruff format --check`: clean.
  ESLint over `frontend/js`: no errors (only unused `catch (e)` bindings). `pre-commit run
  --all-files`: clean.
- **GitHub Actions**: lint, tests (PostgreSQL), pip-audit and the image/secret scans all pass on
  `main`, with no warnings.
- **Fresh clone**: `git clone` → `make env` → `make demo` came up in ~90 s, seeded 10,295 events,
  the printed admin login worked, and only the dashboard port listened (on `127.0.0.1`).
- **Browser**: headless Firefox signed in as admin, analyst and viewer and opened every page plus
  `public.html` (28 page loads): no console errors, no CSP violations, no failed requests; role
  redirects correct; the viewer sees masked IPs and `[redacted]` credentials. Full-page
  screenshots checked by eye for the maps, charts and bars.
- **Supply chain**: `pip-audit` on both lockfiles: no known vulnerabilities. Trivy 0.77: no fixable
  HIGH/CRITICAL in either image; no secrets in the working tree. gitleaks over every commit: clean.

### Known gaps

- The headless browser check and ESLint run locally, not in CI (CI checks JavaScript syntax only).
- The maps load tiles from `tile.openstreetmap.org`, the only outside request the dashboard
  makes; tile requests carry the dashboard's origin (e.g. `http://127.0.0.1:8090`) as Referer.
- Browser sessions use bearer tokens in `localStorage` (mitigated by escaping + CSP); `HttpOnly`
  cookies would be stronger.
- No licence file: choose one before inviting reuse.
- The shared `SENSOR_API_KEY` remains for the demo simulator and unregistered sensors; it cannot
  use a registered name, but a deployment with only real sensors should leave it empty.
- Sensor keys are bearer secrets: a copied key can send false events as its sensor until it is
  revoked. Mutual TLS would bind a sensor to its host.
- *Sensor Silent* only watches sensors that have sent at least one heartbeat (so older
  forwarders never raise false alarms); a decoy that never came up is visible only as "never"
  under *Last heard*.
- The lab's intruder has an address on both lab networks (Docker cannot route between internal
  networks); the lab is not run in CI.

### Needs from you

1. Review `feature/sensor-keys` and say whether to push it and open a pull request.
2. Optional housekeeping: delete the backup bundle
   `../HoneyDash-backup-before-history-rewrite-2026-12-13.bundle` (it still holds the old
   history).
3. Optional: a MaxMind account for real GeoIP, a VirusTotal key, and a licence choice.

### Proposed next steps (internal-deception roadmap)

1. ~~Decoy lab~~ and ~~decoy sensors with zones~~ (P6).
2. ~~One key per sensor, tied to its name and revocable on its own~~, plus heartbeats (P7).
3. Honeytokens: fake credentials, API keys and documents on real machines that alert when used.
4. A web honeypot as a fake internal staff portal, using the existing `web.*` family.
5. SIEM export (syslog/CEF/JSON) with a Wazuh demo.

---

# Phase 1 audit (original report)

> Audited: `main` @ `b58585a` (48 commits) on 2026-12-13, before any change. History was rewritten
> afterwards (secrets and co-author trailers purged), so commit IDs below refer to the old history.
> Method: read every backend/script file and the app's own frontend pages, built and ran the stack
> in an isolated throwaway environment, fed it realistic Cowrie logs and a synthetic Dionaea
> SQLite DB, and probed every API route as admin, viewer and anonymous.

## 0. TL;DR

HoneyDash is further along than "half-finished". The data model, Cowrie and Dionaea ingestion,
dashboards, alert rules, notifications, ML, the public page and retention all exist and mostly work.
It is **not** in a state to run from a fresh clone, and it has security holes that matter for a security portfolio:

| # | Blocker | Verified |
|---|---|---|
| 1 | **Backend doesn't boot from a fresh build.** Unpinned `sqlalchemy>=2.0.36` now resolves to 2.1.x, which no longer installs `greenlet` → `ImportError` at startup. | ✅ ran it |
| 2 | **Stored XSS from honeypot data.** An attacker who types an HTML/JS payload as an SSH password or command gets it executed in the analyst's browser in the session viewer (`sessions.html:935-937`). The JWT is in `localStorage`, so this means account takeover. | ✅ payload stored + returned raw; sink confirmed in code |
| 3 | **Committed JWT secret.** `backend/.env` (tracked) and `config.py:14` hold the default `SECRET_KEY`. I forged a token that the API accepted as admin, even for a user that doesn't exist. | ✅ |
| 4 | **Default credentials** `admin@honeydash.local` / `admin` (bcrypt hash committed; code also falls back to `admin`). | ✅ logged in |
| 5 | **Real secrets in git history.** A `.docx` removed in `d0acbc6` (added in `cbfaa59`) still contains the live sensor API key, the dashboard VPS's public IP, and a third party's VPS IP + SSH port + username. | ✅ extracted from history |
| 6 | **RBAC is mostly missing.** `viewer` can do almost everything `analyst`/`admin` can, including editing alert rules, notification config, retention (→ wipe data) and using the backend as a port scanner / SSRF proxy. | ✅ |
| 7 | **Ingestion silently stops at Cowrie's daily log rotation.** The tailer keeps reading the renamed file. | ✅ simulated rotation |

The actual stack differs from the FYP plan: **FastAPI** (not Flask), async **SQLAlchemy 2** + **PostgreSQL 16** (plain `create_all`, no migrations),
an **in-process asyncio queue** (no Redis), **ip-api.com** for GeoIP (not MaxMind), and static **AdminLTE 3.2** HTML pages served by nginx.

---

## 1. Repository map

### 1.1 Layout (vendored AdminLTE trimmed)

```
backend/                FastAPI app (package `backend`, run as `uvicorn backend.main:app`)
  main.py               app, CORS, router mounting, lifespan → starts 6 background tasks
  config.py             pydantic-settings; reads backend/.env
  database.py           async engine, Base, init_db() = metadata.create_all
  models.py             9 tables (see 1.6)
  auth.py               bcrypt verify, JWT (python-jose, HS256, 8 h), get_current_user
  routes/               17 routers, 75 routes total
  services/
    log_collector.py    Cowrie JSON tailer + the shared normaliser `process_line()` + rule engine
    dionaea_collector.py polls Dionaea's SQLite (logsql) every 10 s
    enrichment.py       queue worker: ip-api.com GeoIP + optional VirusTotal (IPs only)
    ml_detector.py      Isolation Forest every 10 min
    notifier.py         webhook / Telegram / SMTP
    retention.py        daily purge
    broadcaster.py      WebSocket fan-out + 30 s stats push
  Dockerfile, requirements.txt (unpinned, no lock), .env (TRACKED), .env.example
frontend/               static site served by nginx:alpine
  login, dashboard, sessions, alerts, globe, reports, configuration, users, public .html
  config.js, sidebar.js, enterprise.css, nginx.conf (proxies /api /auth /ws /health)
  plugins/ (61 MB, 60 dirs — 9 used)  docs/ (33 MB AdminLTE docs)  build/ (AdminLTE src)  dist/ (28 MB)
mock_cowrie/            writes fake Cowrie JSON to the shared log volume (~1 event / 10–20 s)
mock_dionaea/           POSTs fake Dionaea-ish events to /api/ingest (~1 event / 10–20 s)
remote_sensor/          forwarder.py — tail Cowrie log, POST each event      ┐ near-duplicates
sensor_agent/           sensor.py    — tail Cowrie log, POST batches         ┘
nginx/honeydash.conf    host-level TLS reverse proxy for the VPS (stale, see §6)
pgadmin/                pgAdmin auto-login bootstrap
docker-compose.yml      postgres, pgadmin, cowrie, dionaea, backend, frontend, (+dev: mock-cowrie, mock-dionaea)
docs/project_design_compliance_checklist.md   maps code to FYP use cases HD_UC_01..15
.claude/                TRACKED although .gitignored (Windows paths inside)
```

### 1.2 Stack

| Layer | Planned (FYP) | Actual |
|---|---|---|
| Web framework | Flask | FastAPI + Uvicorn |
| ORM / DB | SQLAlchemy + PostgreSQL | SQLAlchemy 2 async (asyncpg) + PostgreSQL 16, raw SQL in many endpoints |
| Broker | Redis | none: `asyncio.Queue` in-process (`services/enrichment.py:29`) |
| GeoIP | MaxMind GeoLite2 | ip-api.com free API over plain HTTP (`enrichment.py:46`) |
| Threat intel | VirusTotal (IPs + hashes) | VirusTotal IPs only, optional |
| ML | Isolation Forest | Isolation Forest (scikit-learn) ✔ |
| UI | AdminLTE 3.2.0 | AdminLTE 3.2 + jQuery + Chart.js + Leaflet + globe.gl (CDN) |
| Auth | roles admin/analyst/viewer | JWT bearer in `localStorage`; roles stored, barely enforced |

### 1.3 Entry points
- API: `backend/main.py` → `uvicorn backend.main:app` (Dockerfile CMD + compose `command`).
- Background tasks started in `main.py:46-51`: Cowrie tailer, Dionaea poller, enrichment worker, stats broadcaster, retention scheduler, ML scheduler.
- Frontend: `frontend/index.html` → `login.html` → `dashboard.html`; public page `public.html` (no login).
- Scripts: `mock_cowrie/generate_logs.py`, `mock_dionaea/generate_events.py`, `remote_sensor/forwarder.py`, `sensor_agent/sensor.py`.

### 1.4 How it's meant to run
`docker compose up -d` (add `--profile dev` for the mock generators) → dashboard on `:8090`, pgAdmin on `127.0.0.1:5050`.
There is no non-Docker path: `.env` points at host `postgres`, and there is no README, seed script, Makefile or tests.

### 1.5 Configuration (env vars, `backend/config.py`)

| Var | Default in code | In tracked `.env` | Notes |
|---|---|---|---|
| `DATABASE_URL` | `…honeydash_pass@localhost…` | `…honeydash_pass@postgres…` | DB password also hardcoded in compose, `pgadmin/init.sh`, `servers.json` |
| `SECRET_KEY` | `change-this-to-a-random-secret-in-production` | same | **JWT signing key — public** |
| `ADMIN_EMAIL` | `admin@honeydash.local` | same | |
| `ADMIN_PASSWORD_HASH` | `""` → seeds password `admin` | bcrypt of `admin` | |
| `SENSOR_API_KEY` | `honeydash-sensor-key-change-me` | same | shared secret for `/api/ingest/*` |
| `VIRUSTOTAL_API_KEY` | `""` | `""` | VT disabled when empty |
| `VT_RATE_LIMIT_SECONDS` | 15 | — | 4 req/min |
| `ENRICHMENT_CACHE_HOURS` | 24 | — | |
| `COWRIE_LOG_PATH` | `backend/cowrie.json` | `/var/log/cowrie/cowrie.json` | |
| `LOG_CATCHUP_ON_START` | false | false | also controls Dionaea history replay |

Not configurable (hardcoded): CORS origins, token lifetime (8 h), Dionaea sensor name `dionaea-01`, DB paths, poll intervals, ML contamination (5 %).
Notification settings (webhook, SMTP incl. password, Telegram bot token) are stored **in the DB in plaintext** via the UI.

### 1.6 Database schema (`backend/models.py`, created by `Base.metadata.create_all` at startup)

| Table | Purpose | Notes |
|---|---|---|
| `sessions` | one row per attacker session (Cowrie session id, `dionaea-<conn>`, or sensor-supplied) | counters, severity, attack_type, ML `is_anomaly`/`anomaly_score`; partial indexes |
| `events` | normalised events | FK `session_id → sessions.session_id`; dedup unique `(session_id, event_id, timestamp)`; `raw_json` kept |
| `ip_enrichments` | GeoIP + VT per IP | `enrichment_status` pending/geoip_done/complete/failed |
| `malware_samples` | Dionaea downloads | `sha256` holds `md5:<md5>` pseudo-hash; VT columns never populated |
| `alert_rules` | 4 condition types | seeded with 4 defaults |
| `alert_investigations` | status/note per *event* | FK `event_id → events.id` (no cascade — see R4) |
| `users` | email, bcrypt hash, role, is_active | |
| `notification_config`, `retention_config`, `honeypot_config` | singleton rows (id = 1) | |

**Migrations: none.** `create_all` never alters existing tables, so schema changes need a manual DB reset. `alerts.py:24-32` has a runtime "create table if missing" workaround, and several endpoints wrap queries in `try/except` "in case the column isn't migrated", which silently returns empty data on *any* error.

### 1.7 API surface (75 routes)
`/auth/login`; `/api/users*` (admin-only); `/api/dashboard/*` (25 GET); `/api/events*`; `/api/sessions*`; `/api/alerts*`;
`/api/attacker/{ip}`; `/api/reports/*` + CSV export; `/api/malware*`; `/api/honeypot-config*`; `/api/upload/logs`;
`/api/alert-rules*`; `/api/remediation*`; `/api/retention*`; `/api/notifications*` (+3 test senders);
`/api/ingest/{event,batch}` (sensor key); `/api/public/*` (6, unauthenticated); `/ws?token=`; `/health`.
FastAPI `/docs` and `/openapi.json` are enabled on the backend port (not proxied by nginx).

---

## 2. Runtime test results

**Setup (isolated; nothing in the repo was modified):** a throwaway compose file in a temp dir ran `postgres`, `backend` (built from `backend/Dockerfile`, using the tracked `.env`) and `nginx` with the repo's `frontend/` and `nginx.conf`. The Cowrie/Dionaea honeypots and pgAdmin were **not** started. Postgres and backend sat on an internal Docker network **with no internet egress** (so no GeoIP/VT calls left the machine), and only nginx was published, on `127.0.0.1:18090`. Inputs: 260 realistic Cowrie JSON lines (24 sessions, documentation IP ranges), a 100-day-old session, a session with HTML payloads in credentials/commands, and a synthetic SQLite DB with Dionaea's logsql schema. Everything was torn down afterwards.

`docker compose config` on the stock file is valid.

### 2.1 What breaks

| ID | Problem | Exact error / observation | Where |
|---|---|---|---|
| R1 | **Backend crashes on start (fresh build)** | `ImportError: The SQLAlchemy asyncio module requires that the Python 'greenlet' library is installed.` Resolved versions: SQLAlchemy 2.1.10, FastAPI 0.168, Starlette 1.10. Audit continued with `greenlet` added to a test-only image layer. | `backend/requirements.txt:3` (unpinned, no lockfile) |
| R2 | **"Last 24 Hours" timeline always 500** | `TypeError: 'str' object is not callable`: the query param named `range` shadows the builtin; `range(24)` calls `"24h"`. The frontend's `catch(e){}` hides it and the chart silently doesn't update. | `routes/dashboard.py:129,153` |
| R3 | **Cowrie log rotation breaks ingestion** | After `mv cowrie.json cowrie.json.2026-12-12 && touch cowrie.json`, 0 of 2 new events were ingested, but a line appended to the *old* renamed file *was* ingested. The tailer never reopens the path (no inode check). Cowrie rotates daily. | `services/log_collector.py:367-397` (same pattern in both sensor scripts) |
| R4 | **Retention purge fails permanently once an old alert was investigated** | `ForeignKeyViolationError: update or delete on table "events" violates foreign key constraint "alert_investigations_event_id_fkey"`. The raw SQL error is returned to the client. Same risk if `events_days > sessions_days`. | `services/retention.py:31-41`, `models.py:116` |
| R5 | **Replayed logs inflate counters** | Re-uploading an already-ingested log: events stayed 218 → 218 (dedup works), but `login_attempts` for a session went **12 → 24**. Counters are committed before the event-dedup check. Also affects `LOG_CATCHUP_ON_START` restarts, sensor retries, and R3's `seek(0)` path. | `services/log_collector.py:227-296` |
| R6 | **Dionaea: only one login per connection kept** | 3 logins on one connection → 1 event, `login_attempts = 1`, arbitrary credential kept. | `services/dionaea_collector.py:393-398` |
| R7 | **Ingest returns 500 on wrong types** | `src_port: "abc"` → 500 (no schema validation). | `routes/ingest.py`, `log_collector.process_line` |
| R8 | **Missing frontend files on a fresh clone** | `dist/css/dark-theme.css` is linked by all 9 pages → 404: it's matched by `.gitignore` `dist/` and was never committed. `attacker.html` (opened by the session viewer's "Attacker profile" button) → 404: never committed. `/api/attacker/{ip}` therefore has no UI. | `.gitignore:8`, `sessions.html:989` |
| R9 | **Alert rules never fire for real Dionaea events** | The Dionaea collector doesn't call the rule engine (only `process_line` does). | `services/dionaea_collector.py` |
| R10 | **Most background-task logs are invisible** | `print()` without flush and no `PYTHONUNBUFFERED`; the Dionaea collector uses `logging` with no config, so INFO is dropped. Rotation messages never appeared in `docker logs`. | backend-wide |
| R11 | **Unsafe by default for local use** | Stock compose publishes the Cowrie and Dionaea honeypot ports (incl. SMB 445, 21, 42, 80→8880, 3306, 5060) and the dashboard (8090) on **all interfaces**, and `backend` `depends_on` both honeypots, so you can't start the app without them. | `docker-compose.yml:59-85,103-109,118-119` |

### 2.2 What works (verified)
- Health check; login/JWT; admin user + default rule seeding.
- **Cowrie tailer → normaliser → Postgres**: 260 lines → 212 events / 24 sessions (correct: `client.version` ignored, `session.closed` folds into the session).
- Event dedup; alert rule evaluation (fires "SSH Brute Force", "Successful Login", etc.).
- **74 of 75 routes respond** for admin (only the 24 h timeline fails). Public endpoints return data without auth and without IPs/credentials.
- **Isolation Forest**: trains after 30 s (`2/24 sessions flagged`).
- **Dionaea collector vs logsql schema**: cold-start watermark skips history; new connections → events/sessions; downloads → `malware_samples`.
- Enrichment fails gracefully when offline (`enrichment_status = failed`). Live GeoIP/VT was deliberately *not* exercised.
- WebSocket: live `new_event` + `stats_update`; garbage tokens rejected.
- Log upload, remediation lookups, CSV export (blocked for viewer), retention purge (until R4 triggers).
- Public and login pages render correctly (headless screenshot). The 3-D globe didn't render headless, which is probably a missing-WebGL limitation, not confirmed as a bug.

---

## 3. Tests and static analysis

**There are no tests**: no `tests/` dir, no pytest/test deps, no CI, no linter config. Gaps (everything): log parsers, normaliser, enrichment (with mocked GeoIP/VT), rule evaluation, RBAC/redaction, public-endpoint anonymisation, retention, API contracts, frontend escaping.

Note for Phase 2: many queries use Postgres-only SQL (`DATE_TRUNC`, `MODE() WITHIN GROUP`, `FILTER`, `~` regex, `ON CONFLICT`), so API tests need a real Postgres (container), not SQLite.

Static analysis (run in a scratch venv, results not committed):
- `python -m compileall`: OK.
- `ruff --select F,E9,B` (isolated): 13 unused imports, 3 unused local variables, plus FastAPI-idiom B008 noise. No undefined names.
- `bandit -r backend`: 22 × B608 "SQL injection": **all false positives**. Every f-string interpolation in `text()` is a constant clause (`sensor_clause`, `sensor_sql`, …) and every value is a bound parameter. 3 × try/except/pass.
- `pip-audit` (current resolution): **python-jose 3.5.0** (PYSEC-2026-4298) and its dependency **ecdsa 0.19.2** (PYSEC-2026-1325), with no fixed versions listed. HS256 doesn't use ecdsa, but python-jose should be replaced (e.g. PyJWT).

---

## 4. Feature status

Legend: ✅ works · 🟡 partial · ❌ missing · 💥 broken

| Feature (from FYP design) | Status | Evidence | Notes |
|---|---|---|---|
| Cowrie ingestion (SSH/Telnet) | 🟡 | `services/log_collector.py` | Works on a live file; broken on rotation (R3); counters not idempotent (R5); telnet events after `connect` are labelled `ssh`/"SSH Brute Force"; `dst_port` defaults to 22 for every non-connect event; `file_download` `shasum` discarded. |
| Dionaea ingestion | 🟡 | `services/dionaea_collector.py` | Works against the logsql schema (synthetic test); 1 login/connection (R6); in-memory watermark (events arriving while the backend is down are skipped); no rules (R9). Real `dinotools/dionaea` container not run here. Needs its SQLite logging handler enabled. |
| Normalise into one schema | 🟡 | `process_line`, `_insert_event` | One `events`/`sessions` schema, but **three** normalisation paths with different event ids (`dionaea.connection.smb` from mock/ingest vs `dionaea.connection.smb.accept` from the real collector) and different severity logic. |
| Remote sensor ingest | ✅/🟡 | `routes/ingest.py`, `remote_sensor/`, `sensor_agent/` | Works; no input validation (R7); sensor can set severity/attack_type/session id; two duplicate client scripts. |
| Static log upload | ✅ | `routes/upload.py` | Any logged-in role can upload; whole file read into memory before size check. |
| GeoIP (MaxMind GeoLite2) | 🟡 | `services/enrichment.py:42-56` | **Not MaxMind**: ip-api.com free tier, plain HTTP, 45 req/min, non-commercial licence; every attacker IP sent to a third party. |
| VirusTotal: IPs | 🟡 | `enrichment.py:59-84` | 15 s spacing, but retries on errors bypass the spacing (up to 3 calls in ~3 s); no daily-quota handling; GeoIP for *every* IP waits behind the VT throttle on the same single worker, so the map lags badly under load. |
| VirusTotal: file hashes | ❌ | `models.py:217-220` | Columns exist, never written. Dionaea stores MD5 only; Cowrie's SHA-256 is thrown away. |
| PostgreSQL storage | ✅ | `models.py`, `database.py` | No migrations (Alembic missing). |
| Redis broker | ❌ | — | Not used anywhere; in-process queue instead. |
| Dashboard (AdminLTE 3.2) | 🟡 | `frontend/dashboard.html` (2.6 k lines) | Looks polished. 24 h timeline 💥 (R2); `dark-theme.css` 404; Chart.js and globe.gl loaded from CDNs **unpinned, no SRI**. |
| ├ Attack timeline | 🟡 | `/api/dashboard/timeline` | 7 d / 30 d OK, 24 h 💥. |
| ├ Geo map | ✅ | `/api/dashboard/map` | Needs enrichment. |
| ├ Top IPs / usernames / passwords / commands | ✅ | `/top-attackers`, `/top-credentials`, `/cowrie-deep` | "Max severity" uses string `MAX()` (`'medium' > 'high'`). |
| └ Session viewer | 🟡 | `frontend/sessions.html` | Works, **stored XSS** (S1); attacker-profile page missing (R8). |
| Alert rules (configurable, severity) | 🟡 | `routes/alert_rules.py`, `log_collector.py:126-175` | CRUD + 4 session-counter conditions. **No port-scan rule.** Rule hits are *not persisted*; they only trigger notifications. "Fired" state is in memory (lost on restart). Any role can edit. Not applied to Dionaea. |
| Alert status workflow | 🟡 | `routes/alerts.py` | "Alerts" = any event with `severity == 'high'`, not rule hits. Statuses are `open / reviewed / false_positive / escalated`, not `new / acknowledged / resolved`. |
| Remediation steps | ✅ | `routes/remediation.py` | Static playbooks for 5 Cowrie attack types + context banners; Dionaea types fall back to a generic playbook. |
| Multi-channel notifications | 🟡 | `services/notifier.py` | Webhook, Telegram, SMTP implemented (not tested live). Any role can change targets (S5/S6); secrets in plaintext; Telegram HTML not escaped. |
| ML anomaly detection (Isolation Forest) | ✅ | `services/ml_detector.py` | Works. Retrains on *all* sessions every 10 min with row-by-row UPDATEs (won't scale); fixed 5 % contamination always flags ~5 %; `score_single_session()` heuristic is dead code. |
| RBAC admin / analyst / viewer | 💥 | `routes/users.py:33-41` is the only role check (+ CSV export) | Viewer ≈ admin for everything except user management and CSV. Frontend only hides the Users link. |
| Public anonymised dashboard | 🟡 | `routes/public.py`, `public.html` | No IPs/credentials/commands/remediation returned ✅. But: XSS via `attack_type` (S7); per-event feed with city + exact timestamp; map exposes per-IP coordinates (city centroid), contradicting the "country-level only" docstring. |
| Reports + CSV export | ✅ | `routes/reports.py` | CSV is vulnerable to formula injection (S15). |
| Data retention | 🟡 | `routes/retention.py`, `services/retention.py` | Works until R4; no input validation (negative days accepted); any role can change it and trigger purge. |
| Honeypot config page | 🟡 cosmetic | `routes/honeypot_config.py` | Saved, but **nothing reads it**: collectors use env/hardcoded values. "Test" = arbitrary TCP connect (S6). |
| Live WebSocket feed | ✅ | `routes/ws.py`, `services/broadcaster.py` | Sends full credentials/commands to every token holder regardless of role. |
| User management | ✅ | `routes/users.py`, `users.html` | Admin-only. No self-service password change. |
| Mock data / seed | 🟡 | `mock_cowrie/`, `mock_dionaea/` | Generators work but trickle 1 event per 10–20 s (`EVENTS_PER_SECOND` is ignored); **no seed script**, so a fresh dashboard is empty for a long time. Mock IPs are real-world addresses. |
| One-command setup | 💥 | `docker-compose.yml` | R1 + R11; no README. |

---

## 5. Security review

SQL injection: **none found** (see §3). Debug mode: **off** (no `--reload`, FastAPI `debug=False`). Cookies/sessions: **not used** (bearer tokens), so classic CSRF doesn't apply today; it will if auth moves to cookies.

| ID | Sev | Finding | Evidence | Verified |
|---|---|---|---|---|
| S1 | **Critical** | **Stored XSS in the session viewer from attacker-controlled honeypot data.** `username`, `password`, `command_input` and `download_url` are inserted into `.html()` unescaped; `download_url` also goes into `href` (allows `javascript:` URLs). Any SSH client can plant the payload; the JWT in `localStorage` is then stolen. | `frontend/sessions.html:935-937` | API returns payload raw ✅; sink by code |
| S2 | **Critical** | **JWT signing key is public** (tracked `backend/.env` + code default). `get_current_user` doesn't check the user exists or is active, so a forged token for *any* email works. | `config.py:14`, `backend/.env:4`, `auth.py:37-42` | Forged admin token → `/api/users` 200 ✅; non-existent user → 200 ✅ |
| S3 | **Critical** | **Default admin credentials** `admin@honeydash.local` / `admin`: hash committed in `.env`; code seeds `admin` if the hash is empty; documented in `docs/project_design_compliance_checklist.md`; shown on the login page in older commits. | `users.py:53-59`, `.env:6` | ✅ |
| S4 | **Critical** | **Secrets and infrastructure details in git history.** (a) `backend/.env` is tracked despite `.gitignore` (default secret key, sensor key, DB password). (b) `HoneyDash_Remote_Honeypot_Integration_Guide.docx` (added `cbfaa59`, deleted `d0acbc6`, still in history) contains the **real production sensor API key**, the dashboard VPS's public IP with ports 8000/8090, and **a third party's VPS IP, SSH port and username**. No VirusTotal/Telegram/SMTP/cloud keys found in history. | `git show cbfaa59` | ✅ |
| S5 | **High** | **Missing authorisation.** As `viewer` I could: create/disable/delete alert rules; mark alerts false-positive; change notification config and read the Telegram bot token; save retention `events_days=-5` and trigger purge (→ wipe all events); upload logs (inject data); save honeypot config; run the TCP probe. Also, pointing SMTP at an attacker host and pressing "test" would send the *stored* SMTP password there. | all routers except `users.py` | ✅ (each returned 200) |
| S6 | **High** | **SSRF / internal port scan.** `POST /api/notifications/test-webhook` POSTs to any saved URL; `POST /api/honeypot-config/test` opens a TCP connection to any host:port and reports open/closed. Both are available to viewers. | `notifications.py:94-108`, `honeypot_config.py:96-131` | `postgres:5432` → connected, `:6379` → refused ✅ |
| S7 | **High** | **More XSS sinks** fed by sensor/ingest/upload-controlled or third-party (ISP/WHOIS) data: `public.html:779` (`attack_type` on the **unauthenticated** page, same origin as the dashboard, so it can steal an analyst's token); `dashboard.html` (live feed 1476-1497, top attackers 1790-1796, sensors 1842, malware 2091-2093, repeat attackers 2348-2349, ML table 2480-2482, event modal 2524-2531); `alerts.html:488,607,761-769`; `sessions.html:641-659` incl. `onclick="viewSession('${s.session_id}')"`; `configuration.html:535,575`; `users.html:369` (quote not escaped inside `onclick`). The `escHtml` helpers don't escape quotes, so they're unsafe in attributes. | listed | `attack_type` with `<img onerror>` served raw by `/api/public/recent-activity` ✅ |
| S8 | **High** | **Exposure.** Stock compose publishes the honeypots and dashboard on `0.0.0.0` (fine on a dedicated honeypot VPS, wrong for local dev). History shows the backend `:8000` (incl. `/docs`) and dashboard were publicly reachable on the VPS. | `docker-compose.yml` | config ✅ |
| S9 | Medium | **Sensor ingest trust.** Default key in repo/config; non-constant-time compare; no schema validation (500s); a sensor can set arbitrary `severity`, `attack_type`, `session` (can hijack Cowrie session rows); no rate limit. | `ingest.py:37-42`, `log_collector.py:197-206` | default key accepted ✅ |
| S10 | Medium | **Token lifecycle.** 8 h tokens with no revocation; deactivated/deleted users keep access; JWT in `localStorage` (XSS → theft) and in the WS query string (ends up in access logs); the `role` claim is never used server-side. | `auth.py`, `ws.py` | deactivated viewer → 200 ✅ |
| S11 | Medium | **No login rate limiting / lockout.** | `routes/auth.py` | 25 failures then success ✅ |
| S12 | Medium | **CORS** `allow_origins=["*"]` + `allow_credentials=True` → any origin reflected with credentials. Limited impact with bearer tokens, but wrong. | `main.py:57-63` | `ACAO: https://evil.example` ✅ |
| S13 | Medium | **No security headers** (CSP, X-Frame-Options, nosniff, Referrer-Policy) on the served app. `nginx/honeydash.conf` adds some but is stale. | `frontend/nginx.conf` | ✅ |
| S14 | Medium | **Unpinned CDN scripts without SRI** on authenticated pages: `unpkg.com/globe.gl` (no version) and `cdn.jsdelivr.net/npm/chart.js` (no version); Leaflet pinned but no SRI. | `dashboard.html:1132`, `globe.html:249`, `public.html:525` | ✅ |
| S15 | Medium | **CSV/formula injection**: attacker-controlled usernames/passwords/commands are exported verbatim (server CSV + client-side session export). | `reports.py:333-410`, `sessions.html:965-985` | code |
| S16 | Medium | **Notification secrets** (SMTP password, Telegram token) stored in plaintext; the Telegram token is returned by `GET /api/notifications` to any role. | `notifications.py:30-43` | ✅ |
| S17 | Medium | **WebSocket over-sharing**: every new event (with credentials/commands) goes to every connected token, regardless of role. | `log_collector.py:306-331` | viewer received password ✅ |
| S18 | Low | Error detail leakage (raw SQL in purge errors, exception strings in upload results). | `routes/retention.py:66`, `upload.py:57` | ✅ |
| S19 | Low | Dependencies unpinned, no lockfile (caused R1); python-jose/ecdsa advisories (§3). | `requirements.txt` | ✅ |
| S20 | Low | pgAdmin default login `admin@honeydash.com` / `admin` and a fixed encryption key; DB password hardcoded in 4 files. Bound to 127.0.0.1, so lower risk. | `docker-compose.yml:28-39`, `pgadmin/*` | config |
| S21 | Low | **Public view precision**: per-event "recent activity" (city + exact timestamp + port) and per-IP lat/lng on the map. No IPs/credentials leak. Consider coarsening to country/hour. | `public.py:150-247` | ✅ |
| S22 | Low | Third-party data sharing: every attacker IP goes to ip-api.com over **plain HTTP** (and to VT if enabled). | `enrichment.py:46` | code |
| S23 | Info | Upload reads up to 50 MB into memory before checking size (nginx caps at 60 MB). | `upload.py:27-32` | code |

---

## 6. Dead code, duplicates, leftovers, gitignore

**Vendored frontend bloat (~114 MB of 122 MB unused):**
- `frontend/docs/` (33 MB AdminLTE documentation site, Jekyll), `frontend/build/` (AdminLTE SCSS/JS sources).
- `frontend/plugins/`: 51 of 60 plugin dirs are unused (used: bootstrap, chart.js, datatables(+bs4, responsive), fontawesome-free, icheck-bootstrap, jquery; ≈ 8 MB).
- `frontend/dist/js/demo.js`, `dist/js/pages/dashboard{,2,3}.js`, `dist/css/alt/*`, sourcemaps, AdminLTE demo images (`credit/*`, `photo*`, `prod-*`, `user*-*.jpg`, `avatar*.png`, `boxed-bg.*`).
- `frontend/dist/img/aisar.PNG`: a personal photo used as **every** user's sidebar avatar.

**Duplicates / stale:**
- `remote_sensor/forwarder.py` vs `sensor_agent/sensor.py` (same job; one per-event, one batched).
- `nginx/honeydash.conf`: proxies `/api` to `127.0.0.1:8000`, which compose no longer publishes → 502 if used.
- `docs/project_design_compliance_checklist.md`: outdated (says the frontend calls `:8000`; documents admin/admin).
- `frontend/register.html`: just a redirect to login. `README.md`: one line.

**Dead / leftover code:**
- `ml_detector.score_single_session()` (never called).
- `reports._sensor_clause_ev`, `reports._sensor_clause` (unused).
- `alerts._ensure_investigation_table` and the "column not yet migrated" `try/except` blocks (migration workarounds that also hide real errors).
- 13 unused imports, 3 unused locals; `SLEEP`/`EVENTS_PER_SECOND` in both mocks (ignored); compose still sets `EVENTS_PER_SECOND`.
- `honeypot_config` table/UI not consumed by anything.
- "Remember Me" checkbox on login is not wired.
- Duplicate filter construction in `events.list_events`.

**Should be untracked / gitignored:**
- `backend/.env` and `.claude/` (both already listed in `.gitignore` but still tracked → need `git rm --cached`).
- Add: `*.sqlite`, `cowrie*.json*`, `.pytest_cache/`, `.ruff_cache/`, `.coverage`, `htmlcov/`, `node_modules/`, `*.mmdb`, `.env*` (except `.env.example`).
- Fix: the global `dist/` and `build/` rules also match `frontend/dist`/`frontend/build` (why `dark-theme.css` never got committed). Scope them to Python build output.

---

## 7. Questions for you

1. **Is the GitHub repo public?** If so, treat everything in S4 as leaked.
2. **Is the VPS still running, and did it use the committed `.env`?** If yes, anyone could mint admin tokens (S2) and push data with the sensor key. Please shut it down or rotate `SECRET_KEY`, `SENSOR_API_KEY` and the admin password, and let your friend know their VPS address/SSH port/username are in the history.
3. **Rewrite git history** to purge the `.docx` and `.env`? It requires a force-push, so I won't do it without your explicit OK. Rotating is mandatory either way; purging is optional.
4. **Redis**: OK to drop it from scope? The in-process queue is fine for a single-node demo. If you want a broker for the report, I'd rather add it properly than fake it.
5. **GeoIP**: switch to **MaxMind GeoLite2** (local `.mmdb`, matches your FYP, no third-party sharing, works offline and in tests; needs a free MaxMind licence key) and drop ip-api.com?
6. **Alert statuses**: rename to your FYP's `new / acknowledged / resolved`, or keep the current `open / reviewed / false_positive / escalated`? Should alerts become real rule hits (an `alerts` table), not "every high-severity event"?
7. **Viewer role**: what may a logged-in viewer see? My proposal: read-only, same redaction as public for credentials/commands/payloads/download URLs, IPs masked (e.g. `203.0.113.x`), no remediation, no config pages.
8. **Pruning AdminLTE** to the ~8 MB actually used: OK?
9. Do you still have **`dark-theme.css`** (laptop/VPS)? Otherwise I'll drop the link (pages look fine without it).
10. **Attacker profile page**: build `attacker.html` (the API exists) or remove the button?
11. Keep the **remote "friend" sensor** feature and its custom `remote.*` event format?
12. Replace the personal **avatar photo** with a generic one?
13. Your **FYP proposal/report/requirements PDFs aren't in the repo**. If you want them cross-checked, drop them in `docs/fyp/` (or tell me to ignore them).

---

## 8. Proposed plan (needs your go-ahead)

Work on a new branch (e.g. `portfolio-cleanup`) with small commits; no framework switch (FastAPI is a fine choice for this). Phases reordered from your brief, because the app can't boot and the security issues touch the same code as the pipeline fixes.

**P0: Safe to run (first)**
1. Untrack `backend/.env` and `.claude/`; new `.env.example` with no usable secrets; app **refuses to start** with a default `SECRET_KEY`/sensor key; remove the `admin` fallback (generate a random first-run password and print it once, or require it in `.env`).
2. Pin dependencies with a lockfile (`sqlalchemy[asyncio]`, replace python-jose with PyJWT).
3. Compose: everything on `127.0.0.1` by default; honeypots behind an opt-in profile; backend no longer `depends_on` them; drop or opt-in pgAdmin; healthchecks; `.env`-driven DB password.
4. Seed script with realistic Cowrie/Dionaea samples (+ pre-baked geo so the map works offline), so `docker compose up` gives a populated dashboard.

**P1: Security**
5. Fix every XSS sink: one shared `escapeHtml` that also escapes quotes, safe URL rendering, remove inline `onclick` with data, add a strict CSP; vendor or pin CDN libs with SRI.
6. Real RBAC: `require_role()` dependency on every route; viewer read-only + server-side redaction; public = aggregated only; WS filtered by role.
7. Auth hardening: per-request user/is_active check, login rate limit, shorter tokens, CORS allow-list, security headers.
8. SSRF: admin-only, URL allow-list / block private ranges for webhooks; drop or restrict the TCP test.
9. Pydantic schema for ingest, constant-time key compare; CSV formula escaping; encrypt or at least never return notification secrets.

**P2: Pipeline correctness**
10. R2–R7, R9, R10: 24 h timeline, rotation-safe tailer (inode check), idempotent counters, Dionaea multi-login, retention cascade + validation, Dionaea → rule engine, one normaliser with consistent event ids, Cowrie downloads → `malware_samples`, structured logging.
11. Enrichment: separate GeoIP and VT queues; VT hash lookups for malware; strict 4/min limiter incl. retries + daily quota; never called in tests.
12. Alembic migrations (baseline from the current schema).

**P3: Tests**: pytest + Postgres test container: parsers (realistic Cowrie/Dionaea samples), normaliser idempotency, enrichment with mocked GeoIP/VT, rule evaluation, RBAC/redaction matrix (viewer & public never see sensitive fields), main API endpoints, public anonymisation.

**P4: Finish or cut** (after your answers to §7): alert statuses + persisted rule hits, port-scan rule, attacker page, honeypot-config wiring (or remove), dedupe sensor scripts, prune AdminLTE, remove dead code, ruff + ruff-format + pre-commit.

**P5: Docs & CI**: README (what/why, mermaid architecture, setup, connecting a real honeypot safely, limitations, screenshots placeholder); refresh the compliance checklist; GitHub Actions: lint, tests, `pip-audit`, Trivy image scan.
