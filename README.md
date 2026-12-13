# HoneyDash

[![CI](https://github.com/aisarmika/HoneyDash/actions/workflows/ci.yml/badge.svg)](https://github.com/aisarmika/HoneyDash/actions/workflows/ci.yml)

A real-time honeypot intelligence dashboard. HoneyDash collects attack data from
[Cowrie](https://github.com/cowrie/cowrie) (SSH/Telnet) and
[Dionaea](https://github.com/DinoTools/dionaea) (multi-protocol) honeypots, and from remote
sensors through an ingest API. It normalises everything into one event model, enriches attacker
IPs (offline GeoIP, rate-limited VirusTotal), raises rule-based and ML-flagged alerts, and shows
it all live in a browser.

It also works inside a company network: [OpenCanary](https://github.com/thinkst/opencanary)
decoys placed among real machines report to HoneyDash, and any contact with one is treated as a
likely intrusion. `make lab` builds a small company network in Docker to show this
([lab/README.md](lab/README.md)).

Final-year project (cybersecurity), Universiti Utara Malaysia.

![Dashboard](docs/screenshots/dashboard.png)

## Features

- **Live dashboard**: KPIs, timelines, protocol/attack mix, geo map, heatmap and a live event
  feed over WebSocket, filterable per sensor.
- **Collectors**: tails Cowrie's `cowrie.json` (rotation-safe) and polls Dionaea's SQLite
  database (all login attempts per connection, captured binaries → malware samples).
- **Remote ingest API**: any honeypot can post events in batches
  ([docs/ingest-api.md](docs/ingest-api.md)); [`sensor/forwarder.py`](sensor/) ships a remote
  Cowrie or OpenCanary log over HTTPS. Event families `cowrie.*`, `dionaea.*`, `opencanary.*`
  and `web.*` are understood.
- **A key per sensor**: each registered sensor has its own key, which decides its name and
  zone, so a stolen key can only speak for its own sensor. Keys are stored as hashes and can be
  replaced or revoked one at a time. Sensors send heartbeats, and a *Sensor Silent* alert fires
  when a decoy goes quiet.
- **Internal decoys**: sensors named in `INTERNAL_SENSORS` (default `decoy-*`) sit inside your
  network. Everything they report is high severity, raises an *Internal Decoy Contact* alert,
  is marked as a decoy in the UI and never appears on the public page.
- **Idempotent pipeline**: a replayed log or a retried batch never double-counts.
- **Enrichment**: MaxMind GeoLite2 (local `.mmdb`, no third-party lookups) and VirusTotal
  through a queue that respects the free tier (4 requests/min, daily quota).
- **Alerting**: configurable rules (failed logins, successful login, commands, downloads,
  port scans across sessions), alert triage (*new → acknowledged → resolved*, with notes), and
  notifications by webhook, email or Telegram.
- **Anomaly detection**: an Isolation Forest scores sessions every 10 minutes.
- **Investigation**: session timelines mapped to kill-chain stages and MITRE ATT&CK, attacker
  profiles, remediation playbooks, CSV export and printable reports.
- **Roles**: *viewer* (read-only, credentials/commands/URLs redacted, IPs masked to /24),
  *analyst* (full data, triage, attacker profiles), *admin* (users, rules, notifications,
  retention, log upload).
- **Public page**: an anonymised, aggregated view (`/public.html`) for non-technical visitors.

| Alert investigation | Session (viewer, redacted) | Attacker profile |
| --- | --- | --- |
| ![Alert investigation](docs/screenshots/alert-investigation.png) | ![Session viewer](docs/screenshots/session-viewer-redacted.png) | ![Attacker profile](docs/screenshots/attacker-profile.png) |

| 3D attack globe | Public page | Data sources |
| --- | --- | --- |
| ![Globe](docs/screenshots/globe.png) | ![Public page](docs/screenshots/public.png) | ![Data sources](docs/screenshots/data-sources.png) |

Screenshots show the built-in demo data: every IP is from the documentation ranges
(RFC 5737/3849) and every location is fictional.

## Architecture

```mermaid
flowchart LR
    subgraph Sensors
        C[Cowrie<br/>cowrie.json]
        D[Dionaea<br/>dionaea.sqlite]
        R[Remote honeypot<br/>sensor/forwarder.py]
        O[Internal decoys<br/>OpenCanary + forwarder]
        S[Demo simulator]
    end

    subgraph Backend["Backend (FastAPI)"]
        CC[Cowrie collector<br/>rotation-safe tailer]
        DC[Dionaea collector]
        IN["/api/ingest/batch<br/>X-Sensor-Key"]
        N[Normaliser]
        ST[(Event store<br/>PostgreSQL)]
        RE[Rule engine]
        EQ[Enrichment queues]
        ML[Isolation Forest<br/>every 10 min]
        NT[Notifier<br/>webhook / email / Telegram]
        WS[WebSocket broadcaster<br/>role-filtered]
        API[REST API<br/>RBAC + redaction]
    end

    GEO[(GeoLite2 .mmdb)]
    VT[VirusTotal API<br/>4/min, daily quota]
    UI[Browser<br/>nginx + static UI]

    C --> CC --> N
    D --> DC --> N
    R -- HTTPS --> IN --> N
    O -- HTTPS --> IN
    S --> IN
    N --> ST
    ST --> RE --> NT
    ST --> EQ
    EQ --> GEO
    EQ --> VT
    ST --> ML
    RE --> WS
    ST --> WS
    API --> ST
    UI <--> API
    UI <--> WS
```

| Part | Technology |
| --- | --- |
| Backend | Python 3.12, FastAPI, SQLAlchemy 2 (async) + asyncpg, Alembic, scikit-learn |
| Database | PostgreSQL 16 |
| Frontend | AdminLTE 3 / Bootstrap 4, Chart.js, Leaflet, globe.gl, all served locally |
| Packaging | Docker Compose; every port is bound to `127.0.0.1` |

## Quick start (demo data, nothing exposed)

Requirements: Docker with Compose v2, Python 3 (only to generate `.env`), `make`.

```bash
git clone https://github.com/aisarmika/HoneyDash.git
cd HoneyDash
make env     # writes .env with random secrets and prints the first admin login
make demo    # dashboard + 7 days of demo data + a live attack simulator
```

Open <http://127.0.0.1:8090> and sign in with the printed credentials. Change the password
(key icon next to your name), then remove `ADMIN_INITIAL_PASSWORD` from `.env`.

The public page is at <http://127.0.0.1:8090/public.html>.

Other targets:

| Command | What it does |
| --- | --- |
| `make up` | Dashboard only (db + backend + frontend), no data |
| `make honeypots` | Also start Cowrie and Dionaea, bound to `127.0.0.1` only |
| `make geoip` | Download GeoLite2 (needs a free MaxMind account; see below) |
| `make lab` / `make lab-attack` | A company network with OpenCanary decoys / a scripted intruder ([lab/README.md](lab/README.md)) |
| `make down` / `make clean` | Stop / stop and delete all data volumes |
| `make test` | Run the test suite (starts a throwaway PostgreSQL container) |
| `make lint` | Ruff lint and format check |

### GeoIP

Without GeoLite2 files enrichment is skipped (the demo data has its own fictional locations).
For real attacks, create a free account at <https://www.maxmind.com/en/geolite2/signup>, put
`GEOIPUPDATE_ACCOUNT_ID` and `GEOIPUPDATE_LICENSE_KEY` in `.env`, run `make geoip`, then restart
the backend. Lookups are local, so no attacker IP leaves the machine to be geolocated (only
VirusTotal, if you enable it, receives IPs).

### VirusTotal

Optional. Set `VIRUSTOTAL_API_KEY` in `.env`. Lookups go through a queue limited to
`VT_REQUESTS_PER_MINUTE` (default 4) and `VT_DAILY_QUOTA` (default 500), and results are cached
for `ENRICHMENT_CACHE_HOURS`. The tests never call VirusTotal.

### Configuration

All settings are environment variables, documented in [`.env.example`](.env.example). The
backend refuses to start with missing or placeholder secrets, and there is no default admin
password.

## Connecting a real honeypot safely

A honeypot is deliberately vulnerable-looking software that invites attackers in. Treat the
machine it runs on as hostile.

1. **Run the honeypot on a separate, disposable host** (a cheap VPS), never on the machine
   that runs HoneyDash and never on a network with anything you care about.
2. **Keep HoneyDash private.** It binds to `127.0.0.1`. To reach it from elsewhere, use an SSH
   tunnel or a VPN (e.g. WireGuard/Tailscale), not a public port.
3. **Ship logs out, never pull in.** On the honeypot host, run
   [`sensor/forwarder.py`](sensor/README.md): it reads `cowrie.json` and posts batches to
   `/api/ingest/batch` over HTTPS with the sensor's own key (register it under *Data sources*;
   keep it in a file readable only by the forwarder's user). The honeypot never gets database
   or dashboard credentials.
4. **Expose only the ingest path**, if HoneyDash must be reachable from the sensor at all:
   a reverse proxy with TLS that forwards `/api/ingest/` and nothing else, ideally restricted
   to the sensor's IP. Request bodies are size-limited and validated.
5. **Run the honeypot as an unprivileged user** in a container, redirect port 22 → 2222 with
   the firewall rather than running as root, and keep real SSH on another port with key-only
   login.
6. **Don't publish raw data.** Captured passwords and commands can contain other people's
   credentials and malware URLs; share only the anonymised public page.
7. **Revoke the sensor's key** if the honeypot host is ever compromised (assume it will be);
   the other sensors keep working.

`HONEYPOT_BIND=0.0.0.0` in `.env` makes the bundled Cowrie/Dionaea containers reachable from
the network. Only do that on an isolated, disposable host.

## Inside a company network

Internet honeypots mostly catch bots. Inside a network it is the other way round: no
legitimate user has a reason to touch a decoy, so a single login attempt on one is worth an
alert. Nothing needs to be exposed to the internet for this.

- **Decoys** are small hosts (a VM, a Raspberry Pi, a container) running OpenCanary with
  believable services: a NAS login page among file servers, SSH and MySQL among database
  servers. Put one or two in each subnet or VLAN and leave them out of asset inventories.
- **Each decoy pushes its own log** to HoneyDash with `sensor/forwarder.py`
  (`LOG_FORMAT=opencanary`), using its own key. HoneyDash never connects to a decoy.
- **Each decoy sends a heartbeat** every minute. A decoy that stops (powered off, unplugged,
  or tampered with) raises *Sensor Silent* after 10 minutes, so silence is not mistaken for
  safety.
- **HoneyDash stays on the management network**, reachable by analysts over the VPN; the
  decoys only need to reach its ingest URL through the firewall.
- **Zones**: a registered decoy is internal because its key says so (unregistered sensors:
  names matching `INTERNAL_SENSORS`). Internal events are always high severity, the
  *Internal Decoy Contact* rule alerts once per session, alerts and sessions can be filtered by
  zone, and the public page leaves them out. Private addresses are never sent to GeoIP or VirusTotal.

`make lab` runs all of this on one machine: staff and server networks with no route out, two
decoys, their forwarders, and `make lab-attack` for an intruder that scans and guesses
passwords. See [lab/README.md](lab/README.md).

## Development

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install --require-hashes -r backend/requirements.txt -r backend/requirements-dev.txt
make test          # or: TEST_DATABASE_URL=postgresql+asyncpg://... python -m pytest
make lint
pip install pre-commit && pre-commit install   # ruff, whitespace, secret scanning on commit
```

CI (`.github/workflows/ci.yml`) runs ruff, shellcheck, the test suite against PostgreSQL,
`pip-audit` on both lockfiles, checks that both compose setups parse, and builds the dashboard,
forwarder and lab decoy images and scans them (and the repository, for secrets) with Trivy.

- Schema changes go through Alembic (`backend/migrations`); migrations run at startup.
- Dependencies are pinned with hashes in `backend/requirements.txt` and
  `backend/requirements-dev.txt` (compiled with pip-tools from the `.in` files).
- Frontend libraries are vendored; see [frontend/vendor/VERSIONS.md](frontend/vendor/VERSIONS.md)
  and `scripts/vendor.sh`.
- The page scripts live in `frontend/js/`; nginx sends a strict Content-Security-Policy
  (`script-src 'self'`), so inline scripts and `on*=` handlers will not run.

Repository layout:

```
backend/            FastAPI app: routes/, services/ (collectors, pipeline, enrichment,
                    alerting, ML, notifier), demo/ (seed + simulator), migrations/
frontend/           Static UI served by nginx: *.html, js/, vendor/, nginx.conf
sensor/             Log forwarder for a honeypot or decoy on another host (+ Dockerfile)
lab/                Decoy lab: company networks, OpenCanary decoys, scripted intruder
tests/              pytest suite against PostgreSQL (no network)
docs/               Ingest API, design checklist, project status, screenshots
scripts/            init_env.py, test.sh, vendor.sh
```

## Limitations

- **Single node.** Collectors, queues and the WebSocket hub run in one backend process; it is
  not meant to scale horizontally.
- **Bots, mostly.** Internet-facing SSH honeypots see overwhelmingly automated traffic.
  Classification is rule-based (attack type from the event mix) and the anomaly model is
  unsupervised, so "anomalous" means unusual, not necessarily human or malicious. Internal
  decoys don't have this problem, but they only see what reaches their own subnet.
- **The shared key still exists.** `SENSOR_API_KEY` (used by the demo) lets unregistered
  sensors name themselves; it cannot use a registered sensor's name, but leave it empty once
  every real sensor has its own key.
- **Sensor keys are bearer secrets.** Someone who copies a decoy's key can send false events
  as that decoy until the key is revoked; mutual TLS would bind a sensor to its host.
- **The lab is not a router.** Docker cannot route between internal networks, so the lab's
  intruder has an address on both; in a real network a router or firewall sits in between.
- **GeoIP is approximate**, and cloud/VPN exit nodes hide the real origin.
- **VirusTotal's free tier** limits lookups to a few hundred per day; most IPs stay unchecked
  on a busy sensor.
- **No TLS inside the stack.** It is designed for `127.0.0.1`; put a TLS reverse proxy in front
  if you expose anything.
- **Browser sessions use bearer tokens in `localStorage`.** The strict CSP and output escaping
  limit XSS, but cookies with `HttpOnly` would be stronger.
- **Dionaea sessions are connection-level**, and Cowrie sessions are reconstructed from
  events; there is no keystroke (TTY) replay.

## Future work

- **A web application honeypot** to attract human attackers rather than bots (fake login
  portals, admin panels, vulnerable-looking forms). The ingest API already accepts a `web.*`
  event family (`web.request`, `web.login`, `web.form`, `web.exploit`, `web.upload`,
  `web.command`), which the demo simulator already uses; a real web honeypot only needs to
  post those events ([docs/ingest-api.md](docs/ingest-api.md)).
- **Honeytokens**: fake credentials, API keys and documents planted on real machines, which
  alert when used.
- **SIEM export** (syslog/CEF/JSON) so alerts can feed Wazuh, Splunk or Elastic.
- Session replay for Cowrie TTY logs.
- Supervised classification of human vs. automated sessions.
- STIX/TAXII export of indicators.

## Licence and credits

No licence has been chosen for HoneyDash's own code yet. Third-party components keep their
licences, listed in [frontend/vendor/VERSIONS.md](frontend/vendor/VERSIONS.md). GeoLite2 data
is © MaxMind and requires accepting their licence. Map tiles © OpenStreetMap contributors.
