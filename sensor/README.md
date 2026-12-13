# Remote sensor forwarder

`forwarder.py` ships a sensor's JSON log from another machine to HoneyDash's
ingest API: a Cowrie honeypot's `cowrie.json`, or an
[OpenCanary](https://github.com/thinkst/opencanary) decoy's log. It uses only
the Python standard library (3.9+).

Before running a honeypot on the internet, read
[Connecting a real honeypot safely](../README.md#connecting-a-real-honeypot-safely).

## How it works

- Tails the log, follows log rotation and truncation.
- Sends batches of up to 200 events to `POST /api/ingest/batch` with the
  `X-Sensor-Key` header, over HTTPS.
- With a registered sensor's own key, sends a heartbeat every
  `HEARTBEAT_SECONDS` while the log file exists, so HoneyDash can tell a quiet
  sensor from a dead one (see
  [heartbeats](../docs/ingest-api.md#heartbeats)).
- Saves its read position in `STATE_FILE` only after HoneyDash accepted a
  batch. Failed sends are retried with backoff; HoneyDash de-duplicates
  events, so a retry never double-counts.
- On first start it forwards only new events (`FORWARD_EXISTING=1` sends the
  existing file too).

## Settings (environment variables)

| Variable | Meaning |
| --- | --- |
| `HONEYDASH_URL` | Base URL of the dashboard, `https://…` (plain HTTP is refused unless `ALLOW_HTTP=1`) |
| `SENSOR_API_KEY_FILE` | File containing the sensor's key (preferred over `SENSOR_API_KEY`). Register the sensor on *Data sources → Sensors and keys* to get its own key; the shared `SENSOR_API_KEY` also works for unregistered sensors |
| `LOG_FORMAT` | `cowrie` (default) or `opencanary` |
| `LOG_PATH` | Path to the log (`COWRIE_LOG_PATH` is still read for Cowrie) |
| `SENSOR_NAME` | Name shown in the dashboard, e.g. `cowrie-vps-01`. Required for OpenCanary. With a registered sensor's key, HoneyDash uses the registered name instead; with the shared key, name decoys `decoy-…` so they count as internal |
| `HEARTBEAT_SECONDS` | How often to send a heartbeat (default `60`; `0` turns it off). Only registered sensors' heartbeats count |
| `STATE_FILE` | Where the read position is kept (default `./forwarder.state.json`) |

## Running it as a service

Run it as its own unprivileged user that can read the Cowrie log, not as root:

```ini
# /etc/systemd/system/honeydash-forwarder.service
[Unit]
Description=HoneyDash sensor forwarder
After=network-online.target

[Service]
User=honeydash-fwd
Environment=HONEYDASH_URL=https://honeydash.example.org
Environment=SENSOR_API_KEY_FILE=/etc/honeydash/sensor.key
Environment=COWRIE_LOG_PATH=/home/cowrie/cowrie/var/log/cowrie/cowrie.json
Environment=SENSOR_NAME=cowrie-vps-01
Environment=STATE_FILE=/var/lib/honeydash-fwd/state.json
StateDirectory=honeydash-fwd
ExecStart=/usr/bin/python3 /opt/honeydash/forwarder.py
Restart=always
RestartSec=10
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

`/etc/honeydash/sensor.key` should be `chmod 600` and owned by `honeydash-fwd`.
If the sensor host is compromised, revoke its key in HoneyDash; the other
sensors keep working.

## Container image

`sensor/Dockerfile` builds the same script into a small non-root image, used by
the [decoy lab](../lab/README.md):

```sh
docker build -t honeydash-forwarder sensor/
```

## Internal decoys (OpenCanary)

Register the decoy as an *internal* sensor in HoneyDash and put its key on
the decoy host. Point OpenCanary's file logger at a path the forwarder can
read, then run the forwarder with `LOG_FORMAT=opencanary`,
`LOG_PATH=<that file>` and `SENSOR_NAME=decoy-<name>`. The decoy only needs to
reach HoneyDash's ingest URL; nothing needs to reach the decoy except the
network it is guarding.

## Other sources

Anything that can POST JSON can be a sensor: see
[docs/ingest-api.md](../docs/ingest-api.md) for the event format, including the
`web.*` family meant for a web-application honeypot.
