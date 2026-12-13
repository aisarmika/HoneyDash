# Decoy lab: HoneyDash inside a company network

Internet honeypots mostly catch bots. Inside a company network the picture is
reversed: nobody has a reason to touch a decoy, so any contact with one is a
strong sign that someone is already inside and looking around.

This lab builds a small company network in Docker on your machine, places two
[OpenCanary](https://github.com/thinkst/opencanary) decoys in it, and lets a
scripted intruder loose on a staff laptop. Every step of the intrusion shows
up in HoneyDash as a high-severity alert.

```
 corp-staff 10.66.10.0/24              corp-servers 10.66.20.0/24
┌──────────────────────────────┐      ┌──────────────────────────────┐
│ laptop-hr-17   10.66.10.23 ──┼──────┼── 10.66.20.23  (same laptop)  │
│ (the intruder)               │      │                               │
│ decoy-nas-01   10.66.10.50   │      │ decoy-db-01    10.66.20.30    │
│ NAS web login, FTP           │      │ SSH, MySQL, Redis             │
└──────────────┬───────────────┘      └──────────────┬────────────────┘
          log volume                            log volume
               │                                     │
┌──────────────┴─────────── lab-ingest ──────────────┴────────────────┐
│ fwd-decoy-nas-01      fwd-decoy-db-01   ──►   HoneyDash backend      │
└──────────────────────────────────────────────────────────────────────┘
```

On start, a one-shot `lab-keys` container registers both decoys as internal
sensors and writes each one's key to a volume; each forwarder mounts only its
own decoy's key. The lab does not use the shared `SENSOR_API_KEY`.

## Run it

```sh
make lab          # HoneyDash + the decoys (first run builds three small images)
make lab-attack   # the intruder: discovery, port scan, password guessing
```

Then open <http://127.0.0.1:8090> and sign in (the admin password is in
`.env`). You will see:

- **Alerts**: one "Internal Decoy Contact" alert per decoy the intruder
  touched, plus any other rule it tripped (the Redis commands also count as
  command execution).
- **Sessions**: the laptop's activity per decoy, all high severity: the
  SSH, MySQL, NAS and FTP passwords it tried and the Redis commands it ran.
- **Dashboard**: the two decoys in the sensor strip, marked as internal,
  with a key icon: they report with their own keys.
- **Configuration → Data sources**: both decoys under *Sensors and keys*,
  with the time of their last heartbeat.
- **Public page**: nothing. Activity inside the network is never published.

`make lab-attack` can be run as often as you like. `make lab-down` stops
everything and keeps the data; `make clean` deletes it.

To see a decoy go dark, stop one forwarder
(`docker compose -f docker-compose.yml -f lab/compose.yml stop fwd-decoy-nas-01`).
About ten minutes later a *Sensor Silent* alert names the decoy. `make lab`
starts it again.

## Why it is safe to run

- Nothing in the lab is published on the host. The only published port is
  the dashboard's, on 127.0.0.1, as in the normal setup.
- `corp-staff` and `corp-servers` are internal Docker networks: no route to
  the internet or to your LAN, and the host itself has no address on them, so
  nothing in the lab can reach services running on your machine.
- The decoys and the intruder never share a network with HoneyDash. Each
  decoy writes its log to a volume; a forwarder on a separate network reads
  it (read-only) and posts it to the backend.
- Each forwarder holds only its own decoy's key, read-only. A key cannot be
  used to report as the other decoy, and either can be revoked on its own.
- The decoys run as an unprivileged user on a read-only filesystem with no
  capabilities. The intruder keeps one capability, `NET_RAW`, for nmap.
- The addresses are private, so they are never sent to GeoIP or VirusTotal.

## How this maps to a real network

| In the lab | In a company |
| --- | --- |
| `corp-staff`, `corp-servers` | VLANs or subnets: offices, servers, management |
| a decoy container | a small VM or a Raspberry Pi with OpenCanary, on a spare address in each subnet |
| forwarder next to the decoy | the same `sensor/forwarder.py` on the decoy host, sending HTTPS out to HoneyDash |
| `lab-ingest` | the management network: HoneyDash is reachable only from there (and over VPN), never from the internet |
| the intruder laptop | anyone or anything that should not be scanning or logging in |

Three things make it work:

1. **Identity**: each decoy is registered as an internal sensor and has its
   own key, which decides its name and zone. Internal events are always high
   severity, raise the "Internal Decoy Contact" rule and never appear on the
   public page. Heartbeats tell a quiet decoy from a dead one.
2. **Placement**: decoys only need to be reachable from the network they
   guard. They send to HoneyDash; HoneyDash never connects to them.
3. **Believability**: give decoys names and services that fit the subnet
   (a NAS among file servers, a database among servers), and leave them out
   of asset inventories so that no legitimate tool touches them.

## Files

| File | Purpose |
| --- | --- |
| `compose.yml` | the networks, key provisioning, decoys, forwarders and intruder (an overlay on `docker-compose.yml`) |
| `opencanary/Dockerfile` | OpenCanary from hash-pinned `requirements.txt`, run as non-root |
| `opencanary/decoy-*.json` | each decoy's OpenCanary configuration |
| `intruder/scenario.sh` | the scripted intrusion |
| `../sensor/Dockerfile` | the forwarder image |

To add a decoy, copy one of the `decoy-*` and `fwd-decoy-*` service pairs in
`compose.yml`, give it a new config file and its own log and state volumes,
add `<name>:internal` to the `lab-keys` command, and point the forwarder's key
mount at the new name (`subpath`).

## Recording a demo

1. `make lab`, sign in, and open the dashboard and the Alerts page side by side.
2. In a terminal next to them, run `make lab-attack PAUSE=5` (seconds between
   steps; the default is 2).
3. Alerts arrive live as each step runs.
