# Ingest API

Any sensor that can send JSON over HTTPS can report to HoneyDash: the bundled
[forwarder](../sensor/README.md) (Cowrie honeypots and OpenCanary decoys), a
Dionaea relay, or a honeypot you write yourself (for example a fake login page
aimed at human attackers).

A sensor whose name matches `INTERNAL_SENSORS` (default `decoy-*`) counts as an
internal decoy: everything it reports is high severity, raises the
"Internal Decoy Contact" alert and is left out of the public page.

Every event goes through the same pipeline as locally collected data:
normalised, de-duplicated, stored, checked against the alert rules,
geolocated, and pushed to the live feed.

## Authentication

Set `SENSOR_API_KEY` in `.env` (at least 24 characters; `scripts/init_env.py`
generates one) and send it on every request:

```
X-Sensor-Key: <SENSOR_API_KEY>
```

If `SENSOR_API_KEY` is empty, the ingest API is switched off (`503`). A wrong
key returns `401`. The key is a shared secret, so only send it over HTTPS.

## Endpoints

| Method and path | Body | Response (`202`) |
| --- | --- | --- |
| `POST /api/ingest/event` | one event object | `{"accepted": 1, "ignored": 0, "duplicate": false}` |
| `POST /api/ingest/batch` | array of up to 500 events | `{"accepted", "ignored", "rejected", "total", "errors": [{"index", "error"}]}` |

The request body is capped at 5 MB. In a batch, each event is validated on its
own: one bad event does not reject the rest. `errors` lists up to 10 problems
by array index.

- **accepted**: the event was stored. Replays of an event that is already
  stored count as accepted but change nothing, so resending is always safe.
- **ignored**: the event is valid but its type is not recorded. For example,
  Cowrie's `cowrie.client.kex` and `cowrie.log.closed` are ignored.
- **rejected**: the event failed validation. Do not retry it unchanged.

## Event envelope

| Field | Type | Notes |
| --- | --- | --- |
| `eventid` | string, **required** | dotted lower-case family, e.g. `web.login.failed` (`^[a-z][a-z0-9_-]*(\.[a-z0-9_-]+){1,4}$`) |
| `src_ip` | string, **required** | attacker IPv4 or IPv6 address |
| `timestamp` | ISO 8601 string or epoch seconds | UTC. If missing, the server uses its receive time. Future times are clamped to now. |
| `session` | string | groups events from one connection (`[A-Za-z0-9._:-]`, up to 128 characters). If missing, events from the same sensor and IP are grouped into 30-minute buckets. |
| `sensor` | string | sensor name shown in the dashboard (`[A-Za-z0-9._-]`, up to 64 characters). Default `remote`. |
| `src_port`, `dst_port` | integer 0–65535 | |
| `protocol` | string | e.g. `ssh`, `http`, `smb` |
| `username`, `password` | string | captured credentials |
| `input` (or `command`) | string | a command the attacker ran |
| `url` | string | a download or exploit URL |
| `sha256`, `md5` | hex string | hash of a captured file (it becomes a malware sample) |
| `size` | integer | file size in bytes |
| `severity` | `low` / `medium` / `high` | optional override |
| `attack_type` | string | optional label, up to 64 characters |

Extra fields are allowed and kept in the event's raw JSON. They are visible to
analysts and hidden from viewers. The server truncates long values.

## Event families

### `cowrie.*`

Send Cowrie's own JSON log records as they are; they are mapped exactly like
the local collector maps them:

- `cowrie.session.connect`
- `cowrie.login.failed` and `cowrie.login.success`
- `cowrie.command.input` and `cowrie.command.failed`
- `cowrie.session.file_download` and `cowrie.session.file_upload`
- `cowrie.direct-tcpip.request`
- `cowrie.session.closed`

All other Cowrie event types are ignored.

### `dionaea.*`

- `dionaea.connection.<protocol>`: a connection, e.g. `dionaea.connection.smb`
- `dionaea.login.<protocol>`: one credential attempt (`username`, `password`)
- `dionaea.download.offer`: the attacker offered a file (`url`)
- `dionaea.download.complete`: a file was captured (`md5`, optional `sha256`, `url`)

### `opencanary.*`: internal decoys

The forwarder (`LOG_FORMAT=opencanary`) wraps each OpenCanary log record as
`opencanary.<logtype>`, with `src_ip` from `src_host`, `timestamp` from
`utc_time`, the ports, and OpenCanary's `logdata` object unchanged. HoneyDash
maps the log type:

| `logtype` | Becomes | Counted as |
| --- | --- | --- |
| 2000, 3001, 4002, 6001, 7001, 8001, 9001, 9002, 12001, 20001 | `<Protocol> Brute Force` (FTP, web, SSH, Telnet, proxy, MySQL, MSSQL, VNC, MongoDB) | login attempt |
| 14001 | `RDP Probe`, or `RDP Brute Force` if a user name was sent | probe / login attempt |
| 3000, 3002 | `Web Probe` (`url` from `PATH`) | probe |
| 4000 | `SSH Connect` | probe |
| 6002, 9003, 18001–18005 | `<Protocol> Probe` (TCP banners are named by port) | probe |
| 5001–5005 | `Port Scan`, `Nmap … Scan` | scan |
| 17001 | `Redis Command` (`CMD ARGS`); an empty line is a `Redis Probe` | command |
| 16001 | `Git Repository Access` | medium |
| 5000 | `SMB File Access` | high |
| 19001 | `LLMNR Poisoning` | high |
| 10001, 11001, 13001, 15001 | TFTP, NTP, SNMP and SIP probes | probe |
| anything else from 2000 up | `Decoy Interaction` | medium |

MySQL clients send a salted hash rather than the password, so for MySQL only
the user name is stored (the hash stays in the raw event).

Start-up messages (1000–1006), the SSH version banner (4001), the FTP
"auth started" line (2001) and HTTP redirects (3003) are ignored. Events
without a session are grouped per decoy and source address in 30-minute
windows.

### `web.*`: web-application honeypots

This family is for a web honeypot, such as a fake admin panel, a fake login
page or a fake API. It is the best way to catch people rather than scanners.

| `eventid` | Meaning | Counted as |
| --- | --- | --- |
| `web.request` | a request to the honeypot | probe (low) |
| `web.login.failed` / `web.login.success` | a form login attempt | login attempt / successful login |
| `web.form.submit` | any other form submission | medium |
| `web.exploit` | a recognised exploit payload | high |
| `web.upload` | a file upload (`sha256` and `size`) | malware sample |
| `web.command` | a command sent to a fake shell or console | command |

Put request details in extra fields (`method`, `path`, `status`,
`user_agent`, `referer`, `form`). Use a stable `session` per visitor, such as
a cookie value, so one person's actions appear as a single session.

### Other families

Any other `eventid` is accepted from an authenticated sensor and classified
by its fields:

- `username` or `password`: a login attempt (a successful login if `success: true`)
- `input`: a command
- a hash: a download

`attack_type` and `severity` are used if you supply them.

## Example

```bash
curl -sS https://honeydash.example.org/api/ingest/batch \
  -H "X-Sensor-Key: $SENSOR_API_KEY" -H "Content-Type: application/json" \
  -d '[{"eventid":"web.login.failed","src_ip":"203.0.113.7","session":"c0ffee42",
        "sensor":"web-01","dst_port":443,"username":"admin","password":"admin123",
        "method":"POST","path":"/wp-login.php","user_agent":"Mozilla/5.0"}]'
```
