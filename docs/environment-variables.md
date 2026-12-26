# iDesk Server configuration

Use `idesk-hbbs --help` for the ID server and `idesk-hbbr --help` for the
relay. Both accept flags, environment variables and an optional `.env` in
their working directory. The ID server also accepts `--config`.

## How configuration is loaded

For **`idesk-hbbs`**, the first applicable source wins.

1. **Command‑line flag** (e.g. `-p 21116`, `-k mykey`)
2. **`--config <file>`** — an INI file passed with `-c`/`--config`
3. **`.env`** — an INI file named `.env` in the working directory
4. **Inherited process environment** — variables exported before launch

For **`idesk-hbbr`**, flags take precedence over `.env`, which takes precedence
over the inherited environment.

`RUST_LOG` is an exception to these rules. Both binaries initialize logging
before loading `.env` (or the ID server's `--config` file), so `RUST_LOG` must be set
in the inherited process environment.

---

## `idesk-hbbs` — ID / rendezvous server

The ID port must be 3–65533. With a shared `PORT`, use 3–65532 to leave
room for the relay and both WebSocket listeners. An explicit relay `-p`
accepts 1–65533 and takes precedence over the shared setting.

| Variable | CLI flag | Default | Description |
|---|---|---|---|
| `KEY` | `-k`, `--key` | `-` | Public key clients must use, a base64 secret key, or `-` / `_` to load or generate a key pair (`id_ed25519`, `id_ed25519.pub`). `-` and `_` have the same behavior, so explicitly passing `-k _` to `idesk-hbbs` is unnecessary. An explicitly empty value disables key validation; see [Keys](#keys-and-encryption). |
| `BIND` | `-b`, `--bind` | all interfaces | **Available since 1.1.1.** Local IPv4 or IPv6 address on which all `idesk-hbbs` TCP, UDP, and WebSocket listeners bind. This does not change the addresses advertised to clients. Supported by `--config`, `.env`, and the inherited environment. |
| `PORT` | `-p`, `--port` | `21116` | Main TCP/UDP listening port. `idesk-hbbs` also binds `PORT-1` (NAT type test) and `PORT+2` (WebSocket). |
| `TRUSTED_PROXIES` | `--trusted-proxies` | *(empty)* | **Available since 1.3.0.** Comma-separated CIDRs of reverse proxies in front of the WebSocket port (`PORT+2`), e.g. `127.0.0.1/32`. A connection from one of them is identified by `X-Forwarded-For`, read from the right: the first address that is not a listed proxy is the client. Empty trusts no one and ignores the header. `X-Real-IP` is never read. An invalid entry stops `idesk-hbbs`. Supported by `--config`, `.env`, and the inherited environment. |
| `RELAY-SERVERS` | `-r`, `--relay-servers` | *(empty)* | Optional relay server override handed to clients, as comma-separated `host` or `host:port` values. Leave empty when `idesk-hbbr` uses the same address as `idesk-hbbs` and the standard port `21117`; clients derive it automatically. Set this only when the relay uses a different IP/hostname or a non-standard port. |
| `RMEM` | `-M`, `--rmem` | `0` (system default) | UDP receive‑buffer size in bytes. Raise the OS limit first: `sudo sysctl -w net.core.rmem_max=52428800`. |
| *(config file)* | `-c`, `--config` | *(none)* | Path to an extra INI config file (see precedence above). |
| `TEST_HBBS` 🅴 | *(none)* | *(auto)* | UDP self‑test target checked at start‑up. Set to `no` to skip the check (useful behind some NATs/proxies), or to an explicit `host:port`. |
| `ALWAYS_USE_RELAY` 🅴 | *(none)* | `N` | `Y` signals symmetric NAT and suppresses UDP and IPv6 hole punching. LAN address discovery and WebRTC signalling remain separate paths. Verify the actual transport in session reports when relay use matters. Toggle with `always-use-relay Y` or `always-use-relay N` on the `idesk-hbbs` [loopback console](#runtime-console). |
| `DB_URL` 🅴 | *(none)* | `./db_v2.sqlite3` | Path/URL of the SQLite database file. See [Database](#database). |
| `MAX_DATABASE_CONNECTIONS` 🅴 | *(none)* | `1` | Size of the SQLite connection pool. |
| `MAX_NEW_IDS_PER_IP` | `--max-new-ids-per-ip` | `300` | **Available since 1.4.0.** Distinct IDs that may register from one client IP. Past it, a new ID from that IP gets `TOO_FREQUENT` and stays offline, so connecting to it reports "ID does not exist"; IDs already counted keep working. The count starts over after 24 hours with no registration from that IP, or 24 hours after the limit was reached. Raise it when many machines share one public IP. Check or clear an IP with `ip-blocker <ip> [-]` on the [console](#runtime-console). |
| `MAX_REGISTER_BURST_PER_IP` | `--max-register-burst-per-ip` | `30` | **Available since 1.4.0.** Registrations from one client IP in a row, without a 60-second pause, before further ones get `TOO_FREQUENT` (the client retries). |
| `MAX_PUNCH_REQUESTS` | *(none)* | `100000` | **Available since 1.4.0.** Punch requests kept in memory for the `punch-requests` [console](#runtime-console) command; the oldest is dropped when full. `0` keeps none. |
| `UDP_PUNCH` | *(none)* | `Y` | **Available since 1.4.0.** UDP hole punching for RustDesk 1.5 controllers: `idesk-hbbs` answers the controller's UDP NAT test with its public UDP port (rate-limited), passes that port to the device, and takes the device's UDP reply. `N` turns it off: no UDP reply at all, as before. |
| `IPV6_PUNCH` | *(none)* | `Y` | **Available since 1.4.0.** IPv6 peer-to-peer for RustDesk 1.5 controllers: `idesk-hbbs` passes the controller's global IPv6 address to the device and the device's back (rate-limited per controller and per /64). `N` turns it off. |

🅴 = set through the inherited process environment.

> `PORT_FOR_API` / `KEY_FOR_API` have no effect on this server.

---

For multiple relays, hbbs keeps the configured order even during DNS outages. Probes update the available native routes. Set `IDESK_WEB_RELAY_SERVER` to the TCP endpoint of the relay behind the browser bridge if it differs from the default.

## `idesk-hbbr` — relay server

| Variable | CLI flag | Default | Description |
|---|---|---|---|
| `KEY` | `-k`, `--key` | *(empty)* | The empty default intentionally disables relay key validation, avoiding key-pair setup and mismatch failures. To enable relay key validation, use the same non-empty key as `idesk-hbbs`; `-` / `_` have the same behavior and load or generate a key pair. An empty key allows clients without a matching key to use the relay, so choose this tradeoff deliberately on an exposed server. |
| `BIND` | `-b`, `--bind` | all interfaces | **Available since 1.1.1.** Local IPv4 or IPv6 address on which the relay TCP and WebSocket listeners bind. Supported by `.env` and the inherited environment; `idesk-hbbr` does not support `--config`. |
| `PORT` | `-p`, `--port` | `21117` | Relay listening port. `idesk-hbbr` also binds `PORT+2` for WebSocket relay. **Note:** when set via the `PORT` env var (not `-p`), `idesk-hbbr` listens on `PORT + 1`, so a shared `PORT=21116` makes `idesk-hbbs`=21116 and `idesk-hbbr`=21117. |
| `TRUSTED_PROXIES` | `--trusted-proxies` | *(empty)* | **Available since 1.3.0.** As for `idesk-hbbs`, for the WebSocket relay port (`PORT+2`). Set it on `idesk-hbbr` too: each server reads its own. Supported by `.env` and the inherited environment. |

## Console settings

Configure both the URL and secret on `idesk-hbbs` to enforce
[device policy](../README.md#device-policy-from-idesk-web). Set them on
`idesk-hbbr` to send relay session reports. The policy interval applies
only to `idesk-hbbs`.

| Variable | Legacy alias | Meaning |
|---|---|---|
| `IDESK_CONSOLE_URL` | `CORTENDESK_CONSOLE_URL` | Base URL the service uses to reach iDesk Web |
| `IDESK_SERVER_SECRET` | `CORTENDESK_SERVER_SECRET` | Shared secret configured on the console |
| `IDESK_POLICY_INTERVAL` | `CORTENDESK_POLICY_INTERVAL` | Seconds between policy fetches, default `5`, range 1 to 300. Sent in `X-IDesk-Policy-Interval` so the console can adjust the stale indicator. |
| `IDESK_POLICY_FAIL_CLOSED` | — | Use `Y` to block new session requests until an approved-only cache or a live policy is available. Standalone default is `N`. |

With `IDESK_POLICY_FAIL_CLOSED=Y`, both URL and secret are required.
Otherwise leaving both unset disables the link. Setting only one
prevents startup. Use one spelling per setting. A higher-priority file
can override a legacy or a new name in a lower-priority source. Within the
same source, an empty alias does not mask a non-empty value. Empty file
placeholders for these settings also leave inherited values intact.
To disable the link, remove the URL and secret from every source.
The INI reader treats inline `#` and `;` in values as literal characters.
Place comments on their own lines. Conflicting
non-empty aliases for any of the settings prevent startup. Keep the
same shared secret on both sides when upgrading.

The embedded iDesk Web entrypoint sets `IDESK_MANAGED_SERVER=1` in the
process environment. In this mode, the peer database is `db_v2.sqlite3` in
the server working directory. A conflicting `DB_URL`, console URL or
server secret in the server's `.env` stops startup, including legacy
aliases. A managed `IDESK_POLICY_FAIL_CLOSED=Y` cannot be turned off in
the server's `.env`. Empty placeholders are ignored. Relay addresses, bandwidth and
the policy interval remain configurable. The entrypoint uses
`idesk-utils check-config` for preflight and both daemons repeat the checks.
Standalone deployments retain the normal precedence described above.

## Relay bandwidth / QoS

The relay accepts up to 1024 simultaneous initial handshakes. It keeps
up to 4096 unpaired requests, with a maximum of 128 per effective client
IP and a 30-second pairing deadline. These quotas do not count paired
sessions. Clients behind the same NAT share the IP quota. For WebSocket
traffic, configure only the actual reverse proxy as trusted so clients
do not all share its quota. Both addresses are checked against the relay
lists. WebSocket control and text frames do not extend idle sessions.

These have no CLI flag and can also be changed through the `idesk-hbbr`
[loopback console](#runtime-console) (`tb`, `sb`, `ls`, `dt`, `t`, …; send `h`
for help).

| Variable | Default | Unit | Description |
|---|---|---|---|
| `SINGLE_BANDWIDTH` | `128` | Mb/s | Normal maximum bandwidth for each relay connection. |
| `TOTAL_BANDWIDTH` | `1024` | Mb/s | Aggregate bandwidth cap shared by all relay connections. |
| `LIMIT_SPEED` | `32` | Mb/s | Per-connection cap applied after a connection is downgraded, and to IPs in `blacklist.txt`. |
| `DOWNGRADE_THRESHOLD` | `0.66` | ratio (0–1) | Fraction of `SINGLE_BANDWIDTH` that a connection's lifetime-average throughput must exceed to trigger downgrade. |
| `DOWNGRADE_START_CHECK` | `1800` | seconds | Delay before a connection becomes eligible for the lifetime-average downgrade check. |

Downgrade is decided independently for each connection; it does **not** check
aggregate relay congestion. After `DOWNGRADE_START_CHECK`, a connection is
capped to `LIMIT_SPEED` once its average throughput since it started exceeds
`SINGLE_BANDWIDTH * DOWNGRADE_THRESHOLD`. A lone transfer can therefore be
downgraded even when the relay is otherwise idle. `TOTAL_BANDWIDTH` is a
separate aggregate cap.

These may also be placed in `.env` using the uppercase spellings shown above
(e.g. `SINGLE_BANDWIDTH=256`).

## Blocklists and blacklists

`idesk-hbbr` reads two optional files from its working directory at start‑up:

* **`blacklist.txt`** — IPs that are **bandwidth‑limited** (one IP per line;
  anything after the first space on a line is ignored).
* **`blocklist.txt`** — IPs that are **refused** outright.

Both can also be edited live through the `idesk-hbbr` loopback console (`ba`/`br`,
`Ba`/`Br`).

## Runtime console

Each service accepts one runtime command per loopback TCP connection.
Send commands directly to the appropriate port.

```bash
# idesk-hbbs: toggle forced relay on PORT-1 (21115 by default)
printf 'always-use-relay Y' | nc 127.0.0.1 21115

# idesk-hbbs: show the device policy state
printf 'policy' | nc 127.0.0.1 21115

# idesk-hbbs: forget a device so another machine can take its ID (since 1.4.0)
printf 'release-id 123456789' | nc 127.0.0.1 21115

# idesk-hbbr: list commands on its relay PORT (21117 by default)
printf 'h' | nc 127.0.0.1 21117
```

Use the corresponding configured ports if you changed `PORT`.

`release-id <id>` (short: `rid`) deletes the device from `db_v2.sqlite3` and
from memory, and closes its WebSocket or TCP registration if it has one. Use it
when a reinstalled machine cannot take back its ID because the old entry still
owns it. It answers one line:

| Reply | Meaning |
|---|---|
| `OK <id>` | Released. It was not online. |
| `OK <id> online` | Released. It was online; if that machine still runs, it registers the ID again within seconds. |
| `NOT_FOUND <id>` | No device has that ID. |
| `ERROR <reason>` | Nothing was changed: no ID was given, or the database failed (also logged). |

---

## Database

At runtime the standalone database location comes from **`DB_URL`**.
The default is `./db_v2.sqlite3` in the working directory on Linux and
in debug builds. Release builds on Windows use the local data directory
for `idesk-server` (normally `%LOCALAPPDATA%\idesk-server\data\db_v2.sqlite3`).
If the previous database exists under the RustDesk configuration directory,
startup requires an explicit `DB_URL`. Keep using the original database or
move a verified copy with its sidecar files while the server is stopped.
The server never copies or renames that database automatically.

> **Do not confuse `DB_URL` with `DATABASE_URL`.** The `DATABASE_URL` entry in
> the repository's `.env` is used **only at compile time** by `sqlx` to check SQL
> queries; it is **not** read by the running server. Setting `DATABASE_URL` on a
> running server has no effect — use `DB_URL`.

---

## Logging

Both binaries use `flexi_logger`, which honours the standard **`RUST_LOG`**
environment variable (default level `info`). Set it in the process environment
before launching the binary. A value in `.env` or `idesk-hbbs`'s `--config` file is
loaded too late and has no effect on logging.

```bash
RUST_LOG=debug idesk-hbbs
```

---

## Keys and encryption

| `KEY` or `-k` | Behaviour |
|---|---|
| Public key | Clients must present the matching key. |
| Base64-encoded 64-byte secret key | The server derives the public key from it. Keep private key material out of command histories and logs. |
| `-` or `_` | Load the key pair from the working directory, or generate one on first start. Both values have the same effect. |
| Empty | Disable key validation. The ID server still loads or generates a signing key. The relay skips loading and generation. |

The ID server defaults to `-`. The relay binary defaults to an empty
key, which lets clients use it without a matching key. The supplied
Compose and systemd configurations explicitly pass `-k _` to both
services so they use the same files and validate the client key.
If a non-empty `KEY` other than `-` or `_` is also configured, an explicit
`-k _` or `-k -` stops startup. Follow the [upgrade steps](../README.md#upgrading-an-existing-server)
to preserve the original identity.

With file-based keys, a missing private key alongside an existing public
key, policy snapshot or non-empty peer database stops startup. Restore the
original private key and check the mount. Fresh directories and an empty
peer database without these identity files still allow first-time setup.

To supply your own key pair, place `id_ed25519` and `id_ed25519.pub` in the
process's **current working directory** before first start. That directory may
differ from the directory containing the executable. In the standalone iDesk Server
image the working directory is `/root`.

Since 1.4.0:

* A new `id_ed25519` is created with mode `0600`. An existing one with group or
  other permission bits is changed to `0600` at start; `0400` is left as it is.
* A missing `id_ed25519.pub` is written from the private key, mode `0644`. One
  that does not match the private key is logged as a warning and rewritten
  from it: the server signs with the private key either way.
* An `id_ed25519` that cannot be opened or read, or does not hold a valid key,
  stops the server with an error. Before, an unreadable one made `idesk-hbbs` write a
  new `id_ed25519.pub` that did not match it.

---

## Docker image

The standalone `oemoss/idesk-server` image runs `idesk-hbbs` by default.
Set the command to `idesk-hbbr` for the relay. Both use `/root` as the
working directory. Mount the same persistent data there. Older Web images
can still copy `/usr/bin/hbbs`, `/usr/bin/hbbr` and
`/usr/bin/cortendesk-utils` from the server image.

The upstream s6 options `RELAY`, `ENCRYPTED_ONLY`, `KEY_PUB` and `KEY_PRIV`
are ignored here. Pass flags such as `-r` and `-k` directly. Set environment
variables such as `ALWAYS_USE_RELAY` and `RUST_LOG` on the container.

## Examples

### Command line with non-standard ports

Start each process separately in the same data directory. On first use,
let the ID server finish creating its key pair before starting the relay.

```bash
idesk-hbbs -k _ -p 22116 -r relay.example.com:22117
idesk-hbbr -k _ -p 22117
```

### Shared `.env` in the working directory

```ini
# The relay listens on PORT+1 when both services read the same PORT.
relay-servers=relay.example.com:22117
PORT=22116
KEY=_
```

### Docker Compose

Set `IDESK_SERVER_TAG` to a published tag that includes the new binaries.
See the [startup sequence](../README.md#running-it) for a new data volume.
For an existing volume, follow the [upgrade steps](../README.md#upgrading-an-existing-server)
before changing the service definitions.

```yaml
services:
  hbbs:
    image: oemoss/idesk-server:${IDESK_SERVER_TAG:?Set IDESK_SERVER_TAG}
    command: idesk-hbbs -k _ -r relay.example.com:21117
    environment:
      - ALWAYS_USE_RELAY=Y
      - RUST_LOG=info
    ports: ["21115:21115", "21116:21116", "21116:21116/udp"]
    volumes: ["./data:/root"]
    healthcheck:
      test: ["CMD-SHELL", "test -s /root/id_ed25519 && test -s /root/id_ed25519.pub"]
      interval: 5s
      timeout: 3s
      retries: 12
    restart: unless-stopped

  hbbr:
    image: oemoss/idesk-server:${IDESK_SERVER_TAG:?Set IDESK_SERVER_TAG}
    command: idesk-hbbr -k _
    environment:
      - SINGLE_BANDWIDTH=256
    ports: ["21117:21117"]
    volumes: ["./data:/root"]
    depends_on:
      hbbs:
        condition: service_healthy
    restart: unless-stopped
```

For WebSocket clients, place ports 21118 and 21119 behind a TLS reverse
proxy and configure `TRUSTED_PROXIES` on both services. See
[WebSocket desktop clients](../README.md#websocket-desktop-clients).

### systemd

The [ID server](../systemd/idesk-hbbs.service) and
[relay](../systemd/idesk-hbbr.service) units share `/var/lib/idesk-server`
and write logs under `/var/log/idesk-server`. On upgrade, mount the existing
`/var/lib/rustdesk-server` at the new data path or migrate it after stopping
both services and taking a backup. Check the original key and peer database
are present before starting either unit.

A drop-in for `idesk-hbbs.service` can set the following environment.

```ini
[Service]
Environment=ALWAYS_USE_RELAY=Y
Environment=RUST_LOG=info
```

---

## Port reference

| Port | Proto | Server | Purpose |
|---|---|---|---|
| 21115 | TCP | idesk-hbbs | NAT type test (`PORT-1`) |
| 21116 | TCP + UDP | idesk-hbbs | ID registration / rendezvous / hole punching (`PORT`) |
| 21117 | TCP | idesk-hbbr | Relay (`idesk-hbbr PORT`) |
| 21118 | TCP | idesk-hbbs | WebSocket rendezvous (`PORT+2`) |
| 21119 | TCP | idesk-hbbr | WebSocket relay (`idesk-hbbr PORT+2`) |

Ports 21118/21119 are only needed for the web client and for desktop clients
in WebSocket mode; you can omit them otherwise.

Since 1.3.0 both servers use `X-Forwarded-For` on those two ports only from a
proxy listed in `TRUSTED_PROXIES`, and never `X-Real-IP`. Before 1.3.0 they took
either header from anyone (upstream issue #634). The address found this way is
the one registration, rate limits and the device policy use.
