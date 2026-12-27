<img src="docs/logo.svg" width="88" height="88" alt="iDesk">

# iDesk Server

iDesk Server handles device registration, connection setup and relaying for
iDesk. It can run on its own or inside iDesk Web, which adds the console,
API, address books, access policies, audit logs and browser client.
The all-in-one image (`oemoss/idesk`) includes the server by default.

| Program | Role | Legacy path in the server image |
|---|---|---|
| `idesk-hbbs` | ID registration and rendezvous | `/usr/bin/hbbs` |
| `idesk-hbbr` | Relay | `/usr/bin/hbbr` |
| `idesk-utils` | Key management and connection diagnostics | `/usr/bin/cortendesk-utils` |

The standalone image keeps the three legacy paths available for older
deployment scripts and Web images that copy the binaries. Use the new names
for fresh installations. Check the [upgrade steps](#upgrading-an-existing-server)
before changing an existing deployment.

This fork builds on [CortenDesk Server 1.5.1](https://github.com/marcpope/cortendesk-server/tree/v1.5.1)
and [rustdesk-server](https://github.com/rustdesk/rustdesk-server). It retains
the ID and relay protocol used by RustDesk clients. Clients connecting to the
same service need the matching public key and permission to connect.

## Why this fork exists

Signed-in RustDesk clients from 1.4.1 send their API token over an encrypted
signalling channel. A client waiting for a signed key from a server without
that exchange can time out with `Failed to secure tcp: deadline has elapsed`.

`idesk-hbbs` implements the server side of the exchange. Older clients that
skip the offer can still use the original signalling path.

## What is different from upstream

- `idesk-hbbs` signs the signalling offer with its server key and encrypts
  the TCP connection once the key exchange completes.
- Clients never run this exchange against the relay (`idesk-hbbr`).
- WebSocket clients skip this exchange. Use a TLS reverse proxy for WSS.
- WebRTC signalling for RustDesk 1.5 clients: `idesk-hbbs` passes the WebRTC offer,
  answer and ICE candidates between the two machines, so a client with
  `enable-webrtc` on can connect over WebRTC. Upstream `hbbs` drops them and
  those clients fall back to their other transports. Only on encrypted
  connections, and only between the two machines in the request.
- Desktop clients can register over WebSocket or TCP and stay online, so a
  client can use the server through port 443 alone (since 1.3.0). Upstream
  `hbbs` refuses these registrations. See
  [WebSocket desktop clients](#websocket-desktop-clients).
- Key exchange version 1 for RustDesk 1.5: a key per direction, bound to a
  transcript of the exchange (since 1.4.0).
- UDP hole punching and IPv6 peer-to-peer for RustDesk 1.5 clients (since
  1.4.0). `UDP_PUNCH=N` / `IPV6_PUNCH=N` turn them off.
- Client addresses on the WebSocket ports come from `X-Forwarded-For` only
  when a proxy listed in `TRUSTED_PROXIES` sends it (since 1.3.0).
- The iDesk console can set device policies, identify the connection path
  (LAN, hole punch, WebRTC or relay) and collect relay session reports.
  The `release-id` command lets an administrator free a device ID.
- Fixes from the upstream backlog: relay legs that arrive together are paired,
  stuck relay writes time out, one failed UDP reply no longer rebuilds the
  socket, message size caps before sign-in, idle peers pruned from memory, key
  files that can't be read stop the server, per-IP registration limits as
  settings, and more. Several are based on upstream issues and pull requests,
  each credited in CHANGES.md.
- Packaging trimmed to what is published here: Docker images and static Linux
  binaries. Upstream's Debian packaging, Windows installer UI, s6 image and
  Kubernetes example are not carried.

Full detail, with dates, is in [CHANGES.md](CHANGES.md).

## Running it

Set `IDESK_SERVER_TAG` to a published [Docker Hub tag](https://hub.docker.com/r/oemoss/idesk-server/tags)
that includes the iDesk binary names. Replace `relay.example.com` with the
address your clients can reach. Both containers must see the same data.

```yaml
services:
  hbbs:
    image: oemoss/idesk-server:${IDESK_SERVER_TAG:?Set IDESK_SERVER_TAG}
    command: idesk-hbbs -k _ -r relay.example.com:21117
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
    ports: ["21117:21117"]
    volumes: ["./data:/root"]
    depends_on:
      hbbs:
        condition: service_healthy
    restart: unless-stopped
```

For a new installation, run `docker compose up -d`. Compose starts the ID
server first and waits for both key files before starting the relay.
Give clients only the public key from `./data/id_ed25519.pub`.

Leave 21118/21119 (WebSocket) unpublished unless you have clients in
WebSocket mode. Then put them behind a reverse proxy that sets
`X-Forwarded-For`, and list the proxy's address in `TRUSTED_PROXIES` on both
`idesk-hbbs` and `idesk-hbbr`. The servers ignore `X-Real-IP`. Without
`TRUSTED_PROXIES` every WebSocket client looks like the proxy to rate
limits and the device policy. See
[WebSocket desktop clients](#websocket-desktop-clients).

For a legacy relay list, set `IDESK_WEB_RELAY_SERVER`
on hbbs to the native TCP address of the hbbr behind the browser's
`/ws/relay` endpoint (for example `relay.example.com:21117`). Keep the
browser's Origin header on the ID proxy. With no override, the bundled
multi-relay server uses the bridge's advertised address and a standalone
pool uses the first configured relay. Single-relay deployments keep their
saved address and LAN route. Native connections keep rotating across the
available pool. A device with a manual relay override must use the same
hbbr as the bridge.

Use `idesk-utils doctor host` to check the three standard TCP ports.
Use `idesk-utils doctor host:port` or `idesk-utils doctor [IPv6]:port`
for a single endpoint. A missing reverse DNS record is informational.

### Managed relay on a separate host

Use [docker-compose.relay.yml](docker-compose.relay.yml) with a matching
console that supports the relay node API. Create a node on that console.
Save its one-time token in a private file outside the source tree (mode
0600). Give each relay its own token, Compose project and persistent volume.
Keep the ID server's private key and shared secret on the control host.

```sh
export IDESK_SERVER_TAG='<matching release>'
export IDESK_NODE_URL='https://desk.example.com'
export IDESK_NODE_UID='<node UUID>'
export IDESK_NODE_TOKEN_FILE='/etc/idesk/node_token'
export IDESK_RELAY_PUBLIC_PORT=32117
docker compose -f docker-compose.relay.yml run --rm relay idesk-utils check-config hbbr
docker compose -f docker-compose.relay.yml up -d
```

Advertise the public hostname and port (32117 above) in the console.
The example listens on 0.0.0.0:21117 inside the container. For browser
access proxy the node's WSS URL to port 21119 on **that same process**.
Only literal 127.0.0.1 and [::1] can use HTTP for a local console.
After rotating a token, replace the private file and recreate the container
so the read-only bind mount sees the new file. Preserve the volume on restart.

`idesk-utils check-config hbbr` checks node settings without reading a legacy
`.env` or registering. `check-config hbbs` checks the ID service as before.
The relay waits for a validated public key and configuration before listening.
During console outages it can restart from its matching local snapshot.
Disabling a node or revoking its credentials blocks new pairs while existing
sessions drain. Node reports go to `/api/relay-node/relay-sessions`.

Once hbbs accepts a managed `relay_pool` from `/api/server/policy`, that pool
controls routing, including an explicit empty list. Leave the client relay
override blank. New nodes must pass a TCP probe. Removing a node takes effect
on policy application, while network failures require two consecutive misses.

### Standalone systemd service account

Install `systemd/idesk-server.conf` in `/etc/sysusers.d/` and run
`systemd-sysusers /etc/sysusers.d/idesk-server.conf` before enabling the
units. Both daemons run as `idesk-server`. Check that this account can read
the original key and write its data, external database and log directories.
Keep the private key at mode 0600. On upgrades, follow the migration steps
below before starting either service. The relay requires the ID server and
waits for its key pair at first start.

### Upgrading an existing server

**Keep the server identity and peer database together.** A new empty working
directory can generate a different key pair. If a key, database or mount is
missing, stop and locate the original before starting either service.

1. Record the current image digest or binary version, working directory,
   public key fingerprint, service options and any external `DB_URL`. Stop
   both services. Back up the complete data directory and any external
   database and configuration, preserving ownership and permissions.
2. For standalone Docker, mount the same volume at `/root` in both containers.
   For systemd, the new units `idesk-hbbs` and `idesk-hbbr` use
   `/var/lib/idesk-server` and log to `/var/log/idesk-server`. Keep the old
   `/var/lib/rustdesk-server` mounted at the new data path or copy its entire
   contents there while stopped. Include hidden files. Disable the old units
   before enabling replacements. For the all-in-one Web image, keep its
   existing `/data` volume and follow the Web upgrade instructions.
3. Confirm that `id_ed25519`, `id_ed25519.pub`, `db_v2.sqlite3` (or the
   configured database), any `.env` and `policy_snapshot.json` still refer
   to the same installation. Preserve the console link secret and proxy
   settings. Keep private files out of source control and logs.
   The supplied units and Compose commands pass `-k _` to both processes.
   If the old installation supplied its identity only through `KEY`, keep
   the original launch settings until you can provision the matching key
   files offline. Verify the public key before retiring the old setting.
   An explicit file key flag conflicts with a non-empty custom `KEY`.
   A completely empty mount still looks like a fresh installation.
4. Start the ID server, compare its public key fingerprint with the saved
   one, then start the relay. Check existing device IDs, policy enforcement,
   direct connections and a forced relay session. To roll back, stop both
   services and restore the previous binaries or image, configuration and
   matching data snapshot together.

## Configuration

`idesk-hbbs --help` and `idesk-hbbr --help` list the flags. Both services
accept `-b` / `BIND` to listen on a local IPv4 or IPv6 address. See
[configuration and environment variables](docs/environment-variables.md)
for options and precedence.

When a reinstalled machine cannot take back its ID, send
`release-id <id>` to the `idesk-hbbs` loopback console (`PORT-1`, 21115 by
default), for example `printf 'release-id 123456789' | nc 127.0.0.1 21115`.
See [Runtime console](docs/environment-variables.md#runtime-console) for the
replies.

A RustDesk 1.5 controller with `enable-udp-punch` or `enable-ipv6-punch` set to `Y` can
connect directly over UDP or IPv6 instead of the relay. Both need UDP 21116
reachable on `idesk-hbbs`. Off with `UDP_PUNCH=N` / `IPV6_PUNCH=N`. Older clients
are served as before.

By default, `idesk-hbbs` allows 300 distinct IDs per public IP per day and
30 registrations in a row. New machines above the limit can appear offline.
For sites with many devices behind one address, review
`MAX_NEW_IDS_PER_IP` / `--max-new-ids-per-ip` and
`MAX_REGISTER_BURST_PER_IP` / `--max-register-burst-per-ip`.

## Device policy from iDesk Web

The all-in-one image connects the embedded services to the console. For a
standalone deployment, set the URL and shared secret on `idesk-hbbs` for
device policy and on legacy `idesk-hbbr` for relay session reports. Omit both
settings to disable the link. Supplying only one prevents startup.

| Variable | Meaning |
|---|---|
| `IDESK_CONSOLE_URL` | Console base URL reachable from the service, e.g. `https://desk.example.com` |
| `IDESK_SERVER_SECRET` | The same secret configured on the console |
| `IDESK_POLICY_INTERVAL` | Seconds between policy requests by `idesk-hbbs`, default `5`, range 1 to 300 |
| `IDESK_POLICY_FAIL_CLOSED` | Set to `Y` for approved-only deployments. Standalone default is `N`. Requires the console link when enabled. |

Older `CORTENDESK_*` names remain supported. See
[console settings](docs/environment-variables.md#console-settings) before
switching names.

### How policy works

- `idesk-hbbs` pulls the policy from `GET /api/server/policy` every interval and enforces
  it from memory. Unchanged policy is a 304.
- In approved-only mode, a device the console has not approved cannot start a
  session and cannot be reached. It still registers, so it shows up in the
  console as pending.
- A device marked incoming-only can be reached but cannot start a session, in
  either mode.
- Refused clients see why: "This device is not approved on this server...",
  "This device is set to incoming only...", or "The remote device is not
  approved on this server."
- `idesk-hbbs` posts the LAN address reported during setup to
  `POST /api/server/local-addrs`, so the console can show it.

The console is the source of truth. During an outage `idesk-hbbs` keeps the
last valid policy in memory and uses `policy_snapshot.json` across restarts.
If saving fails, it retries the latest snapshot on subsequent polling cycles
even when the console is unreachable or the policy is unchanged. Check the
log and fix storage problems before restarting.

For approved-only deployments set `IDESK_POLICY_FAIL_CLOSED=Y`. On startup,
only a valid approved-only cache permits sessions while the console is down.
Without one, devices can register but the ID server refuses new session
requests until the first valid policy arrives. A live console can switch
back to open mode. With the default `N`, a cold start without any usable
cache allows sessions until the console answers.

### How `idesk-hbbs` knows who is asking

A connection request names the target device. `idesk-hbbs` identifies the
sender in the following order.

1. a ticket signed with the shared secret, which the console's web client sends.
   A share link's ticket (`cdw2`, since 1.5.0) names one device and admits
   requests to that device only.
2. the console access token a signed-in client sends.
3. its IP address, matched against devices that registered from that address
   in the last 30 seconds, not counting the target. On WebSocket through a
   proxy listed in `TRUSTED_PROXIES`, the server records the address reported by
   the proxy at registration.

Signed-in clients are identified exactly. The IP match is weak: behind a
shared NAT, or a proxy that rewrites source addresses (Docker's userland
proxy, IPv6 port publishing, Docker Desktop), every client looks like every
other one behind it. So in approved-only mode it is off unless the console
turns it on ("Identify signed-out devices by IP address"), and only signed-in
clients and the web client can start sessions. Open mode still uses it to stop
incoming-only devices, which is best effort for signed-out clients.

### Limits

- Sessions already running are not cut. A device that loses approval cannot
  start or receive new ones after the next fetch.
- `idesk-hbbr` does not see the policy. It pairs two connections that present the
  same uuid and the server key. Stock clients only learn that uuid through
  `idesk-hbbs`. Modified clients that agree on a UUID some other way
  can still use the relay.

## WebSocket desktop clients

Since 1.3.0, RustDesk desktop clients (1.4 and later) can use this server over
WebSocket only, so everything goes through port 443. Upstream `hbbs` answers
their registration with `NOT_SUPPORT`, so they never show as online. The same
registration over plain TCP serves clients that use a proxy or have
`disable-udp` set. Contributed by vk2amv.

### Client settings

- `allow-websocket` = `Y` (Settings → Network → Use WebSocket).
- ID server and relay server as a hostname, not an IP address. With a
  hostname the client connects to `ws(s)://<host>/ws/id` and
  `ws(s)://<host>/ws/relay` on the default port; with an IP address it goes
  to `ws://<ip>:21118` and `:21119` directly, without TLS.
- API server `https://<host>`: the client uses `wss://` only when the API
  server is https. With `http://` it uses `ws://` on port 80.
- The key as usual.

### Server settings

- A reverse proxy with TLS on port 443:
  - `/ws/id` to `idesk-hbbs` port 21118, `/ws/relay` to `idesk-hbbr` port 21119;
  - HTTP/1.1 with the `Upgrade` and `Connection` headers passed on;
  - a read timeout of at least 120 seconds;
  - `X-Forwarded-For` set to the address the client connected from, replacing
    what the client sent (nginx: `proxy_set_header X-Forwarded-For
    $remote_addr;`). Appending also works, since the servers read it from the
    right. `X-Real-IP` is not used.
- `TRUSTED_PROXIES` on both `idesk-hbbs` and `idesk-hbbr`: the address the proxy connects
  from, e.g. `127.0.0.1/32` when it runs on the same host or in the same
  container. The default is empty: no proxy is trusted, the header is ignored,
  and every WebSocket client looks like the proxy to rate limits and the
  device policy.
- Ports 21115 to 21117 can stay closed to these clients.

The client registers once per connection. `idesk-hbbs`
answers with `keep_alive` 20 seconds, sends an empty heartbeat every 10
seconds, and drops a connection silent for 30. The newest registration of an
ID wins. Sessions to or from a WebSocket client go through the relay.

## Building and releases

The [Docker image](.github/workflows/docker-release.yml) workflow tests
the workspace, cross-compiles the `idesk-server` Cargo package and builds the
`oemoss/idesk-server` image for `linux/amd64` and `linux/arm64`. Select
`validate_only` on a manual run to check the build without Docker Hub login
or publication. Manual runs on `test` replace only `oemoss/idesk-server:test`.
On `main`, a manual run publishes `latest` and the full `X.Y.Z` version
from `Cargo.toml`. An optional manual version or stable release tag must
match that version (a leading `v` is accepted). Other refs and prereleases
do not publish Docker images.

Publish Server before building the matching Web image. Web resolves the
Server tag once and uses the same multi-platform digest throughout its build.

Publishing a release also uploads the Linux binaries and the corresponding
source archive, `idesk-server-<tag>-src.tar.gz`, including `libs/hbb_common`.

## Licence

AGPL-3.0-only, inherited from rustdesk-server. See [LICENSE](LICENSE) and
[NOTICE](NOTICE).

RustDesk is a trademark of its owners. This project is not affiliated with,
endorsed by, or supported by the RustDesk project. Report problems with
these builds to the iDesk Server maintainers.
