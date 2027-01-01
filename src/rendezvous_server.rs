// Modified by the CortenDesk Server project on 2026-08-10: added the server
// half of the signalling key exchange (`key_exchange_offer` /
// `key_exchange_accept`, and the cipher carried on `TcpSink`). Modified on
// 2026-09-29: device access policy checks on punch hole and relay requests,
// and LAN address reports (`crate::policy`). Modified on 2026-10-08: LAN
// address reports identify the sender by the TCP peer on WebSocket too.
// Modified on 2026-11-01: WebRTC signalling for RustDesk 1.5 clients (offers,
// answers and ICE candidates, `crate::webrtc_signal`). Modified on 2026-11-03:
// connection path tags (`conn_audit_ref`); persistent TCP and WebSocket
// registration for desktop clients and the client address from trusted
// proxies, based on PR #1 by vk2amv. Modified on 2026-11-04:
// `always-use-relay` leaves the relay list alone; the punch request log is
// capped and peer IDs are at most 253 bytes; a key file error stops `hbbs`;
// signalling messages are at most 1 MiB; whole admin console replies; the UDP
// self-test survives failed sends; configurable per-IP registration limits; a
// failed UDP reply no longer rebuilds the UDP socket; the `release-id` admin
// command; idle cache entries are pruned; key exchange version 1; device
// uuids are not logged; UDP hole punching and IPv6 peer-to-peer
// (`crate::punch`). See CHANGES.md.
// This file is part of a modified version of rustdesk-server.

mod online;

use crate::common::*;
use crate::peer::*;
use crate::policy;
use crate::punch::{self, Punches};
use crate::relay_pool::{same_endpoint, RelayPool, Report as RelayReport, Route as RelayRoute, NO_RELAY};
use crate::relay_ticket;
use crate::webrtc_signal::{self, Routes};
use crate::common::admission::{retry_accept, Permit, Quota};
use crate::stream_connection::{
    Connection, Registration, HEARTBEAT_INTERVAL, HEARTBEAT_SECONDS, MAX_PENDING_REPLIES,
    RECEIVE_TIMEOUT, WRITE_TIMEOUT,
};
use hbb_common::{
    allow_err, anyhow::anyhow, bail,
    bytes::{Bytes, BytesMut},
    bytes_codec::BytesCodec,
    config,
    futures::future::join_all,
    futures_util::{
        sink::SinkExt,
        stream::{SplitSink, SplitStream, StreamExt},
    },
    log,
    protobuf::{Message as _, MessageField},
    rendezvous_proto::{
        register_pk_response::Result::{TOO_FREQUENT, UUID_MISMATCH},
        *,
    },
    tcp::{Encrypt, FramedStream, KxTranscript, KX_PARAMS_DOMAIN, KX_VERSION_LATEST},
    timeout,
    tokio::{
        self,
        io::AsyncReadExt,
        net::{TcpListener, TcpStream},
        sync::{mpsc, Mutex},
        task::JoinSet,
        time::{interval, Duration},
    },
    tokio_util::codec::Framed,
    try_into_v4,
    udp::FramedSocket,
    AddrMangle, ResultType,
};
use ipnetwork::Ipv4Network;
use sodiumoxide::crypto::{box_, sign};
use std::{
    collections::{BTreeSet, HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    sync::Arc,
    time::Instant,
};

#[derive(Clone, Debug)]
enum Data {
    Msg(Box<RendezvousMessage>, SocketAddr),
    RelayServers0(String),
    RelayProbe(Arc<RelayServers>, RelayServers),
}

/// Versioned so the console can tell our tags from anything else in the field.
const AUDIT_REF_PREFIX: &str = "cd1/";
/// Largest signalling message accepted, on TCP and WebSocket. The largest real
/// ones, online requests for big address books, are a few hundred KB at most.
/// Before, a TCP frame could announce up to 1 GiB and a WebSocket message
/// 64 MiB, all buffered before anything was checked.
const MAX_SIGNAL_MESSAGE: usize = 1024 * 1024;

fn signal_codec() -> BytesCodec {
    let mut codec = BytesCodec::new();
    codec.set_max_packet_length(MAX_SIGNAL_MESSAGE);
    codec
}

fn signal_ws_config() -> tungstenite::protocol::WebSocketConfig {
    tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(MAX_SIGNAL_MESSAGE))
        .max_frame_size(Some(MAX_SIGNAL_MESSAGE))
}
type TcpStreamSink = SplitSink<Framed<TcpStream, BytesCodec>, Bytes>;
type WsSink = SplitSink<tokio_tungstenite::WebSocketStream<TcpStream>, tungstenite::Message>;

/// A plain-TCP sink plus the cipher for it, once the connection has been
/// secured. The connection loop owns this writer; asynchronous replies and
/// heartbeats share its encryption sequence through the outbound queue.
struct TcpSink {
    sink: TcpStreamSink,
    encrypt: Option<Encrypt>,
}

enum Sink {
    Queued(Connection),
    TcpStream(TcpSink),
    Ws(WsSink),
}

enum Reader {
    Tcp(SplitStream<Framed<TcpStream, BytesCodec>>),
    Ws(SplitStream<tokio_tungstenite::WebSocketStream<TcpStream>>),
}
impl Reader {
    async fn next(&mut self) -> ResultType<Option<BytesMut>> {
        match self {
            Self::Tcp(reader) => Ok(reader.next().await.transpose()?),
            Self::Ws(reader) => Self::next_ws(reader).await,
        }
    }

    async fn next_ws(
        reader: &mut (impl hbb_common::futures_util::Stream<
            Item = Result<tungstenite::Message, tungstenite::Error>,
        > + Unpin),
    ) -> ResultType<Option<BytesMut>> {
        loop {
            match reader.next().await {
                Some(Ok(tungstenite::Message::Binary(bytes))) => {
                    return Ok(Some(BytesMut::from(&bytes[..])))
                }
                Some(Ok(tungstenite::Message::Close(_))) | None => return Ok(None),
                Some(Err(err)) => return Err(err.into()),
                // Keep deadlines and shutdown observable under a flood of control frames.
                Some(Ok(_)) => tokio::task::yield_now().await,
            }
        }
    }
}
impl Sink {
    /// Whether what is written here is encrypted: a secured TCP connection, or
    /// WebSocket, which clients treat as encrypted by its transport (wss).
    fn is_secure(&self) -> bool {
        match self {
            Sink::TcpStream(s) => s.encrypt.is_some(),
            Sink::Ws(_) => true,
            Sink::Queued(c) => c.is_secure(),
        }
    }
    async fn write(&mut self, bytes: Vec<u8>) -> ResultType<()> {
        match self {
            Self::TcpStream(s) => {
                let bytes = match s.encrypt.as_mut() {
                    Some(enc) => enc.enc(&bytes),
                    None => bytes,
                };
                timeout(WRITE_TIMEOUT, s.sink.send(bytes.into())).await??;
            }
            Self::Ws(s) => {
                timeout(WRITE_TIMEOUT, s.send(tungstenite::Message::Binary(bytes.into()))).await??;
            }
            Self::Queued(connection) => connection.send(bytes)?,
        }
        Ok(())
    }
    async fn close(&mut self) {
        match self {
            Self::Ws(s) => {
                let _ = timeout(1_000, s.close()).await;
            }
            Self::TcpStream(s) => {
                let _ = timeout(1_000, s.sink.close()).await;
            }
            Self::Queued(connection) => connection.close(),
        }
    }
}

/// One lock per device ID being registered; entries live only while in use.
#[derive(Clone, Default)]
struct RegistrationLocks(Arc<std::sync::Mutex<HashMap<String, Arc<Mutex<()>>>>>);

impl RegistrationLocks {
    fn get(&self, id: &str) -> Arc<Mutex<()>> {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        map.entry(id.to_owned()).or_default().clone()
    }

    /// Hand back a lock from `get`, after its guard is dropped.
    fn release(&self, id: &str, lock: Arc<Mutex<()>>) {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        // The map's copy and ours: nobody else is waiting.
        if Arc::strong_count(&lock) == 2 {
            map.remove(id);
        }
    }
}

type Sender = mpsc::UnboundedSender<Data>;
type Receiver = mpsc::UnboundedReceiver<Data>;
// Count both running registrations and unsent replies. A full set is
// backpressure, not a reason to stop servicing heartbeats and accepts.
const MAX_UDP_REGISTRATIONS: usize = 64;
const MAX_UDP_PAYLOAD: u64 = 65_507;
type UdpRegistrations = JoinSet<(SocketAddr, register_pk_response::Result)>;
const MAX_ONLINE_PEERS: usize = 2_000;
const MAX_SIGNAL_CONNECTIONS: usize = 16_384;
const MAX_SIGNAL_PER_IP: usize = 512;

static SIGNAL_CONNECTIONS: Lazy<Arc<Quota>> =
    Lazy::new(|| Quota::new(MAX_SIGNAL_CONNECTIONS, MAX_SIGNAL_PER_IP));

static ROTATION_RELAY_SERVER: AtomicUsize = AtomicUsize::new(0);
type RelayServers = Vec<String>;

// An ordered reply need not extend the socket's receive deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TcpActivity {
    Refresh,
    RetryWithoutRefresh,
    Complete,
}

impl TcpActivity {
    fn forwarded(ok: bool) -> Self {
        if ok { Self::Refresh } else { Self::Complete }
    }

    fn negative_lookup(secure: bool, target: &str, msg: &RendezvousMessage) -> Self {
        // An encrypted controller may look up another ID on the same channel.
        // A policy refusal or malformed target ends an unbound request.
        let Some(rendezvous_message::Union::PunchHoleResponse(reply)) = msg.union.as_ref() else {
            return Self::Complete;
        };
        if secure && !target.is_empty() && target.len() <= MAX_PEER_ID_LEN
            && reply.failure.enum_value() == Ok(punch_hole_response::Failure::ID_NOT_EXIST)
            && reply.other_failure.is_empty()
        {
            Self::RetryWithoutRefresh
        } else {
            Self::Complete
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Transport {
    Native,
    WebSocket,
    Browser,
}

impl Transport {
    fn uses_bridge(self, token: &str) -> bool {
        // Origin is a routing hint only. A proxy may strip it, so also
        // recognise the console's existing browser and guest tickets.
        self == Self::Browser
            || (self == Self::WebSocket && policy::has_web_ticket_prefix(token))
    }

    fn relay_route(self, token: &str, peer_ws: bool) -> RelayRoute {
        if self.uses_bridge(token) {
            RelayRoute::Browser { peer_ws }
        } else if self == Self::WebSocket || peer_ws {
            RelayRoute::NativeWs
        } else {
            RelayRoute::Native
        }
    }
}

// A device can return its own relay choice, or acknowledge the controller's
// RequestRelay without repeating the address. Keep that distinction together
// with the existing connection token so it expires with the connection.
#[derive(Clone)]
enum RelayAttempt {
    Punch(RelayRoute),
    Selected { route: RelayRoute, address: String },
    Requested {
        route: RelayRoute,
        address: String,
        uid: Option<String>,
        selected_uuid: Option<String>,
        ticket: String,
    },
}

impl RelayAttempt {
    fn punch(route: RelayRoute, hints: Option<&RelayReport>, managed_selection: Option<&str>) -> Self {
        match managed_selection {
            Some(address) if hints.is_some() => Self::Selected {
                route, address: address.to_owned(),
            },
            _ => Self::Punch(route),
        }
    }
}

struct PendingReply {
    target_id: String,
    target_ip: IpAddr,
    attempt: RelayAttempt,
    created: Instant,
}

const MAX_ISSUED_RELAYS: usize = 16;

struct Controller {
    connection: Connection,
    pending: VecDeque<PendingReply>,
    // Outlive consumed and expired punches, but never cross connections.
    issued_relays: VecDeque<String>,
}

impl Controller {
    fn new(connection: Connection) -> Self {
        Self { connection, pending: VecDeque::new(), issued_relays: VecDeque::new() }
    }

    fn prune(&mut self) {
        while self.pending.front().is_some_and(|row| row.created.elapsed() >= punch::ROUTE_TTL) {
            self.pending.pop_front();
            self.connection.take_reply();
        }
    }

    fn remember(&mut self, id: &str, ip: IpAddr, attempt: RelayAttempt) -> bool {
        self.prune();
        if self.pending.len() >= usize::from(MAX_PENDING_REPLIES) {
            return false;
        }
        if let RelayAttempt::Selected { address, .. }
        | RelayAttempt::Requested { address, selected_uuid: Some(_), .. } = &attempt {
            if !address.is_empty() {
                // Refresh repeat selections, including equivalent spellings.
                self.issued_relays.retain(|old| !same_endpoint(old, address));
                if self.issued_relays.len() == MAX_ISSUED_RELAYS {
                    self.issued_relays.pop_front();
                }
                self.issued_relays.push_back(address.clone());
            }
        }
        self.pending.push_back(PendingReply {
            target_id: id.to_owned(),
            target_ip: norm_ip(ip),
            attempt,
            created: Instant::now(),
        });
        self.connection.expect_reply();
        true
    }

    // Repeated punches can choose different relays. Match the responding
    // device first, then prefer its exact allocation over a legacy fallback.
    fn claim(
        &mut self, pool: &RelayPool, ip: IpAddr, id: &str, address: &str, ack: Option<bool>,
    ) -> Option<(Connection, RelayAttempt)> {
        self.prune();
        let mut best = None;
        let mut score = 0;
        for (index, row) in self.pending.iter().enumerate() {
            if !punch::same_host(row.target_ip, ip) || (!id.is_empty() && row.target_id != id) {
                continue;
            }
            let rank = match &row.attempt {
                RelayAttempt::Requested { .. } => {
                    match ack {
                        Some(true) => 3,
                        Some(false) if !pool.managed() => 1,
                        _ => continue,
                    }
                }
                RelayAttempt::Selected { route, address: selected } => {
                    if ack == Some(true) { continue; }
                    let same = same_endpoint(selected, address);
                    let selected_uid = pool.uid(*route, selected);
                    if same && selected_uid.is_some() {
                        4
                    } else if same {
                        // A reply for a removed node must consume its own pending
                        // selection before a generic punch or healthy allocation.
                        3
                    } else {
                        match ack {
                            None if address.is_empty() || selected_uid.is_none() => 1,
                            // An active alternative or a previously issued relay can
                            // be a late reply even after removal from the pool.
                            None if pool.uid(*route, address).is_some()
                                || self.issued_relays.iter().any(|old| same_endpoint(old, address)) =>
                            {
                                continue;
                            }
                            // Older devices echo their own manual relay. Accept
                            // the direct route only; direct_fallback strips it.
                            None => 1,
                            Some(false) if !pool.managed() => 1,
                            _ => continue,
                        }
                    }
                }
                RelayAttempt::Punch(_) if ack != Some(true) => 2,
                _ => continue,
            };
            if rank > score {
                score = rank;
                best = Some(index);
            }
        }
        let pending = self.pending.remove(best?)?;
        self.connection.take_reply().then(|| (self.connection.clone(), pending.attempt))
    }
}

// DNS is a reachability signal, not part of the saved configuration. Keep the
// original order for the browser bridge even when a probe cannot resolve a host.
fn relay_endpoints(value: &str) -> RelayServers {
    value
        .split(',')
        .map(str::trim)
        .filter(|endpoint| {
            if let Ok(addr) = endpoint.parse::<SocketAddr>() {
                return addr.port() != 0;
            }
            let host = match endpoint.split_once(':') {
                Some((name, port)) if port.parse::<u16>().unwrap_or(0) > 0 => name,
                Some(_) => return false,
                None => *endpoint,
            };
            let name = host.strip_suffix('.').unwrap_or(host);
            !name.is_empty()
                && name.len() <= 253
                && name.split('.').all(|label| {
                    !label.is_empty()
                        && label.len() <= 63
                        && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
                })
        })
        .map(str::to_owned)
        .collect()
}

#[derive(Default)]
struct LegacyRelayPool {
    configured: Arc<RelayServers>,
    active: Arc<RelayServers>,
}

impl LegacyRelayPool {
    fn browser_relay(&self, bridge: &str, advertised: &str, local: Option<&str>) -> String {
        // The browser always opens one configured WSS endpoint. A probe may
        // reorder the native pool, but cannot move that endpoint to a new hbbr.
        if !bridge.is_empty() {
            return bridge.to_owned();
        }
        // A single saved relay can be a more specific route to the same
        // process than the address derived from the container's APP_URL.
        if self.configured.len() <= 1 {
            if let Some(ip) = local {
                return ip.to_owned();
            }
        } else if !advertised.is_empty() {
            return advertised.to_owned();
        }
        self.configured.first().cloned().unwrap_or_default()
    }

    fn configure(&mut self, servers: RelayServers) {
        self.configured = Arc::new(servers);
        self.active = self.configured.clone();
    }

    fn apply_probe(&mut self, source: &Arc<RelayServers>, reachable: RelayServers) {
        // Each configuration has a distinct allocation, even A -> B -> A.
        // Keep the last usable list when all probes time out.
        if Arc::ptr_eq(&self.configured, source) && !reachable.is_empty() {
            self.active = Arc::new(reachable);
        }
    }
}

// Native clients reconnect without a licence key after a failed direct path.
// Publish this grant only once the authenticated punch is queued for the peer.
struct RelayGrant {
    source: IpAddr,
    target: String,
    offered: String,
}

struct PunchForward {
    endpoint: SocketAddr,
    attempt: RelayAttempt,
    grant: Option<RelayGrant>,
}

const RELAY_GRANT_TTL: Duration = Duration::from_secs(60);
const MAX_RELAY_GRANTS: usize = 4096;

#[derive(Default)]
struct RelayGrants {
    entries: HashMap<(IpAddr, String), (Instant, String)>,
    // One expiry per entry, even when a controller repeatedly punches the same ID.
    issued: BTreeSet<(Instant, (IpAddr, String))>,
}

impl RelayGrants {
    fn prune(&mut self, now: Instant) {
        while let Some((at, _)) = self.issued.first() {
            if self.entries.len() <= MAX_RELAY_GRANTS && now.duration_since(*at) < RELAY_GRANT_TTL {
                break;
            }
            if let Some((_, key)) = self.issued.pop_first() {
                self.entries.remove(&key);
            }
        }
    }

    fn issue(&mut self, grant: RelayGrant, now: Instant) {
        let key = (norm_ip(grant.source), grant.target);
        if let Some((previous, _)) = self.entries.insert(key.clone(), (now, grant.offered)) {
            self.issued.remove(&(previous, key.clone()));
        }
        self.issued.insert((now, key));
        self.prune(now);
    }

    fn offered(&self, source: IpAddr, target: &str, now: Instant) -> Option<&str> {
        self.entries.get(&(norm_ip(source), target.to_owned()))
            .filter(|(at, _)| now.duration_since(*at) < RELAY_GRANT_TTL)
            .map(|(_, relay)| relay.as_str())
    }
}

// A grant for one peer never marks the connection verified for other peers.
struct ConnectionKey<'a> {
    expected: &'a str,
    verified: bool,
}

impl ConnectionKey<'_> {
    fn check(&mut self, supplied: &str) {
        self.verified = !self.expected.is_empty() && self.expected == supplied;
    }

    fn admit_relay(
        &mut self,
        request: &RequestRelay,
        admission: Result<policy::InitiatorAuth, &'static str>,
        configured: Option<&[String]>,
        offered: Option<&str>,
    ) -> Result<(), &'static str> {
        if !self.expected.is_empty() && !request.licence_key.is_empty() {
            self.check(&request.licence_key);
            if !self.verified {
                return Err(NO_RELAY);
            }
        }
        let auth = admission?;
        if self.expected.is_empty() || auth == policy::InitiatorAuth::ConsoleCredential {
            return Ok(());
        }
        if !self.verified && offered.is_none() {
            return Err(NO_RELAY);
        }

        // Managed pools validate the current route and any retry selection
        // in check_relay_request. Legacy pools require a known endpoint here.
        let Some(configured) = configured else { return Ok(()) };
        let address = &request.relay_server;
        if address.is_empty()
            || configured.iter().any(|entry| same_endpoint(entry, address))
            || offered.is_some_and(|relay| {
                (configured.is_empty() && relay.is_empty()) || same_endpoint(relay, address)
            })
        {
            Ok(())
        } else {
            Err(NO_RELAY)
        }
    }
}

const CHECK_RELAY_TIMEOUT: u64 = 3_000;
static ALWAYS_USE_RELAY: AtomicBool = AtomicBool::new(false);
// Native clients send a binary device identifier or a legacy machine ID.
// Unlike the relay uuid, its contents are opaque.
const MAX_DEVICE_UUID_LEN: usize = 128;

// A peer acknowledging a RequestRelay leaves both fields empty.
fn validate_relay_response(uuid: &str, relay_server: &str) -> Result<(), &'static str> {
    if uuid.is_empty() && relay_server.is_empty() {
        return Ok(());
    }
    validate_relay_uuid(uuid)
}

// Store punch hole requests
use once_cell::sync::Lazy;
use tokio::sync::Mutex as TokioMutex; // differentiate if needed
#[derive(Clone)]
struct PunchReqEntry { tm: Instant, from_ip: String, to_ip: String, to_id: String }
static PUNCH_REQS: Lazy<TokioMutex<VecDeque<PunchReqEntry>>> = Lazy::new(|| TokioMutex::new(VecDeque::new()));
const PUNCH_REQ_DEDUPE_SEC: u64 = 60;
/// Records kept for the `punch-requests` command, oldest dropped first.
/// `MAX_PUNCH_REQUESTS`, default 100000; 0 keeps none.
static PUNCH_REQ_MAX: Lazy<usize> =
    Lazy::new(|| get_arg("MAX_PUNCH_REQUESTS").parse().unwrap_or(100_000));

/// `UDP_PUNCH` and `IPV6_PUNCH`: UDP hole punching and IPv6 peer-to-peer for
/// RustDesk 1.5 (issue #18). On unless set to `N`, `no`, `0`, `false` or `off`.
static UDP_PUNCH: Lazy<bool> = Lazy::new(|| switch_on("UDP_PUNCH"));
static IPV6_PUNCH: Lazy<bool> = Lazy::new(|| switch_on("IPV6_PUNCH"));

fn switch_on(name: &str) -> bool {
    !matches!(
        get_arg(name).trim().to_lowercase().as_str(),
        "n" | "no" | "0" | "false" | "off"
    )
}

/// Per-IP registration limits: `RegisterPk` requests in a row without a pause of
/// `IP_BLOCK_DUR` seconds, and distinct IDs within `DAY_SECONDS`. Many machines
/// behind one NAT may need more.
static MAX_REGISTER_BURST_PER_IP: Lazy<u32> =
    Lazy::new(|| positive_arg("MAX_REGISTER_BURST_PER_IP", 30));
static MAX_NEW_IDS_PER_IP: Lazy<usize> = Lazy::new(|| positive_arg("MAX_NEW_IDS_PER_IP", 300));

fn positive_arg<T: std::str::FromStr + PartialOrd + Default + std::fmt::Display>(
    name: &str,
    default: T,
) -> T {
    let value = get_arg(name);
    if value.is_empty() {
        return default;
    }
    match value.trim().parse::<T>() {
        Ok(n) if n > T::default() => n,
        _ => {
            log::warn!("Invalid {name}, using {default}");
            default
        }
    }
}

async fn record_punch_req(from_ip: String, to_ip: String, to_id: String) {
    let max = *PUNCH_REQ_MAX;
    if max == 0 {
        return;
    }
    let mut lock = PUNCH_REQS.lock().await;
    let mut dup = false;
    for e in lock.iter().rev().take(30) { // only check recent tail subset for speed
        if e.from_ip == from_ip && e.to_id == to_id {
            if e.tm.elapsed().as_secs() < PUNCH_REQ_DEDUPE_SEC { dup = true; }
            break;
        }
    }
    if !dup {
        while lock.len() >= max {
            lock.pop_front();
        }
        lock.push_back(PunchReqEntry { tm: Instant::now(), from_ip, to_ip, to_id });
    }
}

#[derive(Clone)]
struct Inner {
    serial: i32,
    version: String,
    software_url: String,
    mask: Option<Ipv4Network>,
    local_ip: String,
    web_relay: String,
    advertised_relay: String,
    sk: Option<sign::SecretKey>,
}

#[derive(Clone)]
pub struct RendezvousServer {
    tcp_punch: Arc<Mutex<HashMap<SocketAddr, Controller>>>,
    /// Controller connections in a WebRTC exchange; see `crate::webrtc_signal`.
    webrtc: Arc<Mutex<Routes<Connection>>>,
    /// Controller connections granted UDP punching or IPv6; see `crate::punch`.
    punches: Arc<std::sync::Mutex<Punches>>,
    relay_grants: Arc<std::sync::Mutex<RelayGrants>>,
    registration_locks: RegistrationLocks,
    online_queries: Arc<online::OnlineQueries>,
    pm: PeerMap,
    tx: Sender,
    // Persistent TCP and WS handlers must see the same updates as the UDP loop.
    legacy_relays: Arc<std::sync::Mutex<LegacyRelayPool>>,
    relay_pool: RelayPool,
    rendezvous_servers: Arc<Vec<String>>,
    inner: Arc<Inner>,
}

/// Our half of a signalling key exchange, kept until the client answers.
///
/// Version 1 (RustDesk 1.5): beside the signed key, the server signs
/// `KxParams` (that key and the newest version it speaks) and sets bit 255 of
/// the key. X25519 ignores that bit, so older clients use the key as before
/// and answer version 0; a 1.5 client sees it and then requires the signed
/// parameters, so the version cannot be stripped on the way.
struct KxOffer {
    sk: box_::SecretKey,
    /// Our public key as signed, marker bit included: part of the transcript.
    pk: [u8; box_::PUBLICKEYBYTES],
}

impl KxOffer {
    fn new(server_sk: &sign::SecretKey) -> (KeyExchange, Self) {
        let (pk, sk) = box_::gen_keypair();
        let mut pk = pk.0;
        pk[box_::PUBLICKEYBYTES - 1] |= 0x80;
        let params = KxParams {
            pk: pk.to_vec().into(),
            version: KX_VERSION_LATEST,
            ..Default::default()
        };
        let mut signed = KX_PARAMS_DOMAIN.to_vec();
        signed.extend_from_slice(&params.write_to_bytes().unwrap_or_default());
        let ex = KeyExchange {
            keys: vec![sign::sign(&pk, server_sk).into()],
            version: KX_VERSION_LATEST,
            signed_params: sign::sign(&signed, server_sk).into(),
            ..Default::default()
        };
        (ex, Self { sk, pk })
    }

    /// The cipher for the client's answer: theirs is the initiator side.
    fn accept(&self, reply: &KeyExchange) -> ResultType<Encrypt> {
        if reply.keys.len() != 2 {
            bail!("Handshake failed: expected 2 keys, got {}", reply.keys.len());
        }
        if reply.version > KX_VERSION_LATEST {
            bail!("Handshake failed: unsupported key exchange version {}", reply.version);
        }
        let key = Encrypt::decode(&reply.keys[1], &reply.keys[0], &self.sk)?;
        if reply.version == 0 {
            return Ok(Encrypt::new(key));
        }
        Encrypt::new_split(
            key,
            false,
            &KxTranscript {
                initiator_pk: &reply.keys[0],
                responder_pk: &self.pk,
                advertised: KX_VERSION_LATEST,
                picked: reply.version,
            },
        )
    }
}

enum LoopFailure {
    UdpSocket,
    Listener3,
    Listener2,
    Listener,
    ConsoleListener,
}

impl RendezvousServer {
    pub fn start(port: i32, serial: i32, key: &str, rmem: usize) -> ResultType<()> {
        Self::start_with_bind(None, port, serial, key, rmem)
    }

    #[tokio::main(flavor = "multi_thread")]
    pub async fn start_with_bind(
        bind_addr: Option<IpAddr>,
        port: i32,
        serial: i32,
        key: &str,
        rmem: usize,
    ) -> ResultType<()> {
        crate::common::validate_port(port, 3)?;
        init_trusted_proxies()?;
        policy::device::configure()?;
        let online_queries = online::OnlineQueries::new(&get_arg("IDESK_ONLINE_QUERY_POLICY"))?;
        // Check the original database location before creating any identity files.
        let db = database_url()?;
        let (key, sk) = Self::get_server_sk(key, &db)?;
        let nat_port = port - 1;
        let ws_port = port + 2;
        let pm = PeerMap::new(&db).await?;
        log::info!("serial={}", serial);
        let rendezvous_servers = get_servers(&get_arg("rendezvous-servers"), "rendezvous-servers");
        let mut socket = create_udp_listener(bind_addr, port, rmem).await?;
        let (tx, mut rx) = mpsc::unbounded_channel::<Data>();
        let software_url = get_arg("software-url");
        let version = hbb_common::get_version_from_url(&software_url);
        if !version.is_empty() {
            log::info!("Software updates configured");
        }
        let mask = get_arg("mask").parse().ok();
        let local_ip = if mask.is_none() {
            "".to_owned()
        } else {
            get_arg_or(
                "local-ip",
                local_ip_address::local_ip()
                    .map(|x| x.to_string())
                    .unwrap_or_default(),
            )
        };
        let mut rs = Self {
            tcp_punch: Arc::new(Mutex::new(HashMap::new())),
            webrtc: Default::default(),
            punches: Default::default(),
            relay_grants: Default::default(),
            registration_locks: Default::default(),
            online_queries: Arc::new(online_queries),
            pm,
            tx: tx.clone(),
            legacy_relays: Default::default(),
            relay_pool: RelayPool::default(),
            rendezvous_servers: Arc::new(rendezvous_servers),
            inner: Arc::new(Inner {
                serial,
                version,
                software_url,
                sk,
                mask,
                local_ip,
                web_relay: get_arg("idesk-web-relay-server").trim().to_owned(),
                advertised_relay: get_arg("idesk-relay-advertised").trim().to_owned(),
            }),
        };
        std::env::set_var("PORT_FOR_API", port.to_string());
        let relay_pool = rs.relay_pool.clone();
        policy::start(relay_pool.clone());
        rs.parse_relay_servers(&get_arg("relay-servers"));
        let mut listener = create_tcp_listener(bind_addr, port).await?;
        let mut listener2 = create_tcp_listener(bind_addr, nat_port).await?;
        let mut listener3 = create_tcp_listener(bind_addr, ws_port).await?;
        let mut listener_console = listen_console(bind_addr, nat_port as _).await?;
        log::info!("Listening on tcp/udp :{port}, NAT test :{nat_port}, websocket :{ws_port}");
        let test_addr = get_arg("TEST_HBBS");
        if get_arg("ALWAYS_USE_RELAY").to_uppercase() == "Y" {
            ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
        }
        log::info!(
            "ALWAYS_USE_RELAY={}",
            if ALWAYS_USE_RELAY.load(Ordering::SeqCst) {
                "Y"
            } else {
                "N"
            }
        );
        log::info!(
            "MAX_REGISTER_BURST_PER_IP={}, MAX_NEW_IDS_PER_IP={}",
            *MAX_REGISTER_BURST_PER_IP,
            *MAX_NEW_IDS_PER_IP
        );
        log::info!(
            "UDP_PUNCH={}, IPV6_PUNCH={}",
            if *UDP_PUNCH { "Y" } else { "N" },
            if *IPV6_PUNCH { "Y" } else { "N" }
        );
        if test_addr.to_lowercase() != "no" {
            let test_addr = if test_addr.is_empty() {
                listener.local_addr()?
            } else {
                test_addr.parse()?
            };
            // A self-test that cannot start is logged and dropped; hbbs keeps
            // running. Only its watchdog ends the process (see `test_hbbs`).
            tokio::spawn(async move {
                if let Err(err) = test_hbbs(test_addr).await {
                    if test_addr.is_ipv6() && test_addr.ip().is_unspecified() {
                        let mut test_addr = test_addr;
                        test_addr.set_ip(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
                        if let Err(err) = test_hbbs(test_addr).await {
                            log::error!("Failed to run idesk-hbbs test: {err}");
                        }
                    } else {
                        log::error!("Failed to run idesk-hbbs test: {err}");
                    }
                }
            });
        };
        let main_task = async move {
            // Listener replacement must not cancel an in-flight database write.
            let mut registrations = UdpRegistrations::new();
            loop {
                log::info!("Start");
                match rs
                    .io_loop(
                        &mut rx,
                        &mut registrations,
                        &mut listener,
                        &mut listener2,
                        &mut listener3,
                        &mut listener_console,
                        &mut socket,
                        &key,
                    )
                    .await
                {
                    LoopFailure::UdpSocket => {
                        drop(socket);
                        socket = create_udp_listener(bind_addr, port, rmem).await?;
                    }
                    LoopFailure::Listener => {
                        drop(listener);
                        listener = create_tcp_listener(bind_addr, port).await?;
                    }
                    LoopFailure::Listener2 => {
                        drop(listener2);
                        listener2 = create_tcp_listener(bind_addr, nat_port).await?;
                    }
                    LoopFailure::ConsoleListener => {
                        drop(listener_console.take());
                        listener_console = listen_console(bind_addr, nat_port as _).await?;
                    }
                    LoopFailure::Listener3 => {
                        drop(listener3);
                        listener3 = create_tcp_listener(bind_addr, ws_port).await?;
                    }
                }
            }
        };
        let listen_signal = listen_signal();
        tokio::select!(
            res = main_task => res,
            res = listen_signal => res,
            _ = relay_pool.monitor() => Ok(()),
        )
    }

    async fn io_loop(
        &mut self,
        rx: &mut Receiver,
        registrations: &mut UdpRegistrations,
        listener: &mut TcpListener,
        listener2: &mut TcpListener,
        listener3: &mut TcpListener,
        listener_console: &mut Option<TcpListener>,
        socket: &mut FramedSocket,
        key: &str,
    ) -> LoopFailure {
        let mut timer_check_relay = interval(Duration::from_millis(CHECK_RELAY_TIMEOUT));
        let mut timer_prune = interval(Duration::from_secs(60));
        loop {
            tokio::select! {
                _ = timer_prune.tick() => {
                    if !key.is_empty() {
                        self.relay_grants.lock().unwrap().prune(Instant::now());
                    }
                    let pm = self.pm.clone();
                    tokio::spawn(async move { pm.prune().await });
                }
                _ = timer_check_relay.tick() => {
                    if self.relay_pool.managed() {
                        continue;
                    }
                    let rs = self.relays().configured.clone();
                    if rs.len() > 1 {
                        let tx = self.tx.clone();
                        tokio::spawn(async move {
                            check_relay_servers(rs, tx).await;
                        });
                    }
                }
                Some(reply) = registrations.join_next(), if !registrations.is_empty() => {
                    match reply {
                        Ok((addr, result)) => {
                            if let Err(err) = send_rk_res(socket, addr, result).await {
                                log::debug!("UDP registration reply failed: {err}");
                            }
                        }
                        Err(err) => log::error!("UDP registration failed: {err}"),
                    }
                }
                Some(data) = rx.recv() => {
                    match data {
                        Data::Msg(msg, addr) => {
                            if let Err(err) = udp_send(socket, msg.as_ref(), addr).await {
                                log::debug!("UDP send failed: {}", err);
                            }
                        }
                        Data::RelayServers0(rs) => {
                            self.parse_relay_servers(&rs);
                            timer_check_relay.reset_immediately();
                        }
                        Data::RelayProbe(source, rs) => { self.relays().apply_probe(&source, rs); }
                    }
                }
                res = socket.next() => {
                    match res {
                        Some(Ok((bytes, addr))) => {
                            // One failed reply is that client's problem, not the
                            // socket's: drop it and carry on (issue #9).
                            let addr: SocketAddr = addr.into();
                            if !is_unicast_source(addr) {
                                continue;
                            }
                            if let Err(err) = self.handle_udp(&bytes, addr, socket, registrations).await {
                                log::debug!("UDP reply failed: {}", err);
                            }
                        }
                        #[cfg(windows)]
                        Some(Err(err)) if udp_connection_reset(&err) => continue,
                        Some(Err(err)) => {
                            log::error!("udp failure: {}", err);
                            return LoopFailure::UdpSocket;
                        }
                        None => {
                            // unreachable!() ?
                        }
                    }
                }
                res = listener2.accept() => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener2(stream, addr).await;
                        }
                        Err(err) => {
                           if retry_accept(&err).await { continue; }
                           log::error!("listener2.accept failed: {}", err);
                           return LoopFailure::Listener2;
                        }
                    }
                }
                res = accept_or_pending(listener_console.as_ref()) => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener2(stream, addr).await;
                        }
                        Err(err) => {
                           if retry_accept(&err).await { continue; }
                           log::error!("console listener.accept failed: {}", err);
                           return LoopFailure::ConsoleListener;
                        }
                    }
                }
                res = listener3.accept() => {
                    match res {
                        Ok((stream, addr))  => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener(stream, addr, key, true).await;
                        }
                        Err(err) => {
                           if retry_accept(&err).await { continue; }
                           log::error!("listener3.accept failed: {}", err);
                           return LoopFailure::Listener3;
                        }
                    }
                }
                res = listener.accept() => {
                    match res {
                        Ok((stream, addr)) => {
                            stream.set_nodelay(true).ok();
                            self.handle_listener(stream, addr, key, false).await;
                        }
                       Err(err) => {
                           if retry_accept(&err).await { continue; }
                           log::error!("listener.accept failed: {}", err);
                           return LoopFailure::Listener;
                       }
                    }
                }
            }
        }
    }

    #[inline]
    async fn handle_udp(
        &mut self,
        bytes: &BytesMut,
        addr: SocketAddr,
        socket: &mut FramedSocket,
        registrations: &mut UdpRegistrations,
    ) -> ResultType<()> {
        if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(bytes) {
            match msg_in.union {
                Some(rendezvous_message::Union::RegisterPeer(rp)) => {
                    // B registered
                    if !rp.id.is_empty() && rp.id.len() <= MAX_PEER_ID_LEN {
                        log::trace!("New peer registered");
                        self.update_addr(rp.id, addr, socket, &rp.relay_hints).await?;
                        if self.inner.serial > rp.serial {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_configure_update(ConfigUpdate {
                                serial: self.inner.serial,
                                rendezvous_servers: (*self.rendezvous_servers).clone(),
                                ..Default::default()
                            });
                            udp_send(socket, &msg_out, addr).await?;
                        }
                    }
                }
                Some(rendezvous_message::Union::RegisterPk(rk)) => {
                    if rk.uuid.is_empty() || rk.pk.is_empty() {
                        return Ok(());
                    }
                    if let Err(result) = self.start_udp_registration(rk, addr, registrations).await {
                        send_rk_res(socket, addr, result).await?;
                    }
                }
                Some(rendezvous_message::Union::PunchHoleRequest(ph)) => {
                    // UDP PunchHoleRequest is intentionally unsupported.
                    // The supported client path sends PunchHoleRequest over TCP/WS.
                }
                Some(rendezvous_message::Union::PunchHoleSent(phs)) => {
                    // Only the device's answer to a UDP punch this server
                    // asked for. It never causes a UDP packet: the answer
                    // goes to the controller over its TCP connection.
                    self.handle_udp_hole_sent(phs, addr).await;
                }
                Some(rendezvous_message::Union::TestNatRequest(_)) => {
                    // The controller learns its public UDP port from this, as
                    // from a STUN server. The one UDP reply to an address taken
                    // from a packet: a few bytes, rate-limited (`crate::punch`).
                    if *UDP_PUNCH
                        && self
                            .punches
                            .lock()
                            .unwrap()
                            .nat_test_allowed(addr.ip(), Instant::now())
                    {
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_test_nat_response(TestNatResponse {
                            port: addr.port() as _,
                            ..Default::default()
                        });
                        udp_send(socket, &msg_out, addr).await?;
                    }
                }
                Some(rendezvous_message::Union::LocalAddr(la)) => {
                    // UDP LocalAddr is intentionally unsupported to avoid UDP reflection/amplification
                }
                Some(rendezvous_message::Union::ConfigureUpdate(mut cu)) => {
                    if is_control_source(addr) && cu.serial > self.inner.serial {
                        let mut inner: Inner = (*self.inner).clone();
                        inner.serial = cu.serial;
                        self.inner = Arc::new(inner);
                        self.rendezvous_servers = Arc::new(
                            cu.rendezvous_servers
                                .drain(..)
                                .filter(|x| {
                                    !x.is_empty()
                                        && test_if_valid_server(x, "rendezvous-server").is_ok()
                                })
                                .collect(),
                        );
                        log::info!(
                            "Updated configuration, {} rendezvous servers",
                            self.rendezvous_servers.len()
                        );
                    }
                }
                Some(rendezvous_message::Union::SoftwareUpdate(su)) => {
                    if !self.inner.version.is_empty() && su.url != self.inner.version {
                        let mut msg_out = RendezvousMessage::new();
                        msg_out.set_software_update(SoftwareUpdate {
                            url: self.inner.software_url.clone(),
                            ..Default::default()
                        });
                        udp_send(socket, &msg_out, addr).await?;
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    async fn validate_registration(
        &self,
        rk: &RegisterPk,
        addr: SocketAddr,
    ) -> Result<(), register_pk_response::Result> {
        if !(1..=MAX_DEVICE_UUID_LEN).contains(&rk.uuid.len())
            || rk.pk.len() != sign::PUBLICKEYBYTES
        {
            return Err(register_pk_response::Result::INVALID_ID_FORMAT);
        }
        if rk.id.len() < 6 || rk.id.len() > MAX_PEER_ID_LEN {
            return Err(UUID_MISMATCH);
        }
        // Charge each valid request once, before a UDP task or ID lock is reserved.
        if !self.check_ip_blocker(&norm_ip(addr.ip()).to_string(), &rk.id).await {
            return Err(TOO_FREQUENT);
        }
        Ok(())
    }

    async fn start_udp_registration(
        &self,
        rk: RegisterPk,
        addr: SocketAddr,
        registrations: &mut UdpRegistrations,
    ) -> Result<(), register_pk_response::Result> {
        self.validate_registration(&rk, addr).await?;
        if registrations.len() >= MAX_UDP_REGISTRATIONS {
            return Err(TOO_FREQUENT);
        }
        // Reserve the ID before spawning. A repeat datagram must not race
        // the first registration or queue behind release-id and stream users.
        let lock = self.registration_locks.get(&rk.id);
        let Ok(guard) = lock.clone().try_lock_owned() else {
            self.registration_locks.release(&rk.id, lock);
            return Err(TOO_FREQUENT);
        };
        let mut server = self.clone();
        registrations.spawn(async move {
            let id = rk.id.clone();
            let result = server.register_pk_locked(rk, addr, None).await;
            drop(guard);
            server.registration_locks.release(&id, lock);
            (addr, result)
        });
        Ok(())
    }

    async fn register_stream(
        &mut self,
        rk: RegisterPk,
        addr: SocketAddr,
        connection: &Connection,
    ) -> register_pk_response::Result {
        if let Err(result) = self.validate_registration(&rk, addr).await {
            return result;
        }
        let id = rk.id.clone();
        let lock = self.registration_locks.get(&id);
        let guard = lock.clone().lock_owned().await;
        let result = self.register_pk_locked(rk, addr, Some(connection)).await;
        drop(guard);
        self.registration_locks.release(&id, lock);
        result
    }

    async fn register_pk_locked(
        &mut self,
        rk: RegisterPk,
        addr: SocketAddr,
        connection: Option<&Connection>,
    ) -> register_pk_response::Result {
        let id = rk.id;
        let Some(grant) = policy::device::register(&id, &rk.uuid, &rk.device_ticket) else {
            return register_pk_response::Result::NOT_DEPLOYED;
        };
        // Keep the socket address for replies. A dual-stack UDP socket can
        // receive the same IPv4 client as TCP under an IPv4-mapped address.
        let client_ip = norm_ip(addr.ip());
        let ip = client_ip.to_string();
        let peer = match self.pm.get_or(&id).await {
            Ok(peer) => peer,
            Err(err) => {
                log::error!("Registration lookup failed: {}", err);
                return register_pk_response::Result::SERVER_ERROR;
            }
        };
        let (changed, ip_changed) = {
            let peer = peer.read().await;
            if peer.uuid.is_empty() {
                (true, false)
            } else {
                let ip_changed = !same_registered_ip(&peer.info.ip, client_ip);
                if peer.uuid == rk.uuid {
                    if ip_changed && peer.pk != rk.pk {
                        log::warn!("Peer registration rejected: address and key mismatch");
                        drop(peer);
                        return UUID_MISMATCH;
                    }
                } else {
                    // Not the uuids themselves: they identify the machines.
                    log::warn!("Peer {} uuid mismatch: registered by another machine", peer_id_for_log(&id));
                    drop(peer);
                    return UUID_MISMATCH;
                }
                (
                    peer.uuid != rk.uuid || peer.pk != rk.pk || ip_changed,
                    ip_changed,
                )
            }
        };
        let mut req_pk = peer.read().await.reg_pk;
        if req_pk.1.elapsed().as_secs() > 6 {
            req_pk.0 = 0;
        } else if req_pk.0 > 2 {
            return TOO_FREQUENT;
        }
        req_pk.0 += 1;
        req_pk.1 = Instant::now();
        peer.write().await.reg_pk = req_pk;
        if ip_changed {
            let mut lock = IP_CHANGES.lock().await;
            if let Some((tm, ips)) = lock.get_mut(&id) {
                if tm.elapsed().as_secs() > IP_CHANGE_DUR {
                    *tm = Instant::now();
                    ips.clear();
                    ips.insert(ip.clone(), 1);
                } else if let Some(v) = ips.get_mut(&ip) {
                    *v += 1;
                } else if ips.len() < MAX_IP_CHANGES_PER_ID {
                    ips.insert(ip.clone(), 1);
                }
            } else {
                lock.insert(
                    id.clone(),
                    (Instant::now(), HashMap::from([(ip.clone(), 1)])),
                );
            }
        }
        // The policy may have changed while waiting for the identity lookup.
        if !grant.current(&id) {
            return register_pk_response::Result::NOT_DEPLOYED;
        }
        if changed {
            let result = self
                .pm
                .update_pk(id.clone(), peer.clone(), rk.uuid, rk.pk, ip)
                .await;
            if result != register_pk_response::Result::OK {
                return result;
            }
        }
        let mut peer = peer.write().await;
        if !grant.current(&id) {
            return register_pk_response::Result::NOT_DEPLOYED;
        }
        if let Some(connection) = connection {
            if connection.is_closed() {
                return register_pk_response::Result::SERVER_ERROR;
            }
            if let Some(old) = peer.stream.take() {
                if old.connection.id != connection.id {
                    old.connection.close();
                }
            }
            peer.relay_report = None;
            peer.stream = Some(Registration {
                grant,
                connection: connection.clone(),
                last_seen: Instant::now(),
            });
        } else {
            if peer.stream.is_none() && peer.socket_addr != addr {
                peer.relay_report = None;
            }
            peer.udp_grant = grant;
            peer.socket_addr = addr;
            peer.last_reg_time = Instant::now();
        }
        self.note_registration(&id, addr.ip());
        register_pk_response::Result::OK
    }

    fn note_registration(&self, id: &str, ip: IpAddr) {
        self.online_queries.registered(ip);
        policy::note_registration(id, ip);
    }

    #[inline]
    async fn handle_tcp(
        &mut self,
        msg_in: RendezvousMessage,
        sink: &mut Option<Sink>,
        addr: SocketAddr,
        peer_ip: IpAddr,
        key: &mut ConnectionKey<'_>,
        transport: Transport,
        binding: Option<(&str, policy::device::Grant)>,
    ) -> TcpActivity {
        let ws = transport != Transport::Native;
        if let Some(payload) = msg_in.union {
            match payload {
                rendezvous_message::Union::PunchHoleRequest(mut ph) => {
                    key.check(&ph.licence_key);
                    // A WebRTC offer carries every interface address of the
                    // controller, and the answer and candidates sent back carry
                    // the device's. 1.5 clients only offer on an encrypted
                    // connection; hold any other client to the same.
                    if !ph.webrtc_sdp_offer.is_empty() {
                        let secure = sink.as_ref().map_or(false, |s| s.is_secure());
                        if !secure || ph.webrtc_sdp_offer.len() > webrtc_signal::MAX_SDP_LEN {
                            log::debug!("Dropped a WebRTC offer: not encrypted or too long");
                            ph.webrtc_sdp_offer.clear();
                        }
                    }
                    return self.handle_tcp_punch_hole_request(
                        addr, peer_ip, ph, key.expected, transport, sink,
                    ).await.unwrap_or(TcpActivity::Complete);
                }
                rendezvous_message::Union::RequestRelay(mut rf) => {
                    if rf.id.len() > MAX_PEER_ID_LEN {
                        log::warn!("Drop RequestRelay: peer ID too long ({} bytes)", rf.id.len());
                        return TcpActivity::Complete;
                    }
                    // The length only: relay uuids are not logged.
                    if let Err(err) = validate_relay_uuid(&rf.uuid) {
                        log::warn!("Drop RequestRelay - {} (length {})", err, rf.uuid.len());
                        return TcpActivity::Complete;
                    }
                    let access = policy::check_initiator_auth(&rf.token, peer_ip, &rf.id)
                        .and_then(|auth| policy::check_target(&rf.id).map(|_| auth));
                    let admission = if key.expected.is_empty() {
                        access.map(|_| ())
                    } else {
                        let configured = (!self.relay_pool.managed())
                            .then(|| self.relays().configured.clone());
                        let offered = self.relay_grants.lock().unwrap()
                            .offered(peer_ip, &rf.id, Instant::now()).map(str::to_owned);
                        key.admit_relay(
                            &rf, access, configured.as_ref().map(|list| list.as_slice()), offered.as_deref(),
                        )
                    };
                    let result = match admission {
                        Ok(()) => self.check_relay_request(addr, transport, &mut rf).await,
                        Err(reason) => Err(reason),
                    };
                    let target_ip = match result {
                        Ok(ip) => ip,
                        Err(reason) => {
                            log::info!("Policy: refused relay: {reason}");
                            Self::send_to_sink(sink, Self::relay_refusal(reason)).await;
                            return TcpActivity::Complete;
                        }
                    };
                    {
                        let target = rf.id.clone();
                        let mut msg_out = RendezvousMessage::new();
                        // The token is for admission only. The peer trusts permission
                        // overrides and audit context as server-issued metadata.
                        msg_out.set_request_relay(RequestRelay {
                            relay_hints: Default::default(),
                            socket_addr: AddrMangle::encode(addr).into(),
                            token: String::new(),
                            control_permissions: MessageField::none(),
                            controlled_context: Self::audit_context("relay"),
                            ..rf
                        });
                        return TcpActivity::forwarded(self.send_to_peer(&target, target_ip, msg_out).await.is_ok());
                    }
                }
                rendezvous_message::Union::RelayResponse(mut rr) => {
                    if let Err(err) = validate_relay_response(&rr.uuid, &rr.relay_server) {
                        log::warn!("Drop RelayResponse - {} (length {})", err, rr.uuid.len());
                        return TcpActivity::Complete;
                    }
                    let addr_b = AddrMangle::decode(&rr.socket_addr);
                    let ack = rr.uuid.is_empty() && rr.relay_server.is_empty();
                    let Some((controller, attempt)) = self.claim_reply(
                        addr_b, peer_ip, rr.id(), &rr.relay_server, Some(ack),
                    ).await else { return TcpActivity::Complete };
                    rr.socket_addr = Default::default();
                    rr.webrtc_sdp_answer = Self::checked_answer(std::mem::take(&mut rr.webrtc_sdp_answer));
                    if !rr.webrtc_sdp_answer.is_empty() {
                        log::info!("WebRTC answer with relay");
                    }
                    let id = rr.id().to_owned();
                    rr.socket_addr_v6 = self.reply_v6(
                        addr_b,
                        &id,
                        &rr.version,
                        (!ws).then_some(peer_ip),
                        &rr.socket_addr_v6,
                    );
                    if !id.is_empty() {
                        let pk = self.get_pk(&rr.version, id).await;
                        rr.set_pk(pk);
                    } else {
                        rr.clear_pk();
                    }
                    let mut msg_out = RendezvousMessage::new();
                    if let Some(refusal) = Self::check_relay_reply(
                        &self.relay_pool, attempt, &mut rr, self.inner.sk.as_ref(),
                    ) {
                        Self::send_to_shared(&controller, refusal);
                        return TcpActivity::Complete;
                    }
                    if !self.relay_pool.managed() && !rr.relay_server.is_empty() {
                        if self.is_lan(addr_b) {
                            // https://github.com/rustdesk/rustdesk-server/issues/24
                            rr.relay_server = self.inner.local_ip.clone();
                        } else if rr.relay_server == self.inner.local_ip {
                            rr.relay_server = self.get_relay_server(addr.ip(), addr_b.ip());
                        }
                    }
                    msg_out.set_relay_response(rr);
                    Self::send_to_shared(&controller, msg_out);
                }
                rendezvous_message::Union::PunchHoleSent(phs) => {
                    if phs.id.is_empty() { return TcpActivity::Complete; }
                    let Some(reply) = self.claim_reply(
                        AddrMangle::decode(&phs.socket_addr), peer_ip, &phs.id, &phs.relay_server, None,
                    ).await else { return TcpActivity::Complete };
                    allow_err!(self.handle_hole_sent(phs, addr, (!ws).then_some(peer_ip), reply).await);
                }
                rendezvous_message::Union::LocalAddr(la) => {
                    if la.id.is_empty() { return TcpActivity::Complete; }
                    let Some(reply) = self.claim_reply(
                        AddrMangle::decode(&la.socket_addr), peer_ip, &la.id, &la.relay_server, None,
                    ).await else { return TcpActivity::Complete };
                    policy::note_local_addr(&la.id, AddrMangle::decode(&la.local_addr), peer_ip);
                    allow_err!(self.handle_local_addr(la, (!ws).then_some(peer_ip), reply).await);
                }
                rendezvous_message::Union::IceCandidate(ice) => {
                    return self.handle_ice_candidate(ice, addr, peer_ip).await;
                }
                rendezvous_message::Union::TestNatRequest(tar) => {
                    let mut msg_out = RendezvousMessage::new();
                    let mut res = TestNatResponse {
                        port: addr.port() as _,
                        ..Default::default()
                    };
                    if self.inner.serial > tar.serial {
                        let mut cu = ConfigUpdate::new();
                        cu.serial = self.inner.serial;
                        cu.rendezvous_servers = (*self.rendezvous_servers).clone();
                        res.cu = MessageField::from_option(Some(cu));
                    }
                    msg_out.set_test_nat_response(res);
                    Self::send_to_sink(sink, msg_out).await;
                }
                rendezvous_message::Union::RegisterPk(rk) => {
                    let connection = match sink.as_ref() {
                        Some(Sink::Queued(connection)) => connection.clone(),
                        _ => return TcpActivity::Complete,
                    };
                    let res = self.register_stream(rk, addr, &connection).await;
                    let mut msg_out = RendezvousMessage::new();
                    msg_out.set_register_pk_response(RegisterPkResponse {
                        result: res.into(),
                        keep_alive: HEARTBEAT_SECONDS,
                        relay_reporting: true,
                        ..Default::default()
                    });
                    Self::send_to_sink(sink, msg_out).await;
                    return if res == register_pk_response::Result::OK {
                        TcpActivity::Refresh
                    } else {
                        TcpActivity::RetryWithoutRefresh
                    };
                }
                rendezvous_message::Union::OnlineRequest(request) => {
                    if !Self::valid_online_request(&request.peers) {
                        return TcpActivity::Complete;
                    }
                    let mut response = RendezvousMessage::new();
                    response.set_online_response(OnlineResponse {
                        states: self.online_states(peer_ip, binding, request).await.into(),
                        ..Default::default()
                    });
                    Self::send_to_sink(sink, response).await;
                }
                _ => {}
            }
        }
        TcpActivity::Complete
    }

    #[inline]
    async fn update_addr(
        &mut self,
        id: String,
        socket_addr: SocketAddr,
        socket: &mut FramedSocket,
        hints: &[u8],
    ) -> ResultType<()> {
        let (request_pk, ip_change) = if let Some(old) = self.pm.get_in_memory(&id).await {
            let mut old = old.write().await;
            let ip = norm_ip(socket_addr.ip());
            let ip_change = old.socket_addr.port() != 0 && ip != norm_ip(old.socket_addr.ip());
            let request_pk = ip_change || !can_refresh_udp(&old)
                || !old.udp_grant.current(&id)
                || (old.udp_grant.bound() && old.socket_addr != socket_addr);
            if !request_pk {
                if old.stream.is_none() {
                    old.relay_report = if old.socket_addr == socket_addr {
                        RelayReport::for_peer(hints)
                    } else { None };
                }
                old.socket_addr = socket_addr;
                old.last_reg_time = Instant::now();
                self.note_registration(&id, ip);
            }
            (request_pk, ip_change && old.reg_pk.0 <= 2)
        } else {
            (true, false)
        };
        if ip_change {
            log::info!("Peer address changed");
        }
        let mut msg_out = RendezvousMessage::new();
        msg_out.set_register_peer_response(RegisterPeerResponse {
            request_pk,
            ..Default::default()
        });
        udp_send(socket, &msg_out, socket_addr).await
    }

    #[inline]
    /// `sender`: the device's address, `None` on WebSocket.
    async fn handle_hole_sent(
        &mut self,
        phs: PunchHoleSent,
        addr: SocketAddr,
        sender: Option<IpAddr>,
        (controller, attempt): (Connection, RelayAttempt),
    ) -> ResultType<()> {
        // punch hole sent from B, tell A that B is ready to be connected
        let addr_a = AddrMangle::decode(&phs.socket_addr);
        log::debug!("TCP punch hole response");
        let socket_addr_v6 =
            self.reply_v6(addr_a, &phs.id, &phs.version, sender, &phs.socket_addr_v6);
        if !phs.webrtc_sdp_answer.is_empty() {
            log::info!("WebRTC answer");
        }
        let mut msg_out = RendezvousMessage::new();
        let mut p = PunchHoleResponse {
            socket_addr: AddrMangle::encode(addr).into(),
            pk: self.get_pk(&phs.version, phs.id).await,
            relay_server: Self::direct_fallback(&self.relay_pool, &attempt, phs.relay_server),
            webrtc_sdp_answer: Self::checked_answer(phs.webrtc_sdp_answer),
            socket_addr_v6,
            ..Default::default()
        };
        if let Ok(t) = phs.nat_type.enum_value() {
            p.set_nat_type(t);
        }
        msg_out.set_punch_hole_response(p);
        controller.send(msg_out.write_to_bytes()?)?;
        Ok(())
    }

    /// A UDP `PunchHoleSent`: the device's answer to a UDP punch, from the
    /// socket it will punch with. Taken only for an open route that granted
    /// UDP, naming that route's device, from that device's registered host,
    /// once. The controller then gets the address the datagram came from.
    async fn handle_udp_hole_sent(&mut self, phs: PunchHoleSent, addr: SocketAddr) {
        if !*UDP_PUNCH {
            return;
        }
        let addr_a = try_into_v4(AddrMangle::decode(&phs.socket_addr));
        let now = Instant::now();
        let Some(route) = self
            .punches
            .lock()
            .unwrap()
            .claim_udp(addr_a, &phs.id, addr.ip(), now)
        else {
            return;
        };
        let Some((controller, attempt)) = self.claim_reply(
            addr_a, addr.ip(), &phs.id, &phs.relay_server, None,
        ).await else { return };
        log::debug!("UDP punch hole response");
        let socket_addr_v6 = self.reply_v6(addr_a, &phs.id, &phs.version, Some(addr.ip()), &phs.socket_addr_v6);
        let mut p = PunchHoleResponse {
            socket_addr: AddrMangle::encode(try_into_v4(addr)).into(),
            pk: self.get_pk(&phs.version, route.target).await,
            relay_server: Self::direct_fallback(&self.relay_pool, &attempt, phs.relay_server),
            is_udp: true,
            socket_addr_v6,
            webrtc_sdp_answer: Self::checked_answer(phs.webrtc_sdp_answer),
            ..Default::default()
        };
        if let Ok(t) = phs.nat_type.enum_value() {
            p.set_nat_type(t);
        }
        let mut msg_out = RendezvousMessage::new();
        msg_out.set_punch_hole_response(p);
        Self::send_to_shared(&controller, msg_out);
    }

    /// The device's IPv6 address for the controller at `addr_a`, from a reply
    /// of device `id` sent by `sender`: only when that controller's route had
    /// its own IPv6 address go to `id`, the reply comes from the host `id`
    /// registered from (never over WebSocket, whose address can come from a
    /// header), and the address is global unicast with a port. Also notes
    /// which version the device runs. Empty otherwise.
    fn reply_v6(
        &self,
        addr_a: SocketAddr,
        id: &str,
        version: &str,
        sender: Option<IpAddr>,
        v6: &[u8],
    ) -> Bytes {
        let Some(sender) = sender else { return Bytes::new() };
        let now = Instant::now();
        let mut punches = self.punches.lock().unwrap();
        let Some(route) = punches.get(try_into_v4(addr_a), now).cloned() else {
            return Bytes::new();
        };
        if route.target != id || !punch::same_host(route.target_ip, sender) {
            return Bytes::new();
        }
        punches.note_version(id, version, now);
        if !route.v6 || v6.is_empty() || v6.len() > 18 {
            return Bytes::new();
        }
        let addr = AddrMangle::decode(v6);
        if !punch::usable_v6(addr) || !punches.v6_back_allowed(addr, now) {
            return Bytes::new();
        }
        log::debug!("IPv6 address reply");
        AddrMangle::encode(addr).into()
    }

    #[inline]
    /// `sender`: the device's address, `None` on WebSocket.
    async fn handle_local_addr(
        &mut self,
        la: LocalAddr,
        sender: Option<IpAddr>,
        (controller, attempt): (Connection, RelayAttempt),
    ) -> ResultType<()> {
        // relay local addrs of B to A
        let addr_a = AddrMangle::decode(&la.socket_addr);
        log::debug!("TCP local addresses response");
        let socket_addr_v6 = self.reply_v6(addr_a, &la.id, &la.version, sender, &la.socket_addr_v6);
        let mut msg_out = RendezvousMessage::new();
        let mut p = PunchHoleResponse {
            socket_addr: la.local_addr.clone(),
            pk: self.get_pk(&la.version, la.id).await,
            relay_server: Self::direct_fallback(&self.relay_pool, &attempt, la.relay_server),
            socket_addr_v6,
            ..Default::default()
        };
        p.set_is_local(true);
        msg_out.set_punch_hole_response(p);
        controller.send(msg_out.write_to_bytes()?)?;
        Ok(())
    }

    #[inline]
    async fn handle_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        peer_ip: IpAddr,
        ph: PunchHoleRequest,
        key: &str,
        transport: Transport,
    ) -> ResultType<(RendezvousMessage, Option<PunchForward>)> {
        let ws = transport != Transport::Native;
        let mut ph = ph;
        let webrtc_offer = std::mem::take(&mut ph.webrtc_sdp_offer);
        if !key.is_empty() && ph.licence_key != key {
            log::warn!("Authentication failed: invalid key");
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_punch_hole_response(PunchHoleResponse {
                failure: punch_hole_response::Failure::LICENSE_MISMATCH.into(),
                ..Default::default()
            });
            return Ok((msg_out, None));
        }
        if ph.id.len() > MAX_PEER_ID_LEN {
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_punch_hole_response(PunchHoleResponse {
                failure: punch_hole_response::Failure::ID_NOT_EXIST.into(),
                ..Default::default()
            });
            return Ok((msg_out, None));
        }
        if let Err(reason) = policy::check_initiator(&ph.token, peer_ip, &ph.id) {
            log::info!("Policy: refused punch: {reason}");
            let refusal =
                Self::punch_refusal(punch_hole_response::Failure::LICENSE_MISMATCH, reason);
            return Ok((refusal, None));
        }
        let id = std::mem::take(&mut ph.id);
        if let Err(reason) = policy::check_target(&id) {
            log::info!("Policy: refused punch: {reason}");
            let refusal = Self::punch_refusal(punch_hole_response::Failure::ID_NOT_EXIST, reason);
            return Ok((refusal, None));
        }
        // punch hole request from A, relay to B,
        // check if in same intranet first,
        // fetch local addrs if in same intranet.
        // because punch hole won't work if in the same intranet,
        // all routers will drop such self-connections.
        let target = match self.pm.get(&id).await {
            Ok(peer) => peer,
            Err(err) => {
                log::error!("Target lookup failed: {}", err);
                return Ok((Self::punch_refusal(punch_hole_response::Failure::OFFLINE, ""), None));
            }
        };
        if let Some(peer) = target {
            let (endpoint, report) = {
                let peer = peer.read().await;
                (peer.endpoint(&id), peer.relay_report.clone())
            };
            if endpoint.is_none() {
                let mut msg_out = RendezvousMessage::new();
                msg_out.set_punch_hole_response(PunchHoleResponse {
                    failure: punch_hole_response::Failure::OFFLINE.into(),
                    ..Default::default()
                });
                return Ok((msg_out, None));
            }
            
            let (peer_addr, peer_ws) = match endpoint {
                Some(endpoint) => endpoint,
                None => unreachable!(),
            };
            // record punch hole request (from addr -> peer id/peer_addr)
            record_punch_req(
                norm_ip(addr.ip()).to_string(),
                norm_ip(peer_addr.ip()).to_string(),
                id.clone(),
            )
            .await;

            let mut msg_out = RendezvousMessage::new();
            let peer_is_lan = self.is_lan(peer_addr);
            let is_lan = self.is_lan(addr);
            let skip_lan = ws || peer_ws || ph.force_relay;
            let relay_forced = skip_lan
                || ALWAYS_USE_RELAY.load(Ordering::SeqCst)
                || (peer_is_lan ^ is_lan);
            // ALWAYS_USE_RELAY still permits native LAN discovery. An explicit
            // client request must reach the device in PunchHole instead.
            let same_intranet = !skip_lan
                && (peer_is_lan && is_lan || norm_ip(peer_addr.ip()) == norm_ip(addr.ip()));
            let route = transport.relay_route(&ph.token, peer_ws);
            let hints = RelayReport::parse(&ph.relay_hints);
            let route = hints.as_ref().map_or(route, |h| h.mapped_route(route));
            let symmetric_v4_only = ph.nat_type.enum_value() == Ok(NatType::SYMMETRIC)
                && ph.socket_addr_v6.is_empty()
                && webrtc_offer.is_empty();
            let needs_relay = !same_intranet && (relay_forced || symmetric_v4_only);
            // Bind the attempt to select's locked result. A first pool install
            // during legacy routing must not turn that answer into a selection.
            let managed_selection = if !ph.relay_hints.is_empty() && hints.is_none() {
                if self.relay_pool.managed() {
                    return Ok((Self::no_relay(), None));
                }
                None
            } else {
                self.relay_pool.select(route, hints.as_ref(), report.as_deref())
            };
            let attempt = RelayAttempt::punch(route, hints.as_ref(), managed_selection.as_deref());
            let managed = managed_selection.is_some();
            let mut relay_server = match managed_selection {
                Some(address) if address.is_empty() && needs_relay => {
                    return Ok((Self::no_relay(), None));
                }
                Some(address) => address,
                None if matches!(route, RelayRoute::Browser { .. } | RelayRoute::Mapped { .. }) => {
                    self.relays().browser_relay(
                        &self.inner.web_relay,
                        &self.inner.advertised_relay,
                        peer_is_lan.then_some(self.inner.local_ip.as_str()),
                    )
                }
                // A managed relay can be on a different machine from hbbs.
                // Only legacy deployments can map it to hbbs's local IP.
                None if relay_forced && peer_is_lan => self.inner.local_ip.clone(),
                None => self.get_relay_server(addr.ip(), peer_addr.ip()),
            };
            let uid = if managed && !relay_server.is_empty() {
                match self.relay_pool.uid(route, &relay_server) {
                    Some(uid) => uid,
                    None if needs_relay => return Ok((Self::no_relay(), None)),
                    None => {
                        // A removed route cannot become an unsigned legacy fallback.
                        relay_server.clear();
                        String::new()
                    }
                }
            } else {
                String::new()
            };
            let relay_ticket = if relay_server.is_empty() {
                String::new()
            } else {
                self.inner.sk.as_ref().and_then(|sk| {
                    relay_ticket::issue(sk, &uuid::Uuid::new_v4().to_string(), &uid, now())
                }).unwrap_or_default()
            };
            let grant = (!key.is_empty() && ph.licence_key == key)
                .then(|| RelayGrant {
                    source: peer_ip,
                    target: id.clone(),
                    offered: relay_server.clone(),
                });
            if relay_forced {
                ph.nat_type = NatType::SYMMETRIC.into();
            }
            let socket_addr = AddrMangle::encode(addr).into();
            let (udp_port, socket_addr_v6) =
                self.grant_punch(&ph, addr, peer_ip, &id, peer_addr, relay_forced, same_intranet);
            if same_intranet {
                log::debug!("Fetch local addr request");
                msg_out.set_fetch_local_addr(FetchLocalAddr {
                    socket_addr,
                    relay_server,
                    relay_ticket,
                    controlled_context: Self::audit_context("lan"),
                    socket_addr_v6,
                    ..Default::default()
                });
            } else {
                log::debug!("Punch hole request");
                // Only now, with the request allowed and going to the device,
                // may candidates flow between the two.
                let webrtc_sdp_offer = if !webrtc_offer.is_empty()
                    && self
                        .webrtc
                        .lock()
                        .await
                        .open(try_into_v4(addr), &id, peer_addr.ip(), Instant::now())
                {
                    log::info!("WebRTC offer");
                    webrtc_offer
                } else {
                    String::new()
                };
                let path = if webrtc_sdp_offer.is_empty() { "punch" } else { "punch-webrtc" };
                msg_out.set_punch_hole(PunchHole {
                    socket_addr,
                    nat_type: ph.nat_type,
                    // Only the controller's explicit request applies to ICE.
                    // A WebSocket transport alone must not force TURN.
                    force_relay: ph.force_relay,
                    relay_server,
                    relay_ticket,
                    controlled_context: Self::audit_context(path),
                    webrtc_sdp_offer,
                    udp_port,
                    socket_addr_v6,
                    ..Default::default()
                });
            }
            Ok((msg_out, Some(PunchForward { endpoint: peer_addr, attempt, grant })))
        } else {
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_punch_hole_response(PunchHoleResponse {
                failure: punch_hole_response::Failure::ID_NOT_EXIST.into(),
                ..Default::default()
            });
            Ok((msg_out, None))
        }
    }

    /// What a punch request may pass on to the device (issue #18): its
    /// `udp_port` and its own IPv6 address. Only from a 1.5 or newer controller
    /// that did not ask for a relay, to a device not known to run an older
    /// client, when nothing forces the relay. An older controller's UDP and
    /// IPv6 attempts hold up its relay fallback for up to 20 seconds, so it gets
    /// a TCP punch as before. Opens the route the device's reply needs.
    #[allow(clippy::too_many_arguments)]
    fn grant_punch(
        &self,
        ph: &PunchHoleRequest,
        addr: SocketAddr,
        peer_ip: IpAddr,
        id: &str,
        peer_addr: SocketAddr,
        relay_forced: bool,
        same_intranet: bool,
    ) -> (i32, Bytes) {
        if relay_forced || !punch::is_1_5(&ph.version) {
            return (0, Bytes::new());
        }
        let now = Instant::now();
        let mut punches = self.punches.lock().unwrap();
        if punches.is_old_client(id, now) {
            return (0, Bytes::new());
        }
        // FetchLocalAddr has no UDP port: on a LAN the device connects locally.
        let udp_port = if *UDP_PUNCH && !same_intranet && (1..=65535).contains(&ph.udp_port) {
            ph.udp_port
        } else {
            0
        };
        let v6 = if *IPV6_PUNCH && (1..=18).contains(&ph.socket_addr_v6.len()) {
            let v6 = AddrMangle::decode(&ph.socket_addr_v6);
            (punch::usable_v6(v6) && punches.v6_allowed(peer_ip, v6, now)).then_some(v6)
        } else {
            None
        };
        if udp_port == 0 && v6.is_none() {
            return (0, Bytes::new());
        }
        let opened = punches.open(
            try_into_v4(addr),
            punch::Route {
                target: id.to_owned(),
                target_ip: norm_ip(peer_addr.ip()),
                udp: udp_port > 0,
                v6: v6.is_some(),
                created: now,
            },
        );
        if !opened {
            return (0, Bytes::new());
        }
        log::debug!(
            "Punch route: udp {}, ipv6 {}",
            udp_port > 0,
            v6.is_some()
        );
        (udp_port, v6.map(|v6| AddrMangle::encode(v6).into()).unwrap_or_default())
    }

    async fn claim_reply(
        &self, controller: SocketAddr, sender: IpAddr, id: &str, address: &str, ack: Option<bool>,
    ) -> Option<(Connection, RelayAttempt)> {
        self.tcp_punch.lock().await.get_mut(&try_into_v4(controller))?
            .claim(&self.relay_pool, sender, id, address, ack)
    }

    // A usable direct response can survive an empty pool. Never echo a
    // device's manually configured or inferred address as an invalid fallback.
    fn direct_fallback(pool: &RelayPool, attempt: &RelayAttempt, address: String) -> String {
        if address.is_empty() || !pool.managed() {
            return address;
        }
        match attempt {
            RelayAttempt::Punch(route) if pool.allows(*route, &address) => address,
            RelayAttempt::Selected { route, address: selected } => {
                if same_endpoint(selected, &address) && pool.allows(*route, selected) {
                    selected.clone()
                } else {
                    String::new()
                }
            }
            _ => String::new(),
        }
    }

    async fn check_relay_request(
        &self,
        addr: SocketAddr,
        transport: Transport,
        request: &mut RequestRelay,
    ) -> Result<IpAddr, &'static str> {
        const OFFLINE: &str = "Remote desktop is offline";
        let peer = self.pm.get_in_memory(&request.id).await.ok_or(OFFLINE)?;
        let ((target_addr, peer_ws), report) = {
            let peer = peer.read().await;
            (peer.endpoint(&request.id).ok_or(OFFLINE)?, peer.relay_report.clone())
        };
        let mut route = transport.relay_route(&request.token, peer_ws);
        let mut controllers = self.tcp_punch.lock().await;
        let controller = controllers.get_mut(&try_into_v4(addr)).ok_or("Relay request expired")?;
        let managed = self.relay_pool.managed();
        let negotiated = managed && !request.relay_hints.is_empty();
        if negotiated {
            let hints = RelayReport::parse(&request.relay_hints).ok_or(NO_RELAY)?;
            route = hints.mapped_route(route);
            // Keep the address already announced by the device on the first
            // fallback. A retry is a new allocation, never a one-leg redirect.
            if hints.retry() {
                request.relay_server = self.relay_pool.select(route, Some(&hints), report.as_deref())
                    .filter(|s| !s.is_empty()).ok_or(NO_RELAY)?;
            }
        }
        let uid = if managed {
            Some(self.relay_pool.uid(route, &request.relay_server).ok_or(NO_RELAY)?)
        } else {
            None
        };
        request.relay_ticket = self.inner.sk.as_ref().and_then(|sk| {
            relay_ticket::issue(sk, &request.uuid, uid.as_deref().unwrap_or_default(), now())
        }).unwrap_or_default();
        let attempt = RelayAttempt::Requested {
            route,
            address: if managed { request.relay_server.clone() } else { String::new() },
            uid,
            selected_uuid: negotiated.then(|| request.uuid.clone()),
            ticket: request.relay_ticket.clone(),
        };
        if !controller.remember(&request.id, target_addr.ip(), attempt) {
            return Err(NO_RELAY);
        }
        Ok(target_addr.ip())
    }

    // Legacy controllers dial the original address after an empty ACK. Only a
    // negotiated request can consume our selected address and UUID instead.
    fn check_relay_reply(
        pool: &RelayPool,
        attempt: RelayAttempt,
        reply: &mut RelayResponse,
        sk: Option<&sign::SecretKey>,
    ) -> Option<RendezvousMessage> {
        // Neither peer is an issuer. Replace even a well-formed incoming ticket.
        reply.relay_uid.clear();
        reply.relay_ticket.clear();
        let uid = match attempt {
            RelayAttempt::Requested { route, address, uid, selected_uuid, ticket } => {
                if reply.uuid.is_empty() && reply.relay_server.is_empty() {
                    if pool.managed() && (uid.is_none() || uid != pool.uid(route, &address)) {
                        return Some(Self::relay_refusal(NO_RELAY));
                    }
                    if let Some(uuid) = selected_uuid {
                        reply.uuid = uuid;
                        reply.relay_server = address;
                        reply.relay_uid = uid.unwrap_or_default();
                    }
                    reply.relay_ticket = ticket;
                    return None;
                }
                if pool.managed() {
                    return Some(Self::relay_refusal(NO_RELAY));
                }
                String::new()
            }
            RelayAttempt::Selected { route, address } => {
                let Some(uid) = pool.uid(route, &address) else { return Some(Self::no_relay()) };
                if reply.uuid.is_empty() || !same_endpoint(&address, &reply.relay_server) {
                    return Some(Self::no_relay());
                }
                reply.relay_uid = uid.clone();
                uid
            }
            RelayAttempt::Punch(route) if pool.managed() => {
                let Some(uid) = pool.uid(route, &reply.relay_server) else { return Some(Self::no_relay()) };
                uid
            }
            RelayAttempt::Punch(_) => String::new(),
        };
        reply.relay_ticket = sk.and_then(|sk| relay_ticket::issue(sk, &reply.uuid, &uid, now()))
            .unwrap_or_default();
        None
    }

    fn no_relay() -> RendezvousMessage {
        Self::punch_refusal(punch_hole_response::Failure::OFFLINE, NO_RELAY)
    }

    fn relay_refusal(reason: &str) -> RendezvousMessage {
        let mut message = RendezvousMessage::new();
        message.set_relay_response(RelayResponse {
            refuse_reason: reason.to_owned(),
            ..Default::default()
        });
        message
    }

    /// A punch hole refusal the client shows as text. `other_failure` is what
    /// clients display (since 1.1.8); `failure` is for anything older.
    fn punch_refusal(
        failure: punch_hole_response::Failure,
        reason: &str,
    ) -> RendezvousMessage {
        let mut msg_out = RendezvousMessage::new();
        msg_out.set_punch_hole_response(PunchHoleResponse {
            failure: failure.into(),
            other_failure: reason.to_owned(),
            ..Default::default()
        });
        msg_out
    }

    fn valid_online_request(peers: &[String]) -> bool {
        peers.len() <= MAX_ONLINE_PEERS && peers.iter().all(|id| id.len() <= MAX_PEER_ID_LEN)
    }

    async fn online_states(
        &self,
        ip: IpAddr,
        binding: Option<(&str, policy::device::Grant)>,
        request: OnlineRequest,
    ) -> BytesMut {
        let peers = request.peers;
        let mut states = BytesMut::zeroed((peers.len() + 7) / 8);
        let proof = if request.device_ticket.is_empty() {
            None
        } else {
            let Some(proof) = policy::device::online(&request.id, &request.device_ticket) else {
                return states;
            };
            Some(proof)
        };
        // A recent registration at this IP never proves ownership in strict mode.
        let eligible = || match binding {
            Some((id, grant)) => grant.current(id),
            None => proof.is_some() || !policy::device::requires_ticket(),
        };
        let authenticated = binding.is_some() || proof.is_some();
        if !eligible() || !self.online_queries.allow(ip, authenticated, peers.len()) {
            return states;
        }
        if let Some(proof) = &proof {
            let uuid = match self.pm.get(&request.id).await {
                Ok(Some(peer)) => Some(peer.read().await.uuid.clone()),
                Ok(None) => None,
                Err(_) => return states,
            };
            if !proof.matches(&request.id, uuid.as_deref()) {
                return states;
            }
        }
        for (i, peer_id) in peers.iter().enumerate() {
            if let Some(peer) = self.pm.get_in_memory(peer_id).await {
                let online = peer.read().await.endpoint(peer_id).is_some();
                // bytes index from left to right
                let states_idx = i / 8;
                let bit_idx = 7 - i % 8;
                if online {
                    states[states_idx] |= 0x01 << bit_idx;
                }
            }
        }

        // A policy refresh or expiry can race the asynchronous peer lookups.
        if !eligible() || proof.as_ref().is_some_and(|p| !p.current(&request.id)) {
            states.fill(0);
        }
        states
    }

    #[inline]
    async fn handle_online_request(
        &mut self,
        stream: &mut FramedStream,
        ip: IpAddr,
        request: OnlineRequest,
    ) -> ResultType<()> {
        if !Self::valid_online_request(&request.peers) {
            return Ok(());
        }
        let states = self.online_states(ip, None, request).await;
        let mut msg_out = RendezvousMessage::new();
        msg_out.set_online_response(OnlineResponse {
            states: states.into(),
            ..Default::default()
        });
        stream.send(&msg_out).await?;

        Ok(())
    }

    async fn send_to_peer(&self, id: &str, target_ip: IpAddr, msg: RendezvousMessage) -> ResultType<()> {
        let peer = self
            .pm
            .get_in_memory(id)
            .await
            .ok_or_else(|| anyhow!("peer is unavailable"))?;
        let peer = peer.read().await;
        let Some((addr, stream)) = peer.route(id) else {
            bail!("peer is offline");
        };
        if !punch::same_host(target_ip, addr.ip()) {
            bail!("signalling target changed");
        }
        if let Some(stream) = stream {
            stream.connection.send(msg.write_to_bytes()?)
        } else {
            self.tx.send(Data::Msg(msg.into(), addr))?;
            Ok(())
        }
    }

    /// Immediate replies stay on the requesting connection.
    #[inline]
    async fn send_to_sink(sink: &mut Option<Sink>, msg: RendezvousMessage) {
        if let Some(sink) = sink.as_mut() {
            match msg.write_to_bytes() {
                Ok(bytes) => {
                    allow_err!(sink.write(bytes).await);
                }
                Err(err) => log::error!("Cannot encode signalling response: {}", err),
            }
        }
    }

    /// False when the connection is gone or its queue is full.
    fn send_to_shared(sink: &Connection, msg: RendezvousMessage) -> bool {
        match msg.write_to_bytes() {
            Ok(bytes) => sink.send(bytes).is_ok(),
            Err(_) => false,
        }
    }

    /// How hbbs set this connection up, for the console's connection log
    /// (issue #130). RustDesk 1.5+ devices echo `conn_audit_ref` back
    /// unchanged in their connection audit; older ones ignore it. The console
    /// reads the part after `cd1/`, and decides relay separately from what
    /// hbbr reports, since a punch hole can still end up relayed.
    fn audit_context(path: &str) -> MessageField<ControlledContext> {
        MessageField::some(ControlledContext {
            conn_audit_ref: format!("{AUDIT_REF_PREFIX}{path}"),
            ..Default::default()
        })
    }

    fn checked_answer(answer: String) -> String {
        if answer.len() > webrtc_signal::MAX_SDP_LEN {
            String::new()
        } else {
            answer
        }
    }

    /// Pass an ICE candidate on: from a controller to the device it is
    /// offering to (`id` set), or from that device back to the controller
    /// (`socket_addr` set). Anything else is dropped.
    async fn handle_ice_candidate(
        &mut self, ice: IceCandidate, addr: SocketAddr, sender: IpAddr,
    ) -> TcpActivity {
        let valid = !ice.candidate.is_empty()
            && ice.candidate.len() <= webrtc_signal::MAX_CANDIDATE_LEN
            && ice.session_key.len() <= webrtc_signal::MAX_SESSION_KEY_LEN
            && ice.id.is_empty() != ice.socket_addr.is_empty();
        let now = Instant::now();
        let mut msg_out = RendezvousMessage::new();
        msg_out.set_ice_candidate(IceCandidate {
            session_key: ice.session_key,
            candidate: ice.candidate,
            ..Default::default()
        });
        if !ice.id.is_empty() {
            let source = try_into_v4(addr);
            let target_ip = {
                let mut routes = self.webrtc.lock().await;
                let Some(route) = routes.get(source, now) else { return TcpActivity::Complete };
                let ip = route.target_ip;
                // Reject only this frame. Do not renew the receive timeout or tear down
                // the answer path when the controller runs out of trickle ICE slots.
                if !valid || !routes.allow_to_peer(source, &ice.id, now) {
                    return TcpActivity::RetryWithoutRefresh;
                }
                ip
            };
            return TcpActivity::forwarded(self.send_to_peer(&ice.id, target_ip, msg_out).await.is_ok());
        }
        if !valid {
            return TcpActivity::Complete;
        }
        let controller = try_into_v4(AddrMangle::decode(&ice.socket_addr));
        let mut routes = self.webrtc.lock().await;
        if !routes.allow_to_controller(controller, sender, now) {
            return TcpActivity::Complete;
        }
        let sink = routes.get(controller, now).and_then(|route| route.sink.clone());
        if let Some(sink) = sink {
            if Self::send_to_shared(&sink, msg_out) {
                return TcpActivity::Refresh;
            }
            routes.close(controller);
        }
        TcpActivity::Complete
    }

    #[inline]
    async fn handle_tcp_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        peer_ip: IpAddr,
        ph: PunchHoleRequest,
        key: &str,
        transport: Transport,
        sink: &mut Option<Sink>,
    ) -> ResultType<TcpActivity> {
        let target = ph.id.clone();
        let (msg, to_addr) = self
            .handle_punch_hole_request(addr, peer_ip, ph, key, transport)
            .await?;
        let Some(PunchForward { endpoint, attempt, grant }) = to_addr else {
            let secure = sink.as_ref().is_some_and(Sink::is_secure);
            let activity = TcpActivity::negative_lookup(secure, &target, &msg);
            Self::send_to_sink(sink, msg).await;
            return Ok(activity);
        };
        let address = try_into_v4(addr);
        let connection = {
            let mut controllers = self.tcp_punch.lock().await;
            let Some(controller) = controllers.get_mut(&address) else { return Ok(TcpActivity::Complete) };
            if !controller.remember(&target, endpoint.ip(), attempt) {
                return Ok(TcpActivity::Complete);
            }
            controller.connection.clone()
        };
        if !msg.punch_hole().webrtc_sdp_offer.is_empty() {
            if let Some(route) = self.webrtc.lock().await.get(address, Instant::now()) {
                route.sink = Some(connection);
            }
        }
        self.send_to_peer(&target, endpoint.ip(), msg).await?;
        if let Some(grant) = grant {
            self.relay_grants.lock().unwrap().issue(grant, Instant::now());
        }
        Ok(TcpActivity::Refresh)
    }

    #[inline]
    async fn handle_udp_punch_hole_request(
        &mut self,
        addr: SocketAddr,
        ph: PunchHoleRequest,
        key: &str,
    ) -> ResultType<()> {
        let (msg, to_addr) = self
            .handle_punch_hole_request(addr, addr.ip(), ph, key, Transport::Native)
            .await?;
        self.tx.send(Data::Msg(
            msg.into(),
            match to_addr {
                Some(forward) => forward.endpoint,
                None => addr,
            },
        ))?;
        Ok(())
    }

    async fn check_ip_blocker(&self, ip: &str, id: &str) -> bool {
        ip_blocker_allows(
            &mut *IP_BLOCKER.lock().await,
            ip,
            id,
            *MAX_REGISTER_BURST_PER_IP,
            *MAX_NEW_IDS_PER_IP,
            MAX_IP_BLOCKER_ENTRIES,
        )
    }

    /// The `release-id` admin command: forget a peer so another machine can
    /// take its ID (issue #19). One line back: `OK <id>`, `OK <id> online` when
    /// it was online (it may register again at once if it still runs),
    /// `NOT_FOUND <id>`, or `ERROR <reason>`.
    async fn release_id(&self, id: &str) -> String {
        // Not while a registration of this ID is in progress.
        let lock = self.registration_locks.get(id);
        let guard = lock.clone().lock_owned().await;
        let result = self.pm.release(id).await;
        drop(guard);
        self.registration_locks.release(id, lock);
        match result {
            Ok(Some(online)) => {
                log::info!("Released ID {} (online: {})", peer_id_for_log(id), online);
                if online {
                    format!("OK {id} online\n")
                } else {
                    format!("OK {id}\n")
                }
            }
            Ok(None) => format!("NOT_FOUND {id}\n"),
            Err(err) => {
                log::error!("Failed to release ID {}: {}", peer_id_for_log(id), err);
                format!("ERROR {}\n", err.to_string().replace('\n', " "))
            }
        }
    }

    fn relays(&self) -> std::sync::MutexGuard<'_, LegacyRelayPool> {
        self.legacy_relays.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn parse_relay_servers(&self, relay_servers: &str) {
        if self.relay_pool.managed() {
            return;
        }
        let configured = relay_endpoints(relay_servers);
        log::info!("Configured {} relay servers", configured.len());
        // Never resolve host names on the signalling loop. The first timer
        // tick (also requested after a settings change) probes the new pool.
        // A single endpoint needs no local lookup: it is advertised as-is.
        self.relays().configure(configured);
    }

    fn get_relay_server(&self, _pa: IpAddr, _pb: IpAddr) -> String {
        let active = self.relays().active.clone();
        if active.is_empty() {
            return String::new();
        } else if active.len() == 1 {
            return active[0].clone();
        }
        let i = ROTATION_RELAY_SERVER.fetch_add(1, Ordering::SeqCst) % active.len();
        active[i].clone()
    }

    async fn check_cmd(&self, cmd: &str) -> String {
        use std::fmt::Write as _;

        let mut res = "".to_owned();
        let mut fds = cmd.trim().split(' ');
        match fds.next() {
            Some("h") => {
                res = format!(
                    "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
                    "relay-servers(rs) <separated by ,>",
                    "reload-geo(rg)",
                    "ip-blocker(ib) [<ip>|<number>] [-]",
                    "ip-changes(ic) [<id>|<number>] [-]",
                    "punch-requests(pr) [<number>] [-]",
                    "always-use-relay(aur) [Y|N]",
                    "test-geo(tg) <ip1> <ip2>",
                    "policy(pol)",
                    "release-id(rid) <id>"
                )
            }
            Some("release-id" | "rid") => {
                res = match fds.next().filter(|id| !id.is_empty()) {
                    None => "ERROR usage: release-id <id>\n".to_owned(),
                    Some(id) => self.release_id(id).await,
                };
            }
            Some("relay-servers" | "rs") => {
                if let Some(rs) = fds.next() {
                    if self.relay_pool.managed() {
                        res = "ERROR relay pool is managed by the console\n".to_owned();
                    } else {
                        self.tx.send(Data::RelayServers0(rs.to_owned())).ok();
                    }
                } else {
                    let active = self.relay_pool.active()
                        .unwrap_or_else(|| self.relays().active.as_ref().clone());
                    for ip in &active {
                        let _ = writeln!(res, "{ip}");
                    }
                }
            }
            Some("ip-blocker" | "ib") => {
                let mut lock = IP_BLOCKER.lock().await;
                lock.retain(|&_, (a, b)| {
                    a.1.elapsed().as_secs() <= IP_BLOCK_DUR
                        || b.1.elapsed().as_secs() <= DAY_SECONDS
                });
                res = format!("{}\n", lock.len());
                let ip = fds.next();
                let mut start = ip.map(|x| x.parse::<i32>().unwrap_or(-1)).unwrap_or(-1);
                if start < 0 {
                    if let Some(ip) = ip {
                        let ip = blocker_key(ip);
                        if let Some((a, b)) = lock.get(&ip) {
                            let _ = writeln!(
                                res,
                                "{}/{}s {}/{}s",
                                a.0,
                                a.1.elapsed().as_secs(),
                                b.0.len(),
                                b.1.elapsed().as_secs()
                            );
                        }
                        if fds.next() == Some("-") {
                            lock.remove(&ip);
                        }
                    } else {
                        start = 0;
                    }
                }
                if start >= 0 {
                    let mut it = lock.iter();
                    for i in 0..start.saturating_add(10) {
                        let x = it.next();
                        if x.is_none() {
                            break;
                        }
                        if i < start {
                            continue;
                        }
                        if let Some((ip, (a, b))) = x {
                            let _ = writeln!(
                                res,
                                "{}: {}/{}s {}/{}s",
                                ip,
                                a.0,
                                a.1.elapsed().as_secs(),
                                b.0.len(),
                                b.1.elapsed().as_secs()
                            );
                        }
                    }
                }
            }
            Some("ip-changes" | "ic") => {
                let mut lock = IP_CHANGES.lock().await;
                lock.retain(|&_, v| v.0.elapsed().as_secs() < IP_CHANGE_DUR_X2 && v.1.len() > 1);
                res = format!("{}\n", lock.len());
                let id = fds.next();
                let mut start = id.map(|x| x.parse::<i32>().unwrap_or(-1)).unwrap_or(-1);
                if !(0..=10_000_000).contains(&start) {
                    if let Some(id) = id {
                        if let Some((tm, ips)) = lock.get(id) {
                            let _ = writeln!(res, "{}s {:?}", tm.elapsed().as_secs(), ips);
                        }
                        if fds.next() == Some("-") {
                            lock.remove(id);
                        }
                    } else {
                        start = 0;
                    }
                }
                if start >= 0 {
                    let mut it = lock.iter();
                    for i in 0..start.saturating_add(10) {
                        let x = it.next();
                        if x.is_none() {
                            break;
                        }
                        if i < start {
                            continue;
                        }
                        if let Some((id, (tm, ips))) = x {
                            let _ = writeln!(res, "{}: {}s {:?}", id, tm.elapsed().as_secs(), ips,);
                        }
                    }
                }
            }
            Some("punch-requests" | "pr") => {
                use std::fmt::Write as _;
                let mut lock = PUNCH_REQS.lock().await;
                let arg = fds.next();
                if let Some("-") = arg { lock.clear(); }
                else {
                    let mut start = arg.and_then(|x| x.parse::<usize>().ok()).unwrap_or(0);
                    let mut page_size = fds.next().and_then(|x| x.parse::<usize>().ok()).unwrap_or(10);
                    if page_size == 0 { page_size = 10; }
                    for (_, e) in lock.iter().enumerate().skip(start).take(page_size) {
                        let age = e.tm.elapsed();
                        let event_system = punch_event_time(std::time::SystemTime::now(), age);
                        let event_iso = chrono::DateTime::<chrono::Utc>::from(event_system)
                            .to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
                        let _ = writeln!(res, "{} {} -> {}@{}", event_iso, e.from_ip, e.to_id, e.to_ip);
                    }
                }
            }
            Some("always-use-relay" | "aur") => {
                if let Some(rs) = fds.next() {
                    if rs.to_uppercase() == "Y" {
                        ALWAYS_USE_RELAY.store(true, Ordering::SeqCst);
                    } else {
                        ALWAYS_USE_RELAY.store(false, Ordering::SeqCst);
                    }
                } else {
                    let _ = writeln!(
                        res,
                        "ALWAYS_USE_RELAY: {:?}",
                        ALWAYS_USE_RELAY.load(Ordering::SeqCst)
                    );
                }
            }
            Some("policy" | "pol") => {
                res = policy::describe();
            }
            Some("test-geo" | "tg") => {
                if let Some(relay) = self.relay_pool.choose(RelayRoute::Native) {
                    res = format!("{relay:?}");
                } else if let Some(rs) = fds.next() {
                    if let Ok(a) = rs.parse::<IpAddr>() {
                        if let Some(rs) = fds.next() {
                            if let Ok(b) = rs.parse::<IpAddr>() {
                                res = format!("{:?}", self.get_relay_server(a, b));
                            }
                        } else {
                            res = format!("{:?}", self.get_relay_server(a, a));
                        }
                    }
                }
            }
            _ => {}
        }
        res
    }

    async fn handle_listener2(&self, stream: TcpStream, addr: SocketAddr) {
        let Some(permit) = SIGNAL_CONNECTIONS.acquire(addr.ip()) else { return };
        let mut rs = self.clone();
        if is_control_source(addr) {
            tokio::spawn(async move {
                let _permit = permit;
                let mut stream = stream;
                let mut buffer = [0; 1024];
                if let Ok(Ok(n)) = timeout(1000, stream.read(&mut buffer[..])).await {
                    if let Ok(data) = std::str::from_utf8(&buffer[..n]) {
                        let res = rs.check_cmd(data).await;
                        if let Err(err) = write_console_reply(&mut stream, &res).await {
                            log::warn!("Failed to send hbbs console reply: {err}");
                        }
                    }
                }
            });
            return;
        }
        let mut stream = FramedStream::from(stream, addr);
        *stream.codec_mut() = signal_codec();
        stream.set_send_timeout(WRITE_TIMEOUT);
        tokio::spawn(async move {
            let _permit = permit;
            let mut stream = stream;
            if let Some(Ok(bytes)) = stream.next_timeout(30_000).await {
                if let Ok(msg_in) = RendezvousMessage::parse_from_bytes(&bytes) {
                    match msg_in.union {
                        Some(rendezvous_message::Union::TestNatRequest(_)) => {
                            let mut msg_out = RendezvousMessage::new();
                            msg_out.set_test_nat_response(TestNatResponse {
                                port: addr.port() as _,
                                ..Default::default()
                            });
                            stream.send(&msg_out).await.ok();
                        }
                        Some(rendezvous_message::Union::OnlineRequest(or)) => {
                            allow_err!(rs.handle_online_request(&mut stream, addr.ip(), or).await);
                        }
                        _ => {}
                    }
                }
            }
        });
    }

    async fn handle_listener(&self, stream: TcpStream, addr: SocketAddr, key: &str, ws: bool) {
        let Some(permit) = SIGNAL_CONNECTIONS.acquire(addr.ip()) else { return };
        log::debug!("TCP connection, ws: {ws}");
        let mut rs = self.clone();
        let key = key.to_owned();
        tokio::spawn(async move {
            allow_err!(rs.handle_listener_inner(stream, addr, &key, ws, permit).await);
        });
    }

    async fn handle_listener_inner(
        &mut self,
        stream: TcpStream,
        addr: SocketAddr,
        key: &str,
        ws: bool,
        mut permit: Permit,
    ) -> ResultType<()> {
        // The client address: the TCP peer, or on WebSocket the address a
        // trusted reverse proxy names. Registration, rate limits and the
        // access policy all use this one address.
        let mut effective_addr = try_into_v4(addr);
        let mut transport = Transport::Native;
        let (mut writer, mut reader, mut exchange_sk) = if ws {
            use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
            let callback = |request: &Request, response: Response| {
                transport = if request.headers().contains_key("origin") {
                    Transport::Browser
                } else {
                    Transport::WebSocket
                };
                effective_addr.set_ip(client_ip(addr.ip(), request.headers()));
                Ok(response)
            };
            let stream = timeout(
                WRITE_TIMEOUT,
                tokio_tungstenite::accept_hdr_async_with_config(
                    stream,
                    callback,
                    Some(signal_ws_config()),
                ),
            )
            .await??;
            let (tx, rx) = stream.split();
            (Sink::Ws(tx), Reader::Ws(rx), None)
        } else {
            let (tx, rx) = Framed::new(stream, signal_codec()).split();
            let mut sink = TcpSink {
                sink: tx,
                encrypt: None,
            };
            let exchange = timeout(
                WRITE_TIMEOUT,
                Self::key_exchange_offer(self.inner.sk.as_ref(), &mut sink),
            )
            .await?;
            (Sink::TcpStream(sink), Reader::Tcp(rx), exchange)
        };
        let peer_ip = effective_addr.ip();
        if !permit.reassign(peer_ip) {
            return Ok(());
        }
        // Keep the real client IP for validation, but never key a proxy session
        // by IP:0. Reserve a nonzero address token for its entire lifetime.
        let (connection, mut outbound, mut cancelled) = {
            let mut connections = self.tcp_punch.lock().await;
            let mut token = effective_addr;
            if ws {
                let start = token.port().max(1);
                token.set_port(start);
                while connections.contains_key(&token) {
                    token.set_port(if token.port() == u16::MAX {
                        1
                    } else {
                        token.port() + 1
                    });
                    if token.port() == start {
                        bail!("no free WebSocket correlation address");
                    }
                }
            } else if connections.contains_key(&token) {
                bail!("duplicate signalling endpoint");
            }
            let (connection, rx, stop) = Connection::new(token, ws);
            connections.insert(token, Controller::new(connection.clone()));
            (connection, rx, stop)
        };
        if ws {
            connection.set_secure();
        }
        let mut sink = Some(Sink::Queued(connection.clone()));
        let mut connection_key = ConnectionKey { expected: key, verified: false };
        let mut bound: Option<String> = None;
        let mut binding = policy::device::Grant::default();
        let mut decrypt: Option<Encrypt> = None;
        let mut last_received = Instant::now();
        let mut heartbeat = interval(HEARTBEAT_INTERVAL);
        heartbeat.tick().await;
        let result: ResultType<()> = async {
            loop {
                tokio::select! {
                    _ = cancelled.changed() => break,
                    bytes = outbound.recv() => {
                        match bytes { Some(bytes) => writer.write(bytes).await?, None => break }
                    }
                    _ = tokio::time::sleep_until((last_received + RECEIVE_TIMEOUT).into()) => {
                        bail!("signalling receive timeout");
                    }
                    _ = heartbeat.tick() => {
                        if let Some(id) = bound.as_deref() {
                            if !binding.current(id) { break; }
                            writer.write(Vec::new()).await?;
                        }
                    }
                    received = reader.next() => {
                        let mut bytes = match received? { Some(bytes) => bytes, None => break };
                        if let Some(dec) = decrypt.as_mut() {
                            dec.dec(&mut bytes)?;
                        }
                        if connection.is_closed() { break; }
                        if bytes.is_empty() {
                            // Only an authenticated registration can refresh presence.
                            if let Some(id) = bound.as_ref() {
                                if !self.touch_stream(id, connection.id).await { break; }
                                last_received = Instant::now();
                            }
                            continue;
                        }
                        let message = RendezvousMessage::parse_from_bytes(&bytes)?;
                        // Online queries recheck the grant and return a zero bitmap on denial.
                        if !matches!(message.union.as_ref(), Some(
                            rendezvous_message::Union::RegisterPk(_) | rendezvous_message::Union::OnlineRequest(_)
                        )) && bound.as_deref().is_some_and(|id| !binding.current(id))
                        {
                            break;
                        }
                        if let Some(secret) = exchange_sk.take() {
                            if let Some(reply) = Self::key_exchange_reply(&message, &secret) {
                                let cipher = reply?;
                                decrypt = Some(cipher.clone());
                                if let Sink::TcpStream(sink) = &mut writer { sink.encrypt = Some(cipher); }
                                connection.set_secure();
                                last_received = Instant::now();
                                continue;
                            }
                        }
                        // A stream report can update only the device that
                        // registered on this exact, still-current connection.
                        if let Some(rendezvous_message::Union::RegisterPeer(ref rp)) = message.union {
                            if bound.as_ref() != Some(&rp.id) { break; }
                            if let Some(peer) = self.pm.get_in_memory(&rp.id).await {
                                let mut peer = peer.write().await;
                                if peer.stream.as_ref().map(|s| s.connection.id) != Some(connection.id) {
                                    break;
                                }
                                peer.relay_report = RelayReport::for_peer(&rp.relay_hints);
                            }
                            continue;
                        }
                        let registering = match message.union {
                            Some(rendezvous_message::Union::RegisterPk(ref rk)) => Some(rk.id.clone()),
                            _ => None,
                        };
                        // A stream cannot silently change the device it represents.
                        if let (Some(old), Some(new)) = (&bound, &registering) {
                            if old != new { bail!("registered stream cannot change device ID"); }
                        }
                        let activity = self.handle_tcp(
                            message, &mut sink, connection.addr, peer_ip, &mut connection_key, transport,
                            bound.as_deref().map(|id| (id, binding)),
                        ).await;
                        if let Some(ref id) = registering {
                            if let Some(peer) = self.pm.get_in_memory(id).await {
                                let peer = peer.read().await;
                                if let Some(stream) = peer.stream.as_ref().filter(|s| s.connection.id == connection.id) {
                                    log::debug!("Registered stream, ws={ws}");
                                    bound = Some(id.clone());
                                    binding = stream.grant;
                                }
                            }
                        }
                        let keep = activity == TcpActivity::Refresh;
                        if keep {
                            if let Some(id) = &bound {
                                if !self.touch_stream(id, connection.id).await { break; }
                            }
                            last_received = Instant::now();
                        }
                        // Flush responses in order before completing a short request.
                        for _ in 0..64 {
                            match outbound.try_recv() { Ok(bytes) => writer.write(bytes).await?, Err(_) => break }
                        }
                        if activity == TcpActivity::Complete && bound.is_none() { break; }
                    }
                }
            }
            Ok(())
        }.await;
        connection.close();
        if let Some(id) = bound {
            if let Some(peer) = self.pm.get_in_memory(&id).await {
                let mut peer = peer.write().await;
                if peer.stream.as_ref().map(|s| s.connection.id) == Some(connection.id) {
                    peer.stream = None;
                    peer.relay_report = None;
                }
            }
        }
        {
            let mut connections = self.tcp_punch.lock().await;
            if connections.get(&connection.addr).map(|c| c.connection.id) == Some(connection.id) {
                connections.remove(&connection.addr);
            }
        }
        {
            self.webrtc.lock().await.close(connection.addr);
            self.punches.lock().unwrap().close(connection.addr);
        }
        writer.close().await;
        log::debug!("TCP connection closed");
        result
    }

    async fn touch_stream(&self, id: &str, connection_id: u64) -> bool {
        if let Some(peer) = self.pm.get_in_memory(id).await {
            let mut peer = peer.write().await;
            if let Some(stream) = peer.stream.as_mut() {
                if stream.connection.id == connection_id && !stream.connection.is_closed() && stream.grant.current(id) {
                    stream.last_seen = Instant::now();
                    // A stream registers once; its heartbeats keep the
                    // policy's address match fresh, as UDP RegisterPeer does.
                    self.note_registration(id, stream.connection.addr.ip());
                    return true;
                }
            }
        }
        false
    }

    /// Server half of the signalling handshake, step 1: hand the client a
    /// throwaway public key signed with the server key it already trusts.
    ///
    /// Sent unprompted on every plain-TCP connection, because that is what the
    /// client waits for. Clients that do not encrypt signalling skip past the
    /// message (they have skipped unknown key-exchange frames since 1.2.0), so
    /// offering it costs them nothing.
    ///
    /// Returns the secret half to keep for step 2, or `None` when there is no
    /// server key pair to sign with — an unsigned offer is worthless, since the
    /// signature is the only thing proving the key came from this server.
    async fn key_exchange_offer(
        sk: Option<&sign::SecretKey>,
        sink: &mut TcpSink,
    ) -> Option<KxOffer> {
        let (ex, offer) = KxOffer::new(sk?);
        let mut msg_out = RendezvousMessage::new();
        msg_out.set_key_exchange(ex);
        let bytes = msg_out.write_to_bytes().ok()?;
        sink.sink.send(Bytes::from(bytes)).await.ok()?;
        Some(offer)
    }

    /// Server half of the signalling handshake, step 2: unseal the symmetric
    /// key the client generated for the rest of this connection, and make the
    /// cipher for the version it picked: version 0 uses that key both ways,
    /// version 1 one key per direction bound to the exchange (issue #17).
    ///
    /// `None` means the frame was not a key exchange at all and belongs to the
    /// normal message path; `Some(Err(..))` means it was one and was bad, which
    /// is fatal for the connection.
    fn key_exchange_reply(msg_in: &RendezvousMessage, offer: &KxOffer) -> Option<ResultType<Encrypt>> {
        match &msg_in.union {
            Some(rendezvous_message::Union::KeyExchange(ex)) => Some(offer.accept(ex)),
            _ => None,
        }
    }

    #[cfg(test)]
    fn key_exchange_accept(bytes: &[u8], offer: &KxOffer) -> Option<ResultType<Encrypt>> {
        Self::key_exchange_reply(&RendezvousMessage::parse_from_bytes(bytes).ok()?, offer)
    }

    #[inline]
    async fn get_pk(&mut self, version: &str, id: String) -> Bytes {
        if version.is_empty() || self.inner.sk.is_none() {
            Bytes::new()
        } else {
            match self.pm.get(&id).await {
                Ok(Some(peer)) => {
                    let pk = peer.read().await.pk.clone();
                    if pk.is_empty() {
                        return Bytes::new();
                    }
                    sign::sign(
                        &IdPk {
                            id,
                            pk,
                            ..Default::default()
                        }
                        .write_to_bytes()
                        .unwrap_or_default(),
                        self.inner.sk.as_ref().unwrap(),
                    )
                    .into()
                }
                Ok(None) => Bytes::new(),
                Err(err) => {
                    log::error!("Peer key lookup failed: {}", err);
                    Bytes::new()
                }
            }
        }
    }

    #[inline]
    fn get_server_sk(key: &str, db: &str) -> ResultType<(String, Option<sign::SecretKey>)> {
        let mut out_sk = None;
        let mut key = key.to_owned();
        if let Ok(sk) = base64::decode(&key) {
            if sk.len() == sign::SECRETKEYBYTES {
                key = base64::encode(&sk[(sign::SECRETKEYBYTES / 2)..]);
                let mut tmp = [0u8; sign::SECRETKEYBYTES];
                tmp[..].copy_from_slice(&sk);
                out_sk = Some(sign::SecretKey(tmp));
            }
        }

        if key.is_empty() || key == "-" || key == "_" {
            let (pk, sk) = crate::common::gen_sk_for_db(0, db)?;
            out_sk = sk;
            if !key.is_empty() {
                key = pk;
            }
        }

        if !key.is_empty() {
            log::info!("Server key configured");
        }
        Ok((key, out_sk))
    }

    #[inline]
    fn is_lan(&self, addr: SocketAddr) -> bool {
        self.inner.mask.as_ref().is_some_and(|network| in_lan(network, addr.ip()))
    }
}

fn is_control_source(addr: SocketAddr) -> bool {
    norm_ip(addr.ip()).is_loopback()
}

fn in_lan(network: &Ipv4Network, ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => network.contains(ip),
        IpAddr::V6(ip) => ip.to_ipv4_mapped().is_some_and(|ip| network.contains(ip)),
    }
}

#[cfg(any(windows, test))]
fn udp_connection_reset(err: &hbb_common::anyhow::Error) -> bool {
    err.downcast_ref::<std::io::Error>()
        .is_some_and(|error| error.kind() == std::io::ErrorKind::ConnectionReset)
}

fn punch_event_time(now: std::time::SystemTime, age: Duration) -> std::time::SystemTime {
    now.checked_sub(age).unwrap_or(std::time::UNIX_EPOCH)
}

async fn check_relay_servers(rs0: Arc<RelayServers>, tx: Sender) {
    let checks = rs0.iter().map(|endpoint| {
        let host = if endpoint.contains(':') {
            endpoint.clone()
        } else {
            format!("{}:{}", endpoint, config::RELAY_PORT)
        };
        async move {
            // FramedStream limits each connect, but not the preceding DNS
            // lookup. Bound the entire probe, including all address families.
            let probe = FramedStream::new(&host, None, CHECK_RELAY_TIMEOUT);
            matches!(timeout(CHECK_RELAY_TIMEOUT, probe).await, Ok(Ok(_)))
        }
    });
    let reachable = join_all(checks).await;
    let rs: Vec<_> = rs0.iter().zip(reachable)
        .filter_map(|(endpoint, ok)| ok.then(|| endpoint.clone()))
        .collect();
    if !rs.is_empty() {
        tx.send(Data::RelayProbe(rs0, rs)).ok();
    }
}

// temp solution to solve udp socket failure
/// Watchdog state of the UDP self-test.
struct SelfTest {
    answered: bool,
    last_answer: Instant,
    failing: bool,
}

impl SelfTest {
    const TIMEOUT_SECS: u64 = 12;

    fn new() -> Self {
        Self {
            answered: false,
            last_answer: Instant::now(),
            failing: false,
        }
    }

    fn answer(&mut self) {
        self.answered = true;
        self.last_answer = Instant::now();
    }

    /// The outcome of one send. A failure before any answer means the test
    /// cannot run on this address (for example no IPv6 loopback) and is
    /// returned. Later ones are logged and the send is retried: a request that
    /// was not sent gets no answer, so they do not count towards the timeout.
    fn sent(&mut self, res: ResultType<()>) -> ResultType<()> {
        match res {
            Ok(()) => {
                if self.failing {
                    log::info!("idesk-hbbs self-test: sending works again");
                    self.failing = false;
                }
            }
            Err(err) if !self.answered => return Err(err),
            Err(err) => {
                if !self.failing {
                    log::warn!("idesk-hbbs self-test: send failed, retrying: {err}");
                    self.failing = true;
                }
                self.last_answer = Instant::now();
            }
        }
        Ok(())
    }

    fn timed_out(&self) -> bool {
        self.last_answer.elapsed().as_secs() > Self::TIMEOUT_SECS
    }
}

/// Sends a `RegisterPeer` to this hbbs every second. If hbbs stops answering
/// requests that were sent, its UDP socket is assumed dead and the process
/// exits so its supervisor restarts it, as upstream does. Failed sends never
/// end it (issue #11).
async fn test_hbbs(addr: SocketAddr) -> ResultType<()> {
    let mut addr = addr;
    if addr.ip().is_unspecified() {
        addr.set_ip(if addr.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        });
    }

    let mut socket = FramedSocket::new(config::Config::get_any_listen_addr(addr.is_ipv4())).await?;
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_register_peer(RegisterPeer {
        id: "(:test_hbbs:)".to_owned(),
        ..Default::default()
    });
    let mut state = SelfTest::new();

    let mut timer = interval(Duration::from_secs(1));
    loop {
        tokio::select! {
          _ = timer.tick() => {
              if state.timed_out() {
                  if !state.answered {
                      bail!("Timeout of test_hbbs");
                  }
                  log::error!("idesk-hbbs stopped answering its UDP self-test, exiting to be restarted");
                  std::process::exit(1);
              }
              let res = udp_send(&mut socket, &msg_out, addr).await;
              state.sent(res)?;
          }
          Some(Ok((bytes, _))) = socket.next() => {
              if RendezvousMessage::parse_from_bytes(&bytes).is_ok() {
                 log::trace!("Received hbbs self-test reply");
                 state.answer();
              }
          }
        }
    }
}

#[inline]
async fn send_rk_res(
    socket: &mut FramedSocket,
    addr: SocketAddr,
    res: register_pk_response::Result,
) -> ResultType<()> {
    let mut msg_out = RendezvousMessage::new();
    msg_out.set_register_pk_response(RegisterPkResponse {
        result: res.into(),
        ..Default::default()
    });
    udp_send(socket, &msg_out, addr).await
}

/// Sends one datagram. `FramedSocket::send` goes through tokio-util's
/// `UdpFramed` sink, which keeps a datagram whose send failed and retries it
/// before every later one, so one bad destination failed every reply after it
/// until the socket was rebuilt (issue #9). This writes to the socket itself.
async fn udp_send(
    socket: &mut FramedSocket,
    msg: &impl hbb_common::protobuf::Message,
    addr: SocketAddr,
) -> ResultType<()> {
    let size = msg.compute_size();
    if size > MAX_UDP_PAYLOAD {
        log::debug!("Dropping oversized UDP message ({size} bytes)");
        return Ok(());
    }
    match socket {
        FramedSocket::Direct(framed) => {
            framed.get_ref().send_to(&msg.write_to_bytes()?, addr).await?;
            Ok(())
        }
        socket => socket.send(msg, addr).await,
    }
}

/// Older peer databases can store either form of the same IPv4 address.
fn same_registered_ip(stored: &str, client: IpAddr) -> bool {
    stored.parse::<IpAddr>().ok().map(norm_ip) == Some(norm_ip(client))
}

/// A heartbeat may refresh a live UDP registration. A database lookup or a
/// stream registration alone never establishes the sender of a UDP packet.
fn can_refresh_udp(peer: &Peer) -> bool {
    peer.udp_online() && peer.pk.len() == sign::PUBLICKEYBYTES
}

/// Whether a datagram's source can be answered: a port, and a unicast address.
/// Nothing is sent to port 0, broadcast, multicast or the unspecified address.
fn is_unicast_source(addr: SocketAddr) -> bool {
    addr.port() != 0
        && match norm_ip(addr.ip()) {
            IpAddr::V4(ip) => !(ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast()),
            IpAddr::V6(ip) => !(ip.is_unspecified() || ip.is_multicast()),
        }
}

async fn create_udp_listener(
    bind_addr: Option<IpAddr>,
    port: i32,
    rmem: usize,
) -> ResultType<FramedSocket> {
    if let Some(bind_addr) = bind_addr {
        let addr = SocketAddr::new(bind_addr, port as _);
        return FramedSocket::new_reuse(&addr, true, rmem).await;
    }
    let addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), port as _);
    if let Ok(s) = FramedSocket::new_reuse(&addr, true, rmem).await {
        log::debug!("UDP listener ready");
        return Ok(s);
    }
    let addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port as _);
    let s = FramedSocket::new_reuse(&addr, true, rmem).await?;
    log::debug!("UDP listener ready");
    Ok(s)
}

#[inline]
async fn create_tcp_listener(bind_addr: Option<IpAddr>, port: i32) -> ResultType<TcpListener> {
    let s = listen_tcp(bind_addr, port as _).await?;
    log::debug!("TCP listener ready");
    Ok(s)
}

#[cfg(test)]
mod key_exchange_tests {
    //! Wire-level tests for the signalling handshake.
    //!
    //! The client half here is written to the same algorithm the RustDesk
    //! client uses (1.4 for version 0, 1.5 for version 1), so these tests are a
    //! compatibility check and not just a round trip against ourselves: if
    //! either side of the exchange drifts, real clients stop connecting and
    //! these tests stop passing together.

    use super::*;
    use hbb_common::tokio::net::TcpListener as TokioTcpListener;
    use sodiumoxide::crypto::secretbox;

    /// Which client answers the offer.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Client {
        /// Before 1.5: ignores `version` and `signed_params`, answers version 0.
        Legacy,
        /// 1.5: checks the signed parameters when the key's bit 255 asks for
        /// them, and picks the highest version both speak.
        V1,
    }

    fn offer_of(offer: &[u8]) -> ResultType<KeyExchange> {
        match RendezvousMessage::parse_from_bytes(offer)?.union {
            Some(rendezvous_message::Union::KeyExchange(ex)) => Ok(ex),
            _ => bail!("not a key exchange"),
        }
    }

    /// The client half of step 2: verify the server's signed public key, mint a
    /// symmetric key for the connection, seal it to the server, and make the
    /// client's cipher for the version it picked.
    fn client_reply(
        offer: &[u8],
        server_pk: &sign::PublicKey,
        client: Client,
    ) -> ResultType<(RendezvousMessage, Encrypt)> {
        let ex = offer_of(offer)?;
        if ex.keys.len() != 1 {
            bail!("expected 1 key, got {}", ex.keys.len());
        }
        let their_pk_b = sign::verify(&ex.keys[0], server_pk)
            .map_err(|_| anyhow!("signature mismatch in key exchange"))?;
        if their_pk_b.len() != box_::PUBLICKEYBYTES {
            bail!("wrong public key length");
        }
        let mut pk = [0u8; box_::PUBLICKEYBYTES];
        pk.copy_from_slice(&their_pk_b);
        let mut advertised = 0;
        if client == Client::V1 {
            if pk[box_::PUBLICKEYBYTES - 1] & 0x80 != 0 || !ex.signed_params.is_empty() {
                let params = sign::verify(&ex.signed_params, server_pk)
                    .ok()
                    .and_then(|p| KxParams::parse_from_bytes(p.strip_prefix(KX_PARAMS_DOMAIN)?).ok())
                    .ok_or_else(|| anyhow!("missing or invalid signed key exchange parameters"))?;
                if params.pk[..] != pk[..] || params.version != ex.version {
                    bail!("version or key does not match its signature");
                }
            }
            advertised = ex.version;
        }
        let picked = hbb_common::tcp::kx_version_for(advertised);

        let (our_pk_b, our_sk_b) = box_::gen_keypair();
        let key = secretbox::gen_key();
        let nonce = box_::Nonce([0u8; box_::NONCEBYTES]);
        let sealed = box_::seal(&key.0, &nonce, &box_::PublicKey(pk), &our_sk_b);

        let mut msg_out = RendezvousMessage::new();
        msg_out.set_key_exchange(KeyExchange {
            keys: vec![Vec::from(our_pk_b.0).into(), sealed.into()],
            version: picked,
            ..Default::default()
        });
        let cipher = if picked == 0 {
            Encrypt::new(key)
        } else {
            Encrypt::new_split(
                key,
                true,
                &KxTranscript {
                    initiator_pk: &our_pk_b.0,
                    responder_pk: &pk,
                    advertised,
                    picked,
                },
            )?
        };
        Ok((msg_out, cipher))
    }

    /// Full handshake over a real socket, then an encrypted message each way,
    /// for an older client (version 0) and a 1.5 client (version 1).
    #[tokio::test]
    async fn secures_a_connection_and_both_directions_decrypt() {
        for client in [Client::Legacy, Client::V1] {
            secures_with(client).await;
        }
    }

    async fn secures_with(client: Client) {
        let (server_pk, server_sk) = sign::gen_keypair();
        let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (a, mut b) = Framed::new(stream, BytesCodec::new()).split();
            let mut sink = TcpSink {
                sink: a,
                encrypt: None,
            };
            let offer = RendezvousServer::key_exchange_offer(Some(&server_sk), &mut sink)
                .await
                .expect("offer sent");

            let mut bytes = b.next().await.unwrap().unwrap();
            let cipher = RendezvousServer::key_exchange_accept(&bytes, &offer)
                .expect("frame was a key exchange")
                .expect("key exchange accepted");
            let mut decrypt = cipher.clone();
            sink.encrypt = Some(cipher);

            // Server -> client, encrypted.
            let mut msg_out = RendezvousMessage::new();
            msg_out.set_test_nat_response(TestNatResponse {
                port: 4242,
                ..Default::default()
            });
            let mut wrapped = Some(Sink::TcpStream(sink));
            RendezvousServer::send_to_sink(&mut wrapped, msg_out.clone()).await;
            RendezvousServer::send_to_sink(&mut wrapped, msg_out).await;

            // Client -> server, encrypted, twice: counters stay in step.
            let mut ids = Vec::new();
            for _ in 0..2 {
                bytes = b.next().await.unwrap().unwrap();
                decrypt.dec(&mut bytes).expect("decrypts client traffic");
                match RendezvousMessage::parse_from_bytes(&bytes).unwrap().union {
                    Some(rendezvous_message::Union::RegisterPeer(rp)) => ids.push(rp.id),
                    _ => panic!("unexpected message after handshake"),
                }
            }
            ids
        });

        let stream = TcpStream::connect(addr).await.unwrap();
        let (mut a, mut b) = Framed::new(stream, BytesCodec::new()).split();
        let offer = b.next().await.unwrap().unwrap();
        let (reply, mut cipher) =
            client_reply(&offer, &server_pk, client).expect("offer accepted by client");
        assert_eq!(reply.key_exchange().version, if client == Client::V1 { 1 } else { 0 });
        a.send(Bytes::from(reply.write_to_bytes().unwrap()))
            .await
            .unwrap();

        for _ in 0..2 {
            let mut bytes = b.next().await.unwrap().unwrap();
            cipher.dec(&mut bytes).expect("decrypts server traffic");
            match RendezvousMessage::parse_from_bytes(&bytes).unwrap().union {
                Some(rendezvous_message::Union::TestNatResponse(r)) => assert_eq!(r.port, 4242),
                _ => panic!("unexpected message from server"),
            }
        }

        let mut msg_out = RendezvousMessage::new();
        msg_out.set_register_peer(RegisterPeer {
            id: "handshake-test".to_owned(),
            ..Default::default()
        });
        for _ in 0..2 {
            a.send(Bytes::from(cipher.enc(&msg_out.write_to_bytes().unwrap())))
                .await
                .unwrap();
        }

        assert_eq!(server.await.unwrap(), vec!["handshake-test"; 2], "{client:?}");
    }

    /// The offer advertises version 1, marks its key and signs both.
    #[test]
    fn the_offer_is_marked_and_signed_for_version_1() {
        let (server_pk, server_sk) = sign::gen_keypair();
        let (ex, offer) = KxOffer::new(&server_sk);
        assert_eq!(ex.version, KX_VERSION_LATEST);
        let pk = sign::verify(&ex.keys[0], &server_pk).unwrap();
        assert_eq!(&pk[..], &offer.pk[..]);
        assert_ne!(pk[box_::PUBLICKEYBYTES - 1] & 0x80, 0);
        let params = sign::verify(&ex.signed_params, &server_pk).unwrap();
        let params = KxParams::parse_from_bytes(params.strip_prefix(KX_PARAMS_DOMAIN).unwrap()).unwrap();
        assert_eq!((&params.pk[..], params.version), (&pk[..], KX_VERSION_LATEST));
    }

    /// Version 1 seals the same thing differently in each direction, and a
    /// 1.5 client refuses an offer whose version was stripped.
    #[test]
    fn version_1_keys_differ_per_direction_and_resist_stripping() {
        let (server_pk, server_sk) = sign::gen_keypair();
        let mut msg = RendezvousMessage::new();
        let (ex, offer) = KxOffer::new(&server_sk);
        msg.set_key_exchange(ex.clone());
        let (reply, mut client) =
            client_reply(&msg.write_to_bytes().unwrap(), &server_pk, Client::V1).unwrap();
        let mut server = offer.accept(reply.key_exchange()).unwrap();
        assert_ne!(client.enc(b"x"), server.enc(b"x"));

        let mut stripped = ex;
        stripped.version = 0;
        stripped.signed_params = Default::default();
        msg.set_key_exchange(stripped);
        assert!(client_reply(&msg.write_to_bytes().unwrap(), &server_pk, Client::V1).is_err());
    }

    /// A server with no key pair must not offer: the signature is the only
    /// thing that makes the offer meaningful, so an unsigned one is worse than
    /// none at all.
    #[tokio::test]
    async fn no_server_key_means_no_offer() {
        let listener = TokioTcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (a, _b) = Framed::new(stream, BytesCodec::new()).split();
            let mut sink = TcpSink {
                sink: a,
                encrypt: None,
            };
            RendezvousServer::key_exchange_offer(None, &mut sink)
                .await
                .is_none()
        });
        let stream = TcpStream::connect(addr).await.unwrap();
        let (_a, mut b) = Framed::new(stream, BytesCodec::new()).split();
        assert!(server.await.unwrap());
        // Either a clean end of stream or nothing at all — anything else means
        // we put an offer on the wire that no client could verify.
        if let Ok(Some(_)) = timeout(300, b.next()).await {
            panic!("nothing should be sent without a server key");
        }
    }

    /// A client that never encrypts sends a normal message first. That must
    /// read as "not a key exchange" so the connection carries on in plain text
    /// rather than being torn down.
    #[test]
    fn plain_client_traffic_is_not_mistaken_for_a_handshake() {
        let (_, offer) = KxOffer::new(&sign::gen_keypair().1);
        let mut msg = RendezvousMessage::new();
        msg.set_punch_hole_request(PunchHoleRequest {
            id: "123456789".to_owned(),
            ..Default::default()
        });
        let bytes = msg.write_to_bytes().unwrap();
        assert!(RendezvousServer::key_exchange_accept(&bytes, &offer).is_none());
        // Garbage is not a handshake either.
        assert!(RendezvousServer::key_exchange_accept(b"\x01\x02\x03", &offer).is_none());
    }

    /// A malformed or undecryptable exchange, or one for a version we do not
    /// speak, is fatal for that connection — silently continuing in plain
    /// text would let anyone strip the encryption.
    #[test]
    fn a_bad_exchange_is_an_error_not_a_fallback() {
        let (server_pk, server_sk) = sign::gen_keypair();
        let (ex, offer) = KxOffer::new(&server_sk);
        let bad = |ex: KeyExchange| {
            let mut msg = RendezvousMessage::new();
            msg.set_key_exchange(ex);
            RendezvousServer::key_exchange_accept(&msg.write_to_bytes().unwrap(), &offer)
                .expect("recognised as a key exchange")
                .is_err()
        };
        assert!(bad(KeyExchange {
            keys: vec![vec![0u8; box_::PUBLICKEYBYTES].into()],
            ..Default::default()
        }));

        // Right shape, sealed to somebody else's key.
        let (other_pk_b, _) = box_::gen_keypair();
        let (client_pk_b, client_sk_b) = box_::gen_keypair();
        let nonce = box_::Nonce([0u8; box_::NONCEBYTES]);
        let sealed = box_::seal(&secretbox::gen_key().0, &nonce, &other_pk_b, &client_sk_b);
        assert!(bad(KeyExchange {
            keys: vec![Vec::from(client_pk_b.0).into(), sealed.into()],
            ..Default::default()
        }));

        // A good reply, but for a version past ours.
        let mut msg = RendezvousMessage::new();
        msg.set_key_exchange(ex);
        let (reply, _) =
            client_reply(&msg.write_to_bytes().unwrap(), &server_pk, Client::V1).unwrap();
        let mut newer = reply.key_exchange().clone();
        newer.version = KX_VERSION_LATEST + 1;
        assert!(bad(newer));
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn secure_lookup_miss_can_retry_without_refreshing_a_denial() {
        use punch_hole_response::Failure;
        use TcpActivity::*;
        let missing = RendezvousServer::punch_refusal(Failure::ID_NOT_EXIST, "");
        let denied = RendezvousServer::punch_refusal(Failure::ID_NOT_EXIST, "policy");
        let wrong_key = RendezvousServer::punch_refusal(Failure::LICENSE_MISMATCH, "");
        assert_eq!(TcpActivity::negative_lookup(true, "123456", &missing), RetryWithoutRefresh);
        assert_eq!(TcpActivity::negative_lookup(false, "123456", &missing), Complete);
        assert_eq!(TcpActivity::negative_lookup(true, "123456", &denied), Complete);
        assert_eq!(TcpActivity::negative_lookup(true, "123456", &wrong_key), Complete);
        assert_eq!(TcpActivity::negative_lookup(true, "", &missing), Complete);
        assert_eq!(TcpActivity::negative_lookup(true, "123456", &RendezvousMessage::new()), Complete);
        let oversized = "x".repeat(MAX_PEER_ID_LEN + 1);
        assert_eq!(TcpActivity::negative_lookup(true, &oversized, &missing), Complete);
        assert_eq!(TcpActivity::forwarded(false), Complete);
        assert_eq!(TcpActivity::forwarded(true), Refresh);
    }

    #[test]
    fn online_requests_are_bounded_before_peer_lookup() {
        let mut peers = vec!["test".to_owned(); super::MAX_ONLINE_PEERS];
        assert!(super::RendezvousServer::valid_online_request(&peers));
        peers.push("excess".to_owned());
        assert!(!super::RendezvousServer::valid_online_request(&peers));
        assert!(!super::RendezvousServer::valid_online_request(&["x".repeat(super::MAX_PEER_ID_LEN + 1)]));
    }

    use super::*;

    #[test]
    fn control_and_lan_checks_only_collapse_mapped_ipv6() {
        let network: Ipv4Network = "127.0.0.0/8".parse().unwrap();
        for (text, loopback, lan) in [
            ("127.0.0.1:1234", true, true),
            ("[::1]:1234", true, false),
            ("[::ffff:127.0.0.1]:1234", true, true),
            ("[::127.0.0.1]:1234", false, false),
            ("[::ffff:192.0.2.1]:1234", false, false),
        ] {
            let addr: SocketAddr = text.parse().unwrap();
            assert_eq!(is_control_source(addr), loopback, "{text}");
            assert_eq!(in_lan(&network, addr.ip()), lan, "{text}");
            assert_eq!(in_lan(&network, try_into_v4(addr).ip()), lan, "{text}");
        }
        let network = "192.168.0.0/16".parse().unwrap();
        assert!(in_lan(&network, "::ffff:192.168.1.2".parse().unwrap()));
        assert!(!in_lan(&network, "::192.168.1.2".parse().unwrap()));
    }

    #[test]
    fn open_console_requires_a_key_or_a_forwarded_punch_on_a_new_relay_connection() {
        let source = "192.0.2.44".parse().unwrap();
        let now = Instant::now();
        let mut grants = RelayGrants::default();
        let admission = Ok(policy::InitiatorAuth::PolicyOnly);
        let mut request = RequestRelay {
            id: "123456".into(), relay_server: "edge.example".into(), ..Default::default()
        };
        let mut first = ConnectionKey { expected: "expected", verified: false };
        assert_eq!(first.admit_relay(&request, admission, None, None), Err(NO_RELAY));
        first.check("expected");
        assert_eq!(first.admit_relay(&request, admission, None, None), Ok(()));
        grants.issue(RelayGrant {
            source, target: request.id.clone(), offered: request.relay_server.clone(),
        }, now);
        let mut next = ConnectionKey { expected: "expected", verified: false };
        let offered = grants.offered(source, &request.id, now);
        assert_eq!(next.admit_relay(&request, admission, None, offered), Ok(()));
        assert!(!next.verified);
        request.licence_key = "wrong".into();
        assert_eq!(next.admit_relay(&request, admission, None, offered), Err(NO_RELAY));
        request.licence_key.clear();
        let expired = grants.offered(source, &request.id, now + RELAY_GRANT_TTL);
        assert_eq!(next.admit_relay(&request, admission, None, expired), Err(NO_RELAY));
    }

    #[test]
    fn relay_credentials_neither_override_a_wrong_key_nor_authenticate_the_next_request() {
        let mut key = ConnectionKey { expected: "expected", verified: false };
        let mut request = RequestRelay { token: "credential".into(), ..Default::default() };
        let valid = Ok(policy::InitiatorAuth::ConsoleCredential);
        assert_eq!(key.admit_relay(&request, valid, None, None), Ok(()));
        assert!(!key.verified);
        let unknown = Ok(policy::InitiatorAuth::PolicyOnly);
        assert_eq!(key.admit_relay(&request, unknown, None, None), Err(NO_RELAY));
        key.check("expected");
        let denied = Err(policy::DENY_INCOMING_ONLY);
        assert_eq!(
            key.admit_relay(&request, denied, None, Some("edge.example")), Err(policy::DENY_INCOMING_ONLY)
        );
        request.licence_key = "wrong".into();
        assert_eq!(key.admit_relay(&request, valid, None, Some("edge.example")), Err(NO_RELAY));
        assert_eq!(key.admit_relay(&request, denied, None, None), Err(NO_RELAY));
        assert!(!key.verified);
    }

    #[test]
    fn standalone_relay_requires_the_connection_key_and_a_configured_destination() {
        let admission = Ok(policy::InitiatorAuth::PolicyOnly);
        let configured = relay_endpoints("edge.example:21117,[2001:db8::1]:30117");
        let mut key = ConnectionKey { expected: "expected", verified: false };
        let mut request = RequestRelay::default();
        assert_eq!(key.admit_relay(&request, admission, Some(&configured), None), Err(NO_RELAY));
        key.check("expected");
        assert_eq!(key.admit_relay(&request, admission, Some(&[]), None), Ok(()));
        request.relay_server = "EDGE.example.".into();
        assert_eq!(key.admit_relay(&request, admission, Some(&configured), None), Ok(()));
        assert_eq!(key.admit_relay(&request, admission, Some(&[]), None), Err(NO_RELAY));
        for address in ["edge.example:21118", "other.example", "edge.example:0", "127.0.0.1"] {
            request.relay_server = address.into();
            assert_eq!(key.admit_relay(&request, admission, Some(&configured), None), Err(NO_RELAY));
        }
        request.relay_server = "[2001:db8::1]:30117".into();
        request.licence_key = "wrong".into();
        assert_eq!(key.admit_relay(&request, admission, Some(&configured), None), Err(NO_RELAY));
        request.licence_key.clear();
        assert_eq!(key.admit_relay(&request, admission, Some(&configured), None), Err(NO_RELAY));
        request.licence_key = "expected".into();
        assert_eq!(key.admit_relay(&request, admission, Some(&configured), None), Ok(()));
    }

    #[test]
    fn forwarded_punch_grants_only_the_same_source_and_peer_until_expiry() {
        let admission = Ok(policy::InitiatorAuth::PolicyOnly);
        let now = Instant::now();
        let source: IpAddr = "192.0.2.8".parse().unwrap();
        let mapped = "::ffff:192.0.2.8".parse().unwrap();
        let mut grants = RelayGrants::default();
        grants.issue(RelayGrant {
            source: mapped,
            target: "123456".into(),
            offered: "10.1.0.1".into(),
        }, now);
        let configured = relay_endpoints("edge.example");
        let mut key = ConnectionKey { expected: "expected", verified: false };
        let mut request = RequestRelay {
            id: "123456".into(), relay_server: "10.1.0.1:21117".into(), ..Default::default()
        };
        let offered = grants.offered(source, &request.id, now + Duration::from_secs(59));
        assert_eq!(key.admit_relay(&request, admission, Some(&configured), offered), Ok(()));
        assert!(!key.verified);
        assert!(grants.offered(source, "123457", now).is_none());
        assert!(grants.offered("192.0.2.9".parse().unwrap(), &request.id, now).is_none());
        request.relay_server = "10.1.0.2".into();
        assert_eq!(key.admit_relay(&request, admission, Some(&configured), offered), Err(NO_RELAY));
        request.relay_server = "edge.example".into();
        request.licence_key = "wrong".into();
        assert_eq!(key.admit_relay(&request, admission, Some(&configured), offered), Err(NO_RELAY));
        request.licence_key.clear();
        let expired = grants.offered(mapped, &request.id, now + RELAY_GRANT_TTL);
        assert_eq!(key.admit_relay(&request, admission, Some(&configured), expired), Err(NO_RELAY));
        grants.prune(now + RELAY_GRANT_TTL);
        assert!(grants.entries.is_empty() && grants.issued.is_empty());
    }

    #[test]
    fn standalone_grants_replace_old_routes_and_bound_both_indexes() {
        let admission = Ok(policy::InitiatorAuth::PolicyOnly);
        let now = Instant::now();
        let source = "198.51.100.4".parse().unwrap();
        let mut grants = RelayGrants::default();
        let grant = |target: &str, relay: &str| RelayGrant {
            source, target: target.into(), offered: relay.into(),
        };
        grants.issue(grant("123456", "old.example"), now);
        let later = now + Duration::from_secs(1);
        grants.issue(grant("123456", ""), later);
        assert_eq!(grants.issued.len(), 1);
        let mut key = ConnectionKey { expected: "key", verified: false };
        let request = RequestRelay { relay_server: "fallback.example".into(), ..Default::default() };
        let offered = grants.offered(source, "123456", now + RELAY_GRANT_TTL);
        assert_eq!(offered, Some(""));
        assert_eq!(key.admit_relay(&request, admission, Some(&[]), offered), Ok(()));
        assert_eq!(
            key.admit_relay(&request, admission, Some(&["different.example".into()]), offered), Err(NO_RELAY)
        );
        assert_eq!(key.admit_relay(&request, admission, Some(&[]), None), Err(NO_RELAY));
        for id in 0..MAX_RELAY_GRANTS {
            grants.issue(grant(&id.to_string(), ""), later + Duration::from_secs(1));
        }
        assert_eq!(grants.entries.len(), MAX_RELAY_GRANTS);
        assert_eq!(grants.issued.len(), MAX_RELAY_GRANTS);
        assert!(!grants.entries.contains_key(&(source, "123456".into())));
    }

    #[test]
    fn only_udp_connection_reset_is_ignorable_on_windows() {
        use std::io::{Error, ErrorKind};
        assert!(udp_connection_reset(&anyhow!(Error::from(ErrorKind::ConnectionReset))));
        assert!(!udp_connection_reset(&anyhow!(Error::from(ErrorKind::BrokenPipe))));
        assert!(!udp_connection_reset(&anyhow!("Connection reset")));
    }

    #[test]
    fn punch_history_handles_an_unrepresentable_age() {
        let epoch = std::time::UNIX_EPOCH;
        assert_eq!(punch_event_time(epoch + Duration::from_secs(5), Duration::from_secs(5)), epoch);
        assert_eq!(punch_event_time(epoch, Duration::MAX), epoch);
    }

    #[tokio::test]
    async fn non_binary_signalling_frames_yield_before_reading_again() {
        use hbb_common::futures_util::{stream, FutureExt};
        use tungstenite::Message;
        let mut frames = stream::iter([
            Ok(Message::Text("ignored".into())),
            Ok(Message::Ping(Vec::new().into())),
            Ok(Message::Binary(vec![42].into())),
        ]);
        let mut next = Box::pin(Reader::next_ws(&mut frames));
        assert!(next.as_mut().now_or_never().is_none());
        assert!(next.as_mut().now_or_never().is_none());
        assert_eq!(&next.await.unwrap().unwrap()[..], &[42]);
    }

    #[test]
    fn pending_replies_are_bounded_and_cannot_be_claimed_by_another_sender() {
        let pool = RelayPool::default();
        let (connection, _rx, _stop) = Connection::new("192.0.2.1:1234".parse().unwrap(), false);
        let mut controller = Controller::new(connection);
        let ip = "192.0.2.20".parse().unwrap();
        let other = "192.0.2.21".parse().unwrap();
        for _ in 0..MAX_PENDING_REPLIES {
            assert!(controller.remember("target", ip, RelayAttempt::Punch(RelayRoute::Native)));
        }
        assert!(!controller.remember("extra", ip, RelayAttempt::Punch(RelayRoute::Native)));
        assert!(!controller.remember("extra", ip, RelayAttempt::Selected {
            route: RelayRoute::Native, address: "never-sent.example".into(),
        }));
        assert!(controller.issued_relays.is_empty());
        for ack in [None, Some(false), Some(true)] {
            assert!(controller.claim(&pool, other, "target", "", ack).is_none());
            assert!(controller.claim(&pool, ip, "different", "", ack).is_none());
        }
        for _ in 0..MAX_PENDING_REPLIES {
            assert!(controller.claim(&pool, ip, "target", "", None).is_some());
        }
        assert!(controller.claim(&pool, ip, "target", "", None).is_none());
    }

    fn two_managed_relays() -> RelayPool {
        let pool = RelayPool::default();
        let nodes: Vec<_> = [("a.example", 1), ("b.example", 2)].iter().map(|(host, id)| {
            serde_json::json!({
                "uid": format!("00000000-0000-4000-8000-{id:012}"), "host": host,
                "port": 21117, "group": "default", "native_enabled": true, "native_ws_enabled": false
            })
        }).collect();
        let json = serde_json::json!({"schema":1,"version":1,"nodes":nodes});
        pool.install(&serde_json::from_value(json).unwrap()).unwrap();
        pool.apply_probe(1, vec![true, true]);
        pool
    }

    #[test]
    fn punch_attempt_keeps_the_management_state_returned_by_selection() {
        let pool = RelayPool::default();
        let hints = RelayReport::parse(br#"{"schema":1}"#).unwrap();
        let route = RelayRoute::Native;
        let legacy = pool.select(route, Some(&hints), None);
        let empty = serde_json::json!({"schema":1,"version":1,"nodes":[]});
        pool.install(&serde_json::from_value(empty).unwrap()).unwrap();
        assert!(matches!(
            RelayAttempt::punch(route, Some(&hints), legacy.as_deref()),
            RelayAttempt::Punch(_)
        ));
        let managed = pool.select(route, Some(&hints), None);
        assert!(matches!(
            RelayAttempt::punch(route, Some(&hints), managed.as_deref()),
            RelayAttempt::Selected { address, .. } if address.is_empty()
        ));
        assert!(matches!(
            RelayAttempt::punch(route, None, managed.as_deref()),
            RelayAttempt::Punch(_)
        ));
    }

    #[test]
    fn managed_punch_hole_sent_and_local_addr_survive_an_unusable_fallback() {
        let empty = RelayPool::default();
        let config = serde_json::json!({"schema":1,"version":1,"nodes":[]});
        empty.install(&serde_json::from_value(config).unwrap()).unwrap();
        let active = two_managed_relays();
        let (connection, _rx, _stop) = Connection::new("192.0.2.1:1234".parse().unwrap(), false);
        let mut controller = Controller::new(connection);
        let ip = "192.0.2.20".parse().unwrap();
        for (pool, selected, reply, allow_fallback) in [
            (&empty, "", "", true),
            (&empty, "", "inferred.example", true),
            (&empty, "a.example:21117", "manual.example", true),
            (&active, "a.example:21117", "", true),
            (&active, "a.example:21117", "b.example", false),
            (&active, "a.example:21117", "manual.example", true),
        ] {
            let punch = PunchHoleSent {
                id: "target".into(), relay_server: reply.into(), ..Default::default()
            };
            let local = LocalAddr {
                id: "target".into(), relay_server: reply.into(), ..Default::default()
            };
            for (id, address) in [(punch.id, punch.relay_server), (local.id, local.relay_server)] {
                assert!(controller.remember(&id, ip, RelayAttempt::Selected {
                    route: RelayRoute::Native, address: selected.into(),
                }));
                assert!(controller.claim(pool, ip, &id, &address, Some(true)).is_none());
                assert!(controller.claim(pool, ip, &id, &address, Some(false)).is_none());
                if !allow_fallback {
                    // Another active node cannot claim this healthy selection.
                    assert!(controller.claim(pool, ip, &id, &address, None).is_none());
                    assert_eq!(controller.pending.len(), 1);
                    assert!(RendezvousServer::direct_fallback(
                        pool, &controller.pending[0].attempt, address,
                    ).is_empty());
                    assert!(controller.claim(pool, ip, &id, selected, None).is_some());
                    assert!(controller.pending.is_empty());
                    continue;
                }
                let (_, attempt) = controller.claim(pool, ip, &id, &address, None).unwrap();
                assert!(RendezvousServer::direct_fallback(pool, &attempt, address).is_empty());
                assert!(controller.pending.is_empty());
            }
        }
    }

    #[test]
    fn local_addr_from_an_older_device_keeps_the_lan_route_but_not_its_manual_relay() {
        let pool = two_managed_relays();
        let (connection, _rx, _stop) = Connection::new("192.0.2.1:1234".parse().unwrap(), false);
        let mut controller = Controller::new(connection);
        let ip = "192.0.2.20".parse().unwrap();
        let lan = "192.168.1.12:1515".parse().unwrap();
        let hints = RelayReport::parse(br#"{"schema":1}"#).unwrap();
        let reply = LocalAddr {
            id: "target".into(), version: "1.5.5".into(),
            local_addr: AddrMangle::encode(lan).into(), relay_server: "manual.example".into(),
            ..Default::default()
        };
        assert!(controller.remember(&reply.id, ip, RelayAttempt::punch(
            RelayRoute::Native, Some(&hints), Some("b.example:21117"),
        )));
        assert!(controller.claim(&pool, ip, "wrong", &reply.relay_server, None).is_none());
        let (recipient, attempt) = controller.claim(
            &pool, ip, &reply.id, &reply.relay_server, None,
        ).unwrap();
        assert_eq!(recipient.id, controller.connection.id);
        assert_eq!(AddrMangle::decode(&reply.local_addr), lan);
        assert!(RendezvousServer::direct_fallback(&pool, &attempt, reply.relay_server).is_empty());
        assert!(controller.pending.is_empty());
    }

    #[test]
    fn legacy_punch_hole_sent_can_return_only_a_direct_route_for_an_unissued_manual_address() {
        let pool = two_managed_relays();
        let (connection, _rx, _stop) = Connection::new("192.0.2.1:1234".parse().unwrap(), false);
        let mut controller = Controller::new(connection);
        let ip = "192.0.2.20".parse().unwrap();
        let hints = RelayReport::parse(br#"{"schema":1}"#).unwrap();
        for (version, manual) in [("1.5.5", "unknown.example"), ("1.5.7", "b.example:21118")] {
            let reply = PunchHoleSent {
                id: "target".into(), version: version.into(), relay_server: manual.into(),
                ..Default::default()
            };
            assert!(controller.remember(&reply.id, ip, RelayAttempt::punch(
                RelayRoute::Native, Some(&hints), Some("b.example:21117"),
            )));
            assert!(pool.uid(RelayRoute::Native, manual).is_none());
            for ack in [Some(false), Some(true)] {
                assert!(controller.claim(&pool, ip, &reply.id, manual, ack).is_none());
                assert_eq!(controller.pending.len(), 1);
            }
            let (_, attempt) = controller.claim(&pool, ip, &reply.id, &reply.relay_server, None).unwrap();
            assert!(matches!(&attempt, RelayAttempt::Selected { address, .. } if address == "b.example:21117"));
            assert!(RendezvousServer::direct_fallback(&pool, &attempt, reply.relay_server).is_empty());
            assert!(controller.claim(&pool, ip, &reply.id, manual, None).is_none());
        }
    }

    #[test]
    fn issued_history_is_bounded_refreshes_aliases_and_includes_explicit_retry_selections() {
        let pool = two_managed_relays();
        let (connection, _rx, _stop) = Connection::new("192.0.2.1:1234".parse().unwrap(), false);
        let mut controller = Controller::new(connection);
        let ip = "192.0.2.20".parse().unwrap();
        let mut issue = |address: String| {
            assert!(controller.remember("target", ip, RelayAttempt::Requested {
                route: RelayRoute::Native, address, selected_uuid: Some("retry".into()),
                uid: None, ticket: String::new(),
            }));
            assert!(controller.claim(&pool, ip, "target", "", Some(true)).is_some());
            assert!(controller.issued_relays.len() <= MAX_ISSUED_RELAYS);
        };
        for n in 0..MAX_ISSUED_RELAYS {
            issue(format!("relay{n}.example:21117"));
        }
        issue("RELAY0.EXAMPLE.".into());
        issue("last.example:21117".into());
        assert_eq!(controller.issued_relays.len(), MAX_ISSUED_RELAYS);
        assert_eq!(controller.issued_relays.iter().filter(|s| same_endpoint(s, "relay0.example")).count(), 1);
        assert!(!controller.issued_relays.iter().any(|s| same_endpoint(s, "relay1.example")));
        assert!(controller.issued_relays.iter().any(|s| same_endpoint(s, "relay2.example")));
        assert!(controller.remember("target", ip, RelayAttempt::Selected {
            route: RelayRoute::Native, address: "b.example:21117".into(),
        }));
        assert!(controller.claim(&pool, ip, "target", "relay0.example", None).is_none());
        assert!(controller.claim(&pool, ip, "target", "b.example", None).is_some());
    }

    #[test]
    fn late_active_relay_cannot_claim_another_nodes_pending_punch() {
        let pool = two_managed_relays();
        let (connection, _rx, _stop) = Connection::new("192.0.2.1:1234".parse().unwrap(), false);
        let mut controller = Controller::new(connection);
        let ip = "192.0.2.20".parse().unwrap();
        // A is still active even when this connection has only ever issued B.
        assert!(controller.remember("target", ip, RelayAttempt::Selected {
            route: RelayRoute::Native, address: "b.example:21117".into(),
        }));
        assert!(controller.claim(&pool, ip, "target", "A.EXAMPLE.", None).is_none());
        assert_eq!(controller.pending.len(), 1);
        assert!(controller.claim(&pool, ip, "target", "b.example", None).is_some());
        for reply in [None, Some(false)] {
            for address in ["a.example:21117", "b.example:21117"] {
                assert!(controller.remember("target", ip, RelayAttempt::Selected {
                    route: RelayRoute::Native, address: address.into(),
                }));
            }
            assert!(controller.claim(&pool, ip, "target", "a.example", reply).is_some());
            assert!(controller.claim(&pool, ip, "target", "A.EXAMPLE.:21117", reply).is_none());
            assert_eq!(controller.pending.len(), 1);
            let (_, attempt) = controller.claim(&pool, ip, "target", "b.example", reply).unwrap();
            assert!(matches!(attempt, RelayAttempt::Selected { address, .. } if address == "b.example:21117"));
        }
    }

    #[test]
    fn removed_direct_replies_cannot_consume_a_healthy_selection() {
        let pool = two_managed_relays();
        let (connection, _rx, _stop) = Connection::new("192.0.2.1:1234".parse().unwrap(), false);
        let mut controller = Controller::new(connection);
        let ip = "192.0.2.20".parse().unwrap();
        let route = RelayRoute::Native;
        for address in ["a.example:21117", "b.example:21117"] {
            assert!(controller.remember("target", ip, RelayAttempt::Selected {
                route, address: address.into(),
            }));
        }
        let (_, first) = controller.claim(&pool, ip, "target", "a.example", None).unwrap();
        assert_eq!(RendezvousServer::direct_fallback(&pool, &first, "a.example".into()), "a.example:21117");

        remove_first_managed_relay(&pool);
        for stale in ["A.EXAMPLE.:21117", "a.example", "a.example.", "a.example:21117"] {
            assert!(pool.uid(route, stale).is_none());
            assert!(controller.claim(&pool, ip, "target", stale, Some(false)).is_none());
            assert!(controller.claim(&pool, ip, "target", stale, None).is_none());
            assert_eq!(controller.pending.len(), 1);
        }
        let (_, second) = controller.claim(&pool, ip, "target", "B.EXAMPLE.", None).unwrap();
        assert_eq!(RendezvousServer::direct_fallback(&pool, &second, "b.example".into()), "b.example:21117");
        assert!(controller.pending.is_empty());

        // A different controller never issued A, so it can accept a direct
        // reply with that manual address without forwarding the relay itself.
        let (other, _rx, _stop) = Connection::new("192.0.2.1:1235".parse().unwrap(), false);
        let mut fresh = Controller::new(other);
        assert!(fresh.remember("target", ip, RelayAttempt::Selected {
            route, address: "b.example:21117".into(),
        }));
        let (_, attempt) = fresh.claim(&pool, ip, "target", "a.example", None).unwrap();
        assert!(RendezvousServer::direct_fallback(&pool, &attempt, "a.example".into()).is_empty());
    }

    fn remove_first_managed_relay(pool: &RelayPool) {
        let remaining = serde_json::json!({"schema":1,"version":2,"nodes":[{
            "uid":"00000000-0000-4000-8000-000000000002", "host":"b.example", "port":21117,
            "group":"default", "native_enabled":true, "native_ws_enabled":false
        }]});
        pool.install(&serde_json::from_value(remaining).unwrap()).unwrap();
        pool.apply_probe(2, vec![true]);
        assert!(pool.uid(RelayRoute::Native, "a.example").is_none());
        assert!(pool.uid(RelayRoute::Native, "b.example").is_some());
    }

    #[test]
    fn removed_direct_reply_prefers_its_own_pending_selection_over_a_punch_or_healthy_node() {
        let pool = two_managed_relays();
        let (connection, _rx, _stop) = Connection::new("192.0.2.1:1234".parse().unwrap(), false);
        let mut controller = Controller::new(connection);
        let ip = "192.0.2.20".parse().unwrap();
        for address in ["b.example:21117", "a.example:21117"] {
            assert!(controller.remember("target", ip, RelayAttempt::Selected {
                route: RelayRoute::Native, address: address.into(),
            }));
        }
        assert!(controller.remember("target", ip, RelayAttempt::Punch(RelayRoute::Native)));
        remove_first_managed_relay(&pool);
        let (_, attempt) = controller.claim(&pool, ip, "target", "A.EXAMPLE.", None).unwrap();
        assert!(matches!(&attempt, RelayAttempt::Selected { address, .. } if address == "a.example:21117"));
        assert!(RendezvousServer::direct_fallback(&pool, &attempt, "a.example".into()).is_empty());
        let (_, attempt) = controller.claim(&pool, ip, "target", "unknown.example", None).unwrap();
        assert!(matches!(attempt, RelayAttempt::Punch(_)));
        let (_, attempt) = controller.claim(&pool, ip, "target", "b.example", None).unwrap();
        assert_eq!(RendezvousServer::direct_fallback(&pool, &attempt, "b.example".into()), "b.example:21117");
    }

    #[test]
    fn a_direct_reply_prefers_its_own_selection_to_an_earlier_fallback() {
        let pool = two_managed_relays();
        let (connection, _rx, _stop) = Connection::new("192.0.2.1:1234".parse().unwrap(), false);
        let mut controller = Controller::new(connection);
        let ip = "192.0.2.20".parse().unwrap();
        for address in ["a.example:21117", "b.example:21117"] {
            assert!(controller.remember("target", ip, RelayAttempt::Selected {
                route: RelayRoute::Native, address: address.into(),
            }));
        }
        let (_, attempt) = controller.claim(&pool, ip, "target", "B.EXAMPLE.", None).unwrap();
        assert_eq!(
            RendezvousServer::direct_fallback(&pool, &attempt, "B.EXAMPLE.".into()),
            "b.example:21117"
        );
        assert!(controller.claim(&pool, ip, "target", "b.example", Some(false)).is_none());
        assert!(controller.claim(&pool, ip, "target", "a.example", Some(false)).is_some());
    }

    #[test]
    fn a_removed_selection_refuses_only_its_own_relay_offer_without_waiting() {
        let pool = two_managed_relays();
        let (connection, _rx, _stop) = Connection::new("192.0.2.1:1234".parse().unwrap(), false);
        let mut controller = Controller::new(connection);
        let ip = "192.0.2.20".parse().unwrap();
        for address in ["b.example:21117", "a.example:21117"] {
            assert!(controller.remember("target", ip, RelayAttempt::Selected {
                route: RelayRoute::Native, address: address.into(),
            }));
        }
        let empty = serde_json::json!({"schema":1,"version":2,"nodes":[]});
        pool.install(&serde_json::from_value(empty).unwrap()).unwrap();
        assert!(controller.claim(&pool, ip, "target", "a.example:21118", Some(false)).is_none());
        let mut reply = RelayResponse {
            relay_server: "A.EXAMPLE.".into(), uuid: "pairing".into(), ..Default::default()
        };
        let (_, attempt) = controller.claim(&pool, ip, "target", &reply.relay_server, Some(false)).unwrap();
        assert!(matches!(&attempt, RelayAttempt::Selected { address, .. } if address == "a.example:21117"));
        let refusal = RendezvousServer::check_relay_reply(&pool, attempt, &mut reply, None).unwrap();
        assert_eq!(refusal.punch_hole_response().other_failure, NO_RELAY);
        assert!(controller.claim(&pool, ip, "target", "a.example", Some(false)).is_none());
        assert!(controller.claim(&pool, ip, "target", "b.example", Some(false)).is_some());
    }

    #[test]
    fn late_duplicate_relay_response_does_not_claim_the_next_selection() {
        let pool = two_managed_relays();
        let (connection, _rx, _stop) = Connection::new("192.0.2.1:1234".parse().unwrap(), false);
        let mut controller = Controller::new(connection);
        let ip = "192.0.2.20".parse().unwrap();
        let selected = |host: &str| RelayAttempt::Selected {
            route: RelayRoute::Native, address: host.into(),
        };
        assert!(controller.remember("target", ip, selected("a.example:21117")));
        assert!(controller.claim(&pool, ip, "", "a.example", Some(false)).is_some());
        assert!(controller.remember("target", ip, selected("b.example:21117")));
        assert!(controller.claim(&pool, ip, "", "A.EXAMPLE.", Some(false)).is_none());
        assert!(controller.claim(&pool, ip, "target", "unknown.example", Some(false)).is_none());
        let (_, attempt) = controller.claim(&pool, ip, "", "b.example", Some(false)).unwrap();
        assert!(matches!(attempt, RelayAttempt::Selected { address, .. } if address == "b.example:21117"));
        assert!(controller.pending.is_empty());

        assert!(controller.remember("target", ip, selected("b.example:21117")));
        assert!(controller.claim(&RelayPool::default(), ip, "", "legacy.example", Some(false)).is_some());
    }

    #[test]
    fn retransmitted_punches_keep_both_normalized_allocations() {
        let pool = two_managed_relays();
        let (connection, _rx, _stop) = Connection::new("192.0.2.1:1234".parse().unwrap(), false);
        let mut controller = Controller::new(connection);
        let ip = "192.0.2.20".parse().unwrap();
        for address in ["a.example:21117", "b.example:21117"] {
            assert!(controller.remember("target", ip, RelayAttempt::Selected {
                route: RelayRoute::Native, address: address.into(),
            }));
        }
        for (name, expected) in [("B.EXAMPLE.", "b.example:21117"), ("a.example", "a.example:21117")] {
            let (_, attempt) = controller.claim(&pool, ip, "target", name, Some(false)).unwrap();
            assert!(matches!(attempt, RelayAttempt::Selected { address, .. } if address == expected));
        }
    }

    #[test]
    fn managed_routes_account_for_both_transports_and_the_browser_ticket() {
        assert_eq!(Transport::Native.relay_route("", false), RelayRoute::Native);
        assert_eq!(Transport::Native.relay_route("", true), RelayRoute::NativeWs);
        assert_eq!(Transport::WebSocket.relay_route("", false), RelayRoute::NativeWs);
        assert_eq!(
            Transport::WebSocket.relay_route("cdw2.guest", false),
            RelayRoute::Browser { peer_ws: false }
        );
        assert_eq!(
            Transport::Browser.relay_route("", true),
            RelayRoute::Browser { peer_ws: true }
        );
    }

    #[test]
    fn an_empty_pool_rejects_inferred_relays_in_the_right_handshake_phase() {
        let pool = RelayPool::default();
        let empty = serde_json::json!({"schema": 1, "version": 2, "nodes": []});
        pool.install(&serde_json::from_value(empty).unwrap()).unwrap();
        let mut offer = RelayResponse {
            uuid: "pairing".into(),
            relay_server: "id.example:21117".into(),
            ..Default::default()
        };
        let punch = RelayAttempt::Punch(RelayRoute::Native);
        let refusal = RendezvousServer::check_relay_reply(&pool, punch, &mut offer, None).unwrap();
        assert_eq!(refusal.punch_hole_response().other_failure, NO_RELAY);
        let previous = RelayAttempt::Requested {
            address: "previous.example:21117".into(),
            route: RelayRoute::Native,
            selected_uuid: None,
            uid: None,
            ticket: String::new(),
        };
        let mut ack = RelayResponse::default();
        let refusal = RendezvousServer::check_relay_reply(&pool, previous, &mut ack, None).unwrap();
        assert_eq!(refusal.relay_response().refuse_reason, NO_RELAY);
    }

    #[test]
    fn browser_pairing_follows_the_bridge_instead_of_probe_order() {
        assert!(Transport::Browser.uses_bridge(""));
        assert!(Transport::WebSocket.uses_bridge("cdw1.browser"));
        assert!(Transport::WebSocket.uses_bridge("cdw2.guest"));
        assert!(!Transport::WebSocket.uses_bridge("native"));
        assert!(!Transport::Native.uses_bridge("cdw1.browser"));
        let mut pool = LegacyRelayPool::default();
        let lan = Some("192.168.1.12");
        assert_eq!(pool.browser_relay("", "", None), "");
        pool.configure(vec!["a:21117".into(), "b:21117".into()]);
        let initial = pool.configured.clone();
        pool.apply_probe(&initial, vec!["b:21117".into()]);
        assert_eq!(pool.browser_relay("", "", None), "a:21117");
        assert_eq!(pool.browser_relay("", "auto:21117", None), "auto:21117");
        assert_eq!(pool.browser_relay("bridge:22117", "auto:21117", lan), "bridge:22117");
        assert_eq!(pool.active.as_slice(), ["b:21117"]);
        pool.configure(vec!["c:21117".into()]);
        assert_eq!(pool.browser_relay("", "auto:21117", None), "c:21117");
        assert_eq!(pool.browser_relay("", "auto:21117", lan), "192.168.1.12");
        assert_eq!(pool.browser_relay("bridge:22117", "auto:21117", None), "bridge:22117");
    }

    #[test]
    fn unavailable_first_relay_stays_configured_and_can_recover() {
        let mut pool = LegacyRelayPool::default();
        pool.configure(relay_endpoints("a.invalid:21117, b.invalid, ,bad:0,bad:65536"));
        let saved = pool.configured.clone();
        assert_eq!(saved.as_slice(), ["a.invalid:21117", "b.invalid"]);
        pool.apply_probe(&saved, vec!["b.invalid".into()]);
        assert_eq!(pool.active.as_slice(), ["b.invalid"]);
        assert_eq!(pool.browser_relay("", "", None), "a.invalid:21117");
        assert_eq!(pool.browser_relay("", "bridge:21117", None), "bridge:21117");
        pool.apply_probe(&saved, saved.as_ref().clone());
        assert_eq!(pool.active.as_ref(), saved.as_ref());
        assert_eq!(
            relay_endpoints("relay_node, [::1]:21117, host bad,https://x,127.0.0.1:21117"),
            vec!["relay_node", "[::1]:21117", "127.0.0.1:21117"]
        );
    }

    #[hbb_common::tokio::test]
    async fn probe_includes_reachable_relays_without_reordering_the_bridge() {
        let a = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let b = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoints = vec![a.local_addr().unwrap().to_string(), b.local_addr().unwrap().to_string()];
        let mut pool = LegacyRelayPool::default();
        pool.configure(endpoints.clone());
        let (tx, mut rx) = mpsc::unbounded_channel();
        check_relay_servers(pool.configured.clone(), tx).await;
        let Some(Data::RelayProbe(source, reachable)) = rx.recv().await else {
            panic!("missing probe result");
        };
        assert!(Arc::ptr_eq(&pool.configured, &source));
        assert_eq!(reachable, endpoints);
    }

    #[test]
    fn stale_probes_cannot_replace_a_reconfigured_relay_list() {
        let mut pool = LegacyRelayPool::default();
        let original = vec!["first".to_owned(), "second".to_owned()];
        pool.configure(original.clone());
        let old = pool.configured.clone();
        pool.apply_probe(&old, vec!["first".to_owned()]);
        assert_eq!(pool.active.as_slice(), ["first"]);
        pool.apply_probe(&old, vec![]);
        assert_eq!(pool.active.as_slice(), ["first"]);

        for replacement in [vec!["single".to_owned()], vec![], original] {
            pool.configure(replacement.clone());
            pool.apply_probe(&old, vec!["second".to_owned()]);
            assert_eq!(pool.active.as_ref(), &replacement);
        }
    }

    #[test]
    fn mapped_and_plain_ips_match_existing_registrations() {
        let plain = "192.0.2.3".parse().unwrap();
        let mapped = "::ffff:192.0.2.3".parse().unwrap();
        assert!(same_registered_ip("192.0.2.3", mapped));
        assert!(same_registered_ip("::ffff:c000:203", plain));
        assert!(!same_registered_ip("192.0.2.4", mapped));
        assert!(!same_registered_ip("2001:db8::1", plain));
        assert!(!same_registered_ip("", plain));
    }

    #[test]
    fn cold_and_expired_udp_entries_require_registration() {
        let mut peer = Peer::default();
        peer.info.ip = "192.0.2.3".to_owned();
        peer.pk = vec![7; sign::PUBLICKEYBYTES].into();
        peer.last_reg_time = Instant::now();
        assert!(!can_refresh_udp(&peer));
        peer.socket_addr = "192.0.2.3:21116".parse().unwrap();
        assert!(can_refresh_udp(&peer));
        if let Some(expired) = Instant::now().checked_sub(Duration::from_secs(30)) {
            peer.last_reg_time = expired;
            assert!(!can_refresh_udp(&peer));
        }
    }

    #[test]
    fn relay_uuid_validation() {
        let uuid = "e4c181d0-41c7-4ae6-8ef0-36581b6b2b12";
        assert_eq!(validate_relay_response(uuid, "relay.example"), Ok(()));
        assert_eq!(validate_relay_response("", ""), Ok(()));
        let max_len = "a".repeat(128);
        for value in [
            uuid,
            "E4C181D0-41C7-4AE6-8EF0-36581B6B2B12",
            "e4c181d041c74ae68ef036581b6b2b12",
            "01890a5d-ac96-774b-bcce-b302099a8057",
            "01ARZ3NDEKTSV4RRFFQ69G5FAV",
            "a_b-c",
            max_len.as_str(),
        ] {
            assert_eq!(validate_relay_uuid(value), Ok(()), "rejected {value:?}");
        }
        let too_long = "a".repeat(129);
        for value in [
            "",
            "\r\nPING\r\n",
            "e4c181d0-41c7-4ae6-8ef0-36581b6b2b12\n",
            "e4c181d0 41c7",
            "{e4c181d0-41c7-4ae6-8ef0-36581b6b2b12}",
            "e4c181d0\0",
            "é",
            too_long.as_str(),
        ] {
            assert!(validate_relay_uuid(value).is_err(), "accepted {value:?}");
            assert!(validate_relay_response(value, "relay.example").is_err());
        }
        // The empty ack is the only uuid-less RelayResponse let through.
        assert!(validate_relay_response("", "relay.example").is_err());
    }

    #[hbb_common::tokio::test]
    async fn udp_listener_uses_bind_address() {
        let bind_addr = IpAddr::V4(Ipv4Addr::LOCALHOST);
        let socket = create_udp_listener(Some(bind_addr), 0, 0).await.unwrap();
        assert_eq!(socket.local_addr().unwrap().ip(), bind_addr);
    }

    #[test]
    fn only_unicast_sources_are_answered() {
        for ok in ["192.0.2.1:21116", "[2001:db8::1]:5", "[::ffff:192.0.2.1]:5"] {
            assert!(is_unicast_source(ok.parse().unwrap()), "{ok}");
        }
        for bad in [
            "192.0.2.1:0",
            "0.0.0.0:5",
            "255.255.255.255:5",
            "224.0.0.1:5",
            "[::]:5",
            "[ff02::1]:5",
            "[::ffff:255.255.255.255]:5",
        ] {
            assert!(!is_unicast_source(bad.parse().unwrap()), "{bad}");
        }
    }

    #[hbb_common::tokio::test]
    async fn udp_drops_oversized_messages_but_sends_the_exact_limit() {
        let mut socket = FramedSocket::new("127.0.0.1:0").await.unwrap();
        let receiver = hbb_common::tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = receiver.local_addr().unwrap();
        // Field 1 carries one tag byte and a three-byte length at this size.
        let mut msg = RegisterPeer {
            id: "a".repeat(MAX_UDP_PAYLOAD as usize + 1 - 4),
            ..Default::default()
        };
        assert_eq!(msg.compute_size(), MAX_UDP_PAYLOAD + 1);
        udp_send(&mut socket, &msg, addr).await.unwrap();
        msg.id.pop();
        assert_eq!(msg.compute_size(), MAX_UDP_PAYLOAD);
        udp_send(&mut socket, &msg, addr).await.unwrap();
        let mut buf = vec![0; MAX_UDP_PAYLOAD as usize + 1];
        let (n, _) = timeout(2_000, receiver.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], &msg.write_to_bytes().unwrap()[..]);
    }

    /// A send that fails leaves nothing behind: the next one, to another
    /// address, goes out (issue #9). Through `FramedSocket::send` it would
    /// retry the failed datagram first and fail too.
    #[hbb_common::tokio::test]
    async fn a_failed_udp_send_does_not_block_the_next() {
        let mut socket = FramedSocket::new("0.0.0.0:0").await.unwrap();
        let receiver = hbb_common::tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut msg = RendezvousMessage::new();
        msg.set_register_peer_response(RegisterPeerResponse::default());
        // No SO_BROADCAST on this socket: sending to broadcast fails.
        assert!(udp_send(&mut socket, &msg, "255.255.255.255:9".parse().unwrap())
            .await
            .is_err());
        udp_send(&mut socket, &msg, receiver.local_addr().unwrap()).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = timeout(2_000, receiver.recv_from(&mut buf)).await.unwrap().unwrap();
        assert_eq!(&buf[..n], &msg.write_to_bytes().unwrap()[..]);
    }

    #[test]
    fn self_test_survives_failed_sends() {
        let failed = || -> ResultType<()> { Err(anyhow!("Operation not permitted (os error 1)")) };
        // Before any answer: the test cannot run here; the caller falls back.
        let mut state = SelfTest::new();
        assert!(state.sent(failed()).is_err());
        // Once hbbs has answered, a failed send is retried and never counts
        // towards the timeout, however long it lasts.
        let mut state = SelfTest::new();
        state.answer();
        state.last_answer = Instant::now() - Duration::from_secs(60);
        assert!(state.timed_out());
        assert!(state.sent(failed()).is_ok());
        assert!(state.failing && !state.timed_out());
        assert!(state.sent(Ok(())).is_ok());
        assert!(!state.failing);
        // Sends that work but get no answer still time out.
        state.last_answer = Instant::now() - Duration::from_secs(SelfTest::TIMEOUT_SECS + 1);
        assert!(state.sent(Ok(())).is_ok());
        assert!(state.timed_out());
    }

    #[hbb_common::tokio::test]
    async fn punch_reqs_bounded() {
        let max = *PUNCH_REQ_MAX;
        // 31 ids keep every request just outside the 30-entry dedupe window;
        // at least one request, so MAX_PUNCH_REQUESTS=0 is exercised too.
        for i in 0..(max * 2).max(1) {
            record_punch_req(
                "1.2.3.4".to_owned(),
                "5.6.7.8".to_owned(),
                format!("peer{}", i % 31),
            )
            .await;
        }
        let lock = PUNCH_REQS.lock().await;
        assert_eq!(lock.len(), max);
        if max > 0 {
            // The oldest half is dropped and the newest kept.
            assert_eq!(lock.front().unwrap().to_id, format!("peer{}", max % 31));
            assert_eq!(lock.back().unwrap().to_id, format!("peer{}", (max * 2 - 1) % 31));
        }
    }
}
