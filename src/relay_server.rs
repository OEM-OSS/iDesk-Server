// Modified by the CortenDesk Server project on 2026-11-03: client address from
// trusted proxies and a WebSocket handshake timeout; relay session reports.
// Modified on 2026-11-04: a timeout on relay writes; pairing under one lock;
// key file errors stop the server; a size limit before pairing; whole admin
// console replies; relay session uuids are not logged. See CHANGES.md.
// This file is part of a modified version of rustdesk-server, distributed under
// the AGPL-3.0 like the original.

use crate::common::admission::{ip_key, retry_accept, Permit, Quota};
use crate::relay_node::{
    config::{Config, Settings},
    metrics::{Counters, COUNTERS},
    Node,
};
use async_speed_limit::Limiter;
use async_trait::async_trait;
use hbb_common::{
    allow_err, bail,
    bytes::{Bytes, BytesMut},
    futures_util::{sink::SinkExt, stream::StreamExt},
    log,
    protobuf::Message as _,
    rendezvous_proto::*,
    tcp::FramedStream,
    timeout,
    tokio::{
        self,
        io::AsyncReadExt,
        net::{TcpListener, TcpStream},
        sync::{Mutex, Notify, RwLock},
        time::{interval, Duration},
    },
    ResultType,
};
use idesk_server::relay_ticket::{self, RelayTicketMode};
use sodiumoxide::crypto::sign;
use std::{
    collections::{HashMap, HashSet},
    io::prelude::*,
    io::Error,
    pin::Pin,
    task::{Context, Poll},
    net::{IpAddr, SocketAddr},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
    sync::Arc,
    time::Instant,
};

type Usage = (usize, usize, usize, usize);

/// The first side of a pair, held until the other arrives. Its request is
/// kept too: only the controller's names the device and the connection type,
/// and either side may come first (issue #130).
struct Waiting {
    since: Instant,
    stream: Box<dyn StreamTrait>,
    id: String,
    conn_type: i32,
    addr: SocketAddr,
}

// Match an existing waiter even at capacity. Only new waiters consume
// quota, using the verified WebSocket client address behind a proxy.
const MAX_HANDSHAKES: usize = 1024;
const MAX_HANDSHAKES_PER_IP: usize = 64;
const REQUEST_RELAY_TIMEOUT_MS: u64 = 10_000;
const MAX_WAITING: usize = 4096;
const MAX_WAITING_PER_IP: usize = 128;
const PAIR_TIMEOUT: Duration = Duration::from_secs(30);

struct Waiters<'a> {
    counters: &'a Counters,
    by_uuid: HashMap<String, Waiting>,
    by_ip: HashMap<IpAddr, usize>,
    generation: usize,
}

impl<'a> Waiters<'a> {
    fn new(counters: &'a Counters) -> Self {
        Self { counters, by_uuid: HashMap::new(), by_ip: HashMap::new(), generation: 0 }
    }

    fn discard_previous_generation(&mut self, generation: usize) {
        if self.generation != generation {
            self.by_uuid.clear();
            self.by_ip.clear();
            self.counters.set_waiting(0);
            self.generation = generation;
        }
    }

    fn insert(&mut self, uuid: String, waiting: Waiting) -> bool {
        let ip = ip_key(waiting.addr.ip());
        if self.by_uuid.len() >= MAX_WAITING
            || self.by_ip.get(&ip).copied().unwrap_or_default() >= MAX_WAITING_PER_IP
            || self.by_uuid.contains_key(&uuid)
        {
            return false;
        }
        *self.by_ip.entry(ip).or_default() += 1;
        self.by_uuid.insert(uuid, waiting);
        self.counters.set_waiting(self.by_uuid.len());
        true
    }

    fn release(by_ip: &mut HashMap<IpAddr, usize>, waiting: &Waiting) {
        let ip = ip_key(waiting.addr.ip());
        if let Some(count) = by_ip.get_mut(&ip) {
            *count -= 1;
            if *count == 0 {
                by_ip.remove(&ip);
            }
        }
    }

    fn take(&mut self, uuid: &str, now: Instant) -> Option<Waiting> {
        let waiting = self.by_uuid.remove(uuid)?;
        self.counters.set_waiting(self.by_uuid.len());
        Self::release(&mut self.by_ip, &waiting);
        (now.duration_since(waiting.since) < PAIR_TIMEOUT).then_some(waiting)
    }

    // One sweep instead of a sleeping task retaining each old request.
    fn expire(&mut self, now: Instant) {
        let by_ip = &mut self.by_ip;
        self.by_uuid.retain(|_, waiting| {
            let keep = now.duration_since(waiting.since) < PAIR_TIMEOUT;
            if !keep {
                Self::release(by_ip, waiting);
            }
            keep
        });
        self.counters.set_waiting(self.by_uuid.len());
    }
}

lazy_static::lazy_static! {
    static ref PEERS: Mutex<Waiters<'static>> = Mutex::new(Waiters::new(&COUNTERS));
    static ref HANDSHAKES: Arc<Quota> = Quota::new(MAX_HANDSHAKES, MAX_HANDSHAKES_PER_IP);
    static ref USAGE: RwLock<HashMap<String, Usage>> = Default::default();
    static ref BLACKLIST: RwLock<HashSet<String>> = Default::default();
    static ref BLOCKLIST: RwLock<HashSet<String>> = Default::default();
}

static DOWNGRADE_THRESHOLD_100: AtomicUsize = AtomicUsize::new(66); // 0.66
static DOWNGRADE_START_CHECK: AtomicUsize = AtomicUsize::new(1_800_000); // in ms
static LIMIT_SPEED: AtomicUsize = AtomicUsize::new(32 * 1024 * 1024); // in bit/s
static TOTAL_BANDWIDTH: AtomicUsize = AtomicUsize::new(1024 * 1024 * 1024); // in bit/s
static SINGLE_BANDWIDTH: AtomicUsize = AtomicUsize::new(128 * 1024 * 1024); // in bit/s

/// One limiter for the process, including sessions started before a hot
/// update and sessions accepted after a listener is recreated.
pub(crate) struct RelayControl {
    limiter: Limiter,
    accept_new_pairs: AtomicBool,
    generation: AtomicUsize,
    superseded: AtomicBool,
    stop: Notify,
    managed: bool,
    reject_anonymous: bool,
    node_uid: Option<String>,
    ticket_override: Option<RelayTicketMode>,
    ticket_required: AtomicBool,
    rates: std::sync::RwLock<Option<SessionRates>>,
}

#[derive(Clone, Copy)]
struct SessionRates {
    single: usize,
    restricted: usize,
    threshold: usize,
    // The legacy console allows the time threshold to change mid-session.
    after_ms: Option<usize>,
}

impl SessionRates {
    fn legacy() -> Self {
        Self {
            single: SINGLE_BANDWIDTH.load(Ordering::SeqCst),
            restricted: LIMIT_SPEED.load(Ordering::SeqCst),
            threshold: DOWNGRADE_THRESHOLD_100.load(Ordering::SeqCst),
            after_ms: None,
        }
    }
}

impl RelayControl {
    pub(crate) fn new(managed: bool) -> Self {
        Self {
            limiter: Limiter::new(TOTAL_BANDWIDTH.load(Ordering::SeqCst) as _),
            accept_new_pairs: AtomicBool::new(!managed),
            generation: AtomicUsize::new(0),
            superseded: AtomicBool::new(false),
            stop: Notify::new(),
            managed,
            reject_anonymous: false,
            node_uid: None,
            ticket_override: None,
            ticket_required: AtomicBool::new(false),
            rates: std::sync::RwLock::new(None),
        }
    }

    pub(crate) fn pause(&self) {
        if self.accept_new_pairs.swap(false, Ordering::SeqCst) {
            self.generation.fetch_add(1, Ordering::SeqCst);
        }
    }

    pub(crate) fn supersede(&self) {
        self.pause();
        self.superseded.store(true, Ordering::SeqCst);
        self.stop.notify_waiters();
    }

    pub(crate) async fn superseded(&self) {
        // A broadcast after notified() is created counts even before its
        // first poll. The flag also covers a worker that starts too late.
        let stop = self.stop.notified();
        if !self.superseded.load(Ordering::SeqCst) {
            stop.await;
        }
    }

    pub(crate) fn apply(&self, config: &Config) {
        let limits = config.limits;
        let total = limits.total * 1024 * 1024;
        let after = if limits.slow_down { limits.slow_after * 60_000 } else { usize::MAX };
        let rates = SessionRates {
            single: limits.single * 1024 * 1024,
            restricted: limits.slow_to * 1024 * 1024,
            threshold: limits.slow_above,
            after_ms: Some(after),
        };
        let mode = self.ticket_override.unwrap_or(config.relay_ticket_mode);
        if !config.enabled || self.ticket_mode() != mode {
            // A waiter admitted under the old policy cannot complete a new pair.
            self.pause();
        }
        self.ticket_required.store(mode == RelayTicketMode::Required, Ordering::SeqCst);
        self.limiter.set_speed_limit(total as _);
        // Keep the original loopback diagnostics readable. Sessions take a
        // single coherent copy of the rates, never a mixture of two versions.
        TOTAL_BANDWIDTH.store(total, Ordering::SeqCst);
        SINGLE_BANDWIDTH.store(rates.single, Ordering::SeqCst);
        LIMIT_SPEED.store(rates.restricted, Ordering::SeqCst);
        DOWNGRADE_THRESHOLD_100.store(rates.threshold, Ordering::SeqCst);
        DOWNGRADE_START_CHECK.store(after, Ordering::SeqCst);
        *self.rates.write().unwrap_or_else(|e| e.into_inner()) = Some(rates);
        self.accept_new_pairs.store(config.enabled, Ordering::SeqCst);
    }

    pub(crate) fn accepting_new_pairs(&self) -> bool {
        self.accept_new_pairs.load(Ordering::SeqCst)
            && !self.superseded.load(Ordering::SeqCst)
    }

    pub(crate) fn accepts(&self, generation: usize) -> bool {
        self.accepting_new_pairs() && self.generation.load(Ordering::SeqCst) == generation
    }

    fn ticket_mode(&self) -> RelayTicketMode {
        if self.ticket_required.load(Ordering::SeqCst) {
            RelayTicketMode::Required
        } else {
            RelayTicketMode::Optional
        }
    }
}

struct Handshake {
    control: Arc<RelayControl>,
    generation: usize,
    permit: Permit,
}

const BLACKLIST_FILE: &str = "blacklist.txt";
/// A write to one side that takes longer than this ends the session: that side
/// has stopped reading, and waiting would keep the pair open forever.
const RELAY_WRITE_TIMEOUT_MS: u64 = if cfg!(test) { 300 } else { 30_000 };
/// Most a connection may send before it is paired: its relay request, and on
/// WebSocket the HTTP handshake too.
const MAX_BEFORE_PAIRING: usize = 64 * 1024;
/// A mixed relay buffers a whole TCP frame before writing one WebSocket
/// message. Match the native client's WebSocket frame limit in both directions.
/// TCP-only pairs switch to raw forwarding and do not buffer complete frames.
const MAX_RELAY_MESSAGE: usize = 16 * 1024 * 1024;
const BLOCKLIST_FILE: &str = "blocklist.txt";

fn relay_ws_config() -> tungstenite::protocol::WebSocketConfig {
    tungstenite::protocol::WebSocketConfig::default()
        .max_message_size(Some(MAX_RELAY_MESSAGE))
        .max_frame_size(Some(MAX_RELAY_MESSAGE))
}

fn list_key(value: &str) -> String {
    match value.parse::<IpAddr>() {
        Ok(ip) => crate::common::norm_ip(ip).to_string(),
        Err(_) => value.to_owned(),
    }
}

async fn listed(list: &RwLock<HashSet<String>>, ips: &[String; 2]) -> bool {
    let list = list.read().await;
    ips.iter().any(|ip| list.contains(ip))
}

fn ticket_override(value: &str) -> ResultType<Option<RelayTicketMode>> {
    match value.trim().to_ascii_lowercase().as_str() {
        "" => Ok(None),
        "optional" => Ok(Some(RelayTicketMode::Optional)),
        "required" => Ok(Some(RelayTicketMode::Required)),
        _ => bail!("Set IDESK_RELAY_TICKET_MODE to optional or required"),
    }
}

fn reject_anonymous(value: &str) -> ResultType<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "" | "0" | "false" | "no" | "n" | "off" => Ok(false),
        "1" | "true" | "yes" | "y" | "on" => Ok(true),
        _ => bail!("Set IDESK_RELAY_REJECT_ANONYMOUS to true or false"),
    }
}

#[tokio::main(flavor = "multi_thread")]
pub async fn start_with_bind(
    bind_addr: Option<IpAddr>,
    port: &str,
    key: &str,
    settings: Option<Settings>,
) -> ResultType<()> {
    let port: u16 = port.parse()?;
    crate::common::validate_port(i32::from(port), 1)?;
    if settings.is_none() {
        check_params();
    }
    let ticket_override = ticket_override(&crate::common::get_arg("IDESK_RELAY_TICKET_MODE"))?;
    let control = Arc::new(RelayControl {
        reject_anonymous: reject_anonymous(&crate::common::get_arg("IDESK_RELAY_REJECT_ANONYMOUS"))?,
        node_uid: settings.as_ref().map(|s| s.uid.clone()),
        ticket_override,
        ticket_required: AtomicBool::new(ticket_override == Some(RelayTicketMode::Required)),
        ..RelayControl::new(settings.is_some())
    });
    let listen_signal = crate::common::listen_signal();
    tokio::pin!(listen_signal);
    let mut pending_node = None;
    let key = if let Some(settings) = settings {
        let node = Node::prepare(settings, bind_addr, port, key, control.clone())?;
        let sync = tokio::select! {
            ready = node.initialize() => ready?,
            signal = &mut listen_signal => return signal,
        };
        let key = node.public_key()?;
        pending_node = Some((node, sync));
        key
    } else {
        get_server_sk(key)?
    };
    if control.ticket_mode() == RelayTicketMode::Required && relay_ticket::public_key(&key).is_none() {
        bail!("Required relay tickets need an Ed25519 public key");
    }
    if let Ok(mut file) = std::fs::File::open(BLACKLIST_FILE) {
        let mut contents = String::new();
        if file.read_to_string(&mut contents).is_ok() {
            for x in contents.split('\n') {
                if let Some(ip) = x.trim().split(' ').next() {
                    BLACKLIST.write().await.insert(list_key(ip));
                }
            }
        }
    }
    log::info!(
        "#blacklist({}): {}",
        BLACKLIST_FILE,
        BLACKLIST.read().await.len()
    );
    if let Ok(mut file) = std::fs::File::open(BLOCKLIST_FILE) {
        let mut contents = String::new();
        if file.read_to_string(&mut contents).is_ok() {
            for x in contents.split('\n') {
                if let Some(ip) = x.trim().split(' ').next() {
                    BLOCKLIST.write().await.insert(list_key(ip));
                }
            }
        }
    }
    log::info!(
        "#blocklist({}): {}",
        BLOCKLIST_FILE,
        BLOCKLIST.read().await.len()
    );
    let port2 = port + 2;
    if pending_node.is_none() {
        crate::relay_report::start();
    }
    let main_task = async {
        let mut reporter = None;
        let listeners = async {
            loop {
                let tcp = crate::common::listen_tcp(bind_addr, port).await?;
                let ws = crate::common::listen_tcp(bind_addr, port2).await?;
                let console = crate::common::listen_console(bind_addr, port).await?;
                log::info!("Listening on tcp :{}", port);
                log::info!("Listening on websocket :{}", port2);
                if let Some((node, sync)) = pending_node.take() {
                    reporter = Some(node.start(sync));
                }
                accept_connections(tcp, ws, console, &key, &control).await;
            }
        };
        io_loop(listeners, &control, &PEERS).await?;
        COUNTERS.wait_for_drain().await;
        if let Some(reporter) = reporter {
            reporter.finish().await;
        }
        // Returning success here would let a process supervisor restart
        // this boot and displace its replacement. Only the signal arm exits.
        log::warn!("Relay node: superseded boot drained, waiting for a shutdown signal");
        std::future::pending::<ResultType<()>>().await
    };
    tokio::select!(
        res = main_task => res,
        res = listen_signal => res,
    )
}

fn scaled_limit(raw: &str, scale: f64) -> Option<usize> {
    let value = raw.parse::<f64>().ok()? * scale;
    (value.is_finite() && value >= 1.0 && value < usize::MAX as f64)
        .then(|| value as usize)
}

fn start_delay(raw: &str) -> Option<usize> {
    raw.parse::<usize>().ok()?.checked_mul(1_000).filter(|v| *v > 0)
}

fn check_params() {
    if let Some(value) = scaled_limit(&crate::common::get_arg("DOWNGRADE_THRESHOLD"), 100.0) {
        DOWNGRADE_THRESHOLD_100.store(value, Ordering::SeqCst);
    }
    log::info!(
        "DOWNGRADE_THRESHOLD: {}",
        DOWNGRADE_THRESHOLD_100.load(Ordering::SeqCst) as f64 / 100.
    );
    if let Some(value) = start_delay(&crate::common::get_arg("DOWNGRADE_START_CHECK")) {
        DOWNGRADE_START_CHECK.store(value, Ordering::SeqCst);
    }
    log::info!(
        "DOWNGRADE_START_CHECK: {}s",
        DOWNGRADE_START_CHECK.load(Ordering::SeqCst) / 1000
    );
    if let Some(value) = scaled_limit(&crate::common::get_arg("LIMIT_SPEED"), 1_048_576.0) {
        LIMIT_SPEED.store(value, Ordering::SeqCst);
    }
    log::info!(
        "LIMIT_SPEED: {}Mb/s",
        LIMIT_SPEED.load(Ordering::SeqCst) as f64 / 1024. / 1024.
    );
    if let Some(value) = scaled_limit(&crate::common::get_arg("TOTAL_BANDWIDTH"), 1_048_576.0) {
        TOTAL_BANDWIDTH.store(value, Ordering::SeqCst);
    }
    log::info!(
        "TOTAL_BANDWIDTH: {}Mb/s",
        TOTAL_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.
    );
    if let Some(value) = scaled_limit(&crate::common::get_arg("SINGLE_BANDWIDTH"), 1_048_576.0) {
        SINGLE_BANDWIDTH.store(value, Ordering::SeqCst);
    }
    log::info!(
        "SINGLE_BANDWIDTH: {}Mb/s",
        SINGLE_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.
    )
}

async fn check_cmd(cmd: &str, control: &RelayControl) -> String {
    use std::fmt::Write;

    let mut res = "".to_owned();
    let mut fds = cmd.trim().split(' ');
    let command = fds.next();
    if control.managed
        && fds.clone().next().is_some()
        && matches!(
            command,
            Some("downgrade-threshold" | "dt" | "downgrade-start-check" | "t"
                | "limit-speed" | "ls" | "total-bandwidth" | "tb" | "single-bandwidth" | "sb")
        )
    {
        return "Relay limits are managed by iDesk Web\n".to_owned();
    }
    match command {
        Some("h") => {
            res = format!(
                "{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n{}\n",
                "blacklist-add(ba) <ip>",
                "blacklist-remove(br) <ip>",
                "blacklist(b) <ip>",
                "blocklist-add(Ba) <ip>",
                "blocklist-remove(Br) <ip>",
                "blocklist(B) <ip>",
                "downgrade-threshold(dt) [value]",
                "downgrade-start-check(t) [value(second)]",
                "limit-speed(ls) [value(Mb/s)]",
                "total-bandwidth(tb) [value(Mb/s)]",
                "single-bandwidth(sb) [value(Mb/s)]",
                "usage(u)"
            )
        }
        Some("blacklist-add" | "ba") => {
            if let Some(ip) = fds.next() {
                for ip in ip.split('|') {
                    BLACKLIST.write().await.insert(list_key(ip));
                }
            }
        }
        Some("blacklist-remove" | "br") => {
            if let Some(ip) = fds.next() {
                if ip == "all" {
                    BLACKLIST.write().await.clear();
                } else {
                    for ip in ip.split('|') {
                        BLACKLIST.write().await.remove(&list_key(ip));
                    }
                }
            }
        }
        Some("blacklist" | "b") => {
            if let Some(ip) = fds.next() {
                res = format!("{}\n", BLACKLIST.read().await.contains(&list_key(ip)));
            } else {
                for ip in BLACKLIST.read().await.clone().into_iter() {
                    let _ = writeln!(res, "{ip}");
                }
            }
        }
        Some("blocklist-add" | "Ba") => {
            if let Some(ip) = fds.next() {
                for ip in ip.split('|') {
                    BLOCKLIST.write().await.insert(list_key(ip));
                }
            }
        }
        Some("blocklist-remove" | "Br") => {
            if let Some(ip) = fds.next() {
                if ip == "all" {
                    BLOCKLIST.write().await.clear();
                } else {
                    for ip in ip.split('|') {
                        BLOCKLIST.write().await.remove(&list_key(ip));
                    }
                }
            }
        }
        Some("blocklist" | "B") => {
            if let Some(ip) = fds.next() {
                res = format!("{}\n", BLOCKLIST.read().await.contains(&list_key(ip)));
            } else {
                for ip in BLOCKLIST.read().await.clone().into_iter() {
                    let _ = writeln!(res, "{ip}");
                }
            }
        }
        Some("downgrade-threshold" | "dt") => {
            if let Some(v) = fds.next() {
                if let Some(value) = scaled_limit(v, 100.0) {
                    DOWNGRADE_THRESHOLD_100.store(value, Ordering::SeqCst);
                }
            } else {
                res = format!(
                    "{}\n",
                    DOWNGRADE_THRESHOLD_100.load(Ordering::SeqCst) as f64 / 100.
                );
            }
        }
        Some("downgrade-start-check" | "t") => {
            if let Some(v) = fds.next() {
                if let Some(value) = start_delay(v) {
                    DOWNGRADE_START_CHECK.store(value, Ordering::SeqCst);
                }
            } else {
                res = format!("{}s\n", DOWNGRADE_START_CHECK.load(Ordering::SeqCst) / 1000);
            }
        }
        Some("limit-speed" | "ls") => {
            if let Some(v) = fds.next() {
                if let Some(value) = scaled_limit(v, 1_048_576.0) {
                    LIMIT_SPEED.store(value, Ordering::SeqCst);
                }
            } else {
                res = format!(
                    "{}Mb/s\n",
                    LIMIT_SPEED.load(Ordering::SeqCst) as f64 / 1024. / 1024.
                );
            }
        }
        Some("total-bandwidth" | "tb") => {
            if let Some(v) = fds.next() {
                if let Some(value) = scaled_limit(v, 1_048_576.0) {
                    TOTAL_BANDWIDTH.store(value, Ordering::SeqCst);
                    control.limiter.set_speed_limit(value as _);
                }
            } else {
                res = format!(
                    "{}Mb/s\n",
                    TOTAL_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.
                );
            }
        }
        Some("single-bandwidth" | "sb") => {
            if let Some(v) = fds.next() {
                if let Some(value) = scaled_limit(v, 1_048_576.0) {
                    SINGLE_BANDWIDTH.store(value, Ordering::SeqCst);
                }
            } else {
                res = format!(
                    "{}Mb/s\n",
                    SINGLE_BANDWIDTH.load(Ordering::SeqCst) as f64 / 1024. / 1024.
                );
            }
        }
        Some("usage" | "u") => {
            let mut tmp: Vec<(String, Usage)> = USAGE
                .read()
                .await
                .iter()
                .map(|x| (x.0.clone(), *x.1))
                .collect();
            tmp.sort_by(|a, b| ((b.1).1).partial_cmp(&(a.1).1).unwrap());
            for (ip, (elapsed, total, highest, speed)) in tmp {
                if elapsed == 0 {
                    continue;
                }
                let _ = writeln!(
                    res,
                    "{}: {}s {:.2}MB {}kb/s {}kb/s {}kb/s",
                    ip,
                    elapsed / 1000,
                    total as f64 / 1024. / 1024. / 8.,
                    highest,
                    total / elapsed,
                    speed
                );
            }
        }
        _ => {}
    }
    res
}

async fn io_loop(
    listeners: impl std::future::Future<Output = ResultType<()>>,
    control: &RelayControl,
    peers: &Mutex<Waiters<'_>>,
) -> ResultType<()> {
    // Cancel the whole bind/accept loop, including temporary accept backoff.
    // All three sockets must be gone before waiting for the last relay.
    tokio::select! {
        biased;
        _ = control.superseded() => {
            peers.lock().await.discard_previous_generation(control.generation.load(Ordering::SeqCst));
            Ok(())
        }
        result = listeners => result,
    }
}

async fn accept_connections(
    listener: TcpListener,
    listener2: TcpListener,
    listener_console: Option<TcpListener>,
    key: &str,
    control: &Arc<RelayControl>,
) {
    let mut cleanup = interval(Duration::from_secs(1));
    loop {
        tokio::select! {
            _ = cleanup.tick() => {
                let mut peers = PEERS.lock().await;
                peers.discard_previous_generation(control.generation.load(Ordering::SeqCst));
                peers.expire(Instant::now());
            }
            res = listener.accept() => {
                match res {
                    Ok((stream, addr))  => {
                        stream.set_nodelay(true).ok();
                        handle_connection(stream, addr, control, key, false).await;
                    }
                    Err(err) => {
                       if retry_accept(&err).await { continue; }
                       log::error!("listener.accept failed: {}", err);
                       break;
                    }
                }
            }
            res = listener2.accept() => {
                match res {
                    Ok((stream, addr))  => {
                        stream.set_nodelay(true).ok();
                        handle_connection(stream, addr, control, key, true).await;
                    }
                    Err(err) => {
                       if retry_accept(&err).await { continue; }
                       log::error!("listener2.accept failed: {}", err);
                       break;
                    }
                }
            }
            res = crate::common::accept_or_pending(listener_console.as_ref()) => {
                match res {
                    Ok((stream, addr))  => {
                        stream.set_nodelay(true).ok();
                        handle_connection(stream, addr, control, key, false).await;
                    }
                    Err(err) => {
                       if retry_accept(&err).await { continue; }
                       log::error!("console listener.accept failed: {}", err);
                       break;
                    }
                }
            }
        }
    }
}

async fn handle_connection(
    stream: TcpStream,
    addr: SocketAddr,
    control: &Arc<RelayControl>,
    key: &str,
    ws: bool,
) {
    let ip = crate::common::norm_ip(addr.ip());
    let Some(permit) = HANDSHAKES.acquire(ip) else { return };
    if !ws && ip.is_loopback() {
        let control = control.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let mut stream = stream;
            let mut buffer = [0; 1024];
            let command = async {
                let Ok(Ok(n)) = timeout(1000, stream.read(&mut buffer[..])).await else { return };
                if let Ok(data) = std::str::from_utf8(&buffer[..n]) {
                    let res = check_cmd(data, &control).await;
                    if let Err(err) = crate::common::write_console_reply(&mut stream, &res).await {
                        log::warn!("Failed to send hbbr console reply: {err}");
                    }
                }
            };
            tokio::select! {
                biased;
                _ = control.superseded() => {}
                _ = command => {}
            }
        });
        return;
    }
    let generation = control.generation.load(Ordering::SeqCst);
    if !control.accepts(generation) {
        return;
    }
    let ip = ip.to_string();
    if BLOCKLIST.read().await.get(&ip).is_some() {
        log::info!("Blocked relay source");
        return;
    }
    let key = key.to_owned();
    let handshake = Handshake { control: control.clone(), generation, permit };
    tokio::spawn(async move {
        allow_err!(make_pair(stream, addr, &key, ws, handshake).await);
    });
}

async fn make_pair(
    stream: TcpStream,
    mut addr: SocketAddr,
    key: &str,
    ws: bool,
    mut handshake: Handshake,
) -> ResultType<()> {
    if ws {
        use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};
        let callback = |req: &Request, response: Response| {
            // The client address, when a trusted reverse proxy names it in
            // X-Forwarded-For; otherwise the TCP peer. Keeps the peer's port.
            addr.set_ip(crate::common::client_ip(addr.ip(), req.headers()));
            Ok(response)
        };
        let stream = ReadBudget::new(stream);
        let upgrade = tokio_tungstenite::accept_hdr_async_with_config(
            stream, callback, Some(relay_ws_config()),
        );
        let ws_stream = tokio::select! {
            biased;
            _ = handshake.control.superseded() => return Ok(()),
            result = timeout(5_000, upgrade) => result??,
        };
        if !handshake.permit.reassign(addr.ip()) {
            return Ok(());
        }
        if BLOCKLIST.read().await.get(&addr.ip().to_string()).is_some() {
            log::info!("Blocked relay source");
            return Ok(());
        }
        make_pair_(ws_stream, addr, key, handshake).await;
    } else {
        let mut stream = FramedStream::from(stream, addr);
        stream.codec_mut().set_max_packet_length(MAX_BEFORE_PAIRING);
        make_pair_(stream, addr, key, handshake).await;
    }
    Ok(())
}

async fn make_pair_(
    mut stream: impl StreamTrait,
    addr: SocketAddr,
    key: &str,
    handshake: Handshake,
) {
    let request = tokio::select! {
        biased;
        _ = handshake.control.superseded() => return,
        result = timeout(REQUEST_RELAY_TIMEOUT_MS, stream.recv()) => result,
    };
    let Ok(Some(Ok(bytes))) = request else { return };
    let Ok(request) = RendezvousMessage::parse_from_bytes(&bytes) else { return };
    let Some(rendezvous_message::Union::RequestRelay(rf)) = request.union else { return };
    if !key.is_empty() && rf.licence_key != key {
        log::warn!("Relay authentication failed: invalid key");
        return;
    }
    let Handshake { control, generation, permit } = handshake;
    if !relay_ticket::accepts(
        control.ticket_mode(),
        key,
        control.node_uid.as_deref(),
        &rf.uuid,
        &rf.relay_ticket,
        crate::common::now(),
    ) {
        return;
    }
    drop(bytes);
    let mut peers = PEERS.lock().await;
    if !control.accepts(generation) {
        return;
    }
    peers.discard_previous_generation(generation);
    let now = Instant::now();
    // The lookup and possible insertion must stay under the same lock.
    let Some(mut waiting) = peers.take(&rf.uuid, now) else {
        let waiter = Waiting {
            since: now,
            stream: Box::new(stream),
            id: rf.id,
            conn_type: rf.conn_type.value(),
            addr,
        };
        if peers.insert(rf.uuid, waiter) {
            log::info!("New relay request");
        }
        return;
    };
    // Either leg may arrive first. Only the controller normally names the
    // device, so decide after consuming both legs and before counting a pair.
    if control.reject_anonymous && rf.id.is_empty() && waiting.id.is_empty() {
        drop(peers);
        log::warn!("Rejected anonymous relay pair: neither side supplied a device ID");
        return;
    }
    // Reserve under the same lock used by shutdown to discard waiters.
    // Otherwise a matching handshake could join after drain observed zero.
    let _active_pair = COUNTERS.paired();
    drop(peers);
    drop(permit);

    // Both addresses are effective client addresses after trusted proxy
    // handling. Recheck here in case a waiting client was just blocked.
    let ips = [addr, waiting.addr].map(|a| crate::common::norm_ip(a.ip()).to_string());
    if listed(&BLOCKLIST, &ips).await || !control.accepts(generation) {
        return;
    }
    let rates = control.rates.read().unwrap_or_else(|e| e.into_inner())
        .unwrap_or_else(SessionRates::legacy);
    log::info!("Relay paired");
    let report = crate::relay_report::opened(
        &rf.uuid,
        (&rf.id, rf.conn_type.value(), addr),
        (&waiting.id, waiting.conn_type, waiting.addr),
    );
    let peer = &mut waiting.stream;
    stream.paired();
    peer.paired();
    let id = format!("{}:{}", ips[0], addr.port());
    USAGE.write().await.insert(id.clone(), Default::default());
    if !stream.is_ws() && !peer.is_ws() {
        peer.set_raw();
        stream.set_raw();
        log::info!("Both are raw");
    }
    let mut carried = 0;
    let limiter = control.limiter.clone();
    if relay(&ips, &mut stream, peer, limiter, rates, id.clone(), &mut carried).await.is_err() {
        log::info!("Relay closed after an error");
    } else {
        log::info!("Relay closed");
    }
    USAGE.write().await.remove(&id);
    if let Some(report) = report {
        crate::relay_report::closed(report, carried);
    }
}

// Both the blacklist and the sustained-traffic downgrade select the second
// limiter instead of the first. Neither may raise the per-session ceiling.
fn session_bandwidth(single: usize, restricted: usize) -> (f64, f64) {
    (single as f64, single.min(restricted) as f64)
}

async fn relay(
    ips: &[String; 2],
    stream: &mut impl StreamTrait,
    peer: &mut Box<dyn StreamTrait>,
    total_limiter: Limiter,
    rates: SessionRates,
    id: String,
    carried: &mut usize,
) -> ResultType<()> {
    let mut tm = std::time::Instant::now();
    let mut elapsed = 0_usize;
    let mut total = 0_usize;
    let mut total_s = 0_usize;
    let mut highest_s = 0;
    let mut downgrade: bool = false;
    let mut blacked = listed(&BLACKLIST, ips).await;
    let (sb, restricted) = session_bandwidth(rates.single, rates.restricted);
    let limiter = <Limiter>::new(sb);
    let blacklist_limiter = <Limiter>::new(restricted);
    let downgrade_threshold =
        (sb * rates.threshold as f64 / 100. / 1000.) as usize; // in bit/ms
    let mut timer = interval(Duration::from_secs(3));
    let mut last_recv_time = std::time::Instant::now();
    loop {
        tokio::select! {
            res = peer.recv() => {
                if let Some(Ok(bytes)) = res {
                    let nb = bytes.len() * 8;
                    if blacked || downgrade {
                        blacklist_limiter.consume(nb).await;
                    } else {
                        limiter.consume(nb).await;
                    }
                    total_limiter.consume(nb).await;
                    total = total.saturating_add(nb);
                    total_s = total_s.saturating_add(nb);
                    *carried = carried.saturating_add(bytes.len());
                    if !bytes.is_empty() {
                        send_timed(stream, bytes.into(), &COUNTERS).await?;
                    }
                    last_recv_time = std::time::Instant::now();
                } else {
                    break;
                }
            },
            res = stream.recv() => {
                if let Some(Ok(bytes)) = res {
                    let nb = bytes.len() * 8;
                    if blacked || downgrade {
                        blacklist_limiter.consume(nb).await;
                    } else {
                        limiter.consume(nb).await;
                    }
                    total_limiter.consume(nb).await;
                    total = total.saturating_add(nb);
                    total_s = total_s.saturating_add(nb);
                    *carried = carried.saturating_add(bytes.len());
                    if !bytes.is_empty() {
                        send_timed(&mut **peer, bytes.into(), &COUNTERS).await?;
                    }
                    last_recv_time = std::time::Instant::now();
                } else {
                    break;
                }
            },
            _ = timer.tick() => {
                if last_recv_time.elapsed().as_secs() > 30 {
                    bail!("Timeout");
                }
            }
        }

        let n = tm.elapsed().as_millis() as usize;
        if n >= 1_000 {
            if listed(&BLOCKLIST, ips).await {
                log::info!("Relay stopped by the blocklist");
                break;
            }
            blacked = listed(&BLACKLIST, ips).await;
            tm = std::time::Instant::now();
            let speed = total_s / n;
            if speed > highest_s {
                highest_s = speed;
            }
            elapsed = elapsed.saturating_add(n);
            USAGE.write().await.insert(
                id.clone(),
                (elapsed as _, total as _, highest_s as _, speed as _),
            );
            total_s = 0;
            if elapsed > rates.after_ms.unwrap_or_else(|| DOWNGRADE_START_CHECK.load(Ordering::SeqCst))
                && !downgrade
                && total > elapsed.saturating_mul(downgrade_threshold)
            {
                downgrade = true;
                log::info!(
                    "Downgrade, exceeded threshold {}bit/ms in {}ms",
                    downgrade_threshold,
                    elapsed
                );
            }
        }
    }
    Ok(())
}

async fn send_timed<S: StreamTrait + ?Sized>(
    stream: &mut S,
    bytes: Bytes,
    counters: &Counters,
) -> ResultType<()> {
    let len = bytes.len();
    match timeout(RELAY_WRITE_TIMEOUT_MS, stream.send_raw(bytes)).await {
        Ok(res) => res?,
        Err(_) => bail!("write timed out"),
    }
    // The existing session audit counts attempted bytes. Runtime bandwidth
    // counts only payloads successfully written to the opposite stream.
    counters.forwarded(len);
    Ok(())
}

fn get_server_sk(key: &str) -> ResultType<String> {
    let mut key = key.to_owned();
    if let Ok(sk) = base64::decode(&key) {
        if sk.len() == sign::SECRETKEYBYTES {
            key = base64::encode(&sk[(sign::SECRETKEYBYTES / 2)..]);
        }
    }

    if key == "-" || key == "_" {
        let (pk, _) = crate::common::gen_sk(300)?;
        key = pk;
    }

    if !key.is_empty() {
        log::info!("Relay key configured");
    }

    Ok(key)
}

#[async_trait]
trait StreamTrait: Send + Sync + 'static {
    async fn recv(&mut self) -> Option<Result<BytesMut, Error>>;
    async fn send_raw(&mut self, bytes: Bytes) -> ResultType<()>;
    fn is_ws(&self) -> bool;
    fn set_raw(&mut self);
    /// Switch from the handshake budget to the relay message limit.
    fn paired(&mut self);
}

#[async_trait]
impl StreamTrait for FramedStream {
    async fn recv(&mut self) -> Option<Result<BytesMut, Error>> {
        self.next().await
    }

    async fn send_raw(&mut self, bytes: Bytes) -> ResultType<()> {
        self.send_bytes(bytes).await
    }

    fn is_ws(&self) -> bool {
        false
    }

    fn set_raw(&mut self) {
        self.set_raw();
    }

    fn paired(&mut self) {
        self.codec_mut().set_max_packet_length(MAX_RELAY_MESSAGE);
    }
}

/// The socket under a WebSocket relay connection. tungstenite's message limits
/// cannot change once the connection is open, so the limit before pairing is
/// on the bytes read from the socket instead: `MAX_BEFORE_PAIRING` in all,
/// handshake included, then none.
struct ReadBudget {
    inner: TcpStream,
    left: Option<usize>,
}

impl ReadBudget {
    fn new(inner: TcpStream) -> Self {
        Self {
            inner,
            left: Some(MAX_BEFORE_PAIRING),
        }
    }
}

impl tokio::io::AsyncRead for ReadBudget {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let Some(left) = this.left else {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        };
        if left == 0 {
            return Poll::Ready(Err(Error::new(
                std::io::ErrorKind::InvalidData,
                "too much data before pairing",
            )));
        }
        let max = left.min(buf.remaining());
        let mut part = tokio::io::ReadBuf::new(buf.initialize_unfilled_to(max));
        let res = Pin::new(&mut this.inner).poll_read(cx, &mut part);
        let n = part.filled().len();
        buf.advance(n);
        this.left = Some(left - n);
        res
    }
}

impl tokio::io::AsyncWrite for ReadBudget {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[async_trait]
impl StreamTrait for tokio_tungstenite::WebSocketStream<ReadBudget> {
    async fn recv(&mut self) -> Option<Result<BytesMut, Error>> {
        use tungstenite::Message;
        while let Some(msg) = self.next().await {
            match msg {
                Ok(Message::Binary(bytes)) if !bytes.is_empty() => return Some(Ok(bytes[..].into())),
                Ok(Message::Close(_)) => return None,
                // Control frames and text are not relay activity. Let the
                // session timer run even when multiple frames are buffered.
                Ok(_) => tokio::task::yield_now().await,
                Err(err) => return Some(Err(Error::new(std::io::ErrorKind::Other, err.to_string()))),
            }
        }
        None
    }

    async fn send_raw(&mut self, bytes: Bytes) -> ResultType<()> {
        Ok(self
            .send(tungstenite::Message::Binary(bytes))
            .await?) // to-do: poor performance
    }

    fn is_ws(&self) -> bool {
        true
    }

    fn set_raw(&mut self) {}

    fn paired(&mut self) {
        self.get_mut().left = None;
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn blacklisting_or_downgrading_cannot_increase_bandwidth() {
        assert_eq!(session_bandwidth(10, 4), (10., 4.));
        assert_eq!(session_bandwidth(10, 10), (10., 10.));
        assert_eq!(session_bandwidth(10, 32), (10., 10.));
    }

    #[test]
    fn paired_relay_bounds_complete_messages_and_keeps_raw_tcp() {
        use hbb_common::tokio_util::codec::Decoder;

        let config = relay_ws_config();
        assert_eq!(config.max_frame_size, Some(MAX_RELAY_MESSAGE));
        assert_eq!(config.max_message_size, Some(MAX_RELAY_MESSAGE));

        // Check the frame boundary without allocating a large payload.
        let header = |len: usize| BytesMut::from(&(((len as u32) << 2) | 3).to_le_bytes()[..]);
        let (io, _) = tokio::io::duplex(64);
        let mut tcp = FramedStream::from(io, "127.0.0.1:21117".parse().unwrap());
        tcp.codec_mut().set_max_packet_length(MAX_BEFORE_PAIRING);
        tcp.paired();
        let mut codec = *tcp.codec();
        assert!(codec
            .decode(&mut header(MAX_RELAY_MESSAGE))
            .unwrap()
            .is_none());
        let mut oversized = header(MAX_RELAY_MESSAGE + 1);
        assert_eq!(
            tcp.codec_mut().decode(&mut oversized).unwrap_err().kind(),
            std::io::ErrorKind::InvalidData
        );
        tcp.set_raw();
        let mut raw = header(MAX_RELAY_MESSAGE + 1);
        assert_eq!(
            tcp.codec_mut().decode(&mut raw).unwrap(),
            Some(header(MAX_RELAY_MESSAGE + 1))
        );
    }

    /// Yields `data` once, then nothing; writes hang when `stalled`.
    struct TestStream {
        data: Option<BytesMut>,
        stalled: bool,
    }

    #[async_trait]
    impl StreamTrait for TestStream {
        async fn recv(&mut self) -> Option<Result<BytesMut, Error>> {
            match self.data.take() {
                Some(data) => Some(Ok(data)),
                None => std::future::pending().await,
            }
        }
        async fn send_raw(&mut self, _: Bytes) -> ResultType<()> {
            if self.stalled {
                std::future::pending().await
            } else {
                Ok(())
            }
        }
        fn is_ws(&self) -> bool {
            false
        }
        fn set_raw(&mut self) {}
        fn paired(&mut self) {}
    }

    #[test]
    fn reject_nonfinite_and_overflowing_relay_limits() {
        for bad in ["-1", "0", "NaN", "inf", "-inf", "1e100", "1e-100"] {
            assert_eq!(scaled_limit(bad, 1_048_576.0), None);
        }
        assert_eq!(scaled_limit("0.5", 1_048_576.0), Some(524_288));
        assert_eq!(start_delay(&usize::MAX.to_string()), None);
        assert_eq!(start_delay("30"), Some(30_000));
    }

    #[tokio::test]
    async fn probe_eof_releases_handshake_without_a_pair() {
        let permits = Quota::new(1, 1);
        let handshake = Handshake {
            control: Arc::new(RelayControl::new(false)),
            generation: 0,
            permit: permits.acquire("192.0.2.1".parse().unwrap()).unwrap(),
        };
        let (stream, remote) = tokio::io::duplex(64);
        let addr: SocketAddr = "192.0.2.1:21117".parse().unwrap();
        let before = (COUNTERS.active_pairs(), COUNTERS.waiting_pairs(), COUNTERS.forwarded_bytes());
        drop(remote);
        timeout(1000, make_pair_(FramedStream::from(stream, addr), addr, "", handshake)).await.unwrap();
        assert_eq!(permits.available_permits(), 1);
        assert_eq!((COUNTERS.active_pairs(), COUNTERS.waiting_pairs(), COUNTERS.forwarded_bytes()), before);
    }

    #[tokio::test]
    async fn successful_payloads_count_once_and_failed_writes_do_not_count() {
        let counters = Counters::new();
        let mut a = TestStream { data: None, stalled: false };
        let mut b = TestStream { data: None, stalled: false };
        send_timed(&mut a, Bytes::from_static(b"abc"), &counters).await.unwrap();
        send_timed(&mut b, Bytes::from_static(b"de"), &counters).await.unwrap();
        assert_eq!(counters.forwarded_bytes(), 5);
        b.stalled = true;
        assert!(send_timed(&mut b, Bytes::from_static(b"f"), &counters).await.is_err());
        let (io, reader) = tokio::io::duplex(64);
        drop(reader);
        let mut closed = FramedStream::from(io, "127.0.0.1:21117".parse().unwrap());
        assert!(send_timed(&mut closed, Bytes::from_static(b"g"), &counters).await.is_err());
        assert_eq!(counters.forwarded_bytes(), 5);
    }

    async fn stalled_write_ends_relay(towards_peer: bool) {
        let x = || Some(BytesMut::from(&b"x"[..]));
        let mut stream = TestStream {
            data: if towards_peer { x() } else { None },
            stalled: !towards_peer,
        };
        let mut peer: Box<dyn StreamTrait> = Box::new(TestStream {
            data: if towards_peer { None } else { x() },
            stalled: towards_peer,
        });
        let mut carried = 0;
        let res = timeout(
            5_000,
            relay(
                &["192.0.2.1".to_owned(), "192.0.2.2".to_owned()],
                &mut stream,
                &mut peer,
                Limiter::new(f64::INFINITY),
                SessionRates::legacy(),
                "stalled-write-test".to_owned(),
                &mut carried,
            ),
        )
        .await
        .expect("a stalled write must end the relay");
        let err = res.expect_err("the relay must fail");
        assert!(err.to_string().contains("write timed out"), "{err}");
        assert_eq!(carried, 1);
    }

    fn waiting(since: Instant, addr: &str) -> Waiting {
        Waiting {
            since,
            stream: Box::new(TestStream {
                data: None,
                stalled: false,
            }),
            id: String::new(),
            conn_type: 0,
            addr: addr.parse().unwrap(),
        }
    }

    #[tokio::test]
    async fn managed_limits_are_read_only_and_pausing_invalidates_partial_pairs() {
        let control = RelayControl::new(true);
        for command in ["tb 1", "single-bandwidth 1", "ls 1", "dt 0.1", "t 1"] {
            assert!(check_cmd(command, &control).await.contains("managed"));
        }
        assert!(check_cmd("tb", &control).await.contains("Mb/s"));
        assert!(!control.accepts(0));
        control.accept_new_pairs.store(true, Ordering::SeqCst);
        let counters = Counters::new();
        let mut peers = Waiters::new(&counters);
        assert!(peers.insert("before".into(), waiting(Instant::now(), "192.0.2.1:1")));
        assert_eq!(counters.waiting_pairs(), 1);
        control.pause();
        assert!(!control.accepting_new_pairs());
        control.accept_new_pairs.store(true, Ordering::SeqCst);
        assert!(!control.accepts(0));
        assert!(control.accepts(1));
        peers.discard_previous_generation(control.generation.load(Ordering::SeqCst));
        assert!(peers.by_uuid.is_empty() && peers.by_ip.is_empty());
        assert_eq!(counters.waiting_pairs(), 0);
    }

    #[tokio::test]
    async fn supersession_interrupts_a_silent_unpaired_handshake() {
        use hbb_common::futures_util::poll;

        let permits = Quota::new(1, 1);
        let control = Arc::new(RelayControl::new(true));
        control.accept_new_pairs.store(true, Ordering::SeqCst);
        let addr: SocketAddr = "192.0.2.1:21117".parse().unwrap();
        let handshake = Handshake {
            control: control.clone(), generation: 0,
            permit: permits.acquire(addr.ip()).unwrap(),
        };
        let stream = TestStream { data: None, stalled: false };
        let waiting = make_pair_(stream, addr, "", handshake);
        tokio::pin!(waiting);
        assert!(poll!(&mut waiting).is_pending());
        assert_eq!(permits.available_permits(), 0);
        control.supersede();
        timeout(1000, waiting).await.unwrap();
        assert_eq!(permits.available_permits(), 1);
    }

    #[tokio::test]
    async fn supersession_releases_all_listeners_and_waiters_before_the_last_pair_drains() {
        let control = Arc::new(RelayControl::new(true));
        control.accept_new_pairs.store(true, Ordering::SeqCst);
        assert_listener_drain(control.clone(), async { control.supersede() }).await;
    }

    pub(crate) async fn assert_listener_drain(
        control: Arc<RelayControl>, trigger: impl std::future::Future<Output = ()>,
    ) {
        use hbb_common::futures_util::poll;

        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let console = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addresses = [&tcp, &ws, &console].map(|socket| socket.local_addr().unwrap());
        assert!(control.accepting_new_pairs());
        let counters = Counters::new();
        let mut peers = Mutex::new(Waiters::new(&counters));
        assert!(peers.get_mut().insert("partial".into(), waiting(Instant::now(), "192.0.2.1:1")));
        let first = counters.paired();
        let last = counters.paired();
        let accepting = control.clone();
        let listeners = async move {
            accept_connections(tcp, ws, Some(console), "", &accepting).await;
            Ok(())
        };
        let shutdown = async {
            io_loop(listeners, &control, &peers).await.unwrap();
            counters.wait_for_drain().await;
        };
        tokio::pin!(shutdown);
        assert!(poll!(&mut shutdown).is_pending());
        trigger.await;
        assert!(poll!(&mut shutdown).is_pending());
        assert!(!control.accepting_new_pairs());
        assert_eq!(counters.waiting_pairs(), 0);
        assert_eq!(counters.active_pairs(), 2);
        for address in addresses {
            let _rebound = TcpListener::bind(address).await.unwrap();
        }
        drop(first);
        assert!(poll!(&mut shutdown).is_pending());
        drop(last);
        timeout(1000, shutdown).await.unwrap();
        assert_eq!(counters.active_pairs(), 0);
        timeout(1000, counters.wait_for_drain()).await.unwrap();
    }

    #[tokio::test]
    async fn supersession_wakes_all_workers_and_late_subscribers_even_when_paused() {
        use hbb_common::futures_util::poll;

        let control = RelayControl::new(true);
        let both = async { tokio::join!(control.superseded(), control.superseded()) };
        tokio::pin!(both);
        assert!(poll!(&mut both).is_pending());
        control.pause();
        assert!(poll!(&mut both).is_pending());
        control.supersede();
        timeout(1000, both).await.unwrap();
        timeout(1000, control.superseded()).await.unwrap();
        control.accept_new_pairs.store(true, Ordering::SeqCst);
        assert!(!control.accepting_new_pairs());
    }

    #[test]
    fn ticket_policy_follows_the_console_until_explicitly_overridden() {
        assert_eq!(ticket_override("").unwrap(), None);
        assert_eq!(ticket_override("optional").unwrap(), Some(RelayTicketMode::Optional));
        assert_eq!(ticket_override(" Required ").unwrap(), Some(RelayTicketMode::Required));
        assert!(ticket_override("typo").is_err());
    }

    #[test]
    fn anonymous_relay_rejection_is_opt_in() {
        for value in ["", "0", "false", "no", "N", "off"] {
            assert!(!reject_anonymous(value).unwrap());
        }
        for value in ["1", "true", "yes", "Y", " ON "] {
            assert!(reject_anonymous(value).unwrap());
        }
        assert!(reject_anonymous("unknown").is_err());
    }

    #[test]
    fn expiry_leaves_a_newer_waiter_alone() {
        let old = Instant::now();
        let newer = old + Duration::from_secs(2);
        let counters = Counters::new();
        let mut peers = Waiters::new(&counters);
        assert!(peers.insert("uuid".into(), waiting(old, "192.0.2.1:1")));
        assert!(peers.take("uuid", newer).is_some());
        assert_eq!(counters.waiting_pairs(), 0);
        assert!(peers.insert("uuid".into(), waiting(newer, "192.0.2.2:1")));
        peers.expire(old + PAIR_TIMEOUT);
        assert!(peers.by_uuid.contains_key("uuid"));
        assert_eq!(counters.waiting_pairs(), 1);
        peers.expire(newer + PAIR_TIMEOUT);
        assert_eq!(counters.waiting_pairs(), 0);
        assert!(peers.by_uuid.is_empty() && peers.by_ip.is_empty());
    }

    #[test]
    fn mapped_and_plain_waiters_share_quota_but_matches_still_work() {
        let now = Instant::now();
        let counters = Counters::new();
        let mut peers = Waiters::new(&counters);
        for n in 0..MAX_WAITING_PER_IP {
            assert!(peers.insert(n.to_string(), waiting(now, "192.0.2.1:1")));
        }
        assert!(!peers.insert("extra".into(), waiting(now, "[::ffff:192.0.2.1]:2")));
        assert_eq!(counters.waiting_pairs(), MAX_WAITING_PER_IP);
        assert!(peers.insert("independent".into(), waiting(now, "[2001:db8::2]:1")));
        assert!(peers.take("0", now).is_some());
        assert!(peers.insert("extra".into(), waiting(now, "[::ffff:192.0.2.1]:2")));
        assert!(peers.take("extra", now + PAIR_TIMEOUT).is_none());
        assert_eq!(counters.waiting_pairs(), MAX_WAITING_PER_IP);
    }

    #[test]
    fn rotating_ipv6_interface_ids_does_not_bypass_handshake_or_waiting_limits() {
        let now = Instant::now();
        let counters = Counters::new();
        let mut peers = Waiters::new(&counters);
        let quota = Quota::new(MAX_HANDSHAKES, MAX_HANDSHAKES_PER_IP);
        let mut permits = Vec::new();
        for n in 1..=MAX_WAITING_PER_IP {
            let addr = format!("[2001:db8:1:2::{n:x}]:1");
            assert!(peers.insert(n.to_string(), waiting(now, &addr)));
            let permit = quota.acquire(addr.parse::<SocketAddr>().unwrap().ip());
            assert_eq!(permit.is_some(), n <= MAX_HANDSHAKES_PER_IP);
            permits.push(permit);
        }
        assert_eq!(REQUEST_RELAY_TIMEOUT_MS, 10_000);
        assert!(!peers.insert("other".into(), waiting(now, "[2001:db8:1:2::ff]:2")));
        assert!(peers.take("1", now).is_some());
        assert!(peers.insert("other".into(), waiting(now, "[2001:db8:1:2::ff]:2")));
        drop(permits);
        assert_eq!(quota.available_permits(), MAX_HANDSHAKES);
    }

    #[test]
    fn waiting_limit_also_applies_across_addresses() {
        let now = Instant::now();
        let counters = Counters::new();
        let mut peers = Waiters::new(&counters);
        for n in 0..MAX_WAITING {
            // Use different /64s to exercise the independent global limit.
            let addr = format!("[2001:db8:{n:x}::1]:1");
            assert!(peers.insert(n.to_string(), waiting(now, &addr)));
        }
        assert!(!peers.insert("extra".into(), waiting(now, "192.0.2.1:1")));
        assert_eq!(counters.waiting_pairs(), MAX_WAITING);
        peers.expire(now + PAIR_TIMEOUT);
        assert_eq!(counters.waiting_pairs(), 0);
        assert!(peers.by_uuid.is_empty() && peers.by_ip.is_empty());
    }

    #[tokio::test]
    async fn either_leg_matches_mapped_list_entries() {
        let list = RwLock::new(HashSet::from([list_key("::ffff:192.0.2.1")]));
        let mut ips = ["192.0.2.1".to_owned(), "2001:db8::1".to_owned()];
        assert!(listed(&list, &ips).await);
        ips.swap(0, 1);
        assert!(listed(&list, &ips).await);
        list.write().await.remove("192.0.2.1");
        assert!(!listed(&list, &ips).await);
    }

    #[hbb_common::tokio::test]
    async fn stalled_writes_end_the_relay_both_ways() {
        stalled_write_ends_relay(true).await;
        stalled_write_ends_relay(false).await;
    }
}
