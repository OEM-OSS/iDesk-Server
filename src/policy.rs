// Added by the CortenDesk Server project on 2026-09-29. See CHANGES.md.
// This file is part of a modified version of rustdesk-server, distributed under
// the AGPL-3.0 like the original.

//! Device access policy and relay pool from an iDesk console, with LAN
//! address and relay probe reports back to it.
//!
//! The console decides which devices may use this server. hbbs pulls that
//! decision as a snapshot every few seconds and enforces it from memory, so no
//! signalling request waits on HTTP. Nothing here runs unless both
//! `IDESK_CONSOLE_URL` and `IDESK_SERVER_SECRET` are set.
//!
//! Who is asking: a punch hole or relay request names only the target. The
//! initiator is identified, in order, by a console-signed web client ticket in
//! `token` (a share link's ticket names the one device it may reach), by the client's console access token (`token`, sent by signed-in
//! clients), or by its public IP matched against peers registered from that IP
//! in the last 30 seconds.

pub(crate) mod device;

use crate::common::report::{self, Outcome};
use crate::relay_pool::{PoolConfig, RelayPool};
use hbb_common::{log, tokio};
use once_cell::sync::OnceCell;
use reqwest::header;
use serde_derive::{Deserialize, Serialize};
use sodiumoxide::crypto::{auth::hmacsha256, hash::sha256};
use std::{
    collections::{HashMap, HashSet},
    io::{self, Read, Write},
    net::{IpAddr, SocketAddr},
    path::Path,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

/// Last good snapshot, kept in the working directory next to the key pair so a
/// restart with the console down still enforces it.
const SNAPSHOT_FILE: &str = "policy_snapshot.json";
const MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;
const MIN_RELAY_REPORT_INTERVAL: Duration = Duration::from_secs(3);
/// A peer counts as registered from an IP for this long. Matches REG_TIMEOUT.
const REG_WINDOW: Duration = Duration::from_secs(30);
/// Report an unchanged LAN address again only after this long.
const LOCAL_ADDR_RESEND: Duration = Duration::from_secs(600);
const UNREGISTERED_RETRY: u64 = 30;
const MAX_PENDING_REPORTS: usize = 5000;
const MAX_SENT_REPORTS: usize = 10_000;
const TICKET_PREFIX: &str = "cdw1";
/// A ticket bound to one target device (console share links).
const BOUND_TICKET_PREFIX: &str = "cdw2";

pub const DENY_UNAPPROVED: &str =
    "This device is not approved on this server, so it cannot start sessions. Ask your administrator to approve it.";
pub const DENY_INCOMING_ONLY: &str =
    "This device is set to incoming only. It can be controlled but cannot start sessions.";
pub const DENY_TARGET: &str = "The remote device is not approved on this server.";
const DENY_WAITING: &str = "Device policy is unavailable. Please try again shortly.";

/// What the console sends. Mode "approved" means only approved devices may
/// use signalling. Only an explicit "open" enables open access.
#[derive(Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    #[serde(default)]
    pub mode: String,
    #[serde(default)]
    register_auth_mode: device::Mode,
    #[serde(default)]
    device_min_rev: HashMap<String, u32>,
    /// Approved devices that may start sessions.
    #[serde(default)]
    pub allow: HashSet<String>,
    /// Approved devices that may only receive sessions.
    #[serde(default)]
    pub incoming_only: HashSet<String>,
    /// sha256 hex of a console access token -> the device it was issued to.
    #[serde(default)]
    pub tokens: HashMap<String, String>,
    /// Approved-only mode: may a signed-out initiator be matched to a device
    /// by the IP it registered from? Off unless the console turns it on,
    /// because a shared public IP or a proxy that rewrites source addresses
    /// (Docker's userland proxy, IPv6 port publishing) makes every client
    /// look like every other one behind it.
    #[serde(default)]
    pub ip_match: bool,
    // Validate routing separately: a bad pool must not block an access revocation.
    #[serde(default, deserialize_with = "read_pool", skip_serializing)]
    relay_pool: Option<serde_json::Value>,
    // Parse independently of the access rules. Never persist this field.
    #[serde(default, deserialize_with = "read_pool", skip_serializing)]
    relay_runtime: Option<serde_json::Value>,
}

// Only an absent field denotes a legacy console. An explicit null is invalid.
fn read_pool<'de, D: serde::Deserializer<'de>>(de: D) -> Result<Option<serde_json::Value>, D::Error> {
    serde::Deserialize::deserialize(de).map(Some)
}

impl Snapshot {
    fn parse(body: &[u8]) -> Result<Self, String> {
        if body.len() > MAX_SNAPSHOT_BYTES {
            return Err("policy exceeds 16 MiB".to_owned());
        }
        let snap: Self = serde_json::from_slice(body).map_err(|_| "malformed policy")?;
        // Imported console IDs may exceed the registration wire limit.
        // Keep their floors without rejecting unrelated revocations.
        if snap.device_min_rev.values().any(|rev| *rev == 0) {
            return Err("invalid credential revision".to_owned());
        }
        match snap.mode.as_str() {
            "open" | "approved" => Ok(snap),
            _ => Err("missing or unknown policy mode".to_owned()),
        }
    }

    fn apply_pool(&mut self, relays: &RelayPool) -> Result<(), String> {
        let Some(value) = self.relay_pool.take() else { return Ok(()) };
        let config: PoolConfig = serde_json::from_value(value).map_err(|_| "malformed relay pool")?;
        relays.install(&config)
    }

    fn apply_live_routing(&mut self, relays: &RelayPool) -> Result<(), String> {
        let runtime = self.relay_runtime.take();
        let has_pool = self.relay_pool.is_some();
        let routing = self.apply_pool(relays);
        if routing.is_ok() && has_pool {
            if let Some(runtime) = runtime {
                match relays.install_runtime(runtime) {
                    Ok(()) => return Ok(()),
                    Err(err) => {
                        relays.clear_runtime();
                        return Err(format!("ignoring relay runtime: {err}"));
                    }
                }
            }
        }
        // Missing runtime (including a console downgrade) means equal weights.
        relays.clear_runtime();
        routing
    }

    // A legacy or rejected update must not erase an earlier managed pool
    // (including an intentionally empty one) when hbbs next restarts offline.
    fn with_current_pool(&self, relay_pool: Option<PoolConfig>) -> Result<Vec<u8>, String> {
        #[derive(Serialize)]
        struct CachedPolicy<'a> {
            #[serde(flatten)]
            access: &'a Snapshot,
            #[serde(skip_serializing_if = "Option::is_none")]
            relay_pool: Option<PoolConfig>,
        }
        let cache = CachedPolicy { access: self, relay_pool };
        let encoded = serde_json::to_vec(&cache).map_err(|_| "cannot encode policy cache")?;
        if encoded.len() > MAX_SNAPSHOT_BYTES {
            return Err("combined policy cache exceeds 16 MiB".to_owned());
        }
        Ok(encoded)
    }

    fn strict(&self) -> bool {
        self.mode == "approved"
    }

    fn approved(&self, id: &str) -> bool {
        self.allow.contains(id) || self.incoming_only.contains(id)
    }

    fn may_initiate(&self, id: &str) -> bool {
        if self.strict() {
            self.allow.contains(id)
        } else {
            !self.incoming_only.contains(id)
        }
    }

    fn denial_for(&self, id: &str) -> &'static str {
        if self.incoming_only.contains(id) {
            DENY_INCOMING_ONLY
        } else {
            DENY_UNAPPROVED
        }
    }
}

#[derive(Default)]
struct State {
    secret: String,
    snapshot: Option<Arc<Snapshot>>,
    fail_closed: bool,
    register_override: Option<device::Mode>,
    register_boot: Option<device::Mode>,
    registration_ttl: Duration,
    // None until the live static policy has a valid encoding for the disk
    // retry queue. Some("") also covers a console without ETag support.
    etag: Option<String>,
    pulled_at: Option<Instant>,
}

#[derive(Default)]
struct Seen {
    by_ip: HashMap<IpAddr, HashMap<String, Instant>>,
    by_id: HashMap<String, IpAddr>,
}

#[derive(Default)]
struct Reports {
    pending: HashMap<String, (IpAddr, u64)>,
    sent: HashMap<String, (IpAddr, Instant)>,
    // Unknown IDs must not occupy the delivery slots for known devices.
    // Value is (address, original observation, next attempt).
    deferred: HashMap<String, (IpAddr, u64, u64)>,
}

impl Reports {
    fn note(&mut self, id: &str, ip: IpAddr, seen_at: u64) {
        if let Some((previous, time)) = self.sent.get(id) {
            if *previous == ip && time.elapsed() < LOCAL_ADDR_RESEND {
                return;
            }
        }
        if let Some((waiting, seen, _)) = self.deferred.get_mut(id) {
            *seen = (*seen).max(seen_at);
            if *waiting == ip {
                return;
            }
            *waiting = ip;
        }
        if self.pending.len() < MAX_PENDING_REPORTS || self.pending.contains_key(id) {
            self.deferred.remove(id);
            // Once B is queued or in flight, a return to A is new information,
            // even if the console acknowledged A less than ten minutes ago.
            self.sent.remove(id);
            self.pending.insert(id.to_owned(), (ip, seen_at));
        }
    }

    fn next_flush_delay(&self, interval: Duration) -> Duration {
        // A device may have waited a full policy interval before its first
        // report. Waiting another 300s can expire it before its first retry.
        if self.deferred.is_empty() {
            interval
        } else {
            interval.min(Duration::from_secs(UNREGISTERED_RETRY))
        }
    }

    fn batch(&mut self) -> Vec<AddrReport> {
        self.batch_at(now_secs())
    }

    fn batch_at(&mut self, now: u64) -> Vec<AddrReport> {
        let pending = &mut self.pending;
        self.deferred.retain(|id, value| {
            let (ip, seen, due) = *value;
            if now.saturating_sub(seen) >= LOCAL_ADDR_RESEND.as_secs() {
                return false;
            }
            if now < due || pending.len() >= MAX_PENDING_REPORTS {
                return true;
            }
            pending.entry(id.clone()).or_insert((ip, seen));
            false
        });
        self.sent.retain(|_, (_, time)| time.elapsed() < LOCAL_ADDR_RESEND);
        // There is one sender. Keep each slot until its response arrives so
        // new IDs cannot fill the queue and displace an in-flight correction.
        self.pending
            .iter()
            .map(|(id, &(ip, seen_at))| AddrReport { id: id.clone(), ip, seen_at })
            .collect()
    }

    fn finish(&mut self, row: AddrReport, result: Outcome) {
        match result {
            Outcome::Sent => {
                if let Some((newer, _)) = self.pending.get(&row.id) {
                    if *newer != row.ip {
                        return;
                    }
                    self.pending.remove(&row.id);
                }
                // At capacity an uncached ID may be reported again. Avoid
                // discarding new addresses just to keep deduplication state.
                if self.sent.len() < MAX_SENT_REPORTS || self.sent.contains_key(&row.id) {
                    self.sent.insert(row.id, (row.ip, Instant::now()));
                }
            }
            Outcome::Unregistered => {
                if let Some(&(ip, seen)) = self.pending.get(&row.id) {
                    if ip != row.ip {
                        return;
                    }
                    self.pending.remove(&row.id);
                    if self.deferred.len() < MAX_PENDING_REPORTS {
                        self.deferred.insert(row.id, (ip, seen, now_secs() + UNREGISTERED_RETRY));
                    }
                }
            }
            Outcome::Rejected if self.pending.get(&row.id) == Some(&(row.ip, row.seen_at)) => {
                self.pending.remove(&row.id);
            }
            _ => {}
        }
    }
}

lazy_static::lazy_static! {
    static ref STATE: RwLock<State> = Default::default();
    static ref REPORTS: Mutex<Reports> = Default::default();
}

// Only the console link uses the registration index. In standalone mode
// no HTTP task runs to prune it, so never create it in the first place.
static SEEN: OnceCell<Mutex<Seen>> = OnceCell::new();

pub(crate) fn enable_registration_tracking() {
    SEEN.get_or_init(Mutex::default);
}

fn norm(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(ip),
        v4 => v4,
    }
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

impl State {
    fn policy(&self) -> Result<Option<Arc<Snapshot>>, &'static str> {
        if self.fail_closed && self.snapshot.is_none() {
            return Err(DENY_WAITING);
        }
        Ok(self.snapshot.clone())
    }
}

/// A peer finished registering from `ip`.
pub fn note_registration(id: &str, ip: IpAddr) {
    record_registration(&SEEN, id, ip);
}

fn record_registration(cache: &OnceCell<Mutex<Seen>>, id: &str, ip: IpAddr) {
    let Some(index) = cache.get() else { return };
    let Ok(mut seen) = index.lock() else { return };
    let ip = norm(ip);
    if let Some(old) = seen.by_id.insert(id.to_owned(), ip) {
        if old != ip {
            if let Some(ids) = seen.by_ip.get_mut(&old) {
                ids.remove(id);
            }
        }
    }
    seen.by_ip
        .entry(ip)
        .or_default()
        .insert(id.to_owned(), Instant::now());
}

/// Peers registered from `ip` recently, not counting `target`: a device never
/// connects to itself, so the target cannot be the one asking.
pub(crate) fn candidates(ip: IpAddr, target: &str) -> Vec<String> {
    let Some(seen) = SEEN.get().and_then(|index| index.lock().ok()) else {
        return vec![];
    };
    seen.by_ip
        .get(&norm(ip))
        .map(|ids| {
            ids.iter()
                .filter(|(id, tm)| id.as_str() != target && tm.elapsed() < REG_WINDOW)
                .map(|(id, _)| id.clone())
                .collect()
        })
        .unwrap_or_default()
}

fn prune_seen() {
    let Some(mut seen) = SEEN.get().and_then(|index| index.lock().ok()) else {
        return;
    };
    let keep = REG_WINDOW * 2;
    seen.by_ip.retain(|_, ids| {
        ids.retain(|_, tm| tm.elapsed() < keep);
        !ids.is_empty()
    });
    let Seen { by_ip, by_id } = &mut *seen;
    by_id.retain(|id, ip| by_ip.get(ip).map_or(false, |ids| ids.contains_key(id)));
}

/// Routing hint only. The initiator policy verifies the ticket itself.
pub(crate) fn has_web_ticket_prefix(token: &str) -> bool {
    matches!(token.split_once('.'), Some((TICKET_PREFIX | BOUND_TICKET_PREFIX, _)))
}

/// A console-signed ticket for its own web client, for a session to `target`.
///
/// `cdw1.<expiry>.<subject>.<hmac>` admits any target: a signed-in console
/// user picks the device. `cdw2.<expiry>.<target>.<subject>.<hmac>` admits
/// only the device it names: a share link hands it to someone without an
/// account, who must not be able to reach any other device with it.
fn ticket_valid(token: &str, secret: &str, target: &str) -> bool {
    if secret.is_empty() {
        return false;
    }
    let Some((signed, sig)) = token.rsplit_once('.') else { return false };
    let mut parts = signed.splitn(3, '.');
    let bound = match parts.next() {
        Some(TICKET_PREFIX) => false,
        Some(BOUND_TICKET_PREFIX) => true,
        _ => return false,
    };
    let Some(expiry) = parts.next().and_then(|x| x.parse::<u64>().ok()) else {
        return false;
    };
    if expiry < now_secs() {
        return false;
    }
    let Some(rest) = parts.next() else { return false };
    let subject = if bound {
        // A device ID may contain dots. Only the last delimiter separates
        // that ID from the share subject.
        let Some((device, subject)) = rest.rsplit_once('.') else { return false };
        if device.is_empty() || device != target {
            return false;
        }
        subject
    } else {
        rest
    };
    if subject.is_empty() || subject.contains('.') {
        return false;
    }
    let Some(tag) = ticket_tag(sig) else { return false };
    let mut state = hmacsha256::State::init(secret.as_bytes());
    state.update(signed.as_bytes());
    // Tag comparison is constant time.
    tag == state.finalize()
}

fn ticket_tag(s: &str) -> Option<hmacsha256::Tag> {
    let mut bytes = [0u8; hmacsha256::TAGBYTES];
    if s.len() != bytes.len() * 2 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    for (i, byte) in bytes.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    hmacsha256::Tag::from_slice(&bytes)
}

/// May the sender of a punch hole or relay request for `target` start a
/// session? `ip` is the TCP peer address, never a forwarded header.
pub fn check_initiator(token: &str, ip: IpAddr, target: &str) -> Result<(), &'static str> {
    check_initiator_auth(token, ip, target).map(|_| ())
}

/// Open access and IP matching can authorize a connection. Only a verified
/// console credential may substitute for the relay key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InitiatorAuth {
    PolicyOnly,
    ConsoleCredential,
}

pub(crate) fn check_initiator_auth(
    token: &str, ip: IpAddr, target: &str,
) -> Result<InitiatorAuth, &'static str> {
    let (snapshot, secret) = {
        let state = STATE.read().map_err(|_| DENY_WAITING)?;
        (state.policy(), state.secret.clone())
    };
    initiator_auth(token, ip, target, snapshot, &secret)
}

fn initiator_auth(
    token: &str, ip: IpAddr, target: &str,
    snapshot: Result<Option<Arc<Snapshot>>, &'static str>, secret: &str,
) -> Result<InitiatorAuth, &'static str> {
    if !token.is_empty() && has_web_ticket_prefix(token) {
        if !ticket_valid(token, secret, target) {
            return Err(DENY_UNAPPROVED);
        }
        // A valid ticket cannot bypass a fail-closed policy outage.
        snapshot?;
        return Ok(InitiatorAuth::ConsoleCredential);
    }
    let Some(snap) = snapshot? else { return Ok(InitiatorAuth::PolicyOnly) };
    if !token.is_empty() {
        if let Some(id) = snap.tokens.get(&hex(&sha256::hash(token.as_bytes()).0)) {
            return if snap.may_initiate(id) {
                Ok(InitiatorAuth::ConsoleCredential)
            } else {
                Err(snap.denial_for(id))
            };
        }
        if snap.strict() {
            return Err(DENY_UNAPPROVED);
        }
    }
    let ids = if snap.strict() && !snap.ip_match {
        vec![]
    } else {
        candidates(ip, target)
    };
    if ids.iter().any(|id| snap.may_initiate(id)) {
        return Ok(InitiatorAuth::PolicyOnly);
    }
    match ids.first() {
        Some(id) => Err(snap.denial_for(id)),
        None if snap.strict() => Err(DENY_UNAPPROVED),
        None => Ok(InitiatorAuth::PolicyOnly),
    }
}

/// May `target` receive a session under the active or pending policy?
pub fn check_target(target: &str) -> Result<(), &'static str> {
    match STATE.read().map_err(|_| DENY_WAITING)?.policy()? {
        Some(snap) if snap.strict() && !snap.approved(target) => Err(DENY_TARGET),
        _ => Ok(()),
    }
}

/// A peer answered FetchLocalAddr. Queued for the console when it comes from
/// the IP that peer registered from, and is new or not reported lately.
pub fn note_local_addr(id: &str, local_addr: SocketAddr, from: IpAddr) {
    let lan = norm(local_addr.ip());
    if !report::valid_field(id, 100) || lan.is_unspecified() || lan.is_loopback() {
        return;
    }
    let registered = SEEN
        .get()
        .and_then(|index| index.lock().ok())
        .and_then(|s| s.by_id.get(id).copied());
    if registered != Some(norm(from)) {
        return;
    }
    let Ok(mut reports) = REPORTS.lock() else { return };
    reports.note(id, lan, now_secs());
}

/// One line for the `policy` admin command.
pub fn describe() -> String {
    let Ok(state) = STATE.read() else { return String::new() };
    match &state.snapshot {
        None if state.secret.is_empty() => "console link off\n".to_owned(),
        None if state.fail_closed => "no policy yet: new sessions blocked\n".to_owned(),
        None => "no policy yet: every device allowed\n".to_owned(),
        Some(s) => format!(
            "mode={} allow={} incoming_only={} tokens={} ip_match={} last_pull={}\n",
            if s.strict() { "approved" } else { "open" },
            s.allow.len(),
            s.incoming_only.len(),
            s.tokens.len(),
            s.ip_match,
            state
                .pulled_at
                .map(|t| format!("{}s ago", t.elapsed().as_secs()))
                .unwrap_or_else(|| "never (cached)".to_owned()),
        ),
    }
}

fn install(snap: Snapshot, etag: Option<String>, pulled: bool) {
    let summary = format!(
        "mode={} allow={} incoming_only={}",
        if snap.strict() { "approved" } else { "open" },
        snap.allow.len(),
        snap.incoming_only.len()
    );
    if let Ok(mut state) = STATE.write() {
        let changed = state
            .snapshot
            .as_ref()
            .map_or(true, |old| old.mode != snap.mode);
        state.snapshot = Some(Arc::new(snap));
        state.etag = etag;
        if pulled {
            state.pulled_at = Some(Instant::now());
        }
        if changed {
            log::info!("Policy: {summary}");
        }
    }
}

fn save_cache(dir: &Path, body: &[u8]) -> io::Result<()> {
    let mut builder = tempfile::Builder::new();
    builder.prefix("policy_snapshot.json.");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(std::fs::Permissions::from_mode(0o600));
    }
    let mut tmp = builder.tempfile_in(dir)?;
    tmp.write_all(body)?;
    tmp.as_file().sync_all()?;
    tmp.persist(dir.join(SNAPSHOT_FILE)).map_err(|e| e.error)?;
    Ok(())
}

fn load_cache(path: &Path, fail_closed: bool, relays: &RelayPool) -> Option<Snapshot> {
    let mut body = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(MAX_SNAPSHOT_BYTES as u64 + 1)
        .read_to_end(&mut body)
        .ok()?;
    let mut snap = Snapshot::parse(&body).ok()?;
    snap.relay_runtime = None;
    if snap.apply_pool(relays).is_err() {
        log::warn!("Policy: ignoring invalid cached relay pool");
    }
    // When starting in strict mode the old cache may predate a change
    // from open to approved-only. Only the live console may reopen access.
    (!fail_closed || snap.strict()).then_some(snap)
}

/// Start the console link if it is configured. Call from inside the runtime.
pub(crate) fn start(relays: RelayPool) {
    let Some((url, secret)) = crate::common::console_link() else {
        return;
    };
    enable_registration_tracking();
    let interval = crate::common::get_arg_opt("IDESK_POLICY_INTERVAL")
        .and_then(|x| x.trim().parse::<u64>().ok())
        .unwrap_or(5)
        .clamp(1, 300);
    let fail_closed = crate::common::get_arg(crate::common::POLICY_FAIL_CLOSED) == "Y";
    if let Ok(mut state) = STATE.write() {
        state.secret = secret.clone();
        state.fail_closed = fail_closed;
        // Require a recent live policy in strict mode, including after restart.
        state.registration_ttl = Duration::from_secs(interval * 3 + 30);
    }
    match load_cache(Path::new(SNAPSHOT_FILE), fail_closed, &relays) {
        Some(snap) => {
            log::info!("Policy: using the cached snapshot until the console answers");
            install(snap, None, false);
        }
        None if fail_closed => log::warn!(
            "Policy: no usable approved-only cache. Blocking new sessions until the console answers"
        ),
        None => log::warn!(
            "Policy: none yet. Every device is allowed until the console answers"
        ),
    }
    log::info!("Console link: policy every {interval}s");
    if interval >= crate::relay_pool::MAX_RUNTIME_SECONDS {
        log::warn!("Policy interval may outlast relay weights. Expired weights fall back to equal rotation.");
    }
    tokio::spawn(run(url, secret, Duration::from_secs(interval), relays));
}

async fn run(url: String, secret: String, every: Duration, relays: RelayPool) {
    let client = match crate::common::console_client(&url, Default::default()) {
        Ok(c) => c,
        Err(err) => {
            log::error!("Console link: no HTTP client: {err}");
            return;
        }
    };
    // A slow or rejected report must not delay refreshing access policies.
    let reporter = client.clone();
    let endpoint = format!("{url}/api/server/local-addrs");
    let report_secret = secret.clone();
    tokio::spawn(async move {
        loop {
            let delay = REPORTS.lock().map(|r| r.next_flush_delay(every)).unwrap_or(every);
            tokio::time::sleep(delay).await;
            flush_addresses(&reporter, &endpoint, &report_secret).await;
        }
    });
    let mut failing = false;
    // Keep at most one unsaved response. A 304 or a console outage must
    // still allow a failed write to recover, even when the ETag never changes.
    let mut pending = None;
    let mut write_failed = false;
    loop {
        let earliest_report = tokio::time::Instant::now() + MIN_RELAY_REPORT_INTERVAL;
        match pull(&client, &url, &secret, every, &relays, &mut pending).await {
            Ok(()) => {
                if failing {
                    log::info!("Console link: policy updates recovered");
                }
                failing = false;
            }
            Err(_) => {
                if !failing {
                    log::warn!("Console link: policy update failed");
                }
                failing = true;
            }
        }
        if let Some(body) = pending.as_ref() {
            match save_cache(Path::new("."), body) {
                Ok(()) => {
                    pending = None;
                    if write_failed {
                        log::info!("Policy: saved {SNAPSHOT_FILE} after retry");
                        write_failed = false;
                    }
                }
                Err(err) if !write_failed => {
                    log::warn!("Policy: could not save {SNAPSHOT_FILE}, will retry: {err}");
                    write_failed = true;
                }
                Err(_) => {}
            }
        }
        prune_seen();
        // One GET at a time. Consume the coalesced notification only after
        // the throttle expires, then read the latest version and bitmap.
        tokio::select! {
            _ = tokio::time::sleep(every) => {}
            _ = async {
                tokio::time::sleep_until(earliest_report).await;
                relays.changed().await;
            }, if every > MIN_RELAY_REPORT_INTERVAL => {}
        }
    }
}

fn conditional_etag<'a>(etag: &'a str, relays: &RelayPool) -> Option<&'a str> {
    (!etag.is_empty() && relays.runtime_valid()).then_some(etag)
}

fn renew_on_304(
    relays: &RelayPool,
    sent: Option<&str>,
    received: Option<&header::HeaderValue>,
) -> Result<(), String> {
    // The TTL can elapse while this GET is in flight. Never revive a stale
    // overlay, even if the server still has the matching entity tag.
    if let Some(tag) = sent {
        if received.map_or(true, |v| v.as_bytes() == tag.as_bytes()) && relays.renew_runtime() {
            return Ok(());
        }
    }
    relays.clear_runtime();
    Err("unexpected or stale policy 304, requesting a full policy".to_owned())
}

async fn pull(
    client: &reqwest::Client,
    url: &str,
    secret: &str,
    every: Duration,
    relays: &RelayPool,
    pending: &mut Option<Vec<u8>>,
) -> Result<(), String> {
    let etag = STATE.read().ok().and_then(|s| s.etag.clone());
    let conditional = etag.as_deref().and_then(|tag| conditional_etag(tag, relays));
    let mut req = client
        .get(format!("{url}/api/server/policy"))
        // Diagnostic hint only. Older consoles ignore this header.
        .header("X-IDesk-Policy-Interval", every.as_secs().to_string())
        .header("X-IDesk-Relay-Capability", "1")
        .header("X-IDesk-Relay-Runtime", "1")
        .bearer_auth(secret);
    if let Some((version, bitmap, degraded)) = relays.probe_report() {
        req = req.header("X-IDesk-Relay-Applied-Version", version.to_string());
        if !bitmap.is_empty() {
            req = req
                .header("X-IDesk-Relay-Probe-Version", version.to_string())
                .header("X-IDesk-Relay-Probe-Result", bitmap);
            if degraded {
                req = req.header("X-IDesk-Relay-Probe-Degraded", "1");
            }
        }
    }
    if let Some(tag) = conditional {
        req = req.header(header::IF_NONE_MATCH, tag);
    }
    let mut res = req.send().await.map_err(|e| e.without_url().to_string())?;
    let status = res.status();
    if status == reqwest::StatusCode::NOT_MODIFIED {
        renew_on_304(relays, conditional, res.headers().get(header::ETAG))?;
        if let Ok(mut state) = STATE.write() {
            state.pulled_at = Some(Instant::now());
        }
        return Ok(());
    }
    if status != reqwest::StatusCode::OK {
        return Err(format!("HTTP {status}"));
    }
    let etag = res
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    // Enforce the limit on the decoded body, including gzip and chunked HTTP.
    let mut body = Vec::new();
    while let Some(chunk) = res.chunk().await.map_err(|e| e.without_url().to_string())? {
        if body.len().saturating_add(chunk.len()) > MAX_SNAPSHOT_BYTES {
            return Err("policy response exceeds 16 MiB".to_owned());
        }
        body.extend_from_slice(&chunk);
    }
    let mut snap = Snapshot::parse(&body)?;
    let previous_version = relays.version();
    let routing = snap.apply_live_routing(relays);
    // Compare the sets/maps by value, not their randomized serialization.
    // A weights-only update must also preserve a previous failed write.
    let unchanged = previous_version == relays.version()
        && STATE.read().is_ok_and(|s| s.etag.is_some() && s.snapshot.as_deref() == Some(&snap));
    let cached = if unchanged { Ok(None) } else { snap.with_current_pool(relays.config()).map(Some) };
    // Never acknowledge a rejected version with If-None-Match. The next
    // response may fix routing without changing the access rules.
    let accepted = cached.is_ok().then(|| if routing.is_ok() { etag } else { String::new() });
    install(snap, accepted, true);
    // An older pending write would undo the access change after a restart.
    match cached {
        Ok(Some(body)) => *pending = Some(body),
        Ok(None) => {}
        Err(err) => {
            *pending = None;
            return Err(err);
        }
    }
    routing.map_err(|err| format!("access updated, relay policy error: {err}"))
}

#[derive(Serialize)]
struct AddrReport {
    id: String,
    ip: IpAddr,
    seen_at: u64,
}

async fn flush_addresses(client: &reqwest::Client, endpoint: &str, secret: &str) {
    let batch: Vec<_> = match REPORTS.lock() {
        Ok(mut r) => r.batch(),
        Err(_) => return,
    };
    if batch.is_empty() {
        return;
    }
    let results = report::send(client, endpoint, secret, "addrs", &batch).await;
    if results.iter().any(Outcome::retryable) {
        log::debug!("Console link: LAN address reports pending, retrying next round");
    }
    let Ok(mut reports) = REPORTS.lock() else { return };
    for (row, result) in batch.into_iter().zip(results) {
        reports.finish(row, result);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn live_policy() -> Snapshot {
        Snapshot::parse(br#"{
            "mode":"approved","allow":["desk"],
            "relay_pool":{"schema":1,"version":7,"nodes":[]},
            "relay_runtime":{
                "schema":1,"pool_version":7,"ttl_seconds":30,"web_blocked":false,"nodes":[]
            }
        }"#).unwrap()
    }

    #[test]
    fn only_an_existing_matching_runtime_can_be_renewed() {
        let relays = RelayPool::default();
        let tag = "\"v7\"";
        assert!(conditional_etag(tag, &relays).is_none());
        assert!(renew_on_304(&relays, None, None).is_err());
        live_policy().apply_live_routing(&relays).unwrap();
        assert_eq!(conditional_etag(tag, &relays), Some(tag));
        assert_eq!(conditional_etag("", &relays), None);
        let same = header::HeaderValue::from_static("\"v7\"");
        renew_on_304(&relays, Some(tag), Some(&same)).unwrap();
        let other = header::HeaderValue::from_static("\"v8\"");
        assert!(renew_on_304(&relays, Some(tag), Some(&other)).is_err());
        assert!(conditional_etag(tag, &relays).is_none());
        live_policy().apply_live_routing(&relays).unwrap();
        let sent = conditional_etag(tag, &relays);
        relays.clear_runtime();
        assert!(renew_on_304(&relays, sent, Some(&same)).is_err());
        assert!(!relays.runtime_valid());
    }

    #[test]
    fn runtime_is_transient_and_a_bad_overlay_does_not_block_revocation() {
        let relays = RelayPool::default();
        let mut snap = live_policy();
        snap.apply_live_routing(&relays).unwrap();
        let body = snap.with_current_pool(relays.config()).unwrap();
        let disk: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert!(disk.get("relay_runtime").is_none());
        assert_eq!(disk["relay_pool"]["version"], 7);
        let mut changed = live_policy();
        changed.relay_runtime.as_mut().unwrap()["web_blocked"] = true.into();
        changed.apply_live_routing(&relays).unwrap();
        assert_eq!(snap, changed, "runtime-only changes leave the cache unchanged");
        let mut revoke = live_policy();
        revoke.allow.clear();
        revoke.relay_runtime.as_mut().unwrap()["pool_version"] = 6.into();
        assert!(revoke.apply_live_routing(&relays).is_err());
        assert!(!revoke.approved("desk"));
        assert_eq!(relays.version(), Some(7));
        assert!(!relays.runtime_valid());
        let bytes = revoke.with_current_pool(relays.config()).unwrap();
        assert!(!Snapshot::parse(&bytes).unwrap().approved("desk"));
        live_policy().apply_live_routing(&relays).unwrap();
        let mut legacy = Snapshot::parse(br#"{"mode":"open"}"#).unwrap();
        legacy.apply_live_routing(&relays).unwrap();
        assert!(!relays.runtime_valid());
        assert_eq!(relays.version(), Some(7));
    }

    #[test]
    fn only_a_valid_approved_cache_can_unlock_strict_startup() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SNAPSHOT_FILE);
        let relays = RelayPool::default();
        assert!(load_cache(&path, true, &relays).is_none());
        for body in ["{", "{}", r#"{"mode":"other"}"#] {
            std::fs::write(&path, body).unwrap();
            assert!(load_cache(&path, false, &relays).is_none());
            assert!(load_cache(&path, true, &relays).is_none());
        }
        std::fs::write(&path, r#"{"mode":"open"}"#).unwrap();
        assert!(load_cache(&path, false, &relays).is_some());
        assert!(load_cache(&path, true, &relays).is_none());
        std::fs::write(&path, r#"{"mode":"approved","allow":["desk"]}"#).unwrap();
        assert!(load_cache(&path, true, &relays).unwrap().approved("desk"));
    }

    #[test]
    fn strict_startup_preserves_managed_routing_without_reopening_access() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SNAPSHOT_FILE);
        let relays = RelayPool::default();
        std::fs::write(
            &path,
            r#"{"mode":"open","relay_pool":{"schema":1,"version":3,"nodes":[]}}"#,
        ).unwrap();
        assert!(load_cache(&path, true, &relays).is_none());
        assert_eq!(relays.status(), Some((3, String::new())));
    }

    #[test]
    fn cache_replacement_is_private_and_keeps_the_expected_name() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(SNAPSHOT_FILE);
        std::fs::write(&path, b"old").unwrap();
        save_cache(dir.path(), b"new").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"new");
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(path).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn returning_lan_address_supersedes_queued_and_in_flight_changes() {
        let a = "192.168.77.20".parse().unwrap();
        let b = "192.168.77.21".parse().unwrap();
        let row = |ip, seen_at| AddrReport { id: "device".into(), ip, seen_at };
        for outcome in [None, Some(Outcome::Sent), Some(Outcome::Retry), Some(Outcome::Rejected), Some(Outcome::Unregistered)] {
            let mut reports = Reports::default();
            reports.finish(row(a, 1), Outcome::Sent);
            reports.note("device", a, 2);
            assert!(reports.pending.is_empty());
            reports.note("device", b, 3);
            let sending = outcome.map(|result| (reports.batch().pop().unwrap(), result));
            reports.note("device", a, 4);
            if let Some((in_flight, result)) = sending {
                assert_eq!(in_flight.ip, b);
                reports.finish(in_flight, result);
            }
            assert_eq!(reports.pending["device"], (a, 4));
            assert!(!reports.sent.contains_key("device"));
            reports.note("device", a, 5);
            reports.finish(row(a, 4), Outcome::Sent);
            assert!(reports.pending.is_empty());
            assert_eq!(reports.sent["device"].0, a);
        }
    }

    #[test]
    fn full_lan_queue_keeps_in_flight_slots_and_frees_rejected_rows() {
        let mut reports = Reports::default();
        let a = "192.168.77.20".parse().unwrap();
        let b = "192.168.77.21".parse().unwrap();
        reports.note("device", b, 1);
        let sending = reports.batch().pop().unwrap();
        for n in 0..MAX_PENDING_REPORTS {
            reports.note(&n.to_string(), b, 1);
        }
        reports.note("device", a, 2);
        reports.finish(sending, Outcome::Sent);
        assert_eq!(reports.pending.len(), MAX_PENDING_REPORTS);
        assert_eq!(reports.pending["device"], (a, 2));
        reports.finish(AddrReport { id: "device".into(), ip: a, seen_at: 2 }, Outcome::Rejected);
        assert_eq!(reports.pending.len(), MAX_PENDING_REPORTS - 1);
    }

    #[test]
    fn early_lan_report_retries_without_a_second_observation_and_expires() {
        let mut reports = Reports::default();
        let ip: IpAddr = "192.168.0.8".parse().unwrap();
        let seen = now_secs();
        reports.note("new", ip, seen);
        let row = reports.batch_at(seen).pop().unwrap();
        reports.finish(row, Outcome::Unregistered);
        assert!(reports.pending.is_empty() && reports.sent.is_empty());
        let due = reports.deferred["new"].2;
        assert!(reports.batch_at(due - 1).is_empty());
        let retry = reports.batch_at(due).pop().unwrap();
        assert_eq!(retry.seen_at, seen);
        reports.finish(retry, Outcome::Sent);
        assert_eq!(reports.sent["new"].0, ip);
        reports.note("unknown", ip, seen);
        let row = reports.batch_at(seen).pop().unwrap();
        reports.finish(row, Outcome::Unregistered);
        assert!(reports.batch_at(seen + LOCAL_ADDR_RESEND.as_secs()).is_empty());
        assert!(reports.deferred.is_empty());
    }

    #[test]
    fn slow_policy_poll_does_not_expire_the_first_lan_retry() {
        let mut reports = Reports::default();
        let policy = Duration::from_secs(300);
        let seen = now_secs() - policy.as_secs();
        let ip = "192.168.0.8".parse().unwrap();
        reports.note("early", ip, seen);
        assert_eq!(reports.next_flush_delay(policy), policy);
        let first = reports.batch_at(seen + policy.as_secs()).pop().unwrap();
        reports.finish(first, Outcome::Unregistered);

        let delay = reports.next_flush_delay(policy);
        assert_eq!(delay.as_secs(), UNREGISTERED_RETRY);
        assert_eq!(reports.next_flush_delay(Duration::from_secs(5)).as_secs(), 5);
        let retry_at = now_secs() + delay.as_secs();
        let retry = reports.batch_at(retry_at).pop().unwrap();
        assert_eq!((retry.ip, retry.seen_at), (ip, seen));
        reports.finish(retry, Outcome::Sent);
        assert_eq!(reports.next_flush_delay(policy), policy);
    }

    #[test]
    fn retry_preserves_newer_lan_reports_and_sent_cache_is_bounded() {
        let mut reports = Reports::default();
        let ip = "192.168.77.20".parse().unwrap();
        let row = |id: String| AddrReport { id, ip, seen_at: 1 };
        reports.pending.insert("device".into(), (ip, 2));
        reports.finish(row("device".into()), Outcome::Retry);
        reports.finish(row("bad".into()), Outcome::Rejected);
        assert_eq!(reports.pending.len(), 1);
        assert_eq!(reports.pending["device"], (ip, 2));
        for n in 0..=MAX_SENT_REPORTS {
            reports.finish(row(n.to_string()), Outcome::Sent);
        }
        assert_eq!(reports.sent.len(), MAX_SENT_REPORTS);
    }

    fn sign(secret: &str, signed: &str) -> String {
        let mut state = hmacsha256::State::init(secret.as_bytes());
        state.update(signed.as_bytes());
        hex(&state.finalize().0)
    }

    #[test]
    fn open_access_and_unknown_tokens_do_not_prove_a_console_credential() {
        use InitiatorAuth::{ConsoleCredential, PolicyOnly};

        let ip = "2001:db8::ff31".parse().unwrap();
        let mut open = Snapshot::parse(br#"{"mode":"open","incoming_only":["kiosk"]}"#).unwrap();
        for (token, id) in [("allowed", "desk"), ("restricted", "kiosk")] {
            open.tokens.insert(hex(&sha256::hash(token.as_bytes()).0), id.into());
        }
        let snapshot = Ok(Some(Arc::new(open)));
        let check = |token: &str| initiator_auth(token, ip, "target", snapshot.clone(), "secret");
        for token in ["", "unknown"] {
            assert_eq!(check(token), Ok(PolicyOnly));
            assert_eq!(initiator_auth(token, ip, "target", Ok(None), "secret"), Ok(PolicyOnly));
        }
        assert_eq!(check("allowed"), Ok(ConsoleCredential));
        assert_eq!(check("restricted"), Err(DENY_INCOMING_ONLY));
        let signed = format!("cdw2.{}.target.share", now_secs() + 60);
        let ticket = format!("{signed}.{}", sign("secret", &signed));
        assert_eq!(check(&ticket), Ok(ConsoleCredential));
        assert_eq!(
            initiator_auth(&ticket, ip, "other", snapshot.clone(), "secret"), Err(DENY_UNAPPROVED)
        );
        assert_eq!(
            initiator_auth(&ticket, ip, "target", Err(DENY_WAITING), "secret"), Err(DENY_WAITING)
        );
    }

    #[test]
    fn web_ticket_checks_signature_and_expiry() {
        let exp = now_secs() + 60;
        let signed = format!("cdw1.{exp}.web-1");
        let good = format!("{signed}.{}", sign("s3cret", &signed));
        assert!(ticket_valid(&good, "s3cret", "any-device"));
        assert!(!ticket_valid(&good, "other", "any-device"));
        assert!(!ticket_valid(&good, "", "any-device"));
        assert!(!ticket_valid(&good.replace("web-1", "web-2"), "s3cret", "any-device"));

        let old = format!("cdw1.{}.web-1", now_secs() - 1);
        assert!(!ticket_valid(&format!("{old}.{}", sign("s3cret", &old)), "s3cret", "any-device"));
        assert!(!ticket_valid("cdw1.garbage", "s3cret", "any-device"));
        assert!(!ticket_valid("an-ordinary-access-token", "s3cret", "any-device"));
    }

    #[test]
    fn bound_ticket_admits_only_its_target() {
        let exp = now_secs() + 60;
        let signed = format!("cdw2.{exp}.123456789.share-7");
        let good = format!("{signed}.{}", sign("s3cret", &signed));
        assert!(ticket_valid(&good, "s3cret", "123456789"));
        assert!(!ticket_valid(&good, "s3cret", "987654321"));
        assert!(!ticket_valid(&good, "s3cret", ""));
        assert!(!ticket_valid(&good, "other", "123456789"));
        // The target is signed: swapping it breaks the HMAC.
        assert!(!ticket_valid(&good.replace("123456789", "987654321"), "s3cret", "987654321"));

        let old = format!("cdw2.{}.123456789.share-7", now_secs() - 1);
        assert!(!ticket_valid(&format!("{old}.{}", sign("s3cret", &old)), "s3cret", "123456789"));
        // A bound ticket relabelled as cdw1 fails the HMAC too.
        assert!(!ticket_valid(&good.replacen("cdw2", "cdw1", 1), "s3cret", "987654321"));
    }

    #[test]
    fn tickets_require_the_full_device_id_subject_and_tag() {
        let exp = now_secs() + 60;
        let issue = |fields: &str| format!("{fields}.{}", sign("s3cret", fields));
        let device = "office.eu.example";
        let ticket = issue(&format!("cdw2.{exp}.{device}.share-7"));
        assert!(ticket_valid(&ticket, "s3cret", device));
        assert!(!ticket_valid(&ticket, "s3cret", "office"));
        assert!(!ticket_valid(&ticket, "s3cret", "office.eu"));
        assert!(!ticket_valid(&format!("{ticket}zz"), "s3cret", device));
        assert!(!ticket_valid(&ticket[..ticket.len() - 1], "s3cret", device));
        for fields in [
            format!("cdw1.{exp}."),
            format!("cdw1.{exp}.web-1.extra"),
            format!("cdw2.{exp}.office"),
            format!("cdw2.{exp}.office."),
        ] {
            assert!(!ticket_valid(&issue(&fields), "s3cret", "office"));
        }
    }

    #[test]
    fn open_mode_only_stops_incoming_only_devices() {
        let snap = Snapshot {
            mode: "open".into(),
            incoming_only: ["kiosk".to_owned()].into(),
            ..Default::default()
        };
        assert!(snap.may_initiate("anyone"));
        assert!(!snap.may_initiate("kiosk"));
        assert!(snap.approved("kiosk"));
    }

    #[test]
    fn approved_mode_needs_the_allow_list() {
        let snap = Snapshot {
            mode: "approved".into(),
            allow: ["desk".to_owned()].into(),
            incoming_only: ["kiosk".to_owned()].into(),
            ..Default::default()
        };
        assert!(snap.may_initiate("desk"));
        assert!(!snap.may_initiate("kiosk"));
        assert!(!snap.may_initiate("stranger"));
        assert!(snap.approved("kiosk"));
        assert!(!snap.approved("stranger"));
        assert_eq!(snap.denial_for("kiosk"), DENY_INCOMING_ONLY);
        assert_eq!(snap.denial_for("stranger"), DENY_UNAPPROVED);
    }

    #[test]
    fn registrations_are_only_tracked_for_the_console_link() {
        let index = OnceCell::<Mutex<Seen>>::new();
        let ip = "192.0.2.4".parse().unwrap();
        record_registration(&index, "standalone", ip);
        assert!(index.get().is_none());

        index.get_or_init(Mutex::default);
        record_registration(&index, "linked", ip);
        let seen = index.get().unwrap().lock().unwrap();
        assert_eq!(seen.by_id.len(), 1);
        assert_eq!(seen.by_id.get("linked"), Some(&ip));
        assert!(seen.by_ip[&ip].contains_key("linked"));
    }

    #[test]
    fn ipv4_mapped_addresses_match_plain_ipv4() {
        enable_registration_tracking();
        let mapped: IpAddr = "::ffff:10.1.2.3".parse().unwrap();
        let plain: IpAddr = "10.1.2.3".parse().unwrap();
        note_registration("unit-peer-a", mapped);
        assert_eq!(candidates(plain, "someone-else"), vec!["unit-peer-a".to_owned()]);
        assert!(candidates(plain, "unit-peer-a").is_empty());
    }
}
