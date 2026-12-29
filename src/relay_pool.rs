//! The console's ordered relay pool. An absent pool leaves legacy routing in
//! control. An installed pool, including an empty one, is authoritative.
use crate::common::relay_endpoint;
use hbb_common::{
    config::RELAY_PORT,
    futures::{stream, StreamExt},
    tokio::{
        self,
        net::{lookup_host, TcpStream},
        sync::Notify,
        time::{sleep_until, timeout, Duration, Instant},
    },
};
use serde_derive::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    io::ErrorKind,
    net::SocketAddr,
    sync::{Arc, Mutex, MutexGuard},
};
use uuid::Uuid;

const MAX_NODES: usize = 1024;
const PROBE_INTERVAL: Duration = Duration::from_secs(3);
const PROBE_GRACE: Duration = Duration::from_secs(12);
const MAX_CONCURRENT_PROBES: usize = 128;
pub(crate) const MAX_RUNTIME_SECONDS: u64 = 30;
pub(crate) const NO_RELAY: &str = "No relay server is available. Please try again later.";

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) struct PoolConfig {
    schema: u32,
    version: u64,
    web_node_uid: Option<String>,
    nodes: Vec<Node>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
struct Node {
    uid: String,
    host: String,
    port: u16,
    native_enabled: bool,
    native_ws_enabled: bool,
    group: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    probe_host: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    probe_port: Option<u16>,
}

// Deliberately not serializable: only PoolConfig belongs in the offline snapshot.
#[derive(Deserialize)]
struct RuntimePolicy {
    schema: u32,
    pool_version: u64,
    ttl_seconds: u64,
    web_blocked: bool,
    nodes: Vec<RuntimeNode>,
}

#[derive(Deserialize)]
struct RuntimeNode {
    uid: String,
    load_band: LoadBand,
    #[serde(default)]
    web_ready: Option<bool>,
    weight: u8,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum LoadBand {
    Normal,
    High,
    Saturated,
    Unknown,
    Unconfigured,
}

struct Runtime {
    pool_version: u64,
    ttl: Duration,
    expires: Instant,
    web_blocked: bool,
    // The common equal-weight case keeps the O(1) healthy round-robin path.
    weights: Option<Vec<u8>>,
    nodes: Vec<RuntimeNode>,
}

impl Runtime {
    fn new(mut policy: RuntimePolicy, pool: &PoolConfig) -> Result<Self, String> {
        for node in &mut policy.nodes {
            node.uid.make_ascii_lowercase();
        }
        if policy.schema != 1 || policy.pool_version != pool.version
            || !(1..=MAX_RUNTIME_SECONDS).contains(&policy.ttl_seconds)
            || policy.nodes.len() != pool.nodes.len()
            || policy.nodes.iter().zip(&pool.nodes).any(|(load, node)| {
                load.uid != node.uid || !(1..=100).contains(&load.weight)
            })
        {
            return Err("invalid or mismatched relay runtime".to_owned());
        }
        let ttl = Duration::from_secs(policy.ttl_seconds);
        let weights = policy.nodes.windows(2).any(|pair| pair[0].weight != pair[1].weight)
            .then(|| policy.nodes.iter().map(|node| node.weight).collect());
        Ok(Self {
            pool_version: policy.pool_version,
            ttl,
            expires: Instant::now() + ttl,
            web_blocked: policy.web_blocked,
            weights,
            nodes: policy.nodes,
        })
    }

    fn valid(&self, version: u64, now: Instant) -> bool {
        self.pool_version == version && now < self.expires
    }
}

// Hand-configured clients can omit 21117. Match the exact advertised
// endpoint, never a private probe override or a different port on that host.
fn client_endpoint(value: &str) -> Option<String> {
    if value.len() > 260 {
        return None;
    }
    if let Ok(addr) = value.parse::<SocketAddr>() {
        return relay_endpoint(&addr.ip().to_string(), addr.port());
    }
    if let Some((host, port)) = value.split_once(':') {
        if !host.starts_with('[') && !port.contains(':') {
            return relay_endpoint(host, port.parse().ok()?);
        }
    }
    relay_endpoint(value, RELAY_PORT as u16)
}

// A reply can arrive after a node leaves the pool. Compare the advertised
// endpoints independently of membership, never equating two invalid addresses.
pub(crate) fn same_endpoint(selected: &str, reply: &str) -> bool {
    client_endpoint(selected).is_some_and(|endpoint| client_endpoint(reply) == Some(endpoint))
}

fn node_id(uid: &str) -> Result<Uuid, String> {
    Uuid::parse_str(uid)
        .ok()
        .filter(|id| !id.is_nil() && uid.len() == 36)
        .ok_or_else(|| "invalid relay node UID".to_owned())
}

impl PoolConfig {
    pub(crate) fn validate(&self) -> Result<(), String> {
        if self.schema != 1 || self.version == 0 || self.nodes.len() > MAX_NODES {
            return Err("unsupported relay pool schema, version or size".to_owned());
        }
        let mut ids = HashSet::new();
        let mut addresses = HashSet::new();
        for node in &self.nodes {
            if !ids.insert(node_id(&node.uid)?) || !addresses.insert(node.address()?) {
                return Err("duplicate relay node UID or address".to_owned());
            }
            if node.group.trim().is_empty() || node.group.chars().count() > 64 {
                return Err("invalid relay group".to_owned());
            }
            node.probe_address()?;
        }
        if let Some(uid) = &self.web_node_uid {
            if !ids.contains(&node_id(uid)?) {
                return Err("unknown web relay node".to_owned());
            }
        }
        Ok(())
    }
}

impl Node {
    fn address(&self) -> Result<String, String> {
        relay_endpoint(&self.host, self.port).ok_or_else(|| "invalid relay address".to_owned())
    }

    fn probe_address(&self) -> Result<String, String> {
        let host = self.probe_host.as_deref().unwrap_or(&self.host);
        relay_endpoint(host, self.probe_port.unwrap_or(self.port))
            .ok_or_else(|| "invalid relay probe address".to_owned())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Route {
    Native,
    NativeWs,
    Browser { peer_ws: bool },
    Mapped { peer_ws: bool },
}

// v1 is a bounded extension on existing messages. Validate before retaining
// anything on Peer. Hints never contribute authority or create a destination.
#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Hints {
    schema: u8,
    pool_version: u64,
    samples: Vec<(String, u32, bool, u32)>,
    excluded_relays: Vec<String>,
    candidates: Vec<String>,
    manual: String,
}

pub(crate) struct Report {
    hints: Hints,
    received: Instant,
}

const SAMPLE_TTL: u32 = 300_000;

impl Report {
    pub(crate) fn parse(raw: &[u8]) -> Option<Self> {
        if raw.is_empty() || raw.len() > 3072 {
            return None;
        }
        let mut hints: Hints = serde_json::from_slice(raw).ok()?;
        if hints.schema != 1 || hints.samples.len() > 16
            || hints.candidates.len() > 16 || hints.excluded_relays.len() > 2
            || hints.samples.iter().any(|(_, ms, ok, age)| *ms > 1500 || (*ok && *ms == 0) || *age >= SAMPLE_TTL)
        {
            return None;
        }
        if !hints.manual.is_empty() {
            hints.manual = client_endpoint(&hints.manual)?;
            if !hints.excluded_relays.is_empty() || !hints.samples.is_empty() {
                return None;
            }
        }
        let mut seen = HashSet::new();
        for ids in [
            hints.samples.iter().map(|s| &s.0).collect::<Vec<_>>(),
            hints.candidates.iter().collect(),
            hints.excluded_relays.iter().collect(),
        ] {
            seen.clear();
            for uid in ids {
                if !uid.is_ascii() || uid.bytes().any(|b| b.is_ascii_uppercase())
                    || !seen.insert(node_id(uid).ok()?)
                {
                    return None;
                }
            }
        }
        Some(Self { hints, received: Instant::now() })
    }

    pub(crate) fn for_peer(raw: &[u8]) -> Option<Arc<Self>> {
        let report = Self::parse(raw)?;
        if !report.hints.excluded_relays.is_empty() || !report.hints.candidates.is_empty() {
            return None;
        }
        Some(Arc::new(report))
    }

    pub(crate) fn fresh(&self) -> bool {
        self.received.elapsed().as_millis() < u128::from(SAMPLE_TTL)
    }

    pub(crate) fn retry(&self) -> bool {
        !self.hints.excluded_relays.is_empty()
    }

    pub(crate) fn mapped_route(&self, route: Route) -> Route {
        match route {
            Route::Browser { peer_ws } if !self.hints.candidates.is_empty() => Route::Mapped { peer_ws },
            _ => route,
        }
    }

    fn measurement(&self, version: u64, uid: &str, now: Instant) -> Option<(bool, u32, u32)> {
        if self.hints.pool_version != version {
            return None;
        }
        let (_, ms, ok, age) = self.hints.samples.iter().find(|s| s.0 == uid)?;
        let age = u128::from(*age) + now.saturating_duration_since(self.received).as_millis();
        (age < u128::from(SAMPLE_TTL)).then_some((*ok, *ms, age as u32))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ProbeOutcome {
    Reachable,
    Refused,
    Timeout,
    ResolveFailed,
    NetworkUnavailable,
}

impl ProbeOutcome {
    fn uncertain(self) -> bool {
        matches!(self, Self::Timeout | Self::ResolveFailed | Self::NetworkUnavailable)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Health {
    #[default]
    Pending,
    Down,
    Up,
    MissedOnce { uncertain: bool },
    Suspect(Instant),
}

impl Health {
    fn update(&mut self, result: ProbeOutcome, correlated: bool, now: Instant) {
        *self = match *self {
            _ if result == ProbeOutcome::Reachable => Self::Up,
            Self::Up => Self::MissedOnce { uncertain: result.uncertain() },
            Self::MissedOnce { uncertain: true } if correlated && result.uncertain() => {
                Self::Suspect(now + PROBE_GRACE)
            }
            Self::Suspect(until) if correlated && result.uncertain() && now < until => *self,
            _ => Self::Down,
        };
    }

    fn active(self, now: Instant) -> bool {
        matches!(self, Self::Up | Self::MissedOnce { .. })
            || matches!(self, Self::Suspect(until) if now < until)
    }

    fn bit(self, now: Instant) -> char {
        match self {
            Self::Suspect(until) if now >= until => '0',
            Self::Suspect(_) | Self::Pending => '?',
            Self::Down => '0',
            Self::Up | Self::MissedOnce { .. } => '1',
        }
    }
}

struct Entry {
    address: String,
    probe: String,
    health: Health,
    // Independent smooth round-robin credits for native TCP, native WS and mapped WSS.
    credit: [i64; 3],
}

struct Installed {
    config: PoolConfig,
    // One entry per node, in Web's publication order, even for web-only nodes.
    entries: Vec<Entry>,
    runtime: Option<Runtime>,
    native_next: usize,
    ws_next: usize,
    web_next: usize,
    first_round: bool,
}

impl Installed {
    fn eligible(&self, index: usize, route: Route, now: Instant) -> bool {
        if !self.entries[index].health.active(now) {
            return false;
        }
        let node = &self.config.nodes[index];
        match route {
            Route::Native => node.native_enabled,
            Route::NativeWs => node.native_enabled && node.native_ws_enabled,
            Route::Mapped { peer_ws } => {
                if let Some(ready) = self.runtime.as_ref()
                    .filter(|r| r.valid(self.config.version, now))
                    .and_then(|r| r.nodes[index].web_ready)
                {
                    return ready && (!peer_ws || node.native_ws_enabled);
                }
                self.eligible(index, Route::Browser { peer_ws }, now)
            }
            Route::Browser { peer_ws } => {
                self.config.web_node_uid.as_ref()
                    .is_some_and(|uid| uid.eq_ignore_ascii_case(&node.uid))
                    && (!peer_ws || node.native_ws_enabled)
                    && !self.runtime.as_ref().is_some_and(|r| {
                        r.valid(self.config.version, now) && r.web_blocked
                    })
            }
        }
    }

    // Rank only already admitted endpoints. Round-robin (including smooth
    // weights) breaks ties and remains the exact fallback without samples.
    fn rank(&self, i: usize, a: Option<&Report>, b: Option<&Report>, now: Instant) -> Option<(u8, u32)> {
        let uid = &self.config.nodes[i].uid;
        let address = &self.entries[i].address;
        let mut sides = 0;
        let mut cost = 0;
        let mut failure = 0;
        for report in [a, b].into_iter().flatten() {
            let h = &report.hints;
            if !h.manual.is_empty() && &h.manual != address {
                return None;
            }
            if h.excluded_relays.contains(uid) || (!h.candidates.is_empty() && !h.candidates.contains(uid)) {
                return None;
            }
            match report.measurement(self.config.version, uid, now) {
                Some((true, ms, _)) => {
                    sides += 1;
                    cost += ms;
                }
                Some((false, _, age)) if age < 30_000 => return None,
                Some((false, _, age)) if age < 120_000 => failure += 400,
                _ => {}
            }
        }
        if sides == 0 {
            return Some((2, failure));
        }
        if sides == 1 {
            cost *= 2;
        }
        if let Some(runtime) = self.runtime.as_ref().filter(|r| r.valid(self.config.version, now)) {
            let row = &runtime.nodes[i];
            cost += 2 * u32::from(100 - row.weight);
            // Weight 100 also means the operator disabled load scheduling.
            if row.weight < 100 {
                cost += match row.load_band {
                    LoadBand::High => 80,
                    LoadBand::Saturated => 500,
                    _ => 0,
                };
            }
        }
        Some((2 - sides, cost + failure))
    }

    fn select(&mut self, route: Route, a: Option<&Report>, b: Option<&Report>) -> String {
        let now = Instant::now();
        let b = b.filter(|r| r.fresh());
        if a.is_none() && b.is_none() {
            return self.rotate(route, now, None);
        }
        let ranks: Vec<_> = (0..self.entries.len()).map(|i| {
            if self.eligible(i, route, now) { self.rank(i, a, b, now) } else { None }
        }).collect();
        let Some(best) = ranks.iter().flatten().min().copied() else { return String::new() };
        let allowed: Vec<_> = ranks.iter().map(|rank| *rank == Some(best)).collect();
        self.rotate(route, now, Some(&allowed))
    }

    fn rotate(&mut self, route: Route, now: Instant, allowed: Option<&[bool]>) -> String {
        let included = |i: usize| allowed.map_or(true, |mask| mask[i]);
        let (start, lane) = match route {
            Route::Native => (self.native_next, 0),
            Route::NativeWs => (self.ws_next, 1),
            Route::Mapped { .. } => (self.web_next, 2),
            Route::Browser { .. } => {
                return (0..self.entries.len()).find(|&i| included(i) && self.eligible(i, route, now))
                    .map(|i| self.entries[i].address.clone()).unwrap_or_default();
            }
        };
        // Equal weights, including after expiry, use the exact 3.1 cursor.
        let weighted = self.runtime.as_ref()
            .filter(|r| r.valid(self.config.version, now))
            .and_then(|r| r.weights.as_deref())
            .filter(|weights| {
                let mut eligible = weights.iter().enumerate().filter_map(|(i, weight)| {
                    (included(i) && self.eligible(i, route, now)).then_some(*weight)
                });
                eligible.next().is_some_and(|first| eligible.any(|weight| weight != first))
            });
        let mut selected = None;
        let mut total = 0;
        let mut best = i64::MIN;
        for offset in 0..self.entries.len() {
            let index = (start + offset) % self.entries.len();
            if !included(index) || !self.eligible(index, route, now) {
                continue;
            }
            let Some(weights) = weighted else {
                selected = Some(index);
                break;
            };
            let weight = i64::from(weights[index]);
            total += weight;
            let credit = &mut self.entries[index].credit[lane];
            *credit += weight;
            if *credit > best {
                best = *credit;
                selected = Some(index);
            }
        }
        let Some(index) = selected else { return String::new() };
        self.entries[index].credit[lane] -= total;
        match lane {
            0 => self.native_next = index + 1,
            1 => self.ws_next = index + 1,
            _ => self.web_next = index + 1,
        }
        self.entries[index].address.clone()
    }
}

#[derive(Clone, Default)]
pub(crate) struct RelayPool {
    state: Arc<Mutex<Option<Installed>>>,
    reconfigured: Arc<Notify>,
    report: Arc<Notify>,
}

impl RelayPool {
    fn lock(&self) -> MutexGuard<'_, Option<Installed>> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn config(&self) -> Option<PoolConfig> {
        self.lock().as_ref().map(|pool| pool.config.clone())
    }

    pub(crate) fn version(&self) -> Option<u64> {
        self.lock().as_ref().map(|pool| pool.config.version)
    }

    pub(crate) fn managed(&self) -> bool {
        self.lock().is_some()
    }

    pub(crate) fn install(&self, config: &PoolConfig) -> Result<(), String> {
        config.validate()?;
        let mut config = config.clone();
        for node in &mut config.nodes {
            node.uid.make_ascii_lowercase();
        }
        if let Some(uid) = &mut config.web_node_uid {
            uid.make_ascii_lowercase();
        }
        let mut state = self.lock();
        let mut previous = HashMap::new();
        if let Some(old) = state.as_ref() {
            if old.config == config {
                return Ok(());
            }
            if config.version <= old.config.version {
                return Err("stale or conflicting relay pool version".to_owned());
            }
            for (node, entry) in old.config.nodes.iter().zip(&old.entries) {
                previous.insert(node.uid.as_str(), entry);
            }
        }
        let mut entries = Vec::with_capacity(config.nodes.len());
        for node in &config.nodes {
            let address = node.address()?;
            let probe = node.probe_address()?;
            let health = previous.get(node.uid.as_str())
                .filter(|old| old.address == address && old.probe == probe)
                .map(|old| old.health)
                .unwrap_or_default();
            entries.push(Entry { address, probe, health, credit: [0; 3] });
        }
        let empty = config.nodes.is_empty();
        *state = Some(Installed {
            config,
            entries,
            runtime: None,
            native_next: 0,
            ws_next: 0,
            web_next: 0,
            first_round: true,
        });
        drop(state);
        self.reconfigured.notify_one();
        if empty {
            self.report.notify_one();
        }
        Ok(())
    }

    pub(crate) fn install_runtime(&self, value: serde_json::Value) -> Result<(), String> {
        let policy = serde_json::from_value::<RuntimePolicy>(value)
            .map_err(|_| "malformed relay runtime".to_owned());
        let mut state = self.lock();
        let pool = state.as_mut().ok_or("relay runtime without a pool")?;
        // A rejected 200 invalidates the previous lease, never the static pool.
        pool.runtime = None;
        pool.runtime = Some(Runtime::new(policy?, &pool.config)?);
        Ok(())
    }

    pub(crate) fn clear_runtime(&self) {
        if let Some(pool) = self.lock().as_mut() {
            pool.runtime = None;
        }
    }

    pub(crate) fn runtime_valid(&self) -> bool {
        self.lock().as_ref().is_some_and(|pool| {
            pool.runtime.as_ref().is_some_and(|r| r.valid(pool.config.version, Instant::now()))
        })
    }

    // A request can cross the TTL boundary while awaiting a 304.
    pub(crate) fn renew_runtime(&self) -> bool {
        let mut state = self.lock();
        let Some(pool) = state.as_mut() else { return false };
        let Some(runtime) = pool.runtime.as_mut() else { return false };
        let now = Instant::now();
        if !runtime.valid(pool.config.version, now) {
            return false;
        }
        runtime.expires = now + runtime.ttl;
        true
    }

    /// Only None permits calling the legacy selector. Some("") is a managed
    /// pool with no candidate satisfying both ends of this particular route.
    pub(crate) fn choose(&self, route: Route) -> Option<String> {
        self.select(route, None, None)
    }

    pub(crate) fn select(&self, route: Route, a: Option<&Report>, b: Option<&Report>) -> Option<String> {
        self.lock().as_mut().map(|pool| pool.select(route, a, b))
    }

    pub(crate) fn uid(&self, route: Route, address: &str) -> Option<String> {
        let state = self.lock();
        let pool = state.as_ref()?;
        let address = client_endpoint(address)?;
        let now = Instant::now();
        let i = pool.entries.iter().enumerate()
            .position(|(i, e)| e.address == address && pool.eligible(i, route, now))?;
        Some(pool.config.nodes[i].uid.clone())
    }

    pub(crate) fn allows(&self, route: Route, address: &str) -> bool {
        let state = self.lock();
        let Some(pool) = state.as_ref() else {
            return true;
        };
        let Some(address) = client_endpoint(address) else {
            return false;
        };
        let now = Instant::now();
        pool.entries.iter().enumerate().any(|(i, entry)| {
            entry.address == address && pool.eligible(i, route, now)
        })
    }

    pub(crate) fn active(&self) -> Option<Vec<String>> {
        self.lock().as_ref().map(|pool| {
            let now = Instant::now();
            pool.entries.iter()
                .filter(|entry| entry.health.active(now))
                .map(|entry| entry.address.clone())
                .collect()
        })
    }

    #[cfg(test)]
    pub(crate) fn status(&self) -> Option<(u64, String)> {
        self.probe_report().map(|(version, bits, _)| (version, bits))
    }

    pub(crate) fn probe_report(&self) -> Option<(u64, String, bool)> {
        self.lock().as_ref().map(|pool| {
            let now = Instant::now();
            let bits = pool.entries.iter().map(|entry| entry.health.bit(now)).collect();
            // '?' is also used for cold nodes. Report joint uncertainty
            // separately, from the same locked view of the probe bitmap.
            let degraded = pool.entries.iter().any(|entry| {
                matches!(entry.health, Health::Suspect(until) if now < until)
            });
            (pool.config.version, bits, degraded)
        })
    }

    pub(crate) async fn changed(&self) {
        self.report.notified().await;
    }

    fn apply_results(&self, version: u64, outcomes: Vec<ProbeOutcome>, now: Instant) {
        let mut state = self.lock();
        let Some(pool) = state.as_mut() else {
            return;
        };
        if pool.config.version != version || pool.entries.len() != outcomes.len() {
            return;
        }
        // Only a common, ambiguous loss of all paths can defer eviction.
        // Pending, down, removed and explicitly refused nodes never get grace.
        let correlated = !outcomes.contains(&ProbeOutcome::Reachable)
            && pool.entries.iter().zip(&outcomes)
                .filter(|(entry, result)| entry.health.active(now)
                    && !matches!(entry.health, Health::MissedOnce { uncertain: false })
                    && result.uncertain())
                .take(2).count() == 2;
        let mut changed = pool.first_round;
        pool.first_round = false;
        for (entry, result) in pool.entries.iter_mut().zip(outcomes) {
            let old = entry.health;
            entry.health.update(result, correlated, now);
            changed |= entry.health.bit(now) != old.bit(now)
                || matches!((old, entry.health), (Health::Suspect(_), Health::Down));
        }
        if changed {
            self.report.notify_one();
        }
    }

    /// A single worker owns all rounds. Cancel a stale round immediately on
    /// publication; a late completion also has to match the current version.
    pub(crate) async fn monitor(&self) {
        loop {
            self.reconfigured.notified().await;
            loop {
                let snapshot = self.lock().as_ref().map(|pool| {
                    let probes = pool.entries.iter()
                        .map(|entry| entry.probe.clone())
                        .collect::<Vec<_>>();
                    (pool.config.version, probes)
                });
                let Some((version, probes)) = snapshot else {
                    break;
                };
                if probes.is_empty() {
                    break;
                }
                let next = Instant::now() + PROBE_INTERVAL;
                // Buffered retains the original order even if the last probe
                // finishes first. Never open 1024 sockets in one burst.
                let round = stream::iter(probes)
                    .map(probe)
                    .buffered(MAX_CONCURRENT_PROBES)
                    .collect::<Vec<ProbeOutcome>>();
                tokio::select! {
                    biased;
                    _ = self.reconfigured.notified() => continue,
                    results = round => self.apply_results(version, results, Instant::now()),
                }
                tokio::select! {
                    _ = self.reconfigured.notified() => continue,
                    _ = sleep_until(next) => {}
                }
            }
        }
    }
}

// Start one connection per address family before trying other addresses.
fn probe_targets(targets: impl Iterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut targets: Vec<_> = targets.collect();
    if let Some(first) = targets.first() {
        if let Some(other) = targets.iter().position(|addr| addr.is_ipv4() != first.is_ipv4()) {
            targets.swap(1, other);
        }
    }
    targets
}

async fn probe(address: String) -> ProbeOutcome {
    // Bound DNS and the connects to every address family together.
    let mut refused = false;
    let completed = timeout(PROBE_INTERVAL, async {
        let Ok(targets) = lookup_host(address).await else {
            return ProbeOutcome::ResolveFailed;
        };
        let mut result = ProbeOutcome::ResolveFailed;
        let mut attempts = stream::iter(probe_targets(targets))
            .map(TcpStream::connect)
            .buffer_unordered(2);
        while let Some(connected) = attempts.next().await {
            match connected {
                Ok(_) => return ProbeOutcome::Reachable,
                Err(e) if e.kind() == ErrorKind::ConnectionRefused => refused = true,
                Err(_) => result = ProbeOutcome::NetworkUnavailable,
            }
        }
        if refused { ProbeOutcome::Refused } else { result }
    }).await;
    match completed {
        Ok(result) => result,
        Err(_) if refused => ProbeOutcome::Refused,
        Err(_) => ProbeOutcome::Timeout,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    impl RelayPool {
        pub(crate) fn apply_probe(&self, version: u64, reachable: Vec<bool>) {
            self.apply_results(version, reachable.into_iter().map(|ok| {
                if ok { ProbeOutcome::Reachable } else { ProbeOutcome::Refused }
            }).collect(), Instant::now());
        }
    }

    fn config(version: u64, count: usize) -> PoolConfig {
        let nodes = (1..=count).map(|index| Node {
            uid: Uuid::from_u128(index as u128).to_string(),
            host: format!("relay{index}.example"),
            port: 21117,
            native_enabled: true,
            native_ws_enabled: false,
            group: "default".into(),
            probe_host: None,
            probe_port: None,
        }).collect();
        PoolConfig { schema: 1, version, nodes, web_node_uid: None }
    }

    fn runtime(config: &PoolConfig, weights: &[u8]) -> serde_json::Value {
        let nodes: Vec<_> = config.nodes.iter().zip(weights).map(|(node, weight)| {
            serde_json::json!({
                "uid": node.uid,
                "weight": weight,
                "load_band": if *weight == 100 { "normal" } else { "high" },
            })
        }).collect();
        serde_json::json!({
            "schema": 1, "pool_version": config.version,
            "ttl_seconds": 30, "web_blocked": false, "nodes": nodes,
        })
    }

    #[test]
    fn comparing_replies_requires_two_valid_matching_endpoints() {
        assert!(same_endpoint("a.example:21117", "A.EXAMPLE."));
        assert!(same_endpoint("[2001:db8::1]:21117", "[2001:0db8::1]"));
        assert!(!same_endpoint("a.example:21118", "a.example"));
        assert!(!same_endpoint("a.example", "b.example"));
        assert!(!same_endpoint("", ""));
        assert!(!same_endpoint("a.example:0", "a.example:0"));
    }

    #[test]
    fn dual_stack_probes_start_one_attempt_per_family() {
        let targets: Vec<SocketAddr> = ["[2001:db8::1]:1", "[2001:db8::2]:1", "192.0.2.1:1"]
            .iter().map(|addr| addr.parse().unwrap()).collect();
        let ordered = probe_targets(targets.into_iter());
        assert!(ordered[0].is_ipv6() && ordered[1].is_ipv4());
        assert_eq!(ordered.len(), 3);
        assert!(probe_targets(std::iter::empty()).is_empty());
        assert_eq!(probe_targets(ordered.into_iter().take(1)).len(), 1);
    }

    #[test]
    fn installed_pool_and_runtime_compare_canonical_ids() {
        let pool = RelayPool::default();
        let mut cfg = config(2, 1);
        let uid = "ab000000-0000-4000-a000-000000000001";
        cfg.nodes[0].uid = uid.to_ascii_uppercase();
        cfg.web_node_uid = Some(uid.to_ascii_uppercase());
        pool.install(&cfg).unwrap();
        pool.apply_probe(2, vec![true]);
        pool.install_runtime(runtime(&cfg, &[100])).unwrap();
        let saved = pool.config().unwrap();
        assert_eq!(saved.nodes[0].uid, uid);
        assert_eq!(saved.web_node_uid.as_deref(), Some(uid));
        assert_eq!(pool.uid(Route::Native, "RELAY1.EXAMPLE.").as_deref(), Some(uid));
        pool.install(&saved).unwrap();
        assert!(pool.runtime_valid());
    }

    #[test]
    fn routing_hints_are_strictly_bounded_and_advisory() {
        let uid = Uuid::from_u128(1).to_string();
        let valid = serde_json::json!({"schema":1,"pool_version":1,"samples":[[uid,17,true,1]]});
        assert!(Report::for_peer(valid.to_string().as_bytes()).is_some());
        for data in [
            serde_json::json!({"schema":2}),
            serde_json::json!({"schema":1,"samples":[[uid,15,true,300000]]}),
            serde_json::json!({"schema":1,"samples":[[uid,1501,true,0]]}),
            serde_json::json!({"schema":1,"samples":[[uid,1,true,0],[uid,2,true,1]]}),
            serde_json::json!({"schema":1,"samples":vec![(uid.clone(),1,true,0);17]}),
            serde_json::json!({"schema":1,"candidates":["any.example"]}),
            serde_json::json!({"schema":1,"excluded_relays":vec![uid.clone();3]}),
            serde_json::json!({"schema":1,"manual":"0.0.0.0:21117"}),
            serde_json::json!({"schema":1,"manual":"[::]:21117"}),
            serde_json::json!({"schema":1,"manual":"[2001:db8::1]:0"}),
        ] {
            assert!(Report::parse(data.to_string().as_bytes()).is_none());
        }
        assert!(Report::parse(&[b' ';3073]).is_none());
        let retry = serde_json::json!({"schema":1,"excluded_relays":[uid]});
        assert!(Report::for_peer(retry.to_string().as_bytes()).is_none());
    }

    #[test]
    fn choose_joint_then_single_and_forget_stale_measurements() {
        let pool = RelayPool::default();
        let cfg = config(31, 2);
        pool.install(&cfg).unwrap();
        pool.apply_probe(31, vec![true, true]);
        let uid = |i: usize| cfg.nodes[i].uid.clone();
        let report = |x, y| Report::parse(serde_json::json!({
            "schema":1,"pool_version":31,"samples":[[uid(0),x,true,0],[uid(1),y,true,0]]
        }).to_string().as_bytes()).unwrap();
        let a = report(5, 30);
        let mut b = report(100, 20);
        let pick = |a: &Report, b: &Report| pool.select(Route::Native, Some(a), Some(b)).unwrap();
        assert_eq!(pick(&a, &b), "relay2.example:21117");
        b.received -= Duration::from_secs(301);
        assert_eq!(pick(&a, &b), "relay1.example:21117");
        let mut b = report(100, 20);
        b.hints.pool_version = 30;
        assert_eq!(pick(&a, &b), "relay1.example:21117");
        b.hints.pool_version = 31;
        b.hints.samples[1].2 = false;
        assert_eq!(pick(&a, &b), "relay1.example:21117");
        b.hints.samples[0].2 = false;
        assert_eq!(pick(&a, &b), "");
        b.hints.samples[0].3 = 40_000;
        assert_eq!(pick(&a, &b), "relay1.example:21117");
        let mut rt = runtime(&cfg, &[5, 100]);
        rt["nodes"][0]["load_band"] = "saturated".into();
        pool.install_runtime(rt).unwrap();
        assert_eq!(pick(&a, &a), "relay2.example:21117");
        pool.clear_runtime();
        assert_eq!(pick(&a, &a), "relay1.example:21117");
        // One missed probe must not undo the 3.2 debounce.
        pool.apply_probe(31, vec![false, true]);
        assert_eq!(pick(&a, &a), "relay1.example:21117");
        pool.apply_probe(31, vec![false, true]);
        assert_eq!(pick(&a, &a), "relay2.example:21117");
    }

    #[test]
    fn browser_mapping_is_an_intersection_and_manual_choices_stay_in_pool() {
        let pool = RelayPool::default();
        let mut cfg = config(8, 2);
        let one = &cfg.nodes[0].uid;
        let two = &cfg.nodes[1].uid;
        cfg.web_node_uid = Some(one.clone());
        pool.install(&cfg).unwrap();
        pool.apply_probe(8, vec![true, true]);
        let mut rt = runtime(&cfg, &[100, 100]);
        rt["nodes"][0]["web_ready"] = false.into();
        rt["nodes"][1]["web_ready"] = true.into();
        rt["web_blocked"] = true.into();
        pool.install_runtime(rt).unwrap();
        let browser = Route::Browser { peer_ws: false };
        let map = Route::Mapped { peer_ws: false };
        let mut report = Report::parse(serde_json::json!({
            "schema":1, "pool_version":8, "candidates":[one,two]
        }).to_string().as_bytes()).unwrap();
        assert_eq!(pool.choose(browser).unwrap(), "");
        assert_eq!(pool.select(map, Some(&report), None).unwrap(), "relay2.example:21117");
        assert_eq!(pool.select(Route::Mapped { peer_ws: true }, Some(&report), None).unwrap(), "");
        report.hints.excluded_relays.push(two.clone());
        assert_eq!(pool.select(map, Some(&report), None).unwrap(), "");
        assert_eq!(pool.select(Route::Native, Some(&report), None).unwrap(), "relay1.example:21117");
        let pin = Report::parse(br#"{"schema":1,"manual":"RELAY2.example"}"#).unwrap();
        assert_eq!(pool.select(Route::Native, Some(&pin), None).unwrap(), "relay2.example:21117");
        let other = Report::parse(br#"{"schema":1,"manual":"unrelated.example"}"#).unwrap();
        assert_eq!(pool.select(Route::Native, Some(&other), None).unwrap(), "");
    }

    #[test]
    fn reject_bad_runtime_without_changing_pool_or_probe_results() {
        let pool = RelayPool::default();
        let config = config(2, 2);
        let valid = runtime(&config, &[100, 5]);
        assert!(pool.install_runtime(valid.clone()).is_err());
        pool.install(&config).unwrap();
        pool.apply_probe(2, vec![true; 2]);
        let mut swapped = valid.clone();
        swapped["nodes"].as_array_mut().unwrap().swap(0, 1);
        let mut bad_band = valid.clone();
        bad_band["nodes"][0]["load_band"] = "unrecognized".into();
        let mut wrong_version = valid.clone();
        wrong_version["pool_version"] = 1.into();
        let mut wrong_schema = valid.clone();
        wrong_schema["schema"] = 2.into();
        let mut too_long = valid.clone();
        too_long["ttl_seconds"] = (MAX_RUNTIME_SECONDS + 1).into();
        let mut zero_ttl = valid.clone();
        zero_ttl["ttl_seconds"] = 0.into();
        for rejected in [
            serde_json::Value::Null, wrong_version, wrong_schema, swapped, bad_band,
            too_long, zero_ttl, runtime(&config, &[100]), runtime(&config, &[0, 1]),
            runtime(&config, &[100, 101]),
        ] {
            pool.install_runtime(valid.clone()).unwrap();
            assert!(pool.runtime_valid());
            assert!(pool.install_runtime(rejected).is_err());
            assert!(!pool.runtime_valid());
            assert!(!pool.renew_runtime());
            assert_eq!(pool.status(), Some((2, "11".into())));
            assert_eq!(pool.config().as_ref(), Some(&config));
        }
    }

    #[test]
    fn expired_runtime_cannot_be_renewed_and_web_block_only_applies_to_browser() {
        let pool = RelayPool::default();
        let mut published = config(2, 2);
        published.web_node_uid = Some(published.nodes[0].uid.clone());
        published.nodes[0].native_ws_enabled = true;
        pool.install(&published).unwrap();
        pool.apply_probe(2, vec![true; 2]);
        assert!(!pool.renew_runtime());
        let mut policy = runtime(&published, &[100, 5]);
        policy["web_blocked"] = true.into();
        pool.install_runtime(policy.clone()).unwrap();
        assert!(pool.renew_runtime());
        let web = Route::Browser { peer_ws: true };
        assert_eq!(pool.choose(web).unwrap(), "");
        assert!(!pool.allows(web, "relay1.example"));
        assert!(pool.allows(Route::NativeWs, "relay1.example"));
        assert!(pool.allows(Route::Native, "relay2.example"));
        assert_eq!(pool.choose(Route::Native).unwrap(), "relay1.example:21117");
        pool.lock().as_mut().unwrap().runtime.as_mut().unwrap().expires = Instant::now();
        assert!(!pool.runtime_valid());
        assert!(!pool.renew_runtime());
        assert_eq!(pool.choose(web).unwrap(), "relay1.example:21117");
        assert_eq!(pool.choose(Route::Native).unwrap(), "relay2.example:21117");
        pool.install_runtime(policy).unwrap();
        pool.install(&published).unwrap();
        assert!(pool.runtime_valid());
        pool.install(&config(3, 0)).unwrap();
        assert!(!pool.renew_runtime());
        assert_eq!(pool.choose(Route::Native).unwrap(), "");
        pool.install_runtime(runtime(&config(3, 0), &[])).unwrap();
        assert!(pool.renew_runtime());
        pool.clear_runtime();
        assert!(!pool.renew_runtime());
    }

    #[test]
    fn smooth_weighting_preserves_independent_transport_rotation_and_health() {
        let pool = RelayPool::default();
        let mut published = config(1, 3);
        for node in &mut published.nodes {
            node.native_ws_enabled = true;
        }
        pool.install(&published).unwrap();
        pool.apply_probe(1, vec![true, true, false]);
        let tcp = Route::Native;
        let ws = Route::NativeWs;
        let a = "relay1.example:21117";
        let b = "relay2.example:21117";
        for index in 0..11 {
            // Repeated HTTP 200s must not erase accumulated credits.
            pool.install_runtime(runtime(&published, &[100, 10, 100])).unwrap();
            let expected = if index == 5 { b } else { a };
            assert_eq!(pool.choose(tcp).unwrap(), expected);
            assert_eq!(pool.choose(ws).unwrap(), expected);
        }
        assert!(!pool.lock().as_ref().unwrap().first_round);
        assert_eq!(pool.status(), Some((1, "110".into())));
        pool.install_runtime(runtime(&published, &[5, 5, 100])).unwrap();
        assert_eq!(pool.choose(tcp).unwrap(), b);
        assert_eq!(pool.choose(tcp).unwrap(), a);
        assert_eq!(pool.choose(ws).unwrap(), b);
        pool.install_runtime(runtime(&published, &[5, 100, 100])).unwrap();
        assert_eq!(pool.choose(tcp).unwrap(), b);
        assert!(pool.allows(tcp, a));
        assert!(!pool.allows(tcp, "relay3.example"));
    }

    #[test]
    fn prior_refusal_does_not_turn_into_a_joint_probe_outage() {
        use ProbeOutcome::*;
        let pool = RelayPool::default();
        pool.install(&config(1, 2)).unwrap();
        let now = Instant::now();
        assert_eq!(pool.probe_report(), Some((1, "??".into(), false)));
        pool.apply_results(1, vec![Reachable; 2], now);
        pool.apply_results(1, vec![Refused, Timeout], now);
        pool.apply_results(1, vec![Timeout; 2], now);
        assert_eq!(pool.probe_report(), Some((1, "00".into(), false)));
        pool.apply_results(1, vec![Reachable; 2], now);
        for _ in 0..2 {
            pool.apply_results(1, vec![Timeout; 2], now);
        }
        assert_eq!(pool.probe_report(), Some((1, "??".into(), true)));
    }

    #[test]
    fn correlated_uncertainty_grants_bounded_grace_only_to_prior_active_nodes() {
        use ProbeOutcome::*;
        let pool = RelayPool::default();
        pool.install(&config(1, 5)).unwrap();
        pool.apply_probe(1, vec![true, true, true, true, false]);
        let loss = vec![Timeout, ResolveFailed, NetworkUnavailable, Refused, Timeout];
        let now = Instant::now();
        pool.apply_results(1, loss.clone(), now);
        assert_eq!(pool.status(), Some((1, "11110".into())));
        pool.apply_results(1, loss.clone(), now);
        assert_eq!(pool.status(), Some((1, "???00".into())));
        assert_eq!(pool.active().unwrap().len(), 3);
        assert!(pool.allows(Route::Native, "relay1.example"));
        pool.apply_results(1, loss.clone(), now + PROBE_INTERVAL);
        pool.apply_results(1, loss, now + PROBE_GRACE);
        assert_eq!(pool.status(), Some((1, "00000".into())));
        assert_eq!(pool.choose(Route::Native).unwrap(), "");
        pool.apply_results(1, vec![Reachable; 5], now + PROBE_GRACE);
        assert_eq!(pool.status(), Some((1, "11111".into())));
    }

    #[test]
    fn healthy_alternative_refusal_or_admin_removal_preempts_grace() {
        use ProbeOutcome::*;
        let pool = RelayPool::default();
        pool.install(&config(1, 3)).unwrap();
        let now = Instant::now();
        pool.apply_results(1, vec![Reachable; 3], now);
        for _ in 0..2 {
            pool.apply_results(1, vec![Timeout, Timeout, Reachable], now);
        }
        assert_eq!(pool.status(), Some((1, "001".into())));
        pool.apply_results(1, vec![Reachable; 3], now);
        for _ in 0..2 {
            pool.apply_results(1, vec![Timeout; 3], now);
        }
        assert_eq!(pool.status(), Some((1, "???".into())));
        pool.apply_results(1, vec![Timeout, Refused, Timeout], now);
        assert_eq!(pool.status(), Some((1, "?0?".into())));
        pool.install(&config(2, 0)).unwrap();
        pool.apply_results(1, vec![Reachable; 3], now);
        assert_eq!(pool.choose(Route::Native).unwrap(), "");
    }

    #[test]
    fn only_absence_uses_legacy_routing() {
        let pool = RelayPool::default();
        assert_eq!(pool.choose(Route::Native), None);
        assert!(pool.allows(Route::Native, "legacy"));
        pool.install(&config(1, 0)).unwrap();
        assert_eq!(pool.status(), Some((1, String::new())));
        assert_eq!(pool.choose(Route::Native), Some(String::new()));
        assert!(!pool.allows(Route::Native, "legacy"));
        assert!(!pool.allows(Route::Native, "id.example:21117"));
    }

    #[test]
    fn keep_publication_order_across_transport_filters() {
        let pool = RelayPool::default();
        let mut published = config(9, 4);
        published.nodes[0].native_enabled = false;
        published.web_node_uid = Some(published.nodes[0].uid.clone());
        published.nodes[2].native_ws_enabled = true;
        published.nodes[2].port = 32117;
        pool.install(&published).unwrap();
        assert_eq!(pool.status(), Some((9, "????".into())));
        assert_eq!(pool.choose(Route::Native), Some(String::new()));
        pool.apply_probe(9, vec![true, true, true, false]);
        assert_eq!(pool.status(), Some((9, "1110".into())));

        let web = Route::Browser { peer_ws: false };
        assert_eq!(pool.choose(web).unwrap(), "relay1.example:21117");
        assert!(!pool.allows(web, "relay2.example"));
        assert!(!pool.allows(Route::Native, "relay1.example"));
        assert!(!pool.allows(Route::NativeWs, "relay2.example"));
        assert!(pool.allows(Route::Native, "RELAY2.EXAMPLE"));
        assert_eq!(pool.choose(Route::Native).unwrap(), "relay2.example:21117");
        assert_eq!(pool.choose(Route::NativeWs).unwrap(), "relay3.example:32117");
        assert_eq!(pool.choose(Route::Native).unwrap(), "relay3.example:32117");
        assert_eq!(pool.choose(Route::Native).unwrap(), "relay2.example:21117");
        assert!(!pool.allows(Route::Native, "relay3.example"));
        assert!(!pool.allows(Route::Native, "relay4.example"));
        assert_eq!(pool.choose(Route::Browser { peer_ws: true }).unwrap(), "");
        for _ in 0..2 {
            pool.apply_probe(9, vec![false, true, true, true]);
        }
        assert_eq!(pool.choose(web).unwrap(), "");
    }

    #[test]
    fn two_misses_evict_only_after_a_success_and_one_success_recovers() {
        let pool = RelayPool::default();
        pool.install(&config(1, 1)).unwrap();
        for (success, expected) in [
            (false, "0"), (true, "1"), (false, "1"), (true, "1"),
            (false, "1"), (false, "0"), (false, "0"), (true, "1"),
        ] {
            pool.apply_probe(1, vec![success]);
            assert_eq!(pool.status(), Some((1, expected.into())));
            assert_eq!(pool.allows(Route::Native, "relay1.example"), expected == "1");
        }
    }

    #[test]
    fn new_generation_retains_only_unchanged_nodes_and_rejects_late_results() {
        let pool = RelayPool::default();
        let mut published = config(1, 4);
        pool.install(&published).unwrap();
        pool.apply_probe(1, vec![true; 4]);
        published.version = 2;
        published.nodes.remove(0);
        published.nodes[0].probe_port = Some(32117);
        published.nodes[1].host = "other.example".into();
        published.nodes[2].group = "new group".into();
        pool.install(&published).unwrap();
        assert_eq!(pool.status(), Some((2, "??1".into())));
        assert!(!pool.allows(Route::Native, "relay1.example"));
        assert!(!pool.allows(Route::Native, "relay2.example"));
        assert!(!pool.allows(Route::Native, "other.example"));
        pool.install(&config(3, 4)).unwrap();
        pool.apply_probe(1, vec![true; 4]);
        assert_eq!(pool.status(), Some((3, "???1".into())));
        pool.apply_probe(3, vec![true; 4]);
        assert_eq!(pool.status(), Some((3, "1111".into())));
        pool.install(&config(3, 4)).unwrap();
        assert_eq!(pool.status(), Some((3, "1111".into())));
    }

    #[test]
    fn invalid_pools_do_not_displace_the_installed_generation() {
        let pool = RelayPool::default();
        pool.install(&config(4, 1)).unwrap();
        assert!(pool.install(&config(4, 0)).is_err());
        assert!(pool.install(&config(3, 2)).is_err());
        assert!(pool.install(&config(5, MAX_NODES + 1)).is_err());
        assert!(config(0, 1).validate().is_err());
        let mut bad = config(5, 2);
        bad.nodes[1].uid = bad.nodes[0].uid.clone();
        assert!(pool.install(&bad).is_err());
        let mut bad = config(5, 2);
        bad.nodes[1].host = "Relay1.example.".into();
        assert!(pool.install(&bad).is_err());
        let mut bad = config(5, 1);
        bad.nodes[0].probe_host = Some("https://example.org/x".into());
        assert!(pool.install(&bad).is_err());
        bad.nodes[0].probe_host = None;
        bad.nodes[0].port = 0;
        assert!(pool.install(&bad).is_err());
        assert_eq!(pool.status(), Some((4, "?".into())));
        assert_eq!(client_endpoint("[::1]:32117"), Some("[::1]:32117".into()));
        assert_eq!(client_endpoint("2001:db8::1"), Some("[2001:db8::1]:21117".into()));
    }

    #[tokio::test]
    async fn first_round_and_changes_notify_even_when_the_policy_task_is_busy() {
        let pool = RelayPool::default();
        pool.install(&config(1, 1)).unwrap();
        pool.apply_probe(1, vec![false]);
        timeout(Duration::from_secs(1), pool.changed()).await.unwrap();
        pool.apply_probe(1, vec![true]);
        timeout(Duration::from_secs(1), pool.changed()).await.unwrap();
        pool.apply_probe(1, vec![false]);
        assert!(timeout(Duration::from_millis(5), pool.changed()).await.is_err());
        pool.apply_probe(1, vec![false]);
        timeout(Duration::from_secs(1), pool.changed()).await.unwrap();
        pool.install(&config(2, 0)).unwrap();
        timeout(Duration::from_secs(1), pool.changed()).await.unwrap();
    }

    #[tokio::test]
    async fn one_node_is_probed_on_its_private_address_but_only_public_address_is_eligible() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let private = listener.local_addr().unwrap();
        let pool = RelayPool::default();
        let mut published = config(1, 1);
        published.nodes[0].probe_host = Some(private.ip().to_string());
        published.nodes[0].probe_port = Some(private.port());
        pool.install(&published).unwrap();
        tokio::select! {
            _ = pool.monitor() => panic!("probe monitor exited"),
            result = timeout(Duration::from_secs(5), pool.changed()) => result.unwrap(),
        }
        assert_eq!(pool.status(), Some((1, "1".into())));
        assert!(!pool.allows(Route::Native, &private.to_string()));
        assert_eq!(pool.choose(Route::Native).unwrap(), "relay1.example:21117");
    }
}
