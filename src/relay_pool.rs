//! The console's ordered relay pool. An absent pool leaves legacy routing in
//! control. An installed pool, including an empty one, is authoritative.
use crate::common::relay_endpoint;
use hbb_common::{
    config::RELAY_PORT,
    futures::{stream, StreamExt},
    tokio::{
        self,
        net::TcpStream,
        sync::Notify,
        time::{sleep_until, timeout, Duration, Instant},
    },
};
use serde_derive::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{Arc, Mutex, MutexGuard},
};
use uuid::Uuid;

const MAX_NODES: usize = 1024;
const PROBE_INTERVAL: Duration = Duration::from_secs(3);
const MAX_CONCURRENT_PROBES: usize = 128;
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

// Hand-configured clients can omit 21117. Match the exact advertised
// endpoint, never a private probe override or a different port on that host.
fn client_endpoint(value: &str) -> Option<String> {
    if value.len() > 260 {
        return None;
    }
    if let Ok(addr) = value.parse::<SocketAddr>() {
        return Some(addr.to_string());
    }
    if let Some((host, port)) = value.split_once(':') {
        if !host.starts_with('[') && !port.contains(':') {
            return relay_endpoint(host, port.parse().ok()?);
        }
    }
    relay_endpoint(value, RELAY_PORT as u16)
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
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum Health {
    #[default]
    Pending,
    Down,
    Up,
    MissedOnce,
}

impl Health {
    fn update(&mut self, reachable: bool) {
        *self = match (*self, reachable) {
            (_, true) => Self::Up,
            (Self::Up, false) => Self::MissedOnce,
            (_, false) => Self::Down,
        };
    }

    fn active(self) -> bool {
        matches!(self, Self::Up | Self::MissedOnce)
    }

    fn bit(self) -> char {
        match self {
            Self::Pending => '?',
            Self::Down => '0',
            Self::Up | Self::MissedOnce => '1',
        }
    }
}

struct Entry {
    address: String,
    probe: String,
    health: Health,
}

struct Installed {
    config: PoolConfig,
    // One entry per node, in Web's publication order, even for web-only nodes.
    entries: Vec<Entry>,
    native_next: usize,
    ws_next: usize,
    first_round: bool,
}

impl Installed {
    fn eligible(&self, index: usize, route: Route) -> bool {
        if !self.entries[index].health.active() {
            return false;
        }
        let node = &self.config.nodes[index];
        match route {
            Route::Native => node.native_enabled,
            Route::NativeWs => node.native_enabled && node.native_ws_enabled,
            Route::Browser { peer_ws } => {
                self.config.web_node_uid.as_ref()
                    .is_some_and(|uid| uid.eq_ignore_ascii_case(&node.uid))
                    && (!peer_ws || node.native_ws_enabled)
            }
        }
    }

    fn choose(&mut self, route: Route) -> String {
        let start = match route {
            Route::Native => self.native_next,
            Route::NativeWs => self.ws_next,
            Route::Browser { .. } => 0,
        };
        for offset in 0..self.entries.len() {
            let index = (start + offset) % self.entries.len();
            if self.eligible(index, route) {
                match route {
                    Route::Native => self.native_next = index + 1,
                    Route::NativeWs => self.ws_next = index + 1,
                    Route::Browser { .. } => {}
                }
                return self.entries[index].address.clone();
            }
        }
        String::new()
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

    pub(crate) fn managed(&self) -> bool {
        self.lock().is_some()
    }

    pub(crate) fn install(&self, config: &PoolConfig) -> Result<(), String> {
        config.validate()?;
        let mut state = self.lock();
        let mut previous = HashMap::new();
        if let Some(old) = state.as_ref() {
            if &old.config == config {
                return Ok(());
            }
            if config.version <= old.config.version {
                return Err("stale or conflicting relay pool version".to_owned());
            }
            for (node, entry) in old.config.nodes.iter().zip(&old.entries) {
                previous.insert(node.uid.to_ascii_lowercase(), entry);
            }
        }
        let mut entries = Vec::with_capacity(config.nodes.len());
        for node in &config.nodes {
            let address = node.address()?;
            let probe = node.probe_address()?;
            let health = previous.get(&node.uid.to_ascii_lowercase())
                .filter(|old| old.address == address && old.probe == probe)
                .map(|old| old.health)
                .unwrap_or_default();
            entries.push(Entry { address, probe, health });
        }
        *state = Some(Installed {
            config: config.clone(),
            entries,
            native_next: 0,
            ws_next: 0,
            first_round: true,
        });
        drop(state);
        self.reconfigured.notify_one();
        if config.nodes.is_empty() {
            self.report.notify_one();
        }
        Ok(())
    }

    /// Only None permits calling the legacy selector. Some("") is a managed
    /// pool with no candidate satisfying both ends of this particular route.
    pub(crate) fn choose(&self, route: Route) -> Option<String> {
        self.lock().as_mut().map(|pool| pool.choose(route))
    }

    pub(crate) fn allows(&self, route: Route, address: &str) -> bool {
        let state = self.lock();
        let Some(pool) = state.as_ref() else {
            return true;
        };
        let Some(address) = client_endpoint(address) else {
            return false;
        };
        pool.entries.iter().enumerate().any(|(i, entry)| {
            entry.address == address && pool.eligible(i, route)
        })
    }

    pub(crate) fn active(&self) -> Option<Vec<String>> {
        self.lock().as_ref().map(|pool| {
            pool.entries.iter()
                .filter(|entry| entry.health.active())
                .map(|entry| entry.address.clone())
                .collect()
        })
    }

    pub(crate) fn status(&self) -> Option<(u64, String)> {
        self.lock().as_ref().map(|pool| {
            let bits = pool.entries.iter().map(|entry| entry.health.bit()).collect();
            (pool.config.version, bits)
        })
    }

    pub(crate) async fn changed(&self) {
        self.report.notified().await;
    }

    fn apply_probe(&self, version: u64, reachable: Vec<bool>) {
        let mut state = self.lock();
        let Some(pool) = state.as_mut() else {
            return;
        };
        if pool.config.version != version || pool.entries.len() != reachable.len() {
            return;
        }
        let mut changed = pool.first_round;
        pool.first_round = false;
        for (entry, ok) in pool.entries.iter_mut().zip(reachable) {
            let old = entry.health.bit();
            entry.health.update(ok);
            changed |= entry.health.bit() != old;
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
                    .collect::<Vec<bool>>();
                tokio::select! {
                    biased;
                    _ = self.reconfigured.notified() => continue,
                    results = round => self.apply_probe(version, results),
                }
                tokio::select! {
                    _ = self.reconfigured.notified() => continue,
                    _ = sleep_until(next) => {}
                }
            }
        }
    }
}

async fn probe(address: String) -> bool {
    // Bound DNS and the connects to every address family together.
    matches!(
        timeout(PROBE_INTERVAL, TcpStream::connect(address)).await,
        Ok(Ok(_))
    )
}

#[cfg(test)]
mod tests {
    use super::*;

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
