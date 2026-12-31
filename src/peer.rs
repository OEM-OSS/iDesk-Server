// Modified by the CortenDesk Server project on 2026-11-03: registration over a
// persistent TCP or WebSocket stream (`Peer::stream`), based on PR #1 by
// vk2amv. Modified on 2026-11-04: `MAX_PEER_ID_LEN`; `PeerMap::release`;
// pruning of idle peers and expired per-IP entries (`PeerMap::prune`). See
// CHANGES.md. This file is part of a modified version of rustdesk-server,
// distributed under the AGPL-3.0 like the original.

use crate::common::*;
use crate::database;
use crate::stream_connection::Registration;
use hbb_common::{
    bytes::Bytes,
    log,
    rendezvous_proto::*,
    tokio::sync::{Mutex, RwLock},
    ResultType,
};
use serde_derive::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{atomic::{AtomicU64, Ordering}, Arc},
    time::Instant,
};

pub(crate) type IpBlockMap = HashMap<String, ((u32, Instant), (HashSet<String>, Instant))>;
type UserStatusMap = HashMap<Vec<u8>, Arc<(Option<Vec<u8>>, bool)>>;
pub(crate) type IpChangesMap = HashMap<String, (Instant, HashMap<String, i32>)>;
lazy_static::lazy_static! {
    pub(crate) static ref IP_BLOCKER: Mutex<IpBlockMap> = Default::default();
    pub(crate) static ref USER_STATUS: RwLock<UserStatusMap> = Default::default();
    pub(crate) static ref IP_CHANGES: Mutex<IpChangesMap> = Default::default();
}
pub const IP_CHANGE_DUR: u64 = 180;
pub const IP_CHANGE_DUR_X2: u64 = IP_CHANGE_DUR * 2;
pub const DAY_SECONDS: u64 = 3600 * 24;
pub const IP_BLOCK_DUR: u64 = 60;
/// A cached peer idle this long is dropped from memory; the database keeps it
/// and `PeerMap::get` loads it again (issue #10). Idle: no stream
/// registration, no UDP registration or `RegisterPk` for that long, and held
/// by nobody else. Far longer than UDP presence (30 seconds) and the access
/// policy's address match, which keeps its own record (`policy::SEEN`).
pub const PEER_IDLE_SECS: u64 = 600;
/// Most client IPs tracked for the per-IP registration limits. Past it, after
/// dropping expired entries, a new IP registers untracked rather than being
/// refused: refusing would let a flood of spoofed UDP sources lock everyone
/// new out for a day.
pub const MAX_IP_BLOCKER_ENTRIES: usize = 1_000_000;
/// Most addresses kept per ID for the `ip-changes` admin command.
pub const MAX_IP_CHANGES_PER_ID: usize = 128;
/// Longest peer ID accepted, in bytes. Every peer entry and punch request
/// record keeps its own copy, and a real ID is far shorter.
pub const MAX_PEER_ID_LEN: usize = 253;

/// Only report the category, never the identifier, even at trace level.
pub(crate) fn peer_id_for_log(id: &str) -> &'static str {
    if id.len() > MAX_PEER_ID_LEN {
        "<oversized>"
    } else if id.chars().any(|c| c.is_control() || matches!(c, '\u{2028}' | '\u{2029}')) {
        "<invalid>"
    } else {
        "<redacted>"
    }
}

#[derive(Debug, Default, Serialize, Deserialize, Clone)]
pub(crate) struct PeerInfo {
    #[serde(default)]
    pub(crate) ip: String,
}

pub(crate) struct Peer {
    pub(crate) stream: Option<Registration>,
    pub(crate) udp_grant: crate::policy::device::Grant,
    // Only the last report for this registered endpoint, never persisted.
    pub(crate) relay_report: Option<Arc<crate::relay_pool::Report>>,
    pub(crate) socket_addr: SocketAddr,
    pub(crate) last_reg_time: Instant,
    pub(crate) guid: Vec<u8>,
    pub(crate) uuid: Bytes,
    pub(crate) pk: Bytes,
    // pub(crate) user: Option<Vec<u8>>,
    pub(crate) info: PeerInfo,
    // pub(crate) disabled: bool,
    pub(crate) reg_pk: (u32, Instant), // how often register_pk
}

impl Default for Peer {
    fn default() -> Self {
        Self {
            stream: None,
            udp_grant: Default::default(),
            relay_report: None,
            socket_addr: "0.0.0.0:0".parse().unwrap(),
            last_reg_time: get_expired_time(),
            guid: Vec::new(),
            uuid: Bytes::new(),
            pk: Bytes::new(),
            info: Default::default(),
            // user: None,
            // disabled: false,
            reg_pk: (0, get_expired_time()),
        }
    }
}

impl Peer {
    pub(crate) fn udp_online(&self) -> bool {
        self.socket_addr.port() != 0 && self.last_reg_time.elapsed().as_secs() < 30
    }

    pub(crate) fn route(&self, id: &str) -> Option<(SocketAddr, Option<&Registration>)> {
        if let Some(stream) = self.stream.as_ref().filter(|s| s.alive() && s.grant.current(id)) {
            return Some((stream.connection.addr, Some(stream)));
        }
        if self.udp_online() && self.udp_grant.current(id) {
            return Some((self.socket_addr, None));
        }
        None
    }

    pub(crate) fn endpoint(&self, id: &str) -> Option<(SocketAddr, bool)> {
        self.route(id).map(|(addr, stream)| (addr, stream.is_some_and(|s| s.connection.ws)))
    }
}

pub(crate) type LockPeer = Arc<RwLock<Peer>>;

#[derive(Clone)]
pub(crate) struct PeerMap {
    map: Arc<RwLock<HashMap<String, LockPeer>>>,
    release_epoch: Arc<AtomicU64>,
    pub(crate) db: database::Database,
}

#[cfg(any(test, all(windows, not(debug_assertions))))]
fn windows_database(directory: &std::path::Path, legacy: &std::path::Path) -> ResultType<String> {
    if legacy.try_exists()? {
        hbb_common::bail!(
            "Previous Windows peer database found. Set DB_URL explicitly to keep the original database or select a verified offline copy."
        );
    }
    let db = directory.join("db_v2.sqlite3");
    let db = db.to_str().ok_or_else(|| hbb_common::anyhow::anyhow!("Invalid database path"))?;
    std::fs::create_dir_all(directory)?;
    Ok(db.to_owned())
}

pub(crate) fn database_url() -> ResultType<String> {
    if let Some(db) = get_arg_opt("DB_URL") {
        return Ok(db);
    }
    #[cfg(all(windows, not(debug_assertions)))]
    {
        let project = hbb_common::directories_next::ProjectDirs::from("", "", "idesk-server")
            .ok_or_else(|| hbb_common::anyhow::anyhow!("No Windows data directory. Set DB_URL."))?;
        // Only inspect the previous path. icon_path() would create a client directory.
        let legacy = hbb_common::config::Config::path("db_v2.sqlite3");
        windows_database(project.data_local_dir(), &legacy)
    }
    #[cfg(not(all(windows, not(debug_assertions))))]
    Ok(PEER_DATABASE.to_owned())
}

impl PeerMap {
    pub(crate) async fn new(db: &str) -> ResultType<Self> {
        let pm = Self {
            map: Default::default(),
            release_epoch: Default::default(),
            db: database::Database::new(db).await?,
        };
        Ok(pm)
    }

    #[inline]
    pub(crate) async fn update_pk(
        &mut self,
        id: String,
        peer: LockPeer,
        uuid: Bytes,
        pk: Bytes,
        ip: String,
    ) -> register_pk_response::Result {
        // Commit identity to memory only after persistence succeeds. Presence is
        // maintained by the caller separately for UDP and registered streams.
        let guid = peer.read().await.guid.clone();
        let info = PeerInfo { ip };
        let info_str = match serde_json::to_string(&info) {
            Ok(value) => value,
            Err(_) => return register_pk_response::Result::SERVER_ERROR,
        };
        let guid = if guid.is_empty() {
            match self.db.insert_peer(&id, &uuid, &pk, &info_str).await {
                Ok(guid) => guid,
                Err(err) => {
                    // A concurrent writer may have claimed the ID after the
                    // lookup. Drop only our uncommitted placeholder so the
                    // next registration rechecks the persisted identity.
                    let mut map = self.map.write().await;
                    if matches!(map.get(&id), Some(p) if Arc::ptr_eq(p, &peer)) {
                        map.remove(&id);
                    }
                    log::error!("db.insert_peer failed: {}", err);
                    return register_pk_response::Result::SERVER_ERROR;
                }
            }
        } else {
            if let Err(err) = self.db.update_pk(&guid, &id, &pk, &info_str).await {
                log::error!("db.update_pk failed: {}", err);
                return register_pk_response::Result::SERVER_ERROR;
            }
            guid
        };
        let mut peer = peer.write().await;
        peer.guid = guid;
        peer.uuid = uuid;
        peer.pk = pk;
        peer.info = info;
        log::info!("Peer key updated");
        register_pk_response::Result::OK
    }

    #[inline]
    pub(crate) async fn get(&self, id: &str) -> ResultType<Option<LockPeer>> {
        self.lookup_with_epoch(id, || self.release_epoch.load(Ordering::Acquire)).await
    }

    async fn lookup_with_epoch(&self, id: &str, mut read_epoch: impl FnMut() -> u64)
        -> ResultType<Option<LockPeer>>
    {
        // A global epoch can change repeatedly under unrelated releases.
        // Exhaustion is retryable by the caller, never an authoritative miss.
        const MAX_LOOKUPS: usize = 4;
        for _ in 0..MAX_LOOKUPS {
            if let Some(peer) = self.get_in_memory(id).await {
                return Ok(Some(peer));
            }
            let epoch = read_epoch();
            let Some(row) = self.db.get_peer(id).await? else {
                return Ok(None);
            };
            if let Some(peer) = self.cache_lookup(id, row, epoch).await {
                return Ok(Some(peer));
            }
            // A release raced with this read, possibly for a different ID.
            // Retry against the current owner instead of reporting a false miss.
        }
        hbb_common::bail!("Concurrent peer releases interrupted the lookup")
    }

    async fn cache_lookup(&self, id: &str, row: database::Peer, epoch: u64) -> Option<LockPeer> {
        let peer = Peer {
            guid: row.guid,
            uuid: row.uuid.into(),
            pk: row.pk.into(),
            info: serde_json::from_str::<PeerInfo>(&row.info).unwrap_or_default(),
            ..Default::default()
        };
        let mut map = self.map.write().await;
        if self.release_epoch.load(Ordering::Acquire) != epoch {
            return None;
        }
        // Never replace the live connection of a concurrent registration.
        Some(map.entry(id.to_owned()).or_insert_with(|| Arc::new(RwLock::new(peer))).clone())
    }

    /// Called under the ID's registration lock. Only an authoritative miss
    /// can start a new identity. A failed read must remain retryable.
    #[inline]
    pub(crate) async fn get_or(&self, id: &str) -> ResultType<LockPeer> {
        if let Some(p) = self.get(id).await? {
            return Ok(p);
        }
        let mut w = self.map.write().await;
        Ok(w.entry(id.to_owned()).or_default().clone())
    }

    /// Forget `id`, in the database and in memory, and close its stream
    /// registration if it has one, so another machine can register it.
    /// `None` when there was nothing to forget, else whether it was online.
    pub(crate) async fn release(&self, id: &str) -> ResultType<Option<bool>> {
        let deleted = self.db.delete_peer(id).await?;
        let removed = {
            let mut map = self.map.write().await;
            let removed = map.remove(id);
            if deleted || removed.is_some() {
                self.release_epoch.fetch_add(1, Ordering::Release);
            }
            removed
        };
        let mut online = false;
        if let Some(peer) = removed.as_ref() {
            let mut peer = peer.write().await;
            online = peer.endpoint(id).is_some();
            if let Some(registration) = peer.stream.take() {
                registration.connection.close();
            }
        }
        Ok((deleted || removed.is_some()).then_some(online))
    }

    #[inline]
    pub(crate) async fn get_in_memory(&self, id: &str) -> Option<LockPeer> {
        self.map.read().await.get(id).cloned()
    }

    #[inline]
    pub(crate) async fn is_in_memory(&self, id: &str) -> bool {
        self.map.read().await.contains_key(id)
    }

    /// Drop idle peers from memory and expired entries from the per-IP
    /// registration limits and the IP change log. Run every minute.
    pub(crate) async fn prune(&self) {
        let peers = prune_peers(&mut *self.map.write().await);
        let ips = prune_ip_blocker(&mut *IP_BLOCKER.lock().await);
        let changes = prune_ip_changes(&mut *IP_CHANGES.lock().await);
        if peers + ips + changes > 0 {
            log::debug!("Pruned {peers} idle peers, {ips} IP limit and {changes} IP change entries");
        }
    }
}

fn peer_is_idle(peer: &Peer) -> bool {
    peer.stream.is_none()
        && peer.last_reg_time.elapsed().as_secs() >= PEER_IDLE_SECS
        && peer.reg_pk.1.elapsed().as_secs() >= PEER_IDLE_SECS
}

/// A peer someone else holds (a registration or request in progress) or that
/// is locked is kept for the next round.
fn prune_peers(map: &mut HashMap<String, LockPeer>) -> usize {
    let before = map.len();
    map.retain(|_, peer| {
        Arc::strong_count(peer) > 1 || peer.try_read().map_or(true, |p| !peer_is_idle(&p))
    });
    before - map.len()
}

pub(crate) fn prune_ip_blocker(map: &mut IpBlockMap) -> usize {
    let before = map.len();
    map.retain(|_, (burst, ids)| {
        burst.1.elapsed().as_secs() <= IP_BLOCK_DUR || ids.1.elapsed().as_secs() <= DAY_SECONDS
    });
    before - map.len()
}

fn prune_ip_changes(map: &mut IpChangesMap) -> usize {
    let before = map.len();
    map.retain(|_, (tm, _)| tm.elapsed().as_secs() < IP_CHANGE_DUR_X2);
    before - map.len()
}

/// The per-IP registration limits: `max_burst` registrations without a pause
/// of `IP_BLOCK_DUR`, and `max_ids` distinct IDs a day. At most `max_ips` IPs
/// are tracked; see `MAX_IP_BLOCKER_ENTRIES`.
pub(crate) fn blocker_key(ip: &str) -> String {
    ip.parse().map(|ip| crate::punch::ip_key(ip).to_string()).unwrap_or_else(|_| ip.to_owned())
}

pub(crate) fn ip_blocker_allows(
    map: &mut IpBlockMap,
    ip: &str,
    id: &str,
    max_burst: u32,
    max_ids: usize,
    max_ips: usize,
) -> bool {
    let key = blocker_key(ip);
    let ip = key.as_str();
    if !map.contains_key(ip) && map.len() >= max_ips {
        prune_ip_blocker(map);
        if map.len() >= max_ips {
            static WARNED: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let minute = now() / 60;
            if WARNED.swap(minute, std::sync::atomic::Ordering::Relaxed) != minute {
                log::warn!("Per-IP registration limits track {max_ips} IPs already, new source untracked");
            }
            return true;
        }
    }
    let now = Instant::now();
    let old = map
        .entry(ip.to_owned())
        .or_insert_with(|| ((0, now), (Default::default(), now)));
    let counter = &mut old.0;
    if counter.1.elapsed().as_secs() > IP_BLOCK_DUR {
        counter.0 = 0;
    }
    if counter.0 >= max_burst {
        return false;
    }
    counter.0 += 1;
    counter.1 = now;

    let counter = &mut old.1;
    let is_new = counter.0.get(id).is_none();
    if counter.1.elapsed().as_secs() > DAY_SECONDS {
        counter.0.clear();
    }
    if counter.0.len() >= max_ids {
        return !is_new;
    }
    if is_new {
        counter.0.insert(id.to_owned());
    }
    counter.1 = now;
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::tokio;
    use std::time::Duration;

    #[test]
    fn logged_peer_ids_are_redacted_and_single_line() {
        let longest = "a".repeat(MAX_PEER_ID_LEN);
        assert_eq!(peer_id_for_log(&longest), "<redacted>");
        assert_eq!(peer_id_for_log("办公机-12"), "<redacted>");
        assert_eq!(peer_id_for_log(&"é".repeat(127)), "<oversized>");
        for value in ["x\ny", "\r", "\0", "\x1b", "\u{2028}", "\u{2029}"] {
            assert_eq!(peer_id_for_log(value), "<invalid>");
        }
    }

    #[tokio::test]
    async fn repeated_release_races_end_in_a_retryable_error_not_a_cache_miss() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.sqlite3");
        let peers = PeerMap::new(path.to_str().unwrap()).await.unwrap();
        let id = "123456786";
        let guid = peers.db.insert_peer(id, b"live", &[4; 32], "{}").await.unwrap();
        let mut attempts = 0;
        let result = peers.lookup_with_epoch(id, || {
            attempts += 1;
            assert!(attempts <= 4);
            // Model an unrelated effective release after every sample.
            peers.release_epoch.fetch_add(1, Ordering::AcqRel)
        }).await;
        assert!(result.is_err());
        assert_eq!(attempts, 4);
        assert!(!peers.is_in_memory(id).await);
        let current = peers.get_or(id).await.unwrap();
        assert_eq!(current.read().await.guid, guid);
    }

    #[tokio::test]
    async fn only_effective_releases_invalidate_inflight_peer_reads() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.sqlite3");
        let peers = PeerMap::new(path.to_str().unwrap()).await.unwrap();
        let id = "123456784";
        peers.db.insert_peer(id, b"current", &[3; 32], "{}").await.unwrap();
        let epoch = peers.release_epoch.load(Ordering::Acquire);
        let row = peers.db.get_peer(id).await.unwrap().unwrap();
        for _ in 0..8 {
            assert_eq!(peers.release("not-registered").await.unwrap(), None);
        }
        assert_eq!(peers.release_epoch.load(Ordering::Acquire), epoch);
        assert!(peers.cache_lookup(id, row, epoch).await.is_some());
        peers.get_or("123456785").await.unwrap();
        assert_eq!(peers.release("123456785").await.unwrap(), Some(false));
        assert_eq!(peers.release_epoch.load(Ordering::Acquire), epoch + 1);
        assert_eq!(peers.release(id).await.unwrap(), Some(false));
        assert_eq!(peers.release_epoch.load(Ordering::Acquire), epoch + 2);
    }

    #[tokio::test]
    async fn release_invalidates_a_database_read_before_cache_insertion() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.sqlite3");
        let peers = PeerMap::new(path.to_str().unwrap()).await.unwrap();
        let reader = peers.clone();
        let id = "123456783";
        peers.db.insert_peer(id, b"old", &[1; 32], "{}").await.unwrap();

        // Pause a lookup immediately after SQL returns, then release via a clone.
        let epoch = reader.release_epoch.load(Ordering::Acquire);
        let row = reader.db.get_peer(id).await.unwrap().unwrap();
        assert_eq!(peers.release(id).await.unwrap(), Some(false));
        assert!(reader.cache_lookup(id, row, epoch).await.is_none());
        assert!(!peers.is_in_memory(id).await);
        assert!(reader.get(id).await.unwrap().is_none());

        let guid = peers.db.insert_peer(id, b"new", &[2; 32], "{}").await.unwrap();
        let replacement = reader.get(id).await.unwrap().unwrap();
        assert_eq!(replacement.read().await.guid, guid);
        assert!(Arc::ptr_eq(&replacement, &peers.get(id).await.unwrap().unwrap()));
    }

    #[tokio::test]
    async fn failed_lookup_does_not_cache_a_new_identity() {
        use sqlx::Connection as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.sqlite3");
        let path = path.to_str().unwrap();
        let peers = PeerMap::new(path).await.unwrap();
        let id = "123456781";
        let guid = peers
            .db
            .insert_peer(id, b"original", &[1; 32], "{}")
            .await
            .unwrap();
        // Force a real SQLx read error, then restore valid UTF-8 without
        // replacing or pruning the in-memory PeerMap.
        let mut conn = sqlx::SqliteConnection::connect(path).await.unwrap();
        sqlx::query("UPDATE peer SET info = CAST(X'FF' AS TEXT)")
            .execute(&mut conn)
            .await
            .unwrap();
        assert!(peers.get_or(id).await.is_err());
        assert!(!peers.is_in_memory(id).await);
        sqlx::query("UPDATE peer SET info = '{}'")
            .execute(&mut conn)
            .await
            .unwrap();

        let peer = peers.get_or(id).await.unwrap();
        let saved = peer.read().await;
        assert_eq!(saved.guid, guid);
        assert_eq!(saved.uuid.as_ref(), b"original");
        assert_eq!(saved.pk.as_ref(), &[1; 32]);
    }

    #[tokio::test]
    async fn failed_first_insert_rechecks_the_owner_on_retry() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("peers.sqlite3");
        let mut peers = PeerMap::new(path.to_str().unwrap()).await.unwrap();
        let id = "123456782";
        let pending = peers.get_or(id).await.unwrap();
        let guid = peers
            .db
            .insert_peer(id, b"original", &[1; 32], "{}")
            .await
            .unwrap();
        let result = peers
            .update_pk(
                id.to_owned(),
                pending,
                Bytes::from_static(b"different"),
                vec![2; 32].into(),
                "192.0.2.10".to_owned(),
            )
            .await;
        assert_eq!(result, register_pk_response::Result::SERVER_ERROR);
        assert!(!peers.is_in_memory(id).await);
        let owner = peers.get_or(id).await.unwrap();
        let saved = owner.read().await;
        assert_eq!(saved.guid, guid);
        assert_eq!(saved.uuid.as_ref(), b"original");
        assert_eq!(saved.pk.as_ref(), &[1; 32]);
    }

    #[test]
    fn windows_database_requires_a_choice_before_switching_paths() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("idesk-server").join("data");
        let legacy = root.path().join("legacy").join("db_v2.sqlite3");
        std::fs::create_dir(legacy.parent().unwrap()).unwrap();
        std::fs::write(&legacy, b"original").unwrap();
        assert!(windows_database(&directory, &legacy).is_err());
        assert!(!directory.exists());
        assert_eq!(std::fs::read(&legacy).unwrap(), b"original");
        std::fs::remove_file(&legacy).unwrap();
        let db = windows_database(&directory, &legacy).unwrap();
        assert_eq!(std::path::Path::new(&db), directory.join("db_v2.sqlite3"));
        assert!(directory.is_dir() && !legacy.exists());
    }

    fn ago(secs: u64) -> Instant {
        Instant::now() - Duration::from_secs(secs)
    }

    fn peer(last_reg: u64, reg_pk: u64) -> LockPeer {
        Arc::new(RwLock::new(Peer {
            last_reg_time: ago(last_reg),
            reg_pk: (1, ago(reg_pk)),
            ..Default::default()
        }))
    }

    #[test]
    fn pruning_keeps_live_and_held_peers() {
        let mut map = HashMap::new();
        map.insert("idle".to_owned(), peer(3600, 3600));
        map.insert("udp-online".to_owned(), peer(5, 3600));
        map.insert("udp-9-minutes".to_owned(), peer(540, 3600));
        map.insert("registered-just-now".to_owned(), peer(3600, 5));
        // A WebSocket or TCP registration: kept however long since UDP.
        let streamed = peer(3600, 3600);
        let (connection, _rx, _stop) =
            crate::stream_connection::Connection::new("192.0.2.1:5".parse().unwrap(), true);
        streamed.try_write().unwrap().stream = Some(Registration {
            grant: Default::default(),
            connection,
            last_seen: ago(3600),
        });
        map.insert("streamed".to_owned(), streamed);
        // Held by a request in progress.
        let held = peer(3600, 3600);
        map.insert("held".to_owned(), held.clone());

        assert_eq!(prune_peers(&mut map), 1);
        assert!(!map.contains_key("idle"));
        for id in ["udp-online", "udp-9-minutes", "registered-just-now", "streamed", "held"] {
            assert!(map.contains_key(id), "{id}");
        }
        drop(held);
        assert_eq!(prune_peers(&mut map), 1);
        assert!(!map.contains_key("held"));
    }

    /// Pruning the peer cache leaves the access policy's address match alone:
    /// it keeps its own record of who registered from where.
    #[test]
    fn pruning_peers_keeps_the_policy_address_match() {
        let ip: std::net::IpAddr = "198.51.100.40".parse().unwrap();
        crate::policy::enable_registration_tracking();
        crate::policy::note_registration("prune-policy-a", ip);
        let mut map = HashMap::new();
        map.insert("prune-policy-a".to_owned(), peer(3600, 3600));
        assert_eq!(prune_peers(&mut map), 1);
        assert_eq!(crate::policy::candidates(ip, "prune-policy-b"), vec!["prune-policy-a"]);
        // And an entry inside the policy's window is never idle here.
        assert!(PEER_IDLE_SECS > 2 * 30);
    }

    #[test]
    fn registration_limits_share_one_ipv6_prefix() {
        let mut map = IpBlockMap::new();
        assert!(ip_blocker_allows(&mut map, "2001:db8:1::1", "a", 1, 100, 10));
        assert!(!ip_blocker_allows(&mut map, "2001:db8:1::2", "b", 1, 100, 10));
        assert!(ip_blocker_allows(&mut map, "2001:db8:2::2", "b", 1, 100, 10));
        assert_eq!(blocker_key("::ffff:192.0.2.1"), "192.0.2.1");
    }

    #[test]
    fn ip_limits_expire_and_stay_bounded() {
        let mut map = IpBlockMap::new();
        map.insert("192.0.2.1".to_owned(), ((3, ago(120)), (HashSet::from(["a".to_owned()]), ago(DAY_SECONDS + 10))));
        map.insert("192.0.2.2".to_owned(), ((3, ago(120)), (HashSet::from(["a".to_owned()]), ago(60))));
        assert_eq!(prune_ip_blocker(&mut map), 1);
        assert!(map.contains_key("192.0.2.2"));

        // Full: a new IP is let through untracked, known IPs are still limited.
        let mut map = IpBlockMap::new();
        assert!(ip_blocker_allows(&mut map, "192.0.2.10", "id1", 2, 300, 1));
        assert!(ip_blocker_allows(&mut map, "192.0.2.11", "id2", 2, 300, 1));
        assert!(ip_blocker_allows(&mut map, "192.0.2.11", "id2", 2, 300, 1));
        assert_eq!(map.len(), 1);
        assert!(ip_blocker_allows(&mut map, "192.0.2.10", "id1", 2, 300, 1));
        assert!(!ip_blocker_allows(&mut map, "192.0.2.10", "id1", 2, 300, 1));
        // An expired entry makes room.
        map.get_mut("192.0.2.10").unwrap().0 .1 = ago(120);
        map.get_mut("192.0.2.10").unwrap().1 .1 = ago(DAY_SECONDS + 10);
        assert!(ip_blocker_allows(&mut map, "192.0.2.11", "id2", 2, 300, 1));
        assert!(map.contains_key("192.0.2.11"));
    }

    #[test]
    fn ip_changes_expire() {
        let mut map = IpChangesMap::new();
        map.insert("old".to_owned(), (ago(IP_CHANGE_DUR_X2 + 1), HashMap::new()));
        map.insert("new".to_owned(), (ago(10), HashMap::new()));
        assert_eq!(prune_ip_changes(&mut map), 1);
        assert!(map.contains_key("new"));
    }
}
