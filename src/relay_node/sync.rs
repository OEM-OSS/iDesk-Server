//! One serial poller. Data forwarding never waits for an HTTP request.
use super::{
    config::Config,
    heartbeat,
    snapshot::{lock_registration, Observed, Snapshot, Writer, MAX_BODY},
    Current, Node,
};
use hbb_common::{log, tokio::{self, time::sleep}, ResultType};
use reqwest::{header, Client, RequestBuilder, Response, StatusCode};
use std::{sync::Arc, time::Duration};

pub(crate) const MAX_BACKOFF: u64 = 300;
const REGISTRATION_REVISION: &str = "X-IDesk-Registration-Revision";

#[derive(Debug, Clone, Copy)]
pub(super) enum Failure {
    Unavailable,
    Denied,
    OwnershipConflict,
    Identity,
    Restart,
    Invalid,
    Storage,
    Throttled(u64),
}

impl Failure {
    fn code(self) -> &'static str {
        match self {
            Self::Unavailable => "unavailable",
            Self::Denied => "access-denied",
            Self::OwnershipConflict => "snapshot-ownership-conflict",
            Self::Identity => "identity-conflict",
            Self::Restart => "restart-required",
            Self::Invalid => "invalid-config",
            Self::Storage => "storage-failure",
            Self::Throttled(_) => "rate-limited",
        }
    }
}

pub(super) fn retry_after(value: &str) -> u64 {
    value.parse::<u64>().ok().or_else(|| {
        let at = chrono::DateTime::parse_from_rfc2822(value).ok()?.timestamp();
        Some(at.saturating_sub(chrono::Utc::now().timestamp()).max(0) as u64)
    }).unwrap_or_default().min(MAX_BACKOFF)
}

pub(crate) struct Sync {
    node: Arc<Node>,
    client: Client,
    registered: bool,
    advertised: bool,
    wildcard_v6: bool,
    last_error: Option<Failure>,
    backoff: u64,
}

impl Sync {
    pub(super) fn new(node: Arc<Node>) -> ResultType<Self> {
        let client = crate::common::console_client(&node.settings.url, Default::default())?;
        let wildcard_v6 = node.state().saved.as_ref().and_then(|s| s.config.listen.host)
            .is_some_and(|host| host.is_ipv6());
        Ok(Self {
            node, client, registered: false, advertised: false,
            wildcard_v6, last_error: None, backoff: 5,
        })
    }

    pub(super) async fn register_until_ready(&mut self) {
        while !self.registered && !self.node.superseded() {
            if let Err(error) = self.poll().await {
                self.retry(error).await;
            }
        }
    }

    pub(super) async fn run(mut self) {
        // Only reached after both listeners are bound. A snapshot alone
        // leaves the sender asleep until this process successfully registers.
        let node = self.node.clone();
        tokio::select! {
            biased;
            _ = node.wait_for_supersession() => {}
            _ = heartbeat::run(node.clone(), self.client.clone()) => {}
            _ = self.poll_until_superseded() => {}
        }
    }

    async fn poll_until_superseded(&mut self) {
        while !self.node.superseded() {
            match self.poll().await {
                Ok(confirmed) => {
                    self.last_error = None;
                    self.backoff = 5;
                    // A successful POST is followed immediately by a GET that
                    // confirms both the actual key and the applied version.
                    if confirmed {
                        let seconds = self.node.state().saved.as_ref()
                            .map_or(15, |s| s.config.poll_interval);
                        let jitter = u64::from(uuid::Uuid::new_v4().as_bytes()[0]);
                        self.wait(Duration::from_millis(seconds * 1_000 + jitter)).await;
                    }
                }
                Err(error) => self.retry(error).await,
            }
        }
    }

    async fn wait(&self, duration: Duration) {
        let delay = sleep(duration);
        tokio::pin!(delay);
        loop {
            tokio::select! {
                _ = &mut delay => break,
                _ = self.node.register_again.notified() => {
                    // A conflict caught during a GET may already have been
                    // resolved. A leftover permit must not skip backoff.
                    let state = self.node.state();
                    if state.superseded || (!state.ownership_conflict && self.registered
                        && (state.binding.rebind_requested()
                        || state.saved.as_ref().is_some_and(|s| s.revoked)))
                    {
                        break;
                    }
                }
            }
        }
    }

    async fn retry(&mut self, error: Failure) {
        if self.node.superseded() {
            return;
        }
        let delay = match error {
            Failure::Throttled(seconds) => self.backoff.max(seconds),
            _ => self.backoff,
        };
        if matches!(error, Failure::Denied | Failure::Identity) {
            self.registered = false;
            self.node.state().binding.pause();
        }
        self.last_error = Some(error);
        self.backoff = (self.backoff * 2).min(MAX_BACKOFF);
        log::warn!("Relay node: {}, retrying after {delay}s", error.code());
        self.wait(Duration::from_secs(delay)).await;
    }

    fn request(&mut self) -> Option<(RequestBuilder, u64)> {
        let node = &self.node;
        let mut state = node.state();
        if state.superseded || state.ownership_conflict {
            return None;
        }
        let applied = state.saved.as_ref().filter(|s| !s.revoked)
            .map_or(0, |s| s.config.config_version);
        if applied == 0 || state.binding.rebind_requested() {
            self.registered = false;
        }
        if !self.registered {
            state.binding.pause();
            state.reporting = false;
        }
        let current = state.saved.as_ref();
        let key = current.map(|s| &s.key_fingerprint).or(node.pinned.as_ref());
        let url = &node.settings.url;
        let mut request = if self.registered {
            self.client.get(format!("{url}/api/relay-node/config"))
                .header(header::IF_NONE_MATCH, format!("\"node-{applied}\""))
                .header("X-IDesk-Applied-Version", applied.to_string())
                .header("X-IDesk-Key-Fingerprint", key.map(String::as_str).unwrap_or_default())
        } else {
            let arch = match std::env::consts::ARCH {
                "x86_64" => "amd64",
                "aarch64" => "arm64",
                arch => arch,
            };
            self.client.post(format!("{url}/api/relay-node/register"))
                .header("X-IDesk-Heartbeat-Capability", "1")
                .header("X-IDesk-Session-Boot-Capability", "1")
                .json(&serde_json::json!({
                    "registration_protocol": 1,
                    "node_uid": node.settings.uid,
                    "instance_uid": node.instance,
                    "version": crate::version::VERSION,
                    "platform": format!("{}-{arch}", std::env::consts::OS),
                    "listen_host": node.listen.host.map(|host| host.to_string())
                        .unwrap_or_else(|| if self.wildcard_v6 { "::".into() } else { "0.0.0.0".into() }),
                    "listen_port": node.listen.port,
                    "ws_listen_port": node.listen.port + 2,
                    "key_fingerprint": key,
                    "applied_version": applied,
                }))
        };
        if let Some(error) = self.last_error {
            request = request.header("X-IDesk-Node-Error", error.code());
        }
        let request = request.bearer_auth(&node.settings.token)
            .header(header::ACCEPT, "application/json")
            .header("X-IDesk-Boot-Id", node.boot_id.as_str())
            .header("X-IDesk-Instance", node.instance.as_str());
        Some((request, state.denied_generation))
    }

    fn check_registration(&self, generation: u64) -> Result<(), Failure> {
        let mut state = self.node.state();
        Self::check_generation(&state, generation)?;
        let writer = Writer::acquire(&self.node.settings.dir).map_err(|_| Failure::Storage)?;
        self.node.verify_observation(&mut state, &writer, true)?;
        Ok(())
    }

    async fn register(&self, request: RequestBuilder, generation: u64) -> Result<Response, Failure> {
        self.check_registration(generation)?;
        // Older consoles accept the first POST. A supporting console only reads
        // its revision, so a late probe can never replace a newer registration.
        let probe = request.try_clone().ok_or(Failure::Invalid)?;
        let response = probe.send().await.map_err(|_| Failure::Unavailable)?;
        if response.status() != StatusCode::PRECONDITION_REQUIRED {
            return Ok(response);
        }
        let revision = response.headers().get(REGISTRATION_REVISION)
            .and_then(|v| v.to_str().ok()).ok_or(Failure::Invalid)?;
        if revision != "0" && super::config::checked_uid(revision).is_err() {
            return Err(Failure::Invalid);
        }
        let commit = request.header(REGISTRATION_REVISION, revision);
        drop(response);
        self.check_registration(generation)?;
        // A stale commit (412) takes the usual backoff and a fresh probe.
        // Never replay a commit with a newer revision in this exchange.
        commit.send().await.map_err(|_| Failure::Unavailable)
    }

    async fn poll(&mut self) -> Result<bool, Failure> {
        let (request, generation) = self.request().ok_or_else(|| {
            if self.node.state().ownership_conflict {
                Failure::OwnershipConflict
            } else {
                Failure::Denied
            }
        })?;
        let was_registered = self.registered;
        // Only the registration guard spans the HTTP exchange and install.
        // GET and revocation can still use the short-lived state and writer locks.
        let _registration;
        let response = if was_registered {
            request.send().await.map_err(|_| Failure::Unavailable)?
        } else {
            _registration = lock_registration(&self.node.settings.dir).map_err(|_| Failure::Storage)?;
            self.register(request, generation).await?
        };
        let supported = response.headers().get("X-IDesk-Heartbeat").is_some_and(|v| v == "1");
        match response.status() {
            StatusCode::OK => {
                let config = read_config(response).await?;
                if was_registered {
                    self.node.install(config, generation)?;
                } else {
                    self.node.install_registration(config, generation)?;
                }
                self.confirm(was_registered, generation, supported)
            }
            StatusCode::NOT_MODIFIED if was_registered => {
                // A Web ETag says nothing about who owns the local volume.
                // Keep both locks through the binding decision, in install order.
                let node = self.node.clone();
                let mut state = node.state();
                Self::check_generation(&state, generation)?;
                let writer = Writer::acquire(&node.settings.dir).map_err(|_| Failure::Storage)?;
                node.verify_observation(&mut state, &writer, false)?;
                Ok(self.confirm_locked(&mut state, true, supported))
            }
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                self.node.deny();
                if self.node.state().ownership_conflict {
                    Err(Failure::OwnershipConflict)
                } else {
                    Err(Failure::Denied)
                }
            }
            StatusCode::CONFLICT => {
                if was_registered && response.headers().get("X-IDesk-Boot-Superseded")
                    .is_some_and(|value| value == "1")
                {
                    // The replacement POST may still be installing its snapshot.
                    // Drain this boot without recording a revocation on its volume.
                    self.node.supersede_locked(&mut self.node.state());
                } else {
                    self.node.deny();
                }
                Err(Failure::Identity)
            }
            StatusCode::UNPROCESSABLE_ENTITY => {
                // listen_any serves both families. The console requires a
                // concrete IP literal even for an unspecified local bind.
                if !was_registered && self.node.listen.host.is_none() {
                    self.wildcard_v6 = !self.wildcard_v6;
                }
                Err(Failure::Invalid)
            }
            StatusCode::TOO_MANY_REQUESTS => {
                let seconds = response.headers().get(header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok()).map_or(0, retry_after);
                Err(Failure::Throttled(seconds))
            }
            _ => Err(Failure::Unavailable),
        }
    }

    fn check_generation(state: &Current, generation: u64) -> Result<(), Failure> {
        if state.ownership_conflict {
            return Err(Failure::OwnershipConflict);
        }
        if state.superseded || state.denied_generation != generation {
            return Err(Failure::Denied);
        }
        Ok(())
    }

    fn confirm(&mut self, was_get: bool, generation: u64, supported: bool) -> Result<bool, Failure> {
        let node = self.node.clone();
        let mut state = node.state();
        Self::check_generation(&state, generation)?;
        Ok(self.confirm_locked(&mut state, was_get, supported))
    }

    fn confirm_locked(&mut self, state: &mut Current, was_get: bool, supported: bool) -> bool {
        if !was_get {
            state.registration = state.registration.wrapping_add(1);
            state.reporting = true;
            self.registered = true;
            if supported {
                state.binding.grant();
                self.node.heartbeat_ready.notify_one();
            }
        } else if state.binding.rebind_requested() || (supported && !self.advertised) {
            // A 409 may have arrived during this GET. A capability first
            // seen after upgrading Web also requires a real boot binding.
            self.registered = false;
        } else if !supported {
            // A rollback to an older console must stop the sender as well.
            state.binding.pause();
        }
        // A GET-only advertisement must not cause a tight POST/GET loop.
        if was_get || supported {
            self.advertised = supported;
        }
        was_get && self.registered
    }
}

async fn read_config(mut response: Response) -> Result<Config, Failure> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(|_| Failure::Unavailable)? {
        if body.len() + chunk.len() > MAX_BODY {
            return Err(Failure::Invalid);
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| Failure::Invalid)
}

impl Node {
    fn ownership_conflict(&self, state: &mut Current) -> Failure {
        state.ownership_conflict = true;
        log::warn!("Relay node: snapshot ownership conflict");
        self.supersede_locked(state);
        Failure::OwnershipConflict
    }

    pub(super) fn verify_observation(
        &self, state: &mut Current, _writer: &Writer<'_>, registration: bool,
    ) -> Result<Option<Snapshot>, Failure> {
        let disk = Snapshot::read_candidate(&self.settings, &self.instance);
        match (&state.observed, disk) {
            (Observed::Missing, Ok(Observed::Missing)) => Ok(None),
            (Observed::Unusable(old), Ok(Observed::Unusable(hash)))
                if registration && *old == hash => Ok(None),
            (Observed::Valid(old), Ok(Observed::Valid(saved))) if *old == saved => Ok(Some(saved)),
            (Observed::Valid(old), Ok(Observed::Valid(saved)))
                if registration && !old.revoked && saved.revoked
                    && !old.is_bound(&self.settings, &self.instance) =>
            {
                // The previous token may be denied while our POST is in flight.
                // Advance the baseline so a subsequent rollback cannot pass.
                let mut revoked = old.clone();
                revoked.revoked = true;
                if revoked != saved {
                    return Err(self.ownership_conflict(state));
                }
                state.observed = Observed::Valid(revoked);
                Ok(Some(saved))
            }
            _ => Err(self.ownership_conflict(state)),
        }
    }

    fn install(&self, config: Config, generation: u64) -> Result<(), Failure> {
        self.install_config(config, generation, false)
    }

    // Only an authenticated POST can recover our own known revocation, or
    // replace an unchanged cold-start baseline after the volume preflight.
    fn install_registration(&self, config: Config, generation: u64) -> Result<(), Failure> {
        self.install_config(config, generation, true)
    }

    fn install_config(&self, config: Config, generation: u64, registration: bool) -> Result<(), Failure> {
        let next = Snapshot::new(&self.settings, &self.instance, &self.boot_id, config)
            .map_err(|_| Failure::Invalid)?;
        // POST already holds the registration guard. A GET must not publish
        // between that preflight and installation, even for the same token.
        // Take it only for installation, before the state and writer locks.
        let guard = (!registration).then(|| lock_registration(&self.settings.dir));
        let mut state = self.state();
        Sync::check_generation(&state, generation)?;
        let storage_failure = |_| {
            if !next.config.enabled {
                self.control.pause();
            }
            Failure::Storage
        };
        let _get_guard = guard.transpose().map_err(storage_failure)?;
        // Check the volume before classifying a new key as a remote identity
        // error. Both the response and the disk may belong to a newer boot.
        let writer = Writer::acquire(&self.settings.dir).map_err(storage_failure)?;
        let disk = self.verify_observation(&mut state, &writer, registration)?;
        // An unchanged previous token's snapshot is a comparison baseline
        // only. A GET cannot authorize its adoption.
        if disk.as_ref().is_some_and(|s| !s.is_bound(&self.settings, &self.instance))
            && (!registration || state.saved.is_some())
        {
            return Err(Failure::Denied);
        }
        if self.pinned.as_ref().is_some_and(|pin| pin != &next.key_fingerprint) {
            return Err(Failure::Identity);
        }
        if let Some(current) = &state.saved {
            if current.key_fingerprint != next.key_fingerprint {
                return Err(Failure::Identity);
            }
            if next.config.config_version < current.config.config_version
                || (next.config.config_version == current.config.config_version
                    && next.config != current.config)
            {
                return Err(Failure::Invalid);
            }
            if current.revoked && !registration {
                return Err(Failure::Denied);
            }
        }
        if !self.listen.matches(&next.config.listen) {
            // deny_locked performs its own locked identity check.
            drop(writer);
            // A valid disable must still take effect if the administrator
            // changed the listener as part of the same edit.
            if !next.config.enabled {
                self.deny_locked(&mut state);
            }
            return Err(Failure::Restart);
        }
        if !next.config.enabled {
            self.control.pause();
        }
        if disk.as_ref().is_some_and(|saved| {
            saved.key_fingerprint != next.key_fingerprint
                || saved.config.config_version > next.config.config_version
                || (saved.config.config_version == next.config.config_version && saved.config != next.config)
                || (saved.revoked && !registration)
        }) {
            return Err(self.ownership_conflict(&mut state));
        }
        // A new boot must publish its ownership even for the same version.
        if state.saved.as_ref() == Some(&next) {
            return Ok(());
        }
        if writer.save(&next).is_err() {
            if !next.config.enabled {
                if let Some(current) = &mut state.saved {
                    current.revoked = true;
                    // Only invalidate the owned enabled snapshot, under this
                    // same lock. Never discard a previous token's files.
                    if disk.as_ref().is_some_and(|old| !old.revoked && old.config.enabled)
                        && writer.discard_stale()
                    {
                        state.observed = Observed::Missing;
                    }
                }
            }
            return Err(Failure::Storage);
        }
        self.control.apply(&next.config);
        log::info!("Relay node: applied configuration version {}, enabled={}",
            next.config.config_version, next.config.enabled);
        state.observed = Observed::Valid(next.clone());
        state.saved = Some(next);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{relay_node::config::Settings, relay_server::RelayControl};

    fn managed_node(temp: &tempfile::TempDir) -> Arc<Node> {
        Node::prepare(
            Settings {
                url: "https://console.example".into(),
                uid: uuid::Uuid::from_u128(1).to_string(),
                dir: temp.path().join("relay"),
                token: "x".repeat(48),
            },
            None,
            21117,
            "",
            Arc::new(RelayControl::new(true)),
        ).unwrap()
    }

    fn initial_config(node: &Node) -> Config {
        serde_json::from_value(serde_json::json!({
            "schema": 1, "node_uid": node.settings.uid, "name": "relay", "enabled": true,
            "config_version": 3, "public_key": base64::encode([7; 32]), "relay_group": "default",
            "advertise": {"host":"relay.example.org", "port":32117},
            "listen": {"host":"0.0.0.0", "port":21117}, "poll_interval":15,
            "limits": {"single":128, "total":1024, "slowDown":true,
                       "slowAfter":30, "slowAbove":66, "slowTo":32}
        })).unwrap()
    }

    #[test]
    fn busy_writer_never_discards_the_live_snapshot_even_for_a_disable() {
        let temp = tempfile::tempdir().unwrap();
        let node = managed_node(&temp);
        let mut next = initial_config(&node);
        node.install(next.clone(), 0).unwrap();
        let path = node.settings.dir.join("node_snapshot.json");
        let before = std::fs::read(&path).unwrap();
        let writer = Writer::acquire(&node.settings.dir).unwrap();
        assert!(matches!(node.install(next.clone(), 0), Err(Failure::Storage)));
        next.enabled = false;
        next.config_version += 1;
        assert!(matches!(node.install(next.clone(), 0), Err(Failure::Storage)));
        assert!(!node.control.accepting_new_pairs());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(!node.state().saved.as_ref().unwrap().revoked);
        drop(writer);
        node.install(next.clone(), 0).unwrap();
        assert_eq!(Snapshot::load(&node.settings, &node.instance).unwrap().unwrap().config, next);
    }

    #[test]
    fn save_failure_invalidates_only_an_owned_enabled_snapshot_for_a_disable() {
        let temp = tempfile::tempdir().unwrap();
        let mut node = managed_node(&temp);
        let mut cfg = initial_config(&node);
        // Leave the first snapshot just under the writer's size limit. The
        // next valid configuration then fails inside save(), after locking.
        let initial = Snapshot::new(&node.settings, &node.instance, &node.boot_id, cfg.clone()).unwrap();
        let extra = MAX_BODY - serde_json::to_vec(&initial).unwrap().len() - 8;
        Arc::get_mut(&mut node).unwrap().settings.url.push_str(&"a".repeat(extra));
        node.install(cfg.clone(), 0).unwrap();
        let path = node.settings.dir.join("node_snapshot.json");
        let before = std::fs::read(&path).unwrap();
        cfg.config_version += 1;
        cfg.name = "n".repeat(100);
        assert!(matches!(node.install(cfg.clone(), 0), Err(Failure::Storage)));
        assert_eq!(std::fs::read(&path).unwrap(), before);
        cfg.enabled = false;
        assert!(matches!(node.install(cfg, 0), Err(Failure::Storage)));
        assert!(!node.control.accepting_new_pairs());
        assert!(node.state().saved.as_ref().unwrap().revoked);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn concurrent_first_registration_cannot_claim_an_already_taken_volume() {
        let temp = tempfile::tempdir().unwrap();
        let first = managed_node(&temp);
        let other = managed_node(&temp);
        let mut cfg = initial_config(&first);
        other.install_registration(cfg.clone(), 0).unwrap();
        let path = first.settings.dir.join("node_snapshot.json");
        let before = std::fs::read(&path).unwrap();
        cfg.config_version += 1;
        assert!(matches!(first.install_registration(cfg, 0), Err(Failure::OwnershipConflict)));
        assert!(first.state().saved.is_none());
        assert!(first.superseded());
        {
            use hbb_common::futures_util::poll;
            let mut init = Box::pin(first.initialize());
            assert!(poll!(&mut init).is_pending());
        }
        assert!(!first.control.accepting_new_pairs());
        let mut sync = Sync::new(first).unwrap();
        assert!(!sync.registered);
        assert!(sync.request().is_none());
        assert!(matches!(sync.poll().await, Err(Failure::OwnershipConflict)));
        assert_eq!(std::fs::read(path).unwrap(), before);
    }

    #[tokio::test]
    async fn disk_conflict_releases_all_listeners_without_a_heartbeat_or_409() {
        let temp = tempfile::tempdir().unwrap();
        let node = managed_node(&temp);
        let mut cfg = initial_config(&node);
        node.install_registration(cfg.clone(), 0).unwrap();
        let mut sync = Sync::new(node.clone()).unwrap();
        sync.confirm(false, 0, false).unwrap();
        assert!(node.heartbeat_context().is_none());
        cfg.config_version += 1;
        let replacement = managed_node(&temp);
        replacement.install_registration(cfg.clone(), 0).unwrap();
        let path = node.settings.dir.join("node_snapshot.json");
        let before = std::fs::read(&path).unwrap();
        crate::relay_server::tests::assert_listener_drain(node.control.clone(), async {
            assert!(matches!(node.install(cfg, 0), Err(Failure::OwnershipConflict)));
        }).await;
        assert!(node.superseded());
        assert!(sync.request().is_none());
        assert!(node.report_generation().is_none());
        assert_eq!(std::fs::read(path).unwrap(), before);
        assert!(replacement.control.accepting_new_pairs());
    }

    async fn poll_get(
        sync: &mut Sync, listener: &tokio::net::TcpListener, status: &str,
    ) -> Result<bool, Failure> {
        poll_get_response(sync, listener, 3, status, "").await
    }

    async fn poll_get_response(
        sync: &mut Sync, listener: &tokio::net::TcpListener, version: u64, status: &str, body: &str,
    ) -> Result<bool, Failure> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let boot = sync.node.boot_id.clone();
        let serve = async {
            let (socket, _) = listener.accept().await.unwrap();
            let mut socket = BufReader::new(socket);
            let mut headers = String::new();
            while !headers.ends_with("\r\n\r\n") {
                assert!(socket.read_line(&mut headers).await.unwrap() > 0);
            }
            assert!(headers.starts_with("GET /api/relay-node/config "));
            assert!(headers.lines().filter_map(|line| line.split_once(':'))
                .any(|(name, value)| name.eq_ignore_ascii_case("X-IDesk-Boot-Id") && value.trim() == boot.as_str()));
            let etag = format!("if-none-match: \"node-{version}\"");
            assert!(headers.to_ascii_lowercase().contains(etag.as_str()));
            let response = format!(
                "HTTP/1.1 {status}\r\nConnection: close\r\nX-IDesk-Heartbeat: 1\r\n\r\n{body}"
            );
            socket.get_mut().write_all(response.as_bytes()).await.unwrap();
        };
        let exchange = async { tokio::join!(sync.poll(), serve).0 };
        tokio::time::timeout(Duration::from_secs(5), exchange).await.unwrap()
    }

    fn local_node(temp: &tempfile::TempDir, listener: &tokio::net::TcpListener) -> Arc<Node> {
        let mut node = managed_node(temp);
        Arc::get_mut(&mut node).unwrap().settings.url =
            format!("http://{}", listener.local_addr().unwrap());
        node
    }

    fn restart(node: &Node, token: &str) -> Settings {
        Settings {
            dir: node.settings.dir.clone(), uid: node.settings.uid.clone(),
            url: node.settings.url.clone(), token: token.to_owned(),
        }
    }

    fn prepare(settings: Settings) -> Arc<Node> {
        Node::prepare(settings, None, 21117, "", Arc::new(RelayControl::new(true))).unwrap()
    }

    async fn read_registration(
        node: &Node, listener: &tokio::net::TcpListener, revision: Option<&str>,
    ) -> tokio::net::TcpStream {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
        let (socket, _) = listener.accept().await.unwrap();
        let mut socket = BufReader::new(socket);
        let mut headers = String::new();
        while !headers.ends_with("\r\n\r\n") {
            assert!(socket.read_line(&mut headers).await.unwrap() > 0);
        }
        assert!(headers.starts_with("POST /api/relay-node/register "));
        let header = |name: &str| headers.lines().filter_map(|line| line.split_once(':'))
            .find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim());
        assert_eq!(header("X-IDesk-Boot-Id").unwrap(), node.boot_id);
        assert_eq!(header("X-IDesk-Heartbeat-Capability").unwrap(), "1");
        assert_eq!(header("Authorization").unwrap(), format!("Bearer {}", node.settings.token));
        assert_eq!(header(REGISTRATION_REVISION), revision);
        let mut body = vec![0; header("Content-Length").unwrap().parse::<usize>().unwrap()];
        socket.read_exact(&mut body).await.unwrap();
        let registration: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(registration["node_uid"], node.settings.uid);
        assert_eq!(registration["instance_uid"], node.instance);
        assert_eq!(registration["registration_protocol"], 1);
        socket.into_inner()
    }

    // Run the real POST preflight, HTTP exchange and installation, with a
    // deterministic window between the two ownership checks.
    async fn register_over_http(
        sync: &mut Sync, listener: &tokio::net::TcpListener, during: impl std::future::Future<Output = ()>,
    ) -> Result<bool, Failure> {
        use tokio::io::AsyncWriteExt;
        let node = sync.node.clone();
        let serve = async {
            let mut socket = read_registration(&node, listener, None).await;
            during.await;
            let config = serde_json::to_string(&initial_config(&node)).unwrap();
            let response = format!(
                "HTTP/1.1 200 OK\r\nX-IDesk-Heartbeat: 1\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{config}",
                config.len(),
            );
            socket.write_all(response.as_bytes()).await.unwrap();
        };
        let exchange = async { tokio::join!(sync.poll(), serve).0 };
        tokio::time::timeout(Duration::from_secs(5), exchange).await.unwrap()
    }

    #[tokio::test]
    async fn conditional_registration_holds_the_volume_and_reprobes_after_a_stale_commit() {
        use tokio::io::AsyncWriteExt;
        let temp = tempfile::tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node = local_node(&temp, &listener);
        let mut sync = Sync::new(node.clone()).unwrap();
        let next = uuid::Uuid::new_v4().to_string();
        for revision in ["0", next.as_str()] {
            let serve = async {
                let mut probe = read_registration(&node, &listener, None).await;
                assert!(lock_registration(&node.settings.dir).is_err());
                drop(Writer::acquire(&node.settings.dir).unwrap());
                let challenge = format!(
                    "HTTP/1.1 428 Precondition Required\r\n{REGISTRATION_REVISION}: {revision}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
                );
                probe.write_all(challenge.as_bytes()).await.unwrap();
                let mut commit = read_registration(&node, &listener, Some(revision)).await;
                assert!(lock_registration(&node.settings.dir).is_err());
                drop(Writer::acquire(&node.settings.dir).unwrap());
                let (status, body) = if revision == "0" {
                    ("412 Precondition Failed", String::new())
                } else {
                    ("200 OK", serde_json::to_string(&initial_config(&node)).unwrap())
                };
                let response = format!(
                    "HTTP/1.1 {status}\r\nX-IDesk-Heartbeat: 1\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len(),
                );
                commit.write_all(response.as_bytes()).await.unwrap();
            };
            let exchange = async { tokio::join!(sync.poll(), serve).0 };
            let result = tokio::time::timeout(Duration::from_secs(5), exchange).await.unwrap();
            drop(lock_registration(&node.settings.dir).unwrap());
            if revision == "0" {
                assert!(matches!(result, Err(Failure::Unavailable)));
                assert!(!sync.registered && !node.superseded());
                assert!(node.state().saved.is_none());
                assert_eq!(node.state().denied_generation, 0);
            } else {
                assert!(!result.unwrap());
                assert!(sync.registered && node.control.accepting_new_pairs());
                assert!(node.heartbeat_context().is_some());
            }
        }
    }

    #[tokio::test]
    async fn registration_recovers_only_the_unchanged_private_cold_start_snapshot() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        for change in ["url", "uid", "broken", "config"] {
            let temp = tempfile::tempdir().unwrap();
            let old = local_node(&temp, &listener);
            old.install_registration(initial_config(&old), 0).unwrap();
            let path = old.settings.dir.join("node_snapshot.json");
            let mut settings = restart(&old, &old.settings.token);
            match change {
                "url" => {
                    let mut original = restart(&old, &old.settings.token);
                    original.url = "https://previous.example".into();
                    Snapshot::new(&original, &old.instance, &old.boot_id, initial_config(&old)).unwrap()
                        .save(&settings.dir).unwrap();
                }
                "uid" => settings.uid = uuid::Uuid::from_u128(2).to_string(),
                "broken" => std::fs::write(&path, b"{broken").unwrap(),
                "config" => {
                    let mut value: serde_json::Value =
                        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
                    value["config"]["limits"]["total"] = 0.into();
                    std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
                }
                _ => unreachable!(),
            }
            let before = std::fs::read(&path).unwrap();
            let node = prepare(settings);
            assert!(matches!(&node.state().observed, Observed::Unusable(hash)
                if *hash == sodiumoxide::crypto::hash::sha256::hash(&before).0));
            assert!(node.state().saved.is_none());
            assert!(!node.control.accepting_new_pairs());
            let mut sync = Sync::new(node.clone()).unwrap();
            register_over_http(&mut sync, &listener, async {
                assert_eq!(std::fs::read(&path).unwrap(), before);
                assert!(!node.control.accepting_new_pairs());
            }).await.unwrap();
            assert!(sync.registered && node.control.accepting_new_pairs(), "{change}");
            assert!(!node.superseded());
            assert!(matches!(&node.state().observed, Observed::Valid(_)));
            let saved = Snapshot::load(&node.settings, &node.instance).unwrap().unwrap();
            assert_eq!(saved.config, initial_config(&node));
            assert!(!saved.revoked);
        }
    }

    #[tokio::test]
    async fn unusable_observation_rejects_edits_get_not_modified_and_denial() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        for action in ["during", "get", "304", "deny"] {
            let temp = tempfile::tempdir().unwrap();
            let old = local_node(&temp, &listener);
            old.install_registration(initial_config(&old), 0).unwrap();
            let path = old.settings.dir.join("node_snapshot.json");
            std::fs::write(&path, b"broken").unwrap();
            let node = prepare(restart(&old, &old.settings.token));
            let mut sync = Sync::new(node.clone()).unwrap();
            match action {
                "during" => {
                    let result = register_over_http(&mut sync, &listener, async {
                        std::fs::write(&path, b"edited").unwrap();
                    }).await;
                    assert!(matches!(result, Err(Failure::OwnershipConflict)));
                }
                "get" => assert!(matches!(node.install(initial_config(&node), 0),
                    Err(Failure::OwnershipConflict))),
                "304" => {
                    let writer = Writer::acquire(&node.settings.dir).unwrap();
                    assert!(matches!(node.verify_observation(&mut node.state(), &writer, false),
                        Err(Failure::OwnershipConflict)));
                }
                "deny" => node.deny(),
                _ => unreachable!(),
            }
            assert!(node.superseded() && node.state().ownership_conflict);
            assert!(sync.request().is_none());
            assert_eq!(std::fs::read(&path).unwrap(),
                if action == "during" { b"edited" } else { b"broken" });
        }
    }

    #[tokio::test]
    async fn overlapping_boots_cannot_both_register_on_the_same_volume() {
        const PORT: &str = "IDESK_TEST_COMPETING_BOOT_PORT";
        const NAME: &str = "relay_node::sync::tests::overlapping_boots_cannot_both_register_on_the_same_volume";
        if let Ok(port) = std::env::var(PORT) {
            let port: u16 = port.parse().unwrap();
            let node = prepare(Settings {
                url: format!("http://127.0.0.1:{port}"),
                uid: uuid::Uuid::from_u128(1).to_string(),
                dir: std::env::current_dir().unwrap(),
                token: "x".repeat(48),
            });
            let mut contender = Sync::new(node.clone()).unwrap();
            assert!(matches!(tokio::time::timeout(Duration::from_secs(1), contender.poll()).await.unwrap(),
                Err(Failure::Storage)));
            assert!(!node.superseded());
            println!("competing registration deferred");
            return;
        }

        let temp = tempfile::tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first = local_node(&temp, &listener);
        let second = prepare(restart(&first, &first.settings.token));
        assert_eq!(first.instance, second.instance);
        assert_ne!(first.boot_id, second.boot_id);
        let mut winner = Sync::new(first.clone()).unwrap();
        let mut waiting = Sync::new(second.clone()).unwrap();
        register_over_http(&mut winner, &listener, async {
            // Hold back the console reply until an independent process and a
            // second poller have both tried to register the same empty volume.
            drop(Writer::acquire(&first.settings.dir).unwrap());
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", NAME, "--nocapture"])
                .current_dir(&first.settings.dir)
                .env(PORT, listener.local_addr().unwrap().port().to_string())
                .output().unwrap();
            assert!(output.status.success()
                && String::from_utf8_lossy(&output.stdout).contains("competing registration deferred"),
                "{output:?}");
            assert!(matches!(tokio::time::timeout(Duration::from_secs(1), waiting.poll()).await.unwrap(),
                Err(Failure::Storage)));
            assert!(!second.superseded());
        }).await.unwrap();
        let generation = first.report_generation().unwrap();
        let path = first.settings.dir.join("node_snapshot.json");
        let saved = std::fs::read(&path).unwrap();
        assert!(matches!(tokio::time::timeout(Duration::from_secs(1), waiting.poll()).await.unwrap(),
            Err(Failure::OwnershipConflict)));
        assert!(second.superseded() && waiting.request().is_none());
        assert!(tokio::time::timeout(Duration::from_millis(100), listener.accept()).await.is_err());
        assert_eq!(std::fs::read(path).unwrap(), saved);
        assert!(first.control.accepting_new_pairs() && first.heartbeat_context().is_some());
        assert_eq!(first.report_generation(), Some(generation));
    }

    #[tokio::test]
    async fn old_get_cannot_publish_while_replacement_post_is_in_flight() {
        let temp = tempfile::tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let old = local_node(&temp, &listener);
        let next = initial_config(&old);
        let mut prior = next.clone();
        prior.config_version -= 1;
        old.install_registration(prior.clone(), 0).unwrap();
        let mut previous = Sync::new(old.clone()).unwrap();
        previous.confirm(false, 0, true).unwrap();
        let new = prepare(restart(&old, &old.settings.token));
        let mut replacement = Sync::new(new.clone()).unwrap();
        let path = old.settings.dir.join("node_snapshot.json");
        let before = std::fs::read(&path).unwrap();
        let body = serde_json::to_string(&next).unwrap();

        register_over_http(&mut replacement, &listener, async {
            // The console has received the POST, but the registering process
            // cannot install its response until the old GET has returned.
            let result = poll_get_response(&mut previous, &listener, 2, "200 OK", &body).await;
            assert!(matches!(result, Err(Failure::Storage)));
            assert!(previous.registered && !old.superseded());
            assert_eq!(old.state().saved.as_ref().unwrap().config, prior);
            assert_eq!(std::fs::read(&path).unwrap(), before);
        }).await.unwrap();
        let installed = std::fs::read(&path).unwrap();
        assert_eq!(Snapshot::load(&new.settings, &new.instance).unwrap().unwrap().config, next);
        assert!(matches!(poll_get_response(&mut previous, &listener, 2, "200 OK", &body).await,
            Err(Failure::OwnershipConflict)));
        assert!(old.superseded() && previous.request().is_none());
        assert_eq!(std::fs::read(&path).unwrap(), installed);
        assert!(poll_get(&mut replacement, &listener, "304 Not Modified").await.unwrap());
        assert!(new.control.accepting_new_pairs() && new.heartbeat_context().is_some());
    }

    #[tokio::test]
    async fn same_version_handoff_fences_a_late_get_before_the_old_heartbeat() {
        let temp = tempfile::tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let old = local_node(&temp, &listener);
        let mut cfg = initial_config(&old);
        old.install_registration(cfg.clone(), 0).unwrap();
        let mut previous = Sync::new(old.clone()).unwrap();
        previous.confirm(false, 0, true).unwrap();
        let new = prepare(restart(&old, &old.settings.token));
        let mut replacement = Sync::new(new.clone()).unwrap();
        register_over_http(&mut replacement, &listener, async {}).await.unwrap();
        let path = new.settings.dir.join("node_snapshot.json");
        let installed = std::fs::read(&path).unwrap();
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&installed).unwrap()["boot_id"], new.boot_id);
        cfg.config_version += 1;
        let body = serde_json::to_string(&cfg).unwrap();
        assert!(matches!(poll_get_response(&mut previous, &listener, 3, "200 OK", &body).await,
            Err(Failure::OwnershipConflict)));
        old.deny();
        assert!(old.superseded() && previous.request().is_none());
        assert_eq!(std::fs::read(&path).unwrap(), installed);
        assert!(poll_get_response(&mut replacement, &listener, 3, "200 OK", &body).await.unwrap());
        assert_eq!(Snapshot::load(&new.settings, &new.instance).unwrap().unwrap().config, cfg);
        assert!(new.control.accepting_new_pairs() && new.heartbeat_context().is_some());
    }

    #[tokio::test]
    async fn busy_registration_pauses_a_disable_and_retries_the_same_get() {
        let temp = tempfile::tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node = local_node(&temp, &listener);
        let mut cfg = initial_config(&node);
        node.install_registration(cfg.clone(), 0).unwrap();
        let mut sync = Sync::new(node.clone()).unwrap();
        sync.confirm(false, 0, true).unwrap();
        let path = node.settings.dir.join("node_snapshot.json");
        let before = std::fs::read(&path).unwrap();
        cfg.enabled = false;
        cfg.config_version += 1;
        let body = serde_json::to_string(&cfg).unwrap();
        let guard = lock_registration(&node.settings.dir).unwrap();
        assert!(matches!(poll_get_response(&mut sync, &listener, 3, "200 OK", &body).await,
            Err(Failure::Storage)));
        assert!(!node.control.accepting_new_pairs() && !node.superseded());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        drop(guard);
        assert!(poll_get_response(&mut sync, &listener, 3, "200 OK", &body).await.unwrap());
        assert_eq!(Snapshot::load(&node.settings, &node.instance).unwrap().unwrap().config, cfg);
        assert!(!node.control.accepting_new_pairs());
    }

    #[tokio::test]
    async fn legacy_snapshot_restores_offline_and_gets_a_boot_marker_on_registration() {
        let temp = tempfile::tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let old = local_node(&temp, &listener);
        old.install_registration(initial_config(&old), 0).unwrap();
        let path = old.settings.dir.join("node_snapshot.json");
        let mut value: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(value.as_object_mut().unwrap().remove("boot_id").is_some());
        let legacy = serde_json::to_vec(&value).unwrap();
        std::fs::write(&path, &legacy).unwrap();
        let new = prepare(restart(&old, &old.settings.token));
        assert!(new.state().saved.is_some());
        let mut sync = tokio::time::timeout(Duration::from_secs(1), new.initialize()).await.unwrap().unwrap();
        assert!(new.control.accepting_new_pairs() && new.heartbeat_context().is_none());
        assert_eq!(std::fs::read(&path).unwrap(), legacy);
        register_over_http(&mut sync, &listener, async {}).await.unwrap();
        let saved: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(saved["boot_id"], new.boot_id);
        assert!(new.heartbeat_context().is_some());
    }

    #[tokio::test]
    async fn cancelling_an_inflight_registration_releases_the_volume() {
        let temp = tempfile::tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node = local_node(&temp, &listener);
        let mut sync = Sync::new(node.clone()).unwrap();
        let mut pending = Box::pin(sync.poll());
        let socket = tokio::select! {
            result = &mut pending => panic!("unexpected registration result: {result:?}"),
            socket = listener.accept() => socket.unwrap().0,
            _ = sleep(Duration::from_secs(2)) => panic!("missing registration"),
        };
        assert!(lock_registration(&node.settings.dir).is_err());
        drop(pending);
        drop(socket);
        register_over_http(&mut sync, &listener, async {}).await.unwrap();
        assert!(node.control.accepting_new_pairs());
        drop(lock_registration(&node.settings.dir).unwrap());
    }

    #[tokio::test]
    async fn register_preflight_sends_nothing_when_locked_or_already_taken_over() {
        let temp = tempfile::tempdir().unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let first = local_node(&temp, &listener);
        let mut cfg = initial_config(&first);
        first.install_registration(cfg.clone(), 0).unwrap();
        let mut sync = Sync::new(first.clone()).unwrap();
        assert!(!sync.registered);
        let writer = Writer::acquire(&first.settings.dir).unwrap();
        assert!(matches!(tokio::time::timeout(Duration::from_secs(1), sync.poll()).await.unwrap(),
            Err(Failure::Storage)));
        assert!(!first.superseded());
        drop(writer);

        let second = prepare(restart(&first, &first.settings.token));
        cfg.config_version += 1;
        second.install_registration(cfg, 0).unwrap();
        let mut active = Sync::new(second.clone()).unwrap();
        active.confirm(false, 0, true).unwrap();
        let generation = second.report_generation().unwrap();
        let path = first.settings.dir.join("node_snapshot.json");
        let before = std::fs::read(&path).unwrap();
        crate::relay_server::tests::assert_listener_drain(first.control.clone(), async {
            let result = tokio::time::timeout(Duration::from_secs(1), sync.poll()).await.unwrap();
            assert!(matches!(result, Err(Failure::OwnershipConflict)));
        }).await;
        assert!(first.superseded());
        assert!(sync.request().is_none());
        assert!(tokio::time::timeout(Duration::from_millis(100), listener.accept()).await.is_err());
        assert_eq!(std::fs::read(path).unwrap(), before);
        assert!(second.control.accepting_new_pairs());
        assert_eq!(second.report_generation(), Some(generation));
        assert!(second.heartbeat_context().is_some());
    }

    #[tokio::test]
    async fn token_rotation_accepts_only_the_prior_tokens_revocation_before_or_during_post() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        for when in ["before", "during", "rollback", "changed"] {
            let temp = tempfile::tempdir().unwrap();
            let old = local_node(&temp, &listener);
            old.install_registration(initial_config(&old), 0).unwrap();
            let mut previous = Sync::new(old.clone()).unwrap();
            previous.confirm(false, 0, true).unwrap();
            let new = prepare(restart(&old, &"b".repeat(48)));
            let mut sync = Sync::new(new.clone()).unwrap();
            let path = old.settings.dir.join("node_snapshot.json");
            let original = std::fs::read(&path).unwrap();
            if matches!(when, "before" | "rollback") {
                assert!(matches!(poll_get(&mut previous, &listener, "401 Unauthorized").await,
                    Err(Failure::Denied)));
            }
            let result = register_over_http(&mut sync, &listener, async {
                if matches!(when, "during" | "changed") {
                    assert!(matches!(poll_get(&mut previous, &listener, "401 Unauthorized").await,
                        Err(Failure::Denied)));
                }
                let mut disk = Snapshot::load(&old.settings, &old.instance).unwrap().unwrap();
                assert!(disk.revoked);
                if when == "rollback" {
                    std::fs::write(&path, &original).unwrap();
                } else if when == "changed" {
                    disk.config.name.push_str("-other");
                    disk.save(&old.settings.dir).unwrap();
                }
            }).await;
            if matches!(when, "rollback" | "changed") {
                assert!(matches!(result, Err(Failure::OwnershipConflict)));
                assert!(new.superseded());
                assert!(Snapshot::load(&old.settings, &old.instance).unwrap().is_some());
            } else {
                result.unwrap();
                assert!(sync.registered && new.control.accepting_new_pairs());
                assert!(!new.state().ownership_conflict);
                assert!(!Snapshot::load(&new.settings, &new.instance).unwrap().unwrap().revoked);
                assert!(Snapshot::load(&old.settings, &old.instance).is_err());
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn unsafe_snapshot_never_becomes_a_recovery_baseline() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        let temp = tempfile::tempdir().unwrap();
        let old = managed_node(&temp);
        old.install_registration(initial_config(&old), 0).unwrap();
        let path = old.settings.dir.join("node_snapshot.json");
        let start = || Node::prepare(restart(&old, &old.settings.token), None, 21117, "",
            Arc::new(RelayControl::new(true)));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(start().is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let target = path.with_extension("original");
        std::fs::rename(&path, &target).unwrap();
        symlink(&target, &path).unwrap();
        assert!(start().is_err());
    }

    #[tokio::test]
    async fn http_denial_after_token_rotation_drains_without_reregistering() {
        for status in ["401 Unauthorized", "403 Forbidden"] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let temp = tempfile::tempdir().unwrap();
            let mut old = managed_node(&temp);
            Arc::get_mut(&mut old).unwrap().settings.url =
                format!("http://{}", listener.local_addr().unwrap());
            let mut cfg = initial_config(&old);
            old.install_registration(cfg.clone(), 0).unwrap();
            let mut sync = Sync::new(old.clone()).unwrap();
            sync.confirm(false, 0, true).unwrap();
            let settings = Settings {
                uid: old.settings.uid.clone(), url: old.settings.url.clone(),
                dir: old.settings.dir.clone(), token: "b".repeat(48),
            };
            let new = Node::prepare(settings, None, 21117, "", Arc::new(RelayControl::new(true))).unwrap();
            cfg.config_version += 1;
            new.install_registration(cfg, 0).unwrap();
            let path = old.settings.dir.join("node_snapshot.json");
            let before = std::fs::read(&path).unwrap();

            crate::relay_server::tests::assert_listener_drain(old.control.clone(), async {
                // Web rejects the old bearer before the config handler can reply.
                let err = poll_get(&mut sync, &listener, status).await.unwrap_err();
                assert!(matches!(err, Failure::OwnershipConflict));
                assert!(old.state().ownership_conflict);
                assert!(old.superseded());
                let backoff = sync.backoff;
                tokio::time::timeout(Duration::from_secs(1), sync.retry(err)).await.unwrap();
                assert_eq!(sync.backoff, backoff);
            }).await;
            assert!(old.heartbeat_context().is_none());
            assert!(old.report_generation().is_none());
            sync.registered = false;
            assert!(sync.request().is_none());
            tokio::time::timeout(Duration::from_secs(1), sync.register_until_ready()).await.unwrap();
            assert!(tokio::time::timeout(Duration::from_millis(50), listener.accept()).await.is_err());
            assert_eq!(std::fs::read(path).unwrap(), before);
            assert!(new.control.accepting_new_pairs());
        }
    }

    #[tokio::test]
    async fn superseded_get_drains_without_revoking_the_snapshot_during_registration() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let temp = tempfile::tempdir().unwrap();
        let old = local_node(&temp, &listener);
        old.install_registration(initial_config(&old), 0).unwrap();
        let mut sync = Sync::new(old.clone()).unwrap();
        sync.confirm(false, 0, true).unwrap();
        let new = prepare(restart(&old, &old.settings.token));
        let path = old.settings.dir.join("node_snapshot.json");
        let before = std::fs::read(&path).unwrap();

        // Web has accepted the new boot, but the POST response is still in flight.
        let mut replacement = Sync::new(new.clone()).unwrap();
        register_over_http(&mut replacement, &listener, async {
            let status = "409 Conflict\r\nX-IDesk-Boot-Superseded: 1";
            let err = poll_get(&mut sync, &listener, status).await.unwrap_err();
            assert!(old.superseded());
            assert!(!old.control.accepting_new_pairs());
            assert!(old.heartbeat_context().is_none());
            assert!(old.report_generation().is_none());
            assert_eq!(std::fs::read(&path).unwrap(), before);
            sync.retry(err).await;
            assert!(sync.request().is_none());
        }).await.unwrap();
        assert!(new.control.accepting_new_pairs());
        let saved = Snapshot::load(&new.settings, &new.instance).unwrap().unwrap();
        assert!(!saved.revoked);
        assert_eq!(serde_json::to_value(&saved).unwrap()["boot_id"], new.boot_id);
    }

    #[tokio::test]
    async fn unmarked_config_conflict_still_requires_registration() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let temp = tempfile::tempdir().unwrap();
        let node = local_node(&temp, &listener);
        node.install_registration(initial_config(&node), 0).unwrap();
        let mut sync = Sync::new(node.clone()).unwrap();
        sync.confirm(false, 0, true).unwrap();
        assert!(matches!(poll_get(&mut sync, &listener, "409 Conflict").await, Err(Failure::Identity)));
        assert!(!node.superseded());
        assert!(!node.control.accepting_new_pairs());
        assert!(Snapshot::load(&node.settings, &node.instance).unwrap().unwrap().revoked);
        assert_eq!(sync.request().unwrap().0.build().unwrap().method(), reqwest::Method::POST);
    }

    #[tokio::test]
    async fn http_denial_on_owned_volume_pauses_and_allows_registration_after_backoff() {
        use hbb_common::futures_util::poll;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let temp = tempfile::tempdir().unwrap();
        let mut node = managed_node(&temp);
        Arc::get_mut(&mut node).unwrap().settings.url =
            format!("http://{}", listener.local_addr().unwrap());
        node.install_registration(initial_config(&node), 0).unwrap();
        let mut sync = Sync::new(node.clone()).unwrap();
        sync.confirm(false, 0, true).unwrap();
        let err = poll_get(&mut sync, &listener, "401 Unauthorized").await.unwrap_err();
        assert!(matches!(err, Failure::Denied));
        assert!(!node.superseded());
        assert!(!node.control.accepting_new_pairs());
        assert!(Snapshot::load(&node.settings, &node.instance).unwrap().unwrap().revoked);
        let backoff = sync.backoff;
        {
            let mut retry = Box::pin(sync.retry(err));
            assert!(poll!(&mut retry).is_pending());
        }
        assert_eq!(sync.backoff, backoff * 2);
        let request = sync.request().unwrap().0.build().unwrap();
        assert_eq!(request.method(), reqwest::Method::POST);
        assert_eq!(request.url().path(), "/api/relay-node/register");
    }

    #[tokio::test]
    async fn not_modified_requires_the_exact_observed_snapshot_under_lock() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        for change in ["newer", "content", "revoked", "missing", "invalid"] {
            let temp = tempfile::tempdir().unwrap();
            let mut node = managed_node(&temp);
            Arc::get_mut(&mut node).unwrap().settings.url =
                format!("http://{}", listener.local_addr().unwrap());
            let mut cfg = initial_config(&node);
            node.install_registration(cfg.clone(), 0).unwrap();
            let mut sync = Sync::new(node.clone()).unwrap();
            sync.confirm(false, 0, true).unwrap();
            let writer = Writer::acquire(&node.settings.dir).unwrap();
            assert!(matches!(poll_get(&mut sync, &listener, "304 Not Modified").await, Err(Failure::Storage)));
            assert!(!node.superseded());
            drop(writer);
            assert!(poll_get(&mut sync, &listener, "304 Not Modified").await.unwrap());
            assert!(node.control.accepting_new_pairs());
            let path = node.settings.dir.join("node_snapshot.json");
            match change {
                "missing" => std::fs::remove_file(&path).unwrap(),
                "invalid" => std::fs::write(&path, b"broken").unwrap(),
                _ => {
                    if change == "content" {
                        cfg.enabled = false;
                    } else if change == "newer" {
                        cfg.config_version += 1;
                    }
                    let mut disk = Snapshot::new(&node.settings, &node.instance, &node.boot_id, cfg).unwrap();
                    disk.revoked = change == "revoked";
                    disk.save(&node.settings.dir).unwrap();
                }
            }
            let before = std::fs::read(&path).ok();
            assert!(matches!(poll_get(&mut sync, &listener, "304 Not Modified").await,
                Err(Failure::OwnershipConflict)), "{change}");
            assert!(node.superseded());
            assert!(!node.control.accepting_new_pairs());
            assert!(node.heartbeat_context().is_none());
            assert!(node.report_generation().is_none());
            assert!(sync.request().is_none());
            node.deny();
            assert_eq!(std::fs::read(&path).ok(), before, "{change}");
        }
    }

    #[tokio::test]
    async fn ownership_conflict_before_heartbeat_cannot_reclaim_the_replacement_boot() {
        let temp = tempfile::tempdir().unwrap();
        let old = managed_node(&temp);
        let mut cfg = initial_config(&old);
        old.install_registration(cfg.clone(), 0).unwrap();
        let mut sync = Sync::new(old.clone()).unwrap();
        sync.confirm(false, 0, true).unwrap();
        let registration = old.report_generation().unwrap();
        let (lease, _, _) = old.heartbeat_context().unwrap();
        let (get, generation) = sync.request().unwrap();
        let get = get.build().unwrap();
        assert_eq!(get.method(), reqwest::Method::GET);
        assert!(!get.headers().contains_key("x-idesk-session-boot-capability"));

        let new = managed_node(&temp);
        assert_eq!(old.instance, new.instance);
        assert_ne!(old.boot_id, new.boot_id);
        cfg.config_version += 1;
        new.install_registration(cfg.clone(), 0).unwrap();
        let mut replacement = Sync::new(new.clone()).unwrap();
        replacement.confirm(false, 0, true).unwrap();
        let path = new.settings.dir.join("node_snapshot.json");
        let before = std::fs::read(&path).unwrap();

        let err = old.install(cfg, generation).unwrap_err();
        assert!(matches!(err, Failure::OwnershipConflict));
        assert!(!old.control.accepting_new_pairs());
        assert!(old.heartbeat_context().is_none());
        assert_eq!(old.report_generation(), None);
        old.report_denied(registration);
        let backoff = sync.backoff;
        // Permanent loss preempts backoff, even with a stale rebind permit.
        old.register_again.notify_one();
        {
            use hbb_common::futures_util::poll;
            let mut retry = Box::pin(sync.retry(err));
            assert!(poll!(&mut retry).is_ready());
        }
        assert_eq!(sync.backoff, backoff);
        assert!(sync.registered);
        assert!(sync.request().is_none());
        assert!(matches!(sync.poll().await, Err(Failure::OwnershipConflict)));
        assert!(matches!(sync.confirm(true, generation, true), Err(Failure::OwnershipConflict)));
        assert!(matches!(sync.confirm(false, generation, true), Err(Failure::OwnershipConflict)));
        assert!(!old.state().saved.as_ref().unwrap().revoked);
        assert!(old.superseded());

        let mut headers = header::HeaderMap::new();
        headers.insert("x-idesk-boot-superseded", header::HeaderValue::from_static("1"));
        old.heartbeat_response(lease, StatusCode::CONFLICT, &headers);
        assert!(old.superseded());
        assert!(sync.request().is_none());
        assert!(new.heartbeat_context().is_some());
        assert!(new.report_generation().is_some());
        assert!(new.control.accepting_new_pairs());
        assert_eq!(std::fs::read(path).unwrap(), before);
    }

    #[test]
    fn external_changes_block_both_inflight_updates_and_subsequent_registrations() {
        for change in ["newer", "content", "key", "revoked", "token", "instance", "missing", "invalid"] {
            let temp = tempfile::tempdir().unwrap();
            let node = managed_node(&temp);
            let cfg = initial_config(&node);
            node.install(cfg.clone(), 0).unwrap();
            let path = node.settings.dir.join("node_snapshot.json");
            let mut disk = cfg.clone();
            let mut value = Snapshot::new(&node.settings, &node.instance, &node.boot_id, disk.clone()).unwrap();
            match change {
                "newer" | "content" | "key" => {
                    match change {
                        "newer" => disk.config_version += 1,
                        "content" => disk.enabled = false,
                        _ => disk.public_key = base64::encode([8; 32]),
                    }
                    value = Snapshot::new(&node.settings, &node.instance, &node.boot_id, disk).unwrap();
                }
                "revoked" => value.revoked = true,
                "token" => {
                    let other = Settings {
                        uid: node.settings.uid.clone(), url: node.settings.url.clone(),
                        dir: node.settings.dir.clone(), token: "b".repeat(48),
                    };
                    value = Snapshot::new(&other, &node.instance, &node.boot_id, disk).unwrap();
                }
                "instance" => {
                    std::fs::write(node.settings.dir.join("instance_uid"),
                        uuid::Uuid::new_v4().to_string()).unwrap();
                }
                "missing" => std::fs::remove_file(&path).unwrap(),
                "invalid" => std::fs::write(&path, b"broken").unwrap(),
                _ => unreachable!(),
            }
            if !matches!(change, "missing" | "invalid" | "instance") {
                value.save(&node.settings.dir).unwrap();
            }
            let before = std::fs::read(&path).ok();
            assert!(matches!(node.install(cfg.clone(), 0), Err(Failure::OwnershipConflict)), "{change}");
            let mut disable = cfg;
            disable.config_version += 2;
            disable.enabled = false;
            assert!(matches!(node.install(disable.clone(), 0), Err(Failure::OwnershipConflict)), "{change}");
            node.deny();
            assert_eq!(node.state().denied_generation, 0, "{change}");
            assert!(matches!(node.install_registration(disable, 0), Err(Failure::OwnershipConflict)), "{change}");
            assert_eq!(std::fs::read(path).ok(), before, "{change}");
        }
    }

    #[test]
    fn token_rotation_needs_a_new_registration_and_the_unchanged_original_snapshot() {
        for replaced in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let first = managed_node(&temp);
            let mut cfg = initial_config(&first);
            first.install(cfg.clone(), 0).unwrap();
            let settings = Settings {
                uid: first.settings.uid.clone(), url: first.settings.url.clone(),
                dir: first.settings.dir.clone(), token: "b".repeat(48),
            };
            let next = Node::prepare(settings, None, 21117, "", Arc::new(RelayControl::new(true))).unwrap();
            assert!(next.state().saved.is_none());
            assert!(matches!(next.install(cfg.clone(), 0), Err(Failure::Denied)));
            if replaced {
                cfg.config_version += 1;
                first.install(cfg.clone(), 0).unwrap();
                assert!(matches!(next.install_registration(cfg, 0), Err(Failure::OwnershipConflict)));
                assert!(Snapshot::load(&first.settings, &first.instance).unwrap().is_some());
            } else {
                next.install_registration(cfg.clone(), 0).unwrap();
                assert!(matches!(first.install(cfg, 0), Err(Failure::OwnershipConflict)));
                assert!(Snapshot::load(&next.settings, &next.instance).unwrap().is_some());
            }
        }
    }

    #[test]
    fn restart_only_recovers_a_known_revocation_via_authenticated_registration() {
        let temp = tempfile::tempdir().unwrap();
        let first = managed_node(&temp);
        let cfg = initial_config(&first);
        first.install(cfg.clone(), 0).unwrap();
        first.deny();
        let node = managed_node(&temp);
        assert!(node.state().saved.as_ref().unwrap().revoked);
        assert!(matches!(node.install(cfg.clone(), 0), Err(Failure::Denied)));
        node.install_registration(cfg, 0).unwrap();
        assert!(node.control.accepting_new_pairs());
        assert!(!Snapshot::load(&node.settings, &node.instance).unwrap().unwrap().revoked);
    }

    #[test]
    fn rejected_updates_never_replace_a_good_snapshot_or_reopen_after_denial() {
        let temp = tempfile::tempdir().unwrap();
        let node = managed_node(&temp);
        let cfg = initial_config(&node);
        node.install(cfg.clone(), 0).unwrap();
        assert!(node.control.accepts(0));
        let load = || Snapshot::load(&node.settings, &node.instance).unwrap().unwrap();
        let mut update = cfg.clone();
        update.config_version = 4;
        update.public_key = base64::encode([8; 32]);
        assert!(matches!(node.install(update.clone(), 0), Err(Failure::Identity)));
        update.public_key = cfg.public_key.clone();
        update.limits.total = 0;
        assert!(matches!(node.install(update.clone(), 0), Err(Failure::Invalid)));
        update.limits.total = 64;
        update.listen.port = 32117;
        assert!(matches!(node.install(update.clone(), 0), Err(Failure::Restart)));
        assert_eq!(load().config, cfg);
        assert!(node.control.accepts(0));
        node.deny();
        update.listen.port = 21117;
        assert!(matches!(node.install(update.clone(), 0), Err(Failure::Denied)));
        assert!(load().revoked);
        assert!(!node.control.accepts(1));
        assert!(matches!(node.install_registration(update.clone(), 0), Err(Failure::Denied)));
        assert!(matches!(node.install(update.clone(), 1), Err(Failure::Denied)));
        node.install_registration(update.clone(), 1).unwrap();
        assert!(node.control.accepts(1));
        update.enabled = false;
        update.config_version += 1;
        node.install(update, 1).unwrap();
        assert!(!load().config.enabled);
        assert!(!node.control.accepts(2));
    }

    #[tokio::test]
    async fn session_reports_are_bound_to_one_registration_even_without_heartbeats() {
        let temp = tempfile::tempdir().unwrap();
        let node = managed_node(&temp);
        let mut cfg = initial_config(&node);
        cfg.listen.host = Some("::".parse().unwrap());
        assert!(node.listen.matches(&cfg.listen));
        assert!(!node.listen.matches(&super::super::Listen {
            host: Some("127.0.0.1".parse().unwrap()), port: 21117,
        }));
        node.install(cfg.clone(), 0).unwrap();
        let mut sync = Sync::new(node.clone()).unwrap();
        assert_eq!(node.report_generation(), None);
        sync.confirm(false, 0, false).unwrap();
        let previous = node.report_generation().unwrap();
        sync.confirm(false, 0, false).unwrap();
        let current = node.report_generation().unwrap();
        assert_ne!(previous, current);
        node.report_denied(previous);
        assert!(node.control.accepting_new_pairs());
        node.report_denied(current);
        assert_eq!(node.report_generation(), None);
        assert!(!node.control.accepting_new_pairs());
        tokio::time::timeout(Duration::from_millis(500), node.register_again.notified())
            .await.unwrap();
        node.report_denied(current);
        assert_eq!(node.state().denied_generation, 1);
        assert!(matches!(node.install(cfg.clone(), 1), Err(Failure::Denied)));
        node.install_registration(cfg, 1).unwrap();
        sync.confirm(false, 1, false).unwrap();
        node.report_denied(current);
        assert!(node.control.accepting_new_pairs());
    }

    #[test]
    fn retry_after_is_bounded() {
        assert_eq!(retry_after("10"), 10);
        assert_eq!(retry_after("invalid"), 0);
        assert_eq!(retry_after("600"), MAX_BACKOFF);
        assert_eq!(retry_after("Wed, 21 Oct 2015 07:28:00 GMT"), 0);
    }

    #[tokio::test]
    async fn registration_advertises_boot_bound_session_reports_alongside_heartbeats() {
        let temp = tempfile::tempdir().unwrap();
        let node = managed_node(&temp);
        let mut sync = Sync::new(node.clone()).unwrap();
        let request = sync.request().unwrap().0.build().unwrap();
        assert_eq!(request.method(), reqwest::Method::POST);
        assert_eq!(request.url().path(), "/api/relay-node/register");
        assert_eq!(request.headers()["x-idesk-boot-id"], node.boot_id.as_str());
        assert_eq!(request.headers()["x-idesk-heartbeat-capability"], "1");
        assert_eq!(request.headers()["x-idesk-session-boot-capability"], "1");
    }

    #[tokio::test]
    async fn a_snapshot_and_a_get_never_grant_a_boot_binding() {
        let temp = tempfile::tempdir().unwrap();
        let first = managed_node(&temp);
        first.install(initial_config(&first), 0).unwrap();
        let node = managed_node(&temp);
        assert_ne!(node.boot_id, first.boot_id);
        assert_eq!(node.instance, first.instance);
        assert!(node.state().saved.is_some());
        let mut sync = Sync::new(node.clone()).unwrap();
        assert!(node.heartbeat_context().is_none());
        let register = sync.request().unwrap().0.build().unwrap();
        assert_eq!(register.method(), reqwest::Method::POST);
        assert_eq!(register.headers()["x-idesk-boot-id"], node.boot_id.as_str());
        assert_eq!(register.headers()["x-idesk-heartbeat-capability"], "1");
        assert_eq!(register.headers()["x-idesk-session-boot-capability"], "1");
        // Old POST, then a live upgrade advertised via GET (also on 304).
        assert!(!sync.confirm(false, 0, false).unwrap());
        assert!(!sync.confirm(true, 0, true).unwrap());
        assert!(node.heartbeat_context().is_none());
        assert_eq!(sync.request().unwrap().0.build().unwrap().method(), reqwest::Method::POST);
        // A broken GET-only advertisement must not spin.
        sync.confirm(false, 0, false).unwrap();
        assert!(sync.confirm(true, 0, true).unwrap());
        assert!(node.heartbeat_context().is_none());
        sync.confirm(true, 0, false).unwrap();
        assert!(!sync.confirm(true, 0, true).unwrap());
        sync.confirm(false, 0, true).unwrap();
        assert!(node.heartbeat_context().is_some());
        sync.confirm(true, 0, false).unwrap();
        assert!(node.heartbeat_context().is_none());
    }

    #[tokio::test]
    async fn superseded_boot_drains_without_rebinding_or_touching_the_replacement_snapshot() {
        let temp = tempfile::tempdir().unwrap();
        let node = managed_node(&temp);
        let mut config = initial_config(&node);
        node.install(config.clone(), 0).unwrap();
        let mut sync = Sync::new(node.clone()).unwrap();
        sync.confirm(false, 0, true).unwrap();
        let registration = node.report_generation().unwrap();
        let (lease, _, _) = node.heartbeat_context().unwrap();
        let (_, generation) = sync.request().unwrap();

        let replacement = managed_node(&temp);
        assert_ne!(node.boot_id, replacement.boot_id);
        config.config_version += 1;
        replacement.install(config.clone(), 0).unwrap();
        let path = node.settings.dir.join("node_snapshot.json");
        let before = std::fs::read(&path).unwrap();
        let mut headers = header::HeaderMap::new();
        headers.insert("x-idesk-boot-superseded", header::HeaderValue::from_static("1"));
        node.heartbeat_response(lease, StatusCode::OK, &headers);
        assert!(!node.superseded());
        node.heartbeat_response(lease, StatusCode::CONFLICT, &headers);
        assert!(node.superseded());
        assert!(!node.control.accepting_new_pairs());
        assert!(node.heartbeat_context().is_none());
        assert!(!node.state().binding.rebind_requested());
        assert!(node.report_generation().is_none());
        assert!(!node.state().reporting);
        assert!(sync.request().is_none());
        assert!(matches!(sync.confirm(true, generation, true), Err(Failure::Denied)));
        assert!(matches!(sync.confirm(false, generation, true), Err(Failure::Denied)));
        config.config_version += 1;
        assert!(matches!(node.install(config, generation), Err(Failure::Denied)));
        node.report_denied(registration);
        node.deny();
        sync.registered = false;
        assert!(sync.request().is_none());
        tokio::time::timeout(Duration::from_millis(500), sync.run()).await.unwrap();
        assert!(!node.control.accepting_new_pairs());
        assert!(!node.state().saved.as_ref().unwrap().revoked);
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(replacement.control.accepting_new_pairs());
    }

    #[tokio::test]
    async fn heartbeat_conflict_beats_inflight_get_and_an_old_denial_cannot_revoke_a_rebind() {
        let temp = tempfile::tempdir().unwrap();
        let node = managed_node(&temp);
        node.install(initial_config(&node), 0).unwrap();
        let mut sync = Sync::new(node.clone()).unwrap();
        sync.confirm(false, 0, true).unwrap();
        let (lease, _, _) = node.heartbeat_context().unwrap();
        assert_eq!(sync.request().unwrap().0.build().unwrap().method(), reqwest::Method::GET);
        let path = node.settings.dir.join("node_snapshot.json");
        let before = std::fs::read(&path).unwrap();
        let mut headers = header::HeaderMap::new();
        assert_eq!(node.heartbeat_response(lease, StatusCode::CONFLICT, &headers), Duration::from_secs(10));
        assert!(!node.superseded());
        assert!(node.state().binding.rebind_requested());
        assert!(node.control.accepting_new_pairs());
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert!(node.heartbeat_context().is_none());
        assert!(!sync.confirm(true, 0, true).unwrap());
        assert_eq!(sync.request().unwrap().0.build().unwrap().method(), reqwest::Method::POST);
        assert!(node.heartbeat_context().is_none());
        sync.confirm(false, 0, true).unwrap();
        let (next, _, _) = node.heartbeat_context().unwrap();
        assert_ne!(lease, next);
        node.heartbeat_response(lease, StatusCode::FORBIDDEN, &headers);
        headers.insert(header::RETRY_AFTER, header::HeaderValue::from_static("90"));
        assert_eq!(node.heartbeat_response(next, StatusCode::TOO_MANY_REQUESTS, &headers),
            Duration::from_secs(90));
        node.heartbeat_response(next, StatusCode::SERVICE_UNAVAILABLE, &headers);
        assert!(node.control.accepting_new_pairs());
        node.heartbeat_response(next, StatusCode::UNAUTHORIZED, &headers);
        assert!(!node.control.accepting_new_pairs());
        assert!(node.heartbeat_context().is_none());
        assert!(matches!(sync.confirm(true, 0, true), Err(Failure::Denied)));
    }
}
