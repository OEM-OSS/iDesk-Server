//! One serial poller. Data forwarding never waits for an HTTP request.
use super::{
    config::Config,
    snapshot::{Snapshot, MAX_BODY},
    Node,
};
use hbb_common::{log, tokio::time::sleep, ResultType};
use reqwest::{header, redirect::Policy, Client, RequestBuilder, Response, StatusCode};
use std::{sync::Arc, time::Duration};

const MAX_BACKOFF: u64 = 300;

#[derive(Debug, Clone, Copy)]
enum Failure {
    Unavailable,
    Denied,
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
            Self::Identity => "identity-conflict",
            Self::Restart => "restart-required",
            Self::Invalid => "invalid-config",
            Self::Storage => "storage-failure",
            Self::Throttled(_) => "rate-limited",
        }
    }
}

fn retry_after(value: &str) -> u64 {
    value.parse::<u64>().ok().or_else(|| {
        let at = chrono::DateTime::parse_from_rfc2822(value).ok()?.timestamp();
        Some(at.saturating_sub(chrono::Utc::now().timestamp()).max(0) as u64)
    }).unwrap_or_default().min(MAX_BACKOFF)
}

pub(crate) struct Sync {
    node: Arc<Node>,
    client: Client,
    registered: bool,
    last_error: Option<Failure>,
    backoff: u64,
}

impl Sync {
    pub(super) fn new(node: Arc<Node>) -> ResultType<Self> {
        let mut client = Client::builder()
            .redirect(Policy::none())
            .timeout(Duration::from_secs(10))
            .user_agent(format!("idesk-server/{}", crate::version::VERSION));
        if node.settings.url.starts_with("http://") {
            client = client.no_proxy();
        }
        let client = client.build()?;
        Ok(Self { node, client, registered: false, last_error: None, backoff: 5 })
    }

    pub(super) async fn register_until_ready(&mut self) {
        while !self.registered {
            if let Err(error) = self.poll().await {
                self.retry(error).await;
            }
        }
    }

    pub(super) async fn run(mut self) {
        loop {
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
                        sleep(Duration::from_millis(seconds * 1_000 + jitter)).await;
                    }
                }
                Err(error) => self.retry(error).await,
            }
        }
    }

    async fn retry(&mut self, error: Failure) {
        let delay = match error {
            Failure::Throttled(seconds) => self.backoff.max(seconds),
            _ => self.backoff,
        };
        if matches!(error, Failure::Denied | Failure::Identity) {
            self.registered = false;
        }
        self.last_error = Some(error);
        self.backoff = (self.backoff * 2).min(MAX_BACKOFF);
        log::warn!("Relay node: {}, retrying after {delay}s", error.code());
        sleep(Duration::from_secs(delay)).await;
    }

    fn request(&mut self) -> (RequestBuilder, u64) {
        let node = &self.node;
        let state = node.state();
        let current = state.saved.as_ref();
        let applied = current.filter(|s| !s.revoked).map_or(0, |s| s.config.config_version);
        let key = current.map(|s| &s.key_fingerprint).or(node.pinned.as_ref());
        if applied == 0 {
            self.registered = false;
        }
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
                .json(&serde_json::json!({
                    "node_uid": node.settings.uid,
                    "instance_uid": node.instance,
                    "version": crate::version::VERSION,
                    "platform": format!("{}-{arch}", std::env::consts::OS),
                    "listen_host": node.listen.host,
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
            .header("X-IDesk-Instance", node.instance.as_str());
        (request, state.denied_generation)
    }

    async fn poll(&mut self) -> Result<bool, Failure> {
        let (request, generation) = self.request();
        let response = request.send().await.map_err(|_| Failure::Unavailable)?;
        let was_registered = self.registered;
        match response.status() {
            StatusCode::OK => {
                let config = read_config(response).await?;
                self.node.install(config, generation)?;
                self.registered = true;
                Ok(was_registered)
            }
            StatusCode::NOT_MODIFIED if was_registered => Ok(true),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                self.node.deny();
                Err(Failure::Denied)
            }
            StatusCode::CONFLICT => Err(Failure::Identity),
            StatusCode::UNPROCESSABLE_ENTITY => Err(Failure::Invalid),
            StatusCode::TOO_MANY_REQUESTS => {
                let seconds = response.headers().get(header::RETRY_AFTER)
                    .and_then(|v| v.to_str().ok()).map_or(0, retry_after);
                Err(Failure::Throttled(seconds))
            }
            _ => Err(Failure::Unavailable),
        }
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
    fn install(&self, config: Config, generation: u64) -> Result<(), Failure> {
        let next = Snapshot::new(&self.settings, &self.instance, config)
            .map_err(|_| Failure::Invalid)?;
        let mut state = self.state();
        if generation != state.denied_generation {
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
            if !current.revoked && current.config == next.config {
                return Ok(());
            }
        }
        if !self.listen.matches(&next.config.listen) {
            // A valid disable must still take effect if the administrator
            // changed the listener as part of the same edit.
            if !next.config.enabled {
                drop(state);
                self.deny();
            }
            return Err(Failure::Restart);
        }
        if !next.config.enabled {
            self.control.pause();
        }
        if next.save(&self.settings.dir).is_err() {
            if !next.config.enabled {
                if let Some(current) = &mut state.saved {
                    current.revoked = true;
                }
                self.discard_stale();
            }
            return Err(Failure::Storage);
        }
        self.control.apply(&next.config);
        log::info!("Relay node: applied configuration version {}, enabled={}",
            next.config.config_version, next.config.enabled);
        state.saved = Some(next);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{relay_node::config::Settings, relay_server::RelayControl};

    #[test]
    fn rejected_updates_never_replace_a_good_snapshot_or_reopen_after_denial() {
        let temp = tempfile::tempdir().unwrap();
        let node = Node::prepare(
            Settings {
                url: "https://console.example".into(),
                uid: uuid::Uuid::new_v4().to_string(),
                dir: temp.path().join("relay"),
                token: "x".repeat(48),
            },
            None,
            21117,
            "",
            Arc::new(RelayControl::new(true)),
        ).unwrap();
        let cfg: Config = serde_json::from_value(serde_json::json!({
            "schema": 1, "node_uid": node.settings.uid, "name": "relay", "enabled": true,
            "config_version": 3, "public_key": base64::encode([7; 32]), "relay_group": "default",
            "advertise": {"host":"relay.example.org", "port":32117},
            "listen": {"host":"0.0.0.0", "port":21117}, "poll_interval":15,
            "limits": {"single":128, "total":1024, "slowDown":true,
                       "slowAfter":30, "slowAbove":66, "slowTo":32}
        })).unwrap();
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
        node.install(update.clone(), 1).unwrap();
        assert!(node.control.accepts(1));
        update.enabled = false;
        update.config_version += 1;
        node.install(update, 1).unwrap();
        assert!(!load().config.enabled);
        assert!(!node.control.accepts(2));
    }

    #[test]
    fn retry_after_is_bounded() {
        assert_eq!(retry_after("10"), 10);
        assert_eq!(retry_after("invalid"), 0);
        assert_eq!(retry_after("600"), MAX_BACKOFF);
        assert_eq!(retry_after("Wed, 21 Oct 2015 07:28:00 GMT"), 0);
    }
}
