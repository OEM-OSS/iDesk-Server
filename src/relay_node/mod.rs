//! Managed relay lifecycle. Legacy hbbr never enters this module.
pub(crate) mod config;
mod heartbeat;
pub(crate) mod metrics;
mod procfs;
mod snapshot;
mod sync;

pub(crate) use sync::MAX_BACKOFF;

use crate::relay_server::RelayControl;
use config::{fingerprint, Listen, Settings};
use hbb_common::{log, tokio, ResultType};
use snapshot::Snapshot;
use std::{
    net::IpAddr,
    sync::{Arc, Mutex, MutexGuard},
    time::Instant,
};

struct Current {
    saved: Option<Snapshot>,
    // A report can revoke the token while a configuration GET is in flight.
    // A reply from before that rejection may never reopen the gate.
    denied_generation: u64,
    registration: u64,
    reporting: bool,
    // Process-local only. A replacement boot may already own this same volume.
    superseded: bool,
    // Ephemeral: a saved configuration never authorizes a heartbeat.
    binding: heartbeat::Binding,
}

pub(crate) struct Node {
    settings: Settings,
    instance: String,
    pub(crate) boot_id: String,
    started: Instant,
    heartbeat_ready: tokio::sync::Notify,
    register_again: tokio::sync::Notify,
    listen: Listen,
    pinned: Option<String>,
    current: Mutex<Current>,
    control: Arc<RelayControl>,
}

impl Node {
    pub(crate) fn prepare(
        settings: Settings,
        bind: Option<IpAddr>,
        port: u16,
        key: &str,
        control: Arc<RelayControl>,
    ) -> ResultType<Arc<Self>> {
        let mut pinned = if key.is_empty() { None } else { Some(fingerprint(key)?) };
        let instance = snapshot::instance_uid(&settings.dir)?;
        let listen = Listen {
            host: bind,
            port,
        };
        let saved = match Snapshot::load(&settings, &instance) {
            Ok(Some(mut saved)) if pinned.as_ref().map_or(true, |pin| pin == &saved.key_fingerprint) => {
                pinned = Some(saved.key_fingerprint.clone());
                if !listen.matches(&saved.config.listen) {
                    log::warn!("Relay node: saved listener does not match this deployment");
                    saved.revoked = true;
                }
                Some(saved)
            }
            Ok(None) => None,
            _ => {
                log::warn!("Relay node: unusable snapshot, waiting for online registration");
                None
            }
        };
        Ok(Arc::new(Self {
            settings,
            instance,
            boot_id: uuid::Uuid::new_v4().to_string(),
            started: Instant::now(),
            heartbeat_ready: tokio::sync::Notify::new(),
            register_again: tokio::sync::Notify::new(),
            listen,
            pinned,
            current: Mutex::new(Current {
                saved,
                denied_generation: 0,
                registration: 0,
                reporting: false,
                superseded: false,
                binding: heartbeat::Binding::default(),
            }),
            control,
        }))
    }

    fn state(&self) -> MutexGuard<'_, Current> {
        self.current.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn superseded(&self) -> bool {
        self.state().superseded
    }

    fn deny(&self) {
        self.deny_locked(&mut self.state());
    }

    pub(crate) fn report_generation(&self) -> Option<u64> {
        let current = self.state();
        (current.reporting && !current.binding.rebind_requested()
            && current.saved.as_ref().is_some_and(|s| !s.revoked))
            .then_some(current.registration)
    }

    pub(crate) fn report_denied(&self, generation: u64) {
        let mut current = self.state();
        if current.reporting && !current.binding.rebind_requested()
            && current.registration == generation
        {
            self.deny_locked(&mut current);
        }
    }

    fn deny_locked(&self, current: &mut Current) {
        if current.superseded {
            return;
        }
        current.binding.pause();
        self.control.pause();
        current.denied_generation = current.denied_generation.wrapping_add(1);
        current.reporting = false;
        self.register_again.notify_one();
        if let Some(saved) = current.saved.as_mut() {
            if saved.revoked {
                return;
            }
            saved.revoked = true;
            if saved.save(&self.settings.dir).is_err() {
                self.discard_stale();
            }
        }
        log::warn!("Relay node: access denied, new pairs paused");
    }

    fn discard_stale(&self) {
        if snapshot::invalidate(&self.settings.dir).is_err() {
            log::error!("Relay node: cannot invalidate previous snapshot, check storage before restart");
        } else {
            log::warn!("Relay node: invalidated previous snapshot after failed save");
        }
    }

    /// Run before binding any socket. The first applied-version acknowledgement
    /// is sent by start() only once both listeners are ready.
    pub(crate) async fn initialize(self: &Arc<Self>) -> ResultType<sync::Sync> {
        let mut sync = sync::Sync::new(self.clone())?;
        {
            let state = self.state();
            if state.superseded {
                hbb_common::bail!("Relay node boot superseded");
            }
            if let Some(saved) = state.saved.as_ref().filter(|s| !s.revoked) {
                self.control.apply(&saved.config);
                log::info!("Relay node: restored configuration version {}", saved.config.config_version);
                return Ok(sync);
            }
        }
        log::info!("Relay node: waiting for an authenticated configuration before listening");
        sync.register_until_ready().await;
        Ok(sync)
    }

    pub(crate) fn public_key(&self) -> ResultType<String> {
        use hbb_common::anyhow::Context;
        self.state().saved.as_ref().filter(|s| !s.revoked)
            .map(|s| s.config.public_key.clone())
            .context("Relay node has no validated service identity")
    }

    pub(crate) fn start(self: Arc<Self>, sync: sync::Sync) {
        crate::relay_report::start_node(
            self.settings.url.clone(),
            self.settings.token.clone(),
            self.instance.clone(),
            self,
        );
        tokio::spawn(sync.run());
    }
}

impl Listen {
    fn matches(&self, requested: &Self) -> bool {
        self.port == requested.port && match (self.host, requested.host) {
            (_, None) => true,
            (None, Some(host)) => host.is_unspecified(),
            (Some(bound), Some(host)) => bound == host,
        }
    }
}
