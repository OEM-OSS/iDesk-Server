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
    // Exact last observation at startup or after our own successful writes.
    // Local pause/revocation alone does not establish ownership on disk.
    observed: Option<Snapshot>,
    // A report can revoke the token while a configuration GET is in flight.
    // A reply from before that rejection may never reopen the gate.
    denied_generation: u64,
    registration: u64,
    reporting: bool,
    // Once another writer changes the volume, only a fresh process can
    // establish a new observation. A disk conflict is not a token revocation.
    ownership_conflict: bool,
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
        let observed = Snapshot::read_candidate(&settings, &instance).unwrap_or_else(|_| {
            log::warn!("Relay node: cannot verify snapshot, waiting for online registration");
            None
        });
        let saved = match observed.as_ref() {
            Some(disk) if disk.is_bound(&settings, &instance)
                && pinned.as_ref().map_or(true, |pin| pin == &disk.key_fingerprint) =>
            {
                let mut saved = disk.clone();
                pinned = Some(saved.key_fingerprint.clone());
                if !listen.matches(&saved.config.listen) {
                    log::warn!("Relay node: saved listener does not match this deployment");
                    saved.revoked = true;
                }
                Some(saved)
            }
            None => None,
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
                observed,
                denied_generation: 0,
                registration: 0,
                reporting: false,
                ownership_conflict: false,
                superseded: false,
                binding: heartbeat::Binding::default(),
            }),
            control,
        }))
    }

    fn state(&self) -> MutexGuard<'_, Current> {
        self.current.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(crate) fn superseded(&self) -> bool {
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

    fn supersede_locked(&self, current: &mut Current) {
        if current.superseded {
            return;
        }
        current.superseded = true;
        current.binding.pause();
        current.reporting = false;
        self.control.supersede();
        self.register_again.notify_one();
        log::warn!("Relay node: boot superseded, closing listeners and draining existing pairs before final reporting");
    }

    fn deny_locked(&self, current: &mut Current) {
        if current.superseded || current.ownership_conflict {
            return;
        }
        current.binding.pause();
        self.control.pause();
        current.denied_generation = current.denied_generation.wrapping_add(1);
        current.reporting = false;
        self.register_again.notify_one();
        log::warn!("Relay node: access denied, new pairs paused");
        let Some(saved) = current.saved.as_mut() else { return };
        saved.revoked = true;
        let Some((writer, mut disk)) = self.lock_owned_snapshot(
            &saved.key_fingerprint, saved.config.config_version,
        ) else { return };
        if disk.revoked || current.observed.as_ref() != Some(&disk) {
            return;
        }
        disk.revoked = true;
        if writer.save(&disk).is_ok() {
            current.observed = Some(disk);
        } else if writer.discard_stale() {
            current.observed = None;
        }
    }

    // An ordinary denial can arrive after the volume was reused by a new
    // token or instance. Never trust the old in-memory copy for disk writes.
    fn lock_owned_snapshot(
        &self, expected_fingerprint: &str, expected_version: u64,
    ) -> Option<(snapshot::Writer<'_>, Snapshot)> {
        let Ok(writer) = snapshot::Writer::acquire(&self.settings.dir) else {
            log::error!("Relay node: cannot lock snapshot, check storage before restart");
            return None;
        };
        match Snapshot::load(&self.settings, &self.instance) {
            Ok(Some(disk)) if disk.key_fingerprint == expected_fingerprint
                && disk.config.config_version <= expected_version => Some((writer, disk)),
            Ok(None) => None,
            _ => {
                log::warn!("Relay node: cannot verify ownership, leaving snapshot untouched");
                None
            }
        }
    }

    /// Run before binding any socket. The first applied-version acknowledgement
    /// is sent by start() only once both listeners are ready.
    pub(crate) async fn initialize(self: &Arc<Self>) -> ResultType<sync::Sync> {
        let mut sync = sync::Sync::new(self.clone())?;
        {
            let state = self.state();
            if let Some(saved) = state.saved.as_ref().filter(|s| !state.superseded && !s.revoked) {
                self.control.apply(&saved.config);
                log::info!("Relay node: restored configuration version {}", saved.config.config_version);
                return Ok(sync);
            }
        }
        log::info!("Relay node: waiting for an authenticated configuration before listening");
        sync.register_until_ready().await;
        if self.superseded() {
            // A first registration can lose the volume before we bind. Stay
            // in the outer signal select instead of letting a supervisor restart us.
            return std::future::pending().await;
        }
        Ok(sync)
    }

    pub(crate) fn public_key(&self) -> ResultType<String> {
        use hbb_common::anyhow::Context;
        self.state().saved.as_ref().filter(|s| !s.revoked)
            .map(|s| s.config.public_key.clone())
            .context("Relay node has no validated service identity")
    }

    pub(crate) fn start(self: Arc<Self>, sync: sync::Sync) -> crate::relay_report::Worker {
        let worker = crate::relay_report::start_node(
            self.settings.url.clone(),
            self.settings.token.clone(),
            self.instance.clone(),
            self.clone(),
        );
        tokio::spawn(sync.run());
        worker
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
