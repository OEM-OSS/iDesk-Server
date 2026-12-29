//! The poller grants one process-local lease per negotiated registration.
//! Notify wakes a sleeper; the state under Node::current is authoritative.
use super::{metrics, sync::{retry_after, MAX_BACKOFF}, Node};
use hbb_common::{log, tokio};
use reqwest::{header, Client, StatusCode};
use serde_derive::Serialize;
use std::{sync::Arc, time::Duration};

const INTERVAL: Duration = Duration::from_secs(10);
const TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Default)]
pub(super) struct Binding {
    generation: u64,
    active: bool,
    rebind: bool,
    conflicts: u8,
}

impl Binding {
    pub(super) fn grant(&mut self) {
        self.generation += 1;
        self.active = true;
        self.rebind = false;
    }

    pub(super) fn pause(&mut self) {
        self.active = false;
        self.rebind = false;
    }

    pub(super) fn rebind_requested(&self) -> bool {
        self.rebind
    }

    fn lease(&self) -> Option<u64> {
        self.active.then_some(self.generation)
    }

    // A successful registration alone does not mean heartbeat delivery recovered.
    fn interval(&mut self, status: StatusCode) -> Duration {
        match status {
            StatusCode::CONFLICT => {
                let factor = 1u32 << self.conflicts.min(31);
                self.conflicts = self.conflicts.saturating_add(1);
                return (INTERVAL * factor).min(Duration::from_secs(MAX_BACKOFF));
            }
            StatusCode::OK | StatusCode::NO_CONTENT
            | StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => self.conflicts = 0,
            _ => {}
        }
        INTERVAL
    }
}

#[derive(Serialize)]
struct Heartbeat<'a> {
    schema: u8,
    boot_id: &'a str,
    seq: u64,
    uptime_ms: u64,
    applied_version: u64,
    accepting_new_pairs: bool,
    #[serde(flatten)]
    sample: metrics::Sample,
}

impl Node {
    pub(crate) async fn wait_for_supersession(&self) {
        self.control.superseded().await;
    }

    pub(super) fn heartbeat_context(&self) -> Option<(u64, u64, String)> {
        let state = self.state();
        let lease = state.binding.lease()?;
        let saved = state.saved.as_ref().filter(|s| !s.revoked)?;
        Some((lease, saved.config.config_version, saved.key_fingerprint.clone()))
    }

    // A late response cannot revoke a newer registration. Do not acknowledge
    // configuration from this path, even when the metric was accepted.
    pub(super) fn heartbeat_response(
        &self, lease: u64, status: StatusCode, headers: &header::HeaderMap,
    ) -> Duration {
        let mut state = self.state();
        // This response identifies the process, even if its lease was paused
        // during the request. Never revoke a snapshot shared with the new boot.
        if status == StatusCode::CONFLICT
            && headers.get("X-IDesk-Boot-Superseded").is_some_and(|value| value == "1")
        {
            state.superseded = true;
            state.binding.pause();
            state.reporting = false;
            self.control.supersede();
            self.register_again.notify_one();
            log::warn!("Relay node: boot superseded, closing listeners and draining existing pairs before final reporting");
            return INTERVAL;
        }
        if state.binding.lease() != Some(lease) {
            return INTERVAL;
        }
        let interval = state.binding.interval(status);
        match status {
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                self.deny_locked(&mut state);
            }
            StatusCode::CONFLICT => {
                state.binding.active = false;
                state.binding.rebind = true;
                self.register_again.notify_one();
            }
            StatusCode::TOO_MANY_REQUESTS => {
                let retry = headers.get(header::RETRY_AFTER).and_then(|v| v.to_str().ok());
                return INTERVAL.max(Duration::from_secs(retry_after(retry.unwrap_or_default())));
            }
            _ => {}
        }
        interval
    }
}

pub(super) async fn run(node: Arc<Node>, client: Client) {
    let url = format!("{}/api/relay-node/heartbeat", node.settings.url);
    let mut sampler = metrics::Sampler::new();
    let mut seq = 0;
    let mut failing = false;
    while !node.superseded() {
        let Some((lease, applied_version, fingerprint)) = node.heartbeat_context() else {
            node.heartbeat_ready.notified().await;
            continue;
        };
        let start = tokio::time::Instant::now();
        seq += 1;
        let body = Heartbeat {
            schema: 1,
            boot_id: &node.boot_id,
            seq,
            uptime_ms: node.started.elapsed().as_millis() as u64,
            applied_version,
            accepting_new_pairs: node.control.accepting_new_pairs(),
            sample: sampler.sample(),
        };
        let result = client.post(url.as_str())
            .bearer_auth(&node.settings.token)
            .header(header::ACCEPT, "application/json")
            .header("X-IDesk-Instance", node.instance.as_str())
            .header("X-IDesk-Key-Fingerprint", fingerprint)
            .timeout(TIMEOUT)
            .json(&body)
            .send().await;
        let (next, ok) = match result {
            Ok(response) => {
                let status = response.status();
                let interval = node.heartbeat_response(lease, status, response.headers());
                if node.superseded() {
                    return;
                }
                // Retry-After is relative to receiving the response.
                let base = if status == StatusCode::TOO_MANY_REQUESTS {
                    tokio::time::Instant::now()
                } else {
                    start
                };
                (base + interval, matches!(status, StatusCode::OK | StatusCode::NO_CONTENT))
            }
            Err(_) => (start + INTERVAL, false),
        };
        if !ok && !failing {
            log::warn!("Relay node: heartbeat not accepted, dropping sample");
        }
        failing = !ok;
        let jitter = u64::from(uuid::Uuid::new_v4().as_bytes()[0]);
        tokio::time::sleep_until(next + Duration::from_millis(jitter)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conflicts_back_off_across_registrations_until_delivery_or_denial() {
        let mut binding = Binding::default();
        for reset in [StatusCode::OK, StatusCode::NO_CONTENT, StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN] {
            for seconds in [10, 20, 40, 80, 160, 300, 300] {
                binding.pause();
                binding.grant();
                assert_eq!(binding.interval(StatusCode::CONFLICT), Duration::from_secs(seconds));
            }
            for _ in 0..300 {
                assert_eq!(binding.interval(StatusCode::CONFLICT).as_secs(), MAX_BACKOFF);
            }
            binding.interval(reset);
        }
        assert_eq!(binding.interval(StatusCode::CONFLICT), INTERVAL);
    }
}
