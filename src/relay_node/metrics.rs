//! Process-local counters. Only the heartbeat worker tracks sample windows.
use super::procfs;
use hbb_common::tokio::sync::Notify;
use serde_derive::Serialize;
use std::{
    sync::atomic::{AtomicU64, AtomicUsize, Ordering::{Acquire, Relaxed, Release}},
    time::Instant,
};

pub(crate) static COUNTERS: Counters = Counters::new();

pub(crate) struct Counters {
    active: AtomicUsize,
    drained: Notify,
    waiting: AtomicUsize,
    forwarded: AtomicU64,
}

impl Counters {
    pub(crate) const fn new() -> Self {
        Self {
            active: AtomicUsize::new(0),
            drained: Notify::const_new(),
            waiting: AtomicUsize::new(0),
            forwarded: AtomicU64::new(0),
        }
    }

    pub(crate) fn set_waiting(&self, len: usize) {
        self.waiting.store(len, Relaxed);
    }

    pub(crate) fn active_pairs(&self) -> usize {
        self.active.load(Acquire)
    }

    // The listener has stopped and no new pair can be admitted. Register
    // before checking the count so the last drop cannot race past the wait.
    pub(crate) async fn wait_for_drain(&self) {
        loop {
            let drained = self.drained.notified();
            if self.active_pairs() == 0 {
                return;
            }
            drained.await;
        }
    }

    pub(crate) fn waiting_pairs(&self) -> usize {
        self.waiting.load(Relaxed)
    }

    #[must_use]
    pub(crate) fn paired(&self) -> ActivePair<'_> {
        self.active.fetch_add(1, Relaxed);
        ActivePair(self)
    }

    pub(crate) fn forwarded(&self, len: usize) {
        self.forwarded.fetch_add(len as u64, Relaxed);
    }

    pub(crate) fn forwarded_bytes(&self) -> u64 {
        self.forwarded.load(Relaxed)
    }
}

pub(crate) struct ActivePair<'a>(&'a Counters);

impl Drop for ActivePair<'_> {
    fn drop(&mut self) {
        if self.0.active.fetch_sub(1, Release) == 1 {
            self.0.drained.notify_waiters();
        }
    }
}

#[derive(Serialize)]
pub(super) struct Sample {
    sample_ms: u64,
    active_pairs: usize,
    waiting_pairs: usize,
    forwarded_bytes_total: String,
    throughput_bps: Option<u64>,
    cpu_pct: Option<f64>,
    rss_bytes: Option<u64>,
}

pub(super) struct Sampler {
    last: Option<(Instant, u64)>,
    process: procfs::Sampler,
}

impl Sampler {
    pub(super) fn new() -> Self {
        Self { last: None, process: procfs::Sampler::default() }
    }

    pub(super) fn sample(&mut self) -> Sample {
        let now = Instant::now();
        let bytes = COUNTERS.forwarded_bytes();
        let (sample_ms, throughput_bps) = self.window(now, bytes);
        let (cpu_pct, rss_bytes) = self.process.sample();
        Sample {
            sample_ms,
            active_pairs: COUNTERS.active_pairs(),
            waiting_pairs: COUNTERS.waiting_pairs(),
            forwarded_bytes_total: bytes.to_string(),
            throughput_bps,
            cpu_pct,
            rss_bytes,
        }
    }

    fn window(&mut self, now: Instant, bytes: u64) -> (u64, Option<u64>) {
        let Some((previous, before)) = self.last.replace((now, bytes)) else {
            return (0, None);
        };
        let elapsed = now.saturating_duration_since(previous);
        let ms = elapsed.as_millis() as u64;
        if ms == 0 || bytes < before {
            return (ms, None);
        }
        let bps = u128::from(bytes - before) * 8_000_000_000 / elapsed.as_nanos();
        (ms, u64::try_from(bps).ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn pair_guards_count_sessions_and_release_on_cancellation() {
        let counters = Counters::new();
        counters.set_waiting(2);
        assert_eq!(counters.waiting.load(Relaxed), 2);
        counters.set_waiting(0);
        let first = counters.paired();
        let second = counters.paired();
        assert_eq!(counters.waiting.load(Relaxed), 0);
        assert_eq!(counters.active.load(Relaxed), 2);
        drop(first);
        assert_eq!(counters.active.load(Relaxed), 1);
        let pending = async move {
            std::future::pending::<()>().await;
            drop(second);
        };
        drop(pending);
        assert_eq!(counters.active.load(Relaxed), 0);
    }

    #[test]
    fn actual_elapsed_time_and_resets_control_the_rate() {
        let start = Instant::now();
        let later = start + Duration::from_millis(12_500);
        let mut sampler = Sampler::new();
        assert_eq!(sampler.window(start, 5), (0, None));
        assert_eq!(sampler.window(later, 50_000_005), (12_500, Some(32_000_000)));
        assert_eq!(sampler.window(later, 51_000_000), (0, None));
        let t = later + Duration::from_secs(1);
        assert_eq!(sampler.window(t, 0), (1000, None));
        assert_eq!(sampler.window(t + Duration::from_secs(1), 0), (1000, Some(0)));
        assert_eq!(
            sampler.window(t + Duration::from_secs(11), u64::MAX),
            (10_000, Some((u128::from(u64::MAX) * 8 / 10) as u64)),
        );
    }

    #[test]
    fn wire_units_keep_large_totals_exact_and_unknowns_null() {
        let value = serde_json::to_value(Sample {
            sample_ms: 0,
            active_pairs: 2,
            waiting_pairs: 1,
            forwarded_bytes_total: u64::MAX.to_string(),
            throughput_bps: None,
            cpu_pct: None,
            rss_bytes: None,
        }).unwrap();
        assert_eq!(value["forwarded_bytes_total"], "18446744073709551615");
        assert!(value["throughput_bps"].is_null());
        assert!(value["cpu_pct"].is_null());
        assert!(value["rss_bytes"].is_null());
    }
}
