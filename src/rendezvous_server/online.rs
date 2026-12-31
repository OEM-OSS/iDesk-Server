use crate::common::norm_ip;
use hbb_common::{bail, ResultType};
use std::{
    collections::{hash_map::RandomState, HashMap, VecDeque},
    hash::BuildHasher,
    net::IpAddr,
    sync::Mutex,
    time::{Duration, Instant},
};

const WINDOW: Duration = Duration::from_secs(60);
const MAX_REQUESTS: usize = 120;
const MAX_IDS: usize = 24_000;
const SHARDS: usize = 32;
const MAX_SOURCES: usize = 1_024; // per shard

/// Every signalling listener and every clone of hbbs shares the same budget.
/// No peer identifiers are retained. Only a completed device registration
/// or its validated heartbeat can establish eligibility for another socket.
pub(super) struct OnlineQueries {
    registered_only: bool,
    hash: RandomState,
    shards: [Mutex<Sources>; SHARDS],
}

impl OnlineQueries {
    pub(super) fn new(policy: &str) -> ResultType<Self> {
        let registered_only = match policy.trim().to_ascii_lowercase().as_str() {
            "" | "open" => false,
            "registered" => true,
            _ => bail!("Set IDESK_ONLINE_QUERY_POLICY to open or registered"),
        };
        Ok(Self {
            registered_only,
            hash: RandomState::new(),
            shards: std::array::from_fn(|_| Mutex::default()),
        })
    }

    fn shard(&self, ip: IpAddr) -> std::sync::MutexGuard<'_, Sources> {
        let index = self.hash.hash_one(ip) as usize % SHARDS;
        self.shards[index].lock().unwrap_or_else(|e| e.into_inner())
    }

    pub(super) fn registered(&self, ip: IpAddr) {
        if self.registered_only {
            let ip = norm_ip(ip);
            self.shard(ip).register(ip, Instant::now());
        }
    }

    pub(super) fn allow(&self, ip: IpAddr, bound: bool, count: usize) -> bool {
        let ip = norm_ip(ip);
        self.shard(ip).allow(ip, self.registered_only && !bound, count, Instant::now())
    }
}

#[derive(Default)]
struct Sources {
    entries: HashMap<IpAddr, Source>,
    last_prune: Option<Instant>,
}

impl Sources {
    fn get(&mut self, ip: IpAddr, create: bool, now: Instant) -> Option<&mut Source> {
        // Do not evict live budgets to make room for new sources. Throttle
        // overflow until an idle entry expires, at most one sweep per second.
        if self.last_prune.map_or(true, |last| now.duration_since(last) >= Duration::from_secs(1)) {
            self.entries.retain(|_, source| {
                source.recent(now)
                    || source.queries.back().is_some_and(|(at, _)| now.duration_since(*at) < WINDOW)
            });
            self.last_prune = Some(now);
        }
        if create && self.entries.len() < MAX_SOURCES {
            Some(self.entries.entry(ip).or_default())
        } else {
            self.entries.get_mut(&ip)
        }
    }

    fn register(&mut self, ip: IpAddr, now: Instant) {
        if let Some(source) = self.get(ip, true, now) {
            source.registration = Some(now);
        }
    }

    fn allow(&mut self, ip: IpAddr, require_registration: bool, count: usize, now: Instant) -> bool {
        let Some(source) = self.get(ip, !require_registration, now) else {
            return false;
        };
        if require_registration && !source.recent(now) {
            return false;
        }
        while let Some(&(at, ids)) = source.queries.front() {
            if now.duration_since(at) < WINDOW {
                break;
            }
            source.queries.pop_front();
            source.ids -= ids;
        }
        if source.queries.len() >= MAX_REQUESTS || count > MAX_IDS - source.ids {
            return false;
        }
        source.queries.push_back((now, count));
        source.ids += count;
        true
    }
}

#[derive(Default)]
struct Source {
    registration: Option<Instant>,
    queries: VecDeque<(Instant, usize)>,
    ids: usize,
}

impl Source {
    fn recent(&self, now: Instant) -> bool {
        self.registration.is_some_and(|at| now.duration_since(at) < WINDOW)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_and_ids_expire_individually_without_extending_the_window_on_denial() {
        let ip = "192.0.2.5".parse().unwrap();
        let now = Instant::now();
        let later = now + Duration::from_secs(10);
        let mut sources = Sources::default();
        assert!(sources.allow(ip, false, 1_000, now));
        for _ in 1..MAX_REQUESTS {
            assert!(sources.allow(ip, false, 1, later));
        }
        assert!(!sources.allow(ip, false, 1, later));
        let next = now + WINDOW;
        assert!(!sources.allow(ip, false, MAX_IDS, next));
        assert!(sources.allow(ip, false, MAX_IDS - MAX_REQUESTS + 1, next));
        assert!(!sources.allow(ip, false, 1, next));
        assert!(sources.allow(ip, false, MAX_REQUESTS - 1, later + WINDOW));
        assert!(!sources.allow(ip, false, 1, later + WINDOW));
    }

    #[test]
    fn strict_requires_recent_registration_or_a_bound_device_and_normalizes_mapped_ips() {
        let ip = "192.0.2.5".parse().unwrap();
        let mapped = "::ffff:192.0.2.5".parse().unwrap();
        let other = "192.0.2.6".parse().unwrap();
        assert!(OnlineQueries::new("unknown").is_err());
        for mode in ["", "open"] {
            assert!(OnlineQueries::new(mode).unwrap().allow(ip, false, 1));
        }
        let queries = OnlineQueries::new("registered").unwrap();
        assert!(!queries.allow(ip, false, 1));
        assert!(queries.allow(ip, true, 1));
        assert!(!queries.allow(ip, false, 1));
        queries.registered(mapped);
        assert!(queries.allow(ip, false, MAX_IDS - 1));
        assert!(!queries.allow(mapped, true, 1));
        assert!(!queries.allow(other, false, 1));

        let mut sources = Sources::default();
        let now = Instant::now();
        sources.register(ip, now);
        assert!(sources.allow(ip, true, 1, now + WINDOW / 2));
        assert!(!sources.allow(ip, true, 1, now + WINDOW));
    }

    #[test]
    fn a_ticket_binds_one_query_without_granting_its_ip_or_resetting_the_budget() {
        let ip = "203.0.113.15".parse().unwrap();
        let queries = OnlineQueries::new("registered").unwrap();
        for _ in 0..MAX_REQUESTS {
            assert!(queries.allow(ip, true, 1));
            assert!(!queries.allow(ip, false, 1));
        }
        assert!(!queries.allow(ip, true, 1));
    }

    #[test]
    fn full_shard_preserves_existing_budgets_and_recovers_when_idle() {
        let mut sources = Sources::default();
        let now = Instant::now();
        for index in 0..MAX_SOURCES {
            let ip = IpAddr::V4((index as u32).into());
            assert!(sources.allow(ip, false, 1, now));
        }
        let new = "192.0.2.5".parse().unwrap();
        assert!(!sources.allow(new, false, 1, now));
        assert!(sources.allow("0.0.0.1".parse().unwrap(), false, 1, now));
        assert!(sources.allow(new, false, 1, now + WINDOW));
        assert_eq!(sources.entries.len(), 1);
    }
}
