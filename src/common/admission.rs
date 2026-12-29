//! Shared TCP admission for signalling and pre-pairing relay traffic.
use super::norm_ip;
use hbb_common::{log, tokio::{self, sync::{OwnedSemaphorePermit, Semaphore}}};
use std::{
    collections::HashMap,
    io::{Error, ErrorKind},
    net::{IpAddr, Ipv6Addr},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

pub fn ip_key(ip: IpAddr) -> IpAddr {
    match norm_ip(ip) {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        v4 => v4,
    }
}

pub(crate) struct Quota {
    global: Arc<Semaphore>,
    per_ip: usize,
    active: Mutex<HashMap<IpAddr, usize>>,
}

pub(crate) struct Permit {
    _slot: OwnedSemaphorePermit,
    quota: Arc<Quota>,
    ip: IpAddr,
}

impl Quota {
    pub(crate) fn new(total: usize, per_ip: usize) -> Arc<Self> {
        Arc::new(Self {
            global: Arc::new(Semaphore::new(total)),
            per_ip,
            active: Mutex::new(HashMap::new()),
        })
    }

    pub(crate) fn acquire(self: &Arc<Self>, source: IpAddr) -> Option<Permit> {
        let slot = self.global.clone().try_acquire_owned().ok()?;
        let ip = ip_key(source);
        self.reserve(ip).then(|| Permit { _slot: slot, quota: self.clone(), ip })
    }

    fn reserve(&self, ip: IpAddr) -> bool {
        let mut counts = self.active.lock().unwrap_or_else(|e| e.into_inner());
        let count = counts.entry(ip).or_default();
        if *count >= self.per_ip {
            return false;
        }
        *count += 1;
        true
    }

    fn release(&self, ip: IpAddr) {
        let mut counts = self.active.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = counts.get_mut(&ip) {
            *n -= 1;
            if *n == 0 {
                counts.remove(&ip);
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn available_permits(&self) -> usize {
        self.global.available_permits()
    }
}

impl Permit {
    // Charge the transport peer until the trusted proxy chain is parsed.
    pub(crate) fn reassign(&mut self, source: IpAddr) -> bool {
        let next = ip_key(source);
        if self.ip != next {
            if !self.quota.reserve(next) {
                return false;
            }
            self.quota.release(self.ip);
            self.ip = next;
        }
        true
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.quota.release(self.ip);
    }
}

fn accept_retry_delay(err: &Error) -> Option<Duration> {
    if matches!(err.kind(), ErrorKind::ConnectionAborted | ErrorKind::ConnectionReset
        | ErrorKind::NotConnected | ErrorKind::ConnectionRefused | ErrorKind::BrokenPipe
        | ErrorKind::Interrupted | ErrorKind::WouldBlock | ErrorKind::TimedOut)
    {
        return Some(Duration::ZERO);
    }
    #[cfg(unix)]
    let exhausted = {
        use hbb_common::libc::{EMFILE, ENFILE, ENOBUFS, ENOMEM};
        matches!(err.raw_os_error(), Some(EMFILE | ENFILE | ENOBUFS | ENOMEM))
    };
    #[cfg(windows)]
    // WSAEMFILE, WSAENOBUFS, too many open files, not enough memory, out of memory.
    let exhausted = matches!(err.raw_os_error(), Some(10024 | 10055 | 4 | 8 | 14));
    #[cfg(not(any(unix, windows)))]
    let exhausted = false;
    (exhausted || err.kind() == ErrorKind::OutOfMemory).then_some(Duration::from_millis(50))
}

pub(crate) async fn retry_accept(err: &Error) -> bool {
    let Some(delay) = accept_retry_delay(err) else { return false };
    static LAST: Mutex<Option<Instant>> = Mutex::new(None);
    {
        let mut last = LAST.lock().unwrap_or_else(|e| e.into_inner());
        if last.map_or(true, |at| at.elapsed() >= Duration::from_secs(10)) {
            log::warn!("Temporary accept failure, keeping listener open: {err}");
            *last = Some(Instant::now());
        }
    }
    if !delay.is_zero() {
        tokio::time::sleep(delay).await;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn per_prefix_and_global_caps_follow_the_effective_address_and_release_on_drop() {
        let quota = Quota::new(3, 1);
        let v6 = "2001:db8:1:2::1".parse().unwrap();
        let peer = "2001:db8:1:2::2".parse().unwrap();
        let v4 = "192.0.2.1".parse().unwrap();
        let mut first = quota.acquire(v6).unwrap();
        assert!(quota.acquire(peer).is_none());
        let second = quota.acquire(v4).unwrap();
        assert!(quota.acquire("::ffff:192.0.2.1".parse().unwrap()).is_none());
        assert!(!first.reassign(v4));
        drop(second);
        assert!(first.reassign(v4));
        let _third = quota.acquire(peer).unwrap();
        let _fourth = quota.acquire("2001:db8:3::1".parse().unwrap()).unwrap();
        assert!(quota.acquire("192.0.2.2".parse().unwrap()).is_none());
        drop(first);
        assert_eq!(quota.available_permits(), 1);
        assert_eq!(quota.active.lock().unwrap().len(), 2);
    }

    #[test]
    fn per_connection_accept_errors_retry_without_stalling_the_listener() {
        for kind in [
            ErrorKind::ConnectionReset, ErrorKind::ConnectionAborted, ErrorKind::Interrupted,
            ErrorKind::NotConnected, ErrorKind::ConnectionRefused, ErrorKind::BrokenPipe,
            ErrorKind::WouldBlock, ErrorKind::TimedOut,
        ] {
            assert_eq!(accept_retry_delay(&kind.into()), Some(Duration::ZERO));
        }
        assert_eq!(accept_retry_delay(&ErrorKind::InvalidInput.into()), None);
        assert_eq!(accept_retry_delay(&ErrorKind::PermissionDenied.into()), None);
    }

    #[test]
    fn only_exhausted_resources_back_off_on_accept() {
        let delay = Some(Duration::from_millis(50));
        assert_eq!(accept_retry_delay(&ErrorKind::OutOfMemory.into()), delay);
        #[cfg(unix)]
        {
            use hbb_common::libc::{EMFILE, ENFILE, ENOBUFS, ENOMEM};
            for code in [EMFILE, ENFILE, ENOBUFS, ENOMEM] {
                assert_eq!(accept_retry_delay(&Error::from_raw_os_error(code)), delay);
            }
        }
        #[cfg(windows)]
        for code in [10024, 10055, 4, 8, 14] {
            assert_eq!(accept_retry_delay(&Error::from_raw_os_error(code)), delay);
        }
    }
}
