//! Best-effort diagnostics, sampled off the forwarding path. CPU is a share
//! of the visible system's aggregate ticks, not a percentage of a cgroup quota.

#[derive(Default)]
pub(super) struct Sampler {
    #[cfg(target_os = "linux")]
    previous: Option<(u64, u64)>,
}

impl Sampler {
    #[cfg(not(target_os = "linux"))]
    pub(super) fn sample(&mut self) -> (Option<f64>, Option<u64>) {
        (None, None)
    }

    #[cfg(target_os = "linux")]
    pub(super) fn sample(&mut self) -> (Option<f64>, Option<u64>) {
        use std::fs::read_to_string;

        let process = read_to_string("/proc/self/stat").ok().and_then(|s| process_ticks(&s));
        let total = read_to_string("/proc/stat").ok().and_then(|s| system_ticks(&s));
        let rss = read_to_string("/proc/self/status").ok().and_then(|s| rss_bytes(&s));
        (self.cpu(process.zip(total)), rss)
    }

    #[cfg(target_os = "linux")]
    fn cpu(&mut self, ticks: Option<(u64, u64)>) -> Option<f64> {
        let (old_process, old_total) = std::mem::replace(&mut self.previous, ticks)?;
        let (process, total) = ticks?;
        let used = process.checked_sub(old_process)?;
        let elapsed = total.checked_sub(old_total)?;
        if elapsed == 0 || used > elapsed {
            return None;
        }
        Some(used as f64 * 100.0 / elapsed as f64)
    }
}

#[cfg(target_os = "linux")]
fn process_ticks(stat: &str) -> Option<u64> {
    // comm can contain spaces and ')'. After the last ')' the state is
    // field 3, so skip fields 3..=13 to read utime and stime.
    let mut fields = stat.rsplit_once(')')?.1.split_ascii_whitespace();
    let user = fields.nth(11)?.parse::<u64>().ok()?;
    user.checked_add(fields.next()?.parse().ok()?)
}

#[cfg(target_os = "linux")]
fn system_ticks(stat: &str) -> Option<u64> {
    let mut fields = stat.lines().next()?.split_ascii_whitespace();
    if fields.next()? != "cpu" {
        return None;
    }
    // guest and guest_nice are already included in user and nice.
    let mut ticks = 0_u64;
    for _ in 0..8 {
        ticks = ticks.checked_add(fields.next()?.parse().ok()?)?;
    }
    Some(ticks)
}

#[cfg(target_os = "linux")]
fn rss_bytes(status: &str) -> Option<u64> {
    let rss = status.lines().find_map(|line| line.strip_prefix("VmRSS:"))?;
    let mut fields = rss.split_ascii_whitespace();
    let kib = fields.next()?.parse::<u64>().ok()?;
    if fields.next()? != "kB" {
        return None;
    }
    kib.checked_mul(1024)
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn reads_process_cpu_and_rss_without_counting_guest_ticks_twice() {
        let stat = "21 (id ) relay) S 4 5 6 7 8 9 10 11 12 13 24 32 16 17";
        assert_eq!(process_ticks(stat), Some(56));
        assert_eq!(system_ticks("cpu 1 2 3 4 5 6 7 8 9 10\ncpu0 1 2 3"), Some(36));
        assert_eq!(rss_bytes("Name: hbbr\nVmRSS:\t 2048 kB\nVmData: 1 kB"), Some(2_097_152));
        assert_eq!(rss_bytes("VmRSS: 18446744073709551615 kB"), None);
        assert_eq!(rss_bytes("VmRSS: 400 MB"), None);
        assert_eq!(process_ticks("1 (incomplete) S 0"), None);
        assert_eq!(system_ticks("cpu 1 2"), None);
    }

    #[test]
    fn cpu_needs_two_valid_consecutive_samples() {
        let mut sampler = Sampler::default();
        assert_eq!(sampler.cpu(Some((5, 100))), None);
        assert_eq!(sampler.cpu(Some((9, 200))), Some(4.0));
        assert_eq!(sampler.cpu(Some((9, 200))), None);
        assert_eq!(sampler.cpu(Some((1, 300))), None);
        assert_eq!(sampler.cpu(None), None);
        assert_eq!(sampler.cpu(Some((2, 400))), None);
        assert_eq!(sampler.cpu(Some((3, 410))), Some(10.0));
    }
}

#[cfg(all(test, not(target_os = "linux")))]
#[test]
fn unsupported_platforms_have_no_process_metrics() {
    assert_eq!(Sampler::default().sample(), (None, None));
}
