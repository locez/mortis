//! Host telemetry probe (`/proc/pressure/memory`, `/proc/meminfo`,
//! `/proc/loadavg`, `/proc/mounts`, and `statvfs(3)` on `PORTAGE_TMPDIR`).

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Linux memory PSI snapshot parsed from `/proc/pressure/memory`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PsiSnapshot {
    /// `some avg10` percentage.
    pub some_avg10: f64,
    /// `full avg10` percentage.
    pub full_avg10: f64,
}

/// Host memory snapshot parsed from `/proc/meminfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemSnapshot {
    /// Total RAM in bytes (`MemTotal`).
    pub total_bytes: u64,
    /// Available RAM in bytes (`MemAvailable`).
    pub available_bytes: u64,
}

/// Filesystem capacity and `tmpfs` status for `PORTAGE_TMPDIR`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TmpdirSnapshot {
    /// Free bytes available to non-root processes (`f_bavail * f_frsize`).
    pub free_bytes: u64,
    /// True when `PORTAGE_TMPDIR` resides on a `tmpfs` mount.
    pub is_tmpfs: bool,
}

/// Combined host resource telemetry fed into [`super::AdmissionController::evaluate`].
#[derive(Debug, Clone, PartialEq)]
pub struct HostMetrics {
    /// Memory PSI (`None` when `/proc/pressure/memory` is unavailable).
    pub psi: Option<PsiSnapshot>,
    /// Memory info (`None` when `/proc/meminfo` is unavailable).
    pub mem: Option<MemSnapshot>,
    /// `PORTAGE_TMPDIR` stats (`None` when `statvfs` fails).
    pub tmpdir: Option<TmpdirSnapshot>,
    /// 1-minute load average (`None` when `/proc/loadavg` is unavailable).
    pub load_avg_1m: Option<f64>,
    /// Logical CPU core count.
    pub total_cores: usize,
}

impl Default for HostMetrics {
    fn default() -> Self {
        Self {
            psi: None,
            mem: None,
            tmpdir: None,
            load_avg_1m: None,
            total_cores: 1,
        }
    }
}

/// Seam: host telemetry probe (`LinuxHostProbe` in production; mockable in tests).
pub trait HostProbe: Send + Sync + std::fmt::Debug {
    /// Probes current PSI, RAM, `PORTAGE_TMPDIR`, load average, and CPU cores.
    fn probe(&self, tmpdir: &Path) -> HostMetrics;
}

/// Production Linux host telemetry probe reading `/proc` and `statvfs`.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxHostProbe;

impl HostProbe for LinuxHostProbe {
    fn probe(&self, tmpdir: &Path) -> HostMetrics {
        let total_cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        HostMetrics {
            psi: read_memory_psi(Path::new("/proc/pressure/memory")),
            mem: read_meminfo(Path::new("/proc/meminfo")),
            tmpdir: probe_tmpdir(tmpdir),
            load_avg_1m: read_loadavg_1m(Path::new("/proc/loadavg")),
            total_cores,
        }
    }
}

/// Parses Linux `/proc/pressure/memory` content into a [`PsiSnapshot`].
pub fn parse_memory_psi(content: &str) -> Option<PsiSnapshot> {
    let mut some_avg10 = None;
    let mut full_avg10 = None;
    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let kind = parts.next()?;
        for kv in parts {
            if let Some(val) = kv.strip_prefix("avg10=")
                && let Ok(parsed) = val.parse::<f64>()
            {
                match kind {
                    "some" => some_avg10 = Some(parsed),
                    "full" => full_avg10 = Some(parsed),
                    _ => {}
                }
            }
        }
    }
    Some(PsiSnapshot {
        some_avg10: some_avg10?,
        full_avg10: full_avg10.unwrap_or(0.0),
    })
}

/// Parses Linux `/proc/meminfo` content into a [`MemSnapshot`].
pub fn parse_meminfo(content: &str) -> Option<MemSnapshot> {
    let mut total_kib = None;
    let mut available_kib = None;
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("MemTotal:") {
            total_kib = rest.split_whitespace().next()?.parse::<u64>().ok();
        } else if let Some(rest) = line.strip_prefix("MemAvailable:") {
            available_kib = rest.split_whitespace().next()?.parse::<u64>().ok();
        }
    }
    Some(MemSnapshot {
        total_bytes: total_kib?.saturating_mul(1024),
        available_bytes: available_kib?.saturating_mul(1024),
    })
}

/// Cumulative Linux CPU jiffies parsed from the aggregate `cpu ` line of `/proc/stat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuStatSample {
    /// Non-idle jiffies (`user + nice + system + irq + softirq + steal`).
    pub busy: u64,
    /// Total jiffies (`busy + idle + iowait`).
    pub total: u64,
}

impl CpuStatSample {
    /// Computes aggregate CPU utilization percentage (`0.0..=100.0`) since `prev`.
    pub fn pct_since(self, prev: Self) -> Option<f64> {
        let total_delta = self.total.saturating_sub(prev.total);
        if total_delta == 0 {
            return None;
        }
        let busy_delta = self.busy.saturating_sub(prev.busy).min(total_delta);
        Some((busy_delta as f64 / total_delta as f64) * 100.0)
    }
}

/// Lightweight Linux host load snapshot for live TTY dashboard display.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LiveHostLoad {
    /// 1m / 5m / 15m load averages from `/proc/loadavg`.
    pub load_avg: Option<(f64, f64, f64)>,
    /// Logical CPU core count.
    pub total_cores: usize,
    /// Aggregate CPU utilization percentage (`0.0..=100.0`) over the previous interval.
    pub cpu_pct: Option<f64>,
    /// Memory snapshot (`MemTotal` / `MemAvailable`) from `/proc/meminfo`.
    pub mem: Option<MemSnapshot>,
    /// Memory PSI snapshot from `/proc/pressure/memory`.
    pub psi: Option<PsiSnapshot>,
}

/// Throttled `/proc` host load sampler for live TTY dashboards (`weave`/`upgrade`).
#[derive(Debug)]
pub struct HostLoadSampler {
    total_cores: usize,
    prev_cpu: Option<CpuStatSample>,
    last_sample: Option<Instant>,
    cached: Option<LiveHostLoad>,
}

impl Default for HostLoadSampler {
    fn default() -> Self {
        Self::new()
    }
}

impl HostLoadSampler {
    /// Creates a new sampler caching the host logical CPU count.
    pub fn new() -> Self {
        let total_cores = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(1);
        Self {
            total_cores,
            prev_cpu: None,
            last_sample: None,
            cached: None,
        }
    }

    /// Reads `/proc/{loadavg,meminfo,pressure/memory,stat}` immediately and
    /// updates the cached snapshot.
    pub fn sample(&mut self, now: Instant) -> LiveHostLoad {
        let cur_cpu = read_cpu_stat(Path::new("/proc/stat"));
        let cpu_pct = match (self.prev_cpu, cur_cpu) {
            (Some(prev), Some(cur)) => cur.pct_since(prev),
            _ => None,
        };
        if cur_cpu.is_some() {
            self.prev_cpu = cur_cpu;
        }
        let snap = LiveHostLoad {
            load_avg: read_loadavg(Path::new("/proc/loadavg")),
            total_cores: self.total_cores,
            cpu_pct,
            mem: read_meminfo(Path::new("/proc/meminfo")),
            psi: read_memory_psi(Path::new("/proc/pressure/memory")),
        };
        self.last_sample = Some(now);
        self.cached = Some(snap);
        snap
    }

    /// Returns the cached snapshot when `interval` has not yet elapsed, or
    /// refreshes from `/proc` when due.
    pub fn sample_if_due(&mut self, now: Instant, interval: Duration) -> LiveHostLoad {
        if let (Some(last), Some(cached)) = (self.last_sample, self.cached)
            && now.saturating_duration_since(last) < interval
        {
            return cached;
        }
        self.sample(now)
    }
}

/// Parses the 1m / 5m / 15m load averages from `/proc/loadavg`.
pub fn parse_loadavg(content: &str) -> Option<(f64, f64, f64)> {
    let mut parts = content.split_whitespace();
    let m1 = parts.next()?.parse::<f64>().ok()?;
    let m5 = parts.next()?.parse::<f64>().ok()?;
    let m15 = parts.next()?.parse::<f64>().ok()?;
    Some((m1, m5, m15))
}

/// Parses the 1-minute load average from `/proc/loadavg`.
pub fn parse_loadavg_1m(content: &str) -> Option<f64> {
    parse_loadavg(content).map(|(m1, _, _)| m1)
}

/// Parses the aggregate `cpu ` line from `/proc/stat` into a [`CpuStatSample`].
pub fn parse_cpu_stat(content: &str) -> Option<CpuStatSample> {
    let line = content.lines().find(|l| l.starts_with("cpu "))?;
    let mut nums = line
        .split_whitespace()
        .skip(1)
        .filter_map(|t| t.parse::<u64>().ok());
    let user = nums.next()?;
    let nice = nums.next()?;
    let system = nums.next()?;
    let idle = nums.next()?;
    let iowait = nums.next().unwrap_or(0);
    let irq = nums.next().unwrap_or(0);
    let softirq = nums.next().unwrap_or(0);
    let steal = nums.next().unwrap_or(0);
    let busy = user
        .saturating_add(nice)
        .saturating_add(system)
        .saturating_add(irq)
        .saturating_add(softirq)
        .saturating_add(steal);
    let total = busy.saturating_add(idle).saturating_add(iowait);
    Some(CpuStatSample { busy, total })
}

/// Detects whether `target` resolves under a `tmpfs` mount from `/proc/mounts`
/// content (longest mount-point prefix wins).
pub fn is_tmpfs_in_mounts(target: &Path, mounts_content: &str) -> bool {
    let target_str = target.to_string_lossy();
    let mut best_len = 0usize;
    let mut best_is_tmpfs = false;
    for line in mounts_content.lines() {
        let mut parts = line.split_whitespace();
        let _dev = parts.next();
        let Some(raw_mp) = parts.next() else { continue };
        let Some(fstype) = parts.next() else { continue };
        let mp = unescape_mount_path(raw_mp);
        let matches = if mp == "/" {
            target_str.starts_with('/')
        } else {
            target_str.as_ref() == mp
                || target_str
                    .strip_prefix(mp.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        };
        if matches && mp.len() >= best_len {
            best_len = mp.len();
            best_is_tmpfs = fstype == "tmpfs";
        }
    }
    best_is_tmpfs
}

fn unescape_mount_path(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn read_memory_psi(path: &Path) -> Option<PsiSnapshot> {
    let content = fs::read_to_string(path).ok()?;
    parse_memory_psi(&content)
}

pub(super) fn read_meminfo(path: &Path) -> Option<MemSnapshot> {
    let content = fs::read_to_string(path).ok()?;
    parse_meminfo(&content)
}

fn read_loadavg(path: &Path) -> Option<(f64, f64, f64)> {
    let content = fs::read_to_string(path).ok()?;
    parse_loadavg(&content)
}

fn read_loadavg_1m(path: &Path) -> Option<f64> {
    read_loadavg(path).map(|(m1, _, _)| m1)
}

fn read_cpu_stat(path: &Path) -> Option<CpuStatSample> {
    let content = fs::read_to_string(path).ok()?;
    parse_cpu_stat(&content)
}

fn probe_tmpdir(path: &Path) -> Option<TmpdirSnapshot> {
    let probe_path = existing_ancestor(path)?;
    let free_bytes = statvfs_available_bytes(&probe_path)?;
    let canonical = fs::canonicalize(&probe_path).unwrap_or(probe_path);
    let is_tmpfs = fs::read_to_string("/proc/mounts")
        .map(|mounts| is_tmpfs_in_mounts(&canonical, &mounts))
        .unwrap_or(false);
    Some(TmpdirSnapshot {
        free_bytes,
        is_tmpfs,
    })
}

fn existing_ancestor(path: &Path) -> Option<PathBuf> {
    let mut cur = path;
    loop {
        if cur.exists() {
            return Some(cur.to_path_buf());
        }
        cur = cur.parent()?;
    }
}

/// Narrowly scoped `unsafe` wrapper around `TIOCGWINSZ` on `STDERR_FILENO`.
#[allow(unsafe_code)]
fn stderr_winsize() -> Option<libc::winsize> {
    let mut ws = std::mem::MaybeUninit::<libc::winsize>::zeroed();
    // SAFETY: `TIOCGWINSZ` writes a `libc::winsize` struct into the provided
    // pointer when `ioctl` returns `0`.
    let rc = unsafe { libc::ioctl(libc::STDERR_FILENO, libc::TIOCGWINSZ, ws.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: `ioctl` succeeded (`rc == 0`), so `ws` is fully initialized.
    Some(unsafe { ws.assume_init() })
}

/// Queries the current terminal column width of `stderr` via `TIOCGWINSZ`,
/// returning `None` when `stderr` is not a TTY or reports zero columns.
pub fn stderr_terminal_cols() -> Option<usize> {
    stderr_winsize().and_then(|ws| (ws.ws_col > 0).then_some(ws.ws_col as usize))
}

/// Queries the current terminal row height of `stderr` via `TIOCGWINSZ`,
/// falling back to the `LINES` environment variable when `stderr` is not a
/// TTY or reports zero rows.
pub fn stderr_terminal_rows() -> Option<usize> {
    if let Some(ws) = stderr_winsize()
        && ws.ws_row > 0
    {
        return Some(ws.ws_row as usize);
    }
    std::env::var("LINES")
        .ok()
        .and_then(|v| v.trim().parse::<usize>().ok())
        .filter(|&n| n > 0)
}

/// Narrowly scoped `unsafe` wrapper around POSIX `statvfs(3)`.
#[allow(unsafe_code)]
fn statvfs_available_bytes(path: &Path) -> Option<u64> {
    let c_path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut vfs = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: `c_path` is a valid NUL-terminated path and `vfs` is a properly
    // aligned writable `libc::statvfs` buffer initialized on success (`rc == 0`).
    let rc = unsafe { libc::statvfs(c_path.as_ptr(), vfs.as_mut_ptr()) };
    if rc != 0 {
        return None;
    }
    // SAFETY: `statvfs` returned 0, so `vfs` is fully initialized.
    let vfs = unsafe { vfs.assume_init() };
    let frsize = if vfs.f_frsize > 0 {
        vfs.f_frsize
    } else {
        vfs.f_bsize
    };
    Some(vfs.f_bavail.saturating_mul(frsize))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_parsers_handle_psi_meminfo_and_mounts() {
        let psi = parse_memory_psi(
            "some avg10=1.25 avg60=0.50 avg300=0.10 total=100\n\
             full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
        )
        .unwrap();
        assert_eq!(psi.some_avg10, 1.25);
        assert_eq!(psi.full_avg10, 0.0);

        let mem = parse_meminfo("MemTotal: 16384000 kB\nMemAvailable: 8192000 kB\n").unwrap();
        assert_eq!(mem.total_bytes, 16_384_000 * 1024);
        assert_eq!(mem.available_bytes, 8_192_000 * 1024);

        let mounts = "tmpfs /var/tmp/portage tmpfs rw,nosuid 0 0\n\
                      /dev/nvme0n1 / ext4 rw 0 0\n\
                      /dev/nvme0n2 /var/tmp/portage/notmpfs ext4 rw 0 0\n";
        assert!(is_tmpfs_in_mounts(
            Path::new("/var/tmp/portage/dev-libs"),
            mounts
        ));
        assert!(!is_tmpfs_in_mounts(
            Path::new("/var/tmp/portage/notmpfs/llvm"),
            mounts
        ));
        assert!(!is_tmpfs_in_mounts(Path::new("/var/tmp"), mounts));
    }

    #[test]
    fn parse_loadavg_and_cpu_stat_compute_utilization() {
        assert_eq!(
            parse_loadavg("1.25 2.50 3.75 2/512 9876\n"),
            Some((1.25, 2.50, 3.75))
        );
        assert_eq!(parse_loadavg_1m("1.25 2.50 3.75 2/512 9876\n"), Some(1.25));
        assert_eq!(parse_loadavg("1.25"), None);

        let s1 = parse_cpu_stat("cpu  100 10 40 800 50 0 0 0 0 0\ncpu0 50 5 20 400 25\n").unwrap();
        let s2 = parse_cpu_stat("cpu  175 10 65 820 50 5 5 0 0 0\n").unwrap();
        // busy delta = 75 + 25 + 5 + 5 = 110; total delta = 110 + 20 = 130
        let pct = s2.pct_since(s1).unwrap();
        assert!((pct - (110.0 / 130.0 * 100.0)).abs() < 1e-6, "got {pct}");
        assert_eq!(s1.pct_since(s1), None);

        let t0 = Instant::now();
        let mut sampler = HostLoadSampler::new();
        let first = sampler.sample(t0);
        assert!(first.total_cores >= 1);
        assert_eq!(first.cpu_pct, None);
        // Within interval returns cached snapshot without re-sampling.
        let cached = sampler.sample_if_due(t0 + Duration::from_millis(200), Duration::from_secs(1));
        assert_eq!(cached, first);
    }

    #[test]
    fn stderr_terminal_cols_and_rows_return_none_or_positive_size() {
        if let Some(cols) = stderr_terminal_cols() {
            assert!(cols > 0);
        }
        if let Some(rows) = stderr_terminal_rows() {
            assert!(rows > 0);
        }
    }
}
