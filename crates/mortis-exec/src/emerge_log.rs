//! Portage-compatible `/var/log/emerge.log` writer for `qlop` / `genlop` /
//! `emlop` observability.
//!
//! Matches Portage 3.0.83's `_emerge/emergelog.py`, `actions.py`,
//! `MergeListItem.py`, `EbuildMerge.py`, `PackageUninstall.py`, and
//! `post_emerge.py` line formats verbatim so Gentoo log analyzers report
//! accurate per-package build/merge/unmerge durations, last-merge boundaries
//! (`qlop -l`), and live running jobs (`qlop -r`).
//!
//! Injected as an optional Cordis capability (`Arc<EmergeLog>`): disabled in
//! `--dry-run` and hermetic tests unless explicitly provided. All file I/O is
//! lazy (zero disk touch until the first wave line) and best-effort (unwritable
//! paths degrade silently without failing a wave).

use std::fs::{self, File, OpenOptions, Permissions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use mortis_plan::ExecOptions;
use mortis_store::config::PortageConfig;
use mortis_store::lock::LockGuard;
use mortis_store::sys::root_path::resolve_in_root_path;
use mortis_store::sys::safe_fs::{ensure_real_dir_chain, is_effective_root, is_root_slash};

use crate::jobserver::lookup_portage_ids;

/// Portage-compatible append-only `emerge.log` writer.
#[derive(Debug)]
pub struct EmergeLog {
    path: PathBuf,
    root: Option<PathBuf>,
    lock: Mutex<()>,
}

impl EmergeLog {
    /// Creates a lazy writer targeting `path` (no filesystem I/O until first write).
    pub fn open(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            root: None,
            lock: Mutex::new(()),
        }
    }

    /// Resolves `<EMERGE_LOG_DIR>/emerge.log` from `config` (defaulting to
    /// `<EROOT>/var/log/emerge.log`, i.e. `/var/log/emerge.log` for `EROOT=/`).
    ///
    /// When `EMERGE_LOG_DIR` is unset and `ROOT != /`, writes are strictly
    /// confined inside `ROOT` via [`mortis_store::sys::root_path::resolve_in_root_path`] (`SEC-5`).
    pub fn from_config(config: &PortageConfig) -> Self {
        if let Some(dir) = config
            .var("EMERGE_LOG_DIR")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
        {
            return Self::open(dir.join("emerge.log"));
        }
        let eroot = config.eroot();
        let base = if eroot.as_os_str().is_empty() {
            Path::new("/")
        } else {
            eroot.as_path()
        };
        let eff_root = if config.root.as_os_str().is_empty() {
            PathBuf::from("/")
        } else {
            config.root.clone()
        };
        Self {
            path: base.join("var/log/emerge.log"),
            root: (!is_root_slash(&eff_root)).then_some(eff_root),
            lock: Mutex::new(()),
        }
    }

    /// Target `emerge.log` path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Records the start of a wave (`Started emerge on:` + `*** emerge ...`).
    pub fn log_wave_start(&self, args_summary: &str) {
        self.log_wave_start_at(now_unix_secs(), args_summary);
    }

    /// Records the start of a package build (ebuild) or merge (binpkg).
    pub fn log_pkg_start(&self, index: usize, total: usize, cpv: &str, root: &Path) {
        self.log_pkg_start_at(now_unix_secs(), index, total, cpv, root);
    }

    /// Records successful completion of a package merge.
    pub fn log_pkg_complete(&self, index: usize, total: usize, cpv: &str, root: &Path) {
        self.log_pkg_complete_at(now_unix_secs(), index, total, cpv, root);
    }

    /// Records the start of a blocker unmerge.
    pub fn log_unmerge_start(&self, cpv: &str) {
        self.log_unmerge_start_at(now_unix_secs(), cpv);
    }

    /// Records the completion status of a blocker unmerge.
    pub fn log_unmerge_result(&self, cpv: &str, ok: bool) {
        self.log_unmerge_result_at(now_unix_secs(), cpv, ok);
    }

    /// Records wave exit status and termination marker.
    pub fn log_wave_end(&self, success: bool) {
        self.log_wave_end_at(now_unix_secs(), success);
    }

    /// Async non-blocking wrapper for [`Self::log_wave_start`] (offloads OFD
    /// lock acquisition and disk append onto Tokio's blocking pool).
    pub(crate) async fn log_wave_start_async(self: &Arc<Self>, args_summary: String) {
        let this = Arc::clone(self);
        let _ = tokio::task::spawn_blocking(move || this.log_wave_start(&args_summary)).await;
    }

    /// Async non-blocking wrapper for [`Self::log_pkg_start`].
    pub(crate) async fn log_pkg_start_async(
        self: &Arc<Self>,
        index: usize,
        total: usize,
        cpv: String,
        root: PathBuf,
    ) {
        let this = Arc::clone(self);
        let _ = tokio::task::spawn_blocking(move || this.log_pkg_start(index, total, &cpv, &root))
            .await;
    }

    /// Async non-blocking wrapper for [`Self::log_pkg_complete`].
    pub(crate) async fn log_pkg_complete_async(
        self: &Arc<Self>,
        index: usize,
        total: usize,
        cpv: String,
        root: PathBuf,
    ) {
        let this = Arc::clone(self);
        let _ =
            tokio::task::spawn_blocking(move || this.log_pkg_complete(index, total, &cpv, &root))
                .await;
    }

    /// Async non-blocking wrapper for [`Self::log_unmerge_start`].
    pub(crate) async fn log_unmerge_start_async(self: &Arc<Self>, cpv: String) {
        let this = Arc::clone(self);
        let _ = tokio::task::spawn_blocking(move || this.log_unmerge_start(&cpv)).await;
    }

    /// Async non-blocking wrapper for [`Self::log_unmerge_result`].
    pub(crate) async fn log_unmerge_result_async(self: &Arc<Self>, cpv: String, ok: bool) {
        let this = Arc::clone(self);
        let _ = tokio::task::spawn_blocking(move || this.log_unmerge_result(&cpv, ok)).await;
    }

    /// Async non-blocking wrapper for [`Self::log_wave_end`].
    pub(crate) async fn log_wave_end_async(self: &Arc<Self>, success: bool) {
        let this = Arc::clone(self);
        let _ = tokio::task::spawn_blocking(move || this.log_wave_end(success)).await;
    }

    fn log_wave_start_at(&self, ts: u64, args_summary: &str) {
        let human = format_local_timestamp(ts);
        let started = format!("Started emerge on: {human}");
        let summary = args_summary.trim();
        let line = if summary.is_empty() {
            " *** emerge".to_owned()
        } else {
            format!(" *** emerge {summary}")
        };
        self.write_lines(ts, &[started.as_str(), line.as_str()]);
    }

    fn log_pkg_start_at(&self, ts: u64, index: usize, total: usize, cpv: &str, root: &Path) {
        let root_str = format_root(root);
        let msg = format!(" >>> emerge ({index} of {total}) {cpv} to {root_str}");
        self.write_lines(ts, &[msg.as_str()]);
    }

    fn log_pkg_complete_at(&self, ts: u64, index: usize, total: usize, cpv: &str, root: &Path) {
        let root_str = format_root(root);
        let msg = format!(" ::: completed emerge ({index} of {total}) {cpv} to {root_str}");
        self.write_lines(ts, &[msg.as_str()]);
    }

    fn log_unmerge_start_at(&self, ts: u64, cpv: &str) {
        // Matches `_emerge/PackageUninstall.py:98` (single space after `:`,
        // required by `qlop -u` to recognize unmerge start lines).
        let msg = format!("=== Unmerging... ({cpv})");
        self.write_lines(ts, &[msg.as_str()]);
    }

    fn log_unmerge_result_at(&self, ts: u64, cpv: &str, ok: bool) {
        let msg = if ok {
            format!(" >>> unmerge success: {cpv}")
        } else {
            format!(" !!! unmerge FAILURE: {cpv}")
        };
        self.write_lines(ts, &[msg.as_str()]);
    }

    fn log_wave_end_at(&self, ts: u64, success: bool) {
        let status = if success {
            " *** exiting successfully."
        } else {
            " *** exiting unsuccessfully with status '1'."
        };
        self.write_lines(ts, &[status, " *** terminating."]);
    }

    fn write_lines(&self, ts: u64, msgs: &[&str]) {
        let Ok(_guard) = self.lock.lock() else {
            return;
        };
        let target_path = if let Some(root) = self.root.as_deref() {
            let Ok(resolved) = resolve_in_root_path(root, &self.path, false) else {
                return;
            };
            if fs::symlink_metadata(&resolved).is_ok_and(|m| m.file_type().is_symlink()) {
                return;
            }
            let Ok(root_norm) = resolve_in_root_path(root, root, false) else {
                return;
            };
            if let Some(parent) = resolved.parent()
                && let Ok(rel_parent) = parent.strip_prefix(&root_norm)
                && !rel_parent.as_os_str().is_empty()
                && ensure_real_dir_chain(&root_norm, rel_parent).is_err()
            {
                return;
            }
            resolved
        } else {
            if let Some(parent) = self.path.parent()
                && !parent.as_os_str().is_empty()
                && fs::create_dir_all(parent).is_err()
            {
                return;
            }
            self.path.clone()
        };
        // Open/create BEFORE `LockGuard::acquire_direct` so we atomically detect
        // whether we created the regular inode (`O_CREAT | O_EXCL | O_NOFOLLOW |
        // O_NONBLOCK`) and apply `fchown`/`fchmod` ONLY to newly created regular
        // inodes (`S-02`). Retry up to 4 times if the live path rotates while
        // waiting on Portage's direct OFD lock (`wantnewlockfile=False`).
        let mut buf = String::new();
        for msg in msgs {
            use std::fmt::Write as _;
            let _ = writeln!(buf, "{ts}: {msg}");
        }
        for _ in 0..4 {
            let Ok((mut file, created)) = open_or_create_log_nofollow(&target_path) else {
                return;
            };
            let Ok(ours) = file.metadata() else {
                return;
            };
            if created && is_effective_root() {
                if let Some((uid, gid)) = lookup_portage_ids() {
                    let _ = fchown(&file, uid, Some(gid));
                }
                let _ = file.set_permissions(Permissions::from_mode(0o660));
            }
            let Ok(_portage_lock) = LockGuard::acquire_direct(&target_path) else {
                return;
            };
            match fs::symlink_metadata(&target_path) {
                Ok(live)
                    if live.file_type().is_file()
                        && live.dev() == ours.dev()
                        && live.ino() == ours.ino() =>
                {
                    let _ = file.write_all(buf.as_bytes());
                    let _ = file.flush();
                    return;
                }
                Ok(live) if !live.file_type().is_file() => return,
                Ok(_) => continue,
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(_) => return,
            }
        }
    }
}

/// Atomically creates a new regular log file (`O_CREAT | O_EXCL | O_NOFOLLOW |
/// O_NONBLOCK`) or opens an existing regular file without following symlinks or
/// blocking on FIFOs, returning `(file, created)`.
fn open_or_create_log_nofollow(path: &Path) -> io::Result<(File, bool)> {
    let (file, created) = match OpenOptions::new()
        .append(true)
        .create_new(true)
        .mode(0o660)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(f) => (f, true),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            let f = OpenOptions::new()
                .append(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(path)?;
            (f, false)
        }
        Err(e) => return Err(e),
    };
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "emerge.log path is not a regular file",
        ));
    }
    Ok((file, created))
}

/// Formats `ExecOptions` + targets into a compact `*** emerge ...` summary.
pub(crate) fn format_wave_args(options: &ExecOptions, targets: &[String]) -> String {
    let mut parts = vec![format!("--jobs={}", options.jobs.max(1))];
    if options.oneshot {
        parts.push("--oneshot".to_owned());
    }
    if options.keep_going {
        parts.push("--keep-going".to_owned());
    }
    for target in targets {
        let trimmed = target.trim();
        if !trimmed.is_empty() {
            parts.push(trimmed.to_owned());
        }
    }
    parts.join(" ")
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn format_root(root: &Path) -> String {
    let raw = root.to_string_lossy();
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        format!("{trimmed}/")
    }
}

/// Formats a Unix timestamp in local time as Portage's `Mon DD, YYYY HH:MM:SS`
/// (matching `_emerge/actions.py:4344` `time.strftime("%b %d, %Y %T",
/// time.localtime(...))`), falling back to UTC if `localtime_r` fails.
#[allow(unsafe_code)]
#[cfg_attr(target_env = "musl", allow(deprecated))]
fn format_local_timestamp(unix_secs: u64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let Ok(time_t) = libc::time_t::try_from(unix_secs) else {
        return format_utc_timestamp(unix_secs);
    };
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    // SAFETY: `time_t` and `tm` are valid stack-allocated values; `localtime_r`
    // is the POSIX thread-safe local-time conversion.
    let ptr = unsafe { libc::localtime_r(&time_t, &mut tm) };
    if ptr.is_null() || !(0..12).contains(&tm.tm_mon) {
        return format_utc_timestamp(unix_secs);
    }
    let mon = MONTHS[tm.tm_mon as usize];
    let year = tm.tm_year + 1900;
    format!(
        "{mon} {:02}, {year:04} {:02}:{:02}:{:02}",
        tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec
    )
}

/// Formats a UTC Unix timestamp as Portage's `Mon DD, YYYY HH:MM:SS`
/// (Howard Hinnant's civil-from-days algorithm, zero external crates).
fn format_utc_timestamp(unix_secs: u64) -> String {
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3600;
    let min = (secs_of_day % 3600) / 60;
    let sec = secs_of_day % 60;
    let z = (unix_secs / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    let mon = MONTHS[(m - 1) as usize];
    format!("{mon} {d:02}, {year:04} {hour:02}:{min:02}:{sec:02}")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    #[test]
    fn utc_timestamp_and_root_formatting_match_portage() {
        assert_eq!(format_utc_timestamp(0), "Jan 01, 1970 00:00:00");
        assert_eq!(format_utc_timestamp(1_709_210_096), "Feb 29, 2024 12:34:56");
        assert_eq!(format_root(Path::new("/")), "/");
        assert_eq!(format_root(Path::new("/mnt/gentoo")), "/mnt/gentoo/");
        assert_eq!(format_root(Path::new("/mnt/gentoo/")), "/mnt/gentoo/");
    }

    #[test]
    fn from_config_honors_emerge_log_dir_root_eprefix_and_is_lazy() {
        let mut cfg = PortageConfig::default();
        assert_eq!(
            EmergeLog::from_config(&cfg).path(),
            Path::new("/var/log/emerge.log")
        );
        cfg.root = PathBuf::from("/mnt/target");
        assert_eq!(
            EmergeLog::from_config(&cfg).path(),
            Path::new("/mnt/target/var/log/emerge.log")
        );
        cfg.eprefix = "/opt/gentoo".into();
        assert_eq!(
            EmergeLog::from_config(&cfg).path(),
            Path::new("/mnt/target/opt/gentoo/var/log/emerge.log")
        );
        cfg.vars
            .insert("EMERGE_LOG_DIR".into(), "/custom/logs".into());
        assert_eq!(
            EmergeLog::from_config(&cfg).path(),
            Path::new("/custom/logs/emerge.log")
        );
    }

    #[test]
    fn emerge_log_uses_portage_direct_ofd_lock() {
        use std::sync::mpsc;
        use std::time::Duration;

        let dir =
            std::env::temp_dir().join(format!("mortis-emerge-log-ofd-lock-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("emerge.log");

        // Hold Portage's direct `fcntl` lock (`wantnewlockfile=False`) on `emerge.log`.
        let held = LockGuard::acquire_direct(&log_path).unwrap();
        assert!(log_path.is_file());
        assert!(!LockGuard::lock_path(&log_path).exists());

        let log = Arc::new(EmergeLog::open(&log_path));
        let writer_log = Arc::clone(&log);
        let (done_tx, done_rx) = mpsc::channel();
        let handle = std::thread::spawn(move || {
            writer_log.log_wave_start_at(1_735_000_000, "--jobs=2 app-misc/demo");
            let _ = done_tx.send(());
        });

        // Writer MUST block while Portage's direct lock on `emerge.log` is held.
        assert!(
            done_rx.recv_timeout(Duration::from_millis(80)).is_err(),
            "EmergeLog must block on direct emerge.log OFD lock"
        );

        // Releasing the direct lock unblocks the writer without unlinking `emerge.log`
        // or creating a sidecar `.emerge.log.portage_lockfile`.
        drop(held);
        done_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("writer should finish after direct lock release");
        handle.join().unwrap();

        let body = fs::read_to_string(&log_path).unwrap();
        assert_eq!(body.lines().count(), 2);
        assert!(!LockGuard::lock_path(&log_path).exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn emerge_log_lines_match_portage_format_and_parse_with_qlop() {
        let dir =
            std::env::temp_dir().join(format!("mortis-emerge-log-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("emerge.log");
        let log = EmergeLog::open(&log_path);

        // Session 1
        log.log_wave_start_at(1_735_000_000, "--jobs=4 @world");
        log.log_pkg_start_at(1_735_000_001, 1, 1, "dev-libs/first-1.0", Path::new("/"));
        log.log_pkg_complete_at(1_735_000_010, 1, 1, "dev-libs/first-1.0", Path::new("/"));
        log.log_wave_end_at(1_735_000_011, true);

        // Session 2 (parallel merge + blocker unmerge)
        log.log_wave_start_at(1_735_000_100, "--jobs=4 --oneshot app-misc/bar");
        log.log_pkg_start_at(1_735_000_101, 1, 2, "dev-libs/foo-1.0", Path::new("/"));
        log.log_pkg_start_at(1_735_000_102, 2, 2, "app-misc/bar-2.0", Path::new("/"));
        log.log_pkg_complete_at(1_735_000_111, 1, 2, "dev-libs/foo-1.0", Path::new("/"));
        log.log_unmerge_start_at(1_735_000_115, "app-misc/old-0.9");
        log.log_unmerge_result_at(1_735_000_117, "app-misc/old-0.9", true);
        log.log_pkg_complete_at(1_735_000_122, 2, 2, "app-misc/bar-2.0", Path::new("/"));
        log.log_wave_end_at(1_735_000_123, true);

        let body = fs::read_to_string(&log_path).unwrap();
        let lines: Vec<&str> = body.lines().collect();
        let expected_local = format_local_timestamp(1_735_000_000);
        assert_eq!(
            lines[0],
            format!("1735000000: Started emerge on: {expected_local}")
        );
        if let Ok(out) = Command::new("date")
            .args(["-d", "@1735000000", "+%b %d, %Y %T"])
            .env("LC_ALL", "C")
            .output()
            && out.status.success()
        {
            assert_eq!(
                expected_local,
                String::from_utf8_lossy(&out.stdout).trim(),
                "Started emerge on: must format in local time matching Portage"
            );
        }
        assert_eq!(lines[1], "1735000000:  *** emerge --jobs=4 @world");
        assert_eq!(
            lines[2],
            "1735000001:  >>> emerge (1 of 1) dev-libs/first-1.0 to /"
        );
        assert_eq!(
            lines[3],
            "1735000010:  ::: completed emerge (1 of 1) dev-libs/first-1.0 to /"
        );
        assert_eq!(lines[4], "1735000011:  *** exiting successfully.");
        assert_eq!(lines[5], "1735000011:  *** terminating.");
        assert_eq!(lines[11], "1735000115: === Unmerging... (app-misc/old-0.9)");
        assert_eq!(
            lines[12],
            "1735000117:  >>> unmerge success: app-misc/old-0.9"
        );

        // If `qlop` is installed on this host, verify live parsing of merges,
        // unmerges, durations, and `-l` last-merge session boundary!
        let mut qlop_cmd = Command::new("qlop");
        for key in [
            "ROOT",
            "EROOT",
            "EPREFIX",
            "PORTAGE_CONFIGROOT",
            "PORTAGE_OVERRIDE_EPREFIX",
            "EMERGE_LOG_DIR",
            "PORTAGE_LOGDIR",
        ] {
            qlop_cmd.env_remove(key);
        }
        if let Ok(out) = qlop_cmd
            .args(["-C", "-f"])
            .arg(&log_path)
            .args(["-l", "-m", "-u", "-t", "-v"])
            .output()
            && out.status.success()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(
                !text.contains("dev-libs/first-1.0"),
                "qlop -l must isolate session 2: {text}"
            );
            assert!(
                text.contains(">>> dev-libs/foo-1.0: 10s"),
                "expected 10s merge for foo: {text}"
            );
            assert!(
                text.contains("<<< app-misc/old-0.9: 2s"),
                "expected 2s unmerge for old: {text}"
            );
            assert!(
                text.contains(">>> app-misc/bar-2.0: 20s"),
                "expected 20s merge for bar: {text}"
            );
        }

        // Unwritable path must degrade silently without panicking.
        let unwritable = EmergeLog::open("/proc/mortis-cannot-write/emerge.log");
        unwritable.log_wave_start("--jobs=1");
        unwritable.log_wave_end(false);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn s02_emerge_log_refuses_symlinks_and_fifos_and_preserves_existing_file_mode() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!("mortis-emerge-s02-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        // 1. Dangling symlink must NEVER create target file.
        let dangling_target = dir.join("should-not-be-created");
        let dangling_link = dir.join("emerge-dangling.log");
        symlink(&dangling_target, &dangling_link).unwrap();
        EmergeLog::open(&dangling_link).log_wave_start_at(1_735_000_000, "--jobs=1");
        assert!(
            !dangling_target.exists(),
            "dangling symlink target must never be created"
        );

        // 2. Live symlink must NEVER be written or chmodded.
        let victim = dir.join("victim.txt");
        fs::write(&victim, "ORIGINAL\n").unwrap();
        fs::set_permissions(&victim, Permissions::from_mode(0o600)).unwrap();
        let live_link = dir.join("emerge-live.log");
        symlink(&victim, &live_link).unwrap();
        EmergeLog::open(&live_link).log_wave_start_at(1_735_000_000, "--jobs=1");
        assert_eq!(fs::read_to_string(&victim).unwrap(), "ORIGINAL\n");
        assert_eq!(fs::metadata(&victim).unwrap().mode() & 0o777, 0o600);

        // 3. Pre-existing FIFO must NOT block or hang the writer.
        let fifo = dir.join("emerge-fifo.log");
        let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        #[allow(unsafe_code)]
        let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
        assert_eq!(rc, 0);
        EmergeLog::open(&fifo).log_wave_start_at(1_735_000_000, "--jobs=1");

        // 4. Pre-existing regular file appends cleanly without altering existing mode.
        let existing = dir.join("emerge-existing.log");
        fs::write(&existing, "prior-line\n").unwrap();
        fs::set_permissions(&existing, Permissions::from_mode(0o600)).unwrap();
        EmergeLog::open(&existing).log_wave_start_at(1_735_000_000, "--jobs=1");
        let body = fs::read_to_string(&existing).unwrap();
        assert!(body.starts_with("prior-line\n"));
        assert!(body.contains("Started emerge on:"));
        assert_eq!(fs::metadata(&existing).unwrap().mode() & 0o777, 0o600);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sec5_emerge_log_from_config_confines_root_and_rejects_symlink_leaves() {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!("mortis-emerge-sec5-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let root = dir.join("guest-root");
        let outside = dir.join("host-outside");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&outside).unwrap();

        // 1. Absolute symlink `<root>/var -> <outside>` MUST stay confined inside `<root>`
        //    (resolving `<root>/<outside>/log/emerge.log`, NEVER touching `<outside>/log`).
        symlink(&outside, root.join("var")).unwrap();
        let cfg = PortageConfig {
            root: root.clone(),
            ..PortageConfig::default()
        };
        EmergeLog::from_config(&cfg).log_wave_start_at(1_735_000_000, "--jobs=1");
        assert!(
            !outside.join("log").exists(),
            "SEC-5: EmergeLog escaped ROOT via absolute <root>/var symlink!"
        );

        // 2. Symlink leaf `<root2>/var/log/emerge.log -> <outside>/victim` MUST be refused.
        let root2 = dir.join("guest-root-leaf");
        let victim = outside.join("victim.log");
        fs::write(&victim, "UNTOUCHED\n").unwrap();
        fs::create_dir_all(root2.join("var/log")).unwrap();
        symlink(&victim, root2.join("var/log/emerge.log")).unwrap();
        let cfg2 = PortageConfig {
            root: root2.clone(),
            ..PortageConfig::default()
        };
        EmergeLog::from_config(&cfg2).log_wave_start_at(1_735_000_000, "--jobs=1");
        assert_eq!(fs::read_to_string(&victim).unwrap(), "UNTOUCHED\n");

        // 3. Symlink loop `<root3>/var -> /var` MUST fail closed cleanly.
        let root3 = dir.join("guest-root-loop");
        fs::create_dir_all(&root3).unwrap();
        symlink("/var", root3.join("var")).unwrap();
        let cfg3 = PortageConfig {
            root: root3.clone(),
            ..PortageConfig::default()
        };
        EmergeLog::from_config(&cfg3).log_wave_start_at(1_735_000_000, "--jobs=1");

        let _ = fs::remove_dir_all(&dir);
    }
}
