//! Pure-Rust `watch`/`stamp` `mtime` fast-path and race-free auto-managed
//! stamp updates (`docs/HOOKS.md` §2.3).

use std::collections::HashSet;
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use mortis_plan::HookEvent;

use crate::config::parse::VCS_DIRS;
use crate::sys::safe_fs::{futimens_mtime_raw, is_effective_root, lstat_raw, stat_raw};

use super::auto_stamp_path;
use super::manifest::HookManifest;
use super::security::{
    HookSecurityError, OwnerPolicy, inspect_auto_stamp_with_policy, open_auto_stamp_with_policy,
};

/// Bounded per-hook traversal limit (`docs/HOOKS.md` §2.3 rule 5).
pub const WATCH_ENTRY_CAP: usize = 4_096;

/// Full-precision filesystem timestamp (`tv_sec`, `tv_nsec` in `0..1_000_000_000`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileTimestamp {
    /// Seconds since the Unix epoch.
    pub secs: i64,
    /// Nanoseconds within the second (`0..1_000_000_000`).
    pub nanos: i64,
}

impl FileTimestamp {
    /// Captures the current system wall-clock timestamp.
    pub fn now() -> Self {
        match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(d) => Self {
                secs: d.as_secs() as i64,
                nanos: i64::from(d.subsec_nanos()),
            },
            Err(e) => {
                let d = e.duration();
                if d.subsec_nanos() == 0 {
                    Self {
                        secs: -(d.as_secs() as i64),
                        nanos: 0,
                    }
                } else {
                    Self {
                        secs: -(d.as_secs() as i64) - 1,
                        nanos: 1_000_000_000 - i64::from(d.subsec_nanos()),
                    }
                }
            }
        }
    }

    pub(crate) fn from_stat(st: &libc::stat) -> Self {
        Self {
            secs: st.st_mtime,
            nanos: st.st_mtime_nsec,
        }
    }
}

/// Clean vs dirty outcome of a `pre-resolve` `watch`/`stamp` check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchVerdict {
    /// Skip spawning the hook (`T_watch <= T_stamp`, stamp exists, initial
    /// `PortageConfig` loaded cleanly, and scan finished cleanly within cap).
    Clean,
    /// Spawn the hook.
    Dirty,
}

/// Result of evaluating a `pre-resolve` hook's `watch`/`stamp` fast-path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchCheck {
    /// Whether the hook is clean or dirty.
    pub verdict: WatchVerdict,
    /// Timestamp recorded immediately before scanning watched paths (`T_start`).
    pub scan_start: FileTimestamp,
    /// Maximum observed `mtime` across all watched paths (`T_watch`), set only
    /// when [`Self::scan_complete`] is `true`.
    pub max_watch_mtime: Option<FileTimestamp>,
    /// True when every watched path resolved cleanly without missing/dangling/
    /// unreadable entries or exceeding [`WATCH_ENTRY_CAP`].
    pub scan_complete: bool,
    /// Non-fatal warnings (e.g. traversal cap exceeded).
    pub warnings: Vec<String>,
}

/// Outcome of an auto-managed stamp update or post-write refresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StampUpdateOutcome {
    /// Stamp file was created/updated with the given `mtime`.
    Updated(FileTimestamp),
    /// Hook uses an explicit `stamp` (strictly read-only to `mortis`).
    SkippedExplicit,
    /// Hook has no `watch` list (or does not subscribe to `pre-resolve`).
    SkippedNoWatch,
    /// Skipped because `read_only == true && changed == false`.
    SkippedReadOnly,
    /// Unprivileged run lacked write permission (`EACCES`/`EROFS`/`EPERM`) for
    /// the cache directory; skipped without failing the run.
    SkippedUnwritable,
    /// Post-`config-writer` refresh skipped because re-scanning `watch` hit a
    /// missing/dangling/unreadable path or exceeded [`WATCH_ENTRY_CAP`].
    SkippedIncompleteScan,
}

/// Result of refreshing an auto-managed stamp after a successful `config-writer` run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StampRefreshResult {
    /// Whether the stamp was refreshed or why it was skipped.
    pub outcome: StampUpdateOutcome,
    /// Non-fatal warnings emitted while re-scanning `watch` (e.g. cap exceeded).
    pub warnings: Vec<String>,
}

struct ScanOutcome {
    max_mtime: Option<FileTimestamp>,
    complete: bool,
    warnings: Vec<String>,
}

impl ScanOutcome {
    fn dirty(warnings: Vec<String>) -> Self {
        Self {
            max_mtime: None,
            complete: false,
            warnings,
        }
    }
}

/// Evaluates `hook`'s `watch`/`stamp` freshness per `docs/HOOKS.md` §2.3.
///
/// - When `hook.watch` is empty, always returns [`WatchVerdict::Dirty`].
/// - Always captures `T_start` before scanning any watched paths.
/// - Even when the stamp is missing or `initial_config_ok == false`, still
///   scans `watch` when using an auto-managed stamp so post-run stamp update
///   records the pre-spawn `T_watch`.
pub fn check_watch_freshness(
    hook: &HookManifest,
    config_root: &Path,
    initial_config_ok: bool,
) -> WatchCheck {
    let policy = is_effective_root().then_some(OwnerPolicy::ROOT);
    check_watch_freshness_with_cap(
        hook,
        config_root,
        initial_config_ok,
        WATCH_ENTRY_CAP,
        policy,
    )
}

pub(crate) fn check_watch_freshness_with_cap(
    hook: &HookManifest,
    config_root: &Path,
    initial_config_ok: bool,
    entry_cap: usize,
    policy: Option<OwnerPolicy>,
) -> WatchCheck {
    let scan_start = FileTimestamp::now();
    if hook.watch.is_empty() {
        return WatchCheck {
            verdict: WatchVerdict::Dirty,
            scan_start,
            max_watch_mtime: None,
            scan_complete: false,
            warnings: Vec::new(),
        };
    }

    let stamp_path = hook.effective_stamp_path(config_root);
    // Explicit stamps follow symlinks via `stat(stamp)` (§2.3 rule 4);
    // auto-managed stamps use `lstat(stamp)`, reject symlinks/non-regular
    // files, and enforce §2.5 ancestry/ownership checks when `policy` is set.
    let t_stamp = if hook.stamp.is_some() {
        stat_raw(&stamp_path)
            .ok()
            .map(|st| FileTimestamp::from_stat(&st))
    } else {
        inspect_auto_stamp_with_policy(&stamp_path, policy).map(|st| FileTimestamp::from_stat(&st))
    };

    // When an explicit stamp is configured (mortis never updates it) and either
    // the stamp is missing/unreadable or initial config failed, short-circuit
    // cleanly without scanning `watch`.
    if hook.stamp.is_some() && (t_stamp.is_none() || !initial_config_ok) {
        return WatchCheck {
            verdict: WatchVerdict::Dirty,
            scan_start,
            max_watch_mtime: None,
            scan_complete: false,
            warnings: Vec::new(),
        };
    }

    let scan = scan_watch_paths(&hook.name, &hook.watch, entry_cap);
    let max_watch_mtime = if scan.complete { scan.max_mtime } else { None };
    let verdict = if initial_config_ok
        && scan.complete
        && let (Some(ts), Some(tw)) = (t_stamp, max_watch_mtime)
        && tw <= ts
    {
        WatchVerdict::Clean
    } else {
        WatchVerdict::Dirty
    };

    WatchCheck {
        verdict,
        scan_start,
        max_watch_mtime,
        scan_complete: scan.complete,
        warnings: scan.warnings,
    }
}

/// Updates `hook`'s auto-managed stamp after a successful `pre-resolve` run
/// (`exit 0` and `"ok": true`) per `docs/HOOKS.md` §2.3 rule 7.
///
/// Sets the stamp's `mtime` strictly to the pre-spawn `T_watch` when
/// `check.scan_complete` yielded a valid timestamp, falling back to `T_start`
/// only when the scan was incomplete/empty — never `max(now, T_watch)`.
pub fn update_auto_stamp(
    hook: &HookManifest,
    config_root: &Path,
    check: &WatchCheck,
    read_only: bool,
    changed: bool,
) -> Result<StampUpdateOutcome, HookSecurityError> {
    let policy = is_effective_root().then_some(OwnerPolicy::ROOT);
    update_auto_stamp_with_policy(hook, config_root, check, read_only, changed, policy)
}

pub(crate) fn update_auto_stamp_with_policy(
    hook: &HookManifest,
    config_root: &Path,
    check: &WatchCheck,
    read_only: bool,
    changed: bool,
    policy: Option<OwnerPolicy>,
) -> Result<StampUpdateOutcome, HookSecurityError> {
    if hook.stamp.is_some() {
        return Ok(StampUpdateOutcome::SkippedExplicit);
    }
    if hook.watch.is_empty() || !hook.subscribes(HookEvent::PreResolve) {
        return Ok(StampUpdateOutcome::SkippedNoWatch);
    }
    if read_only && !changed {
        return Ok(StampUpdateOutcome::SkippedReadOnly);
    }

    let target_ts = if check.scan_complete {
        check.max_watch_mtime.unwrap_or(check.scan_start)
    } else {
        check.scan_start
    };
    write_auto_stamp(&auto_stamp_path(config_root, &hook.name), target_ts, policy)
}

/// Refreshes `hook`'s auto-managed stamp after a successful `config-writer` run
/// (`docs/HOOKS.md` §2.3 rule 7).
///
/// Only updates the stamp when `hook` also subscribes to `pre-resolve` with an
/// auto-managed stamp (`watch` set, `stamp` omitted) AND re-scanning `watch`
/// completes cleanly with all watched paths valid and within [`WATCH_ENTRY_CAP`].
pub fn refresh_auto_stamp_after_write(
    hook: &HookManifest,
    config_root: &Path,
) -> Result<StampRefreshResult, HookSecurityError> {
    let policy = is_effective_root().then_some(OwnerPolicy::ROOT);
    refresh_auto_stamp_after_write_with_cap(hook, config_root, WATCH_ENTRY_CAP, policy)
}

pub(crate) fn refresh_auto_stamp_after_write_with_cap(
    hook: &HookManifest,
    config_root: &Path,
    entry_cap: usize,
    policy: Option<OwnerPolicy>,
) -> Result<StampRefreshResult, HookSecurityError> {
    if hook.stamp.is_some() {
        return Ok(StampRefreshResult {
            outcome: StampUpdateOutcome::SkippedExplicit,
            warnings: Vec::new(),
        });
    }
    if hook.watch.is_empty() || !hook.subscribes(HookEvent::PreResolve) {
        return Ok(StampRefreshResult {
            outcome: StampUpdateOutcome::SkippedNoWatch,
            warnings: Vec::new(),
        });
    }

    let scan = scan_watch_paths(&hook.name, &hook.watch, entry_cap);
    if !scan.complete {
        return Ok(StampRefreshResult {
            outcome: StampUpdateOutcome::SkippedIncompleteScan,
            warnings: scan.warnings,
        });
    }
    let Some(t_watch) = scan.max_mtime else {
        return Ok(StampRefreshResult {
            outcome: StampUpdateOutcome::SkippedIncompleteScan,
            warnings: scan.warnings,
        });
    };

    let outcome = write_auto_stamp(&auto_stamp_path(config_root, &hook.name), t_watch, policy)?;
    Ok(StampRefreshResult {
        outcome,
        warnings: scan.warnings,
    })
}

fn is_unprivileged_write_denied(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EACCES | libc::EROFS | libc::EPERM)
    )
}

fn set_file_mtime(file: &fs::File, ts: FileTimestamp) -> io::Result<()> {
    let nanos = u32::try_from(ts.nanos)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid mtime nanoseconds"))?;
    futimens_mtime_raw(file.as_raw_fd(), ts.secs, nanos)
}

fn write_auto_stamp(
    stamp_path: &Path,
    ts: FileTimestamp,
    policy: Option<OwnerPolicy>,
) -> Result<StampUpdateOutcome, HookSecurityError> {
    let file = match open_auto_stamp_with_policy(stamp_path, policy) {
        Ok(f) => f,
        Err(HookSecurityError::Io { ref source, .. })
            if policy.is_none() && is_unprivileged_write_denied(source) =>
        {
            return Ok(StampUpdateOutcome::SkippedUnwritable);
        }
        Err(err) => return Err(err),
    };
    if let Err(source) = set_file_mtime(&file, ts) {
        if policy.is_none() && is_unprivileged_write_denied(&source) {
            return Ok(StampUpdateOutcome::SkippedUnwritable);
        }
        return Err(HookSecurityError::Io {
            path: stamp_path.to_path_buf(),
            source,
        });
    }
    Ok(StampUpdateOutcome::Updated(ts))
}

fn observe(max_mtime: &mut Option<FileTimestamp>, ts: FileTimestamp) {
    *max_mtime = Some(max_mtime.map_or(ts, |cur| cur.max(ts)));
}

fn count_entry(
    visited: &mut usize,
    entry_cap: usize,
    hook_name: &str,
    watch_root: &Path,
    warnings: &mut Vec<String>,
) -> bool {
    *visited += 1;
    if *visited > entry_cap {
        warnings.push(format!(
            "hook '{hook_name}': watch traversal cap ({entry_cap} entries) exceeded while scanning {}; treating as dirty",
            watch_root.display()
        ));
        false
    } else {
        true
    }
}

fn stat_entry(path: &Path) -> Option<(libc::stat, FileTimestamp)> {
    let lst = lstat_raw(path).ok()?;
    let lst_ts = FileTimestamp::from_stat(&lst);
    if (lst.st_mode & libc::S_IFMT) == libc::S_IFLNK {
        let st = stat_raw(path).ok()?;
        Some((st, lst_ts.max(FileTimestamp::from_stat(&st))))
    } else {
        Some((lst, lst_ts))
    }
}

fn scan_watch_paths(hook_name: &str, watch_paths: &[PathBuf], entry_cap: usize) -> ScanOutcome {
    let mut visited = 0usize;
    let mut seen_dirs: HashSet<(u64, u64)> = HashSet::new();
    let mut max_mtime: Option<FileTimestamp> = None;
    let mut warnings = Vec::new();

    for watch_root in watch_paths {
        let Some((root_st, root_ts)) = stat_entry(watch_root) else {
            return ScanOutcome::dirty(warnings);
        };
        if !count_entry(
            &mut visited,
            entry_cap,
            hook_name,
            watch_root,
            &mut warnings,
        ) {
            return ScanOutcome::dirty(warnings);
        }
        observe(&mut max_mtime, root_ts);

        if (root_st.st_mode & libc::S_IFMT) != libc::S_IFDIR
            || !seen_dirs.insert((root_st.st_dev, root_st.st_ino))
        {
            continue;
        }

        let mut stack = vec![watch_root.clone()];
        while let Some(dir) = stack.pop() {
            let Ok(rd) = fs::read_dir(&dir) else {
                return ScanOutcome::dirty(warnings);
            };
            for item in rd {
                let Ok(entry) = item else {
                    return ScanOutcome::dirty(warnings);
                };
                let name = entry.file_name();
                let is_vcs_name = name.to_str().is_some_and(|s| VCS_DIRS.contains(&s));
                let child = entry.path();
                let Some((target_st, entry_ts)) = stat_entry(&child) else {
                    return ScanOutcome::dirty(warnings);
                };
                let is_dir = (target_st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
                if is_dir && is_vcs_name {
                    continue;
                }
                if !count_entry(
                    &mut visited,
                    entry_cap,
                    hook_name,
                    watch_root,
                    &mut warnings,
                ) {
                    return ScanOutcome::dirty(warnings);
                }
                observe(&mut max_mtime, entry_ts);
                if is_dir && seen_dirs.insert((target_st.st_dev, target_st.st_ino)) {
                    stack.push(child);
                }
            }
        }
    }

    ScanOutcome {
        max_mtime,
        complete: true,
        warnings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watch_entry_cap_marks_dirty_warns_and_blocks_post_write_refresh() {
        let root = super::super::tmp_dir("watch-cap");
        let watched = root.join("watched");
        fs::create_dir_all(&watched).unwrap();
        for i in 0..6 {
            fs::write(watched.join(format!("f{i}.conf")), "x\n").unwrap();
        }
        // VCS directory with many files must NOT count toward the cap.
        let git_dir = watched.join(".git/objects");
        fs::create_dir_all(&git_dir).unwrap();
        for i in 0..20 {
            fs::write(git_dir.join(format!("obj{i}")), "y\n").unwrap();
        }

        let hook = HookManifest {
            path: root.join("etc/mortis/hooks.d/10-cap.conf"),
            name: "cap-hook".into(),
            events: vec![HookEvent::PreResolve, HookEvent::ConfigWriter],
            command: vec!["/bin/true".into()],
            watch: vec![watched.clone()],
            stamp: None,
            timeout: 30,
            on_error: None,
        };

        // 1 dir + 6 files = 7 entries: within cap of 10 (proving 20 .git files were skipped).
        let ok_check = check_watch_freshness_with_cap(&hook, &root, true, 10, None);
        assert!(ok_check.scan_complete);
        assert!(ok_check.max_watch_mtime.is_some());
        assert!(ok_check.warnings.is_empty());

        // Write stamp from clean scan so we can verify cap hit does NOT overwrite it.
        let updated =
            update_auto_stamp_with_policy(&hook, &root, &ok_check, false, true, None).unwrap();
        assert!(matches!(updated, StampUpdateOutcome::Updated(_)));

        // Exceeding cap of 4: dirty, incomplete, warning names hook and watched path.
        let capped = check_watch_freshness_with_cap(&hook, &root, true, 4, None);
        assert_eq!(capped.verdict, WatchVerdict::Dirty);
        assert!(!capped.scan_complete);
        assert!(capped.max_watch_mtime.is_none());
        assert_eq!(capped.warnings.len(), 1);
        assert!(capped.warnings[0].contains("cap-hook"));
        assert!(capped.warnings[0].contains(&watched.display().to_string()));

        // Post-config-writer refresh MUST leave stamp unrefreshed when cap is exceeded.
        let refresh = refresh_auto_stamp_after_write_with_cap(&hook, &root, 4, None).unwrap();
        assert_eq!(refresh.outcome, StampUpdateOutcome::SkippedIncompleteScan);
        assert_eq!(refresh.warnings.len(), 1);

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn auto_stamp_rejects_symlinks_non_regular_and_unsafe_ancestry_while_explicit_follows() {
        use std::os::unix::fs::{PermissionsExt, symlink};

        use crate::sys::safe_fs::current_euid;

        let root: &'static Path = Box::leak(super::super::tmp_dir("stamp-sec").into_boxed_path());
        let watched = root.join("watched.conf");
        fs::write(&watched, "v1\n").unwrap();

        let future_target = root.join("future-stamp");
        fs::write(&future_target, b"").unwrap();
        let future_ts = FileTimestamp {
            secs: FileTimestamp::now().secs + 3_600,
            nanos: 0,
        };
        let f = fs::OpenOptions::new()
            .write(true)
            .open(&future_target)
            .unwrap();
        set_file_mtime(&f, future_ts).unwrap();
        drop(f);

        let auto_hook = HookManifest {
            path: root.join("etc/mortis/hooks.d/10-auto.conf"),
            name: "auto-sec".into(),
            events: vec![HookEvent::PreResolve],
            command: vec!["/bin/true".into()],
            watch: vec![watched.clone()],
            stamp: None,
            timeout: 30,
            on_error: None,
        };
        let auto_stamp = auto_stamp_path(root, &auto_hook.name);
        let stamp_dir = auto_stamp.parent().unwrap();
        fs::create_dir_all(stamp_dir).unwrap();
        for anc in [
            root.join("var"),
            root.join("var/cache"),
            root.join("var/cache/mortis"),
            stamp_dir.to_path_buf(),
        ] {
            fs::set_permissions(&anc, fs::Permissions::from_mode(0o755)).unwrap();
        }

        // 1. Symlink at auto-managed stamp pointing to a future file MUST register Dirty
        //    so `update_auto_stamp` runs and fails closed on `O_NOFOLLOW`.
        symlink(&future_target, &auto_stamp).unwrap();
        let sym_check = check_watch_freshness_with_cap(&auto_hook, root, true, 64, None);
        assert_eq!(sym_check.verdict, WatchVerdict::Dirty);
        assert!(matches!(
            update_auto_stamp_with_policy(&auto_hook, root, &sym_check, false, true, None),
            Err(HookSecurityError::SymlinkNotAllowed { .. })
        ));
        fs::remove_file(&auto_stamp).unwrap();

        // 2. Non-regular file (directory) at auto-managed stamp MUST register Dirty.
        fs::create_dir(&auto_stamp).unwrap();
        assert_eq!(
            check_watch_freshness_with_cap(&auto_hook, root, true, 64, None).verdict,
            WatchVerdict::Dirty
        );
        fs::remove_dir(&auto_stamp).unwrap();

        // 3. Regular auto-managed stamp with future mtime: Clean under matching OwnerPolicy,
        //    Dirty on group-writable stamp, group-writable parent dir, wrong owner UID, or
        //    OwnerPolicy::ROOT under `/tmp`.
        fs::write(&auto_stamp, b"").unwrap();
        fs::set_permissions(&auto_stamp, fs::Permissions::from_mode(0o644)).unwrap();
        let sf = fs::OpenOptions::new()
            .write(true)
            .open(&auto_stamp)
            .unwrap();
        set_file_mtime(&sf, future_ts).unwrap();
        drop(sf);

        let pol = OwnerPolicy {
            required_uid: current_euid(),
            forbid_mode_bits: 0o022,
            enforce_from: Some(root),
        };
        assert_eq!(
            check_watch_freshness_with_cap(&auto_hook, root, true, 64, Some(pol)).verdict,
            WatchVerdict::Clean
        );

        // Group-writable stamp -> Dirty.
        fs::set_permissions(&auto_stamp, fs::Permissions::from_mode(0o664)).unwrap();
        assert_eq!(
            check_watch_freshness_with_cap(&auto_hook, root, true, 64, Some(pol)).verdict,
            WatchVerdict::Dirty
        );
        fs::set_permissions(&auto_stamp, fs::Permissions::from_mode(0o644)).unwrap();

        // Group-writable parent dir -> Dirty.
        fs::set_permissions(stamp_dir, fs::Permissions::from_mode(0o775)).unwrap();
        assert_eq!(
            check_watch_freshness_with_cap(&auto_hook, root, true, 64, Some(pol)).verdict,
            WatchVerdict::Dirty
        );
        fs::set_permissions(stamp_dir, fs::Permissions::from_mode(0o755)).unwrap();

        // Wrong owner UID -> Dirty.
        let wrong_uid = OwnerPolicy {
            required_uid: current_euid().wrapping_add(1),
            ..pol
        };
        assert_eq!(
            check_watch_freshness_with_cap(&auto_hook, root, true, 64, Some(wrong_uid)).verdict,
            WatchVerdict::Dirty
        );

        // Production OwnerPolicy::ROOT under `/tmp` (01777) -> Dirty.
        assert_eq!(
            check_watch_freshness_with_cap(&auto_hook, root, true, 64, Some(OwnerPolicy::ROOT))
                .verdict,
            WatchVerdict::Dirty
        );

        // 4. Explicit `hook.stamp = Some(...)` continues to follow symlinks via `stat`.
        let explicit_link = root.join("explicit.stamp");
        symlink(&future_target, &explicit_link).unwrap();
        let explicit_hook = HookManifest {
            stamp: Some(explicit_link),
            ..auto_hook
        };
        assert_eq!(
            check_watch_freshness_with_cap(&explicit_hook, root, true, 64, Some(OwnerPolicy::ROOT))
                .verdict,
            WatchVerdict::Clean
        );

        let _ = fs::remove_dir_all(root);
    }
}
