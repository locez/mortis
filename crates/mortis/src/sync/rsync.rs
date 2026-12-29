//! `sync-type = rsync` backend (direct parallel `rsync` with `--stats`
//! classification, staged `gemato verify` MetaManifest verification under
//! dropped `sync-user` privileges, Portage default excludes & `--` guard) and
//! concurrent per-repository `emaint sync -r <repo>` fallback for verified
//! rsync and uncommon `sync-type` backends (`webrsync`, `mercurial`, `svn`,
//! `cvs`, `tar`).

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::fs::{MetadataExt, chown};
use std::path::{Component, Path, PathBuf};

use mortis_plan::RepoSyncStatus;
use mortis_store::config::RepoConfig;

use super::engine::{BackendOutcome, StageReporter};
use super::git::effective_volatile;
use super::proc::{
    SyncCtx, SyncUserSpec, TempDirGuard, ToolEnv, resolve_effective_sync_user,
    resolve_repo_owner_sync_user, resolve_verify_sync_user,
};
use super::resolve_openpgp_key_path;

/// Portage-compatible base flags passed to direct `rsync` invocations
/// (`--delete` is added separately only when `volatile != Some(true)`).
const RSYNC_BASE_OPTS: [&str; 12] = [
    "--recursive",
    "--links",
    "--safe-links",
    "--perms",
    "--times",
    "--omit-dir-times",
    "--compress",
    "--force",
    "--whole-file",
    "--stats",
    "--timeout=180",
    "--chmod=ug-s",
];

/// Portage default rsync excludes protecting local distfiles, overlays, and
/// binary packages when `--delete` is active.
const RSYNC_DEFAULT_EXCLUDES: [&str; 3] = [
    "--exclude=/distfiles",
    "--exclude=/local",
    "--exclude=/packages",
];

/// Selected execution strategy for a `sync-type = rsync` repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RsyncStrategy {
    /// Delegate concurrently to `emaint sync -r <repo>` (which runs Portage's
    /// MetaManifest verification and `repo.postsync.d` internally).
    Emaint,
    /// Invoke `rsync` directly, optionally followed by `gemato verify`.
    DirectRsync {
        /// Whether to verify MetaManifest via `gemato verify` after `rsync`.
        verify_metamanifest: bool,
    },
}

/// Resolves whether MetaManifest verification is active for an `rsync` repo.
///
/// Defaults safely to `true` on `[gentoo]` when `sync-rsync-verify-metamanifest`
/// is unset (e.g. custom `--config-root` overriding `[gentoo]` without copying
/// `/usr/share/portage/config/repos.conf`).
pub(crate) fn effective_verify_metamanifest(repo: &RepoConfig) -> bool {
    repo.sync_rsync_verify_metamanifest
        .unwrap_or_else(|| repo.name == "gentoo")
}

/// Pure routing decision for `sync-type = rsync`.
pub(crate) fn select_rsync_strategy(repo: &RepoConfig, emaint_available: bool) -> RsyncStrategy {
    if effective_verify_metamanifest(repo) {
        if emaint_available {
            RsyncStrategy::Emaint
        } else {
            RsyncStrategy::DirectRsync {
                verify_metamanifest: true,
            }
        }
    } else {
        RsyncStrategy::DirectRsync {
            verify_metamanifest: false,
        }
    }
}

/// Normalizes a URI or directory path so it ends with a single trailing `/`.
pub(crate) fn normalize_trailing_slash(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed == "/" {
        return "/".to_owned();
    }
    let without = trimmed.trim_end_matches('/');
    format!("{without}/")
}

/// Parsed exclusion plan for determining whether a verified direct-`rsync`
/// repository can safely use sibling staging + directory swap without losing
/// excluded local subtrees.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RsyncExcludePlan {
    /// Root-relative paths excluded from `rsync` that must be relocated from
    /// the live tree into the verified staging tree before swapping.
    pub(crate) preserve_roots: Vec<PathBuf>,
    /// `true` when `sync-rsync-extra-opts` contains dynamic/glob/unanchored
    /// exclusion rules (`--exclude-from`, `--filter`, wildcards, unanchored
    /// patterns) whose matched files cannot be enumerated statically for safe
    /// directory replacement.
    pub(crate) unsafe_to_stage: bool,
}

/// Analyzes Portage's default rsync excludes (`/distfiles`, `/local`,
/// `/packages`) together with `sync-rsync-extra-opts` to determine which exact
/// root-relative subtrees must be preserved across a staged directory swap, or
/// whether arbitrary exclude/filter rules forbid staged replacement.
pub(crate) fn analyze_rsync_excludes(extra_opts: &[String]) -> RsyncExcludePlan {
    let mut roots: BTreeSet<PathBuf> = ["distfiles", "local", "packages"]
        .into_iter()
        .map(PathBuf::from)
        .collect();
    let mut unsafe_to_stage = false;

    let mut iter = extra_opts.iter();
    while let Some(opt) = iter.next() {
        let pattern = if let Some(rest) = opt.strip_prefix("--exclude=") {
            Some(rest)
        } else if opt == "--exclude" {
            match iter.next() {
                Some(p) => Some(p.as_str()),
                None => {
                    unsafe_to_stage = true;
                    None
                }
            }
        } else if opt == "--exclude-from"
            || opt.starts_with("--exclude-from=")
            || opt == "--filter"
            || opt.starts_with("--filter=")
            || opt == "-F"
            || opt == "-f"
            || opt.starts_with("-f")
        {
            unsafe_to_stage = true;
            None
        } else {
            None
        };

        let Some(pat) = pattern else {
            continue;
        };
        // Portage uses `--exclude=!` to clear default excludes; ignore it as a
        // path pattern while still keeping any existing default dirs safe.
        if pat == "!" {
            continue;
        }
        // Only anchored (`/...`), literal (no glob metacharacters, no `..`)
        // paths can be statically relocated with certainty; unanchored or glob
        // patterns can match arbitrary nested files across the tree.
        let Some(anchored) = pat.strip_prefix('/') else {
            unsafe_to_stage = true;
            continue;
        };
        let trimmed = anchored.trim_end_matches('/');
        if trimmed.is_empty()
            || trimmed.contains(['*', '?', '[', ']'])
            || Path::new(trimmed)
                .components()
                .any(|c| !matches!(c, Component::Normal(_)))
        {
            unsafe_to_stage = true;
            continue;
        }
        roots.insert(PathBuf::from(trimmed));
    }

    RsyncExcludePlan {
        preserve_roots: roots.into_iter().collect(),
        unsafe_to_stage,
    }
}

/// Builds hardened arguments for direct `rsync` synchronization into `dest`
/// (pure & testable): includes Portage default excludes, omits `--delete` when
/// `volatile` is true, optionally passes `--link-dest`, and always separates
/// `uri` and `dest` with `--`.
pub(crate) fn build_rsync_args(
    repo: &RepoConfig,
    uri: &str,
    dest: &Path,
    link_dest: Option<&Path>,
    volatile: bool,
) -> Vec<OsString> {
    let mut args: Vec<OsString> = RSYNC_BASE_OPTS.iter().map(OsString::from).collect();
    if !volatile {
        args.push("--delete".into());
    }
    for excl in RSYNC_DEFAULT_EXCLUDES {
        args.push(excl.into());
    }
    if let Some(prev) = link_dest {
        let mut opt = OsString::from("--link-dest=");
        opt.push(prev.as_os_str());
        args.push(opt);
    }
    for opt in &repo.sync_rsync_extra_opts {
        args.push(opt.into());
    }
    if !repo.sync_rsync_extra_opts.is_empty() {
        args.push("--chmod=ug-s".into());
    }
    args.push("--".into());
    args.push(normalize_trailing_slash(uri).into());
    args.push(normalize_trailing_slash(&dest.to_string_lossy()).into());
    args
}

/// Builds arguments for `gemato verify` MetaManifest verification with a
/// required pinned OpenPGP key path (never falling back to ambient `~/.gnupg`).
pub(crate) fn build_gemato_verify_args(target_dir: &Path, key_path: &Path) -> Vec<OsString> {
    vec![
        "verify".into(),
        "-s".into(),
        "-R".into(),
        "-K".into(),
        key_path.as_os_str().to_os_string(),
        target_dir.as_os_str().to_os_string(),
    ]
}

/// Builds arguments for `emaint sync -r <repo.name>`.
pub(crate) fn build_emaint_args(repo_name: &str) -> Vec<OsString> {
    vec!["sync".into(), "-r".into(), repo_name.into()]
}

/// Parsed counters from `rsync --stats` output.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct RsyncStats {
    /// `Number of regular files transferred:` (or legacy `Number of files transferred:`).
    pub(crate) transferred: u64,
    /// `Number of created files:`.
    pub(crate) created: u64,
    /// `Number of deleted files:`.
    pub(crate) deleted: u64,
}

impl RsyncStats {
    /// Returns `true` when rsync transferred, created, or deleted at least one file.
    pub(crate) const fn is_updated(self) -> bool {
        self.transferred > 0 || self.created > 0 || self.deleted > 0
    }

    /// Formats a concise human-readable summary of transfer counters.
    pub(crate) fn summary(self) -> String {
        if !self.is_updated() {
            return "up to date".to_owned();
        }
        let mut parts = Vec::new();
        if self.transferred > 0 {
            let noun = if self.transferred == 1 {
                "file"
            } else {
                "files"
            };
            parts.push(format!("{} {noun} transferred", self.transferred));
        }
        if self.created > 0 {
            parts.push(format!("+{} created", self.created));
        }
        if self.deleted > 0 {
            parts.push(format!("-{} deleted", self.deleted));
        }
        parts.join(", ")
    }
}

/// Parses `rsync --stats` stdout into [`RsyncStats`].
pub(crate) fn parse_rsync_stats(stdout: &str) -> RsyncStats {
    let mut stats = RsyncStats::default();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed
            .strip_prefix("Number of regular files transferred:")
            .or_else(|| trimmed.strip_prefix("Number of files transferred:"))
            && let Some(n) = parse_leading_stat_u64(rest)
        {
            stats.transferred = n;
        } else if let Some(rest) = trimmed.strip_prefix("Number of created files:")
            && let Some(n) = parse_leading_stat_u64(rest)
        {
            stats.created = n;
        } else if let Some(rest) = trimmed.strip_prefix("Number of deleted files:")
            && let Some(n) = parse_leading_stat_u64(rest)
        {
            stats.deleted = n;
        }
    }
    stats
}

fn parse_leading_stat_u64(raw: &str) -> Option<u64> {
    let token = raw.split_whitespace().next()?;
    let clean: String = token.chars().filter(|c| *c != ',').collect();
    clean.parse::<u64>().ok()
}

/// Synchronizes one `sync-type = rsync` repository.
pub(crate) async fn sync_rsync(
    repo: &RepoConfig,
    ctx: &SyncCtx,
    stage: &StageReporter,
) -> BackendOutcome {
    let emaint_available = ctx.find_binary("emaint").is_some();
    match select_rsync_strategy(repo, emaint_available) {
        RsyncStrategy::Emaint => sync_emaint(repo, ctx, stage).await,
        RsyncStrategy::DirectRsync {
            verify_metamanifest,
        } => sync_rsync_direct(repo, ctx, stage, verify_metamanifest).await,
    }
}

fn can_stage_replace_existing(
    location: &Path,
    parent: &Path,
    exclude_plan: &RsyncExcludePlan,
) -> bool {
    if exclude_plan.unsafe_to_stage {
        return false;
    }
    let (Ok(loc_meta), Ok(parent_meta)) =
        (fs::symlink_metadata(location), fs::symlink_metadata(parent))
    else {
        return false;
    };
    if loc_meta.file_type().is_symlink()
        || !loc_meta.is_dir()
        || loc_meta.dev() != parent_meta.dev()
    {
        return false;
    }
    // Every existing excluded entry that must be relocated into the staging
    // directory must reside on the same filesystem (not a nested mountpoint
    // that would fail `rename` with `EXDEV`/`EBUSY`).
    for rel in &exclude_plan.preserve_roots {
        let entry_path = location.join(rel);
        match fs::symlink_metadata(&entry_path) {
            Ok(m) if m.dev() != parent_meta.dev() => return false,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return false,
        }
    }
    true
}

fn staged_tree_changed(old_dir: &Path, staged_dir: &Path) -> bool {
    for rel in ["Manifest", "Manifest.gz", "metadata/timestamp.chk"] {
        let a = fs::read(old_dir.join(rel)).ok();
        let b = fs::read(staged_dir.join(rel)).ok();
        if a != b {
            return true;
        }
    }
    false
}

/// Attempts an atomic Linux `renameat2(AT_FDCWD, a, AT_FDCWD, b, RENAME_EXCHANGE)`
/// swap between two existing paths on the same filesystem.
///
/// Returns `Ok(true)` if exchanged atomically, `Ok(false)` if the kernel or
/// filesystem does not support `RENAME_EXCHANGE` (`ENOSYS`/`EINVAL`/
/// `EOPNOTSUPP`/`EPERM`/`EXDEV`), or `Err` on unexpected I/O failure.
///
/// Gated on `target_env = "gnu"` because musl 1.2.4 (shipped in Ubuntu 24.04
/// `musl-tools` release builders) does not export the `renameat2(2)` symbol;
/// musl builds cleanly fall back to the transactional backup swap path.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[allow(unsafe_code)]
fn try_rename_exchange(a: &Path, b: &Path) -> io::Result<bool> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    const AT_FDCWD: std::ffi::c_int = -100;
    const RENAME_EXCHANGE: std::ffi::c_uint = 2;
    const ENOSYS: i32 = 38;
    const EINVAL: i32 = 22;
    const EOPNOTSUPP: i32 = 95;
    const EPERM: i32 = 1;
    const EXDEV: i32 = 18;

    unsafe extern "C" {
        fn renameat2(
            olddirfd: std::ffi::c_int,
            oldpath: *const std::ffi::c_char,
            newdirfd: std::ffi::c_int,
            newpath: *const std::ffi::c_char,
            flags: std::ffi::c_uint,
        ) -> std::ffi::c_int;
    }

    let c_a = CString::new(a.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in path"))?;
    let c_b = CString::new(b.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL byte in path"))?;
    // SAFETY: `c_a` and `c_b` are valid NUL-terminated C strings live for the
    // duration of the call; `AT_FDCWD` and `RENAME_EXCHANGE` are Linux ABI constants.
    let rc = unsafe {
        renameat2(
            AT_FDCWD,
            c_a.as_ptr(),
            AT_FDCWD,
            c_b.as_ptr(),
            RENAME_EXCHANGE,
        )
    };
    if rc == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    if matches!(
        err.raw_os_error(),
        Some(ENOSYS | EINVAL | EOPNOTSUPP | EPERM | EXDEV)
    ) {
        return Ok(false);
    }
    Err(err)
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn try_rename_exchange(_a: &Path, _b: &Path) -> io::Result<bool> {
    Ok(false)
}

fn rollback_relocated_excludes(relocated: &[(PathBuf, PathBuf)]) {
    for (orig, moved) in relocated.iter().rev() {
        let _ = fs::rename(moved, orig);
    }
}

pub(super) fn relocate_excluded_entries(
    target: &Path,
    staged_dir: &Path,
    preserve_roots: &[PathBuf],
) -> Result<Vec<(PathBuf, PathBuf)>, String> {
    let check_root_dir = |dir: &Path, label: &str| -> Result<(), String> {
        let meta = fs::symlink_metadata(dir)
            .map_err(|e| format!("cannot inspect {label} {}: {e}", dir.display()))?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!(
                "refusing excluded relocation: {label} {} is not a real directory",
                dir.display()
            ));
        }
        Ok(())
    };
    check_root_dir(target, "target")?;
    check_root_dir(staged_dir, "staging directory")?;

    let mut relocated = Vec::new();
    for rel in preserve_roots {
        let mut comps = Vec::new();
        for comp in rel.components() {
            match comp {
                std::path::Component::Normal(seg) => comps.push(seg),
                _ => {
                    rollback_relocated_excludes(&relocated);
                    return Err(format!(
                        "refusing non-relative excluded entry path: {}",
                        rel.display()
                    ));
                }
            }
        }
        if comps.is_empty() {
            continue;
        }

        // Verify every intermediate component inside `target` is a real
        // non-symlink directory before touching the leaf entry.
        let mut src_cur = target.to_path_buf();
        let mut missing_src = false;
        for seg in &comps[..comps.len() - 1] {
            src_cur.push(seg);
            match fs::symlink_metadata(&src_cur) {
                Ok(m) if m.file_type().is_symlink() => {
                    rollback_relocated_excludes(&relocated);
                    return Err(format!(
                        "refusing to traverse symlink component {} while preserving excluded entries",
                        src_cur.display()
                    ));
                }
                Ok(m) if !m.is_dir() => {
                    missing_src = true;
                    break;
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    missing_src = true;
                    break;
                }
                Err(e) => {
                    rollback_relocated_excludes(&relocated);
                    return Err(format!(
                        "cannot inspect excluded entry ancestor {}: {e}",
                        src_cur.display()
                    ));
                }
            }
        }
        if missing_src {
            continue;
        }
        let src = src_cur.join(comps[comps.len() - 1]);
        match fs::symlink_metadata(&src) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                rollback_relocated_excludes(&relocated);
                return Err(format!(
                    "cannot inspect excluded entry {}: {e}",
                    src.display()
                ));
            }
        }

        // Verify and materialize intermediate components inside `staged_dir`
        // step-by-step without ever traversing a symlink component.
        let mut dst_cur = staged_dir.to_path_buf();
        for seg in &comps[..comps.len() - 1] {
            dst_cur.push(seg);
            match fs::symlink_metadata(&dst_cur) {
                Ok(m) if m.file_type().is_symlink() => {
                    rollback_relocated_excludes(&relocated);
                    return Err(format!(
                        "refusing to traverse symlink component {} in staging tree",
                        dst_cur.display()
                    ));
                }
                Ok(m) if !m.is_dir() => {
                    rollback_relocated_excludes(&relocated);
                    return Err(format!(
                        "cannot create parent for preserved entry {}: {} is not a directory",
                        rel.display(),
                        dst_cur.display()
                    ));
                }
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if let Err(ce) = fs::create_dir(&dst_cur) {
                        rollback_relocated_excludes(&relocated);
                        return Err(format!(
                            "cannot create parent for preserved entry {}: {ce}",
                            dst_cur.display()
                        ));
                    }
                }
                Err(e) => {
                    rollback_relocated_excludes(&relocated);
                    return Err(format!(
                        "cannot inspect staging parent {}: {e}",
                        dst_cur.display()
                    ));
                }
            }
        }
        let dst = dst_cur.join(comps[comps.len() - 1]);
        if fs::symlink_metadata(&dst).is_ok() {
            // Upstream tree already provides this path (e.g. via `--exclude=!`).
            continue;
        }
        if let Err(e) = fs::rename(&src, &dst) {
            rollback_relocated_excludes(&relocated);
            return Err(format!(
                "cannot preserve excluded entry {} across staged rsync swap: {e}",
                src.display()
            ));
        }
        relocated.push((src, dst));
    }
    Ok(relocated)
}

fn swap_staged_dir_into_place(
    staged: &mut TempDirGuard,
    target: &Path,
    parent: &Path,
    tag: &str,
    preserve_roots: &[PathBuf],
) -> Result<(), String> {
    if !target.exists() {
        fs::rename(staged.path(), target).map_err(|e| {
            format!(
                "cannot move verified rsync tree into {}: {e}",
                target.display()
            )
        })?;
        staged.disarm();
        return Ok(());
    }

    // Relocate preserved excluded subtrees (`distfiles`, `local`, `packages`,
    // and anchored `--exclude=/...` entries) into the verified staging tree
    // AFTER MetaManifest verification and BEFORE swapping so they survive
    // atomically and are rolled back cleanly on any swap failure.
    let relocated = relocate_excluded_entries(target, staged.path(), preserve_roots)?;

    // Prefer Linux `renameat2(RENAME_EXCHANGE)` so `target` never briefly
    // disappears (`ENOENT` gap). On success, `staged.path()` holds the old
    // tree and remains armed so `TempDirGuard::drop` cleans it up.
    match try_rename_exchange(staged.path(), target) {
        Ok(true) => return Ok(()),
        Ok(false) => {}
        Err(e) => {
            rollback_relocated_excludes(&relocated);
            return Err(format!(
                "cannot atomically swap verified rsync tree into {}: {e}",
                target.display()
            ));
        }
    }

    let mut backup = match TempDirGuard::create_in_with_mode(parent, &format!("old-{tag}"), 0o700) {
        Ok(guard) => guard,
        Err(e) => {
            rollback_relocated_excludes(&relocated);
            return Err(format!(
                "cannot allocate swap directory under {}: {e}",
                parent.display()
            ));
        }
    };
    let backup_path = backup.path().to_path_buf();
    let _ = fs::remove_dir(&backup_path);

    if let Err(e) = fs::rename(target, &backup_path) {
        backup.disarm();
        rollback_relocated_excludes(&relocated);
        return Err(format!(
            "cannot replace existing repository directory {}: {e}",
            target.display()
        ));
    }
    if let Err(e) = fs::rename(staged.path(), target) {
        let _ = fs::rename(&backup_path, target);
        backup.disarm();
        rollback_relocated_excludes(&relocated);
        return Err(format!(
            "cannot activate verified rsync tree at {}: {e}",
            target.display()
        ));
    }
    staged.disarm();
    // `backup` drops here and removes the previous tree cleanly (excluded
    // entries were already moved into `target`).
    Ok(())
}

async fn sync_rsync_direct(
    repo: &RepoConfig,
    ctx: &SyncCtx,
    stage: &StageReporter,
    verify_metamanifest: bool,
) -> BackendOutcome {
    let Some(uri) = repo
        .sync_uri
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return BackendOutcome::failed(format!(
            "repository '{}' has sync-type = rsync but no sync-uri configured",
            repo.name
        ));
    };

    let key_path = if verify_metamanifest {
        match resolve_openpgp_key_path(repo) {
            Ok(p) => Some(p),
            Err(err) => return BackendOutcome::failed(err),
        }
    } else {
        None
    };

    let configured_user = match resolve_effective_sync_user(repo.sync_user.as_deref()) {
        Ok(u) => u,
        Err(err) => return BackendOutcome::failed(err),
    };
    let owner_fallback = if configured_user.is_none() && repo.location.exists() {
        resolve_repo_owner_sync_user(&repo.location)
    } else {
        None
    };
    let exec_user = configured_user.as_ref().or(owner_fallback.as_ref());

    let existed = repo.location.exists();
    let parent = repo.location.parent().filter(|p| !p.as_os_str().is_empty());
    if let Some(p) = parent
        && let Err(e) = fs::create_dir_all(p)
    {
        return BackendOutcome::failed(format!(
            "cannot create parent directory {}: {e}",
            p.display()
        ));
    }

    // Stage MetaManifest-verified syncs into a sibling directory whenever
    // feasible (fresh sync, or existing non-mountpoint non-volatile dir via
    // `--link-dest` when all excluded paths can be safely preserved) so a
    // forged/tampered tree is never left live on disk.
    let volatile = effective_volatile(repo);
    let exclude_plan = analyze_rsync_excludes(&repo.sync_rsync_extra_opts);
    let tag = TempDirGuard::sanitize_tag(&repo.name);
    let stage_existing = verify_metamanifest
        && existed
        && !volatile
        && parent.is_some_and(|p| can_stage_replace_existing(&repo.location, p, &exclude_plan));
    let use_staging = verify_metamanifest && parent.is_some() && (!existed || stage_existing);

    let mut staging_guard = if use_staging && let Some(p) = parent {
        match TempDirGuard::create_in_with_mode(p, &format!("rsync-{tag}"), 0o755) {
            Ok(guard) => {
                if let Some(user) = exec_user
                    && let Err(e) = guard.chown_for_sync_user(user)
                {
                    return BackendOutcome::failed(format!(
                        "cannot set ownership on staging directory {}: {e}",
                        guard.path().display()
                    ));
                }
                Some(guard)
            }
            Err(e) => {
                return BackendOutcome::failed(format!(
                    "cannot create rsync staging directory under {}: {e}",
                    p.display()
                ));
            }
        }
    } else {
        None
    };

    if staging_guard.is_none() {
        if let Err(e) = fs::create_dir_all(&repo.location) {
            return BackendOutcome::failed(format!(
                "cannot create repository directory {}: {e}",
                repo.location.display()
            ));
        }
        if !existed
            && let Some(user) = exec_user
            && let Err(e) = chown(&repo.location, Some(user.uid), Some(user.gid))
        {
            return BackendOutcome::failed(format!(
                "cannot set ownership on {}: {e}",
                repo.location.display()
            ));
        }
    }

    let dest_dir = staging_guard
        .as_ref()
        .map_or_else(|| repo.location.clone(), |g| g.path().to_path_buf());
    let link_dest = if stage_existing {
        fs::canonicalize(&repo.location)
            .ok()
            .or_else(|| Some(repo.location.clone()))
    } else {
        None
    };

    stage.set("rsyncing");
    let args = build_rsync_args(repo, uri, &dest_dir, link_dest.as_deref(), volatile);
    let envs = [("LC_ALL", OsString::from("C"))];
    let out = match ctx
        .run_command("rsync", &args, &envs, exec_user, ToolEnv::Rsync)
        .await
    {
        Ok(o) => o,
        Err(err) => return BackendOutcome::failed(err.format_message()),
    };
    if out.cancelled {
        return BackendOutcome::failed("cancelled".to_owned());
    }
    if !out.success {
        return BackendOutcome::failed(format!("rsync failed: {}", out.concise_error()));
    }

    let stats = parse_rsync_stats(&out.stdout);
    let updated =
        stats.is_updated() || (stage_existing && staged_tree_changed(&repo.location, &dest_dir));
    let status = if updated {
        RepoSyncStatus::Updated
    } else {
        RepoSyncStatus::UpToDate
    };

    if let Some(ref key) = key_path {
        stage.set("verifying manifest");
        if let Err(err) = run_gemato_verify(&dest_dir, key, ctx, exec_user).await {
            let mut failed = BackendOutcome::failed(err);
            if staging_guard.is_none() {
                failed.warnings.push(format!(
                    "in-place MetaManifest verification failed for {}; tree may be untrusted until re-synced cleanly (install emaint or sync into a non-mountpoint directory)",
                    repo.location.display()
                ));
            }
            return failed;
        }
    }

    if let (Some(guard), Some(p)) = (staging_guard.as_mut(), parent)
        && let Err(err) =
            swap_staged_dir_into_place(guard, &repo.location, p, &tag, &exclude_plan.preserve_roots)
    {
        return BackendOutcome::failed(err);
    }

    BackendOutcome::native(status, Some(stats.summary()))
}

async fn run_gemato_verify(
    target_dir: &Path,
    key_path: &Path,
    ctx: &SyncCtx,
    sync_user: Option<&SyncUserSpec>,
) -> Result<(), String> {
    let verify_user = resolve_verify_sync_user(target_dir, sync_user);
    let args = build_gemato_verify_args(target_dir, key_path);
    let envs = [("LC_ALL", OsString::from("C"))];
    let out = ctx
        .run_command(
            "gemato",
            &args,
            &envs,
            verify_user.as_ref(),
            ToolEnv::Gemato,
        )
        .await
        .map_err(|e| {
            if e.is_not_found() {
                "MetaManifest verification requires 'emaint' or 'gemato' in PATH (sync-rsync-verify-metamanifest = yes)".to_owned()
            } else {
                format!("gemato verify failed: {}", e.format_message())
            }
        })?;
    if out.cancelled {
        return Err("cancelled".to_owned());
    }
    if !out.success {
        return Err(format!(
            "MetaManifest verification failed: {}",
            out.concise_error()
        ));
    }
    Ok(())
}

/// Delegates synchronization of one repository to `emaint sync -r <repo.name>`.
///
/// Used both for `sync-type = rsync` with `sync-rsync-verify-metamanifest = yes`
/// (when `emaint` is available) and for uncommon `sync-type` values (`webrsync`,
/// `mercurial`, `svn`, `cvs`, `tar`, etc.). Marks `ran_via_emaint = true`
/// because Portage's `emaint sync` runs `/etc/portage/repo.postsync.d/*` and
/// `/etc/portage/postsync.d/*` itself.
pub(crate) async fn sync_emaint(
    repo: &RepoConfig,
    ctx: &SyncCtx,
    stage: &StageReporter,
) -> BackendOutcome {
    stage.set("emaint sync");
    let args = build_emaint_args(&repo.name);
    let envs = [("LC_ALL", OsString::from("C"))];
    let out = match ctx
        .run_command("emaint", &args, &envs, None, ToolEnv::Emaint)
        .await
    {
        Ok(o) => o,
        Err(err) => return BackendOutcome::failed(err.format_message()),
    };
    if out.cancelled {
        return BackendOutcome::failed("cancelled".to_owned());
    }
    if !out.success {
        return BackendOutcome::failed(format!("emaint sync failed: {}", out.concise_error()));
    }
    let combined_lower = format!("{}\n{}", out.stdout, out.stderr).to_ascii_lowercase();
    let status = if combined_lower.contains("already up to date")
        || combined_lower.contains("already up-to-date")
    {
        RepoSyncStatus::UpToDate
    } else {
        RepoSyncStatus::Updated
    };
    BackendOutcome::emaint(status, Some("synced via emaint".to_owned()))
}
