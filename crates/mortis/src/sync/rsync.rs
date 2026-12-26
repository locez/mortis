//! `sync-type = rsync` backend (direct parallel `rsync` with `--stats`
//! classification, optional `gemato verify` MetaManifest check) and concurrent
//! per-repository `emaint sync -r <repo>` fallback for verified rsync and
//! uncommon `sync-type` backends (`webrsync`, `mercurial`, `svn`, `cvs`, `tar`).

use std::ffi::OsString;
use std::fs;
use std::path::Path;

use mortis_plan::RepoSyncStatus;
use mortis_store::config::RepoConfig;

use super::engine::{BackendOutcome, StageReporter};
use super::git::DEFAULT_GENTOO_OPENPGP_KEY;
use super::proc::{SyncCtx, resolve_effective_sync_user};

/// Portage-compatible base flags passed to direct `rsync` invocations.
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
    "--delete",
    "--stats",
    "--timeout=180",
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

/// Pure routing decision for `sync-type = rsync`.
pub(crate) fn select_rsync_strategy(repo: &RepoConfig, emaint_available: bool) -> RsyncStrategy {
    if repo.sync_rsync_verify_metamanifest == Some(true) {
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

/// Builds arguments for direct `rsync` synchronization (pure & testable).
pub(crate) fn build_rsync_args(repo: &RepoConfig, uri: &str) -> Vec<OsString> {
    let mut args: Vec<OsString> = RSYNC_BASE_OPTS.iter().map(OsString::from).collect();
    for opt in &repo.sync_rsync_extra_opts {
        args.push(opt.into());
    }
    args.push(normalize_trailing_slash(uri).into());
    args.push(normalize_trailing_slash(&repo.location.to_string_lossy()).into());
    args
}

/// Builds arguments for `gemato verify` MetaManifest verification.
pub(crate) fn build_gemato_verify_args(
    repo: &RepoConfig,
    default_key: Option<&Path>,
) -> Vec<OsString> {
    let mut args: Vec<OsString> = vec!["verify".into(), "-s".into()];
    let key = repo.sync_openpgp_key_path.as_deref().or(default_key);
    if let Some(key_path) = key {
        args.push("-R".into());
        args.push("-K".into());
        args.push(key_path.as_os_str().to_os_string());
    }
    args.push(repo.location.as_os_str().to_os_string());
    args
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

    let sync_user = match resolve_effective_sync_user(repo.sync_user.as_deref()) {
        Ok(u) => u,
        Err(err) => return BackendOutcome::failed(err),
    };

    let existed = repo.location.exists();
    if let Err(e) = fs::create_dir_all(&repo.location) {
        return BackendOutcome::failed(format!(
            "cannot create repository directory {}: {e}",
            repo.location.display()
        ));
    }
    if !existed
        && let Some(user) = sync_user
        && let Err(e) = std::os::unix::fs::chown(&repo.location, Some(user.uid), Some(user.gid))
    {
        return BackendOutcome::failed(format!(
            "cannot set ownership on {}: {e}",
            repo.location.display()
        ));
    }

    stage.set("rsyncing");
    let args = build_rsync_args(repo, uri);
    let envs = [("LC_ALL", OsString::from("C"))];
    let out = match ctx
        .run_command("rsync", &args, &envs, sync_user, false)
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
    let status = if stats.is_updated() {
        RepoSyncStatus::Updated
    } else {
        RepoSyncStatus::UpToDate
    };

    if verify_metamanifest {
        stage.set("verifying manifest");
        if let Err(err) = run_gemato_verify(repo, ctx).await {
            return BackendOutcome::failed(err);
        }
    }

    BackendOutcome::native(status, Some(stats.summary()))
}

async fn run_gemato_verify(repo: &RepoConfig, ctx: &SyncCtx) -> Result<(), String> {
    if let Some(explicit) = &repo.sync_openpgp_key_path
        && !explicit.is_file()
    {
        return Err(format!(
            "configured sync-openpgp-key-path does not exist: {}",
            explicit.display()
        ));
    }
    let default_key = Path::new(DEFAULT_GENTOO_OPENPGP_KEY);
    let default_opt = default_key.is_file().then_some(default_key);
    let args = build_gemato_verify_args(repo, default_opt);
    let envs = [("LC_ALL", OsString::from("C"))];
    let out = ctx
        .run_command("gemato", &args, &envs, None, false)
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
/// because Portage's `emaint sync` runs `/etc/portage/repo.postsync.d/*` itself.
pub(crate) async fn sync_emaint(
    repo: &RepoConfig,
    ctx: &SyncCtx,
    stage: &StageReporter,
) -> BackendOutcome {
    stage.set("emaint sync");
    let args = build_emaint_args(&repo.name);
    let envs = [("LC_ALL", OsString::from("C"))];
    let out = match ctx.run_command("emaint", &args, &envs, None, true).await {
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
