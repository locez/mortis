//! Repository selection, `--dry-run` planning, and target-directory
//! writability preflight checks for `mortis sync`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use mortis_plan::{RepoSyncResult, RepoSyncStatus, SCHEMA_VERSION, SyncReport};
use mortis_store::config::RepoConfig;
use mortis_store::fuzzy::suggest;
use mortis_store::lock::is_path_writable;

use super::rsync::{RsyncStrategy, select_rsync_strategy};

/// Selects repositories to synchronize from `configured` according to
/// `requested`:
/// - Empty `requested`: all configured repos with `auto_sync == true` AND
///   `sync_type.is_some()` (preserving deterministic `configured` order).
/// - Non-empty `requested`: explicitly named repos in requested order
///   (deduplicated), including repos with `auto_sync == false`; fails clearly
///   on unknown repository names or repositories without `sync-type`.
pub(crate) fn select_repos(
    configured: &[RepoConfig],
    requested: &[String],
) -> Result<Vec<RepoConfig>, String> {
    if requested.is_empty() {
        return Ok(configured
            .iter()
            .filter(|r| r.auto_sync && r.sync_type.is_some())
            .cloned()
            .collect());
    }

    let mut selected = Vec::with_capacity(requested.len());
    let mut seen = BTreeSet::new();
    for raw in requested {
        let name = raw.trim();
        if !seen.insert(name.to_owned()) {
            continue;
        }
        let Some(repo) = configured.iter().find(|r| r.name == name) else {
            let names = configured.iter().map(|r| r.name.as_str());
            let mut msg = format!("unknown repository '{name}'");
            if let Some(best) = suggest(name, names, 1).into_iter().next() {
                msg.push_str(&format!("\nhint: did you mean '{best}'?"));
            }
            return Err(msg);
        };
        if repo.sync_type.is_none() {
            return Err(format!(
                "repository '{name}' has no sync-type configured in repos.conf"
            ));
        }
        selected.push(repo.clone());
    }
    Ok(selected)
}

/// Describes the planned backend operation for `--dry-run` output without
/// executing any external tools or mutating disk.
pub(crate) fn describe_planned_backend(repo: &RepoConfig, emaint_available: bool) -> String {
    let sync_type = repo.sync_type.as_deref().unwrap_or("unknown");
    let lower = sync_type.to_ascii_lowercase();
    match lower.as_str() {
        "git" => {
            let action = if repo.location.join(".git").exists() {
                "would update via git"
            } else {
                "would clone via git"
            };
            match repo.sync_uri.as_deref() {
                Some(uri) => format!("{action} ({uri})"),
                None => format!("{action} (missing sync-uri)"),
            }
        }
        "rsync" => match select_rsync_strategy(repo, emaint_available) {
            RsyncStrategy::Emaint => "would sync via emaint (rsync + MetaManifest)".to_owned(),
            RsyncStrategy::DirectRsync {
                verify_metamanifest: true,
            } => match repo.sync_uri.as_deref() {
                Some(uri) => format!("would sync via rsync + gemato ({uri})"),
                None => "would sync via rsync + gemato (missing sync-uri)".to_owned(),
            },
            RsyncStrategy::DirectRsync {
                verify_metamanifest: false,
            } => match repo.sync_uri.as_deref() {
                Some(uri) => format!("would sync via rsync ({uri})"),
                None => "would sync via rsync (missing sync-uri)".to_owned(),
            },
        },
        _ => format!("would sync via emaint ({sync_type})"),
    }
}

/// Constructs a `--dry-run` [`SyncReport`] without touching disk or spawning
/// any subprocesses.
pub(crate) fn build_dry_run_report(
    selected: &[RepoConfig],
    warnings: Vec<String>,
    elapsed_ms: u64,
    emaint_available: bool,
) -> SyncReport {
    let repos = selected
        .iter()
        .map(|repo| RepoSyncResult {
            repo: repo.name.clone(),
            location: repo.location.clone(),
            sync_type: repo.sync_type.clone(),
            sync_uri: repo.sync_uri.clone(),
            status: RepoSyncStatus::DryRun,
            elapsed_ms: 0,
            message: Some(describe_planned_backend(repo, emaint_available)),
            warnings: Vec::new(),
        })
        .collect();
    SyncReport {
        schema_version: SCHEMA_VERSION,
        dry_run: true,
        repos,
        elapsed_ms,
        warnings,
        diff: None,
    }
}

/// Checks the target write path(s) for a single repository location:
/// - If `<location>/.git` exists: checks `<location>/.git` and `<location>`.
/// - Else if `<location>` exists: checks `<location>`.
/// - Else: checks the nearest existing ancestor directory of `<location>`.
///
/// Returns `Some(path)` for the first unwritable target, or `None` if writable.
pub(crate) fn check_repo_writable_path(location: &Path) -> Option<PathBuf> {
    let git_dir = location.join(".git");
    if git_dir.exists() {
        if !is_path_writable(&git_dir) {
            return Some(git_dir);
        }
        if !is_path_writable(location) {
            return Some(location.to_path_buf());
        }
        return None;
    }
    if location.exists() {
        return (!is_path_writable(location)).then(|| location.to_path_buf());
    }
    let ancestor = location
        .ancestors()
        .map(|p| {
            if p.as_os_str().is_empty() {
                Path::new(".")
            } else {
                p
            }
        })
        .find(|p| p.exists())
        .unwrap_or(location);
    (!is_path_writable(ancestor)).then(|| ancestor.to_path_buf())
}

/// Finds the first selected repository whose target directory (or nearest
/// existing ancestor) is not writable by the current effective user.
pub(crate) fn first_unwritable_repo_path(selected: &[RepoConfig]) -> Option<PathBuf> {
    selected
        .iter()
        .find_map(|repo| check_repo_writable_path(&repo.location))
}
