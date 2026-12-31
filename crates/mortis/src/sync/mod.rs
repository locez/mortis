//! Native parallel repository synchronization (`mortis sync`) engine,
//! `git`/`rsync`/`emaint` backends, Portage `/etc/portage/repo.postsync.d/*`
//! and `/etc/portage/postsync.d/*` hook execution, and live ANSI TTY sync
//! dashboard.

mod dash;
mod diff;
mod emerge_log;
mod engine;
mod env;
mod git;
mod git_fastpath;
mod git_verify;
mod plan;
mod postsync;
mod proc;
mod rsync;
mod rsync_stage;
mod warm;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_e2e;
#[cfg(test)]
mod tests_git_fastpath;
#[cfg(test)]
mod tests_hardening;
#[cfg(test)]
mod tests_parity;
#[cfg(test)]
mod tests_security;

use std::path::{Path, PathBuf};

use mortis_store::config::RepoConfig;

use crate::args::Verbosity;
use crate::output::ColorChoice;

/// Default maximum number of repositories synchronized concurrently.
pub(crate) const DEFAULT_SYNC_JOBS: usize = 4;

/// Default Gentoo release OpenPGP keyring path checked when
/// `sync-openpgp-key-path` is not explicitly set.
const DEFAULT_GENTOO_OPENPGP_KEY: &str = "/usr/share/openpgp-keys/gentoo-release.asc";

/// Resolves the OpenPGP keyring path for git signature / gemato MetaManifest
/// verification, failing closed if an explicit `sync-openpgp-key-path` is
/// missing or neither an explicit key nor [`DEFAULT_GENTOO_OPENPGP_KEY`]
/// exists on disk (never falling back to an ambient `~/.gnupg` keyring).
pub(crate) fn resolve_openpgp_key_path(repo: &RepoConfig) -> Result<PathBuf, String> {
    resolve_openpgp_key_path_with_default(repo, Path::new(DEFAULT_GENTOO_OPENPGP_KEY))
}

/// Testable helper for [`resolve_openpgp_key_path`] using an explicit fallback
/// key path instead of the host default.
pub(crate) fn resolve_openpgp_key_path_with_default(
    repo: &RepoConfig,
    default_key: &Path,
) -> Result<PathBuf, String> {
    if let Some(explicit) = &repo.sync_openpgp_key_path {
        if !explicit.is_file() {
            return Err(format!(
                "configured sync-openpgp-key-path does not exist: {}",
                explicit.display()
            ));
        }
        return Ok(explicit.clone());
    }
    if default_key.is_file() {
        return Ok(default_key.to_path_buf());
    }
    Err(format!(
        "signature verification enabled for repository '{}' but no OpenPGP key file exists \
         (configure sync-openpgp-key-path or install {})",
        repo.name,
        default_key.display()
    ))
}

/// Configuration options for a `mortis sync` (or `mortis upgrade --sync`) run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SyncOptions {
    /// Explicitly requested repository names; empty selects all configured
    /// repositories with `auto-sync = yes` and a configured `sync-type`.
    pub(crate) repos: Vec<String>,
    /// Portage configuration root (`PORTAGE_CONFIGROOT`).
    pub(crate) config_root: PathBuf,
    /// Target filesystem root (`ROOT`).
    pub(crate) root: PathBuf,
    /// Explicit repository location overrides (`repo_name -> path`).
    pub(crate) repo_overrides: Vec<(String, PathBuf)>,
    /// Maximum number of concurrent repository sync jobs (`>= 1`).
    pub(crate) jobs: usize,
    /// Plan and report repositories without mutating disk or spawning tools.
    pub(crate) dry_run: bool,
    /// Emit a single `mortis_plan::SyncReport` JSON document on stdout.
    pub(crate) json: bool,
    /// Human output verbosity (`-q` / normal / `-v`).
    pub(crate) verbosity: Verbosity,
    /// Terminal color and interactive ANSI preference (`--color`).
    pub(crate) color: ColorChoice,
    /// Test-only: skip inheriting ambient host Portage env vars in unit tests.
    #[cfg(test)]
    pub(crate) ignore_host_env: bool,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            repos: Vec::new(),
            config_root: PathBuf::from("/"),
            root: PathBuf::from("/"),
            repo_overrides: Vec::new(),
            jobs: DEFAULT_SYNC_JOBS,
            dry_run: false,
            json: false,
            verbosity: Verbosity::Normal,
            color: ColorChoice::Auto,
            #[cfg(test)]
            ignore_host_env: false,
        }
    }
}

/// Runs standalone `mortis sync`, rendering `--json` to stdout or a human
/// progress dashboard and summary to stderr.
///
/// Returns exit code `0` on success, `1` when any repository failed,
/// `130` on `SIGINT`, or `143` on `SIGTERM`.
pub(crate) fn run_sync(opts: SyncOptions) -> Result<u8, String> {
    let emit_json = opts.json;
    engine::run_sync_inner(&opts, emit_json, None)
}

/// Runs repository synchronization as a pre-step for `mortis upgrade --sync`.
///
/// Never writes a `SyncReport` to stdout (even if `opts.json` was set), so
/// `upgrade`'s own `--json` / `--ndjson` stdout contract remains intact.
/// Returns `0` on success, `1` on sync failure, `130` on `SIGINT`, or
/// `143` on `SIGTERM`.
pub(crate) fn run_sync_for_upgrade(mut opts: SyncOptions) -> Result<u8, String> {
    opts.json = false;
    engine::run_sync_inner(&opts, false, None)
}
