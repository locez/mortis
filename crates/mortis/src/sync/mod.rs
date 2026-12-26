//! Native parallel repository synchronization (`mortis sync`) engine,
//! `git`/`rsync`/`emaint` backends, Portage `/etc/portage/repo.postsync.d/*`
//! hook execution, and live ANSI TTY sync dashboard.

mod dash;
mod engine;
mod git;
mod postsync;
mod proc;
mod rsync;

#[cfg(test)]
mod tests;
#[cfg(test)]
mod tests_e2e;

use std::path::PathBuf;

use crate::args::Verbosity;
use crate::output::ColorChoice;

/// Default maximum number of repositories synchronized concurrently.
#[allow(dead_code)] // Wired in Stage 4
pub(crate) const DEFAULT_SYNC_JOBS: usize = 4;

/// Configuration options for a `mortis sync` (or `mortis upgrade --sync`) run.
#[allow(dead_code)] // Wired in Stage 4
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
        }
    }
}

/// Runs standalone `mortis sync`, rendering `--json` to stdout or a human
/// progress dashboard and summary to stderr.
///
/// Returns exit code `0` on success, `1` when any repository failed,
/// `130` on `SIGINT`, or `143` on `SIGTERM`.
#[allow(dead_code)] // Wired in Stage 4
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
#[allow(dead_code)] // Wired in Stage 4
pub(crate) fn run_sync_for_upgrade(mut opts: SyncOptions) -> Result<u8, String> {
    opts.json = false;
    engine::run_sync_inner(&opts, false, None)
}
