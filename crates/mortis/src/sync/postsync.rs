//! Standard Portage `/etc/portage/repo.postsync.d/*` hook discovery and
//! execution after a successful native repository sync.

use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use mortis_store::config::RepoConfig;

use super::proc::SyncCtx;

/// Outcome of executing `<config_root>/etc/portage/repo.postsync.d/*` for one repo.
#[derive(Debug, Default)]
pub(crate) struct PostSyncOutcome {
    /// Number of executable scripts run.
    pub(crate) ran: usize,
    /// Verbose lines captured from scripts (shown under `-v`, never on stdout).
    pub(crate) notes: Vec<String>,
    /// Failure diagnostics recorded when any script fails to spawn or exits non-zero.
    pub(crate) failures: Vec<String>,
}

/// Discovers executable post-sync scripts under
/// `<config_root>/etc/portage/repo.postsync.d` in strict lexicographic
/// filename order.
///
/// Non-recursive; skips dotfiles (`.foo`), backup files ending in `~`,
/// subdirectories (and broken symlinks), and non-executable files
/// (`mode & 0o111 == 0`).
pub(crate) fn discover_postsync_scripts(config_root: &Path) -> Result<Vec<PathBuf>, String> {
    let dir = config_root.join("etc/portage/repo.postsync.d");
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let rd = fs::read_dir(&dir).map_err(|e| format!("reading {}: {e}", dir.display()))?;

    let mut entries: Vec<(Vec<u8>, PathBuf)> = Vec::new();
    for item in rd {
        let entry = item.map_err(|e| format!("reading {}: {e}", dir.display()))?;
        let fname = entry.file_name();
        let bytes = fname.as_bytes();
        if bytes.starts_with(b".") || bytes.ends_with(b"~") {
            continue;
        }
        let path = entry.path();
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if !meta.is_file() || (meta.permissions().mode() & 0o111) == 0 {
            continue;
        }
        entries.push((bytes.to_vec(), path));
    }

    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries.into_iter().map(|(_, p)| p).collect())
}

/// Executes every discovered `repo.postsync.d` script directly in its own
/// process group (`.process_group(0)`), passing Portage's exact 3 positional
/// arguments:
/// 1. `<repo.name>`
/// 2. `<sync_uri>` (empty string `""` if none)
/// 3. `<repo.location>`
///
/// Captures stdout and stderr cleanly so hook output never leaks into
/// `mortis sync --json` stdout or corrupts the live TTY dashboard.
pub(crate) async fn run_postsync_hooks(repo: &RepoConfig, ctx: &SyncCtx) -> PostSyncOutcome {
    let mut outcome = PostSyncOutcome::default();
    let scripts = match discover_postsync_scripts(&ctx.config_root) {
        Ok(s) => s,
        Err(err) => {
            outcome.failures.push(err);
            return outcome;
        }
    };
    if scripts.is_empty() {
        return outcome;
    }

    let args: Vec<OsString> = vec![
        repo.name.as_str().into(),
        repo.sync_uri.as_deref().unwrap_or("").into(),
        repo.location.as_os_str().to_os_string(),
    ];

    for script in scripts {
        if ctx.procs.is_cancelled() {
            break;
        }
        let label = script.file_name().map_or_else(
            || script.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        outcome.ran += 1;

        match ctx.run_command(&script, &args, &[], None, true).await {
            Ok(out) => {
                if out.cancelled {
                    break;
                }
                let combined_out = out.stdout.trim();
                if !combined_out.is_empty() {
                    outcome
                        .notes
                        .push(format!("repo.postsync.d/{label}: {combined_out}"));
                }
                if !out.success {
                    outcome.failures.push(format!(
                        "repo.postsync.d/{label} failed ({})",
                        out.concise_error()
                    ));
                }
            }
            Err(err) => {
                outcome
                    .failures
                    .push(format!("repo.postsync.d/{label}: {}", err.format_message()));
            }
        }
    }

    outcome
}
