//! Standard Portage `/etc/portage/repo.postsync.d/*` (per-repo) and
//! `/etc/portage/postsync.d/*` (global) hook discovery and execution.

use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use mortis_store::config::RepoConfig;
use mortis_store::hooks::{
    HookSecurityError, is_effective_root, verify_root_safe_dir, verify_root_safe_target,
};

use super::proc::{DEFAULT_HOOK_TIMEOUT, SyncCtx, ToolEnv};

/// Outcome of executing a post-sync script directory (`repo.postsync.d` or `postsync.d`).
#[derive(Debug, Default)]
pub(crate) struct PostSyncOutcome {
    /// Verbose lines captured from scripts (shown under `-v`, never on stdout).
    pub(crate) notes: Vec<String>,
    /// Failure diagnostics recorded when any script fails to spawn or exits non-zero.
    pub(crate) failures: Vec<String>,
}

/// Discovers executable scripts directly under `dir` in strict byte-wise
/// lexicographic filename order.
///
/// Non-recursive; skips dotfiles (`.foo`), backup files ending in `~`,
/// subdirectories (and broken symlinks), and non-executable files
/// (`mode & 0o111 == 0`). When running as effective root, validates `dir` and
/// every candidate script fail-closed via `verify_root_safe_dir` /
/// `verify_root_safe_target` without symlink-following `fs::metadata`.
pub(crate) fn discover_executable_scripts(dir: &Path) -> Result<Vec<PathBuf>, String> {
    discover_executable_scripts_with(dir, is_effective_root())
}

pub(super) fn discover_executable_scripts_with(
    dir: &Path,
    enforce_root_safety: bool,
) -> Result<Vec<PathBuf>, String> {
    let dir_lmeta = match fs::symlink_metadata(dir) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("inspecting {}: {e}", dir.display())),
    };
    let scan_dir = if enforce_root_safety {
        if !dir_lmeta.file_type().is_symlink() && !dir_lmeta.is_dir() {
            return Ok(Vec::new());
        }
        verify_root_safe_dir(dir)
            .map_err(|e| format!("unsafe postsync directory {}: {e}", dir.display()))?
    } else {
        if !dir.is_dir() {
            return Ok(Vec::new());
        }
        dir.to_path_buf()
    };

    let rd = fs::read_dir(&scan_dir).map_err(|e| format!("reading {}: {e}", scan_dir.display()))?;

    let mut entries: Vec<(Vec<u8>, PathBuf)> = Vec::new();
    for item in rd {
        let entry = item.map_err(|e| format!("reading {}: {e}", scan_dir.display()))?;
        let fname = entry.file_name();
        let bytes = fname.as_bytes();
        if bytes.starts_with(b".") || bytes.ends_with(b"~") {
            continue;
        }
        let path = entry.path();
        if enforce_root_safety {
            let Ok(lmeta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if !lmeta.file_type().is_symlink() && lmeta.is_dir() {
                continue;
            }
            let resolved = match verify_root_safe_target(&path) {
                Ok(p) => p,
                Err(HookSecurityError::NotARegularFile { .. }) => continue,
                Err(HookSecurityError::Io { source, .. })
                    if source.kind() == ErrorKind::NotFound =>
                {
                    continue;
                }
                Err(e) => {
                    return Err(format!("unsafe postsync script {}: {e}", path.display()));
                }
            };
            let Ok(rmeta) = fs::symlink_metadata(&resolved) else {
                continue;
            };
            if !rmeta.is_file() || (rmeta.permissions().mode() & 0o111) == 0 {
                continue;
            }
            entries.push((bytes.to_vec(), resolved));
        } else {
            let Ok(meta) = fs::metadata(&path) else {
                continue;
            };
            if !meta.is_file() || (meta.permissions().mode() & 0o111) == 0 {
                continue;
            }
            entries.push((bytes.to_vec(), path));
        }
    }

    entries.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(entries.into_iter().map(|(_, p)| p).collect())
}

/// Discovers executable per-repo post-sync scripts under
/// `<config_root>/etc/portage/repo.postsync.d`.
pub(crate) fn discover_postsync_scripts(config_root: &Path) -> Result<Vec<PathBuf>, String> {
    discover_executable_scripts(&config_root.join("etc/portage/repo.postsync.d"))
}

/// Discovers executable global post-sync scripts under
/// `<config_root>/etc/portage/postsync.d`.
pub(crate) fn discover_global_postsync_scripts(config_root: &Path) -> Result<Vec<PathBuf>, String> {
    discover_executable_scripts(&config_root.join("etc/portage/postsync.d"))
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
    let args: Vec<OsString> = vec![
        repo.name.as_str().into(),
        repo.sync_uri.as_deref().unwrap_or("").into(),
        repo.location.as_os_str().to_os_string(),
    ];
    run_discovered_scripts(
        discover_postsync_scripts(&ctx.config_root),
        "repo.postsync.d",
        &args,
        ctx,
        |_| {},
    )
    .await
}

/// Executes every discovered global `<config_root>/etc/portage/postsync.d/*`
/// script in strict lexicographic order with 0 positional arguments.
///
/// Calls `on_start(script_name)` before spawning each script so the live TTY
/// dashboard displays active hook progress. Captures stdout and stderr cleanly.
pub(crate) async fn run_global_postsync_hooks(
    ctx: &SyncCtx,
    on_start: impl FnMut(&str),
) -> PostSyncOutcome {
    run_discovered_scripts(
        discover_global_postsync_scripts(&ctx.config_root),
        "postsync.d",
        &[],
        ctx,
        on_start,
    )
    .await
}

async fn run_discovered_scripts(
    discovered: Result<Vec<PathBuf>, String>,
    dir_label: &str,
    args: &[OsString],
    ctx: &SyncCtx,
    mut on_start: impl FnMut(&str),
) -> PostSyncOutcome {
    let mut outcome = PostSyncOutcome::default();
    let scripts = match discovered {
        Ok(s) => s,
        Err(err) => {
            outcome.failures.push(err);
            return outcome;
        }
    };
    if scripts.is_empty() {
        return outcome;
    }

    for script in scripts {
        if ctx.procs.is_cancelled() {
            break;
        }
        let label = script.file_name().map_or_else(
            || script.display().to_string(),
            |n| n.to_string_lossy().into_owned(),
        );
        on_start(&label);

        match ctx
            .run_command_with_timeout(
                &script,
                args,
                &[],
                None,
                ToolEnv::Hook,
                DEFAULT_HOOK_TIMEOUT,
            )
            .await
        {
            Ok(out) => {
                if out.cancelled {
                    break;
                }
                let trimmed_out = out.stdout.trim();
                if !trimmed_out.is_empty() {
                    outcome
                        .notes
                        .push(format!("{dir_label}/{label}: {trimmed_out}"));
                }
                if out.success {
                    let trimmed_err = out.stderr.trim();
                    if !trimmed_err.is_empty() {
                        outcome
                            .notes
                            .push(format!("{dir_label}/{label}: {trimmed_err}"));
                    }
                } else {
                    outcome.failures.push(format!(
                        "{dir_label}/{label} failed ({})",
                        out.concise_error()
                    ));
                }
            }
            Err(err) => {
                outcome
                    .failures
                    .push(format!("{dir_label}/{label}: {}", err.format_message()));
            }
        }
    }

    outcome
}
