//! Standard Portage `/etc/portage/repo.postsync.d/*` (per-repo) and
//! `/etc/portage/postsync.d/*` (global) recursive hook discovery and execution.

use std::collections::HashSet;
use std::ffi::OsString;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use mortis_store::config::RepoConfig;
use mortis_store::hooks::{HookSecurityError, verify_root_safe_dir, verify_root_safe_target};
use mortis_store::sys::safe_fs::is_effective_root;

use super::proc::{DEFAULT_HOOK_TIMEOUT, SyncCtx, ToolEnv};

/// Maximum subdirectory nesting depth walked under `repo.postsync.d` /
/// `postsync.d` to bound recursion against pathological directory trees.
const MAX_POSTSYNC_DEPTH: usize = 32;

/// Portage `portage.const.VCS_DIRS` skipped during recursive hook discovery
/// (dot-prefixed entries like `.git`/`.hg`/`.svn`/`.bzr` are also filtered by
/// `is_ignored_basename`).
const VCS_DIRS: &[&[u8]] = &[b"CVS", b"RCS", b"SCCS", b".bzr", b".git", b".hg", b".svn"];

/// Outcome of executing a post-sync script directory (`repo.postsync.d` or `postsync.d`).
#[derive(Debug, Default)]
pub(crate) struct PostSyncOutcome {
    /// Verbose lines captured from scripts (shown under `-v`, never on stdout).
    pub(crate) notes: Vec<String>,
    /// Failure diagnostics recorded when any script fails to spawn or exits non-zero.
    pub(crate) failures: Vec<String>,
}

fn is_ignored_basename(bytes: &[u8]) -> bool {
    bytes.starts_with(b".") || bytes.ends_with(b"~")
}

/// Discovers executable scripts recursively under `dir` in deterministic
/// Portage `_recursive_file_list` byte-wise sorted DFS order
/// (`portage/util/hooks.py:17-24` / PAR-14).
///
/// Skips dotfiles (`.foo`), backup files ending in `~`, VCS directories
/// (`CVS`, `RCS`, `SCCS`, `.git`, `.hg`, `.svn`, `.bzr`), broken symlinks,
/// non-executable files (`mode & 0o111 == 0`), and symlinked directories
/// (preventing symlink directory traversal/cycles). When running as effective
/// root, validates `dir`, every traversed subdirectory, and every candidate
/// script fail-closed via `verify_root_safe_dir` / `verify_root_safe_target`.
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

    let mut out = Vec::new();
    let mut visited_dirs = HashSet::new();
    if let Ok(meta) = fs::symlink_metadata(&scan_dir) {
        visited_dirs.insert((meta.dev(), meta.ino()));
    }
    walk_postsync_dir(
        &scan_dir,
        enforce_root_safety,
        0,
        &mut visited_dirs,
        &mut out,
    )?;
    Ok(out)
}

fn walk_postsync_dir(
    dir: &Path,
    enforce_root_safety: bool,
    depth: usize,
    visited_dirs: &mut HashSet<(u64, u64)>,
    out: &mut Vec<PathBuf>,
) -> Result<(), String> {
    let rd = fs::read_dir(dir).map_err(|e| format!("reading {}: {e}", dir.display()))?;
    let mut children: Vec<(Vec<u8>, PathBuf)> = Vec::new();
    for item in rd {
        let entry = item.map_err(|e| format!("reading {}: {e}", dir.display()))?;
        let fname = entry.file_name();
        let bytes = fname.as_bytes();
        if is_ignored_basename(bytes) {
            continue;
        }
        children.push((bytes.to_vec(), entry.path()));
    }
    children.sort_by(|a, b| a.0.cmp(&b.0));

    for (name_bytes, path) in children {
        let Ok(lmeta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let is_symlink = lmeta.file_type().is_symlink();
        if !is_symlink && lmeta.is_dir() {
            if VCS_DIRS.contains(&name_bytes.as_slice()) || depth >= MAX_POSTSYNC_DEPTH {
                continue;
            }
            if !visited_dirs.insert((lmeta.dev(), lmeta.ino())) {
                continue;
            }
            let next_dir = if enforce_root_safety {
                verify_root_safe_dir(&path)
                    .map_err(|e| format!("unsafe postsync directory {}: {e}", path.display()))?
            } else {
                path
            };
            walk_postsync_dir(&next_dir, enforce_root_safety, depth + 1, visited_dirs, out)?;
            continue;
        }

        if enforce_root_safety {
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
            out.push(resolved);
        } else {
            // Allow executable regular files (including symlinks resolving to
            // regular files), while never traversing symlinked directories.
            let Ok(meta) = fs::metadata(&path) else {
                continue;
            };
            if !meta.is_file() || (meta.permissions().mode() & 0o111) == 0 {
                continue;
            }
            out.push(path);
        }
    }
    Ok(())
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
    let base_dir = ctx.config_root.join("etc/portage/repo.postsync.d");
    run_discovered_scripts(
        discover_postsync_scripts(&ctx.config_root),
        &base_dir,
        "repo.postsync.d",
        &args,
        ctx,
        |_| {},
    )
    .await
}

/// Executes every discovered global `<config_root>/etc/portage/postsync.d/*`
/// script in strict lexicographic DFS order with 0 positional arguments.
///
/// Calls `on_start(script_name)` before spawning each script so the live TTY
/// dashboard displays active hook progress. Captures stdout and stderr cleanly.
pub(crate) async fn run_global_postsync_hooks(
    ctx: &SyncCtx,
    on_start: impl FnMut(&str),
) -> PostSyncOutcome {
    let base_dir = ctx.config_root.join("etc/portage/postsync.d");
    run_discovered_scripts(
        discover_global_postsync_scripts(&ctx.config_root),
        &base_dir,
        "postsync.d",
        &[],
        ctx,
        on_start,
    )
    .await
}

async fn run_discovered_scripts(
    discovered: Result<Vec<PathBuf>, String>,
    base_dir: &Path,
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
        let label = script
            .strip_prefix(base_dir)
            .ok()
            .filter(|p| !p.as_os_str().is_empty())
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| {
                script.file_name().map_or_else(
                    || script.display().to_string(),
                    |n| n.to_string_lossy().into_owned(),
                )
            });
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
