//! Standard Portage `/etc/portage/repo.postsync.d/*` (per-repo) and
//! `/etc/portage/postsync.d/*` (global) hook discovery and execution.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use mortis_store::config::RepoConfig;

use super::proc::{DEFAULT_HOOK_TIMEOUT, SyncCtx};

const VCS_DIRS: [&str; 8] = [
    "CVS", "RCS", "SCCS", ".svn", ".git", ".hg", "_darcs", ".bzr",
];

/// Loads per-repository `sync-hooks-only-on-change` settings from
/// `PORTAGE_REPOSITORIES` or `repos.conf` (matching Portage
/// `repository/config.py` `[DEFAULT]` fallback and `true`/`yes` parsing).
///
/// Returns the set of repository names where `sync-hooks-only-on-change` is
/// enabled.
pub(crate) fn load_sync_hooks_only_on_change(
    config_root: &Path,
    portage_repositories: Option<&str>,
    configured: &[RepoConfig],
) -> BTreeSet<String> {
    let mut ini: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    if let Some(env_repos) = portage_repositories.filter(|s| !s.trim().is_empty()) {
        merge_ini(env_repos, &mut ini);
    } else {
        let local_global = config_root.join("usr/share/portage/config/repos.conf");
        let host_fallback = Path::new("/usr/share/portage/config/repos.conf");
        let user_conf = config_root.join("etc/portage/repos.conf");

        let mut user_ini = BTreeMap::new();
        for file in walk_ini_files(&user_conf) {
            if let Ok(bytes) = fs::read(&file) {
                merge_ini(&String::from_utf8_lossy(&bytes), &mut user_ini);
            }
        }
        let user_main = user_ini
            .get("DEFAULT")
            .and_then(|d| d.get("main-repo"))
            .filter(|s| !s.is_empty())
            .map(String::as_str)
            .unwrap_or("gentoo");
        let user_defines_main = user_ini
            .get(user_main)
            .and_then(|m| m.get("location"))
            .is_some_and(|s| !s.is_empty());

        let global = if local_global.exists() {
            Some(local_global)
        } else if !user_defines_main && host_fallback.exists() {
            Some(host_fallback.to_path_buf())
        } else {
            None
        };
        if let Some(g) = global {
            for file in walk_ini_files(&g) {
                if let Ok(bytes) = fs::read(&file) {
                    merge_ini(&String::from_utf8_lossy(&bytes), &mut ini);
                }
            }
        }
        for (sec, map) in user_ini {
            ini.entry(sec).or_default().extend(map);
        }
    }

    let defaults = ini.remove("DEFAULT").unwrap_or_default();
    let default_val = defaults
        .get("sync-hooks-only-on-change")
        .is_some_and(|v| is_truthy_ini(v));

    let mut loc_to_repo: BTreeMap<PathBuf, String> = BTreeMap::new();
    for repo in configured {
        loc_to_repo.insert(repo.location.clone(), repo.name.clone());
    }

    let mut enabled = BTreeSet::new();
    for repo in configured {
        let sec_val = ini
            .get(&repo.name)
            .and_then(|m| m.get("sync-hooks-only-on-change"))
            .map(|v| is_truthy_ini(v));
        if sec_val.unwrap_or(default_val) {
            enabled.insert(repo.name.clone());
        }
    }
    for (sec, map) in &ini {
        let enabled_here = map
            .get("sync-hooks-only-on-change")
            .map(|v| is_truthy_ini(v))
            .unwrap_or(default_val);
        if let Some(loc) = map.get("location").filter(|s| !s.is_empty())
            && let Some(repo_name) = loc_to_repo.get(Path::new(loc))
        {
            if enabled_here {
                enabled.insert(repo_name.clone());
            } else {
                enabled.remove(repo_name);
            }
        } else if enabled_here {
            enabled.insert(sec.clone());
        }
    }
    enabled
}

fn is_truthy_ini(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "true" | "yes" | "1"
    )
}

fn merge_ini(text: &str, out: &mut BTreeMap<String, BTreeMap<String, String>>) {
    let mut section: Option<String> = None;
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(name) = trimmed
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            section = Some(name.to_owned());
            out.entry(name.to_owned()).or_default();
            continue;
        }
        if let Some(sec) = &section
            && let Some(pos) = trimmed.find(['=', ':'])
        {
            let key = trimmed[..pos].trim().to_ascii_lowercase();
            let val = trimmed[pos + 1..].trim().to_owned();
            if !key.is_empty() {
                out.entry(sec.clone()).or_default().insert(key, val);
            }
        }
    }
}

fn walk_ini_files(path: &Path) -> Vec<PathBuf> {
    let Ok(meta) = fs::metadata(path) else {
        return Vec::new();
    };
    if meta.is_file() {
        return vec![path.to_path_buf()];
    }
    if !meta.is_dir() {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut visited = BTreeSet::new();
    let mut stack = vec![(path.to_path_buf(), true)];
    while let Some((cur, is_dir)) = stack.pop() {
        if !is_dir {
            out.push(cur);
            continue;
        }
        if let Ok(dm) = fs::metadata(&cur)
            && !visited.insert((dm.dev(), dm.ino()))
        {
            continue;
        }
        let Ok(rd) = fs::read_dir(&cur) else {
            continue;
        };
        let mut children: Vec<(String, PathBuf)> = rd
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                (!name.starts_with('.') && !name.ends_with('~')).then(|| (name, e.path()))
            })
            .collect();
        children.sort_by(|a, b| b.0.cmp(&a.0));
        for (name, child) in children {
            let Ok(st) = fs::metadata(&child) else {
                continue;
            };
            if st.is_dir() {
                if !VCS_DIRS.contains(&name.as_str()) {
                    stack.push((child, true));
                }
            } else if st.is_file() {
                stack.push((child, false));
            }
        }
    }
    out
}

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
/// (`mode & 0o111 == 0`).
pub(crate) fn discover_executable_scripts(dir: &Path) -> Result<Vec<PathBuf>, String> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let rd = fs::read_dir(dir).map_err(|e| format!("reading {}: {e}", dir.display()))?;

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
            .run_command_with_timeout(&script, args, &[], None, true, DEFAULT_HOOK_TIMEOUT)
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
