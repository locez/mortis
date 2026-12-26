//! Lifecycle hooks discovery, strict `[hook]` INI validation, §2.5 security
//! verification, path normalization, and pure-Rust `watch`/`stamp` `stat`
//! fast-path (`docs/HOOKS.md` §2.1, §2.2, §2.3, §2.5, §3.2).

mod manifest;
mod security;
mod watch;

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use mortis_plan::HookEvent;

pub use manifest::{DEFAULT_HOOK_TIMEOUT_SECS, HookManifest, parse_hook_manifest};
pub use security::{
    HookSecurityError, is_effective_root, kill_process_group, verify_root_safe_executable,
    verify_root_safe_target,
};
use security::{
    OwnerPolicy, lstat_raw, open_manifest_with_policy, stat_raw, verify_dir_with_policy,
    verify_executable_with_policy,
};
pub use watch::{
    FileTimestamp, StampRefreshResult, StampUpdateOutcome, WATCH_ENTRY_CAP, WatchCheck,
    WatchVerdict, check_watch_freshness, refresh_auto_stamp_after_write, update_auto_stamp,
};

/// Result of discovering lifecycle hook manifests under
/// `<config_root>/etc/mortis/hooks.d/*.conf`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookDiscovery {
    /// Validated manifests in strict byte-wise lexicographic filename order.
    pub hooks: Vec<HookManifest>,
    /// Non-fatal warnings (unknown sections/keys, ignored `watch`/`stamp`,
    /// duplicate `config-writer` manifests, or skipped broken manifests on
    /// unprivileged read-only runs).
    pub warnings: Vec<String>,
}

impl HookDiscovery {
    /// Returns all discovered hooks subscribed to `event` in execution order.
    ///
    /// Per `docs/HOOKS.md` §4.3, for [`HookEvent::ConfigWriter`] at most the
    /// first matching hook is returned because it exclusively owns all
    /// `config-writer` requests.
    pub fn for_event(&self, event: HookEvent) -> Vec<&HookManifest> {
        if event == HookEvent::ConfigWriter {
            return self.config_writer().into_iter().collect();
        }
        self.hooks.iter().filter(|h| h.subscribes(event)).collect()
    }

    /// Returns the exclusive `config-writer` hook (first lexicographic valid
    /// manifest declaring `config-writer`), if any.
    pub fn config_writer(&self) -> Option<&HookManifest> {
        self.hooks
            .iter()
            .find(|h| h.subscribes(HookEvent::ConfigWriter))
    }
}

/// Fatal error encountered while discovering or validating lifecycle hooks.
#[derive(Debug)]
pub enum HookLoadError {
    /// Filesystem I/O failure.
    Io {
        /// File or directory involved.
        path: PathBuf,
        /// Underlying OS error.
        source: io::Error,
    },
    /// Manifest file contained invalid UTF-8 bytes.
    InvalidUtf8 {
        /// Offending manifest file path.
        path: PathBuf,
    },
    /// INI syntax violation inside a manifest file.
    ManifestSyntax {
        /// Offending manifest file path.
        path: PathBuf,
        /// 1-based line number.
        line: usize,
        /// Concise syntax error description.
        reason: String,
    },
    /// Schema/semantic validation failure inside a manifest file.
    ManifestSchema {
        /// Offending manifest file path.
        path: PathBuf,
        /// Concise schema error description.
        reason: String,
    },
    /// Two manifests declared the same logical `name`.
    DuplicateName {
        /// Conflicting hook name.
        name: String,
        /// Lexicographically first manifest that claimed `name`.
        first: PathBuf,
        /// Subsequent manifest declaring the duplicate `name`.
        second: PathBuf,
    },
    /// Ownership, permission, symlink, or TOCTOU security check failed.
    Security(HookSecurityError),
}

impl fmt::Display for HookLoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::InvalidUtf8 { path } => {
                write!(f, "{}: manifest is not valid UTF-8", path.display())
            }
            Self::ManifestSyntax { path, line, reason } => {
                write!(f, "{}:{line}: INI syntax error: {reason}", path.display())
            }
            Self::ManifestSchema { path, reason } => {
                write!(f, "{}: invalid hook manifest: {reason}", path.display())
            }
            Self::DuplicateName {
                name,
                first,
                second,
            } => write!(
                f,
                "duplicate hook name '{name}' in {} (already defined by {})",
                second.display(),
                first.display()
            ),
            Self::Security(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for HookLoadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Security(err) => Some(err),
            _ => None,
        }
    }
}

impl From<HookSecurityError> for HookLoadError {
    fn from(err: HookSecurityError) -> Self {
        Self::Security(err)
    }
}

/// Lexically normalizes `path` into an absolute path without calling
/// `fs::canonicalize` (`docs/HOOKS.md` §3.2):
///
/// - Relative paths are joined against `cwd`.
/// - `.` and `..` components are collapsed lexically (never popping past `/`).
/// - Trailing slashes are stripped except for `"/"`.
///
/// Safe for cold-start nonexistent roots such as `--root /mnt/newroot`.
pub fn normalize_abs_path(path: &Path, cwd: &Path) -> PathBuf {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        cwd.join(path)
    };
    let mut segments: Vec<&std::ffi::OsStr> = Vec::new();
    for comp in joined.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => segments.clear(),
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = segments.pop();
            }
            Component::Normal(seg) => segments.push(seg),
        }
    }
    let mut out = PathBuf::from("/");
    for seg in segments {
        out.push(seg);
    }
    out
}

/// Computes the auto-managed stamp path
/// `<config_root>/var/cache/mortis/hooks/<name>.stamp`
/// (`/var/cache/mortis/hooks/<name>.stamp` when `config_root == "/"`).
pub fn auto_stamp_path(config_root: &Path, hook_name: &str) -> PathBuf {
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
    let root = normalize_abs_path(config_root, &cwd);
    root.join("var/cache/mortis/hooks")
        .join(format!("{hook_name}.stamp"))
}

/// Discovers and validates lifecycle hook manifests under
/// `<config_root>/etc/mortis/hooks.d/*.conf` (`docs/HOOKS.md` §2.1 & §2.5).
///
/// - **Existence-first check:** calls `lstat(<config_root>/etc/mortis/hooks.d)`
///   first; if `ENOENT` or `ENOTDIR`, returns an empty [`HookDiscovery`]
///   immediately without inspecting ancestor directories.
/// - **Root security (`euid == 0`):** enforces the full §2.5 ancestor, symlink,
///   ownership, permission, TOCTOU-safe `O_NOFOLLOW` + `fstat`, and executable
///   verification chain, always failing closed.
/// - **Fail-closed policy:** fails closed whenever `euid == 0` or
///   `fail_closed == true`; when `euid != 0 && !fail_closed` (unprivileged
///   strictly read-only commands), records diagnostics in
///   [`HookDiscovery::warnings`] and skips invalid manifests.
pub fn discover_hooks(
    config_root: &Path,
    fail_closed: bool,
) -> Result<HookDiscovery, HookLoadError> {
    let policy = is_effective_root().then_some(OwnerPolicy::ROOT);
    discover_hooks_with_policy(config_root, fail_closed, policy)
}

pub(crate) fn discover_hooks_with_policy(
    config_root: &Path,
    fail_closed: bool,
    policy: Option<OwnerPolicy>,
) -> Result<HookDiscovery, HookLoadError> {
    let abs_root = if config_root.is_absolute() {
        config_root.to_path_buf()
    } else {
        let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("/"));
        cwd.join(config_root)
    };
    let hooks_dir = abs_root.join("etc/mortis/hooks.d");
    let strict = policy.is_some() || fail_closed;

    // Existence-first discovery check (§2.5): MUST `lstat` hooks.d BEFORE
    // inspecting any ancestor directories.
    match lstat_raw(&hooks_dir) {
        Ok(_) => {}
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOENT | libc::ENOTDIR)) => {
            return Ok(HookDiscovery::default());
        }
        Err(source) => {
            let err = HookLoadError::Io {
                path: hooks_dir,
                source,
            };
            if strict {
                return Err(err);
            }
            return Ok(HookDiscovery {
                hooks: Vec::new(),
                warnings: vec![err.to_string()],
            });
        }
    }

    let resolved_dir = match verify_dir_with_policy(&hooks_dir, policy) {
        Ok(dir) => dir,
        Err(err) => {
            let load_err = HookLoadError::Security(err);
            if strict {
                return Err(load_err);
            }
            return Ok(HookDiscovery {
                hooks: Vec::new(),
                warnings: vec![load_err.to_string()],
            });
        }
    };

    let rd = match fs::read_dir(&resolved_dir) {
        Ok(rd) => rd,
        Err(source) => {
            let err = HookLoadError::Io {
                path: resolved_dir,
                source,
            };
            if strict {
                return Err(err);
            }
            return Ok(HookDiscovery {
                hooks: Vec::new(),
                warnings: vec![err.to_string()],
            });
        }
    };

    let mut entries: Vec<(Vec<u8>, PathBuf)> = Vec::new();
    for item in rd {
        let entry = match item {
            Ok(e) => e,
            Err(source) => {
                let err = HookLoadError::Io {
                    path: resolved_dir.clone(),
                    source,
                };
                if strict {
                    return Err(err);
                }
                return Ok(HookDiscovery {
                    hooks: Vec::new(),
                    warnings: vec![err.to_string()],
                });
            }
        };
        let fname = entry.file_name();
        let bytes = fname.as_bytes();
        if bytes.starts_with(b".") || !bytes.ends_with(b".conf") {
            continue;
        }
        let path = hooks_dir.join(&fname);
        // Ignore subdirectories (and symlinks resolving to subdirectories) silently.
        if let Ok(lst) = lstat_raw(&path) {
            let ft = lst.st_mode & libc::S_IFMT;
            if ft == libc::S_IFDIR {
                continue;
            }
            if ft == libc::S_IFLNK
                && stat_raw(&path).is_ok_and(|st| (st.st_mode & libc::S_IFMT) == libc::S_IFDIR)
            {
                continue;
            }
        }
        entries.push((bytes.to_vec(), path));
    }

    // Strict byte-wise lexicographic sort on filename (§2.1).
    entries.sort_by(|a, b| a.0.cmp(&b.0));

    let mut discovery = HookDiscovery::default();
    let mut seen_names: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut first_config_writer: Option<(String, PathBuf)> = None;

    for (_, path) in entries {
        let mut file = match open_manifest_with_policy(&path, policy) {
            Ok(f) => f,
            Err(err) => {
                let load_err = HookLoadError::Security(err);
                if strict {
                    return Err(load_err);
                }
                discovery.warnings.push(load_err.to_string());
                continue;
            }
        };

        let mut raw = Vec::new();
        if let Err(source) = file.read_to_end(&mut raw) {
            let err = HookLoadError::Io { path, source };
            if strict {
                return Err(err);
            }
            discovery.warnings.push(err.to_string());
            continue;
        }

        let (manifest, mut parse_warnings) = match parse_hook_manifest(&path, &raw) {
            Ok(parsed) => parsed,
            Err(err) => {
                if strict {
                    return Err(err);
                }
                discovery.warnings.push(err.to_string());
                continue;
            }
        };

        if let Some(first) = seen_names.get(&manifest.name) {
            let err = HookLoadError::DuplicateName {
                name: manifest.name.clone(),
                first: first.clone(),
                second: path,
            };
            if strict {
                return Err(err);
            }
            discovery.warnings.push(err.to_string());
            continue;
        }

        // Enforce §2.5 rule 4 on `argv[0]` whenever root security policy is active.
        if policy.is_some()
            && let Err(err) = verify_executable_with_policy(manifest.argv0(), policy)
        {
            return Err(HookLoadError::Security(err));
        }

        seen_names.insert(manifest.name.clone(), path.clone());
        discovery.warnings.append(&mut parse_warnings);

        if manifest.subscribes(HookEvent::ConfigWriter) {
            if let Some((owner_name, owner_path)) = &first_config_writer {
                discovery.warnings.push(format!(
                    "{}: hook '{}' also subscribes to 'config-writer', which is already owned by '{}' ({}); ignoring for config-writer",
                    path.display(),
                    manifest.name,
                    owner_name,
                    owner_path.display()
                ));
            } else {
                first_config_writer = Some((manifest.name.clone(), path));
            }
        }

        discovery.hooks.push(manifest);
    }

    Ok(discovery)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn tmp_root(tag: &str) -> PathBuf {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-hooks-mod-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn existence_first_under_tmp_root_policy_is_noop_when_absent_and_fails_when_present() {
        let root = tmp_root("existence-first");

        // 1. Missing hooks.d under /tmp (mode 01777): MUST return empty without
        //    inspecting /tmp even under OwnerPolicy::ROOT.
        let empty = discover_hooks_with_policy(&root, true, Some(OwnerPolicy::ROOT)).unwrap();
        assert!(empty.hooks.is_empty());
        assert!(empty.warnings.is_empty());

        // 2. Intermediate etc/mortis is a regular file (ENOTDIR): MUST also return empty.
        fs::create_dir_all(root.join("etc")).unwrap();
        fs::write(root.join("etc/mortis"), b"not-a-dir").unwrap();
        let enotdir = discover_hooks_with_policy(&root, true, Some(OwnerPolicy::ROOT)).unwrap();
        assert!(enotdir.hooks.is_empty());
        assert!(enotdir.warnings.is_empty());
        fs::remove_file(root.join("etc/mortis")).unwrap();

        // 3. Dangling symlink at hooks.d: lstat succeeds, so OwnerPolicy::ROOT MUST fail closed.
        fs::create_dir_all(root.join("etc/mortis")).unwrap();
        symlink(
            root.join("nonexistent-target"),
            root.join("etc/mortis/hooks.d"),
        )
        .unwrap();
        let err = discover_hooks_with_policy(&root, false, Some(OwnerPolicy::ROOT)).unwrap_err();
        assert!(matches!(err, HookLoadError::Security(_)), "got {err:?}");
        fs::remove_file(root.join("etc/mortis/hooks.d")).unwrap();

        // 4. Existing hooks.d under /tmp: OwnerPolicy::ROOT inspects ancestors and fails closed.
        fs::create_dir_all(root.join("etc/mortis/hooks.d")).unwrap();
        let err2 = discover_hooks_with_policy(&root, false, Some(OwnerPolicy::ROOT)).unwrap_err();
        assert!(
            matches!(
                err2,
                HookLoadError::Security(
                    HookSecurityError::UnsafePermissions { .. }
                        | HookSecurityError::UnsafeOwner { .. }
                )
            ),
            "got {err2:?}"
        );

        let _ = fs::remove_dir_all(&root);
    }
}
