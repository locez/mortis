//! Sync child-process environment hardening, `sync-user` privilege-drop
//! resolution & env scrubbing, `ToolEnv` per-tool sanitization (`git`, `gpg`,
//! `rsync`, `gemato`, `emaint`), `make.conf` proxy forwarding, Portage root
//! env propagation, and privilege-safe temp-directory base selection.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::fs;
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command as StdCommand;
use std::sync::OnceLock;

use mortis_store::hooks::is_effective_root;
use mortis_store::user_db;

/// Git repository-location env vars that override `-C <location>` and
/// `GIT_CEILING_DIRECTORIES` (E1-03).
const GIT_REPO_OVERRIDE_VARS: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_COMMON_DIR",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_NAMESPACE",
    "GIT_SHALLOW_FILE",
    "GIT_REPLACE_REF_BASE",
    "GIT_GRAFT_FILE",
    "GIT_SUPER_PREFIX",
];

/// Git config/transport/execution hijack env vars scrubbed on every `git`
/// spawn (E1-05).
const GIT_CONFIG_HIJACK_VARS: &[&str] = &[
    "GIT_CONFIG",
    "GIT_CONFIG_SYSTEM",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_EXEC_PATH",
    "GIT_TEMPLATE_DIR",
    "GIT_ALLOW_PROTOCOL",
    "GIT_ASKPASS",
    "SSH_ASKPASS",
    "SSH_ASKPASS_REQUIRE",
    "GIT_SSL_NO_VERIFY",
    "GIT_EXTERNAL_DIFF",
    "GIT_PAGER",
    "GIT_EDITOR",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_PROXY_COMMAND",
];

/// Python interpreter hijack/noise env vars scrubbed before spawning Gentoo
/// Python CLI tools (`gemato`, `emaint`) (E1-02).
const PYTHON_TOOL_SCRUB_VARS: &[&str] = &[
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONUSERBASE",
    "PYTHONSTARTUP",
    "PYTHONINSPECT",
    "PYTHONWARNINGS",
    "PYTHONIOENCODING",
    "PYTHONVERBOSE",
    "PYTHONPROFILEIMPORTTIME",
    "PYTHONDEVMODE",
    "PYTHONBREAKPOINT",
    "PYTHONSAFEPATH",
    "EPYTHON",
];

/// OpenPGP / GnuPG hijack & interactive-agent env vars scrubbed before
/// spawning `gemato`, `emaint`, and `gpg` (E1-04 / E1-05).
const GPG_SCRUB_VARS: &[&str] = &[
    "GNUPG",
    "GNUPGCONF",
    "GNUPGHOME",
    "GPG_TTY",
    "GPG_AGENT_INFO",
    "PINENTRY_USER_DATA",
];

/// Rsync command/filename-transcoding hijack env vars scrubbed on direct
/// `rsync` runs (E1-06 / SEC-6; intentionally keeps `RSYNC_PROXY`).
const RSYNC_SCRUB_VARS: &[&str] = &[
    "RSYNC_CONNECT_PROG",
    "RSYNC_ICONV",
    "RSYNC_PROTECT_ARGS",
    "RSYNC_RSH",
];

/// Sensitive ambient env vars scrubbed whenever `apply_sync_user_drop`
/// switches to a different UID (`user.uid != caller_euid`) (E1-05/06/07/12).
const PRIVILEGE_DROP_SCRUB_VARS: &[&str] = &[
    "SSH_AUTH_SOCK",
    "GNUPGHOME",
    "GPG_TTY",
    "GPG_AGENT_INFO",
    "PINENTRY_USER_DATA",
    "XDG_CONFIG_HOME",
    "XDG_CACHE_HOME",
    "XDG_DATA_HOME",
    "XDG_STATE_HOME",
    "XDG_RUNTIME_DIR",
    "TMPDIR",
    "TEMP",
    "TMP",
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "BASH_ENV",
    "ENV",
    "CDPATH",
    "DBUS_SESSION_BUS_ADDRESS",
    "GIT_CONFIG_GLOBAL",
    "GIT_SSH",
    "GIT_SSH_COMMAND",
    "GIT_PROXY_COMMAND",
    "RSYNC_RSH",
    "RSYNC_PASSWORD",
];

/// Proxy variable slots forwarded from `make.conf` when no variant in the slot
/// is already present in the process environment (E2-03).
const MAKE_CONF_PROXY_SLOTS: &[&[&str]] = &[
    &["http_proxy", "HTTP_PROXY"],
    &["https_proxy", "HTTPS_PROXY"],
    &["all_proxy", "ALL_PROXY"],
    &["no_proxy", "NO_PROXY"],
    &["RSYNC_PROXY"],
];

/// Child tool class governing environment sanitization, proxy forwarding, and
/// Portage root env propagation inside [`super::proc::SyncCtx`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ToolEnv {
    /// `git` subprocesses (`clone`, `fetch`, `ls-remote`, `verify-commit`, etc.).
    Git,
    /// `gpg` subprocesses (`--import` into ephemeral `GNUPGHOME`).
    Gpg,
    /// Direct `rsync` subprocesses.
    Rsync,
    /// `gemato verify` MetaManifest verification.
    Gemato,
    /// `emaint sync` delegation.
    Emaint,
    /// `repo.postsync.d/*` and `postsync.d/*` hooks.
    Hook,
    /// Unfiltered test helper command (`sleep`, `/bin/sh`).
    #[cfg(test)]
    Raw,
}

impl ToolEnv {
    pub(crate) const fn wants_portage_roots(self) -> bool {
        matches!(self, Self::Emaint | Self::Hook)
    }

    pub(crate) const fn wants_proxy_envs(self) -> bool {
        matches!(self, Self::Git | Self::Rsync | Self::Gemato | Self::Emaint)
    }
}

/// Applies canonical shell/root subprocess env scrubbing plus per-tool
/// environment hardening onto `cmd` prior to explicit caller env overrides
/// (e.g. `GNUPGHOME` for ephemeral verification keyrings).
pub(crate) fn apply_tool_env(cmd: &mut StdCommand, tool: ToolEnv, effective_root: bool) {
    #[cfg(test)]
    if tool == ToolEnv::Raw {
        return;
    }
    crate::hook_exec::scrub_subprocess_env(cmd, effective_root);
    match tool {
        ToolEnv::Git => {
            for var in GIT_REPO_OVERRIDE_VARS {
                cmd.env_remove(var);
            }
            for var in GIT_CONFIG_HIJACK_VARS {
                cmd.env_remove(var);
            }
            let is_git_cfg_kv = |k: &std::ffi::OsStr| {
                let bytes = k.as_bytes();
                bytes.starts_with(b"GIT_CONFIG_KEY_") || bytes.starts_with(b"GIT_CONFIG_VALUE_")
            };
            for (k, _) in std::env::vars_os() {
                if is_git_cfg_kv(&k) {
                    cmd.env_remove(&k);
                }
            }
            let staged_git: Vec<OsString> = cmd
                .get_envs()
                .filter(|&(k, v)| v.is_some() && is_git_cfg_kv(k))
                .map(|(k, _)| k.to_os_string())
                .collect();
            for k in staged_git {
                cmd.env_remove(&k);
            }
            cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1");
            cmd.env_remove("GPG_TTY")
                .env_remove("GPG_AGENT_INFO")
                .env_remove("PINENTRY_USER_DATA");
        }
        ToolEnv::Gpg => {
            for var in GPG_SCRUB_VARS {
                cmd.env_remove(var);
            }
        }
        ToolEnv::Rsync => {
            for var in RSYNC_SCRUB_VARS {
                cmd.env_remove(var);
            }
        }
        ToolEnv::Gemato | ToolEnv::Emaint => {
            for var in PYTHON_TOOL_SCRUB_VARS {
                cmd.env_remove(var);
            }
            // Block `$HOME/.local` user-site hijacking of `python-exec2`
            // wrappers (`/usr/bin/gemato`, `/usr/bin/emaint`) without setting
            // `PYTHONSAFEPATH=1` (which would leak into `emaint sync`
            // `postsync.d` hooks/plugins and break sibling-module imports).
            cmd.env("PYTHONNOUSERSITE", "1");
            for var in GPG_SCRUB_VARS {
                cmd.env_remove(var);
            }
        }
        ToolEnv::Hook => {
            // Canonical shell + root-privilege scrubbing (`BASH_ENV`, `ENV`,
            // `IFS`, `CDPATH`, `SHELLOPTS`, `BASHOPTS`, `BASH_FUNC_*`, plus
            // `LD_*`, `PYTHONPATH`, `EPYTHON`, etc. when effective root) is
            // already applied above by `scrub_subprocess_env`.
        }
        #[cfg(test)]
        ToolEnv::Raw => unreachable!(),
    }
}

/// Extracts non-overridden proxy variables from `make.conf` for forwarding into
/// sync child commands (`git`, `rsync`, `gemato`, `emaint`).
///
/// Process-env precedence is preserved per slot: if either case variant (e.g.
/// `http_proxy` or `HTTP_PROXY`, including an explicit empty override
/// `http_proxy=""`) is present in the process environment, that slot is NOT
/// populated from `make.conf`.
pub(crate) fn collect_make_conf_proxy_envs(
    make_conf: &BTreeMap<String, String>,
    env_has: impl Fn(&str) -> bool,
) -> Vec<(String, OsString)> {
    let mut out = Vec::new();
    for slot in MAKE_CONF_PROXY_SLOTS {
        if slot.iter().any(|k| env_has(k)) {
            continue;
        }
        for &key in *slot {
            if let Some(val) = make_conf.get(key) {
                out.push((key.to_owned(), OsString::from(val)));
            }
        }
    }
    out
}

/// Applies explicit `PORTAGE_CONFIGROOT`, `ROOT`, `EPREFIX`, and (when
/// targeting `/`) `SYSROOT="/"` so ambient shell overrides never leak into
/// `emaint` or `postsync.d` hooks when CLI targets `/` (E1-12 / E3-08).
pub(crate) fn apply_portage_root_env(
    cmd: &mut StdCommand,
    config_root: &Path,
    root: &Path,
    eprefix: &str,
) {
    cmd.env("PORTAGE_CONFIGROOT", config_root);
    cmd.env("ROOT", root);
    if !eprefix.is_empty() {
        cmd.env("EPREFIX", eprefix);
    } else {
        cmd.env_remove("EPREFIX")
            .env_remove("PORTAGE_OVERRIDE_EPREFIX");
    }
    if root == Path::new("/") {
        cmd.env("SYSROOT", "/");
    }
}

/// Resolved target account credentials for Portage `sync-user` privilege drop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SyncUserSpec {
    /// Target user ID.
    pub(crate) uid: u32,
    /// Target primary group ID.
    pub(crate) gid: u32,
    /// Login username from `/etc/passwd`, when resolved.
    pub(crate) username: Option<String>,
    /// Home directory from `/etc/passwd`, when non-empty.
    pub(crate) home: Option<String>,
    /// Supplementary group IDs to install via `setgroups`.
    pub(crate) supplementary_gids: Vec<u32>,
}

/// Returns the current process's effective UID without `unsafe` syscalls.
pub(crate) fn current_effective_uid() -> u32 {
    if is_effective_root() {
        return 0;
    }
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:")
                && let Some(euid_str) = rest.split_whitespace().nth(1)
                && let Ok(uid) = euid_str.parse::<u32>()
            {
                return uid;
            }
        }
    }
    fs::metadata("/proc/self")
        .map(|m| m.uid())
        .unwrap_or(u32::MAX)
}

/// Parses a `sync-user` specifier (`"user"` or `"user:group"`, supporting
/// both account names and numeric IDs) against `/etc/passwd` and `/etc/group`
/// file contents using [`mortis_store::user_db`].
pub(crate) fn parse_sync_user_from(
    spec: &str,
    passwd_contents: &str,
    group_contents: &str,
) -> Result<SyncUserSpec, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err("empty sync-user specification".to_owned());
    }
    let mut parts = trimmed.split(':');
    let user_tok = parts.next().unwrap_or("").trim();
    let group_tok = parts.next().map(str::trim);
    if parts.next().is_some() {
        return Err(format!(
            "invalid sync-user '{spec}': expected 'user' or 'user:group'"
        ));
    }
    if user_tok.is_empty() {
        return Err(format!("invalid sync-user '{spec}': missing username"));
    }
    if let Some(g) = group_tok
        && g.is_empty()
    {
        return Err(format!("invalid sync-user '{spec}': empty group after ':'"));
    }

    let passwd_entries = user_db::parse_passwd(passwd_contents);
    let numeric_uid = user_tok.parse::<u32>().ok();
    let matched_user = passwd_entries
        .iter()
        .find(|e| e.name == user_tok)
        .or_else(|| numeric_uid.and_then(|u| passwd_entries.iter().find(|e| e.uid == u)));

    let (uid, primary_gid, username, home) = match matched_user {
        Some(entry) => (
            entry.uid,
            Some(entry.gid),
            Some(entry.name.clone()),
            (!entry.home.is_empty()).then(|| entry.home.clone()),
        ),
        None => match numeric_uid {
            Some(u) if group_tok.is_some() => (u, None, None, None),
            _ => {
                return Err(format!(
                    "unknown sync-user '{user_tok}': not found in /etc/passwd"
                ));
            }
        },
    };

    let group_entries = user_db::parse_group(group_contents);
    let gid = match group_tok {
        Some(g) => {
            if let Some(found) = group_entries.iter().find(|e| e.name == g) {
                found.gid
            } else if let Ok(num) = g.parse::<u32>() {
                num
            } else {
                return Err(format!(
                    "unknown sync-user group '{g}': not found in /etc/group"
                ));
            }
        }
        None => primary_gid.ok_or_else(|| {
            format!(
                "unknown sync-user '{user_tok}': no matching entry in /etc/passwd to determine primary group"
            )
        })?,
    };

    let supplementary_gids = match &username {
        Some(uname) => {
            let mut gids = BTreeSet::from([gid]);
            for grp in &group_entries {
                if grp.members.iter().any(|m| m == uname) {
                    gids.insert(grp.gid);
                }
            }
            gids.into_iter().collect()
        }
        None => Vec::new(),
    };

    Ok(SyncUserSpec {
        uid,
        gid,
        username,
        home,
        supplementary_gids,
    })
}

/// Resolves the numeric UID of the system `portage` account from `/etc/passwd`,
/// if present (cached across the process).
pub(crate) fn portage_uid() -> Option<u32> {
    static UID: OnceLock<Option<u32>> = OnceLock::new();
    *UID.get_or_init(|| user_db::lookup_uid(Path::new("/"), "portage"))
}

fn spec_from_uid_gid(uid: u32, gid: u32) -> SyncUserSpec {
    let root = Path::new("/");
    if let Some(entry) = user_db::lookup_user_by_uid(root, uid) {
        let supplementary_gids = user_db::lookup_supplementary_gids(root, &entry.name, gid);
        SyncUserSpec {
            uid,
            gid,
            username: Some(entry.name),
            home: (!entry.home.is_empty()).then_some(entry.home),
            supplementary_gids,
        }
    } else {
        SyncUserSpec {
            uid,
            gid,
            username: None,
            home: None,
            supplementary_gids: Vec::new(),
        }
    }
}

/// Resolves `repo.sync_user` from host `/etc/passwd` and `/etc/group`,
/// returning `Ok(None)` when not running as root or when `sync_user` is unset.
pub(crate) fn resolve_effective_sync_user(
    sync_user: Option<&str>,
) -> Result<Option<SyncUserSpec>, String> {
    let Some(spec) = sync_user.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if !is_effective_root() {
        return Ok(None);
    }
    let passwd = fs::read_to_string("/etc/passwd")
        .map_err(|e| format!("reading /etc/passwd for sync-user '{spec}': {e}"))?;
    let group = if spec.contains(':') {
        fs::read_to_string("/etc/group")
            .map_err(|e| format!("reading /etc/group for sync-user '{spec}': {e}"))?
    } else {
        String::new()
    };
    let mut resolved = parse_sync_user_from(spec, &passwd, &group)?;
    if let Some(ref uname) = resolved.username {
        resolved.supplementary_gids =
            user_db::lookup_supplementary_gids(Path::new("/"), uname, resolved.gid);
    }
    Ok(Some(resolved))
}

/// When running as root without an explicit `sync-user`, drops to the non-root
/// owner of `location` (or `location/.git` if present and non-root-owned) so
/// repo-scoped operations never execute as `uid 0` against untrusted repos.
pub(crate) fn resolve_repo_owner_sync_user(location: &Path) -> Option<SyncUserSpec> {
    if !is_effective_root() {
        return None;
    }
    let git_dir = location.join(".git");
    if let Ok(meta) = fs::symlink_metadata(&git_dir)
        && meta.uid() != 0
    {
        return Some(spec_from_uid_gid(meta.uid(), meta.gid()));
    }
    let meta = fs::symlink_metadata(location).ok()?;
    if meta.uid() != 0 {
        return Some(spec_from_uid_gid(meta.uid(), meta.gid()));
    }
    None
}

/// Resolves the unprivileged execution account for read-only signature /
/// MetaManifest verification (`git verify-commit`, `gpg`, `gemato verify`).
pub(crate) fn resolve_verify_sync_user(
    location: &Path,
    sync_user: Option<&SyncUserSpec>,
) -> Option<SyncUserSpec> {
    if let Some(user) = sync_user {
        return Some(user.clone());
    }
    if !is_effective_root() {
        return None;
    }
    if let Some(owner) = resolve_repo_owner_sync_user(location) {
        return Some(owner);
    }
    let portage = user_db::lookup_user_by_name(Path::new("/"), "portage")?;
    for ancestor in location.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        let Ok(am) = fs::metadata(ancestor) else {
            return None;
        };
        let am_mode = am.mode();
        let traversable =
            (am_mode & 0o001) != 0 || (am.gid() == portage.gid && (am_mode & 0o010) != 0);
        if !traversable {
            return None;
        }
    }
    let meta = fs::metadata(location).ok()?;
    let mode = meta.mode();
    let readable =
        (mode & 0o005) == 0o005 || (meta.gid() == portage.gid && (mode & 0o050) == 0o050);
    if !readable {
        return None;
    }
    let git_dir = location.join(".git");
    if let Ok(gm) = fs::metadata(&git_dir) {
        let gm_mode = gm.mode();
        let git_ok =
            (gm_mode & 0o005) == 0o005 || (gm.gid() == portage.gid && (gm_mode & 0o050) == 0o050);
        if !git_ok {
            return None;
        }
    }
    Some(spec_from_uid_gid(portage.uid, portage.gid))
}

/// Returns whether `dir` and all of its ancestors are traversable (`+x`) by
/// `user` (E1-07: detects root-only `0700` `$TMPDIR` such as `pam_tmpdir`).
pub(crate) fn is_dir_traversable_by_user(dir: &Path, user: &SyncUserSpec) -> bool {
    if user.uid == 0 {
        return true;
    }
    if !dir.is_absolute() {
        return false;
    }
    for ancestor in dir.ancestors() {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        let Ok(meta) = fs::metadata(ancestor) else {
            return false;
        };
        if !meta.is_dir() {
            return false;
        }
        let mode = meta.mode();
        let ok = (meta.uid() == user.uid && (mode & 0o100) != 0)
            || ((meta.gid() == user.gid || user.supplementary_gids.contains(&meta.gid()))
                && (mode & 0o010) != 0)
            || (mode & 0o001) != 0;
        if !ok {
            return false;
        }
    }
    true
}

/// Selects the temporary base directory for a privilege-dropped temp dir:
/// falls back to `/tmp` when `user` cannot traverse `preferred` (E1-07).
pub(crate) fn select_temp_base_for_user(preferred: &Path, user: Option<&SyncUserSpec>) -> PathBuf {
    if let Some(u) = user
        && !is_dir_traversable_by_user(preferred, u)
    {
        return PathBuf::from("/tmp");
    }
    preferred.to_path_buf()
}

/// Sanitizes sensitive ambient environment variables when switching to `user`
/// (`HOME`, `USER`, `LOGNAME`, and removing `PRIVILEGE_DROP_SCRUB_VARS`
/// whenever `user.uid != caller_euid`), and installs `uid`, `gid`, and
/// supplementary `groups` when `drop_ids` is true (root execution).
pub(crate) fn apply_sync_user_drop(
    cmd: &mut StdCommand,
    user: &SyncUserSpec,
    caller_euid: u32,
    drop_ids: bool,
) {
    if let Some(ref home) = user.home {
        cmd.env("HOME", home);
    } else if user.uid != caller_euid {
        cmd.env_remove("HOME");
    }
    if let Some(ref uname) = user.username {
        cmd.env("USER", uname).env("LOGNAME", uname);
    } else if user.uid != caller_euid {
        cmd.env_remove("USER").env_remove("LOGNAME");
    }
    if user.uid != caller_euid {
        for var in PRIVILEGE_DROP_SCRUB_VARS {
            cmd.env_remove(var);
        }
    }
    if drop_ids {
        configure_unix_privilege_drop(cmd, user.uid, user.gid, user.supplementary_gids.clone());
    }
}

/// Installs an async-signal-safe `pre_exec` privilege drop in strict POSIX
/// order (`setgroups` -> `setgid` -> `setuid`) while `CAP_SETGID`/`CAP_SETUID`
/// are still held.
#[allow(unsafe_code)]
fn configure_unix_privilege_drop(cmd: &mut StdCommand, uid: u32, gid: u32, groups: Vec<u32>) {
    unsafe extern "C" {
        fn setgroups(size: usize, list: *const u32) -> std::ffi::c_int;
        fn setgid(gid: u32) -> std::ffi::c_int;
        fn setuid(uid: u32) -> std::ffi::c_int;
    }

    // SAFETY: `pre_exec` runs in the forked child immediately before `execve`
    // and invokes only async-signal-safe POSIX syscalls (`setgroups`, `setgid`,
    // `setuid`) using pre-allocated `groups` storage.
    unsafe {
        cmd.pre_exec(move || {
            let ptr = if groups.is_empty() {
                std::ptr::null()
            } else {
                groups.as_ptr()
            };
            if setgroups(groups.len(), ptr) != 0 {
                return Err(io::Error::last_os_error());
            }
            if setgid(gid) != 0 {
                return Err(io::Error::last_os_error());
            }
            if setuid(uid) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}
