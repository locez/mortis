//! Security-hardened Git configuration prefixing, ownership-validated
//! `safe.directory` gating, `GIT_CEILING_DIRECTORIES`, and privilege-dropped
//! fail-closed OpenPGP commit signature verification.

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};
use std::path::Path;

use mortis_store::config::RepoConfig;
use mortis_store::hooks::is_effective_root;

use super::proc::{
    SyncCtx, SyncUserSpec, TempDirGuard, ToolEnv, current_effective_uid, resolve_verify_sync_user,
};
use super::resolve_openpgp_key_path;

/// Maximum bytes read from `.git/config` when scanning custom `[filter "..."]`
/// sections to neutralize via `-c` overrides.
const MAX_GIT_CONFIG_SCAN_BYTES: u64 = 256 * 1024;

/// Security-critical Git `-c` config overrides pinned on every git command so
/// an untrusted repository's `.git/config` can never execute arbitrary
/// commands (via `gpg.program`, `core.fsmonitor`, hooks, SSH/proxy/askpass,
/// credential helpers, `ext::` transport, or LFS filter drivers), corrupt line
/// endings (`core.autocrlf`), recurse into submodules, plant templates, or
/// bypass OpenPGP signature verification.
pub(crate) const GIT_SECURITY_CONFIG: [(&str, &str); 18] = [
    ("gpg.format", "openpgp"),
    ("gpg.program", "gpg"),
    ("gpg.openpgp.program", "gpg"),
    ("core.fsmonitor", "false"),
    ("core.hooksPath", "/dev/null"),
    ("core.sshCommand", "false"),
    ("core.gitProxy", ""),
    ("core.askPass", ""),
    ("core.autocrlf", "false"),
    ("core.eol", "lf"),
    ("credential.helper", ""),
    ("protocol.ext.allow", "never"),
    ("submodule.recurse", "false"),
    ("init.templateDir", ""),
    ("filter.lfs.smudge", ""),
    ("filter.lfs.clean", ""),
    ("filter.lfs.process", ""),
    ("filter.lfs.required", "false"),
];

/// Rejects git positional operands (`remote`, `remote_ref`, `upstream`, `uri`)
/// that are empty, begin with `-` (option injection such as `--upload-pack=`),
/// or contain NUL/newline control bytes.
pub(crate) fn validate_git_operand(label: &str, value: &str) -> Result<(), String> {
    if value.is_empty() {
        return Err(format!("invalid empty git {label}"));
    }
    if value.starts_with('-') {
        return Err(format!("refusing git {label} starting with '-': '{value}'"));
    }
    if value.bytes().any(|b| matches!(b, 0 | b'\n' | b'\r')) {
        return Err(format!("invalid control character in git {label}"));
    }
    Ok(())
}

/// Builds colon-separated `GIT_CEILING_DIRECTORIES` containing every ancestor
/// directory of `location` up to `/` so git never walks out to a parent `.git`.
pub(crate) fn build_git_ceiling_directories(location: &Path) -> Option<OsString> {
    let mut out = OsString::new();
    for ancestor in location.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(":");
        }
        out.push(ancestor.as_os_str());
    }
    (!out.is_empty()).then_some(out)
}

/// Returns whether `-c safe.directory=<location>` may be passed safely when
/// `git` runs as effective UID `exec_uid` against a repository verified to be
/// owned by `repo_owner_uid`.
///
/// Never bypasses Git's CVE-2022-24765 ownership guard when running as root
/// (`exec_uid == 0`) on non-root-owned or unverified directories.
pub(crate) fn should_pass_safe_directory(exec_uid: u32, repo_owner_uid: Option<u32>) -> bool {
    match repo_owner_uid {
        Some(owner) if owner == exec_uid => true,
        Some(0) if exec_uid != 0 => true,
        _ => false,
    }
}

pub(crate) fn verified_repo_owner_uid(location: &Path) -> Option<u32> {
    let loc_meta = fs::symlink_metadata(location).ok()?;
    if loc_meta.file_type().is_symlink() || !loc_meta.is_dir() || (loc_meta.mode() & 0o022) != 0 {
        return None;
    }
    let loc_uid = loc_meta.uid();
    let git_dir = location.join(".git");
    match fs::symlink_metadata(&git_dir) {
        Ok(git_meta) => {
            if git_meta.file_type().is_symlink()
                || !git_meta.is_dir()
                || git_meta.uid() != loc_uid
                || (git_meta.mode() & 0o022) != 0
            {
                return None;
            }
            let cfg_path = git_dir.join("config");
            match fs::symlink_metadata(&cfg_path) {
                Ok(cfg_meta) => {
                    if cfg_meta.file_type().is_symlink()
                        || !cfg_meta.is_file()
                        || cfg_meta.uid() != loc_uid
                        || (cfg_meta.mode() & 0o022) != 0
                    {
                        return None;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return None,
            }
            Some(loc_uid)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(loc_uid),
        Err(_) => None,
    }
}

/// Refuses to execute `git` as effective root (`uid 0`) against a repository
/// whose `location`, `.git`, or `.git/config` fails strict ownership +
/// non-group/world-writable verification (`mode & 0o022 == 0`).
pub(super) fn ensure_safe_root_git_repo(
    location: &Path,
    sync_user: Option<&SyncUserSpec>,
) -> Result<(), String> {
    if is_effective_root()
        && effective_git_exec_uid(sync_user) == 0
        && verified_repo_owner_uid(location) != Some(0)
    {
        return Err(format!(
            "refusing to run git as root on '{}': repository, .git, and .git/config must be \
             root-owned non-symlinks with mode & 0022 == 0 (or set sync-user)",
            location.display()
        ));
    }
    Ok(())
}

/// Scans `<location>/.git/config` (regular non-symlink file, bounded read) for
/// custom `[filter "<driver>"]` sections and appends `-c` pins neutralizing
/// their `smudge`/`clean`/`process`/`required` keys.
fn push_repo_filter_disable_flags(location: &Path, args: &mut Vec<OsString>) {
    let cfg_path = location.join(".git/config");
    let Ok(meta) = fs::symlink_metadata(&cfg_path) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return;
    }
    let Ok(file) = File::open(&cfg_path) else {
        return;
    };
    let mut raw = Vec::new();
    if file
        .take(MAX_GIT_CONFIG_SCAN_BYTES)
        .read_to_end(&mut raw)
        .is_err()
    {
        return;
    }
    let text = String::from_utf8_lossy(&raw);
    let mut drivers = BTreeSet::new();
    for line in text.lines() {
        let trimmed = line.trim();
        let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.split(']').next()) else {
            continue;
        };
        let mut parts = inner.trim().splitn(2, char::is_whitespace);
        let Some(section) = parts.next() else {
            continue;
        };
        if !section.eq_ignore_ascii_case("filter") {
            continue;
        }
        let Some(rest) = parts.next().map(str::trim) else {
            continue;
        };
        let driver = rest
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(rest);
        if !driver.is_empty()
            && !driver.eq_ignore_ascii_case("lfs")
            && !driver
                .bytes()
                .any(|b| matches!(b, 0 | b'\n' | b'\r' | b'='))
        {
            drivers.insert(driver.to_owned());
        }
    }
    for driver in drivers {
        for (subkey, val) in [
            ("smudge", ""),
            ("clean", ""),
            ("process", ""),
            ("required", "false"),
        ] {
            args.push(OsString::from("-c"));
            args.push(OsString::from(format!("filter.{driver}.{subkey}={val}")));
        }
    }
}

pub(super) fn effective_git_exec_uid(sync_user: Option<&SyncUserSpec>) -> u32 {
    if is_effective_root() {
        sync_user.map_or(0, |u| u.uid)
    } else {
        current_effective_uid()
    }
}

pub(super) fn push_git_security_flags(args: &mut Vec<OsString>) {
    for (k, v) in GIT_SECURITY_CONFIG {
        args.push(OsString::from("-c"));
        args.push(OsString::from(format!("{k}={v}")));
    }
}

fn git_safe_dir_config(location: &Path) -> OsString {
    let mut cfg = OsString::from("safe.directory=");
    cfg.push(location.as_os_str());
    cfg
}

/// Builds the hardened top-level `git` prefix (`-c` security pins, custom
/// repo filter neutralization, optional ownership-validated
/// `-c safe.directory=<loc>`, and `-C <loc>`).
pub(crate) fn build_git_repo_prefix(location: &Path, include_safe_dir: bool) -> Vec<OsString> {
    let mut args =
        Vec::with_capacity(GIT_SECURITY_CONFIG.len() * 2 + if include_safe_dir { 4 } else { 2 });
    push_git_security_flags(&mut args);
    push_repo_filter_disable_flags(location, &mut args);
    if include_safe_dir {
        args.push(OsString::from("-c"));
        args.push(git_safe_dir_config(location));
    }
    args.push(OsString::from("-C"));
    args.push(location.as_os_str().to_os_string());
    args
}

pub(super) fn git_repo_prefix(location: &Path, sync_user: Option<&SyncUserSpec>) -> Vec<OsString> {
    let include_safe_dir = should_pass_safe_directory(
        effective_git_exec_uid(sync_user),
        verified_repo_owner_uid(location),
    );
    build_git_repo_prefix(location, include_safe_dir)
}

pub(super) fn repo_git_envs(location: &Path) -> Vec<(&'static str, OsString)> {
    let mut envs = vec![
        ("GIT_TERMINAL_PROMPT", OsString::from("0")),
        ("LC_ALL", OsString::from("C")),
    ];
    if let Some(ceiling) = build_git_ceiling_directories(location) {
        envs.push(("GIT_CEILING_DIRECTORIES", ceiling));
    }
    envs
}

/// Builds hardened arguments for `git verify-commit -- <target_ref>` with all
/// security config flags pinned (pure & testable).
pub(crate) fn build_git_verify_commit_args(
    location: &Path,
    target_ref: &str,
    include_safe_dir: bool,
) -> Vec<OsString> {
    let mut args = build_git_repo_prefix(location, include_safe_dir);
    args.push("verify-commit".into());
    args.push("--".into());
    args.push(target_ref.into());
    args
}

/// Verifies the OpenPGP commit signature of `target_ref` in `repo_dir` using
/// a fail-closed pinned OpenPGP key file imported into an atomic `0o700`
/// ephemeral `GNUPGHOME`, running both `gpg` and `git verify-commit` under
/// dropped privileges (`sync_user` / repo owner / `portage`) with all
/// security-critical Git config flags pinned.
pub(super) async fn verify_commit_signature(
    repo: &RepoConfig,
    repo_dir: &Path,
    target_ref: &str,
    ctx: &SyncCtx,
    sync_user: Option<&SyncUserSpec>,
) -> Result<(), String> {
    validate_git_operand("verify-commit ref", target_ref)?;
    let key = resolve_openpgp_key_path(repo)?;
    let verify_user = resolve_verify_sync_user(repo_dir, sync_user);
    ensure_safe_root_git_repo(repo_dir, verify_user.as_ref())?;

    let gnupg_dir = TempDirGuard::create_for_user("sync-gnupg", verify_user.as_ref())
        .map_err(|e| format!("failed to create temporary GNUPGHOME for verification: {e}"))?;
    let gpg_conf = gnupg_dir.path().join("gpg.conf");
    // Ephemeral keyring contains only the pinned OpenPGP key file; enforce
    // non-interactive batch mode, forbid network key retrieval, and trust the
    // pinned keyring regardless of host `~/.gitconfig` `gpg.minTrustLevel`.
    fs::write(
        &gpg_conf,
        "batch\nno-tty\ntrust-model always\nauto-key-locate local\nno-auto-key-retrieve\n",
    )
    .map_err(|e| format!("failed to write temporary gpg.conf: {e}"))?;
    let _ = fs::set_permissions(&gpg_conf, fs::Permissions::from_mode(0o600));
    if let Some(ref user) = verify_user
        && is_effective_root()
    {
        chown(&gpg_conf, Some(user.uid), Some(user.gid))
            .map_err(|e| format!("failed to set ownership on temporary gpg.conf: {e}"))?;
        gnupg_dir
            .chown_for_sync_user(user)
            .map_err(|e| format!("failed to set ownership on temporary GNUPGHOME: {e}"))?;
    }

    let homedir = gnupg_dir.path().as_os_str().to_os_string();
    let import_args: Vec<OsString> = vec![
        "--batch".into(),
        "--no-tty".into(),
        "--homedir".into(),
        homedir.clone(),
        "--import".into(),
        key.as_os_str().to_os_string(),
    ];
    let import_envs = [
        ("GNUPGHOME", homedir.clone()),
        ("LC_ALL", OsString::from("C")),
    ];
    let import_out = ctx
        .run_command(
            "gpg",
            &import_args,
            &import_envs,
            verify_user.as_ref(),
            ToolEnv::Gpg,
        )
        .await
        .map_err(|e| {
            if e.is_not_found() {
                "commit signature verification requires 'gpg' in PATH (sync-git-verify-commit-signature = yes)".to_owned()
            } else {
                format!("gpg key import failed: {}", e.format_message())
            }
        })?;
    if import_out.cancelled {
        return Err("cancelled".to_owned());
    }
    if !import_out.success {
        return Err(format!(
            "failed to import OpenPGP key '{}': {}",
            key.display(),
            import_out.concise_error()
        ));
    }

    let include_safe_dir = should_pass_safe_directory(
        effective_git_exec_uid(verify_user.as_ref()),
        verified_repo_owner_uid(repo_dir),
    );
    let verify_args = build_git_verify_commit_args(repo_dir, target_ref, include_safe_dir);
    let mut envs = repo_git_envs(repo_dir);
    envs.push(("GNUPGHOME", homedir));

    let verify_out = ctx
        .run_command(
            "git",
            &verify_args,
            &envs,
            verify_user.as_ref(),
            ToolEnv::Git,
        )
        .await
        .map_err(|e| format!("git verify-commit failed: {}", e.format_message()))?;
    if verify_out.cancelled {
        return Err("cancelled".to_owned());
    }
    if !verify_out.success {
        return Err(format!(
            "commit signature verification failed for '{target_ref}': {}",
            verify_out.concise_error()
        ));
    }
    Ok(())
}
