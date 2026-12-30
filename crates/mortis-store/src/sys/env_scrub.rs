//! Canonical subprocess environment scrubbing profiles shared across builds,
//! Python helpers, lifecycle hooks, sync tools, and host utilities.
//!
//! **Critical invariant:** No profile ever exports `PYTHONSAFEPATH=1` or
//! `PYTHONDONTWRITEBYTECODE=1` into child process environments (which would
//! leak into descendant scripts and break sibling-module imports or override
//! user configuration).

use std::ffi::{OsStr, OsString};
use std::os::unix::ffi::OsStrExt;
use std::process::Command;

use super::safe_fs::is_effective_root;

/// Sync tool class governing per-tool environment sanitization.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SyncToolKind {
    /// `git` subprocesses (`clone`, `fetch`, `ls-remote`, `verify-commit`, etc.).
    Git,
    /// `gpg` subprocesses (`--import` into ephemeral `GNUPGHOME`).
    Gpg,
    /// Direct `rsync` subprocesses (preserves `RSYNC_PROXY`).
    Rsync,
    /// `gemato verify` MetaManifest verification.
    Gemato,
    /// `emaint sync` delegation.
    Emaint,
    /// Repository postsync hooks.
    Hook,
}

/// Environment scrubbing profile applied to a child [`Command`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScrubProfile {
    /// Portage build/merge/ebuild subprocesses (keeps `PYTHON_TARGETS` etc. intact).
    PortageSubprocess,
    /// Embedded Python helper scripts (strips all `PYTHON*` before pinning `PYTHONNOUSERSITE=1`).
    PythonHelper,
    /// Lifecycle hook executables (scrubs shell vars unconditionally, linker/runtime vars only as root).
    LifecycleHook,
    /// Repository sync tools and sync hooks.
    SyncTool(SyncToolKind),
    /// Host maintenance utilities (`install-info`, `ldconfig`, etc.) with C locale pinned.
    HostTool,
}

const SHELL_SCRUB_VARS: &[&str] = &["BASH_ENV", "ENV", "IFS", "CDPATH", "SHELLOPTS", "BASHOPTS"];

const HOOK_ROOT_SCRUB_VARS: &[&str] = &[
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "LD_ORIGIN_PATH",
    "LD_DYNAMIC_WEAK",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "PYTHONUSERBASE",
    "PYTHONINSPECT",
    "PYTHONBREAKPOINT",
    "EPYTHON",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "PERL5DB",
    "RUBYOPT",
    "RUBYLIB",
    "NODE_OPTIONS",
    "GCONV_PATH",
    "LOCPATH",
    "NLSPATH",
    "MALLOC_TRACE",
];

const PYTHON_INJECTION_SCRUB_VARS: &[&str] = &[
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

const PORTAGE_SANDBOX_MAKE_SCRUB_VARS: &[&str] = &[
    "SANDBOX_ACTIVE",
    "SANDBOX_ON",
    "PORTAGE_QUIET",
    "EBUILD_DEFAULT_OPTS",
    "MAKEFLAGS",
    "GNUMAKEFLAGS",
    "MFLAGS",
];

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

const GPG_SCRUB_VARS: &[&str] = &[
    "GNUPG",
    "GNUPGCONF",
    "GNUPGHOME",
    "GPG_TTY",
    "GPG_AGENT_INFO",
    "PINENTRY_USER_DATA",
];

const RSYNC_SCRUB_VARS: &[&str] = &[
    "RSYNC_CONNECT_PROG",
    "RSYNC_ICONV",
    "RSYNC_PROTECT_ARGS",
    "RSYNC_RSH",
];

const HOST_TOOL_EXTRA_SCRUB_VARS: &[&str] = &[
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "PERL5DB",
    "RUBYOPT",
    "RUBYLIB",
    "GCONV_PATH",
    "GETCONF_DIR",
    "HOSTALIASES",
    "LOCALDOMAIN",
    "RES_OPTIONS",
    "LD_PRELOAD",
    "LD_AUDIT",
];

fn should_scrub_prefix(key: &OsStr, profile: ScrubProfile, effective_root: bool) -> bool {
    let bytes = key.as_bytes();
    if bytes.starts_with(b"BASH_FUNC_") || (effective_root && bytes.starts_with(b"LD_")) {
        return true;
    }
    match profile {
        ScrubProfile::PythonHelper => bytes.starts_with(b"PYTHON"),
        ScrubProfile::SyncTool(SyncToolKind::Git) => {
            bytes.starts_with(b"GIT_CONFIG_KEY_") || bytes.starts_with(b"GIT_CONFIG_VALUE_")
        }
        _ => false,
    }
}

fn remove_vars(cmd: &mut Command, vars: &[&str]) {
    for var in vars {
        cmd.env_remove(var);
    }
}

/// Scrubs `cmd`'s environment according to `profile` using the current process's
/// effective UID and ambient environment variables.
pub fn scrub_command_env(cmd: &mut Command, profile: ScrubProfile) {
    scrub_command_env_with_root(cmd, profile, is_effective_root());
}

/// Scrubs `cmd`'s environment according to `profile` with an explicit
/// `effective_root` flag and the current process's ambient environment variables.
pub fn scrub_command_env_with_root(cmd: &mut Command, profile: ScrubProfile, effective_root: bool) {
    let ambient: Vec<OsString> = std::env::vars_os().map(|(k, _)| k).collect();
    scrub_command_env_with_ambient(
        cmd,
        profile,
        effective_root,
        ambient.iter().map(OsString::as_os_str),
    );
}

/// Scrubs `cmd`'s environment according to `profile`, checking prefix rules
/// against both `ambient_keys` and variables already staged on `cmd`.
pub fn scrub_command_env_with_ambient<'a>(
    cmd: &mut Command,
    profile: ScrubProfile,
    effective_root: bool,
    ambient_keys: impl IntoIterator<Item = &'a OsStr>,
) {
    // 1. Explicit variable removals per profile.
    remove_vars(cmd, SHELL_SCRUB_VARS);
    if effective_root {
        remove_vars(cmd, HOOK_ROOT_SCRUB_VARS);
    }
    match profile {
        ScrubProfile::LifecycleHook => {}
        ScrubProfile::PortageSubprocess | ScrubProfile::PythonHelper => {
            remove_vars(cmd, PYTHON_INJECTION_SCRUB_VARS);
            remove_vars(cmd, PORTAGE_SANDBOX_MAKE_SCRUB_VARS);
        }
        ScrubProfile::SyncTool(kind) => match kind {
            SyncToolKind::Git => {
                remove_vars(cmd, GIT_REPO_OVERRIDE_VARS);
                remove_vars(cmd, GIT_CONFIG_HIJACK_VARS);
                cmd.env_remove("GPG_TTY")
                    .env_remove("GPG_AGENT_INFO")
                    .env_remove("PINENTRY_USER_DATA");
            }
            SyncToolKind::Gpg => {
                remove_vars(cmd, GPG_SCRUB_VARS);
            }
            SyncToolKind::Rsync => {
                remove_vars(cmd, RSYNC_SCRUB_VARS);
            }
            SyncToolKind::Gemato | SyncToolKind::Emaint => {
                remove_vars(cmd, PYTHON_INJECTION_SCRUB_VARS);
                remove_vars(cmd, GPG_SCRUB_VARS);
            }
            SyncToolKind::Hook => {}
        },
        ScrubProfile::HostTool => {
            remove_vars(cmd, PYTHON_INJECTION_SCRUB_VARS);
            remove_vars(cmd, HOST_TOOL_EXTRA_SCRUB_VARS);
        }
    }

    // 2. Prefix removals across both ambient and staged keys.
    for key in ambient_keys {
        if should_scrub_prefix(key, profile, effective_root) {
            cmd.env_remove(key);
        }
    }
    let staged: Vec<OsString> = cmd
        .get_envs()
        .filter(|&(k, v)| v.is_some() && should_scrub_prefix(k, profile, effective_root))
        .map(|(k, _)| k.to_os_string())
        .collect();
    for key in staged {
        cmd.env_remove(&key);
    }

    // 3. Profile-specific pinned environment variables (set AFTER prefix scrubbing).
    match profile {
        ScrubProfile::LifecycleHook => {}
        ScrubProfile::PortageSubprocess | ScrubProfile::PythonHelper => {
            cmd.env("PYTHONNOUSERSITE", "1");
        }
        ScrubProfile::SyncTool(SyncToolKind::Git) => {
            cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1");
        }
        ScrubProfile::SyncTool(SyncToolKind::Gemato | SyncToolKind::Emaint) => {
            cmd.env("PYTHONNOUSERSITE", "1");
        }
        ScrubProfile::SyncTool(SyncToolKind::Gpg | SyncToolKind::Rsync | SyncToolKind::Hook) => {}
        ScrubProfile::HostTool => {
            cmd.env("LC_ALL", "C")
                .env("LANG", "C")
                .env("LANGUAGE", "C")
                .env("PYTHONNOUSERSITE", "1");
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    fn env_map(cmd: &Command) -> BTreeMap<String, Option<String>> {
        cmd.get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|s| s.to_string_lossy().into_owned()),
                )
            })
            .collect()
    }

    fn sample_ambient() -> [&'static OsStr; 11] {
        [
            OsStr::new("BASH_FUNC_evil%%"),
            OsStr::new("LD_CUSTOM_INJECT"),
            OsStr::new("PYTHONMALLOC"),
            OsStr::new("PYTHON_TARGETS"),
            OsStr::new("PYTHON_SINGLE_TARGET"),
            OsStr::new("PYTHONDONTWRITEBYTECODE"),
            OsStr::new("PYTHONSAFEPATH"),
            OsStr::new("GIT_CONFIG_KEY_0"),
            OsStr::new("GIT_CONFIG_VALUE_0"),
            OsStr::new("RSYNC_PROXY"),
            OsStr::new("PATH"),
        ]
    }

    #[test]
    fn no_profile_ever_exports_pythonsafepath_or_dontwritebytecode() {
        let profiles = [
            ScrubProfile::PortageSubprocess,
            ScrubProfile::PythonHelper,
            ScrubProfile::LifecycleHook,
            ScrubProfile::SyncTool(SyncToolKind::Git),
            ScrubProfile::SyncTool(SyncToolKind::Gpg),
            ScrubProfile::SyncTool(SyncToolKind::Rsync),
            ScrubProfile::SyncTool(SyncToolKind::Gemato),
            ScrubProfile::SyncTool(SyncToolKind::Emaint),
            ScrubProfile::SyncTool(SyncToolKind::Hook),
            ScrubProfile::HostTool,
        ];
        for profile in profiles {
            for root in [false, true] {
                let mut cmd = Command::new("/bin/true");
                scrub_command_env_with_ambient(&mut cmd, profile, root, sample_ambient());
                let envs = env_map(&cmd);
                assert_ne!(
                    envs.get("PYTHONSAFEPATH"),
                    Some(&Some("1".into())),
                    "profile={profile:?} root={root} must never export PYTHONSAFEPATH=1"
                );
                assert_ne!(
                    envs.get("PYTHONDONTWRITEBYTECODE"),
                    Some(&Some("1".into())),
                    "profile={profile:?} root={root} must never export PYTHONDONTWRITEBYTECODE=1"
                );
                assert_eq!(
                    envs.get("BASH_FUNC_evil%%"),
                    Some(&None),
                    "profile={profile:?} root={root} must scrub BASH_FUNC_*"
                );
                assert_eq!(
                    envs.get("BASH_ENV"),
                    Some(&None),
                    "profile={profile:?} root={root} must scrub BASH_ENV"
                );
                if root {
                    assert_eq!(
                        envs.get("LD_CUSTOM_INJECT"),
                        Some(&None),
                        "profile={profile:?} root=true must scrub LD_*"
                    );
                    assert_eq!(
                        envs.get("LD_PRELOAD"),
                        Some(&None),
                        "profile={profile:?} root=true must scrub LD_PRELOAD"
                    );
                } else {
                    assert!(
                        !envs.contains_key("LD_CUSTOM_INJECT"),
                        "profile={profile:?} root=false must not scrub arbitrary LD_*"
                    );
                }
            }
        }
    }

    #[test]
    fn lifecycle_hook_preserves_pythonpath_when_non_root_and_scrubs_when_root() {
        let mut non_root = Command::new("/bin/true");
        scrub_command_env_with_ambient(
            &mut non_root,
            ScrubProfile::LifecycleHook,
            false,
            sample_ambient(),
        );
        let nr = env_map(&non_root);
        assert!(!nr.contains_key("PYTHONPATH"));
        assert!(!nr.contains_key("PYTHONNOUSERSITE"));
        assert!(!nr.contains_key("LC_ALL"));
        assert_eq!(nr.get("IFS"), Some(&None));

        let mut as_root = Command::new("/bin/true");
        as_root.env("LD_STAGED", "/tmp/evil.so");
        scrub_command_env_with_ambient(
            &mut as_root,
            ScrubProfile::LifecycleHook,
            true,
            sample_ambient(),
        );
        let r = env_map(&as_root);
        for key in [
            "PYTHONPATH",
            "EPYTHON",
            "LD_PRELOAD",
            "LD_STAGED",
            "LD_ORIGIN_PATH",
            "LD_DYNAMIC_WEAK",
            "PERL5OPT",
            "RUBYOPT",
            "NODE_OPTIONS",
            "GCONV_PATH",
            "LOCPATH",
            "NLSPATH",
            "MALLOC_TRACE",
        ] {
            assert_eq!(
                r.get(key),
                Some(&None),
                "root LifecycleHook must scrub {key}"
            );
        }
        assert!(!r.contains_key("PYTHONNOUSERSITE"));
        assert!(!r.contains_key("LC_ALL"));
    }

    #[test]
    fn portage_subprocess_preserves_python_targets_while_python_helper_strips_all_python_prefix() {
        let mut portage = Command::new("/usr/bin/ebuild");
        scrub_command_env_with_ambient(
            &mut portage,
            ScrubProfile::PortageSubprocess,
            false,
            sample_ambient(),
        );
        let pe = env_map(&portage);
        assert_eq!(pe.get("PYTHONSAFEPATH"), Some(&None));
        assert_eq!(pe.get("PYTHONPATH"), Some(&None));
        assert_eq!(pe.get("EPYTHON"), Some(&None));
        assert_eq!(pe.get("MAKEFLAGS"), Some(&None));
        assert_eq!(pe.get("SANDBOX_ACTIVE"), Some(&None));
        assert_eq!(pe.get("PYTHONNOUSERSITE"), Some(&Some("1".into())));
        assert!(!pe.contains_key("PYTHON_TARGETS"));
        assert!(!pe.contains_key("PYTHON_SINGLE_TARGET"));
        assert!(!pe.contains_key("PYTHONDONTWRITEBYTECODE"));
        assert!(!pe.contains_key("PYTHONMALLOC"));

        let mut helper = Command::new("/usr/bin/python3");
        helper.env("PYTHON_STAGED_CUSTOM", "1");
        scrub_command_env_with_ambient(
            &mut helper,
            ScrubProfile::PythonHelper,
            false,
            sample_ambient(),
        );
        let he = env_map(&helper);
        assert_eq!(he.get("PYTHONMALLOC"), Some(&None));
        assert_eq!(he.get("PYTHON_STAGED_CUSTOM"), Some(&None));
        assert_eq!(he.get("PYTHONSAFEPATH"), Some(&None));
        assert_eq!(he.get("PYTHONNOUSERSITE"), Some(&Some("1".into())));
    }

    #[test]
    fn sync_tool_profiles_match_git_gpg_rsync_gemato_emaint_hook() {
        // Git: scrubs repo overrides, config hijacks, GIT_CONFIG_KEY_*/VALUE_*, agent vars, pins global/nosystem.
        let mut git = Command::new("/usr/bin/git");
        git.env("GIT_CONFIG_KEY_9", "core.sshCommand");
        scrub_command_env_with_ambient(
            &mut git,
            ScrubProfile::SyncTool(SyncToolKind::Git),
            false,
            sample_ambient(),
        );
        let ge = env_map(&git);
        for key in [
            "GIT_DIR",
            "GIT_WORK_TREE",
            "GIT_CONFIG",
            "GIT_CONFIG_PARAMETERS",
            "GIT_SSH_COMMAND",
            "GIT_CONFIG_KEY_0",
            "GIT_CONFIG_VALUE_0",
            "GIT_CONFIG_KEY_9",
            "GPG_TTY",
            "GPG_AGENT_INFO",
            "PINENTRY_USER_DATA",
        ] {
            assert_eq!(ge.get(key), Some(&None), "SyncTool(Git) must scrub {key}");
        }
        assert_eq!(ge.get("GIT_CONFIG_GLOBAL"), Some(&Some("/dev/null".into())));
        assert_eq!(ge.get("GIT_CONFIG_NOSYSTEM"), Some(&Some("1".into())));
        assert!(!ge.contains_key("GNUPGHOME"));

        // Gpg: scrubs GNUPGHOME and friends.
        let mut gpg = Command::new("/usr/bin/gpg");
        scrub_command_env_with_ambient(
            &mut gpg,
            ScrubProfile::SyncTool(SyncToolKind::Gpg),
            false,
            sample_ambient(),
        );
        let gpge = env_map(&gpg);
        for key in ["GNUPG", "GNUPGCONF", "GNUPGHOME", "GPG_TTY"] {
            assert_eq!(gpge.get(key), Some(&None));
        }

        // Rsync: scrubs hijack vars while preserving RSYNC_PROXY.
        let mut rsync = Command::new("/usr/bin/rsync");
        scrub_command_env_with_ambient(
            &mut rsync,
            ScrubProfile::SyncTool(SyncToolKind::Rsync),
            false,
            sample_ambient(),
        );
        let re = env_map(&rsync);
        for key in [
            "RSYNC_CONNECT_PROG",
            "RSYNC_ICONV",
            "RSYNC_PROTECT_ARGS",
            "RSYNC_RSH",
        ] {
            assert_eq!(re.get(key), Some(&None));
        }
        assert!(!re.contains_key("RSYNC_PROXY"));

        // Gemato / Emaint: scrubs Python injection + GPG vars, pins PYTHONNOUSERSITE=1.
        for kind in [SyncToolKind::Gemato, SyncToolKind::Emaint] {
            let mut cmd = Command::new("/usr/bin/gemato");
            scrub_command_env_with_ambient(
                &mut cmd,
                ScrubProfile::SyncTool(kind),
                false,
                sample_ambient(),
            );
            let e = env_map(&cmd);
            assert_eq!(e.get("PYTHONPATH"), Some(&None));
            assert_eq!(e.get("PYTHONSAFEPATH"), Some(&None));
            assert_eq!(e.get("GNUPGHOME"), Some(&None));
            assert_eq!(e.get("PYTHONNOUSERSITE"), Some(&Some("1".into())));
        }

        // Hook: same as LifecycleHook (non-root leaves PYTHONPATH alone).
        let mut hook = Command::new("/bin/true");
        scrub_command_env_with_ambient(
            &mut hook,
            ScrubProfile::SyncTool(SyncToolKind::Hook),
            false,
            sample_ambient(),
        );
        let he = env_map(&hook);
        assert!(!he.contains_key("PYTHONPATH"));
        assert!(!he.contains_key("PYTHONNOUSERSITE"));
    }

    #[test]
    fn host_tool_scrubs_runtime_and_resolver_vars_and_pins_c_locale() {
        let mut cmd = Command::new("/usr/bin/install-info");
        scrub_command_env_with_ambient(&mut cmd, ScrubProfile::HostTool, false, sample_ambient());
        let e = env_map(&cmd);
        for key in [
            "BASH_ENV",
            "PYTHONPATH",
            "PYTHONSAFEPATH",
            "PERL5OPT",
            "RUBYOPT",
            "GCONV_PATH",
            "GETCONF_DIR",
            "HOSTALIASES",
            "LOCALDOMAIN",
            "RES_OPTIONS",
            "LD_PRELOAD",
            "LD_AUDIT",
        ] {
            assert_eq!(e.get(key), Some(&None), "HostTool must scrub {key}");
        }
        assert_eq!(e.get("LC_ALL"), Some(&Some("C".into())));
        assert_eq!(e.get("LANG"), Some(&Some("C".into())));
        assert_eq!(e.get("LANGUAGE"), Some(&Some("C".into())));
        assert_eq!(e.get("PYTHONNOUSERSITE"), Some(&Some("1".into())));
    }
}
