//! Hardened system `python3` resolution and Portage environment setup shared
//! by embedded Python helpers (`hydrate.rs`, `set_plugin.rs`).

use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Ambient Python environment variables scrubbed before spawning Python
/// helpers (defense-in-depth alongside `-I -X utf8` for any child Python
/// processes spawned indirectly by Portage).
const SCRUB_PYTHON_ENV: &[&str] = &[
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

/// Ambient shell, sandbox, and Make variables scrubbed before spawning Python
/// Portage helpers (which invoke Bash for `portdb.aux_get` and ebuild helpers).
const SCRUB_SHELL_ENV: &[&str] = &[
    "BASH_ENV",
    "ENV",
    "IFS",
    "CDPATH",
    "SHELLOPTS",
    "BASHOPTS",
    "SANDBOX_ACTIVE",
    "SANDBOX_ON",
    "PORTAGE_QUIET",
    "EBUILD_DEFAULT_OPTS",
    "MAKEFLAGS",
    "GNUMAKEFLAGS",
    "MFLAGS",
];

/// Dynamic-linker, glibc, and runtime-injection variables scrubbed when
/// spawning Python helpers as root (`euid == 0`), in addition to all `LD_*`
/// keys matched by prefix.
const SCRUB_ROOT_ENV: &[&str] = &[
    "LD_PRELOAD",
    "LD_AUDIT",
    "LD_LIBRARY_PATH",
    "LD_ORIGIN_PATH",
    "LD_DYNAMIC_WEAK",
    "GCONV_PATH",
    "LOCPATH",
    "NLSPATH",
    "MALLOC_TRACE",
    "PERL5OPT",
    "PERL5LIB",
    "PERLLIB",
    "PERL5DB",
    "RUBYOPT",
    "RUBYLIB",
    "NODE_OPTIONS",
];

use crate::hooks::is_effective_root;

fn should_scrub_prefix_env(key: &OsStr, effective_root: bool) -> bool {
    let bytes = key.as_bytes();
    bytes.starts_with(b"BASH_FUNC_")
        || bytes.starts_with(b"PYTHON")
        || (effective_root && bytes.starts_with(b"LD_"))
}

fn scrub_python_helper_env_with<'a>(
    cmd: &mut Command,
    effective_root: bool,
    ambient_keys: impl IntoIterator<Item = &'a OsStr>,
) {
    for var in SCRUB_PYTHON_ENV {
        cmd.env_remove(var);
    }
    for var in SCRUB_SHELL_ENV {
        cmd.env_remove(var);
    }
    for key in ambient_keys {
        if should_scrub_prefix_env(key, effective_root) {
            cmd.env_remove(key);
        }
    }
    let staged: Vec<OsString> = cmd
        .get_envs()
        .filter(|&(k, v)| v.is_some() && should_scrub_prefix_env(k, effective_root))
        .map(|(k, _)| k.to_os_string())
        .collect();
    for key in staged {
        cmd.env_remove(&key);
    }
    if effective_root {
        for var in SCRUB_ROOT_ENV {
            cmd.env_remove(var);
        }
    }
    // `-I -B` isolates the direct `python3` helper (`safe_path=True`,
    // `no_user_site=1`, `dont_write_bytecode=True`) without exporting
    // `PYTHONSAFEPATH=1` or `PYTHONDONTWRITEBYTECODE=1` into child processes
    // spawned by Portage (`portdb.aux_get` or set plugins). Keep
    // `PYTHONNOUSERSITE=1` to shield indirect Python helpers from `$HOME/.local`.
    cmd.env("PYTHONNOUSERSITE", "1");
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
}

/// Resolves the system `python3` executable, preferring `${EPREFIX}/usr/bin/python3`
/// and `/usr/bin/python3`, and falling back to absolute `PATH` directories while
/// skipping empty/relative entries and any active `VIRTUAL_ENV/bin`.
pub(crate) fn resolve_system_python(eprefix: &str) -> PathBuf {
    resolve_system_python_with(
        eprefix,
        std::env::var_os("PATH").as_deref(),
        std::env::var_os("VIRTUAL_ENV").as_deref(),
    )
}

pub(crate) fn resolve_system_python_with(
    eprefix: &str,
    path_env: Option<&std::ffi::OsStr>,
    virtual_env: Option<&std::ffi::OsStr>,
) -> PathBuf {
    let trimmed_eprefix = eprefix.trim().trim_matches('/');
    if !trimmed_eprefix.is_empty() {
        let prefixed = PathBuf::from(format!("/{trimmed_eprefix}/usr/bin/python3"));
        if is_executable_file(&prefixed) {
            return prefixed;
        }
    }

    let system = Path::new("/usr/bin/python3");
    if is_executable_file(system) {
        return system.to_path_buf();
    }

    let venv_bin: Option<PathBuf> = virtual_env
        .filter(|v| !v.is_empty())
        .map(|v| PathBuf::from(v).join("bin"));
    let venv_bin_canon: Option<PathBuf> = venv_bin.as_ref().and_then(|p| fs::canonicalize(p).ok());

    if let Some(paths) = path_env {
        for dir in std::env::split_paths(paths) {
            if dir.as_os_str().is_empty() || !dir.is_absolute() {
                continue;
            }
            if let Some(vb) = &venv_bin
                && &dir == vb
            {
                continue;
            }
            if let Some(vbc) = &venv_bin_canon
                && fs::canonicalize(&dir).ok().as_ref() == Some(vbc)
            {
                continue;
            }
            let cand = dir.join("python3");
            if is_executable_file(&cand) {
                return cand;
            }
        }
    }

    PathBuf::from("python3")
}

/// Builds a hardened `python3 -I -B -X utf8` [`Command`] rooted at `/` so CWD
/// modules (`portage.py`, `json.py`), active virtualenvs, `PYTHONPATH`,
/// `PYTHONUSERBASE`, `EPYTHON`, hostile `PYTHON*`/`BASH_FUNC_*`/shell variables,
/// and (under `euid == 0`) `LD_*`/glibc/runtime injection variables cannot
/// hijack or corrupt embedded Portage helpers.
pub(crate) fn python_helper_command(eprefix: &str) -> Command {
    let bin = resolve_system_python(eprefix);
    let mut cmd = Command::new(bin);
    cmd.args(["-I", "-B", "-X", "utf8"]).current_dir("/");
    let ambient: Vec<OsString> = std::env::vars_os().map(|(k, _)| k).collect();
    scrub_python_helper_env_with(
        &mut cmd,
        is_effective_root(),
        ambient.iter().map(OsString::as_os_str),
    );
    cmd
}

/// Applies explicit `PORTAGE_CONFIGROOT`, `ROOT` (including `"/"`, never
/// removing them), `SYSROOT="/"` when `ROOT == "/"`, and optional `EPREFIX`
/// propagation to a Portage Python subprocess command.
pub(crate) fn apply_portage_root_env(
    cmd: &mut Command,
    config_root: &Path,
    root: &Path,
    eprefix: Option<&str>,
    explicit_sysroot: Option<&str>,
) {
    let eff_config_root = if config_root.as_os_str().is_empty() {
        Path::new("/")
    } else {
        config_root
    };
    let eff_root = if root.as_os_str().is_empty() {
        Path::new("/")
    } else {
        root
    };

    cmd.env("PORTAGE_CONFIGROOT", eff_config_root)
        .env("ROOT", eff_root);

    if eff_root == Path::new("/") {
        cmd.env("SYSROOT", "/");
    } else if let Some(sr) = explicit_sysroot.filter(|s| !s.trim().is_empty()) {
        cmd.env("SYSROOT", sr);
    } else {
        cmd.env_remove("SYSROOT");
    }

    match eprefix {
        Some(ep) if !ep.is_empty() => {
            cmd.env("EPREFIX", ep);
        }
        Some(_) => {
            cmd.env("EPREFIX", "");
        }
        None => {}
    }
}

/// Convenience helper for reading an optional UTF-8 env var safely via
/// `var_os` (never panicking on non-UTF-8 ambient values).
#[allow(dead_code)]
pub(crate) fn var_os_utf8(name: &str) -> Option<String> {
    let val: OsString = std::env::var_os(name)?;
    val.into_string().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn make_exec(path: &Path) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }

    #[test]
    fn resolve_system_python_prefers_eprefix_and_skips_venv_and_relative_path() {
        static N: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "mortis-py-resolve-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        let epfx_py = root.join("epfx/usr/bin/python3");
        make_exec(&epfx_py);

        // EPREFIX/usr/bin/python3 takes top priority.
        let resolved = resolve_system_python_with(&root.join("epfx").to_string_lossy(), None, None);
        assert_eq!(resolved, epfx_py);

        // With empty EPREFIX on a host having /usr/bin/python3, returns /usr/bin/python3
        // even when VIRTUAL_ENV/bin/python3 appears first in PATH.
        let venv = root.join("venv");
        let venv_py = venv.join("bin/python3");
        make_exec(&venv_py);
        let path_env = format!(":relative/bin:{}:/usr/bin", venv.join("bin").display());
        let resolved_sys =
            resolve_system_python_with("", Some(OsStr::new(&path_env)), Some(venv.as_os_str()));
        assert_ne!(resolved_sys, venv_py);
        if Path::new("/usr/bin/python3").is_file() {
            assert_eq!(resolved_sys, PathBuf::from("/usr/bin/python3"));
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn apply_portage_root_env_sets_explicit_roots_and_pins_sysroot_for_slash() {
        let mut cmd = python_helper_command("");
        apply_portage_root_env(&mut cmd, Path::new("/"), Path::new("/"), Some(""), None);
        let envs: std::collections::BTreeMap<String, Option<String>> = cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|s| s.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert_eq!(envs.get("PORTAGE_CONFIGROOT"), Some(&Some("/".into())));
        assert_eq!(envs.get("ROOT"), Some(&Some("/".into())));
        assert_eq!(envs.get("SYSROOT"), Some(&Some("/".into())));
        assert_eq!(envs.get("EPREFIX"), Some(&Some(String::new())));
        assert_eq!(envs.get("PYTHONPATH"), Some(&None));
        assert_eq!(envs.get("PYTHONUSERBASE"), Some(&None));
        assert_eq!(cmd.get_current_dir(), Some(Path::new("/")));

        let mut cmd2 = python_helper_command("/opt/gentoo");
        apply_portage_root_env(
            &mut cmd2,
            Path::new("/mnt/cfg"),
            Path::new("/mnt/root"),
            Some("/opt/gentoo"),
            None,
        );
        let envs2: std::collections::BTreeMap<String, Option<String>> = cmd2
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|s| s.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert_eq!(
            envs2.get("PORTAGE_CONFIGROOT"),
            Some(&Some("/mnt/cfg".into()))
        );
        assert_eq!(envs2.get("ROOT"), Some(&Some("/mnt/root".into())));
        assert_eq!(envs2.get("SYSROOT"), Some(&None));
        assert_eq!(envs2.get("EPREFIX"), Some(&Some("/opt/gentoo".into())));
    }

    #[test]
    fn scrub_python_helper_env_clears_shell_python_bash_func_and_root_ld_vars() {
        let ambient = [
            OsStr::new("BASH_FUNC_evil%%"),
            OsStr::new("LD_PRELOAD"),
            OsStr::new("LD_CUSTOM_INJECT"),
            OsStr::new("PYTHONMALLOC"),
            OsStr::new("PATH"),
        ];

        // Non-root scrubs shell/Python/EPYTHON/PYTHONSAFEPATH/BASH_FUNC_* and
        // pins PYTHONNOUSERSITE=1 without exporting PYTHONSAFEPATH=1 or
        // PYTHONDONTWRITEBYTECODE=1, and without stripping arbitrary LD_*.
        let mut non_root = Command::new("/usr/bin/python3");
        scrub_python_helper_env_with(&mut non_root, false, ambient);
        let non_root_envs: std::collections::BTreeMap<String, Option<String>> = non_root
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|s| s.to_string_lossy().into_owned()),
                )
            })
            .collect();
        for key in [
            "PYTHONPATH",
            "EPYTHON",
            "PYTHONMALLOC",
            "PYTHONSAFEPATH",
            "BASH_ENV",
            "ENV",
            "IFS",
            "CDPATH",
            "SHELLOPTS",
            "BASHOPTS",
            "BASH_FUNC_evil%%",
        ] {
            assert_eq!(
                non_root_envs.get(key),
                Some(&None),
                "non-root scrubber must remove {key}"
            );
        }
        assert_eq!(
            non_root_envs.get("PYTHONNOUSERSITE"),
            Some(&Some("1".into()))
        );
        assert_ne!(
            non_root_envs.get("PYTHONDONTWRITEBYTECODE"),
            Some(&Some("1".into()))
        );
        assert!(!non_root_envs.contains_key("LD_CUSTOM_INJECT"));

        // Effective root additionally scrubs all LD_* and glibc/runtime preload vars.
        let mut root_cmd = Command::new("/usr/bin/python3");
        root_cmd.env("LD_STAGED", "/tmp/evil.so");
        scrub_python_helper_env_with(&mut root_cmd, true, ambient);
        let root_envs: std::collections::BTreeMap<String, Option<String>> = root_cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|s| s.to_string_lossy().into_owned()),
                )
            })
            .collect();
        for key in [
            "LD_PRELOAD",
            "LD_AUDIT",
            "LD_LIBRARY_PATH",
            "LD_CUSTOM_INJECT",
            "LD_STAGED",
            "GCONV_PATH",
            "LOCPATH",
            "NLSPATH",
            "MALLOC_TRACE",
            "PERL5OPT",
            "RUBYOPT",
            "NODE_OPTIONS",
            "BASH_FUNC_evil%%",
            "BASH_ENV",
            "EPYTHON",
            "PYTHONPATH",
        ] {
            assert_eq!(
                root_envs.get(key),
                Some(&None),
                "root scrubber must remove {key}"
            );
        }
        assert!(!root_envs.contains_key("PATH"));
    }
}
