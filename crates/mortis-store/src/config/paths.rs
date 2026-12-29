//! Root/prefix path normalization, `expand_map` built-in variable seeding,
//! and GnuPG keyring home resolution for [`PortageConfig::load`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use crate::StoreError;

use super::parse::{grab_file, is_env_blacklisted, walk_config_files};
use super::pkg_env::is_global_only_var;
use super::repos::with_trailing_slash;
use super::shell::parse_shell_file;
use super::{ProfileNode, RepoConfig};

/// Joins a root-relative path (without leading `/`) under `root`.
pub(crate) fn join_under(root: &Path, rel: &str) -> PathBuf {
    root.join(rel.trim_start_matches('/'))
}

/// Normalizes a `ROOT` / `PORTAGE_CONFIGROOT` path against CWD (when relative),
/// collapsing `.`, `..`, and repeated/trailing slashes; empty/whitespace paths
/// normalize to `"/"`.
pub(super) fn normalize_root_path(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return PathBuf::from("/");
    }
    let abs = if Path::new(trimmed).is_absolute() {
        PathBuf::from(trimmed)
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("/"))
            .join(trimmed)
    };
    let mut out = PathBuf::new();
    for comp in abs.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

pub(super) fn normalize_eprefix(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("/{trimmed}")
    }
}

/// Resolves `EPREFIX` with Portage precedence: explicit env `EPREFIX`
/// (preserving `Some("")` -> `""`), then non-empty env `PORTAGE_OVERRIDE_EPREFIX`,
/// then `vars.get("EPREFIX")`.
pub(super) fn resolve_eprefix(
    env_overrides: &BTreeMap<String, String>,
    vars: &BTreeMap<String, String>,
) -> String {
    if let Some(ep) = env_overrides.get("EPREFIX") {
        return normalize_eprefix(ep);
    }
    if let Some(ov) = env_overrides
        .get("PORTAGE_OVERRIDE_EPREFIX")
        .map(|s| normalize_eprefix(s))
        .filter(|s| !s.is_empty())
    {
        return ov;
    }
    vars.get("EPREFIX")
        .map(|s| normalize_eprefix(s))
        .unwrap_or_default()
}

pub(super) fn resolve_eprefix_layered(
    env_overrides: &BTreeMap<String, String>,
    make_conf: &BTreeMap<String, String>,
    profiles: &[ProfileNode],
    make_globals: &BTreeMap<String, String>,
) -> String {
    if let Some(ep) = env_overrides.get("EPREFIX") {
        return normalize_eprefix(ep);
    }
    if let Some(ov) = env_overrides
        .get("PORTAGE_OVERRIDE_EPREFIX")
        .map(|s| normalize_eprefix(s))
        .filter(|s| !s.is_empty())
    {
        return ov;
    }
    if let Some(ep) = make_conf.get("EPREFIX") {
        return normalize_eprefix(ep);
    }
    if let Some(ep) = profiles
        .iter()
        .rev()
        .find_map(|p| p.make_defaults.get("EPREFIX"))
    {
        return normalize_eprefix(ep);
    }
    make_globals
        .get("EPREFIX")
        .map(|s| normalize_eprefix(s))
        .unwrap_or_default()
}

pub(super) fn join_eroot(root: &Path, eprefix: &str) -> PathBuf {
    let trimmed = eprefix.trim().trim_matches('/');
    if trimmed.is_empty() {
        root.to_path_buf()
    } else {
        root.join(trimmed)
    }
}

/// Seeds Portage's `expand_map` with normalized `ROOT`, `EROOT`, `EPREFIX`,
/// `PORTAGE_CONFIGROOT`, `BROOT`, `SYSROOT`, and `ESYSROOT` before parsing
/// `make.globals`, `make.defaults`, and `make.conf` (`config.py:424-431`).
pub(super) fn build_builtin_expand_map(
    config_root: &Path,
    root: &Path,
    eprefix: &str,
    env_overrides: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let root_s = with_trailing_slash(root);
    let eroot_s = with_trailing_slash(&join_eroot(root, eprefix));
    let cfg_s = with_trailing_slash(config_root);
    let broot = env_overrides
        .get("PORTAGE_OVERRIDE_EPREFIX")
        .map(|s| normalize_eprefix(s))
        .unwrap_or_default();
    let sysroot_s = if root_s == "/" {
        "/".to_owned()
    } else if let Some(sr) = env_overrides
        .get("SYSROOT")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        with_trailing_slash(&normalize_root_path(Path::new(sr)))
    } else {
        "/".to_owned()
    };
    let esysroot_s = if sysroot_s == root_s {
        with_trailing_slash(&join_eroot(Path::new(&sysroot_s), eprefix))
    } else if sysroot_s == "/" {
        if broot.is_empty() {
            "/".to_owned()
        } else {
            format!("{broot}/")
        }
    } else {
        sysroot_s.clone()
    };

    BTreeMap::from([
        ("ROOT".to_owned(), root_s),
        ("EROOT".to_owned(), eroot_s),
        ("EPREFIX".to_owned(), eprefix.to_owned()),
        ("PORTAGE_CONFIGROOT".to_owned(), cfg_s),
        ("BROOT".to_owned(), broot),
        ("SYSROOT".to_owned(), sysroot_s),
        ("ESYSROOT".to_owned(), esysroot_s),
    ])
}

/// Adds `PORTDIR` (main repo location) and `PORTDIR_OVERLAY` (other repo
/// locations) to `expand_map` after `repos.conf` loading (`config.py:570-597`).
pub(super) fn add_portdir_to_expand_map(
    expand_map: &mut BTreeMap<String, String>,
    main_repo: &str,
    repos: &[RepoConfig],
) {
    let clean_loc = |p: &Path| {
        let s = p.to_string_lossy();
        let trimmed = s.trim_end_matches('/');
        if trimmed.is_empty() {
            "/".to_owned()
        } else {
            trimmed.to_owned()
        }
    };
    if let Some(main) = repos.iter().find(|r| r.name == main_repo) {
        expand_map.insert("PORTDIR".to_owned(), clean_loc(&main.location));
    }
    let overlays: Vec<String> = repos
        .iter()
        .filter(|r| r.name != main_repo)
        .map(|r| clean_loc(&r.location))
        .collect();
    expand_map.insert("PORTDIR_OVERLAY".to_owned(), overlays.join(" "));
}

/// Resolves `BINPKG_GPG_VERIFY_GPG_HOME` then `PORTAGE_GPG_DIR` from
/// `env_overrides` -> `make_conf` -> `profiles` BEFORE falling back to
/// `etc_portage/gnupg` (when `config_root != /`) or `make_globals`, preventing
/// host `make.globals` from shadowing `PORTAGE_GPG_DIR` or escaping
/// `--config-root`.
pub(super) fn resolve_gpg_dir(
    config_root: &Path,
    etc_portage: &Path,
    env_overrides: &BTreeMap<String, String>,
    make_conf: &BTreeMap<String, String>,
    profiles: &[ProfileNode],
    make_globals: &BTreeMap<String, String>,
    used_local_make_globals: bool,
) -> Option<PathBuf> {
    let pick = |map: &BTreeMap<String, String>| {
        map.get("BINPKG_GPG_VERIFY_GPG_HOME")
            .filter(|s| !s.trim().is_empty())
            .or_else(|| map.get("PORTAGE_GPG_DIR").filter(|s| !s.trim().is_empty()))
            .map(PathBuf::from)
    };
    if let Some(d) = pick(env_overrides)
        .or_else(|| pick(make_conf))
        .or_else(|| profiles.iter().rev().find_map(|p| pick(&p.make_defaults)))
    {
        return Some(d);
    }
    let local_gnupg = etc_portage.join("gnupg");
    if config_root != Path::new("/") {
        if local_gnupg.is_dir() {
            Some(local_gnupg)
        } else if used_local_make_globals {
            pick(make_globals)
        } else {
            None
        }
    } else {
        pick(make_globals).or_else(|| local_gnupg.is_dir().then_some(local_gnupg))
    }
}

/// Resolves a global Portage config entry under `<config_root>/<rel>`, falling
/// back to `host_fallback` (`/usr/share/portage/config/...`) when absent —
/// matching Portage's `LocationsManager.global_config_path`.
pub(super) fn resolve_global_config(
    config_root: &Path,
    rel: &str,
    host_fallback: &Path,
) -> Option<PathBuf> {
    let local = join_under(config_root, rel);
    if local.exists() {
        Some(local)
    } else if host_fallback.exists() {
        Some(host_fallback.to_path_buf())
    } else {
        None
    }
}

pub(super) fn load_make_globals(
    config_root: &Path,
    host_fallback: &Path,
    expand_base: &BTreeMap<String, String>,
) -> Result<(BTreeMap<String, String>, bool), StoreError> {
    let mut total_bytes = 0usize;
    let local = join_under(config_root, "usr/share/portage/config/make.globals");
    if local.is_file() {
        Ok((
            parse_shell_file(&local, expand_base, &mut total_bytes)?,
            true,
        ))
    } else if host_fallback.is_file() {
        Ok((
            parse_shell_file(host_fallback, expand_base, &mut total_bytes)?,
            false,
        ))
    } else {
        Ok((BTreeMap::new(), false))
    }
}

pub(super) fn load_make_conf(
    config_root: &Path,
    etc_portage: &Path,
    base: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, StoreError> {
    let mut scope = base.clone();
    let mut conf = BTreeMap::new();
    let mut total_bytes = 0usize;
    for candidate in [
        join_under(config_root, "etc/make.conf"),
        etc_portage.join("make.conf"),
    ] {
        for file in walk_config_files(&candidate)? {
            let parsed = parse_shell_file(&file, &scope, &mut total_bytes)?;
            for (k, v) in parsed {
                scope.insert(k.clone(), v.clone());
                conf.insert(k, v);
            }
        }
    }
    Ok(conf)
}

pub(super) fn load_env_files(
    env_dir: &Path,
    base: &BTreeMap<String, String>,
    profile_only_vars: &BTreeSet<String>,
) -> Result<BTreeMap<String, BTreeMap<String, String>>, StoreError> {
    let mut out = BTreeMap::new();
    let mut total_bytes = 0usize;
    for file in walk_config_files(env_dir)? {
        if let Ok(rel) = file.strip_prefix(env_dir) {
            let key = rel.to_string_lossy().into_owned();
            let mut vars = parse_shell_file(&file, base, &mut total_bytes)?;
            vars.retain(|k, _| {
                !profile_only_vars.contains(k) && !is_env_blacklisted(k) && !is_global_only_var(k)
            });
            out.insert(key, vars);
        }
    }
    Ok(out)
}

pub(super) fn load_token_map(
    path: &Path,
    out: &mut BTreeMap<String, Vec<String>>,
) -> Result<(), StoreError> {
    for line in grab_file(path, false)? {
        let mut parts = line.split_whitespace();
        if let Some(key) = parts.next() {
            let entry = out.entry(key.to_owned()).or_default();
            for val in parts {
                if !entry.iter().any(|v| v == val) {
                    entry.push(val.to_owned());
                }
            }
        }
    }
    Ok(())
}
