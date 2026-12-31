//! Root/prefix path normalization, `expand_map` built-in variable seeding,
//! and GnuPG keyring home resolution for [`PortageConfig::load`].

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use crate::StoreError;

use super::parse::{
    MAX_CONFIG_FILE_BYTES, grab_file, is_env_blacklisted, read_regular_file_capped,
    walk_config_files,
};
use super::pkg_env::is_global_only_var;
use super::profile::stack_incremental;
use super::repos::{load_repos_conf, with_trailing_slash};
use super::shell::{parse_shell_file, parse_shell_str_with_dir};
use super::{LoadOptions, PortageConfig, ProfileNode, RepoConfig};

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

/// Resolves `EPREFIX` with Portage precedence (`special_env_vars.py:36`,
/// `config.py:767`, `LocationsManager.py:70-75`): explicit env `EPREFIX`
/// (preserving `Some("")` -> `""`), then non-empty env `PORTAGE_OVERRIDE_EPREFIX`.
/// `EPREFIX` in `make.conf` / `make.defaults` / `make.globals` is blacklisted
/// by Portage and intentionally ignored.
pub(super) fn resolve_eprefix(env_overrides: &BTreeMap<String, String>) -> String {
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
    String::new()
}

pub(super) fn join_eroot(root: &Path, eprefix: &str) -> PathBuf {
    let trimmed = eprefix.trim().trim_matches('/');
    if trimmed.is_empty() {
        root.to_path_buf()
    } else {
        root.join(trimmed)
    }
}

/// Lexically normalizes a path (collapsing `.`/`..` and trimming whitespace)
/// without touching disk; empty/whitespace/`"."` normalize to `"/"`.
pub(super) fn normalize_abs_lexical(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return PathBuf::from("/");
    }
    let norm = crate::sys::root_path::normalize_lexical(Path::new(trimmed));
    if norm == Path::new(".") {
        PathBuf::from("/")
    } else {
        norm
    }
}

impl PortageConfig {
    /// Resolves the build-host `BROOT` path for this configuration: uses
    /// explicit `self.broot` when set, otherwise `/` joined with any host
    /// Prefix offset (`PORTAGE_OVERRIDE_EPREFIX`) — decoupled from target
    /// `self.eprefix`.
    pub fn broot_eroot(&self) -> PathBuf {
        if let Some(explicit) = self.broot.as_deref().filter(|p| !p.as_os_str().is_empty()) {
            return normalize_abs_lexical(explicit);
        }
        if let Some(host_ep) = self
            .env_overrides
            .get("PORTAGE_OVERRIDE_EPREFIX")
            .map(|s| s.trim().trim_matches('/'))
            .filter(|s| !s.is_empty())
        {
            return normalize_abs_lexical(&Path::new("/").join(host_ep));
        }
        PathBuf::from("/")
    }

    /// Returns `true` when this configuration targets a cross-root whose build
    /// host [`Self::broot_eroot`] differs from [`Self::eroot`].
    pub fn is_cross_root(&self) -> bool {
        let eroot = normalize_abs_lexical(&self.eroot());
        if let Some(explicit) = self.broot.as_deref().filter(|p| !p.as_os_str().is_empty()) {
            return normalize_abs_lexical(explicit) != eroot;
        }
        if normalize_abs_lexical(&self.root) == Path::new("/") {
            return false;
        }
        self.broot_eroot() != eroot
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

/// Resolves a global Portage config entry in Portage precedence order:
/// `<config_root>/<rel>` -> `<PORTAGE_OVERRIDE_EPREFIX>/<rel>` -> `host_fallback`
/// (`LocationsManager.py:413-417`, `_sets/__init__.py:345-349`).
pub(super) fn resolve_global_config_with_prefix(
    config_root: &Path,
    rel: &str,
    host_fallback: &Path,
    override_eprefix: Option<&str>,
) -> Option<PathBuf> {
    let local = join_under(config_root, rel);
    if local.exists() {
        return Some(local);
    }
    if let Some(prefix) = override_eprefix
        .map(normalize_eprefix)
        .filter(|s| !s.is_empty())
    {
        let prefixed = join_under(Path::new(&prefix), rel);
        if prefixed.exists() {
            return Some(prefixed);
        }
    }
    host_fallback.exists().then(|| host_fallback.to_path_buf())
}

pub(super) fn load_make_globals(
    config_root: &Path,
    host_fallback: &Path,
    override_eprefix: Option<&str>,
    expand_base: &BTreeMap<String, String>,
) -> Result<(BTreeMap<String, String>, bool), StoreError> {
    let mut total_bytes = 0usize;
    let rel = "usr/share/portage/config/make.globals";
    let local = join_under(config_root, rel);
    if local.is_file() {
        return Ok((
            parse_shell_file(&local, expand_base, &mut total_bytes)?,
            true,
        ));
    }
    if let Some(prefix) = override_eprefix
        .map(normalize_eprefix)
        .filter(|s| !s.is_empty())
    {
        let prefixed = join_under(Path::new(&prefix), rel);
        if prefixed.is_file() {
            return Ok((
                parse_shell_file(&prefixed, expand_base, &mut total_bytes)?,
                true,
            ));
        }
    }
    if host_fallback.is_file() {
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
    expand_map: &mut BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>, StoreError> {
    let legacy = join_under(config_root, "etc/make.conf");
    let modern = etc_portage.join("make.conf");
    // Match Portage `config.py:395-403`: deduplicate symlinked/hardlinked
    // `/etc/make.conf` -> `/etc/portage/make.conf` via `(dev, ino)` (`samefile`).
    let same_file = matches!(
        (fs::metadata(&legacy), fs::metadata(&modern)),
        (Ok(a), Ok(b)) if (a.dev(), a.ino()) == (b.dev(), b.ino())
    );
    let mut candidates = vec![legacy];
    if !same_file {
        candidates.push(modern);
    }
    let mut conf = BTreeMap::new();
    let mut total_bytes = 0usize;
    for candidate in candidates {
        for file in walk_config_files(&candidate)? {
            let parsed = parse_shell_file(&file, expand_map, &mut total_bytes)?;
            for (k, v) in parsed {
                expand_map.insert(k.clone(), v.clone());
                conf.insert(k, v);
            }
        }
    }
    Ok(conf)
}

/// Reads raw `/etc/portage/env/*` sources once so per-package `package.env`
/// evaluation can parse matched files sequentially sharing a mutable
/// `expand_map` (matching Portage `config.py:2287-2324`).
pub(super) fn load_env_file_sources(
    env_dir: &Path,
) -> Result<BTreeMap<String, (PathBuf, String)>, StoreError> {
    let mut out = BTreeMap::new();
    for file in walk_config_files(env_dir)? {
        if let Ok(rel) = file.strip_prefix(env_dir) {
            let key = rel.to_string_lossy().into_owned();
            let what = file.display().to_string();
            if let Some(bytes) =
                read_regular_file_capped(&file, MAX_CONFIG_FILE_BYTES, &what, |_| true)?
            {
                let text = String::from_utf8_lossy(&bytes).into_owned();
                out.insert(key, (file, text));
            }
        }
    }
    Ok(out)
}

/// Evaluates each `/etc/portage/env/*` file standalone against `expand_map`
/// to populate [`super::PortageConfig::env_files`].
pub(super) fn eval_single_env_files(
    sources: &BTreeMap<String, (PathBuf, String)>,
    expand_map: &BTreeMap<String, String>,
    profile_only_vars: &BTreeSet<String>,
) -> Result<BTreeMap<String, BTreeMap<String, String>>, StoreError> {
    let mut out = BTreeMap::new();
    let mut total_bytes = 0usize;
    for (key, (path, text)) in sources {
        let mut vars = parse_shell_str_with_dir(text, path, expand_map, &mut total_bytes)?;
        vars.retain(|k, _| {
            k != "EPREFIX"
                && !profile_only_vars.contains(k)
                && !is_env_blacklisted(k)
                && !is_global_only_var(k)
        });
        out.insert(key.clone(), vars);
    }
    Ok(out)
}

/// Loads `profiles/arch.list` from active repos (main repo first, then
/// overlays) and `/etc/portage/arch.list`, stacked incrementally (`PORTAGE_ARCHLIST`,
/// matching Portage `config.py:963-968`).
pub(super) fn load_arch_list(
    repos: &[RepoConfig],
    main_repo: &str,
    etc_portage: &Path,
) -> Result<Vec<String>, StoreError> {
    let mut tokens = Vec::new();
    if let Some(main) = repos.iter().find(|r| r.name == main_repo) {
        tokens.extend(grab_file(&main.location.join("profiles/arch.list"), false)?);
    }
    for repo in repos {
        if repo.name != main_repo {
            tokens.extend(grab_file(&repo.location.join("profiles/arch.list"), false)?);
        }
    }
    tokens.extend(grab_file(&etc_portage.join("arch.list"), false)?);
    Ok(stack_incremental(&tokens))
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

/// Loads all repositories configured in `repos.conf` — including repositories
/// whose `location` directory does not yet exist on disk — so `mortis sync`
/// can perform initial clones and completions can list every configured repo.
///
/// Returns `(main_repo, repos, warnings)`.
pub fn load_sync_repos(
    opts: &LoadOptions,
) -> Result<(String, Vec<RepoConfig>, Vec<String>), StoreError> {
    let mut warnings = Vec::new();
    let config_root = normalize_root_path(&opts.config_root);
    let etc_portage = join_under(&config_root, "etc/portage");
    let root_explicit =
        !opts.root.as_os_str().is_empty() || opts.env_overrides.contains_key("ROOT");
    let initial_root = if !opts.root.as_os_str().is_empty() {
        normalize_root_path(&opts.root)
    } else if let Some(raw) = opts.env_overrides.get("ROOT") {
        normalize_root_path(Path::new(raw.trim()))
    } else {
        PathBuf::from("/")
    };
    let eprefix = resolve_eprefix(&opts.env_overrides);
    let override_eprefix = opts
        .env_overrides
        .get("PORTAGE_OVERRIDE_EPREFIX")
        .map(String::as_str);
    let prelim_expand =
        build_builtin_expand_map(&config_root, &initial_root, &eprefix, &opts.env_overrides);
    let (make_globals, _) = load_make_globals(
        &config_root,
        Path::new("/usr/share/portage/config/make.globals"),
        override_eprefix,
        &prelim_expand,
    )
    .unwrap_or_default();
    let mut conf_scope = prelim_expand;
    conf_scope.extend(make_globals.iter().map(|(k, v)| (k.clone(), v.clone())));
    let make_conf = load_make_conf(&config_root, &etc_portage, &mut conf_scope).unwrap_or_default();
    let effective_root = if root_explicit {
        initial_root
    } else {
        match make_conf
            .get("ROOT")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            Some(raw) => normalize_root_path(Path::new(raw)),
            None => initial_root,
        }
    };
    let eroot = join_eroot(&effective_root, &eprefix);
    let effective_opts = LoadOptions {
        config_root,
        root: effective_root,
        repo_overrides: opts.repo_overrides.clone(),
        env_overrides: opts.env_overrides.clone(),
    };
    let rsync_extra = opts
        .env_overrides
        .get("PORTAGE_RSYNC_EXTRA_OPTS")
        .or_else(|| make_conf.get("PORTAGE_RSYNC_EXTRA_OPTS"))
        .or_else(|| make_globals.get("PORTAGE_RSYNC_EXTRA_OPTS"))
        .map(String::as_str);
    let loaded = load_repos_conf(
        &effective_opts,
        &etc_portage,
        Path::new("/usr/share/portage/config/repos.conf"),
        &eprefix,
        &eroot,
        rsync_extra,
        true,
        &mut warnings,
    )?;
    Ok((loaded.main_repo, loaded.repos, warnings))
}
