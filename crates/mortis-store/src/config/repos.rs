//! `repos.conf`, `<repo>/metadata/layout.conf`, `binrepos.conf`, and
//! `PORTAGE_BINHOST` loaders.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::StoreError;
use crate::digest::HashAlgo;

use super::parse::{merge_ini, parse_kv_file, read_lossy, split_quoted_tokens, walk_config_files};
use super::profile::stack_incremental;
use super::{BinrepoConfig, LoadOptions, RepoConfig, join_under, resolve_global_config};

fn with_trailing_slash(p: &Path) -> String {
    let s = p.to_string_lossy();
    if s.ends_with('/') {
        s.into_owned()
    } else {
        format!("{s}/")
    }
}

/// Shared `%(ROOT)s` / `%(EROOT)s` / `%(EPREFIX)s` / `%(PORTAGE_CONFIGROOT)s`
/// interpolation matching Portage `SafeConfigParser(defaults=...)` (where
/// `ROOT`, `EROOT`, and `PORTAGE_CONFIGROOT` carry a trailing `/` so both
/// `%(PORTAGE_CONFIGROOT)setc/...` and `%(EROOT)s/custom` resolve cleanly).
pub(super) fn interp_portage_vars(
    val: &str,
    root: &Path,
    eroot: &Path,
    eprefix: &str,
    config_root: &Path,
) -> String {
    if !val.contains("%(") {
        return val.to_owned();
    }
    let root_s = with_trailing_slash(root);
    let eroot_s = with_trailing_slash(eroot);
    let cfg_s = with_trailing_slash(config_root);
    val.replace("%(ROOT)s/", &root_s)
        .replace("%(ROOT)s", &root_s)
        .replace("%(EROOT)s/", &eroot_s)
        .replace("%(EROOT)s", &eroot_s)
        .replace("%(PORTAGE_CONFIGROOT)s/", &cfg_s)
        .replace("%(PORTAGE_CONFIGROOT)s", &cfg_s)
        .replace("%(EPREFIX)s", eprefix)
}

pub(super) struct LoadedRepos {
    pub(super) main_repo: String,
    pub(super) repos: Vec<RepoConfig>,
    pub(super) explicit_rsync_opts: BTreeSet<String>,
}

#[allow(clippy::too_many_arguments)]
pub(super) fn load_repos_conf(
    opts: &LoadOptions,
    etc_portage: &Path,
    host_fallback: &Path,
    eprefix: &str,
    eroot: &Path,
    portage_rsync_extra_opts: Option<&str>,
    include_missing: bool,
    warnings: &mut Vec<String>,
) -> Result<LoadedRepos, StoreError> {
    let mut ini = BTreeMap::new();
    if let Some(env_repos) = opts
        .env_overrides
        .get("PORTAGE_REPOSITORIES")
        .filter(|s| !s.trim().is_empty())
    {
        merge_ini(env_repos, &mut ini);
    } else {
        let mut user_ini = BTreeMap::new();
        for file in walk_config_files(&etc_portage.join("repos.conf"))? {
            merge_ini(&read_lossy(&file)?, &mut user_ini);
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

        let local_global = join_under(&opts.config_root, "usr/share/portage/config/repos.conf");
        let global = if local_global.exists() {
            Some(local_global)
        } else if !user_defines_main && host_fallback.exists() {
            Some(host_fallback.to_path_buf())
        } else {
            None
        };

        if let Some(path) = global {
            for file in walk_config_files(&path)? {
                merge_ini(&read_lossy(&file)?, &mut ini);
            }
        }
        for (section, map) in user_ini {
            ini.entry(section).or_default().extend(map);
        }
    }

    let interp = |s: &str| interp_portage_vars(s, &opts.root, eroot, eprefix, &opts.config_root);
    let mut defaults = ini.remove("DEFAULT").unwrap_or_default();
    if let Some(extra) = portage_rsync_extra_opts.filter(|s| !s.trim().is_empty()) {
        defaults
            .entry("sync-rsync-extra-opts".to_owned())
            .or_insert_with(|| extra.to_owned());
    }
    let main_repo = defaults
        .get("main-repo")
        .cloned()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "gentoo".to_owned());

    let overrides: BTreeMap<&str, &PathBuf> = opts
        .repo_overrides
        .iter()
        .map(|(k, v)| (k.as_str(), v))
        .collect();

    let mut repos_by_name: BTreeMap<String, BuiltRepo> = BTreeMap::new();
    for (section, map) in ini {
        let location = if let Some(ov) = overrides.get(section.as_str()) {
            (*ov).clone()
        } else if let Some(loc) = map.get("location").filter(|s| !s.trim().is_empty()) {
            PathBuf::from(interp(loc.trim()))
        } else {
            continue;
        };
        let mut built = build_repo_config(&section, location, &map, &defaults, &interp, warnings);
        if !built.repo.location.is_dir() {
            if !include_missing {
                warnings.push(format!(
                    "repository '{}' location does not exist: {}",
                    built.repo.name,
                    built.repo.location.display()
                ));
                continue;
            }
        } else if !overrides.contains_key(section.as_str()) {
            let disk_name = built
                .layout_repo_name
                .clone()
                .or_else(|| read_repo_name(&built.repo.location));
            if let Some(disk_name) = disk_name
                && disk_name != built.repo.name
            {
                built.repo.name = disk_name;
            }
        }
        repos_by_name.insert(built.repo.name.clone(), built);
    }

    for (name, loc) in &opts.repo_overrides {
        if !repos_by_name.contains_key(name) {
            let built = build_repo_config(
                name,
                loc.clone(),
                &BTreeMap::new(),
                &defaults,
                &interp,
                warnings,
            );
            repos_by_name.insert(name.clone(), built);
        }
    }

    let mut alias_to_canon: BTreeMap<String, String> = BTreeMap::new();
    for (canon, built) in &repos_by_name {
        alias_to_canon.insert(canon.clone(), canon.clone());
        for alias in &built.repo.aliases {
            alias_to_canon
                .entry(alias.clone())
                .or_insert_with(|| canon.clone());
        }
    }
    let main_repo = alias_to_canon.get(&main_repo).cloned().unwrap_or(main_repo);
    let has_main = repos_by_name.contains_key(&main_repo);
    let mut explicit_rsync_opts = BTreeSet::new();
    let mut repos: Vec<RepoConfig> = repos_by_name
        .into_values()
        .map(|mut built| {
            if built.has_rsync_extra_opt {
                explicit_rsync_opts.insert(built.repo.name.clone());
            }
            // Assign default priority AFTER final `repo.name` resolution
            // (Portage `repository/config.py:1180-1182`).
            if built.explicit_priority.is_none() {
                built.repo.priority = if built.repo.name == main_repo {
                    -1000
                } else {
                    0
                };
            }
            // Per Portage `repository/config.py:1239-1245`, unset `masters`
            // defaults to `[main_repo]` for non-main repos; explicit empty
            // `masters =` stays empty `[]`.
            if !built.masters_explicit && has_main && built.repo.name != main_repo {
                built.repo.masters = vec![main_repo.clone()];
            } else {
                built.repo.masters = built
                    .repo
                    .masters
                    .into_iter()
                    .map(|m| alias_to_canon.get(&m).cloned().unwrap_or(m))
                    .collect();
            }
            built.repo.eclass_overrides = built
                .repo
                .eclass_overrides
                .into_iter()
                .map(|r| alias_to_canon.get(&r).cloned().unwrap_or(r))
                .collect();
            built.repo
        })
        .collect();
    repos.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(LoadedRepos {
        main_repo,
        repos,
        explicit_rsync_opts,
    })
}

struct BuiltRepo {
    repo: RepoConfig,
    explicit_priority: Option<i32>,
    masters_explicit: bool,
    layout_repo_name: Option<String>,
    has_rsync_extra_opt: bool,
}

fn get_ini_opt<'a>(
    ini: &'a BTreeMap<String, String>,
    defaults: &'a BTreeMap<String, String>,
    key: &str,
) -> Option<&'a str> {
    if let Some(v) = ini.get(key) {
        let trimmed = v.trim();
        return (!trimmed.is_empty()).then_some(trimmed);
    }
    defaults
        .get(key)
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
}

fn parse_ini_bool(value: &str) -> Option<bool> {
    match value.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" | "1" => Some(true),
        "no" | "false" | "0" => Some(false),
        _ => None,
    }
}

fn parse_extra_opts(
    repo: &str,
    key: &str,
    raw: Option<&str>,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    let Some(raw) = raw else {
        return Vec::new();
    };
    match split_quoted_tokens(raw) {
        Ok(tokens) => tokens,
        Err(reason) => {
            warnings.push(format!(
                "repository '{repo}' has malformed quotes in {key} ({reason}); falling back to whitespace split"
            ));
            raw.split_whitespace().map(str::to_owned).collect()
        }
    }
}

fn build_repo_config(
    name: &str,
    location: PathBuf,
    ini: &BTreeMap<String, String>,
    defaults: &BTreeMap<String, String>,
    interp: &impl Fn(&str) -> String,
    warnings: &mut Vec<String>,
) -> BuiltRepo {
    let layout = fs::read_to_string(location.join("metadata/layout.conf"))
        .map(|s| parse_kv_file(&s))
        .unwrap_or_default();
    let explicit_priority = get_ini_opt(ini, defaults, "priority").and_then(|s| s.parse().ok());
    let priority = explicit_priority.unwrap_or(0);

    // Preserve explicit empty `masters =` (Some([])) vs unset (None -> defaults to [main_repo]).
    let raw_masters = ini
        .get("masters")
        .or_else(|| defaults.get("masters"))
        .or_else(|| layout.get("masters"));
    let masters_explicit = raw_masters.is_some();
    let masters = raw_masters
        .map(|s| s.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();

    let eclass_overrides = get_ini_opt(ini, defaults, "eclass-overrides")
        .map(|s| s.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();

    let mut alias_tokens: Vec<String> = Vec::new();
    if let Some(la) = layout.get("aliases") {
        alias_tokens.extend(la.split_whitespace().map(str::to_owned));
    }
    if let Some(ra) = get_ini_opt(ini, defaults, "aliases") {
        alias_tokens.extend(ra.split_whitespace().map(str::to_owned));
    }
    let aliases = if alias_tokens.is_empty() {
        Vec::new()
    } else {
        stack_incremental(&alias_tokens)
    };

    let layout_repo_name = layout
        .get("repo-name")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(str::to_owned);

    let cache_formats = layout
        .get("cache-formats")
        .map(|s| {
            s.split_whitespace()
                .map(|t| t.to_ascii_lowercase())
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let auto_sync = ini
        .get("auto-sync")
        .filter(|s| !s.trim().is_empty())
        .or_else(|| layout.get("auto-sync").filter(|s| !s.trim().is_empty()))
        .or_else(|| defaults.get("auto-sync").filter(|s| !s.trim().is_empty()))
        .is_none_or(|v| parse_ini_bool(v).unwrap_or(false));
    let profile_formats = layout
        .get("profile-formats")
        .map(|s| s.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();
    let repo_profiles_eapi = fs::read_to_string(location.join("profiles/eapi"))
        .ok()
        .and_then(|s| s.lines().next().map(|l| l.trim().to_owned()))
        .filter(|e| e.parse::<u32>().is_ok_and(|n| n >= 9));
    let profile_eapi_when_unspecified = repo_profiles_eapi.or_else(|| {
        layout
            .get("profile_eapi_when_unspecified")
            .filter(|s| !s.is_empty())
            .cloned()
    });
    let eapis_banned = layout
        .get("eapis-banned")
        .map(|s| s.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();
    let sync_type = get_ini_opt(ini, defaults, "sync-type").map(str::to_owned);
    let sync_uri = get_ini_opt(ini, defaults, "sync-uri").map(interp);
    let clone_depth = get_ini_opt(ini, defaults, "clone-depth").and_then(|s| s.parse::<u32>().ok());
    let sync_depth = get_ini_opt(ini, defaults, "sync-depth")
        .and_then(|s| s.parse::<u32>().ok())
        .or(clone_depth);
    let sync_git_verify_commit_signature =
        get_ini_opt(ini, defaults, "sync-git-verify-commit-signature").and_then(parse_ini_bool);
    let sync_openpgp_key_path = get_ini_opt(ini, defaults, "sync-openpgp-key-path")
        .map(interp)
        .map(PathBuf::from);
    let sync_rsync_verify_metamanifest =
        get_ini_opt(ini, defaults, "sync-rsync-verify-metamanifest").and_then(parse_ini_bool);
    let has_rsync_extra_opt =
        ini.contains_key("sync-rsync-extra-opts") || defaults.contains_key("sync-rsync-extra-opts");
    let rsync_extra_raw = get_ini_opt(ini, defaults, "sync-rsync-extra-opts").map(interp);
    let sync_rsync_extra_opts = parse_extra_opts(
        name,
        "sync-rsync-extra-opts",
        rsync_extra_raw.as_deref(),
        warnings,
    );
    let git_clone_extra_raw = get_ini_opt(ini, defaults, "sync-git-clone-extra-opts").map(interp);
    let sync_git_clone_extra_opts = parse_extra_opts(
        name,
        "sync-git-clone-extra-opts",
        git_clone_extra_raw.as_deref(),
        warnings,
    );
    let git_pull_extra_raw = get_ini_opt(ini, defaults, "sync-git-pull-extra-opts").map(interp);
    let sync_git_pull_extra_opts = parse_extra_opts(
        name,
        "sync-git-pull-extra-opts",
        git_pull_extra_raw.as_deref(),
        warnings,
    );
    let sync_user = get_ini_opt(ini, defaults, "sync-user").map(str::to_owned);
    let volatile = get_ini_opt(ini, defaults, "volatile").and_then(parse_ini_bool);
    let sync_hooks_only_on_change = get_ini_opt(ini, defaults, "sync-hooks-only-on-change")
        .and_then(parse_ini_bool)
        .unwrap_or(false);

    BuiltRepo {
        repo: RepoConfig {
            name: name.to_owned(),
            location,
            priority,
            masters,
            eclass_overrides,
            aliases,
            cache_formats,
            auto_sync,
            profile_formats,
            profile_eapi_when_unspecified,
            eapis_banned,
            sync_type,
            sync_uri,
            sync_depth,
            clone_depth,
            sync_git_verify_commit_signature,
            sync_openpgp_key_path,
            sync_rsync_verify_metamanifest,
            sync_rsync_extra_opts,
            sync_git_clone_extra_opts,
            sync_git_pull_extra_opts,
            sync_user,
            volatile,
            sync_hooks_only_on_change,
        },
        explicit_priority,
        masters_explicit,
        layout_repo_name,
        has_rsync_extra_opt,
    }
}

pub(super) fn apply_portage_rsync_extra_opts(
    repos: &mut [RepoConfig],
    explicit_rsync_opts: &BTreeSet<String>,
    raw_extra: Option<&str>,
    warnings: &mut Vec<String>,
) {
    let Some(raw) = raw_extra.map(str::trim).filter(|s| !s.is_empty()) else {
        return;
    };
    for repo in repos {
        if !explicit_rsync_opts.contains(&repo.name) && repo.sync_rsync_extra_opts.is_empty() {
            repo.sync_rsync_extra_opts =
                parse_extra_opts(&repo.name, "PORTAGE_RSYNC_EXTRA_OPTS", Some(raw), warnings);
        }
    }
}

fn read_repo_name(location: &Path) -> Option<String> {
    fs::read_to_string(location.join("profiles/repo_name"))
        .ok()
        .and_then(|s| s.lines().next().map(|l| l.trim().to_owned()))
        .filter(|s| !s.is_empty())
}

pub(super) fn load_binrepos_conf(
    opts: &LoadOptions,
    etc_portage: &Path,
    host_fallback: &Path,
    eprefix: &str,
    eroot: &Path,
    vars: &BTreeMap<String, String>,
    warnings: &mut Vec<String>,
) -> Result<Vec<BinrepoConfig>, StoreError> {
    let mut ini = BTreeMap::new();
    let global = resolve_global_config(
        &opts.config_root,
        "usr/share/portage/config/binrepos.conf",
        host_fallback,
    );
    for path in global
        .into_iter()
        .chain(std::iter::once(etc_portage.join("binrepos.conf")))
    {
        for file in walk_config_files(&path)? {
            merge_ini(&read_lossy(&file)?, &mut ini);
        }
    }
    let defaults = ini.remove("DEFAULT").unwrap_or_default();
    let interp = |v: &str| interp_portage_vars(v, &opts.root, eroot, eprefix, &opts.config_root);
    let opt_bool = |m: &BTreeMap<String, String>, key: &str| {
        m.get(key)
            .or_else(|| defaults.get(key))
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "true" | "yes"))
    };

    let mut repos = Vec::new();
    let mut seen_uris = BTreeSet::new();
    for (name, map) in ini {
        let Some(uri) = map
            .get("sync-uri")
            .filter(|s| !s.is_empty())
            .map(|s| interp(s).trim_end_matches('/').to_owned())
        else {
            warnings.push(format!("binrepo '{name}' missing sync-uri"));
            continue;
        };
        seen_uris.insert(uri.clone());
        let priority = map
            .get("priority")
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let location = map
            .get("location")
            .filter(|s| !s.is_empty())
            .map(|s| PathBuf::from(interp(s)));
        repos.push(BinrepoConfig {
            name,
            sync_uri: uri,
            location,
            priority,
            verify_signature: opt_bool(&map, "verify-signature"),
            frozen: opt_bool(&map, "frozen").unwrap_or(false),
        });
    }

    let portage_binhost = vars
        .get("PORTAGE_BINHOST")
        .map(String::as_str)
        .unwrap_or("");
    let mut implicit_prio = 0;
    for uri in portage_binhost.split_whitespace().rev() {
        let uri = uri.trim_end_matches('/').to_owned();
        if seen_uris.insert(uri.clone()) {
            implicit_prio += 1;
            repos.push(BinrepoConfig {
                name: HashAlgo::Md5.hex_digest(uri.as_bytes()),
                sync_uri: uri,
                location: None,
                priority: implicit_prio,
                // PORTAGE_BINHOST entries never inherit [DEFAULT] verify-signature.
                verify_signature: None,
                frozen: false,
            });
        }
    }
    if portage_binhost.trim().is_empty() {
        for repo in &mut repos {
            if repo.location.is_none() {
                repo.location = Some(join_under(
                    eroot,
                    &format!("var/cache/binhost/{}", repo.name),
                ));
            }
        }
    }
    repos.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok(repos)
}
