//! `repos.conf`, `<repo>/metadata/layout.conf`, `binrepos.conf`, and
//! `PORTAGE_BINHOST` loaders.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::StoreError;
use crate::digest::HashAlgo;

use super::parse::{merge_ini, parse_kv_file, read_lossy, split_quoted_tokens, walk_config_files};
use super::{BinrepoConfig, LoadOptions, RepoConfig, join_under, resolve_global_config};

pub(super) fn load_repos_conf(
    opts: &LoadOptions,
    etc_portage: &Path,
    host_fallback: &Path,
    include_missing: bool,
    warnings: &mut Vec<String>,
) -> Result<(String, Vec<RepoConfig>), StoreError> {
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
    let defaults = ini.remove("DEFAULT").unwrap_or_default();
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

    let mut repos_by_name: BTreeMap<String, RepoConfig> = BTreeMap::new();
    for (section, map) in ini {
        let location = if let Some(ov) = overrides.get(section.as_str()) {
            (*ov).clone()
        } else if let Some(loc) = map.get("location").filter(|s| !s.is_empty()) {
            PathBuf::from(loc)
        } else {
            continue;
        };
        let mut repo = build_repo_config(&section, location, &map, &defaults, &main_repo, warnings);
        if !repo.location.is_dir() {
            if !include_missing {
                warnings.push(format!(
                    "repository '{}' location does not exist: {}",
                    repo.name,
                    repo.location.display()
                ));
                continue;
            }
        } else if let Some(layout_name) = read_repo_name(&repo.location)
            && layout_name != repo.name
            && !overrides.contains_key(section.as_str())
        {
            repo.name = layout_name;
        }
        repos_by_name.insert(repo.name.clone(), repo);
    }

    for (name, loc) in &opts.repo_overrides {
        if !repos_by_name.contains_key(name) {
            let repo = build_repo_config(
                name,
                loc.clone(),
                &BTreeMap::new(),
                &defaults,
                &main_repo,
                warnings,
            );
            repos_by_name.insert(name.clone(), repo);
        }
    }

    let mut repos: Vec<RepoConfig> = repos_by_name.into_values().collect();
    repos.sort_by(|a, b| {
        a.priority
            .cmp(&b.priority)
            .then_with(|| a.name.cmp(&b.name))
    });
    Ok((main_repo, repos))
}

fn get_ini_opt<'a>(
    ini: &'a BTreeMap<String, String>,
    defaults: &'a BTreeMap<String, String>,
    key: &str,
) -> Option<&'a str> {
    ini.get(key)
        .or_else(|| defaults.get(key))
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
    main_repo: &str,
    warnings: &mut Vec<String>,
) -> RepoConfig {
    let layout = fs::read_to_string(location.join("metadata/layout.conf"))
        .map(|s| parse_kv_file(&s))
        .unwrap_or_default();
    let default_prio = if name == main_repo { -1000 } else { 0 };
    let priority = ini
        .get("priority")
        .and_then(|s| s.parse().ok())
        .unwrap_or(default_prio);
    let masters = ini
        .get("masters")
        .or_else(|| layout.get("masters"))
        .map(|s| s.split_whitespace().map(str::to_owned).collect())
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
    let sync_uri = get_ini_opt(ini, defaults, "sync-uri").map(str::to_owned);
    let clone_depth = get_ini_opt(ini, defaults, "clone-depth").and_then(|s| s.parse::<u32>().ok());
    let sync_depth = get_ini_opt(ini, defaults, "sync-depth")
        .and_then(|s| s.parse::<u32>().ok())
        .or(clone_depth);
    let sync_git_verify_commit_signature =
        get_ini_opt(ini, defaults, "sync-git-verify-commit-signature").and_then(parse_ini_bool);
    let sync_openpgp_key_path =
        get_ini_opt(ini, defaults, "sync-openpgp-key-path").map(PathBuf::from);
    let sync_rsync_verify_metamanifest =
        get_ini_opt(ini, defaults, "sync-rsync-verify-metamanifest").and_then(parse_ini_bool);
    let sync_rsync_extra_opts = parse_extra_opts(
        name,
        "sync-rsync-extra-opts",
        get_ini_opt(ini, defaults, "sync-rsync-extra-opts"),
        warnings,
    );
    let sync_git_clone_extra_opts = parse_extra_opts(
        name,
        "sync-git-clone-extra-opts",
        get_ini_opt(ini, defaults, "sync-git-clone-extra-opts"),
        warnings,
    );
    let sync_git_pull_extra_opts = parse_extra_opts(
        name,
        "sync-git-pull-extra-opts",
        get_ini_opt(ini, defaults, "sync-git-pull-extra-opts"),
        warnings,
    );
    let sync_user = get_ini_opt(ini, defaults, "sync-user").map(str::to_owned);
    let volatile = get_ini_opt(ini, defaults, "volatile").and_then(parse_ini_bool);

    RepoConfig {
        name: name.to_owned(),
        location,
        priority,
        masters,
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
    let root_str = opts.root.to_string_lossy();
    let eroot_str = eroot.to_string_lossy();
    let cfg_str = opts.config_root.to_string_lossy();
    let interp = |v: &str| {
        v.replace("%(ROOT)s", &root_str)
            .replace("%(EROOT)s", &eroot_str)
            .replace("%(EPREFIX)s", eprefix)
            .replace("%(PORTAGE_CONFIGROOT)s", &cfg_str)
    };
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
