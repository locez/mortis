//! `repos.conf`, `<repo>/metadata/layout.conf`, `binrepos.conf`, and
//! `PORTAGE_BINHOST` loaders.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::StoreError;
use crate::digest::HashAlgo;

use super::parse::{merge_ini, parse_kv_file, read_lossy, walk_config_files};
use super::{BinrepoConfig, LoadOptions, RepoConfig, join_under, resolve_global_config};

pub(super) fn load_repos_conf(
    opts: &LoadOptions,
    etc_portage: &Path,
    host_fallback: &Path,
    warnings: &mut Vec<String>,
) -> Result<(String, Vec<RepoConfig>), StoreError> {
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

    let mut ini = BTreeMap::new();
    if let Some(path) = global {
        for file in walk_config_files(&path)? {
            merge_ini(&read_lossy(&file)?, &mut ini);
        }
    }
    for (section, map) in user_ini {
        ini.entry(section).or_default().extend(map);
    }
    let main_repo = ini
        .remove("DEFAULT")
        .and_then(|d| d.get("main-repo").cloned())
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
        let mut repo = build_repo_config(&section, location, &map, &main_repo);
        if !repo.location.is_dir() {
            warnings.push(format!(
                "repository '{}' location does not exist: {}",
                repo.name,
                repo.location.display()
            ));
            continue;
        }
        if let Some(layout_name) = read_repo_name(&repo.location)
            && layout_name != repo.name
            && !overrides.contains_key(section.as_str())
        {
            repo.name = layout_name;
        }
        repos_by_name.insert(repo.name.clone(), repo);
    }

    for (name, loc) in &opts.repo_overrides {
        if !repos_by_name.contains_key(name) {
            let repo = build_repo_config(name, loc.clone(), &BTreeMap::new(), &main_repo);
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

fn build_repo_config(
    name: &str,
    location: PathBuf,
    ini: &BTreeMap<String, String>,
    main_repo: &str,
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
        .or_else(|| layout.get("auto-sync"))
        .is_none_or(|v| matches!(v.to_ascii_lowercase().as_str(), "yes" | "true" | "1"));
    let profile_formats = layout
        .get("profile-formats")
        .map(|s| s.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();
    let profile_eapi_when_unspecified = layout
        .get("profile_eapi_when_unspecified")
        .filter(|s| !s.is_empty())
        .cloned();
    RepoConfig {
        name: name.to_owned(),
        location,
        priority,
        masters,
        auto_sync,
        profile_formats,
        profile_eapi_when_unspecified,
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
    let cfg_str = opts.config_root.to_string_lossy();
    let interp = |v: &str| {
        v.replace("%(ROOT)s", &root_str)
            .replace("%(EROOT)s", &root_str)
            .replace("%(EPREFIX)s", "")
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
                    &opts.root,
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
