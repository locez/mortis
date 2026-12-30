//! `repos.conf`, `<repo>/metadata/layout.conf`, `binrepos.conf`, and
//! `PORTAGE_BINHOST` loaders.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::StoreError;
use crate::digest::HashAlgo;
use crate::packages::is_valid_binrepo_filter_atom;

use super::parse::{merge_ini, parse_kv_file, read_lossy, split_quoted_tokens, walk_config_files};
use super::profile::stack_incremental;
use super::{BinrepoConfig, LoadOptions, RepoConfig, join_under, resolve_global_config};

pub(super) fn with_trailing_slash(p: &Path) -> String {
    let raw = p.to_string_lossy();
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return "/".to_owned();
    }
    let mut out = String::with_capacity(trimmed.len() + 1);
    let mut prev_slash = false;
    for ch in trimmed.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            out.push(ch);
            prev_slash = false;
        }
    }
    out.push('/');
    out
}

const MAX_INTERP_DEPTH: usize = 10;
const MAX_INTERP_OUTPUT_BYTES: usize = 64 * 1024;
const MAX_INTERP_EXPANSIONS: usize = 256;
const MAX_INTERP_LOOKUP_BYTES: usize = 256 * 1024;

struct InterpBudget {
    remaining_bytes: usize,
    remaining_expansions: usize,
    remaining_lookup_bytes: usize,
    max_key_len: usize,
}

fn push_bounded(out: &mut String, s: &str, remaining: &mut usize) {
    if *remaining == 0 || s.is_empty() {
        return;
    }
    if s.len() <= *remaining {
        out.push_str(s);
        *remaining -= s.len();
        return;
    }
    let mut take = 0;
    for ch in s.chars() {
        let len = ch.len_utf8();
        if take + len > *remaining {
            break;
        }
        take += len;
    }
    out.push_str(&s[..take]);
    *remaining = 0;
}

/// General Python `SafeConfigParser`-compatible INI interpolation supporting
/// arbitrary `%(key)s` references (section -> `[DEFAULT]` -> built-in
/// `ROOT`/`EROOT`/`PORTAGE_CONFIGROOT`/`EPREFIX`) and `%%` -> `%` unescaping,
/// guarded against cyclic keys, exponential DAG expansion, and quadratic
/// unclosed `%(` scanning.
pub(super) fn interp_ini_value(
    val: &str,
    section: &BTreeMap<String, String>,
    defaults: &BTreeMap<String, String>,
    root: &Path,
    eroot: &Path,
    eprefix: &str,
    config_root: &Path,
) -> String {
    if !val.contains('%') {
        return val.to_owned();
    }
    let root_s = with_trailing_slash(root);
    let eroot_s = with_trailing_slash(eroot);
    let cfg_s = with_trailing_slash(config_root);
    let max_key_len = section
        .keys()
        .chain(defaults.keys())
        .map(String::len)
        .max()
        .unwrap_or(0)
        .max("portage_configroot".len());
    let mut visiting = BTreeSet::new();
    let mut budget = InterpBudget {
        remaining_bytes: MAX_INTERP_OUTPUT_BYTES,
        remaining_expansions: MAX_INTERP_EXPANSIONS,
        remaining_lookup_bytes: MAX_INTERP_LOOKUP_BYTES,
        max_key_len,
    };
    let mut out = String::with_capacity(val.len().min(MAX_INTERP_OUTPUT_BYTES));
    interp_ini_inner(
        val,
        section,
        defaults,
        &root_s,
        &eroot_s,
        eprefix,
        &cfg_s,
        0,
        &mut visiting,
        &mut budget,
        &mut out,
    );
    out
}

#[allow(clippy::too_many_arguments)]
fn interp_ini_inner(
    val: &str,
    section: &BTreeMap<String, String>,
    defaults: &BTreeMap<String, String>,
    root_s: &str,
    eroot_s: &str,
    eprefix: &str,
    cfg_s: &str,
    depth: usize,
    visiting: &mut BTreeSet<String>,
    budget: &mut InterpBudget,
    out: &mut String,
) {
    let bytes = val.as_bytes();
    let mut i = 0;
    // Cache the byte index of the next `")s"` at or after `i + 2` so repeated
    // unclosed `%(` never rescans the remaining tail quadratically.
    let mut next_close: Option<Option<usize>> = None;

    while i < bytes.len() && budget.remaining_bytes > 0 {
        if bytes[i] == b'%' {
            if bytes.get(i + 1) == Some(&b'%') {
                push_bounded(out, "%", &mut budget.remaining_bytes);
                i += 2;
                continue;
            }
            if bytes.get(i + 1) == Some(&b'(') {
                let search_from = i + 2;
                let need_search = match next_close {
                    None => true,
                    Some(Some(pos)) => pos < search_from,
                    Some(None) => false,
                };
                if need_search {
                    next_close = Some(val[search_from..].find(")s").map(|rel| search_from + rel));
                }
                if let Some(Some(end_pos)) = next_close {
                    let key = &val[search_from..end_pos];
                    let after = end_pos + 2;
                    if key.len() <= budget.max_key_len && budget.remaining_lookup_bytes > 0 {
                        budget.remaining_lookup_bytes = budget
                            .remaining_lookup_bytes
                            .saturating_sub(key.len().max(1));
                        let key_lc = key.to_ascii_lowercase();
                        if let Some(raw_ref) =
                            section.get(&key_lc).or_else(|| defaults.get(&key_lc))
                        {
                            if depth < MAX_INTERP_DEPTH
                                && budget.remaining_expansions > 0
                                && visiting.insert(key_lc.clone())
                            {
                                budget.remaining_expansions -= 1;
                                interp_ini_inner(
                                    raw_ref,
                                    section,
                                    defaults,
                                    root_s,
                                    eroot_s,
                                    eprefix,
                                    cfg_s,
                                    depth + 1,
                                    visiting,
                                    budget,
                                    out,
                                );
                                visiting.remove(&key_lc);
                            } else {
                                push_bounded(out, &val[i..after], &mut budget.remaining_bytes);
                            }
                            i = after;
                            continue;
                        }
                        let builtin = match key {
                            "ROOT" => Some((root_s, true)),
                            "EROOT" => Some((eroot_s, true)),
                            "PORTAGE_CONFIGROOT" => Some((cfg_s, true)),
                            "EPREFIX" => Some((eprefix, false)),
                            _ => match key_lc.as_str() {
                                "root" => Some((root_s, true)),
                                "eroot" => Some((eroot_s, true)),
                                "portage_configroot" => Some((cfg_s, true)),
                                "eprefix" => Some((eprefix, false)),
                                _ => None,
                            },
                        };
                        if let Some((rep, has_trailing_slash)) = builtin {
                            push_bounded(out, rep, &mut budget.remaining_bytes);
                            // Preserve `%(EROOT)s/custom` without doubling `/`.
                            i = if has_trailing_slash && bytes.get(after) == Some(&b'/') {
                                after + 1
                            } else {
                                after
                            };
                            continue;
                        }
                    }
                }
            }
        }
        let ch = val[i..].chars().next().unwrap();
        let len = ch.len_utf8();
        push_bounded(out, &val[i..i + len], &mut budget.remaining_bytes);
        i += len;
    }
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
    if let Some(env_repos) = opts.env_overrides.get("PORTAGE_REPOSITORIES") {
        merge_ini(env_repos, &mut ini);
    } else {
        let mut user_ini = BTreeMap::new();
        for file in walk_config_files(&etc_portage.join("repos.conf"))? {
            merge_ini(&read_lossy(&file)?, &mut user_ini);
        }

        let user_main = user_ini
            .get("DEFAULT")
            .and_then(|d| d.get("main-repo"))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty());
        let user_defines_main = user_main.is_some_and(|main| {
            user_ini
                .get(main)
                .and_then(|m| m.get("location"))
                .is_some_and(|s| !s.trim().is_empty())
        });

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

    let mut defaults = ini.remove("DEFAULT").unwrap_or_default();
    if let Some(extra) = portage_rsync_extra_opts.filter(|s| !s.trim().is_empty()) {
        defaults
            .entry("sync-rsync-extra-opts".to_owned())
            .or_insert_with(|| extra.to_owned());
    }
    // Per Portage `repository/config.py:1177-1193`, leave `main_repo` empty
    // when `[DEFAULT] main-repo` is unset (no hardcoded `"gentoo"` fallback).
    let main_repo = defaults
        .get("main-repo")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_default();

    let overrides: BTreeMap<&str, &PathBuf> = opts
        .repo_overrides
        .iter()
        .map(|(k, v)| (k.as_str(), v))
        .collect();

    let mut direct_repos: Vec<(String, BuiltRepo)> = Vec::new();
    let mut aliased_repos: Vec<(String, BuiltRepo)> = Vec::new();
    for (section, map) in ini {
        if !is_valid_repo_name(&section) {
            warnings.push(format!(
                "section '{section}' in repos.conf is not a valid PMS repository name; skipping"
            ));
            continue;
        }
        let interp = |s: &str| {
            interp_ini_value(
                s,
                &map,
                &defaults,
                &opts.root,
                eroot,
                eprefix,
                &opts.config_root,
            )
        };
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
            if let Some(disk_name) = disk_name {
                if !is_valid_repo_name(&disk_name) {
                    if !include_missing {
                        warnings.push(format!(
                            "section '{section}' in repos.conf has invalid repository name '{disk_name}' set inside repository; skipping"
                        ));
                        continue;
                    }
                    // In sync mode (`load_sync_repos`, matching Portage `_sync_mode`),
                    // keep the section name so `mortis sync` can repair a corrupted
                    // on-disk `profiles/repo_name` or `layout.conf`.
                } else if disk_name != built.repo.name {
                    // Match Portage `portage/repository/config.py:1091, 1122-1135`:
                    // reject repos whose on-disk name differs from their
                    // `repos.conf` section unless the section is in `aliases`
                    // (except in sync mode, where we keep the section name so
                    // sync can converge a locally corrupted working tree).
                    if built.repo.aliases.iter().any(|a| a == &section) {
                        built.repo.name = disk_name;
                    } else if !include_missing {
                        warnings.push(format!(
                            "section '{section}' in repos.conf has name different from repository name '{disk_name}' set inside repository; skipping"
                        ));
                        continue;
                    }
                }
            }
        }
        if built.repo.name == section {
            direct_repos.push((section, built));
        } else {
            aliased_repos.push((section, built));
        }
    }

    // Match Portage `portage/repository/config.py:1137-1170`: register all
    // unaliased sections first, then aliased renames, and NEVER overwrite an
    // existing repository entry.
    let mut repos_by_name: BTreeMap<String, BuiltRepo> = BTreeMap::new();
    for (section, built) in direct_repos.into_iter().chain(aliased_repos) {
        if repos_by_name.contains_key(&built.repo.name) {
            warnings.push(format!(
                "repository name '{}', defined for section '{}', conflicts with existing repository; skipping",
                built.repo.name, section
            ));
            continue;
        }
        repos_by_name.insert(built.repo.name.clone(), built);
    }

    let empty_section = BTreeMap::new();
    let default_interp = |s: &str| {
        interp_ini_value(
            s,
            &empty_section,
            &defaults,
            &opts.root,
            eroot,
            eprefix,
            &opts.config_root,
        )
    };
    for (name, loc) in &opts.repo_overrides {
        if !repos_by_name.contains_key(name) {
            let built = build_repo_config(
                name,
                loc.clone(),
                &empty_section,
                &defaults,
                &default_interp,
                warnings,
            );
            repos_by_name.insert(name.clone(), built);
        }
    }

    // Register all canonical names before aliases so an alias can never shadow
    // an existing repository name (`portage/repository/config.py:1143-1166`).
    let mut alias_to_canon: BTreeMap<String, String> = BTreeMap::new();
    for canon in repos_by_name.keys() {
        alias_to_canon.insert(canon.clone(), canon.clone());
    }
    let canon_names: BTreeSet<String> = repos_by_name.keys().cloned().collect();
    for (canon, built) in &mut repos_by_name {
        built.repo.aliases.retain(|alias| {
            if !is_valid_repo_name(alias) {
                warnings.push(format!(
                    "repository '{canon}' declares invalid alias '{alias}'; ignoring"
                ));
                return false;
            }
            if alias == canon {
                return false;
            }
            if canon_names.contains(alias) {
                warnings.push(format!(
                    "repository alias '{alias}', defined for repository '{canon}', overrides existing repository; ignoring"
                ));
                return false;
            }
            if let Some(existing) = alias_to_canon.get(alias) {
                warnings.push(format!(
                    "repository alias '{alias}', defined for repository '{canon}', conflicts with repository '{existing}'; ignoring"
                ));
                return false;
            }
            alias_to_canon.insert(alias.clone(), canon.clone());
            true
        });
    }
    let main_repo = alias_to_canon.get(&main_repo).cloned().unwrap_or(main_repo);
    let has_main = !main_repo.is_empty() && repos_by_name.contains_key(&main_repo);
    let main_repo = if has_main { main_repo } else { String::new() };
    let mut explicit_rsync_opts = BTreeSet::new();
    let mut repos: Vec<RepoConfig> = repos_by_name
        .into_values()
        .map(|mut built| {
            if built.has_rsync_extra_opt {
                explicit_rsync_opts.insert(built.repo.name.clone());
            }
            // Assign default priority AFTER final `repo.name` resolution
            // (Portage `repository/config.py:1180-1193`).
            if built.explicit_priority.is_none() {
                built.repo.priority = if has_main && built.repo.name == main_repo {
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
    let layout = read_lossy(&location.join("metadata/layout.conf"))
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
        .or_else(|| defaults.get("auto-sync"))
        .is_none_or(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "yes" | "true"));
    let profile_formats: Vec<String> = layout
        .get("profile-formats")
        .map(|s| s.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();
    let repo_profiles_eapi = read_lossy(&location.join("profiles/eapi"))
        .ok()
        .and_then(|s| s.lines().next().map(|l| l.trim().to_owned()))
        .filter(|e| e.parse::<u32>().is_ok_and(|n| n >= 9));
    // Per Portage `repository/config.py:1691-1728`, `profile_eapi_when_unspecified`
    // in `layout.conf` is ONLY honored when `profile-formats` includes `profile-default-eapi`.
    let has_default_eapi_format = profile_formats.iter().any(|f| f == "profile-default-eapi");
    let layout_default_eapi = layout
        .get("profile_eapi_when_unspecified")
        .filter(|s| !s.is_empty())
        .and_then(|e| {
            if has_default_eapi_format {
                Some(e.clone())
            } else {
                warnings.push(format!(
                    "repository '{name}' sets profile_eapi_when_unspecified without 'profile-default-eapi' in profile-formats; ignoring"
                ));
                None
            }
        });
    let profile_eapi_when_unspecified = repo_profiles_eapi.or(layout_default_eapi);
    let eapis_banned = layout
        .get("eapis-banned")
        .map(|s| s.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();
    let sync_type = get_ini_opt(ini, defaults, "sync-type").map(str::to_owned);
    let sync_uri = get_ini_opt(ini, defaults, "sync-uri").map(interp);
    let clone_depth = get_ini_opt(ini, defaults, "clone-depth").and_then(|s| s.parse::<u32>().ok());
    let sync_depth = get_ini_opt(ini, defaults, "sync-depth").and_then(|s| s.parse::<u32>().ok());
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

    let parse_unique_tokens = |key: &str| -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        if let Some(raw) = get_ini_opt(ini, defaults, key) {
            for tok in interp(raw).split_whitespace() {
                if seen.insert(tok.to_owned()) {
                    out.push(tok.to_owned());
                }
            }
        }
        out
    };
    let mut usepkg_exclude = parse_unique_tokens("usepkg-exclude");
    let mut usepkg_include = parse_unique_tokens("usepkg-include");
    if !usepkg_exclude.is_empty() && !usepkg_include.is_empty() {
        let inc_set: BTreeSet<&str> = usepkg_include.iter().map(String::as_str).collect();
        let overlap: Vec<String> = usepkg_exclude
            .iter()
            .filter(|a| inc_set.contains(a.as_str()))
            .cloned()
            .collect();
        if !overlap.is_empty() {
            warnings.push(format!(
                "repository '{name}' has overlapping entries in usepkg-exclude and usepkg-include ({}); ignoring overlapping entries in both",
                overlap.join(" ")
            ));
            let ov_set: BTreeSet<&str> = overlap.iter().map(String::as_str).collect();
            usepkg_exclude.retain(|a| !ov_set.contains(a.as_str()));
            usepkg_include.retain(|a| !ov_set.contains(a.as_str()));
        }
    }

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
            usepkg_exclude,
            usepkg_include,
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

/// Validates a repository name against PMS §3.1.5 (`[A-Za-z0-9_][A-Za-z0-9_-]*`).
fn is_valid_repo_name(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn read_repo_name(location: &Path) -> Option<String> {
    read_lossy(&location.join("profiles/repo_name"))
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
    let opt_bool = |m: &BTreeMap<String, String>, key: &str| {
        m.get(key)
            .or_else(|| defaults.get(key))
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "true" | "yes"))
    };

    let mut repos = Vec::new();
    let mut seen_uris = BTreeSet::new();
    for (name, map) in ini {
        let interp = |v: &str| {
            interp_ini_value(
                v,
                &map,
                &defaults,
                &opts.root,
                eroot,
                eprefix,
                &opts.config_root,
            )
        };
        let Some(uri) = get_ini_opt(&map, &defaults, "sync-uri")
            .map(|s| interp(s).trim_end_matches('/').to_owned())
            .filter(|s| !s.is_empty())
        else {
            warnings.push(format!("binrepo '{name}' missing sync-uri"));
            continue;
        };
        seen_uris.insert(uri.clone());
        let priority = get_ini_opt(&map, &defaults, "priority")
            .and_then(|s| interp(s).trim().parse().ok())
            .unwrap_or(0);
        let location = get_ini_opt(&map, &defaults, "location")
            .map(interp)
            .filter(|s| !s.trim().is_empty())
            .map(PathBuf::from);
        let (getbinpkg_exclude, getbinpkg_include) =
            parse_binrepo_filter_lists(&name, &map, &defaults, &interp, warnings);
        repos.push(BinrepoConfig {
            name,
            sync_uri: uri,
            location,
            priority,
            verify_signature: opt_bool(&map, "verify-signature"),
            frozen: opt_bool(&map, "frozen").unwrap_or(false),
            getbinpkg_exclude,
            getbinpkg_include,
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
                getbinpkg_exclude: Vec::new(),
                getbinpkg_include: Vec::new(),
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

/// Parses, validates, deduplicates, and cancels exact overlaps between
/// `getbinpkg-exclude` and `getbinpkg-include` for one binrepo section
/// (matching Portage `portage/binrepo/config.py:42-77`).
fn parse_binrepo_filter_lists(
    name: &str,
    ini: &BTreeMap<String, String>,
    defaults: &BTreeMap<String, String>,
    interp: &impl Fn(&str) -> String,
    warnings: &mut Vec<String>,
) -> (Vec<String>, Vec<String>) {
    let mut parse_list = |key: &str| -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        let mut bad = Vec::new();
        if let Some(raw) = get_ini_opt(ini, defaults, key) {
            for tok in interp(raw).split_whitespace() {
                if !is_valid_binrepo_filter_atom(tok) {
                    bad.push(tok.to_owned());
                    continue;
                }
                if seen.insert(tok.to_owned()) {
                    out.push(tok.to_owned());
                }
            }
        }
        if !bad.is_empty() {
            warnings.push(format!(
                "binrepo '{name}' has invalid atoms in {key} ({}); ignoring invalid entries",
                bad.join(" ")
            ));
        }
        out
    };
    let mut exclude = parse_list("getbinpkg-exclude");
    let mut include = parse_list("getbinpkg-include");
    if !exclude.is_empty() && !include.is_empty() {
        let inc_set: BTreeSet<&str> = include.iter().map(String::as_str).collect();
        let overlap: Vec<String> = exclude
            .iter()
            .filter(|a| inc_set.contains(a.as_str()))
            .cloned()
            .collect();
        if !overlap.is_empty() {
            warnings.push(format!(
                "binrepo '{name}' has overlapping entries in getbinpkg-exclude and getbinpkg-include ({}); ignoring overlapping entries in both",
                overlap.join(" ")
            ));
            let ov_set: BTreeSet<&str> = overlap.iter().map(String::as_str).collect();
            exclude.retain(|a| !ov_set.contains(a.as_str()));
            include.retain(|a| !ov_set.contains(a.as_str()));
        }
    }
    (exclude, include)
}

#[cfg(test)]
#[path = "repos_tests.rs"]
mod tests;
