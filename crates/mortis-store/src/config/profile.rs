//! Cascading `make.profile` DAG, repo-level `profiles/*` rules, incremental
//! variable merging, and Portage package sets (`@system`, `@profile`,
//! `@selected`, `@world`, `@preserved-rebuild`, `sets.conf`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::StoreError;

use super::parse::{
    ENV_BLACKLIST, grab_file, merge_ini, parse_preserved_libs_json, parse_shell_file, read_lossy,
    walk_config_files,
};
use super::repos::interp_portage_vars;
use super::{
    ConfiguredSet, DEFAULT_USE_ORDER, INCREMENTALS, LoadOptions, PackageSets, ProfileNode,
    RepoConfig, RepoProfileRules, join_under, resolve_global_config,
};

const HOST_SETS_DIR: &str = "/usr/share/portage/config/sets";
const DEFAULT_SET_CLASS: &str = "portage.sets.files.StaticFileSet";
const MAX_PROFILE_NODES: usize = 1024;

pub(super) fn load_profiles(
    opts: &LoadOptions,
    etc_portage: &Path,
    repos: &[RepoConfig],
    make_globals: &BTreeMap<String, String>,
    warnings: &mut Vec<String>,
) -> Result<Vec<ProfileNode>, StoreError> {
    let primary = etc_portage.join("make.profile");
    let legacy = join_under(&opts.config_root, "etc/make.profile");
    let start = if primary.is_dir() {
        Some(primary)
    } else if legacy.is_dir() {
        Some(legacy)
    } else {
        None
    };

    let mut nodes = Vec::new();
    let mut in_stack = BTreeSet::new();
    let mut expand_map = make_globals.clone();
    if let Some(dir) = start {
        visit_profile(
            &dir,
            repos,
            false,
            &mut in_stack,
            &mut expand_map,
            &mut nodes,
            warnings,
        )?;
    }

    let user_profile = etc_portage.join("profile");
    if user_profile.is_dir() {
        visit_profile(
            &user_profile,
            repos,
            true,
            &mut in_stack,
            &mut expand_map,
            &mut nodes,
            warnings,
        )?;
    }
    Ok(nodes)
}

fn visit_profile(
    dir: &Path,
    repos: &[RepoConfig],
    is_user_profile: bool,
    in_stack: &mut BTreeSet<PathBuf>,
    expand_map: &mut BTreeMap<String, String>,
    out: &mut Vec<ProfileNode>,
    warnings: &mut Vec<String>,
) -> Result<(), StoreError> {
    if out.len() >= MAX_PROFILE_NODES {
        warnings.push(format!(
            "profile node limit ({MAX_PROFILE_NODES}) reached at {}",
            dir.display()
        ));
        return Ok(());
    }
    let canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    // Per PMS §5.2.1 & Portage `LocationsManager._addProfile`, skip only active
    // ancestor cycles (`in_stack`); diamond parents MUST re-apply in DFS order.
    if !in_stack.insert(canon.clone()) {
        warnings.push(format!(
            "profile parent cycle ignored at {}",
            canon.display()
        ));
        return Ok(());
    }

    let owning_repo = (!is_user_profile)
        .then(|| find_owning_repo(&canon, repos))
        .flatten();
    let parent_file = canon.join("parent");
    if parent_file.is_file() {
        for raw in grab_file(&parent_file, false)? {
            let parent_path = resolve_parent_path(&canon, &raw, owning_repo, repos);
            match parent_path {
                Some(p) if p.is_dir() => {
                    visit_profile(&p, repos, false, in_stack, expand_map, out, warnings)?;
                }
                _ => {
                    in_stack.remove(&canon);
                    return Err(StoreError::Parse {
                        what: parent_file.display().to_string(),
                        line: None,
                        reason: format!("profile parent not found: {raw:?}"),
                    });
                }
            }
        }
    }

    in_stack.remove(&canon);
    out.push(read_profile_node(
        &canon,
        repos,
        is_user_profile,
        expand_map,
    )?);
    Ok(())
}

fn find_owning_repo<'a>(path: &Path, repos: &'a [RepoConfig]) -> Option<&'a RepoConfig> {
    repos
        .iter()
        .filter_map(|r| {
            let loc = fs::canonicalize(&r.location).unwrap_or_else(|_| r.location.clone());
            path.starts_with(&loc).then_some((loc.as_os_str().len(), r))
        })
        .max_by_key(|(len, _)| *len)
        .map(|(_, r)| r)
}

fn resolve_parent_path(
    current: &Path,
    raw: &str,
    owning_repo: Option<&RepoConfig>,
    repos: &[RepoConfig],
) -> Option<PathBuf> {
    if raw.starts_with('/') {
        return Some(PathBuf::from(raw));
    }
    if let Some((repo_name, rel)) = raw.split_once(':') {
        let repo = if repo_name.is_empty() {
            owning_repo?
        } else {
            repos
                .iter()
                .find(|r| r.name == repo_name || r.aliases.iter().any(|a| a == repo_name))?
        };
        return Some(repo.location.join("profiles").join(rel));
    }
    Some(current.join(raw))
}

fn read_profile_node(
    dir: &Path,
    repos: &[RepoConfig],
    is_user_profile: bool,
    expand_map: &mut BTreeMap<String, String>,
) -> Result<ProfileNode, StoreError> {
    let owning_repo = (!is_user_profile)
        .then(|| find_owning_repo(dir, repos))
        .flatten();
    let eapi_file = dir.join("eapi");
    let eapi = if eapi_file.is_file() {
        read_lossy(&eapi_file)?
            .lines()
            .next()
            .unwrap_or("0")
            .trim()
            .to_owned()
    } else if is_user_profile {
        "8".to_owned()
    } else {
        owning_repo
            .and_then(|r| r.profile_eapi_when_unspecified.clone())
            .unwrap_or_else(|| "0".to_owned())
    };

    // Match Portage config.py: pop USE before evaluating a profile's
    // `make.defaults` so a child profile's `USE="${USE} ..."` cannot pull in
    // parent USE tokens and override parent `package.use` rules, while STILL
    // preserving `${USE}` across files inside the same `make.defaults/` dir.
    expand_map.remove("USE");
    let mut make_defaults = BTreeMap::new();
    for file in walk_config_files(&dir.join("make.defaults"))? {
        let parsed = parse_shell_file(&file, expand_map)?;
        for (k, v) in parsed {
            expand_map.insert(k.clone(), v.clone());
            make_defaults.insert(k, v);
        }
    }
    expand_map.remove("USE");

    let eapi_num = eapi.parse::<u32>().ok();
    let allow_provided = is_user_profile || eapi_num.is_none_or(|n| n <= 6);
    let allow_stable_mask = is_user_profile || eapi_num.is_some_and(|n| n >= 5);
    let allow_use_stable = is_user_profile || eapi_num.is_some_and(|n| n >= 9);
    let allow_profile_unmask = is_user_profile
        || eapi_num.is_some_and(|n| n >= 7)
        || owning_repo.is_none_or(|r| {
            r.profile_formats.is_empty()
                || r.profile_formats
                    .iter()
                    .any(|f| matches!(f.as_str(), "portage-1" | "portage-2" | "portage-1-compat"))
        });
    let allow_profile_license = is_user_profile
        || owning_repo.is_some_and(|r| r.profile_formats.iter().any(|f| f == "profile-license"));

    Ok(ProfileNode {
        path: dir.to_path_buf(),
        eapi,
        repo: owning_repo.map(|r| r.name.clone()),
        make_defaults,
        packages: grab_file(&dir.join("packages"), true)?,
        package_provided: if allow_provided {
            grab_file(&dir.join("package.provided"), true)?
        } else {
            Vec::new()
        },
        package_mask: grab_file(&dir.join("package.mask"), true)?,
        package_unmask: if allow_profile_unmask {
            grab_file(&dir.join("package.unmask"), true)?
        } else {
            Vec::new()
        },
        package_use: parse_pair_rules(&dir.join("package.use"), true)?,
        use_stable: if allow_use_stable {
            grab_tokens(&dir.join("use.stable"), true)?
        } else {
            Vec::new()
        },
        package_use_stable: if allow_use_stable {
            parse_pair_rules(&dir.join("package.use.stable"), true)?
        } else {
            Vec::new()
        },
        package_use_mask: parse_pair_rules(&dir.join("package.use.mask"), true)?,
        package_use_force: parse_pair_rules(&dir.join("package.use.force"), true)?,
        package_use_stable_mask: if allow_stable_mask {
            parse_pair_rules(&dir.join("package.use.stable.mask"), true)?
        } else {
            Vec::new()
        },
        package_use_stable_force: if allow_stable_mask {
            parse_pair_rules(&dir.join("package.use.stable.force"), true)?
        } else {
            Vec::new()
        },
        package_keywords: parse_pair_rules(&dir.join("package.keywords"), true)?,
        package_accept_keywords: parse_pair_rules(&dir.join("package.accept_keywords"), true)?,
        package_license: if allow_profile_license {
            parse_pair_rules(&dir.join("package.license"), true)?
        } else {
            Vec::new()
        },
        use_mask: grab_tokens(&dir.join("use.mask"), true)?,
        use_force: grab_tokens(&dir.join("use.force"), true)?,
        use_stable_mask: if allow_stable_mask {
            grab_tokens(&dir.join("use.stable.mask"), true)?
        } else {
            Vec::new()
        },
        use_stable_force: if allow_stable_mask {
            grab_tokens(&dir.join("use.stable.force"), true)?
        } else {
            Vec::new()
        },
    })
}

pub(super) fn load_repo_profile_rules(
    repo: &RepoConfig,
    make_globals: &BTreeMap<String, String>,
    profile_only_vars: &BTreeSet<String>,
) -> Result<RepoProfileRules, StoreError> {
    let p = repo.location.join("profiles");
    if !p.is_dir() {
        return Ok(RepoProfileRules {
            repo: repo.name.clone(),
            ..Default::default()
        });
    }
    let repo_eapi = {
        let f = p.join("eapi");
        if f.is_file() {
            read_lossy(&f)?
                .lines()
                .next()
                .unwrap_or("0")
                .trim()
                .to_owned()
        } else {
            repo.profile_eapi_when_unspecified
                .clone()
                .unwrap_or_else(|| "0".to_owned())
        }
    };
    let eapi_num = repo_eapi.parse::<u32>().ok();
    let allow_stable_mask = eapi_num.is_some_and(|n| n >= 5);
    let allow_use_stable = eapi_num.is_some_and(|n| n >= 9);

    // Per Portage `config.py:806-822`, load `<repo>/profiles/make.defaults`
    // expanded against `make.globals`, stripping blacklisted/profile-only vars.
    let mut scope = make_globals.clone();
    let mut make_defaults = BTreeMap::new();
    for file in walk_config_files(&p.join("make.defaults"))? {
        let parsed = parse_shell_file(&file, &scope)?;
        for (k, v) in parsed {
            scope.insert(k.clone(), v.clone());
            if !profile_only_vars.contains(&k)
                && !ENV_BLACKLIST.contains(&k.as_str())
                && k != "CONFIG_PROTECT"
            {
                make_defaults.insert(k, v);
            }
        }
    }

    Ok(RepoProfileRules {
        repo: repo.name.clone(),
        make_defaults,
        package_mask: grab_file(&p.join("package.mask"), true)?,
        package_unmask: grab_file(&p.join("package.unmask"), true)?,
        use_mask: grab_tokens(&p.join("use.mask"), true)?,
        use_force: grab_tokens(&p.join("use.force"), true)?,
        use_stable_mask: if allow_stable_mask {
            grab_tokens(&p.join("use.stable.mask"), true)?
        } else {
            Vec::new()
        },
        use_stable_force: if allow_stable_mask {
            grab_tokens(&p.join("use.stable.force"), true)?
        } else {
            Vec::new()
        },
        package_use: parse_pair_rules(&p.join("package.use"), true)?,
        use_stable: if allow_use_stable {
            grab_tokens(&p.join("use.stable"), true)?
        } else {
            Vec::new()
        },
        package_use_stable: if allow_use_stable {
            parse_pair_rules(&p.join("package.use.stable"), true)?
        } else {
            Vec::new()
        },
        package_use_mask: parse_pair_rules(&p.join("package.use.mask"), true)?,
        package_use_force: parse_pair_rules(&p.join("package.use.force"), true)?,
        package_use_stable_mask: if allow_stable_mask {
            parse_pair_rules(&p.join("package.use.stable.mask"), true)?
        } else {
            Vec::new()
        },
        package_use_stable_force: if allow_stable_mask {
            parse_pair_rules(&p.join("package.use.stable.force"), true)?
        } else {
            Vec::new()
        },
    })
}

/// Computes effective `PROFILE_ONLY_VARIABLES` stacked from `make.globals`
/// and cascading profile `make.defaults` (`config.py:725-754`).
pub(super) fn collect_profile_only_vars(
    globals: &BTreeMap<String, String>,
    profiles: &[ProfileNode],
) -> BTreeSet<String> {
    let mut tokens = Vec::new();
    if let Some(v) = globals.get("PROFILE_ONLY_VARIABLES") {
        tokens.extend(v.split_whitespace().map(str::to_owned));
    }
    for node in profiles {
        if let Some(v) = node.make_defaults.get("PROFILE_ONLY_VARIABLES") {
            tokens.extend(v.split_whitespace().map(str::to_owned));
        }
    }
    stack_incremental(&tokens).into_iter().collect()
}

pub(super) fn merge_effective_vars(
    globals: &BTreeMap<String, String>,
    profiles: &[ProfileNode],
    make_conf: &BTreeMap<String, String>,
    env: &BTreeMap<String, String>,
) -> BTreeMap<String, String> {
    let mut vars = BTreeMap::new();
    let mut layers: Vec<&BTreeMap<String, String>> = Vec::with_capacity(profiles.len() + 3);
    layers.push(globals);
    for node in profiles {
        layers.push(&node.make_defaults);
    }
    layers.push(make_conf);
    layers.push(env);

    for layer in &layers {
        for (k, v) in *layer {
            vars.insert(k.clone(), v.clone());
        }
    }
    // Stack incrementals cleanly (except USE, handled via USE_ORDER in use_eval).
    for key in INCREMENTALS {
        if key == "USE" {
            continue;
        }
        let mut tokens: Vec<String> = Vec::new();
        for layer in &layers {
            if let Some(val) = layer.get(key) {
                tokens.extend(val.split_whitespace().map(str::to_owned));
            }
        }
        if key == "ACCEPT_LICENSE" {
            let stacked = prune_incremental_preserve_neg(&tokens);
            let value = if stacked.is_empty() {
                "* -@EULA".to_owned()
            } else {
                stacked.join(" ")
            };
            vars.insert(key.to_owned(), value);
        } else if !tokens.is_empty() {
            let stacked = stack_incremental(&tokens);
            vars.insert(key.to_owned(), stacked.join(" "));
        }
    }
    vars.entry("USE_ORDER".to_owned())
        .or_insert_with(|| DEFAULT_USE_ORDER.to_owned());
    vars
}

/// Applies Portage incremental `-*` / `-flag` / `flag` rules.
pub(crate) fn stack_incremental(tokens: &[String]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for tok in tokens {
        if tok == "-*" {
            set.clear();
        } else if let Some(neg) = tok.strip_prefix('-') {
            set.remove(neg);
        } else {
            set.insert(tok.trim_start_matches('+').to_owned());
        }
    }
    set.into_iter().collect()
}

/// Preserves `-token` entries after the last `-*` (needed for lazy
/// `ACCEPT_LICENSE`, where `*` matches everything except negated entries).
pub(crate) fn prune_incremental_preserve_neg(tokens: &[String]) -> Vec<String> {
    let start = tokens.iter().rposition(|t| t == "-*").unwrap_or(0);
    tokens[start..].to_vec()
}

pub(super) fn parse_pair_rules(
    path: &Path,
    recursive: bool,
) -> Result<Vec<(String, Vec<String>)>, StoreError> {
    let mut out = Vec::new();
    for line in grab_file(path, recursive)? {
        let mut parts = line.split_whitespace();
        if let Some(atom) = parts.next() {
            let vals: Vec<String> = parts.map(str::to_owned).collect();
            out.push((atom.to_owned(), vals));
        }
    }
    Ok(out)
}

fn grab_tokens(path: &Path, recursive: bool) -> Result<Vec<String>, StoreError> {
    Ok(grab_file(path, recursive)?
        .into_iter()
        .flat_map(|l| l.split_whitespace().map(str::to_owned).collect::<Vec<_>>())
        .collect())
}

pub(super) fn collect_package_provided(profiles: &[ProfileNode]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for node in profiles {
        for line in &node.package_provided {
            if let Some(neg) = line.strip_prefix('-') {
                set.remove(neg);
            } else {
                set.insert(line.clone());
            }
        }
    }
    set.into_iter().collect()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn load_sets(
    config_root: &Path,
    root: &Path,
    eprefix: &str,
    eroot: &Path,
    etc_portage: &Path,
    repos: &[RepoConfig],
    profiles: &[ProfileNode],
    warnings: &mut Vec<String>,
) -> Result<PackageSets, StoreError> {
    let mut system = Vec::new();
    let mut profile = Vec::new();
    for node in profiles {
        let repo_has_profile_set = node
            .repo
            .as_deref()
            .and_then(|name| repos.iter().find(|r| r.name == name))
            .is_some_and(|r| r.profile_formats.iter().any(|f| f == "profile-set"));
        let allow_profile_set =
            node.eapi.parse::<u32>().is_ok_and(|n| n >= 7) || repo_has_profile_set;
        for line in &node.packages {
            if let Some(atom) = line.strip_prefix("-*") {
                system.retain(|x| x != atom);
            } else if let Some(atom) = line.strip_prefix('*') {
                if !system.iter().any(|x| x == atom) {
                    system.push(atom.to_owned());
                }
            } else if allow_profile_set {
                if let Some(atom) = line.strip_prefix('-') {
                    profile.retain(|x| x != atom);
                } else if !profile.iter().any(|x| x == line) {
                    profile.push(line.clone());
                }
            }
        }
    }

    let mut custom = BTreeMap::new();
    for file in walk_config_files(&etc_portage.join("sets"))? {
        if let Some(name) = file.file_name().map(|n| n.to_string_lossy().into_owned()) {
            custom.insert(name, grab_file(&file, false)?);
        }
    }
    let mut sets_conf = BTreeMap::new();
    for file in walk_config_files(&etc_portage.join("sets.conf"))? {
        merge_ini(&read_lossy(&file)?, &mut sets_conf);
    }
    let configured_sets =
        load_configured_sets(config_root, repos, &sets_conf, Path::new(HOST_SETS_DIR))?;

    let var_portage = join_under(eroot, "var/lib/portage");
    let selected_packages = grab_optional_list(&var_portage.join("world"), warnings);
    let world_sets: Vec<String> = grab_optional_list(&var_portage.join("world_sets"), warnings)
        .into_iter()
        .map(|s| s.trim_start_matches('@').to_owned())
        .collect();
    let mut world_sets_atoms = Vec::new();
    let mut seen_sets = BTreeSet::new();
    for set_name in &world_sets {
        expand_world_set_atoms(
            set_name,
            &custom,
            &configured_sets,
            config_root,
            root,
            eprefix,
            eroot,
            repos,
            &mut seen_sets,
            &mut world_sets_atoms,
        );
    }
    let mut selected = selected_packages.clone();
    for atom in &world_sets_atoms {
        if !selected.contains(atom) {
            selected.push(atom.clone());
        }
    }

    let preserved_path = var_portage.join("preserved_libs_registry");
    let mut preserved_rebuild_error = None;
    let preserved_rebuild = match fs::read_to_string(&preserved_path) {
        Ok(text) => parse_preserved_libs_json(&text)?,
        Err(e) if e.kind() == ErrorKind::NotFound => Vec::new(),
        Err(e) if e.kind() == ErrorKind::PermissionDenied => {
            preserved_rebuild_error = Some(format!(
                "cannot read {}: {e} (run as root or join the 'portage' group to query @preserved-rebuild)",
                preserved_path.display()
            ));
            Vec::new()
        }
        Err(source) => {
            return Err(StoreError::Io {
                path: preserved_path,
                source,
            });
        }
    };

    Ok(PackageSets {
        system,
        profile,
        selected,
        selected_packages,
        world_sets,
        world_sets_atoms,
        preserved_rebuild,
        preserved_rebuild_error,
        custom,
        sets_conf,
        configured_sets,
    })
}

#[allow(clippy::too_many_arguments)]
fn expand_world_set_atoms(
    set_name: &str,
    custom: &BTreeMap<String, Vec<String>>,
    configured_sets: &BTreeMap<String, ConfiguredSet>,
    config_root: &Path,
    root: &Path,
    eprefix: &str,
    eroot: &Path,
    repos: &[RepoConfig],
    seen_sets: &mut BTreeSet<String>,
    out: &mut Vec<String>,
) {
    if !seen_sets.insert(set_name.to_owned()) {
        return;
    }
    let entries: Option<Vec<String>> = custom.get(set_name).cloned().or_else(|| {
        let cfg = configured_sets.get(set_name)?;
        if cfg.class != DEFAULT_SET_CLASS && !cfg.class.ends_with(".StaticFileSet") {
            return None;
        }
        let raw_filename = cfg.fields.get("filename")?.trim();
        if raw_filename.is_empty() {
            return None;
        }
        let mut resolved = interp_portage_vars(raw_filename, root, eroot, eprefix, config_root);
        resolved = substitute_repo_vars(&resolved, repos);
        grab_file(Path::new(&resolved), false).ok()
    });
    if let Some(entries) = entries {
        for raw in entries {
            if let Some(nested) = raw.strip_prefix('@') {
                expand_world_set_atoms(
                    nested,
                    custom,
                    configured_sets,
                    config_root,
                    root,
                    eprefix,
                    eroot,
                    repos,
                    seen_sets,
                    out,
                );
            } else if !out.contains(&raw) {
                out.push(raw);
            }
        }
    }
}

/// Replaces `${repository:<name>}` placeholders per Portage `StaticFileSet`.
fn substitute_repo_vars(raw: &str, repos: &[RepoConfig]) -> String {
    let mut out = raw.to_owned();
    while let Some(start) = out.find("${repository:") {
        let rest = &out[start + "${repository:".len()..];
        let Some(end_rel) = rest.find('}') else {
            break;
        };
        let repo_name = &rest[..end_rel];
        let Some(repo) = repos
            .iter()
            .find(|r| r.name == repo_name || r.aliases.iter().any(|a| a == repo_name))
        else {
            break;
        };
        let replacement = repo.location.to_string_lossy().into_owned();
        out.replace_range(
            start..start + "${repository:".len() + end_rel + 1,
            &replacement,
        );
    }
    out
}

/// Loads configured sets following Portage `load_default_config` order:
/// global `sets/*.conf` -> `<repo>/sets.conf` -> `/etc/portage/sets.conf`.
pub(super) fn load_configured_sets(
    config_root: &Path,
    repos: &[RepoConfig],
    user_sets_conf: &BTreeMap<String, BTreeMap<String, String>>,
    host_fallback: &Path,
) -> Result<BTreeMap<String, ConfiguredSet>, StoreError> {
    let mut merged = BTreeMap::new();
    if let Some(global_dir) =
        resolve_global_config(config_root, "usr/share/portage/config/sets", host_fallback)
    {
        for file in walk_config_files(&global_dir)? {
            merge_ini(&read_lossy(&file)?, &mut merged);
        }
    }
    for repo in repos {
        for file in walk_config_files(&repo.location.join("sets.conf"))? {
            merge_ini(&read_lossy(&file)?, &mut merged);
        }
    }
    for (section, fields) in user_sets_conf {
        merged
            .entry(section.clone())
            .or_default()
            .extend(fields.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
    Ok(finalize_configured_sets(merged))
}

fn finalize_configured_sets(
    merged: BTreeMap<String, BTreeMap<String, String>>,
) -> BTreeMap<String, ConfiguredSet> {
    let mut out = BTreeMap::new();
    for (section, mut fields) in merged {
        if section == "DEFAULT" {
            continue;
        }
        if fields.get("multiset").is_some_and(|v| is_ini_true(v)) {
            continue;
        }
        let set_name = fields
            .get("name")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or(section.as_str())
            .to_owned();
        let class = fields
            .remove("class")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_SET_CLASS.to_owned());
        out.insert(set_name, ConfiguredSet { class, fields });
    }
    out
}

fn is_ini_true(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "1" | "yes" | "on" | "true"
    )
}

/// Lightweight, zero-VDB discovery of available Portage package set names
/// (without leading `@`) mapped to a short human-readable description or
/// Portage class hint.
///
/// Designed for shell completions (`< 2 ms`): reads only global `sets/*.conf`,
/// `<config_root>/etc/portage/sets.conf`, and `<config_root>/etc/portage/sets/`
/// without loading profiles, repositories, or `/var/db/pkg`. Skips
/// `multiset = true` sections (such as `[usersets]`).
pub fn discover_set_names(config_root: &Path) -> BTreeMap<String, String> {
    discover_set_names_with_fallback(config_root, Path::new(HOST_SETS_DIR))
}

pub(super) fn discover_set_names_with_fallback(
    config_root: &Path,
    host_fallback: &Path,
) -> BTreeMap<String, String> {
    const CORE_BUILTINS: [&str; 8] = [
        "installed",
        "preserved-rebuild",
        "profile",
        "selected",
        "selected-packages",
        "selected-sets",
        "system",
        "world",
    ];

    let mut out: BTreeMap<String, String> = CORE_BUILTINS
        .into_iter()
        .map(|k| {
            (
                k.to_owned(),
                known_set_description(k).unwrap_or("").to_owned(),
            )
        })
        .collect();

    let etc_portage = join_under(config_root, "etc/portage");
    let mut merged = BTreeMap::new();
    if let Some(global_dir) =
        resolve_global_config(config_root, "usr/share/portage/config/sets", host_fallback)
        && let Ok(files) = walk_config_files(&global_dir)
    {
        for file in files {
            if let Ok(text) = read_lossy(&file) {
                merge_ini(&text, &mut merged);
            }
        }
    }
    if let Ok(files) = walk_config_files(&etc_portage.join("sets.conf")) {
        for file in files {
            if let Ok(text) = read_lossy(&file) {
                merge_ini(&text, &mut merged);
            }
        }
    }

    for (name, cfg) in finalize_configured_sets(merged) {
        let desc = known_set_description(&name)
            .map(str::to_owned)
            .unwrap_or_else(|| {
                if cfg.class == DEFAULT_SET_CLASS {
                    "Custom Portage set".to_owned()
                } else {
                    cfg.class
                }
            });
        out.insert(name, desc);
    }

    if let Ok(files) = walk_config_files(&etc_portage.join("sets")) {
        for file in files {
            if let Some(name) = file.file_name().and_then(|n| n.to_str())
                && !name.is_empty()
            {
                out.entry(name.to_owned())
                    .or_insert_with(|| "Custom Portage set".to_owned());
            }
        }
    }

    out
}

fn known_set_description(name: &str) -> Option<&'static str> {
    Some(match name {
        "world" => "Selected packages + system + profile",
        "system" => "Base system packages",
        "profile" => "Profile system/default packages",
        "selected" => "User-selected packages (/var/lib/portage/world)",
        "selected-packages" => "User-selected package atoms",
        "selected-sets" => "User-selected package sets",
        "installed" => "All installed packages",
        "preserved-rebuild" => "Packages linking preserved libraries",
        "live-rebuild" => "Installed live ebuilds (PROPERTIES=live)",
        "deprecated-live-rebuild" => "Installed ebuilds inheriting live eclasses",
        "module-rebuild" => "Packages owning kernel modules (/lib/modules)",
        "x11-module-rebuild" => "X11 driver/module packages",
        "golang-rebuild" => "Installed packages built with Go",
        "rust-rebuild" => "Installed packages built with Rust",
        "rebuilt-binaries" => "Installed packages with newer matching binpkgs",
        "changed-subslot" => "Installed packages with changed subslots",
        "changed-deps" => "Installed packages with changed dependencies",
        "downgrade" => "Installed packages newer than visible ebuilds",
        "unavailable" => "Installed packages with no visible ebuild",
        "security" => "Packages affected by unapplied GLSAs",
        "smart-live-rebuild" => "Live ebuilds with upstream VCS changes",
        _ => return None,
    })
}

fn grab_optional_list(path: &Path, warnings: &mut Vec<String>) -> Vec<String> {
    match grab_file(path, false) {
        Ok(lines) => lines,
        Err(StoreError::Io { source, .. }) if source.kind() == ErrorKind::PermissionDenied => {
            warnings.push(format!("cannot read {}: {source}", path.display()));
            Vec::new()
        }
        Err(e) => {
            warnings.push(format!("ignoring {}: {e}", path.display()));
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::ErrorKind;
    use std::os::unix::fs::PermissionsExt;

    use super::super::tests::TempRoot;
    use super::super::{LoadOptions, PortageConfig};

    #[test]
    fn preserved_libs_registry_permission_denied_is_deferred() {
        let tmp = TempRoot::new("preserved-perm");
        tmp.write("usr/share/portage/config/repos.conf", "");
        tmp.write(
            "var/lib/portage/preserved_libs_registry",
            r#"{"dev-libs/foo:0": ["dev-libs/foo-1.0", "42", ["/usr/lib64/libfoo.so.1"]]}"#,
        );
        let registry = tmp.0.join("var/lib/portage/preserved_libs_registry");
        fs::set_permissions(&registry, fs::Permissions::from_mode(0o000)).unwrap();

        // Skip when the current process bypasses mode 000 (e.g., running as root).
        let is_denied = matches!(
            fs::read_to_string(&registry),
            Err(ref e) if e.kind() == ErrorKind::PermissionDenied
        );
        if !is_denied {
            let _ = fs::set_permissions(&registry, fs::Permissions::from_mode(0o644));
            return;
        }

        let loaded = PortageConfig::load(&LoadOptions {
            config_root: tmp.0.clone(),
            root: tmp.0.clone(),
            ..Default::default()
        });
        let _ = fs::set_permissions(&registry, fs::Permissions::from_mode(0o644));

        let cfg = loaded.unwrap();
        assert!(
            cfg.warnings.is_empty(),
            "unexpected eager warnings: {:?}",
            cfg.warnings
        );
        assert!(cfg.sets.preserved_rebuild.is_empty());
        let err = cfg
            .sets
            .preserved_rebuild_error
            .as_deref()
            .expect("preserved_rebuild_error should be recorded");
        assert!(err.contains(&registry.display().to_string()), "{err}");
        assert!(err.contains("'portage' group"), "{err}");
        assert!(err.contains("@preserved-rebuild"), "{err}");
    }

    #[test]
    fn preserved_libs_registry_missing_leaves_error_none() {
        let tmp = TempRoot::new("preserved-missing");
        tmp.write("usr/share/portage/config/repos.conf", "");
        let cfg = PortageConfig::load(&LoadOptions {
            config_root: tmp.0.clone(),
            root: tmp.0.clone(),
            ..Default::default()
        })
        .unwrap();
        assert!(cfg.warnings.is_empty());
        assert!(cfg.sets.preserved_rebuild.is_empty());
        assert!(cfg.sets.preserved_rebuild_error.is_none());
    }
}
