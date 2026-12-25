//! Cascading `make.profile` DAG, repo-level `profiles/*` rules, incremental
//! variable merging, and Portage package sets (`@system`, `@profile`,
//! `@selected`, `@world`, `@preserved-rebuild`, `sets.conf`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::StoreError;

use super::parse::{
    grab_file, merge_ini, parse_preserved_libs_json, parse_shell_file, read_lossy,
    walk_config_files,
};
use super::{
    DEFAULT_USE_ORDER, INCREMENTALS, LoadOptions, PackageSets, ProfileNode, RepoConfig,
    RepoProfileRules, join_under,
};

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
    let mut visited = BTreeSet::new();
    let mut in_stack = BTreeSet::new();
    let mut expand_map = make_globals.clone();
    if let Some(dir) = start {
        visit_profile(
            &dir,
            repos,
            &mut visited,
            &mut in_stack,
            &mut expand_map,
            &mut nodes,
            warnings,
        )?;
    }

    let user_profile = etc_portage.join("profile");
    if user_profile.is_dir() {
        nodes.push(read_profile_node(
            &user_profile,
            repos,
            true,
            &mut expand_map,
        )?);
    }
    Ok(nodes)
}

fn visit_profile(
    dir: &Path,
    repos: &[RepoConfig],
    visited: &mut BTreeSet<PathBuf>,
    in_stack: &mut BTreeSet<PathBuf>,
    expand_map: &mut BTreeMap<String, String>,
    out: &mut Vec<ProfileNode>,
    warnings: &mut Vec<String>,
) -> Result<(), StoreError> {
    let canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    if !in_stack.insert(canon.clone()) {
        warnings.push(format!(
            "profile parent cycle ignored at {}",
            canon.display()
        ));
        return Ok(());
    }
    if visited.contains(&canon) {
        in_stack.remove(&canon);
        return Ok(());
    }

    let owning_repo = find_owning_repo(&canon, repos);
    let parent_file = canon.join("parent");
    if parent_file.is_file() {
        for raw in grab_file(&parent_file, false)? {
            let parent_path = resolve_parent_path(&canon, &raw, owning_repo, repos);
            match parent_path {
                Some(p) if p.is_dir() => {
                    visit_profile(&p, repos, visited, in_stack, expand_map, out, warnings)?;
                }
                _ => {
                    return Err(StoreError::Parse {
                        what: parent_file.display().to_string(),
                        line: None,
                        reason: format!("profile parent not found: {raw:?}"),
                    });
                }
            }
        }
    }

    visited.insert(canon.clone());
    in_stack.remove(&canon);
    out.push(read_profile_node(&canon, repos, false, expand_map)?);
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
            repos.iter().find(|r| r.name == repo_name)?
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

    // Match Portage config.py: pop USE before evaluating make.defaults so
    // `USE="${USE} ..."` cannot override parent package.use rules.
    expand_map.remove("USE");
    let mut make_defaults = BTreeMap::new();
    for file in walk_config_files(&dir.join("make.defaults"))? {
        let parsed = parse_shell_file(&file, expand_map)?;
        for (k, v) in parsed {
            if k != "USE" {
                expand_map.insert(k.clone(), v.clone());
            }
            make_defaults.insert(k, v);
        }
    }

    Ok(ProfileNode {
        path: dir.to_path_buf(),
        eapi,
        repo: owning_repo.map(|r| r.name.clone()),
        make_defaults,
        packages: grab_file(&dir.join("packages"), true)?,
        package_provided: grab_file(&dir.join("package.provided"), true)?,
        package_mask: grab_file(&dir.join("package.mask"), true)?,
        package_use: parse_pair_rules(&dir.join("package.use"), true)?,
        package_use_mask: parse_pair_rules(&dir.join("package.use.mask"), true)?,
        package_use_force: parse_pair_rules(&dir.join("package.use.force"), true)?,
        package_use_stable_mask: parse_pair_rules(&dir.join("package.use.stable.mask"), true)?,
        package_use_stable_force: parse_pair_rules(&dir.join("package.use.stable.force"), true)?,
        package_accept_keywords: {
            let mut kws = parse_pair_rules(&dir.join("package.keywords"), true)?;
            kws.extend(parse_pair_rules(
                &dir.join("package.accept_keywords"),
                true,
            )?);
            kws
        },
        use_mask: grab_tokens(&dir.join("use.mask"), true)?,
        use_force: grab_tokens(&dir.join("use.force"), true)?,
        use_stable_mask: grab_tokens(&dir.join("use.stable.mask"), true)?,
        use_stable_force: grab_tokens(&dir.join("use.stable.force"), true)?,
    })
}

pub(super) fn load_repo_profile_rules(repo: &RepoConfig) -> Result<RepoProfileRules, StoreError> {
    let p = repo.location.join("profiles");
    if !p.is_dir() {
        return Ok(RepoProfileRules {
            repo: repo.name.clone(),
            ..Default::default()
        });
    }
    Ok(RepoProfileRules {
        repo: repo.name.clone(),
        package_mask: grab_file(&p.join("package.mask"), true)?,
        package_unmask: grab_file(&p.join("package.unmask"), true)?,
        use_mask: grab_tokens(&p.join("use.mask"), true)?,
        use_force: grab_tokens(&p.join("use.force"), true)?,
        use_stable_mask: grab_tokens(&p.join("use.stable.mask"), true)?,
        use_stable_force: grab_tokens(&p.join("use.stable.force"), true)?,
        package_use: parse_pair_rules(&p.join("package.use"), true)?,
        package_use_mask: parse_pair_rules(&p.join("package.use.mask"), true)?,
        package_use_force: parse_pair_rules(&p.join("package.use.force"), true)?,
        package_use_stable_mask: parse_pair_rules(&p.join("package.use.stable.mask"), true)?,
        package_use_stable_force: parse_pair_rules(&p.join("package.use.stable.force"), true)?,
    })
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

pub(super) fn load_sets(
    root: &Path,
    etc_portage: &Path,
    profiles: &[ProfileNode],
    warnings: &mut Vec<String>,
) -> Result<PackageSets, StoreError> {
    let mut system = Vec::new();
    let mut profile = Vec::new();
    for node in profiles {
        let allow_profile_set = node.eapi.parse::<u32>().is_ok_and(|n| n >= 7);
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

    let var_portage = join_under(root, "var/lib/portage");
    let mut selected = grab_optional_list(&var_portage.join("world"), warnings);
    let world_sets: Vec<String> = grab_optional_list(&var_portage.join("world_sets"), warnings)
        .into_iter()
        .map(|s| s.trim_start_matches('@').to_owned())
        .collect();
    for set_name in &world_sets {
        if let Some(atoms) = custom.get(set_name) {
            for atom in atoms {
                if !selected.contains(atom) {
                    selected.push(atom.clone());
                }
            }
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
        world_sets,
        preserved_rebuild,
        preserved_rebuild_error,
        custom,
        sets_conf,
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
