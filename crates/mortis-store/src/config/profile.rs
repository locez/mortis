//! Cascading `make.profile` DAG, repo-level `profiles/*` rules, and
//! incremental variable merging.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use mortis_pms::{Blocker, PackagePattern, PatternOptions, SlotDep, valid_use_flag};

use crate::StoreError;

use super::parse::{ENV_BLACKLIST, grab_file, read_lossy, walk_config_files};
use super::shell::parse_shell_file;
use super::{
    DEFAULT_USE_ORDER, INCREMENTALS, LoadOptions, ProfileNode, RepoConfig, RepoProfileRules,
    join_under,
};

const MAX_PROFILE_NODES: usize = 1024;
const MAX_PROFILE_DEPTH: usize = 128;

pub(super) fn load_profiles(
    opts: &LoadOptions,
    etc_portage: &Path,
    repos: &[RepoConfig],
    expand_map: &mut BTreeMap<String, String>,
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

    let canon_repos: Vec<(PathBuf, &RepoConfig)> = repos
        .iter()
        .map(|r| {
            let loc = fs::canonicalize(&r.location).unwrap_or_else(|_| r.location.clone());
            (loc, r)
        })
        .collect();

    let mut nodes = Vec::new();
    let mut in_stack = BTreeSet::new();
    if let Some(dir) = start {
        visit_profile(
            &dir,
            repos,
            &canon_repos,
            false,
            &mut in_stack,
            expand_map,
            &mut nodes,
            warnings,
        )?;
    }

    // Per Portage `LocationsManager.py:169-190`: load `/etc/portage/profile`
    // ONLY when `make.profile` loaded at least one profile, and NEVER recurse
    // `/etc/portage/profile/parent`.
    let user_profile = etc_portage.join("profile");
    if !nodes.is_empty() && user_profile.is_dir() {
        let canon = fs::canonicalize(&user_profile).unwrap_or(user_profile);
        nodes.push(read_profile_node(&canon, None, true, expand_map, warnings)?);
    }
    Ok(nodes)
}

fn is_supported_profile_eapi(eapi: &str) -> bool {
    matches!(
        eapi,
        "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9"
    )
}

fn repo_has_portage1_dirs(repo: &RepoConfig) -> bool {
    repo.profile_formats.is_empty()
        || repo
            .profile_formats
            .iter()
            .any(|f| matches!(f.as_str(), "portage-1" | "portage-2" | "portage-1-compat"))
}

#[allow(clippy::too_many_arguments)]
fn visit_profile<'a>(
    root_dir: &Path,
    repos: &'a [RepoConfig],
    canon_repos: &[(PathBuf, &'a RepoConfig)],
    root_is_user_profile: bool,
    in_stack: &mut BTreeSet<PathBuf>,
    expand_map: &mut BTreeMap<String, String>,
    out: &mut Vec<ProfileNode>,
    warnings: &mut Vec<String>,
) -> Result<(), StoreError> {
    enum Frame<'a> {
        Enter(PathBuf, bool),
        Exit(PathBuf, Option<&'a RepoConfig>, bool),
    }

    let mut stack = vec![Frame::Enter(root_dir.to_path_buf(), root_is_user_profile)];
    while let Some(frame) = stack.pop() {
        match frame {
            Frame::Exit(canon, owning_repo, is_user_profile) => {
                in_stack.remove(&canon);
                if out.len() >= MAX_PROFILE_NODES {
                    warnings.push(format!(
                        "profile node limit ({MAX_PROFILE_NODES}) reached at {}",
                        canon.display()
                    ));
                    continue;
                }
                out.push(read_profile_node(
                    &canon,
                    owning_repo,
                    is_user_profile,
                    expand_map,
                    warnings,
                )?);
            }
            Frame::Enter(dir, is_user_profile) => {
                if out.len() >= MAX_PROFILE_NODES {
                    warnings.push(format!(
                        "profile node limit ({MAX_PROFILE_NODES}) reached at {}",
                        dir.display()
                    ));
                    continue;
                }
                if in_stack.len() >= MAX_PROFILE_DEPTH {
                    warnings.push(format!(
                        "profile parent depth limit ({MAX_PROFILE_DEPTH}) reached at {}",
                        dir.display()
                    ));
                    continue;
                }
                let canon = fs::canonicalize(&dir).unwrap_or(dir);
                // Per PMS §5.2.1 & Portage `LocationsManager._addProfile`, skip
                // only active ancestor cycles (`in_stack`); diamond parents MUST
                // re-apply in DFS order.
                if !in_stack.insert(canon.clone()) {
                    warnings.push(format!(
                        "profile parent cycle ignored at {}",
                        canon.display()
                    ));
                    continue;
                }

                let owning_repo = (!is_user_profile)
                    .then(|| find_owning_repo(&canon, canon_repos))
                    .flatten();
                // Per Portage `repository/config.py:1660-1665` &
                // `LocationsManager.py:47, 207, 259-261`: when a profile lies
                // inside a known repo, omitting `profile-formats` defaults to
                // `portage-1` / `portage-1-compat`, so `repo:path` parent
                // syntax requires explicit `portage-2`.
                let allow_parent_colon = is_user_profile
                    || owning_repo
                        .is_none_or(|r| r.profile_formats.iter().any(|f| f == "portage-2"));
                let parent_file = canon.join("parent");
                let mut resolved_parents = Vec::new();
                if parent_file.is_file() {
                    let parents = grab_file(&parent_file, false)?;
                    if parents.is_empty() {
                        in_stack.clear();
                        return Err(StoreError::Parse {
                            what: parent_file.display().to_string(),
                            line: None,
                            reason: "profile parent file is empty".to_owned(),
                        });
                    }
                    for raw in parents {
                        let parent_path = resolve_parent_path(
                            &canon,
                            &raw,
                            owning_repo,
                            repos,
                            allow_parent_colon,
                        );
                        match parent_path {
                            Some(p) if p.is_dir() => resolved_parents.push(p),
                            _ => {
                                in_stack.clear();
                                return Err(StoreError::Parse {
                                    what: parent_file.display().to_string(),
                                    line: None,
                                    reason: format!("profile parent not found: {raw:?}"),
                                });
                            }
                        }
                    }
                }

                stack.push(Frame::Exit(canon, owning_repo, is_user_profile));
                for p in resolved_parents.into_iter().rev() {
                    stack.push(Frame::Enter(p, false));
                }
            }
        }
    }
    Ok(())
}

fn find_owning_repo<'a>(
    path: &Path,
    canon_repos: &[(PathBuf, &'a RepoConfig)],
) -> Option<&'a RepoConfig> {
    canon_repos
        .iter()
        .filter_map(|(loc, r)| path.starts_with(loc).then_some((loc.as_os_str().len(), *r)))
        .max_by_key(|(len, _)| *len)
        .map(|(_, r)| r)
}

fn resolve_parent_path(
    current: &Path,
    raw: &str,
    owning_repo: Option<&RepoConfig>,
    repos: &[RepoConfig],
    allow_parent_colon: bool,
) -> Option<PathBuf> {
    if raw.starts_with('/') {
        return Some(PathBuf::from(raw));
    }
    if allow_parent_colon && let Some((repo_name, rel)) = raw.split_once(':') {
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
    owning_repo: Option<&RepoConfig>,
    is_user_profile: bool,
    expand_map: &mut BTreeMap<String, String>,
    warnings: &mut Vec<String>,
) -> Result<ProfileNode, StoreError> {
    let eapi_file = dir.join("eapi");
    let has_eapi_file = eapi_file.is_file();
    // Per Portage `LocationsManager.py:178-188` & `util/__init__.py:456-493`:
    // `/etc/portage/profile` leaves `eapi = None` when no explicit `eapi` file
    // exists, and warns + falls back to `None` when `/etc/portage/profile/eapi`
    // is empty, multi-line, or unsupported (never aborting config load).
    let (eapi, eapi_num) = if has_eapi_file && is_user_profile {
        let raw_text = read_lossy(&eapi_file)?;
        let lines: Vec<&str> = raw_text.lines().collect();
        if lines.len() != 1 {
            warnings.push(format!(
                "{}: invalid 'eapi' file (doesn't contain exactly one line); ignoring",
                eapi_file.display()
            ));
            (String::new(), None)
        } else {
            let raw = lines[0].trim().to_owned();
            if !is_supported_profile_eapi(&raw) {
                warnings.push(format!(
                    "{}: unsupported profile EAPI {raw:?}; ignoring",
                    eapi_file.display()
                ));
                (String::new(), None)
            } else {
                let num = raw.parse::<u32>().ok();
                (raw, num)
            }
        }
    } else if has_eapi_file {
        let raw = read_lossy(&eapi_file)?
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_owned();
        if !is_supported_profile_eapi(&raw) {
            return Err(StoreError::Parse {
                what: eapi_file.display().to_string(),
                line: Some(1),
                reason: format!("unsupported profile EAPI {raw:?}"),
            });
        }
        let num = raw.parse::<u32>().ok();
        (raw, num)
    } else if is_user_profile {
        (String::new(), None)
    } else {
        let raw = owning_repo
            .and_then(|r| r.profile_eapi_when_unspecified.clone())
            .unwrap_or_else(|| "0".to_owned());
        if !is_supported_profile_eapi(&raw) {
            return Err(StoreError::Parse {
                what: dir.display().to_string(),
                line: None,
                reason: format!("unsupported profile EAPI {raw:?}"),
            });
        }
        let num = raw.parse::<u32>().ok();
        (raw, num)
    };

    // Per Portage `LocationsManager.py:182`, `/etc/portage/profile` always has
    // `profile_formats = ("profile-bashrcs", "profile-set")` (never `profile-license`).
    let profile_formats = if is_user_profile {
        vec!["profile-bashrcs".to_owned(), "profile-set".to_owned()]
    } else {
        owning_repo
            .map(|r| r.profile_formats.clone())
            .unwrap_or_default()
    };
    let extended_syntax = is_user_profile && eapi_num.is_none();
    let allow_repo_deps =
        eapi_num.is_none() || profile_formats.iter().any(|f| f == "profile-repo-deps");
    let allow_build_id = is_user_profile || profile_formats.iter().any(|f| f == "build-id");

    let portage1_dirs = is_user_profile
        || eapi_num.is_some_and(|n| n >= 7)
        || owning_repo.is_none_or(repo_has_portage1_dirs);

    // Match Portage `config.py:683-715`: pop `USE` BEFORE each profile's
    // `make.defaults` (leaving the final profile's `USE` in `expand_map` for
    // `make.conf` unless a later profile like `/etc/portage/profile` pops it).
    expand_map.remove("USE");
    let mut make_defaults = BTreeMap::new();
    let md_path = dir.join("make.defaults");
    let md_files = if portage1_dirs {
        walk_config_files(&md_path)?
    } else if md_path.is_file() {
        vec![md_path]
    } else {
        Vec::new()
    };
    let mut total_bytes = 0usize;
    for file in md_files {
        let parsed = parse_shell_file(&file, expand_map, &mut total_bytes)?;
        for (k, v) in parsed {
            expand_map.insert(k.clone(), v.clone());
            make_defaults.insert(k, v);
        }
    }

    let allow_provided = eapi_num.is_none_or(|n| n <= 6);
    let allow_stable_mask = eapi_num.is_none_or(|n| n >= 5);
    let allow_use_stable = eapi_num.is_none_or(|n| n >= 9);
    let allow_profile_license =
        !is_user_profile && profile_formats.iter().any(|f| f == "profile-license");
    let mask_opts = PatternOptions {
        allow_wildcard: false,
        allow_repo: allow_repo_deps,
        allow_use: true,
        allow_build_id,
        allow_versioned_wildcard: false,
    };

    let eapi_opt = (!eapi.is_empty()).then_some(eapi.as_str());
    let packages = grab_profile_packages(&dir.join("packages"), mask_opts, eapi_opt, warnings)?;
    let package_mask = grab_mask_atoms(
        &dir.join("package.mask"),
        portage1_dirs,
        mask_opts,
        eapi_opt,
        warnings,
    )?;
    let package_unmask = if portage1_dirs {
        grab_mask_atoms(
            &dir.join("package.unmask"),
            portage1_dirs,
            mask_opts,
            eapi_opt,
            warnings,
        )?
    } else {
        Vec::new()
    };

    Ok(ProfileNode {
        path: dir.to_path_buf(),
        eapi,
        repo: owning_repo.map(|r| r.name.clone()),
        profile_formats,
        allow_repo_deps,
        allow_build_id,
        is_user_profile,
        user_config: extended_syntax,
        make_defaults,
        packages,
        package_provided: if allow_provided {
            grab_file(&dir.join("package.provided"), portage1_dirs)?
        } else {
            Vec::new()
        },
        package_mask,
        package_unmask,
        package_use: parse_pair_rules(&dir.join("package.use"), portage1_dirs)?,
        use_stable: if allow_use_stable {
            grab_single_use_flags(&dir.join("use.stable"), portage1_dirs, warnings)?
        } else {
            Vec::new()
        },
        package_use_stable: if allow_use_stable {
            parse_pair_rules(&dir.join("package.use.stable"), portage1_dirs)?
        } else {
            Vec::new()
        },
        package_use_mask: parse_pair_rules(&dir.join("package.use.mask"), portage1_dirs)?,
        package_use_force: parse_pair_rules(&dir.join("package.use.force"), portage1_dirs)?,
        package_use_stable_mask: if allow_stable_mask {
            parse_pair_rules(&dir.join("package.use.stable.mask"), portage1_dirs)?
        } else {
            Vec::new()
        },
        package_use_stable_force: if allow_stable_mask {
            parse_pair_rules(&dir.join("package.use.stable.force"), portage1_dirs)?
        } else {
            Vec::new()
        },
        package_keywords: parse_pair_rules(&dir.join("package.keywords"), portage1_dirs)?,
        package_accept_keywords: parse_pair_rules(
            &dir.join("package.accept_keywords"),
            portage1_dirs,
        )?,
        package_license: if allow_profile_license {
            parse_pair_rules(&dir.join("package.license"), portage1_dirs)?
        } else {
            Vec::new()
        },
        use_mask: grab_single_use_flags(&dir.join("use.mask"), portage1_dirs, warnings)?,
        use_force: grab_single_use_flags(&dir.join("use.force"), portage1_dirs, warnings)?,
        use_stable_mask: if allow_stable_mask {
            grab_single_use_flags(&dir.join("use.stable.mask"), portage1_dirs, warnings)?
        } else {
            Vec::new()
        },
        use_stable_force: if allow_stable_mask {
            grab_single_use_flags(&dir.join("use.stable.force"), portage1_dirs, warnings)?
        } else {
            Vec::new()
        },
    })
}

pub(super) fn load_repo_profile_rules(
    repo: &RepoConfig,
    base_expand_map: &BTreeMap<String, String>,
    profile_only_vars: &BTreeSet<String>,
    warnings: &mut Vec<String>,
) -> Result<RepoProfileRules, StoreError> {
    let p = repo.location.join("profiles");
    if !p.is_dir() {
        return Ok(RepoProfileRules {
            repo: repo.name.clone(),
            ..Default::default()
        });
    }
    let eapi_file = p.join("eapi");
    let has_eapi_file = eapi_file.is_file();
    let repo_eapi = if has_eapi_file {
        read_lossy(&eapi_file)?
            .lines()
            .next()
            .unwrap_or("")
            .trim()
            .to_owned()
    } else {
        repo.profile_eapi_when_unspecified
            .clone()
            .unwrap_or_else(|| "0".to_owned())
    };
    if !is_supported_profile_eapi(&repo_eapi) {
        return Err(StoreError::Parse {
            what: eapi_file.display().to_string(),
            line: has_eapi_file.then_some(1),
            reason: format!("unsupported repository profile EAPI {repo_eapi:?}"),
        });
    }
    let eapi_num = repo_eapi.parse::<u32>().ok();
    let allow_stable_mask = eapi_num.is_some_and(|n| n >= 5);
    let allow_use_stable = eapi_num.is_some_and(|n| n >= 9);
    let portage1_dirs = eapi_num.is_some_and(|n| n >= 7) || repo_has_portage1_dirs(repo);

    // Per Portage `config.py:806-822`, load `<repo>/profiles/make.defaults`
    // expanded against built-ins + `make.globals`, stripping blacklisted/profile-only vars.
    let mut scope = base_expand_map.clone();
    let mut make_defaults = BTreeMap::new();
    let md_path = p.join("make.defaults");
    let md_files = if portage1_dirs {
        walk_config_files(&md_path)?
    } else if md_path.is_file() {
        vec![md_path]
    } else {
        Vec::new()
    };
    let mut total_bytes = 0usize;
    for file in md_files {
        let parsed = parse_shell_file(&file, &scope, &mut total_bytes)?;
        for (k, v) in parsed {
            scope.insert(k.clone(), v.clone());
            if k != "EPREFIX"
                && !profile_only_vars.contains(&k)
                && !ENV_BLACKLIST.contains(&k.as_str())
                && k != "CONFIG_PROTECT"
            {
                make_defaults.insert(k, v);
            }
        }
    }

    let allow_repo_deps = repo
        .profile_formats
        .iter()
        .any(|f| f == "profile-repo-deps");
    let allow_build_id = repo.profile_formats.iter().any(|f| f == "build-id");
    let mask_opts = PatternOptions {
        allow_wildcard: false,
        allow_repo: allow_repo_deps,
        allow_use: true,
        allow_build_id,
        allow_versioned_wildcard: false,
    };

    let repo_eapi_opt = Some(repo_eapi.as_str());
    let package_mask = grab_mask_atoms(
        &p.join("package.mask"),
        portage1_dirs,
        mask_opts,
        repo_eapi_opt,
        warnings,
    )?;
    let package_unmask = if portage1_dirs {
        grab_mask_atoms(
            &p.join("package.unmask"),
            portage1_dirs,
            mask_opts,
            repo_eapi_opt,
            warnings,
        )?
    } else {
        Vec::new()
    };

    Ok(RepoProfileRules {
        repo: repo.name.clone(),
        eapi: repo_eapi,
        allow_repo_deps,
        allow_build_id,
        make_defaults,
        package_mask,
        package_unmask,
        use_mask: grab_single_use_flags(&p.join("use.mask"), portage1_dirs, warnings)?,
        use_force: grab_single_use_flags(&p.join("use.force"), portage1_dirs, warnings)?,
        use_stable_mask: if allow_stable_mask {
            grab_single_use_flags(&p.join("use.stable.mask"), portage1_dirs, warnings)?
        } else {
            Vec::new()
        },
        use_stable_force: if allow_stable_mask {
            grab_single_use_flags(&p.join("use.stable.force"), portage1_dirs, warnings)?
        } else {
            Vec::new()
        },
        package_use: parse_pair_rules(&p.join("package.use"), portage1_dirs)?,
        use_stable: if allow_use_stable {
            grab_single_use_flags(&p.join("use.stable"), portage1_dirs, warnings)?
        } else {
            Vec::new()
        },
        package_use_stable: if allow_use_stable {
            parse_pair_rules(&p.join("package.use.stable"), portage1_dirs)?
        } else {
            Vec::new()
        },
        package_use_mask: parse_pair_rules(&p.join("package.use.mask"), portage1_dirs)?,
        package_use_force: parse_pair_rules(&p.join("package.use.force"), portage1_dirs)?,
        package_use_stable_mask: if allow_stable_mask {
            parse_pair_rules(&p.join("package.use.stable.mask"), portage1_dirs)?
        } else {
            Vec::new()
        },
        package_use_stable_force: if allow_stable_mask {
            parse_pair_rules(&p.join("package.use.stable.force"), portage1_dirs)?
        } else {
            Vec::new()
        },
    })
}

/// Portage standard `PROFILE_ONLY_VARIABLES` baseline (`profiles/base/make.defaults`
/// & `profiles/arch/base/make.defaults`), protecting fixture profiles from ambient
/// host `ARCH`/`ELIBC`/`KERNEL` overrides even when `make.globals` is absent/minimal.
const DEFAULT_PROFILE_ONLY_VARIABLES: [&str; 9] = [
    "ARCH",
    "ELIBC",
    "IUSE_IMPLICIT",
    "KERNEL",
    "USE_EXPAND_IMPLICIT",
    "USE_EXPAND_UNPREFIXED",
    "USE_EXPAND_VALUES_ARCH",
    "USE_EXPAND_VALUES_ELIBC",
    "USE_EXPAND_VALUES_KERNEL",
];

/// Computes effective `PROFILE_ONLY_VARIABLES` stacked from the Portage baseline,
/// `make.globals`, and cascading profile `make.defaults` (`config.py:725-754`).
pub(super) fn collect_profile_only_vars(
    globals: &BTreeMap<String, String>,
    profiles: &[ProfileNode],
) -> BTreeSet<String> {
    let mut tokens: Vec<String> = DEFAULT_PROFILE_ONLY_VARIABLES
        .iter()
        .map(|&s| s.to_owned())
        .collect();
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
            if k == "EPREFIX" {
                continue;
            }
            vars.insert(k.clone(), v.clone());
        }
    }
    // Stack lazy-negation ACCEPT_* variables preserving `-token` after last `-*`.
    for (key, default_val) in [
        ("ACCEPT_LICENSE", "* -@EULA"),
        ("ACCEPT_PROPERTIES", "*"),
        ("ACCEPT_RESTRICT", "*"),
    ] {
        let mut tokens: Vec<String> = Vec::new();
        for layer in &layers {
            if let Some(val) = layer.get(key) {
                tokens.extend(val.split_whitespace().map(str::to_owned));
            }
        }
        let stacked = prune_incremental_preserve_neg(&tokens);
        let value = if stacked.is_empty() {
            default_val.to_owned()
        } else {
            stacked.join(" ")
        };
        vars.insert(key.to_owned(), value);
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
        if !tokens.is_empty() {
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

/// Validates whether a parsed [`PackagePattern`] uses only atom syntax
/// permitted by `eapi` (Portage `Atom(..., eapi=eapi)` / `verify_eapi=True`,
/// `portage/eapi.py:258-296`).
///
/// When `eapi` is `None` or empty (e.g. `/etc/portage/profile` without an
/// explicit `eapi` file, or user `/etc/portage/package.*`), all syntax is
/// permitted.
pub fn pattern_allowed_in_profile_eapi(pat: &PackagePattern, eapi: Option<&str>) -> bool {
    let Some(eapi_str) = eapi.filter(|s| !s.is_empty()) else {
        return true;
    };
    let Some(n) = eapi_str
        .split('-')
        .next()
        .and_then(|s| s.parse::<u32>().ok())
    else {
        return true;
    };
    let slot = match pat {
        PackagePattern::Exact(atom) => atom.slot.as_ref(),
        PackagePattern::Wildcard { slot, .. } => slot.as_ref(),
    };
    if let Some(slot_dep) = slot {
        if n < 1 {
            return false;
        }
        if !matches!(slot_dep, SlotDep::Exact(_, None)) && n < 5 {
            return false;
        }
    }
    if let PackagePattern::Exact(atom) = pat {
        if !atom.use_deps.is_empty() {
            if n < 2 {
                return false;
            }
            if atom.use_deps.iter().any(|u| u.default.is_some()) && n < 4 {
                return false;
            }
        }
        if matches!(atom.blocker, Blocker::Hard) && n < 2 {
            return false;
        }
    }
    true
}

/// Reads `<profile>/packages` enforcing `verify_eapi=True` and preserving bare
/// `"-*"` incremental reset markers (Portage `util/__init__.py:582-622`).
fn grab_profile_packages(
    path: &Path,
    opts: PatternOptions,
    eapi: Option<&str>,
    warnings: &mut Vec<String>,
) -> Result<Vec<String>, StoreError> {
    let mut out = Vec::new();
    for line in grab_file(path, false)? {
        if line == "-*" {
            out.push(line);
            continue;
        }
        let stripped = line.strip_prefix('-').unwrap_or(line.as_str());
        let atom_part = stripped.strip_prefix('*').unwrap_or(stripped);
        match PackagePattern::parse_with_options(atom_part, opts) {
            Ok(pat) if pattern_allowed_in_profile_eapi(&pat, eapi) => out.push(line),
            _ => warnings.push(format!(
                "{}: ignoring invalid or EAPI-unsupported packages atom {line:?}",
                path.display()
            )),
        }
    }
    Ok(out)
}

/// Reads a `package.mask` or `package.unmask` file/dir validating every atom
/// against `opts` and optional profile `eapi` (after stripping at most one
/// leading `-`), rejecting `-*` and invalid/EAPI-unsupported atoms with
/// non-fatal warnings (Portage `util/__init__.py:576-620`).
pub(super) fn grab_mask_atoms(
    path: &Path,
    recursive: bool,
    opts: PatternOptions,
    eapi: Option<&str>,
    warnings: &mut Vec<String>,
) -> Result<Vec<String>, StoreError> {
    let mut out = Vec::new();
    for line in grab_file(path, recursive)? {
        let atom_part = line.strip_prefix('-').unwrap_or(line.as_str());
        match PackagePattern::parse_with_options(atom_part, opts) {
            Ok(pat) if pattern_allowed_in_profile_eapi(&pat, eapi) => out.push(line),
            _ => warnings.push(format!(
                "{}: ignoring invalid atom {line:?}",
                path.display()
            )),
        }
    }
    Ok(out)
}

/// Parses `use.{mask,force,stable.*}` strictly one flag per line (matching
/// Portage `UseManager._parse_file_to_tuple`), validating every flag (after
/// stripping at most one leading `-`) against `_get_useflag_re`
/// (`^[A-Za-z0-9][A-Za-z0-9+_@-]*$`) and rejecting multi-token lines, `-*`,
/// `-foo_*`, and `+flag` with non-fatal warnings.
fn grab_single_use_flags(
    path: &Path,
    recursive: bool,
    warnings: &mut Vec<String>,
) -> Result<Vec<String>, StoreError> {
    let mut out = Vec::new();
    for line in grab_file(path, recursive)? {
        let mut parts = line.split_whitespace();
        let Some(flag) = parts.next() else {
            continue;
        };
        if parts.next().is_some() {
            warnings.push(format!(
                "{}: ignoring multi-token line {line:?} (expected one USE flag per line)",
                path.display()
            ));
            continue;
        }
        let bare = flag.strip_prefix('-').unwrap_or(flag);
        if !valid_use_flag(bare) {
            warnings.push(format!(
                "{}: ignoring invalid USE flag {flag:?} in single-flag USE file",
                path.display()
            ));
            continue;
        }
        out.push(flag.to_owned());
    }
    Ok(out)
}

pub(super) fn collect_package_provided(profiles: &[ProfileNode]) -> Vec<String> {
    let mut set = BTreeSet::new();
    for node in profiles {
        for line in &node.package_provided {
            if line == "-*" {
                set.clear();
            } else if let Some(neg) = line.strip_prefix('-') {
                set.remove(neg);
            } else {
                set.insert(line.clone());
            }
        }
    }
    set.into_iter().collect()
}
