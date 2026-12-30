//! Compilation of Portage repository, profile, and user rule tables for
//! [`super::UseEvaluator`], enforcing per-file Portage atom syntax, USE flag
//! validation, mask stacking, keyword atom merging, and license overwrite rules.

use std::collections::HashMap;

use mortis_pms::{PackagePattern, PatternOptions, valid_use_flag};

use crate::config::{PortageConfig, ProfileNode, RepoProfileRules};

use super::ProfileDefaults;
use super::rules::{
    RepoUseTables, RuleTable, UseModifiers, append_repo_if_missing, expand_colon_syntax,
    insert_atom_rules_with_options, insert_pair_rules_with_options, stack_atom_lists,
};

pub(super) fn repo_format_flags(config: &PortageConfig, rr: &RepoProfileRules) -> (bool, bool) {
    let repo_cfg = config.repo(&rr.repo);
    let allow_repo = rr.allow_repo_deps
        || repo_cfg.is_some_and(|r| r.profile_formats.iter().any(|f| f == "profile-repo-deps"));
    let allow_build_id = rr.allow_build_id
        || repo_cfg.is_some_and(|r| r.profile_formats.iter().any(|f| f == "build-id"));
    (allow_repo, allow_build_id)
}

pub(super) fn profile_format_flags(config: &PortageConfig, node: &ProfileNode) -> (bool, bool) {
    let repo_cfg = node.repo.as_deref().and_then(|n| config.repo(n));
    let allow_repo = node.allow_repo_deps
        || node.user_config
        || node
            .profile_formats
            .iter()
            .any(|f| f == "profile-repo-deps")
        || repo_cfg.is_some_and(|r| r.profile_formats.iter().any(|f| f == "profile-repo-deps"));
    let allow_build_id = node.allow_build_id
        || node.user_config
        || node.profile_formats.iter().any(|f| f == "build-id")
        || repo_cfg.is_some_and(|r| r.profile_formats.iter().any(|f| f == "build-id"));
    (allow_repo, allow_build_id)
}

/// Filters `package.mask` / `package.unmask` lines against `opts` (after
/// stripping at most one leading `-`), rejecting `-*` and disallowed atoms.
fn filter_mask_lines(lines: &[String], opts: PatternOptions) -> Vec<String> {
    lines
        .iter()
        .filter(|raw| {
            let atom_part = raw.strip_prefix('-').unwrap_or(raw.as_str());
            PackagePattern::parse_with_options(atom_part, opts).is_ok()
        })
        .cloned()
        .collect()
}

/// Filters USE flag tokens for non-user `package.use*` / `use.stable` files
/// against `_get_useflag_re` (`^[A-Za-z0-9][A-Za-z0-9+_@-]*$` after stripping
/// at most one leading `-`), optionally expanding `USE_EXPAND:` colon syntax
/// first when `allow_colon` is `true` (`/etc/portage/profile` without `eapi`).
pub(super) fn filter_strict_use_tokens(tokens: &[String], allow_colon: bool) -> Vec<String> {
    let expanded: Vec<String>;
    let iter_slice: &[String] = if allow_colon {
        expanded = expand_colon_syntax(tokens);
        &expanded
    } else {
        tokens
    };
    iter_slice
        .iter()
        .filter(|raw| {
            let bare = raw.strip_prefix('-').unwrap_or(raw.as_str());
            valid_use_flag(bare)
        })
        .cloned()
        .collect()
}

fn filter_strict_pair_rules(
    rules: &[(String, Vec<String>)],
    allow_colon: bool,
) -> Vec<(String, Vec<String>)> {
    rules
        .iter()
        .map(|(atom, toks)| (atom.clone(), filter_strict_use_tokens(toks, allow_colon)))
        .collect()
}

/// Parses and merges `(atom, tokens)` lines by unique parsed [`PackagePattern`]
/// key in first-seen order (matching Portage `grabdict_package`:
/// `atoms.setdefault(k, []).extend(v)`).
pub(super) fn insert_merged_pair_rules(
    table: &mut RuleTable<Vec<String>>,
    rules: &[(String, Vec<String>)],
    opts: PatternOptions,
) {
    let mut order: Vec<(PackagePattern, Vec<String>)> = Vec::new();
    let mut index: HashMap<PackagePattern, usize> = HashMap::new();
    for (raw, vals) in rules {
        let Ok(pat) = PackagePattern::parse_with_options(raw, opts) else {
            continue;
        };
        if let Some(&idx) = index.get(&pat) {
            order[idx].1.extend(vals.iter().cloned());
        } else {
            let idx = order.len();
            index.insert(pat.clone(), idx);
            order.push((pat, vals.clone()));
        }
    }
    for (pat, vals) in order {
        table.push(pat, vals);
    }
}

/// Builds repository USE rule tables plus stacked effective mask & unmask
/// tables enforcing `MASK-1`, `MASK-2`, `PAT-1`, `ATOM-1`, `USE-1`, and `PROF-1`.
pub(super) fn compile_repo_and_mask_tables(
    config: &PortageConfig,
    repo_masters: &HashMap<String, Vec<String>>,
) -> (
    HashMap<String, RepoUseTables>,
    RuleTable<String>,
    RuleTable<String>,
) {
    let mut repo_tables = HashMap::new();
    let mut raw_repo_masks: HashMap<&str, Vec<String>> = HashMap::new();
    let mut raw_repo_unmasks: HashMap<&str, Vec<String>> = HashMap::new();

    for rr in &config.repo_rules {
        let (allow_repo, allow_build_id) = repo_format_flags(config, rr);
        let use_opts = PatternOptions {
            allow_wildcard: false,
            allow_repo,
            allow_use: false,
            allow_build_id,
            allow_versioned_wildcard: false,
        };
        let mask_opts = PatternOptions {
            allow_wildcard: false,
            allow_repo,
            allow_use: true,
            allow_build_id,
            allow_versioned_wildcard: false,
        };

        let mut rt = RepoUseTables::default();
        rt.mods.mask.extend_from(
            &rr.use_mask,
            &rr.package_use_mask,
            &rr.use_stable_mask,
            &rr.package_use_stable_mask,
            use_opts,
        );
        rt.mods.force.extend_from(
            &rr.use_force,
            &rr.package_use_force,
            &rr.use_stable_force,
            &rr.package_use_stable_force,
            use_opts,
        );
        rt.make_defaults = rr.make_defaults.clone();
        rt.use_stable = filter_strict_use_tokens(&rr.use_stable, false);
        insert_pair_rules_with_options(
            &mut rt.package_use,
            &filter_strict_pair_rules(&rr.package_use, false),
            use_opts,
        );
        insert_pair_rules_with_options(
            &mut rt.package_use_stable,
            &filter_strict_pair_rules(&rr.package_use_stable, false),
            use_opts,
        );
        raw_repo_masks.insert(
            rr.repo.as_str(),
            filter_mask_lines(&rr.package_mask, mask_opts),
        );
        raw_repo_unmasks.insert(
            rr.repo.as_str(),
            filter_mask_lines(&rr.package_unmask, mask_opts),
        );
        repo_tables.insert(rr.repo.clone(), rt);
    }

    let mut repo_names: Vec<&str> = config.repos.iter().map(|r| r.name.as_str()).collect();
    for rr in &config.repo_rules {
        if !repo_names.contains(&rr.repo.as_str()) {
            repo_names.push(rr.repo.as_str());
        }
    }
    let mut repo_pkgmasklines: Vec<String> = Vec::new();
    let mut repo_pkgunmasklines: Vec<String> = Vec::new();
    for repo_name in repo_names {
        let repo_lines = raw_repo_masks
            .get(repo_name)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let masters = repo_masters
            .get(repo_name)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let stacked_masks = if masters.is_empty() {
            stack_atom_lists(&[repo_lines], false, false)
        } else {
            let mut per_master: Vec<Vec<String>> = Vec::with_capacity(masters.len());
            for m in masters {
                let master_lines = raw_repo_masks
                    .get(m.as_str())
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                per_master.push(stack_atom_lists(&[master_lines, repo_lines], false, false));
            }
            let refs: Vec<&[String]> = per_master.iter().map(Vec::as_slice).collect();
            stack_atom_lists(&refs, false, false)
        };
        repo_pkgmasklines.extend(
            stacked_masks
                .iter()
                .map(|a| append_repo_if_missing(a, repo_name)),
        );

        let repo_unmasks = raw_repo_unmasks
            .get(repo_name)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        if !repo_unmasks.is_empty() {
            let stacked_unmasks = stack_atom_lists(&[repo_unmasks], false, false);
            repo_pkgunmasklines.extend(
                stacked_unmasks
                    .iter()
                    .map(|a| append_repo_if_missing(a, repo_name)),
            );
        }
    }

    let profile_masks: Vec<Vec<String>> = config
        .profiles
        .iter()
        .map(|node| {
            let (allow_repo, allow_build_id) = profile_format_flags(config, node);
            let opts = PatternOptions {
                allow_wildcard: false,
                allow_repo,
                allow_use: true,
                allow_build_id,
                allow_versioned_wildcard: false,
            };
            filter_mask_lines(&node.package_mask, opts)
        })
        .collect();
    let profile_unmasks: Vec<Vec<String>> = config
        .profiles
        .iter()
        .map(|node| {
            let (allow_repo, allow_build_id) = profile_format_flags(config, node);
            let opts = PatternOptions {
                allow_wildcard: false,
                allow_repo,
                allow_use: true,
                allow_build_id,
                allow_versioned_wildcard: false,
            };
            filter_mask_lines(&node.package_unmask, opts)
        })
        .collect();
    let profile_mask_slices: Vec<&[String]> = profile_masks.iter().map(Vec::as_slice).collect();
    let profile_unmask_slices: Vec<&[String]> = profile_unmasks.iter().map(Vec::as_slice).collect();
    let profile_pkgmasklines = stack_atom_lists(&profile_mask_slices, false, false);
    let profile_pkgunmasklines = stack_atom_lists(&profile_unmask_slices, false, false);

    let user_mask_opts = PatternOptions::user_config();
    let user_masks = filter_mask_lines(&config.user_package_mask, user_mask_opts);
    let user_unmasks = filter_mask_lines(&config.user_package_unmask, user_mask_opts);

    let final_masks = stack_atom_lists(
        &[&repo_pkgmasklines, &profile_pkgmasklines, &user_masks],
        true,
        false,
    );
    let final_unmasks = stack_atom_lists(
        &[&repo_pkgunmasklines, &profile_pkgunmasklines, &user_unmasks],
        true,
        false,
    );
    let mut effective_masks = RuleTable::default();
    insert_atom_rules_with_options(&mut effective_masks, &final_masks, user_mask_opts);
    let mut effective_unmasks = RuleTable::default();
    insert_atom_rules_with_options(&mut effective_unmasks, &final_unmasks, user_mask_opts);
    (repo_tables, effective_masks, effective_unmasks)
}

pub(super) struct CompiledProfiles {
    pub(super) profile_mods: Vec<UseModifiers>,
    pub(super) profile_defaults: Vec<ProfileDefaults>,
    pub(super) profile_ebuild_keywords: Vec<RuleTable<Vec<String>>>,
    pub(super) profile_package_keywords: Vec<RuleTable<Vec<String>>>,
    pub(super) defaults_accept_keywords: Vec<String>,
}

/// Compiles per-profile USE modifiers, interleaved `make.defaults` /
/// `package.use` tables, `package.keywords`, `package.accept_keywords`, and
/// raw concatenated `defaults["ACCEPT_KEYWORDS"]` (`KW-4`, `USE-1`, `PROF-1`).
pub(super) fn compile_profile_tables(
    config: &PortageConfig,
    use_expand: &[String],
    use_expand_unprefixed: &[String],
) -> CompiledProfiles {
    let mut profile_mods = Vec::with_capacity(config.profiles.len());
    let mut profile_defaults = Vec::with_capacity(config.profiles.len());
    let mut profile_ebuild_keywords = Vec::new();
    let mut profile_package_keywords = Vec::new();
    let mut defaults_accept_keywords = Vec::new();

    for node in &config.profiles {
        let (allow_repo, allow_build_id) = profile_format_flags(config, node);
        let use_opts = PatternOptions {
            allow_wildcard: node.user_config,
            allow_repo,
            allow_use: false,
            allow_build_id,
            allow_versioned_wildcard: false,
        };
        let kw_ebuild_opts = PatternOptions {
            allow_wildcard: false,
            allow_repo,
            allow_use: false,
            allow_build_id,
            allow_versioned_wildcard: false,
        };
        let kw_accept_opts = PatternOptions {
            allow_wildcard: false,
            allow_repo,
            allow_use: false,
            allow_build_id: false,
            allow_versioned_wildcard: false,
        };

        let mut mods = UseModifiers::default();
        mods.mask.allow_colon_syntax = node.user_config;
        mods.force.allow_colon_syntax = node.user_config;
        mods.mask.extend_from(
            &node.use_mask,
            &node.package_use_mask,
            &node.use_stable_mask,
            &node.package_use_stable_mask,
            use_opts,
        );
        mods.force.extend_from(
            &node.use_force,
            &node.package_use_force,
            &node.use_stable_force,
            &node.package_use_stable_force,
            use_opts,
        );
        profile_mods.push(mods);

        // Per Portage `config.py:701,1317-1319`: keep raw concatenated
        // `defaults["ACCEPT_KEYWORDS"]` without stripping `-arch`.
        if let Some(ak) = node.make_defaults.get("ACCEPT_KEYWORDS") {
            defaults_accept_keywords.extend(ak.split_whitespace().map(str::to_owned));
        }

        let mut pd = ProfileDefaults::default();
        for k in use_expand_unprefixed {
            if let Some(v) = node.make_defaults.get(k) {
                pd.make_defaults_tokens
                    .extend(v.split_whitespace().map(str::to_owned));
            }
        }
        for k in use_expand {
            if let Some(v) = node.make_defaults.get(k) {
                let prefix = format!("{}_", k.to_ascii_lowercase());
                for tok in v.split_whitespace() {
                    if let Some(neg) = tok.strip_prefix('-') {
                        pd.make_defaults_tokens.push(format!("-{prefix}{neg}"));
                    } else {
                        pd.make_defaults_tokens.push(format!("{prefix}{tok}"));
                    }
                }
            }
        }
        if let Some(u) = node.make_defaults.get("USE") {
            pd.make_defaults_tokens
                .extend(u.split_whitespace().map(str::to_owned));
        }
        pd.use_stable = filter_strict_use_tokens(&node.use_stable, false);
        insert_pair_rules_with_options(
            &mut pd.package_use,
            &filter_strict_pair_rules(&node.package_use, node.user_config),
            use_opts,
        );
        insert_pair_rules_with_options(
            &mut pd.package_use_stable,
            &filter_strict_pair_rules(&node.package_use_stable, node.user_config),
            use_opts,
        );
        profile_defaults.push(pd);

        if !node.package_keywords.is_empty() {
            let mut tbl = RuleTable::default();
            insert_merged_pair_rules(&mut tbl, &node.package_keywords, kw_ebuild_opts);
            profile_ebuild_keywords.push(tbl);
        }
        if !node.package_accept_keywords.is_empty() {
            let mut tbl = RuleTable::default();
            insert_merged_pair_rules(&mut tbl, &node.package_accept_keywords, kw_accept_opts);
            profile_package_keywords.push(tbl);
        }
    }

    CompiledProfiles {
        profile_mods,
        profile_defaults,
        profile_ebuild_keywords,
        profile_package_keywords,
        defaults_accept_keywords,
    }
}

/// Compiles profile + user `package.license` tables enforcing Portage
/// `LicenseManager.py:31-46`: within one source duplicate atoms extend, while
/// later sources (later profiles, then `/etc/portage/package.license`)
/// overwrite earlier sources on the exact same parsed atom (including `*/*`).
pub(super) fn compile_package_licenses(
    config: &PortageConfig,
) -> (RuleTable<Vec<String>>, Vec<String>) {
    let lic_opts = PatternOptions {
        allow_wildcard: true,
        allow_repo: true,
        allow_use: true,
        allow_build_id: false,
        allow_versioned_wildcard: false,
    };
    let mut order: Vec<(PackagePattern, Vec<String>)> = Vec::new();
    let mut index: HashMap<PackagePattern, usize> = HashMap::new();
    let mut star_global: Option<Vec<String>> = None;

    let mut apply_source = |rules: &[(String, Vec<String>)]| {
        let mut src_order: Vec<(PackagePattern, Vec<String>)> = Vec::new();
        let mut src_index: HashMap<PackagePattern, usize> = HashMap::new();
        let mut src_star: Option<Vec<String>> = None;
        for (raw, vals) in rules {
            if raw.trim() == "*/*" {
                src_star
                    .get_or_insert_with(Vec::new)
                    .extend(vals.iter().cloned());
                continue;
            }
            let Ok(pat) = PackagePattern::parse_with_options(raw, lic_opts) else {
                continue;
            };
            if let Some(&idx) = src_index.get(&pat) {
                src_order[idx].1.extend(vals.iter().cloned());
            } else {
                let idx = src_order.len();
                src_index.insert(pat.clone(), idx);
                src_order.push((pat, vals.clone()));
            }
        }
        if src_star.is_some() {
            star_global = src_star;
        }
        for (pat, vals) in src_order {
            if let Some(&idx) = index.get(&pat) {
                order[idx].1 = vals;
            } else {
                let idx = order.len();
                index.insert(pat.clone(), idx);
                order.push((pat, vals));
            }
        }
    };

    for node in &config.profiles {
        if !node.package_license.is_empty() {
            apply_source(&node.package_license);
        }
    }
    if !config.user_package_license.is_empty() {
        apply_source(&config.user_package_license);
    }

    let mut table = RuleTable::default();
    for (pat, vals) in order {
        table.push(pat, vals);
    }
    (table, star_global.unwrap_or_default())
}
