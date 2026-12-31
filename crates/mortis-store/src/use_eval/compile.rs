//! Compilation of Portage repository, profile, and user rule tables for
//! [`super::UseEvaluator`], enforcing per-file Portage atom syntax, USE flag
//! validation, mask stacking, keyword atom merging, and license overwrite rules.

use std::collections::{BTreeSet, HashMap};

use mortis_pms::{PackagePattern, PatternOptions, SlotDep, valid_use_flag};

use crate::config::{PortageConfig, ProfileNode, RepoProfileRules};

use super::ProfileDefaults;
use super::rules::{
    RepoUseTables, RuleTable, UseModifiers, append_repo_if_missing, apply_simple_incremental,
    apply_strict_use_flags, expand_colon_syntax, insert_atom_rules_with_options,
    insert_pair_rules_with_options, stack_atom_lists,
};
use super::updates::RuleUpdates;

/// Validates a parsed profile atom against Portage's `verify_eapi=True` rules
/// (`portage/dep/__init__.py:1857-1895, 2120-2214`, `portage/eapi.py:247-325`).
///
/// When `eapi` is `None`, empty, or unrecognized, returns `true` (matching
/// Portage `_get_eapi_attrs(None)` / user-config `extended_syntax`).
/// Otherwise enforces per-EAPI atom capabilities:
/// - EAPI 0: rejects `:slot` (including sub-slots / slot operators) and `[use]`
/// - EAPI 1: allows plain `:slot`; rejects sub-slots / slot operators and `[use]`
/// - EAPI 2–3: allows plain `:slot` and `[use]`; rejects `(+)`/`(-)` defaults
///   and sub-slots / slot operators
/// - EAPI 4: allows plain `:slot`, `[use]`, and `(+)`/`(-)`; rejects sub-slots
///   and slot operators (`:=`, `:*`, `:slot=`, `:slot/sub`)
/// - EAPI 5+: allows all of the above (`::repo` and `-BUILD_ID` remain gated
///   independently by [`PatternOptions`]).
pub(crate) fn pattern_valid_for_profile_eapi(pat: &PackagePattern, eapi: Option<&str>) -> bool {
    let Some(raw) = eapi.map(str::trim).filter(|s| !s.is_empty()) else {
        return true;
    };
    let head = raw.split('-').next().unwrap_or(raw);
    let Ok(ver) = head.parse::<u32>() else {
        return true;
    };
    if ver >= 5 {
        return true;
    }
    match pat {
        PackagePattern::Exact(atom) => {
            if let Some(slot) = &atom.slot
                && !slot_valid_for_eapi_lt5(slot, ver)
            {
                return false;
            }
            if !atom.use_deps.is_empty() {
                if ver < 2 {
                    return false;
                }
                if ver < 4 && atom.use_deps.iter().any(|u| u.default.is_some()) {
                    return false;
                }
            }
            true
        }
        PackagePattern::Wildcard { slot, .. } => slot
            .as_ref()
            .is_none_or(|s| slot_valid_for_eapi_lt5(s, ver)),
    }
}

fn slot_valid_for_eapi_lt5(slot: &SlotDep, eapi_ver: u32) -> bool {
    if eapi_ver < 1 {
        return false;
    }
    slot.subslot().is_none() && !slot.is_slot_operator_equal() && !matches!(slot, SlotDep::Star)
}

/// Parses one package rule atom enforcing `opts`, optional profile `eapi`
/// validation (`verify_eapi=True`), and optional in-memory `profiles/updates`
/// rewriting (`move` / `slotmove`).
pub(super) fn parse_rule_pattern(
    raw: &str,
    opts: PatternOptions,
    eapi: Option<&str>,
    updates: Option<&RuleUpdates<'_>>,
) -> Option<PackagePattern> {
    let pat = PackagePattern::parse_with_options(raw, opts).ok()?;
    if !pattern_valid_for_profile_eapi(&pat, eapi) {
        return None;
    }
    Some(match updates {
        Some(u) => u.rewrite_pattern(pat),
        None => pat,
    })
}

fn node_verify_eapi(node: &ProfileNode) -> Option<&str> {
    (!node.user_config && !node.eapi.is_empty()).then_some(node.eapi.as_str())
}

fn repo_verify_eapi(rr: &RepoProfileRules) -> Option<&str> {
    rr.effective_eapi()
}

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
/// stripping at most one leading `-`), enforcing optional profile `eapi`
/// validation and applying optional in-memory `profiles/updates` rewrites.
fn filter_mask_lines(
    lines: &[String],
    opts: PatternOptions,
    eapi: Option<&str>,
    updates: Option<&RuleUpdates<'_>>,
) -> Vec<String> {
    lines
        .iter()
        .filter_map(|raw| {
            let (neg, atom_part) = match raw.strip_prefix('-') {
                Some(rest) => (true, rest),
                None => (false, raw.as_str()),
            };
            let pat = PackagePattern::parse_with_options(atom_part, opts).ok()?;
            if !pattern_valid_for_profile_eapi(&pat, eapi) {
                return None;
            }
            if let Some(u) = updates
                && let Some(rewritten) = u.try_rewrite_pattern(&pat)
            {
                return Some(if neg {
                    format!("-{rewritten}")
                } else {
                    rewritten.to_string()
                });
            }
            Some(raw.clone())
        })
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
/// `atoms.setdefault(k, []).extend(v)`), applying optional profile `eapi`
/// validation and in-memory `profiles/updates` rewriting before deduplication.
pub(super) fn insert_merged_pair_rules(
    table: &mut RuleTable<Vec<String>>,
    rules: &[(String, Vec<String>)],
    opts: PatternOptions,
    eapi: Option<&str>,
    updates: Option<&RuleUpdates<'_>>,
) {
    let mut order: Vec<(PackagePattern, Vec<String>)> = Vec::new();
    let mut index: HashMap<PackagePattern, usize> = HashMap::new();
    for (raw, vals) in rules {
        let Some(pat) = parse_rule_pattern(raw, opts, eapi, updates) else {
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
    base_pre_env_features: &BTreeSet<String>,
    updates: &RuleUpdates<'_>,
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
        let repo_eapi = repo_verify_eapi(rr);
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
            repo_eapi,
            None,
        );
        rt.mods.force.extend_from(
            &rr.use_force,
            &rr.package_use_force,
            &rr.use_stable_force,
            &rr.package_use_stable_force,
            use_opts,
            repo_eapi,
            None,
        );
        rt.make_defaults = rr.make_defaults.clone();
        rt.use_stable = filter_strict_use_tokens(&rr.use_stable, false);
        insert_pair_rules_with_options(
            &mut rt.package_use,
            &filter_strict_pair_rules(&rr.package_use, false),
            use_opts,
            repo_eapi,
            None,
        );
        insert_pair_rules_with_options(
            &mut rt.package_use_stable,
            &filter_strict_pair_rules(&rr.package_use_stable, false),
            use_opts,
            repo_eapi,
            None,
        );
        raw_repo_masks.insert(
            rr.repo.as_str(),
            filter_mask_lines(&rr.package_mask, mask_opts, repo_eapi, None),
        );
        raw_repo_unmasks.insert(
            rr.repo.as_str(),
            filter_mask_lines(&rr.package_unmask, mask_opts, repo_eapi, None),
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
    for &repo_name in &repo_names {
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

    // Precompute `<repo>/profiles/make.defaults` non-USE variables (`FEATURES`,
    // `ALLOW_TEST`, `USE_EXPAND`, `USE_EXPAND_UNPREFIXED`) per repo chain once
    // at construction time (zero runtime cost when absent).
    precompute_repo_non_use_vars(
        config,
        &repo_names,
        repo_masters,
        base_pre_env_features,
        &mut repo_tables,
    );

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
            let node_updates = updates.is_user_profile_node(node).then_some(updates);
            filter_mask_lines(
                &node.package_mask,
                opts,
                node_verify_eapi(node),
                node_updates,
            )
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
            let node_updates = updates.is_user_profile_node(node).then_some(updates);
            filter_mask_lines(
                &node.package_unmask,
                opts,
                node_verify_eapi(node),
                node_updates,
            )
        })
        .collect();
    let profile_mask_slices: Vec<&[String]> = profile_masks.iter().map(Vec::as_slice).collect();
    let profile_unmask_slices: Vec<&[String]> = profile_unmasks.iter().map(Vec::as_slice).collect();
    let profile_pkgmasklines = stack_atom_lists(&profile_mask_slices, false, false);
    let profile_pkgunmasklines = stack_atom_lists(&profile_unmask_slices, false, false);

    let user_mask_opts = PatternOptions::user_config();
    let user_masks = filter_mask_lines(
        &config.user_package_mask,
        user_mask_opts,
        None,
        Some(updates),
    );
    let user_unmasks = filter_mask_lines(
        &config.user_package_unmask,
        user_mask_opts,
        None,
        Some(updates),
    );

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

fn precompute_repo_non_use_vars(
    config: &PortageConfig,
    repo_names: &[&str],
    repo_masters: &HashMap<String, Vec<String>>,
    base_pre_env_features: &BTreeSet<String>,
    repo_tables: &mut HashMap<String, RepoUseTables>,
) {
    let any_non_use = repo_tables.values().any(|rt| {
        rt.make_defaults.contains_key("FEATURES")
            || rt.make_defaults.contains_key("ALLOW_TEST")
            || rt.make_defaults.contains_key("USE_EXPAND")
            || rt.make_defaults.contains_key("USE_EXPAND_UNPREFIXED")
    });
    if !any_non_use {
        return;
    }

    let has_layer_features = config.make_globals.contains_key("FEATURES")
        || config.make_conf.contains_key("FEATURES")
        || config
            .profiles
            .iter()
            .any(|p| p.make_defaults.contains_key("FEATURES"));

    for &repo_name in repo_names {
        let mut chain_names: Vec<&str> = Vec::new();
        let mut seen: BTreeSet<&str> = BTreeSet::new();
        if let Some(masters) = repo_masters.get(repo_name) {
            for m in masters {
                if seen.insert(m.as_str()) {
                    chain_names.push(m.as_str());
                }
            }
        }
        if seen.insert(repo_name) {
            chain_names.push(repo_name);
        }

        let mut repo_features_toks: Vec<&str> = Vec::new();
        let mut repo_allow_test: Option<Vec<String>> = None;
        let mut repo_use_expand_toks: Vec<&str> = Vec::new();
        let mut repo_unprefixed_toks: Vec<&str> = Vec::new();
        for name in &chain_names {
            let Some(rt) = repo_tables.get(*name) else {
                continue;
            };
            if let Some(f) = rt.make_defaults.get("FEATURES") {
                repo_features_toks.extend(f.split_whitespace());
            }
            if let Some(at) = rt.make_defaults.get("ALLOW_TEST") {
                repo_allow_test = Some(at.split_whitespace().map(str::to_owned).collect());
            }
            if let Some(ue) = rt.make_defaults.get("USE_EXPAND") {
                repo_use_expand_toks.extend(ue.split_whitespace());
            }
            if let Some(ueu) = rt.make_defaults.get("USE_EXPAND_UNPREFIXED") {
                repo_unprefixed_toks.extend(ueu.split_whitespace());
            }
        }

        if repo_features_toks.is_empty()
            && repo_allow_test.is_none()
            && repo_use_expand_toks.is_empty()
            && repo_unprefixed_toks.is_empty()
        {
            continue;
        }

        let pre_env_features = (!repo_features_toks.is_empty()).then(|| {
            // Portage `configlist` order: `[repo, globals, defaults, conf]`.
            let mut set = BTreeSet::new();
            apply_simple_incremental(&mut set, repo_features_toks.iter().copied());
            if has_layer_features {
                if let Some(v) = config.make_globals.get("FEATURES") {
                    apply_simple_incremental(&mut set, v.split_whitespace());
                }
                for p in &config.profiles {
                    if let Some(v) = p.make_defaults.get("FEATURES") {
                        apply_simple_incremental(&mut set, v.split_whitespace());
                    }
                }
                if let Some(v) = config.make_conf.get("FEATURES") {
                    apply_simple_incremental(&mut set, v.split_whitespace());
                }
            } else {
                set.extend(base_pre_env_features.iter().cloned());
            }
            set
        });

        let use_expand = (!repo_use_expand_toks.is_empty())
            .then(|| stack_repo_incremental(config, "USE_EXPAND", &repo_use_expand_toks));
        let use_expand_unprefixed = (!repo_unprefixed_toks.is_empty()).then(|| {
            stack_repo_incremental(config, "USE_EXPAND_UNPREFIXED", &repo_unprefixed_toks)
        });

        let entry = repo_tables.entry(repo_name.to_owned()).or_default();
        entry.pre_env_features = pre_env_features;
        entry.allow_test = repo_allow_test;
        entry.use_expand = use_expand;
        entry.use_expand_unprefixed = use_expand_unprefixed;
    }
}

fn stack_repo_incremental(config: &PortageConfig, key: &str, repo_toks: &[&str]) -> Vec<String> {
    let mut set = BTreeSet::new();
    apply_simple_incremental(&mut set, repo_toks.iter().copied());
    let has_layers = config.make_globals.contains_key(key)
        || config.make_conf.contains_key(key)
        || config.env_overrides.contains_key(key)
        || config
            .profiles
            .iter()
            .any(|p| p.make_defaults.contains_key(key));
    if has_layers {
        if let Some(v) = config.make_globals.get(key) {
            apply_simple_incremental(&mut set, v.split_whitespace());
        }
        for p in &config.profiles {
            if let Some(v) = p.make_defaults.get(key) {
                apply_simple_incremental(&mut set, v.split_whitespace());
            }
        }
        if let Some(v) = config.make_conf.get(key) {
            apply_simple_incremental(&mut set, v.split_whitespace());
        }
        if let Some(v) = config.env_overrides.get(key) {
            apply_simple_incremental(&mut set, v.split_whitespace());
        }
    } else if let Some(v) = config.var(key) {
        apply_simple_incremental(&mut set, v.split_whitespace());
    }
    set.into_iter().collect()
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
    updates: &RuleUpdates<'_>,
) -> CompiledProfiles {
    let mut profile_mods = Vec::with_capacity(config.profiles.len());
    let mut profile_defaults = Vec::with_capacity(config.profiles.len());
    let mut profile_ebuild_keywords = Vec::new();
    let mut profile_package_keywords = Vec::new();
    let mut defaults_accept_keywords = Vec::new();

    for node in &config.profiles {
        let (allow_repo, allow_build_id) = profile_format_flags(config, node);
        let node_eapi = node_verify_eapi(node);
        let node_updates = updates.is_user_profile_node(node).then_some(updates);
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
            node_eapi,
            node_updates,
        );
        mods.force.extend_from(
            &node.use_force,
            &node.package_use_force,
            &node.use_stable_force,
            &node.package_use_stable_force,
            use_opts,
            node_eapi,
            node_updates,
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
            node_eapi,
            node_updates,
        );
        insert_pair_rules_with_options(
            &mut pd.package_use_stable,
            &filter_strict_pair_rules(&node.package_use_stable, node.user_config),
            use_opts,
            node_eapi,
            node_updates,
        );
        profile_defaults.push(pd);

        if !node.package_keywords.is_empty() {
            let mut tbl = RuleTable::default();
            insert_merged_pair_rules(
                &mut tbl,
                &node.package_keywords,
                kw_ebuild_opts,
                node_eapi,
                node_updates,
            );
            profile_ebuild_keywords.push(tbl);
        }
        if !node.package_accept_keywords.is_empty() {
            let mut tbl = RuleTable::default();
            insert_merged_pair_rules(
                &mut tbl,
                &node.package_accept_keywords,
                kw_accept_opts,
                node_eapi,
                node_updates,
            );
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
    updates: &RuleUpdates<'_>,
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

    let mut apply_source = |rules: &[(String, Vec<String>)],
                            src_updates: Option<&RuleUpdates<'_>>| {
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
            let Some(pat) = parse_rule_pattern(raw, lic_opts, None, src_updates) else {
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
            apply_source(&node.package_license, None);
        }
    }
    if !config.user_package_license.is_empty() {
        apply_source(&config.user_package_license, Some(updates));
    }

    let mut table = RuleTable::default();
    for (pat, vals) in order {
        table.push(pat, vals);
    }
    (table, star_global.unwrap_or_default())
}

/// Computes Portage's profile-level EAPI < 5 implicit `IUSE` set
/// (`portage/package/ebuild/config.py::_get_implicit_iuse`):
/// `ARCH` ∪ `PORTAGE_ARCHLIST` ∪ `USE_EXPAND_HIDDEN` values ∪ profile
/// `use.force` ∪ profile `use.mask` ∪ `{"build", "bootstrap"}`.
pub(super) fn calc_eapi_pre5_iuse_implicit(
    arch: Option<&str>,
    arch_list: &[String],
    use_expand_hidden_values: &BTreeSet<String>,
    profile_mods: &[UseModifiers],
) -> BTreeSet<String> {
    let mut profile_force = BTreeSet::new();
    let mut profile_mask = BTreeSet::new();
    for prof in profile_mods {
        apply_strict_use_flags(
            &mut profile_force,
            prof.force.global.iter().map(String::as_str),
        );
        apply_strict_use_flags(
            &mut profile_mask,
            prof.mask.global.iter().map(String::as_str),
        );
    }
    let mut out = BTreeSet::new();
    if let Some(a) = arch {
        out.insert(a.to_owned());
    }
    out.extend(arch_list.iter().cloned());
    out.extend(use_expand_hidden_values.iter().cloned());
    out.extend(profile_force);
    out.extend(profile_mask);
    out.insert("build".to_owned());
    out.insert("bootstrap".to_owned());
    out
}
