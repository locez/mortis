//! PMS `USE_ORDER`, `USE_EXPAND`, `IUSE_EFFECTIVE`, cascading `use.{force,mask}`
//! / `package.use.*`, `REQUIRED_USE`, `ACCEPT_LICENSE`, `ACCEPT_KEYWORDS`,
//! `package.mask`/`unmask`, and `package.env` evaluation.

pub(crate) mod rules;
mod visibility;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use mortis_pms::{Cpv, IuseEntry, Keyword, PackagePattern, Slot};

use crate::config::{DEFAULT_USE_ORDER, INCREMENTALS, PortageConfig};

pub use rules::{collect_license_names, eval_token_expr, expand_colon_syntax};
pub use visibility::KeywordStatus;

use rules::{
    RepoUseTables, RuleTable, UseModifiers, append_repo_if_missing, apply_simple_incremental,
    apply_use_tokens, calc_profile_iuse_effective, eval_string_expr, insert_atom_rules,
    insert_pair_rules, stack_atom_lists, stack_env_maps,
};

/// Borrowed package view accepted by [`UseEvaluator`].
#[derive(Debug, Clone, Copy)]
pub struct PkgMeta<'a> {
    /// Package CPV.
    pub cpv: &'a Cpv,
    /// Package `SLOT[/SUBSLOT]`.
    pub slot: &'a Slot,
    /// Repository name, if known.
    pub repo: Option<&'a str>,
    /// EAPI string.
    pub eapi: &'a str,
    /// Parsed `KEYWORDS`.
    pub keywords: &'a [Keyword],
    /// Parsed explicit `IUSE` entries.
    pub iuse: &'a [IuseEntry],
    /// Raw `RESTRICT` string.
    pub restrict: &'a str,
    /// Raw `PROPERTIES` string.
    pub properties: &'a str,
    /// Raw `LICENSE` string.
    pub license: &'a str,
}

/// Deterministic effective USE state for one package candidate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EffectiveUse {
    /// Final enabled USE flags (filtered to `iuse_effective`).
    pub enabled: BTreeSet<String>,
    /// Explicit `IUSE` flag names (stripped of leading `+`/`-`).
    pub iuse: BTreeSet<String>,
    /// Normalized `IUSE_EFFECTIVE` (explicit ∪ profile implicit).
    pub iuse_effective: BTreeSet<String>,
    /// Effective forced USE flags (filtered to `iuse_effective`).
    pub forced: BTreeSet<String>,
    /// Effective masked USE flags (filtered to `iuse_effective`).
    pub masked: BTreeSet<String>,
}

/// Package is masked by `package.mask`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskInfo {
    /// Matching mask atom text.
    pub atom: String,
}

/// Package lacks an accepted keyword in `ACCEPT_KEYWORDS` / `package.accept_keywords`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeywordMismatch {
    /// Package's `KEYWORDS` tokens (or `["**"]` when `KEYWORDS` is empty).
    pub missing_keywords: Vec<String>,
}

/// Package `LICENSE` is not satisfied by `ACCEPT_LICENSE` / `package.license`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenseMismatch {
    /// Unaccepted license names.
    pub missing_licenses: Vec<String>,
}

/// Package `PROPERTIES` is not satisfied by `ACCEPT_PROPERTIES` / `package.properties`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertiesMismatch {
    /// Unaccepted `PROPERTIES` tokens.
    pub missing_properties: Vec<String>,
}

/// Package `RESTRICT` is not satisfied by `ACCEPT_RESTRICT` / `package.accept_restrict`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestrictMismatch {
    /// Unaccepted `RESTRICT` tokens.
    pub missing_restrict: Vec<String>,
}

/// Package `REQUIRED_USE` failed under its effective USE flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredUseFailure {
    /// Raw `REQUIRED_USE` expression that failed.
    pub expr: String,
}

/// Per-profile `make.defaults` translated USE tokens and `package.use` rules,
/// applied interleaved inside the `"defaults"` layer of `USE_ORDER`.
#[derive(Debug, Default)]
struct ProfileDefaults {
    allow_colon_syntax: bool,
    make_defaults_tokens: Vec<String>,
    use_stable: Vec<String>,
    package_use: RuleTable<Vec<String>>,
    package_use_stable: RuleTable<Vec<String>>,
}

/// Pre-indexed evaluator for Portage USE flags, masks, keywords, licenses,
/// `PROPERTIES`, `RESTRICT`, `REQUIRED_USE`, and per-package `FEATURES`.
#[derive(Debug)]
pub struct UseEvaluator {
    arch: Option<String>,
    use_order: Vec<String>,
    use_expand: Vec<String>,
    use_expand_unprefixed: Vec<String>,
    use_expand_hidden: Vec<String>,
    use_expand_hidden_values: BTreeSet<String>,
    profile_iuse_effective: BTreeSet<String>,
    profile_defaults: Vec<ProfileDefaults>,
    make_conf: BTreeMap<String, String>,
    conf_global_package_use: Vec<Vec<String>>,
    env_overrides: BTreeMap<String, String>,
    pre_env_features: BTreeSet<String>,
    env_features: Vec<String>,
    pre_env_allow_test: Vec<String>,
    env_allow_test: Option<Vec<String>>,
    defaults_accept_keywords: Vec<String>,
    global_accept_keywords: Vec<String>,
    env_accept_keywords: Vec<String>,
    global_accept_license: Vec<String>,
    global_accept_properties: Vec<String>,
    global_accept_restrict: Vec<String>,
    license_groups: BTreeMap<String, Vec<String>>,
    repo_masters: HashMap<String, Vec<String>>,
    repo_tables: HashMap<String, RepoUseTables>,
    profile_mods: Vec<UseModifiers>,
    effective_masks: RuleTable<String>,
    effective_unmasks: RuleTable<String>,
    profile_ebuild_keywords: Vec<RuleTable<Vec<String>>>,
    profile_package_keywords: Vec<RuleTable<Vec<String>>>,
    user_package_use: RuleTable<Vec<String>>,
    user_package_keywords: RuleTable<Vec<String>>,
    package_license: RuleTable<Vec<String>>,
    package_properties: RuleTable<Vec<String>>,
    package_accept_restrict: RuleTable<Vec<String>>,
    user_package_env: RuleTable<Vec<String>>,
    env_files: BTreeMap<String, BTreeMap<String, String>>,
}

impl UseEvaluator {
    /// Pre-indexes all rules from `config` for fast per-package evaluation.
    pub fn new(config: &PortageConfig) -> Self {
        let split_var = |k: &str| -> Vec<String> {
            config
                .var(k)
                .map(|s| s.split_whitespace().map(str::to_owned).collect())
                .unwrap_or_default()
        };
        let arch = config
            .profiles
            .iter()
            .rev()
            .find_map(|p| p.make_defaults.get("ARCH"))
            .or_else(|| config.vars.get("ARCH"))
            .filter(|s| !s.is_empty())
            .cloned();
        let use_order = config
            .var("USE_ORDER")
            .unwrap_or(DEFAULT_USE_ORDER)
            .split(':')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let use_expand = split_var("USE_EXPAND");
        let use_expand_unprefixed = split_var("USE_EXPAND_UNPREFIXED");
        let use_expand_hidden = split_var("USE_EXPAND_HIDDEN");
        let mut use_expand_hidden_values = BTreeSet::new();
        for var in &use_expand_hidden {
            let unprefixed = use_expand_unprefixed.iter().any(|u| u == var);
            let prefix = format!("{}_", var.to_ascii_lowercase());
            for tok in split_var(&format!("USE_EXPAND_VALUES_{var}"))
                .into_iter()
                .chain(split_var(var))
            {
                let clean = tok.trim_start_matches(['-', '+']);
                if clean.is_empty() || clean == "*" {
                    continue;
                }
                if unprefixed {
                    use_expand_hidden_values.insert(clean.to_owned());
                } else {
                    use_expand_hidden_values.insert(format!("{prefix}{clean}"));
                }
            }
        }
        let profile_iuse_effective = calc_profile_iuse_effective(config);

        let repo_masters: HashMap<String, Vec<String>> = config
            .repos
            .iter()
            .map(|r| (r.name.clone(), r.masters.clone()))
            .collect();
        let mut repo_tables = HashMap::new();
        let mut raw_repo_masks: HashMap<&str, &[String]> = HashMap::new();
        let mut raw_repo_unmasks: HashMap<&str, &[String]> = HashMap::new();
        for rr in &config.repo_rules {
            let mut rt = RepoUseTables::default();
            rt.mods.mask.extend_from(
                &rr.use_mask,
                &rr.package_use_mask,
                &rr.use_stable_mask,
                &rr.package_use_stable_mask,
            );
            rt.mods.force.extend_from(
                &rr.use_force,
                &rr.package_use_force,
                &rr.use_stable_force,
                &rr.package_use_stable_force,
            );
            rt.make_defaults = rr.make_defaults.clone();
            rt.use_stable = rr.use_stable.clone();
            insert_pair_rules(&mut rt.package_use, &rr.package_use);
            insert_pair_rules(&mut rt.package_use_stable, &rr.package_use_stable);
            raw_repo_masks.insert(rr.repo.as_str(), &rr.package_mask);
            raw_repo_unmasks.insert(rr.repo.as_str(), &rr.package_unmask);
            repo_tables.insert(rr.repo.clone(), rt);
        }

        // Portage `MaskManager.py:69-260`:
        // 1. Each repo stacks `(direct master + repo)` for `profiles/package.mask`
        //    and scopes every surviving atom to `::repo` (so overlay masks and
        //    `-atom` unmasks never leak across repositories).
        // 2. Each repo stacks its own `profiles/package.unmask` scoped to `::repo`.
        // 3. Profiles stack `package.mask` / `package.unmask` incrementally.
        // 4. Final masks and unmasks stack `[repo, profile, user]` incrementally
        //    with `ignore_repo=True` so user `-atom` removes `atom::repo` too.
        let mut repo_names: Vec<&str> = config.repos.iter().map(|r| r.name.as_str()).collect();
        for rr in &config.repo_rules {
            if !repo_names.contains(&rr.repo.as_str()) {
                repo_names.push(rr.repo.as_str());
            }
        }
        let mut repo_pkgmasklines: Vec<String> = Vec::new();
        let mut repo_pkgunmasklines: Vec<String> = Vec::new();
        for repo_name in repo_names {
            let repo_lines = raw_repo_masks.get(repo_name).copied().unwrap_or(&[]);
            let masters = repo_masters
                .get(repo_name)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let stacked_masks = if masters.is_empty() {
                stack_atom_lists(&[repo_lines], false)
            } else {
                let mut per_master: Vec<Vec<String>> = Vec::with_capacity(masters.len());
                for m in masters {
                    let master_lines = raw_repo_masks.get(m.as_str()).copied().unwrap_or(&[]);
                    per_master.push(stack_atom_lists(&[master_lines, repo_lines], false));
                }
                let refs: Vec<&[String]> = per_master.iter().map(Vec::as_slice).collect();
                stack_atom_lists(&refs, false)
            };
            repo_pkgmasklines.extend(
                stacked_masks
                    .iter()
                    .map(|a| append_repo_if_missing(a, repo_name)),
            );

            let repo_unmasks = raw_repo_unmasks.get(repo_name).copied().unwrap_or(&[]);
            if !repo_unmasks.is_empty() {
                let stacked_unmasks = stack_atom_lists(&[repo_unmasks], false);
                repo_pkgunmasklines.extend(
                    stacked_unmasks
                        .iter()
                        .map(|a| append_repo_if_missing(a, repo_name)),
                );
            }
        }

        let profile_mask_slices: Vec<&[String]> = config
            .profiles
            .iter()
            .map(|p| p.package_mask.as_slice())
            .collect();
        let profile_unmask_slices: Vec<&[String]> = config
            .profiles
            .iter()
            .map(|p| p.package_unmask.as_slice())
            .collect();
        let profile_pkgmasklines = stack_atom_lists(&profile_mask_slices, false);
        let profile_pkgunmasklines = stack_atom_lists(&profile_unmask_slices, false);

        let final_masks = stack_atom_lists(
            &[
                &repo_pkgmasklines,
                &profile_pkgmasklines,
                &config.user_package_mask,
            ],
            true,
        );
        let final_unmasks = stack_atom_lists(
            &[
                &repo_pkgunmasklines,
                &profile_pkgunmasklines,
                &config.user_package_unmask,
            ],
            true,
        );
        let mut effective_masks = RuleTable::default();
        insert_atom_rules(&mut effective_masks, &final_masks);
        let mut effective_unmasks = RuleTable::default();
        insert_atom_rules(&mut effective_unmasks, &final_unmasks);

        let mut profile_mods = Vec::with_capacity(config.profiles.len());
        let mut profile_defaults = Vec::with_capacity(config.profiles.len());
        let mut profile_ebuild_keywords = Vec::new();
        let mut profile_package_keywords = Vec::new();
        let mut package_license = RuleTable::default();
        let mut conf_global_license: Vec<String> = Vec::new();
        let mut defaults_accept_keywords_raw: Vec<String> = Vec::new();

        for node in &config.profiles {
            let mut mods = UseModifiers::default();
            mods.mask.allow_colon_syntax = node.user_config;
            mods.force.allow_colon_syntax = node.user_config;
            mods.mask.extend_from(
                &node.use_mask,
                &node.package_use_mask,
                &node.use_stable_mask,
                &node.package_use_stable_mask,
            );
            mods.force.extend_from(
                &node.use_force,
                &node.package_use_force,
                &node.use_stable_force,
                &node.package_use_stable_force,
            );
            profile_mods.push(mods);

            if let Some(ak) = node.make_defaults.get("ACCEPT_KEYWORDS") {
                defaults_accept_keywords_raw.extend(ak.split_whitespace().map(str::to_owned));
            }

            // Per Portage `config.py:2822-2860`, translate `make.defaults`
            // `USE_EXPAND_UNPREFIXED`, `USE_EXPAND`, and `USE` into incremental
            // USE tokens (never a non-incremental `USE_EXPAND` wipe).
            let mut pd = ProfileDefaults {
                allow_colon_syntax: node.user_config,
                ..Default::default()
            };
            for k in &use_expand_unprefixed {
                if let Some(v) = node.make_defaults.get(k) {
                    pd.make_defaults_tokens
                        .extend(v.split_whitespace().map(str::to_owned));
                }
            }
            for k in &use_expand {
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
            pd.use_stable = node.use_stable.clone();
            insert_pair_rules(&mut pd.package_use, &node.package_use);
            insert_pair_rules(&mut pd.package_use_stable, &node.package_use_stable);
            profile_defaults.push(pd);

            if !node.package_keywords.is_empty() {
                let mut tbl = RuleTable::default();
                insert_pair_rules(&mut tbl, &node.package_keywords);
                profile_ebuild_keywords.push(tbl);
            }
            if !node.package_accept_keywords.is_empty() {
                let mut tbl = RuleTable::default();
                insert_pair_rules(&mut tbl, &node.package_accept_keywords);
                profile_package_keywords.push(tbl);
            }
            for (raw, vals) in &node.package_license {
                if raw.trim() == "*/*" {
                    conf_global_license.extend(vals.iter().cloned());
                } else if let Ok(pat) = raw.parse::<PackagePattern>() {
                    package_license.push(pat, vals.clone());
                }
            }
        }

        // Per Portage `UseManager.extract_global_USE_changes` (`config.py:831-835`):
        // extract exact `*/*` entries from `user_package_use` into the `"conf"` layer.
        let mut user_package_use = RuleTable::default();
        let mut conf_global_package_use = Vec::new();
        for (raw, vals) in &config.user_package_use {
            if raw.trim() == "*/*" {
                conf_global_package_use.push(vals.clone());
            } else if let Ok(pat) = raw.parse::<PackagePattern>() {
                user_package_use.push(pat, vals.clone());
            }
        }

        let mut user_package_keywords = RuleTable::default();
        insert_pair_rules(&mut user_package_keywords, &config.user_package_keywords);

        // Per Portage `LicenseManager.extract_global_changes` (`config.py:843-847`):
        // extract exact `*/*` entries from `package.license` into the `"conf"` layer.
        for (raw, vals) in &config.user_package_license {
            if raw.trim() == "*/*" {
                conf_global_license.extend(vals.iter().cloned());
            } else if let Ok(pat) = raw.parse::<PackagePattern>() {
                package_license.push(pat, vals.clone());
            }
        }
        let mut package_properties = RuleTable::default();
        let mut conf_global_properties = Vec::new();
        for (raw, vals) in &config.user_package_properties {
            if raw.trim() == "*/*" {
                conf_global_properties.extend(vals.iter().cloned());
            } else if let Ok(pat) = raw.parse::<PackagePattern>() {
                package_properties.push(pat, vals.clone());
            }
        }
        let mut package_accept_restrict = RuleTable::default();
        let mut conf_global_restrict = Vec::new();
        for (raw, vals) in &config.user_package_accept_restrict {
            if raw.trim() == "*/*" {
                conf_global_restrict.extend(vals.iter().cloned());
            } else if let Ok(pat) = raw.parse::<PackagePattern>() {
                package_accept_restrict.push(pat, vals.clone());
            }
        }
        let mut user_package_env = RuleTable::default();
        insert_pair_rules(&mut user_package_env, &config.user_package_env);

        let defaults_accept_keywords = stack_atom_lists(&[&defaults_accept_keywords_raw], false);
        let global_accept_keywords = split_var("ACCEPT_KEYWORDS");
        let env_accept_keywords = config
            .env_overrides
            .get("ACCEPT_KEYWORDS")
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        let build_accept = |key: &str, default: &str, conf_global: Vec<String>| -> Vec<String> {
            let mut out: Vec<String> = config
                .var(key)
                .unwrap_or(default)
                .split_whitespace()
                .map(str::to_owned)
                .collect();
            if !conf_global.is_empty() {
                out.extend(conf_global);
                if let Some(env_val) = config.env_overrides.get(key) {
                    out.extend(env_val.split_whitespace().map(str::to_owned));
                }
            }
            out
        };
        let global_accept_license = build_accept("ACCEPT_LICENSE", "* -@EULA", conf_global_license);
        let global_accept_properties =
            build_accept("ACCEPT_PROPERTIES", "*", conf_global_properties);
        let global_accept_restrict = build_accept("ACCEPT_RESTRICT", "*", conf_global_restrict);

        let pre_env_vars = config.pre_env_vars();
        let pre_env_features = config.pre_env_features();
        let env_features = config
            .env_overrides
            .get("FEATURES")
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        let pre_env_allow_test = pre_env_vars
            .get("ALLOW_TEST")
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        let env_allow_test = config
            .env_overrides
            .get("ALLOW_TEST")
            .map(|s| s.split_whitespace().map(str::to_owned).collect());

        Self {
            arch,
            use_order,
            use_expand,
            use_expand_unprefixed,
            use_expand_hidden,
            use_expand_hidden_values,
            profile_iuse_effective,
            profile_defaults,
            make_conf: config.make_conf.clone(),
            conf_global_package_use,
            env_overrides: config.env_overrides.clone(),
            pre_env_features,
            env_features,
            pre_env_allow_test,
            env_allow_test,
            defaults_accept_keywords,
            global_accept_keywords,
            env_accept_keywords,
            global_accept_license,
            global_accept_properties,
            global_accept_restrict,
            license_groups: config.license_groups.clone(),
            repo_masters,
            repo_tables,
            profile_mods,
            effective_masks,
            effective_unmasks,
            profile_ebuild_keywords,
            profile_package_keywords,
            user_package_use,
            user_package_keywords,
            package_license,
            package_properties,
            package_accept_restrict,
            user_package_env,
            env_files: config.env_files.clone(),
        }
    }

    /// Profile-level implicit `IUSE_EFFECTIVE` baseline (for normalizing legacy
    /// VDB entries lacking an `IUSE_EFFECTIVE` file).
    pub fn profile_iuse_effective(&self) -> &BTreeSet<String> {
        &self.profile_iuse_effective
    }

    /// Effective `FEATURES` for `pkg` with Portage `env > pkg > conf`
    /// precedence (pre-env `FEATURES` stacked with matching
    /// `/etc/portage/package.env` `FEATURES`, then process-env `FEATURES`
    /// re-applied last).
    pub fn pkg_features(&self, pkg: &PkgMeta<'_>) -> BTreeSet<String> {
        let env_maps = self.matching_env_maps(pkg);
        self.pkg_features_cow(&env_maps).into_owned()
    }

    fn pkg_features_cow(
        &self,
        env_maps: &[&BTreeMap<String, String>],
    ) -> std::borrow::Cow<'_, BTreeSet<String>> {
        let has_pkg_features = env_maps.iter().any(|m| m.contains_key("FEATURES"));
        if !has_pkg_features && self.env_features.is_empty() {
            return std::borrow::Cow::Borrowed(&self.pre_env_features);
        }
        let mut features = self.pre_env_features.clone();
        for vars in env_maps {
            if let Some(f) = vars.get("FEATURES") {
                apply_simple_incremental(&mut features, f.split_whitespace());
            }
        }
        if !self.env_features.is_empty() {
            apply_simple_incremental(&mut features, self.env_features.iter().map(String::as_str));
        }
        std::borrow::Cow::Owned(features)
    }

    /// Evaluates effective USE flags for `pkg` per PMS `USE_ORDER`,
    /// `USE_EXPAND`, `IUSE_EFFECTIVE`, `use.{force,mask,stable.*}`, and
    /// `package.use.*`.
    pub fn eval_use(&self, pkg: &PkgMeta<'_>) -> EffectiveUse {
        let explicit_iuse: BTreeSet<String> = pkg.iuse.iter().map(|e| e.flag.clone()).collect();
        let env_maps = self.matching_env_maps(pkg);
        let pkg_features = self.pkg_features_cow(&env_maps);

        let stable = self.is_stable(pkg);
        let forced_raw = self.compute_modifier(pkg, stable, true);
        let masked_raw = self.compute_modifier(pkg, stable, false);

        let mut iuse_effective = explicit_iuse.clone();
        let eapi_num = pkg.eapi.parse::<u32>().unwrap_or(0);
        let hidden_prefixes: Vec<String> = if eapi_num < 5 {
            self.use_expand_hidden
                .iter()
                .map(|v| format!("{}_", v.to_ascii_lowercase()))
                .collect()
        } else {
            Vec::new()
        };
        if eapi_num >= 5 {
            iuse_effective.extend(self.profile_iuse_effective.iter().cloned());
        } else {
            if let Some(arch) = &self.arch {
                iuse_effective.insert(arch.clone());
            }
            iuse_effective.extend(self.use_expand_hidden_values.iter().cloned());
            iuse_effective.extend(forced_raw.iter().cloned());
            iuse_effective.extend(masked_raw.iter().cloned());
            iuse_effective.insert("build".to_owned());
            iuse_effective.insert("bootstrap".to_owned());
        }

        let mut flags = self.eval_use_layers(
            pkg,
            stable,
            &pkg_features,
            &env_maps,
            &iuse_effective,
            false,
        );
        if !hidden_prefixes.is_empty() {
            // Ensure any EAPI < 5 hidden USE_EXPAND flag enabled via profile/conf/env
            // is also present in `iuse_effective` so `enabled ⊆ iuse_effective` holds
            // and `RESTRICT="kernel_linux? ( test )"` evaluates accurately.
            for f in &flags {
                if hidden_prefixes.iter().any(|p| f.starts_with(p)) {
                    iuse_effective.insert(f.clone());
                }
            }
        }

        // Portage `config.py:2126-2156`: evaluate `RESTRICT`/`PROPERTIES` against
        // the full first-pass USE set; when `FEATURES=test` and `RESTRICT` disables
        // tests (not exempted by `ALLOW_TEST`), inject `-test` into `pkginternal`
        // and re-evaluate layers so explicit `defaults`/`conf`/`pkg`/`env` `USE=test`
        // still overrides `RESTRICT=test`.
        if pkg_features.contains("test") {
            let mut probe = flags.clone();
            probe.extend(forced_raw.iter().cloned());
            if let Some(arch) = &self.arch {
                probe.insert(arch.clone());
            }
            probe.retain(|f| !masked_raw.contains(f));
            if self.restrict_disables_test(pkg, &probe, &iuse_effective, &env_maps) {
                flags = self.eval_use_layers(
                    pkg,
                    stable,
                    &pkg_features,
                    &env_maps,
                    &iuse_effective,
                    true,
                );
            }
        }

        flags.extend(forced_raw.iter().cloned());
        if let Some(arch) = &self.arch {
            flags.insert(arch.clone());
        }
        flags.retain(|f| !masked_raw.contains(f));

        let enabled: BTreeSet<String> = flags
            .into_iter()
            .filter(|f| iuse_effective.contains(f))
            .collect();
        let forced: BTreeSet<String> = forced_raw
            .into_iter()
            .filter(|f| iuse_effective.contains(f))
            .collect();
        let masked: BTreeSet<String> = masked_raw
            .into_iter()
            .filter(|f| iuse_effective.contains(f))
            .collect();
        EffectiveUse {
            enabled,
            iuse: explicit_iuse,
            iuse_effective,
            forced,
            masked,
        }
    }

    fn eval_use_layers(
        &self,
        pkg: &PkgMeta<'_>,
        stable: bool,
        pkg_features: &BTreeSet<String>,
        env_maps: &[&BTreeMap<String, String>],
        iuse_effective: &BTreeSet<String>,
        pkginternal_disable_test: bool,
    ) -> BTreeSet<String> {
        let mut flags = BTreeSet::new();
        for layer in self.use_order.iter().rev() {
            match layer.as_str() {
                "env.d" => {}
                "repo" => {
                    // Per Portage `config.py:1919-1960`: stack `[direct_masters..., repo]`
                    // `<repo>/profiles/make.defaults`, `use.stable`, `package.use`, and
                    // `package.use.stable` into one `"repo"` layer map and apply it.
                    let mut repo_maps: Vec<BTreeMap<String, String>> = Vec::new();
                    for rt in self.repo_chain(pkg.repo) {
                        let mut d = rt.make_defaults.clone();
                        let mut extra_use: Vec<String> = Vec::new();
                        if stable && !rt.use_stable.is_empty() {
                            extra_use.extend(rt.use_stable.iter().cloned());
                        }
                        for tokens in rt.package_use.matches(pkg) {
                            extra_use.extend(tokens.iter().filter(|t| !t.ends_with(':')).cloned());
                        }
                        if stable && !rt.package_use_stable.is_empty() {
                            for tokens in rt.package_use_stable.matches(pkg) {
                                extra_use
                                    .extend(tokens.iter().filter(|t| !t.ends_with(':')).cloned());
                            }
                        }
                        if !extra_use.is_empty() {
                            let joined = extra_use.join(" ");
                            d.entry("USE".to_owned())
                                .and_modify(|cur| {
                                    cur.push(' ');
                                    cur.push_str(&joined);
                                })
                                .or_insert(joined);
                        }
                        if !d.is_empty() {
                            repo_maps.push(d);
                        }
                    }
                    if repo_maps.len() == 1 {
                        self.apply_var_map(&mut flags, &repo_maps[0], &[], iuse_effective);
                    } else if !repo_maps.is_empty() {
                        let refs: Vec<&BTreeMap<String, String>> = repo_maps.iter().collect();
                        let stacked = stack_env_maps(&refs);
                        self.apply_var_map(&mut flags, &stacked, &[], iuse_effective);
                    }
                }
                "features" => {
                    if pkg_features.contains("test") {
                        flags.insert("test".to_owned());
                    }
                }
                "pkginternal" => {
                    for entry in pkg.iuse {
                        match entry.default {
                            Some(true) => {
                                flags.insert(entry.flag.clone());
                            }
                            Some(false) => {
                                flags.remove(&entry.flag);
                            }
                            None => {}
                        }
                    }
                    if pkginternal_disable_test {
                        flags.remove("test");
                    }
                }
                "defaults" => {
                    // Per Portage `config.py:1933-1988,2822-2860,2938-2942`:
                    // interleave each profile's translated `make.defaults` USE
                    // tokens, EAPI 9 `use.stable`, `package.use`, and EAPI 9
                    // `package.use.stable` inside `"defaults"`.
                    for prof in &self.profile_defaults {
                        if !prof.make_defaults_tokens.is_empty() {
                            apply_use_tokens(
                                &mut flags,
                                &prof.make_defaults_tokens,
                                iuse_effective,
                            );
                        }
                        if stable && !prof.use_stable.is_empty() {
                            apply_use_tokens(&mut flags, &prof.use_stable, iuse_effective);
                        }
                        let apply_prof_pkg = |flags: &mut BTreeSet<String>, tokens: &[String]| {
                            if prof.allow_colon_syntax {
                                apply_use_tokens(
                                    flags,
                                    &expand_colon_syntax(tokens),
                                    iuse_effective,
                                );
                            } else {
                                let plain: Vec<String> = tokens
                                    .iter()
                                    .filter(|t| !t.ends_with(':'))
                                    .cloned()
                                    .collect();
                                apply_use_tokens(flags, &plain, iuse_effective);
                            }
                        };
                        if !prof.package_use.is_empty() {
                            for tokens in prof.package_use.matches(pkg) {
                                apply_prof_pkg(&mut flags, tokens);
                            }
                        }
                        if stable && !prof.package_use_stable.is_empty() {
                            for tokens in prof.package_use_stable.matches(pkg) {
                                apply_prof_pkg(&mut flags, tokens);
                            }
                        }
                    }
                }
                "conf" => {
                    let extra: Vec<&Vec<String>> = self.conf_global_package_use.iter().collect();
                    self.apply_var_map(&mut flags, &self.make_conf, &extra, iuse_effective);
                }
                "pkg" => {
                    // Per Portage `config.py:2052-2066,2287-2324,2876-3005`:
                    // stack matching `package.env` files into one layer dict,
                    // apply `USE_EXPAND_UNPREFIXED`, then `package.env` `USE` +
                    // `package.use`, then `package.env` `USE_EXPAND`.
                    let pkg_use = self.user_package_use.matches(pkg);
                    if env_maps.is_empty() {
                        for tokens in pkg_use {
                            apply_use_tokens(
                                &mut flags,
                                &expand_colon_syntax(tokens),
                                iuse_effective,
                            );
                        }
                    } else if env_maps.len() == 1 {
                        self.apply_var_map(&mut flags, env_maps[0], &pkg_use, iuse_effective);
                    } else {
                        let stacked = stack_env_maps(env_maps);
                        self.apply_var_map(&mut flags, &stacked, &pkg_use, iuse_effective);
                    }
                }
                "env" => {
                    self.apply_var_map(&mut flags, &self.env_overrides, &[], iuse_effective);
                }
                _ => {}
            }
        }
        flags
    }

    fn compute_modifier(&self, pkg: &PkgMeta<'_>, stable: bool, force: bool) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for rt in self.repo_chain(pkg.repo) {
            let layer = if force { &rt.mods.force } else { &rt.mods.mask };
            layer.apply(pkg, stable, &mut out);
        }
        for prof in &self.profile_mods {
            let layer = if force { &prof.force } else { &prof.mask };
            layer.apply(pkg, stable, &mut out);
        }
        out
    }

    fn apply_var_map(
        &self,
        flags: &mut BTreeSet<String>,
        map: &BTreeMap<String, String>,
        extra_use: &[&Vec<String>],
        iuse_effective: &BTreeSet<String>,
    ) {
        // Per Portage `config.py:2876-3005`, non-defaults layers apply:
        // 1. `USE_EXPAND_UNPREFIXED` (incremental add/remove),
        // 2. `USE` (followed by `extra_use`, e.g. `package.use` in `"pkg"`),
        // 3. `USE_EXPAND` (non-incremental vars wipe their prefix and ignore
        //    invalid `-`/`+` tokens; incremental vars support `-*`/`-tok`/`tok`).
        for k in &self.use_expand_unprefixed {
            let Some(v) = map.get(k) else {
                continue;
            };
            for tok in v.split_whitespace() {
                if let Some(neg) = tok.strip_prefix('-') {
                    flags.remove(neg);
                } else if !tok.starts_with('+') {
                    flags.insert(tok.to_owned());
                }
            }
        }
        if let Some(u) = map.get("USE") {
            let toks: Vec<String> = u.split_whitespace().map(str::to_owned).collect();
            apply_use_tokens(flags, &toks, iuse_effective);
        }
        for tokens in extra_use {
            apply_use_tokens(flags, &expand_colon_syntax(tokens), iuse_effective);
        }
        for var in &self.use_expand {
            let Some(val) = map.get(var) else {
                continue;
            };
            let prefix = format!("{}_", var.to_ascii_lowercase());
            let incremental = INCREMENTALS.contains(&var.as_str());
            if !incremental {
                flags.retain(|f| !f.starts_with(&prefix));
            }
            for mut tok in val.split_whitespace() {
                if let Some(rest) = tok.strip_prefix('+') {
                    if !incremental || rest.is_empty() {
                        continue;
                    }
                    tok = rest;
                }
                if let Some(neg) = tok.strip_prefix('-') {
                    if !incremental {
                        continue;
                    }
                    if neg == "*" {
                        flags.retain(|f| !f.starts_with(&prefix));
                    } else {
                        flags.remove(&format!("{prefix}{neg}"));
                    }
                    continue;
                }
                flags.insert(format!("{prefix}{tok}"));
            }
        }
    }

    /// Direct-only repository inheritance chain (`[direct masters..., repo]`),
    /// matching Portage `repository/config.py:1234-1296` (non-transitive).
    fn repo_chain<'a>(&'a self, repo: Option<&str>) -> Vec<&'a RepoUseTables> {
        let Some(name) = repo else {
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        if let Some(masters) = self.repo_masters.get(name) {
            for m in masters {
                if seen.insert(m.as_str())
                    && let Some(rt) = self.repo_tables.get(m)
                {
                    out.push(rt);
                }
            }
        }
        if seen.insert(name)
            && let Some(rt) = self.repo_tables.get(name)
        {
            out.push(rt);
        }
        out
    }

    fn matching_env_maps<'a>(&'a self, pkg: &PkgMeta<'_>) -> Vec<&'a BTreeMap<String, String>> {
        let mut out = Vec::new();
        for names in self.user_package_env.matches(pkg) {
            for name in names {
                if let Some(map) = self.env_files.get(name) {
                    out.push(map);
                }
            }
        }
        out
    }

    fn restrict_disables_test(
        &self,
        pkg: &PkgMeta<'_>,
        flags: &BTreeSet<String>,
        iuse_effective: &BTreeSet<String>,
        env_maps: &[&BTreeMap<String, String>],
    ) -> bool {
        let mut allow_test = self.pre_env_allow_test.clone();
        for map in env_maps {
            if let Some(raw) = map.get("ALLOW_TEST") {
                allow_test = raw.split_whitespace().map(str::to_owned).collect();
            }
        }
        if let Some(env_at) = &self.env_allow_test {
            allow_test = env_at.clone();
        }
        if pkg.restrict.trim().is_empty() || allow_test.iter().any(|x| x == "all") {
            return false;
        }
        let filtered: BTreeSet<String> = flags
            .iter()
            .filter(|f| iuse_effective.contains(*f))
            .cloned()
            .collect();
        let restrict = eval_string_expr(pkg.restrict, &filtered);
        if !restrict.contains("test") {
            return false;
        }
        let props = eval_string_expr(pkg.properties, &filtered);
        let allow_net = props.contains("test_network") && allow_test.iter().any(|x| x == "network");
        let allow_priv =
            props.contains("test_privileged") && allow_test.iter().any(|x| x == "privileged");
        !allow_net && !allow_priv
    }

    /// Returns a `/etc/portage/package.use` atom for `pkg` guaranteed not to be
    /// shadowed by any more-specific matching rule in `user_package_use`.
    pub fn non_shadowed_use_atom(&self, pkg: &PkgMeta<'_>, base_atom: String) -> String {
        self.user_package_use.non_shadowed_atom(pkg, base_atom)
    }

    /// Returns a `/etc/portage/package.accept_keywords` atom for `pkg`
    /// guaranteed not to be shadowed by any more-specific matching rule.
    pub fn non_shadowed_keyword_atom(&self, pkg: &PkgMeta<'_>, base_atom: String) -> String {
        self.user_package_keywords.non_shadowed_atom(pkg, base_atom)
    }

    /// Returns a `/etc/portage/package.license` atom for `pkg` guaranteed not
    /// to be shadowed by any more-specific matching rule.
    pub fn non_shadowed_license_atom(&self, pkg: &PkgMeta<'_>, base_atom: String) -> String {
        self.package_license.non_shadowed_atom(pkg, base_atom)
    }
}
