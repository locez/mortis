//! PMS `USE_ORDER`, `USE_EXPAND`, `IUSE_EFFECTIVE`, cascading `use.{force,mask}`
//! / `package.use.*`, `REQUIRED_USE`, `ACCEPT_LICENSE`, `ACCEPT_KEYWORDS`,
//! `package.mask`/`unmask`, and `package.env` evaluation.

mod compile;
pub(crate) mod rules;
mod updates;
mod visibility;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;

use mortis_pms::{Cpv, IuseEntry, Keyword, PatternOptions, Slot};

use crate::config::{DEFAULT_USE_ORDER, INCREMENTALS, PortageConfig, eval_env_file_sequence};

pub use rules::{collect_license_names, eval_token_expr, expand_colon_syntax};
pub use visibility::KeywordStatus;

use compile::{
    compile_package_licenses, compile_profile_tables, compile_repo_and_mask_tables,
    insert_merged_pair_rules, parse_rule_pattern,
};
use rules::{
    RepoUseTables, RuleTable, UseModifiers, apply_simple_incremental, apply_strict_use_flags,
    apply_use_tokens, calc_profile_iuse_effective, eval_string_expr,
    insert_pair_rules_with_options, stack_env_maps,
};
use updates::RuleUpdates;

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
    /// Multi-instance binary package `BUILD_ID`, if known.
    pub build_id: Option<u64>,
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
    arch_list: Vec<String>,
    use_order: Vec<String>,
    use_expand: Vec<String>,
    use_expand_unprefixed: Vec<String>,
    use_expand_hidden: Vec<String>,
    use_expand_hidden_values: BTreeSet<String>,
    profile_iuse_effective: BTreeSet<String>,
    profile_defaults: Vec<ProfileDefaults>,
    make_globals: BTreeMap<String, String>,
    make_conf: BTreeMap<String, String>,
    conf_global_package_use: Vec<Vec<String>>,
    env_overrides: BTreeMap<String, String>,
    pre_env_features: BTreeSet<String>,
    env_features: Vec<String>,
    pre_env_allow_test: Option<Vec<String>>,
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
    env_expand_map: BTreeMap<String, String>,
    env_file_sources: BTreeMap<String, (PathBuf, String)>,
    profile_only_vars: BTreeSet<String>,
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
        let use_order: Vec<String> = config
            .var("USE_ORDER")
            .unwrap_or(DEFAULT_USE_ORDER)
            .split(':')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        let make_globals = if use_order.iter().any(|l| l == "globals") {
            config.make_globals.clone()
        } else {
            BTreeMap::new()
        };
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

        let arch_list = split_var("PORTAGE_ARCHLIST");
        let pre_env_vars = config.pre_env_vars();
        let pre_env_features = config.pre_env_features();
        let rule_updates = RuleUpdates::from_config(config);

        let repo_masters: HashMap<String, Vec<String>> = config
            .repos
            .iter()
            .map(|r| (r.name.clone(), r.masters.clone()))
            .collect();
        let (repo_tables, effective_masks, effective_unmasks) =
            compile_repo_and_mask_tables(config, &repo_masters, &pre_env_features, &rule_updates);
        let compiled_profiles =
            compile_profile_tables(config, &use_expand, &use_expand_unprefixed, &rule_updates);
        let (package_license, conf_global_license) =
            compile_package_licenses(config, &rule_updates);

        let user_no_use_opts = PatternOptions::user_config_no_use();
        let user_opts = PatternOptions::user_config();

        // Any remaining `*/*` entries (from synthetic `PortageConfig` structs that
        // bypassed `PortageConfig::load`) are promoted into `"conf"` here.
        let mut user_package_use = RuleTable::default();
        let mut conf_global_package_use = Vec::new();
        for (raw, vals) in &config.user_package_use {
            if raw.trim() == "*/*" {
                conf_global_package_use.push(vals.clone());
            } else if let Some(pat) =
                parse_rule_pattern(raw, user_no_use_opts, None, Some(&rule_updates))
            {
                user_package_use.push(pat, vals.clone());
            }
        }

        let mut user_package_keywords = RuleTable::default();
        insert_merged_pair_rules(
            &mut user_package_keywords,
            &config.user_package_keywords,
            user_no_use_opts,
            None,
            Some(&rule_updates),
        );

        let mut package_properties = RuleTable::default();
        let mut conf_global_properties = Vec::new();
        for (raw, vals) in &config.user_package_properties {
            if raw.trim() == "*/*" {
                conf_global_properties.extend(vals.iter().cloned());
            } else if let Some(pat) = parse_rule_pattern(raw, user_opts, None, Some(&rule_updates))
            {
                package_properties.push(pat, vals.clone());
            }
        }
        let mut package_accept_restrict = RuleTable::default();
        let mut conf_global_restrict = Vec::new();
        for (raw, vals) in &config.user_package_accept_restrict {
            if raw.trim() == "*/*" {
                conf_global_restrict.extend(vals.iter().cloned());
            } else if let Some(pat) = parse_rule_pattern(raw, user_opts, None, Some(&rule_updates))
            {
                package_accept_restrict.push(pat, vals.clone());
            }
        }
        let mut user_package_env = RuleTable::default();
        insert_pair_rules_with_options(
            &mut user_package_env,
            &config.user_package_env,
            user_opts,
            None,
            Some(&rule_updates),
        );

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

        let env_features = config
            .env_overrides
            .get("FEATURES")
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        let pre_env_allow_test = pre_env_vars
            .get("ALLOW_TEST")
            .map(|s| s.split_whitespace().map(str::to_owned).collect());
        let env_allow_test = config
            .env_overrides
            .get("ALLOW_TEST")
            .map(|s| s.split_whitespace().map(str::to_owned).collect());

        Self {
            arch,
            arch_list,
            use_order,
            use_expand,
            use_expand_unprefixed,
            use_expand_hidden,
            use_expand_hidden_values,
            profile_iuse_effective,
            profile_defaults: compiled_profiles.profile_defaults,
            make_globals,
            make_conf: config.make_conf.clone(),
            conf_global_package_use,
            env_overrides: config.env_overrides.clone(),
            pre_env_features,
            env_features,
            pre_env_allow_test,
            env_allow_test,
            defaults_accept_keywords: compiled_profiles.defaults_accept_keywords,
            global_accept_keywords,
            env_accept_keywords,
            global_accept_license,
            global_accept_properties,
            global_accept_restrict,
            license_groups: config.license_groups.clone(),
            repo_masters,
            repo_tables,
            profile_mods: compiled_profiles.profile_mods,
            effective_masks,
            effective_unmasks,
            profile_ebuild_keywords: compiled_profiles.profile_ebuild_keywords,
            profile_package_keywords: compiled_profiles.profile_package_keywords,
            user_package_use,
            user_package_keywords,
            package_license,
            package_properties,
            package_accept_restrict,
            user_package_env,
            env_files: config.env_files.clone(),
            env_expand_map: config.env_expand_map.clone(),
            env_file_sources: config.env_file_sources.clone(),
            profile_only_vars: config.profile_only_vars.clone(),
        }
    }

    /// Profile-level implicit `IUSE_EFFECTIVE` baseline (for normalizing legacy
    /// VDB entries lacking an `IUSE_EFFECTIVE` file).
    pub fn profile_iuse_effective(&self) -> &BTreeSet<String> {
        &self.profile_iuse_effective
    }

    /// Effective `FEATURES` for `pkg` with Portage `env > pkg > conf > defaults > globals > repo`
    /// precedence (pre-env `FEATURES` including `<repo>/profiles/make.defaults`,
    /// stacked with matching `/etc/portage/package.env` `FEATURES`, then
    /// process-env `FEATURES` re-applied last).
    pub fn pkg_features(&self, pkg: &PkgMeta<'_>) -> BTreeSet<String> {
        let env_maps = self.matching_env_maps(pkg);
        let repo_rt = pkg.repo.and_then(|r| self.repo_tables.get(r));
        self.pkg_features_cow(repo_rt, &env_maps).into_owned()
    }

    fn pkg_features_cow<'a>(
        &'a self,
        repo_rt: Option<&'a RepoUseTables>,
        env_maps: &[BTreeMap<String, String>],
    ) -> std::borrow::Cow<'a, BTreeSet<String>> {
        let base = repo_rt
            .and_then(|rt| rt.pre_env_features.as_ref())
            .unwrap_or(&self.pre_env_features);
        let has_pkg_features = env_maps.iter().any(|m| m.contains_key("FEATURES"));
        if !has_pkg_features && self.env_features.is_empty() {
            return std::borrow::Cow::Borrowed(base);
        }
        let mut features = base.clone();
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
        let repo_rt = pkg.repo.and_then(|r| self.repo_tables.get(r));
        let pkg_features = self.pkg_features_cow(repo_rt, &env_maps);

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
            // Per Portage `config.py:2372`: include `PORTAGE_ARCHLIST`
            // (`profiles/arch.list`) in EAPI < 5 implicit IUSE.
            iuse_effective.extend(self.arch_list.iter().cloned());
            iuse_effective.extend(self.use_expand_hidden_values.iter().cloned());
            iuse_effective.extend(forced_raw.iter().cloned());
            iuse_effective.extend(masked_raw.iter().cloned());
            iuse_effective.insert("build".to_owned());
            iuse_effective.insert("bootstrap".to_owned());
        }

        let mut flags = self.eval_use_layers(
            pkg,
            repo_rt,
            stable,
            &pkg_features,
            &env_maps,
            &explicit_iuse,
            &iuse_effective,
            &masked_raw,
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
            if self.restrict_disables_test(pkg, repo_rt, &probe, &iuse_effective, &env_maps) {
                flags = self.eval_use_layers(
                    pkg,
                    repo_rt,
                    stable,
                    &pkg_features,
                    &env_maps,
                    &explicit_iuse,
                    &iuse_effective,
                    &masked_raw,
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

    #[allow(clippy::too_many_arguments)]
    fn eval_use_layers(
        &self,
        pkg: &PkgMeta<'_>,
        repo_rt: Option<&RepoUseTables>,
        stable: bool,
        pkg_features: &BTreeSet<String>,
        env_maps: &[BTreeMap<String, String>],
        explicit_iuse: &BTreeSet<String>,
        iuse_effective: &BTreeSet<String>,
        masked_raw: &BTreeSet<String>,
        pkginternal_disable_test: bool,
    ) -> BTreeSet<String> {
        let eff_use_expand = repo_rt
            .and_then(|rt| rt.use_expand.as_deref())
            .unwrap_or(&self.use_expand);
        let eff_unprefixed = repo_rt
            .and_then(|rt| rt.use_expand_unprefixed.as_deref())
            .unwrap_or(&self.use_expand_unprefixed);
        let mut flags = BTreeSet::new();
        for layer in self.use_order.iter().rev() {
            match layer.as_str() {
                "env.d" => {}
                "globals" => {
                    if !self.make_globals.is_empty() {
                        apply_var_map(
                            &mut flags,
                            &self.make_globals,
                            &[],
                            explicit_iuse,
                            eff_use_expand,
                            eff_unprefixed,
                        );
                    }
                }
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
                            extra_use.extend(tokens.iter().cloned());
                        }
                        if stable && !rt.package_use_stable.is_empty() {
                            for tokens in rt.package_use_stable.matches(pkg) {
                                extra_use.extend(tokens.iter().cloned());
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
                        apply_var_map(
                            &mut flags,
                            &repo_maps[0],
                            &[],
                            explicit_iuse,
                            eff_use_expand,
                            eff_unprefixed,
                        );
                    } else if !repo_maps.is_empty() {
                        let stacked = stack_env_maps(&repo_maps);
                        apply_var_map(
                            &mut flags,
                            &stacked,
                            &[],
                            explicit_iuse,
                            eff_use_expand,
                            eff_unprefixed,
                        );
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
                            apply_use_tokens(&mut flags, &prof.make_defaults_tokens, explicit_iuse);
                        }
                        if stable && !prof.use_stable.is_empty() {
                            apply_strict_use_flags(
                                &mut flags,
                                prof.use_stable.iter().map(String::as_str),
                            );
                        }
                        if !prof.package_use.is_empty() {
                            for tokens in prof.package_use.matches(pkg) {
                                apply_strict_use_flags(
                                    &mut flags,
                                    tokens.iter().map(String::as_str),
                                );
                            }
                        }
                        if stable && !prof.package_use_stable.is_empty() {
                            for tokens in prof.package_use_stable.matches(pkg) {
                                apply_strict_use_flags(
                                    &mut flags,
                                    tokens.iter().map(String::as_str),
                                );
                            }
                        }
                    }
                }
                "conf" => {
                    let extra: Vec<&Vec<String>> = self.conf_global_package_use.iter().collect();
                    apply_var_map(
                        &mut flags,
                        &self.make_conf,
                        &extra,
                        explicit_iuse,
                        eff_use_expand,
                        eff_unprefixed,
                    );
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
                                explicit_iuse,
                            );
                        }
                    } else if env_maps.len() == 1 {
                        apply_var_map(
                            &mut flags,
                            &env_maps[0],
                            &pkg_use,
                            explicit_iuse,
                            eff_use_expand,
                            eff_unprefixed,
                        );
                    } else {
                        let stacked = stack_env_maps(env_maps);
                        apply_var_map(
                            &mut flags,
                            &stacked,
                            &pkg_use,
                            explicit_iuse,
                            eff_use_expand,
                            eff_unprefixed,
                        );
                    }
                }
                "env" => {
                    apply_var_map(
                        &mut flags,
                        &self.env_overrides,
                        &[],
                        explicit_iuse,
                        eff_use_expand,
                        eff_unprefixed,
                    );
                }
                _ => {}
            }
        }
        // Per Portage `config.py:2250-2263`: expand any surviving `prefix_*`
        // wildcard (when zero explicit `IUSE` flags matched `prefix_`) against
        // `iuse_effective \ usemask` for matching `USE_EXPAND` prefixes.
        for var in eff_use_expand {
            let prefix = format!("{}_", var.to_ascii_lowercase());
            let wild = format!("{prefix}*");
            if flags.contains(&wild) {
                for cand in iuse_effective {
                    if cand.starts_with(&prefix) && !masked_raw.contains(cand) {
                        flags.insert(cand.clone());
                    }
                }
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

    fn matching_env_maps(&self, pkg: &PkgMeta<'_>) -> Vec<BTreeMap<String, String>> {
        let mut names = Vec::new();
        for group in self.user_package_env.matches(pkg) {
            for name in group {
                names.push(name.as_str());
            }
        }
        eval_env_file_sequence(
            &names,
            &self.env_files,
            &self.env_file_sources,
            &self.env_expand_map,
            &self.profile_only_vars,
        )
    }

    fn restrict_disables_test(
        &self,
        pkg: &PkgMeta<'_>,
        repo_rt: Option<&RepoUseTables>,
        flags: &BTreeSet<String>,
        iuse_effective: &BTreeSet<String>,
        env_maps: &[BTreeMap<String, String>],
    ) -> bool {
        let mut allow_test = self
            .pre_env_allow_test
            .as_ref()
            .or_else(|| repo_rt.and_then(|rt| rt.allow_test.as_ref()))
            .cloned()
            .unwrap_or_default();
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

fn apply_var_map(
    flags: &mut BTreeSet<String>,
    map: &BTreeMap<String, String>,
    extra_use: &[&Vec<String>],
    explicit_iuse: &BTreeSet<String>,
    use_expand: &[String],
    use_expand_unprefixed: &[String],
) {
    // Per Portage `config.py:2876-3005`, non-defaults layers apply:
    // 1. `USE_EXPAND_UNPREFIXED` (incremental add/remove),
    // 2. `USE` (followed by `extra_use`, e.g. `package.use` in `"pkg"`),
    // 3. `USE_EXPAND` (non-incremental vars wipe their prefix and ignore
    //    invalid `-`/`+` tokens; incremental vars support `-*`/`-tok`/`tok`).
    for k in use_expand_unprefixed {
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
        apply_use_tokens(flags, &toks, explicit_iuse);
    }
    for tokens in extra_use {
        apply_use_tokens(flags, &expand_colon_syntax(tokens), explicit_iuse);
    }
    for var in use_expand {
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

#[cfg(test)]
#[path = "compile_tests.rs"]
mod compile_tests;
