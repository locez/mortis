//! PMS `USE_ORDER`, `USE_EXPAND`, `IUSE_EFFECTIVE`, cascading `use.{force,mask}`
//! / `package.use.*`, `REQUIRED_USE`, `ACCEPT_LICENSE`, `ACCEPT_KEYWORDS`,
//! `package.mask`/`unmask`, and `package.env` evaluation.

mod rules;
mod visibility;

use std::collections::{BTreeMap, BTreeSet, HashMap};

use mortis_pms::{Cpv, IuseEntry, Keyword, PackagePattern, Slot};

use crate::cache::RepoPkg;
use crate::config::{DEFAULT_USE_ORDER, INCREMENTALS, PortageConfig};
use crate::packages::BinpkgEntry;
use crate::vdb::VdbPkg;

pub use rules::{collect_license_names, expand_colon_syntax};
pub use visibility::KeywordStatus;

use rules::{
    MaskEntry, RepoUseTables, RuleTable, UseModifiers, apply_simple_incremental, apply_use_tokens,
    calc_profile_iuse_effective, eval_string_expr, insert_mask_rules, insert_pair_rules,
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

impl<'a> From<&'a RepoPkg> for PkgMeta<'a> {
    fn from(p: &'a RepoPkg) -> Self {
        Self {
            cpv: &p.cpv,
            slot: &p.slot,
            repo: Some(&p.repo),
            eapi: &p.eapi,
            keywords: &p.keywords,
            iuse: &p.iuse,
            restrict: &p.restrict,
            properties: &p.properties,
            license: &p.license,
        }
    }
}

impl<'a> From<&'a VdbPkg> for PkgMeta<'a> {
    fn from(p: &'a VdbPkg) -> Self {
        Self {
            cpv: &p.cpv,
            slot: &p.slot,
            repo: (!p.repo.is_empty()).then_some(p.repo.as_str()),
            eapi: &p.eapi,
            keywords: &p.keywords,
            iuse: &p.iuse,
            restrict: &p.restrict,
            properties: &p.properties,
            license: &p.license,
        }
    }
}

impl<'a> From<&'a BinpkgEntry> for PkgMeta<'a> {
    fn from(p: &'a BinpkgEntry) -> Self {
        Self {
            cpv: &p.cpv,
            slot: &p.slot,
            repo: (!p.repo.is_empty()).then_some(p.repo.as_str()),
            eapi: &p.eapi,
            keywords: &p.keywords,
            iuse: &p.iuse,
            restrict: &p.restrict,
            properties: &p.properties,
            license: &p.license,
        }
    }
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

/// Package `REQUIRED_USE` failed under its effective USE flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredUseFailure {
    /// Raw `REQUIRED_USE` expression that failed.
    pub expr: String,
}

/// Pre-indexed evaluator for Portage USE flags, masks, keywords, licenses,
/// `REQUIRED_USE`, and per-package `FEATURES`.
#[derive(Debug)]
pub struct UseEvaluator {
    arch: Option<String>,
    use_order: Vec<String>,
    use_expand: Vec<String>,
    use_expand_unprefixed: Vec<String>,
    use_expand_hidden: Vec<String>,
    profile_iuse_effective: BTreeSet<String>,
    defaults_use_tokens: Vec<String>,
    make_conf: BTreeMap<String, String>,
    env_overrides: BTreeMap<String, String>,
    global_features: BTreeSet<String>,
    allow_test: Vec<String>,
    global_accept_keywords: Vec<String>,
    env_accept_keywords: Vec<String>,
    global_accept_license: Vec<String>,
    license_groups: BTreeMap<String, Vec<String>>,
    repo_masters: HashMap<String, Vec<String>>,
    repo_tables: HashMap<String, RepoUseTables>,
    profile_mods: Vec<UseModifiers>,
    profile_package_use: RuleTable<Vec<String>>,
    profile_package_mask: RuleTable<MaskEntry>,
    profile_package_keywords: RuleTable<Vec<String>>,
    user_package_use: RuleTable<Vec<String>>,
    user_package_mask: RuleTable<String>,
    user_package_unmask: RuleTable<String>,
    user_package_keywords: RuleTable<Vec<String>>,
    user_package_license: RuleTable<Vec<String>>,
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
        let profile_iuse_effective = calc_profile_iuse_effective(config);

        let mut defaults_use_tokens = Vec::new();
        for node in &config.profiles {
            for k in &use_expand_unprefixed {
                if let Some(v) = node.make_defaults.get(k) {
                    defaults_use_tokens.extend(v.split_whitespace().map(str::to_owned));
                }
            }
            for k in &use_expand {
                if let Some(v) = node.make_defaults.get(k) {
                    let prefix = format!("{}_", k.to_ascii_lowercase());
                    for tok in v.split_whitespace() {
                        if let Some(neg) = tok.strip_prefix('-') {
                            defaults_use_tokens.push(format!("-{prefix}{neg}"));
                        } else {
                            defaults_use_tokens.push(format!("{prefix}{tok}"));
                        }
                    }
                }
            }
            if let Some(u) = node.make_defaults.get("USE") {
                defaults_use_tokens.extend(u.split_whitespace().map(str::to_owned));
            }
        }

        let repo_masters: HashMap<String, Vec<String>> = config
            .repos
            .iter()
            .map(|r| (r.name.clone(), r.masters.clone()))
            .collect();
        let mut repo_tables = HashMap::new();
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
            insert_pair_rules(&mut rt.package_use, &rr.package_use);
            insert_mask_rules(&mut rt.package_mask, &rr.package_mask);
            for raw in &rr.package_unmask {
                if let Ok(pat) = raw.parse::<PackagePattern>() {
                    rt.package_unmask.push(pat, raw.clone());
                }
            }
            repo_tables.insert(rr.repo.clone(), rt);
        }

        let mut profile_mods = Vec::with_capacity(config.profiles.len());
        let mut profile_package_use = RuleTable::default();
        let mut profile_package_mask = RuleTable::default();
        let mut profile_package_keywords = RuleTable::default();
        for node in &config.profiles {
            let mut mods = UseModifiers::default();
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
            insert_pair_rules(&mut profile_package_use, &node.package_use);
            insert_mask_rules(&mut profile_package_mask, &node.package_mask);
            insert_pair_rules(&mut profile_package_keywords, &node.package_accept_keywords);
        }

        let mut user_package_use = RuleTable::default();
        insert_pair_rules(&mut user_package_use, &config.user_package_use);
        let mut user_package_mask = RuleTable::default();
        for raw in &config.user_package_mask {
            if let Ok(pat) = raw.parse::<PackagePattern>() {
                user_package_mask.push(pat, raw.clone());
            }
        }
        let mut user_package_unmask = RuleTable::default();
        for raw in &config.user_package_unmask {
            if let Ok(pat) = raw.parse::<PackagePattern>() {
                user_package_unmask.push(pat, raw.clone());
            }
        }
        let mut user_package_keywords = RuleTable::default();
        insert_pair_rules(&mut user_package_keywords, &config.user_package_keywords);
        let mut user_package_license = RuleTable::default();
        insert_pair_rules(&mut user_package_license, &config.user_package_license);
        let mut user_package_env = RuleTable::default();
        insert_pair_rules(&mut user_package_env, &config.user_package_env);

        let global_accept_keywords = split_var("ACCEPT_KEYWORDS");
        let env_accept_keywords = config
            .env_overrides
            .get("ACCEPT_KEYWORDS")
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        let global_accept_license = config
            .var("ACCEPT_LICENSE")
            .unwrap_or("* -@EULA")
            .split_whitespace()
            .map(str::to_owned)
            .collect();

        Self {
            arch,
            use_order,
            use_expand,
            use_expand_unprefixed,
            use_expand_hidden,
            profile_iuse_effective,
            defaults_use_tokens,
            make_conf: config.make_conf.clone(),
            env_overrides: config.env_overrides.clone(),
            global_features: config.features.clone(),
            allow_test: split_var("ALLOW_TEST"),
            global_accept_keywords,
            env_accept_keywords,
            global_accept_license,
            license_groups: config.license_groups.clone(),
            repo_masters,
            repo_tables,
            profile_mods,
            profile_package_use,
            profile_package_mask,
            profile_package_keywords,
            user_package_use,
            user_package_mask,
            user_package_unmask,
            user_package_keywords,
            user_package_license,
            user_package_env,
            env_files: config.env_files.clone(),
        }
    }

    /// Profile-level implicit `IUSE_EFFECTIVE` baseline (for normalizing legacy
    /// VDB entries lacking an `IUSE_EFFECTIVE` file).
    pub fn profile_iuse_effective(&self) -> &BTreeSet<String> {
        &self.profile_iuse_effective
    }

    /// Effective `FEATURES` for `pkg` (global `FEATURES` stacked with matching
    /// `/etc/portage/package.env` + `env/*` `FEATURES`).
    pub fn pkg_features(&self, pkg: &PkgMeta<'_>) -> BTreeSet<String> {
        let mut features = self.global_features.clone();
        for vars in self.matching_env_maps(pkg) {
            if let Some(f) = vars.get("FEATURES") {
                apply_simple_incremental(&mut features, f.split_whitespace());
            }
        }
        features
    }

    /// Evaluates effective USE flags for `pkg` per PMS `USE_ORDER`,
    /// `USE_EXPAND`, `IUSE_EFFECTIVE`, `use.{force,mask,stable.*}`, and
    /// `package.use.*`.
    pub fn eval_use(&self, pkg: &PkgMeta<'_>) -> EffectiveUse {
        let explicit_iuse: BTreeSet<String> = pkg.iuse.iter().map(|e| e.flag.clone()).collect();
        let pkg_features = self.pkg_features(pkg);
        let env_maps = self.matching_env_maps(pkg);

        let stable = self.is_stable(pkg);
        let forced_raw = self.compute_modifier(pkg, stable, true);
        let masked_raw = self.compute_modifier(pkg, stable, false);

        let mut iuse_effective = explicit_iuse.clone();
        let eapi_num = pkg.eapi.parse::<u32>().unwrap_or(0);
        if eapi_num >= 5 {
            iuse_effective.extend(self.profile_iuse_effective.iter().cloned());
        } else {
            if let Some(arch) = &self.arch {
                iuse_effective.insert(arch.clone());
            }
            iuse_effective.extend(forced_raw.iter().cloned());
            iuse_effective.extend(masked_raw.iter().cloned());
            iuse_effective.insert("build".to_owned());
            iuse_effective.insert("bootstrap".to_owned());
        }

        let mut flags = BTreeSet::new();
        for layer in self.use_order.iter().rev() {
            match layer.as_str() {
                "env.d" => {}
                "repo" => {
                    for rt in self.repo_chain(pkg.repo) {
                        for tokens in rt.package_use.matches(pkg) {
                            apply_use_tokens(
                                &mut flags,
                                &expand_colon_syntax(tokens),
                                &explicit_iuse,
                            );
                        }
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
                }
                "defaults" => {
                    apply_use_tokens(&mut flags, &self.defaults_use_tokens, &explicit_iuse);
                }
                "conf" => self.apply_var_map(&mut flags, &self.make_conf, &explicit_iuse),
                "pkg" => {
                    // Portage config.py:2052-2065: package.env applies inside the
                    // pkg layer BEFORE package.use so package.use overrides package.env,
                    // while process env_overrides still override package.use.
                    for map in &env_maps {
                        self.apply_var_map(&mut flags, map, &explicit_iuse);
                    }
                    for tokens in self.profile_package_use.matches(pkg) {
                        apply_use_tokens(&mut flags, &expand_colon_syntax(tokens), &explicit_iuse);
                    }
                    for tokens in self.user_package_use.matches(pkg) {
                        apply_use_tokens(&mut flags, &expand_colon_syntax(tokens), &explicit_iuse);
                    }
                }
                "env" => {
                    self.apply_var_map(&mut flags, &self.env_overrides, &explicit_iuse);
                }
                _ => {}
            }
        }

        if pkg_features.contains("test")
            && self.restrict_disables_test(pkg, &flags, &iuse_effective)
        {
            flags.remove("test");
        }

        flags.extend(forced_raw.iter().cloned());
        if let Some(arch) = &self.arch {
            flags.insert(arch.clone());
        }
        flags.retain(|f| !masked_raw.contains(f));

        let wildcards: Vec<String> = flags
            .iter()
            .filter(|f| f.ends_with("_*"))
            .cloned()
            .collect();
        for w in wildcards {
            flags.remove(&w);
            let prefix = &w[..w.len() - 1];
            for candidate in &iuse_effective {
                if candidate.starts_with(prefix) && !masked_raw.contains(candidate) {
                    flags.insert(candidate.clone());
                }
            }
        }

        let hidden_prefixes: Vec<String> = if eapi_num < 5 {
            self.use_expand_hidden
                .iter()
                .map(|v| format!("{}_", v.to_ascii_lowercase()))
                .collect()
        } else {
            Vec::new()
        };
        let in_iuse = |f: &str| {
            iuse_effective.contains(f) || hidden_prefixes.iter().any(|p| f.starts_with(p))
        };

        let enabled: BTreeSet<String> = flags.into_iter().filter(|f| in_iuse(f)).collect();
        let forced: BTreeSet<String> = forced_raw.into_iter().filter(|f| in_iuse(f)).collect();
        let masked: BTreeSet<String> = masked_raw.into_iter().filter(|f| in_iuse(f)).collect();
        EffectiveUse {
            enabled,
            iuse: explicit_iuse,
            iuse_effective,
            forced,
            masked,
        }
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
        explicit_iuse: &BTreeSet<String>,
    ) {
        for k in &self.use_expand_unprefixed {
            if let Some(v) = map.get(k) {
                for tok in v.split_whitespace() {
                    if let Some(neg) = tok.strip_prefix('-') {
                        flags.remove(neg);
                    } else {
                        flags.insert(tok.to_owned());
                    }
                }
            }
        }
        if let Some(u) = map.get("USE") {
            let toks: Vec<String> = u.split_whitespace().map(str::to_owned).collect();
            apply_use_tokens(flags, &toks, explicit_iuse);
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
            for tok in val.split_whitespace() {
                if let Some(neg) = tok.strip_prefix('-') {
                    if incremental {
                        flags.remove(&format!("{prefix}{neg}"));
                    }
                } else if !tok.starts_with('+') {
                    flags.insert(format!("{prefix}{tok}"));
                }
            }
        }
    }

    fn repo_chain<'a>(&'a self, repo: Option<&str>) -> Vec<&'a RepoUseTables> {
        let Some(name) = repo else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(masters) = self.repo_masters.get(name) {
            for m in masters {
                if let Some(rt) = self.repo_tables.get(m) {
                    out.push(rt);
                }
            }
        }
        if let Some(rt) = self.repo_tables.get(name) {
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
    ) -> bool {
        if pkg.restrict.trim().is_empty() || self.allow_test.iter().any(|x| x == "all") {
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
        let allow_net =
            props.contains("test_network") && self.allow_test.iter().any(|x| x == "network");
        let allow_priv =
            props.contains("test_privileged") && self.allow_test.iter().any(|x| x == "privileged");
        !allow_net && !allow_priv
    }
}
