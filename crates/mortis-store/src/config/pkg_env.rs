//! Per-package `package.env` evaluation (`env > pkg > conf`), `*/*` global
//! promotion, Portage user/group/fetch/checksum accessors, and
//! `PORTAGE_FETCH_RESUME_MIN_SIZE` parsing.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use mortis_pms::{Cpv, PackagePattern, PatternOptions, Slot};

use crate::digest::ChecksumFilter;
use crate::use_eval::rules::{RuleTable, apply_simple_incremental, expand_colon_syntax};

use super::parse::is_env_blacklisted;
use super::profile::{merge_effective_vars, prune_incremental_preserve_neg, stack_incremental};
use super::shell::parse_shell_str_with_dir;
use super::{INCREMENTALS, PortageConfig, ProfileNode};

/// Portage variables disallowed in per-package `package.env` files
/// (`portage/package/ebuild/_config/special_env_vars.py` `global_only_vars`).
pub const GLOBAL_ONLY_VARS: [&str; 1] = ["CONFIG_PROTECT"];

/// Default `PORTAGE_FETCH_RESUME_MIN_SIZE` (350 KiB, Portage `fetch.py`).
pub const DEFAULT_FETCH_RESUME_MIN_SIZE: u64 = 350 * 1024;

/// Returns `true` when `key` is forbidden in per-package `package.env` files.
pub fn is_global_only_var(key: &str) -> bool {
    GLOBAL_ONLY_VARS.contains(&key)
}

/// Applies Portage incremental path tokens (`CONFIG_PROTECT`,
/// `CONFIG_PROTECT_MASK`) preserving order and normalizing trailing slashes.
pub fn apply_incremental_paths(out: &mut Vec<String>, raw: &str) {
    fn norm(s: &str) -> &str {
        let t = s.trim_end_matches('/');
        if t.is_empty() { "/" } else { t }
    }
    for tok in raw.split_whitespace() {
        if tok == "-*" {
            out.clear();
        } else if let Some(neg) = tok.strip_prefix('-') {
            if !neg.is_empty() {
                let target = norm(neg);
                out.retain(|item| norm(item) != target);
            }
        } else if !out.iter().any(|item| norm(item) == norm(tok)) {
            out.push(tok.to_owned());
        }
    }
}

/// Parses Portage's `PORTAGE_FETCH_RESUME_MIN_SIZE` format
/// (`^([0-9]+)([KMGTPEZY]?)$` after stripping whitespace, case-insensitive binary
/// suffixes `K`=2^10 .. `E`=2^60, matching Portage `fetch.py:400,938`).
///
/// Returns `None` for empty or unrecognized inputs.
pub fn parse_fetch_resume_min_size(raw: &str) -> Option<u64> {
    let compact: String = raw.split_whitespace().collect();
    if compact.is_empty() {
        return None;
    }
    let last = compact.as_bytes()[compact.len() - 1];
    let (digits, shift) = if last.is_ascii_alphabetic() {
        let shift = match last.to_ascii_uppercase() {
            b'K' => Some(10u32),
            b'M' => Some(20),
            b'G' => Some(30),
            b'T' => Some(40),
            b'P' => Some(50),
            b'E' => Some(60),
            b'Z' | b'Y' => None,
            _ => return None,
        };
        (&compact[..compact.len() - 1], shift)
    } else {
        (compact.as_str(), Some(0u32))
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let base = digits.parse::<u64>().ok()?;
    match shift {
        Some(0) => Some(base),
        Some(s) => Some(base.saturating_mul(1u64 << s)),
        None => Some(if base == 0 { 0 } else { u64::MAX }),
    }
}

fn append_conf_tokens(make_conf: &mut BTreeMap<String, String>, key: &str, tokens: &[String]) {
    if tokens.is_empty() {
        return;
    }
    let joined = tokens.join(" ");
    make_conf
        .entry(key.to_owned())
        .and_modify(|cur| {
            if !cur.is_empty() {
                cur.push(' ');
            }
            cur.push_str(&joined);
        })
        .or_insert(joined);
}

/// Promotes exact `*/*` entries from `package.{use,license,properties,accept_restrict}`
/// into `make_conf` (`conf` layer) BEFORE `*/*` `package.env` promotion, matching
/// Portage `config.py:831-893` and `LicenseManager.py:31-46,55-67`.
pub(super) fn promote_global_package_rules(
    profiles: &mut [ProfileNode],
    user_package_use: &mut Vec<(String, Vec<String>)>,
    user_package_license: &mut Vec<(String, Vec<String>)>,
    user_package_properties: &mut Vec<(String, Vec<String>)>,
    user_package_accept_restrict: &mut Vec<(String, Vec<String>)>,
    make_conf: &mut BTreeMap<String, String>,
) {
    let mut global_use = Vec::new();
    user_package_use.retain(|(atom, vals)| {
        if atom.trim() == "*/*" {
            global_use.extend(expand_colon_syntax(vals));
            false
        } else {
            true
        }
    });
    append_conf_tokens(make_conf, "USE", &global_use);

    // Per `LicenseManager.py:31-46`: each later source (later profile, then
    // `/etc/portage/package.license`) overwrites prior sources on exact `*/*`.
    let mut global_license: Option<Vec<String>> = None;
    for node in profiles {
        let mut node_star: Option<Vec<String>> = None;
        node.package_license.retain(|(atom, vals)| {
            if atom.trim() == "*/*" {
                node_star
                    .get_or_insert_with(Vec::new)
                    .extend(vals.iter().cloned());
                false
            } else {
                true
            }
        });
        if node_star.is_some() {
            global_license = node_star;
        }
    }
    let mut user_star_lic: Option<Vec<String>> = None;
    user_package_license.retain(|(atom, vals)| {
        if atom.trim() == "*/*" {
            user_star_lic
                .get_or_insert_with(Vec::new)
                .extend(vals.iter().cloned());
            false
        } else {
            true
        }
    });
    if user_star_lic.is_some() {
        global_license = user_star_lic;
    }
    if let Some(tokens) = global_license {
        append_conf_tokens(make_conf, "ACCEPT_LICENSE", &tokens);
    }

    let mut global_props = Vec::new();
    user_package_properties.retain(|(atom, vals)| {
        if atom.trim() == "*/*" {
            global_props.extend(vals.iter().cloned());
            false
        } else {
            true
        }
    });
    append_conf_tokens(make_conf, "ACCEPT_PROPERTIES", &global_props);

    let mut global_restrict = Vec::new();
    user_package_accept_restrict.retain(|(atom, vals)| {
        if atom.trim() == "*/*" {
            global_restrict.extend(vals.iter().cloned());
            false
        } else {
            true
        }
    });
    append_conf_tokens(make_conf, "ACCEPT_RESTRICT", &global_restrict);
}

/// Evaluates a sequence of `/etc/portage/env/*` files sequentially sharing one
/// mutable `expand_map` copy (Portage `config.py:2287-2324`), falling back to
/// pre-parsed `env_files` for synthetic test configs.
pub(crate) fn eval_env_file_sequence(
    names: &[&str],
    env_files: &BTreeMap<String, BTreeMap<String, String>>,
    env_file_sources: &BTreeMap<String, (PathBuf, String)>,
    env_expand_map: &BTreeMap<String, String>,
    profile_only_vars: &BTreeSet<String>,
) -> Vec<BTreeMap<String, String>> {
    if names.is_empty() {
        return Vec::new();
    }
    if names.len() == 1 && !env_file_sources.contains_key(names[0]) {
        return env_files.get(names[0]).cloned().into_iter().collect();
    }
    if !names.iter().any(|n| env_file_sources.contains_key(*n)) {
        return names
            .iter()
            .filter_map(|n| env_files.get(*n).cloned())
            .collect();
    }
    let mut expand_map = env_expand_map.clone();
    let mut total_bytes = 0usize;
    let mut out = Vec::with_capacity(names.len());
    for &name in names {
        if let Some((path, text)) = env_file_sources.get(name) {
            if let Ok(mut vars) =
                parse_shell_str_with_dir(text, path, &expand_map, &mut total_bytes)
            {
                for (k, v) in &vars {
                    expand_map.insert(k.clone(), v.clone());
                }
                vars.retain(|k, _| {
                    !profile_only_vars.contains(k)
                        && !is_env_blacklisted(k)
                        && !is_global_only_var(k)
                });
                out.push(vars);
            }
        } else if let Some(map) = env_files.get(name) {
            for (k, v) in map {
                expand_map.insert(k.clone(), v.clone());
            }
            out.push(map.clone());
        }
    }
    out
}

/// Pops exact `*/*` entries from `user_package_env`, evaluates matched env files
/// sequentially sharing `expand_map`, and merges their variables into `make_conf`
/// (`conf` layer; incremental append for [`INCREMENTALS`], replacement otherwise)
/// while updating `env_expand_map` (Portage `config.py:895-918`).
///
/// Returns `true` if at least one `*/*` entry was promoted.
pub(super) fn promote_global_package_env(
    user_package_env: &mut Vec<(String, Vec<String>)>,
    env_files: &BTreeMap<String, BTreeMap<String, String>>,
    env_file_sources: &BTreeMap<String, (PathBuf, String)>,
    env_expand_map: &mut BTreeMap<String, String>,
    profile_only_vars: &BTreeSet<String>,
    make_conf: &mut BTreeMap<String, String>,
) -> bool {
    let mut global_files = Vec::new();
    user_package_env.retain(|(atom, files)| {
        if atom.trim() == "*/*" {
            global_files.extend(files.iter().cloned());
            false
        } else {
            true
        }
    });
    if global_files.is_empty() {
        return false;
    }
    let name_refs: Vec<&str> = global_files.iter().map(String::as_str).collect();
    let maps = eval_env_file_sequence(
        &name_refs,
        env_files,
        env_file_sources,
        env_expand_map,
        profile_only_vars,
    );
    let mut global_wildcard_conf: BTreeMap<String, String> = BTreeMap::new();
    for map in maps {
        for (k, v) in map {
            if is_global_only_var(&k) || is_env_blacklisted(&k) {
                continue;
            }
            if INCREMENTALS.contains(&k.as_str()) {
                global_wildcard_conf
                    .entry(k)
                    .and_modify(|cur| {
                        if !cur.is_empty() {
                            cur.push(' ');
                        }
                        cur.push_str(&v);
                    })
                    .or_insert(v);
            } else {
                global_wildcard_conf.insert(k, v);
            }
        }
    }
    for (k, v) in global_wildcard_conf {
        if INCREMENTALS.contains(&k.as_str()) {
            make_conf
                .entry(k.clone())
                .and_modify(|cur| {
                    if !cur.is_empty() {
                        cur.push(' ');
                    }
                    cur.push_str(&v);
                })
                .or_insert_with(|| v.clone());
        } else {
            make_conf.insert(k.clone(), v.clone());
        }
        env_expand_map.insert(k, v);
    }
    true
}

fn matched_pkg_env_names<'a>(
    config: &'a PortageConfig,
    cpv: &Cpv,
    slot: Option<&Slot>,
    repo: Option<&str>,
) -> Vec<&'a str> {
    if config.user_package_env.is_empty() {
        return Vec::new();
    }
    let mut table = RuleTable::default();
    let opts = PatternOptions::user_config();
    for (raw, files) in &config.user_package_env {
        if let Ok(pat) = PackagePattern::parse_with_options(raw, opts) {
            table.push(pat, files.as_slice());
        }
    }
    let mut out = Vec::new();
    for files in table.matches_cpv(cpv, slot, repo) {
        for name in *files {
            out.push(name.as_str());
        }
    }
    out
}

/// Evaluates matching `/etc/portage/env/*` files sequentially per package
/// sharing a mutable `expand_map` copy (Portage `config.py:2287-2324`).
pub(crate) fn eval_matched_pkg_env(
    config: &PortageConfig,
    cpv: &Cpv,
    slot: Option<&Slot>,
    repo: Option<&str>,
) -> Vec<BTreeMap<String, String>> {
    let names = matched_pkg_env_names(config, cpv, slot, repo);
    if names.is_empty() {
        return Vec::new();
    }
    eval_env_file_sequence(
        &names,
        &config.env_files,
        &config.env_file_sources,
        &config.env_expand_map,
        &config.profile_only_vars,
    )
}

/// Returns matching `/etc/portage/env/*` maps for `(cpv, slot, repo)` ordered
/// by Portage `ordered_by_atom_specificity` (least-specific first,
/// most-specific last).
pub(crate) fn matched_pkg_env_maps<'a>(
    config: &'a PortageConfig,
    cpv: &Cpv,
    slot: Option<&Slot>,
    repo: Option<&str>,
) -> Vec<&'a BTreeMap<String, String>> {
    matched_pkg_env_names(config, cpv, slot, repo)
        .into_iter()
        .filter_map(|name| config.env_files.get(name))
        .collect()
}

impl PortageConfig {
    /// Effective variable map BEFORE process-environment `env_overrides`
    /// (`make.globals` + cascading profiles + `make.conf`, preserving any
    /// synthetically populated `self.vars` entries not originating from
    /// `env_overrides`).
    pub fn pre_env_vars(&self) -> BTreeMap<String, String> {
        let mut base = merge_effective_vars(
            &self.make_globals,
            &self.profiles,
            &self.make_conf,
            &BTreeMap::new(),
        );
        if !self.eprefix.is_empty() && !self.env_overrides.contains_key("EPREFIX") {
            base.insert("EPREFIX".to_owned(), self.eprefix.clone());
        }
        for (k, v) in &self.vars {
            let in_layers = self.make_globals.contains_key(k)
                || self.make_conf.contains_key(k)
                || self
                    .profiles
                    .iter()
                    .any(|p| p.make_defaults.contains_key(k));
            if !in_layers && !self.env_overrides.contains_key(k) {
                base.insert(k.clone(), v.clone());
            }
        }
        base
    }

    /// Effective `FEATURES` set BEFORE process-environment `env_overrides`
    /// (`make.globals` + cascading profiles + `make.conf`), preserving any
    /// synthetic `self.features` entries in tests when no config layer sets
    /// `FEATURES`.
    pub fn pre_env_features(&self) -> BTreeSet<String> {
        let has_layer_features = self.make_globals.contains_key("FEATURES")
            || self.make_conf.contains_key("FEATURES")
            || self
                .profiles
                .iter()
                .any(|p| p.make_defaults.contains_key("FEATURES"));
        let mut set: BTreeSet<String> = self
            .pre_env_vars()
            .get("FEATURES")
            .map(|s| s.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default();
        if !has_layer_features && !self.features.is_empty() {
            let mut env_added = BTreeSet::new();
            if let Some(env_f) = self.env_overrides.get("FEATURES") {
                apply_simple_incremental(&mut env_added, env_f.split_whitespace());
            }
            for f in &self.features {
                if !env_added.contains(f) {
                    set.insert(f.clone());
                }
            }
        }
        set
    }

    /// Computes effective configuration variables for `(cpv, slot, repo)` with
    /// exact Portage precedence `env > pkg > conf > defaults > globals`,
    /// filtering [`GLOBAL_ONLY_VARS`] (`CONFIG_PROTECT`) from per-package
    /// `package.env` files and supporting `FEATURES="-*"` and all
    /// [`INCREMENTALS`].
    pub fn effective_vars_for_pkg(
        &self,
        cpv: &Cpv,
        slot: Option<&Slot>,
        repo: Option<&str>,
    ) -> BTreeMap<String, String> {
        let matched = eval_matched_pkg_env(self, cpv, slot, repo);
        if matched.is_empty() {
            return self.vars.clone();
        }
        let mut pre_env = self.pre_env_vars();
        if !pre_env.contains_key("FEATURES") {
            let pre_feats = self.pre_env_features();
            if !pre_feats.is_empty() {
                let joined: Vec<&str> = pre_feats.iter().map(String::as_str).collect();
                pre_env.insert("FEATURES".to_owned(), joined.join(" "));
            }
        }

        let filtered_pkg: Vec<BTreeMap<String, String>> = matched
            .into_iter()
            .map(|mut m| {
                m.retain(|k, _| !is_global_only_var(k) && !is_env_blacklisted(k));
                m
            })
            .collect();

        let mut layers: Vec<&BTreeMap<String, String>> = Vec::with_capacity(filtered_pkg.len() + 2);
        layers.push(&pre_env);
        for m in &filtered_pkg {
            layers.push(m);
        }
        layers.push(&self.env_overrides);

        let mut vars = BTreeMap::new();
        for layer in &layers {
            for (k, v) in *layer {
                vars.insert(k.clone(), v.clone());
            }
        }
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
        vars
    }

    /// Computes effective `FEATURES` for `(cpv, slot, repo)` with Portage
    /// `env > pkg > conf` precedence and full `-*` / `-flag` / `flag` support.
    pub fn pkg_features_for(
        &self,
        cpv: &Cpv,
        slot: Option<&Slot>,
        repo: Option<&str>,
    ) -> BTreeSet<String> {
        let matched = eval_matched_pkg_env(self, cpv, slot, repo);
        let has_layer_features = self.make_globals.contains_key("FEATURES")
            || self.make_conf.contains_key("FEATURES")
            || self
                .profiles
                .iter()
                .any(|p| p.make_defaults.contains_key("FEATURES"))
            || self.env_overrides.contains_key("FEATURES");
        if matched.is_empty()
            && !self.env_overrides.contains_key("FEATURES")
            && (!self.features.is_empty() || !has_layer_features)
        {
            return self.features.clone();
        }
        let mut features = self.pre_env_features();
        for map in matched {
            if let Some(f) = map.get("FEATURES") {
                apply_simple_incremental(&mut features, f.split_whitespace());
            }
        }
        if let Some(env_f) = self.env_overrides.get("FEATURES") {
            apply_simple_incremental(&mut features, env_f.split_whitespace());
        }
        features
    }

    /// Returns all `/etc/portage/env/*` maps referenced by matching
    /// `/etc/portage/package.env` rules for `(cpv_str, slot_str, repo)` in
    /// Portage `ordered_by_atom_specificity` order.
    pub fn matching_package_env_maps(
        &self,
        cpv_str: &str,
        slot_str: &str,
        repo: Option<&str>,
    ) -> Vec<&BTreeMap<String, String>> {
        let Ok(cpv) = cpv_str.parse::<Cpv>() else {
            return Vec::new();
        };
        let slot = slot_str.parse::<Slot>().ok();
        matched_pkg_env_maps(self, &cpv, slot.as_ref(), repo)
    }

    /// Returns the pre-env (`make.conf` > cascading `profiles` > `make.globals`,
    /// falling back to `self.vars` for synthetic configs) value for a single
    /// non-incremental variable `key`.
    pub fn pre_env_var(&self, key: &str) -> Option<&str> {
        if let Some(v) = self.make_conf.get(key) {
            return Some(v.as_str());
        }
        for profile in self.profiles.iter().rev() {
            if let Some(v) = profile.make_defaults.get(key) {
                return Some(v.as_str());
            }
        }
        if let Some(v) = self.make_globals.get(key) {
            return Some(v.as_str());
        }
        if !self.env_overrides.contains_key(key) {
            return self.vars.get(key).map(String::as_str);
        }
        None
    }

    /// String-argument wrapper around [`Self::pkg_features_for`] resolving
    /// effective per-package `FEATURES` in strict Portage `env > pkg > conf`
    /// order (gracefully falling back to global `FEATURES` if `cpv_str` fails
    /// to parse).
    pub fn resolve_pkg_features(
        &self,
        cpv_str: &str,
        slot_str: &str,
        repo: Option<&str>,
    ) -> BTreeSet<String> {
        if let Ok(cpv) = cpv_str.parse::<Cpv>() {
            let slot = slot_str.parse::<Slot>().ok();
            return self.pkg_features_for(&cpv, slot.as_ref(), repo);
        }
        let mut features = self.pre_env_features();
        if let Some(env_f) = self.env_overrides.get("FEATURES") {
            apply_simple_incremental(&mut features, env_f.split_whitespace());
        }
        features
    }

    /// Resolves a single effective per-package variable in strict Portage
    /// `env > pkg > conf` order, handling incremental stacking for `FEATURES`
    /// and `CONFIG_PROTECT_MASK` and enforcing [`GLOBAL_ONLY_VARS`]
    /// (`CONFIG_PROTECT`).
    pub fn resolve_pkg_var(
        &self,
        key: &str,
        cpv_str: &str,
        slot_str: &str,
        repo: Option<&str>,
    ) -> Option<String> {
        if key == "FEATURES" {
            let feats = self.resolve_pkg_features(cpv_str, slot_str, repo);
            let any_layer = self.make_globals.contains_key(key)
                || self
                    .profiles
                    .iter()
                    .any(|p| p.make_defaults.contains_key(key))
                || self.make_conf.contains_key(key)
                || self.env_overrides.contains_key(key)
                || self.vars.contains_key(key)
                || !feats.is_empty();
            return any_layer.then(|| feats.into_iter().collect::<Vec<_>>().join(" "));
        }
        if is_global_only_var(key) {
            return self.vars.get(key).cloned();
        }
        let matched_envs = cpv_str
            .parse::<Cpv>()
            .ok()
            .map(|cpv| {
                let slot = slot_str.parse::<Slot>().ok();
                eval_matched_pkg_env(self, &cpv, slot.as_ref(), repo)
            })
            .unwrap_or_default();

        if key == "CONFIG_PROTECT_MASK" {
            let mut items = Vec::new();
            let mut saw_any = false;
            let mut saw_pre_env = false;
            if let Some(raw) = self.make_globals.get(key) {
                saw_pre_env = true;
                saw_any = true;
                apply_incremental_paths(&mut items, raw);
            }
            for profile in &self.profiles {
                if let Some(raw) = profile.make_defaults.get(key) {
                    saw_pre_env = true;
                    saw_any = true;
                    apply_incremental_paths(&mut items, raw);
                }
            }
            if let Some(raw) = self.make_conf.get(key) {
                saw_pre_env = true;
                saw_any = true;
                apply_incremental_paths(&mut items, raw);
            }
            if !saw_pre_env
                && !self.env_overrides.contains_key(key)
                && let Some(raw) = self.vars.get(key)
            {
                saw_any = true;
                apply_incremental_paths(&mut items, raw);
            }
            for env_map in &matched_envs {
                if let Some(raw) = env_map.get(key) {
                    saw_any = true;
                    apply_incremental_paths(&mut items, raw);
                }
            }
            if let Some(raw) = self.env_overrides.get(key) {
                saw_any = true;
                apply_incremental_paths(&mut items, raw);
            }
            return saw_any.then(|| items.join(" "));
        }

        let mut val: Option<String> = self.pre_env_var(key).map(str::to_owned);
        for env_map in &matched_envs {
            if let Some(v) = env_map.get(key) {
                val = Some(v.clone());
            }
        }
        if let Some(v) = self.env_overrides.get(key) {
            val = Some(v.clone());
        }
        val
    }

    /// Configured Portage unprivileged username (`PORTAGE_USERNAME`, default `"portage"`).
    pub fn portage_username(&self) -> &str {
        self.var("PORTAGE_USERNAME")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("portage")
    }

    /// Configured Portage unprivileged group name (`PORTAGE_GRPNAME`, default `"portage"`).
    pub fn portage_grpname(&self) -> &str {
        self.var("PORTAGE_GRPNAME")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("portage")
    }

    /// Parsed `PORTAGE_FETCH_RESUME_MIN_SIZE` in bytes (default `350 KiB`).
    pub fn fetch_resume_min_size(&self) -> u64 {
        self.var("PORTAGE_FETCH_RESUME_MIN_SIZE")
            .and_then(parse_fetch_resume_min_size)
            .unwrap_or(DEFAULT_FETCH_RESUME_MIN_SIZE)
    }

    /// Parsed `PORTAGE_CHECKSUM_FILTER` selector (transparent when unset/empty).
    pub fn checksum_filter(&self) -> ChecksumFilter {
        ChecksumFilter::parse(self.var("PORTAGE_CHECKSUM_FILTER").unwrap_or(""))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_pkg_var_and_features_enforce_env_gt_pkg_gt_conf_reset_and_global_only() {
        let mut cfg = PortageConfig::default();
        cfg.make_globals
            .insert("FEATURES".into(), "sandbox preserve-libs".into());
        cfg.make_conf
            .insert("INSTALL_MASK".into(), "/usr/share/man".into());
        cfg.make_conf
            .insert("PORTAGE_TMPDIR".into(), "/conf/tmp".into());
        cfg.make_conf.insert("MAKEOPTS".into(), "-j8".into());
        cfg.make_conf.insert("ALLOW_TEST".into(), "network".into());
        cfg.make_conf
            .insert("CONFIG_PROTECT_MASK".into(), "/etc/env.d".into());
        cfg.vars.insert("CONFIG_PROTECT".into(), "/etc".into());

        cfg.user_package_env
            .push(("app-misc/demo".into(), vec!["override.conf".into()]));
        cfg.env_files.insert(
            "override.conf".into(),
            BTreeMap::from([
                (
                    "FEATURES".into(),
                    "-test -sandbox -binpkg-request-signature".into(),
                ),
                ("INSTALL_MASK".into(), "/usr/share/doc".into()),
                ("PORTAGE_TMPDIR".into(), "/penv/tmp".into()),
                ("MAKEOPTS".into(), "-j16".into()),
                ("ALLOW_TEST".into(), "none".into()),
                ("CONFIG_PROTECT".into(), "-* /forbidden".into()),
                ("CONFIG_PROTECT_MASK".into(), "/etc/gconf".into()),
            ]),
        );

        cfg.env_overrides
            .insert("FEATURES".into(), "test binpkg-request-signature".into());
        cfg.env_overrides
            .insert("INSTALL_MASK".into(), String::new());
        cfg.env_overrides
            .insert("PORTAGE_TMPDIR".into(), "/env/tmp".into());
        cfg.env_overrides.insert("MAKEOPTS".into(), "-j1".into());
        cfg.env_overrides.insert("ALLOW_TEST".into(), "all".into());
        cfg.env_overrides
            .insert("CONFIG_PROTECT_MASK".into(), "-/etc/gconf".into());

        let feats = cfg.resolve_pkg_features("app-misc/demo-1.0", "0", Some("gentoo"));
        assert!(feats.contains("test"));
        assert!(feats.contains("binpkg-request-signature"));
        assert!(feats.contains("preserve-libs"));
        assert!(!feats.contains("sandbox"));

        assert_eq!(
            cfg.resolve_pkg_var("INSTALL_MASK", "app-misc/demo-1.0", "0", None)
                .as_deref(),
            Some("")
        );
        assert_eq!(
            cfg.resolve_pkg_var("PORTAGE_TMPDIR", "app-misc/demo-1.0", "0", None)
                .as_deref(),
            Some("/env/tmp")
        );
        assert_eq!(
            cfg.resolve_pkg_var("MAKEOPTS", "app-misc/demo-1.0", "0", None)
                .as_deref(),
            Some("-j1")
        );
        assert_eq!(
            cfg.resolve_pkg_var("ALLOW_TEST", "app-misc/demo-1.0", "0", None)
                .as_deref(),
            Some("all")
        );
        assert_eq!(
            cfg.resolve_pkg_var("CONFIG_PROTECT", "app-misc/demo-1.0", "0", None)
                .as_deref(),
            Some("/etc")
        );
        assert_eq!(
            cfg.resolve_pkg_var("CONFIG_PROTECT_MASK", "app-misc/demo-1.0", "0", None)
                .as_deref(),
            Some("/etc/env.d")
        );

        cfg.env_files
            .get_mut("override.conf")
            .unwrap()
            .insert("FEATURES".into(), "-* userpriv".into());
        let feats_reset = cfg.resolve_pkg_features("app-misc/demo-1.0", "0", None);
        assert!(!feats_reset.contains("preserve-libs"));
        assert!(feats_reset.contains("userpriv"));
        assert!(feats_reset.contains("test"));
        assert!(feats_reset.contains("binpkg-request-signature"));
    }
}
