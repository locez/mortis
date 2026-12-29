//! Per-package `package.env` evaluation (`env > pkg > conf`), `*/*` global
//! promotion, Portage user/group/fetch/checksum accessors, and
//! `PORTAGE_FETCH_RESUME_MIN_SIZE` parsing.

use std::collections::{BTreeMap, BTreeSet};

use mortis_pms::{Cpv, PackagePattern, Slot};

use crate::digest::ChecksumFilter;
use crate::use_eval::rules::{RuleTable, apply_simple_incremental};

use super::parse::is_env_blacklisted;
use super::profile::{merge_effective_vars, prune_incremental_preserve_neg, stack_incremental};
use super::{INCREMENTALS, PortageConfig};

/// Portage variables disallowed in per-package `package.env` files
/// (`portage/package/ebuild/_config/special_env_vars.py` `global_only_vars`).
pub const GLOBAL_ONLY_VARS: [&str; 1] = ["CONFIG_PROTECT"];

/// Default `PORTAGE_FETCH_RESUME_MIN_SIZE` (350 KiB, Portage `fetch.py`).
pub const DEFAULT_FETCH_RESUME_MIN_SIZE: u64 = 350 * 1024;

/// Returns `true` when `key` is forbidden in per-package `package.env` files.
pub fn is_global_only_var(key: &str) -> bool {
    GLOBAL_ONLY_VARS.contains(&key)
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
            b'K' => 10u32,
            b'M' => 20,
            b'G' => 30,
            b'T' => 40,
            b'P' => 50,
            b'E' => 60,
            b'Z' | b'Y' => return Some(u64::MAX),
            _ => return None,
        };
        (&compact[..compact.len() - 1], shift)
    } else {
        (compact.as_str(), 0u32)
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let base = digits.parse::<u64>().ok()?;
    if shift == 0 {
        Some(base)
    } else {
        Some(base.saturating_mul(1u64 << shift))
    }
}

/// Pops exact `*/*` entries from `user_package_env` and merges their resolved
/// env-file variables into `make_conf` (`conf` layer; incremental append for
/// [`INCREMENTALS`], replacement otherwise), matching Portage `config.py:884-908`.
///
/// Returns `true` if at least one `*/*` entry was promoted.
pub(super) fn promote_global_package_env(
    user_package_env: &mut Vec<(String, Vec<String>)>,
    env_files: &BTreeMap<String, BTreeMap<String, String>>,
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
    for env_name in &global_files {
        let Some(map) = env_files.get(env_name) else {
            continue;
        };
        for (k, v) in map {
            if is_global_only_var(k) || is_env_blacklisted(k) {
                continue;
            }
            if INCREMENTALS.contains(&k.as_str()) {
                make_conf
                    .entry(k.clone())
                    .and_modify(|cur| {
                        if !cur.is_empty() {
                            cur.push(' ');
                        }
                        cur.push_str(v);
                    })
                    .or_insert_with(|| v.clone());
            } else {
                make_conf.insert(k.clone(), v.clone());
            }
        }
    }
    true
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
    if config.user_package_env.is_empty() {
        return Vec::new();
    }
    let mut table = RuleTable::default();
    for (raw, files) in &config.user_package_env {
        if let Ok(pat) = raw.parse::<PackagePattern>() {
            table.push(pat, files.as_slice());
        }
    }
    let mut out = Vec::new();
    for files in table.matches_cpv(cpv, slot, repo) {
        for name in *files {
            if let Some(map) = config.env_files.get(name) {
                out.push(map);
            }
        }
    }
    out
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
        let matched = matched_pkg_env_maps(self, cpv, slot, repo);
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
            .map(|m| {
                m.iter()
                    .filter(|(k, _)| !is_global_only_var(k) && !is_env_blacklisted(k))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect()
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
            if key == "USE" || key == "ACCEPT_LICENSE" {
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
        let matched = matched_pkg_env_maps(self, cpv, slot, repo);
        if matched.is_empty() {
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
