//! Single source of truth for per-package `/etc/portage/package.env`
//! variable and `FEATURES` resolution matching Portage 3.0.83 (`env > pkg > conf`).
//!
//! Resolves overrides against the pre-env base (`make.globals` + cascading
//! profile `make.defaults` + `make.conf`), applies matching `package.env`
//! files (handling `FEATURES="-*"` and excluding `global_only_vars` such as
//! `CONFIG_PROTECT`), and re-applies process `env_overrides` last so ambient
//! user overrides always outrank `package.env` (`config.py:488,2681-2682`).

use std::collections::{BTreeMap, BTreeSet};

use mortis_pms::{Cpv, PackagePattern, Slot};
use mortis_store::config::PortageConfig;

/// Portage `special_env_vars.py:354` `global_only_vars`: forbidden in `package.env`.
pub const GLOBAL_ONLY_VARS: &[&str] = &["CONFIG_PROTECT"];

/// Returns all `/etc/portage/env/*` variable maps referenced by matching
/// `/etc/portage/package.env` rules for `(cpv_str, slot_str, repo)` in order.
pub fn matching_package_env_maps<'a>(
    config: &'a PortageConfig,
    cpv_str: &str,
    slot_str: &str,
    repo: Option<&str>,
) -> Vec<&'a BTreeMap<String, String>> {
    if config.user_package_env.is_empty() {
        return Vec::new();
    }
    let Ok(cpv) = cpv_str.parse::<Cpv>() else {
        return Vec::new();
    };
    let slot = slot_str.parse::<Slot>().ok();
    let mut out = Vec::new();
    for (pattern_str, env_names) in &config.user_package_env {
        let Ok(pat) = pattern_str.parse::<PackagePattern>() else {
            continue;
        };
        if !pat.matches_pkg(&cpv, slot.as_ref(), repo) {
            continue;
        }
        for env_name in env_names {
            if let Some(vars) = config.env_files.get(env_name) {
                out.push(vars);
            }
        }
    }
    out
}

/// Returns the pre-env (`make.globals` + `profiles` + `make.conf`) value for a
/// non-incremental variable `key`, falling back to `config.vars` for synthetic
/// test configs that do not populate structured layers.
pub fn pre_env_var<'a>(config: &'a PortageConfig, key: &str) -> Option<&'a str> {
    if let Some(v) = config.make_conf.get(key) {
        return Some(v.as_str());
    }
    for profile in config.profiles.iter().rev() {
        if let Some(v) = profile.make_defaults.get(key) {
            return Some(v.as_str());
        }
    }
    if let Some(v) = config.make_globals.get(key) {
        return Some(v.as_str());
    }
    if !config.env_overrides.contains_key(key) {
        return config.vars.get(key).map(String::as_str);
    }
    None
}

/// Applies Portage incremental `-*` / `-flag` / `flag` tokens onto a `BTreeSet`.
pub fn apply_incremental_set(set: &mut BTreeSet<String>, raw: &str) {
    for tok in raw.split_whitespace() {
        if tok == "-*" {
            set.clear();
        } else if let Some(neg) = tok.strip_prefix('-') {
            if !neg.is_empty() {
                set.remove(neg);
            }
        } else {
            set.insert(tok.trim_start_matches('+').to_owned());
        }
    }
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

/// Resolves effective per-package `FEATURES` in strict Portage precedence order:
/// `make.globals` → cascading `profiles` → `make.conf` → `package.env` → `env_overrides`.
pub fn resolve_pkg_features(
    config: &PortageConfig,
    cpv_str: &str,
    slot_str: &str,
    repo: Option<&str>,
) -> BTreeSet<String> {
    let mut features = BTreeSet::new();
    let mut saw_pre_env = false;

    if let Some(raw) = config.make_globals.get("FEATURES") {
        saw_pre_env = true;
        apply_incremental_set(&mut features, raw);
    }
    for profile in &config.profiles {
        if let Some(raw) = profile.make_defaults.get("FEATURES") {
            saw_pre_env = true;
            apply_incremental_set(&mut features, raw);
        }
    }
    if let Some(raw) = config.make_conf.get("FEATURES") {
        saw_pre_env = true;
        apply_incremental_set(&mut features, raw);
    }
    if !saw_pre_env && !config.env_overrides.contains_key("FEATURES") {
        // Synthetic unit-test config populated directly via `cfg.features` / `cfg.vars`.
        if let Some(raw) = config.vars.get("FEATURES") {
            apply_incremental_set(&mut features, raw);
        }
        features.extend(config.features.iter().cloned());
    }

    for env_map in matching_package_env_maps(config, cpv_str, slot_str, repo) {
        if let Some(raw) = env_map.get("FEATURES") {
            apply_incremental_set(&mut features, raw);
        }
    }

    if let Some(raw) = config.env_overrides.get("FEATURES") {
        apply_incremental_set(&mut features, raw);
    }

    features
}

/// Resolves a single effective per-package variable in strict Portage order
/// (`env > pkg > conf`), handling incremental stacking for `FEATURES` and
/// `CONFIG_PROTECT_MASK` and enforcing `global_only_vars` (`CONFIG_PROTECT`).
pub fn resolve_pkg_var(
    config: &PortageConfig,
    key: &str,
    cpv_str: &str,
    slot_str: &str,
    repo: Option<&str>,
) -> Option<String> {
    if key == "FEATURES" {
        let feats = resolve_pkg_features(config, cpv_str, slot_str, repo);
        let any_layer = config.make_globals.contains_key(key)
            || config
                .profiles
                .iter()
                .any(|p| p.make_defaults.contains_key(key))
            || config.make_conf.contains_key(key)
            || config.env_overrides.contains_key(key)
            || config.vars.contains_key(key)
            || !feats.is_empty();
        return any_layer.then(|| feats.into_iter().collect::<Vec<_>>().join(" "));
    }

    if GLOBAL_ONLY_VARS.contains(&key) {
        return config.vars.get(key).cloned();
    }

    if key == "CONFIG_PROTECT_MASK" {
        let mut items = Vec::new();
        let mut saw_any = false;
        let mut saw_pre_env = false;
        if let Some(raw) = config.make_globals.get(key) {
            saw_pre_env = true;
            saw_any = true;
            apply_incremental_paths(&mut items, raw);
        }
        for profile in &config.profiles {
            if let Some(raw) = profile.make_defaults.get(key) {
                saw_pre_env = true;
                saw_any = true;
                apply_incremental_paths(&mut items, raw);
            }
        }
        if let Some(raw) = config.make_conf.get(key) {
            saw_pre_env = true;
            saw_any = true;
            apply_incremental_paths(&mut items, raw);
        }
        if !saw_pre_env
            && !config.env_overrides.contains_key(key)
            && let Some(raw) = config.vars.get(key)
        {
            saw_any = true;
            apply_incremental_paths(&mut items, raw);
        }
        for env_map in matching_package_env_maps(config, cpv_str, slot_str, repo) {
            if let Some(raw) = env_map.get(key) {
                saw_any = true;
                apply_incremental_paths(&mut items, raw);
            }
        }
        if let Some(raw) = config.env_overrides.get(key) {
            saw_any = true;
            apply_incremental_paths(&mut items, raw);
        }
        return saw_any.then(|| items.join(" "));
    }

    let mut val = pre_env_var(config, key);
    for env_map in matching_package_env_maps(config, cpv_str, slot_str, repo) {
        if let Some(v) = env_map.get(key) {
            val = Some(v.as_str());
        }
    }
    if let Some(v) = config.env_overrides.get(key) {
        val = Some(v.as_str());
    }
    val.map(str::to_owned)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_overrides_beat_package_env_and_make_conf_and_handle_reset_and_global_only() {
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

        // Process env overrides MUST outrank package.env (Portage env > pkg > conf).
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

        let feats = resolve_pkg_features(&cfg, "app-misc/demo-1.0", "0", Some("gentoo"));
        assert!(feats.contains("test"));
        assert!(feats.contains("binpkg-request-signature"));
        assert!(feats.contains("preserve-libs"));
        assert!(!feats.contains("sandbox"));

        assert_eq!(
            resolve_pkg_var(&cfg, "INSTALL_MASK", "app-misc/demo-1.0", "0", None).as_deref(),
            Some("")
        );
        assert_eq!(
            resolve_pkg_var(&cfg, "PORTAGE_TMPDIR", "app-misc/demo-1.0", "0", None).as_deref(),
            Some("/env/tmp")
        );
        assert_eq!(
            resolve_pkg_var(&cfg, "MAKEOPTS", "app-misc/demo-1.0", "0", None).as_deref(),
            Some("-j1")
        );
        assert_eq!(
            resolve_pkg_var(&cfg, "ALLOW_TEST", "app-misc/demo-1.0", "0", None).as_deref(),
            Some("all")
        );
        assert_eq!(
            resolve_pkg_var(&cfg, "CONFIG_PROTECT", "app-misc/demo-1.0", "0", None).as_deref(),
            Some("/etc"),
            "CONFIG_PROTECT is global_only_vars and must ignore package.env"
        );
        assert_eq!(
            resolve_pkg_var(&cfg, "CONFIG_PROTECT_MASK", "app-misc/demo-1.0", "0", None).as_deref(),
            Some("/etc/env.d")
        );

        // `FEATURES="-*"` in package.env clears pre-env features, then env_overrides re-applies last.
        cfg.env_files
            .get_mut("override.conf")
            .unwrap()
            .insert("FEATURES".into(), "-* userpriv".into());
        let feats_reset = resolve_pkg_features(&cfg, "app-misc/demo-1.0", "0", None);
        assert!(!feats_reset.contains("preserve-libs"));
        assert!(feats_reset.contains("userpriv"));
        assert!(feats_reset.contains("test"));
        assert!(feats_reset.contains("binpkg-request-signature"));
    }
}
