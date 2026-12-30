//! Portage package sets (`@system`, `@profile`, `@selected`, `@world`,
//! `@preserved-rebuild`, `/etc/portage/sets/`, `sets.conf`, and lightweight
//! zero-VDB set discovery for completions).

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

use crate::StoreError;

use super::parse::{
    MAX_CONFIG_FILE_BYTES, PreservedLib, merge_ini, parse_preserved_libs_json, read_lossy,
    read_regular_file_capped, walk_config_files,
};
use super::paths::resolve_global_config_with_prefix;
use super::python::var_os_utf8;
use super::repos::interp_ini_value;
use super::{ProfileNode, RepoConfig, join_under};

const HOST_SETS_DIR: &str = "/usr/share/portage/config/sets";
const DEFAULT_SET_CLASS: &str = "portage.sets.files.StaticFileSet";
const MAX_SET_EXPAND_DEPTH: usize = 64;

/// One parsed package set definition from `/usr/share/portage/config/sets/*.conf`,
/// `<repo>/sets.conf`, or `/etc/portage/sets.conf` (after `[DEFAULT]` key
/// inheritance and `%(PORTAGE_CONFIGROOT|EROOT|EPREFIX|ROOT)s` interpolation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfiguredSet {
    /// Portage set class path (e.g. `portage.sets.dbapi.OwnerSet`,
    /// `portage.sets.dbapi.VariableSet`, `smartliverebuild.sets.SmartLiveRebuildSet`).
    pub class: String,
    /// Lowercased INI option fields for this set (e.g. `variable`, `includes`,
    /// `excludes`, `excludes_output`, `files`, `exclude-files`, `world-candidate`,
    /// `directory`, `name_pattern`, `greedy`).
    pub fields: BTreeMap<String, String>,
}

impl ConfiguredSet {
    /// Returns `true` when `greedy` is set to an INI truthy value (`1`/`yes`/`on`/`true`).
    pub fn is_greedy(&self) -> bool {
        self.fields.get("greedy").is_some_and(|v| is_ini_true(v))
    }

    /// Returns `true` when `world-candidate` is set to an INI truthy value.
    pub fn world_candidate(&self) -> bool {
        self.fields
            .get("world-candidate")
            .is_some_and(|v| is_ini_true(v))
    }
}

/// Metadata for a static file set materialized from `[usersets]` or a custom
/// `StaticFileSet` `multiset = true` directory in `sets.conf`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StaticSetMeta {
    /// Backing file path on disk.
    pub path: PathBuf,
    /// Whether `greedy = true` applies when expanding this set (Portage
    /// `StaticFileSet.load`: include all installed slots of matching packages
    /// in addition to the raw atom).
    pub greedy: bool,
    /// Whether `world-candidate = true` was set on the originating section.
    pub world_candidate: bool,
    /// Originating `sets.conf` section name (e.g. `"usersets"`).
    pub creator: String,
}

/// Resolved Portage sets (`@system`, `@profile`, `@selected`, `@world`,
/// `@preserved-rebuild`, `/etc/portage/sets/`, `/usr/share/portage/config/sets/`,
/// and `/etc/portage/sets.conf`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackageSets {
    /// `@system`: `*atom` entries from cascading `packages` (minus `-*atom` / `-*`).
    pub system: Vec<String>,
    /// `@profile`: `profile-set` bare `atom` entries from cascading `packages` (minus `-atom` / `-*`).
    pub profile: Vec<String>,
    /// `@selected`: atoms from `/var/lib/portage/world` plus expanded custom `world_sets`.
    pub selected: Vec<String>,
    /// `@selected-packages`: strictly atoms from `/var/lib/portage/world`.
    pub selected_packages: Vec<String>,
    /// Set names (without `@`) listed in `/var/lib/portage/world_sets`.
    pub world_sets: Vec<String>,
    /// Atoms expanded from custom sets listed in `/var/lib/portage/world_sets`.
    pub world_sets_atoms: Vec<String>,
    /// Entries from `/var/lib/portage/preserved_libs_registry`.
    pub preserved_rebuild: Vec<PreservedLib>,
    /// Non-fatal read error (such as `PermissionDenied`) encountered while
    /// reading `/var/lib/portage/preserved_libs_registry`, recorded here for
    /// lazy reporting only when `@preserved-rebuild` is explicitly queried.
    pub preserved_rebuild_error: Option<String>,
    /// Static file sets materialized from `[usersets]` (default `/etc/portage/sets/`)
    /// and any custom `StaticFileSet` `multiset = true` sections in `sets.conf`.
    pub custom: BTreeMap<String, Vec<String>>,
    /// Per-set metadata (`path`, `greedy`, `world_candidate`, `creator`) for
    /// every entry materialized into [`Self::custom`].
    pub custom_set_meta: BTreeMap<String, StaticSetMeta>,
    /// Parsed `/etc/portage/sets.conf` sections.
    pub sets_conf: BTreeMap<String, BTreeMap<String, String>>,
    /// Merged single-set sections (`multiset != true`) from global `sets/*.conf`,
    /// repo `sets.conf`, and `/etc/portage/sets.conf` with `[DEFAULT]` keys
    /// inherited and `%(...)s` / `${repository:...}` interpolated.
    pub configured_sets: BTreeMap<String, ConfiguredSet>,
    /// Merged `multiset = true` sections (e.g. `[usersets]`, `CategorySet`,
    /// `ConfigFileSet`, custom `StaticFileSet` directories, third-party multisets)
    /// keyed by section name, with `[DEFAULT]` inherited and values interpolated.
    pub multiset_configs: BTreeMap<String, ConfiguredSet>,
}

impl PackageSets {
    /// `@world` = `@system ∪ @profile ∪ @selected` in deterministic order.
    pub fn world_atoms(&self) -> Vec<String> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for atom in self
            .system
            .iter()
            .chain(&self.profile)
            .chain(&self.selected_packages)
            .chain(&self.world_sets_atoms)
            .chain(&self.selected)
        {
            if seen.insert(atom.as_str()) {
                out.push(atom.clone());
            }
        }
        out
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn load_sets(
    config_root: &Path,
    root: &Path,
    eprefix: &str,
    eroot: &Path,
    override_eprefix: Option<&str>,
    etc_portage: &Path,
    repos: &[RepoConfig],
    profiles: &[ProfileNode],
    warnings: &mut Vec<String>,
) -> Result<PackageSets, StoreError> {
    let mut system = Vec::new();
    let mut profile = Vec::new();
    for node in profiles {
        // Per Portage `_sets/ProfilePackageSet.py:40` & `LocationsManager.py:182`:
        // `@profile` is gated strictly on `"profile-set"` in `profile_formats`
        // (`/etc/portage/profile` always carries `"profile-set"`).
        let allow_profile_set = node.profile_formats.iter().any(|f| f == "profile-set")
            || node
                .repo
                .as_deref()
                .and_then(|name| repos.iter().find(|r| r.name == name))
                .is_some_and(|r| r.profile_formats.iter().any(|f| f == "profile-set"));
        for line in &node.packages {
            // Per Portage `util/__init__.py:333,588`, `_sets/profiles.py:59`,
            // and `_sets/ProfilePackageSet.py:29`: bare `"-*"` clears all
            // accumulated entries in `stack_lists(..., incremental=1)`.
            if line == "-*" {
                system.clear();
                if allow_profile_set {
                    profile.clear();
                }
            } else if let Some(atom) = line.strip_prefix("-*") {
                if !atom.is_empty() {
                    system.retain(|x| x != atom);
                }
            } else if let Some(atom) = line.strip_prefix('*') {
                if !atom.is_empty() && !system.iter().any(|x| x == atom) {
                    system.push(atom.to_owned());
                }
            } else if allow_profile_set {
                if let Some(atom) = line.strip_prefix('-') {
                    if !atom.is_empty() {
                        profile.retain(|x| x != atom);
                    }
                } else if !profile.iter().any(|x| x == line) {
                    profile.push(line.clone());
                }
            }
        }
    }

    let mut sets_conf = BTreeMap::new();
    for file in walk_config_files(&etc_portage.join("sets.conf"))? {
        merge_ini(&read_lossy(&file)?, &mut sets_conf);
    }
    let (configured_sets, multiset_configs) = load_configured_sets(
        config_root,
        root,
        eprefix,
        eroot,
        override_eprefix,
        repos,
        &sets_conf,
        Path::new(HOST_SETS_DIR),
    )?;

    let mut custom = BTreeMap::new();
    let mut custom_set_meta = BTreeMap::new();
    materialize_static_multisets(
        etc_portage,
        repos,
        &configured_sets,
        &multiset_configs,
        &mut custom,
        &mut custom_set_meta,
        warnings,
    )?;

    let var_portage = join_under(eroot, "var/lib/portage");
    // Per Portage `ItemFileLoader` (`portage/env/loaders.py:203-220`) and
    // `WorldSelectedPackagesSet`/`WorldSelectedSetsSet` (`_sets/files.py:281,376`):
    // take `split[0]` per non-comment line, deduplicate in order, and require
    // a leading `@` prefix in `world_sets`.
    let selected_packages = grab_item_file(&var_portage.join("world"), warnings);
    let world_sets_path = var_portage.join("world_sets");
    let mut world_sets = Vec::new();
    for item in grab_item_file(&world_sets_path, warnings) {
        if let Some(name) = item.strip_prefix('@').filter(|s| !s.is_empty()) {
            let owned = name.to_owned();
            if !world_sets.contains(&owned) {
                world_sets.push(owned);
            }
        } else {
            warnings.push(format!(
                "{}: ignoring invalid world_sets entry {item:?} (must start with '@')",
                world_sets_path.display()
            ));
        }
    }
    let mut world_sets_atoms = Vec::new();
    let mut seen_sets = BTreeSet::new();
    for set_name in &world_sets {
        expand_world_set_atoms(
            set_name,
            &custom,
            &configured_sets,
            repos,
            &mut seen_sets,
            &mut world_sets_atoms,
            0,
        );
    }
    let mut selected = selected_packages.clone();
    for atom in &world_sets_atoms {
        if !selected.contains(atom) {
            selected.push(atom.clone());
        }
    }

    let preserved_path = var_portage.join("preserved_libs_registry");
    let mut preserved_rebuild_error = None;
    let preserved_rebuild = match read_regular_file_capped(
        &preserved_path,
        MAX_CONFIG_FILE_BYTES,
        "preserved_libs_registry",
        |_| true,
    ) {
        Ok(Some(bytes)) => {
            let text = String::from_utf8(bytes).map_err(|_| StoreError::Parse {
                what: "preserved_libs_registry".to_owned(),
                line: None,
                reason: "invalid UTF-8".to_owned(),
            })?;
            parse_preserved_libs_json(&text)?
        }
        Ok(None) => Vec::new(),
        Err(StoreError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => Vec::new(),
        Err(StoreError::Io { source, .. }) if source.kind() == ErrorKind::PermissionDenied => {
            preserved_rebuild_error = Some(format!(
                "cannot read {}: {source} (run as root or join the 'portage' group to query @preserved-rebuild)",
                preserved_path.display()
            ));
            Vec::new()
        }
        Err(e) => return Err(e),
    };

    Ok(PackageSets {
        system,
        profile,
        selected,
        selected_packages,
        world_sets,
        world_sets_atoms,
        preserved_rebuild,
        preserved_rebuild_error,
        custom,
        custom_set_meta,
        sets_conf,
        configured_sets,
        multiset_configs,
    })
}

fn is_static_file_set_class(class: &str) -> bool {
    matches!(
        class,
        DEFAULT_SET_CLASS | "portage._sets.files.StaticFileSet" | "files.StaticFileSet"
    )
}

fn materialize_static_multisets(
    etc_portage: &Path,
    repos: &[RepoConfig],
    configured_sets: &BTreeMap<String, ConfiguredSet>,
    multiset_configs: &BTreeMap<String, ConfiguredSet>,
    custom: &mut BTreeMap<String, Vec<String>>,
    custom_set_meta: &mut BTreeMap<String, StaticSetMeta>,
    warnings: &mut Vec<String>,
) -> Result<(), StoreError> {
    let default_sets_dir = etc_portage.join("sets");
    for (section, cfg) in multiset_configs {
        if !is_static_file_set_class(&cfg.class) {
            continue;
        }
        let dir = cfg
            .fields
            .get("directory")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|raw| PathBuf::from(substitute_repo_vars(raw, repos)))
            .unwrap_or_else(|| default_sets_dir.clone());
        let name_pattern = cfg
            .fields
            .get("name_pattern")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("${name}");
        if !name_pattern.contains("$name") && !name_pattern.contains("${name}") {
            warnings.push(format!(
                "sets.conf section '{section}': name_pattern '{name_pattern}' doesn't include ${{name}} placeholder; ignoring"
            ));
            continue;
        }
        load_static_set_dir(
            &dir,
            name_pattern,
            cfg.is_greedy(),
            cfg.world_candidate(),
            section,
            custom,
            custom_set_meta,
        )?;
    }

    // Minimal isolated fixtures without global `portage.conf` still discover
    // `<config_root>/etc/portage/sets/*` unless `[usersets]` was explicitly
    // configured (as either a multiset or a non-multiset override).
    if !multiset_configs.contains_key("usersets") && !configured_sets.contains_key("usersets") {
        load_static_set_dir(
            &default_sets_dir,
            "${name}",
            false,
            true,
            "usersets",
            custom,
            custom_set_meta,
        )?;
    }
    Ok(())
}

fn load_static_set_dir(
    dir: &Path,
    name_pattern: &str,
    greedy: bool,
    world_candidate: bool,
    creator: &str,
    custom: &mut BTreeMap<String, Vec<String>>,
    custom_set_meta: &mut BTreeMap<String, StaticSetMeta>,
) -> Result<(), StoreError> {
    for file in walk_config_files(dir)? {
        let Ok(rel) = file.strip_prefix(dir) else {
            continue;
        };
        let rel_str = rel.to_string_lossy();
        if rel_str.is_empty() || rel_str.ends_with(".metadata") {
            continue;
        }
        let set_name = name_pattern
            .replace("$name", &rel_str)
            .replace("${name}", &rel_str);
        if set_name.is_empty() {
            continue;
        }
        let items = grab_item_file_strict(&file)?;
        custom.insert(set_name.clone(), items);
        custom_set_meta.insert(
            set_name,
            StaticSetMeta {
                path: file,
                greedy,
                world_candidate,
                creator: creator.to_owned(),
            },
        );
    }
    Ok(())
}

fn expand_world_set_atoms(
    set_name: &str,
    custom: &BTreeMap<String, Vec<String>>,
    configured_sets: &BTreeMap<String, ConfiguredSet>,
    repos: &[RepoConfig],
    seen_sets: &mut BTreeSet<String>,
    out: &mut Vec<String>,
    depth: usize,
) {
    if depth >= MAX_SET_EXPAND_DEPTH || !seen_sets.insert(set_name.to_owned()) {
        return;
    }
    let entries: Option<Vec<String>> = custom.get(set_name).cloned().or_else(|| {
        let cfg = configured_sets.get(set_name)?;
        if !is_static_file_set_class(&cfg.class) {
            return None;
        }
        let raw_filename = cfg.fields.get("filename")?.trim();
        if raw_filename.is_empty() {
            return None;
        }
        let resolved = substitute_repo_vars(raw_filename, repos);
        grab_item_file_strict(Path::new(&resolved)).ok()
    });
    if let Some(entries) = entries {
        for raw in entries {
            if let Some(nested) = raw.strip_prefix('@') {
                expand_world_set_atoms(
                    nested,
                    custom,
                    configured_sets,
                    repos,
                    seen_sets,
                    out,
                    depth + 1,
                );
            } else if !out.contains(&raw) {
                out.push(raw);
            }
        }
    }
}

/// Replaces `${repository:<name>}` placeholders per Portage `StaticFileSet`
/// in a single left-to-right pass (never re-scanning replaced paths).
pub fn substitute_repo_vars(raw: &str, repos: &[RepoConfig]) -> String {
    const PREFIX: &str = "${repository:";
    if !raw.contains(PREFIX) {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find(PREFIX) {
        out.push_str(&rest[..start]);
        let after_prefix = &rest[start + PREFIX.len()..];
        let Some(end_rel) = after_prefix.find('}') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let repo_name = &after_prefix[..end_rel];
        if let Some(repo) = repos
            .iter()
            .find(|r| r.name == repo_name || r.aliases.iter().any(|a| a == repo_name))
        {
            out.push_str(&repo.location.to_string_lossy());
        } else {
            out.push_str(&rest[start..start + PREFIX.len() + end_rel + 1]);
        }
        rest = &after_prefix[end_rel + 1..];
    }
    out.push_str(rest);
    out
}

type ConfiguredSetMap = BTreeMap<String, ConfiguredSet>;

/// Loads configured sets following Portage `load_default_config` order:
/// global `sets/*.conf` -> `<repo>/sets.conf` -> `/etc/portage/sets.conf`.
#[allow(clippy::too_many_arguments)]
pub(super) fn load_configured_sets(
    config_root: &Path,
    root: &Path,
    eprefix: &str,
    eroot: &Path,
    override_eprefix: Option<&str>,
    repos: &[RepoConfig],
    user_sets_conf: &BTreeMap<String, BTreeMap<String, String>>,
    host_fallback: &Path,
) -> Result<(ConfiguredSetMap, ConfiguredSetMap), StoreError> {
    let mut merged = BTreeMap::new();
    if let Some(global_dir) = resolve_global_config_with_prefix(
        config_root,
        "usr/share/portage/config/sets",
        host_fallback,
        override_eprefix,
    ) {
        for file in walk_config_files(&global_dir)? {
            merge_ini(&read_lossy(&file)?, &mut merged);
        }
    }
    for repo in repos {
        for file in walk_config_files(&repo.location.join("sets.conf"))? {
            merge_ini(&read_lossy(&file)?, &mut merged);
        }
    }
    for (section, fields) in user_sets_conf {
        merged
            .entry(section.clone())
            .or_default()
            .extend(fields.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
    Ok(finalize_configured_sets(
        merged,
        root,
        eroot,
        eprefix,
        config_root,
    ))
}

/// Inherits `[DEFAULT]` keys into every section, interpolates
/// `%(PORTAGE_CONFIGROOT|EROOT|EPREFIX|ROOT)s` and cross-option references
/// (matching Portage `SafeConfigParser`), and splits single-set entries from
/// `multiset = true` sections (`portage/_sets/__init__.py:51-60,203-308`).
///
/// `${repository:<name>}` placeholders are intentionally left intact here so
/// `StaticFileSet` builders (`materialize_static_multisets`, `expand_world_set_atoms`,
/// and `mortis-solver`) each perform single-pass substitution without double-scanning.
fn finalize_configured_sets(
    mut merged: BTreeMap<String, BTreeMap<String, String>>,
    root: &Path,
    eroot: &Path,
    eprefix: &str,
    config_root: &Path,
) -> (ConfiguredSetMap, ConfiguredSetMap) {
    let defaults = merged.remove("DEFAULT").unwrap_or_default();
    let mut single = BTreeMap::new();
    let mut multiset = BTreeMap::new();

    for (section, raw_section) in merged {
        let mut raw_merged = defaults.clone();
        raw_merged.extend(raw_section);

        let mut fields = BTreeMap::new();
        for (k, v) in &raw_merged {
            let interpolated =
                interp_ini_value(v, &raw_merged, &defaults, root, eroot, eprefix, config_root);
            fields.insert(k.clone(), interpolated);
        }

        let class = fields
            .remove("class")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_SET_CLASS.to_owned());

        let is_multiset = match fields.get("multiset") {
            Some(v) => is_ini_true(v),
            // Portable fallback when host `portage.conf` is absent in isolated
            // fixtures and a user overrides `[usersets]` (e.g. `greedy = true`)
            // without repeating `multiset = true`.
            None => {
                section == "usersets"
                    && is_static_file_set_class(&class)
                    && !fields.contains_key("filename")
            }
        };

        if is_multiset {
            multiset.insert(section, ConfiguredSet { class, fields });
        } else {
            let set_name = fields
                .get("name")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or(section.as_str())
                .to_owned();
            single.insert(set_name, ConfiguredSet { class, fields });
        }
    }
    (single, multiset)
}

fn is_ini_true(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "1" | "yes" | "on" | "true"
    )
}

/// Lightweight, zero-VDB discovery of available Portage package set names
/// (without leading `@`) mapped to a short human-readable description or
/// Portage class hint.
///
/// Designed for shell completions (`< 2 ms`): reads only global `sets/*.conf`,
/// `<config_root>/etc/portage/sets.conf`, and static multiset directories
/// (`[usersets]` / `/etc/portage/sets/`) without loading profiles,
/// repositories, or `/var/db/pkg`. Omits raw `multiset = true` section names
/// (such as `usersets`).
pub fn discover_set_names(config_root: &Path) -> BTreeMap<String, String> {
    let override_eprefix = var_os_utf8("PORTAGE_OVERRIDE_EPREFIX");
    discover_set_names_with_options(
        config_root,
        Path::new(HOST_SETS_DIR),
        override_eprefix.as_deref(),
    )
}

#[cfg(test)]
pub(super) fn discover_set_names_with_fallback(
    config_root: &Path,
    host_fallback: &Path,
) -> BTreeMap<String, String> {
    discover_set_names_with_options(config_root, host_fallback, None)
}

fn discover_set_names_with_options(
    config_root: &Path,
    host_fallback: &Path,
    override_eprefix: Option<&str>,
) -> BTreeMap<String, String> {
    const CORE_BUILTINS: [&str; 8] = [
        "installed",
        "preserved-rebuild",
        "profile",
        "selected",
        "selected-packages",
        "selected-sets",
        "system",
        "world",
    ];

    let mut out: BTreeMap<String, String> = CORE_BUILTINS
        .into_iter()
        .map(|k| {
            (
                k.to_owned(),
                known_set_description(k).unwrap_or("").to_owned(),
            )
        })
        .collect();

    let etc_portage = join_under(config_root, "etc/portage");
    let mut merged = BTreeMap::new();
    if let Some(global_dir) = resolve_global_config_with_prefix(
        config_root,
        "usr/share/portage/config/sets",
        host_fallback,
        override_eprefix,
    ) && let Ok(files) = walk_config_files(&global_dir)
    {
        for file in files {
            if let Ok(text) = read_lossy(&file) {
                merge_ini(&text, &mut merged);
            }
        }
    }
    if let Ok(files) = walk_config_files(&etc_portage.join("sets.conf")) {
        for file in files {
            if let Ok(text) = read_lossy(&file) {
                merge_ini(&text, &mut merged);
            }
        }
    }

    let eprefix = override_eprefix.unwrap_or("");
    let (configured_sets, multiset_configs) =
        finalize_configured_sets(merged, Path::new("/"), Path::new("/"), eprefix, config_root);

    for (name, cfg) in &configured_sets {
        let desc = known_set_description(name)
            .map(str::to_owned)
            .unwrap_or_else(|| {
                if is_static_file_set_class(&cfg.class) {
                    "Custom Portage set".to_owned()
                } else {
                    cfg.class.clone()
                }
            });
        out.insert(name.clone(), desc);
    }

    let default_sets_dir = etc_portage.join("sets");
    let mut static_dirs: Vec<(PathBuf, String)> = Vec::new();
    for cfg in multiset_configs.values() {
        if !is_static_file_set_class(&cfg.class) {
            continue;
        }
        let dir = cfg
            .fields
            .get("directory")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| default_sets_dir.clone());
        let pat = cfg
            .fields
            .get("name_pattern")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or("${name}");
        if pat.contains("$name") || pat.contains("${name}") {
            static_dirs.push((dir, pat.to_owned()));
        }
    }
    if !multiset_configs.contains_key("usersets") && !configured_sets.contains_key("usersets") {
        static_dirs.push((default_sets_dir, "${name}".to_owned()));
    }

    for (dir, pat) in static_dirs {
        if let Ok(files) = walk_config_files(&dir) {
            for file in files {
                if let Ok(rel) = file.strip_prefix(&dir)
                    && let Some(rel_str) = rel.to_str()
                    && !rel_str.is_empty()
                    && !rel_str.ends_with(".metadata")
                {
                    let name = pat.replace("$name", rel_str).replace("${name}", rel_str);
                    if !name.is_empty() {
                        out.entry(name)
                            .or_insert_with(|| "Custom Portage set".to_owned());
                    }
                }
            }
        }
    }

    out
}

fn known_set_description(name: &str) -> Option<&'static str> {
    Some(match name {
        "world" => "Selected packages + system + profile",
        "system" => "Base system packages",
        "profile" => "Profile system/default packages",
        "selected" => "User-selected packages (/var/lib/portage/world)",
        "selected-packages" => "User-selected package atoms",
        "selected-sets" => "User-selected package sets",
        "installed" => "All installed packages",
        "preserved-rebuild" => "Packages linking preserved libraries",
        "live-rebuild" => "Installed live ebuilds (PROPERTIES=live)",
        "deprecated-live-rebuild" => "Installed ebuilds inheriting live eclasses",
        "module-rebuild" => "Packages owning kernel modules (/lib/modules)",
        "x11-module-rebuild" => "X11 driver/module packages",
        "golang-rebuild" => "Installed packages built with Go",
        "rust-rebuild" => "Installed packages built with Rust",
        "rebuilt-binaries" => "Installed packages with newer matching binpkgs",
        "changed-subslot" => "Installed packages with changed subslots",
        "changed-deps" => "Installed packages with changed dependencies",
        "downgrade" => "Installed packages newer than visible ebuilds",
        "unavailable" => "Installed packages with no visible ebuild",
        "security" => "Packages affected by unapplied GLSAs",
        "smart-live-rebuild" => "Live ebuilds with upstream VCS changes",
        _ => return None,
    })
}

/// Parses an item file matching Portage `ItemFileLoader` (`portage/env/loaders.py:203-220`):
/// skips empty and `#`-comment lines, takes strictly `split[0]` (ignoring trailing
/// tokens on the line), and deduplicates preserving first-seen order.
fn parse_item_lines(text: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for raw in text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(first) = trimmed.split_whitespace().next()
            && seen.insert(first)
        {
            out.push(first.to_owned());
        }
    }
    out
}

fn grab_item_file_strict(path: &Path) -> Result<Vec<String>, StoreError> {
    if !path.is_file() {
        return Ok(Vec::new());
    }
    Ok(parse_item_lines(&read_lossy(path)?))
}

fn grab_item_file(path: &Path, warnings: &mut Vec<String>) -> Vec<String> {
    match grab_item_file_strict(path) {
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
