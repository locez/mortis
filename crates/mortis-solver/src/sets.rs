//! Unified Portage package-set expansion for `mortis-solver`.
//!
//! Single DRY source of truth shared by Stage 1 overlay hydration, Stage A SAT
//! target encoding, `depclean`, `WorldMatcher`, and fuzzy `"did you mean?"`
//! set suggestions:
//! - Built-in structural sets (`@world`, `@system`, `@profile`, `@selected`,
//!   `@selected-packages`, `@selected-sets`, `@installed`, `@preserved-rebuild`).
//! - Pure-Rust generic evaluators driven by `config.sets.configured_sets`
//!   (with built-in defaults when `portage.conf` is absent in minimal fixtures):
//!   - `portage.sets.dbapi.OwnerSet` (`@module-rebuild`, `portage.conf`'s
//!     `@x11-module-rebuild`) via lazy `mortis_store::vdb::vdb_packages_owning`.
//!   - `portage.sets.dbapi.VariableSet` (`@live-rebuild`, `xorg.conf`'s
//!     `@x11-module-rebuild`, `@golang-rebuild`, `@rust-rebuild`, and custom
//!     VDB `VariableSet` sections).
//!   - `portage.sets.base.DummyPackageSet` and `portage.sets.files.StaticFileSet`.
//! - Strictly lazy on-demand fallback to [`SetPluginExpander`] for external
//!   plugin-backed sets (`@smart-live-rebuild`, `@security`, etc.), cached
//!   per resolve operation so Stage 1 hydration + Stage 2 resolution invoke a
//!   plugin at most once (and zero times for native sets).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::{Path, PathBuf};

use mortis_pms::{Cpn, DepAtom};
use mortis_store::config::{ConfiguredSet, PortageConfig, SetExpandContext, SetPluginExpander};
use mortis_store::use_eval::UseEvaluator;
use mortis_store::vdb::{VdbIndex, VdbPkg, vdb_packages_owning_in_eroot};

#[path = "sets_multiset.rs"]
mod multiset;

use crate::model::GroundedAtom;
use crate::sets_var::{eval_variable_set, vdb_slot_atom};
use crate::target::{TargetError, format_set_did_you_mean};
use crate::updates::ScopedUpdates;

use self::multiset::{
    MultisetMatch, canonical_set_class, collect_multiset_known_names, expand_category_set_single,
    expand_config_file_set_single, find_third_party_multiset_class, is_plugin_set_not_found,
    read_grab_lines, split_shell_words, try_expand_native_multiset,
};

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

const DEFAULT_NATIVE_SETS: [&str; 5] = [
    "golang-rebuild",
    "live-rebuild",
    "module-rebuild",
    "rust-rebuild",
    "x11-module-rebuild",
];

/// Result of expanding one or more Portage package sets.
#[derive(Debug, Default, Clone)]
pub(crate) struct ExpandedSet {
    /// Deduplicated expanded package atoms in deterministic order.
    pub(crate) atoms: Vec<DepAtom>,
    /// `(Cpn, Slot)` pairs contributed by `@preserved-rebuild` (force-rebuilt
    /// even under selective flags like `-u`).
    pub(crate) preserved_slots: HashSet<(Cpn, String)>,
    /// Non-fatal deduplicated warnings (e.g. deferred `@preserved-rebuild`
    /// permission errors or unparseable plugin atoms).
    pub(crate) warnings: Vec<String>,
    seen_atoms: HashSet<DepAtom>,
    seen_warnings: HashSet<String>,
}

impl ExpandedSet {
    fn push_atom(&mut self, atom: DepAtom) {
        if self.seen_atoms.insert(atom.clone()) {
            self.atoms.push(atom);
        }
    }

    fn push_warning(&mut self, warning: String) {
        if self.seen_warnings.insert(warning.clone()) {
            self.warnings.push(warning);
        }
    }
}

/// Per-operation cache for lazy set evaluations (external plugin subprocesses
/// and VDB `CONTENTS` owner scans) shared across Stage 1 hydration and Stage 2
/// SAT resolution.
#[derive(Debug)]
pub(crate) struct SetExpansionCache<'a> {
    expander: Option<&'a dyn SetPluginExpander>,
    plugin_results: HashMap<String, Result<Vec<String>, String>>,
    owner_results: HashMap<(Vec<String>, Vec<String>), Vec<DepAtom>>,
}

impl<'a> SetExpansionCache<'a> {
    /// Creates a cache backed by `expander` for on-demand plugin sets.
    pub(crate) fn new(expander: &'a dyn SetPluginExpander) -> Self {
        Self {
            expander: Some(expander),
            plugin_results: HashMap::new(),
            owner_results: HashMap::new(),
        }
    }

    fn expand_plugin(&mut self, config: &PortageConfig, name: &str) -> Result<Vec<String>, String> {
        if let Some(cached) = self.plugin_results.get(name) {
            return cached.clone();
        }
        let Some(expander) = self.expander else {
            return Ok(Vec::new());
        };
        let mut ctx = SetExpandContext::from_config(config);
        ctx.getbinpkgs = config.features.contains("getbinpkg");
        let res = expander.expand_set_with_context(&ctx, name);
        self.plugin_results.insert(name.to_owned(), res.clone());
        res
    }

    fn eval_owner_set(
        &mut self,
        config: &PortageConfig,
        updates: &ScopedUpdates,
        vdb: &VdbIndex,
        includes: Vec<String>,
        excludes: Vec<String>,
    ) -> Vec<DepAtom> {
        let key = (includes, excludes);
        if let Some(cached) = self.owner_results.get(&key) {
            return cached.clone();
        }
        let inc_refs: Vec<&str> = key.0.iter().map(String::as_str).collect();
        let exc_refs: Vec<&str> = key.1.iter().map(String::as_str).collect();
        let eroot = config.eroot();
        let atoms: Vec<DepAtom> =
            vdb_packages_owning_in_eroot(&config.root, &eroot, vdb, &inc_refs, &exc_refs)
                .into_iter()
                .filter_map(|pkg| vdb_slot_atom(updates, pkg))
                .collect();
        self.owner_results.insert(key, atoms.clone());
        atoms
    }
}

/// Returns `true` when directly targeting `@name` without selective flags
/// (`-u`, `-N`, `-U`, `-n`, `--changed-slot`) should reinstall already-installed
/// members (rebuild/dynamic/custom/plugin sets such as `@module-rebuild`,
/// `@live-rebuild`, `@rust-rebuild`, `@smart-live-rebuild`), as opposed to
/// umbrella state sets (`@world`, `@system`, `@profile`, `@selected*`, `@installed`).
pub(crate) fn set_reinstalls_when_unselective(name: &str) -> bool {
    !matches!(
        name.trim().trim_start_matches('@'),
        "world"
            | "system"
            | "profile"
            | "selected"
            | "selected-packages"
            | "selected-sets"
            | "installed"
    )
}

/// Returns all known package set names (without leading `@`) for fuzzy
/// `"did you mean: @...?"` diagnostics.
pub(crate) fn known_set_names(config: &PortageConfig) -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for s in CORE_BUILTINS {
        names.insert(s.to_owned());
    }
    for s in DEFAULT_NATIVE_SETS {
        names.insert(s.to_owned());
    }
    for s in config.sets.configured_sets.keys() {
        names.insert(s.clone());
    }
    for s in config.sets.custom.keys() {
        names.insert(s.clone());
    }
    collect_multiset_known_names(config, &mut names);
    names
}

/// Expands `name` (with or without leading `@`) into `out`, tracking cycles in
/// `visited` and reusing lazy evaluations from `cache`.
///
/// When `strict` is `true` (used by `depclean` root protection per D-01), ANY
/// unrecognized or unparseable atom entry across `@system`, `@profile`,
/// `@selected`, `@world_sets`, custom/static/dummy sets, or plugin sets fails
/// closed with a [`TargetError`] instead of silently dropping entries.
#[allow(clippy::too_many_arguments)]
pub(crate) fn expand_set(
    config: &PortageConfig,
    vdb: &VdbIndex,
    name: &str,
    visited: &mut HashSet<String>,
    cache: &mut SetExpansionCache<'_>,
    strict: bool,
    out: &mut ExpandedSet,
) -> Result<(), TargetError> {
    let updates = ScopedUpdates::from_config(config);
    expand_set_inner(config, &updates, vdb, name, visited, cache, strict, out)
}

#[allow(clippy::too_many_arguments)]
fn expand_set_inner(
    config: &PortageConfig,
    updates: &ScopedUpdates,
    vdb: &VdbIndex,
    name: &str,
    visited: &mut HashSet<String>,
    cache: &mut SetExpansionCache<'_>,
    strict: bool,
    out: &mut ExpandedSet,
) -> Result<(), TargetError> {
    let name = name.trim().trim_start_matches('@');
    if name.is_empty() {
        return Err(set_error("empty package set name '@'".to_owned()));
    }
    if !visited.insert(name.to_owned()) {
        return Ok(());
    }

    let sets = &config.sets;
    match name {
        "world" => {
            expand_set_inner(config, updates, vdb, "system", visited, cache, strict, out)?;
            expand_set_inner(config, updates, vdb, "profile", visited, cache, strict, out)?;
            expand_set_inner(
                config, updates, vdb, "selected", visited, cache, strict, out,
            )?;
            return Ok(());
        }
        "system" => {
            return push_raw_atoms(
                updates,
                vdb,
                "@system",
                sets.system.iter().map(String::as_str),
                strict,
                out,
            );
        }
        "profile" => {
            return push_raw_atoms(
                updates,
                vdb,
                "@profile",
                sets.profile.iter().map(String::as_str),
                strict,
                out,
            );
        }
        "selected" => {
            let pkg_atoms = selected_package_atoms(config);
            push_raw_atoms(
                updates,
                vdb,
                "@selected",
                pkg_atoms.iter().map(String::as_str),
                strict,
                out,
            )?;
            return expand_world_sets(config, updates, vdb, visited, cache, strict, out);
        }
        "selected-packages" => {
            let pkg_atoms = selected_package_atoms(config);
            return push_raw_atoms(
                updates,
                vdb,
                "@selected-packages",
                pkg_atoms.iter().map(String::as_str),
                strict,
                out,
            );
        }
        "selected-sets" => {
            return expand_world_sets(config, updates, vdb, visited, cache, true, out);
        }
        "installed" => {
            for pkg in &vdb.packages {
                if let Some(atom) = vdb_slot_atom(updates, pkg) {
                    out.push_atom(atom);
                }
            }
            return Ok(());
        }
        "preserved-rebuild" => {
            if let Some(err) = &sets.preserved_rebuild_error {
                out.push_warning(err.clone());
            }
            for idx in crate::depclean_libs::preserved_rebuild_consumers(config, vdb) {
                let pkg = &vdb.packages[idx];
                let (eff_cpv, eff_slot) = updates.effective_vdb_cpv_slot(pkg);
                out.preserved_slots
                    .insert((eff_cpv.cpn(), eff_slot.slot.clone()));
                if let Ok(atom) = format!("{}:{}", eff_cpv.cpn(), eff_slot.slot).parse::<DepAtom>()
                {
                    out.push_atom(atom);
                }
            }
            return Ok(());
        }
        _ => {}
    }

    if let Some(cfg) = sets.configured_sets.get(name) {
        return expand_configured_set(config, updates, vdb, name, cfg, visited, cache, strict, out);
    }

    if let Some(entries) = sets.custom.get(name) {
        let greedy = sets
            .custom_set_meta
            .get(name)
            .is_some_and(|meta| meta.greedy);
        return expand_raw_entries(
            config,
            updates,
            vdb,
            &format!("@{name}"),
            entries.iter().map(String::as_str),
            visited,
            cache,
            strict,
            greedy,
            out,
        );
    }

    match try_expand_native_multiset(config, updates, vdb, name, out)? {
        MultisetMatch::Expanded => return Ok(()),
        MultisetMatch::DelegatePlugin { class } => {
            return expand_via_plugin(
                config, updates, vdb, name, &class, visited, cache, strict, out,
            );
        }
        MultisetMatch::NoMatch => {}
    }

    if let Some(default_cfg) = builtin_default_configured_set(name) {
        return expand_configured_set(
            config,
            updates,
            vdb,
            name,
            &default_cfg,
            visited,
            cache,
            strict,
            out,
        );
    }

    if let Some(plugin_class) = find_third_party_multiset_class(config, name) {
        match cache.expand_plugin(config, name) {
            Ok(raw_atoms) => {
                return expand_raw_entries(
                    config,
                    updates,
                    vdb,
                    &format!("@{name}"),
                    raw_atoms.iter().map(String::as_str),
                    visited,
                    cache,
                    strict,
                    false,
                    out,
                );
            }
            Err(detail) if is_plugin_set_not_found(&detail) => {}
            Err(detail) => return Err(plugin_expand_error(name, plugin_class, detail)),
        }
    }

    let mut hints = Vec::new();
    if let Some(dym) = format_set_did_you_mean(config, name) {
        hints.push(dym);
    }
    Err(TargetError {
        summary: format!("unknown package set '@{name}'"),
        explanation: String::new(),
        hints,
    })
}

fn expand_world_sets(
    config: &PortageConfig,
    updates: &ScopedUpdates,
    vdb: &VdbIndex,
    visited: &mut HashSet<String>,
    cache: &mut SetExpansionCache<'_>,
    strict: bool,
    out: &mut ExpandedSet,
) -> Result<(), TargetError> {
    for ws in &config.sets.world_sets {
        let ws_name = ws.trim().trim_start_matches('@');
        if ws_name.is_empty() {
            continue;
        }
        if let Err(mut err) =
            expand_set_inner(config, updates, vdb, ws_name, visited, cache, strict, out)
        {
            if err.summary == format!("unknown package set '@{ws_name}'") {
                err.summary = format!("unknown package set '@{ws_name}' in world_sets");
                err.hints.push(format!(
                    "Use `mortis --deselect @{ws_name}` to remove this set from world_sets"
                ));
            }
            return Err(err);
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn expand_configured_set(
    config: &PortageConfig,
    updates: &ScopedUpdates,
    vdb: &VdbIndex,
    name: &str,
    cfg: &ConfiguredSet,
    visited: &mut HashSet<String>,
    cache: &mut SetExpansionCache<'_>,
    strict: bool,
    out: &mut ExpandedSet,
) -> Result<(), TargetError> {
    let canonical_class = canonical_set_class(&cfg.class);
    match canonical_class {
        "dbapi.OwnerSet" => {
            if let Some(files_raw) = cfg.fields.get("files") {
                let includes = split_shell_words(files_raw);
                let excludes = cfg
                    .fields
                    .get("exclude-files")
                    .map(|s| split_shell_words(s))
                    .unwrap_or_default();
                for atom in cache.eval_owner_set(config, updates, vdb, includes, excludes) {
                    out.push_atom(atom);
                }
                return Ok(());
            }
        }
        "dbapi.VariableSet" => {
            if let Some(atoms) = eval_variable_set(config, updates, cfg, vdb) {
                for atom in atoms {
                    out.push_atom(atom);
                }
                return Ok(());
            }
        }
        "dbapi.CategorySet" => {
            if expand_category_set_single(config, updates, vdb, name, cfg, out)? {
                return Ok(());
            }
        }
        "files.ConfigFileSet" => {
            if expand_config_file_set_single(config, updates, vdb, name, cfg, out)? {
                return Ok(());
            }
        }
        "base.DummyPackageSet" => {
            let pkgs = cfg.fields.get("packages").map(String::as_str).unwrap_or("");
            return expand_raw_entries(
                config,
                updates,
                vdb,
                &format!("@{name}"),
                pkgs.split_whitespace(),
                visited,
                cache,
                strict,
                false,
                out,
            );
        }
        "files.StaticFileSet" => {
            let greedy = parse_set_bool(cfg, name, "greedy", false)?;
            let owned_lines;
            let entries: Option<&[String]> = if let Some(raw_filename) = cfg.fields.get("filename")
            {
                let raw_filename = raw_filename.trim();
                if !raw_filename.is_empty() && !raw_filename.contains('%') {
                    let (substituted, has_repo_var) =
                        substitute_repo_vars(raw_filename, config, name)?;
                    let resolved = if has_repo_var {
                        PathBuf::from(substituted)
                    } else {
                        resolve_static_file_path(config, Path::new(&substituted))
                    };
                    owned_lines = read_grab_lines(&resolved);
                    Some(&owned_lines)
                } else {
                    None
                }
            } else {
                config.sets.custom.get(name).map(Vec::as_slice)
            };
            if let Some(entries) = entries {
                return expand_raw_entries(
                    config,
                    updates,
                    vdb,
                    &format!("@{name}"),
                    entries.iter().map(String::as_str),
                    visited,
                    cache,
                    strict,
                    greedy,
                    out,
                );
            }
        }
        "dbapi.EverythingSet"
        | "profiles.PackagesSystemSet"
        | "ProfilePackageSet.ProfilePackageSet"
        | "files.WorldSelectedSet"
        | "files.WorldSelectedPackagesSet"
        | "files.WorldSelectedSetsSet"
        | "libs.PreservedLibraryConsumerSet" => {
            let builtin = match canonical_class {
                "dbapi.EverythingSet" => "installed",
                "profiles.PackagesSystemSet" => "system",
                "ProfilePackageSet.ProfilePackageSet" => "profile",
                "files.WorldSelectedSet" => "selected",
                "files.WorldSelectedPackagesSet" => "selected-packages",
                "files.WorldSelectedSetsSet" => "selected-sets",
                "libs.PreservedLibraryConsumerSet" => "preserved-rebuild",
                _ => unreachable!(),
            };
            return expand_set_inner(config, updates, vdb, builtin, visited, cache, strict, out);
        }
        _ => {}
    }

    // On-demand external plugin fallback (e.g. `@smart-live-rebuild`,
    // `@security`, or any custom Python Portage set class).
    expand_via_plugin(
        config, updates, vdb, name, &cfg.class, visited, cache, strict, out,
    )
}

#[allow(clippy::too_many_arguments)]
fn expand_via_plugin(
    config: &PortageConfig,
    updates: &ScopedUpdates,
    vdb: &VdbIndex,
    name: &str,
    class: &str,
    visited: &mut HashSet<String>,
    cache: &mut SetExpansionCache<'_>,
    strict: bool,
    out: &mut ExpandedSet,
) -> Result<(), TargetError> {
    let raw_atoms = cache
        .expand_plugin(config, name)
        .map_err(|detail| plugin_expand_error(name, class, detail))?;
    expand_raw_entries(
        config,
        updates,
        vdb,
        &format!("@{name}"),
        raw_atoms.iter().map(String::as_str),
        visited,
        cache,
        strict,
        false,
        out,
    )
}

fn plugin_expand_error(name: &str, class: &str, detail: String) -> TargetError {
    let mut hints = Vec::new();
    if detail.contains("ModuleNotFoundError") || detail.contains("ImportError") {
        hints.push(format!(
            "Ensure the Portage set plugin providing '{class}' for '@{name}' is installed"
        ));
    }
    TargetError {
        summary: format!("failed to expand package set '@{name}'"),
        explanation: detail,
        hints,
    }
}

fn set_error(summary: String) -> TargetError {
    TargetError {
        summary,
        explanation: String::new(),
        hints: Vec::new(),
    }
}

/// Parses a boolean option from a `sets.conf` section matching Portage
/// `portage._sets.get_boolean`.
fn parse_set_bool(
    cfg: &ConfiguredSet,
    set_name: &str,
    option: &str,
    default: bool,
) -> Result<bool, TargetError> {
    let Some(raw) = cfg.fields.get(option) else {
        return Ok(default);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "yes" | "on" | "true" => Ok(true),
        "0" | "no" | "off" | "false" => Ok(false),
        _ => Err(set_error(format!(
            "invalid value '{}' for option '{option}' in package set '@{set_name}'",
            raw.trim()
        ))),
    }
}

/// Replaces `${repository:<name>}` placeholders in a `StaticFileSet` path
/// matching Portage `StaticFileSet.singleBuilder` (`portage/_sets/files.py`),
/// preferring canonical repository names over aliases in a single non-re-scanning
/// left-to-right pass.
fn substitute_repo_vars(
    raw: &str,
    config: &PortageConfig,
    set_name: &str,
) -> Result<(String, bool), TargetError> {
    const PREFIX: &str = "${repository:";
    if !raw.contains(PREFIX) {
        return Ok((raw.to_owned(), false));
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    let mut replaced = false;
    while let Some(start) = rest.find(PREFIX) {
        out.push_str(&rest[..start]);
        let after_prefix = &rest[start + PREFIX.len()..];
        let Some(end_rel) = after_prefix.find('}') else {
            out.push_str(&rest[start..]);
            return Ok((out, replaced));
        };
        let repo_name = &after_prefix[..end_rel];
        if repo_name.is_empty() {
            out.push_str(&rest[start..start + PREFIX.len() + 1]);
            rest = &after_prefix[1..];
            continue;
        }
        let loc = config
            .repos
            .iter()
            .find(|r| r.name == repo_name && !r.location.as_os_str().is_empty())
            .or_else(|| {
                config.repos.iter().find(|r| {
                    !r.location.as_os_str().is_empty()
                        && r.aliases.iter().any(|a| a == repo_name)
                })
            })
            .map(|r| r.location.as_path())
            .ok_or_else(|| {
                set_error(format!(
                    "could not find repository '{repo_name}' referenced by package set '@{set_name}'"
                ))
            })?;
        out.push_str(&loc.to_string_lossy());
        replaced = true;
        rest = &after_prefix[end_rel + 1..];
    }
    out.push_str(rest);
    Ok((out, replaced))
}

/// Anchors a `StaticFileSet` `filename` under `config.config_root` whenever
/// `config_root` is non-empty and not `/` (D-18), without double-prefixing
/// paths that were already interpolated under `config_root`.
fn resolve_static_file_path(config: &PortageConfig, raw: &Path) -> PathBuf {
    let cfg_root = &config.config_root;
    if !cfg_root.as_os_str().is_empty() && cfg_root != Path::new("/") {
        if raw.starts_with(cfg_root) {
            return raw.to_path_buf();
        }
        if let Ok(rel) = raw.strip_prefix("/") {
            return cfg_root.join(rel);
        }
        return cfg_root.join(raw);
    }
    raw.to_path_buf()
}

/// Built-in default definitions mirroring `/usr/share/portage/config/sets/portage.conf`
/// so native sets still work cleanly in minimal fixtures without `portage.conf`.
fn builtin_default_configured_set(name: &str) -> Option<ConfiguredSet> {
    let make = |class: &str, pairs: &[(&str, &str)]| ConfiguredSet {
        class: class.to_owned(),
        fields: pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
    };
    Some(match name {
        "module-rebuild" => make(
            "portage.sets.dbapi.OwnerSet",
            &[
                ("files", "/lib/modules"),
                ("exclude-files", "/usr/src/linux*"),
            ],
        ),
        "x11-module-rebuild" => make(
            "portage.sets.dbapi.OwnerSet",
            &[
                ("files", "/usr/lib*/xorg/modules"),
                ("exclude-files", "/usr/bin/Xorg"),
            ],
        ),
        "live-rebuild" => make(
            "portage.sets.dbapi.VariableSet",
            &[("variable", "PROPERTIES"), ("includes", "live")],
        ),
        "golang-rebuild" => make(
            "portage.sets.dbapi.VariableSet",
            &[
                ("variable", "BDEPEND"),
                ("includes", "dev-lang/go"),
                ("excludes_output", "dev-lang/go dev-lang/go-bootstrap"),
            ],
        ),
        "rust-rebuild" => make(
            "portage.sets.dbapi.VariableSet",
            &[
                ("variable", "BDEPEND"),
                ("includes", "dev-lang/rust dev-lang/rust-bin"),
                ("excludes_output", "dev-lang/rust dev-lang/rust-bin"),
            ],
        ),
        _ => return None,
    })
}

#[allow(clippy::too_many_arguments)]
fn expand_raw_entries<'a>(
    config: &PortageConfig,
    updates: &ScopedUpdates,
    vdb: &VdbIndex,
    source_label: &str,
    entries: impl IntoIterator<Item = &'a str>,
    visited: &mut HashSet<String>,
    cache: &mut SetExpansionCache<'_>,
    strict: bool,
    greedy: bool,
    out: &mut ExpandedSet,
) -> Result<(), TargetError> {
    let mut profile_iuse_eff: Option<BTreeSet<String>> = None;
    for raw in entries {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(sub) = t.strip_prefix('@') {
            expand_set_inner(config, updates, vdb, sub, visited, cache, strict, out)?;
        } else if let Ok(atom) = t.parse::<DepAtom>() {
            let rewritten = updates.rewrite_root_atom(vdb, &atom);
            if greedy {
                push_greedy_vdb_slots(config, updates, vdb, &rewritten, &mut profile_iuse_eff, out);
            }
            out.push_atom(rewritten);
        } else if strict {
            return Err(set_error(format!(
                "invalid or unrecognized entry '{t}' in {source_label}"
            )));
        } else {
            out.push_warning(format!("ignoring invalid entry '{t}' in {source_label}"));
        }
    }
    Ok(())
}

/// Expands all currently installed slots matching `atom` for `StaticFileSet`
/// `greedy = true` (`portage/_sets/files.py:92-101`), emitting `<cp>:<slot>`
/// per matching VDB package in O(matches) via `vdb.by_cpn` + move aliases.
fn push_greedy_vdb_slots(
    config: &PortageConfig,
    updates: &ScopedUpdates,
    vdb: &VdbIndex,
    atom: &DepAtom,
    profile_iuse_eff: &mut Option<BTreeSet<String>>,
    out: &mut ExpandedSet,
) {
    let empty_use = BTreeSet::new();
    let grounded =
        (!atom.use_deps.is_empty()).then(|| GroundedAtom::from_dep_atom(atom, &empty_use));
    if grounded.is_some() && profile_iuse_eff.is_none() {
        *profile_iuse_eff = Some(UseEvaluator::new(config).profile_iuse_effective().clone());
    }
    for cpn in updates.reverse_move_aliases(&atom.cpn) {
        for pkg in vdb.get(&cpn) {
            let (eff_cpv, eff_slot) = updates.effective_vdb_cpv_slot(pkg);
            let pkg_repo = (!pkg.repo.is_empty()).then_some(pkg.repo.as_str());
            if !atom.matches_pkg(&eff_cpv, Some(&eff_slot), pkg_repo) {
                continue;
            }
            if let Some(g) = &grounded
                && !vdb_matches_use_deps(pkg, g, profile_iuse_eff.as_ref().unwrap())
            {
                continue;
            }
            if let Some(slot_atom) = vdb_slot_atom(updates, pkg) {
                out.push_atom(slot_atom);
            }
        }
    }
}

fn vdb_matches_use_deps(
    pkg: &VdbPkg,
    atom: &GroundedAtom,
    profile_iuse_eff: &BTreeSet<String>,
) -> bool {
    let explicit: BTreeSet<String> = pkg.iuse.iter().map(|e| e.flag.clone()).collect();
    let mut iuse_eff = match &pkg.iuse_effective {
        Some(s) => s.clone(),
        None => {
            let mut s = explicit.clone();
            s.extend(profile_iuse_eff.iter().cloned());
            if pkg.eapi.parse::<u32>().unwrap_or(0) >= 5 {
                s.extend(pkg.use_enabled.iter().cloned());
            }
            s
        }
    };
    iuse_eff.extend(explicit);
    let enabled: BTreeSet<String> = pkg
        .use_enabled
        .iter()
        .filter(|f| iuse_eff.contains(*f))
        .cloned()
        .collect();
    atom.matches_use(&iuse_eff, &enabled)
}

fn push_raw_atoms<'a>(
    updates: &ScopedUpdates,
    vdb: &VdbIndex,
    source_label: &str,
    raws: impl IntoIterator<Item = &'a str>,
    strict: bool,
    out: &mut ExpandedSet,
) -> Result<(), TargetError> {
    for raw in raws {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(atom) = t.parse::<DepAtom>() {
            out.push_atom(updates.rewrite_root_atom(vdb, &atom));
        } else if strict {
            return Err(set_error(format!(
                "invalid or unrecognized entry '{t}' in {source_label}"
            )));
        } else {
            out.push_warning(format!("ignoring invalid entry '{t}' in {source_label}"));
        }
    }
    Ok(())
}

/// Returns atoms strictly belonging to `/var/lib/portage/world` (`@selected-packages`),
/// excluding `@world_sets` atoms that `PortageConfig` also unions into `sets.selected`
/// while preserving synthetic in-memory fixtures that populate only `sets.selected`.
pub(crate) fn selected_only_atoms(config: &PortageConfig) -> Vec<String> {
    let sets = &config.sets;
    if !sets.selected_packages.is_empty() {
        return sets.selected_packages.clone();
    }
    if !sets.world_sets_atoms.is_empty() {
        let ws: HashSet<&str> = sets.world_sets_atoms.iter().map(String::as_str).collect();
        return sets
            .selected
            .iter()
            .filter(|a| !ws.contains(a.as_str()))
            .cloned()
            .collect();
    }
    sets.selected.clone()
}

/// Returns `/var/lib/portage/world` atoms strictly (excluding `world_sets`),
/// using `config.sets.selected_packages` / `config.eroot()` and falling back to
/// `selected_only_atoms` for in-memory synthetic fixtures.
fn selected_package_atoms(config: &PortageConfig) -> Vec<String> {
    if !config.sets.selected_packages.is_empty() {
        return config.sets.selected_packages.clone();
    }
    let eroot = config.eroot();
    if !eroot.as_os_str().is_empty() {
        let var_portage = eroot.join("var/lib/portage");
        let world_path = var_portage.join("world");
        if world_path.is_file() {
            return read_grab_lines(&world_path);
        }
        if var_portage.join("world_sets").is_file() {
            return Vec::new();
        }
    }
    selected_only_atoms(config)
}

#[cfg(test)]
#[path = "sets_tests.rs"]
mod tests;
