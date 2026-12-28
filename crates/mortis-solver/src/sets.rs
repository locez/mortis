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

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

use mortis_pms::{Cpn, Cpv, DepAtom, DepExpr, Slot, SlotDep, parse_dep_expr};
use mortis_store::config::{ConfiguredSet, PortageConfig, SetPluginExpander};
use mortis_store::vdb::{VdbIndex, VdbPkg, vdb_packages_owning_in_eroot};

use crate::target::{TargetError, format_set_did_you_mean};
use crate::updates::{effective_vdb_cpv_slot, rewrite_dep_atom, rewrite_dep_expr};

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

    /// Creates a pure-Rust cache that never invokes external plugins (used
    /// when seeding `@world_sets` protection in `WorldMatcher` / `why`).
    pub(crate) fn native_only() -> Self {
        Self {
            expander: None,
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
        let res = expander.expand_set(&config.config_root, &config.root, name);
        self.plugin_results.insert(name.to_owned(), res.clone());
        res
    }

    fn eval_owner_set(
        &mut self,
        config: &PortageConfig,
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
                .filter_map(|pkg| vdb_slot_atom(config, pkg))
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
    names
}

/// Expands `name` (with or without leading `@`) into `out`, tracking cycles in
/// `visited` and reusing lazy evaluations from `cache`.
pub(crate) fn expand_set(
    config: &PortageConfig,
    vdb: &VdbIndex,
    name: &str,
    visited: &mut HashSet<String>,
    cache: &mut SetExpansionCache<'_>,
    out: &mut ExpandedSet,
) -> Result<(), TargetError> {
    let name = name.trim().trim_start_matches('@');
    if name.is_empty() {
        return Err(TargetError {
            summary: "empty package set name '@'".to_owned(),
            explanation: String::new(),
            hints: Vec::new(),
        });
    }
    if !visited.insert(name.to_owned()) {
        return Ok(());
    }

    let sets = &config.sets;
    match name {
        "world" => {
            expand_set(config, vdb, "system", visited, cache, out)?;
            expand_set(config, vdb, "profile", visited, cache, out)?;
            expand_set(config, vdb, "selected", visited, cache, out)?;
            return Ok(());
        }
        "system" => {
            push_raw_atoms(config, sets.system.iter().map(String::as_str), out);
            return Ok(());
        }
        "profile" => {
            push_raw_atoms(config, sets.profile.iter().map(String::as_str), out);
            return Ok(());
        }
        "selected" => {
            let pkg_atoms = selected_package_atoms(config);
            push_raw_atoms(config, pkg_atoms.iter().map(String::as_str), out);
            expand_world_sets(config, vdb, visited, cache, out, false)?;
            return Ok(());
        }
        "selected-packages" => {
            let pkg_atoms = selected_package_atoms(config);
            push_raw_atoms(config, pkg_atoms.iter().map(String::as_str), out);
            return Ok(());
        }
        "selected-sets" => {
            expand_world_sets(config, vdb, visited, cache, out, true)?;
            return Ok(());
        }
        "installed" => {
            for pkg in &vdb.packages {
                if let Some(atom) = vdb_slot_atom(config, pkg) {
                    out.push_atom(atom);
                }
            }
            return Ok(());
        }
        "preserved-rebuild" => {
            if let Some(err) = &sets.preserved_rebuild_error {
                out.push_warning(err.clone());
            }
            for entry in &sets.preserved_rebuild {
                if let Ok(cpv) = entry.cpv.parse::<Cpv>() {
                    let (eff_cpv, eff_slot) = if let Some(v) = vdb.find(&cpv) {
                        let (c, s) = effective_vdb_cpv_slot(&config.updates, v);
                        (c, s.slot)
                    } else {
                        let raw_slot = entry
                            .key
                            .split_once(':')
                            .map(|(_, s)| s.to_owned())
                            .unwrap_or_else(|| "0".to_owned());
                        let parsed_slot = raw_slot.parse::<Slot>().unwrap_or(Slot {
                            slot: raw_slot,
                            subslot: None,
                        });
                        (
                            config.updates.rewrite_cpv(&cpv),
                            config.updates.rewrite_slot(&cpv, &parsed_slot).slot,
                        )
                    };
                    out.preserved_slots
                        .insert((eff_cpv.cpn(), eff_slot.clone()));
                    if let Ok(atom) = format!("{}:{eff_slot}", eff_cpv.cpn()).parse::<DepAtom>() {
                        out.push_atom(atom);
                    }
                }
            }
            return Ok(());
        }
        _ => {}
    }

    if let Some(cfg) = sets.configured_sets.get(name) {
        return expand_configured_set(config, vdb, name, cfg, visited, cache, out);
    }

    if let Some(entries) = sets.custom.get(name) {
        return expand_raw_entries(
            config,
            vdb,
            entries.iter().map(String::as_str),
            visited,
            cache,
            out,
        );
    }

    if let Some(default_cfg) = builtin_default_configured_set(name) {
        return expand_configured_set(config, vdb, name, &default_cfg, visited, cache, out);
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
    vdb: &VdbIndex,
    visited: &mut HashSet<String>,
    cache: &mut SetExpansionCache<'_>,
    out: &mut ExpandedSet,
    strict: bool,
) -> Result<(), TargetError> {
    for ws in &config.sets.world_sets {
        let ws_name = ws.trim().trim_start_matches('@');
        if ws_name.is_empty() {
            continue;
        }
        match expand_set(config, vdb, ws_name, visited, cache, out) {
            Ok(()) => {}
            Err(err) if !strict && err.summary.starts_with("unknown package set ") => {
                out.push_warning(format!(
                    "ignoring unknown package set '@{ws_name}' in world_sets"
                ));
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

fn expand_configured_set(
    config: &PortageConfig,
    vdb: &VdbIndex,
    name: &str,
    cfg: &ConfiguredSet,
    visited: &mut HashSet<String>,
    cache: &mut SetExpansionCache<'_>,
    out: &mut ExpandedSet,
) -> Result<(), TargetError> {
    match cfg.class.as_str() {
        "portage.sets.dbapi.OwnerSet" => {
            if let Some(files_raw) = cfg.fields.get("files") {
                let includes = split_shell_words(files_raw);
                let excludes = cfg
                    .fields
                    .get("exclude-files")
                    .map(|s| split_shell_words(s))
                    .unwrap_or_default();
                for atom in cache.eval_owner_set(config, vdb, includes, excludes) {
                    out.push_atom(atom);
                }
                return Ok(());
            }
        }
        "portage.sets.dbapi.VariableSet" => {
            if let Some(atoms) = eval_variable_set(config, cfg, vdb) {
                for atom in atoms {
                    out.push_atom(atom);
                }
                return Ok(());
            }
        }
        "portage.sets.base.DummyPackageSet" => {
            let pkgs = cfg.fields.get("packages").map(String::as_str).unwrap_or("");
            return expand_raw_entries(config, vdb, pkgs.split_whitespace(), visited, cache, out);
        }
        "portage.sets.files.StaticFileSet" => {
            if let Some(filename) = cfg.fields.get("filename")
                && !filename.contains('%')
            {
                let lines = read_grab_lines(Path::new(filename.trim()));
                return expand_raw_entries(
                    config,
                    vdb,
                    lines.iter().map(String::as_str),
                    visited,
                    cache,
                    out,
                );
            }
            if let Some(entries) = config.sets.custom.get(name) {
                return expand_raw_entries(
                    config,
                    vdb,
                    entries.iter().map(String::as_str),
                    visited,
                    cache,
                    out,
                );
            }
        }
        "portage.sets.dbapi.EverythingSet" => {
            for pkg in &vdb.packages {
                if let Some(atom) = vdb_slot_atom(config, pkg) {
                    out.push_atom(atom);
                }
            }
            return Ok(());
        }
        "portage.sets.profiles.PackagesSystemSet" => {
            push_raw_atoms(config, config.sets.system.iter().map(String::as_str), out);
            return Ok(());
        }
        "portage.sets.ProfilePackageSet.ProfilePackageSet" => {
            push_raw_atoms(config, config.sets.profile.iter().map(String::as_str), out);
            return Ok(());
        }
        "portage.sets.files.WorldSelectedSet" => {
            let pkg_atoms = selected_package_atoms(config);
            push_raw_atoms(config, pkg_atoms.iter().map(String::as_str), out);
            return expand_world_sets(config, vdb, visited, cache, out, false);
        }
        "portage.sets.files.WorldSelectedPackagesSet" => {
            let pkg_atoms = selected_package_atoms(config);
            push_raw_atoms(config, pkg_atoms.iter().map(String::as_str), out);
            return Ok(());
        }
        "portage.sets.files.WorldSelectedSetsSet" => {
            return expand_world_sets(config, vdb, visited, cache, out, true);
        }
        "portage.sets.libs.PreservedLibraryConsumerSet" => {
            return expand_set(config, vdb, "preserved-rebuild", visited, cache, out);
        }
        _ => {}
    }

    // On-demand external plugin fallback (e.g. `@smart-live-rebuild`,
    // `@security`, or any custom Python Portage set class).
    let raw_atoms = cache.expand_plugin(config, name).map_err(|detail| {
        let mut hints = Vec::new();
        if detail.contains("ModuleNotFoundError") || detail.contains("ImportError") {
            hints.push(format!(
                "Ensure the Portage set plugin providing '{}' for '@{name}' is installed",
                cfg.class
            ));
        }
        TargetError {
            summary: format!("failed to expand package set '@{name}'"),
            explanation: detail,
            hints,
        }
    })?;

    for raw in raw_atoms {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(sub) = t.strip_prefix('@') {
            expand_set(config, vdb, sub, visited, cache, out)?;
        } else if let Ok(atom) = t.parse::<DepAtom>() {
            out.push_atom(rewrite_dep_atom(&config.updates, &atom));
        } else {
            out.push_warning(format!(
                "ignoring invalid atom '{t}' returned by package set '@{name}'"
            ));
        }
    }
    Ok(())
}

/// Built-in default definitions mirroring `/usr/share/portage/config/sets/portage.conf`
/// so native sets still work cleanly in minimal fixtures without `portage.conf`.
fn builtin_default_configured_set(name: &str) -> Option<ConfiguredSet> {
    let mut fields = BTreeMap::new();
    match name {
        "module-rebuild" => {
            fields.insert("files".into(), "/lib/modules".into());
            fields.insert("exclude-files".into(), "/usr/src/linux*".into());
            Some(ConfiguredSet {
                class: "portage.sets.dbapi.OwnerSet".into(),
                fields,
            })
        }
        "x11-module-rebuild" => {
            fields.insert("files".into(), "/usr/lib*/xorg/modules".into());
            fields.insert("exclude-files".into(), "/usr/bin/Xorg".into());
            Some(ConfiguredSet {
                class: "portage.sets.dbapi.OwnerSet".into(),
                fields,
            })
        }
        "live-rebuild" => {
            fields.insert("variable".into(), "PROPERTIES".into());
            fields.insert("includes".into(), "live".into());
            Some(ConfiguredSet {
                class: "portage.sets.dbapi.VariableSet".into(),
                fields,
            })
        }
        "golang-rebuild" => {
            fields.insert("variable".into(), "BDEPEND".into());
            fields.insert("includes".into(), "dev-lang/go".into());
            fields.insert(
                "excludes_output".into(),
                "dev-lang/go dev-lang/go-bootstrap".into(),
            );
            Some(ConfiguredSet {
                class: "portage.sets.dbapi.VariableSet".into(),
                fields,
            })
        }
        "rust-rebuild" => {
            fields.insert("variable".into(), "BDEPEND".into());
            fields.insert("includes".into(), "dev-lang/rust dev-lang/rust-bin".into());
            fields.insert(
                "excludes_output".into(),
                "dev-lang/rust dev-lang/rust-bin".into(),
            );
            Some(ConfiguredSet {
                class: "portage.sets.dbapi.VariableSet".into(),
                fields,
            })
        }
        _ => None,
    }
}

/// Pure-Rust implementation of Portage `portage._sets.dbapi.VariableSet`.
///
/// Returns `None` when `metadata-source` is non-`vartree`, `variable` is not
/// cached on [`VdbPkg`] (e.g. `INHERITED`), or extended Portage atom syntax is
/// present — signalling the caller to delegate to [`SetPluginExpander`].
fn eval_variable_set(
    config: &PortageConfig,
    cfg: &ConfiguredSet,
    vdb: &VdbIndex,
) -> Option<Vec<DepAtom>> {
    if let Some(src) = cfg.fields.get("metadata-source")
        && src.trim() != "vartree"
    {
        return None;
    }
    let variable = cfg.fields.get("variable")?.trim();
    if variable.is_empty() {
        return None;
    }

    let includes: Vec<&str> = cfg
        .fields
        .get("includes")
        .map(|s| s.split_whitespace().collect())
        .unwrap_or_default();
    let excludes: Vec<&str> = cfg
        .fields
        .get("excludes")
        .map(|s| s.split_whitespace().collect())
        .unwrap_or_default();
    let excludes_output: Vec<&str> = cfg
        .fields
        .get("excludes_output")
        .map(|s| s.split_whitespace().collect())
        .unwrap_or_default();

    if includes.is_empty() && excludes.is_empty() {
        return None;
    }

    if variable.contains("DEPEND") {
        if !matches!(
            variable,
            "BDEPEND" | "DEPEND" | "RDEPEND" | "PDEPEND" | "IDEPEND"
        ) {
            return None;
        }
        let inc_atoms: Vec<DepAtom> = includes
            .iter()
            .map(|s| {
                s.parse::<DepAtom>()
                    .ok()
                    .map(|a| rewrite_dep_atom(&config.updates, &a))
            })
            .collect::<Option<_>>()?;
        let exc_atoms: Vec<DepAtom> = excludes
            .iter()
            .map(|s| {
                s.parse::<DepAtom>()
                    .ok()
                    .map(|a| rewrite_dep_atom(&config.updates, &a))
            })
            .collect::<Option<_>>()?;
        let exc_out_atoms: Vec<DepAtom> = excludes_output
            .iter()
            .map(|s| {
                s.parse::<DepAtom>()
                    .ok()
                    .map(|a| rewrite_dep_atom(&config.updates, &a))
            })
            .collect::<Option<_>>()?;

        let mut out = Vec::new();
        for pkg in &vdb.packages {
            let (eff_cpv, eff_slot) = effective_vdb_cpv_slot(&config.updates, pkg);
            let pkg_repo = (!pkg.repo.is_empty()).then_some(pkg.repo.as_str());
            if exc_out_atoms
                .iter()
                .any(|ex| ex.matches_pkg(&eff_cpv, Some(&eff_slot), pkg_repo))
            {
                continue;
            }
            let raw = match variable {
                "BDEPEND" => pkg.bdepend.as_str(),
                "DEPEND" => pkg.depend.as_str(),
                "RDEPEND" => pkg.rdepend.as_str(),
                "PDEPEND" => pkg.pdepend.as_str(),
                "IDEPEND" => pkg.idepend.as_str(),
                _ => unreachable!(),
            };
            if raw.trim().is_empty() {
                continue;
            }
            let mut dep_atoms = Vec::new();
            if let Ok(mut expr) = parse_dep_expr(raw) {
                rewrite_dep_expr(&config.updates, &mut expr);
                collect_flat_dep_atoms(&expr, &pkg.use_enabled, &mut dep_atoms);
            } else {
                for tok in raw.split_whitespace() {
                    if let Ok(a) = tok.parse::<DepAtom>() {
                        dep_atoms.push(rewrite_dep_atom(&config.updates, &a));
                    }
                }
            }
            let mut matched = false;
            for dep in &dep_atoms {
                if exc_atoms
                    .iter()
                    .any(|ex| dep_atom_matches_dep_atom(ex, dep))
                {
                    matched = false;
                    break;
                }
                if inc_atoms
                    .iter()
                    .any(|inc| dep_atom_matches_dep_atom(inc, dep))
                {
                    matched = true;
                }
            }
            if matched && let Some(atom) = vdb_slot_atom(config, pkg) {
                out.push(atom);
            }
        }
        return Some(out);
    }

    if !excludes_output.is_empty() {
        return None;
    }

    if !matches!(
        variable,
        "PROPERTIES"
            | "CATEGORY"
            | "PN"
            | "SLOT"
            | "EAPI"
            | "LICENSE"
            | "RESTRICT"
            | "USE"
            | "DEFINED_PHASES"
            | "repository"
    ) {
        return None;
    }

    let inc_set: HashSet<&str> = includes.into_iter().collect();
    let exc_set: HashSet<&str> = excludes.into_iter().collect();
    let mut out = Vec::new();
    for pkg in &vdb.packages {
        if vdb_var_matches_tokens(pkg, variable, &inc_set, &exc_set)
            && let Some(atom) = vdb_slot_atom(config, pkg)
        {
            out.push(atom);
        }
    }
    Some(out)
}

fn vdb_var_matches_tokens(
    pkg: &VdbPkg,
    variable: &str,
    includes: &HashSet<&str>,
    excludes: &HashSet<&str>,
) -> bool {
    let slot_owned;
    let tokens: Vec<&str> = match variable {
        "PROPERTIES" => pkg.properties.split_whitespace().collect(),
        "CATEGORY" => vec![pkg.cpv.category.as_str()],
        "PN" => vec![pkg.cpv.package.as_str()],
        "SLOT" => {
            slot_owned = pkg.slot.to_string();
            vec![slot_owned.as_str()]
        }
        "EAPI" => vec![pkg.eapi.as_str()],
        "LICENSE" => pkg.license.split_whitespace().collect(),
        "RESTRICT" => pkg.restrict.split_whitespace().collect(),
        "USE" => pkg.use_enabled.iter().map(String::as_str).collect(),
        "DEFINED_PHASES" => pkg.defined_phases.iter().map(String::as_str).collect(),
        "repository" => (!pkg.repo.is_empty())
            .then_some(pkg.repo.as_str())
            .into_iter()
            .collect(),
        _ => return false,
    };

    if !includes.is_empty() && !tokens.iter().any(|t| includes.contains(t)) {
        return false;
    }
    if !excludes.is_empty() && tokens.iter().any(|t| excludes.contains(t)) {
        return false;
    }
    true
}

/// Flattens a parsed `*DEPEND` expression against each installed VDB package's
/// active `USE` list (matching Portage `use_reduce(values, uselist=pkg_use, flat=True)`).
fn collect_flat_dep_atoms(
    expr: &DepExpr<DepAtom>,
    uselist: &BTreeSet<String>,
    out: &mut Vec<DepAtom>,
) {
    match expr {
        DepExpr::Item(atom) => out.push(atom.clone()),
        DepExpr::AllOf(items) | DepExpr::AnyOf(items) => {
            for item in items {
                collect_flat_dep_atoms(item, uselist, out);
            }
        }
        DepExpr::UseCond {
            flag,
            negated,
            body,
        } => {
            if uselist.contains(flag) != *negated {
                for item in body {
                    collect_flat_dep_atoms(item, uselist, out);
                }
            }
        }
    }
}

/// Matches a `VariableSet` `includes`/`excludes` atom pattern against a
/// dependency atom found inside VDB `*DEPEND` (mirroring Portage
/// `Atom(pattern).match(dep_atom)`).
fn dep_atom_matches_dep_atom(pattern: &DepAtom, target: &DepAtom) -> bool {
    if pattern.cpn != target.cpn {
        return false;
    }
    if !pattern.matches_repo(target.repo.as_deref()) {
        return false;
    }
    if let Some(pat_sd) = &pattern.slot
        && pat_sd.slot().is_some()
    {
        let Some(tgt_slot) = target.slot.as_ref().and_then(SlotDep::slot) else {
            return false;
        };
        let slot_obj = Slot {
            slot: tgt_slot.to_owned(),
            subslot: target
                .slot
                .as_ref()
                .and_then(SlotDep::subslot)
                .map(str::to_owned),
        };
        if !pat_sd.matches(&slot_obj) {
            return false;
        }
    }
    if pattern.op.is_some() {
        let Some(ver) = &target.version else {
            return false;
        };
        let cpv = Cpv {
            category: target.cpn.category.clone(),
            package: target.cpn.package.clone(),
            version: ver.clone(),
        };
        if !pattern.matches_cpv(&cpv) {
            return false;
        }
    }
    true
}

fn expand_raw_entries<'a>(
    config: &PortageConfig,
    vdb: &VdbIndex,
    entries: impl IntoIterator<Item = &'a str>,
    visited: &mut HashSet<String>,
    cache: &mut SetExpansionCache<'_>,
    out: &mut ExpandedSet,
) -> Result<(), TargetError> {
    for raw in entries {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(sub) = t.strip_prefix('@') {
            expand_set(config, vdb, sub, visited, cache, out)?;
        } else if let Ok(atom) = t.parse::<DepAtom>() {
            out.push_atom(rewrite_dep_atom(&config.updates, &atom));
        }
    }
    Ok(())
}

fn push_raw_atoms<'a>(
    config: &PortageConfig,
    raws: impl IntoIterator<Item = &'a str>,
    out: &mut ExpandedSet,
) {
    for raw in raws {
        if let Ok(atom) = raw.trim().parse::<DepAtom>() {
            out.push_atom(rewrite_dep_atom(&config.updates, &atom));
        }
    }
}

fn vdb_slot_atom(config: &PortageConfig, pkg: &VdbPkg) -> Option<DepAtom> {
    let (eff_cpv, eff_slot) = effective_vdb_cpv_slot(&config.updates, pkg);
    format!("{}:{}", eff_cpv.cpn(), eff_slot.slot)
        .parse::<DepAtom>()
        .ok()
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

fn read_grab_lines(path: &Path) -> Vec<String> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut toks = Vec::new();
        for tok in trimmed.split_whitespace() {
            if tok.starts_with('#') {
                break;
            }
            toks.push(tok);
        }
        if !toks.is_empty() {
            out.push(toks.join(" "));
        }
    }
    out
}

/// Splits a shell-quoted `sets.conf` value (`files`, `exclude-files`) mirroring
/// Python `shlex.split`.
fn split_shell_words(raw: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut quote: Option<char> = None;
    let mut chars = raw.chars();

    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    cur.push(ch);
                }
            }
            Some('"') => match ch {
                '"' => quote = None,
                '\\' => {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                    }
                }
                _ => cur.push(ch),
            },
            _ => match ch {
                c if c.is_whitespace() => {
                    if in_word {
                        words.push(std::mem::take(&mut cur));
                        in_word = false;
                    }
                }
                '\'' | '"' => {
                    quote = Some(ch);
                    in_word = true;
                }
                '\\' => {
                    if let Some(next) = chars.next() {
                        cur.push(next);
                        in_word = true;
                    }
                }
                _ => {
                    cur.push(ch);
                    in_word = true;
                }
            },
        }
    }
    if in_word {
        words.push(cur);
    }
    words
}
