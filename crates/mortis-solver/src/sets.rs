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
use std::path::{Path, PathBuf};

use mortis_pms::{Cpn, DepAtom};
use mortis_store::config::{ConfiguredSet, PortageConfig, SetExpandContext, SetPluginExpander};
use mortis_store::snapshot::{ElfLinkageSnapshot, collect_elf_linkage};
use mortis_store::use_eval::UseEvaluator;
use mortis_store::vdb::{VdbIndex, vdb_packages_owning_in_eroot};

#[path = "sets_helpers.rs"]
mod helpers;
#[path = "sets_multiset.rs"]
mod multiset;

pub(crate) use self::helpers::selected_only_atoms;
use self::helpers::{
    builtin_default_configured_set, merge_preserved_rebuild_sub_out, parse_set_bool,
    plugin_expand_error, push_greedy_vdb_slots, push_preserved_consumer_indices, push_raw_atoms,
    resolve_static_file_path, selected_package_atoms, set_error, substitute_repo_vars,
};
use crate::sets_var::{eval_variable_set, vdb_slot_atom};
use crate::target::{TargetError, format_set_did_you_mean_with_disk};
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

/// Per-operation cache for set evaluations shared across Phase-0 snapshot
/// assembly / hydration and pure Phase-1 resolution / `depclean`.
#[derive(Debug)]
pub(crate) struct SetExpansionCache<'a> {
    expander: Option<&'a dyn SetPluginExpander>,
    pure_snapshot: bool,
    pre_expanded: Option<&'a BTreeMap<String, Vec<String>>>,
    elf_linkage: Option<&'a ElfLinkageSnapshot>,
    configured_categories: Option<&'a BTreeSet<String>>,
    set_errors: HashMap<String, TargetError>,
    plugin_results: HashMap<String, Result<Vec<String>, String>>,
    owner_results: HashMap<(Vec<String>, Vec<String>), Vec<DepAtom>>,
}

impl<'a> SetExpansionCache<'a> {
    /// Creates a Phase-0 live cache backed by `expander` for on-demand plugin sets.
    pub(crate) fn new(expander: &'a dyn SetPluginExpander) -> Self {
        Self {
            expander: Some(expander),
            pure_snapshot: false,
            pre_expanded: None,
            elf_linkage: None,
            configured_categories: None,
            set_errors: HashMap::new(),
            plugin_results: HashMap::new(),
            owner_results: HashMap::new(),
        }
    }

    /// Creates a pure Phase-1 cache backed strictly by pre-expanded snapshot
    /// sets, optional [`ElfLinkageSnapshot`], and optional Phase-0
    /// `configured_categories` (zero disk/subprocess I/O).
    pub(crate) fn from_snapshot(
        expanded_sets: &'a BTreeMap<String, Vec<String>>,
        elf_linkage: Option<&'a ElfLinkageSnapshot>,
        configured_categories: Option<&'a BTreeSet<String>>,
    ) -> Self {
        Self {
            expander: None,
            pure_snapshot: true,
            pre_expanded: Some(expanded_sets),
            elf_linkage,
            configured_categories,
            set_errors: HashMap::new(),
            plugin_results: HashMap::new(),
            owner_results: HashMap::new(),
        }
    }

    /// Like [`Self::from_snapshot`], seeding captured Phase-0 set expansion
    /// [`TargetError`]s so live `Engine` callers preserve exact diagnostics
    /// without spawning subprocesses or touching disk in Phase 1.
    pub(crate) fn from_snapshot_with_errors(
        expanded_sets: &'a BTreeMap<String, Vec<String>>,
        elf_linkage: Option<&'a ElfLinkageSnapshot>,
        configured_categories: Option<&'a BTreeSet<String>>,
        set_errors: HashMap<String, TargetError>,
    ) -> Self {
        Self {
            expander: None,
            pure_snapshot: true,
            pre_expanded: Some(expanded_sets),
            elf_linkage,
            configured_categories,
            set_errors,
            plugin_results: HashMap::new(),
            owner_results: HashMap::new(),
        }
    }

    fn pre_expanded(&self, name: &str) -> Option<&'a [String]> {
        self.pre_expanded
            .and_then(|map| map.get(name))
            .map(Vec::as_slice)
    }

    fn expand_plugin(&mut self, config: &PortageConfig, name: &str) -> Result<Vec<String>, String> {
        if let Some(cached) = self.plugin_results.get(name) {
            return cached.clone();
        }
        if let Some(atoms) = self.pre_expanded(name) {
            return Ok(atoms.to_vec());
        }
        if self.pure_snapshot {
            return Err(format!(
                "package set '@{name}' requires Phase-0 pre-expansion in ResolveSnapshot::expanded_sets"
            ));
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
        debug_assert!(!self.pure_snapshot);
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
pub(crate) fn known_set_names_with_disk(
    config: &PortageConfig,
    configured_categories: Option<&BTreeSet<String>>,
    allow_disk: bool,
) -> BTreeSet<String> {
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
    collect_multiset_known_names(config, configured_categories, allow_disk, &mut names);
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
    expand_set_with_updates(config, &updates, vdb, name, visited, cache, strict, out)
}

/// Like [`expand_set`], reusing an already-computed [`ScopedUpdates`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn expand_set_with_updates(
    config: &PortageConfig,
    updates: &ScopedUpdates,
    vdb: &VdbIndex,
    name: &str,
    visited: &mut HashSet<String>,
    cache: &mut SetExpansionCache<'_>,
    strict: bool,
    out: &mut ExpandedSet,
) -> Result<(), TargetError> {
    expand_set_inner(config, updates, vdb, name, visited, cache, strict, out)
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
    if let Some(err) = cache.set_errors.get(name) {
        return Err(err.clone());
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
            let pkg_atoms = selected_package_atoms(config, cache.pure_snapshot);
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
            let pkg_atoms = selected_package_atoms(config, cache.pure_snapshot);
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
            if let Some(elf) = cache.elf_linkage {
                push_preserved_consumer_indices(updates, vdb, elf, out);
            } else if let Some(pre) = cache.pre_expanded("preserved-rebuild") {
                // Expand into a fresh buffer so prior unrelated atoms in `out.atoms`
                // are never marked for forced rebuild while overlapping preserved
                // atoms are still recorded.
                let mut sub_out = ExpandedSet::default();
                expand_raw_entries(
                    config,
                    updates,
                    vdb,
                    "@preserved-rebuild",
                    pre.iter().map(String::as_str),
                    visited,
                    cache,
                    strict,
                    false,
                    &mut sub_out,
                )?;
                merge_preserved_rebuild_sub_out(updates, vdb, sub_out, out);
            } else if !cache.pure_snapshot && !sets.preserved_rebuild.is_empty() {
                let elf = collect_elf_linkage(config, vdb);
                push_preserved_consumer_indices(updates, vdb, &elf, out);
            }
            return Ok(());
        }
        _ => {}
    }

    if let Some(pre) = cache.pre_expanded(name) {
        let greedy = match sets.configured_sets.get(name) {
            Some(cfg) if canonical_set_class(&cfg.class) == "files.StaticFileSet" => {
                parse_set_bool(cfg, name, "greedy", false)?
            }
            _ => sets
                .custom_set_meta
                .get(name)
                .is_some_and(|meta| meta.greedy),
        };
        return expand_raw_entries(
            config,
            updates,
            vdb,
            &format!("@{name}"),
            pre.iter().map(String::as_str),
            visited,
            cache,
            strict,
            greedy,
            out,
        );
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

    match try_expand_native_multiset(
        config,
        updates,
        vdb,
        name,
        cache.configured_categories,
        !cache.pure_snapshot,
        out,
    )? {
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
    if let Some(dym) = format_set_did_you_mean_with_disk(
        config,
        name,
        cache.configured_categories,
        !cache.pure_snapshot,
    ) {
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
            if cache.pure_snapshot {
                return Err(set_error(format!(
                    "package set '@{name}' (OwnerSet) requires Phase-0 pre-expansion in ResolveSnapshot::expanded_sets"
                )));
            }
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
            if expand_category_set_single(
                config,
                updates,
                vdb,
                name,
                cfg,
                cache.configured_categories,
                !cache.pure_snapshot,
                out,
            )? {
                return Ok(());
            }
        }
        "files.ConfigFileSet" => {
            if expand_config_file_set_single(
                config,
                updates,
                vdb,
                name,
                cfg,
                !cache.pure_snapshot,
                out,
            )? {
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
                    if cache.pure_snapshot {
                        return Err(set_error(format!(
                            "package set '@{name}' (StaticFileSet) requires Phase-0 pre-expansion in ResolveSnapshot::expanded_sets"
                        )));
                    }
                    let resolved = if has_repo_var {
                        PathBuf::from(substituted)
                    } else {
                        resolve_static_file_path(config, Path::new(&substituted))
                    };
                    owned_lines = read_grab_lines(&resolved);
                    Some(&owned_lines)
                } else if cache.pure_snapshot {
                    return Err(set_error(format!(
                        "package set '@{name}' (StaticFileSet) requires Phase-0 pre-expansion in ResolveSnapshot::expanded_sets"
                    )));
                } else {
                    None
                }
            } else if cache.pure_snapshot {
                return Err(set_error(format!(
                    "package set '@{name}' (StaticFileSet) requires Phase-0 pre-expansion in ResolveSnapshot::expanded_sets"
                )));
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
    let mut evaluator: Option<UseEvaluator> = None;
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
                push_greedy_vdb_slots(config, updates, vdb, &rewritten, &mut evaluator, out);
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

/// Phase-0 helper: pre-expands disk-backed (`OwnerSet`, `StaticFileSet` with
/// `filename`, `ConfigFileSet`, non-vartree `CategorySet`) and plugin-backed
/// sets into raw entry strings, preserving invalid/wildcard tokens and nested
/// `@subset` references so Phase-1 `resolve` and strict `depclean` enforce
/// identical parsing rules both live and on offline replayed snapshots.
///
/// Returns `Ok(None)` when `name` is pure in-memory and needs no Phase-0 entry.
pub(crate) fn pre_expand_set_for_snapshot(
    config: &PortageConfig,
    updates: &ScopedUpdates,
    vdb: &VdbIndex,
    name: &str,
    live_cache: &mut SetExpansionCache<'_>,
) -> Result<Option<Vec<String>>, TargetError> {
    let name = name.trim().trim_start_matches('@');
    if name.is_empty() {
        return Ok(None);
    }
    if let Some(cfg) = config
        .sets
        .configured_sets
        .get(name)
        .cloned()
        .or_else(|| builtin_default_configured_set(name))
    {
        match canonical_set_class(&cfg.class) {
            "dbapi.OwnerSet" => {
                if let Some(files_raw) = cfg.fields.get("files") {
                    let includes = split_shell_words(files_raw);
                    let excludes = cfg
                        .fields
                        .get("exclude-files")
                        .map(|s| split_shell_words(s))
                        .unwrap_or_default();
                    let atoms = live_cache.eval_owner_set(config, updates, vdb, includes, excludes);
                    return Ok(Some(atoms.into_iter().map(|a| a.to_string()).collect()));
                }
            }
            "dbapi.VariableSet" => {
                if eval_variable_set(config, updates, &cfg, vdb).is_some() {
                    return Ok(None);
                }
            }
            "dbapi.CategorySet" => {
                let mut expanded = ExpandedSet::default();
                if expand_category_set_single(
                    config,
                    updates,
                    vdb,
                    name,
                    &cfg,
                    None,
                    true,
                    &mut expanded,
                )? {
                    return Ok(None);
                }
            }
            "files.ConfigFileSet" => {
                let mut expanded = ExpandedSet::default();
                if expand_config_file_set_single(
                    config,
                    updates,
                    vdb,
                    name,
                    &cfg,
                    true,
                    &mut expanded,
                )? {
                    return Ok(Some(
                        expanded.atoms.into_iter().map(|a| a.to_string()).collect(),
                    ));
                }
            }
            "files.StaticFileSet" => {
                if let Some(raw_filename) = cfg.fields.get("filename") {
                    let raw_filename = raw_filename.trim();
                    if !raw_filename.is_empty() && !raw_filename.contains('%') {
                        let (substituted, has_repo_var) =
                            substitute_repo_vars(raw_filename, config, name)?;
                        let resolved = if has_repo_var {
                            PathBuf::from(substituted)
                        } else {
                            resolve_static_file_path(config, Path::new(&substituted))
                        };
                        return Ok(Some(read_grab_lines(&resolved)));
                    }
                } else {
                    return Ok(None);
                }
            }
            "base.DummyPackageSet"
            | "dbapi.EverythingSet"
            | "profiles.PackagesSystemSet"
            | "ProfilePackageSet.ProfilePackageSet"
            | "files.WorldSelectedSet"
            | "files.WorldSelectedPackagesSet"
            | "files.WorldSelectedSetsSet"
            | "libs.PreservedLibraryConsumerSet" => return Ok(None),
            _ => {}
        }
        return live_cache
            .expand_plugin(config, name)
            .map(Some)
            .map_err(|detail| plugin_expand_error(name, &cfg.class, detail));
    }

    if config.sets.custom.contains_key(name) {
        return Ok(None);
    }

    let mut expanded = ExpandedSet::default();
    match try_expand_native_multiset(config, updates, vdb, name, None, true, &mut expanded)? {
        MultisetMatch::Expanded => {
            return Ok(Some(
                expanded.atoms.into_iter().map(|a| a.to_string()).collect(),
            ));
        }
        MultisetMatch::DelegatePlugin { class } => {
            return live_cache
                .expand_plugin(config, name)
                .map(Some)
                .map_err(|detail| plugin_expand_error(name, &class, detail));
        }
        MultisetMatch::NoMatch => {}
    }

    if let Some(plugin_class) = find_third_party_multiset_class(config, name) {
        return match live_cache.expand_plugin(config, name) {
            Ok(raw) => Ok(Some(raw)),
            Err(detail) if is_plugin_set_not_found(&detail) => Ok(None),
            Err(detail) => Err(plugin_expand_error(name, plugin_class, detail)),
        };
    }

    Ok(None)
}

#[cfg(test)]
#[path = "sets_tests.rs"]
mod tests;
