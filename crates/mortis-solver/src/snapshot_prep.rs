//! Phase-0 side-effectful snapshot assembly helpers for [`crate::Engine`].
//!
//! Collects all disk/subprocess inputs once in Phase 0 (`BROOT` VDB when
//! `ROOT != /`, `USER_PATCHES` digests, lazy `ElfLinkageSnapshot`, and
//! pre-expanded dynamic/owner/file/plugin `@sets`) so Phase-1 `resolve` and
//! `depclean` execute 100% purely in memory with zero disk/network/subprocess I/O.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use mortis_plan::{DepcleanRequest, PlanError, ResolveRequest};
use mortis_pms::Cpv;
use mortis_store::cache::{EbuildHydrator, RepoIndex, load_configured_categories};
use mortis_store::config::{ConfiguredSet, PortageConfig, SetPluginExpander};
use mortis_store::packages::{BinpkgIndex, UserPatchCache};
use mortis_store::snapshot::{
    ElfLinkageSnapshot, ResolveSnapshot, collect_elf_linkage, collect_user_patch_digests,
};
use mortis_store::vdb::VdbIndex;

use crate::SolveIntent;
use crate::provider::SolverData;
use crate::provider::broot::resolve_broot_vdb;
use crate::sets::{SetExpansionCache, pre_expand_set_for_snapshot};
use crate::sets_var::eval_variable_set;
use crate::target::TargetError;
use crate::universe::load_vdb_repo_index;
use crate::updates::ScopedUpdates;

/// Phase-0 set pre-expansion output consumed by Phase 1 without subprocess/disk I/O.
#[derive(Debug, Default)]
pub(crate) struct Phase0SetPrep {
    pub(crate) expanded_sets: BTreeMap<String, Vec<String>>,
    pub(crate) set_errors: HashMap<String, TargetError>,
    pub(crate) target_error_sets: BTreeSet<String>,
    pub(crate) needs_preserved_rebuild: bool,
}

/// Phase-0 side-effectful inputs prepared for a live `Engine` resolve call
/// without cloning `RepoIndex` / `VdbIndex` / `BinpkgIndex`.
#[derive(Debug)]
pub(crate) struct LiveResolvePhase0 {
    pub(crate) broot_vdb: Option<VdbIndex>,
    pub(crate) user_patch_digests: Option<BTreeMap<(Cpv, String), String>>,
    pub(crate) sets: Phase0SetPrep,
    pub(crate) elf_linkage: Option<ElfLinkageSnapshot>,
    pub(crate) configured_categories: Option<BTreeSet<String>>,
}

/// Phase-0 side-effectful inputs prepared for a live `depclean` call.
#[derive(Debug)]
pub(crate) struct LiveDepcleanPhase0 {
    pub(crate) vdb_repos: RepoIndex,
    pub(crate) elf_linkage: Option<ElfLinkageSnapshot>,
    pub(crate) sets: Phase0SetPrep,
    pub(crate) configured_categories: Option<BTreeSet<String>>,
}

/// Returns `true` when `depclean` or `why` needs `ElfLinkageSnapshot` scanning
/// (`!preserve-libs`, any installed VDB declaring `RESTRICT="preserve-libs"`,
/// or `@preserved-rebuild` referenced with non-empty preserved libs).
pub(crate) fn needs_depclean_elf_linkage(
    config: &PortageConfig,
    vdb: &VdbIndex,
    needs_preserved_rebuild: bool,
) -> bool {
    !config.features.contains("preserve-libs")
        || vdb
            .packages
            .iter()
            .any(|p| p.restrict.contains("preserve-libs"))
        || (needs_preserved_rebuild && !config.sets.preserved_rebuild.is_empty())
}

/// Fails closed on Phase-0 set expansion errors when `strict_all` (`Depclean`)
/// or when reachable from solve targets, and preserves any remaining non-target
/// `@world_sets` error diagnostics into `warnings`.
pub(crate) fn finalize_snapshot_set_errors(
    set_prep: &Phase0SetPrep,
    strict_all: bool,
    warnings: &mut Vec<String>,
) -> Result<(), PlanError> {
    let mut names: Vec<&String> = set_prep.set_errors.keys().collect();
    names.sort();
    for name in names {
        let err = &set_prep.set_errors[name];
        if strict_all || set_prep.target_error_sets.contains(name) {
            return Err(PlanError::Source(err.format_flat()));
        }
        warnings.push(format!(
            "failed to expand @world_sets entry '@{name}': {}",
            err.format_flat()
        ));
    }
    Ok(())
}

/// Assembles a self-contained [`ResolveSnapshot`] in Phase 0 for `intent`:
/// - Loads `broot_vdb` iff `data.config.is_cross_root()` (`PROJ-04`).
/// - Collects `user_patch_digests` via `collect_user_patch_digests` (preserving
///   the single-`read_dir` fast path when `/etc/portage/patches` is absent).
/// - Lazily pre-expands referenced disk/owner/file/plugin `@sets` via `expander`
///   and preserves all expansion errors (failing closed on target/`Depclean`
///   set failures).
/// - Collects `elf_linkage` ONLY when needed by `depclean-lib-check` or
///   referenced `@preserved-rebuild`.
pub(crate) fn assemble_snapshot(
    data: &SolverData,
    intent: &SolveIntent,
    expander: &dyn SetPluginExpander,
) -> Result<ResolveSnapshot, PlanError> {
    let broot_vdb = resolve_broot_vdb(&data.config)?;
    let user_patch_digests = collect_user_patch_digests_with_updates(&data.config, &data.binpkgs);
    let (root_tokens, is_depclean) = match intent {
        SolveIntent::Resolve(req) => (req.targets.clone(), false),
        SolveIntent::Depclean(req) => {
            let mut toks = req.targets.clone();
            for ex in &req.exclude {
                toks.extend(ex.split_ascii_whitespace().map(str::to_owned));
            }
            (toks, true)
        }
    };
    let set_prep = collect_phase0_sets(&data.config, &data.vdb, &root_tokens, expander);
    let elf_linkage = if is_depclean {
        needs_depclean_elf_linkage(&data.config, &data.vdb, set_prep.needs_preserved_rebuild)
            .then(|| collect_elf_linkage(&data.config, &data.vdb))
    } else if !data.config.sets.preserved_rebuild.is_empty() && set_prep.needs_preserved_rebuild {
        Some(collect_elf_linkage(&data.config, &data.vdb))
    } else {
        None
    };

    let mut snap = ResolveSnapshot::new(
        data.config.clone(),
        data.repos.clone(),
        data.vdb.clone(),
        broot_vdb,
        data.binpkgs.clone(),
    );
    finalize_snapshot_set_errors(&set_prep, is_depclean, &mut snap.config.warnings)?;
    if snap.configured_categories.is_none() {
        snap.configured_categories = load_configured_categories(&data.config).ok().flatten();
    }
    snap.user_patch_digests = user_patch_digests;
    snap.expanded_sets = set_prep.expanded_sets;
    snap.elf_linkage = elf_linkage;
    Ok(snap)
}

/// Builds a [`ResolveSnapshot`] directly from an already-settled live Phase-0
/// state without re-running `broot_vdb` / set pre-expansion / ELF scans.
pub(crate) fn snapshot_from_live_resolve(
    data: &SolverData,
    phase0: LiveResolvePhase0,
) -> Result<ResolveSnapshot, PlanError> {
    let user_patch_digests = phase0
        .user_patch_digests
        .unwrap_or_else(|| collect_user_patch_digests_with_updates(&data.config, &data.binpkgs));
    let mut snap = ResolveSnapshot::new(
        data.config.clone(),
        data.repos.clone(),
        data.vdb.clone(),
        phase0.broot_vdb,
        data.binpkgs.clone(),
    );
    finalize_snapshot_set_errors(&phase0.sets, false, &mut snap.config.warnings)?;
    if snap.configured_categories.is_none() {
        snap.configured_categories = phase0.configured_categories;
    }
    snap.user_patch_digests = user_patch_digests;
    snap.expanded_sets = phase0.sets.expanded_sets;
    snap.elf_linkage = phase0.elf_linkage;
    Ok(snap)
}

/// Prepares Phase-0 auxiliary data for live `Engine::resolve_loaded` /
/// `Engine::resolve_with_hydration` without cloning `SolverData`'s large indexes.
pub(crate) fn prepare_live_resolve_phase0(
    data: &SolverData,
    request: &ResolveRequest,
    expander: &dyn SetPluginExpander,
) -> Result<LiveResolvePhase0, PlanError> {
    let broot_vdb = resolve_broot_vdb(&data.config)?;
    let binpkgs_on = request.binpkg.usepkg
        || request.binpkg.usepkgonly
        || request.remote_binpkgs_enabled(data.config.features.contains("getbinpkg"));
    let user_patch_digests = (binpkgs_on
        && request.binpkg.binpkg_respect_user_patches != Some(false))
    .then(|| collect_user_patch_digests_with_updates(&data.config, &data.binpkgs));
    let sets = collect_phase0_sets(&data.config, &data.vdb, &request.targets, expander);
    let elf_linkage = (!data.config.sets.preserved_rebuild.is_empty()
        && sets.needs_preserved_rebuild)
        .then(|| collect_elf_linkage(&data.config, &data.vdb));
    let configured_categories = data
        .repos
        .configured_categories()
        .cloned()
        .or_else(|| load_configured_categories(&data.config).ok().flatten());
    Ok(LiveResolvePhase0 {
        broot_vdb,
        user_patch_digests,
        sets,
        elf_linkage,
        configured_categories,
    })
}

/// Prepares Phase-0 minimal VDB-only repository index, lazy ELF linkage, and
/// pre-expanded `@sets` for `Engine::depclean` / `Engine::depclean_loaded`
/// (`< 50 ms`, skipping full `load_repos()` and skipping ELF scans when
/// `FEATURES=preserve-libs` is active without `RESTRICT=preserve-libs` or
/// `@preserved-rebuild`).
pub(crate) fn prepare_live_depclean_phase0(
    config: &PortageConfig,
    vdb: &VdbIndex,
    req: &DepcleanRequest,
    expander: &dyn SetPluginExpander,
    hydrator: &dyn EbuildHydrator,
) -> LiveDepcleanPhase0 {
    let updates = ScopedUpdates::from_config(config);
    let vdb_repos = load_vdb_repo_index(config, vdb, &updates, hydrator);
    let mut toks = req.targets.clone();
    for ex in &req.exclude {
        toks.extend(ex.split_ascii_whitespace().map(str::to_owned));
    }
    let sets = collect_phase0_sets(config, vdb, &toks, expander);
    let elf_linkage = needs_depclean_elf_linkage(config, vdb, sets.needs_preserved_rebuild)
        .then(|| collect_elf_linkage(config, vdb));
    let configured_categories = load_configured_categories(config).ok().flatten();
    LiveDepcleanPhase0 {
        vdb_repos,
        elf_linkage,
        sets,
        configured_categories,
    }
}

/// Assembles a compact, hydrated Phase-0 [`ResolveSnapshot`] for `depclean`
/// using [`prepare_live_depclean_phase0`] (VDB-only repo metadata with
/// uncached overlay hydration, lazy ELF linkage, `configured_categories`, and
/// pre-expanded `@sets`), failing closed on any Phase-0 set expansion error.
pub(crate) fn assemble_depclean_snapshot(
    config: &PortageConfig,
    vdb: &VdbIndex,
    req: &DepcleanRequest,
    expander: &dyn SetPluginExpander,
    hydrator: &dyn EbuildHydrator,
) -> Result<ResolveSnapshot, PlanError> {
    let phase0 = prepare_live_depclean_phase0(config, vdb, req, expander, hydrator);
    let mut snap = ResolveSnapshot::new(
        config.clone(),
        phase0.vdb_repos,
        vdb.clone(),
        None,
        BinpkgIndex::default(),
    );
    finalize_snapshot_set_errors(&phase0.sets, true, &mut snap.config.warnings)?;
    snap.configured_categories = phase0.configured_categories;
    snap.expanded_sets = phase0.sets.expanded_sets;
    snap.elf_linkage = phase0.elf_linkage;
    Ok(snap)
}

fn collect_user_patch_digests_with_updates(
    config: &PortageConfig,
    binpkgs: &BinpkgIndex,
) -> BTreeMap<(Cpv, String), String> {
    if binpkgs.packages.is_empty() {
        return BTreeMap::new();
    }
    let updates = ScopedUpdates::from_config(config);
    if updates.is_empty() {
        return collect_user_patch_digests(config, binpkgs);
    }
    let mut cache = UserPatchCache::from_config(config);
    if cache.is_empty() {
        return BTreeMap::new();
    }
    let mut digests = BTreeMap::new();
    for pkg in &binpkgs.packages {
        let (eff_cpv, eff_slot) = updates.effective_binpkg_cpv_slot(pkg);
        let d = cache.digest(&eff_cpv, &eff_slot.slot);
        if !d.is_empty() {
            digests.insert((eff_cpv, eff_slot.slot), d.to_owned());
        }
    }
    digests
}

/// Walks `@set` references in `root_tokens` and `config.sets.world_sets` once
/// in Phase 0, pre-expanding disk-backed (`OwnerSet`, `StaticFileSet` with
/// `filename`, `ConfigFileSet`, non-vartree `CategorySet`) and plugin-backed
/// sets into `expanded_sets` (capturing all expansion errors in `set_errors`)
/// and detecting whether `@preserved-rebuild` is referenced.
pub(crate) fn collect_phase0_sets(
    config: &PortageConfig,
    vdb: &VdbIndex,
    root_tokens: &[String],
    expander: &dyn SetPluginExpander,
) -> Phase0SetPrep {
    let mut prep = Phase0SetPrep::default();
    let updates = ScopedUpdates::from_config(config);
    let mut live_cache = SetExpansionCache::new(expander);
    let mut visited = HashSet::new();

    // Push `world_sets` (from_target = false) BEFORE `root_tokens` (from_target = true):
    // because `pending` is LIFO, the entire target-reachable DFS completes first,
    // accurately tagging any set reachable from `root_tokens`.
    let mut pending: Vec<(String, bool)> = Vec::new();
    for ws in &config.sets.world_sets {
        let clean = ws.trim().trim_start_matches('@');
        if !clean.is_empty() {
            pending.push((clean.to_owned(), false));
        }
    }
    for raw in root_tokens {
        let t = raw.trim();
        if let Some(name) = t.strip_prefix('@')
            && !name.is_empty()
        {
            pending.push((name.to_owned(), true));
        }
    }

    while let Some((name, from_target)) = pending.pop() {
        if !visited.insert(name.clone()) {
            continue;
        }
        match name.as_str() {
            "world" => {
                pending.push(("selected".to_owned(), from_target));
                continue;
            }
            "selected" | "selected-sets" => {
                for ws in &config.sets.world_sets {
                    let clean = ws.trim().trim_start_matches('@');
                    if !clean.is_empty() {
                        pending.push((clean.to_owned(), from_target));
                    }
                }
                continue;
            }
            "system" | "profile" | "selected-packages" | "installed" => continue,
            "preserved-rebuild" => {
                prep.needs_preserved_rebuild = true;
                continue;
            }
            _ => {}
        }

        if let Some(cfg) = config.sets.configured_sets.get(&name) {
            handle_configured_set(
                config,
                &updates,
                vdb,
                &name,
                from_target,
                cfg,
                &mut live_cache,
                &mut pending,
                &mut prep,
            );
            continue;
        }

        if let Some(entries) = config.sets.custom.get(&name) {
            for e in entries {
                if let Some(sub) = e.trim().strip_prefix('@')
                    && !sub.is_empty()
                {
                    pending.push((sub.to_owned(), from_target));
                }
            }
            continue;
        }

        if matches!(name.as_str(), "module-rebuild" | "x11-module-rebuild") {
            expand_and_record(
                config,
                &updates,
                vdb,
                &name,
                from_target,
                &mut live_cache,
                &mut pending,
                &mut prep,
            );
            continue;
        }
        if matches!(
            name.as_str(),
            "live-rebuild" | "golang-rebuild" | "rust-rebuild"
        ) {
            continue;
        }

        // Multiset sections (`ConfigFileSet`, `CategorySet`, or third-party multiset plugins).
        if !config.sets.multiset_configs.is_empty() {
            expand_and_record(
                config,
                &updates,
                vdb,
                &name,
                from_target,
                &mut live_cache,
                &mut pending,
                &mut prep,
            );
        }
    }

    prep
}

#[allow(clippy::too_many_arguments)]
fn handle_configured_set(
    config: &PortageConfig,
    updates: &ScopedUpdates,
    vdb: &VdbIndex,
    name: &str,
    from_target: bool,
    cfg: &ConfiguredSet,
    live_cache: &mut SetExpansionCache<'_>,
    pending: &mut Vec<(String, bool)>,
    prep: &mut Phase0SetPrep,
) {
    let canonical = cfg
        .class
        .strip_prefix("portage.sets.")
        .or_else(|| cfg.class.strip_prefix("portage._sets."))
        .unwrap_or(&cfg.class);

    match canonical {
        "libs.PreservedLibraryConsumerSet" => {
            prep.needs_preserved_rebuild = true;
        }
        "dbapi.EverythingSet"
        | "profiles.PackagesSystemSet"
        | "ProfilePackageSet.ProfilePackageSet"
        | "files.WorldSelectedPackagesSet" => {}
        "files.WorldSelectedSet" | "files.WorldSelectedSetsSet" => {
            pending.push(("selected".to_owned(), from_target));
        }
        "base.DummyPackageSet" => {
            if let Some(pkgs) = cfg.fields.get("packages") {
                for tok in pkgs.split_whitespace() {
                    if let Some(sub) = tok.strip_prefix('@')
                        && !sub.is_empty()
                    {
                        pending.push((sub.to_owned(), from_target));
                    }
                }
            }
        }
        "dbapi.VariableSet" => {
            // Pure in-memory VariableSets need no Phase-0 expansion; only
            // uncached VDB variables (e.g. `INHERITED`) fall back to plugin.
            if eval_variable_set(config, updates, cfg, vdb).is_none() {
                expand_and_record(
                    config,
                    updates,
                    vdb,
                    name,
                    from_target,
                    live_cache,
                    pending,
                    prep,
                );
            }
        }
        "files.StaticFileSet" => {
            if cfg.fields.contains_key("filename") {
                expand_and_record(
                    config,
                    updates,
                    vdb,
                    name,
                    from_target,
                    live_cache,
                    pending,
                    prep,
                );
            } else if let Some(entries) = config.sets.custom.get(name) {
                for e in entries {
                    if let Some(sub) = e.trim().strip_prefix('@')
                        && !sub.is_empty()
                    {
                        pending.push((sub.to_owned(), from_target));
                    }
                }
            }
        }
        "dbapi.CategorySet" => {
            let repo = cfg
                .fields
                .get("repository")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("porttree");
            if repo != "vartree" {
                expand_and_record(
                    config,
                    updates,
                    vdb,
                    name,
                    from_target,
                    live_cache,
                    pending,
                    prep,
                );
            }
        }
        // `dbapi.OwnerSet`, `files.ConfigFileSet`, and all external plugin sets.
        _ => {
            expand_and_record(
                config,
                updates,
                vdb,
                name,
                from_target,
                live_cache,
                pending,
                prep,
            );
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn expand_and_record(
    config: &PortageConfig,
    updates: &ScopedUpdates,
    vdb: &VdbIndex,
    name: &str,
    from_target: bool,
    live_cache: &mut SetExpansionCache<'_>,
    pending: &mut Vec<(String, bool)>,
    prep: &mut Phase0SetPrep,
) {
    match pre_expand_set_for_snapshot(config, updates, vdb, name, live_cache) {
        Ok(Some(raw_entries)) => {
            for entry in &raw_entries {
                if let Some(sub) = entry.trim().strip_prefix('@')
                    && !sub.is_empty()
                {
                    pending.push((sub.to_owned(), from_target));
                }
            }
            prep.expanded_sets.insert(name.to_owned(), raw_entries);
        }
        Ok(None) => {}
        Err(err) => {
            if from_target {
                prep.target_error_sets.insert(name.to_owned());
            }
            prep.set_errors.insert(name.to_owned(), err);
        }
    }
}
