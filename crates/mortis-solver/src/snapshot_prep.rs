//! Phase-0 side-effectful snapshot assembly helpers for [`crate::Engine`].
//!
//! Collects all disk/subprocess inputs once in Phase 0 (`BROOT` VDB when
//! `ROOT != /`, `USER_PATCHES` digests, lazy `ElfLinkageSnapshot`, and
//! pre-expanded dynamic/owner/file/plugin `@sets`) so Phase-1 `resolve` and
//! `depclean` execute 100% purely in memory with zero disk/network/subprocess I/O.

use std::collections::{BTreeMap, HashMap, HashSet};

use mortis_plan::{DepcleanRequest, PlanError, ResolveRequest};
use mortis_pms::Cpv;
use mortis_store::cache::{EbuildHydrator, RepoIndex};
use mortis_store::config::{ConfiguredSet, PortageConfig, SetPluginExpander};
use mortis_store::packages::{BinpkgIndex, UserPatchCache};
use mortis_store::snapshot::{
    ElfLinkageSnapshot, ResolveSnapshot, collect_elf_linkage, collect_user_patch_digests,
};
use mortis_store::vdb::VdbIndex;

use crate::SolveIntent;
use crate::provider::SolverData;
use crate::provider::broot::{is_cross_root, resolve_broot_vdb};
use crate::sets::{SetExpansionCache, pre_expand_set_for_snapshot};
use crate::sets_var::eval_variable_set;
use crate::universe::load_vdb_repo_index;
use crate::updates::ScopedUpdates;

/// Phase-0 set pre-expansion output consumed by Phase 1 without subprocess/disk I/O.
#[derive(Debug, Default)]
pub(crate) struct Phase0SetPrep {
    pub(crate) expanded_sets: BTreeMap<String, Vec<String>>,
    pub(crate) plugin_errors: HashMap<String, String>,
    pub(crate) needs_preserved_rebuild: bool,
}

/// Phase-0 side-effectful inputs prepared for a live `Engine` resolve call
/// without cloning `RepoIndex` / `VdbIndex` / `BinpkgIndex`.
#[derive(Debug)]
pub(crate) struct LiveResolvePhase0 {
    pub(crate) broot_vdb: Option<VdbIndex>,
    pub(crate) user_patch_digests: BTreeMap<(Cpv, String), String>,
    pub(crate) sets: Phase0SetPrep,
    pub(crate) elf_linkage: Option<ElfLinkageSnapshot>,
}

/// Assembles a self-contained [`ResolveSnapshot`] in Phase 0 for `intent`:
/// - Loads `broot_vdb` iff `is_cross_root(&data.config)` (`PROJ-04`).
/// - Collects `user_patch_digests` via `collect_user_patch_digests` (preserving
///   the single-`read_dir` fast path when `/etc/portage/patches` is absent).
/// - Lazily pre-expands referenced disk/owner/file/plugin `@sets` via `expander`.
/// - Collects `elf_linkage` ONLY for `Depclean` or when `@preserved-rebuild` is
///   non-empty and referenced by targets/`world_sets`.
pub(crate) fn assemble_snapshot(
    data: &SolverData,
    intent: &SolveIntent,
    expander: &dyn SetPluginExpander,
) -> Result<ResolveSnapshot, PlanError> {
    let broot_vdb = resolve_broot_vdb(&data.config)?;
    let user_patch_digests = collect_user_patch_digests_with_updates(&data.config, &data.binpkgs);
    let (root_tokens, want_elf_always) = match intent {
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
    let elf_linkage = if want_elf_always
        || (!data.config.sets.preserved_rebuild.is_empty() && set_prep.needs_preserved_rebuild)
    {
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
    snap.user_patch_digests = user_patch_digests;
    snap.expanded_sets = set_prep.expanded_sets;
    snap.elf_linkage = elf_linkage;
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
    let binpkgs_on = request.usepkg
        || request.usepkgonly
        || request.remote_binpkgs_enabled(data.config.features.contains("getbinpkg"));
    let user_patch_digests = if binpkgs_on && request.binpkg_respect_user_patches != Some(false) {
        collect_user_patch_digests_with_updates(&data.config, &data.binpkgs)
    } else {
        BTreeMap::new()
    };
    let sets = collect_phase0_sets(&data.config, &data.vdb, &request.targets, expander);
    let elf_linkage = (!data.config.sets.preserved_rebuild.is_empty()
        && sets.needs_preserved_rebuild)
        .then(|| collect_elf_linkage(&data.config, &data.vdb));
    Ok(LiveResolvePhase0 {
        broot_vdb,
        user_patch_digests,
        sets,
        elf_linkage,
    })
}

/// Prepares Phase-0 minimal VDB-only repository index, ELF linkage, and
/// pre-expanded `@sets` for `Engine::depclean` / `Engine::depclean_loaded`
/// (`< 50 ms`, skipping full `load_repos()`).
pub(crate) fn prepare_live_depclean_phase0(
    config: &PortageConfig,
    vdb: &VdbIndex,
    req: &DepcleanRequest,
    expander: &dyn SetPluginExpander,
    hydrator: &dyn EbuildHydrator,
) -> (RepoIndex, ElfLinkageSnapshot, Phase0SetPrep) {
    let updates = ScopedUpdates::from_config(config);
    let vdb_repos = load_vdb_repo_index(config, vdb, &updates, hydrator);
    let elf_linkage = collect_elf_linkage(config, vdb);
    let mut toks = req.targets.clone();
    for ex in &req.exclude {
        toks.extend(ex.split_ascii_whitespace().map(str::to_owned));
    }
    let sets = collect_phase0_sets(config, vdb, &toks, expander);
    (vdb_repos, elf_linkage, sets)
}

/// Assembles a compact, hydrated Phase-0 [`ResolveSnapshot`] for `depclean`
/// using [`prepare_live_depclean_phase0`] (VDB-only repo metadata with
/// uncached overlay hydration, ELF linkage, and pre-expanded `@sets`).
pub(crate) fn assemble_depclean_snapshot(
    config: &PortageConfig,
    vdb: &VdbIndex,
    req: &DepcleanRequest,
    expander: &dyn SetPluginExpander,
    hydrator: &dyn EbuildHydrator,
) -> ResolveSnapshot {
    let (vdb_repos, elf_linkage, set_prep) =
        prepare_live_depclean_phase0(config, vdb, req, expander, hydrator);
    let mut snap = ResolveSnapshot::new(
        config.clone(),
        vdb_repos,
        vdb.clone(),
        None,
        BinpkgIndex::default(),
    );
    snap.expanded_sets = set_prep.expanded_sets;
    snap.elf_linkage = Some(elf_linkage);
    snap
}

fn collect_user_patch_digests_with_updates(
    config: &PortageConfig,
    binpkgs: &BinpkgIndex,
) -> BTreeMap<(Cpv, String), String> {
    let mut digests = collect_user_patch_digests(config, binpkgs);
    if binpkgs.packages.is_empty() {
        return digests;
    }
    let updates = ScopedUpdates::from_config(config);
    if updates.is_empty() {
        return digests;
    }
    let mut cache = UserPatchCache::from_config(config);
    if cache.is_empty() {
        return digests;
    }
    for pkg in &binpkgs.packages {
        let (eff_cpv, eff_slot) = updates.effective_binpkg_cpv_slot(pkg);
        if eff_cpv != pkg.cpv || eff_slot.slot != pkg.slot.slot {
            let d = cache.digest(&eff_cpv, &eff_slot.slot);
            if !d.is_empty() {
                digests.insert((eff_cpv, eff_slot.slot), d.to_owned());
            }
        }
    }
    digests
}

/// Walks `@set` references in `root_tokens` and `config.sets.world_sets` once
/// in Phase 0, pre-expanding disk-backed (`OwnerSet`, `StaticFileSet` with
/// `filename`, `ConfigFileSet`, non-vartree `CategorySet`) and plugin-backed
/// sets into `expanded_sets` (capturing plugin failures in `plugin_errors`) and
/// detecting whether `@preserved-rebuild` is referenced.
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

    let mut pending: Vec<String> = Vec::new();
    for raw in root_tokens {
        let t = raw.trim();
        if let Some(name) = t.strip_prefix('@')
            && !name.is_empty()
        {
            pending.push(name.to_owned());
        }
    }
    for ws in &config.sets.world_sets {
        let clean = ws.trim().trim_start_matches('@');
        if !clean.is_empty() {
            pending.push(clean.to_owned());
        }
    }

    while let Some(name) = pending.pop() {
        if !visited.insert(name.clone()) {
            continue;
        }
        match name.as_str() {
            "world" => {
                pending.push("selected".to_owned());
                continue;
            }
            "selected" | "selected-sets" => {
                for ws in &config.sets.world_sets {
                    let clean = ws.trim().trim_start_matches('@');
                    if !clean.is_empty() {
                        pending.push(clean.to_owned());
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
                    pending.push(sub.to_owned());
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
                &mut live_cache,
                &mut pending,
                &mut prep,
            );
        }
    }

    let _ = is_cross_root(config);
    prep
}

#[allow(clippy::too_many_arguments)]
fn handle_configured_set(
    config: &PortageConfig,
    updates: &ScopedUpdates,
    vdb: &VdbIndex,
    name: &str,
    cfg: &ConfiguredSet,
    live_cache: &mut SetExpansionCache<'_>,
    pending: &mut Vec<String>,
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
            pending.push("selected".to_owned());
        }
        "base.DummyPackageSet" => {
            if let Some(pkgs) = cfg.fields.get("packages") {
                for tok in pkgs.split_whitespace() {
                    if let Some(sub) = tok.strip_prefix('@')
                        && !sub.is_empty()
                    {
                        pending.push(sub.to_owned());
                    }
                }
            }
        }
        "dbapi.VariableSet" => {
            // Pure in-memory VariableSets need no Phase-0 expansion; only
            // uncached VDB variables (e.g. `INHERITED`) fall back to plugin.
            if eval_variable_set(config, updates, cfg, vdb).is_none() {
                expand_and_record(config, updates, vdb, name, live_cache, pending, prep);
            }
        }
        "files.StaticFileSet" => {
            if cfg.fields.contains_key("filename") {
                expand_and_record(config, updates, vdb, name, live_cache, pending, prep);
            } else if let Some(entries) = config.sets.custom.get(name) {
                for e in entries {
                    if let Some(sub) = e.trim().strip_prefix('@')
                        && !sub.is_empty()
                    {
                        pending.push(sub.to_owned());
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
                expand_and_record(config, updates, vdb, name, live_cache, pending, prep);
            }
        }
        // `dbapi.OwnerSet`, `files.ConfigFileSet`, and all external plugin sets.
        _ => {
            expand_and_record(config, updates, vdb, name, live_cache, pending, prep);
        }
    }
}

fn expand_and_record(
    config: &PortageConfig,
    updates: &ScopedUpdates,
    vdb: &VdbIndex,
    name: &str,
    live_cache: &mut SetExpansionCache<'_>,
    pending: &mut Vec<String>,
    prep: &mut Phase0SetPrep,
) {
    match pre_expand_set_for_snapshot(config, updates, vdb, name, live_cache) {
        Ok(Some(raw_entries)) => {
            for entry in &raw_entries {
                if let Some(sub) = entry.trim().strip_prefix('@')
                    && !sub.is_empty()
                {
                    pending.push(sub.to_owned());
                }
            }
            prep.expanded_sets.insert(name.to_owned(), raw_entries);
        }
        Ok(None) => {}
        Err(err) => {
            if err.summary.starts_with("failed to expand package set") {
                prep.plugin_errors.insert(name.to_owned(), err.explanation);
            }
        }
    }
}
