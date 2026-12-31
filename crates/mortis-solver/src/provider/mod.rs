//! Stage A: `resolvo` Lazy CDCL [`DependencyProvider`] + [`Interner`] enforcing
//! all five Day-1 PMS invariants over a warm Layer-0 [`SolveEnv`] and
//! lightweight per-pass [`PortageProvider`] session (`SOLVE-01..07`).

mod binpkg_meta;
pub(crate) mod broot;
mod candidates;
mod encode;
pub(crate) mod exclude;
mod graph_bfs;
mod new_slot;
mod rdep_guard;
mod resolvo_impl;
mod session;
mod solve;
mod subslot;
mod vdb_blockers;

use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::Deref;
use std::rc::Rc;

use mortis_plan::SkippedUpdate;
use mortis_pms::{Cpn, Cpv, Slot};
use mortis_store::cache::RepoIndex;
use mortis_store::config::PortageConfig;
use mortis_store::packages::BinpkgIndex;
use mortis_store::use_eval::EffectiveUse;
use mortis_store::vdb::VdbIndex;
use resolvo::{
    Candidates, ConditionalRequirement, DenseIndex, NameId, Requirement, SolvableId, StringId,
    VersionSetId,
};

pub(crate) use self::session::{SolveEnv, SoundnessState};
pub(crate) use self::solve::solve_and_order;
use crate::intern::{
    BranchItem, ChoiceGroupKind, InternArena, NameKey, SolvableEntry, VersionSetKey,
};
use crate::model::{DepClass, ExclusionTag, GroundedAtom, GroundedExpr};
use crate::policy::disposition::VdbDisposition;

/// Loaded Portage store snapshot passed into Stage A / Stage B / `NativePlanSource`.
#[derive(Debug)]
pub struct SolverData {
    /// Loaded Portage configuration, profiles, sets, mirrors, and user rules.
    pub config: PortageConfig,
    /// Repository ebuild metadata index (`md5-cache` + `/var/cache/edb/dep`).
    pub repos: RepoIndex,
    /// Installed `/var/db/pkg` VDB index.
    pub vdb: VdbIndex,
    /// Local `$PKGDIR` + cached remote binhost `Packages` index.
    pub binpkgs: BinpkgIndex,
}

/// Pre-evaluated metadata cached per `SolvableId` (fixed USE, visibility, rank).
#[derive(Debug, Clone)]
pub(crate) struct CandidateMeta {
    /// Package CPV.
    pub(crate) cpv: Cpv,
    /// Full `SLOT[/SUBSLOT]`.
    pub(crate) slot: Slot,
    /// Owning repository name (or empty for unknown VDB repo).
    pub(crate) repo: String,
    /// Fixed effective USE flags (`enabled`, `iuse`, `iuse_effective`, `forced`, `masked`).
    pub(crate) eff_use: EffectiveUse,
    /// Exclusion reason, if rejected upfront (`Candidates::excluded`).
    pub(crate) excluded: Option<ExclusionTag>,
    /// Deferred `REQUIRED_USE` failure (`VIS-10`, `SOLVE-06`, Portage
    /// `depgraph._check_required_use` checked post-selection rather than upfront).
    pub(crate) required_use_failure: Option<String>,
    /// True if this is a VDB candidate.
    pub(crate) is_vdb: bool,
    /// True if this is a binary package candidate.
    pub(crate) is_binpkg: bool,
    /// True for a binary package under `-k`/`-g` (`!usepkgonly`) whose exact
    /// equivalent repo ebuild is absent or masked/unkeyworded (`VIS-09`,
    /// Portage `_equiv_ebuild_visible == False`; kept strictly on binpkg
    /// metadata and never folded into [`VdbDisposition`]).
    pub(crate) binpkg_no_equiv_ebuild: bool,
    /// Canonical installed-VDB replacement disposition (`TRG-01..09`; always
    /// [`VdbDisposition::Keep`] for non-VDB candidates).
    pub(crate) vdb_disposition: VdbDisposition,
    /// Repository priority (higher preferred).
    pub(crate) repo_priority: i32,
    /// `BUILD_TIME` (for binpkg tie-breaking).
    pub(crate) build_time: u64,
    /// `BUILD_ID` (for multi-instance binpkg tie-breaking).
    pub(crate) build_id: Option<u64>,
    /// `true` if remote binpkg, `false` if local.
    pub(crate) is_remote: bool,
    /// Number of USE flags differing from current config (for binpkg tie-breaking).
    pub(crate) binpkg_use_mismatch: usize,
}

/// Result of running Stage A SAT resolution.
#[derive(Debug)]
pub(crate) struct SolveOutput {
    /// Selected non-synthetic solvables (`Vdb`, `Binpkg`, `Ebuild`).
    pub(crate) selected: Vec<SolvableId>,
    /// Effective USE & metadata per selected solvable.
    pub(crate) metas: HashMap<SolvableId, Rc<CandidateMeta>>,
    /// Exact Stage-A-resolved dependencies (following ONLY chosen `AnyOf` branches)
    /// for each selected merge solvable (`Ebuild`/`Binpkg`).
    pub(crate) resolved_deps: HashMap<SolvableId, Vec<(DepClass, GroundedAtom)>>,
    /// `(Cpn, Slot)` pairs rebuilt due to a broken bound `:=` sub-slot dep.
    pub(crate) subslot_rebuilds: HashSet<(Cpn, String)>,
    /// Warnings collected during Stage A.
    pub(crate) warnings: Vec<String>,
    /// Highlighted `SkippedUpdate` entries emitted by Layer-4B D1
    /// (`SOLVE-07`, `packages_with_invalid_use_config`) when `--autounmask=n`,
    /// `--autounmask-use=n`, or explicit `--binpkg-respect-use=y` keeps a
    /// lower fixed-USE candidate instead of aborting.
    pub(crate) invalid_use_skipped: Vec<SkippedUpdate>,
}

/// Unconditional runtime blocker declared by an installed VDB package (`BLK-04`).
#[derive(Debug, Clone)]
pub(crate) struct VdbReverseBlocker {
    pub(crate) vdb_idx: usize,
    pub(crate) atom: GroundedAtom,
}

#[derive(Debug)]
pub(super) struct ProviderState {
    pub(super) arena: InternArena,
    /// Cached `get_candidates` results for `PkgSlot` names.
    pub(super) slot_candidates: HashMap<NameId, Candidates<SolvableId>>,
    /// Per-solvable evaluated metadata (`Vdb`, `Binpkg`, `Ebuild`).
    pub(super) meta: HashMap<SolvableId, Rc<CandidateMeta>>,
    /// Cached `CandidateMeta` by `repo_idx` (avoids re-evaluating USE/visibility).
    pub(super) repo_meta_cache: HashMap<usize, Rc<CandidateMeta>>,
    /// Cached `CandidateMeta` by `vdb_idx`.
    pub(super) vdb_meta_cache: HashMap<usize, Rc<CandidateMeta>>,
    /// Cached `CandidateMeta` by `binpkg_idx`.
    pub(super) binpkg_meta_cache: HashMap<usize, Rc<CandidateMeta>>,
    /// Cached preference-ordered slots per `(Cpn, prefer_installed_slot)`.
    pub(super) ranked_slots_cache: HashMap<(Cpn, bool), Vec<String>>,
    /// Best visible candidate's effective subslot per `(Cpn, Slot)` when upgrading.
    pub(super) preferred_subslot_cache: HashMap<(Cpn, String), Option<String>>,
    /// Typed dependencies (`DepClass`, `BranchItem`) recorded during `get_dependencies`
    /// for `Ebuild` and `Binpkg` solvables so Stage B follows ONLY chosen `AnyOf` branches.
    pub(super) solvable_typed_deps: HashMap<SolvableId, Vec<(DepClass, BranchItem)>>,
    /// Non-fatal warnings collected while parsing/solving.
    pub(super) warnings: Vec<String>,
    /// Uncached overlay `Cpn`s touched during candidate/slot resolution (Stage 2).
    pub(super) missed_uncached_cpns: BTreeSet<Cpn>,
    /// Cached `Cpn`s with unvalidated `_md5_` digests touched during live runs.
    pub(super) missed_unvalidated_md5_cpns: BTreeSet<Cpn>,
    /// Lazily computed unconditional merge-graph slots and their preferred
    /// candidate metadata (used by `score_any_of_branch`).
    pub(super) required_graph_slots: Option<HashMap<(Cpn, String), Rc<CandidateMeta>>>,
    /// Cached kept VDB dependents (`vdb_idx -> [(kept_idx, requiring exprs)]`)
    /// for non-deep soft-blocker protection.
    pub(super) vdb_kept_dependents_cache: HashMap<usize, Vec<(usize, Vec<GroundedExpr>)>>,
    /// Memoized `--rebuild-if-new-slot` reverse-dependency pin checks keyed by
    /// `(dep_cpn, old_slot, new_slot)`.
    pub(super) new_slot_pinned_cache: HashMap<(Cpn, String, String), bool>,
    /// Lazily computed finite `--deep=<N>` BFS depths of `(Cpn, Slot)` keys.
    pub(super) deep_limit_depths: Option<HashMap<(Cpn, String), usize>>,
}

/// Uncached and unvalidated `_md5_` `Cpn` sets touched during resolution.
#[derive(Debug, Default)]
pub(crate) struct MissedHydration {
    /// Touched `Cpn`s present in `repos.uncached_by_cpn` (triggers
    /// `ResolveOutcome::NeedsHydration` in pure Phase 1).
    pub(crate) uncached: BTreeSet<Cpn>,
    /// Touched `Cpn`s with unvalidated `_md5_` digests (used only by live
    /// Phase-0 `Engine::resolve_with_hydration` freshness checks).
    pub(crate) unvalidated_md5: BTreeSet<Cpn>,
}

impl MissedHydration {
    pub(super) fn extend_from(&mut self, (u, m): (BTreeSet<Cpn>, BTreeSet<Cpn>)) {
        self.uncached.extend(u);
        self.unvalidated_md5.extend(m);
    }

    pub(crate) fn combined(&self) -> BTreeSet<Cpn> {
        let mut out = self.uncached.clone();
        out.extend(self.unvalidated_md5.iter().cloned());
        out
    }
}

/// Result of Stage A + Stage B resolution (`OrderedPlan` or `ConflictReport` plus timings).
pub(crate) type SolveOutcome =
    Result<(crate::dag::OrderedPlan, u64, u64), (mortis_plan::ConflictReport, u64, u64)>;

/// Lightweight per-pass CDCL `resolvo` provider borrowing the immutable Layer-0
/// [`SolveEnv`] and active Layer-3 [`SoundnessState`] (`SOLVE-03..05`).
#[derive(Debug)]
pub(crate) struct PortageProvider<'a> {
    pub(crate) env: &'a SolveEnv<'a>,
    pub(super) soundness: &'a SoundnessState,
    /// Interior-mutable interning and evaluation caches (single-threaded solver).
    pub(super) state: RefCell<ProviderState>,
}

impl<'a> Deref for PortageProvider<'a> {
    type Target = SolveEnv<'a>;

    fn deref(&self) -> &Self::Target {
        self.env
    }
}

impl<'a> PortageProvider<'a> {
    /// Creates a lightweight fresh session provider borrowing warm `env` and
    /// active `soundness` (zero `PortageUniverse` / `SolveEnv` rebuilds).
    pub(crate) fn new(env: &'a SolveEnv<'a>, soundness: &'a SoundnessState) -> Self {
        let mut arena = InternArena::default();
        arena.host_arch = env.universe.host_arch.clone();
        Self {
            env,
            soundness,
            state: RefCell::new(ProviderState {
                arena,
                slot_candidates: HashMap::new(),
                meta: HashMap::new(),
                repo_meta_cache: HashMap::new(),
                vdb_meta_cache: HashMap::new(),
                binpkg_meta_cache: HashMap::new(),
                ranked_slots_cache: HashMap::new(),
                preferred_subslot_cache: HashMap::new(),
                solvable_typed_deps: HashMap::new(),
                warnings: env.init_warnings.clone(),
                missed_uncached_cpns: BTreeSet::new(),
                missed_unvalidated_md5_cpns: BTreeSet::new(),
                required_graph_slots: None,
                vdb_kept_dependents_cache: HashMap::new(),
                new_slot_pinned_cache: HashMap::new(),
                deep_limit_depths: None,
            }),
        }
    }

    /// Encodes the pre-expanded Layer-0 root targets, active complete-graph
    /// kept-VDB guards, and lazy `:=` sub-slot triggers into fresh `resolvo`
    /// requirements and soft requirements for this session.
    pub(crate) fn build_session_root_requirements(
        &self,
    ) -> (Vec<ConditionalRequirement>, Vec<SolvableId>) {
        let mut reqs = Vec::new();
        let mut soft_reqs = Vec::new();
        for grounded in &self.root_positive_atoms {
            self.encode_root_positive_atom(grounded, &mut reqs, &mut soft_reqs);
        }

        // Pull kept installed VDB packages discovered by the reverse-dependency
        // integrity guard (`SOLVE-05`, Portage `_complete_graph`) into SAT.
        // Under partial `--emptytree`, place guard slots ahead of targets so CDCL
        // decides the kept VDB consumer first and holds back the target version
        // rather than upgrading both.
        if !self.soundness.complete_graph_vdb_idxs.is_empty() {
            let mut sorted_vdb: Vec<usize> = self
                .soundness
                .complete_graph_vdb_idxs
                .iter()
                .copied()
                .collect();
            sorted_vdb.sort_unstable();
            let mut guard_reqs = Vec::with_capacity(sorted_vdb.len());
            {
                let mut st = self.state.borrow_mut();
                for vdb_idx in sorted_vdb {
                    let (eff_cpv, eff_slot) = self.universe.effective_vdb_cpv_slot(vdb_idx);
                    let name = st.arena.intern_pkg_slot(eff_cpv.cpn(), eff_slot.slot);
                    let vs = st.arena.intern_vs(VersionSetKey::AnyInSlot { name });
                    guard_reqs.push(ConditionalRequirement::from(Requirement::Single(vs)));
                }
            }
            if self.request.upgrade.empty_tree {
                guard_reqs.extend(reqs);
                reqs = guard_reqs;
            } else {
                reqs.extend(guard_reqs);
            }
        }

        // Lazy ConditionalRequirements for installed VDB packages whose bound `:=`
        // sub-slot dep could break when a target upgrades its sub-slot.
        for b in &self.subslot_bindings {
            if self
                .root_target_slots
                .contains(&(b.vdb_cpn.clone(), b.vdb_slot.clone()))
            {
                continue;
            }
            if self.binding_dep_blocks_vdb(b) {
                continue;
            }
            let Some(cond_id) = self.build_binding_condition(b) else {
                continue;
            };
            let mut st = self.state.borrow_mut();
            let vdb_name = st
                .arena
                .intern_pkg_slot(b.vdb_cpn.clone(), b.vdb_slot.clone());
            let target_vs = st
                .arena
                .intern_vs(VersionSetKey::AnyInSlot { name: vdb_name });
            reqs.push(Requirement::Single(target_vs).with_condition(cond_id));
        }

        (reqs, soft_reqs)
    }

    /// Returns the structured [`ExclusionTag`] for a `StringId`, if any.
    pub(crate) fn exclusion_tag(&self, id: StringId) -> Option<ExclusionTag> {
        self.state
            .borrow()
            .arena
            .exclusions
            .get(id.to_index())
            .map(|(t, _)| t.clone())
    }

    /// Returns a cloned [`VersionSetKey`] for conflict inspection.
    pub(crate) fn version_set_key(&self, id: VersionSetId) -> Option<VersionSetKey> {
        self.state
            .borrow()
            .arena
            .version_sets
            .get(id.to_index())
            .cloned()
    }

    /// Returns the [`SolvableEntry`] for `id`.
    pub(crate) fn solvable_entry(&self, id: SolvableId) -> SolvableEntry {
        self.state.borrow().arena.solvables[id.to_index()].clone()
    }

    /// Returns cached [`CandidateMeta`] for a non-synthetic solvable, if any.
    pub(crate) fn solvable_meta(&self, id: SolvableId) -> Option<Rc<CandidateMeta>> {
        self.state.borrow().meta.get(&id).cloned()
    }

    /// Returns all cached candidate `SolvableId`s for slot `name`.
    pub(crate) fn slot_candidate_sids(&self, name: NameId) -> Vec<SolvableId> {
        self.state
            .borrow()
            .slot_candidates
            .get(&name)
            .map(|c| c.candidates.clone())
            .unwrap_or_default()
    }

    /// Returns the interned [`NameKey`] for `name`.
    pub(crate) fn name_key(&self, name: NameId) -> NameKey {
        self.state.borrow().arena.names[name.to_index()].clone()
    }

    /// Returns branch `SolvableId`s in original order for `AnyOfGroup(gid)`.
    pub(crate) fn any_of_group_branches(&self, gid: u32) -> Vec<SolvableId> {
        self.state.borrow().arena.any_of_groups[gid as usize]
            .branches
            .clone()
    }

    /// Returns the underlying atom when `AnyOfGroup(gid)` is a
    /// [`ChoiceGroupKind::MultiSlotAtom`] (`SOLVE-01`).
    pub(crate) fn multislot_group_atom(&self, gid: u32) -> Option<GroundedAtom> {
        match &self.state.borrow().arena.any_of_groups[gid as usize].kind {
            ChoiceGroupKind::MultiSlotAtom(atom) => Some((**atom).clone()),
            ChoiceGroupKind::AnyOf => None,
        }
    }

    /// Returns recorded typed direct dependencies for `sid`, if `get_dependencies` ran.
    pub(crate) fn solvable_typed_deps(
        &self,
        sid: SolvableId,
    ) -> Option<Vec<(DepClass, BranchItem)>> {
        self.state.borrow().solvable_typed_deps.get(&sid).cloned()
    }
}

/// Derives the host keyword architecture (e.g. `"amd64"`, `"amd64-linux"`)
/// from `PortageConfig` (`VIS-04`, Portage `getmaskingstatus._get_arch`):
/// returns `ARCH` when it appears in `ACCEPT_KEYWORDS` (or when
/// `ACCEPT_KEYWORDS` has no concrete arch tokens), and otherwise falls back
/// to the first non-negated, non-wildcard `ACCEPT_KEYWORDS` token stripped of
/// leading `~`.
pub(crate) fn host_arch_from_config(config: &PortageConfig) -> Option<&str> {
    let arch = config.var("ARCH").map(str::trim).filter(|s| !s.is_empty());
    let mut accept_tokens = config.var("ACCEPT_KEYWORDS").into_iter().flat_map(|raw| {
        raw.split_whitespace()
            .filter(|t| !t.starts_with('-') && !matches!(*t, "*" | "~*" | "**"))
    });
    let first = accept_tokens.next();
    if let Some(a) = arch
        && (first.is_none() || first == Some(a) || accept_tokens.any(|t| t == a))
    {
        return Some(a);
    }
    first
        .map(|t| t.trim_start_matches('~'))
        .filter(|t| !t.is_empty())
        .or(arch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    use mortis_plan::ResolveRequest;
    use mortis_store::snapshot::{ResolveSnapshot, collect_user_patch_digests};

    use self::exclude::ResolveFilters;
    use crate::sets::SetExpansionCache;
    use crate::universe::{PortageUniverse, UniverseOptions};

    #[test]
    fn h7_user_patch_digests_pure_phase1_lookup() {
        let dir =
            std::env::temp_dir().join(format!("mortis-h7-provider-test-{}", std::process::id()));
        let patch_dir = dir.join("etc/portage/patches/app-misc/foo");
        std::fs::create_dir_all(&patch_dir).unwrap();
        std::fs::write(patch_dir.join("01-fix.patch"), b"--- a\n+++ b\n").unwrap();

        let cpv: Cpv = "app-misc/foo-1.0".parse().unwrap();
        let pkg = mortis_store::packages::BinpkgEntry {
            cpn: cpv.cpn(),
            cpv: cpv.clone(),
            slot: "0".parse().unwrap(),
            build_id: None,
            build_time: 100,
            mtime: None,
            size: Some(1024),
            digests: mortis_plan::Digests::default(),
            path: std::path::PathBuf::from("app-misc/foo-1.0.gpkg.tar"),
            base_uri: None,
            cross_origin_uri: false,
            binhost: None,
            is_remote: false,
            verify_signature: None,
            chost: None,
            repo: "gentoo".into(),
            eapi: "8".into(),
            keywords: Vec::new(),
            iuse: Vec::new(),
            iuse_effective: None,
            use_enabled: BTreeSet::new(),
            rdepend: String::new(),
            idepend: String::new(),
            pdepend: String::new(),
            depend: String::new(),
            bdepend: String::new(),
            license: String::new(),
            restrict: String::new(),
            properties: String::new(),
            defined_phases: Vec::new(),
        };
        let cfg = PortageConfig {
            config_root: dir.clone(),
            ..Default::default()
        };
        let binpkgs = BinpkgIndex::from_packages(vec![pkg]);
        let digests = collect_user_patch_digests(&cfg, &binpkgs);
        assert!(
            digests
                .get(&(cpv.clone(), "0".to_owned()))
                .is_some_and(|d| !d.is_empty())
        );

        let mut snap = ResolveSnapshot::new(
            cfg,
            RepoIndex::from_packages(Vec::new()),
            VdbIndex::from_packages(Vec::new()),
            None,
            binpkgs,
        );
        snap.user_patch_digests = digests;
        let _ = std::fs::remove_dir_all(&dir);

        let universe = PortageUniverse::from_snapshot(&snap, UniverseOptions::default());
        let filters = ResolveFilters::default();
        let req_on = ResolveRequest {
            binpkg: mortis_plan::BinpkgPolicy {
                usepkg: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let empty_sets = BTreeMap::new();
        let mut sc = SetExpansionCache::from_snapshot(&empty_sets, None, None);
        let env = SolveEnv::build(&universe, &req_on, filters, &mut sc).unwrap();
        let soundness = SoundnessState::default();
        let p_on = PortageProvider::new(&env, &soundness);
        assert!(
            p_on.check_binpkg_user_patches(0, &cpv, "0", true).is_some(),
            "binpkg without matching USER_PATCHES must be excluded purely from snapshot digests"
        );
        assert!(
            p_on.check_binpkg_user_patches(0, &cpv, "0", false)
                .is_none(),
            "--binpkg-respect-user-patches=n disables exclusion"
        );
    }
}
