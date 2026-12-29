//! Stage B: 5-class dependency DAG, VDB-satisfaction relaxation, blocker
//! resolution/uninstall planning, `UseFlagState` diffing, and deterministic
//! topological merge-order emitter.

mod blocker_safety;
mod graph;
mod nomerge;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use mortis_plan::{
    ActionKind, BlockerKind, ChangeKind, ConflictReport, DepEdgeKind, NomergeNode, PlannedAction,
    PlannedBlocker, PlannedDep, RebuildCause, SkippedUpdate, UseFlagState,
};
use mortis_pms::{Blocker, Cpn, Cpv, Slot};
use mortis_store::vdb::VdbPkg;
use resolvo::SolvableId;

use self::blocker_safety::{validate_blocker_uninstall, verify_no_kept_vdb_broken};
use crate::diagnostics::{
    WorldMatcher, compute_keyword_tag, compute_rebuild_causes, compute_skipped_updates,
};
use crate::intern::SolvableEntry;
use crate::model::{DepClass, GroundedAtom};
use crate::provider::{CandidateMeta, PortageProvider, SolveOutput};

/// Ordered merge/uninstall plan paired with metadata needed by `NativePlanSource`.
#[derive(Debug)]
pub(crate) struct OrderedPlan {
    /// Final topologically ordered actions.
    pub(crate) actions: Vec<PlannedAction>,
    /// Minimal unchanged installed VDB parent chains for `-t` / `--tree`.
    pub(crate) nomerge_nodes: Vec<NomergeNode>,
    /// Blockers observed or resolved in the plan.
    pub(crate) blockers: Vec<PlannedBlocker>,
    /// Non-fatal warnings (e.g. broken `RDEPEND` cycles).
    pub(crate) warnings: Vec<String>,
    /// Higher visible updates skipped during `-u`.
    pub(crate) skipped_updates: Vec<SkippedUpdate>,
    /// Upstream sub-slot changes triggering `ChangeKind::SlotRebuild` actions.
    pub(crate) rebuild_causes: Vec<RebuildCause>,
    /// Backing `SolvableEntry` for each action index (`None` for `Uninstall`).
    pub(crate) action_sources: Vec<Option<SolvableEntry>>,
    /// Effective USE enabled set for each action index (for `NativePlanSource`).
    pub(crate) action_enabled_use: Vec<BTreeSet<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum EdgeKind {
    HardBlocker,
    Bdepend,
    Depend,
    Idepend,
    RdependSlotOp,
    Rdepend,
    Pdepend,
    SoftBlocker,
}

impl EdgeKind {
    /// Relaxation tier for Tarjan SCC cycle breaking (lower = relaxed earlier).
    /// `None` means strictly unbreakable (bootstrap cycle).
    ///
    /// `PDEPEND` and `SoftBlocker` are relaxed BEFORE VDB-satisfied build-time
    /// (`BDEPEND`/`DEPEND`/`IDEPEND`) edges so cycles involving a post-merge
    /// dependency never compile a package against an outdated installed dep.
    ///
    /// D-05: `RdependSlotOp` (`:=`) with `!vdb_satisfied` is unbreakable (`None`)
    /// for `ActionKind::Ebuild` (compiling before the sub-slot library upgrades
    /// binds the wrong ABI) and relaxable (`Some(6)`) only for pre-bound `Binpkg`.
    pub(super) fn relax_tier(self, vdb_satisfied: bool, owner_kind: ActionKind) -> Option<u8> {
        match self {
            Self::HardBlocker => None,
            Self::Pdepend => Some(1),
            // Portage `depgraph.py:4211-4219`: binpkg `DEPEND`/`BDEPEND` pulled
            // under `--with-bdeps=y` are `optional=True` and relax freely to
            // avoid spurious build-order cycles on already-built binaries.
            Self::Bdepend | Self::Depend if owner_kind == ActionKind::Binpkg => Some(1),
            Self::SoftBlocker => Some(2),
            Self::Rdepend if vdb_satisfied => Some(3),
            Self::Bdepend | Self::Depend | Self::Idepend | Self::RdependSlotOp if vdb_satisfied => {
                Some(4)
            }
            Self::Rdepend => Some(5),
            Self::RdependSlotOp if owner_kind == ActionKind::Binpkg => Some(6),
            Self::RdependSlotOp => None,
            Self::Bdepend | Self::Depend | Self::Idepend => None,
        }
    }

    pub(super) fn label(self) -> &'static str {
        match self {
            Self::HardBlocker => "!!blocker",
            Self::Bdepend => "BDEPEND",
            Self::Depend => "DEPEND",
            Self::Idepend => "IDEPEND",
            Self::RdependSlotOp => "RDEPEND(:=)",
            Self::Rdepend => "RDEPEND",
            Self::Pdepend => "PDEPEND",
            Self::SoftBlocker => "!blocker",
        }
    }

    fn to_plan_dep_kind(self, owner_kind: ActionKind) -> DepEdgeKind {
        match self {
            Self::HardBlocker => DepEdgeKind::HardBlocker,
            Self::Bdepend => DepEdgeKind::Bdepend,
            Self::Depend => DepEdgeKind::Depend,
            Self::Idepend => DepEdgeKind::Idepend,
            // Ebuild `RDEPEND` with `:=` subslot operator binds against the
            // installed dep during build/install, so emit `Depend` to gate
            // parallel compilation until the prerequisite merges.
            Self::RdependSlotOp if owner_kind == ActionKind::Ebuild => DepEdgeKind::Depend,
            Self::Rdepend | Self::RdependSlotOp => DepEdgeKind::Rdepend,
            Self::Pdepend => DepEdgeKind::Pdepend,
            Self::SoftBlocker => DepEdgeKind::SoftBlocker,
        }
    }
}

fn dep_edge_rank(kind: DepEdgeKind) -> u8 {
    match kind {
        DepEdgeKind::HardBlocker => 0,
        DepEdgeKind::Bdepend => 1,
        DepEdgeKind::Depend => 2,
        DepEdgeKind::Idepend => 3,
        DepEdgeKind::Rdepend => 4,
        DepEdgeKind::Pdepend => 5,
        DepEdgeKind::SoftBlocker => 6,
    }
}

#[derive(Debug, Clone)]
pub(super) struct DagEdge {
    /// Prerequisite node index that must execute BEFORE `owner`.
    pub(super) prereq: usize,
    pub(super) kind: EdgeKind,
    pub(super) vdb_satisfied: bool,
    pub(super) active: bool,
}

#[derive(Debug)]
pub(super) struct ActionNode {
    pub(super) action: PlannedAction,
    pub(super) source: Option<SolvableEntry>,
    pub(super) cpv: Cpv,
    pub(super) cpn: Cpn,
    pub(super) slot: Slot,
    pub(super) repo: String,
    pub(super) eff_use: BTreeSet<String>,
    pub(super) iuse_effective: BTreeSet<String>,
    pub(super) deps: Vec<(DepClass, GroundedAtom)>,
    pub(super) hard_uninstall: bool,
}

/// Runs Stage B: classifies actions, identifies blocker uninstalls, builds the
/// typed 5-class DAG, breaks cycles via VDB-satisfaction + Tarjan SCC tiers,
/// and emits a deterministic topological order.
pub(crate) fn order_plan(
    provider: &PortageProvider<'_>,
    solved: &SolveOutput,
) -> Result<OrderedPlan, Box<ConflictReport>> {
    let data = provider.data();
    let mut warnings = solved.warnings.clone();

    let mut solved_by_slot: HashMap<(Cpn, String), (SolvableId, SolvableEntry, &CandidateMeta)> =
        HashMap::new();
    for &sid in &solved.selected {
        let Some(meta) = solved.metas.get(&sid) else {
            continue;
        };
        let entry = provider.solvable_entry(sid);
        solved_by_slot.insert(
            (meta.cpv.cpn(), meta.slot.slot.clone()),
            (sid, entry, meta.as_ref()),
        );
    }

    let world = provider.world();
    let mut nodes: Vec<ActionNode> = Vec::new();
    let mut slot_to_node: HashMap<(Cpn, String), usize> = HashMap::new();
    let mut manifest_sizes: HashMap<(String, Cpn), BTreeMap<String, u64>> = HashMap::new();

    let mut sorted_slots: Vec<(Cpn, String)> = solved_by_slot.keys().cloned().collect();
    sorted_slots.sort();

    for key in &sorted_slots {
        let (sid, entry, meta) = &solved_by_slot[key];
        if meta.is_vdb {
            continue;
        }
        let old_vdb = provider
            .canonical_vdb_idx_for_slot(&meta.cpv.cpn(), &meta.slot.slot)
            .map(|vi| &data.vdb.packages[vi]);
        let any_vdb_other_slot =
            old_vdb.is_none() && !provider.vdb_indices_for_cpn(&meta.cpv.cpn()).is_empty();

        let kind = if meta.is_binpkg {
            ActionKind::Binpkg
        } else {
            ActionKind::Ebuild
        };
        let change = match old_vdb {
            Some(old) => {
                if meta.cpv.version > old.cpv.version {
                    ChangeKind::Upgrade
                } else if meta.cpv.version < old.cpv.version {
                    ChangeKind::Downgrade
                } else if solved.subslot_rebuilds.contains(key) {
                    ChangeKind::SlotRebuild
                } else {
                    ChangeKind::Reinstall
                }
            }
            None if any_vdb_other_slot => ChangeKind::NewSlot,
            None => ChangeKind::New,
        };

        let use_flags = compute_use_flag_states(meta, old_vdb);
        let deps = solved.resolved_deps.get(sid).cloned().unwrap_or_default();
        let repo_opt = (!meta.repo.is_empty()).then(|| meta.repo.clone());
        let old_repo = old_vdb.and_then(|v| (!v.repo.is_empty()).then(|| v.repo.clone()));
        let keyword_tag = compute_keyword_tag(provider, entry);
        let in_world = world.is_in_world(&meta.cpv, &meta.slot, repo_opt.as_deref());
        let in_system = world.is_in_system(&meta.cpv, &meta.slot, repo_opt.as_deref());
        let (defined_phases, ebuild_path) = match *entry {
            SolvableEntry::Ebuild { repo_idx, .. } => {
                let pkg = &data.repos.packages[repo_idx];
                (
                    pkg.defined_phases.clone(),
                    data.repos.ebuild_path(&data.config, pkg),
                )
            }
            SolvableEntry::Binpkg { binpkg_idx, .. } => (
                data.binpkgs.packages[binpkg_idx].defined_phases.clone(),
                None,
            ),
            SolvableEntry::Vdb { .. } | SolvableEntry::AnyOfBranch { .. } => (Vec::new(), None),
        };
        let (binhost, is_remote_binpkg) = match *entry {
            SolvableEntry::Binpkg { binpkg_idx, .. } => {
                let pkg = &data.binpkgs.packages[binpkg_idx];
                (pkg.binhost.clone(), pkg.is_remote)
            }
            SolvableEntry::Ebuild { .. }
            | SolvableEntry::Vdb { .. }
            | SolvableEntry::AnyOfBranch { .. } => (None, false),
        };
        let download_size =
            estimate_download_size(provider, entry, &meta.eff_use.enabled, &mut manifest_sizes);

        let action = PlannedAction {
            kind,
            change,
            cpv: meta.cpv.to_string(),
            old_cpv: old_vdb.map(|v| v.cpv.to_string()),
            old_repo,
            slot: meta.slot.slot.clone(),
            subslot: meta.slot.subslot.clone(),
            repo: repo_opt,
            binhost,
            is_remote_binpkg,
            build_id: meta.build_id,
            use_flags,
            download_size,
            keyword_tag,
            in_world,
            in_system,
            defined_phases,
            ebuild_path,
            deps: Vec::new(),
        };

        let idx = nodes.len();
        slot_to_node.insert(key.clone(), idx);
        nodes.push(ActionNode {
            action,
            source: Some(entry.clone()),
            cpv: meta.cpv.clone(),
            cpn: meta.cpv.cpn(),
            slot: meta.slot.clone(),
            repo: meta.repo.clone(),
            eff_use: meta.eff_use.enabled.clone(),
            iuse_effective: meta.eff_use.iuse_effective.clone(),
            deps,
            hard_uninstall: false,
        });
    }

    let mut blockers: Vec<PlannedBlocker> = Vec::new();
    let mut uninstall_by_vdb: HashMap<usize, usize> = HashMap::new();
    let mut uninstall_causes: HashMap<usize, (String, GroundedAtom)> = HashMap::new();
    let mut blocker_edges: Vec<(usize, usize, EdgeKind)> = Vec::new();

    let merge_count = nodes.len();
    for owner_idx in 0..merge_count {
        let owner_cpv = nodes[owner_idx].cpv.to_string();
        let owner_cpn = nodes[owner_idx].cpn.clone();
        let owner_slot = nodes[owner_idx].slot.slot.clone();
        // D-06(b): preserve `DepClass` on blocker atoms so build-time blockers
        // (`DEPEND`/`BDEPEND`) unmerge/replace conflicting packages BEFORE `owner` compiles.
        let blocker_atoms: Vec<(DepClass, GroundedAtom)> = nodes[owner_idx]
            .deps
            .iter()
            .filter(|(_, a)| a.blocker.is_blocker())
            .cloned()
            .collect();

        for (dep_class, atom) in blocker_atoms {
            let bkind = match atom.blocker {
                Blocker::Hard => BlockerKind::Hard,
                Blocker::Soft => BlockerKind::Soft,
                Blocker::None => continue,
            };
            let is_build_blocker = matches!(dep_class, DepClass::Depend | DepClass::Bdepend);
            let build_edge_kind = if dep_class == DepClass::Bdepend {
                EdgeKind::Bdepend
            } else {
                EdgeKind::Depend
            };
            let mut blocked_cpvs = Vec::new();
            let vdb_idxs = provider.vdb_indices_for_cpn(&atom.cpn);
            if vdb_idxs.is_empty() {
                continue;
            }
            for &vdb_idx in vdb_idxs {
                let vdb = &data.vdb.packages[vdb_idx];
                let (eff_cpv, eff_slot) = provider.updates().effective_vdb_cpv_slot(vdb);
                let vdb_eff_iuse = vdb_effective_iuse(provider, vdb);
                if !atom.matches_full(
                    &eff_cpv,
                    &eff_slot,
                    (!vdb.repo.is_empty()).then_some(vdb.repo.as_str()),
                    &vdb_eff_iuse,
                    &vdb.use_enabled,
                ) {
                    continue;
                }
                let eff_cpn = eff_cpv.cpn();
                if eff_cpn == owner_cpn && eff_slot.slot == owner_slot {
                    // D-06(a): same-slot soft blockers (`!<cat/pkg-2.0`) resolve
                    // via normal in-place upgrade, whereas same-slot HARD blockers
                    // (`!!<cat/pkg-2.0`) require an explicit pre-merge Uninstall +
                    // PlannedBlocker before `owner` merges/compiles.
                    if bkind == BlockerKind::Soft {
                        continue;
                    }
                    blocked_cpvs.push(vdb.cpv.to_string());
                    let uninst_idx = ensure_uninstall_node(
                        vdb_idx,
                        vdb,
                        &eff_cpv,
                        &eff_slot,
                        &vdb_eff_iuse,
                        bkind,
                        world,
                        &mut uninstall_by_vdb,
                        &mut nodes,
                    );
                    uninstall_causes
                        .entry(vdb_idx)
                        .or_insert_with(|| (owner_cpv.clone(), atom.clone()));
                    let edge_kind = if is_build_blocker {
                        build_edge_kind
                    } else {
                        EdgeKind::HardBlocker
                    };
                    blocker_edges.push((owner_idx, uninst_idx, edge_kind));
                    continue;
                }
                blocked_cpvs.push(vdb.cpv.to_string());

                let vdb_slot_key = (eff_cpn, eff_slot.slot.clone());
                if let Some(&repl_node) = slot_to_node.get(&vdb_slot_key) {
                    let edge_kind = match bkind {
                        // `HardBlocker` on a replacement node enforces both merge
                        // barrier (`barrier = true`) and pre-build ordering in
                        // `plan_dag` (required for `DEPEND`/`BDEPEND` `!!`).
                        BlockerKind::Hard => EdgeKind::HardBlocker,
                        BlockerKind::Soft if is_build_blocker => build_edge_kind,
                        BlockerKind::Soft => EdgeKind::SoftBlocker,
                    };
                    blocker_edges.push((owner_idx, repl_node, edge_kind));
                } else if !solved_by_slot.contains_key(&vdb_slot_key) {
                    validate_blocker_uninstall(
                        provider,
                        vdb_idx,
                        &owner_cpv,
                        &atom,
                        bkind,
                        &solved_by_slot,
                        &uninstall_by_vdb,
                    )?;
                    let uninst_idx = ensure_uninstall_node(
                        vdb_idx,
                        vdb,
                        &eff_cpv,
                        &eff_slot,
                        &vdb_eff_iuse,
                        bkind,
                        world,
                        &mut uninstall_by_vdb,
                        &mut nodes,
                    );
                    uninstall_causes
                        .entry(vdb_idx)
                        .or_insert_with(|| (owner_cpv.clone(), atom.clone()));
                    if is_build_blocker {
                        // D-06(b): orient DEPEND/BDEPEND blocker uninstalls so the
                        // conflicting package is unmerged BEFORE `owner` compiles.
                        nodes[uninst_idx].hard_uninstall = true;
                        blocker_edges.push((owner_idx, uninst_idx, build_edge_kind));
                    } else {
                        blocker_edges.push((uninst_idx, owner_idx, EdgeKind::SoftBlocker));
                    }
                }
            }

            if !blocked_cpvs.is_empty() {
                blockers.push(PlannedBlocker {
                    kind: bkind,
                    atom: atom.to_string(),
                    owner: owner_cpv.clone(),
                    blocked: blocked_cpvs,
                    resolved: true,
                });
            }
        }
    }

    // Reverse-blocker scan: installed VDB packages declaring runtime blockers
    // (`RDEPEND`/`IDEPEND`/`PDEPEND`) against newly merged nodes (Portage bug #128809).
    let mut reverse_grouped: BTreeMap<(usize, String, bool), Vec<String>> = BTreeMap::new();
    for target_idx in 0..merge_count {
        let target_cpn = nodes[target_idx].cpn.clone();
        let Some(revs) = provider.vdb_reverse_blockers.get(&target_cpn) else {
            continue;
        };
        let target_cpv = nodes[target_idx].cpv.clone();
        let target_slot = nodes[target_idx].slot.clone();
        let target_repo = nodes[target_idx].repo.clone();
        let target_iuse = nodes[target_idx].iuse_effective.clone();
        let target_use = nodes[target_idx].eff_use.clone();

        for rev in revs {
            let vdb_idx = rev.vdb_idx;
            let vdb = &data.vdb.packages[vdb_idx];
            let (eff_vdb_cpv, eff_vdb_slot) = provider.updates().effective_vdb_cpv_slot(vdb);
            let eff_vdb_cpn = eff_vdb_cpv.cpn();
            let bkind = match rev.atom.blocker {
                Blocker::Hard => BlockerKind::Hard,
                Blocker::Soft => BlockerKind::Soft,
                Blocker::None => continue,
            };
            if !rev.atom.matches_full(
                &target_cpv,
                &target_slot,
                (!target_repo.is_empty()).then_some(target_repo.as_str()),
                &target_iuse,
                &target_use,
            ) {
                continue;
            }
            if target_cpn == eff_vdb_cpn && target_slot.slot == eff_vdb_slot.slot {
                if bkind == BlockerKind::Soft {
                    continue;
                }
                reverse_grouped
                    .entry((vdb_idx, rev.atom.to_string(), true))
                    .or_default()
                    .push(target_cpv.to_string());
                let vdb_eff_iuse = vdb_effective_iuse(provider, vdb);
                let uninst_idx = ensure_uninstall_node(
                    vdb_idx,
                    vdb,
                    &eff_vdb_cpv,
                    &eff_vdb_slot,
                    &vdb_eff_iuse,
                    bkind,
                    world,
                    &mut uninstall_by_vdb,
                    &mut nodes,
                );
                uninstall_causes
                    .entry(vdb_idx)
                    .or_insert_with(|| (vdb.cpv.to_string(), rev.atom.clone()));
                blocker_edges.push((target_idx, uninst_idx, EdgeKind::HardBlocker));
                continue;
            }
            reverse_grouped
                .entry((vdb_idx, rev.atom.to_string(), bkind == BlockerKind::Hard))
                .or_default()
                .push(target_cpv.to_string());

            let vdb_slot_key = (eff_vdb_cpn, eff_vdb_slot.slot.clone());
            if let Some(&repl_node) = slot_to_node.get(&vdb_slot_key) {
                // `vdb` is being replaced by `repl_node`: merge `repl_node` before `target`.
                let edge_kind = match bkind {
                    BlockerKind::Hard => EdgeKind::HardBlocker,
                    BlockerKind::Soft => EdgeKind::SoftBlocker,
                };
                blocker_edges.push((target_idx, repl_node, edge_kind));
            } else if !solved_by_slot.contains_key(&vdb_slot_key) {
                validate_blocker_uninstall(
                    provider,
                    vdb_idx,
                    &vdb.cpv.to_string(),
                    &rev.atom,
                    bkind,
                    &solved_by_slot,
                    &uninstall_by_vdb,
                )?;
                let vdb_eff_iuse = vdb_effective_iuse(provider, vdb);
                let uninst_idx = ensure_uninstall_node(
                    vdb_idx,
                    vdb,
                    &eff_vdb_cpv,
                    &eff_vdb_slot,
                    &vdb_eff_iuse,
                    bkind,
                    world,
                    &mut uninstall_by_vdb,
                    &mut nodes,
                );
                uninstall_causes
                    .entry(vdb_idx)
                    .or_insert_with(|| (vdb.cpv.to_string(), rev.atom.clone()));
                blocker_edges.push((uninst_idx, target_idx, EdgeKind::SoftBlocker));
            }
        }
    }
    for ((vdb_idx, atom_str, is_hard), blocked_cpvs) in reverse_grouped {
        blockers.push(PlannedBlocker {
            kind: if is_hard {
                BlockerKind::Hard
            } else {
                BlockerKind::Soft
            },
            atom: atom_str,
            owner: data.vdb.packages[vdb_idx].cpv.to_string(),
            blocked: blocked_cpvs,
            resolved: true,
        });
    }

    if !uninstall_by_vdb.is_empty() {
        verify_no_kept_vdb_broken(
            provider,
            &nodes[..merge_count],
            &slot_to_node,
            &uninstall_by_vdb,
            &uninstall_causes,
        )?;
    }

    let n = nodes.len();
    let mut edges: Vec<Vec<DagEdge>> = vec![Vec::new(); n];
    let mut edge_seen: HashSet<(usize, usize, u8)> = HashSet::new();

    for (u, prereq, kind) in blocker_edges {
        if u != prereq && edge_seen.insert((u, prereq, kind as u8)) {
            edges[u].push(DagEdge {
                prereq,
                kind,
                vdb_satisfied: false,
                active: true,
            });
        }
    }

    // Pass 1: emit all unambiguous single-target dep edges and defer multi-slot
    // unslotted dep groups so Pass 2 selects a single non-cycling satisfier (D-04).
    type DisjunctiveDepGroup = (usize, EdgeKind, Vec<(usize, bool)>);
    let mut disjunctive_deps: Vec<DisjunctiveDepGroup> = Vec::new();
    for u in 0..merge_count {
        for (dep_class, atom) in &nodes[u].deps {
            if atom.blocker.is_blocker() {
                continue;
            }
            let is_slot_op = atom
                .slot
                .as_ref()
                .is_some_and(|s| s.is_slot_operator_equal());
            let kind = match dep_class {
                DepClass::Bdepend => EdgeKind::Bdepend,
                DepClass::Depend => EdgeKind::Depend,
                DepClass::Idepend => EdgeKind::Idepend,
                DepClass::Rdepend if is_slot_op => EdgeKind::RdependSlotOp,
                DepClass::Rdepend => EdgeKind::Rdepend,
                DepClass::Pdepend => EdgeKind::Pdepend,
            };

            let mut matched: Vec<(usize, bool)> = Vec::new();
            for ((cpn, _), &v) in &slot_to_node {
                if *cpn != atom.cpn || v == u {
                    continue;
                }
                let target = &nodes[v];
                if !atom.matches_full(
                    &target.cpv,
                    &target.slot,
                    (!target.repo.is_empty()).then_some(target.repo.as_str()),
                    &target.iuse_effective,
                    &target.eff_use,
                ) {
                    continue;
                }
                let vdb_sat = is_atom_vdb_satisfied(
                    provider,
                    atom,
                    is_slot_op.then_some(&target.slot),
                    &uninstall_by_vdb,
                );
                matched.push((v, vdb_sat));
            }
            matched.sort_unstable_by_key(|&(v, _)| v);

            if matched.len() == 1 {
                let (v, vdb_sat) = matched[0];
                if edge_seen.insert((u, v, kind as u8)) {
                    edges[u].push(DagEdge {
                        prereq: v,
                        kind,
                        vdb_satisfied: vdb_sat,
                        active: true,
                    });
                }
            } else if matched.len() >= 2 {
                disjunctive_deps.push((u, kind, matched));
            }
        }
    }

    // Pass 2 (D-04): resolve multi-slot unslotted deps disjunctively — omit
    // edges to slots that would form a cycle or are redundant when another
    // matching slot already satisfies the atom with no back-path.
    disjunctive_deps.sort_by_key(|(u, kind, _)| {
        let strict = kind.relax_tier(false, nodes[*u].action.kind).is_none();
        (!strict, *u, *kind as u8)
    });
    for (u, kind, candidates) in disjunctive_deps {
        let chosen = graph::select_disjunctive_prereq(&nodes, &edges, u, &candidates);
        let (v, vdb_sat) = chosen;
        if edge_seen.insert((u, v, kind as u8)) {
            edges[u].push(DagEdge {
                prereq: v,
                kind,
                vdb_satisfied: vdb_sat,
                active: true,
            });
        }
    }

    graph::break_cycles(provider, &nodes, &mut edges, &mut warnings)?;
    let order = graph::topo_sort_deterministic(&nodes, &edges);

    let mut old_to_new = vec![0usize; n];
    for (new_idx, &old_idx) in order.iter().enumerate() {
        old_to_new[old_idx] = new_idx;
    }

    let mut actions = Vec::with_capacity(n);
    let mut action_metas = Vec::with_capacity(n);
    let mut action_sources = Vec::with_capacity(n);
    let mut action_enabled_use = Vec::with_capacity(n);
    let mut slots_vec: Vec<Option<ActionNode>> = nodes.into_iter().map(Some).collect();
    for old_idx in order {
        let mut node = slots_vec[old_idx].take().unwrap();
        let mut dep_map: BTreeMap<(usize, u8), (DepEdgeKind, bool)> = BTreeMap::new();
        for e in &edges[old_idx] {
            if !e.active {
                continue;
            }
            let target_index = old_to_new[e.prereq];
            let kind = e.kind.to_plan_dep_kind(node.action.kind);
            let key = (target_index, dep_edge_rank(kind));
            dep_map
                .entry(key)
                .and_modify(|(_, sat)| *sat &= e.vdb_satisfied)
                .or_insert((kind, e.vdb_satisfied));
        }
        node.action.deps = dep_map
            .into_iter()
            .map(|((target_index, _), (kind, satisfied_by_vdb))| PlannedDep {
                target_index,
                kind,
                satisfied_by_vdb,
            })
            .collect();
        actions.push(node.action);
        action_metas.push(nomerge::ActionMatchMeta {
            cpv: node.cpv,
            cpn: node.cpn,
            slot: node.slot,
            repo: node.repo,
            iuse_effective: node.iuse_effective,
        });
        action_sources.push(node.source);
        action_enabled_use.push(node.eff_use);
    }

    let nomerge_nodes = nomerge::compute_nomerge_nodes(
        provider,
        solved,
        &solved_by_slot,
        &sorted_slots,
        &actions,
        &action_metas,
        &action_enabled_use,
    );
    let rebuild_causes = compute_rebuild_causes(provider, solved, &solved_by_slot);
    let skipped_updates = compute_skipped_updates(provider, solved, &solved_by_slot, &sorted_slots);

    Ok(OrderedPlan {
        actions,
        nomerge_nodes,
        blockers,
        warnings,
        skipped_updates,
        rebuild_causes,
        action_sources,
        action_enabled_use,
    })
}

pub(super) fn vdb_effective_iuse(provider: &PortageProvider<'_>, vdb: &VdbPkg) -> BTreeSet<String> {
    let mut eff = vdb.iuse_effective.clone().unwrap_or_else(|| {
        let mut s: BTreeSet<String> = vdb.iuse.iter().map(|e| e.flag.clone()).collect();
        s.extend(
            provider
                .evaluator()
                .profile_iuse_effective()
                .iter()
                .cloned(),
        );
        s
    });
    for e in &vdb.iuse {
        eff.insert(e.flag.clone());
    }
    eff
}

fn is_atom_vdb_satisfied(
    provider: &PortageProvider<'_>,
    atom: &GroundedAtom,
    require_target_slot: Option<&Slot>,
    uninstall_by_vdb: &HashMap<usize, usize>,
) -> bool {
    let data = provider.data();
    let idxs = provider.vdb_indices_for_cpn(&atom.cpn);
    if idxs.is_empty() {
        return false;
    }
    for &vdb_idx in idxs {
        if uninstall_by_vdb.contains_key(&vdb_idx) {
            continue;
        }
        let vdb = &data.vdb.packages[vdb_idx];
        let (eff_cpv, eff_slot) = provider.updates().effective_vdb_cpv_slot(vdb);
        if let Some(target_slot) = require_target_slot
            && !eff_slot.same_effective(target_slot)
        {
            continue;
        }
        let eff_iuse = vdb_effective_iuse(provider, vdb);
        if atom.matches_full(
            &eff_cpv,
            &eff_slot,
            (!vdb.repo.is_empty()).then_some(vdb.repo.as_str()),
            &eff_iuse,
            &vdb.use_enabled,
        ) {
            return true;
        }
    }
    false
}

#[allow(clippy::too_many_arguments)]
fn ensure_uninstall_node(
    vdb_idx: usize,
    vdb: &VdbPkg,
    eff_cpv: &Cpv,
    eff_slot: &Slot,
    vdb_eff_iuse: &BTreeSet<String>,
    bkind: BlockerKind,
    world: &WorldMatcher,
    uninstall_by_vdb: &mut HashMap<usize, usize>,
    nodes: &mut Vec<ActionNode>,
) -> usize {
    let idx = *uninstall_by_vdb.entry(vdb_idx).or_insert_with(|| {
        let uidx = nodes.len();
        let repo_opt = (!vdb.repo.is_empty()).then(|| vdb.repo.clone());
        let in_world = world.is_in_world(eff_cpv, eff_slot, repo_opt.as_deref());
        let in_system = world.is_in_system(eff_cpv, eff_slot, repo_opt.as_deref());
        nodes.push(ActionNode {
            action: PlannedAction {
                kind: ActionKind::Uninstall,
                change: ChangeKind::Uninstall,
                cpv: vdb.cpv.to_string(),
                old_cpv: Some(vdb.cpv.to_string()),
                old_repo: repo_opt.clone(),
                slot: vdb.slot.slot.clone(),
                subslot: vdb.slot.subslot.clone(),
                repo: repo_opt,
                binhost: None,
                is_remote_binpkg: false,
                build_id: vdb.build_id,
                use_flags: Vec::new(),
                download_size: 0,
                keyword_tag: None,
                in_world,
                in_system,
                defined_phases: vdb.defined_phases.clone(),
                ebuild_path: None,
                deps: Vec::new(),
            },
            source: None,
            cpv: vdb.cpv.clone(),
            cpn: vdb.cpn.clone(),
            slot: vdb.slot.clone(),
            repo: vdb.repo.clone(),
            eff_use: vdb.use_enabled.clone(),
            iuse_effective: vdb_eff_iuse.clone(),
            deps: Vec::new(),
            hard_uninstall: bkind == BlockerKind::Hard,
        });
        uidx
    });
    if bkind == BlockerKind::Hard {
        nodes[idx].hard_uninstall = true;
    }
    idx
}

fn compute_use_flag_states(meta: &CandidateMeta, old_vdb: Option<&VdbPkg>) -> Vec<UseFlagState> {
    let old_iuse: BTreeSet<String> = old_vdb
        .map(|v| v.iuse.iter().map(|e| e.flag.clone()).collect())
        .unwrap_or_default();
    let old_use: &BTreeSet<String> = match old_vdb {
        Some(v) => &v.use_enabled,
        None => {
            static EMPTY: BTreeSet<String> = BTreeSet::new();
            &EMPTY
        }
    };

    let mut all_names: BTreeSet<&String> = meta.eff_use.iuse.iter().collect();
    if old_vdb.is_some() {
        all_names.extend(old_iuse.iter());
    }

    let mut out = Vec::with_capacity(all_names.len());
    for name in all_names {
        let in_cur = meta.eff_use.iuse.contains(name);
        let in_old = old_iuse.contains(name);
        let enabled = in_cur && meta.eff_use.enabled.contains(name);
        let was_enabled = in_old && old_use.contains(name);
        let added = old_vdb.is_some() && in_cur && !in_old;
        let removed = old_vdb.is_some() && !in_cur && in_old;
        let changed = old_vdb.is_some() && (enabled != was_enabled);
        out.push(UseFlagState {
            name: name.clone(),
            enabled,
            changed,
            added,
            removed,
            forced: in_cur && meta.eff_use.forced.contains(name),
            masked: in_cur && meta.eff_use.masked.contains(name),
        });
    }
    out.sort_by(|a, b| b.enabled.cmp(&a.enabled).then_with(|| a.name.cmp(&b.name)));
    out
}

fn estimate_download_size(
    provider: &PortageProvider<'_>,
    entry: &SolvableEntry,
    enabled: &BTreeSet<String>,
    manifest_sizes: &mut HashMap<(String, Cpn), BTreeMap<String, u64>>,
) -> u64 {
    let data = provider.data();
    match *entry {
        SolvableEntry::Binpkg { binpkg_idx, .. } => {
            let p = &data.binpkgs.packages[binpkg_idx];
            if p.is_remote { p.size.unwrap_or(0) } else { 0 }
        }
        SolvableEntry::Ebuild { repo_idx, .. } => {
            let pkg = &data.repos.packages[repo_idx];
            if pkg.src_uri.trim().is_empty() {
                return 0;
            }
            let key = (pkg.repo.clone(), pkg.cpn.clone());
            let sizes = manifest_sizes.entry(key).or_insert_with(|| {
                let Some(repo_cfg) = data.config.repos.iter().find(|r| r.name == pkg.repo) else {
                    return BTreeMap::new();
                };
                let path = repo_cfg
                    .location
                    .join(&pkg.cpn.category)
                    .join(&pkg.cpn.package)
                    .join("Manifest");
                let Ok(text) = std::fs::read_to_string(&path) else {
                    return BTreeMap::new();
                };
                mortis_store::manifest::parse_manifest(&text)
                    .into_iter()
                    .map(|d| (d.filename, d.size))
                    .collect()
            });
            let Ok(expr) = pkg.parse_src_uri() else {
                return 0;
            };
            let mut filenames = BTreeSet::new();
            crate::fetch_bridge::collect_src_uri_filenames(&expr, enabled, &mut filenames);
            filenames
                .into_iter()
                .filter(|name| !data.config.distdir.join(name).is_file())
                .filter_map(|name| sizes.get(&name).copied())
                .sum()
        }
        SolvableEntry::Vdb { .. } | SolvableEntry::AnyOfBranch { .. } => 0,
    }
}
