//! Stage B: 5-class dependency DAG, VDB-satisfaction relaxation, blocker
//! resolution/uninstall planning, `UseFlagState` diffing, and deterministic
//! topological merge-order emitter.

mod graph;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use mortis_plan::{
    ActionKind, BlockerKind, ChangeKind, ConflictReport, DepEdgeKind, PlannedAction,
    PlannedBlocker, PlannedDep, RebuildCause, SkippedUpdate, UseFlagState,
};
use mortis_pms::{Blocker, Cpn, Cpv, Slot, parse_dep_expr};
use mortis_store::vdb::VdbPkg;
use resolvo::SolvableId;

use crate::diagnostics::{
    WorldMatcher, compute_keyword_tag, compute_rebuild_causes, compute_skipped_updates,
};
use crate::intern::SolvableEntry;
use crate::model::{DepClass, GroundedAtom, GroundedExpr, ground_dep_expr};
use crate::provider::{CandidateMeta, PortageProvider, SolveOutput};

/// Ordered merge/uninstall plan paired with metadata needed by `NativePlanSource`.
#[derive(Debug)]
pub(crate) struct OrderedPlan {
    /// Final topologically ordered actions.
    pub(crate) actions: Vec<PlannedAction>,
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
    pub(super) fn relax_tier(self, vdb_satisfied: bool) -> Option<u8> {
        if matches!(self, Self::HardBlocker) {
            return None;
        }
        if vdb_satisfied {
            return Some(1);
        }
        match self {
            Self::Pdepend | Self::SoftBlocker => Some(2),
            Self::Rdepend => Some(3),
            Self::RdependSlotOp => Some(4),
            Self::Bdepend | Self::Depend | Self::Idepend | Self::HardBlocker => None,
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

    fn to_plan_dep_kind(self) -> DepEdgeKind {
        match self {
            Self::HardBlocker => DepEdgeKind::HardBlocker,
            Self::Bdepend => DepEdgeKind::Bdepend,
            Self::Depend => DepEdgeKind::Depend,
            Self::Idepend => DepEdgeKind::Idepend,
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
) -> Result<OrderedPlan, ConflictReport> {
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

    let world = WorldMatcher::new(provider);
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
        let old_vdb = data
            .vdb
            .get(&meta.cpv.cpn())
            .find(|v| v.slot.slot == meta.slot.slot);
        let any_vdb_other_slot =
            old_vdb.is_none() && data.vdb.get(&meta.cpv.cpn()).next().is_some();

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
    let mut blocker_edges: Vec<(usize, usize, EdgeKind)> = Vec::new();

    let merge_count = nodes.len();
    for owner_idx in 0..merge_count {
        let owner_cpv = nodes[owner_idx].cpv.to_string();
        let owner_cpn = nodes[owner_idx].cpn.clone();
        let owner_slot = nodes[owner_idx].slot.slot.clone();
        let blocker_atoms: Vec<GroundedAtom> = nodes[owner_idx]
            .deps
            .iter()
            .filter(|(_, a)| a.blocker.is_blocker())
            .map(|(_, a)| a.clone())
            .collect();

        for atom in blocker_atoms {
            let bkind = match atom.blocker {
                Blocker::Hard => BlockerKind::Hard,
                Blocker::Soft => BlockerKind::Soft,
                Blocker::None => continue,
            };
            let mut blocked_cpvs = Vec::new();
            let Some(vdb_idxs) = data.vdb.by_cpn.get(&atom.cpn) else {
                continue;
            };
            for &vdb_idx in vdb_idxs {
                let vdb = &data.vdb.packages[vdb_idx];
                let vdb_eff_iuse = vdb_effective_iuse(provider, vdb);
                if !atom.matches_full(
                    &vdb.cpv,
                    &vdb.slot,
                    (!vdb.repo.is_empty()).then_some(vdb.repo.as_str()),
                    &vdb_eff_iuse,
                    &vdb.use_enabled,
                ) {
                    continue;
                }
                if vdb.cpn == owner_cpn && vdb.slot.slot == owner_slot {
                    continue;
                }
                blocked_cpvs.push(vdb.cpv.to_string());

                let vdb_slot_key = (vdb.cpn.clone(), vdb.slot.slot.clone());
                if let Some(&repl_node) = slot_to_node.get(&vdb_slot_key) {
                    let edge_kind = match bkind {
                        BlockerKind::Hard => EdgeKind::HardBlocker,
                        BlockerKind::Soft => EdgeKind::SoftBlocker,
                    };
                    blocker_edges.push((owner_idx, repl_node, edge_kind));
                } else if !solved_by_slot.contains_key(&vdb_slot_key) {
                    let uninst_idx = ensure_uninstall_node(
                        vdb_idx,
                        vdb,
                        &vdb_eff_iuse,
                        bkind,
                        &world,
                        &mut uninstall_by_vdb,
                        &mut nodes,
                    );
                    if bkind == BlockerKind::Hard {
                        blocker_edges.push((owner_idx, uninst_idx, EdgeKind::HardBlocker));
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
    for (vdb_idx, vdb) in data.vdb.packages.iter().enumerate() {
        let has_vdb_bang =
            vdb.rdepend.contains('!') || vdb.idepend.contains('!') || vdb.pdepend.contains('!');
        let live_sub = if provider.request.dynamic_deps {
            data.repos
                .find(
                    &vdb.cpv,
                    (!vdb.repo.is_empty()).then_some(vdb.repo.as_str()),
                )
                .filter(|live| {
                    has_vdb_bang
                        || live.rdepend.contains('!')
                        || live.idepend.contains('!')
                        || live.pdepend.contains('!')
                })
                .and_then(|live| crate::depclean_dynamic::substitute_live_pkg_deps(vdb, live))
        } else {
            None
        };
        let (rdepend, idepend, pdepend) = match &live_sub {
            Some(sub) => (
                sub.rdepend.as_str(),
                sub.idepend.as_str(),
                sub.pdepend.as_str(),
            ),
            None => (
                vdb.rdepend.as_str(),
                vdb.idepend.as_str(),
                vdb.pdepend.as_str(),
            ),
        };
        if !rdepend.contains('!') && !idepend.contains('!') && !pdepend.contains('!') {
            continue;
        }
        let vdb_eff_iuse = vdb_effective_iuse(provider, vdb);
        let vdb_enabled: BTreeSet<String> = vdb
            .use_enabled
            .iter()
            .filter(|f| vdb_eff_iuse.contains(*f))
            .cloned()
            .collect();
        let vdb_slot_key = (vdb.cpn.clone(), vdb.slot.slot.clone());
        let mut vdb_blockers = Vec::new();
        for raw in [rdepend, idepend, pdepend] {
            if !raw.contains('!') {
                continue;
            }
            if let Ok(expr) = parse_dep_expr(raw) {
                let grounded = ground_dep_expr(&expr, &vdb_enabled);
                collect_vdb_blocker_atoms(&grounded, &mut vdb_blockers);
            }
        }
        for atom in vdb_blockers {
            let bkind = match atom.blocker {
                Blocker::Hard => BlockerKind::Hard,
                Blocker::Soft => BlockerKind::Soft,
                Blocker::None => continue,
            };
            let mut blocked_cpvs = Vec::new();
            for target_idx in 0..merge_count {
                let target = &nodes[target_idx];
                if target.cpn == vdb.cpn && target.slot.slot == vdb.slot.slot {
                    continue;
                }
                if !atom.matches_full(
                    &target.cpv,
                    &target.slot,
                    (!target.repo.is_empty()).then_some(target.repo.as_str()),
                    &target.iuse_effective,
                    &target.eff_use,
                ) {
                    continue;
                }
                blocked_cpvs.push(target.cpv.to_string());
                if let Some(&repl_node) = slot_to_node.get(&vdb_slot_key) {
                    // `vdb` is being replaced by `repl_node`: merge `repl_node` before `target`.
                    let edge_kind = match bkind {
                        BlockerKind::Hard => EdgeKind::HardBlocker,
                        BlockerKind::Soft => EdgeKind::SoftBlocker,
                    };
                    blocker_edges.push((target_idx, repl_node, edge_kind));
                } else if !solved_by_slot.contains_key(&vdb_slot_key) {
                    // Non-world VDB blocking a newly merged package: schedule Uninstall.
                    let uninst_idx = ensure_uninstall_node(
                        vdb_idx,
                        vdb,
                        &vdb_eff_iuse,
                        bkind,
                        &world,
                        &mut uninstall_by_vdb,
                        &mut nodes,
                    );
                    if bkind == BlockerKind::Hard {
                        blocker_edges.push((target_idx, uninst_idx, EdgeKind::HardBlocker));
                    } else {
                        blocker_edges.push((uninst_idx, target_idx, EdgeKind::SoftBlocker));
                    }
                }
            }
            if !blocked_cpvs.is_empty() {
                blockers.push(PlannedBlocker {
                    kind: bkind,
                    atom: atom.to_string(),
                    owner: vdb.cpv.to_string(),
                    blocked: blocked_cpvs,
                    resolved: true,
                });
            }
        }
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
                if edge_seen.insert((u, v, kind as u8)) {
                    edges[u].push(DagEdge {
                        prereq: v,
                        kind,
                        vdb_satisfied: vdb_sat,
                        active: true,
                    });
                }
            }
        }
    }

    graph::break_cycles(&nodes, &mut edges, &mut warnings)?;
    let order = graph::topo_sort_deterministic(&nodes, &edges);

    let mut old_to_new = vec![0usize; n];
    for (new_idx, &old_idx) in order.iter().enumerate() {
        old_to_new[old_idx] = new_idx;
    }

    let mut actions = Vec::with_capacity(n);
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
            let kind = e.kind.to_plan_dep_kind();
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
        action_sources.push(node.source);
        action_enabled_use.push(node.eff_use);
    }

    let rebuild_causes = compute_rebuild_causes(provider, solved, &solved_by_slot);
    let skipped_updates = compute_skipped_updates(provider, solved, &solved_by_slot, &sorted_slots);

    Ok(OrderedPlan {
        actions,
        blockers,
        warnings,
        skipped_updates,
        rebuild_causes,
        action_sources,
        action_enabled_use,
    })
}

fn vdb_effective_iuse(provider: &PortageProvider<'_>, vdb: &VdbPkg) -> BTreeSet<String> {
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
    let Some(idxs) = data.vdb.by_cpn.get(&atom.cpn) else {
        return false;
    };
    for &vdb_idx in idxs {
        if uninstall_by_vdb.contains_key(&vdb_idx) {
            continue;
        }
        let vdb = &data.vdb.packages[vdb_idx];
        if let Some(target_slot) = require_target_slot
            && (vdb.slot.slot != target_slot.slot
                || vdb.slot.effective_subslot() != target_slot.effective_subslot())
        {
            continue;
        }
        let eff_iuse = vdb_effective_iuse(provider, vdb);
        if atom.matches_full(
            &vdb.cpv,
            &vdb.slot,
            (!vdb.repo.is_empty()).then_some(vdb.repo.as_str()),
            &eff_iuse,
            &vdb.use_enabled,
        ) {
            return true;
        }
    }
    false
}

fn ensure_uninstall_node(
    vdb_idx: usize,
    vdb: &VdbPkg,
    vdb_eff_iuse: &BTreeSet<String>,
    bkind: BlockerKind,
    world: &WorldMatcher,
    uninstall_by_vdb: &mut HashMap<usize, usize>,
    nodes: &mut Vec<ActionNode>,
) -> usize {
    let idx = *uninstall_by_vdb.entry(vdb_idx).or_insert_with(|| {
        let uidx = nodes.len();
        let repo_opt = (!vdb.repo.is_empty()).then(|| vdb.repo.clone());
        let in_world = world.is_in_world(&vdb.cpv, &vdb.slot, repo_opt.as_deref());
        let in_system = world.is_in_system(&vdb.cpv, &vdb.slot, repo_opt.as_deref());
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

/// Collects unconditional blocker atoms from a VDB package's grounded deps
/// (blockers inside `|| ( )` are disallowed by PMS §8.2.6.2).
fn collect_vdb_blocker_atoms(exprs: &[GroundedExpr], out: &mut Vec<GroundedAtom>) {
    for expr in exprs {
        match expr {
            GroundedExpr::Atom(a) if a.blocker.is_blocker() => out.push((**a).clone()),
            GroundedExpr::AllOf(v) => collect_vdb_blocker_atoms(v, out),
            GroundedExpr::Atom(_) | GroundedExpr::AnyOf(_) => {}
        }
    }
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
