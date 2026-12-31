//! Minimal `[nomerge]` unchanged VDB context parent-chain builder for
//! `-t` / `--tree`.
//!
//! For each non-root planned action that has no parent inside `plan.actions`,
//! traces the shortest bridging chain of unchanged installed VDB packages
//! (strictly within the active solved VDB graph under the current
//! `--dynamic-deps` and `--with-bdeps` settings) from a `@world` / requested
//! root down to the orphan action. When `--dynamic-deps=n` is active, marks any
//! outgoing `NomergeNode` edge whose parent's live repository ebuild still
//! exists in the repo cache and no longer declares a matching active dependency
//! with `vdb_only = true`.

use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

use mortis_plan::{ActionKind, DepEdgeKind, NomergeDep, NomergeNode, NomergeTarget, PlannedAction};
use mortis_pms::{Cpn, Cpv, Slot, parse_dep_expr};
use resolvo::SolvableId;

use super::dep_edge_rank;
use crate::intern::SolvableEntry;
use crate::model::{DepClass, GroundedExpr, ground_dep_expr};
use crate::provider::{CandidateMeta, PortageProvider, SolveOutput};
use crate::universe::substitute_live_pkg_deps;
use crate::updates::rewrite_dep_expr;

/// Lightweight parsed metadata for one finalized action at its topological index.
pub(super) struct ActionMatchMeta {
    pub(super) cpv: Cpv,
    pub(super) cpn: Cpn,
    pub(super) slot: Slot,
    pub(super) repo: String,
    pub(super) iuse_effective: BTreeSet<String>,
}

struct VdbCtxNode<'a> {
    sid: SolvableId,
    vdb_idx: usize,
    meta: &'a CandidateMeta,
    is_root: bool,
    in_world: bool,
    in_system: bool,
}

impl<'a> VdbCtxNode<'a> {
    fn world_order_key(&self) -> (bool, &'a Cpv, &'a str) {
        (!self.in_world, &self.meta.cpv, self.meta.slot.slot.as_str())
    }
}

/// Computes the minimal bridging `nomerge_nodes` for orphan non-root actions.
pub(super) fn compute_nomerge_nodes(
    provider: &PortageProvider<'_>,
    solved: &SolveOutput,
    solved_by_slot: &HashMap<(Cpn, String), (SolvableId, SolvableEntry, &CandidateMeta)>,
    sorted_slots: &[(Cpn, String)],
    actions: &[PlannedAction],
    action_metas: &[ActionMatchMeta],
    action_enabled_use: &[BTreeSet<String>],
) -> Vec<NomergeNode> {
    let n = actions.len();
    if n == 0 || provider.request.upgrade.empty_tree {
        return Vec::new();
    }

    let mut has_action_parent = vec![false; n];
    for (src, action) in actions.iter().enumerate() {
        for dep in &action.deps {
            if dep.target_index < n && dep.target_index != src {
                has_action_parent[dep.target_index] = true;
            }
        }
    }

    let is_direct_root: Vec<bool> = action_metas
        .iter()
        .map(|m| {
            provider
                .root_target_slots
                .contains(&(m.cpn.clone(), m.slot.slot.clone()))
        })
        .collect();

    let primary_orphans: Vec<usize> = (0..n)
        .filter(|&i| {
            !has_action_parent[i] && !is_direct_root[i] && actions[i].kind != ActionKind::Uninstall
        })
        .collect();

    // Also detect any disconnected cycle of non-root actions unreachable from
    // any top-level action.
    let mut reachable_from_top = vec![false; n];
    mark_action_closure(
        actions,
        (0..n).filter(|&i| !has_action_parent[i]),
        &mut reachable_from_top,
    );
    let cycle_orphans: Vec<usize> = (0..n)
        .filter(|&i| {
            !reachable_from_top[i] && !is_direct_root[i] && actions[i].kind != ActionKind::Uninstall
        })
        .collect();

    if primary_orphans.is_empty() && cycle_orphans.is_empty() {
        return Vec::new();
    }

    let world = provider.world();
    let mut vdb_nodes: Vec<VdbCtxNode<'_>> = Vec::new();
    for key in sorted_slots {
        let Some((sid, entry, meta)) = solved_by_slot.get(key) else {
            continue;
        };
        if !meta.is_vdb {
            continue;
        }
        let SolvableEntry::Vdb { vdb_idx, .. } = *entry else {
            continue;
        };
        let repo_opt = (!meta.repo.is_empty()).then_some(meta.repo.as_str());
        vdb_nodes.push(VdbCtxNode {
            sid: *sid,
            vdb_idx,
            meta,
            is_root: provider.root_target_slots.contains(key),
            in_world: world.is_in_world(&meta.cpv, &meta.slot, repo_opt),
            in_system: world.is_in_system(&meta.cpv, &meta.slot, repo_opt),
        });
    }
    let v_len = vdb_nodes.len();
    if v_len == 0 {
        return Vec::new();
    }

    let mut actions_by_cpn: HashMap<&Cpn, Vec<usize>> = HashMap::new();
    for (idx, meta) in action_metas.iter().enumerate() {
        if actions[idx].kind != ActionKind::Uninstall {
            actions_by_cpn.entry(&meta.cpn).or_default().push(idx);
        }
    }
    let mut vdb_by_cpn: HashMap<Cpn, Vec<usize>> = HashMap::new();
    for (vid, vn) in vdb_nodes.iter().enumerate() {
        vdb_by_cpn.entry(vn.meta.cpv.cpn()).or_default().push(vid);
    }

    let mut vdb_to_vdb: Vec<Vec<(usize, DepEdgeKind)>> = vec![Vec::new(); v_len];
    let mut action_vdb_parents: Vec<Vec<(usize, DepEdgeKind)>> = vec![Vec::new(); n];
    for (vid, vn) in vdb_nodes.iter().enumerate() {
        let Some(deps) = solved.resolved_deps.get(&vn.sid) else {
            continue;
        };
        let mut best_vdb: BTreeMap<usize, DepEdgeKind> = BTreeMap::new();
        let mut best_act: BTreeMap<usize, DepEdgeKind> = BTreeMap::new();
        for (class, atom) in deps {
            if atom.blocker.is_blocker() {
                continue;
            }
            let kind = dep_class_to_edge_kind(*class);
            if let Some(act_idxs) = actions_by_cpn.get(&atom.cpn) {
                for &act_idx in act_idxs {
                    let am = &action_metas[act_idx];
                    if atom.matches_full(
                        &am.cpv,
                        &am.slot,
                        (!am.repo.is_empty()).then_some(am.repo.as_str()),
                        &am.iuse_effective,
                        &action_enabled_use[act_idx],
                    ) {
                        record_best_edge(&mut best_act, act_idx, kind);
                    }
                }
            }
            if let Some(child_vids) = vdb_by_cpn.get(&atom.cpn) {
                for &child_vid in child_vids {
                    if child_vid != vid && vdb_nodes[child_vid].meta.matches_atom(atom) {
                        record_best_edge(&mut best_vdb, child_vid, kind);
                    }
                }
            }
        }
        for (act_idx, kind) in best_act {
            action_vdb_parents[act_idx].push((vid, kind));
        }
        let mut children: Vec<(usize, DepEdgeKind)> = best_vdb.into_iter().collect();
        children.sort_by(|a, b| {
            dep_edge_rank(a.1)
                .cmp(&dep_edge_rank(b.1))
                .then_with(|| vdb_nodes[a.0].meta.cpv.cmp(&vdb_nodes[b.0].meta.cpv))
                .then_with(|| {
                    vdb_nodes[a.0]
                        .meta
                        .slot
                        .slot
                        .cmp(&vdb_nodes[b.0].meta.slot.slot)
                })
        });
        vdb_to_vdb[vid] = children;
    }

    // Multi-tier BFS over unchanged VDB packages:
    //   Tier 0: root_target_slots (`@world` / `@system` / `@profile` / CLI targets)
    //   Tier 1: other `in_world` VDB packages
    //   Tier 2: unreached VDB packages with no VDB parent (e.g. pulled by a planned action)
    //   Tier 3: any remaining isolated VDB cycle
    let mut tier: Vec<Option<u8>> = vec![None; v_len];
    let mut dist: Vec<usize> = vec![usize::MAX; v_len];
    let mut parent_edge: Vec<Option<(usize, DepEdgeKind)>> = vec![None; v_len];

    let tier0_seeds: Vec<usize> = (0..v_len).filter(|&v| vdb_nodes[v].is_root).collect();
    run_vdb_bfs(
        &vdb_nodes,
        &vdb_to_vdb,
        tier0_seeds,
        0,
        &mut tier,
        &mut dist,
        &mut parent_edge,
    );

    let has_unreached_orphan_parent = |tier: &[Option<u8>]| {
        primary_orphans.iter().chain(&cycle_orphans).any(|&a| {
            action_vdb_parents[a]
                .iter()
                .any(|&(v, _)| tier[v].is_none())
        })
    };
    if has_unreached_orphan_parent(&tier) {
        let tier1_seeds: Vec<usize> = (0..v_len)
            .filter(|&v| tier[v].is_none() && vdb_nodes[v].in_world)
            .collect();
        run_vdb_bfs(
            &vdb_nodes,
            &vdb_to_vdb,
            tier1_seeds,
            1,
            &mut tier,
            &mut dist,
            &mut parent_edge,
        );
    }
    if has_unreached_orphan_parent(&tier) {
        let mut has_unreached_in = vec![false; v_len];
        for (u, children) in vdb_to_vdb.iter().enumerate() {
            if tier[u].is_none() {
                for &(c, _) in children {
                    if tier[c].is_none() {
                        has_unreached_in[c] = true;
                    }
                }
            }
        }
        let tier2_seeds: Vec<usize> = (0..v_len)
            .filter(|&v| tier[v].is_none() && !has_unreached_in[v])
            .collect();
        run_vdb_bfs(
            &vdb_nodes,
            &vdb_to_vdb,
            tier2_seeds,
            2,
            &mut tier,
            &mut dist,
            &mut parent_edge,
        );
    }
    if has_unreached_orphan_parent(&tier) {
        for seed in 0..v_len {
            if tier[seed].is_none() {
                run_vdb_bfs(
                    &vdb_nodes,
                    &vdb_to_vdb,
                    vec![seed],
                    3,
                    &mut tier,
                    &mut dist,
                    &mut parent_edge,
                );
            }
        }
    }

    let mut needed_vids: BTreeSet<usize> = BTreeSet::new();
    let mut needed_vdb_edges: BTreeMap<(usize, usize), DepEdgeKind> = BTreeMap::new();
    let mut needed_action_edges: BTreeMap<(usize, usize), DepEdgeKind> = BTreeMap::new();

    let mut attach_bridge = |act_idx: usize| -> bool {
        let best = action_vdb_parents[act_idx]
            .iter()
            .copied()
            .min_by(|&(va, ka), &(vb, kb)| {
                let key = |v: usize, k: DepEdgeKind| {
                    (
                        tier[v].unwrap_or(u8::MAX),
                        dist[v],
                        !vdb_nodes[v].in_world,
                        dep_edge_rank(k),
                        &vdb_nodes[v].meta.cpv,
                        &vdb_nodes[v].meta.slot.slot,
                    )
                };
                key(va, ka).cmp(&key(vb, kb))
            });
        let Some((best_vid, best_kind)) = best else {
            return false;
        };
        record_best_edge(&mut needed_action_edges, (best_vid, act_idx), best_kind);
        let mut cur = best_vid;
        loop {
            needed_vids.insert(cur);
            let Some((parent_vid, edge_kind)) = parent_edge[cur] else {
                break;
            };
            record_best_edge(&mut needed_vdb_edges, (parent_vid, cur), edge_kind);
            cur = parent_vid;
        }
        true
    };

    for &act_idx in &primary_orphans {
        attach_bridge(act_idx);
    }

    if !cycle_orphans.is_empty() {
        let mut cycle_covered = vec![false; n];
        for &act_idx in &cycle_orphans {
            if cycle_covered[act_idx] {
                continue;
            }
            if attach_bridge(act_idx) {
                mark_action_closure(actions, std::iter::once(act_idx), &mut cycle_covered);
            }
        }
    }

    if needed_vids.is_empty() {
        return Vec::new();
    }

    let mut ordered_vids: Vec<usize> = needed_vids.into_iter().collect();
    ordered_vids.sort_by_key(|&vid| vdb_nodes[vid].world_order_key());
    let vid_to_nm: HashMap<usize, usize> = ordered_vids
        .iter()
        .enumerate()
        .map(|(nm_idx, &vid)| (vid, nm_idx))
        .collect();

    // When `--dynamic-deps=n`, pre-evaluate active live ebuild dependency
    // expressions once per bridging VDB parent to tag stale `(VDB only)` edges.
    let live_exprs_by_vid: HashMap<usize, Option<Vec<GroundedExpr>>> =
        if provider.request.graph.dynamic_deps {
            HashMap::new()
        } else {
            ordered_vids
                .iter()
                .map(|&vid| {
                    let vn = &vdb_nodes[vid];
                    let exprs =
                        live_active_exprs_for_vdb(provider, vn.vdb_idx, &vn.meta.eff_use.enabled);
                    (vid, exprs)
                })
                .collect()
        };

    let mut nomerge_nodes = Vec::with_capacity(ordered_vids.len());
    for &vid in &ordered_vids {
        let vn = &vdb_nodes[vid];
        let live_opt = live_exprs_by_vid.get(&vid).and_then(Option::as_ref);
        let mut deps: Vec<NomergeDep> = Vec::new();

        let mut nm_children: Vec<(usize, DepEdgeKind)> = needed_vdb_edges
            .iter()
            .filter_map(|(&(p, c), &k)| (p == vid).then_some((c, k)))
            .collect();
        nm_children.sort_by(|a, b| {
            vdb_nodes[a.0]
                .meta
                .cpv
                .cmp(&vdb_nodes[b.0].meta.cpv)
                .then_with(|| {
                    vdb_nodes[a.0]
                        .meta
                        .slot
                        .slot
                        .cmp(&vdb_nodes[b.0].meta.slot.slot)
                })
        });
        for (child_vid, kind) in nm_children {
            let cm = vdb_nodes[child_vid].meta;
            let vdb_only = live_opt.is_some_and(|exprs| {
                !exprs_match_target(
                    exprs,
                    &cm.cpv,
                    &cm.slot,
                    (!cm.repo.is_empty()).then_some(cm.repo.as_str()),
                    &cm.eff_use.iuse_effective,
                    &cm.eff_use.enabled,
                )
            });
            deps.push(NomergeDep {
                target: NomergeTarget::Nomerge(vid_to_nm[&child_vid]),
                kind,
                vdb_only,
            });
        }

        let mut act_children: Vec<(usize, DepEdgeKind)> = needed_action_edges
            .iter()
            .filter_map(|(&(p, a), &k)| (p == vid).then_some((a, k)))
            .collect();
        act_children.sort_by(|a, b| {
            action_metas[a.0]
                .cpv
                .cmp(&action_metas[b.0].cpv)
                .then_with(|| {
                    action_metas[a.0]
                        .slot
                        .slot
                        .cmp(&action_metas[b.0].slot.slot)
                })
        });
        for (act_idx, kind) in act_children {
            let am = &action_metas[act_idx];
            let vdb_only = live_opt.is_some_and(|exprs| {
                !exprs_match_target(
                    exprs,
                    &am.cpv,
                    &am.slot,
                    (!am.repo.is_empty()).then_some(am.repo.as_str()),
                    &am.iuse_effective,
                    &action_enabled_use[act_idx],
                )
            });
            deps.push(NomergeDep {
                target: NomergeTarget::Action(act_idx),
                kind,
                vdb_only,
            });
        }

        nomerge_nodes.push(NomergeNode {
            cpv: vn.meta.cpv.to_string(),
            slot: vn.meta.slot.slot.clone(),
            subslot: vn.meta.slot.subslot.clone(),
            repo: vn.meta.repo.clone(),
            in_world: vn.in_world,
            in_system: vn.in_system,
            deps,
        });
    }

    nomerge_nodes
}

fn dep_class_to_edge_kind(class: DepClass) -> DepEdgeKind {
    match class {
        DepClass::Bdepend => DepEdgeKind::Bdepend,
        DepClass::Depend => DepEdgeKind::Depend,
        DepClass::Idepend => DepEdgeKind::Idepend,
        DepClass::Rdepend => DepEdgeKind::Rdepend,
        DepClass::Pdepend => DepEdgeKind::Pdepend,
    }
}

fn record_best_edge<K: Ord>(map: &mut BTreeMap<K, DepEdgeKind>, key: K, kind: DepEdgeKind) {
    map.entry(key)
        .and_modify(|cur| {
            if dep_edge_rank(kind) < dep_edge_rank(*cur) {
                *cur = kind;
            }
        })
        .or_insert(kind);
}

fn mark_action_closure(
    actions: &[PlannedAction],
    seeds: impl IntoIterator<Item = usize>,
    visited: &mut [bool],
) {
    let mut queue: VecDeque<usize> = VecDeque::new();
    for s in seeds {
        if s < visited.len() && !visited[s] {
            visited[s] = true;
            queue.push_back(s);
        }
    }
    while let Some(u) = queue.pop_front() {
        for dep in &actions[u].deps {
            let v = dep.target_index;
            if v < visited.len() && !visited[v] {
                visited[v] = true;
                queue.push_back(v);
            }
        }
    }
}

fn run_vdb_bfs(
    vdb_nodes: &[VdbCtxNode<'_>],
    vdb_to_vdb: &[Vec<(usize, DepEdgeKind)>],
    mut seeds: Vec<usize>,
    cur_tier: u8,
    tier: &mut [Option<u8>],
    dist: &mut [usize],
    parent_edge: &mut [Option<(usize, DepEdgeKind)>],
) {
    if seeds.is_empty() {
        return;
    }
    seeds.sort_by_key(|&vid| vdb_nodes[vid].world_order_key());
    let mut queue = VecDeque::new();
    for s in seeds {
        if tier[s].is_none() {
            tier[s] = Some(cur_tier);
            dist[s] = 0;
            queue.push_back(s);
        }
    }
    while let Some(u) = queue.pop_front() {
        let next_d = dist[u] + 1;
        for &(child, kind) in &vdb_to_vdb[u] {
            if tier[child].is_none() {
                tier[child] = Some(cur_tier);
                dist[child] = next_d;
                parent_edge[child] = Some((u, kind));
                queue.push_back(child);
            }
        }
    }
}

/// Evaluates active dependency expressions of the live repository ebuild
/// matching installed VDB package `vdb_idx` (if present and EAPI-compatible).
/// Returns `None` if no matching live ebuild exists in `data.repos`.
fn live_active_exprs_for_vdb(
    provider: &PortageProvider<'_>,
    vdb_idx: usize,
    enabled: &BTreeSet<String>,
) -> Option<Vec<GroundedExpr>> {
    let data = provider.universe();
    let vdb = &data.vdb.packages[vdb_idx];
    if vdb.repo.is_empty() {
        return None;
    }
    let vdb_repo = Some(vdb.repo.as_str());
    let vdb_updates = provider.updates().for_repo(vdb_repo);
    let (eff_cpv, _) = provider.updates().effective_vdb_cpv_slot(vdb);
    let live = data.repos.find(&eff_cpv, vdb_repo)?;
    let sub = substitute_live_pkg_deps(vdb, live, vdb_updates)?;

    #[derive(Clone, Copy)]
    enum LiveExprFilter {
        All,
        VdbSatisfied,
        SatisfiableBdep,
    }

    let cross_root = provider.is_cross_root();
    let mut fields: Vec<(&str, LiveExprFilter)> =
        if !provider.request.upgrade.deep || !provider.vdb_within_deep_limit(vdb_idx) {
            let mut f = vec![
                (sub.rdepend.as_str(), LiveExprFilter::VdbSatisfied),
                (sub.pdepend.as_str(), LiveExprFilter::VdbSatisfied),
            ];
            if !cross_root {
                f.push((sub.idepend.as_str(), LiveExprFilter::VdbSatisfied));
            }
            f
        } else {
            let mut f = vec![
                (sub.rdepend.as_str(), LiveExprFilter::All),
                (sub.pdepend.as_str(), LiveExprFilter::All),
            ];
            if !cross_root {
                f.push((sub.idepend.as_str(), LiveExprFilter::All));
            }
            if provider.include_vdb_bdeps() {
                if !provider.depend_targets_broot(&sub.eapi) {
                    f.push((sub.depend.as_str(), LiveExprFilter::SatisfiableBdep));
                }
                if !cross_root {
                    f.push((sub.bdepend.as_str(), LiveExprFilter::SatisfiableBdep));
                }
            }
            f
        };

    let mut out = Vec::new();
    for (raw, filter) in fields.drain(..) {
        if raw.trim().is_empty() {
            continue;
        }
        let Ok(mut expr) = parse_dep_expr(raw) else {
            continue;
        };
        rewrite_dep_expr(vdb_updates, &mut expr);
        let grounded = ground_dep_expr(&expr, enabled);
        match filter {
            LiveExprFilter::All => out.extend(grounded),
            LiveExprFilter::VdbSatisfied => {
                out.extend(provider.filter_vdb_satisfied_exprs(&grounded))
            }
            LiveExprFilter::SatisfiableBdep => {
                out.extend(provider.filter_satisfiable_bdep_exprs(&grounded));
            }
        }
    }
    Some(out)
}

fn exprs_match_target(
    exprs: &[GroundedExpr],
    cpv: &Cpv,
    slot: &Slot,
    repo: Option<&str>,
    iuse_effective: &BTreeSet<String>,
    eff_use: &BTreeSet<String>,
) -> bool {
    exprs.iter().any(|expr| match expr {
        GroundedExpr::Atom(atom) => {
            !atom.blocker.is_blocker()
                && atom.matches_full(cpv, slot, repo, iuse_effective, eff_use)
        }
        GroundedExpr::AllOf(v) | GroundedExpr::AnyOf(v) => {
            exprs_match_target(v, cpv, slot, repo, iuse_effective, eff_use)
        }
    })
}
