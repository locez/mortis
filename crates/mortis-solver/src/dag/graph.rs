//! Tarjan SCC detection, tiered cycle breaking, deterministic Kahn topological
//! sort, and strict-cycle USE/binpkg diagnostic construction for Stage B.

use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap, HashMap, HashSet};

use mortis_plan::{ActionKind, ConflictReason, ConflictReport};
use mortis_pms::{DepAtom, DepExpr, parse_dep_expr};
use mortis_store::cache::RepoPkg;
use mortis_store::use_eval::PkgMeta;

use super::{ActionNode, DagEdge, EdgeKind};
use crate::intern::SolvableEntry;
use crate::model::{DepClass, GroundedAtom};
use crate::provider::PortageProvider;

/// Maximum copy-pasteable `USE="..." mortis weave -1 ...` suggestions emitted
/// for a single unbreakable build-time cycle.
const MAX_USE_BREAKER_HINTS: usize = 3;

/// Selects a single best prerequisite node for a multi-slot unslotted dep
/// (`D-04`), omitting slots that form a cycle (`v ->* u`) or are redundant
/// when another matching slot already satisfies the atom with no back-path.
pub(super) fn select_disjunctive_prereq(
    nodes: &[ActionNode],
    edges: &[Vec<DagEdge>],
    u: usize,
    candidates: &[(usize, bool)],
) -> (usize, bool) {
    let has_path = |start: usize, goal: usize, strict_only: bool| -> bool {
        let mut stack = vec![start];
        let mut visited = vec![false; nodes.len()];
        visited[start] = true;
        while let Some(cur) = stack.pop() {
            for e in &edges[cur] {
                if !e.active {
                    continue;
                }
                if strict_only
                    && e.kind
                        .relax_tier(e.vdb_satisfied, nodes[cur].action.kind)
                        .is_some()
                {
                    continue;
                }
                if e.prereq == goal {
                    return true;
                }
                if !visited[e.prereq] {
                    visited[e.prereq] = true;
                    stack.push(e.prereq);
                }
            }
        }
        false
    };

    let already_direct: HashSet<usize> = edges[u]
        .iter()
        .filter(|e| e.active)
        .map(|e| e.prereq)
        .collect();

    let acyclic_active: Vec<(usize, bool)> = candidates
        .iter()
        .copied()
        .filter(|&(v, _)| !has_path(v, u, false))
        .collect();
    let pool: &[(usize, bool)] = if !acyclic_active.is_empty() {
        &acyclic_active
    } else {
        let acyclic_strict: Vec<(usize, bool)> = candidates
            .iter()
            .copied()
            .filter(|&(v, _)| !has_path(v, u, true))
            .collect();
        if !acyclic_strict.is_empty() {
            return pick_best_slot_cand(nodes, &already_direct, &acyclic_strict);
        }
        candidates
    };
    pick_best_slot_cand(nodes, &already_direct, pool)
}

fn pick_best_slot_cand(
    nodes: &[ActionNode],
    already_direct: &HashSet<usize>,
    pool: &[(usize, bool)],
) -> (usize, bool) {
    *pool
        .iter()
        .min_by(|&&(va, sat_a), &&(vb, sat_b)| {
            let dir_a = already_direct.contains(&va);
            let dir_b = already_direct.contains(&vb);
            dir_b
                .cmp(&dir_a)
                .then_with(|| sat_b.cmp(&sat_a))
                .then_with(|| nodes[vb].cpv.version.cmp(&nodes[va].cpv.version))
                .then_with(|| va.cmp(&vb))
        })
        .expect("disjunctive candidate pool is non-empty")
}

/// Runs tiered cycle relaxation on `edges` until the graph is a DAG, or returns
/// a [`ConflictReport`] with [`ConflictReason::Cycle`] if an unbreakable
/// `BDEPEND ∪ DEPEND ∪ IDEPEND ∪ Ebuild-RdependSlotOp ∪ HardBlocker` cycle remains.
///
/// D-15: relaxes a single minimum-impact edge per SCC and re-runs Tarjan SCC
/// before dropping additional edges in the same tier so sibling ordering edges
/// inside multi-node cycles are preserved.
pub(super) fn break_cycles(
    provider: &PortageProvider<'_>,
    nodes: &[ActionNode],
    edges: &mut [Vec<DagEdge>],
    warnings: &mut Vec<String>,
) -> Result<(), Box<ConflictReport>> {
    let n = nodes.len();
    let mut broke_rdepend = Vec::new();
    for tier in 1..=6u8 {
        loop {
            let sccs = tarjan_cyclic_sccs(n, edges);
            if sccs.is_empty() {
                break;
            }
            let mut relaxed_any = false;
            for scc in sccs {
                let members: HashSet<usize> = scc.iter().copied().collect();
                let mut candidates: Vec<(usize, usize)> = Vec::new();
                for &u in &scc {
                    for (ei, e) in edges[u].iter().enumerate() {
                        if e.active
                            && members.contains(&e.prereq)
                            && e.kind.relax_tier(e.vdb_satisfied, nodes[u].action.kind)
                                == Some(tier)
                        {
                            candidates.push((u, ei));
                        }
                    }
                }
                if candidates.is_empty() {
                    continue;
                }
                let (u, ei) = pick_min_impact_edge(nodes, edges, &scc, &candidates);
                edges[u][ei].active = false;
                let e = &edges[u][ei];
                if matches!(e.kind, EdgeKind::Rdepend | EdgeKind::RdependSlotOp) && !e.vdb_satisfied
                {
                    broke_rdepend.push(format!(
                        "{} --[{}]--> {}",
                        nodes[u].action.cpv,
                        e.kind.label(),
                        nodes[e.prereq].action.cpv
                    ));
                }
                relaxed_any = true;
            }
            if !relaxed_any {
                break;
            }
        }
    }
    if !broke_rdepend.is_empty() {
        broke_rdepend.sort();
        warnings.push(format!(
            "broke circular runtime dependency by relaxing: {}",
            broke_rdepend.join(", ")
        ));
    }

    let strict_sccs = tarjan_cyclic_sccs(n, edges);
    if !strict_sccs.is_empty() {
        return Err(Box::new(build_cycle_conflict(
            provider,
            nodes,
            edges,
            &strict_sccs,
        )));
    }
    Ok(())
}

/// Picks the single minimum-impact in-SCC edge to deactivate in the current
/// relaxation tier: prefers cuts leaving the fewest remaining cyclic nodes in
/// the SCC, then relaxing edges out of higher-priority nodes (e.g. core
/// headers/libc so glibc merges before gcc), then deterministic CPV order.
fn pick_min_impact_edge(
    nodes: &[ActionNode],
    edges: &[Vec<DagEdge>],
    scc: &[usize],
    candidates: &[(usize, usize)],
) -> (usize, usize) {
    if candidates.len() == 1 {
        return candidates[0];
    }
    const MAX_SIM_SCC: usize = 64;
    if scc.len() <= MAX_SIM_SCC {
        let pos: HashMap<usize, usize> = scc.iter().enumerate().map(|(i, &u)| (u, i)).collect();
        let base_local: Vec<Vec<DagEdge>> = scc
            .iter()
            .map(|&u| {
                edges[u]
                    .iter()
                    .filter(|e| e.active)
                    .filter_map(|e| {
                        pos.get(&e.prereq).map(|&p| DagEdge {
                            prereq: p,
                            ..e.clone()
                        })
                    })
                    .collect()
            })
            .collect();

        return *candidates
            .iter()
            .min_by(|&&(ua, eia), &&(ub, eib)| {
                let score = |u: usize, ei: usize| {
                    let local_u = pos[&u];
                    let prereq = edges[u][ei].prereq;
                    let target_local = pos[&prereq];
                    let mut sim = base_local.clone();
                    if let Some(edge) = sim[local_u].iter_mut().find(|e| {
                        e.active
                            && e.prereq == target_local
                            && e.kind == edges[u][ei].kind
                            && e.vdb_satisfied == edges[u][ei].vdb_satisfied
                    }) {
                        edge.active = false;
                    }
                    let rem: usize = tarjan_cyclic_sccs(scc.len(), &sim)
                        .iter()
                        .map(Vec::len)
                        .sum();
                    (
                        rem,
                        node_priority_bucket(&nodes[u]),
                        Reverse(node_priority_bucket(&nodes[prereq])),
                        nodes[u].action.cpv.as_str(),
                        nodes[prereq].action.cpv.as_str(),
                        u,
                        ei,
                    )
                };
                score(ua, eia).cmp(&score(ub, eib))
            })
            .expect("candidates is non-empty");
    }

    *candidates
        .iter()
        .min_by_key(|&&(u, ei)| {
            let prereq = edges[u][ei].prereq;
            (
                node_priority_bucket(&nodes[u]),
                Reverse(node_priority_bucket(&nodes[prereq])),
                nodes[u].action.cpv.as_str(),
                nodes[prereq].action.cpv.as_str(),
                u,
                ei,
            )
        })
        .expect("candidates is non-empty")
}

/// Priority bucket for deterministic ordering and tie-breaking:
/// hard-blocker uninstalls (0) -> core headers/libc (1) -> merges (2) ->
/// soft-blocker uninstalls (3).
fn node_priority_bucket(node: &ActionNode) -> u8 {
    if node.action.kind == ActionKind::Uninstall {
        if node.hard_uninstall { 0 } else { 3 }
    } else if matches!(
        node.cpn.to_string().as_str(),
        "sys-kernel/linux-headers" | "sys-libs/glibc" | "sys-libs/musl"
    ) {
        1
    } else {
        2
    }
}

/// Tarjan SCC finder returning all strongly connected components with `size >= 2`
/// in deterministic node-index order.
fn tarjan_cyclic_sccs(n: usize, edges: &[Vec<DagEdge>]) -> Vec<Vec<usize>> {
    struct State {
        index: usize,
        indices: Vec<Option<usize>>,
        lowlink: Vec<usize>,
        on_stack: Vec<bool>,
        stack: Vec<usize>,
        sccs: Vec<Vec<usize>>,
    }

    fn strongconnect(v: usize, edges: &[Vec<DagEdge>], st: &mut State) {
        st.indices[v] = Some(st.index);
        st.lowlink[v] = st.index;
        st.index += 1;
        st.stack.push(v);
        st.on_stack[v] = true;

        for e in &edges[v] {
            if !e.active {
                continue;
            }
            let w = e.prereq;
            if st.indices[w].is_none() {
                strongconnect(w, edges, st);
                st.lowlink[v] = st.lowlink[v].min(st.lowlink[w]);
            } else if st.on_stack[w] {
                st.lowlink[v] = st.lowlink[v].min(st.indices[w].unwrap());
            }
        }

        if st.lowlink[v] == st.indices[v].unwrap() {
            let mut comp = Vec::new();
            while let Some(w) = st.stack.pop() {
                st.on_stack[w] = false;
                comp.push(w);
                if w == v {
                    break;
                }
            }
            if comp.len() >= 2 {
                comp.sort_unstable();
                st.sccs.push(comp);
            }
        }
    }

    let mut st = State {
        index: 0,
        indices: vec![None; n],
        lowlink: vec![0; n],
        on_stack: vec![false; n],
        stack: Vec::new(),
        sccs: Vec::new(),
    };
    for v in 0..n {
        if st.indices[v].is_none() {
            strongconnect(v, edges, &mut st);
        }
    }
    st.sccs
}

/// Deterministic Kahn topological sort with priority buckets:
/// hard-blocker uninstalls (0) -> core headers/libc (1) -> merges (2) ->
/// soft-blocker uninstalls (3), tie-broken by CPV and node index.
pub(super) fn topo_sort_deterministic(nodes: &[ActionNode], edges: &[Vec<DagEdge>]) -> Vec<usize> {
    let n = nodes.len();
    let mut indegree = vec![0usize; n];
    let mut dependents: Vec<Vec<usize>> = vec![Vec::new(); n];

    for (u, list) in edges.iter().enumerate() {
        for e in list {
            if e.active {
                indegree[u] += 1;
                dependents[e.prereq].push(u);
            }
        }
    }

    let priority_of = |i: usize| -> (u8, &str, usize) {
        let node = &nodes[i];
        (node_priority_bucket(node), node.action.cpv.as_str(), i)
    };

    let mut ready: BinaryHeap<Reverse<(u8, String, usize)>> = BinaryHeap::new();
    for (i, &deg) in indegree.iter().enumerate() {
        if deg == 0 {
            let (b, cpv, idx) = priority_of(i);
            ready.push(Reverse((b, cpv.to_owned(), idx)));
        }
    }

    let mut order = Vec::with_capacity(n);
    while let Some(Reverse((_, _, v))) = ready.pop() {
        order.push(v);
        for &u in &dependents[v] {
            indegree[u] -= 1;
            if indegree[u] == 0 {
                let (b, cpv, idx) = priority_of(u);
                ready.push(Reverse((b, cpv.to_owned(), idx)));
            }
        }
    }
    order
}

/// Validated, graph-verified single-flag USE toggle candidate.
/// Field order defines exact preference ranking: full SCC breakers (`remaining == 0`)
/// first, then smaller remaining SCC, then non-conflicting incoming USE, then alphabetical.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct UseBreakerCandidate {
    remaining_cyclic_nodes: usize,
    other_use_conflict: bool,
    cpn: String,
    flag: String,
    flip_to_enabled: bool,
}

struct SccView<'a> {
    nodes: &'a [ActionNode],
    edges: &'a [Vec<DagEdge>],
    ordered: Vec<usize>,
    pos: HashMap<usize, usize>,
}

impl<'a> SccView<'a> {
    fn new(nodes: &'a [ActionNode], edges: &'a [Vec<DagEdge>], scc: &[usize]) -> Self {
        let ordered = order_scc_nodes(nodes, edges, scc);
        let pos = ordered.iter().enumerate().map(|(p, &u)| (u, p)).collect();
        Self {
            nodes,
            edges,
            ordered,
            pos,
        }
    }

    fn local_edges_of(&self, u: usize, pred: impl Fn(&DagEdge) -> bool) -> Vec<DagEdge> {
        self.edges[u]
            .iter()
            .filter(|e| e.active && pred(e))
            .filter_map(|e| {
                self.pos.get(&e.prereq).map(|&p| DagEdge {
                    prereq: p,
                    ..e.clone()
                })
            })
            .collect()
    }

    /// Simulates replacing `u`'s in-SCC outgoing edges with `u_edges` and returns
    /// the total node count still in cyclic SCCs (`0` means the SCC is broken).
    fn remaining_cyclic_nodes(&self, u: usize, u_edges: Vec<DagEdge>) -> usize {
        let sim: Vec<Vec<DagEdge>> = self
            .ordered
            .iter()
            .map(|&v| {
                if v == u {
                    u_edges.clone()
                } else {
                    self.local_edges_of(v, |_| true)
                }
            })
            .collect();
        tarjan_cyclic_sccs(self.ordered.len(), &sim)
            .iter()
            .map(Vec::len)
            .sum()
    }
}

fn node_repo(n: &ActionNode) -> Option<&str> {
    (!n.repo.is_empty()).then_some(n.repo.as_str())
}

fn build_cycle_conflict(
    provider: &PortageProvider<'_>,
    nodes: &[ActionNode],
    edges: &[Vec<DagEdge>],
    strict_sccs: &[Vec<usize>],
) -> ConflictReport {
    let scc = &strict_sccs[0];
    let verbose = provider.request.verbose_conflicts;
    let view = SccView::new(nodes, edges, scc);
    let mut lines = Vec::new();
    let mut raw_candidates: BTreeSet<(usize, String, bool)> = BTreeSet::new();
    let mut has_hard_blocker = false;

    for (pos, &u) in view.ordered.iter().enumerate() {
        let next = view.ordered[(pos + 1) % view.ordered.len()];
        let mut active: Vec<&DagEdge> = edges[u]
            .iter()
            .filter(|e| e.active && view.pos.contains_key(&e.prereq))
            .collect();
        active.sort_by_key(|e| {
            (
                e.prereq != next,
                &nodes[e.prereq].action.cpv,
                e.kind.label(),
            )
        });

        for e in active {
            has_hard_blocker |= e.kind == EdgeKind::HardBlocker;
            let (line, breakers) = analyze_and_format_edge(provider, nodes, u, e);
            lines.push(line);
            raw_candidates.extend(breakers.into_iter().map(|(f, en)| (u, f, en)));
        }
    }

    if verbose && strict_sccs.len() > 1 {
        for (idx, extra_scc) in strict_sccs.iter().enumerate().skip(1) {
            let extra_view = SccView::new(nodes, edges, extra_scc);
            let extra_pkgs: Vec<&str> = extra_view
                .ordered
                .iter()
                .map(|&u| nodes[u].action.cpv.as_str())
                .collect();
            lines.push(format!(
                "Additional cycle #{}: {}",
                idx + 1,
                extra_pkgs.join(" <-> ")
            ));
            for &u in &extra_view.ordered {
                let mut active: Vec<&DagEdge> = edges[u]
                    .iter()
                    .filter(|e| e.active && extra_view.pos.contains_key(&e.prereq))
                    .collect();
                active.sort_by_key(|e| (&nodes[e.prereq].action.cpv, e.kind.label()));
                for e in active {
                    let (line, _) = analyze_and_format_edge(provider, nodes, u, e);
                    lines.push(line);
                }
            }
        }
    }

    let mut candidates: Vec<UseBreakerCandidate> = raw_candidates
        .into_iter()
        .filter_map(|(u, flag, en)| evaluate_use_breaker(provider, &view, u, &flag, en))
        .collect();
    candidates.sort();
    if candidates.iter().any(|c| c.remaining_cyclic_nodes == 0) {
        candidates.retain(|c| c.remaining_cyclic_nodes == 0);
    }
    if candidates.iter().any(|c| !c.other_use_conflict) {
        candidates.retain(|c| !c.other_use_conflict);
    }

    let binpkg_cpvs = find_available_binpkgs(provider, &view);
    let pkgs: Vec<&str> = view
        .ordered
        .iter()
        .map(|&u| nodes[u].action.cpv.as_str())
        .collect();
    ConflictReport {
        reason: ConflictReason::Cycle,
        summary: format!(
            "unbreakable build-time circular dependency: {}",
            pkgs.join(" <-> ")
        ),
        explanation: lines.join("\n"),
        hints: build_cycle_hints(&candidates, &binpkg_cpvs, has_hard_blocker, verbose),
        config_fixes: Vec::new(),
        config_changes: Vec::new(),
        has_unfixable_conjunctive: true,
        withheld_license_conflict: false,
        license_alternatives: Vec::new(),
    }
}

/// Orders `scc` nodes from the smallest CPV along active in-SCC edges.
fn order_scc_nodes(nodes: &[ActionNode], edges: &[Vec<DagEdge>], scc: &[usize]) -> Vec<usize> {
    let members: HashSet<usize> = scc.iter().copied().collect();
    let mut by_cpv: Vec<usize> = scc.to_vec();
    by_cpv.sort_by_key(|&u| &nodes[u].action.cpv);

    let mut ordered = Vec::with_capacity(scc.len());
    let mut visited = HashSet::with_capacity(scc.len());
    for &start in &by_cpv {
        if !visited.insert(start) {
            continue;
        }
        let mut stack = vec![start];
        while let Some(u) = stack.pop() {
            ordered.push(u);
            let mut nexts: Vec<usize> = edges[u]
                .iter()
                .filter(|e| e.active && members.contains(&e.prereq) && !visited.contains(&e.prereq))
                .map(|e| e.prereq)
                .collect();
            nexts.sort_by_key(|&v| &nodes[v].action.cpv);
            nexts.dedup();
            for &v in nexts.iter().rev() {
                if visited.insert(v) {
                    stack.push(v);
                }
            }
        }
    }
    ordered
}

fn parse_repo_strict_ast(pkg: &RepoPkg, kind: EdgeKind) -> Option<DepExpr<DepAtom>> {
    match kind {
        EdgeKind::Bdepend => pkg.parse_bdepend().ok(),
        EdgeKind::Depend => pkg.parse_depend().ok(),
        EdgeKind::Idepend => pkg.parse_idepend().ok(),
        EdgeKind::RdependSlotOp => pkg.parse_rdepend().ok(),
        _ => None,
    }
}

/// Analyzes active USE guards for `edge` and returns `(formatted_line, single_flag_breakers)`.
fn analyze_and_format_edge(
    provider: &PortageProvider<'_>,
    nodes: &[ActionNode],
    u: usize,
    edge: &DagEdge,
) -> (String, Vec<(String, bool)>) {
    let from = &nodes[u].action.cpv;
    let to = &nodes[edge.prereq].action.cpv;
    let label = edge.kind.label();
    if edge.kind == EdgeKind::HardBlocker {
        return (format!("  {from} --[{label}]--> {to}"), Vec::new());
    }
    let uncond = || {
        (
            format!("  {from} --[{label} (unconditional)]--> {to}"),
            Vec::new(),
        )
    };

    let (ast, allow_breakers) = match (edge.kind, nodes[u].source.as_ref()) {
        (kind, Some(SolvableEntry::Ebuild { repo_idx, .. })) => (
            parse_repo_strict_ast(&provider.universe().repos.packages[*repo_idx], kind),
            true,
        ),
        (EdgeKind::Idepend, Some(SolvableEntry::Binpkg { binpkg_idx, .. })) => (
            parse_dep_expr(&provider.universe().binpkgs.packages[*binpkg_idx].idepend).ok(),
            false,
        ),
        _ => return uncond(),
    };
    let Some(ast) = ast else {
        return uncond();
    };

    let target = &nodes[edge.prereq];
    let mut occs: Vec<BTreeSet<(String, bool)>> = Vec::new();
    visit_active_atoms(&ast, &nodes[u].eff_use, &mut Vec::new(), &mut |atom, cs| {
        let g = GroundedAtom::from_dep_atom(atom, &nodes[u].eff_use);
        if !g.blocker.is_blocker()
            && g.matches_full(
                &target.cpv,
                &target.slot,
                node_repo(target),
                &target.iuse_effective,
                &target.eff_use,
            )
        {
            occs.push(cs.iter().cloned().collect());
        }
    });
    if occs.is_empty() || occs.iter().any(BTreeSet::is_empty) {
        return uncond();
    }

    let mut common = occs[0].clone();
    for occ in &occs[1..] {
        common.retain(|c| occ.contains(c));
    }
    let (display, breakers) = if !common.is_empty() {
        let disp: Vec<_> = common.iter().cloned().collect();
        // Active `(flag, false)` (`flag?`) -> flip to `false`; `(flag, true)` (`!flag?`) -> `true`.
        let brk = if allow_breakers {
            common.into_iter().collect()
        } else {
            Vec::new()
        };
        (disp, brk)
    } else {
        let union: BTreeSet<_> = occs.into_iter().flatten().collect();
        (union.into_iter().collect(), Vec::new())
    };
    let flags: Vec<String> = display
        .iter()
        .map(|(f, neg)| if *neg { format!("-{f}") } else { f.clone() })
        .collect();
    (
        format!("  {from} --[{label}, USE=\"{}\"]--> {to}", flags.join(" ")),
        breakers,
    )
}

fn visit_active_atoms<F>(
    expr: &DepExpr<DepAtom>,
    active_use: &BTreeSet<String>,
    stack: &mut Vec<(String, bool)>,
    on_atom: &mut F,
) where
    F: FnMut(&DepAtom, &[(String, bool)]),
{
    match expr {
        DepExpr::Item(atom) => on_atom(atom, stack),
        DepExpr::AllOf(items) | DepExpr::AnyOf(items) => {
            for item in items {
                visit_active_atoms(item, active_use, stack, on_atom);
            }
        }
        DepExpr::UseCond {
            flag,
            negated,
            body,
        } if active_use.contains(flag) != *negated => {
            stack.push((flag.clone(), *negated));
            for item in body {
                visit_active_atoms(item, active_use, stack, on_atom);
            }
            stack.pop();
        }
        DepExpr::UseCond { .. } => {}
    }
}

fn has_active_matching_atom(
    expr: &DepExpr<DepAtom>,
    active_use: &BTreeSet<String>,
    target: &ActionNode,
    slot_op_only: bool,
) -> bool {
    let mut found = false;
    visit_active_atoms(expr, active_use, &mut Vec::new(), &mut |atom, _| {
        if !found {
            let g = GroundedAtom::from_dep_atom(atom, active_use);
            let slot_op_ok =
                !slot_op_only || g.slot.as_ref().is_some_and(|s| s.is_slot_operator_equal());
            found = !g.blocker.is_blocker()
                && slot_op_ok
                && g.matches_cpv(&target.cpv)
                && g.matches_slot(&target.slot)
                && g.matches_repo(node_repo(target));
        }
    });
    found
}

fn evaluate_use_breaker(
    provider: &PortageProvider<'_>,
    view: &SccView<'_>,
    u: usize,
    flag: &str,
    flip_to_enabled: bool,
) -> Option<UseBreakerCandidate> {
    let Some(SolvableEntry::Ebuild { repo_idx, .. }) = view.nodes[u].source else {
        return None;
    };
    let pkg = &provider.universe().repos.packages[repo_idx];
    let eff = &provider.cached_repo_meta(repo_idx).eff_use;
    if !eff.iuse.contains(flag)
        || (!flip_to_enabled && (eff.forced.contains(flag) || provider.host_arch() == Some(flag)))
        || (flip_to_enabled && eff.masked.contains(flag))
    {
        return None;
    }

    let node_u = &view.nodes[u];
    let mut flipped = node_u.eff_use.clone();
    if flip_to_enabled {
        flipped.insert(flag.to_owned());
    } else {
        flipped.remove(flag);
    }
    let eval = provider.evaluator();
    if !pkg.required_use.trim().is_empty() {
        let req = pkg.parse_required_use().ok()?;
        eval.check_required_use(&pkg.eapi, &req, &pkg.required_use, &flipped)
            .ok()?;
    }
    let pkg_meta = PkgMeta::from(pkg);
    eval.check_license(&pkg_meta, &flipped).ok()?;
    eval.check_properties(&pkg_meta, &flipped).ok()?;
    eval.check_restrict(&pkg_meta, &flipped).ok()?;

    let mut other_use_conflict = false;
    for (other, other_node) in view.nodes.iter().enumerate() {
        if other == u {
            continue;
        }
        let in_scc = view.pos.contains_key(&other);
        for (class, atom) in &other_node.deps {
            if atom.blocker.is_blocker() || atom.cpn != node_u.cpn {
                continue;
            }
            let matched = atom.matches_full(
                &node_u.cpv,
                &node_u.slot,
                node_repo(node_u),
                &node_u.iuse_effective,
                &node_u.eff_use,
            );
            if matched && !atom.matches_use(&node_u.iuse_effective, &flipped) {
                if in_scc
                    && matches!(
                        class,
                        DepClass::Bdepend | DepClass::Depend | DepClass::Idepend
                    )
                {
                    return None;
                }
                other_use_conflict = true;
            }
        }
    }

    let mut u_edges = view.local_edges_of(u, |e| e.kind == EdgeKind::HardBlocker);
    for kind in [
        EdgeKind::Bdepend,
        EdgeKind::Depend,
        EdgeKind::Idepend,
        EdgeKind::RdependSlotOp,
    ] {
        if let Some(ast) = parse_repo_strict_ast(pkg, kind) {
            let slot_op_only = kind == EdgeKind::RdependSlotOp;
            for (local_t, &global_t) in view.ordered.iter().enumerate() {
                if global_t != u
                    && has_active_matching_atom(&ast, &flipped, &view.nodes[global_t], slot_op_only)
                {
                    u_edges.push(DagEdge {
                        prereq: local_t,
                        kind,
                        vdb_satisfied: false,
                        active: true,
                    });
                }
            }
        } else {
            u_edges.extend(view.local_edges_of(u, |e| e.kind == kind));
        }
    }

    let remaining_cyclic_nodes = view.remaining_cyclic_nodes(u, u_edges);
    (remaining_cyclic_nodes < view.ordered.len()).then(|| UseBreakerCandidate {
        remaining_cyclic_nodes,
        other_use_conflict,
        cpn: node_u.cpn.to_string(),
        flag: flag.to_owned(),
        flip_to_enabled,
    })
}

fn find_available_binpkgs(provider: &PortageProvider<'_>, view: &SccView<'_>) -> Vec<String> {
    let mut available = Vec::new();
    for &u in &view.ordered {
        let node = &view.nodes[u];
        let has_build = node.action.kind == ActionKind::Ebuild
            && view.edges[u].iter().any(|e| {
                e.active
                    && view.pos.contains_key(&e.prereq)
                    && matches!(
                        e.kind,
                        EdgeKind::Bdepend | EdgeKind::Depend | EdgeKind::RdependSlotOp
                    )
            });
        let idxs = if has_build {
            provider.binpkg_indices_for_cpn(&node.cpn)
        } else {
            &[]
        };
        if idxs.is_empty() {
            continue;
        }
        let has_matching = idxs.iter().copied().any(|bi| {
            let bp = &provider.universe().binpkgs.packages[bi];
            let would_activate = (!bp.is_remote && !provider.binpkgs_enabled())
                || (bp.is_remote && !provider.remote_binpkgs_enabled());
            let meta = provider.cached_binpkg_meta(bi);
            would_activate
                && meta.cpv == node.cpv
                && meta.slot.slot == node.slot.slot
                && meta.excluded.is_none()
        });
        if has_matching {
            let non_build = view.local_edges_of(u, |e| {
                !matches!(
                    e.kind,
                    EdgeKind::Bdepend | EdgeKind::Depend | EdgeKind::RdependSlotOp
                )
            });
            if view.remaining_cyclic_nodes(u, non_build) < view.ordered.len() {
                available.push(node.action.cpv.clone());
            }
        }
    }
    available.sort();
    available.dedup();
    available
}

fn build_cycle_hints(
    candidates: &[UseBreakerCandidate],
    binpkg_cpvs: &[String],
    has_hard_blocker: bool,
    verbose: bool,
) -> Vec<String> {
    let mut hints = Vec::new();
    let limit = if verbose {
        candidates.len()
    } else {
        candidates.len().min(MAX_USE_BREAKER_HINTS)
    };
    let top = &candidates[..limit];
    if !top.is_empty() {
        let header = if top[0].remaining_cyclic_nodes == 0 {
            "Temporarily toggle a USE flag on one package to break the build-time cycle:"
        } else {
            "Temporarily toggle USE flags to reduce the build-time cycle (multiple packages may need bootstrapping):"
        };
        let mut lines = vec![header.to_owned()];
        lines.extend(top.iter().map(|c| {
            let v = if c.flip_to_enabled {
                c.flag.clone()
            } else {
                format!("-{}", c.flag)
            };
            format!("  USE=\"{v}\" mortis weave -1 {}", c.cpn)
        }));
        if !verbose && candidates.len() > MAX_USE_BREAKER_HINTS {
            lines.push(format!(
                "  ... and {} more (use --verbose-conflicts to display all)",
                candidates.len() - MAX_USE_BREAKER_HINTS
            ));
        }
        lines.push(
            "Then re-run your original command so the package is rebuilt with its full USE flags."
                .to_owned(),
        );
        hints.push(lines.join("\n"));
    }
    if !binpkg_cpvs.is_empty() {
        let noun = if binpkg_cpvs.len() == 1 {
            "Binary package"
        } else {
            "Binary packages"
        };
        hints.push(format!(
            "{noun} available for {}: retry with -k/-g to break this build-time cycle automatically",
            binpkg_cpvs.join(", ")
        ));
    }
    if hints.is_empty() {
        hints.push(if has_hard_blocker {
            "No single toggleable USE flag breaks this build-time cycle (involves a hard !!blocker). Resolve the blocker manually (unmerge or upgrade the blocked package) or retry with -k/-g binary packages.".to_owned()
        } else {
            "No single toggleable USE flag breaks this build-time cycle. Install a binary package (-k/-g) for one package in the cycle to bootstrap it.".to_owned()
        });
    }
    hints
}
