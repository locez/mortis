//! Tarjan SCC detection, tiered cycle breaking (`DAG-01`, `DAG-02`, `DAG-05`),
//! and deterministic Kahn topological sort for Stage B.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};

use mortis_plan::ConflictReport;

use super::cycle_diag::build_cycle_conflict;
use super::toolchain::ToolchainNodes;
use super::{ActionNode, DagEdge, EdgeKind};
use crate::provider::PortageProvider;

/// Selects a single best prerequisite node for a multi-slot unslotted dep
/// (`D-04`), omitting slots that form a cycle (`v ->* u`) or are redundant
/// when another matching slot already satisfies the atom with no back-path.
pub(super) fn select_disjunctive_prereq(
    nodes: &[ActionNode],
    edges: &[Vec<DagEdge>],
    toolchain: &ToolchainNodes,
    u: usize,
    candidates: &[(usize, bool)],
) -> (usize, bool) {
    let has_path = |start: usize, goal: usize, strict_only: bool| -> bool {
        let mut stack = vec![start];
        let mut visited = vec![false; nodes.len()];
        visited[start] = true;
        while let Some(cur) = stack.pop() {
            let shield = toolchain.is_portage_rdep_shielded(cur);
            for e in &edges[cur] {
                if !e.active {
                    continue;
                }
                if strict_only
                    && e.kind
                        .relax_tier(e.vdb_satisfied, nodes[cur].action.kind, shield)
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

/// Runs tiered cycle relaxation (`DAG-01`, `DAG-02`, `DAG-05`) on `edges`
/// until the graph is a DAG, or returns a [`ConflictReport`] with
/// [`mortis_plan::ConflictReason::Cycle`] if an unbreakable cycle remains.
///
/// D-15: relaxes a single minimum-impact edge per SCC and re-runs Tarjan SCC
/// before dropping additional edges in the same tier so sibling ordering edges
/// inside multi-node cycles are preserved.
pub(super) fn break_cycles(
    provider: &PortageProvider<'_>,
    nodes: &[ActionNode],
    edges: &mut [Vec<DagEdge>],
    toolchain: &ToolchainNodes,
    warnings: &mut Vec<String>,
) -> Result<(), Box<ConflictReport>> {
    let n = nodes.len();
    let mut broke_rdepend = Vec::new();
    for tier in 1..=7u8 {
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
                    let shield = toolchain.is_portage_rdep_shielded(u);
                    for (ei, e) in edges[u].iter().enumerate() {
                        if e.active
                            && members.contains(&e.prereq)
                            && e.kind
                                .relax_tier(e.vdb_satisfied, nodes[u].action.kind, shield)
                                == Some(tier)
                        {
                            candidates.push((u, ei));
                        }
                    }
                }
                if candidates.is_empty() {
                    continue;
                }
                let (u, ei) = pick_min_impact_edge(nodes, edges, toolchain, &scc, &candidates);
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
            toolchain,
            &strict_sccs,
        )));
    }
    Ok(())
}

/// Picks the single minimum-impact in-SCC edge to deactivate in the current
/// relaxation tier: prefers cuts leaving the fewest remaining cyclic nodes in
/// the SCC, then relaxing edges out of higher-priority nodes (`os-headers` ->
/// `libc` -> ordinary merges, `DAG-05`), then deterministic CPV order.
fn pick_min_impact_edge(
    nodes: &[ActionNode],
    edges: &[Vec<DagEdge>],
    toolchain: &ToolchainNodes,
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
                        toolchain.base_priority_bucket(&nodes[u], u),
                        Reverse(toolchain.base_priority_bucket(&nodes[prereq], prereq)),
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
                toolchain.base_priority_bucket(&nodes[u], u),
                Reverse(toolchain.base_priority_bucket(&nodes[prereq], prereq)),
                nodes[u].action.cpv.as_str(),
                nodes[prereq].action.cpv.as_str(),
                u,
                ei,
            )
        })
        .expect("candidates is non-empty")
}

/// Tarjan SCC finder returning all strongly connected components with `size >= 2`
/// in deterministic node-index order (`DAG-02`).
pub(super) fn tarjan_cyclic_sccs(n: usize, edges: &[Vec<DagEdge>]) -> Vec<Vec<usize>> {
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

/// Deterministic Kahn topological sort with priority buckets (`DAG-02`, `DAG-05`):
/// hard-blocker uninstalls (0) -> `virtual/os-headers` + prereqs (1) ->
/// `virtual/libc` + prereqs (2) -> ordinary merges (3) -> soft-blocker
/// uninstalls (4), tie-broken by CPV and node index.
pub(super) fn topo_sort_deterministic(
    nodes: &[ActionNode],
    edges: &[Vec<DagEdge>],
    toolchain: &ToolchainNodes,
) -> Vec<usize> {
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

    let buckets = toolchain.topo_priority_buckets(nodes, edges);
    let priority_of = |i: usize| -> (u8, &str, usize) {
        let node = &nodes[i];
        (buckets[i], node.action.cpv.as_str(), i)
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
