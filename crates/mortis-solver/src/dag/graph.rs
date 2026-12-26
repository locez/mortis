//! Tarjan SCC detection, tiered cycle breaking, deterministic Kahn topological
//! sort, and strict-cycle diagnostic construction for Stage B.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};

use mortis_plan::{ActionKind, ConflictReason, ConflictReport};

use super::{ActionNode, DagEdge, EdgeKind};

/// Runs tiered cycle relaxation on `edges` until the graph is a DAG, or returns
/// a [`ConflictReport`] with [`ConflictReason::Cycle`] if an unbreakable
/// `BDEPEND ∪ DEPEND ∪ IDEPEND ∪ HardBlocker` cycle remains.
pub(super) fn break_cycles(
    nodes: &[ActionNode],
    edges: &mut [Vec<DagEdge>],
    warnings: &mut Vec<String>,
) -> Result<(), Box<ConflictReport>> {
    let n = nodes.len();
    for tier in 1..=4u8 {
        let sccs = tarjan_cyclic_sccs(n, edges);
        if sccs.is_empty() {
            break;
        }
        for scc in sccs {
            let members: HashSet<usize> = scc.iter().copied().collect();
            let mut broke_rdepend = Vec::new();
            for &u in &scc {
                for e in &mut edges[u] {
                    if !e.active || !members.contains(&e.prereq) {
                        continue;
                    }
                    if e.kind.relax_tier(e.vdb_satisfied) == Some(tier) {
                        e.active = false;
                        if matches!(e.kind, EdgeKind::Rdepend | EdgeKind::RdependSlotOp)
                            && !e.vdb_satisfied
                        {
                            broke_rdepend.push(format!(
                                "{} --[{}]--> {}",
                                nodes[u].action.cpv,
                                e.kind.label(),
                                nodes[e.prereq].action.cpv
                            ));
                        }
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
        }
    }

    let strict_sccs = tarjan_cyclic_sccs(n, edges);
    if !strict_sccs.is_empty() {
        return Err(Box::new(build_cycle_conflict(
            nodes,
            edges,
            &strict_sccs[0],
        )));
    }
    Ok(())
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
        let bucket = if node.action.kind == ActionKind::Uninstall {
            if node.hard_uninstall { 0 } else { 3 }
        } else if matches!(
            node.cpn.to_string().as_str(),
            "sys-kernel/linux-headers" | "sys-libs/glibc" | "sys-libs/musl"
        ) {
            1
        } else {
            2
        };
        (bucket, node.action.cpv.as_str(), i)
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

fn build_cycle_conflict(
    nodes: &[ActionNode],
    edges: &[Vec<DagEdge>],
    scc: &[usize],
) -> ConflictReport {
    let members: HashSet<usize> = scc.iter().copied().collect();
    let mut lines = Vec::new();
    let mut pkgs = Vec::new();
    for &u in scc {
        pkgs.push(nodes[u].action.cpv.clone());
        for e in &edges[u] {
            if e.active && members.contains(&e.prereq) {
                lines.push(format!(
                    "  {} requires {} ({})",
                    nodes[u].action.cpv,
                    nodes[e.prereq].action.cpv,
                    e.kind.label()
                ));
            }
        }
    }
    lines.sort();
    let summary = format!(
        "unbreakable build-time circular dependency: {}",
        pkgs.join(" <-> ")
    );
    let explanation = lines.join("\n");
    ConflictReport {
        reason: ConflictReason::Cycle,
        summary,
        explanation,
        hints: vec![
            "Temporarily disable a bootstrap USE flag (e.g. doc, test, or an optional feature) on one package in the cycle".to_owned(),
            "Or install a binary package (-k/-g) to break the build-time cycle".to_owned(),
        ],
        config_fixes: Vec::new(),
        config_changes: Vec::new(),
        has_unfixable_conjunctive: true,
        withheld_license_conflict: false,
        license_alternatives: Vec::new(),
    }
}
