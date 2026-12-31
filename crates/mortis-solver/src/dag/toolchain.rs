//! Stage B bootstrap toolchain ordering (`virtual/os-headers` -> `virtual/libc`),
//! post-topological implicit `libc` build-time edges, and running-root
//! `sys-apps/portage` `RDEPEND` cycle shielding (`DAG-05`).
//!
//! Matches Portage `_emerge.depgraph.depgraph._expand_virt_from_graph`,
//! `_implicit_libc_deps`, and `_serialize_tasks` (`OS_HEADERS_PACKAGE_ATOM`,
//! `LIBC_PACKAGE_ATOM`, `PORTAGE_PACKAGE_ATOM`).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use mortis_plan::{ActionKind, DepEdgeKind};
use mortis_pms::{Cpn, parse_dep_expr};
use resolvo::SolvableId;

use super::{ActionNode, DagEdge, EdgeKind, dep_edge_rank};
use crate::intern::SolvableEntry;
use crate::model::{DepClass, GroundedAtom, GroundedExpr, ground_dep_expr_for_eapi};
use crate::provider::{CandidateMeta, PortageProvider};
use crate::updates::rewrite_dep_expr;

const OS_HEADERS_VIRTUAL: &str = "virtual/os-headers";
const LIBC_VIRTUAL: &str = "virtual/libc";
const PORTAGE_CAT: &str = "sys-apps";
const PORTAGE_PKG: &str = "portage";

/// Conventional Gentoo fallback CPNs used ONLY when neither the active solved
/// graph nor installed VDB contains `virtual/os-headers` / `virtual/libc`
/// (e.g. minimal fixtures or bare-root bootstraps omitting virtual packages).
const FALLBACK_OS_HEADERS_CPNS: &[&str] = &["sys-kernel/linux-headers"];
const FALLBACK_LIBC_CPNS: &[&str] = &["sys-libs/glibc", "sys-libs/musl"];

/// Dynamically resolved Stage B toolchain & Portage-shield node sets (`DAG-05`).
#[derive(Debug, Default)]
pub(super) struct ToolchainNodes {
    /// Merge node indices providing `virtual/os-headers` (priority bucket 1).
    pub(super) os_headers: HashSet<usize>,
    /// Merge node indices providing `virtual/libc` (priority bucket 2).
    pub(super) libc: HashSet<usize>,
    /// Merge node indices for `sys-apps/portage` on the running root
    /// (`!provider.is_cross_root()`), whose `RDEPEND`/`RdependSlotOp` edges
    /// are shielded from cycle relaxation (`DAG-05`).
    pub(super) portage_rdep_shield: HashSet<usize>,
    /// Whether post-topological implicit `libc` build-time edges are active
    /// (running root only, matching Portage `_implicit_libc_deps`).
    pub(super) implicit_libc_enabled: bool,
}

impl ToolchainNodes {
    /// Dynamically resolves `virtual/os-headers`, `virtual/libc`, and
    /// running-root `sys-apps/portage` merge nodes from the active solved graph
    /// plus installed VDB fallback (`DAG-05`).
    pub(super) fn resolve(
        provider: &PortageProvider<'_>,
        solved_by_slot: &HashMap<(Cpn, String), (SolvableId, SolvableEntry, &CandidateMeta)>,
        nodes: &[ActionNode],
        merge_count: usize,
    ) -> Self {
        let running_root = !provider.is_cross_root();
        let os_headers = resolve_virtual_provider_nodes(
            provider,
            solved_by_slot,
            nodes,
            merge_count,
            OS_HEADERS_VIRTUAL,
            FALLBACK_OS_HEADERS_CPNS,
        );
        let libc = resolve_virtual_provider_nodes(
            provider,
            solved_by_slot,
            nodes,
            merge_count,
            LIBC_VIRTUAL,
            FALLBACK_LIBC_CPNS,
        );

        let mut portage_rdep_shield = HashSet::new();
        if running_root {
            for (idx, node) in nodes[..merge_count].iter().enumerate() {
                if node.cpn.category == PORTAGE_CAT && node.cpn.package == PORTAGE_PKG {
                    portage_rdep_shield.insert(idx);
                }
            }
        }

        let implicit_libc_enabled = running_root && !libc.is_empty();
        Self {
            os_headers,
            libc,
            portage_rdep_shield,
            implicit_libc_enabled,
        }
    }

    /// Returns `true` if `node_idx` is a running-root `sys-apps/portage` merge
    /// whose `RDEPEND` edges must be shielded during cycle breaking (`DAG-05`).
    pub(super) fn is_portage_rdep_shielded(&self, node_idx: usize) -> bool {
        self.portage_rdep_shield.contains(&node_idx)
    }

    /// Base priority bucket for cycle-breaking tie-breaks (`pick_min_impact_edge`):
    /// hard-blocker uninstall (0) -> `virtual/os-headers` provider merge (1) ->
    /// `virtual/libc` provider merge (2) -> ordinary merge (3) ->
    /// soft-blocker uninstall (4).
    pub(super) fn base_priority_bucket(&self, node: &ActionNode, idx: usize) -> u8 {
        if node.action.kind == ActionKind::Uninstall {
            if node.hard_uninstall { 0 } else { 4 }
        } else if self.os_headers.contains(&idx) {
            1
        } else if self.libc.contains(&idx) {
            2
        } else {
            3
        }
    }

    /// Computes topological-sort priority buckets over the cycle-free active
    /// DAG, promoting merge prerequisites of `virtual/os-headers` (bucket 1)
    /// and `virtual/libc` (bucket 2) ahead of ordinary merges (bucket 3) so
    /// `os-headers` and `libc` merge ASAP without ordinary builds cutting ahead
    /// of their prerequisites (`DAG-05`, Portage `_serialize_tasks` ASAP pass).
    pub(super) fn topo_priority_buckets(
        &self,
        nodes: &[ActionNode],
        edges: &[Vec<DagEdge>],
    ) -> Vec<u8> {
        let mut buckets: Vec<u8> = nodes
            .iter()
            .enumerate()
            .map(|(i, n)| self.base_priority_bucket(n, i))
            .collect();

        promote_prereqs(&self.os_headers, 1, nodes, edges, &mut buckets);
        promote_prereqs(&self.libc, 2, nodes, edges, &mut buckets);
        buckets
    }

    /// When both `virtual/os-headers` provider merge `H` and `virtual/libc`
    /// provider merge `L` are in the acyclic wave, adds an explicit
    /// `EdgeKind::Depend` ordering edge `L -> H` (`H` before `L`) strictly iff
    /// `!has_active_path(edges, H, L)` so it can never introduce a cycle
    /// (`DAG-05`, Gentoo bug #328317).
    pub(super) fn inject_os_headers_before_libc_edges(
        &self,
        edges: &mut [Vec<DagEdge>],
        edge_seen: &mut HashSet<(usize, usize, u8)>,
    ) {
        if self.os_headers.is_empty() || self.libc.is_empty() {
            return;
        }
        let mut sorted_libc: Vec<usize> = self.libc.iter().copied().collect();
        let mut sorted_headers: Vec<usize> = self.os_headers.iter().copied().collect();
        sorted_libc.sort_unstable();
        sorted_headers.sort_unstable();

        for &l in &sorted_libc {
            for &h in &sorted_headers {
                if h == l || has_active_path(edges, h, l) {
                    continue;
                }
                if let Some(existing) = edges[l]
                    .iter_mut()
                    .find(|e| e.prereq == h && e.kind == EdgeKind::Depend)
                {
                    existing.active = true;
                    existing.vdb_satisfied = false;
                } else if edge_seen.insert((l, h, EdgeKind::Depend as u8)) {
                    edges[l].push(DagEdge {
                        prereq: h,
                        kind: EdgeKind::Depend,
                        vdb_satisfied: false,
                        active: true,
                    });
                }
            }
        }
    }

    /// Post-topological-sort implicit `libc` build-time edges (`DAG-05`,
    /// Portage `_implicit_libc_deps`): for every `virtual/libc` provider merge
    /// `L` appearing earlier in `order` (`old_to_new[L] < new_idx`) than a
    /// subsequent source build (`ActionKind::Ebuild`) `P`, injects
    /// `PlannedDep { target_index: L, kind: DepEdgeKind::Depend, satisfied_by_vdb: false }`
    /// so parallel builds never start compiling `P` before `L` merges, while
    /// `L`'s own prerequisites appearing before `L` never form a cycle.
    pub(super) fn inject_implicit_libc_deps(
        &self,
        old_idx: usize,
        node_kind: ActionKind,
        earlier_libc_new_idxs: &[usize],
        dep_map: &mut BTreeMap<(usize, u8), (DepEdgeKind, bool)>,
    ) {
        if !self.implicit_libc_enabled
            || node_kind != ActionKind::Ebuild
            || self.libc.contains(&old_idx)
        {
            return;
        }
        let rank = dep_edge_rank(DepEdgeKind::Depend);
        for &target_index in earlier_libc_new_idxs {
            dep_map
                .entry((target_index, rank))
                .and_modify(|(_, sat)| *sat = false)
                .or_insert((DepEdgeKind::Depend, false));
        }
    }
}

/// Returns `true` if there is a directed path of active edges `start ->* goal`.
pub(super) fn has_active_path(edges: &[Vec<DagEdge>], start: usize, goal: usize) -> bool {
    let mut stack = vec![start];
    let mut visited = vec![false; edges.len()];
    visited[start] = true;
    while let Some(cur) = stack.pop() {
        for e in &edges[cur] {
            if !e.active {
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
}

fn promote_prereqs(
    roots: &HashSet<usize>,
    bucket: u8,
    nodes: &[ActionNode],
    edges: &[Vec<DagEdge>],
    buckets: &mut [u8],
) {
    if roots.is_empty() {
        return;
    }
    let mut stack: Vec<usize> = roots.iter().copied().collect();
    let mut visited = vec![false; nodes.len()];
    for &r in &stack {
        visited[r] = true;
    }
    while let Some(cur) = stack.pop() {
        for e in &edges[cur] {
            if !e.active || visited[e.prereq] {
                continue;
            }
            visited[e.prereq] = true;
            if nodes[e.prereq].action.kind != ActionKind::Uninstall && buckets[e.prereq] > bucket {
                buckets[e.prereq] = bucket;
            }
            stack.push(e.prereq);
        }
    }
}

/// Dynamically resolves merge nodes in `nodes[..merge_count]` that satisfy a
/// virtual package (`virtual/os-headers` or `virtual/libc`) using:
/// 1. Active solved merge nodes of that virtual (`node.deps`, already
///    USE-evaluated, `profiles/updates`-rewritten, and `AnyOf`-resolved),
/// 2. Kept installed VDB entries in `solved_by_slot` for that virtual,
/// 3. Installed canonical VDB fallback (`provider.vdb_indices_for_cpn`).
///
/// Falls back to `fallback_cpns` ONLY when the virtual exists in neither the
/// active solved graph nor installed VDB.
fn resolve_virtual_provider_nodes(
    provider: &PortageProvider<'_>,
    solved_by_slot: &HashMap<(Cpn, String), (SolvableId, SolvableEntry, &CandidateMeta)>,
    nodes: &[ActionNode],
    merge_count: usize,
    virt_cpn_str: &str,
    fallback_cpns: &[&str],
) -> HashSet<usize> {
    let Ok(root_virt) = virt_cpn_str.parse::<Cpn>() else {
        return HashSet::new();
    };
    let data = provider.universe();

    let mut queue = VecDeque::new();
    let mut visited_virts = HashSet::new();
    queue.push_back(root_virt.clone());
    visited_virts.insert(root_virt);

    let mut provider_atoms: Vec<GroundedAtom> = Vec::new();
    let mut found_any_virt = false;

    while let Some(cur_virt) = queue.pop_front() {
        let mut found_cur = false;

        // 1. Active merge nodes for `cur_virt` (authoritative resolved RDEPEND).
        for node in &nodes[..merge_count] {
            if node.cpn != cur_virt {
                continue;
            }
            found_cur = true;
            found_any_virt = true;
            for (dep_class, atom) in &node.deps {
                if *dep_class != DepClass::Rdepend || atom.blocker.is_blocker() {
                    continue;
                }
                push_provider_or_enqueue(atom, &mut visited_virts, &mut queue, &mut provider_atoms);
            }
        }

        // 2. Kept installed VDB entries for `cur_virt` in `solved_by_slot`.
        for ((cpn, _), (_, entry, meta)) in solved_by_slot {
            if *cpn != cur_virt || !meta.is_vdb {
                continue;
            }
            if let SolvableEntry::Vdb { vdb_idx, .. } = *entry {
                found_cur = true;
                found_any_virt = true;
                collect_vdb_virtual_rdepend(
                    data,
                    vdb_idx,
                    &mut visited_virts,
                    &mut queue,
                    &mut provider_atoms,
                );
            }
        }

        // 3. Fallback to installed canonical VDB entries for `cur_virt` when
        //    the virtual itself was not pulled into the active solve targets.
        if !found_cur {
            let mut seen_slots = HashSet::new();
            for &vi in provider.vdb_indices_for_cpn(&cur_virt) {
                let (_, eff_slot) = data.effective_vdb_cpv_slot(vi);
                if !seen_slots.insert(eff_slot.slot.clone()) {
                    continue;
                }
                let canon_vi = provider
                    .canonical_vdb_idx_for_slot(&cur_virt, &eff_slot.slot)
                    .unwrap_or(vi);
                found_any_virt = true;
                collect_vdb_virtual_rdepend(
                    data,
                    canon_vi,
                    &mut visited_virts,
                    &mut queue,
                    &mut provider_atoms,
                );
            }
        }
    }

    let mut matched = HashSet::new();
    if found_any_virt {
        for (idx, node) in nodes[..merge_count].iter().enumerate() {
            let repo = (!node.repo.is_empty()).then_some(node.repo.as_str());
            if provider_atoms.iter().any(|atom| {
                atom.matches_full(
                    &node.cpv,
                    &node.slot,
                    repo,
                    &node.iuse_effective,
                    &node.eff_use,
                )
            }) {
                matched.insert(idx);
            }
        }
    } else {
        for (idx, node) in nodes[..merge_count].iter().enumerate() {
            let cp = node.cpn.to_string();
            if fallback_cpns.contains(&cp.as_str()) {
                matched.insert(idx);
            }
        }
    }
    matched
}

fn push_provider_or_enqueue(
    atom: &GroundedAtom,
    visited_virts: &mut HashSet<Cpn>,
    queue: &mut VecDeque<Cpn>,
    out: &mut Vec<GroundedAtom>,
) {
    if atom.cpn.category == "virtual" {
        if visited_virts.insert(atom.cpn.clone()) {
            queue.push_back(atom.cpn.clone());
        }
    } else {
        out.push(atom.clone());
    }
}

fn collect_vdb_virtual_rdepend(
    data: &crate::universe::PortageUniverse<'_>,
    vdb_idx: usize,
    visited_virts: &mut HashSet<Cpn>,
    queue: &mut VecDeque<Cpn>,
    out: &mut Vec<GroundedAtom>,
) {
    let pkg = &data.vdb.packages[vdb_idx];
    let pkg_repo = (!pkg.repo.is_empty()).then_some(pkg.repo.as_str());
    let raw_rdepend = data.vdb_effective_dep(vdb_idx, DepClass::Rdepend);
    let Ok(mut expr) = parse_dep_expr(raw_rdepend.as_ref()) else {
        return;
    };
    rewrite_dep_expr(data.updates.for_repo(pkg_repo), &mut expr);
    let eff_use = data.effective_vdb_use(vdb_idx);
    let eff_eapi = data.vdb_effective_eapi(vdb_idx);
    let grounded = ground_dep_expr_for_eapi(&expr, &eff_use.enabled, eff_eapi.as_ref());
    collect_grounded_atoms(&grounded, visited_virts, queue, out);
}

fn collect_grounded_atoms(
    exprs: &[GroundedExpr],
    visited_virts: &mut HashSet<Cpn>,
    queue: &mut VecDeque<Cpn>,
    out: &mut Vec<GroundedAtom>,
) {
    for expr in exprs {
        match expr {
            GroundedExpr::Atom(a) if !a.blocker.is_blocker() => {
                push_provider_or_enqueue(a, visited_virts, queue, out);
            }
            GroundedExpr::AllOf(items) | GroundedExpr::AnyOf(items) => {
                collect_grounded_atoms(items, visited_virts, queue, out);
            }
            GroundedExpr::Atom(_) => {}
        }
    }
}
