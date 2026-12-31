//! Strict-cycle diagnostic construction (`DAG-03`): orders cyclic SCC nodes,
//! annotates active USE guards, graph-verifies single-flag `USE="..." mortis
//! weave -1` breaker hints, and discovers available `-k`/`-g` binary packages
//! that break the build-time cycle.

use std::collections::{BTreeSet, HashMap, HashSet};

use mortis_plan::{ActionKind, ConflictReason, ConflictReport};
use mortis_pms::{DepAtom, DepExpr, parse_dep_expr};
use mortis_store::cache::RepoPkg;
use mortis_store::packages::BinpkgEntry;
use mortis_store::use_eval::PkgMeta;

use super::graph::tarjan_cyclic_sccs;
use super::toolchain::ToolchainNodes;
use super::{ActionNode, DagEdge, EdgeKind};
use crate::intern::SolvableEntry;
use crate::model::{DepClass, GroundedAtom};
use crate::provider::PortageProvider;
use crate::updates::rewrite_dep_expr;

/// Maximum copy-pasteable `USE="..." mortis weave -1 ...` suggestions emitted
/// for a single unbreakable build-time cycle.
const MAX_USE_BREAKER_HINTS: usize = 3;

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
    toolchain: &'a ToolchainNodes,
    ordered: Vec<usize>,
    pos: HashMap<usize, usize>,
}

impl<'a> SccView<'a> {
    fn new(
        nodes: &'a [ActionNode],
        edges: &'a [Vec<DagEdge>],
        toolchain: &'a ToolchainNodes,
        scc: &[usize],
    ) -> Self {
        let ordered = order_scc_nodes(nodes, edges, scc);
        let pos = ordered.iter().enumerate().map(|(p, &u)| (u, p)).collect();
        Self {
            nodes,
            edges,
            toolchain,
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

/// Builds a [`ConflictReport`] (`ConflictReason::Cycle`) with graph-verified
/// USE-toggle and binpkg bootstrap hints (`DAG-03`).
pub(super) fn build_cycle_conflict(
    provider: &PortageProvider<'_>,
    nodes: &[ActionNode],
    edges: &[Vec<DagEdge>],
    toolchain: &ToolchainNodes,
    strict_sccs: &[Vec<usize>],
) -> ConflictReport {
    let scc = &strict_sccs[0];
    let verbose = provider.request.graph.verbose_conflicts;
    let view = SccView::new(nodes, edges, toolchain, scc);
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
            let extra_view = SccView::new(nodes, edges, toolchain, extra_scc);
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

fn parse_repo_strict_ast(
    provider: &PortageProvider<'_>,
    pkg: &RepoPkg,
    kind: EdgeKind,
) -> Option<DepExpr<DepAtom>> {
    let mut expr = match kind {
        EdgeKind::Bdepend => pkg.parse_bdepend().ok(),
        EdgeKind::Depend => pkg.parse_depend().ok(),
        EdgeKind::Idepend => pkg.parse_idepend().ok(),
        EdgeKind::Rdepend | EdgeKind::RdependSlotOp => pkg.parse_rdepend().ok(),
        _ => None,
    }?;
    rewrite_dep_expr(provider.updates().for_repo(Some(&pkg.repo)), &mut expr);
    Some(expr)
}

fn parse_binpkg_strict_ast(
    provider: &PortageProvider<'_>,
    pkg: &BinpkgEntry,
    kind: EdgeKind,
) -> Option<DepExpr<DepAtom>> {
    let raw = match kind {
        EdgeKind::Idepend => pkg.idepend.as_str(),
        EdgeKind::Rdepend | EdgeKind::RdependSlotOp => pkg.rdepend.as_str(),
        _ => return None,
    };
    let mut expr = parse_dep_expr(raw).ok()?;
    let pkg_repo = (!pkg.repo.is_empty()).then_some(pkg.repo.as_str());
    rewrite_dep_expr(provider.updates().for_repo(pkg_repo), &mut expr);
    Some(expr)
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
            parse_repo_strict_ast(
                provider,
                &provider.universe().repos.packages[*repo_idx],
                kind,
            ),
            true,
        ),
        (kind, Some(SolvableEntry::Binpkg { binpkg_idx, .. })) => (
            parse_binpkg_strict_ast(
                provider,
                &provider.universe().binpkgs.packages[*binpkg_idx],
                kind,
            ),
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
    let mut strict_kinds = vec![
        EdgeKind::Bdepend,
        EdgeKind::Depend,
        EdgeKind::Idepend,
        EdgeKind::RdependSlotOp,
    ];
    if view.toolchain.is_portage_rdep_shielded(u) {
        strict_kinds.push(EdgeKind::Rdepend);
    }
    for kind in strict_kinds {
        if let Some(ast) = parse_repo_strict_ast(provider, pkg, kind) {
            let slot_op_only = kind == EdgeKind::RdependSlotOp;
            for (local_t, &global_t) in view.ordered.iter().enumerate() {
                // Do not re-activate an edge that was already relaxed during
                // `break_cycles` (e.g. a VDB-satisfied `sys-apps/portage`
                // `RDEPEND` relaxed at tier 7).
                let already_relaxed = view.edges[u].iter().any(|e| {
                    e.prereq == global_t && e.kind == kind && e.vdb_satisfied && !e.active
                });
                if global_t != u
                    && !already_relaxed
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
        // A binary package relaxes `BDEPEND`/`DEPEND` and (for non-shielded
        // packages) `RdependSlotOp`; running-root `sys-apps/portage`
        // `RdependSlotOp` stays shielded even as a binpkg (`DAG-05`).
        let binpkg_drops_edge = |kind: EdgeKind| {
            matches!(kind, EdgeKind::Bdepend | EdgeKind::Depend)
                || (kind == EdgeKind::RdependSlotOp && !view.toolchain.is_portage_rdep_shielded(u))
        };
        let has_build = node.action.kind == ActionKind::Ebuild
            && view.edges[u]
                .iter()
                .any(|e| e.active && view.pos.contains_key(&e.prereq) && binpkg_drops_edge(e.kind));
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
            let non_build = view.local_edges_of(u, |e| !binpkg_drops_edge(e.kind));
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
