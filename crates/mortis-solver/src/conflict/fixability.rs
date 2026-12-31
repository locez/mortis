//! Structured AND/OR fixability analysis over `resolvo::ConflictGraph` plus
//! conjunctive sibling probing (guarding against Mixed UNSAT partial writes
//! when CDCL stops on a fixable core before reaching a conjunctive `Missing`,
//! `Blocker`, withheld `License`, or contradictory `USE` requirement).

use std::collections::{BTreeSet, HashMap, HashSet};

use mortis_plan::{ConfigChange, EffectiveAutounmaskPolicy};
use mortis_pms::{PackagePattern, parse_dep_expr};
use resolvo::conflict::{ConflictCause, ConflictEdge, ConflictGraph, ConflictNode};
use resolvo::{ConditionalRequirement, Interner, Requirement, SolvableId};

use super::checks::detect_conjunctive_slot_conflict;
use super::gaps::{
    FixPlan, FixResult, PlannedFix, and_results, inspect_atom_candidates, inspect_atom_unresolved,
    inspect_solvable_gaps, or_results,
};
use crate::intern::{BranchItem, NameKey, SolvableEntry, VersionSetKey};
use crate::model::{GroundedAtom, GroundedExpr, GroundedUseDep, ground_dep_expr};
use crate::provider::PortageProvider;
use crate::updates::rewrite_dep_expr;

/// Cap on unconditional root requirements for 1-hop visible-target dependency
/// probing (keeps large `@world` solves fast).
const MAX_ROOT_ONE_HOP_PROBE: usize = 64;

/// Summary returned by [`evaluate_fixability`] for final
/// [`mortis_plan::ConflictReport`] assembly.
#[derive(Debug)]
pub(super) struct FixabilitySummary {
    pub(super) plan: FixPlan,
    pub(super) has_unfixable_conjunctive: bool,
    pub(super) withheld_license_conflict: bool,
    pub(super) probed_missing_hints: Vec<String>,
    pub(super) saw_probed_missing: bool,
    pub(super) probed_slot_hint: Option<String>,
}

/// Evaluates the full AND/OR fixability of `graph` rooted at `graph.root_node`,
/// supplemented by conjunctive sibling checks on `root_reqs` and non-excluded
/// `Ebuild`/`Binpkg` solvables.
pub(super) fn evaluate_fixability(
    graph: &ConflictGraph<SolvableId>,
    provider: &PortageProvider<'_>,
    root_reqs: &[ConditionalRequirement],
) -> FixabilitySummary {
    // Re-index nodes to dense `usize` IDs so we never rely on private `petgraph` re-exports.
    let mut node_to_id = HashMap::new();
    let mut nodes: Vec<ConflictNode<SolvableId>> = Vec::new();
    for idx in graph.graph.node_indices() {
        let id = nodes.len();
        node_to_id.insert(idx, id);
        nodes.push(graph.graph[idx]);
    }
    let root_id = node_to_id[&graph.root_node];
    let mut out_edges: Vec<Vec<(usize, ConflictEdge<SolvableId>)>> = vec![Vec::new(); nodes.len()];
    for edge in graph.graph.edge_indices() {
        if let Some((src, dst)) = graph.graph.edge_endpoints(edge) {
            out_edges[node_to_id[&src]].push((node_to_id[&dst], graph.graph[edge]));
        }
    }

    let policy = provider.request.effective_autounmask_policy();
    let mut eval = GraphEval {
        nodes: &nodes,
        out_edges: &out_edges,
        provider,
        policy,
        visiting: HashSet::new(),
        memo: HashMap::new(),
        active_use_atoms: Vec::new(),
        probed_missing_hints: BTreeSet::new(),
        saw_probed_missing: false,
    };

    let (graph_res, _) = eval.eval_node(root_id, &[]);

    // Probe unconditional root requirements not yet represented in `graph`
    // because CDCL stopped on an earlier UNSAT core.
    let visited_root_reqs: HashSet<Requirement> = out_edges[root_id]
        .iter()
        .filter_map(|(_, e)| match e {
            ConflictEdge::Requires(creq) => Some(creq.requirement),
            ConflictEdge::Conflict(_) => None,
        })
        .collect();

    let mut top_results = vec![graph_res];
    let probe_one_hop = root_reqs.len() <= MAX_ROOT_ONE_HOP_PROBE;
    for creq in root_reqs {
        if creq.condition.is_some() || visited_root_reqs.contains(&creq.requirement) {
            continue;
        }
        let res = eval.probe_requirement(creq.requirement, probe_one_hop);
        top_results.push(res);
    }

    let combined = and_results(top_results);
    let (mut plan, mut has_unfixable_conjunctive, withheld_license_conflict) = match combined {
        FixResult::Fixable(plan) => (plan, false, false),
        FixResult::Unfixable {
            has_conjunctive_unfixable,
            withheld_license,
            diag_plan,
        } => (diag_plan, has_conjunctive_unfixable, withheld_license),
    };

    // Detect guaranteed same-slot conflicts across sibling conjunctive atoms.
    let probed_slot_hint = detect_conjunctive_slot_conflict(provider, &plan.conj_positive_atoms);
    if probed_slot_hint.is_some() {
        has_unfixable_conjunctive = true;
    }

    // Detect contradictions between proposed `ConfigChange::Use` flips and
    // currently-satisfied sibling conjunctive USE requirements.
    inject_sibling_use_contradictions(provider, &eval.active_use_atoms, &mut plan);

    FixabilitySummary {
        plan,
        has_unfixable_conjunctive,
        withheld_license_conflict,
        probed_missing_hints: eval.probed_missing_hints.into_iter().collect(),
        saw_probed_missing: eval.saw_probed_missing,
        probed_slot_hint,
    }
}

struct GraphEval<'a> {
    nodes: &'a [ConflictNode<SolvableId>],
    out_edges: &'a [Vec<(usize, ConflictEdge<SolvableId>)>],
    provider: &'a PortageProvider<'a>,
    policy: EffectiveAutounmaskPolicy,
    visiting: HashSet<usize>,
    memo: HashMap<usize, FixResult>,
    active_use_atoms: Vec<GroundedAtom>,
    probed_missing_hints: BTreeSet<String>,
    saw_probed_missing: bool,
}

impl GraphEval<'_> {
    fn eval_node(
        &mut self,
        node: usize,
        incoming_use_deps: &[GroundedUseDep],
    ) -> (FixResult, bool) {
        if incoming_use_deps.is_empty()
            && let Some(cached) = self.memo.get(&node)
        {
            return (cached.clone(), false);
        }
        if !self.visiting.insert(node) {
            // Cyclic back-edge: do not poison; the active frame owns any conflict.
            return (FixResult::Fixable(FixPlan::default()), true);
        }

        let mut hit_cycle = false;
        let res = match self.nodes[node] {
            ConflictNode::Excluded(_) | ConflictNode::UnresolvedDependency => {
                FixResult::unfixable_conj()
            }
            ConflictNode::Root | ConflictNode::Solvable(_) => {
                let edges = &self.out_edges[node];

                // 1. Check direct conflict edges on `node`.
                let mut excluded_tag = None;
                let mut saw_excluded = false;
                let mut hard_conflict = false;
                for &(dst, edge) in edges {
                    if let ConflictEdge::Conflict(cause) = edge {
                        match cause {
                            ConflictCause::Excluded => {
                                saw_excluded = true;
                                if let ConflictNode::Excluded(string_id) = self.nodes[dst] {
                                    excluded_tag = self.provider.exclusion_tag(string_id);
                                }
                            }
                            ConflictCause::ForbidMultipleInstances
                            | ConflictCause::Constrains(_)
                            | ConflictCause::Locked(_) => {
                                hard_conflict = true;
                            }
                        }
                    }
                }

                if hard_conflict {
                    FixResult::unfixable_conj()
                } else if saw_excluded {
                    if let ConflictNode::Solvable(sid) = self.nodes[node] {
                        inspect_solvable_gaps(
                            self.provider,
                            sid,
                            incoming_use_deps,
                            None,
                            None,
                            excluded_tag.as_ref(),
                            self.policy,
                        )
                    } else {
                        FixResult::unfixable_conj()
                    }
                } else {
                    // 2. Group outgoing `Requires` edges by `ConditionalRequirement`.
                    let mut req_groups: Vec<(ConditionalRequirement, Vec<usize>)> = Vec::new();
                    for &(dst, edge) in edges {
                        if let ConflictEdge::Requires(creq) = edge {
                            if let Some((_, dsts)) = req_groups.iter_mut().find(|(r, _)| *r == creq)
                            {
                                dsts.push(dst);
                            } else {
                                req_groups.push((creq, vec![dst]));
                            }
                        }
                    }

                    let mut conj_results = Vec::new();
                    let mut visited_atoms: HashSet<GroundedAtom> = HashSet::new();
                    let mut visited_anyof: HashSet<u32> = HashSet::new();

                    for (creq, dsts) in req_groups {
                        record_visited_req(
                            self.provider,
                            creq.requirement,
                            &mut visited_atoms,
                            &mut visited_anyof,
                        );
                        if dsts
                            .iter()
                            .any(|&d| matches!(self.nodes[d], ConflictNode::UnresolvedDependency))
                        {
                            let mut r = self.eval_unresolved_requirement(creq.requirement);
                            if let Some(atom) = extract_req_atom(self.provider, creq.requirement) {
                                attach_conj_atom(&mut r, atom);
                            }
                            conj_results.push(r);
                            continue;
                        }

                        let req_use_deps = extract_req_use_deps(self.provider, creq.requirement);
                        let is_anyof = dsts.iter().any(|&d| {
                            matches!(
                                self.nodes[d],
                                ConflictNode::Solvable(sid)
                                    if matches!(
                                        self.provider.solvable_entry(sid),
                                        SolvableEntry::AnyOfBranch { .. }
                                    )
                            )
                        });

                        let mut branch_results = Vec::with_capacity(dsts.len());
                        for (pos, dst) in dsts.into_iter().enumerate() {
                            let order_idx = match self.nodes[dst] {
                                ConflictNode::Solvable(sid) => {
                                    match self.provider.solvable_entry(sid) {
                                        SolvableEntry::AnyOfBranch { branch_idx, .. } => branch_idx,
                                        _ => pos,
                                    }
                                }
                                _ => pos,
                            };
                            let (br, cyc) = self.eval_node(dst, &req_use_deps);
                            hit_cycle |= cyc;
                            branch_results.push((order_idx, br));
                        }
                        let mut req_res = or_results(branch_results, !is_anyof);
                        if let Some(atom) = extract_req_atom(self.provider, creq.requirement) {
                            attach_conj_atom(&mut req_res, atom);
                        }
                        conj_results.push(req_res);
                    }

                    // 3. For non-excluded `Ebuild` / `Binpkg` solvables, probe unvisited
                    //    direct conjunctive dependencies (and any deferred REQUIRED_USE
                    //    violation on the solvable itself) so Mixed UNSAT is caught even
                    //    when CDCL stopped on an earlier fixable dependency.
                    if let ConflictNode::Solvable(sid) = self.nodes[node] {
                        if self
                            .provider
                            .solvable_meta(sid)
                            .is_some_and(|m| m.required_use_failure.is_some())
                        {
                            conj_results.push(inspect_solvable_gaps(
                                self.provider,
                                sid,
                                incoming_use_deps,
                                None,
                                None,
                                None,
                                self.policy,
                            ));
                        }
                        self.probe_solvable_sibling_deps(
                            sid,
                            &visited_atoms,
                            &visited_anyof,
                            &mut conj_results,
                        );
                    }

                    and_results(conj_results)
                }
            }
        };

        self.visiting.remove(&node);
        if incoming_use_deps.is_empty() && !hit_cycle {
            self.memo.insert(node, res.clone());
        }
        (res, hit_cycle)
    }

    fn eval_unresolved_requirement(&self, req: Requirement) -> FixResult {
        let vs_ids: Vec<_> = match req {
            Requirement::Single(vs) => vec![vs],
            Requirement::Union(u) => self.provider.version_sets_in_union(u).collect(),
        };
        let mut slot_results = Vec::with_capacity(vs_ids.len());
        for (idx, vs_id) in vs_ids.into_iter().enumerate() {
            let res = match self.provider.version_set_key(vs_id) {
                Some(VersionSetKey::Atom { name, atom }) => {
                    inspect_atom_unresolved(self.provider, name, &atom, self.policy)
                }
                _ => FixResult::unfixable_conj(),
            };
            slot_results.push((idx, res));
        }
        or_results(slot_results, false)
    }

    fn probe_solvable_sibling_deps(
        &mut self,
        sid: SolvableId,
        visited_atoms: &HashSet<GroundedAtom>,
        visited_anyof: &HashSet<u32>,
        out: &mut Vec<FixResult>,
    ) {
        match self.provider.solvable_entry(sid) {
            SolvableEntry::Ebuild { .. } | SolvableEntry::Binpkg { .. } => {
                if let Some(typed) = self.provider.solvable_typed_deps(sid) {
                    let items: Vec<BranchItem> = typed.into_iter().map(|(_, it)| it).collect();
                    self.probe_branch_items(&items, visited_atoms, visited_anyof, out);
                }
            }
            SolvableEntry::AnyOfBranch { items, .. } => {
                self.probe_branch_items(&items, visited_atoms, visited_anyof, out);
            }
            SolvableEntry::Vdb { .. } => {}
        }
    }

    fn probe_branch_items(
        &mut self,
        items: &[BranchItem],
        visited_atoms: &HashSet<GroundedAtom>,
        visited_anyof: &HashSet<u32>,
        out: &mut Vec<FixResult>,
    ) {
        for item in items {
            match item {
                BranchItem::Atom(atom) if !visited_atoms.contains(atom.as_ref()) => {
                    let r = self.probe_atom(atom.as_ref());
                    out.push(r);
                }
                BranchItem::AnyOf(gid) if !visited_anyof.contains(gid) => {
                    let r = self.probe_any_of_group(*gid);
                    out.push(r);
                }
                BranchItem::Atom(_) | BranchItem::AnyOf(_) => {}
            }
        }
    }

    fn probe_requirement(&mut self, req: Requirement, probe_one_hop: bool) -> FixResult {
        let vs_ids: Vec<_> = match req {
            Requirement::Single(vs) => vec![vs],
            Requirement::Union(u) => self.provider.version_sets_in_union(u).collect(),
        };
        let mut slot_results = Vec::with_capacity(vs_ids.len());
        for (idx, vs_id) in vs_ids.into_iter().enumerate() {
            let res = match self.provider.version_set_key(vs_id) {
                Some(VersionSetKey::Atom { atom, .. }) => {
                    let r = self.probe_atom(&atom);
                    if probe_one_hop && matches!(&r, FixResult::Fixable(p) if p.is_empty()) {
                        if let Some(one_hop) = self.probe_unique_visible_target_deps(&atom) {
                            and_results([r, one_hop])
                        } else {
                            r
                        }
                    } else {
                        r
                    }
                }
                Some(VersionSetKey::AnyOfAll { name }) => match self.provider.name_key(name) {
                    NameKey::AnyOfGroup(gid) => {
                        if let Some(atom) = self.provider.multislot_group_atom(gid) {
                            let r = self.probe_atom(&atom);
                            if probe_one_hop && matches!(&r, FixResult::Fixable(p) if p.is_empty())
                            {
                                if let Some(one_hop) = self.probe_unique_visible_target_deps(&atom)
                                {
                                    and_results([r, one_hop])
                                } else {
                                    r
                                }
                            } else {
                                r
                            }
                        } else {
                            self.probe_any_of_group(gid)
                        }
                    }
                    NameKey::PkgSlot { .. } => FixResult::unfixable_conj(),
                },
                Some(VersionSetKey::ProtectedSlot { .. }) => FixResult::unfixable_conj(),
                _ => FixResult::Fixable(FixPlan::default()),
            };
            slot_results.push((idx, res));
        }
        or_results(slot_results, false)
    }

    fn probe_atom(&mut self, atom: &GroundedAtom) -> FixResult {
        let res =
            inspect_atom_candidates(self.provider, atom, self.policy, &mut self.active_use_atoms);
        if matches!(
            res,
            FixResult::Unfixable {
                has_conjunctive_unfixable: true,
                ..
            }
        ) && !atom.blocker.is_blocker()
        {
            self.saw_probed_missing = true;
            self.probed_missing_hints.insert(format!(
                "No candidate satisfies {atom}; check repository sync, masks, or package name"
            ));
        }
        res
    }

    fn probe_any_of_group(&mut self, gid: u32) -> FixResult {
        if let Some(atom) = self.provider.multislot_group_atom(gid) {
            return self.probe_atom(&atom);
        }
        let branches = self.provider.any_of_group_branches(gid);
        let mut branch_results = Vec::with_capacity(branches.len());
        for bsid in branches {
            let SolvableEntry::AnyOfBranch {
                branch_idx, items, ..
            } = self.provider.solvable_entry(bsid)
            else {
                continue;
            };
            let mut item_results = Vec::with_capacity(items.len());
            for item in items {
                let r = match item {
                    BranchItem::Atom(a) => self.probe_atom(a.as_ref()),
                    BranchItem::AnyOf(sub_gid) => self.probe_any_of_group(sub_gid),
                };
                item_results.push(r);
            }
            branch_results.push((branch_idx, and_results(item_results)));
        }
        or_results(branch_results, false)
    }

    /// If `atom` has NO matching VDB package and EXACTLY ONE visible non-VDB
    /// ebuild matching it, probes that ebuild's direct conjunctive dependencies.
    fn probe_unique_visible_target_deps(&mut self, atom: &GroundedAtom) -> Option<FixResult> {
        if atom.blocker.is_blocker() || self.provider.request.binpkg.usepkgonly {
            return None;
        }
        let data = self.provider.universe();
        if self.provider.has_matching_vdb(atom, true) {
            return None;
        }
        let mut visible_repo: Vec<_> = self
            .provider
            .visible_repo_candidates(&atom.cpn, None)
            .filter(|(_, m)| m.matches_atom(atom))
            .collect();
        if visible_repo.len() != 1 {
            return None;
        }
        let (ri, meta) = visible_repo.pop().unwrap();
        let pkg = &data.repos.packages[ri];
        let mut results = Vec::new();
        for raw in [
            pkg.bdepend.as_str(),
            pkg.depend.as_str(),
            pkg.idepend.as_str(),
            pkg.rdepend.as_str(),
            pkg.pdepend.as_str(),
        ] {
            if raw.trim().is_empty() {
                continue;
            }
            if let Ok(mut expr) = parse_dep_expr(raw) {
                rewrite_dep_expr(self.provider.updates().for_repo(Some(&pkg.repo)), &mut expr);
                let grounded = ground_dep_expr(&expr, &meta.eff_use.enabled);
                for g in &grounded {
                    results.push(self.probe_grounded_expr(g));
                }
            }
        }
        Some(and_results(results))
    }

    fn probe_grounded_expr(&mut self, expr: &GroundedExpr) -> FixResult {
        match expr {
            GroundedExpr::Atom(atom) => self.probe_atom(atom.as_ref()),
            GroundedExpr::AllOf(items) => {
                let mut res = Vec::with_capacity(items.len());
                for item in items {
                    res.push(self.probe_grounded_expr(item));
                }
                and_results(res)
            }
            GroundedExpr::AnyOf(branches) => {
                let mut res = Vec::with_capacity(branches.len());
                for (idx, branch) in branches.iter().enumerate() {
                    res.push((idx, self.probe_grounded_expr(branch)));
                }
                or_results(res, false)
            }
        }
    }
}

fn record_visited_req(
    provider: &PortageProvider<'_>,
    req: Requirement,
    atoms: &mut HashSet<GroundedAtom>,
    anyofs: &mut HashSet<u32>,
) {
    let vs_ids: Vec<_> = match req {
        Requirement::Single(vs) => vec![vs],
        Requirement::Union(u) => provider.version_sets_in_union(u).collect(),
    };
    for vs_id in vs_ids {
        match provider.version_set_key(vs_id) {
            Some(VersionSetKey::Atom { atom, .. }) => {
                atoms.insert(atom);
            }
            Some(VersionSetKey::AnyOfAll { name }) => {
                if let NameKey::AnyOfGroup(gid) = provider.name_key(name) {
                    anyofs.insert(gid);
                    if let Some(atom) = provider.multislot_group_atom(gid) {
                        atoms.insert(atom);
                    }
                }
            }
            _ => {}
        }
    }
}

fn extract_req_atom(provider: &PortageProvider<'_>, req: Requirement) -> Option<GroundedAtom> {
    let vs_id = match req {
        Requirement::Single(vs) => vs,
        Requirement::Union(u) => provider.version_sets_in_union(u).next()?,
    };
    match provider.version_set_key(vs_id) {
        Some(VersionSetKey::Atom { atom, .. }) => Some(atom),
        Some(VersionSetKey::AnyOfAll { name }) => match provider.name_key(name) {
            NameKey::AnyOfGroup(gid) => provider.multislot_group_atom(gid),
            NameKey::PkgSlot { .. } => None,
        },
        _ => None,
    }
}

fn attach_conj_atom(res: &mut FixResult, atom: GroundedAtom) {
    match res {
        FixResult::Fixable(p) => p.conj_positive_atoms.push(atom),
        FixResult::Unfixable { diag_plan, .. } => diag_plan.conj_positive_atoms.push(atom),
    }
}

fn extract_req_use_deps(provider: &PortageProvider<'_>, req: Requirement) -> Vec<GroundedUseDep> {
    let vs_id = match req {
        Requirement::Single(vs) => vs,
        Requirement::Union(u) => {
            let Some(first) = provider.version_sets_in_union(u).next() else {
                return Vec::new();
            };
            first
        }
    };
    match provider.version_set_key(vs_id) {
        Some(VersionSetKey::Atom { atom, .. }) => atom.use_deps,
        // `MultiSlotAtom` / `AnyOf` branches emit their own `VersionSetKey::Atom`
        // child edge carrying the exact `use_deps` for each target slot.
        _ => Vec::new(),
    }
}

/// Checks currently-satisfied conjunctive sibling atoms with USE deps against
/// proposed `ConfigChange::Use` flips: if applying the proposed flips breaks
/// every matching candidate for a sibling atom, injects the conflicting USE
/// requirement so `normalize_config_changes` reports a crisp `UseContradiction`.
pub(super) fn inject_sibling_use_contradictions(
    provider: &PortageProvider<'_>,
    active_use_atoms: &[GroundedAtom],
    plan: &mut FixPlan,
) {
    if active_use_atoms.is_empty() {
        return;
    }
    let proposed_uses: Vec<(String, PackagePattern, Vec<String>)> = plan
        .fixes
        .iter()
        .filter_map(|f| match &f.change {
            ConfigChange::Use { atom, flags, .. } => {
                let pat = atom.parse::<PackagePattern>().ok()?;
                Some((atom.clone(), pat, flags.clone()))
            }
            _ => None,
        })
        .collect();
    if proposed_uses.is_empty() {
        return;
    }

    let mut injected = Vec::new();
    for atom in active_use_atoms {
        let mut any_matching_before = false;
        let mut any_matching_after = false;
        let mut affected_atom: Option<String> = None;

        for (_, m) in provider.visible_repo_candidates(&atom.cpn, None) {
            if !m.matches_atom(atom) {
                continue;
            }
            any_matching_before = true;
            let mut post_enabled = m.eff_use.enabled.clone();
            for (pat_str, pat, flags) in &proposed_uses {
                if pat.matches_pkg(&m.cpv, Some(&m.slot), Some(&m.repo)) {
                    affected_atom.get_or_insert_with(|| pat_str.clone());
                    for flag in flags {
                        if let Some(neg) = flag.strip_prefix('-') {
                            post_enabled.remove(neg);
                        } else {
                            post_enabled.insert(flag.strip_prefix('+').unwrap_or(flag).to_owned());
                        }
                    }
                }
            }
            if atom.matches_use(&m.eff_use.iuse_effective, &post_enabled) {
                any_matching_after = true;
                break;
            }
        }

        if any_matching_before
            && !any_matching_after
            && let Some(conflict_atom) = affected_atom
        {
            let flags: Vec<String> = atom
                .use_deps
                .iter()
                .filter_map(|u| match u.required {
                    Some(true) => Some(u.flag.clone()),
                    Some(false) => Some(format!("-{}", u.flag)),
                    None => None,
                })
                .collect();
            if !flags.is_empty() {
                injected.push(PlannedFix {
                    change: ConfigChange::Use {
                        atom: conflict_atom,
                        flags,
                        reason: Some(format!("required by {atom}")),
                    },
                    target_cpv: None,
                    is_wildcard_keyword: false,
                    summary_subject: None,
                });
            }
        }
    }
    plan.fixes.extend(injected);
}
