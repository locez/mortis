//! Target set expansion, slot resolution, and encoding of grounded PMS
//! expressions into `resolvo` requirements, unions, blockers, and `AnyOf` groups.

use std::collections::{BTreeSet, HashMap, HashSet};

use mortis_pms::{Cpn, Cpv, DepAtom, SlotDep};
use resolvo::{ConditionalRequirement, DenseIndex, NameId, Requirement, SolvableId, VersionSetId};

use super::{CandidateMeta, PortageProvider};
use crate::intern::{BranchItem, InternArena, NameKey, SolvableEntry, VersionSetKey};
use crate::model::{DepClass, GroundedAtom, GroundedExpr};

impl PortageProvider<'_> {
    pub(super) fn expand_set(
        &mut self,
        name: &str,
        visited: &mut HashSet<String>,
        out: &mut Vec<(DepAtom, bool)>,
    ) -> Result<(), String> {
        if !visited.insert(name.to_owned()) {
            return Ok(());
        }
        let has_world_preserved = self
            .data
            .config
            .sets
            .world_sets
            .iter()
            .any(|s| s == "preserved-rebuild");
        let sets = &self.data.config.sets;
        match name {
            "world" => {
                for raw in sets.world_atoms() {
                    if let Ok(atom) = raw.parse::<DepAtom>() {
                        out.push((atom, false));
                    }
                }
                if has_world_preserved {
                    self.expand_set("preserved-rebuild", visited, out)?;
                }
            }
            "system" => {
                for raw in &sets.system {
                    if let Ok(atom) = raw.parse::<DepAtom>() {
                        out.push((atom, false));
                    }
                }
            }
            "profile" => {
                for raw in &sets.profile {
                    if let Ok(atom) = raw.parse::<DepAtom>() {
                        out.push((atom, false));
                    }
                }
            }
            "selected" => {
                for raw in &sets.selected {
                    if let Ok(atom) = raw.parse::<DepAtom>() {
                        out.push((atom, false));
                    }
                }
                if has_world_preserved {
                    self.expand_set("preserved-rebuild", visited, out)?;
                }
            }
            "installed" => {
                for pkg in &self.data.vdb.packages {
                    let s = format!("{}:{}", pkg.cpn, pkg.slot.slot);
                    if let Ok(atom) = s.parse::<DepAtom>() {
                        out.push((atom, false));
                    }
                }
            }
            "preserved-rebuild" => {
                if let Some(err) = &sets.preserved_rebuild_error {
                    self.state.borrow_mut().warnings.push(err.clone());
                }
                for entry in &sets.preserved_rebuild {
                    if let Ok(cpv) = entry.cpv.parse::<Cpv>() {
                        let slot = self
                            .data
                            .vdb
                            .find(&cpv)
                            .map(|v| v.slot.slot.clone())
                            .unwrap_or_else(|| "0".to_owned());
                        self.preserved_slots.insert((cpv.cpn(), slot.clone()));
                        let s = format!("{}:{slot}", cpv.cpn());
                        if let Ok(atom) = s.parse::<DepAtom>() {
                            out.push((atom, false));
                        }
                    }
                }
            }
            other => {
                if let Some(entries) = sets.custom.get(other).cloned() {
                    for raw in entries {
                        let t = raw.trim();
                        if let Some(sub) = t.strip_prefix('@') {
                            self.expand_set(sub, visited, out)?;
                        } else if let Ok(atom) = t.parse::<DepAtom>() {
                            out.push((atom, false));
                        }
                    }
                } else {
                    return Err(format!("unknown package set '@{other}'"));
                }
            }
        }
        Ok(())
    }

    pub(crate) fn parse_target_atom(&self, raw: &str) -> Result<DepAtom, String> {
        if let Ok(atom) = raw.parse::<DepAtom>() {
            return Ok(atom);
        }
        if !raw.contains('/') {
            let mut matches: BTreeSet<Cpn> = BTreeSet::new();
            for cpn in self.state.borrow().known_slots.keys() {
                if cpn.package == raw {
                    matches.insert(cpn.clone());
                }
            }
            match matches.len() {
                1 => {
                    let cpn = matches.into_iter().next().unwrap();
                    return cpn
                        .to_string()
                        .parse::<DepAtom>()
                        .map_err(|e| format!("invalid target '{raw}': {e}"));
                }
                0 => return Err(format!("no package matching target '{raw}'")),
                _ => {
                    let list: Vec<String> = matches.into_iter().map(|c| c.to_string()).collect();
                    return Err(format!(
                        "ambiguous target '{raw}': matches {}",
                        list.join(", ")
                    ));
                }
            }
        }
        Err(format!("invalid package atom '{raw}'"))
    }

    pub(super) fn is_provided(&self, atom: &DepAtom) -> bool {
        self.provided_cpvs.iter().any(|cpv| atom.matches_cpv(cpv))
    }

    pub(crate) fn is_grounded_provided(&self, atom: &GroundedAtom) -> bool {
        self.provided_cpvs.iter().any(|cpv| atom.matches_cpv(cpv))
    }

    /// Returns slots for `atom` filtered to slots with at least one candidate
    /// matching `atom`'s version/slot/repo (falling back to all matching slots
    /// if none exist), preventing versioned unslotted targets like
    /// `=sys-devel/gcc-14.2` from marking unrelated installed slots.
    pub(super) fn matching_slots_for_atom(&self, atom: &DepAtom) -> Vec<String> {
        let all = self.matching_slots_for_cpn(&atom.cpn, atom.slot.as_ref());
        if atom.slot.as_ref().and_then(SlotDep::slot).is_some()
            || (atom.op.is_none() && atom.repo.is_none())
        {
            return all;
        }
        let filtered: Vec<String> = all
            .iter()
            .filter(|s| {
                self.data.repos.get(&atom.cpn).any(|p| {
                    p.slot.slot == **s && atom.matches_pkg(&p.cpv, Some(&p.slot), Some(&p.repo))
                }) || self.data.binpkgs.get(&atom.cpn).any(|p| {
                    p.slot.slot == **s
                        && atom.matches_pkg(
                            &p.cpv,
                            Some(&p.slot),
                            (!p.repo.is_empty()).then_some(p.repo.as_str()),
                        )
                }) || self.data.vdb.get(&atom.cpn).any(|p| {
                    p.slot.slot == **s
                        && atom.matches_pkg(
                            &p.cpv,
                            Some(&p.slot),
                            (!p.repo.is_empty()).then_some(p.repo.as_str()),
                        )
                })
            })
            .cloned()
            .collect();
        if filtered.is_empty() { all } else { filtered }
    }

    pub(super) fn record_missed_uncached(&self, cpn: &Cpn) {
        if self.data.repos.has_uncached(cpn) {
            self.state
                .borrow_mut()
                .missed_uncached_cpns
                .insert(cpn.clone());
        }
    }

    pub(super) fn take_missed_uncached(&self) -> BTreeSet<Cpn> {
        std::mem::take(&mut self.state.borrow_mut().missed_uncached_cpns)
    }

    pub(super) fn matching_slots_for_cpn(
        &self,
        cpn: &Cpn,
        slot_dep: Option<&SlotDep>,
    ) -> Vec<String> {
        self.record_missed_uncached(cpn);
        if let Some(exact_slot) = slot_dep.and_then(SlotDep::slot) {
            return vec![exact_slot.to_owned()];
        }
        if let Some(cached) = self.state.borrow().ranked_slots_cache.get(cpn) {
            return cached.clone();
        }
        let slots = self
            .state
            .borrow()
            .known_slots
            .get(cpn)
            .cloned()
            .unwrap_or_default();
        if slots.is_empty() {
            return vec!["0".to_owned()];
        }
        let mut ranked: Vec<(bool, Option<mortis_pms::Version>, String)> = slots
            .into_iter()
            .map(|s| {
                let has_vdb = self.data.vdb.get(cpn).any(|v| v.slot.slot == s);
                let max_ver = self
                    .data
                    .repos
                    .get(cpn)
                    .filter(|p| p.slot.slot == s)
                    .map(|p| p.cpv.version.clone())
                    .chain(
                        self.data
                            .binpkgs
                            .get(cpn)
                            .filter(|p| p.slot.slot == s)
                            .map(|p| p.cpv.version.clone()),
                    )
                    .chain(
                        self.data
                            .vdb
                            .get(cpn)
                            .filter(|p| p.slot.slot == s)
                            .map(|p| p.cpv.version.clone()),
                    )
                    .max();
                (has_vdb, max_ver, s)
            })
            .collect();
        let prefer_installed_slot = !self.request.update && !self.request.empty_tree;
        ranked.sort_by(|a, b| {
            let inst_ord = if prefer_installed_slot {
                b.0.cmp(&a.0)
            } else {
                std::cmp::Ordering::Equal
            };
            inst_ord
                .then_with(|| b.1.cmp(&a.1))
                .then_with(|| b.2.cmp(&a.2))
        });
        let ordered: Vec<String> = ranked.into_iter().map(|(_, _, s)| s).collect();
        self.state
            .borrow_mut()
            .ranked_slots_cache
            .insert(cpn.clone(), ordered.clone());
        ordered
    }

    pub(super) fn encode_positive_atom(&self, atom: &GroundedAtom) -> Requirement {
        let slots = self.matching_slots_for_cpn(&atom.cpn, atom.slot.as_ref());
        let mut st = self.state.borrow_mut();
        if slots.len() == 1 {
            let name = st
                .arena
                .intern_pkg_slot(atom.cpn.clone(), slots.into_iter().next().unwrap());
            let vs = st.arena.intern_vs(VersionSetKey::Atom {
                name,
                atom: atom.clone(),
            });
            Requirement::Single(vs)
        } else {
            let sets: Vec<VersionSetId> = slots
                .into_iter()
                .map(|s| {
                    let name = st.arena.intern_pkg_slot(atom.cpn.clone(), s);
                    st.arena.intern_vs(VersionSetKey::Atom {
                        name,
                        atom: atom.clone(),
                    })
                })
                .collect();
            Requirement::Union(st.arena.intern_union(sets))
        }
    }

    pub(super) fn encode_blocker_atom(
        &self,
        atom: &GroundedAtom,
        owner_sid: SolvableId,
        owner_meta: Option<&CandidateMeta>,
    ) -> Vec<VersionSetId> {
        let slots = self.matching_slots_for_cpn(&atom.cpn, atom.slot.as_ref());
        let mut st = self.state.borrow_mut();
        let mut out = Vec::with_capacity(slots.len());
        for s in slots {
            let name = st.arena.intern_pkg_slot(atom.cpn.clone(), s.clone());
            // Invariant 4: self-block exemption (`!<cat/A-2` never blocks `A-2`).
            let exempt_self = owner_meta.and_then(|om| {
                let same_slot = om.cpv.cpn() == atom.cpn && om.slot.slot == s;
                let matches_self = same_slot
                    && atom.matches_full(
                        &om.cpv,
                        &om.slot,
                        (!om.repo.is_empty()).then_some(om.repo.as_str()),
                        &om.eff_use.iuse_effective,
                        &om.eff_use.enabled,
                    );
                matches_self.then_some(owner_sid)
            });
            let vs = st.arena.intern_vs(VersionSetKey::Blocker {
                name,
                atom: atom.clone(),
                exempt_self,
            });
            out.push(vs);
        }
        out
    }

    pub(super) fn encode_grounded_exprs(
        &self,
        exprs: &[GroundedExpr],
        owner_sid: SolvableId,
        owner_meta: Option<&CandidateMeta>,
        reqs: &mut Vec<ConditionalRequirement>,
        constrains: &mut Vec<VersionSetId>,
        mut typed_out: Option<(DepClass, &mut Vec<(DepClass, BranchItem)>)>,
    ) {
        for expr in exprs {
            match expr {
                GroundedExpr::Atom(atom) => {
                    if let Some((class, ref mut out)) = typed_out {
                        out.push((class, BranchItem::Atom(atom.clone())));
                    }
                    if atom.blocker.is_blocker() {
                        constrains.extend(self.encode_blocker_atom(atom, owner_sid, owner_meta));
                    } else if !self.is_grounded_provided(atom) {
                        reqs.push(ConditionalRequirement::from(
                            self.encode_positive_atom(atom),
                        ));
                    }
                }
                GroundedExpr::AllOf(inner) => {
                    let reborrowed = typed_out.as_mut().map(|(c, v)| (*c, &mut **v));
                    self.encode_grounded_exprs(
                        inner, owner_sid, owner_meta, reqs, constrains, reborrowed,
                    );
                }
                GroundedExpr::AnyOf(branches) => {
                    if let Some(group_name) = self.intern_any_of_group(branches) {
                        if let Some((class, ref mut out)) = typed_out {
                            let NameKey::AnyOfGroup(gid) =
                                self.state.borrow().arena.names[group_name.to_index()]
                            else {
                                unreachable!();
                            };
                            out.push((class, BranchItem::AnyOf(gid)));
                        }
                        let vs = self
                            .state
                            .borrow_mut()
                            .arena
                            .intern_vs(VersionSetKey::AnyOfAll { name: group_name });
                        reqs.push(ConditionalRequirement::from(vs));
                    }
                }
            }
        }
    }

    fn intern_any_of_group(&self, branches: &[GroundedExpr]) -> Option<NameId> {
        let mut built: Vec<(Vec<BranchItem>, String)> = Vec::new();
        for branch in branches {
            let mut items = Vec::new();
            let mut labels = Vec::new();
            self.collect_branch_items(branch, &mut items, &mut labels);
            if items.is_empty() {
                return None;
            }
            let label = if labels.len() == 1 {
                labels.pop().unwrap()
            } else {
                format!("( {} )", labels.join(" & "))
            };
            built.push((items, label));
        }
        if built.is_empty() {
            return None;
        }
        let (_, name) = self.state.borrow_mut().arena.alloc_any_of(built);
        Some(name)
    }

    fn collect_branch_items(
        &self,
        expr: &GroundedExpr,
        items: &mut Vec<BranchItem>,
        labels: &mut Vec<String>,
    ) {
        match expr {
            GroundedExpr::Atom(atom) => {
                if !atom.blocker.is_blocker() && self.is_grounded_provided(atom) {
                    return;
                }
                labels.push(atom.to_string());
                items.push(BranchItem::Atom(atom.clone()));
            }
            GroundedExpr::AllOf(inner) => {
                for e in inner {
                    self.collect_branch_items(e, items, labels);
                }
            }
            GroundedExpr::AnyOf(sub) => {
                if let Some(sub_name) = self.intern_any_of_group(sub) {
                    let (gid, lbl) = {
                        let st = self.state.borrow();
                        let NameKey::AnyOfGroup(g) = st.arena.names[sub_name.to_index()] else {
                            unreachable!();
                        };
                        (g, st.arena.any_of_groups[g as usize].label.clone())
                    };
                    labels.push(lbl);
                    items.push(BranchItem::AnyOf(gid));
                }
            }
        }
    }

    /// Quick satisfiability check for optional `--with-bdeps-auto` deps on
    /// already-installed VDB packages (avoids false UNSAT on retired build deps).
    pub(super) fn is_expr_satisfiable_hint(&self, expr: &GroundedExpr) -> bool {
        match expr {
            GroundedExpr::Atom(atom) => {
                if atom.blocker.is_blocker() || self.is_grounded_provided(atom) {
                    return true;
                }
                let vdb_ok = self.data.vdb.by_cpn.get(&atom.cpn).is_some_and(|idxs| {
                    idxs.iter().any(|&vi| {
                        let m = self.cached_vdb_meta(vi);
                        atom.matches_full(
                            &m.cpv,
                            &m.slot,
                            (!m.repo.is_empty()).then_some(m.repo.as_str()),
                            &m.eff_use.iuse_effective,
                            &m.eff_use.enabled,
                        )
                    })
                });
                vdb_ok
                    || self.data.repos.by_cpn.get(&atom.cpn).is_some_and(|idxs| {
                        idxs.iter().any(|&ri| {
                            let m = self.cached_repo_meta(ri);
                            m.excluded.is_none()
                                && atom.matches_full(
                                    &m.cpv,
                                    &m.slot,
                                    Some(&m.repo),
                                    &m.eff_use.iuse_effective,
                                    &m.eff_use.enabled,
                                )
                        })
                    })
            }
            GroundedExpr::AllOf(v) => v.iter().all(|e| self.is_expr_satisfiable_hint(e)),
            GroundedExpr::AnyOf(v) => v.iter().any(|e| self.is_expr_satisfiable_hint(e)),
        }
    }
}

pub(super) fn expand_chosen_branch_item(
    arena: &InternArena,
    chosen: &HashMap<u32, SolvableId>,
    class: DepClass,
    item: &BranchItem,
    out: &mut Vec<(DepClass, GroundedAtom)>,
) {
    match item {
        BranchItem::Atom(a) => out.push((class, (**a).clone())),
        BranchItem::AnyOf(gid) => {
            if let Some(&branch_sid) = chosen.get(gid)
                && let SolvableEntry::AnyOfBranch { items, .. } =
                    &arena.solvables[branch_sid.to_index()]
            {
                for sub in items {
                    expand_chosen_branch_item(arena, chosen, class, sub, out);
                }
            }
        }
    }
}

pub(super) fn collect_bound_atoms_in_exprs(
    exprs: &[GroundedExpr],
    f: &mut impl FnMut(&GroundedAtom),
) {
    for expr in exprs {
        match expr {
            GroundedExpr::Atom(a) => f(a),
            GroundedExpr::AllOf(v) | GroundedExpr::AnyOf(v) => collect_bound_atoms_in_exprs(v, f),
        }
    }
}
