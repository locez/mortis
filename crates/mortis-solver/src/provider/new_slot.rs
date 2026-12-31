//! Portage `--rebuild-if-new-slot=y` (`TRG-09`, `depgraph._slot_operator_update_probe`,
//! `depgraph._slot_operator_trigger_reinstalls`) probe: checks whether an installed
//! `:=` consumer can migrate onto a newly available higher-version main slot without
//! conflicting with in-scope reverse dependencies pinning the older slot.

use std::collections::HashSet;
use std::rc::Rc;

use mortis_pms::{Cpn, SlotDep, Version, parse_dep_expr};

use super::subslot::BoundSubslotDep;
use super::{CandidateMeta, PortageProvider};
use crate::model::{DepClass, GroundedExpr, ground_dep_expr, ground_dep_expr_for_eapi};
use crate::policy::routing::{DepRouteCtx, SolvableKind, parse_eapi_num, route_dep_class};
use crate::updates::rewrite_dep_expr;

enum ReplacementParent {
    Ebuild(usize, Rc<CandidateMeta>),
    Binpkg(usize, Rc<CandidateMeta>),
}

impl ReplacementParent {
    fn meta(&self) -> &Rc<CandidateMeta> {
        match self {
            Self::Ebuild(_, m) | Self::Binpkg(_, m) => m,
        }
    }
}

impl PortageProvider<'_> {
    /// Portage `depgraph._slot_operator_update_probe(dep, new_child_slot=True)`
    /// parity (`TRG-09`): checks whether `vdb_idx`'s preferred replacement can
    /// satisfy its `dep.dep_cpn` dependency using a visible higher-version
    /// candidate in one of `dep.higher_slots` without violating in-scope
    /// reverse dependencies pinning `(dep.dep_cpn, dep.dep_slot)`.
    pub(super) fn vdb_can_rebuild_onto_new_slot(
        &self,
        vdb_idx: usize,
        dep: &BoundSubslotDep,
    ) -> bool {
        let Some(child_vdb_idx) = self.canonical_vdb_idx_for_slot(&dep.dep_cpn, &dep.dep_slot)
        else {
            return false;
        };
        if self.is_vdb_cli_excluded(child_vdb_idx) {
            return false;
        }
        let child_vdb_meta = self.cached_vdb_meta(child_vdb_idx);
        let parent_meta = self.cached_vdb_meta(vdb_idx);
        let Some(rep) = self.best_parent_replacement(&parent_meta) else {
            return false;
        };
        let rep_exprs = self.replacement_dep_exprs_for_cpn(&rep, &dep.dep_cpn);
        if rep_exprs.is_empty() {
            return false;
        }

        for new_slot in &dep.higher_slots {
            let Some(new_child) = self.best_higher_slot_candidate(
                &dep.dep_cpn,
                new_slot,
                &child_vdb_meta.cpv.version,
            ) else {
                continue;
            };
            if !exprs_accept_new_child(&rep_exprs, &dep.dep_cpn, &new_child) {
                continue;
            }
            if !self.is_old_slot_pinned_by_in_scope_vdb(
                &dep.dep_cpn,
                &dep.dep_slot,
                child_vdb_idx,
                &child_vdb_meta,
                new_slot,
                &new_child,
            ) {
                return true;
            }
        }
        false
    }

    /// Returns `true` if `vdb_idx` is not CLI-excluded and its best visible
    /// same-slot replacement (`>= installed`, with no deferred `REQUIRED_USE`
    /// failure) either drops its dependency on `child.cpv.cpn()` or accepts
    /// `child` without conflict (`TRG-09`, `BLK-03`, `SOLVE-07`).
    pub(crate) fn vdb_replacement_accepts_candidate(
        &self,
        vdb_idx: usize,
        child: &CandidateMeta,
    ) -> bool {
        if self.is_vdb_cli_excluded(vdb_idx) {
            return false;
        }
        let parent_meta = self.cached_vdb_meta(vdb_idx);
        let Some(rep) = self.best_parent_replacement(&parent_meta) else {
            return false;
        };
        if rep.meta().required_use_failure.is_some() {
            return false;
        }
        let child_cpn = child.cpv.cpn();
        let rep_exprs = self.replacement_dep_exprs_for_cpn(&rep, &child_cpn);
        // Accept whenever `rep` has no conflict with `child` (whether `rep`
        // still depends on `child_cpn` or dropped/USE-gated it off — avoiding
        // false negatives when `replacement_dep_exprs_for_cpn`'s substring
        // prefilter matches an unrelated package like `zlib` for `lib`, while
        // still failing closed on `|| ( <incompatible dep> missing-alt )`).
        !scan_accept_new_child(&rep_exprs, &child_cpn, child).rejected
    }

    fn best_parent_replacement(&self, parent_meta: &CandidateMeta) -> Option<ReplacementParent> {
        let parent_cpn = parent_meta.cpv.cpn();
        let parent_slot = parent_meta.slot.slot.as_str();
        let mut best: Option<ReplacementParent> = None;

        for (ri, m) in self.visible_repo_candidates(&parent_cpn, Some(parent_slot)) {
            if m.cpv.version < parent_meta.cpv.version {
                continue;
            }
            if best
                .as_ref()
                .is_none_or(|cur| self.cmp_replacement(&m, cur.meta()).is_lt())
            {
                best = Some(ReplacementParent::Ebuild(ri, m));
            }
        }
        for (bi, m) in self.visible_binpkg_candidates(&parent_cpn, Some(parent_slot)) {
            if m.cpv.version < parent_meta.cpv.version {
                continue;
            }
            if best
                .as_ref()
                .is_none_or(|cur| self.cmp_replacement(&m, cur.meta()).is_lt())
            {
                best = Some(ReplacementParent::Binpkg(bi, m));
            }
        }
        best
    }

    fn best_higher_slot_candidate(
        &self,
        cpn: &Cpn,
        slot: &str,
        min_exclusive_ver: &Version,
    ) -> Option<Rc<CandidateMeta>> {
        let mut best: Option<Rc<CandidateMeta>> = None;
        for (_, m) in self
            .visible_repo_candidates(cpn, Some(slot))
            .chain(self.visible_binpkg_candidates(cpn, Some(slot)))
        {
            if m.cpv.version > *min_exclusive_ver
                && best
                    .as_ref()
                    .is_none_or(|cur| self.cmp_replacement(&m, cur).is_lt())
            {
                best = Some(m);
            }
        }
        if let Some(vi) = self.canonical_vdb_idx_for_slot(cpn, slot)
            && !self.request.upgrade.empty_tree
        {
            let vm = self.cached_vdb_meta(vi);
            if vm.cpv.version > *min_exclusive_ver
                && (self.is_vdb_cli_excluded(vi)
                    || !self.vdb_needs_visible_replacement(vi, &vm, true))
                && best
                    .as_ref()
                    .is_none_or(|cur| vm.cpv.version >= cur.cpv.version)
            {
                best = Some(vm);
            }
        }
        best
    }

    fn replacement_dep_exprs_for_cpn(
        &self,
        rep: &ReplacementParent,
        target_cpn: &Cpn,
    ) -> Vec<GroundedExpr> {
        let cross_root = self.is_cross_root();
        let include_vdb_bdeps = self.include_vdb_bdeps();
        let needles: Vec<String> = self
            .universe
            .updates
            .reverse_move_aliases(target_cpn)
            .into_iter()
            .map(|c| c.package)
            .collect();
        let (kind, eapi, pkg_updates, enabled, fields) = match rep {
            ReplacementParent::Ebuild(ri, meta) => {
                let pkg = &self.universe.repos.packages[*ri];
                (
                    SolvableKind::Ebuild,
                    pkg.eapi.as_str(),
                    self.universe.updates.for_repo(Some(pkg.repo.as_str())),
                    &meta.eff_use.enabled,
                    [
                        (DepClass::Rdepend, pkg.rdepend.as_str()),
                        (DepClass::Pdepend, pkg.pdepend.as_str()),
                        (DepClass::Idepend, pkg.idepend.as_str()),
                        (DepClass::Depend, pkg.depend.as_str()),
                        (DepClass::Bdepend, pkg.bdepend.as_str()),
                    ],
                )
            }
            ReplacementParent::Binpkg(bi, meta) => {
                let pkg = &self.universe.binpkgs.packages[*bi];
                let pkg_repo = (!pkg.repo.is_empty()).then_some(pkg.repo.as_str());
                (
                    SolvableKind::Binpkg,
                    pkg.eapi.as_str(),
                    self.universe.updates.for_repo(pkg_repo),
                    &meta.eff_use.enabled,
                    [
                        (DepClass::Rdepend, pkg.rdepend.as_str()),
                        (DepClass::Pdepend, pkg.pdepend.as_str()),
                        (DepClass::Idepend, pkg.idepend.as_str()),
                        (DepClass::Depend, pkg.depend.as_str()),
                        (DepClass::Bdepend, pkg.bdepend.as_str()),
                    ],
                )
            }
        };
        let eapi_num = parse_eapi_num(eapi);
        let mut out = Vec::new();
        for (class, raw) in fields {
            if !needles.iter().any(|n| raw.contains(n.as_str())) {
                continue;
            }
            let routing = route_dep_class(DepRouteCtx {
                kind,
                class,
                eapi_num,
                cross_root,
                include_vdb_bdeps,
                deep_active: false,
                in_complete_graph: false,
                full_complete_graph: false,
                removal_action: false,
            });
            if !routing.is_target_root() {
                continue;
            }
            if let Ok(mut expr) = parse_dep_expr(raw) {
                rewrite_dep_expr(pkg_updates, &mut expr);
                out.extend(ground_dep_expr_for_eapi(&expr, enabled, eapi));
            }
        }
        out
    }

    /// Memoized Portage `depgraph._slot_operator_check_reverse_dependencies`
    /// check (`TRG-09`): returns `true` if any in-scope installed VDB package
    /// (reachable from `root_target_slots`, not itself upgradable) pins
    /// `(dep_cpn, old_slot)` in a way `new_child` cannot satisfy.
    fn is_old_slot_pinned_by_in_scope_vdb(
        &self,
        dep_cpn: &Cpn,
        old_slot: &str,
        child_vdb_idx: usize,
        child_vdb_meta: &CandidateMeta,
        new_slot: &str,
        new_child: &CandidateMeta,
    ) -> bool {
        let cache_key = (dep_cpn.clone(), old_slot.to_owned(), new_slot.to_owned());
        if let Some(&cached) = self.state.borrow().new_slot_pinned_cache.get(&cache_key) {
            return cached;
        }

        let cross_root = self.is_cross_root();
        let needle = dep_cpn.package.as_str();
        let mut pinned = false;

        for (other_idx, other) in self.universe.vdb.packages.iter().enumerate() {
            if other_idx == child_vdb_idx {
                continue;
            }
            let other_meta = self.cached_vdb_meta(other_idx);
            let other_cpn = other_meta.cpv.cpn();
            if self.canonical_vdb_idx_for_slot(&other_cpn, &other_meta.slot.slot) != Some(other_idx)
            {
                continue;
            }
            let live_sub = self.dynamic_vdb_deps(other_idx);
            let (rdep, pdep, idep) = match &live_sub {
                Some(sub) => (
                    sub.rdepend.as_str(),
                    sub.pdepend.as_str(),
                    sub.idepend.as_str(),
                ),
                None => (
                    other.rdepend.as_str(),
                    other.pdepend.as_str(),
                    other.idepend.as_str(),
                ),
            };
            let eapi_num = parse_eapi_num(&other.eapi);
            let fields: [&str; 3] = [
                (DepClass::Rdepend, rdep),
                (DepClass::Pdepend, pdep),
                (DepClass::Idepend, idep),
            ]
            .map(|(class, raw)| {
                let routing = route_dep_class(DepRouteCtx {
                    kind: SolvableKind::Vdb,
                    class,
                    eapi_num,
                    cross_root,
                    include_vdb_bdeps: false,
                    deep_active: true,
                    in_complete_graph: false,
                    full_complete_graph: false,
                    removal_action: false,
                });
                if routing.is_target_root() { raw } else { "" }
            });
            if !fields.iter().any(|raw| raw.contains(needle)) {
                continue;
            }
            // Portage `_slot_operator_check_reverse_dependencies`: if `other`
            // itself has a higher-version visible upgrade in its slot, ignore its old dep.
            if !self.is_vdb_cli_excluded(other_idx)
                && self
                    .visible_repo_candidates(&other_cpn, Some(&other_meta.slot.slot))
                    .chain(self.visible_binpkg_candidates(&other_cpn, Some(&other_meta.slot.slot)))
                    .any(|(_, m)| m.cpv.version > other_meta.cpv.version)
            {
                continue;
            }

            let other_repo = (!other.repo.is_empty()).then_some(other.repo.as_str());
            let other_updates = self.universe.updates.for_repo(other_repo);
            let mut pins_old = false;
            let mut had_relaxed_slot_op = false;
            for raw in fields {
                if !raw.contains(needle) {
                    continue;
                }
                let Ok(mut expr) = parse_dep_expr(raw) else {
                    continue;
                };
                rewrite_dep_expr(other_updates, &mut expr);
                let grounded = ground_dep_expr(&expr, &other_meta.eff_use.enabled);
                let (hard_pin, relaxed) =
                    exprs_pin_old_slot(&grounded, dep_cpn, child_vdb_meta, new_child);
                if hard_pin {
                    pins_old = true;
                    break;
                }
                had_relaxed_slot_op |= relaxed;
            }
            // If `other` had a built `:old_slot/sub=` dep whose live ebuild
            // explicitly pins `:old_slot=` (e.g. `dev-libs/foo:1=`), it cannot
            // migrate onto `new_child`.
            if !pins_old
                && had_relaxed_slot_op
                && let Some(rep) = self.best_parent_replacement(&other_meta)
            {
                let rep_exprs = self.replacement_dep_exprs_for_cpn(&rep, dep_cpn);
                if scan_accept_new_child(&rep_exprs, dep_cpn, new_child).rejected {
                    pins_old = true;
                }
            }
            if pins_old && self.is_vdb_reachable_from_root_targets(other_idx) {
                pinned = true;
                break;
            }
        }

        self.state
            .borrow_mut()
            .new_slot_pinned_cache
            .insert(cache_key, pinned);
        pinned
    }

    fn is_vdb_reachable_from_root_targets(&self, start_vdb_idx: usize) -> bool {
        let start_meta = self.cached_vdb_meta(start_vdb_idx);
        if self
            .root_target_slots
            .contains(&(start_meta.cpv.cpn(), start_meta.slot.slot.clone()))
        {
            return true;
        }
        let cross_root = self.is_cross_root();
        let mut visited: HashSet<usize> = HashSet::from([start_vdb_idx]);
        let mut frontier: Vec<usize> = vec![start_vdb_idx];
        for _ in 0..8 {
            if frontier.is_empty() {
                break;
            }
            let mut next_frontier = Vec::new();
            for cur_idx in frontier {
                let cur_meta = self.cached_vdb_meta(cur_idx);
                let cur_cpn = cur_meta.cpv.cpn();
                let needle = cur_cpn.package.as_str();
                for (cand_idx, cand) in self.universe.vdb.packages.iter().enumerate() {
                    if visited.contains(&cand_idx) {
                        continue;
                    }
                    let live_sub = self.dynamic_vdb_deps(cand_idx);
                    let (rdep, pdep, idep) = match &live_sub {
                        Some(sub) => (
                            sub.rdepend.as_str(),
                            sub.pdepend.as_str(),
                            sub.idepend.as_str(),
                        ),
                        None => (
                            cand.rdepend.as_str(),
                            cand.pdepend.as_str(),
                            cand.idepend.as_str(),
                        ),
                    };
                    let eapi_num = parse_eapi_num(&cand.eapi);
                    let fields: [&str; 3] = [
                        (DepClass::Rdepend, rdep),
                        (DepClass::Pdepend, pdep),
                        (DepClass::Idepend, idep),
                    ]
                    .map(|(class, raw)| {
                        let routing = route_dep_class(DepRouteCtx {
                            kind: SolvableKind::Vdb,
                            class,
                            eapi_num,
                            cross_root,
                            include_vdb_bdeps: false,
                            deep_active: true,
                            in_complete_graph: false,
                            full_complete_graph: false,
                            removal_action: false,
                        });
                        if routing.is_target_root() { raw } else { "" }
                    });
                    if !fields.iter().any(|raw| raw.contains(needle)) {
                        continue;
                    }
                    let cand_meta = self.cached_vdb_meta(cand_idx);
                    let cand_repo = (!cand.repo.is_empty()).then_some(cand.repo.as_str());
                    let cand_updates = self.universe.updates.for_repo(cand_repo);
                    let mentions_cur = fields.iter().any(|raw| {
                        raw.contains(needle)
                            && parse_dep_expr(raw).is_ok_and(|mut expr| {
                                rewrite_dep_expr(cand_updates, &mut expr);
                                let grounded = ground_dep_expr(&expr, &cand_meta.eff_use.enabled);
                                exprs_match_meta(&grounded, &cur_cpn, &cur_meta)
                            })
                    });
                    if !mentions_cur {
                        continue;
                    }
                    if self
                        .root_target_slots
                        .contains(&(cand_meta.cpv.cpn(), cand_meta.slot.slot.clone()))
                    {
                        return true;
                    }
                    visited.insert(cand_idx);
                    next_frontier.push(cand_idx);
                }
            }
            frontier = next_frontier;
        }
        false
    }
}

#[derive(Default)]
struct AcceptScan {
    matched: bool,
    rejected: bool,
    saw_pos: bool,
}

fn exprs_accept_new_child(
    exprs: &[GroundedExpr],
    dep_cpn: &Cpn,
    new_child: &CandidateMeta,
) -> bool {
    let scan = scan_accept_new_child(exprs, dep_cpn, new_child);
    scan.matched && !scan.rejected
}

fn scan_accept_new_child(
    exprs: &[GroundedExpr],
    dep_cpn: &Cpn,
    new_child: &CandidateMeta,
) -> AcceptScan {
    let mut acc = AcceptScan::default();
    for expr in exprs {
        match expr {
            GroundedExpr::Atom(a) if a.cpn == *dep_cpn => {
                if a.blocker.is_blocker() {
                    if new_child.matches_atom(a) {
                        acc.rejected = true;
                    }
                } else {
                    acc.saw_pos = true;
                    if new_child.matches_atom(a) {
                        acc.matched = true;
                    } else {
                        acc.rejected = true;
                    }
                }
            }
            GroundedExpr::Atom(_) => {}
            GroundedExpr::AllOf(v) => {
                let s = scan_accept_new_child(v, dep_cpn, new_child);
                acc.matched |= s.matched;
                acc.rejected |= s.rejected;
                acc.saw_pos |= s.saw_pos;
            }
            GroundedExpr::AnyOf(branches) => {
                let mut any_branch_matched = false;
                let mut all_branches_rejected = !branches.is_empty();
                let mut any_branch_saw_pos = false;
                for br in branches {
                    let s = scan_accept_new_child(std::slice::from_ref(br), dep_cpn, new_child);
                    if s.matched && !s.rejected {
                        any_branch_matched = true;
                    }
                    if !s.rejected {
                        all_branches_rejected = false;
                    }
                    any_branch_saw_pos |= s.saw_pos;
                }
                acc.saw_pos |= any_branch_saw_pos;
                if any_branch_matched {
                    acc.matched = true;
                } else if all_branches_rejected || any_branch_saw_pos {
                    acc.rejected = true;
                }
            }
        }
    }
    acc
}

fn exprs_pin_old_slot(
    exprs: &[GroundedExpr],
    dep_cpn: &Cpn,
    child_vdb_meta: &CandidateMeta,
    new_child: &CandidateMeta,
) -> (bool, bool) {
    let mut hard_pin = false;
    let mut relaxed_slot_op = false;
    for expr in exprs {
        match expr {
            GroundedExpr::Atom(a) if !a.blocker.is_blocker() && a.cpn == *dep_cpn => {
                if !child_vdb_meta.matches_atom(a) {
                    continue;
                }
                if matches!(a.slot, Some(SlotDep::SlotSubslotEqual(_, _))) {
                    let mut stripped = a.as_ref().clone();
                    stripped.slot = Some(SlotDep::Equal);
                    if new_child.matches_atom(&stripped) {
                        relaxed_slot_op = true;
                    } else {
                        hard_pin = true;
                    }
                } else if !new_child.matches_atom(a) {
                    hard_pin = true;
                }
            }
            GroundedExpr::Atom(_) => {}
            GroundedExpr::AllOf(v) => {
                let (h, r) = exprs_pin_old_slot(v, dep_cpn, child_vdb_meta, new_child);
                hard_pin |= h;
                relaxed_slot_op |= r;
            }
            GroundedExpr::AnyOf(branches) => {
                let mut all_pin = !branches.is_empty();
                let mut any_relaxed = false;
                for br in branches {
                    let (h, r) = exprs_pin_old_slot(
                        std::slice::from_ref(br),
                        dep_cpn,
                        child_vdb_meta,
                        new_child,
                    );
                    if !h {
                        all_pin = false;
                    }
                    any_relaxed |= r;
                }
                if all_pin {
                    hard_pin = true;
                }
                relaxed_slot_op |= any_relaxed;
            }
        }
    }
    (hard_pin, relaxed_slot_op)
}

fn exprs_match_meta(exprs: &[GroundedExpr], target_cpn: &Cpn, target: &CandidateMeta) -> bool {
    exprs.iter().any(|g| match g {
        GroundedExpr::Atom(a) => {
            !a.blocker.is_blocker() && a.cpn == *target_cpn && target.matches_atom(a)
        }
        GroundedExpr::AllOf(v) | GroundedExpr::AnyOf(v) => exprs_match_meta(v, target_cpn, target),
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use mortis_plan::ResolveRequest;
    use mortis_store::cache::load_repos;
    use mortis_store::config::{PortageConfig, PortageSetExpander, ProfileNode, RepoConfig};
    use mortis_store::packages::BinpkgIndex;
    use mortis_store::vdb::load_vdb;

    use crate::SolverData;
    use crate::policy::routing::parse_eapi_num;
    use crate::provider::exclude::ResolveFilters;
    use crate::provider::{SolveEnv, solve_and_order};
    use crate::sets::SetExpansionCache;
    use crate::universe::{PortageUniverse, UniverseOptions, compute_built_use_sets};

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(label: &str) -> Self {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!(
                "mortis-new-slot-test-{label}-{}-{n}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&p);
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn write_vdb_entry(
        root: &Path,
        cat: &str,
        pf: &str,
        eapi: &str,
        slot: &str,
        iuse: &str,
        iuse_eff: Option<&str>,
        use_str: &str,
        rdepend: &str,
    ) {
        let dir = root.join("var/db/pkg").join(cat).join(pf);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("EAPI"), format!("{eapi}\n")).unwrap();
        fs::write(dir.join("SLOT"), format!("{slot}\n")).unwrap();
        fs::write(dir.join("repository"), "gentoo\n").unwrap();
        fs::write(dir.join("KEYWORDS"), "amd64\n").unwrap();
        fs::write(dir.join("IUSE"), format!("{iuse}\n")).unwrap();
        if let Some(eff) = iuse_eff {
            fs::write(dir.join("IUSE_EFFECTIVE"), format!("{eff}\n")).unwrap();
        }
        fs::write(dir.join("USE"), format!("{use_str}\n")).unwrap();
        fs::write(dir.join("RDEPEND"), format!("{rdepend}\n")).unwrap();
        fs::write(dir.join("COUNTER"), "1\n").unwrap();
    }

    fn write_md5_entry(repo: &Path, cat: &str, pf: &str, slot: &str, rdepend: &str) {
        let path = repo.join("metadata/md5-cache").join(cat).join(pf);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            path,
            format!("EAPI=8\nSLOT={slot}\nKEYWORDS=amd64\nLICENSE=MIT\nRDEPEND={rdepend}\n"),
        )
        .unwrap();
    }

    fn minimal_config(repo_dir: &Path, world: &[&str]) -> PortageConfig {
        let mut p = ProfileNode {
            eapi: "8".into(),
            ..Default::default()
        };
        p.make_defaults.insert("ARCH".into(), "amd64".into());
        p.make_defaults
            .insert("ACCEPT_KEYWORDS".into(), "amd64".into());
        let mut cfg = PortageConfig {
            main_repo: "gentoo".into(),
            repos: vec![RepoConfig {
                name: "gentoo".into(),
                location: repo_dir.to_path_buf(),
                priority: -1000,
                ..RepoConfig::default()
            }],
            vars: BTreeMap::from([
                ("ARCH".into(), "amd64".into()),
                ("ACCEPT_KEYWORDS".into(), "amd64".into()),
                ("ACCEPT_LICENSE".into(), "*".into()),
                ("ACCEPT_PROPERTIES".into(), "*".into()),
                ("ACCEPT_RESTRICT".into(), "*".into()),
            ]),
            profiles: vec![p],
            ..Default::default()
        };
        cfg.sets.selected = world.iter().map(|s| (*s).to_owned()).collect();
        cfg
    }

    #[test]
    fn h3_rebuild_if_new_slot_false_hook_disables_new_slot_rebuild() {
        let tmp = TempDir::new("h3-hook");
        let root = tmp.0.join("root");
        let repo = tmp.0.join("gentoo");
        write_vdb_entry(&root, "dev-libs", "foo-1.0", "8", "1/1", "", None, "", "");
        write_vdb_entry(
            &root,
            "app-misc",
            "bar-1.0",
            "8",
            "0",
            "",
            None,
            "",
            "dev-libs/foo:1/1=",
        );
        write_md5_entry(&repo, "dev-libs", "foo-1.0", "1/1", "");
        write_md5_entry(&repo, "dev-libs", "foo-2.0", "2/2", "");
        write_md5_entry(&repo, "app-misc", "bar-1.0", "0", "dev-libs/foo:=");

        let cfg = minimal_config(&repo, &["app-misc/bar"]);
        let vdb = load_vdb(&root).unwrap();
        let repos = load_repos(&cfg).unwrap();
        let data = SolverData {
            config: cfg,
            vdb,
            repos,
            binpkgs: BinpkgIndex::default(),
        };
        let req = ResolveRequest {
            targets: vec!["@world".into()],
            upgrade: mortis_plan::UpgradePolicy {
                update: true,
                deep: true,
                ..Default::default()
            },
            ..Default::default()
        };
        let (filters, _) = ResolveFilters::from_request(&req).unwrap();
        let mut set_cache = SetExpansionCache::new(&PortageSetExpander);

        let uni = PortageUniverse::from_parts(
            &data.config,
            &data.repos,
            &data.vdb,
            None,
            &data.binpkgs,
            None,
            None,
            UniverseOptions {
                propagate_binpkg_header: false,
                dynamic_deps: true,
            },
        );
        // Default `rebuild_if_new_slot == true`: rebuilds bar onto foo:2.
        let env_on = SolveEnv::build(&uni, &req, filters.clone(), &mut set_cache).unwrap();
        assert!(env_on.rebuild_if_new_slot);
        let (res_on, _) = solve_and_order(&env_on);
        let cpvs_on: Vec<String> = res_on
            .unwrap()
            .0
            .actions
            .into_iter()
            .map(|a| a.cpv)
            .collect();
        assert_eq!(cpvs_on, ["dev-libs/foo-2.0", "app-misc/bar-1.0"]);

        // Explicit `rebuild_if_new_slot = Some(false)` suppresses the rebuild cleanly.
        let mut req_off = req;
        req_off.upgrade.rebuild_if_new_slot = Some(false);
        let env_off = SolveEnv::build(&uni, &req_off, filters, &mut set_cache).unwrap();
        assert!(!env_off.rebuild_if_new_slot);
        let (res_off, _) = solve_and_order(&env_off);
        assert!(
            res_off.unwrap().0.actions.is_empty(),
            "rebuild_if_new_slot=false must not rebuild onto new slot"
        );
    }

    #[test]
    fn m1_built_vdb_use_sets_ignores_stale_iuse_effective_and_gates_eapi5() {
        let tmp = TempDir::new("m1-iuse");
        let root = tmp.0.join("root");
        write_vdb_entry(
            &root,
            "app-misc",
            "e8-1.0",
            "8",
            "0",
            "ssl",
            Some("stale_flag"),
            "ssl new_implicit built_implicit",
            "",
        );
        write_vdb_entry(
            &root,
            "app-misc",
            "e4-1.0",
            "4",
            "0",
            "ssl",
            None,
            "ssl undeclared_e4",
            "",
        );
        let vdb = load_vdb(&root).unwrap();
        let mut cfg = PortageConfig::default();
        cfg.vars
            .insert("IUSE_IMPLICIT".into(), "amd64 new_implicit".into());
        let evaluator = mortis_store::use_eval::UseEvaluator::new(&cfg);

        let vdb8 = vdb.packages.iter().find(|p| p.cpv.package == "e8").unwrap();
        let b8 = compute_built_use_sets(
            &evaluator,
            parse_eapi_num(&vdb8.eapi),
            &vdb8.iuse,
            &vdb8.use_enabled,
        );
        assert!(
            !b8.iuse_effective.contains("stale_flag"),
            "must ignore stale IUSE_EFFECTIVE"
        );
        assert!(
            b8.iuse_effective.contains("new_implicit")
                && b8.iuse_effective.contains("built_implicit")
        );
        assert!(
            b8.enabled.contains("ssl")
                && b8.enabled.contains("new_implicit")
                && b8.enabled.contains("built_implicit")
        );

        let vdb4 = vdb.packages.iter().find(|p| p.cpv.package == "e4").unwrap();
        let b4 = compute_built_use_sets(
            &evaluator,
            parse_eapi_num(&vdb4.eapi),
            &vdb4.iuse,
            &vdb4.use_enabled,
        );
        assert!(!b4.iuse_effective.contains("undeclared_e4"));
        assert!(!b4.enabled.contains("undeclared_e4"));
        assert!(b4.enabled.contains("ssl"));
    }
}
