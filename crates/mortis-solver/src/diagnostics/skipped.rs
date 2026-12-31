//! Post-solve `-u` skipped-update diagnostics explaining why higher visible
//! repository versions could not be selected.

use std::collections::{BTreeSet, HashMap, HashSet};

use mortis_plan::SkippedUpdate;
use mortis_pms::{Cpn, DepAtom, parse_dep_expr};
use resolvo::SolvableId;

use crate::intern::SolvableEntry;
use crate::model::{
    ExclusionTag, GroundedAtom, GroundedExpr, ground_dep_expr, ground_dep_expr_for_eapi,
};
use crate::provider::{CandidateMeta, PortageProvider, SolveOutput};
use crate::updates::rewrite_dep_expr;

const MAX_CANDIDATE_DETAILS: usize = 5;

/// Post-solve `-u` diagnostic pass: identifies installed/updated slots where a
/// higher visible repo version existed but could not be selected, and pins down
/// the failing dependency, blocker, or reverse constraint.
pub(crate) fn compute_skipped_updates(
    provider: &PortageProvider<'_>,
    solved: &SolveOutput,
    solved_by_slot: &HashMap<(Cpn, String), (SolvableId, SolvableEntry, &CandidateMeta)>,
    sorted_slots: &[(Cpn, String)],
) -> Vec<SkippedUpdate> {
    // Always surface Layer-4B D1 (`SOLVE-07`) highlighted USE-config skipped
    // updates (including when `!request.update`, without altering `dag/mod.rs`).
    let mut out = solved.invalid_use_skipped.clone();
    if !provider.request.upgrade.update || provider.request.binpkg.usepkgonly {
        return out;
    }
    let d1_slots: HashSet<String> = out.iter().map(|s| s.cp_slot.clone()).collect();
    let data = provider.universe();

    let explicit_atoms: Vec<DepAtom> = provider
        .request
        .targets
        .iter()
        .map(|t| t.trim())
        .filter(|t| !t.is_empty() && !t.starts_with('@'))
        .filter_map(|t| provider.parse_target_atom(t).ok())
        .collect();

    let mut solved_by_cpn: HashMap<&Cpn, Vec<&CandidateMeta>> = HashMap::new();
    for ((cpn, _), (_, _, meta)) in solved_by_slot {
        solved_by_cpn.entry(cpn).or_default().push(*meta);
    }

    for key in sorted_slots {
        let cp_slot = format!("{}:{}", key.0, key.1);
        if d1_slots.contains(&cp_slot) {
            continue;
        }
        let (_, _, cur_meta) = &solved_by_slot[key];
        let in_upgrade_scope = if cur_meta.is_vdb {
            cur_meta.vdb_disposition.prefers_upgrade_ver()
        } else {
            (provider.request.upgrade.deep && provider.slot_within_deep_limit(&key.0, &key.1))
                || provider.root_target_slots.contains(key)
        };
        if !in_upgrade_scope {
            continue;
        }
        let Some(repo_idxs) = data.repos.by_cpn.get(&key.0) else {
            continue;
        };

        let mut best_skipped: Option<(usize, std::rc::Rc<CandidateMeta>)> = None;
        for &ri in repo_idxs {
            let pkg = &data.repos.packages[ri];
            if pkg.slot.slot != key.1 || pkg.cpv.version <= cur_meta.cpv.version {
                continue;
            }
            let cm = provider.cached_repo_meta(ri);
            if cm.excluded.is_some() {
                continue;
            }
            if !cur_meta.is_vdb
                && explicit_atoms.iter().any(|a| {
                    a.cpn == key.0 && !a.matches_pkg(&pkg.cpv, Some(&pkg.slot), Some(&pkg.repo))
                })
            {
                continue;
            }
            let better = best_skipped.as_ref().is_none_or(|(_, bm)| {
                cm.cpv
                    .version
                    .cmp(&bm.cpv.version)
                    .then_with(|| cm.repo_priority.cmp(&bm.repo_priority))
                    .then_with(|| cm.repo.cmp(&bm.repo))
                    .is_gt()
            });
            if better {
                best_skipped = Some((ri, cm));
            }
        }

        let Some((cand_ri, cand_meta)) = best_skipped else {
            continue;
        };
        let diagnosis = diagnose_skipped_candidate(
            provider,
            solved,
            solved_by_slot,
            &solved_by_cpn,
            cur_meta,
            cand_ri,
            &cand_meta,
        );
        out.push(SkippedUpdate {
            cp_slot,
            selected: cur_meta.cpv.to_string(),
            skipped: cand_meta.cpv.to_string(),
            reason: diagnosis.reason,
            required_atom: diagnosis.required_atom,
            candidates: diagnosis.candidates,
        });
    }
    out
}

struct SkipDiagnosis {
    reason: String,
    required_atom: Option<String>,
    candidates: Vec<String>,
}

fn diagnose_skipped_candidate(
    provider: &PortageProvider<'_>,
    solved: &SolveOutput,
    solved_by_slot: &HashMap<(Cpn, String), (SolvableId, SolvableEntry, &CandidateMeta)>,
    solved_by_cpn: &HashMap<&Cpn, Vec<&CandidateMeta>>,
    cur_meta: &CandidateMeta,
    cand_ri: usize,
    cand_meta: &CandidateMeta,
) -> SkipDiagnosis {
    let data = provider.universe();
    let cand_pkg = &data.repos.packages[cand_ri];

    let mut blocker_hit: Option<SkipDiagnosis> = None;
    let mut conflict_hit: Option<SkipDiagnosis> = None;

    let max_hops = if provider.request.graph.verbose_conflicts {
        3
    } else {
        1
    };
    let cross_root = provider.is_cross_root();
    if cross_root
        && let Some(diag) = diagnose_broot_deps(provider, cand_pkg, &cand_meta.eff_use.enabled)
    {
        return diag;
    }

    let dep_fields: [&str; 5] = if cross_root {
        [
            &cand_pkg.rdepend,
            target_root_depend(provider, cand_pkg),
            "",
            "",
            &cand_pkg.pdepend,
        ]
    } else {
        [
            &cand_pkg.rdepend,
            &cand_pkg.depend,
            &cand_pkg.bdepend,
            &cand_pkg.idepend,
            &cand_pkg.pdepend,
        ]
    };

    for raw in dep_fields {
        if raw.trim().is_empty() {
            continue;
        }
        let Ok(mut expr) = parse_dep_expr(raw) else {
            continue;
        };
        rewrite_dep_expr(provider.updates().for_repo(Some(&cand_pkg.repo)), &mut expr);
        let grounded = ground_dep_expr(&expr, &cand_meta.eff_use.enabled);
        for item in &grounded {
            if let Some(diag) = inspect_grounded_expr(
                provider,
                item,
                cand_meta,
                solved_by_cpn,
                &mut blocker_hit,
                &mut conflict_hit,
                max_hops,
            ) {
                return diag;
            }
        }
    }

    if let Some(diag) =
        diagnose_reverse_constraints(provider, solved, solved_by_slot, cur_meta, cand_meta)
    {
        return diag;
    }
    if let Some(diag) = blocker_hit {
        return diag;
    }
    if let Some(diag) = conflict_hit {
        return diag;
    }
    SkipDiagnosis {
        reason: "unsatisfied transitive dependency or slot conflict".to_owned(),
        required_atom: None,
        candidates: Vec::new(),
    }
}

fn inspect_grounded_expr(
    provider: &PortageProvider<'_>,
    expr: &GroundedExpr,
    cand_meta: &CandidateMeta,
    solved_by_cpn: &HashMap<&Cpn, Vec<&CandidateMeta>>,
    blocker_hit: &mut Option<SkipDiagnosis>,
    conflict_hit: &mut Option<SkipDiagnosis>,
    hops_left: u8,
) -> Option<SkipDiagnosis> {
    match expr {
        GroundedExpr::AllOf(items) => {
            for item in items {
                if let Some(d) = inspect_grounded_expr(
                    provider,
                    item,
                    cand_meta,
                    solved_by_cpn,
                    blocker_hit,
                    conflict_hit,
                    hops_left,
                ) {
                    return Some(d);
                }
            }
            None
        }
        GroundedExpr::Atom(atom) => inspect_single_atom(
            provider,
            atom,
            cand_meta,
            solved_by_cpn,
            blocker_hit,
            conflict_hit,
            hops_left,
        ),
        GroundedExpr::AnyOf(branches) => {
            // If any branch has all positive atoms satisfied or satisfiable by visible
            // repo packages, the AnyOf itself isn't immediately blocked.
            let mut first_failure: Option<SkipDiagnosis> = None;
            for branch in branches {
                let mut b_blk = None;
                let mut b_conf = None;
                let fail = inspect_grounded_expr(
                    provider,
                    branch,
                    cand_meta,
                    solved_by_cpn,
                    &mut b_blk,
                    &mut b_conf,
                    0,
                );
                if fail.is_none() && b_blk.is_none() {
                    return None;
                }
                if first_failure.is_none() {
                    first_failure = fail.or(b_blk);
                }
            }
            first_failure
        }
    }
}

fn inspect_single_atom(
    provider: &PortageProvider<'_>,
    atom: &GroundedAtom,
    cand_meta: &CandidateMeta,
    solved_by_cpn: &HashMap<&Cpn, Vec<&CandidateMeta>>,
    blocker_hit: &mut Option<SkipDiagnosis>,
    conflict_hit: &mut Option<SkipDiagnosis>,
    hops_left: u8,
) -> Option<SkipDiagnosis> {
    if provider.is_grounded_provided(atom) {
        return None;
    }
    if atom.blocker.is_blocker() {
        if blocker_hit.is_none()
            && let Some(cands) = solved_by_cpn.get(&atom.cpn)
            && let Some(hit) = cands.iter().find(|m| {
                !(m.cpv.cpn() == cand_meta.cpv.cpn() && m.slot.slot == cand_meta.slot.slot)
                    && m.matches_atom(atom)
            })
        {
            *blocker_hit = Some(SkipDiagnosis {
                reason: "blocked by selected package".to_owned(),
                required_atom: Some(atom.to_string()),
                candidates: vec![format!("conflicts with {}", hit.cpv)],
            });
        }
        return None;
    }

    if solved_by_cpn
        .get(&atom.cpn)
        .is_some_and(|list| list.iter().any(|m| m.matches_atom(atom)))
    {
        return None;
    }

    // Not satisfied by solved universe: inspect repo candidates for `atom`.
    let data = provider.universe();
    let mut visible_match: Option<(usize, std::rc::Rc<CandidateMeta>)> = None;
    let mut rejected: Vec<(mortis_pms::Version, String)> = Vec::new();

    if let Some(idxs) = data.repos.by_cpn.get(&atom.cpn) {
        for &ri in idxs {
            let p = &data.repos.packages[ri];
            if !atom.matches_cpv(&p.cpv)
                || !atom.matches_slot(&p.slot)
                || !atom.matches_repo(Some(&p.repo))
            {
                continue;
            }
            let m = provider.cached_repo_meta(ri);
            if let Some(tag) = &m.excluded {
                let arch = data.config.var("ARCH");
                rejected.push((
                    p.cpv.version.clone(),
                    format!(
                        "{}::{} (masked by: {})",
                        p.cpv,
                        p.repo,
                        format_short_exclusion(tag, arch)
                    ),
                ));
            } else if !atom.matches_use(&m.eff_use.iuse_effective, &m.eff_use.enabled) {
                rejected.push((
                    p.cpv.version.clone(),
                    format!("{}::{} (USE mismatch)", p.cpv, p.repo),
                ));
            } else if visible_match
                .as_ref()
                .is_none_or(|(_, bm)| p.cpv.version > bm.cpv.version)
            {
                visible_match = Some((ri, m));
            }
        }
    }

    if let Some((dep_ri, dep_meta)) = visible_match {
        // A visible repo candidate satisfies `atom` — inspect 1 hop deeper or record conflict.
        if hops_left > 0 {
            let dep_pkg = &data.repos.packages[dep_ri];
            let cross_root = provider.is_cross_root();
            if cross_root
                && let Some(sub_diag) =
                    diagnose_broot_deps(provider, dep_pkg, &dep_meta.eff_use.enabled)
            {
                let mut cands = vec![format!(
                    "via {}::{} requiring {}",
                    dep_pkg.cpv,
                    dep_pkg.repo,
                    sub_diag.required_atom.as_deref().unwrap_or("dependency")
                )];
                cands.extend(sub_diag.candidates);
                return Some(SkipDiagnosis {
                    reason: sub_diag.reason,
                    required_atom: Some(atom.to_string()),
                    candidates: cands,
                });
            }
            let sub_fields: [&str; 4] = if cross_root {
                [
                    &dep_pkg.rdepend,
                    target_root_depend(provider, dep_pkg),
                    "",
                    "",
                ]
            } else {
                [
                    &dep_pkg.rdepend,
                    &dep_pkg.depend,
                    &dep_pkg.bdepend,
                    &dep_pkg.idepend,
                ]
            };
            for raw in sub_fields {
                if raw.trim().is_empty() {
                    continue;
                }
                if let Ok(mut sub_expr) = parse_dep_expr(raw) {
                    rewrite_dep_expr(
                        provider.updates().for_repo(Some(&dep_pkg.repo)),
                        &mut sub_expr,
                    );
                    let sub_g = ground_dep_expr(&sub_expr, &dep_meta.eff_use.enabled);
                    let mut sub_blk = None;
                    let mut sub_conf = None;
                    for sub in &sub_g {
                        if let Some(sub_diag) = inspect_grounded_expr(
                            provider,
                            sub,
                            &dep_meta,
                            solved_by_cpn,
                            &mut sub_blk,
                            &mut sub_conf,
                            hops_left - 1,
                        ) {
                            let mut cands = vec![format!(
                                "via {}::{} requiring {}",
                                dep_pkg.cpv,
                                dep_pkg.repo,
                                sub_diag.required_atom.as_deref().unwrap_or("dependency")
                            )];
                            cands.extend(sub_diag.candidates);
                            return Some(SkipDiagnosis {
                                reason: sub_diag.reason,
                                required_atom: Some(atom.to_string()),
                                candidates: cands,
                            });
                        }
                    }
                }
            }
        }
        if conflict_hit.is_none()
            && let Some(selected) = solved_by_cpn.get(&atom.cpn).and_then(|v| v.first())
        {
            *conflict_hit = Some(SkipDiagnosis {
                reason: "conflicts with selected version".to_owned(),
                required_atom: Some(atom.to_string()),
                candidates: vec![format!("selected {} does not satisfy {atom}", selected.cpv)],
            });
        }
        return None;
    }

    // No visible repo candidate satisfies `atom`: crisp root cause!
    rejected.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    let mut details: Vec<String> = Vec::new();
    for (_, text) in rejected {
        if !details.contains(&text) {
            details.push(text);
        }
    }
    if !provider.request.graph.verbose_conflicts && details.len() > MAX_CANDIDATE_DETAILS {
        let omitted = details.len() - MAX_CANDIDATE_DETAILS;
        details.truncate(MAX_CANDIDATE_DETAILS);
        details.push(format!(
            "... and {omitted} more (use --verbose-conflicts to display all)"
        ));
    }
    if details.is_empty() {
        details.push("no matching ebuild in repositories".to_owned());
    }
    Some(SkipDiagnosis {
        reason: "unsatisfied dependency".to_owned(),
        required_atom: Some(atom.to_string()),
        candidates: details,
    })
}

fn finish_reverse_diag(
    verbose: bool,
    mut hits: Vec<(String, String, String)>,
) -> Option<SkipDiagnosis> {
    if hits.is_empty() {
        return None;
    }
    hits.sort();
    hits.dedup();
    let (reason, first_atom, first_cand) = hits.remove(0);
    let mut candidates = vec![first_cand];
    if verbose {
        for (_, atom, cand) in hits {
            if atom == first_atom {
                candidates.push(cand);
            } else {
                candidates.push(format!("{cand} ({atom})"));
            }
        }
    } else if !hits.is_empty() {
        candidates.push(format!(
            "... and {} more (use --verbose-conflicts to display all)",
            hits.len()
        ));
    }
    Some(SkipDiagnosis {
        reason,
        required_atom: Some(first_atom),
        candidates,
    })
}

fn diagnose_reverse_constraints(
    provider: &PortageProvider<'_>,
    solved: &SolveOutput,
    solved_by_slot: &HashMap<(Cpn, String), (SolvableId, SolvableEntry, &CandidateMeta)>,
    cur_meta: &CandidateMeta,
    cand_meta: &CandidateMeta,
) -> Option<SkipDiagnosis> {
    let data = provider.universe();
    let cand_cpn = cand_meta.cpv.cpn();
    let verbose = provider.request.graph.verbose_conflicts;

    // 1. Check installed VDB bound sub-slot holdbacks (e.g. orphaned VDB pinning old sub-slot).
    let mut hypothetical_subslots: HashMap<(Cpn, String), String> = solved_by_slot
        .iter()
        .map(|(k, (_, _, m))| (k.clone(), m.slot.effective_subslot().to_owned()))
        .collect();
    hypothetical_subslots.insert(
        (cand_cpn.clone(), cand_meta.slot.slot.clone()),
        cand_meta.slot.effective_subslot().to_owned(),
    );
    let mut subslot_hits = Vec::new();
    for b in &provider.subslot_bindings {
        let Some(dep) = b.all_deps().find(|d| {
            d.dep_cpn == cand_cpn
                && d.dep_slot == cand_meta.slot.slot
                && d.bound_subslot != cand_meta.slot.effective_subslot()
        }) else {
            continue;
        };
        if !b.is_broken(&hypothetical_subslots) {
            continue;
        }
        let owner_key = (b.vdb_cpn.clone(), b.vdb_slot.clone());
        if let Some((_, _, owner_meta)) = solved_by_slot.get(&owner_key)
            && owner_meta.is_vdb
        {
            let vdb = &data.vdb.packages[b.vdb_idx];
            subslot_hits.push((
                "held back by installed sub-slot dependency".to_owned(),
                format!("{}:{}/{}=", dep.dep_cpn, dep.dep_slot, dep.bound_subslot),
                format!("installed {} binds sub-slot {}", vdb.cpv, dep.bound_subslot),
            ));
        }
    }
    if let Some(diag) = finish_reverse_diag(verbose, subslot_hits) {
        return Some(diag);
    }

    // 2. Check resolved deps of selected actions pinning below `cand_meta` or blocking it.
    let mut rev_hits = Vec::new();
    for (sid, deps) in &solved.resolved_deps {
        let Some(owner) = solved.metas.get(sid) else {
            continue;
        };
        if owner.is_vdb {
            continue;
        }
        if owner.cpv.cpn() == cand_cpn && owner.slot.slot == cand_meta.slot.slot {
            continue;
        }
        let owner_label = owner.cpv.to_string();
        for (_, atom) in deps {
            if let Some(hit) =
                check_reverse_atom(atom, &cand_cpn, &owner_label, false, cur_meta, cand_meta)
            {
                rev_hits.push(hit);
            }
        }
    }

    // 3. Check installed VDB packages that stayed installed and declare a
    //    version upper bound or blocker rejecting `cand_meta`.
    let cand_pkg_names: Vec<String> = provider
        .updates()
        .reverse_move_aliases(&cand_cpn)
        .into_iter()
        .map(|c| c.package)
        .collect();
    for (_, _, owner) in solved_by_slot.values() {
        if !owner.is_vdb {
            continue;
        }
        if owner.cpv.cpn() == cand_cpn && owner.slot.slot == cand_meta.slot.slot {
            continue;
        }
        let Some(vdb_idx) = provider.canonical_vdb_idx_for_slot(&owner.cpv.cpn(), &owner.slot.slot)
        else {
            continue;
        };
        let vdb = &data.vdb.packages[vdb_idx];
        let owner_label = vdb.cpv.to_string();
        let live_sub = provider.dynamic_vdb_deps(vdb_idx);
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
        let vdb_repo = (!vdb.repo.is_empty()).then_some(vdb.repo.as_str());
        let vdb_updates = provider.updates().for_repo(vdb_repo);
        let idep = if provider.is_cross_root() {
            ""
        } else {
            idepend
        };
        for raw in [rdepend, idep, pdepend] {
            if !cand_pkg_names.iter().any(|pkg| raw.contains(pkg.as_str())) {
                continue;
            }
            let Ok(mut expr) = parse_dep_expr(raw) else {
                continue;
            };
            rewrite_dep_expr(vdb_updates, &mut expr);
            let grounded = ground_dep_expr(&expr, &owner.eff_use.enabled);
            collect_vdb_reverse_constraints(
                &grounded,
                &owner_label,
                &cand_cpn,
                cur_meta,
                cand_meta,
                &mut rev_hits,
            );
        }
    }
    finish_reverse_diag(verbose, rev_hits)
}

fn collect_vdb_reverse_constraints(
    exprs: &[GroundedExpr],
    owner_label: &str,
    cand_cpn: &Cpn,
    cur_meta: &CandidateMeta,
    cand_meta: &CandidateMeta,
    out: &mut Vec<(String, String, String)>,
) {
    for expr in exprs {
        match expr {
            GroundedExpr::AllOf(v) => {
                collect_vdb_reverse_constraints(v, owner_label, cand_cpn, cur_meta, cand_meta, out);
            }
            GroundedExpr::Atom(atom) => {
                if let Some(hit) =
                    check_reverse_atom(atom, cand_cpn, owner_label, true, cur_meta, cand_meta)
                {
                    out.push(hit);
                }
            }
            GroundedExpr::AnyOf(_) => {}
        }
    }
}

fn check_reverse_atom(
    atom: &GroundedAtom,
    cand_cpn: &Cpn,
    owner_label: &str,
    from_vdb: bool,
    cur_meta: &CandidateMeta,
    cand_meta: &CandidateMeta,
) -> Option<(String, String, String)> {
    if atom.cpn != *cand_cpn {
        return None;
    }
    let scope = if from_vdb { "installed " } else { "" };
    if atom.blocker.is_blocker() {
        if cand_meta.matches_atom(atom) {
            return Some((
                if from_vdb {
                    "blocked by installed package"
                } else {
                    "blocked by selected package"
                }
                .to_owned(),
                atom.to_string(),
                format!("declared by {scope}{owner_label}"),
            ));
        }
    } else if cur_meta.matches_atom(atom) && !cand_meta.matches_atom(atom) {
        return Some((
            if from_vdb {
                "held back by installed dependency constraint"
            } else {
                "held back by dependency constraint"
            }
            .to_owned(),
            atom.to_string(),
            format!("required by {scope}{owner_label}"),
        ));
    }
    None
}

/// Cross-root `DEPEND` resolved in target `ROOT` (empty when EAPI 0–6
/// `DEPEND` routes to host `BROOT`, matching `resolvo_impl.rs`).
fn target_root_depend<'p>(
    provider: &PortageProvider<'_>,
    pkg: &'p mortis_store::cache::RepoPkg,
) -> &'p str {
    if provider.depend_targets_broot(&pkg.eapi) {
        ""
    } else {
        &pkg.depend
    }
}

fn diagnose_broot_deps(
    provider: &PortageProvider<'_>,
    pkg: &mortis_store::cache::RepoPkg,
    enabled: &BTreeSet<String>,
) -> Option<SkipDiagnosis> {
    if !provider.is_cross_root() {
        return None;
    }
    let broot = provider.broot();
    let pkg_updates = provider.updates().for_repo(Some(&pkg.repo));
    // EAPI 0–6 `DEPEND` targets host `BROOT` under cross-root (no `BDEPEND`).
    let depend = if provider.depend_targets_broot(&pkg.eapi) {
        pkg.depend.as_str()
    } else {
        ""
    };
    for (dep_class, raw) in [
        ("BDEPEND", pkg.bdepend.as_str()),
        ("DEPEND", depend),
        ("IDEPEND", pkg.idepend.as_str()),
    ] {
        if raw.trim().is_empty() {
            continue;
        }
        let Ok(mut expr) = parse_dep_expr(raw) else {
            continue;
        };
        rewrite_dep_expr(pkg_updates, &mut expr);
        let grounded = ground_dep_expr_for_eapi(&expr, enabled, &pkg.eapi);
        let missing = match broot {
            Some(b) => b.first_unsatisfied(&grounded, provider.updates(), provider.evaluator()),
            None => grounded.first().map(crate::model::format_grounded_expr),
        };
        if let Some(missing) = missing {
            let broot_path = broot.map_or_else(
                || provider.universe().config.broot_eroot(),
                |b| b.broot_path().to_path_buf(),
            );
            let detail = if broot.is_some() {
                format!("not installed in BROOT {}", broot_path.display())
            } else {
                format!(
                    "host BROOT VDB {} unavailable in snapshot",
                    broot_path.display()
                )
            };
            return Some(SkipDiagnosis {
                reason: format!("unsatisfied host BROOT {dep_class}"),
                required_atom: Some(missing),
                candidates: vec![detail],
            });
        }
    }
    None
}

fn format_short_exclusion(tag: &ExclusionTag, arch: Option<&str>) -> String {
    match tag {
        ExclusionTag::Keyword { missing } => {
            if missing.iter().any(|k| k == "**") {
                return "missing keyword".to_owned();
            }
            if let Some(arch) = arch.filter(|a| !a.is_empty()) {
                let tilde = format!("~{arch}");
                if missing.iter().any(|k| k == &tilde) {
                    return format!("{tilde} keyword");
                }
                if missing.iter().any(|k| k == arch) {
                    return format!("{arch} keyword");
                }
            }
            format!("{} keyword", missing.join(", "))
        }
        ExclusionTag::Masked { atom } => format!("package.mask ({atom})"),
        ExclusionTag::License { missing } => format!("{} license", missing.join(", ")),
        ExclusionTag::Properties { missing } => format!("PROPERTIES ({})", missing.join(", ")),
        ExclusionTag::Restrict { missing } => format!("RESTRICT ({})", missing.join(", ")),
        ExclusionTag::BrootUnsatisfied {
            dep_class, expr, ..
        } => format!("missing BROOT {dep_class} ({expr})"),
        ExclusionTag::BinpkgUseMismatch { flags } => {
            format!("binpkg USE mismatch ({})", flags.join(", "))
        }
        ExclusionTag::BinpkgChangedDeps => "binpkg changed deps".to_owned(),
        ExclusionTag::ChostMismatch { chost, .. } => format!("incompatible CHOST ({chost})"),
        ExclusionTag::UsepkgOnly => "--usepkgonly".to_owned(),
        ExclusionTag::CliExclude { pattern } => format!("--exclude '{pattern}'"),
        ExclusionTag::BinpkgExcluded { reason } => reason.clone(),
        ExclusionTag::ForceRebuild { why } => (*why).to_owned(),
        ExclusionTag::InvalidMetadata { detail } => detail.clone(),
    }
}
