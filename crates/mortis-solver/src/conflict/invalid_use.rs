//! Layer-4B D1 `packages_with_invalid_use_config` anti-downgrade guard
//! (`SOLVE-07`, Portage `depgraph._select_pkg_highest_available_imp`, Gentoo
//! bug #345979).
//!
//! Runs strictly post-SAT AFTER Layer 4A `REQUIRED_USE` (never mutating USE
//! during CDCL). Inspects every selected solvable `S` (skipping `--usepkgonly`
//! and kept `Vdb` when `!cur_meta.vdb_disposition.prefers_upgrade_ver()`): if
//! a higher-version visible unbuilt repo ebuild `H` exists in the same
//! `(cpn, slot)` whose SOLE blocking reason is user-adjustable USE-dep(s) from
//! active positive atoms in `solved`:
//! - Under `--autounmask=y` & `--autounmask-use=y` (`policy.enabled &&
//!   policy.allow_use`): refuses silent downgrade and emits a structured
//!   `ConflictReport` (`ConflictReason::UseConflict`) with `ConfigChange::Use`
//!   reusing `conflict/gaps.rs`, `conflict/checks.rs`, and
//!   `finalize_conflict_report`.
//! - Under `--autounmask=n`, `--autounmask-use=n`, or explicit
//!   `--binpkg-respect-use=y`: keeps the valid fixed-USE solution and emits a
//!   highlighted `SkippedUpdate` into `solved.invalid_use_skipped`.

use std::collections::{BTreeSet, HashMap};
use std::rc::Rc;

use mortis_plan::{
    ConfigChange, ConflictReport, EffectiveAutounmaskPolicy, SkippedUpdate,
    normalize_config_changes,
};
use mortis_pms::{Cpn, SlotDep};
use resolvo::SolvableId;

use super::checks::{detect_cross_atom_use_contradiction, verify_merged_use_changes};
use super::fixability::inject_sibling_use_contradictions;
use super::gaps::{FixPlan, FixResult, and_results, inspect_repo_pkg_gaps};
use super::invalid_use_checks::{direct_deps_and_blockers_ok, has_kept_vdb_holdback};
use super::{ConflictAcc, finalize_conflict_report};
use crate::model::{DepClass, GroundedAtom, GroundedUseDep};
use crate::provider::{CandidateMeta, PortageProvider, SolveOutput};

struct InvalidUseHit {
    cpn: Cpn,
    slot: String,
    cur_meta: Rc<CandidateMeta>,
    h_meta: Rc<CandidateMeta>,
    plan: FixPlan,
    flags: Vec<String>,
    failed_atoms: Vec<String>,
    parents: BTreeSet<String>,
}

/// Evaluates Layer-4B D1 (`SOLVE-07`, Portage `packages_with_invalid_use_config`)
/// on `solved`, either returning `Err(ConflictReport)` with `ConfigChange::Use`
/// fixes when USE autounmask is permitted, or recording highlighted
/// `SkippedUpdate` warnings in `solved.invalid_use_skipped` when USE autounmask
/// is disabled.
pub(crate) fn check_invalid_use_downgrade_guard(
    provider: &PortageProvider<'_>,
    solved: &mut SolveOutput,
) -> Result<(), Box<ConflictReport>> {
    if provider.request.usepkgonly {
        return Ok(());
    }

    let mut selected_by_slot: HashMap<(Cpn, String), (SolvableId, Rc<CandidateMeta>)> =
        HashMap::new();
    let mut selected_by_cpn: HashMap<Cpn, Vec<(SolvableId, Rc<CandidateMeta>)>> = HashMap::new();
    for &sid in &solved.selected {
        let Some(meta) = solved.metas.get(&sid) else {
            continue;
        };
        let cpn = meta.cpv.cpn();
        selected_by_slot.insert(
            (cpn.clone(), meta.slot.slot.clone()),
            (sid, Rc::clone(meta)),
        );
        selected_by_cpn
            .entry(cpn)
            .or_default()
            .push((sid, Rc::clone(meta)));
    }
    let mut sorted_slots: Vec<(Cpn, String)> = selected_by_slot.keys().cloned().collect();
    sorted_slots.sort();

    // Collect active positive atoms and blockers in deterministic order.
    let mut active_pos_atoms: Vec<(Option<SolvableId>, String, GroundedAtom)> = Vec::new();
    let mut active_blockers: Vec<(SolvableId, GroundedAtom)> = Vec::new();
    let mut active_use_atoms: Vec<GroundedAtom> = Vec::new();

    for atom in &provider.root_positive_atoms {
        if atom.blocker.is_blocker() || provider.is_grounded_provided(atom) {
            continue;
        }
        if !atom.use_deps.is_empty() {
            active_use_atoms.push(atom.clone());
        }
        active_pos_atoms.push((None, "@selected / target".to_owned(), atom.clone()));
    }
    for key in &sorted_slots {
        let (parent_sid, parent_meta) = &selected_by_slot[key];
        let Some(deps) = solved.resolved_deps.get(parent_sid) else {
            continue;
        };
        let parent_label = format!("={}", parent_meta.cpv);
        for (_, atom) in deps {
            if provider.is_grounded_provided(atom) {
                continue;
            }
            if atom.blocker.is_blocker() {
                active_blockers.push((*parent_sid, atom.clone()));
                continue;
            }
            if !atom.use_deps.is_empty() {
                active_use_atoms.push(atom.clone());
            }
            active_pos_atoms.push((Some(*parent_sid), parent_label.clone(), atom.clone()));
        }
    }

    let policy = provider.request.effective_autounmask_policy();
    // Strict USE-only probe policy: `H` qualifies ONLY when USE-dep/REQUIRED_USE
    // flips alone make `H` completely valid (zero mask/keyword/license gaps,
    // including under post-flip USE).
    let probe_policy = EffectiveAutounmaskPolicy {
        enabled: true,
        allow_unmasks: false,
        allow_unstable_keywords: false,
        allow_missing_keywords: false,
        allow_license: false,
        allow_use: true,
        unrestricted_atoms: policy.unrestricted_atoms,
        keep_masks: true,
        keep_keywords: true,
        license_disabled_by_flag: false,
        use_disabled_by_flag: false,
    };

    let mut hits: Vec<InvalidUseHit> = Vec::new();
    for key in &sorted_slots {
        let (sid, cur_meta) = &selected_by_slot[key];
        if cur_meta.is_vdb && !cur_meta.vdb_disposition.prefers_upgrade_ver() {
            continue;
        }
        let (cpn, slot) = key;

        // Gather higher-version visible unbuilt repo ebuilds in the SAME `(cpn, slot)`.
        let mut higher: Vec<(usize, Rc<CandidateMeta>)> = provider
            .visible_repo_candidates(cpn, Some(slot))
            .filter(|(_, m)| m.cpv.version > cur_meta.cpv.version)
            .collect();
        if higher.is_empty() {
            continue;
        }
        higher.sort_by(|(_, a), (_, b)| {
            b.cpv
                .version
                .cmp(&a.cpv.version)
                .then_with(|| b.repo_priority.cmp(&a.repo_priority))
                .then_with(|| b.repo.cmp(&a.repo))
        });

        // Collect active positive atoms constraining this selected `(cpn, slot)`.
        let slot_atoms: Vec<(&str, &GroundedAtom)> = active_pos_atoms
            .iter()
            .filter(|(psid, _, atom)| {
                if *psid == Some(*sid) || atom.cpn != *cpn || !cur_meta.matches_atom(atom) {
                    return false;
                }
                // Skip unslotted atoms already satisfied by another selected slot.
                if atom.slot.as_ref().and_then(SlotDep::slot).is_none()
                    && selected_by_cpn.get(cpn).is_some_and(|list| {
                        list.iter()
                            .any(|(osid, om)| *osid != *sid && om.matches_atom(atom))
                    })
                {
                    return false;
                }
                true
            })
            .map(|(_, label, atom)| (label.as_str(), atom))
            .collect();
        if slot_atoms.is_empty() {
            continue;
        }

        for (repo_idx, h_meta) in higher {
            if let Some(hit) = evaluate_higher_candidate(
                provider,
                *sid,
                cur_meta,
                repo_idx,
                &h_meta,
                &slot_atoms,
                &selected_by_slot,
                &selected_by_cpn,
                &active_pos_atoms,
                &active_blockers,
                &solved.resolved_deps,
                probe_policy,
            ) {
                hits.push(hit);
                break;
            }
        }
    }

    if hits.is_empty() {
        return Ok(());
    }

    // Per-hit sibling-USE contradiction filtering: discard any hit whose
    // proposed `package.use` flips contradict an active sibling USE constraint
    // (or fail merged `REQUIRED_USE`/license/attr re-verification) BEFORE
    // combining hits, so one contradictory hit can neither wipe out unrelated
    // valid hits nor emit a bogus `SkippedUpdate` advising an impossible edit.
    hits.retain(|hit| {
        hit_is_sibling_consistent(provider, &active_use_atoms, &hit.plan, probe_policy)
    });
    if hits.is_empty() {
        return Ok(());
    }

    if policy.enabled && policy.allow_use {
        let mut acc = ConflictAcc {
            saw_use: true,
            ..ConflictAcc::default()
        };
        acc.reasons.insert(4);
        let mut explanation_lines = Vec::with_capacity(hits.len());
        let mut results = Vec::with_capacity(hits.len());
        for hit in &hits {
            let h_atom = format!("={}", hit.h_meta.cpv);
            acc.summary_subjects.insert(h_atom.clone());
            let parents_str: Vec<&str> = hit.parents.iter().map(String::as_str).collect();
            explanation_lines.push(format!(
                "Refusing silent downgrade from {h_atom} to ={} in {}:{} (blocked solely by USE config [{}]; required by {} via {})",
                hit.cur_meta.cpv,
                hit.cpn,
                hit.slot,
                hit.flags.join(" "),
                parents_str.join(", "),
                hit.failed_atoms.join(", ")
            ));
            results.push(FixResult::Fixable(hit.plan.clone()));
        }

        let combined = and_results(results);
        let (mut plan, mut has_unfixable_conjunctive, withheld_license_conflict) = match combined {
            FixResult::Fixable(plan) => (plan, false, false),
            FixResult::Unfixable {
                has_conjunctive_unfixable,
                withheld_license,
                diag_plan,
            } => (diag_plan, has_conjunctive_unfixable, withheld_license),
        };
        inject_sibling_use_contradictions(provider, &active_use_atoms, &mut plan);
        let raw_explanation = explanation_lines.join("\n");
        let report = finalize_conflict_report(
            provider,
            acc,
            plan,
            &mut has_unfixable_conjunctive,
            withheld_license_conflict,
            &raw_explanation,
            "",
        );
        // Only abort if merged verification produced concrete `package.use`
        // changes; if cross-hit merging contradicted, keep the valid fixed-USE
        // plan WITHOUT falling through to emit a bogus `SkippedUpdate`.
        if !report.has_unfixable_conjunctive
            && report
                .config_changes
                .iter()
                .any(|c| matches!(c, ConfigChange::Use { .. }))
        {
            return Err(Box::new(report));
        }
        return Ok(());
    }

    let withheld_by = if !policy.enabled {
        "--autounmask=n"
    } else if provider.request.binpkg_respect_use == Some(true) {
        "--binpkg-respect-use=y"
    } else if policy.use_disabled_by_flag {
        "--autounmask-use=n"
    } else {
        "USE configuration"
    };
    for hit in hits {
        let flags_str = hit.flags.join(" ");
        let parents_joined = hit.parents.into_iter().collect::<Vec<_>>().join(", ");
        solved.invalid_use_skipped.push(SkippedUpdate {
            cp_slot: format!("{}:{}", hit.cpn, hit.slot),
            selected: hit.cur_meta.cpv.to_string(),
            skipped: hit.h_meta.cpv.to_string(),
            reason: format!(
                "higher version skipped solely due to USE configuration ({withheld_by}); set {flags_str} in package.use"
            ),
            required_atom: hit.failed_atoms.into_iter().next(),
            candidates: vec![format!(
                "={} {} (required by {})",
                hit.h_meta.cpv, flags_str, parents_joined
            )],
        });
    }
    Ok(())
}

fn hit_is_sibling_consistent(
    provider: &PortageProvider<'_>,
    active_use_atoms: &[GroundedAtom],
    hit_plan: &FixPlan,
    probe_policy: EffectiveAutounmaskPolicy,
) -> bool {
    let mut plan = hit_plan.clone();
    inject_sibling_use_contradictions(provider, active_use_atoms, &mut plan);
    let raw_changes: Vec<ConfigChange> = plan.fixes.iter().map(|f| f.change.clone()).collect();
    let Ok(normalized) = normalize_config_changes(raw_changes) else {
        return false;
    };
    if normalized.is_empty()
        || !normalized
            .iter()
            .all(|c| matches!(c, ConfigChange::Use { .. }))
    {
        return false;
    }
    if detect_cross_atom_use_contradiction(
        provider,
        &plan.fixes,
        &plan.locked_use_constraints,
        &normalized,
    )
    .is_some()
    {
        return false;
    }
    verify_merged_use_changes(provider, &plan.fixes, &normalized, probe_policy).is_none()
}

#[allow(clippy::too_many_arguments)]
fn evaluate_higher_candidate(
    provider: &PortageProvider<'_>,
    cur_sid: SolvableId,
    cur_meta: &Rc<CandidateMeta>,
    repo_idx: usize,
    h_meta: &Rc<CandidateMeta>,
    slot_atoms: &[(&str, &GroundedAtom)],
    selected_by_slot: &HashMap<(Cpn, String), (SolvableId, Rc<CandidateMeta>)>,
    selected_by_cpn: &HashMap<Cpn, Vec<(SolvableId, Rc<CandidateMeta>)>>,
    active_pos_atoms: &[(Option<SolvableId>, String, GroundedAtom)],
    active_blockers: &[(SolvableId, GroundedAtom)],
    resolved_deps: &HashMap<SolvableId, Vec<(DepClass, GroundedAtom)>>,
    probe_policy: EffectiveAutounmaskPolicy,
) -> Option<InvalidUseHit> {
    let mut failed_atoms: Vec<String> = Vec::new();
    let mut parents: BTreeSet<String> = BTreeSet::new();
    let mut all_use_deps: Vec<GroundedUseDep> = Vec::new();

    for &(parent_label, atom) in slot_atoms {
        // Must match `H` on version, slot/sub-slot, and repository pins.
        if !h_meta.matches_atom_ignoring_use(atom) {
            return None;
        }
        all_use_deps.extend(atom.use_deps.iter().cloned());
        if !atom.matches_use(&h_meta.eff_use.iuse_effective, &h_meta.eff_use.enabled) {
            let s = atom.to_string();
            if !failed_atoms.contains(&s) {
                failed_atoms.push(s);
            }
            parents.insert(parent_label.to_owned());
        }
    }
    if failed_atoms.is_empty() {
        return None;
    }

    let use_reason = format!("required by {}", failed_atoms.join(", "));
    let FixResult::Fixable(plan) = inspect_repo_pkg_gaps(
        provider,
        repo_idx,
        &all_use_deps,
        None,
        Some(use_reason),
        None,
        probe_policy,
    ) else {
        return None;
    };
    if plan.fixes.is_empty()
        || !plan.withheld_licenses.is_empty()
        || !plan
            .fixes
            .iter()
            .all(|f| matches!(f.change, ConfigChange::Use { .. }))
    {
        return None;
    }

    let mut post_enabled = h_meta.eff_use.enabled.clone();
    let mut flags_set: BTreeSet<String> = BTreeSet::new();
    for f in &plan.fixes {
        if let ConfigChange::Use { flags, .. } = &f.change {
            for flag in flags {
                flags_set.insert(flag.clone());
                if let Some(neg) = flag.strip_prefix('-') {
                    post_enabled.remove(neg);
                } else {
                    post_enabled.insert(flag.strip_prefix('+').unwrap_or(flag).to_owned());
                }
            }
        }
    }
    if !slot_atoms
        .iter()
        .all(|(_, a)| a.matches_use(&h_meta.eff_use.iuse_effective, &post_enabled))
    {
        return None;
    }

    let mut h_post_meta = (**h_meta).clone();
    h_post_meta.eff_use.enabled = post_enabled;

    let cpn = h_post_meta.cpv.cpn();
    let slot = h_post_meta.slot.slot.clone();

    // 1. Active reverse blockers from selected solvables and kept VDB packages.
    if active_blockers
        .iter()
        .any(|(bsid, b)| *bsid != cur_sid && h_post_meta.matches_atom(b))
    {
        return None;
    }
    if let Some(revs) = provider.vdb_reverse_blockers.get(&cpn) {
        for rev in revs {
            let vm = provider.cached_vdb_meta(rev.vdb_idx);
            let vkey = (vm.cpv.cpn(), vm.slot.slot.clone());
            if vkey.0 == cpn && vkey.1 == slot {
                continue;
            }
            let replaced = selected_by_slot.get(&vkey).is_some_and(|(_, m)| !m.is_vdb);
            if !replaced && h_post_meta.matches_atom(&rev.atom) {
                return None;
            }
        }
    }

    // 2. Kept-VDB sub-slot holdbacks and non-USE kept-VDB reverse constraints.
    if has_kept_vdb_holdback(
        provider,
        cur_meta,
        &h_post_meta,
        selected_by_slot,
        resolved_deps,
    ) {
        return None;
    }

    // 3. Direct dependencies (incl. `BROOT`) and forward blockers of `H` under `post_enabled`.
    if !direct_deps_and_blockers_ok(
        provider,
        repo_idx,
        cur_sid,
        &h_post_meta,
        selected_by_slot,
        selected_by_cpn,
        active_pos_atoms,
    ) {
        return None;
    }

    Some(InvalidUseHit {
        cpn,
        slot,
        cur_meta: Rc::clone(cur_meta),
        h_meta: Rc::clone(h_meta),
        plan,
        flags: flags_set.into_iter().collect(),
        failed_atoms,
        parents,
    })
}
