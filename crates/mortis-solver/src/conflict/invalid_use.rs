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
use super::{ConflictAcc, finalize_conflict_report};
use crate::intern::SolvableEntry;
use crate::model::{DepClass, GroundedAtom, GroundedUseDep};
use crate::provider::{CandidateMeta, PortageProvider, SolveOutput};

pub(super) struct InvalidUseCtx<'a> {
    pub(super) provider: &'a PortageProvider<'a>,
    pub(super) selected_by_slot: HashMap<(Cpn, String), (SolvableId, Rc<CandidateMeta>)>,
    pub(super) selected_by_cpn: HashMap<Cpn, Vec<(SolvableId, Rc<CandidateMeta>)>>,
    pub(super) active_pos_atoms: Vec<(Option<SolvableId>, String, GroundedAtom)>,
    pub(super) active_blockers: Vec<(SolvableId, GroundedAtom)>,
    pub(super) active_use_atoms: Vec<GroundedAtom>,
    pub(super) resolved_deps: &'a HashMap<SolvableId, Vec<(DepClass, GroundedAtom)>>,
    pub(super) probe_policy: EffectiveAutounmaskPolicy,
}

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
    if provider.request.binpkg.usepkgonly {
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

    let ctx = InvalidUseCtx {
        provider,
        selected_by_slot,
        selected_by_cpn,
        active_pos_atoms,
        active_blockers,
        active_use_atoms,
        resolved_deps: &solved.resolved_deps,
        probe_policy,
    };

    let mut hits: Vec<InvalidUseHit> = Vec::new();
    for key in &sorted_slots {
        let (sid, cur_meta) = &ctx.selected_by_slot[key];
        let (cpn, slot) = key;
        let allow_higher_ver = !cur_meta.is_vdb || cur_meta.vdb_disposition.prefers_upgrade_ver();
        // Portage bug #350254 (`_wrapped_select_pkg_highest_available_imp`) +
        // `RANK-01`:
        // - Unbuilt `Ebuild`: higher-priority same-version repo ebuild always
        //   outranks a lower-priority ebuild.
        // - `Binpkg`: same-version repo switch applies whenever `--newrepo` is
        //   enabled (without `--newrepo`, `is_binpkg DESC` beats `repo_priority DESC`;
        //   matches Portage `not pkg.installed` when SAT selected a binpkg,
        //   including `-ek --newrepo` and VDB replaced by binpkg without `-u`).
        // - Installed `Vdb`: same-version repo switch applies ONLY under
        //   `-u --newrepo` when the VDB is in update/newrepo scope.
        let allow_same_ver_repo = if cur_meta.is_vdb {
            provider.request.upgrade.update
                && provider.request.upgrade.newrepo
                && (cur_meta.vdb_disposition.prefers_exact_origin()
                    || cur_meta.vdb_disposition.prefers_upgrade_ver())
        } else if cur_meta.is_binpkg {
            provider.request.upgrade.newrepo
        } else {
            true
        };
        if !allow_higher_ver && !allow_same_ver_repo {
            continue;
        }
        // Source-repository priority for same-version repo-priority comparison
        // (Portage bug #350254): `Binpkg::repo_priority` holds binrepo priority
        // (`0` for local, `binrepo_priorities` for remote), and a `Vdb` from a
        // deleted/unconfigured repo has `None` priority (never `0`), so look up
        // `universe.repo_priorities` directly for built candidates.
        let cur_source_prio = if cur_meta.is_vdb || cur_meta.is_binpkg {
            provider
                .universe()
                .repo_priorities
                .get(&cur_meta.repo)
                .copied()
        } else {
            Some(cur_meta.repo_priority)
        };

        // Gather higher-version (or same-version higher-priority repo) visible
        // unbuilt repo ebuilds in the SAME `(cpn, slot)`.
        let mut higher: Vec<(usize, Rc<CandidateMeta>)> = provider
            .visible_repo_candidates(cpn, Some(slot))
            .filter(|(_, m)| {
                (allow_higher_ver && m.cpv.version > cur_meta.cpv.version)
                    || (allow_same_ver_repo
                        && m.cpv.version == cur_meta.cpv.version
                        && cur_source_prio.is_none_or(|cp| m.repo_priority > cp))
            })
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
        let slot_atoms: Vec<(Option<SolvableId>, &str, &GroundedAtom)> = ctx
            .active_pos_atoms
            .iter()
            .filter(|(psid, _, atom)| {
                if *psid == Some(*sid) || atom.cpn != *cpn || !cur_meta.matches_atom(atom) {
                    return false;
                }
                // Skip unslotted atoms already satisfied by another selected slot.
                if atom.slot.as_ref().and_then(SlotDep::slot).is_none()
                    && ctx.selected_by_cpn.get(cpn).is_some_and(|list| {
                        list.iter()
                            .any(|(osid, om)| *osid != *sid && om.matches_atom(atom))
                    })
                {
                    return false;
                }
                true
            })
            .map(|(psid, label, atom)| (*psid, label.as_str(), atom))
            .collect();
        if slot_atoms.is_empty() {
            continue;
        }

        // Check sibling-USE consistency per candidate BEFORE breaking so if a
        // highest candidate `H_high` collides with a sibling constraint (e.g.
        // unrestricted `>=pkg-2.0 flag`), a compatible lower candidate `H_mid`
        // still gets evaluated.
        for (repo_idx, h_meta) in higher {
            if let Some(hit) =
                ctx.evaluate_higher_candidate(*sid, cur_meta, repo_idx, &h_meta, &slot_atoms)
                && ctx.hit_is_sibling_consistent(&hit.plan)
            {
                hits.push(hit);
                break;
            }
        }
    }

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
            let same_ver = hit.h_meta.cpv == hit.cur_meta.cpv;
            let h_label = if same_ver && !hit.h_meta.repo.is_empty() {
                format!("{h_atom}::{}", hit.h_meta.repo)
            } else {
                h_atom.clone()
            };
            let cur_label = if same_ver && !hit.cur_meta.repo.is_empty() {
                format!("={}::{}", hit.cur_meta.cpv, hit.cur_meta.repo)
            } else {
                format!("={}", hit.cur_meta.cpv)
            };
            acc.summary_subjects.insert(h_atom);
            let parents_str: Vec<&str> = hit.parents.iter().map(String::as_str).collect();
            explanation_lines.push(format!(
                "Refusing silent downgrade from {h_label} to {cur_label} in {}:{} (blocked solely by USE config [{}]; required by {} via {})",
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
        inject_sibling_use_contradictions(provider, &ctx.active_use_atoms, &mut plan);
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

    drop(ctx);
    let withheld_by = if !policy.enabled {
        "--autounmask=n"
    } else if provider.request.binpkg.binpkg_respect_use == Some(true) {
        "--binpkg-respect-use=y"
    } else if policy.use_disabled_by_flag {
        "--autounmask-use=n"
    } else {
        "USE configuration"
    };
    for hit in hits {
        let flags_str = hit.flags.join(" ");
        let parents_joined = hit.parents.into_iter().collect::<Vec<_>>().join(", ");
        let h_label = if hit.h_meta.cpv == hit.cur_meta.cpv && !hit.h_meta.repo.is_empty() {
            format!("={}::{}", hit.h_meta.cpv, hit.h_meta.repo)
        } else {
            format!("={}", hit.h_meta.cpv)
        };
        solved.invalid_use_skipped.push(SkippedUpdate {
            cp_slot: format!("{}:{}", hit.cpn, hit.slot),
            selected: hit.cur_meta.cpv.to_string(),
            skipped: hit.h_meta.cpv.to_string(),
            reason: format!(
                "higher version skipped solely due to USE configuration ({withheld_by}); set {flags_str} in package.use"
            ),
            required_atom: hit.failed_atoms.into_iter().next(),
            candidates: vec![format!("{h_label} {flags_str} (required by {parents_joined})")],
        });
    }
    Ok(())
}

impl InvalidUseCtx<'_> {
    fn hit_is_sibling_consistent(&self, hit_plan: &FixPlan) -> bool {
        let mut plan = hit_plan.clone();
        inject_sibling_use_contradictions(self.provider, &self.active_use_atoms, &mut plan);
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
            self.provider,
            &plan.fixes,
            &plan.locked_use_constraints,
            &normalized,
        )
        .is_some()
        {
            return false;
        }
        verify_merged_use_changes(self.provider, &plan.fixes, &normalized, self.probe_policy)
            .is_none()
    }

    fn evaluate_higher_candidate(
        &self,
        cur_sid: SolvableId,
        cur_meta: &Rc<CandidateMeta>,
        repo_idx: usize,
        h_meta: &Rc<CandidateMeta>,
        slot_atoms: &[(Option<SolvableId>, &str, &GroundedAtom)],
    ) -> Option<InvalidUseHit> {
        let mut failed_atoms: Vec<String> = Vec::new();
        let mut parents: BTreeSet<String> = BTreeSet::new();
        let mut all_use_deps: Vec<GroundedUseDep> = Vec::new();
        let mut subslot_vdb_parents: Vec<usize> = Vec::new();
        let cur_slot = cur_meta.slot.slot.as_str();

        for &(parent_sid, parent_label, atom) in slot_atoms {
            // Must match `H` on version, slot/sub-slot, and repository pins.
            // Exception: a bound `:=` sub-slot atom from a kept selected `Vdb`
            // consumer on the same main slot is checked ignoring its bound
            // sub-slot here and verified rebuildable onto `h_post_meta` below.
            if !h_meta.matches_atom_ignoring_use(atom) {
                if let Some(psid) = parent_sid
                    && let SolvableEntry::Vdb { vdb_idx, .. } = self.provider.solvable_entry(psid)
                    && let Some(SlotDep::SlotSubslotEqual(dep_slot, _)) = &atom.slot
                    && dep_slot == cur_slot
                {
                    let mut stripped = atom.clone();
                    stripped.slot = Some(SlotDep::Exact(dep_slot.clone(), None));
                    if !h_meta.matches_atom_ignoring_use(&stripped) {
                        return None;
                    }
                    if !subslot_vdb_parents.contains(&vdb_idx) {
                        subslot_vdb_parents.push(vdb_idx);
                    }
                } else {
                    return None;
                }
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
            self.provider,
            repo_idx,
            &all_use_deps,
            None,
            Some(use_reason),
            None,
            self.probe_policy,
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
            .all(|(_, _, a)| a.matches_use(&h_meta.eff_use.iuse_effective, &post_enabled))
        {
            return None;
        }

        let mut h_post_meta = (**h_meta).clone();
        h_post_meta.eff_use.enabled = post_enabled;

        if subslot_vdb_parents.iter().any(|&vdb_idx| {
            !self
                .provider
                .vdb_replacement_accepts_candidate(vdb_idx, &h_post_meta)
        }) {
            return None;
        }

        let cpn = h_post_meta.cpv.cpn();
        let slot = h_post_meta.slot.slot.clone();

        // 1. Active reverse blockers from selected solvables and kept VDB packages.
        if self.is_blocked_by_active_or_vdb(cur_sid, &h_post_meta, &h_post_meta) {
            return None;
        }

        // 2. Kept-VDB sub-slot holdbacks and non-USE kept-VDB reverse constraints.
        if self.has_kept_vdb_holdback(cur_meta, &h_post_meta) {
            return None;
        }

        // 3. Direct dependencies (incl. `BROOT`) and forward blockers of `H` under `post_enabled`.
        if !self.direct_deps_and_blockers_ok(repo_idx, cur_sid, &h_post_meta) {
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
}
