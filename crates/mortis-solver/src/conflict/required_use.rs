//! Post-selection `REQUIRED_USE` validation & structured autounmask conflict
//! reporting, matching Portage `_emerge/depgraph.py:3637-3668` (checking
//! `REQUIRED_USE` after package selection and `|| ( ... )` choice).

use std::collections::{BTreeSet, HashMap};

use mortis_plan::ConflictReport;
use resolvo::SolvableId;

use super::fixability::inject_sibling_use_contradictions;
use super::gaps::{FixResult, and_results, inspect_repo_pkg_gaps};
use super::{ConflictAcc, finalize_conflict_report};
use crate::model::{GroundedAtom, GroundedUseDep};
use crate::provider::{PortageProvider, SolveOutput};

/// Builds a structured [`ConflictReport`] when one or more selected source
/// ebuilds in `solved` fail `REQUIRED_USE`, honoring incoming USE-dep locks
/// from selected parents and sibling USE constraints across the resolved graph.
pub(crate) fn build_required_use_conflict_report(
    provider: &PortageProvider<'_>,
    solved: &SolveOutput,
    failing_ebuilds: &[(SolvableId, usize)],
) -> ConflictReport {
    let failing_set: HashMap<SolvableId, usize> = failing_ebuilds.iter().copied().collect();
    let mut incoming_use: HashMap<SolvableId, Vec<GroundedUseDep>> = HashMap::new();
    let mut parents: HashMap<SolvableId, BTreeSet<String>> = HashMap::new();
    let mut active_use_atoms: Vec<GroundedAtom> = Vec::new();

    let mut record_atom = |atom: &GroundedAtom, parent_label: &str| {
        if atom.blocker.is_blocker() || provider.is_grounded_provided(atom) {
            return;
        }
        if !atom.use_deps.is_empty() {
            active_use_atoms.push(atom.clone());
        }
        for &sid in failing_set.keys() {
            let Some(meta) = solved.metas.get(&sid) else {
                continue;
            };
            if meta.cpv.cpn() == atom.cpn && meta.matches_atom(atom) {
                parents
                    .entry(sid)
                    .or_default()
                    .insert(parent_label.to_owned());
                if !atom.use_deps.is_empty() {
                    incoming_use
                        .entry(sid)
                        .or_default()
                        .extend(atom.use_deps.iter().cloned());
                }
            }
        }
    };

    for atom in &provider.root_positive_atoms {
        record_atom(atom, "@selected / target");
    }
    for (&parent_sid, deps) in &solved.resolved_deps {
        let Some(parent_meta) = solved.metas.get(&parent_sid) else {
            continue;
        };
        let parent_label = format!("={}", parent_meta.cpv);
        for (_, atom) in deps {
            record_atom(atom, &parent_label);
        }
    }

    let allow_license = provider.request.autounmask_license != Some(false);
    let mut acc = ConflictAcc {
        saw_use: true,
        ..ConflictAcc::default()
    };
    acc.reasons.insert(4);

    let mut results = Vec::with_capacity(failing_ebuilds.len());
    let mut explanation_lines = Vec::with_capacity(failing_ebuilds.len());

    let mut sorted_failing = failing_ebuilds.to_vec();
    sorted_failing.sort_by(|(_, a), (_, b)| {
        let pa = &provider.data().repos.packages[*a];
        let pb = &provider.data().repos.packages[*b];
        pa.cpv.cmp(&pb.cpv).then_with(|| pa.repo.cmp(&pb.repo))
    });

    for &(sid, repo_idx) in &sorted_failing {
        let pkg = &provider.data().repos.packages[repo_idx];
        let cm = provider.cached_repo_meta(repo_idx);
        let expr = cm
            .required_use_failure
            .as_deref()
            .unwrap_or(pkg.required_use.as_str());
        let atom_cpv = format!("={}", pkg.cpv);
        acc.summary_subjects.insert(atom_cpv.clone());

        let active_explicit: Vec<&str> = pkg
            .iuse
            .iter()
            .map(|e| e.flag.as_str())
            .filter(|f| cm.eff_use.enabled.contains(*f))
            .collect();
        let active_str = if active_explicit.is_empty() {
            "(none)".to_owned()
        } else {
            active_explicit.join(" ")
        };
        let req_by = parents
            .get(&sid)
            .filter(|p| !p.is_empty())
            .map(|p| {
                format!(
                    " (required by {})",
                    p.iter().cloned().collect::<Vec<_>>().join(", ")
                )
            })
            .unwrap_or_default();
        explanation_lines.push(format!(
            "REQUIRED_USE unsatisfied for {atom_cpv}{req_by}: \"{expr}\" (active USE: {active_str})"
        ));

        let extra_use = incoming_use.get(&sid).map(Vec::as_slice).unwrap_or(&[]);
        results.push(inspect_repo_pkg_gaps(
            provider,
            repo_idx,
            extra_use,
            None,
            None,
            None,
            allow_license,
        ));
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
    finalize_conflict_report(
        provider,
        acc,
        plan,
        &mut has_unfixable_conjunctive,
        withheld_license_conflict,
        &raw_explanation,
        "",
    )
}
