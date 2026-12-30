//! Deterministic AND/OR candidate/branch fixability algebra (`FixPlan`,
//! `FixResult`, `and_results`, `or_results`) used by conflict gap inspection.

use std::cmp::Ordering;

use mortis_plan::{ConfigChange, LicenseAlternative};
use mortis_pms::Cpv;

use crate::model::GroundedAtom;

/// Tie-breaker ranking concrete candidates in the same slot (higher version,
/// higher repo priority, then lexically later repository name matching
/// Portage `portage/repository/config.py:1210-1212`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct CandidateSortKey {
    pub(super) version: mortis_pms::Version,
    pub(super) repo_priority: i32,
    pub(super) repo: String,
}

impl CandidateSortKey {
    /// Returns `Ordering::Less` when `self` is preferred over `other`.
    pub(super) fn cmp_preferred(&self, other: &Self) -> Ordering {
        other
            .version
            .cmp(&self.version)
            .then_with(|| other.repo_priority.cmp(&self.repo_priority))
            .then_with(|| other.repo.cmp(&self.repo))
    }
}

/// One structured [`ConfigChange`] paired with candidate context for ranking,
/// cross-atom contradiction checks, and human diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct PlannedFix {
    pub(super) change: ConfigChange,
    pub(super) target_cpv: Option<Cpv>,
    pub(super) is_wildcard_keyword: bool,
    pub(super) summary_subject: Option<String>,
}

/// A license change withheld by `--autounmask-license=n`, preserved solely for
/// human-readable `config_fixes` / `hints` (never added to `config_changes`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct WithheldLicenseFix {
    pub(super) atom: String,
    pub(super) licenses: Vec<String>,
}

/// Accumulated structured changes, withheld license diagnostics, and license
/// disjunction alternatives along a candidate/branch evaluation path.
#[derive(Debug, Clone, Default)]
pub(super) struct FixPlan {
    pub(super) fixes: Vec<PlannedFix>,
    pub(super) withheld_licenses: Vec<WithheldLicenseFix>,
    pub(super) license_alternatives: Vec<LicenseAlternative>,
    pub(super) extra_hints: Vec<String>,
    /// Required USE flag polarities `(cpv, flag, enabled)` locked by incoming
    /// USE-dep constraints on selected candidates (including flags already in
    /// the desired state, so contradictory conjuncts like `[ssl]` + `[-ssl]`
    /// are caught even on excluded candidates).
    pub(super) locked_use_constraints: Vec<(Cpv, String, bool)>,
    /// Positive conjunctive atoms active on the chosen path (used to detect
    /// guaranteed same-slot `SlotConflict` across sibling conjuncts even when
    /// CDCL stopped on an earlier fixable UNSAT core).
    pub(super) conj_positive_atoms: Vec<GroundedAtom>,
    pub(super) selected_candidate_rank: Option<CandidateSortKey>,
}

impl FixPlan {
    pub(super) fn extend(&mut self, other: Self) {
        self.fixes.extend(other.fixes);
        self.withheld_licenses.extend(other.withheld_licenses);
        self.license_alternatives.extend(other.license_alternatives);
        self.extra_hints.extend(other.extra_hints);
        self.locked_use_constraints
            .extend(other.locked_use_constraints);
        self.conj_positive_atoms.extend(other.conj_positive_atoms);
        if self.selected_candidate_rank.is_none() {
            self.selected_candidate_rank = other.selected_candidate_rank;
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.fixes.is_empty() && self.withheld_licenses.is_empty()
    }

    fn needs_changes(&self) -> bool {
        !self.fixes.is_empty()
    }

    fn unmask_count(&self) -> usize {
        self.fixes
            .iter()
            .filter(|f| matches!(f.change, ConfigChange::Unmask { .. }))
            .count()
    }

    fn wildcard_keyword_count(&self) -> usize {
        self.fixes.iter().filter(|f| f.is_wildcard_keyword).count()
    }

    fn license_count(&self) -> usize {
        self.fixes
            .iter()
            .filter(|f| matches!(f.change, ConfigChange::License { .. }))
            .count()
    }

    fn cmp_preferred(
        &self,
        other: &Self,
        idx_a: usize,
        idx_b: usize,
        compare_candidates: bool,
    ) -> Ordering {
        self.needs_changes()
            .cmp(&other.needs_changes())
            .then_with(|| self.unmask_count().cmp(&other.unmask_count()))
            .then_with(|| {
                self.wildcard_keyword_count()
                    .cmp(&other.wildcard_keyword_count())
            })
            .then_with(|| self.license_count().cmp(&other.license_count()))
            .then_with(|| self.fixes.len().cmp(&other.fixes.len()))
            .then_with(|| {
                if compare_candidates {
                    match (
                        &self.selected_candidate_rank,
                        &other.selected_candidate_rank,
                    ) {
                        (Some(a), Some(b)) => a.cmp_preferred(b),
                        (Some(_), None) => Ordering::Less,
                        (None, Some(_)) => Ordering::Greater,
                        (None, None) => Ordering::Equal,
                    }
                } else {
                    Ordering::Equal
                }
            })
            .then_with(|| idx_a.cmp(&idx_b))
    }
}

/// Outcome of evaluating fixability for one node, requirement, or branch.
#[derive(Debug, Clone)]
pub(super) enum FixResult {
    /// Satisfiable (empty `FixPlan`) or fixable via the collected `FixPlan`.
    Fixable(FixPlan),
    /// Cannot be fixed automatically via `/etc/portage/package.*`.
    Unfixable {
        /// True when a non-license unfixable conflict (`Missing`, `Blocker`,
        /// `SlotConflict`, unfixable `REQUIRED_USE`, etc.) blocks recovery.
        has_conjunctive_unfixable: bool,
        /// True when `--autounmask-license=n` withheld a required license fix.
        withheld_license: bool,
        /// Best-effort diagnostic plan for human hints / `config_fixes`.
        diag_plan: FixPlan,
    },
}

impl FixResult {
    pub(super) fn unfixable_conj() -> Self {
        Self::Unfixable {
            has_conjunctive_unfixable: true,
            withheld_license: false,
            diag_plan: FixPlan::default(),
        }
    }
}

/// Combines conjunctive (`AND`) requirements: ALL must be fixable.
pub(super) fn and_results(results: impl IntoIterator<Item = FixResult>) -> FixResult {
    let mut all_fixable = true;
    let mut has_conj = false;
    let mut withheld_lic = false;
    let mut merged = FixPlan::default();

    for res in results {
        match res {
            FixResult::Fixable(plan) => merged.extend(plan),
            FixResult::Unfixable {
                has_conjunctive_unfixable,
                withheld_license,
                diag_plan,
            } => {
                all_fixable = false;
                has_conj |= has_conjunctive_unfixable;
                withheld_lic |= withheld_license;
                merged.extend(diag_plan);
            }
        }
    }

    if all_fixable {
        FixResult::Fixable(merged)
    } else {
        FixResult::Unfixable {
            has_conjunctive_unfixable: has_conj,
            withheld_license: withheld_lic,
            diag_plan: merged,
        }
    }
}

/// Combines disjunctive (`OR`) alternatives (slot candidates, `AnyOf` branches,
/// or multi-slot `Union` version sets): ANY single fixable branch wins.
pub(super) fn or_results(results: Vec<(usize, FixResult)>, compare_candidates: bool) -> FixResult {
    if results.is_empty() {
        return FixResult::unfixable_conj();
    }

    let mut best_fixable: Option<(usize, FixPlan)> = None;
    let mut unfixables: Vec<(usize, bool, bool, FixPlan)> = Vec::new();

    for (idx, res) in results {
        match res {
            FixResult::Fixable(plan) => {
                let take = best_fixable.as_ref().is_none_or(|(b_idx, b_plan)| {
                    plan.cmp_preferred(b_plan, idx, *b_idx, compare_candidates) == Ordering::Less
                });
                if take {
                    best_fixable = Some((idx, plan));
                }
            }
            FixResult::Unfixable {
                has_conjunctive_unfixable,
                withheld_license,
                diag_plan,
            } => unfixables.push((idx, has_conjunctive_unfixable, withheld_license, diag_plan)),
        }
    }

    if let Some((_, plan)) = best_fixable {
        return FixResult::Fixable(plan);
    }

    let all_have_conj = unfixables.iter().all(|(_, conj, _, _)| *conj);
    let any_withheld = unfixables.iter().any(|(_, _, lic, _)| *lic);

    let best_diag = unfixables
        .into_iter()
        .min_by(|(ia, ca, la, pa), (ib, cb, lb, pb)| {
            let tier = |c: bool, l: bool, p: &FixPlan| -> u8 {
                if !c && l {
                    0
                } else if !p.is_empty() {
                    1
                } else {
                    2
                }
            };
            tier(*ca, *la, pa)
                .cmp(&tier(*cb, *lb, pb))
                .then_with(|| pa.cmp_preferred(pb, *ia, *ib, compare_candidates))
        })
        .map(|(_, _, _, p)| p)
        .unwrap_or_default();

    FixResult::Unfixable {
        has_conjunctive_unfixable: all_have_conj,
        withheld_license: any_withheld,
        diag_plan: best_diag,
    }
}
