//! Single-pass multi-gap visibility extraction and deterministic AND/OR
//! candidate/branch fixability algebra.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use mortis_plan::{ConfigChange, LicenseAlternative, UseContradiction};
use mortis_pms::{Blocker, Cpv};
use mortis_store::use_eval::PkgMeta;
use resolvo::{NameId, SolvableId};

use super::checks::{FILE_LICENSE, FILE_USE, keyword_fix_note, use_fix_target_spec_for_cpv};
use super::license::{analyze_license_gaps, format_license_alt_hint, suggest_required_use_fix};
use crate::intern::SolvableEntry;
use crate::model::{ExclusionTag, GroundedAtom, GroundedUseDep};
use crate::provider::PortageProvider;

/// Tie-breaker ranking concrete candidates in the same slot (higher version,
/// higher repo priority, lexicographically smaller repo name wins).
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
            .then_with(|| self.repo.cmp(&other.repo))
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

/// Inspects ALL visibility and USE-dep gaps on a `SolvableId` in one pass.
pub(super) fn inspect_solvable_gaps(
    provider: &PortageProvider<'_>,
    sid: SolvableId,
    extra_use_deps: &[GroundedUseDep],
    use_atom_override: Option<String>,
    use_reason: Option<String>,
    graph_excl: Option<&ExclusionTag>,
    allow_license: bool,
) -> FixResult {
    match provider.solvable_entry(sid) {
        SolvableEntry::Ebuild { repo_idx, .. } => inspect_repo_pkg_gaps(
            provider,
            repo_idx,
            extra_use_deps,
            use_atom_override,
            use_reason,
            graph_excl,
            allow_license,
        ),
        SolvableEntry::Binpkg { binpkg_idx, .. } => inspect_binpkg_gaps(
            provider,
            binpkg_idx,
            extra_use_deps,
            graph_excl,
            allow_license,
        ),
        SolvableEntry::Vdb { .. } | SolvableEntry::AnyOfBranch { .. } => {
            FixResult::unfixable_conj()
        }
    }
}

/// Extracts `package.mask` and `ACCEPT_KEYWORDS` gaps for `pkg_meta` into `plan`,
/// returning `true` if either gap was present.
fn collect_mask_and_keyword_gaps(
    provider: &PortageProvider<'_>,
    pkg_meta: &PkgMeta<'_>,
    atom_cpv: &str,
    plan: &mut FixPlan,
) -> bool {
    let mut found = false;
    if let Some(mask) = provider.evaluator().check_mask(pkg_meta) {
        found = true;
        plan.fixes.push(PlannedFix {
            change: ConfigChange::Unmask {
                atom: atom_cpv.to_owned(),
                reason: Some(format!("masked by {}", mask.atom)),
            },
            target_cpv: Some(pkg_meta.cpv.clone()),
            is_wildcard_keyword: false,
            summary_subject: Some(atom_cpv.to_owned()),
        });
    }
    if let Err(kw) = provider.evaluator().check_keywords(pkg_meta) {
        found = true;
        let host_arch = provider.host_arch();
        let (tok, is_wildcard) = ExclusionTag::host_keyword_for(&kw.missing_keywords, host_arch);
        let note = keyword_fix_note(&kw.missing_keywords, host_arch, is_wildcard);
        plan.fixes.push(PlannedFix {
            change: ConfigChange::Keyword {
                atom: atom_cpv.to_owned(),
                keyword: tok.clone(),
                reason: Some(note),
            },
            target_cpv: Some(pkg_meta.cpv.clone()),
            is_wildcard_keyword: is_wildcard,
            summary_subject: Some(format!("{atom_cpv} ({tok})")),
        });
    }
    found
}

/// Extracts `LICENSE` gaps (including `|| ( LicA LicB )` alternatives and
/// `--autounmask-license=n` withholding), returning `(has_license_gap, withheld)`.
fn collect_license_gap(
    provider: &PortageProvider<'_>,
    pkg_meta: &PkgMeta<'_>,
    atom_cpv: &str,
    enabled_use: &BTreeSet<String>,
    allow_license: bool,
    plan: &mut FixPlan,
) -> (bool, bool) {
    let Some(lic_gap) = analyze_license_gaps(&provider.data().config, pkg_meta, enabled_use) else {
        return (false, false);
    };
    for alt in &lic_gap.alternatives {
        plan.extra_hints.push(format_license_alt_hint(alt));
    }
    plan.license_alternatives.extend(lic_gap.alternatives);
    if allow_license {
        let subject = format!("{atom_cpv} ({})", lic_gap.licenses.join(", "));
        plan.fixes.push(PlannedFix {
            change: ConfigChange::License {
                atom: atom_cpv.to_owned(),
                licenses: lic_gap.licenses,
                reason: Some("accept required license(s)".to_owned()),
            },
            target_cpv: Some(pkg_meta.cpv.clone()),
            is_wildcard_keyword: false,
            summary_subject: Some(subject),
        });
        (true, false)
    } else {
        plan.extra_hints.push(format!(
            "License acceptance for {atom_cpv} ({}) was withheld by --autounmask-license=n; configure {FILE_LICENSE} or ACCEPT_LICENSE manually",
            lic_gap.licenses.join(" ")
        ));
        plan.withheld_licenses.push(WithheldLicenseFix {
            atom: atom_cpv.to_owned(),
            licenses: lic_gap.licenses,
        });
        (true, true)
    }
}

/// Single-pass multi-gap inspection on a repository ebuild (`Masked` +
/// `Keyword` + `USE-dep` + `RequiredUse` + `License`).
pub(super) fn inspect_repo_pkg_gaps(
    provider: &PortageProvider<'_>,
    repo_idx: usize,
    extra_use_deps: &[GroundedUseDep],
    use_atom_override: Option<String>,
    use_reason: Option<String>,
    graph_excl: Option<&ExclusionTag>,
    allow_license: bool,
) -> FixResult {
    if provider.request.usepkgonly
        || matches!(
            graph_excl,
            Some(
                ExclusionTag::InvalidMetadata { .. }
                    | ExclusionTag::UsepkgOnly
                    | ExclusionTag::ForceRebuild { .. }
            )
        )
    {
        return FixResult::unfixable_conj();
    }

    let pkg = &provider.data().repos.packages[repo_idx];
    let cm = provider.cached_repo_meta(repo_idx);
    let pkg_meta = PkgMeta::from(pkg);
    let atom_cpv = format!("={}", pkg.cpv);

    let mut plan = FixPlan {
        selected_candidate_rank: Some(CandidateSortKey {
            version: pkg.cpv.version.clone(),
            repo_priority: cm.repo_priority,
            repo: pkg.repo.clone(),
        }),
        ..Default::default()
    };

    // 1. Apply any incoming USE-dep constraints, verifying mutability.
    let mut post_enabled = cm.eff_use.enabled.clone();
    let mut locked_flags = BTreeSet::new();
    let mut use_dep_flips: BTreeMap<String, bool> = BTreeMap::new();
    let mut unfixable_conj = false;

    for u in extra_use_deps {
        if cm.eff_use.iuse_effective.contains(&u.flag) {
            if let Some(req_val) = u.required {
                if use_dep_flips
                    .get(&u.flag)
                    .is_some_and(|&prev| prev != req_val)
                {
                    plan.extra_hints.push(
                        UseContradiction {
                            atom: atom_cpv,
                            flag: u.flag.clone(),
                        }
                        .to_string(),
                    );
                    return FixResult::Unfixable {
                        has_conjunctive_unfixable: true,
                        withheld_license: false,
                        diag_plan: plan,
                    };
                }
                let currently_on = post_enabled.contains(&u.flag);
                if currently_on != req_val {
                    if (req_val && cm.eff_use.masked.contains(&u.flag))
                        || (!req_val && cm.eff_use.forced.contains(&u.flag))
                    {
                        return FixResult::unfixable_conj();
                    }
                    use_dep_flips.insert(u.flag.clone(), req_val);
                    if req_val {
                        post_enabled.insert(u.flag.clone());
                    } else {
                        post_enabled.remove(&u.flag);
                    }
                }
                locked_flags.insert(u.flag.clone());
                plan.locked_use_constraints
                    .push((pkg.cpv.clone(), u.flag.clone(), req_val));
            }
        } else if !u
            .default
            .is_some_and(|def| u.required.is_none_or(|req| def == req))
        {
            return FixResult::unfixable_conj();
        }
    }

    // 2. Check package.mask and ACCEPT_KEYWORDS.
    let mut has_visibility_gap =
        collect_mask_and_keyword_gaps(provider, &pkg_meta, &atom_cpv, &mut plan);

    // 3. Check REQUIRED_USE under post_enabled (keeping locked USE-dep flags fixed).
    let mut ru_flips: Vec<String> = Vec::new();
    let mut ru_reason: Option<String> = None;
    if !pkg.required_use.trim().is_empty() {
        match pkg.parse_required_use() {
            Ok(req_expr) => {
                if provider
                    .evaluator()
                    .check_required_use(&pkg.eapi, &req_expr, &pkg.required_use, &post_enabled)
                    .is_err()
                {
                    if let Some(flips) = suggest_required_use_fix(
                        &pkg.eapi,
                        &pkg.required_use,
                        &cm.eff_use,
                        &post_enabled,
                        &locked_flags,
                    ) {
                        for tok in &flips {
                            if let Some(neg) = tok.strip_prefix('-') {
                                post_enabled.remove(neg);
                            } else {
                                post_enabled.insert(tok.clone());
                            }
                        }
                        ru_flips = flips;
                        ru_reason = Some(format!("satisfies REQUIRED_USE: {}", pkg.required_use));
                    } else {
                        unfixable_conj = true;
                        plan.extra_hints.push(format!(
                            "Adjust USE flags for {atom_cpv} in {FILE_USE} to satisfy REQUIRED_USE ({})",
                            pkg.required_use
                        ));
                    }
                }
            }
            Err(_) => unfixable_conj = true,
        }
    }

    // 4. Check LICENSE under post_enabled.
    let (has_lic, withheld_license) = collect_license_gap(
        provider,
        &pkg_meta,
        &atom_cpv,
        &post_enabled,
        allow_license,
        &mut plan,
    );
    has_visibility_gap |= has_lic;

    // 5. Emit merged USE-dep + REQUIRED_USE flags on the candidate.
    if !use_dep_flips.is_empty() || !ru_flips.is_empty() {
        let mut flags_set = BTreeSet::new();
        for (flag, on) in &use_dep_flips {
            flags_set.insert(if *on {
                flag.clone()
            } else {
                format!("-{flag}")
            });
        }
        for tok in ru_flips {
            flags_set.insert(tok);
        }
        let target_use_atom = if !has_visibility_gap && !use_dep_flips.is_empty() {
            use_atom_override.unwrap_or_else(|| atom_cpv.clone())
        } else {
            atom_cpv.clone()
        };
        let reason = match (
            (!use_dep_flips.is_empty()).then_some(use_reason).flatten(),
            ru_reason,
        ) {
            (Some(a), Some(b)) => Some(format!("{a}; {b}")),
            (Some(a), None) | (None, Some(a)) => Some(a),
            (None, None) => None,
        };
        plan.fixes.push(PlannedFix {
            change: ConfigChange::Use {
                atom: target_use_atom,
                flags: flags_set.into_iter().collect(),
                reason,
            },
            target_cpv: Some(pkg.cpv.clone()),
            is_wildcard_keyword: false,
            summary_subject: Some(atom_cpv),
        });
    }

    if unfixable_conj || withheld_license {
        FixResult::Unfixable {
            has_conjunctive_unfixable: unfixable_conj,
            withheld_license,
            diag_plan: plan,
        }
    } else {
        FixResult::Fixable(plan)
    }
}

/// Single-pass multi-gap inspection on a binary package candidate.
pub(super) fn inspect_binpkg_gaps(
    provider: &PortageProvider<'_>,
    binpkg_idx: usize,
    extra_use_deps: &[GroundedUseDep],
    graph_excl: Option<&ExclusionTag>,
    allow_license: bool,
) -> FixResult {
    if matches!(
        graph_excl,
        Some(
            ExclusionTag::BinpkgUseMismatch { .. }
                | ExclusionTag::BinpkgChangedDeps
                | ExclusionTag::InvalidMetadata { .. }
        )
    ) {
        return FixResult::unfixable_conj();
    }

    let data = provider.data();
    let pkg = &data.binpkgs.packages[binpkg_idx];
    let cm = provider.cached_binpkg_meta(binpkg_idx);

    if !extra_use_deps
        .iter()
        .all(|u| u.matches(&cm.eff_use.iuse_effective, &cm.eff_use.enabled))
    {
        return FixResult::unfixable_conj();
    }
    if provider.should_check_binpkg_use() && cm.binpkg_use_mismatch > 0 {
        return FixResult::unfixable_conj();
    }
    if provider.binpkg_changed_deps_enabled() {
        let live_ebuild = data
            .repos
            .find(
                &pkg.cpv,
                (!pkg.repo.is_empty()).then_some(pkg.repo.as_str()),
            )
            .or_else(|| data.repos.find(&pkg.cpv, None));
        if live_ebuild.is_some_and(|eb| provider.binpkg_deps_differ(pkg, eb, &cm.eff_use.enabled)) {
            return FixResult::unfixable_conj();
        }
    }

    let pkg_meta = PkgMeta::from(pkg);
    let atom_cpv = format!("={}", pkg.cpv);
    let mut plan = FixPlan {
        selected_candidate_rank: Some(CandidateSortKey {
            version: pkg.cpv.version.clone(),
            repo_priority: cm.repo_priority,
            repo: pkg.repo.clone(),
        }),
        ..Default::default()
    };

    collect_mask_and_keyword_gaps(provider, &pkg_meta, &atom_cpv, &mut plan);
    let (_, withheld_license) = collect_license_gap(
        provider,
        &pkg_meta,
        &atom_cpv,
        &cm.eff_use.enabled,
        allow_license,
        &mut plan,
    );

    if withheld_license {
        FixResult::Unfixable {
            has_conjunctive_unfixable: false,
            withheld_license: true,
            diag_plan: plan,
        }
    } else {
        FixResult::Fixable(plan)
    }
}

/// Evaluates an `UnresolvedDependency` atom inside slot `name` across both
/// visible (USE-dep mismatch) and excluded (multi-gap + USE-dep) candidates.
pub(super) fn inspect_atom_unresolved(
    provider: &PortageProvider<'_>,
    name: NameId,
    atom: &GroundedAtom,
    allow_license: bool,
) -> FixResult {
    let sids = provider.slot_candidate_sids(name);
    let mut branch_results = Vec::new();
    let use_reason = Some(format!("required by {atom}"));

    for (idx, sid) in sids.into_iter().enumerate() {
        let Some(meta) = provider.solvable_meta(sid) else {
            continue;
        };
        if !atom.matches_cpv(&meta.cpv)
            || !atom.matches_slot(&meta.slot)
            || !atom.matches_repo((!meta.repo.is_empty()).then_some(meta.repo.as_str()))
        {
            continue;
        }
        let target_spec = use_fix_target_spec_for_cpv(atom, &meta.cpv);
        let res = inspect_solvable_gaps(
            provider,
            sid,
            &atom.use_deps,
            Some(target_spec),
            use_reason.clone(),
            meta.excluded.as_ref(),
            allow_license,
        );
        branch_results.push((idx, res));
    }
    or_results(branch_results, true)
}

/// Evaluates a grounded atom directly against `SolverData` (used by the
/// conjunctive sibling probe for requirements not reached in `ConflictGraph`).
pub(super) fn inspect_atom_candidates(
    provider: &PortageProvider<'_>,
    atom: &GroundedAtom,
    allow_license: bool,
    active_use_atoms: &mut Vec<GroundedAtom>,
) -> FixResult {
    let data = provider.data();

    if atom.blocker.is_blocker() {
        return probe_blocker_atom(provider, atom, allow_license);
    }
    if provider.is_grounded_provided(atom) {
        return FixResult::Fixable(FixPlan::default());
    }

    let vdb_ok = data.vdb.by_cpn.get(&atom.cpn).is_some_and(|idxs| {
        idxs.iter().any(|&vi| {
            !provider.is_vdb_force_rebuilt(vi) && {
                let m = provider.cached_vdb_meta(vi);
                atom.matches_full(
                    &m.cpv,
                    &m.slot,
                    (!m.repo.is_empty()).then_some(m.repo.as_str()),
                    &m.eff_use.iuse_effective,
                    &m.eff_use.enabled,
                )
            }
        })
    });
    let bin_ok = !vdb_ok
        && provider.binpkgs_enabled()
        && data.binpkgs.by_cpn.get(&atom.cpn).is_some_and(|idxs| {
            idxs.iter().any(|&bi| {
                let b = &data.binpkgs.packages[bi];
                (!b.is_remote || provider.remote_binpkgs_enabled()) && {
                    let m = provider.cached_binpkg_meta(bi);
                    m.excluded.is_none()
                        && atom.matches_full(
                            &m.cpv,
                            &m.slot,
                            (!m.repo.is_empty()).then_some(m.repo.as_str()),
                            &m.eff_use.iuse_effective,
                            &m.eff_use.enabled,
                        )
                }
            })
        });
    let repo_ok = !vdb_ok
        && !bin_ok
        && !provider.request.usepkgonly
        && data.repos.by_cpn.get(&atom.cpn).is_some_and(|idxs| {
            idxs.iter().any(|&ri| {
                let m = provider.cached_repo_meta(ri);
                m.excluded.is_none()
                    && atom.matches_full(
                        &m.cpv,
                        &m.slot,
                        Some(&m.repo),
                        &m.eff_use.iuse_effective,
                        &m.eff_use.enabled,
                    )
            })
        });

    if vdb_ok || bin_ok || repo_ok {
        if !atom.use_deps.is_empty() {
            active_use_atoms.push(atom.clone());
        }
        let mut plan = FixPlan::default();
        plan.conj_positive_atoms.push(atom.clone());
        return FixResult::Fixable(plan);
    }

    let mut results = Vec::new();
    let use_reason = Some(format!("required by {atom}"));
    let mut order = 0usize;

    if !provider.request.usepkgonly
        && let Some(idxs) = data.repos.by_cpn.get(&atom.cpn)
    {
        for &ri in idxs {
            let pkg = &data.repos.packages[ri];
            if !atom.matches_cpv(&pkg.cpv)
                || !atom.matches_slot(&pkg.slot)
                || !atom.matches_repo(Some(&pkg.repo))
            {
                continue;
            }
            let target_spec = use_fix_target_spec_for_cpv(atom, &pkg.cpv);
            let m = provider.cached_repo_meta(ri);
            let res = inspect_repo_pkg_gaps(
                provider,
                ri,
                &atom.use_deps,
                Some(target_spec),
                use_reason.clone(),
                m.excluded.as_ref(),
                allow_license,
            );
            results.push((order, res));
            order += 1;
        }
    }

    if provider.binpkgs_enabled()
        && let Some(idxs) = data.binpkgs.by_cpn.get(&atom.cpn)
    {
        for &bi in idxs {
            let pkg = &data.binpkgs.packages[bi];
            if (pkg.is_remote && !provider.remote_binpkgs_enabled())
                || !atom.matches_cpv(&pkg.cpv)
                || !atom.matches_slot(&pkg.slot)
                || !atom.matches_repo((!pkg.repo.is_empty()).then_some(pkg.repo.as_str()))
            {
                continue;
            }
            let m = provider.cached_binpkg_meta(bi);
            let res = inspect_binpkg_gaps(
                provider,
                bi,
                &atom.use_deps,
                m.excluded.as_ref(),
                allow_license,
            );
            results.push((order, res));
            order += 1;
        }
    }

    let mut out = or_results(results, true);
    match &mut out {
        FixResult::Fixable(p) => p.conj_positive_atoms.push(atom.clone()),
        FixResult::Unfixable { diag_plan, .. } => {
            diag_plan.conj_positive_atoms.push(atom.clone());
        }
    }
    out
}

/// Checks if a conjunctive blocker atom unconditionally blocks a protected or
/// hard-blocked installed VDB package with no unblocked replacement in slot.
fn probe_blocker_atom(
    provider: &PortageProvider<'_>,
    atom: &GroundedAtom,
    allow_license: bool,
) -> FixResult {
    let data = provider.data();
    let Some(vdb_idxs) = data.vdb.by_cpn.get(&atom.cpn) else {
        return FixResult::Fixable(FixPlan::default());
    };
    for &vi in vdb_idxs {
        let m = provider.cached_vdb_meta(vi);
        if !atom.matches_full(
            &m.cpv,
            &m.slot,
            (!m.repo.is_empty()).then_some(m.repo.as_str()),
            &m.eff_use.iuse_effective,
            &m.eff_use.enabled,
        ) {
            continue;
        }
        let protected =
            provider.vdb_protected_set_label(vi).is_some() || atom.blocker == Blocker::Hard;
        if !protected {
            continue;
        }
        let has_unblocked_repo = !provider.request.usepkgonly
            && data.repos.by_cpn.get(&atom.cpn).is_some_and(|idxs| {
                idxs.iter().any(|&ri| {
                    let p = &data.repos.packages[ri];
                    if p.slot.slot != m.slot.slot {
                        return false;
                    }
                    let cm = provider.cached_repo_meta(ri);
                    let blocked = atom.matches_full(
                        &cm.cpv,
                        &cm.slot,
                        Some(&cm.repo),
                        &cm.eff_use.iuse_effective,
                        &cm.eff_use.enabled,
                    );
                    if blocked {
                        return false;
                    }
                    cm.excluded.is_none()
                        || matches!(
                            inspect_repo_pkg_gaps(
                                provider,
                                ri,
                                &[],
                                None,
                                None,
                                cm.excluded.as_ref(),
                                allow_license,
                            ),
                            FixResult::Fixable(_)
                        )
                })
            });
        if !has_unblocked_repo {
            return FixResult::unfixable_conj();
        }
    }
    FixResult::Fixable(FixPlan::default())
}
