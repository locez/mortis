//! Single-pass multi-gap visibility extraction and blocker/candidate probing.

use std::collections::{BTreeMap, BTreeSet};

use mortis_plan::{ConfigChange, EffectiveAutounmaskPolicy, UseContradiction};
use mortis_pms::Blocker;
use mortis_store::use_eval::PkgMeta;
use resolvo::{NameId, SolvableId};

pub(super) use super::algebra::{
    CandidateSortKey, FixPlan, FixResult, PlannedFix, WithheldLicenseFix, and_results, or_results,
};
use super::checks::{
    FILE_ACCEPT_KEYWORDS, FILE_LICENSE, FILE_UNMASK, FILE_USE, autounmask_base_atom,
    keyword_fix_note, policy_withheld_hint, use_fix_target_spec_for_cpv,
};
use super::license::{analyze_license_gaps, format_license_alt_hint, suggest_required_use_fix};
use crate::intern::SolvableEntry;
use crate::model::{ExclusionTag, GroundedAtom, GroundedUseDep};
use crate::provider::PortageProvider;

/// Inspects ALL visibility and USE-dep gaps on a `SolvableId` in one pass.
pub(super) fn inspect_solvable_gaps(
    provider: &PortageProvider<'_>,
    sid: SolvableId,
    extra_use_deps: &[GroundedUseDep],
    use_atom_override: Option<String>,
    use_reason: Option<String>,
    graph_excl: Option<&ExclusionTag>,
    policy: EffectiveAutounmaskPolicy,
) -> FixResult {
    match provider.solvable_entry(sid) {
        SolvableEntry::Ebuild { repo_idx, .. } => inspect_repo_pkg_gaps(
            provider,
            repo_idx,
            extra_use_deps,
            use_atom_override,
            use_reason,
            graph_excl,
            policy,
        ),
        SolvableEntry::Binpkg { binpkg_idx, .. } => {
            inspect_binpkg_gaps(provider, binpkg_idx, extra_use_deps, graph_excl, policy)
        }
        SolvableEntry::Vdb { .. } | SolvableEntry::AnyOfBranch { .. } => {
            FixResult::unfixable_conj()
        }
    }
}

/// Extracts `package.mask` and `ACCEPT_KEYWORDS` gaps for `pkg_meta` into `plan`,
/// returning `(has_visibility_gap, unfixable)`.
fn collect_mask_and_keyword_gaps(
    provider: &PortageProvider<'_>,
    pkg_meta: &PkgMeta<'_>,
    atom_cpv: &str,
    policy: EffectiveAutounmaskPolicy,
    plan: &mut FixPlan,
) -> (bool, bool) {
    let mut found = false;
    let mut unfixable = false;
    let base_atom = autounmask_base_atom(
        provider,
        pkg_meta.cpv,
        pkg_meta.slot,
        policy.unrestricted_atoms,
        false,
    );
    if let Some(mask) = provider.evaluator().check_mask(pkg_meta) {
        found = true;
        if policy.allow_unmasks {
            plan.fixes.push(PlannedFix {
                change: ConfigChange::Unmask {
                    atom: base_atom.clone(),
                    reason: Some(format!("masked by {}", mask.atom)),
                },
                target_cpv: Some(pkg_meta.cpv.clone()),
                is_wildcard_keyword: false,
                summary_subject: Some(atom_cpv.to_owned()),
            });
        } else {
            unfixable = true;
            let flag = if !policy.enabled {
                "--autounmask=n"
            } else {
                "--autounmask-keep-masks=y"
            };
            plan.extra_hints.push(policy_withheld_hint(
                "Unmask",
                atom_cpv,
                None,
                flag,
                FILE_UNMASK,
            ));
        }
    }
    if let Err(kw) = provider.evaluator().check_keywords(pkg_meta) {
        found = true;
        let host_arch = provider.host_arch();
        if ExclusionTag::is_explicitly_broken_for_arch(&kw.missing_keywords, host_arch) {
            unfixable = true;
            if let Some(arch) = host_arch {
                plan.extra_hints.push(format!(
                    "{atom_cpv} explicitly masks host architecture (-{arch}) in KEYWORDS and cannot be auto-unmasked"
                ));
            }
        } else {
            let (tok, is_wildcard) =
                ExclusionTag::host_keyword_for(&kw.missing_keywords, host_arch);
            let allowed = if is_wildcard {
                policy.allow_missing_keywords
            } else {
                policy.allow_unstable_keywords
            };
            if allowed {
                let note = keyword_fix_note(&kw.missing_keywords, host_arch, is_wildcard);
                let kw_atom = provider
                    .evaluator()
                    .non_shadowed_keyword_atom(pkg_meta, base_atom);
                plan.fixes.push(PlannedFix {
                    change: ConfigChange::Keyword {
                        atom: kw_atom,
                        keyword: tok.clone(),
                        reason: Some(note),
                    },
                    target_cpv: Some(pkg_meta.cpv.clone()),
                    is_wildcard_keyword: is_wildcard,
                    summary_subject: Some(format!("{atom_cpv} ({tok})")),
                });
            } else {
                unfixable = true;
                let flag = if !policy.enabled {
                    "--autounmask=n"
                } else if policy.keep_keywords {
                    "--autounmask-keep-keywords=y"
                } else {
                    "--autounmask-keep-masks=y"
                };
                plan.extra_hints.push(policy_withheld_hint(
                    "Keyword acceptance",
                    atom_cpv,
                    Some(&tok),
                    flag,
                    FILE_ACCEPT_KEYWORDS,
                ));
            }
        }
    }
    (found, unfixable)
}

/// Extracts `LICENSE` gaps (including `|| ( LicA LicB )` alternatives and
/// `--autounmask-license=n` / `--autounmask=n` withholding), returning
/// `(has_license_gap, withheld, unfixable)`.
fn collect_license_gap(
    provider: &PortageProvider<'_>,
    pkg_meta: &PkgMeta<'_>,
    atom_cpv: &str,
    enabled_use: &BTreeSet<String>,
    policy: EffectiveAutounmaskPolicy,
    plan: &mut FixPlan,
) -> (bool, bool, bool) {
    let Some(lic_gap) = analyze_license_gaps(provider.evaluator(), pkg_meta, enabled_use) else {
        return (false, false, false);
    };
    if lic_gap
        .licenses
        .iter()
        .any(|l| l == "__const__/empty-any-of")
    {
        plan.extra_hints.push(format!(
            "LICENSE for {atom_cpv} contains an empty EAPI 7+ || ( ) group; enable a USE flag selecting a license branch instead of accepting a synthetic token"
        ));
        return (true, false, true);
    }
    for alt in &lic_gap.alternatives {
        plan.extra_hints.push(format_license_alt_hint(alt));
    }
    plan.license_alternatives.extend(lic_gap.alternatives);
    if policy.allow_license {
        let subject = format!("{atom_cpv} ({})", lic_gap.licenses.join(", "));
        let base_atom = autounmask_base_atom(
            provider,
            pkg_meta.cpv,
            pkg_meta.slot,
            policy.unrestricted_atoms,
            false,
        );
        let lic_atom = provider
            .evaluator()
            .non_shadowed_license_atom(pkg_meta, base_atom);
        plan.fixes.push(PlannedFix {
            change: ConfigChange::License {
                atom: lic_atom,
                licenses: lic_gap.licenses,
                reason: Some("accept required license(s)".to_owned()),
            },
            target_cpv: Some(pkg_meta.cpv.clone()),
            is_wildcard_keyword: false,
            summary_subject: Some(subject),
        });
        (true, false, false)
    } else if policy.license_disabled_by_flag {
        plan.extra_hints.push(format!(
            "License acceptance for {atom_cpv} ({}) was withheld by --autounmask-license=n; configure {FILE_LICENSE} or ACCEPT_LICENSE manually",
            lic_gap.licenses.join(" ")
        ));
        plan.withheld_licenses.push(WithheldLicenseFix {
            atom: atom_cpv.to_owned(),
            licenses: lic_gap.licenses,
        });
        (true, true, false)
    } else {
        plan.extra_hints.push(policy_withheld_hint(
            "License acceptance",
            atom_cpv,
            Some(&lic_gap.licenses.join(" ")),
            "--autounmask=n",
            FILE_LICENSE,
        ));
        (true, false, true)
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
    policy: EffectiveAutounmaskPolicy,
) -> FixResult {
    let pkg = &provider.universe().repos.packages[repo_idx];
    let cm = provider.cached_repo_meta(repo_idx);
    if provider.request.binpkg.usepkgonly
        || matches!(
            graph_excl.or(cm.excluded.as_ref()),
            Some(
                ExclusionTag::CliExclude { .. }
                    | ExclusionTag::BinpkgExcluded { .. }
                    | ExclusionTag::Properties { .. }
                    | ExclusionTag::Restrict { .. }
                    | ExclusionTag::BrootUnsatisfied { .. }
                    | ExclusionTag::InvalidMetadata { .. }
                    | ExclusionTag::UsepkgOnly
                    | ExclusionTag::ForceRebuild { .. }
            )
        )
    {
        return FixResult::unfixable_conj();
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
    let (mut has_visibility_gap, unfixable_mk) =
        collect_mask_and_keyword_gaps(provider, &pkg_meta, &atom_cpv, policy, &mut plan);
    unfixable_conj |= unfixable_mk;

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

    // 4. Check LICENSE, PROPERTIES, and RESTRICT under post_enabled.
    let (has_lic, withheld_license, unfixable_lic) = collect_license_gap(
        provider,
        &pkg_meta,
        &atom_cpv,
        &post_enabled,
        policy,
        &mut plan,
    );
    has_visibility_gap |= has_lic;
    unfixable_conj |= unfixable_lic;
    if let Err(prop) = provider
        .evaluator()
        .check_properties(&pkg_meta, &post_enabled)
    {
        unfixable_conj = true;
        plan.extra_hints.push(format!(
            "Accept PROPERTIES [{}] for {atom_cpv} in /etc/portage/package.properties or ACCEPT_PROPERTIES",
            prop.missing_properties.join(", ")
        ));
    }
    if let Err(rest) = provider
        .evaluator()
        .check_restrict(&pkg_meta, &post_enabled)
    {
        unfixable_conj = true;
        plan.extra_hints.push(format!(
            "Accept RESTRICT [{}] for {atom_cpv} in /etc/portage/package.accept_restrict or ACCEPT_RESTRICT",
            rest.missing_restrict.join(", ")
        ));
    }

    // 5. Emit merged USE-dep + REQUIRED_USE flags on the candidate (respecting `--autounmask-use`).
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
        let flags: Vec<String> = flags_set.into_iter().collect();
        if policy.allow_use {
            let base_use_atom = if policy.unrestricted_atoms {
                autounmask_base_atom(provider, pkg_meta.cpv, pkg_meta.slot, true, true)
            } else if !has_visibility_gap && !use_dep_flips.is_empty() {
                use_atom_override.unwrap_or_else(|| atom_cpv.clone())
            } else {
                atom_cpv.clone()
            };
            let target_use_atom = provider
                .evaluator()
                .non_shadowed_use_atom(&pkg_meta, base_use_atom);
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
                    flags,
                    reason,
                },
                target_cpv: Some(pkg.cpv.clone()),
                is_wildcard_keyword: false,
                summary_subject: Some(atom_cpv),
            });
        } else {
            unfixable_conj = true;
            let flag = if !policy.enabled {
                "--autounmask=n"
            } else {
                "--autounmask-use=n"
            };
            plan.extra_hints.push(policy_withheld_hint(
                "USE change",
                &atom_cpv,
                Some(&flags.join(" ")),
                flag,
                FILE_USE,
            ));
        }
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
    policy: EffectiveAutounmaskPolicy,
) -> FixResult {
    let data = provider.universe();
    let pkg = &data.binpkgs.packages[binpkg_idx];
    let cm = provider.cached_binpkg_meta(binpkg_idx);

    if matches!(
        graph_excl.or(cm.excluded.as_ref()),
        Some(
            ExclusionTag::CliExclude { .. }
                | ExclusionTag::BinpkgExcluded { .. }
                | ExclusionTag::ChostMismatch { .. }
                | ExclusionTag::BinpkgUseMismatch { .. }
                | ExclusionTag::BinpkgChangedDeps
                | ExclusionTag::Properties { .. }
                | ExclusionTag::Restrict { .. }
                | ExclusionTag::BrootUnsatisfied { .. }
                | ExclusionTag::InvalidMetadata { .. }
        )
    ) {
        return FixResult::unfixable_conj();
    }

    if !extra_use_deps
        .iter()
        .all(|u| u.matches(&cm.eff_use.iuse_effective, &cm.eff_use.enabled))
    {
        return FixResult::unfixable_conj();
    }
    if provider.should_check_binpkg_use() && cm.binpkg_use_mismatch > 0 {
        return FixResult::unfixable_conj();
    }
    let (eff_cpv, eff_slot) = provider.updates().effective_binpkg_cpv_slot(pkg);
    if provider.binpkg_changed_deps_enabled() {
        let live_ebuild = data
            .repos
            .find(
                &eff_cpv,
                (!pkg.repo.is_empty()).then_some(pkg.repo.as_str()),
            )
            .or_else(|| data.repos.find(&eff_cpv, None));
        if live_ebuild.is_some_and(|eb| provider.binpkg_deps_differ(pkg, eb, &cm.eff_use.enabled)) {
            return FixResult::unfixable_conj();
        }
    }

    let mut pkg_meta = PkgMeta::from(pkg);
    pkg_meta.cpv = &eff_cpv;
    pkg_meta.slot = &eff_slot;
    let atom_cpv = format!("={eff_cpv}");
    let mut plan = FixPlan {
        selected_candidate_rank: Some(CandidateSortKey {
            version: eff_cpv.version.clone(),
            repo_priority: cm.repo_priority,
            repo: pkg.repo.clone(),
        }),
        ..Default::default()
    };

    let (_, unfixable_mk) =
        collect_mask_and_keyword_gaps(provider, &pkg_meta, &atom_cpv, policy, &mut plan);
    let (_, withheld_license, unfixable_lic) = collect_license_gap(
        provider,
        &pkg_meta,
        &atom_cpv,
        &cm.eff_use.enabled,
        policy,
        &mut plan,
    );

    if unfixable_mk || unfixable_lic || withheld_license {
        FixResult::Unfixable {
            has_conjunctive_unfixable: unfixable_mk || unfixable_lic,
            withheld_license,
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
    policy: EffectiveAutounmaskPolicy,
) -> FixResult {
    let sids = provider.slot_candidate_sids(name);
    let mut branch_results = Vec::new();
    let use_reason = Some(format!("required by {atom}"));

    for (idx, sid) in sids.into_iter().enumerate() {
        let Some(meta) = provider.solvable_meta(sid) else {
            continue;
        };
        if !meta.matches_atom_ignoring_use(atom) {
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
            policy,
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
    policy: EffectiveAutounmaskPolicy,
    active_use_atoms: &mut Vec<GroundedAtom>,
) -> FixResult {
    let data = provider.universe();

    if atom.blocker.is_blocker() {
        return probe_blocker_atom(provider, atom, policy);
    }
    if provider.is_grounded_provided(atom) {
        return FixResult::Fixable(FixPlan::default());
    }

    let has_visible = provider.has_matching_vdb(atom, true)
        || provider
            .visible_binpkg_candidates(&atom.cpn, None)
            .any(|(_, m)| m.matches_atom(atom))
        || provider
            .visible_repo_candidates(&atom.cpn, None)
            .any(|(_, m)| m.required_use_failure.is_none() && m.matches_atom(atom));

    if has_visible {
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

    if !provider.request.binpkg.usepkgonly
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
                policy,
            );
            results.push((order, res));
            order += 1;
        }
    }

    if provider.binpkgs_enabled() {
        for &bi in provider.binpkg_indices_for_cpn(&atom.cpn) {
            let pkg = &data.binpkgs.packages[bi];
            let m = provider.cached_binpkg_meta(bi);
            if (pkg.is_remote && !provider.remote_binpkgs_enabled())
                || !atom.matches_cpv(&m.cpv)
                || !atom.matches_slot(&m.slot)
                || !atom.matches_repo(m.repo_opt())
            {
                continue;
            }
            let res =
                inspect_binpkg_gaps(provider, bi, &atom.use_deps, m.excluded.as_ref(), policy);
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
    policy: EffectiveAutounmaskPolicy,
) -> FixResult {
    let data = provider.universe();
    let vdb_idxs = provider.vdb_indices_for_cpn(&atom.cpn);
    if vdb_idxs.is_empty() {
        return FixResult::Fixable(FixPlan::default());
    }
    for &vi in vdb_idxs {
        let m = provider.cached_vdb_meta(vi);
        if !m.matches_atom(atom) {
            continue;
        }
        let protected =
            provider.vdb_protected_set_label(vi).is_some() || atom.blocker == Blocker::Hard;
        if !protected {
            continue;
        }
        let has_unblocked_repo = !provider.request.binpkg.usepkgonly
            && data.repos.by_cpn.get(&atom.cpn).is_some_and(|idxs| {
                idxs.iter().any(|&ri| {
                    let p = &data.repos.packages[ri];
                    if p.slot.slot != m.slot.slot {
                        return false;
                    }
                    let cm = provider.cached_repo_meta(ri);
                    if cm.matches_atom(atom) {
                        return false;
                    }
                    (cm.excluded.is_none() && cm.required_use_failure.is_none())
                        || matches!(
                            inspect_repo_pkg_gaps(
                                provider,
                                ri,
                                &[],
                                None,
                                None,
                                cm.excluded.as_ref(),
                                policy,
                            ),
                            FixResult::Fixable(_)
                        )
                })
            });
        let has_unblocked_binpkg = provider.binpkgs_enabled()
            && provider
                .binpkg_indices_for_cpn(&atom.cpn)
                .iter()
                .any(|&bi| {
                    let p = &data.binpkgs.packages[bi];
                    if p.is_remote && !provider.remote_binpkgs_enabled() {
                        return false;
                    }
                    let cm = provider.cached_binpkg_meta(bi);
                    if cm.slot.slot != m.slot.slot || cm.matches_atom(atom) {
                        return false;
                    }
                    (cm.excluded.is_none() && cm.required_use_failure.is_none())
                        || matches!(
                            inspect_binpkg_gaps(provider, bi, &[], cm.excluded.as_ref(), policy,),
                            FixResult::Fixable(_)
                        )
                });
        if !has_unblocked_repo && !has_unblocked_binpkg {
            return FixResult::unfixable_conj();
        }
    }
    FixResult::Fixable(FixPlan::default())
}
