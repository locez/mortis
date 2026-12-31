//! Translates `resolvo::Conflict` graphs into structured
//! `mortis_plan::ConflictReport` diagnostics with crisp root-cause
//! categorization, humanized explanations, fuzzy typo hints, structured
//! `--autounmask-write` [`mortis_plan::ConfigChange`] synthesis, single-pass
//! multi-gap visibility extraction, `|| ( LicA LicB )` license choices, and
//! conjunctive/disjunctive Mixed UNSAT fixability guards.

mod algebra;
mod checks;
mod fixability;
mod format;
mod gaps;
mod invalid_use;
mod invalid_use_checks;
mod license;
mod required_use;

pub(crate) use self::invalid_use::check_invalid_use_downgrade_guard;
pub(crate) use self::required_use::build_required_use_conflict_report;

use std::collections::BTreeSet;
use std::rc::Rc;

use mortis_plan::{
    ConfigChange, ConfigFixHint, ConflictReason, ConflictReport, LicenseAlternative,
    normalize_config_changes,
};
use mortis_pms::{Blocker, Cpn};
use resolvo::conflict::{Conflict, ConflictCause, ConflictEdge, ConflictNode};
use resolvo::runtime::NowOrNeverRuntime;
use resolvo::{ConditionalRequirement, Interner, Requirement, Solver};

use self::checks::{
    FILE_ACCEPT_KEYWORDS, FILE_LICENSE, FILE_UNMASK, FILE_USE, config_fix_from_change,
    detect_cross_atom_use_contradiction, hint_from_change, use_fix_target_spec,
    verify_merged_use_changes,
};
use self::fixability::evaluate_fixability;
use self::format::{
    clean_requirement_display, format_verbose_conflict_details, humanize_explanation,
    summarize_and_dedup,
};
use crate::intern::VersionSetKey;
use crate::model::ExclusionTag;
use crate::provider::{CandidateMeta, PortageProvider};
use crate::target::format_did_you_mean;

#[derive(Default)]
pub(super) struct ConflictAcc {
    pub(super) reasons: BTreeSet<u8>,
    pub(super) hints: BTreeSet<String>,
    pub(super) config_fixes: BTreeSet<ConfigFixHint>,
    pub(super) summary_subjects: BTreeSet<String>,
    pub(super) saw_masked: bool,
    pub(super) saw_keyword: bool,
    pub(super) saw_license: bool,
    pub(super) saw_use: bool,
    pub(super) saw_slot: bool,
    pub(super) saw_blocker: bool,
    pub(super) saw_missing: bool,
}

impl ConflictAcc {
    fn record_exclusion(
        &mut self,
        meta: Option<Rc<CandidateMeta>>,
        tag: ExclusionTag,
        host_arch: Option<&str>,
    ) {
        match &tag {
            ExclusionTag::Masked { atom } => {
                self.saw_masked = true;
                self.reasons.insert(1);
                if meta.is_none() {
                    self.hints
                        .insert(format!("Unmask matching package in {FILE_UNMASK} ({atom})"));
                }
            }
            ExclusionTag::Keyword { missing } => {
                self.saw_keyword = true;
                self.reasons.insert(2);
                if ExclusionTag::is_explicitly_broken_for_arch(missing, host_arch) {
                    if let Some(arch) = host_arch {
                        self.hints.insert(format!(
                            "Package explicitly masks host architecture (-{arch}) in KEYWORDS and cannot be auto-unmasked"
                        ));
                    }
                } else {
                    let (kw, _) = ExclusionTag::host_keyword_for(missing, host_arch);
                    if meta.is_none() {
                        self.hints
                            .insert(format!("Accept keyword {kw} in {FILE_ACCEPT_KEYWORDS}"));
                    }
                }
            }
            ExclusionTag::License { missing } => {
                self.saw_license = true;
                self.reasons.insert(3);
                if meta.is_none() {
                    self.hints.insert(format!(
                        "Accept license(s) [{}] in {FILE_LICENSE} or ACCEPT_LICENSE",
                        missing.join(", ")
                    ));
                }
            }
            ExclusionTag::Properties { missing } => {
                self.saw_masked = true;
                self.reasons.insert(1);
                if let Some(m) = meta.as_ref() {
                    self.summary_subjects.insert(format!(
                        "{} (PROPERTIES: {})",
                        m.cpv,
                        missing.join(", ")
                    ));
                }
                self.hints.insert(format!(
                    "Accept PROPERTIES [{}] in /etc/portage/package.properties or ACCEPT_PROPERTIES",
                    missing.join(", ")
                ));
            }
            ExclusionTag::Restrict { missing } => {
                self.saw_masked = true;
                self.reasons.insert(1);
                if let Some(m) = meta.as_ref() {
                    self.summary_subjects.insert(format!(
                        "{} (RESTRICT: {})",
                        m.cpv,
                        missing.join(", ")
                    ));
                }
                self.hints.insert(format!(
                    "Accept RESTRICT [{}] in /etc/portage/package.accept_restrict or ACCEPT_RESTRICT",
                    missing.join(", ")
                ));
            }
            ExclusionTag::BrootUnsatisfied {
                dep_class,
                expr,
                broot,
            } => {
                self.saw_missing = true;
                self.reasons.insert(7);
                if let Some(m) = meta.as_ref() {
                    self.summary_subjects
                        .insert(format!("{} (missing BROOT {dep_class}: {expr})", m.cpv));
                } else {
                    self.summary_subjects
                        .insert(format!("missing BROOT {dep_class}: {expr}"));
                }
                self.hints.insert(format!(
                    "Install host {dep_class} '{expr}' into BROOT ({broot}) before cross-root merging into {}",
                    // The conflict explanation already names the package and root.
                    "target ROOT"
                ));
            }
            ExclusionTag::ChostMismatch { chost, accepted } => {
                self.reasons.insert(8);
                if let Some(m) = meta.as_ref() {
                    self.summary_subjects
                        .insert(format!("{} (CHOST '{chost}' mismatch)", m.cpv));
                }
                self.hints.insert(format!(
                    "Binary package CHOST '{chost}' does not match host ACCEPT_CHOSTS/CHOST ({accepted}); use a matching binhost or build from source"
                ));
            }
            ExclusionTag::BinpkgUseMismatch { flags } => {
                self.saw_use = true;
                self.reasons.insert(4);
                let target = meta
                    .as_ref()
                    .map(|m| format!(" for ={}", m.cpv))
                    .unwrap_or_default();
                self.hints.insert(format!(
                    "Binary package USE flags [{}] differ{target}; pass --binpkg-respect-use=n or adjust USE",
                    flags.join(", ")
                ));
            }
            ExclusionTag::BinpkgChangedDeps => {
                self.reasons.insert(8);
                let target = meta
                    .as_ref()
                    .map(|m| format!(" for ={}", m.cpv))
                    .unwrap_or_default();
                self.hints.insert(format!(
                    "Binary package dependencies differ from live ebuild{target}; pass --binpkg-changed-deps=n or build from source"
                ));
            }
            ExclusionTag::UsepkgOnly => {
                self.saw_missing = true;
                self.reasons.insert(7);
                self.hints.insert(
                    "Remove -G/--usepkgonly to allow building from source ebuilds".to_owned(),
                );
            }
            ExclusionTag::CliExclude { pattern } => {
                self.reasons.insert(8);
                if let Some(m) = meta.as_ref() {
                    self.summary_subjects
                        .insert(format!("{} (excluded by --exclude '{pattern}')", m.cpv));
                } else {
                    self.summary_subjects
                        .insert(format!("excluded by --exclude '{pattern}'"));
                }
                self.hints.insert(format!(
                    "Remove '--exclude {pattern}' to allow installing matching packages"
                ));
            }
            ExclusionTag::BinpkgExcluded { reason } => {
                self.reasons.insert(8);
                if let Some(m) = meta.as_ref() {
                    self.summary_subjects
                        .insert(format!("{} ({reason})", m.cpv));
                }
                self.hints.insert(format!(
                    "{reason}; adjust binary package filter options or allow source builds"
                ));
            }
            ExclusionTag::ForceRebuild { .. } | ExclusionTag::InvalidMetadata { .. } => {
                self.reasons.insert(8);
            }
        }
    }

    fn classify_unresolved(&mut self, provider: &PortageProvider<'_>, req: Requirement) {
        let vs_ids: Vec<_> = match req {
            Requirement::Single(vs) => vec![vs],
            Requirement::Union(u) => provider.version_sets_in_union(u).collect(),
        };
        let mut classified = false;
        let mut missing_cpns: BTreeSet<Cpn> = BTreeSet::new();
        for vs_id in vs_ids {
            match provider.version_set_key(vs_id) {
                Some(VersionSetKey::ProtectedSlot { name, reason }) => {
                    self.saw_blocker = true;
                    self.reasons.insert(6);
                    let pkg_name = provider.display_name(name).to_string();
                    self.summary_subjects.insert(pkg_name.clone());
                    self.hints.insert(format!(
                        "Refusing to auto-uninstall installed {pkg_name} ({reason})"
                    ));
                    classified = true;
                }
                Some(VersionSetKey::Atom { name, atom }) => {
                    let cli_excluded_match = find_cli_excluded_ignoring_use(provider, name, &atom);
                    let has_matching_candidate_ignoring_use = !atom.use_deps.is_empty()
                        && (provider.has_candidate_ignoring_use(name, &atom)
                            || has_excluded_candidate_ignoring_use(provider, name, &atom));
                    if has_matching_candidate_ignoring_use {
                        self.saw_use = true;
                        self.reasons.insert(4);
                        self.summary_subjects.insert(atom.to_string());
                        let missing_iuse_flags: Vec<String> = atom
                            .use_deps
                            .iter()
                            .filter(|u| {
                                u.default.is_none()
                                    && !provider.slot_candidate_sids(name).into_iter().any(|sid| {
                                        provider.solvable_meta(sid).is_some_and(|m| {
                                            m.excluded.is_none()
                                                && m.matches_atom_ignoring_use(&atom)
                                                && m.eff_use.iuse_effective.contains(&u.flag)
                                        })
                                    })
                            })
                            .map(|u| u.flag.clone())
                            .collect();
                        if !missing_iuse_flags.is_empty() {
                            let target_spec = use_fix_target_spec(provider, name, &atom);
                            self.hints.insert(format!(
                                "Target {target_spec} lacks required IUSE flag(s) [{}] (cannot be fixed via {FILE_USE})",
                                missing_iuse_flags.join(", "),
                            ));
                        }
                        classified = true;
                    } else if let Some((meta, pattern)) = cli_excluded_match {
                        self.record_exclusion(
                            Some(meta),
                            ExclusionTag::CliExclude { pattern },
                            provider.host_arch(),
                        );
                        classified = true;
                    } else if atom.slot.as_ref().is_some_and(|s| s.subslot().is_some())
                        && provider.has_candidate_in_slot(name)
                    {
                        self.saw_slot = true;
                        self.reasons.insert(5);
                        self.summary_subjects.insert(atom.to_string());
                        self.hints.insert(format!(
                            "Sub-slot mismatch on {atom}; check installed orphaned packages or rebuild reverse dependencies"
                        ));
                        classified = true;
                    } else if !provider.has_any_candidate_for_cpn(&atom.cpn) {
                        missing_cpns.insert(atom.cpn.clone());
                        self.summary_subjects.insert(atom.cpn.to_string());
                    } else {
                        self.summary_subjects.insert(atom.to_string());
                    }
                }
                _ => continue,
            }
        }
        if !classified {
            self.saw_missing = true;
            self.reasons.insert(7);
            if !missing_cpns.is_empty() {
                let known = provider.all_known_cpns();
                for cpn in &missing_cpns {
                    if let Some(dym) = format_did_you_mean(known.iter(), &cpn.to_string()) {
                        self.hints.insert(dym);
                    }
                }
            }
            let req_disp = clean_requirement_display(&req.display(provider).to_string());
            self.hints.insert(format!(
                "No candidate satisfies {req_disp}; check repository sync, masks, or package name"
            ));
        }
    }

    fn primary_reason(&self) -> ConflictReason {
        if self.reasons.len() == 1 {
            if self.saw_masked {
                return ConflictReason::Masked;
            } else if self.saw_keyword {
                return ConflictReason::Keyword;
            } else if self.saw_license {
                return ConflictReason::License;
            } else if self.saw_use {
                return ConflictReason::UseConflict;
            } else if self.saw_slot {
                return ConflictReason::SlotConflict;
            } else if self.saw_blocker {
                return ConflictReason::Blocker;
            } else if self.saw_missing {
                return ConflictReason::Missing;
            }
            return ConflictReason::Unsatisfiable;
        }
        // When a single concrete root cause dominates alongside secondary effects,
        // prefer the most specific category over generic Unsatisfiable.
        if self.saw_blocker {
            ConflictReason::Blocker
        } else if self.saw_slot {
            ConflictReason::SlotConflict
        } else if self.saw_use {
            ConflictReason::UseConflict
        } else if self.saw_masked {
            ConflictReason::Masked
        } else if self.saw_keyword {
            ConflictReason::Keyword
        } else if self.saw_license {
            ConflictReason::License
        } else if self.saw_missing {
            ConflictReason::Missing
        } else {
            ConflictReason::Unsatisfiable
        }
    }
}

fn has_excluded_candidate_ignoring_use(
    provider: &PortageProvider<'_>,
    name: resolvo::NameId,
    atom: &crate::model::GroundedAtom,
) -> bool {
    provider.slot_candidate_sids(name).into_iter().any(|sid| {
        provider.solvable_meta(sid).is_some_and(|m| {
            !m.is_vdb
                && !matches!(
                    m.excluded,
                    Some(
                        ExclusionTag::CliExclude { .. }
                            | ExclusionTag::BinpkgExcluded { .. }
                            | ExclusionTag::ChostMismatch { .. }
                    )
                )
                && m.matches_atom_ignoring_use(atom)
        })
    })
}

fn find_cli_excluded_ignoring_use(
    provider: &PortageProvider<'_>,
    name: resolvo::NameId,
    atom: &crate::model::GroundedAtom,
) -> Option<(Rc<CandidateMeta>, String)> {
    provider
        .slot_candidate_sids(name)
        .into_iter()
        .find_map(|sid| {
            let m = provider.solvable_meta(sid)?;
            if m.is_vdb || !m.matches_atom_ignoring_use(atom) {
                return None;
            }
            match &m.excluded {
                Some(ExclusionTag::CliExclude { pattern }) => {
                    Some((Rc::clone(&m), pattern.clone()))
                }
                _ => None,
            }
        })
}

/// Builds a [`ConflictReport`] from a `resolvo` UNSAT [`Conflict`] and the
/// root requirements submitted to `solver`.
pub(crate) fn build_conflict_report(
    conflict: &Conflict,
    solver: &Solver<PortageProvider<'_>, NowOrNeverRuntime>,
    root_reqs: &[ConditionalRequirement],
) -> ConflictReport {
    let graph = conflict.graph(solver);
    let raw_explanation = conflict.display_user_friendly(solver).to_string();
    let provider = solver.provider();
    let host_arch = provider.host_arch();

    let mut acc = ConflictAcc::default();
    let mut excluded_with_solvable: BTreeSet<resolvo::StringId> = BTreeSet::new();

    // Inspect edges directly (without relying on private petgraph re-exports).
    for edge in graph.graph.edge_indices() {
        let Some((src, dst)) = graph.graph.edge_endpoints(edge) else {
            continue;
        };
        match graph.graph[edge] {
            ConflictEdge::Conflict(ConflictCause::Excluded) => {
                if let (ConflictNode::Solvable(sid), ConflictNode::Excluded(string_id)) =
                    (graph.graph[src], graph.graph[dst])
                    && let Some(tag) = provider.exclusion_tag(string_id)
                {
                    excluded_with_solvable.insert(string_id);
                    acc.record_exclusion(provider.solvable_meta(sid), tag, host_arch);
                }
            }
            ConflictEdge::Conflict(ConflictCause::Constrains(vs_id)) => {
                match provider.version_set_key(vs_id) {
                    Some(VersionSetKey::Blocker { atom, .. }) => {
                        acc.saw_blocker = true;
                        acc.reasons.insert(6);
                        acc.summary_subjects.insert(atom.to_string());
                        let mut specific = false;
                        for &vdb_idx in provider.vdb_indices_for_cpn(&atom.cpn) {
                            let vdb = &provider.universe().vdb.packages[vdb_idx];
                            let m = provider.cached_vdb_meta(vdb_idx);
                            if !m.matches_atom(&atom) {
                                continue;
                            }
                            if let Some(set_label) = provider.vdb_protected_set_label(vdb_idx) {
                                acc.hints.insert(format!(
                                    "Blocker {atom} conflicts with installed {} (protected by {set_label}); refusing to auto-uninstall",
                                    vdb.cpv
                                ));
                                specific = true;
                            } else if atom.blocker == Blocker::Hard {
                                acc.hints.insert(format!(
                                    "Hard blocker {atom} cannot auto-uninstall installed {}; unmerge it manually or upgrade to an unblocked version",
                                    vdb.cpv
                                ));
                                specific = true;
                            }
                        }
                        if !specific {
                            acc.hints.insert(format!(
                                "Resolve blocker {atom} by upgrading or removing the conflicting package"
                            ));
                        }
                    }
                    Some(VersionSetKey::Atom { atom, .. })
                        if atom.slot.as_ref().is_some_and(|s| s.subslot().is_some()) =>
                    {
                        acc.saw_slot = true;
                        acc.reasons.insert(5);
                        acc.summary_subjects.insert(atom.to_string());
                        acc.hints.insert(format!(
                            "Sub-slot mismatch on {atom}; check installed orphaned packages or rebuild reverse dependencies"
                        ));
                    }
                    _ => {}
                }
            }
            ConflictEdge::Conflict(ConflictCause::ForbidMultipleInstances) => {
                acc.saw_slot = true;
                acc.reasons.insert(5);
                if let ConflictNode::Solvable(sid) = graph.graph[src]
                    && let Some(meta) = provider.solvable_meta(sid)
                {
                    acc.summary_subjects
                        .insert(format!("{}:{}", meta.cpv.cpn(), meta.slot.slot));
                }
                acc.hints.insert(
                    "Multiple conflicting versions/sub-slots were requested in the same SLOT"
                        .to_owned(),
                );
            }
            ConflictEdge::Requires(creq) => {
                let vs_ids: Vec<_> = match creq.requirement {
                    Requirement::Single(vs) => vec![vs],
                    Requirement::Union(u) => provider.version_sets_in_union(u).collect(),
                };
                for vs_id in vs_ids {
                    match provider.version_set_key(vs_id) {
                        Some(VersionSetKey::ProtectedSlot { name, reason }) => {
                            acc.saw_blocker = true;
                            acc.reasons.insert(6);
                            let pkg_name = provider.display_name(name).to_string();
                            acc.hints.insert(format!(
                                "Installed {pkg_name} cannot be auto-uninstalled ({reason})"
                            ));
                        }
                        Some(VersionSetKey::Atom { name, atom })
                            if !atom.use_deps.is_empty()
                                && matches!(
                                    graph.graph[dst],
                                    ConflictNode::Solvable(sid)
                                        if provider.solvable_meta(sid).is_some_and(|m| {
                                            m.is_vdb
                                                && matches!(
                                                    m.excluded,
                                                    Some(ExclusionTag::ForceRebuild { .. })
                                                )
                                        })
                                )
                                && provider.has_candidate_ignoring_use(name, &atom) =>
                        {
                            acc.saw_use = true;
                            acc.reasons.insert(4);
                            acc.summary_subjects.insert(atom.to_string());
                        }
                        _ => {}
                    }
                }
                if matches!(graph.graph[dst], ConflictNode::UnresolvedDependency) {
                    acc.classify_unresolved(provider, creq.requirement);
                }
            }
            ConflictEdge::Conflict(ConflictCause::Locked(_)) => {}
        }
    }

    // Fallback for any excluded node that had no resolvable SolvableId edge.
    for idx in graph.graph.node_indices() {
        if let ConflictNode::Excluded(string_id) = graph.graph[idx]
            && !excluded_with_solvable.contains(&string_id)
            && let Some(tag) = provider.exclusion_tag(string_id)
        {
            acc.record_exclusion(None, tag, host_arch);
        }
    }

    // Run structured AND/OR fixability + single-pass multi-gap extraction.
    let summary_eval = evaluate_fixability(&graph, provider, root_reqs);
    let mut has_unfixable_conjunctive = summary_eval.has_unfixable_conjunctive;
    let withheld_license_conflict = summary_eval.withheld_license_conflict;

    for hint in summary_eval.probed_missing_hints {
        acc.hints.insert(hint);
    }
    if summary_eval.saw_probed_missing {
        acc.saw_missing = true;
        acc.reasons.insert(7);
    }
    if let Some(slot_hint) = summary_eval.probed_slot_hint {
        acc.saw_slot = true;
        acc.reasons.insert(5);
        acc.hints.insert(slot_hint);
    }

    let verbose_extra = if provider.request.graph.verbose_conflicts {
        format_verbose_conflict_details(&graph, provider, root_reqs)
    } else {
        String::new()
    };
    finalize_conflict_report(
        provider,
        acc,
        summary_eval.plan,
        &mut has_unfixable_conjunctive,
        withheld_license_conflict,
        &raw_explanation,
        &verbose_extra,
    )
}

fn finalize_conflict_report(
    provider: &PortageProvider<'_>,
    mut acc: ConflictAcc,
    plan: gaps::FixPlan,
    has_unfixable_conjunctive: &mut bool,
    mut withheld_license_conflict: bool,
    raw_explanation: &str,
    verbose_extra: &str,
) -> ConflictReport {
    let policy = provider.request.effective_autounmask_policy();
    let mut extra_withheld_licenses = Vec::new();

    for hint in plan.extra_hints {
        acc.hints.insert(hint);
    }
    for fix in &plan.fixes {
        if let Some(subj) = &fix.summary_subject {
            acc.summary_subjects.insert(subj.clone());
        }
    }

    let raw_changes: Vec<ConfigChange> = if policy.enabled {
        plan.fixes.iter().map(|f| f.change.clone()).collect()
    } else {
        Vec::new()
    };

    let config_changes = match normalize_config_changes(raw_changes) {
        Ok(normalized) => {
            if let Some(contradiction) = detect_cross_atom_use_contradiction(
                provider,
                &plan.fixes,
                &plan.locked_use_constraints,
                &normalized,
            ) {
                acc.hints.insert(contradiction.to_string());
                acc.saw_use = true;
                acc.reasons.insert(4);
                *has_unfixable_conjunctive = true;
                Vec::new()
            } else if let Some(viol) =
                verify_merged_use_changes(provider, &plan.fixes, &normalized, policy)
            {
                acc.hints.insert(viol.hint);
                if viol.is_license {
                    acc.saw_license = true;
                    acc.reasons.insert(3);
                    if viol.withheld_license {
                        withheld_license_conflict = true;
                    }
                    if let Some((atom, licenses)) = viol.withheld_atom {
                        extra_withheld_licenses.push(gaps::WithheldLicenseFix { atom, licenses });
                    }
                } else if viol.is_masked_attr {
                    acc.saw_masked = true;
                    acc.reasons.insert(1);
                } else {
                    acc.saw_use = true;
                    acc.reasons.insert(4);
                }
                *has_unfixable_conjunctive = true;
                Vec::new()
            } else {
                normalized
            }
        }
        Err(contradiction) => {
            acc.hints.insert(contradiction.to_string());
            acc.saw_use = true;
            acc.reasons.insert(4);
            *has_unfixable_conjunctive = true;
            Vec::new()
        }
    };

    if config_changes.is_empty() && !withheld_license_conflict {
        *has_unfixable_conjunctive = true;
    }

    // Derive human-readable `config_fixes` and `hints` directly from structured
    // `config_changes` + withheld manual license hints (never regex-parsing strings).
    for change in &config_changes {
        if matches!(change, ConfigChange::Use { .. }) {
            acc.saw_use = true;
            acc.reasons.insert(4);
        }
        acc.config_fixes.insert(config_fix_from_change(change));
        acc.hints.insert(hint_from_change(change));
    }
    for wl in plan
        .withheld_licenses
        .iter()
        .chain(extra_withheld_licenses.iter())
    {
        let joined = wl.licenses.join(" ");
        acc.summary_subjects
            .insert(format!("{} ({})", wl.atom, wl.licenses.join(", ")));
        acc.config_fixes.insert(ConfigFixHint {
            file: FILE_LICENSE.to_owned(),
            line: format!("{} {joined}", wl.atom),
            note: Some("accept required license(s)".to_owned()),
        });
        acc.hints.insert(format!(
            "Add '{} {joined}' to {FILE_LICENSE} (or accept in ACCEPT_LICENSE)",
            wl.atom
        ));
    }

    let license_alternatives: Vec<LicenseAlternative> = plan
        .license_alternatives
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let reason = acc.primary_reason();
    let verbose = provider.request.graph.verbose_conflicts;
    let humanized = humanize_explanation(raw_explanation);
    let (summary, mut explanation) =
        summarize_and_dedup(reason, &acc.summary_subjects, &humanized, verbose);
    if verbose && !verbose_extra.is_empty() {
        if !explanation.is_empty() {
            explanation.push_str("\n\n");
        }
        explanation.push_str(verbose_extra);
    }

    ConflictReport {
        reason,
        summary,
        explanation,
        hints: acc.hints.into_iter().collect(),
        config_fixes: acc.config_fixes.into_iter().collect(),
        config_changes,
        has_unfixable_conjunctive: *has_unfixable_conjunctive,
        withheld_license_conflict,
        license_alternatives,
    }
}
