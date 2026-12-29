//! Translates `resolvo::Conflict` graphs into structured
//! `mortis_plan::ConflictReport` diagnostics with crisp root-cause
//! categorization, humanized explanations, fuzzy typo hints, structured
//! `--autounmask-write` [`mortis_plan::ConfigChange`] synthesis, single-pass
//! multi-gap visibility extraction, `|| ( LicA LicB )` license choices, and
//! conjunctive/disjunctive Mixed UNSAT fixability guards.

mod checks;
mod fixability;
mod gaps;
mod license;

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use mortis_plan::{
    ConfigChange, ConfigFixHint, ConflictReason, ConflictReport, LicenseAlternative,
    normalize_config_changes,
};
use mortis_pms::{Blocker, Cpn};
use resolvo::conflict::{Conflict, ConflictCause, ConflictEdge, ConflictGraph, ConflictNode};
use resolvo::runtime::NowOrNeverRuntime;
use resolvo::{ConditionalRequirement, Interner, NameId, Requirement, SolvableId, Solver};

use self::checks::{
    FILE_ACCEPT_KEYWORDS, FILE_LICENSE, FILE_UNMASK, FILE_USE, config_fix_from_change,
    detect_cross_atom_use_contradiction, hint_from_change, use_fix_target_spec,
    verify_merged_use_changes,
};
use self::fixability::evaluate_fixability;
use crate::intern::{NameKey, VersionSetKey};
use crate::model::ExclusionTag;
use crate::provider::{CandidateMeta, PortageProvider};
use crate::target::format_did_you_mean;

#[derive(Default)]
struct ConflictAcc {
    reasons: BTreeSet<u8>,
    hints: BTreeSet<String>,
    config_fixes: BTreeSet<ConfigFixHint>,
    summary_subjects: BTreeSet<String>,
    saw_masked: bool,
    saw_keyword: bool,
    saw_license: bool,
    saw_use: bool,
    saw_slot: bool,
    saw_blocker: bool,
    saw_missing: bool,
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
            ExclusionTag::RequiredUse { expr } => {
                self.saw_use = true;
                self.reasons.insert(4);
                if meta.is_none() {
                    self.hints.insert(format!(
                        "Adjust USE flags in {FILE_USE} to satisfy REQUIRED_USE ({expr})"
                    ));
                }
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
                            let vdb = &provider.data().vdb.packages[vdb_idx];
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
    let mut withheld_license_conflict = summary_eval.withheld_license_conflict;
    let allow_license = provider.request.autounmask_license != Some(false);
    let mut extra_withheld_licenses = Vec::new();

    for hint in summary_eval.plan.extra_hints {
        acc.hints.insert(hint);
    }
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

    for fix in &summary_eval.plan.fixes {
        if let Some(subj) = &fix.summary_subject {
            acc.summary_subjects.insert(subj.clone());
        }
    }

    let raw_changes: Vec<ConfigChange> = summary_eval
        .plan
        .fixes
        .iter()
        .map(|f| f.change.clone())
        .collect();

    let config_changes = match normalize_config_changes(raw_changes) {
        Ok(normalized) => {
            if let Some(contradiction) = detect_cross_atom_use_contradiction(
                provider,
                &summary_eval.plan.fixes,
                &summary_eval.plan.locked_use_constraints,
                &normalized,
            ) {
                acc.hints.insert(contradiction.to_string());
                acc.saw_use = true;
                acc.reasons.insert(4);
                has_unfixable_conjunctive = true;
                Vec::new()
            } else if let Some(viol) = verify_merged_use_changes(
                provider,
                &summary_eval.plan.fixes,
                &normalized,
                allow_license,
            ) {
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
                has_unfixable_conjunctive = true;
                Vec::new()
            } else {
                normalized
            }
        }
        Err(contradiction) => {
            acc.hints.insert(contradiction.to_string());
            acc.saw_use = true;
            acc.reasons.insert(4);
            has_unfixable_conjunctive = true;
            Vec::new()
        }
    };

    if config_changes.is_empty() && !withheld_license_conflict {
        has_unfixable_conjunctive = true;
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
    for wl in summary_eval
        .plan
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

    let license_alternatives: Vec<LicenseAlternative> = summary_eval
        .plan
        .license_alternatives
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let reason = acc.primary_reason();
    let verbose = provider.request.verbose_conflicts;
    let humanized = humanize_explanation(&raw_explanation);
    let (summary, mut explanation) =
        summarize_and_dedup(reason, &acc.summary_subjects, &humanized, verbose);
    if verbose {
        let extra = format_verbose_conflict_details(&graph, provider, root_reqs);
        if !extra.is_empty() {
            if !explanation.is_empty() {
                explanation.push_str("\n\n");
            }
            explanation.push_str(&extra);
        }
    }

    ConflictReport {
        reason,
        summary,
        explanation,
        hints: acc.hints.into_iter().collect(),
        config_fixes: acc.config_fixes.into_iter().collect(),
        config_changes,
        has_unfixable_conjunctive,
        withheld_license_conflict,
        license_alternatives,
    }
}

/// Cleans internal `resolvo` syntax (`*`, `|| (...)`, `(preferred branch)`,
/// `subslot != ...`) into concise Gentoo-friendly conflict tree lines.
fn humanize_explanation(raw: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim_start();
        let indent = &line[..line.len() - trimmed.len()];
        let cleaned = clean_conflict_fragment(trimmed);
        lines.push(format!("{indent}{cleaned}"));
    }
    lines.join("\n")
}

fn clean_requirement_display(s: &str) -> String {
    clean_conflict_fragment(s).trim_end_matches(" *").to_owned()
}

fn clean_conflict_fragment(s: &str) -> String {
    let mut out = s
        .replace("(preferred branch)", "preferred alternative")
        .replace("subslot != ", "sub-slot changes from ");
    // Strip standalone ` *` wildcard tokens that `resolvo` appends after `cat/pkg:slot`.
    for pat in [
        (" * cannot", " cannot"),
        (" * is ", " is "),
        (" * would ", " would "),
        (" *,", ","),
        (" *;", ";"),
        (" *.", "."),
    ] {
        out = out.replace(pat.0, pat.1);
    }
    while out.contains("  ") {
        out = out.replace("  ", " ");
    }
    out.trim_end().to_owned()
}

/// Builds a crisp one-line `summary` and strips any verbatim duplicate header
/// line from `explanation` so the CLI never prints the same line twice.
fn summarize_and_dedup(
    reason: ConflictReason,
    subjects: &BTreeSet<String>,
    humanized: &str,
    verbose_conflicts: bool,
) -> (String, String) {
    let prefix = match reason {
        ConflictReason::Missing => "missing package or version",
        ConflictReason::Masked => "masked candidate",
        ConflictReason::Keyword => "missing ACCEPT_KEYWORDS",
        ConflictReason::License => "unaccepted LICENSE",
        ConflictReason::UseConflict => "USE / REQUIRED_USE conflict",
        ConflictReason::SlotConflict => "slot / sub-slot conflict",
        ConflictReason::Blocker => "blocker conflict",
        ConflictReason::Cycle => "circular dependency",
        ConflictReason::Unsatisfiable => "unsatisfiable dependencies",
    };

    let mut lines: Vec<&str> = humanized.lines().collect();
    // Strip `resolvo`'s generic top boilerplate header when tree details follow.
    if lines.len() > 1
        && lines
            .first()
            .is_some_and(|l| l.trim() == "The following packages are incompatible")
    {
        lines.remove(0);
    }

    let summary = if !subjects.is_empty() {
        let mut shown: Vec<&str> = if verbose_conflicts {
            subjects.iter().map(String::as_str).collect()
        } else {
            subjects.iter().take(3).map(String::as_str).collect()
        };
        if !verbose_conflicts && subjects.len() > 3 {
            shown.push("...");
        }
        format!("{prefix}: {}", shown.join(", "))
    } else if lines.len() <= 1 {
        let single = lines
            .first()
            .map(|l| strip_tree_prefix(l))
            .filter(|l| !l.is_empty())
            .unwrap_or("dependency constraints cannot be satisfied");
        return (format!("{prefix}: {single}"), String::new());
    } else {
        prefix.to_owned()
    };

    // Guard against any verbatim duplication between `summary` and first line of `explanation`.
    if let Some(first) = lines.first()
        && first.trim() == summary
    {
        lines.remove(0);
    }

    (summary, lines.join("\n"))
}

fn format_verbose_conflict_details(
    graph: &ConflictGraph<SolvableId>,
    provider: &PortageProvider<'_>,
    root_reqs: &[ConditionalRequirement],
) -> String {
    let mut slots: BTreeMap<(Cpn, String), NameId> = BTreeMap::new();
    let mut parents: BTreeMap<NameId, BTreeSet<String>> = BTreeMap::new();

    let mut record_slot = |name_id: NameId| {
        if let NameKey::PkgSlot { cpn, slot } = provider.name_key(name_id) {
            slots.insert((cpn, slot), name_id);
        }
    };

    for idx in graph.graph.node_indices() {
        if let ConflictNode::Solvable(sid) = graph.graph[idx] {
            record_slot(provider.solvable_name(sid));
        }
    }

    for edge in graph.graph.edge_indices() {
        let Some((src, _)) = graph.graph.edge_endpoints(edge) else {
            continue;
        };
        let parent_label = match graph.graph[src] {
            ConflictNode::Root => "root".to_owned(),
            ConflictNode::Solvable(sid) => provider.display_solvable(sid).to_string(),
            ConflictNode::UnresolvedDependency | ConflictNode::Excluded(_) => continue,
        };
        match graph.graph[edge] {
            ConflictEdge::Requires(creq) => {
                let vs_ids: Vec<_> = match creq.requirement {
                    Requirement::Single(vs) => vec![vs],
                    Requirement::Union(u) => provider.version_sets_in_union(u).collect(),
                };
                for vs_id in vs_ids {
                    record_vs_parent(
                        provider,
                        vs_id,
                        &parent_label,
                        &mut record_slot,
                        &mut parents,
                    );
                }
            }
            ConflictEdge::Conflict(ConflictCause::Constrains(vs_id)) => {
                record_vs_parent(
                    provider,
                    vs_id,
                    &parent_label,
                    &mut record_slot,
                    &mut parents,
                );
            }
            ConflictEdge::Conflict(_) => {}
        }
    }

    // Also include direct root requirements targeting any already-conflicted slot
    // so parents omitted from the minimal CDCL core are still visible.
    for creq in root_reqs {
        if creq.condition.is_some() {
            continue;
        }
        let vs_ids: Vec<_> = match creq.requirement {
            Requirement::Single(vs) => vec![vs],
            Requirement::Union(u) => provider.version_sets_in_union(u).collect(),
        };
        for vs_id in vs_ids {
            if let Some(VersionSetKey::Atom { name, atom }) = provider.version_set_key(vs_id)
                && slots.values().any(|&id| id == name)
            {
                parents
                    .entry(name)
                    .or_default()
                    .insert(format!("root ({atom})"));
            }
        }
    }

    if slots.is_empty() {
        return String::new();
    }

    let mut lines = vec!["Detailed conflict candidates:".to_owned()];
    for ((cpn, slot), name_id) in slots {
        lines.push(format!("{cpn}:{slot}"));
        if let Some(req_by) = parents.get(&name_id)
            && !req_by.is_empty()
        {
            let joined: Vec<&str> = req_by.iter().map(String::as_str).collect();
            lines.push(format!("  required by: {}", joined.join(", ")));
        }

        let mut cands: Vec<(Rc<CandidateMeta>, String)> = provider
            .slot_candidate_sids(name_id)
            .into_iter()
            .filter_map(|sid| {
                let meta = provider.solvable_meta(sid)?;
                let label = provider.display_solvable(sid).to_string();
                Some((meta, label))
            })
            .collect();
        cands.sort_by(|(ma, la), (mb, lb)| {
            mb.cpv
                .version
                .cmp(&ma.cpv.version)
                .then_with(|| mb.repo_priority.cmp(&ma.repo_priority))
                .then_with(|| la.cmp(lb))
        });

        if cands.is_empty() {
            lines.push("  candidates (0): none in repositories or VDB".to_owned());
            continue;
        }
        lines.push(format!("  candidates ({}):", cands.len()));
        for (meta, label) in cands {
            let status = match &meta.excluded {
                Some(tag) => format!("excluded: {tag}"),
                None if meta.is_vdb => "installed".to_owned(),
                None => "available".to_owned(),
            };
            let use_summary = format_candidate_use(&meta);
            if use_summary.is_empty() {
                lines.push(format!("    - {label} [{status}]"));
            } else {
                lines.push(format!("    - {label} [{status}; USE=\"{use_summary}\"]"));
            }
        }
    }
    lines.join("\n")
}

fn record_vs_parent(
    provider: &PortageProvider<'_>,
    vs_id: resolvo::VersionSetId,
    parent_label: &str,
    record_slot: &mut impl FnMut(NameId),
    parents: &mut BTreeMap<NameId, BTreeSet<String>>,
) {
    match provider.version_set_key(vs_id) {
        Some(VersionSetKey::Atom { name, atom }) => {
            record_slot(name);
            parents
                .entry(name)
                .or_default()
                .insert(format!("{parent_label} ({atom})"));
        }
        Some(VersionSetKey::Blocker { name, atom, .. }) => {
            record_slot(name);
            parents
                .entry(name)
                .or_default()
                .insert(format!("{parent_label} (blocker {atom})"));
        }
        Some(VersionSetKey::ProtectedSlot { name, reason }) => {
            record_slot(name);
            parents
                .entry(name)
                .or_default()
                .insert(format!("{parent_label} ({reason})"));
        }
        _ => {}
    }
}

fn format_candidate_use(meta: &CandidateMeta) -> String {
    if meta.eff_use.iuse.is_empty() {
        return String::new();
    }
    let mut enabled: Vec<&str> = Vec::new();
    let mut disabled: Vec<String> = Vec::new();
    for flag in &meta.eff_use.iuse {
        if meta.eff_use.enabled.contains(flag) {
            enabled.push(flag.as_str());
        } else {
            disabled.push(format!("-{flag}"));
        }
    }
    let mut parts: Vec<&str> = enabled;
    parts.extend(disabled.iter().map(String::as_str));
    parts.join(" ")
}

fn strip_tree_prefix(line: &str) -> &str {
    let mut s = line.trim();
    loop {
        if let Some(rest) = s
            .strip_prefix("├─")
            .or_else(|| s.strip_prefix("└─"))
            .or_else(|| s.strip_prefix('│'))
        {
            s = rest.trim_start();
        } else {
            return s;
        }
    }
}
