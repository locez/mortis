//! Translates `resolvo::Conflict` graphs into structured
//! `mortis_plan::ConflictReport` diagnostics with crisp root-cause
//! categorization and actionable hints.

use std::collections::BTreeSet;

use mortis_plan::{ConflictReason, ConflictReport};
use resolvo::conflict::{Conflict, ConflictCause, ConflictEdge, ConflictNode};
use resolvo::runtime::NowOrNeverRuntime;
use resolvo::{Interner, Requirement, Solver};

use crate::intern::VersionSetKey;
use crate::model::ExclusionTag;
use crate::provider::PortageProvider;

/// Builds a [`ConflictReport`] from a `resolvo` UNSAT [`Conflict`].
pub(crate) fn build_conflict_report(
    conflict: &Conflict,
    solver: &Solver<PortageProvider<'_>, NowOrNeverRuntime>,
) -> ConflictReport {
    let graph = conflict.graph(solver);
    let explanation = conflict.display_user_friendly(solver).to_string();
    let provider = solver.provider();

    let mut reasons: BTreeSet<u8> = BTreeSet::new();
    let mut hints: BTreeSet<String> = BTreeSet::new();
    let mut primary: Option<ConflictReason> = None;

    let mut saw_masked = false;
    let mut saw_keyword = false;
    let mut saw_license = false;
    let mut saw_use = false;
    let mut saw_slot = false;
    let mut saw_blocker = false;
    let mut saw_missing = false;

    for idx in graph.graph.node_indices() {
        match graph.graph[idx] {
            ConflictNode::Excluded(string_id) => {
                if let Some(tag) = provider.exclusion_tag(string_id) {
                    match tag {
                        ExclusionTag::Masked { atom } => {
                            saw_masked = true;
                            reasons.insert(1);
                            hints.insert(format!(
                                "Unmask matching package in /etc/portage/package.unmask ({atom})"
                            ));
                        }
                        ExclusionTag::Keyword { missing } => {
                            saw_keyword = true;
                            reasons.insert(2);
                            hints.insert(format!(
                                "Accept keyword(s) [{}] in /etc/portage/package.accept_keywords",
                                missing.join(", ")
                            ));
                        }
                        ExclusionTag::License { missing } => {
                            saw_license = true;
                            reasons.insert(3);
                            hints.insert(format!(
                                "Accept license(s) [{}] in /etc/portage/package.license or ACCEPT_LICENSE",
                                missing.join(", ")
                            ));
                        }
                        ExclusionTag::RequiredUse { expr } => {
                            saw_use = true;
                            reasons.insert(4);
                            hints.insert(format!(
                                "Adjust USE flags in /etc/portage/package.use to satisfy REQUIRED_USE ({expr})"
                            ));
                        }
                        ExclusionTag::BinpkgUseMismatch { flags } => {
                            saw_use = true;
                            reasons.insert(4);
                            hints.insert(format!(
                                "Binary package USE flags [{}] differ; pass --binpkg-respect-use=n or adjust USE",
                                flags.join(", ")
                            ));
                        }
                        ExclusionTag::UsepkgOnly => {
                            saw_missing = true;
                            reasons.insert(7);
                            hints.insert(
                                "Remove -G/--usepkgonly to allow building from source ebuilds"
                                    .to_owned(),
                            );
                        }
                        ExclusionTag::ForceRebuild { .. }
                        | ExclusionTag::InvalidMetadata { .. } => {
                            reasons.insert(8);
                        }
                    }
                }
            }
            ConflictNode::Root | ConflictNode::Solvable(_) | ConflictNode::UnresolvedDependency => {
            }
        }
    }

    // Inspect edges directly (without relying on private petgraph re-exports).
    for edge in graph.graph.edge_indices() {
        let Some((_src, dst)) = graph.graph.edge_endpoints(edge) else {
            continue;
        };
        match graph.graph[edge] {
            ConflictEdge::Conflict(ConflictCause::Constrains(vs_id)) => {
                if let Some(VersionSetKey::Blocker { atom, .. }) = provider.version_set_key(vs_id) {
                    saw_blocker = true;
                    reasons.insert(6);
                    hints.insert(format!(
                        "Resolve blocker {atom} by upgrading or removing the conflicting package"
                    ));
                }
            }
            ConflictEdge::Conflict(ConflictCause::ForbidMultipleInstances) => {
                saw_slot = true;
                reasons.insert(5);
                hints.insert(
                    "Multiple conflicting versions/sub-slots were requested in the same SLOT"
                        .to_owned(),
                );
            }
            ConflictEdge::Requires(creq) => {
                if matches!(graph.graph[dst], ConflictNode::UnresolvedDependency) {
                    classify_unresolved(
                        provider,
                        creq.requirement,
                        &mut saw_use,
                        &mut saw_slot,
                        &mut saw_missing,
                        &mut reasons,
                        &mut hints,
                    );
                }
            }
            ConflictEdge::Conflict(ConflictCause::Excluded | ConflictCause::Locked(_)) => {}
        }
    }

    if reasons.len() == 1 {
        primary = if saw_masked {
            Some(ConflictReason::Masked)
        } else if saw_keyword {
            Some(ConflictReason::Keyword)
        } else if saw_license {
            Some(ConflictReason::License)
        } else if saw_use {
            Some(ConflictReason::UseConflict)
        } else if saw_slot {
            Some(ConflictReason::SlotConflict)
        } else if saw_blocker {
            Some(ConflictReason::Blocker)
        } else if saw_missing {
            Some(ConflictReason::Missing)
        } else {
            Some(ConflictReason::Unsatisfiable)
        };
    }

    let reason = primary.unwrap_or({
        // When a single concrete root cause dominates alongside secondary effects,
        // prefer the most specific category over generic Unsatisfiable.
        if saw_blocker {
            ConflictReason::Blocker
        } else if saw_slot {
            ConflictReason::SlotConflict
        } else if saw_use {
            ConflictReason::UseConflict
        } else if saw_masked {
            ConflictReason::Masked
        } else if saw_keyword {
            ConflictReason::Keyword
        } else if saw_license {
            ConflictReason::License
        } else if saw_missing {
            ConflictReason::Missing
        } else {
            ConflictReason::Unsatisfiable
        }
    });

    let summary = summarize_conflict(reason, &explanation);

    ConflictReport {
        reason,
        summary,
        explanation,
        hints: hints.into_iter().collect(),
    }
}

fn classify_unresolved(
    provider: &PortageProvider<'_>,
    req: Requirement,
    saw_use: &mut bool,
    saw_slot: &mut bool,
    saw_missing: &mut bool,
    reasons: &mut BTreeSet<u8>,
    hints: &mut BTreeSet<String>,
) {
    let vs_ids: Vec<_> = match req {
        Requirement::Single(vs) => vec![vs],
        Requirement::Union(u) => provider.version_sets_in_union(u).collect(),
    };
    let mut classified = false;
    for vs_id in vs_ids {
        let Some(VersionSetKey::Atom { name, atom }) = provider.version_set_key(vs_id) else {
            continue;
        };
        if !atom.use_deps.is_empty() && provider.has_candidate_ignoring_use(name, &atom) {
            *saw_use = true;
            reasons.insert(4);
            let flags: Vec<String> = atom.use_deps.iter().map(ToString::to_string).collect();
            hints.insert(format!(
                "Enable/adjust USE [{}] for {} in /etc/portage/package.use",
                flags.join(", "),
                atom.cpn
            ));
            classified = true;
        } else if atom.slot.as_ref().is_some_and(|s| s.subslot().is_some())
            && provider.has_candidate_in_slot(name)
        {
            *saw_slot = true;
            reasons.insert(5);
            hints.insert(format!(
                "Sub-slot mismatch on {atom}; check installed orphaned packages or rebuild reverse dependencies"
            ));
            classified = true;
        }
    }
    if !classified {
        *saw_missing = true;
        reasons.insert(7);
        hints.insert(format!(
            "No candidate satisfies {}; check repository sync, masks, or package name",
            req.display(provider)
        ));
    }
}

fn summarize_conflict(reason: ConflictReason, explanation: &str) -> String {
    let first_line = explanation
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .unwrap_or("dependency constraints cannot be satisfied");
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
    format!("{prefix}: {first_line}")
}
