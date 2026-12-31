//! Conflict explanation humanization, summary deduplication, and verbose
//! candidate formatting.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use mortis_plan::ConflictReason;
use mortis_pms::Cpn;
use resolvo::conflict::{ConflictCause, ConflictEdge, ConflictGraph, ConflictNode};
use resolvo::{ConditionalRequirement, Interner, NameId, Requirement, SolvableId};

use crate::intern::{NameKey, VersionSetKey};
use crate::provider::{CandidateMeta, PortageProvider};

/// Cleans internal `resolvo` syntax (`*`, `|| (...)`, `(preferred branch)`,
/// `subslot != ...`) into concise Gentoo-friendly conflict tree lines.
pub(super) fn humanize_explanation(raw: &str) -> String {
    let mut lines: Vec<String> = Vec::new();
    for line in raw.lines() {
        let trimmed = line.trim_start();
        let indent = &line[..line.len() - trimmed.len()];
        let cleaned = clean_conflict_fragment(trimmed);
        lines.push(format!("{indent}{cleaned}"));
    }
    lines.join("\n")
}

pub(super) fn clean_requirement_display(s: &str) -> String {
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
pub(super) fn summarize_and_dedup(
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

pub(super) fn format_verbose_conflict_details(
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
            ConflictNode::Solvable(sid) => match provider.solvable_entry(sid) {
                crate::intern::SolvableEntry::AnyOfBranch {
                    owner_sid,
                    group_id,
                    ..
                } if provider.multislot_group_atom(group_id).is_some() => match owner_sid {
                    Some(osid) => provider.display_solvable(osid).to_string(),
                    None => "root".to_owned(),
                },
                _ => provider.display_solvable(sid).to_string(),
            },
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
            match provider.version_set_key(vs_id) {
                Some(VersionSetKey::Atom { name, atom })
                    if slots.values().any(|&id| id == name) =>
                {
                    parents
                        .entry(name)
                        .or_default()
                        .insert(format!("root ({atom})"));
                }
                Some(VersionSetKey::AnyOfAll { name }) => {
                    if let NameKey::AnyOfGroup(gid) = provider.name_key(name)
                        && let Some(atom) = provider.multislot_group_atom(gid)
                    {
                        for ((cpn, _), &slot_name_id) in &slots {
                            if *cpn == atom.cpn {
                                parents
                                    .entry(slot_name_id)
                                    .or_default()
                                    .insert(format!("root ({atom})"));
                            }
                        }
                    }
                }
                _ => {}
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
