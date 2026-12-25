//! Translates `resolvo::Conflict` graphs into structured
//! `mortis_plan::ConflictReport` diagnostics with crisp root-cause
//! categorization, humanized explanations, fuzzy typo hints, and exact
//! host-`ARCH`-filtered copy-pasteable Portage [`ConfigFixHint`] rules.

use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use mortis_plan::{ConfigFixHint, ConflictReason, ConflictReport};
use mortis_pms::{Blocker, Cpn, RequiredUseExpr, SlotDep, parse_required_use};
use mortis_store::use_eval::EffectiveUse;
use resolvo::conflict::{Conflict, ConflictCause, ConflictEdge, ConflictNode};
use resolvo::runtime::NowOrNeverRuntime;
use resolvo::{Interner, Requirement, Solver};

use crate::intern::VersionSetKey;
use crate::model::ExclusionTag;
use crate::provider::{CandidateMeta, PortageProvider};
use crate::target::format_did_you_mean;

const FILE_ACCEPT_KEYWORDS: &str = "/etc/portage/package.accept_keywords/mortis";
const FILE_UNMASK: &str = "/etc/portage/package.unmask/mortis";
const FILE_LICENSE: &str = "/etc/portage/package.license/mortis";
const FILE_USE: &str = "/etc/portage/package.use/mortis";

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum FixGroup {
    Masked,
    Keyword,
    License,
    RequiredUse,
}

struct BestExcluded {
    /// Lower rank is preferred (e.g. `~arch` = 0 over `**` = 1).
    prefer_rank: u8,
    meta: Rc<CandidateMeta>,
    tag: ExclusionTag,
}

#[derive(Default)]
struct ConflictAcc {
    reasons: BTreeSet<u8>,
    hints: BTreeSet<String>,
    config_fixes: BTreeSet<ConfigFixHint>,
    best_excluded: BTreeMap<(Cpn, String, FixGroup), BestExcluded>,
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
        let group_and_rank = match &tag {
            ExclusionTag::Masked { atom } => {
                self.saw_masked = true;
                self.reasons.insert(1);
                if meta.is_none() {
                    self.hints
                        .insert(format!("Unmask matching package in {FILE_UNMASK} ({atom})"));
                }
                Some((FixGroup::Masked, 0u8))
            }
            ExclusionTag::Keyword { missing } => {
                self.saw_keyword = true;
                self.reasons.insert(2);
                let (kw, is_wildcard) = ExclusionTag::host_keyword_for(missing, host_arch);
                if meta.is_none() {
                    self.hints
                        .insert(format!("Accept keyword {kw} in {FILE_ACCEPT_KEYWORDS}"));
                }
                Some((FixGroup::Keyword, u8::from(is_wildcard)))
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
                Some((FixGroup::License, 0u8))
            }
            ExclusionTag::RequiredUse { expr } => {
                self.saw_use = true;
                self.reasons.insert(4);
                if meta.is_none() {
                    self.hints.insert(format!(
                        "Adjust USE flags in {FILE_USE} to satisfy REQUIRED_USE ({expr})"
                    ));
                }
                Some((FixGroup::RequiredUse, 0u8))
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
                None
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
                None
            }
            ExclusionTag::UsepkgOnly => {
                self.saw_missing = true;
                self.reasons.insert(7);
                self.hints.insert(
                    "Remove -G/--usepkgonly to allow building from source ebuilds".to_owned(),
                );
                None
            }
            ExclusionTag::ForceRebuild { .. } | ExclusionTag::InvalidMetadata { .. } => {
                self.reasons.insert(8);
                None
            }
        };

        if let (Some(meta), Some((group, prefer_rank))) = (meta, group_and_rank) {
            let key = (meta.cpv.cpn(), meta.slot.slot.clone(), group);
            let replace = self.best_excluded.get(&key).is_none_or(|cur| {
                prefer_rank < cur.prefer_rank
                    || (prefer_rank == cur.prefer_rank && meta.cpv.version > cur.meta.cpv.version)
            });
            if replace {
                self.best_excluded.insert(
                    key,
                    BestExcluded {
                        prefer_rank,
                        meta,
                        tag,
                    },
                );
            }
        }
    }

    fn emit_best_excluded_fixes(&mut self, host_arch: Option<&str>) {
        let best_list = std::mem::take(&mut self.best_excluded);
        for best in best_list.into_values() {
            let cpv = &best.meta.cpv;
            match &best.tag {
                ExclusionTag::Keyword { missing } => {
                    let (kw, is_wildcard) = ExclusionTag::host_keyword_for(missing, host_arch);
                    self.summary_subjects.insert(format!("={cpv} ({kw})"));
                    let note = if is_wildcard {
                        if missing.iter().any(|k| k == "**") {
                            "live / unkeyworded ebuild".to_owned()
                        } else if let Some(arch) = host_arch {
                            format!("no {arch} keyword (available: {})", missing.join(", "))
                        } else {
                            "unkeyworded for host architecture".to_owned()
                        }
                    } else {
                        format!("accept {kw} keyword")
                    };
                    self.config_fixes.insert(ConfigFixHint {
                        file: FILE_ACCEPT_KEYWORDS.to_owned(),
                        line: format!("={cpv} {kw}"),
                        note: Some(note),
                    });
                    self.hints
                        .insert(format!("Add '={cpv} {kw}' to {FILE_ACCEPT_KEYWORDS}"));
                }
                ExclusionTag::Masked { atom } => {
                    self.summary_subjects.insert(format!("={cpv}"));
                    self.config_fixes.insert(ConfigFixHint {
                        file: FILE_UNMASK.to_owned(),
                        line: format!("={cpv}"),
                        note: Some(format!("masked by {atom}")),
                    });
                    self.hints
                        .insert(format!("Add '={cpv}' to {FILE_UNMASK} (masked by {atom})"));
                }
                ExclusionTag::License { missing } => {
                    self.summary_subjects
                        .insert(format!("={cpv} ({})", missing.join(", ")));
                    let lic_line = missing.join(" ");
                    self.config_fixes.insert(ConfigFixHint {
                        file: FILE_LICENSE.to_owned(),
                        line: format!("={cpv} {lic_line}"),
                        note: Some("accept required license(s)".to_owned()),
                    });
                    self.hints.insert(format!(
                        "Add '={cpv} {lic_line}' to {FILE_LICENSE} (or accept in ACCEPT_LICENSE)"
                    ));
                }
                ExclusionTag::RequiredUse { expr } => {
                    self.summary_subjects.insert(format!("={cpv}"));
                    if let Some(flips) = suggest_required_use_fix(expr, &best.meta.eff_use) {
                        let flags = flips.join(" ");
                        self.config_fixes.insert(ConfigFixHint {
                            file: FILE_USE.to_owned(),
                            line: format!("={cpv} {flags}"),
                            note: Some(format!("satisfies REQUIRED_USE: {expr}")),
                        });
                        self.hints.insert(format!(
                            "Add '={cpv} {flags}' to {FILE_USE} to satisfy REQUIRED_USE ({expr})"
                        ));
                    } else {
                        self.hints.insert(format!(
                            "Adjust USE flags for ={cpv} in {FILE_USE} to satisfy REQUIRED_USE ({expr})"
                        ));
                    }
                }
                ExclusionTag::BinpkgUseMismatch { .. }
                | ExclusionTag::BinpkgChangedDeps
                | ExclusionTag::UsepkgOnly
                | ExclusionTag::ForceRebuild { .. }
                | ExclusionTag::InvalidMetadata { .. } => {}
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
                    continue;
                }
                Some(VersionSetKey::Atom { name, atom }) => {
                    if !atom.use_deps.is_empty() && provider.has_candidate_ignoring_use(name, &atom)
                    {
                        self.saw_use = true;
                        self.reasons.insert(4);
                        let target_spec = use_fix_target_spec(provider, name, &atom);
                        self.summary_subjects.insert(atom.to_string());
                        let mut req_tokens = Vec::new();
                        for u in &atom.use_deps {
                            match u.required {
                                Some(true) => req_tokens.push(u.flag.clone()),
                                Some(false) => req_tokens.push(format!("-{}", u.flag)),
                                None => {}
                            }
                        }
                        if !req_tokens.is_empty() {
                            let flags = req_tokens.join(" ");
                            self.config_fixes.insert(ConfigFixHint {
                                file: FILE_USE.to_owned(),
                                line: format!("{target_spec} {flags}"),
                                note: Some(format!("required by {atom}")),
                            });
                            self.hints.insert(format!(
                                "Add '{target_spec} {flags}' to {FILE_USE} (required by {atom})"
                            ));
                        } else {
                            let flags: Vec<String> =
                                atom.use_deps.iter().map(ToString::to_string).collect();
                            self.hints.insert(format!(
                                "Enable/adjust USE [{}] for {target_spec} in {FILE_USE}",
                                flags.join(", "),
                            ));
                        }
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

/// Builds a [`ConflictReport`] from a `resolvo` UNSAT [`Conflict`].
pub(crate) fn build_conflict_report(
    conflict: &Conflict,
    solver: &Solver<PortageProvider<'_>, NowOrNeverRuntime>,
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
                        if let Some(vdb_idxs) = provider.data().vdb.by_cpn.get(&atom.cpn) {
                            for &vdb_idx in vdb_idxs {
                                let vdb = &provider.data().vdb.packages[vdb_idx];
                                let m = provider.cached_vdb_meta(vdb_idx);
                                if !atom.matches_full(
                                    &m.cpv,
                                    &m.slot,
                                    (!m.repo.is_empty()).then_some(m.repo.as_str()),
                                    &m.eff_use.iuse_effective,
                                    &m.eff_use.enabled,
                                ) {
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
                    if let Some(VersionSetKey::ProtectedSlot { name, reason }) =
                        provider.version_set_key(vs_id)
                    {
                        acc.saw_blocker = true;
                        acc.reasons.insert(6);
                        let pkg_name = provider.display_name(name).to_string();
                        acc.hints.insert(format!(
                            "Installed {pkg_name} cannot be auto-uninstalled ({reason})"
                        ));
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

    acc.emit_best_excluded_fixes(host_arch);

    let reason = acc.primary_reason();
    let humanized = humanize_explanation(&raw_explanation);
    let (summary, explanation) = summarize_and_dedup(reason, &acc.summary_subjects, &humanized);

    ConflictReport {
        reason,
        summary,
        explanation,
        hints: acc.hints.into_iter().collect(),
        config_fixes: acc.config_fixes.into_iter().collect(),
    }
}

fn use_fix_target_spec(
    provider: &PortageProvider<'_>,
    name: resolvo::NameId,
    atom: &crate::model::GroundedAtom,
) -> String {
    if atom.op.is_some()
        && let Some(cpv) = provider.best_candidate_ignoring_use(name, atom)
    {
        return format!("={cpv}");
    }
    if let Some(slot) = atom.slot.as_ref().and_then(SlotDep::slot) {
        return format!("{}:{slot}", atom.cpn);
    }
    atom.cpn.to_string()
}

fn suggest_required_use_fix(expr_raw: &str, eff_use: &EffectiveUse) -> Option<Vec<String>> {
    let parsed = parse_required_use(expr_raw).ok()?;
    let mut flags = BTreeSet::new();
    collect_required_use_flags(&parsed, &mut flags);
    let mutable: Vec<String> = flags
        .into_iter()
        .filter(|f| !eff_use.forced.contains(f) && !eff_use.masked.contains(f))
        .take(24)
        .collect();
    if mutable.is_empty() {
        return None;
    }

    // Prefer single-flag flips (preferring enabling a disabled flag over disabling
    // an enabled flag when both satisfy `REQUIRED_USE`, tie-broken alphabetically).
    let mut single_fixes: Vec<(bool, String)> = Vec::new();
    for f in &mutable {
        let was_on = eff_use.enabled.contains(f);
        let ok = parsed.evaluate(false, &mut |name| {
            if name == f {
                !was_on
            } else {
                eff_use.enabled.contains(name)
            }
        });
        if ok {
            let token = if was_on { format!("-{f}") } else { f.clone() };
            single_fixes.push((was_on, token));
        }
    }
    if let Some((_, best)) = single_fixes.into_iter().min() {
        return Some(vec![best]);
    }

    if mutable.len() <= 12 {
        for i in 0..mutable.len() {
            for j in (i + 1)..mutable.len() {
                let f1 = &mutable[i];
                let f2 = &mutable[j];
                let on1 = eff_use.enabled.contains(f1);
                let on2 = eff_use.enabled.contains(f2);
                let ok = parsed.evaluate(false, &mut |name| {
                    if name == f1 {
                        !on1
                    } else if name == f2 {
                        !on2
                    } else {
                        eff_use.enabled.contains(name)
                    }
                });
                if ok {
                    let t1 = if on1 { format!("-{f1}") } else { f1.clone() };
                    let t2 = if on2 { format!("-{f2}") } else { f2.clone() };
                    return Some(vec![t1, t2]);
                }
            }
        }
    }
    None
}

fn collect_required_use_flags(expr: &RequiredUseExpr, out: &mut BTreeSet<String>) {
    match expr {
        RequiredUseExpr::Flag { name, .. } => {
            out.insert(name.clone());
        }
        RequiredUseExpr::AllOf(v)
        | RequiredUseExpr::AnyOf(v)
        | RequiredUseExpr::ExactlyOneOf(v)
        | RequiredUseExpr::AtMostOneOf(v) => {
            for item in v {
                collect_required_use_flags(item, out);
            }
        }
        RequiredUseExpr::UseCond { flag, body, .. } => {
            out.insert(flag.clone());
            for item in body {
                collect_required_use_flags(item, out);
            }
        }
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
        let mut shown: Vec<&str> = subjects.iter().take(3).map(String::as_str).collect();
        if subjects.len() > 3 {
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
