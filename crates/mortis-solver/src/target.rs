//! Shared target resolution for bare package names (`pkg`, `pkg:slot`,
//! `pkg::repo`, `pkg:slot::repo`), rich ambiguous candidate formatting
//! (`[installed]` + 1-line `DESCRIPTION`), and fuzzy `"did you mean?"` hints.

use std::collections::BTreeSet;

use mortis_plan::{ConflictReason, ConflictReport, PlanError};
use mortis_pms::{Cpn, DepAtom};
use mortis_store::cache::RepoIndex;
use mortis_store::config::PortageConfig;
use mortis_store::fuzzy::{suggest, suggest_cpns};
use mortis_store::packages::BinpkgIndex;
use mortis_store::vdb::VdbIndex;

use crate::provider::SolverData;
use crate::updates::ScopedUpdates;

const MAX_SUGGESTIONS: usize = 3;
const MAX_DESC_CHARS: usize = 96;

/// Structured target-parsing error separating concise `summary`, optional
/// detail `explanation` (never duplicating `summary`), and actionable `hints`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TargetError {
    pub(crate) summary: String,
    pub(crate) explanation: String,
    pub(crate) hints: Vec<String>,
}

impl TargetError {
    pub(crate) fn into_conflict_report(self) -> ConflictReport {
        ConflictReport {
            reason: ConflictReason::Missing,
            summary: self.summary,
            explanation: self.explanation,
            hints: self.hints,
            config_fixes: Vec::new(),
            config_changes: Vec::new(),
            has_unfixable_conjunctive: true,
            withheld_license_conflict: false,
            license_alternatives: Vec::new(),
        }
    }

    pub(crate) fn format_flat(&self) -> String {
        let mut out = self.summary.clone();
        if !self.explanation.trim().is_empty() {
            out.push('\n');
            out.push_str(&self.explanation);
        }
        for hint in &self.hints {
            out.push_str("\nhint: ");
            out.push_str(hint);
        }
        out
    }
}

/// Outcome of resolving a package target strictly against installed VDB entries.
#[derive(Debug, Clone)]
pub(crate) enum VdbTargetResult {
    /// Successfully resolved to a concrete `DepAtom`.
    Atom(DepAtom),
    /// Bare package name (with optional `:slot`/`::repo`) matched no installed package.
    NotInstalled {
        /// Optional `"did you mean: ...?"` suggestion text.
        suggestion: Option<String>,
    },
    /// Bare package name matched multiple installed categories.
    Ambiguous(TargetError),
    /// Malformed package atom string.
    Invalid(TargetError),
}

/// Parses a bare (category-less) package target such as `python`,
/// `python:3.13`, `autoconf:2.72`, `mortis-bin::locez`, `python:3.13::gentoo`,
/// or `openssl:0/3` into `(package_name, template_atom)` using `mortis-pms`'s
/// exact `DepAtom` grammar.
///
/// Returns `None` if `raw` already specifies a category (`cat/pkg`), starts
/// with a set (`@`) or version/blocker operator (`=`, `<`, `>`, `~`, `!`), or
/// has an invalid `:slot`/`::repo`/`[use]` qualifier.
pub(crate) fn parse_bare_template(raw: &str) -> Option<(String, DepAtom)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with(['@', '!', '=', '<', '>', '~']) {
        return None;
    }
    let split_at = trimmed.find([':', '[']).unwrap_or(trimmed.len());
    let (pkg_name, suffix) = trimmed.split_at(split_at);
    if pkg_name.is_empty() || pkg_name.contains('/') {
        return None;
    }
    // Validate package name and any `:slot[/subslot][=|*]`, `::repo`, `[use]`
    // qualifiers through `DepAtom`'s authoritative PMS parser.
    let probe = format!("synthetic-cat/{pkg_name}{suffix}");
    let template: DepAtom = probe.parse().ok()?;
    if template.cpn.package != pkg_name {
        return None;
    }
    Some((pkg_name.to_owned(), template))
}

/// Resolves a CLI target token against loaded repository/VDB/binpkg indexes
/// (full `DepAtom`, bare `pkg`, `pkg:slot`, `pkg::repo`, `pkg:slot::repo`),
/// returning rich `[installed]` + 1-line `DESCRIPTION` diagnostics on ambiguity
/// and fuzzy `"did you mean?"` hints on missing/invalid targets.
pub(crate) fn resolve_solver_target<'a>(
    repos: &RepoIndex,
    vdb: &VdbIndex,
    binpkgs: &BinpkgIndex,
    updates: &ScopedUpdates,
    known_cpns: impl IntoIterator<Item = &'a Cpn>,
    raw: &str,
) -> Result<DepAtom, TargetError> {
    let trimmed = raw.trim();
    if let Ok(atom) = trimmed.parse::<DepAtom>() {
        return Ok(atom);
    }

    let mut all_cpns: Vec<&Cpn> = known_cpns.into_iter().collect();
    for cpn in repos.uncached_by_cpn.keys() {
        all_cpns.push(cpn);
    }

    if let Some((pkg_name, mut template)) = parse_bare_template(trimmed) {
        let mut matches: BTreeSet<Cpn> = BTreeSet::new();
        for cpn in &all_cpns {
            if cpn.package == pkg_name {
                matches.insert(normalize_cpn(vdb, binpkgs, updates, cpn));
            }
        }
        if !updates.is_empty() {
            for pkg in &vdb.packages {
                let eff = updates.effective_vdb_cpv_slot(pkg).0.cpn();
                if pkg.cpn.package == pkg_name || eff.package == pkg_name {
                    matches.insert(eff);
                }
            }
            for pkg in &binpkgs.packages {
                let eff = updates.effective_binpkg_cpv_slot(pkg).0.cpn();
                if pkg.cpn.package == pkg_name || eff.package == pkg_name {
                    matches.insert(eff);
                }
            }
        }

        // If `:slot` or `::repo` was supplied and narrows multi-category hits
        // down to a unique package, disambiguate automatically.
        if matches.len() > 1 && (template.slot.is_some() || template.repo.is_some()) {
            let narrowed: BTreeSet<Cpn> = matches
                .iter()
                .filter(|cpn| {
                    solver_cpn_matches_qualifiers(repos, vdb, binpkgs, updates, cpn, &template)
                })
                .cloned()
                .collect();
            if !narrowed.is_empty() {
                matches = narrowed;
            }
        }
        disambiguate_non_virtual(&mut matches);

        return match matches.len() {
            1 => {
                template.cpn = matches.into_iter().next().unwrap();
                Ok(template)
            }
            0 => {
                let mut hints = Vec::new();
                if let Some(dym) = format_did_you_mean(all_cpns, trimmed) {
                    hints.push(dym);
                }
                Err(TargetError {
                    summary: format!("no package matching target '{trimmed}'"),
                    explanation: String::new(),
                    hints,
                })
            }
            _ => Err(format_ambiguous_solver(
                trimmed, &matches, &template, repos, vdb, updates,
            )),
        };
    }

    let mut hints = Vec::new();
    if !trimmed.starts_with(['=', '<', '>', '~', '!'])
        && format!("={trimmed}").parse::<DepAtom>().is_ok()
    {
        hints.push(format!(
            "Versioned atoms require an operator prefix (e.g. '={trimmed}')"
        ));
    }
    if let Some(dym) = format_did_you_mean(all_cpns, trimmed) {
        hints.push(dym);
    }
    Err(TargetError {
        summary: format!("invalid package atom '{trimmed}'"),
        explanation: String::new(),
        hints,
    })
}

/// Resolves a package target strictly against installed VDB entries (used by
/// both `depclean` and `why`, never touching repositories), honoring
/// `profiles/updates` moves and slotmoves.
pub(crate) fn resolve_vdb_target(
    vdb: &VdbIndex,
    updates: &ScopedUpdates,
    raw: &str,
    label: &str,
) -> VdbTargetResult {
    let trimmed = raw.trim();
    if let Ok(atom) = trimmed.parse::<DepAtom>() {
        return VdbTargetResult::Atom(atom);
    }

    let eff_cpns: BTreeSet<Cpn> = if updates.is_empty() {
        vdb.by_cpn.keys().cloned().collect()
    } else {
        vdb.packages
            .iter()
            .map(|p| updates.effective_vdb_cpv_slot(p).0.cpn())
            .collect()
    };

    if let Some((pkg_name, mut template)) = parse_bare_template(trimmed) {
        let mut matches: BTreeSet<Cpn> = BTreeSet::new();
        if updates.is_empty() {
            for cpn in &eff_cpns {
                if cpn.package == pkg_name {
                    matches.insert(cpn.clone());
                }
            }
        } else {
            for p in &vdb.packages {
                let eff = updates.effective_vdb_cpv_slot(p).0.cpn();
                if p.cpn.package == pkg_name || eff.package == pkg_name {
                    matches.insert(eff);
                }
            }
        }

        if matches.len() > 1 && (template.slot.is_some() || template.repo.is_some()) {
            let narrowed: BTreeSet<Cpn> = matches
                .iter()
                .filter(|cpn| vdb_cpn_matches_qualifiers(vdb, updates, cpn, &template))
                .cloned()
                .collect();
            if !narrowed.is_empty() {
                matches = narrowed;
            }
        }
        disambiguate_non_virtual(&mut matches);

        return match matches.len() {
            1 => {
                template.cpn = matches.into_iter().next().unwrap();
                VdbTargetResult::Atom(template)
            }
            0 => VdbTargetResult::NotInstalled {
                suggestion: format_did_you_mean(eff_cpns.iter(), trimmed),
            },
            _ => VdbTargetResult::Ambiguous(format_ambiguous_vdb(
                trimmed, label, &matches, &template, vdb, updates,
            )),
        };
    }

    let mut hints = Vec::new();
    if !trimmed.starts_with(['=', '<', '>', '~', '!'])
        && format!("={trimmed}").parse::<DepAtom>().is_ok()
    {
        hints.push(format!(
            "Versioned atoms require an operator prefix (e.g. '={trimmed}')"
        ));
    }
    if let Some(dym) = format_did_you_mean(eff_cpns.iter(), trimmed) {
        hints.push(dym);
    }
    VdbTargetResult::Invalid(TargetError {
        summary: format!("invalid {label} atom '{trimmed}'"),
        explanation: String::new(),
        hints,
    })
}

/// Canonicalizes a CLI target token against loaded [`SolverData`].
///
/// - `@set` tokens are returned unchanged (trimmed).
/// - Full `DepAtom` strings (`cat/pkg`, `=cpv`, `cat/pkg:slot::repo`) are
///   validated and returned in canonical form.
/// - Bare targets (`ripgrep`, `python:3.13`, `mortis-bin::locez`,
///   `python:3.13::gentoo`) are resolved to canonical `cat/pkg...` atoms so
///   downstream callers (such as `@world` recording) never receive bare names.
pub fn canonicalize_target(data: &SolverData, raw: &str) -> Result<String, PlanError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('@') {
        return Ok(trimmed.to_owned());
    }
    let updates = ScopedUpdates::from_config(&data.config);
    let mut known: BTreeSet<Cpn> = data.repos.by_cpn.keys().cloned().collect();
    if updates.is_empty() {
        known.extend(data.vdb.by_cpn.keys().cloned());
        known.extend(data.binpkgs.by_cpn.keys().cloned());
    } else {
        for pkg in &data.vdb.packages {
            known.insert(updates.effective_vdb_cpv_slot(pkg).0.cpn());
        }
        for pkg in &data.binpkgs.packages {
            known.insert(updates.effective_binpkg_cpv_slot(pkg).0.cpn());
        }
    }
    resolve_solver_target(
        &data.repos,
        &data.vdb,
        &data.binpkgs,
        &updates,
        known.iter(),
        trimmed,
    )
    .map(|atom| updates.rewrite_root_atom(&data.vdb, &atom).to_string())
    .map_err(|err| PlanError::Source(err.format_flat()))
}

/// Builds a `"did you mean: ...?"` suggestion string using `mortis_store::fuzzy::suggest_cpns`.
pub(crate) fn format_did_you_mean<'a>(
    candidates: impl IntoIterator<Item = &'a Cpn>,
    query: &str,
) -> Option<String> {
    let hits = suggest_cpns(query, candidates, MAX_SUGGESTIONS);
    if hits.is_empty() {
        return None;
    }
    let list: Vec<String> = hits.into_iter().map(ToString::to_string).collect();
    Some(format!("did you mean: {}?", list.join(", ")))
}

/// Builds a `"did you mean: @...?"` suggestion string for an unknown package set.
pub(crate) fn format_set_did_you_mean_with_disk(
    config: &PortageConfig,
    query: &str,
    configured_categories: Option<&BTreeSet<String>>,
    allow_disk: bool,
) -> Option<String> {
    let known = crate::sets::known_set_names_with_disk(config, configured_categories, allow_disk);
    let hits = suggest(query, known.iter().map(String::as_str), MAX_SUGGESTIONS);
    if hits.is_empty() {
        return None;
    }
    let list: Vec<String> = hits.into_iter().map(|s| format!("@{s}")).collect();
    Some(format!("did you mean: {}?", list.join(", ")))
}

/// Categories deprioritized during bare-PN disambiguation (Portage
/// `_emerge.depgraph.depgraph._resolve_atom` / `portage.dbapi.cpv_expand.cpv_expand`).
fn is_deprioritized_bare_category(category: &str) -> bool {
    matches!(category, "acct-group" | "acct-user" | "virtual")
}

/// Collapses multi-category bare-PN matches to a unique non-(`acct-group`,
/// `acct-user`, `virtual`) package when exactly one real package matches;
/// otherwise leaves `matches` unchanged so the full ambiguous list is emitted.
fn disambiguate_non_virtual(matches: &mut BTreeSet<Cpn>) {
    if matches.len() <= 1 {
        return;
    }
    let mut real = matches
        .iter()
        .filter(|cpn| !is_deprioritized_bare_category(&cpn.category));
    if let Some(only) = real.next().cloned()
        && real.next().is_none()
    {
        matches.clear();
        matches.insert(only);
    }
}

fn normalize_cpn(vdb: &VdbIndex, binpkgs: &BinpkgIndex, updates: &ScopedUpdates, cpn: &Cpn) -> Cpn {
    if updates.is_empty() {
        return cpn.clone();
    }
    let probe = DepAtom {
        blocker: mortis_pms::Blocker::None,
        op: None,
        cpn: cpn.clone(),
        version: None,
        build_id: None,
        slot: None,
        repo: None,
        use_deps: Vec::new(),
    };
    let rewritten = updates.rewrite_root_atom(vdb, &probe);
    if rewritten.cpn != *cpn {
        return rewritten.cpn;
    }
    if let Some(pkg) = binpkgs.get(cpn).next() {
        let eff = updates.effective_binpkg_cpv_slot(pkg).0.cpn();
        if eff != *cpn {
            return eff;
        }
    }
    updates.for_repo(None).rewrite_cpn(cpn)
}

fn vdb_has_effective_cpn(vdb: &VdbIndex, updates: &ScopedUpdates, cpn: &Cpn) -> bool {
    if updates.is_empty() {
        return vdb.by_cpn.contains_key(cpn);
    }
    updates.reverse_move_aliases(cpn).into_iter().any(|alias| {
        vdb.get(&alias)
            .any(|p| updates.effective_vdb_cpv_slot(p).0.cpn() == *cpn)
    })
}

fn solver_cpn_matches_qualifiers(
    repos: &RepoIndex,
    vdb: &VdbIndex,
    binpkgs: &BinpkgIndex,
    updates: &ScopedUpdates,
    cpn: &Cpn,
    template: &DepAtom,
) -> bool {
    let repo_ok = repos
        .get(cpn)
        .any(|p| template.matches_slot(&p.slot) && template.matches_repo(Some(p.repo.as_str())));
    if repo_ok {
        return true;
    }
    let bin_ok = if updates.is_empty() {
        binpkgs.get(cpn).any(|p| {
            template.matches_slot(&p.slot)
                && template.matches_repo((!p.repo.is_empty()).then_some(p.repo.as_str()))
        })
    } else {
        binpkgs.packages.iter().any(|p| {
            let (eff_cpv, eff_slot) = updates.effective_binpkg_cpv_slot(p);
            (p.cpn == *cpn || eff_cpv.cpn() == *cpn)
                && (template.matches_slot(&p.slot) || template.matches_slot(&eff_slot))
                && template.matches_repo((!p.repo.is_empty()).then_some(p.repo.as_str()))
        })
    };
    if bin_ok {
        return true;
    }
    if vdb_cpn_matches_qualifiers(vdb, updates, cpn, template) {
        return true;
    }
    if template.slot.is_none()
        && let Some(want_repo) = template.repo.as_deref()
        && let Some(items) = repos.uncached_by_cpn.get(cpn)
    {
        return items.iter().any(|u| u.repo == want_repo);
    }
    false
}

fn vdb_cpn_matches_qualifiers(
    vdb: &VdbIndex,
    updates: &ScopedUpdates,
    cpn: &Cpn,
    template: &DepAtom,
) -> bool {
    if updates.is_empty() {
        return vdb.get(cpn).any(|p| {
            template.matches_slot(&p.slot)
                && template.matches_repo((!p.repo.is_empty()).then_some(p.repo.as_str()))
        });
    }
    vdb.packages.iter().any(|p| {
        let (eff_cpv, eff_slot) = updates.effective_vdb_cpv_slot(p);
        (p.cpn == *cpn || eff_cpv.cpn() == *cpn)
            && (template.matches_slot(&p.slot) || template.matches_slot(&eff_slot))
            && template.matches_repo((!p.repo.is_empty()).then_some(p.repo.as_str()))
    })
}

fn format_ambiguous_solver(
    raw: &str,
    matches: &BTreeSet<Cpn>,
    template: &DepAtom,
    repos: &RepoIndex,
    vdb: &VdbIndex,
    updates: &ScopedUpdates,
) -> TargetError {
    let mut lines = Vec::with_capacity(matches.len());
    for cpn in matches {
        let installed = vdb_has_effective_cpn(vdb, updates, cpn);
        let desc = best_solver_description(repos, vdb, updates, cpn);
        lines.push(format_candidate_line(cpn, installed, desc.as_deref()));
    }
    let first = matches.iter().next().unwrap();
    let example = with_cpn(template, first);
    TargetError {
        summary: format!(
            "ambiguous target '{raw}' matches {} packages",
            matches.len()
        ),
        explanation: lines.join("\n"),
        hints: vec![format!(
            "Specify category/package explicitly (e.g. '{example}')"
        )],
    }
}

fn format_ambiguous_vdb(
    raw: &str,
    label: &str,
    matches: &BTreeSet<Cpn>,
    template: &DepAtom,
    vdb: &VdbIndex,
    updates: &ScopedUpdates,
) -> TargetError {
    let mut lines = Vec::with_capacity(matches.len());
    for cpn in matches {
        let desc = best_vdb_description(vdb, updates, cpn);
        lines.push(format_candidate_line(cpn, true, desc.as_deref()));
    }
    let first = matches.iter().next().unwrap();
    let example = with_cpn(template, first);
    TargetError {
        summary: format!(
            "ambiguous {label} '{raw}' matches {} installed packages",
            matches.len()
        ),
        explanation: lines.join("\n"),
        hints: vec![format!(
            "Specify category/package explicitly (e.g. '{example}')"
        )],
    }
}

fn with_cpn(template: &DepAtom, cpn: &Cpn) -> DepAtom {
    let mut atom = template.clone();
    atom.cpn = cpn.clone();
    atom
}

fn best_solver_description(
    repos: &RepoIndex,
    vdb: &VdbIndex,
    updates: &ScopedUpdates,
    cpn: &Cpn,
) -> Option<String> {
    let repo_desc = repos
        .get(cpn)
        .filter(|p| !p.description.trim().is_empty())
        .max_by(|a, b| a.cpv.version.cmp(&b.cpv.version))
        .map(|p| one_line_desc(&p.description));
    repo_desc.or_else(|| best_vdb_description(vdb, updates, cpn))
}

fn best_vdb_description(vdb: &VdbIndex, updates: &ScopedUpdates, cpn: &Cpn) -> Option<String> {
    if updates.is_empty() {
        return vdb
            .get(cpn)
            .filter(|p| !p.description.trim().is_empty())
            .max_by(|a, b| a.cpv.version.cmp(&b.cpv.version))
            .map(|p| one_line_desc(&p.description));
    }
    vdb.packages
        .iter()
        .filter(|p| {
            (p.cpn == *cpn || updates.effective_vdb_cpv_slot(p).0.cpn() == *cpn)
                && !p.description.trim().is_empty()
        })
        .max_by(|a, b| a.cpv.version.cmp(&b.cpv.version))
        .map(|p| one_line_desc(&p.description))
}

pub(crate) fn one_line_desc(raw: &str) -> String {
    let flat = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() <= MAX_DESC_CHARS {
        return flat;
    }
    let truncated: String = flat
        .chars()
        .take(MAX_DESC_CHARS.saturating_sub(3))
        .collect();
    format!("{truncated}...")
}

fn format_candidate_line(cpn: &Cpn, installed: bool, desc: Option<&str>) -> String {
    match (installed, desc.filter(|d| !d.is_empty())) {
        (true, Some(d)) => format!("{cpn} [installed] - {d}"),
        (true, None) => format!("{cpn} [installed]"),
        (false, Some(d)) => format!("{cpn} - {d}"),
        (false, None) => cpn.to_string(),
    }
}
