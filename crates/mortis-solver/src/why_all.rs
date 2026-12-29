//! Full-repository reverse-dependency lookup (`why_all`, replacing `equery d -a`).
//!
//! Scans all repository ebuilds in parallel using `std::thread::scope` with a
//! fast raw-substring pre-filter so full 33,000+ ebuild Gentoo trees complete
//! in a few milliseconds without parsing non-matching dependency expressions.

use std::borrow::Cow;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::time::Instant;

use mortis_plan::PlanError;
use mortis_pms::{Cpn, Cpv, DepAtom, DepExpr, Slot, VerOp, parse_dep_expr};
use mortis_store::cache::{RepoIndex, RepoPkg};
use mortis_store::config::PortageConfig;
use mortis_store::use_eval::{PkgMeta, UseEvaluator};
use mortis_store::vdb::{VdbIndex, VdbPkg};
use serde::Serialize;

use crate::model::DepClass;
use crate::target::{TargetError, format_did_you_mean, one_line_desc, parse_bare_template};
use crate::updates::{
    IndexedUpdates, ScopedUpdates, build_effective_vdb_index, rewrite_dep_atom, rewrite_dep_expr,
    vdb_indices_for_effective_cpn,
};

/// Minimum number of repository ebuilds before spawning worker threads.
const PARALLEL_THRESHOLD: usize = 64;

/// One reverse-dependency edge from a dependent package to the queried target.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct WhyAllEdge {
    /// Portage dependency class (`"RDEPEND"`, `"IDEPEND"`, `"DEPEND"`,
    /// `"BDEPEND"`, or `"PDEPEND"`).
    pub dep_class: String,
    /// Raw PMS dependency atom declared by the dependent ebuild.
    pub atom: String,
    /// Active USE-conditional guard stack enclosing this atom (e.g.
    /// `["ssl?", "!minimal?"]`). Empty for unconditional dependencies.
    pub use_conditions: Vec<String>,
}

/// One dependent package (`category/package`) referencing the queried target
/// across one or more repository (or VDB-only) versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WhyAllDependent {
    /// Dependent package `category/package`.
    pub cpn: String,
    /// Representative highest matching (preferring visible) CPV.
    pub cpv: String,
    /// Originating repository name of [`Self::cpv`].
    pub repo: String,
    /// True when at least one version of [`Self::cpn`] is currently installed.
    pub installed: bool,
    /// Number of distinct versions of [`Self::cpn`] matching the target.
    pub matching_versions: usize,
    /// Deduplicated, deterministically sorted reverse-dependency edges.
    pub edges: Vec<WhyAllEdge>,
}

/// Result of a full-repository [`why_all`] reverse-dependency query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WhyAllReport {
    /// Original (trimmed) user target query string.
    pub target: String,
    /// Canonical `category/package` of the resolved target.
    pub target_cpn: String,
    /// Sorted CPVs of currently installed VDB versions matching the target.
    pub installed_versions: Vec<String>,
    /// All dependent packages referencing the target, sorted by `cpn`.
    pub dependents: Vec<WhyAllDependent>,
    /// Wall-clock query time in milliseconds.
    pub elapsed_ms: u64,
}

/// Finds all repository (and installed VDB-only) packages that depend on
/// `target` across `RDEPEND`, `IDEPEND`, `DEPEND`, `BDEPEND`, and `PDEPEND`.
///
/// Accepts `cat/pkg`, `=cat/pkg-ver`, versioned atoms, `cat/pkg:slot`,
/// `cat/pkg::repo`, or bare package names (`pkg`, `pkg:slot`, `pkg::repo`),
/// returning ambiguity diagnostics when multiple categories match and fuzzy
/// `"did you mean?"` hints when no package matches.
pub fn why_all(
    config: &PortageConfig,
    repos: &RepoIndex,
    vdb: &VdbIndex,
    target: &str,
) -> Result<WhyAllReport, PlanError> {
    let t0 = Instant::now();
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(PlanError::Source(
            "why_all query target must not be empty".into(),
        ));
    }

    let updates = ScopedUpdates::from_config(config);
    let vdb_eff = build_effective_vdb_index(&updates, vdb);
    let target_atom = resolve_why_all_target(repos, vdb, &updates, vdb_eff.as_ref(), trimmed)?;
    let target_cpn = target_atom.cpn.clone();
    let matcher = TargetMatcher::new(&target_atom, repos, vdb, &updates, vdb_eff.as_ref());

    let mut installed_cpvs: Vec<Cpv> =
        vdb_indices_for_effective_cpn(vdb, vdb_eff.as_ref(), &target_cpn)
            .iter()
            .filter_map(|&vi| {
                let p = &vdb.packages[vi];
                let (eff_cpv, eff_slot) = updates.effective_vdb_cpv_slot(p);
                let repo_opt = (!p.repo.is_empty()).then_some(p.repo.as_str());
                (target_atom.matches_cpv(&eff_cpv)
                    && target_atom.matches_slot(&eff_slot)
                    && target_atom.matches_repo(repo_opt))
                .then_some(eff_cpv)
            })
            .collect();
    installed_cpvs.sort();
    let installed_versions: Vec<String> =
        installed_cpvs.into_iter().map(|c| c.to_string()).collect();

    let repo_hits = scan_repo_packages(repos, &updates, &matcher);
    let vdb_hits = scan_vdb_only_packages(repos, vdb, &updates, &matcher);

    let dependents = if repo_hits.is_empty() && vdb_hits.is_empty() {
        Vec::new()
    } else {
        let evaluator = UseEvaluator::new(config);
        let repo_priorities: HashMap<&str, i32> = config
            .repos
            .iter()
            .map(|r| (r.name.as_str(), r.priority))
            .collect();
        group_matches(
            repos,
            vdb,
            &updates,
            vdb_eff.as_ref(),
            &evaluator,
            &repo_priorities,
            repo_hits,
            vdb_hits,
        )
    };

    Ok(WhyAllReport {
        target: trimmed.to_owned(),
        target_cpn: target_cpn.to_string(),
        installed_versions,
        dependents,
        elapsed_ms: t0.elapsed().as_millis() as u64,
    })
}

enum MatchSource {
    Repo(usize),
    Vdb(usize),
}

struct RawMatch {
    source: MatchSource,
    edges: Vec<WhyAllEdge>,
}

struct TargetCandidate<'a> {
    cpv: Cow<'a, Cpv>,
    slot: Cow<'a, Slot>,
    repo: Option<&'a str>,
}

struct TargetMatcher<'a> {
    target_atom: &'a DepAtom,
    needles: Vec<String>,
    unconstrained: bool,
    candidates: Vec<TargetCandidate<'a>>,
    fallback_cpv: Option<Cpv>,
}

impl<'a> TargetMatcher<'a> {
    fn new(
        target_atom: &'a DepAtom,
        repos: &'a RepoIndex,
        vdb: &'a VdbIndex,
        updates: &ScopedUpdates,
        vdb_eff: Option<&HashMap<Cpn, Vec<usize>>>,
    ) -> Self {
        let needles: Vec<String> = updates
            .reverse_move_aliases(&target_atom.cpn)
            .into_iter()
            .map(|cpn| format!("{}/{}", cpn.category, cpn.package))
            .collect();
        let unconstrained =
            target_atom.op.is_none() && target_atom.slot.is_none() && target_atom.repo.is_none();

        let mut candidates = Vec::new();
        if !unconstrained {
            for p in repos.get(&target_atom.cpn) {
                if target_atom.matches_cpv(&p.cpv)
                    && target_atom.matches_slot(&p.slot)
                    && target_atom.matches_repo(Some(p.repo.as_str()))
                {
                    candidates.push(TargetCandidate {
                        cpv: Cow::Borrowed(&p.cpv),
                        slot: Cow::Borrowed(&p.slot),
                        repo: Some(p.repo.as_str()),
                    });
                }
            }
            for &vi in vdb_indices_for_effective_cpn(vdb, vdb_eff, &target_atom.cpn) {
                let p = &vdb.packages[vi];
                let (eff_cpv, eff_slot) = if updates.is_empty() {
                    (Cow::Borrowed(&p.cpv), Cow::Borrowed(&p.slot))
                } else {
                    let (c, s) = updates.effective_vdb_cpv_slot(p);
                    (Cow::Owned(c), Cow::Owned(s))
                };
                let repo_opt = (!p.repo.is_empty()).then_some(p.repo.as_str());
                if target_atom.matches_cpv(eff_cpv.as_ref())
                    && target_atom.matches_slot(eff_slot.as_ref())
                    && target_atom.matches_repo(repo_opt)
                {
                    candidates.push(TargetCandidate {
                        cpv: eff_cpv,
                        slot: eff_slot,
                        repo: repo_opt,
                    });
                }
            }
        }

        let fallback_cpv = if !unconstrained
            && candidates.is_empty()
            && target_atom.op == Some(VerOp::Eq)
            && let Some(ver) = &target_atom.version
        {
            Some(Cpv {
                category: target_atom.cpn.category.clone(),
                package: target_atom.cpn.package.clone(),
                version: ver.clone(),
            })
        } else {
            None
        };

        Self {
            target_atom,
            needles,
            unconstrained,
            candidates,
            fallback_cpv,
        }
    }

    fn matches_raw(&self, raw: &str) -> bool {
        self.needles.iter().any(|n| raw.contains(n.as_str()))
    }

    fn matches(&self, dep_atom: &DepAtom) -> bool {
        if dep_atom.cpn != self.target_atom.cpn {
            return false;
        }
        if self.unconstrained {
            return true;
        }
        if !self.candidates.is_empty() {
            return self.candidates.iter().any(|c| {
                dep_atom.matches_cpv(c.cpv.as_ref())
                    && dep_atom.matches_slot(c.slot.as_ref())
                    && dep_atom.matches_repo(c.repo)
            });
        }
        // Fallback when target version/slot is not present in repos or VDB.
        if let Some(cpv) = &self.fallback_cpv
            && !dep_atom.matches_cpv(cpv)
        {
            return false;
        }
        if let (Some(want_slot), Some(dep_slot)) = (
            self.target_atom.slot.as_ref().and_then(|s| s.slot()),
            dep_atom.slot.as_ref().and_then(|s| s.slot()),
        ) {
            if want_slot != dep_slot {
                return false;
            }
            if let (Some(want_sub), Some(dep_sub)) = (
                self.target_atom.slot.as_ref().and_then(|s| s.subslot()),
                dep_atom.slot.as_ref().and_then(|s| s.subslot()),
            ) && want_sub != dep_sub
            {
                return false;
            }
        }
        if let (Some(want_repo), Some(dep_repo)) = (&self.target_atom.repo, &dep_atom.repo)
            && want_repo != dep_repo
        {
            return false;
        }
        true
    }
}

fn scan_repo_packages(
    repos: &RepoIndex,
    updates: &ScopedUpdates,
    matcher: &TargetMatcher<'_>,
) -> Vec<RawMatch> {
    let total = repos.packages.len();
    if total == 0 {
        return Vec::new();
    }

    let threads = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .min(total);

    if threads <= 1 || total < PARALLEL_THRESHOLD {
        let mut out = Vec::new();
        scan_repo_slice(&repos.packages, 0, updates, matcher, &mut out);
        return out;
    }

    let chunk_size = total.div_ceil(threads);
    let mut parts: Vec<Vec<RawMatch>> = (0..threads).map(|_| Vec::new()).collect();

    std::thread::scope(|s| {
        for (chunk_idx, (slot, slice)) in parts
            .iter_mut()
            .zip(repos.packages.chunks(chunk_size))
            .enumerate()
        {
            let base = chunk_idx * chunk_size;
            s.spawn(move || {
                scan_repo_slice(slice, base, updates, matcher, slot);
            });
        }
    });

    let cap: usize = parts.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(cap);
    for mut part in parts {
        out.append(&mut part);
    }
    out
}

fn scan_repo_slice(
    pkgs: &[RepoPkg],
    base_idx: usize,
    updates: &ScopedUpdates,
    matcher: &TargetMatcher<'_>,
    out: &mut Vec<RawMatch>,
) {
    let mut conds = Vec::new();
    for (offset, pkg) in pkgs.iter().enumerate() {
        let deps = [
            (DepClass::Rdepend, pkg.rdepend.as_str()),
            (DepClass::Idepend, pkg.idepend.as_str()),
            (DepClass::Depend, pkg.depend.as_str()),
            (DepClass::Bdepend, pkg.bdepend.as_str()),
            (DepClass::Pdepend, pkg.pdepend.as_str()),
        ];
        let pkg_updates = updates.for_repo(Some(pkg.repo.as_str()));
        let edges = collect_pkg_edges(deps, pkg_updates, matcher, &mut conds);
        if !edges.is_empty() {
            out.push(RawMatch {
                source: MatchSource::Repo(base_idx + offset),
                edges,
            });
        }
    }
}

fn scan_vdb_only_packages(
    repos: &RepoIndex,
    vdb: &VdbIndex,
    updates: &ScopedUpdates,
    matcher: &TargetMatcher<'_>,
) -> Vec<RawMatch> {
    let mut conds = Vec::new();
    let mut out = Vec::new();
    for (idx, pkg) in vdb.packages.iter().enumerate() {
        // Avoid duplicating evaluated VDB edges when the exact effective CPV is
        // already present in `repos` with full un-evaluated USE-conditional metadata.
        let eff_cpv = if updates.is_empty() {
            Cow::Borrowed(&pkg.cpv)
        } else {
            Cow::Owned(updates.effective_vdb_cpv_slot(pkg).0)
        };
        if repos.find(eff_cpv.as_ref(), None).is_some() {
            continue;
        }
        let deps = [
            (DepClass::Rdepend, pkg.rdepend.as_str()),
            (DepClass::Idepend, pkg.idepend.as_str()),
            (DepClass::Depend, pkg.depend.as_str()),
            (DepClass::Bdepend, pkg.bdepend.as_str()),
            (DepClass::Pdepend, pkg.pdepend.as_str()),
        ];
        let pkg_updates = updates.for_repo((!pkg.repo.is_empty()).then_some(pkg.repo.as_str()));
        let edges = collect_pkg_edges(deps, pkg_updates, matcher, &mut conds);
        if !edges.is_empty() {
            out.push(RawMatch {
                source: MatchSource::Vdb(idx),
                edges,
            });
        }
    }
    out
}

fn collect_pkg_edges(
    deps: [(DepClass, &str); 5],
    pkg_updates: &IndexedUpdates,
    matcher: &TargetMatcher<'_>,
    conds: &mut Vec<String>,
) -> Vec<WhyAllEdge> {
    if !deps.iter().any(|&(_, raw)| matcher.matches_raw(raw)) {
        return Vec::new();
    }
    let mut edges = Vec::new();
    for (class, raw) in deps {
        if !matcher.matches_raw(raw) {
            continue;
        }
        if let Ok(mut expr) = parse_dep_expr(raw) {
            rewrite_dep_expr(pkg_updates, &mut expr);
            conds.clear();
            walk_dep_expr(&expr, conds, class, matcher, &mut edges);
        }
    }
    edges
}

fn walk_dep_expr(
    expr: &DepExpr<DepAtom>,
    conds: &mut Vec<String>,
    dep_class: DepClass,
    matcher: &TargetMatcher<'_>,
    out: &mut Vec<WhyAllEdge>,
) {
    match expr {
        DepExpr::Item(atom) => {
            if !atom.blocker.is_blocker() && matcher.matches(atom) {
                out.push(WhyAllEdge {
                    dep_class: dep_class.as_str().to_owned(),
                    atom: atom.to_string(),
                    use_conditions: conds.clone(),
                });
            }
        }
        DepExpr::AllOf(items) | DepExpr::AnyOf(items) => {
            for item in items {
                walk_dep_expr(item, conds, dep_class, matcher, out);
            }
        }
        DepExpr::UseCond {
            flag,
            negated,
            body,
        } => {
            let guard = if *negated {
                format!("!{flag}?")
            } else {
                format!("{flag}?")
            };
            conds.push(guard);
            for item in body {
                walk_dep_expr(item, conds, dep_class, matcher, out);
            }
            conds.pop();
        }
    }
}

struct GroupAcc<'a> {
    best_rank: (bool, Cow<'a, Cpv>, i32, Reverse<&'a str>),
    versions: BTreeSet<Cow<'a, Cpv>>,
    edges: BTreeSet<(u8, WhyAllEdge)>,
}

#[allow(clippy::too_many_arguments)]
fn group_matches<'a>(
    repos: &'a RepoIndex,
    vdb: &'a VdbIndex,
    updates: &ScopedUpdates,
    vdb_eff: Option<&HashMap<Cpn, Vec<usize>>>,
    evaluator: &UseEvaluator,
    repo_priorities: &HashMap<&str, i32>,
    repo_hits: Vec<RawMatch>,
    vdb_hits: Vec<RawMatch>,
) -> Vec<WhyAllDependent> {
    let mut by_cpn: BTreeMap<Cow<'a, Cpn>, GroupAcc<'a>> = BTreeMap::new();

    for hit in repo_hits.into_iter().chain(vdb_hits) {
        let (cpn, cpv, repo, visible) = match hit.source {
            MatchSource::Repo(idx) => {
                let p = &repos.packages[idx];
                let meta = PkgMeta::from(p);
                let vis = evaluator.check_mask(&meta).is_none()
                    && evaluator.check_keywords(&meta).is_ok()
                    && {
                        let eff_use = evaluator.eval_use(&meta);
                        evaluator.check_properties(&meta, &eff_use.enabled).is_ok()
                            && evaluator.check_restrict(&meta, &eff_use.enabled).is_ok()
                    };
                (
                    Cow::Borrowed(&p.cpn),
                    Cow::Borrowed(&p.cpv),
                    p.repo.as_str(),
                    vis,
                )
            }
            MatchSource::Vdb(idx) => {
                let p: &VdbPkg = &vdb.packages[idx];
                let (cpn, cpv) = if updates.is_empty() {
                    (Cow::Borrowed(&p.cpn), Cow::Borrowed(&p.cpv))
                } else {
                    let (eff_cpv, _) = updates.effective_vdb_cpv_slot(p);
                    (Cow::Owned(eff_cpv.cpn()), Cow::Owned(eff_cpv))
                };
                (cpn, cpv, p.repo.as_str(), true)
            }
        };
        let prio = repo_priorities.get(repo).copied().unwrap_or(0);
        let rank = (visible, cpv.clone(), prio, Reverse(repo));

        let entry = by_cpn.entry(cpn).or_insert_with(|| GroupAcc {
            best_rank: rank.clone(),
            versions: BTreeSet::new(),
            edges: BTreeSet::new(),
        });
        if rank > entry.best_rank {
            entry.best_rank = rank;
        }
        entry.versions.insert(cpv);
        for edge in hit.edges {
            let class_rank = dep_class_str_rank(&edge.dep_class);
            entry.edges.insert((class_rank, edge));
        }
    }

    by_cpn
        .into_iter()
        .map(|(cpn, acc)| {
            let installed = !vdb_indices_for_effective_cpn(vdb, vdb_eff, cpn.as_ref()).is_empty();
            WhyAllDependent {
                cpn: cpn.to_string(),
                cpv: acc.best_rank.1.to_string(),
                repo: (acc.best_rank.3).0.to_owned(),
                installed,
                matching_versions: acc.versions.len(),
                edges: acc.edges.into_iter().map(|(_, e)| e).collect(),
            }
        })
        .collect()
}

fn dep_class_str_rank(class: &str) -> u8 {
    match class {
        "RDEPEND" => 0,
        "IDEPEND" => 1,
        "DEPEND" => 2,
        "BDEPEND" => 3,
        "PDEPEND" => 4,
        _ => 5,
    }
}

fn resolve_why_all_target(
    repos: &RepoIndex,
    vdb: &VdbIndex,
    updates: &ScopedUpdates,
    vdb_eff: Option<&HashMap<Cpn, Vec<usize>>>,
    trimmed: &str,
) -> Result<DepAtom, PlanError> {
    let mut all_cpns: Vec<&Cpn> = vdb
        .by_cpn
        .keys()
        .chain(repos.by_cpn.keys())
        .chain(repos.uncached_by_cpn.keys())
        .collect();
    if let Some(eff_map) = vdb_eff {
        all_cpns.extend(eff_map.keys());
    }

    if let Ok(atom) = trimmed.parse::<DepAtom>() {
        if atom.blocker.is_blocker() {
            return Err(PlanError::Source(format!(
                "invalid target atom '{trimmed}': blockers are not supported"
            )));
        }
        let atom = rewrite_dep_atom(updates.for_repo(atom.repo.as_deref()), &atom);
        let exists = repos.by_cpn.contains_key(&atom.cpn)
            || repos.uncached_by_cpn.contains_key(&atom.cpn)
            || !vdb_indices_for_effective_cpn(vdb, vdb_eff, &atom.cpn).is_empty();
        if !exists {
            let msg = match format_did_you_mean(all_cpns, trimmed) {
                Some(dym) => format!("no package matching target '{trimmed}' ({dym})"),
                None => format!("no package matching target '{trimmed}'"),
            };
            return Err(PlanError::Source(msg));
        }
        return Ok(atom);
    }

    if let Some((pkg_name, mut template)) = parse_bare_template(trimmed) {
        let mut matches: BTreeSet<Cpn> = BTreeSet::new();
        for cpn in &all_cpns {
            if cpn.package == pkg_name {
                matches.insert((*cpn).clone());
            }
        }

        if matches.len() > 1 && (template.slot.is_some() || template.repo.is_some()) {
            let narrowed: BTreeSet<Cpn> = matches
                .iter()
                .filter(|cpn| cpn_matches_qualifiers(repos, vdb, updates, cpn, &template))
                .cloned()
                .collect();
            if !narrowed.is_empty() {
                matches = narrowed;
            }
        }

        return match matches.len() {
            1 => {
                template.cpn = matches.into_iter().next().unwrap();
                Ok(rewrite_dep_atom(
                    updates.for_repo(template.repo.as_deref()),
                    &template,
                ))
            }
            0 => {
                let msg = match format_did_you_mean(all_cpns, trimmed) {
                    Some(dym) => format!("no package matching target '{trimmed}' ({dym})"),
                    None => format!("no package matching target '{trimmed}'"),
                };
                Err(PlanError::Source(msg))
            }
            _ => Err(PlanError::Source(
                format_ambiguous(trimmed, &matches, &template, repos, vdb, updates, vdb_eff)
                    .format_flat(),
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
    let err = TargetError {
        summary: format!("invalid package atom '{trimmed}'"),
        explanation: String::new(),
        hints,
    };
    Err(PlanError::Source(err.format_flat()))
}

fn cpn_matches_qualifiers(
    repos: &RepoIndex,
    vdb: &VdbIndex,
    updates: &ScopedUpdates,
    cpn: &Cpn,
    template: &DepAtom,
) -> bool {
    if repos
        .get(cpn)
        .any(|p| template.matches_slot(&p.slot) && template.matches_repo(Some(p.repo.as_str())))
    {
        return true;
    }
    let vdb_ok = if updates.is_empty() {
        vdb.get(cpn).any(|p| {
            template.matches_slot(&p.slot)
                && template.matches_repo((!p.repo.is_empty()).then_some(p.repo.as_str()))
        })
    } else {
        vdb.packages.iter().any(|p| {
            let (eff_cpv, eff_slot) = updates.effective_vdb_cpv_slot(p);
            (p.cpn == *cpn || eff_cpv.cpn() == *cpn)
                && (template.matches_slot(&p.slot) || template.matches_slot(&eff_slot))
                && template.matches_repo((!p.repo.is_empty()).then_some(p.repo.as_str()))
        })
    };
    if vdb_ok {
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

fn format_ambiguous(
    raw: &str,
    matches: &BTreeSet<Cpn>,
    template: &DepAtom,
    repos: &RepoIndex,
    vdb: &VdbIndex,
    updates: &ScopedUpdates,
    vdb_eff: Option<&HashMap<Cpn, Vec<usize>>>,
) -> TargetError {
    let mut lines = Vec::with_capacity(matches.len());
    for cpn in matches {
        let installed = !vdb_indices_for_effective_cpn(vdb, vdb_eff, cpn).is_empty();
        let desc = best_description(repos, vdb, updates, cpn);
        let line = match (installed, desc.as_deref().filter(|d| !d.is_empty())) {
            (true, Some(d)) => format!("{cpn} [installed] - {d}"),
            (true, None) => format!("{cpn} [installed]"),
            (false, Some(d)) => format!("{cpn} - {d}"),
            (false, None) => cpn.to_string(),
        };
        lines.push(line);
    }
    let first = matches.iter().next().unwrap();
    let mut example = template.clone();
    example.cpn = first.clone();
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

fn best_description(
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
    repo_desc.or_else(|| {
        if updates.is_empty() {
            vdb.get(cpn)
                .filter(|p| !p.description.trim().is_empty())
                .max_by(|a, b| a.cpv.version.cmp(&b.cpv.version))
                .map(|p| one_line_desc(&p.description))
        } else {
            vdb.packages
                .iter()
                .filter(|p| {
                    (p.cpn == *cpn || updates.effective_vdb_cpv_slot(p).0.cpn() == *cpn)
                        && !p.description.trim().is_empty()
                })
                .max_by(|a, b| a.cpv.version.cmp(&b.cpv.version))
                .map(|p| one_line_desc(&p.description))
        }
    })
}
