//! Demand-driven lazy overlay metadata hydration for `mortis-solver`.
//!
//! Avoids evaluating uncached/stale overlay `.ebuild` files unless they are
//! reachable from the current [`ResolveRequest`] targets, installed VDB update
//! candidates, transitive dependencies of hydrated overlay packages (Stage 1),
//! or deep cached->uncached dependencies touched during SAT resolution
//! (Stage 2 safety net).

use std::collections::{BTreeSet, HashSet};

use mortis_plan::ResolveRequest;
use mortis_pms::{Cpn, DepAtom, DepExpr, parse_dep_expr};
use mortis_store::cache::EbuildHydrator;

use crate::provider::SolverData;
use crate::sets::{ExpandedSet, SetExpansionCache, expand_set};
use crate::target::parse_bare_template;
use crate::updates::{ScopedUpdates, rewrite_dep_atom, rewrite_dep_expr};

/// Maximum BFS expansion rounds per hydration closure call.
pub(crate) const MAX_HYDRATE_ROUNDS: usize = 8;

/// Maximum Stage 2 solve->hydrate re-solve passes for deep cached->uncached deps.
pub(crate) const MAX_RESOLVE_HYDRATE_PASSES: usize = 4;

/// Summary of one demand-driven hydration closure pass.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HydrateSummary {
    /// Total number of hydrated `RepoPkg` entries inserted into `data.repos`.
    pub(crate) inserted: usize,
    /// Whether any new warnings were appended to `data.repos.warnings`.
    pub(crate) added_warnings: bool,
}

/// Stage 1: collects initial uncached seed [`Cpn`]s referenced by
/// `request.targets` (sets, explicit atoms, bare package names) and, when
/// upgrade/traversal flags are active, by installed VDB packages.
pub(crate) fn collect_initial_seeds(
    data: &SolverData,
    request: &ResolveRequest,
    set_cache: &mut SetExpansionCache<'_>,
) -> BTreeSet<Cpn> {
    let mut seeds = BTreeSet::new();
    if data.repos.uncached_by_cpn.is_empty() {
        return seeds;
    }

    let updates = ScopedUpdates::from_config(&data.config);
    let mut visited_sets = HashSet::new();
    let mut expanded = ExpandedSet::default();
    for raw in &request.targets {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(set_name) = trimmed.strip_prefix('@') {
            // Errors (unknown set or plugin failure) are cached and reported
            // cleanly during Stage A `build_root_requirements`.
            let _ = expand_set(
                &data.config,
                &data.vdb,
                set_name,
                &mut visited_sets,
                set_cache,
                false,
                &mut expanded,
            );
        } else {
            add_atom_or_bare_seed(data, &updates, trimmed, &mut seeds);
        }
    }
    for atom in expanded.atoms {
        if data.repos.has_uncached(&atom.cpn) {
            seeds.insert(atom.cpn);
        }
    }

    if request.update
        || request.deep
        || request.newuse
        || request.newrepo
        || request.changed_use
        || request.changed_deps
        || request.changed_slot
        || request.empty_tree
    {
        for vdb in &data.vdb.packages {
            let repo = (!vdb.repo.is_empty()).then_some(vdb.repo.as_str());
            let eff_cpn = updates.for_repo(repo).rewrite_cpn(&vdb.cpn);
            if data.repos.has_uncached(&eff_cpn) {
                seeds.insert(eff_cpn);
            }
        }
    }

    seeds
}

/// Runs a bounded BFS hydration closure starting from `initial`, invoking
/// `hydrator` in batched calls and scanning hydrated dependency strings for
/// further uncached overlay packages.
pub(crate) fn hydrate_closure(
    data: &mut SolverData,
    hydrator: &dyn EbuildHydrator,
    mut pending: BTreeSet<Cpn>,
) -> HydrateSummary {
    let mut summary = HydrateSummary::default();
    if pending.is_empty() || data.repos.uncached_by_cpn.is_empty() {
        return summary;
    }

    let updates = ScopedUpdates::from_config(&data.config);
    for _ in 0..MAX_HYDRATE_ROUNDS {
        pending.retain(|cpn| data.repos.has_uncached(cpn));
        if pending.is_empty() {
            break;
        }
        let cpns: Vec<Cpn> = pending.into_iter().collect();
        pending = BTreeSet::new();
        let batch = data.repos.take_uncached(&cpns);
        if batch.is_empty() {
            break;
        }

        match hydrator.hydrate(&data.config, &batch) {
            Ok(out) => {
                if !out.warnings.is_empty() {
                    summary.added_warnings = true;
                    data.repos.warnings.extend(out.warnings);
                }
                for pkg in &out.packages {
                    let pkg_updates = updates.for_repo(Some(pkg.repo.as_str()));
                    for raw in [
                        &pkg.depend,
                        &pkg.rdepend,
                        &pkg.bdepend,
                        &pkg.idepend,
                        &pkg.pdepend,
                    ] {
                        if raw.trim().is_empty() {
                            continue;
                        }
                        if let Ok(mut expr) = parse_dep_expr(raw) {
                            rewrite_dep_expr(pkg_updates, &mut expr);
                            collect_expr_uncached(&expr, data, &mut pending);
                        }
                    }
                }
                summary.inserted += out.packages.len();
                data.repos.insert_packages(out.packages);
            }
            Err(err) => {
                summary.added_warnings = true;
                data.repos
                    .warnings
                    .push(format!("overlay metadata hydration failed: {err}"));
                break;
            }
        }
    }

    summary
}

fn add_atom_or_bare_seed(
    data: &SolverData,
    updates: &ScopedUpdates,
    raw: &str,
    seeds: &mut BTreeSet<Cpn>,
) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Ok(atom) = trimmed.parse::<DepAtom>() {
        let rewritten = rewrite_dep_atom(updates.for_repo(atom.repo.as_deref()), &atom);
        if data.repos.has_uncached(&rewritten.cpn) {
            seeds.insert(rewritten.cpn);
        }
    } else if let Some((pkg_name, template)) = parse_bare_template(trimmed) {
        for (cpn, items) in &data.repos.uncached_by_cpn {
            if cpn.package != pkg_name {
                continue;
            }
            if let Some(want_repo) = template.repo.as_deref()
                && !items.iter().any(|u| u.repo == want_repo)
            {
                continue;
            }
            seeds.insert(cpn.clone());
        }
    }
}

fn collect_expr_uncached(expr: &DepExpr<DepAtom>, data: &SolverData, out: &mut BTreeSet<Cpn>) {
    match expr {
        DepExpr::Item(atom) => {
            if data.repos.has_uncached(&atom.cpn) {
                out.insert(atom.cpn.clone());
            }
        }
        DepExpr::AllOf(items) | DepExpr::AnyOf(items) => {
            for item in items {
                collect_expr_uncached(item, data, out);
            }
        }
        DepExpr::UseCond { body, .. } => {
            for item in body {
                collect_expr_uncached(item, data, out);
            }
        }
    }
}
