//! Demand-driven lazy overlay metadata hydration for `mortis-solver`.
//!
//! Avoids evaluating uncached/stale overlay `.ebuild` files unless they are
//! reachable from the current [`ResolveRequest`] targets, installed VDB update
//! candidates, transitive dependencies of hydrated overlay packages (Stage 1),
//! or deep cached->uncached dependencies touched during SAT resolution
//! (Stage 2 safety net).

use std::collections::{BTreeSet, HashSet};

use mortis_plan::ResolveRequest;
use mortis_pms::{Cpn, Cpv, DepAtom, DepExpr, parse_dep_expr};
use mortis_store::cache::EbuildHydrator;

use crate::provider::SolverData;
use crate::target::parse_bare_template;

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
pub(crate) fn collect_initial_seeds(data: &SolverData, request: &ResolveRequest) -> BTreeSet<Cpn> {
    let mut seeds = BTreeSet::new();
    if data.repos.uncached_by_cpn.is_empty() {
        return seeds;
    }

    let mut visited_sets = HashSet::new();
    for raw in &request.targets {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some(set_name) = trimmed.strip_prefix('@') {
            collect_set_seeds(data, set_name, &mut visited_sets, &mut seeds);
        } else {
            add_atom_or_bare_seed(data, trimmed, &mut seeds);
        }
    }

    if request.update || request.deep || request.newuse || request.changed_use || request.empty_tree
    {
        for vdb in &data.vdb.packages {
            if data.repos.has_uncached(&vdb.cpn) {
                seeds.insert(vdb.cpn.clone());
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
                        if let Ok(expr) = parse_dep_expr(raw) {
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

fn collect_set_seeds(
    data: &SolverData,
    name: &str,
    visited: &mut HashSet<String>,
    seeds: &mut BTreeSet<Cpn>,
) {
    if !visited.insert(name.to_owned()) {
        return;
    }
    let sets = &data.config.sets;
    let has_world_preserved = sets.world_sets.iter().any(|s| s == "preserved-rebuild");
    match name {
        "world" => {
            for raw in sets.world_atoms() {
                add_atom_or_bare_seed(data, &raw, seeds);
            }
            if has_world_preserved {
                collect_set_seeds(data, "preserved-rebuild", visited, seeds);
            }
        }
        "system" => {
            for raw in &sets.system {
                add_atom_or_bare_seed(data, raw, seeds);
            }
        }
        "profile" => {
            for raw in &sets.profile {
                add_atom_or_bare_seed(data, raw, seeds);
            }
        }
        "selected" => {
            for raw in &sets.selected {
                add_atom_or_bare_seed(data, raw, seeds);
            }
            if has_world_preserved {
                collect_set_seeds(data, "preserved-rebuild", visited, seeds);
            }
        }
        "installed" => {
            for pkg in &data.vdb.packages {
                if data.repos.has_uncached(&pkg.cpn) {
                    seeds.insert(pkg.cpn.clone());
                }
            }
        }
        "preserved-rebuild" => {
            for entry in &sets.preserved_rebuild {
                if let Ok(cpv) = entry.cpv.parse::<Cpv>() {
                    let cpn = cpv.cpn();
                    if data.repos.has_uncached(&cpn) {
                        seeds.insert(cpn);
                    }
                }
            }
        }
        other => {
            if let Some(entries) = sets.custom.get(other) {
                for raw in entries {
                    let trimmed = raw.trim();
                    if let Some(sub) = trimmed.strip_prefix('@') {
                        collect_set_seeds(data, sub, visited, seeds);
                    } else {
                        add_atom_or_bare_seed(data, trimmed, seeds);
                    }
                }
            }
        }
    }
}

fn add_atom_or_bare_seed(data: &SolverData, raw: &str, seeds: &mut BTreeSet<Cpn>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    if let Ok(atom) = trimmed.parse::<DepAtom>() {
        if data.repos.has_uncached(&atom.cpn) {
            seeds.insert(atom.cpn);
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
