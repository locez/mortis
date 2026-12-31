//! Topological reverse-dependency removal ordering for `depclean`, returning
//! both the ordered VDB indices and exact forward reverse-dep edge indices
//! (`DepcleanEntry::deps`, D-19) so independent removals are not linearly
//! serialized under `prune --keep-going`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use mortis_pms::parse_dep_expr;

use crate::depclean::DepcleanCtx;
use crate::model::{DepClass, GroundedExpr, ground_dep_expr};
use crate::policy::routing::{DepRouteCtx, SolvableKind, parse_eapi_num, route_dep_class};
use crate::updates::rewrite_dep_expr;

/// Topologically orders `clean_set` so dependents are unmerged BEFORE their
/// dependencies (`u -> v` means `u` depends on `v`, so `u` is removed first).
/// Cycles break in priority order `PDEPEND(0) -> DEPEND/BDEPEND(1) -> RDEPEND(2) -> IDEPEND(3)`.
///
/// Returns `(ordered_vdb_idxs, entry_deps)` where `entry_deps[pos_v]` contains
/// the sorted, deduplicated indices `pos_u < pos_v` of reverse-dependency
/// packages that must be unmerged before `ordered_vdb_idxs[pos_v]`.
pub(crate) fn order_removals(
    ctx: &DepcleanCtx<'_>,
    clean_set: &HashSet<usize>,
) -> (Vec<usize>, Vec<Vec<usize>>) {
    if clean_set.is_empty() {
        return (Vec::new(), Vec::new());
    }
    // Map (parent u, dep v) -> highest priority edge between u and v.
    let mut edges: BTreeMap<(usize, usize), u8> = BTreeMap::new();
    for &u in clean_set {
        let pkg = ctx.vdb_pkg(u);
        let enabled = ctx.enabled_use(u);
        let pkg_repo = (!pkg.repo.is_empty()).then_some(pkg.repo.as_str());
        let pkg_updates = ctx.updates().for_repo(pkg_repo);
        let eapi_num = parse_eapi_num(&ctx.universe().vdb_effective_eapi(u));
        for (class, prio, include_bdeps) in [
            (DepClass::Pdepend, 0u8, true),
            (DepClass::Depend, 1u8, true),
            (DepClass::Rdepend, 2u8, true),
            (DepClass::Idepend, 3u8, true),
            (DepClass::Bdepend, 1u8, ctx.with_bdeps()),
        ] {
            if !route_dep_class(DepRouteCtx {
                kind: SolvableKind::Vdb,
                class,
                eapi_num,
                cross_root: ctx.is_cross_root(),
                include_vdb_bdeps: include_bdeps,
                deep_active: true,
                in_complete_graph: false,
                full_complete_graph: false,
                removal_action: true,
            })
            .is_target_root()
            {
                continue;
            }
            let raw = ctx.universe().vdb_effective_dep(u, class);
            if raw.trim().is_empty() {
                continue;
            }
            let Ok(mut parsed) = parse_dep_expr(&raw) else {
                continue;
            };
            rewrite_dep_expr(pkg_updates, &mut parsed);
            let grounded = ground_dep_expr(&parsed, enabled);
            collect_removal_edges(ctx, clean_set, u, prio, &grounded, &mut edges);
        }
    }

    let mut remaining: BTreeSet<usize> = clean_set.iter().copied().collect();
    let mut order = Vec::with_capacity(clean_set.len());

    while !remaining.is_empty() {
        let mut chosen_tier: Option<u8> = None;
        let mut ready: Vec<usize> = Vec::new();
        for tier in [None, Some(0u8), Some(1), Some(2), Some(3)] {
            let mut in_deg: HashMap<usize, usize> =
                remaining.iter().map(|&n| (n, 0usize)).collect();
            for (&(u, v), &prio) in &edges {
                if !remaining.contains(&u) || !remaining.contains(&v) {
                    continue;
                }
                if tier.is_some_and(|drop_max| prio <= drop_max) {
                    continue;
                }
                *in_deg.get_mut(&v).unwrap() += 1;
            }
            let roots: Vec<usize> = in_deg
                .into_iter()
                .filter_map(|(n, deg)| (deg == 0).then_some(n))
                .collect();
            if !roots.is_empty() {
                chosen_tier = tier;
                ready = roots;
                break;
            }
        }

        if chosen_tier.is_some() {
            // Cycle-breaking tier: pop only one node (lowest full in-degree)
            // to minimize broken edges (matching Portage `actions.py:1995`).
            let mut full_in: HashMap<usize, usize> = ready.iter().map(|&n| (n, 0usize)).collect();
            for &(u, v) in edges.keys() {
                if remaining.contains(&u)
                    && let Some(d) = full_in.get_mut(&v)
                {
                    *d += 1;
                }
            }
            ready.sort_by(|&a, &b| {
                full_in[&a]
                    .cmp(&full_in[&b])
                    .then_with(|| ctx.vdb_pkg(a).cpv.cmp(&ctx.vdb_pkg(b).cpv))
            });
            ready.truncate(1);
        } else {
            ready.sort_by(|&a, &b| ctx.vdb_pkg(a).cpv.cmp(&ctx.vdb_pkg(b).cpv));
        }

        for node in ready {
            remaining.remove(&node);
            order.push(node);
        }
    }

    // D-19: preserve exact forward reverse-dependency prerequisites (`pos_u < pos_v`)
    // on each `DepcleanEntry::deps` (dropping only cycle-broken backward edges).
    let pos_of: HashMap<usize, usize> = order
        .iter()
        .enumerate()
        .map(|(pos, &vdb_idx)| (vdb_idx, pos))
        .collect();
    let mut entry_deps: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); order.len()];
    for &(u, v) in edges.keys() {
        if let (Some(&pos_u), Some(&pos_v)) = (pos_of.get(&u), pos_of.get(&v))
            && pos_u < pos_v
        {
            entry_deps[pos_v].insert(pos_u);
        }
    }
    let deps_vecs: Vec<Vec<usize>> = entry_deps
        .into_iter()
        .map(|set| set.into_iter().collect())
        .collect();
    (order, deps_vecs)
}

fn collect_removal_edges(
    ctx: &DepcleanCtx<'_>,
    clean_set: &HashSet<usize>,
    u: usize,
    prio: u8,
    exprs: &[GroundedExpr],
    edges: &mut BTreeMap<(usize, usize), u8>,
) {
    for expr in exprs {
        match expr {
            GroundedExpr::Atom(atom) => {
                if atom.blocker.is_blocker() {
                    continue;
                }
                for v in ctx.matching_vdb_indices(atom) {
                    if v != u && clean_set.contains(&v) {
                        edges
                            .entry((u, v))
                            .and_modify(|p| *p = (*p).max(prio))
                            .or_insert(prio);
                    }
                }
            }
            GroundedExpr::AllOf(inner) | GroundedExpr::AnyOf(inner) => {
                collect_removal_edges(ctx, clean_set, u, prio, inner, edges);
            }
        }
    }
}
