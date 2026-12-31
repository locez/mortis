//! Fast (`< 50 ms`) VDB-only `why` reverse-dependency query engine.
//!
//! Shares [`DepcleanCtx`] from [`crate::depclean`] so reverse-dependency
//! reachability and `|| ( )` branch settlement agree 100% with `mortis prune`,
//! without touching repository `md5-cache` or invoking the SAT solver.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt;
use std::time::Instant;

use mortis_plan::PlanError;
use mortis_pms::{Cpn, DepAtom};
use mortis_store::cache::{EbuildHydrator, PortageHydrator, load_configured_categories};
use mortis_store::config::{PortageConfig, PortageSetExpander, SetPluginExpander};
use mortis_store::snapshot::collect_elf_linkage;
use mortis_store::vdb::VdbIndex;
use serde::Serialize;

use crate::depclean::{DepcleanCtx, RevEdge, RevSource};
use crate::model::{DepClass, GroundedAtom};
use crate::sets::SetExpansionCache;
use crate::snapshot_prep::{collect_phase0_sets, needs_depclean_elf_linkage};
use crate::target::{VdbTargetResult, format_did_you_mean, one_line_desc, resolve_vdb_target};
use crate::universe::{PortageUniverse, load_vdb_repo_index};
use crate::updates::ScopedUpdates;

/// Maximum reverse-dependency hops traced from a target up toward a root.
const MAX_DEPTH: usize = 16;
/// Maximum root-reaching chains emitted per matched installed package.
const MAX_CHAINS: usize = 16;
/// Hard cap on BFS queue pops per target so dense hubs stay `< 1 ms`.
const MAX_EXPANSIONS: usize = 512;
/// Maximum times a single intermediate node is re-expanded across chains.
const MAX_INTERMEDIATE_VISITS: usize = 4;

/// Portage root set that protects an installed package from `depclean`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(tag = "kind", content = "name", rename_all = "snake_case")]
pub enum WhyRoot {
    /// Directly listed in `/var/lib/portage/world` (`@selected`).
    Selected,
    /// Required by the profile `@system` set.
    System,
    /// Required by the EAPI 7+ `@profile` set.
    Profile,
    /// Included via `/var/lib/portage/world_sets` (set name without `@`).
    WorldSet(String),
}

impl fmt::Display for WhyRoot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Selected => f.write_str("@selected"),
            Self::System => f.write_str("@system"),
            Self::Profile => f.write_str("@profile"),
            Self::WorldSet(name) => write!(f, "@{name}"),
        }
    }
}

/// One installed package hop in a reverse-dependency chain leading toward a root.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct WhyNode {
    /// Installed package CPV at this step (e.g. `"sys-apps/ripgrep-14.1.1"`).
    pub cpv: String,
    /// Installed package `SLOT` (e.g. `"0"`).
    pub slot: String,
    /// Dependency atom declared by this package that matched the child step.
    pub atom: String,
    /// Portage dependency class (`"RDEPEND"`, `"IDEPEND"`, `"DEPEND"`,
    /// `"BDEPEND"`, or `"PDEPEND"`), when known.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dep_class: Option<String>,
}

/// One shortest/clean reverse-dependency chain from a matched installed package
/// up to a Portage root (`@selected`, `@system`, `@profile`, or `@<world_set>`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WhyChain {
    /// Root set protecting the top of this chain.
    pub root: WhyRoot,
    /// Atom in [`Self::root`] that matched the top package (or target directly).
    pub root_atom: String,
    /// Installed dependents ordered from the target's direct parent (`nodes[0]`)
    /// up to the package matched by [`Self::root`] (`nodes.last()`).
    /// Empty when the target package itself is directly matched by [`Self::root`].
    pub nodes: Vec<WhyNode>,
}

/// Reverse-dependency report for one matched installed VDB package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WhyTarget {
    /// Installed package CPV.
    pub cpv: String,
    /// Installed package `SLOT`.
    pub slot: String,
    /// Originating repository name (empty if unknown).
    pub repo: String,
    /// One-line package description from VDB (empty if absent).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    /// True when the package is reachable from `@world` (`@selected`,
    /// `@system`, `@profile`, or `@world_sets`).
    pub protected: bool,
    /// Direct Portage roots that directly list this package.
    pub direct_roots: Vec<WhyRoot>,
    /// Shortest/clean reverse-dependency chains up to `@world` roots.
    pub chains: Vec<WhyChain>,
    /// True when additional reverse-dependency chains existed beyond the
    /// bounded depth/branching cap.
    pub truncated: bool,
}

/// Result of a VDB-only [`why`] reverse-dependency query (`< 50 ms`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WhyReport {
    /// Original user query string (e.g. `"pcre2"`, `"python:3.13"`, `"=cat/pkg-1.0"`).
    pub query: String,
    /// Canonicalized `DepAtom` matched against VDB.
    pub resolved_atom: String,
    /// Matched installed packages (sorted by CPV), each with its chains up to roots.
    pub targets: Vec<WhyTarget>,
    /// Non-fatal warnings from config or VDB.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Wall-clock query time in milliseconds.
    pub elapsed_ms: u64,
}

/// Answers "why is `target` installed?" strictly from `PortageConfig` and
/// `VdbIndex` (`< 50 ms`, never calls `load_repos()`).
///
/// Accepts bare package names (`pcre2`), `cat/pkg` (`dev-libs/pcre2`),
/// `pkg:slot` (`python:3.13`), `cat/pkg:slot` (`dev-lang/python:3.13`),
/// `pkg::repo` (`mortis-bin::locez`), or versioned atoms (`=dev-lang/python-3.13.2`).
pub fn why(config: &PortageConfig, vdb: &VdbIndex, target: &str) -> Result<WhyReport, PlanError> {
    why_with_expander(config, vdb, target, &PortageSetExpander, &PortageHydrator)
}

pub(crate) fn why_with_expander(
    config: &PortageConfig,
    vdb: &VdbIndex,
    target: &str,
    expander: &dyn SetPluginExpander,
    hydrator: &dyn EbuildHydrator,
) -> Result<WhyReport, PlanError> {
    let t0 = Instant::now();
    let trimmed = target.trim();
    if trimmed.is_empty() {
        return Err(PlanError::Source(
            "why query target must not be empty".into(),
        ));
    }

    let updates = ScopedUpdates::from_config(config);
    // Validate and verify target is installed BEFORE repo hydration or ELF scanning.
    let atom = match resolve_vdb_target(vdb, &updates, trimmed, "target") {
        VdbTargetResult::Atom(atom) => updates.rewrite_root_atom(vdb, &atom),
        VdbTargetResult::NotInstalled { suggestion } => {
            let msg = match suggestion {
                Some(dym) => format!("no installed package matching '{trimmed}' ({dym})"),
                None => format!("no installed package matching '{trimmed}'"),
            };
            return Err(PlanError::Source(msg));
        }
        VdbTargetResult::Ambiguous(err) | VdbTargetResult::Invalid(err) => {
            return Err(PlanError::Source(err.format_flat()));
        }
    };
    let aliases = updates.reverse_move_aliases(&atom.cpn);
    let has_pkg_match = aliases.iter().flat_map(|cpn| vdb.get(cpn)).any(|pkg| {
        let (eff_cpv, eff_slot) = updates.effective_vdb_cpv_slot(pkg);
        atom.matches_pkg(
            &eff_cpv,
            Some(&eff_slot),
            (!pkg.repo.is_empty()).then_some(pkg.repo.as_str()),
        )
    });
    if !has_pkg_match {
        return Err(not_installed_error(vdb, &updates, trimmed));
    }

    let vdb_repos = load_vdb_repo_index(config, vdb, &updates, hydrator);
    let set_prep = collect_phase0_sets(config, vdb, &[], expander);
    let elf_linkage = needs_depclean_elf_linkage(config, vdb, set_prep.needs_preserved_rebuild)
        .then(|| collect_elf_linkage(config, vdb));
    let configured_categories = load_configured_categories(config).ok().flatten();
    let universe =
        PortageUniverse::from_config_repos_vdb(config, &vdb_repos, vdb, elf_linkage.as_ref(), true);
    let mut set_cache = SetExpansionCache::from_snapshot_with_errors(
        &set_prep.expanded_sets,
        elf_linkage.as_ref(),
        configured_categories.as_ref(),
        set_prep.set_errors,
    );
    why_on_universe(&universe, trimmed, atom, &mut set_cache, t0)
}

fn not_installed_error(vdb: &VdbIndex, updates: &ScopedUpdates, trimmed: &str) -> PlanError {
    let eff_cpns: BTreeSet<Cpn> = if updates.is_empty() {
        vdb.by_cpn.keys().cloned().collect()
    } else {
        vdb.packages
            .iter()
            .map(|p| updates.effective_vdb_cpv_slot(p).0.cpn())
            .collect()
    };
    let msg = match format_did_you_mean(eff_cpns.iter(), trimmed) {
        Some(dym) => format!("no installed package matching '{trimmed}' ({dym})"),
        None => format!("no installed package matching '{trimmed}'"),
    };
    PlanError::Source(msg)
}

fn why_on_universe(
    universe: &PortageUniverse<'_>,
    trimmed: &str,
    atom: DepAtom,
    set_cache: &mut SetExpansionCache<'_>,
    t0: Instant,
) -> Result<WhyReport, PlanError> {
    let config: &PortageConfig = &universe.config;
    let vdb = universe.vdb;
    let updates = &universe.updates;

    let mut ctx = DepcleanCtx::new(universe, true);
    let empty_use = BTreeSet::new();
    let grounded = GroundedAtom::from_dep_atom(&atom, &empty_use);
    let mut hits = ctx.matching_vdb_indices(&grounded);
    if hits.is_empty() {
        return Err(not_installed_error(vdb, updates, trimmed));
    }
    hits.sort_by(|&a, &b| vdb.packages[a].cpv.cmp(&vdb.packages[b].cpv));

    let mut warnings = config.warnings.clone();
    warnings.extend(vdb.warnings.iter().cloned());
    ctx.seed_world_roots(config, false, set_cache, &mut warnings, false)?;
    ctx.run_fixed_point(false, false, &mut warnings)?;

    // Align ELF library retention chains (`needed-elf:<soname>`) with
    // `depclean` so libraries kept by `depclean-lib-check` are explained.
    loop {
        let clean_set: HashSet<usize> = (0..vdb.packages.len())
            .filter(|&idx| !ctx.is_kept(idx))
            .collect();
        if !crate::depclean_libs::protect_elf_lib_consumers(
            config,
            universe.elf_linkage,
            &mut ctx,
            &clean_set,
            &mut warnings,
        ) {
            break;
        }
        ctx.run_fixed_point(false, false, &mut warnings)?;
    }

    let dist_to_root = compute_dist_to_root(vdb.packages.len(), &ctx);

    let targets = hits
        .into_iter()
        .map(|idx| build_why_target(vdb, &ctx, &dist_to_root, idx))
        .collect();

    Ok(WhyReport {
        query: trimmed.to_owned(),
        resolved_atom: atom.to_string(),
        targets,
        warnings,
        elapsed_ms: t0.elapsed().as_millis() as u64,
    })
}

fn root_of(source: &RevSource) -> Option<WhyRoot> {
    match source {
        RevSource::Selected => Some(WhyRoot::Selected),
        RevSource::System => Some(WhyRoot::System),
        RevSource::Profile => Some(WhyRoot::Profile),
        RevSource::WorldSet(name) => Some(WhyRoot::WorldSet(name.clone())),
        RevSource::Exclude | RevSource::Pkg { .. } => None,
    }
}

fn dep_class_rank(class: DepClass) -> u8 {
    match class {
        DepClass::Rdepend => 0,
        DepClass::Idepend => 1,
        DepClass::Depend => 2,
        DepClass::Bdepend => 3,
        DepClass::Pdepend => 4,
    }
}

/// Computes minimum hop distance from any Portage root to each VDB package in O(V + E).
fn compute_dist_to_root(n: usize, ctx: &DepcleanCtx<'_>) -> Vec<Option<usize>> {
    let mut forward: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut dist: Vec<Option<usize>> = vec![None; n];
    let mut q: VecDeque<usize> = VecDeque::new();

    for (child, slot_dist) in dist.iter_mut().enumerate().take(n) {
        for edge in ctx.reverse_edges(child) {
            if root_of(&edge.source).is_some() {
                if slot_dist.is_none() {
                    *slot_dist = Some(0);
                    q.push_back(child);
                }
            } else if let RevSource::Pkg { idx: parent, .. } = edge.source {
                forward[parent].push(child);
            }
        }
    }

    while let Some(u) = q.pop_front() {
        let next_d = dist[u].unwrap() + 1;
        for &child in &forward[u] {
            if dist[child].is_none() {
                dist[child] = Some(next_d);
                q.push_back(child);
            }
        }
    }
    dist
}

fn direct_root_edges(edges: &BTreeSet<RevEdge>) -> Vec<(WhyRoot, String)> {
    let mut out: BTreeSet<(WhyRoot, String)> = BTreeSet::new();
    for e in edges {
        if let Some(root) = root_of(&e.source) {
            out.insert((root, e.atom.clone()));
        }
    }
    out.into_iter().collect()
}

fn dedup_pkg_parents(
    vdb: &VdbIndex,
    edges: &BTreeSet<RevEdge>,
    dist_to_root: &[Option<usize>],
) -> Vec<(usize, DepClass, String)> {
    let mut best_by_parent: BTreeMap<usize, (u8, DepClass, String)> = BTreeMap::new();
    for e in edges {
        let RevSource::Pkg { idx, class } = e.source else {
            continue;
        };
        if dist_to_root[idx].is_none() {
            continue;
        }
        let rank = dep_class_rank(class);
        best_by_parent
            .entry(idx)
            .and_modify(|cur| {
                if (rank, &e.atom) < (cur.0, &cur.2) {
                    *cur = (rank, class, e.atom.clone());
                }
            })
            .or_insert_with(|| (rank, class, e.atom.clone()));
    }

    let mut parents: Vec<(usize, DepClass, String)> = best_by_parent
        .into_iter()
        .map(|(idx, (_, class, atom))| (idx, class, atom))
        .collect();
    parents.sort_by(|a, b| {
        dist_to_root[a.0]
            .cmp(&dist_to_root[b.0])
            .then_with(|| vdb.packages[a.0].cpv.cmp(&vdb.packages[b.0].cpv))
            .then_with(|| dep_class_rank(a.1).cmp(&dep_class_rank(b.1)))
            .then_with(|| a.2.cmp(&b.2))
    });
    parents
}

fn build_why_target(
    vdb: &VdbIndex,
    ctx: &DepcleanCtx<'_>,
    dist_to_root: &[Option<usize>],
    target_idx: usize,
) -> WhyTarget {
    let pkg = &vdb.packages[target_idx];
    let protected = ctx.is_kept(target_idx);
    let direct_roots_set: BTreeSet<WhyRoot> = direct_root_edges(ctx.reverse_edges(target_idx))
        .into_iter()
        .map(|(r, _)| r)
        .collect();

    if !protected {
        return WhyTarget {
            cpv: pkg.cpv.to_string(),
            slot: pkg.slot.slot.clone(),
            repo: pkg.repo.clone(),
            description: one_line_desc(&pkg.description),
            protected: false,
            direct_roots: Vec::new(),
            chains: Vec::new(),
            truncated: false,
        };
    }

    let mut chains: Vec<WhyChain> = Vec::new();
    let mut seen_chains: BTreeSet<(WhyRoot, String, Vec<WhyNode>)> = BTreeSet::new();
    let mut visits: HashMap<usize, usize> = HashMap::new();
    let mut truncated = false;

    let mut queue: VecDeque<(usize, Vec<usize>, Vec<WhyNode>)> = VecDeque::new();
    queue.push_back((target_idx, vec![target_idx], Vec::new()));

    let mut expansions = 0usize;
    while let Some((cur, path_idxs, nodes)) = queue.pop_front() {
        if expansions >= MAX_EXPANSIONS {
            truncated = true;
            break;
        }
        expansions += 1;

        for (root, root_atom) in direct_root_edges(ctx.reverse_edges(cur)) {
            let key = (root.clone(), root_atom.clone(), nodes.clone());
            if !seen_chains.insert(key) {
                continue;
            }
            if chains.len() < MAX_CHAINS {
                chains.push(WhyChain {
                    root,
                    root_atom,
                    nodes: nodes.clone(),
                });
            } else {
                truncated = true;
            }
        }

        let parents = dedup_pkg_parents(vdb, ctx.reverse_edges(cur), dist_to_root);
        if parents.is_empty() {
            continue;
        }
        if chains.len() >= MAX_CHAINS {
            if parents.iter().any(|(p, _, _)| !path_idxs.contains(p)) {
                truncated = true;
            }
            continue;
        }
        if nodes.len() >= MAX_DEPTH {
            if parents.iter().any(|(p, _, _)| !path_idxs.contains(p)) {
                truncated = true;
            }
            continue;
        }

        for (parent_idx, class, atom) in parents {
            if path_idxs.contains(&parent_idx) {
                continue;
            }
            let count = visits.entry(parent_idx).or_insert(0);
            if !nodes.is_empty() && *count >= MAX_INTERMEDIATE_VISITS {
                truncated = true;
                continue;
            }
            *count += 1;

            let p = &vdb.packages[parent_idx];
            let mut next_path = path_idxs.clone();
            next_path.push(parent_idx);
            let mut next_nodes = nodes.clone();
            next_nodes.push(WhyNode {
                cpv: p.cpv.to_string(),
                slot: p.slot.slot.clone(),
                atom,
                dep_class: Some(class.as_str().to_owned()),
            });
            queue.push_back((parent_idx, next_path, next_nodes));
        }
    }

    chains.sort_by(|a, b| {
        a.nodes
            .len()
            .cmp(&b.nodes.len())
            .then_with(|| a.root.cmp(&b.root))
            .then_with(|| a.root_atom.cmp(&b.root_atom))
            .then_with(|| a.nodes.cmp(&b.nodes))
    });

    WhyTarget {
        cpv: pkg.cpv.to_string(),
        slot: pkg.slot.slot.clone(),
        repo: pkg.repo.clone(),
        description: one_line_desc(&pkg.description),
        protected,
        direct_roots: direct_roots_set.into_iter().collect(),
        chains,
        truncated,
    }
}
