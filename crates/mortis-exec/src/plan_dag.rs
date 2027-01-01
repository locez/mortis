//! Unified execution DAG and `merge-wait` barrier planner shared verbatim by
//! `--dry-run` and live execution (DRY + Cordis [`EffectPlan`]).

use std::cmp::Reverse;
use std::collections::{BTreeSet, HashMap, VecDeque};
use std::path::PathBuf;

use mortis_kernel::{Effect, EffectKey, EffectPlan};
use mortis_plan::{ActionKind, DepEdgeKind, FetchManifest, PlannedAction, ResolvePlan};
use mortis_pms::Cpv;
use mortis_solver::SolverData;

use crate::admission::{
    BuildProfileStore, CheckreqsSpec, PackageProfile, classify_package, scan_ebuild_checkreqs,
};
use crate::seam::ExecError;

/// Cordis effect representing one planned action in the execution wave;
/// detects duplicate conflicting action definitions before any side effects.
#[derive(Debug, Clone)]
struct ActionEffect {
    kind: ActionKind,
    cpv: String,
    slot: String,
    repo: Option<String>,
    build_id: Option<u64>,
    ebuild_path: Option<PathBuf>,
}

impl Effect for ActionEffect {
    fn key(&self) -> EffectKey {
        let tag = match self.kind {
            ActionKind::Ebuild => "ebuild",
            ActionKind::Binpkg => "binpkg",
            ActionKind::Uninstall => "uninstall",
        };
        EffectKey::new(tag, format!("{}:{}", self.cpv, self.slot))
    }

    fn same_content(&self, other: &Self) -> bool {
        self.kind == other.kind
            && self.cpv == other.cpv
            && self.slot == other.slot
            && self.repo == other.repo
            && self.build_id == other.build_id
            && self.ebuild_path == other.ebuild_path
    }
}

/// Pre-computed DAG scheduling priority & resource profile for one node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NodePriority {
    /// 4-tier + `*FLAGS` + learned resource profile.
    pub(crate) profile: PackageProfile,
    /// Critical-path bottom-level work weight (`est_work + max(cp_len[dep])`).
    pub(crate) cp_len: u32,
    /// Transitive downstream dependent count.
    pub(crate) descendants: u32,
    /// True when this node is a `merge-wait` barrier or unblocks one.
    pub(crate) unblocks_barrier: bool,
    /// Highest `cp_len` among direct downstream dependents (for merge priority).
    pub(crate) max_dep_cp_len: u32,
    /// Number of direct downstream ebuilds gated on this node in `build_prereqs`.
    pub(crate) direct_build_deps: u32,
}

/// Pre-computed DAG node used by both `--dry-run` and live orchestration.
#[derive(Debug, Clone)]
pub(crate) struct ExecNode {
    /// Original index in [`ResolvePlan::actions`].
    pub(crate) index: usize,
    /// Action metadata from the solver.
    pub(crate) action: PlannedAction,
    /// True when this action requires a `merge-wait` drain barrier
    /// (`active_builds == 0`) before merging/unmerging.
    pub(crate) barrier: bool,
    /// Indices that MUST be merged before an `Ebuild` build may start
    /// (`BDEPEND` ∪ `DEPEND`).
    pub(crate) build_prereqs: BTreeSet<usize>,
    /// Indices that MUST be merged/unmerged before this action may merge/unmerge.
    pub(crate) merge_prereqs: BTreeSet<usize>,
    /// For `Uninstall` actions targeted by `!!` hard blockers: the replacement
    /// action indices whose build/fetch MUST finish before this uninstall runs
    /// (`Build(new) → Uninstall(old) → Merge(new)`).
    pub(crate) hard_blocker_owners: BTreeSet<usize>,
    /// Direct downstream dependents (used for `--keep-going` cascading skips).
    pub(crate) dependents: BTreeSet<usize>,
    /// Local path for an already-present local binpkg (no remote fetch needed).
    pub(crate) local_binpkg_path: Option<PathBuf>,
    /// Originating `binrepos.conf` binhost name for binpkg actions (distinct
    /// from the ebuild repository name in `action.repo`).
    pub(crate) binhost: Option<String>,
    /// Pre-computed critical-path priority & resource profile.
    pub(crate) priority: NodePriority,
}

/// Deduplicated fetch unit (one unique distfile or one unique remote binpkg)
/// mapped to all action indices waiting on it.
#[derive(Debug, Clone)]
pub(crate) struct FetchUnit {
    /// Unique identifier (`dist:<filename>` or `bin:<idx>:<cpv>`).
    pub(crate) id: String,
    /// Single-item [`FetchManifest`] handed to `ActionFetcher`.
    pub(crate) manifest: FetchManifest,
    /// Action indices waiting for this unit.
    pub(crate) owners: Vec<usize>,
    /// For remote binpkgs: final local archive path once fetched.
    pub(crate) binpkg_dest: Option<(usize, PathBuf)>,
}

/// Complete compiled execution plan shared by `--dry-run` and live execution.
#[derive(Debug)]
pub(crate) struct CompiledWave {
    pub(crate) nodes: Vec<ExecNode>,
    pub(crate) fetch_units: Vec<FetchUnit>,
    pub(crate) pending_fetches: Vec<usize>,
}

/// Compiles `plan` into a validated [`CompiledWave`] with Cordis effect
/// collision detection, `merge-wait` barrier classification, hard/soft blocker
/// wiring, critical-path priority & resource profiles, and prioritized fetch units.
pub(crate) fn compile_wave(
    data: &SolverData,
    plan: &ResolvePlan,
    manifest: Option<&FetchManifest>,
    profiles: Option<&BuildProfileStore>,
) -> Result<CompiledWave, ExecError> {
    let n = plan.actions.len();

    // Cordis EffectPlan validation: reject contradictory duplicate actions up front.
    let mut effect_plan: EffectPlan<ActionEffect> = EffectPlan::default();
    for action in &plan.actions {
        let eff = ActionEffect {
            kind: action.kind,
            cpv: action.cpv.clone(),
            slot: action.slot.clone(),
            repo: action.repo.clone(),
            build_id: action.build_id,
            ebuild_path: action.ebuild_path.clone(),
        };
        effect_plan
            .insert(&action.cpv, eff)
            .map_err(|coll| ExecError::Aborted(coll.to_string()))?;
    }

    let mut hard_blocker_pair = vec![false; n];
    let mut hard_blocker_owners: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    let mut build_prereqs: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    let mut merge_prereqs: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];
    let mut dependents: Vec<BTreeSet<usize>> = vec![BTreeSet::new(); n];

    for (u, action) in plan.actions.iter().enumerate() {
        for dep in &action.deps {
            let v = dep.target_index;
            if v >= n || v == u {
                continue;
            }
            // Respect Stage B's cycle-broken topological order: ignore any
            // backward relaxed edge except explicit HardBlocker edges.
            let is_forward = v < u;
            match dep.kind {
                DepEdgeKind::Bdepend | DepEdgeKind::Depend => {
                    if is_forward {
                        dependents[v].insert(u);
                        if action.kind == ActionKind::Ebuild {
                            build_prereqs[u].insert(v);
                        }
                        merge_prereqs[u].insert(v);
                    }
                }
                DepEdgeKind::Idepend | DepEdgeKind::Rdepend => {
                    if is_forward {
                        dependents[v].insert(u);
                        merge_prereqs[u].insert(v);
                    }
                }
                DepEdgeKind::Pdepend => {
                    // PDEPEND does not block building or merging `u`, nor does
                    // failure of a post-merge dep skip `u` under `--keep-going`.
                }
                DepEdgeKind::HardBlocker => {
                    hard_blocker_pair[u] = true;
                    hard_blocker_pair[v] = true;
                    // `u` (new package) cannot merge until `v` (old uninstall or
                    // replaced slot) completes.
                    merge_prereqs[u].insert(v);
                    dependents[v].insert(u);
                    if plan.actions[v].kind == ActionKind::Uninstall {
                        // Enforce Build(new) -> Uninstall(old) -> Merge(new):
                        // `v` waits for `u` to finish building/fetching first,
                        // and if `u` fails to build, `v` is skipped!
                        hard_blocker_owners[v].insert(u);
                        dependents[u].insert(v);
                    } else if action.kind == ActionKind::Ebuild {
                        // In-slot replacement upgrade of a hard-blocked package:
                        // block `u`'s build until `v` replaces the conflicting
                        // package on disk (required for `DEPEND`/`BDEPEND` `!!`).
                        build_prereqs[u].insert(v);
                    }
                }
                DepEdgeKind::SoftBlocker => {
                    // For `!`: Uninstall(old) has SoftBlocker pointing to new_pkg,
                    // so Merge(new) happens first and Uninstall(old) runs after.
                    if is_forward || action.kind == ActionKind::Uninstall {
                        dependents[v].insert(u);
                        merge_prereqs[u].insert(v);
                    }
                }
            }
        }
    }

    let mut nodes = Vec::with_capacity(n);
    for (i, action) in plan.actions.iter().enumerate() {
        let barrier = needs_merge_wait(action, hard_blocker_pair[i]);
        let (local_binpkg_path, binhost) = if action.kind == ActionKind::Binpkg {
            (
                resolve_local_binpkg_path(data, action),
                resolve_binhost_name(data, action, manifest),
            )
        } else {
            (None, None)
        };
        let profile = classify_action_profile(data, action, profiles);
        nodes.push(ExecNode {
            index: i,
            action: action.clone(),
            barrier,
            build_prereqs: std::mem::take(&mut build_prereqs[i]),
            merge_prereqs: std::mem::take(&mut merge_prereqs[i]),
            hard_blocker_owners: std::mem::take(&mut hard_blocker_owners[i]),
            dependents: std::mem::take(&mut dependents[i]),
            local_binpkg_path,
            binhost,
            priority: NodePriority {
                profile,
                cp_len: if action.kind == ActionKind::Ebuild {
                    profile.est_work
                } else {
                    1
                },
                descendants: 0,
                unblocks_barrier: barrier,
                max_dep_cp_len: 0,
                direct_build_deps: 0,
            },
        });
    }
    compute_dag_priorities(&mut nodes);

    let (fetch_units, pending_fetches) = build_fetch_units(&nodes, manifest);

    Ok(CompiledWave {
        nodes,
        fetch_units,
        pending_fetches,
    })
}

fn classify_action_profile(
    data: &SolverData,
    action: &PlannedAction,
    profiles: Option<&BuildProfileStore>,
) -> PackageProfile {
    let parsed = action.cpv.parse::<Cpv>().ok();
    let repo_pkg = parsed.as_ref().and_then(|cpv| {
        let idxs = data.repos.by_cpn.get(&cpv.cpn())?;
        idxs.iter()
            .filter_map(|&idx| data.repos.packages.get(idx))
            .find(|p| {
                p.cpv == *cpv
                    && action
                        .repo
                        .as_deref()
                        .is_none_or(|r| r.is_empty() || p.repo == r)
            })
    });
    let vdb_pkg = parsed.as_ref().and_then(|cpv| {
        data.vdb
            .get(&cpv.cpn())
            .max_by_key(|v| (v.slot.slot == action.slot, v.size))
    });
    let checkreqs = if action.kind == ActionKind::Ebuild {
        action
            .ebuild_path
            .as_deref()
            .map(scan_ebuild_checkreqs)
            .unwrap_or_default()
    } else {
        CheckreqsSpec::default()
    };
    let learned = parsed
        .as_ref()
        .and_then(|cpv| profiles.and_then(|st| st.get(&cpv.cp())));
    classify_package(
        &action.cpv,
        repo_pkg,
        vdb_pkg,
        &data.config,
        checkreqs,
        learned,
    )
}

/// Computes acyclic critical-path bottom-levels (`cp_len`), transitive
/// `descendants`, `unblocks_barrier`, and direct build fan-out in one pass.
fn compute_dag_priorities(nodes: &mut [ExecNode]) {
    let n = nodes.len();
    let mut direct_build_deps = vec![0u32; n];
    for node in nodes.iter() {
        for &p in &node.build_prereqs {
            if p < n {
                direct_build_deps[p] = direct_build_deps[p].saturating_add(1);
            }
        }
    }
    let mut cp_len: Vec<u32> = nodes.iter().map(|nd| nd.priority.cp_len).collect();
    let mut max_dep_cp = vec![0u32; n];
    // Strictly forward topological order (`v > u`) stays cycle-free even on `!!` pairs.
    for u in (0..n).rev() {
        let mut best_child = 0u32;
        for &v in &nodes[u].dependents {
            if v > u && v < n {
                best_child = best_child.max(cp_len[v]);
            }
        }
        max_dep_cp[u] = best_child;
        cp_len[u] = cp_len[u].saturating_add(best_child);
    }
    for u in 0..n {
        let mut visited = BTreeSet::new();
        let mut q = VecDeque::new();
        let mut unblocks_barrier = nodes[u].barrier;
        for &v in &nodes[u].dependents {
            if v < n && v != u && visited.insert(v) {
                q.push_back(v);
            }
        }
        while let Some(cur) = q.pop_front() {
            unblocks_barrier |= nodes[cur].barrier;
            for &nxt in &nodes[cur].dependents {
                if nxt < n && nxt != u && visited.insert(nxt) {
                    q.push_back(nxt);
                }
            }
        }
        let prio = &mut nodes[u].priority;
        prio.cp_len = cp_len[u];
        prio.descendants = visited.len() as u32;
        prio.unblocks_barrier = unblocks_barrier;
        prio.max_dep_cp_len = max_dep_cp[u];
        prio.direct_build_deps = direct_build_deps[u];
    }
}

/// Returns `true` when an action must trigger a full `merge-wait` drain barrier
/// (pausing new build admissions and waiting for `active_builds == 0`).
///
/// Restricted strictly to globally visible system/toolchain/runtime packages
/// and `!!` hard blockers. Ordinary libraries/apps with downstream dependents
/// do NOT drain unrelated sibling builds because their own dependents are
/// already gated on merge completion by `BDEPEND`/`DEPEND`/`IDEPEND` DAG edges.
pub fn needs_merge_wait(action: &PlannedAction, is_hard_blocker: bool) -> bool {
    action.in_system || is_toolchain_cpv(&action.cpv) || is_hard_blocker
}

/// Classifies critical toolchain / runtime infrastructure packages that must
/// always merge under a `merge-wait` drain barrier.
pub fn is_toolchain_cpv(cpv_str: &str) -> bool {
    let cp = cpv_str
        .parse::<Cpv>()
        .map(|c| c.cp())
        .unwrap_or_else(|_| cpv_str.to_owned());
    if cp.starts_with("sys-devel/") || cp.starts_with("llvm-core/") || cp.starts_with("dev-build/")
    {
        return true;
    }
    if matches!(cp.as_str(), "sys-libs/glibc" | "sys-libs/musl") {
        return true;
    }
    cp.starts_with("dev-lang/python")
        || cp.starts_with("dev-lang/perl")
        || cp.starts_with("dev-lang/rust")
}

/// Resolves the originating `binrepos.conf` binhost name for a binpkg action
/// (preferring `FetchManifest.binpkgs`, falling back to `SolverData.binpkgs`).
fn resolve_binhost_name(
    data: &SolverData,
    action: &PlannedAction,
    manifest: Option<&FetchManifest>,
) -> Option<String> {
    if let Some(m) = manifest
        && let Some(bp) = m.binpkgs.iter().find(|bp| {
            bp.cpv == action.cpv
                && (bp.build_id.is_none()
                    || action.build_id.is_none()
                    || bp.build_id == action.build_id)
        })
        && !bp.binhost.is_empty()
    {
        return Some(bp.binhost.clone());
    }
    let cpv: Cpv = action.cpv.parse().ok()?;
    data.binpkgs
        .packages
        .iter()
        .find(|p| {
            p.cpv == cpv
                && p.slot.slot == action.slot
                && (action.build_id.is_none() || p.build_id == action.build_id)
        })
        .and_then(|p| p.binhost.clone())
}

/// Resolves an already-local binpkg file path from `SolverData::binpkgs`.
fn resolve_local_binpkg_path(data: &SolverData, action: &PlannedAction) -> Option<PathBuf> {
    let cpv: Cpv = action.cpv.parse().ok()?;
    let entry = data.binpkgs.packages.iter().find(|p| {
        !p.is_remote
            && p.cpv == cpv
            && p.slot.slot == action.slot
            && (action.build_id.is_none() || p.build_id == action.build_id)
    })?;
    if entry.path.is_absolute() {
        return Some(entry.path.clone());
    }
    if let Some(binhost) = entry.binhost.as_deref()
        && let Some(loc) = data
            .config
            .binrepos
            .iter()
            .find(|b| b.name == binhost)
            .and_then(|b| b.location.as_ref())
    {
        return Some(loc.join(&entry.path));
    }
    Some(data.config.pkgdir.join(&entry.path))
}

fn build_fetch_units(
    nodes: &[ExecNode],
    manifest: Option<&FetchManifest>,
) -> (Vec<FetchUnit>, Vec<usize>) {
    let n = nodes.len();
    let mut pending = vec![0usize; n];
    let Some(manifest) = manifest else {
        return (Vec::new(), pending);
    };

    // Index actions by `cpv::repo` and by `cpv` for owner lookup.
    let mut by_cpv_repo: HashMap<String, Vec<usize>> = HashMap::new();
    let mut by_cpv: HashMap<&str, Vec<usize>> = HashMap::new();
    for node in nodes {
        if node.action.kind == ActionKind::Ebuild {
            if let Some(repo) = node.action.repo.as_deref() {
                by_cpv_repo
                    .entry(format!("{}::{repo}", node.action.cpv))
                    .or_default()
                    .push(node.index);
            }
            by_cpv
                .entry(node.action.cpv.as_str())
                .or_default()
                .push(node.index);
        }
    }

    let mut units = Vec::new();

    for df in &manifest.distfiles {
        let mut owner_set = BTreeSet::new();
        for owner in &df.owners {
            if let Some(idxs) = by_cpv_repo.get(owner) {
                owner_set.extend(idxs.iter().copied());
            } else {
                let cpv_part = owner.split("::").next().unwrap_or(owner);
                if let Some(idxs) = by_cpv.get(cpv_part) {
                    owner_set.extend(idxs.iter().copied());
                }
            }
        }
        if owner_set.is_empty() {
            continue;
        }
        let owners: Vec<usize> = owner_set.into_iter().collect();
        for &idx in &owners {
            pending[idx] += 1;
        }
        units.push(FetchUnit {
            id: format!("dist:{}", df.filename),
            manifest: FetchManifest {
                schema_version: manifest.schema_version,
                settings: manifest.settings.clone(),
                distfiles: vec![df.clone()],
                binpkgs: Vec::new(),
            },
            owners,
            binpkg_dest: None,
        });
    }

    for bp in &manifest.binpkgs {
        let matching: Vec<usize> = nodes
            .iter()
            .filter(|node| {
                node.action.kind == ActionKind::Binpkg
                    && node.action.cpv == bp.cpv
                    && (bp.build_id.is_none()
                        || node.action.build_id.is_none()
                        || node.action.build_id == bp.build_id)
            })
            .map(|node| node.index)
            .collect();
        for idx in matching {
            let dest = bp
                .base_dir
                .as_deref()
                .unwrap_or(manifest.settings.pkgdir.as_path())
                .join(&bp.path);
            pending[idx] += 1;
            units.push(FetchUnit {
                id: format!("bin:{idx}:{}", bp.cpv),
                manifest: FetchManifest {
                    schema_version: manifest.schema_version,
                    settings: manifest.settings.clone(),
                    distfiles: Vec::new(),
                    binpkgs: vec![bp.clone()],
                },
                owners: vec![idx],
                binpkg_dest: Some((idx, dest)),
            });
        }
    }

    // Priority-sort fetch units so barrier binpkgs, barrier prerequisites,
    // high critical-path roots, and zero-prereq nodes claim download slots first.
    let mut indexed: Vec<(usize, FetchUnit)> = units.into_iter().enumerate().collect();
    indexed.sort_by_key(|(orig, unit)| {
        let mut barrier_binpkg = false;
        let mut unblocks_barrier = false;
        let mut max_cp = 0u32;
        let mut min_prereqs = usize::MAX;
        for &idx in &unit.owners {
            let nd = &nodes[idx];
            barrier_binpkg |= nd.barrier && nd.action.kind == ActionKind::Binpkg;
            unblocks_barrier |= nd.priority.unblocks_barrier;
            max_cp = max_cp.max(nd.priority.cp_len);
            min_prereqs = min_prereqs.min(nd.build_prereqs.len());
        }
        (
            Reverse(barrier_binpkg),
            Reverse(unblocks_barrier),
            Reverse(max_cp),
            min_prereqs,
            *orig,
        )
    });
    let units = indexed.into_iter().map(|(_, u)| u).collect();

    (units, pending)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mortis_plan::{ChangeKind, PlannedDep, ResolveStats, ResolveStatus, SCHEMA_VERSION};

    fn dummy_action(kind: ActionKind, cpv: &str) -> PlannedAction {
        PlannedAction {
            kind,
            change: if kind == ActionKind::Uninstall {
                ChangeKind::Uninstall
            } else {
                ChangeKind::New
            },
            cpv: cpv.to_owned(),
            old_cpv: None,
            old_repo: None,
            slot: "0".to_owned(),
            subslot: None,
            repo: Some("gentoo".to_owned()),
            binhost: None,
            is_remote_binpkg: false,
            build_id: None,
            use_flags: Vec::new(),
            download_size: 0,
            keyword_tag: None,
            in_world: false,
            in_system: false,
            defined_phases: Vec::new(),
            ebuild_path: None,
            deps: Vec::new(),
        }
    }

    #[test]
    fn toolchain_classification_covers_all_required_patterns() {
        for cpv in [
            "sys-devel/gcc-14.2.0",
            "sys-devel/binutils-2.43",
            "llvm-core/llvm-19.1.0",
            "llvm-core/clang-19.1.0",
            "sys-libs/glibc-2.40",
            "sys-libs/musl-1.2.5",
            "dev-lang/python-3.13.1",
            "dev-lang/perl-5.40.0",
            "dev-lang/rust-1.85.0",
            "dev-build/cmake-3.31.0",
            "dev-build/meson-1.7.0",
        ] {
            assert!(is_toolchain_cpv(cpv), "expected toolchain: {cpv}");
        }
        for cpv in ["app-misc/hello-2.12", "dev-libs/zlib-1.3.1"] {
            assert!(!is_toolchain_cpv(cpv), "unexpected toolchain: {cpv}");
        }
    }

    #[test]
    fn hard_blocker_wires_build_before_uninstall_before_merge() {
        let old = dummy_action(ActionKind::Uninstall, "app-misc/old-1.0");
        let mut new = dummy_action(ActionKind::Ebuild, "app-misc/new-2.0");
        new.deps.push(PlannedDep {
            target_index: 0,
            kind: DepEdgeKind::HardBlocker,
            satisfied_by_vdb: false,
        });
        let plan = ResolvePlan {
            schema_version: SCHEMA_VERSION,
            status: ResolveStatus::Resolved,
            actions: vec![old, new],
            nomerge_nodes: Vec::new(),
            blockers: Vec::new(),
            warnings: Vec::new(),
            conflict: None,
            stats: ResolveStats::default(),
            skipped_updates: Vec::new(),
            rebuild_causes: Vec::new(),
            use_expand: Vec::new(),
            use_expand_hidden: Vec::new(),
            autounmask_applied: false,
            applied_changes: Vec::new(),
        };
        let data = SolverData {
            config: mortis_store::config::PortageConfig::default(),
            repos: mortis_store::cache::RepoIndex::default(),
            vdb: mortis_store::vdb::VdbIndex::default(),
            binpkgs: mortis_store::packages::BinpkgIndex::default(),
        };
        let wave = compile_wave(&data, &plan, None, None).unwrap();
        assert!(wave.nodes[0].barrier);
        assert!(wave.nodes[1].barrier);
        // `new` build does NOT wait on `old` uninstall, only `new` merge waits on `old`.
        assert!(wave.nodes[1].build_prereqs.is_empty());
        assert!(wave.nodes[1].merge_prereqs.contains(&0));
        // `old` uninstall waits for `new` to finish building first.
        assert!(wave.nodes[0].hard_blocker_owners.contains(&1));
    }

    #[test]
    fn hard_blocker_replacement_gates_build_and_pdepend_does_not_cascade_skip() {
        let repl = dummy_action(ActionKind::Ebuild, "cat/b-2.0");
        let pdep_target = dummy_action(ActionKind::Ebuild, "cat/post-1.0");
        let mut owner = dummy_action(ActionKind::Ebuild, "cat/a-1.0");
        owner.deps.push(PlannedDep {
            target_index: 0,
            kind: DepEdgeKind::HardBlocker,
            satisfied_by_vdb: false,
        });
        owner.deps.push(PlannedDep {
            target_index: 1,
            kind: DepEdgeKind::Pdepend,
            satisfied_by_vdb: false,
        });
        let plan = ResolvePlan {
            schema_version: SCHEMA_VERSION,
            status: ResolveStatus::Resolved,
            actions: vec![repl, pdep_target, owner],
            nomerge_nodes: Vec::new(),
            blockers: Vec::new(),
            warnings: Vec::new(),
            conflict: None,
            stats: ResolveStats::default(),
            skipped_updates: Vec::new(),
            rebuild_causes: Vec::new(),
            use_expand: Vec::new(),
            use_expand_hidden: Vec::new(),
            autounmask_applied: false,
            applied_changes: Vec::new(),
        };
        let data = SolverData {
            config: mortis_store::config::PortageConfig::default(),
            repos: mortis_store::cache::RepoIndex::default(),
            vdb: mortis_store::vdb::VdbIndex::default(),
            binpkgs: mortis_store::packages::BinpkgIndex::default(),
        };
        let wave = compile_wave(&data, &plan, None, None).unwrap();
        // Hard-blocker in-slot replacement `cat/b-2.0` gates BOTH build and merge of `cat/a-1.0`.
        assert!(wave.nodes[2].build_prereqs.contains(&0));
        assert!(wave.nodes[2].merge_prereqs.contains(&0));
        assert!(wave.nodes[0].dependents.contains(&2));
        // PDEPEND `cat/post-1.0` must NOT block build/merge OR cascade `--keep-going` skips onto `cat/a-1.0`.
        assert!(!wave.nodes[2].build_prereqs.contains(&1));
        assert!(!wave.nodes[2].merge_prereqs.contains(&1));
        assert!(!wave.nodes[1].dependents.contains(&2));
    }

    #[test]
    fn o16_backward_relaxed_edges_never_create_scheduler_cycles() {
        // Node 0 has Stage B relaxed backward BDEPEND/DEPEND/IDEPEND edges to node 1
        // with `satisfied_by_vdb = false`, while node 1 has forward DEPEND to node 0.
        let mut a = dummy_action(ActionKind::Ebuild, "cat/a-1.0");
        a.deps.push(PlannedDep {
            target_index: 1,
            kind: DepEdgeKind::Depend,
            satisfied_by_vdb: false,
        });
        a.deps.push(PlannedDep {
            target_index: 1,
            kind: DepEdgeKind::Bdepend,
            satisfied_by_vdb: false,
        });
        a.deps.push(PlannedDep {
            target_index: 1,
            kind: DepEdgeKind::Idepend,
            satisfied_by_vdb: false,
        });
        let mut b = dummy_action(ActionKind::Ebuild, "cat/b-1.0");
        b.deps.push(PlannedDep {
            target_index: 0,
            kind: DepEdgeKind::Depend,
            satisfied_by_vdb: false,
        });
        let plan = ResolvePlan {
            schema_version: SCHEMA_VERSION,
            status: ResolveStatus::Resolved,
            actions: vec![a, b],
            nomerge_nodes: Vec::new(),
            blockers: Vec::new(),
            warnings: Vec::new(),
            conflict: None,
            stats: ResolveStats::default(),
            skipped_updates: Vec::new(),
            rebuild_causes: Vec::new(),
            use_expand: Vec::new(),
            use_expand_hidden: Vec::new(),
            autounmask_applied: false,
            applied_changes: Vec::new(),
        };
        let data = SolverData {
            config: mortis_store::config::PortageConfig::default(),
            repos: mortis_store::cache::RepoIndex::default(),
            vdb: mortis_store::vdb::VdbIndex::default(),
            binpkgs: mortis_store::packages::BinpkgIndex::default(),
        };
        let wave = compile_wave(&data, &plan, None, None).unwrap();
        assert!(
            wave.nodes[0].build_prereqs.is_empty(),
            "backward Depend/Bdepend must not gate build_prereqs"
        );
        assert!(
            wave.nodes[0].merge_prereqs.is_empty(),
            "backward Depend/Bdepend/Idepend must not gate merge_prereqs"
        );
        assert!(wave.nodes[1].build_prereqs.contains(&0));
        assert!(wave.nodes[1].merge_prereqs.contains(&0));
    }
}
