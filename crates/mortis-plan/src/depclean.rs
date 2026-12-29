//! Wire contract for safe `depclean` (`mortis prune` / `-c` / `--depclean`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::resolve::has_cycle;
use crate::{
    ActionKind, ChangeKind, DepEdgeKind, PlanError, PlannedAction, PlannedDep, ResolvePlan,
    ResolveStats, ResolveStatus, SCHEMA_VERSION,
};

const fn default_true() -> bool {
    true
}

/// Input parameters for a safe `depclean` calculation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepcleanRequest {
    /// Optional target atoms, bare package names, or `@sets` restricting
    /// removal candidates (empty = whole-system orphan cleanup).
    #[serde(default)]
    pub targets: Vec<String>,
    /// `--with-bdeps=y|n` (`None` defaults to `true`, matching Portage depclean).
    #[serde(default)]
    pub with_bdeps: Option<bool>,
    /// Whether targeted removal may deselect matching `@selected` (`@world`)
    /// atoms (default `true`, matching Portage `--deselect=y`).
    #[serde(default = "default_true")]
    pub deselect: bool,
    /// Atoms or bare package names to exclude from removal (`--exclude`).
    #[serde(default)]
    pub exclude: Vec<String>,
    /// `--dynamic-deps=y|n`: substitute live repository cache dependencies
    /// for matching installed VDB packages while preserving built `:=`
    /// sub-slot atoms (default `true`, matching Portage `emerge --depclean`).
    #[serde(default = "default_true")]
    pub dynamic_deps: bool,
}

impl Default for DepcleanRequest {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            with_bdeps: None,
            deselect: true,
            exclude: Vec::new(),
            dynamic_deps: true,
        }
    }
}

/// One installed package slated for safe removal by `depclean`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepcleanEntry {
    /// Installed `category/package-version` to remove.
    pub cpv: String,
    /// Installed `SLOT` of this package.
    pub slot: String,
    /// Installed `SUBSLOT`, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subslot: Option<String>,
    /// Owning repository recorded in VDB (empty if unknown).
    #[serde(default)]
    pub repo: String,
    /// Other installed versions of the same `cat/pkg` explicitly protected
    /// (e.g. via `--exclude`).
    #[serde(default)]
    pub protected_versions: Vec<String>,
    /// Other installed versions of the same `cat/pkg` kept by the graph.
    #[serde(default)]
    pub omitted_versions: Vec<String>,
    /// Installed disk footprint in bytes recorded in VDB `SIZE` (`0` if unknown).
    #[serde(default)]
    pub size_bytes: u64,
    /// Ebuild `DEFINED_PHASES` recorded in VDB (e.g. `["prerm", "postrm"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub defined_phases: Vec<String>,
    /// Exact indices into [`DepcleanPlan::remove`] of reverse-dependency
    /// packages that must be unmerged before this entry.
    ///
    /// - `Some(vec![])` indicates an independent removal (no reverse-dep
    ///   prerequisites, so `prune --keep-going` will not skip it when an
    ///   unrelated removal fails).
    /// - `Some(indices)` preserves exact reverse-dependency edges.
    /// - `None` (e.g. legacy v1 JSON) falls back to safe sequential chaining
    ///   in [`DepcleanPlan::to_uninstall_resolve_plan`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deps: Option<Vec<usize>>,
}

/// One reverse-dependency edge explaining why a targeted package is kept.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ReverseDep {
    /// Parent set (`@system`, `@profile`, `@selected`, `--exclude`) or installed CPV.
    pub parent: String,
    /// Grounded atom string that matched the protected package.
    pub atom: String,
}

/// An explicitly targeted package refused removal because live roots or
/// installed reverse dependencies still require it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedTarget {
    /// Protected installed `category/package-version`.
    pub cpv: String,
    /// Installed `SLOT`.
    pub slot: String,
    /// All root sets / kept packages whose dependency atoms match this package.
    #[serde(default)]
    pub pulled_by: Vec<ReverseDep>,
}

/// Complete output of a safe `depclean` calculation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DepcleanPlan {
    /// Wire schema version (must equal [`SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Packages to unmerge, already sorted in safe reverse-dependency order.
    #[serde(default)]
    pub remove: Vec<DepcleanEntry>,
    /// Targeted packages kept due to live reverse dependencies or roots.
    #[serde(default)]
    pub protected: Vec<ProtectedTarget>,
    /// Raw `@selected` (`@world`) atoms to deselect once all removals succeed.
    #[serde(default)]
    pub deselect_atoms: Vec<String>,
    /// Total installed packages loaded from VDB.
    #[serde(default)]
    pub installed_count: usize,
    /// Atom count in `@selected` (`@world` favorites).
    #[serde(default)]
    pub world_count: usize,
    /// Atom count in `@system`.
    #[serde(default)]
    pub system_count: usize,
    /// Atom count in `@profile`.
    #[serde(default)]
    pub profile_count: usize,
    /// Installed packages required by the dependency graph (`installed - remove`).
    #[serde(default)]
    pub required_count: usize,
    /// Total installed bytes to be reclaimed across [`Self::remove`].
    #[serde(default)]
    pub total_size_bytes: u64,
    /// Non-fatal warnings emitted during loading or analysis.
    #[serde(default)]
    pub warnings: Vec<String>,
    /// End-to-end calculation latency in milliseconds.
    #[serde(default)]
    pub elapsed_ms: u64,
}

impl DepcleanPlan {
    /// Parses JSON, verifies `schema_version == SCHEMA_VERSION`, and validates
    /// reverse-dependency edges on [`Self::remove`].
    pub fn from_json(text: &str) -> Result<Self, PlanError> {
        let plan: Self = serde_json::from_str(text).map_err(PlanError::Json)?;
        if plan.schema_version != SCHEMA_VERSION {
            return Err(PlanError::Schema {
                found: plan.schema_version,
            });
        }
        plan.validate()?;
        Ok(plan)
    }

    /// Validates removal dependency edge indices (in-bounds, no self-loops,
    /// acyclic).
    pub fn validate(&self) -> Result<(), PlanError> {
        let n = self.remove.len();
        let mut adj = vec![Vec::new(); n];
        for (i, entry) in self.remove.iter().enumerate() {
            match &entry.deps {
                Some(edges) => {
                    for &target in edges {
                        if target >= n {
                            return Err(PlanError::Source(format!(
                                "depclean entry {i} ({}) has out-of-bounds dep index {target} (remove len {n})",
                                entry.cpv
                            )));
                        }
                        if target == i {
                            return Err(PlanError::Source(format!(
                                "depclean entry {i} ({}) has a self-loop dependency",
                                entry.cpv
                            )));
                        }
                        adj[i].push(target);
                    }
                }
                None if i > 0 => adj[i].push(i - 1),
                None => {}
            }
        }
        if has_cycle(&adj) {
            return Err(PlanError::Source(
                "depclean removal dependency graph contains a cycle".into(),
            ));
        }
        Ok(())
    }

    /// Converts [`Self::remove`] into a [`ResolvePlan`] of
    /// [`ActionKind::Uninstall`] actions preserving each entry's `subslot`,
    /// `defined_phases`, and real reverse-dependency edges (`entry.deps`).
    ///
    /// Independent entries (`deps: Some(vec![])`) emit no synthetic dependency
    /// edges so `mortis prune --keep-going` continues unrelated removals if
    /// another removal fails. Legacy entries with `deps: None` fall back to
    /// safe sequential chaining (`idx -> idx - 1`).
    pub fn to_uninstall_resolve_plan(&self) -> ResolvePlan {
        let n = self.remove.len();
        let actions = self
            .remove
            .iter()
            .enumerate()
            .map(|(idx, entry)| {
                let repo = (!entry.repo.is_empty()).then(|| entry.repo.clone());
                let deps = match &entry.deps {
                    Some(edges) => {
                        let unique: BTreeSet<usize> = edges
                            .iter()
                            .copied()
                            .filter(|&target| target < n && target != idx)
                            .collect();
                        unique
                            .into_iter()
                            .map(|target_index| PlannedDep {
                                target_index,
                                kind: DepEdgeKind::Rdepend,
                                satisfied_by_vdb: false,
                            })
                            .collect()
                    }
                    None if idx > 0 => vec![PlannedDep {
                        target_index: idx - 1,
                        kind: DepEdgeKind::Rdepend,
                        satisfied_by_vdb: false,
                    }],
                    None => Vec::new(),
                };
                PlannedAction {
                    kind: ActionKind::Uninstall,
                    change: ChangeKind::Uninstall,
                    cpv: entry.cpv.clone(),
                    old_cpv: Some(entry.cpv.clone()),
                    old_repo: repo.clone(),
                    slot: entry.slot.clone(),
                    subslot: entry.subslot.clone(),
                    repo,
                    binhost: None,
                    is_remote_binpkg: false,
                    build_id: None,
                    use_flags: Vec::new(),
                    download_size: 0,
                    keyword_tag: None,
                    in_world: false,
                    in_system: false,
                    defined_phases: entry.defined_phases.clone(),
                    ebuild_path: None,
                    deps,
                }
            })
            .collect();
        ResolvePlan {
            schema_version: SCHEMA_VERSION,
            status: ResolveStatus::Resolved,
            actions,
            nomerge_nodes: Vec::new(),
            blockers: Vec::new(),
            warnings: self.warnings.clone(),
            conflict: None,
            stats: ResolveStats {
                load_ms: self.elapsed_ms,
                vdb_pkgs: self.installed_count,
                ..ResolveStats::default()
            },
            skipped_updates: Vec::new(),
            rebuild_causes: Vec::new(),
            use_expand: Vec::new(),
            use_expand_hidden: Vec::new(),
            autounmask_applied: false,
            applied_changes: Vec::new(),
        }
    }
}
