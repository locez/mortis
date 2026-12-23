//! mortis-solver (L2): pure-Rust `resolvo` SAT dependency solver, 5-class DAG
//! merge-order scheduler, and native [`PlanSource`] bridge to `mortis-fetch`.
//!
//! Architecture:
//! - Stage A (`provider`): lazy CDCL `resolvo` provider enforcing all 5 Day-1
//!   PMS invariants (fixed USE + upfront `REQUIRED_USE`/visibility,
//!   `NameId=(Cpn, Slot)` + multi-variant `SolvableId`, asymmetric nested
//!   `|| ( )` with Portage precedence & VSIDS tightening, soft/hard blockers
//!   with self-block exemption & optional non-root VDB, full emerge traversal
//!   flags & target sets).
//! - Stage B (`dag`): 5-class dependency DAG (`BDEPEND`/`DEPEND`/`IDEPEND`/
//!   `RDEPEND`/`PDEPEND` + soft/hard blockers) with VDB-satisfaction relaxation
//!   and Tarjan SCC tiered cycle breaking.
//! - Cordis [`NativePlanSource`] (`fetch_bridge`): converts a solved plan
//!   directly into a [`FetchManifest`] via the `PlanSource` seam.

mod conflict;
mod dag;
mod diagnostics;
mod fetch_bridge;
mod intern;
mod model;
mod provider;

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::time::Instant;

use mortis_plan::{
    FetchManifest, PlanError, PlanSource, PlannedAction, ResolvePlan, ResolveRequest, ResolveStats,
    ResolveStatus, Resolver, SCHEMA_VERSION,
};
use mortis_store::cache::load_repos;
use mortis_store::config::{LoadOptions, PortageConfig};
use mortis_store::packages::load_binpkgs;
use mortis_store::vdb::load_vdb;

pub use fetch_bridge::FetchPlanner;
pub use provider::SolverData;

/// Host paths and repository overrides for native resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolverConfig {
    /// Configuration root (`PORTAGE_CONFIGROOT`), default `/`.
    pub config_root: PathBuf,
    /// Target filesystem root (`ROOT`, VDB + world), default `/`.
    pub root: PathBuf,
    /// Explicit repository location overrides (`name -> path`).
    pub repo_overrides: Vec<(String, PathBuf)>,
}

impl Default for SolverConfig {
    fn default() -> Self {
        Self {
            config_root: PathBuf::from("/"),
            root: PathBuf::from("/"),
            repo_overrides: Vec::new(),
        }
    }
}

/// Native Portage dependency resolver backed by `resolvo` and `mortis-store`.
#[derive(Debug, Clone)]
pub struct Engine {
    config: SolverConfig,
}

impl Engine {
    /// Creates a resolver targeting `config`.
    pub fn new(config: SolverConfig) -> Self {
        Self { config }
    }

    /// Returns the active solver configuration.
    pub fn config(&self) -> &SolverConfig {
        &self.config
    }

    /// Loads Portage configuration, repositories, VDB, and binary package
    /// indexes from disk for `self.config`.
    pub fn load_data(&self) -> Result<(SolverData, u64), PlanError> {
        let t0 = Instant::now();
        let opts = LoadOptions {
            config_root: self.config.config_root.clone(),
            root: self.config.root.clone(),
            repo_overrides: self.config.repo_overrides.clone(),
            env_overrides: Default::default(),
        }
        .with_host_env();
        let config =
            PortageConfig::load(&opts).map_err(|e| PlanError::Source(format!("config: {e}")))?;
        let (repos_res, vdb_res, binpkgs_res) = std::thread::scope(|s| {
            let h_repos = s.spawn(|| load_repos(&config));
            let h_vdb = s.spawn(|| load_vdb(&config.root));
            let h_bin = s.spawn(|| load_binpkgs(&config));
            (
                h_repos.join().expect("repo loader thread panicked"),
                h_vdb.join().expect("vdb loader thread panicked"),
                h_bin.join().expect("binpkg loader thread panicked"),
            )
        });
        let repos = repos_res.map_err(|e| PlanError::Source(format!("repos: {e}")))?;
        let vdb = vdb_res.map_err(|e| PlanError::Source(format!("vdb: {e}")))?;
        let binpkgs = binpkgs_res.map_err(|e| PlanError::Source(format!("binpkgs: {e}")))?;
        let load_ms = t0.elapsed().as_millis() as u64;
        Ok((
            SolverData {
                config,
                repos,
                vdb,
                binpkgs,
            },
            load_ms,
        ))
    }

    /// Runs Stage A + Stage B against an already-loaded [`SolverData`] snapshot
    /// (zero disk I/O; ideal for synthetic tests and callers reusing loaded data).
    pub fn resolve_loaded(data: &SolverData, request: &ResolveRequest) -> ResolvePlan {
        let (plan, _) = resolve_internal(data, request, 0);
        plan
    }

    /// Resolves `request` against an already-loaded [`SolverData`] snapshot and
    /// immediately builds a [`FetchManifest`] via the native bridge.
    pub fn build_manifest_loaded(
        data: &SolverData,
        request: &ResolveRequest,
    ) -> Result<FetchManifest, PlanError> {
        let (plan, ordered) = resolve_internal(data, request, 0);
        if !plan.is_resolved() {
            let detail = plan
                .conflict
                .map(|c| format!("{}\n{}", c.summary, c.explanation))
                .unwrap_or_else(|| "unsatisfiable dependencies".to_owned());
            return Err(PlanError::Source(format!(
                "dependency resolution failed: {detail}"
            )));
        }
        let ordered = ordered.expect("resolved plan carries ordered actions");
        fetch_bridge::build_fetch_manifest(data, &ordered)
    }

    /// Builds a deduplicated [`FetchManifest`] for an already-resolved
    /// [`ResolvePlan`] using an already-loaded [`SolverData`] snapshot
    /// (zero re-loading or re-solving).
    pub fn build_manifest_for_plan(
        data: &SolverData,
        plan: &ResolvePlan,
    ) -> Result<FetchManifest, PlanError> {
        FetchPlanner::new(data).manifest_for_plan(plan)
    }

    /// Builds a [`FetchManifest`] for one [`PlannedAction`] using an
    /// already-loaded [`SolverData`] snapshot.
    pub fn build_manifest_for_action(
        data: &SolverData,
        action: &PlannedAction,
    ) -> Result<FetchManifest, PlanError> {
        FetchPlanner::new(data).manifest_for_action(action)
    }
}

impl Resolver for Engine {
    fn resolve(&self, request: &ResolveRequest) -> Result<ResolvePlan, PlanError> {
        let (data, load_ms) = self.load_data()?;
        let (plan, _) = resolve_internal(&data, request, load_ms);
        Ok(plan)
    }
}

/// Cordis [`PlanSource`] provider that resolves natively and builds a
/// [`FetchManifest`] directly for `mortis-fetch`.
#[derive(Debug, Clone)]
pub struct NativePlanSource {
    config: SolverConfig,
    request: ResolveRequest,
}

impl NativePlanSource {
    /// Creates a native plan source for `request` against `config`.
    pub fn new(config: SolverConfig, request: ResolveRequest) -> Self {
        Self { config, request }
    }
}

impl PlanSource for NativePlanSource {
    fn load(&self) -> Result<FetchManifest, PlanError> {
        let engine = Engine::new(self.config.clone());
        let (data, load_ms) = engine.load_data()?;
        let (plan, ordered) = resolve_internal(&data, &self.request, load_ms);
        if !plan.is_resolved() {
            let detail = plan
                .conflict
                .map(|c| format!("{}\n{}", c.summary, c.explanation))
                .unwrap_or_else(|| "unsatisfiable dependencies".to_owned());
            return Err(PlanError::Source(format!(
                "dependency resolution failed: {detail}"
            )));
        }
        let ordered = ordered.expect("resolved plan carries ordered actions");
        fetch_bridge::build_fetch_manifest(&data, &ordered)
    }
}

fn resolve_internal(
    data: &SolverData,
    request: &ResolveRequest,
    load_ms: u64,
) -> (ResolvePlan, Option<dag::OrderedPlan>) {
    let mut base_warnings = data.config.warnings.clone();
    base_warnings.extend(data.repos.warnings.iter().cloned());
    base_warnings.extend(data.vdb.warnings.iter().cloned());
    base_warnings.extend(data.binpkgs.warnings.iter().cloned());

    let mut stats = ResolveStats {
        load_ms,
        solve_ms: 0,
        order_ms: 0,
        vdb_pkgs: data.vdb.len(),
        repo_pkgs: data.repos.len() + data.binpkgs.len(),
    };

    let use_expand = split_config_tokens(&data.config, "USE_EXPAND");
    let use_expand_hidden = split_config_tokens(&data.config, "USE_EXPAND_HIDDEN");

    if request.targets.is_empty() {
        return (
            ResolvePlan {
                schema_version: SCHEMA_VERSION,
                status: ResolveStatus::Resolved,
                actions: Vec::new(),
                blockers: Vec::new(),
                warnings: base_warnings,
                conflict: None,
                stats,
                skipped_updates: Vec::new(),
                rebuild_causes: Vec::new(),
                use_expand,
                use_expand_hidden,
            },
            Some(dag::OrderedPlan {
                actions: Vec::new(),
                blockers: Vec::new(),
                warnings: Vec::new(),
                skipped_updates: Vec::new(),
                rebuild_causes: Vec::new(),
                action_sources: Vec::new(),
                action_enabled_use: Vec::new(),
            }),
        );
    }

    let provider = provider::PortageProvider::new(data, request);
    let result = provider.solve_and_order();
    match result {
        Ok((ordered, solve_ms, order_ms)) => {
            stats.solve_ms = solve_ms;
            stats.order_ms = order_ms;
            let mut warnings = base_warnings;
            warnings.extend(ordered.warnings.iter().cloned());
            let plan = ResolvePlan {
                schema_version: SCHEMA_VERSION,
                status: ResolveStatus::Resolved,
                actions: ordered.actions.clone(),
                blockers: ordered.blockers.clone(),
                warnings,
                conflict: None,
                stats,
                skipped_updates: ordered.skipped_updates.clone(),
                rebuild_causes: ordered.rebuild_causes.clone(),
                use_expand,
                use_expand_hidden,
            };
            (plan, Some(ordered))
        }
        Err((conflict, solve_ms, order_ms)) => {
            stats.solve_ms = solve_ms;
            stats.order_ms = order_ms;
            (
                ResolvePlan {
                    schema_version: SCHEMA_VERSION,
                    status: ResolveStatus::Unsat,
                    actions: Vec::new(),
                    blockers: Vec::new(),
                    warnings: base_warnings,
                    conflict: Some(conflict),
                    stats,
                    skipped_updates: Vec::new(),
                    rebuild_causes: Vec::new(),
                    use_expand,
                    use_expand_hidden,
                },
                None,
            )
        }
    }
}

fn split_config_tokens(config: &PortageConfig, key: &str) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    if let Some(raw) = config.var(key) {
        for tok in raw.split_whitespace() {
            if seen.insert(tok) {
                out.push(tok.to_owned());
            }
        }
    }
    out
}
