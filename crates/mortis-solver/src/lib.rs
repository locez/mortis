//! `mortis-solver`: pure-Rust `resolvo` SAT dependency solver, 5-class DAG
//! merge-order scheduler, and native [`PlanSource`] bridge to `mortis-fetch`.
//!
//! Architecture:
//! - Stage A (`provider`): lazy CDCL `resolvo` provider enforcing core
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
mod depclean;
mod depclean_anyof;
mod depclean_dynamic;
mod depclean_libs;
mod depclean_order;
mod deps_tree;
mod diagnostics;
mod fetch_bridge;
mod hydrate;
mod intern;
mod model;
mod provider;
mod sets;
mod sets_var;
mod target;
mod updates;
mod why;
mod why_all;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use mortis_plan::{
    ConflictReport, DepcleanPlan, DepcleanRequest, FetchManifest, PlanError, PlanSource,
    PlannedAction, ResolvePlan, ResolveRequest, ResolveStats, ResolveStatus, Resolver,
    SCHEMA_VERSION,
};
use mortis_pms::Cpn;
use mortis_store::cache::{EbuildHydrator, PortageHydrator, load_repos};
use mortis_store::config::{LoadOptions, PortageConfig, PortageSetExpander, SetPluginExpander};
use mortis_store::packages::load_binpkgs_with_overrides;
use mortis_store::vdb::{VdbIndex, load_vdb};

pub use deps_tree::{DepsTreeNode, DepsTreeOptions, DepsTreeReport, deps_tree};
pub use fetch_bridge::FetchPlanner;
pub use provider::SolverData;
pub use target::canonicalize_target;
pub use why::{WhyChain, WhyNode, WhyReport, WhyRoot, WhyTarget, why};
pub use why_all::{WhyAllDependent, WhyAllEdge, WhyAllReport, why_all};

/// Validates all package filter atom lists on `request` (`--exclude`,
/// `--usepkg-exclude`, `--usepkg-include`, `--getbinpkg-exclude`,
/// `--getbinpkg-include`), returning [`PlanError::Source`] on any malformed
/// or unsupported atom.
pub fn validate_resolve_filters(request: &ResolveRequest) -> Result<(), PlanError> {
    provider::exclude::ResolveFilters::from_request(request)
        .map(|_| ())
        .map_err(|err| PlanError::Source(err.format_flat()))
}

/// Host paths and repository overrides for native resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SolverConfig {
    /// Configuration root (`PORTAGE_CONFIGROOT`), default `/`.
    pub config_root: PathBuf,
    /// Target filesystem root (`ROOT`, VDB + world), default `/`.
    pub root: PathBuf,
    /// Explicit repository location overrides (`name -> path`).
    pub repo_overrides: Vec<(String, PathBuf)>,
    /// Explicit environment-layer variable overrides (e.g. CLI
    /// `--accept-properties` -> `ACCEPT_PROPERTIES`, `--accept-restrict` ->
    /// `ACCEPT_RESTRICT`), applied on top of host environment variables.
    pub env_overrides: BTreeMap<String, String>,
}

impl Default for SolverConfig {
    fn default() -> Self {
        Self {
            config_root: PathBuf::from("/"),
            root: PathBuf::from("/"),
            repo_overrides: Vec::new(),
            env_overrides: BTreeMap::new(),
        }
    }
}

/// Native Portage dependency resolver backed by `resolvo` and `mortis-store`.
#[derive(Debug, Clone)]
pub struct Engine {
    config: SolverConfig,
    inherit_host_env: bool,
    hydrator: Arc<dyn EbuildHydrator>,
    set_expander: Arc<dyn SetPluginExpander>,
}

impl Engine {
    /// Creates a resolver targeting `config` with the default
    /// [`PortageHydrator`] and [`PortageSetExpander`].
    pub fn new(config: SolverConfig) -> Self {
        Self {
            config,
            inherit_host_env: true,
            hydrator: Arc::new(PortageHydrator),
            set_expander: Arc::new(PortageSetExpander),
        }
    }

    /// Controls whether [`Self::load_config`] inherits host environment
    /// overrides (default `true`; pass `false` for hermetic isolated fixtures).
    pub fn with_host_env(mut self, inherit: bool) -> Self {
        self.inherit_host_env = inherit;
        self
    }

    /// Overrides the Cordis [`EbuildHydrator`] used for demand-driven lazy
    /// overlay hydration (e.g. injecting a zero-subprocess mock in tests).
    pub fn with_hydrator(mut self, hydrator: Arc<dyn EbuildHydrator>) -> Self {
        self.hydrator = hydrator;
        self
    }

    /// Overrides the Cordis [`SetPluginExpander`] used lazily for plugin-backed
    /// Portage package sets such as `@smart-live-rebuild` (e.g. injecting a
    /// deterministic mock without Python in tests).
    pub fn with_set_expander(mut self, expander: Arc<dyn SetPluginExpander>) -> Self {
        self.set_expander = expander;
        self
    }

    /// Returns the active solver configuration.
    pub fn config(&self) -> &SolverConfig {
        &self.config
    }

    /// Loads only [`PortageConfig`] from disk for `self.config` plus host
    /// environment overrides (fast ~5 ms config-only load).
    pub fn load_config(&self) -> Result<PortageConfig, PlanError> {
        let mut opts = LoadOptions {
            config_root: self.config.config_root.clone(),
            root: self.config.root.clone(),
            repo_overrides: self.config.repo_overrides.clone(),
            env_overrides: Default::default(),
        };
        if self.inherit_host_env {
            opts = opts.with_host_env();
        }
        if !self.config.env_overrides.is_empty() {
            opts.env_overrides.extend(
                self.config
                    .env_overrides
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone())),
            );
        }
        if self.config.root.as_os_str().is_empty() {
            opts = opts.with_unset_root();
        }
        PortageConfig::load(&opts).map_err(|e| PlanError::Source(format!("config: {e}")))
    }

    /// Loads repositories, VDB, and binary package indexes in parallel using an
    /// already-loaded [`PortageConfig`], returning `(SolverData, load_ms)`.
    pub fn load_data_with_config(config: PortageConfig) -> Result<(SolverData, u64), PlanError> {
        Self::load_data_with_binhost_overrides(config, &BTreeMap::new())
    }

    /// Like [`Self::load_data_with_config`], injecting optional in-memory
    /// refreshed binhost `Packages` index bytes (used when the on-disk
    /// `<eroot>/var/cache/edb/binhost` cache is read-only) and deferring
    /// per-binrepo `getbinpkg-{exclude,include}` filtering to `ResolveFilters`
    /// so CLI overrides follow Portage `bintree.py:1398-1433`.
    pub fn load_data_with_binhost_overrides(
        config: PortageConfig,
        binhost_overrides: &BTreeMap<String, Vec<u8>>,
    ) -> Result<(SolverData, u64), PlanError> {
        let t0 = Instant::now();
        let (repos_res, vdb_res, binpkgs_res) = std::thread::scope(|s| {
            let h_repos = s.spawn(|| load_repos(&config));
            let h_vdb = s.spawn(|| load_vdb(&config.eroot()));
            let h_bin = s.spawn(|| load_binpkgs_with_overrides(&config, binhost_overrides, false));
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

    /// Loads Portage configuration, repositories, VDB, and binary package
    /// indexes from disk for `self.config`.
    pub fn load_data(&self) -> Result<(SolverData, u64), PlanError> {
        let t0 = Instant::now();
        let config = self.load_config()?;
        let (data, _) = Self::load_data_with_config(config)?;
        Ok((data, t0.elapsed().as_millis() as u64))
    }

    /// Reloads ONLY [`PortageConfig`] from disk into `data.config`, keeping
    /// `data.repos`, `data.vdb`, and `data.binpkgs` warm in memory (zero disk
    /// re-reading of repository cache, VDB, or binpkgs; used between bounded
    /// `--autounmask-write` re-solve rounds).
    ///
    /// Returns the reload duration in milliseconds.
    pub fn reload_config(&self, data: &mut SolverData) -> Result<u64, PlanError> {
        let t0 = Instant::now();
        data.config = self.load_config()?;
        Ok(t0.elapsed().as_millis() as u64)
    }

    /// Runs Stage A + Stage B against an already-loaded [`SolverData`] snapshot
    /// (zero disk I/O; ideal for synthetic tests and callers reusing loaded data).
    pub fn resolve_loaded(data: &SolverData, request: &ResolveRequest) -> ResolvePlan {
        let mut set_cache = sets::SetExpansionCache::new(&PortageSetExpander);
        let (plan, _, _) = resolve_internal(data, request, 0, &mut set_cache);
        plan
    }

    /// Runs demand-driven lazy overlay hydration against `data` followed by
    /// Stage A + Stage B resolution (plus Stage 2 safety-net re-solve for deep
    /// cached->uncached dependencies), mutating `data.repos` in place so
    /// downstream callers (`FetchPlanner`, `Scheduler`) observe hydrated ebuilds.
    pub fn resolve_with_hydration(
        &self,
        data: &mut SolverData,
        request: &ResolveRequest,
        load_ms: u64,
    ) -> ResolvePlan {
        self.resolve_with_hydration_internal(data, request, load_ms)
            .0
    }

    fn resolve_with_hydration_internal(
        &self,
        data: &mut SolverData,
        request: &ResolveRequest,
        load_ms: u64,
    ) -> (ResolvePlan, Option<dag::OrderedPlan>) {
        let mut set_cache = sets::SetExpansionCache::new(self.set_expander.as_ref());
        if provider::exclude::ResolveFilters::from_request(request).is_err()
            || request.targets.is_empty()
            || (data.repos.uncached_by_cpn.is_empty() && !data.repos.has_md5_entries())
        {
            let (plan, ordered, _) = resolve_internal(data, request, load_ms, &mut set_cache);
            return (plan, ordered);
        }

        let mut total_load_ms = load_ms;
        let t_stage1 = Instant::now();
        let seeds = hydrate::collect_initial_seeds(data, request, &mut set_cache);
        hydrate::hydrate_closure(data, self.hydrator.as_ref(), seeds);
        total_load_ms = total_load_ms.saturating_add(t_stage1.elapsed().as_millis() as u64);

        for pass in 0..=hydrate::MAX_RESOLVE_HYDRATE_PASSES {
            let (mut plan, ordered, missed) =
                resolve_internal(data, request, total_load_ms, &mut set_cache);
            if pass == hydrate::MAX_RESOLVE_HYDRATE_PASSES
                || missed.is_empty()
                || (data.repos.uncached_by_cpn.is_empty() && !data.repos.has_md5_entries())
            {
                return (plan, ordered);
            }

            let prev_warn_len = data.repos.warnings.len();
            let t_stage2 = Instant::now();
            let summary = hydrate::hydrate_closure(data, self.hydrator.as_ref(), missed);
            total_load_ms = total_load_ms.saturating_add(t_stage2.elapsed().as_millis() as u64);
            if summary.updated == 0 {
                plan.stats.load_ms = total_load_ms;
                if summary.added_warnings {
                    plan.warnings
                        .extend(data.repos.warnings[prev_warn_len..].iter().cloned());
                }
                return (plan, ordered);
            }
        }
        unreachable!("loop terminates on final pass")
    }

    /// Resolves `request` against an already-loaded [`SolverData`] snapshot and
    /// immediately builds a [`FetchManifest`] via the native bridge.
    pub fn build_manifest_loaded(
        data: &SolverData,
        request: &ResolveRequest,
    ) -> Result<FetchManifest, PlanError> {
        validate_resolve_filters(request)?;
        let mut set_cache = sets::SetExpansionCache::new(&PortageSetExpander);
        let (plan, ordered, _) = resolve_internal(data, request, 0, &mut set_cache);
        if !plan.is_resolved() {
            let detail = plan
                .conflict
                .as_ref()
                .map(format_conflict_detail)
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

    fn load_config_and_vdb(&self) -> Result<(PortageConfig, VdbIndex), PlanError> {
        let config = self.load_config()?;
        let vdb = load_vdb(&config.eroot()).map_err(|e| PlanError::Source(format!("vdb: {e}")))?;
        Ok((config, vdb))
    }

    /// Computes a safe `depclean` plan by loading ONLY `PortageConfig` and VDB
    /// (skipping repository `md5-cache` and binpkg indexes for `< 50 ms` speed).
    pub fn depclean(&self, req: &DepcleanRequest) -> Result<DepcleanPlan, PlanError> {
        let t0 = Instant::now();
        let (config, vdb) = self.load_config_and_vdb()?;
        let mut plan = depclean::compute_depclean(
            &config,
            &vdb,
            req,
            self.set_expander.as_ref(),
            self.hydrator.as_ref(),
        )?;
        plan.elapsed_ms = t0.elapsed().as_millis() as u64;
        Ok(plan)
    }

    /// Computes a safe `depclean` plan against an already-loaded
    /// `(PortageConfig, VdbIndex)` snapshot (zero disk I/O).
    pub fn depclean_loaded(
        config: &PortageConfig,
        vdb: &VdbIndex,
        req: &DepcleanRequest,
    ) -> Result<DepcleanPlan, PlanError> {
        depclean::compute_depclean(config, vdb, req, &PortageSetExpander, &PortageHydrator)
    }

    /// Traces why an installed `target` package is kept on this host by loading
    /// ONLY `PortageConfig` and VDB (skipping repository `md5-cache` and binpkg
    /// indexes for `< 50 ms` speed).
    pub fn why(&self, target: &str) -> Result<WhyReport, PlanError> {
        let t0 = Instant::now();
        let (config, vdb) = self.load_config_and_vdb()?;
        let mut report = why::why_with_expander(
            &config,
            &vdb,
            target,
            self.set_expander.as_ref(),
            self.hydrator.as_ref(),
        )?;
        report.elapsed_ms = t0.elapsed().as_millis() as u64;
        Ok(report)
    }
}

impl Resolver for Engine {
    fn resolve(&self, request: &ResolveRequest) -> Result<ResolvePlan, PlanError> {
        validate_resolve_filters(request)?;
        let (mut data, load_ms) = self.load_data()?;
        let (plan, _) = self.resolve_with_hydration_internal(&mut data, request, load_ms);
        Ok(plan)
    }
}

/// Cordis [`PlanSource`] provider that resolves natively and builds a
/// [`FetchManifest`] directly for `mortis-fetch`.
#[derive(Debug, Clone)]
pub struct NativePlanSource {
    config: SolverConfig,
    request: ResolveRequest,
    inherit_host_env: bool,
}

impl NativePlanSource {
    /// Creates a native plan source for `request` against `config`.
    pub fn new(config: SolverConfig, request: ResolveRequest) -> Self {
        Self {
            config,
            request,
            inherit_host_env: true,
        }
    }

    /// Controls whether config loading inherits host environment overrides
    /// (default `true`; pass `false` for hermetic isolated fixtures).
    pub fn with_host_env(mut self, inherit: bool) -> Self {
        self.inherit_host_env = inherit;
        self
    }
}

impl PlanSource for NativePlanSource {
    fn load(&self) -> Result<FetchManifest, PlanError> {
        validate_resolve_filters(&self.request)?;
        let engine = Engine::new(self.config.clone()).with_host_env(self.inherit_host_env);
        let (mut data, load_ms) = engine.load_data()?;
        let (plan, ordered) =
            engine.resolve_with_hydration_internal(&mut data, &self.request, load_ms);
        if !plan.is_resolved() {
            let detail = plan
                .conflict
                .as_ref()
                .map(format_conflict_detail)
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
    set_cache: &mut sets::SetExpansionCache<'_>,
) -> (ResolvePlan, Option<dag::OrderedPlan>, BTreeSet<Cpn>) {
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

    let (filters, filter_warnings) = match provider::exclude::ResolveFilters::from_request(request)
    {
        Ok(ok) => ok,
        Err(err) => {
            return (
                ResolvePlan {
                    schema_version: SCHEMA_VERSION,
                    status: ResolveStatus::Unsat,
                    actions: Vec::new(),
                    nomerge_nodes: Vec::new(),
                    blockers: Vec::new(),
                    warnings: base_warnings,
                    conflict: Some(err.into_conflict_report()),
                    stats,
                    skipped_updates: Vec::new(),
                    rebuild_causes: Vec::new(),
                    use_expand,
                    use_expand_hidden,
                    autounmask_applied: false,
                    applied_changes: Vec::new(),
                },
                None,
                BTreeSet::new(),
            );
        }
    };
    let filters = filters.with_repo_config(&data.config, &mut base_warnings);
    base_warnings.extend(filter_warnings);

    if request.targets.is_empty() {
        return (
            ResolvePlan {
                schema_version: SCHEMA_VERSION,
                status: ResolveStatus::Resolved,
                actions: Vec::new(),
                nomerge_nodes: Vec::new(),
                blockers: Vec::new(),
                warnings: base_warnings,
                conflict: None,
                stats,
                skipped_updates: Vec::new(),
                rebuild_causes: Vec::new(),
                use_expand,
                use_expand_hidden,
                autounmask_applied: false,
                applied_changes: Vec::new(),
            },
            Some(dag::OrderedPlan {
                actions: Vec::new(),
                nomerge_nodes: Vec::new(),
                blockers: Vec::new(),
                warnings: Vec::new(),
                skipped_updates: Vec::new(),
                rebuild_causes: Vec::new(),
                action_sources: Vec::new(),
                action_enabled_use: Vec::new(),
            }),
            BTreeSet::new(),
        );
    }

    let broot_vdb = match provider::broot::resolve_broot_vdb(&data.config) {
        Ok(b) => b,
        Err(err) => {
            return (
                ResolvePlan {
                    schema_version: SCHEMA_VERSION,
                    status: ResolveStatus::Unsat,
                    actions: Vec::new(),
                    nomerge_nodes: Vec::new(),
                    blockers: Vec::new(),
                    warnings: base_warnings,
                    conflict: Some(ConflictReport {
                        reason: mortis_plan::ConflictReason::Missing,
                        summary: format!("cannot load host BROOT VDB: {err}"),
                        explanation: String::new(),
                        hints: vec![
                            "Ensure the host BROOT /var/db/pkg is readable before cross-root resolution".to_owned(),
                        ],
                        config_fixes: Vec::new(),
                        config_changes: Vec::new(),
                        has_unfixable_conjunctive: true,
                        withheld_license_conflict: false,
                        license_alternatives: Vec::new(),
                    }),
                    stats,
                    skipped_updates: Vec::new(),
                    rebuild_causes: Vec::new(),
                    use_expand,
                    use_expand_hidden,
                    autounmask_applied: false,
                    applied_changes: Vec::new(),
                },
                None,
                BTreeSet::new(),
            );
        }
    };
    let provider = provider::PortageProvider::new(data, request, filters, broot_vdb, set_cache);
    let (result, missed) = provider.solve_and_order(set_cache);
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
                nomerge_nodes: ordered.nomerge_nodes.clone(),
                blockers: ordered.blockers.clone(),
                warnings,
                conflict: None,
                stats,
                skipped_updates: ordered.skipped_updates.clone(),
                rebuild_causes: ordered.rebuild_causes.clone(),
                use_expand,
                use_expand_hidden,
                autounmask_applied: false,
                applied_changes: Vec::new(),
            };
            (plan, Some(ordered), missed)
        }
        Err((conflict, solve_ms, order_ms)) => {
            stats.solve_ms = solve_ms;
            stats.order_ms = order_ms;
            (
                ResolvePlan {
                    schema_version: SCHEMA_VERSION,
                    status: ResolveStatus::Unsat,
                    actions: Vec::new(),
                    nomerge_nodes: Vec::new(),
                    blockers: Vec::new(),
                    warnings: base_warnings,
                    conflict: Some(conflict),
                    stats,
                    skipped_updates: Vec::new(),
                    rebuild_causes: Vec::new(),
                    use_expand,
                    use_expand_hidden,
                    autounmask_applied: false,
                    applied_changes: Vec::new(),
                },
                None,
                missed,
            )
        }
    }
}

fn format_conflict_detail(c: &ConflictReport) -> String {
    let mut out = c.summary.clone();
    if !c.explanation.trim().is_empty() {
        out.push('\n');
        out.push_str(&c.explanation);
    }
    for hint in &c.hints {
        out.push_str("\nhint: ");
        out.push_str(hint);
    }
    out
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
