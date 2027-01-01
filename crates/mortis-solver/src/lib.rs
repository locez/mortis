//! `mortis-solver`: pure-Rust `resolvo` SAT dependency solver, 5-class DAG
//! merge-order scheduler, and native [`PlanSource`] bridge to `mortis-fetch`.
//!
//! Architecture:
//! - Stage A (`provider`): lazy CDCL `resolvo` provider enforcing core
//!   PMS invariants (fixed USE, upfront visibility `VIS-01..08`, deferred
//!   post-selection `REQUIRED_USE` `VIS-10`/`SOLVE-06`, `NameId=(Cpn, Slot)` +
//!   multi-variant `SolvableId`, asymmetric nested `|| ( )` with Portage
//!   precedence & choice tightening, soft/hard blockers with self-block
//!   exemption & optional non-root VDB, full emerge traversal flags & sets).
//! - Stage B (`dag`): 5-class dependency DAG (`BDEPEND`/`DEPEND`/`IDEPEND`/
//!   `RDEPEND`/`PDEPEND` + soft/hard blockers) with VDB-satisfaction relaxation
//!   and Tarjan SCC tiered cycle breaking.
//! - Cordis [`NativePlanSource`] (`fetch_bridge`): converts a solved plan
//!   directly into a [`FetchManifest`] via the `PlanSource` seam.

mod conflict;
mod dag;
mod depclean;
mod depclean_anyof;
mod depclean_libs;
mod depclean_order;
mod deps_tree;
mod diagnostics;
mod fetch_bridge;
mod hydrate;
mod intern;
mod model;
pub(crate) mod policy;
mod provider;
mod sets;
mod sets_var;
mod snapshot_prep;
mod target;
mod universe;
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
use mortis_store::snapshot::ResolveSnapshot;
use mortis_store::vdb::{VdbIndex, load_vdb};

pub use dag::download::enrich_plan_download_sizes;
pub use deps_tree::{DepsTreeNode, DepsTreeOptions, DepsTreeReport, deps_tree};
pub use fetch_bridge::FetchPlanner;
pub use provider::SolverData;
pub use target::canonicalize_target;
pub use why::{WhyChain, WhyNode, WhyReport, WhyRoot, WhyTarget, why};
pub use why_all::{WhyAllDependent, WhyAllEdge, WhyAllReport, why_all};

/// Outcome of pure Phase-1 dependency resolution ([`resolve`]).
#[derive(Debug)]
pub enum ResolveOutcome {
    /// Dependency resolution and DAG scheduling succeeded.
    Ready(Box<ResolvePlan>),
    /// Stage-2 demand-driven overlay hydration is required for these `Cpn`s
    /// before a final plan can be computed.
    NeedsHydration(BTreeSet<Cpn>),
    /// Resolution failed with an UNSAT [`ResolvePlan`] carrying the structured
    /// [`ConflictReport`], collected warnings (including `filter_warnings`),
    /// stats, and `USE_EXPAND*` metadata.
    Conflict(Box<ResolvePlan>),
}

/// Framing enum for `--dump-snapshot` and offline `mortis replay` bundles.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SolveIntent {
    /// Dependency resolution intent (`mortis resolve` / `weave` / `upgrade`).
    Resolve(ResolveRequest),
    /// Safe orphan-cleanup intent (`mortis prune` / `depclean`).
    Depclean(DepcleanRequest),
}

/// Pure Phase-1 dependency resolution entrypoint over an immutable
/// [`ResolveSnapshot`] (zero disk, network, or subprocess I/O).
///
/// Leaves ebuild `download_size = 0` (call [`enrich_plan_download_sizes`]
/// post-Phase-1 on live runs to populate missing distfile sizes from
/// `Manifest` + `$DISTDIR`).
pub fn resolve(snap: &ResolveSnapshot, req: &ResolveRequest) -> ResolveOutcome {
    let universe = universe::PortageUniverse::from_snapshot(
        snap,
        universe::UniverseOptions {
            propagate_binpkg_header: req.binpkg.usepkgonly,
            dynamic_deps: req.graph.dynamic_deps,
        },
    );
    let mut set_cache = sets::SetExpansionCache::from_snapshot(
        &snap.expanded_sets,
        snap.elf_linkage.as_ref(),
        snap.configured_categories.as_ref(),
    );
    let (mut plan, _, missed) = resolve_on_universe(&universe, req, 0, &mut set_cache);
    if !missed.uncached.is_empty() {
        return ResolveOutcome::NeedsHydration(missed.uncached);
    }
    if plan.is_resolved() {
        ResolveOutcome::Ready(Box::new(plan))
    } else {
        if plan.conflict.is_none() {
            plan.conflict = Some(ConflictReport {
                reason: mortis_plan::ConflictReason::Unsatisfiable,
                summary: "unsatisfiable dependencies".to_owned(),
                explanation: String::new(),
                hints: Vec::new(),
                config_fixes: Vec::new(),
                config_changes: Vec::new(),
                has_unfixable_conjunctive: true,
                withheld_license_conflict: false,
                license_alternatives: Vec::new(),
            });
        }
        ResolveOutcome::Conflict(Box::new(plan))
    }
}

/// Pure Phase-1 safe `depclean` entrypoint over an immutable [`ResolveSnapshot`]
/// (zero disk, network, or subprocess I/O).
pub fn depclean(snap: &ResolveSnapshot, req: &DepcleanRequest) -> Result<DepcleanPlan, PlanError> {
    let universe = universe::PortageUniverse::from_snapshot(
        snap,
        universe::UniverseOptions {
            propagate_binpkg_header: false,
            dynamic_deps: req.dynamic_deps,
        },
    );
    let mut set_cache = sets::SetExpansionCache::from_snapshot(
        &snap.expanded_sets,
        snap.elf_linkage.as_ref(),
        snap.configured_categories.as_ref(),
    );
    depclean::compute_depclean_on_universe(&universe, req, &mut set_cache)
}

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
    /// so CLI overrides follow Portage `bintree.populate` (`VIS-02`).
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

    /// Assembles a self-contained Phase-0 [`ResolveSnapshot`] for `intent`
    /// (loading `broot_vdb` iff `ROOT != /`, hashing `user_patch_digests`,
    /// pre-expanding referenced disk/plugin `@sets`, and collecting
    /// `elf_linkage` only when needed by `Depclean` or `@preserved-rebuild`).
    pub fn assemble_snapshot(
        &self,
        data: &SolverData,
        intent: &SolveIntent,
    ) -> Result<ResolveSnapshot, PlanError> {
        snapshot_prep::assemble_snapshot(data, intent, self.set_expander.as_ref())
    }

    /// Assembles a compact, hydrated Phase-0 [`ResolveSnapshot`] for `depclean`
    /// (`mortis prune --dump-snapshot`), loading and hydrating ONLY live repo
    /// ebuilds matching installed VDB packages (matching [`Self::depclean`]
    /// instead of scanning the entire repository tree).
    pub fn assemble_depclean_snapshot(
        &self,
        config: &PortageConfig,
        vdb: &VdbIndex,
        req: &DepcleanRequest,
    ) -> Result<ResolveSnapshot, PlanError> {
        snapshot_prep::assemble_depclean_snapshot(
            config,
            vdb,
            req,
            self.set_expander.as_ref(),
            self.hydrator.as_ref(),
        )
    }

    /// Hydrates uncached or stale overlay ebuilds for `cpns` in place on `data`
    /// using this engine's [`EbuildHydrator`], returning the number of updated
    /// packages (used by Phase-0 outer hydration loops around pure [`resolve`]).
    pub fn hydrate_cpns(&self, data: &mut SolverData, cpns: BTreeSet<Cpn>) -> usize {
        hydrate::hydrate_closure(data, self.hydrator.as_ref(), cpns).updated
    }

    /// Runs Stage A + Stage B against an already-loaded [`SolverData`] snapshot,
    /// followed by post-Phase-1 `Manifest` download-size enrichment.
    pub fn resolve_loaded(data: &SolverData, request: &ResolveRequest) -> ResolvePlan {
        let (mut plan, _) = resolve_loaded_internal(data, request, 0, &PortageSetExpander);
        if plan.is_resolved() {
            enrich_plan_download_sizes(&mut plan, &data.config, &data.repos);
        }
        plan
    }

    /// Runs demand-driven lazy overlay hydration against `data` followed by
    /// Stage A + Stage B resolution (plus Stage 2 safety-net re-solve for deep
    /// cached->uncached dependencies) and post-Phase-1 `Manifest` download-size
    /// enrichment, mutating `data.repos` in place so downstream callers
    /// (`FetchPlanner`, `Scheduler`) observe hydrated ebuilds.
    pub fn resolve_with_hydration(
        &self,
        data: &mut SolverData,
        request: &ResolveRequest,
        load_ms: u64,
    ) -> ResolvePlan {
        self.resolve_with_hydration_internal(data, request, load_ms)
            .0
    }

    /// Runs full Stage-1 + Stage-2 demand-driven overlay hydration and `_md5_`
    /// freshness validation followed by dependency resolution, then assembles a
    /// single settled [`ResolveSnapshot`] ONCE for `mortis resolve --dump-snapshot`
    /// (zero per-pass `RepoIndex` clones, preserving fallback solutions when
    /// hydration yields `updated == 0`).
    pub fn resolve_with_hydration_and_snapshot(
        &self,
        data: &mut SolverData,
        request: &ResolveRequest,
        load_ms: u64,
    ) -> Result<(ResolvePlan, ResolveSnapshot), PlanError> {
        let (plan, _, phase0) = self.resolve_with_hydration_internal(data, request, load_ms);
        let snap = match phase0 {
            Some(p0) => snapshot_prep::snapshot_from_live_resolve(data, p0)?,
            None => self.assemble_snapshot(data, &SolveIntent::Resolve(request.clone()))?,
        };
        Ok((plan, snap))
    }

    fn resolve_with_hydration_internal(
        &self,
        data: &mut SolverData,
        request: &ResolveRequest,
        load_ms: u64,
    ) -> (
        ResolvePlan,
        Option<dag::OrderedPlan>,
        Option<snapshot_prep::LiveResolvePhase0>,
    ) {
        if provider::exclude::ResolveFilters::from_request(request).is_err()
            || request.targets.is_empty()
        {
            let (mut plan, ordered) =
                resolve_loaded_internal(data, request, load_ms, self.set_expander.as_ref());
            if plan.is_resolved() {
                enrich_plan_download_sizes(&mut plan, &data.config, &data.repos);
            }
            return (plan, ordered, None);
        }

        let phase0 = match snapshot_prep::prepare_live_resolve_phase0(
            data,
            request,
            self.set_expander.as_ref(),
        ) {
            Ok(p) => p,
            Err(err) => {
                return (
                    broot_load_conflict_plan(data, load_ms, &err.to_string()),
                    None,
                    None,
                );
            }
        };

        let mut total_load_ms = load_ms;
        if !data.repos.uncached_by_cpn.is_empty() || data.repos.has_md5_entries() {
            let t_stage1 = Instant::now();
            let mut seed_cache = sets::SetExpansionCache::from_snapshot_with_errors(
                &phase0.sets.expanded_sets,
                phase0.elf_linkage.as_ref(),
                phase0.configured_categories.as_ref(),
                phase0.sets.set_errors.clone(),
            );
            let seeds = hydrate::collect_initial_seeds(data, request, &mut seed_cache);
            hydrate::hydrate_closure(data, self.hydrator.as_ref(), seeds);
            total_load_ms = total_load_ms.saturating_add(t_stage1.elapsed().as_millis() as u64);
        }

        for pass in 0..=hydrate::MAX_RESOLVE_HYDRATE_PASSES {
            let universe = universe::PortageUniverse::from_parts(
                &data.config,
                &data.repos,
                &data.vdb,
                phase0.broot_vdb.as_ref(),
                &data.binpkgs,
                phase0.user_patch_digests.as_ref(),
                phase0.elf_linkage.as_ref(),
                universe::UniverseOptions {
                    propagate_binpkg_header: request.binpkg.usepkgonly,
                    dynamic_deps: request.graph.dynamic_deps,
                },
            );
            let mut set_cache = sets::SetExpansionCache::from_snapshot_with_errors(
                &phase0.sets.expanded_sets,
                phase0.elf_linkage.as_ref(),
                phase0.configured_categories.as_ref(),
                phase0.sets.set_errors.clone(),
            );
            let (mut plan, ordered, missed) =
                resolve_on_universe(&universe, request, total_load_ms, &mut set_cache);
            let all_missed = missed.combined();
            if pass == hydrate::MAX_RESOLVE_HYDRATE_PASSES
                || all_missed.is_empty()
                || (data.repos.uncached_by_cpn.is_empty() && !data.repos.has_md5_entries())
            {
                if plan.is_resolved() {
                    enrich_plan_download_sizes(&mut plan, &data.config, &data.repos);
                }
                return (plan, ordered, Some(phase0));
            }

            let prev_warn_len = data.repos.warnings.len();
            let t_stage2 = Instant::now();
            let summary = hydrate::hydrate_closure(data, self.hydrator.as_ref(), all_missed);
            total_load_ms = total_load_ms.saturating_add(t_stage2.elapsed().as_millis() as u64);
            if summary.updated == 0 {
                plan.stats.load_ms = total_load_ms;
                if summary.added_warnings {
                    plan.warnings
                        .extend(data.repos.warnings[prev_warn_len..].iter().cloned());
                }
                if plan.is_resolved() {
                    enrich_plan_download_sizes(&mut plan, &data.config, &data.repos);
                }
                return (plan, ordered, Some(phase0));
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
        let (plan, ordered) = resolve_loaded_internal(data, request, 0, &PortageSetExpander);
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
    /// (skipping full repository `md5-cache` and binpkg indexes for `< 50 ms` speed).
    pub fn depclean(&self, req: &DepcleanRequest) -> Result<DepcleanPlan, PlanError> {
        let t0 = Instant::now();
        let (config, vdb) = self.load_config_and_vdb()?;
        let mut plan = run_live_depclean(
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
    /// `(PortageConfig, VdbIndex)` snapshot.
    pub fn depclean_loaded(
        config: &PortageConfig,
        vdb: &VdbIndex,
        req: &DepcleanRequest,
    ) -> Result<DepcleanPlan, PlanError> {
        run_live_depclean(config, vdb, req, &PortageSetExpander, &PortageHydrator)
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
        let (plan, _, _) = self.resolve_with_hydration_internal(&mut data, request, load_ms);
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
        let (plan, ordered, _) =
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

fn run_live_depclean(
    config: &PortageConfig,
    vdb: &VdbIndex,
    req: &DepcleanRequest,
    expander: &dyn SetPluginExpander,
    hydrator: &dyn EbuildHydrator,
) -> Result<DepcleanPlan, PlanError> {
    let phase0 = snapshot_prep::prepare_live_depclean_phase0(config, vdb, req, expander, hydrator);
    let universe = universe::PortageUniverse::from_config_repos_vdb(
        config,
        &phase0.vdb_repos,
        vdb,
        phase0.elf_linkage.as_ref(),
        req.dynamic_deps,
    );
    let mut set_cache = sets::SetExpansionCache::from_snapshot_with_errors(
        &phase0.sets.expanded_sets,
        phase0.elf_linkage.as_ref(),
        phase0.configured_categories.as_ref(),
        phase0.sets.set_errors,
    );
    depclean::compute_depclean_on_universe(&universe, req, &mut set_cache)
}

fn resolve_loaded_internal(
    data: &SolverData,
    request: &ResolveRequest,
    load_ms: u64,
    expander: &dyn SetPluginExpander,
) -> (ResolvePlan, Option<dag::OrderedPlan>) {
    if provider::exclude::ResolveFilters::from_request(request).is_err()
        || request.targets.is_empty()
    {
        let universe = universe::PortageUniverse::from_parts(
            &data.config,
            &data.repos,
            &data.vdb,
            None,
            &data.binpkgs,
            None,
            None,
            universe::UniverseOptions {
                propagate_binpkg_header: request.binpkg.usepkgonly,
                dynamic_deps: request.graph.dynamic_deps,
            },
        );
        let empty_sets = BTreeMap::new();
        let mut set_cache = sets::SetExpansionCache::from_snapshot(&empty_sets, None, None);
        let (plan, ordered, _) = resolve_on_universe(&universe, request, load_ms, &mut set_cache);
        return (plan, ordered);
    }

    let phase0 = match snapshot_prep::prepare_live_resolve_phase0(data, request, expander) {
        Ok(p) => p,
        Err(err) => {
            return (
                broot_load_conflict_plan(data, load_ms, &err.to_string()),
                None,
            );
        }
    };
    let universe = universe::PortageUniverse::from_parts(
        &data.config,
        &data.repos,
        &data.vdb,
        phase0.broot_vdb.as_ref(),
        &data.binpkgs,
        phase0.user_patch_digests.as_ref(),
        phase0.elf_linkage.as_ref(),
        universe::UniverseOptions {
            propagate_binpkg_header: request.binpkg.usepkgonly,
            dynamic_deps: request.graph.dynamic_deps,
        },
    );
    let mut set_cache = sets::SetExpansionCache::from_snapshot_with_errors(
        &phase0.sets.expanded_sets,
        phase0.elf_linkage.as_ref(),
        phase0.configured_categories.as_ref(),
        phase0.sets.set_errors,
    );
    let (plan, ordered, _) = resolve_on_universe(&universe, request, load_ms, &mut set_cache);
    (plan, ordered)
}

fn unsat_resolve_plan(
    warnings: Vec<String>,
    conflict: ConflictReport,
    stats: ResolveStats,
    use_expand: Vec<String>,
    use_expand_hidden: Vec<String>,
) -> ResolvePlan {
    ResolvePlan {
        schema_version: SCHEMA_VERSION,
        status: ResolveStatus::Unsat,
        actions: Vec::new(),
        nomerge_nodes: Vec::new(),
        blockers: Vec::new(),
        warnings,
        conflict: Some(conflict),
        stats,
        skipped_updates: Vec::new(),
        rebuild_causes: Vec::new(),
        use_expand,
        use_expand_hidden,
        autounmask_applied: false,
        applied_changes: Vec::new(),
    }
}

fn broot_load_conflict_plan(data: &SolverData, load_ms: u64, err: &str) -> ResolvePlan {
    let mut base_warnings = data.config.warnings.clone();
    base_warnings.extend(data.repos.warnings.iter().cloned());
    base_warnings.extend(data.vdb.warnings.iter().cloned());
    base_warnings.extend(data.binpkgs.warnings.iter().cloned());
    unsat_resolve_plan(
        base_warnings,
        ConflictReport {
            reason: mortis_plan::ConflictReason::Missing,
            summary: format!("cannot load host BROOT VDB: {err}"),
            explanation: String::new(),
            hints: vec![
                "Ensure the host BROOT /var/db/pkg is readable before cross-root resolution"
                    .to_owned(),
            ],
            config_fixes: Vec::new(),
            config_changes: Vec::new(),
            has_unfixable_conjunctive: true,
            withheld_license_conflict: false,
            license_alternatives: Vec::new(),
        },
        ResolveStats {
            load_ms,
            solve_ms: 0,
            order_ms: 0,
            vdb_pkgs: data.vdb.len(),
            repo_pkgs: data.repos.len() + data.binpkgs.len(),
        },
        split_config_tokens(&data.config, "USE_EXPAND"),
        split_config_tokens(&data.config, "USE_EXPAND_HIDDEN"),
    )
}

fn resolve_on_universe(
    universe: &universe::PortageUniverse<'_>,
    request: &ResolveRequest,
    load_ms: u64,
    set_cache: &mut sets::SetExpansionCache<'_>,
) -> (
    ResolvePlan,
    Option<dag::OrderedPlan>,
    provider::MissedHydration,
) {
    let mut base_warnings = universe.config.warnings.clone();
    base_warnings.extend(universe.repos.warnings.iter().cloned());
    base_warnings.extend(universe.vdb.warnings.iter().cloned());
    base_warnings.extend(universe.binpkgs.warnings.iter().cloned());

    let mut stats = ResolveStats {
        load_ms,
        solve_ms: 0,
        order_ms: 0,
        vdb_pkgs: universe.vdb.len(),
        repo_pkgs: universe.repos.len() + universe.binpkgs.len(),
    };

    let use_expand = split_config_tokens(&universe.config, "USE_EXPAND");
    let use_expand_hidden = split_config_tokens(&universe.config, "USE_EXPAND_HIDDEN");

    let (filters, filter_warnings) = match provider::exclude::ResolveFilters::from_request(request)
    {
        Ok(ok) => ok,
        Err(err) => {
            return (
                unsat_resolve_plan(
                    base_warnings,
                    err.into_conflict_report(),
                    stats,
                    use_expand,
                    use_expand_hidden,
                ),
                None,
                provider::MissedHydration::default(),
            );
        }
    };
    let filters = filters.with_repo_config(&universe.config, &mut base_warnings);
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
            provider::MissedHydration::default(),
        );
    }

    let env = match provider::SolveEnv::build(universe, request, filters, set_cache) {
        Ok(env) => env,
        Err(err) => {
            return (
                unsat_resolve_plan(
                    base_warnings,
                    err.into_conflict_report(),
                    stats,
                    use_expand,
                    use_expand_hidden,
                ),
                None,
                provider::MissedHydration::default(),
            );
        }
    };
    let (result, missed) = provider::solve_and_order(&env);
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
                unsat_resolve_plan(
                    base_warnings,
                    conflict,
                    stats,
                    use_expand,
                    use_expand_hidden,
                ),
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
