//! mortis-solver (L2): pure-Rust `resolvo` SAT dependency solver, 5-class DAG
//! merge-order scheduler, and native [`PlanSource`] bridge to `mortis-fetch`.
//!
//! Owner: `solver` worker. Signatures are the Phase 2 handoff contract;
//! bodies are stubs until implemented.

use std::path::PathBuf;

use mortis_plan::{FetchManifest, PlanError, PlanSource, ResolvePlan, ResolveRequest, Resolver};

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
}

impl Resolver for Engine {
    fn resolve(&self, _request: &ResolveRequest) -> Result<ResolvePlan, PlanError> {
        let _ = &self.config;
        todo!("solver: load store state, run resolvo Stage A + DAG Stage B")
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
        let _ = (&self.config, &self.request);
        todo!("solver: resolve + evaluate SRC_URI/Manifest/Packages into FetchManifest")
    }
}
