//! Coeffect wiring for `mortis fetch` and `mortis resolve`: fibers that
//! materialize capabilities (`Arc<dyn EventSink>`, `Arc<dyn SignatureVerifier>`,
//! `Arc<dyn Resolver>`) through `mortis_kernel::weave` in deterministic order.
//! Optional fetch fibers that cannot provide simply skip (clean degradation).

use std::error::Error;
use std::sync::Arc;

use mortis_exec::{
    BuildRunner, EmergeLog, ExecEventSink, MergeProvider, PortageBuildRunner, PortageMergeConfig,
    PortageMergeProvider, PortageRunnerConfig, WorldTargets,
};
use mortis_fetch::EventSink;
use mortis_kernel::{CapId, Capabilities, Fiber, weave};
use mortis_plan::{FetchManifest, Resolver, SignaturePolicy};
use mortis_solver::{Engine as SolverEngine, SolverConfig};
use mortis_store::config::PortageConfig;
use mortis_store::keyring::load_keyblocks;
use mortis_store::signature::{PgpVerifier, SignatureVerifier};

use crate::args::Output;
use crate::{output, weave_out};

/// Fiber error type.
pub(crate) type WireError = Box<dyn Error + Send + Sync>;

/// Builds the fetch engine's capability context from the plan and output mode.
pub(crate) fn capabilities(
    manifest: FetchManifest,
    output: Output,
) -> Result<Capabilities, WireError> {
    let mut caps = Capabilities::default();
    caps.provide(manifest)?;
    caps.provide(output)?;
    weave::<WireError>(&mut caps, &[&Progress, &Keyring])?;
    Ok(caps)
}

/// Builds the resolver's capability context from `SolverConfig`.
pub(crate) fn resolve_capabilities(config: SolverConfig) -> Result<Capabilities, WireError> {
    let mut caps = Capabilities::default();
    caps.provide(config)?;
    weave::<WireError>(&mut caps, &[&NativeResolver])?;
    Ok(caps)
}

/// Builds the execution scheduler's capability context (`BuildRunner`,
/// `MergeProvider`, `WorldTargets`, `EmergeLog`, plus optional `ExecEventSink`,
/// `LiveDashboard`, and `SignatureVerifier`) via `mortis_kernel::weave`.
pub(crate) fn weave_capabilities(
    config: &PortageConfig,
    output: Output,
    total_actions: usize,
    max_jobs: usize,
    needs_verifier: bool,
    world_targets: Vec<String>,
) -> Result<Capabilities, WireError> {
    let mut caps = Capabilities::default();
    caps.provide(output)?;
    caps.provide(PortageRunnerConfig::from_config(config))?;
    caps.provide(PortageMergeConfig::from_config(config))?;
    caps.provide(WorldTargets(world_targets))?;
    caps.provide(Arc::new(EmergeLog::from_config(config)))?;
    caps.provide(WeaveSpec {
        total_actions,
        max_jobs,
        gpg_dir: config.gpg_dir.clone(),
        needs_verifier,
    })?;
    weave::<WireError>(
        &mut caps,
        &[
            &WeaveProgress,
            &WeaveKeyring,
            &WeaveBuildRunner,
            &WeaveMergeProvider,
        ],
    )?;
    Ok(caps)
}

/// `PortageRunnerConfig` → `Arc<dyn BuildRunner>` (Phase 3A `ebuild` runner).
struct WeaveBuildRunner;

impl Fiber for WeaveBuildRunner {
    type Error = WireError;

    fn name(&self) -> &str {
        "weave-build-runner"
    }

    fn provides(&self) -> Vec<CapId> {
        vec![CapId::of::<Arc<dyn BuildRunner>>()]
    }

    fn requires(&self) -> Vec<CapId> {
        vec![CapId::of::<PortageRunnerConfig>()]
    }

    fn run(&self, caps: &mut Capabilities) -> Result<(), WireError> {
        let cfg = caps.inject::<PortageRunnerConfig>(self.name())?.clone();
        let runner: Arc<dyn BuildRunner> = Arc::new(PortageBuildRunner::new(cfg));
        caps.provide(runner)?;
        Ok(())
    }
}

/// `PortageMergeConfig` → `Arc<dyn MergeProvider>` (serialized Portage `dblink`).
struct WeaveMergeProvider;

impl Fiber for WeaveMergeProvider {
    type Error = WireError;

    fn name(&self) -> &str {
        "weave-merge-provider"
    }

    fn provides(&self) -> Vec<CapId> {
        vec![CapId::of::<Arc<dyn MergeProvider>>()]
    }

    fn requires(&self) -> Vec<CapId> {
        vec![CapId::of::<PortageMergeConfig>()]
    }

    fn run(&self, caps: &mut Capabilities) -> Result<(), WireError> {
        let cfg = caps.inject::<PortageMergeConfig>(self.name())?.clone();
        let merger: Arc<dyn MergeProvider> = Arc::new(PortageMergeProvider::new(cfg));
        caps.provide(merger)?;
        Ok(())
    }
}

struct WeaveSpec {
    total_actions: usize,
    max_jobs: usize,
    gpg_dir: Option<std::path::PathBuf>,
    needs_verifier: bool,
}

/// `Output` + action count + job limit → `Arc<dyn ExecEventSink>` + optional
/// `LiveDashboard` (none for `--json`).
struct WeaveProgress;

impl Fiber for WeaveProgress {
    type Error = WireError;

    fn name(&self) -> &str {
        "weave-progress"
    }

    fn provides(&self) -> Vec<CapId> {
        vec![
            CapId::of::<Arc<dyn ExecEventSink>>(),
            CapId::of::<weave_out::LiveDashboard>(),
        ]
    }

    fn requires(&self) -> Vec<CapId> {
        vec![CapId::of::<Output>(), CapId::of::<WeaveSpec>()]
    }

    fn run(&self, caps: &mut Capabilities) -> Result<(), WireError> {
        let output = *caps.inject::<Output>(self.name())?;
        let spec = caps.inject::<WeaveSpec>(self.name())?;
        let (sink, dash) = weave_out::sink_and_dashboard(output, spec.total_actions, spec.max_jobs);
        if let Some(sink) = sink {
            caps.provide(sink)?;
        }
        if let Some(dash) = dash {
            caps.provide(dash)?;
        }
        Ok(())
    }
}

/// Optional `gpg_dir` → `Arc<dyn SignatureVerifier>` for binpkg verification.
struct WeaveKeyring;

impl Fiber for WeaveKeyring {
    type Error = WireError;

    fn name(&self) -> &str {
        "weave-keyring"
    }

    fn provides(&self) -> Vec<CapId> {
        vec![CapId::of::<Arc<dyn SignatureVerifier>>()]
    }

    fn requires(&self) -> Vec<CapId> {
        vec![CapId::of::<WeaveSpec>()]
    }

    fn run(&self, caps: &mut Capabilities) -> Result<(), WireError> {
        let spec = caps.inject::<WeaveSpec>(self.name())?;
        if !spec.needs_verifier {
            return Ok(());
        }
        if let Some(v) = load_verifier(spec.gpg_dir.as_deref()) {
            caps.provide(v)?;
        }
        Ok(())
    }
}

/// `SolverConfig` → `Arc<dyn Resolver>` (pure-Rust `mortis-solver` provider).
struct NativeResolver;

impl Fiber for NativeResolver {
    type Error = WireError;

    fn name(&self) -> &str {
        "native-resolver"
    }

    fn provides(&self) -> Vec<CapId> {
        vec![CapId::of::<Arc<dyn Resolver>>()]
    }

    fn requires(&self) -> Vec<CapId> {
        vec![CapId::of::<SolverConfig>()]
    }

    fn run(&self, caps: &mut Capabilities) -> Result<(), WireError> {
        let config = caps.inject::<SolverConfig>(self.name())?.clone();
        let resolver: Arc<dyn Resolver> = Arc::new(SolverEngine::new(config));
        caps.provide(resolver)?;
        Ok(())
    }
}

/// `Output` → event sink (none for `--json`).
struct Progress;

impl Fiber for Progress {
    type Error = WireError;

    fn name(&self) -> &str {
        "progress"
    }

    fn provides(&self) -> Vec<CapId> {
        vec![CapId::of::<Arc<dyn EventSink>>()]
    }

    fn requires(&self) -> Vec<CapId> {
        vec![CapId::of::<Output>()]
    }

    fn run(&self, caps: &mut Capabilities) -> Result<(), WireError> {
        if let Some(sink) = output::sink(*caps.inject::<Output>(self.name())?) {
            caps.provide(sink)?;
        }
        Ok(())
    }
}

/// Plan settings → signature verifier, only when some binpkg needs one
/// and `gpg_dir` yields keys.
struct Keyring;

impl Fiber for Keyring {
    type Error = WireError;

    fn name(&self) -> &str {
        "keyring"
    }

    fn provides(&self) -> Vec<CapId> {
        vec![CapId::of::<Arc<dyn SignatureVerifier>>()]
    }

    fn requires(&self) -> Vec<CapId> {
        vec![CapId::of::<FetchManifest>()]
    }

    fn run(&self, caps: &mut Capabilities) -> Result<(), WireError> {
        if let Some(verifier) = verifier(caps.inject::<FetchManifest>(self.name())?) {
            caps.provide(verifier)?;
        }
        Ok(())
    }
}

fn verifier(manifest: &FetchManifest) -> Option<Arc<dyn SignatureVerifier>> {
    if manifest
        .binpkgs
        .iter()
        .all(|b| b.signature == SignaturePolicy::Ignore)
    {
        return None;
    }
    load_verifier(manifest.settings.gpg_dir.as_deref())
}

fn load_verifier(gpg_dir: Option<&std::path::Path>) -> Option<Arc<dyn SignatureVerifier>> {
    let Some(home) = gpg_dir else {
        eprintln!("mortis: warning: no gpg_dir; signed binpkgs cannot be verified");
        return None;
    };
    match load_keyblocks(home).and_then(PgpVerifier::from_keyblocks) {
        Ok(verifier) => Some(Arc::new(verifier)),
        Err(err) => {
            eprintln!(
                "mortis: warning: binpkg signing keys unavailable in {}: {err}",
                home.display()
            );
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn manifest(policy: SignaturePolicy, gpg_dir: Option<&str>) -> FetchManifest {
        let text = include_str!("../tests/fixtures/plans/complete.json");
        let mut m = FetchManifest::from_json(text).unwrap();
        m.binpkgs[0].signature = policy;
        m.settings.gpg_dir = gpg_dir.map(Into::into);
        m
    }

    #[test]
    fn json_output_and_unsigned_plans_degrade_to_no_capabilities() {
        let caps =
            capabilities(manifest(SignaturePolicy::Ignore, Some("/x")), Output::Json).unwrap();
        assert!(caps.optional::<Arc<dyn EventSink>>().is_none());
        assert!(caps.optional::<Arc<dyn SignatureVerifier>>().is_none());
        assert!(caps.optional::<FetchManifest>().is_some());
    }

    #[test]
    fn missing_keyring_degrades_and_progress_is_provided() {
        let m = manifest(SignaturePolicy::Required, Some("/nonexistent/mortis-gnupg"));
        let caps = capabilities(m, Output::Ndjson).unwrap();
        assert!(caps.optional::<Arc<dyn EventSink>>().is_some());
        assert!(caps.optional::<Arc<dyn SignatureVerifier>>().is_none());
        let caps = capabilities(manifest(SignaturePolicy::IfPresent, None), Output::Human).unwrap();
        assert!(caps.optional::<Arc<dyn SignatureVerifier>>().is_none());
    }

    #[test]
    fn resolve_capabilities_provides_native_resolver() {
        let caps = resolve_capabilities(SolverConfig::default()).unwrap();
        assert!(caps.optional::<Arc<dyn Resolver>>().is_some());
        assert!(caps.optional::<SolverConfig>().is_some());
    }

    #[test]
    fn weave_capabilities_wires_runner_merger_targets_and_sink() {
        let cfg = PortageConfig::default();
        let caps = weave_capabilities(
            &cfg,
            Output::Ndjson,
            3,
            4,
            false,
            vec!["app-misc/hello".into()],
        )
        .unwrap();
        assert!(caps.optional::<Arc<dyn BuildRunner>>().is_some());
        assert!(caps.optional::<Arc<dyn MergeProvider>>().is_some());
        assert!(caps.optional::<Arc<EmergeLog>>().is_some());
        assert!(caps.optional::<Arc<dyn ExecEventSink>>().is_some());
        assert!(caps.optional::<weave_out::LiveDashboard>().is_none());
        assert!(caps.optional::<Arc<dyn SignatureVerifier>>().is_none());
        assert_eq!(
            caps.optional::<WorldTargets>().unwrap().0,
            ["app-misc/hello"]
        );

        let silent = weave_capabilities(&cfg, Output::Json, 1, 2, false, Vec::new()).unwrap();
        assert!(silent.optional::<Arc<dyn ExecEventSink>>().is_none());
        assert!(silent.optional::<weave_out::LiveDashboard>().is_none());
    }
}
