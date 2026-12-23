//! Coeffect wiring for `mortis fetch` and `mortis resolve`: fibers that
//! materialize capabilities (`Arc<dyn EventSink>`, `Arc<dyn SignatureVerifier>`,
//! `Arc<dyn Resolver>`) through `mortis_kernel::weave` in deterministic order.
//! Optional fetch fibers that cannot provide simply skip (clean degradation).

use std::error::Error;
use std::sync::Arc;

use mortis_fetch::EventSink;
use mortis_kernel::{CapId, Capabilities, Fiber, weave};
use mortis_plan::{FetchManifest, Resolver, SignaturePolicy};
use mortis_solver::{Engine as SolverEngine, SolverConfig};
use mortis_store::keyring::load_keyblocks;
use mortis_store::signature::{PgpVerifier, SignatureVerifier};

use crate::args::Output;
use crate::output;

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
    let Some(home) = manifest.settings.gpg_dir.as_deref() else {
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
}
