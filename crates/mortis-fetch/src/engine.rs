//! Concurrent scheduler: bounded parallelism, per-host limits, retries with
//! candidate fallback, resume, streaming verification, atomic rename into
//! DISTDIR/PKGDIR under Portage-compatible locks.

use std::sync::Arc;

use mortis_plan::{FetchManifest, FetchReport};
use mortis_store::signature::SignatureVerifier;

use crate::transport::Transport;

/// Engine tuning.
#[derive(Debug, Clone)]
pub struct EngineOptions {
    /// Maximum concurrent downloads.
    pub jobs: usize,
    /// Maximum concurrent downloads per host.
    pub per_host: usize,
    /// Attempts per candidate URL.
    pub retries: u32,
    /// Plan and report without downloading.
    pub dry_run: bool,
}

/// Fetch engine generic over the transport seam.
#[derive(Debug)]
pub struct Engine<T> {
    transport: Arc<T>,
    options: EngineOptions,
}

impl<T: Transport + 'static> Engine<T> {
    /// Creates an engine.
    pub fn new(transport: T, options: EngineOptions) -> Self {
        Self {
            transport: Arc::new(transport),
            options,
        }
    }

    /// Runs the manifest; `verifier` is the optional signature capability
    /// (absent: `Required` binpkgs fail, `IfPresent` degrade to unchecked).
    pub async fn run(
        &self,
        _manifest: &FetchManifest,
        _verifier: Option<Arc<dyn SignatureVerifier>>,
    ) -> FetchReport {
        let _ = (&self.transport, &self.options);
        todo!("fetch")
    }
}
