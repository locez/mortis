//! Portage probe: a [`PlanSource`] that runs an embedded Python script
//! against the installed Portage API to resolve atoms into a `FetchManifest`
//! (merge list, USE-evaluated SRC_URI fetch maps, Manifest digests, binhost
//! remote metadata), honoring `--config-root`.

use std::path::PathBuf;

use mortis_plan::{FetchManifest, PlanError, PlanSource};

/// Probe configuration.
#[derive(Debug, Clone)]
pub(crate) struct PortageProbe {
    /// `PORTAGE_CONFIGROOT` override.
    pub(crate) config_root: Option<PathBuf>,
    /// Atoms / sets to resolve.
    pub(crate) atoms: Vec<String>,
}

impl PlanSource for PortageProbe {
    fn load(&self) -> Result<FetchManifest, PlanError> {
        todo!("cli: python3 -c include_str!(\"probe.py\") with portage API")
    }
}
