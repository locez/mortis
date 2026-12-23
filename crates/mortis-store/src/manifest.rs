//! Ebuild repository `Manifest` (`DIST` entries).

use mortis_plan::Digests;

use crate::StoreError;

/// One `DIST <file> <size> <HASH> <hex>...` line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistEntry {
    /// Distfile name.
    pub filename: String,
    /// Size in bytes.
    pub size: u64,
    /// Digests keyed by Portage hash name.
    pub digests: Digests,
}

/// Parses the `DIST` entries of a Manifest (other entry types ignored).
pub fn parse_manifest(_text: &str) -> Result<Vec<DistEntry>, StoreError> {
    todo!("store")
}
