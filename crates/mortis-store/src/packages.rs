//! Binhost `Packages` index (header block + per-package blocks).

use std::collections::BTreeMap;

use crate::StoreError;

/// Parsed `Packages` index; keys kept verbatim (`CPV`, `BUILD_ID`, `PATH`,
/// `SIZE`, `MD5`, `SHA1`, ...).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PackagesIndex {
    /// Header block.
    pub header: BTreeMap<String, String>,
    /// Package blocks in file order.
    pub packages: Vec<BTreeMap<String, String>>,
}

/// Parses a `Packages` index, applying header defaults like Portage.
pub fn parse_packages(_text: &str) -> Result<PackagesIndex, StoreError> {
    todo!("store")
}
