//! Mirror / DISTDIR `layout.conf` (`flat`, `filename-hash ALGO CUTOFFS`).

use crate::StoreError;

/// One `[structure]` entry of a `layout.conf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Layout {
    /// Files directly under `distfiles/`.
    Flat,
    /// `filename-hash <algo> <cutoffs>`, e.g. `BLAKE2B 8`.
    FilenameHash {
        /// Portage hash name.
        algo: String,
        /// Bit cutoffs per directory level (multiples of 4).
        cutoffs: Vec<u32>,
    },
}

impl Layout {
    /// Relative path of `filename` under this layout.
    pub fn path_for(&self, _filename: &str) -> String {
        todo!("store: mirror Portage FilenameHashLayout.get_path")
    }
}

/// Parses `layout.conf`, returning supported layouts in preference order
/// (unsupported entries skipped; empty input means `[Flat]`).
pub fn parse_layout_conf(_text: &str) -> Result<Vec<Layout>, StoreError> {
    todo!("store")
}
