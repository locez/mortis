//! mortis-pms (L0): minimal PMS atoms — package versions (PMS §3.2 syntax,
//! §3.3 ordering) and CPVs, verified against Portage `vercmp`/`catpkgsplit`.

mod cpv;
mod version;

pub use cpv::Cpv;
pub use version::Version;

use std::fmt;

/// Parse failure for PMS atoms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// The rejected input.
    pub input: String,
    /// Why it was rejected.
    pub reason: &'static str,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid {:?}: {}", self.input, self.reason)
    }
}

impl std::error::Error for ParseError {}
