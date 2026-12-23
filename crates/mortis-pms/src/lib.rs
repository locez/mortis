//! mortis-pms (L0): minimal PMS atoms — package versions and CPVs.
//!
//! Owner: `store` worker. Signatures are the handoff contract; bodies are
//! stubs to be implemented per PMS §3.2 (version syntax) and §3.3 (ordering).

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
