//! PMS package version (`1.2.3b_alpha4_p5-r6`) with PMS §3.3 ordering.

use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

use crate::ParseError;

/// A parsed package version; `Ord` follows the PMS comparison algorithm.
#[derive(Debug, Clone)]
pub struct Version {
    text: String,
}

impl Version {
    /// The original version string.
    pub fn as_str(&self) -> &str {
        &self.text
    }
}

impl FromStr for Version {
    type Err = ParseError;

    fn from_str(_s: &str) -> Result<Self, Self::Err> {
        todo!("store: PMS §3.2 version parsing")
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl Ord for Version {
    fn cmp(&self, _other: &Self) -> Ordering {
        todo!("store: PMS §3.3 version comparison")
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Version {}
