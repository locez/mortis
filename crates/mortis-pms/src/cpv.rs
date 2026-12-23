//! `category/package-version` (CPV).

use std::fmt;
use std::str::FromStr;

use crate::{ParseError, Version};

/// A category/package/version triple, e.g. `dev-libs/openssl-3.4.0-r1`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Cpv {
    /// Category, e.g. `dev-libs`.
    pub category: String,
    /// Package name, e.g. `openssl`.
    pub package: String,
    /// Version, e.g. `3.4.0-r1`.
    pub version: Version,
}

impl FromStr for Cpv {
    type Err = ParseError;

    fn from_str(_s: &str) -> Result<Self, Self::Err> {
        todo!("store: split category / package name / version per PMS §3.1")
    }
}

impl fmt::Display for Cpv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}-{}", self.category, self.package, self.version)
    }
}
