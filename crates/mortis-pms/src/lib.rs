//! `mortis-pms`: Gentoo Package Manager Specification (PMS EAPI 0–9)
//! grammar, AST types, version ordering, and matching helpers.
//!
//! Pure Rust, zero I/O, zero async, zero external dependencies.

mod atom;
mod cpn;
mod cpv;
mod expr;
mod meta;
mod pattern;
mod slot;
pub mod validate;
mod version;

pub use atom::{Blocker, DepAtom, UseDep, UseDepKind, VerOp};
pub use cpn::Cpn;
pub use cpv::{Cpv, valid_use_flag};
pub use expr::{
    DepExpr, RequiredUseExpr, SrcUriEntry, SrcUriRestrict, parse_dep_expr, parse_license,
    parse_required_use, parse_restrict_or_properties, parse_src_uri,
};
pub use meta::{
    AcceptKeyword, IuseEntry, Keyword, parse_accept_keywords, parse_ebuild_keywords, parse_iuse,
    parse_keywords,
};
pub use pattern::{PackagePattern, PatternOptions, glob_match};
pub use slot::{Slot, SlotDep};
pub use version::Version;

use std::fmt;

/// Parse failure for PMS atoms, expressions, and metadata tokens.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseError {
    /// The rejected input.
    pub input: String,
    /// Why it was rejected.
    pub reason: &'static str,
}

impl ParseError {
    pub(crate) fn new(input: impl Into<String>, reason: &'static str) -> Self {
        Self {
            input: input.into(),
            reason,
        }
    }
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid {:?}: {}", self.input, self.reason)
    }
}

impl std::error::Error for ParseError {}
