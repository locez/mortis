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

/// Highest PMS EAPI currently supported across `mortis`.
pub const MAX_SUPPORTED_EAPI: u8 = 9;

/// Parses a canonical PMS EAPI identifier (`"0"`..=`"9"`, trimming surrounding
/// ASCII whitespace) into its numeric EAPI value.
///
/// Returns `None` for unsupported versions (e.g., `"10"`), non-canonical
/// encodings with leading zeros (`"00"`, `"08"`), suffixed drafts
/// (`"8-hdepend"`), empty strings, or non-ASCII whitespace padding.
pub fn parse_supported_eapi(eapi: &str) -> Option<u8> {
    let trimmed = eapi.trim_ascii();
    let bytes = trimmed.as_bytes();
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    if bytes.len() > 1 && bytes[0] == b'0' {
        return None;
    }
    let ver = trimmed.parse::<u8>().ok()?;
    (ver <= MAX_SUPPORTED_EAPI).then_some(ver)
}

/// Returns `true` when `eapi` is a supported canonical PMS EAPI
/// (`0`..=[`MAX_SUPPORTED_EAPI`]).
pub fn is_supported_eapi(eapi: &str) -> bool {
    parse_supported_eapi(eapi).is_some()
}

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_eapi_accepts_canonical_range_and_ascii_whitespace() {
        assert_eq!(MAX_SUPPORTED_EAPI, 9);
        for n in 0..=MAX_SUPPORTED_EAPI {
            let s = n.to_string();
            assert_eq!(parse_supported_eapi(&s), Some(n), "{s:?}");
            assert!(is_supported_eapi(&s), "{s:?}");
        }
        assert_eq!(parse_supported_eapi(" 0 "), Some(0));
        assert_eq!(parse_supported_eapi("\t8\r\n"), Some(8));
        assert_eq!(parse_supported_eapi(" 9\n"), Some(9));
        assert!(is_supported_eapi(" 8\n"));
    }

    #[test]
    fn supported_eapi_rejects_unsupported_and_non_canonical_inputs() {
        for bad in [
            "",
            "   ",
            "10",
            "99",
            "256",
            "8-hdepend",
            "8-r1",
            "-1",
            "+8",
            "00",
            "01",
            "08",
            "09",
            "0000000008",
            "\u{00a0}8",
            "\u{2003}8\u{2003}",
            "foo",
        ] {
            assert_eq!(parse_supported_eapi(bad), None, "{bad:?}");
            assert!(!is_supported_eapi(bad), "{bad:?}");
        }
    }
}
