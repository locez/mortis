//! Public package-view and evaluation-result types for [`super::UseEvaluator`].

use std::collections::BTreeSet;

use mortis_pms::{Cpv, IuseEntry, Keyword, Slot};

/// Borrowed package view accepted by [`super::UseEvaluator`].
#[derive(Debug, Clone, Copy)]
pub struct PkgMeta<'a> {
    /// Package CPV.
    pub cpv: &'a Cpv,
    /// Package `SLOT[/SUBSLOT]`.
    pub slot: &'a Slot,
    /// Repository name, if known.
    pub repo: Option<&'a str>,
    /// EAPI string.
    pub eapi: &'a str,
    /// Parsed `KEYWORDS`.
    pub keywords: &'a [Keyword],
    /// Parsed explicit `IUSE` entries.
    pub iuse: &'a [IuseEntry],
    /// Raw `RESTRICT` string.
    pub restrict: &'a str,
    /// Raw `PROPERTIES` string.
    pub properties: &'a str,
    /// Raw `LICENSE` string.
    pub license: &'a str,
    /// Multi-instance binary package `BUILD_ID`, if known.
    pub build_id: Option<u64>,
}

/// Deterministic effective USE state for one package candidate.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EffectiveUse {
    /// Final enabled USE flags (filtered to `iuse_effective`).
    pub enabled: BTreeSet<String>,
    /// Explicit `IUSE` flag names (stripped of leading `+`/`-`).
    pub iuse: BTreeSet<String>,
    /// Normalized `IUSE_EFFECTIVE` (explicit ∪ profile implicit).
    pub iuse_effective: BTreeSet<String>,
    /// Effective forced USE flags (filtered to `iuse_effective`).
    pub forced: BTreeSet<String>,
    /// Effective masked USE flags (filtered to `iuse_effective`).
    pub masked: BTreeSet<String>,
}

/// Package is masked by `package.mask`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaskInfo {
    /// Matching mask atom text.
    pub atom: String,
}

/// Package lacks an accepted keyword in `ACCEPT_KEYWORDS` / `package.accept_keywords`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeywordMismatch {
    /// Package's `KEYWORDS` tokens (or `["**"]` when `KEYWORDS` is empty).
    pub missing_keywords: Vec<String>,
}

/// Package `LICENSE` is not satisfied by `ACCEPT_LICENSE` / `package.license`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LicenseMismatch {
    /// Unaccepted license names.
    pub missing_licenses: Vec<String>,
}

/// Package `PROPERTIES` is not satisfied by `ACCEPT_PROPERTIES` / `package.properties`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PropertiesMismatch {
    /// Unaccepted `PROPERTIES` tokens.
    pub missing_properties: Vec<String>,
}

/// Package `RESTRICT` is not satisfied by `ACCEPT_RESTRICT` / `package.accept_restrict`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestrictMismatch {
    /// Unaccepted `RESTRICT` tokens.
    pub missing_restrict: Vec<String>,
}

/// Package `REQUIRED_USE` failed under its effective USE flags.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredUseFailure {
    /// Raw `REQUIRED_USE` expression that failed.
    pub expr: String,
}
