//! End-to-end Portage-compatible merge & unmerge transactions (`merge_staged`,
//! `merge_binpkg`, `unmerge`) matching `vartree.py:treewalk()` ordering.
//!
//! Owner: `exec` worker.

use std::path::PathBuf;

use crate::fs_ops::UnmergeReport;
use crate::{MergeEngine, MergeError, MergeResult};

/// Input for merging a staged source ebuild (`ebuild ... clean..install`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedMergeInput {
    /// Package `category/package-version`.
    pub cpv: String,
    /// Target `SLOT`.
    pub slot: String,
    /// Absolute `.ebuild` path, when available.
    pub ebuild_path: Option<PathBuf>,
    /// `PORTAGE_BUILDDIR`.
    pub build_dir: PathBuf,
    /// Staged image directory (`${D}`).
    pub image_dir: PathBuf,
    /// Staged VDB metadata directory (`build-info/`).
    pub build_info_dir: PathBuf,
    /// Declared `DEFINED_PHASES` (for skipping unused lifecycle hooks).
    pub defined_phases: Vec<String>,
}

/// Input for unpacking and merging a verified binary package archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinpkgMergeInput {
    /// Package `category/package-version`.
    pub cpv: String,
    /// Target `SLOT`.
    pub slot: String,
    /// Path to verified `.gpkg.tar` or `.tbz2` archive.
    pub pkg_path: PathBuf,
    /// Binary package `BUILD_ID`, if known.
    pub build_id: Option<u64>,
    /// Originating repository or binhost name.
    pub repo: Option<String>,
    /// Declared `DEFINED_PHASES`, if known up front (else read from archive metadata).
    pub defined_phases: Vec<String>,
}

/// Runs the full Portage-compatible transaction for a staged source build.
pub fn merge_staged(
    _engine: &MergeEngine<'_>,
    _input: &StagedMergeInput,
) -> Result<MergeResult, MergeError> {
    todo!("exec: vartree.py treewalk transaction for staged build")
}

/// Unpacks a verified binary package and runs the full merge transaction.
pub fn merge_binpkg(
    _engine: &MergeEngine<'_>,
    _input: &BinpkgMergeInput,
) -> Result<MergeResult, MergeError> {
    todo!("exec: archive::extract_binpkg + pkg_setup + merge transaction")
}

/// Unmerges an installed package (`pkg_prerm` -> file removal -> `pkg_postrm` -> VDB delete).
pub fn unmerge(
    _engine: &MergeEngine<'_>,
    _cpv: &str,
    _reason: &str,
) -> Result<UnmergeReport, MergeError> {
    todo!("exec: full Portage unmerge transaction")
}
