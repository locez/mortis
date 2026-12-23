//! Filesystem merge & unmerge primitives: streaming MD5, two-pass symlink
//! deferral, intra-package hardlinks, `chown` -> `chmod` -> `lsetxattr` ->
//! `rename` -> `utimensat`, and safe unmerge with bottom-up empty dir cleanup.
//!
//! Owner: `exec` worker.

use std::path::{Path, PathBuf};

use crate::protect::{ConfMem, ConfigProtect};
use crate::vdb_write::ContentsEntry;
use crate::{MergeConfig, MergeError};

/// One merged item together with any allocated `._cfgNNNN_` path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MovedEntry {
    /// `CONTENTS` record written for this merged item.
    pub entry: ContentsEntry,
    /// Allocated protected destination path, if `CONFIG_PROTECT` redirected it.
    pub protected_path: Option<PathBuf>,
}

/// Result of merging an install image tree into `ROOT`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstallReport {
    /// Complete ordered `CONTENTS` entries recorded for the merged package.
    pub contents: Vec<ContentsEntry>,
    /// Per-item move details.
    pub moved: Vec<MovedEntry>,
    /// All `._cfgNNNN_` paths created during this install.
    pub protected_files: Vec<PathBuf>,
    /// Total regular-file bytes installed (`SIZE`).
    pub total_size: u64,
}

/// Result of unmerging a package's files from `ROOT`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnmergeReport {
    /// Number of regular files, symlinks, and FIFOs removed.
    pub removed_files: usize,
    /// Number of empty directories removed bottom-up.
    pub removed_dirs: usize,
    /// Files retained (modified protected configs or preserved shared libs).
    pub preserved_files: Vec<PathBuf>,
}

/// Computes the lowercase 32-character hex MD5 digest of `path`.
pub fn compute_md5(_path: &Path) -> Result<String, MergeError> {
    todo!("exec: streaming md-5 digest")
}

/// Merges `image_dir` into `config.root` following Portage `mergeme()` +
/// `movefile()` semantics.
pub fn install_image_tree(
    _config: &MergeConfig,
    _image_dir: &Path,
    _protect: &ConfigProtect,
    _confmem: &mut ConfMem,
    _old_contents: Option<&[ContentsEntry]>,
    _downgrade: bool,
) -> Result<InstallReport, MergeError> {
    todo!("exec: two-pass mergeme + movefile + hardlinks + xattr + utimensat")
}

/// Unmerges entries from `old_contents` that are not superseded by
/// `keep_contents`, respecting `preserve_paths` and modified `CONFIG_PROTECT`
/// files, then prunes empty directories bottom-up.
pub fn unmerge_contents_diff(
    _config: &MergeConfig,
    _old_contents: &[ContentsEntry],
    _keep_contents: &[ContentsEntry],
    _preserve_paths: &[PathBuf],
    _protect: &ConfigProtect,
) -> Result<UnmergeReport, MergeError> {
    todo!("exec: safe Portage unmerge + merged-usr matching + bottom-up rmdir")
}
