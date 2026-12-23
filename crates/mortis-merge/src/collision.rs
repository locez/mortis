//! Portage `collision-protect` / `protect-owned` / `COLLISION_IGNORE` checker
//! with merged-usr parent-inode reconciliation and preserved-lib handoff.
//!
//! Owner: `solver` worker.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::elf::PreservedLibRegistry;
use crate::{MergeConfig, MergeError};

/// Active file collision policy derived from `FEATURES`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CollisionPolicy {
    /// Do not block on existing files.
    None,
    /// Block only on files owned by another installed package (`FEATURES=protect-owned`).
    ProtectOwned,
    /// Block on any existing file not owned by a replaced instance (`FEATURES=collision-protect`).
    CollisionProtect,
}

/// One detected file collision or preserved-library ownership handoff.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollisionItem {
    /// Colliding live filesystem path.
    pub path: PathBuf,
    /// Installed package currently owning `path`, if any.
    pub owner_cpv: Option<String>,
    /// Preserved-library owner CPV when `path` is a tracked preserved library.
    pub preserved_lib_owner: Option<String>,
}

/// Result of checking an install image against `ROOT` and installed VDB.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CollisionReport {
    /// Blocking collisions that must abort the merge.
    pub collisions: Vec<CollisionItem>,
    /// Preserved libraries being re-adopted by the incoming package.
    pub preserved_lib_handoffs: Vec<CollisionItem>,
}

/// Merged-usr canonical file key: `(stat(parent_dir).st_dev, st_ino, basename)`.
/// Reconciles `/lib64/foo` and `/usr/lib64/foo` when `/lib64 -> usr/lib64`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ParentFileKey {
    /// Device ID of the resolved parent directory.
    pub dev: u64,
    /// Inode number of the resolved parent directory.
    pub ino: u64,
    /// File basename.
    pub basename: OsString,
}

/// Computes the merged-usr [`ParentFileKey`] for `path`, returning `Ok(None)`
/// if the parent directory does not yet exist.
pub fn canonical_parent_key(_path: &Path) -> Result<Option<ParentFileKey>, MergeError> {
    todo!("solver: stat(parent) + basename merged-usr key")
}

/// Checks every regular file and symlink under `image_dir` for collisions
/// against `ROOT` and installed VDB packages.
pub fn check_collisions(
    _config: &MergeConfig,
    _image_dir: &Path,
    _policy: CollisionPolicy,
    _replacing_cpvs: &[String],
    _preserved: &PreservedLibRegistry,
) -> Result<CollisionReport, MergeError> {
    todo!("solver: collision-protect / protect-owned / COLLISION_IGNORE")
}
