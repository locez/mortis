//! Portage `CONFIG_PROTECT`, `CONFIG_PROTECT_MASK`, 3-way MD5/symlink check,
//! `/var/cache/edb/config` (`confmem`), and `._cfgNNNN_` filename allocation.
//!
//! Owner: `solver` worker.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::MergeError;
use crate::vdb_write::ContentsEntry;

/// Resolved `CONFIG_PROTECT` / `CONFIG_PROTECT_MASK` matcher (`ConfigProtect`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigProtect {
    /// Target filesystem root (`ROOT`).
    pub root: PathBuf,
    /// Protected directory/file prefixes rooted under `root`.
    pub protect: Vec<PathBuf>,
    /// Unprotected mask prefixes rooted under `root`.
    pub protect_mask: Vec<PathBuf>,
}

impl ConfigProtect {
    /// Builds a [`ConfigProtect`] rooted at `root`.
    pub fn new(_root: &Path, _protect_list: &[String], _mask_list: &[String]) -> Self {
        todo!("solver: normalize CONFIG_PROTECT and CONFIG_PROTECT_MASK paths")
    }
}

/// Outcome of evaluating `CONFIG_PROTECT` for one merged file or symlink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtectDecision {
    /// Safe to overwrite the live path directly.
    Overwrite,
    /// Write the update to the allocated `._cfgNNNN_<name>` path instead.
    Protect {
        /// Allocated protected destination path.
        dest: PathBuf,
    },
    /// Identical update was already merged previously (`confmem`); skip move.
    SkipConfMem,
}

/// Portage `<EROOT>/var/cache/edb/config` (`confmem`) digest cache.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfMem {
    /// Map of image-relative absolute path -> last merged protected MD5.
    pub entries: BTreeMap<String, String>,
}

impl ConfMem {
    /// Loads `confmem` from `path` (`Ok(Default)` if missing).
    pub fn load(_path: &Path) -> Result<Self, MergeError> {
        todo!("solver: read Portage grabdict confmem file")
    }

    /// Atomically writes `confmem` back to `path`.
    pub fn store(&self, _path: &Path) -> Result<(), MergeError> {
        todo!("solver: write Portage writedict confmem file")
    }
}

/// Returns true if `dest` is covered by `CONFIG_PROTECT` and not masked by
/// `CONFIG_PROTECT_MASK`.
pub fn is_protected(_protect: &ConfigProtect, _dest: &Path) -> bool {
    todo!("solver: ConfigProtect.isprotected parity")
}

/// Computes the Portage 3-way `CONFIG_PROTECT` decision (`vartree.py:5952`).
#[allow(clippy::too_many_arguments)]
pub fn decide_protect(
    _protect: &ConfigProtect,
    _confmem: &mut ConfMem,
    _protect_if_modified: bool,
    _ignore_confmem: bool,
    _dest: &Path,
    _real_dest: &str,
    _src_md5: &str,
    _src_link: Option<&str>,
    _installed_entry: Option<&ContentsEntry>,
) -> Result<ProtectDecision, MergeError> {
    todo!("solver: 3-way CONFIG_PROTECT + confmem decision")
}

/// Allocates the next `._cfgNNNN_<name>` filename, deduplicating against the
/// highest existing `._cfg*` entry when `new_md5` matches (`portage/util/__init__.py:1818`).
pub fn new_protect_filename(
    _dest: &Path,
    _new_md5: Option<&str>,
    _force: bool,
) -> Result<PathBuf, MergeError> {
    todo!("solver: new_protect_filename parity")
}
