//! Portage 3.0.83 VDB writer: `CONTENTS`, `COUNTER`, `-MERGING-<pf>` staging,
//! individual per-field files, `#format=1`/`#dir_mtime` `metadata`
//! consolidation, `BINPKGMD5`, and atomic VDB commit.
//!
//! Owner: `store` worker.

use std::path::{Path, PathBuf};

use crate::MergeError;

/// One parsed line of `/var/db/pkg/<cat>/<pf>/CONTENTS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentsEntry {
    /// Directory (`dir <abs_path>`).
    Dir {
        /// Image-relative path with leading `/`.
        path: String,
    },
    /// Regular file (`obj <abs_path> <md5_hex> <mtime_sec>`).
    Obj {
        /// Image-relative path with leading `/`.
        path: String,
        /// Lowercase 32-char MD5 hex digest.
        md5: String,
        /// Integral modification time in seconds.
        mtime_sec: i64,
    },
    /// Symbolic link (`sym <abs_path> -> <target> <mtime_sec>`).
    Sym {
        /// Image-relative path with leading `/`.
        path: String,
        /// Symlink target string.
        target: String,
        /// Integral modification time in seconds.
        mtime_sec: i64,
    },
    /// FIFO / special node (`fif <abs_path>`).
    Fif {
        /// Image-relative path with leading `/`.
        path: String,
    },
}

impl ContentsEntry {
    /// Returns the leading-slash path of this entry.
    pub fn path(&self) -> &str {
        match self {
            Self::Dir { path }
            | Self::Obj { path, .. }
            | Self::Sym { path, .. }
            | Self::Fif { path } => path,
        }
    }
}

/// Parses a Portage `CONTENTS` file (preserving spaces in paths/targets).
pub fn parse_contents(_text: &str) -> Result<Vec<ContentsEntry>, MergeError> {
    todo!("store: parse Portage CONTENTS lines")
}

/// Formats entries into exact Portage `CONTENTS` lines (`vartree.py:6024`).
pub fn format_contents(_entries: &[ContentsEntry]) -> String {
    todo!("store: format Portage CONTENTS lines")
}

/// Atomically increments `<eroot>/var/cache/edb/counter` (with VDB fallback).
pub fn next_counter(_eroot: &Path, _vdb_dir: &Path) -> Result<u64, MergeError> {
    todo!("store: locked counter_tick matching Portage vartree.py")
}

/// Consolidates the 23 `_METADATA_FILE_FIELDS` in `dbdir` into `#format=1`
/// `metadata` and appends `#dir_mtime=<st_mtime_ns>` after the final rename.
pub fn consolidate_metadata_file(_dbdir: &Path) -> Result<(), MergeError> {
    todo!("store: _consolidate_to_metadata_file + _stamp_metadata_file")
}

/// Stages `<vdb_dir>/<category>/-MERGING-<pf>/`, copying `build_info_dir`
/// files and writing `COUNTER`.
pub fn stage_vdb_dir(
    _vdb_dir: &Path,
    _category: &str,
    _pf: &str,
    _build_info_dir: &Path,
    _counter: u64,
) -> Result<PathBuf, MergeError> {
    todo!("store: stage -MERGING-<pf> VDB directory")
}

/// Atomically replaces `final_dir` with `staging_dir` (preserving directory
/// mtime so `metadata`'s `#dir_mtime` stays valid).
pub fn commit_vdb_dir(_staging_dir: &Path, _final_dir: &Path) -> Result<(), MergeError> {
    todo!("store: atomic VDB directory commit")
}

/// Writes `BINPKGMD5` into a staged VDB directory.
pub fn write_binpkg_md5(_vdb_dir: &Path, _md5_hex: &str) -> Result<(), MergeError> {
    todo!("store: write BINPKGMD5")
}
