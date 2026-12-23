//! Binary package archive extraction (`.gpkg.tar` and `.tbz2`/xpak) and
//! pure-Rust compression probing/decompression (gzip, bzip2, xz, zstd, none).
//!
//! Owner: `store` worker.

use std::io::Read;
use std::path::{Path, PathBuf};

use crate::MergeError;

/// Detected archive compression format (matching Portage `compression_probe.py`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Compression {
    /// Uncompressed tar stream.
    None,
    /// gzip (`\x1f\x8b`).
    Gzip,
    /// bzip2 (`BZh`).
    Bzip2,
    /// xz (`\xfd7zXZ\x00`).
    Xz,
    /// zstd (`\x28\xb5\x2f\xfd` / skippable frames).
    Zstd,
}

/// Output of extracting a `.gpkg.tar` or `.tbz2` binary package into a staging
/// work directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedBinpkg {
    /// Extracted VDB metadata directory (`build-info/` equivalent).
    pub metadata_dir: PathBuf,
    /// Extracted install image directory (`${D}` equivalent).
    pub image_dir: PathBuf,
    /// Lowercase hex MD5 digest of the source binary package archive (`BINPKGMD5`).
    pub binpkg_md5: String,
}

/// Probes compression format from leading magic bytes.
pub fn probe_compression(_magic: &[u8]) -> Compression {
    todo!("store: match Portage compression_probe.py magic bytes")
}

/// Wraps `reader` in the pure-Rust decompressor for `compression`.
pub fn decompress_reader<'a>(
    _compression: Compression,
    _reader: Box<dyn Read + 'a>,
) -> Result<Box<dyn Read + 'a>, MergeError> {
    todo!("store: flate2/bzip2/lzma-rs/ruzstd streaming reader")
}

/// Extracts a tar stream (ustar/GNU/PAX incl. `SCHILY.xattr.*`, hardlinks,
/// symlinks, modes, mtimes) into `dest_dir`, rejecting path traversal.
pub fn extract_tar_to_dir(_reader: &mut dyn Read, _dest_dir: &Path) -> Result<(), MergeError> {
    todo!("store: streaming ustar/GNU/PAX extractor")
}

/// Extracts a `.gpkg.tar` (or `.tbz2`/xpak) archive into `work_dir`,
/// populating `metadata_dir`, `image_dir`, and `binpkg_md5`.
pub fn extract_binpkg(_pkg_path: &Path, _work_dir: &Path) -> Result<ExtractedBinpkg, MergeError> {
    todo!("store: unpack outer gpkg/xpak + inner compressed metadata/image tars")
}
