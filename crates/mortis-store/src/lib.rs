//! `mortis-store`: Portage-compatible on-disk readers, configuration,
//! parallel repository/VDB caches, USE/visibility evaluator, lock protocol,
//! GnuPG keybox/keyring reader, and OpenPGP/gpkg verification.
//!
//! Reference: Portage 3.0.83 `package/ebuild/{fetch,config}.py`, `manifest.py`,
//! `getbinpkg.py`/`bintree.py` (`Packages`), `dbapi/vartree.py` (`#format=1`),
//! `locks.py` (`lockf`-compatible locks), `gpkg.py`, and GnuPG `kbx/keybox-blob.c`.

pub mod cache;
pub mod config;
pub mod contents;
pub mod digest;
pub mod elf;
pub mod fuzzy;
pub mod gpkg;
pub mod hooks;
pub mod keyring;
pub mod layout;
pub mod lock;
pub mod manifest;
pub mod packages;
pub mod signature;
pub mod snapshot;
pub mod sys;
pub mod use_desc;
pub mod use_eval;
pub mod user_db;
pub mod vdb;

pub use gpkg::gpkg_has_signature;

use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use mortis_pms::{IuseEntry, Keyword, parse_iuse, parse_keywords};

/// Opens `path` non-blockingly, verifies it is a regular file (`S_IFREG`),
/// optionally filters on `(dev, ino)` before reading, and enforces a hard
/// `max_bytes` upper bound on both `fstat` size and bytes streamed (blocking
/// FIFO hangs, `/dev/zero`, `/proc/kcore` symlinks, and multi-GiB sparse files).
pub(crate) fn read_regular_file_capped(
    path: &Path,
    max_bytes: u64,
    what: &str,
    accept_inode: impl FnOnce((u64, u64)) -> bool,
) -> Result<Option<Vec<u8>>, StoreError> {
    let io_err = |source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    };
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)
        .map_err(io_err)?;
    let meta = file.metadata().map_err(io_err)?;
    if !meta.is_file() {
        return Err(StoreError::Parse {
            what: what.to_owned(),
            line: None,
            reason: format!("{} is not a regular file", path.display()),
        });
    }
    if !accept_inode((meta.dev(), meta.ino())) {
        return Ok(None);
    }
    if meta.len() > max_bytes {
        return Err(StoreError::Parse {
            what: what.to_owned(),
            line: None,
            reason: format!(
                "{} exceeds {max_bytes}-byte size limit ({} bytes)",
                path.display(),
                meta.len()
            ),
        });
    }
    let cap = usize::try_from(meta.len().min(max_bytes)).unwrap_or(0);
    let mut buf = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(io_err)?;
    if buf.len() as u64 > max_bytes {
        return Err(StoreError::Parse {
            what: what.to_owned(),
            line: None,
            reason: format!("{} exceeds {max_bytes}-byte size limit", path.display()),
        });
    }
    Ok(Some(buf))
}

/// Reads a regular file into memory non-blockingly, enforcing a hard `max_bytes`
/// upper bound on both `fstat` size and bytes actually streamed.
pub(crate) fn read_file_capped(
    path: &Path,
    max_bytes: u64,
    what: &str,
) -> Result<Vec<u8>, StoreError> {
    Ok(read_regular_file_capped(path, max_bytes, what, |_| true)?.unwrap_or_default())
}

/// Parses `KEYWORDS` token-by-token on fallback so a single malformed token
/// emits a warning instead of wiping all valid keywords.
pub(crate) fn parse_keywords_lenient(
    raw: &str,
    context: &str,
    warnings: &mut Vec<String>,
) -> Vec<Keyword> {
    if let Ok(kws) = parse_keywords(raw) {
        return kws;
    }
    let mut out = Vec::new();
    for tok in raw.split_ascii_whitespace() {
        match tok.parse::<Keyword>() {
            Ok(kw) => out.push(kw),
            Err(e) => warnings.push(format!(
                "{context}: skipping invalid KEYWORDS token {tok:?}: {e}"
            )),
        }
    }
    out
}

/// Parses `IUSE` token-by-token on fallback so a single malformed token emits a
/// warning instead of wiping all valid IUSE entries.
pub(crate) fn parse_iuse_lenient(
    raw: &str,
    context: &str,
    warnings: &mut Vec<String>,
) -> Vec<IuseEntry> {
    if let Ok(entries) = parse_iuse(raw) {
        return entries;
    }
    let mut out = Vec::new();
    for tok in raw.split_ascii_whitespace() {
        match tok.parse::<IuseEntry>() {
            Ok(entry) => out.push(entry),
            Err(e) => warnings.push(format!(
                "{context}: skipping invalid IUSE token {tok:?}: {e}"
            )),
        }
    }
    out
}

/// Store-level failure.
#[derive(Debug)]
pub enum StoreError {
    /// I/O failure on `path`.
    Io {
        /// File involved.
        path: PathBuf,
        /// Underlying error.
        source: io::Error,
    },
    /// Malformed on-disk data.
    Parse {
        /// What was being parsed (file name or format).
        what: String,
        /// 1-based line, when applicable.
        line: Option<usize>,
        /// Why it was rejected.
        reason: String,
    },
    /// Digest or size mismatch.
    Mismatch {
        /// Field that differed (`SIZE`, `BLAKE2B`, ...).
        field: String,
        /// Expected value.
        expected: String,
        /// Actual value.
        actual: String,
    },
    /// OpenPGP verification failure.
    Signature(String),
    /// The artifact carries no signature at all (e.g. an unsigned gpkg);
    /// distinct from [`StoreError::Signature`] so callers can apply an
    /// "if present" policy without string matching.
    Unsigned(PathBuf),
}

impl fmt::Display for StoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(f, "{}: {source}", path.display()),
            Self::Parse { what, line, reason } => match line {
                Some(n) => write!(f, "{what}:{n}: {reason}"),
                None => write!(f, "{what}: {reason}"),
            },
            Self::Mismatch {
                field,
                expected,
                actual,
            } => write!(f, "{field} mismatch: expected {expected}, got {actual}"),
            Self::Signature(msg) => write!(f, "signature: {msg}"),
            Self::Unsigned(path) => write!(f, "{}: not signed", path.display()),
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}
