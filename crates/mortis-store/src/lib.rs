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
pub mod use_desc;
pub mod use_eval;
pub mod user_db;
pub mod vdb;

pub use gpkg::gpkg_has_signature;

use std::fmt;
use std::io;
use std::path::PathBuf;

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
