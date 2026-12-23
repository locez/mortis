//! `FetchManifest`: the input contract of `mortis fetch`.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::{PlanError, SCHEMA_VERSION};

/// Digest values keyed by Portage hash name (`BLAKE2B`, `SHA512`, `SHA1`,
/// `MD5`, ...), lowercase hex.
pub type Digests = BTreeMap<String, String>;

/// Everything a fetcher needs, fully resolved by a plan source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FetchManifest {
    /// Must equal [`SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Global fetch settings.
    pub settings: Settings,
    /// Source distfiles, at most one entry per filename.
    #[serde(default)]
    pub distfiles: Vec<Distfile>,
    /// Remote binary packages.
    #[serde(default)]
    pub binpkgs: Vec<Binpkg>,
}

impl FetchManifest {
    /// Parses and schema-checks a JSON manifest.
    pub fn from_json(text: &str) -> Result<Self, PlanError> {
        let manifest: Self = serde_json::from_str(text).map_err(PlanError::Json)?;
        if manifest.schema_version != SCHEMA_VERSION {
            return Err(PlanError::Schema {
                found: manifest.schema_version,
            });
        }
        Ok(manifest)
    }
}

/// Global settings (resolved from the configuration root by the plan source).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// `DISTDIR`.
    pub distdir: PathBuf,
    /// `PKGDIR`.
    pub pkgdir: PathBuf,
    /// `GENTOO_MIRRORS`, in preference order (base URLs, without `/distfiles`).
    #[serde(default)]
    pub mirrors: Vec<String>,
    /// Configured binary package hosts.
    #[serde(default)]
    pub binhosts: Vec<Binhost>,
    /// GnuPG home holding trusted binpkg signing keys (`PORTAGE_GPG_DIR`-like).
    #[serde(default)]
    pub gpg_dir: Option<PathBuf>,
    /// Global binpkg signature verification (`binpkg-request-signature`).
    #[serde(default)]
    pub verify_signature: bool,
}

/// One binhost (`binrepos.conf` entry or `PORTAGE_BINHOST` URI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binhost {
    /// Repository name.
    pub name: String,
    /// Base URI containing the `Packages` index.
    pub uri: String,
    /// Higher is preferred.
    #[serde(default)]
    pub priority: i32,
}

/// `RESTRICT` flags relevant to fetching.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Restrict {
    /// `RESTRICT=fetch`: never download; only verify a user-provided file.
    #[serde(default)]
    pub fetch: bool,
    /// `RESTRICT=mirror`: skip `GENTOO_MIRRORS`.
    #[serde(default)]
    pub mirror: bool,
    /// `RESTRICT=primaryuri`: try `uris` before `GENTOO_MIRRORS`.
    #[serde(default)]
    pub primaryuri: bool,
}

/// One source distfile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Distfile {
    /// Final name in `DISTDIR` (after `->` renames).
    pub filename: String,
    /// Expected size from the Manifest, if known.
    #[serde(default)]
    pub size: Option<u64>,
    /// Expected digests from the Manifest (empty if unknown).
    #[serde(default)]
    pub digests: Digests,
    /// Concrete upstream URLs in order (USE-evaluated, `mirror://` expanded).
    #[serde(default)]
    pub uris: Vec<String>,
    /// Fetch restrictions.
    #[serde(default)]
    pub restrict: Restrict,
    /// CPVs referencing this file.
    #[serde(default)]
    pub owners: Vec<String>,
}

/// Binpkg signature handling.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignaturePolicy {
    /// Do not check signatures.
    #[default]
    Ignore,
    /// Verify when signatures are present; unsigned is accepted.
    IfPresent,
    /// A valid signature from a trusted key is mandatory.
    Required,
}

/// One remote binary package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Binpkg {
    /// `category/package-version`.
    pub cpv: String,
    /// `BUILD_ID`, when the binhost uses multi-instance layout.
    #[serde(default)]
    pub build_id: Option<u64>,
    /// Name of the originating [`Binhost`].
    pub binhost: String,
    /// Absolute remote URLs in order.
    pub uris: Vec<String>,
    /// Destination: relative to `PKGDIR`, or absolute (binrepos.conf
    /// `location`); resolve with `pkgdir.join(path)`.
    pub path: PathBuf,
    /// Expected size from the `Packages` index.
    #[serde(default)]
    pub size: Option<u64>,
    /// Expected digests from the `Packages` index.
    #[serde(default)]
    pub digests: Digests,
    /// Signature requirement.
    #[serde(default)]
    pub signature: SignaturePolicy,
    /// Remote index `_mtime_` (seconds); the landed file's mtime must equal
    /// it for Portage to reuse the local copy.
    #[serde(default)]
    pub mtime: Option<i64>,
}
