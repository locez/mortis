//! `FetchManifest`: the input contract of `mortis fetch`.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::{PlanError, SCHEMA_VERSION};

fn is_false(value: &bool) -> bool {
    !*value
}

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
    /// Parses, schema-checks, and validates a JSON manifest.
    pub fn from_json(text: &str) -> Result<Self, PlanError> {
        let manifest: Self = serde_json::from_str(text).map_err(PlanError::Json)?;
        if manifest.schema_version != SCHEMA_VERSION {
            return Err(PlanError::Schema {
                found: manifest.schema_version,
            });
        }
        manifest.validate()?;
        Ok(manifest)
    }

    /// Validates path-safety invariants on all manifest entries.
    ///
    /// Ensures every [`Distfile::filename`] is a single safe [`Component::Normal`]
    /// filename (no `/`, `\`, `.`, `..`, or NUL) and every [`Binpkg::path`] is a
    /// non-empty relative path consisting strictly of [`Component::Normal`]
    /// segments.
    pub fn validate(&self) -> Result<(), PlanError> {
        for dir in &self.settings.ro_distdirs {
            let bytes = dir.as_os_str().as_encoded_bytes();
            if bytes.is_empty() || bytes.contains(&0) {
                return Err(PlanError::Source(format!(
                    "invalid ro_distdirs entry {dir:?}: must be non-empty without NUL bytes"
                )));
            }
        }
        for d in &self.distfiles {
            if !is_safe_single_filename(&d.filename) {
                return Err(PlanError::Source(format!(
                    "invalid distfile filename {:?}: must be a single normal filename",
                    d.filename
                )));
            }
        }
        for b in &self.binpkgs {
            if !is_safe_relative_normal_path(&b.path) {
                return Err(PlanError::Source(format!(
                    "invalid binpkg path {:?} for {}: must be a relative path with normal components only",
                    b.path, b.cpv
                )));
            }
            if let Some(dir) = &b.base_dir
                && !is_safe_base_dir(dir)
            {
                return Err(PlanError::Source(format!(
                    "invalid binpkg base_dir {:?} for {}: must be a normalized absolute path without '.' or '..'",
                    dir, b.cpv
                )));
            }
        }
        Ok(())
    }
}

fn is_safe_base_dir(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.is_empty() || bytes.contains(&0) || !path.is_absolute() {
        return false;
    }
    if bytes
        .split(|&b| b == b'/')
        .any(|seg| seg == b"." || seg == b"..")
    {
        return false;
    }
    !path
        .components()
        .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
}

fn is_safe_single_filename(name: &str) -> bool {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
    {
        return false;
    }
    let mut comps = Path::new(name).components();
    matches!(comps.next(), Some(Component::Normal(_))) && comps.next().is_none()
}

fn is_safe_relative_normal_path(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.is_empty()
        || bytes.starts_with(b"/")
        || bytes.ends_with(b"/")
        || bytes.contains(&0)
        || bytes.contains(&b'\\')
    {
        return false;
    }
    if bytes
        .split(|&b| b == b'/')
        .any(|seg| seg.is_empty() || seg == b"." || seg == b"..")
    {
        return false;
    }
    let mut count = 0usize;
    for comp in path.components() {
        if !matches!(comp, Component::Normal(_)) {
            return false;
        }
        count += 1;
    }
    count > 0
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
    /// Local mirrors from `/etc/portage/mirrors` (`local`), in preference order
    /// (base URLs, without `/distfiles`). Tried before `mirrors` and always
    /// allowed even under `RESTRICT=mirror` or `RESTRICT=fetch`.
    #[serde(default)]
    pub local_mirrors: Vec<String>,
    /// GnuPG home holding trusted binpkg signing keys (`PORTAGE_GPG_DIR`-like).
    #[serde(default)]
    pub gpg_dir: Option<PathBuf>,
    /// Read-only distfile search directories (`PORTAGE_RO_DISTDIRS`), in
    /// preference order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ro_distdirs: Vec<PathBuf>,
}

/// `RESTRICT` flags relevant to fetching.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Restrict {
    /// `RESTRICT=fetch`: skip `GENTOO_MIRRORS` and non-override upstream URIs
    /// (`local_mirrors` and override-allowed `uris` remain eligible).
    #[serde(default)]
    pub fetch: bool,
    /// `RESTRICT=mirror`: skip `GENTOO_MIRRORS` (`local_mirrors` still tried).
    #[serde(default)]
    pub mirror: bool,
    /// `RESTRICT=primaryuri`: try `uris` before `local_mirrors` and `GENTOO_MIRRORS`.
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
    /// Name of the originating binhost repository (informational).
    pub binhost: String,
    /// Absolute remote URLs in order.
    pub uris: Vec<String>,
    /// Destination relative to [`Self::base_dir`] (when set) or `PKGDIR`; must
    /// consist solely of normal path segments (no leading `/`, `.`, `..`, `\`,
    /// or NUL).
    pub path: PathBuf,
    /// Optional binhost cache root from `binrepos.conf` `location`.
    /// When `None`, [`Self::path`] is relative to `settings.pkgdir`.
    /// Callers executing a manifest must authorize any `Some(dir)` against
    /// trusted local `binrepos.conf` locations (fail-closed otherwise).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_dir: Option<PathBuf>,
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
    /// True when the remote download URI came from a `Packages` `URI:` header
    /// whose origin `(scheme, host, port)` differs from the binhost's configured
    /// `sync-uri`, suppressing `.netrc` / `Authorization` attachment.
    #[serde(default, skip_serializing_if = "is_false")]
    pub cross_origin: bool,
}
