//! mortis-plan (L0): versioned serde wire contract between plan sources
//! (Portage probe, files, future resolver) and executors (fetch engine).

use std::fmt;

mod manifest;
mod report;

pub use manifest::{
    Binhost, Binpkg, Digests, Distfile, FetchManifest, Restrict, Settings, SignaturePolicy,
};
pub use report::{FetchReport, ItemKind, ItemReport, Outcome};

/// Wire schema version of [`FetchManifest`] and [`FetchReport`].
pub const SCHEMA_VERSION: u32 = 1;

/// Seam: anything that can produce a [`FetchManifest`].
pub trait PlanSource {
    /// Produces the manifest.
    fn load(&self) -> Result<FetchManifest, PlanError>;
}

/// Plan loading failure.
#[derive(Debug)]
pub enum PlanError {
    /// Malformed JSON.
    Json(serde_json::Error),
    /// Unsupported `schema_version`.
    Schema {
        /// Version found in the input.
        found: u32,
    },
    /// Source-specific failure (probe crashed, file unreadable, ...).
    Source(String),
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(e) => write!(f, "invalid plan JSON: {e}"),
            Self::Schema { found } => {
                write!(
                    f,
                    "unsupported plan schema_version {found} (expected {SCHEMA_VERSION})"
                )
            }
            Self::Source(msg) => write!(f, "plan source failed: {msg}"),
        }
    }
}

impl std::error::Error for PlanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(e) => Some(e),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"{
        "schema_version": 1,
        "settings": {"distdir": "/var/cache/distfiles", "pkgdir": "/var/cache/binpkgs"},
        "distfiles": [{"filename": "a.tar.gz", "size": 3, "digests": {"BLAKE2B": "00"},
                       "uris": ["https://example.org/a.tar.gz"], "restrict": {"mirror": true}}],
        "binpkgs": [{"cpv": "dev-libs/a-1", "binhost": "main", "uris": ["https://b/a-1.gpkg.tar"],
                     "path": "dev-libs/a/a-1-1.gpkg.tar", "signature": "required"}]
    }"#;

    #[test]
    fn minimal_manifest_round_trips_with_defaults() {
        let m = FetchManifest::from_json(MINIMAL).unwrap();
        assert!(m.distfiles[0].restrict.mirror && !m.distfiles[0].restrict.fetch);
        assert_eq!(m.binpkgs[0].signature, SignaturePolicy::Required);
        assert!(m.settings.mirrors.is_empty() && !m.settings.verify_signature);
        let again = FetchManifest::from_json(&serde_json::to_string(&m).unwrap()).unwrap();
        assert_eq!(m, again);
    }

    #[test]
    fn rejects_unknown_schema_version() {
        let text = MINIMAL.replace("\"schema_version\": 1", "\"schema_version\": 2");
        assert!(matches!(
            FetchManifest::from_json(&text),
            Err(PlanError::Schema { found: 2 })
        ));
    }
}
