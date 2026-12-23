//! File provider of the [`PlanSource`] seam: a pre-built `FetchManifest`
//! from a file or stdin (`-`), the generic hook for other tools.

use std::io::Read;
use std::path::PathBuf;

use mortis_plan::{FetchManifest, PlanError, PlanSource};

/// Reads a manifest from `path` (`-` = stdin).
#[derive(Debug, Clone)]
pub(crate) struct FilePlan(pub(crate) PathBuf);

impl PlanSource for FilePlan {
    fn load(&self) -> Result<FetchManifest, PlanError> {
        let read = |e: std::io::Error| PlanError::Source(format!("{}: {e}", self.0.display()));
        let text = if self.0.as_os_str() == "-" {
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text).map_err(read)?;
            text
        } else {
            std::fs::read_to_string(&self.0).map_err(read)?
        };
        FetchManifest::from_json(&text)
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;

    fn fixture(name: &str) -> FilePlan {
        FilePlan(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("tests/fixtures/plans")
                .join(name),
        )
    }

    #[test]
    fn loads_a_complete_manifest() {
        let m = fixture("complete.json").load().unwrap();
        assert_eq!((m.distfiles.len(), m.binpkgs.len()), (2, 1));
        assert!(m.distfiles[1].restrict.fetch);
        assert_eq!(m.binpkgs[0].mtime, Some(1_765_000_100));
    }

    #[test]
    fn reports_missing_file_and_bad_schema() {
        let err = fixture("absent.json").load().unwrap_err().to_string();
        assert!(err.contains("absent.json"), "{err}");
        let err = fixture("schema2.json").load().unwrap_err();
        assert!(matches!(err, PlanError::Schema { found: 2 }), "{err}");
    }
}
