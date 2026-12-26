//! Wire contract for `mortis sync --json` (`schema_version = 1`).

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::{PlanError, SCHEMA_VERSION};

/// Final synchronization status of one Portage repository.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepoSyncStatus {
    /// Repository was cloned or updated with upstream changes.
    Updated,
    /// Repository was already up to date with upstream.
    UpToDate,
    /// Repository was skipped (e.g. `auto-sync = no` or missing sync config).
    Skipped,
    /// Dry run (`--dry-run` / `-p`); no on-disk changes were performed.
    DryRun,
    /// Sync, signature verification, or post-sync hook failed.
    Failed,
}

/// Per-repository sync outcome inside [`SyncReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepoSyncResult {
    /// Repository name from `repos.conf`.
    pub repo: String,
    /// Repository directory on disk.
    pub location: PathBuf,
    /// Configured `sync-type` (e.g. `"git"`, `"rsync"`, `"webrsync"`), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_type: Option<String>,
    /// Configured `sync-uri`, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sync_uri: Option<String>,
    /// Final status of syncing this repository.
    pub status: RepoSyncStatus,
    /// Wall-clock duration for syncing this repository (ms).
    #[serde(default)]
    pub elapsed_ms: u64,
    /// Optional status summary or failure detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Non-fatal warnings emitted while syncing this repository.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// One installed package that gained a newer visible version after sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncUpgradableEntry {
    /// Category/package name (`category/package`).
    pub cpn: String,
    /// Installed package `SLOT`.
    pub slot: String,
    /// Currently installed version string.
    pub installed_version: String,
    /// Newer available version string after sync.
    pub available_version: String,
    /// Repository the installed version came from (empty if unknown).
    #[serde(default)]
    pub installed_repo: String,
    /// Repository providing the newer available version (empty if unknown).
    #[serde(default)]
    pub available_repo: String,
    /// Whether a matching binary package is available for the upgrade.
    #[serde(default)]
    pub has_binpkg: bool,
    /// Whether the package is recorded in `@world`.
    #[serde(default)]
    pub in_world: bool,
}

/// One installed package whose installed version/CPN is no longer present in
/// configured repositories after sync.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncRemovedInstalled {
    /// Category/package name (`category/package`).
    pub cpn: String,
    /// Installed version string.
    pub version: String,
    /// Installed package `SLOT`.
    pub slot: String,
    /// Repository the installed package came from (empty if unknown).
    #[serde(default)]
    pub repo: String,
}

/// Summary of repository catalog changes observed between the pre-sync and
/// post-sync snapshots.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncDiffSummary {
    /// Installed packages with newly available upgrades.
    #[serde(default)]
    pub upgradable: Vec<SyncUpgradableEntry>,
    /// Installed packages removed from configured repositories.
    #[serde(default)]
    pub removed_installed: Vec<SyncRemovedInstalled>,
    /// Sorted `category/package` names newly added across repositories.
    #[serde(default)]
    pub added_cpns: Vec<String>,
    /// Sorted `category/package` names removed from repositories.
    #[serde(default)]
    pub removed_cpns: Vec<String>,
    /// Sorted `category/package` names whose available version/repo set changed.
    #[serde(default)]
    pub updated_cpns: Vec<String>,
}

/// Result of one `mortis sync` run (`schema_version = 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SyncReport {
    /// Must equal [`SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Whether the sync ran in `--dry-run` mode.
    #[serde(default)]
    pub dry_run: bool,
    /// Per-repository sync results in execution order.
    #[serde(default)]
    pub repos: Vec<RepoSyncResult>,
    /// Total wall-clock duration across the sync run (ms).
    #[serde(default)]
    pub elapsed_ms: u64,
    /// Non-fatal warnings emitted at the sync-run level.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    /// Package catalog changes detected between the pre-sync and post-sync snapshots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff: Option<SyncDiffSummary>,
}

impl SyncReport {
    /// Parses and schema-checks a JSON sync report.
    pub fn from_json(text: &str) -> Result<Self, PlanError> {
        let report: Self = serde_json::from_str(text).map_err(PlanError::Json)?;
        if report.schema_version != SCHEMA_VERSION {
            return Err(PlanError::Schema {
                found: report.schema_version,
            });
        }
        Ok(report)
    }

    /// True when no repository failed to sync.
    pub fn is_success(&self) -> bool {
        self.repos
            .iter()
            .all(|repo| repo.status != RepoSyncStatus::Failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sync_report_without_diff_is_backwards_compatible_and_omits_diff() {
        let legacy = r#"{
            "schema_version": 1,
            "dry_run": false,
            "repos": [{
                "repo": "gentoo",
                "location": "/var/db/repos/gentoo",
                "status": "up_to_date",
                "elapsed_ms": 42
            }],
            "elapsed_ms": 50
        }"#;
        let parsed = SyncReport::from_json(legacy).unwrap();
        assert_eq!(parsed.diff, None);
        assert!(parsed.is_success());

        let val = serde_json::to_value(&parsed).unwrap();
        assert!(
            val.get("diff").is_none(),
            "None diff must be omitted from JSON"
        );
    }

    #[test]
    fn sync_report_with_diff_summary_round_trips() {
        let report = SyncReport {
            schema_version: SCHEMA_VERSION,
            dry_run: false,
            repos: vec![RepoSyncResult {
                repo: "gentoo".into(),
                location: PathBuf::from("/var/db/repos/gentoo"),
                sync_type: Some("git".into()),
                sync_uri: None,
                status: RepoSyncStatus::Updated,
                elapsed_ms: 800,
                message: Some("fast-forwarded".into()),
                warnings: Vec::new(),
            }],
            elapsed_ms: 820,
            warnings: Vec::new(),
            diff: Some(SyncDiffSummary {
                upgradable: vec![SyncUpgradableEntry {
                    cpn: "dev-libs/openssl".into(),
                    slot: "0/3".into(),
                    installed_version: "3.4.0".into(),
                    available_version: "3.4.1".into(),
                    installed_repo: "gentoo".into(),
                    available_repo: "gentoo".into(),
                    has_binpkg: true,
                    in_world: false,
                }],
                removed_installed: vec![SyncRemovedInstalled {
                    cpn: "app-misc/oldpkg".into(),
                    version: "1.2.3".into(),
                    slot: "0".into(),
                    repo: "gentoo".into(),
                }],
                added_cpns: vec!["app-misc/newpkg".into()],
                removed_cpns: vec!["app-misc/oldpkg".into()],
                updated_cpns: vec!["dev-libs/openssl".into()],
            }),
        };

        let json = serde_json::to_string(&report).unwrap();
        let val: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(val["diff"]["upgradable"][0]["cpn"], "dev-libs/openssl");
        assert_eq!(val["diff"]["upgradable"][0]["has_binpkg"], true);
        assert_eq!(val["diff"]["upgradable"][0]["in_world"], false);
        assert_eq!(
            val["diff"]["removed_installed"][0]["cpn"],
            "app-misc/oldpkg"
        );
        assert_eq!(
            val["diff"]["added_cpns"],
            serde_json::json!(["app-misc/newpkg"])
        );
        assert_eq!(SyncReport::from_json(&json).unwrap(), report);

        // Partial `diff` JSON defaults missing collections cleanly.
        let partial = r#"{"schema_version":1,"diff":{}}"#;
        let parsed_partial = SyncReport::from_json(partial).unwrap();
        assert_eq!(parsed_partial.diff, Some(SyncDiffSummary::default()));
    }
}
