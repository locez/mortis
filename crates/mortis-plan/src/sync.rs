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
