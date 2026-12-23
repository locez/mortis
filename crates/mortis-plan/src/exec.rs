//! `ExecOptions` / `ExecReport`: Phase 3A wire contract for `mortis weave`.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::{ActionKind, PlanError, SCHEMA_VERSION};

fn default_jobs() -> usize {
    1
}

fn default_fetch_jobs() -> usize {
    8
}

fn default_per_host() -> usize {
    4
}

/// Configuration for a `mortis weave` execution wave.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecOptions {
    /// Maximum concurrent source builds (`-j` / `--jobs`).
    #[serde(default = "default_jobs")]
    pub jobs: usize,
    /// Maximum concurrent distfile/binpkg downloads (`--fetch-jobs`).
    #[serde(default = "default_fetch_jobs")]
    pub fetch_jobs: usize,
    /// Maximum concurrent downloads per host (`--per-host`).
    #[serde(default = "default_per_host")]
    pub per_host: usize,
    /// Optional 1-minute load average threshold (`--load-average`).
    #[serde(default)]
    pub load_average: Option<f64>,
    /// Continue independent branches after a failure (`--keep-going`).
    #[serde(default)]
    pub keep_going: bool,
    /// Plan schedule and barriers without fetching, building, or merging.
    #[serde(default)]
    pub dry_run: bool,
    /// Do not record targets in `@world` (`-1` / `--oneshot`).
    #[serde(default)]
    pub oneshot: bool,
    /// Run ebuild `test` phase when enabled by configuration.
    #[serde(default)]
    pub run_tests: bool,
}

impl Default for ExecOptions {
    fn default() -> Self {
        Self {
            jobs: default_jobs(),
            fetch_jobs: default_fetch_jobs(),
            per_host: default_per_host(),
            load_average: None,
            keep_going: false,
            dry_run: false,
            oneshot: false,
            run_tests: false,
        }
    }
}

/// Final execution state of one planned action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExecItemOutcome {
    /// Planned during a `--dry-run`.
    Planned,
    /// Fetched only (stopped before build/merge).
    Fetched,
    /// Built only (stopped before merge).
    Built,
    /// Built (or downloaded as binpkg) and merged to the target root.
    Merged,
    /// Removed from the target root.
    Unmerged,
    /// Skipped (e.g. upstream dependency failed under `--keep-going`).
    Skipped,
    /// Failed during pretend, fetch, build, merge, or unmerge.
    Failed,
}

/// Per-action execution outcome.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecItemReport {
    /// Action source / operation type.
    pub kind: ActionKind,
    /// Target `category/package-version`.
    pub cpv: String,
    /// Target `SLOT`.
    pub slot: String,
    /// Final execution outcome.
    pub outcome: ExecItemOutcome,
    /// Whether this action required a `merge-wait` drain barrier.
    #[serde(default)]
    pub barrier: bool,
    /// Build log file path, when a build subprocess ran.
    #[serde(default)]
    pub log_path: Option<PathBuf>,
    /// Wall-clock duration for this action (ms).
    #[serde(default)]
    pub elapsed_ms: u64,
    /// Human-readable error, skip reason, or status detail.
    #[serde(default)]
    pub message: Option<String>,
}

/// Aggregate counts and wall timing for an execution wave.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecSummary {
    /// Actions planned (`--dry-run`).
    #[serde(default)]
    pub planned: usize,
    /// Actions merged.
    #[serde(default)]
    pub merged: usize,
    /// Actions unmerged.
    #[serde(default)]
    pub unmerged: usize,
    /// Actions skipped.
    #[serde(default)]
    pub skipped: usize,
    /// Actions failed.
    #[serde(default)]
    pub failed: usize,
    /// Total wave wall time (ms).
    #[serde(default)]
    pub elapsed_ms: u64,
}

/// Result of one `mortis weave` execution wave (`schema_version = 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecReport {
    /// Must equal [`SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Whether the wave ran in `--dry-run` mode.
    #[serde(default)]
    pub dry_run: bool,
    /// Per-action outcomes.
    #[serde(default)]
    pub items: Vec<ExecItemReport>,
    /// Aggregate summary counts and timing.
    #[serde(default)]
    pub summary: ExecSummary,
    /// True if execution aborted early (signal or fatal error).
    #[serde(default)]
    pub aborted: bool,
}

impl ExecReport {
    /// Parses and schema-checks a JSON execution report.
    pub fn from_json(text: &str) -> Result<Self, PlanError> {
        let report: Self = serde_json::from_str(text).map_err(PlanError::Json)?;
        if report.schema_version != SCHEMA_VERSION {
            return Err(PlanError::Schema {
                found: report.schema_version,
            });
        }
        Ok(report)
    }

    /// True when the wave was not aborted and no action failed.
    pub fn is_success(&self) -> bool {
        !self.aborted
            && self.summary.failed == 0
            && self
                .items
                .iter()
                .all(|item| item.outcome != ExecItemOutcome::Failed)
    }
}
