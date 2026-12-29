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

impl ExecOptions {
    /// Validates concurrency limits and optional load-average threshold.
    ///
    /// Rejects `jobs == 0`, `fetch_jobs == 0`, `per_host == 0`, and non-finite
    /// (`NaN`/`±inf`) or non-positive (`<= 0.0`) `load_average` values.
    pub fn validate(&self) -> Result<(), PlanError> {
        if self.jobs == 0 {
            return Err(PlanError::Source("exec options: jobs must be >= 1".into()));
        }
        if self.fetch_jobs == 0 {
            return Err(PlanError::Source(
                "exec options: fetch_jobs must be >= 1".into(),
            ));
        }
        if self.per_host == 0 {
            return Err(PlanError::Source(
                "exec options: per_host must be >= 1".into(),
            ));
        }
        if let Some(load) = self.load_average
            && (!load.is_finite() || load <= 0.0)
        {
            return Err(PlanError::Source(
                "exec options: load_average must be a positive finite number".into(),
            ));
        }
        Ok(())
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
    /// Source ebuild build phase duration (ms), when a build subprocess ran
    /// separately from merge.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_elapsed_ms: Option<u64>,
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

/// Collected `elog`/`ewarn`/`eerror` messages emitted for one package during
/// a wave.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ElogEntry {
    /// Package `category/package-version` that emitted the messages.
    pub cpv: String,
    /// Individual elog lines in emission order (e.g. `"  * [WARN] ..."`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub messages: Vec<String>,
}

/// Shared libraries preserved for an owning package so existing consumers keep
/// linking until `mortis @preserved-rebuild` runs.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PreservedLib {
    /// Owning package `category/package-version` (or `cat/pkg:slot`).
    pub cpv: String,
    /// Preserved shared-library paths under the target root.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub paths: Vec<String>,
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
    /// Per-package `elog`/`ewarn`/`eerror` blocks collected across the wave.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub elogs: Vec<ElogEntry>,
    /// Exact `CONFIG_PROTECT` (`._cfgNNNN_*`) paths needing `dispatch-conf` or
    /// `etc-update`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protected_files: Vec<String>,
    /// Preserved shared libraries recorded for `mortis @preserved-rebuild`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preserved_libs: Vec<PreservedLib>,
    /// `@world` recording and deselection notices produced during wave
    /// finalization.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub world_notices: Vec<String>,
    /// Canonical atoms ensured in `<eroot>/var/lib/portage/world` by
    /// `finalize_wave()` for merged explicit targets (whether newly added or
    /// already present in `@world`, deduplicated).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recorded_world: Vec<String>,
    /// Exact `@world` atoms actually removed from `<eroot>/var/lib/portage/world`
    /// on disk by `finalize_wave()`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deselected_world: Vec<String>,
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
