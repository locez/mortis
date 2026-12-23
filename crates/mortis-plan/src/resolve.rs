//! `ResolveRequest` / `ResolvePlan`: Phase 2 wire contract for `mortis resolve`.

use serde::{Deserialize, Serialize};

use crate::{PlanError, SCHEMA_VERSION};

/// Input parameters to a dependency resolution run (mirrors emerge flags).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveRequest {
    /// Atoms or sets to resolve (e.g. `@world`, `dev-libs/openssl`).
    #[serde(default)]
    pub targets: Vec<String>,
    /// `-u` / `--update`.
    #[serde(default)]
    pub update: bool,
    /// `-D` / `--deep`.
    #[serde(default)]
    pub deep: bool,
    /// `-N` / `--newuse`.
    #[serde(default)]
    pub newuse: bool,
    /// `-U` / `--changed-use`.
    #[serde(default)]
    pub changed_use: bool,
    /// `--with-bdeps=y|n` (`None` = Portage default).
    #[serde(default)]
    pub with_bdeps: Option<bool>,
    /// `--noreplace`.
    #[serde(default)]
    pub noreplace: bool,
    /// `--changed-slot`.
    #[serde(default)]
    pub changed_slot: bool,
    /// `-k` / `--usepkg`.
    #[serde(default)]
    pub usepkg: bool,
    /// `-g` / `--getbinpkg`.
    #[serde(default)]
    pub getbinpkg: bool,
    /// `-G` / `--usepkgonly`.
    #[serde(default)]
    pub usepkgonly: bool,
    /// `--binpkg-respect-use=y|n` (`None` = Portage default).
    #[serde(default)]
    pub binpkg_respect_use: Option<bool>,
    /// `-1` / `--oneshot`.
    #[serde(default)]
    pub oneshot: bool,
    /// `-e` / `--emptytree`.
    #[serde(default)]
    pub empty_tree: bool,
}

/// Overall outcome of dependency resolution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolveStatus {
    /// A consistent merge plan was produced.
    Resolved,
    /// Constraints are unsatisfiable (see [`ResolvePlan::conflict`]).
    Unsat,
}

/// Source / operation type of a planned action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ActionKind {
    /// Source ebuild merge.
    Ebuild,
    /// Binary package merge (local or remote).
    Binpkg,
    /// Package removal (e.g. resolving a blocker).
    Uninstall,
}

/// Transition relative to any installed package in the same slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeKind {
    /// Newly installed package (no prior version in any slot).
    New,
    /// Higher version replacing an installed version in the same slot.
    Upgrade,
    /// Lower version replacing an installed version in the same slot.
    Downgrade,
    /// Same version re-merged (e.g. USE change or explicit target).
    Reinstall,
    /// New slot installed alongside an existing slot.
    NewSlot,
    /// Rebuild triggered by a sub-slot (`:=`) change.
    SlotRebuild,
    /// Removal of an installed package.
    Uninstall,
}

/// Effective state and diff annotation for one USE flag on a planned action.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UseFlagState {
    /// Flag name without `+`/`-` prefix.
    pub name: String,
    /// Whether the flag is enabled.
    pub enabled: bool,
    /// Differs from the currently installed package's `USE` (`*`).
    #[serde(default)]
    pub changed: bool,
    /// Newly added to `IUSE` since the installed package (`%`).
    #[serde(default)]
    pub added: bool,
    /// Removed from `IUSE` since the installed package (`%`).
    #[serde(default)]
    pub removed: bool,
    /// Forced by profile or `package.use.force`.
    #[serde(default)]
    pub forced: bool,
    /// Masked by profile or `package.use.mask`.
    #[serde(default)]
    pub masked: bool,
}

/// One action in topological execution order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedAction {
    /// Source / operation type.
    pub kind: ActionKind,
    /// Transition relative to installed state.
    pub change: ChangeKind,
    /// Target `category/package-version`.
    pub cpv: String,
    /// Replaced installed CPV, if any.
    #[serde(default)]
    pub old_cpv: Option<String>,
    /// Target `SLOT`.
    pub slot: String,
    /// Target `SUBSLOT`, when present.
    #[serde(default)]
    pub subslot: Option<String>,
    /// Repository or binhost name.
    #[serde(default)]
    pub repo: Option<String>,
    /// Binary package `BUILD_ID`, when applicable.
    #[serde(default)]
    pub build_id: Option<u64>,
    /// Effective USE flags and diffs against installed state.
    #[serde(default)]
    pub use_flags: Vec<UseFlagState>,
    /// Estimated download size in bytes.
    #[serde(default)]
    pub download_size: u64,
}

/// Severity of a Portage blocker atom.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockerKind {
    /// Soft blocker (`!`, `[blocks b]`).
    Soft,
    /// Hard blocker (`!!`, `[blocks B]`).
    Hard,
}

/// A blocker encountered in the merge plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedBlocker {
    /// Soft vs hard blocker.
    pub kind: BlockerKind,
    /// Blocker atom string (e.g. `!<dev-libs/foo-2`).
    pub atom: String,
    /// CPV declaring the blocker.
    pub owner: String,
    /// Blocked CPV(s).
    #[serde(default)]
    pub blocked: Vec<String>,
    /// Whether the plan resolves the blocker via upgrade/uninstall.
    #[serde(default)]
    pub resolved: bool,
}

/// Primary category of a resolution failure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictReason {
    /// Target or dependency has no matching package/version.
    Missing,
    /// Candidates masked by `package.mask`.
    Masked,
    /// Candidates rejected by `ACCEPT_KEYWORDS`.
    Keyword,
    /// Candidates rejected by `ACCEPT_LICENSE`.
    License,
    /// `REQUIRED_USE` or USE-dep mismatch.
    UseConflict,
    /// Slot or sub-slot (`:=`) conflict.
    SlotConflict,
    /// Unresolved soft or hard blocker.
    Blocker,
    /// Unbreakable dependency cycle during merge ordering.
    Cycle,
    /// General SAT unsatisfiability combining multiple causes.
    Unsatisfiable,
}

/// Structured explanation of an UNSAT or unorderable resolution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictReport {
    /// Structured conflict category.
    pub reason: ConflictReason,
    /// Concise one-line summary.
    pub summary: String,
    /// Human-readable explanation tree.
    pub explanation: String,
    /// Optional actionable hints.
    #[serde(default)]
    pub hints: Vec<String>,
}

/// Phase timing and dataset size telemetry.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolveStats {
    /// Time spent loading config, repos and VDB (ms).
    #[serde(default)]
    pub load_ms: u64,
    /// Time spent in SAT solving (ms).
    #[serde(default)]
    pub solve_ms: u64,
    /// Time spent ordering the dependency DAG (ms).
    #[serde(default)]
    pub order_ms: u64,
    /// Installed packages loaded from VDB.
    #[serde(default)]
    pub vdb_pkgs: usize,
    /// Repository/binhost candidate packages indexed.
    #[serde(default)]
    pub repo_pkgs: usize,
}

/// Result of one `mortis resolve` run (`schema_version = 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvePlan {
    /// Must equal [`SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Resolution status.
    pub status: ResolveStatus,
    /// Ordered actions (empty on UNSAT).
    #[serde(default)]
    pub actions: Vec<PlannedAction>,
    /// Blockers observed or resolved in the plan.
    #[serde(default)]
    pub blockers: Vec<PlannedBlocker>,
    /// Non-fatal warnings (e.g. skipped overlays, cycle relaxations).
    #[serde(default)]
    pub warnings: Vec<String>,
    /// Conflict details when [`Self::status`] is [`ResolveStatus::Unsat`].
    #[serde(default)]
    pub conflict: Option<ConflictReport>,
    /// Timing and scale statistics.
    #[serde(default)]
    pub stats: ResolveStats,
}

impl ResolvePlan {
    /// Parses and schema-checks a JSON resolution plan.
    pub fn from_json(text: &str) -> Result<Self, PlanError> {
        let plan: Self = serde_json::from_str(text).map_err(PlanError::Json)?;
        if plan.schema_version != SCHEMA_VERSION {
            return Err(PlanError::Schema {
                found: plan.schema_version,
            });
        }
        Ok(plan)
    }

    /// True when resolution succeeded without an UNSAT conflict.
    pub fn is_resolved(&self) -> bool {
        self.status == ResolveStatus::Resolved
    }
}
