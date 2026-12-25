//! `ResolveRequest` / `ResolvePlan`: Phase 2 wire contract for `mortis resolve`.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::{PlanError, SCHEMA_VERSION};

fn is_false(value: &bool) -> bool {
    !*value
}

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
    /// `--rebuilt-binaries[=y|n]` (`None` = Portage default: enabled for `-uDK`/`-uDG`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rebuilt_binaries: Option<bool>,
    /// `--binpkg-changed-deps[=y|n]` (`None` = Portage default: enabled unless `--usepkgonly`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binpkg_changed_deps: Option<bool>,
    /// `-1` / `--oneshot`.
    #[serde(default)]
    pub oneshot: bool,
    /// `-e` / `--emptytree`.
    #[serde(default)]
    pub empty_tree: bool,
    /// `--dynamic-deps=y|n`: substitute live repository cache dependencies onto
    /// installed VDB packages while preserving built `:=` sub-slot atoms
    /// (default `false` for resolve/weave/upgrade).
    #[serde(default, skip_serializing_if = "is_false")]
    pub dynamic_deps: bool,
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

/// Portage keyword/unmask badge rendered in the action bracket (`~`/`#`/`*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeywordTag {
    /// Accepted via testing keyword (`~arch`), rendered as `~`.
    Testing,
    /// Matched `package.mask` and explicitly unmasked, rendered as `#`.
    Unmasked,
    /// Accepted via `**` (missing keyword), rendered as `*`.
    MissingKeyword,
}

/// Dependency or blocker class on a [`PlannedDep`] edge in the solved DAG.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DepEdgeKind {
    /// Build-time host dependency (`BDEPEND`).
    Bdepend,
    /// Build-time target dependency (`DEPEND`).
    Depend,
    /// Install-time host dependency (`IDEPEND`).
    Idepend,
    /// Runtime dependency (`RDEPEND`).
    Rdepend,
    /// Post-merge dependency (`PDEPEND`).
    Pdepend,
    /// Hard blocker (`!!`).
    HardBlocker,
    /// Soft blocker (`!`).
    SoftBlocker,
}

/// One typed dependency/blocker edge from an action to another action in
/// [`ResolvePlan::actions`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlannedDep {
    /// Index of the target action inside [`ResolvePlan::actions`].
    pub target_index: usize,
    /// Portage dependency or blocker class.
    pub kind: DepEdgeKind,
    /// Whether an already-installed VDB package currently satisfies this edge.
    #[serde(default)]
    pub satisfied_by_vdb: bool,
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
    /// Replaced installed package's repository, if any.
    #[serde(default)]
    pub old_repo: Option<String>,
    /// Target `SLOT`.
    pub slot: String,
    /// Target `SUBSLOT`, when present.
    #[serde(default)]
    pub subslot: Option<String>,
    /// Source repository name.
    #[serde(default)]
    pub repo: Option<String>,
    /// Originating binhost name for binary packages (`None` for ebuilds or
    /// local `$PKGDIR`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binhost: Option<String>,
    /// True when this binary package comes from a remote binhost rather than
    /// local `$PKGDIR`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_remote_binpkg: bool,
    /// Binary package `BUILD_ID`, when applicable.
    #[serde(default)]
    pub build_id: Option<u64>,
    /// Effective USE flags and diffs against installed state.
    #[serde(default)]
    pub use_flags: Vec<UseFlagState>,
    /// Estimated download size in bytes.
    #[serde(default)]
    pub download_size: u64,
    /// Keyword/unmask badge (`~`, `#`, `*`) matching Portage's action column.
    #[serde(default)]
    pub keyword_tag: Option<KeywordTag>,
    /// True if the package is in `@world` (`@selected ∪ @system ∪ @profile`) or
    /// an explicit target.
    #[serde(default)]
    pub in_world: bool,
    /// True if the package is in `@system` (also drives Phase 3A `merge-wait`).
    #[serde(default)]
    pub in_system: bool,
    /// Ebuild `DEFINED_PHASES` (e.g. `["pretend", "compile", "install"]`).
    #[serde(default)]
    pub defined_phases: Vec<String>,
    /// Absolute `.ebuild` path for source builds (`ebuild <path> ...`).
    #[serde(default)]
    pub ebuild_path: Option<PathBuf>,
    /// Solved 5-class dependency and blocker edges into [`ResolvePlan::actions`].
    #[serde(default)]
    pub deps: Vec<PlannedDep>,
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

/// A copy-pasteable Portage configuration entry suggested to resolve an UNSAT
/// conflict (e.g. a line for `/etc/portage/package.accept_keywords`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ConfigFixHint {
    /// Target Portage config path (e.g. `"/etc/portage/package.accept_keywords"`).
    pub file: String,
    /// Exact configuration line to append (e.g. `"=app-i18n/librime-1.18.0 ~amd64"`).
    pub line: String,
    /// Optional short explanation of why this entry resolves the conflict.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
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
    /// Optional structured copy-pasteable Portage configuration fixes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config_fixes: Vec<ConfigFixHint>,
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

/// A higher visible version that was skipped during `-u` because its
/// dependencies could not be satisfied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedUpdate {
    /// `category/package:slot` whose update was skipped.
    pub cp_slot: String,
    /// Currently selected (installed) CPV.
    pub selected: String,
    /// Higher visible CPV that was skipped.
    pub skipped: String,
    /// Concise summary reason (e.g. `"unsatisfied dependencies"`).
    pub reason: String,
    /// Failing dependency atom string, if identified.
    #[serde(default)]
    pub required_atom: Option<String>,
    /// Candidate rejection details (e.g. masked by keyword/mask/license).
    #[serde(default)]
    pub candidates: Vec<String>,
}

/// Upstream sub-slot change that triggered one or more [`ChangeKind::SlotRebuild`]
/// actions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RebuildCause {
    /// Triggering upstream CPV (e.g. `app-i18n/opencc-1.4.2`).
    pub trigger_cpv: String,
    /// Triggering `slot/subslot` (e.g. `0/1.4`).
    pub trigger_slot: String,
    /// Rebuilt consumer CPVs.
    #[serde(default)]
    pub rebuilt: Vec<String>,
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
    /// Higher visible updates skipped due to unsatisfied dependencies.
    #[serde(default)]
    pub skipped_updates: Vec<SkippedUpdate>,
    /// Upstream sub-slot changes causing [`ChangeKind::SlotRebuild`] actions.
    #[serde(default)]
    pub rebuild_causes: Vec<RebuildCause>,
    /// Active `USE_EXPAND` variable names (e.g. `L10N`, `PYTHON_TARGETS`) for
    /// Portage-style grouped USE rendering.
    #[serde(default)]
    pub use_expand: Vec<String>,
    /// Active `USE_EXPAND_HIDDEN` variable names (hidden unless a flag changed).
    #[serde(default)]
    pub use_expand_hidden: Vec<String>,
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
