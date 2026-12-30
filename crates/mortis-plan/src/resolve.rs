//! `ResolveRequest` / `ResolvePlan`: Phase 2 wire contract for `mortis resolve`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::{AutounmaskPolicy, EffectiveAutounmaskPolicy, PlanError, SCHEMA_VERSION};

const fn default_true() -> bool {
    true
}

fn is_true(value: &bool) -> bool {
    *value
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Input parameters to a dependency resolution run (mirrors emerge flags).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// `--newrepo`: rebuild when the preferred repository changes.
    #[serde(default, skip_serializing_if = "is_false")]
    pub newrepo: bool,
    /// `-U` / `--changed-use`.
    #[serde(default)]
    pub changed_use: bool,
    /// `--changed-deps`: rebuild installed packages whose effective dependencies
    /// differ from the live repository ebuild.
    #[serde(default, skip_serializing_if = "is_false")]
    pub changed_deps: bool,
    /// `--complete-graph[=y|n]`: include reverse dependencies of updated
    /// packages in the calculation (`None` = Portage default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub complete_graph: Option<bool>,
    /// `--selective[=y|n]`: avoid reinstalling already-installed targets
    /// (`None` = Portage default).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selective: Option<bool>,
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
    /// (default `true`, matching Portage 3.0.83).
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub dynamic_deps: bool,
    /// `--autounmask-license[=y|n]`: `None` or `Some(true)` allows license
    /// changes in [`ConflictReport::config_changes`]; `Some(false)` withholds
    /// them and sets [`ConflictReport::withheld_license_conflict`] when a
    /// required candidate needs a license change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub autounmask_license: Option<bool>,
    /// Full `--autounmask*` solver policy flags (`--autounmask`,
    /// `--autounmask-keep-masks`, `--autounmask-keep-keywords`,
    /// `--autounmask-use`, `--autounmask-license`,
    /// `--autounmask-unrestricted-atoms`, `--autounmask-backtrack`).
    #[serde(default, skip_serializing_if = "AutounmaskPolicy::is_default")]
    pub autounmask: AutounmaskPolicy,
    /// `--exclude <ATOM>` package atoms excluded from being merged/rebuilt.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude: Vec<String>,
    /// `--usepkg-exclude <ATOM>` package atoms for which binary packages are ignored.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub usepkg_exclude: Vec<String>,
    /// `--usepkg-include <ATOM>` package atoms for which binary packages are allowed
    /// (when non-empty, non-matching binary packages are ignored).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub usepkg_include: Vec<String>,
    /// `--getbinpkg-exclude <ATOM>` package atoms for which remote binary packages
    /// are ignored (local `$PKGDIR` binary packages remain eligible).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub getbinpkg_exclude: Vec<String>,
    /// `--getbinpkg-include <ATOM>` package atoms for which remote binary packages
    /// are allowed (when non-empty, non-matching remote binary packages are ignored;
    /// local `$PKGDIR` binary packages remain eligible).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub getbinpkg_include: Vec<String>,
    /// `--usepkg-exclude-live[=y|n]`: exclude binary packages with `PROPERTIES=live`
    /// (`None` = Portage default: disabled).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usepkg_exclude_live: Option<bool>,
    /// `--verbose-conflicts`: emit full expanded conflict and skipped-update
    /// candidate diagnostics without truncation.
    #[serde(default, skip_serializing_if = "is_false")]
    pub verbose_conflicts: bool,
}

impl Default for ResolveRequest {
    fn default() -> Self {
        Self {
            targets: Vec::new(),
            update: false,
            deep: false,
            newuse: false,
            newrepo: false,
            changed_use: false,
            changed_deps: false,
            complete_graph: None,
            selective: None,
            with_bdeps: None,
            noreplace: false,
            changed_slot: false,
            usepkg: false,
            getbinpkg: false,
            usepkgonly: false,
            binpkg_respect_use: None,
            rebuilt_binaries: None,
            binpkg_changed_deps: None,
            oneshot: false,
            empty_tree: false,
            dynamic_deps: true,
            autounmask_license: None,
            autounmask: AutounmaskPolicy::default(),
            exclude: Vec::new(),
            usepkg_exclude: Vec::new(),
            usepkg_include: Vec::new(),
            getbinpkg_exclude: Vec::new(),
            getbinpkg_include: Vec::new(),
            usepkg_exclude_live: None,
            verbose_conflicts: false,
        }
    }
}

impl ResolveRequest {
    /// Computes effective autounmask permissions for this request.
    pub fn effective_autounmask_policy(&self) -> EffectiveAutounmaskPolicy {
        self.autounmask
            .effective(self.autounmask_license, self.binpkg_respect_use)
    }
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

/// One structured Portage configuration change proposed for `--autounmask-write`
/// or delegated to a `config-writer` lifecycle hook (`docs/HOOKS.md` §3.4.2).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ConfigChange {
    /// Unmask `atom` in `package.unmask`.
    Unmask {
        /// Valid whitespace-free Portage `package.*` atom.
        atom: String,
        /// Optional concise explanation of why this entry is needed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Accept a single PMS keyword token for `atom` in `package.accept_keywords`.
    Keyword {
        /// Valid whitespace-free Portage `package.*` atom.
        atom: String,
        /// Single PMS keyword token (e.g. `"~amd64"`, `"**"`).
        keyword: String,
        /// Optional concise explanation of why this entry is needed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Accept required license token(s) or `@GROUP` token(s) for `atom` in
    /// `package.license`.
    License {
        /// Valid whitespace-free Portage `package.*` atom.
        atom: String,
        /// Non-empty sorted license names or `@GROUP` tokens.
        licenses: Vec<String>,
        /// Optional concise explanation of why this entry is needed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
    /// Apply USE flag token(s) (`"flag"` or `"-flag"`) for `atom` in `package.use`.
    Use {
        /// Valid whitespace-free Portage `package.*` atom.
        atom: String,
        /// Non-empty sorted USE flag tokens (`"flag"` to enable, `"-flag"` to disable).
        flags: Vec<String>,
        /// Optional concise explanation of why this entry is needed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reason: Option<String>,
    },
}

impl ConfigChange {
    /// Deterministic kind rank defined by `docs/HOOKS.md` §3.4.2:
    /// `Unmask` (`0`), `Keyword` (`1`), `License` (`2`), `Use` (`3`).
    pub const fn kind_rank(&self) -> u8 {
        match self {
            Self::Unmask { .. } => 0,
            Self::Keyword { .. } => 1,
            Self::License { .. } => 2,
            Self::Use { .. } => 3,
        }
    }

    /// Target Portage `package.*` atom for this change.
    pub fn atom(&self) -> &str {
        match self {
            Self::Unmask { atom, .. }
            | Self::Keyword { atom, .. }
            | Self::License { atom, .. }
            | Self::Use { atom, .. } => atom.as_str(),
        }
    }
}

/// Contradictory USE flag requirements merged for the same atom (both `flag`
/// and `-flag`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UseContradiction {
    /// Atom whose merged USE changes contradict each other.
    pub atom: String,
    /// Bare USE flag name (without leading `-`) required both enabled and disabled.
    pub flag: String,
}

impl fmt::Display for UseContradiction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "contradictory USE flags for {}: both '{}' and '-{}' required",
            self.atom, self.flag, self.flag
        )
    }
}

impl std::error::Error for UseContradiction {}

fn merge_reasons(reasons: BTreeSet<String>) -> Option<String> {
    if reasons.is_empty() {
        None
    } else {
        Some(reasons.into_iter().collect::<Vec<_>>().join("; "))
    }
}

fn push_reason(reasons: &mut BTreeSet<String>, reason: Option<String>) {
    if let Some(r) = reason {
        let trimmed = r.trim();
        if !trimmed.is_empty() {
            reasons.insert(trimmed.to_owned());
        }
    }
}

/// Normalizes a list of [`ConfigChange`] entries per `docs/HOOKS.md` §3.4.2:
///
/// 1. Merges same-atom `Use` entries (deduplicated, lexicographically sorted
///    `flags`) and same-atom `License` entries (deduplicated, lexicographically
///    sorted `licenses`), and deduplicates identical `Unmask` / `Keyword` entries.
/// 2. Rejects merged `Use` changes for the same atom that require both `flag`
///    and `-flag` with [`UseContradiction`].
/// 3. Sorts deterministically by `(kind_rank, atom, ...)`.
pub fn normalize_config_changes(
    changes: Vec<ConfigChange>,
) -> Result<Vec<ConfigChange>, UseContradiction> {
    let mut unmasks: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut keywords: BTreeMap<(String, String), BTreeSet<String>> = BTreeMap::new();
    let mut licenses: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();
    let mut uses: BTreeMap<String, (BTreeSet<String>, BTreeSet<String>)> = BTreeMap::new();

    for change in changes {
        match change {
            ConfigChange::Unmask { atom, reason } => {
                push_reason(unmasks.entry(atom).or_default(), reason);
            }
            ConfigChange::Keyword {
                atom,
                keyword,
                reason,
            } => {
                push_reason(keywords.entry((atom, keyword)).or_default(), reason);
            }
            ConfigChange::License {
                atom,
                licenses: lics,
                reason,
            } => {
                let entry = licenses.entry(atom).or_default();
                for lic in lics {
                    if !lic.is_empty() {
                        entry.0.insert(lic);
                    }
                }
                push_reason(&mut entry.1, reason);
            }
            ConfigChange::Use {
                atom,
                flags,
                reason,
            } => {
                let entry = uses.entry(atom).or_default();
                for flag in flags {
                    if !flag.is_empty() {
                        entry.0.insert(flag);
                    }
                }
                push_reason(&mut entry.1, reason);
            }
        }
    }

    for (atom, (flags, _)) in &uses {
        let mut enabled = BTreeSet::new();
        let mut disabled = BTreeSet::new();
        for flag in flags {
            if let Some(bare) = flag.strip_prefix('-') {
                disabled.insert(bare);
            } else {
                enabled.insert(flag.strip_prefix('+').unwrap_or(flag.as_str()));
            }
        }
        if let Some(conflict) = enabled.intersection(&disabled).next() {
            return Err(UseContradiction {
                atom: atom.clone(),
                flag: (*conflict).to_owned(),
            });
        }
    }

    let mut out = Vec::with_capacity(unmasks.len() + keywords.len() + licenses.len() + uses.len());
    for (atom, reasons) in unmasks {
        out.push(ConfigChange::Unmask {
            atom,
            reason: merge_reasons(reasons),
        });
    }
    for ((atom, keyword), reasons) in keywords {
        out.push(ConfigChange::Keyword {
            atom,
            keyword,
            reason: merge_reasons(reasons),
        });
    }
    for (atom, (lics, reasons)) in licenses {
        if !lics.is_empty() {
            out.push(ConfigChange::License {
                atom,
                licenses: lics.into_iter().collect(),
                reason: merge_reasons(reasons),
            });
        }
    }
    for (atom, (flags, reasons)) in uses {
        if !flags.is_empty() {
            out.push(ConfigChange::Use {
                atom,
                flags: flags.into_iter().collect(),
                reason: merge_reasons(reasons),
            });
        }
    }
    Ok(out)
}

/// Alternative branches from an ebuild's `|| ( LicA LicB )` license group when
/// `--autounmask-write` selected one deterministic branch (`docs/HOOKS.md` §4.1).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct LicenseAlternative {
    /// Target Portage atom whose `LICENSE` contained the disjunction.
    pub atom: String,
    /// Deterministic branch chosen for [`ConfigChange::License`].
    pub chosen: Vec<String>,
    /// Candidate branches from the `|| ( ... )` group so CLI prompts can warn
    /// prominently about alternative license choices.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternatives: Vec<Vec<String>>,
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
    /// Structured configuration changes eligible for `--autounmask-write` or
    /// `config-writer` delegation.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub config_changes: Vec<ConfigChange>,
    /// True when a top-level conjunctive root conflict (`Missing`, `Blocker`,
    /// `Cycle`, or unfixable `SlotConflict`) guarantees the transaction will
    /// remain UNSAT even if [`Self::config_changes`] are applied.
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_unfixable_conjunctive: bool,
    /// True when `--autounmask-license=n` withheld a required `license` change
    /// for a candidate, making the conflict unfixable by automated writes.
    #[serde(default, skip_serializing_if = "is_false")]
    pub withheld_license_conflict: bool,
    /// `|| ( ... )` license disjunction alternatives encountered while
    /// synthesizing [`Self::config_changes`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub license_alternatives: Vec<LicenseAlternative>,
}

impl ConflictReport {
    /// True when [`Self::config_changes`] is non-empty and neither a top-level
    /// conjunctive unfixable conflict nor a withheld license requirement blocks
    /// automated `--autounmask-write` recovery.
    pub fn is_purely_fixable(&self) -> bool {
        !self.config_changes.is_empty()
            && !self.has_unfixable_conjunctive
            && !self.withheld_license_conflict
    }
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

/// Target of a [`NomergeDep`] edge emitted by an unchanged installed VDB
/// context package in [`ResolvePlan::nomerge_nodes`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(
    tag = "target_kind",
    content = "target_index",
    rename_all = "snake_case"
)]
pub enum NomergeTarget {
    /// Index into [`ResolvePlan::actions`].
    Action(usize),
    /// Index into [`ResolvePlan::nomerge_nodes`].
    Nomerge(usize),
}

/// One dependency edge from an unchanged installed [`NomergeNode`] toward
/// either a planned action or another bridging [`NomergeNode`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NomergeDep {
    /// Destination node (either an action index or another nomerge node index).
    #[serde(flatten)]
    pub target: NomergeTarget,
    /// Portage dependency class.
    pub kind: DepEdgeKind,
    /// True when `--dynamic-deps=n` is active, a live repository ebuild exists
    /// for the parent VDB package, and that live ebuild no longer declares a
    /// matching active dependency on the child (stale VDB metadata only).
    #[serde(default, skip_serializing_if = "is_false")]
    pub vdb_only: bool,
}

/// An unchanged installed VDB package included solely as a `[nomerge     ]`
/// context parent in `-t` / `--tree` views so pulled non-root actions are not
/// rendered as unattributed top-level orphans.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NomergeNode {
    /// Installed `category/package-version`.
    pub cpv: String,
    /// Installed `SLOT`.
    pub slot: String,
    /// Installed `SUBSLOT`, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subslot: Option<String>,
    /// Owning repository recorded in VDB (empty if unknown).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub repo: String,
    /// True if the package belongs to `@world` (`@selected ∪ @system ∪ @profile`).
    #[serde(default, skip_serializing_if = "is_false")]
    pub in_world: bool,
    /// True if the package belongs to `@system`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub in_system: bool,
    /// Outgoing dependency edges toward bridging nomerge nodes or planned actions.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deps: Vec<NomergeDep>,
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
    /// Minimal unchanged installed VDB parent chains bridging `@world`/requested
    /// roots to non-root planned actions for `-t` / `--tree` `[nomerge]` display.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nomerge_nodes: Vec<NomergeNode>,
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
    /// True when `--autounmask-write` applied one or more configuration changes
    /// before producing this plan.
    #[serde(default, skip_serializing_if = "is_false")]
    pub autounmask_applied: bool,
    /// Cumulative configuration changes applied across `--autounmask-write`
    /// rounds prior to emitting this plan.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub applied_changes: Vec<ConfigChange>,
}

impl ResolvePlan {
    /// Parses, schema-checks, and structurally validates a JSON resolution plan.
    pub fn from_json(text: &str) -> Result<Self, PlanError> {
        let plan: Self = serde_json::from_str(text).map_err(PlanError::Json)?;
        if plan.schema_version != SCHEMA_VERSION {
            return Err(PlanError::Schema {
                found: plan.schema_version,
            });
        }
        plan.validate()?;
        Ok(plan)
    }

    /// Validates structural invariants of this resolution plan:
    /// status/conflict consistency, in-bounds dependency indices, absence of
    /// self-loops, and DAG acyclicity across both `actions` and `nomerge_nodes`.
    pub fn validate(&self) -> Result<(), PlanError> {
        match self.status {
            ResolveStatus::Resolved => {
                if self.conflict.is_some() {
                    return Err(PlanError::Source(
                        "resolved plan must not carry a conflict report".into(),
                    ));
                }
            }
            ResolveStatus::Unsat => {
                if self.conflict.is_none() {
                    return Err(PlanError::Source(
                        "unsat plan must include a conflict report".into(),
                    ));
                }
                if !self.actions.is_empty() {
                    return Err(PlanError::Source(
                        "unsat plan must not contain planned actions".into(),
                    ));
                }
            }
        }

        let n = self.actions.len();
        let mut action_adj = vec![Vec::new(); n];
        for (i, action) in self.actions.iter().enumerate() {
            for dep in &action.deps {
                if dep.target_index >= n {
                    return Err(PlanError::Source(format!(
                        "action {i} ({}) has out-of-bounds target_index {} (actions len {n})",
                        action.cpv, dep.target_index
                    )));
                }
                if dep.target_index == i {
                    return Err(PlanError::Source(format!(
                        "action {i} ({}) has a self-loop dependency",
                        action.cpv
                    )));
                }
                action_adj[i].push(dep.target_index);
            }
        }
        if has_cycle(&action_adj) {
            return Err(PlanError::Source(
                "resolved plan action dependency graph contains a cycle".into(),
            ));
        }

        let m = self.nomerge_nodes.len();
        let mut nomerge_adj = vec![Vec::new(); m];
        for (i, node) in self.nomerge_nodes.iter().enumerate() {
            for dep in &node.deps {
                match dep.target {
                    NomergeTarget::Action(idx) => {
                        if idx >= n {
                            return Err(PlanError::Source(format!(
                                "nomerge node {i} ({}) targets out-of-bounds action {idx} (actions len {n})",
                                node.cpv
                            )));
                        }
                    }
                    NomergeTarget::Nomerge(idx) => {
                        if idx >= m {
                            return Err(PlanError::Source(format!(
                                "nomerge node {i} ({}) targets out-of-bounds nomerge node {idx} (nomerge_nodes len {m})",
                                node.cpv
                            )));
                        }
                        if idx == i {
                            return Err(PlanError::Source(format!(
                                "nomerge node {i} ({}) has a self-loop dependency",
                                node.cpv
                            )));
                        }
                        nomerge_adj[i].push(idx);
                    }
                }
            }
        }
        if has_cycle(&nomerge_adj) {
            return Err(PlanError::Source(
                "resolved plan nomerge_nodes graph contains a cycle".into(),
            ));
        }

        Ok(())
    }

    /// True when resolution succeeded without an UNSAT conflict.
    pub fn is_resolved(&self) -> bool {
        self.status == ResolveStatus::Resolved
    }
}

/// Returns `true` if the directed graph `adj` (`u -> v` for `v in adj[u]`)
/// contains any cycle.
pub(crate) fn has_cycle(adj: &[Vec<usize>]) -> bool {
    let n = adj.len();
    let mut indegree = vec![0usize; n];
    for edges in adj {
        for &v in edges {
            indegree[v] += 1;
        }
    }
    let mut queue: VecDeque<usize> = (0..n).filter(|&i| indegree[i] == 0).collect();
    let mut visited = 0usize;
    while let Some(u) = queue.pop_front() {
        visited += 1;
        for &v in &adj[u] {
            indegree[v] -= 1;
            if indegree[v] == 0 {
                queue.push_back(v);
            }
        }
    }
    visited < n
}
