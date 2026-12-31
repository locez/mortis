//! Pure installed-VDB disposition & replacement-trigger policy (`TRG-01..09`).
//!
//! Single source of truth for Portage `depgraph._want_update_pkg`,
//! `_select_pkg_from_installed`, and `--rebuilt-binaries` precedence, shared by
//! `build_pkg_slot_candidates`, `preferred_visible_subslot`, `sort_candidates`,
//! `is_vdb_force_rebuilt`, and `prune_speculative_rebuilds`.

use mortis_pms::Version;
use resolvo::SolvableId;

use crate::model::ExclusionTag;

/// Composable triggers explaining why non-VDB replacements outrank an
/// installed VDB package (`TRG-01`, `TRG-03..09`).
///
/// Multiple triggers may be active simultaneously — for example, under
/// `--newrepo -u`, `exact_origin` (`TRG-02`) and `upgrade_ver` (`TRG-07`)
/// compose so that if `exact_origin` fails SAT, a strictly higher version
/// still beats VDB while a same-version foreign repo does not.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct VdbTriggers {
    /// `TRG-01`: installed VDB failed visibility (allows downgrade `[UD]`).
    pub(crate) masked_downgrade: bool,
    /// `TRG-03..06`: USE/IUSE (`-N`/`-U`), `--changed-deps`, `--changed-slot`,
    /// or `FEATURES="buildpkg-proactive"` (`ver >= installed`).
    pub(crate) same_ver_rebuild: bool,
    /// `TRG-07`: strictly higher version available under `-u` (`ver > installed`).
    pub(crate) upgrade_ver: bool,
    /// `TRG-08`: rebuilt binary package (`--rebuilt-binaries`,
    /// `ver >= highest_visible_ebuild`).
    pub(crate) rebuilt_binpkg: bool,
    /// `TRG-09`: speculative `:=` sub-slot or `--rebuild-if-new-slot=y`
    /// rebuild (`ver >= installed`; revertible in `SOLVE-03` if dep held back).
    pub(crate) speculative_subslot: bool,
}

impl VdbTriggers {
    /// Returns `true` when no trigger is active.
    pub(crate) const fn is_empty(self) -> bool {
        !self.masked_downgrade
            && !self.same_ver_rebuild
            && !self.upgrade_ver
            && !self.rebuilt_binpkg
            && !self.speculative_subslot
    }
}

/// Canonical disposition for an installed VDB candidate (`TRG-01..09`).
///
/// Enforces the 4-level precedence contract in `docs/SEMANTICS.md` §4:
/// 1. Hard shield (`Keep`): CLI `--exclude` VDB exemption or partial
///    `--emptytree` kept-VDB guard (`is_emptytree_guard`).
/// 2. `ForceExclude(ExclusionTag::ForceRebuild)`: `--emptytree`
///    **unconditionally** (even when `!has_replacement`), and
///    `@preserved-rebuild` / unselective targets (`!is_selective`) when
///    `has_replacement`.
/// 3. `Keep` (fallback / scope cutoff): `!has_replacement`, beyond finite
///    `--deep=<N>` (except active `TRG-09`), or `!want_check` unless `TRG-09`.
/// 4. `PreferReplacement`: composable [`VdbTriggers`] + optional `TRG-02`
///    `exact_origin`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum VdbDisposition {
    /// Level 2: installed VDB is excluded upfront (`Candidates::excluded`).
    ForceExclude(ExclusionTag),
    /// Level 1 (hard shield) or Level 3 (fallback / scope cutoff / no trigger):
    /// installed VDB stays preferred.
    #[default]
    Keep,
    /// Level 4: at least one trigger or `TRG-02` origin switch prefers a
    /// non-VDB replacement over the installed VDB.
    PreferReplacement {
        /// Active composable triggers (`TRG-01`, `TRG-03..09`).
        triggers: VdbTriggers,
        /// `TRG-02`: under `--newrepo`, only this exact chosen `SolvableId`
        /// outranks VDB on origin alone.
        exact_origin: Option<SolvableId>,
    },
}

/// Inputs to Level 1 & Level 2 forced-exclusion evaluation (`TRG-01..09`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct VdbForceCtx {
    /// CLI `--exclude` VDB exemption (hard shield).
    pub(crate) vdb_cli_excluded: bool,
    /// Kept VDB pulled by `rdep_guard` under partial `--emptytree` (hard shield).
    pub(crate) is_emptytree_guard: bool,
    /// `--emptytree` (`-e`).
    pub(crate) empty_tree: bool,
    /// Slot targeted by `@preserved-rebuild`.
    pub(crate) is_preserved: bool,
    /// Slot from explicit CLI atom or rebuild set.
    pub(crate) is_reinstall_target: bool,
    /// Portage `selective` mode (`-n`/`-u`/`-N`/`-U`/etc.).
    pub(crate) is_selective: bool,
    /// Whether at least one visible non-VDB replacement exists in this slot.
    pub(crate) has_replacement: bool,
}

/// Full inputs to [`eval_vdb_disposition`] (`TRG-01..09`).
#[derive(Debug, Clone, Copy)]
pub(crate) struct VdbDispositionCtx {
    pub(crate) force: VdbForceCtx,
    /// Slot is a root target or `--deep` is active (`is_root || deep`).
    pub(crate) want_check: bool,
    /// Slot is within finite `--deep=<N>` depth (`true` when `deep_limit` is unset).
    pub(crate) within_deep_limit: bool,
    /// Top replacement has `version >= installed.version`.
    pub(crate) can_rebuild: bool,
    /// `TRG-01`: installed VDB failed visibility (`vdb_needs_visible_replacement`).
    pub(crate) masked_downgrade: bool,
    /// `TRG-02`: preferred origin-switch candidate under `--newrepo`.
    pub(crate) exact_origin: Option<SolvableId>,
    /// `TRG-03..06`: USE/IUSE (`-N`/`-U`), `--changed-deps`, `--changed-slot`,
    /// or `FEATURES="buildpkg-proactive"`.
    pub(crate) same_ver_rebuild: bool,
    /// `TRG-07`: `-u` with `top.version > installed.version`.
    pub(crate) upgrade_ver: bool,
    /// `TRG-08`: `--rebuilt-binaries` enabled and top replacement is a rebuilt binpkg.
    pub(crate) rebuilt_binpkg: bool,
    /// `TRG-09`: installed VDB has a pending `:=` sub-slot or new-slot upgrade.
    pub(crate) speculative_subslot: bool,
}

/// Candidate comparison payload passed to [`VdbDisposition::beats_vdb`].
#[derive(Debug, Clone, Copy)]
pub(crate) struct BeatsVdbQuery<'a> {
    pub(crate) cand_sid: Option<SolvableId>,
    pub(crate) cand_version: &'a Version,
    pub(crate) cand_is_binpkg: bool,
    pub(crate) cand_build_time: u64,
    pub(crate) vdb_version: &'a Version,
    pub(crate) vdb_build_time: u64,
    pub(crate) highest_visible_ebuild: Option<&'a Version>,
    pub(crate) rebuilt_binaries_timestamp: Option<u64>,
}

/// Evaluates Levels 1–2 (`Keep` hard shield vs `ForceExclude`) for an
/// installed VDB package.
///
/// Under `--emptytree`, returns `Some(ForceRebuild)` **unconditionally** even
/// when `!has_replacement`, guaranteeing SAT fails UNSAT instead of silently
/// keeping an installed VDB package.
pub(crate) const fn eval_vdb_force_exclude(ctx: &VdbForceCtx) -> Option<ExclusionTag> {
    if ctx.vdb_cli_excluded || ctx.is_emptytree_guard {
        return None;
    }
    if ctx.empty_tree {
        return Some(ExclusionTag::ForceRebuild { why: "--emptytree" });
    }
    if ctx.is_preserved && ctx.has_replacement {
        return Some(ExclusionTag::ForceRebuild {
            why: "@preserved-rebuild",
        });
    }
    if ctx.is_reinstall_target && !ctx.is_selective && ctx.has_replacement {
        return Some(ExclusionTag::ForceRebuild {
            why: "target without --noreplace",
        });
    }
    None
}

/// Evaluates the full 4-level [`VdbDisposition`] for an installed VDB package
/// (`TRG-01..09`, `docs/SEMANTICS.md` §4).
pub(crate) fn eval_vdb_disposition(ctx: &VdbDispositionCtx) -> VdbDisposition {
    // Level 1: Hard shield (`--exclude` VDB exemption or partial `--emptytree` guard).
    if ctx.force.vdb_cli_excluded || ctx.force.is_emptytree_guard {
        return VdbDisposition::Keep;
    }

    // Level 2: Forced exclusion (`--emptytree` unconditionally, others require replacement).
    if let Some(tag) = eval_vdb_force_exclude(&ctx.force) {
        return VdbDisposition::ForceExclude(tag);
    }

    // Level 3: No visible replacement -> keep installed VDB.
    if !ctx.force.has_replacement {
        return VdbDisposition::Keep;
    }

    // Level 3/4 scope cutoff: non-speculative triggers require `want_check && within_deep_limit`;
    // `TRG-09` (`speculative_subslot`) remains active whenever `can_rebuild`.
    let in_check_scope = ctx.want_check && ctx.within_deep_limit;
    let triggers = VdbTriggers {
        masked_downgrade: in_check_scope && ctx.masked_downgrade,
        same_ver_rebuild: in_check_scope && ctx.same_ver_rebuild && ctx.can_rebuild,
        upgrade_ver: in_check_scope && ctx.upgrade_ver,
        rebuilt_binpkg: in_check_scope && ctx.rebuilt_binpkg,
        speculative_subslot: ctx.speculative_subslot && ctx.can_rebuild,
    };
    let exact_origin = in_check_scope.then_some(ctx.exact_origin).flatten();

    if triggers.is_empty() && exact_origin.is_none() {
        VdbDisposition::Keep
    } else {
        VdbDisposition::PreferReplacement {
            triggers,
            exact_origin,
        }
    }
}

/// `TRG-08`: Portage `--rebuilt-binaries` + `--rebuilt-binaries-timestamp`
/// build-time predicate (`depgraph._want_update_pkg`).
///
/// - When `timestamp` is `Some(ts)`: strictly requires
///   `binpkg_bt > vdb_bt && binpkg_bt >= ts`.
/// - When `timestamp` is `None`: requires `binpkg_bt != 0 && binpkg_bt != vdb_bt`.
pub(crate) const fn binpkg_matches_rebuilt_time(
    binpkg_bt: u64,
    vdb_bt: u64,
    timestamp: Option<u64>,
) -> bool {
    match timestamp {
        Some(ts) => binpkg_bt > vdb_bt && binpkg_bt >= ts,
        None => binpkg_bt != 0 && binpkg_bt != vdb_bt,
    }
}

impl VdbDisposition {
    /// Returns `true` when `TRG-07` (`upgrade_ver`) is active on this VDB
    /// (used by post-solve `-u` skipped-update diagnostics).
    pub(crate) const fn prefers_upgrade_ver(&self) -> bool {
        matches!(
            self,
            Self::PreferReplacement { triggers, .. } if triggers.upgrade_ver
        )
    }

    /// Returns `true` when `TRG-02` (`exact_origin`, `--newrepo`) is active on
    /// this VDB.
    pub(crate) const fn prefers_exact_origin(&self) -> bool {
        matches!(
            self,
            Self::PreferReplacement {
                exact_origin: Some(_),
                ..
            }
        )
    }

    /// Returns `true` when `TRG-08` (`rebuilt_binpkg`) is active on this VDB.
    pub(crate) const fn prefers_rebuilt_binpkg(&self) -> bool {
        matches!(
            self,
            Self::PreferReplacement { triggers, .. } if triggers.rebuilt_binpkg
        )
    }

    /// Returns `true` when non-VDB replacement `q` outranks the installed VDB
    /// under this disposition (`TRG-01..09`).
    pub(crate) fn beats_vdb(&self, q: &BeatsVdbQuery<'_>) -> bool {
        match self {
            Self::Keep => false,
            Self::ForceExclude(_) => true,
            Self::PreferReplacement {
                triggers,
                exact_origin,
            } => {
                triggers.masked_downgrade
                    || (exact_origin.is_some() && *exact_origin == q.cand_sid)
                    || ((triggers.same_ver_rebuild || triggers.speculative_subslot)
                        && q.cand_version >= q.vdb_version)
                    || (triggers.upgrade_ver && q.cand_version > q.vdb_version)
                    || (triggers.rebuilt_binpkg
                        && q.cand_is_binpkg
                        && binpkg_matches_rebuilt_time(
                            q.cand_build_time,
                            q.vdb_build_time,
                            q.rebuilt_binaries_timestamp,
                        )
                        && q.highest_visible_ebuild
                            .is_none_or(|ev| q.cand_version >= ev))
            }
        }
    }

    /// Returns `true` when `q` ONLY beat the installed VDB due to `TRG-09`
    /// (`speculative_subslot`), allowing `SOLVE-03` (`prune_speculative_rebuilds`)
    /// to revert an unneeded rebuild back to VDB when no bound `:=` dep broke.
    pub(crate) fn is_only_speculative_for(&self, q: &BeatsVdbQuery<'_>) -> bool {
        let Self::PreferReplacement {
            triggers,
            exact_origin,
        } = self
        else {
            return false;
        };
        if !triggers.speculative_subslot {
            return false;
        }
        let non_spec = Self::PreferReplacement {
            triggers: VdbTriggers {
                speculative_subslot: false,
                ..*triggers
            },
            exact_origin: *exact_origin,
        };
        !non_spec.beats_vdb(q)
    }
}
