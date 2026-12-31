//! Pure dependency-class routing truth table (`DEP-01..06`).
//!
//! Single canonical decision function [`route_dep_class`] shared by
//! `resolvo_impl`, `broot`, `new_slot`, `rdep_guard`, `graph_bfs`, `subslot`,
//! and `vdb_blockers`.

use crate::model::DepClass;

/// Origin kind of the solvable owning a dependency field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum SolvableKind {
    Ebuild,
    Binpkg,
    Vdb,
}

/// Target routing for one `(SolvableKind, DepClass)` pair (`DEP-01..06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum DepRouting {
    /// Dependency class is ignored on both target `ROOT` and host `BROOT`.
    Drop,
    /// Cross-root host dependency checked against host `BROOT` VDB
    /// (`DEP-01`, `DEP-02`); unsatisfied emits `ExclusionTag::BrootUnsatisfied`.
    CheckHostBroot,
    /// Built-package build-time dependency resolved as Portage `optional=True`:
    /// ignore build blockers, drop unresolvable historical deps (`DEP-05`).
    OptionalSatisfiable,
    /// Non-deep VDB build-time dependency: track bound `:=` sub-slot
    /// constraints only (no blockers, no transitive expansion) (`DEP-06`).
    VdbSubslotOnly,
    /// Non-deep VDB runtime dependency: track bound `:=` sub-slot constraints
    /// and unconditional runtime blockers (`constrains` only) (`DEP-06`).
    VdbSubslotAndBlockers,
    /// Non-deep kept-VDB `rdep_guard` expansion (`complete_if_new_{ver,use}`):
    /// encode only expressions currently satisfied in VDB (`DEP-06`).
    VdbSatisfiedOnly,
    /// Full mandatory dependency encoded into SAT requirements & blockers
    /// (`DEP-03`, `DEP-04`, `DEP-06`).
    FullRequire,
}

impl DepRouting {
    /// Returns `true` when this dependency class targets host `BROOT`.
    pub(crate) const fn is_host_broot(self) -> bool {
        matches!(self, Self::CheckHostBroot)
    }

    /// Returns `true` when this dependency class is active on target `ROOT`
    /// (i.e. neither dropped nor routed to host `BROOT`).
    pub(crate) const fn is_target_root(self) -> bool {
        !matches!(self, Self::Drop | Self::CheckHostBroot)
    }
}

/// Stateless context for [`route_dep_class`] (`DEP-01..06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct DepRouteCtx {
    pub(crate) kind: SolvableKind,
    pub(crate) class: DepClass,
    pub(crate) eapi_num: u32,
    pub(crate) cross_root: bool,
    pub(crate) include_vdb_bdeps: bool,
    /// True when VDB deep expansion is active (`(deep && within_deep_limit) || empty_tree`).
    /// Ignored for `Ebuild` and `Binpkg`.
    pub(crate) deep_active: bool,
    /// True when this VDB solvable was pulled by `rdep_guard` (`complete_graph_vdb_idxs`).
    pub(crate) in_complete_graph: bool,
    /// True when `--complete-graph=y` is explicitly active.
    pub(crate) full_complete_graph: bool,
    /// True for removal actions (`depclean`, `depclean_order`) where cross-root
    /// EAPI 0-6 `DEPEND` stays target-root protected instead of `Drop`.
    pub(crate) removal_action: bool,
}

/// Parses an EAPI string into its numeric prefix (`0` on malformed/empty).
pub(crate) fn parse_eapi_num(eapi: &str) -> u32 {
    eapi.trim().parse::<u32>().unwrap_or(0)
}

/// Single pure truth table routing `(SolvableKind, DepClass)` (`DEP-01..06`).
///
/// - `DEP-01`: Under `cross_root`, `Ebuild` routes `BDEPEND`/`IDEPEND` to
///   `CheckHostBroot`; `Binpkg` routes ONLY `IDEPEND` to `CheckHostBroot` and
///   **always** drops `BDEPEND` (even when `--with-bdeps=y`).
/// - `DEP-02`: Under `cross_root && eapi_num < 7`, `DEPEND` routes to
///   `CheckHostBroot` for `Ebuild` and `Drop` for `Binpkg`/SAT `Vdb`, while
///   removal actions (`depclean`, `depclean_order`, `removal_action == true`)
///   keep target-root EAPI 0–6 `DEPEND` protected (`OptionalSatisfiable`).
/// - `DEP-03`: Remaining active `Ebuild` classes route to `FullRequire`.
/// - `DEP-04`: `Binpkg` `RDEPEND`/`PDEPEND` and single-root `IDEPEND` route to
///   `FullRequire` (`IDEPEND` is never dropped for binpkgs).
/// - `DEP-05`: `Binpkg`/`Vdb` target-root `DEPEND`/`BDEPEND` route to
///   `OptionalSatisfiable` when `include_vdb_bdeps` (deep/binpkg).
/// - `DEP-06`: Non-deep `Vdb` runtime deps route to `VdbSubslotAndBlockers`
///   (or `VdbSatisfiedOnly`/`FullRequire` when pulled by `rdep_guard` /
///   `--complete-graph=y`), while non-deep `Vdb` build deps route to
///   `VdbSubslotOnly` when `include_vdb_bdeps`.
pub(crate) const fn route_dep_class(ctx: DepRouteCtx) -> DepRouting {
    let depend_is_broot = ctx.cross_root && ctx.eapi_num < 7 && !ctx.removal_action;

    match ctx.kind {
        SolvableKind::Ebuild => match ctx.class {
            // DEP-01
            DepClass::Bdepend | DepClass::Idepend if ctx.cross_root => DepRouting::CheckHostBroot,
            // DEP-02
            DepClass::Depend if depend_is_broot => DepRouting::CheckHostBroot,
            // DEP-03
            DepClass::Bdepend
            | DepClass::Depend
            | DepClass::Idepend
            | DepClass::Rdepend
            | DepClass::Pdepend => DepRouting::FullRequire,
        },
        SolvableKind::Binpkg => match ctx.class {
            // DEP-01: cross-root Binpkg ALWAYS drops BDEPEND even when --with-bdeps=y!
            DepClass::Bdepend if ctx.cross_root => DepRouting::Drop,
            // DEP-01: cross-root Binpkg checks IDEPEND against host BROOT.
            DepClass::Idepend if ctx.cross_root => DepRouting::CheckHostBroot,
            // DEP-02: cross-root EAPI < 7 Binpkg drops DEPEND even when --with-bdeps=y.
            DepClass::Depend if depend_is_broot => DepRouting::Drop,
            // DEP-04: Binpkg strictly requires IDEPEND (single-root), RDEPEND, PDEPEND.
            DepClass::Idepend | DepClass::Rdepend | DepClass::Pdepend => DepRouting::FullRequire,
            // DEP-05: target-root Binpkg DEPEND/BDEPEND are optional=True when --with-bdeps=y.
            DepClass::Depend | DepClass::Bdepend => {
                if ctx.include_vdb_bdeps {
                    DepRouting::OptionalSatisfiable
                } else {
                    DepRouting::Drop
                }
            }
        },
        SolvableKind::Vdb => match ctx.class {
            // Cross-root VDB never checks host-only IDEPEND/BDEPEND or EAPI<7 DEPEND.
            DepClass::Idepend | DepClass::Bdepend if ctx.cross_root => DepRouting::Drop,
            DepClass::Depend if depend_is_broot => DepRouting::Drop,
            // DEP-06: Runtime classes (`RDEPEND`, `PDEPEND`, single-root `IDEPEND`).
            DepClass::Rdepend | DepClass::Pdepend | DepClass::Idepend => {
                if ctx.deep_active {
                    DepRouting::FullRequire
                } else if ctx.in_complete_graph {
                    if ctx.full_complete_graph {
                        DepRouting::FullRequire
                    } else {
                        DepRouting::VdbSatisfiedOnly
                    }
                } else {
                    DepRouting::VdbSubslotAndBlockers
                }
            }
            // DEP-05 / DEP-06: Target-root VDB build deps (`DEPEND`, `BDEPEND`).
            DepClass::Depend | DepClass::Bdepend => {
                if !ctx.include_vdb_bdeps {
                    DepRouting::Drop
                } else if ctx.deep_active {
                    DepRouting::OptionalSatisfiable
                } else {
                    DepRouting::VdbSubslotOnly
                }
            }
        },
    }
}
