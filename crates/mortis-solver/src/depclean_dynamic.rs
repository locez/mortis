//! Dynamic dependency substitution for `depclean` (`--dynamic-deps=y`),
//! matching Portage 3.0.83 `FakeVartree._apply_dynamic_deps` semantics.

use std::borrow::Cow;

use mortis_pms::{Cpv, SlotDep, parse_dep_expr};
use mortis_store::cache::{RepoPkg, load_repo_pkgs_for_vdb};
use mortis_store::config::PortageConfig;
use mortis_store::vdb::{VdbIndex, VdbPkg};

use crate::model::{GroundedExpr, ground_dep_expr};

/// Substitutes live repository cache dependency strings (`DEPEND`, `RDEPEND`,
/// `BDEPEND`, `IDEPEND`, `PDEPEND`) onto matching installed VDB packages while
/// preserving built `:=` sub-slot operator atoms from VDB.
///
/// Returns [`Cow::Borrowed`] with zero cloning when no live repository entries
/// match (e.g. synthetic fixtures without on-disk repo caches).
pub(crate) fn apply_dynamic_deps<'a>(
    config: &PortageConfig,
    vdb: &'a VdbIndex,
) -> Cow<'a, VdbIndex> {
    if config.repos.is_empty() || vdb.packages.is_empty() {
        return Cow::Borrowed(vdb);
    }

    let queries: Vec<(Cpv, String)> = vdb
        .packages
        .iter()
        .map(|p| (p.cpv.clone(), p.repo.clone()))
        .collect();
    let live_map = load_repo_pkgs_for_vdb(config, &queries);
    if live_map.is_empty() {
        return Cow::Borrowed(vdb);
    }

    let mut updated = vdb.clone();
    for (idx, live) in live_map {
        if let Some(vdb_pkg) = updated.packages.get_mut(idx) {
            apply_live_pkg_deps(vdb_pkg, &live);
        }
    }
    Cow::Owned(updated)
}

/// Substituted dependency strings (`DEPEND`, `RDEPEND`, `BDEPEND`, `IDEPEND`,
/// `PDEPEND`) computed from a live [`RepoPkg`] with built `:=` sub-slot atoms
/// preserved from the installed [`VdbPkg`].
#[derive(Debug, Clone)]
pub(crate) struct SubstitutedDeps {
    pub(crate) depend: String,
    pub(crate) rdepend: String,
    pub(crate) bdepend: String,
    pub(crate) idepend: String,
    pub(crate) pdepend: String,
}

/// Computes live dependency strings for `vdb_pkg` from `live` while preserving
/// built `:=` sub-slot operator atoms, returning `None` if EAPI compatibility
/// disallows substitution.
pub(crate) fn substitute_live_pkg_deps(
    vdb_pkg: &VdbPkg,
    live: &RepoPkg,
) -> Option<SubstitutedDeps> {
    if !eapi_is_supported(&vdb_pkg.eapi) || !eapi_is_supported(&live.eapi) {
        return None;
    }

    let preserved = if eapi_supports_slot_operator(&vdb_pkg.eapi) {
        find_built_slot_operator_atoms(vdb_pkg)
    } else {
        Default::default()
    };

    if preserved.any_non_empty() && !eapi_supports_slot_operator(&live.eapi) {
        return None;
    }

    Some(SubstitutedDeps {
        depend: append_preserved(&live.depend, &preserved.depend),
        rdepend: append_preserved(&live.rdepend, &preserved.rdepend),
        bdepend: append_preserved(&live.bdepend, &preserved.bdepend),
        idepend: append_preserved(&live.idepend, &preserved.idepend),
        pdepend: append_preserved(&live.pdepend, &preserved.pdepend),
    })
}

fn apply_live_pkg_deps(vdb_pkg: &mut VdbPkg, live: &RepoPkg) {
    if let Some(sub) = substitute_live_pkg_deps(vdb_pkg, live) {
        vdb_pkg.depend = sub.depend;
        vdb_pkg.rdepend = sub.rdepend;
        vdb_pkg.bdepend = sub.bdepend;
        vdb_pkg.idepend = sub.idepend;
        vdb_pkg.pdepend = sub.pdepend;
    }
}

#[derive(Default)]
struct PreservedBuiltAtoms {
    depend: Vec<String>,
    rdepend: Vec<String>,
    bdepend: Vec<String>,
    idepend: Vec<String>,
    pdepend: Vec<String>,
}

impl PreservedBuiltAtoms {
    fn any_non_empty(&self) -> bool {
        !self.depend.is_empty()
            || !self.rdepend.is_empty()
            || !self.bdepend.is_empty()
            || !self.idepend.is_empty()
            || !self.pdepend.is_empty()
    }
}

fn find_built_slot_operator_atoms(vdb_pkg: &VdbPkg) -> PreservedBuiltAtoms {
    PreservedBuiltAtoms {
        depend: collect_field_built_atoms(&vdb_pkg.depend, vdb_pkg),
        rdepend: collect_field_built_atoms(&vdb_pkg.rdepend, vdb_pkg),
        bdepend: collect_field_built_atoms(&vdb_pkg.bdepend, vdb_pkg),
        idepend: collect_field_built_atoms(&vdb_pkg.idepend, vdb_pkg),
        pdepend: collect_field_built_atoms(&vdb_pkg.pdepend, vdb_pkg),
    }
}

fn collect_field_built_atoms(raw: &str, vdb_pkg: &VdbPkg) -> Vec<String> {
    if !raw.contains('=') || !raw.contains('/') {
        return Vec::new();
    }
    let Ok(parsed) = parse_dep_expr(raw) else {
        return Vec::new();
    };
    let grounded = ground_dep_expr(&parsed, &vdb_pkg.use_enabled);
    let mut out = Vec::new();
    collect_built_in_exprs(&grounded, &mut out);
    out
}

fn collect_built_in_exprs(exprs: &[GroundedExpr], out: &mut Vec<String>) {
    for expr in exprs {
        match expr {
            GroundedExpr::Atom(atom) => {
                if !atom.blocker.is_blocker()
                    && matches!(atom.slot, Some(SlotDep::SlotSubslotEqual(..)))
                {
                    out.push(atom.to_string());
                }
            }
            GroundedExpr::AllOf(inner) | GroundedExpr::AnyOf(inner) => {
                collect_built_in_exprs(inner, out);
            }
        }
    }
}

fn append_preserved(live: &str, extra: &[String]) -> String {
    if extra.is_empty() {
        return live.to_owned();
    }
    if live.trim().is_empty() {
        extra.join(" ")
    } else {
        format!("{live} {}", extra.join(" "))
    }
}

fn eapi_is_supported(eapi: &str) -> bool {
    matches!(
        eapi.trim(),
        "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9"
    )
}

fn eapi_supports_slot_operator(eapi: &str) -> bool {
    matches!(eapi.trim(), "5" | "6" | "7" | "8" | "9")
}
