//! Dynamic dependency substitution for `depclean` and SAT (`--dynamic-deps=y`),
//! matching Portage 3.0.83 `FakeVartree._apply_dynamic_deps` semantics.
//!
//! D-09: rewrites matching unbound `:=` / `:slot=` atoms inside parsed live
//! `DepExpr`s in place to the VDB package's bound `:slot/subslot=` atom instead
//! of keeping both unbound and bound atoms; only appends VDB bound atoms whose
//! CPN has no matching `:=` atom in active live dependencies.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashSet};

use mortis_pms::{Cpn, Cpv, DepAtom, DepExpr, SlotDep, parse_dep_expr};
use mortis_store::cache::{RepoPkg, load_repo_pkgs_for_vdb};
use mortis_store::config::PortageConfig;
use mortis_store::vdb::{VdbIndex, VdbPkg};

use crate::model::{GroundedExpr, ground_dep_expr};
use crate::updates::{IndexedUpdates, ScopedUpdates, rewrite_dep_expr};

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

    let scoped = ScopedUpdates::from_config(config);
    let queries: Vec<(Cpv, String)> = vdb
        .packages
        .iter()
        .map(|p| {
            let (eff_cpv, _) = scoped.effective_vdb_cpv_slot(p);
            (eff_cpv, p.repo.clone())
        })
        .collect();
    let live_map = load_repo_pkgs_for_vdb(config, &queries);
    if live_map.is_empty() {
        return Cow::Borrowed(vdb);
    }

    let mut updated = vdb.clone();
    for (idx, live) in live_map {
        if let Some(vdb_pkg) = updated.packages.get_mut(idx) {
            let repo = (!vdb_pkg.repo.is_empty()).then_some(vdb_pkg.repo.as_str());
            apply_live_pkg_deps(vdb_pkg, &live, scoped.for_repo(repo));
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
/// built `:=` sub-slot operator atoms in place (D-09), returning `None` if
/// EAPI compatibility disallows substitution.
pub(crate) fn substitute_live_pkg_deps(
    vdb_pkg: &VdbPkg,
    live: &RepoPkg,
    updates: &IndexedUpdates,
) -> Option<SubstitutedDeps> {
    if !eapi_is_supported(&vdb_pkg.eapi) || !eapi_is_supported(&live.eapi) {
        return None;
    }

    let enabled = vdb_enabled_use(vdb_pkg);
    let preserved = if eapi_supports_slot_operator(&vdb_pkg.eapi) {
        find_built_slot_operator_atoms(vdb_pkg, &enabled, updates)?
    } else {
        Default::default()
    };

    if preserved.any_non_empty() && !eapi_supports_slot_operator(&live.eapi) {
        return None;
    }

    Some(SubstitutedDeps {
        depend: merge_live_with_preserved(&live.depend, &preserved.depend, &enabled),
        rdepend: merge_live_with_preserved(&live.rdepend, &preserved.rdepend, &enabled),
        bdepend: merge_live_with_preserved(&live.bdepend, &preserved.bdepend, &enabled),
        idepend: merge_live_with_preserved(&live.idepend, &preserved.idepend, &enabled),
        pdepend: merge_live_with_preserved(&live.pdepend, &preserved.pdepend, &enabled),
    })
}

fn apply_live_pkg_deps(vdb_pkg: &mut VdbPkg, live: &RepoPkg, updates: &IndexedUpdates) {
    if let Some(sub) = substitute_live_pkg_deps(vdb_pkg, live, updates) {
        vdb_pkg.depend = sub.depend;
        vdb_pkg.rdepend = sub.rdepend;
        vdb_pkg.bdepend = sub.bdepend;
        vdb_pkg.idepend = sub.idepend;
        vdb_pkg.pdepend = sub.pdepend;
    }
}

#[derive(Debug, Clone)]
struct BoundAtomRecord {
    cpn: Cpn,
    slot: String,
    subslot: String,
}

#[derive(Debug, Clone)]
struct PreservedEntry {
    /// Formatted VDB bound atom or `|| ( ... )` expression for fallback append.
    formatted: String,
    /// Bound `:slot/subslot=` atoms contained in this entry.
    bound_atoms: Vec<BoundAtomRecord>,
}

#[derive(Default)]
struct PreservedBuiltAtoms {
    depend: Vec<PreservedEntry>,
    rdepend: Vec<PreservedEntry>,
    bdepend: Vec<PreservedEntry>,
    idepend: Vec<PreservedEntry>,
    pdepend: Vec<PreservedEntry>,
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

fn vdb_enabled_use(vdb_pkg: &VdbPkg) -> BTreeSet<String> {
    match &vdb_pkg.iuse_effective {
        Some(eff) => {
            let explicit: BTreeSet<&str> = vdb_pkg.iuse.iter().map(|e| e.flag.as_str()).collect();
            vdb_pkg
                .use_enabled
                .iter()
                .filter(|f| eff.contains(*f) || explicit.contains(f.as_str()))
                .cloned()
                .collect()
        }
        None => vdb_pkg.use_enabled.clone(),
    }
}

fn find_built_slot_operator_atoms(
    vdb_pkg: &VdbPkg,
    enabled: &BTreeSet<String>,
    updates: &IndexedUpdates,
) -> Option<PreservedBuiltAtoms> {
    Some(PreservedBuiltAtoms {
        depend: collect_field_built_atoms(&vdb_pkg.depend, enabled, updates)?,
        rdepend: collect_field_built_atoms(&vdb_pkg.rdepend, enabled, updates)?,
        bdepend: collect_field_built_atoms(&vdb_pkg.bdepend, enabled, updates)?,
        idepend: collect_field_built_atoms(&vdb_pkg.idepend, enabled, updates)?,
        pdepend: collect_field_built_atoms(&vdb_pkg.pdepend, enabled, updates)?,
    })
}

fn has_possible_slot_op(raw: &str, require_subslot_slash: bool) -> bool {
    if !raw.contains(':') || !raw.contains('=') {
        return false;
    }
    raw.split_ascii_whitespace().any(|tok| {
        tok.split_once(':').is_some_and(|(_, after_colon)| {
            let slot_part = after_colon
                .split(['[', ':'])
                .next()
                .unwrap_or("")
                .trim_end_matches(')');
            slot_part.ends_with('=') && (!require_subslot_slash || slot_part.contains('/'))
        })
    })
}

fn collect_field_built_atoms(
    raw: &str,
    enabled: &BTreeSet<String>,
    updates: &IndexedUpdates,
) -> Option<Vec<PreservedEntry>> {
    if !has_possible_slot_op(raw, true) {
        return Some(Vec::new());
    }
    let mut parsed = parse_dep_expr(raw).ok()?;
    rewrite_dep_expr(updates, &mut parsed);
    let grounded = ground_dep_expr(&parsed, enabled);
    let mut out = Vec::new();
    collect_built_in_exprs(&grounded, &mut out);
    Some(out)
}

fn collect_built_in_exprs(exprs: &[GroundedExpr], out: &mut Vec<PreservedEntry>) {
    for expr in exprs {
        match expr {
            GroundedExpr::Atom(atom) => {
                if !atom.blocker.is_blocker()
                    && let Some(SlotDep::SlotSubslotEqual(slot, subslot)) = &atom.slot
                {
                    out.push(PreservedEntry {
                        formatted: atom.to_string(),
                        bound_atoms: vec![BoundAtomRecord {
                            cpn: atom.cpn.clone(),
                            slot: slot.clone(),
                            subslot: subslot.clone(),
                        }],
                    });
                }
            }
            GroundedExpr::AllOf(inner) => collect_built_in_exprs(inner, out),
            GroundedExpr::AnyOf(_) => {
                let mut records = Vec::new();
                collect_bound_records(expr, &mut records);
                if !records.is_empty() {
                    out.push(PreservedEntry {
                        formatted: format_grounded_expr(expr),
                        bound_atoms: records,
                    });
                }
            }
        }
    }
}

fn collect_bound_records(expr: &GroundedExpr, out: &mut Vec<BoundAtomRecord>) {
    match expr {
        GroundedExpr::Atom(atom) => {
            if !atom.blocker.is_blocker()
                && let Some(SlotDep::SlotSubslotEqual(slot, subslot)) = &atom.slot
            {
                out.push(BoundAtomRecord {
                    cpn: atom.cpn.clone(),
                    slot: slot.clone(),
                    subslot: subslot.clone(),
                });
            }
        }
        GroundedExpr::AllOf(inner) | GroundedExpr::AnyOf(inner) => {
            for e in inner {
                collect_bound_records(e, out);
            }
        }
    }
}

/// Rewrites matching unbound `:=` / `:slot=` atoms in `live` in place to VDB's
/// bound `:slot/subslot=` atom (D-09), appending only VDB bound entries whose
/// CPN had no matching `:=` atom in active live dependencies.
fn merge_live_with_preserved(
    live: &str,
    preserved: &[PreservedEntry],
    enabled: &BTreeSet<String>,
) -> String {
    if preserved.is_empty() {
        return live.to_owned();
    }
    if live.trim().is_empty() {
        return preserved
            .iter()
            .map(|p| p.formatted.as_str())
            .collect::<Vec<_>>()
            .join(" ");
    }

    let all_bound: Vec<&BoundAtomRecord> = preserved
        .iter()
        .flat_map(|p| p.bound_atoms.iter())
        .collect();
    let mut matched_cpns: HashSet<Cpn> = HashSet::new();
    let mut rewrote_any = false;

    let base_live = if has_possible_slot_op(live, false)
        && let Ok(mut parsed) = parse_dep_expr(live)
    {
        rewrite_unbound_slot_ops(
            &mut parsed,
            enabled,
            &all_bound,
            &mut matched_cpns,
            &mut rewrote_any,
        );
        if rewrote_any {
            format_dep_expr(&parsed, true)
        } else {
            live.to_owned()
        }
    } else {
        live.to_owned()
    };

    let unmatched: Vec<&str> = preserved
        .iter()
        .filter(|entry| {
            entry
                .bound_atoms
                .iter()
                .any(|b| !matched_cpns.contains(&b.cpn))
        })
        .map(|entry| entry.formatted.as_str())
        .collect();

    if unmatched.is_empty() {
        base_live
    } else if base_live.trim().is_empty() {
        unmatched.join(" ")
    } else {
        format!("{base_live} {}", unmatched.join(" "))
    }
}

fn rewrite_unbound_slot_ops(
    expr: &mut DepExpr<DepAtom>,
    enabled: &BTreeSet<String>,
    bound: &[&BoundAtomRecord],
    matched_cpns: &mut HashSet<Cpn>,
    rewrote_any: &mut bool,
) {
    match expr {
        DepExpr::Item(atom) => {
            if atom.blocker.is_blocker() {
                return;
            }
            match &atom.slot {
                Some(SlotDep::Equal) => {
                    if let Some(rec) = bound.iter().find(|b| b.cpn == atom.cpn) {
                        atom.slot = Some(SlotDep::SlotSubslotEqual(
                            rec.slot.clone(),
                            rec.subslot.clone(),
                        ));
                        matched_cpns.insert(atom.cpn.clone());
                        *rewrote_any = true;
                    }
                }
                Some(SlotDep::SlotEqual(req_slot)) => {
                    if let Some(rec) = bound
                        .iter()
                        .find(|b| b.cpn == atom.cpn && b.slot == *req_slot)
                    {
                        atom.slot = Some(SlotDep::SlotSubslotEqual(
                            rec.slot.clone(),
                            rec.subslot.clone(),
                        ));
                        matched_cpns.insert(atom.cpn.clone());
                        *rewrote_any = true;
                    }
                }
                Some(SlotDep::SlotSubslotEqual(s, ss))
                    if bound
                        .iter()
                        .any(|b| b.cpn == atom.cpn && b.slot == *s && b.subslot == *ss) =>
                {
                    matched_cpns.insert(atom.cpn.clone());
                }
                _ => {}
            }
        }
        DepExpr::AllOf(items) | DepExpr::AnyOf(items) => {
            for item in items {
                rewrite_unbound_slot_ops(item, enabled, bound, matched_cpns, rewrote_any);
            }
        }
        DepExpr::UseCond {
            flag,
            negated,
            body,
        } => {
            // Only rewrite and mark consumed inside active USE conditionals so
            // inactive live branches never swallow active VDB bound atoms.
            if enabled.contains(flag) != *negated {
                for item in body {
                    rewrite_unbound_slot_ops(item, enabled, bound, matched_cpns, rewrote_any);
                }
            }
        }
    }
}

fn format_dep_expr(expr: &DepExpr<DepAtom>, top_level: bool) -> String {
    match expr {
        DepExpr::Item(atom) => atom.to_string(),
        DepExpr::AllOf(items) => {
            let parts: Vec<String> = items.iter().map(|e| format_dep_expr(e, false)).collect();
            if top_level {
                parts.join(" ")
            } else {
                format!("( {} )", parts.join(" "))
            }
        }
        DepExpr::AnyOf(branches) => {
            let parts: Vec<String> = branches.iter().map(|e| format_dep_expr(e, false)).collect();
            format!("|| ( {} )", parts.join(" "))
        }
        DepExpr::UseCond {
            flag,
            negated,
            body,
        } => {
            let parts: Vec<String> = body.iter().map(|e| format_dep_expr(e, false)).collect();
            let prefix = if *negated { "!" } else { "" };
            format!("{prefix}{flag}? ( {} )", parts.join(" "))
        }
    }
}

fn format_grounded_expr(expr: &GroundedExpr) -> String {
    match expr {
        GroundedExpr::Atom(atom) => atom.to_string(),
        GroundedExpr::AllOf(items) => {
            let parts: Vec<String> = items.iter().map(format_grounded_expr).collect();
            format!("( {} )", parts.join(" "))
        }
        GroundedExpr::AnyOf(branches) => {
            let parts: Vec<String> = branches.iter().map(format_grounded_expr).collect();
            format!("|| ( {} )", parts.join(" "))
        }
    }
}

pub(crate) fn eapi_is_supported(eapi: &str) -> bool {
    matches!(
        eapi.trim(),
        "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9"
    )
}

fn eapi_supports_slot_operator(eapi: &str) -> bool {
    matches!(eapi.trim(), "5" | "6" | "7" | "8" | "9")
}
