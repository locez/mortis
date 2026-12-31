//! Dynamic dependency substitution (`PROJ-02`, Portage
//! `FakeVartree._apply_dynamic_deps`) and Phase-0 minimal VDB repository loader.
//!
//! Rewrites matching unbound `:=` / `:slot=` atoms inside parsed live
//! `DepExpr`s in place to the installed VDB package's bound `:slot/subslot=`
//! atom instead of flattening `|| ( a:0/1= b )` disjunctions; tracks matched
//! bound atoms by `(Cpn, Slot, Subslot)` so second slots of the same CPN are
//! always preserved.

use std::collections::{BTreeSet, HashSet};

use mortis_pms::{Cpn, Cpv, DepAtom, DepExpr, Keyword, SlotDep, parse_dep_expr};
use mortis_store::cache::{EbuildHydrator, RepoIndex, RepoPkg, load_repo_pkgs_for_vdb};
use mortis_store::config::PortageConfig;
use mortis_store::vdb::{VdbIndex, VdbPkg};

use crate::model::{GroundedExpr, ground_dep_expr};
use crate::policy::visibility::eapi_is_supported;
use crate::updates::{IndexedUpdates, ScopedUpdates, rewrite_dep_expr};

/// Substituted live ebuild metadata (`EAPI`, `KEYWORDS`, `DEPEND`, `RDEPEND`,
/// `BDEPEND`, `IDEPEND`, `PDEPEND`) computed from a live [`RepoPkg`] with built
/// `:=` sub-slot atoms preserved from the installed [`VdbPkg`] (`PROJ-02`,
/// Portage `FakeVartree._portdb_keys`).
#[derive(Debug, Clone)]
pub(crate) struct SubstitutedDeps {
    pub(crate) eapi: String,
    pub(crate) keywords: Vec<Keyword>,
    pub(crate) depend: String,
    pub(crate) rdepend: String,
    pub(crate) bdepend: String,
    pub(crate) idepend: String,
    pub(crate) pdepend: String,
}

/// Phase-0 helper: loads only the minimal repository entries matching installed
/// VDB packages (same repo first, plus other on-disk repos for
/// `_equiv_ebuild_visible` fallback) without scanning full repository trees.
pub(crate) fn load_vdb_repo_index(
    config: &PortageConfig,
    vdb: &VdbIndex,
    updates: &ScopedUpdates,
    hydrator: &dyn EbuildHydrator,
) -> RepoIndex {
    if config.repos.is_empty() || vdb.packages.is_empty() {
        return RepoIndex::default();
    }
    let queries: Vec<(Cpv, String)> = vdb
        .packages
        .iter()
        .map(|p| {
            let (eff_cpv, _) = updates.effective_vdb_cpv_slot(p);
            (eff_cpv, p.repo.clone())
        })
        .collect();
    let primary = load_repo_pkgs_for_vdb(config, &queries, Some(hydrator));

    let mut fallback_queries: Vec<(Cpv, String)> = Vec::new();
    let mut seen_fallback: HashSet<(Cpv, String)> = HashSet::new();
    for (idx, p) in vdb.packages.iter().enumerate() {
        if primary.contains_key(&idx) {
            continue;
        }
        let (eff_cpv, _) = updates.effective_vdb_cpv_slot(p);
        for repo in &config.repos {
            if repo.name != p.repo
                && repo.location.is_dir()
                && seen_fallback.insert((eff_cpv.clone(), repo.name.clone()))
            {
                fallback_queries.push((eff_cpv.clone(), repo.name.clone()));
            }
        }
    }

    let mut pkgs: Vec<RepoPkg> = Vec::with_capacity(primary.len() + fallback_queries.len());
    let mut seen_pkg: HashSet<(Cpv, String)> = HashSet::new();
    let mut primary_idxs: Vec<usize> = primary.keys().copied().collect();
    primary_idxs.sort_unstable();
    for idx in primary_idxs {
        if let Some(pkg) = primary.get(&idx)
            && seen_pkg.insert((pkg.cpv.clone(), pkg.repo.clone()))
        {
            pkgs.push(pkg.clone());
        }
    }
    if !fallback_queries.is_empty() {
        let fb = load_repo_pkgs_for_vdb(config, &fallback_queries, Some(hydrator));
        let mut fb_idxs: Vec<usize> = fb.keys().copied().collect();
        fb_idxs.sort_unstable();
        for q_idx in fb_idxs {
            if let Some(pkg) = fb.get(&q_idx)
                && seen_pkg.insert((pkg.cpv.clone(), pkg.repo.clone()))
            {
                pkgs.push(pkg.clone());
            }
        }
    }
    RepoIndex::from_packages(pkgs)
}

/// Computes live dependency strings plus overlaid `EAPI`/`KEYWORDS` for
/// `vdb_pkg` from `live` while preserving built `:=` sub-slot operator atoms in
/// place (`PROJ-02`), returning `None` if EAPI compatibility disallows
/// substitution.
pub(crate) fn substitute_live_pkg_deps(
    vdb_pkg: &VdbPkg,
    live: &RepoPkg,
    updates: &IndexedUpdates,
) -> Option<SubstitutedDeps> {
    if !eapi_is_supported(&vdb_pkg.eapi) || !eapi_is_supported(&live.eapi) {
        return None;
    }

    // Built `:=` slot-operator deps exist in EAPI 5+, where `PROJ-03` treats
    // all built `USE` flags as valid `IUSE_EFFECTIVE` without stale on-disk
    // `IUSE_EFFECTIVE`.
    let enabled = &vdb_pkg.use_enabled;
    let preserved = if eapi_supports_slot_operator(&vdb_pkg.eapi) {
        find_built_slot_operator_atoms(vdb_pkg, enabled, updates)?
    } else {
        Default::default()
    };

    if preserved.any_non_empty() && !eapi_supports_slot_operator(&live.eapi) {
        return None;
    }

    Some(SubstitutedDeps {
        eapi: live.eapi.clone(),
        keywords: live.keywords.clone(),
        depend: merge_live_with_preserved(&live.depend, &preserved.depend, enabled),
        rdepend: merge_live_with_preserved(&live.rdepend, &preserved.rdepend, enabled),
        bdepend: merge_live_with_preserved(&live.bdepend, &preserved.bdepend, enabled),
        idepend: merge_live_with_preserved(&live.idepend, &preserved.idepend, enabled),
        pdepend: merge_live_with_preserved(&live.pdepend, &preserved.pdepend, enabled),
    })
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
/// bound `:slot/subslot=` atom (`PROJ-02`), appending only VDB bound entries
/// whose CPN had no matching `:=` atom in active live dependencies.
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
    let mut matched_bound: HashSet<(Cpn, String, String)> = HashSet::new();
    let mut rewrote_any = false;

    let base_live = if has_possible_slot_op(live, false)
        && let Ok(mut parsed) = parse_dep_expr(live)
    {
        rewrite_unbound_slot_ops(
            &mut parsed,
            enabled,
            &all_bound,
            &mut matched_bound,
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
            entry.bound_atoms.iter().any(|b| {
                !matched_bound.contains(&(b.cpn.clone(), b.slot.clone(), b.subslot.clone()))
            })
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
    matched_bound: &mut HashSet<(Cpn, String, String)>,
    rewrote_any: &mut bool,
) {
    match expr {
        DepExpr::Item(atom) => {
            if atom.blocker.is_blocker() {
                return;
            }
            match &atom.slot {
                Some(SlotDep::Equal) => {
                    let chosen = bound
                        .iter()
                        .find(|b| {
                            b.cpn == atom.cpn
                                && !matched_bound.contains(&(
                                    b.cpn.clone(),
                                    b.slot.clone(),
                                    b.subslot.clone(),
                                ))
                        })
                        .or_else(|| bound.iter().find(|b| b.cpn == atom.cpn));
                    if let Some(rec) = chosen {
                        atom.slot = Some(SlotDep::SlotSubslotEqual(
                            rec.slot.clone(),
                            rec.subslot.clone(),
                        ));
                        matched_bound.insert((
                            atom.cpn.clone(),
                            rec.slot.clone(),
                            rec.subslot.clone(),
                        ));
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
                        matched_bound.insert((
                            atom.cpn.clone(),
                            rec.slot.clone(),
                            rec.subslot.clone(),
                        ));
                        *rewrote_any = true;
                    }
                }
                Some(SlotDep::SlotSubslotEqual(s, ss))
                    if bound
                        .iter()
                        .any(|b| b.cpn == atom.cpn && b.slot == *s && b.subslot == *ss) =>
                {
                    matched_bound.insert((atom.cpn.clone(), s.clone(), ss.clone()));
                }
                _ => {}
            }
        }
        DepExpr::AllOf(items) | DepExpr::AnyOf(items) => {
            for item in items {
                rewrite_unbound_slot_ops(item, enabled, bound, matched_bound, rewrote_any);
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
                    rewrite_unbound_slot_ops(item, enabled, bound, matched_bound, rewrote_any);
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

fn eapi_supports_slot_operator(eapi: &str) -> bool {
    matches!(eapi.trim(), "5" | "6" | "7" | "8" | "9")
}
