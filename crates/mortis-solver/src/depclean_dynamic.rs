//! Dynamic dependency substitution for `depclean` and SAT (`--dynamic-deps=y`),
//! matching Portage 3.0.83 `FakeVartree._apply_dynamic_deps` semantics, plus
//! VDB installed-package visibility evaluation (`_pkg_visibility_check` ->
//! `not pkg.masks` -> `_equiv_ebuild_visible`).
//!
//! D-09: rewrites matching unbound `:=` / `:slot=` atoms inside parsed live
//! `DepExpr`s in place to the VDB package's bound `:slot/subslot=` atom instead
//! of keeping both unbound and bound atoms; tracks matched bound atoms by
//! `(Cpn, Slot, Subslot)` so second slots of the same CPN are always preserved.

use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap, HashSet};

use mortis_pms::{Cpn, Cpv, DepAtom, DepExpr, Keyword, SlotDep, parse_dep_expr};
use mortis_store::cache::{EbuildHydrator, RepoPkg, load_repo_pkgs_for_vdb};
use mortis_store::config::PortageConfig;
use mortis_store::use_eval::{PkgMeta, UseEvaluator};
use mortis_store::vdb::{VdbIndex, VdbPkg};

use crate::model::{GroundedExpr, ground_dep_expr};
use crate::provider::exclude::{accept_chosts_from_config, chost_matches_pattern};
use crate::updates::{IndexedUpdates, ScopedUpdates, rewrite_dep_expr};

/// Effective `IUSE_EFFECTIVE` and validated enabled `USE` flags for one
/// installed VDB package (derived from current profile + EAPI 5+ built `USE`,
/// never stale on-disk VDB `IUSE_EFFECTIVE`).
pub(crate) struct VdbMeta {
    pub(crate) iuse_effective: BTreeSet<String>,
    pub(crate) enabled: BTreeSet<String>,
}

/// Computes Portage-aligned `iuse_effective` and `enabled` USE flags for an
/// installed VDB package (`portage/dbapi/__init__.py:240-280`, bug #640318).
pub(crate) fn build_vdb_meta(
    config: &PortageConfig,
    evaluator: &UseEvaluator,
    updates: &ScopedUpdates,
    vdb: &VdbPkg,
    profile_iuse_eff: &BTreeSet<String>,
) -> VdbMeta {
    let explicit: BTreeSet<String> = vdb.iuse.iter().map(|e| e.flag.clone()).collect();
    if vdb.eapi.trim().parse::<u32>().is_ok_and(|n| n >= 5) {
        let mut iuse_effective = explicit;
        iuse_effective.extend(profile_iuse_eff.iter().cloned());
        iuse_effective.extend(vdb.use_enabled.iter().cloned());
        VdbMeta {
            iuse_effective,
            enabled: vdb.use_enabled.clone(),
        }
    } else {
        let (eff_cpv, eff_slot) = updates.effective_vdb_cpv_slot(vdb);
        let pm = PkgMeta {
            cpv: &eff_cpv,
            slot: &eff_slot,
            repo: (!vdb.repo.is_empty()).then_some(vdb.repo.as_str()),
            eapi: &vdb.eapi,
            keywords: &vdb.keywords,
            iuse: &vdb.iuse,
            restrict: &vdb.restrict,
            properties: &vdb.properties,
            license: &vdb.license,
            build_id: vdb.build_id,
        };
        let mut iuse_effective = evaluator.eval_use(&pm).iuse_effective;
        let hidden_prefixes: Vec<String> = config
            .var("USE_EXPAND_HIDDEN")
            .map(|s| {
                s.split_whitespace()
                    .map(|v| format!("{}_", v.to_ascii_lowercase()))
                    .collect()
            })
            .unwrap_or_default();
        if !hidden_prefixes.is_empty() {
            for f in &vdb.use_enabled {
                if hidden_prefixes.iter().any(|p| f.starts_with(p)) {
                    iuse_effective.insert(f.clone());
                }
            }
        }
        let enabled: BTreeSet<String> = vdb
            .use_enabled
            .iter()
            .filter(|f| iuse_effective.contains(*f))
            .cloned()
            .collect();
        VdbMeta {
            iuse_effective,
            enabled,
        }
    }
}

/// Precomputed Portage 3-tier installed-package visibility for VDB `depclean`
/// (`_emerge/depgraph.py:8561-8595`, `_emerge/Package.py:498`,
/// `_dep_check_composite_db._visible:12054-12072`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VdbVisibility {
    /// Tier 1: `_pkg_visibility_check` for installed pkg (supported EAPI,
    /// not in `package.mask`, `LICENSE` accepted).
    pub(crate) hard_visible: bool,
    /// Tier 2: `not pkg.masks` (`hard_visible` plus `KEYWORDS`, `PROPERTIES`,
    /// `RESTRICT` accepted).
    pub(crate) no_masks: bool,
    /// Tier 3: `_equiv_ebuild_visible` (exact-CPV visible repo ebuild exists).
    pub(crate) equiv_ebuild_visible: bool,
}

impl VdbVisibility {
    /// Monotone 0..=3 rank matching `_select_pkg_from_installed`'s 3-tier filter
    /// (`_pkg_visibility_check` -> `not pkg.masks` -> `_equiv_ebuild_visible`).
    pub(crate) const fn rank_tier(self) -> u8 {
        if !self.hard_visible {
            0
        } else if !self.no_masks {
            1
        } else if !self.equiv_ebuild_visible {
            2
        } else {
            3
        }
    }

    /// Matches `_dep_check_composite_db._visible` (`_emerge/depgraph.py:12054-12072`)
    /// in `remove` (`depclean`) mode: visible when `not pkg.masks` or an
    /// equivalent visible repo ebuild exists.
    pub(crate) const fn is_anyof_visible(self) -> bool {
        self.no_masks || (self.hard_visible && self.equiv_ebuild_visible)
    }
}

/// Loads live repository entries matching each installed VDB package's
/// `(effective_cpv, vdb.repo)` without scanning full repository trees.
pub(crate) fn load_live_vdb_repo_pkgs(
    config: &PortageConfig,
    vdb: &VdbIndex,
    scoped: &ScopedUpdates,
    hydrator: &dyn EbuildHydrator,
) -> HashMap<usize, RepoPkg> {
    if config.repos.is_empty() || vdb.packages.is_empty() {
        return HashMap::new();
    }
    let queries: Vec<(Cpv, String)> = vdb
        .packages
        .iter()
        .map(|p| {
            let (eff_cpv, _) = scoped.effective_vdb_cpv_slot(p);
            (eff_cpv, p.repo.clone())
        })
        .collect();
    load_repo_pkgs_for_vdb(config, &queries, Some(hydrator))
}

/// Substitutes live repository cache dependency strings (`DEPEND`, `RDEPEND`,
/// `BDEPEND`, `IDEPEND`, `PDEPEND`) onto matching installed VDB packages while
/// preserving built `:=` sub-slot operator atoms from VDB.
///
/// Returns `(effective_vdb, live_repo_map)` so callers can reuse `live_repo_map`
/// for `_equiv_ebuild_visible` without re-reading `md5-cache`.
pub(crate) fn apply_dynamic_deps<'a>(
    config: &PortageConfig,
    vdb: &'a VdbIndex,
    hydrator: &dyn EbuildHydrator,
) -> (Cow<'a, VdbIndex>, HashMap<usize, RepoPkg>) {
    if config.repos.is_empty() || vdb.packages.is_empty() {
        return (Cow::Borrowed(vdb), HashMap::new());
    }

    let scoped = ScopedUpdates::from_config(config);
    let live_map = load_live_vdb_repo_pkgs(config, vdb, &scoped, hydrator);
    if live_map.is_empty() {
        return (Cow::Borrowed(vdb), live_map);
    }

    let mut updated = vdb.clone();
    for (&idx, live) in &live_map {
        if let Some(vdb_pkg) = updated.packages.get_mut(idx) {
            let repo = (!vdb_pkg.repo.is_empty()).then_some(vdb_pkg.repo.as_str());
            apply_live_pkg_deps(vdb_pkg, live, scoped.for_repo(repo));
        }
    }
    (Cow::Owned(updated), live_map)
}

/// Evaluates Portage 3-tier installed-package visibility for every package in
/// `vdb`, reusing `primary_live` (same-repo lookup) and falling back across
/// other configured on-disk repos for `_equiv_ebuild_visible` when absent in
/// the VDB package's original repo (`_emerge/depgraph.py:7427-7445`).
pub(crate) fn evaluate_vdb_visibilities(
    config: &PortageConfig,
    vdb: &VdbIndex,
    updates: &ScopedUpdates,
    evaluator: &UseEvaluator,
    enabled_uses: &[BTreeSet<String>],
    primary_live: Option<&HashMap<usize, RepoPkg>>,
    hydrator: &dyn EbuildHydrator,
) -> Vec<VdbVisibility> {
    let has_on_disk_repos = config.repos.iter().any(|r| r.location.is_dir());
    let owned_live = if primary_live.is_none() && has_on_disk_repos {
        Some(load_live_vdb_repo_pkgs(config, vdb, updates, hydrator))
    } else {
        None
    };
    let live_map = primary_live.or(owned_live.as_ref());

    // Batch fallback queries across other repos only for VDB entries missing
    // from their own repo (Portage `_equiv_ebuild_visible` PackageNotFound path).
    let mut fallback_queries: Vec<(Cpv, String)> = Vec::new();
    let mut fallback_owners: Vec<usize> = Vec::new();
    if has_on_disk_repos {
        for (idx, p) in vdb.packages.iter().enumerate() {
            if live_map.is_some_and(|m| m.contains_key(&idx)) {
                continue;
            }
            let (eff_cpv, _) = updates.effective_vdb_cpv_slot(p);
            for repo in &config.repos {
                if repo.name != p.repo && repo.location.is_dir() {
                    fallback_queries.push((eff_cpv.clone(), repo.name.clone()));
                    fallback_owners.push(idx);
                }
            }
        }
    }
    let mut fallback_visible: HashSet<usize> = HashSet::new();
    if !fallback_queries.is_empty() {
        let fb_map = load_repo_pkgs_for_vdb(config, &fallback_queries, Some(hydrator));
        for (q_idx, eb) in &fb_map {
            let vdb_idx = fallback_owners[*q_idx];
            if !fallback_visible.contains(&vdb_idx) && repo_pkg_is_visible(evaluator, eb) {
                fallback_visible.insert(vdb_idx);
            }
        }
    }

    let accept_chosts = accept_chosts_from_config(config);

    vdb.packages
        .iter()
        .enumerate()
        .map(|(idx, p)| {
            let (eff_cpv, eff_slot) = updates.effective_vdb_cpv_slot(p);
            let pm = PkgMeta {
                cpv: &eff_cpv,
                slot: &eff_slot,
                repo: (!p.repo.is_empty()).then_some(p.repo.as_str()),
                eapi: &p.eapi,
                keywords: &p.keywords,
                iuse: &p.iuse,
                restrict: &p.restrict,
                properties: &p.properties,
                license: &p.license,
                build_id: p.build_id,
            };
            let enabled = &enabled_uses[idx];
            let hard_visible = eapi_is_supported(&p.eapi)
                && evaluator.check_mask(&pm).is_none()
                && evaluator.check_license(&pm, enabled).is_ok();
            // Portage `_emerge/Package.py:450-451, 506-518`: CHOST mismatch
            // sets `masks["CHOST"]` (tier 2 `no_masks`), while installed
            // `_eval_visibility` (`hard_visible`) ignores `CHOST`.
            let chost_ok = accept_chosts.is_empty()
                || p.chost.is_empty()
                || accept_chosts
                    .iter()
                    .any(|pat| chost_matches_pattern(&p.chost, pat));
            let no_masks = hard_visible
                && chost_ok
                && evaluator.check_keywords(&pm).is_ok()
                && evaluator.check_properties(&pm, enabled).is_ok()
                && evaluator.check_restrict(&pm, enabled).is_ok();
            let equiv_ebuild_visible = live_map.and_then(|m| m.get(&idx)).map_or_else(
                || fallback_visible.contains(&idx),
                |eb| repo_pkg_is_visible(evaluator, eb),
            );
            VdbVisibility {
                hard_visible,
                no_masks,
                equiv_ebuild_visible,
            }
        })
        .collect()
}

fn repo_pkg_is_visible(evaluator: &UseEvaluator, eb: &RepoPkg) -> bool {
    // Portage treats `layout.conf` `eapis-banned` as QA-only (`RepoConfig.eapi_is_banned`
    // has zero SAT/depclean callers), so only unsupported EAPIs hide an equivalent ebuild.
    if !eapi_is_supported(&eb.eapi) {
        return false;
    }
    let pm = PkgMeta::from(eb);
    if evaluator.check_mask(&pm).is_some() || evaluator.check_keywords(&pm).is_err() {
        return false;
    }
    let eff = evaluator.eval_use(&pm);
    evaluator.check_license(&pm, &eff.enabled).is_ok()
        && evaluator.check_properties(&pm, &eff.enabled).is_ok()
        && evaluator.check_restrict(&pm, &eff.enabled).is_ok()
}

/// Substituted live ebuild metadata (`EAPI`, `KEYWORDS`, `DEPEND`, `RDEPEND`,
/// `BDEPEND`, `IDEPEND`, `PDEPEND`) computed from a live [`RepoPkg`] with built
/// `:=` sub-slot atoms preserved from the installed [`VdbPkg`], matching
/// Portage `_emerge/FakeVartree.py:114, 197` (`_portdb_keys = Package._dep_keys
/// + ("EAPI", "KEYWORDS")`).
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

/// Computes live dependency strings plus overlaid `EAPI`/`KEYWORDS` for
/// `vdb_pkg` from `live` while preserving built `:=` sub-slot operator atoms in
/// place (D-09), returning `None` if EAPI compatibility disallows substitution.
pub(crate) fn substitute_live_pkg_deps(
    vdb_pkg: &VdbPkg,
    live: &RepoPkg,
    updates: &IndexedUpdates,
) -> Option<SubstitutedDeps> {
    if !eapi_is_supported(&vdb_pkg.eapi) || !eapi_is_supported(&live.eapi) {
        return None;
    }

    // Built `:=` slot-operator deps only exist in EAPI 5+, where Portage
    // (`portage/dbapi/__init__.py:261-278`, bug #640318) treats all built
    // `USE` flags as valid `IUSE_EFFECTIVE` without reading stale on-disk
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

fn apply_live_pkg_deps(vdb_pkg: &mut VdbPkg, live: &RepoPkg, updates: &IndexedUpdates) {
    if let Some(sub) = substitute_live_pkg_deps(vdb_pkg, live, updates) {
        vdb_pkg.eapi = sub.eapi;
        vdb_pkg.keywords = sub.keywords;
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

pub(crate) fn eapi_is_supported(eapi: &str) -> bool {
    matches!(
        eapi.trim(),
        "0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9"
    )
}

fn eapi_supports_slot_operator(eapi: &str) -> bool {
    matches!(eapi.trim(), "5" | "6" | "7" | "8" | "9")
}
