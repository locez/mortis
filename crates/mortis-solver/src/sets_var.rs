//! Pure-Rust evaluation of Portage `portage._sets.dbapi.VariableSet`
//! (`@live-rebuild`, `@golang-rebuild`, `@rust-rebuild`, and custom VDB
//! variable sets), with PMS USE-conditional evaluation of `PROPERTIES`,
//! `RESTRICT`, and `LICENSE` against VDB `iuse_effective`-filtered `USE` (D-18).

use std::collections::{BTreeSet, HashSet};

use mortis_pms::{Cpv, DepAtom, DepExpr, Slot, SlotDep, parse_dep_expr, parse_license};
use mortis_store::config::{ConfiguredSet, PortageConfig};
use mortis_store::use_eval::{UseEvaluator, eval_token_expr};
use mortis_store::vdb::{VdbIndex, VdbPkg};

use crate::updates::{ScopedUpdates, rewrite_dep_atom, rewrite_dep_expr};

/// Pure-Rust implementation of Portage `portage._sets.dbapi.VariableSet`.
///
/// Returns `None` when `metadata-source` is non-`vartree`, `variable` is not
/// cached on [`VdbPkg`] (e.g. `INHERITED`), or extended Portage atom syntax is
/// present — signalling the caller to delegate to `SetPluginExpander`.
pub(crate) fn eval_variable_set(
    config: &PortageConfig,
    updates: &ScopedUpdates,
    cfg: &ConfiguredSet,
    vdb: &VdbIndex,
) -> Option<Vec<DepAtom>> {
    if let Some(src) = cfg.fields.get("metadata-source")
        && src.trim() != "vartree"
    {
        return None;
    }
    let variable = cfg.fields.get("variable")?.trim();
    if variable.is_empty() {
        return None;
    }

    let includes: Vec<&str> = cfg
        .fields
        .get("includes")
        .map(|s| s.split_whitespace().collect())
        .unwrap_or_default();
    let excludes: Vec<&str> = cfg
        .fields
        .get("excludes")
        .map(|s| s.split_whitespace().collect())
        .unwrap_or_default();
    let excludes_output: Vec<&str> = cfg
        .fields
        .get("excludes_output")
        .map(|s| s.split_whitespace().collect())
        .unwrap_or_default();

    if includes.is_empty() && excludes.is_empty() {
        return None;
    }

    let profile_iuse_eff = matches!(
        variable,
        "BDEPEND"
            | "DEPEND"
            | "RDEPEND"
            | "PDEPEND"
            | "IDEPEND"
            | "PROPERTIES"
            | "RESTRICT"
            | "LICENSE"
            | "USE"
    )
    .then(|| UseEvaluator::new(config).profile_iuse_effective().clone());

    if variable.contains("DEPEND") {
        if !matches!(
            variable,
            "BDEPEND" | "DEPEND" | "RDEPEND" | "PDEPEND" | "IDEPEND"
        ) {
            return None;
        }
        let inc_atoms: Vec<DepAtom> = includes
            .iter()
            .map(|s| {
                s.parse::<DepAtom>()
                    .ok()
                    .map(|a| rewrite_dep_atom(updates.for_repo(a.repo.as_deref()), &a))
            })
            .collect::<Option<_>>()?;
        let exc_atoms: Vec<DepAtom> = excludes
            .iter()
            .map(|s| {
                s.parse::<DepAtom>()
                    .ok()
                    .map(|a| rewrite_dep_atom(updates.for_repo(a.repo.as_deref()), &a))
            })
            .collect::<Option<_>>()?;
        let exc_out_atoms: Vec<DepAtom> = excludes_output
            .iter()
            .map(|s| {
                s.parse::<DepAtom>()
                    .ok()
                    .map(|a| rewrite_dep_atom(updates.for_repo(a.repo.as_deref()), &a))
            })
            .collect::<Option<_>>()?;

        let prof = profile_iuse_eff.as_ref().unwrap();
        let mut out = Vec::new();
        for pkg in &vdb.packages {
            let (eff_cpv, eff_slot) = updates.effective_vdb_cpv_slot(pkg);
            let pkg_repo = (!pkg.repo.is_empty()).then_some(pkg.repo.as_str());
            if exc_out_atoms
                .iter()
                .any(|ex| ex.matches_pkg(&eff_cpv, Some(&eff_slot), pkg_repo))
            {
                continue;
            }
            let raw = match variable {
                "BDEPEND" => pkg.bdepend.as_str(),
                "DEPEND" => pkg.depend.as_str(),
                "RDEPEND" => pkg.rdepend.as_str(),
                "PDEPEND" => pkg.pdepend.as_str(),
                "IDEPEND" => pkg.idepend.as_str(),
                _ => unreachable!(),
            };
            if raw.trim().is_empty() {
                continue;
            }
            let pkg_updates = updates.for_repo(pkg_repo);
            let enabled = vdb_effective_enabled(pkg, prof);
            let mut dep_atoms = Vec::new();
            if let Ok(mut expr) = parse_dep_expr(raw) {
                rewrite_dep_expr(pkg_updates, &mut expr);
                collect_flat_dep_atoms(&expr, &enabled, &mut dep_atoms);
            } else {
                for tok in raw.split_whitespace() {
                    if let Ok(a) = tok.parse::<DepAtom>() {
                        dep_atoms.push(rewrite_dep_atom(pkg_updates, &a));
                    }
                }
            }
            let mut matched = false;
            for dep in &dep_atoms {
                if exc_atoms
                    .iter()
                    .any(|ex| dep_atom_matches_dep_atom(ex, dep))
                {
                    matched = false;
                    break;
                }
                if inc_atoms
                    .iter()
                    .any(|inc| dep_atom_matches_dep_atom(inc, dep))
                {
                    matched = true;
                }
            }
            if matched && let Some(atom) = vdb_slot_atom(updates, pkg) {
                out.push(atom);
            }
        }
        return Some(out);
    }

    if !excludes_output.is_empty() {
        return None;
    }

    if !matches!(
        variable,
        "PROPERTIES"
            | "CATEGORY"
            | "PN"
            | "SLOT"
            | "EAPI"
            | "LICENSE"
            | "RESTRICT"
            | "USE"
            | "DEFINED_PHASES"
            | "repository"
    ) {
        return None;
    }

    let inc_set: HashSet<&str> = includes.into_iter().collect();
    let exc_set: HashSet<&str> = excludes.into_iter().collect();
    let mut out = Vec::new();
    for pkg in &vdb.packages {
        if vdb_var_matches_tokens(pkg, variable, profile_iuse_eff.as_ref(), &inc_set, &exc_set)
            && let Some(atom) = vdb_slot_atom(updates, pkg)
        {
            out.push(atom);
        }
    }
    Some(out)
}

pub(crate) fn vdb_slot_atom(updates: &ScopedUpdates, pkg: &VdbPkg) -> Option<DepAtom> {
    let (eff_cpv, eff_slot) = updates.effective_vdb_cpv_slot(pkg);
    format!("{}:{}", eff_cpv.cpn(), eff_slot.slot)
        .parse::<DepAtom>()
        .ok()
}

fn vdb_effective_enabled(pkg: &VdbPkg, profile_iuse_eff: &BTreeSet<String>) -> BTreeSet<String> {
    let explicit: BTreeSet<String> = pkg.iuse.iter().map(|e| e.flag.clone()).collect();
    let mut iuse_effective = match &pkg.iuse_effective {
        Some(s) => s.clone(),
        None => {
            let mut s = explicit.clone();
            s.extend(profile_iuse_eff.iter().cloned());
            if pkg.eapi.parse::<u32>().unwrap_or(0) >= 5 {
                s.extend(pkg.use_enabled.iter().cloned());
            }
            s
        }
    };
    iuse_effective.extend(explicit);
    pkg.use_enabled
        .iter()
        .filter(|f| iuse_effective.contains(*f))
        .cloned()
        .collect()
}

fn vdb_var_matches_tokens(
    pkg: &VdbPkg,
    variable: &str,
    profile_iuse_eff: Option<&BTreeSet<String>>,
    includes: &HashSet<&str>,
    excludes: &HashSet<&str>,
) -> bool {
    let owned_tokens: Vec<String>;
    let tokens: Vec<&str> = match variable {
        "PROPERTIES" => {
            let enabled = vdb_effective_enabled(pkg, profile_iuse_eff.unwrap());
            owned_tokens = eval_token_expr(&pkg.properties, &enabled)
                .unwrap_or_default()
                .into_iter()
                .collect();
            owned_tokens.iter().map(String::as_str).collect()
        }
        "RESTRICT" => {
            let enabled = vdb_effective_enabled(pkg, profile_iuse_eff.unwrap());
            owned_tokens = eval_token_expr(&pkg.restrict, &enabled)
                .unwrap_or_default()
                .into_iter()
                .collect();
            owned_tokens.iter().map(String::as_str).collect()
        }
        "LICENSE" => {
            let enabled = vdb_effective_enabled(pkg, profile_iuse_eff.unwrap());
            owned_tokens = eval_license_tokens(&pkg.license, &enabled)
                .into_iter()
                .collect();
            owned_tokens.iter().map(String::as_str).collect()
        }
        "CATEGORY" => vec![pkg.cpv.category.as_str()],
        "PN" => vec![pkg.cpv.package.as_str()],
        "SLOT" => {
            owned_tokens = vec![pkg.slot.to_string()];
            owned_tokens.iter().map(String::as_str).collect()
        }
        "EAPI" => vec![pkg.eapi.as_str()],
        "USE" => {
            owned_tokens = vdb_effective_enabled(pkg, profile_iuse_eff.unwrap())
                .into_iter()
                .collect();
            owned_tokens.iter().map(String::as_str).collect()
        }
        "DEFINED_PHASES" => pkg.defined_phases.iter().map(String::as_str).collect(),
        "repository" => (!pkg.repo.is_empty())
            .then_some(pkg.repo.as_str())
            .into_iter()
            .collect(),
        _ => return false,
    };

    if !includes.is_empty() && !tokens.iter().any(|t| includes.contains(t)) {
        return false;
    }
    if !excludes.is_empty() && tokens.iter().any(|t| excludes.contains(t)) {
        return false;
    }
    true
}

fn eval_license_tokens(raw: &str, enabled: &BTreeSet<String>) -> BTreeSet<String> {
    if raw.trim().is_empty() {
        return BTreeSet::new();
    }
    // Use `eval_token_expr` when no `||` group is present; fall back to
    // `parse_license` for `|| ( ... )` license disjunctions so USE conditionals
    // are always evaluated accurately.
    if let Ok(tokens) = eval_token_expr(raw, enabled) {
        return tokens;
    }
    let Ok(expr) = parse_license(raw) else {
        return BTreeSet::new();
    };
    let mut out = BTreeSet::new();
    collect_active_license_tokens(&expr, enabled, &mut out);
    out
}

fn collect_active_license_tokens(
    expr: &DepExpr<String>,
    enabled: &BTreeSet<String>,
    out: &mut BTreeSet<String>,
) {
    match expr {
        DepExpr::Item(s) => {
            out.insert(s.clone());
        }
        DepExpr::AllOf(items) | DepExpr::AnyOf(items) => {
            for item in items {
                collect_active_license_tokens(item, enabled, out);
            }
        }
        DepExpr::UseCond {
            flag,
            negated,
            body,
        } => {
            if enabled.contains(flag) != *negated {
                for item in body {
                    collect_active_license_tokens(item, enabled, out);
                }
            }
        }
    }
}

/// Flattens a parsed `*DEPEND` expression against each installed VDB package's
/// active `USE` list (matching Portage `use_reduce(values, uselist=pkg_use, flat=True)`).
fn collect_flat_dep_atoms(
    expr: &DepExpr<DepAtom>,
    uselist: &BTreeSet<String>,
    out: &mut Vec<DepAtom>,
) {
    match expr {
        DepExpr::Item(atom) => out.push(atom.clone()),
        DepExpr::AllOf(items) | DepExpr::AnyOf(items) => {
            for item in items {
                collect_flat_dep_atoms(item, uselist, out);
            }
        }
        DepExpr::UseCond {
            flag,
            negated,
            body,
        } => {
            if uselist.contains(flag) != *negated {
                for item in body {
                    collect_flat_dep_atoms(item, uselist, out);
                }
            }
        }
    }
}

/// Matches a `VariableSet` `includes`/`excludes` atom pattern against a
/// dependency atom found inside VDB `*DEPEND` (mirroring Portage
/// `Atom(pattern).match(dep_atom)`).
fn dep_atom_matches_dep_atom(pattern: &DepAtom, target: &DepAtom) -> bool {
    if pattern.cpn != target.cpn {
        return false;
    }
    if !pattern.matches_repo(target.repo.as_deref()) {
        return false;
    }
    if let Some(pat_sd) = &pattern.slot
        && pat_sd.slot().is_some()
    {
        let Some(tgt_slot) = target.slot.as_ref().and_then(SlotDep::slot) else {
            return false;
        };
        let slot_obj = Slot {
            slot: tgt_slot.to_owned(),
            subslot: target
                .slot
                .as_ref()
                .and_then(SlotDep::subslot)
                .map(str::to_owned),
        };
        if !pat_sd.matches(&slot_obj) {
            return false;
        }
    }
    if pattern.op.is_some() {
        let Some(ver) = &target.version else {
            return false;
        };
        let cpv = Cpv {
            category: target.cpn.category.clone(),
            package: target.cpn.package.clone(),
            version: ver.clone(),
        };
        if !pattern.matches_cpv(&cpv) {
            return false;
        }
    }
    true
}
