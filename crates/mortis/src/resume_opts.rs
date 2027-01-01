//! Bidirectional modern Portage `mtimedb["resume"]["myopts"]` serialization
//! and restoration for `mortis --resume`, driven by `flag_defs::FLAGS`.
//!
//! Ephemeral UI/mode flags (`--ask`, `--color`, `--skipfirst`, `--tree`,
//! `--pretend`, `--resume`, `--dry-run`, `--verbose`, `--quiet`) are never
//! saved into `myopts` and are ignored on restore (matching Portage
//! `_emerge/actions.py`). Current CLI flags (`args.explicit.*`) always take
//! precedence over restored `myopts`.

use std::collections::{BTreeMap, BTreeSet, HashSet};

use mortis_exec::mtimedb::{ResumeEntry, ResumePkgType};
use mortis_plan::{ExecOptions, ResolveRequest};
use mortis_pms::{Cpv, DepAtom, DepExpr, UseDep, parse_dep_expr};
use mortis_solver::SolverData;
use mortis_store::use_eval::{PkgMeta, UseEvaluator};
use serde_json::Value;

use crate::args::WeaveArgs;
use crate::default_opts::ExplicitFlags;
use crate::flag_spec::apply::{BinpkgState, encode_myopt, parse_json_bool, restore_myopt};
use crate::flag_spec::{
    self, is_ephemeral_myopt, is_managed_myopt, is_persisted_myopt, persisted_myopt_specs,
};

/// Serializes active [`ResolveRequest`] and [`ExecOptions`] flags into modern
/// Portage-compatible `mtimedb["resume"]["myopts"]` entries, omitting ephemeral
/// UI flags and preserving explicit `false` negations so `EMERGE_DEFAULT_OPTS`
/// cannot override them on `--resume`.
pub(super) fn myopts_from_weave_args(
    req: &ResolveRequest,
    exec: &ExecOptions,
    explicit: &ExplicitFlags,
) -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    for (spec, fmt) in persisted_myopt_specs() {
        if let Some(binding) = spec.binding
            && let Some(val) = encode_myopt(spec, binding, fmt, req, exec, explicit)
        {
            map.insert(format!("--{}", spec.long), val);
        }
    }
    map
}

/// Restores saved Portage `myopts` into `args.request` and `args.exec` ONLY
/// where `!args.explicit.*`, preserving explicit CLI overrides (including
/// explicit negations such as `--usepkg=n` or `--keep-going=n`) and ignoring
/// ephemeral UI flags.
pub(super) fn restore_myopts(args: &mut WeaveArgs, myopts: &BTreeMap<String, Value>) {
    let explicit = &args.explicit;
    let mut saved_binpkg = BinpkgState::default();

    for (key, val) in myopts {
        if is_ephemeral_myopt(key) {
            continue;
        }
        // Modern Portage stores `-U` / `--changed-use` as `--reinstall: "changed-use"`.
        if key == "--reinstall" {
            if !explicit.changed_use && val.as_str() == Some("changed-use") {
                args.request.upgrade.changed_use = true;
            }
            continue;
        }
        if let Some(binding) = flag_spec::find_resume_opt(key).and_then(|s| s.binding) {
            restore_myopt(
                binding,
                val,
                &mut args.request,
                &mut args.exec,
                explicit,
                &mut saved_binpkg,
            );
        }
    }
    if saved_binpkg.any_set() {
        let cli_binpkg = explicit
            .binpkg_cli
            .unwrap_or_else(|| BinpkgState::from_explicit_fallback(&args.request, explicit));
        let mut combined = explicit.binpkg_env.unwrap_or_default();
        combined.overlay(saved_binpkg);
        combined.overlay(cli_binpkg);
        combined.finalize(&mut args.request);
    }
    args.exec.oneshot = args.request.selection.oneshot;
}

pub(super) fn is_managed_myopt_key(key: &str) -> bool {
    is_managed_myopt(key)
}

pub(super) fn is_explicit_false_bool_opt(key: &str, val: &Value) -> bool {
    is_persisted_myopt(key) && parse_json_bool(val) == Some(false)
}

pub(super) fn is_explicit_true_bool_opt(val: &Value) -> bool {
    parse_json_bool(val) == Some(true)
}

/// Fallback `--skipfirst` dependent cascade when the skipped first package
/// cannot be resolved (e.g. removed or masked from repos): evaluates each
/// remaining entry's active deps under [`UseEvaluator`] and iteratively skips
/// entries depending on a skipped CPV when no installed VDB package (or
/// surviving disjunctive branch) already satisfies that dependency.
pub(super) fn cascade_from_metadata(
    data: &SolverData,
    first: &ResumeEntry,
    tail: &[ResumeEntry],
) -> HashSet<String> {
    let evaluator = UseEvaluator::new(&data.config);
    let mut skipped: HashSet<String> = HashSet::from([first.cpv.clone()]);
    let mut cascade = HashSet::new();

    let pkg_deps: Vec<Option<(BTreeSet<String>, Vec<&str>)>> = tail
        .iter()
        .map(|entry| active_dep_sources(data, &evaluator, entry))
        .collect();

    loop {
        let remaining_cpvs: HashSet<&str> = tail
            .iter()
            .filter(|e| !skipped.contains(&e.cpv))
            .map(|e| e.cpv.as_str())
            .collect();
        let mut added = false;
        for (entry, deps_opt) in tail.iter().zip(&pkg_deps) {
            if skipped.contains(&entry.cpv) {
                continue;
            }
            let Some((enabled, raw_deps)) = deps_opt else {
                continue;
            };
            let broken = raw_deps.iter().any(|raw| {
                dep_string_broken_by_skipped(
                    raw,
                    enabled,
                    &skipped,
                    &remaining_cpvs,
                    data,
                    &evaluator,
                )
            });
            if broken {
                skipped.insert(entry.cpv.clone());
                cascade.insert(entry.cpv.clone());
                added = true;
            }
        }
        if !added {
            break;
        }
    }
    cascade
}

fn active_dep_sources<'a>(
    data: &'a SolverData,
    evaluator: &UseEvaluator,
    entry: &ResumeEntry,
) -> Option<(BTreeSet<String>, Vec<&'a str>)> {
    let lookup_binpkg = || {
        data.binpkgs
            .packages
            .iter()
            .find(|p| p.cpv.to_string() == entry.cpv)
            .map(|p| {
                (
                    p.use_enabled.clone(),
                    vec![p.rdepend.as_str(), p.idepend.as_str(), p.pdepend.as_str()],
                )
            })
    };
    let lookup_repo = || {
        data.repos
            .packages
            .iter()
            .find(|p| p.cpv.to_string() == entry.cpv)
            .map(|p| {
                let enabled = evaluator.eval_use(&PkgMeta::from(p)).enabled;
                (
                    enabled,
                    vec![
                        p.rdepend.as_str(),
                        p.depend.as_str(),
                        p.bdepend.as_str(),
                        p.idepend.as_str(),
                        p.pdepend.as_str(),
                    ],
                )
            })
    };
    match entry.pkg_type {
        ResumePkgType::Binary => lookup_binpkg().or_else(lookup_repo),
        ResumePkgType::Ebuild => lookup_repo().or_else(lookup_binpkg),
    }
}

fn dep_string_broken_by_skipped(
    raw: &str,
    enabled_use: &BTreeSet<String>,
    skipped_cpvs: &HashSet<String>,
    remaining_cpvs: &HashSet<&str>,
    data: &SolverData,
    evaluator: &UseEvaluator,
) -> bool {
    let Ok(expr) = parse_dep_expr(raw) else {
        return false;
    };
    dep_expr_broken(
        &expr,
        enabled_use,
        skipped_cpvs,
        remaining_cpvs,
        data,
        evaluator,
    )
}

fn dep_expr_is_active(node: &DepExpr<DepAtom>, parent_use: &BTreeSet<String>) -> bool {
    match node {
        DepExpr::Item(atom) => !atom.blocker.is_blocker(),
        DepExpr::AllOf(items) | DepExpr::AnyOf(items) => {
            items.iter().any(|c| dep_expr_is_active(c, parent_use))
        }
        DepExpr::UseCond {
            flag,
            negated,
            body,
        } => {
            parent_use.contains(flag) != *negated
                && body.iter().any(|c| dep_expr_is_active(c, parent_use))
        }
    }
}

fn dep_expr_broken(
    node: &DepExpr<DepAtom>,
    parent_use: &BTreeSet<String>,
    skipped_cpvs: &HashSet<String>,
    remaining_cpvs: &HashSet<&str>,
    data: &SolverData,
    evaluator: &UseEvaluator,
) -> bool {
    match node {
        DepExpr::Item(atom) => {
            !atom.blocker.is_blocker()
                && !vdb_satisfies_dep_atom(atom, parent_use, data)
                && skipped_cpvs
                    .iter()
                    .any(|cpv| candidate_cpv_matches_atom(atom, cpv, parent_use, data, evaluator))
        }
        DepExpr::AllOf(items) => items
            .iter()
            .any(|c| dep_expr_broken(c, parent_use, skipped_cpvs, remaining_cpvs, data, evaluator)),
        DepExpr::UseCond {
            flag,
            negated,
            body,
        } => {
            parent_use.contains(flag) != *negated
                && body.iter().any(|c| {
                    dep_expr_broken(c, parent_use, skipped_cpvs, remaining_cpvs, data, evaluator)
                })
        }
        DepExpr::AnyOf(branches) => {
            let active: Vec<&DepExpr<DepAtom>> = branches
                .iter()
                .filter(|b| dep_expr_is_active(b, parent_use))
                .collect();
            if active.is_empty() {
                return false;
            }
            let hits_skipped = active.iter().any(|b| {
                dep_expr_broken(b, parent_use, skipped_cpvs, remaining_cpvs, data, evaluator)
            });
            hits_skipped
                && !active
                    .iter()
                    .any(|b| dep_expr_satisfied(b, parent_use, remaining_cpvs, data, evaluator))
        }
    }
}

fn dep_expr_satisfied(
    node: &DepExpr<DepAtom>,
    parent_use: &BTreeSet<String>,
    remaining_cpvs: &HashSet<&str>,
    data: &SolverData,
    evaluator: &UseEvaluator,
) -> bool {
    match node {
        DepExpr::Item(atom) => {
            !atom.blocker.is_blocker()
                && (vdb_satisfies_dep_atom(atom, parent_use, data)
                    || remaining_cpvs.iter().any(|cpv| {
                        candidate_cpv_matches_atom(atom, cpv, parent_use, data, evaluator)
                    }))
        }
        DepExpr::AllOf(items) => items
            .iter()
            .filter(|c| dep_expr_is_active(c, parent_use))
            .all(|c| dep_expr_satisfied(c, parent_use, remaining_cpvs, data, evaluator)),
        DepExpr::UseCond {
            flag,
            negated,
            body,
        } => {
            parent_use.contains(flag) != *negated
                && body
                    .iter()
                    .filter(|c| dep_expr_is_active(c, parent_use))
                    .all(|c| dep_expr_satisfied(c, parent_use, remaining_cpvs, data, evaluator))
        }
        DepExpr::AnyOf(branches) => branches
            .iter()
            .filter(|b| dep_expr_is_active(b, parent_use))
            .any(|b| dep_expr_satisfied(b, parent_use, remaining_cpvs, data, evaluator)),
    }
}

fn vdb_satisfies_dep_atom(
    atom: &DepAtom,
    parent_use: &BTreeSet<String>,
    data: &SolverData,
) -> bool {
    if atom.blocker.is_blocker() {
        return false;
    }
    data.vdb.packages.iter().any(|pkg| {
        let repo = (!pkg.repo.is_empty()).then_some(pkg.repo.as_str());
        if !atom.matches_pkg(&pkg.cpv, Some(&pkg.slot), repo) {
            return false;
        }
        if atom.use_deps.is_empty() {
            return true;
        }
        let iuse_set = vdb_iuse_set(pkg);
        use_deps_satisfied(
            &atom.use_deps,
            parent_use,
            &pkg.use_enabled,
            iuse_set.as_ref(),
        )
    })
}

fn vdb_iuse_set(pkg: &mortis_store::vdb::VdbPkg) -> Option<HashSet<String>> {
    if let Some(eff) = &pkg.iuse_effective {
        return Some(eff.iter().cloned().collect());
    }
    if pkg.iuse.is_empty() {
        return None;
    }
    let mut set: HashSet<String> = pkg.iuse.iter().map(|e| e.flag.clone()).collect();
    set.extend(pkg.use_enabled.iter().cloned());
    Some(set)
}

fn candidate_cpv_matches_atom(
    atom: &DepAtom,
    cpv: &str,
    parent_use: &BTreeSet<String>,
    data: &SolverData,
    evaluator: &UseEvaluator,
) -> bool {
    if atom.blocker.is_blocker() {
        return false;
    }
    if let Some(rp) = data
        .repos
        .packages
        .iter()
        .find(|p| p.cpv.to_string() == cpv)
    {
        let repo = (!rp.repo.is_empty()).then_some(rp.repo.as_str());
        if !atom.matches_pkg(&rp.cpv, Some(&rp.slot), repo) {
            return false;
        }
        if atom.use_deps.is_empty() {
            return true;
        }
        let eval = evaluator.eval_use(&PkgMeta::from(rp));
        let iuse: HashSet<String> = eval.iuse_effective.into_iter().collect();
        return use_deps_satisfied(&atom.use_deps, parent_use, &eval.enabled, Some(&iuse));
    }
    if let Some(bp) = data
        .binpkgs
        .packages
        .iter()
        .find(|p| p.cpv.to_string() == cpv)
    {
        let repo = (!bp.repo.is_empty()).then_some(bp.repo.as_str());
        if !atom.matches_pkg(&bp.cpv, Some(&bp.slot), repo) {
            return false;
        }
        if atom.use_deps.is_empty() {
            return true;
        }
        let iuse = (!bp.iuse.is_empty()).then(|| {
            let mut s: HashSet<String> = bp.iuse.iter().map(|e| e.flag.clone()).collect();
            s.extend(bp.use_enabled.iter().cloned());
            s
        });
        return use_deps_satisfied(&atom.use_deps, parent_use, &bp.use_enabled, iuse.as_ref());
    }
    cpv.parse::<Cpv>()
        .is_ok_and(|parsed| atom.matches_cpv(&parsed))
}

fn use_deps_satisfied(
    use_deps: &[UseDep],
    parent_use: &BTreeSet<String>,
    cand_use: &BTreeSet<String>,
    cand_iuse: Option<&HashSet<String>>,
) -> bool {
    use_deps.iter().all(|ud| {
        let in_iuse = cand_iuse.is_none_or(|iuse| iuse.contains(&ud.flag));
        ud.matches_target(
            parent_use.contains(&ud.flag),
            in_iuse,
            cand_use.contains(&ud.flag),
        )
    })
}

#[cfg(test)]
#[path = "resume_opts_tests.rs"]
mod tests;
