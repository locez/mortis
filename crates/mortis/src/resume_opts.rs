//! Bidirectional Portage 3.0.83 `mtimedb["resume"]["myopts"]` serialization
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
use mortis_solver::SolverData;
use mortis_store::use_eval::{PkgMeta, UseEvaluator};
use serde_json::Value;

use crate::args::WeaveArgs;
use crate::completions::{split_atom_op, split_pf};
use crate::default_opts::ExplicitFlags;
use crate::flag_spec::apply::{BinpkgLocks, encode_myopt, parse_json_bool, restore_myopt};
use crate::flag_spec::{self, is_ephemeral_myopt, is_managed_myopt, persisted_myopt_specs};

/// Serializes active [`ResolveRequest`] and [`ExecOptions`] flags into Portage
/// 3.0.83-compatible `mtimedb["resume"]["myopts"]` entries, omitting ephemeral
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
    let locks = BinpkgLocks::from_state(&args.request, explicit);

    for (key, val) in myopts {
        if is_ephemeral_myopt(key) {
            continue;
        }
        // Portage 3.0.83 stores `-U` / `--changed-use` as `--reinstall: "changed-use"`.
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
                locks,
            );
        }
    }
    args.exec.oneshot = args.request.selection.oneshot;
}

pub(super) fn is_managed_myopt_key(key: &str) -> bool {
    is_managed_myopt(key)
}

pub(super) fn is_explicit_false_bool_opt(key: &str, val: &Value) -> bool {
    !is_ephemeral_myopt(key) && parse_json_bool(val) == Some(false)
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

#[derive(Debug)]
enum DepNode<'a> {
    Atom(&'a str),
    AllOf(Vec<DepNode<'a>>),
    AnyOf(Vec<DepNode<'a>>),
}

fn dep_string_broken_by_skipped(
    raw: &str,
    enabled_use: &BTreeSet<String>,
    skipped_cpvs: &HashSet<String>,
    remaining_cpvs: &HashSet<&str>,
    data: &SolverData,
    evaluator: &UseEvaluator,
) -> bool {
    let tokens: Vec<&str> = raw.split_ascii_whitespace().collect();
    let mut pos = 0;
    let nodes = parse_dep_nodes(&tokens, &mut pos, enabled_use, true);
    dep_node_broken(
        &DepNode::AllOf(nodes),
        enabled_use,
        skipped_cpvs,
        remaining_cpvs,
        data,
        evaluator,
    )
}

fn parse_dep_nodes<'a>(
    tokens: &[&'a str],
    pos: &mut usize,
    enabled_use: &BTreeSet<String>,
    active: bool,
) -> Vec<DepNode<'a>> {
    let mut out = Vec::new();
    while *pos < tokens.len() {
        let tok = tokens[*pos];
        *pos += 1;
        match tok {
            ")" => break,
            "(" => {
                let children = parse_dep_nodes(tokens, pos, enabled_use, active);
                if active && !children.is_empty() {
                    out.push(DepNode::AllOf(children));
                }
            }
            "||" if tokens.get(*pos) == Some(&"(") => {
                *pos += 1;
                let children = parse_dep_nodes(tokens, pos, enabled_use, active);
                if active && !children.is_empty() {
                    out.push(DepNode::AnyOf(children));
                }
            }
            cond if cond.ends_with('?') && tokens.get(*pos) == Some(&"(") => {
                *pos += 1;
                let cond_ok = if let Some(neg) = cond.strip_prefix('!') {
                    !enabled_use.contains(&neg[..neg.len() - 1])
                } else {
                    enabled_use.contains(&cond[..cond.len() - 1])
                };
                let children = parse_dep_nodes(tokens, pos, enabled_use, active && cond_ok);
                if active && cond_ok && !children.is_empty() {
                    out.push(DepNode::AllOf(children));
                }
            }
            atom if active && !atom.starts_with('!') && atom.contains('/') => {
                out.push(DepNode::Atom(atom));
            }
            _ => {}
        }
    }
    out
}

fn dep_node_broken(
    node: &DepNode<'_>,
    parent_use: &BTreeSet<String>,
    skipped_cpvs: &HashSet<String>,
    remaining_cpvs: &HashSet<&str>,
    data: &SolverData,
    evaluator: &UseEvaluator,
) -> bool {
    match node {
        DepNode::Atom(atom) => {
            !vdb_satisfies_dep_atom(atom, parent_use, data)
                && skipped_cpvs
                    .iter()
                    .any(|cpv| candidate_cpv_matches_atom(atom, cpv, parent_use, data, evaluator))
        }
        DepNode::AllOf(items) => items
            .iter()
            .any(|c| dep_node_broken(c, parent_use, skipped_cpvs, remaining_cpvs, data, evaluator)),
        DepNode::AnyOf(branches) => {
            if branches.is_empty() {
                return false;
            }
            let hits_skipped = branches.iter().any(|b| {
                dep_node_broken(b, parent_use, skipped_cpvs, remaining_cpvs, data, evaluator)
            });
            if !hits_skipped {
                return false;
            }
            !branches
                .iter()
                .any(|b| dep_node_satisfied(b, parent_use, remaining_cpvs, data, evaluator))
        }
    }
}

fn dep_node_satisfied(
    node: &DepNode<'_>,
    parent_use: &BTreeSet<String>,
    remaining_cpvs: &HashSet<&str>,
    data: &SolverData,
    evaluator: &UseEvaluator,
) -> bool {
    match node {
        DepNode::Atom(atom) => {
            vdb_satisfies_dep_atom(atom, parent_use, data)
                || remaining_cpvs
                    .iter()
                    .any(|cpv| candidate_cpv_matches_atom(atom, cpv, parent_use, data, evaluator))
        }
        DepNode::AllOf(items) => items
            .iter()
            .all(|c| dep_node_satisfied(c, parent_use, remaining_cpvs, data, evaluator)),
        DepNode::AnyOf(branches) => branches
            .iter()
            .any(|b| dep_node_satisfied(b, parent_use, remaining_cpvs, data, evaluator)),
    }
}

fn vdb_satisfies_dep_atom(atom: &str, parent_use: &BTreeSet<String>, data: &SolverData) -> bool {
    let use_bracket = extract_use_bracket(atom);
    data.vdb.packages.iter().any(|pkg| {
        let cpv_s = pkg.cpv.to_string();
        if !dep_atom_matches_cpv_and_slot(atom, &cpv_s, &pkg.slot.slot) {
            return false;
        }
        let Some(bracket) = use_bracket else {
            return true;
        };
        let iuse_set = vdb_iuse_set(pkg);
        use_deps_satisfied(bracket, parent_use, &pkg.use_enabled, iuse_set.as_ref())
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
    atom: &str,
    cpv: &str,
    parent_use: &BTreeSet<String>,
    data: &SolverData,
    evaluator: &UseEvaluator,
) -> bool {
    let use_bracket = extract_use_bracket(atom);
    if let Some(rp) = data
        .repos
        .packages
        .iter()
        .find(|p| p.cpv.to_string() == cpv)
    {
        if !dep_atom_matches_cpv_and_slot(atom, cpv, &rp.slot.slot) {
            return false;
        }
        let Some(bracket) = use_bracket else {
            return true;
        };
        let eval = evaluator.eval_use(&PkgMeta::from(rp));
        let iuse: HashSet<String> = eval.iuse_effective.into_iter().collect();
        return use_deps_satisfied(bracket, parent_use, &eval.enabled, Some(&iuse));
    }
    if let Some(bp) = data
        .binpkgs
        .packages
        .iter()
        .find(|p| p.cpv.to_string() == cpv)
    {
        if !dep_atom_matches_cpv_and_slot(atom, cpv, &bp.slot.slot) {
            return false;
        }
        let Some(bracket) = use_bracket else {
            return true;
        };
        let iuse = (!bp.iuse.is_empty()).then(|| {
            let mut s: HashSet<String> = bp.iuse.iter().map(|e| e.flag.clone()).collect();
            s.extend(bp.use_enabled.iter().cloned());
            s
        });
        return use_deps_satisfied(bracket, parent_use, &bp.use_enabled, iuse.as_ref());
    }
    dep_atom_matches_cpv_and_slot(atom, cpv, "")
}

fn extract_use_bracket(atom: &str) -> Option<&str> {
    let (_, after) = atom.split_once('[')?;
    let (inner, _) = after.split_once(']')?;
    (!inner.is_empty()).then_some(inner)
}

/// Evaluates PMS §8.2.6.4 `[use]` dependency constraints (`flag`, `-flag`,
/// `flag?`, `!flag?`, `flag=`, `!flag=`, with optional `(+)`/`(-)` defaults).
fn use_deps_satisfied(
    bracket: &str,
    parent_use: &BTreeSet<String>,
    cand_use: &BTreeSet<String>,
    cand_iuse: Option<&HashSet<String>>,
) -> bool {
    for raw in bracket.split(',') {
        let tok = raw.trim();
        if tok.is_empty() {
            continue;
        }
        let (mode, body) = if let Some(rest) = tok.strip_suffix('?') {
            if let Some(r) = rest.strip_prefix('!') {
                ('n', r) // !flag?: if !parent -> cand disabled
            } else {
                ('q', rest) // flag?: if parent -> cand enabled
            }
        } else if let Some(rest) = tok.strip_suffix('=') {
            if let Some(r) = rest.strip_prefix('!') {
                ('x', r) // !flag=: cand == !parent
            } else {
                ('e', rest) // flag=: cand == parent
            }
        } else if let Some(rest) = tok.strip_prefix('-') {
            ('-', rest) // -flag: cand disabled
        } else {
            ('+', tok) // flag: cand enabled
        };

        let (flag, default) = if let Some(f) = body.strip_suffix("(+)") {
            (f, Some(true))
        } else if let Some(f) = body.strip_suffix("(-)") {
            (f, Some(false))
        } else {
            (body, None)
        };
        if flag.is_empty() {
            continue;
        }

        let cand_on = match cand_iuse {
            Some(iuse) if !iuse.contains(flag) => match default {
                Some(d) => d,
                None => return false,
            },
            _ => cand_use.contains(flag),
        };
        let parent_on = parent_use.contains(flag);
        let ok = match mode {
            '+' => cand_on,
            '-' => !cand_on,
            'q' => !parent_on || cand_on,
            'n' => parent_on || !cand_on,
            'e' => cand_on == parent_on,
            'x' => cand_on != parent_on,
            _ => true,
        };
        if !ok {
            return false;
        }
    }
    true
}

fn dep_atom_matches_cpv_and_slot(atom: &str, cpv: &str, cand_slot: &str) -> bool {
    let (op, rest) = split_atom_op(atom.trim());
    if matches!(op, "!" | "!!") {
        return false;
    }
    let no_use = rest.split('[').next().unwrap_or(rest);
    let no_repo = no_use.split("::").next().unwrap_or(no_use);
    let (head, req_slot) = match no_repo.split_once(':') {
        Some((h, s)) => (h, Some(s)),
        None => (no_repo, None),
    };
    if let Some(slot_spec) = req_slot
        && !cand_slot.is_empty()
    {
        let base_req = slot_spec
            .trim_end_matches(['=', '*'])
            .split('/')
            .next()
            .unwrap_or("");
        if !base_req.is_empty() && base_req != cand_slot {
            return false;
        }
    }

    let Some((cand_cat, cand_pf)) = cpv.split_once('/') else {
        return false;
    };
    let Some((cand_pn, cand_ver)) = split_pf(cand_pf) else {
        return false;
    };
    let Some((atom_cat, atom_tail)) = head.split_once('/') else {
        return false;
    };
    if atom_cat != cand_cat {
        return false;
    }
    if op.is_empty() {
        return atom_tail == cand_pn;
    }
    let glob = op == "=" && atom_tail.ends_with('*');
    let stripped = if glob {
        atom_tail.trim_end_matches('*')
    } else {
        atom_tail
    };
    let Some((atom_pn, atom_ver)) = split_pf(stripped) else {
        return false;
    };
    if atom_pn != cand_pn {
        return false;
    }
    if glob {
        return cand_ver.starts_with(atom_ver);
    }
    match op {
        "=" => cand_ver == atom_ver,
        "~" => strip_revision(cand_ver) == strip_revision(atom_ver),
        ">=" => crate::completions::cmp_pms_version(cand_ver, atom_ver).is_ge(),
        "<=" => crate::completions::cmp_pms_version(cand_ver, atom_ver).is_le(),
        ">" => crate::completions::cmp_pms_version(cand_ver, atom_ver).is_gt(),
        "<" => crate::completions::cmp_pms_version(cand_ver, atom_ver).is_lt(),
        _ => false,
    }
}

fn strip_revision(ver: &str) -> &str {
    match ver.rsplit_once("-r") {
        Some((base, rev)) if !rev.is_empty() && rev.bytes().all(|b| b.is_ascii_digit()) => base,
        _ => ver,
    }
}

#[cfg(test)]
#[path = "resume_opts_tests.rs"]
mod tests;
