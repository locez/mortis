//! Bidirectional Portage 3.0.83 `mtimedb["resume"]["myopts"]` serialization
//! and restoration for `mortis --resume`.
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

/// Managed `mtimedb["resume"]["myopts"]` keys owned by this module (including
/// ephemeral UI flags that must never be copied from stale `myopts`).
pub(super) const MANAGED_MYOPT_KEYS: &[&str] = &[
    "--update",
    "--deep",
    "--newuse",
    "--changed-use",
    "--reinstall",
    "--oneshot",
    "--emptytree",
    "--noreplace",
    "--changed-slot",
    "--usepkg",
    "--getbinpkg",
    "--usepkgonly",
    "--getbinpkgonly",
    "--keep-going",
    "--with-bdeps",
    "--dynamic-deps",
    "--rebuilt-binaries",
    "--binpkg-changed-deps",
    "--binpkg-respect-use",
    "--usepkg-exclude-live",
    "--exclude",
    "--usepkg-exclude",
    "--usepkg-include",
    "--getbinpkg-exclude",
    "--getbinpkg-include",
    "--ask",
    "--color",
    "--skipfirst",
    "--tree",
    "--pretend",
    "--resume",
    "--dry-run",
    "--verbose",
    "--verbose-conflicts",
    "--quiet",
];

/// Ephemeral flags omitted when writing `myopts` and ignored when restoring
/// `myopts` from `mtimedb` (matching Portage `_emerge/actions.py`).
const EPHEMERAL_OPTS: &[&str] = &[
    "--ask",
    "--color",
    "--skipfirst",
    "--tree",
    "--pretend",
    "--resume",
    "--dry-run",
    "--verbose",
    "--verbose-conflicts",
    "--quiet",
];

/// Serializes active [`ResolveRequest`] and [`ExecOptions`] flags into Portage
/// 3.0.83-compatible `mtimedb["resume"]["myopts"]` entries, omitting ephemeral
/// UI flags.
pub(super) fn myopts_from_weave_args(
    req: &ResolveRequest,
    exec: &ExecOptions,
) -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    if req.update {
        map.insert("--update".to_owned(), Value::Bool(true));
    }
    if req.deep {
        map.insert("--deep".to_owned(), Value::Bool(true));
    }
    if req.newuse {
        map.insert("--newuse".to_owned(), Value::Bool(true));
    }
    if req.changed_use {
        map.insert("--changed-use".to_owned(), Value::Bool(true));
    }
    if req.oneshot || exec.oneshot {
        map.insert("--oneshot".to_owned(), Value::Bool(true));
    }
    if req.empty_tree {
        map.insert("--emptytree".to_owned(), Value::Bool(true));
    }
    if req.noreplace {
        map.insert("--noreplace".to_owned(), Value::Bool(true));
    }
    if req.changed_slot {
        map.insert("--changed-slot".to_owned(), Value::Bool(true));
    }
    if req.usepkg {
        map.insert("--usepkg".to_owned(), Value::Bool(true));
    }
    if req.getbinpkg {
        map.insert("--getbinpkg".to_owned(), Value::Bool(true));
    }
    if req.usepkgonly {
        map.insert("--usepkgonly".to_owned(), Value::Bool(true));
    }
    if req.usepkgonly && req.getbinpkg {
        map.insert("--getbinpkgonly".to_owned(), Value::Bool(true));
    }
    if exec.keep_going {
        map.insert("--keep-going".to_owned(), Value::Bool(true));
    }
    if let Some(b) = req.with_bdeps {
        map.insert("--with-bdeps".to_owned(), yn_val(b));
    }
    map.insert("--dynamic-deps".to_owned(), yn_val(req.dynamic_deps));
    if let Some(b) = req.rebuilt_binaries {
        map.insert("--rebuilt-binaries".to_owned(), opt_bool_portage_val(b));
    }
    if let Some(b) = req.binpkg_changed_deps {
        map.insert("--binpkg-changed-deps".to_owned(), yn_val(b));
    }
    if let Some(b) = req.binpkg_respect_use {
        map.insert("--binpkg-respect-use".to_owned(), yn_val(b));
    }
    if let Some(b) = req.usepkg_exclude_live {
        map.insert("--usepkg-exclude-live".to_owned(), opt_bool_portage_val(b));
    }
    insert_atom_list(&mut map, "--exclude", &req.exclude);
    insert_atom_list(&mut map, "--usepkg-exclude", &req.usepkg_exclude);
    insert_atom_list(&mut map, "--usepkg-include", &req.usepkg_include);
    insert_atom_list(&mut map, "--getbinpkg-exclude", &req.getbinpkg_exclude);
    insert_atom_list(&mut map, "--getbinpkg-include", &req.getbinpkg_include);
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
        if EPHEMERAL_OPTS.contains(&key.as_str()) {
            continue;
        }
        match key.as_str() {
            "--update" if !explicit.update => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.update = b;
                }
            }
            "--deep" if !explicit.deep => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.deep = b;
                }
            }
            "--newuse" if !explicit.newuse => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.newuse = b;
                }
            }
            "--changed-use" if !explicit.changed_use => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.changed_use = b;
                }
            }
            // Portage 3.0.83 stores `-U` / `--changed-use` as `--reinstall: "changed-use"`.
            "--reinstall" if !explicit.changed_use => {
                if val.as_str() == Some("changed-use") {
                    args.request.changed_use = true;
                }
            }
            "--oneshot" if !explicit.oneshot => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.oneshot = b;
                }
            }
            "--emptytree" if !args.request.empty_tree => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.empty_tree = b;
                }
            }
            "--noreplace" if !explicit.noreplace => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.noreplace = b;
                }
            }
            "--changed-slot" if !explicit.changed_slot => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.changed_slot = b;
                }
            }
            "--usepkg" if !explicit.usepkg => {
                if let Some(on) = parse_opt_bool(val) {
                    args.request.usepkg = on;
                    if !on {
                        if !explicit.getbinpkg {
                            args.request.getbinpkg = false;
                        }
                        if !explicit.usepkgonly {
                            args.request.usepkgonly = false;
                        }
                    }
                }
            }
            "--getbinpkg" => {
                if locks.no_usepkg || locks.no_getbinpkgonly {
                    continue;
                }
                if let Some(on) = parse_opt_bool(val) {
                    if !explicit.getbinpkg && !explicit.getbinpkgonly {
                        args.request.getbinpkg = on;
                    }
                    if on && !explicit.usepkg && !explicit.getbinpkgonly {
                        args.request.usepkg = true;
                    }
                }
            }
            "--usepkgonly" => {
                if locks.no_usepkg || locks.no_usepkgonly || locks.no_getbinpkgonly {
                    continue;
                }
                if let Some(on) = parse_opt_bool(val) {
                    if !explicit.usepkgonly && !explicit.getbinpkgonly {
                        args.request.usepkgonly = on;
                    }
                    if on && !explicit.usepkg && !explicit.getbinpkgonly {
                        args.request.usepkg = true;
                    }
                }
            }
            "--getbinpkgonly" => {
                if locks.no_usepkg
                    || locks.no_getbinpkg
                    || locks.no_usepkgonly
                    || locks.no_getbinpkgonly
                {
                    continue;
                }
                if let Some(on) = parse_opt_bool(val) {
                    if !explicit.usepkgonly && !explicit.getbinpkgonly {
                        args.request.usepkgonly = on;
                    }
                    if !explicit.getbinpkg && !explicit.getbinpkgonly {
                        args.request.getbinpkg = on;
                    }
                    if on && !explicit.usepkg && !explicit.getbinpkgonly {
                        args.request.usepkg = true;
                    }
                }
            }
            "--keep-going" if !explicit.keep_going => {
                if let Some(b) = parse_opt_bool(val) {
                    args.exec.keep_going = b;
                }
            }
            "--with-bdeps" if !explicit.with_bdeps => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.with_bdeps = Some(b);
                }
            }
            "--dynamic-deps" if !explicit.dynamic_deps => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.dynamic_deps = b;
                }
            }
            "--rebuilt-binaries" if !explicit.rebuilt_binaries => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.rebuilt_binaries = Some(b);
                }
            }
            "--binpkg-changed-deps" if !explicit.binpkg_changed_deps => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.binpkg_changed_deps = Some(b);
                }
            }
            "--binpkg-respect-use" if !explicit.binpkg_respect_use => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.binpkg_respect_use = Some(b);
                }
            }
            "--usepkg-exclude-live" if !explicit.usepkg_exclude_live => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.usepkg_exclude_live = Some(b);
                }
            }
            "--exclude" if args.request.exclude.is_empty() => {
                args.request.exclude = parse_opt_atoms(val);
            }
            "--usepkg-exclude" if args.request.usepkg_exclude.is_empty() => {
                args.request.usepkg_exclude = parse_opt_atoms(val);
            }
            "--usepkg-include" if args.request.usepkg_include.is_empty() => {
                args.request.usepkg_include = parse_opt_atoms(val);
            }
            "--getbinpkg-exclude" if args.request.getbinpkg_exclude.is_empty() => {
                args.request.getbinpkg_exclude = parse_opt_atoms(val);
            }
            "--getbinpkg-include" if args.request.getbinpkg_include.is_empty() => {
                args.request.getbinpkg_include = parse_opt_atoms(val);
            }
            _ => {}
        }
    }
    args.exec.oneshot = args.request.oneshot;
}

/// Snapshot of explicit CLI binpkg negations so `--usepkg=n` blocks restored
/// `--getbinpkg` / `--usepkgonly` / `--getbinpkgonly`.
#[derive(Clone, Copy)]
struct BinpkgLocks {
    no_usepkg: bool,
    no_getbinpkg: bool,
    no_usepkgonly: bool,
    no_getbinpkgonly: bool,
}

impl BinpkgLocks {
    fn from_state(req: &ResolveRequest, explicit: &ExplicitFlags) -> Self {
        Self {
            no_usepkg: explicit.usepkg && !req.usepkg,
            no_getbinpkg: explicit.getbinpkg && !req.getbinpkg,
            no_usepkgonly: explicit.usepkgonly && !req.usepkgonly,
            no_getbinpkgonly: explicit.getbinpkgonly && !req.getbinpkg && !req.usepkgonly,
        }
    }
}

fn yn_val(b: bool) -> Value {
    Value::String(if b { "y" } else { "n" }.to_owned())
}

fn opt_bool_portage_val(b: bool) -> Value {
    if b {
        Value::Bool(true)
    } else {
        Value::String("n".to_owned())
    }
}

fn insert_atom_list(map: &mut BTreeMap<String, Value>, key: &str, atoms: &[String]) {
    if !atoms.is_empty() {
        map.insert(
            key.to_owned(),
            Value::Array(atoms.iter().cloned().map(Value::String).collect()),
        );
    }
}

fn parse_opt_bool(val: &Value) -> Option<bool> {
    match val {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.as_str() {
            "y" | "yes" | "true" | "1" => Some(true),
            "n" | "no" | "false" | "0" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn parse_opt_atoms(val: &Value) -> Vec<String> {
    match val {
        Value::Array(items) => items
            .iter()
            .filter_map(Value::as_str)
            .flat_map(|s| s.split_ascii_whitespace())
            .map(str::to_owned)
            .collect(),
        Value::String(s) => s.split_ascii_whitespace().map(str::to_owned).collect(),
        _ => Vec::new(),
    }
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
                dep_string_broken_by_skipped(raw, enabled, &skipped, &remaining_cpvs, data)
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
) -> bool {
    let tokens: Vec<&str> = raw.split_ascii_whitespace().collect();
    let mut pos = 0;
    let nodes = parse_dep_nodes(&tokens, &mut pos, enabled_use, true);
    dep_node_broken(&DepNode::AllOf(nodes), skipped_cpvs, remaining_cpvs, data)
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
    skipped_cpvs: &HashSet<String>,
    remaining_cpvs: &HashSet<&str>,
    data: &SolverData,
) -> bool {
    match node {
        DepNode::Atom(atom) => {
            !vdb_satisfies_dep_atom(atom, data)
                && skipped_cpvs
                    .iter()
                    .any(|cpv| dep_atom_matches_cpv(atom, cpv))
        }
        DepNode::AllOf(items) => items
            .iter()
            .any(|c| dep_node_broken(c, skipped_cpvs, remaining_cpvs, data)),
        DepNode::AnyOf(branches) => {
            if branches.is_empty() {
                return false;
            }
            let hits_skipped = branches
                .iter()
                .any(|b| dep_node_broken(b, skipped_cpvs, remaining_cpvs, data));
            if !hits_skipped {
                return false;
            }
            !branches
                .iter()
                .any(|b| dep_node_satisfied(b, remaining_cpvs, data))
        }
    }
}

fn dep_node_satisfied(
    node: &DepNode<'_>,
    remaining_cpvs: &HashSet<&str>,
    data: &SolverData,
) -> bool {
    match node {
        DepNode::Atom(atom) => {
            vdb_satisfies_dep_atom(atom, data)
                || remaining_cpvs
                    .iter()
                    .any(|cpv| dep_atom_matches_cpv(atom, cpv))
        }
        DepNode::AllOf(items) => items
            .iter()
            .all(|c| dep_node_satisfied(c, remaining_cpvs, data)),
        DepNode::AnyOf(branches) => branches
            .iter()
            .any(|b| dep_node_satisfied(b, remaining_cpvs, data)),
    }
}

fn vdb_satisfies_dep_atom(atom: &str, data: &SolverData) -> bool {
    data.vdb.packages.iter().any(|pkg| {
        let cpv_s = pkg.cpv.to_string();
        dep_atom_matches_cpv_and_slot(atom, &cpv_s, &pkg.slot.slot)
    })
}

fn dep_atom_matches_cpv(atom: &str, cpv: &str) -> bool {
    dep_atom_matches_cpv_and_slot(atom, cpv, "")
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
mod tests {
    use serde_json::json;

    use super::*;
    use crate::args::{Command, parse};

    fn parse_weave(argv: &[&str]) -> WeaveArgs {
        match parse(argv.iter().map(Into::into)).unwrap() {
            Command::Weave(w) => w,
            other => panic!("expected Weave, got {other:?}"),
        }
    }

    #[test]
    fn myopts_serializes_active_flags_and_omits_ephemeral_ui_flags() {
        let args = parse_weave(&[
            "weave",
            "-uDN1e",
            "-G",
            "-p",
            "-t",
            "-v",
            "--color=always",
            "--verbose-conflicts",
            "--backtrack=30",
            "--keep-going",
            "--with-bdeps=y",
            "--dynamic-deps=y",
            "--rebuilt-binaries=y",
            "--binpkg-changed-deps=n",
            "--binpkg-respect-use=n",
            "--changed-slot",
            "--exclude=dev-libs/foo",
            "--usepkg-exclude=app-misc/bar",
            "--usepkg-include=app-misc/*",
            "--getbinpkg-exclude=sys-apps/baz",
            "--getbinpkg-include=*/*",
            "--usepkg-exclude-live=y",
            "@world",
        ]);
        let opts = myopts_from_weave_args(&args.request, &args.exec);

        for k in [
            "--update",
            "--deep",
            "--newuse",
            "--oneshot",
            "--emptytree",
            "--changed-slot",
            "--usepkg",
            "--getbinpkg",
            "--usepkgonly",
            "--getbinpkgonly",
            "--keep-going",
            "--rebuilt-binaries",
            "--usepkg-exclude-live",
        ] {
            assert_eq!(opts.get(k), Some(&Value::Bool(true)), "missing {k}");
        }
        assert_eq!(opts.get("--with-bdeps"), Some(&json!("y")));
        assert_eq!(opts.get("--dynamic-deps"), Some(&json!("y")));
        assert_eq!(opts.get("--binpkg-changed-deps"), Some(&json!("n")));
        assert_eq!(opts.get("--binpkg-respect-use"), Some(&json!("n")));
        assert_eq!(opts.get("--exclude"), Some(&json!(["dev-libs/foo"])));
        assert_eq!(opts.get("--usepkg-exclude"), Some(&json!(["app-misc/bar"])));
        assert_eq!(opts.get("--usepkg-include"), Some(&json!(["app-misc/*"])));
        assert_eq!(
            opts.get("--getbinpkg-exclude"),
            Some(&json!(["sys-apps/baz"]))
        );
        assert_eq!(opts.get("--getbinpkg-include"), Some(&json!(["*/*"])));
        for ephemeral in EPHEMERAL_OPTS {
            assert!(!opts.contains_key(*ephemeral), "leaked {ephemeral}");
        }
    }

    #[test]
    fn restore_myopts_honors_cli_precedence_negations_and_ignores_ephemeral() {
        let mut myopts = BTreeMap::new();
        myopts.insert("--update".to_owned(), json!(true));
        myopts.insert("--oneshot".to_owned(), json!(true));
        myopts.insert("--keep-going".to_owned(), json!(true));
        myopts.insert("--usepkg".to_owned(), json!(true));
        myopts.insert("--getbinpkg".to_owned(), json!(true));
        myopts.insert("--reinstall".to_owned(), json!("changed-use"));
        myopts.insert("--with-bdeps".to_owned(), json!("y"));
        myopts.insert("--exclude".to_owned(), json!(["dev-libs/saved"]));
        // Ephemeral flags must be ignored on restore.
        myopts.insert("--ask".to_owned(), json!(true));
        myopts.insert("--tree".to_owned(), json!(true));
        myopts.insert("--color".to_owned(), json!("n"));
        myopts.insert("--skipfirst".to_owned(), json!(true));
        myopts.insert("--verbose-conflicts".to_owned(), json!(true));
        myopts.insert("--backtrack".to_owned(), json!(30));

        let mut plain = parse_weave(&["--resume"]);
        restore_myopts(&mut plain, &myopts);
        assert!(!plain.request.verbose_conflicts);
        assert_eq!(plain.backtrack, None);
        assert!(plain.request.update);
        assert!(plain.request.oneshot);
        assert!(plain.exec.oneshot);
        assert!(plain.request.changed_use);
        assert!(plain.exec.keep_going);
        assert!(plain.request.usepkg);
        assert!(plain.request.getbinpkg);
        assert!(plain.request.dynamic_deps);
        assert_eq!(plain.request.with_bdeps, Some(true));
        assert_eq!(plain.request.exclude, vec!["dev-libs/saved"]);
        assert!(!plain.ask);
        assert!(!plain.tree);
        assert!(!plain.skipfirst);

        // Saved `--dynamic-deps=n` restores false, while explicit CLI `--dynamic-deps=y` wins.
        myopts.insert("--dynamic-deps".to_owned(), json!("n"));
        let mut from_static = parse_weave(&["--resume"]);
        restore_myopts(&mut from_static, &myopts);
        assert!(!from_static.request.dynamic_deps);

        // Explicit CLI negations/overrides win over saved myopts.
        let mut overridden = parse_weave(&[
            "--resume",
            "--keep-going=n",
            "--usepkg=n",
            "--with-bdeps=n",
            "--dynamic-deps=y",
            "--exclude=dev-libs/cli",
        ]);
        restore_myopts(&mut overridden, &myopts);
        assert!(!overridden.exec.keep_going);
        assert!(!overridden.request.usepkg);
        assert!(!overridden.request.getbinpkg);
        assert!(overridden.request.dynamic_deps);
        assert_eq!(overridden.request.with_bdeps, Some(false));
        assert_eq!(overridden.request.exclude, vec!["dev-libs/cli"]);
    }

    #[test]
    fn fallback_dep_walker_respects_use_conditionals_and_any_of_vdb() {
        let data = SolverData {
            config: Default::default(),
            repos: Default::default(),
            vdb: mortis_store::vdb::VdbIndex::from_packages(vec![mortis_store::vdb::VdbPkg {
                cpn: "dev-libs/alt".parse().unwrap(),
                cpv: "dev-libs/alt-1.0".parse().unwrap(),
                slot: "0".parse().unwrap(),
                eapi: "8".into(),
                repo: "test".into(),
                depend: String::new(),
                rdepend: String::new(),
                bdepend: String::new(),
                idepend: String::new(),
                pdepend: String::new(),
                license: String::new(),
                description: String::new(),
                homepage: String::new(),
                keywords: Vec::new(),
                use_enabled: Default::default(),
                iuse: Vec::new(),
                iuse_effective: None,
                counter: 1,
                build_time: 0,
                build_id: None,
                binpkg_md5: None,
                size: 0,
                defined_phases: Vec::new(),
                restrict: String::new(),
                properties: String::new(),
            }]),
            binpkgs: Default::default(),
        };
        let skipped = HashSet::from(["dev-libs/a-2.0".to_owned()]);
        let rem = HashSet::from(["dev-libs/ok-1.0"]);
        let empty_use = BTreeSet::new();
        let foo_use = BTreeSet::from(["foo".to_owned()]);

        assert!(!dep_string_broken_by_skipped(
            "foo? ( >=dev-libs/a-2.0 )",
            &empty_use,
            &skipped,
            &rem,
            &data,
        ));
        assert!(dep_string_broken_by_skipped(
            "foo? ( >=dev-libs/a-2.0 )",
            &foo_use,
            &skipped,
            &rem,
            &data,
        ));
        assert!(!dep_string_broken_by_skipped(
            "|| ( dev-libs/a dev-libs/alt )",
            &empty_use,
            &skipped,
            &rem,
            &data,
        ));
        assert!(!dep_string_broken_by_skipped(
            "|| ( dev-libs/a dev-libs/ok )",
            &empty_use,
            &skipped,
            &rem,
            &data,
        ));
        assert!(dep_string_broken_by_skipped(
            "|| ( dev-libs/a dev-libs/missing )",
            &empty_use,
            &skipped,
            &rem,
            &data,
        ));
    }

    #[test]
    fn fallback_dep_walker_orders_pms_prerelease_versions_accurately() {
        let mk_vdb = |cpv: &str| mortis_store::vdb::VdbPkg {
            cpn: "dev-libs/a".parse().unwrap(),
            cpv: cpv.parse().unwrap(),
            slot: "0".parse().unwrap(),
            eapi: "8".into(),
            repo: "test".into(),
            depend: String::new(),
            rdepend: String::new(),
            bdepend: String::new(),
            idepend: String::new(),
            pdepend: String::new(),
            license: String::new(),
            description: String::new(),
            homepage: String::new(),
            keywords: Vec::new(),
            use_enabled: Default::default(),
            iuse: Vec::new(),
            iuse_effective: None,
            counter: 1,
            build_time: 0,
            build_id: None,
            binpkg_md5: None,
            size: 0,
            defined_phases: Vec::new(),
            restrict: String::new(),
            properties: String::new(),
        };
        let skipped = HashSet::from(["dev-libs/a-1.0".to_owned()]);
        let rem = HashSet::new();
        let empty_use = BTreeSet::new();

        // Installed `1.0_rc1` < `1.0`: does NOT satisfy `>=dev-libs/a-1.0`, so
        // skipping `dev-libs/a-1.0` MUST cascade-skip the dependent.
        let rc_data = SolverData {
            config: Default::default(),
            repos: Default::default(),
            vdb: mortis_store::vdb::VdbIndex::from_packages(vec![mk_vdb("dev-libs/a-1.0_rc1")]),
            binpkgs: Default::default(),
        };
        assert!(dep_string_broken_by_skipped(
            ">=dev-libs/a-1.0",
            &empty_use,
            &skipped,
            &rem,
            &rc_data,
        ));

        // Installed `1.0_p1` > `1.0`: DOES satisfy `>=dev-libs/a-1.0`.
        let p1_data = SolverData {
            config: Default::default(),
            repos: Default::default(),
            vdb: mortis_store::vdb::VdbIndex::from_packages(vec![mk_vdb("dev-libs/a-1.0_p1")]),
            binpkgs: Default::default(),
        };
        assert!(!dep_string_broken_by_skipped(
            ">=dev-libs/a-1.0",
            &empty_use,
            &skipped,
            &rem,
            &p1_data,
        ));
    }
}
