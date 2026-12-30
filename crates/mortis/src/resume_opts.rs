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
    "--newrepo",
    "--changed-use",
    "--changed-deps",
    "--complete-graph",
    "--selective",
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
    "--with-bdeps-auto",
    "--dynamic-deps",
    "--rebuilt-binaries",
    "--binpkg-changed-deps",
    "--binpkg-respect-use",
    "--rebuilt-binaries-timestamp",
    "--binpkg-respect-user-patches",
    "--rebuild-if-new-slot",
    "--ignore-built-slot-operator-deps",
    "--usepkg-exclude-live",
    "--exclude",
    "--usepkg-exclude",
    "--usepkg-include",
    "--getbinpkg-exclude",
    "--getbinpkg-include",
    "--buildpkg-exclude",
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
/// UI flags and preserving explicit `false` negations so `EMERGE_DEFAULT_OPTS`
/// cannot override them on `--resume`.
pub(super) fn myopts_from_weave_args(
    req: &ResolveRequest,
    exec: &ExecOptions,
    explicit: &ExplicitFlags,
) -> BTreeMap<String, Value> {
    let mut map = BTreeMap::new();
    let mut record_bool = |key: &str, val: bool, was_explicit: bool| {
        if val {
            map.insert(key.to_owned(), Value::Bool(true));
        } else if was_explicit {
            map.insert(key.to_owned(), yn_val(false));
        }
    };
    record_bool("--update", req.update, explicit.update);
    record_bool(
        "--deep",
        req.deep && req.deep_limit.is_none(),
        explicit.deep,
    );
    record_bool("--newuse", req.newuse, explicit.newuse);
    record_bool("--newrepo", req.newrepo, explicit.newrepo);
    record_bool("--changed-use", req.changed_use, explicit.changed_use);
    record_bool("--changed-deps", req.changed_deps, explicit.changed_deps);
    record_bool("--oneshot", req.oneshot || exec.oneshot, explicit.oneshot);
    record_bool("--emptytree", req.empty_tree, explicit.empty_tree);
    record_bool("--noreplace", req.noreplace, explicit.noreplace);
    record_bool("--changed-slot", req.changed_slot, explicit.changed_slot);
    record_bool("--usepkg", req.usepkg, explicit.usepkg);
    record_bool(
        "--getbinpkg",
        req.getbinpkg,
        explicit.getbinpkg || req.no_getbinpkg,
    );
    record_bool("--usepkgonly", req.usepkgonly, explicit.usepkgonly);
    record_bool(
        "--getbinpkgonly",
        req.usepkgonly && req.getbinpkg,
        explicit.getbinpkgonly,
    );
    record_bool("--keep-going", exec.keep_going, explicit.keep_going);
    record_bool(
        "--ignore-built-slot-operator-deps",
        req.ignore_built_slot_operator_deps,
        explicit.ignore_built_slot_operator_deps,
    );
    // Portage stores finite `--deep=<N>` as an integer (`_emerge/main.py:1039-1054`).
    if req.deep
        && let Some(n) = req.deep_limit
    {
        map.insert("--deep".to_owned(), Value::from(n));
    }
    if let Some(ts) = req.rebuilt_binaries_timestamp {
        map.insert("--rebuilt-binaries-timestamp".to_owned(), Value::from(ts));
    }
    if let Some(b) = req.binpkg_respect_user_patches {
        map.insert("--binpkg-respect-user-patches".to_owned(), yn_val(b));
    }
    if let Some(b) = req.rebuild_if_new_slot {
        map.insert("--rebuild-if-new-slot".to_owned(), yn_val(b));
    }
    if let Some(b) = req.complete_graph {
        map.insert("--complete-graph".to_owned(), opt_bool_portage_val(b));
    }
    if let Some(b) = req.selective {
        map.insert("--selective".to_owned(), opt_bool_portage_val(b));
    }
    if let Some(b) = req.with_bdeps {
        map.insert("--with-bdeps".to_owned(), yn_val(b));
    }
    if let Some(b) = req.with_bdeps_auto {
        map.insert("--with-bdeps-auto".to_owned(), yn_val(b));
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
    insert_atom_list(&mut map, "--buildpkg-exclude", &req.buildpkg_exclude);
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
                if let Some(n) = val.as_u64().and_then(|n| usize::try_from(n).ok()) {
                    args.request.deep = n > 0;
                    args.request.deep_limit = (n > 0).then_some(n);
                } else if let Some(b) = parse_opt_bool(val) {
                    args.request.deep = b;
                    args.request.deep_limit = None;
                }
            }
            "--newuse" if !explicit.newuse => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.newuse = b;
                }
            }
            "--newrepo" if !explicit.newrepo => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.newrepo = b;
                }
            }
            "--changed-use" if !explicit.changed_use => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.changed_use = b;
                }
            }
            "--changed-deps" if !explicit.changed_deps => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.changed_deps = b;
                }
            }
            "--complete-graph" if !explicit.complete_graph => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.complete_graph = Some(b);
                }
            }
            "--selective" if !explicit.selective => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.selective = Some(b);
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
            "--select" if !explicit.oneshot => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.oneshot = !b;
                }
            }
            "--emptytree" if !explicit.empty_tree => {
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
                if let Some(on) = parse_opt_bool(val) {
                    if !on {
                        if !explicit.getbinpkg && !explicit.getbinpkgonly {
                            args.request.getbinpkg = false;
                            args.request.no_getbinpkg = true;
                        }
                        continue;
                    }
                    if locks.no_usepkg || locks.no_getbinpkgonly {
                        continue;
                    }
                    if !explicit.getbinpkg && !explicit.getbinpkgonly {
                        args.request.getbinpkg = true;
                        args.request.no_getbinpkg = false;
                    }
                    if !explicit.usepkg && !explicit.getbinpkgonly {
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
                        if on {
                            args.request.no_getbinpkg = false;
                        }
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
            "--with-bdeps-auto" if !explicit.with_bdeps_auto => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.with_bdeps_auto = Some(b);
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
            "--rebuilt-binaries-timestamp" if !explicit.rebuilt_binaries_timestamp => {
                args.request.rebuilt_binaries_timestamp = val.as_u64();
            }
            "--binpkg-respect-user-patches" if !explicit.binpkg_respect_user_patches => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.binpkg_respect_user_patches = Some(b);
                }
            }
            "--rebuild-if-new-slot" if !explicit.rebuild_if_new_slot => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.rebuild_if_new_slot = Some(b);
                }
            }
            "--ignore-built-slot-operator-deps" if !explicit.ignore_built_slot_operator_deps => {
                if let Some(b) = parse_opt_bool(val) {
                    args.request.ignore_built_slot_operator_deps = b;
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
            "--exclude" if !explicit.exclude => {
                args.request.exclude = parse_opt_atoms(val);
            }
            "--usepkg-exclude" if !explicit.usepkg_exclude => {
                args.request.usepkg_exclude = parse_opt_atoms(val);
            }
            "--usepkg-include" if !explicit.usepkg_include => {
                args.request.usepkg_include = parse_opt_atoms(val);
            }
            "--getbinpkg-exclude" if !explicit.getbinpkg_exclude => {
                args.request.getbinpkg_exclude = parse_opt_atoms(val);
            }
            "--getbinpkg-include" if !explicit.getbinpkg_include => {
                args.request.getbinpkg_include = parse_opt_atoms(val);
            }
            "--buildpkg-exclude" if !explicit.buildpkg_exclude => {
                args.request.buildpkg_exclude = parse_opt_atoms(val);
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

pub(super) fn is_explicit_false_bool_opt(key: &str, val: &Value) -> bool {
    !EPHEMERAL_OPTS.contains(&key) && parse_opt_bool(val) == Some(false)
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
