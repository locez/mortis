//! `EMERGE_DEFAULT_OPTS` parsing and inheritance for `mortis resolve`,
//! `mortis weave`, `mortis upgrade`, and native `mortis fetch`.
//!
//! Explicit CLI flags always take precedence over `EMERGE_DEFAULT_OPTS`,
//! harmless Portage-only display/backtrack options are silently ignored, and
//! inherited `--ask` is automatically suppressed under `--dry-run`, `-p`,
//! `--json`, `--ndjson`, or explicit `--ask=n`.

use mortis_plan::{ExecOptions, ResolveRequest};
use mortis_store::config::PortageConfig;

use crate::args::{DeselectArgs, Output, PruneArgs, ResolveArgs, Verbosity, WeaveArgs};
use crate::hook_exec::{AutounmaskContinue, AutounmaskOptions};
use crate::output::{ColorChoice, is_portage_nocolor_true};

#[path = "default_opts_autounmask.rs"]
mod autounmask_opts;
#[path = "default_opts_tokens.rs"]
mod tokens;

pub(crate) use tokens::{ExplicitFlags, tokenize_default_opts};

/// Applies `make.conf` / Portage `NOCOLOR=true|yes` (and non-empty `NO_COLOR`)
/// when neither explicit CLI `--color` nor `EMERGE_DEFAULT_OPTS --color` was
/// configured (E2-13).
fn apply_config_nocolor(config: &PortageConfig, color: &mut ColorChoice, explicit: &ExplicitFlags) {
    if explicit.color || *color != ColorChoice::Auto {
        return;
    }
    if config.var("NO_COLOR").is_some_and(|v| !v.is_empty())
        || config.var("NOCOLOR").is_some_and(is_portage_nocolor_true)
    {
        *color = ColorChoice::Never;
    }
}

fn config_tokens(config: &PortageConfig) -> Vec<String> {
    if let Some(raw) = config.var("EMERGE_DEFAULT_OPTS") {
        tokenize_default_opts(raw)
    } else {
        config.emerge_default_opts.clone()
    }
}

fn parse_bool(val: &str) -> Option<bool> {
    match val {
        "y" | "yes" | "true" | "1" => Some(true),
        "n" | "no" | "false" | "0" => Some(false),
        _ => None,
    }
}

fn parse_autounmask_continue(val: &str) -> Option<AutounmaskContinue> {
    match val {
        "y" | "yes" | "true" | "1" => Some(AutounmaskContinue::Yes),
        "n" | "no" | "false" | "0" => Some(AutounmaskContinue::No),
        "auto" => Some(AutounmaskContinue::Auto),
        _ => None,
    }
}

fn parse_pos_usize(val: &str) -> Option<usize> {
    val.parse::<usize>().ok().filter(|&n| n >= 1)
}

fn parse_pos_f64(val: &str) -> Option<f64> {
    val.parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v > 0.0)
}

/// Applies display-only defaults (`--verbose`, `--quiet`, `--color`) from
/// `EMERGE_DEFAULT_OPTS` for read-only query subcommands (`search`, `why`, `show`).
pub(crate) fn apply_display_defaults(
    config: &PortageConfig,
    verbosity: &mut Verbosity,
    color: &mut ColorChoice,
    explicit: &ExplicitFlags,
) {
    if !explicit.ignore_default_opts {
        let tokens = config_tokens(config);
        let mut tmp_req = ResolveRequest::default();
        let mut dst = ApplyTargets::new(&mut tmp_req);
        dst.verbosity = Some(verbosity);
        dst.color = Some(color);
        apply_tokens(&tokens, &mut dst, Output::Human, explicit);
    }
    apply_config_nocolor(config, color, explicit);
}

/// Applies display + `--with-bdeps` defaults from `EMERGE_DEFAULT_OPTS` for
/// `mortis deps`.
pub(crate) fn apply_deps_defaults(
    config: &PortageConfig,
    with_bdeps: &mut bool,
    verbosity: &mut Verbosity,
    color: &mut ColorChoice,
    explicit: &ExplicitFlags,
) {
    if !explicit.ignore_default_opts {
        let tokens = config_tokens(config);
        let mut tmp_req = ResolveRequest::default();
        let mut dst = ApplyTargets::new(&mut tmp_req);
        dst.verbosity = Some(verbosity);
        dst.color = Some(color);
        apply_tokens(&tokens, &mut dst, Output::Human, explicit);
        if !explicit.with_bdeps
            && let Some(b) = tmp_req.with_bdeps
        {
            *with_bdeps = b;
        }
    }
    apply_config_nocolor(config, color, explicit);
}

/// Applies `--ask`, `--verbose`/`--quiet`, and `--color` defaults from
/// `EMERGE_DEFAULT_OPTS` for standalone `mortis --deselect`, suppressing
/// inherited `--ask` under `--dry-run` or `--json`.
pub(crate) fn apply_deselect_defaults(config: &PortageConfig, args: &mut DeselectArgs) {
    if !args.explicit.ignore_default_opts {
        let output = if args.json {
            Output::Json
        } else {
            Output::Human
        };
        let tokens = config_tokens(config);
        let mut tmp_req = ResolveRequest::default();
        let mut dst = ApplyTargets::new(&mut tmp_req);
        dst.pretend = Some(&mut args.dry_run);
        dst.ask = Some(&mut args.ask);
        dst.verbosity = Some(&mut args.verbosity);
        dst.color = Some(&mut args.color);
        apply_tokens(&tokens, &mut dst, output, &args.explicit);
        if args.dry_run || output != Output::Human {
            args.ask = false;
        }
    }
    apply_config_nocolor(config, &mut args.color, &args.explicit);
}

/// Idempotently replays `EMERGE_DEFAULT_OPTS` onto a fresh clone of the
/// untouched pristine pre-`EMERGE_DEFAULT_OPTS` [`WeaveArgs`] snapshot,
/// preserving explicit CLI flags and any interactive non-root `--pretend`
/// downgrade already chosen during write preflight (`docs/HOOKS.md` §1 & §3.4.1).
pub(crate) fn replay_weave_defaults(
    baseline: &WeaveArgs,
    config: &PortageConfig,
    preflight_downgraded_pretend: bool,
) -> WeaveArgs {
    let mut out = baseline.clone();
    let mut applied_jobs = false;
    if !out.explicit.ignore_default_opts {
        let tokens = config_tokens(config);
        let mut dst = ApplyTargets::new(&mut out.request);
        dst.exec = Some(&mut out.exec);
        dst.autounmask = Some(&mut out.autounmask);
        dst.pretend = Some(&mut out.pretend);
        dst.ask = Some(&mut out.ask);
        dst.tree = Some(&mut out.tree);
        dst.verbosity = Some(&mut out.verbosity);
        dst.color = Some(&mut out.color);
        apply_tokens(&tokens, &mut dst, out.output, &out.explicit);
        applied_jobs = dst.applied_jobs;
        out.exec.oneshot = out.request.oneshot;
        if out.pretend
            || preflight_downgraded_pretend
            || out.exec.dry_run
            || out.output != Output::Human
        {
            out.ask = false;
        }
    }
    if !out.explicit.jobs && !applied_jobs {
        out.exec.jobs = mortis_exec::auto_build_jobs();
    }
    if preflight_downgraded_pretend {
        out.pretend = true;
        out.ask = false;
    }
    apply_config_nocolor(config, &mut out.color, &out.explicit);
    out
}

/// Idempotently replays prune-safe `EMERGE_DEFAULT_OPTS` (`--ask`,
/// `--with-bdeps`, `--dynamic-deps`, `--keep-going`, `--verbose`/`--quiet`,
/// `--color`) onto a fresh clone of the untouched pristine [`PruneArgs`]
/// snapshot, preserving explicit CLI flags and any interactive non-root
/// `--pretend` downgrade chosen during preflight. Leaves `req.with_bdeps` as
/// `None` when unspecified so depclean uses Portage's `true` default.
pub(crate) fn replay_prune_defaults(
    baseline: &PruneArgs,
    config: &PortageConfig,
    preflight_downgraded_pretend: bool,
) -> PruneArgs {
    let mut out = baseline.clone();
    let effective_dry_run = out.dry_run || preflight_downgraded_pretend;
    if !out.explicit.ignore_default_opts {
        let tokens = config_tokens(config);
        let mut tmp_req = ResolveRequest {
            dynamic_deps: out.request.dynamic_deps,
            ..ResolveRequest::default()
        };
        let mut tmp_exec = ExecOptions {
            dry_run: effective_dry_run,
            keep_going: out.keep_going,
            ..ExecOptions::default()
        };
        let mut dst = ApplyTargets::new(&mut tmp_req);
        dst.exec = Some(&mut tmp_exec);
        dst.pretend = Some(&mut out.dry_run);
        dst.ask = Some(&mut out.ask);
        dst.verbosity = Some(&mut out.verbosity);
        dst.color = Some(&mut out.color);
        apply_tokens(&tokens, &mut dst, out.output, &out.explicit);
        if !out.explicit.with_bdeps && tmp_req.with_bdeps.is_some() {
            out.request.with_bdeps = tmp_req.with_bdeps;
        }
        if !out.explicit.dynamic_deps {
            out.request.dynamic_deps = tmp_req.dynamic_deps;
        }
        if !out.explicit.keep_going {
            out.keep_going = tmp_exec.keep_going;
        }
        if !tmp_req.exclude.is_empty() {
            tmp_req
                .exclude
                .extend(std::mem::take(&mut out.request.exclude));
            out.request.exclude = tmp_req.exclude;
        }
        if out.dry_run || preflight_downgraded_pretend || out.output != Output::Human {
            out.ask = false;
        }
    }
    if preflight_downgraded_pretend {
        out.dry_run = true;
        out.ask = false;
    }
    apply_config_nocolor(config, &mut out.color, &out.explicit);
    out
}

/// Idempotently replays `EMERGE_DEFAULT_OPTS` onto a fresh clone of the
/// untouched pristine [`ResolveArgs`] snapshot.
pub(crate) fn replay_resolve_defaults(
    baseline: &ResolveArgs,
    config: &PortageConfig,
) -> ResolveArgs {
    let mut out = baseline.clone();
    if !out.explicit.ignore_default_opts {
        let tokens = config_tokens(config);
        let mut dst = ApplyTargets::new(&mut out.request);
        dst.tree = Some(&mut out.tree);
        dst.verbosity = Some(&mut out.verbosity);
        dst.color = Some(&mut out.color);
        apply_tokens(&tokens, &mut dst, Output::Human, &out.explicit);
    }
    apply_config_nocolor(config, &mut out.color, &out.explicit);
    out
}

/// Idempotently replays solver + display defaults from `EMERGE_DEFAULT_OPTS`
/// onto a fresh clone of a pristine `(ResolveRequest, Verbosity, ColorChoice)`
/// baseline (native `fetch`).
pub(crate) fn replay_solver_defaults(
    baseline_req: &ResolveRequest,
    baseline_verbosity: Verbosity,
    baseline_color: ColorChoice,
    explicit: &ExplicitFlags,
    config: &PortageConfig,
) -> (ResolveRequest, Verbosity, ColorChoice) {
    let mut req = baseline_req.clone();
    let mut verbosity = baseline_verbosity;
    let mut color = baseline_color;
    if !explicit.ignore_default_opts {
        let tokens = config_tokens(config);
        let mut dst = ApplyTargets::new(&mut req);
        dst.verbosity = Some(&mut verbosity);
        dst.color = Some(&mut color);
        apply_tokens(&tokens, &mut dst, Output::Human, explicit);
    }
    apply_config_nocolor(config, &mut color, explicit);
    (req, verbosity, color)
}

struct ApplyTargets<'a> {
    req: &'a mut ResolveRequest,
    exec: Option<&'a mut ExecOptions>,
    autounmask: Option<&'a mut AutounmaskOptions>,
    pretend: Option<&'a mut bool>,
    ask: Option<&'a mut bool>,
    tree: Option<&'a mut bool>,
    verbosity: Option<&'a mut Verbosity>,
    color: Option<&'a mut ColorChoice>,
    applied_jobs: bool,
    autounmask_disabled: bool,
}

impl<'a> ApplyTargets<'a> {
    fn new(req: &'a mut ResolveRequest) -> Self {
        Self {
            req,
            exec: None,
            autounmask: None,
            pretend: None,
            ask: None,
            tree: None,
            verbosity: None,
            color: None,
            applied_jobs: false,
            autounmask_disabled: false,
        }
    }
}

/// Snapshot of explicit CLI negations so `--usepkg=n` blocks inherited
/// `-g`/`-K`/`-G` and `--getbinpkg=n` blocks inherited `-G`.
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

#[derive(Default)]
struct InheritedFilters {
    exclude: Vec<String>,
    usepkg_exclude: Vec<String>,
    usepkg_include: Vec<String>,
    getbinpkg_exclude: Vec<String>,
    getbinpkg_include: Vec<String>,
    buildpkg_exclude: Vec<String>,
}

fn next_non_flag_val<'a>(
    inline: Option<&'a str>,
    tokens: &'a [String],
    idx: &mut usize,
) -> Option<&'a str> {
    inline.or_else(|| {
        let n = tokens.get(*idx).filter(|t| !t.starts_with('-'))?;
        *idx += 1;
        Some(n.as_str())
    })
}

fn push_opt_atoms(dst: &mut Vec<String>, inline: Option<&str>, tokens: &[String], idx: &mut usize) {
    if let Some(raw) = next_non_flag_val(inline, tokens, idx) {
        for tok in raw.split_ascii_whitespace() {
            dst.push(tok.to_owned());
        }
    }
}

fn prepend_vec(dst: &mut Vec<String>, mut inherited: Vec<String>) {
    if !inherited.is_empty() {
        inherited.extend(std::mem::take(dst));
        *dst = inherited;
    }
}

fn apply_tokens(
    tokens: &[String],
    dst: &mut ApplyTargets<'_>,
    output: Output,
    explicit: &ExplicitFlags,
) {
    let locks = BinpkgLocks::from_state(dst.req, explicit);
    let mut inherited = InheritedFilters::default();
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        i += 1;
        if let Some(long) = tok.strip_prefix("--") {
            let (name, inline) = match long.split_once('=') {
                Some((k, v)) => (k, Some(v)),
                None => (long, None),
            };
            apply_long(
                name,
                inline,
                tokens,
                &mut i,
                dst,
                &mut inherited,
                output,
                explicit,
                locks,
            );
        } else if let Some(cluster) = tok.strip_prefix('-')
            && !cluster.is_empty()
        {
            apply_short_cluster(cluster, tokens, &mut i, dst, output, explicit, locks);
        }
        // Stray non-option tokens (e.g. arguments of ignored Portage display
        // options like `--backtrack 30`) are silently skipped.
    }
    prepend_vec(&mut dst.req.exclude, inherited.exclude);
    prepend_vec(&mut dst.req.usepkg_exclude, inherited.usepkg_exclude);
    prepend_vec(&mut dst.req.usepkg_include, inherited.usepkg_include);
    prepend_vec(&mut dst.req.getbinpkg_exclude, inherited.getbinpkg_exclude);
    prepend_vec(&mut dst.req.getbinpkg_include, inherited.getbinpkg_include);
    prepend_vec(&mut dst.req.buildpkg_exclude, inherited.buildpkg_exclude);
    if dst.autounmask_disabled
        && !explicit.autounmask_write
        && let Some(au) = dst.autounmask.as_deref_mut()
    {
        au.write = false;
    }
}

fn next_opt_bool(inline: Option<&str>, tokens: &[String], idx: &mut usize) -> Option<bool> {
    if let Some(raw) = inline {
        return parse_bool(raw);
    }
    if let Some(next) = tokens.get(*idx)
        && !next.starts_with('-')
        && let Some(b) = parse_bool(next)
    {
        *idx += 1;
        return Some(b);
    }
    Some(true)
}

/// Parses inherited `--deep[=N]` / `--deep N` into `(deep, deep_limit)`
/// (bare = unlimited, `0` = off, `N > 0` = finite depth; `y|n` tolerated).
fn next_opt_deep(
    inline: Option<&str>,
    tokens: &[String],
    idx: &mut usize,
) -> Option<(bool, Option<usize>)> {
    let from_num = |n: usize| (n > 0, (n > 0).then_some(n));
    if let Some(raw) = inline {
        return match raw.parse::<usize>() {
            Ok(n) => Some(from_num(n)),
            Err(_) => parse_bool(raw).map(|b| (b, None)),
        };
    }
    if let Some(n) = tokens.get(*idx).and_then(|t| t.parse::<usize>().ok()) {
        *idx += 1;
        return Some(from_num(n));
    }
    next_opt_bool(None, tokens, idx).map(|b| (b, None))
}

#[allow(clippy::too_many_arguments)]
fn apply_long(
    name: &str,
    inline: Option<&str>,
    tokens: &[String],
    idx: &mut usize,
    dst: &mut ApplyTargets<'_>,
    inherited: &mut InheritedFilters,
    output: Output,
    explicit: &ExplicitFlags,
    locks: BinpkgLocks,
) {
    if autounmask_opts::apply_autounmask_long(name, inline, tokens, idx, dst, explicit) {
        return;
    }
    let set_opt = |slot: &mut bool,
                   locked: bool,
                   inline: Option<&str>,
                   tokens: &[String],
                   idx: &mut usize| {
        if !locked && let Some(on) = next_opt_bool(inline, tokens, idx) {
            *slot = on;
        }
    };
    match name {
        "update" => set_opt(&mut dst.req.update, explicit.update, inline, tokens, idx),
        "deep" if !explicit.deep => {
            if let Some((on, limit)) = next_opt_deep(inline, tokens, idx) {
                dst.req.deep = on;
                dst.req.deep_limit = limit;
            }
        }
        "emptytree" => set_opt(
            &mut dst.req.empty_tree,
            explicit.empty_tree,
            inline,
            tokens,
            idx,
        ),
        // Portage `_emerge/main.py:1015-1019`: `--select=n` implies `--oneshot`.
        "select" if !explicit.oneshot => {
            if let Some(on) = next_opt_bool(inline, tokens, idx) {
                dst.req.oneshot = !on;
            }
        }
        "newuse" => set_opt(&mut dst.req.newuse, explicit.newuse, inline, tokens, idx),
        // Portage defines --newrepo as a switch. Ignore invalid assignments in defaults.
        "newrepo" if !explicit.newrepo && inline.is_none() => dst.req.newrepo = true,
        "changed-use" => set_opt(
            &mut dst.req.changed_use,
            explicit.changed_use,
            inline,
            tokens,
            idx,
        ),
        "oneshot" => set_opt(&mut dst.req.oneshot, explicit.oneshot, inline, tokens, idx),
        "noreplace" => set_opt(
            &mut dst.req.noreplace,
            explicit.noreplace,
            inline,
            tokens,
            idx,
        ),
        "changed-slot" => set_opt(
            &mut dst.req.changed_slot,
            explicit.changed_slot,
            inline,
            tokens,
            idx,
        ),
        "changed-deps" => set_opt(
            &mut dst.req.changed_deps,
            explicit.changed_deps,
            inline,
            tokens,
            idx,
        ),
        "complete-graph" if !explicit.complete_graph => {
            if let Some(on) = next_opt_bool(inline, tokens, idx) {
                dst.req.complete_graph = Some(on);
            }
        }
        "selective" if !explicit.selective => {
            if let Some(on) = next_opt_bool(inline, tokens, idx) {
                dst.req.selective = Some(on);
            }
        }
        "reinstall" => {
            if next_non_flag_val(inline, tokens, idx) == Some("changed-use")
                && !explicit.changed_use
            {
                dst.req.changed_use = true;
            }
        }
        "usepkg" if !explicit.usepkg => {
            if let Some(on) = next_opt_bool(inline, tokens, idx) {
                dst.req.usepkg = on;
                if !on {
                    if !explicit.getbinpkg {
                        dst.req.getbinpkg = false;
                    }
                    if !explicit.usepkgonly {
                        dst.req.usepkgonly = false;
                    }
                }
            }
        }
        "getbinpkg" => {
            if let Some(on) = next_opt_bool(inline, tokens, idx) {
                if !on {
                    if !explicit.getbinpkg && !explicit.getbinpkgonly {
                        dst.req.getbinpkg = false;
                        dst.req.no_getbinpkg = true;
                    }
                    return;
                }
                if locks.no_usepkg || locks.no_getbinpkgonly {
                    return;
                }
                if !explicit.getbinpkg && !explicit.getbinpkgonly {
                    dst.req.getbinpkg = true;
                    dst.req.no_getbinpkg = false;
                }
                if !explicit.usepkg && !explicit.getbinpkgonly {
                    dst.req.usepkg = true;
                }
            }
        }
        "usepkgonly" => {
            if locks.no_usepkg || locks.no_usepkgonly || locks.no_getbinpkgonly {
                return;
            }
            if let Some(on) = next_opt_bool(inline, tokens, idx) {
                if !explicit.usepkgonly && !explicit.getbinpkgonly {
                    dst.req.usepkgonly = on;
                }
                if on && !explicit.usepkg && !explicit.getbinpkgonly {
                    dst.req.usepkg = true;
                }
            }
        }
        "getbinpkgonly" => {
            if locks.no_usepkg
                || locks.no_getbinpkg
                || locks.no_usepkgonly
                || locks.no_getbinpkgonly
            {
                return;
            }
            if let Some(on) = next_opt_bool(inline, tokens, idx) {
                if !explicit.usepkgonly && !explicit.getbinpkgonly {
                    dst.req.usepkgonly = on;
                }
                if !explicit.getbinpkg && !explicit.getbinpkgonly {
                    dst.req.getbinpkg = on;
                    if on {
                        dst.req.no_getbinpkg = false;
                    }
                }
                if on && !explicit.usepkg && !explicit.getbinpkgonly {
                    dst.req.usepkg = true;
                }
            }
        }
        "with-bdeps" if !explicit.with_bdeps => {
            if let Some(b) = next_non_flag_val(inline, tokens, idx).and_then(parse_bool) {
                dst.req.with_bdeps = Some(b);
            }
        }
        "with-bdeps-auto" if !explicit.with_bdeps_auto => {
            if let Some(b) = next_non_flag_val(inline, tokens, idx).and_then(parse_bool) {
                dst.req.with_bdeps_auto = Some(b);
            }
        }
        "dynamic-deps" => {
            if let Some(b) = next_non_flag_val(inline, tokens, idx).and_then(parse_bool)
                && !explicit.dynamic_deps
            {
                dst.req.dynamic_deps = b;
            }
        }
        "verbose-conflicts" => set_opt(
            &mut dst.req.verbose_conflicts,
            explicit.verbose_conflicts,
            inline,
            tokens,
            idx,
        ),
        "backtrack" => {
            let _ = next_non_flag_val(inline, tokens, idx);
        }
        "binpkg-respect-use" if !explicit.binpkg_respect_use => {
            if let Some(b) = next_non_flag_val(inline, tokens, idx).and_then(parse_bool) {
                dst.req.binpkg_respect_use = Some(b);
            }
        }
        "rebuilt-binaries" if !explicit.rebuilt_binaries => {
            if let Some(on) = next_opt_bool(inline, tokens, idx) {
                dst.req.rebuilt_binaries = Some(on);
            }
        }
        "binpkg-changed-deps" if !explicit.binpkg_changed_deps => {
            if let Some(on) = next_opt_bool(inline, tokens, idx) {
                dst.req.binpkg_changed_deps = Some(on);
            }
        }
        "rebuilt-binaries-timestamp" if !explicit.rebuilt_binaries_timestamp => {
            if let Some(ts) = next_non_flag_val(inline, tokens, idx).and_then(|v| v.parse().ok()) {
                dst.req.rebuilt_binaries_timestamp = Some(ts);
            }
        }
        "binpkg-respect-user-patches" if !explicit.binpkg_respect_user_patches => {
            if let Some(on) = next_opt_bool(inline, tokens, idx) {
                dst.req.binpkg_respect_user_patches = Some(on);
            }
        }
        "rebuild-if-new-slot" if !explicit.rebuild_if_new_slot => {
            if let Some(on) = next_opt_bool(inline, tokens, idx) {
                dst.req.rebuild_if_new_slot = Some(on);
            }
        }
        "ignore-built-slot-operator-deps" => set_opt(
            &mut dst.req.ignore_built_slot_operator_deps,
            explicit.ignore_built_slot_operator_deps,
            inline,
            tokens,
            idx,
        ),
        "exclude" => push_opt_atoms(&mut inherited.exclude, inline, tokens, idx),
        "usepkg-exclude" => push_opt_atoms(&mut inherited.usepkg_exclude, inline, tokens, idx),
        "usepkg-include" => push_opt_atoms(&mut inherited.usepkg_include, inline, tokens, idx),
        "getbinpkg-exclude" => {
            push_opt_atoms(&mut inherited.getbinpkg_exclude, inline, tokens, idx);
        }
        "getbinpkg-include" => {
            push_opt_atoms(&mut inherited.getbinpkg_include, inline, tokens, idx);
        }
        "buildpkg-exclude" => push_opt_atoms(&mut inherited.buildpkg_exclude, inline, tokens, idx),
        "usepkg-exclude-live" => {
            if let Some(on) = next_opt_bool(inline, tokens, idx)
                && !explicit.usepkg_exclude_live
            {
                dst.req.usepkg_exclude_live = Some(on);
            }
        }
        "jobs" => {
            let parsed = if let Some(raw) = inline {
                parse_pos_usize(raw)
            } else if let Some(n) = tokens.get(*idx).and_then(|t| parse_pos_usize(t)) {
                *idx += 1;
                Some(n)
            } else {
                // Bare `--jobs` in Portage means parallel up to available CPUs.
                Some(std::thread::available_parallelism().map_or(1, usize::from))
            };
            if let (Some(ex), Some(n)) = (dst.exec.as_deref_mut(), parsed)
                && !explicit.jobs
            {
                ex.jobs = n;
                dst.applied_jobs = true;
            }
        }
        "load-average" => {
            let parsed = if let Some(raw) = inline {
                parse_pos_f64(raw)
            } else if let Some(v) = tokens.get(*idx).and_then(|t| parse_pos_f64(t)) {
                *idx += 1;
                Some(v)
            } else {
                None
            };
            if let (Some(ex), Some(v)) = (dst.exec.as_deref_mut(), parsed)
                && !explicit.load_average
            {
                ex.load_average = Some(v);
            }
        }
        "keep-going" => {
            if let Some(on) = next_opt_bool(inline, tokens, idx)
                && let Some(ex) = dst.exec.as_deref_mut()
                && !explicit.keep_going
            {
                ex.keep_going = on;
            }
        }
        "ask" => {
            if let Some(on) = next_opt_bool(inline, tokens, idx)
                && let Some(ask_ref) = dst.ask.as_deref_mut()
                && !explicit.ask
                && !explicit.dry_run
                && output == Output::Human
            {
                *ask_ref = on;
            }
        }
        "tree" => {
            if let Some(on) = next_opt_bool(inline, tokens, idx)
                && let Some(tree_ref) = dst.tree.as_deref_mut()
                && !explicit.tree
            {
                *tree_ref = on;
            }
        }
        "verbose" => {
            if let Some(on) = next_opt_bool(inline, tokens, idx)
                && let Some(verb) = dst.verbosity.as_deref_mut()
                && !explicit.verbosity
            {
                *verb = if on {
                    Verbosity::Verbose
                } else {
                    Verbosity::Normal
                };
            }
        }
        "quiet" => {
            if let Some(on) = next_opt_bool(inline, tokens, idx)
                && let Some(verb) = dst.verbosity.as_deref_mut()
                && !explicit.verbosity
            {
                *verb = if on {
                    Verbosity::Quiet
                } else {
                    Verbosity::Normal
                };
            }
        }
        "color" => {
            if let (Some(c), Some(parsed)) = (
                dst.color.as_deref_mut(),
                next_non_flag_val(inline, tokens, idx).and_then(ColorChoice::parse),
            ) && !explicit.color
            {
                *c = parsed;
            }
        }
        "pretend" if !explicit.dry_run => {
            if let Some(on) = next_opt_bool(inline, tokens, idx)
                && let Some(pretend_ref) = dst.pretend.as_deref_mut()
            {
                *pretend_ref = on;
            }
        }
        // Portage parses `--accept-properties` / `--accept-restrict` before
        // `EMERGE_DEFAULT_OPTS` (`_emerge/main.py:1282-1285`), so they have no
        // effect here; consume any separate value (which may start with `-`,
        // e.g. `-interactive`) so it is never misinterpreted as short flags.
        "accept-properties" | "accept-restrict" if inline.is_none() && *idx < tokens.len() => {
            *idx += 1;
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_short_cluster(
    cluster: &str,
    tokens: &[String],
    idx: &mut usize,
    dst: &mut ApplyTargets<'_>,
    output: Output,
    explicit: &ExplicitFlags,
    locks: BinpkgLocks,
) {
    let mut chars = cluster.char_indices().peekable();
    while let Some((pos, ch)) = chars.next() {
        match ch {
            'u' if !explicit.update => dst.req.update = true,
            'D' => {
                let rest = &cluster[pos + 1..];
                let parsed = if !rest.is_empty() && rest.as_bytes()[0].is_ascii_digit() {
                    while chars.next().is_some() {}
                    rest.parse::<usize>()
                        .ok()
                        .map(|n| (n > 0, (n > 0).then_some(n)))
                } else if !rest.is_empty() {
                    Some((true, None))
                } else if let Some(n) = tokens.get(*idx).and_then(|t| t.parse::<usize>().ok()) {
                    *idx += 1;
                    Some((n > 0, (n > 0).then_some(n)))
                } else {
                    Some((true, None))
                };
                if let Some((on, limit)) = parsed
                    && !explicit.deep
                {
                    dst.req.deep = on;
                    dst.req.deep_limit = limit;
                }
            }
            'e' if !explicit.empty_tree => dst.req.empty_tree = true,
            'N' if !explicit.newuse => dst.req.newuse = true,
            'U' if !explicit.changed_use => dst.req.changed_use = true,
            '1' if !explicit.oneshot => dst.req.oneshot = true,
            'n' if !explicit.noreplace => dst.req.noreplace = true,
            'k' if !explicit.usepkg => dst.req.usepkg = true,
            'g' => {
                if locks.no_usepkg || locks.no_getbinpkgonly {
                    continue;
                }
                if !explicit.getbinpkg && !explicit.getbinpkgonly {
                    dst.req.getbinpkg = true;
                    dst.req.no_getbinpkg = false;
                }
                if !explicit.usepkg && !explicit.getbinpkgonly {
                    dst.req.usepkg = true;
                }
            }
            'K' => {
                if locks.no_usepkg || locks.no_usepkgonly || locks.no_getbinpkgonly {
                    continue;
                }
                if !explicit.usepkgonly && !explicit.getbinpkgonly {
                    dst.req.usepkgonly = true;
                }
                if !explicit.usepkg && !explicit.getbinpkgonly {
                    dst.req.usepkg = true;
                }
            }
            'G' => {
                if locks.no_usepkg
                    || locks.no_getbinpkg
                    || locks.no_usepkgonly
                    || locks.no_getbinpkgonly
                {
                    continue;
                }
                if !explicit.usepkgonly && !explicit.getbinpkgonly {
                    dst.req.usepkgonly = true;
                }
                if !explicit.getbinpkg && !explicit.getbinpkgonly {
                    dst.req.getbinpkg = true;
                    dst.req.no_getbinpkg = false;
                }
                if !explicit.usepkg && !explicit.getbinpkgonly {
                    dst.req.usepkg = true;
                }
            }
            'p' if !explicit.dry_run => {
                if let Some(pretend_ref) = dst.pretend.as_deref_mut() {
                    *pretend_ref = true;
                }
            }
            'a' => {
                if let Some(ask_ref) = dst.ask.as_deref_mut()
                    && !explicit.ask
                    && !explicit.dry_run
                    && output == Output::Human
                {
                    *ask_ref = true;
                }
            }
            't' => {
                if let Some(tree_ref) = dst.tree.as_deref_mut()
                    && !explicit.tree
                {
                    *tree_ref = true;
                }
            }
            'v' => {
                if let Some(verb) = dst.verbosity.as_deref_mut()
                    && !explicit.verbosity
                {
                    *verb = Verbosity::Verbose;
                }
            }
            'q' => {
                if let Some(verb) = dst.verbosity.as_deref_mut()
                    && !explicit.verbosity
                {
                    *verb = Verbosity::Quiet;
                }
            }
            'j' => {
                let rest = &cluster[pos + 1..];
                let parsed = if !rest.is_empty() && rest.as_bytes()[0].is_ascii_digit() {
                    // Consumed remainder of cluster (e.g. `-j4`, `-j16`).
                    while chars.next().is_some() {}
                    parse_pos_usize(rest)
                } else if !rest.is_empty() {
                    // Bare `-j` followed by more short flags (e.g. `-ja`, `-jv`):
                    // leave `rest` unconsumed so subsequent flags are still parsed.
                    Some(std::thread::available_parallelism().map_or(1, usize::from))
                } else if let Some(n) = tokens.get(*idx).and_then(|t| parse_pos_usize(t)) {
                    *idx += 1;
                    Some(n)
                } else {
                    Some(std::thread::available_parallelism().map_or(1, usize::from))
                };
                if let (Some(ex), Some(n)) = (dst.exec.as_deref_mut(), parsed)
                    && !explicit.jobs
                {
                    ex.jobs = n;
                    dst.applied_jobs = true;
                }
            }
            'l' => {
                let rest = &cluster[pos + 1..];
                let parsed = if !rest.is_empty() {
                    let v = parse_pos_f64(rest);
                    if v.is_some() {
                        while chars.next().is_some() {}
                    }
                    v
                } else if let Some(v) = tokens.get(*idx).and_then(|t| parse_pos_f64(t)) {
                    *idx += 1;
                    Some(v)
                } else {
                    None
                };
                if let (Some(ex), Some(v)) = (dst.exec.as_deref_mut(), parsed)
                    && !explicit.load_average
                {
                    ex.load_average = Some(v);
                }
            }
            // Other harmless Portage display/query flags are ignored.
            _ => {}
        }
    }
}

#[cfg(test)]
#[path = "default_opts_tests.rs"]
mod tests;
