//! `EMERGE_DEFAULT_OPTS` parsing and inheritance for `mortis resolve`,
//! `mortis weave`, `mortis upgrade`, and native `mortis fetch`, driven by the
//! canonical `flag_defs::FLAGS` table via `flag_spec::apply`.
//!
//! Explicit CLI flags always take precedence over `EMERGE_DEFAULT_OPTS`,
//! harmless Portage-only display/backtrack options are silently ignored, and
//! inherited `--ask` is automatically suppressed under `--dry-run`, `-p`,
//! `--json`, `--ndjson`, or explicit `--ask=n`.

use mortis_plan::{ExecOptions, ResolveRequest};
use mortis_store::config::PortageConfig;

use crate::args::{DeselectArgs, Output, PruneArgs, ResolveArgs, Verbosity, WeaveArgs};
use crate::flag_spec::apply::{
    AtomListFlag, BinpkgState, OptBinding, parse_autounmask_continue_str, parse_bool_str,
};
use crate::flag_spec::{self, FLAGS, FlagSpec, ValueKind};
use crate::hook_exec::{AutounmaskContinue, AutounmaskOptions};
use crate::output::{ColorChoice, is_portage_nocolor_true};

#[path = "default_opts_tokens.rs"]
mod tokens;

pub(crate) use tokens::{ExplicitFlags, tokenize_default_opts};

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

fn parse_pos_usize(val: &str) -> Option<usize> {
    val.parse::<usize>().ok().filter(|&n| n >= 1)
}

fn parse_pos_f64(val: &str) -> Option<f64> {
    val.parse::<f64>()
        .ok()
        .filter(|v| v.is_finite() && *v > 0.0)
}

fn run_defaults(
    config: &PortageConfig,
    mut dst: ApplyTargets<'_>,
    output: Output,
    explicit: &ExplicitFlags,
) -> (bool, Option<BinpkgState>) {
    if explicit.ignore_default_opts {
        return (false, None);
    }
    let tokens = config_tokens(config);
    apply_tokens(&tokens, &mut dst, output, explicit);
    (dst.applied_jobs, dst.applied_binpkg_env)
}

/// Applies display-only defaults (`--verbose`, `--quiet`, `--color`) from
/// `EMERGE_DEFAULT_OPTS` for read-only query subcommands (`search`, `why`, `show`).
pub(crate) fn apply_display_defaults(
    config: &PortageConfig,
    verbosity: &mut Verbosity,
    color: &mut ColorChoice,
    explicit: &ExplicitFlags,
) {
    let mut tmp = ResolveRequest::default();
    let mut dst = ApplyTargets::new(&mut tmp);
    dst.verbosity = Some(verbosity);
    dst.color = Some(color);
    run_defaults(config, dst, Output::Human, explicit);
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
    let mut tmp = ResolveRequest::default();
    let mut dst = ApplyTargets::new(&mut tmp);
    dst.verbosity = Some(verbosity);
    dst.color = Some(color);
    run_defaults(config, dst, Output::Human, explicit);
    if !explicit.ignore_default_opts
        && !explicit.with_bdeps
        && let Some(b) = tmp.graph.with_bdeps
    {
        *with_bdeps = b;
    }
    apply_config_nocolor(config, color, explicit);
}

/// Applies `--ask`, `--verbose`/`--quiet`, and `--color` defaults from
/// `EMERGE_DEFAULT_OPTS` for standalone `mortis --deselect`, suppressing
/// inherited `--ask` under `--dry-run` or `--json`.
pub(crate) fn apply_deselect_defaults(config: &PortageConfig, args: &mut DeselectArgs) {
    let output = if args.json {
        Output::Json
    } else {
        Output::Human
    };
    let mut tmp = ResolveRequest::default();
    let mut dst = ApplyTargets::new(&mut tmp);
    dst.pretend = Some(&mut args.dry_run);
    dst.ask = Some(&mut args.ask);
    dst.verbosity = Some(&mut args.verbosity);
    dst.color = Some(&mut args.color);
    run_defaults(config, dst, output, &args.explicit);
    if !args.explicit.ignore_default_opts && (args.dry_run || output != Output::Human) {
        args.ask = false;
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
    let mut dst = ApplyTargets::new(&mut out.request);
    dst.exec = Some(&mut out.exec);
    dst.autounmask = Some(&mut out.autounmask);
    dst.pretend = Some(&mut out.pretend);
    dst.ask = Some(&mut out.ask);
    dst.tree = Some(&mut out.tree);
    dst.verbosity = Some(&mut out.verbosity);
    dst.color = Some(&mut out.color);
    let (applied_jobs, applied_binpkg_env) = run_defaults(config, dst, out.output, &out.explicit);
    out.explicit.binpkg_env = applied_binpkg_env;
    if !out.explicit.ignore_default_opts {
        out.exec.oneshot = out.request.selection.oneshot;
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
    let mut tmp_req = ResolveRequest::default();
    tmp_req.graph.dynamic_deps = out.request.dynamic_deps;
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
    run_defaults(config, dst, out.output, &out.explicit);
    if !out.explicit.ignore_default_opts {
        if !out.explicit.with_bdeps && tmp_req.graph.with_bdeps.is_some() {
            out.request.with_bdeps = tmp_req.graph.with_bdeps;
        }
        if !out.explicit.dynamic_deps {
            out.request.dynamic_deps = tmp_req.graph.dynamic_deps;
        }
        if !out.explicit.keep_going {
            out.keep_going = tmp_exec.keep_going;
        }
        if !tmp_req.selection.exclude.is_empty() {
            tmp_req
                .selection
                .exclude
                .extend(std::mem::take(&mut out.request.exclude));
            out.request.exclude = tmp_req.selection.exclude;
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
    let mut dst = ApplyTargets::new(&mut out.request);
    dst.tree = Some(&mut out.tree);
    dst.verbosity = Some(&mut out.verbosity);
    dst.color = Some(&mut out.color);
    run_defaults(config, dst, Output::Human, &out.explicit);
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
    let mut dst = ApplyTargets::new(&mut req);
    dst.verbosity = Some(&mut verbosity);
    dst.color = Some(&mut color);
    run_defaults(config, dst, Output::Human, explicit);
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
    applied_binpkg_env: Option<BinpkgState>,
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
            applied_binpkg_env: None,
        }
    }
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

fn next_opt_bool(inline: Option<&str>, tokens: &[String], idx: &mut usize) -> Option<bool> {
    if let Some(raw) = inline {
        return parse_bool_str(raw);
    }
    if let Some(next) = tokens.get(*idx)
        && !next.starts_with('-')
        && let Some(b) = parse_bool_str(next)
    {
        *idx += 1;
        return Some(b);
    }
    Some(true)
}

fn parse_deep_num(n: usize) -> (bool, Option<usize>) {
    (n > 0, (n > 0).then_some(n))
}

fn next_opt_deep(
    inline: Option<&str>,
    tokens: &[String],
    idx: &mut usize,
) -> Option<(bool, Option<usize>)> {
    if let Some(raw) = inline {
        return match raw.parse::<usize>() {
            Ok(n) => Some(parse_deep_num(n)),
            Err(_) => parse_bool_str(raw).map(|b| (b, None)),
        };
    }
    if let Some(n) = tokens.get(*idx).and_then(|t| t.parse::<usize>().ok()) {
        *idx += 1;
        return Some(parse_deep_num(n));
    }
    next_opt_bool(None, tokens, idx).map(|b| (b, None))
}

fn apply_tokens(
    tokens: &[String],
    dst: &mut ApplyTargets<'_>,
    output: Output,
    explicit: &ExplicitFlags,
) {
    let mut env_binpkg = BinpkgState::default();
    let mut inherited: [Vec<String>; AtomListFlag::COUNT] = Default::default();
    let mut i = 0;
    while i < tokens.len() {
        let tok = tokens[i].as_str();
        i += 1;
        if let Some(long) = tok.strip_prefix("--") {
            let (name, inline) = long
                .split_once('=')
                .map_or((long, None), |(k, v)| (k, Some(v)));
            apply_long(
                name,
                inline,
                tokens,
                &mut i,
                dst,
                &mut inherited,
                &mut env_binpkg,
                output,
                explicit,
            );
        } else if let Some(cluster) = tok.strip_prefix('-')
            && !cluster.is_empty()
        {
            apply_short_cluster(
                cluster,
                tokens,
                &mut i,
                dst,
                &mut env_binpkg,
                output,
                explicit,
            );
        }
    }
    if env_binpkg.any_set() {
        let cli_binpkg = explicit
            .binpkg_cli
            .unwrap_or_else(|| BinpkgState::from_explicit_fallback(dst.req, explicit));
        let mut combined = env_binpkg;
        combined.overlay(cli_binpkg);
        combined.finalize(dst.req);
        dst.applied_binpkg_env = Some(env_binpkg);
    }
    for spec in FLAGS {
        if let Some(OptBinding::AtomList(slot_flag, lens)) = spec.binding {
            let mut atoms = std::mem::take(&mut inherited[slot_flag.index()]);
            if !atoms.is_empty() {
                let slot = (lens.get_mut)(dst.req);
                atoms.extend(std::mem::take(slot));
                *slot = atoms;
            }
        }
    }
    if dst.req.autounmask.enabled == Some(false)
        && !explicit.autounmask_write
        && let Some(au) = dst.autounmask.as_deref_mut()
    {
        au.write = false;
    }
}

#[allow(clippy::too_many_arguments)]
fn apply_long(
    name: &str,
    inline: Option<&str>,
    tokens: &[String],
    idx: &mut usize,
    dst: &mut ApplyTargets<'_>,
    inherited: &mut [Vec<String>; AtomListFlag::COUNT],
    env_binpkg: &mut BinpkgState,
    output: Output,
    explicit: &ExplicitFlags,
) {
    match name {
        "reinstall" => {
            if next_non_flag_val(inline, tokens, idx) == Some("changed-use")
                && !explicit.changed_use
            {
                dst.req.upgrade.changed_use = true;
            }
            return;
        }
        "backtrack" => {
            let _ = next_non_flag_val(inline, tokens, idx);
            return;
        }
        // Portage parses `--accept-properties` / `--accept-restrict` before
        // `EMERGE_DEFAULT_OPTS` (`_emerge/main.py:1282-1285`); consume any
        // separate value (e.g. `-interactive`) so it is never read as short flags.
        "accept-properties" | "accept-restrict" => {
            if inline.is_none() && *idx < tokens.len() {
                *idx += 1;
            }
            return;
        }
        _ => {}
    }
    let Some(spec) = flag_spec::find_default_opt_long(name) else {
        return;
    };
    let Some(binding) = spec.binding else { return };
    let read_bool = |spec: &FlagSpec, idx: &mut usize| {
        if spec.value_kind == ValueKind::BoolYn {
            next_non_flag_val(inline, tokens, idx).and_then(parse_bool_str)
        } else {
            next_opt_bool(inline, tokens, idx)
        }
    };
    match binding {
        OptBinding::ReqBool(l) if spec.long == "newrepo" => {
            if !explicit.newrepo && inline.is_none() {
                *(l.get_mut)(dst.req) = true;
            }
        }
        OptBinding::ReqBool(l) => {
            if let Some(on) = read_bool(spec, idx)
                && !(l.exp)(explicit)
            {
                *(l.get_mut)(dst.req) = on;
            }
        }
        OptBinding::ReqOptBool(l) => {
            if let Some(on) = read_bool(spec, idx)
                && !(l.exp)(explicit)
            {
                *(l.get_mut)(dst.req) = Some(on);
                if spec.long == "autounmask-license"
                    && let Some(au) = dst.autounmask.as_deref_mut()
                {
                    au.license = on;
                }
            }
        }
        OptBinding::AtomList(slot_flag, _) => {
            if let Some(raw) = next_non_flag_val(inline, tokens, idx) {
                inherited[slot_flag.index()]
                    .extend(raw.split_ascii_whitespace().map(str::to_owned));
            }
        }
        OptBinding::Binpkg(bf) => {
            if let Some(on) = next_opt_bool(inline, tokens, idx) {
                env_binpkg.apply(bf, on);
            }
        }
        OptBinding::Deep => {
            if let Some((on, limit)) = next_opt_deep(inline, tokens, idx)
                && !explicit.deep
            {
                dst.req.upgrade.deep = on;
                dst.req.upgrade.deep_limit = limit;
            }
        }
        OptBinding::Select => {
            if let Some(on) = next_opt_bool(inline, tokens, idx)
                && !explicit.oneshot
            {
                dst.req.selection.oneshot = !on;
            }
        }
        OptBinding::RebuiltBinariesTimestamp => {
            if let Some(ts) = next_non_flag_val(inline, tokens, idx).and_then(|v| v.parse().ok())
                && !explicit.rebuilt_binaries_timestamp
            {
                dst.req.binpkg.rebuilt_binaries_timestamp = Some(ts);
            }
        }
        OptBinding::AutounmaskWrite => {
            if let Some(on) = next_opt_bool(inline, tokens, idx)
                && let Some(au) = dst.autounmask.as_deref_mut()
                && !explicit.autounmask_write
            {
                au.write = on;
            }
        }
        OptBinding::AutounmaskContinue => {
            let parsed = if let Some(raw) = inline {
                parse_autounmask_continue_str(raw)
            } else if let Some(next) = tokens.get(*idx)
                && !next.starts_with('-')
                && let Some(mode) = parse_autounmask_continue_str(next)
            {
                *idx += 1;
                Some(mode)
            } else {
                Some(AutounmaskContinue::Yes)
            };
            if let (Some(au), Some(mode)) = (dst.autounmask.as_deref_mut(), parsed)
                && !explicit.autounmask_continue
            {
                au.continue_mode = mode;
            }
        }
        OptBinding::AutounmaskOnly => {
            if let Some(on) = next_opt_bool(inline, tokens, idx)
                && let Some(au) = dst.autounmask.as_deref_mut()
                && !explicit.autounmask_only
            {
                au.only = on;
            }
        }
        OptBinding::KeepGoing => {
            if let Some(on) = next_opt_bool(inline, tokens, idx)
                && let Some(ex) = dst.exec.as_deref_mut()
                && !explicit.keep_going
            {
                ex.keep_going = on;
            }
        }
        OptBinding::Jobs => {
            let parsed = match inline {
                Some(raw) => parse_pos_usize(raw),
                None => tokens
                    .get(*idx)
                    .and_then(|t| parse_pos_usize(t))
                    .inspect(|_| *idx += 1)
                    .or_else(|| Some(std::thread::available_parallelism().map_or(1, usize::from))),
            };
            apply_jobs(dst, explicit, parsed);
        }
        OptBinding::LoadAverage => {
            let parsed = match inline {
                Some(raw) => parse_pos_f64(raw),
                None => tokens
                    .get(*idx)
                    .and_then(|t| parse_pos_f64(t))
                    .inspect(|_| *idx += 1),
            };
            apply_load_avg(dst, explicit, parsed);
        }
        OptBinding::Color => {
            if let (Some(c), Some(parsed)) = (
                dst.color.as_deref_mut(),
                next_non_flag_val(inline, tokens, idx).and_then(ColorChoice::parse),
            ) && !explicit.color
            {
                *c = parsed;
            }
        }
        OptBinding::Ask
        | OptBinding::Tree
        | OptBinding::Verbose
        | OptBinding::Quiet
        | OptBinding::Pretend => {
            if let Some(on) = next_opt_bool(inline, tokens, idx) {
                apply_ui_bool(binding, on, dst, output, explicit);
            }
        }
        OptBinding::Yes | OptBinding::DryRun => {}
    }
}

fn apply_jobs(dst: &mut ApplyTargets<'_>, explicit: &ExplicitFlags, parsed: Option<usize>) {
    if let (Some(ex), Some(n)) = (dst.exec.as_deref_mut(), parsed)
        && !explicit.jobs
    {
        ex.jobs = n;
        dst.applied_jobs = true;
    }
}

fn apply_load_avg(dst: &mut ApplyTargets<'_>, explicit: &ExplicitFlags, parsed: Option<f64>) {
    if let (Some(ex), Some(v)) = (dst.exec.as_deref_mut(), parsed)
        && !explicit.load_average
    {
        ex.load_average = Some(v);
    }
}

fn apply_ui_bool(
    binding: OptBinding,
    on: bool,
    dst: &mut ApplyTargets<'_>,
    output: Output,
    explicit: &ExplicitFlags,
) {
    match binding {
        OptBinding::Ask if !explicit.ask && !explicit.dry_run && output == Output::Human => {
            if let Some(r) = dst.ask.as_deref_mut() {
                *r = on;
            }
        }
        OptBinding::Tree if !explicit.tree => {
            if let Some(r) = dst.tree.as_deref_mut() {
                *r = on;
            }
        }
        OptBinding::Verbose if !explicit.verbosity => {
            if let Some(v) = dst.verbosity.as_deref_mut() {
                *v = if on {
                    Verbosity::Verbose
                } else {
                    Verbosity::Normal
                };
            }
        }
        OptBinding::Quiet if !explicit.verbosity => {
            if let Some(v) = dst.verbosity.as_deref_mut() {
                *v = if on {
                    Verbosity::Quiet
                } else {
                    Verbosity::Normal
                };
            }
        }
        OptBinding::Pretend if !explicit.dry_run => {
            if let Some(r) = dst.pretend.as_deref_mut() {
                *r = on;
            }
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
    env_binpkg: &mut BinpkgState,
    output: Output,
    explicit: &ExplicitFlags,
) {
    let mut chars = cluster.char_indices().peekable();
    while let Some((pos, ch)) = chars.next() {
        let Some(binding) = flag_spec::find_default_opt_short(ch).and_then(|s| s.binding) else {
            continue;
        };
        let rest = &cluster[pos + 1..];
        match binding {
            OptBinding::ReqBool(l) if !(l.exp)(explicit) => *(l.get_mut)(dst.req) = true,
            OptBinding::Binpkg(bf) => env_binpkg.apply(bf, true),
            OptBinding::Ask
            | OptBinding::Tree
            | OptBinding::Verbose
            | OptBinding::Quiet
            | OptBinding::Pretend => apply_ui_bool(binding, true, dst, output, explicit),
            OptBinding::Deep => {
                let parsed = if rest.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                    while chars.next().is_some() {}
                    rest.parse::<usize>().ok().map(parse_deep_num)
                } else if !rest.is_empty() {
                    Some((true, None))
                } else {
                    tokens
                        .get(*idx)
                        .and_then(|t| t.parse::<usize>().ok())
                        .inspect(|_| *idx += 1)
                        .map(parse_deep_num)
                        .or(Some((true, None)))
                };
                if let Some((on, limit)) = parsed
                    && !explicit.deep
                {
                    dst.req.upgrade.deep = on;
                    dst.req.upgrade.deep_limit = limit;
                }
            }
            OptBinding::Jobs => {
                let cpus = || Some(std::thread::available_parallelism().map_or(1, usize::from));
                let parsed = if rest.as_bytes().first().is_some_and(u8::is_ascii_digit) {
                    while chars.next().is_some() {}
                    parse_pos_usize(rest)
                } else if !rest.is_empty() {
                    cpus()
                } else {
                    tokens
                        .get(*idx)
                        .and_then(|t| parse_pos_usize(t))
                        .inspect(|_| *idx += 1)
                        .or_else(cpus)
                };
                apply_jobs(dst, explicit, parsed);
            }
            OptBinding::LoadAverage => {
                let parsed = if !rest.is_empty() {
                    parse_pos_f64(rest).inspect(|_| while chars.next().is_some() {})
                } else {
                    tokens
                        .get(*idx)
                        .and_then(|t| parse_pos_f64(t))
                        .inspect(|_| *idx += 1)
                };
                apply_load_avg(dst, explicit, parsed);
            }
            _ => {}
        }
    }
}

#[cfg(test)]
#[path = "default_opts_tests.rs"]
mod tests;
