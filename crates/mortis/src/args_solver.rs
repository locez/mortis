//! Shared solver/weave/upgrade/native-fetch argument parser (`parse_solver_tokens`).

use std::path::PathBuf;

use lexopt::prelude::*;
use mortis_plan::{ExecOptions, ResolveRequest};

use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SolverMode {
    Resolve,
    NativeFetch,
    Weave,
    Upgrade,
}

pub(crate) struct ParsedSolver {
    pub(crate) paths: NativePaths,
    pub(crate) request: ResolveRequest,
    pub(crate) exec: ExecOptions,
    pub(crate) pretend: bool,
    pub(crate) merge_backend: MergeBackend,
    pub(crate) ask: bool,
    pub(crate) output: Output,
    pub(crate) verbosity: Verbosity,
    pub(crate) color: ColorChoice,
    pub(crate) explicit: ExplicitFlags,
    pub(crate) autounmask: AutounmaskOptions,
    pub(crate) no_hooks: bool,
    pub(crate) sync: bool,
    pub(crate) tree: bool,
    pub(crate) resume: bool,
    pub(crate) skipfirst: bool,
    pub(crate) backtrack: Option<usize>,
    pub(crate) fetch_per_host: Option<usize>,
    pub(crate) fetch_distdir: Option<PathBuf>,
    pub(crate) fetch_pkgdir: Option<PathBuf>,
    pub(crate) fetch_emit_plan: bool,
    pub(crate) dump_snapshot: Option<PathBuf>,
    pub(crate) raw_paths: bool,
}

pub(crate) enum SolverParse {
    Help(ColorChoice),
    Version,
    Ready(Box<ParsedSolver>),
}

pub(crate) fn parse_solver_tokens(
    mut parser: lexopt::Parser,
    mut paths: NativePaths,
    mode: SolverMode,
) -> Result<SolverParse, lexopt::Error> {
    let started_as_upgrade = mode == SolverMode::Upgrade;
    let started_as_weave = matches!(mode, SolverMode::Weave | SolverMode::Upgrade);
    let is_native_fetch = mode == SolverMode::NativeFetch;
    let is_weave = started_as_weave;
    let mut req = ResolveRequest::default();
    let mut exec = ExecOptions::default();
    let mut pretend = false;
    let mut merge_backend = MergeBackend::default();
    let mut explicit = ExplicitFlags::default();
    let mut autounmask = AutounmaskOptions::default();
    let mut no_hooks = false;
    let mut sync = false;
    let mut tree = false;
    let mut resume = false;
    let mut skipfirst = false;
    let mut backtrack = None;
    let mut fetch_per_host = None;
    let mut fetch_distdir = None;
    let mut fetch_pkgdir = None;
    let mut fetch_emit_plan = false;
    let mut dump_snapshot = None;
    let mut raw_paths = false;
    if started_as_upgrade {
        req.update = true;
        req.deep = true;
        req.newuse = true;
        explicit.update = true;
        explicit.deep = true;
        explicit.newuse = true;
    }
    let mut ask = false;
    let mut output = Output::Human;
    let mut verbosity = Verbosity::Normal;
    let mut color = ColorChoice::Auto;
    let mut usepkg_flag = false;
    let mut getbinpkg_flag = false;
    let mut getbinpkg_negated = false;
    let mut usepkgonly_flag = false;
    let mut getbinpkgonly_flag = false;
    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => return Ok(SolverParse::Help(color)),
            Short('V') | Long("version") => return Ok(SolverParse::Version),
            Short('C') | Long("unmerge") => return Err(prune::UNMERGE_REFUSED.into()),
            Short('u') | Long("update") => {
                req.update = true;
                explicit.update = true;
            }
            Short('D') => {
                (req.deep, req.deep_limit) = opt_deep(&mut parser, false)?;
                explicit.deep = true;
            }
            Long("deep") => {
                (req.deep, req.deep_limit) = opt_deep(&mut parser, true)?;
                explicit.deep = true;
            }
            Short('N') | Long("newuse") => {
                req.newuse = true;
                explicit.newuse = true;
            }
            Long("newrepo") => {
                req.newrepo = true;
                explicit.newrepo = true;
            }
            Short('U') | Long("changed-use") => {
                req.changed_use = true;
                explicit.changed_use = true;
            }
            Short('1') | Long("oneshot") => {
                req.oneshot = true;
                explicit.oneshot = true;
            }
            // Portage `_emerge/main.py:1015-1019`: `--select=n` implies
            // `--oneshot`, `--select[=y]` clears it.
            Long("select") => {
                req.oneshot = !opt_yes_no(&mut parser, "select")?;
                explicit.oneshot = true;
            }
            Short('e') | Long("emptytree") => {
                req.empty_tree = true;
                explicit.empty_tree = true;
            }
            Short('n') | Long("noreplace") => {
                req.noreplace = true;
                explicit.noreplace = true;
            }
            Long("changed-slot") => {
                req.changed_slot = opt_yes_no(&mut parser, "changed-slot")?;
                explicit.changed_slot = true;
            }
            Long("changed-deps") => {
                req.changed_deps = opt_yes_no(&mut parser, "changed-deps")?;
                explicit.changed_deps = true;
            }
            Long("complete-graph") => {
                req.complete_graph = Some(opt_yes_no(&mut parser, "complete-graph")?);
                explicit.complete_graph = true;
            }
            Long("selective") => {
                req.selective = Some(opt_yes_no(&mut parser, "selective")?);
                explicit.selective = true;
            }
            Short('k') => {
                usepkg_flag = true;
                explicit.usepkg = true;
            }
            Long("usepkg") => {
                let on = opt_yes_no(&mut parser, "usepkg")?;
                usepkg_flag = on;
                if !on {
                    getbinpkg_flag = false;
                    usepkgonly_flag = false;
                    getbinpkgonly_flag = false;
                }
                explicit.usepkg = true;
            }
            Short('g') => {
                getbinpkg_flag = true;
                getbinpkg_negated = false;
                explicit.getbinpkg = true;
            }
            Long("getbinpkg") => {
                let on = opt_yes_no(&mut parser, "getbinpkg")?;
                getbinpkg_flag = on;
                getbinpkg_negated = !on;
                if !on {
                    getbinpkgonly_flag = false;
                }
                explicit.getbinpkg = true;
            }
            Short('K') => {
                usepkgonly_flag = true;
                explicit.usepkgonly = true;
            }
            Long("usepkgonly") => {
                usepkgonly_flag = opt_yes_no(&mut parser, "usepkgonly")?;
                explicit.usepkgonly = true;
            }
            Short('G') => {
                getbinpkgonly_flag = true;
                explicit.getbinpkgonly = true;
            }
            Long("getbinpkgonly") => {
                getbinpkgonly_flag = opt_yes_no(&mut parser, "getbinpkgonly")?;
                explicit.getbinpkgonly = true;
            }
            Long("with-bdeps") => {
                req.with_bdeps = Some(parse_yes_no(&parser.value()?, "with-bdeps")?);
                explicit.with_bdeps = true;
            }
            Long("with-bdeps-auto") => {
                req.with_bdeps_auto = Some(parse_yes_no(&parser.value()?, "with-bdeps-auto")?);
                explicit.with_bdeps_auto = true;
            }
            Long("dynamic-deps") => {
                req.dynamic_deps = parse_yes_no(&parser.value()?, "dynamic-deps")?;
                explicit.dynamic_deps = true;
            }
            Long("verbose-conflicts") => {
                req.verbose_conflicts = true;
                explicit.verbose_conflicts = true;
            }
            Long("dump-snapshot") if mode == SolverMode::Resolve => {
                dump_snapshot = Some(PathBuf::from(parser.value()?));
            }
            Long("raw-paths") if mode == SolverMode::Resolve => {
                raw_paths = true;
            }
            Long("backtrack") => {
                backtrack = Some(extra::parse_nonneg_usize(&mut parser, "backtrack")?);
            }
            Long("binpkg-respect-use") => {
                req.binpkg_respect_use =
                    Some(parse_yes_no(&parser.value()?, "binpkg-respect-use")?);
                explicit.binpkg_respect_use = true;
            }
            Long("rebuilt-binaries") => {
                req.rebuilt_binaries = Some(opt_yes_no(&mut parser, "rebuilt-binaries")?);
                explicit.rebuilt_binaries = true;
            }
            Long("binpkg-changed-deps") => {
                req.binpkg_changed_deps = Some(opt_yes_no(&mut parser, "binpkg-changed-deps")?);
                explicit.binpkg_changed_deps = true;
            }
            Long("rebuilt-binaries-timestamp") => {
                req.rebuilt_binaries_timestamp = Some(parser.value()?.parse()?);
                explicit.rebuilt_binaries_timestamp = true;
            }
            Long("binpkg-respect-user-patches") => {
                req.binpkg_respect_user_patches =
                    Some(opt_yes_no(&mut parser, "binpkg-respect-user-patches")?);
                explicit.binpkg_respect_user_patches = true;
            }
            Long("rebuild-if-new-slot") => {
                req.rebuild_if_new_slot = Some(opt_yes_no(&mut parser, "rebuild-if-new-slot")?);
                explicit.rebuild_if_new_slot = true;
            }
            Long("ignore-built-slot-operator-deps") => {
                req.ignore_built_slot_operator_deps =
                    opt_yes_no(&mut parser, "ignore-built-slot-operator-deps")?;
                explicit.ignore_built_slot_operator_deps = true;
            }
            Long("exclude") => {
                push_filter_atoms(&mut req.exclude, parser.value()?, "exclude")?;
                explicit.exclude = true;
            }
            Long("usepkg-exclude") => {
                push_filter_atoms(&mut req.usepkg_exclude, parser.value()?, "usepkg-exclude")?;
                explicit.usepkg_exclude = true;
            }
            Long("usepkg-include") => {
                push_filter_atoms(&mut req.usepkg_include, parser.value()?, "usepkg-include")?;
                explicit.usepkg_include = true;
            }
            Long("getbinpkg-exclude") => {
                push_filter_atoms(
                    &mut req.getbinpkg_exclude,
                    parser.value()?,
                    "getbinpkg-exclude",
                )?;
                explicit.getbinpkg_exclude = true;
            }
            Long("getbinpkg-include") => {
                push_filter_atoms(
                    &mut req.getbinpkg_include,
                    parser.value()?,
                    "getbinpkg-include",
                )?;
                explicit.getbinpkg_include = true;
            }
            Long("buildpkg-exclude") => {
                push_filter_atoms(
                    &mut req.buildpkg_exclude,
                    parser.value()?,
                    "buildpkg-exclude",
                )?;
                explicit.buildpkg_exclude = true;
            }
            Long("usepkg-exclude-live") => {
                req.usepkg_exclude_live = Some(opt_yes_no(&mut parser, "usepkg-exclude-live")?);
                explicit.usepkg_exclude_live = true;
            }
            Short('f') | Long("fetchonly")
                if mode == SolverMode::NativeFetch && !started_as_weave => {}
            Long("ignore-default-opts") => explicit.ignore_default_opts = true,
            Long("no-hooks") => no_hooks = true,
            Short('t') if mode == SolverMode::Resolve || started_as_weave => {
                tree = true;
                explicit.tree = true;
            }
            Long("tree") if mode == SolverMode::Resolve || started_as_weave => {
                tree = opt_yes_no(&mut parser, "tree")?;
                explicit.tree = true;
            }
            Long("resume") if started_as_weave => resume = true,
            Long("skipfirst") if started_as_weave => skipfirst = true,
            Long("sync") if is_weave && started_as_upgrade => sync = true,
            Long("autounmask") => {
                req.autounmask.enabled = Some(opt_yes_no(&mut parser, "autounmask")?);
                explicit.autounmask = true;
            }
            Long("autounmask-write") if started_as_weave => {
                autounmask.write = opt_yes_no(&mut parser, "autounmask-write")?;
                explicit.autounmask_write = true;
            }
            Long("autounmask-continue") if started_as_weave => {
                autounmask.continue_mode = opt_autounmask_continue(&mut parser)?;
                explicit.autounmask_continue = true;
            }
            Long("autounmask-license") => {
                let on = opt_yes_no(&mut parser, "autounmask-license")?;
                autounmask.license = on;
                req.autounmask.allow_license = Some(on);
                req.autounmask_license = Some(on);
                explicit.autounmask_license = true;
            }
            Long("autounmask-keep-masks") => {
                req.autounmask.keep_masks = Some(opt_yes_no(&mut parser, "autounmask-keep-masks")?);
                explicit.autounmask_keep_masks = true;
            }
            Long("autounmask-keep-keywords") => {
                req.autounmask.keep_keywords =
                    Some(opt_yes_no(&mut parser, "autounmask-keep-keywords")?);
                explicit.autounmask_keep_keywords = true;
            }
            Long("autounmask-use") => {
                req.autounmask.allow_use = Some(opt_yes_no(&mut parser, "autounmask-use")?);
                explicit.autounmask_use = true;
            }
            Long("autounmask-backtrack") => {
                req.autounmask.backtrack = Some(opt_yes_no(&mut parser, "autounmask-backtrack")?);
                explicit.autounmask_backtrack = true;
            }
            Long("autounmask-unrestricted-atoms") => {
                req.autounmask.unrestricted_atoms =
                    Some(opt_yes_no(&mut parser, "autounmask-unrestricted-atoms")?);
                explicit.autounmask_unrestricted_atoms = true;
            }
            Long("autounmask-only") if started_as_weave => {
                autounmask.only = opt_yes_no(&mut parser, "autounmask-only")?;
                explicit.autounmask_only = true;
            }
            Long("accept-properties") => {
                let val = parser
                    .value()?
                    .into_string()
                    .map_err(|_| lexopt::Error::from("--accept-properties must be valid UTF-8"))?;
                paths
                    .env_overrides
                    .insert("ACCEPT_PROPERTIES".to_owned(), val);
            }
            Long("accept-restrict") => {
                let val = parser
                    .value()?
                    .into_string()
                    .map_err(|_| lexopt::Error::from("--accept-restrict must be valid UTF-8"))?;
                paths
                    .env_overrides
                    .insert("ACCEPT_RESTRICT".to_owned(), val);
            }
            Long("config-root") => {
                paths.config_root = Some(crate::startup::parse_cli_root_path(parser.value()?))
            }
            Long("root") => paths.root = Some(crate::startup::parse_cli_root_path(parser.value()?)),
            Long("repo-override") => {
                paths
                    .repo_overrides
                    .push(parse_repo_override(parser.value()?)?);
            }
            Long("color") => {
                color = parse_color(&parser.value()?)?;
                explicit.color = true;
            }
            Long("json") => {
                set_output(&mut output, Output::Json)?;
            }
            Long("ndjson") if is_weave || is_native_fetch => {
                set_output(&mut output, Output::Ndjson)?;
            }
            Short('a') if started_as_weave => {
                ask = true;
                explicit.ask = true;
            }
            Long("ask") if started_as_weave => {
                ask = opt_yes_no(&mut parser, "ask")?;
                explicit.ask = true;
            }
            Short('y') | Long("yes") if started_as_weave => {
                ask = false;
                explicit.ask = true;
            }
            Long("dry-run") if is_weave => {
                exec.dry_run = true;
                explicit.dry_run = true;
            }
            Long("dry-run") if is_native_fetch => {
                pretend = true;
                explicit.dry_run = true;
            }
            Short('j') | Long("jobs") if is_weave || is_native_fetch => {
                exec.jobs = opt_jobs(&mut parser)?;
                explicit.jobs = true;
            }
            Long("fetch-jobs") if is_weave => {
                exec.fetch_jobs = count(&mut parser, "fetch-jobs")?;
            }
            Long("per-host") if is_weave || is_native_fetch => {
                let n = count(&mut parser, "per-host")?;
                if is_native_fetch {
                    fetch_per_host = Some(n);
                } else {
                    exec.per_host = n;
                }
            }
            Long("distdir") if is_native_fetch => {
                fetch_distdir = Some(PathBuf::from(parser.value()?));
            }
            Long("pkgdir") if is_native_fetch => {
                fetch_pkgdir = Some(PathBuf::from(parser.value()?));
            }
            Long("emit-plan") if is_native_fetch => {
                fetch_emit_plan = true;
            }
            Short('l') | Long("load-average") if is_weave => {
                exec.load_average = Some(extra::parse_load_average(&mut parser)?);
                explicit.load_average = true;
            }
            Long("keep-going") if is_weave => {
                exec.keep_going = opt_yes_no(&mut parser, "keep-going")?;
                explicit.keep_going = true;
            }
            Long("merge") if is_weave => {
                merge_backend = parse_merge_backend(&parser.value()?)?;
            }
            Short('p') | Long("pretend") => {
                if started_as_weave || mode == SolverMode::NativeFetch {
                    pretend = true;
                    explicit.dry_run = true;
                }
            }
            Value(target) => {
                let target = target
                    .into_string()
                    .map_err(|_| lexopt::Error::from("target must be valid UTF-8"))?;
                req.targets.push(target);
            }
            other => match match_verbosity_token(&other) {
                Some(tok) => apply_verbosity_token(
                    tok,
                    &mut parser,
                    &mut verbosity,
                    &mut explicit.verbosity,
                )?,
                None => return Err(other.unexpected()),
            },
        }
    }
    // Derive effective binpkg implications post-parse matching
    // `_emerge.main.parse_opts` + `_emerge.actions.run_action` so negating
    // `--getbinpkgonly=n`, `--usepkgonly=n`, or `--getbinpkg=n` after
    // `-G`/`-K`/`-g` clears `req.usepkg` unless `-k`/`--usepkg=y` was given (PAR-12).
    req.getbinpkg = getbinpkg_flag || getbinpkgonly_flag;
    req.usepkgonly = usepkgonly_flag || getbinpkgonly_flag;
    req.usepkg = usepkg_flag || req.getbinpkg || req.usepkgonly;
    // H5: only an explicit `--getbinpkg=n` (never bare `--usepkg=n`) blocks
    // `FEATURES="getbinpkg"` (`_emerge/actions.py:3981-3995`).
    req.no_getbinpkg = getbinpkg_negated && !req.getbinpkg;

    if skipfirst && !resume {
        return Err("--skipfirst requires --resume".into());
    }
    if raw_paths && dump_snapshot.is_none() {
        return Err("--raw-paths requires --dump-snapshot".into());
    }
    if sync && resume {
        return Err("--sync cannot be combined with --resume".into());
    }
    if resume && !req.targets.is_empty() {
        return Err("--resume does not accept package targets".into());
    }
    if req.targets.is_empty() && !resume {
        if started_as_upgrade {
            req.targets.push("@world".to_owned());
        } else {
            let noun = if started_as_weave { "weave" } else { "resolve" };
            return Err(
                format!("nothing to {noun}: give package atoms or sets (e.g. @world)").into(),
            );
        }
    }
    Ok(SolverParse::Ready(Box::new(ParsedSolver {
        paths,
        request: req,
        exec,
        pretend,
        merge_backend,
        ask,
        output,
        verbosity,
        color,
        explicit,
        autounmask,
        no_hooks,
        sync,
        tree,
        resume,
        skipfirst,
        backtrack,
        fetch_per_host,
        fetch_distdir,
        fetch_pkgdir,
        fetch_emit_plan,
        dump_snapshot,
        raw_paths,
    })))
}

/// Parses `-D [N]` / `--deep[=N]` / `--deep N` (Portage `valid_integers`,
/// `_emerge/main.py:1039-1054`): bare means unlimited, `0` disables deep
/// traversal, and `N > 0` limits traversal depth to `N`. For short `-D`,
/// `allow_inline` is `false` so clustered `-uDN` never mistakes `N` for a value.
fn opt_deep(
    parser: &mut lexopt::Parser,
    allow_inline: bool,
) -> Result<(bool, Option<usize>), lexopt::Error> {
    let raw = match allow_inline.then(|| parser.optional_value()).flatten() {
        Some(v) => Some(v),
        None => parser.try_raw_args().and_then(|mut raw| {
            raw.peek()?
                .to_str()
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
                .then(|| raw.next())?
        }),
    };
    let Some(raw) = raw else {
        return Ok((true, None));
    };
    let n: usize = raw.parse()?;
    Ok((n > 0, (n > 0).then_some(n)))
}
