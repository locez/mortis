//! Shared solver/weave/upgrade/native-fetch argument parser (`parse_solver_tokens`),
//! driven by the canonical `flag_defs::FLAGS` table via `flag_spec::apply`.

use std::path::PathBuf;

use lexopt::prelude::*;
use mortis_plan::{ExecOptions, ResolveRequest};

use crate::flag_spec::apply::{BinpkgState, CliApplyState, apply_cli_binding};
use crate::flag_spec::{self, FETCH, RESOLVE, UPGRADE, WEAVE};

use super::*;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SolverMode {
    Resolve,
    NativeFetch,
    Weave,
    Upgrade,
}

impl SolverMode {
    const fn scope(self) -> u32 {
        match self {
            Self::Resolve => RESOLVE,
            Self::NativeFetch => FETCH,
            Self::Weave => WEAVE,
            Self::Upgrade => UPGRADE,
        }
    }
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
    let is_weave = matches!(mode, SolverMode::Weave | SolverMode::Upgrade);
    let is_native_fetch = mode == SolverMode::NativeFetch;
    let scope = mode.scope();

    let mut req = ResolveRequest::default();
    let mut exec = ExecOptions::default();
    let mut pretend = false;
    let mut merge_backend = MergeBackend::default();
    let mut explicit = ExplicitFlags::default();
    let mut autounmask = AutounmaskOptions::default();
    let mut binpkg = BinpkgState::default();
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
        req.upgrade.update = true;
        req.upgrade.deep = true;
        req.upgrade.newuse = true;
        explicit.update = true;
        explicit.deep = true;
        explicit.newuse = true;
    }
    let mut ask = false;
    let mut output = Output::Human;
    let mut verbosity = Verbosity::Normal;
    let mut color = ColorChoice::Auto;

    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => return Ok(SolverParse::Help(color)),
            Short('V') | Long("version") => return Ok(SolverParse::Version),
            Short('C') | Long("unmerge") => return Err(prune::UNMERGE_REFUSED.into()),
            Value(target) => {
                let target = target
                    .into_string()
                    .map_err(|_| lexopt::Error::from("target must be valid UTF-8"))?;
                req.targets.push(target);
            }
            Long("dump-snapshot") if mode == SolverMode::Resolve => {
                dump_snapshot = Some(PathBuf::from(parser.value()?));
            }
            Long("raw-paths") if mode == SolverMode::Resolve => raw_paths = true,
            Long("backtrack") => {
                backtrack = Some(extra::parse_nonneg_usize(&mut parser, "backtrack")?);
            }
            Short('f') | Long("fetchonly") if is_native_fetch => {}
            Long("ignore-default-opts") => explicit.ignore_default_opts = true,
            Long("no-hooks") => no_hooks = true,
            Long("resume") if is_weave => resume = true,
            Long("skipfirst") if is_weave => skipfirst = true,
            Long("sync") if started_as_upgrade => sync = true,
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
                paths.config_root = Some(crate::startup::parse_cli_root_path(parser.value()?));
            }
            Long("root") => {
                paths.root = Some(crate::startup::parse_cli_root_path(parser.value()?));
            }
            Long("repo-override") => {
                paths
                    .repo_overrides
                    .push(parse_repo_override(parser.value()?)?);
            }
            Long("json") => set_output(&mut output, Output::Json)?,
            Long("ndjson") if is_weave || is_native_fetch => {
                set_output(&mut output, Output::Ndjson)?;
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
            Long("emit-plan") if is_native_fetch => fetch_emit_plan = true,
            Long("merge") if is_weave => {
                merge_backend = parse_merge_backend(&parser.value()?)?;
            }
            other => {
                let found = match &other {
                    Short(ch) => flag_spec::find_short(scope, *ch).map(|s| (s, true)),
                    Long(name) => flag_spec::find_long(scope, name).map(|s| (s, false)),
                    Value(_) => None,
                };
                if let Some((spec, is_short)) = found
                    && let Some(binding) = spec.binding
                {
                    let mut st = CliApplyState {
                        mode,
                        req: &mut req,
                        exec: &mut exec,
                        autounmask: &mut autounmask,
                        explicit: &mut explicit,
                        binpkg: &mut binpkg,
                        pretend: &mut pretend,
                        ask: &mut ask,
                        tree: &mut tree,
                        verbosity: &mut verbosity,
                        color: &mut color,
                    };
                    apply_cli_binding(spec, binding, is_short, &mut parser, &mut st)?;
                } else {
                    return Err(other.unexpected());
                }
            }
        }
    }

    if binpkg.any_set() {
        explicit.binpkg_cli = Some(binpkg);
    }
    binpkg.finalize(&mut req);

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
            let noun = if is_weave { "weave" } else { "resolve" };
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
pub(crate) fn opt_deep(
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
