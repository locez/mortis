//! Argument parsing for `mortis fetch`.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use lexopt::prelude::*;

use crate::args::prune::scan_flag;
use crate::args::{
    Command, FetchArgs, NativePaths, Output, PlanInput, SolverMode, SolverParse, Verbosity,
    apply_verbosity_token, count, match_verbosity_token, opt_jobs, parse_color,
    parse_repo_override, parse_solver_tokens, set_output,
};
use crate::flag_spec::{self, HelpTopic};
use crate::output::ColorChoice;

/// Which solver produces the `FetchManifest` for `mortis fetch`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum SolverBackend {
    /// Embedded Portage Python API probe (`probe.py`).
    Portage,
    /// Pure-Rust `mortis-solver` (`NativePlanSource`, default).
    #[default]
    Native,
}

/// True if `token` is a `mortis fetch`-owned option rather than solver/emerge args.
fn is_fetch_option(token: &OsStr) -> bool {
    let Some(token) = token.to_str() else {
        return false;
    };
    if let Some(long) = token.strip_prefix("--") {
        let name = long.split_once('=').map_or(long, |(n, _)| n);
        return flag_spec::is_fetch_owned_long(name);
    }
    if let Some(rest) = token.strip_prefix('-') {
        let Some(first) = rest.chars().next() else {
            return false;
        };
        return if first == 'j' {
            true
        } else {
            rest.len() == 1 && flag_spec::is_fetch_owned_short(first)
        };
    }
    false
}

fn parse_solver_backend(raw: &OsStr) -> Result<SolverBackend, lexopt::Error> {
    match raw.to_str() {
        Some("portage") => Ok(SolverBackend::Portage),
        Some("native") => Ok(SolverBackend::Native),
        _ => Err("invalid value for --solver: expected portage or native".into()),
    }
}

fn has_pretend_flag(tokens: &[OsString]) -> bool {
    scan_flag(tokens.iter().map(|s| s.to_str()), |tok| {
        if tok == "--pretend" {
            return true;
        }
        tok.strip_prefix('-')
            .is_some_and(|c| !c.starts_with('-') && !c.is_empty() && short_cluster_has_char(c, 'p'))
    })
}

fn short_cluster_has_char(cluster: &str, needle: char) -> bool {
    for ch in cluster.chars() {
        if ch == needle {
            return true;
        }
        if matches!(ch, 'j' | 'l') {
            return false;
        }
    }
    false
}

pub(crate) fn parse_fetch(mut parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    let mut plan_file = None;
    let mut emerge_args = Vec::new();
    let mut output = Output::Human;
    let mut solver = SolverBackend::Native;
    let mut solver_explicit = false;
    let mut ignore_default_opts = false;
    let mut verbosity_explicit = false;
    let mut color_explicit = false;
    let mut repo_overrides = Vec::new();
    let mut args = FetchArgs {
        config_root: None,
        root: None,
        plan: PlanInput::Probe(Vec::new()),
        output,
        emit_plan: false,
        dry_run: false,
        jobs: 8,
        per_host: 4,
        distdir: None,
        pkgdir: None,
        verbosity: Verbosity::Normal,
        color: ColorChoice::Auto,
        no_hooks: false,
    };
    loop {
        if let Some(mut raw) = parser.try_raw_args() {
            if raw.next_if(|t| t == "--").is_some() {
                emerge_args.extend(raw);
                break;
            }
            if raw.peek().is_some_and(|t| !is_fetch_option(t)) {
                emerge_args.extend(raw);
                break;
            }
        }
        let Some(arg) = parser.next()? else { break };
        match arg {
            Short('h') | Long("help") => {
                return Ok(Command::Help(Some(HelpTopic::Fetch), args.color));
            }
            Short('V') | Long("version") => return Ok(Command::Version),
            Long("solver") => {
                let backend = parse_solver_backend(&parser.value()?)?;
                if solver_explicit && solver != backend {
                    return Err("conflicting --solver/--native options".into());
                }
                solver = backend;
                solver_explicit = true;
            }
            Long("native") => {
                if solver_explicit && solver != SolverBackend::Native {
                    return Err("conflicting --solver/--native options".into());
                }
                solver = SolverBackend::Native;
                solver_explicit = true;
            }
            Long("plan") => plan_file = Some(PathBuf::from(parser.value()?)),
            Long("emit-plan") => args.emit_plan = true,
            Short('p') | Long("pretend") | Long("dry-run") => args.dry_run = true,
            Long("ignore-default-opts") => ignore_default_opts = true,
            Long("no-hooks") => args.no_hooks = true,
            Short('j') | Long("jobs") => args.jobs = opt_jobs(&mut parser)?,
            Long("per-host") => args.per_host = count(&mut parser, "per-host")?,
            Long("distdir") => args.distdir = Some(parser.value()?.into()),
            Long("pkgdir") => args.pkgdir = Some(parser.value()?.into()),
            Long("config-root") => args.config_root = Some(parser.value()?.into()),
            Long("root") => args.root = Some(parser.value()?.into()),
            Long("repo-override") => {
                repo_overrides.push(parse_repo_override(parser.value()?)?);
            }
            Long("color") => {
                args.color = parse_color(&parser.value()?)?;
                color_explicit = true;
            }
            Long(mode @ ("json" | "ndjson")) => {
                set_output(
                    &mut output,
                    if mode == "json" {
                        Output::Json
                    } else {
                        Output::Ndjson
                    },
                )?;
            }
            other => match match_verbosity_token(&other) {
                Some(tok) => apply_verbosity_token(
                    tok,
                    &mut parser,
                    &mut args.verbosity,
                    &mut verbosity_explicit,
                )?,
                None => return Err(other.unexpected()),
            },
        }
    }
    args.output = output;
    if plan_file.is_some() && solver_explicit {
        return Err("--plan cannot be combined with --solver/--native".into());
    }
    if !repo_overrides.is_empty() && (plan_file.is_some() || solver != SolverBackend::Native) {
        return Err(
            "--repo-override requires native solver (not --plan or --solver=portage)".into(),
        );
    }
    args.plan = match (plan_file, emerge_args.is_empty(), solver) {
        (Some(path), true, _) => PlanInput::File(path),
        (Some(_), false, _) => return Err("--plan cannot be combined with emerge arguments".into()),
        (None, true, _) => return Err("nothing to fetch: give emerge arguments or --plan".into()),
        (None, false, SolverBackend::Portage) => {
            if has_pretend_flag(&emerge_args) {
                args.dry_run = true;
            }
            if ignore_default_opts {
                emerge_args.insert(0, OsString::from("--ignore-default-opts"));
            }
            PlanInput::Probe(emerge_args)
        }
        (None, false, SolverBackend::Native) => {
            let base = NativePaths {
                config_root: args.config_root.clone(),
                root: args.root.clone(),
                repo_overrides,
            };
            let parser = lexopt::Parser::from_args(emerge_args);
            match parse_solver_tokens(parser, base, SolverMode::NativeFetch)? {
                SolverParse::Ready(r) => {
                    let mut r = *r;
                    args.dry_run |= r.pretend;
                    args.no_hooks |= r.no_hooks;
                    if r.explicit.verbosity {
                        args.verbosity = r.verbosity;
                    }
                    if r.explicit.color {
                        args.color = r.color;
                    }
                    r.explicit.ignore_default_opts |= ignore_default_opts;
                    r.explicit.verbosity |= verbosity_explicit;
                    r.explicit.color |= color_explicit;
                    PlanInput::Native {
                        paths: r.paths,
                        request: r.request,
                        explicit: r.explicit,
                    }
                }
                SolverParse::Help(_) | SolverParse::Version => {
                    return Err("unexpected --help/--version in native fetch arguments".into());
                }
            }
        }
    };
    Ok(Command::Fetch(args))
}
