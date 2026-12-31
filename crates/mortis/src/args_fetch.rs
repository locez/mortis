//! Argument parsing for `mortis fetch` and top-level `-f` / `--fetchonly`.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use lexopt::prelude::*;
use mortis_plan::ResolveRequest;

use crate::args::prune::scan_flag;
use crate::args::{
    Command, FetchArgs, NativePaths, Output, PlanInput, SolverMode, SolverParse, Verbosity,
    apply_verbosity_token, count, match_verbosity_token, opt_jobs, opt_yes_no, parse_color,
    parse_repo_override, parse_solver_tokens, push_filter_atoms, set_output,
};
use crate::default_opts::ExplicitFlags;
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

/// True if top-level emerge-style tokens contain `-f` (standalone or clustered
/// like `-fuDN`) or `--fetchonly` before `--`, ignoring `-j`/`-l` value tails.
pub(crate) fn has_fetchonly_flag(tokens: &[OsString]) -> bool {
    scan_flag(tokens.iter().map(|s| s.to_str()), is_fetchonly_tok)
}

/// String-slice variant shared with `completions` for top-level `-f`/`--fetchonly`.
pub(crate) fn has_fetchonly_flag_str(tokens: &[String]) -> bool {
    scan_flag(tokens.iter().map(|s| Some(s.as_str())), is_fetchonly_tok)
}

fn is_fetchonly_tok(tok: &str) -> bool {
    if tok == "--fetchonly" {
        return true;
    }
    tok.strip_prefix('-')
        .is_some_and(|c| !c.starts_with('-') && !c.is_empty() && short_cluster_has_char(c, 'f'))
}

#[derive(Default)]
struct PreFilters {
    exclude: Vec<String>,
    usepkg_exclude: Vec<String>,
    usepkg_include: Vec<String>,
    getbinpkg_exclude: Vec<String>,
    getbinpkg_include: Vec<String>,
    usepkg_exclude_live: Option<bool>,
}

impl PreFilters {
    fn is_empty(&self) -> bool {
        self.exclude.is_empty()
            && self.usepkg_exclude.is_empty()
            && self.usepkg_include.is_empty()
            && self.getbinpkg_exclude.is_empty()
            && self.getbinpkg_include.is_empty()
            && self.usepkg_exclude_live.is_none()
    }

    fn merge_into(self, req: &mut ResolveRequest, explicit: &mut ExplicitFlags) {
        fn prepend(dst: &mut Vec<String>, mut pre: Vec<String>, flag: &mut bool) {
            if !pre.is_empty() {
                *flag = true;
                pre.extend(std::mem::take(dst));
                *dst = pre;
            }
        }
        prepend(
            &mut req.selection.exclude,
            self.exclude,
            &mut explicit.exclude,
        );
        prepend(
            &mut req.selection.usepkg_exclude,
            self.usepkg_exclude,
            &mut explicit.usepkg_exclude,
        );
        prepend(
            &mut req.selection.usepkg_include,
            self.usepkg_include,
            &mut explicit.usepkg_include,
        );
        prepend(
            &mut req.selection.getbinpkg_exclude,
            self.getbinpkg_exclude,
            &mut explicit.getbinpkg_exclude,
        );
        prepend(
            &mut req.selection.getbinpkg_include,
            self.getbinpkg_include,
            &mut explicit.getbinpkg_include,
        );
        if !explicit.usepkg_exclude_live && self.usepkg_exclude_live.is_some() {
            req.selection.usepkg_exclude_live = self.usepkg_exclude_live;
            explicit.usepkg_exclude_live = true;
        }
    }

    fn prepend_probe_args(self, emerge_args: &mut Vec<OsString>) {
        let mut prefix = Vec::new();
        for (flag, list) in [
            ("--exclude", self.exclude),
            ("--usepkg-exclude", self.usepkg_exclude),
            ("--usepkg-include", self.usepkg_include),
            ("--getbinpkg-exclude", self.getbinpkg_exclude),
            ("--getbinpkg-include", self.getbinpkg_include),
        ] {
            for atom in list {
                prefix.push(OsString::from(format!("{flag}={atom}")));
            }
        }
        if let Some(live) = self.usepkg_exclude_live {
            prefix.push(OsString::from(if live {
                "--usepkg-exclude-live=y"
            } else {
                "--usepkg-exclude-live=n"
            }));
        }
        if !prefix.is_empty() {
            prefix.extend(std::mem::take(emerge_args));
            *emerge_args = prefix;
        }
    }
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
    let mut pre_filters = PreFilters::default();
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
            Short('f') | Long("fetchonly") => {}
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
            Long("config-root") => {
                args.config_root = Some(crate::startup::parse_cli_root_path(parser.value()?))
            }
            Long("root") => args.root = Some(crate::startup::parse_cli_root_path(parser.value()?)),
            Long("repo-override") => {
                repo_overrides.push(parse_repo_override(parser.value()?)?);
            }
            Long("exclude") => {
                push_filter_atoms(&mut pre_filters.exclude, parser.value()?, "exclude")?;
            }
            Long("usepkg-exclude") => {
                push_filter_atoms(
                    &mut pre_filters.usepkg_exclude,
                    parser.value()?,
                    "usepkg-exclude",
                )?;
            }
            Long("usepkg-include") => {
                push_filter_atoms(
                    &mut pre_filters.usepkg_include,
                    parser.value()?,
                    "usepkg-include",
                )?;
            }
            Long("getbinpkg-exclude") => {
                push_filter_atoms(
                    &mut pre_filters.getbinpkg_exclude,
                    parser.value()?,
                    "getbinpkg-exclude",
                )?;
            }
            Long("getbinpkg-include") => {
                push_filter_atoms(
                    &mut pre_filters.getbinpkg_include,
                    parser.value()?,
                    "getbinpkg-include",
                )?;
            }
            Long("usepkg-exclude-live") => {
                pre_filters.usepkg_exclude_live =
                    Some(opt_yes_no(&mut parser, "usepkg-exclude-live")?);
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
    if plan_file.is_some() && !pre_filters.is_empty() {
        return Err("--plan cannot be combined with package filter options".into());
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
            pre_filters.prepend_probe_args(&mut emerge_args);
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
                env_overrides: Default::default(),
            };
            let parser = lexopt::Parser::from_args(emerge_args);
            match parse_solver_tokens(parser, base, SolverMode::NativeFetch)? {
                SolverParse::Ready(r) => {
                    let mut r = *r;
                    args.dry_run |= r.pretend;
                    args.no_hooks |= r.no_hooks;
                    if r.output != Output::Human {
                        set_output(&mut args.output, r.output)?;
                    }
                    if r.explicit.jobs {
                        args.jobs = r.exec.jobs;
                    }
                    if let Some(per_host) = r.fetch_per_host {
                        args.per_host = per_host;
                    }
                    if let Some(distdir) = r.fetch_distdir {
                        args.distdir = Some(distdir);
                    }
                    if let Some(pkgdir) = r.fetch_pkgdir {
                        args.pkgdir = Some(pkgdir);
                    }
                    args.emit_plan |= r.fetch_emit_plan;
                    if r.explicit.verbosity {
                        args.verbosity = r.verbosity;
                    }
                    if r.explicit.color {
                        args.color = r.color;
                    }
                    r.explicit.ignore_default_opts |= ignore_default_opts;
                    r.explicit.verbosity |= verbosity_explicit;
                    r.explicit.color |= color_explicit;
                    pre_filters.merge_into(&mut r.request, &mut r.explicit);
                    PlanInput::Native {
                        paths: r.paths,
                        request: Box::new(r.request),
                        explicit: r.explicit,
                        backtrack: r.backtrack,
                    }
                }
                SolverParse::Help(c) => {
                    let color = if c != ColorChoice::Auto {
                        c
                    } else {
                        args.color
                    };
                    return Ok(Command::Help(Some(HelpTopic::Fetch), color));
                }
                SolverParse::Version => return Ok(Command::Version),
            }
        }
    };
    Ok(Command::Fetch(args))
}
