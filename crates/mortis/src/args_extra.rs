//! Additional CLI argument parsers, shared filter-atom helpers, shell
//! completion command parsing, and top-level help/error helpers split out of
//! `args.rs` to keep every module compact.

use std::ffi::{OsStr, OsString};

use lexopt::prelude::*;
use mortis_store::fuzzy::suggest;

use crate::args::prune::UNMERGE_REFUSED;
use crate::args::{
    Command, NativePaths, Verbosity, apply_verbosity_token, match_verbosity_token, opt_yes_no,
    parse_color, parse_repo_override,
};
use crate::default_opts::ExplicitFlags;
use crate::flag_spec::{HelpTopic, SUBCOMMANDS};
use crate::output::ColorChoice;

/// `mortis deps [OPTIONS] <pkg>` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DepsArgs {
    /// Explicit path and repository overrides (`--config-root`, `--root`, `--repo-override`).
    pub(crate) paths: NativePaths,
    /// Target package atom or bare name.
    pub(crate) target: String,
    /// Maximum dependency tree depth (`-d` / `--depth <N>`, `None` = unlimited).
    pub(crate) max_depth: Option<usize>,
    /// Include build-time dependencies (`--with-bdeps[=y|n]`).
    pub(crate) with_bdeps: bool,
    /// Emit structured JSON on stdout (`--json`).
    pub(crate) json: bool,
    /// Human output verbosity (`-q` / normal / `-v`).
    pub(crate) verbosity: Verbosity,
    /// Terminal color preference.
    pub(crate) color: ColorChoice,
    /// Explicit CLI flags (precedence over `EMERGE_DEFAULT_OPTS`).
    pub(crate) explicit: ExplicitFlags,
}

/// `mortis files [OPTIONS] <pkg>` options (VDB-only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FilesArgs {
    /// Explicit path overrides (`--config-root`, `--root`).
    pub(crate) paths: NativePaths,
    /// Target installed package atom or bare name.
    pub(crate) target: String,
    /// Emit structured JSON on stdout (`--json`).
    pub(crate) json: bool,
    /// Human output verbosity (`-q` / normal / `-v`).
    pub(crate) verbosity: Verbosity,
    /// Terminal color preference.
    pub(crate) color: ColorChoice,
    /// Explicit CLI flags (precedence over `EMERGE_DEFAULT_OPTS`).
    pub(crate) explicit: ExplicitFlags,
}

/// `mortis belongs [OPTIONS] <path...>` options (VDB-only).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BelongsArgs {
    /// Explicit path overrides (`--config-root`, `--root`).
    pub(crate) paths: NativePaths,
    /// File paths or basenames to look up in VDB `CONTENTS`.
    pub(crate) queries: Vec<String>,
    /// Emit structured JSON on stdout (`--json`).
    pub(crate) json: bool,
    /// Human output verbosity (`-q` / normal / `-v`).
    pub(crate) verbosity: Verbosity,
    /// Terminal color preference.
    pub(crate) color: ColorChoice,
    /// Explicit CLI flags (precedence over `EMERGE_DEFAULT_OPTS`).
    pub(crate) explicit: ExplicitFlags,
}

/// `mortis use [OPTIONS] <flag>` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct UseArgs {
    /// Explicit path and repository overrides (`--config-root`, `--root`, `--repo-override`).
    pub(crate) paths: NativePaths,
    /// USE flag name to describe.
    pub(crate) flag: String,
    /// Emit structured JSON on stdout (`--json`).
    pub(crate) json: bool,
    /// Human output verbosity (`-q` / normal / `-v`).
    pub(crate) verbosity: Verbosity,
    /// Terminal color preference.
    pub(crate) color: ColorChoice,
    /// Explicit CLI flags (precedence over `EMERGE_DEFAULT_OPTS`).
    pub(crate) explicit: ExplicitFlags,
}

/// `mortis doctor [OPTIONS]` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DoctorArgs {
    /// Explicit path and repository overrides (`--config-root`, `--root`, `--repo-override`).
    pub(crate) paths: NativePaths,
    /// Emit structured JSON on stdout (`--json`).
    pub(crate) json: bool,
    /// Human output verbosity (`-q` / normal / `-v`).
    pub(crate) verbosity: Verbosity,
    /// Terminal color preference.
    pub(crate) color: ColorChoice,
    /// Explicit CLI flags (precedence over `EMERGE_DEFAULT_OPTS`).
    pub(crate) explicit: ExplicitFlags,
}

/// Supported shells for `mortis completions` and hidden `mortis __complete`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Shell {
    /// Fish shell.
    Fish,
    /// Zsh shell.
    Zsh,
    /// GNU Bash shell.
    Bash,
}

impl Shell {
    fn parse(raw: &OsStr) -> Result<Self, lexopt::Error> {
        match raw.to_str() {
            Some("fish") => Ok(Self::Fish),
            Some("zsh") => Ok(Self::Zsh),
            Some("bash") => Ok(Self::Bash),
            _ => Err("invalid shell: expected fish, zsh, or bash".into()),
        }
    }
}

/// Parses a non-negative integer flag value (`--depth`, `--backtrack`).
pub(crate) fn parse_nonneg_usize(
    parser: &mut lexopt::Parser,
    flag: &str,
) -> Result<usize, lexopt::Error> {
    let raw = parser.value()?;
    let text = raw
        .to_str()
        .ok_or_else(|| lexopt::Error::from(format!("--{flag} must be a non-negative integer")))?;
    text.parse::<usize>().map_err(|_| {
        lexopt::Error::from(format!(
            "invalid value '{text}' for --{flag}: expected a non-negative integer"
        ))
    })
}

pub(crate) fn parse_load_average(parser: &mut lexopt::Parser) -> Result<f64, lexopt::Error> {
    let val: f64 = parser.value()?.parse()?;
    if !val.is_finite() || val <= 0.0 {
        return Err("--load-average must be a positive finite number".into());
    }
    Ok(val)
}

/// Parses a filter-atom option value (`--exclude`, `--usepkg-exclude`, etc.),
/// splitting whitespace-separated atoms inside a single quoted argument and
/// rejecting empty/whitespace-only inputs.
pub(crate) fn push_filter_atoms(
    dst: &mut Vec<String>,
    raw: OsString,
    flag: &str,
) -> Result<(), lexopt::Error> {
    let text = raw
        .into_string()
        .map_err(|_| lexopt::Error::from(format!("--{flag} must be valid UTF-8")))?;
    let mut added = false;
    for atom in text.split_ascii_whitespace() {
        dst.push(atom.to_owned());
        added = true;
    }
    if !added {
        return Err(format!("--{flag} requires a non-empty package atom").into());
    }
    Ok(())
}

#[derive(Default)]
struct CommonQueryOpts {
    paths: NativePaths,
    json: bool,
    verbosity: Verbosity,
    color: ColorChoice,
    explicit: ExplicitFlags,
}

enum CommonParse {
    Help(ColorChoice),
    Version,
    Ready(CommonQueryOpts, Vec<OsString>),
}

fn parse_common_query(
    mut parser: lexopt::Parser,
    allow_repo_override: bool,
    max_values: Option<usize>,
) -> Result<CommonParse, lexopt::Error> {
    let mut opts = CommonQueryOpts::default();
    let mut values = Vec::new();
    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => return Ok(CommonParse::Help(opts.color)),
            Short('V') | Long("version") => return Ok(CommonParse::Version),
            Short('C') | Long("unmerge") => return Err(UNMERGE_REFUSED.into()),
            Long("json") => opts.json = true,
            Long("ignore-default-opts") => opts.explicit.ignore_default_opts = true,
            Long("config-root") => {
                opts.paths.config_root = Some(crate::startup::parse_cli_root_path(parser.value()?))
            }
            Long("root") => {
                opts.paths.root = Some(crate::startup::parse_cli_root_path(parser.value()?))
            }
            Long("repo-override") if allow_repo_override => {
                opts.paths
                    .repo_overrides
                    .push(parse_repo_override(parser.value()?)?);
            }
            Long("color") => {
                opts.color = parse_color(&parser.value()?)?;
                opts.explicit.color = true;
            }
            Value(val) => {
                if max_values.is_some_and(|max| values.len() >= max) {
                    return Err(Value(val).unexpected());
                }
                values.push(val);
            }
            other => match match_verbosity_token(&other) {
                Some(tok) => apply_verbosity_token(
                    tok,
                    &mut parser,
                    &mut opts.verbosity,
                    &mut opts.explicit.verbosity,
                )?,
                None => return Err(other.unexpected()),
            },
        }
    }
    Ok(CommonParse::Ready(opts, values))
}

pub(crate) fn parse_deps(mut parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    let mut paths = NativePaths::default();
    let mut target = None;
    let mut max_depth = None;
    let mut with_bdeps = false;
    let mut json = false;
    let mut verbosity = Verbosity::Normal;
    let mut color = ColorChoice::Auto;
    let mut explicit = ExplicitFlags::default();

    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => {
                return Ok(Command::Help(Some(HelpTopic::Deps), color));
            }
            Short('V') | Long("version") => return Ok(Command::Version),
            Short('C') | Long("unmerge") => return Err(UNMERGE_REFUSED.into()),
            Short('d') | Long("depth") => {
                max_depth = Some(parse_nonneg_usize(&mut parser, "depth")?)
            }
            Long("with-bdeps") => {
                with_bdeps = opt_yes_no(&mut parser, "with-bdeps")?;
                explicit.with_bdeps = true;
            }
            Long("json") => json = true,
            Long("ignore-default-opts") => explicit.ignore_default_opts = true,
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
            Value(val) if target.is_none() => {
                let s = val
                    .into_string()
                    .map_err(|_| lexopt::Error::from("target must be valid UTF-8"))?;
                if s.is_empty() {
                    return Err("missing package target (e.g. `mortis deps ripgrep`)".into());
                }
                target = Some(s);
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

    let Some(target) = target else {
        return Err("missing package target (e.g. `mortis deps ripgrep`)".into());
    };
    Ok(Command::Deps(DepsArgs {
        paths,
        target,
        max_depth,
        with_bdeps,
        json,
        verbosity,
        color,
        explicit,
    }))
}

pub(crate) fn parse_files(parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    let (opts, values) = match parse_common_query(parser, false, Some(1))? {
        CommonParse::Help(color) => return Ok(Command::Help(Some(HelpTopic::Files), color)),
        CommonParse::Version => return Ok(Command::Version),
        CommonParse::Ready(opts, values) => (opts, values),
    };
    let Some(raw) = values.into_iter().next() else {
        return Err("missing package target (e.g. `mortis files ripgrep`)".into());
    };
    let target = raw
        .into_string()
        .map_err(|_| lexopt::Error::from("target must be valid UTF-8"))?;
    if target.is_empty() {
        return Err("missing package target (e.g. `mortis files ripgrep`)".into());
    }
    Ok(Command::Files(FilesArgs {
        paths: opts.paths,
        target,
        json: opts.json,
        verbosity: opts.verbosity,
        color: opts.color,
        explicit: opts.explicit,
    }))
}

pub(crate) fn parse_belongs(parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    let (opts, values) = match parse_common_query(parser, false, None)? {
        CommonParse::Help(color) => return Ok(Command::Help(Some(HelpTopic::Belongs), color)),
        CommonParse::Version => return Ok(Command::Version),
        CommonParse::Ready(opts, values) => (opts, values),
    };
    let mut queries = Vec::with_capacity(values.len());
    for val in values {
        let s = val
            .into_string()
            .map_err(|_| lexopt::Error::from("file path query must be valid UTF-8"))?;
        if !s.is_empty() {
            queries.push(s);
        }
    }
    if queries.is_empty() {
        return Err("missing file path query (e.g. `mortis belongs /usr/bin/rg`)".into());
    }
    Ok(Command::Belongs(BelongsArgs {
        paths: opts.paths,
        queries,
        json: opts.json,
        verbosity: opts.verbosity,
        color: opts.color,
        explicit: opts.explicit,
    }))
}

pub(crate) fn parse_use(parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    let (opts, values) = match parse_common_query(parser, true, Some(1))? {
        CommonParse::Help(color) => return Ok(Command::Help(Some(HelpTopic::Use), color)),
        CommonParse::Version => return Ok(Command::Version),
        CommonParse::Ready(opts, values) => (opts, values),
    };
    let Some(raw) = values.into_iter().next() else {
        return Err("missing USE flag name (e.g. `mortis use wayland`)".into());
    };
    let flag = raw
        .into_string()
        .map_err(|_| lexopt::Error::from("USE flag must be valid UTF-8"))?;
    if flag.is_empty() {
        return Err("missing USE flag name (e.g. `mortis use wayland`)".into());
    }
    Ok(Command::Use(UseArgs {
        paths: opts.paths,
        flag,
        json: opts.json,
        verbosity: opts.verbosity,
        color: opts.color,
        explicit: opts.explicit,
    }))
}

pub(crate) fn parse_doctor(parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    let (opts, _) = match parse_common_query(parser, true, Some(0))? {
        CommonParse::Help(color) => return Ok(Command::Help(Some(HelpTopic::Doctor), color)),
        CommonParse::Version => return Ok(Command::Version),
        CommonParse::Ready(opts, values) => (opts, values),
    };
    Ok(Command::Doctor(DoctorArgs {
        paths: opts.paths,
        json: opts.json,
        verbosity: opts.verbosity,
        color: opts.color,
        explicit: opts.explicit,
    }))
}

pub(crate) fn parse_completions(mut parser: lexopt::Parser) -> Result<Command, lexopt::Error> {
    let mut shell = None;
    let mut color = ColorChoice::Auto;
    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => {
                return Ok(Command::Help(Some(HelpTopic::Completions), color));
            }
            Short('V') | Long("version") => return Ok(Command::Version),
            Long("color") => color = parse_color(&parser.value()?)?,
            Value(val) if shell.is_none() => shell = Some(Shell::parse(&val)?),
            _ => return Err(arg.unexpected()),
        }
    }
    let Some(shell) = shell else {
        return Err("missing shell: expected fish, zsh, or bash".into());
    };
    Ok(Command::Completions(shell))
}

pub(crate) fn parse_complete(
    mut iter: impl Iterator<Item = OsString>,
) -> Result<Command, lexopt::Error> {
    let Some(raw_shell) = iter.next() else {
        return Err("missing shell for __complete: expected fish, zsh, or bash".into());
    };
    let shell = Shell::parse(&raw_shell)?;
    let words = iter
        .map(|w| w.to_string_lossy().into_owned())
        .collect::<Vec<_>>();
    Ok(Command::Complete { shell, words })
}

fn looks_like_target(arg: &str) -> bool {
    if arg.starts_with('@') || arg.starts_with(['=', '<', '>', '~', '!']) {
        return true;
    }
    if let Some((cat, pkg)) = arg.split_once('/') {
        return !cat.is_empty() && !pkg.is_empty() && !pkg.contains('/');
    }
    false
}

pub(crate) fn unknown_bare_error(first: &OsStr) -> lexopt::Error {
    let arg = first.to_string_lossy();
    let subcmds = SUBCOMMANDS.iter().map(|s| s.name);
    if let Some(best) = suggest(&arg, subcmds, 1).into_iter().next() {
        return format!("unknown command '{arg}' (did you mean '{best}'?)").into();
    }
    if looks_like_target(&arg) {
        return format!(
            "unexpected target '{arg}' without a command (did you mean 'mortis weave {arg}'?)"
        )
        .into();
    }
    format!("unknown command '{arg}'").into()
}

/// Best-effort scan of raw CLI tokens for the last valid `--color=<val>` /
/// `--color <val>` flag so `--help` and parse errors honor explicit `--color`
/// regardless of token order.
pub(crate) fn sniff_color_choice(raw: &[OsString]) -> ColorChoice {
    sniff_color_opt(raw).unwrap_or(ColorChoice::Auto)
}

pub(crate) fn sniff_color_opt(raw: &[OsString]) -> Option<ColorChoice> {
    let mut choice = None;
    let mut iter = raw.iter();
    while let Some(tok) = iter.next() {
        let Some(s) = tok.to_str() else { continue };
        if let Some(val) = s.strip_prefix("--color=") {
            if let Some(parsed) = ColorChoice::parse(val) {
                choice = Some(parsed);
            }
        } else if s == "--color"
            && let Some(val) = iter.next().and_then(|v| v.to_str())
            && let Some(parsed) = ColorChoice::parse(val)
        {
            choice = Some(parsed);
        }
    }
    choice
}

/// Splits bare `-j` short-option clusters (e.g. `-jp`, `-jauDN`, `-uDNjp`)
/// into `-{before}` (when non-empty), `"-j"`, `-{rest}` so `lexopt` does not
/// misread trailing alphabetic short flags as a numeric `-j` value. Skips
/// `__complete`, stops at `"--"`, ignores value-taking prefixes (`-rjoe`,
/// `-Ujit`, `-d2`, `-l8`), and leaves digit-leading tails (`-j4`, `-j0`,
/// `-j4p`) untouched for strict numeric validation.
pub(crate) fn normalize_clustered_short_j(raw: Vec<OsString>) -> Vec<OsString> {
    const BARE_BEFORE_J: &[u8] = b"payuDNkgKG1tvqenfc";
    if raw.first().is_some_and(|f| f == "__complete") {
        return raw;
    }
    let mut out = Vec::with_capacity(raw.len());
    let mut iter = raw.into_iter();
    while let Some(tok) = iter.next() {
        if tok == "--" {
            out.push(tok);
            out.extend(iter);
            break;
        }
        if let Some(s) = tok.to_str()
            && let Some(cluster) = s.strip_prefix('-')
            && !cluster.starts_with('-')
            && let Some(j_pos) = cluster.bytes().position(|b| b == b'j')
            && cluster.as_bytes()[..j_pos]
                .iter()
                .all(|b| BARE_BEFORE_J.contains(b))
        {
            let rest = &cluster[j_pos + 1..];
            if rest.as_bytes().first().is_some_and(u8::is_ascii_alphabetic) {
                if j_pos > 0 {
                    out.push(OsString::from(format!("-{}", &cluster[..j_pos])));
                }
                out.push(OsString::from("-j"));
                out.push(OsString::from(format!("-{rest}")));
                continue;
            }
        }
        out.push(tok);
    }
    out
}

/// If `raw` is a top-level help or version invocation (only `-h`/`--help` or
/// `-V`/`--version` and optional `--color[=VAL]`), returns the resolved
/// `Command::Help(None, color)` / `Command::Version` or an invalid-`--color`
/// error instead of falling through into `parse_weave`.
pub(crate) fn try_parse_top_level_meta(raw: &[OsString]) -> Option<Result<Command, lexopt::Error>> {
    let mut saw_help = false;
    let mut saw_version = false;
    let mut color = ColorChoice::Auto;
    let mut i = 0;
    while i < raw.len() {
        let s = raw[i].to_str()?;
        if s == "-h" || s == "--help" {
            saw_help = true;
            i += 1;
        } else if s == "-V" || s == "--version" {
            saw_version = true;
            i += 1;
        } else if let Some(val) = s.strip_prefix("--color=") {
            match parse_color(OsStr::new(val)) {
                Ok(c) => color = c,
                Err(e) => return Some(Err(e)),
            }
            i += 1;
        } else if s == "--color" {
            let Some(val) = raw.get(i + 1) else {
                return Some(Err("missing argument for option '--color'".into()));
            };
            match parse_color(val) {
                Ok(c) => color = c,
                Err(e) => return Some(Err(e)),
            }
            i += 2;
        } else {
            return None;
        }
    }
    if saw_help {
        Some(Ok(Command::Help(None, color)))
    } else if saw_version {
        Some(Ok(Command::Version))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;
    use std::path::PathBuf;

    use crate::args::{Command, Output, PlanInput, SearchScope, Verbosity, parse};
    use crate::flag_spec::HelpTopic;
    use crate::output::ColorChoice;

    fn parse_tokens(tokens: &[&str]) -> Result<Command, String> {
        parse(tokens.iter().map(OsString::from)).map_err(|e| e.to_string())
    }

    fn parse_line(line: &str) -> Result<Command, String> {
        parse(line.split_whitespace().map(OsString::from)).map_err(|e| e.to_string())
    }

    #[test]
    fn files_belongs_use_and_doctor_subcommands_parse_cleanly() {
        let Command::Files(f) =
            parse_line("files -v --json --root /mnt --config-root /cr --color=n ripgrep").unwrap()
        else {
            panic!("expected Files");
        };
        assert_eq!(f.target, "ripgrep");
        assert!(f.json && f.verbosity == Verbosity::Verbose && f.color == ColorChoice::Never);
        assert_eq!(f.paths.root.as_deref(), Some("/mnt".as_ref()));
        assert_eq!(f.paths.config_root.as_deref(), Some("/cr".as_ref()));

        let Command::Belongs(b) =
            parse_line("belongs -q --root /mnt /usr/bin/rg /usr/bin/fd").unwrap()
        else {
            panic!("expected Belongs");
        };
        assert_eq!(b.queries, ["/usr/bin/rg", "/usr/bin/fd"]);
        assert_eq!(b.verbosity, Verbosity::Quiet);
        assert_eq!(b.paths.root.as_deref(), Some("/mnt".as_ref()));

        let Command::Use(u) = parse_line("use --json --repo-override gentoo=/r wayland").unwrap()
        else {
            panic!("expected Use");
        };
        assert_eq!(u.flag, "wayland");
        assert!(u.json);
        assert_eq!(
            u.paths.repo_overrides,
            [("gentoo".into(), PathBuf::from("/r"))]
        );

        let Command::Doctor(d) =
            parse_line("doctor -v --json --ignore-default-opts --repo-override ov=/ov").unwrap()
        else {
            panic!("expected Doctor");
        };
        assert!(d.json && d.verbosity == Verbosity::Verbose && d.explicit.ignore_default_opts);
        assert_eq!(
            d.paths.repo_overrides,
            [("ov".into(), PathBuf::from("/ov"))]
        );

        for (line, topic) in [
            ("files -h", HelpTopic::Files),
            ("belongs --help", HelpTopic::Belongs),
            ("use -h", HelpTopic::Use),
            ("doctor --help", HelpTopic::Doctor),
        ] {
            assert_eq!(
                parse_line(line).unwrap(),
                Command::Help(Some(topic), ColorChoice::Auto)
            );
        }

        for (line, needle) in [
            ("files", "missing package target"),
            ("files a b", "unexpected"),
            ("files --repo-override g=/r ripgrep", "repo-override"),
            ("files -C ripgrep", "intentionally omitted"),
            ("belongs", "missing file path query"),
            ("belongs --repo-override g=/r /bin/sh", "repo-override"),
            ("use", "missing USE flag name"),
            ("use a b", "unexpected"),
            ("doctor extra", "unexpected"),
            ("doctor -C", "intentionally omitted"),
        ] {
            let err = parse_line(line).unwrap_err();
            assert!(err.contains(needle), "{line:?}: {err}");
        }
    }

    #[test]
    fn search_filters_and_top_level_search_triggers_route_accurately() {
        let Command::Search(s) =
            parse_line("search -I -u -r overlay --overlay --world -U wayland -e --compact ripgrep")
                .unwrap()
        else {
            panic!("expected Search");
        };
        assert_eq!(s.scope, SearchScope::NameAndDesc);
        assert!(
            s.installed_only
                && s.upgradable
                && s.overlay_only
                && s.world_only
                && s.exact
                && s.compact
        );
        assert_eq!(s.repo.as_deref(), Some("overlay"));
        assert_eq!(s.use_flag.as_deref(), Some("wayland"));
        assert_eq!(s.queries, ["ripgrep"]);

        // `--upgradable` implicitly sets `installed_only = true` and allows empty queries.
        let Command::Search(upg) = parse_line("search --upgradable").unwrap() else {
            panic!("expected Search");
        };
        assert!(upg.upgradable && upg.installed_only && upg.queries.is_empty());

        // Every filter permits empty queries; non-filter modifiers alone do not.
        for ok_line in [
            "search -I",
            "search -u",
            "search -r gentoo",
            "search --overlay",
            "search --world",
            "search -U ssl",
            "-I",
            "-Iu",
            "--installed",
            "--upgradable",
            "--overlay",
            "--repo gentoo",
            "--repo=gentoo",
        ] {
            let Command::Search(sa) = parse_line(ok_line).unwrap() else {
                panic!("expected Search for {ok_line:?}");
            };
            assert!(sa.queries.is_empty(), "{ok_line:?}: {sa:?}");
        }
        assert!(
            parse_line("search --exact")
                .unwrap_err()
                .contains("missing search query")
        );
        assert!(
            parse_line("search --compact")
                .unwrap_err()
                .contains("missing search query")
        );
        assert!(
            parse_tokens(&["search", "--repo", ""])
                .unwrap_err()
                .contains("non-empty repository name")
        );
        assert!(
            parse_tokens(&["search", "--use", ""])
                .unwrap_err()
                .contains("non-empty USE flag name")
        );

        // Top-level scope selection: `-S` -> NameAndDesc, `-s`/`-I`/`--installed` -> NameOnly,
        // `--upgradable`/`--overlay`/`--repo` -> NameAndDesc.
        let Command::Search(ti) = parse_line("-I gcc").unwrap() else {
            panic!("expected Search");
        };
        assert!(ti.installed_only && ti.scope == SearchScope::NameOnly && ti.queries == ["gcc"]);

        let Command::Search(til) = parse_line("--installed gcc").unwrap() else {
            panic!("expected Search");
        };
        assert!(til.installed_only && til.scope == SearchScope::NameOnly);

        let Command::Search(tis) = parse_line("-I -S gcc").unwrap() else {
            panic!("expected Search");
        };
        assert!(tis.installed_only && tis.scope == SearchScope::NameAndDesc);

        let Command::Search(trepo) = parse_line("--repo=overlay rust").unwrap() else {
            panic!("expected Search");
        };
        assert_eq!(trepo.repo.as_deref(), Some("overlay"));
        assert_eq!(trepo.scope, SearchScope::NameAndDesc);
        assert_eq!(trepo.queries, ["rust"]);

        // `--repo-override` MUST NEVER trigger search mode, nor `-u`/`-U`/`-e`.
        for weave_line in [
            "--repo-override gentoo=/tmp/g -pv @world",
            "--repo-override=gentoo=/tmp/g -pv @world",
            "-u @world",
            "-U @world",
            "-e @world",
            "--config-root /tmp/--repo -pv @world",
        ] {
            assert!(
                matches!(parse_line(weave_line).unwrap(), Command::Weave(_)),
                "expected Weave for {weave_line:?}"
            );
        }
    }

    #[test]
    fn top_level_sync_and_fetchonly_shortcuts_route_with_strict_precedence() {
        let Command::Sync(s1) = parse_line("--sync").unwrap() else {
            panic!("expected Sync");
        };
        assert!(s1.repos.is_empty() && !s1.dry_run && !s1.json);

        let Command::Sync(s2) = parse_line("--sync -p -v -j 2 --json gentoo").unwrap() else {
            panic!("expected Sync");
        };
        assert!(s2.dry_run && s2.json && s2.jobs == 2 && s2.verbosity == Verbosity::Verbose);
        assert_eq!(s2.repos, ["gentoo"]);
        assert_eq!(
            parse_line("--sync --help").unwrap(),
            Command::Help(Some(HelpTopic::Sync), ColorChoice::Auto)
        );

        // `--sync` with weave-only flags must NOT route to `sync` (falls through to weave error).
        for mixed in [
            "--sync -uDN @world",
            "--sync -a @world",
            "--sync -y @world",
            "--sync -g @world",
            "--sync --autounmask-write @world",
            "--sync -l 4.0 @world",
        ] {
            assert!(parse_line(mixed).is_err(), "{mixed:?} should fail on weave");
        }
        assert!(matches!(
            parse_line("--config-root /tmp/--sync -pv @world").unwrap(),
            Command::Weave(_)
        ));

        // `-f` / `--fetchonly` / `-fuDN` route to `fetch` (native solver).
        let Command::Fetch(f1) = parse_line("-fuDN @world").unwrap() else {
            panic!("expected Fetch");
        };
        let PlanInput::Native { request: r1, .. } = f1.plan else {
            panic!("expected Native fetch plan");
        };
        assert!(
            r1.upgrade.update && r1.upgrade.deep && r1.upgrade.newuse && r1.targets == ["@world"]
        );

        let Command::Fetch(f2) =
            parse_line("-f -j4 -p --exclude dev-lang/rust -uDN @world").unwrap()
        else {
            panic!("expected Fetch");
        };
        assert!(f2.dry_run && f2.jobs == 4);
        let PlanInput::Native { request: r2, .. } = f2.plan else {
            panic!("expected Native fetch plan");
        };
        assert!(
            r2.upgrade.update
                && r2.upgrade.deep
                && r2.upgrade.newuse
                && r2.selection.exclude == ["dev-lang/rust"]
        );

        let Command::Fetch(f3) = parse_line("-fuDNj6 --json --dry-run @world").unwrap() else {
            panic!("expected Fetch");
        };
        assert!(f3.dry_run && f3.jobs == 6 && f3.output == Output::Json);

        let Command::Fetch(f4) = parse_line("--fetchonly -g @world").unwrap() else {
            panic!("expected Fetch");
        };
        let PlanInput::Native { request: r4, .. } = f4.plan else {
            panic!("expected Native fetch plan");
        };
        assert!(r4.binpkg.getbinpkg && r4.binpkg.usepkg);

        assert_eq!(
            parse_line("-f --help").unwrap(),
            Command::Help(Some(HelpTopic::Fetch), ColorChoice::Auto)
        );
        // `-c` takes priority over `-f` / `--sync`, and `-j` value tails never trigger `-f`.
        assert!(matches!(
            parse_line("--config-root /tmp/-f -pv @world").unwrap(),
            Command::Weave(_)
        ));
        assert!(parse_line("weave -f @world").is_err());
        assert!(parse_line("resolve -f @world").is_err());
    }

    #[test]
    fn exclude_include_and_live_filter_flags_parse_across_solver_commands() {
        let Command::Resolve(r) = parse_tokens(&[
            "resolve",
            "--exclude",
            "dev-lang/rust sys-kernel/gentoo-sources",
            "--exclude=app-misc/foo",
            "--usepkg-exclude",
            "sys-apps/*",
            "--usepkg-include",
            "dev-libs/bar",
            "--getbinpkg-exclude",
            "net-misc/curl",
            "--getbinpkg-include",
            "dev-util/*",
            "--usepkg-exclude-live=y",
            "@world",
        ])
        .unwrap() else {
            panic!("expected Resolve");
        };
        assert_eq!(
            r.request.selection.exclude,
            ["dev-lang/rust", "sys-kernel/gentoo-sources", "app-misc/foo"]
        );
        assert_eq!(r.request.selection.usepkg_exclude, ["sys-apps/*"]);
        assert_eq!(r.request.selection.usepkg_include, ["dev-libs/bar"]);
        assert_eq!(r.request.selection.getbinpkg_exclude, ["net-misc/curl"]);
        assert_eq!(r.request.selection.getbinpkg_include, ["dev-util/*"]);
        assert_eq!(r.request.selection.usepkg_exclude_live, Some(true));
        assert!(r.explicit.usepkg_exclude_live);

        // Bare `--usepkg-exclude-live` defaults to `true`; `=n` sets `false`.
        let Command::Weave(w) = parse_line(
            "upgrade --exclude dev-lang/rust --usepkg-exclude-live --getbinpkg-exclude foo",
        )
        .unwrap() else {
            panic!("expected Weave");
        };
        assert_eq!(w.request.selection.exclude, ["dev-lang/rust"]);
        assert_eq!(w.request.selection.getbinpkg_exclude, ["foo"]);
        assert_eq!(w.request.selection.usepkg_exclude_live, Some(true));

        let Command::Weave(wn) = parse_line("weave --usepkg-exclude-live=n @world").unwrap() else {
            panic!("expected Weave");
        };
        assert_eq!(wn.request.selection.usepkg_exclude_live, Some(false));

        // `fetch` merges pre-emerge_args and post-emerge_args filters in order.
        let Command::Fetch(f) = parse_line(
            "fetch --exclude first/a --usepkg-exclude-live=n -uDN --exclude second/b --usepkg-include inc/c @world",
        )
        .unwrap() else {
            panic!("expected Fetch");
        };
        let PlanInput::Native {
            request: freq,
            explicit: fexp,
            ..
        } = f.plan
        else {
            panic!("expected Native fetch");
        };
        assert_eq!(freq.selection.exclude, ["first/a", "second/b"]);
        assert_eq!(freq.selection.usepkg_include, ["inc/c"]);
        assert_eq!(freq.selection.usepkg_exclude_live, Some(false));
        assert!(fexp.usepkg_exclude_live);

        // Non-empty atom validation and `--plan` conflict rejection.
        for (argv, needle) in [
            (
                vec!["resolve", "--exclude", "", "@world"],
                "non-empty package atom",
            ),
            (
                vec!["resolve", "--exclude", "   ", "@world"],
                "non-empty package atom",
            ),
            (
                vec!["weave", "--usepkg-exclude", "", "@world"],
                "non-empty package atom",
            ),
            (
                vec!["weave", "--usepkg-include", "", "@world"],
                "non-empty package atom",
            ),
            (
                vec!["fetch", "--getbinpkg-exclude", "", "@world"],
                "non-empty package atom",
            ),
            (
                vec!["fetch", "--getbinpkg-include", "", "@world"],
                "non-empty package atom",
            ),
            (
                vec!["resolve", "--usepkg-exclude-live=maybe", "@world"],
                "expected y or n",
            ),
            (
                vec!["fetch", "--exclude", "foo", "--plan", "x.json"],
                "cannot be combined",
            ),
        ] {
            let err = parse_tokens(&argv).unwrap_err();
            assert!(err.contains(needle), "{argv:?}: {err}");
        }
    }
}
