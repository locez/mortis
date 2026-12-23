//! Argument parsing (`lexopt`).
//!
//! `mortis fetch [OPTIONS] [--] <emerge-args...>`: mortis options come first;
//! the first token that is not a mortis option (or everything after `--`)
//! starts the emerge arguments, which are passed to Portage verbatim.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;

use lexopt::prelude::*;

/// Top-level usage text.
pub(crate) const USAGE: &str = "\
Usage: mortis fetch [OPTIONS] [--] <emerge-args...>
       mortis fetch [OPTIONS] --plan <file.json|->

Concurrently prefetch distfiles and remote binary packages so that a
following `emerge` finds everything downloaded and verified.

Options:
      --plan <FILE>         Consume a FetchManifest JSON file ('-' = stdin)
      --emit-plan           Print the FetchManifest and exit (no download)
      --dry-run             Report what would be fetched, download nothing
  -j, --jobs <N>            Concurrent downloads [default: 8]
      --per-host <M>        Concurrent downloads per host [default: 3]
      --distdir <DIR>       Override DISTDIR
      --pkgdir <DIR>        Override PKGDIR
      --config-root <DIR>   PORTAGE_CONFIGROOT for the Portage probe
      --json                Print the FetchReport as JSON
      --ndjson              Stream progress events and the report as NDJSON
  -h, --help                Print help
  -V, --version             Print version

Exit status: 0 ok, 1 error, 3 manual fetch required (RESTRICT=fetch),
4 verification failure.";

/// Where the fetch plan comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PlanInput {
    /// Probe Portage with these emerge arguments (e.g. `-uDN @world`).
    Probe(Vec<OsString>),
    /// Read a `FetchManifest` JSON file (`-` = stdin).
    File(PathBuf),
}

/// Machine/human output selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Output {
    /// Progress bars (TTY) or plain lines on stderr, summary at the end.
    Human,
    /// One `FetchReport` JSON document on stdout.
    Json,
    /// One JSON event per line on stdout, the report last.
    Ndjson,
}

/// `mortis fetch` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FetchArgs {
    /// Alternate configuration root (`PORTAGE_CONFIGROOT`).
    pub(crate) config_root: Option<PathBuf>,
    /// Plan input.
    pub(crate) plan: PlanInput,
    /// Output mode.
    pub(crate) output: Output,
    /// Print the resolved `FetchManifest` and exit.
    pub(crate) emit_plan: bool,
    /// Plan only, no downloads.
    pub(crate) dry_run: bool,
    /// Concurrent downloads.
    pub(crate) jobs: usize,
    /// Concurrent downloads per host.
    pub(crate) per_host: usize,
    /// `DISTDIR` override.
    pub(crate) distdir: Option<PathBuf>,
    /// `PKGDIR` override.
    pub(crate) pkgdir: Option<PathBuf>,
}

/// Parsed command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Command {
    /// `mortis fetch ...`
    Fetch(FetchArgs),
    /// `--help`
    Help,
    /// `--version`
    Version,
}

/// Long options owned by mortis (everything else goes to emerge).
const LONG_OPTIONS: &[&str] = &[
    "plan",
    "emit-plan",
    "dry-run",
    "jobs",
    "per-host",
    "distdir",
    "pkgdir",
    "config-root",
    "json",
    "ndjson",
    "help",
    "version",
];

/// True if `token` is a mortis option rather than the start of emerge args.
fn is_mortis_option(token: &OsStr) -> bool {
    let Some(token) = token.to_str() else {
        return false;
    };
    match token.strip_prefix("--") {
        Some(long) => LONG_OPTIONS.contains(&long.split_once('=').map_or(long, |(n, _)| n)),
        None => matches!(token, "-h" | "-V") || token.starts_with("-j"),
    }
}

fn count(parser: &mut lexopt::Parser, name: &str) -> Result<usize, lexopt::Error> {
    let n: usize = parser.value()?.parse()?;
    if n == 0 {
        return Err(format!("--{name} must be at least 1").into());
    }
    Ok(n)
}

/// Parses `mortis` arguments (without the binary name).
pub(crate) fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Command, lexopt::Error> {
    let mut parser = lexopt::Parser::from_args(args);
    match parser.next()? {
        Some(Short('h') | Long("help")) => return Ok(Command::Help),
        Some(Short('V') | Long("version")) => return Ok(Command::Version),
        Some(Value(cmd)) if cmd == "fetch" => {}
        Some(other) => return Err(other.unexpected()),
        None => return Err("missing command (try `mortis --help`)".into()),
    }

    let mut plan_file = None;
    let mut emerge_args = Vec::new();
    let mut output = Output::Human;
    let mut args = FetchArgs {
        config_root: None,
        plan: PlanInput::Probe(Vec::new()),
        output,
        emit_plan: false,
        dry_run: false,
        jobs: 8,
        per_host: 3,
        distdir: None,
        pkgdir: None,
    };
    loop {
        if let Some(mut raw) = parser.try_raw_args() {
            if raw.next_if(|t| t == "--").is_some() {
                emerge_args.extend(raw);
                break;
            }
            if raw.peek().is_some_and(|t| !is_mortis_option(t)) {
                emerge_args.extend(raw);
                break;
            }
        }
        let Some(arg) = parser.next()? else { break };
        match arg {
            Short('h') | Long("help") => return Ok(Command::Help),
            Short('V') | Long("version") => return Ok(Command::Version),
            Long("plan") => plan_file = Some(PathBuf::from(parser.value()?)),
            Long("emit-plan") => args.emit_plan = true,
            Long("dry-run") => args.dry_run = true,
            Short('j') | Long("jobs") => args.jobs = count(&mut parser, "jobs")?,
            Long("per-host") => args.per_host = count(&mut parser, "per-host")?,
            Long("distdir") => args.distdir = Some(parser.value()?.into()),
            Long("pkgdir") => args.pkgdir = Some(parser.value()?.into()),
            Long("config-root") => args.config_root = Some(parser.value()?.into()),
            Long(mode @ ("json" | "ndjson")) => {
                let wanted = if mode == "json" {
                    Output::Json
                } else {
                    Output::Ndjson
                };
                if output != Output::Human && output != wanted {
                    return Err("--json and --ndjson are mutually exclusive".into());
                }
                output = wanted;
            }
            _ => return Err(arg.unexpected()),
        }
    }
    args.output = output;
    args.plan = match (plan_file, emerge_args.is_empty()) {
        (Some(path), true) => PlanInput::File(path),
        (Some(_), false) => return Err("--plan cannot be combined with emerge arguments".into()),
        (None, false) => PlanInput::Probe(emerge_args),
        (None, true) => return Err("nothing to fetch: give emerge arguments or --plan".into()),
    };
    Ok(Command::Fetch(args))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fetch(line: &str) -> Result<FetchArgs, String> {
        match parse(line.split_whitespace().map(OsString::from)) {
            Ok(Command::Fetch(a)) => Ok(a),
            Ok(other) => Err(format!("{other:?}")),
            Err(e) => Err(e.to_string()),
        }
    }

    fn probe(args: &[&str]) -> PlanInput {
        PlanInput::Probe(args.iter().map(OsString::from).collect())
    }

    #[test]
    fn emerge_args_start_at_first_foreign_token() {
        let a = fetch("fetch --jobs 4 --per-host=2 -uDN @world --dry-run").unwrap();
        assert_eq!((a.jobs, a.per_host, a.dry_run), (4, 2, false));
        assert_eq!(a.plan, probe(&["-uDN", "@world", "--dry-run"]));
    }

    #[test]
    fn double_dash_passes_mortis_lookalikes_to_emerge() {
        let a = fetch("fetch --dry-run --json -- --jobs 2 app-misc/hello").unwrap();
        assert!(a.dry_run);
        assert_eq!(a.output, Output::Json);
        assert_eq!(a.plan, probe(&["--jobs", "2", "app-misc/hello"]));
    }

    #[test]
    fn plan_file_and_directory_overrides() {
        let a =
            fetch("fetch --plan - --distdir /tmp/d --pkgdir /tmp/p --config-root /cr -j8 --ndjson")
                .unwrap();
        assert_eq!(a.plan, PlanInput::File("-".into()));
        assert_eq!(a.distdir.as_deref(), Some("/tmp/d".as_ref()));
        assert_eq!(a.pkgdir.as_deref(), Some("/tmp/p".as_ref()));
        assert_eq!(a.config_root.as_deref(), Some("/cr".as_ref()));
        assert_eq!((a.jobs, a.output), (8, Output::Ndjson));
    }

    #[test]
    fn defaults() {
        let a = fetch("fetch @system").unwrap();
        assert_eq!((a.jobs, a.per_host, a.output), (8, 3, Output::Human));
        assert!(!a.emit_plan && !a.dry_run && a.distdir.is_none());
    }

    #[test]
    fn rejects_bad_combinations() {
        for (line, needle) in [
            ("fetch", "nothing to fetch"),
            ("fetch --plan x.json @world", "cannot be combined"),
            ("fetch --json --ndjson @world", "mutually exclusive"),
            ("fetch --jobs 0 @world", "at least 1"),
            ("fetch --jobs x @world", "invalid digit"),
            ("frobnicate", "frobnicate"),
            ("", "missing command"),
        ] {
            let err = fetch(line).unwrap_err();
            assert!(err.contains(needle), "{line:?}: {err}");
        }
    }

    #[test]
    fn help_and_version() {
        let parse_line = |l: &str| parse(l.split_whitespace().map(OsString::from)).unwrap();
        assert_eq!(parse_line("--help"), Command::Help);
        assert_eq!(parse_line("fetch -h"), Command::Help);
        assert_eq!(parse_line("-V"), Command::Version);
        // After emerge args begin, -h belongs to emerge.
        assert!(matches!(parse_line("fetch @world -h"), Command::Fetch(_)));
    }
}
