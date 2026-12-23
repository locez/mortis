//! Argument parsing (`lexopt`).

use std::ffi::OsString;
use std::path::PathBuf;

/// Where the fetch plan comes from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PlanInput {
    /// Probe Portage for these atoms / sets (e.g. `@world`).
    Probe(Vec<String>),
    /// Read a `FetchManifest` JSON file (`-` = stdin).
    File(PathBuf),
}

/// `mortis fetch` options.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FetchArgs {
    /// Alternate configuration root (`PORTAGE_CONFIGROOT`), default `/`.
    pub(crate) config_root: Option<PathBuf>,
    /// Plan input.
    pub(crate) plan: PlanInput,
    /// Emit the `FetchReport` as JSON on stdout.
    pub(crate) json: bool,
    /// Print the resolved `FetchManifest` and exit.
    pub(crate) emit_plan: bool,
    /// Plan only, no downloads.
    pub(crate) dry_run: bool,
    /// Concurrent downloads.
    pub(crate) jobs: usize,
}

/// Parsed command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Command {
    /// `mortis fetch ...`
    Fetch(FetchArgs),
}

/// Parses process arguments (without argv[0]).
pub(crate) fn parse(_args: impl IntoIterator<Item = OsString>) -> Result<Command, lexopt::Error> {
    todo!("cli: lexopt parser, --help/--version")
}
