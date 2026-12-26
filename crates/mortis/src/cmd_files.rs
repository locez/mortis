//! `mortis files` and `mortis belongs` command handlers (Stage 3 stub).

use mortis_solver::SolverConfig;

use crate::args::{BelongsArgs, FilesArgs};

/// Runs `mortis files [OPTIONS] <pkg>`.
pub(crate) fn run_files(args: FilesArgs, cfg: SolverConfig) -> Result<u8, String> {
    let _ = (
        args.paths,
        args.target,
        args.json,
        args.verbosity,
        args.color,
        args.explicit,
        cfg,
    );
    Err("mortis files is not yet implemented".to_owned())
}

/// Runs `mortis belongs [OPTIONS] <path...>`.
pub(crate) fn run_belongs(args: BelongsArgs, cfg: SolverConfig) -> Result<u8, String> {
    let _ = (
        args.paths,
        args.queries,
        args.json,
        args.verbosity,
        args.color,
        args.explicit,
        cfg,
    );
    Err("mortis belongs is not yet implemented".to_owned())
}
