//! `mortis use` command handler (Stage 3 stub).

use mortis_solver::SolverConfig;

use crate::args::UseArgs;

/// Runs `mortis use [OPTIONS] <flag>`.
pub(crate) fn run_use(args: UseArgs, cfg: SolverConfig) -> Result<u8, String> {
    let _ = (
        args.paths,
        args.flag,
        args.json,
        args.verbosity,
        args.color,
        args.explicit,
        cfg,
    );
    Err("mortis use is not yet implemented".to_owned())
}
