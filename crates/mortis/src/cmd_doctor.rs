//! `mortis doctor` command handler (Stage 3 stub).

use mortis_solver::SolverConfig;

use crate::args::DoctorArgs;

/// Runs `mortis doctor [OPTIONS]`.
pub(crate) fn run_doctor(args: DoctorArgs, cfg: SolverConfig) -> Result<u8, String> {
    let _ = (
        args.paths,
        args.json,
        args.verbosity,
        args.color,
        args.explicit,
        cfg,
    );
    Err("mortis doctor is not yet implemented".to_owned())
}
