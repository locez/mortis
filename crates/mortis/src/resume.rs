//! `mortis --resume [--skipfirst]` / `mortis weave --resume` /
//! `mortis upgrade --resume` resumable execution handler backed by
//! `mortis_exec::mtimedb`.
//!
//! Stage 2 stub; full resume engine lands in Stage 3 (`exec-resume`).

use mortis_solver::SolverConfig;

use crate::args::WeaveArgs;

/// Resumes the last interrupted weave/upgrade from `/var/cache/edb/mtimedb`.
pub(crate) fn run_resume_weave(args: WeaveArgs, cfg: SolverConfig) -> Result<u8, String> {
    let _ = (args, cfg);
    Err("mortis --resume is not yet implemented".into())
}
