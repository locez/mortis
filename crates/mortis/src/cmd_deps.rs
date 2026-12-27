//! `mortis deps [OPTIONS] <pkg>` forward dependency tree command handler.
//!
//! Stage 2 stub; full rendering implementation lands in Stage 3 (`ui-why-deps`).

use mortis_solver::SolverConfig;

use crate::args::DepsArgs;

/// Runs `mortis deps [OPTIONS] <pkg>` to display the forward dependency tree.
pub(crate) fn run_deps(args: DepsArgs, cfg: SolverConfig) -> Result<u8, String> {
    let _ = (args, cfg);
    Err("mortis deps is not yet implemented".into())
}
