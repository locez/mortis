//! mortis-exec (L3): hybrid pipelined fetch, parallel `ebuild` build, and
//! serialized merge scheduler for `mortis weave` (Phase 3A).
//!
//! Owner: `exec` worker. Seams and `Scheduler` entry point are the handoff
//! contract; internal modules and bodies are implemented by `@exec`.

pub mod seam;

use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use mortis_kernel::Capabilities;
use mortis_plan::{ExecOptions, ExecReport, ResolvePlan};
use mortis_solver::SolverData;

pub use seam::{
    BinpkgMergeTask, BoxFuture, BuildEnv, BuildRunner, BuildTask, ExecError, ExecEvent,
    ExecEventSink, MergeOutcome, MergeProvider, MergedSummary, StagedBuild,
};

/// Pipelined DAG execution scheduler combining `mortis-fetch`, a
/// [`BuildRunner`], and a serialized [`MergeProvider`].
#[derive(Debug)]
pub struct Scheduler {
    options: ExecOptions,
    cancel: Arc<AtomicBool>,
}

impl Scheduler {
    /// Creates a scheduler with `options` and a cancellation flag (wired to
    /// `SIGINT`/`SIGTERM` by the CLI).
    pub fn new(options: ExecOptions, cancel: Arc<AtomicBool>) -> Self {
        Self { options, cancel }
    }

    /// Runs (or dry-run plans) `plan` using providers supplied via `caps`.
    pub async fn run(
        &self,
        _data: &SolverData,
        _plan: &ResolvePlan,
        _caps: &Capabilities,
    ) -> Result<ExecReport, ExecError> {
        let _ = (&self.options, &self.cancel);
        todo!("exec: pipelined fetch + 4-gate admission + parallel build + barrier merge")
    }
}
