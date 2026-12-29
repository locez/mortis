//! Upfront `pkg_pretend` batch execution for ebuilds declaring `"pretend"`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Instant;

use mortis_plan::ActionKind;
use mortis_solver::SolverData;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use super::state::{WaveState, emit, emit_item_finished};
use super::tasks::build_task_for;
use super::{Scheduler, TICK_INTERVAL, WaveServices};
use crate::plan_dag::CompiledWave;
use crate::seam::{ExecError, ExecEvent};

impl Scheduler {
    /// Returns `true` when the wave should abort immediately after `pkg_pretend`.
    pub(super) async fn run_pretend_batch(
        &self,
        wave: &CompiledWave,
        data: &SolverData,
        state: &mut WaveState,
        svc: &WaveServices<'_>,
    ) -> bool {
        let pretend_indices: Vec<usize> = wave
            .nodes
            .iter()
            .filter(|n| {
                n.action.kind == ActionKind::Ebuild
                    && n.action.defined_phases.iter().any(|p| p == "pretend")
            })
            .map(|n| n.index)
            .collect();
        if pretend_indices.is_empty() {
            return false;
        }

        let total = pretend_indices.len();
        let t0 = Instant::now();
        let ev_start = ExecEvent::PretendStarted { count: total };
        emit(svc.sink.as_deref(), &ev_start);
        let sem = Arc::new(Semaphore::new(self.options.jobs.max(1)));
        let mut set: JoinSet<(usize, Result<(), ExecError>, u64)> = JoinSet::new();
        let mut id_to_idx: BTreeMap<tokio::task::Id, usize> = BTreeMap::new();
        for idx in pretend_indices {
            if self.cancel.load(Ordering::Relaxed) {
                break;
            }
            let (sem, runner) = (Arc::clone(&sem), Arc::clone(&svc.runner));
            let task = build_task_for(&wave.nodes[idx], data, self.options.run_tests);
            let handle = set.spawn(async move {
                let _permit = sem.acquire_owned().await;
                let p0 = Instant::now();
                (
                    idx,
                    runner.pretend(&task).await,
                    p0.elapsed().as_millis() as u64,
                )
            });
            id_to_idx.insert(handle.id(), idx);
        }

        let mut done = 0usize;
        let mut any_failed = false;
        while !set.is_empty() {
            if self.cancel.load(Ordering::Relaxed) {
                set.abort_all();
                while set.join_next().await.is_some() {}
                break;
            }
            let joined = match tokio::time::timeout(TICK_INTERVAL, set.join_next()).await {
                Ok(Some(joined)) => joined,
                Ok(None) => break,
                Err(_) => continue,
            };
            let (idx, res, elapsed_ms) = match joined {
                Ok((idx, res, elapsed_ms)) => {
                    id_to_idx.retain(|_, &mut v| v != idx);
                    (idx, res, elapsed_ms)
                }
                Err(err) => {
                    any_failed = true;
                    let Some(idx) = id_to_idx.remove(&err.id()) else {
                        continue;
                    };
                    (
                        idx,
                        Err(ExecError::Aborted(format!(
                            "pkg_pretend task panicked: {err}"
                        ))),
                        0,
                    )
                }
            };
            done += 1;
            emit(
                svc.sink.as_deref(),
                &ExecEvent::PretendProgress {
                    done,
                    total,
                    cpv: &wave.nodes[idx].action.cpv,
                },
            );
            if let Err(err) = res {
                any_failed = true;
                let (log_path, msg) = match &err {
                    ExecError::Build(fail) => (fail.log_path.clone(), fail.message.clone()),
                    _ => (None, err.to_string()),
                };
                state.mark_failed(wave, idx, log_path, elapsed_ms, msg);
                if self.options.keep_going
                    && let Some(report) = state.reports[idx].as_ref()
                {
                    emit_item_finished(svc.sink.as_deref(), report);
                }
                let skip_sink = self
                    .options
                    .keep_going
                    .then_some(svc.sink.as_deref())
                    .flatten();
                state.cascade_skip_dependents(wave, idx, skip_sink);
            }
        }
        let ev_done = ExecEvent::PretendFinished {
            elapsed_ms: t0.elapsed().as_millis() as u64,
        };
        emit(svc.sink.as_deref(), &ev_done);

        if self.cancel.load(Ordering::Relaxed) {
            state.skip_remaining(wave, "aborted by signal");
            return true;
        }
        if any_failed && !self.options.keep_going {
            state.skip_remaining(wave, "aborted after pkg_pretend failure");
            return true;
        }
        false
    }
}
