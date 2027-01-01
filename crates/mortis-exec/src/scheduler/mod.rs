//! Pipelined DAG execution orchestrator:
//! - Upfront `pkg_pretend` batch ONLY for ebuilds declaring `"pretend"`.
//! - Priority-ordered per-package concurrent fetch overlapped with parallel
//!   source builds ([`BuildRunner`]) and strictly serialized merges
//!   ([`MergeProvider`] under a global merge mutex).
//! - Closed-loop OOM-proof [`crate::admission::AdmissionController`], asymmetric AIMD slot
//!   controller, and dynamic POSIX FIFO [`crate::jobserver::JobserverVault`]
//!   with event-driven `EPOLLIN` token reclamation.
//! - `merge-wait` drain barrier (`active_builds == 0`) for `in_system`, toolchains,
//!   and `!!` hard blockers (`Build(new) → Uninstall(old) → Merge(new)`).
//! - Graceful `SIGINT`/`SIGTERM` shutdown letting any in-flight merge finish
//!   atomically while sending parallel `SIGTERM` -> `SIGKILL` to active builds.
//! - `--keep-going` cascading skips strictly to transitive dependents.
//! - `--dry-run` sharing the exact same DAG/barrier planner (DRY).

mod control;
mod fetch_bridge;
mod pretend;
mod staging;
mod state;
mod tasks;

use std::collections::BTreeMap;
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::Poll;
use std::time::{Duration, Instant};

use mortis_fetch::EngineOptions;
use mortis_fetch::http::HttpTransport;
use mortis_kernel::{Capabilities, Journal};
use mortis_plan::{
    ActionKind, ExecItemOutcome, ExecOptions, ExecReport, ExecSummary, ResolvePlan, SCHEMA_VERSION,
};
use mortis_solver::SolverData;
use mortis_store::signature::SignatureVerifier;
use tokio::sync::{Mutex, Semaphore, mpsc};
use tokio::task::JoinHandle;

use crate::admission::{AdmissionConfig, BuildProfileStore, HostProbe, LinuxHostProbe};
use crate::build_elogs::merge_elogs;
use crate::emerge_log::{EmergeLog, format_wave_args};
use crate::jobserver::FifoJobserver;
use crate::plan_dag::{CompiledWave, compile_wave};
use crate::seam::{
    ActionFetcher, BuildProfileCache, BuildRunner, ExecError, ExecEvent, ExecEventSink,
    FinalizeOutcome, MergeProvider, MortisFetcher, WorldDeselect, WorldTargets,
};

use control::WaveControl;
use fetch_bridge::{resolve_fetch_manifest, spawn_fetch_unit};
use staging::{BinpkgStager, admit_staging_tasks, handle_staging_result, max_staging_concurrency};
use state::{
    ActionPhase, BarrierState, BuildTaskResult, CascadeAborts, LoopEvent, MergeTaskResult,
    WaveState, clear_done_barrier, emit, emit_item_finished, handle_build_result,
    handle_fetch_result, handle_merge_result, select_merge_candidate,
};
use tasks::{
    build_merged_summaries, build_task_for, default_admission_config, finish_dry_run,
    jobserver_capacity, panicked_merge_result, spawn_merge_or_unmerge,
};

const TICK_INTERVAL: Duration = Duration::from_millis(25);
const CONTROL_TICK_INTERVAL: Duration = Duration::from_millis(500);
const DEFERRED_POLL_INTERVAL: Duration = Duration::from_millis(200);
const IDLE_CANCEL_POLL: Duration = Duration::from_millis(100);

/// RAII panic guard ensuring a panicking build task ALWAYS delivers a failure
/// event to the scheduler loop instead of hanging the wave forever.
struct BuildPanicGuard {
    tx: Option<mpsc::UnboundedSender<LoopEvent>>,
    index: usize,
}

impl BuildPanicGuard {
    fn send_result(mut self, result: Result<crate::seam::StagedBuild, ExecError>, elapsed_ms: u64) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(LoopEvent::Build(BuildTaskResult {
                index: self.index,
                result,
                elapsed_ms,
            }));
        }
    }
}

impl Drop for BuildPanicGuard {
    fn drop(&mut self) {
        if std::thread::panicking()
            && let Some(tx) = self.tx.take()
        {
            let _ = tx.send(LoopEvent::Build(BuildTaskResult {
                index: self.index,
                result: Err(ExecError::Aborted("build task panicked".to_owned())),
                elapsed_ms: 0,
            }));
        }
    }
}

/// Pipelined DAG execution scheduler combining `mortis-fetch`, a
/// [`BuildRunner`], and a serialized [`MergeProvider`].
#[derive(Debug)]
pub struct Scheduler {
    options: ExecOptions,
    cancel: Arc<AtomicBool>,
}

struct WaveServices<'a> {
    runner: Arc<dyn BuildRunner>,
    merger: Arc<dyn MergeProvider>,
    fetcher: Arc<dyn ActionFetcher>,
    verifier: Option<Arc<dyn SignatureVerifier>>,
    sink: Option<Arc<dyn ExecEventSink>>,
    host_probe: Arc<dyn HostProbe>,
    control: WaveControl,
    emerge_log: Option<Arc<EmergeLog>>,
    world_targets: &'a [String],
    world_deselect: &'a [String],
}

impl Scheduler {
    /// Creates a scheduler with `options` and a cancellation flag (wired to
    /// `SIGINT`/`SIGTERM` by the CLI).
    pub fn new(options: ExecOptions, cancel: Arc<AtomicBool>) -> Self {
        Self { options, cancel }
    }

    /// Runs (or `--dry-run` plans) `plan` using providers supplied via `caps`.
    ///
    /// Capabilities consumed from `caps`:
    /// - Required on live runs (optional on `--dry-run`): `Arc<dyn BuildRunner>`,
    ///   `Arc<dyn MergeProvider>`.
    /// - Optional: `Arc<dyn ExecEventSink>`, `Arc<dyn ActionFetcher>` (defaults
    ///   to `MortisFetcher<HttpTransport>`), `Arc<dyn SignatureVerifier>`,
    ///   `Arc<dyn HostProbe>` (defaults to `LinuxHostProbe`), `AdmissionConfig`,
    ///   `BuildProfileCache`, `FetchManifest`, `WorldTargets`, `WorldDeselect`.
    pub async fn run(
        &self,
        data: &SolverData,
        plan: &ResolvePlan,
        caps: &Capabilities,
    ) -> Result<ExecReport, ExecError> {
        let wave_start = Instant::now();
        self.options
            .validate()
            .map_err(|e| ExecError::Aborted(e.to_string()))?;
        if !plan.is_resolved() {
            return Err(ExecError::Aborted(
                "cannot execute an unresolved dependency plan".to_owned(),
            ));
        }

        let sink = caps.optional::<Arc<dyn ExecEventSink>>().cloned();
        let profile_path = (!self.options.dry_run)
            .then(|| caps.optional::<BuildProfileCache>().map(|c| c.0.clone()))
            .flatten();
        let profiles = BuildProfileStore::load(profile_path);
        let manifest = if self.options.dry_run {
            None
        } else {
            resolve_fetch_manifest(data, plan, caps)?
        };
        let wave = compile_wave(data, plan, manifest.as_ref(), Some(&profiles))?;

        if self.options.dry_run {
            return Ok(finish_dry_run(&wave, sink.as_deref(), wave_start));
        }

        if wave.nodes.is_empty() {
            let elapsed_ms = wave_start.elapsed().as_millis() as u64;
            emit(
                sink.as_deref(),
                &ExecEvent::WaveSummary {
                    merged: 0,
                    unmerged: 0,
                    skipped: 0,
                    failed: 0,
                    elapsed_ms,
                },
            );
            return Ok(ExecReport {
                schema_version: SCHEMA_VERSION,
                dry_run: false,
                items: Vec::new(),
                summary: ExecSummary {
                    elapsed_ms,
                    ..ExecSummary::default()
                },
                aborted: false,
                elogs: Vec::new(),
                protected_files: Vec::new(),
                preserved_libs: Vec::new(),
                world_notices: Vec::new(),
                recorded_world: Vec::new(),
                deselected_world: Vec::new(),
            });
        }

        let runner = caps
            .inject::<Arc<dyn BuildRunner>>("mortis-exec::Scheduler")
            .map_err(|e| ExecError::Aborted(e.to_string()))?
            .clone();
        let merger = caps
            .inject::<Arc<dyn MergeProvider>>("mortis-exec::Scheduler")
            .map_err(|e| ExecError::Aborted(e.to_string()))?
            .clone();
        merger.configure_wave_plan(plan);
        let fetcher: Arc<dyn ActionFetcher> = caps
            .optional::<Arc<dyn ActionFetcher>>()
            .cloned()
            .unwrap_or_else(|| {
                let allowed_pkgdirs = data
                    .config
                    .binrepos
                    .iter()
                    .filter_map(|b| b.location.clone())
                    .collect();
                let engine = mortis_fetch::Engine::new(
                    HttpTransport::from_make_conf(&data.config.make_conf),
                    EngineOptions {
                        jobs: self.options.fetch_jobs.max(1),
                        per_host: self.options.per_host.max(1),
                        retries: 2,
                        dry_run: false,
                        allowed_pkgdirs,
                    },
                )
                .with_resume_min_size(data.config.fetch_resume_min_size())
                .with_checksum_filter(data.config.checksum_filter());
                Arc::new(MortisFetcher::from_engine(engine))
            });
        let verifier = caps.optional::<Arc<dyn SignatureVerifier>>().cloned();
        let host_probe: Arc<dyn HostProbe> = caps
            .optional::<Arc<dyn HostProbe>>()
            .cloned()
            .unwrap_or_else(|| Arc::new(LinuxHostProbe));
        let world_targets = caps
            .optional::<WorldTargets>()
            .map(|w| w.0.as_slice())
            .unwrap_or(&[]);
        let world_deselect = caps
            .optional::<WorldDeselect>()
            .map(|w| w.0.as_slice())
            .unwrap_or(&[]);
        let emerge_log = caps.optional::<Arc<EmergeLog>>().cloned();

        let admission_cfg = caps
            .optional::<AdmissionConfig>()
            .cloned()
            .unwrap_or_else(|| default_admission_config(&self.options, data));

        // One-time BROOT Ninja FIFO capability probe & cgroup-aware FIFO pool sizing.
        let ninja_supports_fifo = match crate::admission::profile::probe_broot_ninja_in_memory(data)
        {
            Some(ok) => ok,
            None => tokio::task::spawn_blocking(
                crate::admission::profile::probe_host_ninja_version_supports_fifo,
            )
            .await
            .unwrap_or(false),
        };
        let mut journal = Journal::default();
        let probe_cap = Arc::clone(&host_probe);
        let tmp_cap = admission_cfg.portage_tmpdir.clone();
        let eff_cores = tokio::task::spawn_blocking(move || probe_cap.probe(&tmp_cap).total_cores)
            .await
            .unwrap_or(1);
        let pool_cap = jobserver_capacity(data, eff_cores);
        let jobserver = (pool_cap > 1)
            .then(|| FifoJobserver::new(pool_cap).ok().map(Arc::new))
            .flatten();
        if let Some(js) = &jobserver {
            js.register_in_journal(&mut journal);
        }
        let control = WaveControl::new(
            admission_cfg,
            jobserver.clone(),
            pool_cap,
            ninja_supports_fifo,
            profiles,
            data,
        );

        let run_result = self
            .execute_wave(
                data,
                &wave,
                WaveServices {
                    runner,
                    merger,
                    fetcher,
                    verifier,
                    sink: sink.clone(),
                    host_probe,
                    control,
                    emerge_log,
                    world_targets,
                    world_deselect,
                },
                wave_start,
            )
            .await;

        match &run_result {
            Ok(report) if !report.aborted => {
                let _ = journal.commit();
            }
            _ => {
                let _ = journal.rollback();
            }
        }
        drop(jobserver);

        run_result
    }

    async fn execute_wave(
        &self,
        data: &SolverData,
        wave: &CompiledWave,
        mut svc: WaveServices<'_>,
        wave_start: Instant,
    ) -> Result<ExecReport, ExecError> {
        let n = wave.nodes.len();
        let mut state = WaveState::new(wave);
        let root = &data.config.root;
        if let Some(log) = &svc.emerge_log {
            log.log_wave_start_async(format_wave_args(&self.options, svc.world_targets))
                .await;
        }

        // Phase 1: Batch upfront pkg_pretend ONLY for ebuilds declaring "pretend".
        if self.run_pretend_batch(wave, data, &mut state, &svc).await {
            if let Some(log) = &svc.emerge_log {
                log.log_wave_end_async(false).await;
            }
            let elogs = merge_elogs(
                svc.runner
                    .drain_elogs()
                    .into_iter()
                    .chain(svc.merger.drain_elogs()),
            );
            return Ok(state.into_report(
                wave,
                true,
                wave_start,
                svc.sink.as_deref(),
                FinalizeOutcome {
                    elogs,
                    ..FinalizeOutcome::default()
                },
            ));
        }

        // Phase 2: Spawn priority-ordered per-item fetch tasks immediately.
        let (tx, mut rx) = mpsc::unbounded_channel::<LoopEvent>();
        let fetch_sem = Arc::new(Semaphore::new(self.options.fetch_jobs.max(1)));
        let mut fetch_handles: BTreeMap<usize, JoinHandle<()>> = BTreeMap::new();
        let mut fetch_started = vec![false; n];
        for (unit_idx, unit) in wave.fetch_units.iter().enumerate() {
            let live_owners: Vec<usize> = unit
                .owners
                .iter()
                .copied()
                .filter(|&idx| state.phase[idx] == ActionPhase::PendingFetch)
                .collect();
            if live_owners.is_empty() {
                continue;
            }
            for &idx in &live_owners {
                if !fetch_started[idx] {
                    fetch_started[idx] = true;
                    emit(
                        svc.sink.as_deref(),
                        &ExecEvent::FetchStarted {
                            cpv: &wave.nodes[idx].action.cpv,
                        },
                    );
                }
            }
            let handle = spawn_fetch_unit(
                unit_idx,
                tx.clone(),
                Arc::clone(&fetch_sem),
                Arc::clone(&svc.fetcher),
                svc.verifier.clone(),
                svc.sink.clone(),
                wave,
                unit.clone(),
                live_owners,
            );
            fetch_handles.insert(unit_idx, handle);
        }

        for node in &wave.nodes {
            if node.action.kind == ActionKind::Ebuild
                && state.phase[node.index] == ActionPhase::Fetched
            {
                emit(
                    svc.sink.as_deref(),
                    &ExecEvent::BuildQueued {
                        cpv: &node.action.cpv,
                    },
                );
            }
        }

        let merge_mutex = Arc::new(Mutex::new(()));
        let parallel_binpkg_staging = svc.merger.supports_parallel_binpkg_staging();
        let max_staging_conc = max_staging_concurrency(self.options.jobs);
        let mut stager = BinpkgStager::default();
        let mut build_handles: BTreeMap<usize, JoinHandle<()>> = BTreeMap::new();
        let mut merge_handle: Option<(usize, JoinHandle<MergeTaskResult>)> = None;
        let mut barrier_waiting: Option<BarrierState> = None;
        let mut fatal_stop = false;
        let mut aborted = false;

        loop {
            let cancelled = self.cancel.load(Ordering::Relaxed);
            if cancelled || fatal_stop {
                aborted = true;
                for h in fetch_handles.values() {
                    h.abort();
                }
                // Parallel graceful SIGTERM -> 250ms grace -> SIGKILL for active builds.
                svc.control.cancel_all();
                let handles_to_join = std::mem::take(&mut build_handles);
                stager.abort_all().await;
                while rx.try_recv().is_ok() {}
                state.drop_all_prepared_binpkgs();
                // NEVER abort an in-flight merge! Let it finish atomically.
                if let Some((idx, handle)) = merge_handle.take() {
                    let res = match handle.await {
                        Ok(res) => res,
                        Err(err) => panicked_merge_result(wave, idx, err),
                    };
                    handle_merge_result(
                        wave,
                        &mut state,
                        &mut barrier_waiting,
                        res,
                        svc.sink.as_deref(),
                        svc.emerge_log.as_ref(),
                        root,
                        self.options.keep_going,
                        &mut fatal_stop,
                    )
                    .await;
                }
                for (_, h) in std::mem::take(&mut fetch_handles) {
                    let _ = h.await;
                }
                let deadline = tokio::time::Instant::now() + Duration::from_millis(350);
                for (_, mut h) in handles_to_join {
                    if tokio::time::timeout_at(deadline, &mut h).await.is_err() {
                        h.abort();
                        let _ = h.await;
                    }
                }
                let reason = if cancelled {
                    "aborted by signal"
                } else {
                    "aborted after failure"
                };
                state.skip_remaining(wave, reason);
                break;
            }

            // 1. Check merge/unmerge queue (strictly serialized: at most 1 at a time).
            if merge_handle.is_none()
                && let Some(u) = select_merge_candidate(
                    wave,
                    &state,
                    barrier_waiting,
                    build_handles.len(),
                    parallel_binpkg_staging,
                )
            {
                let node = &wave.nodes[u];
                if node.barrier {
                    if barrier_waiting.map(|b| b.target) != Some(u) {
                        let waited = !build_handles.is_empty();
                        barrier_waiting = Some(BarrierState { target: u, waited });
                        if waited {
                            emit(
                                svc.sink.as_deref(),
                                &ExecEvent::BarrierWaiting {
                                    cpv: &node.action.cpv,
                                    active_builds: build_handles.len(),
                                },
                            );
                        }
                    }
                    if build_handles.is_empty() {
                        merge_handle = Some(spawn_merge_or_unmerge(
                            wave,
                            &mut state,
                            u,
                            Arc::clone(&svc.merger),
                            Arc::clone(&merge_mutex),
                            tx.clone(),
                            svc.sink.as_deref(),
                            svc.emerge_log.clone(),
                            root,
                        ));
                    }
                } else {
                    merge_handle = Some(spawn_merge_or_unmerge(
                        wave,
                        &mut state,
                        u,
                        Arc::clone(&svc.merger),
                        Arc::clone(&merge_mutex),
                        tx.clone(),
                        svc.sink.as_deref(),
                        svc.emerge_log.clone(),
                        root,
                    ));
                }
            }

            // 1b. Bounded lock-free parallel binpkg staging.
            if parallel_binpkg_staging {
                admit_staging_tasks(
                    wave,
                    &mut state,
                    &mut stager,
                    max_staging_conc,
                    &svc.control.admission_config().portage_tmpdir,
                    svc.host_probe.as_ref(),
                    &svc.merger,
                    &tx,
                );
            }

            // 2. Admit parallel source builds (paused whenever a merge-wait barrier is active).
            let mut deferred_by_gate = false;
            if barrier_waiting.is_none() {
                let (admitted, deferred) = svc
                    .control
                    .admit_ready(data, wave, &state, &svc.host_probe, svc.sink.as_deref())
                    .await;
                deferred_by_gate = deferred;
                for item in admitted {
                    let idx = item.index;
                    let node = &wave.nodes[idx];
                    state.phase[idx] = ActionPhase::Building;
                    let ord = state.assign_emerge_ordinal(idx);
                    if let Some(log) = &svc.emerge_log {
                        log.log_pkg_start_async(
                            ord,
                            state.total_merges,
                            node.action.cpv.clone(),
                            root.to_path_buf(),
                        )
                        .await;
                    }
                    emit(
                        svc.sink.as_deref(),
                        &ExecEvent::BuildStarted {
                            cpv: &node.action.cpv,
                            parallel_jobs: item.build_env.parallel_jobs,
                            using_jobserver: item.build_env.jobserver_fifo.is_some(),
                        },
                    );
                    let task = build_task_for(node, data, self.options.run_tests);
                    let runner = Arc::clone(&svc.runner);
                    let build_sink = svc.sink.clone();
                    let btx = tx.clone();
                    let build_env = item.build_env;
                    let runtime = item.runtime;
                    let cancel_rx = item.cancel_rx;
                    let handle = tokio::spawn(async move {
                        let guard = BuildPanicGuard {
                            tx: Some(btx),
                            index: idx,
                        };
                        let t0 = Instant::now();
                        let result = runner
                            .build(&task, &build_env, build_sink, runtime, cancel_rx)
                            .await;
                        guard.send_result(result, t0.elapsed().as_millis() as u64);
                    });
                    build_handles.insert(idx, handle);
                }
            } else {
                svc.control.clear_admission_status(svc.sink.as_deref());
            }

            // 3. Check termination / deadlock guard.
            if state.all_done()
                && merge_handle.is_none()
                && build_handles.is_empty()
                && fetch_handles.is_empty()
                && stager.in_flight() == 0
            {
                break;
            }
            if merge_handle.is_none()
                && build_handles.is_empty()
                && fetch_handles.is_empty()
                && stager.in_flight() == 0
                && !deferred_by_gate
            {
                state.fail_stuck(wave, "unschedulable dependency cycle in execution DAG");
                aborted = true;
                break;
            }

            // 4. Event-driven wait: completion events, AsyncFd EPOLLIN token reclaim,
            //    or bounded control/cancel tick (eliminates busy-spinning).
            let wait_dur = if svc.control.active_count() > 0 {
                let next_tick = CONTROL_TICK_INTERVAL
                    .saturating_sub(svc.control.last_tick_elapsed(Instant::now()));
                if deferred_by_gate {
                    next_tick.min(DEFERRED_POLL_INTERVAL)
                } else {
                    next_tick
                }
            } else {
                IDLE_CANCEL_POLL
            };
            let mut batch = Vec::new();
            let needs_reclaim = svc.control.needs_reclaim();
            let first_ev = {
                let mut sleep_fut = pin!(tokio::time::sleep(wait_dur));
                let mut reclaim_fut = pin!(svc.control.wait_and_reclaim());
                poll_fn(|cx| {
                    if let Poll::Ready(ev) = rx.poll_recv(cx) {
                        return Poll::Ready(ev);
                    }
                    if needs_reclaim && reclaim_fut.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(None);
                    }
                    if sleep_fut.as_mut().poll(cx).is_ready() {
                        return Poll::Ready(None);
                    }
                    Poll::Pending
                })
                .await
            };
            if let Some(ev) = first_ev {
                batch.push(ev);
                while let Ok(next_ev) = rx.try_recv() {
                    batch.push(next_ev);
                }
            }
            for panic_res in stager.reap_completed() {
                batch.push(LoopEvent::Staging(Box::new(panic_res)));
            }
            if merge_handle.as_ref().is_some_and(|(_, h)| h.is_finished())
                && !batch.iter().any(|e| matches!(e, LoopEvent::MergeReady))
            {
                batch.push(LoopEvent::MergeReady);
            }
            for ev in batch {
                let aborts = match ev {
                    LoopEvent::Fetch(res) => {
                        fetch_handles.remove(&res.unit_idx);
                        handle_fetch_result(
                            wave,
                            &mut state,
                            res,
                            svc.sink.as_deref(),
                            self.options.keep_going,
                            &mut fatal_stop,
                        )
                    }
                    LoopEvent::Staging(res) => {
                        stager.mark_finished(res.index);
                        handle_staging_result(
                            wave,
                            &mut state,
                            *res,
                            svc.sink.as_deref(),
                            self.options.keep_going,
                            &mut fatal_stop,
                        )
                    }
                    LoopEvent::Build(res) => {
                        build_handles.remove(&res.index);
                        let ok = res.result.is_ok();
                        let signal_exit = matches!(
                            &res.result,
                            Err(ExecError::Build(fail)) if fail.exit_code.is_none()
                        );
                        svc.control.release_build(
                            res.index,
                            &wave.nodes[res.index].action.cpv,
                            ok,
                            signal_exit,
                            res.elapsed_ms,
                            svc.sink.as_deref(),
                        );
                        handle_build_result(
                            wave,
                            &mut state,
                            res,
                            svc.sink.as_deref(),
                            self.options.keep_going,
                            &mut fatal_stop,
                        )
                    }
                    LoopEvent::MergeReady => {
                        if let Some((idx, handle)) = merge_handle.take() {
                            let merge_res = match handle.await {
                                Ok(res) => res,
                                Err(err) => panicked_merge_result(wave, idx, err),
                            };
                            handle_merge_result(
                                wave,
                                &mut state,
                                &mut barrier_waiting,
                                merge_res,
                                svc.sink.as_deref(),
                                svc.emerge_log.as_ref(),
                                root,
                                self.options.keep_going,
                                &mut fatal_stop,
                            )
                            .await
                        } else {
                            CascadeAborts::default()
                        }
                    }
                };
                clear_done_barrier(&mut barrier_waiting, wave, &state, svc.sink.as_deref());
                for &idx in &aborts.builds {
                    svc.control.cancel_build(idx);
                }
                let deadline = tokio::time::Instant::now() + Duration::from_millis(350);
                for idx in aborts.builds {
                    let timed_out = if let Some(mut h) = build_handles.remove(&idx) {
                        if tokio::time::timeout_at(deadline, &mut h).await.is_err() {
                            h.abort();
                            let _ = h.await;
                            true
                        } else {
                            false
                        }
                    } else {
                        false
                    };
                    svc.control.release_build(
                        idx,
                        &wave.nodes[idx].action.cpv,
                        false,
                        timed_out,
                        0,
                        svc.sink.as_deref(),
                    );
                    if let Some(report) = state.reports[idx].as_ref() {
                        emit_item_finished(svc.sink.as_deref(), report);
                    }
                }
                for idx in aborts.stagings {
                    stager.abort_node(idx);
                }
                let stale_fetches: Vec<usize> = fetch_handles
                    .keys()
                    .copied()
                    .filter(|&unit_idx| {
                        wave.fetch_units[unit_idx]
                            .owners
                            .iter()
                            .all(|&owner| state.phase[owner] == ActionPhase::Done)
                    })
                    .collect();
                for unit_idx in stale_fetches {
                    if let Some(h) = fetch_handles.remove(&unit_idx) {
                        h.abort();
                        let _ = h.await;
                    }
                }
            }

            // 5. Run closed-loop AIMD + ProcessTreeSampler tick ONLY while active > 0.
            let now = Instant::now();
            if svc.control.active_count() > 0
                && svc.control.last_tick_elapsed(now) >= CONTROL_TICK_INTERVAL
            {
                svc.control
                    .sample_and_tick(&svc.host_probe, svc.sink.as_deref())
                    .await;
            }
        }
        stager.abort_all().await;
        state.drop_all_prepared_binpkgs();
        svc.control.finish_wave(svc.sink.as_deref());

        // Phase 3: Coalesced post-wave finalization (env-update, ldconfig, @world, elog).
        let merged_summaries =
            build_merged_summaries(wave, &state, self.options.oneshot, svc.world_targets);
        let any_unmerged = state
            .reports
            .iter()
            .any(|r| matches!(r, Some(rep) if rep.outcome == ExecItemOutcome::Unmerged));
        let all_uninstalls_ok = !aborted
            && any_unmerged
            && wave.nodes.iter().enumerate().all(|(i, n)| {
                n.action.kind != ActionKind::Uninstall
                    || state.reports[i]
                        .as_ref()
                        .is_some_and(|r| r.outcome == ExecItemOutcome::Unmerged)
            });
        let deselect = if all_uninstalls_ok {
            svc.world_deselect
        } else {
            &[]
        };
        let finalize_res = if !merged_summaries.is_empty() || any_unmerged {
            emit(svc.sink.as_deref(), &ExecEvent::FinalizeStarted);
            let _guard = merge_mutex.lock().await;
            svc.merger.finalize_wave(&merged_summaries, deselect).await
        } else {
            Ok(FinalizeOutcome {
                elogs: svc.merger.drain_elogs(),
                ..FinalizeOutcome::default()
            })
        };
        match finalize_res {
            Ok(mut finalize) => {
                let runner_elogs = svc.runner.drain_elogs();
                if !runner_elogs.is_empty() {
                    finalize.elogs = merge_elogs(runner_elogs.into_iter().chain(finalize.elogs));
                }
                if deselect.is_empty() {
                    finalize.deselected_world.clear();
                }
                if self.options.oneshot || merged_summaries.iter().all(|m| !m.record_world) {
                    finalize.recorded_world.clear();
                }
                for message in &finalize.notices {
                    emit(svc.sink.as_deref(), &ExecEvent::Notice { message });
                }
                let report =
                    state.into_report(wave, aborted, wave_start, svc.sink.as_deref(), finalize);
                if let Some(log) = &svc.emerge_log {
                    log.log_wave_end_async(report.is_success()).await;
                }
                Ok(report)
            }
            Err(err) => {
                if let Some(log) = &svc.emerge_log {
                    log.log_wave_end_async(false).await;
                }
                Err(err)
            }
        }
    }
}
