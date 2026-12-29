//! Pipelined DAG execution orchestrator:
//! - Upfront `pkg_pretend` batch ONLY for ebuilds declaring `"pretend"`.
//! - Per-package concurrent fetch (`mortis-fetch` via [`ActionFetcher`]) overlapped
//!   with parallel source builds ([`BuildRunner`]) and strictly serialized merges
//!   ([`MergeProvider`] under a global merge mutex).
//! - 4-Gate OOM-Proof [`AdmissionController`] + pure-Rust Linux [`FifoJobserver`].
//! - `merge-wait` drain barrier (`active_builds == 0`) for `in_system`, toolchains,
//!   and `!!` hard blockers (`Build(new) → Uninstall(old) → Merge(new)`).
//! - Graceful `SIGINT`/`SIGTERM` shutdown letting any in-flight merge finish
//!   atomically while terminating active builds and cleaning up temp FIFO state.
//! - `--keep-going` cascading skips strictly to transitive dependents.
//! - `--dry-run` sharing the exact same DAG/barrier planner (DRY).

mod fetch_bridge;
mod staging;
mod state;
mod tasks;

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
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
use tokio::task::{JoinHandle, JoinSet};

use crate::admission::{
    ActiveBuilds, AdmissionConfig, AdmissionController, AdmissionDecision, AdmissionReason,
    HostMetrics, HostProbe, LinuxHostProbe, PackageHint, existing_caps_for_pkg,
    portage_tmpdir_override, sandbox_write_for_pkg_os, scan_ebuild_checkreqs_memory,
};
use crate::emerge_log::{EmergeLog, format_wave_args};
use crate::jobserver::FifoJobserver;
use crate::plan_dag::{CompiledWave, compile_wave};
use crate::seam::{
    ActionFetcher, BuildRunner, ExecError, ExecEvent, ExecEventSink, FinalizeOutcome,
    MergeProvider, MortisFetcher, WorldDeselect, WorldTargets,
};

use fetch_bridge::{resolve_fetch_manifest, spawn_fetch_unit};
use staging::{BinpkgStager, admit_staging_tasks, handle_staging_result, max_staging_concurrency};
use state::{
    ActionPhase, ActiveBuildMeta, BarrierState, BuildTaskResult, CascadeAborts, LoopEvent,
    MergeTaskResult, WaveState, clear_done_barrier, collect_build_candidates, emit,
    emit_item_finished, handle_build_result, handle_fetch_result, handle_merge_result,
    release_active_build, select_merge_candidate,
};
use tasks::{
    build_merged_summaries, build_task_for, default_admission_config, finish_dry_run,
    jobserver_capacity, panicked_merge_result, spawn_merge_or_unmerge,
};

const TICK_INTERVAL: Duration = Duration::from_millis(25);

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
    admission: AdmissionController,
    jobserver: Option<&'a FifoJobserver>,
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
    ///   `FetchManifest`, `WorldTargets`, `WorldDeselect`.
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
        let manifest = if self.options.dry_run {
            None
        } else {
            resolve_fetch_manifest(data, plan, caps)?
        };
        let wave = compile_wave(data, plan, manifest.as_ref())?;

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
        let admission = AdmissionController::new(admission_cfg);

        // Create pure-Rust Linux FIFO jobserver + register cleanup in Cordis Journal.
        let mut journal = Journal::default();
        let js_capacity = jobserver_capacity(&self.options, data);
        let jobserver = FifoJobserver::new(js_capacity).ok();
        if let Some(js) = &jobserver {
            js.register_in_journal(&mut journal);
        }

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
                    admission,
                    jobserver: jobserver.as_ref(),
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
        svc: WaveServices<'_>,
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
            return Ok(state.into_report(
                wave,
                true,
                wave_start,
                svc.sink.as_deref(),
                FinalizeOutcome::default(),
            ));
        }

        // Phase 2: Spawn concurrent per-item fetch tasks immediately for all
        // active actions so each package starts building the instant its own
        // distfiles/binpkg land and its BDEPEND/DEPEND are merged.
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
        let mut active_builds = ActiveBuilds::default();
        let mut active_meta: BTreeMap<usize, ActiveBuildMeta> = BTreeMap::new();
        let mut barrier_waiting: Option<BarrierState> = None;
        let mut last_admission: Option<(AdmissionReason, usize)> = None;
        let mut fatal_stop = false;
        let mut aborted = false;

        loop {
            let cancelled = self.cancel.load(Ordering::Relaxed);
            if cancelled || fatal_stop {
                aborted = true;
                for h in fetch_handles.values() {
                    h.abort();
                }
                for h in build_handles.values() {
                    h.abort();
                }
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
                for (_, h) in std::mem::take(&mut build_handles) {
                    let _ = h.await;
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

            // 1b. Bounded lock-free parallel binpkg staging (isolated temp dirs
            // only; overlaps safely with live merges, unmerges, and barriers).
            if parallel_binpkg_staging {
                admit_staging_tasks(
                    wave,
                    &mut state,
                    &mut stager,
                    max_staging_conc,
                    &svc.admission.config().portage_tmpdir,
                    svc.host_probe.as_ref(),
                    &svc.merger,
                    &tx,
                );
            }

            // 2. Admit parallel source builds (paused whenever a merge-wait barrier is active).
            let mut deferred_by_gate = false;
            let mut cur_throttle: Option<(AdmissionReason, String, usize)> = None;
            if barrier_waiting.is_none() {
                let candidates = collect_build_candidates(wave, &state);
                if !candidates.is_empty() {
                    let mut metrics_cache: BTreeMap<PathBuf, HostMetrics> = BTreeMap::new();
                    let existing_sandbox = std::env::var_os("SANDBOX_WRITE");
                    let mut waiting_count = candidates.len();

                    for idx in candidates {
                        let node = &wave.nodes[idx];
                        let pkg_tmpdir = portage_tmpdir_override(
                            &data.config,
                            &node.action.cpv,
                            &node.action.slot,
                            node.action.repo.as_deref(),
                        )
                        .unwrap_or_else(|| svc.admission.config().portage_tmpdir.clone());
                        let metrics = metrics_cache
                            .entry(pkg_tmpdir)
                            .or_insert_with_key(|dir| svc.host_probe.probe(dir));
                        let checkreqs = node
                            .action
                            .ebuild_path
                            .as_deref()
                            .and_then(scan_ebuild_checkreqs_memory);
                        let hint = PackageHint {
                            cpv: node.action.cpv.clone(),
                            slot: node.action.slot.clone(),
                            repo: node.action.repo.clone(),
                            checkreqs_memory_bytes: checkreqs,
                        };
                        match svc.admission.evaluate(&hint, &active_builds, metrics) {
                            AdmissionDecision::Admit {
                                parallel_jobs,
                                ram_reservation_bytes,
                                tmpfs_reservation_bytes,
                                tmpdir_reservation_bytes,
                                is_mega,
                            } => {
                                waiting_count = waiting_count.saturating_sub(1);
                                let caps_pkg = existing_caps_for_pkg(
                                    &data.config,
                                    &node.action.cpv,
                                    &node.action.slot,
                                    node.action.repo.as_deref(),
                                );
                                let merged_sandbox = sandbox_write_for_pkg_os(
                                    &data.config,
                                    &node.action.cpv,
                                    &node.action.slot,
                                    node.action.repo.as_deref(),
                                    existing_sandbox.as_deref(),
                                );
                                let build_env = svc.admission.build_env_os(
                                    parallel_jobs,
                                    &caps_pkg,
                                    svc.jobserver,
                                    merged_sandbox.as_deref(),
                                );
                                let eff_jobs = build_env.parallel_jobs;
                                let using_jobserver = build_env.jobserver_fifo.is_some();
                                let counted_cores = if using_jobserver { 0 } else { eff_jobs };
                                active_builds.total += 1;
                                if is_mega {
                                    active_builds.mega_count += 1;
                                }
                                active_builds.allocated_cores += counted_cores;
                                active_builds.reserved_ram_bytes = active_builds
                                    .reserved_ram_bytes
                                    .saturating_add(ram_reservation_bytes);
                                active_builds.reserved_tmpfs_bytes = active_builds
                                    .reserved_tmpfs_bytes
                                    .saturating_add(tmpfs_reservation_bytes);
                                active_builds.reserved_tmpdir_bytes = active_builds
                                    .reserved_tmpdir_bytes
                                    .saturating_add(tmpdir_reservation_bytes);
                                active_meta.insert(
                                    idx,
                                    ActiveBuildMeta {
                                        counted_cores,
                                        ram_reservation_bytes,
                                        tmpfs_reservation_bytes,
                                        tmpdir_reservation_bytes,
                                        is_mega,
                                    },
                                );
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
                                        parallel_jobs: eff_jobs,
                                        using_jobserver,
                                    },
                                );
                                let task = build_task_for(node, data, self.options.run_tests);
                                let runner = Arc::clone(&svc.runner);
                                let build_sink = svc.sink.clone();
                                let btx = tx.clone();
                                let handle = tokio::spawn(async move {
                                    let guard = BuildPanicGuard {
                                        tx: Some(btx),
                                        index: idx,
                                    };
                                    let t0 = Instant::now();
                                    let result = runner.build(&task, &build_env, build_sink).await;
                                    guard.send_result(result, t0.elapsed().as_millis() as u64);
                                });
                                build_handles.insert(idx, handle);
                            }
                            AdmissionDecision::Deny(reason) => {
                                deferred_by_gate = true;
                                if cur_throttle.is_none()
                                    && let Some(text) = svc.admission.format_throttle_reason(
                                        reason,
                                        &active_builds,
                                        metrics,
                                    )
                                {
                                    cur_throttle = Some((reason, text, 0));
                                }
                                if matches!(
                                    reason,
                                    AdmissionReason::ConcurrencyLimit
                                        | AdmissionReason::PsiPressure
                                        | AdmissionReason::LoadAverage
                                ) {
                                    break;
                                }
                            }
                        }
                    }
                    if let Some((_, _, ref mut waiting)) = cur_throttle
                        && active_builds.total < svc.admission.config().max_jobs.max(1)
                    {
                        *waiting = waiting_count;
                    }
                }
            }
            match cur_throttle {
                Some((reason, text, waiting)) if waiting > 0 => {
                    if last_admission != Some((reason, waiting)) {
                        last_admission = Some((reason, waiting));
                        emit(
                            svc.sink.as_deref(),
                            &ExecEvent::AdmissionStatus {
                                reason: Some(&text),
                                waiting,
                            },
                        );
                    }
                }
                _ => {
                    if last_admission.take().is_some() {
                        emit(
                            svc.sink.as_deref(),
                            &ExecEvent::AdmissionStatus {
                                reason: None,
                                waiting: 0,
                            },
                        );
                    }
                }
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

            // 4. Wait for the next completion event or short control tick.
            let mut batch = Vec::new();
            if let Ok(Some(first_ev)) = tokio::time::timeout(TICK_INTERVAL, rx.recv()).await {
                batch.push(first_ev);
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
            let prev_active_builds = active_builds.total;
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
                        release_active_build(res.index, &mut active_builds, &mut active_meta);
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
                for idx in aborts.builds {
                    if let Some(h) = build_handles.remove(&idx) {
                        h.abort();
                        let _ = h.await;
                    }
                    release_active_build(idx, &mut active_builds, &mut active_meta);
                    if let Some(report) = state.reports[idx].as_ref() {
                        emit_item_finished(svc.sink.as_deref(), report);
                    }
                }
                for idx in aborts.stagings {
                    stager.abort_node(idx);
                }
            }
            // Whenever all in-flight builds finish (including OOM/SIGKILL aborts),
            // replenish any leaked FIFO jobserver tokens before admitting more.
            if prev_active_builds > 0
                && active_builds.total == 0
                && let Some(js) = svc.jobserver
            {
                let _ = js.reseed_tokens();
            }
        }
        stager.abort_all().await;
        state.drop_all_prepared_binpkgs();

        if last_admission.take().is_some() {
            emit(
                svc.sink.as_deref(),
                &ExecEvent::AdmissionStatus {
                    reason: None,
                    waiting: 0,
                },
            );
        }

        // Phase 3: Coalesced post-wave finalization (env-update, ldconfig, @world, elog).
        // Deselect `@world` atoms ONLY when not aborted, at least one unmerge
        // succeeded, and every planned uninstall succeeded.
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
            Ok(FinalizeOutcome::default())
        };
        match finalize_res {
            Ok(mut finalize) => {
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

    /// Returns `true` when the wave should abort immediately after `pkg_pretend`.
    async fn run_pretend_batch(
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
