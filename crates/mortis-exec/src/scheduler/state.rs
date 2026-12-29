//! Per-wave state machine, completion handlers, and readiness predicates for
//! [`super::Scheduler`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use mortis_merge::PreparedBinpkg;
use mortis_plan::{
    ActionKind, ExecItemOutcome, ExecItemReport, ExecReport, ExecSummary, PreservedLib,
    SCHEMA_VERSION,
};

use crate::admission::ActiveBuilds;
use crate::emerge_log::EmergeLog;
use crate::jobserver::JobserverTokenGuard;
use crate::native_finalize::merge_elogs;
use crate::plan_dag::CompiledWave;
use crate::seam::{
    ExecError, ExecEvent, ExecEventSink, FinalizeOutcome, MergeOutcome, StagedBuild,
};

use super::staging::StagingTaskResult;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ActionPhase {
    PendingFetch,
    Fetched,
    Staging,
    Staged,
    Building,
    Built,
    Merging,
    Done,
}

#[derive(Debug, Default)]
pub(super) struct CascadeAborts {
    pub(super) builds: Vec<usize>,
    pub(super) stagings: Vec<usize>,
}

impl CascadeAborts {
    pub(super) fn extend(&mut self, other: Self) {
        self.builds.extend(other.builds);
        self.stagings.extend(other.stagings);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct BarrierState {
    pub(super) target: usize,
    pub(super) waited: bool,
}

#[derive(Debug)]
pub(super) struct ActiveBuildMeta {
    /// Core budget subtracted from `ActiveBuilds::allocated_cores` (`1` for
    /// builds attached to the shared FIFO jobserver so non-FIFO sibling builds
    /// cannot overcommit on top of the active FIFO pool).
    pub(super) counted_cores: usize,
    pub(super) ram_reservation_bytes: u64,
    pub(super) tmpfs_reservation_bytes: u64,
    pub(super) tmpdir_reservation_bytes: u64,
    pub(super) is_mega: bool,
    pub(super) using_jobserver: bool,
    pub(super) fifo_token: Option<JobserverTokenGuard>,
}

#[derive(Debug)]
pub(super) struct FetchTaskResult {
    pub(super) unit_idx: usize,
    pub(super) owners: Vec<usize>,
    pub(super) binpkg_dest: Option<(usize, PathBuf)>,
    pub(super) result: Result<(), String>,
}

#[derive(Debug)]
pub(super) struct BuildTaskResult {
    pub(super) index: usize,
    pub(super) result: Result<StagedBuild, ExecError>,
    pub(super) elapsed_ms: u64,
}

#[derive(Debug)]
pub(super) enum MergeTaskResult {
    Merged {
        index: usize,
        result: Result<MergeOutcome, ExecError>,
        elapsed_ms: u64,
    },
    Unmerged {
        index: usize,
        result: Result<MergeOutcome, ExecError>,
        elapsed_ms: u64,
    },
}

#[derive(Debug)]
pub(super) enum LoopEvent {
    Fetch(FetchTaskResult),
    Staging(Box<StagingTaskResult>),
    Build(BuildTaskResult),
    MergeReady,
}

pub(super) struct WaveState {
    pub(super) phase: Vec<ActionPhase>,
    pub(super) pending_fetches: Vec<usize>,
    pub(super) staged: Vec<Option<StagedBuild>>,
    pub(super) binpkg_paths: Vec<Option<PathBuf>>,
    pub(super) prepared_binpkgs: Vec<Option<PreparedBinpkg>>,
    pub(super) reports: Vec<Option<ExecItemReport>>,
    pub(super) total_merges: usize,
    next_ordinal: usize,
    pub(super) emerge_ordinal: Vec<Option<usize>>,
    pub(super) protected_files: Vec<String>,
    pub(super) preserved_libs: Vec<PreservedLib>,
}

impl WaveState {
    pub(super) fn new(wave: &CompiledWave) -> Self {
        let n = wave.nodes.len();
        let mut phase = Vec::with_capacity(n);
        let mut binpkg_paths = Vec::with_capacity(n);
        let mut total_merges = 0usize;
        for (i, node) in wave.nodes.iter().enumerate() {
            if wave.pending_fetches[i] > 0 {
                phase.push(ActionPhase::PendingFetch);
            } else {
                phase.push(ActionPhase::Fetched);
            }
            if node.action.kind != ActionKind::Uninstall {
                total_merges += 1;
            }
            binpkg_paths.push(node.local_binpkg_path.clone());
        }
        let mut prepared_binpkgs = Vec::with_capacity(n);
        prepared_binpkgs.resize_with(n, || None);
        Self {
            phase,
            pending_fetches: wave.pending_fetches.clone(),
            staged: vec![None; n],
            binpkg_paths,
            prepared_binpkgs,
            reports: vec![None; n],
            total_merges,
            next_ordinal: 0,
            emerge_ordinal: vec![None; n],
            protected_files: Vec::new(),
            preserved_libs: Vec::new(),
        }
    }

    pub(super) fn ready_staged_count(&self) -> usize {
        self.phase
            .iter()
            .filter(|&&p| p == ActionPhase::Staged)
            .count()
    }

    /// Drops every buffered [`PreparedBinpkg`] immediately so RAII removes all
    /// isolated staging directories under `PORTAGE_TMPDIR`.
    pub(super) fn drop_all_prepared_binpkgs(&mut self) {
        for slot in &mut self.prepared_binpkgs {
            slot.take();
        }
    }

    /// Returns the stable 1-based emerge ordinal for `idx`, allocating one if
    /// not yet assigned.
    pub(super) fn assign_emerge_ordinal(&mut self, idx: usize) -> usize {
        if let Some(ord) = self.emerge_ordinal[idx] {
            return ord;
        }
        self.next_ordinal += 1;
        let ord = self.next_ordinal;
        self.emerge_ordinal[idx] = Some(ord);
        ord
    }

    pub(super) fn is_completed_ok(&self, idx: usize) -> bool {
        self.reports[idx].as_ref().is_some_and(|r| {
            matches!(
                r.outcome,
                ExecItemOutcome::Merged | ExecItemOutcome::Unmerged
            )
        })
    }

    pub(super) fn all_done(&self) -> bool {
        self.phase.iter().all(|&p| p == ActionPhase::Done)
    }

    pub(super) fn mark_failed(
        &mut self,
        wave: &CompiledWave,
        idx: usize,
        log_path: Option<PathBuf>,
        elapsed_ms: u64,
        message: String,
    ) {
        if self.phase[idx] == ActionPhase::Done {
            return;
        }
        let node = &wave.nodes[idx];
        self.phase[idx] = ActionPhase::Done;
        self.reports[idx] = Some(ExecItemReport {
            kind: node.action.kind,
            cpv: node.action.cpv.clone(),
            slot: node.action.slot.clone(),
            outcome: ExecItemOutcome::Failed,
            barrier: node.barrier,
            log_path,
            elapsed_ms,
            build_elapsed_ms: None,
            message: Some(message),
        });
    }

    /// Cascades `Skipped` to all transitive dependents of `failed_idx`,
    /// emitting `MergeFinished`/`UnmergeFinished` (`ExecItemOutcome::Skipped`)
    /// immediately for non-building skipped nodes (`O-07`) and returning any
    /// indices that were actively `Building` or `Staging` so the coordinator
    /// can abort their tasks, release resources, and emit their `Skipped`
    /// completion event cleanly after teardown.
    pub(super) fn cascade_skip_dependents(
        &mut self,
        wave: &CompiledWave,
        failed_idx: usize,
        sink: Option<&dyn ExecEventSink>,
    ) -> CascadeAborts {
        let root_cpv = wave.nodes[failed_idx].action.cpv.clone();
        let mut queue = VecDeque::new();
        let mut visited = BTreeSet::new();
        let mut aborts = CascadeAborts::default();
        for &dep in &wave.nodes[failed_idx].dependents {
            if visited.insert(dep) {
                queue.push_back(dep);
            }
        }
        while let Some(idx) = queue.pop_front() {
            if self.phase[idx] != ActionPhase::Done && self.phase[idx] != ActionPhase::Merging {
                let was_building = self.phase[idx] == ActionPhase::Building;
                if was_building {
                    aborts.builds.push(idx);
                } else if self.phase[idx] == ActionPhase::Staging {
                    aborts.stagings.push(idx);
                }
                let node = &wave.nodes[idx];
                self.phase[idx] = ActionPhase::Done;
                self.staged[idx] = None;
                self.prepared_binpkgs[idx] = None;
                let report = ExecItemReport {
                    kind: node.action.kind,
                    cpv: node.action.cpv.clone(),
                    slot: node.action.slot.clone(),
                    outcome: ExecItemOutcome::Skipped,
                    barrier: node.barrier,
                    log_path: None,
                    elapsed_ms: 0,
                    build_elapsed_ms: None,
                    message: Some(format!("upstream dependency failed: {root_cpv}")),
                };
                if !was_building {
                    emit_item_finished(sink, &report);
                }
                self.reports[idx] = Some(report);
                for &next in &wave.nodes[idx].dependents {
                    if visited.insert(next) {
                        queue.push_back(next);
                    }
                }
            }
        }
        aborts
    }

    pub(super) fn skip_remaining(&mut self, wave: &CompiledWave, reason: &str) {
        self.drop_all_prepared_binpkgs();
        for (i, node) in wave.nodes.iter().enumerate() {
            if self.reports[i].is_none() {
                self.phase[i] = ActionPhase::Done;
                self.reports[i] = Some(ExecItemReport {
                    kind: node.action.kind,
                    cpv: node.action.cpv.clone(),
                    slot: node.action.slot.clone(),
                    outcome: ExecItemOutcome::Skipped,
                    barrier: node.barrier,
                    log_path: None,
                    elapsed_ms: 0,
                    build_elapsed_ms: None,
                    message: Some(reason.to_owned()),
                });
            }
        }
    }

    pub(super) fn fail_stuck(&mut self, wave: &CompiledWave, reason: &str) {
        for (i, node) in wave.nodes.iter().enumerate() {
            if self.reports[i].is_none() {
                self.phase[i] = ActionPhase::Done;
                self.reports[i] = Some(ExecItemReport {
                    kind: node.action.kind,
                    cpv: node.action.cpv.clone(),
                    slot: node.action.slot.clone(),
                    outcome: ExecItemOutcome::Failed,
                    barrier: node.barrier,
                    log_path: None,
                    elapsed_ms: 0,
                    build_elapsed_ms: None,
                    message: Some(reason.to_owned()),
                });
            }
        }
    }

    pub(super) fn into_report(
        self,
        wave: &CompiledWave,
        aborted: bool,
        wave_start: Instant,
        sink: Option<&dyn ExecEventSink>,
        finalize: FinalizeOutcome,
    ) -> ExecReport {
        let mut summary = ExecSummary::default();
        let items: Vec<ExecItemReport> = self
            .reports
            .into_iter()
            .enumerate()
            .map(|(i, rep)| {
                let item = rep.unwrap_or_else(|| {
                    let node = &wave.nodes[i];
                    ExecItemReport {
                        kind: node.action.kind,
                        cpv: node.action.cpv.clone(),
                        slot: node.action.slot.clone(),
                        outcome: ExecItemOutcome::Skipped,
                        barrier: node.barrier,
                        log_path: None,
                        elapsed_ms: 0,
                        build_elapsed_ms: None,
                        message: None,
                    }
                });
                match item.outcome {
                    ExecItemOutcome::Planned => summary.planned += 1,
                    ExecItemOutcome::Merged => summary.merged += 1,
                    ExecItemOutcome::Unmerged => summary.unmerged += 1,
                    ExecItemOutcome::Skipped => summary.skipped += 1,
                    ExecItemOutcome::Failed => summary.failed += 1,
                    ExecItemOutcome::Fetched | ExecItemOutcome::Built => {}
                }
                item
            })
            .collect();
        summary.elapsed_ms = wave_start.elapsed().as_millis() as u64;

        let elogs = merge_elogs(finalize.elogs);
        let protected_files = dedup_sorted(
            self.protected_files
                .into_iter()
                .chain(finalize.protected_files),
        );
        let preserved_libs = merge_preserved_libs(
            self.preserved_libs
                .into_iter()
                .chain(finalize.preserved_libs),
        );
        let world_notices = dedup_ordered(finalize.world_notices);
        let recorded_world = dedup_ordered(finalize.recorded_world);
        let deselected_world = dedup_ordered(finalize.deselected_world);

        emit(
            sink,
            &ExecEvent::WaveSummary {
                merged: summary.merged,
                unmerged: summary.unmerged,
                skipped: summary.skipped,
                failed: summary.failed,
                elapsed_ms: summary.elapsed_ms,
            },
        );
        ExecReport {
            schema_version: SCHEMA_VERSION,
            dry_run: false,
            items,
            summary,
            aborted,
            elogs,
            protected_files,
            preserved_libs,
            world_notices,
            recorded_world,
            deselected_world,
        }
    }
}

fn dedup_sorted(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = items.into_iter().filter(|s| !s.is_empty()).collect();
    out.sort();
    out.dedup();
    out
}

fn dedup_ordered(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for item in items {
        if !item.is_empty() && seen.insert(item.clone()) {
            out.push(item);
        }
    }
    out
}

fn merge_preserved_libs(items: impl IntoIterator<Item = PreservedLib>) -> Vec<PreservedLib> {
    let mut by_cpv: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for entry in items {
        let paths = by_cpv.entry(entry.cpv).or_default();
        for p in entry.paths {
            if !p.is_empty() {
                paths.insert(p);
            }
        }
    }
    by_cpv
        .into_iter()
        .map(|(cpv, paths)| PreservedLib {
            cpv,
            paths: paths.into_iter().collect(),
        })
        .collect()
}

pub(super) fn handle_fetch_result(
    wave: &CompiledWave,
    state: &mut WaveState,
    res: FetchTaskResult,
    sink: Option<&dyn ExecEventSink>,
    keep_going: bool,
    fatal_stop: &mut bool,
) -> CascadeAborts {
    let mut to_abort = CascadeAborts::default();
    match res.result {
        Ok(()) => {
            if let Some((idx, path)) = res.binpkg_dest {
                state.binpkg_paths[idx] = Some(path);
            }
            for idx in res.owners {
                if state.phase[idx] != ActionPhase::PendingFetch {
                    continue;
                }
                state.pending_fetches[idx] = state.pending_fetches[idx].saturating_sub(1);
                if state.pending_fetches[idx] == 0 {
                    state.phase[idx] = ActionPhase::Fetched;
                    let node = &wave.nodes[idx];
                    emit(
                        sink,
                        &ExecEvent::FetchFinished {
                            cpv: &node.action.cpv,
                            ok: true,
                        },
                    );
                    if node.action.kind == ActionKind::Ebuild {
                        emit(
                            sink,
                            &ExecEvent::BuildQueued {
                                cpv: &node.action.cpv,
                            },
                        );
                    }
                }
            }
        }
        Err(msg) => {
            for idx in res.owners {
                if state.phase[idx] == ActionPhase::Done {
                    continue;
                }
                emit(
                    sink,
                    &ExecEvent::FetchFinished {
                        cpv: &wave.nodes[idx].action.cpv,
                        ok: false,
                    },
                );
                state.mark_failed(wave, idx, None, 0, format!("fetch failed: {msg}"));
                if keep_going {
                    to_abort.extend(state.cascade_skip_dependents(wave, idx, sink));
                } else {
                    *fatal_stop = true;
                }
            }
        }
    }
    to_abort
}

pub(super) fn handle_build_result(
    wave: &CompiledWave,
    state: &mut WaveState,
    res: BuildTaskResult,
    sink: Option<&dyn ExecEventSink>,
    keep_going: bool,
    fatal_stop: &mut bool,
) -> CascadeAborts {
    let idx = res.index;
    if state.phase[idx] != ActionPhase::Building {
        return CascadeAborts::default();
    }
    let node = &wave.nodes[idx];
    match res.result {
        Ok(staged) => {
            state.staged[idx] = Some(staged);
            state.phase[idx] = ActionPhase::Built;
            emit(
                sink,
                &ExecEvent::BuildFinished {
                    cpv: &node.action.cpv,
                    ok: true,
                    elapsed_ms: res.elapsed_ms,
                },
            );
            CascadeAborts::default()
        }
        Err(err) => {
            emit(
                sink,
                &ExecEvent::BuildFinished {
                    cpv: &node.action.cpv,
                    ok: false,
                    elapsed_ms: res.elapsed_ms,
                },
            );
            let (log_path, msg) = match &err {
                ExecError::Build(fail) => (fail.log_path.clone(), fail.message.clone()),
                _ => (None, err.to_string()),
            };
            state.mark_failed(wave, idx, log_path, res.elapsed_ms, msg);
            if keep_going {
                state.cascade_skip_dependents(wave, idx, sink)
            } else {
                *fatal_stop = true;
                CascadeAborts::default()
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_merge_result(
    wave: &CompiledWave,
    state: &mut WaveState,
    barrier_waiting: &mut Option<BarrierState>,
    res: MergeTaskResult,
    sink: Option<&dyn ExecEventSink>,
    emerge_log: Option<&Arc<EmergeLog>>,
    root: &Path,
    keep_going: bool,
    fatal_stop: &mut bool,
) -> CascadeAborts {
    let (idx, is_unmerge, ok_result, elapsed_ms) = match res {
        MergeTaskResult::Merged {
            index,
            result,
            elapsed_ms,
        } => (index, false, result, elapsed_ms),
        MergeTaskResult::Unmerged {
            index,
            result,
            elapsed_ms,
        } => (index, true, result, elapsed_ms),
    };

    let mut to_abort = CascadeAborts::default();
    let node = &wave.nodes[idx];
    let log_path = state.staged[idx].as_ref().and_then(|s| s.log_path.clone());
    let build_elapsed_ms = (!is_unmerge && node.action.kind == ActionKind::Ebuild)
        .then(|| state.staged[idx].as_ref().map(|s| s.elapsed_ms))
        .flatten();
    match ok_result {
        Ok(outcome) => {
            state.protected_files.extend(outcome.protected_files);
            state.preserved_libs.extend(outcome.preserved_libs);
            let message = (!outcome.notices.is_empty()).then(|| outcome.notices.join("; "));
            state.phase[idx] = ActionPhase::Done;
            let report = ExecItemReport {
                kind: node.action.kind,
                cpv: node.action.cpv.clone(),
                slot: node.action.slot.clone(),
                outcome: if is_unmerge {
                    ExecItemOutcome::Unmerged
                } else {
                    ExecItemOutcome::Merged
                },
                barrier: node.barrier,
                log_path,
                elapsed_ms,
                build_elapsed_ms,
                message,
            };
            if is_unmerge {
                if let Some(log) = emerge_log {
                    log.log_unmerge_result_async(node.action.cpv.clone(), true)
                        .await;
                }
                emit(sink, &ExecEvent::UnmergeFinished { item: &report });
            } else {
                if let Some(log) = emerge_log {
                    let ord = state.assign_emerge_ordinal(idx);
                    log.log_pkg_complete_async(
                        ord,
                        state.total_merges,
                        node.action.cpv.clone(),
                        root.to_path_buf(),
                    )
                    .await;
                }
                emit(sink, &ExecEvent::MergeFinished { item: &report });
            }
            state.reports[idx] = Some(report);
        }
        Err(err) => {
            state.mark_failed(wave, idx, log_path, elapsed_ms, err.to_string());
            if let Some(report) = state.reports[idx].as_ref() {
                if is_unmerge {
                    if let Some(log) = emerge_log {
                        log.log_unmerge_result_async(node.action.cpv.clone(), false)
                            .await;
                    }
                    emit(sink, &ExecEvent::UnmergeFinished { item: report });
                } else {
                    emit(sink, &ExecEvent::MergeFinished { item: report });
                }
            }
            if keep_going {
                to_abort = state.cascade_skip_dependents(wave, idx, sink);
            } else {
                *fatal_stop = true;
            }
        }
    }

    clear_done_barrier(barrier_waiting, wave, state, sink);
    to_abort
}

/// Clears `barrier_waiting` whenever its target node has transitioned to
/// `ActionPhase::Done` (whether merged, failed, or cascade-skipped under
/// `--keep-going`), preventing permanent build-admission starvation.
pub(super) fn clear_done_barrier(
    barrier_waiting: &mut Option<BarrierState>,
    wave: &CompiledWave,
    state: &WaveState,
    sink: Option<&dyn ExecEventSink>,
) {
    if let Some(b) = *barrier_waiting
        && state.phase[b.target] == ActionPhase::Done
    {
        *barrier_waiting = None;
        if b.waited {
            emit(
                sink,
                &ExecEvent::BarrierReleased {
                    cpv: &wave.nodes[b.target].action.cpv,
                },
            );
        }
    }
}

pub(super) fn is_merge_ready(
    wave: &CompiledWave,
    state: &WaveState,
    idx: usize,
    parallel_binpkg_staging: bool,
) -> bool {
    let node = &wave.nodes[idx];
    let phase_ready = match node.action.kind {
        ActionKind::Ebuild => state.phase[idx] == ActionPhase::Built,
        ActionKind::Binpkg => {
            if parallel_binpkg_staging {
                state.phase[idx] == ActionPhase::Staged
            } else {
                state.phase[idx] == ActionPhase::Fetched
            }
        }
        ActionKind::Uninstall => {
            state.phase[idx] == ActionPhase::Fetched
                && node.hard_blocker_owners.iter().all(|&owner| {
                    match wave.nodes[owner].action.kind {
                        ActionKind::Ebuild => {
                            matches!(
                                state.phase[owner],
                                ActionPhase::Built | ActionPhase::Merging
                            ) || state.is_completed_ok(owner)
                        }
                        ActionKind::Binpkg => {
                            if parallel_binpkg_staging {
                                matches!(
                                    state.phase[owner],
                                    ActionPhase::Staged | ActionPhase::Merging
                                ) || state.is_completed_ok(owner)
                            } else {
                                matches!(
                                    state.phase[owner],
                                    ActionPhase::Fetched | ActionPhase::Merging
                                ) || state.is_completed_ok(owner)
                            }
                        }
                        ActionKind::Uninstall => true,
                    }
                })
        }
    };
    phase_ready && node.merge_prereqs.iter().all(|&p| state.is_completed_ok(p))
}

pub(super) fn select_merge_candidate(
    wave: &CompiledWave,
    state: &WaveState,
    barrier_waiting: Option<BarrierState>,
    active_builds: usize,
    parallel_binpkg_staging: bool,
) -> Option<usize> {
    // Avoid head-of-line blocking ready non-barrier packages behind a barrier
    // package that is waiting for active builds to drain to 0.
    if active_builds > 0
        && let Some(non_barrier) = (0..wave.nodes.len()).find(|&i| {
            !wave.nodes[i].barrier && is_merge_ready(wave, state, i, parallel_binpkg_staging)
        })
    {
        return Some(non_barrier);
    }
    if let Some(b) = barrier_waiting
        && is_merge_ready(wave, state, b.target, parallel_binpkg_staging)
    {
        return Some(b.target);
    }
    (0..wave.nodes.len()).find(|&i| is_merge_ready(wave, state, i, parallel_binpkg_staging))
}

pub(super) fn collect_build_candidates(wave: &CompiledWave, state: &WaveState) -> Vec<usize> {
    wave.nodes
        .iter()
        .filter(|node| {
            node.action.kind == ActionKind::Ebuild
                && state.phase[node.index] == ActionPhase::Fetched
                && node.build_prereqs.iter().all(|&p| state.is_completed_ok(p))
        })
        .map(|node| node.index)
        .collect()
}

pub(super) fn release_active_build(
    idx: usize,
    active_builds: &mut ActiveBuilds,
    active_meta: &mut BTreeMap<usize, ActiveBuildMeta>,
) {
    if let Some(m) = active_meta.remove(&idx) {
        active_builds.total = active_builds.total.saturating_sub(1);
        active_builds.mega_count = active_builds
            .mega_count
            .saturating_sub(usize::from(m.is_mega));
        active_builds.allocated_cores = active_builds
            .allocated_cores
            .saturating_sub(m.counted_cores);
        active_builds.reserved_ram_bytes = active_builds
            .reserved_ram_bytes
            .saturating_sub(m.ram_reservation_bytes);
        active_builds.reserved_tmpfs_bytes = active_builds
            .reserved_tmpfs_bytes
            .saturating_sub(m.tmpfs_reservation_bytes);
        active_builds.reserved_tmpdir_bytes = active_builds
            .reserved_tmpdir_bytes
            .saturating_sub(m.tmpdir_reservation_bytes);
        drop(m.fifo_token);

        let active_fifo = active_meta.values().filter(|v| v.using_jobserver).count();
        let max_held = active_fifo.saturating_sub(1);
        let mut held = active_meta
            .values()
            .filter(|v| v.fifo_token.is_some())
            .count();
        if held > max_held {
            for meta in active_meta.values_mut() {
                if held <= max_held {
                    break;
                }
                if meta.fifo_token.take().is_some() {
                    held -= 1;
                }
            }
        }
    }
}

pub(super) fn emit_item_finished(sink: Option<&dyn ExecEventSink>, report: &ExecItemReport) {
    if report.kind == ActionKind::Uninstall {
        emit(sink, &ExecEvent::UnmergeFinished { item: report });
    } else {
        emit(sink, &ExecEvent::MergeFinished { item: report });
    }
}

pub(super) fn emit(sink: Option<&dyn ExecEventSink>, event: &ExecEvent<'_>) {
    if let Some(s) = sink {
        s.event(event);
    }
}
