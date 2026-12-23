//! Per-wave state machine, task spawners, completion handlers, readiness
//! predicates, and `@world` summary builder for [`super::Scheduler`].

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use mortis_plan::{
    ActionKind, ExecItemOutcome, ExecItemReport, ExecReport, ExecSummary, PlannedAction,
    SCHEMA_VERSION,
};
use mortis_pms::{Cpv, PackagePattern, Slot};
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;

use crate::admission::ActiveBuilds;
use crate::emerge_log::EmergeLog;
use crate::plan_dag::{CompiledWave, ExecNode};
use crate::seam::{
    BinpkgMergeTask, BuildTask, ExecError, ExecEvent, ExecEventSink, MergeOutcome, MergeProvider,
    MergedSummary, StagedBuild,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ActionPhase {
    PendingFetch,
    Fetched,
    Building,
    Built,
    Merging,
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct BarrierState {
    pub(super) target: usize,
    pub(super) waited: bool,
}

#[derive(Debug, Clone, Copy)]
pub(super) struct ActiveBuildMeta {
    /// Core budget subtracted from `ActiveBuilds::allocated_cores` (`0` for
    /// builds attached to the shared FIFO jobserver so sibling FIFO jobs never
    /// starve each other down to `-j1`).
    pub(super) counted_cores: usize,
    pub(super) ram_reservation_bytes: u64,
    pub(super) tmpfs_reservation_bytes: u64,
    pub(super) is_mega: bool,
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
        result: Result<(), ExecError>,
        elapsed_ms: u64,
    },
}

#[derive(Debug)]
pub(super) enum LoopEvent {
    Fetch(FetchTaskResult),
    Build(BuildTaskResult),
    MergeReady,
}

pub(super) struct WaveState {
    pub(super) phase: Vec<ActionPhase>,
    pub(super) pending_fetches: Vec<usize>,
    pub(super) staged: Vec<Option<StagedBuild>>,
    pub(super) binpkg_paths: Vec<Option<PathBuf>>,
    pub(super) reports: Vec<Option<ExecItemReport>>,
    pub(super) total_merges: usize,
    next_ordinal: usize,
    pub(super) emerge_ordinal: Vec<Option<usize>>,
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
        Self {
            phase,
            pending_fetches: wave.pending_fetches.clone(),
            staged: vec![None; n],
            binpkg_paths,
            reports: vec![None; n],
            total_merges,
            next_ordinal: 0,
            emerge_ordinal: vec![None; n],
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
            message: Some(message),
        });
    }

    /// Cascades `Skipped` to all transitive dependents of `failed_idx`,
    /// returning any indices that were actively `Building` so the coordinator
    /// can abort their tasks and release admission reservations.
    pub(super) fn cascade_skip_dependents(
        &mut self,
        wave: &CompiledWave,
        failed_idx: usize,
    ) -> Vec<usize> {
        let root_cpv = wave.nodes[failed_idx].action.cpv.clone();
        let mut queue = VecDeque::new();
        let mut visited = BTreeSet::new();
        let mut aborted_builds = Vec::new();
        for &dep in &wave.nodes[failed_idx].dependents {
            if visited.insert(dep) {
                queue.push_back(dep);
            }
        }
        while let Some(idx) = queue.pop_front() {
            if self.phase[idx] != ActionPhase::Done && self.phase[idx] != ActionPhase::Merging {
                if self.phase[idx] == ActionPhase::Building {
                    aborted_builds.push(idx);
                }
                let node = &wave.nodes[idx];
                self.phase[idx] = ActionPhase::Done;
                self.staged[idx] = None;
                self.reports[idx] = Some(ExecItemReport {
                    kind: node.action.kind,
                    cpv: node.action.cpv.clone(),
                    slot: node.action.slot.clone(),
                    outcome: ExecItemOutcome::Skipped,
                    barrier: node.barrier,
                    log_path: None,
                    elapsed_ms: 0,
                    message: Some(format!("upstream dependency failed: {root_cpv}")),
                });
            }
            for &next in &wave.nodes[idx].dependents {
                if visited.insert(next) {
                    queue.push_back(next);
                }
            }
        }
        aborted_builds
    }

    pub(super) fn skip_remaining(&mut self, wave: &CompiledWave, reason: &str) {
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
        }
    }
}

pub(super) fn handle_fetch_result(
    wave: &CompiledWave,
    state: &mut WaveState,
    res: FetchTaskResult,
    sink: Option<&dyn ExecEventSink>,
    keep_going: bool,
    fatal_stop: &mut bool,
) -> Vec<usize> {
    let mut to_abort = Vec::new();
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
                    to_abort.extend(state.cascade_skip_dependents(wave, idx));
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
) -> Vec<usize> {
    let idx = res.index;
    if state.phase[idx] != ActionPhase::Building {
        return Vec::new();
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
            Vec::new()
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
            let log_path = match &err {
                ExecError::Build { log_path, .. } => log_path.clone(),
                _ => None,
            };
            state.mark_failed(wave, idx, log_path, res.elapsed_ms, err.to_string());
            if keep_going {
                state.cascade_skip_dependents(wave, idx)
            } else {
                *fatal_stop = true;
                Vec::new()
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn handle_merge_result(
    wave: &CompiledWave,
    state: &mut WaveState,
    barrier_waiting: &mut Option<BarrierState>,
    res: MergeTaskResult,
    sink: Option<&dyn ExecEventSink>,
    emerge_log: Option<&EmergeLog>,
    root: &Path,
    keep_going: bool,
    fatal_stop: &mut bool,
) -> Vec<usize> {
    let (idx, is_unmerge, ok_result, elapsed_ms) = match res {
        MergeTaskResult::Merged {
            index,
            result,
            elapsed_ms,
        } => (
            index,
            false,
            result.map(|out| {
                if out.notices.is_empty() {
                    None
                } else {
                    Some(out.notices.join("; "))
                }
            }),
            elapsed_ms,
        ),
        MergeTaskResult::Unmerged {
            index,
            result,
            elapsed_ms,
        } => (index, true, result.map(|()| None), elapsed_ms),
    };

    let mut to_abort = Vec::new();
    let node = &wave.nodes[idx];
    let log_path = state.staged[idx].as_ref().and_then(|s| s.log_path.clone());
    match ok_result {
        Ok(message) => {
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
                message,
            };
            if is_unmerge {
                if let Some(log) = emerge_log {
                    log.log_unmerge_result(&node.action.cpv, true);
                }
                emit(sink, &ExecEvent::UnmergeFinished { item: &report });
            } else {
                if let Some(log) = emerge_log {
                    let ord = state.assign_emerge_ordinal(idx);
                    log.log_pkg_complete(ord, state.total_merges, &node.action.cpv, root);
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
                        log.log_unmerge_result(&node.action.cpv, false);
                    }
                    emit(sink, &ExecEvent::UnmergeFinished { item: report });
                } else {
                    emit(sink, &ExecEvent::MergeFinished { item: report });
                }
            }
            if keep_going {
                to_abort = state.cascade_skip_dependents(wave, idx);
            } else {
                *fatal_stop = true;
            }
        }
    }

    if let Some(b) = *barrier_waiting
        && b.target == idx
    {
        *barrier_waiting = None;
        if b.waited {
            emit(
                sink,
                &ExecEvent::BarrierReleased {
                    cpv: &node.action.cpv,
                },
            );
        }
    }
    to_abort
}

pub(super) fn is_merge_ready(wave: &CompiledWave, state: &WaveState, idx: usize) -> bool {
    let node = &wave.nodes[idx];
    let phase_ready = match node.action.kind {
        ActionKind::Ebuild => state.phase[idx] == ActionPhase::Built,
        ActionKind::Binpkg => state.phase[idx] == ActionPhase::Fetched,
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
                            matches!(
                                state.phase[owner],
                                ActionPhase::Fetched | ActionPhase::Merging
                            ) || state.is_completed_ok(owner)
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
) -> Option<usize> {
    // Avoid head-of-line blocking ready non-barrier packages behind a barrier
    // package that is waiting for active builds to drain to 0.
    if active_builds > 0
        && let Some(non_barrier) = (0..wave.nodes.len())
            .find(|&i| !wave.nodes[i].barrier && is_merge_ready(wave, state, i))
    {
        return Some(non_barrier);
    }
    if let Some(b) = barrier_waiting
        && is_merge_ready(wave, state, b.target)
    {
        return Some(b.target);
    }
    (0..wave.nodes.len()).find(|&i| is_merge_ready(wave, state, i))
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

#[allow(clippy::too_many_arguments)]
pub(super) fn spawn_merge_or_unmerge(
    wave: &CompiledWave,
    state: &mut WaveState,
    idx: usize,
    merger: Arc<dyn MergeProvider>,
    merge_mutex: Arc<Mutex<()>>,
    tx: mpsc::UnboundedSender<LoopEvent>,
    sink: Option<&dyn ExecEventSink>,
    emerge_log: Option<&EmergeLog>,
    root: &Path,
) -> JoinHandle<MergeTaskResult> {
    let node = &wave.nodes[idx];
    state.phase[idx] = ActionPhase::Merging;
    match node.action.kind {
        ActionKind::Binpkg => {
            let ord = state.assign_emerge_ordinal(idx);
            if let Some(log) = emerge_log {
                log.log_pkg_start(ord, state.total_merges, &node.action.cpv, root);
            }
        }
        ActionKind::Uninstall => {
            if let Some(log) = emerge_log {
                log.log_unmerge_start(&node.action.cpv);
            }
        }
        ActionKind::Ebuild => {}
    }
    emit(
        sink,
        &ExecEvent::MergeStarted {
            cpv: &node.action.cpv,
        },
    );

    match node.action.kind {
        ActionKind::Ebuild => {
            let staged = state.staged[idx].clone().unwrap_or_else(|| StagedBuild {
                cpv: node.action.cpv.clone(),
                slot: node.action.slot.clone(),
                ebuild_path: node.action.ebuild_path.clone().unwrap_or_default(),
                image_dir: None,
                build_dir: None,
                log_path: None,
                elapsed_ms: 0,
            });
            tokio::spawn(async move {
                let _guard = merge_mutex.lock().await;
                let t0 = Instant::now();
                let result = merger.merge_ebuild(&staged).await;
                let _ = tx.send(LoopEvent::MergeReady);
                MergeTaskResult::Merged {
                    index: idx,
                    result,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                }
            })
        }
        ActionKind::Binpkg => {
            let task = BinpkgMergeTask {
                cpv: node.action.cpv.clone(),
                slot: node.action.slot.clone(),
                pkg_path: state.binpkg_paths[idx].clone().unwrap_or_default(),
                build_id: node.action.build_id,
                repo: node.binhost.clone().or_else(|| node.action.repo.clone()),
            };
            tokio::spawn(async move {
                let _guard = merge_mutex.lock().await;
                let t0 = Instant::now();
                let result = merger.merge_binpkg(&task).await;
                let _ = tx.send(LoopEvent::MergeReady);
                MergeTaskResult::Merged {
                    index: idx,
                    result,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                }
            })
        }
        ActionKind::Uninstall => {
            let cpv = node.action.cpv.clone();
            let reason = if !node.hard_blocker_owners.is_empty() {
                "hard blocker (!!)".to_owned()
            } else {
                "soft blocker (!)".to_owned()
            };
            tokio::spawn(async move {
                let _guard = merge_mutex.lock().await;
                let t0 = Instant::now();
                let result = merger.unmerge(&cpv, &reason).await;
                let _ = tx.send(LoopEvent::MergeReady);
                MergeTaskResult::Unmerged {
                    index: idx,
                    result,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                }
            })
        }
    }
}

pub(super) fn build_task_for(node: &ExecNode, run_tests: bool) -> BuildTask {
    BuildTask {
        cpv: node.action.cpv.clone(),
        slot: node.action.slot.clone(),
        ebuild_path: node.action.ebuild_path.clone().unwrap_or_default(),
        repo: node.action.repo.clone(),
        defined_phases: node.action.defined_phases.clone(),
        run_tests,
    }
}

pub(super) fn build_merged_summaries(
    wave: &CompiledWave,
    state: &WaveState,
    oneshot: bool,
    world_targets: &[String],
) -> Vec<MergedSummary> {
    let mut out = Vec::new();
    for (i, node) in wave.nodes.iter().enumerate() {
        let Some(report) = &state.reports[i] else {
            continue;
        };
        if report.outcome != ExecItemOutcome::Merged {
            continue;
        }
        let world_atom = if oneshot {
            None
        } else {
            matching_world_atom(&node.action, world_targets)
        };
        out.push(MergedSummary {
            cpv: node.action.cpv.clone(),
            slot: node.action.slot.clone(),
            record_world: !oneshot && world_atom.is_some(),
            world_atom,
        });
    }
    out
}

fn matching_world_atom(action: &PlannedAction, targets: &[String]) -> Option<String> {
    let cpv: Cpv = action.cpv.parse().ok()?;
    let slot = action.slot.parse::<Slot>().ok();
    for target in targets {
        let trimmed = target.trim();
        if trimmed.is_empty() || trimmed.starts_with('@') {
            continue;
        }
        if let Ok(pat) = trimmed.parse::<PackagePattern>()
            && pat.matches_pkg(&cpv, slot.as_ref(), action.repo.as_deref())
        {
            return Some(trimmed.to_owned());
        }
    }
    None
}

pub(super) fn release_active_build(
    idx: usize,
    active_builds: &mut ActiveBuilds,
    active_meta: &mut BTreeMap<usize, ActiveBuildMeta>,
) {
    if let Some(meta) = active_meta.remove(&idx) {
        active_builds.total = active_builds.total.saturating_sub(1);
        if meta.is_mega {
            active_builds.mega_count = active_builds.mega_count.saturating_sub(1);
        }
        active_builds.allocated_cores = active_builds
            .allocated_cores
            .saturating_sub(meta.counted_cores);
        active_builds.reserved_ram_bytes = active_builds
            .reserved_ram_bytes
            .saturating_sub(meta.ram_reservation_bytes);
        active_builds.reserved_tmpfs_bytes = active_builds
            .reserved_tmpfs_bytes
            .saturating_sub(meta.tmpfs_reservation_bytes);
    }
}

pub(super) fn emit(sink: Option<&dyn ExecEventSink>, event: &ExecEvent<'_>) {
    if let Some(s) = sink {
        s.event(event);
    }
}
