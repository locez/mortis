//! Bounded lock-free parallel binary package staging (`prepare_binpkg` ->
//! serialized `commit_prepared_binpkg`) for [`super::Scheduler`].
//!
//! Staging ONLY unpacks `.gpkg.tar` archives into isolated `PORTAGE_TMPDIR`
//! staging directories (never touching `/` or live VDB), so up to
//! `jobs.clamp(2, 4)` binpkgs can verify signatures, decompress, apply
//! `INSTALL_MASK`/`sfperms`, and pre-scan ELFs concurrently while the single
//! serialized merge worker commits the active transaction.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use mortis_merge::PreparedBinpkg;
use mortis_plan::ActionKind;
use mortis_pms::Cpv;
use tokio::sync::mpsc;
use tokio::task::{AbortHandle, Id, JoinSet};

use crate::admission::HostProbe;
use crate::plan_dag::CompiledWave;
use crate::seam::{BinpkgMergeTask, ExecError, ExecEvent, ExecEventSink, MergeProvider};

use super::state::{ActionPhase, CascadeAborts, LoopEvent, WaveState, emit, is_merge_ready};
use super::tasks::binpkg_task_for;

/// Maximum combined in-flight + ready-staged binpkgs waiting for merge commit.
pub(super) const MAX_STAGING_BUFFER: usize = 4;

/// Minimum free `tmpfs` bytes required on `PORTAGE_TMPDIR` before staging
/// additional speculative lookahead binpkgs when at least one staged binpkg is
/// already buffered.
pub(super) const MIN_TMPFS_FREE_BYTES: u64 = 512 * 1024 * 1024;

/// Bounded parallel binpkg staging concurrency derived from `ExecOptions::jobs`.
pub(super) fn max_staging_concurrency(jobs: usize) -> usize {
    jobs.clamp(2, 4)
}

/// Completion payload emitted by a background `prepare_binpkg` staging task.
#[derive(Debug)]
pub(super) struct StagingTaskResult {
    pub(super) index: usize,
    pub(super) result: Result<Option<PreparedBinpkg>, ExecError>,
    pub(super) elapsed_ms: u64,
}

/// Tracks active `prepare_binpkg` staging tasks in a single [`JoinSet`] with
/// per-node abort handles for `--keep-going` skips and immediate teardown on
/// cancellation or fatal abort.
#[derive(Default)]
pub(super) struct BinpkgStager {
    set: JoinSet<()>,
    handles: BTreeMap<usize, AbortHandle>,
    id_to_idx: BTreeMap<Id, usize>,
}

impl BinpkgStager {
    /// Number of staging tasks whose results have not yet been processed.
    pub(super) fn in_flight(&self) -> usize {
        self.handles.len()
    }

    /// Spawns one lock-free `prepare_binpkg` staging task for DAG node `idx`.
    pub(super) fn spawn(
        &mut self,
        idx: usize,
        task: BinpkgMergeTask,
        merger: Arc<dyn MergeProvider>,
        tx: mpsc::UnboundedSender<LoopEvent>,
    ) {
        let handle = self.set.spawn(async move {
            let t0 = Instant::now();
            let result = merger.prepare_binpkg(&task).await;
            let _ = tx.send(LoopEvent::Staging(Box::new(StagingTaskResult {
                index: idx,
                result,
                elapsed_ms: t0.elapsed().as_millis() as u64,
            })));
        });
        self.id_to_idx.insert(handle.id(), idx);
        self.handles.insert(idx, handle);
    }

    /// Marks node `idx`'s staging completion as consumed from the event channel.
    pub(super) fn mark_finished(&mut self, idx: usize) {
        if let Some(handle) = self.handles.remove(&idx) {
            self.id_to_idx.remove(&handle.id());
        }
    }

    /// Aborts a single in-flight staging task (e.g. when its upstream dependency
    /// failed under `--keep-going`).
    pub(super) fn abort_node(&mut self, idx: usize) {
        if let Some(handle) = self.handles.remove(&idx) {
            self.id_to_idx.remove(&handle.id());
            handle.abort();
        }
    }

    /// Non-blockingly reaps completed/cancelled tasks from the internal
    /// [`JoinSet`], synthesizing failure results if any task panicked.
    pub(super) fn reap_completed(&mut self) -> Vec<StagingTaskResult> {
        let mut panicked = Vec::new();
        while let Some(joined) = self.set.try_join_next() {
            if let Err(err) = joined {
                let id = err.id();
                if let Some(idx) = self.id_to_idx.remove(&id) {
                    self.handles.remove(&idx);
                    if err.is_panic() {
                        panicked.push(StagingTaskResult {
                            index: idx,
                            result: Err(ExecError::Merge {
                                cpv: format!("node#{idx}"),
                                message: format!("binpkg staging task panicked: {err}"),
                            }),
                            elapsed_ms: 0,
                        });
                    }
                }
            }
        }
        panicked
    }

    /// Aborts all active staging tasks and drains the [`JoinSet`] so any
    /// already-completed task state unwinds before exit.
    pub(super) async fn abort_all(&mut self) {
        self.handles.clear();
        self.id_to_idx.clear();
        self.set.abort_all();
        while self.set.join_next().await.is_some() {}
    }
}

/// Admits ready `Fetched` binpkg nodes into bounded parallel staging, ordered
/// by topological merge-readiness priority while protecting `tmpfs` capacity
/// and guaranteeing deadlock-free progress for the next-to-merge binpkg.
#[allow(clippy::too_many_arguments)]
pub(super) fn admit_staging_tasks(
    wave: &CompiledWave,
    state: &mut WaveState,
    stager: &mut BinpkgStager,
    max_conc: usize,
    portage_tmpdir: &Path,
    host_probe: &dyn HostProbe,
    merger: &Arc<dyn MergeProvider>,
    tx: &mpsc::UnboundedSender<LoopEvent>,
) {
    if stager.in_flight() >= max_conc {
        return;
    }

    let mut candidates: Vec<(u8, usize, usize)> = wave
        .nodes
        .iter()
        .filter(|node| {
            node.action.kind == ActionKind::Binpkg
                && state.phase[node.index] == ActionPhase::Fetched
                && !has_unmerged_acct_prereq(wave, state, node.index)
        })
        .map(|node| {
            let unsatisfied = node
                .merge_prereqs
                .iter()
                .filter(|&&p| !state.is_completed_ok(p))
                .count();
            let is_next =
                unsatisfied == 0 || blocks_ready_hard_blocker_uninstall(wave, state, node.index);
            let tier = u8::from(!is_next);
            (tier, unsatisfied, node.index)
        })
        .collect();
    if candidates.is_empty() {
        return;
    }
    candidates.sort_unstable();

    let metrics = host_probe.probe(portage_tmpdir);
    let low_tmpfs = metrics
        .tmpdir
        .is_some_and(|t| t.is_tmpfs && t.free_bytes < MIN_TMPFS_FREE_BYTES);

    let ready_staged = state.ready_staged_count();
    let any_merge_ready = (0..wave.nodes.len()).any(|i| is_merge_ready(wave, state, i, true));
    let mut any_tier0_staging = (0..wave.nodes.len()).any(|i| {
        wave.nodes[i].action.kind == ActionKind::Binpkg
            && state.phase[i] == ActionPhase::Staging
            && is_next_to_merge_binpkg(wave, state, i)
    });

    for (tier, _, idx) in candidates {
        let in_flight = stager.in_flight();
        if in_flight >= max_conc {
            break;
        }
        let buffered = in_flight + ready_staged;
        let allow_normal =
            buffered < MAX_STAGING_BUFFER && (!low_tmpfs || (ready_staged == 0 && in_flight == 0));
        let allow_unblock = tier == 0 && !any_merge_ready && !any_tier0_staging;
        if !allow_normal && !allow_unblock {
            continue;
        }

        state.phase[idx] = ActionPhase::Staging;
        let task = binpkg_task_for(wave, state, idx);
        stager.spawn(idx, task, Arc::clone(merger), tx.clone());
        if tier == 0 {
            any_tier0_staging = true;
        }
        if !allow_normal {
            break;
        }
    }
}

/// Processes a completed `prepare_binpkg` staging task, storing any
/// [`PreparedBinpkg`] for serialized commit or recording failure with identical
/// `MergeFinished` telemetry and `--keep-going` dependent skipping.
pub(super) fn handle_staging_result(
    wave: &CompiledWave,
    state: &mut WaveState,
    res: StagingTaskResult,
    sink: Option<&dyn ExecEventSink>,
    keep_going: bool,
    fatal_stop: &mut bool,
) -> CascadeAborts {
    let idx = res.index;
    if state.phase[idx] != ActionPhase::Staging {
        // Node was already skipped/aborted while staging was in flight: drop
        // any `PreparedBinpkg` immediately so RAII cleans its temp dir.
        drop(res.result);
        return CascadeAborts::default();
    }
    match res.result {
        Ok(prepared) => {
            state.prepared_binpkgs[idx] = prepared;
            state.phase[idx] = ActionPhase::Staged;
            CascadeAborts::default()
        }
        Err(err) => {
            state.mark_failed(wave, idx, None, res.elapsed_ms, err.to_string());
            if let Some(report) = state.reports[idx].as_ref() {
                emit(sink, &ExecEvent::MergeFinished { item: report });
            }
            if keep_going {
                state.cascade_skip_dependents(wave, idx, sink)
            } else {
                *fatal_stop = true;
                CascadeAborts::default()
            }
        }
    }
}

/// Returns `true` when `cpv` is `sys-apps/baselayout`, which installs/updates
/// baseline `<ROOT>/etc/{passwd,group}` entries for packages across the tree.
pub(super) fn is_baselayout_package(cpv: &str) -> bool {
    cpv.parse::<Cpv>()
        .map(|c| c.cp() == "sys-apps/baselayout")
        .unwrap_or_else(|_| cpv == "sys-apps/baselayout" || cpv.starts_with("sys-apps/baselayout-"))
}

/// Returns `true` when `cpv` is an `acct-user/*`, `acct-group/*`, or
/// `sys-apps/baselayout` package that mutates `<ROOT>/etc/{passwd,group}`
/// during merge (`M-07`).
pub(super) fn is_acct_package(cpv: &str) -> bool {
    cpv.starts_with("acct-user/") || cpv.starts_with("acct-group/") || is_baselayout_package(cpv)
}

/// Returns `true` when `candidate` is a transitive `merge_prereqs`,
/// `build_prereqs`, or `hard_blocker_owners` dependency of `root_idx`.
fn is_transitive_prereq(wave: &CompiledWave, root_idx: usize, candidate: usize) -> bool {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    for &p in wave.nodes[root_idx]
        .merge_prereqs
        .iter()
        .chain(wave.nodes[root_idx].build_prereqs.iter())
        .chain(wave.nodes[root_idx].hard_blocker_owners.iter())
    {
        if visited.insert(p) {
            queue.push_back(p);
        }
    }
    while let Some(p) = queue.pop_front() {
        if p == candidate {
            return true;
        }
        for &next in wave.nodes[p]
            .merge_prereqs
            .iter()
            .chain(wave.nodes[p].build_prereqs.iter())
            .chain(wave.nodes[p].hard_blocker_owners.iter())
        {
            if visited.insert(next) {
                queue.push_back(next);
            }
        }
    }
    false
}

/// Returns `true` when any unmerged account-providing package should finish
/// merging before `idx` pre-stages (`M-07`):
/// 1. Any unmerged transitive `acct-user/*`, `acct-group/*`, or
///    `sys-apps/baselayout` prerequisite of `idx`;
/// 2. Any unmerged `sys-apps/baselayout` in the wave that does not depend on
///    `idx` (baseline `/etc/{passwd,group}` provider);
/// 3. In `--nodeps` waves (zero dependency edges across the wave), any unmerged
///    `acct-*` / `sys-apps/baselayout` package that can merge ahead of `idx`.
pub(super) fn has_unmerged_acct_prereq(wave: &CompiledWave, state: &WaveState, idx: usize) -> bool {
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::new();
    for &p in wave.nodes[idx]
        .merge_prereqs
        .iter()
        .chain(wave.nodes[idx].build_prereqs.iter())
    {
        if visited.insert(p) {
            queue.push_back(p);
        }
    }
    while let Some(p) = queue.pop_front() {
        if !state.is_completed_ok(p) && is_acct_package(&wave.nodes[p].action.cpv) {
            return true;
        }
        for &next in wave.nodes[p]
            .merge_prereqs
            .iter()
            .chain(wave.nodes[p].build_prereqs.iter())
        {
            if visited.insert(next) {
                queue.push_back(next);
            }
        }
    }

    let is_nodeps_wave = wave
        .nodes
        .iter()
        .all(|n| n.merge_prereqs.is_empty() && n.build_prereqs.is_empty());
    let self_is_acct = is_acct_package(&wave.nodes[idx].action.cpv);
    let self_is_baselayout = is_baselayout_package(&wave.nodes[idx].action.cpv);

    for (p, node) in wave.nodes.iter().enumerate() {
        if p == idx
            || node.action.kind == ActionKind::Uninstall
            || state.phase[p] == ActionPhase::Done
        {
            continue;
        }
        if is_baselayout_package(&node.action.cpv)
            && (!self_is_baselayout || p < idx)
            && !is_transitive_prereq(wave, p, idx)
        {
            return true;
        }
        if is_nodeps_wave
            && !self_is_baselayout
            && is_acct_package(&node.action.cpv)
            && (!self_is_acct || p < idx)
        {
            return true;
        }
    }
    false
}

fn is_next_to_merge_binpkg(wave: &CompiledWave, state: &WaveState, idx: usize) -> bool {
    wave.nodes[idx]
        .merge_prereqs
        .iter()
        .all(|&p| state.is_completed_ok(p))
        || blocks_ready_hard_blocker_uninstall(wave, state, idx)
}

/// Returns `true` when `binpkg_idx` is a `!!` hard-blocker owner blocking an
/// `Uninstall` node whose own merge prerequisites are already satisfied.
fn blocks_ready_hard_blocker_uninstall(
    wave: &CompiledWave,
    state: &WaveState,
    binpkg_idx: usize,
) -> bool {
    wave.nodes.iter().any(|u| {
        u.action.kind == ActionKind::Uninstall
            && state.phase[u.index] == ActionPhase::Fetched
            && u.hard_blocker_owners.contains(&binpkg_idx)
            && u.merge_prereqs.iter().all(|&p| state.is_completed_ok(p))
    })
}
