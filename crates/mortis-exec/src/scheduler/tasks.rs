//! Task builders, merge/unmerge spawner, `@world` summary builder, and
//! admission/jobserver sizing helpers for [`super::Scheduler`].

use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use mortis_plan::{
    ActionKind, ExecItemOutcome, ExecItemReport, ExecOptions, ExecReport, ExecSummary,
    PlannedAction, SCHEMA_VERSION,
};
use mortis_pms::{Cpv, PackagePattern, Slot};
use mortis_solver::SolverData;
use mortis_store::vdb::VdbIndex;
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;

use crate::admission::{AdmissionConfig, parse_jobs_flag, portage_tmpdir_for_pkg};
use crate::emerge_log::EmergeLog;
use crate::plan_dag::{CompiledWave, ExecNode};
use crate::seam::{
    BinpkgMergeTask, BuildTask, ExecEvent, ExecEventSink, MergeProvider, MergedSummary, StagedBuild,
};

use super::state::{ActionPhase, LoopEvent, MergeTaskResult, WaveState, emit};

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

pub(super) fn build_task_for(node: &ExecNode, vdb: &VdbIndex, run_tests: bool) -> BuildTask {
    BuildTask {
        cpv: node.action.cpv.clone(),
        slot: node.action.slot.clone(),
        ebuild_path: node.action.ebuild_path.clone().unwrap_or_default(),
        repo: node.action.repo.clone(),
        defined_phases: node.action.defined_phases.clone(),
        run_tests,
        replacing_versions: replacing_versions_for(&node.action, vdb),
    }
}

fn replacing_versions_for(action: &PlannedAction, vdb: &VdbIndex) -> Vec<String> {
    let Ok(cpv) = action.cpv.parse::<Cpv>() else {
        return Vec::new();
    };
    let base = action.slot.split('/').next().unwrap_or(&action.slot).trim();
    let Some(idxs) = vdb.by_cpn.get(&cpv.cpn()) else {
        return Vec::new();
    };
    let mut vers: Vec<String> = idxs
        .iter()
        .filter_map(|&i| vdb.packages.get(i))
        .filter(|p| p.slot.slot == base)
        .map(|p| p.cpv.version.to_string())
        .collect();
    vers.sort();
    vers.dedup();
    vers
}

pub(super) fn build_merged_summaries(
    wave: &CompiledWave,
    state: &WaveState,
    oneshot: bool,
    world_targets: &[String],
) -> Vec<MergedSummary> {
    wave.nodes
        .iter()
        .enumerate()
        .filter(|(i, _)| {
            state.reports[*i]
                .as_ref()
                .is_some_and(|r| r.outcome == ExecItemOutcome::Merged)
        })
        .map(|(_, node)| {
            let world_atom = (!oneshot)
                .then(|| matching_world_atom(&node.action, world_targets))
                .flatten();
            MergedSummary {
                cpv: node.action.cpv.clone(),
                slot: node.action.slot.clone(),
                record_world: !oneshot && world_atom.is_some(),
                world_atom,
            }
        })
        .collect()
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

pub(super) fn default_admission_config(
    options: &ExecOptions,
    data: &SolverData,
) -> AdmissionConfig {
    let portage_tmpdir = portage_tmpdir_for_pkg(&data.config, "", "0", None);
    AdmissionConfig {
        max_jobs: options.jobs.max(1),
        load_average: options.load_average,
        portage_tmpdir,
        ..AdmissionConfig::default()
    }
}

pub(super) fn finish_dry_run(
    wave: &CompiledWave,
    sink: Option<&dyn ExecEventSink>,
    wave_start: Instant,
) -> ExecReport {
    let items: Vec<ExecItemReport> = wave
        .nodes
        .iter()
        .map(|node| {
            let message = if !node.hard_blocker_owners.is_empty() {
                Some("hard-blocker uninstall after replacement build (merge-wait)".to_owned())
            } else if node.barrier {
                Some("merge-wait drain barrier".to_owned())
            } else {
                None
            };
            ExecItemReport {
                kind: node.action.kind,
                cpv: node.action.cpv.clone(),
                slot: node.action.slot.clone(),
                outcome: ExecItemOutcome::Planned,
                barrier: node.barrier,
                log_path: None,
                elapsed_ms: 0,
                message,
            }
        })
        .collect();
    let elapsed_ms = wave_start.elapsed().as_millis() as u64;
    emit(
        sink,
        &ExecEvent::WaveSummary {
            merged: 0,
            unmerged: 0,
            skipped: 0,
            failed: 0,
            elapsed_ms,
        },
    );
    ExecReport {
        schema_version: SCHEMA_VERSION,
        dry_run: true,
        summary: ExecSummary {
            planned: items.len(),
            elapsed_ms,
            ..ExecSummary::default()
        },
        items,
        aborted: false,
    }
}

pub(super) fn jobserver_capacity(options: &ExecOptions, data: &SolverData) -> usize {
    let host_cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    if let Some(makeopts_jobs) = data.config.var("MAKEOPTS").and_then(parse_jobs_flag) {
        makeopts_jobs.max(1)
    } else {
        host_cores.max(options.jobs.max(1))
    }
}
