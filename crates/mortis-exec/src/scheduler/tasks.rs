//! Task builders, merge/unmerge spawner, `@world` summary builder, and
//! admission/jobserver sizing helpers for [`super::Scheduler`].

use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use mortis_plan::{
    ActionKind, ExecItemOutcome, ExecItemReport, ExecOptions, ExecReport, ExecSummary,
    PlannedAction, SCHEMA_VERSION,
};
use mortis_pms::{Cpv, DepAtom, PackagePattern, Slot, SlotDep};
use mortis_solver::SolverData;
use mortis_store::cache::RepoPkg;
use mortis_store::use_eval::eval_token_expr;
use mortis_store::vdb::VdbIndex;
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;

use crate::admission::{AdmissionConfig, HostProbe, parse_jobs_flag, portage_tmpdir_for_pkg};
use crate::emerge_log::EmergeLog;
use crate::plan_dag::{CompiledWave, ExecNode};
use crate::runner_env::pkg_test_allowed;
use crate::seam::{
    BinpkgMergeTask, BuildTask, ExecError, ExecEvent, ExecEventSink, MergeProvider, MergedSummary,
    StagedBuild, full_slot,
};

use super::state::{ActionPhase, LoopEvent, MergeTaskResult, WaveState, emit};

/// RAII guard ensuring `LoopEvent::MergeReady` is ALWAYS delivered to the main
/// scheduler loop even if the merge/unmerge future panics during unwind.
struct MergeReadyGuard {
    tx: Option<mpsc::UnboundedSender<LoopEvent>>,
}

impl MergeReadyGuard {
    fn new(tx: mpsc::UnboundedSender<LoopEvent>) -> Self {
        Self { tx: Some(tx) }
    }

    fn notify(&mut self) {
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(LoopEvent::MergeReady);
        }
    }
}

impl Drop for MergeReadyGuard {
    fn drop(&mut self) {
        self.notify();
    }
}

/// Synthesizes a failed [`MergeTaskResult`] when a spawned merge/unmerge task
/// panics or aborts unexpectedly so the wave never hangs.
pub(super) fn panicked_merge_result(
    wave: &CompiledWave,
    idx: usize,
    err: tokio::task::JoinError,
) -> MergeTaskResult {
    let node = &wave.nodes[idx];
    let error = ExecError::Merge {
        cpv: node.action.cpv.clone(),
        message: format!("merge task panicked: {err}"),
    };
    if node.action.kind == ActionKind::Uninstall {
        MergeTaskResult::Unmerged {
            index: idx,
            result: Err(error),
            elapsed_ms: 0,
        }
    } else {
        MergeTaskResult::Merged {
            index: idx,
            result: Err(error),
            elapsed_ms: 0,
        }
    }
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
    emerge_log: Option<Arc<EmergeLog>>,
    root: &Path,
) -> (usize, JoinHandle<MergeTaskResult>) {
    let node = &wave.nodes[idx];
    state.phase[idx] = ActionPhase::Merging;
    let binpkg_ord =
        (node.action.kind == ActionKind::Binpkg).then(|| state.assign_emerge_ordinal(idx));
    let total_merges = state.total_merges;
    let root_owned = root.to_path_buf();
    emit(
        sink,
        &ExecEvent::MergeStarted {
            cpv: &node.action.cpv,
        },
    );

    let handle = match node.action.kind {
        ActionKind::Ebuild => {
            let staged = state.staged[idx].clone().unwrap_or_else(|| StagedBuild {
                cpv: node.action.cpv.clone(),
                slot: full_slot(&node.action.slot, node.action.subslot.as_deref()),
                ebuild_path: node.action.ebuild_path.clone().unwrap_or_default(),
                image_dir: None,
                build_dir: None,
                log_path: None,
                elapsed_ms: 0,
            });
            tokio::spawn(async move {
                let mut ready = MergeReadyGuard::new(tx);
                let _guard = merge_mutex.lock().await;
                let t0 = Instant::now();
                let result = merger.merge_ebuild(&staged).await;
                ready.notify();
                MergeTaskResult::Merged {
                    index: idx,
                    result,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                }
            })
        }
        ActionKind::Binpkg => {
            let task = binpkg_task_for(wave, state, idx);
            let prepared = state.prepared_binpkgs[idx].take();
            tokio::spawn(async move {
                let mut ready = MergeReadyGuard::new(tx);
                let _guard = merge_mutex.lock().await;
                if let (Some(log), Some(ord)) = (emerge_log.as_ref(), binpkg_ord) {
                    log.log_pkg_start_async(ord, total_merges, task.cpv.clone(), root_owned)
                        .await;
                }
                let t0 = Instant::now();
                let result = match prepared {
                    Some(prep) => merger.commit_prepared_binpkg(&task, prep).await,
                    None => merger.merge_binpkg(&task).await,
                };
                ready.notify();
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
                let mut ready = MergeReadyGuard::new(tx);
                let _guard = merge_mutex.lock().await;
                if let Some(log) = emerge_log.as_ref() {
                    log.log_unmerge_start_async(cpv.clone()).await;
                }
                let t0 = Instant::now();
                let result = merger.unmerge(&cpv, &reason).await;
                ready.notify();
                MergeTaskResult::Unmerged {
                    index: idx,
                    result,
                    elapsed_ms: t0.elapsed().as_millis() as u64,
                }
            })
        }
    };
    (idx, handle)
}

pub(super) fn binpkg_task_for(
    wave: &CompiledWave,
    state: &WaveState,
    idx: usize,
) -> BinpkgMergeTask {
    let node = &wave.nodes[idx];
    BinpkgMergeTask {
        cpv: node.action.cpv.clone(),
        slot: full_slot(&node.action.slot, node.action.subslot.as_deref()),
        pkg_path: state.binpkg_paths[idx].clone().unwrap_or_default(),
        build_id: node.action.build_id,
        repo: node.action.repo.clone(),
        binhost: node
            .binhost
            .clone()
            .or_else(|| node.action.binhost.clone())
            .filter(|s| !s.is_empty()),
    }
}

fn find_repo_pkg<'a>(action: &PlannedAction, data: &'a SolverData) -> Option<&'a RepoPkg> {
    let cpv = action.cpv.parse::<Cpv>().ok()?;
    let idxs = data.repos.by_cpn.get(&cpv.cpn())?;
    idxs.iter()
        .filter_map(|&i| data.repos.packages.get(i))
        .find(|p| {
            p.cpv == cpv
                && action
                    .repo
                    .as_deref()
                    .is_none_or(|r| r.is_empty() || p.repo == r)
        })
}

fn is_live_for_action(action: &PlannedAction, meta: Option<&RepoPkg>) -> bool {
    let Some(meta) = meta else {
        return false;
    };
    if meta.properties.trim().is_empty() {
        return false;
    }
    let enabled_use: BTreeSet<String> = action
        .use_flags
        .iter()
        .filter(|f| f.enabled)
        .map(|f| f.name.clone())
        .collect();
    match eval_token_expr(&meta.properties, &enabled_use) {
        Ok(props) => props.contains("live"),
        Err(_) => meta.properties.split_whitespace().any(|t| t == "live"),
    }
}

pub(super) fn build_task_for(node: &ExecNode, data: &SolverData, run_tests: bool) -> BuildTask {
    let repo_meta = find_repo_pkg(&node.action, data);
    let eff_run_tests = should_run_tests_for_action(&node.action, data, run_tests);
    BuildTask {
        cpv: node.action.cpv.clone(),
        slot: full_slot(&node.action.slot, node.action.subslot.as_deref()),
        ebuild_path: node.action.ebuild_path.clone().unwrap_or_default(),
        repo: node.action.repo.clone(),
        defined_phases: node.action.defined_phases.clone(),
        run_tests: eff_run_tests,
        test_meta_precomputed: repo_meta.is_some(),
        replacing_versions: replacing_versions_for(&node.action, &data.vdb),
        in_system: node.action.in_system,
        is_live: is_live_for_action(&node.action, repo_meta),
    }
}

/// Resolves whether `src_test` should execute for `action` (`E3-06`/`E2-01`):
/// requires effective `FEATURES=test` (or explicit `--test`) AND either
/// `test` enabled in resolved USE flags (when `IUSE` contains `test`) or
/// `test` absent from `IUSE`, with `RESTRICT=test` not blocking tests.
pub(super) fn should_run_tests_for_action(
    action: &PlannedAction,
    data: &SolverData,
    run_tests: bool,
) -> bool {
    let pkg_slot = full_slot(&action.slot, action.subslot.as_deref());
    let pkg_features =
        data.config
            .resolve_pkg_features(&action.cpv, &pkg_slot, action.repo.as_deref());
    let feat_test = if data.config.features.contains("test") && !pkg_features.contains("test") {
        false
    } else {
        run_tests || pkg_features.contains("test")
    };
    if !feat_test {
        return false;
    }

    if let Some(test_flag) = action.use_flags.iter().find(|f| f.name == "test")
        && !test_flag.enabled
    {
        return false;
    }

    let precomputed_use: Option<BTreeSet<String>> = (!action.use_flags.is_empty()).then(|| {
        action
            .use_flags
            .iter()
            .filter(|f| f.enabled)
            .map(|f| f.name.clone())
            .collect()
    });

    if let Some(meta) = find_repo_pkg(action, data) {
        return pkg_test_allowed(
            &data.config,
            &action.cpv,
            &pkg_slot,
            action.repo.as_deref(),
            &meta.eapi,
            &meta.keywords,
            &meta.iuse,
            &meta.restrict,
            &meta.properties,
            precomputed_use.as_ref(),
        );
    }

    true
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

/// Built-in Portage sets with `world_candidate = False` (never recorded into
/// `/var/lib/portage/world_sets` when passed as targets).
const NON_WORLD_CANDIDATE_SETS: &[&str] = &[
    "changed-deps",
    "changed-subslot",
    "deprecated-live-rebuild",
    "downgrade",
    "golang-rebuild",
    "installed",
    "live-rebuild",
    "module-rebuild",
    "preserved-rebuild",
    "profile",
    "rebuilt-binaries",
    "rust-rebuild",
    "security",
    "selected",
    "selected-packages",
    "selected-sets",
    "smart-live-rebuild",
    "system",
    "unavailable",
    "world",
    "x11-module-rebuild",
];

pub(super) fn build_merged_summaries(
    wave: &CompiledWave,
    state: &WaveState,
    oneshot: bool,
    world_targets: &[String],
) -> Vec<MergedSummary> {
    let mut summaries: Vec<MergedSummary> = wave
        .nodes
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
        .collect();

    let any_failed = state
        .reports
        .iter()
        .any(|r| matches!(r, Some(rep) if rep.outcome == ExecItemOutcome::Failed));
    if !oneshot && !summaries.is_empty() && !any_failed {
        let mut seen_sets = Vec::new();
        for target in world_targets {
            let trimmed = target.trim();
            if is_world_candidate_set(trimmed) && !seen_sets.iter().any(|s| s == trimmed) {
                seen_sets.push(trimmed.to_owned());
                summaries.push(MergedSummary {
                    cpv: trimmed.to_owned(),
                    slot: String::new(),
                    record_world: true,
                    world_atom: Some(trimmed.to_owned()),
                });
            }
        }
    }

    summaries
}

fn is_world_candidate_set(target: &str) -> bool {
    let Some(name) = target.strip_prefix('@') else {
        return false;
    };
    !name.is_empty()
        && !name.chars().any(char::is_whitespace)
        && !NON_WORLD_CANDIDATE_SETS.contains(&name)
}

fn matching_world_atom(action: &PlannedAction, targets: &[String]) -> Option<String> {
    let cpv: Cpv = action.cpv.parse().ok()?;
    let slot = full_slot(&action.slot, action.subslot.as_deref())
        .parse::<Slot>()
        .ok();
    for target in targets {
        let trimmed = target.trim();
        if trimmed.is_empty() || trimmed.starts_with('@') || matches!(trimmed, "world" | "system") {
            continue;
        }
        if let Ok(pat) = trimmed.parse::<PackagePattern>() {
            if pat.matches_pkg(&cpv, slot.as_ref(), action.repo.as_deref()) {
                let slot_dep = match &pat {
                    PackagePattern::Exact(atom) => atom.slot.as_ref(),
                    PackagePattern::Wildcard { slot, .. } => slot.as_ref(),
                };
                return Some(format_canonical_world_atom(&cpv, slot_dep));
            }
            continue;
        }
        if let Some(atom) = parse_bare_world_atom(trimmed, &cpv)
            && atom.matches_pkg(&cpv, slot.as_ref(), action.repo.as_deref())
        {
            return Some(format_canonical_world_atom(&cpv, atom.slot.as_ref()));
        }
    }
    None
}

/// Parses a bare (category-less) target such as `ripgrep`, `python:3.13`,
/// `mortis-bin::locez`, or `python:3.13::gentoo` against `cpv`'s category via
/// `mortis-pms`'s authoritative `DepAtom` grammar.
fn parse_bare_world_atom(trimmed: &str, cpv: &Cpv) -> Option<DepAtom> {
    if trimmed.starts_with(['@', '!', '=', '<', '>', '~']) {
        return None;
    }
    let split_at = trimmed.find([':', '[']).unwrap_or(trimmed.len());
    let (pkg_name, suffix) = trimmed.split_at(split_at);
    if pkg_name.is_empty() || pkg_name.contains('/') || pkg_name != cpv.package {
        return None;
    }
    let candidate = format!("{}/{pkg_name}{suffix}", cpv.category);
    let atom: DepAtom = candidate.parse().ok()?;
    (atom.cpn.package == pkg_name).then_some(atom)
}

/// Formats the canonical `@world` atom (`cat/pkg` or `cat/pkg:slot`).
fn format_canonical_world_atom(cpv: &Cpv, slot_dep: Option<&SlotDep>) -> String {
    match slot_dep.and_then(SlotDep::slot) {
        Some(slot) => format!("{}:{slot}", cpv.cp()),
        None => cpv.cp(),
    }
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
                build_elapsed_ms: None,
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
        elogs: Vec::new(),
        protected_files: Vec::new(),
        preserved_libs: Vec::new(),
        world_notices: Vec::new(),
        recorded_world: Vec::new(),
        deselected_world: Vec::new(),
    }
}

pub(super) fn jobserver_capacity(
    data: &SolverData,
    host_probe: &dyn HostProbe,
    tmpdir: &Path,
) -> usize {
    let eff_cores = host_probe.probe(tmpdir).total_cores.max(1);
    match data.config.var("MAKEOPTS").and_then(parse_jobs_flag) {
        Some(makeopts_jobs) => makeopts_jobs.min(eff_cores).max(1),
        None => eff_cores,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mortis_plan::ChangeKind;

    fn sample_action(cpv: &str, slot: &str, repo: Option<&str>) -> PlannedAction {
        PlannedAction {
            kind: ActionKind::Ebuild,
            change: ChangeKind::New,
            cpv: cpv.to_owned(),
            old_cpv: None,
            old_repo: None,
            slot: slot.to_owned(),
            subslot: None,
            repo: repo.map(str::to_owned),
            binhost: None,
            is_remote_binpkg: false,
            build_id: None,
            use_flags: Vec::new(),
            download_size: 0,
            keyword_tag: None,
            in_world: false,
            in_system: false,
            defined_phases: Vec::new(),
            ebuild_path: None,
            deps: Vec::new(),
        }
    }

    #[test]
    fn matching_world_atom_handles_bare_names_slots_repos_and_sets() {
        let rg = sample_action("sys-apps/ripgrep-14.1.1", "0", Some("gentoo"));
        assert_eq!(
            matching_world_atom(&rg, &["ripgrep".into()]).as_deref(),
            Some("sys-apps/ripgrep")
        );
        assert_eq!(
            matching_world_atom(&rg, &["ripgrep::gentoo".into()]).as_deref(),
            Some("sys-apps/ripgrep")
        );
        assert_eq!(matching_world_atom(&rg, &["ripgrep::locez".into()]), None);

        let py313 = sample_action("dev-lang/python-3.13.1", "3.13", Some("gentoo"));
        let py312 = sample_action("dev-lang/python-3.12.8", "3.12", Some("gentoo"));
        assert_eq!(
            matching_world_atom(&py313, &["python:3.13".into()]).as_deref(),
            Some("dev-lang/python:3.13")
        );
        assert_eq!(matching_world_atom(&py312, &["python:3.13".into()]), None);
        assert_eq!(
            matching_world_atom(&py313, &["python:3.13::gentoo".into()]).as_deref(),
            Some("dev-lang/python:3.13")
        );
        assert_eq!(
            matching_world_atom(&py313, &["python:3.13::locez".into()]),
            None
        );

        let mortis_bin = sample_action("app-portage/mortis-bin-0.5.0", "0", Some("locez"));
        assert_eq!(
            matching_world_atom(&mortis_bin, &["mortis-bin::locez".into()]).as_deref(),
            Some("app-portage/mortis-bin")
        );
        assert_eq!(
            matching_world_atom(&mortis_bin, &["app-portage/mortis-bin::locez".into()]).as_deref(),
            Some("app-portage/mortis-bin")
        );

        // Sets and bare "world"/"system" aliases must never be recorded as packages.
        let world_pkg = sample_action("app-misc/world-1.0", "0", Some("gentoo"));
        let sys_pkg = sample_action("app-misc/system-1.0", "0", Some("gentoo"));
        let set_targets = vec![
            "@world".into(),
            "@system".into(),
            "@custom".into(),
            "world".into(),
            "system".into(),
        ];
        assert_eq!(matching_world_atom(&world_pkg, &set_targets), None);
        assert_eq!(matching_world_atom(&sys_pkg, &set_targets), None);
        // Full `cat/pkg` atoms continue matching and canonicalizing cleanly.
        assert_eq!(
            matching_world_atom(&rg, &["=sys-apps/ripgrep-14.1.1".into()]).as_deref(),
            Some("sys-apps/ripgrep")
        );
        assert_eq!(
            matching_world_atom(&py313, &["dev-lang/python:3.13".into()]).as_deref(),
            Some("dev-lang/python:3.13")
        );
    }

    #[test]
    fn e3_06_should_run_tests_for_action_honors_use_flags_restrict_and_env_precedence() {
        use mortis_plan::UseFlagState;
        use mortis_pms::parse_iuse;
        use mortis_store::cache::{RepoIndex, RepoPkg};
        use mortis_store::config::PortageConfig;
        use mortis_store::packages::BinpkgIndex;

        let mut cfg = PortageConfig::default();
        cfg.make_conf.insert("FEATURES".into(), "test".into());
        cfg.features.insert("test".into());
        let repo_pkg = |cpv_s: &str, iuse_s: &str, restrict_s: &str| {
            let cpv: Cpv = cpv_s.parse().unwrap();
            RepoPkg {
                cpn: cpv.cpn(),
                cpv,
                repo: "gentoo".into(),
                eapi: "8".into(),
                slot: Slot {
                    slot: "0".into(),
                    subslot: None,
                },
                keywords: Vec::new(),
                iuse: parse_iuse(iuse_s).unwrap(),
                depend: String::new(),
                rdepend: String::new(),
                bdepend: String::new(),
                idepend: String::new(),
                pdepend: String::new(),
                src_uri: String::new(),
                license: String::new(),
                description: String::new(),
                homepage: String::new(),
                required_use: String::new(),
                restrict: restrict_s.into(),
                properties: String::new(),
                defined_phases: vec!["test".into()],
                ebuild_md5: None,
            }
        };
        let data = SolverData {
            config: cfg,
            repos: RepoIndex::from_packages(vec![
                repo_pkg("app-misc/with-iuse-1.0", "test", ""),
                repo_pkg("app-misc/restricted-1.0", "", "test"),
                repo_pkg("app-misc/plain-1.0", "ssl", ""),
            ]),
            vdb: VdbIndex::default(),
            binpkgs: BinpkgIndex::default(),
        };

        // 1. IUSE=test disabled in resolved action.use_flags -> MUST NOT run test phase.
        let mut disabled = sample_action("app-misc/with-iuse-1.0", "0", Some("gentoo"));
        disabled.use_flags.push(UseFlagState {
            name: "test".into(),
            enabled: false,
            changed: false,
            added: false,
            removed: false,
            forced: false,
            masked: true,
        });
        assert!(!should_run_tests_for_action(&disabled, &data, true));

        // 2. IUSE=test enabled -> runs test phase.
        disabled.use_flags[0].enabled = true;
        disabled.use_flags[0].masked = false;
        assert!(should_run_tests_for_action(&disabled, &data, true));

        // 3. RESTRICT=test without ALLOW_TEST -> MUST NOT run test phase.
        let restricted = sample_action("app-misc/restricted-1.0", "0", Some("gentoo"));
        assert!(!should_run_tests_for_action(&restricted, &data, true));

        // 4. Package lacking IUSE=test and RESTRICT=test -> runs test phase under FEATURES=test.
        let plain = sample_action("app-misc/plain-1.0", "0", Some("gentoo"));
        assert!(should_run_tests_for_action(&plain, &data, true));
    }

    #[test]
    fn par4_par7_build_task_for_propagates_precomputed_test_meta_and_is_live() {
        use mortis_plan::UseFlagState;
        use mortis_pms::parse_iuse;
        use mortis_store::cache::{RepoIndex, RepoPkg};
        use mortis_store::config::PortageConfig;
        use mortis_store::packages::BinpkgIndex;

        let mut cfg = PortageConfig::default();
        cfg.make_conf.insert("FEATURES".into(), "test".into());
        cfg.features.insert("test".into());

        let mk_pkg = |cpv_s: &str, iuse_s: &str, restrict_s: &str, props_s: &str| {
            let cpv: Cpv = cpv_s.parse().unwrap();
            RepoPkg {
                cpn: cpv.cpn(),
                cpv,
                repo: "gentoo".into(),
                eapi: "8".into(),
                slot: Slot {
                    slot: "0".into(),
                    subslot: None,
                },
                keywords: Vec::new(),
                iuse: parse_iuse(iuse_s).unwrap(),
                depend: String::new(),
                rdepend: String::new(),
                bdepend: String::new(),
                idepend: String::new(),
                pdepend: String::new(),
                src_uri: String::new(),
                license: String::new(),
                description: String::new(),
                homepage: String::new(),
                required_use: String::new(),
                restrict: restrict_s.into(),
                properties: props_s.into(),
                defined_phases: vec!["compile".into(), "test".into(), "install".into()],
                ebuild_md5: None,
            }
        };

        let data = SolverData {
            config: cfg,
            repos: RepoIndex::from_packages(vec![
                mk_pkg(
                    "gnome-base/dconf-0.49.0",
                    "gtk-doc test",
                    "!test? ( test )",
                    "",
                ),
                mk_pkg("app-misc/live-9999", "", "", "live"),
                mk_pkg("app-misc/condlive-1.0", "git", "", "git? ( live )"),
            ]),
            vdb: VdbIndex::default(),
            binpkgs: BinpkgIndex::default(),
        };

        let mk_node = |action: PlannedAction| ExecNode {
            index: 0,
            action,
            barrier: false,
            build_prereqs: BTreeSet::new(),
            merge_prereqs: BTreeSet::new(),
            hard_blocker_owners: BTreeSet::new(),
            dependents: BTreeSet::new(),
            local_binpkg_path: None,
            binhost: None,
            priority: crate::plan_dag::NodePriority {
                profile: crate::admission::PackageProfile {
                    tier: crate::admission::PackageTier::Standard,
                    tool_kind: crate::admission::BuildToolKind::FifoMake,
                    peak_ram_bytes: 1024 * 1024 * 1024,
                    per_thread_ram_bytes: 384 * 1024 * 1024,
                    link_headroom_bytes: 256 * 1024 * 1024,
                    tmp_est_bytes: 256 * 1024 * 1024,
                    est_work: 8,
                },
                cp_len: 8,
                descendants: 0,
                unblocks_barrier: false,
                max_dep_cp_len: 0,
                direct_build_deps: 0,
            },
        };

        // PAR-4: hydrated `dconf` with eclass `IUSE=test` sets `run_tests=true, test_meta_precomputed=true`.
        let mut dconf_act = sample_action("gnome-base/dconf-0.49.0", "0", Some("gentoo"));
        dconf_act.use_flags.push(UseFlagState {
            name: "test".into(),
            enabled: true,
            changed: false,
            added: false,
            removed: false,
            forced: false,
            masked: false,
        });
        let dconf_task = build_task_for(&mk_node(dconf_act), &data, true);
        assert!(dconf_task.run_tests);
        assert!(dconf_task.test_meta_precomputed);
        assert!(!dconf_task.is_live);

        // PAR-7: `PROPERTIES="live"` sets `is_live = true`.
        let live_task = build_task_for(
            &mk_node(sample_action("app-misc/live-9999", "0", Some("gentoo"))),
            &data,
            false,
        );
        assert!(live_task.is_live);

        // PAR-7: USE-conditional `PROPERTIES="git? ( live )"` respects enabled USE flags.
        let mut cond_act = sample_action("app-misc/condlive-1.0", "0", Some("gentoo"));
        assert!(!build_task_for(&mk_node(cond_act.clone()), &data, false).is_live);
        cond_act.use_flags.push(UseFlagState {
            name: "git".into(),
            enabled: true,
            changed: false,
            added: false,
            removed: false,
            forced: false,
            masked: false,
        });
        assert!(build_task_for(&mk_node(cond_act), &data, false).is_live);
    }

    #[test]
    fn env1_full_slot_and_world_atom_preserve_subslot() {
        assert_eq!(full_slot("0", Some("3")), "0/3");
        assert_eq!(full_slot("0", Some("0")), "0/0");
        assert_eq!(full_slot("0", None), "0");
        assert_eq!(full_slot("0", Some("")), "0");
        assert_eq!(full_slot("0/3", Some("3")), "0/3");
        assert_eq!(full_slot("0/3", None), "0/3");
        assert_eq!(full_slot("", Some("3")), "");

        let mut act3 = sample_action("cat/sub-1.0", "0", Some("gentoo"));
        act3.subslot = Some("3".into());
        let mut act4 = sample_action("cat/sub-2.0", "0", Some("gentoo"));
        act4.subslot = Some("4".into());
        assert_eq!(
            matching_world_atom(&act3, &["cat/sub:0/3".into()]).as_deref(),
            Some("cat/sub:0")
        );
        assert_eq!(matching_world_atom(&act4, &["cat/sub:0/3".into()]), None);
    }
}
