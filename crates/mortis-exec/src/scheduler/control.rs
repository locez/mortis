//! Per-wave dynamic build control (`WaveControl`): owns macro admission,
//! [`JobserverVault`], asymmetric [`AimdState`], per-mount `PORTAGE_TMPDIR`
//! delta tracking, [`ProcessTreeSampler`], and Phase-3 [`BuildProfileStore`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use mortis_pms::Cpv;
use mortis_solver::SolverData;
use tokio::sync::watch;

use crate::admission::{
    ActiveBuilds, AdmissionConfig, AdmissionController, AdmissionDecision, AdmissionReason,
    AimdState, BuildProfileStore, HostMetrics, HostProbe, MountKey, PackageProfile, PackageTier,
    ParallelismMode, ProcessTreeSampler, existing_caps_for_pkg, portage_tmpdir_override,
    sandbox_write_for_pkg_os,
};
use crate::jobserver::{FifoJobserver, JobserverVault};
use crate::plan_dag::CompiledWave;
use crate::runner_env::parse_portage_niceness;
use crate::seam::{BuildEnv, BuildRuntimeHandle, ExecEvent, ExecEventSink, full_slot};

use super::state::{WaveState, collect_build_candidates, emit};

const HIDEPID_DECAY_START_MS: u64 = 5_000;
const HIDEPID_DECAY_END_MS: u64 = 20_000;

#[derive(Debug, Default, Clone, Copy)]
struct MountTmpState {
    baseline_used: u64,
    last_used: u64,
}

#[derive(Debug)]
struct ActiveBuildEntry {
    profile: PackageProfile,
    mount_key: MountKey,
    using_fifo: bool,
    static_reserved: usize,
    started_at: Instant,
    runtime: Arc<BuildRuntimeHandle>,
    cancel_tx: watch::Sender<bool>,
    live_anon_bytes: u64,
    live_rss_matched: bool,
    peak_ram_bytes: u64,
    peak_tmp_bytes: u64,
}

/// Newly admitted build ready for [`super::Scheduler`] to spawn.
pub(super) struct AdmittedBuild {
    pub(super) index: usize,
    pub(super) build_env: BuildEnv,
    pub(super) runtime: Arc<BuildRuntimeHandle>,
    pub(super) cancel_rx: watch::Receiver<bool>,
}

/// Per-wave closed-loop scheduler control engine.
pub(super) struct WaveControl {
    admission: AdmissionController,
    vault: Option<JobserverVault>,
    aimd: AimdState,
    ninja_supports_fifo: bool,
    profiles: BuildProfileStore,
    mounts: BTreeMap<MountKey, MountTmpState>,
    active: BTreeMap<usize, ActiveBuildEntry>,
    last_js_status: Option<(usize, usize)>,
    last_admission: Option<(AdmissionReason, usize)>,
    last_tick: Instant,
}

impl WaveControl {
    pub(super) fn new(
        admission_cfg: AdmissionConfig,
        jobserver: Option<Arc<FifoJobserver>>,
        pool_cap: usize,
        ninja_supports_fifo: bool,
        profiles: BuildProfileStore,
        data: &SolverData,
    ) -> Self {
        let vault = jobserver.and_then(|js| JobserverVault::new(js).ok());
        let builds_niced = data
            .config
            .var("PORTAGE_NICENESS")
            .is_none_or(|raw| parse_portage_niceness(raw).is_some_and(|d| d > 0));
        Self {
            admission: AdmissionController::new(admission_cfg),
            vault,
            aimd: AimdState::new(pool_cap, builds_niced),
            ninja_supports_fifo,
            profiles,
            mounts: BTreeMap::new(),
            active: BTreeMap::new(),
            last_js_status: None,
            last_admission: None,
            last_tick: Instant::now(),
        }
    }

    pub(super) fn admission_config(&self) -> &AdmissionConfig {
        self.admission.config()
    }

    pub(super) fn active_count(&self) -> usize {
        self.active.len()
    }

    pub(super) fn needs_reclaim(&self) -> bool {
        self.vault
            .as_ref()
            .is_some_and(JobserverVault::needs_reclaim)
    }

    pub(super) async fn wait_and_reclaim(&mut self) {
        if let Some(v) = &mut self.vault
            && v.wait_and_reclaim().await.is_err()
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    pub(super) fn last_tick_elapsed(&self, now: Instant) -> Duration {
        now.saturating_duration_since(self.last_tick)
    }

    /// Triggers parallel graceful `SIGTERM` -> `SIGKILL` cancellation on one build.
    pub(super) fn cancel_build(&self, idx: usize) {
        if let Some(entry) = self.active.get(&idx) {
            let _ = entry.cancel_tx.send(true);
        }
    }

    /// Triggers parallel graceful cancellation across all active builds.
    pub(super) fn cancel_all(&self) {
        for entry in self.active.values() {
            let _ = entry.cancel_tx.send(true);
        }
    }

    /// Samples live `/proc` process trees + host/cgroup metrics off the async
    /// executor and runs one closed-loop AIMD tick (only while `active_count() > 0`).
    pub(super) async fn sample_and_tick(
        &mut self,
        host_probe: &Arc<dyn HostProbe>,
        sink: Option<&dyn ExecEventSink>,
    ) {
        if self.active.is_empty() {
            self.last_tick = Instant::now();
            return;
        }
        let pids: Vec<u32> = self
            .active
            .values()
            .filter_map(|e| e.runtime.root_pid())
            .collect();
        let tmpdir = self.admission.config().portage_tmpdir.clone();
        let probe = Arc::clone(host_probe);
        let sampled = tokio::task::spawn_blocking(move || {
            let metrics = probe.probe(&tmpdir);
            let trees = if pids.is_empty() {
                BTreeMap::new()
            } else {
                ProcessTreeSampler.sample_trees(&pids)
            };
            (metrics, trees)
        })
        .await;
        let now = Instant::now();
        self.last_tick = now;
        let Ok((metrics, trees)) = sampled else {
            return;
        };
        if let Some(tmp) = metrics.tmpdir {
            self.observe_mount(tmp.into(), tmp.used_bytes);
        }
        for entry in self.active.values_mut() {
            if let Some(pid) = entry.runtime.root_pid()
                && let Some(mem) = trees.get(&pid)
                && mem.matched_pids > 0
            {
                entry.live_anon_bytes = mem.rss_anon_bytes;
                entry.live_rss_matched = true;
                entry.peak_ram_bytes = entry
                    .peak_ram_bytes
                    .max(mem.rss_anon_bytes.saturating_add(mem.vm_swap_bytes));
            }
        }
        let snap = self.snapshot_active(now);
        let (w_fifo, suspected, unread) = match &self.vault {
            Some(v) => (
                v.active_fifo_workers(snap.fifo_count),
                v.suspected_leak(),
                v.fionread_unread(),
            ),
            None => (None, false, None),
        };
        let out = self.aimd.tick(
            now,
            &snap,
            &metrics,
            w_fifo,
            suspected,
            unread,
            self.admission.config(),
        );
        if let Some(v) = &mut self.vault {
            if out.trigger_drain_to_reseed {
                v.set_drain_to_reseed(true);
            }
            v.reconcile(out.target_slots, snap.fifo_count, snap.non_fifo_reserved);
        }
        if out.changed {
            self.emit_js_status(sink);
        }
    }

    /// Evaluates ready ebuild candidates in critical-path priority order,
    /// clamping AIMD & synchronously pre-draining idle FIFO tokens BEFORE spawn.
    pub(super) async fn admit_ready(
        &mut self,
        data: &SolverData,
        wave: &CompiledWave,
        state: &WaveState,
        host_probe: &Arc<dyn HostProbe>,
        sink: Option<&dyn ExecEventSink>,
    ) -> (Vec<AdmittedBuild>, bool) {
        let max_jobs = self.admission.config().max_jobs.max(1);
        if self.active.len() >= max_jobs {
            self.clear_admission_status(sink);
            return (Vec::new(), false);
        }
        let candidates = collect_build_candidates(wave, state);
        if candidates.is_empty() {
            self.clear_admission_status(sink);
            return (Vec::new(), false);
        }

        let default_tmpdir = self.admission.config().portage_tmpdir.clone();
        let cand_dirs: Vec<(usize, String, PathBuf)> = candidates
            .into_iter()
            .map(|idx| {
                let node = &wave.nodes[idx];
                let slot = full_slot(&node.action.slot, node.action.subslot.as_deref());
                let dir = portage_tmpdir_override(
                    &data.config,
                    &node.action.cpv,
                    &slot,
                    node.action.repo.as_deref(),
                )
                .unwrap_or_else(|| default_tmpdir.clone());
                (idx, slot, dir)
            })
            .collect();
        let unique_dirs: BTreeSet<PathBuf> = cand_dirs.iter().map(|(_, _, d)| d.clone()).collect();
        let probe = Arc::clone(host_probe);
        let metrics_cache: BTreeMap<PathBuf, HostMetrics> =
            tokio::task::spawn_blocking(move || {
                unique_dirs
                    .into_iter()
                    .map(|dir| {
                        let m = probe.probe(&dir);
                        (dir, m)
                    })
                    .collect()
            })
            .await
            .unwrap_or_default();
        let now = Instant::now();

        let mut admitted = Vec::new();
        let mut deferred_by_gate = false;
        let mut cur_throttle: Option<(AdmissionReason, String, usize)> = None;
        let existing_sandbox = std::env::var_os("SANDBOX_WRITE");
        let mut waiting_count = cand_dirs.len();

        for (idx, pkg_slot, pkg_tmpdir) in cand_dirs {
            if self.active.len() >= max_jobs {
                break;
            }
            let node = &wave.nodes[idx];
            let metrics = metrics_cache.get(&pkg_tmpdir).cloned().unwrap_or_default();
            if let Some(tmp) = metrics.tmpdir {
                self.observe_mount(tmp.into(), tmp.used_bytes);
            }
            let snap = self.snapshot_active(now);
            let caps_pkg = existing_caps_for_pkg(
                &data.config,
                &node.action.cpv,
                &pkg_slot,
                node.action.repo.as_deref(),
            );
            let drain = self
                .vault
                .as_ref()
                .is_some_and(JobserverVault::drain_to_reseed);
            let pool_cap = self.aimd.pool_cap();
            match self.admission.evaluate_macro(
                &node.priority.profile,
                &caps_pkg,
                &snap,
                &metrics,
                &mut self.aimd,
                pool_cap,
                self.ninja_supports_fifo,
                self.vault.is_some(),
                drain,
                now,
            ) {
                AdmissionDecision::Admit {
                    can_fifo,
                    admission_headroom,
                    is_tmpfs,
                    mount_key,
                } => {
                    let ready_left = waiting_count;
                    waiting_count = waiting_count.saturating_sub(1);
                    let cold_start = self.active.is_empty();
                    let prof = node.priority.profile;
                    let mut snap_after = snap.clone();
                    snap_after.total += 1;
                    snap_after.max_all_per_thread_bytes = snap_after
                        .max_all_per_thread_bytes
                        .max(prof.per_thread_ram_bytes);
                    if can_fifo {
                        snap_after.fifo_count += 1;
                        snap_after.max_fifo_per_thread_bytes = snap_after
                            .max_fifo_per_thread_bytes
                            .max(prof.per_thread_ram_bytes);
                        snap_after.max_fifo_link_headroom_bytes = snap_after
                            .max_fifo_link_headroom_bytes
                            .max(prof.link_headroom_bytes);
                    } else {
                        snap_after.unmat_ram_bytes = snap_after
                            .unmat_ram_bytes
                            .saturating_add(prof.peak_ram_bytes);
                        snap_after.unmat_non_fifo_ram_bytes = snap_after
                            .unmat_non_fifo_ram_bytes
                            .saturating_add(prof.peak_ram_bytes);
                    }
                    if is_tmpfs {
                        snap_after.unmat_tmpfs_bytes = snap_after
                            .unmat_tmpfs_bytes
                            .saturating_add(prof.tmp_est_bytes);
                    }
                    let heavier_fifo =
                        can_fifo && prof.per_thread_ram_bytes > snap.max_fifo_per_thread_bytes;
                    let (w_fifo, suspected) = match &self.vault {
                        Some(v) => (
                            if heavier_fifo {
                                None
                            } else {
                                v.active_fifo_workers(snap.fifo_count)
                            },
                            v.suspected_leak(),
                        ),
                        None => (None, false),
                    };
                    let target = self.aimd.clamp_for_admission(
                        &snap_after,
                        &metrics,
                        w_fifo,
                        suspected,
                        self.admission.config().safety_margin_bytes,
                        cold_start,
                    );
                    let mode = if can_fifo {
                        let safe_k = AdmissionController::compute_fifo_safe_k(
                            target,
                            snap_after.total,
                            &caps_pkg,
                        );
                        ParallelismMode::FifoShared { safe_k }
                    } else {
                        let jobs = self.admission.compute_static_k(
                            &prof,
                            &caps_pkg,
                            &snap,
                            &metrics,
                            target,
                            admission_headroom,
                            is_tmpfs,
                            ready_left,
                        );
                        ParallelismMode::StaticBounded { jobs }
                    };
                    let merged_sandbox = sandbox_write_for_pkg_os(
                        &data.config,
                        &node.action.cpv,
                        &pkg_slot,
                        node.action.repo.as_deref(),
                        existing_sandbox.as_deref(),
                    );
                    let js_ref = self.vault.as_ref().map(|v| v.jobserver().as_ref());
                    let build_env = self.admission.build_env_os(
                        mode,
                        prof.tool_kind,
                        &caps_pkg,
                        js_ref,
                        self.ninja_supports_fifo,
                        merged_sandbox.as_deref(),
                    );
                    if cold_start {
                        self.last_tick = now;
                    }
                    let using_fifo = build_env.jobserver_fifo.is_some();
                    let static_reserved = if using_fifo {
                        0
                    } else {
                        build_env.parallel_jobs
                    };
                    let runtime = Arc::new(BuildRuntimeHandle::default());
                    let (cancel_tx, cancel_rx) = watch::channel(false);
                    self.active.insert(
                        idx,
                        ActiveBuildEntry {
                            profile: prof,
                            mount_key,
                            using_fifo,
                            static_reserved,
                            started_at: now,
                            runtime: Arc::clone(&runtime),
                            cancel_tx,
                            live_anon_bytes: 0,
                            live_rss_matched: false,
                            peak_ram_bytes: 0,
                            peak_tmp_bytes: 0,
                        },
                    );
                    if self.admission.config().load_average.is_some() {
                        self.aimd.note_load_admitted(now);
                    }
                    // Synchronously pre-drain idle FIFO tokens BEFORE spawning child.
                    let (fifo_n, non_fifo_n) = self.slot_counts();
                    if let Some(v) = &mut self.vault {
                        v.reconcile(self.aimd.target_slots(), fifo_n, non_fifo_n);
                    }
                    self.emit_js_status(sink);
                    admitted.push(AdmittedBuild {
                        index: idx,
                        build_env,
                        runtime,
                        cancel_rx,
                    });
                }
                AdmissionDecision::Deny(reason) => {
                    deferred_by_gate = true;
                    if cur_throttle.is_none()
                        && let Some(text) = self
                            .admission
                            .format_throttle_reason(reason, &snap, &metrics)
                    {
                        cur_throttle = Some((reason, text, 0));
                    }
                    if matches!(
                        reason,
                        AdmissionReason::ConcurrencyLimit
                            | AdmissionReason::PsiPressure
                            | AdmissionReason::IoPsiPressure
                            | AdmissionReason::SwapThrash
                            | AdmissionReason::LoadAverage
                            | AdmissionReason::SlotBudgetSaturated
                    ) {
                        break;
                    }
                }
            }
        }

        if let Some((_, _, ref mut waiting)) = cur_throttle
            && self.active.len() < max_jobs
        {
            *waiting = waiting_count;
        }
        match cur_throttle {
            Some((reason, text, waiting)) if waiting > 0 => {
                if self.last_admission != Some((reason, waiting)) {
                    self.last_admission = Some((reason, waiting));
                    emit(
                        sink,
                        &ExecEvent::AdmissionStatus {
                            reason: Some(&text),
                            waiting,
                        },
                    );
                }
            }
            _ => self.clear_admission_status(sink),
        }
        (admitted, deferred_by_gate)
    }

    /// Releases a finished/aborted build, updates per-mount tmpfs baselines,
    /// records Phase-3 EMA telemetry on success, and reseeds/reconciles FIFO.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn release_build(
        &mut self,
        idx: usize,
        cpv: &str,
        ok: bool,
        signal_exit: bool,
        elapsed_ms: u64,
        sink: Option<&dyn ExecEventSink>,
    ) {
        let Some(entry) = self.active.remove(&idx) else {
            return;
        };
        let sum_after_tmp: u64 = self
            .active
            .values()
            .filter(|e| e.mount_key == entry.mount_key)
            .map(|e| e.profile.tmp_est_bytes)
            .sum();
        let sum_before_tmp = sum_after_tmp.saturating_add(entry.profile.tmp_est_bytes);
        if let Some(m) = self.mounts.get_mut(&entry.mount_key) {
            if sum_after_tmp == 0 {
                m.baseline_used = m.last_used;
            } else if sum_before_tmp > 0 {
                let delta = m.last_used.saturating_sub(m.baseline_used);
                let share = ((u128::from(delta) * u128::from(entry.profile.tmp_est_bytes))
                    / u128::from(sum_before_tmp)) as u64;
                m.baseline_used = m.baseline_used.saturating_add(share).min(m.last_used);
            }
        }
        if ok && let Ok(parsed) = cpv.parse::<Cpv>() {
            self.profiles.record(
                &parsed.cp(),
                entry.peak_ram_bytes,
                elapsed_ms,
                entry.peak_tmp_bytes,
            );
        }
        let (fifo_n, non_fifo_n) = self.slot_counts();
        if let Some(v) = &mut self.vault {
            if entry.using_fifo && (signal_exit || entry.runtime.forced_sigkill()) {
                v.mark_suspected_leak();
            }
            if entry.using_fifo && fifo_n == 0 {
                let _ = v.reseed_when_idle(self.aimd.target_slots());
                if non_fifo_n > 0 {
                    v.reconcile(self.aimd.target_slots(), 0, non_fifo_n);
                }
            } else {
                v.reconcile(self.aimd.target_slots(), fifo_n, non_fifo_n);
            }
        }
        if self.active.is_empty() {
            self.aimd.reset_on_idle();
        }
        self.emit_js_status(sink);
    }

    /// Clears throttle banner and persists dirty Phase-3 EMA build profiles.
    pub(super) fn finish_wave(&mut self, sink: Option<&dyn ExecEventSink>) {
        self.clear_admission_status(sink);
        let _ = self.profiles.save();
    }

    pub(super) fn clear_admission_status(&mut self, sink: Option<&dyn ExecEventSink>) {
        if self.last_admission.take().is_some() {
            emit(
                sink,
                &ExecEvent::AdmissionStatus {
                    reason: None,
                    waiting: 0,
                },
            );
        }
    }

    fn emit_js_status(&mut self, sink: Option<&dyn ExecEventSink>) {
        let Some(v) = &self.vault else { return };
        let status = (self.aimd.target_slots(), v.capacity());
        if self.last_js_status != Some(status) {
            self.last_js_status = Some(status);
            emit(
                sink,
                &ExecEvent::JobserverStatus {
                    target: status.0,
                    capacity: status.1,
                },
            );
        }
    }

    fn slot_counts(&self) -> (usize, usize) {
        let mut fifo = 0usize;
        let mut non_fifo = 0usize;
        for e in self.active.values() {
            if e.using_fifo {
                fifo += 1;
            } else {
                non_fifo = non_fifo.saturating_add(e.static_reserved);
            }
        }
        (fifo, non_fifo)
    }

    fn observe_mount(&mut self, key: MountKey, used_bytes: u64) {
        let mut count_on_mount = 0usize;
        let mut sum_est = 0u64;
        for e in self.active.values().filter(|e| e.mount_key == key) {
            count_on_mount += 1;
            sum_est = sum_est.saturating_add(e.profile.tmp_est_bytes);
        }
        let st = self.mounts.entry(key).or_insert(MountTmpState {
            baseline_used: used_bytes,
            last_used: used_bytes,
        });
        st.last_used = used_bytes;
        if count_on_mount == 0 || used_bytes < st.baseline_used {
            st.baseline_used = used_bytes;
        }
        if count_on_mount > 0 {
            let delta = st.last_used.saturating_sub(st.baseline_used);
            for e in self.active.values_mut().filter(|e| e.mount_key == key) {
                let share = if count_on_mount == 1 || sum_est == 0 {
                    delta
                } else {
                    ((u128::from(delta) * u128::from(e.profile.tmp_est_bytes))
                        / u128::from(sum_est)) as u64
                };
                e.peak_tmp_bytes = e.peak_tmp_bytes.max(share);
            }
        }
    }

    fn snapshot_active(&self, now: Instant) -> ActiveBuilds {
        let mut snap = ActiveBuilds {
            total: self.active.len(),
            live_rss_ok: !self.active.is_empty()
                && self.active.values().any(|e| e.live_rss_matched),
            ..Default::default()
        };
        let mut raw_mount_tmp: BTreeMap<MountKey, u64> = BTreeMap::new();
        for e in self.active.values() {
            let post_compile = e.runtime.phase().is_post_compile();
            let u_ram = if post_compile {
                0
            } else if e.live_rss_matched {
                e.profile.peak_ram_bytes.saturating_sub(e.live_anon_bytes)
            } else {
                hidepid_decayed_reserve(&e.profile, e.started_at, now)
            };
            snap.unmat_ram_bytes = snap.unmat_ram_bytes.saturating_add(u_ram);
            snap.live_total_ram_bytes = snap.live_total_ram_bytes.saturating_add(e.live_anon_bytes);
            if e.using_fifo {
                snap.fifo_count += 1;
                snap.live_fifo_ram_bytes =
                    snap.live_fifo_ram_bytes.saturating_add(e.live_anon_bytes);
                if !post_compile {
                    snap.max_fifo_per_thread_bytes = snap
                        .max_fifo_per_thread_bytes
                        .max(e.profile.per_thread_ram_bytes);
                    snap.max_fifo_link_headroom_bytes = snap
                        .max_fifo_link_headroom_bytes
                        .max(e.profile.link_headroom_bytes);
                }
            } else {
                snap.non_fifo_reserved = snap.non_fifo_reserved.saturating_add(e.static_reserved);
                snap.unmat_non_fifo_ram_bytes = snap.unmat_non_fifo_ram_bytes.saturating_add(u_ram);
            }
            if !post_compile {
                snap.max_all_per_thread_bytes = snap
                    .max_all_per_thread_bytes
                    .max(e.profile.per_thread_ram_bytes);
                match e.profile.tier {
                    PackageTier::Mega => snap.compiling_mega += 1,
                    PackageTier::Heavy => snap.compiling_heavy += 1,
                    PackageTier::Standard | PackageTier::Light => {}
                }
            }
            *raw_mount_tmp.entry(e.mount_key).or_insert(0) += e.profile.tmp_est_bytes;
        }
        for (key, sum_est) in raw_mount_tmp {
            let delta = self
                .mounts
                .get(&key)
                .map_or(0, |m| m.last_used.saturating_sub(m.baseline_used));
            let unmat = sum_est.saturating_sub(delta);
            snap.mount_unmat_tmp.insert(key, unmat);
            if key.is_tmpfs {
                snap.unmat_tmpfs_bytes = snap.unmat_tmpfs_bytes.saturating_add(unmat);
            }
        }
        snap
    }
}

fn hidepid_decayed_reserve(profile: &PackageProfile, started: Instant, now: Instant) -> u64 {
    let elapsed_ms = now.saturating_duration_since(started).as_millis() as u64;
    if elapsed_ms < HIDEPID_DECAY_START_MS {
        return profile.peak_ram_bytes;
    }
    if elapsed_ms >= HIDEPID_DECAY_END_MS {
        return profile.link_headroom_bytes.min(profile.peak_ram_bytes);
    }
    let floor = profile.link_headroom_bytes.min(profile.peak_ram_bytes);
    let span = HIDEPID_DECAY_END_MS - HIDEPID_DECAY_START_MS;
    let rem = HIDEPID_DECAY_END_MS - elapsed_ms;
    let diff = profile.peak_ram_bytes.saturating_sub(floor);
    floor.saturating_add(((u128::from(diff) * u128::from(rem)) / u128::from(span)) as u64)
}
