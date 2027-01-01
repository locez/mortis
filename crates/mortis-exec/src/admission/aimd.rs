//! Deterministic asymmetric AIMD global slot controller & pressure hysteresis.

use std::time::{Duration, Instant};

use super::probe::{CpuStatSample, HostMetrics, PsiSnapshot};
use super::{
    ActiveBuilds, AdmissionConfig, AdmissionReason, GIB, IO_PSI_FULL_HOLD, IO_PSI_FULL_SHRINK, MIB,
    PSI_FULL_HOLD, PSI_SOME_EMERGENCY, PSI_SOME_HOLD, SWAP_IN_RATE_EMERGENCY, SWAP_IN_RATE_HOLD,
    SWAP_IN_RATE_SHRINK, safety_margin_bytes,
};

const EMERGENCY_COOLDOWN: Duration = Duration::from_secs(1);
const SHRINK_COOLDOWN: Duration = Duration::from_millis(1500);
const GROW_INTERVAL: Duration = Duration::from_millis(2500);
const POST_SHRINK_GROW_DELAY: Duration = Duration::from_secs(4);
const POST_SHRINK_ADMIT_HOLD: Duration = Duration::from_secs(3);
const LOAD_RE_ADMIT_PACE: Duration = Duration::from_secs(2);
const LEAK_STARVE_WINDOW: Duration = Duration::from_secs(5);

/// Closed-loop host pressure classification driving asymmetric AIMD control.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum PressureLevel {
    /// All signals quiet; eligible for slow additive grow.
    #[default]
    Green,
    /// Hysteresis deadband; hold current slot target steady.
    Hold,
    /// Moderate pressure; step down slots and pause new admissions.
    YellowShrink,
    /// Severe pressure; halve slots immediately and pause new admissions.
    Emergency,
}

/// Result of one `500ms` closed-loop [`AimdState::tick`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AimdTickOutcome {
    /// Updated global slot budget (`1..=pool_cap`).
    pub target_slots: usize,
    /// True when `target_slots` changed on this tick.
    pub changed: bool,
    /// Current pressure classification.
    pub pressure: PressureLevel,
    /// True when a suspected FIFO leak proved starvation for `>= 5s` (trigger drain-to-reseed).
    pub trigger_drain_to_reseed: bool,
}

/// Deterministic asymmetric AIMD controller + load/foreground hysteresis state.
#[derive(Debug, Clone)]
pub struct AimdState {
    pool_cap: usize,
    target_slots: usize,
    pressure: PressureLevel,
    pressure_reason: Option<AdmissionReason>,
    builds_niced: bool,
    last_tick_at: Option<Instant>,
    last_shrink_at: Option<Instant>,
    last_shrink_was_emergency: bool,
    last_grow_at: Option<Instant>,
    prev_host_psi: Option<PsiSnapshot>,
    prev_cg_psi: Option<PsiSnapshot>,
    prev_io_psi: Option<PsiSnapshot>,
    prev_pswpin: Option<u64>,
    prev_cpu_stat: Option<CpuStatSample>,
    swap_shrink_streak: u8,
    swap_emerg_streak: u8,
    fg_user_ring: [f64; 4],
    fg_user_len: usize,
    fg_user_idx: usize,
    load_paused: bool,
    last_load_admit_at: Option<Instant>,
    starve_since: Option<Instant>,
}

impl AimdState {
    /// Creates an AIMD state bounded by `pool_cap` (`>= 1`).
    pub fn new(pool_cap: usize, builds_niced: bool) -> Self {
        let cap = pool_cap.max(1);
        Self {
            pool_cap: cap,
            target_slots: cap,
            pressure: PressureLevel::Green,
            pressure_reason: None,
            builds_niced,
            last_tick_at: None,
            last_shrink_at: None,
            last_shrink_was_emergency: false,
            last_grow_at: None,
            prev_host_psi: None,
            prev_cg_psi: None,
            prev_io_psi: None,
            prev_pswpin: None,
            prev_cpu_stat: None,
            swap_shrink_streak: 0,
            swap_emerg_streak: 0,
            fg_user_ring: [0.0; 4],
            fg_user_len: 0,
            fg_user_idx: 0,
            load_paused: false,
            last_load_admit_at: None,
            starve_since: None,
        }
    }

    /// Active global slot target (`1..=pool_cap`).
    pub fn target_slots(&self) -> usize {
        self.target_slots
    }

    /// Wave-scoped FIFO pool upper ceiling.
    pub fn pool_cap(&self) -> usize {
        self.pool_cap
    }

    /// Current closed-loop pressure level.
    pub fn pressure(&self) -> PressureLevel {
        self.pressure
    }

    /// Clears transient pressure and `/proc` delta baselines when active builds drop to 0.
    pub fn reset_on_idle(&mut self) {
        self.pressure = PressureLevel::Green;
        self.pressure_reason = None;
        self.last_tick_at = None;
        self.prev_host_psi = None;
        self.prev_cg_psi = None;
        self.prev_io_psi = None;
        self.prev_pswpin = None;
        self.prev_cpu_stat = None;
        self.swap_shrink_streak = 0;
        self.swap_emerg_streak = 0;
        self.fg_user_len = 0;
        self.fg_user_idx = 0;
        self.starve_since = None;
    }

    /// Returns a pause reason when closed-loop pressure or post-shrink hold
    /// should defer new macro admissions.
    pub fn admission_pause_reason(&self, now: Instant) -> Option<AdmissionReason> {
        match self.pressure {
            PressureLevel::Emergency | PressureLevel::YellowShrink => {
                Some(self.pressure_reason.unwrap_or(AdmissionReason::PsiPressure))
            }
            PressureLevel::Hold => self
                .last_shrink_at
                .filter(|&t| now.saturating_duration_since(t) < POST_SHRINK_ADMIT_HOLD)
                .map(|_| self.pressure_reason.unwrap_or(AdmissionReason::LowMemory)),
            PressureLevel::Green => None,
        }
    }

    /// Evaluates opt-in `--load-average` with 10% hysteresis and 2s re-admission pacing.
    pub fn check_load_average(&mut self, limit: f64, load_1m: f64, now: Instant) -> bool {
        if load_1m > limit {
            self.load_paused = true;
            return false;
        }
        if self.load_paused {
            if load_1m > limit * 0.90 {
                return false;
            }
            self.load_paused = false;
        }
        if load_1m > limit * 0.75
            && let Some(last) = self.last_load_admit_at
            && now.saturating_duration_since(last) < LOAD_RE_ADMIT_PACE
        {
            return false;
        }
        true
    }

    /// Records a build admission timestamp for `--load-average` pacing.
    pub fn note_load_admitted(&mut self, now: Instant) {
        self.last_load_admit_at = Some(now);
    }

    /// Computes foreground non-nice CPU courtesy ceiling (`C_eff` when idle,
    /// under cgroup CPU quotas, or when builds run at `nice <= 0`).
    pub fn cpu_courtesy_ceiling(&self, metrics: &HostMetrics) -> usize {
        let c_eff = metrics.total_cores.max(1);
        if !self.builds_niced
            || metrics.cgroup_cpu_constrained
            || c_eff < 4
            || self.fg_user_len == 0
        {
            return c_eff;
        }
        let avg_fg =
            self.fg_user_ring[..self.fg_user_len].iter().sum::<f64>() / (self.fg_user_len as f64);
        if avg_fg >= 35.0 {
            let fg_cores = ((c_eff as f64) * avg_fg / 100.0).ceil() as usize;
            c_eff.saturating_sub(fg_cores / 2).max(c_eff / 2).max(1)
        } else {
            c_eff
        }
    }

    /// Computes the separated predictive RAM slot ceiling `S_ram_ceiling`.
    pub fn compute_ram_ceiling(
        &self,
        active: &ActiveBuilds,
        metrics: &HostMetrics,
        w_fifo: Option<usize>,
        suspected_leak: bool,
        safety_override: Option<u64>,
    ) -> usize {
        let Some(mem) = metrics.mem else {
            return self.pool_cap;
        };
        let margin = safety_override.unwrap_or_else(|| safety_margin_bytes(mem.total_bytes));
        if active.fifo_count > 0 {
            let w_ff = active.max_fifo_per_thread_bytes.max(128 * MIB);
            let base_pool = mem
                .available_bytes
                .saturating_add(active.live_fifo_ram_bytes)
                .saturating_sub(margin)
                .saturating_sub(active.unmat_non_fifo_ram_bytes);
            let tmpfs_res = active.unmat_tmpfs_bytes.min(base_pool / 2);
            let link_guard = active
                .max_fifo_link_headroom_bytes
                .saturating_sub(margin)
                .min(base_pool / 3);
            let r_pool_fifo = base_pool
                .saturating_sub(tmpfs_res)
                .saturating_sub(link_guard);
            let w_eff = if active.live_rss_ok
                && !suspected_leak
                && let Some(w) = w_fifo.filter(|&n| n >= 2)
            {
                let w_obs = (active.live_fifo_ram_bytes / (w as u64)).clamp(128 * MIB, 4 * GIB);
                (w_ff / 2).max(w_obs)
            } else {
                w_ff
            };
            let fifo_ceil = (r_pool_fifo / w_eff.max(1)).clamp(1, self.pool_cap as u64) as usize;
            fifo_ceil
                .saturating_add(active.non_fifo_reserved)
                .min(self.pool_cap)
                .max(1)
        } else {
            let w_all = active.max_all_per_thread_bytes.max(256 * MIB);
            let base_pool = mem
                .available_bytes
                .saturating_add(active.live_total_ram_bytes)
                .saturating_sub(margin);
            let tmpfs_res = active.unmat_tmpfs_bytes.min(base_pool / 2);
            let r_pool = base_pool.saturating_sub(tmpfs_res);
            (r_pool / w_all).clamp(1, self.pool_cap as u64) as usize
        }
    }

    /// Initializes `target_slots` on cold wave start (`0 -> 1`) or immediately
    /// clamps downward when a heavier tier enters.
    pub fn clamp_for_admission(
        &mut self,
        active_after: &ActiveBuilds,
        metrics: &HostMetrics,
        w_fifo: Option<usize>,
        suspected_leak: bool,
        safety_override: Option<u64>,
        cold_start: bool,
    ) -> usize {
        let s_ram = self.compute_ram_ceiling(
            active_after,
            metrics,
            w_fifo,
            suspected_leak,
            safety_override,
        );
        let s_cpu = self.cpu_courtesy_ceiling(metrics);
        let cap = s_ram.min(s_cpu).min(self.pool_cap).max(1);
        self.target_slots = if cold_start {
            cap
        } else {
            self.target_slots.min(cap).max(1)
        };
        self.target_slots
    }

    /// Executes one closed-loop AIMD control tick (pure `R_live = M_avail`,
    /// fast `Δtotal_us` PSI + `avg10`, `Δpswpin`, `io_psi`, foreground CPU,
    /// and `suspected_leak` starvation detection).
    #[allow(clippy::too_many_arguments)]
    pub fn tick(
        &mut self,
        now: Instant,
        active: &ActiveBuilds,
        metrics: &HostMetrics,
        w_fifo: Option<usize>,
        suspected_leak: bool,
        fionread_unread: Option<usize>,
        config: &AdmissionConfig,
    ) -> AimdTickOutcome {
        let dt = self
            .last_tick_at
            .map(|prev| now.saturating_duration_since(prev))
            .unwrap_or(Duration::ZERO);
        let (dt_us, dt_secs) = (dt.as_micros() as f64, dt.as_secs_f64());

        let (h_some_fast, h_full_fast) = fast_psi_pct(self.prev_host_psi, metrics.psi, dt_us);
        let (c_some_fast, c_full_fast) =
            fast_psi_pct(self.prev_cg_psi, metrics.cgroup_mem_psi, dt_us);
        let (mem_some_fast, mem_full_fast) =
            (h_some_fast.max(c_some_fast), h_full_fast.max(c_full_fast));
        let (mem_some_avg, mem_full_avg) = max_mem_psi_avg10(metrics);
        let (_, io_full_fast) = fast_psi_pct(self.prev_io_psi, metrics.io_psi, dt_us);
        let io_full_avg = metrics.io_psi.map_or(0.0, |p| p.full_avg10);

        let swap_rate = match (self.prev_pswpin, metrics.vmstat_pswpin) {
            (Some(prev), Some(cur)) if dt_secs >= 0.05 => cur.saturating_sub(prev) as f64 / dt_secs,
            _ => 0.0,
        };
        if swap_rate >= SWAP_IN_RATE_EMERGENCY {
            self.swap_emerg_streak = self.swap_emerg_streak.saturating_add(1);
            self.swap_shrink_streak = self.swap_shrink_streak.saturating_add(1);
        } else if swap_rate >= SWAP_IN_RATE_SHRINK {
            self.swap_emerg_streak = 0;
            self.swap_shrink_streak = self.swap_shrink_streak.saturating_add(1);
        } else {
            self.swap_emerg_streak = 0;
            self.swap_shrink_streak = 0;
        }

        let mut build_cpu_pct = None;
        if let (Some(prev), Some(cur)) = (self.prev_cpu_stat, metrics.cpu_stat) {
            if let Some(fg) = cur.user_pct_since(prev) {
                self.fg_user_ring[self.fg_user_idx] = fg;
                self.fg_user_idx = (self.fg_user_idx + 1) % self.fg_user_ring.len();
                self.fg_user_len = (self.fg_user_len + 1).min(self.fg_user_ring.len());
            }
            build_cpu_pct = if self.builds_niced {
                cur.nice_pct_since(prev)
            } else {
                cur.pct_since(prev)
            };
        }

        self.last_tick_at = Some(now);
        self.prev_host_psi = metrics.psi;
        self.prev_cg_psi = metrics.cgroup_mem_psi;
        self.prev_io_psi = metrics.io_psi;
        self.prev_pswpin = metrics.vmstat_pswpin;
        self.prev_cpu_stat = metrics.cpu_stat;

        let (margin, r_live) = match metrics.mem {
            Some(m) => (
                config
                    .safety_margin_bytes
                    .unwrap_or_else(|| safety_margin_bytes(m.total_bytes)),
                Some(m.available_bytes),
            ),
            None => (0, None),
        };
        let w_ff = active
            .max_fifo_per_thread_bytes
            .max(active.max_all_per_thread_bytes)
            .max(256 * MIB);

        let emerg_psi = mem_full_fast >= config.psi_full_threshold
            || mem_full_avg >= config.psi_full_threshold
            || mem_some_fast >= PSI_SOME_EMERGENCY;
        let emerg_ram = r_live.is_some_and(|r| r < (margin.saturating_mul(3)) / 4);
        let emerg_swap = self.swap_emerg_streak >= 2;
        let mem_shrink_psi = mem_some_fast >= config.psi_some_threshold
            || mem_some_avg >= config.psi_some_threshold
            || mem_full_fast >= PSI_FULL_HOLD;
        let io_shrink_psi = io_full_fast >= IO_PSI_FULL_SHRINK || io_full_avg >= IO_PSI_FULL_SHRINK;
        let shrink_psi = mem_shrink_psi || io_shrink_psi;
        let shrink_ram = r_live.is_some_and(|r| r < margin);
        let shrink_swap = self.swap_shrink_streak >= 2;
        let hold = mem_some_avg >= PSI_SOME_HOLD
            || mem_full_avg >= PSI_FULL_HOLD
            || io_full_avg >= IO_PSI_FULL_HOLD
            || r_live.is_some_and(|r| r < margin.saturating_add(w_ff))
            || swap_rate >= SWAP_IN_RATE_HOLD;

        let (level, reason) = if emerg_psi || emerg_ram || emerg_swap {
            (
                PressureLevel::Emergency,
                Some(pick_reason(emerg_swap, emerg_ram, false)),
            )
        } else if shrink_psi || shrink_ram || shrink_swap {
            (
                PressureLevel::YellowShrink,
                Some(pick_reason(
                    shrink_swap,
                    shrink_ram,
                    !mem_shrink_psi && io_shrink_psi,
                )),
            )
        } else if hold {
            (PressureLevel::Hold, self.pressure_reason)
        } else {
            (PressureLevel::Green, None)
        };
        self.pressure = level;
        if reason.is_some() {
            self.pressure_reason = reason;
        } else if level == PressureLevel::Green {
            self.pressure_reason = None;
        }

        let prev_target = self.target_slots;
        let s_cpu = self.cpu_courtesy_ceiling(metrics);
        let s_ram = self.compute_ram_ceiling(
            active,
            metrics,
            w_fifo,
            suspected_leak,
            config.safety_margin_bytes,
        );
        let ceiling = s_ram.min(s_cpu).min(self.pool_cap).max(1);
        match level {
            PressureLevel::Emergency => {
                if !self.last_shrink_was_emergency
                    || self
                        .last_shrink_at
                        .is_none_or(|t| now.saturating_duration_since(t) >= EMERGENCY_COOLDOWN)
                {
                    self.target_slots = (self.target_slots / 2).max(1);
                    self.last_shrink_at = Some(now);
                    self.last_shrink_was_emergency = true;
                }
            }
            PressureLevel::YellowShrink => {
                if self
                    .last_shrink_at
                    .is_none_or(|t| now.saturating_duration_since(t) >= SHRINK_COOLDOWN)
                {
                    let step = (self.target_slots / 6).max(1);
                    self.target_slots = self.target_slots.saturating_sub(step).max(1);
                    self.last_shrink_at = Some(now);
                    self.last_shrink_was_emergency = false;
                }
            }
            PressureLevel::Hold => {
                self.target_slots = self.target_slots.min(s_cpu).max(1);
            }
            PressureLevel::Green => {
                self.target_slots = self.target_slots.min(s_cpu).max(1);
                let shrink_ok = self
                    .last_shrink_at
                    .is_none_or(|t| now.saturating_duration_since(t) >= POST_SHRINK_GROW_DELAY);
                let grow_ok = self
                    .last_grow_at
                    .is_none_or(|t| now.saturating_duration_since(t) >= GROW_INTERVAL);
                let hidepid_ram_ok = active.live_rss_ok
                    || r_live.is_none_or(|r| r >= margin.saturating_add(w_ff.saturating_mul(2)));
                if shrink_ok && grow_ok && hidepid_ram_ok && self.target_slots < ceiling {
                    self.target_slots = (self.target_slots + 1).min(ceiling);
                    self.last_grow_at = Some(now);
                }
            }
        }

        let desired_explicit = self
            .target_slots
            .saturating_sub(active.fifo_count.saturating_add(active.non_fifo_reserved));
        let cpu_starved =
            metrics.cgroup_cpu_constrained || build_cpu_pct.is_none_or(|pct| pct < 50.0);
        let starved = suspected_leak
            && active.fifo_count > 0
            && desired_explicit > 0
            && fionread_unread == Some(0)
            && cpu_starved;
        let trigger_drain_to_reseed = if starved {
            let since = *self.starve_since.get_or_insert(now);
            now.saturating_duration_since(since) >= LEAK_STARVE_WINDOW
        } else {
            self.starve_since = None;
            false
        };

        AimdTickOutcome {
            target_slots: self.target_slots,
            changed: self.target_slots != prev_target,
            pressure: self.pressure,
            trigger_drain_to_reseed,
        }
    }
}

fn pick_reason(swap: bool, ram: bool, io_only: bool) -> AdmissionReason {
    if swap {
        AdmissionReason::SwapThrash
    } else if ram {
        AdmissionReason::LowMemory
    } else if io_only {
        AdmissionReason::IoPsiPressure
    } else {
        AdmissionReason::PsiPressure
    }
}

pub(super) fn max_mem_psi_avg10(metrics: &HostMetrics) -> (f64, f64) {
    let mut some = 0.0f64;
    let mut full = 0.0f64;
    for p in [metrics.psi, metrics.cgroup_mem_psi].into_iter().flatten() {
        some = some.max(p.some_avg10);
        full = full.max(p.full_avg10);
    }
    (some, full)
}

fn fast_psi_pct(prev: Option<PsiSnapshot>, cur: Option<PsiSnapshot>, dt_us: f64) -> (f64, f64) {
    let (Some(p), Some(c)) = (prev, cur) else {
        return (0.0, 0.0);
    };
    if dt_us < 10_000.0 {
        return (0.0, 0.0);
    }
    let some =
        (c.some_total_us.saturating_sub(p.some_total_us) as f64 / dt_us * 100.0).clamp(0.0, 100.0);
    let full =
        (c.full_total_us.saturating_sub(p.full_total_us) as f64 / dt_us * 100.0).clamp(0.0, 100.0);
    (some, full)
}
