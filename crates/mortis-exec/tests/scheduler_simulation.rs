//! Deterministic discrete-event simulation & live-scheduler verification of
//! Scenarios S1–S11 (`locez/mortis#14` redesign).
//!
//! Exercises the real production [`AdmissionController`], [`AimdState`],
//! [`classify_package`], [`JobserverVault`], [`BuildProfileStore`], and
//! [`Scheduler`] with injected synthetic clocks (`Instant` + `Duration`).

mod common;

use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, Instant};

use mortis_exec::admission::linux_sys::{ProcessTreeSampler, read_cgroup_limits_in};
use mortis_exec::admission::{
    ActiveBuilds, AdmissionConfig, AdmissionController, AdmissionDecision, AimdState,
    BuildProfileStore, CheckreqsSpec, CpuStatSample, ExistingCaps, HostMetrics, MemSnapshot,
    MountKey, PackageProfile, PackageTier, PsiSnapshot, TmpdirSnapshot, auto_build_jobs_from,
    classify_package, max_heavy_concurrent, safety_margin_bytes,
};
use mortis_exec::{
    BuildEnv, BuildProfileCache, BuildRunner, BuildRuntimeHandle, BuildTask, FifoJobserver,
    JobserverVault, PortageBuildRunner, PortageRunnerConfig, Scheduler,
};
use mortis_plan::{ActionKind, DepEdgeKind, ExecOptions, PlannedDep};
use mortis_pms::Cpv;
use mortis_store::cache::parse_md5_cache_entry;
use mortis_store::config::PortageConfig;

use common::{GIB, MockMerger, MockRunner, StaticProbe, TraceState, action, base_caps, plan, rt};

const MIB: u64 = 1024 * 1024;

#[derive(Clone)]
struct SimHost {
    cores: usize,
    total_ram: u64,
    base_avail_ram: u64,
    tmpdir_free: u64,
    is_tmpfs: bool,
    max_jobs: usize,
    ninja_supports_fifo: bool,
    hidepid: bool,
    psi_available: bool,
    load_average: Option<f64>,
}

impl SimHost {
    fn new(cores: usize, total_ram: u64, base_avail_ram: u64, max_jobs: usize) -> Self {
        Self {
            cores,
            total_ram,
            base_avail_ram,
            tmpdir_free: 40 * GIB,
            is_tmpfs: false,
            max_jobs,
            ninja_supports_fifo: true,
            hidepid: false,
            psi_available: true,
            load_average: None,
        }
    }

    fn auto(cores: usize, total_ram: u64, base_avail_ram: u64) -> Self {
        let jobs = auto_build_jobs_from(cores, Some(total_ram));
        Self::new(cores, total_ram, base_avail_ram, jobs)
    }

    fn tmpfs(mut self, free: u64) -> Self {
        self.tmpdir_free = free;
        self.is_tmpfs = true;
        self
    }
}

fn fresh_tmp(tag: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("mortis-sim-{tag}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[derive(Clone)]
struct SimPkg {
    cpv: String,
    bdep: String,
    cxxflags: String,
    caps: ExistingCaps,
    work_core_secs: f64,
    max_parallel: usize,
    compile_rss_per_thread: u64,
    link_spike_bytes: u64,
    tmp_bytes: u64,
    cold_start_secs: f64,
    deps: Vec<usize>,
}

impl SimPkg {
    fn new(cpv: &str, work_core_secs: f64, compile_rss_per_thread: u64) -> Self {
        Self {
            cpv: cpv.to_owned(),
            bdep: String::new(),
            cxxflags: String::new(),
            caps: ExistingCaps::default(),
            work_core_secs,
            max_parallel: 32,
            compile_rss_per_thread,
            link_spike_bytes: 0,
            tmp_bytes: 128 * MIB,
            cold_start_secs: 0.0,
            deps: Vec::new(),
        }
    }

    fn bdep(mut self, bdep: &str) -> Self {
        self.bdep = bdep.to_owned();
        self
    }

    fn tmp(mut self, bytes: u64) -> Self {
        self.tmp_bytes = bytes;
        self
    }
}

fn sim_active_snap(
    act: &[ActiveSim],
    host: &SimHost,
    mount_key: MountKey,
    sum_written_tmp: u64,
    now: Instant,
) -> ActiveBuilds {
    let mut s = ActiveBuilds {
        total: act.len(),
        live_rss_ok: !host.hidepid && !act.is_empty(),
        ..Default::default()
    };
    let mut est_tmp = 0u64;
    for a in act {
        let u = if !host.hidepid {
            a.profile.peak_ram_bytes.saturating_sub(a.live_anon)
        } else {
            let el = now.saturating_duration_since(a.started_at).as_millis() as u64;
            let fl = a.profile.link_headroom_bytes.min(a.profile.peak_ram_bytes);
            if el < 5000 {
                a.profile.peak_ram_bytes
            } else if el >= 20000 {
                fl
            } else {
                fl + (a.profile.peak_ram_bytes - fl) * (20000 - el) / 15000
            }
        };
        s.unmat_ram_bytes += u;
        s.live_total_ram_bytes += a.live_anon;
        if a.using_fifo {
            s.fifo_count += 1;
            s.live_fifo_ram_bytes += a.live_anon;
            s.max_fifo_per_thread_bytes = s
                .max_fifo_per_thread_bytes
                .max(a.profile.per_thread_ram_bytes);
            s.max_fifo_link_headroom_bytes = s
                .max_fifo_link_headroom_bytes
                .max(a.profile.link_headroom_bytes);
        } else {
            s.non_fifo_reserved += a.static_k;
            s.unmat_non_fifo_ram_bytes += u;
        }
        s.max_all_per_thread_bytes = s
            .max_all_per_thread_bytes
            .max(a.profile.per_thread_ram_bytes);
        match a.profile.tier {
            PackageTier::Mega => s.compiling_mega += 1,
            PackageTier::Heavy => s.compiling_heavy += 1,
            _ => {}
        }
        est_tmp += a.profile.tmp_est_bytes;
    }
    let unmat_tmp = est_tmp.saturating_sub(sum_written_tmp);
    s.mount_unmat_tmp.insert(mount_key, unmat_tmp);
    if host.is_tmpfs {
        s.unmat_tmpfs_bytes = unmat_tmp;
    }
    s
}

struct ActiveSim {
    pkg_idx: usize,
    profile: PackageProfile,
    using_fifo: bool,
    static_k: usize,
    done_work: f64,
    started_at: Instant,
    live_anon: u64,
    written_tmp: u64,
}

#[derive(Default)]
struct SimSummary {
    all_finished: bool,
    min_mem_avail: u64,
    max_threads_seen: usize,
    avg_parallel_threads: f64,
    tail_threads_max: usize,
    max_concurrent_mega: usize,
    max_concurrent_builds: usize,
    fifo_attached_count: usize,
    fifo_detached_count: usize,
    makespan_secs: f64,
    shrink_events: usize,
    target_history: Vec<(f64, usize)>,
}

struct ExtPerturbation {
    extra_ram_used: Box<dyn Fn(f64) -> u64>,
    psi_fn: Box<dyn Fn(f64, u64) -> Option<PsiSnapshot>>,
    pswpin_fn: Box<dyn Fn(f64) -> Option<u64>>,
}

impl Default for ExtPerturbation {
    fn default() -> Self {
        Self {
            extra_ram_used: Box::new(|_| 0),
            psi_fn: Box::new(|_, _| Some(PsiSnapshot::default())),
            pswpin_fn: Box::new(|_| Some(0)),
        }
    }
}

fn run_sim(host: &SimHost, pkgs: &[SimPkg], ext: ExtPerturbation) -> SimSummary {
    let t0 = Instant::now();
    let ctrl = AdmissionController::new(AdmissionConfig {
        max_jobs: host.max_jobs,
        load_average: host.load_average,
        ..Default::default()
    });
    let mut aimd = AimdState::new(host.cores, true);
    let profiles: Vec<PackageProfile> = pkgs
        .iter()
        .map(|p| {
            let mut cfg = PortageConfig::default();
            if !p.cxxflags.is_empty() {
                cfg.make_conf.insert("CXXFLAGS".into(), p.cxxflags.clone());
            }
            let repo_pkg = p.cpv.parse::<Cpv>().ok().and_then(|cpv| {
                let txt = format!(
                    "EAPI=8\nSLOT=0\nDEFINED_PHASES=compile\nBDEPEND={}\n",
                    p.bdep
                );
                parse_md5_cache_entry(&cpv, "gentoo", &txt).ok()
            });
            classify_package(
                &p.cpv,
                repo_pkg.as_ref(),
                None,
                &cfg,
                CheckreqsSpec::default(),
                None,
            )
        })
        .collect();

    let mut done = vec![false; pkgs.len()];
    let mut active: Vec<ActiveSim> = Vec::new();
    let mount_key = MountKey {
        dev_id: 1,
        is_tmpfs: host.is_tmpfs,
    };
    let mut parallel_samples = Vec::new();
    let mut sum = SimSummary {
        min_mem_avail: host.base_avail_ram,
        ..Default::default()
    };

    for step in 0..1200 {
        let secs = step as f64 * 0.5;
        let now = t0 + Duration::from_millis(step * 500);

        let sum_live_ram: u64 = active.iter().map(|a| a.live_anon).sum();
        let sum_written_tmp: u64 = active.iter().map(|a| a.written_tmp).sum();
        let ext_ram = (ext.extra_ram_used)(secs);
        let mem_avail = host
            .base_avail_ram
            .saturating_sub(ext_ram)
            .saturating_sub(sum_live_ram)
            .saturating_sub(if host.is_tmpfs { sum_written_tmp } else { 0 });
        sum.min_mem_avail = sum.min_mem_avail.min(mem_avail);

        let tmp_free = host.tmpdir_free.saturating_sub(sum_written_tmp);
        let metrics = HostMetrics {
            psi: if host.psi_available {
                (ext.psi_fn)(secs, mem_avail)
            } else {
                None
            },
            mem: Some(MemSnapshot {
                total_bytes: host.total_ram,
                available_bytes: mem_avail,
            }),
            tmpdir: Some(TmpdirSnapshot {
                free_bytes: tmp_free,
                used_bytes: sum_written_tmp,
                dev_id: 1,
                is_tmpfs: host.is_tmpfs,
            }),
            load_avg_1m: Some(1.0),
            vmstat_pswpin: (ext.pswpin_fn)(secs),
            cpu_stat: Some(CpuStatSample {
                user: 0,
                nice: step * 50,
                busy: step * 50,
                total: step * 100,
            }),
            total_cores: host.cores,
            ..Default::default()
        };

        // 1. AIMD control tick while active > 0.
        if !active.is_empty() {
            let snap = sim_active_snap(&active, host, mount_key, sum_written_tmp, now);
            let w_fifo = (snap.fifo_count > 0).then(|| {
                aimd.target_slots()
                    .saturating_sub(snap.non_fifo_reserved)
                    .max(snap.fifo_count)
            });
            let prev = aimd.target_slots();
            let out = aimd.tick(now, &snap, &metrics, w_fifo, false, Some(0), ctrl.config());
            if out.target_slots < prev {
                sum.shrink_events += 1;
            }
            sum.target_history.push((secs, out.target_slots));
        }

        // 2. Admit ready candidates (heavy-first priority).
        let mut ready: Vec<usize> = (0..pkgs.len())
            .filter(|&i| {
                !done[i]
                    && !active.iter().any(|a| a.pkg_idx == i)
                    && pkgs[i].deps.iter().all(|&d| done[d])
            })
            .collect();
        ready.sort_by_key(|&i| (std::cmp::Reverse(profiles[i].est_work), i));
        let mut ready_left = ready.len();
        for idx in ready {
            let snap = sim_active_snap(&active, host, mount_key, sum_written_tmp, now);
            match ctrl.evaluate_macro(
                &profiles[idx],
                &pkgs[idx].caps,
                &snap,
                &metrics,
                &mut aimd,
                host.cores,
                host.ninja_supports_fifo,
                host.cores > 1,
                false,
                now,
            ) {
                AdmissionDecision::Admit {
                    can_fifo,
                    admission_headroom,
                    is_tmpfs,
                    ..
                } => {
                    let cold = active.is_empty();
                    let mut after = snap.clone();
                    after.total += 1;
                    after.max_all_per_thread_bytes = after
                        .max_all_per_thread_bytes
                        .max(profiles[idx].per_thread_ram_bytes);
                    if can_fifo {
                        after.fifo_count += 1;
                        after.max_fifo_per_thread_bytes = after
                            .max_fifo_per_thread_bytes
                            .max(profiles[idx].per_thread_ram_bytes);
                        after.max_fifo_link_headroom_bytes = after
                            .max_fifo_link_headroom_bytes
                            .max(profiles[idx].link_headroom_bytes);
                    }
                    if is_tmpfs {
                        after.unmat_tmpfs_bytes += profiles[idx].tmp_est_bytes;
                    }
                    let target =
                        aimd.clamp_for_admission(&after, &metrics, None, false, None, cold);
                    let static_k = if can_fifo {
                        sum.fifo_attached_count += 1;
                        0
                    } else {
                        sum.fifo_detached_count += 1;
                        ctrl.compute_static_k(
                            &profiles[idx],
                            &pkgs[idx].caps,
                            &snap,
                            &metrics,
                            target,
                            admission_headroom,
                            is_tmpfs,
                            ready_left,
                        )
                    };
                    if host.load_average.is_some() {
                        aimd.note_load_admitted(now);
                    }
                    active.push(ActiveSim {
                        pkg_idx: idx,
                        profile: profiles[idx],
                        using_fifo: can_fifo,
                        static_k,
                        done_work: 0.0,
                        started_at: now,
                        live_anon: 50 * MIB,
                        written_tmp: 0,
                    });
                    ready_left = ready_left.saturating_sub(1);
                }
                AdmissionDecision::Deny(_) => {}
            }
        }

        if active.is_empty() && done.iter().all(|&d| d) {
            sum.makespan_secs = secs;
            break;
        }

        // 3. Distribute threads & advance work by 0.5s.
        let fifo_n = active.iter().filter(|a| a.using_fifo).count();
        let non_fifo_res: usize = active.iter().map(|a| a.static_k).sum();
        let fifo_budget = if fifo_n > 0 {
            aimd.target_slots().saturating_sub(non_fifo_res).max(fifo_n)
        } else {
            0
        };
        let mut step_threads = 0usize;
        let mega_now = active
            .iter()
            .filter(|a| a.profile.tier == PackageTier::Mega)
            .count();
        sum.max_concurrent_mega = sum.max_concurrent_mega.max(mega_now);
        sum.max_concurrent_builds = sum.max_concurrent_builds.max(active.len());

        let mut remaining_fifo = fifo_budget;
        let mut fifo_seen = 0usize;
        for a in &mut active {
            let p = &pkgs[a.pkg_idx];
            let el = now.saturating_duration_since(a.started_at).as_secs_f64();
            let thr = if a.using_fifo {
                let left_fifo = fifo_n.saturating_sub(fifo_seen).max(1);
                fifo_seen += 1;
                let share = remaining_fifo
                    .div_ceil(left_fifo)
                    .min(p.max_parallel)
                    .max(1);
                remaining_fifo = remaining_fifo.saturating_sub(share);
                share
            } else {
                a.static_k.min(p.max_parallel).max(1)
            };
            step_threads += thr;
            if el < p.cold_start_secs {
                a.live_anon = 50 * MIB;
            } else {
                let prog = (a.done_work / p.work_core_secs.max(0.1)).clamp(0.0, 1.0);
                // Link RSS ramps linearly over the final 15% (realistic ~1.5-2s ld/lld curve).
                let link_frac = if prog >= 0.85 {
                    ((prog - 0.85) / 0.10).clamp(0.0, 1.0)
                } else {
                    0.0
                };
                let link = (p.link_spike_bytes as f64 * link_frac) as u64;
                a.live_anon = (thr as u64)
                    .saturating_mul(p.compile_rss_per_thread)
                    .saturating_add(link);
                a.written_tmp = ((p.tmp_bytes as f64) * prog) as u64;
                a.done_work += (thr as f64) * 0.5;
            }
        }
        sum.max_threads_seen = sum.max_threads_seen.max(step_threads);
        if active.len() >= 2 {
            parallel_samples.push(step_threads);
        }
        if active.len() == 1 && done.iter().filter(|&&d| !d).count() == 1 {
            sum.tail_threads_max = sum.tail_threads_max.max(step_threads);
        }
        active.retain(|a| {
            if a.done_work >= pkgs[a.pkg_idx].work_core_secs {
                done[a.pkg_idx] = true;
                false
            } else {
                true
            }
        });
    }

    sum.all_finished = done.iter().all(|&d| d);
    sum.avg_parallel_threads = if parallel_samples.is_empty() {
        sum.max_threads_seen as f64
    } else {
        parallel_samples.iter().sum::<usize>() as f64 / parallel_samples.len() as f64
    };
    sum
}

#[test]
fn s1_issue14_16c_15gib_keeps_fifo_scales_parallel_and_tail_without_oom() {
    let host = SimHost::auto(16, 15_300 * MIB, 8_200 * MIB);
    let mut pkgs = vec![
        SimPkg::new("net-analyzer/wireshark-4.6.10", 160.0, 480 * MIB),
        SimPkg::new("net-p2p/ktorrent-25.04", 90.0, 480 * MIB),
        SimPkg::new("net-p2p/qbittorrent-enhanced-5.0", 90.0, 480 * MIB),
    ];
    for p in &mut pkgs {
        p.bdep = "dev-build/cmake app-alternatives/ninja".into();
        p.caps.make_jobs = Some(16);
    }
    for i in 0..5 {
        let mut dep = SimPkg::new(&format!("dev-libs/lib{i}-1.0"), 20.0, 250 * MIB);
        dep.caps.make_jobs = Some(16);
        pkgs.push(dep);
    }
    let r = run_sim(&host, &pkgs, ExtPerturbation::default());
    assert!(r.all_finished && r.fifo_detached_count == 0 && r.fifo_attached_count == pkgs.len());
    assert!((8.0..=14.0).contains(&r.avg_parallel_threads));
    assert!(r.tail_threads_max >= 6 && r.min_mem_avail >= 1536 * MIB);
}

#[test]
fn s2_ram_starved_many_core_and_s3_cpu_bound_rich_ram() {
    // S2a: 32c / 16 GiB (12 GiB avail), disk, llvm + 8 C++ libs.
    let mut s2a = SimHost::auto(32, 16 * GIB, 12 * GIB);
    s2a.tmpdir_free = 60 * GIB;
    let mut pkgs_a = vec![
        SimPkg::new("llvm-core/llvm-19.1.0", 200.0, 900 * MIB)
            .bdep("dev-build/cmake app-alternatives/ninja"),
    ];
    for i in 0..8 {
        pkgs_a.push(SimPkg::new(
            &format!("dev-libs/cpp{i}-1.0"),
            30.0,
            450 * MIB,
        ));
    }
    let ra = run_sim(&s2a, &pkgs_a, ExtPerturbation::default());
    assert!(ra.all_finished && (6.0..=12.5).contains(&ra.avg_parallel_threads));
    assert!(ra.min_mem_avail >= 2 * GIB);

    // S2b: 64c / 32 GiB (24 GiB avail), 16 GiB tmpfs, 10 Heavy C++/Rust pkgs.
    let s2b = SimHost::auto(64, 32 * GIB, 24 * GIB).tmpfs(16 * GIB);
    let pkgs_b: Vec<SimPkg> = (0..10)
        .map(|i| {
            let p = if i % 2 == 0 {
                SimPkg::new(&format!("sys-apps/rustpkg{i}-1.0"), 80.0, 1024 * MIB)
                    .bdep("virtual/rust")
            } else {
                SimPkg::new(&format!("dev-qt/mod{i}-6.8"), 80.0, 900 * MIB)
            };
            p.tmp(1536 * MIB)
        })
        .collect();
    let rb = run_sim(&s2b, &pkgs_b, ExtPerturbation::default());
    assert!(rb.all_finished && (10.0..=20.0).contains(&rb.avg_parallel_threads));
    assert!(rb.min_mem_avail >= 2 * GIB);

    // S3: 4c / 32 GiB (28 GiB avail), 12 Standard pkgs (Gate 8 bounds slots even with --jobs=8).
    assert!((2..=4).contains(&auto_build_jobs_from(4, Some(32 * GIB))));
    let s3 = SimHost::new(4, 32 * GIB, 28 * GIB, 8);
    let pkgs_c: Vec<SimPkg> = (0..12)
        .map(|i| SimPkg::new(&format!("app-misc/std{i}-1.0"), 16.0, 300 * MIB))
        .collect();
    let rc = run_sim(&s3, &pkgs_c, ExtPerturbation::default());
    assert!(rc.all_finished && rc.max_threads_seen <= 6 && rc.avg_parallel_threads >= 3.5);
    assert_eq!(rc.fifo_detached_count, 0);
}

#[test]
fn s4_workstation_s5_desktop_spike_and_s6_cgroup_v2() {
    // S4: 32c / 128 GiB (110 GiB avail, 64 GiB tmpfs), llvm + rust + qtwebengine + 50 tiny libs.
    let s4 = SimHost::auto(32, 128 * GIB, 110 * GIB).tmpfs(64 * GIB);
    let mut pkgs4 = vec![
        SimPkg::new("llvm-core/llvm-19.1.0", 240.0, 1024 * MIB).tmp(6 * GIB),
        SimPkg::new("dev-lang/rust-1.99.0", 220.0, 1024 * MIB).tmp(6 * GIB),
        SimPkg::new("dev-qt/qtwebengine-6.9.0", 240.0, 1024 * MIB).tmp(6 * GIB),
    ];
    for i in 0..50 {
        pkgs4.push(SimPkg::new(
            &format!("dev-python/tiny{i}-1.0"),
            5.0,
            64 * MIB,
        ));
    }
    let r4 = run_sim(&s4, &pkgs4, ExtPerturbation::default());
    assert!(r4.all_finished && r4.max_concurrent_mega == 2 && r4.avg_parallel_threads >= 27.2);

    // S5: 8c / 16 GiB desktop laptop, browser spikes +3 GiB at t=5s + zram pswpin spike.
    let s5 = SimHost::new(8, 16 * GIB, 10 * GIB, 4).tmpfs(8 * GIB);
    let pkgs5: Vec<SimPkg> = (0..4)
        .map(|i| SimPkg::new(&format!("net-p2p/ktorrent{i}-25.04"), 60.0, 700 * MIB).tmp(GIB))
        .collect();
    let r5 = run_sim(
        &s5,
        &pkgs5,
        ExtPerturbation {
            extra_ram_used: Box::new(|t| if (5.0..15.0).contains(&t) { 3 * GIB } else { 0 }),
            psi_fn: Box::new(|t, _| {
                Some(if (5.0..12.0).contains(&t) {
                    PsiSnapshot {
                        some_avg10: 8.0,
                        full_avg10: 2.5,
                        some_total_us: ((t - 5.0) * 200_000.0) as u64,
                        full_total_us: ((t - 5.0) * 60_000.0) as u64,
                    }
                } else {
                    PsiSnapshot::default()
                })
            }),
            pswpin_fn: Box::new(|t| {
                Some(if (5.0..12.0).contains(&t) {
                    ((t - 5.0) * 2500.0) as u64
                } else {
                    0
                })
            }),
        },
    );
    assert!(r5.all_finished && r5.shrink_events >= 1);
    let before = r5.target_history.iter().find(|x| x.0 >= 4.0).unwrap().1;
    assert!(
        r5.target_history
            .iter()
            .any(|&(t, s)| (5.0..=10.0).contains(&t) && s < before)
    );

    // S6: Cgroup v2 64c / 256 GiB host -> cpu.max=4, memory.max=6 GiB, memory.current=1.5 GiB.
    let dir = fresh_tmp("s6-cg");
    fs::create_dir_all(dir.join("box.slice/leaf")).unwrap();
    fs::write(dir.join("box.slice/cpu.max"), "400000 100000\n").unwrap();
    fs::write(dir.join("box.slice/memory.max"), format!("{}\n", 6 * GIB)).unwrap();
    fs::write(
        dir.join("box.slice/memory.current"),
        format!("{}\n", 1536 * MIB),
    )
    .unwrap();
    let lim = read_cgroup_limits_in(&dir, "0::/box.slice/leaf\n");
    let _ = fs::remove_dir_all(&dir);
    assert!(lim.effective_cores(64) == 4 && lim.cgroup_cpu_constrained(64));
    assert!(lim.effective_mem_total(256 * GIB) == 6 * GIB);
    assert!(lim.effective_mem_avail(200 * GIB) == 4500 * MIB + 108 * MIB);
    assert!(
        auto_build_jobs_from(4, Some(6 * GIB)) == 2
            && safety_margin_bytes(6 * GIB) == (6 * GIB * 15) / 100
    );
}

#[test]
fn s7_burst_cold_start_and_s8_link_lto_cliff() {
    // S7: 16c / 16 GiB (12 GiB avail), 10 C++/Rust pkgs cold-starting for 2s then spiking 2.5 GiB.
    let s7 = SimHost::new(16, 16 * GIB, 12 * GIB, 7);
    let pkgs7: Vec<SimPkg> = (0..10)
        .map(|i| {
            let mut p = SimPkg::new(&format!("dev-qt/burst{i}-6.8"), 40.0, 500 * MIB);
            p.cold_start_secs = 2.0;
            p
        })
        .collect();
    let r7 = run_sim(&s7, &pkgs7, ExtPerturbation::default());
    assert!(r7.all_finished && r7.max_concurrent_builds <= 2 && r7.min_mem_avail >= 2 * GIB);

    // S8: 16c / 24 GiB (18 GiB avail), 4 C++/Rust/LTO pkgs compiling at 2.5 GiB + 5..6.5 GiB link spike.
    let s8 = SimHost::new(16, 24 * GIB, 18 * GIB, 7);
    for (flags, spike_mib, use_psi) in [
        ("-O2 -flto=auto", 5120u64, false),
        ("-O2", 5120u64, false),
        ("-O2 -flto=auto", 6656u64, true),
    ] {
        let pkgs8: Vec<SimPkg> = (0..4)
            .map(|i| {
                let mut p = SimPkg::new(&format!("dev-qt/lto{i}-6.8"), 160.0, 320 * MIB);
                p.cxxflags = flags.into();
                p.link_spike_bytes = spike_mib * MIB;
                p
            })
            .collect();
        let ext8 = if use_psi {
            ExtPerturbation {
                psi_fn: Box::new(|_, avail| {
                    Some(if avail < 5 * GIB {
                        PsiSnapshot {
                            some_avg10: 9.0,
                            full_avg10: 2.5,
                            ..Default::default()
                        }
                    } else {
                        PsiSnapshot::default()
                    })
                }),
                ..Default::default()
            }
        } else {
            ExtPerturbation::default()
        };
        let r8 = run_sim(&s8, &pkgs8, ext8);
        assert!(r8.all_finished && r8.max_concurrent_builds <= 2 && r8.min_mem_avail >= 2 * GIB);
        assert!(!use_psi || r8.shrink_events >= 1);
    }
}

#[test]
fn s9_mixed_tools_s10_dag_priority_and_s11_edge_cases() {
    // S9: 16c / 16 GiB (10 GiB avail) mixing GNU Make + old Ninja (< 1.13) + Go + package.env -j1.
    let mut s9 = SimHost::new(16, 16 * GIB, 10 * GIB, 6);
    s9.ninja_supports_fifo = false;
    let mut j1_pkg = SimPkg::new("app-misc/serial-1.0", 8.0, 250 * MIB);
    j1_pkg.caps.make_jobs = Some(1);
    let pkgs9 = vec![
        SimPkg::new("app-misc/make1-1.0", 30.0, 350 * MIB),
        SimPkg::new("app-misc/oldninja-1.0", 30.0, 350 * MIB).bdep("dev-build/ninja"),
        SimPkg::new("app-misc/gotool-1.0", 30.0, 350 * MIB).bdep("dev-lang/go"),
        j1_pkg,
    ];
    let r9 = run_sim(&s9, &pkgs9, ExtPerturbation::default());
    assert!(r9.all_finished && r9.fifo_attached_count == 1 && r9.fifo_detached_count == 3);
    assert!(r9.max_threads_seen <= 16, "zero N*M explosion on S9");

    // S10: Live Scheduler critical-path + barrier-first ordering (giant + 20 tiny + 4-chain + barrier).
    let trace = TraceState::new();
    let mut actions: Vec<_> = (0..20)
        .map(|i| action(ActionKind::Ebuild, &format!("app-misc/a-tiny{i:02}-1.0")))
        .collect();
    let base = actions.len();
    actions.push(action(ActionKind::Ebuild, "dev-libs/z-chain-a-1.0"));
    for k in 1..4 {
        let mut a = action(ActionKind::Ebuild, &format!("dev-libs/z-chain-{k}-1.0"));
        a.deps.push(PlannedDep {
            target_index: base + k - 1,
            kind: DepEdgeKind::Depend,
            satisfied_by_vdb: false,
        });
        actions.push(a);
    }
    actions.push(action(ActionKind::Ebuild, "www-client/chromium-130.0"));
    actions.push(action(ActionKind::Ebuild, "sys-devel/binutils-2.43"));
    let mut data = common::empty_solver_data();
    data.config.vars.insert("MAKEOPTS".into(), "-j16".into());
    let caps10 = base_caps(
        &trace,
        MockRunner::new(Arc::clone(&trace)),
        MockMerger::new(Arc::clone(&trace)),
        StaticProbe::new(HostMetrics {
            mem: Some(MemSnapshot {
                total_bytes: 32 * GIB,
                available_bytes: 28 * GIB,
            }),
            tmpdir: Some(TmpdirSnapshot {
                free_bytes: 60 * GIB,
                ..Default::default()
            }),
            total_cores: 16,
            ..Default::default()
        }),
    );
    let rep10 = rt()
        .block_on(
            Scheduler::new(
                ExecOptions {
                    jobs: 4,
                    ..Default::default()
                },
                Arc::new(AtomicBool::new(false)),
            )
            .run(&data, &plan(actions), &caps10),
        )
        .unwrap();
    assert!(rep10.is_success());
    let first4: BTreeSet<String> = trace
        .log
        .lock()
        .unwrap()
        .iter()
        .filter_map(|s| s.strip_prefix("build_start:").map(str::to_owned))
        .take(4)
        .collect();
    assert!(
        first4.contains("sys-devel/binutils-2.43")
            && first4.contains("www-client/chromium-130.0")
            && first4.contains("dev-libs/z-chain-a-1.0"),
        "S10 first4={first4:?}"
    );
    // S10 makespan <= 1.15x critical-path lower bound (80s chain -> <= 92s).
    let mut s10_host = SimHost::new(16, 32 * GIB, 28 * GIB, 8);
    s10_host.tmpdir_free = 60 * GIB;
    let mut s10_pkgs: Vec<SimPkg> = (0..4)
        .map(|k| {
            let mut c = SimPkg::new(&format!("dev-libs/chain{k}-1.0"), 20.0, 256 * MIB);
            c.max_parallel = 1;
            if k > 0 {
                c.deps.push(k - 1);
            }
            c
        })
        .collect();
    s10_pkgs.push(SimPkg::new("www-client/chromium-130.0", 400.0, 512 * MIB));
    for i in 0..20 {
        let mut t = SimPkg::new(&format!("app-misc/tiny{i}-1.0"), 5.0, 128 * MIB);
        t.max_parallel = 1;
        s10_pkgs.push(t);
    }
    let r10 = run_sim(&s10_host, &s10_pkgs, ExtPerturbation::default());
    assert!(r10.all_finished && r10.makespan_secs <= 92.0);

    // S11a: Zero-inflation JobserverVault drain-to-reseed starvation proof.
    let mut aimd = AimdState::new(8, true);
    let cfg = AdmissionConfig::default();
    let t0 = Instant::now();
    let active_leak = ActiveBuilds {
        total: 2,
        fifo_count: 2,
        ..Default::default()
    };
    let m_idle = HostMetrics {
        total_cores: 8,
        cpu_stat: Some(CpuStatSample {
            user: 0,
            nice: 10,
            busy: 10,
            total: 100,
        }),
        ..Default::default()
    };
    assert!(
        !aimd
            .tick(t0, &active_leak, &m_idle, Some(2), true, Some(0), &cfg)
            .trigger_drain_to_reseed
    );
    assert!(
        aimd.tick(
            t0 + Duration::from_secs(6),
            &active_leak,
            &m_idle,
            Some(2),
            true,
            Some(0),
            &cfg
        )
        .trigger_drain_to_reseed
    );

    // S11b/c: Vault token conservation + asymmetric AIMD zero-oscillation under avg10 PSI hold.
    rt().block_on(async {
        let mut vault = JobserverVault::new(Arc::new(FifoJobserver::new(4).unwrap())).unwrap();
        vault.reconcile(2, 1, 0);
        assert_eq!(vault.vault_len(), 2);
        assert_eq!(max_heavy_concurrent(16, Some(24 * GIB)), 2);
    });
    let mut osc = AimdState::new(16, true);
    let act_osc = ActiveBuilds {
        total: 2,
        fifo_count: 2,
        max_fifo_per_thread_bytes: 512 * MIB,
        ..Default::default()
    };
    let m_hot = HostMetrics {
        mem: Some(MemSnapshot {
            total_bytes: 16 * GIB,
            available_bytes: 10 * GIB,
        }),
        psi: Some(PsiSnapshot {
            some_avg10: 7.0,
            ..Default::default()
        }),
        total_cores: 16,
        ..Default::default()
    };
    let m_deadband = HostMetrics {
        psi: Some(PsiSnapshot {
            some_avg10: 3.0,
            ..Default::default()
        }),
        ..m_hot
    };
    let s_drop = osc
        .tick(t0, &act_osc, &m_hot, Some(16), false, Some(0), &cfg)
        .target_slots;
    assert!(s_drop < 16);
    for step in 1..=6 {
        assert_eq!(
            osc.tick(
                t0 + Duration::from_secs(step),
                &act_osc,
                &m_deadband,
                Some(s_drop),
                false,
                Some(0),
                &cfg
            )
            .target_slots,
            s_drop,
            "S11c deadband must hold steady without sawtooth"
        );
    }

    let mut s11d = SimHost::new(16, 16 * GIB, 10 * GIB, 4);
    (s11d.hidepid, s11d.psi_available, s11d.load_average) = (true, false, Some(12.0));
    let pkgs11d: Vec<SimPkg> = (0..4)
        .map(|i| SimPkg::new(&format!("app-misc/fallback{i}-1.0"), 20.0, 400 * MIB))
        .collect();
    let r11d = run_sim(&s11d, &pkgs11d, ExtPerturbation::default());
    assert!(r11d.all_finished && r11d.max_threads_seen >= 4);

    // S11e: Opt-in BuildProfileCache persists EMA cleanly & never creates file without cap.
    let cache_dir = fresh_tmp("s11e");
    let cache_file = cache_dir.join("build-profiles.json");
    let trace_e = TraceState::new();
    let mut caps_e = base_caps(
        &trace_e,
        MockRunner::new(Arc::clone(&trace_e)),
        MockMerger::new(Arc::clone(&trace_e)),
        StaticProbe::new(common::ample_metrics()),
    );
    let opts1 = ExecOptions {
        jobs: 1,
        ..Default::default()
    };
    let one_pkg = plan(vec![action(ActionKind::Ebuild, "app-misc/cached-1.0")]);
    let run1 = |c: &mortis_kernel::Capabilities| {
        rt().block_on(
            Scheduler::new(opts1.clone(), Arc::new(AtomicBool::new(false))).run(
                &common::empty_solver_data(),
                &one_pkg,
                c,
            ),
        )
        .unwrap()
    };
    assert!(run1(&caps_e).is_success() && !cache_file.exists());
    caps_e
        .provide(BuildProfileCache(cache_file.clone()))
        .unwrap();
    assert!(
        run1(&caps_e).is_success()
            && BuildProfileStore::load(Some(cache_file))
                .get("app-misc/cached")
                .is_some_and(|p| p.samples == 1)
    );
    let _ = fs::remove_dir_all(&cache_dir);

    // S11e real-OS: PortageBuildRunner graceful SIGTERM cancellation + live ProcessTreeSampler.
    let dir = fresh_tmp("s11-cancel");
    let term_marker = dir.join("saw_sigterm");
    let script = dir.join("fake-ebuild.sh");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\ntrap 'echo yes > \"{}\"; exit 0' TERM\nsleep 30 &\nwait\n",
            term_marker.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
    let runner = PortageBuildRunner::new(PortageRunnerConfig {
        ebuild_bin: script,
        config_root: dir.join("cfg"),
        root: dir.join("root"),
        portage_tmpdir: dir.join("tmp"),
        log_dir: dir.join("logs"),
        portage_config: None,
    });
    let task = BuildTask {
        cpv: "app-misc/sigterm-1.0".into(),
        slot: "0".into(),
        ebuild_path: dir.join("sigterm-1.0.ebuild"),
        ..BuildTask::default()
    };
    rt().block_on(async {
        let runtime = Arc::new(BuildRuntimeHandle::default());
        let (tx, rx) = tokio::sync::watch::channel(false);
        let bg = Arc::clone(&runtime);
        let c = tokio::spawn(async move {
            for _ in 0..50 {
                if let Some(pid) = bg.root_pid() {
                    let m = ProcessTreeSampler.sample_trees(&[pid]);
                    assert!(m.get(&pid).is_some_and(|v| v.matched_pids >= 1));
                    let _ = tx.send(true);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });
        assert!(
            runner
                .build(&task, &BuildEnv::default(), None, runtime, rx)
                .await
                .is_err()
        );
        c.await.unwrap();
    });
    assert!(term_marker.is_file());
    let _ = fs::remove_dir_all(&dir);
}
