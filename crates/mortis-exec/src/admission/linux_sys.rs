//! Linux OS telemetry: cgroup v2 ancestor envelope, cross-namespace process-tree
//! anonymous RSS/swap sampler, `/proc/vmstat` `pswpin`, and `ioctl(FIONREAD)`.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Component, Path};

/// Linux PSI readings (`avg10` percentage + cumulative `total` microseconds).
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct RawPsi {
    /// `some avg10` percentage.
    pub some_avg10: f64,
    /// `full avg10` percentage.
    pub full_avg10: f64,
    /// `some total=` cumulative stall microseconds.
    pub some_total_us: u64,
    /// `full total=` cumulative stall microseconds.
    pub full_total_us: u64,
}

/// Tightest cgroup v2 limits discovered by walking `/proc/self/cgroup` ancestors.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct CgroupLimits {
    /// Tightest finite CPU quota limit (`(quota_us / period_us).max(1)`).
    pub cpu_quota_cores: Option<usize>,
    /// Tightest `cpuset.cpus.effective` logical CPU count.
    pub cpuset_cores: Option<usize>,
    /// Tightest finite `memory.max` in bytes.
    pub mem_max_bytes: Option<u64>,
    /// Tightest finite `memory.high` in bytes.
    pub mem_high_bytes: Option<u64>,
    /// Non-reclaimable usage at the binding memory-constrained ancestor (or leaf).
    pub mem_used_bytes: Option<u64>,
    /// Minimum `cg_soft - used` headroom across memory-constrained ancestors.
    pub mem_avail_bytes: Option<u64>,
    /// `memory.pressure` at the binding memory-constrained ancestor (or leaf).
    pub mem_pressure: Option<RawPsi>,
    /// `io.pressure` at the tightest/leaf cgroup ancestor.
    pub io_pressure: Option<RawPsi>,
}

impl CgroupLimits {
    /// Returns `cg_soft = min_present(memory.max, memory.high)`.
    pub fn cg_soft_bytes(&self) -> Option<u64> {
        min_opt(self.mem_max_bytes, self.mem_high_bytes)
    }

    /// Computes effective cores `C_eff = min(host, cpuset, cpu.max).max(1)`.
    pub fn effective_cores(&self, host_logical_cores: usize) -> usize {
        self.cpuset_cores
            .into_iter()
            .chain(self.cpu_quota_cores)
            .fold(host_logical_cores.max(1), |a, lim| a.min(lim.max(1)))
    }

    /// Returns `true` when cgroup CPU limits constrain `C_eff < host_logical_cores`.
    pub fn cgroup_cpu_constrained(&self, host_logical_cores: usize) -> bool {
        self.effective_cores(host_logical_cores) < host_logical_cores.max(1)
    }

    /// Computes `M_tot = min(host_mem_total, cg_soft)`.
    pub fn effective_mem_total(&self, host_mem_total: u64) -> u64 {
        self.cg_soft_bytes()
            .map_or(host_mem_total, |s| host_mem_total.min(s))
    }

    /// Computes `M_avail = min(host_mem_avail, cg_avail)`.
    pub fn effective_mem_avail(&self, host_mem_avail: u64) -> u64 {
        let cg_avail = self.mem_avail_bytes.or_else(|| {
            self.cg_soft_bytes()
                .map(|s| s.saturating_sub(self.mem_used_bytes.unwrap_or(0)))
        });
        cg_avail.map_or(host_mem_avail, |a| host_mem_avail.min(a))
    }
}

/// Parses cgroup v2 unified path from `/proc/self/cgroup` (`0::/a/b` -> `"a/b"`).
pub fn parse_proc_self_cgroup_v2(content: &str) -> Option<String> {
    content
        .lines()
        .find_map(|l| l.trim().strip_prefix("0::"))
        .map(|p| p.trim_start_matches('/').to_owned())
}

/// Parses cgroup v2 `cpu.max` (`"<quota> <period>"`) into `(quota / period).max(1)`.
pub fn parse_cpu_max(content: &str) -> Option<usize> {
    let mut it = content.split_whitespace();
    let q = it.next().filter(|&s| s != "max")?.parse::<u64>().ok()?;
    let p = it.next()?.parse::<u64>().ok().filter(|&v| v > 0)?;
    Some((q / p).clamp(1, usize::MAX as u64) as usize)
}

/// Parses Linux CPU list syntax (e.g. `"0-3,8,10-11"`) into total CPU count.
pub fn parse_cpuset_list(content: &str) -> Option<usize> {
    let total = content
        .trim()
        .split(',')
        .filter(|s| !s.is_empty())
        .try_fold(0usize, |acc, tok| {
            let span = match tok.trim().split_once('-') {
                Some((a, b)) => {
                    let (lo, hi): (usize, usize) = (a.trim().parse().ok()?, b.trim().parse().ok()?);
                    hi.checked_sub(lo)?.saturating_add(1)
                }
                None => {
                    let _: usize = tok.trim().parse().ok()?;
                    1
                }
            };
            Some(acc.saturating_add(span))
        })?;
    (total > 0).then_some(total)
}

/// Parses a cgroup v2 memory limit file (`memory.max`, `memory.high`).
pub fn parse_cgroup_mem_limit(content: &str) -> Option<u64> {
    let s = content.trim();
    (s != "max").then(|| s.parse().ok()).flatten()
}

/// Parses cgroup v2 `memory.stat` into `anon + shmem + kernel`, where
/// `kernel = stat.kernel.unwrap_or(kernel_stack + pagetables + slab_unreclaimable)`.
pub fn parse_cgroup_mem_stat_non_reclaimable(content: &str) -> u64 {
    let (mut anon, mut shmem, mut ks, mut pt, mut slab, mut kernel) = (0u64, 0, 0, 0, 0, None);
    for line in content.lines() {
        let mut it = line.split_whitespace();
        let (Some(k), Some(v)) = (it.next(), it.next().and_then(|s| s.parse().ok())) else {
            continue;
        };
        match k {
            "anon" => anon = v,
            "shmem" => shmem = v,
            "kernel" => kernel = Some(v),
            "kernel_stack" => ks = v,
            "pagetables" => pt = v,
            "slab_unreclaimable" => slab = v,
            _ => {}
        }
    }
    let k_tot = kernel.unwrap_or_else(|| ks.saturating_add(pt).saturating_add(slab));
    anon.saturating_add(shmem).saturating_add(k_tot)
}

/// Parses Linux PSI text (`/proc/pressure/*` or cgroup `*.pressure`).
pub fn parse_psi(content: &str) -> Option<RawPsi> {
    let (mut some_avg, mut full_avg, mut some_tot, mut full_tot) = (None, None, 0u64, 0u64);
    for line in content.lines() {
        let mut it = line.split_whitespace();
        let (avg, tot) = match it.next() {
            Some("some") => (&mut some_avg, &mut some_tot),
            Some("full") => (&mut full_avg, &mut full_tot),
            _ => continue,
        };
        for kv in it {
            if let Some(v) = kv.strip_prefix("avg10=").and_then(|s| s.parse().ok()) {
                *avg = Some(v);
            } else if let Some(v) = kv.strip_prefix("total=").and_then(|s| s.parse().ok()) {
                *tot = v;
            }
        }
    }
    Some(RawPsi {
        some_avg10: some_avg?,
        full_avg10: full_avg.unwrap_or(0.0),
        some_total_us: some_tot,
        full_total_us: full_tot,
    })
}

/// Walks cgroup v2 ancestors under `cgroup_root` for `/proc/self/cgroup` text.
pub fn read_cgroup_limits_in(cgroup_root: &Path, self_cgroup_content: &str) -> CgroupLimits {
    let Some(rel) = parse_proc_self_cgroup_v2(self_cgroup_content) else {
        return CgroupLimits::default();
    };
    let mut cur = cgroup_root.to_path_buf();
    let mut dirs = vec![cur.clone()];
    for seg in Path::new(&rel).components().filter_map(|c| match c {
        Component::Normal(s) => Some(s),
        _ => None,
    }) {
        cur.push(seg);
        dirs.push(cur.clone());
    }
    let (mut out, mut bind_avail, mut leaf_used, mut leaf_psi, mut leaf_io) =
        (CgroupLimits::default(), None, None, None, None);
    for dir in dirs {
        let rd = |f: &str| fs::read_to_string(dir.join(f)).ok();
        let q = rd("cpu.max").and_then(|s| parse_cpu_max(&s));
        let cs = rd("cpuset.cpus.effective").and_then(|s| parse_cpuset_list(&s));
        let max_h = rd("memory.max").and_then(|s| parse_cgroup_mem_limit(&s));
        let high_h = rd("memory.high").and_then(|s| parse_cgroup_mem_limit(&s));
        let cur_h = rd("memory.current").and_then(|s| s.trim().parse().ok());
        let stat_h = rd("memory.stat").map(|s| parse_cgroup_mem_stat_non_reclaimable(&s));
        let used_h = min_opt(cur_h, stat_h);
        let psi_h = rd("memory.pressure").and_then(|s| parse_psi(&s));
        let io_h = rd("io.pressure").and_then(|s| parse_psi(&s));
        out.cpu_quota_cores = min_opt(out.cpu_quota_cores, q);
        out.cpuset_cores = min_opt(out.cpuset_cores, cs);
        out.mem_max_bytes = min_opt(out.mem_max_bytes, max_h);
        out.mem_high_bytes = min_opt(out.mem_high_bytes, high_h);
        leaf_used = used_h.or(leaf_used);
        leaf_psi = psi_h.or(leaf_psi);
        leaf_io = io_h.or(leaf_io);
        if let Some(soft_h) = min_opt(max_h, high_h) {
            let avail_h = soft_h.saturating_sub(used_h.unwrap_or(0));
            if bind_avail.is_none_or(|prev| avail_h <= prev) {
                bind_avail = Some(avail_h);
                out.mem_avail_bytes = Some(avail_h);
                out.mem_used_bytes = used_h;
                out.mem_pressure = psi_h.or(out.mem_pressure);
            }
        }
    }
    out.mem_used_bytes = out.mem_used_bytes.or(leaf_used);
    out.mem_pressure = out.mem_pressure.or(leaf_psi);
    out.io_pressure = leaf_io;
    out
}

/// Probes current process cgroup v2 ancestor limits from `/proc/self/cgroup`.
pub fn read_cgroup_limits() -> CgroupLimits {
    #[cfg(target_os = "linux")]
    return fs::read_to_string("/proc/self/cgroup").map_or_else(
        |_| CgroupLimits::default(),
        |cg| read_cgroup_limits_in(Path::new("/sys/fs/cgroup"), &cg),
    );
    #[cfg(not(target_os = "linux"))]
    CgroupLimits::default()
}

/// Resident anonymous and swap memory summed across one build's process tree.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ProcTreeMem {
    /// Sum of `RssAnon` in bytes (1:1 match with `MemAvailable` deduction).
    pub rss_anon_bytes: u64,
    /// Sum of `VmSwap` in bytes (for peak telemetry).
    pub vm_swap_bytes: u64,
    /// Number of live PIDs matched for this build (`0` under `hidepid=2` or exit).
    pub matched_pids: usize,
}

/// Parses `(pid, ppid, pgrp)` from `/proc/<pid>/stat` after the last `')'`.
pub fn parse_proc_stat_ids(content: &str) -> Option<(u32, u32, u32)> {
    let (lp, rp) = (content.find('(')?, content.rfind(')')?);
    let pid = (rp > lp).then(|| content[..lp].trim().parse().ok())??;
    let mut it = content[rp + 1..].split_whitespace();
    let _state = it.next()?;
    Some((pid, it.next()?.parse().ok()?, it.next()?.parse().ok()?))
}

/// Returns `true` if any living (non-zombie) process other than `pgid` belongs
/// to process group `pgid` (used pre-reap during graceful cancel).
pub(crate) fn has_other_pgid_members(pgid: u32) -> bool {
    #[cfg(target_os = "linux")]
    {
        let Ok(rd) = fs::read_dir("/proc") else {
            return false;
        };
        rd.flatten().any(|entry| {
            let ok_pid = entry
                .file_name()
                .to_str()
                .and_then(|s| s.parse::<u32>().ok())
                .is_some_and(|p| p != pgid);
            let Ok(stat) = ok_pid
                .then(|| fs::read_to_string(entry.path().join("stat")))
                .transpose()
            else {
                return false;
            };
            let Some(after) = stat
                .as_deref()
                .and_then(|s| s.rsplit_once(')'))
                .map(|(_, r)| r)
            else {
                return false;
            };
            let mut it = after.split_whitespace();
            it.next() != Some("Z")
                && it.next().is_some()
                && it.next().and_then(|s| s.parse::<u32>().ok()) == Some(pgid)
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = pgid;
        false
    }
}

/// Parses `(rss_anon_bytes, vm_swap_bytes)` from `/proc/<pid>/status`.
pub fn parse_proc_status_mem(content: &str) -> (u64, u64) {
    let (mut anon, mut swap) = (0u64, 0u64);
    for line in content.lines() {
        let kib = |r: &str| {
            r.split_whitespace()
                .next()
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(0)
                .saturating_mul(1024)
        };
        if let Some(r) = line.strip_prefix("RssAnon:") {
            anon = kib(r);
        } else if let Some(r) = line.strip_prefix("VmSwap:") {
            swap = kib(r);
        }
    }
    (anon, swap)
}

/// Cross-namespace Linux process-tree sampler handling Portage `pid-sandbox`
/// (`CLONE_NEWPID` + `setsid()`) via `ppid`-BFS UNION `pgrp == root_pid`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProcessTreeSampler;

impl ProcessTreeSampler {
    /// Samples live anonymous RSS and swap memory for active build root PIDs.
    pub fn sample_trees(&self, root_pids: &[u32]) -> BTreeMap<u32, ProcTreeMem> {
        #[cfg(target_os = "linux")]
        return self.sample_trees_in(Path::new("/proc"), root_pids);
        #[cfg(not(target_os = "linux"))]
        {
            let _ = root_pids;
            BTreeMap::new()
        }
    }

    /// Samples build process trees under `proc_root` (mockable `/proc` root).
    pub fn sample_trees_in(
        &self,
        proc_root: &Path,
        root_pids: &[u32],
    ) -> BTreeMap<u32, ProcTreeMem> {
        let roots: Vec<u32> = root_pids.iter().copied().filter(|&p| p > 0).collect();
        if roots.is_empty() {
            return BTreeMap::new();
        }
        let Ok(entries) = fs::read_dir(proc_root) else {
            return BTreeMap::new();
        };
        let mut by_ppid: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut by_pgrp: HashMap<u32, Vec<u32>> = HashMap::new();
        let mut known = HashSet::new();
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
                continue;
            };
            let stat = proc_root.join(pid.to_string()).join("stat");
            if let Ok(txt) = fs::read_to_string(stat)
                && let Some((p, ppid, pgrp)) = parse_proc_stat_ids(&txt)
            {
                known.insert(p);
                by_ppid.entry(ppid).or_default().push(p);
                by_pgrp.entry(pgrp).or_default().push(p);
            }
        }
        let mut out = BTreeMap::new();
        for root in roots {
            let (mut matched, mut q) = (HashSet::new(), VecDeque::new());
            if known.contains(&root) && matched.insert(root) {
                q.push_back(root);
            }
            for &p in by_pgrp.get(&root).into_iter().flatten() {
                if matched.insert(p) {
                    q.push_back(p);
                }
            }
            while let Some(cur) = q.pop_front() {
                for &kid in by_ppid.get(&cur).into_iter().flatten() {
                    if matched.insert(kid) {
                        q.push_back(kid);
                    }
                }
            }
            let mut mem = ProcTreeMem::default();
            for pid in matched {
                let path = proc_root.join(pid.to_string()).join("status");
                if let Ok(st) = fs::read_to_string(path) {
                    let (a, s) = parse_proc_status_mem(&st);
                    mem.rss_anon_bytes = mem.rss_anon_bytes.saturating_add(a);
                    mem.vm_swap_bytes = mem.vm_swap_bytes.saturating_add(s);
                    mem.matched_pids += 1;
                }
            }
            out.insert(root, mem);
        }
        out
    }
}

/// Parses cumulative `pswpin` counter from `/proc/vmstat` content.
pub fn parse_vmstat_pswpin(content: &str) -> Option<u64> {
    content.lines().find_map(|l| {
        let mut it = l.split_whitespace();
        (it.next() == Some("pswpin"))
            .then(|| it.next()?.parse().ok())
            .flatten()
    })
}

/// Reads cumulative `pswpin` counter from `/proc/vmstat` (`None` on non-Linux).
pub fn read_vmstat_pswpin() -> Option<u64> {
    #[cfg(target_os = "linux")]
    return fs::read_to_string("/proc/vmstat")
        .ok()
        .and_then(|s| parse_vmstat_pswpin(&s));
    #[cfg(not(target_os = "linux"))]
    None
}

/// Queries unread bytes queued in a FIFO or pipe descriptor via `ioctl(FIONREAD)`.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
pub fn fionread(fd: std::os::fd::RawFd) -> Option<usize> {
    let mut bytes: libc::c_int = 0;
    // SAFETY: `FIONREAD` writes one `c_int` byte count when `ioctl` returns 0.
    let rc = unsafe { libc::ioctl(fd, libc::FIONREAD, &mut bytes) };
    (rc == 0 && bytes >= 0).then_some(bytes as usize)
}

/// Non-Linux stub for [`fionread`].
#[cfg(not(target_os = "linux"))]
pub fn fionread(_fd: std::os::fd::RawFd) -> Option<usize> {
    None
}

fn min_opt<T: Ord>(a: Option<T>, b: Option<T>) -> Option<T> {
    match (a, b) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::admission::GIB;

    fn mk_tmp(tag: &str) -> std::path::PathBuf {
        let nonce = mortis_store::sys::safe_fs::random_u64();
        let d = std::env::temp_dir().join(format!(
            "mortis-lsys-{tag}-{}-{nonce:016x}",
            std::process::id()
        ));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn parsers_and_cgroup_walk() {
        assert_eq!(
            parse_proc_self_cgroup_v2("0::/a/b\n").as_deref(),
            Some("a/b")
        );
        assert_eq!(parse_proc_self_cgroup_v2("1:memory:/x\n"), None);
        assert_eq!(parse_cpu_max("400000 100000"), Some(4));
        assert_eq!(parse_cpu_max("50000 100000"), Some(1));
        assert_eq!(parse_cpu_max("max 100000"), None);
        assert_eq!(parse_cpuset_list("0-3,8,10-11\n"), Some(7));
        assert_eq!(parse_cpuset_list("4-2"), None);
        assert_eq!(parse_cgroup_mem_limit("max\n"), None);
        assert_eq!(parse_cgroup_mem_limit("1024"), Some(1024));
        assert_eq!(
            parse_cgroup_mem_stat_non_reclaimable("anon 10\nshmem 2\nkernel 3\n"),
            15
        );
        assert_eq!(
            parse_cgroup_mem_stat_non_reclaimable(
                "anon 10\nshmem 2\nkernel_stack 1\npagetables 1\nslab_unreclaimable 1\n"
            ),
            15
        );
        let psi = parse_psi("some avg10=3.5 total=123\nfull avg10=0.5 total=45\n").unwrap();
        assert_eq!(psi.some_avg10, 3.5);
        assert_eq!(psi.full_total_us, 45);
        assert_eq!(
            parse_proc_stat_ids("42 (cc1 (lto) w) R 10 10 10 0"),
            Some((42, 10, 10))
        );
        assert_eq!(
            parse_proc_status_mem("RssAnon:\t2048 kB\nVmSwap:\t512 kB\n"),
            (2048 * 1024, 512 * 1024)
        );
        assert_eq!(parse_vmstat_pswpin("pgscan 1\npswpin 987\n"), Some(987));

        let root = mk_tmp("cg");
        let sl = root.join("system.slice");
        fs::create_dir_all(sl.join("mortis.scope")).unwrap();
        let m256 = 256 * 1024 * 1024;
        fs::write(root.join("cpuset.cpus.effective"), "0-63\n").unwrap();
        fs::write(sl.join("cpu.max"), "400000 100000\n").unwrap();
        fs::write(sl.join("memory.max"), "max\n").unwrap();
        fs::write(sl.join("memory.high"), format!("{}\n", 6 * GIB)).unwrap();
        fs::write(sl.join("memory.current"), format!("{}\n", 2 * GIB)).unwrap();
        fs::write(
            sl.join("memory.stat"),
            format!("anon {GIB}\nshmem {m256}\nkernel {m256}\n"),
        )
        .unwrap();
        fs::write(sl.join("memory.pressure"), "some avg10=4.0 total=5000\n").unwrap();
        let lim = read_cgroup_limits_in(&root, "0::/system.slice/mortis.scope\n");
        assert_eq!(lim.effective_cores(64), 4);
        assert!(lim.cgroup_cpu_constrained(64) && !lim.cgroup_cpu_constrained(4));
        assert_eq!(lim.effective_mem_total(256 * GIB), 6 * GIB);
        assert_eq!(
            lim.effective_mem_avail(200 * GIB),
            4 * GIB + 512 * 1024 * 1024
        );
        assert_eq!(lim.mem_pressure.unwrap().some_total_us, 5000);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn sampler_and_fionread() {
        let proc_dir = mk_tmp("proc");
        for (pid, comm, ppid, pgrp, anon, swap) in [
            (100u32, "ebuild", 1, 100, 100u64, 0u64),
            (101, "pid-ns-init", 100, 101, 50, 0),
            (102, "cc1plus (lto)", 101, 101, 4096, 512),
            (103, "helper", 1, 100, 200, 64),
            (900, "firefox", 1, 900, 999_999, 0),
        ] {
            let d = proc_dir.join(pid.to_string());
            fs::create_dir_all(&d).unwrap();
            fs::write(
                d.join("stat"),
                format!("{pid} ({comm}) S {ppid} {pgrp} {pgrp} 0\n"),
            )
            .unwrap();
            fs::write(
                d.join("status"),
                format!("RssAnon:\t{anon} kB\nVmSwap:\t{swap} kB\n"),
            )
            .unwrap();
        }
        let res = ProcessTreeSampler.sample_trees_in(&proc_dir, &[100, 555]);
        assert_eq!(res[&100].matched_pids, 4);
        assert_eq!(res[&100].rss_anon_bytes, 4446 * 1024);
        assert_eq!(res[&100].vm_swap_bytes, 576 * 1024);
        assert_eq!(res[&555], ProcTreeMem::default());
        let _ = fs::remove_dir_all(&proc_dir);

        #[cfg(target_os = "linux")]
        {
            use std::io::Write;
            use std::os::fd::AsRawFd;
            let js = crate::jobserver::FifoJobserver::new(4).unwrap();
            let f = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(js.path())
                .unwrap();
            assert_eq!(fionread(f.as_raw_fd()), Some(3));
            (&f).write_all(b"++").unwrap();
            assert_eq!(fionread(f.as_raw_fd()), Some(5));
        }
    }
}
