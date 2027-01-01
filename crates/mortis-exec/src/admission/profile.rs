//! 4-tier package resource classification, BROOT Ninja FIFO capability probe,
//! and Phase-3 bounded EMA [`BuildProfileStore`].

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use mortis_pms::{Cpn, Cpv, Version};
use mortis_solver::SolverData;
use mortis_store::cache::RepoPkg;
use mortis_store::config::PortageConfig;
use mortis_store::sys::env_scrub::{ScrubProfile, scrub_command_env};
use mortis_store::sys::safe_fs::{is_root_slash, random_u64, read_regular_to_string_nofollow};
use mortis_store::vdb::{VdbIndex, VdbPkg};
use serde_json::{Map, Value, json};

pub use super::caps::{CheckreqsSpec, scan_ebuild_checkreqs};
use super::{GIB, MIB};

/// Maximum on-disk byte size accepted when loading [`BuildProfileStore`] (1 MiB).
pub const MAX_PROFILE_FILE_BYTES: u64 = 1024 * 1024;
/// Maximum number of per-CPN entries retained in [`BuildProfileStore`].
pub const MAX_PROFILE_ENTRIES: usize = 4096;
/// Exponential moving average smoothing factor for learned profiles.
pub const PROFILE_EMA_ALPHA: f64 = 0.35;

const MEGA_CPS: &str = "sys-devel/llvm sys-devel/gcc dev-lang/rust dev-lang/zig dev-lang/ghc \
www-client/chromium www-client/firefox net-libs/webkit-gtk net-libs/nodejs dev-qt/qtwebengine \
app-office/libreoffice app-editors/zed sci-libs/pytorch sci-libs/tensorflow";
const HEAVY_CPS: &str =
    "net-analyzer/wireshark net-p2p/ktorrent media-libs/mesa app-emulation/qemu media-video/ffmpeg";
const NON_FIFO_BDEPS: &str = "dev-build/scons dev-util/scons dev-build/waf dev-build/bazel";
const NINJA_BDEPS: &str = "app-alternatives/ninja dev-build/ninja dev-util/ninja dev-build/samurai \
dev-build/cmake dev-util/cmake dev-build/meson dev-util/meson kde-frameworks/extra-cmake-modules";
const HEAVY_BDEPS: &str = "dev-qt/ kde-frameworks/ llvm-core/ sys-devel/llvm";
const HEAVY_DEPS: &str = "dev-qt/ kde-frameworks/ dev-libs/boost llvm-core/ sys-devel/llvm";
const NATIVE_BDEPS: &str = "dev-build/cmake dev-build/meson app-alternatives/ninja dev-build/ninja \
dev-lang/rust virtual/rust dev-python/cython dev-util/maturin dev-python/scikit-build \
dev-python/cffi dev-python/pybind11 dev-lang/swig dev-lang/go sys-devel/gcc llvm-core/clang";

/// 4-tier resource weight class for source builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PackageTier {
    /// Virtuals, accounts, fonts, themes, no-compile, or pure Python/Perl pkgs.
    Light,
    /// Default plain C / autotools / small CMake/Meson packages.
    Standard,
    /// Heavy C++/Qt/KDE/Rust/media/scientific packages.
    Heavy,
    /// Massive compiler/browser/runtime builds (LLVM, GCC, Rust, Chromium, etc.).
    Mega,
}

/// Build-system jobserver compatibility class.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BuildToolKind {
    /// GNU Make (`emake`) or default Make-compatible build sharing the FIFO.
    FifoMake,
    /// Cargo / `rustc` crate builds sharing the FIFO via `jobserver-rs`.
    FifoCargo,
    /// Ninja / CMake / Meson / QtWebEngine / Chromium — joins FIFO iff BROOT Ninja `>= 1.13`.
    NinjaFamily,
    /// Known non-jobserver tools (`go`, `scons`, `waf`, `bazel`, `dev-lang/rust`, `firefox`).
    NonFifoStatic,
}

/// Pre-computed static + learned resource profile for one source build node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackageProfile {
    /// Resource weight tier.
    pub tier: PackageTier,
    /// Build-tool jobserver participation class.
    pub tool_kind: BuildToolKind,
    /// Estimated peak anonymous RAM (including link phase) in bytes.
    pub peak_ram_bytes: u64,
    /// Estimated per-compiler-thread RAM in bytes.
    pub per_thread_ram_bytes: u64,
    /// Estimated link-phase spike headroom in bytes.
    pub link_headroom_bytes: u64,
    /// Estimated `PORTAGE_TMPDIR` build-directory footprint in bytes.
    pub tmp_est_bytes: u64,
    /// Abstract work weight for DAG critical-path prioritization.
    pub est_work: u32,
}

/// Persisted per-CPN EMA telemetry sample from prior builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LearnedProfile {
    /// EMA peak RAM (`RssAnon + VmSwap`) in bytes.
    pub peak_ram_bytes: u64,
    /// EMA build duration in milliseconds.
    pub duration_ms: u64,
    /// EMA peak `PORTAGE_TMPDIR` footprint in bytes.
    pub peak_tmp_bytes: u64,
    /// Number of recorded samples.
    pub samples: u32,
    /// Last update Unix epoch seconds (used for oldest-entry eviction).
    pub updated_epoch: u64,
}

/// Classifies a package into its 4-tier [`PackageProfile`].
pub fn classify_package(
    cpv: &str,
    pkg: Option<&RepoPkg>,
    vdb_pkg: Option<&VdbPkg>,
    config: &PortageConfig,
    checkreqs: CheckreqsSpec,
    learned: Option<&LearnedProfile>,
) -> PackageProfile {
    let parsed = cpv.parse::<Cpv>().ok();
    let cp_owned = parsed
        .as_ref()
        .map(Cpv::cp)
        .unwrap_or_else(|| cpv.to_owned());
    let cp = cp_owned.as_str();
    let cat = cp.split_once('/').map_or("", |(c, _)| c);
    let (bdep, dep, slot_s, repo) = match (pkg, vdb_pkg) {
        (Some(p), _) => (
            p.bdepend.as_str(),
            p.depend.as_str(),
            p.slot.to_string(),
            Some(p.repo.as_str()),
        ),
        (None, Some(v)) => (
            v.bdepend.as_str(),
            v.depend.as_str(),
            v.slot.to_string(),
            Some(v.repo.as_str()),
        ),
        (None, None) => ("", "", "0".to_owned(), None),
    };

    let is_cargo = cp != "dev-lang/rust" && has_any(bdep, "dev-lang/rust virtual/rust");
    let tool_kind = if matches!(cp, "dev-lang/rust" | "www-client/firefox")
        || cat == "dev-go"
        || bdep.contains("dev-lang/go")
        || has_any(bdep, NON_FIFO_BDEPS)
    {
        BuildToolKind::NonFifoStatic
    } else if matches!(cp, "dev-qt/qtwebengine" | "www-client/chromium")
        || has_any(bdep, NINJA_BDEPS)
    {
        BuildToolKind::NinjaFamily
    } else if is_cargo {
        BuildToolKind::FifoCargo
    } else {
        BuildToolKind::FifoMake
    };

    let tier = classify_tier(cat, cp, pkg, vdb_pkg, bdep, dep, is_cargo, checkreqs);
    let (mut peak, mut per_thr, mut link, mut tmp, mut work) = match tier {
        PackageTier::Light => (256 * MIB, 128 * MIB, 0, 64 * MIB, 2u32),
        PackageTier::Standard => (GIB, 384 * MIB, 256 * MIB, 256 * MIB, 8),
        PackageTier::Heavy if is_cargo => (5 * GIB, GIB, 2560 * MIB, 1536 * MIB, 32),
        PackageTier::Heavy => (3 * GIB, 768 * MIB, 2 * GIB, 1536 * MIB, 32),
        PackageTier::Mega => (8 * GIB, 1536 * MIB, 5 * GIB, 6 * GIB, 128),
    };
    if tier >= PackageTier::Standard {
        let (lto, dbg, par_ld) = inspect_flags(config, cpv, &slot_s, repo, is_cargo);
        if lto {
            let extra = if tier == PackageTier::Heavy && !is_cargo {
                link.saturating_mul(2)
            } else {
                link
            };
            link = link.saturating_mul(2);
            peak = peak.saturating_add(extra);
        } else if dbg || par_ld {
            peak = peak.saturating_add(link / 2);
        }
        if dbg {
            per_thr = per_thr.saturating_add(256 * MIB);
        }
    }

    let (mem_fl, tmp_fl) = (
        checkreqs.memory_bytes.unwrap_or(0),
        checkreqs.disk_build_bytes.unwrap_or(0),
    );
    peak = peak.max(mem_fl);
    tmp = tmp.max(tmp_fl);
    if let Some(lp) = learned.filter(|l| l.samples > 0) {
        if lp.peak_ram_bytes > 0 {
            peak = clamp_ema(lp.peak_ram_bytes, peak, mem_fl);
        }
        if lp.peak_tmp_bytes > 0 {
            tmp = clamp_ema(lp.peak_tmp_bytes, tmp, tmp_fl);
        }
        if lp.duration_ms > 0 {
            let lo = (work / 2).max(1);
            work = ((lp.duration_ms / 2500).clamp(1, u32::MAX as u64) as u32)
                .clamp(lo, (work.saturating_mul(5) / 2).max(lo));
        }
    }
    PackageProfile {
        tier,
        tool_kind,
        peak_ram_bytes: peak,
        per_thread_ram_bytes: per_thr,
        link_headroom_bytes: link,
        tmp_est_bytes: tmp,
        est_work: work,
    }
}

#[allow(clippy::too_many_arguments)]
fn classify_tier(
    cat: &str,
    cp: &str,
    pkg: Option<&RepoPkg>,
    vdb_pkg: Option<&VdbPkg>,
    bdep: &str,
    dep: &str,
    is_cargo: bool,
    cr: CheckreqsSpec,
) -> PackageTier {
    let no_compile = pkg.is_some_and(|p| {
        !p.defined_phases.is_empty() && !p.defined_phases.iter().any(|ph| ph == "compile")
    });
    let light_meta = matches!(cat, "virtual" | "media-fonts" | "app-dicts" | "x11-themes")
        || cat.starts_with("acct-")
        || (cat == "llvm-core" && (cp.ends_with("-common") || cp.ends_with("-symlinks")));
    if light_meta || no_compile {
        return PackageTier::Light;
    }
    if cr.memory_bytes.is_some_and(|b| b >= 4 * GIB)
        || cat == "llvm-core"
        || MEGA_CPS.split(' ').any(|x| x == cp)
    {
        return PackageTier::Mega;
    }
    if cr.memory_bytes.is_some_and(|b| b >= GIB)
        || vdb_pkg.is_some_and(|v| v.size >= 64 * MIB)
        || cat == "dev-qt"
        || cat.starts_with("kde-")
        || cat.starts_with("sci-")
        || HEAVY_CPS.split(' ').any(|x| x == cp)
        || cp.starts_with("net-p2p/qbittorrent")
        || is_cargo
        || has_any(bdep, HEAVY_BDEPS)
        || has_any(dep, HEAVY_DEPS)
    {
        return PackageTier::Heavy;
    }
    let pure_script =
        matches!(cat, "dev-python" | "dev-perl" | "perl-core") && !has_any(bdep, NATIVE_BDEPS);
    if pure_script {
        return PackageTier::Light;
    }
    PackageTier::Standard
}

fn inspect_flags(
    cfg: &PortageConfig,
    cpv: &str,
    slot: &str,
    repo: Option<&str>,
    is_rust: bool,
) -> (bool, bool, bool) {
    let (mut c_lto, mut dbg, mut par_ld) = (false, false, false);
    for key in ["CFLAGS", "CXXFLAGS", "LDFLAGS"] {
        let Some(raw) = cfg.resolve_pkg_var(key, cpv, slot, repo) else {
            continue;
        };
        let (mut var_lto, mut var_dbg) = (None, false);
        for tok in raw.split_whitespace() {
            match tok {
                "-fno-lto" | "-flto=jobserver" => var_lto = Some(false),
                t if t == "-flto" || t.starts_with("-flto=") => var_lto = Some(true),
                _ => {}
            }
            if key == "LDFLAGS" {
                par_ld |= matches!(tok, "-fuse-ld=lld" | "-fuse-ld=mold")
                    || tok.ends_with("ld.lld")
                    || tok.ends_with("ld.mold");
            } else if matches!(tok, "-g0" | "-ggdb0" | "-gnone") {
                var_dbg = false;
            } else if tok == "-g"
                || matches!(tok.as_bytes(), [b'-', b'g', b'1'..=b'3', ..])
                || tok.starts_with("-ggdb")
                || tok.starts_with("-gdwarf")
            {
                var_dbg = true;
            }
        }
        if key == "LDFLAGS" {
            if let Some(ld_lto) = var_lto {
                c_lto = ld_lto;
            }
        } else {
            c_lto |= var_lto == Some(true);
            dbg |= var_dbg;
        }
    }
    let mut non_js_lto = !is_rust && c_lto;
    if is_rust && let Some(rf) = cfg.resolve_pkg_var("RUSTFLAGS", cpv, slot, repo) {
        let mut rust_lto = false;
        let mut it = rf.split_whitespace();
        while let Some(tok) = it.next() {
            let opt = if tok == "-C" {
                it.next()
            } else {
                tok.strip_prefix("-C")
            };
            if let Some(o) = opt {
                if o == "lto" {
                    rust_lto = true;
                } else if let Some(v) = o.strip_prefix("lto=") {
                    match v {
                        "true" | "yes" | "y" | "thin" | "fat" => rust_lto = true,
                        "false" | "no" | "n" | "off" => rust_lto = false,
                        _ => {}
                    }
                }
            }
        }
        non_js_lto = rust_lto;
    }
    (non_js_lto, dbg, par_ld)
}

/// Checks `vdb` for `app-alternatives/ninja[reference]` + `>=dev-build/ninja-1.13`.
pub fn vdb_ninja_supports_fifo(vdb: &VdbIndex) -> Option<bool> {
    if let Ok(alt) = "app-alternatives/ninja".parse::<Cpn>() {
        let alts: Vec<&VdbPkg> = vdb.get(&alt).collect();
        if !alts.is_empty() && !alts.iter().any(|p| p.use_enabled.contains("reference")) {
            return Some(false);
        }
    }
    let (cpn, min_v) = (
        "dev-build/ninja".parse::<Cpn>().ok()?,
        "1.13".parse::<Version>().ok()?,
    );
    let ninjas: Vec<&VdbPkg> = vdb.get(&cpn).collect();
    (!ninjas.is_empty()).then(|| ninjas.iter().any(|p| p.cpv.version >= min_v))
}

/// Parses `ninja --version` stdout, returning `true` iff version is `>= 1.13`.
pub fn parse_ninja_version_supports_fifo(stdout: &str) -> bool {
    let mut it = stdout.split_whitespace().next().unwrap_or("").split('.');
    let Some(maj) = it.next().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let min_s: String = it
        .next()
        .unwrap_or("")
        .chars()
        .take_while(|c| c.is_ascii_digit())
        .collect();
    min_s.parse::<u32>().is_ok_and(|min| (maj, min) >= (1, 13))
}

/// Pure in-memory BROOT Ninja check (`NINJA` override + `ROOT == /` VDB);
/// returns `None` when a blocking host `ninja --version` probe is needed.
pub(crate) fn probe_broot_ninja_in_memory(data: &SolverData) -> Option<bool> {
    let cfg = &data.config;
    let ninja_var = cfg
        .env_overrides
        .get("NINJA")
        .or_else(|| cfg.make_conf.get("NINJA"))
        .or_else(|| cfg.vars.get("NINJA"));
    if ninja_var
        .map(|s| s.trim())
        .is_some_and(|n| !n.is_empty() && !matches!(n, "ninja" | "ninja-reference"))
    {
        return Some(false);
    }
    is_root_slash(&cfg.root)
        .then(|| vdb_ninja_supports_fifo(&data.vdb))
        .flatten()
}

/// Blocking host `ninja --version` subprocess fallback (`ScrubProfile::HostTool`).
pub(crate) fn probe_host_ninja_version_supports_fifo() -> bool {
    let mut cmd = Command::new("ninja");
    scrub_command_env(&mut cmd, ScrubProfile::HostTool);
    cmd.arg("--version")
        .current_dir("/")
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    cmd.output()
        .ok()
        .filter(|o| o.status.success())
        .is_some_and(|o| parse_ninja_version_supports_fifo(&String::from_utf8_lossy(&o.stdout)))
}

/// One-time BROOT probe verifying whether installed Ninja supports FIFO jobserver.
///
/// Inspects `data.vdb` ONLY when `ROOT == /`; on cross-root builds or inconclusive
/// VDB, falls back to host `ninja --version` (`ScrubProfile::HostTool`), fail-closed `false`.
pub fn probe_broot_ninja_supports_fifo(data: &SolverData) -> bool {
    probe_broot_ninja_in_memory(data).unwrap_or_else(probe_host_ninja_version_supports_fifo)
}

/// Bounded per-CPN EMA build-profile store persisted atomically as JSON.
///
/// Path is strictly explicit (`Option<PathBuf>`); never opens `/var/cache/mortis`
/// or `$XDG_CACHE_HOME` implicitly.
#[derive(Debug, Clone, Default)]
pub struct BuildProfileStore {
    path: Option<PathBuf>,
    entries: BTreeMap<String, LearnedProfile>,
    dirty: bool,
}

impl BuildProfileStore {
    /// Loads profiles from `path` (silent no-op on `None`/missing/corrupt/`>1 MiB`).
    pub fn load(path: Option<PathBuf>) -> Self {
        let Some(p) = path else {
            return Self::default();
        };
        let mut store = Self {
            path: Some(p.clone()),
            entries: BTreeMap::new(),
            dirty: false,
        };
        let Ok(raw) = read_regular_to_string_nofollow(&p, MAX_PROFILE_FILE_BYTES) else {
            return store;
        };
        let Ok(Value::Object(root)) = serde_json::from_str::<Value>(&raw) else {
            return store;
        };
        if root.get("version").and_then(Value::as_u64) == Some(1)
            && let Some(Value::Object(map)) = root.get("profiles")
        {
            for (cpn, v) in map {
                if let Some(lp) = parse_learned(v) {
                    store.entries.insert(cpn.clone(), lp);
                }
            }
            store.evict_excess();
        }
        store
    }

    /// Looks up a learned profile by `cat/pkg` CPN.
    pub fn get(&self, cpn: &str) -> Option<&LearnedProfile> {
        self.entries.get(cpn)
    }

    /// Number of stored per-CPN profiles.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` when no profiles are stored.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Records a completed build observation using current wall-clock time.
    pub fn record(&mut self, cpn: &str, peak_ram: u64, duration_ms: u64, peak_tmp: u64) {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        self.record_at(cpn, peak_ram, duration_ms, peak_tmp, now);
    }

    /// Records a build observation at `now_epoch` (EMA `alpha = 0.35`, max 4096).
    pub fn record_at(
        &mut self,
        cpn: &str,
        peak_ram: u64,
        dur_ms: u64,
        peak_tmp: u64,
        now_epoch: u64,
    ) {
        let next = match self.entries.get(cpn) {
            Some(p) => LearnedProfile {
                peak_ram_bytes: update_metric(p.peak_ram_bytes, peak_ram),
                duration_ms: update_metric(p.duration_ms, dur_ms),
                peak_tmp_bytes: update_metric(p.peak_tmp_bytes, peak_tmp),
                samples: p.samples.saturating_add(1),
                updated_epoch: now_epoch,
            },
            None => LearnedProfile {
                peak_ram_bytes: peak_ram,
                duration_ms: dur_ms,
                peak_tmp_bytes: peak_tmp,
                samples: 1,
                updated_epoch: now_epoch,
            },
        };
        self.entries.insert(cpn.to_owned(), next);
        self.evict_excess();
        self.dirty = true;
    }

    /// Persists dirty profiles atomically via `O_CREAT | O_EXCL | O_NOFOLLOW` temp + `rename`.
    pub fn save(&mut self) -> io::Result<()> {
        let Some(path) = self.dirty.then_some(self.path.as_ref()).flatten() else {
            return Ok(());
        };
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent)?;
        let mut profiles = Map::with_capacity(self.entries.len());
        for (cpn, lp) in &self.entries {
            profiles.insert(
                cpn.clone(),
                json!({
                    "peak_ram_bytes": lp.peak_ram_bytes,
                    "duration_ms": lp.duration_ms,
                    "peak_tmp_bytes": lp.peak_tmp_bytes,
                    "samples": lp.samples,
                    "updated_epoch": lp.updated_epoch,
                }),
            );
        }
        let payload = serde_json::to_vec(&json!({ "version": 1u64, "profiles": profiles }))
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        let tmp = parent.join(format!(
            ".mortis-profiles.tmp-{}-{:016x}",
            std::process::id(),
            random_u64()
        ));
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        let res = f.write_all(&payload).and_then(|()| f.flush());
        drop(f);
        if let Err(e) = res.and_then(|()| fs::rename(&tmp, path)) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        self.dirty = false;
        Ok(())
    }

    fn evict_excess(&mut self) {
        while self.entries.len() > MAX_PROFILE_ENTRIES {
            let old = self
                .entries
                .iter()
                .min_by(|(ka, va), (kb, vb)| {
                    va.updated_epoch.cmp(&vb.updated_epoch).then(ka.cmp(kb))
                })
                .map(|(k, _)| k.clone());
            if let Some(k) = old {
                self.entries.remove(&k);
            } else {
                break;
            }
        }
    }
}

fn parse_learned(val: &Value) -> Option<LearnedProfile> {
    let o = val.as_object()?;
    Some(LearnedProfile {
        peak_ram_bytes: o.get("peak_ram_bytes")?.as_u64()?,
        duration_ms: o.get("duration_ms")?.as_u64()?,
        peak_tmp_bytes: o.get("peak_tmp_bytes")?.as_u64()?,
        samples: u32::try_from(o.get("samples")?.as_u64()?).ok()?,
        updated_epoch: o.get("updated_epoch")?.as_u64()?,
    })
}

fn clamp_ema(val: u64, base: u64, floor: u64) -> u64 {
    val.clamp(base / 2, base.saturating_mul(5) / 2).max(floor)
}

fn update_metric(prev: u64, sample: u64) -> u64 {
    if sample == 0 {
        prev
    } else if prev == 0 {
        sample
    } else {
        ema(prev, sample)
    }
}

fn ema(prev: u64, sample: u64) -> u64 {
    ((1.0 - PROFILE_EMA_ALPHA) * (prev as f64) + PROFILE_EMA_ALPHA * (sample as f64)).round() as u64
}

fn has_any(haystack: &str, space_sep: &str) -> bool {
    space_sep.split(' ').any(|n| haystack.contains(n))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mortis_store::cache::{RepoIndex, parse_md5_cache_entry};
    use mortis_store::packages::BinpkgIndex;
    use mortis_store::vdb::load_vdb;

    fn mk_repo(cpv_s: &str, bdep: &str) -> RepoPkg {
        let cpv: Cpv = cpv_s.parse().unwrap();
        let txt = format!("EAPI=8\nSLOT=0\nDEFINED_PHASES=compile\nBDEPEND={bdep}\n");
        parse_md5_cache_entry(&cpv, "gentoo", &txt).unwrap()
    }

    fn mk_vdb_root(pkgs: &[(&str, u64, &str)]) -> (PathBuf, VdbIndex) {
        let root = std::env::temp_dir().join(format!(
            "mortis-vdb-{}-{:016x}",
            std::process::id(),
            random_u64()
        ));
        for &(cpv, size, uses) in pkgs {
            let dir = root.join("var/db/pkg").join(cpv);
            fs::create_dir_all(&dir).unwrap();
            fs::write(dir.join("SLOT"), "0\n").unwrap();
            fs::write(dir.join("SIZE"), format!("{size}\n")).unwrap();
            fs::write(dir.join("USE"), format!("{uses}\n")).unwrap();
        }
        let vdb = load_vdb(&root).unwrap();
        (root, vdb)
    }

    #[test]
    fn classify_tiers_tools_flags_and_learned_clamp() {
        let mut cfg = PortageConfig::default();
        for (cpv, bdep, tier, tool) in [
            (
                "net-analyzer/wireshark-4.6.10",
                "dev-build/cmake app-alternatives/ninja",
                PackageTier::Heavy,
                BuildToolKind::NinjaFamily,
            ),
            (
                "net-p2p/qbittorrent-enhanced-5.0",
                "dev-build/cmake",
                PackageTier::Heavy,
                BuildToolKind::NinjaFamily,
            ),
            (
                "dev-qt/qtwebengine-6.9.0",
                "",
                PackageTier::Mega,
                BuildToolKind::NinjaFamily,
            ),
            (
                "www-client/chromium-130.0",
                "",
                PackageTier::Mega,
                BuildToolKind::NinjaFamily,
            ),
            (
                "dev-lang/rust-1.99.0",
                "",
                PackageTier::Mega,
                BuildToolKind::NonFifoStatic,
            ),
            (
                "www-client/firefox-140.0",
                "",
                PackageTier::Mega,
                BuildToolKind::NonFifoStatic,
            ),
            (
                "app-misc/tool-1.0",
                "dev-lang/go",
                PackageTier::Standard,
                BuildToolKind::NonFifoStatic,
            ),
            (
                "sys-apps/ripgrep-14.1.1",
                "virtual/rust",
                PackageTier::Heavy,
                BuildToolKind::FifoCargo,
            ),
            (
                "dev-python/click-8.1.7",
                "dev-python/flit-core",
                PackageTier::Light,
                BuildToolKind::FifoMake,
            ),
        ] {
            let p = mk_repo(cpv, bdep);
            let pr = classify_package(cpv, Some(&p), None, &cfg, CheckreqsSpec::default(), None);
            assert_eq!(pr.tier, tier, "{cpv}");
            assert_eq!(pr.tool_kind, tool, "{cpv}");
        }
        let (vroot, vdb) = mk_vdb_root(&[("app-misc/big-1.0", 64 * MIB, "")]);
        let pr = classify_package(
            "app-misc/big-1.0",
            None,
            Some(&vdb.packages[0]),
            &cfg,
            CheckreqsSpec::default(),
            None,
        );
        assert_eq!(pr.tier, PackageTier::Heavy);
        let _ = fs::remove_dir_all(&vroot);

        let ws = mk_repo("net-analyzer/wireshark-4.6.10", "dev-build/cmake");
        cfg.make_conf
            .insert("CXXFLAGS".into(), "-O2 -flto=auto -g".into());
        let lto = classify_package(
            "net-analyzer/wireshark-4.6.10",
            Some(&ws),
            None,
            &cfg,
            CheckreqsSpec::default(),
            None,
        );
        assert_eq!(lto.link_headroom_bytes, 4 * GIB);
        assert_eq!(lto.peak_ram_bytes, 7 * GIB);
        assert_eq!(lto.per_thread_ram_bytes, GIB);
        cfg.make_conf
            .insert("CXXFLAGS".into(), "-O2 -flto=jobserver".into());
        cfg.make_conf
            .insert("LDFLAGS".into(), "-fuse-ld=mold".into());
        let ld = classify_package(
            "net-analyzer/wireshark-4.6.10",
            Some(&ws),
            None,
            &cfg,
            CheckreqsSpec::default(),
            None,
        );
        assert_eq!(ld.peak_ram_bytes, 4 * GIB);
        cfg.make_conf.remove("LDFLAGS");
        cfg.make_conf
            .insert("RUSTFLAGS".into(), "-C lto=thin".into());
        let rg = mk_repo("sys-apps/ripgrep-14.1.1", "virtual/rust");
        let rg_lto = classify_package(
            "sys-apps/ripgrep-14.1.1",
            Some(&rg),
            None,
            &cfg,
            CheckreqsSpec::default(),
            None,
        );
        assert_eq!(rg_lto.peak_ram_bytes, 5 * GIB + 2560 * MIB);
        // Should-Fix #10: llvm-core/*-common & *-symlinks -> Light; CFLAGS/CXXFLAGS independent;
        // is_rust ignores C LTO; RUSTFLAGS last-wins `-C lto=off` clears LTO.
        let lc = classify_package(
            "llvm-core/llvm-common-19.1.0",
            None,
            None,
            &cfg,
            CheckreqsSpec::default(),
            None,
        );
        assert_eq!(lc.tier, PackageTier::Light);
        let mut fcfg = PortageConfig::default();
        fcfg.make_conf.insert("CFLAGS".into(), "-O2 -flto".into());
        fcfg.make_conf
            .insert("CXXFLAGS".into(), "-O2 -fno-lto".into());
        fcfg.make_conf
            .insert("RUSTFLAGS".into(), "-C lto=fat -C lto=off".into());
        let ws_indep = classify_package(
            "net-analyzer/wireshark-4.6.10",
            Some(&ws),
            None,
            &fcfg,
            CheckreqsSpec::default(),
            None,
        );
        assert_eq!(ws_indep.peak_ram_bytes, 7 * GIB);
        // LDFLAGS `-flto=jobserver` and `-fno-lto` override CFLAGS `-flto`.
        for ld in ["-Wl,-O1 -flto=jobserver", "-Wl,-O1 -fno-lto"] {
            let mut lcfg = fcfg.clone();
            lcfg.make_conf.insert("LDFLAGS".into(), ld.into());
            let ws_ovr = classify_package(
                "net-analyzer/wireshark-4.6.10",
                Some(&ws),
                None,
                &lcfg,
                CheckreqsSpec::default(),
                None,
            );
            assert_eq!(
                ws_ovr.peak_ram_bytes,
                3 * GIB,
                "LDFLAGS `{ld}` must clear LTO"
            );
        }
        let rg_off = classify_package(
            "sys-apps/ripgrep-14.1.1",
            Some(&rg),
            None,
            &fcfg,
            CheckreqsSpec::default(),
            None,
        );
        assert_eq!(rg_off.peak_ram_bytes, 5 * GIB);
        let cr = CheckreqsSpec {
            memory_bytes: Some(2 * GIB),
            disk_build_bytes: Some(4 * GIB),
        };
        let lp = LearnedProfile {
            peak_ram_bytes: 50 * GIB,
            duration_ms: 900_000,
            peak_tmp_bytes: 50 * GIB,
            samples: 3,
            updated_epoch: 100,
        };
        let cl = classify_package(
            "net-analyzer/wireshark-4.6.10",
            Some(&ws),
            None,
            &cfg,
            cr,
            Some(&lp),
        );
        assert_eq!(cl.peak_ram_bytes, 3 * GIB * 5 / 2);
        assert_eq!(cl.tmp_est_bytes, 4 * GIB * 5 / 2);
        assert_eq!(cl.est_work, 80);
    }

    #[test]
    fn ninja_probe_and_profile_store() {
        assert!(parse_ninja_version_supports_fifo("1.13.0\n"));
        assert!(!parse_ninja_version_supports_fifo("1.12.1\n"));
        let (r1, ok) = mk_vdb_root(&[
            ("app-alternatives/ninja-1", 0, "reference"),
            ("dev-build/ninja-1.13.2", 0, ""),
        ]);
        let (r2, samu) = mk_vdb_root(&[
            ("app-alternatives/ninja-1", 0, "samurai"),
            ("dev-build/ninja-1.13.2", 0, ""),
        ]);
        assert_eq!(vdb_ninja_supports_fifo(&ok), Some(true));
        assert_eq!(vdb_ninja_supports_fifo(&samu), Some(false));
        let mut cfg = PortageConfig {
            root: PathBuf::from("/"),
            ..PortageConfig::default()
        };
        let mk_d = |c, v| SolverData {
            config: c,
            repos: RepoIndex::default(),
            vdb: v,
            binpkgs: BinpkgIndex::default(),
        };
        assert!(probe_broot_ninja_supports_fifo(&mk_d(
            cfg.clone(),
            ok.clone()
        )));
        // Cross-root (ROOT != /) must ignore target data.vdb and probe host ninja.
        let cross_cfg = PortageConfig {
            root: PathBuf::from("/mnt/target"),
            ..PortageConfig::default()
        };
        assert_eq!(
            probe_broot_ninja_supports_fifo(&mk_d(cross_cfg.clone(), ok)),
            probe_broot_ninja_supports_fifo(&mk_d(cross_cfg, samu))
        );
        cfg.make_conf.insert("NINJA".into(), "samu".into());
        assert!(!probe_broot_ninja_supports_fifo(&mk_d(
            cfg,
            VdbIndex::default()
        )));
        let _ = (fs::remove_dir_all(&r1), fs::remove_dir_all(&r2));

        let dir = std::env::temp_dir().join(format!(
            "mortis-pstore-{}-{:016x}",
            std::process::id(),
            random_u64()
        ));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("profiles.json");
        assert!(BuildProfileStore::load(None).is_empty());
        fs::write(&path, "{bad").unwrap();
        assert!(BuildProfileStore::load(Some(path.clone())).is_empty());
        let mut st = BuildProfileStore::load(Some(path.clone()));
        st.record_at("net-analyzer/wireshark", 2 * GIB, 20_000, GIB, 10);
        st.record_at("net-analyzer/wireshark", 0, 20_000, 0, 15); // 0 unobserved preserves prior!
        st.record_at("net-analyzer/wireshark", 4 * GIB, 40_000, 2 * GIB, 20);
        st.save().unwrap();
        let lp = BuildProfileStore::load(Some(path.clone()))
            .get("net-analyzer/wireshark")
            .copied()
            .unwrap();
        assert_eq!(lp.samples, 3);
        assert_eq!(lp.peak_ram_bytes, ema(2 * GIB, 4 * GIB));
        assert_eq!(lp.duration_ms, 27_000);
        // Unobserved 0 on first sample adopts first non-zero directly without ema(0, x).
        st.record_at("dev-libs/short", 0, 100, 0, 1);
        st.record_at("dev-libs/short", 2 * GIB, 500, 512 * MIB, 2);
        assert_eq!(st.get("dev-libs/short").unwrap().peak_ram_bytes, 2 * GIB);
        let link = dir.join("link.json");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(BuildProfileStore::load(Some(link)).is_empty());
        let mut big = BuildProfileStore::load(None);
        for i in 0..=(MAX_PROFILE_ENTRIES as u64) {
            big.record_at(&format!("cat/p-{i:05}"), GIB, 1000, MIB, i);
        }
        assert_eq!(big.len(), MAX_PROFILE_ENTRIES);
        assert!(big.get("cat/p-00000").is_none());
        let _ = fs::remove_dir_all(&dir);
    }
}
