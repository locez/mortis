//! `mortis-exec`: hybrid pipelined fetch, parallel `ebuild` build, and
//! serialized merge scheduler for `mortis weave`.
//!
//! Architecture:
//! - [`seam`]: dyn-safe Cordis execution seams ([`BuildRunner`],
//!   [`MergeProvider`], [`ExecEventSink`], [`ActionFetcher`], [`MortisFetcher`],
//!   [`WorldTargets`], [`WorldDeselect`]).
//! - [`admission`]: 4-gate OOM-proof admission controller (PSI, predictive RAM
//!   with `tmpfs` `PORTAGE_TMPDIR`, `MEGA`-class gating, `--load-average`, and
//!   build-system parallelism strictly respecting existing `-j` caps and
//!   `package.env`).
//! - [`jobserver`]: pure-Rust Linux FIFO jobserver (`MAKEFLAGS` +
//!   `SANDBOX_WRITE` + RAII & Cordis `Journal` teardown).
//! - [`portage_runner`]: Portage 3.0.83 [`PortageBuildRunner`]
//!   (`ebuild clean..install`, never `merge`/`qmerge`).
//! - [`portage_merge`]: persistent Portage 3.0.83 [`PortageMergeProvider`]
//!   daemon (serialized `dblink.merge`, binpkg, unmerge, and coalesced
//!   `finalize_wave`).
//! - [`native_merge`]: pure-Rust [`NativeMergeProvider`] powered by
//!   `mortis-merge` with lazy Portage daemon lifecycle hooks.
//! - [`emerge_log`]: Portage-compatible `/var/log/emerge.log` writer for
//!   `qlop` / `genlop` / `emlop` observability (injected as an optional Cordis
//!   capability; disabled on `--dry-run`).
//! - [`scheduler`]: pipelined fetch + parallel build + `merge-wait` barrier +
//!   serialized merge orchestrator sharing its planner with `--dry-run`.

pub mod admission;
mod build_elogs;
mod build_fs;
pub mod build_log;
pub mod emerge_log;
pub mod jobserver;
mod native_finalize;
pub mod native_merge;
mod phase_env;
mod pkgdir_index;
mod plan_dag;
pub mod portage_merge;
pub mod portage_runner;
mod runner_env;
pub mod scheduler;
pub mod seam;

pub use admission::{
    ActiveBuilds, AdmissionConfig, AdmissionController, AdmissionDecision, AdmissionReason,
    AimdState, AimdTickOutcome, BuildProfileStore, BuildToolKind, CgroupLimits, CheckreqsSpec,
    CpuStatSample, ExistingCaps, HostLoadSampler, HostMetrics, HostProbe, LearnedProfile,
    LinuxHostProbe, LiveHostLoad, MemSnapshot, MountKey, PSI_FULL_SHRINK, PSI_SOME_SHRINK,
    PackageProfile, PackageTier, ParallelismMode, PressureLevel, ProcTreeMem, ProcessTreeSampler,
    PsiSnapshot, TmpdirSnapshot, auto_build_jobs, auto_build_jobs_from, classify_package,
    max_heavy_concurrent, probe_broot_ninja_supports_fifo, safety_margin_bytes,
    stderr_terminal_cols, stderr_terminal_rows,
};
pub use emerge_log::EmergeLog;
pub use jobserver::{FifoJobserver, JobserverVault};
pub use mortis_merge::mtimedb;
pub use native_merge::NativeMergeProvider;
pub use plan_dag::{is_toolchain_cpv, needs_merge_wait};
pub use portage_merge::{PortageMergeConfig, PortageMergeProvider};
pub use portage_runner::{PortageBuildRunner, PortageRunnerConfig, build_phase_args};
pub use scheduler::Scheduler;
pub use seam::{
    ActionFetcher, BinpkgMergeTask, BoxFuture, BuildEnv, BuildFailure, BuildPhaseKind,
    BuildProfileCache, BuildRunner, BuildRuntimeHandle, BuildTask, ExecError, ExecEvent,
    ExecEventSink, FinalizeOutcome, MergeOutcome, MergeProvider, MergedSummary, MortisFetcher,
    StagedBuild, WorldDeselect, WorldTargets,
};
