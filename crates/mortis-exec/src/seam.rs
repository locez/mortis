//! Cordis execution seams: `BuildRunner`, `MergeProvider`, and `ExecEventSink`.
//!
//! Owner: `exec` worker. Signatures are the Phase 3A handoff contract;
//! `BoxFuture` keeps the async seams dyn-compatible for `mortis_kernel::Capabilities`.

use std::ffi::OsString;
use std::fmt;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering};

use mortis_fetch::{Engine as FetchEngine, EngineOptions, Transport};
use mortis_kernel::Capabilities;
use mortis_plan::{ElogEntry, ExecItemReport, FetchManifest, FetchReport, PreservedLib};

/// Dyn-safe boxed future returned by async execution seams.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Structured diagnostic payload for [`ExecError::Build`] (boxed so
/// `Result<_, ExecError>` stays small on the stack).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildFailure {
    /// Package CPV.
    pub cpv: String,
    /// Ebuild phase detected from the build log when available (e.g.
    /// `"compile"`, `"configure"`, `"test"`, `"pretend"`).
    pub phase: Option<String>,
    /// Subprocess exit code, when terminated normally with non-zero status.
    pub exit_code: Option<i32>,
    /// Concise error headline extracted from the build log tail (e.g.
    /// `ERROR:`, `die`, or compiler diagnostic), if found.
    pub headline: Option<String>,
    /// Per-package build log path, if captured.
    pub log_path: Option<PathBuf>,
    /// Concise single-line failure summary (never inlines raw log tails or
    /// repeats `log_path`).
    pub message: String,
}

/// Execution failure returned by build, merge, or orchestration steps.
#[derive(Debug)]
pub enum ExecError {
    /// Subprocess or build phase failed.
    Build(Box<BuildFailure>),
    /// Serialized merge, unmerge, or wave finalization failed.
    Merge {
        /// Package CPV or `"wave"`.
        cpv: String,
        /// Failure summary.
        message: String,
    },
    /// Fetch failure for an action's distfiles or binpkg.
    Fetch {
        /// Package CPV.
        cpv: String,
        /// Failure summary.
        message: String,
    },
    /// Host I/O or OS error.
    Io(std::io::Error),
    /// Execution aborted (signal or invalid state).
    Aborted(String),
}

impl fmt::Display for ExecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Build(fail) => write!(f, "build failed for {}: {}", fail.cpv, fail.message),
            Self::Merge { cpv, message } => write!(f, "merge failed for {cpv}: {message}"),
            Self::Fetch { cpv, message } => write!(f, "fetch failed for {cpv}: {message}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::Aborted(msg) => write!(f, "execution aborted: {msg}"),
        }
    }
}

impl std::error::Error for ExecError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            _ => None,
        }
    }
}

/// Combines a package's main `slot` and optional `subslot` into a full PMS
/// `SLOT` string (`"slot/subslot"` when `subslot` is non-empty, or `"slot"`
/// otherwise), preserving an already-qualified `"slot/subslot"` verbatim.
pub(crate) fn full_slot(slot: &str, subslot: Option<&str>) -> String {
    let slot = slot.trim();
    if slot.is_empty() || slot.contains('/') {
        return slot.to_owned();
    }
    match subslot.map(str::trim).filter(|s| !s.is_empty()) {
        Some(sub) => format!("{slot}/{sub}"),
        None => slot.to_owned(),
    }
}

/// Source ebuild build input for [`BuildRunner`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuildTask {
    /// Package `category/package-version`.
    pub cpv: String,
    /// Target `SLOT` (including sub-slot when present, e.g. `"0/3"`).
    pub slot: String,
    /// Absolute `.ebuild` path.
    pub ebuild_path: PathBuf,
    /// Repository name.
    pub repo: Option<String>,
    /// Ebuild `DEFINED_PHASES`.
    pub defined_phases: Vec<String>,
    /// Whether `src_test` should run for this package.
    pub run_tests: bool,
    /// True when [`Self::run_tests`] was already computed from hydrated /
    /// `md5-cache` metadata (including eclass `IUSE`/`RESTRICT`/`PROPERTIES`),
    /// so [`BuildRunner`] must trust it instead of re-parsing the raw `.ebuild`
    /// (`PAR-4`).
    pub test_meta_precomputed: bool,
    /// Installed versions in the same `(category/package, base_slot)` (`REPLACING_VERSIONS`).
    pub replacing_versions: Vec<String>,
    /// True when this package belongs to `@system` (used for `FEATURES=buildsyspkg`).
    pub in_system: bool,
    /// True when effective `PROPERTIES` contains `"live"` (used to enforce
    /// `FEATURES="-buildpkg-live"`, `PAR-7`).
    pub is_live: bool,
}

/// Per-job environment overrides computed by the admission controller and FIFO
/// jobserver.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BuildEnv {
    /// Bounded parallelism computed for this build job (respecting existing caps).
    pub parallel_jobs: usize,
    /// Path to the FIFO jobserver pipe, if active.
    pub jobserver_fifo: Option<PathBuf>,
    /// Extra environment variables to inject into the `ebuild` subprocess.
    pub env_vars: Vec<(String, String)>,
    /// Lossless OS-string environment overrides (e.g. non-UTF-8 `SANDBOX_WRITE`).
    pub env_vars_os: Vec<(OsString, OsString)>,
    /// Environment variables to explicitly remove from the `ebuild` subprocess.
    pub env_remove: Vec<String>,
}

/// Output of a completed `ebuild ... clean..install` staged build (`${D}` +
/// `build-info/`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedBuild {
    /// Package CPV.
    pub cpv: String,
    /// Target `SLOT` (including sub-slot when present, e.g. `"0/3"`).
    pub slot: String,
    /// Absolute `.ebuild` path.
    pub ebuild_path: PathBuf,
    /// Staged image directory (`${D}`), if resolved by the runner.
    pub image_dir: Option<PathBuf>,
    /// Portage build work directory (`PORTAGE_BUILDDIR`), if resolved.
    pub build_dir: Option<PathBuf>,
    /// Per-package build log file path.
    pub log_path: Option<PathBuf>,
    /// Build duration in milliseconds.
    pub elapsed_ms: u64,
}

/// Input to merge a verified binary package (`.gpkg.tar` / `.tbz2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinpkgMergeTask {
    /// Package CPV.
    pub cpv: String,
    /// Target `SLOT` (including sub-slot when present, e.g. `"0/3"`).
    pub slot: String,
    /// Local path to the verified binary package archive.
    pub pkg_path: PathBuf,
    /// Binary package `BUILD_ID`, if known.
    pub build_id: Option<u64>,
    /// Originating ebuild repository name (e.g. `"gentoo"`), used for
    /// `package.env`, `package.bashrc`, and VDB `repository` metadata.
    pub repo: Option<String>,
    /// Originating binhost section name (from `binrepos.conf` or
    /// `PORTAGE_BINHOST` MD5 identifier), used for `verify-signature` policy
    /// lookup.
    pub binhost: Option<String>,
}

/// Result of merging or unmerging one ebuild or binpkg.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergeOutcome {
    /// Merge duration in milliseconds.
    pub elapsed_ms: u64,
    /// Exact `CONFIG_PROTECT` (`._cfgNNNN_*`) paths created during this merge.
    pub protected_files: Vec<String>,
    /// Preserved shared libraries recorded during this merge (for
    /// `mortis weave @preserved-rebuild`).
    pub preserved_libs: Vec<PreservedLib>,
    /// Ad-hoc non-fatal notices emitted during merge (e.g. non-fatal hook warnings).
    pub notices: Vec<String>,
}

/// Structured post-wave finalization result returned by
/// [`MergeProvider::finalize_wave`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FinalizeOutcome {
    /// Per-package `elog`/`ewarn`/`eerror` blocks collected across the wave.
    pub elogs: Vec<ElogEntry>,
    /// Exact `CONFIG_PROTECT` (`._cfgNNNN_*`) paths found under protected dirs.
    pub protected_files: Vec<String>,
    /// Preserved shared libraries recorded for `mortis weave @preserved-rebuild`.
    pub preserved_libs: Vec<PreservedLib>,
    /// `@world` recording and deselection notices.
    pub world_notices: Vec<String>,
    /// All canonical atoms ensured in `<eroot>/var/lib/portage/world` by
    /// [`MergeProvider::finalize_wave`] for merged explicit targets (whether
    /// newly added or already present in `@world`, deduplicated in order);
    /// empty when `oneshot == true` or no explicit targets merged.
    pub recorded_world: Vec<String>,
    /// Exact `@world` atoms actually removed from `<eroot>/var/lib/portage/world`
    /// on disk by [`MergeProvider::finalize_wave`] (deduplicated in order);
    /// empty when `--deselect=n`, when only orphans were removed, or when
    /// deselection was skipped due to abort or failure.
    pub deselected_world: Vec<String>,
    /// Non-structured ad-hoc notices emitted during wave finalization (forwarded
    /// to [`ExecEvent::Notice`]; structured `elogs`, `protected_files`,
    /// `preserved_libs`, `world_notices`, `recorded_world`, and
    /// `deselected_world` are populated on [`mortis_plan::ExecReport`] instead
    /// to avoid duplicate rendering).
    pub notices: Vec<String>,
}

/// Summary of a merged package handed to [`MergeProvider::finalize_wave`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedSummary {
    /// Merged CPV.
    pub cpv: String,
    /// Target `SLOT`.
    pub slot: String,
    /// Whether this target should be recorded in `@world` (false under `-1`).
    pub record_world: bool,
    /// Original target atom string, when explicitly requested.
    pub world_atom: Option<String>,
}

/// Lifecycle phase of an in-flight source ebuild observed by the scheduler.
#[repr(u8)]
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BuildPhaseKind {
    /// Phase not yet observed (`setup` or mock build).
    #[default]
    Unknown = 0,
    /// `src_unpack`.
    Unpack = 1,
    /// `src_prepare`.
    Prepare = 2,
    /// `src_configure`.
    Configure = 3,
    /// `src_compile`.
    Compile = 4,
    /// `src_test`.
    Test = 5,
    /// `src_install` (compilers/linkers exited).
    Install = 6,
    /// `package` (`FEATURES=buildpkg`, compilers/linkers exited).
    Package = 7,
}

impl BuildPhaseKind {
    /// Parses a Portage build phase banner name into a [`BuildPhaseKind`].
    pub fn from_phase_name(phase: &str) -> Self {
        match phase {
            "unpack" => Self::Unpack,
            "prepare" => Self::Prepare,
            "configure" => Self::Configure,
            "compile" => Self::Compile,
            "test" => Self::Test,
            "install" => Self::Install,
            "package" => Self::Package,
            _ => Self::Unknown,
        }
    }

    /// Returns `true` once compilers and linkers have exited (`install`/`package`).
    pub fn is_post_compile(self) -> bool {
        matches!(self, Self::Install | Self::Package)
    }

    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Unpack,
            2 => Self::Prepare,
            3 => Self::Configure,
            4 => Self::Compile,
            5 => Self::Test,
            6 => Self::Install,
            7 => Self::Package,
            _ => Self::Unknown,
        }
    }
}

/// Lock-free runtime telemetry handle shared between [`crate::Scheduler`] and
/// an active [`BuildRunner::build`] invocation (`root_pid` + current build phase).
#[derive(Debug, Default)]
pub struct BuildRuntimeHandle {
    root_pid: AtomicU32,
    phase: AtomicU8,
    forced_sigkill: AtomicBool,
}

impl BuildRuntimeHandle {
    /// Records the spawned root `ebuild` process ID (`0` when exited/unset).
    pub fn set_root_pid(&self, pid: u32) {
        self.root_pid.store(pid, Ordering::Release);
    }

    /// Returns the active root `ebuild` PID, or `None` if not spawned / reaped.
    pub fn root_pid(&self) -> Option<u32> {
        let p = self.root_pid.load(Ordering::Acquire);
        (p > 0).then_some(p)
    }

    /// Updates the currently observed Portage build phase.
    pub fn set_phase(&self, phase: BuildPhaseKind) {
        self.phase.store(phase as u8, Ordering::Release);
    }

    /// Returns the currently observed Portage build phase.
    pub fn phase(&self) -> BuildPhaseKind {
        BuildPhaseKind::from_u8(self.phase.load(Ordering::Acquire))
    }

    /// Marks that cancellation had to escalate past `SIGTERM` to `-pgid` `SIGKILL`.
    pub fn mark_forced_sigkill(&self) {
        self.forced_sigkill.store(true, Ordering::Release);
    }

    /// Returns `true` when cancellation escalated to `-pgid` `SIGKILL`.
    pub fn forced_sigkill(&self) -> bool {
        self.forced_sigkill.load(Ordering::Acquire)
    }
}

/// Seam: source ebuild builder (`ebuild clean..install` in Phase 3A; never
/// `ebuild merge` / `qmerge`).
pub trait BuildRunner: Send + Sync {
    /// Runs `pkg_pretend` for `task`.
    fn pretend<'a>(&'a self, task: &'a BuildTask) -> BoxFuture<'a, Result<(), ExecError>>;

    /// Runs `clean setup unpack prepare configure compile [test] install`.
    ///
    /// Implementations populate `runtime` with the spawned child PID and live
    /// build phase (even when `sink` is `None`), and honor `cancel` for graceful
    /// `SIGTERM` -> `SIGKILL` process-group teardown.
    fn build<'a>(
        &'a self,
        task: &'a BuildTask,
        opts: &'a BuildEnv,
        sink: Option<Arc<dyn ExecEventSink>>,
        runtime: Arc<BuildRuntimeHandle>,
        cancel: tokio::sync::watch::Receiver<bool>,
    ) -> BoxFuture<'a, Result<StagedBuild, ExecError>>;

    /// Cleans temporary build state for `task`.
    fn clean<'a>(&'a self, task: &'a BuildTask) -> BoxFuture<'a, Result<(), ExecError>>;

    /// Drains any `elog`/`ewarn`/`eerror` entries collected by this runner
    /// (e.g. immediately after `pkg_pretend` or on failed source builds before
    /// `fail-clean`, `PAR-6`).
    fn drain_elogs(&self) -> Vec<ElogEntry> {
        Vec::new()
    }
}

/// Seam: serialized merge/unmerge/wave-finalization provider (Portage `dblink`
/// helper in Phase 3A; drop-in replaceable by pure-Rust `mortis-merge` in 3B).
pub trait MergeProvider: Send + Sync {
    /// Supplies per-wave plan context (planned PMS soft-blocker CPVs and
    /// post-`slotmove`/`move` replacing CPVs) before any merge begins.
    fn configure_wave_plan(&self, _plan: &mortis_plan::ResolvePlan) {}

    /// Merges a staged source build from `${D}` + `build-info/`.
    fn merge_ebuild<'a>(
        &'a self,
        staged: &'a StagedBuild,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>>;

    /// Merges a verified binary package archive.
    fn merge_binpkg<'a>(
        &'a self,
        task: &'a BinpkgMergeTask,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>>;

    /// Unmerges an installed package (e.g. resolving a blocker or depclean).
    fn unmerge<'a>(
        &'a self,
        cpv: &'a str,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>>;

    /// Runs coalesced post-wave tasks (`env-update`, `ldconfig`, `@world`
    /// record/deselect, `elog`) and returns structured post-wave results
    /// (`elogs`, `protected_files`, `preserved_libs`, `world_notices`,
    /// `recorded_world`, `deselected_world`) plus any ad-hoc non-structured
    /// `notices`.
    fn finalize_wave<'a>(
        &'a self,
        merged: &'a [MergedSummary],
        deselect: &'a [String],
    ) -> BoxFuture<'a, Result<FinalizeOutcome, ExecError>>;

    /// Returns `true` when this provider supports lock-free parallel
    /// [`Self::prepare_binpkg`] overlapped with serialized
    /// [`Self::commit_prepared_binpkg`].
    fn supports_parallel_binpkg_staging(&self) -> bool {
        false
    }

    /// Lock-free Phase 1 preparation for a binary package (OpenPGP signature
    /// verification, archive extraction into an isolated staging directory,
    /// `INSTALL_MASK`/`sfperms`, and ELF pre-scanning).
    ///
    /// Returning `Ok(None)` signals that `task` cannot be pre-staged (e.g.,
    /// legacy `.tbz2`/xpak or `FEATURES` requiring `instprep`) and should fall
    /// back to serialized [`Self::merge_binpkg`].
    fn prepare_binpkg<'a>(
        &'a self,
        _task: &'a BinpkgMergeTask,
    ) -> BoxFuture<'a, Result<Option<mortis_merge::PreparedBinpkg>, ExecError>> {
        Box::pin(async { Ok(None) })
    }

    /// Serialized Phase 2 commit for a [`mortis_merge::PreparedBinpkg`]
    /// produced by [`Self::prepare_binpkg`], executed under the global merge
    /// mutex against live `/` and VDB.
    fn commit_prepared_binpkg<'a>(
        &'a self,
        task: &'a BinpkgMergeTask,
        _prepared: mortis_merge::PreparedBinpkg,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        self.merge_binpkg(task)
    }

    /// Drains any accumulated per-package elog entries buffered during the
    /// wave when `finalize_wave` is skipped (e.g. zero merged packages after a
    /// failed lifecycle hook that emitted `eerror` messages).
    fn drain_elogs(&self) -> Vec<ElogEntry> {
        Vec::new()
    }
}

/// Streaming execution progress event for [`ExecEventSink`].
#[derive(Debug, Clone)]
pub enum ExecEvent<'a> {
    /// Upfront `pkg_pretend` batch started for `count` ebuilds.
    PretendStarted {
        /// Number of ebuilds declaring `pretend`.
        count: usize,
    },
    /// One ebuild finished `pkg_pretend` within the upfront pretend batch.
    PretendProgress {
        /// Number of `pkg_pretend` checks completed so far (1..=total).
        done: usize,
        /// Total `pkg_pretend` checks in the batch.
        total: usize,
        /// Package CPV that just finished `pkg_pretend`.
        cpv: &'a str,
    },
    /// Upfront `pkg_pretend` batch finished.
    PretendFinished {
        /// Elapsed milliseconds.
        elapsed_ms: u64,
    },
    /// Per-package fetch started.
    FetchStarted {
        /// Package CPV.
        cpv: &'a str,
    },
    /// Per-file fetch started, progressed, or finished.
    FetchProgress {
        /// Primary owning package CPV.
        cpv: &'a str,
        /// Distfile filename or binpkg name.
        name: &'a str,
        /// Bytes transferred so far for `name`.
        bytes: u64,
        /// Expected total bytes for `name`, if known.
        total: Option<u64>,
        /// True once `name` finished fetching/verifying.
        done: bool,
    },
    /// A download attempt failed and `mortis-fetch` is retrying or failing over
    /// to another mirror/candidate.
    FetchRetry {
        /// Primary owning package CPV.
        cpv: &'a str,
        /// Distfile filename or binpkg name.
        name: &'a str,
        /// Candidate URI that failed.
        uri: &'a str,
        /// Failure/retry reason.
        reason: &'a str,
    },
    /// Per-package fetch finished (all distfiles/binpkg for `cpv` resolved).
    FetchFinished {
        /// Package CPV.
        cpv: &'a str,
        /// Whether fetch succeeded.
        ok: bool,
    },
    /// Package queued waiting for admission gates or dependencies.
    BuildQueued {
        /// Package CPV.
        cpv: &'a str,
    },
    /// Admission controller throttle status changed (emitted strictly on state
    /// transitions: entering/changing a throttle reason or clearing to `None`).
    AdmissionStatus {
        /// Concise throttle reason (e.g. `"RAM 2.1 GiB free"`, `"load 29.4 > 28.0"`,
        /// `"PSI memory"`, `"MEGA limit"`, `"tmpfs 1.2 GiB free"`), or `None` when
        /// throttling clears.
        reason: Option<&'a str>,
        /// Number of ready builds currently waiting on admission gates.
        waiting: usize,
    },
    /// Dynamic FIFO jobserver effective slot budget changed.
    JobserverStatus {
        /// Active dynamic target slot budget (`1..=capacity`).
        target: usize,
        /// Wave-scoped FIFO pool ceiling.
        capacity: usize,
    },
    /// Parallel build started.
    BuildStarted {
        /// Package CPV.
        cpv: &'a str,
        /// Parallelism allocated to this build.
        parallel_jobs: usize,
        /// True when attached to the shared FIFO jobserver pool.
        using_jobserver: bool,
    },
    /// Active source ebuild transitioned to a new Portage build phase.
    BuildPhase {
        /// Package CPV.
        cpv: &'a str,
        /// Phase name (`"unpack"`, `"prepare"`, `"configure"`, `"compile"`,
        /// `"test"`, `"install"`).
        phase: &'a str,
    },
    /// Parallel build finished.
    BuildFinished {
        /// Package CPV.
        cpv: &'a str,
        /// Whether build succeeded.
        ok: bool,
        /// Elapsed milliseconds.
        elapsed_ms: u64,
    },
    /// Waiting for active builds to drain to 0 before a barrier merge.
    BarrierWaiting {
        /// Barrier package CPV.
        cpv: &'a str,
        /// Number of in-flight builds being drained.
        active_builds: usize,
    },
    /// Drain barrier completed; normal admissions resuming.
    BarrierReleased {
        /// Barrier package CPV.
        cpv: &'a str,
    },
    /// Serialized merge started.
    MergeStarted {
        /// Package CPV.
        cpv: &'a str,
    },
    /// Serialized merge finished.
    MergeFinished {
        /// Item outcome report.
        item: &'a ExecItemReport,
    },
    /// Package unmerge finished.
    UnmergeFinished {
        /// Item outcome report.
        item: &'a ExecItemReport,
    },
    /// Coalesced post-wave finalization (`env-update`, `ldconfig`, `@world`,
    /// `elog`) started.
    FinalizeStarted,
    /// Ad-hoc non-structured post-wave notice.
    ///
    /// Structured post-wave summaries (`elogs`, `protected_files`,
    /// `preserved_libs`, `world_notices`) are populated directly on
    /// [`mortis_plan::ExecReport`] rather than emitted as `Notice` events so
    /// UI renderers present one unified end-of-run summary without duplication.
    Notice {
        /// Human-readable notice text.
        message: &'a str,
    },
    /// Whole wave summary.
    WaveSummary {
        /// Merged count.
        merged: usize,
        /// Unmerged count.
        unmerged: usize,
        /// Skipped count.
        skipped: usize,
        /// Failed count.
        failed: usize,
        /// Total wave elapsed milliseconds.
        elapsed_ms: u64,
    },
}

/// Seam: consumer of live execution progress events (TTY status, NDJSON, silent).
pub trait ExecEventSink: Send + Sync {
    /// Receives one progress event.
    fn event(&self, event: &ExecEvent<'_>);
}

/// Optional capability carrying explicit non-set CLI target atoms to record in
/// `@world` when `ExecOptions::oneshot` is false.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorldTargets(pub Vec<String>);

/// Optional capability specifying the on-disk path for the Phase-3 EMA
/// build-profile cache (`build-profiles.json`). Opt-in only so tests and
/// `ROOT != /` runs never touch host cache files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildProfileCache(pub PathBuf);

/// Optional capability carrying `@world` atoms to deselect after all planned
/// unmerges succeed (e.g. targeted `depclean` / `prune`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WorldDeselect(pub Vec<String>);

/// Seam: dyn-safe per-action fetcher wrapping `mortis-fetch::Engine<T>`.
///
/// Provided in [`Capabilities`] as `Arc<dyn ActionFetcher>` (optional: the
/// scheduler defaults to [`MortisFetcher`] backed by `HttpTransport`).
pub trait ActionFetcher: Send + Sync {
    /// Fetches all distfiles and binpkgs described by `manifest`.
    fn fetch<'a>(
        &'a self,
        manifest: &'a FetchManifest,
        caps: &'a Capabilities,
    ) -> BoxFuture<'a, Result<FetchReport, ExecError>>;
}

/// Concrete [`ActionFetcher`] delegating to [`mortis_fetch::Engine`] over any
/// [`Transport`] (e.g. `HttpTransport` in production or a mock in tests).
#[derive(Debug)]
pub struct MortisFetcher<T> {
    engine: Arc<FetchEngine<T>>,
}

impl<T: Transport + 'static> MortisFetcher<T> {
    /// Wraps `transport` and `options` in a reusable [`mortis_fetch::Engine`].
    pub fn new(transport: T, options: EngineOptions) -> Self {
        Self::from_engine(FetchEngine::new(transport, options))
    }

    /// Wraps a pre-configured [`mortis_fetch::Engine`] (e.g., with
    /// `PORTAGE_FETCH_RESUME_MIN_SIZE` and `PORTAGE_CHECKSUM_FILTER`).
    pub fn from_engine(engine: FetchEngine<T>) -> Self {
        Self {
            engine: Arc::new(engine),
        }
    }
}

impl<T: Transport + 'static> ActionFetcher for MortisFetcher<T> {
    fn fetch<'a>(
        &'a self,
        manifest: &'a FetchManifest,
        caps: &'a Capabilities,
    ) -> BoxFuture<'a, Result<FetchReport, ExecError>> {
        let engine = Arc::clone(&self.engine);
        Box::pin(async move {
            engine
                .run(manifest, caps)
                .await
                .map_err(|coll| ExecError::Fetch {
                    cpv: "manifest".to_owned(),
                    message: coll.to_string(),
                })
        })
    }
}
