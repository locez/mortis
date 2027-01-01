//! Shared hermetic test harness for `mortis-exec` integration tests.
//!
//! Uses in-process mock `BuildRunner`, `MergeProvider`, `HostProbe`, and a
//! loopback `tokio::net::TcpListener` HTTP server driving the real
//! `MortisFetcher<HttpTransport>` — zero host `/` or `/var/db/pkg` I/O.

#![allow(dead_code, unreachable_pub)]

pub mod gpkg;

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mortis_kernel::Capabilities;
use mortis_plan::{
    ActionKind, ChangeKind, Digests, PlannedAction, ResolvePlan, ResolveStats, ResolveStatus,
    SCHEMA_VERSION,
};
use mortis_solver::SolverData;
use mortis_store::cache::RepoIndex;
use mortis_store::config::PortageConfig;
use mortis_store::digest::HashAlgo;
use mortis_store::packages::BinpkgIndex;
use mortis_store::vdb::VdbIndex;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;

/// Loss-free one-shot async gate for deterministic multi-task test choreography.
#[derive(Default)]
pub struct Gate {
    opened: AtomicBool,
    notify: Notify,
}

impl Gate {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn open(&self) {
        self.opened.store(true, Ordering::SeqCst);
        self.notify.notify_waiters();
    }

    pub async fn wait(&self, label: &str) {
        let fut = async {
            loop {
                let notified = self.notify.notified();
                if self.opened.load(Ordering::SeqCst) {
                    return;
                }
                notified.await;
            }
        };
        assert!(
            tokio::time::timeout(Duration::from_secs(5), fut)
                .await
                .is_ok(),
            "timed out waiting on deterministic test gate: {label}"
        );
    }
}

pub struct MockRoute {
    pub body: Vec<u8>,
    pub gate: Option<Arc<Gate>>,
}

impl MockRoute {
    pub fn immediate(body: Vec<u8>) -> Self {
        Self { body, gate: None }
    }

    pub fn gated(body: Vec<u8>, gate: Arc<Gate>) -> Self {
        Self {
            body,
            gate: Some(gate),
        }
    }
}

use mortis_exec::{
    BinpkgMergeTask, BoxFuture, BuildEnv, BuildFailure, BuildRunner, BuildTask, ExecError,
    ExecEvent, ExecEventSink, FinalizeOutcome, HostMetrics, HostProbe, MemSnapshot, MergeOutcome,
    MergeProvider, MergedSummary, NativeMergeProvider, PortageMergeConfig, PortageMergeProvider,
    PsiSnapshot, StagedBuild, TmpdirSnapshot,
};
use mortis_merge::{MergeConfig, MergeFeatures};
use mortis_plan::PreservedLib;

pub const GIB: u64 = 1024 * 1024 * 1024;
static TMP_SEQ: AtomicUsize = AtomicUsize::new(0);

pub fn empty_solver_data() -> SolverData {
    SolverData {
        config: PortageConfig::default(),
        repos: RepoIndex::default(),
        vdb: VdbIndex::default(),
        binpkgs: BinpkgIndex::default(),
    }
}

pub fn temp_dir(label: &str) -> PathBuf {
    let ts = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "mortis-exec-test-{label}-{}-{ts}-{seq}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

pub fn action(kind: ActionKind, cpv: &str) -> PlannedAction {
    PlannedAction {
        kind,
        change: if kind == ActionKind::Uninstall {
            ChangeKind::Uninstall
        } else {
            ChangeKind::New
        },
        cpv: cpv.to_owned(),
        old_cpv: None,
        old_repo: None,
        slot: "0".to_owned(),
        subslot: None,
        repo: Some("gentoo".to_owned()),
        binhost: None,
        is_remote_binpkg: false,
        build_id: None,
        use_flags: Vec::new(),
        download_size: 0,
        keyword_tag: None,
        in_world: false,
        in_system: false,
        defined_phases: Vec::new(),
        ebuild_path: (kind == ActionKind::Ebuild)
            .then(|| PathBuf::from(format!("/repo/{cpv}.ebuild"))),
        deps: Vec::new(),
    }
}

pub fn plan(actions: Vec<PlannedAction>) -> ResolvePlan {
    ResolvePlan {
        schema_version: SCHEMA_VERSION,
        status: ResolveStatus::Resolved,
        actions,
        nomerge_nodes: Vec::new(),
        blockers: Vec::new(),
        warnings: Vec::new(),
        conflict: None,
        stats: ResolveStats::default(),
        skipped_updates: Vec::new(),
        rebuild_causes: Vec::new(),
        use_expand: Vec::new(),
        use_expand_hidden: Vec::new(),
        autounmask_applied: false,
        applied_changes: Vec::new(),
    }
}

pub fn digests_of(data: &[u8]) -> Digests {
    let mut map = Digests::new();
    map.insert(
        HashAlgo::Blake2b.portage_name().to_owned(),
        HashAlgo::Blake2b.hex_digest(data),
    );
    map.insert(
        HashAlgo::Sha512.portage_name().to_owned(),
        HashAlgo::Sha512.hex_digest(data),
    );
    map
}

pub fn ample_metrics() -> HostMetrics {
    HostMetrics {
        psi: Some(PsiSnapshot::default()),
        mem: Some(MemSnapshot {
            total_bytes: 64 * GIB,
            available_bytes: 48 * GIB,
        }),
        tmpdir: Some(TmpdirSnapshot {
            free_bytes: 40 * GIB,
            is_tmpfs: false,
            ..Default::default()
        }),
        load_avg_1m: Some(0.5),
        total_cores: 8,
        ..Default::default()
    }
}

#[derive(Debug)]
pub struct StaticProbe(pub Mutex<HostMetrics>);

impl StaticProbe {
    pub fn new(metrics: HostMetrics) -> Arc<Self> {
        Arc::new(Self(Mutex::new(metrics)))
    }

    pub fn set(&self, metrics: HostMetrics) {
        *self.0.lock().unwrap() = metrics;
    }
}

impl HostProbe for StaticProbe {
    fn probe(&self, _tmpdir: &std::path::Path) -> HostMetrics {
        self.0.lock().unwrap().clone()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedBinpkg {
    pub cpv: String,
    pub pkg_path: PathBuf,
    pub repo: Option<String>,
    pub binhost: Option<String>,
}

#[derive(Default)]
pub struct TraceState {
    pub log: Mutex<Vec<String>>,
    pub pretend_calls: Mutex<Vec<String>>,
    pub build_envs: Mutex<HashMap<String, BuildEnv>>,
    pub binpkg_merged: Mutex<Vec<RecordedBinpkg>>,
    pub finalized: Mutex<Vec<Vec<MergedSummary>>>,
    pub finalized_deselect: Mutex<Vec<Vec<String>>>,
    pub events: Mutex<Vec<String>>,
    pub active_builds: AtomicUsize,
    pub max_active_builds: AtomicUsize,
    pub active_merges: AtomicUsize,
    pub max_active_merges: AtomicUsize,
    pub active_builds_seen_during_merge: Mutex<HashMap<String, usize>>,
}

impl TraceState {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn push(&self, entry: impl Into<String>) {
        self.log.lock().unwrap().push(entry.into());
    }

    pub fn pos(&self, needle: &str) -> usize {
        let log = self.log.lock().unwrap();
        log.iter()
            .position(|s| s == needle)
            .unwrap_or_else(|| panic!("expected {needle:?} in trace: {log:?}"))
    }
}

pub type EventHook = Arc<dyn Fn(&str) + Send + Sync>;

pub struct TraceSink {
    pub trace: Arc<TraceState>,
    pub on_event: Option<EventHook>,
}

impl TraceSink {
    pub fn new(trace: Arc<TraceState>) -> Self {
        Self {
            trace,
            on_event: None,
        }
    }
}

impl ExecEventSink for TraceSink {
    fn event(&self, event: &ExecEvent<'_>) {
        let tag = match event {
            ExecEvent::PretendStarted { count } => format!("pretend_start:{count}"),
            ExecEvent::PretendProgress { done, total, cpv } => {
                format!("pretend_prog:{done}/{total}:{cpv}")
            }
            ExecEvent::PretendFinished { .. } => "pretend_end".into(),
            ExecEvent::FetchStarted { cpv } => format!("fetch_start:{cpv}"),
            ExecEvent::FetchProgress {
                cpv,
                name,
                bytes,
                total,
                done,
            } => format!("fetch_prog:{cpv}:{name}:{bytes}/{total:?}:{done}"),
            ExecEvent::FetchRetry {
                cpv,
                name,
                uri,
                reason,
            } => format!("fetch_retry:{cpv}:{name}:{uri}:{reason}"),
            ExecEvent::FetchFinished { cpv, ok } => format!("fetch_end:{cpv}:{ok}"),
            ExecEvent::BuildQueued { cpv } => format!("build_queued:{cpv}"),
            ExecEvent::AdmissionStatus { reason, waiting } => match reason {
                Some(r) => format!("admission:{r}:waiting={waiting}"),
                None => format!("admission:clear:waiting={waiting}"),
            },
            ExecEvent::JobserverStatus { target, capacity } => {
                format!("jobserver:{target}/{capacity}")
            }
            ExecEvent::BuildStarted {
                cpv,
                parallel_jobs,
                using_jobserver,
            } => format!("build_start:{cpv}:j{parallel_jobs}:js={using_jobserver}"),
            ExecEvent::BuildPhase { cpv, phase } => format!("build_phase:{cpv}:{phase}"),
            ExecEvent::BuildFinished { cpv, ok, .. } => format!("build_end:{cpv}:{ok}"),
            ExecEvent::BarrierWaiting { cpv, active_builds } => {
                format!("barrier_wait:{cpv}:{active_builds}")
            }
            ExecEvent::BarrierReleased { cpv } => format!("barrier_release:{cpv}"),
            ExecEvent::MergeStarted { cpv } => format!("merge_start:{cpv}"),
            ExecEvent::MergeFinished { item } => {
                format!("merge_end:{}:{:?}", item.cpv, item.outcome)
            }
            ExecEvent::UnmergeFinished { item } => {
                format!("unmerge_end:{}:{:?}", item.cpv, item.outcome)
            }
            ExecEvent::FinalizeStarted => "finalize_start".into(),
            ExecEvent::Notice { message } => format!("notice:{message}"),
            ExecEvent::WaveSummary {
                merged,
                unmerged,
                skipped,
                failed,
                ..
            } => format!("summary:{merged}/{unmerged}/{skipped}/{failed}"),
        };
        if let Some(cb) = &self.on_event {
            cb(&tag);
        }
        self.trace.events.lock().unwrap().push(tag);
    }
}

pub type CpvHook = Arc<dyn Fn(&str) + Send + Sync>;

pub struct MockRunner {
    pub trace: Arc<TraceState>,
    pub build_delays: HashMap<String, Duration>,
    pub build_elapsed_ms: HashMap<String, u64>,
    pub build_gates: HashMap<String, Arc<Gate>>,
    pub on_build_start: Option<CpvHook>,
    pub fail_build: HashMap<String, String>,
    pub fail_pretend: HashMap<String, String>,
}

impl MockRunner {
    pub fn new(trace: Arc<TraceState>) -> Self {
        Self {
            trace,
            build_delays: HashMap::new(),
            build_elapsed_ms: HashMap::new(),
            build_gates: HashMap::new(),
            on_build_start: None,
            fail_build: HashMap::new(),
            fail_pretend: HashMap::new(),
        }
    }
}

impl BuildRunner for MockRunner {
    fn pretend<'a>(&'a self, task: &'a BuildTask) -> BoxFuture<'a, Result<(), ExecError>> {
        Box::pin(async move {
            self.trace
                .pretend_calls
                .lock()
                .unwrap()
                .push(task.cpv.clone());
            self.trace.push(format!("pretend:{}", task.cpv));
            if let Some(msg) = self.fail_pretend.get(&task.cpv) {
                return Err(ExecError::Build(Box::new(BuildFailure {
                    cpv: task.cpv.clone(),
                    phase: Some("pretend".into()),
                    exit_code: Some(1),
                    headline: Some(msg.clone()),
                    log_path: None,
                    message: msg.clone(),
                })));
            }
            Ok(())
        })
    }

    fn build<'a>(
        &'a self,
        task: &'a BuildTask,
        opts: &'a BuildEnv,
        _sink: Option<Arc<dyn ExecEventSink>>,
        _runtime: Arc<mortis_exec::BuildRuntimeHandle>,
        _cancel: tokio::sync::watch::Receiver<bool>,
    ) -> BoxFuture<'a, Result<StagedBuild, ExecError>> {
        Box::pin(async move {
            self.trace
                .build_envs
                .lock()
                .unwrap()
                .insert(task.cpv.clone(), opts.clone());
            let cur = self.trace.active_builds.fetch_add(1, Ordering::SeqCst) + 1;
            self.trace
                .max_active_builds
                .fetch_max(cur, Ordering::SeqCst);
            self.trace.push(format!("build_start:{}", task.cpv));
            if let Some(cb) = &self.on_build_start {
                cb(&task.cpv);
            }

            struct ActiveGuard(Arc<TraceState>);
            impl Drop for ActiveGuard {
                fn drop(&mut self) {
                    self.0.active_builds.fetch_sub(1, Ordering::SeqCst);
                }
            }
            let _guard = ActiveGuard(Arc::clone(&self.trace));

            if let Some(gate) = self.build_gates.get(&task.cpv) {
                gate.wait(&format!("build:{}", task.cpv)).await;
            }
            if let Some(&d) = self.build_delays.get(&task.cpv) {
                tokio::time::sleep(d).await;
            }
            if let Some(msg) = self.fail_build.get(&task.cpv) {
                self.trace.push(format!("build_fail:{}", task.cpv));
                return Err(ExecError::Build(Box::new(BuildFailure {
                    cpv: task.cpv.clone(),
                    phase: Some("compile".into()),
                    exit_code: Some(1),
                    headline: Some(msg.clone()),
                    log_path: Some(PathBuf::from(format!(
                        "/tmp/{}.log",
                        task.cpv.replace('/', ":")
                    ))),
                    message: msg.clone(),
                })));
            }
            self.trace.push(format!("build_end:{}", task.cpv));
            let elapsed_ms = self.build_elapsed_ms.get(&task.cpv).copied().unwrap_or(1);
            Ok(StagedBuild {
                cpv: task.cpv.clone(),
                slot: task.slot.clone(),
                ebuild_path: task.ebuild_path.clone(),
                image_dir: Some(PathBuf::from("/tmp/mock-image")),
                build_dir: Some(PathBuf::from("/tmp/mock-builddir")),
                log_path: None,
                elapsed_ms,
            })
        })
    }

    fn clean<'a>(&'a self, _task: &'a BuildTask) -> BoxFuture<'a, Result<(), ExecError>> {
        Box::pin(async { Ok(()) })
    }
}

pub struct MockMerger {
    pub trace: Arc<TraceState>,
    pub merge_delays: HashMap<String, Duration>,
    pub on_merge_start: Option<CpvHook>,
    pub on_merge_end: Option<CpvHook>,
    pub merge_protected_files: HashMap<String, Vec<String>>,
    pub merge_preserved_libs: HashMap<String, Vec<PreservedLib>>,
    pub finalize_outcome: FinalizeOutcome,
}

impl MockMerger {
    pub fn new(trace: Arc<TraceState>) -> Self {
        Self {
            trace,
            merge_delays: HashMap::new(),
            on_merge_start: None,
            on_merge_end: None,
            merge_protected_files: HashMap::new(),
            merge_preserved_libs: HashMap::new(),
            finalize_outcome: FinalizeOutcome::default(),
        }
    }
}

impl MergeProvider for MockMerger {
    fn merge_ebuild<'a>(
        &'a self,
        staged: &'a StagedBuild,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async move {
            let conc = self.trace.active_merges.fetch_add(1, Ordering::SeqCst) + 1;
            self.trace
                .max_active_merges
                .fetch_max(conc, Ordering::SeqCst);
            let active_b = self.trace.active_builds.load(Ordering::SeqCst);
            self.trace
                .active_builds_seen_during_merge
                .lock()
                .unwrap()
                .insert(staged.cpv.clone(), active_b);
            self.trace.push(format!("merge_start:{}", staged.cpv));
            if let Some(cb) = &self.on_merge_start {
                cb(&staged.cpv);
            }
            if let Some(&d) = self.merge_delays.get(&staged.cpv) {
                tokio::time::sleep(d).await;
            }
            let active_b_end = self.trace.active_builds.load(Ordering::SeqCst);
            self.trace
                .active_builds_seen_during_merge
                .lock()
                .unwrap()
                .entry(staged.cpv.clone())
                .and_modify(|v| *v = (*v).max(active_b_end));
            self.trace.push(format!("merge_end:{}", staged.cpv));
            self.trace.active_merges.fetch_sub(1, Ordering::SeqCst);
            if let Some(cb) = &self.on_merge_end {
                cb(&staged.cpv);
            }
            Ok(MergeOutcome {
                elapsed_ms: 1,
                protected_files: self
                    .merge_protected_files
                    .get(&staged.cpv)
                    .cloned()
                    .unwrap_or_default(),
                preserved_libs: self
                    .merge_preserved_libs
                    .get(&staged.cpv)
                    .cloned()
                    .unwrap_or_default(),
                notices: Vec::new(),
            })
        })
    }

    fn merge_binpkg<'a>(
        &'a self,
        task: &'a BinpkgMergeTask,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async move {
            let conc = self.trace.active_merges.fetch_add(1, Ordering::SeqCst) + 1;
            self.trace
                .max_active_merges
                .fetch_max(conc, Ordering::SeqCst);
            self.trace
                .binpkg_merged
                .lock()
                .unwrap()
                .push(RecordedBinpkg {
                    cpv: task.cpv.clone(),
                    pkg_path: task.pkg_path.clone(),
                    repo: task.repo.clone(),
                    binhost: task.binhost.clone(),
                });
            self.trace.push(format!("merge_binpkg:{}", task.cpv));
            if let Some(&d) = self.merge_delays.get(&task.cpv) {
                tokio::time::sleep(d).await;
            }
            self.trace.active_merges.fetch_sub(1, Ordering::SeqCst);
            Ok(MergeOutcome {
                elapsed_ms: 1,
                protected_files: self
                    .merge_protected_files
                    .get(&task.cpv)
                    .cloned()
                    .unwrap_or_default(),
                preserved_libs: self
                    .merge_preserved_libs
                    .get(&task.cpv)
                    .cloned()
                    .unwrap_or_default(),
                notices: Vec::new(),
            })
        })
    }

    fn unmerge<'a>(
        &'a self,
        cpv: &'a str,
        _reason: &'a str,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async move {
            let conc = self.trace.active_merges.fetch_add(1, Ordering::SeqCst) + 1;
            self.trace
                .max_active_merges
                .fetch_max(conc, Ordering::SeqCst);
            let active_b = self.trace.active_builds.load(Ordering::SeqCst);
            self.trace
                .active_builds_seen_during_merge
                .lock()
                .unwrap()
                .insert(cpv.to_owned(), active_b);
            self.trace.push(format!("unmerge:{cpv}"));
            self.trace.active_merges.fetch_sub(1, Ordering::SeqCst);
            Ok(MergeOutcome {
                elapsed_ms: 1,
                protected_files: Vec::new(),
                preserved_libs: Vec::new(),
                notices: Vec::new(),
            })
        })
    }

    fn finalize_wave<'a>(
        &'a self,
        merged: &'a [MergedSummary],
        deselect: &'a [String],
    ) -> BoxFuture<'a, Result<FinalizeOutcome, ExecError>> {
        Box::pin(async move {
            self.trace.finalized.lock().unwrap().push(merged.to_vec());
            self.trace
                .finalized_deselect
                .lock()
                .unwrap()
                .push(deselect.to_vec());
            self.trace.push("finalize_wave");
            Ok(self.finalize_outcome.clone())
        })
    }
}

/// Spawns a tiny in-process loopback HTTP/1.1 server serving `(path -> MockRoute)`.
pub async fn spawn_mock_http(routes: HashMap<String, MockRoute>, trace: Arc<TraceState>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let routes = Arc::new(routes);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let routes = Arc::clone(&routes);
            let trace = Arc::clone(&trace);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let Ok(n) = stream.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/")
                    .to_owned();
                if let Some(route) = routes.get(&path) {
                    trace.push(format!("http_start:{path}"));
                    if let Some(gate) = &route.gate {
                        gate.wait(&format!("http:{path}")).await;
                    }
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        route.body.len()
                    );
                    let _ = stream.write_all(head.as_bytes()).await;
                    let _ = stream.write_all(&route.body).await;
                    let _ = stream.shutdown().await;
                    trace.push(format!("http_end:{path}"));
                } else {
                    let _ = stream
                        .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                }
            });
        }
    });
    format!("http://{addr}")
}

pub fn base_caps_with_sink(
    runner: MockRunner,
    merger: MockMerger,
    sink: TraceSink,
    probe: Arc<StaticProbe>,
) -> Capabilities {
    let mut caps = Capabilities::default();
    caps.provide(Arc::new(runner) as Arc<dyn BuildRunner>)
        .unwrap();
    caps.provide(Arc::new(merger) as Arc<dyn MergeProvider>)
        .unwrap();
    caps.provide(Arc::new(sink) as Arc<dyn ExecEventSink>)
        .unwrap();
    caps.provide(probe as Arc<dyn HostProbe>).unwrap();
    caps
}

pub fn base_caps(
    trace: &Arc<TraceState>,
    runner: MockRunner,
    merger: MockMerger,
    probe: Arc<StaticProbe>,
) -> Capabilities {
    base_caps_with_sink(runner, merger, TraceSink::new(Arc::clone(trace)), probe)
}

pub fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

/// Outer Portage `ebuild src_test` environment variables scrubbed from hermetic
/// integration test subprocesses (excluding `PORTAGE_CONFIGROOT`, `ROOT`,
/// `EPREFIX` which `MergeWorker::spawn` sets explicitly).
pub const OUTER_PORTAGE_ENV_SCRUB: &[&str] = &[
    "ABI",
    "ACCEPT_KEYWORDS",
    "ACCEPT_LICENSE",
    "ACCEPT_PROPERTIES",
    "ACCEPT_RESTRICT",
    "ALLOW_TEST",
    "ARCH",
    "BINPKG_FORMAT",
    "BINPKG_GPG_VERIFY_GPG_HOME",
    "BROOT",
    "CBUILD",
    "CHOST",
    "COLLISION_IGNORE",
    "CONFIG_PROTECT",
    "CONFIG_PROTECT_MASK",
    "DEFAULT_ABI",
    "DISTDIR",
    "EBUILD_DEFAULT_OPTS",
    "ELIBC",
    "EMERGE_DEFAULT_OPTS",
    "EROOT",
    "ESYSROOT",
    "FEATURES",
    "GENTOO_MIRRORS",
    "GNUMAKEFLAGS",
    "INSTALL_MASK",
    "KERNEL",
    "MAKEFLAGS",
    "MAKEOPTS",
    "MFLAGS",
    "MULTILIB_ABIS",
    "NOCONFMEM",
    "PKG_INSTALL_MASK",
    "PKGDIR",
    "PORTAGE_ACTUAL_DISTDIR",
    "PORTAGE_BINHOST",
    "PORTAGE_ELOG_CLASSES",
    "PORTAGE_ELOG_SYSTEM",
    "PORTAGE_GPG_DIR",
    "PORTAGE_IONICE_COMMAND",
    "PORTAGE_LOGDIR",
    "PORTAGE_NICENESS",
    "PORTAGE_OVERRIDE_EPREFIX",
    "PORTAGE_QUIET",
    "PORTAGE_REPOSITORIES",
    "PORTAGE_RSYNC_EXTRA_OPTS",
    "PORTAGE_TMPDIR",
    "PORTAGE_XATTR_EXCLUDE",
    "PORTDIR",
    "PORTDIR_OVERLAY",
    "REPLACED_BY_VERSION",
    "REPLACING_VERSIONS",
    "SANDBOX_ACTIVE",
    "SANDBOX_DENY",
    "SANDBOX_LOG",
    "SANDBOX_ON",
    "SANDBOX_PID",
    "SANDBOX_PREDICT",
    "SANDBOX_READ",
    "SANDBOX_VERBOSE",
    "SANDBOX_WRITE",
    "USE",
    "USERLAND",
];

/// Removes outer Portage `ebuild src_test` env vars (including `PORTAGE_CONFIGROOT`,
/// `ROOT`, `EPREFIX`, `SYSROOT`, and any ambient `PORTAGE_*`/`SANDBOX_*`) from `cmd`.
pub fn scrub_portage_env(cmd: &mut Command) -> &mut Command {
    for &key in OUTER_PORTAGE_ENV_SCRUB {
        cmd.env_remove(key);
    }
    for key in ["PORTAGE_CONFIGROOT", "ROOT", "EPREFIX", "SYSROOT"] {
        cmd.env_remove(key);
    }
    for (k, _) in std::env::vars_os() {
        if let Some(ks) = k.to_str()
            && (ks.starts_with("PORTAGE_") || ks.starts_with("SANDBOX_"))
        {
            cmd.env_remove(ks);
        }
    }
    cmd
}

/// Builds a hermetic isolated `python3 -I -X utf8` command with outer Portage
/// ebuild environment variables scrubbed.
pub fn clean_python_cmd() -> Command {
    let bin = if Path::new("/usr/bin/python3").is_file() {
        "/usr/bin/python3"
    } else {
        "python3"
    };
    let mut cmd = Command::new(bin);
    cmd.args(["-I", "-X", "utf8"]);
    scrub_portage_env(&mut cmd);
    cmd
}

pub fn has_python_portage() -> bool {
    clean_python_cmd()
        .args(["-c", "import portage"])
        .status()
        .is_ok_and(|s| s.success())
}

pub fn init_portage_repo(repo_dir: &Path, name: &str, masters: &str) {
    fs::create_dir_all(repo_dir.join("profiles")).unwrap();
    fs::create_dir_all(repo_dir.join("metadata")).unwrap();
    fs::write(repo_dir.join("profiles/repo_name"), format!("{name}\n")).unwrap();
    fs::write(repo_dir.join("profiles/categories"), "app-misc\n").unwrap();
    let layout = if masters.is_empty() {
        "masters =\nthin-manifests = true\n".to_owned()
    } else {
        format!("masters = {masters}\nthin-manifests = true\n")
    };
    fs::write(repo_dir.join("metadata/layout.conf"), layout).unwrap();
}

pub fn write_build_info(
    build_info: &Path,
    category: &str,
    pf: &str,
    defined_phases: &str,
    ebuild_body: Option<&str>,
) {
    fs::create_dir_all(build_info).unwrap();
    for (k, v) in [
        ("CATEGORY", category),
        ("PF", pf),
        ("SLOT", "0"),
        ("EAPI", "8"),
        ("DEFINED_PHASES", defined_phases),
    ] {
        fs::write(build_info.join(k), format!("{v}\n")).unwrap();
    }
    if let Some(body) = ebuild_body {
        fs::write(build_info.join(format!("{pf}.ebuild")), body).unwrap();
    }
}

/// Hermetic temporary Portage config/root/tmpdir harness for real-Portage
/// [`PortageMergeProvider`] and [`NativeMergeProvider`] integration tests.
#[derive(Debug)]
pub struct RealPortageEnv {
    pub dir: PathBuf,
    pub cfg_root: PathBuf,
    pub root: PathBuf,
    pub tmpdir: PathBuf,
    pub main_repo: PathBuf,
}

impl RealPortageEnv {
    /// Creates an isolated `cfg_root`, `root`, and `tmpdir` with a minimal
    /// EAPI 8 `make.profile` and `make.conf`. Pass `extra_make_conf` for
    /// test-specific settings (e.g. `PORTAGE_ELOG_*` or `CONFIG_PROTECT`).
    pub fn new(label: &str, extra_make_conf: &str) -> Self {
        let dir = temp_dir(label);
        let cfg_root = dir.join("cfg");
        let root = dir.join("root");
        let tmpdir = dir.join("tmp");
        let main_repo = dir.join("main-repo");
        fs::create_dir_all(cfg_root.join("etc/portage/make.profile")).unwrap();
        fs::create_dir_all(root.join("var/db/pkg")).unwrap();
        fs::create_dir_all(&tmpdir).unwrap();
        fs::write(
            cfg_root.join("etc/portage/make.profile/make.defaults"),
            "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\n",
        )
        .unwrap();
        fs::write(cfg_root.join("etc/portage/make.profile/eapi"), "8\n").unwrap();
        fs::write(
            cfg_root.join("etc/portage/make.conf"),
            format!(
                "PORTAGE_TMPDIR=\"{}\"\n\
                 DISTDIR=\"{}\"\n\
                 PKGDIR=\"{}\"\n\
                 FEATURES=\"-sandbox -usersandbox -userpriv -fakeroot -ipc-sandbox -network-sandbox -pid-sandbox -mount-sandbox\"\n\
                 {extra_make_conf}",
                tmpdir.display(),
                dir.join("dist").display(),
                dir.join("pkgs").display(),
            ),
        )
        .unwrap();
        Self {
            dir,
            cfg_root,
            root,
            tmpdir,
            main_repo,
        }
    }

    /// Initializes the minimal `gentoo` main repo and wires `etc/portage/repos.conf`.
    pub fn with_main_repo(self) -> Self {
        init_portage_repo(&self.main_repo, "gentoo", "");
        fs::write(
            self.cfg_root.join("etc/portage/repos.conf"),
            format!(
                "[DEFAULT]\nmain-repo = gentoo\n\n[gentoo]\nlocation = {}\n",
                self.main_repo.display()
            ),
        )
        .unwrap();
        self
    }

    /// Writes a hermetic system `python3` wrapper script that unsets outer
    /// Portage ebuild env vars while preserving `PORTAGE_CONFIGROOT`, `ROOT`,
    /// and `EPREFIX` supplied by [`PortageMergeProvider`], optionally running
    /// `extra_sh` before `exec`.
    pub fn write_clean_python_wrapper(&self, path: &Path, extra_sh: &str) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;

        let py_bin = if Path::new("/usr/bin/python3").is_file() {
            "/usr/bin/python3"
        } else {
            "python3"
        };
        let unset_list = OUTER_PORTAGE_ENV_SCRUB.join(" ");
        let script = format!(
            "#!/bin/sh\n\
             unset {unset_list}\n\
             if [ \"${{ROOT:-/}}\" != \"/\" ]; then unset SYSROOT; fi\n\
             {extra_sh}\n\
             exec {py_bin} \"$@\"\n"
        );
        fs::write(path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        path.to_path_buf()
    }

    /// Returns a reusable hermetic `python3` wrapper under `self.dir`.
    pub fn clean_python_bin(&self) -> PathBuf {
        let p = self.dir.join("clean-python3.sh");
        if !p.exists() {
            self.write_clean_python_wrapper(&p, "");
        }
        p
    }

    pub fn portage_provider(&self) -> PortageMergeProvider {
        PortageMergeProvider::new(PortageMergeConfig {
            python_bin: self.clean_python_bin(),
            config_root: self.cfg_root.clone(),
            root: self.root.clone(),
            eprefix: String::new(),
            binrepo_verify_signature: BTreeMap::new(),
            portage_tmpdir: Some(self.tmpdir.clone()),
        })
    }

    pub fn native_provider_with(&self, daemon: PortageMergeProvider) -> NativeMergeProvider {
        NativeMergeProvider::new(
            MergeConfig {
                root: self.root.clone(),
                eroot: self.root.clone(),
                config_root: self.cfg_root.clone(),
                vdb_dir: self.root.join("var/db/pkg"),
                tmpdir: self.tmpdir.clone(),
                config_protect: vec!["/etc".into()],
                config_protect_mask: Vec::new(),
                collision_ignore: Vec::new(),
                xattr_exclude: Vec::new(),
                install_mask: Vec::new(),
                has_user_bashrc: false,
                features: MergeFeatures::default(),
            },
            daemon,
            None,
            BTreeMap::new(),
            false,
        )
    }

    pub fn native_provider(&self) -> NativeMergeProvider {
        self.native_provider_with(self.portage_provider())
    }
}

pub fn combined_merge_script(rel: &str) -> String {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let common = fs::read_to_string(dir.join("src/merge_common.py")).unwrap();
    let worker = fs::read_to_string(dir.join(rel)).unwrap();
    format!("{common}\n{worker}")
}

impl Drop for RealPortageEnv {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}
