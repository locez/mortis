//! Persistent Portage [`MergeProvider`] backed by a dual-slot pool of
//! embedded Python daemons (`merge_helper.py` for slim native lifecycle hooks
//! and `portage_merge_fallback.py` for cold-path `--merge=portage` fallbacks).
//!
//! Each daemon slot is spawned lazily on first demand as a
//! process-group-isolated `python3 -I -B -X utf8 -c <helper> daemon` so
//! `portage`, `vartree`, `bintree`, `portdb`, and `global_event_loop()` stay
//! warm across an entire wave instead of paying Python + Portage startup per
//! package. Child `stderr` is drained continuously into a bounded ring buffer
//! (preventing pipe deadlocks while preserving trailing diagnostic lines on
//! failure), and active daemons are shut down cleanly via `{"cmd":"quit"}`
//! after `finalize_wave` (or on drop).

#[path = "portage_merge_worker.rs"]
mod worker;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use mortis_plan::{ElogEntry, PreservedLib, ResolvePlan};
use mortis_store::config::{PortageConfig, resolve_system_python};
use mortis_store::sys::root_path::resolve_in_root_path;
use tokio::sync::Mutex;

use crate::native_finalize::{build_record_atoms, extract_wave_merge_context, merge_elogs};
use crate::phase_env::stage_phase_build_dir;
use crate::seam::{
    BinpkgMergeTask, BoxFuture, ExecError, FinalizeOutcome, MergeOutcome, MergeProvider,
    MergedSummary, StagedBuild,
};

pub use worker::resolve_emerge;
use worker::{
    HelperResponse, HelperScript, MAX_RPC_RESPONSE_BYTES, MergeWorker, ResponseLine,
    format_crash_error, parse_elogs_field, parse_helper_response,
};
#[cfg(test)]
use worker::{MERGE_HELPER_PY, PORTAGE_MERGE_FALLBACK_PY};

/// Default per-RPC timeout protecting against a wedged Portage daemon while
/// remaining generous for heavy `dblink.merge` / `pkg_postinst` hooks.
const DEFAULT_RPC_TIMEOUT: Duration = Duration::from_secs(1800);

/// Configuration for [`PortageMergeProvider`].
#[derive(Debug, Clone)]
pub struct PortageMergeConfig {
    /// Python 3 interpreter carrying the `portage` module (default `"python3"`).
    pub python_bin: PathBuf,
    /// `PORTAGE_CONFIGROOT`.
    pub config_root: PathBuf,
    /// Target `ROOT`.
    pub root: PathBuf,
    /// Target `EPREFIX` (empty string for non-prefix hosts; propagated to
    /// `merge_helper.py` so `EROOT` matches native merges) (`M-08`).
    pub eprefix: String,
    /// Per-binhost `verify-signature` policy from `binrepos.conf` (`binhost -> policy`).
    pub binrepo_verify_signature: BTreeMap<String, Option<bool>>,
    /// Preferred parent directory for temporary `run-phase` staging trees
    /// (`PORTAGE_TMPDIR`). Falls back to a `portage`-traversable OS temp dir
    /// (`$TMPDIR` / `/tmp`) when unset or unusable.
    pub portage_tmpdir: Option<PathBuf>,
}

impl Default for PortageMergeConfig {
    fn default() -> Self {
        Self {
            python_bin: PathBuf::from("python3"),
            config_root: PathBuf::from("/"),
            root: PathBuf::from("/"),
            eprefix: String::new(),
            binrepo_verify_signature: BTreeMap::new(),
            portage_tmpdir: None,
        }
    }
}

impl PortageMergeConfig {
    /// Derives merge helper settings from a loaded [`PortageConfig`].
    pub fn from_config(config: &PortageConfig) -> Self {
        let binrepo_verify_signature = config
            .binrepos
            .iter()
            .map(|b| (b.name.clone(), b.verify_signature))
            .collect();
        let eprefix = if !config.eprefix.is_empty() {
            config.eprefix.clone()
        } else {
            config.vars.get("EPREFIX").cloned().unwrap_or_default()
        };
        let portage_tmpdir = config
            .var("PORTAGE_TMPDIR")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        Self {
            python_bin: resolve_system_python(&eprefix),
            config_root: config.config_root.clone(),
            root: config.root.clone(),
            eprefix,
            binrepo_verify_signature,
            portage_tmpdir,
        }
    }

    /// Returns effective `EROOT` (`root` joined with `eprefix` when non-empty).
    pub fn eroot(&self) -> PathBuf {
        let ep = self.eprefix.trim().trim_matches('/');
        if ep.is_empty() {
            self.root.clone()
        } else {
            self.root.join(ep)
        }
    }
}

#[derive(Debug, Default)]
struct WaveMutationState {
    had_mutation: bool,
    pre_info_mtime: Option<Option<(i64, i64)>>,
    elogs: Vec<ElogEntry>,
    soft_blockers: BTreeMap<String, Vec<String>>,
}

fn dir_mtime_ns(path: &Path) -> Option<(i64, i64)> {
    fs::metadata(path)
        .ok()
        .filter(|m| m.is_dir())
        .map(|m| (m.mtime(), m.mtime_nsec()))
}

/// Resolves effective `PORTAGE_TMPDIR` for a `run-phase` request, preferring
/// any valid absolute per-package `"portage_tmpdir"` override in `req` (e.g.
/// from `package.env` via `DaemonLifecycleHook`, rejecting relative paths or
/// `..` traversal) ahead of the provider's global `PORTAGE_TMPDIR`.
pub(crate) fn resolve_phase_portage_tmpdir(
    req: &serde_json::Value,
    default_tmpdir: Option<&Path>,
) -> Option<PathBuf> {
    let is_safe_tmpdir =
        |p: &Path| p.is_absolute() && !p.components().any(|c| matches!(c, Component::ParentDir));
    req.get("portage_tmpdir")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .filter(|p| is_safe_tmpdir(p))
        .or_else(|| {
            default_tmpdir
                .filter(|p| !p.as_os_str().is_empty() && is_safe_tmpdir(p))
                .map(Path::to_path_buf)
        })
}

#[derive(Debug, Default)]
struct WorkerPool {
    native: Option<MergeWorker>,
    fallback: Option<MergeWorker>,
}

impl WorkerPool {
    fn slot_mut(&mut self, script: HelperScript) -> &mut Option<MergeWorker> {
        match script {
            HelperScript::NativeBridge => &mut self.native,
            HelperScript::PortageFallback => &mut self.fallback,
        }
    }
}

/// Serialized [`MergeProvider`] backed by Portage's native `dblink.merge` /
/// `gpkg` / `unmerge` / `env_update` via persistent embedded Python daemons
/// (`merge_helper.py` for native lifecycle hooks and
/// `portage_merge_fallback.py` for cold-path `--merge=portage` fallback).
#[derive(Debug, Clone)]
pub struct PortageMergeProvider {
    config: PortageMergeConfig,
    rpc_timeout: Duration,
    workers: Arc<Mutex<WorkerPool>>,
    wave_state: Arc<StdMutex<WaveMutationState>>,
}

impl PortageMergeProvider {
    /// Creates a merge provider from explicit [`PortageMergeConfig`].
    pub fn new(config: PortageMergeConfig) -> Self {
        Self {
            config,
            rpc_timeout: DEFAULT_RPC_TIMEOUT,
            workers: Arc::new(Mutex::new(WorkerPool::default())),
            wave_state: Arc::new(StdMutex::new(WaveMutationState::default())),
        }
    }

    /// Overrides the per-RPC daemon timeout (default 30 minutes).
    pub fn with_rpc_timeout(mut self, timeout: Duration) -> Self {
        self.rpc_timeout = timeout;
        self
    }

    fn note_pre_mutation(&self) {
        if let Ok(mut st) = self.wave_state.lock()
            && st.pre_info_mtime.is_none()
        {
            st.pre_info_mtime = Some(dir_mtime_ns(&self.config.eroot().join("usr/share/info")));
        }
    }

    fn mark_mutated(&self) {
        if let Ok(mut st) = self.wave_state.lock() {
            st.had_mutation = true;
        }
    }

    fn record_elogs(&self, entries: Vec<ElogEntry>) {
        if entries.is_empty() {
            return;
        }
        if let Ok(mut st) = self.wave_state.lock() {
            st.elogs.extend(entries);
        }
    }

    pub(crate) fn take_elogs(&self) -> Vec<ElogEntry> {
        let raw = self
            .wave_state
            .lock()
            .map(|mut st| std::mem::take(&mut st.elogs))
            .unwrap_or_default();
        merge_elogs(raw)
    }

    fn soft_blockers_for(&self, cpv: &str) -> Vec<String> {
        self.wave_state
            .lock()
            .ok()
            .and_then(|st| st.soft_blockers.get(cpv).cloned())
            .unwrap_or_default()
    }

    fn take_mutation_flags(&self) -> (bool, Option<Option<(i64, i64)>>) {
        self.wave_state
            .lock()
            .map(|mut st| {
                let had = std::mem::take(&mut st.had_mutation);
                let mtime = st.pre_info_mtime.take();
                st.soft_blockers.clear();
                (had, mtime)
            })
            .unwrap_or_default()
    }

    /// Runs daemon finalization without triggering `PortageMergeProvider`'s
    /// standalone `regen_info_dirs` hook (used when [`crate::NativeMergeProvider`]
    /// coordinates exact `touched_info_dir` regeneration itself).
    pub(crate) async fn finalize_wave_daemon_only(
        &self,
        merged: &[MergedSummary],
        deselect: &[String],
    ) -> Result<FinalizeOutcome, ExecError> {
        let _ = self.take_mutation_flags();
        self.invoke_finalize_wave(merged, deselect, true)
            .await
            .map(|(outcome, _)| outcome)
    }

    async fn select_finalize_script(&self, prefer_native_bridge: bool) -> HelperScript {
        let (script, extra_to_shutdown) = {
            let mut pool = self.workers.lock().await;
            if pool.native.as_mut().is_some_and(MergeWorker::has_exited)
                && let Some(dead) = pool.native.take()
            {
                let _ = dead.reap_crashed().await;
            }
            if pool.fallback.as_mut().is_some_and(MergeWorker::has_exited)
                && let Some(dead) = pool.fallback.take()
            {
                let _ = dead.reap_crashed().await;
            }
            if pool.fallback.is_some() {
                (HelperScript::PortageFallback, pool.native.take())
            } else if pool.native.is_some() || prefer_native_bridge {
                (HelperScript::NativeBridge, None)
            } else {
                (HelperScript::PortageFallback, None)
            }
        };
        if let Some(extra) = extra_to_shutdown {
            extra.shutdown().await;
        }
        script
    }

    async fn invoke_finalize_wave(
        &self,
        merged: &[MergedSummary],
        deselect: &[String],
        prefer_native_bridge: bool,
    ) -> Result<(FinalizeOutcome, HelperResponse), ExecError> {
        let script = self.select_finalize_script(prefer_native_bridge).await;
        let (subcommand, payload) = match script {
            HelperScript::NativeBridge => (
                "env-update",
                serde_json::json!({
                    "finalize": true,
                    "config_root": self.config.config_root,
                    "root": self.config.root,
                    "eprefix": self.config.eprefix,
                }),
            ),
            HelperScript::PortageFallback => (
                "finalize-wave",
                serde_json::json!({
                    "config_root": self.config.config_root,
                    "root": self.config.root,
                    "eprefix": self.config.eprefix,
                }),
            ),
        };
        let resp = self
            .invoke_helper(script, subcommand, "wave", payload, true)
            .await?;

        let elogs = merge_elogs(self.take_elogs().into_iter().chain(resp.elogs.clone()));

        let cfg_root = if self.config.root.as_os_str().is_empty() {
            PathBuf::from("/")
        } else {
            self.config.root.clone()
        };
        let eroot = resp.eroot.clone().unwrap_or_else(|| self.config.eroot());
        let eff_root = if eroot.starts_with(&cfg_root) {
            cfg_root
        } else {
            eroot.clone()
        };
        let root_exists = eroot.is_dir() || eff_root.is_dir();

        let need_rust_world = !resp.has_world_fields && root_exists;
        let need_rust_plibs = !resp.has_preserved_libs && eroot.is_dir();
        let rust_cfg_protect = resp.config_protect.clone().filter(|_| root_exists);
        let rust_cfg_mask = resp.config_protect_mask.clone().unwrap_or_default();

        let (world_outcome, rust_plibs, rust_protected) =
            if need_rust_world || need_rust_plibs || rust_cfg_protect.is_some() {
                let record_atoms = if need_rust_world {
                    build_record_atoms(merged)
                } else {
                    Vec::new()
                };
                let deselect_owned = if need_rust_world {
                    deselect.to_vec()
                } else {
                    Vec::new()
                };
                let eff_root_bg = eff_root.clone();
                let eroot_bg = eroot.clone();
                tokio::task::spawn_blocking(move || {
                    let world = if need_rust_world {
                        Some(
                            mortis_merge::finalize::update_world_locked_in_root(
                                &eff_root_bg,
                                &eroot_bg,
                                &record_atoms,
                                &deselect_owned,
                            )
                            .map_err(|e| ExecError::Merge {
                                cpv: "wave".to_owned(),
                                message: format!("failed to update @world: {e}"),
                            })?,
                        )
                    } else {
                        None
                    };
                    let plibs = if need_rust_plibs {
                        Some(
                            mortis_merge::finalize::read_preserved_libs_summary_in_root(
                                &eff_root_bg,
                                &eroot_bg,
                            )
                            .map_err(|e| ExecError::Merge {
                                cpv: "wave".to_owned(),
                                message: format!("failed to read preserved_libs_registry: {e}"),
                            })?
                            .into_iter()
                            .map(|(cpv, paths)| PreservedLib { cpv, paths })
                            .collect::<Vec<_>>(),
                        )
                    } else {
                        None
                    };
                    let protected = rust_cfg_protect.map(|cp| {
                        mortis_merge::finalize::find_cfg_updates_in_root(
                            &eff_root_bg,
                            &eroot_bg,
                            &cp,
                            &rust_cfg_mask,
                        )
                    });
                    Ok::<_, ExecError>((world, plibs, protected))
                })
                .await
                .map_err(|e| ExecError::Merge {
                    cpv: "wave".to_owned(),
                    message: format!("finalize worker task panicked: {e}"),
                })??
            } else {
                (None, None, None)
            };

        let (world_notices, recorded_world, deselected_world) = match world_outcome {
            Some(w) => (w.world_notices, w.recorded_world, w.deselected_world),
            None => (
                resp.world_notices.clone(),
                resp.recorded_world.clone(),
                resp.deselected_world.clone(),
            ),
        };
        let preserved_libs = rust_plibs.unwrap_or_else(|| resp.preserved_libs.clone());
        let protected_files = rust_protected.unwrap_or_else(|| {
            if resp.has_protected_files {
                resp.protected_files.clone()
            } else {
                Vec::new()
            }
        });

        let outcome = FinalizeOutcome {
            elogs,
            protected_files,
            preserved_libs,
            world_notices,
            recorded_world,
            deselected_world,
            notices: resp.notices.clone(),
        };
        Ok((outcome, resp))
    }

    /// Creates a merge provider from a loaded [`PortageConfig`].
    pub fn from_config(config: &PortageConfig) -> Self {
        Self::new(PortageMergeConfig::from_config(config))
    }

    /// Runs `portage.env_update(makelinks=1)` over the warm persistent daemon
    /// without shutting it down (used mid-wave when a merged/unmerged package
    /// modifies `/etc/env.d/`).
    pub(crate) async fn env_update(&self, cpv_label: &str) -> Result<Vec<String>, ExecError> {
        let payload = serde_json::json!({
            "config_root": self.config.config_root,
            "root": self.config.root,
            "eprefix": self.config.eprefix,
        });
        self.invoke_helper(
            HelperScript::NativeBridge,
            "env-update",
            cpv_label,
            payload,
            false,
        )
        .await
        .map(|r| r.notices)
    }

    /// Runs `portage.elog.elog_process` over the warm persistent daemon for a
    /// source build when `PORTAGE_ELOG_SYSTEM` includes non-`echo` modules
    /// (`save`, `save_summary`, `mail`, `syslog`, etc.) (`M-14`, `PAR-6`).
    pub(crate) async fn elog_process(
        &self,
        cpv: &str,
        slot: &str,
        repo: Option<&str>,
        build_dir: &Path,
        log_path: Option<&Path>,
    ) -> Result<Vec<String>, ExecError> {
        let payload = serde_json::json!({
            "cpv": cpv,
            "slot": slot,
            "repo": repo,
            "build_dir": build_dir,
            "log_path": log_path,
            "config_root": self.config.config_root,
            "root": self.config.root,
            "eprefix": self.config.eprefix,
        });
        self.invoke_helper(
            HelperScript::NativeBridge,
            "elog-process",
            cpv,
            payload,
            false,
        )
        .await
        .map(|r| r.notices)
    }

    /// Executes a single ebuild lifecycle phase (`setup`, `preinst`,
    /// `postinst`, `prerm`, `postrm`) over the warm persistent native bridge
    /// daemon, staging `PORTAGE_BUILDDIR` and decompressing `environment.bz2`
    /// in pure Rust with RAII temporary-directory cleanup (`SEC-2`).
    pub async fn run_phase(
        &self,
        mut req: serde_json::Value,
        cpv_label: &str,
    ) -> Result<Vec<String>, ExecError> {
        let phase = req
            .get("phase")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_owned();
        if !matches!(
            phase.as_str(),
            "pretend" | "setup" | "instprep" | "preinst" | "postinst" | "prerm" | "postrm"
        ) {
            return Err(ExecError::Merge {
                cpv: cpv_label.to_owned(),
                message: format!("unsupported phase: {phase}"),
            });
        }
        let is_rm = matches!(phase.as_str(), "prerm" | "postrm");
        let build_dir = req
            .get("build_dir")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let vdb_dir = req
            .get("vdb_dir")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let effective_root = req
            .get("root")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                if self.config.root.as_os_str().is_empty() {
                    PathBuf::from("/")
                } else {
                    self.config.root.clone()
                }
            });
        let portage_tmpdir =
            resolve_phase_portage_tmpdir(&req, self.config.portage_tmpdir.as_deref());
        let cpv_err = cpv_label.to_owned();
        let phase_err = phase.clone();
        let staged = tokio::task::spawn_blocking(move || {
            stage_phase_build_dir(
                build_dir.as_deref(),
                vdb_dir.as_deref(),
                &effective_root,
                portage_tmpdir.as_deref(),
                is_rm,
            )
        })
        .await
        .map_err(|e| ExecError::Merge {
            cpv: cpv_err.clone(),
            message: format!("phase environment staging task panicked: {e}"),
        })?
        .map_err(|e| ExecError::Merge {
            cpv: cpv_err,
            message: format!("failed to extract environment for {phase_err} ({cpv_label}): {e}"),
        })?;

        if let Some(obj) = req.as_object_mut() {
            obj.remove("portage_tmpdir");
            obj.insert("build_dir".to_owned(), serde_json::json!(staged.path()));
            obj.entry("config_root")
                .or_insert_with(|| serde_json::json!(self.config.config_root));
            obj.entry("root")
                .or_insert_with(|| serde_json::json!(self.config.root));
            obj.entry("eprefix")
                .or_insert_with(|| serde_json::json!(self.config.eprefix));
        }
        let res = self
            .invoke_helper(
                HelperScript::NativeBridge,
                "run-phase",
                cpv_label,
                req,
                false,
            )
            .await
            .map(|r| r.notices);
        // Clean up owned temp dir off the async executor on normal completion;
        // `Drop` still guarantees cleanup on async cancellation or panic.
        let _ = tokio::task::spawn_blocking(move || drop(staged)).await;
        res
    }

    async fn invoke_helper(
        &self,
        script: HelperScript,
        subcommand: &str,
        cpv_label: &str,
        mut payload: serde_json::Value,
        shutdown_after: bool,
    ) -> Result<HelperResponse, ExecError> {
        if let Some(obj) = payload.as_object_mut() {
            obj.insert(
                "cmd".to_owned(),
                serde_json::Value::String(subcommand.to_owned()),
            );
        }
        let mut body = serde_json::to_vec(&payload).map_err(|e| ExecError::Merge {
            cpv: cpv_label.to_owned(),
            message: format!("serialize helper request: {e}"),
        })?;
        body.push(b'\n');

        let mut pool = self.workers.lock().await;
        let slot = pool.slot_mut(script);
        if slot.as_mut().is_some_and(MergeWorker::has_exited)
            && let Some(dead) = slot.take()
        {
            let _ = dead.reap_crashed().await;
        }
        // Take ownership of the worker out of the mutex BEFORE starting I/O so
        // if this RPC future is cancelled/dropped mid-flight, `worker` drops
        // (closing stdin + killing child) and `*slot` stays `None` — guaranteeing
        // the next RPC spawns a fresh daemon with zero stdout desync!
        let mut worker = match slot.take() {
            Some(w) => w,
            None => MergeWorker::spawn(&self.config, script, subcommand, cpv_label)?,
        };
        worker.clear_stderr();

        let rpc_res = tokio::time::timeout(self.rpc_timeout, async {
            worker.send_request_line(&body).await?;
            worker.read_response_line().await
        })
        .await;

        let resp_line = match rpc_res {
            Ok(Ok(ResponseLine::Complete(line))) => line,
            Ok(Ok(ResponseLine::TruncatedEof)) => {
                let (status, tail) = worker.reap_crashed().await;
                return Err(format_crash_error(
                    subcommand, cpv_label, status, &tail, None,
                ));
            }
            Ok(Ok(ResponseLine::TooLarge)) => {
                let tail = worker.kill_and_reap().await;
                let header = format!(
                    "merge_helper {subcommand} response exceeded {} byte framing limit",
                    MAX_RPC_RESPONSE_BYTES
                );
                let message = if tail.is_empty() {
                    header
                } else {
                    format!("{header}:\n{tail}")
                };
                return Err(ExecError::Merge {
                    cpv: cpv_label.to_owned(),
                    message,
                });
            }
            Ok(Err(io_err)) => {
                let (status, tail) = worker.reap_crashed().await;
                return Err(format_crash_error(
                    subcommand,
                    cpv_label,
                    status,
                    &tail,
                    Some(&io_err.to_string()),
                ));
            }
            Err(_) => {
                let tail = worker.kill_and_reap().await;
                let header = format!(
                    "merge_helper {subcommand} timed out after {}s",
                    self.rpc_timeout.as_secs()
                );
                let message = if tail.is_empty() {
                    header
                } else {
                    format!("{header}:\n{tail}")
                };
                return Err(ExecError::Merge {
                    cpv: cpv_label.to_owned(),
                    message,
                });
            }
        };

        let parsed_res: Result<serde_json::Value, _> = serde_json::from_str(resp_line.trim());
        let outcome = match parsed_res {
            Ok(parsed) => {
                let ok = parsed.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
                if ok {
                    let resp = parse_helper_response(&parsed);
                    if !shutdown_after && !resp.elogs.is_empty() {
                        self.record_elogs(resp.elogs.clone());
                    }
                    Ok(resp)
                } else {
                    let err_elogs = parse_elogs_field(&parsed);
                    if !err_elogs.is_empty() {
                        self.record_elogs(err_elogs);
                    }
                    let err_msg = match parsed.get("error").and_then(|v| v.as_str()) {
                        Some(msg) if !msg.is_empty() => msg.to_owned(),
                        _ => {
                            let tail = worker.settle_stderr_tail().await;
                            if tail.is_empty() {
                                format!("merge_helper {subcommand} returned ok=false")
                            } else {
                                format!("merge_helper {subcommand} failed:\n{tail}")
                            }
                        }
                    };
                    Err(ExecError::Merge {
                        cpv: cpv_label.to_owned(),
                        message: err_msg,
                    })
                }
            }
            Err(parse_err) => {
                // Protocol desync: discard worker so subsequent requests respawn cleanly.
                let tail = worker.settle_stderr_tail().await;
                worker.shutdown().await;
                let message = if tail.is_empty() {
                    format!("merge_helper {subcommand} returned invalid JSON: {parse_err}")
                } else {
                    format!(
                        "merge_helper {subcommand} returned invalid JSON ({parse_err}):\n{tail}"
                    )
                };
                return Err(ExecError::Merge {
                    cpv: cpv_label.to_owned(),
                    message,
                });
            }
        };

        if shutdown_after {
            worker.shutdown().await;
        } else {
            *slot = Some(worker);
        }
        outcome
    }
}

impl MergeProvider for PortageMergeProvider {
    fn configure_wave_plan(&self, plan: &ResolvePlan) {
        let ctx = extract_wave_merge_context(plan);
        if let Ok(mut st) = self.wave_state.lock() {
            st.soft_blockers = ctx.soft_blockers;
        }
    }

    fn merge_ebuild<'a>(
        &'a self,
        staged: &'a StagedBuild,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async move {
            let t0 = Instant::now();
            self.note_pre_mutation();
            let soft_blockers = self.soft_blockers_for(&staged.cpv);
            let payload = serde_json::json!({
                "cpv": staged.cpv,
                "slot": staged.slot,
                "ebuild_path": staged.ebuild_path,
                "image_dir": staged.image_dir,
                "build_dir": staged.build_dir,
                "log_path": staged.log_path,
                "soft_blockers": soft_blockers,
                "config_root": self.config.config_root,
                "root": self.config.root,
                "eprefix": self.config.eprefix,
            });
            let resp = self
                .invoke_helper(
                    HelperScript::PortageFallback,
                    "merge-ebuild",
                    &staged.cpv,
                    payload,
                    false,
                )
                .await?;
            self.mark_mutated();
            Ok(MergeOutcome {
                elapsed_ms: t0.elapsed().as_millis() as u64,
                protected_files: resp.protected_files,
                preserved_libs: resp.preserved_libs,
                notices: resp.notices,
            })
        })
    }

    fn merge_binpkg<'a>(
        &'a self,
        task: &'a BinpkgMergeTask,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async move {
            let t0 = Instant::now();
            self.note_pre_mutation();
            let verify_signature = task
                .binhost
                .as_deref()
                .and_then(|r| self.config.binrepo_verify_signature.get(r).copied())
                .flatten();
            let soft_blockers = self.soft_blockers_for(&task.cpv);
            let payload = serde_json::json!({
                "cpv": task.cpv,
                "slot": task.slot,
                "pkg_path": task.pkg_path,
                "build_id": task.build_id,
                "repo": task.repo,
                "binhost": task.binhost,
                "verify_signature": verify_signature,
                "soft_blockers": soft_blockers,
                "config_root": self.config.config_root,
                "root": self.config.root,
                "eprefix": self.config.eprefix,
            });
            let resp = self
                .invoke_helper(
                    HelperScript::PortageFallback,
                    "merge-binpkg",
                    &task.cpv,
                    payload,
                    false,
                )
                .await?;
            self.mark_mutated();
            Ok(MergeOutcome {
                elapsed_ms: t0.elapsed().as_millis() as u64,
                protected_files: resp.protected_files,
                preserved_libs: resp.preserved_libs,
                notices: resp.notices,
            })
        })
    }

    fn unmerge<'a>(
        &'a self,
        cpv: &'a str,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async move {
            let t0 = Instant::now();
            self.note_pre_mutation();
            let payload = serde_json::json!({
                "cpv": cpv,
                "reason": reason,
                "config_root": self.config.config_root,
                "root": self.config.root,
                "eprefix": self.config.eprefix,
            });
            let resp = self
                .invoke_helper(
                    HelperScript::PortageFallback,
                    "unmerge",
                    cpv,
                    payload,
                    false,
                )
                .await?;
            self.mark_mutated();
            Ok(MergeOutcome {
                elapsed_ms: t0.elapsed().as_millis() as u64,
                protected_files: resp.protected_files,
                preserved_libs: resp.preserved_libs,
                notices: resp.notices,
            })
        })
    }

    fn finalize_wave<'a>(
        &'a self,
        merged: &'a [MergedSummary],
        deselect: &'a [String],
    ) -> BoxFuture<'a, Result<FinalizeOutcome, ExecError>> {
        Box::pin(async move {
            let (had_mutation, pre_info_mtime) = self.take_mutation_flags();
            let (outcome, resp) = self.invoke_finalize_wave(merged, deselect, false).await?;
            let eroot = resp.eroot.unwrap_or_else(|| self.config.eroot());
            if !resp.noinfo && (!merged.is_empty() || had_mutation) {
                let info_dirs = crate::native_finalize::resolve_info_dirs(
                    &self.config.root,
                    &eroot,
                    resp.infopath.as_deref(),
                    resp.infodir.as_deref(),
                );
                let eff_root = if self.config.root.as_os_str().is_empty() {
                    Path::new("/")
                } else {
                    self.config.root.as_path()
                };
                let default_info =
                    resolve_in_root_path(eff_root, &eroot.join("usr/share/info"), false)
                        .unwrap_or_else(|_| eroot.join("usr/share/info"));
                let has_extra_dir = info_dirs.iter().any(|d| {
                    let raw = eroot.join(d.trim_start_matches('/'));
                    resolve_in_root_path(eff_root, &raw, false)
                        .ok()
                        .is_some_and(|p| {
                            p != default_info
                                && fs::symlink_metadata(&p).is_ok_and(|m| m.file_type().is_dir())
                        })
                });
                let default_is_dir =
                    fs::symlink_metadata(&default_info).is_ok_and(|m| m.file_type().is_dir());
                let should_regen = has_extra_dir
                    || (default_is_dir
                        && (eroot != self.config.eroot()
                            || fs::symlink_metadata(default_info.join("dir")).is_err()
                            || pre_info_mtime
                                .is_none_or(|pre| pre != dir_mtime_ns(&default_info))));
                if should_regen {
                    let _ = tokio::task::spawn_blocking(move || {
                        let refs: Vec<&str> = info_dirs.iter().map(String::as_str).collect();
                        mortis_merge::finalize::regen_info_dirs(&eroot, &refs);
                    })
                    .await;
                }
            }
            Ok(outcome)
        })
    }

    fn drain_elogs(&self) -> Vec<ElogEntry> {
        self.take_elogs()
    }
}

#[cfg(test)]
#[path = "portage_merge_tests.rs"]
mod tests;
