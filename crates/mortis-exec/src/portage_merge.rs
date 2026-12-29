//! Persistent Portage 3.0.83 [`MergeProvider`] backed by an embedded Python
//! daemon (`merge_helper.py daemon`).
//!
//! Lazily spawns a single process-group-isolated `python3 -c <helper> daemon`
//! on the first merge/unmerge request so `portage`, `vartree`, `bintree`,
//! `portdb`, and `global_event_loop()` stay warm across an entire wave instead
//! of paying Python + Portage startup per package. Child `stderr` is drained
//! continuously into a bounded ring buffer (preventing pipe deadlocks while
//! preserving trailing diagnostic lines on failure), and the daemon is shut
//! down cleanly via `{"cmd":"quit"}` after `finalize_wave` (or on drop).

#[path = "portage_merge_worker.rs"]
mod worker;

use std::collections::BTreeMap;
#[cfg(test)]
use std::ffi::OsStr;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::{Duration, Instant};

use mortis_store::config::PortageConfig;
use tokio::sync::Mutex;

use crate::seam::{
    BinpkgMergeTask, BoxFuture, ExecError, FinalizeOutcome, MergeOutcome, MergeProvider,
    MergedSummary, StagedBuild,
};

use worker::{HelperResponse, MergeWorker, format_crash_error, parse_helper_response};
#[cfg(test)]
use worker::{MERGE_HELPER_PY, resolve_system_python_with};
pub(crate) use worker::{PYTHON_ENV_SCRUB, resolve_system_python};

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
}

impl Default for PortageMergeConfig {
    fn default() -> Self {
        Self {
            python_bin: PathBuf::from("python3"),
            config_root: PathBuf::from("/"),
            root: PathBuf::from("/"),
            eprefix: String::new(),
            binrepo_verify_signature: BTreeMap::new(),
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
        Self {
            python_bin: resolve_system_python(&eprefix),
            config_root: config.config_root.clone(),
            root: config.root.clone(),
            eprefix,
            binrepo_verify_signature,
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
}

fn dir_mtime_ns(path: &Path) -> Option<(i64, i64)> {
    fs::metadata(path)
        .ok()
        .filter(|m| m.is_dir())
        .map(|m| (m.mtime(), m.mtime_nsec()))
}

/// Serialized [`MergeProvider`] backed by Portage 3.0.83's native
/// `dblink.merge` / `gpkg` / `unmerge` / `env_update` via a persistent
/// embedded Python daemon.
#[derive(Debug, Clone)]
pub struct PortageMergeProvider {
    config: PortageMergeConfig,
    rpc_timeout: Duration,
    worker: Arc<Mutex<Option<MergeWorker>>>,
    wave_state: Arc<StdMutex<WaveMutationState>>,
}

impl PortageMergeProvider {
    /// Creates a merge provider from explicit [`PortageMergeConfig`].
    pub fn new(config: PortageMergeConfig) -> Self {
        Self {
            config,
            rpc_timeout: DEFAULT_RPC_TIMEOUT,
            worker: Arc::new(Mutex::new(None)),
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

    fn take_wave_state(&self) -> WaveMutationState {
        self.wave_state
            .lock()
            .map(|mut st| std::mem::take(&mut *st))
            .unwrap_or_default()
    }

    /// Runs daemon `finalize-wave` without triggering `PortageMergeProvider`'s
    /// standalone `regen_info_dirs` hook (used when [`crate::NativeMergeProvider`]
    /// coordinates exact `touched_info_dir` regeneration itself).
    pub(crate) async fn finalize_wave_daemon_only(
        &self,
        merged: &[MergedSummary],
        deselect: &[String],
    ) -> Result<FinalizeOutcome, ExecError> {
        let _ = self.take_wave_state();
        self.invoke_finalize_wave(merged, deselect)
            .await
            .map(|(outcome, _)| outcome)
    }

    async fn invoke_finalize_wave(
        &self,
        merged: &[MergedSummary],
        deselect: &[String],
    ) -> Result<(FinalizeOutcome, HelperResponse), ExecError> {
        let items: Vec<serde_json::Value> = merged
            .iter()
            .map(|m| {
                serde_json::json!({
                    "cpv": m.cpv,
                    "slot": m.slot,
                    "record_world": m.record_world,
                    "world_atom": m.world_atom,
                })
            })
            .collect();
        let payload = serde_json::json!({
            "merged": items,
            "deselect": deselect,
            "config_root": self.config.config_root,
            "root": self.config.root,
            "eprefix": self.config.eprefix,
        });
        let resp = self
            .invoke_helper("finalize-wave", "wave", payload, true)
            .await?;
        let outcome = FinalizeOutcome {
            elogs: resp.elogs.clone(),
            protected_files: resp.protected_files.clone(),
            preserved_libs: resp.preserved_libs.clone(),
            world_notices: resp.world_notices.clone(),
            recorded_world: resp.recorded_world.clone(),
            deselected_world: resp.deselected_world.clone(),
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
        self.invoke_helper("env-update", cpv_label, payload, false)
            .await
            .map(|r| r.notices)
    }

    /// Runs `portage.elog.elog_process` over the warm persistent daemon for a
    /// natively merged source build when `PORTAGE_ELOG_SYSTEM` includes
    /// non-`echo` modules (`save`, `save_summary`, `mail`, `syslog`, etc.) (`M-14`).
    pub(crate) async fn elog_process(
        &self,
        cpv: &str,
        slot: &str,
        build_dir: &Path,
        log_path: Option<&Path>,
    ) -> Result<Vec<String>, ExecError> {
        let payload = serde_json::json!({
            "cpv": cpv,
            "slot": slot,
            "build_dir": build_dir,
            "log_path": log_path,
            "config_root": self.config.config_root,
            "root": self.config.root,
            "eprefix": self.config.eprefix,
        });
        self.invoke_helper("elog-process", cpv, payload, false)
            .await
            .map(|r| r.notices)
    }

    /// Executes a single ebuild lifecycle phase (`setup`, `preinst`,
    /// `postinst`, `prerm`, `postrm`) over the warm persistent daemon.
    pub async fn run_phase(
        &self,
        mut req: serde_json::Value,
        cpv_label: &str,
    ) -> Result<Vec<String>, ExecError> {
        if let Some(obj) = req.as_object_mut() {
            obj.entry("config_root")
                .or_insert_with(|| serde_json::json!(self.config.config_root));
            obj.entry("root")
                .or_insert_with(|| serde_json::json!(self.config.root));
            obj.entry("eprefix")
                .or_insert_with(|| serde_json::json!(self.config.eprefix));
        }
        self.invoke_helper("run-phase", cpv_label, req, false)
            .await
            .map(|r| r.notices)
    }

    async fn invoke_helper(
        &self,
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

        let mut guard = self.worker.lock().await;
        if guard.as_mut().is_some_and(MergeWorker::has_exited)
            && let Some(dead) = guard.take()
        {
            let _ = dead.reap_crashed().await;
        }
        // Take ownership of the worker out of the mutex BEFORE starting I/O so
        // if this RPC future is cancelled/dropped mid-flight, `worker` drops
        // (closing stdin + killing child) and `*guard` stays `None` — guaranteeing
        // the next RPC spawns a fresh daemon with zero stdout desync!
        let mut worker = match guard.take() {
            Some(w) => w,
            None => MergeWorker::spawn(&self.config, subcommand, cpv_label)?,
        };
        worker.clear_stderr();

        let rpc_res = tokio::time::timeout(self.rpc_timeout, async {
            worker.send_request_line(&body).await?;
            worker.read_response_line().await
        })
        .await;

        let resp_line = match rpc_res {
            Ok(Ok(Some(line))) => line,
            Ok(Ok(None)) => {
                let (code, tail) = worker.reap_crashed().await;
                return Err(format_crash_error(subcommand, cpv_label, code, &tail, None));
            }
            Ok(Err(io_err)) => {
                let (code, tail) = worker.reap_crashed().await;
                return Err(format_crash_error(
                    subcommand,
                    cpv_label,
                    code,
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
                    Ok(parse_helper_response(&parsed))
                } else {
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
            *guard = Some(worker);
        }
        outcome
    }
}

impl MergeProvider for PortageMergeProvider {
    fn merge_ebuild<'a>(
        &'a self,
        staged: &'a StagedBuild,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async move {
            let t0 = Instant::now();
            self.note_pre_mutation();
            let payload = serde_json::json!({
                "cpv": staged.cpv,
                "slot": staged.slot,
                "ebuild_path": staged.ebuild_path,
                "image_dir": staged.image_dir,
                "build_dir": staged.build_dir,
                "log_path": staged.log_path,
                "config_root": self.config.config_root,
                "root": self.config.root,
                "eprefix": self.config.eprefix,
            });
            let resp = self
                .invoke_helper("merge-ebuild", &staged.cpv, payload, false)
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
                .repo
                .as_deref()
                .and_then(|r| self.config.binrepo_verify_signature.get(r).copied())
                .flatten();
            let payload = serde_json::json!({
                "cpv": task.cpv,
                "slot": task.slot,
                "pkg_path": task.pkg_path,
                "build_id": task.build_id,
                "repo": task.repo,
                "verify_signature": verify_signature,
                "config_root": self.config.config_root,
                "root": self.config.root,
                "eprefix": self.config.eprefix,
            });
            let resp = self
                .invoke_helper("merge-binpkg", &task.cpv, payload, false)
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
            let resp = self.invoke_helper("unmerge", cpv, payload, false).await?;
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
            let state = self.take_wave_state();
            let (outcome, resp) = self.invoke_finalize_wave(merged, deselect).await?;
            let eroot = resp.eroot.unwrap_or_else(|| self.config.eroot());
            if !resp.noinfo && (!merged.is_empty() || state.had_mutation) {
                let info_dirs = crate::native_finalize::resolve_info_dirs(
                    &self.config.root,
                    &eroot,
                    resp.infopath.as_deref(),
                    resp.infodir.as_deref(),
                );
                let default_info = eroot.join("usr/share/info");
                let has_extra_dir = info_dirs.iter().any(|d| {
                    let p = eroot.join(d.trim_start_matches('/'));
                    p != default_info && p.is_dir()
                });
                let should_regen = has_extra_dir
                    || (default_info.is_dir()
                        && (eroot != self.config.eroot()
                            || !default_info.join("dir").exists()
                            || state
                                .pre_info_mtime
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
}

#[cfg(test)]
#[path = "portage_merge_tests.rs"]
mod tests;
