//! Pure-Rust [`NativeMergeProvider`] implementing [`MergeProvider`] over
//! [`mortis_merge::MergeEngine`], with a lazy [`PortageMergeProvider`] daemon
//! strictly for declared ebuild Bash lifecycle hooks, legacy `.tbz2`/xpak
//! fallback, and coalesced wave finalization (`env-update`/`ldconfig`/`@world`).

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use mortis_merge::{
    LifecycleHook, MergeConfig, MergeEngine, MergeError, MergeResult, PhaseRequest, PreparedBinpkg,
    StagedMergeInput,
};
use mortis_plan::ResolvePlan;
use mortis_store::config::PortageConfig;
use mortis_store::signature::SignatureVerifier;
use mortis_store::sys::root_path::resolve_in_root_path;
use mortis_store::vdb::{read_vdb_field, read_vdb_fields};

use crate::build_fs::clean_build_dir_for_features;
use crate::native_finalize::{
    WaveFlags, WaveMergeContext, append_update_replacing_cpvs, binpkg_input,
    collect_build_dir_elogs, extract_wave_merge_context, finalize_wave_pure_rust,
    has_non_echo_elog_modules, has_non_empty_build_dir_elogs, is_gpkg_path, merge_elogs,
    merge_result_to_outcome, open_and_verify_binpkg_fd, resolve_info_dirs,
    run_ldconfig_best_effort, should_delegate_backup_merge,
};
use crate::pkgdir_index::register_pkgdir_binpkg;
use crate::portage_merge::{PortageMergeConfig, PortageMergeProvider};
use crate::seam::{
    BinpkgMergeTask, BoxFuture, ExecError, FinalizeOutcome, MergeOutcome, MergeProvider,
    MergedSummary, StagedBuild,
};

/// Pure-Rust native [`MergeProvider`] powered by `mortis-merge`, lazily
/// delegating declared Bash lifecycle hooks (`pkg_setup`/`preinst`/`postinst`/
/// `prerm`/`postrm`), legacy `.tbz2`/xpak archives, and wave finalization to
/// [`PortageMergeProvider`]'s warm daemon.
#[derive(Clone)]
pub struct NativeMergeProvider {
    merge_config: MergeConfig,
    portage_config: Option<Arc<PortageConfig>>,
    portage_daemon: PortageMergeProvider,
    verifier: Option<Arc<dyn SignatureVerifier>>,
    binrepo_verify_signature: BTreeMap<String, Option<bool>>,
    binpkg_request_signature: bool,
    binpkg_ignore_signature: bool,
    chost: Option<String>,
    cbuild: Option<String>,
    pkgdir: Option<PathBuf>,
    elog_classes: Option<String>,
    elog_system: Option<String>,
    infopath: Option<String>,
    infodir: Option<String>,
    wave_flags: Arc<WaveFlags>,
    wave_context: Arc<Mutex<WaveMergeContext>>,
}

impl std::fmt::Debug for NativeMergeProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeMergeProvider")
            .field("merge_config", &self.merge_config)
            .field("has_verifier", &self.verifier.is_some())
            .field("binpkg_request_signature", &self.binpkg_request_signature)
            .field("binpkg_ignore_signature", &self.binpkg_ignore_signature)
            .field("chost", &self.chost)
            .field("wave_flags", &self.wave_flags)
            .finish()
    }
}

impl NativeMergeProvider {
    /// Creates a [`NativeMergeProvider`] from explicit components.
    pub fn new(
        merge_config: MergeConfig,
        portage_daemon: PortageMergeProvider,
        verifier: Option<Arc<dyn SignatureVerifier>>,
        binrepo_verify_signature: BTreeMap<String, Option<bool>>,
        binpkg_request_signature: bool,
    ) -> Self {
        Self {
            merge_config,
            portage_config: None,
            portage_daemon,
            verifier,
            binrepo_verify_signature,
            binpkg_request_signature,
            binpkg_ignore_signature: false,
            chost: None,
            cbuild: None,
            pkgdir: None,
            elog_classes: None,
            elog_system: None,
            infopath: None,
            infodir: None,
            wave_flags: Arc::new(WaveFlags::default()),
            wave_context: Arc::new(Mutex::new(WaveMergeContext::default())),
        }
    }

    /// Configures `PORTAGE_ELOG_SYSTEM` handling for natively merged source builds.
    pub fn with_elog_system(mut self, elog_system: Option<String>) -> Self {
        self.elog_system = elog_system;
        self
    }

    /// Configures `FEATURES=binpkg-ignore-signature` handling.
    pub fn with_ignore_signature(mut self, ignore: bool) -> Self {
        self.binpkg_ignore_signature = ignore;
        self
    }

    /// Configures target `CHOST` for `{chost}-ldconfig` lookup on `ROOT != /`.
    pub fn with_chost(mut self, chost: Option<String>) -> Self {
        self.chost = chost.and_then(|s| {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_owned())
        });
        self
    }

    /// Configures host `CBUILD` to guard `<eroot>/sbin/ldconfig` on `CHOST == CBUILD`.
    pub fn with_cbuild(mut self, cbuild: Option<String>) -> Self {
        self.cbuild = cbuild.and_then(|s| {
            let t = s.trim();
            (!t.is_empty()).then(|| t.to_owned())
        });
        self
    }

    /// Configures local `PKGDIR` so merged binpkgs landed under `$PKGDIR` are
    /// registered in `$PKGDIR/Packages` under Portage's OFD lock.
    pub fn with_pkgdir(mut self, pkgdir: impl Into<PathBuf>) -> Self {
        let dir = pkgdir.into();
        self.pkgdir = (!dir.as_os_str().is_empty()).then_some(dir);
        self
    }

    /// Derives a [`NativeMergeProvider`] from a loaded [`PortageConfig`] and
    /// optional OpenPGP [`SignatureVerifier`].
    pub fn from_config(
        config: &PortageConfig,
        verifier: Option<Arc<dyn SignatureVerifier>>,
    ) -> Self {
        let mut merge_config = MergeConfig::from_portage_config(config);
        merge_config.eroot = config.eroot();
        merge_config.vdb_dir = merge_config.eroot.join("var/db/pkg");
        let portage_cfg = PortageMergeConfig::from_config(config);
        let verify_map = portage_cfg.binrepo_verify_signature.clone();
        let req_sig = config.features.contains("binpkg-request-signature");
        let ign_sig = config.features.contains("binpkg-ignore-signature");
        let chost = config.vars.get("CHOST").cloned();
        let cbuild = config.vars.get("CBUILD").cloned();
        let mut provider = Self::new(
            merge_config,
            PortageMergeProvider::new(portage_cfg),
            verifier,
            verify_map,
            req_sig,
        )
        .with_ignore_signature(ign_sig)
        .with_chost(chost)
        .with_cbuild(cbuild)
        .with_pkgdir(config.pkgdir.clone());
        provider.portage_config = Some(Arc::new(config.clone()));
        provider.elog_classes = config.vars.get("PORTAGE_ELOG_CLASSES").cloned();
        provider.elog_system = config.vars.get("PORTAGE_ELOG_SYSTEM").cloned();
        provider.infopath = config.vars.get("INFOPATH").cloned();
        provider.infodir = config.vars.get("INFODIR").cloned();
        provider
    }

    fn merge_config_for(&self, cpv: &str, slot: &str, repo: Option<&str>) -> MergeConfig {
        let mut cfg = self.merge_config.clone();
        if let Some(pcfg) = &self.portage_config {
            cfg.apply_package_env(pcfg, cpv, slot, repo);
        }
        cfg
    }

    fn merge_hints_for(
        &self,
        cfg: &MergeConfig,
        cpv: &str,
        slot: &str,
    ) -> (Vec<String>, Vec<String>) {
        let (soft_blockers, mut replacing_cpvs) = self
            .wave_context
            .lock()
            .map(|ctx| {
                (
                    ctx.soft_blockers.get(cpv).cloned().unwrap_or_default(),
                    ctx.replacing_cpvs.get(cpv).cloned().unwrap_or_default(),
                )
            })
            .unwrap_or_default();
        if let Some(pcfg) = &self.portage_config
            && !pcfg.updates.is_empty()
        {
            append_update_replacing_cpvs(&cfg.vdb_dir, pcfg, cpv, slot, &mut replacing_cpvs);
        }
        replacing_cpvs.sort();
        replacing_cpvs.dedup();
        (soft_blockers, replacing_cpvs)
    }

    fn clear_wave_context(&self) {
        if let Ok(mut ctx) = self.wave_context.lock() {
            *ctx = WaveMergeContext::default();
        }
    }

    fn check_delegated_info_dirs(&self, cfg: &MergeConfig) {
        let mut info_dirs = resolve_info_dirs(
            &cfg.root,
            &cfg.eroot,
            self.infopath.as_deref(),
            self.infodir.as_deref(),
        );
        for extra in &cfg.features.infopath {
            if !extra.is_empty() && !info_dirs.iter().any(|d| d == extra) {
                info_dirs.push(extra.clone());
            }
        }
        let any_info_dir = info_dirs.iter().any(|dir| {
            let rel = dir.trim_start_matches('/');
            let cand = if rel.is_empty() {
                cfg.eroot.clone()
            } else {
                cfg.eroot.join(rel)
            };
            resolve_in_root_path(&cfg.root, &cand, false)
                .ok()
                .and_then(|p| std::fs::symlink_metadata(p).ok())
                .is_some_and(|m| m.file_type().is_dir())
        });
        if any_info_dir {
            self.wave_flags.record_touch(false, false, true);
        }
    }

    fn effective_elog_settings(
        &self,
        cpv_str: &str,
        slot_str: &str,
        repo: Option<&str>,
    ) -> (Option<String>, Option<String>) {
        if let Some(pcfg) = &self.portage_config {
            let system = pcfg
                .resolve_pkg_var("PORTAGE_ELOG_SYSTEM", cpv_str, slot_str, repo)
                .or_else(|| self.elog_system.clone());
            let classes = pcfg
                .resolve_pkg_var("PORTAGE_ELOG_CLASSES", cpv_str, slot_str, repo)
                .or_else(|| self.elog_classes.clone());
            return (system, classes);
        }
        (self.elog_system.clone(), self.elog_classes.clone())
    }

    /// Resolves effective `(binpkg-request-signature, binpkg-ignore-signature)`
    /// in strict Portage `env > package.env > make.conf` order (honoring `-*`) (`E2-01`).
    fn effective_sig_flags(&self, task: &BinpkgMergeTask) -> (bool, bool) {
        if let Some(pcfg) = &self.portage_config {
            let feats = pcfg.resolve_pkg_features(&task.cpv, &task.slot, task.repo.as_deref());
            return (
                feats.contains("binpkg-request-signature"),
                feats.contains("binpkg-ignore-signature"),
            );
        }
        (self.binpkg_request_signature, self.binpkg_ignore_signature)
    }

    fn open_and_verify_binpkg(&self, task: &BinpkgMergeTask) -> Result<(File, bool), ExecError> {
        let (req_sig, ign_sig) = self.effective_sig_flags(task);
        let repo_policy = task
            .binhost
            .as_deref()
            .and_then(|r| self.binrepo_verify_signature.get(r).copied())
            .flatten();
        open_and_verify_binpkg_fd(
            task,
            req_sig,
            ign_sig,
            repo_policy,
            self.verifier.as_deref(),
        )
    }

    fn make_hook(
        &self,
        slot: String,
        portage_tmpdir: &Path,
    ) -> (DaemonLifecycleHook, Arc<AtomicBool>) {
        let env_flushed = Arc::new(AtomicBool::new(false));
        let hook = DaemonLifecycleHook {
            daemon: self.portage_daemon.clone(),
            handle: tokio::runtime::Handle::current(),
            slot,
            portage_tmpdir: (!portage_tmpdir.as_os_str().is_empty())
                .then(|| portage_tmpdir.to_path_buf()),
            wave_flags: Arc::clone(&self.wave_flags),
            env_flushed: Arc::clone(&env_flushed),
        };
        (hook, env_flushed)
    }

    /// Immediately flushes `env-update` (via warm daemon) when `/etc/env.d/`
    /// changed or `ldconfig` (pure Rust, zero Python) when shared libraries
    /// changed, so subsequent mid-wave builds and `preserved_libs_registry`
    /// pruning see current `ld.so.conf` / `ld.so.cache` (matching Portage
    /// `vartree.py:5297-5309`).
    async fn flush_mid_wave_env(
        &self,
        cpv: &str,
        cfg: &MergeConfig,
        touched_env_d: bool,
        touched_shared_libs: bool,
        env_flushed: &AtomicBool,
        notices: &mut Vec<String>,
    ) {
        if touched_env_d {
            if !env_flushed.load(Ordering::Acquire) {
                self.wave_flags.mark_daemon_started();
                match self.portage_daemon.env_update(cpv).await {
                    Ok(extra) => notices.extend(extra),
                    Err(err) => notices.push(format!("mid-wave env-update warning: {err}")),
                }
            }
        } else if touched_shared_libs {
            let root = cfg.root.clone();
            let eroot = cfg.eroot.clone();
            let chost = self.chost.clone();
            let cbuild = self.cbuild.clone();
            let _ = tokio::task::spawn_blocking(move || {
                run_ldconfig_best_effort(&root, &eroot, chost.as_deref(), cbuild.as_deref());
            })
            .await;
        }
    }

    async fn finish_merge_result(
        &self,
        cfg: &MergeConfig,
        mut res: MergeResult,
        env_flushed: &AtomicBool,
        elapsed_ms: u64,
    ) -> MergeOutcome {
        self.flush_mid_wave_env(
            &res.cpv.clone(),
            cfg,
            res.touched_env_d,
            res.touched_shared_libs,
            env_flushed,
            &mut res.notices,
        )
        .await;
        self.wave_flags
            .record_touch(res.touched_env_d, false, res.touched_info_dir);
        merge_result_to_outcome(res, elapsed_ms)
    }
}

struct DaemonLifecycleHook {
    daemon: PortageMergeProvider,
    handle: tokio::runtime::Handle,
    slot: String,
    portage_tmpdir: Option<PathBuf>,
    wave_flags: Arc<WaveFlags>,
    env_flushed: Arc<AtomicBool>,
}

impl LifecycleHook for DaemonLifecycleHook {
    fn run_phase(&self, req: &PhaseRequest) -> Result<Vec<String>, MergeError> {
        self.wave_flags.mark_daemon_started();
        let payload = serde_json::json!({
            "phase": req.phase.as_str(),
            "cpv": req.cpv,
            "slot": req.vdb_dir.is_none().then_some(&self.slot),
            "ebuild_path": req.ebuild_path,
            "build_dir": req.build_dir,
            "image_dir": req.image_dir,
            "vdb_dir": req.vdb_dir,
            "portage_tmpdir": self.portage_tmpdir,
            "merge_type": if req.is_binpkg { "binary" } else { "source" },
            "replacing_versions": req.replacing_versions.join(" "),
            "replaced_by_version": req.replaced_by_version,
        });
        self.handle
            .block_on(self.daemon.run_phase(payload, &req.cpv))
            .map_err(|e| MergeError::Hook {
                phase: req.phase.as_str(),
                message: e.to_string(),
            })
    }

    fn finalize_env(&self, _root: &Path) -> Result<Vec<String>, MergeError> {
        self.wave_flags.mark_daemon_started();
        self.env_flushed.store(true, Ordering::Release);
        self.handle
            .block_on(self.daemon.env_update("env-update"))
            .map_err(|e| MergeError::Hook {
                phase: "env-update",
                message: e.to_string(),
            })
    }
}

impl MergeProvider for NativeMergeProvider {
    fn configure_wave_plan(&self, plan: &ResolvePlan) {
        let ctx = extract_wave_merge_context(plan);
        if let Ok(mut slot) = self.wave_context.lock() {
            *slot = ctx;
        }
        // Forward planned soft blockers to the delegated Portage daemon so
        // `unmerge-backup`, `downgrade-backup`, and legacy `.tbz2`/`.xpak`
        // merges pass `blockers=` to `portage.merge` (`MERGE-7`).
        self.portage_daemon.configure_wave_plan(plan);
    }

    fn supports_parallel_binpkg_staging(&self) -> bool {
        true
    }

    fn prepare_binpkg<'a>(
        &'a self,
        task: &'a BinpkgMergeTask,
    ) -> BoxFuture<'a, Result<Option<PreparedBinpkg>, ExecError>> {
        Box::pin(async move {
            let cfg = self.merge_config_for(&task.cpv, &task.slot, task.repo.as_deref());
            let (_, replacing_cpvs) = self.merge_hints_for(&cfg, &task.cpv, &task.slot);
            if cfg.features.needs_instprep
                || !is_gpkg_path(&task.pkg_path)
                || should_delegate_backup_merge(&cfg, &task.cpv, &task.slot, &replacing_cpvs)
            {
                return Ok(None);
            }
            let this = self.clone();
            let task_owned = task.clone();
            let cpv = task.cpv.clone();
            tokio::task::spawn_blocking(move || {
                let (mut file, is_xpak) = this.open_and_verify_binpkg(&task_owned)?;
                if is_xpak
                    || gpkg_needs_portage_compression(
                        &mut file,
                        &task_owned.pkg_path,
                        &task_owned.cpv,
                    )?
                {
                    return Ok(None);
                }
                let input = binpkg_input(&task_owned);
                mortis_merge::prepare_binpkg_from_file(&cfg, &input, file)
                    .map(Some)
                    .map_err(|e| ExecError::Merge {
                        cpv: task_owned.cpv,
                        message: e.to_string(),
                    })
            })
            .await
            .map_err(|e| ExecError::Merge {
                cpv,
                message: format!("binpkg staging task panicked: {e}"),
            })?
        })
    }

    fn commit_prepared_binpkg<'a>(
        &'a self,
        task: &'a BinpkgMergeTask,
        prepared: PreparedBinpkg,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async move {
            let t0 = Instant::now();
            let cfg = self.merge_config_for(&task.cpv, &task.slot, task.repo.as_deref());
            let (soft_blockers, replacing_cpvs) = self.merge_hints_for(&cfg, &task.cpv, &task.slot);
            if should_delegate_backup_merge(&cfg, &task.cpv, &task.slot, &replacing_cpvs) {
                drop(prepared);
                let _ = self.open_and_verify_binpkg(task)?;
                self.wave_flags.mark_daemon_started();
                let res = self.portage_daemon.merge_binpkg(task).await;
                if res.is_ok() {
                    self.check_delegated_info_dirs(&cfg);
                }
                return res;
            }
            let cfg_for_flush = cfg.clone();
            let pkgdir = self.pkgdir.clone();
            let chost = self.chost.clone();
            let task_owned = task.clone();
            let (hook, env_flushed) = self.make_hook(task.slot.clone(), &cfg.tmpdir);
            let cpv = task.cpv.clone();
            let res = tokio::task::spawn_blocking(move || {
                let engine = MergeEngine::new(&cfg, &hook)
                    .with_soft_blockers(soft_blockers)
                    .with_replacing_cpvs(replacing_cpvs);
                let out = engine.commit_prepared_binpkg(prepared)?;
                if let Some(dir) = pkgdir.as_deref() {
                    register_pkgdir_binpkg(
                        dir,
                        &cfg.eroot,
                        &task_owned.cpv,
                        &task_owned.slot,
                        &task_owned.pkg_path,
                        task_owned.build_id,
                        chost.as_deref(),
                    );
                }
                Ok::<_, MergeError>(out)
            })
            .await
            .map_err(|e| ExecError::Merge {
                cpv: cpv.clone(),
                message: format!("merge worker task panicked: {e}"),
            })?
            .map_err(|e| ExecError::Merge {
                cpv,
                message: e.to_string(),
            })?;

            Ok(self
                .finish_merge_result(
                    &cfg_for_flush,
                    res,
                    &env_flushed,
                    t0.elapsed().as_millis() as u64,
                )
                .await)
        })
    }

    fn merge_ebuild<'a>(
        &'a self,
        staged: &'a StagedBuild,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async move {
            let t0 = Instant::now();
            let build_dir = staged.build_dir.clone().ok_or_else(|| ExecError::Merge {
                cpv: staged.cpv.clone(),
                message: "staged build missing PORTAGE_BUILDDIR".to_owned(),
            })?;
            let image_dir = staged
                .image_dir
                .clone()
                .unwrap_or_else(|| build_dir.join("image"));
            let build_info_dir = build_dir.join("build-info");
            let eff_slot = read_vdb_field(&build_info_dir, "SLOT")
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| staged.slot.clone());
            let repo = read_vdb_field(&build_info_dir, "repository");
            let cfg = self.merge_config_for(&staged.cpv, &eff_slot, repo.as_deref());
            let (soft_blockers, replacing_cpvs) =
                self.merge_hints_for(&cfg, &staged.cpv, &eff_slot);
            if should_delegate_backup_merge(&cfg, &staged.cpv, &eff_slot, &replacing_cpvs) {
                self.wave_flags.mark_daemon_started();
                let res = self.portage_daemon.merge_ebuild(staged).await;
                if res.is_ok() {
                    self.check_delegated_info_dirs(&cfg);
                }
                return res;
            }
            let input = StagedMergeInput {
                cpv: staged.cpv.clone(),
                slot: eff_slot.clone(),
                ebuild_path: Some(staged.ebuild_path.clone()),
                build_dir: build_dir.clone(),
                image_dir,
                build_info_dir,
                defined_phases: Vec::new(),
            };
            let cfg_for_flush = cfg.clone();
            let (eff_elog_system, eff_elog_classes) =
                self.effective_elog_settings(&staged.cpv, &eff_slot, repo.as_deref());
            let (keepwork, keeptemp) = self
                .portage_config
                .as_ref()
                .map(|pcfg| {
                    let feats = pcfg.resolve_pkg_features(&staged.cpv, &eff_slot, repo.as_deref());
                    (feats.contains("keepwork"), feats.contains("keeptemp"))
                })
                .unwrap_or((false, false));
            let has_non_echo_elog = has_non_echo_elog_modules(eff_elog_system.as_deref());
            let elog_system_fallback = eff_elog_system.clone();
            let elog_classes_fallback = eff_elog_classes.clone();
            let wave_flags = Arc::clone(&self.wave_flags);
            let (hook, env_flushed) = self.make_hook(eff_slot.clone(), &cfg.tmpdir);
            let cpv = staged.cpv.clone();
            let cpv_for_elog = staged.cpv.clone();
            let build_dir_for_post = build_dir.clone();
            let (mut res, needs_daemon_elog) = tokio::task::spawn_blocking(move || {
                let engine = MergeEngine::new(&cfg, &hook)
                    .with_soft_blockers(soft_blockers)
                    .with_replacing_cpvs(replacing_cpvs);
                let out = engine.merge_staged(&input)?;
                let defer_elog = has_non_echo_elog && has_non_empty_build_dir_elogs(&build_dir);
                if !defer_elog {
                    // Drain build-phase elog/ewarn files in `temp/logging/` BEFORE
                    // cleaning `build_dir` so zero-hook source builds never discard
                    // build-phase warnings!
                    if let Some(entry) = collect_build_dir_elogs(
                        &build_dir,
                        &cpv_for_elog,
                        eff_elog_system.as_deref(),
                        eff_elog_classes.as_deref(),
                    ) {
                        wave_flags.record_elog(entry);
                    }
                    if !cfg.features.noclean {
                        let _ = clean_build_dir_for_features(&build_dir, keepwork, keeptemp);
                    }
                }
                Ok::<_, MergeError>((out, defer_elog))
            })
            .await
            .map_err(|e| ExecError::Merge {
                cpv: cpv.clone(),
                message: format!("merge worker task panicked: {e}"),
            })?
            .map_err(|e| ExecError::Merge {
                cpv,
                message: e.to_string(),
            })?;

            if needs_daemon_elog {
                self.wave_flags.mark_daemon_started();
                match self
                    .portage_daemon
                    .elog_process(
                        &staged.cpv,
                        &eff_slot,
                        repo.as_deref(),
                        &build_dir_for_post,
                        staged.log_path.as_deref(),
                    )
                    .await
                {
                    Ok(extra) => res.notices.extend(extra),
                    Err(err) => {
                        res.notices
                            .push(format!("elog_process delegation warning: {err}"));
                        if let Some(entry) = collect_build_dir_elogs(
                            &build_dir_for_post,
                            &staged.cpv,
                            elog_system_fallback.as_deref(),
                            elog_classes_fallback.as_deref(),
                        ) {
                            self.wave_flags.record_elog(entry);
                        }
                    }
                }
                if !cfg_for_flush.features.noclean {
                    let bd = build_dir_for_post;
                    let _ = tokio::task::spawn_blocking(move || {
                        let _ = clean_build_dir_for_features(&bd, keepwork, keeptemp);
                    })
                    .await;
                }
            }

            Ok(self
                .finish_merge_result(
                    &cfg_for_flush,
                    res,
                    &env_flushed,
                    t0.elapsed().as_millis() as u64,
                )
                .await)
        })
    }

    fn merge_binpkg<'a>(
        &'a self,
        task: &'a BinpkgMergeTask,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async move {
            let t0 = Instant::now();
            let cfg = self.merge_config_for(&task.cpv, &task.slot, task.repo.as_deref());
            let (soft_blockers, replacing_cpvs) = self.merge_hints_for(&cfg, &task.cpv, &task.slot);
            let delegate_backup =
                should_delegate_backup_merge(&cfg, &task.cpv, &task.slot, &replacing_cpvs);

            // Open `&task.pkg_path` ONCE (`O_NOFOLLOW | O_NONBLOCK`, `S_ISREG`),
            // enforce OpenPGP signature policy on that exact fd (`S-05`), and
            // probe for inner GPKG compression (`lz4`/`lzip`/`lzop`, `MERGE-10`)
            // before either delegating to Portage or extracting natively.
            let this_verify = self.clone();
            let task_verify = task.clone();
            let cpv_verify = task.cpv.clone();
            let (file, delegate_format) = tokio::task::spawn_blocking(move || {
                let (mut file, is_xpak) = this_verify.open_and_verify_binpkg(&task_verify)?;
                if is_xpak {
                    return Ok((file, true));
                }
                let unsupported = gpkg_needs_portage_compression(
                    &mut file,
                    &task_verify.pkg_path,
                    &task_verify.cpv,
                )?;
                Ok::<_, ExecError>((file, unsupported))
            })
            .await
            .map_err(|e| ExecError::Merge {
                cpv: cpv_verify,
                message: format!("binpkg verification task panicked: {e}"),
            })??;

            if delegate_format || delegate_backup {
                drop(file);
                self.wave_flags.mark_daemon_started();
                let res = self.portage_daemon.merge_binpkg(task).await;
                if res.is_ok() {
                    self.check_delegated_info_dirs(&cfg);
                }
                return res;
            }

            let this = self.clone();
            let task_owned = task.clone();
            let cfg_for_flush = cfg.clone();
            let (hook, env_flushed) = self.make_hook(task.slot.clone(), &cfg.tmpdir);
            let cpv = task.cpv.clone();
            let res = tokio::task::spawn_blocking(move || {
                let input = binpkg_input(&task_owned);
                let engine = MergeEngine::new(&cfg, &hook)
                    .with_soft_blockers(soft_blockers)
                    .with_replacing_cpvs(replacing_cpvs);
                let out =
                    engine
                        .merge_binpkg_from_file(&input, file)
                        .map_err(|e| ExecError::Merge {
                            cpv: task_owned.cpv.clone(),
                            message: e.to_string(),
                        })?;
                if let Some(dir) = this.pkgdir.as_deref() {
                    register_pkgdir_binpkg(
                        dir,
                        &cfg.eroot,
                        &task_owned.cpv,
                        &task_owned.slot,
                        &task_owned.pkg_path,
                        task_owned.build_id,
                        this.chost.as_deref(),
                    );
                }
                Ok(out)
            })
            .await
            .map_err(|e| ExecError::Merge {
                cpv,
                message: format!("merge worker task panicked: {e}"),
            })??;

            Ok(self
                .finish_merge_result(
                    &cfg_for_flush,
                    res,
                    &env_flushed,
                    t0.elapsed().as_millis() as u64,
                )
                .await)
        })
    }

    fn unmerge<'a>(
        &'a self,
        cpv: &'a str,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async move {
            let t0 = Instant::now();
            let pkg_vdb = self.merge_config.vdb_dir.join(cpv);
            let fields = read_vdb_fields(&pkg_vdb);
            let slot = fields
                .get("SLOT")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .unwrap_or("0")
                .to_owned();
            let repo = fields
                .get("repository")
                .map(|s| s.trim())
                .filter(|s| !s.is_empty())
                .map(str::to_owned);
            let cfg = self.merge_config_for(cpv, &slot, repo.as_deref());
            if cfg.features.unmerge_backup {
                self.wave_flags.mark_daemon_started();
                let res = self.portage_daemon.unmerge(cpv, reason).await;
                if res.is_ok() {
                    self.check_delegated_info_dirs(&cfg);
                }
                return res;
            }
            let cfg_for_flush = cfg.clone();
            let (hook, env_flushed) = self.make_hook(slot, &cfg.tmpdir);
            let cpv_owned = cpv.to_owned();
            let reason_owned = reason.to_owned();
            let mut report = tokio::task::spawn_blocking(move || {
                let engine = MergeEngine::new(&cfg, &hook);
                engine.unmerge(&cpv_owned, &reason_owned)
            })
            .await
            .map_err(|e| ExecError::Merge {
                cpv: cpv.to_owned(),
                message: format!("unmerge worker task panicked: {e}"),
            })?
            .map_err(|e| ExecError::Merge {
                cpv: cpv.to_owned(),
                message: e.to_string(),
            })?;
            self.flush_mid_wave_env(
                cpv,
                &cfg_for_flush,
                report.touched_env_d,
                report.touched_shared_libs,
                &env_flushed,
                &mut report.notices,
            )
            .await;
            self.wave_flags
                .record_touch(report.touched_env_d, false, report.touched_info_dir);
            Ok(MergeOutcome {
                elapsed_ms: t0.elapsed().as_millis() as u64,
                protected_files: Vec::new(),
                preserved_libs: Vec::new(),
                notices: report.notices,
            })
        })
    }

    fn finalize_wave<'a>(
        &'a self,
        merged: &'a [MergedSummary],
        deselect: &'a [String],
    ) -> BoxFuture<'a, Result<FinalizeOutcome, ExecError>> {
        Box::pin(async move {
            let flags = self.wave_flags.take_all();
            self.clear_wave_context();
            let needs_initial_env_update =
                mortis_merge::finalize::needs_initial_env_update(&self.merge_config.eroot);
            if flags.daemon_started || flags.touched_env_d || needs_initial_env_update {
                let mut outcome = self
                    .portage_daemon
                    .finalize_wave_daemon_only(merged, deselect)
                    .await?;
                if !flags.elogs.is_empty() {
                    outcome.elogs = merge_elogs(flags.elogs.into_iter().chain(outcome.elogs));
                }
                // Prefer pure-Rust ROOT-confined `find_cfg_updates_in_root` (`M-02`)
                // over Python's scan whenever `root`/`eroot` exist on disk.
                let cfg_scan = self.merge_config.clone();
                let rust_protected = tokio::task::spawn_blocking(move || {
                    mortis_merge::finalize::find_cfg_updates_in_root(
                        &cfg_scan.root,
                        &cfg_scan.eroot,
                        &cfg_scan.config_protect,
                        &cfg_scan.config_protect_mask,
                    )
                })
                .await
                .unwrap_or_default();
                outcome.protected_files = rust_protected;
                if flags.touched_info_dir && !self.merge_config.features.noinfo {
                    let root = self.merge_config.root.clone();
                    let eroot = self.merge_config.eroot.clone();
                    let infopath = self.infopath.clone();
                    let infodir = self.infodir.clone();
                    let extra_infopath = self.merge_config.features.infopath.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        let mut dirs = resolve_info_dirs(
                            &root,
                            &eroot,
                            infopath.as_deref(),
                            infodir.as_deref(),
                        );
                        for extra in extra_infopath {
                            if !extra.is_empty() && !dirs.iter().any(|d| d == &extra) {
                                dirs.push(extra);
                            }
                        }
                        let refs: Vec<&str> = dirs.iter().map(String::as_str).collect();
                        mortis_merge::finalize::regen_info_dirs(&eroot, &refs);
                    })
                    .await;
                }
                return Ok(outcome);
            }
            let cfg = self.merge_config.clone();
            let chost = self.chost.clone();
            let cbuild = self.cbuild.clone();
            let infopath = self.infopath.clone();
            let infodir = self.infodir.clone();
            let merged_owned = merged.to_vec();
            let deselect_owned = deselect.to_vec();
            let elogs = merge_elogs(
                flags
                    .elogs
                    .into_iter()
                    .chain(self.portage_daemon.take_elogs()),
            );
            tokio::task::spawn_blocking(move || {
                finalize_wave_pure_rust(
                    &cfg,
                    chost.as_deref(),
                    cbuild.as_deref(),
                    infopath.as_deref(),
                    infodir.as_deref(),
                    flags.touched_shared_libs,
                    flags.touched_info_dir,
                    elogs,
                    &merged_owned,
                    &deselect_owned,
                )
            })
            .await
            .map_err(|e| ExecError::Merge {
                cpv: "wave".to_owned(),
                message: format!("finalize worker task panicked: {e}"),
            })?
        })
    }

    fn drain_elogs(&self) -> Vec<mortis_plan::ElogEntry> {
        merge_elogs(
            self.wave_flags
                .take_elogs()
                .into_iter()
                .chain(self.portage_daemon.take_elogs()),
        )
    }
}

#[cfg(test)]
#[path = "native_merge_tests.rs"]
mod tests;

/// Probes an already-opened GPKG descriptor for inner `metadata.tar.*` /
/// `image.tar.*` compression formats not natively decompressed by `mortis-merge`
/// (`lz4`/`lzip`/`lzop`, `MERGE-10`) and rewinds the fd cleanly back to offset 0.
fn gpkg_needs_portage_compression(
    file: &mut File,
    pkg_path: &Path,
    cpv: &str,
) -> Result<bool, ExecError> {
    let unsupported = mortis_merge::archive::detect_unsupported_gpkg_compression_file(
        file, pkg_path,
    )
    .map_err(|e| ExecError::Merge {
        cpv: cpv.to_owned(),
        message: e.to_string(),
    })?;
    file.seek(SeekFrom::Start(0))
        .map_err(|e| ExecError::Merge {
            cpv: cpv.to_owned(),
            message: format!("failed to rewind binpkg '{}': {e}", pkg_path.display()),
        })?;
    Ok(unsupported.is_some())
}
