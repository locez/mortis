//! Pure-Rust [`NativeMergeProvider`] implementing [`MergeProvider`] over
//! [`mortis_merge::MergeEngine`], with a lazy [`PortageMergeProvider`] daemon
//! strictly for declared ebuild Bash lifecycle hooks, legacy `.tbz2`/xpak
//! fallback, and coalesced wave finalization (`env-update`/`ldconfig`/`@world`).

use std::collections::BTreeMap;
use std::fs::{self, File, Permissions};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use mortis_merge::{
    BinpkgMergeInput, LifecycleHook, MergeConfig, MergeEngine, MergeError, MergeResult,
    PhaseRequest, PreparedBinpkg, StagedMergeInput,
};
use mortis_plan::{PreservedLib, ResolvePlan};
use mortis_pms::{Cpv, PackagePattern, Slot};
use mortis_store::config::PortageConfig;
use mortis_store::gpkg::{gpkg_has_signature, verify_gpkg};
use mortis_store::signature::SignatureVerifier;
use mortis_store::vdb::{read_vdb_field, read_vdb_fields};

use crate::native_finalize::{
    WaveFlags, WaveMergeContext, append_update_replacing_cpvs, collect_build_dir_elogs,
    extract_wave_merge_context, finalize_wave_pure_rust, resolve_info_dirs,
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
    pkgdir: Option<PathBuf>,
    elog_classes: Option<String>,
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
            pkgdir: None,
            elog_classes: None,
            infopath: None,
            infodir: None,
            wave_flags: Arc::new(WaveFlags::default()),
            wave_context: Arc::new(Mutex::new(WaveMergeContext::default())),
        }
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
        let mut provider = Self::new(
            merge_config,
            PortageMergeProvider::new(portage_cfg),
            verifier,
            verify_map,
            req_sig,
        )
        .with_ignore_signature(ign_sig)
        .with_chost(chost)
        .with_pkgdir(config.pkgdir.clone());
        provider.portage_config = Some(Arc::new(config.clone()));
        provider.elog_classes = config.vars.get("PORTAGE_ELOG_CLASSES").cloned();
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

    fn mark_daemon_delegated(&self, cfg: &MergeConfig) {
        self.wave_flags.mark_daemon_started();
        if cfg.eroot.join("usr/share/info").is_dir() {
            self.wave_flags.record_touch(false, false, true);
        }
    }

    /// Resolves effective `(binpkg-request-signature, binpkg-ignore-signature)`
    /// honoring global `FEATURES` plus per-package `/etc/portage/package.env`.
    fn effective_sig_flags(&self, task: &BinpkgMergeTask) -> (bool, bool) {
        let mut req = self.binpkg_request_signature;
        let mut ign = self.binpkg_ignore_signature;
        if let Some(pcfg) = &self.portage_config
            && let Ok(cpv) = task.cpv.parse::<Cpv>()
        {
            let slot = task.slot.parse::<Slot>().ok();
            for (pattern_str, env_names) in &pcfg.user_package_env {
                let Ok(pat) = pattern_str.parse::<PackagePattern>() else {
                    continue;
                };
                if !pat.matches_pkg(&cpv, slot.as_ref(), task.repo.as_deref()) {
                    continue;
                }
                for env_name in env_names {
                    if let Some(raw) = pcfg.env_files.get(env_name).and_then(|m| m.get("FEATURES"))
                    {
                        for tok in raw.split_whitespace() {
                            match tok {
                                "binpkg-request-signature" => req = true,
                                "-binpkg-request-signature" => req = false,
                                "binpkg-ignore-signature" => ign = true,
                                "-binpkg-ignore-signature" => ign = false,
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
        (req, ign)
    }

    /// Enforces Portage's `binpkg-request-signature > binpkg-ignore-signature >
    /// binrepos.conf verify-signature` policy (including per-package
    /// `/etc/portage/package.env` `FEATURES` overrides) using `mortis_store`'s
    /// canonical [`gpkg_has_signature`] container inspector (supporting
    /// PAX/GNU longnames and up to 4 MiB manifests).
    ///
    /// Legacy `.tbz2`/`.xpak` archives cannot carry OpenPGP signatures and are
    /// rejected whenever signature verification is required (`require_sig`).
    fn verify_binpkg_signature(&self, task: &BinpkgMergeTask) -> Result<(), ExecError> {
        let (req_sig, ign_sig) = self.effective_sig_flags(task);
        let repo_policy = task
            .repo
            .as_deref()
            .and_then(|r| self.binrepo_verify_signature.get(r).copied())
            .flatten();
        let require_sig = if req_sig {
            true
        } else if ign_sig || repo_policy == Some(false) {
            return Ok(());
        } else {
            repo_policy == Some(true)
        };

        if is_legacy_xpak(&task.pkg_path) {
            if require_sig {
                return Err(ExecError::Merge {
                    cpv: task.cpv.clone(),
                    message: "legacy xpak/tbz2 binary package cannot be verified: OpenPGP signatures require GPKG format (binpkg-request-signature / verify-signature)".to_owned(),
                });
            }
            return Ok(());
        }

        let Some(verifier) = &self.verifier else {
            if require_sig {
                return Err(ExecError::Merge {
                    cpv: task.cpv.clone(),
                    message: "binpkg signature verification required but no OpenPGP keyring loaded"
                        .to_owned(),
                });
            }
            // Fail closed under IfPresent: never silently accept a signed or
            // malformed `.gpkg.tar` when no verifier/keyring is loaded!
            return match gpkg_has_signature(&task.pkg_path) {
                Ok(false) => Ok(()),
                Ok(true) => Err(ExecError::Merge {
                    cpv: task.cpv.clone(),
                    message:
                        "signed binpkg cannot be verified because no OpenPGP keyring is loaded"
                            .to_owned(),
                }),
                Err(err) => Err(ExecError::Merge {
                    cpv: task.cpv.clone(),
                    message: format!("binpkg signature inspection failed: {err}"),
                }),
            };
        };

        if !require_sig {
            match gpkg_has_signature(&task.pkg_path) {
                Ok(false) => return Ok(()),
                Ok(true) => {}
                Err(err) => {
                    return Err(ExecError::Merge {
                        cpv: task.cpv.clone(),
                        message: format!("binpkg signature inspection failed: {err}"),
                    });
                }
            }
        }

        verify_gpkg(&task.pkg_path, verifier.as_ref()).map_err(|err| ExecError::Merge {
            cpv: task.cpv.clone(),
            message: format!("binpkg signature verification failed: {err}"),
        })
    }

    fn make_hook(&self, slot: String) -> (DaemonLifecycleHook, Arc<AtomicBool>) {
        let env_flushed = Arc::new(AtomicBool::new(false));
        let hook = DaemonLifecycleHook {
            daemon: self.portage_daemon.clone(),
            handle: tokio::runtime::Handle::current(),
            slot,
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
            let _ = tokio::task::spawn_blocking(move || {
                run_ldconfig_best_effort(&root, &eroot, chost.as_deref());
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
                || is_legacy_xpak(&task.pkg_path)
                || !is_gpkg_path(&task.pkg_path)
                || should_delegate_backup_merge(&cfg, &task.cpv, &task.slot, &replacing_cpvs)
            {
                return Ok(None);
            }
            let this = self.clone();
            let task_owned = task.clone();
            let cpv = task.cpv.clone();
            let prepared = tokio::task::spawn_blocking(move || {
                this.verify_binpkg_signature(&task_owned)?;
                let input = binpkg_input(&task_owned);
                mortis_merge::prepare_binpkg(&cfg, &input).map_err(|e| ExecError::Merge {
                    cpv: task_owned.cpv,
                    message: e.to_string(),
                })
            })
            .await
            .map_err(|e| ExecError::Merge {
                cpv,
                message: format!("binpkg staging task panicked: {e}"),
            })??;
            Ok(Some(prepared))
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
                self.verify_binpkg_signature(task)?;
                self.mark_daemon_delegated(&cfg);
                return self.portage_daemon.merge_binpkg(task).await;
            }
            let cfg_for_flush = cfg.clone();
            let pkgdir = self.pkgdir.clone();
            let chost = self.chost.clone();
            let task_owned = task.clone();
            let (hook, env_flushed) = self.make_hook(task.slot.clone());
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
            let repo = read_vdb_field(&build_info_dir, "repository");
            let cfg = self.merge_config_for(&staged.cpv, &staged.slot, repo.as_deref());
            let (soft_blockers, replacing_cpvs) =
                self.merge_hints_for(&cfg, &staged.cpv, &staged.slot);
            if should_delegate_backup_merge(&cfg, &staged.cpv, &staged.slot, &replacing_cpvs) {
                self.mark_daemon_delegated(&cfg);
                return self.portage_daemon.merge_ebuild(staged).await;
            }
            let input = StagedMergeInput {
                cpv: staged.cpv.clone(),
                slot: staged.slot.clone(),
                ebuild_path: Some(staged.ebuild_path.clone()),
                build_dir: build_dir.clone(),
                image_dir,
                build_info_dir,
                defined_phases: Vec::new(),
            };
            let cfg_for_flush = cfg.clone();
            let elog_classes = self.elog_classes.clone();
            let wave_flags = Arc::clone(&self.wave_flags);
            let (hook, env_flushed) = self.make_hook(staged.slot.clone());
            let cpv = staged.cpv.clone();
            let cpv_for_elog = staged.cpv.clone();
            let res = tokio::task::spawn_blocking(move || {
                let engine = MergeEngine::new(&cfg, &hook)
                    .with_soft_blockers(soft_blockers)
                    .with_replacing_cpvs(replacing_cpvs);
                let out = engine.merge_staged(&input)?;
                // Drain build-phase elog/ewarn files in `temp/logging/` BEFORE
                // cleaning `build_dir` so zero-hook source builds never discard
                // build-phase warnings!
                if let Some(entry) =
                    collect_build_dir_elogs(&build_dir, &cpv_for_elog, elog_classes.as_deref())
                {
                    wave_flags.record_elog(entry);
                }
                if !cfg.features.noclean && build_dir.is_dir() {
                    let _ = remove_dir_all_writable(&build_dir);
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

    fn merge_binpkg<'a>(
        &'a self,
        task: &'a BinpkgMergeTask,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async move {
            let t0 = Instant::now();
            let cfg = self.merge_config_for(&task.cpv, &task.slot, task.repo.as_deref());
            let (soft_blockers, replacing_cpvs) = self.merge_hints_for(&cfg, &task.cpv, &task.slot);
            // Enforce OpenPGP signature policy BEFORE delegating legacy xpak
            // archives or `unmerge-backup` / `downgrade-backup` merges so
            // signature enforcement can never be bypassed.
            if is_legacy_xpak(&task.pkg_path)
                || should_delegate_backup_merge(&cfg, &task.cpv, &task.slot, &replacing_cpvs)
            {
                self.verify_binpkg_signature(task)?;
                self.mark_daemon_delegated(&cfg);
                return self.portage_daemon.merge_binpkg(task).await;
            }
            let this = self.clone();
            let task_owned = task.clone();
            let cfg_for_flush = cfg.clone();
            let (hook, env_flushed) = self.make_hook(task.slot.clone());
            let cpv = task.cpv.clone();
            let res = tokio::task::spawn_blocking(move || {
                this.verify_binpkg_signature(&task_owned)?;
                let input = binpkg_input(&task_owned);
                let engine = MergeEngine::new(&cfg, &hook)
                    .with_soft_blockers(soft_blockers)
                    .with_replacing_cpvs(replacing_cpvs);
                let out = engine.merge_binpkg(&input).map_err(|e| ExecError::Merge {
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
                self.mark_daemon_delegated(&cfg);
                return self.portage_daemon.unmerge(cpv, reason).await;
            }
            let cfg_for_flush = cfg.clone();
            let (hook, env_flushed) = self.make_hook(slot);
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
                    let mut combined = flags.elogs;
                    combined.extend(outcome.elogs);
                    outcome.elogs = combined;
                }
                if flags.touched_info_dir && !self.merge_config.features.noinfo {
                    let root = self.merge_config.root.clone();
                    let eroot = self.merge_config.eroot.clone();
                    let infopath = self.infopath.clone();
                    let infodir = self.infodir.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        let dirs = resolve_info_dirs(
                            &root,
                            &eroot,
                            infopath.as_deref(),
                            infodir.as_deref(),
                        );
                        let refs: Vec<&str> = dirs.iter().map(String::as_str).collect();
                        mortis_merge::finalize::regen_info_dirs(&eroot, &refs);
                    })
                    .await;
                }
                return Ok(outcome);
            }
            let cfg = self.merge_config.clone();
            let chost = self.chost.clone();
            let infopath = self.infopath.clone();
            let infodir = self.infodir.clone();
            let merged_owned = merged.to_vec();
            let deselect_owned = deselect.to_vec();
            let elogs = flags.elogs;
            tokio::task::spawn_blocking(move || {
                finalize_wave_pure_rust(
                    &cfg,
                    chost.as_deref(),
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
}

fn binpkg_input(task: &BinpkgMergeTask) -> BinpkgMergeInput {
    BinpkgMergeInput {
        cpv: task.cpv.clone(),
        slot: task.slot.clone(),
        pkg_path: task.pkg_path.clone(),
        build_id: task.build_id,
        repo: task.repo.clone(),
        defined_phases: Vec::new(),
    }
}

fn is_gpkg_path(path: &Path) -> bool {
    path.file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|name| name.ends_with(".gpkg.tar"))
}

fn merge_result_to_outcome(res: MergeResult, elapsed_ms: u64) -> MergeOutcome {
    let mut protected_files: Vec<String> = res
        .protected_files
        .into_iter()
        .map(|p| p.to_string_lossy().into_owned())
        .collect();
    protected_files.sort();
    protected_files.dedup();
    let preserved_libs = if res.preserved_libs.is_empty() {
        Vec::new()
    } else {
        let mut paths: Vec<String> = res
            .preserved_libs
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        paths.sort();
        paths.dedup();
        vec![PreservedLib {
            cpv: res.cpv,
            paths,
        }]
    };
    MergeOutcome {
        elapsed_ms,
        protected_files,
        preserved_libs,
        notices: res.notices,
    }
}

fn is_legacy_xpak(path: &Path) -> bool {
    if let Some(name) = path.file_name().and_then(|s| s.to_str())
        && (name.ends_with(".tbz2") || name.ends_with(".xpak"))
    {
        return true;
    }
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let Ok(meta) = f.metadata() else {
        return false;
    };
    if meta.len() < 16 {
        return false;
    }
    let mut trailer = [0u8; 16];
    f.seek(SeekFrom::End(-16)).is_ok()
        && f.read_exact(&mut trailer).is_ok()
        && &trailer[..8] == b"XPAKSTOP"
        && &trailer[12..] == b"STOP"
}

pub(crate) fn remove_dir_all_writable(dir: &Path) -> std::io::Result<()> {
    fn make_writable(p: &Path) {
        let _ = fs::set_permissions(p, Permissions::from_mode(0o700));
        if let Ok(rd) = fs::read_dir(p) {
            for entry in rd.flatten() {
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    make_writable(&entry.path());
                }
            }
        }
    }
    make_writable(dir);
    fs::remove_dir_all(dir)
}

#[cfg(test)]
#[path = "native_merge_tests.rs"]
mod tests;
