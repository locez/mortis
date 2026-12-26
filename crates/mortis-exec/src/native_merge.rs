//! Pure-Rust [`NativeMergeProvider`] implementing [`MergeProvider`] over
//! [`mortis_merge::MergeEngine`], with a lazy [`PortageMergeProvider`] daemon
//! strictly for declared ebuild Bash lifecycle hooks, legacy `.tbz2`/xpak
//! fallback, and coalesced wave finalization (`env-update`/`ldconfig`/`@world`).

use std::collections::BTreeMap;
use std::fs::{self, File, Permissions};
use std::io::{Read, Seek, SeekFrom};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use mortis_merge::{
    BinpkgMergeInput, LifecycleHook, MergeConfig, MergeEngine, MergeError, MergeResult,
    PhaseRequest, PreparedBinpkg, StagedMergeInput,
};
use mortis_plan::PreservedLib;
use mortis_store::StoreError;
use mortis_store::config::PortageConfig;
use mortis_store::gpkg::verify_gpkg;
use mortis_store::signature::SignatureVerifier;

use crate::native_finalize::{WaveFlags, finalize_wave_pure_rust};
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
    portage_daemon: PortageMergeProvider,
    verifier: Option<Arc<dyn SignatureVerifier>>,
    binrepo_verify_signature: BTreeMap<String, Option<bool>>,
    binpkg_request_signature: bool,
    binpkg_ignore_signature: bool,
    chost: Option<String>,
    wave_flags: Arc<WaveFlags>,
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
            portage_daemon,
            verifier,
            binrepo_verify_signature,
            binpkg_request_signature,
            binpkg_ignore_signature: false,
            chost: None,
            wave_flags: Arc::new(WaveFlags::default()),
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

    /// Derives a [`NativeMergeProvider`] from a loaded [`PortageConfig`] and
    /// optional OpenPGP [`SignatureVerifier`].
    pub fn from_config(
        config: &PortageConfig,
        verifier: Option<Arc<dyn SignatureVerifier>>,
    ) -> Self {
        let merge_config = MergeConfig::from_portage_config(config);
        let portage_cfg = PortageMergeConfig::from_config(config);
        let verify_map = portage_cfg.binrepo_verify_signature.clone();
        let req_sig = config.features.contains("binpkg-request-signature");
        let ign_sig = config.features.contains("binpkg-ignore-signature");
        let chost = config.vars.get("CHOST").cloned();
        Self::new(
            merge_config,
            PortageMergeProvider::new(portage_cfg),
            verifier,
            verify_map,
            req_sig,
        )
        .with_ignore_signature(ign_sig)
        .with_chost(chost)
    }

    /// Enforces Portage's `binpkg-request-signature > binpkg-ignore-signature >
    /// binrepos.conf verify-signature` policy, skipping the `verify_gpkg` pre-pass
    /// whenever OpenPGP verification is inactive (because `archive::extract_binpkg`
    /// already verifies full container structure and `Manifest` digests in one pass).
    fn verify_binpkg_signature(&self, task: &BinpkgMergeTask) -> Result<(), ExecError> {
        let repo_policy = task
            .repo
            .as_deref()
            .and_then(|r| self.binrepo_verify_signature.get(r).copied())
            .flatten();
        let require_sig = if self.binpkg_request_signature {
            true
        } else if self.binpkg_ignore_signature || repo_policy == Some(false) {
            return Ok(());
        } else {
            repo_policy == Some(true)
        };
        let Some(verifier) = &self.verifier else {
            if require_sig {
                return Err(ExecError::Merge {
                    cpv: task.cpv.clone(),
                    message: "binpkg signature verification required but no OpenPGP keyring loaded"
                        .to_owned(),
                });
            }
            return Ok(());
        };
        // For optional (`IfPresent`) policy, peek outer tar headers (~3 KiB) so
        // unsigned archives skip the redundant full-archive `verify_gpkg` read.
        if !require_sig && !gpkg_may_be_signed(&task.pkg_path) {
            return Ok(());
        }
        match verify_gpkg(&task.pkg_path, verifier.as_ref()) {
            Ok(()) => Ok(()),
            Err(StoreError::Unsigned(_)) if !require_sig => Ok(()),
            Err(err) => Err(ExecError::Merge {
                cpv: task.cpv.clone(),
                message: format!("binpkg signature verification failed: {err}"),
            }),
        }
    }
    fn make_hook(&self, slot: String) -> DaemonLifecycleHook {
        DaemonLifecycleHook {
            daemon: self.portage_daemon.clone(),
            handle: tokio::runtime::Handle::current(),
            slot,
            wave_flags: Arc::clone(&self.wave_flags),
        }
    }

    fn finish_merge_result(&self, res: MergeResult, elapsed_ms: u64) -> MergeOutcome {
        self.wave_flags.record_touch(
            res.touched_env_d,
            res.touched_shared_libs,
            res.touched_info_dir,
        );
        merge_result_to_outcome(res, elapsed_ms)
    }
}

struct DaemonLifecycleHook {
    daemon: PortageMergeProvider,
    handle: tokio::runtime::Handle,
    slot: String,
    wave_flags: Arc<WaveFlags>,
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
        // Coalesced once per wave in `MergeProvider::finalize_wave`.
        Ok(Vec::new())
    }
}

impl MergeProvider for NativeMergeProvider {
    fn supports_parallel_binpkg_staging(&self) -> bool {
        true
    }

    fn prepare_binpkg<'a>(
        &'a self,
        task: &'a BinpkgMergeTask,
    ) -> BoxFuture<'a, Result<Option<PreparedBinpkg>, ExecError>> {
        Box::pin(async move {
            if self.merge_config.features.needs_instprep
                || is_legacy_xpak(&task.pkg_path)
                || !is_gpkg_path(&task.pkg_path)
            {
                return Ok(None);
            }
            let this = self.clone();
            let task_owned = task.clone();
            let cpv = task.cpv.clone();
            let prepared = tokio::task::spawn_blocking(move || {
                this.verify_binpkg_signature(&task_owned)?;
                let input = binpkg_input(&task_owned);
                mortis_merge::prepare_binpkg(&this.merge_config, &input).map_err(|e| {
                    ExecError::Merge {
                        cpv: task_owned.cpv,
                        message: e.to_string(),
                    }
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
            let cfg = self.merge_config.clone();
            let hook = self.make_hook(task.slot.clone());
            let cpv = task.cpv.clone();
            let res = tokio::task::spawn_blocking(move || {
                let engine = MergeEngine::new(&cfg, &hook);
                engine.commit_prepared_binpkg(prepared)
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

            Ok(self.finish_merge_result(res, t0.elapsed().as_millis() as u64))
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
            let input = StagedMergeInput {
                cpv: staged.cpv.clone(),
                slot: staged.slot.clone(),
                ebuild_path: Some(staged.ebuild_path.clone()),
                build_dir: build_dir.clone(),
                image_dir,
                build_info_dir,
                defined_phases: Vec::new(),
            };
            let cfg = self.merge_config.clone();
            let hook = self.make_hook(staged.slot.clone());
            let cpv = staged.cpv.clone();
            let res = tokio::task::spawn_blocking(move || {
                let engine = MergeEngine::new(&cfg, &hook);
                let out = engine.merge_staged(&input)?;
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

            Ok(self.finish_merge_result(res, t0.elapsed().as_millis() as u64))
        })
    }

    fn merge_binpkg<'a>(
        &'a self,
        task: &'a BinpkgMergeTask,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async move {
            let t0 = Instant::now();
            // Fall back cleanly to Portage's daemon for legacy `.tbz2`/xpak archives.
            if is_legacy_xpak(&task.pkg_path) {
                self.wave_flags.mark_daemon_started();
                let outcome = self.portage_daemon.merge_binpkg(task).await?;
                if self.merge_config.eroot.join("usr/share/info").is_dir() {
                    self.wave_flags.record_touch(false, false, true);
                }
                return Ok(outcome);
            }
            let this = self.clone();
            let task_owned = task.clone();
            let hook = self.make_hook(task.slot.clone());
            let cpv = task.cpv.clone();
            let res = tokio::task::spawn_blocking(move || {
                this.verify_binpkg_signature(&task_owned)?;
                let input = binpkg_input(&task_owned);
                let engine = MergeEngine::new(&this.merge_config, &hook);
                engine.merge_binpkg(&input).map_err(|e| ExecError::Merge {
                    cpv: task_owned.cpv,
                    message: e.to_string(),
                })
            })
            .await
            .map_err(|e| ExecError::Merge {
                cpv,
                message: format!("merge worker task panicked: {e}"),
            })??;

            Ok(self.finish_merge_result(res, t0.elapsed().as_millis() as u64))
        })
    }

    fn unmerge<'a>(
        &'a self,
        cpv: &'a str,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async move {
            let t0 = Instant::now();
            let cfg = self.merge_config.clone();
            let hook = self.make_hook("0".to_owned());
            let cpv_owned = cpv.to_owned();
            let reason_owned = reason.to_owned();
            let report = tokio::task::spawn_blocking(move || {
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
            self.wave_flags.record_touch(
                report.touched_env_d,
                report.touched_shared_libs,
                report.touched_info_dir,
            );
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
            let needs_initial_env_update = self.merge_config.eroot.join("etc/env.d").is_dir()
                && !self.merge_config.eroot.join("etc/profile.env").exists();
            if flags.daemon_started || flags.touched_env_d || needs_initial_env_update {
                let outcome = self
                    .portage_daemon
                    .finalize_wave_daemon_only(merged, deselect)
                    .await?;
                if flags.touched_info_dir && !self.merge_config.features.noinfo {
                    let eroot = self.merge_config.eroot.clone();
                    let _ = tokio::task::spawn_blocking(move || {
                        mortis_merge::finalize::regen_info_dirs(&eroot, &[]);
                    })
                    .await;
                }
                return Ok(outcome);
            }
            let cfg = self.merge_config.clone();
            let chost = self.chost.clone();
            let merged_owned = merged.to_vec();
            let deselect_owned = deselect.to_vec();
            tokio::task::spawn_blocking(move || {
                finalize_wave_pure_rust(
                    &cfg,
                    chost.as_deref(),
                    flags.touched_shared_libs,
                    flags.touched_info_dir,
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

/// Lightweight O(headers) outer-tar peek returning `false` only when the
/// `.gpkg.tar` definitively contains neither `*.sig` members nor a PGP-armored
/// `Manifest` (safe to skip the `verify_gpkg` pre-pass under `IfPresent`).
fn gpkg_may_be_signed(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return true;
    };
    let Ok(file_len) = f.metadata().map(|m| m.len()) else {
        return true;
    };
    let (mut pos, mut hdr) = (0u64, [0u8; 512]);
    while pos + 512 <= file_len {
        if f.seek(SeekFrom::Start(pos)).is_err() || f.read_exact(&mut hdr).is_err() {
            return true;
        }
        if hdr.iter().all(|&b| b == 0) {
            return false;
        }
        let typeflag = hdr[156];
        if !matches!(typeflag, b'0' | 0) {
            return true;
        }
        let name_end = hdr[..100].iter().position(|&b| b == 0).unwrap_or(100);
        let Ok(name) = std::str::from_utf8(&hdr[..name_end]) else {
            return true;
        };
        let sz_end = hdr[124..136].iter().position(|&b| b == 0).unwrap_or(12);
        let Ok(sz_str) = std::str::from_utf8(&hdr[124..124 + sz_end]) else {
            return true;
        };
        let Ok(size) = u64::from_str_radix(sz_str.trim(), 8) else {
            return true;
        };
        let base = name.rsplit('/').next().unwrap_or(name);
        if base.ends_with(".sig") {
            return true;
        }
        if base == "Manifest" && size <= 64 * 1024 {
            let mut buf = vec![0u8; size as usize];
            if f.read_exact(&mut buf).is_err() {
                return true;
            }
            if buf.windows(27).any(|w| w == b"-----BEGIN PGP SIGNED MESSA")
                || buf
                    .windows(29)
                    .any(|w| w == b"-----BEGIN PGP SIGNATURE-----")
            {
                return true;
            }
        }
        let Some(padded) = size.checked_next_multiple_of(512) else {
            return true;
        };
        let Some(next) = pos.checked_add(512).and_then(|p| p.checked_add(padded)) else {
            return true;
        };
        pos = next;
    }
    false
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

fn remove_dir_all_writable(dir: &Path) -> std::io::Result<()> {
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
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    #[test]
    fn native_merge_provider_merges_staged_zero_hook_without_spawning_daemon() {
        let dir = std::env::temp_dir().join(format!(
            "mortis-native-merge-test-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let root = dir.join("root");
        let build_dir = dir.join("work/pkg");
        let image_dir = build_dir.join("image");
        let build_info = build_dir.join("build-info");
        fs::create_dir_all(image_dir.join("usr/bin")).unwrap();
        fs::create_dir_all(&build_info).unwrap();
        fs::write(image_dir.join("usr/bin/hello"), b"#!/bin/sh\necho hi\n").unwrap();
        fs::write(build_info.join("CATEGORY"), "app-misc\n").unwrap();
        fs::write(build_info.join("PF"), "hello-1.0\n").unwrap();
        fs::write(build_info.join("SLOT"), "0\n").unwrap();
        fs::write(build_info.join("EAPI"), "8\n").unwrap();
        fs::write(build_info.join("DEFINED_PHASES"), "compile install\n").unwrap();

        let merge_cfg = MergeConfig {
            root: root.clone(),
            eroot: root.clone(),
            config_root: root.clone(),
            vdb_dir: root.join("var/db/pkg"),
            tmpdir: dir.join("tmp"),
            config_protect: vec!["/etc".into()],
            config_protect_mask: Vec::new(),
            collision_ignore: Vec::new(),
            xattr_exclude: Vec::new(),
            install_mask: Vec::new(),
            has_user_bashrc: false,
            features: mortis_merge::MergeFeatures::default(),
        };
        // Point python_bin to a non-existent binary: proves zero-hook merge NEVER spawns Python!
        let daemon = PortageMergeProvider::new(PortageMergeConfig {
            python_bin: PathBuf::from("/nonexistent/must-not-spawn-python"),
            config_root: root.clone(),
            root: root.clone(),
            binrepo_verify_signature: BTreeMap::new(),
        });
        let provider = NativeMergeProvider::new(merge_cfg, daemon, None, BTreeMap::new(), false);

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let outcome = rt
            .block_on(provider.merge_ebuild(&StagedBuild {
                cpv: "app-misc/hello-1.0".into(),
                slot: "0".into(),
                ebuild_path: dir.join("hello-1.0.ebuild"),
                image_dir: Some(image_dir),
                build_dir: Some(build_dir.clone()),
                log_path: None,
                elapsed_ms: 1,
            }))
            .unwrap();
        assert!(outcome.notices.is_empty());
        assert_eq!(
            fs::read(root.join("usr/bin/hello")).unwrap(),
            b"#!/bin/sh\necho hi\n"
        );
        assert!(
            root.join("var/db/pkg/app-misc/hello-1.0/metadata")
                .is_file()
        );
        assert!(
            root.join("var/db/pkg/app-misc/hello-1.0/CONTENTS")
                .is_file()
        );
        assert!(
            !build_dir.exists(),
            "build_dir should be cleaned when noclean=false"
        );

        // Unmerge zero-hook package also runs purely in Rust without spawning Python!
        rt.block_on(provider.unmerge("app-misc/hello-1.0", "test"))
            .unwrap();
        assert!(!root.join("usr/bin/hello").exists());
        assert!(!root.join("var/db/pkg/app-misc/hello-1.0").exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn verify_binpkg_signature_skips_prepass_when_disabled_or_unsigned() {
        use std::sync::atomic::AtomicUsize;

        struct CountingVerifier(Arc<AtomicUsize>);
        impl SignatureVerifier for CountingVerifier {
            fn verify_detached(&self, _: &mut dyn Read, _: &[u8]) -> Result<(), StoreError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(())
            }
            fn verify_cleartext(&self, msg: &[u8]) -> Result<Vec<u8>, StoreError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Ok(msg.to_vec())
            }
        }

        let dir = std::env::temp_dir().join(format!(
            "mortis-native-sig-test-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        // Minimal unsigned outer tar containing gpkg-1 + plain Manifest.
        let mut tar = Vec::new();
        for (name, data) in [
            ("demo-1.0/gpkg-1", &b""[..]),
            ("demo-1.0/Manifest", &b"DATA gpkg-1 0\n"[..]),
        ] {
            let mut hdr = [0u8; 512];
            hdr[..name.len()].copy_from_slice(name.as_bytes());
            hdr[100..108].copy_from_slice(b"0000644\0");
            hdr[108..116].copy_from_slice(b"0000000\0");
            hdr[116..124].copy_from_slice(b"0000000\0");
            hdr[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
            hdr[136..148].copy_from_slice(b"00000000000\0");
            hdr[148..156].fill(b' ');
            hdr[156] = b'0';
            hdr[257..265].copy_from_slice(b"ustar\x0000");
            let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
            hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            tar.extend_from_slice(&hdr);
            tar.extend_from_slice(data);
            tar.resize(tar.len() + (512 - data.len() % 512) % 512, 0);
        }
        tar.extend_from_slice(&[0u8; 1024]);
        let pkg = dir.join("demo-1.0.gpkg.tar");
        fs::write(&pkg, &tar).unwrap();
        assert!(!gpkg_may_be_signed(&pkg));

        let calls = Arc::new(AtomicUsize::new(0));
        let verifier: Arc<dyn SignatureVerifier> = Arc::new(CountingVerifier(Arc::clone(&calls)));
        let cfg = MergeConfig::from_portage_config(&PortageConfig::default());
        let daemon = PortageMergeProvider::new(PortageMergeConfig {
            python_bin: PathBuf::from("/nonexistent"),
            config_root: dir.clone(),
            root: dir.clone(),
            binrepo_verify_signature: BTreeMap::new(),
        });
        let task = BinpkgMergeTask {
            cpv: "app-misc/demo-1.0".into(),
            slot: "0".into(),
            pkg_path: pkg,
            build_id: None,
            repo: Some("local".into()),
        };

        // 1. Optional (`IfPresent`) with unsigned archive skips verify_gpkg completely.
        let p_opt = NativeMergeProvider::new(
            cfg.clone(),
            daemon.clone(),
            Some(Arc::clone(&verifier)),
            BTreeMap::new(),
            false,
        );
        p_opt.verify_binpkg_signature(&task).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // 2. `binpkg-ignore-signature` skips verify_gpkg even when repo has verify=true.
        let mut req_map = BTreeMap::new();
        req_map.insert("local".to_owned(), Some(true));
        let p_ign = NativeMergeProvider::new(
            cfg.clone(),
            daemon.clone(),
            Some(Arc::clone(&verifier)),
            req_map.clone(),
            false,
        )
        .with_ignore_signature(true);
        p_ign.verify_binpkg_signature(&task).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 0);

        // 3. Required policy rejects unsigned archive cleanly.
        let p_req = NativeMergeProvider::new(cfg, daemon, Some(verifier), req_map, false);
        assert!(p_req.verify_binpkg_signature(&task).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn native_merge_provider_finalize_wave_forwards_structured_world_fields() {
        let dir = std::env::temp_dir().join(format!(
            "mortis-native-finalize-world-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let fake_py = dir.join("fake-py.sh");
        let script = "#!/bin/sh\n\
            while IFS= read -r line; do\n\
              case \"$line\" in\n\
                *'\"cmd\":\"quit\"'*) printf '{\"ok\":true,\"notices\":[]}\\n'; exit 0 ;;\n\
                *'\"record_world\":true'*) printf '{\"ok\":true,\"notices\":[],\"world_notices\":[\"recorded app-misc/ignored-notice in @world\"],\"recorded_world\":[\"app-misc/already\",\"app-misc/new\",\"app-misc/already\"],\"deselected_world\":[]}\\n' ;;\n\
                *'\"deselect\":[\"app-misc/rm\"'*) printf '{\"ok\":true,\"notices\":[],\"world_notices\":[\"deselected app-misc/rm from @world\"],\"recorded_world\":[],\"deselected_world\":[\"app-misc/rm\",\"app-misc/rm\"]}\\n' ;;\n\
                *) printf '{\"ok\":true,\"notices\":[],\"world_notices\":[],\"recorded_world\":[],\"deselected_world\":[]}\\n' ;;\n\
              esac\n\
            done\n";
        fs::write(&fake_py, script).unwrap();
        fs::set_permissions(&fake_py, Permissions::from_mode(0o755)).unwrap();

        let mut cfg = MergeConfig::from_portage_config(&PortageConfig::default());
        cfg.root = dir.clone();
        cfg.eroot = dir.clone();
        cfg.config_root = dir.clone();
        cfg.vdb_dir = dir.join("var/db/pkg");
        let daemon = PortageMergeProvider::new(PortageMergeConfig {
            python_bin: fake_py,
            config_root: dir.clone(),
            root: dir.clone(),
            binrepo_verify_signature: BTreeMap::new(),
        });
        let provider = NativeMergeProvider::new(cfg, daemon, None, BTreeMap::new(), false);
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        // Daemon path (when daemon_started or touched_env_d is set) forwards structured fields.
        provider.wave_flags.mark_daemon_started();
        let rec = rt
            .block_on(provider.finalize_wave(
                &[
                    MergedSummary {
                        cpv: "app-misc/already-1.0".into(),
                        slot: "0".into(),
                        record_world: true,
                        world_atom: Some("app-misc/already".into()),
                    },
                    MergedSummary {
                        cpv: "app-misc/new-1.0".into(),
                        slot: "0".into(),
                        record_world: true,
                        world_atom: Some("app-misc/new".into()),
                    },
                ],
                &[],
            ))
            .unwrap();
        assert_eq!(rec.recorded_world, vec!["app-misc/already", "app-misc/new"]);
        assert!(rec.deselected_world.is_empty());

        provider.wave_flags.record_touch(true, false, false);
        let oneshot = rt
            .block_on(provider.finalize_wave(
                &[MergedSummary {
                    cpv: "app-misc/new-1.0".into(),
                    slot: "0".into(),
                    record_world: false,
                    world_atom: None,
                }],
                &[],
            ))
            .unwrap();
        assert!(oneshot.recorded_world.is_empty());
        assert!(oneshot.deselected_world.is_empty());

        provider.wave_flags.mark_daemon_started();
        let desel = rt
            .block_on(provider.finalize_wave(
                &[],
                &["app-misc/rm".to_owned(), "app-misc/absent".to_owned()],
            ))
            .unwrap();
        assert!(desel.recorded_world.is_empty());
        assert_eq!(desel.deselected_world, vec!["app-misc/rm"]);

        // Pure-Rust fast path (after wave flags auto-reset): updates world directly with no daemon.
        let fast = rt
            .block_on(provider.finalize_wave(
                &[MergedSummary {
                    cpv: "app-misc/pure-1.0".into(),
                    slot: "0".into(),
                    record_world: true,
                    world_atom: Some("app-misc/pure".into()),
                }],
                &[],
            ))
            .unwrap();
        assert_eq!(fast.recorded_world, vec!["app-misc/pure"]);
        assert_eq!(
            fs::read_to_string(dir.join("var/lib/portage/world")).unwrap(),
            "app-misc/pure\n"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn prepare_binpkg_returns_none_for_tbz2_and_needs_instprep() {
        let dir = std::env::temp_dir().join(format!(
            "mortis-native-prep-fallback-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&dir).unwrap();
        let daemon = PortageMergeProvider::new(PortageMergeConfig {
            python_bin: PathBuf::from("/nonexistent/must-not-run"),
            config_root: dir.clone(),
            root: dir.clone(),
            binrepo_verify_signature: BTreeMap::new(),
        });
        let mut cfg = MergeConfig::from_portage_config(&PortageConfig::default());
        cfg.root = dir.clone();
        cfg.eroot = dir.clone();
        cfg.tmpdir = dir.join("tmp");

        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();

        // 1. Legacy .tbz2 returns Ok(None) so Scheduler falls back to serialized merge_binpkg.
        let p_normal =
            NativeMergeProvider::new(cfg.clone(), daemon.clone(), None, BTreeMap::new(), false);
        assert!(p_normal.supports_parallel_binpkg_staging());
        let tbz2_task = BinpkgMergeTask {
            cpv: "app-misc/old-1.0".into(),
            slot: "0".into(),
            pkg_path: dir.join("old-1.0.tbz2"),
            build_id: None,
            repo: None,
        };
        assert!(
            rt.block_on(p_normal.prepare_binpkg(&tbz2_task))
                .unwrap()
                .is_none()
        );

        // 2. FEATURES requiring instprep returns Ok(None) even for .gpkg.tar.
        cfg.features.needs_instprep = true;
        let p_instprep = NativeMergeProvider::new(cfg, daemon, None, BTreeMap::new(), false);
        let gpkg_task = BinpkgMergeTask {
            cpv: "app-misc/new-1.0".into(),
            slot: "0".into(),
            pkg_path: dir.join("new-1.0.gpkg.tar"),
            build_id: None,
            repo: None,
        };
        assert!(
            rt.block_on(p_instprep.prepare_binpkg(&gpkg_task))
                .unwrap()
                .is_none()
        );

        let _ = fs::remove_dir_all(&dir);
    }
}
