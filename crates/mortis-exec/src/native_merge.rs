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
    BinpkgMergeInput, LifecycleHook, MergeConfig, MergeEngine, MergeError, PhaseRequest,
    StagedMergeInput,
};
use mortis_store::StoreError;
use mortis_store::config::PortageConfig;
use mortis_store::gpkg::verify_gpkg;
use mortis_store::signature::SignatureVerifier;

use crate::portage_merge::{PortageMergeConfig, PortageMergeProvider};
use crate::seam::{
    BinpkgMergeTask, BoxFuture, ExecError, MergeOutcome, MergeProvider, MergedSummary, StagedBuild,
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
}

impl std::fmt::Debug for NativeMergeProvider {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NativeMergeProvider")
            .field("merge_config", &self.merge_config)
            .field("has_verifier", &self.verifier.is_some())
            .field("binpkg_request_signature", &self.binpkg_request_signature)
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
        }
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
        Self::new(
            merge_config,
            PortageMergeProvider::new(portage_cfg),
            verifier,
            verify_map,
            req_sig,
        )
    }

    fn verify_binpkg_signature(&self, task: &BinpkgMergeTask) -> Result<(), ExecError> {
        let repo_policy = task
            .repo
            .as_deref()
            .and_then(|r| self.binrepo_verify_signature.get(r).copied())
            .flatten();
        if repo_policy == Some(false) {
            return Ok(());
        }
        let require_sig = repo_policy == Some(true) || self.binpkg_request_signature;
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
        match verify_gpkg(&task.pkg_path, verifier.as_ref()) {
            Ok(()) => Ok(()),
            Err(StoreError::Unsigned(_)) if !require_sig => Ok(()),
            Err(err) => Err(ExecError::Merge {
                cpv: task.cpv.clone(),
                message: format!("binpkg signature verification failed: {err}"),
            }),
        }
    }
}

struct DaemonLifecycleHook {
    daemon: PortageMergeProvider,
    handle: tokio::runtime::Handle,
    slot: String,
}

impl LifecycleHook for DaemonLifecycleHook {
    fn run_phase(&self, req: &PhaseRequest) -> Result<Vec<String>, MergeError> {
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
            let hook = DaemonLifecycleHook {
                daemon: self.portage_daemon.clone(),
                handle: tokio::runtime::Handle::current(),
                slot: staged.slot.clone(),
            };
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

            Ok(MergeOutcome {
                elapsed_ms: t0.elapsed().as_millis() as u64,
                notices: res.notices,
            })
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
                return self.portage_daemon.merge_binpkg(task).await;
            }
            self.verify_binpkg_signature(task)?;

            let input = BinpkgMergeInput {
                cpv: task.cpv.clone(),
                slot: task.slot.clone(),
                pkg_path: task.pkg_path.clone(),
                build_id: task.build_id,
                repo: task.repo.clone(),
                defined_phases: Vec::new(),
            };
            let cfg = self.merge_config.clone();
            let hook = DaemonLifecycleHook {
                daemon: self.portage_daemon.clone(),
                handle: tokio::runtime::Handle::current(),
                slot: task.slot.clone(),
            };
            let cpv = task.cpv.clone();
            let res = tokio::task::spawn_blocking(move || {
                let engine = MergeEngine::new(&cfg, &hook);
                engine.merge_binpkg(&input)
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

            Ok(MergeOutcome {
                elapsed_ms: t0.elapsed().as_millis() as u64,
                notices: res.notices,
            })
        })
    }

    fn unmerge<'a>(
        &'a self,
        cpv: &'a str,
        reason: &'a str,
    ) -> BoxFuture<'a, Result<(), ExecError>> {
        Box::pin(async move {
            let cfg = self.merge_config.clone();
            let hook = DaemonLifecycleHook {
                daemon: self.portage_daemon.clone(),
                handle: tokio::runtime::Handle::current(),
                slot: "0".to_owned(),
            };
            let cpv_owned = cpv.to_owned();
            let reason_owned = reason.to_owned();
            tokio::task::spawn_blocking(move || {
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
            Ok(())
        })
    }

    fn finalize_wave<'a>(
        &'a self,
        merged: &'a [MergedSummary],
    ) -> BoxFuture<'a, Result<Vec<String>, ExecError>> {
        self.portage_daemon.finalize_wave(merged)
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
}
