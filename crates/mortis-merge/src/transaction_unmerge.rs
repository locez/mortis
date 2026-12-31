//! Standalone package unmerge transaction and shared transaction helper
//! utilities split out of [`crate::transaction`].

use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use mortis_kernel::{DirectLock, DurableTx};
use mortis_pms::Cpv;
use mortis_store::lock::LockGuard;
use mortis_store::vdb::read_vdb_field;

use crate::collision::CollisionPolicy;
use crate::elf::{LinkageMap, PreservedLibRegistry};
use crate::fs_ops::UnmergeReport;
use crate::lock_rank::{CONFMEM, PLIB, VDB};
use crate::preflight::{
    base_slot, check_contents_mounts_writable, find_ebuild_in, has_phase,
    has_restrict_preserve_libs, read_counter, resolve_defined_phases, sync_touched_mounts,
};
use crate::prepare::alloc_secure_staging_dir;
use crate::preserved::{
    collect_slot_preserved_paths, commit_unmerge_vdb_and_preserved, prune_unused_preserved_locked,
    read_vdb_contents,
};
use crate::protect::{ConfMem, ConfigProtect};
use crate::root_path::{resolve_state_path_in_root, resolve_vdb_dir_in_root};
use crate::transaction::{DirCleanupGuard, MergeTxCtx, acquire_vdb_lock, io_err, parse_cpv};
use crate::unmerge_ops::{
    ForeignVdbOwners, collect_stale_confmem, security_check_replacing,
    unmerge_contents_diff_with_owners,
};
use crate::{LifecycleHook, MergeConfig, MergeEngine, MergeError, PhaseKind, PhaseRequest};

/// Unmerges an installed package (`pkg_prerm` -> file removal -> `pkg_postrm` -> VDB delete).
///
/// Acquires advisory locks strictly in Portage order (`CONFMEM(1) -> PLIB(2) -> VDB(3)`)
/// via [`DurableTx`] and releases ALL locks before invoking external [`LifecycleHook`] phases.
pub fn unmerge(
    engine: &MergeEngine<'_>,
    cpv: &str,
    _reason: &str,
) -> Result<UnmergeReport, MergeError> {
    let mut confined = engine.config().clone();
    confined.vdb_dir = resolve_vdb_dir_in_root(&confined.root, &confined.vdb_dir)?;
    let parsed = parse_cpv(cpv)?;
    let pf = parsed.pf();
    let cat_dir = confined.vdb_dir.join(&parsed.category);
    if fs::symlink_metadata(&cat_dir).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(io_err(
            &cat_dir,
            std::io::Error::new(
                ErrorKind::PermissionDenied,
                "refusing symlink VDB category dir",
            ),
        ));
    }
    let vdb_dir = cat_dir.join(&pf);
    if fs::symlink_metadata(&vdb_dir).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(io_err(
            &vdb_dir,
            std::io::Error::new(
                ErrorKind::PermissionDenied,
                "refusing symlink VDB entry dir",
            ),
        ));
    }
    let reg_path = preserved_registry_path(&confined)?;
    let cm_path = confmem_path(&confined)?;
    let tx = DurableTx::with_hook(
        MergeTxCtx {
            config: confined,
            reg_path,
            cm_path,
            notices: Vec::new(),
        },
        engine.hook(),
    );
    unmerge_tx(tx, cpv, &parsed, &pf, &vdb_dir)
}

fn unmerge_tx(
    mut tx: DurableTx<MergeTxCtx, &dyn LifecycleHook>,
    cpv: &str,
    parsed: &Cpv,
    pf: &str,
    vdb_dir: &Path,
) -> Result<UnmergeReport, MergeError> {
    // Phase 1: inspect VDB + preserved libs under `PLIB(2) -> VDB(3)` lock order,
    // then drop locks before calling `pkg_prerm`.
    let (contents, slot, repo, cp_slot, counter, defined, ebuild_path, preserve_strings) = tx
        .with_locked(|scope, ctx| -> Result<_, MergeError> {
            let (scope, plib) = scope.lock_direct::<PLIB, _, _, _>(|| {
                PreservedLibRegistry::load_locked(&ctx.config.root, &ctx.reg_path)
            })?;
            let (_scope, vdb) =
                scope.lock::<VDB, _, _>(|| acquire_vdb_lock(&ctx.config.vdb_dir))?;
            if !vdb_dir.is_dir() {
                return Err(MergeError::InvalidInput(format!(
                    "installed VDB entry not found for {cpv}: {}",
                    vdb_dir.display()
                )));
            }
            let contents = read_vdb_contents(vdb_dir)?;
            security_check_replacing(&ctx.config.root, &contents)?;
            check_contents_mounts_writable(&ctx.config, &contents)?;
            let slot = read_vdb_field(vdb_dir, "SLOT").unwrap_or_else(|| "0".to_owned());
            let repo = read_vdb_field(vdb_dir, "repository");
            let cp_slot = format!(
                "{}/{}:{}",
                parsed.category,
                parsed.package,
                base_slot(&slot)
            );
            let counter = read_counter(vdb_dir);
            let defined = resolve_defined_phases(vdb_dir, &[]);
            let ebuild_path = find_ebuild_in(vdb_dir, pf);
            let prior_preserved = collect_slot_preserved_paths(&plib, &cp_slot, &[cpv.to_owned()]);
            let preserve_libs =
                ctx.config.features.preserve_libs && !has_restrict_preserve_libs(vdb_dir);
            let preserve_strings = if preserve_libs {
                let linkage = LinkageMap::from_vdb(&ctx.config.vdb_dir)?;
                linkage.find_preserved_libs_in_eroot(
                    &ctx.config.root,
                    &ctx.config.eroot,
                    &[cpv.to_owned()],
                    &contents,
                    &[],
                    &prior_preserved,
                    &[],
                    Some(&plib),
                    Some(&cp_slot),
                )
            } else {
                Vec::new()
            };
            vdb.unlock();
            let _ = plib.unchanged_unlock();
            Ok((
                contents,
                slot,
                repo,
                cp_slot,
                counter,
                defined,
                ebuild_path,
                preserve_strings,
            ))
        })?;

    let preserve_paths: Vec<PathBuf> = preserve_strings.iter().map(PathBuf::from).collect();
    let has_bashrc = tx.ctx.config.has_bashrc_for(cpv, &slot, repo.as_deref());
    let run_prerm = has_phase(&defined, "prerm") || has_bashrc;
    let run_postrm = has_phase(&defined, "postrm") || has_bashrc;
    let (rm_dir, _rm_guard) =
        maybe_alloc_unmerge_dir(&tx.ctx.config, parsed, run_prerm || run_postrm)?;
    let rm_phase = |phase: PhaseKind| PhaseRequest {
        cpv: cpv.to_owned(),
        phase,
        ebuild_path: ebuild_path.clone(),
        build_dir: rm_dir.clone(),
        image_dir: None,
        vdb_dir: Some(vdb_dir.to_path_buf()),
        replacing_versions: Vec::new(),
        replaced_by_version: None,
        is_binpkg: false,
    };

    if run_prerm {
        run_nonfatal_phase(&mut tx, &rm_phase(PhaseKind::Prerm));
    }

    // Phase 2: remove unmerged files + prune stale ConfMem under `CONFMEM(1) -> VDB(3)`,
    // releasing both locks before `pkg_postrm`.
    let mut report = tx.with_locked(|scope, ctx| -> Result<_, MergeError> {
        let (scope, confmem) =
            scope.lock_direct::<CONFMEM, _, _, _>(|| ConfMem::load_locked(&ctx.cm_path))?;
        let (_scope, vdb) = scope.lock::<VDB, _, _>(|| acquire_vdb_lock(&ctx.config.vdb_dir))?;
        let mut exclude = HashSet::new();
        exclude.insert(cpv);
        let foreign_owners =
            ForeignVdbOwners::scan_vdb(&ctx.config.vdb_dir, &ctx.config.root, &exclude, &contents)?;
        let protect = ConfigProtect::new_in_eroot(
            &ctx.config.root,
            &ctx.config.eroot,
            &ctx.config.config_protect,
            &ctx.config.config_protect_mask,
        );
        let stale_confmem =
            collect_stale_confmem(&ctx.config, &confmem, &contents, &[], Some(&foreign_owners));
        let report = unmerge_contents_diff_with_owners(
            &ctx.config,
            &contents,
            &[],
            Some(&foreign_owners),
            &preserve_paths,
            &protect,
        )?;
        apply_stale_confmem(confmem, &ctx.cm_path, &stale_confmem)?;
        vdb.unlock();
        Ok(report)
    })?;

    if run_postrm {
        run_nonfatal_phase(&mut tx, &rm_phase(PhaseKind::Postrm));
    }

    // Phase 3: persist preserved_libs_registry BEFORE removing VDB dir (`M-01`).
    let (needs_env_flush, has_preserved_entries) = commit_unmerge_vdb_and_preserved(
        &mut tx,
        vdb_dir,
        cp_slot,
        cpv,
        counter,
        preserve_strings,
        &mut report,
    )?;

    // Refresh `ld.so.conf` before pruning unused preserved libs when `env.d` changed (`VDB-7`).
    if needs_env_flush {
        run_nonfatal_finalize_env(&mut tx);
    }

    // Match Portage `vartree.py:2355-2445, 3552-3570` (`MERGE-6`): prune
    // already-tracked unused preserved libraries even when `FEATURES=-preserve-libs`.
    if has_preserved_entries && prune_unused_preserved_locked(&mut tx)? {
        report.touched_shared_libs = true;
    }

    let tx_ctx = tx.into_inner();
    if tx_ctx.config.features.merge_sync {
        sync_touched_mounts(&tx_ctx.config, &contents);
    }
    report.notices = tx_ctx.notices;
    Ok(report)
}

pub(super) fn maybe_alloc_unmerge_dir(
    config: &MergeConfig,
    parsed: &Cpv,
    needed: bool,
) -> Result<(Option<PathBuf>, Option<DirCleanupGuard>), MergeError> {
    if !needed {
        return Ok((None, None));
    }
    let (rm_root, rm_dir) = alloc_secure_staging_dir(
        &config.tmpdir,
        "mortis-unmerge",
        &parsed.category,
        &parsed.pf(),
    )?;
    let guard = DirCleanupGuard(rm_root, !config.features.noclean);
    Ok((Some(rm_dir), Some(guard)))
}

pub(super) fn run_fatal_phase(
    tx: &mut DurableTx<MergeTxCtx, &dyn LifecycleHook>,
    req: &PhaseRequest,
) -> Result<(), MergeError> {
    tx.run_hook(|ctx, hook| {
        ctx.notices.extend(hook.run_phase(req)?);
        Ok(())
    })
}

pub(super) fn run_nonfatal_finalize_env(tx: &mut DurableTx<MergeTxCtx, &dyn LifecycleHook>) {
    let _ = tx.run_hook(|ctx, hook| -> Result<(), std::convert::Infallible> {
        match hook.finalize_env(&ctx.config.root) {
            Ok(env_notices) => ctx.notices.extend(env_notices),
            Err(err) => ctx.notices.push(format!("env-update warning: {err}")),
        }
        Ok(())
    });
}

pub(super) fn run_nonfatal_phase(
    tx: &mut DurableTx<MergeTxCtx, &dyn LifecycleHook>,
    req: &PhaseRequest,
) {
    let _ = tx.run_hook(|ctx, hook| -> Result<(), std::convert::Infallible> {
        match hook.run_phase(req) {
            Ok(phase_notices) => ctx.notices.extend(phase_notices),
            Err(err) => ctx.notices.push(format!(
                "pkg_{} warning for {}: {err}",
                req.phase.as_str(),
                req.cpv
            )),
        }
        Ok(())
    });
}

pub(super) fn dir_mtime_ns(dir: &Path) -> Option<(i64, i64)> {
    fs::metadata(dir).ok().map(|m| (m.mtime(), m.mtime_nsec()))
}

pub(super) fn collision_policy(config: &MergeConfig) -> CollisionPolicy {
    if config.features.collision_protect {
        CollisionPolicy::CollisionProtect
    } else if config.features.protect_owned {
        CollisionPolicy::ProtectOwned
    } else {
        CollisionPolicy::None
    }
}

pub(super) fn confmem_path(config: &MergeConfig) -> Result<PathBuf, MergeError> {
    resolve_state_path_in_root(&config.root, &config.eroot, "var/lib/portage/config")
}

pub(super) fn apply_stale_confmem(
    mut confmem: DirectLock<'_, ConfMem, LockGuard, CONFMEM>,
    path: &Path,
    stale: &[String],
) -> Result<(), MergeError> {
    let mut removed = false;
    for key in stale {
        removed |= confmem.remove(key);
    }
    if removed {
        confmem.commit_and_unlock(|cm, tok| cm.store_unlocked(path, tok))?;
    } else {
        let _ = confmem.unchanged_unlock();
    }
    Ok(())
}

pub(super) fn preserved_registry_path(config: &MergeConfig) -> Result<PathBuf, MergeError> {
    resolve_state_path_in_root(
        &config.root,
        &config.eroot,
        "var/lib/portage/preserved_libs_registry",
    )
}
