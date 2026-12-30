//! Standalone package unmerge transaction and shared transaction helper
//! utilities split out of [`crate::transaction`].

use std::collections::HashSet;
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use mortis_pms::Cpv;
use mortis_store::vdb::read_vdb_field;

use crate::collision::CollisionPolicy;
use crate::elf::{LinkageMap, PreservedLibRegistry};
use crate::fs_ops::UnmergeReport;
use crate::preflight::{
    base_slot, check_contents_mounts_writable, find_ebuild_in, has_phase,
    has_restrict_preserve_libs, read_counter, resolve_defined_phases, sync_touched_mounts,
};
use crate::prepare::alloc_secure_staging_dir;
use crate::preserved::{
    collect_slot_preserved_paths, commit_unmerge_vdb_and_preserved, prune_unused_preserved,
    read_vdb_contents,
};
use crate::protect::{ConfMem, ConfigProtect};
use crate::root_path::{resolve_state_path_in_root, resolve_vdb_dir_in_root};
use crate::transaction::{DirCleanupGuard, acquire_vdb_lock, io_err, parse_cpv};
use crate::unmerge_ops::{
    ForeignVdbOwners, collect_stale_confmem, security_check_replacing,
    unmerge_contents_diff_with_owners,
};
use crate::{LifecycleHook, MergeConfig, MergeEngine, MergeError, PhaseKind, PhaseRequest};

/// Unmerges an installed package (`pkg_prerm` -> file removal -> `pkg_postrm` -> VDB delete).
///
/// Acquires advisory locks strictly in Portage order (`confmem -> plib -> vdb_dir`)
/// and releases ALL locks before invoking external [`LifecycleHook`] phases.
pub fn unmerge(
    engine: &MergeEngine<'_>,
    cpv: &str,
    _reason: &str,
) -> Result<UnmergeReport, MergeError> {
    let mut confined = engine.config().clone();
    confined.vdb_dir = resolve_vdb_dir_in_root(&confined.root, &confined.vdb_dir)?;
    let config = &confined;
    let parsed = parse_cpv(cpv)?;
    let pf = parsed.pf();
    let cat_dir = config.vdb_dir.join(&parsed.category);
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
    let reg_path = preserved_registry_path(config)?;
    let cm_path = confmem_path(config)?;

    // Phase 1: inspect VDB + preserved libs under `plib -> vdb_dir` lock order,
    // then drop locks before calling `pkg_prerm`.
    let (contents, slot, repo, cp_slot, counter, defined, ebuild_path, preserve_strings) = {
        let (preserved_reg, _reg_lock) =
            PreservedLibRegistry::load_locked(&config.root, &reg_path)?;
        let _vdb_lock = acquire_vdb_lock(&config.vdb_dir)?;
        if !vdb_dir.is_dir() {
            return Err(MergeError::InvalidInput(format!(
                "installed VDB entry not found for {cpv}: {}",
                vdb_dir.display()
            )));
        }
        let contents = read_vdb_contents(&vdb_dir)?;
        security_check_replacing(&config.root, &contents)?;
        check_contents_mounts_writable(config, &contents)?;
        let slot = read_vdb_field(&vdb_dir, "SLOT").unwrap_or_else(|| "0".to_owned());
        let repo = read_vdb_field(&vdb_dir, "repository");
        let cp_slot = format!(
            "{}/{}:{}",
            parsed.category,
            parsed.package,
            base_slot(&slot)
        );
        let counter = read_counter(&vdb_dir);
        let defined = resolve_defined_phases(&vdb_dir, &[]);
        let ebuild_path = find_ebuild_in(&vdb_dir, &pf);
        let prior_preserved =
            collect_slot_preserved_paths(&preserved_reg, &cp_slot, &[cpv.to_owned()]);
        let preserve_libs = config.features.preserve_libs && !has_restrict_preserve_libs(&vdb_dir);
        let preserve_strings = if preserve_libs {
            let linkage = LinkageMap::from_vdb(&config.vdb_dir)?;
            linkage.find_preserved_libs_in_eroot(
                &config.root,
                &config.eroot,
                &[cpv.to_owned()],
                &contents,
                &[],
                &prior_preserved,
                &[],
                Some(&preserved_reg),
                Some(&cp_slot),
            )
        } else {
            Vec::new()
        };
        (
            contents,
            slot,
            repo,
            cp_slot,
            counter,
            defined,
            ebuild_path,
            preserve_strings,
        )
    };

    let preserve_paths: Vec<PathBuf> = preserve_strings.iter().map(PathBuf::from).collect();
    let has_bashrc = config.has_bashrc_for(cpv, &slot, repo.as_deref());
    let run_prerm = has_phase(&defined, "prerm") || has_bashrc;
    let run_postrm = has_phase(&defined, "postrm") || has_bashrc;
    let (rm_dir, _rm_guard) = maybe_alloc_unmerge_dir(config, &parsed, run_prerm || run_postrm)?;
    let rm_phase = |phase: PhaseKind| PhaseRequest {
        cpv: cpv.to_owned(),
        phase,
        ebuild_path: ebuild_path.clone(),
        build_dir: rm_dir.clone(),
        image_dir: None,
        vdb_dir: Some(vdb_dir.clone()),
        replacing_versions: Vec::new(),
        replaced_by_version: None,
        is_binpkg: false,
    };

    let mut notices = Vec::new();
    if run_prerm {
        run_nonfatal_phase(engine.hook(), &rm_phase(PhaseKind::Prerm), &mut notices);
    }

    // Phase 2: remove unmerged files + prune stale ConfMem under `confmem -> vdb_dir`,
    // releasing both locks before `pkg_postrm`.
    let mut report = {
        let (mut confmem, _cm_lock) = ConfMem::load_locked(&cm_path)?;
        let _vdb_lock = acquire_vdb_lock(&config.vdb_dir)?;
        let mut exclude = HashSet::new();
        exclude.insert(cpv);
        let foreign_owners =
            ForeignVdbOwners::scan_vdb(&config.vdb_dir, &config.root, &exclude, &contents)?;
        let protect = ConfigProtect::new_in_eroot(
            &config.root,
            &config.eroot,
            &config.config_protect,
            &config.config_protect_mask,
        );
        let stale_confmem =
            collect_stale_confmem(config, &confmem, &contents, &[], Some(&foreign_owners));
        let report = unmerge_contents_diff_with_owners(
            config,
            &contents,
            &[],
            Some(&foreign_owners),
            &preserve_paths,
            &protect,
        )?;
        apply_stale_confmem(&mut confmem, &cm_path, &stale_confmem)?;
        report
    };

    if run_postrm {
        run_nonfatal_phase(engine.hook(), &rm_phase(PhaseKind::Postrm), &mut notices);
    }

    // Phase 3: persist preserved_libs_registry BEFORE removing VDB dir (`M-01`).
    let (needs_env_flush, has_preserved_entries) = commit_unmerge_vdb_and_preserved(
        config,
        &reg_path,
        &vdb_dir,
        cp_slot,
        cpv,
        counter,
        preserve_strings,
        &mut report,
    )?;

    // Refresh `ld.so.conf` before pruning unused preserved libs when `env.d` changed (`VDB-7`).
    if needs_env_flush {
        run_nonfatal_finalize_env(engine.hook(), &config.root, &mut notices);
    }

    // Match Portage `vartree.py:2355-2445, 3552-3570` (`MERGE-6`): prune
    // already-tracked unused preserved libraries even when `FEATURES=-preserve-libs`.
    if has_preserved_entries {
        let (mut preserved_reg, _reg_lock) =
            PreservedLibRegistry::load_locked(&config.root, &reg_path)?;
        let _vdb_lock = acquire_vdb_lock(&config.vdb_dir)?;
        if !preserved_reg.entries.is_empty()
            && prune_unused_preserved(config, &mut preserved_reg, &mut notices)?
        {
            preserved_reg.store_unlocked(&reg_path)?;
            report.touched_shared_libs = true;
        }
    }

    if config.features.merge_sync {
        sync_touched_mounts(config, &contents);
    }
    report.notices = notices;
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

pub(super) fn run_nonfatal_finalize_env(
    hook: &dyn LifecycleHook,
    root: &Path,
    notices: &mut Vec<String>,
) {
    match hook.finalize_env(root) {
        Ok(env_notices) => notices.extend(env_notices),
        Err(err) => notices.push(format!("env-update warning: {err}")),
    }
}

pub(super) fn run_nonfatal_phase(
    hook: &dyn LifecycleHook,
    req: &PhaseRequest,
    notices: &mut Vec<String>,
) {
    match hook.run_phase(req) {
        Ok(phase_notices) => notices.extend(phase_notices),
        Err(err) => notices.push(format!(
            "pkg_{} warning for {}: {err}",
            req.phase.as_str(),
            req.cpv
        )),
    }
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
    confmem: &mut ConfMem,
    path: &Path,
    stale: &[String],
) -> Result<(), MergeError> {
    let mut removed = false;
    for key in stale {
        removed |= confmem.remove(key);
    }
    if removed {
        confmem.store_unlocked(path)?;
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
