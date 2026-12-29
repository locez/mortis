//! End-to-end Portage-compatible merge & unmerge transactions (`merge_staged`,
//! `merge_binpkg`, `unmerge`) matching `vartree.py:treewalk()` ordering with
//! Portage OFD advisory locking across VDB, `preserved_libs_registry`, and
//! `ConfMem`.
//!
//! Owner: `exec` worker.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_pms::Cpv;
use mortis_store::lock::LockGuard;
use mortis_store::vdb::read_vdb_field;

use crate::collision::{CollisionPolicy, check_collisions_for_merge};
use crate::elf::{LinkageMap, NeededEntry, PreservedLibEntry, PreservedLibRegistry};
use crate::fs_ops::{
    UnmergeReport, eprefix_for, install_image_tree_with_xattrs, is_env_d_path, is_info_dir_path,
    is_ld_so_conf_path, is_shared_lib_path,
};
use crate::mask;
pub use crate::preflight::find_ro_mounts_from_mountinfo;
use crate::preflight::{
    abort_on_collisions, base_slot, check_empty_package_abort, check_target_mounts_writable,
    collect_replacing_versions, effective_install_mask, ensure_required_meta,
    existing_soft_blockers, find_ebuild_in, find_slot_instances, has_phase,
    has_restrict_preserve_libs, read_counter, read_trimmed, resolve_defined_phases,
    sync_touched_mounts, validate_image_paths,
};
use crate::prepare::alloc_secure_staging_dir;
use crate::preserved::{
    append_preserved_contents, collect_slot_preserved_paths, prune_unused_preserved,
    read_vdb_contents, reconcile_preserved_handoffs, remove_dir_all_writable,
    remove_paths_from_vdb_contents,
};
use crate::protect::{ConfMem, ConfigProtect};
use crate::root_path::{is_info_dir_path_with, normalize_rel_path};
use crate::unmerge_ops::{
    ForeignVdbOwners, collect_stale_confmem, security_check_replacing,
    unmerge_contents_diff_with_owners,
};
use crate::vdb_write::{
    ContentsEntry, ContentsStream, commit_vdb_dir_with_notices, consolidate_metadata_file,
    next_counter, stage_vdb_dir, try_format_contents, write_atomic_file, write_binpkg_md5,
};
use crate::{
    LifecycleHook, MergeConfig, MergeEngine, MergeError, MergeResult, PhaseKind, PhaseRequest,
};

static STAGE_SEQ: AtomicU64 = AtomicU64::new(0);

/// Input for merging a staged source ebuild (`ebuild ... clean..install`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StagedMergeInput {
    /// Package `category/package-version`.
    pub cpv: String,
    /// Target `SLOT`.
    pub slot: String,
    /// Absolute `.ebuild` path, when available.
    pub ebuild_path: Option<PathBuf>,
    /// `PORTAGE_BUILDDIR`.
    pub build_dir: PathBuf,
    /// Staged image directory (`${D}`).
    pub image_dir: PathBuf,
    /// Staged VDB metadata directory (`build-info/`).
    pub build_info_dir: PathBuf,
    /// Declared `DEFINED_PHASES` (for skipping unused lifecycle hooks).
    pub defined_phases: Vec<String>,
}

/// Input for unpacking and merging a verified binary package archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BinpkgMergeInput {
    /// Package `category/package-version`.
    pub cpv: String,
    /// Target `SLOT`.
    pub slot: String,
    /// Path to verified `.gpkg.tar` or `.tbz2` archive.
    pub pkg_path: PathBuf,
    /// Binary package `BUILD_ID`, if known.
    pub build_id: Option<u64>,
    /// Originating repository or binhost name.
    pub repo: Option<String>,
    /// Declared `DEFINED_PHASES`, if known up front (else read from archive metadata).
    pub defined_phases: Vec<String>,
}

pub(crate) struct CoreMergeInput<'a> {
    pub(crate) cpv: &'a str,
    pub(crate) slot: &'a str,
    pub(crate) ebuild_path: Option<PathBuf>,
    pub(crate) build_dir: &'a Path,
    pub(crate) image_dir: &'a Path,
    pub(crate) build_info_dir: &'a Path,
    pub(crate) defined_phases: &'a [String],
    pub(crate) binpkg_md5: Option<&'a str>,
    pub(crate) image_xattrs: Option<&'a BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>>,
    pub(crate) pre_scanned_elfs: Option<Vec<NeededEntry>>,
    pub(crate) install_mask_applied: bool,
    pub(crate) sfperms_applied: bool,
    pub(crate) is_binpkg: bool,
}

#[derive(Debug)]
pub(crate) struct DirCleanupGuard(pub(crate) PathBuf, pub(crate) bool);

impl Drop for DirCleanupGuard {
    fn drop(&mut self) {
        if self.1 {
            let _ = remove_dir_all_writable(&self.0);
        }
    }
}

pub(crate) fn next_stage_seq() -> u64 {
    STAGE_SEQ.fetch_add(1, Ordering::Relaxed)
}

pub(crate) fn parse_cpv(cpv: &str) -> Result<Cpv, MergeError> {
    cpv.parse()
        .map_err(|e| MergeError::InvalidInput(format!("invalid CPV '{cpv}': {e}")))
}

fn acquire_vdb_lock(vdb_dir: &Path) -> Result<LockGuard, MergeError> {
    let parent = vdb_dir.parent().unwrap_or(vdb_dir);
    fs::create_dir_all(parent).map_err(|e| io_err(parent, e))?;
    Ok(LockGuard::acquire(vdb_dir)?)
}

/// Runs the full Portage-compatible transaction for a staged source build.
pub fn merge_staged(
    engine: &MergeEngine<'_>,
    input: &StagedMergeInput,
) -> Result<MergeResult, MergeError> {
    let defined = resolve_defined_phases(&input.build_info_dir, &input.defined_phases);
    let slot =
        read_trimmed(&input.build_info_dir.join("SLOT")).unwrap_or_else(|| input.slot.clone());
    merge_core(
        engine,
        CoreMergeInput {
            cpv: &input.cpv,
            slot: &slot,
            ebuild_path: input.ebuild_path.clone(),
            build_dir: &input.build_dir,
            image_dir: &input.image_dir,
            build_info_dir: &input.build_info_dir,
            defined_phases: &defined,
            binpkg_md5: None,
            image_xattrs: None,
            pre_scanned_elfs: None,
            install_mask_applied: false,
            sfperms_applied: false,
            is_binpkg: false,
        },
    )
}

/// Unpacks a verified binary package and runs the full merge transaction.
pub fn merge_binpkg(
    engine: &MergeEngine<'_>,
    input: &BinpkgMergeInput,
) -> Result<MergeResult, MergeError> {
    let prepared = crate::prepare::prepare_binpkg(engine.config(), input)?;
    crate::prepare::commit_prepared_binpkg(engine, prepared)
}

/// Unpacks a caller-opened verified binary package [`File`] without reopening
/// `input.pkg_path` (`S-05` single-fd boundary) and runs the full merge transaction.
pub fn merge_binpkg_from_file(
    engine: &MergeEngine<'_>,
    input: &BinpkgMergeInput,
    file: File,
) -> Result<MergeResult, MergeError> {
    let prepared = crate::prepare::prepare_binpkg_from_file(engine.config(), input, file)?;
    crate::prepare::commit_prepared_binpkg(engine, prepared)
}

/// Unmerges an installed package (`pkg_prerm` -> file removal -> `pkg_postrm` -> VDB delete).
///
/// Acquires advisory locks strictly in Portage order (`confmem -> plib -> vdb_dir`)
/// and releases ALL locks before invoking external [`LifecycleHook`] phases.
pub fn unmerge(
    engine: &MergeEngine<'_>,
    cpv: &str,
    _reason: &str,
) -> Result<UnmergeReport, MergeError> {
    let config = engine.config();
    let parsed = parse_cpv(cpv)?;
    let pf = parsed.pf();
    let vdb_dir = config.vdb_dir.join(&parsed.category).join(&pf);
    let reg_path = preserved_registry_path(config);
    let cm_path = confmem_path(config);

    // Phase 1: inspect VDB + preserved libs under `plib -> vdb_dir` lock order,
    // then drop locks before calling `pkg_prerm`.
    let (contents, slot, cp_slot, counter, defined, ebuild_path, preserve_strings) = {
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
        let slot = read_vdb_field(&vdb_dir, "SLOT").unwrap_or_else(|| "0".to_owned());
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
            )
        } else {
            Vec::new()
        };
        (
            contents,
            slot,
            cp_slot,
            counter,
            defined,
            ebuild_path,
            preserve_strings,
        )
    };

    let preserve_paths: Vec<PathBuf> = preserve_strings.iter().map(PathBuf::from).collect();
    let has_bashrc = config.has_bashrc_for(cpv, &slot);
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

    // Phase 3: remove VDB dir and update preserved_libs_registry under `plib -> vdb_dir`.
    let needs_env_flush = {
        let (mut preserved_reg, _reg_lock) =
            PreservedLibRegistry::load_locked(&config.root, &reg_path)?;
        let _vdb_lock = acquire_vdb_lock(&config.vdb_dir)?;
        remove_dir_all_writable(&vdb_dir)?;

        let before_reg = preserved_reg.entries.clone();
        preserved_reg.prune_non_existing(&config.root);
        let mut reg_dirty = preserved_reg.entries != before_reg;
        if !preserve_strings.is_empty() {
            preserved_reg.register(
                cp_slot,
                PreservedLibEntry {
                    cpv: cpv.to_owned(),
                    counter,
                    paths: preserve_strings,
                },
            );
            reg_dirty = true;
        }
        let has_entries = !preserved_reg.entries.is_empty();
        if reg_dirty {
            preserved_reg.store_unlocked(&reg_path)?;
            report.touched_shared_libs = true;
        }
        report.touched_env_d && config.features.preserve_libs && has_entries
    };

    // Refresh `ld.so.conf` before pruning unused preserved libs when `env.d` changed (`VDB-7`).
    if needs_env_flush {
        run_nonfatal_finalize_env(engine.hook(), &config.root, &mut notices);
    }

    if config.features.preserve_libs {
        let (mut preserved_reg, _reg_lock) =
            PreservedLibRegistry::load_locked(&config.root, &reg_path)?;
        let _vdb_lock = acquire_vdb_lock(&config.vdb_dir)?;
        if !preserved_reg.entries.is_empty() && prune_unused_preserved(config, &mut preserved_reg)?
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

pub(crate) fn merge_core(
    engine: &MergeEngine<'_>,
    input: CoreMergeInput<'_>,
) -> Result<MergeResult, MergeError> {
    let config = engine.config();
    let parsed = parse_cpv(input.cpv)?;
    let (pf, slot_base) = (parsed.pf(), base_slot(input.slot));
    let cp_slot = format!("{}/{}:{slot_base}", parsed.category, parsed.package);
    let reg_path = preserved_registry_path(config);
    let cm_path = confmem_path(config);

    // 0. Snapshot replaced slot instances under `vdb_dir` lock, then release
    // before invoking `instprep` / `pretend` / `setup` / `preinst`.
    let initial_replacing = {
        let _vdb_lock = acquire_vdb_lock(&config.vdb_dir)?;
        find_slot_instances(
            &config.vdb_dir,
            &parsed,
            input.slot,
            None,
            engine.extra_replacing_cpvs(),
        )?
    };
    let mut replacing_versions = collect_replacing_versions(&initial_replacing);
    let downgrade = initial_replacing
        .iter()
        .any(|r| r.parsed.version > parsed.version);

    // Ensure required VDB keys, then for binpkgs run `pkg_pretend`, `pkg_setup`
    // (including when `has_bashrc` is active), and `instprep` (strictly binpkg-only!)
    // BEFORE `INSTALL_MASK` and collision checks, with ZERO locks held (`M-06`).
    ensure_required_meta(input.build_info_dir, &parsed, input.slot)?;
    let mut notices = Vec::new();
    let has_bashrc = config.has_bashrc_for(input.cpv, input.slot);
    let run_pretend = input.is_binpkg && has_phase(input.defined_phases, "pretend");
    let run_setup = input.is_binpkg && (has_phase(input.defined_phases, "setup") || has_bashrc);
    let run_instprep = input.is_binpkg && config.features.needs_instprep;
    let run_preinst = has_phase(input.defined_phases, "preinst")
        || has_bashrc
        || config.features.requires_preinst_hook();

    for (enabled, kind) in [
        (run_pretend, PhaseKind::Pretend),
        (run_setup, PhaseKind::Setup),
        (run_instprep, PhaseKind::Instprep),
    ] {
        if !enabled {
            continue;
        }
        notices.extend(engine.hook().run_phase(&PhaseRequest {
            cpv: input.cpv.to_owned(),
            phase: kind,
            ebuild_path: input.ebuild_path.clone(),
            build_dir: Some(input.build_dir.to_path_buf()),
            image_dir: Some(input.image_dir.to_path_buf()),
            vdb_dir: None,
            replacing_versions: replacing_versions.clone(),
            replaced_by_version: None,
            is_binpkg: input.is_binpkg,
        })?);
    }
    let eprefix = eprefix_for(config);
    let effective_mask = effective_install_mask(config, &eprefix);
    if !input.install_mask_applied && !effective_mask.is_empty() {
        mask::apply_install_mask(input.image_dir, &eprefix, &effective_mask)?;
    }

    // 1. Preflight checks before mutating `/` (`FS-12` newline/CR/UTF-8 scan,
    // `FS-19` empty-replaces-non-empty guard + RO-mount check, and collision
    // check under `plib -> vdb_dir` lock order, released before `pkg_preinst`!).
    validate_image_paths(input.image_dir)?;
    check_empty_package_abort(config, input.cpv, input.image_dir, &initial_replacing)?;
    check_target_mounts_writable(config, input.image_dir)?;

    let live_soft_blockers = {
        let (preserved_reg, _reg_lock) =
            PreservedLibRegistry::load_locked(&config.root, &reg_path)?;
        let _vdb_lock = acquire_vdb_lock(&config.vdb_dir)?;
        let live_blockers = existing_soft_blockers(&config.vdb_dir, engine.soft_blockers());
        let mut exempt_cpvs: Vec<String> =
            initial_replacing.iter().map(|r| r.cpv.clone()).collect();
        exempt_cpvs.extend(live_blockers.iter().cloned());
        let coll = check_collisions_for_merge(
            config,
            input.image_dir,
            collision_policy(config),
            &exempt_cpvs,
            &preserved_reg,
            input.image_xattrs,
        )?;
        abort_on_collisions(&coll.collisions)?;
        live_blockers
    };

    // 2. Run `pkg_preinst` (or bashrc / `suidctl` / `selinux`) with ZERO locks held!
    if run_preinst {
        notices.extend(engine.hook().run_phase(&PhaseRequest {
            cpv: input.cpv.to_owned(),
            phase: PhaseKind::Preinst,
            ebuild_path: input.ebuild_path.clone(),
            build_dir: Some(input.build_dir.to_path_buf()),
            image_dir: Some(input.image_dir.to_path_buf()),
            vdb_dir: None,
            replacing_versions: replacing_versions.clone(),
            replaced_by_version: None,
            is_binpkg: input.is_binpkg,
        })?);
        // Re-validate in case `pkg_preinst` created new files inside `${D}`.
        validate_image_paths(input.image_dir)?;
    }
    // Always sync `build-info/INSTALL_MASK` to local host `effective_mask`
    // (never skip on `run_preinst` and never retain stale binhost masks, `M-09`).
    let mask_file = input.build_info_dir.join("INSTALL_MASK");
    if effective_mask.is_empty() {
        match fs::remove_file(&mask_file) {
            Ok(()) => {}
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(&mask_file, e)),
        }
    } else {
        fs::write(&mask_file, format!("{}\n", effective_mask.join(" ")))
            .map_err(|e| io_err(&mask_file, e))?;
    }
    if config.features.sfperms && !run_preinst && !input.sfperms_applied {
        mask::apply_sfperms(input.image_dir)?;
    }

    // 3. Refresh `build-info/NEEDED.ELF.2` against files actually present in
    //    `image_dir` after `INSTALL_MASK`/`instprep`/`pkg_preinst` (`M-04`).
    let pre_scanned = input
        .pre_scanned_elfs
        .filter(|_| input.install_mask_applied || effective_mask.is_empty());
    let new_elfs = crate::elf::refresh_needed_elf_2(
        input.build_info_dir,
        input.image_dir,
        run_preinst || run_instprep,
        pre_scanned,
    )?;

    // 4-6. Critical merge phase under strict Portage lock order:
    //      `confmem -> preserved_libs_registry -> vdb_dir`.
    //      No external `LifecycleHook` calls happen inside this block!
    let (
        counter,
        merging_dir,
        mut merging_guard,
        replacing,
        replacing_cpvs,
        handoffs,
        keep_contents,
        final_contents,
        old_preserves,
        slot_preserved,
        install_moved_len,
        protected_files,
        mut touched_env_d,
        mut touched_shared_libs,
        mut touched_info_dir,
    ) = {
        let (mut confmem, _cm_lock) = ConfMem::load_locked(&cm_path)?;
        let confmem_orig = confmem.clone();
        let (preserved_reg, _reg_lock) =
            PreservedLibRegistry::load_locked(&config.root, &reg_path)?;
        let _vdb_lock = acquire_vdb_lock(&config.vdb_dir)?;

        let replacing = find_slot_instances(
            &config.vdb_dir,
            &parsed,
            input.slot,
            None,
            engine.extra_replacing_cpvs(),
        )?;
        let replacing_cpvs: Vec<String> = replacing.iter().map(|r| r.cpv.clone()).collect();
        replacing_versions = collect_replacing_versions(&replacing);
        let combined_old: Vec<ContentsEntry> = replacing
            .iter()
            .flat_map(|r| r.contents.iter().cloned())
            .collect();
        security_check_replacing(&config.root, &combined_old)?;

        let mut exempt_cpvs = replacing_cpvs.clone();
        exempt_cpvs.extend(live_soft_blockers.iter().cloned());
        let coll = check_collisions_for_merge(
            config,
            input.image_dir,
            collision_policy(config),
            &exempt_cpvs,
            &preserved_reg,
            input.image_xattrs,
        )?;
        abort_on_collisions(&coll.collisions)?;

        let counter = next_counter(&config.eroot, &config.vdb_dir)?;
        let merging_dir = stage_vdb_dir(
            &config.vdb_dir,
            &parsed.category,
            &pf,
            input.build_info_dir,
            counter,
        )?;
        let mut merging_guard = DirCleanupGuard(merging_dir.clone(), true);
        if let Some(md5) = input.binpkg_md5 {
            write_binpkg_md5(&merging_dir, md5)?;
        }

        let protect = ConfigProtect::new_in_eroot(
            &config.root,
            &config.eroot,
            &config.config_protect,
            &config.config_protect_mask,
        );
        let old_ref = (!combined_old.is_empty()).then_some(combined_old.as_slice());
        let eapi_str = read_vdb_field(input.build_info_dir, "EAPI").unwrap_or_default();
        let rewrite_d_symlinks = eapi_str.parse::<u32>().unwrap_or(0) <= 8;

        // Open streaming `-MERGING-<pf>/CONTENTS` and disarm cleanup guard once
        // live `/` mutation begins (`FS-9`, `M-05`) so crash remnants carry
        // every already-placed entry for recovery.
        let mut contents_stream = ContentsStream::create(&merging_dir.join("CONTENTS"))?;
        merging_guard.1 = false;
        let install_rep = install_image_tree_with_xattrs(
            config,
            input.image_dir,
            &protect,
            &mut confmem,
            old_ref,
            downgrade,
            input.image_xattrs,
            rewrite_d_symlinks,
            Some(&mut contents_stream),
        )?;
        drop(contents_stream);
        notices.extend(install_rep.notices);
        if confmem != confmem_orig {
            confmem.store_unlocked(&cm_path)?;
        }

        let size_path = merging_dir.join("SIZE");
        if !size_path.is_file() {
            write_atomic_file(
                &size_path,
                format!("{}\n", install_rep.total_size).as_bytes(),
                0o644,
            )?;
        }

        // Compute preserved libraries for all replaced instances BEFORE mutating
        // old files or removing old VDB entries, then write durable `CONTENTS`
        // + consolidated `#format=1` `metadata` into `-MERGING-<pf>` immediately (`FS-9`).
        let preserve_libs = config.features.preserve_libs
            && !has_restrict_preserve_libs(input.build_info_dir)
            && !replacing
                .iter()
                .any(|r| has_restrict_preserve_libs(&r.vdb_dir));
        let pre_linkage = if preserve_libs && !replacing.is_empty() {
            Some(LinkageMap::from_vdb(&config.vdb_dir)?)
        } else {
            None
        };
        let prior_slot_preserved =
            collect_slot_preserved_paths(&preserved_reg, &cp_slot, &replacing_cpvs);

        let keep_contents = install_rep.contents;
        let mut touched_env_d = false;
        let mut touched_shared_libs = false;
        let mut touched_info_dir = false;
        for entry in &keep_contents {
            if matches!(entry, ContentsEntry::Dir { .. }) {
                continue;
            }
            touched_env_d |= is_env_d_path(entry.path(), &eprefix);
            touched_shared_libs |=
                is_shared_lib_path(entry.path()) || is_ld_so_conf_path(entry.path(), &eprefix);
            touched_info_dir |= if config.features.infopath.is_empty() {
                is_info_dir_path(entry.path(), &eprefix)
            } else {
                is_info_dir_path_with(entry.path(), &eprefix, &config.features.infopath)
            };
        }

        let mut final_contents = keep_contents.clone();
        let mut old_preserves: Vec<Vec<String>> = Vec::with_capacity(replacing.len());
        let mut slot_preserved = Vec::new();
        for old in &replacing {
            let old_preserve = pre_linkage
                .as_ref()
                .map(|lm| {
                    lm.find_preserved_libs_in_eroot(
                        &config.root,
                        &config.eroot,
                        &replacing_cpvs,
                        &old.contents,
                        &keep_contents,
                        &prior_slot_preserved,
                        &new_elfs,
                        Some(&preserved_reg),
                    )
                })
                .unwrap_or_default();
            if !old_preserve.is_empty() {
                append_preserved_contents(&mut final_contents, &old.contents, &old_preserve);
                slot_preserved.extend(old_preserve.iter().cloned());
            }
            old_preserves.push(old_preserve);
        }

        // Write & fsync complete `CONTENTS` + `#format=1` `metadata` inside
        // `-MERGING-<pf>` BEFORE unmerging or deleting any old VDB dir (`FS-9`).
        let contents_body = try_format_contents(&final_contents)?;
        write_atomic_file(
            &merging_dir.join("CONTENTS"),
            contents_body.as_bytes(),
            0o644,
        )?;
        consolidate_metadata_file(&merging_dir)?;

        (
            counter,
            merging_dir,
            merging_guard,
            replacing,
            replacing_cpvs,
            coll.preserved_lib_handoffs,
            keep_contents,
            final_contents,
            old_preserves,
            slot_preserved,
            install_rep.moved.len(),
            install_rep.protected_files,
            touched_env_d,
            touched_shared_libs,
            touched_info_dir,
        )
    };

    // 7. Unmerge replaced slot instances (`prerm` [unlocked] -> diff unlink [locked
    //    `confmem -> vdb_dir`] -> `postrm` [unlocked]). Old VDB dirs stay intact
    //    until Step 8 commits `final_vdb_dir` (`FS-9`).
    let new_ver = parsed.version.to_string();
    let protect = ConfigProtect::new_in_eroot(
        &config.root,
        &config.eroot,
        &config.config_protect,
        &config.config_protect_mask,
    );
    for (old, old_preserve) in replacing.iter().zip(old_preserves.iter()) {
        let old_preserve_paths: Vec<PathBuf> = old_preserve.iter().map(PathBuf::from).collect();
        let old_ebuild = find_ebuild_in(&old.vdb_dir, &old.parsed.pf());
        let old_bashrc = config.has_bashrc_for(&old.cpv, input.slot);
        let run_prerm = has_phase(&old.defined_phases, "prerm") || old_bashrc;
        let run_postrm = has_phase(&old.defined_phases, "postrm") || old_bashrc;
        let (rm_dir, _rm_guard) =
            maybe_alloc_unmerge_dir(config, &old.parsed, run_prerm || run_postrm)?;
        let old_req = |phase: PhaseKind| PhaseRequest {
            cpv: old.cpv.clone(),
            phase,
            ebuild_path: old_ebuild.clone(),
            build_dir: rm_dir.clone(),
            image_dir: None,
            vdb_dir: Some(old.vdb_dir.clone()),
            replacing_versions: Vec::new(),
            replaced_by_version: Some(new_ver.clone()),
            is_binpkg: false,
        };

        if run_prerm {
            run_nonfatal_phase(engine.hook(), &old_req(PhaseKind::Prerm), &mut notices);
        }
        let unmerge_rep = {
            let (mut confmem, _cm_lock) = ConfMem::load_locked(&cm_path)?;
            let _vdb_lock = acquire_vdb_lock(&config.vdb_dir)?;
            let mut exclude: HashSet<&str> = replacing_cpvs.iter().map(String::as_str).collect();
            exclude.insert(input.cpv);
            let foreign_owners =
                ForeignVdbOwners::scan_vdb(&config.vdb_dir, &config.root, &exclude, &old.contents)?;
            let stale_confmem = collect_stale_confmem(
                config,
                &confmem,
                &old.contents,
                &keep_contents,
                Some(&foreign_owners),
            );
            let rep = unmerge_contents_diff_with_owners(
                config,
                &old.contents,
                &keep_contents,
                Some(&foreign_owners),
                &old_preserve_paths,
                &protect,
            )?;
            apply_stale_confmem(&mut confmem, &cm_path, &stale_confmem)?;
            rep
        };
        touched_env_d |= unmerge_rep.touched_env_d;
        touched_shared_libs |= unmerge_rep.touched_shared_libs;
        touched_info_dir |= unmerge_rep.touched_info_dir;
        if run_postrm {
            run_nonfatal_phase(engine.hook(), &old_req(PhaseKind::Postrm), &mut notices);
        }
    }

    // 8. Commit `-MERGING-<pf>` -> `final_vdb_dir` BEFORE removing cross-version
    //    old VDB directories (`FS-9`), strip taken-over soft-blocker paths (`FS-11`),
    //    and update `preserved_libs_registry` under `plib -> vdb_dir` lock order.
    let final_vdb_dir = config.vdb_dir.join(&parsed.category).join(&pf);
    let mut slot_preserved = slot_preserved;
    slot_preserved.sort();
    slot_preserved.dedup();
    let preserved_libs: Vec<PathBuf> = slot_preserved.iter().map(PathBuf::from).collect();
    let mut unmerged_old_cpvs = Vec::new();
    let (mut reg_dirty, has_preserved_entries) = {
        let (mut preserved_reg, _reg_lock) =
            PreservedLibRegistry::load_locked(&config.root, &reg_path)?;
        let _vdb_lock = acquire_vdb_lock(&config.vdb_dir)?;

        commit_vdb_dir_with_notices(&merging_dir, &final_vdb_dir, &mut notices)?;
        merging_guard.1 = false;

        for old in &replacing {
            if old.cpv != input.cpv {
                remove_dir_all_writable(&old.vdb_dir)?;
                unmerged_old_cpvs.push(old.cpv.clone());
            }
        }

        // Strip files taken over from surviving PMS soft-blocker packages (`FS-11`).
        if !live_soft_blockers.is_empty() {
            let merged_non_dirs: Vec<String> = keep_contents
                .iter()
                .filter(|e| !matches!(e, ContentsEntry::Dir { .. }))
                .map(|e| normalize_rel_path(e.path()))
                .collect();
            for blocker_cpv in &live_soft_blockers {
                if blocker_cpv != input.cpv && !replacing_cpvs.contains(blocker_cpv) {
                    remove_paths_from_vdb_contents(config, blocker_cpv, &merged_non_dirs)?;
                }
            }
        }

        let mut dirty = reconcile_preserved_handoffs(
            config,
            &mut preserved_reg,
            &keep_contents,
            &handoffs,
            input.cpv,
            &replacing_cpvs,
        )?;
        let before_prune = preserved_reg.entries.clone();
        preserved_reg.prune_non_existing(&config.root);
        dirty |= preserved_reg.entries != before_prune;

        if !slot_preserved.is_empty() {
            preserved_reg.register(
                cp_slot,
                PreservedLibEntry {
                    cpv: input.cpv.to_owned(),
                    counter,
                    paths: slot_preserved,
                },
            );
            dirty = true;
        }
        let has_entries = !preserved_reg.entries.is_empty();
        if dirty {
            preserved_reg.store_unlocked(&reg_path)?;
        }
        (dirty, has_entries)
    };

    // 9. Run `pkg_postinst` with ZERO locks held; refresh `#dir_mtime` if VDB changed.
    if has_phase(input.defined_phases, "postinst") || has_bashrc {
        let ebuild_path = if input.is_binpkg {
            find_ebuild_in(&final_vdb_dir, &pf).or(input.ebuild_path)
        } else {
            input
                .ebuild_path
                .filter(|p| p.is_file())
                .or_else(|| find_ebuild_in(&final_vdb_dir, &pf))
        };
        let req = PhaseRequest {
            cpv: input.cpv.to_owned(),
            phase: PhaseKind::Postinst,
            ebuild_path,
            build_dir: Some(input.build_dir.to_path_buf()),
            image_dir: Some(input.image_dir.to_path_buf()),
            vdb_dir: Some(final_vdb_dir.clone()),
            replacing_versions,
            replaced_by_version: None,
            is_binpkg: input.is_binpkg,
        };
        let pre_mtime = dir_mtime_ns(&final_vdb_dir);
        run_nonfatal_phase(engine.hook(), &req, &mut notices);
        if dir_mtime_ns(&final_vdb_dir) != pre_mtime {
            let _vdb_lock = acquire_vdb_lock(&config.vdb_dir)?;
            consolidate_metadata_file(&final_vdb_dir)?;
        }
    }

    // 9.5 Refresh `env-update` / `ld.so.conf` BEFORE pruning unused preserved libs
    //     when `env.d` changed (`VDB-7`), with ZERO locks held!
    if touched_env_d && config.features.preserve_libs && has_preserved_entries {
        run_nonfatal_finalize_env(engine.hook(), &config.root, &mut notices);
    }

    // 10. Prune any preserved libraries that no longer have live consumers in VDB
    //     under `plib -> vdb_dir` lock order.
    if config.features.preserve_libs && has_preserved_entries {
        let (mut preserved_reg, _reg_lock) =
            PreservedLibRegistry::load_locked(&config.root, &reg_path)?;
        let _vdb_lock = acquire_vdb_lock(&config.vdb_dir)?;
        if !preserved_reg.entries.is_empty() && prune_unused_preserved(config, &mut preserved_reg)?
        {
            preserved_reg.store_unlocked(&reg_path)?;
            reg_dirty = true;
        }
    }
    if !preserved_libs.is_empty() || reg_dirty {
        touched_shared_libs = true;
    }

    if config.features.merge_sync {
        sync_touched_mounts(
            config,
            final_contents
                .iter()
                .chain(replacing.iter().flat_map(|old| old.contents.iter())),
        );
    }

    Ok(MergeResult {
        cpv: input.cpv.to_owned(),
        merged_files: install_moved_len,
        protected_files,
        unmerged_old_cpvs,
        preserved_libs,
        notices,
        touched_env_d,
        touched_shared_libs,
        touched_info_dir,
    })
}

fn maybe_alloc_unmerge_dir(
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

fn run_nonfatal_finalize_env(hook: &dyn LifecycleHook, root: &Path, notices: &mut Vec<String>) {
    match hook.finalize_env(root) {
        Ok(env_notices) => notices.extend(env_notices),
        Err(err) => notices.push(format!("env-update warning: {err}")),
    }
}

fn run_nonfatal_phase(hook: &dyn LifecycleHook, req: &PhaseRequest, notices: &mut Vec<String>) {
    match hook.run_phase(req) {
        Ok(phase_notices) => notices.extend(phase_notices),
        Err(err) => notices.push(format!(
            "pkg_{} warning for {}: {err}",
            req.phase.as_str(),
            req.cpv
        )),
    }
}

fn dir_mtime_ns(dir: &Path) -> Option<(i64, i64)> {
    fs::metadata(dir).ok().map(|m| (m.mtime(), m.mtime_nsec()))
}

fn collision_policy(config: &MergeConfig) -> CollisionPolicy {
    if config.features.collision_protect {
        CollisionPolicy::CollisionProtect
    } else if config.features.protect_owned {
        CollisionPolicy::ProtectOwned
    } else {
        CollisionPolicy::None
    }
}

fn confmem_path(config: &MergeConfig) -> PathBuf {
    config.eroot.join("var/lib/portage/config")
}

fn apply_stale_confmem(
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

fn preserved_registry_path(config: &MergeConfig) -> PathBuf {
    config.eroot.join("var/lib/portage/preserved_libs_registry")
}

pub(crate) fn io_err(path: &Path, source: std::io::Error) -> MergeError {
    MergeError::Io {
        path: path.to_path_buf(),
        source,
    }
}
