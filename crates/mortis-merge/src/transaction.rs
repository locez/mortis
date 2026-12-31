//! End-to-end Portage-compatible merge & unmerge transactions (`merge_staged`,
//! `merge_binpkg`, `unmerge`) matching `vartree.py:treewalk()` ordering with
//! Portage OFD advisory locking across VDB, `preserved_libs_registry`, and
//! `ConfMem`.
//!
//! Owner: `exec` worker.

#[path = "transaction_unmerge.rs"]
mod unmerge_tx;

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_kernel::DurableTx;
use mortis_pms::Cpv;
use mortis_store::lock::LockGuard;
use mortis_store::vdb::read_vdb_field;

use crate::collision::check_collisions_for_merge;
use crate::elf::{LinkageMap, NeededEntry, PreservedLibRegistry};
use crate::fs_ops::{
    eprefix_for, install_image_tree_with_xattrs, is_env_d_path, is_info_dir_path,
    is_ld_so_conf_path, is_shared_lib_path,
};
use crate::lock_rank::{CONFMEM, PLIB, VDB};
use crate::mask;
pub use crate::preflight::find_ro_mounts_from_mountinfo;
use crate::preflight::{
    abort_on_collisions, base_slot, check_contents_mounts_writable, check_empty_package_abort,
    check_target_mounts_writable, collect_replacing_versions, effective_install_mask,
    ensure_required_meta, existing_soft_blockers, find_ebuild_in, find_slot_instances, has_phase,
    has_restrict_preserve_libs, read_trimmed, resolve_defined_phases, sync_touched_mounts,
    validate_image_paths,
};
use crate::preserved::{
    MergeCommitCtx, append_preserved_contents, collect_slot_preserved_paths,
    commit_merge_vdb_and_preserved, prune_unused_preserved_locked, remove_dir_all_writable,
};
use crate::protect::{ConfMem, ConfigProtect};
use crate::root_path::{is_info_dir_path_with, resolve_vdb_dir_in_root};
use crate::unmerge_ops::{
    ForeignVdbOwners, collect_stale_confmem, security_check_replacing,
    unmerge_contents_diff_with_owners,
};
use crate::vdb_write::{
    ContentsEntry, ContentsStream, consolidate_metadata_file, next_counter_in_root, stage_vdb_dir,
    try_format_contents, write_atomic_file, write_binpkg_md5,
};
use crate::{
    LifecycleHook, MergeConfig, MergeEngine, MergeError, MergeResult, PhaseKind, PhaseRequest,
};
pub use unmerge_tx::unmerge;
use unmerge_tx::{
    apply_stale_confmem, collision_policy, confmem_path, dir_mtime_ns, maybe_alloc_unmerge_dir,
    preserved_registry_path, run_fatal_phase, run_nonfatal_finalize_env, run_nonfatal_phase,
};

/// State carried inside [`DurableTx`] across alternating unlocked hooks and
/// locked critical sections for merge and unmerge transactions.
pub(crate) struct MergeTxCtx {
    pub(crate) config: MergeConfig,
    pub(crate) reg_path: PathBuf,
    pub(crate) cm_path: PathBuf,
    pub(crate) notices: Vec<String>,
}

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
    pub(crate) repo: Option<&'a str>,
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

pub(crate) fn acquire_vdb_lock(vdb_dir: &Path) -> Result<LockGuard, MergeError> {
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
    let repo = read_trimmed(&input.build_info_dir.join("repository"));
    merge_core(
        engine,
        CoreMergeInput {
            cpv: &input.cpv,
            slot: &slot,
            repo: repo.as_deref(),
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

pub(crate) fn merge_core(
    engine: &MergeEngine<'_>,
    input: CoreMergeInput<'_>,
) -> Result<MergeResult, MergeError> {
    let mut confined = engine.config().clone();
    confined.vdb_dir = resolve_vdb_dir_in_root(&confined.root, &confined.vdb_dir)?;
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
    merge_core_tx(
        tx,
        engine.extra_replacing_cpvs(),
        engine.soft_blockers(),
        input,
    )
}

fn merge_core_tx(
    mut tx: DurableTx<MergeTxCtx, &dyn LifecycleHook>,
    extra_replacing: &[String],
    soft_blockers: &[String],
    input: CoreMergeInput<'_>,
) -> Result<MergeResult, MergeError> {
    let parsed = parse_cpv(input.cpv)?;
    let (pf, slot_base) = (parsed.pf(), base_slot(input.slot));
    let cp_slot = format!("{}/{}:{slot_base}", parsed.category, parsed.package);

    // 0. Snapshot replaced slot instances under `VDB(3)` lock, then release
    // before invoking `instprep` / `pretend` / `setup` / `preinst`.
    let initial_replacing = tx.with_locked(|scope, ctx| -> Result<_, MergeError> {
        let (_scope, vdb) = scope.lock::<VDB, _, _>(|| acquire_vdb_lock(&ctx.config.vdb_dir))?;
        let found = find_slot_instances(
            &ctx.config.vdb_dir,
            &parsed,
            input.slot,
            None,
            extra_replacing,
        )?;
        vdb.unlock();
        Ok(found)
    })?;
    let mut replacing_versions = collect_replacing_versions(&initial_replacing);
    let downgrade = initial_replacing
        .iter()
        .any(|r| r.parsed.version > parsed.version);

    // Ensure required VDB keys, then for binpkgs run `pkg_pretend`, `pkg_setup`
    // (including when `has_bashrc` is active), and `instprep` (strictly binpkg-only!)
    // BEFORE `INSTALL_MASK` and collision checks, with ZERO locks held (`M-06`).
    ensure_required_meta(input.build_info_dir, &parsed, input.slot)?;
    let disk_repo = read_trimmed(&input.build_info_dir.join("repository"));
    let pkg_repo = input.repo.or(disk_repo.as_deref());
    let has_bashrc = tx
        .ctx
        .config
        .has_bashrc_for(input.cpv, input.slot, pkg_repo);
    let run_pretend = input.is_binpkg && has_phase(input.defined_phases, "pretend");
    let run_setup = input.is_binpkg && (has_phase(input.defined_phases, "setup") || has_bashrc);
    let run_instprep = input.is_binpkg && tx.ctx.config.features.needs_instprep;
    let run_preinst = has_phase(input.defined_phases, "preinst")
        || has_bashrc
        || tx.ctx.config.features.requires_preinst_hook();

    for (enabled, kind) in [
        (run_pretend, PhaseKind::Pretend),
        (run_setup, PhaseKind::Setup),
        (run_instprep, PhaseKind::Instprep),
    ] {
        if !enabled {
            continue;
        }
        run_fatal_phase(
            &mut tx,
            &PhaseRequest {
                cpv: input.cpv.to_owned(),
                phase: kind,
                ebuild_path: input.ebuild_path.clone(),
                build_dir: Some(input.build_dir.to_path_buf()),
                image_dir: Some(input.image_dir.to_path_buf()),
                vdb_dir: None,
                replacing_versions: replacing_versions.clone(),
                replaced_by_version: None,
                is_binpkg: input.is_binpkg,
            },
        )?;
    }
    let eprefix = eprefix_for(&tx.ctx.config);
    let effective_mask = effective_install_mask(&tx.ctx.config, &eprefix);
    if !input.install_mask_applied && !effective_mask.is_empty() {
        mask::apply_install_mask(input.image_dir, &eprefix, &effective_mask)?;
    }

    // 1. Preflight checks before mutating `/` (`FS-12` newline/CR/UTF-8 scan,
    // `FS-19` empty-replaces-non-empty guard + RO-mount check, and collision
    // check under `PLIB(2) -> VDB(3)` lock order, released before `pkg_preinst`!).
    validate_image_paths(input.image_dir)?;
    check_empty_package_abort(
        &tx.ctx.config,
        input.cpv,
        input.image_dir,
        &initial_replacing,
    )?;
    check_target_mounts_writable(&tx.ctx.config, input.image_dir)?;
    if !initial_replacing.is_empty() {
        check_contents_mounts_writable(
            &tx.ctx.config,
            initial_replacing.iter().flat_map(|r| r.contents.iter()),
        )?;
    }

    let live_soft_blockers = tx.with_locked(|scope, ctx| -> Result<_, MergeError> {
        let (scope, plib) = scope.lock_direct::<PLIB, _, _, _>(|| {
            PreservedLibRegistry::load_locked(&ctx.config.root, &ctx.reg_path)
        })?;
        let (_scope, vdb) = scope.lock::<VDB, _, _>(|| acquire_vdb_lock(&ctx.config.vdb_dir))?;
        let live_blockers = existing_soft_blockers(&ctx.config.vdb_dir, soft_blockers);
        let mut exempt_cpvs: Vec<String> =
            initial_replacing.iter().map(|r| r.cpv.clone()).collect();
        exempt_cpvs.extend(live_blockers.iter().cloned());
        let coll = check_collisions_for_merge(
            &ctx.config,
            input.image_dir,
            collision_policy(&ctx.config),
            &exempt_cpvs,
            &plib,
            input.image_xattrs,
            Some(input.cpv),
        )?;
        abort_on_collisions(&coll.collisions)?;
        vdb.unlock();
        let _ = plib.unchanged_unlock();
        Ok(live_blockers)
    })?;

    // 2. Run `pkg_preinst` (or bashrc / `suidctl` / `selinux`) with ZERO locks held!
    if run_preinst {
        run_fatal_phase(
            &mut tx,
            &PhaseRequest {
                cpv: input.cpv.to_owned(),
                phase: PhaseKind::Preinst,
                ebuild_path: input.ebuild_path.clone(),
                build_dir: Some(input.build_dir.to_path_buf()),
                image_dir: Some(input.image_dir.to_path_buf()),
                vdb_dir: None,
                replacing_versions: replacing_versions.clone(),
                replaced_by_version: None,
                is_binpkg: input.is_binpkg,
            },
        )?;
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
    if tx.ctx.config.features.sfperms && !run_preinst && !input.sfperms_applied {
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
    //      `CONFMEM(1) -> PLIB(2) -> VDB(3)`.
    //      No external `LifecycleHook` calls can compile inside this window!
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
    ) = tx.with_locked(|scope, ctx| -> Result<_, MergeError> {
        let (scope, mut confmem) =
            scope.lock_direct::<CONFMEM, _, _, _>(|| ConfMem::load_locked(&ctx.cm_path))?;
        let confmem_orig = confmem.clone();
        let (scope, plib) = scope.lock_direct::<PLIB, _, _, _>(|| {
            PreservedLibRegistry::load_locked(&ctx.config.root, &ctx.reg_path)
        })?;
        let (_scope, vdb) = scope.lock::<VDB, _, _>(|| acquire_vdb_lock(&ctx.config.vdb_dir))?;

        let replacing = find_slot_instances(
            &ctx.config.vdb_dir,
            &parsed,
            input.slot,
            None,
            extra_replacing,
        )?;
        let replacing_cpvs: Vec<String> = replacing.iter().map(|r| r.cpv.clone()).collect();
        replacing_versions = collect_replacing_versions(&replacing);
        let combined_old: Vec<ContentsEntry> = replacing
            .iter()
            .flat_map(|r| r.contents.iter().cloned())
            .collect();
        security_check_replacing(&ctx.config.root, &combined_old)?;
        if !combined_old.is_empty() {
            check_contents_mounts_writable(&ctx.config, &combined_old)?;
        }

        let mut exempt_cpvs = replacing_cpvs.clone();
        exempt_cpvs.extend(live_soft_blockers.iter().cloned());
        let coll = check_collisions_for_merge(
            &ctx.config,
            input.image_dir,
            collision_policy(&ctx.config),
            &exempt_cpvs,
            &plib,
            input.image_xattrs,
            Some(input.cpv),
        )?;
        abort_on_collisions(&coll.collisions)?;

        let counter =
            next_counter_in_root(&ctx.config.root, &ctx.config.eroot, &ctx.config.vdb_dir)?;
        let merging_dir = stage_vdb_dir(
            &ctx.config.vdb_dir,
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
            &ctx.config.root,
            &ctx.config.eroot,
            &ctx.config.config_protect,
            &ctx.config.config_protect_mask,
        );
        let old_ref = (!combined_old.is_empty()).then_some(combined_old.as_slice());
        let eapi_str = read_vdb_field(input.build_info_dir, "EAPI").unwrap_or_default();
        let trimmed = eapi_str.trim();
        let rewrite_d_symlinks = trimmed.is_empty()
            || trimmed
                .split('-')
                .next()
                .and_then(|s| s.parse::<u32>().ok())
                .is_some_and(|v| v <= 8);

        // Open streaming `-MERGING-<pf>/CONTENTS` and disarm cleanup guard once
        // live `/` mutation begins (`FS-9`, `M-05`) so crash remnants carry
        // every already-placed entry for recovery.
        let mut contents_stream = ContentsStream::create(&merging_dir.join("CONTENTS"))?;
        merging_guard.1 = false;
        let install_rep = install_image_tree_with_xattrs(
            &ctx.config,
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
        ctx.notices.extend(install_rep.notices);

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
        let preserve_libs = ctx.config.features.preserve_libs
            && !has_restrict_preserve_libs(input.build_info_dir)
            && !replacing
                .iter()
                .any(|r| has_restrict_preserve_libs(&r.vdb_dir));
        let pre_linkage = if preserve_libs && !replacing.is_empty() {
            Some(LinkageMap::from_vdb(&ctx.config.vdb_dir)?)
        } else {
            None
        };
        let prior_slot_preserved = collect_slot_preserved_paths(&plib, &cp_slot, &replacing_cpvs);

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
            touched_info_dir |= if ctx.config.features.infopath.is_empty() {
                is_info_dir_path(entry.path(), &eprefix)
            } else {
                is_info_dir_path_with(entry.path(), &eprefix, &ctx.config.features.infopath)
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
                        &ctx.config.root,
                        &ctx.config.eroot,
                        &replacing_cpvs,
                        &old.contents,
                        &keep_contents,
                        &prior_slot_preserved,
                        &new_elfs,
                        Some(&plib),
                        Some(&cp_slot),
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
        // Persist `ConfMem` via `commit_and_unlock` so atomic rename occurs
        // strictly immediately before its direct lock releases (`M-07`).
        if *confmem != confmem_orig {
            confmem.commit_and_unlock(|cm, tok| cm.store_unlocked(&ctx.cm_path, tok))?;
        } else {
            let _ = confmem.unchanged_unlock();
        }
        let _ = plib.unchanged_unlock();
        vdb.unlock();

        Ok((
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
        ))
    })?;

    // 7. Unmerge replaced slot instances (`prerm` [unlocked] -> diff unlink [locked
    //    `CONFMEM(1) -> VDB(3)`] -> `postrm` [unlocked]). Old VDB dirs stay intact
    //    until Step 8 commits `final_vdb_dir` (`FS-9`).
    let new_ver = parsed.version.to_string();
    let protect = ConfigProtect::new_in_eroot(
        &tx.ctx.config.root,
        &tx.ctx.config.eroot,
        &tx.ctx.config.config_protect,
        &tx.ctx.config.config_protect_mask,
    );
    for (old, old_preserve) in replacing.iter().zip(old_preserves.iter()) {
        let old_preserve_paths: Vec<PathBuf> = old_preserve.iter().map(PathBuf::from).collect();
        let old_ebuild = find_ebuild_in(&old.vdb_dir, &old.parsed.pf());
        let old_repo = read_vdb_field(&old.vdb_dir, "repository");
        let old_bashrc = tx
            .ctx
            .config
            .has_bashrc_for(&old.cpv, input.slot, old_repo.as_deref());
        let run_prerm = has_phase(&old.defined_phases, "prerm") || old_bashrc;
        let run_postrm = has_phase(&old.defined_phases, "postrm") || old_bashrc;
        let (rm_dir, _rm_guard) =
            maybe_alloc_unmerge_dir(&tx.ctx.config, &old.parsed, run_prerm || run_postrm)?;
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
            run_nonfatal_phase(&mut tx, &old_req(PhaseKind::Prerm));
        }
        let unmerge_rep = tx.with_locked(|scope, ctx| -> Result<_, MergeError> {
            let (scope, confmem) =
                scope.lock_direct::<CONFMEM, _, _, _>(|| ConfMem::load_locked(&ctx.cm_path))?;
            let (_scope, vdb) =
                scope.lock::<VDB, _, _>(|| acquire_vdb_lock(&ctx.config.vdb_dir))?;
            let mut exclude: HashSet<&str> = replacing_cpvs.iter().map(String::as_str).collect();
            exclude.insert(input.cpv);
            let foreign_owners = ForeignVdbOwners::scan_vdb(
                &ctx.config.vdb_dir,
                &ctx.config.root,
                &exclude,
                &old.contents,
            )?;
            let stale_confmem = collect_stale_confmem(
                &ctx.config,
                &confmem,
                &old.contents,
                &keep_contents,
                Some(&foreign_owners),
            );
            let rep = unmerge_contents_diff_with_owners(
                &ctx.config,
                &old.contents,
                &keep_contents,
                Some(&foreign_owners),
                &old_preserve_paths,
                &protect,
            )?;
            apply_stale_confmem(confmem, &ctx.cm_path, &stale_confmem)?;
            vdb.unlock();
            Ok(rep)
        })?;
        touched_env_d |= unmerge_rep.touched_env_d;
        touched_shared_libs |= unmerge_rep.touched_shared_libs;
        touched_info_dir |= unmerge_rep.touched_info_dir;
        if run_postrm {
            run_nonfatal_phase(&mut tx, &old_req(PhaseKind::Postrm));
        }
    }

    // 8. Two-phase VDB commit + `preserved_libs_registry` persistence (`M-01`).
    let final_vdb_dir = tx.ctx.config.vdb_dir.join(&parsed.category).join(&pf);
    let mut slot_preserved = slot_preserved;
    slot_preserved.sort();
    slot_preserved.dedup();
    let preserved_libs: Vec<PathBuf> = slot_preserved.iter().map(PathBuf::from).collect();
    let (mut reg_dirty, has_preserved_entries, unmerged_old_cpvs) = commit_merge_vdb_and_preserved(
        &mut tx,
        MergeCommitCtx {
            cpv: input.cpv,
            cp_slot,
            counter,
            merging_dir: &merging_dir,
            final_vdb_dir: &final_vdb_dir,
            replacing: &replacing,
            replacing_cpvs: &replacing_cpvs,
            live_soft_blockers: &live_soft_blockers,
            keep_contents: &keep_contents,
            handoffs: &handoffs,
            slot_preserved,
        },
        &mut merging_guard.1,
    )?;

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
        run_nonfatal_phase(&mut tx, &req);
        if dir_mtime_ns(&final_vdb_dir) != pre_mtime {
            tx.with_locked(|scope, ctx| -> Result<(), MergeError> {
                let (_scope, vdb) =
                    scope.lock::<VDB, _, _>(|| acquire_vdb_lock(&ctx.config.vdb_dir))?;
                consolidate_metadata_file(&final_vdb_dir)?;
                vdb.unlock();
                Ok(())
            })?;
        }
    }

    // 9.5 Refresh `env-update` / `ld.so.conf` BEFORE pruning unused preserved libs
    //     when `env.d` changed (`VDB-7`, `MERGE-6`), with ZERO locks held!
    if touched_env_d && has_preserved_entries {
        run_nonfatal_finalize_env(&mut tx);
    }

    // 10. Prune any preserved libraries that no longer have live consumers in VDB
    //     under `PLIB(2) -> VDB(3)` lock order (even under `FEATURES=-preserve-libs`,
    //     matching `vartree.py:2355-2445, 3552-3570`).
    if has_preserved_entries && prune_unused_preserved_locked(&mut tx)? {
        reg_dirty = true;
    }
    if !preserved_libs.is_empty() || reg_dirty {
        touched_shared_libs = true;
    }

    let tx_ctx = tx.into_inner();
    if tx_ctx.config.features.merge_sync {
        sync_touched_mounts(
            &tx_ctx.config,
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
        notices: tx_ctx.notices,
        touched_env_d,
        touched_shared_libs,
        touched_info_dir,
    })
}

pub(crate) fn io_err(path: &Path, source: std::io::Error) -> MergeError {
    MergeError::Io {
        path: path.to_path_buf(),
        source,
    }
}
