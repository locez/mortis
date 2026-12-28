//! End-to-end Portage-compatible merge & unmerge transactions (`merge_staged`,
//! `merge_binpkg`, `unmerge`) matching `vartree.py:treewalk()` ordering with
//! Portage OFD advisory locking across VDB, `preserved_libs_registry`, and
//! `ConfMem`.
//!
//! Owner: `exec` worker.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::ErrorKind;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_pms::Cpv;
use mortis_store::lock::LockGuard;

use crate::collision::{CollisionPolicy, check_collisions_for_merge};
use crate::elf::{
    LinkageMap, NeededEntry, PreservedLibEntry, PreservedLibRegistry, format_needed_elf_2,
    parse_needed_elf_2, scan_image_elfs,
};
use crate::fs_ops::{
    UnmergeReport, eprefix_for, install_image_tree_with_xattrs, is_env_d_path, is_info_dir_path,
    is_ld_so_conf_path, is_shared_lib_path,
};
use crate::mask;
use crate::preserved::{
    append_preserved_contents, prune_unused_preserved, read_vdb_contents,
    reconcile_preserved_handoffs, remove_dir_all_writable,
};
use crate::protect::{ConfMem, ConfigProtect};
use crate::unmerge_ops::{
    ForeignVdbOwners, collect_stale_confmem, unmerge_contents_diff_with_owners,
};
use crate::vdb_write::{
    ContentsEntry, commit_vdb_dir, consolidate_metadata_file, format_contents, next_counter,
    stage_vdb_dir, write_binpkg_md5,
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

struct InstalledInstance {
    cpv: String,
    parsed: Cpv,
    vdb_dir: PathBuf,
    counter: u64,
    defined_phases: Vec<String>,
    contents: Vec<ContentsEntry>,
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

fn read_counter(dir: &Path) -> u64 {
    read_trimmed(&dir.join("COUNTER"))
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

fn acquire_vdb_lock(vdb_dir: &Path) -> Result<LockGuard, MergeError> {
    let parent = vdb_dir.parent().unwrap_or(vdb_dir);
    fs::create_dir_all(parent).map_err(|e| io_err(parent, e))?;
    Ok(LockGuard::acquire(vdb_dir)?)
}

fn collect_slot_preserved_paths(
    reg: &PreservedLibRegistry,
    cp_slot: &str,
    replacing_cpvs: &[String],
) -> Vec<String> {
    let replacing: HashSet<&str> = replacing_cpvs.iter().map(String::as_str).collect();
    let mut out = Vec::new();
    for (slot_key, entry) in &reg.entries {
        if slot_key == cp_slot || replacing.contains(entry.cpv.as_str()) {
            out.extend(entry.paths.iter().cloned());
        }
    }
    out.sort();
    out.dedup();
    out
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

/// Unmerges an installed package (`pkg_prerm` -> file removal -> `pkg_postrm` -> VDB delete).
pub fn unmerge(
    engine: &MergeEngine<'_>,
    cpv: &str,
    _reason: &str,
) -> Result<UnmergeReport, MergeError> {
    let config = engine.config();
    let parsed = parse_cpv(cpv)?;
    let pf = parsed.pf();
    let vdb_dir = config.vdb_dir.join(&parsed.category).join(&pf);

    // Acquire VDB advisory lock around the entire unmerge transaction.
    let _vdb_lock = acquire_vdb_lock(&config.vdb_dir)?;
    if !vdb_dir.is_dir() {
        return Err(MergeError::InvalidInput(format!(
            "installed VDB entry not found for {cpv}: {}",
            vdb_dir.display()
        )));
    }

    let contents = read_vdb_contents(&vdb_dir)?;
    let slot = read_trimmed(&vdb_dir.join("SLOT")).unwrap_or_else(|| "0".to_owned());
    let cp_slot = format!(
        "{}/{}:{}",
        parsed.category,
        parsed.package,
        base_slot(&slot)
    );
    let counter = read_counter(&vdb_dir);
    let defined = resolve_defined_phases(&vdb_dir, &[]);
    let ebuild_path = find_ebuild_in(&vdb_dir, &pf);

    // Lock preserved_libs_registry across load-modify-store.
    let reg_path = preserved_registry_path(config);
    let (mut preserved_reg, _reg_lock) =
        PreservedLibRegistry::load_locked(&config.root, &reg_path)?;
    let prior_preserved = collect_slot_preserved_paths(&preserved_reg, &cp_slot, &[cpv.to_owned()]);
    let preserve_libs = config.features.preserve_libs && !has_restrict_preserve_libs(&vdb_dir);
    let preserve_strings = if preserve_libs {
        let linkage = LinkageMap::from_vdb(&config.vdb_dir)?;
        linkage.find_preserved_libs_with_context(
            &config.root,
            &[cpv.to_owned()],
            &contents,
            &[],
            &prior_preserved,
            &[],
        )
    } else {
        Vec::new()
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

    // Build ownership set across ALL other installed VDB packages (not just
    // same-slot instances) so soft-blocker package splits, multi-slot shared
    // files, and COLLISION_IGNORE files are never unlinked out from under
    // another owner.
    let mut exclude = HashSet::new();
    exclude.insert(cpv);
    let foreign_owners =
        ForeignVdbOwners::scan_vdb(&config.vdb_dir, &config.root, &exclude, &contents)?;

    let protect = ConfigProtect::new(
        &config.root,
        &config.config_protect,
        &config.config_protect_mask,
    );
    let cm_path = confmem_path(config);
    let (mut confmem, _cm_lock) = ConfMem::load_locked(&cm_path)?;
    let stale_confmem =
        collect_stale_confmem(config, &confmem, &contents, &[], Some(&foreign_owners));
    let mut report = unmerge_contents_diff_with_owners(
        config,
        &contents,
        &[],
        Some(&foreign_owners),
        &preserve_paths,
        &protect,
    )?;
    apply_stale_confmem(&mut confmem, &cm_path, &stale_confmem)?;
    drop(_cm_lock);

    if run_postrm {
        run_nonfatal_phase(engine.hook(), &rm_phase(PhaseKind::Postrm), &mut notices);
    }
    report.notices = notices;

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
    if config.features.preserve_libs && !preserved_reg.entries.is_empty() {
        reg_dirty |= prune_unused_preserved(config, &mut preserved_reg)?;
    }
    if reg_dirty {
        preserved_reg.store_unlocked(&reg_path)?;
        report.touched_shared_libs = true;
    }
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

    // Acquire Portage VDB advisory lock around the entire merge transaction
    // (strict lock order: vdb_dir -> preserved_libs_registry -> counter -> confmem).
    let _vdb_lock = acquire_vdb_lock(&config.vdb_dir)?;

    let replacing = find_slot_instances(&config.vdb_dir, &parsed, input.slot, None)?;
    let replacing_cpvs: Vec<String> = replacing.iter().map(|r| r.cpv.clone()).collect();
    let replacing_versions = collect_replacing_versions(&replacing);
    let downgrade = replacing.iter().any(|r| r.parsed.version > parsed.version);

    // 0. Ensure required VDB keys, run `instprep` if needed, and apply `INSTALL_MASK`
    // before collision checks so masked paths never trigger false collisions.
    ensure_required_meta(input.build_info_dir, &parsed, input.slot)?;
    let mut notices = Vec::new();
    if config.features.needs_instprep {
        notices.extend(engine.hook().run_phase(&PhaseRequest {
            cpv: input.cpv.to_owned(),
            phase: PhaseKind::Instprep,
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
    if !input.install_mask_applied {
        let effective_mask = effective_install_mask(config, &eprefix);
        if !effective_mask.is_empty() {
            mask::apply_install_mask(input.image_dir, &eprefix, &effective_mask)?;
        }
    }

    // 1. Load preserved_libs_registry under advisory lock & run collision check.
    let reg_path = preserved_registry_path(config);
    let (mut preserved_reg, _reg_lock) =
        PreservedLibRegistry::load_locked(&config.root, &reg_path)?;
    let coll = check_collisions_for_merge(
        config,
        input.image_dir,
        collision_policy(config),
        &replacing_cpvs,
        &preserved_reg,
    )?;
    if !coll.collisions.is_empty() {
        let paths: Vec<PathBuf> = coll.collisions.iter().map(|c| c.path.clone()).collect();
        let message = coll
            .collisions
            .iter()
            .take(5)
            .map(|c| match &c.owner_cpv {
                Some(owner) => format!("{} (owned by {owner})", c.path.display()),
                None => c.path.display().to_string(),
            })
            .collect::<Vec<_>>()
            .join(", ");
        return Err(MergeError::Collision { paths, message });
    }

    // 2. Run binpkg `pkg_pretend`/`pkg_setup`, `pkg_preinst` (or `/etc/portage/bashrc`),
    // and pure-Rust `sfperms` fallback when `pkg_preinst` did not execute.
    let run_pretend = input.is_binpkg && has_phase(input.defined_phases, "pretend");
    let run_setup = input.is_binpkg && has_phase(input.defined_phases, "setup");
    let has_bashrc = config.has_bashrc_for(input.cpv, input.slot);
    let run_preinst = has_phase(input.defined_phases, "preinst") || has_bashrc;
    for (enabled, kind) in [
        (run_pretend, PhaseKind::Pretend),
        (run_setup, PhaseKind::Setup),
        (run_preinst, PhaseKind::Preinst),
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
    if config.features.sfperms && !run_preinst && !input.sfperms_applied {
        mask::apply_sfperms(input.image_dir)?;
    }

    // 3. Ensure NEEDED.ELF.2 exists in build-info before staging VDB (after pkg_preinst),
    // retaining parsed entries for multilib-accurate preserved-lib matching.
    let needed_file = input.build_info_dir.join("NEEDED.ELF.2");
    let new_elfs: Vec<NeededEntry> = if needed_file.is_file() {
        let text = fs::read_to_string(&needed_file).map_err(|e| io_err(&needed_file, e))?;
        parse_needed_elf_2(&text)?
    } else {
        let elfs = match input.pre_scanned_elfs {
            Some(elfs) if !run_preinst && !config.features.needs_instprep => elfs,
            _ => scan_image_elfs(input.image_dir)?,
        };
        if !elfs.is_empty() {
            fs::write(&needed_file, format_needed_elf_2(&elfs))
                .map_err(|e| io_err(&needed_file, e))?;
        }
        elfs
    };

    // 4. Allocate COUNTER and stage -MERGING-<pf> VDB dir.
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

    // 5. Merge image tree into ROOT with CONFIG_PROTECT + locked ConfMem.
    let cm_path = confmem_path(config);
    let (mut confmem, _cm_lock) = ConfMem::load_locked(&cm_path)?;
    let confmem_orig = confmem.clone();
    let protect = ConfigProtect::new(
        &config.root,
        &config.config_protect,
        &config.config_protect_mask,
    );
    let combined_old: Vec<ContentsEntry> = replacing
        .iter()
        .flat_map(|r| r.contents.iter().cloned())
        .collect();
    let old_ref = (!combined_old.is_empty()).then_some(combined_old.as_slice());
    let eapi_str = read_trimmed(&input.build_info_dir.join("EAPI")).unwrap_or_default();
    let rewrite_d_symlinks = eapi_str.parse::<u32>().unwrap_or(0) <= 8;
    let install_rep = install_image_tree_with_xattrs(
        config,
        input.image_dir,
        &protect,
        &mut confmem,
        old_ref,
        downgrade,
        input.image_xattrs,
        rewrite_d_symlinks,
    )?;
    notices.extend(install_rep.notices);
    if confmem != confmem_orig {
        confmem.store_unlocked(&cm_path)?;
    }

    let size_path = merging_dir.join("SIZE");
    if !size_path.is_file() {
        fs::write(&size_path, format!("{}\n", install_rep.total_size))
            .map_err(|e| io_err(&size_path, e))?;
    }

    // 6. Compute preserved shared libraries for replaced slot instances and
    // scan foreign VDB owners before removing old-slot files.
    // Per Portage `vartree.py:4471-4495`, `RESTRICT=preserve-libs` on either
    // the incoming package or any replaced slot instance disables preservation.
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

    let foreign_owners = if !combined_old.is_empty() {
        let mut exclude: HashSet<&str> = replacing_cpvs.iter().map(String::as_str).collect();
        exclude.insert(input.cpv);
        Some(ForeignVdbOwners::scan_vdb(
            &config.vdb_dir,
            &config.root,
            &exclude,
            &combined_old,
        )?)
    } else {
        None
    };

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
        touched_info_dir |= is_info_dir_path(entry.path(), &eprefix);
    }
    let mut final_contents = keep_contents.clone();
    let mut reg_dirty = false;
    let mut unmerged_old_cpvs = Vec::new();
    let mut slot_preserved = Vec::new();
    let new_ver = parsed.version.to_string();

    // 7. Unmerge replaced slot instances (`prerm` -> diff unlink -> `postrm` -> VDB cleanup).
    for old in &replacing {
        let old_preserve = pre_linkage
            .as_ref()
            .map(|lm| {
                lm.find_preserved_libs_with_context(
                    &config.root,
                    &replacing_cpvs,
                    &old.contents,
                    &keep_contents,
                    &prior_slot_preserved,
                    &new_elfs,
                )
            })
            .unwrap_or_default();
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
        let stale_confmem = collect_stale_confmem(
            config,
            &confmem,
            &old.contents,
            &keep_contents,
            foreign_owners.as_ref(),
        );
        let unmerge_rep = unmerge_contents_diff_with_owners(
            config,
            &old.contents,
            &keep_contents,
            foreign_owners.as_ref(),
            &old_preserve_paths,
            &protect,
        )?;
        apply_stale_confmem(&mut confmem, &cm_path, &stale_confmem)?;
        touched_env_d |= unmerge_rep.touched_env_d;
        touched_shared_libs |= unmerge_rep.touched_shared_libs;
        touched_info_dir |= unmerge_rep.touched_info_dir;
        if run_postrm {
            run_nonfatal_phase(engine.hook(), &old_req(PhaseKind::Postrm), &mut notices);
        }

        if old.cpv != input.cpv {
            remove_dir_all_writable(&old.vdb_dir)?;
            unmerged_old_cpvs.push(old.cpv.clone());
        }

        if !old_preserve.is_empty() {
            append_preserved_contents(&mut final_contents, &old.contents, &old_preserve);
            slot_preserved.extend(old_preserve);
        }
    }
    drop(_cm_lock);

    // Re-adopt any preserved-lib handoffs or incoming-overwritten preserved paths.
    reg_dirty |= reconcile_preserved_handoffs(
        config,
        &mut preserved_reg,
        &keep_contents,
        &coll.preserved_lib_handoffs,
        input.cpv,
        &replacing_cpvs,
    )?;

    let before_prune = preserved_reg.entries.clone();
    preserved_reg.prune_non_existing(&config.root);
    reg_dirty |= preserved_reg.entries != before_prune;

    slot_preserved.sort();
    slot_preserved.dedup();
    let preserved_libs: Vec<PathBuf> = slot_preserved.iter().map(PathBuf::from).collect();
    if !slot_preserved.is_empty() {
        preserved_reg.register(
            cp_slot,
            PreservedLibEntry {
                cpv: input.cpv.to_owned(),
                counter,
                paths: slot_preserved,
            },
        );
        reg_dirty = true;
    }

    // 8. Write final CONTENTS (incl. preserved libs), consolidate `#format=1` metadata, commit!
    let contents_path = merging_dir.join("CONTENTS");
    fs::write(&contents_path, format_contents(&final_contents))
        .map_err(|e| io_err(&contents_path, e))?;
    consolidate_metadata_file(&merging_dir)?;
    let final_vdb_dir = config.vdb_dir.join(&parsed.category).join(&pf);
    commit_vdb_dir(&merging_dir, &final_vdb_dir)?;
    merging_guard.1 = false;

    if reg_dirty {
        preserved_reg.store_unlocked(&reg_path)?;
    }

    // 9. Run pkg_postinst if declared or `/etc/portage/bashrc` exists (non-fatal),
    // refreshing consolidated `#dir_mtime` if `PORTAGE_UPDATE_ENV` touched VDB.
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
            consolidate_metadata_file(&final_vdb_dir)?;
        }
    }

    // 10. Prune any preserved libraries that no longer have live consumers in VDB.
    if config.features.preserve_libs
        && !preserved_reg.entries.is_empty()
        && prune_unused_preserved(config, &mut preserved_reg)?
    {
        preserved_reg.store_unlocked(&reg_path)?;
        reg_dirty = true;
    }
    if !preserved_libs.is_empty() || reg_dirty {
        touched_shared_libs = true;
    }

    Ok(MergeResult {
        cpv: input.cpv.to_owned(),
        merged_files: install_rep.moved.len(),
        protected_files: install_rep.protected_files,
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
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let rm_dir = config
        .tmpdir
        .join("mortis-unmerge")
        .join(&parsed.category)
        .join(format!("{}-{}-{seq}", parsed.pf(), std::process::id()));
    fs::create_dir_all(&rm_dir).map_err(|e| io_err(&rm_dir, e))?;
    let guard = DirCleanupGuard(rm_dir.clone(), !config.features.noclean);
    Ok((Some(rm_dir), Some(guard)))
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

pub(crate) fn effective_install_mask(config: &MergeConfig, eprefix: &str) -> Vec<String> {
    let mut patterns = config.install_mask.clone();
    for (enabled, sub) in [
        (config.features.noman, "man"),
        (config.features.noinfo, "info"),
        (config.features.nodoc, "doc"),
    ] {
        if !enabled {
            continue;
        }
        let plain = format!("/usr/share/{sub}");
        let prefixed = if eprefix.is_empty() {
            plain.clone()
        } else {
            format!("/{eprefix}{plain}")
        };
        if !patterns.iter().any(|p| p == &prefixed || p == &plain) {
            patterns.push(prefixed);
        }
    }
    patterns
}

fn find_slot_instances(
    vdb_dir: &Path,
    new_cpv: &Cpv,
    new_slot: &str,
    exclude_cpv: Option<&str>,
) -> Result<Vec<InstalledInstance>, MergeError> {
    let cat_dir = vdb_dir.join(&new_cpv.category);
    let rd = match fs::read_dir(&cat_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(io_err(&cat_dir, e)),
    };
    let target_slot = base_slot(new_slot);
    let mut out = Vec::new();
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.starts_with('.')
            || name.starts_with("-MERGING-")
            || !entry.file_type().is_ok_and(|t| t.is_dir())
        {
            continue;
        }
        let cpv_str = format!("{}/{name}", new_cpv.category);
        if exclude_cpv == Some(cpv_str.as_str()) {
            continue;
        }
        let Ok(parsed) = cpv_str.parse::<Cpv>() else {
            continue;
        };
        if parsed.package != new_cpv.package {
            continue;
        }
        let dir = entry.path();
        let slot = read_trimmed(&dir.join("SLOT")).unwrap_or_else(|| "0".to_owned());
        if base_slot(&slot) != target_slot {
            continue;
        }
        out.push(InstalledInstance {
            cpv: cpv_str,
            parsed,
            counter: read_counter(&dir),
            defined_phases: resolve_defined_phases(&dir, &[]),
            contents: read_vdb_contents(&dir)?,
            vdb_dir: dir,
        });
    }
    out.sort_by_key(|inst| inst.counter);
    Ok(out)
}

pub(crate) fn ensure_required_meta(
    meta_dir: &Path,
    cpv: &Cpv,
    slot: &str,
) -> Result<(), MergeError> {
    let pf = cpv.pf();
    let defaults = [
        ("CATEGORY", cpv.category.as_str()),
        ("PF", pf.as_str()),
        ("SLOT", if slot.is_empty() { "0" } else { slot }),
        ("EAPI", "0"),
    ];
    for (file, val) in defaults {
        let p = meta_dir.join(file);
        if !p.is_file() {
            fs::write(&p, format!("{val}\n")).map_err(|e| io_err(&p, e))?;
        }
    }
    Ok(())
}

pub(crate) fn resolve_defined_phases(meta_dir: &Path, hint: &[String]) -> Vec<String> {
    if let Some(raw) = read_trimmed(&meta_dir.join("DEFINED_PHASES")) {
        let parsed: Vec<String> = raw
            .split_whitespace()
            .filter(|s| *s != "-")
            .map(str::to_owned)
            .collect();
        if !parsed.is_empty() || raw == "-" {
            return parsed;
        }
    }
    hint.iter().filter(|s| *s != "-").cloned().collect()
}

pub(crate) fn has_phase(phases: &[String], target: &str) -> bool {
    phases.iter().any(|p| p == target)
}

fn collect_replacing_versions(replacing: &[InstalledInstance]) -> Vec<String> {
    let mut vers: Vec<String> = replacing
        .iter()
        .map(|r| r.parsed.version.to_string())
        .collect();
    vers.sort();
    vers.dedup();
    vers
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

pub(crate) fn find_ebuild_in(dir: &Path, pf: &str) -> Option<PathBuf> {
    let p = dir.join(format!("{pf}.ebuild"));
    p.is_file().then_some(p)
}

fn base_slot(slot: &str) -> &str {
    slot.split('/').next().unwrap_or(slot).trim()
}

pub(crate) fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Returns `true` when `meta_dir/RESTRICT` contains an active `preserve-libs`
/// token (evaluating any USE conditionals against `meta_dir/USE`, matching
/// Portage `vartree.py:2575-2579, 4471-4495`).
fn has_restrict_preserve_libs(meta_dir: &Path) -> bool {
    let Some(raw) = read_trimmed(&meta_dir.join("RESTRICT")) else {
        return false;
    };
    let enabled: HashSet<String> = read_trimmed(&meta_dir.join("USE"))
        .map(|u| u.split_whitespace().map(str::to_owned).collect())
        .unwrap_or_default();
    if let Ok(expr) = mortis_pms::parse_license(&raw) {
        return dep_expr_has_token(&expr, &enabled, "preserve-libs");
    }
    raw.split_whitespace().any(|t| t == "preserve-libs")
}

fn dep_expr_has_token(
    expr: &mortis_pms::DepExpr<String>,
    enabled: &HashSet<String>,
    needle: &str,
) -> bool {
    match expr {
        mortis_pms::DepExpr::Item(tok) => tok == needle,
        mortis_pms::DepExpr::AllOf(v) | mortis_pms::DepExpr::AnyOf(v) => {
            v.iter().any(|e| dep_expr_has_token(e, enabled, needle))
        }
        mortis_pms::DepExpr::UseCond {
            flag,
            negated,
            body,
        } => {
            (enabled.contains(flag) != *negated)
                && body.iter().any(|e| dep_expr_has_token(e, enabled, needle))
        }
    }
}

pub(crate) fn io_err(path: &Path, source: std::io::Error) -> MergeError {
    MergeError::Io {
        path: path.to_path_buf(),
        source,
    }
}
