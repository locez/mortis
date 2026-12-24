//! End-to-end Portage-compatible merge & unmerge transactions (`merge_staged`,
//! `merge_binpkg`, `unmerge`) matching `vartree.py:treewalk()` ordering.
//!
//! Owner: `exec` worker.

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, Permissions};
use std::io::ErrorKind;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_pms::Cpv;

use crate::archive;
use crate::collision::{CollisionPolicy, check_collisions};
use crate::elf::{
    LinkageMap, PreservedLibEntry, PreservedLibRegistry, format_needed_elf_2, scan_image_elfs,
};
use crate::fs_ops::{UnmergeReport, install_image_tree_with_xattrs, unmerge_contents_diff};
use crate::protect::{ConfMem, ConfigProtect};
use crate::vdb_write::{
    ContentsEntry, commit_vdb_dir, consolidate_metadata_file, format_contents, next_counter,
    parse_contents, stage_vdb_dir, write_binpkg_md5,
};
use crate::{MergeConfig, MergeEngine, MergeError, MergeResult, PhaseKind, PhaseRequest};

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

struct CoreMergeInput<'a> {
    cpv: &'a str,
    slot: &'a str,
    ebuild_path: Option<PathBuf>,
    build_dir: &'a Path,
    image_dir: &'a Path,
    build_info_dir: &'a Path,
    defined_phases: &'a [String],
    binpkg_md5: Option<&'a str>,
    image_xattrs: Option<&'a BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>>,
    is_binpkg: bool,
}

struct DirCleanupGuard(PathBuf, bool);

impl Drop for DirCleanupGuard {
    fn drop(&mut self) {
        if self.1 {
            let _ = remove_dir_all_writable(&self.0);
        }
    }
}

fn parse_cpv(cpv: &str) -> Result<Cpv, MergeError> {
    cpv.parse()
        .map_err(|e| MergeError::InvalidInput(format!("invalid CPV '{cpv}': {e}")))
}

fn read_counter(dir: &Path) -> u64 {
    read_trimmed(&dir.join("COUNTER"))
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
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
            is_binpkg: false,
        },
    )
}

/// Unpacks a verified binary package and runs the full merge transaction.
pub fn merge_binpkg(
    engine: &MergeEngine<'_>,
    input: &BinpkgMergeInput,
) -> Result<MergeResult, MergeError> {
    let parsed = parse_cpv(&input.cpv)?;
    let pf = parsed.pf();
    let seq = STAGE_SEQ.fetch_add(1, Ordering::Relaxed);
    let staging_dir = engine
        .config()
        .tmpdir
        .join("mortis-merge")
        .join(&parsed.category)
        .join(format!("{pf}-{}-{seq}", std::process::id()));
    fs::create_dir_all(&staging_dir).map_err(|e| io_err(&staging_dir, e))?;
    let _stage_guard = DirCleanupGuard(staging_dir.clone(), !engine.config().features.noclean);

    let extracted = archive::extract_binpkg(&input.pkg_path, &staging_dir)?;
    let slot =
        read_trimmed(&extracted.metadata_dir.join("SLOT")).unwrap_or_else(|| input.slot.clone());
    let defined = resolve_defined_phases(&extracted.metadata_dir, &input.defined_phases);
    let ebuild_path = find_ebuild_in(&extracted.metadata_dir, &pf);

    merge_core(
        engine,
        CoreMergeInput {
            cpv: &input.cpv,
            slot: &slot,
            ebuild_path,
            build_dir: &staging_dir,
            image_dir: &extracted.image_dir,
            build_info_dir: &extracted.metadata_dir,
            defined_phases: &defined,
            binpkg_md5: Some(&extracted.binpkg_md5),
            image_xattrs: Some(&extracted.image_xattrs),
            is_binpkg: true,
        },
    )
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
    if !vdb_dir.is_dir() {
        return Err(MergeError::InvalidInput(format!(
            "installed VDB entry not found for {cpv}: {}",
            vdb_dir.display()
        )));
    }

    let contents = read_vdb_contents(&vdb_dir)?;
    let slot = read_trimmed(&vdb_dir.join("SLOT")).unwrap_or_else(|| "0".to_owned());
    let counter = read_counter(&vdb_dir);
    let defined = resolve_defined_phases(&vdb_dir, &[]);
    let ebuild_path = find_ebuild_in(&vdb_dir, &pf);

    let reg_path = preserved_registry_path(config);
    let mut preserved_reg = PreservedLibRegistry::load(&config.root, &reg_path)?;
    let preserve_strings = if config.features.preserve_libs {
        let linkage = LinkageMap::from_vdb(&config.vdb_dir)?;
        linkage.find_preserved_libs(&config.root, &[cpv.to_owned()], &contents, &[])
    } else {
        Vec::new()
    };
    let preserve_paths: Vec<PathBuf> = preserve_strings.iter().map(PathBuf::from).collect();
    let rm_phase = |phase: PhaseKind| PhaseRequest {
        cpv: cpv.to_owned(),
        phase,
        ebuild_path: ebuild_path.clone(),
        build_dir: None,
        image_dir: None,
        vdb_dir: Some(vdb_dir.clone()),
        replacing_versions: Vec::new(),
        replaced_by_version: None,
        is_binpkg: false,
    };

    if has_phase(&defined, "prerm") {
        let _ = engine.hook().run_phase(&rm_phase(PhaseKind::Prerm))?;
    }

    let protect = ConfigProtect::new(
        &config.root,
        &config.config_protect,
        &config.config_protect_mask,
    );
    let report = unmerge_contents_diff(config, &contents, &[], &preserve_paths, &protect)?;

    if has_phase(&defined, "postrm") {
        let _ = engine.hook().run_phase(&rm_phase(PhaseKind::Postrm))?;
    }

    remove_dir_all_writable(&vdb_dir)?;

    let mut reg_dirty = false;
    if !preserve_strings.is_empty() {
        let cp_slot = format!(
            "{}/{}:{}",
            parsed.category,
            parsed.package,
            base_slot(&slot)
        );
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
        preserved_reg.store(&reg_path)?;
    }
    Ok(report)
}

fn merge_core(
    engine: &MergeEngine<'_>,
    input: CoreMergeInput<'_>,
) -> Result<MergeResult, MergeError> {
    let config = engine.config();
    let parsed = parse_cpv(input.cpv)?;
    let (pf, slot_base) = (parsed.pf(), base_slot(input.slot));

    let replacing = find_slot_instances(&config.vdb_dir, &parsed, input.slot)?;
    let replacing_cpvs: Vec<String> = replacing.iter().map(|r| r.cpv.clone()).collect();
    let replacing_versions = collect_replacing_versions(&replacing);
    let downgrade = replacing.iter().any(|r| r.parsed.version > parsed.version);

    // 1. Load preserved_libs_registry & run collision check.
    let reg_path = preserved_registry_path(config);
    let mut preserved_reg = PreservedLibRegistry::load(&config.root, &reg_path)?;
    let coll = check_collisions(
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

    // 2. Ensure required VDB keys exist & run pkg_setup (binpkg) + pkg_preinst if declared.
    ensure_required_meta(input.build_info_dir, &parsed, input.slot)?;
    let mut notices = Vec::new();
    for (phase_name, kind) in [("setup", PhaseKind::Setup), ("preinst", PhaseKind::Preinst)] {
        if (kind == PhaseKind::Setup && !input.is_binpkg)
            || !has_phase(input.defined_phases, phase_name)
        {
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

    // 3. Ensure NEEDED.ELF.2 exists in build-info before staging VDB (after pkg_preinst).
    let needed_file = input.build_info_dir.join("NEEDED.ELF.2");
    if !needed_file.is_file() {
        let elfs = scan_image_elfs(input.image_dir)?;
        if !elfs.is_empty() {
            fs::write(&needed_file, format_needed_elf_2(&elfs))
                .map_err(|e| io_err(&needed_file, e))?;
        }
    }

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

    // 5. Merge image tree into ROOT with CONFIG_PROTECT + ConfMem.
    let confmem_path = config.eroot.join("var/lib/portage/config");
    let mut confmem = ConfMem::load(&confmem_path)?;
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
    let install_rep = install_image_tree_with_xattrs(
        config,
        input.image_dir,
        &protect,
        &mut confmem,
        old_ref,
        downgrade,
        input.image_xattrs,
    )?;
    if !confmem.entries.is_empty() || confmem_path.exists() {
        confmem.store(&confmem_path)?;
    }

    let size_path = merging_dir.join("SIZE");
    if !size_path.is_file() {
        fs::write(&size_path, format!("{}\n", install_rep.total_size))
            .map_err(|e| io_err(&size_path, e))?;
    }

    // 6. Compute preserved shared libraries for replaced slot instances.
    let pre_linkage = if config.features.preserve_libs && !replacing.is_empty() {
        Some(LinkageMap::from_vdb(&config.vdb_dir)?)
    } else {
        None
    };

    let keep_contents = install_rep.contents;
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
                lm.find_preserved_libs(&config.root, &replacing_cpvs, &old.contents, &keep_contents)
            })
            .unwrap_or_default();
        let old_preserve_paths: Vec<PathBuf> = old_preserve.iter().map(PathBuf::from).collect();
        let old_ebuild = find_ebuild_in(&old.vdb_dir, &old.parsed.pf());
        let old_req = |phase: PhaseKind| PhaseRequest {
            cpv: old.cpv.clone(),
            phase,
            ebuild_path: old_ebuild.clone(),
            build_dir: None,
            image_dir: None,
            vdb_dir: Some(old.vdb_dir.clone()),
            replacing_versions: Vec::new(),
            replaced_by_version: Some(new_ver.clone()),
            is_binpkg: false,
        };

        if has_phase(&old.defined_phases, "prerm") {
            notices.extend(engine.hook().run_phase(&old_req(PhaseKind::Prerm))?);
        }
        let _ = unmerge_contents_diff(
            config,
            &old.contents,
            &keep_contents,
            &old_preserve_paths,
            &protect,
        )?;
        if has_phase(&old.defined_phases, "postrm") {
            notices.extend(engine.hook().run_phase(&old_req(PhaseKind::Postrm))?);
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

    // Re-adopt any preserved-lib handoffs or incoming-overwritten preserved paths.
    if !preserved_reg.entries.is_empty() {
        let mut handoffs_by_owner: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut unregister: Vec<String> = keep_contents
            .iter()
            .filter(|e| !matches!(e, ContentsEntry::Dir { .. }))
            .map(|e| e.path().to_owned())
            .collect();
        for item in &coll.preserved_lib_handoffs {
            let rel = strip_root_rel(&config.root, &item.path);
            if let Some(owner) = &item.preserved_lib_owner {
                handoffs_by_owner
                    .entry(owner.clone())
                    .or_default()
                    .push(rel.clone());
            }
            unregister.push(rel);
        }
        let before = preserved_reg.entries.clone();
        preserved_reg.unregister_paths(&unregister);
        reg_dirty |= preserved_reg.entries != before;
        for (owner_cpv, paths) in handoffs_by_owner {
            if owner_cpv != input.cpv && !replacing_cpvs.contains(&owner_cpv) {
                remove_paths_from_vdb_contents(config, &owner_cpv, &paths)?;
            }
        }
    }

    slot_preserved.sort();
    slot_preserved.dedup();
    let preserved_libs: Vec<PathBuf> = slot_preserved.iter().map(PathBuf::from).collect();
    if !slot_preserved.is_empty() {
        let cp_slot = format!("{}/{}:{slot_base}", parsed.category, parsed.package);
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
        preserved_reg.store(&reg_path)?;
    }

    // 9. Run pkg_postinst ONLY if declared in DEFINED_PHASES (non-fatal on failure).
    if has_phase(input.defined_phases, "postinst") {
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
            vdb_dir: Some(final_vdb_dir),
            replacing_versions,
            replaced_by_version: None,
            is_binpkg: input.is_binpkg,
        };
        match engine.hook().run_phase(&req) {
            Ok(post_notices) => notices.extend(post_notices),
            Err(err) => notices.push(format!("pkg_postinst warning for {}: {err}", input.cpv)),
        }
    }

    // 10. Prune any preserved libraries that no longer have live consumers in VDB.
    if config.features.preserve_libs
        && !preserved_reg.entries.is_empty()
        && prune_unused_preserved(config, &mut preserved_reg)?
    {
        preserved_reg.store(&reg_path)?;
    }

    Ok(MergeResult {
        cpv: input.cpv.to_owned(),
        merged_files: install_rep.moved.len(),
        protected_files: install_rep.protected_files,
        unmerged_old_cpvs,
        preserved_libs,
        notices,
    })
}

fn prune_unused_preserved(
    config: &MergeConfig,
    reg: &mut PreservedLibRegistry,
) -> Result<bool, MergeError> {
    let linkage = LinkageMap::from_vdb(&config.vdb_dir)?;
    let unused = linkage.find_unused_preserved_libs(reg, &config.root, &[]);
    if unused.is_empty() {
        return Ok(false);
    }
    let mut all_unused = Vec::new();
    for (owner_cpv, paths) in unused {
        for rel in &paths {
            let live = config.root.join(rel.trim_start_matches('/'));
            if fs::symlink_metadata(&live).is_ok_and(|m| !m.file_type().is_dir()) {
                let _ = fs::remove_file(&live);
            }
        }
        remove_paths_from_vdb_contents(config, &owner_cpv, &paths)?;
        all_unused.extend(paths);
    }
    reg.unregister_paths(&all_unused);
    Ok(true)
}

fn append_preserved_contents(
    dest: &mut Vec<ContentsEntry>,
    old_contents: &[ContentsEntry],
    preserved_paths: &[String],
) {
    let preserve_set: HashSet<&str> = preserved_paths.iter().map(String::as_str).collect();
    let mut seen: HashSet<String> = dest.iter().map(|e| e.path().to_owned()).collect();
    for entry in old_contents
        .iter()
        .filter(|e| preserve_set.contains(e.path()))
    {
        let ancestors: Vec<String> = Path::new(entry.path())
            .ancestors()
            .skip(1)
            .map(|p| p.to_string_lossy().into_owned())
            .take_while(|s| !s.is_empty() && s != "/")
            .collect();
        for anc in ancestors.into_iter().rev() {
            if seen.insert(anc.clone()) {
                dest.push(ContentsEntry::Dir { path: anc });
            }
        }
        if seen.insert(entry.path().to_owned()) {
            dest.push(entry.clone());
        }
    }
}

fn remove_paths_from_vdb_contents(
    config: &MergeConfig,
    owner_cpv: &str,
    remove_paths: &[String],
) -> Result<(), MergeError> {
    let Ok(parsed) = owner_cpv.parse::<Cpv>() else {
        return Ok(());
    };
    let vdb_dir = config.vdb_dir.join(&parsed.category).join(parsed.pf());
    if !vdb_dir.is_dir() {
        return Ok(());
    }
    let orig = read_vdb_contents(&vdb_dir)?;
    let rm_set: HashSet<String> = remove_paths
        .iter()
        .map(|p| format!("/{}", p.trim_start_matches('/')))
        .collect();
    let filtered: Vec<ContentsEntry> = orig
        .iter()
        .filter(|e| matches!(e, ContentsEntry::Dir { .. }) || !rm_set.contains(e.path()))
        .cloned()
        .collect();
    if filtered.len() != orig.len() {
        let p = vdb_dir.join("CONTENTS");
        fs::write(&p, format_contents(&filtered)).map_err(|e| io_err(&p, e))?;
        consolidate_metadata_file(&vdb_dir)?;
    }
    Ok(())
}

fn find_slot_instances(
    vdb_dir: &Path,
    new_cpv: &Cpv,
    new_slot: &str,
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

fn ensure_required_meta(meta_dir: &Path, cpv: &Cpv, slot: &str) -> Result<(), MergeError> {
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

fn read_vdb_contents(vdb_dir: &Path) -> Result<Vec<ContentsEntry>, MergeError> {
    let p = vdb_dir.join("CONTENTS");
    match fs::read_to_string(&p) {
        Ok(text) => parse_contents(&text),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(io_err(&p, e)),
    }
}

fn resolve_defined_phases(meta_dir: &Path, hint: &[String]) -> Vec<String> {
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

fn has_phase(phases: &[String], target: &str) -> bool {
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

fn preserved_registry_path(config: &MergeConfig) -> PathBuf {
    config.eroot.join("var/lib/portage/preserved_libs_registry")
}

fn find_ebuild_in(dir: &Path, pf: &str) -> Option<PathBuf> {
    let p = dir.join(format!("{pf}.ebuild"));
    p.is_file().then_some(p)
}

fn base_slot(slot: &str) -> &str {
    slot.split('/').next().unwrap_or(slot).trim()
}

fn read_trimmed(path: &Path) -> Option<String> {
    fs::read_to_string(path)
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

fn strip_root_rel(root: &Path, path: &Path) -> String {
    format!(
        "/{}",
        path.strip_prefix(root)
            .unwrap_or(path)
            .to_string_lossy()
            .trim_start_matches('/')
    )
}

fn remove_dir_all_writable(dir: &Path) -> Result<(), MergeError> {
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
    if fs::symlink_metadata(dir).is_err() {
        return Ok(());
    }
    make_writable(dir);
    fs::remove_dir_all(dir).map_err(|e| io_err(dir, e))
}

fn io_err(path: &Path, source: std::io::Error) -> MergeError {
    MergeError::Io {
        path: path.to_path_buf(),
        source,
    }
}
