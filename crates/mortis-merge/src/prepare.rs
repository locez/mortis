//! Two-phase lock-free binary package preparation (`prepare_binpkg`) and
//! serialized commit (`commit_prepared_binpkg`).
//!
//! Phase 1 (`prepare_binpkg`) extracts the `.gpkg.tar` archive into an isolated
//! staging directory, resolves VDB metadata, applies `INSTALL_MASK`/`sfperms`
//! when `instprep` will not run, and pre-scans ELF `PT_DYNAMIC` headers when
//! neither `instprep` nor `pkg_preinst` can mutate `${ED}`. It never touches
//! `/` or live VDB state and can execute concurrently across packages.
//!
//! Phase 2 (`commit_prepared_binpkg`) runs strictly inside the caller's global
//! merge lock against live `/` and VDB, sharing the exact same single-source-of-truth
//! merge transaction as [`crate::transaction::merge_binpkg`].

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use crate::archive;
use crate::elf::{NeededEntry, scan_image_elfs};
use crate::fs_ops::eprefix_for;
use crate::mask;
use crate::transaction::{
    CoreMergeInput, DirCleanupGuard, effective_install_mask, ensure_required_meta, find_ebuild_in,
    has_phase, io_err, merge_core, next_stage_seq, parse_cpv, read_trimmed, resolve_defined_phases,
};
use crate::{BinpkgMergeInput, MergeConfig, MergeEngine, MergeError, MergeResult};

/// Extracted binary package staged in a private temporary directory, ready for
/// serialized commit via [`commit_prepared_binpkg`].
///
/// Dropping a [`PreparedBinpkg`] without committing it automatically removes
/// its staging directory (via `remove_dir_all_writable`) unless
/// `FEATURES=noclean` was active.
pub struct PreparedBinpkg {
    cpv: String,
    slot: String,
    staging_dir: PathBuf,
    image_dir: PathBuf,
    build_info_dir: PathBuf,
    ebuild_path: Option<PathBuf>,
    defined_phases: Vec<String>,
    binpkg_md5: String,
    image_xattrs: BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>,
    pre_scanned_elfs: Option<Vec<NeededEntry>>,
    install_mask_applied: bool,
    sfperms_applied: bool,
    cleanup: DirCleanupGuard,
}

impl fmt::Debug for PreparedBinpkg {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PreparedBinpkg")
            .field("cpv", &self.cpv)
            .field("slot", &self.slot)
            .field("staging_dir", &self.staging_dir)
            .field("image_dir", &self.image_dir)
            .field("build_info_dir", &self.build_info_dir)
            .field("ebuild_path", &self.ebuild_path)
            .field("defined_phases", &self.defined_phases)
            .field("binpkg_md5", &self.binpkg_md5)
            .field("image_xattrs_len", &self.image_xattrs.len())
            .field("has_pre_scanned_elfs", &self.pre_scanned_elfs.is_some())
            .field("install_mask_applied", &self.install_mask_applied)
            .field("sfperms_applied", &self.sfperms_applied)
            .finish()
    }
}

impl PreparedBinpkg {
    /// Returns the resolved package `category/package-version`.
    pub fn cpv(&self) -> &str {
        &self.cpv
    }

    /// Returns the resolved package `SLOT`.
    pub fn slot(&self) -> &str {
        &self.slot
    }

    /// Returns the isolated temporary staging directory holding `image/` and `build-info/`.
    pub fn staging_dir(&self) -> &Path {
        &self.staging_dir
    }

    /// Returns the resolved `DEFINED_PHASES` list from the extracted package metadata.
    pub fn defined_phases(&self) -> &[String] {
        &self.defined_phases
    }

    /// Returns `true` when ELF metadata was pre-scanned during [`prepare_binpkg`].
    ///
    /// This is `false` whenever `pkg_preinst` or `instprep` will execute (since
    /// either may mutate `${ED}` before merge), or when `NEEDED.ELF.2` was
    /// already shipped inside the binary package archive.
    pub fn has_pre_scanned_elfs(&self) -> bool {
        self.pre_scanned_elfs.is_some()
    }
}

/// Phase 1 (lock-free): extracts a verified `.gpkg.tar` binary package into an
/// isolated staging directory and performs all root-independent preparation.
///
/// Never reads or writes `/` or live VDB state, so callers may execute many
/// `prepare_binpkg` calls concurrently before serializing
/// [`commit_prepared_binpkg`] under the global merge lock.
pub fn prepare_binpkg(
    config: &MergeConfig,
    input: &BinpkgMergeInput,
) -> Result<PreparedBinpkg, MergeError> {
    let parsed = parse_cpv(&input.cpv)?;
    let pf = parsed.pf();
    let seq = next_stage_seq();
    let staging_dir = config
        .tmpdir
        .join("mortis-merge")
        .join(&parsed.category)
        .join(format!("{pf}-{}-{seq}", std::process::id()));
    fs::create_dir_all(&staging_dir).map_err(|e| io_err(&staging_dir, e))?;
    let cleanup = DirCleanupGuard(staging_dir.clone(), !config.features.noclean);

    let extracted = archive::extract_binpkg_for_root(&input.pkg_path, &staging_dir, &config.root)?;
    let slot =
        read_trimmed(&extracted.metadata_dir.join("SLOT")).unwrap_or_else(|| input.slot.clone());
    let defined_phases = resolve_defined_phases(&extracted.metadata_dir, &input.defined_phases);
    let ebuild_path = find_ebuild_in(&extracted.metadata_dir, &pf);
    ensure_required_meta(&extracted.metadata_dir, &parsed, &slot)?;

    // Preserve exact `merge_core` ordering:
    //   instprep -> INSTALL_MASK -> collision check -> pretend/setup/preinst
    //   -> sfperms (when !preinst) -> NEEDED.ELF.2 scan.
    // Whenever `instprep` will run, defer INSTALL_MASK, sfperms, and ELF
    // scanning to `merge_core` because `instprep` may mutate `${ED}` first.
    let run_preinst =
        has_phase(&defined_phases, "preinst") || config.has_bashrc_for(&input.cpv, &slot);
    let mut install_mask_applied = false;
    let mut sfperms_applied = false;
    let mut pre_scanned_elfs = None;

    if !config.features.needs_instprep {
        let eprefix = eprefix_for(config);
        let effective_mask = effective_install_mask(config, &eprefix);
        if !effective_mask.is_empty() {
            mask::apply_install_mask(&extracted.image_dir, &eprefix, &effective_mask)?;
            install_mask_applied = true;
        }
        if !run_preinst {
            if config.features.sfperms {
                mask::apply_sfperms(&extracted.image_dir)?;
                sfperms_applied = true;
            }
            if !extracted.metadata_dir.join("NEEDED.ELF.2").is_file() {
                pre_scanned_elfs = Some(scan_image_elfs(&extracted.image_dir)?);
            }
        }
    }

    Ok(PreparedBinpkg {
        cpv: input.cpv.clone(),
        slot,
        staging_dir,
        image_dir: extracted.image_dir,
        build_info_dir: extracted.metadata_dir,
        ebuild_path,
        defined_phases,
        binpkg_md5: extracted.binpkg_md5,
        image_xattrs: extracted.image_xattrs,
        pre_scanned_elfs,
        install_mask_applied,
        sfperms_applied,
        cleanup,
    })
}

/// Phase 2 (serialized): commits a [`PreparedBinpkg`] against live `/` and VDB
/// inside the caller's global merge lock, cleaning up the staging directory on
/// completion (unless `FEATURES=noclean` is enabled).
pub fn commit_prepared_binpkg(
    engine: &MergeEngine<'_>,
    prepared: PreparedBinpkg,
) -> Result<MergeResult, MergeError> {
    let PreparedBinpkg {
        cpv,
        slot,
        staging_dir,
        image_dir,
        build_info_dir,
        ebuild_path,
        defined_phases,
        binpkg_md5,
        image_xattrs,
        pre_scanned_elfs,
        install_mask_applied,
        sfperms_applied,
        mut cleanup,
    } = prepared;
    cleanup.1 = !engine.config().features.noclean;

    let res = merge_core(
        engine,
        CoreMergeInput {
            cpv: &cpv,
            slot: &slot,
            ebuild_path,
            build_dir: &staging_dir,
            image_dir: &image_dir,
            build_info_dir: &build_info_dir,
            defined_phases: &defined_phases,
            binpkg_md5: Some(&binpkg_md5),
            image_xattrs: Some(&image_xattrs),
            pre_scanned_elfs,
            install_mask_applied,
            sfperms_applied,
            is_binpkg: true,
        },
    );
    drop(cleanup);
    res
}
