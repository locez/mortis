//! Two-phase lock-free binary package preparation (`prepare_binpkg`,
//! `prepare_binpkg_from_file`) and serialized commit (`commit_prepared_binpkg`).
//!
//! Phase 1 extracts the `.gpkg.tar` archive into an isolated staging directory,
//! resolves VDB metadata, applies `INSTALL_MASK`/`sfperms` when no pre-mask
//! hooks (`pkg_pretend`/`pkg_setup`/`instprep`) will run, and pre-scans ELF
//! `PT_DYNAMIC` headers when neither `instprep` nor `pkg_preinst` can mutate
//! `${ED}`. It never touches `/` or live VDB state and can execute concurrently
//! across packages.
//!
//! Phase 2 (`commit_prepared_binpkg`) runs strictly inside the caller's global
//! merge lock against live `/` and VDB, re-resolving archive ownership if
//! `<root>/etc/{passwd,group}` changed since Phase 1 (`M-07`), and sharing the
//! exact same single-source-of-truth merge transaction as
//! [`crate::transaction::merge_binpkg`].

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, DirBuilder, File, Permissions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::archive::{
    self, EtcAccountsFingerprint, ExtractedOwnerEntry, etc_accounts_fingerprint,
    reapply_image_ownership,
};
use crate::elf::{NeededEntry, scan_image_elfs};
use crate::fs_ops::eprefix_for;
use crate::mask;
pub use crate::preflight::find_ro_mounts_from_mountinfo;
use crate::preflight::{
    effective_install_mask, ensure_required_meta, find_ebuild_in, has_phase, read_trimmed,
    resolve_defined_phases,
};
use crate::sys_unix::random_u64;
use crate::transaction::{
    CoreMergeInput, DirCleanupGuard, io_err, merge_core, next_stage_seq, parse_cpv,
};
use crate::{BinpkgMergeInput, MergeConfig, MergeEngine, MergeError, MergeResult};

const STAGING_CREATE_ATTEMPTS: usize = 32;

#[allow(unsafe_code)]
fn current_euid() -> u32 {
    // SAFETY: `geteuid(2)` takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

fn verify_private_dir(path: &Path) -> Result<(), MergeError> {
    let meta = fs::symlink_metadata(path).map_err(|e| io_err(path, e))?;
    let euid = current_euid();
    if meta.file_type().is_symlink()
        || !meta.file_type().is_dir()
        || meta.uid() != euid
        || (meta.mode() & 0o777) != 0o700
    {
        return Err(io_err(
            path,
            io::Error::new(
                ErrorKind::PermissionDenied,
                format!("unsafe staging directory (must be non-symlink 0700 owned by uid {euid})"),
            ),
        ));
    }
    Ok(())
}

/// Safely allocates a unique per-operation `0700` staging tree under
/// `<tmpdir>/<parent_name>-<pid>-<seq>-<rand>/<cat>/<pf>` without TOCTOU/LPE
/// risks on world-writable `/var/tmp` (`FS-2`), returning `(top_dir, leaf_dir)`.
pub(crate) fn alloc_secure_staging_dir(
    tmpdir: &Path,
    parent_name: &str,
    category: &str,
    pf: &str,
) -> Result<(PathBuf, PathBuf), MergeError> {
    fs::create_dir_all(tmpdir).map_err(|e| io_err(tmpdir, e))?;

    let safe_cat = category.replace('/', "_");
    let safe_pf = pf.replace('/', "_");
    for _ in 0..STAGING_CREATE_ATTEMPTS {
        let seq = next_stage_seq();
        let rand = random_u64();
        let top = tmpdir.join(format!(
            "{parent_name}-{}-{seq}-{rand:016x}",
            std::process::id()
        ));
        match DirBuilder::new().mode(0o700).create(&top) {
            Ok(()) => {
                let res = (|| -> Result<PathBuf, MergeError> {
                    fs::set_permissions(&top, Permissions::from_mode(0o700))
                        .map_err(|e| io_err(&top, e))?;
                    verify_private_dir(&top)?;
                    let cat_dir = top.join(&safe_cat);
                    DirBuilder::new()
                        .mode(0o700)
                        .create(&cat_dir)
                        .map_err(|e| io_err(&cat_dir, e))?;
                    fs::set_permissions(&cat_dir, Permissions::from_mode(0o700))
                        .map_err(|e| io_err(&cat_dir, e))?;
                    verify_private_dir(&cat_dir)?;
                    let leaf = cat_dir.join(&safe_pf);
                    DirBuilder::new()
                        .mode(0o700)
                        .create(&leaf)
                        .map_err(|e| io_err(&leaf, e))?;
                    fs::set_permissions(&leaf, Permissions::from_mode(0o700))
                        .map_err(|e| io_err(&leaf, e))?;
                    verify_private_dir(&leaf)?;
                    Ok(leaf)
                })();
                match res {
                    Ok(leaf) => return Ok((top, leaf)),
                    Err(err) => {
                        let _ = fs::remove_dir_all(&top);
                        return Err(err);
                    }
                }
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(io_err(&top, e)),
        }
    }
    Err(io_err(
        tmpdir,
        io::Error::new(
            ErrorKind::AlreadyExists,
            "exhausted unique staging directory attempts",
        ),
    ))
}

/// Extracted binary package staged in a private temporary directory, ready for
/// serialized commit via [`commit_prepared_binpkg`].
///
/// Dropping a [`PreparedBinpkg`] without committing it automatically removes
/// its staging directory (via `remove_dir_all_writable`) unless
/// `FEATURES=noclean` was active.
pub struct PreparedBinpkg {
    cpv: String,
    slot: String,
    repo: Option<String>,
    staging_dir: PathBuf,
    image_dir: PathBuf,
    build_info_dir: PathBuf,
    ebuild_path: Option<PathBuf>,
    defined_phases: Vec<String>,
    binpkg_md5: String,
    image_xattrs: BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>,
    etc_accounts_fp: EtcAccountsFingerprint,
    image_owners: Vec<ExtractedOwnerEntry>,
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
            .field("image_owners_len", &self.image_owners.len())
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
    let file = File::open(&input.pkg_path).map_err(|e| io_err(&input.pkg_path, e))?;
    prepare_binpkg_from_file(config, input, file)
}

/// Like [`prepare_binpkg`], extracting directly from a caller-opened verified
/// [`File`] handle without reopening `input.pkg_path` (`S-05` single-fd boundary).
pub fn prepare_binpkg_from_file(
    config: &MergeConfig,
    input: &BinpkgMergeInput,
    file: File,
) -> Result<PreparedBinpkg, MergeError> {
    let parsed = parse_cpv(&input.cpv)?;
    let pf = parsed.pf();
    let (staging_root, staging_dir) =
        alloc_secure_staging_dir(&config.tmpdir, "mortis-merge", &parsed.category, &pf)?;
    let cleanup = DirCleanupGuard(staging_root, !config.features.noclean);

    // Snapshot `/etc/{passwd,group}` BEFORE extraction so concurrent account
    // creation during Phase 1 always triggers Phase 2 ownership re-resolution (`M-07`).
    let etc_accounts_fp = etc_accounts_fingerprint(&config.root);
    let (extracted, image_owners) = archive::extract_binpkg_from_file_with_owners(
        file,
        &input.pkg_path,
        &staging_dir,
        &config.root,
    )?;

    // Validate binpkg `build-info/EPREFIX` compatibility against target EPREFIX (`VDB-4`).
    let target_eprefix = eprefix_for(config);
    let pkg_eprefix = read_trimmed(&extracted.metadata_dir.join("EPREFIX"))
        .map(|s| s.trim_matches('/').to_owned())
        .unwrap_or_default();
    if pkg_eprefix != target_eprefix {
        let pkg_disp = if pkg_eprefix.is_empty() {
            String::new()
        } else {
            format!("/{pkg_eprefix}")
        };
        let tgt_disp = if target_eprefix.is_empty() {
            String::new()
        } else {
            format!("/{target_eprefix}")
        };
        return Err(MergeError::InvalidInput(format!(
            "binary package {} was built for EPREFIX='{pkg_disp}' which is incompatible with target EPREFIX='{tgt_disp}'",
            input.cpv
        )));
    }

    // Backfill `BUILD_ID` from caller/Packages metadata when absent in archive (`VDB-13`).
    if let Some(build_id) = input.build_id {
        let build_id_path = extracted.metadata_dir.join("BUILD_ID");
        if read_trimmed(&build_id_path).is_none() {
            fs::write(&build_id_path, format!("{build_id}\n"))
                .map_err(|e| io_err(&build_id_path, e))?;
        }
    }

    let slot =
        read_trimmed(&extracted.metadata_dir.join("SLOT")).unwrap_or_else(|| input.slot.clone());
    let defined_phases = resolve_defined_phases(&extracted.metadata_dir, &input.defined_phases);
    let ebuild_path = find_ebuild_in(&extracted.metadata_dir, &pf);
    ensure_required_meta(&extracted.metadata_dir, &parsed, &slot)?;

    // Preserve exact `merge_core` ordering (`M-06`):
    //   pretend -> setup -> instprep -> INSTALL_MASK -> collision check
    //   -> preinst -> sfperms (when !preinst) -> NEEDED.ELF.2 scan.
    // Defer `INSTALL_MASK` / `sfperms` / ELF prescan whenever any pre-mask hook
    // (`pkg_pretend`, `pkg_setup`, `instprep`) will run.
    let repo = input
        .repo
        .clone()
        .or_else(|| read_trimmed(&extracted.metadata_dir.join("repository")));
    let has_bashrc = config.has_bashrc_for(&input.cpv, &slot, repo.as_deref());
    let run_pretend = has_phase(&defined_phases, "pretend");
    let run_setup = has_phase(&defined_phases, "setup") || has_bashrc;
    let run_preinst = has_phase(&defined_phases, "preinst")
        || has_bashrc
        || config.features.requires_preinst_hook();
    let mut install_mask_applied = false;
    let mut sfperms_applied = false;
    let mut pre_scanned_elfs = None;

    if !config.features.needs_instprep && !run_pretend && !run_setup {
        let effective_mask = effective_install_mask(config, &target_eprefix);
        if !effective_mask.is_empty() {
            mask::apply_install_mask(&extracted.image_dir, &target_eprefix, &effective_mask)?;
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
        repo,
        staging_dir,
        image_dir: extracted.image_dir,
        build_info_dir: extracted.metadata_dir,
        ebuild_path,
        defined_phases,
        binpkg_md5: extracted.binpkg_md5,
        image_xattrs: extracted.image_xattrs,
        etc_accounts_fp,
        image_owners,
        pre_scanned_elfs,
        install_mask_applied,
        sfperms_applied,
        cleanup,
    })
}

/// Phase 2 (serialized): commits a [`PreparedBinpkg`] against live `/` and VDB
/// inside the caller's global merge lock, re-resolving archive ownership if
/// `<root>/etc/{passwd,group}` changed since Phase 1 (`M-07`), and cleaning up
/// the staging directory on completion (unless `FEATURES=noclean` is enabled).
pub fn commit_prepared_binpkg(
    engine: &MergeEngine<'_>,
    prepared: PreparedBinpkg,
) -> Result<MergeResult, MergeError> {
    let PreparedBinpkg {
        cpv,
        slot,
        repo,
        staging_dir,
        image_dir,
        build_info_dir,
        ebuild_path,
        defined_phases,
        binpkg_md5,
        image_xattrs,
        etc_accounts_fp,
        image_owners,
        pre_scanned_elfs,
        install_mask_applied,
        sfperms_applied,
        mut cleanup,
    } = prepared;
    cleanup.1 = !engine.config().features.noclean;

    if !image_owners.is_empty()
        && etc_accounts_fingerprint(&engine.config().root) != etc_accounts_fp
    {
        reapply_image_ownership(&engine.config().root, &image_dir, &image_owners)?;
    }

    let res = merge_core(
        engine,
        CoreMergeInput {
            cpv: &cpv,
            slot: &slot,
            repo: repo.as_deref(),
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
