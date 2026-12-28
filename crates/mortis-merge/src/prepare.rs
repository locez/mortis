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

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::CString;
use std::fmt;
use std::fs::{self, DirBuilder, File, Permissions};
use std::io::{self, ErrorKind};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use mortis_pms::Cpv;
use mortis_store::vdb::read_vdb_field;

use crate::archive;
use crate::collision::CollisionItem;
use crate::elf::{NeededEntry, scan_image_elfs};
use crate::fs_ops::eprefix_for;
use crate::mask;
use crate::preserved::read_vdb_contents;
use crate::root_path::{normalize_lexical, normalize_rel_path, resolve_in_root_rel};
use crate::sys_unix::random_u64;
use crate::transaction::{
    CoreMergeInput, DirCleanupGuard, io_err, merge_core, next_stage_seq, parse_cpv,
};
use crate::vdb_write::ContentsEntry;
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
///
/// Using a unique per-operation top-level directory (`top_dir`) guarantees:
/// - No shared predictable `<tmpdir>/<parent_name>` parent exists (immune to
///   pre-planted symlinks AND immune to Portage `EbuildBuildDir` `chmod 0770`
///   mutating `dirname(PORTAGE_BUILDDIR)` / `dirname(catdir)` during bash hooks).
/// - Dropping `DirCleanupGuard(top_dir, ...)` removes the entire staging tree
///   cleanly without leaving empty parent directories behind.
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
    let (staging_root, staging_dir) =
        alloc_secure_staging_dir(&config.tmpdir, "mortis-merge", &parsed.category, &pf)?;
    let cleanup = DirCleanupGuard(staging_root, !config.features.noclean);

    let extracted = archive::extract_binpkg_for_root(&input.pkg_path, &staging_dir, &config.root)?;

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

    // Preserve exact `merge_core` ordering:
    //   instprep -> INSTALL_MASK -> collision check -> pretend/setup/preinst
    //   -> sfperms (when !preinst) -> NEEDED.ELF.2 scan.
    // Whenever `instprep` will run, defer INSTALL_MASK, sfperms, and ELF
    // scanning to `merge_core` because `instprep` may mutate `${ED}` first.
    let run_preinst = has_phase(&defined_phases, "preinst")
        || config.has_bashrc_for(&input.cpv, &slot)
        || config.features.requires_preinst_hook();
    let mut install_mask_applied = false;
    let mut sfperms_applied = false;
    let mut pre_scanned_elfs = None;

    if !config.features.needs_instprep {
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

/// Scans `${D}` filenames and symlink targets for forbidden `\n`/`\r`/`\0`
/// before mutating `/` (`vartree.py:4626-4641`, `FS-12`).
pub(crate) fn validate_image_no_newlines(image_dir: &Path) -> Result<(), MergeError> {
    fn walk(root: &Path, dir: &Path) -> Result<(), MergeError> {
        let rd = match fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
            Err(e) => return Err(io_err(dir, e)),
        };
        for ent in rd.flatten() {
            let path = ent.path();
            let name = ent.file_name();
            if name
                .as_encoded_bytes()
                .iter()
                .any(|&b| matches!(b, b'\n' | b'\r' | 0))
            {
                let rel = path.strip_prefix(root).unwrap_or(&path);
                return Err(MergeError::Vdb(format!(
                    "image path contains forbidden line ending or NUL: {:?}",
                    rel.display()
                )));
            }
            let Ok(meta) = fs::symlink_metadata(&path) else {
                continue;
            };
            if meta.file_type().is_symlink() {
                let target = fs::read_link(&path).map_err(|e| io_err(&path, e))?;
                if target
                    .as_os_str()
                    .as_encoded_bytes()
                    .iter()
                    .any(|&b| matches!(b, b'\n' | b'\r' | 0))
                {
                    let rel = path.strip_prefix(root).unwrap_or(&path);
                    return Err(MergeError::Vdb(format!(
                        "symlink target for {:?} contains forbidden line ending or NUL",
                        rel.display()
                    )));
                }
            } else if meta.file_type().is_dir() {
                walk(root, &path)?;
            }
        }
        Ok(())
    }
    walk(image_dir, image_dir)
}

pub(crate) fn image_has_any_non_dir(dir: &Path) -> Result<bool, MergeError> {
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(io_err(dir, e)),
    };
    for ent in rd.flatten() {
        let p = ent.path();
        let Ok(m) = fs::symlink_metadata(&p) else {
            continue;
        };
        if !m.file_type().is_dir() || image_has_any_non_dir(&p)? {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Checks target directories for read-only mounts BEFORE mutating `/`
/// (`FS-19`) using `statvfs(2)` (`ST_RDONLY`).
///
/// Querying `statvfs(dir)` directly checks each directory's exact kernel
/// `vfsmount` + superblock read-only flags, accurately catching both RO
/// superblocks and RO directory bind mounts while avoiding false `EROFS`
/// triggered by container/bwrap single-file RO bind mounts sharing `/` `st_dev`
/// or RW submounts nested beneath an RO parent.
pub(crate) fn check_target_mounts_writable(
    config: &MergeConfig,
    image_dir: &Path,
) -> Result<(), MergeError> {
    let root_norm = normalize_lexical(&config.root);
    let mut dirs: Vec<PathBuf> = vec![deepest_existing_dir(&config.vdb_dir)];
    collect_target_existing_dirs(&root_norm, image_dir, image_dir, &mut dirs);
    let mut seen = HashSet::new();
    for dir in dirs {
        if seen.insert(dir.clone()) && is_dir_readonly_mount(&dir) {
            return Err(MergeError::Io {
                path: dir,
                source: io::Error::from_raw_os_error(libc::EROFS),
            });
        }
    }
    Ok(())
}

#[allow(unsafe_code)]
fn is_dir_readonly_mount(dir: &Path) -> bool {
    let Ok(c_path) = CString::new(dir.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `libc::statvfs` is a plain C struct; `c_path` is a valid
    // NUL-terminated path passed to `statvfs(3)`.
    let mut vfs: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(c_path.as_ptr(), &mut vfs) } != 0 {
        return false;
    }
    (vfs.f_flag & libc::ST_RDONLY) != 0
}

struct MountInfoEntry {
    path: PathBuf,
    raw_mp: String,
    mount_ro: bool,
    super_ro: bool,
}

fn unescape_mountinfo_path(raw: &str) -> String {
    if !raw.contains('\\') {
        return raw.to_owned();
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' && i + 3 < bytes.len() {
            let d0 = bytes[i + 1];
            let d1 = bytes[i + 2];
            let d2 = bytes[i + 3];
            if (b'0'..=b'3').contains(&d0)
                && (b'0'..=b'7').contains(&d1)
                && (b'0'..=b'7').contains(&d2)
            {
                let val = ((d0 - b'0') << 6) | ((d1 - b'0') << 3) | (d2 - b'0');
                out.push(val);
                i += 4;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn best_mount_for_dir<'a>(mounts: &'a [MountInfoEntry], dir: &Path) -> Option<&'a MountInfoEntry> {
    let mut best: Option<(usize, &'a MountInfoEntry)> = None;
    for entry in mounts {
        if dir == entry.path || dir.starts_with(&entry.path) {
            let depth = entry.path.components().count();
            // On ties (stacked mounts on the same mount point), later mountinfo
            // entries shadow earlier ones, so use `>=`.
            if best.is_none_or(|(best_depth, _)| depth >= best_depth) {
                best = Some((depth, entry));
            }
        }
    }
    best.map(|(_, entry)| entry)
}

/// Parses Linux `/proc/self/mountinfo` text and returns sorted read-only mount
/// points affecting any directory in `dirs`.
///
/// Uses longest-prefix path matching (honoring stacked mounts and RW submounts
/// beneath RO parents) so per-mount RO bind mounts (`attr1 == "ro"`,
/// `attr2 == "rw"`) only match paths under that bind mount and never poison
/// unrelated directories sharing the same `st_dev` (e.g. container/bwrap
/// single-file RO bind mounts like `/etc/resolv.conf`). Falls back to `st_dev`
/// matching strictly for superblock-level RO mounts (`attr2 == "ro"`).
pub fn find_ro_mounts_from_mountinfo(mountinfo: &str, dirs: &[PathBuf]) -> Vec<String> {
    let mut mounts: Vec<MountInfoEntry> = Vec::new();
    let mut super_ro_devs: HashMap<u64, String> = HashMap::new();
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let mut lfields = left.split(' ');
        let (Some(mount_point_raw), Some(attr1)) = (lfields.nth(4), lfields.next()) else {
            continue;
        };
        let rfields: Vec<&str> = right.split(' ').collect();
        let mount_ro = attr1.split(',').any(|o| o == "ro");
        let super_ro = rfields
            .get(2)
            .is_some_and(|a| a.split(',').any(|o| o == "ro"));
        let mp_unescaped = unescape_mountinfo_path(mount_point_raw);
        let mp_norm = normalize_lexical(Path::new(&mp_unescaped));
        if super_ro && let Ok(st) = fs::metadata(&mp_norm) {
            super_ro_devs.insert(st.dev(), mp_unescaped.clone());
        }
        mounts.push(MountInfoEntry {
            path: mp_norm,
            raw_mp: mp_unescaped,
            mount_ro,
            super_ro,
        });
    }
    if mounts.is_empty() {
        return Vec::new();
    }
    let mut hit: Vec<String> = Vec::new();
    for dir in dirs {
        let dir_lex = normalize_lexical(dir);
        let dir_canon = fs::canonicalize(dir).unwrap_or_else(|_| dir_lex.clone());
        let matched = best_mount_for_dir(&mounts, &dir_canon)
            .or_else(|| (dir_lex != dir_canon).then(|| best_mount_for_dir(&mounts, &dir_lex))?);
        if let Some(entry) = matched {
            if entry.mount_ro || entry.super_ro {
                hit.push(entry.raw_mp.clone());
            }
        } else if !super_ro_devs.is_empty()
            && let Ok(st) = fs::metadata(dir)
            && let Some(mp) = super_ro_devs.get(&st.dev())
        {
            hit.push(mp.clone());
        }
    }
    hit.sort();
    hit.dedup();
    hit
}

fn deepest_existing_dir(path: &Path) -> PathBuf {
    for anc in path.ancestors() {
        if !anc.as_os_str().is_empty() && anc.is_dir() {
            return anc.to_path_buf();
        }
    }
    PathBuf::from("/")
}

fn collect_target_existing_dirs(
    root_norm: &Path,
    image_root: &Path,
    cur: &Path,
    out: &mut Vec<PathBuf>,
) {
    let Ok(rd) = fs::read_dir(cur) else {
        return;
    };
    for ent in rd.flatten() {
        let p = ent.path();
        let Ok(m) = fs::symlink_metadata(&p) else {
            continue;
        };
        if m.file_type().is_dir() {
            let rel = p.strip_prefix(image_root).unwrap_or(&p).to_string_lossy();
            let dest = resolve_in_root_rel(root_norm, &normalize_rel_path(&rel), false);
            out.push(deepest_existing_dir(&dest));
            collect_target_existing_dirs(root_norm, image_root, &p, out);
        }
    }
}

/// Calls Linux `syncfs(2)` once per unique filesystem device (`st_dev`) touched
/// by the merge/unmerge transaction (`FEATURES=merge-sync`, `vartree.py:6051`).
#[allow(unsafe_code)]
pub(crate) fn sync_touched_mounts(config: &MergeConfig, contents: &[ContentsEntry]) {
    let root_norm = normalize_lexical(&config.root);
    let mut by_dev: HashMap<u64, PathBuf> = HashMap::new();
    for cand in
        std::iter::once(deepest_existing_dir(&config.vdb_dir)).chain(contents.iter().map(|e| {
            let live = resolve_in_root_rel(&root_norm, e.path(), false);
            deepest_existing_dir(live.parent().unwrap_or(&root_norm))
        }))
    {
        if let Ok(st) = fs::metadata(&cand) {
            by_dev.entry(st.dev()).or_insert(cand);
        }
    }
    for dir in by_dev.into_values() {
        if let Ok(f) = File::open(&dir) {
            // SAFETY: `f.as_raw_fd()` is a valid open directory fd for `syncfs(2)`.
            let _ = unsafe { libc::syncfs(f.as_raw_fd()) };
        }
    }
}

pub(crate) struct InstalledInstance {
    pub(crate) cpv: String,
    pub(crate) parsed: Cpv,
    pub(crate) vdb_dir: PathBuf,
    pub(crate) counter: u64,
    pub(crate) defined_phases: Vec<String>,
    pub(crate) contents: Vec<ContentsEntry>,
}

pub(crate) fn read_counter(dir: &Path) -> u64 {
    read_vdb_field(dir, "COUNTER")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

pub(crate) fn find_slot_instances(
    vdb_dir: &Path,
    new_cpv: &Cpv,
    new_slot: &str,
    exclude_cpv: Option<&str>,
    extra_replacing: &[String],
) -> Result<Vec<InstalledInstance>, MergeError> {
    let cat_dir = vdb_dir.join(&new_cpv.category);
    let target_slot = base_slot(new_slot);
    let new_cpv_str = new_cpv.to_string();
    let extra_set: HashSet<&str> = extra_replacing.iter().map(String::as_str).collect();
    let mut seen_cpvs: HashSet<String> = HashSet::new();
    let mut out = Vec::new();
    match fs::read_dir(&cat_dir) {
        Ok(rd) => {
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
                let slot = read_vdb_field(&dir, "SLOT").unwrap_or_else(|| "0".to_owned());
                // Match Portage `vartree.py:4463-4467`: always include matching same-CPV
                // regardless of stale on-disk SLOT (multislot / unapplied `slotmove`),
                // plus any explicitly supplied post-`slotmove` replacing CPVs (`FS-11`).
                let slot_matches = base_slot(&slot) == target_slot
                    || cpv_str == new_cpv_str
                    || extra_set.contains(cpv_str.as_str());
                if !slot_matches {
                    continue;
                }
                seen_cpvs.insert(cpv_str.clone());
                out.push(InstalledInstance {
                    cpv: cpv_str,
                    parsed,
                    counter: read_counter(&dir),
                    defined_phases: resolve_defined_phases(&dir, &[]),
                    contents: read_vdb_contents(&dir)?,
                    vdb_dir: dir,
                });
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(io_err(&cat_dir, e)),
    }
    // Also honor explicitly supplied replacing CPVs across `move` renames
    // whose on-disk VDB `(category, package)` differs from `new_cpv` (`FS-11`).
    for extra_cpv in extra_replacing {
        if exclude_cpv == Some(extra_cpv.as_str()) || !seen_cpvs.insert(extra_cpv.clone()) {
            continue;
        }
        let Ok(parsed) = extra_cpv.parse::<Cpv>() else {
            continue;
        };
        let dir = vdb_dir.join(&parsed.category).join(parsed.pf());
        if !dir.is_dir() {
            continue;
        }
        out.push(InstalledInstance {
            cpv: extra_cpv.clone(),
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

pub(crate) fn collect_replacing_versions(replacing: &[InstalledInstance]) -> Vec<String> {
    let mut vers: Vec<String> = replacing
        .iter()
        .map(|r| r.parsed.version.to_string())
        .collect();
    vers.sort();
    vers.dedup();
    vers
}

/// Enforces `PORTAGE_PACKAGE_EMPTY_ABORT=1` (`vartree.py:4645-4692`, `FS-19`).
pub(crate) fn check_empty_package_abort(
    config: &MergeConfig,
    new_cpv: &str,
    image_dir: &Path,
    replacing: &[InstalledInstance],
) -> Result<(), MergeError> {
    if !config.features.package_empty_abort || replacing.is_empty() {
        return Ok(());
    }
    if image_has_any_non_dir(image_dir)? {
        return Ok(());
    }
    if let Some(old) = replacing.iter().find(|r| !r.contents.is_empty()) {
        return Err(MergeError::InvalidInput(format!(
            "PORTAGE_PACKAGE_EMPTY_ABORT: '{new_cpv}' installs no files, but currently installed '{}' has {} entries",
            old.cpv,
            old.contents.len()
        )));
    }
    Ok(())
}

pub(crate) fn abort_on_collisions(collisions: &[CollisionItem]) -> Result<(), MergeError> {
    if collisions.is_empty() {
        return Ok(());
    }
    let paths: Vec<PathBuf> = collisions.iter().map(|c| c.path.clone()).collect();
    let message = collisions
        .iter()
        .take(5)
        .map(|c| match &c.owner_cpv {
            Some(owner) => format!("{} (owned by {owner})", c.path.display()),
            None => c.path.display().to_string(),
        })
        .collect::<Vec<_>>()
        .join(", ");
    Err(MergeError::Collision { paths, message })
}

pub(crate) fn existing_soft_blockers(vdb_dir: &Path, blockers: &[String]) -> Vec<String> {
    let mut live = Vec::new();
    for cpv_str in blockers {
        if let Ok(parsed) = cpv_str.parse::<Cpv>()
            && vdb_dir.join(&parsed.category).join(parsed.pf()).is_dir()
        {
            live.push(cpv_str.clone());
        }
    }
    live.sort();
    live.dedup();
    live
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
    if let Some(raw) = read_vdb_field(meta_dir, "DEFINED_PHASES") {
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

pub(crate) fn find_ebuild_in(dir: &Path, pf: &str) -> Option<PathBuf> {
    let p = dir.join(format!("{pf}.ebuild"));
    p.is_file().then_some(p)
}

pub(crate) fn base_slot(slot: &str) -> &str {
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
pub(crate) fn has_restrict_preserve_libs(meta_dir: &Path) -> bool {
    let Some(raw) = read_vdb_field(meta_dir, "RESTRICT") else {
        return false;
    };
    let enabled: HashSet<String> = read_vdb_field(meta_dir, "USE")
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
