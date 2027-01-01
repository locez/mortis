//! Pure-Rust phase `PORTAGE_BUILDDIR` staging, bounded `environment.bz2`
//! decompression, and RAII cleanup for `merge_helper.py`'s `run-phase` RPC
//! (`SEC-2`).
//!
//! Replaces the legacy Python `_extract_phase_environment` and temporary
//! `build_dir` lifecycle with `mortis_store::sys::safe_fs` (`O_NOFOLLOW`,
//! `O_DIRECTORY`, `O_NONBLOCK`, `S_ISREG`, `nlink == 1`) + `bzip2`, enforcing
//! hard compressed and decompressed [`MAX_ENV_BYTES`] caps, `ROOT`-confined
//! `vdb_dir` reads, panic-safe partial-file cleanup, and RAII temporary
//! staging removal on drop (even on RPC error, timeout, or async cancellation).

use std::ffi::{CStr, OsString};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStringExt;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use bzip2::read::MultiBzDecoder;
use mortis_store::sys::root_path::{normalize_lexical, resolve_in_root_path};
use mortis_store::sys::safe_fs::{
    OpenDirErr, classify_openat_err, current_euid, dup_cloexec, ensure_subdir_at_nofollow,
    fchmod_fd, fchown_fd, fstat_fd, fstatat_nofollow, is_effective_root, is_root_slash,
    mkdirat_mode, open_dir_nofollow, openat_dir_nofollow, openat_nofollow, openat_regular_nofollow,
    path_to_cstring, random_u64, remove_path_nofollow, unlinkat_entry,
};

use crate::jobserver::{is_traversable_by, lookup_portage_ids};

/// Hard upper bound on decompressed `environment.bz2` bytes (64 MiB, `SEC-2`).
pub(crate) const MAX_ENV_BYTES: u64 = 64 * 1024 * 1024;

const DECOMPRESS_BUF_SIZE: usize = 64 * 1024;

/// Computes the hard compressed input cap corresponding to a decompressed
/// `max_bytes` ceiling (`max_bytes + 10% + 64 KiB`), bounding concatenated
/// 14-byte empty bzip2 stream CPU/allocation DoS attacks.
pub(crate) fn max_compressed_env_bytes(max_bytes: u64) -> u64 {
    max_bytes
        .saturating_add(max_bytes / 10)
        .saturating_add(64 * 1024)
}

/// RAII handle for a `run-phase` `PORTAGE_BUILDDIR`.
///
/// When a temporary staging tree was created for this phase, [`Drop`] removes
/// the entire temporary root via [`remove_path_nofollow`] (which uses
/// `remove_dir_all_writable` with `O_NOFOLLOW` and fd-bound `fchmod`), even if
/// the RPC fails, times out, or is cancelled mid-flight.
#[derive(Debug)]
pub(crate) struct StagedPhaseBuildDir {
    build_dir: PathBuf,
    owned_temp_root: Option<PathBuf>,
}

impl StagedPhaseBuildDir {
    /// Returns the staged `PORTAGE_BUILDDIR` path passed to `run-phase`.
    pub(crate) fn path(&self) -> &Path {
        &self.build_dir
    }

    /// Returns `true` when this guard owns a temporary staging root.
    #[cfg(test)]
    pub(crate) fn owns_temp_dir(&self) -> bool {
        self.owned_temp_root.is_some()
    }

    /// Returns the owned temporary root path when temporary staging was used.
    #[cfg(test)]
    pub(crate) fn temp_root(&self) -> Option<&Path> {
        self.owned_temp_root.as_deref()
    }
}

impl Drop for StagedPhaseBuildDir {
    fn drop(&mut self) {
        if let Some(root) = self.owned_temp_root.take() {
            let _ = remove_path_nofollow(&root);
        }
    }
}

/// Pinned descriptors for a newly allocated temporary staging hierarchy
/// (`<temp_root>/stage/pkg/temp`), kept `root:root 0o700` until extraction
/// finishes so no unprivileged user can race or observe partial state.
struct TempPhaseBuildDir {
    staged: StagedPhaseBuildDir,
    root_fd: OwnedFd,
    stage_fd: OwnedFd,
    pkg_fd: OwnedFd,
    temp_fd: OwnedFd,
}

/// Panic-safe drop guard unlinking a newly created file under a pinned `dir_fd`
/// unless explicitly disarmed after completion.
struct UnlinkOnDrop<'a> {
    dir_fd: RawFd,
    name: &'a CStr,
    armed: bool,
}

impl<'a> UnlinkOnDrop<'a> {
    fn new(dir_fd: RawFd, name: &'a CStr) -> Self {
        Self {
            dir_fd,
            name,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for UnlinkOnDrop<'_> {
    fn drop(&mut self) {
        if self.armed {
            let _ = unlinkat_entry(self.dir_fd, self.name, false);
        }
    }
}

/// Prepares `PORTAGE_BUILDDIR` and extracts `environment.bz2` (if present and
/// `temp/environment` is absent) into `<build_dir>/temp/environment` plus an
/// empty `<build_dir>/temp/environment.raw` marker (`SEC-2`).
///
/// When `build_dir` is `None`, creates an isolated private `0o700` temporary
/// tree nested two levels deep (`<temp_root>/stage/pkg`) preferring
/// `portage_tmpdir` and falling back to a `portage`-traversable OS temp dir
/// (`$TMPDIR` / `/tmp`) so Portage's `prepare_build_dirs` stays strictly inside
/// our private temp root and never touches `/tmp`. All extraction operates
/// exclusively on the pinned directory fds; ownership is handed to
/// `portage:portage` ONLY after extraction succeeds, keeping `<temp_root>` and
/// `<temp_root>/stage` at `0o700`.
pub(crate) fn stage_phase_build_dir(
    build_dir: Option<&Path>,
    vdb_dir: Option<&Path>,
    effective_root: &Path,
    portage_tmpdir: Option<&Path>,
    is_rm: bool,
) -> io::Result<StagedPhaseBuildDir> {
    stage_phase_build_dir_with_limit(
        build_dir,
        vdb_dir,
        effective_root,
        portage_tmpdir,
        is_rm,
        MAX_ENV_BYTES,
    )
}

/// Same as [`stage_phase_build_dir`] with a caller-specified decompressed byte
/// cap (used by boundary and decompression-bomb unit tests).
pub(crate) fn stage_phase_build_dir_with_limit(
    build_dir: Option<&Path>,
    vdb_dir: Option<&Path>,
    effective_root: &Path,
    portage_tmpdir: Option<&Path>,
    is_rm: bool,
    max_bytes: u64,
) -> io::Result<StagedPhaseBuildDir> {
    let eff_root = if effective_root.as_os_str().is_empty() {
        Path::new("/")
    } else {
        effective_root
    };

    match build_dir {
        Some(dir) => {
            let bdir_fd = open_or_create_build_dir(dir, eff_root, portage_tmpdir)?;
            let temp_fd = open_or_create_subdir_nofollow(bdir_fd.as_raw_fd(), c"temp")?;
            extract_phase_environment_fds(
                bdir_fd.as_raw_fd(),
                temp_fd.as_raw_fd(),
                eff_root,
                vdb_dir,
                is_rm,
                max_bytes,
            )?;
            Ok(StagedPhaseBuildDir {
                build_dir: dir.to_path_buf(),
                owned_temp_root: None,
            })
        }
        None => {
            let temp = create_temp_phase_build_dir(portage_tmpdir)?;
            extract_phase_environment_fds(
                temp.pkg_fd.as_raw_fd(),
                temp.temp_fd.as_raw_fd(),
                eff_root,
                vdb_dir,
                is_rm,
                max_bytes,
            )?;
            finalize_temp_phase_perms(&temp);
            Ok(temp.staged)
        }
    }
}

/// Grants `portage:portage` ownership bottom-up strictly via pinned fds ONLY
/// after extraction succeeds, keeping `root_fd` and `stage_fd` at `0o700`
/// (matching Portage's `prepare_build_dirs` so `0o644 temp/environment` stays
/// hidden from unrelated local users while remaining accessible to both `root`
/// and `portage`).
fn finalize_temp_phase_perms(temp: &TempPhaseBuildDir) {
    if is_effective_root()
        && let Some((Some(uid), gid)) = lookup_portage_ids()
    {
        let _ = fchmod_fd(temp.temp_fd.as_raw_fd(), 0o755);
        let _ = fchown_fd(temp.temp_fd.as_raw_fd(), uid, gid);
        let _ = fchmod_fd(temp.pkg_fd.as_raw_fd(), 0o755);
        let _ = fchown_fd(temp.pkg_fd.as_raw_fd(), uid, gid);
        let _ = fchmod_fd(temp.stage_fd.as_raw_fd(), 0o700);
        let _ = fchown_fd(temp.stage_fd.as_raw_fd(), uid, gid);
        let _ = fchmod_fd(temp.root_fd.as_raw_fd(), 0o700);
        let _ = fchown_fd(temp.root_fd.as_raw_fd(), uid, gid);
    }
}

/// Sets explicit `mode` on `fd` (bypassing restrictive process `umask`, e.g.
/// root `0077`/`0027` under `FEATURES=userpriv`) and applies `portage:portage`
/// ownership when running as effective root.
fn apply_phase_perms(fd: RawFd, mode: libc::mode_t) -> io::Result<()> {
    fchmod_fd(fd, mode)?;
    if is_effective_root()
        && let Some((Some(uid), gid)) = lookup_portage_ids()
    {
        let _ = fchown_fd(fd, uid, gid);
    }
    Ok(())
}

fn map_openat_dir_err(parent_fd: RawFd, seg: &CStr, err: io::Error) -> io::Error {
    match classify_openat_err(parent_fd, seg, err) {
        OpenDirErr::Symlink => io::Error::from_raw_os_error(libc::ELOOP),
        OpenDirErr::NotDir => io::Error::from_raw_os_error(libc::ENOTDIR),
        OpenDirErr::NotFound => io::Error::from_raw_os_error(libc::ENOENT),
        OpenDirErr::Io(io_err) => io_err,
    }
}

fn open_or_create_subdir_nofollow(parent_fd: RawFd, seg: &CStr) -> io::Result<OwnedFd> {
    match openat_dir_nofollow(parent_fd, seg) {
        Ok(fd) => Ok(fd),
        Err(e) => match classify_openat_err(parent_fd, seg, e) {
            OpenDirErr::NotFound => match ensure_subdir_at_nofollow(parent_fd, seg, 0o755) {
                Ok(fd) => {
                    apply_phase_perms(fd.as_raw_fd(), 0o755)?;
                    Ok(fd)
                }
                Err(err) => Err(map_openat_dir_err(parent_fd, seg, err)),
            },
            OpenDirErr::Symlink => Err(io::Error::from_raw_os_error(libc::ELOOP)),
            OpenDirErr::NotDir => Err(io::Error::from_raw_os_error(libc::ENOTDIR)),
            OpenDirErr::Io(err) => Err(err),
        },
    }
}

fn open_dir_allow_root_symlink(path: &Path) -> io::Result<OwnedFd> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(path)?;
    Ok(file.into())
}

/// Maximum symlink hops and queued components while resolving `<PORTAGE_TMPDIR>/portage`.
const MAX_PORTAGE_SYMLINK_HOPS: usize = 16;
const MAX_PORTAGE_SYMLINK_STEPS: usize = 256;

/// Reads symlink `name` relative to `dir_fd` via `readlinkat(2)` with bounded
/// buffer growth, retrying on `EINTR`.
#[allow(unsafe_code)]
fn readlinkat_path(dir_fd: RawFd, name: &CStr) -> io::Result<PathBuf> {
    let mut buf = vec![0u8; 4096];
    loop {
        // SAFETY: `dir_fd` is open, `name` is NUL-terminated, and `buf` is writable.
        let n =
            unsafe { libc::readlinkat(dir_fd, name.as_ptr(), buf.as_mut_ptr().cast(), buf.len()) };
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        let len = n as usize;
        if len < buf.len() {
            buf.truncate(len);
            return Ok(PathBuf::from(OsString::from_vec(buf)));
        }
        if buf.len() >= 64 * 1024 {
            return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
        }
        buf.resize(buf.len() * 2, 0);
    }
}

/// Trusts a symlink hop owner ONLY if `0` when running as root (`euid == 0`,
/// blocking compromised `portage` userpriv swaps), or `0 | euid` when non-root.
pub(crate) fn is_trusted_portage_symlink_owner(symlink_uid: u32, euid: u32) -> bool {
    symlink_uid == 0 || (euid != 0 && symlink_uid == euid)
}

/// Trusts the resolved `<PORTAGE_TMPDIR>/portage` target directory owner when
/// `0` or `portage_uid` (plus `euid` when non-root).
pub(crate) fn is_trusted_portage_target_dir_owner(
    target_uid: u32,
    euid: u32,
    portage_uid: Option<u32>,
) -> bool {
    target_uid == 0 || Some(target_uid) == portage_uid || (euid != 0 && target_uid == euid)
}

/// Reads symlink `name` inside `dir_fd` after verifying `S_IFLNK` and trusted
/// owner both before and after `readlinkat` (matching `(st_dev, st_ino)`).
fn read_trusted_symlink(dir_fd: RawFd, name: &CStr, euid: u32) -> io::Result<PathBuf> {
    let st_before = fstatat_nofollow(dir_fd, name)?;
    if (st_before.st_mode & libc::S_IFMT) != libc::S_IFLNK
        || !is_trusted_portage_symlink_owner(st_before.st_uid, euid)
    {
        return Err(io::Error::from_raw_os_error(libc::ELOOP));
    }
    let target = readlinkat_path(dir_fd, name)?;
    let st_after = fstatat_nofollow(dir_fd, name)?;
    if (st_after.st_mode & libc::S_IFMT) != libc::S_IFLNK
        || st_after.st_dev != st_before.st_dev
        || st_after.st_ino != st_before.st_ino
        || !is_trusted_portage_symlink_owner(st_after.st_uid, euid)
    {
        return Err(io::Error::from_raw_os_error(libc::ELOOP));
    }
    if target.as_os_str().is_empty() {
        return Err(io::Error::from_raw_os_error(libc::ENOENT));
    }
    Ok(target)
}

enum WalkStep {
    Parent,
    Normal(OsString),
}

fn push_symlink_target(
    target: &Path,
    cur_fd: &mut OwnedFd,
    stack: &mut Vec<WalkStep>,
) -> io::Result<()> {
    if target.is_absolute() {
        *cur_fd = open_dir_nofollow(Path::new("/"))?;
    }
    for comp in target.components().rev() {
        match comp {
            Component::RootDir | Component::CurDir => {}
            Component::ParentDir => stack.push(WalkStep::Parent),
            Component::Normal(seg) => stack.push(WalkStep::Normal(seg.to_os_string())),
            Component::Prefix(_) => {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "unexpected path prefix in symlink target",
                ));
            }
        }
        if stack.len() > MAX_PORTAGE_SYMLINK_STEPS {
            return Err(io::Error::from_raw_os_error(libc::ELOOP));
        }
    }
    Ok(())
}

/// Verifies via `fstat(2)` that an opened `<PORTAGE_TMPDIR>/portage` target
/// descriptor is a directory owned by a trusted account.
fn verify_portage_target_dir(fd: RawFd, euid: u32, portage_uid: Option<u32>) -> io::Result<()> {
    let target_st = fstat_fd(fd)?;
    if (target_st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
        return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
    }
    if !is_trusted_portage_target_dir_owner(target_st.st_uid, euid, portage_uid) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "untrusted portage symlink target directory owner uid {}",
                target_st.st_uid
            ),
        ));
    }
    Ok(())
}

/// Resolves a `<PORTAGE_TMPDIR>/portage` symlink hop-by-hop (bounded to
/// [`MAX_PORTAGE_SYMLINK_HOPS`]) via `readlinkat` + `O_NOFOLLOW`, verifying
/// symlink owner at every hop and target directory owner on the final fd.
fn maybe_follow_trusted_portage_symlink(
    base_fd: RawFd,
    euid: u32,
    portage_uid: Option<u32>,
) -> io::Result<Option<OwnedFd>> {
    let st_init = match fstatat_nofollow(base_fd, c"portage") {
        Ok(st) => st,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if (st_init.st_mode & libc::S_IFMT) != libc::S_IFLNK {
        return Ok(None);
    }

    let first_target = read_trusted_symlink(base_fd, c"portage", euid)?;
    let mut cur_fd = dup_cloexec(base_fd)?;
    let mut stack: Vec<WalkStep> = Vec::new();
    let mut hops: usize = 1;
    push_symlink_target(&first_target, &mut cur_fd, &mut stack)?;

    while let Some(step) = stack.pop() {
        match step {
            WalkStep::Parent => cur_fd = openat_dir_nofollow(cur_fd.as_raw_fd(), c"..")?,
            WalkStep::Normal(seg) => {
                let c_seg = path_to_cstring(Path::new(&seg))?;
                match openat_dir_nofollow(cur_fd.as_raw_fd(), &c_seg) {
                    Ok(next_fd) => cur_fd = next_fd,
                    Err(e) => match classify_openat_err(cur_fd.as_raw_fd(), &c_seg, e) {
                        OpenDirErr::Symlink => {
                            hops += 1;
                            if hops > MAX_PORTAGE_SYMLINK_HOPS {
                                return Err(io::Error::from_raw_os_error(libc::ELOOP));
                            }
                            let target = read_trusted_symlink(cur_fd.as_raw_fd(), &c_seg, euid)?;
                            push_symlink_target(&target, &mut cur_fd, &mut stack)?;
                        }
                        OpenDirErr::NotDir => {
                            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                        }
                        OpenDirErr::NotFound => {
                            return Err(io::Error::from_raw_os_error(libc::ENOENT));
                        }
                        OpenDirErr::Io(err) => return Err(err),
                    },
                }
            }
        }
    }

    verify_portage_target_dir(cur_fd.as_raw_fd(), euid, portage_uid)?;
    Ok(Some(cur_fd))
}

/// Validates a host candidate base directory for temporary phase staging,
/// canonicalizing host symlinks (e.g. `/var/tmp -> /data/tmp`) and ensuring
/// `portage` traversability when running as root (`E1-07`).
pub(crate) fn validate_phase_temp_base_dir(
    cand: &Path,
    as_root: bool,
    portage_ids: Option<(Option<u32>, u32)>,
) -> io::Result<PathBuf> {
    if cand.as_os_str().is_empty() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "empty phase temp base dir",
        ));
    }
    let resolved = fs::canonicalize(cand)?;
    if !fs::metadata(&resolved)?.is_dir() {
        return Err(io::Error::new(
            ErrorKind::NotADirectory,
            format!(
                "phase temp base '{}' is not a directory",
                resolved.display()
            ),
        ));
    }
    if as_root
        && let Some((uid, gid)) = portage_ids
        && !is_traversable_by(&resolved, uid, gid)
    {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "phase temp base '{}' is not traversable by portage",
                resolved.display()
            ),
        ));
    }
    Ok(resolved)
}

fn enforce_private_dir_0700(dfd: RawFd, expected_euid: u32) -> io::Result<()> {
    let st = fstat_fd(dfd)?;
    if st.st_uid != expected_euid {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "private phase temp dir owned by uid {}, expected {expected_euid}",
                st.st_uid
            ),
        ));
    }
    if (st.st_mode & 0o7777) != 0o700 {
        fchmod_fd(dfd, 0o700)?;
        let st_after = fstat_fd(dfd)?;
        if st_after.st_uid != expected_euid || (st_after.st_mode & 0o7777) != 0o700 {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "private phase temp dir failed 0o700 verification (uid={}, mode={:#o})",
                    st_after.st_uid,
                    st_after.st_mode & 0o7777
                ),
            ));
        }
    }
    Ok(())
}

fn create_private_temp_dir_in(base_dir: &Path) -> io::Result<(PathBuf, OwnedFd)> {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let base_fd = open_dir_nofollow(base_dir)?;
    let pid = std::process::id();
    let euid = current_euid();
    for _ in 0..64 {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let name = format!("mortis-phase-{pid}-{seq}-{:016x}", random_u64());
        let c_name = path_to_cstring(Path::new(&name))?;
        match mkdirat_mode(base_fd.as_raw_fd(), &c_name, 0o700) {
            Ok(()) => {
                let root_fd = openat_dir_nofollow(base_fd.as_raw_fd(), &c_name)?;
                if let Err(err) = enforce_private_dir_0700(root_fd.as_raw_fd(), euid) {
                    if fstat_fd(root_fd.as_raw_fd()).is_ok_and(|st| st.st_uid == euid) {
                        let _ = unlinkat_entry(base_fd.as_raw_fd(), &c_name, true);
                    }
                    return Err(err);
                }
                return Ok((base_dir.join(name), root_fd));
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::new(
        ErrorKind::AlreadyExists,
        "exhausted unique phase temp dir attempts",
    ))
}

fn create_temp_phase_build_dir_with_candidates(
    preferred: Option<&Path>,
    env_tmp: &Path,
    fallback: &Path,
    as_root: bool,
    portage_ids: Option<(Option<u32>, u32)>,
) -> io::Result<TempPhaseBuildDir> {
    let mut candidates: Vec<&Path> = Vec::with_capacity(3);
    if let Some(p) = preferred.filter(|p| !p.as_os_str().is_empty()) {
        candidates.push(p);
    }
    for cand in [env_tmp, fallback] {
        if !cand.as_os_str().is_empty() && !candidates.contains(&cand) {
            candidates.push(cand);
        }
    }

    let mut last_err: Option<io::Error> = None;
    let mut created: Option<(PathBuf, OwnedFd)> = None;
    for cand in candidates {
        match validate_phase_temp_base_dir(cand, as_root, portage_ids)
            .and_then(|resolved| create_private_temp_dir_in(&resolved))
        {
            Ok(pair) => {
                created = Some(pair);
                break;
            }
            Err(err) => last_err = Some(err),
        }
    }

    let (temp_root, root_fd) = created.ok_or_else(|| {
        last_err.unwrap_or_else(|| {
            io::Error::new(
                ErrorKind::NotFound,
                "no usable temporary directory for phase staging",
            )
        })
    })?;

    let staged = StagedPhaseBuildDir {
        build_dir: temp_root.join("stage").join("pkg"),
        owned_temp_root: Some(temp_root),
    };
    let stage_fd = ensure_subdir_at_nofollow(root_fd.as_raw_fd(), c"stage", 0o700)?;
    fchmod_fd(stage_fd.as_raw_fd(), 0o700)?;
    let pkg_fd = ensure_subdir_at_nofollow(stage_fd.as_raw_fd(), c"pkg", 0o700)?;
    fchmod_fd(pkg_fd.as_raw_fd(), 0o700)?;
    let temp_fd = ensure_subdir_at_nofollow(pkg_fd.as_raw_fd(), c"temp", 0o700)?;
    fchmod_fd(temp_fd.as_raw_fd(), 0o700)?;

    Ok(TempPhaseBuildDir {
        staged,
        root_fd,
        stage_fd,
        pkg_fd,
        temp_fd,
    })
}

fn create_temp_phase_build_dir(portage_tmpdir: Option<&Path>) -> io::Result<TempPhaseBuildDir> {
    let env_tmp = std::env::temp_dir();
    create_temp_phase_build_dir_with_candidates(
        portage_tmpdir,
        &env_tmp,
        Path::new("/tmp"),
        is_effective_root(),
        lookup_portage_ids(),
    )
}

/// Opens the deepest trusted existing ancestor strictly above `build_dir_norm`
/// (considering `portage_tmpdir`, non-`/` `effective_root`,
/// `std::env::temp_dir()`, and `/var/tmp` sorted deepest-first with ties broken
/// in that priority order, falling back to `/` or `.`), allowing legitimate
/// host symlinks at or above that trusted base (such as `/var/tmp -> /data/tmp`)
/// plus a trusted-owner `<PORTAGE_TMPDIR>/portage` symlink (such as
/// `/var/tmp/portage -> /mnt/tmpfs/portage`), and returns `(base_fd,
/// relative_tail)` so every segment below the base is walked strictly with
/// `O_NOFOLLOW | O_DIRECTORY`.
fn open_trusted_build_dir_base(
    build_dir_norm: &Path,
    effective_root: &Path,
    portage_tmpdir: Option<&Path>,
) -> io::Result<(OwnedFd, PathBuf)> {
    let env_tmp = std::env::temp_dir();
    let mut candidates: Vec<(PathBuf, bool)> = Vec::with_capacity(4);
    let mut push_cand = |path: PathBuf, allow_portage_sym: bool| {
        if let Some(existing) = candidates.iter_mut().find(|(p, _)| *p == path) {
            existing.1 |= allow_portage_sym;
        } else {
            candidates.push((path, allow_portage_sym));
        }
    };
    if let Some(ptmp) = portage_tmpdir.filter(|p| !p.as_os_str().is_empty()) {
        push_cand(normalize_lexical(ptmp), true);
    }
    if !effective_root.as_os_str().is_empty() && !is_root_slash(effective_root) {
        push_cand(normalize_lexical(effective_root), false);
    }
    if !env_tmp.as_os_str().is_empty() {
        push_cand(normalize_lexical(&env_tmp), false);
    }
    push_cand(PathBuf::from("/var/tmp"), true);
    // Stable sort deepest-first so a deeper trusted base nested inside a
    // shallower one (e.g. symlinked `effective_root` under `/var/tmp`) wins,
    // while equal-depth ties preserve the priority order above.
    candidates.sort_by_key(|(a, _)| std::cmp::Reverse(a.components().count()));

    for (cand, allow_portage_sym) in candidates {
        if build_dir_norm != cand
            && let Ok(rel) = build_dir_norm.strip_prefix(&cand)
        {
            match open_dir_allow_root_symlink(&cand) {
                Ok(fd) => {
                    if allow_portage_sym
                        && let Ok(tail) = rel.strip_prefix("portage")
                        && let Some(portage_fd) = maybe_follow_trusted_portage_symlink(
                            fd.as_raw_fd(),
                            current_euid(),
                            mortis_store::user_db::lookup_uid(Path::new("/"), "portage"),
                        )?
                    {
                        return Ok((portage_fd, tail.to_path_buf()));
                    }
                    return Ok((fd, rel.to_path_buf()));
                }
                Err(e) if e.kind() == ErrorKind::NotFound => continue,
                Err(e) => return Err(e),
            }
        }
    }

    if build_dir_norm.is_absolute() {
        let rel = build_dir_norm
            .strip_prefix("/")
            .unwrap_or(build_dir_norm)
            .to_path_buf();
        Ok((open_dir_allow_root_symlink(Path::new("/"))?, rel))
    } else {
        Ok((
            open_dir_allow_root_symlink(Path::new("."))?,
            build_dir_norm.to_path_buf(),
        ))
    }
}

/// Opens or creates `build_dir` by traversing every segment below the trusted
/// base directory strictly via `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`
/// and `mkdirat`, rejecting any parent traversal (`..`) and failing closed with
/// `ELOOP` on any 1-level or multi-level intermediate symlink below the trusted
/// base (even when deeper subdirectories inside the symlink target already
/// exist), while permitting legitimate host symlinks at or above the trusted
/// base (such as `/var/tmp -> /data/tmp`).
fn open_or_create_build_dir(
    build_dir: &Path,
    effective_root: &Path,
    portage_tmpdir: Option<&Path>,
) -> io::Result<OwnedFd> {
    if build_dir
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "refusing parent traversal in build_dir",
        ));
    }
    let build_dir_norm = normalize_lexical(build_dir);
    let (mut cur_fd, rel) =
        open_trusted_build_dir_base(&build_dir_norm, effective_root, portage_tmpdir)?;
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let c_seg = path_to_cstring(Path::new(seg))?;
                cur_fd = open_or_create_subdir_nofollow(cur_fd.as_raw_fd(), &c_seg)?;
            }
            Component::CurDir => {}
            _ => {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    "unexpected non-normal component in build_dir",
                ));
            }
        }
    }
    Ok(cur_fd)
}

/// Opens `vdb` strictly confined inside `effective_root` by rejecting any
/// parent traversal (`..`) fail-closed with `PermissionDenied`, resolving `vdb`
/// through [`resolve_in_root_path`] (with `follow_final = false`, so absolute
/// paths escaping `effective_root` fail with `PermissionDenied` and
/// intermediate symlinks stay jailed inside `effective_root`), and then walking
/// every resolved segment below `effective_root` via `openat_dir_nofollow`
/// starting from `root_fd` so final symlinks and concurrent symlink swaps fail
/// closed with `ELOOP`.
fn open_vdb_dir_confined(effective_root: &Path, vdb: &Path) -> io::Result<Option<OwnedFd>> {
    if vdb.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("refusing parent traversal in vdb_dir '{}'", vdb.display()),
        ));
    }
    let root_norm = normalize_lexical(effective_root);
    let resolved = resolve_in_root_path(&root_norm, vdb, false)?;
    let rel = resolved.strip_prefix(&root_norm).map_err(|_| {
        io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "vdb_dir '{}' escapes root '{}'",
                vdb.display(),
                root_norm.display()
            ),
        )
    })?;
    let mut cur_fd = match open_dir_allow_root_symlink(&root_norm) {
        Ok(fd) => fd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => {
                let c_seg = path_to_cstring(Path::new(seg))?;
                cur_fd = match openat_dir_nofollow(cur_fd.as_raw_fd(), &c_seg) {
                    Ok(fd) => fd,
                    Err(e) => match classify_openat_err(cur_fd.as_raw_fd(), &c_seg, e) {
                        OpenDirErr::NotFound => return Ok(None),
                        OpenDirErr::Symlink => {
                            return Err(io::Error::from_raw_os_error(libc::ELOOP));
                        }
                        OpenDirErr::NotDir => {
                            return Err(io::Error::from_raw_os_error(libc::ENOTDIR));
                        }
                        OpenDirErr::Io(err) => return Err(err),
                    },
                };
            }
            Component::CurDir => {}
            _ => {
                return Err(io::Error::new(
                    ErrorKind::PermissionDenied,
                    format!(
                        "unexpected component in confined vdb_dir '{}'",
                        vdb.display()
                    ),
                ));
            }
        }
    }
    Ok(Some(cur_fd))
}

fn open_env_bz2_source(
    bdir_fd: RawFd,
    effective_root: &Path,
    vdb_dir: Option<&Path>,
    is_rm: bool,
) -> io::Result<Option<File>> {
    if !is_rm {
        match openat_dir_nofollow(bdir_fd, c"build-info") {
            Ok(bi_fd) => match openat_regular_nofollow(bi_fd.as_raw_fd(), c"environment.bz2") {
                Ok(file) => return Ok(Some(file)),
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            },
            Err(e) => match classify_openat_err(bdir_fd, c"build-info", e) {
                OpenDirErr::NotFound => {}
                OpenDirErr::Symlink => return Err(io::Error::from_raw_os_error(libc::ELOOP)),
                OpenDirErr::NotDir => return Err(io::Error::from_raw_os_error(libc::ENOTDIR)),
                OpenDirErr::Io(err) => return Err(err),
            },
        }
    }

    if let Some(vdb) = vdb_dir
        && let Some(vdb_fd) = open_vdb_dir_confined(effective_root, vdb)?
    {
        match openat_regular_nofollow(vdb_fd.as_raw_fd(), c"environment.bz2") {
            Ok(file) => return Ok(Some(file)),
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }

    Ok(None)
}

fn write_empty_regular_nofollow(dir_fd: RawFd, name: &CStr) -> io::Result<()> {
    let file = openat_nofollow(
        dir_fd,
        name,
        libc::O_WRONLY | libc::O_CREAT | libc::O_NONBLOCK,
        0o644,
    )?;
    let st = fstat_fd(file.as_raw_fd())?;
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || st.st_nlink != 1 {
        return Err(io::Error::from_raw_os_error(libc::EPERM));
    }
    file.set_len(0)?;
    apply_phase_perms(file.as_raw_fd(), 0o644)
}

fn extract_phase_environment_fds(
    bdir_fd: RawFd,
    temp_fd: RawFd,
    effective_root: &Path,
    vdb_dir: Option<&Path>,
    is_rm: bool,
    max_bytes: u64,
) -> io::Result<()> {
    match fstatat_nofollow(temp_fd, c"environment") {
        Ok(st) => {
            let ftype = st.st_mode & libc::S_IFMT;
            if ftype == libc::S_IFREG {
                if st.st_nlink != 1 {
                    return Err(io::Error::from_raw_os_error(libc::EPERM));
                }
                return Ok(());
            }
            let code = if ftype == libc::S_IFLNK {
                libc::ELOOP
            } else {
                libc::EPERM
            };
            return Err(io::Error::from_raw_os_error(code));
        }
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    let Some(src_file) = open_env_bz2_source(bdir_fd, effective_root, vdb_dir, is_rm)? else {
        return Ok(());
    };

    let max_compressed = max_compressed_env_bytes(max_bytes);
    let src_len = src_file.metadata()?.len();
    if src_len == 0 {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "environment.bz2 is empty",
        ));
    }
    if src_len > max_compressed {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!(
                "compressed environment.bz2 exceeds {max_compressed}-byte limit ({src_len} bytes)"
            ),
        ));
    }

    let mut dst = openat_nofollow(
        temp_fd,
        c"environment",
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NONBLOCK,
        0o644,
    )?;
    let mut env_guard = UnlinkOnDrop::new(temp_fd, c"environment");

    let compressed_over = || {
        io::Error::new(
            ErrorKind::InvalidData,
            format!("compressed environment.bz2 exceeds {max_compressed}-byte limit"),
        )
    };
    let take_cap = max_compressed.saturating_add(1);
    let mut dec = MultiBzDecoder::new(src_file.take(take_cap));
    let mut buf = vec![0u8; DECOMPRESS_BUF_SIZE];
    let mut total: u64 = 0;
    loop {
        match dec.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if dec.get_ref().limit() == 0 {
                    return Err(compressed_over());
                }
                total = total.saturating_add(n as u64);
                if total > max_bytes {
                    return Err(io::Error::new(
                        ErrorKind::InvalidData,
                        format!("environment.bz2 exceeds {max_bytes}-byte limit"),
                    ));
                }
                dst.write_all(&buf[..n])?;
            }
            Err(err) => {
                if dec.get_ref().limit() == 0 {
                    return Err(compressed_over());
                }
                return Err(err);
            }
        }
    }
    let remaining = dec.get_ref().limit();
    if remaining == 0 {
        return Err(compressed_over());
    }
    if remaining == take_cap {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            "environment.bz2 is empty",
        ));
    }

    dst.flush()?;
    apply_phase_perms(dst.as_raw_fd(), 0o644)?;
    drop(dst);
    write_empty_regular_nofollow(temp_fd, c"environment.raw")?;
    env_guard.disarm();
    Ok(())
}

#[cfg(test)]
#[path = "phase_env_tests.rs"]
mod tests;
