//! Pure-Rust phase `PORTAGE_BUILDDIR` staging, bounded `environment.bz2`
//! decompression, and RAII cleanup for `merge_helper.py`'s `run-phase` RPC
//! (`SEC-2`).
//!
//! Replaces the legacy Python `_extract_phase_environment` and temporary
//! `build_dir` lifecycle with `mortis_store::sys::safe_fs` (`O_NOFOLLOW`,
//! `O_DIRECTORY`, `O_NONBLOCK`, `S_ISREG`, `nlink == 1`) + `bzip2`, enforcing
//! a hard [`MAX_ENV_BYTES`] decompression cap before exceeding the limit and
//! removing temporary staging directories on drop (even on RPC error, timeout,
//! or async cancellation).

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::path::{Component, Path, PathBuf};

use bzip2::read::MultiBzDecoder;
use mortis_store::sys::safe_fs::{
    create_private_temp_dir, ensure_subdir_at_nofollow, fchmod_fd, fchown_fd, fstat_fd,
    fstatat_nofollow, is_effective_root, open_dir_nofollow, openat_dir_nofollow, openat_nofollow,
    openat_regular_nofollow, path_to_cstring, remove_path_nofollow, unlinkat_entry,
};

use crate::jobserver::lookup_portage_ids;

/// Hard upper bound on decompressed `environment.bz2` bytes (64 MiB, `SEC-2`).
pub(crate) const MAX_ENV_BYTES: u64 = 64 * 1024 * 1024;

const DECOMPRESS_BUF_SIZE: usize = 64 * 1024;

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

/// Prepares `PORTAGE_BUILDDIR` and extracts `environment.bz2` (if present and
/// `temp/environment` is absent) into `<build_dir>/temp/environment` plus an
/// empty `<build_dir>/temp/environment.raw` marker (`SEC-2`).
///
/// When `build_dir` is `None`, creates an isolated private temporary tree
/// nested two levels deep (`<temp_root>/stage/pkg`) so Portage's
/// `prepare_build_dirs` (which adjusts permissions on `dirname` and
/// `dirname(dirname)` of `PORTAGE_BUILDDIR`) stays strictly inside our private
/// temp root and never touches `/tmp`.
pub(crate) fn stage_phase_build_dir(
    build_dir: Option<&Path>,
    vdb_dir: Option<&Path>,
    is_rm: bool,
) -> io::Result<StagedPhaseBuildDir> {
    stage_phase_build_dir_with_limit(build_dir, vdb_dir, is_rm, MAX_ENV_BYTES)
}

/// Same as [`stage_phase_build_dir`] with a caller-specified byte cap (used by
/// decompression-bomb unit tests).
pub(crate) fn stage_phase_build_dir_with_limit(
    build_dir: Option<&Path>,
    vdb_dir: Option<&Path>,
    is_rm: bool,
    max_bytes: u64,
) -> io::Result<StagedPhaseBuildDir> {
    let staged = match build_dir {
        Some(dir) => StagedPhaseBuildDir {
            build_dir: dir.to_path_buf(),
            owned_temp_root: None,
        },
        None => create_temp_phase_build_dir()?,
    };

    let bdir_fd = open_or_create_build_dir(&staged.build_dir)?;
    let temp_fd = ensure_temp_subdir(bdir_fd.as_raw_fd())?;
    extract_phase_environment_fds(
        bdir_fd.as_raw_fd(),
        temp_fd.as_raw_fd(),
        vdb_dir,
        is_rm,
        max_bytes,
    )?;
    Ok(staged)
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

fn ensure_temp_subdir(bdir_fd: RawFd) -> io::Result<OwnedFd> {
    match openat_dir_nofollow(bdir_fd, c"temp") {
        Ok(fd) => Ok(fd),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            let fd = ensure_subdir_at_nofollow(bdir_fd, c"temp", 0o755)?;
            apply_phase_perms(fd.as_raw_fd(), 0o755)?;
            Ok(fd)
        }
        Err(e) => Err(e),
    }
}

fn create_temp_phase_build_dir() -> io::Result<StagedPhaseBuildDir> {
    let temp_root = create_private_temp_dir("mortis-phase")?;
    let staged = StagedPhaseBuildDir {
        build_dir: temp_root.join("stage").join("pkg"),
        owned_temp_root: Some(temp_root.clone()),
    };
    let root_fd = open_dir_nofollow(&temp_root)?;
    let stage_fd = ensure_subdir_at_nofollow(root_fd.as_raw_fd(), c"stage", 0o755)?;
    let pkg_fd = ensure_subdir_at_nofollow(stage_fd.as_raw_fd(), c"pkg", 0o755)?;
    let temp_fd = ensure_subdir_at_nofollow(pkg_fd.as_raw_fd(), c"temp", 0o755)?;

    if is_effective_root()
        && let Some((Some(uid), gid)) = lookup_portage_ids()
    {
        // Match Portage's `apply_secpass_permissions` strictly via open fds so
        // `FEATURES=userpriv` phases (`pkg_pretend`) can traverse & write `${T}`.
        for fd in [
            root_fd.as_raw_fd(),
            stage_fd.as_raw_fd(),
            pkg_fd.as_raw_fd(),
            temp_fd.as_raw_fd(),
        ] {
            let _ = fchown_fd(fd, uid, gid);
            let _ = fchmod_fd(fd, 0o755);
        }
    }

    Ok(staged)
}

fn open_or_create_build_dir(build_dir: &Path) -> io::Result<OwnedFd> {
    if build_dir
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            "refusing parent traversal in build_dir",
        ));
    }
    match open_dir_nofollow(build_dir) {
        Ok(fd) => Ok(fd),
        Err(e) if e.kind() == ErrorKind::NotFound => create_dir_chain_nofollow(build_dir),
        Err(e) => Err(e),
    }
}

/// Walks up to the deepest existing ancestor via `open_dir_nofollow` (failing
/// closed with `ELOOP` on any symlink ancestor) and creates missing trailing
/// components strictly with `O_NOFOLLOW | O_DIRECTORY`.
fn create_dir_chain_nofollow(path: &Path) -> io::Result<OwnedFd> {
    let mut missing: Vec<CString> = Vec::new();
    let mut cur = path;
    loop {
        match open_dir_nofollow(cur) {
            Ok(mut fd) => {
                for comp in missing.into_iter().rev() {
                    fd = ensure_subdir_at_nofollow(fd.as_raw_fd(), &comp, 0o755)?;
                    apply_phase_perms(fd.as_raw_fd(), 0o755)?;
                }
                return Ok(fd);
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                let Some(name) = cur.file_name() else {
                    return Err(e);
                };
                missing.push(path_to_cstring(Path::new(name))?);
                let Some(parent) = cur.parent() else {
                    return Err(e);
                };
                cur = if parent.as_os_str().is_empty() {
                    Path::new(".")
                } else {
                    parent
                };
            }
            Err(e) => return Err(e),
        }
    }
}

fn open_env_bz2_source(
    bdir_fd: RawFd,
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
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }

    if let Some(vdb) = vdb_dir {
        match open_dir_nofollow(vdb) {
            Ok(vdb_fd) => match openat_regular_nofollow(vdb_fd.as_raw_fd(), c"environment.bz2") {
                Ok(file) => return Ok(Some(file)),
                Err(e) if e.kind() == ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            },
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

    let Some(src_file) = open_env_bz2_source(bdir_fd, vdb_dir, is_rm)? else {
        return Ok(());
    };

    let dst_file = openat_nofollow(
        temp_fd,
        c"environment",
        libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NONBLOCK,
        0o644,
    )?;

    let res = (|| -> io::Result<()> {
        let mut dst = dst_file;
        let mut dec = MultiBzDecoder::new(src_file);
        let mut buf = vec![0u8; DECOMPRESS_BUF_SIZE];
        let mut total: u64 = 0;
        loop {
            let n = dec.read(&mut buf)?;
            if n == 0 {
                break;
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
        dst.flush()?;
        apply_phase_perms(dst.as_raw_fd(), 0o644)?;
        drop(dst);
        write_empty_regular_nofollow(temp_fd, c"environment.raw")?;
        Ok(())
    })();

    if res.is_err() {
        let _ = unlinkat_entry(temp_fd, c"environment", false);
    }
    res
}

#[cfg(test)]
#[path = "phase_env_tests.rs"]
mod tests;
