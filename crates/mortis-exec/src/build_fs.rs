//! Portage-build-specific filesystem helpers (`ensure_safe_log_dir`,
//! `sanitize_eprefix`, `validate_build_id`, `clean_build_dir_for_features`, and
//! `install_packdebug_tarball_nofollow`) layered on top of
//! [`mortis_store::sys::safe_fs`].

use std::fs::{self, DirBuilder, File, Permissions};
use std::io::{self, ErrorKind};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use mortis_store::sys::safe_fs::{
    current_euid, ensure_subdir_at_nofollow, mkdirat_mode, open_dir_at_writable, open_dir_nofollow,
    open_parent_and_leaf, open_regular_nofollow, openat_dir_nofollow, remove_entry_at_nofollow,
    remove_path_nofollow, renameat_raw, unlinkat_raw, validate_normal_rel_path,
    validate_single_normal_segment,
};

use crate::jobserver::lookup_portage_ids;

/// Ensures `dir` exists and is a safe, non-symlink, non-world-writable build
/// log directory owned by a trusted user (`S-03`).
pub(crate) fn ensure_safe_log_dir(dir: &Path) -> io::Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if let Some(parent) = dir.parent()
                && !parent.as_os_str().is_empty()
            {
                fs::create_dir_all(parent)?;
            }
            match DirBuilder::new().mode(0o700).create(dir) {
                Ok(()) => {
                    fs::set_permissions(dir, Permissions::from_mode(0o700))?;
                }
                Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
        }
        Err(e) => return Err(e),
    }

    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "refusing symlink or non-directory log dir: {}",
                dir.display()
            ),
        ));
    }
    let mode = meta.mode();
    if (mode & 0o002) != 0 {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("refusing world-writable log dir: {}", dir.display()),
        ));
    }
    let euid = current_euid();
    let portage_ids = lookup_portage_ids();
    let portage_uid = portage_ids.and_then(|(u, _)| u);
    let portage_gid = portage_ids.map(|(_, g)| g);
    if euid == 0 {
        if meta.uid() != 0 && Some(meta.uid()) != portage_uid {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "refusing log dir owned by untrusted uid {}: {}",
                    meta.uid(),
                    dir.display()
                ),
            ));
        }
        if (mode & 0o020) != 0 && meta.gid() != 0 && Some(meta.gid()) != portage_gid {
            return Err(io::Error::new(
                ErrorKind::PermissionDenied,
                format!(
                    "refusing group-writable log dir with untrusted gid {}: {}",
                    meta.gid(),
                    dir.display()
                ),
            ));
        }
    } else if meta.uid() != euid && meta.uid() != 0 && Some(meta.uid()) != portage_uid {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!(
                "refusing log dir owned by uid {}: {}",
                meta.uid(),
                dir.display()
            ),
        ));
    }
    Ok(())
}

/// Validates and normalizes `EPREFIX` to a relative path containing strictly
/// [`std::path::Component::Normal`] segments (empty when unprefixed) (`S-06`).
pub(crate) fn sanitize_eprefix(raw: &str) -> io::Result<PathBuf> {
    let trimmed = raw.trim().trim_matches('/');
    if trimmed.is_empty() {
        return Ok(PathBuf::new());
    }
    validate_normal_rel_path(Path::new(trimmed))
}

/// Validates `build-info/BUILD_ID`: empty -> `Ok(None)`, strictly ASCII digits
/// -> `Ok(Some(digits))`, anything else -> `Err(InvalidInput)` (`S-06`).
pub(crate) fn validate_build_id(raw: &str) -> io::Result<Option<String>> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("invalid build-info/BUILD_ID (must be ASCII digits): '{trimmed}'"),
        ));
    }
    Ok(Some(trimmed.to_owned()))
}

/// Cleans a Portage source `PORTAGE_BUILDDIR` honoring `FEATURES="keepwork"`
/// and `FEATURES="keeptemp"` (matching Portage 3.0.83
/// `phase-functions.sh::dyn_clean`) using fd-safe `openat`/`unlinkat` (`PAR-5`).
///
/// - Neither `keepwork` nor `keeptemp`: removes the entire `build_dir`.
/// - `keeptemp` only: preserves `${T}` (`temp/`) and removes `image/`,
///   `homedir/`, `empty/`, `distdir/`, `work/`, `build-info/`, `.ipc/`,
///   `files`, and phase stamp files.
/// - `keepwork` (implies keeping `${T}`): preserves `${T}`, `${WORKDIR}`
///   (`work/`), `build-info/`, `.ipc/`, `files`, and phase stamps while
///   removing `image/`, `homedir/`, `empty/`, `distdir/`, and `.installed`.
pub(crate) fn clean_build_dir_for_features(
    build_dir: &Path,
    keepwork: bool,
    keeptemp: bool,
) -> io::Result<()> {
    if !keepwork && !keeptemp {
        return remove_path_nofollow(build_dir);
    }
    let (parent_fd, leaf) = open_parent_and_leaf(build_dir)?;
    let bdir_fd = match open_dir_at_writable(parent_fd.as_raw_fd(), &leaf) {
        Ok(fd) => fd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let raw_fd = bdir_fd.as_raw_fd();

    for name in [c"image", c"homedir", c"empty", c"distdir", c".installed"] {
        let _ = remove_entry_at_nofollow(raw_fd, name);
    }

    if !keepwork {
        for name in [
            c"build-info",
            c".ipc",
            c"work",
            c"files",
            c".ebuild_changed",
            c".logid",
            c".pretended",
            c".setuped",
            c".unpacked",
            c".prepared",
            c".configured",
            c".compiled",
            c".tested",
            c".packaged",
            c".instprepped",
            c".die_hooks",
            c".exit_status",
            c".src_patches",
        ] {
            let _ = remove_entry_at_nofollow(raw_fd, name);
        }
    }

    drop(bdir_fd);
    // Remove `build_dir` itself only if it became completely empty (matches `dyn_clean`).
    let _ = unlinkat_raw(parent_fd.as_raw_fd(), &leaf, libc::AT_REMOVEDIR);
    Ok(())
}

/// Safely installs a `packdebug` tarball produced in a private `0700` staging
/// directory into `<ed_dir>/usr/lib/debug/.tarball/<cat>/<pn>/<tar_name>`
/// strictly via `openat(..., O_NOFOLLOW | O_DIRECTORY)`, `mkdirat`, and
/// `renameat` (with an `EXDEV` `O_CREAT | O_EXCL | O_NOFOLLOW` copy fallback),
/// refusing to overwrite an existing `.tarball` entry (`SEC-4`).
#[allow(unsafe_code)]
pub(crate) fn install_packdebug_tarball_nofollow(
    ed_dir: &Path,
    cat: &str,
    pn: &str,
    tar_name: &str,
    staged_tarfile: &Path,
) -> io::Result<()> {
    let c_cat = validate_single_normal_segment(cat)?;
    let c_pn = validate_single_normal_segment(pn)?;
    let c_tar = validate_single_normal_segment(tar_name)?;

    let ed_fd = open_dir_nofollow(ed_dir)?;
    let usr_fd = ensure_subdir_at_nofollow(ed_fd.as_raw_fd(), c"usr", 0o755)?;
    let lib_fd = ensure_subdir_at_nofollow(usr_fd.as_raw_fd(), c"lib", 0o755)?;
    let debug_fd = ensure_subdir_at_nofollow(lib_fd.as_raw_fd(), c"debug", 0o755)?;

    // Fail closed if `.tarball` already exists (directory, file, or symlink).
    if let Err(err) = mkdirat_mode(debug_fd.as_raw_fd(), c".tarball", 0o755) {
        return Err(if err.kind() == ErrorKind::AlreadyExists {
            io::Error::new(
                ErrorKind::AlreadyExists,
                format!(
                    "refusing to overwrite existing .tarball in {}",
                    ed_dir.display()
                ),
            )
        } else {
            err
        });
    }

    let result = (|| -> io::Result<()> {
        let tb_fd = openat_dir_nofollow(debug_fd.as_raw_fd(), c".tarball")?;
        let cat_fd = ensure_subdir_at_nofollow(tb_fd.as_raw_fd(), &c_cat, 0o755)?;
        let pn_fd = ensure_subdir_at_nofollow(cat_fd.as_raw_fd(), &c_pn, 0o755)?;

        let (stage_parent_fd, stage_leaf) = open_parent_and_leaf(staged_tarfile)?;
        match renameat_raw(
            stage_parent_fd.as_raw_fd(),
            &stage_leaf,
            pn_fd.as_raw_fd(),
            &c_tar,
        ) {
            Ok(()) => return Ok(()),
            Err(err) if err.raw_os_error() != Some(libc::EXDEV) => return Err(err),
            Err(_) => {}
        }
        // Cross-filesystem fallback: copy strictly into an `O_CREAT | O_EXCL | O_NOFOLLOW` fd.
        let mut src = open_regular_nofollow(staged_tarfile)?;
        // SAFETY: `pn_fd` is a verified `O_NOFOLLOW | O_DIRECTORY` fd and `c_tar` is valid.
        let raw_dst = unsafe {
            libc::openat(
                pn_fd.as_raw_fd(),
                c_tar.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                0o644,
            )
        };
        if raw_dst < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `raw_dst >= 0` is a freshly created regular file descriptor.
        let mut dst = File::from(unsafe { OwnedFd::from_raw_fd(raw_dst) });
        io::copy(&mut src, &mut dst)?;
        Ok(())
    })();

    if result.is_err() {
        let _ = remove_entry_at_nofollow(debug_fd.as_raw_fd(), c".tarball");
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn mk_tmp(tag: &str) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-buildfs-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn par5_clean_build_dir_for_features_honors_keepwork_and_keeptemp() {
        let base = mk_tmp("par5-clean");
        let seed = |name: &str| -> PathBuf {
            let bdir = base.join(name);
            for sub in [
                "image/usr/bin",
                "homedir",
                "empty",
                "distdir",
                "temp",
                "work/src",
                "build-info",
                ".ipc",
            ] {
                fs::create_dir_all(bdir.join(sub)).unwrap();
            }
            fs::write(bdir.join("image/usr/bin/app"), b"bin").unwrap();
            fs::write(bdir.join("temp/build.log"), b"log").unwrap();
            fs::write(bdir.join("work/src/main.c"), b"int main(){}").unwrap();
            fs::write(bdir.join("build-info/EAPI"), b"8\n").unwrap();
            for stamp in [".installed", ".unpacked", ".compiled", "files"] {
                fs::write(bdir.join(stamp), b"").unwrap();
            }
            bdir
        };

        // 1. Neither `keepwork` nor `keeptemp`: entire build_dir removed.
        let b_full = seed("full");
        clean_build_dir_for_features(&b_full, false, false).unwrap();
        assert!(!b_full.exists());

        // 2. `keeptemp` only: preserves `temp/`, removes `image/`, `work/`, `build-info/`, stamps.
        let b_temp = seed("keeptemp");
        clean_build_dir_for_features(&b_temp, false, true).unwrap();
        assert!(b_temp.join("temp/build.log").is_file());
        for gone in [
            "image",
            "homedir",
            "empty",
            "distdir",
            "work",
            "build-info",
            ".ipc",
            "files",
            ".installed",
            ".unpacked",
            ".compiled",
        ] {
            assert!(!b_temp.join(gone).exists(), "keeptemp must remove {gone}");
        }

        // 3. `keepwork`: preserves `temp/`, `work/`, `build-info/`, `.ipc/`, `files`, and phase stamps;
        //    removes `image/`, `homedir/`, `empty/`, `distdir/`, `.installed`.
        let b_work = seed("keepwork");
        clean_build_dir_for_features(&b_work, true, false).unwrap();
        assert!(b_work.join("temp/build.log").is_file());
        assert!(b_work.join("work/src/main.c").is_file());
        assert!(b_work.join("build-info/EAPI").is_file());
        assert!(b_work.join(".unpacked").is_file());
        assert!(b_work.join(".compiled").is_file());
        for gone in ["image", "homedir", "empty", "distdir", ".installed"] {
            assert!(!b_work.join(gone).exists(), "keepwork must remove {gone}");
        }

        let _ = fs::remove_dir_all(&base);
    }
}
