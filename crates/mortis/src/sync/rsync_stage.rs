//! Syscall-hardened staging, dirfd-pinned excluded-subtree relocation
//! (`openat(..., O_RDONLY|O_DIRECTORY|O_NOFOLLOW)`, `mkdirat`, `fstatat`,
//! `renameat` / `renameat2(RENAME_NOREPLACE)`), and atomic directory swap for
//! MetaManifest-verified direct `rsync` syncs (SEC-8).

use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};

use mortis_store::sys::safe_fs::{
    OpenDirErr, classify_openat_err, dup_cloexec, fchown_fd, fstat_fd, fstatat_nofollow,
    is_effective_root, mkdirat_mode, open_dir_nofollow, openat_dir_nofollow, renameat_noreplace,
    renameat_raw, try_rename_exchange,
};

use super::proc::TempDirGuard;
use super::rsync::RsyncExcludePlan;

/// Opaque dirfd-pinned record of an excluded entry relocated from `target`
/// into `staged_dir`, enabling TOCTOU-free `renameat` rollback on swap error.
#[derive(Debug)]
pub(super) struct RelocatedExclude {
    src_parent: OwnedFd,
    dst_parent: OwnedFd,
    leaf: CString,
}

fn seg_to_cstring(seg: &std::ffi::OsStr) -> Result<CString, String> {
    CString::new(seg.as_bytes()).map_err(|_| "NUL byte in excluded entry path".to_owned())
}

pub(super) fn can_stage_replace_existing(
    location: &Path,
    parent: &Path,
    exclude_plan: &RsyncExcludePlan,
) -> bool {
    if exclude_plan.unsafe_to_stage {
        return false;
    }
    let Ok(parent_meta) = fs::symlink_metadata(parent) else {
        return false;
    };
    let Ok(loc_fd) = open_dir_nofollow(location) else {
        return false;
    };
    let Ok(loc_st) = fstat_fd(loc_fd.as_raw_fd()) else {
        return false;
    };
    if loc_st.st_dev != parent_meta.dev() {
        return false;
    }
    // Every existing excluded entry that must be relocated into the staging
    // directory must reside on the same filesystem without traversing symlinks
    // (not a nested mountpoint that would fail `renameat` with `EXDEV`/`EBUSY`).
    for rel in &exclude_plan.preserve_roots {
        let mut segs = Vec::new();
        for comp in rel.components() {
            match comp {
                Component::Normal(s) => match seg_to_cstring(s) {
                    Ok(c) => segs.push(c),
                    Err(_) => return false,
                },
                _ => return false,
            }
        }
        if segs.is_empty() {
            continue;
        }
        let mut cur_owned: Option<OwnedFd> = None;
        let mut missing = false;
        for seg in &segs[..segs.len() - 1] {
            let cur_fd = cur_owned
                .as_ref()
                .map_or(loc_fd.as_raw_fd(), AsRawFd::as_raw_fd);
            match openat_dir_nofollow(cur_fd, seg) {
                Ok(next) => cur_owned = Some(next),
                Err(e) => match classify_openat_err(cur_fd, seg, e) {
                    OpenDirErr::NotFound | OpenDirErr::NotDir => {
                        missing = true;
                        break;
                    }
                    OpenDirErr::Symlink | OpenDirErr::Io(_) => return false,
                },
            }
        }
        if missing {
            continue;
        }
        let leaf_dir = cur_owned
            .as_ref()
            .map_or(loc_fd.as_raw_fd(), AsRawFd::as_raw_fd);
        match fstatat_nofollow(leaf_dir, &segs[segs.len() - 1]) {
            Ok(st) if st.st_dev != parent_meta.dev() => return false,
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(_) => return false,
        }
    }
    true
}

pub(super) fn staged_tree_changed(old_dir: &Path, staged_dir: &Path) -> bool {
    for rel in ["Manifest", "Manifest.gz", "metadata/timestamp.chk"] {
        let a = fs::read(old_dir.join(rel)).ok();
        let b = fs::read(staged_dir.join(rel)).ok();
        if a != b {
            return true;
        }
    }
    false
}

fn rollback_relocated_excludes(relocated: &[RelocatedExclude]) {
    for item in relocated.iter().rev() {
        let _ = renameat_raw(
            item.dst_parent.as_raw_fd(),
            &item.leaf,
            item.src_parent.as_raw_fd(),
            &item.leaf,
        );
    }
}

/// TOCTOU-free relocation of preserved excluded subtrees (`distfiles`, `local`,
/// `packages`, and anchored `--exclude=/...`) from `target` into `staged_dir`
/// using strictly dirfd-pinned `openat(..., O_RDONLY|O_DIRECTORY|O_NOFOLLOW)`,
/// `mkdirat`, `fstatat(..., AT_SYMLINK_NOFOLLOW)`, and `renameat` (SEC-8).
pub(super) fn relocate_excluded_entries(
    target: &Path,
    staged_dir: &Path,
    preserve_roots: &[PathBuf],
) -> Result<Vec<RelocatedExclude>, String> {
    let open_root = |dir: &Path, label: &str| -> Result<OwnedFd, String> {
        open_dir_nofollow(dir).map_err(|e| {
            if matches!(e.raw_os_error(), Some(libc::ELOOP | libc::ENOTDIR)) {
                format!(
                    "refusing excluded relocation: {label} {} is not a real directory",
                    dir.display()
                )
            } else {
                format!("cannot inspect {label} {}: {e}", dir.display())
            }
        })
    };
    let target_fd = open_root(target, "target")?;
    let staged_fd = open_root(staged_dir, "staging directory")?;
    let staged_stat = fstat_fd(staged_fd.as_raw_fd()).map_err(|e| {
        format!(
            "cannot inspect staging directory {}: {e}",
            staged_dir.display()
        )
    })?;
    let chown_new_dirs = is_effective_root() && staged_stat.st_uid != 0;

    let mut relocated: Vec<RelocatedExclude> = Vec::new();
    for rel in preserve_roots {
        let mut comps: Vec<(&std::ffi::OsStr, CString)> = Vec::new();
        for comp in rel.components() {
            match comp {
                Component::Normal(seg) => {
                    let c_seg = match seg_to_cstring(seg) {
                        Ok(c) => c,
                        Err(err) => {
                            rollback_relocated_excludes(&relocated);
                            return Err(format!("{err}: {}", rel.display()));
                        }
                    };
                    comps.push((seg, c_seg));
                }
                _ => {
                    rollback_relocated_excludes(&relocated);
                    return Err(format!(
                        "refusing non-relative excluded entry path: {}",
                        rel.display()
                    ));
                }
            }
        }
        if comps.is_empty() {
            continue;
        }
        let parents = &comps[..comps.len() - 1];
        let (leaf_os, leaf_c) = &comps[comps.len() - 1];

        // Walk intermediate components inside `target_fd` via `openat(..., O_NOFOLLOW)`.
        let mut src_cur_path = target.to_path_buf();
        let mut src_parent_owned: Option<OwnedFd> = None;
        let mut missing_src = false;
        for (seg_os, seg_c) in parents {
            src_cur_path.push(seg_os);
            let cur_fd = src_parent_owned
                .as_ref()
                .map_or(target_fd.as_raw_fd(), AsRawFd::as_raw_fd);
            match openat_dir_nofollow(cur_fd, seg_c) {
                Ok(next) => src_parent_owned = Some(next),
                Err(e) => match classify_openat_err(cur_fd, seg_c, e) {
                    OpenDirErr::Symlink => {
                        rollback_relocated_excludes(&relocated);
                        return Err(format!(
                            "refusing to traverse symlink component {} while preserving excluded entries",
                            src_cur_path.display()
                        ));
                    }
                    OpenDirErr::NotDir | OpenDirErr::NotFound => {
                        missing_src = true;
                        break;
                    }
                    OpenDirErr::Io(io_err) => {
                        rollback_relocated_excludes(&relocated);
                        return Err(format!(
                            "cannot inspect excluded entry ancestor {}: {io_err}",
                            src_cur_path.display()
                        ));
                    }
                },
            }
        }
        if missing_src {
            continue;
        }
        let src_parent_fd = src_parent_owned
            .as_ref()
            .map_or(target_fd.as_raw_fd(), AsRawFd::as_raw_fd);
        let src_leaf_path = src_cur_path.join(leaf_os);
        match fstatat_nofollow(src_parent_fd, leaf_c) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                rollback_relocated_excludes(&relocated);
                return Err(format!(
                    "cannot inspect excluded entry {}: {e}",
                    src_leaf_path.display()
                ));
            }
        }

        // Walk and materialize intermediate components inside `staged_fd` via
        // `openat(..., O_NOFOLLOW)` + `mkdirat`, never traversing symlinks.
        let mut dst_cur_path = staged_dir.to_path_buf();
        let mut dst_parent_owned: Option<OwnedFd> = None;
        for (seg_os, seg_c) in parents {
            dst_cur_path.push(seg_os);
            let cur_fd = dst_parent_owned
                .as_ref()
                .map_or(staged_fd.as_raw_fd(), AsRawFd::as_raw_fd);
            match openat_dir_nofollow(cur_fd, seg_c) {
                Ok(next) => dst_parent_owned = Some(next),
                Err(e) => match classify_openat_err(cur_fd, seg_c, e) {
                    OpenDirErr::Symlink => {
                        rollback_relocated_excludes(&relocated);
                        return Err(format!(
                            "refusing to traverse symlink component {} in staging tree",
                            dst_cur_path.display()
                        ));
                    }
                    OpenDirErr::NotDir => {
                        rollback_relocated_excludes(&relocated);
                        return Err(format!(
                            "cannot create parent for preserved entry {}: {} is not a directory",
                            rel.display(),
                            dst_cur_path.display()
                        ));
                    }
                    OpenDirErr::NotFound => {
                        let created = match mkdirat_mode(cur_fd, seg_c, 0o755) {
                            Ok(()) => true,
                            Err(me) if me.kind() == io::ErrorKind::AlreadyExists => false,
                            Err(me) => {
                                rollback_relocated_excludes(&relocated);
                                return Err(format!(
                                    "cannot create parent for preserved entry {}: {me}",
                                    dst_cur_path.display()
                                ));
                            }
                        };
                        match openat_dir_nofollow(cur_fd, seg_c) {
                            Ok(next) => {
                                if created
                                    && chown_new_dirs
                                    && fstat_fd(next.as_raw_fd()).is_ok_and(|st| st.st_uid == 0)
                                {
                                    let _ = fchown_fd(
                                        next.as_raw_fd(),
                                        staged_stat.st_uid,
                                        staged_stat.st_gid,
                                    );
                                }
                                dst_parent_owned = Some(next);
                            }
                            Err(oe) => {
                                let msg = match classify_openat_err(cur_fd, seg_c, oe) {
                                    OpenDirErr::Symlink => format!(
                                        "refusing to traverse symlink component {} in staging tree",
                                        dst_cur_path.display()
                                    ),
                                    OpenDirErr::NotDir => format!(
                                        "cannot create parent for preserved entry {}: {} is not a directory",
                                        rel.display(),
                                        dst_cur_path.display()
                                    ),
                                    OpenDirErr::NotFound => format!(
                                        "staging parent {} vanished during creation",
                                        dst_cur_path.display()
                                    ),
                                    OpenDirErr::Io(io_err) => format!(
                                        "cannot open created staging parent {}: {io_err}",
                                        dst_cur_path.display()
                                    ),
                                };
                                rollback_relocated_excludes(&relocated);
                                return Err(msg);
                            }
                        }
                    }
                    OpenDirErr::Io(io_err) => {
                        rollback_relocated_excludes(&relocated);
                        return Err(format!(
                            "cannot inspect staging parent {}: {io_err}",
                            dst_cur_path.display()
                        ));
                    }
                },
            }
        }
        let dst_parent_fd = dst_parent_owned
            .as_ref()
            .map_or(staged_fd.as_raw_fd(), AsRawFd::as_raw_fd);
        match fstatat_nofollow(dst_parent_fd, leaf_c) {
            Ok(_) => {
                // Upstream tree already provides this path (e.g. via `--exclude=!`).
                continue;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                rollback_relocated_excludes(&relocated);
                return Err(format!(
                    "cannot inspect staging destination {}: {e}",
                    dst_cur_path.join(leaf_os).display()
                ));
            }
        }

        // Pin owned fds for TOCTOU-free rollback before executing `renameat`.
        let owned_src = match src_parent_owned {
            Some(fd) => fd,
            None => match dup_cloexec(target_fd.as_raw_fd()) {
                Ok(fd) => fd,
                Err(e) => {
                    rollback_relocated_excludes(&relocated);
                    return Err(format!(
                        "cannot duplicate target dirfd for {}: {e}",
                        src_leaf_path.display()
                    ));
                }
            },
        };
        let owned_dst = match dst_parent_owned {
            Some(fd) => fd,
            None => match dup_cloexec(staged_fd.as_raw_fd()) {
                Ok(fd) => fd,
                Err(e) => {
                    rollback_relocated_excludes(&relocated);
                    return Err(format!(
                        "cannot duplicate staging dirfd for {}: {e}",
                        dst_cur_path.join(leaf_os).display()
                    ));
                }
            },
        };

        match renameat_noreplace(owned_src.as_raw_fd(), leaf_c, owned_dst.as_raw_fd(), leaf_c) {
            Ok(true) => {
                relocated.push(RelocatedExclude {
                    src_parent: owned_src,
                    dst_parent: owned_dst,
                    leaf: leaf_c.clone(),
                });
            }
            Ok(false) => {
                // Concurrent destination appearance; leave source intact.
                continue;
            }
            Err(e) => {
                rollback_relocated_excludes(&relocated);
                return Err(format!(
                    "cannot preserve excluded entry {} across staged rsync swap: {e}",
                    src_leaf_path.display()
                ));
            }
        }
    }
    Ok(relocated)
}

pub(super) fn swap_staged_dir_into_place(
    staged: &mut TempDirGuard,
    target: &Path,
    parent: &Path,
    tag: &str,
    preserve_roots: &[PathBuf],
) -> Result<(), String> {
    if !target.exists() {
        fs::rename(staged.path(), target).map_err(|e| {
            format!(
                "cannot move verified rsync tree into {}: {e}",
                target.display()
            )
        })?;
        staged.disarm();
        return Ok(());
    }

    // Relocate preserved excluded subtrees (`distfiles`, `local`, `packages`,
    // and anchored `--exclude=/...` entries) into the verified staging tree
    // AFTER MetaManifest verification and BEFORE swapping so they survive
    // atomically and are rolled back cleanly on any swap failure.
    let relocated = relocate_excluded_entries(target, staged.path(), preserve_roots)?;

    // Prefer Linux `renameat2(RENAME_EXCHANGE)` so `target` never briefly
    // disappears (`ENOENT` gap). On success, `staged.path()` holds the old
    // tree and remains armed so `TempDirGuard::drop` cleans it up.
    match try_rename_exchange(staged.path(), target) {
        Ok(true) => return Ok(()),
        Ok(false) => {}
        Err(e) => {
            rollback_relocated_excludes(&relocated);
            return Err(format!(
                "cannot atomically swap verified rsync tree into {}: {e}",
                target.display()
            ));
        }
    }

    let mut backup = match TempDirGuard::create_in_with_mode(parent, &format!("old-{tag}"), 0o700) {
        Ok(guard) => guard,
        Err(e) => {
            rollback_relocated_excludes(&relocated);
            return Err(format!(
                "cannot allocate swap directory under {}: {e}",
                parent.display()
            ));
        }
    };
    let backup_path = backup.path().to_path_buf();
    let _ = fs::remove_dir(&backup_path);

    if let Err(e) = fs::rename(target, &backup_path) {
        backup.disarm();
        rollback_relocated_excludes(&relocated);
        return Err(format!(
            "cannot replace existing repository directory {}: {e}",
            target.display()
        ));
    }
    if let Err(e) = fs::rename(staged.path(), target) {
        let _ = fs::rename(&backup_path, target);
        backup.disarm();
        rollback_relocated_excludes(&relocated);
        return Err(format!(
            "cannot activate verified rsync tree at {}: {e}",
            target.display()
        ));
    }
    staged.disarm();
    // `backup` drops here and removes the previous tree cleanly (excluded
    // entries were already moved into `target`).
    Ok(())
}
