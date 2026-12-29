//! Secure file/node placement, attribute/xattr sequencing, and temporary file
//! staging helpers shared by [`crate::fs_ops`].

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File, Metadata, OpenOptions, Permissions};
use std::io::{self, ErrorKind};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_kernel::{EffectKey, Journal};

use crate::sys_unix::{
    copy_file_sparse, fchown_best_effort, lchown_best_effort, mknod_dev, partition_xattrs,
    random_u64, read_xattrs, set_times_fd, set_times_nofollow, set_xattr_entries,
    set_xattr_entries_fd, split_user_xattrs,
};
use crate::{MergeConfig, MergeError};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
const TEMP_CREATE_ATTEMPTS: usize = 16;

pub(super) type LeafAttr<'a> = (
    &'a Path,
    &'a Metadata,
    Option<&'a BTreeMap<String, Vec<u8>>>,
);

pub(super) fn copy_to_secure_temp(
    src: &Path,
    dest: &Path,
    meta: &Metadata,
    extra_xattrs: Option<&BTreeMap<String, Vec<u8>>>,
    config: &MergeConfig,
    copy_buf: &mut [u8],
    notices: &mut Vec<String>,
) -> Result<(PathBuf, Journal), MergeError> {
    let mut r = File::open(src).map_err(|e| io_err(src, e))?;
    let (tmp, mut w) = retry_temp_sibling(dest, "file", |tmp| {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(tmp)
            .map_err(|e| io_err(tmp, e))
    })?;
    let journal = temp_file_journal(&tmp);

    copy_file_sparse(&mut r, src, &mut w, &tmp, copy_buf)?;

    // Apply ownership -> `user.*` xattrs (while fd mode is `0600` writable) ->
    // final mode (after chown to keep SUID/SGID) -> non-`user.*` xattrs
    // (`security.capability`, POSIX ACLs after chmod) -> timestamps BEFORE `rename`.
    fchown_best_effort(&w, &tmp, meta.uid(), meta.gid())?;
    let (user_xattrs, post_xattrs) = partition_xattrs(
        src,
        extra_xattrs,
        config.features.xattr,
        &config.xattr_exclude,
    );
    if !user_xattrs.is_empty() {
        set_xattr_entries_fd(&w, &tmp, &user_xattrs, &config.xattr_exclude, notices)?;
    }
    w.set_permissions(Permissions::from_mode(meta.mode() & 0o7777))
        .map_err(|e| io_err(&tmp, e))?;
    if !post_xattrs.is_empty() {
        set_xattr_entries_fd(&w, &tmp, &post_xattrs, &config.xattr_exclude, notices)?;
    }
    set_times_fd(&w, &tmp, meta)?;
    drop(w);
    Ok((tmp, journal))
}

pub(super) fn retry_temp_sibling<T>(
    dest: &Path,
    label: &str,
    mut create: impl FnMut(&Path) -> Result<T, MergeError>,
) -> Result<(PathBuf, T), MergeError> {
    for _ in 0..TEMP_CREATE_ATTEMPTS {
        let tmp = alloc_temp_sibling(dest);
        match create(&tmp) {
            Ok(val) => return Ok((tmp, val)),
            Err(MergeError::Io { ref source, .. }) if source.kind() == ErrorKind::AlreadyExists => {
            }
            Err(e) => return Err(e),
        }
    }
    let msg = format!("exhausted unique temp {label} attempts");
    Err(io_err(dest, io::Error::new(ErrorKind::AlreadyExists, msg)))
}

/// Installs a special node (FIFO or device node) atomically when `dest` does
/// not already exist (matching live Portage `vartree.py`, never disrupting live
/// FIFOs or device nodes).
pub(super) fn install_special_node(
    (src, meta, extra_xattrs): LeafAttr<'_>,
    dest: &Path,
    config: &MergeConfig,
    notices: &mut Vec<String>,
    label: &str,
    create: impl FnMut(&Path) -> Result<(), MergeError>,
) -> Result<(), MergeError> {
    if fs::symlink_metadata(dest).is_ok() {
        return Ok(());
    }
    let (tmp, ()) = retry_temp_sibling(dest, label, create)?;
    let journal = temp_file_journal(&tmp);
    apply_attrs(src, &tmp, meta, extra_xattrs, config, notices)?;
    set_times_nofollow(&tmp, meta)?;
    fs::rename(&tmp, dest).map_err(|e| io_err(dest, e))?;
    let _ = journal.commit();
    Ok(())
}

pub(super) fn install_device(
    leaf @ (src, meta, _): LeafAttr<'_>,
    dest: &Path,
    config: &MergeConfig,
    notices: &mut Vec<String>,
) -> Result<(), MergeError> {
    if fs::symlink_metadata(dest).is_ok() {
        return Ok(());
    }
    if is_same_fs(dest, meta) && fs::rename(src, dest).is_ok() {
        set_times_nofollow(dest, meta)?;
        return Ok(());
    }
    install_special_node(leaf, dest, config, notices, "device", |p| {
        mknod_dev(p, meta.mode(), meta.rdev())
    })
}

pub(super) fn install_symlink(
    src: &Path,
    dest: &Path,
    target: &Path,
    meta: &Metadata,
    extra_xattrs: Option<&BTreeMap<String, Vec<u8>>>,
    config: &MergeConfig,
    notices: &mut Vec<String>,
) -> Result<i64, MergeError> {
    let (tmp, ()) = retry_temp_sibling(dest, "symlink", |cand| {
        symlink(target, cand).map_err(|e| io_err(cand, e))
    })?;
    let journal = temp_file_journal(&tmp);
    lchown_best_effort(&tmp, meta.uid(), meta.gid())?;
    if config.features.xattr {
        let mut combined = extra_xattrs.cloned().unwrap_or_default();
        combined.extend(read_xattrs(src, &config.xattr_exclude));
        if !combined.is_empty() {
            set_xattr_entries(&tmp, &combined, &config.xattr_exclude, notices)?;
        }
    }
    set_times_nofollow(&tmp, meta)?;
    fs::rename(&tmp, dest).map_err(|e| io_err(dest, e))?;
    let _ = journal.commit();
    Ok(read_mtime_sec(dest, meta))
}

/// Applies only missing PAX xattrs (and mode if changed) directly on `path`
/// prior to same-FS `rename`. Intentionally skips `lchown` because `path`
/// already owns `meta.uid()`/`meta.gid()` and Linux `lchown(2)` strips
/// `security.capability` (e.g. set by `pkg_preinst` / `fcaps.eclass`).
pub(super) fn apply_attrs_inplace(
    path: &Path,
    meta: &Metadata,
    extra_xattrs: Option<&BTreeMap<String, Vec<u8>>>,
    cfg: &MergeConfig,
    notices: &mut Vec<String>,
) -> Result<(), MergeError> {
    let target_mode = meta.mode() & 0o7777;
    let mut mode_now = fs::symlink_metadata(path)
        .map_err(|e| io_err(path, e))?
        .mode()
        & 0o7777;
    let (missing_user, missing_post) = if cfg.features.xattr
        && let Some(attrs) = extra_xattrs
    {
        let live = read_xattrs(path, &cfg.xattr_exclude);
        split_user_xattrs(
            attrs
                .iter()
                .filter(|(k, _)| !live.contains_key(k.as_str()))
                .map(|(k, v)| (k.clone(), v.clone())),
        )
    } else {
        (BTreeMap::new(), BTreeMap::new())
    };
    if !missing_user.is_empty() {
        if (mode_now & 0o200) == 0 {
            fs::set_permissions(path, Permissions::from_mode(mode_now | 0o200))
                .map_err(|e| io_err(path, e))?;
            mode_now |= 0o200;
        }
        set_xattr_entries(path, &missing_user, &cfg.xattr_exclude, notices)?;
    }
    if mode_now != target_mode {
        fs::set_permissions(path, Permissions::from_mode(target_mode))
            .map_err(|e| io_err(path, e))?;
    }
    if !missing_post.is_empty() {
        set_xattr_entries(path, &missing_post, &cfg.xattr_exclude, notices)?;
    }
    Ok(())
}

/// Applies `lchown` -> `user.*` xattrs -> `chmod` (strictly after `chown` to
/// keep SUID/SGID, and before `system.posix_acl_*`/`security.*`) -> remaining
/// xattrs, with live `src` xattrs taking precedence over stale PAX xattrs.
pub(super) fn apply_attrs(
    src: &Path,
    dest: &Path,
    meta: &Metadata,
    extra_xattrs: Option<&BTreeMap<String, Vec<u8>>>,
    cfg: &MergeConfig,
    notices: &mut Vec<String>,
) -> Result<(), MergeError> {
    lchown_best_effort(dest, meta.uid(), meta.gid())?;
    let (user_xattrs, post_xattrs) =
        partition_xattrs(src, extra_xattrs, cfg.features.xattr, &cfg.xattr_exclude);
    if !user_xattrs.is_empty() {
        set_xattr_entries(dest, &user_xattrs, &cfg.xattr_exclude, notices)?;
    }
    fs::set_permissions(dest, Permissions::from_mode(meta.mode() & 0o7777))
        .map_err(|e| io_err(dest, e))?;
    if !post_xattrs.is_empty() {
        set_xattr_entries(dest, &post_xattrs, &cfg.xattr_exclude, notices)?;
    }
    Ok(())
}

/// Immediately applies `lchown`, `user.*` xattrs, and writable target mode
/// `((meta.mode() & 0o7777) | 0o200)` on a newly created read-only directory
/// so an interrupted merge never leaves it stuck at `root:root 0700` (`M-08`).
/// Returns deferred non-`user.*` xattrs for [`finalize_ro_dir_attrs`].
pub(super) fn apply_ro_dir_initial_attrs(
    src: &Path,
    dest: &Path,
    meta: &Metadata,
    extra_xattrs: Option<&BTreeMap<String, Vec<u8>>>,
    cfg: &MergeConfig,
    notices: &mut Vec<String>,
) -> Result<BTreeMap<String, Vec<u8>>, MergeError> {
    lchown_best_effort(dest, meta.uid(), meta.gid())?;
    let (user_xattrs, post_xattrs) =
        partition_xattrs(src, extra_xattrs, cfg.features.xattr, &cfg.xattr_exclude);
    if !user_xattrs.is_empty() {
        set_xattr_entries(dest, &user_xattrs, &cfg.xattr_exclude, notices)?;
    }
    fs::set_permissions(dest, Permissions::from_mode((meta.mode() & 0o7777) | 0o200))
        .map_err(|e| io_err(dest, e))?;
    Ok(post_xattrs)
}

/// Finalizes a deferred read-only directory bottom-up after its children are
/// installed: final read-only `chmod`, post-`chmod` xattrs, and timestamps (`M-08`).
pub(super) fn finalize_ro_dir_attrs(
    dest: &Path,
    meta: &Metadata,
    post_xattrs: &BTreeMap<String, Vec<u8>>,
    cfg: &MergeConfig,
    notices: &mut Vec<String>,
) -> Result<(), MergeError> {
    fs::set_permissions(dest, Permissions::from_mode(meta.mode() & 0o7777))
        .map_err(|e| io_err(dest, e))?;
    if !post_xattrs.is_empty() {
        set_xattr_entries(dest, post_xattrs, &cfg.xattr_exclude, notices)?;
    }
    set_times_nofollow(dest, meta)?;
    Ok(())
}

pub(super) fn is_same_fs(dest: &Path, meta: &Metadata) -> bool {
    dest.parent()
        .and_then(|p| fs::metadata(p).ok())
        .is_some_and(|m| m.dev() == meta.dev())
}

pub(super) fn rel_to_abs(rel: &Path) -> String {
    format!("/{}", rel.to_string_lossy().trim_start_matches('/'))
}

pub(super) fn temp_file_journal(tmp: &Path) -> Journal {
    let (mut j, p) = (Journal::default(), tmp.to_path_buf());
    j.record(
        EffectKey::new("fs-tmp", tmp.to_string_lossy()),
        Box::new(move || {
            let _ = fs::remove_file(&p);
            Ok(())
        }),
    );
    j
}

pub(super) fn read_mtime_sec(dest: &Path, fallback: &Metadata) -> i64 {
    fs::symlink_metadata(dest)
        .map_or_else(|_| fallback.mtime(), |m| m.mtime())
        .max(0)
}

pub(super) fn alloc_temp_sibling(dest: &Path) -> PathBuf {
    let n = format!(
        ".mortis-tmp.{}.{}.{:016x}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed),
        random_u64()
    );
    dest.parent()
        .map_or_else(|| PathBuf::from(&n), |p| p.join(&n))
}

pub(super) fn hex_lower(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(&mut s, "{b:02x}");
            s
        })
}

pub(super) fn io_err(path: &Path, source: io::Error) -> MergeError {
    MergeError::Io {
        path: path.to_path_buf(),
        source,
    }
}
