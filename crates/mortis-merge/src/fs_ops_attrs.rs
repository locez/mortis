//! Secure file/node placement, attribute/xattr sequencing, and temporary file
//! staging helpers shared by [`crate::fs_ops`].

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File, Metadata, OpenOptions, Permissions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use md5::{Digest, Md5};
use mortis_kernel::{EffectKey, Journal};
use mortis_store::sys::safe_fs::{
    fchmod_fd, is_rename_source_path_trusted, open_dir_nofollow, random_u64, read_xattrs_fd,
};

use crate::sys_unix::{
    copy_file_sparse, fchown_best_effort, fnmatch_bytes, lchown_best_effort, mknod_dev,
    partition_xattrs, read_xattrs, set_times_fd, set_times_nofollow, set_xattr_entries,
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

#[allow(clippy::too_many_arguments)]
pub(super) fn copy_to_secure_temp_from_fd(
    src_file: &mut File,
    src: &Path,
    dest: &Path,
    meta: &Metadata,
    extra_xattrs: Option<&BTreeMap<String, Vec<u8>>>,
    config: &MergeConfig,
    copy_buf: &mut [u8],
    notices: &mut Vec<String>,
    verify_md5: Option<&str>,
) -> Result<(PathBuf, Journal), MergeError> {
    src_file
        .seek(SeekFrom::Start(0))
        .map_err(|e| io_err(src, e))?;
    let (tmp, mut w) = retry_temp_sibling(dest, "file", |tmp| {
        OpenOptions::new()
            .read(verify_md5.is_some())
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(tmp)
            .map_err(|e| io_err(tmp, e))
    })?;
    let journal = temp_file_journal(&tmp);

    copy_file_sparse(src_file, src, &mut w, &tmp, copy_buf)?;
    if let Some(expected_md5) = verify_md5 {
        let copied_md5 = compute_md5_fd(&mut w, &tmp, copy_buf)?;
        if copied_md5 != expected_md5 {
            return Err(io_err(
                src,
                io::Error::new(
                    ErrorKind::PermissionDenied,
                    "source file content mutated concurrently during merge copy",
                ),
            ));
        }
    }

    // Apply ownership -> `user.*` xattrs (while fd mode is `0600` writable) ->
    // final mode (after chown to keep SUID/SGID) -> non-`user.*` xattrs
    // (`security.capability`, POSIX ACLs after chmod) -> timestamps BEFORE `rename`.
    fchown_best_effort(&w, &tmp, meta.uid(), meta.gid())?;
    let (user_xattrs, post_xattrs) = partition_xattrs_fd(
        src_file,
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

pub(super) fn compute_md5_fd(
    file: &mut File,
    path_ctx: &Path,
    buf: &mut [u8],
) -> Result<String, MergeError> {
    file.seek(SeekFrom::Start(0))
        .map_err(|e| io_err(path_ctx, e))?;
    let mut hasher = Md5::new();
    loop {
        let n = file.read(buf).map_err(|e| io_err(path_ctx, e))?;
        if n == 0 {
            return Ok(hex_lower(&hasher.finalize()));
        }
        hasher.update(&buf[..n]);
    }
}

fn partition_xattrs_fd(
    src_file: &File,
    extra_xattrs: Option<&BTreeMap<String, Vec<u8>>>,
    enabled: bool,
    exclude: &[String],
) -> (BTreeMap<String, Vec<u8>>, BTreeMap<String, Vec<u8>>) {
    if !enabled {
        return Default::default();
    }
    let mut combined = BTreeMap::new();
    if let Some(attrs) = extra_xattrs {
        for (name, val) in attrs {
            if !exclude
                .iter()
                .any(|pat| fnmatch_bytes(pat.as_bytes(), name.as_bytes()))
            {
                combined.insert(name.clone(), val.clone());
            }
        }
    }
    combined.extend(read_xattrs_fd(src_file, |raw| {
        exclude.iter().any(|pat| fnmatch_bytes(pat.as_bytes(), raw))
    }));
    split_user_xattrs(combined)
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
    image_dir: &Path,
    leaf @ (src, meta, _): LeafAttr<'_>,
    dest: &Path,
    config: &MergeConfig,
    staging_trusted: bool,
    notices: &mut Vec<String>,
) -> Result<(), MergeError> {
    if fs::symlink_metadata(dest).is_ok() {
        return Ok(());
    }
    let rename_ok = is_rename_source_path_trusted(image_dir, src, meta, staging_trusted);
    if rename_ok && is_same_fs(dest, meta) && fs::rename(src, dest).is_ok() {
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

/// Applies only missing PAX xattrs (and mode if changed) directly on an open
/// verified regular-file descriptor `src_file` prior to same-FS `rename` (`SEC-4`).
/// Uses `fchmod`/`flistxattr`/`fsetxattr` so symlinks are never followed, and
/// skips `fchown` because `src_file` already owns `meta.uid()`/`meta.gid()` and
/// Linux `chown(2)` strips `security.capability` (set by `pkg_preinst`/`fcaps`).
pub(super) fn apply_attrs_inplace_fd(
    src_file: &File,
    path: &Path,
    meta: &Metadata,
    extra_xattrs: Option<&BTreeMap<String, Vec<u8>>>,
    cfg: &MergeConfig,
    notices: &mut Vec<String>,
) -> Result<(), MergeError> {
    let target_mode = meta.mode() & 0o7777;
    let mut mode_now = src_file.metadata().map_err(|e| io_err(path, e))?.mode() & 0o7777;
    let (missing_user, missing_post) = if cfg.features.xattr
        && let Some(attrs) = extra_xattrs
    {
        let live = read_xattrs_fd(src_file, |raw| {
            cfg.xattr_exclude
                .iter()
                .any(|pat| fnmatch_bytes(pat.as_bytes(), raw))
        });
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
            fchmod_fd(src_file.as_raw_fd(), mode_now | 0o200).map_err(|e| io_err(path, e))?;
            mode_now |= 0o200;
        }
        set_xattr_entries_fd(src_file, path, &missing_user, &cfg.xattr_exclude, notices)?;
    }
    if mode_now != target_mode {
        fchmod_fd(src_file.as_raw_fd(), target_mode).map_err(|e| io_err(path, e))?;
    }
    if !missing_post.is_empty() {
        set_xattr_entries_fd(src_file, path, &missing_post, &cfg.xattr_exclude, notices)?;
    }
    Ok(())
}

/// Applies `fchown` -> `user.*` xattrs -> `fchmod` -> remaining xattrs ->
/// `futimens` on a newly created directory via an `O_NOFOLLOW` directory fd (`SEC-4`).
pub(super) fn apply_dir_attrs_nofollow(
    src: &Path,
    dest: &Path,
    meta: &Metadata,
    extra_xattrs: Option<&BTreeMap<String, Vec<u8>>>,
    cfg: &MergeConfig,
    notices: &mut Vec<String>,
) -> Result<(), MergeError> {
    let dir_file = File::from(open_dir_nofollow(dest).map_err(|e| io_err(dest, e))?);
    fchown_best_effort(&dir_file, dest, meta.uid(), meta.gid())?;
    let (user_xattrs, post_xattrs) =
        partition_xattrs(src, extra_xattrs, cfg.features.xattr, &cfg.xattr_exclude);
    if !user_xattrs.is_empty() {
        set_xattr_entries_fd(&dir_file, dest, &user_xattrs, &cfg.xattr_exclude, notices)?;
    }
    fchmod_fd(dir_file.as_raw_fd(), meta.mode() & 0o7777).map_err(|e| io_err(dest, e))?;
    if !post_xattrs.is_empty() {
        set_xattr_entries_fd(&dir_file, dest, &post_xattrs, &cfg.xattr_exclude, notices)?;
    }
    set_times_fd(&dir_file, dest, meta)?;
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

/// Immediately applies `fchown`, `user.*` xattrs, and writable target mode
/// `((meta.mode() & 0o7777) | 0o200)` on a newly created read-only directory
/// via an `O_NOFOLLOW` directory fd so an interrupted merge never leaves it
/// stuck at `root:root 0700` (`M-08`, `SEC-4`).
pub(super) fn apply_ro_dir_initial_attrs(
    src: &Path,
    dest: &Path,
    meta: &Metadata,
    extra_xattrs: Option<&BTreeMap<String, Vec<u8>>>,
    cfg: &MergeConfig,
    notices: &mut Vec<String>,
) -> Result<BTreeMap<String, Vec<u8>>, MergeError> {
    let dir_file = File::from(open_dir_nofollow(dest).map_err(|e| io_err(dest, e))?);
    fchown_best_effort(&dir_file, dest, meta.uid(), meta.gid())?;
    let (user_xattrs, post_xattrs) =
        partition_xattrs(src, extra_xattrs, cfg.features.xattr, &cfg.xattr_exclude);
    if !user_xattrs.is_empty() {
        set_xattr_entries_fd(&dir_file, dest, &user_xattrs, &cfg.xattr_exclude, notices)?;
    }
    fchmod_fd(dir_file.as_raw_fd(), (meta.mode() & 0o7777) | 0o200).map_err(|e| io_err(dest, e))?;
    Ok(post_xattrs)
}

/// Finalizes a deferred read-only directory bottom-up via `O_NOFOLLOW` dir fd
/// after its children are installed: final read-only `fchmod`, post-`chmod`
/// xattrs, and `futimens` (`M-08`, `SEC-4`).
pub(super) fn finalize_ro_dir_attrs(
    dest: &Path,
    meta: &Metadata,
    post_xattrs: &BTreeMap<String, Vec<u8>>,
    cfg: &MergeConfig,
    notices: &mut Vec<String>,
) -> Result<(), MergeError> {
    let dir_file = File::from(open_dir_nofollow(dest).map_err(|e| io_err(dest, e))?);
    fchmod_fd(dir_file.as_raw_fd(), meta.mode() & 0o7777).map_err(|e| io_err(dest, e))?;
    if !post_xattrs.is_empty() {
        set_xattr_entries_fd(&dir_file, dest, post_xattrs, &cfg.xattr_exclude, notices)?;
    }
    set_times_fd(&dir_file, dest, meta)?;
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
