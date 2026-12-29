//! Shared fail-closed Unix filesystem helpers (`O_NOFOLLOW | O_NONBLOCK`,
//! `fstat(S_ISREG)`, symlink-free directory chains, and CSPRNG nonces).

use std::collections::hash_map::RandomState;
use std::fs::{self, DirBuilder, File, OpenOptions, Permissions};
use std::hash::{BuildHasher, Hasher};
use std::io::{self, ErrorKind, Read};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::jobserver::lookup_portage_ids;

/// Returns `true` when `path` denotes the host root directory (`/`).
pub(crate) fn is_root_slash(path: &Path) -> bool {
    let mut comps = path.components();
    matches!(
        (comps.next(), comps.next()),
        (Some(Component::RootDir), None)
    )
}

/// Returns `true` when `path` resolves via `stat(2)` to an executable regular file.
pub(crate) fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && (m.permissions().mode() & 0o111) != 0)
}

/// Returns the calling process's effective UID.
#[allow(unsafe_code)]
pub(crate) fn current_euid() -> u32 {
    // SAFETY: `geteuid(2)` takes no arguments and cannot fail.
    unsafe { libc::geteuid() }
}

/// Returns a 64-bit random nonce sourced from Linux `getrandom(2)`, falling
/// back to a process/time-seeded `RandomState` if `getrandom` is unavailable.
#[allow(unsafe_code)]
pub(crate) fn random_u64() -> u64 {
    let mut buf = [0u8; 8];
    // SAFETY: `buf` is a writable 8-byte stack buffer.
    let n = unsafe { libc::getrandom(buf.as_mut_ptr().cast(), buf.len(), 0) };
    if n == 8 {
        return u64::from_ne_bytes(buf);
    }
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u32(std::process::id());
    if let Ok(d) = SystemTime::now().duration_since(UNIX_EPOCH) {
        hasher.write_u128(d.as_nanos());
    }
    hasher.finish()
}

/// Opens `path` read-only without following a final symlink (`O_NOFOLLOW`) and
/// without blocking on FIFOs (`O_NONBLOCK`), verifying via `fstat` that the
/// opened descriptor refers to a regular file (`S_ISREG`).
pub(crate) fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            ErrorKind::InvalidInput,
            format!("refusing non-regular file: {}", path.display()),
        ));
    }
    Ok(file)
}

/// Reads a bounded regular file into a UTF-8 `String` without following a final
/// symlink or blocking on FIFOs.
pub(crate) fn read_regular_to_string_nofollow(path: &Path, max_bytes: u64) -> io::Result<String> {
    let file = open_regular_nofollow(path)?;
    let len = file.metadata()?.len();
    if len > max_bytes {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("file exceeds {max_bytes}-byte limit: {}", path.display()),
        ));
    }
    let mut buf = Vec::with_capacity(len as usize);
    file.take(max_bytes + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(io::Error::new(
            ErrorKind::InvalidData,
            format!("file exceeds {max_bytes}-byte limit: {}", path.display()),
        ));
    }
    String::from_utf8(buf).map_err(|e| io::Error::new(ErrorKind::InvalidData, e))
}

/// Verifies that `dir` itself is an existing non-symlink directory via `lstat`.
pub(crate) fn verify_real_dir(dir: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            format!("refusing symlink or non-directory: {}", dir.display()),
        ));
    }
    Ok(())
}

/// Validates that every component of `rel` is strictly [`Component::Normal`].
pub(crate) fn validate_normal_rel_path(rel: &Path) -> io::Result<PathBuf> {
    let mut out = PathBuf::new();
    for comp in rel.components() {
        match comp {
            Component::Normal(seg) => out.push(seg),
            _ => {
                return Err(io::Error::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "path must contain only normal relative components: {}",
                        rel.display()
                    ),
                ));
            }
        }
    }
    Ok(out)
}

/// Walks `base` followed by every normal component of `rel` using `lstat`.
///
/// - Returns `Ok(Some(full_path))` if `base` and every component of `rel` exist
///   and are real non-symlink directories.
/// - Returns `Ok(None)` if some component of `rel` does not exist yet (and all
///   existing ancestors are real non-symlink directories).
/// - Fails closed (`Err(PermissionDenied)`) if `base` or any existing component
///   is a symlink or non-directory.
pub(crate) fn verify_existing_real_dir_chain(
    base: &Path,
    rel: &Path,
) -> io::Result<Option<PathBuf>> {
    verify_real_dir(base)?;
    let clean_rel = validate_normal_rel_path(rel)?;
    let mut cur = base.to_path_buf();
    for comp in clean_rel.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!(
                            "refusing symlink or non-directory component: {}",
                            cur.display()
                        ),
                    ));
                }
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
                Err(e) => return Err(e),
            }
        }
    }
    Ok(Some(cur))
}

/// Like [`verify_existing_real_dir_chain`], creating missing single-level
/// directories along `rel` without following any symlink component.
pub(crate) fn ensure_real_dir_chain(base: &Path, rel: &Path) -> io::Result<PathBuf> {
    verify_real_dir(base)?;
    let clean_rel = validate_normal_rel_path(rel)?;
    let mut cur = base.to_path_buf();
    for comp in clean_rel.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            match fs::symlink_metadata(&cur) {
                Ok(meta) if meta.file_type().is_symlink() || !meta.file_type().is_dir() => {
                    return Err(io::Error::new(
                        ErrorKind::PermissionDenied,
                        format!(
                            "refusing symlink or non-directory component: {}",
                            cur.display()
                        ),
                    ));
                }
                Ok(_) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => {
                    match fs::create_dir(&cur) {
                        Ok(()) => {}
                        Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
                        Err(err) => return Err(err),
                    }
                    verify_real_dir(&cur)?;
                }
                Err(e) => return Err(e),
            }
        }
    }
    Ok(cur)
}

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
/// [`Component::Normal`] segments (empty when unprefixed) (`S-06`).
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

/// Removes `dir` recursively after making read-only subdirectories writable,
/// without following symlinks at `dir` or any subdirectory.
pub(crate) fn remove_dir_all_writable(dir: &Path) -> io::Result<()> {
    fn make_writable(p: &Path) {
        if !fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_dir()) {
            return;
        }
        let _ = fs::set_permissions(p, Permissions::from_mode(0o700));
        if let Ok(rd) = fs::read_dir(p) {
            for entry in rd.flatten() {
                if entry.file_type().is_ok_and(|t| t.is_dir()) {
                    make_writable(&entry.path());
                }
            }
        }
    }
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return fs::remove_file(dir);
    }
    make_writable(dir);
    fs::remove_dir_all(dir)
}

/// Removes `path` without following symlinks (`lstat` first; unlinks symlinks
/// directly instead of descending or chmodding targets).
pub(crate) fn remove_path_nofollow(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_dir() => remove_dir_all_writable(path),
        Ok(_) => fs::remove_file(path),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}
