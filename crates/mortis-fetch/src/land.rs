//! Local state inspection, safe `O_NOFOLLOW | O_NONBLOCK` regular-file opens,
//! containment validation, and atomic landing (blocking; call from
//! `spawn_blocking`). Mirrors Portage `fetch.py`: a verified final file is
//! kept, a mismatching one is renamed to `<name>._checksum_failure_.<rand>`,
//! partial `.__download__` files are resumed only when
//! `PORTAGE_FETCH_RESUME_MIN_SIZE` (350 KiB) ≤ len < size, binpkg `.partial`
//! files are always restarted (`BinpkgFetcher`). Landing = verify `(dev, ino)`
//! on open verified fd → fsync → atomic rename → verify landed `(dev, ino)` →
//! `fchmod(0664)` + best-effort `fchown(portage)` on verified fd → fsync dir.

use std::collections::hash_map::RandomState;
use std::fs::{self, File, FileTimes, Metadata, OpenOptions};
use std::hash::BuildHasher;
use std::io::{self, ErrorKind, Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt, fchown};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mortis_plan::{Digests, ItemKind};
use mortis_store::StoreError;
use mortis_store::config::{DEFAULT_FETCH_RESUME_MIN_SIZE, parse_fetch_resume_min_size};
use mortis_store::digest::{ChecksumFilter, DigestPolicy, MultiHasher};

use crate::effect::{FetchEffect, validate_relative_normal_path, validate_root};

/// Portage's default `PORTAGE_FETCH_RESUME_MIN_SIZE`.
pub(crate) const RESUME_MIN_SIZE: u64 = DEFAULT_FETCH_RESUME_MIN_SIZE;

/// Resolves `PORTAGE_FETCH_RESUME_MIN_SIZE` from the process environment
/// (defaulting to [`RESUME_MIN_SIZE`] when unset, empty, or invalid).
pub(crate) fn resume_min_size_from_env() -> u64 {
    std::env::var_os("PORTAGE_FETCH_RESUME_MIN_SIZE")
        .and_then(|v| v.into_string().ok())
        .and_then(|s| parse_fetch_resume_min_size(&s))
        .unwrap_or(RESUME_MIN_SIZE)
}

/// Architecture-specific Linux `O_NOFOLLOW` flag for `OpenOptionsExt::custom_flags`.
#[cfg(any(
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "m68k",
    target_arch = "powerpc",
    target_arch = "powerpc64",
))]
pub(crate) const O_NOFOLLOW: i32 = 0o100_000;
#[cfg(not(any(
    target_arch = "aarch64",
    target_arch = "arm",
    target_arch = "m68k",
    target_arch = "powerpc",
    target_arch = "powerpc64",
)))]
pub(crate) const O_NOFOLLOW: i32 = 0o400_000;

/// Architecture-specific Linux `O_NONBLOCK` flag for `OpenOptionsExt::custom_flags`.
#[cfg(any(target_arch = "mips", target_arch = "mips64"))]
pub(crate) const O_NONBLOCK: i32 = 0x80;
#[cfg(any(target_arch = "sparc", target_arch = "sparc64"))]
pub(crate) const O_NONBLOCK: i32 = 0x4000;
#[cfg(not(any(
    target_arch = "mips",
    target_arch = "mips64",
    target_arch = "sparc",
    target_arch = "sparc64",
)))]
pub(crate) const O_NONBLOCK: i32 = 0o4000;

/// Flags enforcing symlink-refusal and non-blocking open (prevents FIFO hangs).
const SAFE_OPEN_FLAGS: i32 = O_NOFOLLOW | O_NONBLOCK;

/// Device + inode pair uniquely identifying an open regular file.
pub(crate) type FileId = (u64, u64);

/// What is on disk before downloading.
#[derive(Debug)]
pub(crate) enum Local {
    /// Final file verified; carries the open verified handle and its `(dev, ino)`.
    Present { file: File, id: FileId },
    /// Nothing usable at the final path; resume the temp file from `resume`.
    Missing {
        /// Usable partial length (0 = start fresh).
        resume: u64,
        /// A mismatching final file is in the way.
        corrupt: bool,
    },
}

fn invalid_input(msg: impl Into<String>) -> io::Error {
    io::Error::new(ErrorKind::InvalidInput, msg.into())
}

pub(crate) fn file_id(meta: &Metadata) -> FileId {
    (meta.dev(), meta.ino())
}

fn verify_regular(file: &File, path: &Path) -> io::Result<Metadata> {
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(invalid_input(format!(
            "refusing non-regular file: {}",
            path.display()
        )));
    }
    Ok(meta)
}

fn strip_contained_rel<'a>(root: &Path, target: &'a Path) -> io::Result<&'a Path> {
    validate_root(root).map_err(invalid_input)?;
    let rel = target.strip_prefix(root).map_err(|_| {
        invalid_input(format!(
            "target {} is outside root {}",
            target.display(),
            root.display()
        ))
    })?;
    validate_relative_normal_path(rel)
        .map_err(|reason| invalid_input(format!("invalid path {}: {reason}", target.display())))?;
    Ok(rel)
}

fn canonical_root_dir(root: &Path) -> io::Result<PathBuf> {
    let canon_root = fs::canonicalize(root).map_err(|e| {
        if e.kind() == ErrorKind::NotFound {
            invalid_input(format!("root is a dangling symlink: {}", root.display()))
        } else {
            e
        }
    })?;
    if !fs::metadata(&canon_root)?.is_dir() {
        return Err(invalid_input(format!(
            "containment root is not a directory: {}",
            root.display()
        )));
    }
    Ok(canon_root)
}

fn verify_dir_component(root: &Path, canon_root: &Path, cur: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(cur)?;
    if meta.file_type().is_symlink() {
        return Err(invalid_input(format!(
            "refusing symlink directory component: {}",
            cur.display()
        )));
    }
    if !meta.is_dir() {
        return Err(invalid_input(format!(
            "non-directory component in path: {}",
            cur.display()
        )));
    }
    if !fs::canonicalize(cur)?.starts_with(canon_root) {
        return Err(invalid_input(format!(
            "path escapes root {}: {}",
            root.display(),
            cur.display()
        )));
    }
    Ok(())
}

/// Verifies lexical and on-disk canonical containment of `target` strictly
/// under `root`, rejecting traversal, symlinks in intermediate directories,
/// and non-directory intermediate components before any write or dir creation.
pub(crate) fn verify_containment(root: &Path, target: &Path) -> io::Result<()> {
    let rel = strip_contained_rel(root, target)?;
    if matches!(fs::symlink_metadata(root), Err(e) if e.kind() == ErrorKind::NotFound) {
        return Ok(());
    }
    let canon_root = canonical_root_dir(root)?;
    let mut cur = root.to_path_buf();
    if let Some(parent_rel) = rel.parent() {
        for comp in parent_rel.components() {
            cur.push(comp);
            match verify_dir_component(root, &canon_root, &cur) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::NotFound => break,
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

/// Validates containment of `target` under `root` and creates any missing
/// parent directories component-by-component without following symlinks.
pub(crate) fn ensure_contained_parent_dirs(root: &Path, target: &Path) -> io::Result<()> {
    verify_containment(root, target)?;
    if matches!(fs::symlink_metadata(root), Err(e) if e.kind() == ErrorKind::NotFound) {
        fs::create_dir_all(root)?;
    }
    let canon_root = canonical_root_dir(root)?;
    let rel = strip_contained_rel(root, target)?;
    let mut cur = root.to_path_buf();
    if let Some(parent_rel) = rel.parent() {
        for comp in parent_rel.components() {
            cur.push(comp);
            match fs::create_dir(&cur) {
                Ok(()) => {}
                Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                    verify_dir_component(root, &canon_root, &cur)?;
                }
                Err(e) => return Err(e),
            }
        }
    }
    Ok(())
}

/// Opens an existing regular file read-only with `O_NOFOLLOW | O_NONBLOCK`.
pub(crate) fn open_regular_readonly(path: &Path) -> io::Result<(File, FileId)> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(SAFE_OPEN_FLAGS)
        .open(path)?;
    let meta = verify_regular(&file, path)?;
    Ok((file, file_id(&meta)))
}

/// Opens an existing regular file write-only with `O_NOFOLLOW | O_NONBLOCK`.
pub(crate) fn open_regular_write(path: &Path) -> io::Result<(File, FileId)> {
    let file = OpenOptions::new()
        .write(true)
        .custom_flags(SAFE_OPEN_FLAGS)
        .open(path)?;
    let meta = verify_regular(&file, path)?;
    Ok((file, file_id(&meta)))
}

/// Opens an existing regular file for writing and verifies `(dev, ino)`
/// matches `expected_id`.
pub(crate) fn open_regular_write_matching(path: &Path, expected_id: FileId) -> io::Result<File> {
    let (file, id) = open_regular_write(path)?;
    if id != expected_id {
        return Err(invalid_input(format!(
            "file was replaced unexpectedly: {}",
            path.display()
        )));
    }
    Ok(file)
}

fn create_private_temp(path: &Path) -> io::Result<(File, FileId)> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(SAFE_OPEN_FLAGS)
        .open(path)?;
    let meta = verify_regular(&file, path)?;
    Ok((file, file_id(&meta)))
}

pub(crate) fn current_effective_uid() -> u32 {
    if mortis_store::hooks::is_effective_root() {
        return 0;
    }
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("Uid:")
                && let Some(euid_str) = rest.split_whitespace().nth(1)
                && let Ok(uid) = euid_str.parse::<u32>()
            {
                return uid;
            }
        }
    }
    fs::metadata("/proc/self")
        .map(|m| m.uid())
        .unwrap_or(u32::MAX)
}

/// Opens or atomically creates a temp download file (`0600`) with
/// `O_NOFOLLOW | O_NONBLOCK` and `fstat(S_ISREG)`.
///
/// Creation uses `O_CREAT | O_EXCL` first; on `EEXIST`, falls back to a
/// non-creating open (rejecting symlinks and FIFOs!). For both fresh and
/// resumed opens, any pre-existing file not exclusively owned by the current
/// effective UID with private `0600` permissions (or hardlinked when `!resume`)
/// is verified by `(dev, ino)`, unlinked, and recreated as a private `0600`
/// inode so no other user holds a writable fd to it; hardlinked temp files on
/// resume fail closed.
pub(crate) fn open_temp_file(path: &Path, resume: bool) -> io::Result<(File, FileId)> {
    open_temp_file_for_uid(path, resume, current_effective_uid())
}

fn open_temp_file_for_uid(path: &Path, resume: bool, euid: u32) -> io::Result<(File, FileId)> {
    match create_private_temp(path) {
        Ok(res) => return Ok(res),
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }

    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(SAFE_OPEN_FLAGS)
        .open(path)?;
    let meta = verify_regular(&file, path)?;
    let id = file_id(&meta);
    if resume && meta.nlink() > 1 {
        return Err(invalid_input(format!(
            "refusing hardlinked temp file: {}",
            path.display()
        )));
    }
    if meta.uid() != euid || (meta.mode() & 0o077) != 0 || meta.nlink() > 1 {
        drop(file);
        let cur = fs::symlink_metadata(path)?;
        if !cur.file_type().is_file() || file_id(&cur) != id {
            return Err(invalid_input(format!(
                "temp file changed unexpectedly: {}",
                path.display()
            )));
        }
        fs::remove_file(path)?;
        return create_private_temp(path);
    }
    if !resume {
        file.set_len(0)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok((file, id))
}

/// Verifies `size` and `digests` directly on an open regular `file` handle,
/// honoring `checksum_filter` while preserving the [`DigestPolicy::StrongRequired`] floor.
pub(crate) fn verify_open_file(
    file: &mut File,
    path: &Path,
    size: Option<u64>,
    digests: &Digests,
    policy: DigestPolicy,
    checksum_filter: &ChecksumFilter,
) -> Result<(), StoreError> {
    let io_err = |source| StoreError::Io {
        path: path.to_owned(),
        source,
    };
    let meta = verify_regular(file, path).map_err(io_err)?;
    if let Some(want) = size
        && want != meta.len()
    {
        return Err(StoreError::Mismatch {
            field: "SIZE".to_owned(),
            expected: want.to_string(),
            actual: meta.len().to_string(),
        });
    }
    file.seek(SeekFrom::Start(0)).map_err(io_err)?;
    let mut hasher = MultiHasher::for_digests_filtered(digests, checksum_filter, policy);
    let mut buf = vec![0u8; 1 << 16];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(io_err(e)),
        }
    }
    hasher.verify_with_policy(size, digests, policy)
}

/// Inspects `effect`'s final and temp paths without following symlinks or
/// blocking on FIFOs (except verified distfile symlinks pointing inside a
/// configured `PORTAGE_RO_DISTDIRS` directory, `PAR-11`). With `mutate`,
/// unusable regular temp files (and stale RO distfile symlinks) are removed
/// (never in dry runs).
pub(crate) fn inspect(
    effect: &FetchEffect,
    mutate: bool,
    resume_min_size: u64,
    checksum_filter: &ChecksumFilter,
    ro_distdirs: &[PathBuf],
) -> io::Result<Local> {
    verify_containment(&effect.root, &effect.dest)?;
    let corrupt = match fs::symlink_metadata(&effect.dest) {
        Ok(meta) if meta.file_type().is_symlink() => {
            let link_target = fs::read_link(&effect.dest)?;
            if effect.kind == ItemKind::Distfile
                && !ro_distdirs.is_empty()
                && crate::ro_distdirs::is_contained_in_ro_distdirs(&link_target, ro_distdirs)
            {
                let verified =
                    open_regular_readonly(&link_target)
                        .ok()
                        .and_then(|(mut file, id)| {
                            verify_open_file(
                                &mut file,
                                &link_target,
                                effect.size,
                                &effect.digests,
                                effect.digest_policy(),
                                checksum_filter,
                            )
                            .ok()
                            .map(|()| (file, id))
                        });
                if let Some((file, id)) = verified {
                    return Ok(Local::Present { file, id });
                }
                if mutate {
                    remove_if_exists(&effect.dest)?;
                    false
                } else {
                    true
                }
            } else {
                return Err(invalid_input(format!(
                    "refusing symlink at destination: {}",
                    effect.dest.display()
                )));
            }
        }
        Ok(meta) if meta.is_dir() => {
            return Err(io::Error::other(format!(
                "a directory is in the way: {}",
                effect.dest.display()
            )));
        }
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(invalid_input(format!(
                "refusing non-regular file at destination: {}",
                effect.dest.display()
            )));
        }
        Ok(_) => {
            let (mut file, id) = open_regular_readonly(&effect.dest)?;
            match verify_open_file(
                &mut file,
                &effect.dest,
                effect.size,
                &effect.digests,
                effect.digest_policy(),
                checksum_filter,
            ) {
                Ok(()) => return Ok(Local::Present { file, id }),
                Err(StoreError::Io { source, .. }) => return Err(source),
                Err(_) => true,
            }
        }
        Err(e) if e.kind() == ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    let temp = effect.temp_path();
    let len = match fs::symlink_metadata(&temp) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(invalid_input(format!(
                "refusing symlink at temp path: {}",
                temp.display()
            )));
        }
        Ok(meta) if !meta.file_type().is_file() => {
            return Err(invalid_input(format!(
                "refusing non-regular file at temp path: {}",
                temp.display()
            )));
        }
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == ErrorKind::NotFound => 0,
        Err(e) => return Err(e),
    };
    let resumable = effect.kind == ItemKind::Distfile
        && effect.size.is_some_and(|size| len < size)
        && len >= resume_min_size;
    let resume = if resumable { len } else { 0 };
    if mutate && len > 0 && !resumable {
        remove_if_exists(&temp)?;
    }
    Ok(Local::Missing { resume, corrupt })
}

/// Removes `path`, ignoring absence.
pub(crate) fn remove_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Moves a mismatching final regular file aside like Portage's
/// `_checksum_failure_temp_file`, returning the new path.
pub(crate) fn set_aside(dest: &Path) -> io::Result<PathBuf> {
    let meta = fs::symlink_metadata(dest)?;
    if !meta.file_type().is_file() {
        return Err(invalid_input(format!(
            "refusing to set aside non-regular file: {}",
            dest.display()
        )));
    }
    let state = RandomState::new();
    for attempt in 0u32..16 {
        let tag = state.hash_one((dest, attempt, SystemTime::now()));
        let mut name = dest.as_os_str().to_owned();
        name.push(format!("._checksum_failure_.{tag:016x}"));
        let aside = PathBuf::from(name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(SAFE_OPEN_FLAGS)
            .open(&aside)
        {
            Ok(_) => {
                fs::rename(dest, &aside)?;
                return Ok(aside);
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other(
        "could not allocate a _checksum_failure_ name",
    ))
}

/// Atomically publishes the verified open `file` (`temp`) at `dest`, verifying
/// `(dev, ino)` identity before and after `rename` and applying `0664` + group
/// `portage` directly on the verified fd.
pub(crate) fn land(
    file: &File,
    root: &Path,
    temp: &Path,
    dest: &Path,
    mtime: Option<i64>,
) -> io::Result<()> {
    verify_containment(root, dest)?;
    verify_containment(root, temp)?;
    let verified_meta = verify_regular(file, temp)?;
    let verified_id = file_id(&verified_meta);

    if let Some(t) = mtime.and_then(epoch) {
        file.set_times(FileTimes::new().set_modified(t))?;
    }
    file.sync_all()?;

    let on_disk_temp = fs::symlink_metadata(temp)?;
    if !on_disk_temp.file_type().is_file()
        || on_disk_temp.nlink() != 1
        || file_id(&on_disk_temp) != verified_id
    {
        return Err(invalid_input(format!(
            "temp file was replaced before landing: {}",
            temp.display()
        )));
    }
    match fs::symlink_metadata(dest) {
        Ok(m) if !m.file_type().is_file() => {
            return Err(invalid_input(format!(
                "refusing to land over non-regular destination: {}",
                dest.display()
            )));
        }
        Ok(_) => {}
        Err(e) if e.kind() == ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }

    fs::rename(temp, dest)?;

    let landed_meta = fs::symlink_metadata(dest)?;
    if !landed_meta.file_type().is_file() || file_id(&landed_meta) != verified_id {
        return Err(invalid_input(format!(
            "destination inode mismatch after landing: {}",
            dest.display()
        )));
    }
    apply_publish_permissions(file)?;
    file.sync_all()?;

    let dir = dest.parent().unwrap_or(Path::new("."));
    let dir_fd = OpenOptions::new()
        .read(true)
        .custom_flags(O_NONBLOCK)
        .open(dir)?;
    if !dir_fd.metadata()?.is_dir() {
        return Err(invalid_input(format!(
            "parent is not a directory: {}",
            dir.display()
        )));
    }
    dir_fd.sync_all()
}

/// Corrects a present regular file's mtime (binpkg instance keys include it),
/// refusing symlinks/FIFOs and optionally asserting `(dev, ino)` identity.
pub(crate) fn touch(dest: &Path, mtime: i64, expected_id: Option<FileId>) -> io::Result<()> {
    let want = epoch(mtime);
    let (file, id) = open_regular_write(dest)?;
    if let Some(want_id) = expected_id
        && id != want_id
    {
        return Err(invalid_input(format!(
            "destination file changed before mtime update: {}",
            dest.display()
        )));
    }
    if file.metadata()?.modified().ok() == want {
        return Ok(());
    }
    if let Some(t) = want {
        file.set_times(FileTimes::new().set_modified(t))?;
    }
    file.sync_all()
}

fn epoch(secs: i64) -> Option<SystemTime> {
    u64::try_from(secs)
        .ok()
        .map(|s| UNIX_EPOCH + Duration::from_secs(s))
}

fn apply_publish_permissions(file: &File) -> io::Result<()> {
    file.set_permissions(fs::Permissions::from_mode(0o664))?;
    if let Some(gid) = portage_gid() {
        // Best effort, like Portage's apply_secpass_permissions without privileges.
        let _ = fchown(file, None, Some(gid));
    }
    Ok(())
}

fn portage_gid() -> Option<u32> {
    if let Some(custom) = std::env::var_os("PORTAGE_GRPNAME")
        .and_then(|v| v.into_string().ok())
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && s != "portage")
    {
        return mortis_store::user_db::lookup_gid(Path::new("/"), &custom);
    }
    static GID: OnceLock<Option<u32>> = OnceLock::new();
    *GID.get_or_init(|| mortis_store::user_db::lookup_gid(Path::new("/"), "portage"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use mortis_plan::{Digests, SignaturePolicy};
    use std::os::unix::fs::symlink;

    pub(crate) fn scratch(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mortis-land-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn effect(dir: &Path, kind: ItemKind, size: u64) -> FetchEffect {
        // SHA512 of 400 KiB of b'x' is irrelevant here: size mismatches suffice.
        let mut digests = Digests::new();
        digests.insert("SHA512".into(), "00".repeat(64));
        FetchEffect {
            kind,
            name: "f".into(),
            root: dir.to_path_buf(),
            dest: dir.join("f"),
            candidates: vec![],
            size: Some(size),
            digests,
            fetch_restricted: false,
            signature: SignaturePolicy::Ignore,
            mtime: None,
            cross_origin: false,
            owners: vec![],
        }
    }

    fn inspect_default(e: &FetchEffect, mutate: bool) -> io::Result<Local> {
        inspect(e, mutate, RESUME_MIN_SIZE, &ChecksumFilter::default(), &[])
    }

    #[test]
    fn partial_resume_rules_follow_portage() {
        let dir = scratch("resume");
        let e = effect(&dir, ItemKind::Distfile, 1 << 20);
        let temp = e.temp_path();
        fs::write(&temp, vec![b'x'; 400 * 1024]).unwrap();
        let resume = |m| match inspect_default(&e, m).unwrap() {
            Local::Missing { resume, .. } => resume,
            Local::Present { .. } => panic!("not present"),
        };
        assert_eq!(resume(true), 400 * 1024);
        fs::write(&temp, vec![b'x'; 1000]).unwrap();
        assert_eq!(resume(false), 0, "below RESUME_MIN restarts");
        assert!(temp.exists(), "dry inspection never deletes");
        // Custom PORTAGE_FETCH_RESUME_MIN_SIZE = 512 bytes resumes 1000-byte temp.
        assert!(matches!(
            inspect(&e, false, 512, &ChecksumFilter::default(), &[]).unwrap(),
            Local::Missing { resume: 1000, .. }
        ));
        assert_eq!(resume(true), 0);
        assert!(!temp.exists());

        let b = effect(&dir, ItemKind::Binpkg, 1 << 20);
        fs::write(b.temp_path(), vec![b'x'; 400 * 1024]).unwrap();
        assert!(matches!(
            inspect_default(&b, true).unwrap(),
            Local::Missing {
                resume: 0,
                corrupt: false
            }
        ));
        assert!(!b.temp_path().exists(), "binpkg .partial always restarts");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn corrupt_final_is_set_aside_and_landing_is_atomic() {
        let dir = scratch("land");
        let e = effect(&dir, ItemKind::Distfile, 3);
        fs::write(&e.dest, b"bad!").unwrap();
        assert!(matches!(
            inspect_default(&e, true).unwrap(),
            Local::Missing { corrupt: true, .. }
        ));
        let aside = set_aside(&e.dest).unwrap();
        assert!(!e.dest.exists());
        assert!(aside.to_string_lossy().contains("f._checksum_failure_."));
        assert_eq!(fs::read(&aside).unwrap(), b"bad!");

        let (mut temp_file, _) = open_temp_file(&e.temp_path(), false).unwrap();
        assert_eq!(
            temp_file.metadata().unwrap().mode() & 0o777,
            0o600,
            "fresh temp file must be private 0600"
        );
        std::io::Write::write_all(&mut temp_file, b"new").unwrap();
        land(
            &temp_file,
            &e.root,
            &e.temp_path(),
            &e.dest,
            Some(1_700_000_000),
        )
        .unwrap();
        assert!(!e.temp_path().exists());
        let meta = fs::metadata(&e.dest).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o664);
        assert_eq!(meta.mtime(), 1_700_000_000);
        touch(&e.dest, 1_600_000_000, None).unwrap();
        assert_eq!(fs::metadata(&e.dest).unwrap().mtime(), 1_600_000_000);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn land_rejects_swapped_temp_file_inode_and_dangling_symlinks() {
        let dir = scratch("toctou");
        let e = effect(&dir, ItemKind::Distfile, 4);
        let temp = e.temp_path();
        let (mut verified_file, _) = open_temp_file(&temp, false).unwrap();
        std::io::Write::write_all(&mut verified_file, b"good").unwrap();

        // Simulate attacker replacing `temp` with a different inode between verify and land.
        let evil = dir.join("evil");
        fs::write(&evil, b"evil").unwrap();
        fs::rename(&evil, &temp).unwrap();

        let err = land(&verified_file, &e.root, &temp, &e.dest, None).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);
        assert!(
            !e.dest.exists(),
            "swapped temp file must never be landed at dest"
        );

        // Dangling symlink at temp or dest is rejected by inspect and open_temp_file.
        let _ = fs::remove_file(&temp);
        let target = dir.join("outside-target");
        symlink(&target, &temp).unwrap();
        assert!(inspect_default(&e, true).is_err());
        assert!(open_temp_file(&temp, false).is_err());
        assert!(
            !target.exists(),
            "dangling symlink target must never be created"
        );

        let _ = fs::remove_file(&temp);
        symlink(&target, &e.dest).unwrap();
        assert!(inspect_default(&e, true).is_err());
        assert!(touch(&e.dest, 1_700_000_000, None).is_err());
        assert!(!target.exists());

        // Direct open helpers must reject FIFOs without blocking and reject hardlinks.
        let fifo = dir.join("trap.fifo");
        assert!(
            std::process::Command::new("mkfifo")
                .arg(&fifo)
                .status()
                .unwrap()
                .success()
        );
        assert!(open_temp_file(&fifo, false).is_err());
        assert!(open_temp_file(&fifo, true).is_err());
        assert!(open_regular_readonly(&fifo).is_err());
        assert!(open_regular_write(&fifo).is_err());
        assert!(touch(&fifo, 1_700_000_000, None).is_err());

        let orig = dir.join("orig");
        let hlink = dir.join("hlink");
        fs::write(&orig, b"shared").unwrap();
        fs::hard_link(&orig, &hlink).unwrap();
        assert!(
            open_temp_file(&hlink, true).is_err(),
            "resume must reject hardlinked temp file"
        );
        let (fresh_file, fresh_id) = open_temp_file(&hlink, false).unwrap();
        assert_ne!(
            fresh_id,
            file_id(&fs::symlink_metadata(&orig).unwrap()),
            "fresh temp open must replace hardlinked regular file with a new private inode"
        );
        assert_eq!(fresh_file.metadata().unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::read(&orig).unwrap(), b"shared");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_temp_file_recreates_shared_mode_or_foreign_owner_on_resume_and_fresh() {
        use std::io::Read as _;

        let dir = scratch("temp-owner-mode");
        let euid = current_effective_uid();
        let other_euid = euid.wrapping_add(1);

        // 1. Group/world-accessible (0o644) existing temp file on resume is
        //    unlinked and recreated as an empty private 0o600 inode. Hold an
        //    open handle (matching the N-01 shared-DISTDIR attacker model) so
        //    ext4 cannot recycle the just-unlinked inode number immediately.
        let shared = dir.join("shared.__download__");
        fs::write(&shared, b"partial-data").unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o644)).unwrap();
        let mut attacker_fd = File::open(&shared).unwrap();
        let old_id = file_id(&attacker_fd.metadata().unwrap());
        let (recreated, new_id) = open_temp_file_for_uid(&shared, true, euid).unwrap();
        assert_ne!(
            new_id, old_id,
            "0o644 temp file on resume must be replaced with a fresh private inode"
        );
        let new_meta = recreated.metadata().unwrap();
        assert_eq!(new_meta.mode() & 0o777, 0o600);
        assert_eq!(new_meta.len(), 0);
        let mut old_bytes = Vec::new();
        attacker_fd.read_to_end(&mut old_bytes).unwrap();
        assert_eq!(old_bytes, b"partial-data");
        drop(attacker_fd);
        drop(recreated);

        // 2. Private 0o600 owned by current euid IS preserved intact on resume.
        fs::write(&shared, b"owned-prefix").unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o600)).unwrap();
        let priv_id = file_id(&fs::symlink_metadata(&shared).unwrap());
        let (resumed, resumed_id) = open_temp_file_for_uid(&shared, true, euid).unwrap();
        assert_eq!(resumed_id, priv_id);
        assert_eq!(resumed.metadata().unwrap().len(), 12);
        drop(resumed);

        // 3. Foreign-owned (meta.uid() != euid) private 0o600 file is replaced
        //    on BOTH resume == true and resume == false.
        for resume in [true, false] {
            fs::write(&shared, b"foreign-data").unwrap();
            fs::set_permissions(&shared, fs::Permissions::from_mode(0o600)).unwrap();
            let mut foreign_fd = File::open(&shared).unwrap();
            let foreign_id = file_id(&foreign_fd.metadata().unwrap());
            let (fresh, fresh_id) = open_temp_file_for_uid(&shared, resume, other_euid).unwrap();
            assert_ne!(
                fresh_id, foreign_id,
                "foreign-owned temp file (resume={resume}) must be unlinked and recreated"
            );
            assert_eq!(fresh.metadata().unwrap().mode() & 0o777, 0o600);
            assert_eq!(fresh.metadata().unwrap().len(), 0);
            let mut foreign_bytes = Vec::new();
            foreign_fd.read_to_end(&mut foreign_bytes).unwrap();
            assert_eq!(foreign_bytes, b"foreign-data");
            drop(foreign_fd);
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
