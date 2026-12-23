//! Local state inspection and atomic landing (blocking; call from
//! `spawn_blocking`). Mirrors Portage `fetch.py`: a verified final file is
//! kept, a mismatching one is renamed to `<name>._checksum_failure_.<rand>`,
//! partial `.__download__` files are resumed only when
//! `PORTAGE_FETCH_RESUME_MIN_SIZE` (350 KiB) ≤ len < size, binpkg `.partial`
//! files are always restarted (`BinpkgFetcher`). Landing = fsync → mode 0664
//! (+ group `portage` when permitted) → atomic rename → fsync directory.

use std::collections::hash_map::RandomState;
use std::fs::{self, File, FileTimes, OpenOptions};
use std::hash::BuildHasher;
use std::io;
use std::os::unix::fs::{PermissionsExt, fchown};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mortis_plan::ItemKind;
use mortis_store::StoreError;
use mortis_store::digest::verify_file;

use crate::effect::FetchEffect;

/// Portage's default `PORTAGE_FETCH_RESUME_MIN_SIZE`.
pub(crate) const RESUME_MIN_SIZE: u64 = 350 * 1024;

/// What is on disk before downloading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Local {
    /// Final file verified.
    Present,
    /// Nothing usable at the final path; resume the temp file from `resume`.
    Missing {
        /// Usable partial length (0 = start fresh).
        resume: u64,
        /// A mismatching final file is in the way.
        corrupt: bool,
    },
}

/// Inspects `effect`'s final and temp paths. With `mutate`, unusable temp
/// files are removed (never in dry runs).
pub(crate) fn inspect(effect: &FetchEffect, mutate: bool) -> io::Result<Local> {
    let corrupt = match fs::metadata(&effect.dest) {
        Ok(meta) if meta.is_dir() => {
            return Err(io::Error::other(format!(
                "a directory is in the way: {}",
                effect.dest.display()
            )));
        }
        Ok(_) => match verify_file(&effect.dest, effect.size, &effect.digests) {
            Ok(()) => return Ok(Local::Present),
            Err(StoreError::Io { source, .. }) => return Err(source),
            Err(_) => true,
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => false,
        Err(e) => return Err(e),
    };
    let temp = effect.temp_path();
    let len = match fs::metadata(&temp) {
        Ok(meta) => meta.len(),
        Err(e) if e.kind() == io::ErrorKind::NotFound => 0,
        Err(e) => return Err(e),
    };
    let resumable = effect.kind == ItemKind::Distfile
        && effect.size.is_some_and(|size| len < size)
        && len >= RESUME_MIN_SIZE;
    let resume = if resumable { len } else { 0 };
    if mutate && len > 0 && !resumable {
        remove_if_exists(&temp)?;
    }
    Ok(Local::Missing { resume, corrupt })
}

/// Removes `path`, ignoring absence.
pub(crate) fn remove_if_exists(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Moves a mismatching final file aside like Portage's
/// `_checksum_failure_temp_file`, returning the new path.
pub(crate) fn set_aside(dest: &Path) -> io::Result<PathBuf> {
    let state = RandomState::new();
    for attempt in 0u32..16 {
        let tag = state.hash_one((dest, attempt, SystemTime::now()));
        let mut name = dest.as_os_str().to_owned();
        name.push(format!("._checksum_failure_.{tag:016x}"));
        let aside = PathBuf::from(name);
        match OpenOptions::new().write(true).create_new(true).open(&aside) {
            Ok(_) => {
                fs::rename(dest, &aside)?;
                return Ok(aside);
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other(
        "could not allocate a _checksum_failure_ name",
    ))
}

/// Atomically publishes the verified `temp` at `dest`.
pub(crate) fn land(temp: &Path, dest: &Path, mtime: Option<i64>) -> io::Result<()> {
    let file = OpenOptions::new().write(true).open(temp)?;
    apply_metadata(&file, mtime)?;
    file.sync_all()?;
    drop(file);
    fs::rename(temp, dest)?;
    let dir = dest.parent().unwrap_or(Path::new("."));
    File::open(dir)?.sync_all()
}

/// Corrects a present file's mtime (binpkg instance keys include it).
pub(crate) fn touch(dest: &Path, mtime: i64) -> io::Result<()> {
    let want = epoch(mtime);
    if fs::metadata(dest)?.modified().ok() == want {
        return Ok(());
    }
    let file = OpenOptions::new().write(true).open(dest)?;
    apply_metadata(&file, Some(mtime))?;
    file.sync_all()
}

fn epoch(secs: i64) -> Option<SystemTime> {
    u64::try_from(secs)
        .ok()
        .map(|s| UNIX_EPOCH + Duration::from_secs(s))
}

fn apply_metadata(file: &File, mtime: Option<i64>) -> io::Result<()> {
    if let Some(t) = mtime.and_then(epoch) {
        file.set_times(FileTimes::new().set_modified(t))?;
    }
    file.set_permissions(fs::Permissions::from_mode(0o664))?;
    if let Some(gid) = portage_gid() {
        // Best effort, like Portage's apply_secpass_permissions without privileges.
        let _ = fchown(file, None, Some(gid));
    }
    Ok(())
}

fn portage_gid() -> Option<u32> {
    static GID: OnceLock<Option<u32>> = OnceLock::new();
    *GID.get_or_init(|| {
        let groups = fs::read_to_string("/etc/group").ok()?;
        groups.lines().find_map(|line| {
            let mut f = line.split(':');
            (f.next()? == "portage").then(|| f.nth(1)?.parse().ok())?
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use mortis_plan::{Digests, SignaturePolicy};
    use std::os::unix::fs::MetadataExt;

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
            dest: dir.join("f"),
            candidates: vec![],
            size: Some(size),
            digests,
            fetch_restricted: false,
            signature: SignaturePolicy::Ignore,
            mtime: None,
            owners: vec![],
        }
    }

    #[test]
    fn partial_resume_rules_follow_portage() {
        let dir = scratch("resume");
        let e = effect(&dir, ItemKind::Distfile, 1 << 20);
        let temp = e.temp_path();
        fs::write(&temp, vec![b'x'; 400 * 1024]).unwrap();
        let resume = |m| match inspect(&e, m).unwrap() {
            Local::Missing { resume, .. } => resume,
            Local::Present => panic!("not present"),
        };
        assert_eq!(resume(true), 400 * 1024);
        fs::write(&temp, vec![b'x'; 1000]).unwrap();
        assert_eq!(resume(false), 0, "below RESUME_MIN restarts");
        assert!(temp.exists(), "dry inspection never deletes");
        assert_eq!(resume(true), 0);
        assert!(!temp.exists());

        let b = effect(&dir, ItemKind::Binpkg, 1 << 20);
        fs::write(b.temp_path(), vec![b'x'; 400 * 1024]).unwrap();
        assert_eq!(
            inspect(&b, true).unwrap(),
            Local::Missing {
                resume: 0,
                corrupt: false
            }
        );
        assert!(!b.temp_path().exists(), "binpkg .partial always restarts");
    }

    #[test]
    fn corrupt_final_is_set_aside_and_landing_is_atomic() {
        let dir = scratch("land");
        let e = effect(&dir, ItemKind::Distfile, 3);
        fs::write(&e.dest, b"bad!").unwrap();
        assert!(matches!(
            inspect(&e, true).unwrap(),
            Local::Missing { corrupt: true, .. }
        ));
        let aside = set_aside(&e.dest).unwrap();
        assert!(!e.dest.exists());
        assert!(aside.to_string_lossy().contains("f._checksum_failure_."));
        assert_eq!(fs::read(&aside).unwrap(), b"bad!");

        fs::write(e.temp_path(), b"new").unwrap();
        land(&e.temp_path(), &e.dest, Some(1_700_000_000)).unwrap();
        assert!(!e.temp_path().exists());
        let meta = fs::metadata(&e.dest).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o664);
        assert_eq!(meta.mtime(), 1_700_000_000);
        touch(&e.dest, 1_600_000_000).unwrap();
        assert_eq!(fs::metadata(&e.dest).unwrap().mtime(), 1_600_000_000);
    }
}
