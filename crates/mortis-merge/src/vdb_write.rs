//! Portage 3.0.83 VDB writer: `CONTENTS`, `COUNTER`, `-MERGING-<pf>` staging,
//! individual per-field files, `#format=1`/`#dir_mtime` `metadata`
//! consolidation, `BINPKGMD5`, and atomic VDB commit.
//!
//! Owner: `store` worker.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions, Permissions};
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_store::lock::LockGuard;
use mortis_store::vdb::{VDB_CONSOLIDATED_FIELDS, read_vdb_consolidated_seed, read_vdb_field};

use crate::MergeError;
use crate::preserved::remove_dir_all_writable;
use crate::root_path::resolve_state_path_in_root;
use crate::safe_fs::read_regular_file_capped;

const MAX_COUNTER_BYTES: u64 = 64 * 1024;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// One parsed line of `/var/db/pkg/<cat>/<pf>/CONTENTS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ContentsEntry {
    /// Directory (`dir <abs_path>`).
    Dir {
        /// Image-relative path with leading `/`.
        path: String,
    },
    /// Regular file (`obj <abs_path> <md5_hex> <mtime_sec>`).
    Obj {
        /// Image-relative path with leading `/`.
        path: String,
        /// Lowercase 32-char MD5 hex digest.
        md5: String,
        /// Integral modification time in seconds.
        mtime_sec: i64,
    },
    /// Symbolic link (`sym <abs_path> -> <target> <mtime_sec>`).
    Sym {
        /// Image-relative path with leading `/`.
        path: String,
        /// Symlink target string.
        target: String,
        /// Integral modification time in seconds.
        mtime_sec: i64,
    },
    /// FIFO / special node (`fif <abs_path>`).
    Fif {
        /// Image-relative path with leading `/`.
        path: String,
    },
    /// Block or character device node (`dev <abs_path>`).
    Dev {
        /// Image-relative path with leading `/`.
        path: String,
    },
}

impl ContentsEntry {
    /// Returns the leading-slash path of this entry.
    pub fn path(&self) -> &str {
        match self {
            Self::Dir { path }
            | Self::Obj { path, .. }
            | Self::Sym { path, .. }
            | Self::Fif { path }
            | Self::Dev { path } => path,
        }
    }
}

/// Parses a Portage `CONTENTS` file (preserving spaces in paths/targets).
pub fn parse_contents(text: &str) -> Result<Vec<ContentsEntry>, MergeError> {
    let mut entries = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if line.is_empty() {
            continue;
        }
        if line.contains('\0') {
            return Err(MergeError::Vdb(format!(
                "CONTENTS line {line_no}: contains NUL byte"
            )));
        }
        if let Some(rest) = line.strip_prefix("dir ") {
            if rest.is_empty() {
                return Err(MergeError::Vdb(format!(
                    "CONTENTS line {line_no}: empty dir path"
                )));
            }
            entries.push(ContentsEntry::Dir {
                path: rest.to_owned(),
            });
        } else if let Some(rest) = line.strip_prefix("fif ") {
            if rest.is_empty() {
                return Err(MergeError::Vdb(format!(
                    "CONTENTS line {line_no}: empty fif path"
                )));
            }
            entries.push(ContentsEntry::Fif {
                path: rest.to_owned(),
            });
        } else if let Some(rest) = line.strip_prefix("dev ") {
            if rest.is_empty() {
                return Err(MergeError::Vdb(format!(
                    "CONTENTS line {line_no}: empty dev path"
                )));
            }
            entries.push(ContentsEntry::Dev {
                path: rest.to_owned(),
            });
        } else if let Some(rest) = line.strip_prefix("obj ") {
            // Parse right-to-left so spaces in <path> are preserved.
            let (before_mtime, mtime_str) = rest.rsplit_once(' ').ok_or_else(|| {
                MergeError::Vdb(format!("CONTENTS line {line_no}: malformed obj entry"))
            })?;
            let (path, md5) = before_mtime.rsplit_once(' ').ok_or_else(|| {
                MergeError::Vdb(format!("CONTENTS line {line_no}: malformed obj entry"))
            })?;
            if path.is_empty() || !is_md5_hex(md5) {
                return Err(MergeError::Vdb(format!(
                    "CONTENTS line {line_no}: invalid obj path or MD5"
                )));
            }
            let mtime_sec = mtime_str.parse::<i64>().map_err(|_| {
                MergeError::Vdb(format!("CONTENTS line {line_no}: invalid obj mtime"))
            })?;
            entries.push(ContentsEntry::Obj {
                path: path.to_owned(),
                md5: md5.to_ascii_lowercase(),
                mtime_sec,
            });
        } else if let Some(rest) = line.strip_prefix("sym ") {
            let (before_mtime, mtime_str) = rest.rsplit_once(' ').ok_or_else(|| {
                MergeError::Vdb(format!("CONTENTS line {line_no}: malformed sym entry"))
            })?;
            let mtime_sec = mtime_str.parse::<i64>().map_err(|_| {
                MergeError::Vdb(format!("CONTENTS line {line_no}: invalid sym mtime"))
            })?;
            // Match Portage's greedy `(sym) (.+) -> (.+) (\d+)` split.
            let (path, target) = before_mtime.rsplit_once(" -> ").ok_or_else(|| {
                MergeError::Vdb(format!("CONTENTS line {line_no}: missing ' -> ' in sym"))
            })?;
            if path.is_empty() || target.is_empty() {
                return Err(MergeError::Vdb(format!(
                    "CONTENTS line {line_no}: empty sym path or target"
                )));
            }
            entries.push(ContentsEntry::Sym {
                path: path.to_owned(),
                target: target.to_owned(),
                mtime_sec,
            });
        } else {
            return Err(MergeError::Vdb(format!(
                "CONTENTS line {line_no}: unrecognized entry '{line}'"
            )));
        }
    }
    Ok(entries)
}

/// Validates that a single [`ContentsEntry`] contains no `\n`, `\r`, or `\0`
/// line-injection characters in its path or symlink target (`vartree.py:4626`).
pub fn validate_contents_entry(entry: &ContentsEntry) -> Result<(), MergeError> {
    let bad = |s: &str| s.contains('\n') || s.contains('\r') || s.contains('\0');
    let path = entry.path();
    if path.is_empty() || bad(path) {
        return Err(MergeError::Vdb(format!(
            "CONTENTS path contains forbidden line-ending or NUL character: {path:?}"
        )));
    }
    if let ContentsEntry::Sym { target, .. } = entry
        && (target.is_empty() || bad(target))
    {
        return Err(MergeError::Vdb(format!(
            "CONTENTS symlink target for {path:?} contains forbidden line-ending or NUL character: {target:?}"
        )));
    }
    Ok(())
}

/// Validates and formats entries into exact Portage `CONTENTS` lines
/// (`vartree.py:6024`), rejecting `\n`/`\r`/`\0` injection and clamping
/// negative mtimes to `0` (`u64` non-negative integer for Portage `\d+`).
pub fn try_format_contents(entries: &[ContentsEntry]) -> Result<String, MergeError> {
    for entry in entries {
        validate_contents_entry(entry)?;
    }
    Ok(format_contents(entries))
}

/// Formats a single [`ContentsEntry`] into its exact Portage `CONTENTS` line
/// (including trailing `\n`), clamping negative mtimes to `0`.
pub fn format_contents_entry(entry: &ContentsEntry) -> String {
    match entry {
        ContentsEntry::Dir { path } => format!("dir {path}\n"),
        ContentsEntry::Obj {
            path,
            md5,
            mtime_sec,
        } => {
            let mtime = (*mtime_sec).max(0) as u64;
            format!("obj {path} {md5} {mtime}\n")
        }
        ContentsEntry::Sym {
            path,
            target,
            mtime_sec,
        } => {
            let mtime = (*mtime_sec).max(0) as u64;
            format!("sym {path} -> {target} {mtime}\n")
        }
        ContentsEntry::Fif { path } => format!("fif {path}\n"),
        ContentsEntry::Dev { path } => format!("dev {path}\n"),
    }
}

/// Formats entries into exact Portage `CONTENTS` lines (`vartree.py:6024`),
/// clamping negative mtimes to `0` so Portage's unsigned `\d+` regex always
/// matches. Prefer [`try_format_contents`] whenever paths come from untrusted
/// or staged input.
pub fn format_contents(entries: &[ContentsEntry]) -> String {
    let mut out = String::new();
    for entry in entries {
        out.push_str(&format_contents_entry(entry));
    }
    out
}

/// Streaming writer appending and flushing each installed entry into
/// `-MERGING-<pf>/CONTENTS` as files land on live `/` (matching Portage
/// `vartree.py` crash recoverability).
pub(crate) struct ContentsStream {
    path: PathBuf,
    file: fs::File,
}

impl ContentsStream {
    pub(crate) fn create(path: &Path) -> Result<Self, MergeError> {
        let file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o644)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|e| io_err(path, e))?;
        Ok(Self {
            path: path.to_path_buf(),
            file,
        })
    }

    pub(crate) fn append(&mut self, entry: &ContentsEntry) -> Result<(), MergeError> {
        validate_contents_entry(entry)?;
        let line = format_contents_entry(entry);
        self.file
            .write_all(line.as_bytes())
            .map_err(|e| io_err(&self.path, e))?;
        self.file.flush().map_err(|e| io_err(&self.path, e))?;
        Ok(())
    }
}

/// Atomically increments `<eroot>/var/cache/edb/counter` (with VDB fallback),
/// strictly confining symlink traversal inside `eroot` and rejecting symlink
/// leaves (`SEC-5`).
pub fn next_counter(eroot: &Path, vdb_dir: &Path) -> Result<u64, MergeError> {
    next_counter_in_root(eroot, eroot, vdb_dir)
}

/// Prefix-aware [`next_counter`] confining `var/cache/edb/counter` strictly
/// inside `root` (`ROOT`) while targeting `eroot` (`ROOT + EPREFIX`, `SEC-5`).
pub(crate) fn next_counter_in_root(
    root: &Path,
    eroot: &Path,
    vdb_dir: &Path,
) -> Result<u64, MergeError> {
    let counter_path = resolve_state_path_in_root(root, eroot, "var/cache/edb/counter")?;
    let edb_dir = counter_path.parent().unwrap_or(eroot);
    fs::create_dir_all(edb_dir).map_err(|e| io_err(edb_dir, e))?;
    let _guard = LockGuard::acquire(&counter_path)?;
    // Re-verify under lock that the counter leaf was not swapped to a symlink.
    let counter_path = resolve_state_path_in_root(root, eroot, "var/cache/edb/counter")?;

    let mut max_seen: Option<u64> = match read_regular_file_capped(&counter_path, MAX_COUNTER_BYTES)
    {
        Ok(bytes) => std::str::from_utf8(&bytes)
            .ok()
            .and_then(|t| t.trim().parse::<u64>().ok()),
        Err(e) if e.kind() == ErrorKind::NotFound => None,
        Err(e) => return Err(io_err(&counter_path, e)),
    };

    if let Some(vdb_max) = scan_vdb_max_counter(vdb_dir)? {
        max_seen = Some(max_seen.map_or(vdb_max, |c| c.max(vdb_max)));
    }

    let next = max_seen.map_or(1, |c| c.saturating_add(1));
    write_atomic_file(&counter_path, next.to_string().as_bytes(), 0o644)?;
    Ok(next)
}

/// Consolidates the 23 `_METADATA_FILE_FIELDS` in `dbdir` into `#format=1`
/// `metadata` and appends `#dir_mtime=<st_mtime_ns>` after the final rename.
///
/// Seeds from any existing `#format=1` `metadata` first so Portage
/// `delete_individual=True` consolidated-only VDB entries preserve all fields
/// even after directory mutations (`CONTENTS` / `NEEDED.ELF.2` / `postinst`),
/// then overlays individual per-field files present in `dbdir`.
pub fn consolidate_metadata_file(dbdir: &Path) -> Result<(), MergeError> {
    let seeded = read_vdb_consolidated_seed(dbdir);
    let mut data: BTreeMap<&str, String> = BTreeMap::new();
    for field in VDB_CONSOLIDATED_FIELDS {
        if let Some(val) = seeded.get(field) {
            data.insert(field, val.clone());
        }
        let fpath = dbdir.join(field);
        match fs::read(&fpath) {
            Ok(bytes) => {
                let text = String::from_utf8_lossy(&bytes);
                let normalized = text.split_whitespace().collect::<Vec<_>>().join(" ");
                data.insert(field, normalized);
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(&fpath, e)),
        }
    }
    if data.is_empty() {
        return Ok(());
    }

    let mut body = String::from("#format=1\n");
    for (k, v) in &data {
        let _ = writeln!(body, "{k}={v}");
    }

    let meta_path = dbdir.join("metadata");
    write_atomic_file(&meta_path, body.as_bytes(), 0o644)?;

    // Stat dbdir AFTER the atomic rename so #dir_mtime matches dbdir's final
    // st_mtime_ns. Appending does not mutate dbdir's directory mtime.
    let st = fs::metadata(dbdir).map_err(|e| io_err(dbdir, e))?;
    let mtime_ns = i128::from(st.mtime()) * 1_000_000_000 + i128::from(st.mtime_nsec());
    let mut f = OpenOptions::new()
        .append(true)
        .open(&meta_path)
        .map_err(|e| io_err(&meta_path, e))?;
    writeln!(f, "#dir_mtime={mtime_ns}").map_err(|e| io_err(&meta_path, e))?;
    f.sync_all().map_err(|e| io_err(&meta_path, e))?;
    Ok(())
}

/// Stages `<vdb_dir>/<category>/-MERGING-<pf>/`, copying `build_info_dir`
/// files and writing `COUNTER`.
pub fn stage_vdb_dir(
    vdb_dir: &Path,
    category: &str,
    pf: &str,
    build_info_dir: &Path,
    counter: u64,
) -> Result<PathBuf, MergeError> {
    validate_single_segment(category, "category")?;
    validate_single_segment(pf, "PF")?;

    if fs::symlink_metadata(vdb_dir).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(io_err(
            vdb_dir,
            std::io::Error::new(ErrorKind::PermissionDenied, "refusing symlink VDB dir"),
        ));
    }
    let cat_dir = vdb_dir.join(category);
    if fs::symlink_metadata(&cat_dir).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(io_err(
            &cat_dir,
            std::io::Error::new(
                ErrorKind::PermissionDenied,
                "refusing symlink VDB category dir",
            ),
        ));
    }
    fs::create_dir_all(&cat_dir).map_err(|e| io_err(&cat_dir, e))?;

    let staging = cat_dir.join(format!("-MERGING-{pf}"));
    if fs::symlink_metadata(&staging).is_ok() {
        remove_dir_all_writable(&staging)?;
    }
    fs::create_dir(&staging).map_err(|e| io_err(&staging, e))?;
    fs::set_permissions(&staging, Permissions::from_mode(0o755))
        .map_err(|e| io_err(&staging, e))?;

    for entry in fs::read_dir(build_info_dir).map_err(|e| io_err(build_info_dir, e))? {
        let entry = entry.map_err(|e| io_err(build_info_dir, e))?;
        let src = entry.path();
        let meta = fs::symlink_metadata(&src).map_err(|e| io_err(&src, e))?;
        if !meta.file_type().is_file() {
            continue;
        }
        let dst = staging.join(entry.file_name());
        fs::copy(&src, &dst).map_err(|e| io_err(&dst, e))?;
        let mode = meta.permissions().mode() & 0o777;
        fs::set_permissions(&dst, Permissions::from_mode(mode)).map_err(|e| io_err(&dst, e))?;
    }

    let counter_file = staging.join("COUNTER");
    write_atomic_file(&counter_file, format!("{counter}\n").as_bytes(), 0o644)?;
    Ok(staging)
}

/// Atomically replaces `final_dir` with `staging_dir` (preserving directory
/// mtime so `metadata`'s `#dir_mtime` stays valid) and `fsync`s both the
/// staging directory and parent directory around the swap to minimize
/// power-loss windows.
///
/// When `final_dir` already exists (same-version reinstall), prefers Linux
/// `renameat2(..., RENAME_EXCHANGE)` so `final_dir` is never absent even for
/// an instant, falling back to a backup-rename sequence only on `ENOSYS`/
/// `EINVAL`/`EOPNOTSUPP`. Post-commit cleanup of the replaced backup directory
/// is non-fatal.
pub fn commit_vdb_dir(staging_dir: &Path, final_dir: &Path) -> Result<(), MergeError> {
    let mut ignored = Vec::new();
    commit_vdb_dir_with_notices(staging_dir, final_dir, &mut ignored)
}

pub(crate) fn commit_vdb_dir_with_notices(
    staging_dir: &Path,
    final_dir: &Path,
    notices: &mut Vec<String>,
) -> Result<(), MergeError> {
    let parent = final_dir.parent().ok_or_else(|| {
        MergeError::InvalidInput(format!(
            "VDB final_dir has no parent: {}",
            final_dir.display()
        ))
    })?;
    if fs::symlink_metadata(parent).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(io_err(
            parent,
            std::io::Error::new(
                ErrorKind::PermissionDenied,
                "refusing symlink VDB category dir",
            ),
        ));
    }
    if fs::symlink_metadata(final_dir).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(io_err(
            final_dir,
            std::io::Error::new(
                ErrorKind::PermissionDenied,
                "refusing symlink VDB entry dir",
            ),
        ));
    }
    fs::create_dir_all(parent).map_err(|e| io_err(parent, e))?;
    fsync_dir_entries(staging_dir)?;

    if fs::symlink_metadata(final_dir).is_ok() {
        let old_to_clean = if crate::sys_unix::renameat2_exchange(staging_dir, final_dir)? {
            // `final_dir` now points to the committed new VDB entry; `staging_dir`
            // holds the replaced old VDB entry.
            crate::sys_unix::fsync_dir(parent).map_err(|e| io_err(parent, e))?;
            staging_dir.to_path_buf()
        } else {
            let name = final_dir
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("pkg");
            let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
            let rand = crate::sys_unix::random_u64();
            let backup = parent.join(format!(
                ".mortis-old-{name}-{}-{seq}-{rand:016x}",
                std::process::id()
            ));
            fs::rename(final_dir, &backup).map_err(|e| io_err(final_dir, e))?;
            if let Err(e) = fs::rename(staging_dir, final_dir) {
                let _ = fs::rename(&backup, final_dir);
                let _ = crate::sys_unix::fsync_dir(parent);
                return Err(io_err(final_dir, e));
            }
            crate::sys_unix::fsync_dir(parent).map_err(|e| io_err(parent, e))?;
            backup
        };
        // Post-commit backup removal is strictly best-effort so a cleanup glitch
        // never aborts `pkg_postinst`, preserved-libs, or soft-blocker updates.
        if let Err(err) = remove_dir_all_writable(&old_to_clean) {
            notices.push(format!(
                "warning: failed to remove replaced VDB backup '{}': {err}",
                old_to_clean.display()
            ));
        } else {
            let _ = crate::sys_unix::fsync_dir(parent);
        }
    } else {
        fs::rename(staging_dir, final_dir).map_err(|e| io_err(final_dir, e))?;
        crate::sys_unix::fsync_dir(parent).map_err(|e| io_err(parent, e))?;
    }
    Ok(())
}

fn fsync_dir_entries(dir: &Path) -> Result<(), MergeError> {
    for entry in fs::read_dir(dir).map_err(|e| io_err(dir, e))? {
        let entry = entry.map_err(|e| io_err(dir, e))?;
        if entry.file_type().is_ok_and(|t| t.is_file()) {
            let p = entry.path();
            if let Ok(f) = fs::File::open(&p) {
                f.sync_all().map_err(|e| io_err(&p, e))?;
            }
        }
    }
    crate::sys_unix::fsync_dir(dir).map_err(|e| io_err(dir, e))
}

/// Writes `BINPKGMD5` into a staged VDB directory.
pub fn write_binpkg_md5(vdb_dir: &Path, md5_hex: &str) -> Result<(), MergeError> {
    let trimmed = md5_hex.trim();
    if !is_md5_hex(trimmed) {
        return Err(MergeError::InvalidInput(format!(
            "invalid BINPKGMD5 digest: '{md5_hex}'"
        )));
    }
    let path = vdb_dir.join("BINPKGMD5");
    write_atomic_file(
        &path,
        format!("{}\n", trimmed.to_ascii_lowercase()).as_bytes(),
        0o644,
    )
}

fn scan_vdb_max_counter(vdb_dir: &Path) -> Result<Option<u64>, MergeError> {
    let cats = match fs::read_dir(vdb_dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(io_err(vdb_dir, e)),
    };
    let mut max_val: Option<u64> = None;
    for cat_entry in cats.flatten() {
        let cat_name = cat_entry.file_name();
        if cat_name.to_string_lossy().starts_with('.')
            || !cat_entry.file_type().is_ok_and(|t| t.is_dir())
        {
            continue;
        }
        let Ok(pkgs) = fs::read_dir(cat_entry.path()) else {
            continue;
        };
        for pkg_entry in pkgs.flatten() {
            let pkg_name = pkg_entry.file_name();
            let s = pkg_name.to_string_lossy();
            if s.starts_with('.')
                || s.starts_with("-MERGING-")
                || !pkg_entry.file_type().is_ok_and(|t| t.is_dir())
            {
                continue;
            }
            if let Some(raw) = read_vdb_field(&pkg_entry.path(), "COUNTER")
                && let Ok(val) = raw.trim().parse::<u64>()
            {
                max_val = Some(max_val.map_or(val, |m| m.max(val)));
            }
        }
    }
    Ok(max_val)
}

pub(crate) fn write_atomic_file(path: &Path, bytes: &[u8], mode: u32) -> Result<(), MergeError> {
    let parent = path.parent().ok_or_else(|| {
        MergeError::InvalidInput(format!("path has no parent: {}", path.display()))
    })?;
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let rand = crate::sys_unix::random_u64();
    let tmp = parent.join(format!(
        ".{name}.mortis.{}.{seq}.{rand:016x}",
        std::process::id()
    ));
    let res = (|| -> Result<(), MergeError> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
            .map_err(|e| io_err(&tmp, e))?;
        f.write_all(bytes).map_err(|e| io_err(&tmp, e))?;
        f.set_permissions(Permissions::from_mode(mode))
            .map_err(|e| io_err(&tmp, e))?;
        f.sync_all().map_err(|e| io_err(&tmp, e))?;
        drop(f);
        fs::rename(&tmp, path).map_err(|e| io_err(path, e))?;
        crate::sys_unix::fsync_dir(parent).map_err(|e| io_err(parent, e))?;
        Ok(())
    })();
    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

fn validate_single_segment(seg: &str, what: &str) -> Result<(), MergeError> {
    if seg.is_empty() || seg == "." || seg == ".." || seg.contains('/') || seg.contains('\0') {
        return Err(MergeError::InvalidInput(format!(
            "invalid {what} segment: '{seg}'"
        )));
    }
    Ok(())
}

fn is_md5_hex(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn io_err(path: &Path, source: std::io::Error) -> MergeError {
    MergeError::Io {
        path: path.to_path_buf(),
        source,
    }
}
