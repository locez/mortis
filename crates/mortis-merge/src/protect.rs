//! Portage `CONFIG_PROTECT`, `CONFIG_PROTECT_MASK`, 3-way MD5/symlink check,
//! `/var/lib/portage/config` (`confmem`), and `._cfgNNNN_` filename allocation.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use md5::{Digest, Md5};
use mortis_kernel::{DirectCommitToken, DurableTx};
use mortis_store::lock::LockGuard;
use mortis_store::sys::root_path::{join_logical_in_root, normalize_lexical, resolve_in_root_path};
use mortis_store::sys::safe_fs::{random_u64, read_regular_file_capped};

use crate::MergeError;
use crate::lock_rank::{CONFMEM, acquire_best_effort_read_lock};
use crate::vdb_write::ContentsEntry;

/// Lowercase MD5 hex digest of a zero-byte file (used to exempt `.keep*` placeholders).
const EMPTY_FILE_MD5: &str = "d41d8cd98f00b204e9800998ecf8427e";
const MAX_CONFMEM_BYTES: u64 = 32 * 1024 * 1024;
static CONFMEM_TMP_SEQ: AtomicU64 = AtomicU64::new(0);

/// Resolved `CONFIG_PROTECT` / `CONFIG_PROTECT_MASK` matcher (`ConfigProtect`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigProtect {
    /// Target filesystem root (`ROOT`).
    pub root: PathBuf,
    /// Protected directory/file prefixes rooted under `root`.
    pub protect: Vec<PathBuf>,
    /// Unprotected mask prefixes rooted under `root`.
    pub protect_mask: Vec<PathBuf>,
}

impl ConfigProtect {
    /// Builds a [`ConfigProtect`] rooted at `root`, honoring `-*` and `-/path`
    /// incremental exclusions and Portage `ConfigProtect.updateprotect` rules
    /// with `ROOT`-confined symlink resolution. Entries whose parent directory
    /// does not yet exist are retained so newly created directories remain
    /// protected.
    pub fn new(root: &Path, protect_list: &[String], mask_list: &[String]) -> Self {
        Self::new_in_eroot(root, root, protect_list, mask_list)
    }

    /// Prefix-aware [`ConfigProtect`] builder (`vartree.py:2032,2312`):
    /// resolves `CONFIG_PROTECT` / `CONFIG_PROTECT_MASK` tokens relative to
    /// `eroot` (`ROOT + EPREFIX`) while confining symlink traversal strictly to
    /// `root` (`ROOT`) so absolute symlinks inside Prefix never double-prefix.
    pub fn new_in_eroot(
        root: &Path,
        eroot: &Path,
        protect_list: &[String],
        mask_list: &[String],
    ) -> Self {
        let root_norm = normalize_lexical(root);
        let eroot_norm = normalize_lexical(eroot);
        let eprefix = eroot_norm
            .strip_prefix(&root_norm)
            .ok()
            .map(|p| p.to_string_lossy().trim_matches('/').to_owned())
            .unwrap_or_default();
        let prefix_token = |tok: &str| -> String {
            if eprefix.is_empty() {
                tok.to_owned()
            } else {
                let rel = tok.trim_start_matches('/');
                if rel.is_empty() {
                    format!("/{eprefix}")
                } else {
                    format!("/{eprefix}/{rel}")
                }
            }
        };
        let protect = resolve_tokens(protect_list)
            .into_iter()
            .map(|p| join_logical_in_root(&root_norm, &prefix_token(&p)))
            .collect();
        let protect_mask = resolve_tokens(mask_list)
            .into_iter()
            .map(|p| join_logical_in_root(&root_norm, &prefix_token(&p)))
            .collect();
        Self {
            root: root_norm,
            protect,
            protect_mask,
        }
    }
}

/// Outcome of evaluating `CONFIG_PROTECT` for one merged file or symlink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProtectDecision {
    /// Safe to overwrite the live path directly.
    Overwrite,
    /// Write the update to the allocated `._cfgNNNN_<name>` path instead.
    Protect {
        /// Allocated protected destination path.
        dest: PathBuf,
    },
    /// Identical update was already merged previously (`confmem`); skip move.
    SkipConfMem,
}

/// Opaque direct-lock guard for `<EROOT>/var/lib/portage/config` (`confmem`).
/// Its private inner field prevents constructing a guard outside `protect.rs`
/// to forge [`DirectCommitToken`].
#[derive(Debug)]
pub(crate) struct ConfMemGuard {
    _guard: LockGuard,
}

/// Portage `<EROOT>/var/lib/portage/config` (`confmem`) digest cache.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfMem {
    /// Map of image-relative absolute path -> last merged protected MD5.
    pub entries: BTreeMap<String, String>,
}

impl ConfMem {
    /// Loads `confmem` from `path` (`Ok(Default)` if missing), taking a
    /// best-effort Portage advisory lock when the parent directory exists.
    pub fn load(path: &Path) -> Result<Self, MergeError> {
        let _guard = acquire_best_effort_read_lock(path)?;
        Self::load_unlocked(path)
    }

    /// Acquires the Portage advisory lock on `path` (creating its parent
    /// directory if needed) and loads `confmem`, returning both the loaded
    /// table and its opaque [`ConfMemGuard`] so callers can perform an atomic
    /// load-modify-store without lost updates.
    pub(crate) fn load_locked(path: &Path) -> Result<(Self, ConfMemGuard), MergeError> {
        let guard = acquire_confmem_guard(path)?;
        let loaded = Self::load_unlocked(path)?;
        Ok((loaded, guard))
    }

    fn load_unlocked(path: &Path) -> Result<Self, MergeError> {
        reject_symlink_leaf(path)?;
        let bytes = match read_regular_file_capped(path, MAX_CONFMEM_BYTES) {
            Ok(b) => b,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Self::default()),
            Err(source) => {
                return Err(MergeError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
        let text = String::from_utf8_lossy(&bytes);
        let mut entries = BTreeMap::new();
        for raw in text.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.rsplit_once(char::is_whitespace) {
                let key = k.trim();
                let val = v.trim();
                if !key.is_empty() && !val.is_empty() {
                    entries.insert(key.to_owned(), val.to_owned());
                }
            }
        }
        Ok(Self { entries })
    }

    /// Removes `path` from the cache, returning `true` if an entry was present.
    pub fn remove(&mut self, path: &str) -> bool {
        self.entries.remove(path).is_some()
    }

    /// Atomically writes `confmem` back to `path` in Portage `writedict` format.
    ///
    /// Standalone unlocked entrypoint: acquires a fresh direct OFD lock on
    /// `path` inside its own [`DurableTx`]. Intentionally an associated
    /// function (no `&self` receiver) so a `DirectLock<'_, ConfMem, _, _>`
    /// cannot resolve `.store(...)` or `.store_standalone(...)` via `Deref`
    /// and self-deadlock Linux `F_OFD_SETLKW`. Locked callers MUST persist via
    /// `DirectLock::commit_and_unlock` + `store_unlocked`.
    ///
    /// ```compile_fail,E0599
    /// use std::path::Path;
    /// use mortis_kernel::DurableTx;
    /// use mortis_merge::protect::ConfMem;
    ///
    /// let _: Result<(), ()> = DurableTx::new(()).with_locked(|scope, ()| {
    ///     let (_scope, locked) = scope.lock_direct::<1, _, _, ()>(|| Ok((ConfMem::default(), ())))?;
    ///     let _ = locked.store(Path::new("/tmp/config"));
    ///     let _ = locked.unchanged_unlock();
    ///     Ok(())
    /// });
    /// ```
    /// ```compile_fail,E0599
    /// use std::path::Path;
    /// use mortis_kernel::DurableTx;
    /// use mortis_merge::protect::ConfMem;
    ///
    /// let _: Result<(), ()> = DurableTx::new(()).with_locked(|scope, ()| {
    ///     let (_scope, locked) = scope.lock_direct::<1, _, _, ()>(|| Ok((ConfMem::default(), ())))?;
    ///     let _ = locked.store_standalone(Path::new("/tmp/config"));
    ///     let _ = locked.unchanged_unlock();
    ///     Ok(())
    /// });
    /// ```
    pub fn store_standalone(cm: &Self, path: &Path) -> Result<(), MergeError> {
        DurableTx::new(()).with_locked(|scope, ()| {
            let (_scope, locked) = scope.lock_direct::<CONFMEM, _, _, MergeError>(|| {
                Ok((cm, acquire_confmem_guard(path)?))
            })?;
            locked.commit_and_unlock(|cm, tok| cm.store_unlocked(path, tok))
        })
    }

    /// Writes `confmem` atomically immediately before its direct lock releases
    /// (proof-gated by a guard- and rank-bound [`DirectCommitToken`] minted
    /// solely by `DirectLock::commit_and_unlock`).
    pub(crate) fn store_unlocked(
        &self,
        path: &Path,
        _tok: DirectCommitToken<'_, ConfMemGuard, CONFMEM>,
    ) -> Result<(), MergeError> {
        reject_symlink_leaf(path)?;
        let parent = path.parent().unwrap_or_else(|| Path::new("/"));
        fs::create_dir_all(parent).map_err(|source| MergeError::Io {
            path: parent.to_path_buf(),
            source,
        })?;

        let mut content = String::new();
        for (k, v) in &self.entries {
            content.push_str(k);
            content.push(' ');
            content.push_str(v);
            content.push('\n');
        }

        let seq = CONFMEM_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let rand = random_u64();
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let tmp = parent.join(format!(
            ".{name}.mortis-tmp.{}.{seq}.{rand:016x}",
            std::process::id()
        ));
        let res = (|| -> std::io::Result<()> {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o644)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp)?;
            f.write_all(content.as_bytes())?;
            f.set_permissions(fs::Permissions::from_mode(0o644))?;
            f.sync_all()?;
            drop(f);
            fs::rename(&tmp, path)?;
            crate::sys_unix::fsync_dir(parent)?;
            Ok(())
        })();
        if let Err(source) = res {
            let _ = fs::remove_file(&tmp);
            return Err(MergeError::Io {
                path: path.to_path_buf(),
                source,
            });
        }
        Ok(())
    }
}

fn acquire_confmem_guard(path: &Path) -> Result<ConfMemGuard, MergeError> {
    reject_symlink_leaf(path)?;
    let parent = path.parent().unwrap_or_else(|| Path::new("/"));
    fs::create_dir_all(parent).map_err(|source| MergeError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    let guard = LockGuard::acquire_direct(path)?;
    reject_symlink_leaf(path)?;
    Ok(ConfMemGuard { _guard: guard })
}

/// Returns true if `dest` is covered by `CONFIG_PROTECT` and not masked by
/// `CONFIG_PROTECT_MASK` (exact Portage `ConfigProtect.isprotected` lexical
/// longest-prefix rule, checking directory-ness strictly confined within `ROOT`).
pub fn is_protected(protect: &ConfigProtect, dest: &Path) -> bool {
    let root_norm = normalize_lexical(&protect.root);
    let Some(obj_path) = resolve_protect_lexical(&root_norm, dest) else {
        return false;
    };
    let obj = obj_path.to_string_lossy();
    let mut masked = 0usize;
    let mut protected = 0usize;

    for ppath in &protect.protect {
        let Some(p_norm) = resolve_protect_lexical(&root_norm, ppath) else {
            continue;
        };
        let p_str = p_norm.to_string_lossy();
        if p_str.len() <= masked
            || p_str.len() <= protected
            || !prefix_matches(&root_norm, &p_norm, &p_str, &obj)
        {
            continue;
        }
        protected = p_str.len();
        for pmpath in &protect.protect_mask {
            let Some(pm_norm) = resolve_protect_lexical(&root_norm, pmpath) else {
                continue;
            };
            let pm_str = pm_norm.to_string_lossy();
            if pm_str.len() >= protected
                && pm_str.len() > masked
                && prefix_matches(&root_norm, &pm_norm, &pm_str, &obj)
            {
                masked = pm_str.len();
            }
        }
    }
    protected > masked
}

/// Computes the Portage 3-way `CONFIG_PROTECT` decision (`vartree.py:5952`).
///
/// Evaluates [`is_protected`] on the logical root-prefixed path derived from
/// `real_dest` (matching Portage `ConfigProtect`'s lexical path matching even
/// through symlinked subdirectories like `/etc/nginx -> ../persist/nginx`),
/// while performing all live filesystem inspection and `._cfgNNNN_` allocation
/// strictly on the `ROOT`-confined physical path `dest`.
#[allow(clippy::too_many_arguments)]
pub fn decide_protect(
    protect: &ConfigProtect,
    confmem: &mut ConfMem,
    protect_if_modified: bool,
    ignore_confmem: bool,
    dest: &Path,
    real_dest: &str,
    src_md5: &str,
    src_link: Option<&str>,
    installed_entry: Option<&ContentsEntry>,
) -> Result<ProtectDecision, MergeError> {
    // Portage never config-protects zero-byte `.keep*` placeholder files.
    if src_link.is_none()
        && src_md5 == EMPTY_FILE_MD5
        && dest
            .file_name()
            .is_some_and(|n| n.to_string_lossy().starts_with(".keep"))
    {
        return Ok(ProtectDecision::Overwrite);
    }

    let root_norm = normalize_lexical(&protect.root);
    let logical_dest = join_logical_in_root(&root_norm, real_dest);
    if !is_protected(protect, &logical_dest) {
        return Ok(ProtectDecision::Overwrite);
    }

    let phys_dest =
        resolve_in_root_path(&root_norm, dest, false).map_err(|source| MergeError::Io {
            path: dest.to_path_buf(),
            source,
        })?;
    let (dest_exists, dest_md5, dest_link) = inspect_live_dest(&phys_dest)?;

    let mut move_me = true;
    let mut protected = true;
    let mut force = false;

    if let Some(inst) = installed_entry {
        if !dest_exists {
            // Admin deleted/renamed a previously installed protected config (bug #523684):
            // force merging as `._cfg0000_<name>` so the admin is prompted.
            force = true;
        } else if protect_if_modified {
            match inst {
                ContentsEntry::Obj { md5, .. }
                    if dest_link.is_none() && dest_md5.as_deref() == Some(md5.as_str()) =>
                {
                    protected = false;
                }
                ContentsEntry::Sym { target, .. }
                    if dest_link.as_deref() == Some(target.as_str()) =>
                {
                    protected = false;
                }
                _ => {}
            }
        }
    }

    if protected && dest_exists {
        if dest_md5.as_deref() == Some(src_md5) && dest_link.as_deref() == src_link {
            protected = false;
        } else if confmem.entries.get(real_dest).map(String::as_str) == Some(src_md5) {
            move_me = ignore_confmem;
            protected = ignore_confmem;
        }

        if protected
            && (dest_link.is_some() || src_link.is_some())
            && dest_link.as_deref() != src_link
        {
            force = true;
        }

        if move_me {
            confmem
                .entries
                .insert(real_dest.to_owned(), src_md5.to_owned());
        } else if dest_md5.as_deref() == confmem.entries.get(real_dest).map(String::as_str) {
            confmem.entries.remove(real_dest);
        }
    }

    if !move_me {
        return Ok(ProtectDecision::SkipConfMem);
    }
    if !protected {
        return Ok(ProtectDecision::Overwrite);
    }

    let dedup = match src_link {
        Some(link) => Some(ProtectDedup::SymlinkTarget(link)),
        None => Some(ProtectDedup::FileMd5(src_md5)),
    };
    let target = new_protect_filename_typed(&phys_dest, dedup, force)?;
    if target == normalize_path(&phys_dest) {
        Ok(ProtectDecision::Overwrite)
    } else {
        Ok(ProtectDecision::Protect { dest: target })
    }
}

enum ProtectDedup<'a> {
    FileMd5(&'a str),
    SymlinkTarget(&'a str),
    Untyped(&'a str),
}

/// Allocates the next `._cfgNNNN_<name>` filename, deduplicating against the
/// highest existing `._cfg*` entry when `new_md5` matches (`portage/util/__init__.py:1818`).
pub fn new_protect_filename(
    dest: &Path,
    new_md5: Option<&str>,
    force: bool,
) -> Result<PathBuf, MergeError> {
    new_protect_filename_typed(dest, new_md5.map(ProtectDedup::Untyped), force)
}

fn new_protect_filename_typed(
    dest: &Path,
    dedup: Option<ProtectDedup<'_>>,
    force: bool,
) -> Result<PathBuf, MergeError> {
    let dest_norm = normalize_path(dest);
    if !force && fs::symlink_metadata(&dest_norm).is_err() {
        return Ok(dest_norm);
    }

    let real_filename = dest_norm
        .file_name()
        .ok_or_else(|| {
            MergeError::InvalidInput(format!("path has no filename: {}", dest.display()))
        })?
        .to_string_lossy()
        .into_owned();
    let real_dirname = dest_norm.parent().unwrap_or_else(|| Path::new("/"));

    let mut highest: i32 = -1;
    let mut last_pfile: Option<String> = None;

    if let Ok(rd) = fs::read_dir(real_dirname) {
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.len() < 10 || !name.starts_with("._cfg") || name.as_bytes()[9] != b'_' {
                continue;
            }
            if name[10..] != real_filename {
                continue;
            }
            if let Ok(num) = name[5..9].parse::<i32>()
                && num > highest
            {
                highest = num;
                last_pfile = Some(name);
            }
        }
    }

    if let (Some(last_name), Some(want)) = (last_pfile, dedup) {
        let old_pfile = normalize_path(&real_dirname.join(&last_name));
        match fs::symlink_metadata(&old_pfile) {
            Ok(meta) => {
                let matched = match want {
                    ProtectDedup::SymlinkTarget(target) => {
                        meta.file_type().is_symlink()
                            && fs::read_link(&old_pfile)
                                .is_ok_and(|link| link.as_os_str().as_bytes() == target.as_bytes())
                    }
                    ProtectDedup::FileMd5(md5) => {
                        meta.file_type().is_file()
                            && md5_file_hex(&old_pfile).is_ok_and(|digest| digest == md5)
                    }
                    ProtectDedup::Untyped(tok) => {
                        if meta.file_type().is_symlink() {
                            fs::read_link(&old_pfile)
                                .is_ok_and(|link| link.as_os_str().as_bytes() == tok.as_bytes())
                        } else if meta.file_type().is_file() {
                            md5_file_hex(&old_pfile).is_ok_and(|digest| digest == tok)
                        } else {
                            false
                        }
                    }
                };
                if matched {
                    return Ok(old_pfile);
                }
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(source) => {
                return Err(MergeError::Io {
                    path: old_pfile,
                    source,
                });
            }
        }
    }

    let next_num = (highest + 1).max(0);
    Ok(normalize_path(
        &real_dirname.join(format!("._cfg{next_num:04}_{real_filename}")),
    ))
}

fn inspect_live_dest(dest: &Path) -> Result<(bool, Option<String>, Option<String>), MergeError> {
    let meta = match fs::symlink_metadata(dest) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok((false, None, None)),
        Err(source) => {
            return Err(MergeError::Io {
                path: dest.to_path_buf(),
                source,
            });
        }
    };
    if meta.file_type().is_symlink() {
        let link = fs::read_link(dest).map_err(|source| MergeError::Io {
            path: dest.to_path_buf(),
            source,
        })?;
        let link_str = link.to_string_lossy().into_owned();
        let md5 = md5_bytes_hex(link_str.as_bytes());
        Ok((true, Some(md5), Some(link_str)))
    } else if meta.is_file() {
        let md5 = md5_file_hex(dest).map_err(|source| MergeError::Io {
            path: dest.to_path_buf(),
            source,
        })?;
        Ok((true, Some(md5), None))
    } else {
        Ok((true, None, None))
    }
}

fn prefix_matches(root_norm: &Path, prefix_path: &Path, prefix_str: &str, obj: &str) -> bool {
    if obj == prefix_str {
        return true;
    }
    if prefix_str == "/" {
        return obj.starts_with('/');
    }
    if !obj.starts_with(prefix_str) || obj.as_bytes().get(prefix_str.len()) != Some(&b'/') {
        return false;
    }
    // Directory prefixes (including symlinks resolving strictly inside `root_norm`
    // to a directory, or not-yet-created future directories) match children
    // strictly beneath `prefix/`; existing non-directory file entries or dangling
    // symlinks require an exact path match (`ConfigProtect.isprotected`).
    is_dir_or_missing_in_root(root_norm, prefix_path)
}

fn is_dir_or_missing_in_root(root_norm: &Path, prefix_path: &Path) -> bool {
    let Ok(non_follow) = resolve_in_root_path(root_norm, prefix_path, false) else {
        return false;
    };
    match fs::symlink_metadata(&non_follow) {
        Ok(m) if m.file_type().is_dir() => true,
        Ok(m) if m.file_type().is_symlink() => resolve_in_root_path(root_norm, prefix_path, true)
            .ok()
            .and_then(|t| fs::symlink_metadata(&t).ok())
            .is_some_and(|tm| tm.file_type().is_dir()),
        Ok(_) => false,
        Err(e) if e.kind() == ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

fn resolve_protect_lexical(root_norm: &Path, path: &Path) -> Option<PathBuf> {
    let norm = normalize_lexical(path);
    if norm.starts_with(root_norm) {
        Some(norm)
    } else if !path.is_absolute() {
        Some(join_logical_in_root(root_norm, &path.to_string_lossy()))
    } else {
        None
    }
}

fn reject_symlink_leaf(path: &Path) -> Result<(), MergeError> {
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(MergeError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(
                ErrorKind::PermissionDenied,
                "refusing symlink confmem leaf",
            ),
        });
    }
    Ok(())
}

fn resolve_tokens(tokens: &[String]) -> Vec<String> {
    fn norm(s: &str) -> &str {
        let t = s.trim_end_matches('/');
        if t.is_empty() { "/" } else { t }
    }
    let mut out: Vec<String> = Vec::new();
    for raw in tokens {
        for tok in raw.split_whitespace() {
            if tok == "-*" {
                out.clear();
            } else if let Some(neg) = tok.strip_prefix('-') {
                if !neg.is_empty() {
                    let target = norm(neg);
                    out.retain(|item| norm(item) != target);
                }
            } else if !out.iter().any(|item| norm(item) == norm(tok)) {
                out.push(tok.to_owned());
            }
        }
    }
    out
}

fn normalize_path(path: &Path) -> PathBuf {
    normalize_lexical(path)
}

fn md5_file_hex(path: &Path) -> std::io::Result<String> {
    let mut f = File::open(path)?;
    let mut hasher = Md5::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format_hex(&hasher.finalize()))
}

fn md5_bytes_hex(bytes: &[u8]) -> String {
    let mut hasher = Md5::new();
    hasher.update(bytes);
    format_hex(&hasher.finalize())
}

fn format_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}
