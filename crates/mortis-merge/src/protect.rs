//! Portage `CONFIG_PROTECT`, `CONFIG_PROTECT_MASK`, 3-way MD5/symlink check,
//! `/var/lib/portage/config` (`confmem`), and `._cfgNNNN_` filename allocation.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use md5::{Digest, Md5};
use mortis_store::lock::LockGuard;

use crate::MergeError;
use crate::vdb_write::ContentsEntry;

/// Lowercase MD5 hex digest of a zero-byte file (used to exempt `.keep*` placeholders).
const EMPTY_FILE_MD5: &str = "d41d8cd98f00b204e9800998ecf8427e";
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
    /// incremental exclusions and Portage `ConfigProtect.updateprotect` rules.
    pub fn new(root: &Path, protect_list: &[String], mask_list: &[String]) -> Self {
        let root_norm = normalize_path(root);
        let protect = resolve_tokens(protect_list)
            .into_iter()
            .map(|p| join_rooted(&root_norm, &p))
            .filter(|ppath| {
                ppath.symlink_metadata().is_ok() || ppath.parent().is_some_and(Path::is_dir)
            })
            .collect();
        let protect_mask = resolve_tokens(mask_list)
            .into_iter()
            .map(|p| join_rooted(&root_norm, &p))
            .filter(|ppath| {
                ppath.symlink_metadata().is_ok() || ppath.parent().is_some_and(Path::is_dir)
            })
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

/// Portage `<EROOT>/var/lib/portage/config` (`confmem`) digest cache.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ConfMem {
    /// Map of image-relative absolute path -> last merged protected MD5.
    pub entries: BTreeMap<String, String>,
}

impl ConfMem {
    /// Loads `confmem` from `path` (`Ok(Default)` if missing).
    pub fn load(path: &Path) -> Result<Self, MergeError> {
        let text = match fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(Self::default()),
            Err(source) => {
                return Err(MergeError::Io {
                    path: path.to_path_buf(),
                    source,
                });
            }
        };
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
    pub fn store(&self, path: &Path) -> Result<(), MergeError> {
        let parent = path.parent().unwrap_or_else(|| Path::new("/"));
        fs::create_dir_all(parent).map_err(|source| MergeError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
        let _guard = LockGuard::acquire(path)?;

        let mut content = String::new();
        for (k, v) in &self.entries {
            content.push_str(k);
            content.push(' ');
            content.push_str(v);
            content.push('\n');
        }

        let seq = CONFMEM_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let tmp = parent.join(format!(".{name}.mortis-tmp.{}.{seq}", std::process::id()));
        let res = (|| -> std::io::Result<()> {
            let mut f = File::create(&tmp)?;
            f.write_all(content.as_bytes())?;
            f.sync_all()?;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o644));
            fs::rename(&tmp, path)?;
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

/// Returns true if `dest` is covered by `CONFIG_PROTECT` and not masked by
/// `CONFIG_PROTECT_MASK` (exact Portage `ConfigProtect.isprotected` longest-prefix rule).
pub fn is_protected(protect: &ConfigProtect, dest: &Path) -> bool {
    let obj_path = normalize_path(dest);
    let obj = obj_path.to_string_lossy();
    let mut masked = 0usize;
    let mut protected = 0usize;

    for ppath in &protect.protect {
        let p_norm = normalize_path(ppath);
        let p_str = p_norm.to_string_lossy();
        if p_str.len() <= masked || !prefix_matches(&p_norm, &p_str, &obj) {
            continue;
        }
        protected = p_str.len();
        for pmpath in &protect.protect_mask {
            let pm_norm = normalize_path(pmpath);
            let pm_str = pm_norm.to_string_lossy();
            if pm_str.len() >= protected && prefix_matches(&pm_norm, &pm_str, &obj) {
                masked = pm_str.len();
            }
        }
    }
    protected > masked
}

/// Computes the Portage 3-way `CONFIG_PROTECT` decision (`vartree.py:5952`).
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

    if !is_protected(protect, dest) {
        return Ok(ProtectDecision::Overwrite);
    }

    let (dest_exists, dest_md5, dest_link) = inspect_live_dest(dest)?;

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

    let dedup_token = src_link.or(Some(src_md5));
    let target = new_protect_filename(dest, dedup_token, force)?;
    if target == normalize_path(dest) {
        Ok(ProtectDecision::Overwrite)
    } else {
        Ok(ProtectDecision::Protect { dest: target })
    }
}

/// Allocates the next `._cfgNNNN_<name>` filename, deduplicating against the
/// highest existing `._cfg*` entry when `new_md5` matches (`portage/util/__init__.py:1818`).
pub fn new_protect_filename(
    dest: &Path,
    new_md5: Option<&str>,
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

    if let (Some(last_name), Some(want)) = (last_pfile, new_md5) {
        let old_pfile = normalize_path(&real_dirname.join(&last_name));
        match fs::symlink_metadata(&old_pfile) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    if let Ok(link) = fs::read_link(&old_pfile) {
                        let link_s = link.to_string_lossy();
                        if link_s == want || md5_bytes_hex(link_s.as_bytes()) == want {
                            return Ok(old_pfile);
                        }
                    }
                } else if meta.is_file()
                    && let Ok(digest) = md5_file_hex(&old_pfile)
                    && digest == want
                {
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

fn prefix_matches(prefix_path: &Path, prefix_str: &str, obj: &str) -> bool {
    if obj == prefix_str {
        return true;
    }
    if prefix_str == "/" {
        return obj.starts_with('/');
    }
    // Directory prefixes match children strictly beneath `prefix/`; non-directory
    // file entries require an exact path match (`ConfigProtect.isprotected`).
    let is_dir = fs::metadata(prefix_path).is_ok_and(|m| m.is_dir());
    is_dir && obj.starts_with(prefix_str) && obj.as_bytes().get(prefix_str.len()) == Some(&b'/')
}

fn resolve_tokens(tokens: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for raw in tokens {
        for tok in raw.split_whitespace() {
            if tok == "-*" {
                out.clear();
            } else if let Some(neg) = tok.strip_prefix('-') {
                out.retain(|item| item != neg);
            } else if !out.iter().any(|item| item == tok) {
                out.push(tok.to_owned());
            }
        }
    }
    out
}

fn normalize_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(s) => out.push(s),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from(".")
    } else {
        out
    }
}

fn join_rooted(root: &Path, rel: &str) -> PathBuf {
    normalize_path(&root.join(rel.trim_start_matches('/')))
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
