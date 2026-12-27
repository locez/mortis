//! Filesystem merge primitives: streaming MD5, two-pass symlink deferral,
//! intra-package hardlinks with propagated xattrs, `ROOT`-confined path
//! resolution, secure `0600` `O_NOFOLLOW` cross-FS copies, fd-based
//! `fchown` -> `fchmod` -> `fsetxattr` -> `futimens` -> `rename`, and atomic
//! FIFO/symlink placement.
//!
//! Owner: `exec` worker.

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, File, Metadata, OpenOptions, Permissions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use md5::{Digest, Md5};
use mortis_kernel::{EffectKey, Journal};

use crate::protect::{ConfMem, ConfigProtect, ProtectDecision};
use crate::root_path::{
    ParentKey, normalize_lexical, normalize_rel_path, parent_key_confined, parent_key_in_root,
    resolve_in_root_path, resolve_in_root_rel,
};
use crate::sys_unix::{
    copy_xattrs, copy_xattrs_to_fd, fchown_best_effort, lchown_best_effort, mkfifo_path,
    random_u64, read_xattrs, set_times_fd, set_times_nofollow, set_xattr_entries,
    set_xattr_entries_fd,
};
use crate::vdb_write::ContentsEntry;
use crate::{MergeConfig, MergeError};

pub(crate) use crate::root_path::{
    eprefix_for, is_env_d_path, is_info_dir_path, is_ld_so_conf_path, is_shared_lib_path,
};
pub use crate::unmerge_ops::{UnmergeReport, unmerge_contents_diff};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
const IO_BUF_CAP: usize = 128 * 1024;
const TEMP_CREATE_ATTEMPTS: usize = 16;

/// One merged item together with any allocated `._cfgNNNN_` path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MovedEntry {
    /// `CONTENTS` record written for this merged item.
    pub entry: ContentsEntry,
    /// Allocated protected destination path, if `CONFIG_PROTECT` redirected it.
    pub protected_path: Option<PathBuf>,
}

/// Result of merging an install image tree into `ROOT`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstallReport {
    /// Complete ordered `CONTENTS` entries recorded for the merged package.
    pub contents: Vec<ContentsEntry>,
    /// Per-item move details.
    pub moved: Vec<MovedEntry>,
    /// All `._cfgNNNN_` paths created during this install.
    pub protected_files: Vec<PathBuf>,
    /// Total regular-file bytes installed (`SIZE`).
    pub total_size: u64,
    /// Non-fatal install warnings (e.g. failed `security.capability` xattr).
    pub notices: Vec<String>,
}

struct InstallCtx<'a> {
    config: &'a MergeConfig,
    root_norm: PathBuf,
    protect: &'a ConfigProtect,
    confmem: &'a mut ConfMem,
    ignore_confmem: bool,
    old_by_path: HashMap<String, &'a ContentsEntry>,
    old_by_key: HashMap<ParentKey, &'a ContentsEntry>,
    hardlinks: HashMap<(u64, u64), PathBuf>,
    copy_buf: Vec<u8>,
    report: InstallReport,
}

impl<'a> InstallCtx<'a> {
    fn record(&mut self, entry: ContentsEntry, protected_path: Option<PathBuf>) {
        if let Some(p) = &protected_path {
            self.report.protected_files.push(p.clone());
        }
        self.report.contents.push(entry.clone());
        self.report.moved.push(MovedEntry {
            entry,
            protected_path,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn place_with_protect(
        &mut self,
        dest: &Path,
        real_dest: &str,
        md5: &str,
        src_link: Option<&str>,
        skip: bool,
        meta: &Metadata,
        mut place: impl FnMut(
            &mut HashMap<(u64, u64), PathBuf>,
            &mut [u8],
            &mut Vec<String>,
            &Path,
        ) -> Result<i64, MergeError>,
    ) -> Result<(Option<PathBuf>, i64), MergeError> {
        let dec = if self.protect.protect.is_empty()
            || skip
            || !crate::protect::is_protected(self.protect, dest)
        {
            ProtectDecision::Overwrite
        } else {
            let norm = normalize_rel_path(real_dest);
            let old = self.old_by_path.get(&norm).copied().or_else(|| {
                parent_key_confined(dest).and_then(|k| self.old_by_key.get(&k).copied())
            });
            let pim = self.config.features.config_protect_if_modified;
            crate::protect::decide_protect(
                self.protect,
                self.confmem,
                pim,
                self.ignore_confmem,
                dest,
                real_dest,
                md5,
                src_link,
                old,
            )?
        };
        match dec {
            ProtectDecision::SkipConfMem => Ok((None, read_mtime_sec(dest, meta))),
            ProtectDecision::Overwrite => Ok((
                None,
                place(
                    &mut self.hardlinks,
                    &mut self.copy_buf,
                    &mut self.report.notices,
                    dest,
                )?,
            )),
            ProtectDecision::Protect { dest: prot } => {
                let sec = place(
                    &mut self.hardlinks,
                    &mut self.copy_buf,
                    &mut self.report.notices,
                    &prot,
                )?;
                Ok((Some(prot), sec))
            }
        }
    }

    fn install_symlink_item(
        &mut self,
        src: &Path,
        rel: &Path,
        target: &Path,
        meta: &Metadata,
        xattrs: Option<&BTreeMap<String, Vec<u8>>>,
    ) -> Result<(), MergeError> {
        ensure_dest_dir(
            &self.root_norm,
            rel.parent().unwrap_or(Path::new("")),
            None,
            self.config,
            &mut self.report.notices,
        )?;
        let real_dest = format!("/{}", rel.to_string_lossy().trim_start_matches('/'));
        let dest = resolve_in_root_rel(&self.root_norm, &real_dest, false);
        let t_str = target.to_string_lossy().into_owned();
        let md5 = hex_lower(&Md5::digest(target.as_os_str().as_bytes()));
        let cfg = self.config;
        let (prot, mtime_sec) = self.place_with_protect(
            &dest,
            &real_dest,
            &md5,
            Some(&t_str),
            false,
            meta,
            |_, _, notices, d| install_symlink(src, d, target, meta, xattrs, cfg, notices),
        )?;
        self.record(
            ContentsEntry::Sym {
                path: real_dest,
                target: t_str,
                mtime_sec,
            },
            prot,
        );
        Ok(())
    }
}

/// Computes the lowercase 32-character hex MD5 digest of `path`.
pub fn compute_md5(path: &Path) -> Result<String, MergeError> {
    let mut buf = vec![0u8; IO_BUF_CAP];
    compute_md5_with_buf(path, &mut buf)
}

fn compute_md5_with_buf(path: &Path, buf: &mut [u8]) -> Result<String, MergeError> {
    let mut file = File::open(path).map_err(|e| io_err(path, e))?;
    let mut hasher = Md5::new();
    loop {
        let n = file.read(buf).map_err(|e| io_err(path, e))?;
        if n == 0 {
            return Ok(hex_lower(&hasher.finalize()));
        }
        hasher.update(&buf[..n]);
    }
}

/// Merges `image_dir` into `config.root` following Portage `mergeme()` +
/// `movefile()` semantics.
pub fn install_image_tree(
    config: &MergeConfig,
    image_dir: &Path,
    protect: &ConfigProtect,
    confmem: &mut ConfMem,
    old_contents: Option<&[ContentsEntry]>,
    downgrade: bool,
) -> Result<InstallReport, MergeError> {
    install_image_tree_with_xattrs(
        config,
        image_dir,
        protect,
        confmem,
        old_contents,
        downgrade,
        None,
    )
}

pub(crate) fn install_image_tree_with_xattrs(
    config: &MergeConfig,
    image_dir: &Path,
    protect: &ConfigProtect,
    confmem: &mut ConfMem,
    old_contents: Option<&[ContentsEntry]>,
    downgrade: bool,
    extra_xattrs: Option<&BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>>,
) -> Result<InstallReport, MergeError> {
    if !image_dir.is_dir() {
        return Err(MergeError::InvalidInput(format!(
            "missing image dir: {}",
            image_dir.display()
        )));
    }
    fs::create_dir_all(&config.root).map_err(|e| io_err(&config.root, e))?;
    let root_norm = normalize_lexical(&config.root);
    let eprefix = eprefix_for(config);

    let mut items = Vec::new();
    collect_image_tree(image_dir, Path::new(""), &mut items)?;
    // Propagate PAX xattrs across intra-package hardlink groups by (dev, ino)
    // so aliases sorting alphabetically before the primary entry keep all xattrs.
    let merged_hl_xattrs = build_hardlink_xattrs(&items, extra_xattrs);

    let old = old_contents.unwrap_or(&[]);
    let mut ctx = InstallCtx {
        config,
        root_norm: root_norm.clone(),
        protect,
        confmem,
        ignore_confmem: config.features.noconfmem || downgrade,
        old_by_path: old
            .iter()
            .map(|e| (normalize_rel_path(e.path()), e))
            .collect(),
        old_by_key: old
            .iter()
            .filter_map(|e| parent_key_in_root(&root_norm, e.path()).map(|k| (k, e)))
            .collect(),
        hardlinks: HashMap::new(),
        copy_buf: vec![0u8; IO_BUF_CAP],
        report: InstallReport::default(),
    };
    let mut deferred = Vec::new();
    let mut deferred_ro_dirs = Vec::new();

    for (src, rel, meta) in items {
        let real_dest = format!("/{}", rel.to_string_lossy().trim_start_matches('/'));
        let ft = meta.file_type();
        let xattrs = if ft.is_file() && meta.nlink() > 1 {
            merged_hl_xattrs
                .get(&(meta.dev(), meta.ino()))
                .or_else(|| extra_xattrs.and_then(|m| m.get(&rel)))
        } else {
            extra_xattrs.and_then(|m| m.get(&rel))
        };

        if ft.is_dir() {
            let defer_ro = (meta.mode() & 0o200) == 0;
            let leaf = (!defer_ro).then_some((src.as_path(), &meta, xattrs));
            let (dest_dir, created) =
                ensure_dest_dir(&root_norm, &rel, leaf, config, &mut ctx.report.notices)?;
            if created && defer_ro {
                deferred_ro_dirs.push((dest_dir, src, meta, xattrs));
            }
            if !is_eprefix_or_ancestor(&real_dest, &eprefix) {
                ctx.record(ContentsEntry::Dir { path: real_dest }, None);
            }
        } else if ft.is_file() {
            ensure_dest_dir(
                &root_norm,
                rel.parent().unwrap_or(Path::new("")),
                None,
                config,
                &mut ctx.report.notices,
            )?;
            let dest = resolve_in_root_rel(&root_norm, &real_dest, false);
            let md5 = compute_md5_with_buf(&src, &mut ctx.copy_buf)?;
            let is_keep = meta.len() == 0
                && dest
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(".keep"));
            let (prot, mtime_sec) = ctx.place_with_protect(
                &dest,
                &real_dest,
                &md5,
                None,
                is_keep,
                &meta,
                |hl, buf, notices, d| {
                    install_regular(&src, d, &meta, xattrs, config, hl, buf, notices)
                },
            )?;
            ctx.report.total_size = ctx.report.total_size.saturating_add(meta.len());
            ctx.record(
                ContentsEntry::Obj {
                    path: real_dest,
                    md5,
                    mtime_sec,
                },
                prot,
            );
        } else if ft.is_fifo() {
            ensure_dest_dir(
                &root_norm,
                rel.parent().unwrap_or(Path::new("")),
                None,
                config,
                &mut ctx.report.notices,
            )?;
            let dest = resolve_in_root_rel(&root_norm, &real_dest, false);
            install_fifo(&src, &dest, &meta, xattrs, config, &mut ctx.report.notices)?;
            ctx.record(ContentsEntry::Fif { path: real_dest }, None);
        } else if ft.is_symlink() {
            let target = fs::read_link(&src).map_err(|e| io_err(&src, e))?;
            let dest = resolve_in_root_rel(&root_norm, &real_dest, false);
            if symlink_target_exists(&root_norm, &dest, &target) {
                ctx.install_symlink_item(&src, &rel, &target, &meta, xattrs)?;
            } else {
                deferred.push((src, rel, target, meta, xattrs));
            }
        }
    }
    for (src, rel, target, meta, xattrs) in deferred {
        ctx.install_symlink_item(&src, &rel, &target, &meta, xattrs)?;
    }
    // Apply read-only directory modes bottom-up after children are installed.
    deferred_ro_dirs.sort_by_key(|(p, _, _, _)| std::cmp::Reverse(p.components().count()));
    for (dest_dir, src_dir, meta, xattrs) in deferred_ro_dirs {
        apply_attrs(
            &src_dir,
            &dest_dir,
            &meta,
            xattrs,
            config,
            &mut ctx.report.notices,
        )?;
        set_times_nofollow(&dest_dir, &meta)?;
    }
    Ok(ctx.report)
}

fn build_hardlink_xattrs(
    items: &[(PathBuf, PathBuf, Metadata)],
    extra_xattrs: Option<&BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>>,
) -> HashMap<(u64, u64), BTreeMap<String, Vec<u8>>> {
    let Some(map) = extra_xattrs else {
        return HashMap::new();
    };
    let mut out: HashMap<(u64, u64), BTreeMap<String, Vec<u8>>> = HashMap::new();
    for (_, rel, meta) in items {
        if meta.file_type().is_file()
            && meta.nlink() > 1
            && let Some(attrs) = map.get(rel)
        {
            out.entry((meta.dev(), meta.ino()))
                .or_default()
                .extend(attrs.iter().map(|(k, v)| (k.clone(), v.clone())));
        }
    }
    out
}

fn collect_image_tree(
    root: &Path,
    rel_dir: &Path,
    out: &mut Vec<(PathBuf, PathBuf, Metadata)>,
) -> Result<(), MergeError> {
    let dir = root.join(rel_dir);
    let mut entries = fs::read_dir(&dir)
        .map_err(|e| io_err(&dir, e))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| io_err(&dir, e))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let (src, rel) = (entry.path(), rel_dir.join(entry.file_name()));
        let meta = fs::symlink_metadata(&src).map_err(|e| io_err(&src, e))?;
        let sub = meta.file_type().is_dir().then(|| rel.clone());
        out.push((src, rel, meta));
        if let Some(sub) = sub {
            collect_image_tree(root, &sub, out)?;
        }
    }
    Ok(())
}

type LeafAttr<'a> = (
    &'a Path,
    &'a Metadata,
    Option<&'a BTreeMap<String, Vec<u8>>>,
);

/// Walks `rel_dir` strictly inside `root_norm`, following existing directory
/// symlinks confined to `root_norm` (merged-usr `/bin -> /usr/bin`,
/// `/lib64 -> usr/lib64`, `/var/run -> /run`) without ever escaping onto host `/`.
/// Replaces a non-directory or broken symlink when permitted by earlier collision
/// checks (e.g. owned file/symlink -> dir upgrades).
///
/// Returns `(resolved_dir_path, created_leaf)`.
fn ensure_dest_dir(
    root_norm: &Path,
    rel_dir: &Path,
    leaf_src: Option<LeafAttr<'_>>,
    config: &MergeConfig,
    notices: &mut Vec<String>,
) -> Result<(PathBuf, bool), MergeError> {
    let mut stack: Vec<OsString> = Vec::new();
    let mut created_leaf = false;

    for comp in rel_dir.components() {
        let seg = match comp {
            Component::Normal(s) => s.to_os_string(),
            Component::ParentDir => {
                stack.pop();
                continue;
            }
            Component::RootDir | Component::CurDir | Component::Prefix(_) => continue,
        };
        let mut cand = root_norm.to_path_buf();
        for s in &stack {
            cand.push(s);
        }
        cand.push(&seg);
        created_leaf = false;

        match fs::symlink_metadata(&cand) {
            Ok(m) if m.file_type().is_dir() => {
                stack.push(seg);
            }
            Ok(m) if m.file_type().is_symlink() => {
                let resolved = resolve_in_root_path(root_norm, &cand, true);
                if fs::symlink_metadata(&resolved).is_ok_and(|rm| rm.file_type().is_dir()) {
                    stack.clear();
                    if let Ok(rel) = resolved.strip_prefix(root_norm) {
                        for c in rel.components() {
                            if let Component::Normal(s) = c {
                                stack.push(s.to_os_string());
                            }
                        }
                    }
                } else {
                    // Blocking non-dir / dangling symlink -> directory upgrade:
                    // move out of the way to `<path>.backup.0000` (matching Portage `vartree.py:5763`).
                    let backup = next_backup_path(&cand);
                    fs::rename(&cand, &backup).map_err(|err| io_err(&cand, err))?;
                    notices.push(format!(
                        "directory '{}' blocked by existing symlink; moved to '{}'",
                        cand.display(),
                        backup.display()
                    ));
                    fs::create_dir(&cand).map_err(|err| io_err(&cand, err))?;
                    stack.push(seg);
                    created_leaf = true;
                }
            }
            Ok(_) => {
                // Blocking regular file / FIFO -> directory upgrade:
                // move out of the way to `<path>.backup.0000` (matching Portage `vartree.py:5763`).
                let backup = next_backup_path(&cand);
                fs::rename(&cand, &backup).map_err(|err| io_err(&cand, err))?;
                notices.push(format!(
                    "directory '{}' blocked by existing file; moved to '{}'",
                    cand.display(),
                    backup.display()
                ));
                fs::create_dir(&cand).map_err(|err| io_err(&cand, err))?;
                stack.push(seg);
                created_leaf = true;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                fs::create_dir(&cand).map_err(|err| io_err(&cand, err))?;
                stack.push(seg);
                created_leaf = true;
            }
            Err(e) => return Err(io_err(&cand, e)),
        }
    }

    let mut cur = root_norm.to_path_buf();
    for s in &stack {
        cur.push(s);
    }
    if created_leaf && let Some((src, meta, xattrs)) = leaf_src {
        apply_attrs(src, &cur, meta, xattrs, config, notices)?;
        set_times_nofollow(&cur, meta)?;
    }
    Ok((cur, created_leaf))
}

/// Returns true when `eprefix` is non-empty and `path` equals `eprefix` or is
/// an ancestor directory above `eprefix` (Portage never records or unmerges the
/// prefix offset directories themselves in VDB `CONTENTS`, `vartree.py:2969`).
pub(crate) fn is_eprefix_or_ancestor(path: &str, eprefix: &str) -> bool {
    let ep = eprefix.trim_matches('/');
    if ep.is_empty() {
        return false;
    }
    let norm = normalize_rel_path(path);
    let rel = norm.trim_start_matches('/');
    rel.is_empty()
        || rel == ep
        || ep
            .strip_prefix(rel)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Allocates `<path>.backup.0000` (first unused 4-digit slot), matching
/// Portage's `dblink._new_backup_path` (`vartree.py:5314-5331`).
fn next_backup_path(dest: &Path) -> PathBuf {
    let base = dest.as_os_str();
    for idx in 0u32..10_000 {
        let mut cand = base.to_os_string();
        cand.push(format!(".backup.{idx:04}"));
        let p = PathBuf::from(cand);
        if fs::symlink_metadata(&p).is_err() {
            return p;
        }
    }
    let mut fallback = base.to_os_string();
    fallback.push(format!(".backup.{:016x}", random_u64()));
    PathBuf::from(fallback)
}

#[allow(clippy::too_many_arguments)]
fn install_regular(
    src: &Path,
    dest: &Path,
    meta: &Metadata,
    extra_xattrs: Option<&BTreeMap<String, Vec<u8>>>,
    config: &MergeConfig,
    hardlinks: &mut HashMap<(u64, u64), PathBuf>,
    copy_buf: &mut [u8],
    notices: &mut Vec<String>,
) -> Result<i64, MergeError> {
    let key = (meta.dev(), meta.ino());
    let same_fs = dest
        .parent()
        .and_then(|p| fs::metadata(p).ok())
        .is_some_and(|m| m.dev() == meta.dev());
    let existing = (meta.nlink() > 1).then(|| hardlinks.get(&key)).flatten();
    let existing_same_inode = existing.is_some_and(|p| {
        fs::symlink_metadata(p).is_ok_and(|em| em.dev() == meta.dev() && em.ino() == meta.ino())
    });

    // Fast path: O(1) same-FS atomic `rename(2)` (matching Portage `movefile.py`),
    // preserving intra-package hardlinks without copying bytes. Falls back cleanly
    // on `EXDEV` (cross-mount) or read-only source staging dirs (`EACCES`/`EPERM`).
    if same_fs && (existing.is_none() || existing_same_inode) {
        if existing.is_none() {
            apply_attrs_inplace(src, meta, extra_xattrs, config, notices)?;
        }
        match fs::rename(src, dest) {
            Ok(()) => {
                set_times_nofollow(dest, meta)?;
                if meta.nlink() > 1 && existing.is_none() {
                    hardlinks.insert(key, dest.to_path_buf());
                }
                return Ok(read_mtime_sec(dest, meta));
            }
            Err(e)
                if matches!(
                    e.raw_os_error(),
                    Some(libc::EXDEV | libc::EACCES | libc::EPERM | libc::EROFS)
                ) => {}
            Err(e) => return Err(io_err(dest, e)),
        }
    }

    // Cross-FS (`EXDEV`) or read-only staging fallback: create sibling temp file
    // with `O_CREAT | O_EXCL | O_NOFOLLOW` + mode `0o600` and unpredictable
    // suffix, copy bytes, apply ownership/mode/xattrs/timestamps via fd BEFORE
    // atomic `rename` (never exposing `0600` secrets or clobbering symlinks).
    let (tmp, journal, linked) = if let Some(ex) = existing {
        match create_hardlink_temp_sibling(ex, dest) {
            Ok((tmp, journal)) => (tmp, journal, true),
            Err(_) => {
                let (tmp, journal) =
                    copy_to_secure_temp(src, dest, meta, extra_xattrs, config, copy_buf, notices)?;
                (tmp, journal, false)
            }
        }
    } else {
        let (tmp, journal) =
            copy_to_secure_temp(src, dest, meta, extra_xattrs, config, copy_buf, notices)?;
        (tmp, journal, false)
    };
    fs::rename(&tmp, dest).map_err(|e| io_err(dest, e))?;
    let _ = journal.commit();
    if linked {
        set_times_nofollow(dest, meta)?;
    }
    if meta.nlink() > 1 && !linked {
        hardlinks.entry(key).or_insert_with(|| dest.to_path_buf());
    }
    Ok(read_mtime_sec(dest, meta))
}

fn copy_to_secure_temp(
    src: &Path,
    dest: &Path,
    meta: &Metadata,
    extra_xattrs: Option<&BTreeMap<String, Vec<u8>>>,
    config: &MergeConfig,
    copy_buf: &mut [u8],
    notices: &mut Vec<String>,
) -> Result<(PathBuf, Journal), MergeError> {
    let mut r = File::open(src).map_err(|e| io_err(src, e))?;
    let (tmp, mut w) = create_secure_temp_file(dest)?;
    let journal = temp_file_journal(&tmp);

    loop {
        let n = r.read(copy_buf).map_err(|e| io_err(src, e))?;
        if n == 0 {
            break;
        }
        w.write_all(&copy_buf[..n]).map_err(|e| io_err(&tmp, e))?;
    }

    // Apply ownership -> mode (after chown to keep SUID/SGID) -> xattrs -> timestamps
    // strictly on the open fd BEFORE `rename`.
    fchown_best_effort(&w, &tmp, meta.uid(), meta.gid())?;
    w.set_permissions(Permissions::from_mode(meta.mode() & 0o7777))
        .map_err(|e| io_err(&tmp, e))?;
    if config.features.xattr {
        if let Some(attrs) = extra_xattrs {
            set_xattr_entries_fd(&w, &tmp, attrs, &config.xattr_exclude, notices)?;
        }
        copy_xattrs_to_fd(src, &w, &tmp, &config.xattr_exclude, notices)?;
    }
    set_times_fd(&w, &tmp, meta)?;
    drop(w);
    Ok((tmp, journal))
}

fn create_secure_temp_file(dest: &Path) -> Result<(PathBuf, File), MergeError> {
    for _ in 0..TEMP_CREATE_ATTEMPTS {
        let tmp = alloc_temp_sibling(dest);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)
        {
            Ok(f) => return Ok((tmp, f)),
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(io_err(&tmp, e)),
        }
    }
    Err(io_err(
        dest,
        io::Error::new(
            ErrorKind::AlreadyExists,
            "exhausted unique temp file attempts",
        ),
    ))
}

fn create_hardlink_temp_sibling(ex: &Path, dest: &Path) -> Result<(PathBuf, Journal), MergeError> {
    for _ in 0..TEMP_CREATE_ATTEMPTS {
        let tmp = alloc_temp_sibling(dest);
        match fs::hard_link(ex, &tmp) {
            Ok(()) => {
                let journal = temp_file_journal(&tmp);
                return Ok((tmp, journal));
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(io_err(&tmp, e)),
        }
    }
    Err(io_err(
        dest,
        io::Error::new(
            ErrorKind::AlreadyExists,
            "exhausted unique temp hardlink attempts",
        ),
    ))
}

fn install_fifo(
    src: &Path,
    dest: &Path,
    meta: &Metadata,
    extra_xattrs: Option<&BTreeMap<String, Vec<u8>>>,
    config: &MergeConfig,
    notices: &mut Vec<String>,
) -> Result<(), MergeError> {
    // Portage (`vartree.py:503`) never overwrites an existing live FIFO so
    // attached readers/writers are not disrupted.
    if fs::symlink_metadata(dest).is_ok() {
        return Ok(());
    }
    let mut tmp = None;
    for _ in 0..TEMP_CREATE_ATTEMPTS {
        let cand = alloc_temp_sibling(dest);
        match mkfifo_path(&cand, 0o600) {
            Ok(()) => {
                tmp = Some(cand);
                break;
            }
            Err(MergeError::Io { ref source, .. }) if source.kind() == ErrorKind::AlreadyExists => {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    let tmp = tmp.ok_or_else(|| {
        io_err(
            dest,
            io::Error::new(ErrorKind::AlreadyExists, "exhausted temp FIFO attempts"),
        )
    })?;
    let journal = temp_file_journal(&tmp);
    apply_attrs(src, &tmp, meta, extra_xattrs, config, notices)?;
    set_times_nofollow(&tmp, meta)?;
    fs::rename(&tmp, dest).map_err(|e| io_err(dest, e))?;
    let _ = journal.commit();
    Ok(())
}

fn install_symlink(
    src: &Path,
    dest: &Path,
    target: &Path,
    meta: &Metadata,
    extra_xattrs: Option<&BTreeMap<String, Vec<u8>>>,
    config: &MergeConfig,
    notices: &mut Vec<String>,
) -> Result<i64, MergeError> {
    let mut tmp = None;
    for _ in 0..TEMP_CREATE_ATTEMPTS {
        let cand = alloc_temp_sibling(dest);
        match symlink(target, &cand) {
            Ok(()) => {
                tmp = Some(cand);
                break;
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(io_err(&cand, e)),
        }
    }
    let tmp = tmp.ok_or_else(|| {
        io_err(
            dest,
            io::Error::new(ErrorKind::AlreadyExists, "exhausted temp symlink attempts"),
        )
    })?;
    let journal = temp_file_journal(&tmp);
    lchown_best_effort(&tmp, meta.uid(), meta.gid())?;
    if config.features.xattr {
        if let Some(attrs) = extra_xattrs {
            set_xattr_entries(&tmp, attrs, &config.xattr_exclude, notices)?;
        }
        copy_xattrs(src, &tmp, &config.xattr_exclude, notices)?;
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
fn apply_attrs_inplace(
    path: &Path,
    meta: &Metadata,
    extra_xattrs: Option<&BTreeMap<String, Vec<u8>>>,
    cfg: &MergeConfig,
    notices: &mut Vec<String>,
) -> Result<(), MergeError> {
    let target_mode = meta.mode() & 0o7777;
    let cur_mode = fs::symlink_metadata(path)
        .map_err(|e| io_err(path, e))?
        .mode()
        & 0o7777;
    if cur_mode != target_mode {
        fs::set_permissions(path, Permissions::from_mode(target_mode))
            .map_err(|e| io_err(path, e))?;
    }
    if cfg.features.xattr
        && let Some(attrs) = extra_xattrs
    {
        let live = read_xattrs(path, &cfg.xattr_exclude);
        let missing: BTreeMap<String, Vec<u8>> = attrs
            .iter()
            .filter(|(k, _)| !live.contains_key(k.as_str()))
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        if !missing.is_empty() {
            set_xattr_entries(path, &missing, &cfg.xattr_exclude, notices)?;
        }
    }
    Ok(())
}

/// Applies `lchown` -> `chmod` (strictly after `chown` to keep SUID/SGID) ->
/// PAX xattrs first, then live `src` xattrs last so `pkg_preinst`/`fcaps` wins.
fn apply_attrs(
    src: &Path,
    dest: &Path,
    meta: &Metadata,
    extra_xattrs: Option<&BTreeMap<String, Vec<u8>>>,
    cfg: &MergeConfig,
    notices: &mut Vec<String>,
) -> Result<(), MergeError> {
    lchown_best_effort(dest, meta.uid(), meta.gid())?;
    fs::set_permissions(dest, Permissions::from_mode(meta.mode() & 0o7777))
        .map_err(|e| io_err(dest, e))?;
    if cfg.features.xattr {
        if let Some(attrs) = extra_xattrs {
            set_xattr_entries(dest, attrs, &cfg.xattr_exclude, notices)?;
        }
        copy_xattrs(src, dest, &cfg.xattr_exclude, notices)?;
    }
    Ok(())
}

fn temp_file_journal(tmp: &Path) -> Journal {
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

fn symlink_target_exists(root_norm: &Path, dest: &Path, target: &Path) -> bool {
    let resolved = if target.is_absolute() {
        resolve_in_root_rel(root_norm, &target.to_string_lossy(), false)
    } else {
        let base_rel = dest
            .parent()
            .and_then(|p| p.strip_prefix(root_norm).ok())
            .unwrap_or(Path::new(""));
        let joined = base_rel.join(target);
        resolve_in_root_rel(root_norm, &joined.to_string_lossy(), false)
    };
    fs::symlink_metadata(resolved).is_ok()
}

fn read_mtime_sec(dest: &Path, fallback: &Metadata) -> i64 {
    fs::symlink_metadata(dest).map_or_else(|_| fallback.mtime(), |m| m.mtime())
}

fn alloc_temp_sibling(dest: &Path) -> PathBuf {
    let n = format!(
        ".mortis-tmp.{}.{}.{:016x}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed),
        random_u64()
    );
    dest.parent()
        .map_or_else(|| PathBuf::from(&n), |p| p.join(&n))
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            let _ = write!(&mut s, "{b:02x}");
            s
        })
}

fn io_err(path: &Path, source: io::Error) -> MergeError {
    MergeError::Io {
        path: path.to_path_buf(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn apply_attrs_prefers_live_src_xattrs_over_stale_pax_xattrs() {
        let dir = std::env::temp_dir().join(format!("mortis-xattr-order-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let src = dir.join("src");
        let dst = dir.join("dst");
        fs::write(&src, b"bin").unwrap();
        fs::write(&dst, b"bin").unwrap();

        let mut live = BTreeMap::new();
        live.insert("user.fcaps".to_owned(), b"from-preinst".to_vec());
        live.insert("user.liveonly".to_owned(), b"live-val".to_vec());
        let mut warnings = Vec::new();
        set_xattr_entries(&src, &live, &[], &mut warnings).unwrap();
        // Skip only if filesystem does not support user.* xattrs (e.g. tmpfs without CONFIG_TMPFS_XATTR).
        if read_xattrs(&src, &[]).get("user.fcaps").map(Vec::as_slice) != Some(b"from-preinst") {
            let _ = fs::remove_dir_all(&dir);
            return;
        }

        let mut pax = BTreeMap::new();
        pax.insert("user.fcaps".to_owned(), b"stale-archive".to_vec());
        pax.insert("user.paxonly".to_owned(), b"from-archive".to_vec());
        let cfg = MergeConfig {
            root: dir.clone(),
            eroot: dir.clone(),
            config_root: dir.clone(),
            vdb_dir: dir.join("vdb"),
            tmpdir: dir.join("tmp"),
            config_protect: Vec::new(),
            config_protect_mask: Vec::new(),
            collision_ignore: Vec::new(),
            xattr_exclude: Vec::new(),
            install_mask: Vec::new(),
            has_user_bashrc: false,
            features: crate::MergeFeatures::default(),
        };
        let meta = fs::symlink_metadata(&src).unwrap();
        apply_attrs(&src, &dst, &meta, Some(&pax), &cfg, &mut warnings).unwrap();

        let got = read_xattrs(&dst, &[]);
        assert_eq!(
            got.get("user.fcaps").map(Vec::as_slice),
            Some(&b"from-preinst"[..])
        );
        assert_eq!(
            got.get("user.liveonly").map(Vec::as_slice),
            Some(&b"live-val"[..])
        );
        assert_eq!(
            got.get("user.paxonly").map(Vec::as_slice),
            Some(&b"from-archive"[..])
        );
        let _ = fs::remove_dir_all(&dir);
    }
}
