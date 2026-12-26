//! Filesystem merge & unmerge primitives: streaming MD5, two-pass symlink
//! deferral, intra-package hardlinks, `chown` -> `chmod` -> `lsetxattr` ->
//! `rename` -> `utimensat`, and safe unmerge with bottom-up empty dir cleanup.
//!
//! Owner: `exec` worker.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::ffi::OsString;
use std::fmt::Write as _;
use std::fs::{self, File, Metadata, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use md5::{Digest, Md5};
use mortis_kernel::{EffectKey, Journal};

use crate::protect::{ConfMem, ConfigProtect, ProtectDecision};
use crate::sys_unix::{
    copy_xattrs, lchown_best_effort, mkfifo_path, read_xattrs, set_times_nofollow,
    set_xattr_entries,
};
use crate::vdb_write::ContentsEntry;
use crate::{MergeConfig, MergeError};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
const IO_BUF_CAP: usize = 128 * 1024;
type ParentKey = (u64, u64, OsString);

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
}

/// Result of unmerging a package's files from `ROOT`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UnmergeReport {
    /// Number of regular files, symlinks, and FIFOs removed.
    pub removed_files: usize,
    /// Number of empty directories removed bottom-up.
    pub removed_dirs: usize,
    /// Files retained (modified protected configs or preserved shared libs).
    pub preserved_files: Vec<PathBuf>,
    /// Non-fatal lifecycle notices (e.g. `pkg_prerm`/`pkg_postrm` warnings).
    pub notices: Vec<String>,
    /// True if any removed non-directory entry lay under `/etc/env.d/` (or `<EPREFIX>/etc/env.d/`).
    pub touched_env_d: bool,
    /// True if any removed non-directory entry looked like a shared library or
    /// `preserved_libs_registry` changed.
    pub touched_shared_libs: bool,
    /// True if any removed non-directory entry lay under `/usr/share/info/`
    /// (or `<EPREFIX>/usr/share/info/`).
    pub touched_info_dir: bool,
}

struct InstallCtx<'a> {
    config: &'a MergeConfig,
    protect: &'a ConfigProtect,
    confmem: &'a mut ConfMem,
    ignore_confmem: bool,
    old_by_path: HashMap<&'a str, &'a ContentsEntry>,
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
            &Path,
        ) -> Result<i64, MergeError>,
    ) -> Result<(Option<PathBuf>, i64), MergeError> {
        let dec = if self.protect.protect.is_empty()
            || skip
            || !crate::protect::is_protected(self.protect, dest)
        {
            ProtectDecision::Overwrite
        } else {
            let old = self
                .old_by_path
                .get(real_dest)
                .copied()
                .or_else(|| parent_key(dest).and_then(|k| self.old_by_key.get(&k).copied()));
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
            ProtectDecision::Overwrite => {
                Ok((None, place(&mut self.hardlinks, &mut self.copy_buf, dest)?))
            }
            ProtectDecision::Protect { dest: prot } => {
                let sec = place(&mut self.hardlinks, &mut self.copy_buf, &prot)?;
                Ok((Some(prot), sec))
            }
        }
    }

    fn install_symlink_item(
        &mut self,
        rel: &Path,
        target: &Path,
        meta: &Metadata,
    ) -> Result<(), MergeError> {
        ensure_dest_dir(
            &self.config.root,
            rel.parent().unwrap_or(Path::new("")),
            None,
            self.config,
        )?;
        let real_dest = format!("/{}", rel.to_string_lossy().trim_start_matches('/'));
        let dest = join_root(&self.config.root, &real_dest);
        let t_str = target.to_string_lossy().into_owned();
        let md5 = hex_lower(&Md5::digest(target.as_os_str().as_bytes()));
        let (prot, mtime_sec) = self.place_with_protect(
            &dest,
            &real_dest,
            &md5,
            Some(&t_str),
            false,
            meta,
            |_, _, d| install_symlink(d, target, meta),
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

    let mut items = Vec::new();
    collect_image_tree(image_dir, Path::new(""), &mut items)?;
    let old = old_contents.unwrap_or(&[]);
    let mut ctx = InstallCtx {
        config,
        protect,
        confmem,
        ignore_confmem: config.features.noconfmem || downgrade,
        old_by_path: old.iter().map(|e| (e.path(), e)).collect(),
        old_by_key: old
            .iter()
            .filter_map(|e| parent_key(&join_root(&config.root, e.path())).map(|k| (k, e)))
            .collect(),
        hardlinks: HashMap::new(),
        copy_buf: vec![0u8; IO_BUF_CAP],
        report: InstallReport::default(),
    };
    let mut deferred = Vec::new();
    let mut deferred_ro_dirs = Vec::new();

    for (src, rel, meta) in items {
        let real_dest = format!("/{}", rel.to_string_lossy().trim_start_matches('/'));
        let dest = join_root(&config.root, &real_dest);
        let xattrs = extra_xattrs.and_then(|m| m.get(&rel));
        let ft = meta.file_type();
        if ft.is_dir() {
            let defer_ro = (meta.mode() & 0o200) == 0;
            let leaf = (!defer_ro).then_some((src.as_path(), &meta, xattrs));
            let created = ensure_dest_dir(&config.root, &rel, leaf, config)?;
            if created && defer_ro {
                deferred_ro_dirs.push((dest, src, meta, xattrs));
            }
            ctx.record(ContentsEntry::Dir { path: real_dest }, None);
        } else if ft.is_file() {
            ensure_dest_dir(
                &config.root,
                rel.parent().unwrap_or(Path::new("")),
                None,
                config,
            )?;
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
                |hl, buf, d| install_regular(&src, d, &meta, xattrs, config, hl, buf),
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
                &config.root,
                rel.parent().unwrap_or(Path::new("")),
                None,
                config,
            )?;
            if fs::symlink_metadata(&dest).is_ok_and(|m| !m.file_type().is_dir()) {
                fs::remove_file(&dest).map_err(|e| io_err(&dest, e))?;
            }
            mkfifo_path(&dest, meta.mode())?;
            apply_attrs(&src, &dest, &meta, xattrs, config)?;
            set_times_nofollow(&dest, &meta)?;
            ctx.record(ContentsEntry::Fif { path: real_dest }, None);
        } else if ft.is_symlink() {
            let target = fs::read_link(&src).map_err(|e| io_err(&src, e))?;
            if symlink_target_exists(&config.root, &dest, &target) {
                ctx.install_symlink_item(&rel, &target, &meta)?;
            } else {
                deferred.push((rel, target, meta));
            }
        }
    }
    for (rel, target, meta) in deferred {
        ctx.install_symlink_item(&rel, &target, &meta)?;
    }
    // Apply read-only directory modes bottom-up after children are installed.
    deferred_ro_dirs.sort_by_key(|(p, _, _, _)| std::cmp::Reverse(p.components().count()));
    for (dest_dir, src_dir, meta, xattrs) in deferred_ro_dirs {
        apply_attrs(&src_dir, &dest_dir, &meta, xattrs, config)?;
        set_times_nofollow(&dest_dir, &meta)?;
    }
    Ok(ctx.report)
}

/// Unmerges entries from `old_contents` that are not superseded by
/// `keep_contents`, respecting `preserve_paths` and modified `CONFIG_PROTECT`
/// files, then prunes empty directories bottom-up.
pub fn unmerge_contents_diff(
    config: &MergeConfig,
    old_contents: &[ContentsEntry],
    keep_contents: &[ContentsEntry],
    preserve_paths: &[PathBuf],
    protect: &ConfigProtect,
) -> Result<UnmergeReport, MergeError> {
    let keep_paths: HashSet<&str> = keep_contents.iter().map(ContentsEntry::path).collect();
    let keep_keys: HashSet<ParentKey> = keep_contents
        .iter()
        .filter_map(|e| parent_key(&join_root(&config.root, e.path())))
        .collect();
    let keep_dir_inodes: HashSet<(u64, u64)> = keep_contents
        .iter()
        .filter(|e| matches!(e, ContentsEntry::Dir { .. }))
        .filter_map(|e| {
            fs::metadata(join_root(&config.root, e.path()))
                .ok()
                .filter(|m| m.is_dir())
                .map(|m| (m.dev(), m.ino()))
        })
        .collect();
    let to_live = |p: &PathBuf| {
        if p.starts_with(&config.root) {
            p.clone()
        } else {
            join_root(&config.root, &p.to_string_lossy())
        }
    };
    let preserve_live: HashSet<PathBuf> = preserve_paths.iter().map(to_live).collect();
    let preserve_keys: HashSet<ParentKey> =
        preserve_live.iter().filter_map(|p| parent_key(p)).collect();

    let eprefix = eprefix_for(config);
    let (mut report, mut dirs) = (UnmergeReport::default(), Vec::new());
    for entry in old_contents {
        if let ContentsEntry::Dir { path } = entry {
            dirs.push(path.as_str());
            continue;
        }
        let live = join_root(&config.root, entry.path());
        let meta = match fs::symlink_metadata(&live) {
            Ok(m) if !m.file_type().is_dir() => m,
            Ok(_) => continue,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => return Err(io_err(&live, e)),
        };
        let key = parent_key(&live);
        if keep_paths.contains(entry.path()) || key.as_ref().is_some_and(|k| keep_keys.contains(k))
        {
            continue;
        }
        if preserve_live.contains(&live)
            || key.as_ref().is_some_and(|k| preserve_keys.contains(k))
            || (!protect.protect.is_empty()
                && crate::protect::is_protected(protect, &live)
                && is_protected_modified(entry, &live, &meta)?)
        {
            report.preserved_files.push(live);
            continue;
        }
        match fs::remove_file(&live) {
            Ok(()) => {
                report.removed_files += 1;
                if is_env_d_path(entry.path(), &eprefix) {
                    report.touched_env_d = true;
                }
                if is_shared_lib_path(entry.path()) {
                    report.touched_shared_libs = true;
                }
                if is_info_dir_path(entry.path(), &eprefix) {
                    report.touched_info_dir = true;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(&live, e)),
        }
    }

    // Prune empty directories bottom-up (longest paths first); never unlink symlinks
    // or directories still owned by `keep_contents` (matching `vartree.py:3005-3078`).
    dirs.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| b.cmp(a)));
    dirs.dedup();
    for dir_path in dirs {
        if keep_paths.contains(dir_path) {
            continue;
        }
        let live = join_root(&config.root, dir_path);
        if live == config.root || parent_key(&live).is_some_and(|k| keep_keys.contains(&k)) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&live) else {
            continue;
        };
        if !meta.file_type().is_dir() || keep_dir_inodes.contains(&(meta.dev(), meta.ino())) {
            continue;
        }
        if fs::remove_dir(&live).is_ok() {
            report.removed_dirs += 1;
        }
    }
    Ok(report)
}

fn is_protected_modified(
    entry: &ContentsEntry,
    live: &Path,
    meta: &Metadata,
) -> Result<bool, MergeError> {
    let ft = meta.file_type();
    match entry {
        ContentsEntry::Obj { md5, .. } if ft.is_file() => Ok(compute_md5(live)? != *md5),
        ContentsEntry::Sym { target, .. } if ft.is_symlink() => Ok(fs::read_link(live)
            .map_err(|e| io_err(live, e))?
            .to_string_lossy()
            != target.as_str()),
        _ => Ok(false),
    }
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

/// Walks `rel_dir` under `root`, following existing directory symlinks
/// (merged-usr `/bin -> usr/bin`, `/lib64 -> usr/lib64`) without replacing them.
/// Returns `true` when the leaf directory was newly created.
fn ensure_dest_dir(
    root: &Path,
    rel_dir: &Path,
    leaf_src: Option<LeafAttr<'_>>,
    config: &MergeConfig,
) -> Result<bool, MergeError> {
    let (mut cur, mut created_leaf) = (root.to_path_buf(), false);
    for comp in rel_dir.components().filter_map(|c| match c {
        Component::Normal(s) => Some(s),
        _ => None,
    }) {
        cur.push(comp);
        created_leaf = false;
        match fs::symlink_metadata(&cur) {
            Ok(m) if m.file_type().is_dir() => {}
            Ok(m)
                if m.file_type().is_symlink()
                    && fs::metadata(&cur).map_err(|e| io_err(&cur, e))?.is_dir() => {}
            Ok(_) => {
                return Err(io_err(
                    &cur,
                    io::Error::new(io::ErrorKind::AlreadyExists, "non-directory exists"),
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::create_dir(&cur).map_err(|err| io_err(&cur, err))?;
                created_leaf = true;
            }
            Err(e) => return Err(io_err(&cur, e)),
        }
    }
    if created_leaf && let Some((src, meta, xattrs)) = leaf_src {
        apply_attrs(src, &cur, meta, xattrs, config)?;
        set_times_nofollow(&cur, meta)?;
    }
    Ok(created_leaf)
}

fn install_regular(
    src: &Path,
    dest: &Path,
    meta: &Metadata,
    extra_xattrs: Option<&BTreeMap<String, Vec<u8>>>,
    config: &MergeConfig,
    hardlinks: &mut HashMap<(u64, u64), PathBuf>,
    copy_buf: &mut [u8],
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
            apply_attrs_inplace(src, meta, extra_xattrs, config)?;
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

    // Cross-FS (`EXDEV`) or read-only staging fallback: 128 KiB streaming copy
    // (or intra-package `hard_link`) to sibling temp file -> atomic `rename`.
    let tmp = alloc_temp_sibling(dest);
    let journal = temp_file_journal(&tmp);
    let linked = existing.is_some_and(|ex| fs::hard_link(ex, &tmp).is_ok());
    if !linked {
        copy_file_buffered(src, &tmp, copy_buf)?;
        apply_attrs(src, &tmp, meta, extra_xattrs, config)?;
    }
    fs::rename(&tmp, dest).map_err(|e| io_err(dest, e))?;
    let _ = journal.commit();
    set_times_nofollow(dest, meta)?;
    if meta.nlink() > 1 && !linked {
        hardlinks.entry(key).or_insert_with(|| dest.to_path_buf());
    }
    Ok(read_mtime_sec(dest, meta))
}

fn copy_file_buffered(src: &Path, dst: &Path, buf: &mut [u8]) -> Result<(), MergeError> {
    let mut r = File::open(src).map_err(|e| io_err(src, e))?;
    let mut w = File::create(dst).map_err(|e| io_err(dst, e))?;
    loop {
        let n = r.read(buf).map_err(|e| io_err(src, e))?;
        if n == 0 {
            return Ok(());
        }
        w.write_all(&buf[..n]).map_err(|e| io_err(dst, e))?;
    }
}

fn install_symlink(dest: &Path, target: &Path, meta: &Metadata) -> Result<i64, MergeError> {
    let tmp = alloc_temp_sibling(dest);
    let journal = temp_file_journal(&tmp);
    symlink(target, &tmp).map_err(|e| io_err(&tmp, e))?;
    lchown_best_effort(&tmp, meta.uid(), meta.gid())?;
    fs::rename(&tmp, dest).map_err(|e| io_err(dest, e))?;
    let _ = journal.commit();
    set_times_nofollow(dest, meta)?;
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
            set_xattr_entries(path, &missing, &cfg.xattr_exclude)?;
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
) -> Result<(), MergeError> {
    lchown_best_effort(dest, meta.uid(), meta.gid())?;
    fs::set_permissions(dest, Permissions::from_mode(meta.mode() & 0o7777))
        .map_err(|e| io_err(dest, e))?;
    if cfg.features.xattr {
        if let Some(attrs) = extra_xattrs {
            set_xattr_entries(dest, attrs, &cfg.xattr_exclude)?;
        }
        copy_xattrs(src, dest, &cfg.xattr_exclude)?;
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

fn symlink_target_exists(root: &Path, dest: &Path, target: &Path) -> bool {
    let p = if target.is_absolute() {
        join_root(root, &target.to_string_lossy())
    } else {
        dest.parent()
            .map_or_else(|| target.to_path_buf(), |d| d.join(target))
    };
    fs::symlink_metadata(p).is_ok()
}

fn read_mtime_sec(dest: &Path, fallback: &Metadata) -> i64 {
    fs::symlink_metadata(dest).map_or_else(|_| fallback.mtime(), |m| m.mtime())
}

fn parent_key(path: &Path) -> Option<ParentKey> {
    let m = fs::metadata(path.parent()?).ok()?;
    Some((m.dev(), m.ino(), path.file_name()?.to_os_string()))
}

fn join_root(root: &Path, abs_path: &str) -> PathBuf {
    root.join(abs_path.trim_start_matches('/'))
}

fn alloc_temp_sibling(dest: &Path) -> PathBuf {
    let n = format!(
        ".mortis-tmp.{}.{}",
        std::process::id(),
        TMP_SEQ.fetch_add(1, Ordering::Relaxed)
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

pub(crate) fn eprefix_for(config: &MergeConfig) -> String {
    config
        .eroot
        .strip_prefix(&config.root)
        .ok()
        .map(|p| p.to_string_lossy().trim_matches('/').to_owned())
        .unwrap_or_default()
}

fn is_under_eroot_dir(path: &str, eprefix: &str, dir_comps: &[&str]) -> bool {
    fn has_dir_prefix<'a>(mut it: impl Iterator<Item = &'a str>, dir_comps: &[&str]) -> bool {
        for &want in dir_comps {
            if it.next() != Some(want) {
                return false;
            }
        }
        it.next().is_some()
    }

    let comps = || path.split('/').filter(|s| !s.is_empty());
    if has_dir_prefix(comps(), dir_comps) {
        return true;
    }
    let mut ep_it = eprefix.split('/').filter(|s| !s.is_empty()).peekable();
    if ep_it.peek().is_none() {
        return false;
    }
    let mut it = comps();
    for ep_comp in ep_it {
        if it.next() != Some(ep_comp) {
            return false;
        }
    }
    has_dir_prefix(it, dir_comps)
}

pub(crate) fn is_env_d_path(path: &str, eprefix: &str) -> bool {
    is_under_eroot_dir(path, eprefix, &["etc", "env.d"])
}

pub(crate) fn is_info_dir_path(path: &str, eprefix: &str) -> bool {
    is_under_eroot_dir(path, eprefix, &["usr", "share", "info"])
}

pub(crate) fn is_shared_lib_path(path: &str) -> bool {
    let Some(name) = Path::new(path).file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    name.ends_with(".so") || name.contains(".so.")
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
        set_xattr_entries(&src, &live, &[]).unwrap();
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
        apply_attrs(&src, &dst, &meta, Some(&pax), &cfg).unwrap();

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
