//! Filesystem merge & unmerge primitives: streaming MD5, two-pass symlink
//! deferral, intra-package hardlinks, `chown` -> `chmod` -> `lsetxattr` ->
//! `rename` -> `utimensat`, and safe unmerge with bottom-up empty dir cleanup.
//!
//! Owner: `exec` worker.

use std::collections::{HashMap, HashSet};
use std::ffi::{CString, OsString};
use std::fmt::Write as _;
use std::fs::{self, File, Metadata, Permissions};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt, symlink};
use std::path::{Component, Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};

use md5::{Digest, Md5};
use mortis_kernel::{EffectKey, Journal};

use crate::protect::{ConfMem, ConfigProtect, ProtectDecision};
use crate::vdb_write::ContentsEntry;
use crate::{MergeConfig, MergeError};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);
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
}

struct InstallCtx<'a> {
    config: &'a MergeConfig,
    protect: &'a ConfigProtect,
    confmem: &'a mut ConfMem,
    ignore_confmem: bool,
    old_by_path: HashMap<&'a str, &'a ContentsEntry>,
    old_by_key: HashMap<ParentKey, &'a ContentsEntry>,
    hardlinks: HashMap<(u64, u64), PathBuf>,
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
        mut place: impl FnMut(&mut HashMap<(u64, u64), PathBuf>, &Path) -> Result<i64, MergeError>,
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
            ProtectDecision::Overwrite => Ok((None, place(&mut self.hardlinks, dest)?)),
            ProtectDecision::Protect { dest: prot } => {
                let sec = place(&mut self.hardlinks, &prot)?;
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
            |_, d| install_symlink(d, target, meta),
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
    let mut file = File::open(path).map_err(|e| io_err(path, e))?;
    let (mut hasher, mut buf) = (Md5::new(), [0u8; 64 * 1024]);
    loop {
        let n = file.read(&mut buf).map_err(|e| io_err(path, e))?;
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
    if !image_dir.is_dir() {
        return Err(MergeError::InvalidInput(format!(
            "image directory does not exist: {}",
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
        report: InstallReport::default(),
    };
    let mut deferred = Vec::new();

    // Pass 1: directories, regular files, FIFOs, and symlinks whose targets exist.
    for (src, rel, meta) in items {
        let real_dest = format!("/{}", rel.to_string_lossy().trim_start_matches('/'));
        let dest = join_root(&config.root, &real_dest);
        let ft = meta.file_type();
        if ft.is_dir() {
            ensure_dest_dir(&config.root, &rel, Some((&src, &meta)), config)?;
            ctx.record(ContentsEntry::Dir { path: real_dest }, None);
        } else if ft.is_file() {
            ensure_dest_dir(
                &config.root,
                rel.parent().unwrap_or(Path::new("")),
                None,
                config,
            )?;
            let md5 = compute_md5(&src)?;
            let is_keep = meta.len() == 0
                && dest
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(".keep"));
            let (prot, mtime_sec) =
                ctx.place_with_protect(&dest, &real_dest, &md5, None, is_keep, &meta, |hl, d| {
                    install_regular(&src, d, &meta, config, hl)
                })?;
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
            apply_attrs(&src, &dest, &meta, config)?;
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

    // Pass 2 (`secondhand`): install deferred symlinks once all files/dirs exist.
    for (rel, target, meta) in deferred {
        ctx.install_symlink_item(&rel, &target, &meta)?;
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
            Ok(()) => report.removed_files += 1,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(&live, e)),
        }
    }

    // Prune empty directories bottom-up (longest paths first); never unlink symlinks.
    dirs.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| b.cmp(a)));
    dirs.dedup();
    for dir_path in dirs {
        let live = join_root(&config.root, dir_path);
        if live != config.root
            && fs::symlink_metadata(&live).is_ok_and(|m| m.file_type().is_dir())
            && fs::remove_dir(&live).is_ok()
        {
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

/// Walks `rel_dir` under `root`, following existing directory symlinks
/// (merged-usr `/bin -> usr/bin`, `/lib64 -> usr/lib64`) without replacing them.
fn ensure_dest_dir(
    root: &Path,
    rel_dir: &Path,
    leaf_src: Option<(&Path, &Metadata)>,
    config: &MergeConfig,
) -> Result<(), MergeError> {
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
    if created_leaf && let Some((src, meta)) = leaf_src {
        apply_attrs(src, &cur, meta, config)?;
        set_times_nofollow(&cur, meta)?;
    }
    Ok(())
}

fn install_regular(
    src: &Path,
    dest: &Path,
    meta: &Metadata,
    config: &MergeConfig,
    hardlinks: &mut HashMap<(u64, u64), PathBuf>,
) -> Result<i64, MergeError> {
    let (key, tmp) = ((meta.dev(), meta.ino()), alloc_temp_sibling(dest));
    let journal = temp_file_journal(&tmp);
    let linked = meta.nlink() > 1
        && hardlinks
            .get(&key)
            .is_some_and(|existing| fs::hard_link(existing, &tmp).is_ok());
    if !linked {
        let mut r = File::open(src).map_err(|e| io_err(src, e))?;
        let mut w = File::create(&tmp).map_err(|e| io_err(&tmp, e))?;
        io::copy(&mut r, &mut w).map_err(|e| io_err(&tmp, e))?;
        drop(w);
        apply_attrs(src, &tmp, meta, config)?;
    }
    fs::rename(&tmp, dest).map_err(|e| io_err(dest, e))?;
    let _ = journal.commit();
    set_times_nofollow(dest, meta)?;
    if meta.nlink() > 1 && !linked {
        hardlinks.entry(key).or_insert_with(|| dest.to_path_buf());
    }
    Ok(read_mtime_sec(dest, meta))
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

/// Applies `lchown` -> `chmod` (strictly after `chown` to keep SUID/SGID) -> xattrs.
fn apply_attrs(
    src: &Path,
    dest: &Path,
    meta: &Metadata,
    cfg: &MergeConfig,
) -> Result<(), MergeError> {
    lchown_best_effort(dest, meta.uid(), meta.gid())?;
    fs::set_permissions(dest, Permissions::from_mode(meta.mode() & 0o7777))
        .map_err(|e| io_err(dest, e))?;
    if cfg.features.xattr {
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

fn c_path(path: &Path) -> Result<CString, MergeError> {
    let bad = |_| {
        io_err(
            path,
            io::Error::new(io::ErrorKind::InvalidInput, "NUL byte"),
        )
    };
    CString::new(path.as_os_str().as_bytes()).map_err(bad)
}

fn check_rc_ignore_eperm(path: &Path, rc: libc::c_int) -> Result<(), MergeError> {
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    (err.raw_os_error() == Some(libc::EPERM))
        .then_some(())
        .ok_or_else(|| io_err(path, err))
}

/// Narrowly scoped POSIX `lchown(2)`; silently ignores `EPERM` when unprivileged.
#[allow(unsafe_code)]
fn lchown_best_effort(path: &Path, uid: u32, gid: u32) -> Result<(), MergeError> {
    let c = c_path(path)?;
    // SAFETY: `c` is a valid NUL-terminated path; `lchown` does not follow symlinks.
    let rc = unsafe { libc::lchown(c.as_ptr(), uid as libc::uid_t, gid as libc::gid_t) };
    check_rc_ignore_eperm(path, rc)
}

/// Narrowly scoped POSIX `utimensat(2)` with `AT_SYMLINK_NOFOLLOW` (ns precision).
#[allow(unsafe_code)]
fn set_times_nofollow(path: &Path, meta: &Metadata) -> Result<(), MergeError> {
    let c = c_path(path)?;
    let ts = [
        libc::timespec {
            tv_sec: meta.atime() as _,
            tv_nsec: meta.atime_nsec() as _,
        },
        libc::timespec {
            tv_sec: meta.mtime() as _,
            tv_nsec: meta.mtime_nsec() as _,
        },
    ];
    // SAFETY: `c` is NUL-terminated and `ts` is a valid 2-element `timespec` array.
    let rc = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c.as_ptr(),
            ts.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    check_rc_ignore_eperm(path, rc)
}

/// Narrowly scoped POSIX `mkfifo(3)`.
#[allow(unsafe_code)]
fn mkfifo_path(path: &Path, mode: u32) -> Result<(), MergeError> {
    let c = c_path(path)?;
    // SAFETY: `c` is a valid NUL-terminated path string.
    let ok = unsafe { libc::mkfifo(c.as_ptr(), (mode & 0o7777) as libc::mode_t) } == 0;
    ok.then_some(())
        .ok_or_else(|| io_err(path, io::Error::last_os_error()))
}

/// Copies xattrs from `src` to `dest`, skipping `exclude` patterns and degrading
/// gracefully on unsupported filesystems or `EPERM`.
#[allow(unsafe_code)]
fn copy_xattrs(src: &Path, dest: &Path, exclude: &[String]) -> Result<(), MergeError> {
    let (c_src, c_dest) = (c_path(src)?, c_path(dest)?);
    let (sp, dp) = (c_src.as_ptr(), c_dest.as_ptr());
    // SAFETY: NULL buffer + len 0 queries required xattr list size.
    let len = unsafe { libc::llistxattr(sp, ptr::null_mut(), 0) };
    if len <= 0 {
        return Ok(());
    }
    let mut names = vec![0u8; len as usize];
    // SAFETY: `names` has `len` writable bytes matching the queried size.
    let n = unsafe { libc::llistxattr(sp, names.as_mut_ptr().cast(), names.len()) };
    if n <= 0 {
        return Ok(());
    }
    for raw in names[..n as usize]
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
    {
        if exclude.iter().any(|pat| glob_match(pat.as_bytes(), raw)) {
            continue;
        }
        let Ok(c_name) = CString::new(raw) else {
            continue;
        };
        let np = c_name.as_ptr();
        // SAFETY: NULL buffer + len 0 queries attribute value size.
        let vlen = unsafe { libc::lgetxattr(sp, np, ptr::null_mut(), 0) };
        if vlen < 0 {
            continue;
        }
        let mut val = vec![0u8; vlen as usize];
        // SAFETY: `val` has `vlen` writable bytes (noop when vlen == 0).
        let got = if vlen == 0 {
            0
        } else {
            unsafe { libc::lgetxattr(sp, np, val.as_mut_ptr().cast(), val.len()) }
        };
        if got < 0 {
            continue;
        }
        val.truncate(got as usize);
        // SAFETY: `dp`, `np`, and `val` are valid pointers for `lsetxattr`.
        let rc = unsafe { libc::lsetxattr(dp, np, val.as_ptr().cast(), val.len(), 0) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            let ign = matches!(
                err.raw_os_error(),
                Some(libc::EPERM | libc::EOPNOTSUPP | libc::ENOSYS | libc::EROFS | libc::ENODATA)
            );
            if !ign {
                return Err(io_err(dest, err));
            }
        }
    }
    Ok(())
}

fn glob_match(p: &[u8], t: &[u8]) -> bool {
    let (mut pi, mut ti, mut sp, mut st) = (0, 0, None, 0);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == t[ti]) {
            (pi, ti) = (pi + 1, ti + 1);
        } else if pi < p.len() && p[pi] == b'*' {
            (sp, st, pi) = (Some(pi), ti, pi + 1);
        } else if let Some(s) = sp {
            (pi, st, ti) = (s + 1, st + 1, st + 1);
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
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
    #[test]
    fn glob_match_handles_xattr_exclude_patterns() {
        assert!(super::glob_match(b"security.evm", b"security.evm"));
        assert!(super::glob_match(b"user.pax.*", b"user.pax.flags"));
        assert!(!super::glob_match(b"security.evm", b"security.capability"));
    }
}
