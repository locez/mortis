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
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions, Permissions};
use std::io::{self, ErrorKind, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{
    DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt, symlink,
};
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
    copy_file_sparse, fchown_best_effort, lchown_best_effort, mkfifo_path, mknod_dev,
    partition_xattrs, random_u64, read_xattrs, set_times_fd, set_times_nofollow, set_xattr_entries,
    set_xattr_entries_fd, split_user_xattrs,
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
    rewrite_d_prefixes: Vec<String>,
    old_by_path: HashMap<String, &'a ContentsEntry>,
    old_by_key: HashMap<ParentKey, &'a ContentsEntry>,
    hardlinks: HashMap<(u64, u64), Vec<PathBuf>>,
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
            &mut HashMap<(u64, u64), Vec<PathBuf>>,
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
            // Match Portage `vartree.py:5566-5570,5848`: never record the live admin
            // file's mtime alongside the incoming package's md5 (`FEATURES=merge-use-vdb`).
            ProtectDecision::SkipConfMem => Ok((None, meta.mtime().max(0))),
            ProtectDecision::Overwrite => {
                let sec = place(
                    &mut self.hardlinks,
                    &mut self.copy_buf,
                    &mut self.report.notices,
                    dest,
                )?;
                Ok((None, sec))
            }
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

    fn ensure_parent(&mut self, rel: &Path) -> Result<(), MergeError> {
        let parent = rel.parent().unwrap_or(Path::new(""));
        ensure_dest_dir(
            &self.root_norm,
            parent,
            None,
            0o755,
            self.config,
            &mut self.report.notices,
        )?;
        Ok(())
    }

    fn install_symlink_item(
        &mut self,
        src: &Path,
        rel: &Path,
        target: &Path,
        meta: &Metadata,
        xattrs: Option<&BTreeMap<String, Vec<u8>>>,
    ) -> Result<(), MergeError> {
        self.ensure_parent(rel)?;
        let real_dest = rel_to_abs(rel);
        let dest = resolve_in_root_rel(&self.root_norm, &real_dest, false);
        let raw_t = target.to_string_lossy();
        let rewritten = self.rewrite_d_prefixes.iter().find_map(|pfx| {
            raw_t
                .strip_prefix(pfx.as_str())
                .filter(|rest| rest.starts_with('/'))
                .map(|rest| (pfx.as_str(), rest.to_owned()))
        });
        let (effective_target, t_str) = if let Some((pfx, fixed)) = rewritten {
            self.report.notices.push(format!(
                "QA Notice: Absolute symlink {real_dest} points to {raw_t} inside image dir; stripped {pfx}"
            ));
            (PathBuf::from(&fixed), fixed)
        } else {
            (target.to_path_buf(), raw_t.into_owned())
        };
        let md5 = hex_lower(&Md5::digest(effective_target.as_os_str().as_bytes()));
        let cfg = self.config;
        let (prot, mtime_sec) = self.place_with_protect(
            &dest,
            &real_dest,
            &md5,
            Some(&t_str),
            false,
            meta,
            |_, _, notices, d| {
                install_symlink(src, d, &effective_target, meta, xattrs, cfg, notices)
            },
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
        true,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn install_image_tree_with_xattrs(
    config: &MergeConfig,
    image_dir: &Path,
    protect: &ConfigProtect,
    confmem: &mut ConfMem,
    old_contents: Option<&[ContentsEntry]>,
    downgrade: bool,
    extra_xattrs: Option<&BTreeMap<PathBuf, BTreeMap<String, Vec<u8>>>>,
    rewrite_d_symlinks: bool,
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

    let mut rewrite_d_prefixes = Vec::new();
    if rewrite_d_symlinks {
        for p in [
            Some(normalize_lexical(image_dir)),
            fs::canonicalize(image_dir).ok(),
        ]
        .into_iter()
        .flatten()
        {
            let s = p.to_string_lossy().trim_end_matches('/').to_owned();
            if !s.is_empty() && !rewrite_d_prefixes.contains(&s) {
                rewrite_d_prefixes.push(s);
            }
        }
    }

    let old = old_contents.unwrap_or(&[]);
    let mut ctx = InstallCtx {
        config,
        root_norm: root_norm.clone(),
        protect,
        confmem,
        ignore_confmem: config.features.noconfmem || downgrade,
        rewrite_d_prefixes,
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
        let real_dest = rel_to_abs(&rel);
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
            let (dest_dir, created) = ensure_dest_dir(
                &root_norm,
                &rel,
                leaf,
                0o700,
                config,
                &mut ctx.report.notices,
            )?;
            if created && defer_ro {
                deferred_ro_dirs.push((dest_dir, src, meta, xattrs));
            }
            if !is_eprefix_or_ancestor(&real_dest, &eprefix) {
                ctx.record(ContentsEntry::Dir { path: real_dest }, None);
            }
        } else if ft.is_file() {
            ctx.ensure_parent(&rel)?;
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
            ctx.ensure_parent(&rel)?;
            let dest = resolve_in_root_rel(&root_norm, &real_dest, false);
            let leaf = (&src as &Path, &meta, xattrs);
            install_special_node(leaf, &dest, config, &mut ctx.report.notices, "FIFO", |p| {
                mkfifo_path(p, 0o600)
            })?;
            ctx.record(ContentsEntry::Fif { path: real_dest }, None);
        } else if ft.is_symlink() {
            let target = fs::read_link(&src).map_err(|e| io_err(&src, e))?;
            let dest = resolve_in_root_rel(&root_norm, &real_dest, false);
            if symlink_target_exists(&root_norm, &dest, &target) {
                ctx.install_symlink_item(&src, &rel, &target, &meta, xattrs)?;
            } else {
                deferred.push((src, rel, target, meta, xattrs));
            }
        } else if ft.is_char_device() || ft.is_block_device() {
            ctx.ensure_parent(&rel)?;
            let dest = resolve_in_root_rel(&root_norm, &real_dest, false);
            install_device(
                (&src, &meta, xattrs),
                &dest,
                config,
                &mut ctx.report.notices,
            )?;
            ctx.record(ContentsEntry::Dev { path: real_dest }, None);
        } else {
            return Err(MergeError::InvalidInput(format!(
                "unsupported special file type in install image: {real_dest}"
            )));
        }
    }
    // Loop deferred symlinks to a fixed point so multi-hop chains (`a -> b -> c`)
    // install targets before dependents (matching Portage `vartree.py:5371-5396`).
    let mut last_len = 0;
    while !deferred.is_empty() && deferred.len() != last_len {
        last_len = deferred.len();
        let mut next = Vec::new();
        for (src, rel, target, meta, xattrs) in deferred {
            let dest = resolve_in_root_rel(&root_norm, &rel_to_abs(&rel), false);
            if symlink_target_exists(&root_norm, &dest, &target) {
                ctx.install_symlink_item(&src, &rel, &target, &meta, xattrs)?;
            } else {
                next.push((src, rel, target, meta, xattrs));
            }
        }
        deferred = next;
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
        let name = entry.file_name();
        let (src, rel) = (entry.path(), rel_dir.join(&name));
        reject_forbidden_bytes(name.as_bytes(), "filename", &rel)?;
        let meta = fs::symlink_metadata(&src).map_err(|e| io_err(&src, e))?;
        if meta.file_type().is_symlink() {
            let target = fs::read_link(&src).map_err(|e| io_err(&src, e))?;
            reject_forbidden_bytes(target.as_os_str().as_bytes(), "symlink target", &rel)?;
        }
        let sub = meta.file_type().is_dir().then(|| rel.clone());
        out.push((src, rel, meta));
        if let Some(sub) = sub {
            collect_image_tree(root, &sub, out)?;
        }
    }
    Ok(())
}

fn reject_forbidden_bytes(bytes: &[u8], kind: &str, rel: &Path) -> Result<(), MergeError> {
    if bytes.iter().any(|&b| matches!(b, 0 | b'\n' | b'\r')) {
        return Err(MergeError::InvalidInput(format!(
            "{kind} contains line-ending or NUL byte: {}",
            rel.display()
        )));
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
    create_mode: u32,
    config: &MergeConfig,
    notices: &mut Vec<String>,
) -> Result<(PathBuf, bool), MergeError> {
    let join_stack = |stack: &[OsString]| {
        stack.iter().fold(root_norm.to_path_buf(), |mut p, s| {
            p.push(s);
            p
        })
    };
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
        let mut cand = join_stack(&stack);
        cand.push(&seg);
        created_leaf = false;

        match fs::symlink_metadata(&cand) {
            Ok(m) if m.file_type().is_dir() => stack.push(seg),
            Ok(m) => {
                // Blocking non-dir / dangling symlink / regular file / FIFO -> dir upgrade:
                // move out of the way to `<path>.backup.0000` (matching Portage `vartree.py:5763`).
                let kind = if m.file_type().is_symlink() {
                    let resolved = resolve_in_root_path(root_norm, &cand, true);
                    if fs::symlink_metadata(&resolved).is_ok_and(|rm| rm.file_type().is_dir()) {
                        stack.clear();
                        if let Ok(rel) = resolved.strip_prefix(root_norm) {
                            stack.extend(rel.components().filter_map(|c| match c {
                                Component::Normal(s) => Some(s.to_os_string()),
                                _ => None,
                            }));
                        }
                        continue;
                    }
                    "symlink"
                } else {
                    "file"
                };
                let backup = next_backup_path(&cand);
                fs::rename(&cand, &backup).map_err(|err| io_err(&cand, err))?;
                notices.push(format!(
                    "directory '{}' blocked by existing {kind}; moved to '{}'",
                    cand.display(),
                    backup.display()
                ));
                create_dir_mode(&cand, create_mode)?;
                stack.push(seg);
                created_leaf = true;
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {
                create_dir_mode(&cand, create_mode)?;
                stack.push(seg);
                created_leaf = true;
            }
            Err(e) => return Err(io_err(&cand, e)),
        }
    }

    let cur = join_stack(&stack);
    if created_leaf && let Some((src, meta, xattrs)) = leaf_src {
        apply_attrs(src, &cur, meta, xattrs, config, notices)?;
        set_times_nofollow(&cur, meta)?;
    }
    Ok((cur, created_leaf))
}

fn create_dir_mode(path: &Path, mode: u32) -> Result<(), MergeError> {
    DirBuilder::new()
        .mode(mode)
        .create(path)
        .map_err(|err| io_err(path, err))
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
    hardlinks: &mut HashMap<(u64, u64), Vec<PathBuf>>,
    copy_buf: &mut [u8],
    notices: &mut Vec<String>,
) -> Result<i64, MergeError> {
    let key = (meta.dev(), meta.ino());
    let same_fs = is_same_fs(dest, meta);
    let candidates = (meta.nlink() > 1).then(|| hardlinks.get(&key)).flatten();
    let existing_same_inode = candidates.is_some_and(|list| {
        list.iter().any(|p| {
            fs::symlink_metadata(p).is_ok_and(|em| em.dev() == meta.dev() && em.ino() == meta.ino())
        })
    });

    // Fast path: O(1) same-FS atomic `rename(2)` (matching Portage `movefile.py`),
    // preserving intra-package hardlinks without copying bytes. Falls back cleanly
    // on `EXDEV` (cross-mount) or read-only source staging dirs (`EACCES`/`EPERM`).
    if same_fs && (candidates.is_none() || existing_same_inode) {
        if candidates.is_none() {
            apply_attrs_inplace(src, meta, extra_xattrs, config, notices)?;
        }
        match fs::rename(src, dest) {
            Ok(()) => {
                set_times_nofollow(dest, meta)?;
                if meta.nlink() > 1 {
                    hardlinks.entry(key).or_default().push(dest.to_path_buf());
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

    // Cross-FS (`EXDEV`) or read-only staging fallback: try linking from any
    // previously placed candidate (supporting multi-mount hardlink groups),
    // otherwise copy into a `0600` `O_NOFOLLOW` temp file and atomically rename.
    let linked_tmp = candidates.and_then(|list| {
        list.iter().find_map(|ex| {
            let (tmp, ()) = retry_temp_sibling(dest, "hardlink", |tmp| {
                fs::hard_link(ex, tmp).map_err(|e| io_err(tmp, e))
            })
            .ok()?;
            let journal = temp_file_journal(&tmp);
            Some((tmp, journal))
        })
    });
    let (tmp, journal, linked) = if let Some((tmp, journal)) = linked_tmp {
        (tmp, journal, true)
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
        hardlinks.entry(key).or_default().push(dest.to_path_buf());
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
    let (tmp, mut w) = retry_temp_sibling(dest, "file", |tmp| {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(tmp)
            .map_err(|e| io_err(tmp, e))
    })?;
    let journal = temp_file_journal(&tmp);

    copy_file_sparse(&mut r, src, &mut w, &tmp, copy_buf)?;

    // Apply ownership -> `user.*` xattrs (while fd mode is `0600` writable) ->
    // final mode (after chown to keep SUID/SGID) -> non-`user.*` xattrs
    // (`security.capability`, POSIX ACLs after chmod) -> timestamps BEFORE `rename`.
    fchown_best_effort(&w, &tmp, meta.uid(), meta.gid())?;
    let (user_xattrs, post_xattrs) = partition_xattrs(
        src,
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

fn retry_temp_sibling<T>(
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
/// not already exist (matching Portage `vartree.py:5894`, never disrupting live
/// FIFOs or device nodes).
fn install_special_node(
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

fn install_device(
    leaf @ (src, meta, _): LeafAttr<'_>,
    dest: &Path,
    config: &MergeConfig,
    notices: &mut Vec<String>,
) -> Result<(), MergeError> {
    if fs::symlink_metadata(dest).is_ok() {
        return Ok(());
    }
    if is_same_fs(dest, meta) && fs::rename(src, dest).is_ok() {
        set_times_nofollow(dest, meta)?;
        return Ok(());
    }
    install_special_node(leaf, dest, config, notices, "device", |p| {
        mknod_dev(p, meta.mode(), meta.rdev())
    })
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
    let mut mode_now = fs::symlink_metadata(path)
        .map_err(|e| io_err(path, e))?
        .mode()
        & 0o7777;
    let (missing_user, missing_post) = if cfg.features.xattr
        && let Some(attrs) = extra_xattrs
    {
        let live = read_xattrs(path, &cfg.xattr_exclude);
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
            fs::set_permissions(path, Permissions::from_mode(mode_now | 0o200))
                .map_err(|e| io_err(path, e))?;
            mode_now |= 0o200;
        }
        set_xattr_entries(path, &missing_user, &cfg.xattr_exclude, notices)?;
    }
    if mode_now != target_mode {
        fs::set_permissions(path, Permissions::from_mode(target_mode))
            .map_err(|e| io_err(path, e))?;
    }
    if !missing_post.is_empty() {
        set_xattr_entries(path, &missing_post, &cfg.xattr_exclude, notices)?;
    }
    Ok(())
}

/// Applies `lchown` -> `user.*` xattrs -> `chmod` (strictly after `chown` to
/// keep SUID/SGID, and before `system.posix_acl_*`/`security.*`) -> remaining
/// xattrs, with live `src` xattrs taking precedence over stale PAX xattrs.
fn apply_attrs(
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

fn is_same_fs(dest: &Path, meta: &Metadata) -> bool {
    dest.parent()
        .and_then(|p| fs::metadata(p).ok())
        .is_some_and(|m| m.dev() == meta.dev())
}

fn rel_to_abs(rel: &Path) -> String {
    format!("/{}", rel.to_string_lossy().trim_start_matches('/'))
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
    fs::symlink_metadata(dest)
        .map_or_else(|_| fallback.mtime(), |m| m.mtime())
        .max(0)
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
#[path = "fs_ops_tests.rs"]
mod tests;
