//! Filesystem merge primitives: streaming MD5, two-pass symlink deferral,
//! intra-package hardlinks with propagated xattrs, `ROOT`-confined path
//! resolution, secure `0600` `O_NOFOLLOW` cross-FS copies, fd-based
//! `fchown` -> `fchmod` -> `fsetxattr` -> `futimens` -> `rename`, and atomic
//! FIFO/symlink placement.
//!
//! Owner: `exec` worker.

#[path = "fs_ops_attrs.rs"]
mod attrs;

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{ErrorKind, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use md5::{Digest, Md5};
use mortis_store::sys::root_path::{
    ParentKey, join_logical_in_root, normalize_lexical, normalize_rel_path, parent_key_confined,
    parent_key_in_root, resolve_in_root_path_budget, resolve_in_root_rel, symlink_target_exists,
};
use mortis_store::sys::safe_fs::{
    is_rename_source_path_trusted, is_staging_dir_trusted_for_rename, open_regular_verified,
    random_u64,
};

use crate::protect::{ConfMem, ConfigProtect, ProtectDecision};
#[cfg(test)]
use crate::sys_unix::{copy_file_sparse, read_xattrs, set_xattr_entries};
use crate::sys_unix::{mkfifo_path, set_times_nofollow};
use crate::vdb_write::{ContentsEntry, ContentsStream};
use crate::{MergeConfig, MergeError};
use attrs::*;
#[cfg(test)]
use std::fs::Permissions;
#[cfg(test)]
use std::os::unix::fs::PermissionsExt;

pub(crate) use crate::root_path::{
    eprefix_for, is_env_d_path, is_eprefix_or_ancestor, is_info_dir_path, is_ld_so_conf_path,
    is_shared_lib_path,
};
pub use crate::unmerge_ops::{UnmergeReport, unmerge_contents_diff};

const IO_BUF_CAP: usize = 128 * 1024;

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
    contents_stream: Option<&'a mut ContentsStream>,
    ignore_confmem: bool,
    staging_trusted: bool,
    rewrite_d_prefixes: Vec<String>,
    old_by_path: HashMap<String, &'a ContentsEntry>,
    old_by_key: HashMap<ParentKey, &'a ContentsEntry>,
    hardlinks: HashMap<(u64, u64), Vec<PathBuf>>,
    copy_buf: Vec<u8>,
    report: InstallReport,
}

impl<'a> InstallCtx<'a> {
    fn record(
        &mut self,
        entry: ContentsEntry,
        protected_path: Option<PathBuf>,
    ) -> Result<(), MergeError> {
        if let Some(stream) = self.contents_stream.as_deref_mut() {
            stream.append(&entry)?;
        }
        if let Some(p) = &protected_path {
            self.report.protected_files.push(p.clone());
        }
        self.report.contents.push(entry.clone());
        self.report.moved.push(MovedEntry {
            entry,
            protected_path,
        });
        Ok(())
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
        let logical_dest = join_logical_in_root(&self.root_norm, real_dest);
        let dec = if self.protect.protect.is_empty()
            || skip
            || !crate::protect::is_protected(self.protect, &logical_dest)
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

    fn ensure_parent_dest(&mut self, rel: &Path) -> Result<PathBuf, MergeError> {
        let parent = rel.parent().unwrap_or(Path::new(""));
        let (confined_parent, _) = ensure_dest_dir(
            &self.root_norm,
            parent,
            None,
            0o755,
            self.config,
            &mut self.report.notices,
        )?;
        let file_name = rel.file_name().ok_or_else(|| {
            MergeError::InvalidInput(format!("image entry has no filename: {}", rel.display()))
        })?;
        Ok(confined_parent.join(file_name))
    }

    fn install_symlink_item(
        &mut self,
        src: &Path,
        rel: &Path,
        target: &Path,
        meta: &Metadata,
        xattrs: Option<&BTreeMap<String, Vec<u8>>>,
    ) -> Result<(), MergeError> {
        let dest = self.ensure_parent_dest(rel)?;
        let real_dest = rel_to_abs(rel);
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
        )
    }
}

/// Computes the lowercase 32-character hex MD5 digest of `path`.
pub fn compute_md5(path: &Path) -> Result<String, MergeError> {
    let mut buf = vec![0u8; IO_BUF_CAP];
    compute_md5_with_buf(path, &mut buf)
}

fn compute_md5_with_buf(path: &Path, buf: &mut [u8]) -> Result<String, MergeError> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)
        .map_err(|e| io_err(path, e))?;
    if !file
        .metadata()
        .map_err(|e| io_err(path, e))?
        .file_type()
        .is_file()
    {
        return Err(io_err(
            path,
            std::io::Error::new(ErrorKind::InvalidInput, "not a regular file"),
        ));
    }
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
        None,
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
    contents_stream: Option<&mut ContentsStream>,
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

    let staging_trusted = is_staging_dir_trusted_for_rename(image_dir);
    let old = old_contents.unwrap_or(&[]);
    let mut ctx = InstallCtx {
        config,
        root_norm: root_norm.clone(),
        protect,
        confmem,
        contents_stream,
        ignore_confmem: config.features.noconfmem || downgrade,
        staging_trusted,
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
                let post_xattrs = apply_ro_dir_initial_attrs(
                    &src,
                    &dest_dir,
                    &meta,
                    xattrs,
                    config,
                    &mut ctx.report.notices,
                )?;
                deferred_ro_dirs.push((dest_dir, meta, post_xattrs));
            }
            if !is_eprefix_or_ancestor(&real_dest, &eprefix) {
                ctx.record(ContentsEntry::Dir { path: real_dest }, None)?;
            }
        } else if ft.is_file() {
            let dest = ctx.ensure_parent_dest(&rel)?;
            let mut src_file =
                open_regular_verified(&src, meta.dev(), meta.ino()).map_err(|e| io_err(&src, e))?;
            let md5 = compute_md5_fd(&mut src_file, &src, &mut ctx.copy_buf)?;
            let is_keep = meta.len() == 0
                && dest
                    .file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(".keep"));
            let staging_trusted = ctx.staging_trusted;
            let (prot, mtime_sec) = ctx.place_with_protect(
                &dest,
                &real_dest,
                &md5,
                None,
                is_keep,
                &meta,
                |hl, buf, notices, d| {
                    // Match Portage `vartree.py:5845-5859`: when a regular file
                    // (outside `CONFIG_PROTECT`) is blocked by an existing live
                    // directory, merge it to `<dest>.backup.0000` with a notice.
                    let actual_dest =
                        if fs::symlink_metadata(d).is_ok_and(|m| m.file_type().is_dir()) {
                            let backup = next_backup_path(d);
                            notices.push(format!(
                                "Installation of a regular file is blocked by a directory: '{}'; merging as '{}'",
                                d.display(),
                                backup.display()
                            ));
                            backup
                        } else {
                            d.to_path_buf()
                        };
                    install_regular(
                        image_dir,
                        &mut src_file,
                        &src,
                        &actual_dest,
                        &meta,
                        &md5,
                        staging_trusted,
                        xattrs,
                        config,
                        hl,
                        buf,
                        notices,
                    )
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
            )?;
        } else if ft.is_fifo() {
            let dest = ctx.ensure_parent_dest(&rel)?;
            let leaf = (&src as &Path, &meta, xattrs);
            install_special_node(leaf, &dest, config, &mut ctx.report.notices, "FIFO", |p| {
                mkfifo_path(p, 0o600)
            })?;
            ctx.record(ContentsEntry::Fif { path: real_dest }, None)?;
        } else if ft.is_symlink() {
            let target = fs::read_link(&src).map_err(|e| io_err(&src, e))?;
            let dest = resolve_in_root_rel(&root_norm, &real_dest, false)
                .map_err(|e| io_err(&root_norm.join(real_dest.trim_start_matches('/')), e))?;
            if symlink_target_exists(&root_norm, &dest, &target) {
                ctx.install_symlink_item(&src, &rel, &target, &meta, xattrs)?;
            } else {
                deferred.push((src, rel, target, meta, xattrs));
            }
        } else if ft.is_char_device() || ft.is_block_device() {
            let dest = ctx.ensure_parent_dest(&rel)?;
            install_device(
                image_dir,
                (&src, &meta, xattrs),
                &dest,
                config,
                ctx.staging_trusted,
                &mut ctx.report.notices,
            )?;
            ctx.record(ContentsEntry::Dev { path: real_dest }, None)?;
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
            let abs_rel = rel_to_abs(&rel);
            let dest = resolve_in_root_rel(&root_norm, &abs_rel, false)
                .map_err(|e| io_err(&root_norm.join(abs_rel.trim_start_matches('/')), e))?;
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
    deferred_ro_dirs.sort_by_key(|(p, _, _)| std::cmp::Reverse(p.components().count()));
    for (dest_dir, meta, post_xattrs) in deferred_ro_dirs {
        finalize_ro_dir_attrs(
            &dest_dir,
            &meta,
            &post_xattrs,
            config,
            &mut ctx.report.notices,
        )?;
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
    if std::str::from_utf8(bytes).is_err() {
        return Err(MergeError::InvalidInput(format!(
            "{kind} contains non-UTF-8 bytes: {:?}",
            rel
        )));
    }
    Ok(())
}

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
    let mut hops = 0usize;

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
                    let resolved = resolve_in_root_path_budget(root_norm, &cand, true, &mut hops)
                        .map_err(|e| io_err(&cand, e))?;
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
        apply_dir_attrs_nofollow(src, &cur, meta, xattrs, config, notices)?;
    }
    Ok((cur, created_leaf))
}

fn create_dir_mode(path: &Path, mode: u32) -> Result<(), MergeError> {
    DirBuilder::new()
        .mode(mode)
        .create(path)
        .map_err(|err| io_err(path, err))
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
    image_dir: &Path,
    src_file: &mut File,
    src: &Path,
    dest: &Path,
    meta: &Metadata,
    expected_md5: &str,
    staging_trusted: bool,
    extra_xattrs: Option<&BTreeMap<String, Vec<u8>>>,
    config: &MergeConfig,
    hardlinks: &mut HashMap<(u64, u64), Vec<PathBuf>>,
    copy_buf: &mut [u8],
    notices: &mut Vec<String>,
) -> Result<i64, MergeError> {
    let key = (meta.dev(), meta.ino());
    let same_fs = is_same_fs(dest, meta);
    let rename_trusted = is_rename_source_path_trusted(image_dir, src, meta, staging_trusted);
    let candidates = (meta.nlink() > 1).then(|| hardlinks.get(&key)).flatten();
    let existing_same_inode = candidates.is_some_and(|list| {
        list.iter().any(|p| {
            fs::symlink_metadata(p).is_ok_and(|em| em.dev() == meta.dev() && em.ino() == meta.ino())
        })
    });

    // Fast path: O(1) same-FS atomic `rename(2)` (matching Portage `movefile.py`),
    // disabled when running as root on non-root-owned staging dirs (`SEC-4`) so
    // concurrent `portage` processes cannot substitute symlinks or mutate files
    // directly into live `ROOT`.
    if same_fs && rename_trusted && (candidates.is_none() || existing_same_inode) {
        if candidates.is_none() {
            apply_attrs_inplace_fd(src_file, src, meta, extra_xattrs, config, notices)?;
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

    // Cross-FS (`EXDEV`) or untrusted-staging fallback: if `dest` already shares
    // `(dev, ino)` with a previously placed candidate (e.g. merged-usr hardlink
    // alias resolving to the same destination), skip `hard_link` + `rename` so
    // POSIX same-inode `rename(2)` no-op never leaks `.mortis-tmp.*` (`M-04`).
    if let Some(list) = candidates
        && let Ok(dm) = fs::symlink_metadata(dest)
        && list.iter().any(|ex| {
            fs::symlink_metadata(ex).is_ok_and(|em| em.dev() == dm.dev() && em.ino() == dm.ino())
        })
    {
        set_times_nofollow(dest, meta)?;
        return Ok(read_mtime_sec(dest, meta));
    }

    // Try linking from any previously placed candidate (supporting multi-mount
    // hardlink groups), otherwise copy from verified `O_NOFOLLOW` `src_file`
    // into a `0600` `O_NOFOLLOW` temp file and atomically rename.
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
        let verify_md5 = (!rename_trusted).then_some(expected_md5);
        let (tmp, journal) = copy_to_secure_temp_from_fd(
            src_file,
            src,
            dest,
            meta,
            extra_xattrs,
            config,
            copy_buf,
            notices,
            verify_md5,
        )?;
        (tmp, journal, false)
    };
    fs::rename(&tmp, dest).map_err(|e| io_err(dest, e))?;
    let _ = journal.commit();
    if linked {
        // Defensively unlink `tmp` in case `rename(2)` was a POSIX same-inode no-op.
        let _ = fs::remove_file(&tmp);
        set_times_nofollow(dest, meta)?;
    }
    if meta.nlink() > 1 && !linked {
        hardlinks.entry(key).or_default().push(dest.to_path_buf());
    }
    Ok(read_mtime_sec(dest, meta))
}

#[cfg(test)]
#[path = "fs_ops_tests.rs"]
mod tests;
