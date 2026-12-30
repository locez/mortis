//! `config-writer` lifecycle hook dispatch and built-in `zz-mortis` Portage
//! configuration writer (`docs/HOOKS.md` §4.3).
//!
//! Guarantees:
//! - Strict fail-closed precedence: if a `config-writer` hook is configured and
//!   fails, NEVER silently falls back to the built-in `zz-mortis` writer.
//! - On `config-writer` hook success, refreshes that hook's auto-managed
//!   `pre-resolve` stamp when applicable (`docs/HOOKS.md` §2.3 rule 7).
//! - Built-in `zz-mortis` writer handles directory, flat-file, and symlinked
//!   flat-file / directory layouts, enforces §2.5 root symlink validation via
//!   `verify_root_safe_target` when `euid == 0`, deduplicates against the
//!   effective final parsed state (honoring `-atom`, `-kw`, `-lic`, `-*`,
//!   `-flag`, and `USE_EXPAND:` syntax), and stages atomically via a
//!   dot-prefixed sibling temporary file + `sync_all()` + `rename`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use mortis_plan::{ConfigChange, ConfigWriterRequest, HOOK_SCHEMA_VERSION, HookEvent, HookOnError};
use mortis_store::config::parse_logical_lines;
use mortis_store::hooks::{
    HookDiscovery, refresh_auto_stamp_after_write, verify_root_safe_ancestry, verify_root_safe_dir,
    verify_root_safe_target,
};
use mortis_store::sys::safe_fs::is_effective_root;
use mortis_store::use_eval::expand_colon_syntax;

use crate::completions::{split_atom_op, split_pf};
use crate::output::Style;
use crate::startup::{AtomicFileMeta, atomic_write_safe, glob_match};

use super::HookContext;
use super::runner::{
    CancelSignal, CancelSource, ExecLimits, InvokeError, invoke_hook_bytes, write_cancel_diag,
    write_hook_failure_diag, write_hook_stderr,
};

/// Human label shown in `--ask` prompts when the built-in `zz-mortis` writer is active.
pub(crate) const BUILTIN_WRITER_LABEL: &str = "/etc/portage/package.*/zz-mortis";

/// Outcome of dispatching normalized [`ConfigChange`] entries to either the
/// configured `config-writer` hook or the built-in `zz-mortis` fallback writer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConfigWriteOutcome {
    /// Changes were successfully materialized on disk.
    Applied {
        /// Hook name or [`BUILTIN_WRITER_LABEL`].
        target_label: String,
        /// Optional concise confirmation message from the hook or built-in writer.
        message: Option<String>,
    },
    /// Writing failed under `on_error = abort` (or built-in writer I/O / security error).
    Aborted {
        /// Hook name or `"zz-mortis"`.
        target: String,
        /// Concise failure diagnostic.
        message: String,
    },
    /// A configured `config-writer` hook failed under `on_error = warn`.
    /// Callers MUST NOT fall back to `zz-mortis` or retry; fall through to
    /// rendering the original `ConflictReport` and exit `1`.
    WarnedNoFallback,
    /// External `SIGINT` / `SIGTERM` arrived during `config-writer` hook execution.
    Cancelled(CancelSignal),
}

/// Returns the active writer target label (`<hook-name>` or
/// `"/etc/portage/package.*/zz-mortis"`) for prompts and diagnostics.
pub(crate) fn config_writer_target_label(discovery: &HookDiscovery) -> String {
    discovery
        .config_writer()
        .map_or_else(|| BUILTIN_WRITER_LABEL.to_owned(), |h| h.name.clone())
}

pub(crate) fn apply_config_changes_with(
    discovery: &HookDiscovery,
    ctx: &HookContext,
    changes: &[ConfigChange],
    style: Style,
    err_out: &mut (impl Write + ?Sized),
    limits: ExecLimits,
    cancel_source: CancelSource,
) -> ConfigWriteOutcome {
    if let Some(hook) = discovery.config_writer() {
        let req = ConfigWriterRequest {
            schema_version: HOOK_SCHEMA_VERSION,
            event: HookEvent::ConfigWriter,
            command: ctx.command.clone(),
            root: ctx.root_str(),
            config_root: ctx.config_root_str(),
            sudo_user: ctx.sudo_user.clone(),
            changes: changes.to_vec(),
        };
        let payload = serde_json::to_vec(&req).expect("ConfigWriterRequest serializes");
        let policy = hook.effective_on_error(HookEvent::ConfigWriter);
        return match invoke_hook_bytes(
            hook,
            HookEvent::ConfigWriter,
            ctx,
            payload,
            limits,
            cancel_source,
        ) {
            Ok(ok) => {
                write_hook_stderr(&hook.name, &ok.stderr_text, err_out);
                match refresh_auto_stamp_after_write(hook, &ctx.config_root) {
                    Ok(refresh) => {
                        for w in &refresh.warnings {
                            let _ = writeln!(err_out, "{} {w}", style.paint("33;1", "!!!"));
                        }
                    }
                    Err(sec_err) => {
                        let msg = format!("post-write auto-stamp refresh failed: {sec_err}");
                        let _ = writeln!(
                            err_out,
                            "{} hook '{}' (config-writer) failed: {msg}",
                            style.paint("31;1", "!!!"),
                            hook.name
                        );
                        return ConfigWriteOutcome::Aborted {
                            target: hook.name.clone(),
                            message: msg,
                        };
                    }
                }
                ConfigWriteOutcome::Applied {
                    target_label: hook.name.clone(),
                    message: ok.response.message,
                }
            }
            Err(InvokeError::Cancelled(sig)) => {
                write_cancel_diag(&hook.name, HookEvent::ConfigWriter, sig, style, err_out);
                ConfigWriteOutcome::Cancelled(sig)
            }
            Err(InvokeError::Failed(fail)) => {
                write_hook_failure_diag(
                    &hook.name,
                    HookEvent::ConfigWriter,
                    policy,
                    &fail,
                    style,
                    err_out,
                );
                let _ = writeln!(
                    err_out,
                    "{} refusing to fall back to built-in zz-mortis because config-writer hook '{}' is configured.",
                    style.paint("33;1", "!!!"),
                    hook.name
                );
                match policy {
                    HookOnError::Abort => ConfigWriteOutcome::Aborted {
                        target: hook.name.clone(),
                        message: fail.reason,
                    },
                    HookOnError::Warn => ConfigWriteOutcome::WarnedNoFallback,
                }
            }
        };
    }

    match write_builtin_zz_mortis(&ctx.config_root, changes) {
        Ok(written) => {
            let msg = if written.is_empty() {
                Some("all requested rules were already present".to_owned())
            } else {
                let paths: Vec<String> = written.iter().map(|p| p.display().to_string()).collect();
                Some(format!("updated {}", paths.join(", ")))
            };
            ConfigWriteOutcome::Applied {
                target_label: BUILTIN_WRITER_LABEL.to_owned(),
                message: msg,
            }
        }
        Err(msg) => {
            let _ = writeln!(
                err_out,
                "{} built-in zz-mortis writer failed: {msg}",
                style.paint("31;1", "!!!")
            );
            ConfigWriteOutcome::Aborted {
                target: "zz-mortis".to_owned(),
                message: msg,
            }
        }
    }
}

/// Portage `package.*` file family targeted by [`ConfigChange`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum PackageFileKind {
    Unmask,
    AcceptKeywords,
    License,
    Use,
}

impl PackageFileKind {
    const fn from_change(change: &ConfigChange) -> Self {
        match change {
            ConfigChange::Unmask { .. } => Self::Unmask,
            ConfigChange::Keyword { .. } => Self::AcceptKeywords,
            ConfigChange::License { .. } => Self::License,
            ConfigChange::Use { .. } => Self::Use,
        }
    }

    const fn entry_name(self) -> &'static str {
        match self {
            Self::Unmask => "package.unmask",
            Self::AcceptKeywords => "package.accept_keywords",
            Self::License => "package.license",
            Self::Use => "package.use",
        }
    }
}

/// Computes the displayed target path for a proposed [`ConfigChange`] under
/// `config_root`, reflecting flat-file vs directory layouts (choosing the
/// lexicographically last file when entries sort after `zz-mortis`).
pub(crate) fn display_target_path(config_root: &Path, change: &ConfigChange) -> PathBuf {
    let entry = config_root
        .join("etc/portage")
        .join(PackageFileKind::from_change(change).entry_name());
    match fs::metadata(&entry) {
        Ok(m) if m.is_file() => entry,
        Ok(m) if m.is_dir() => choose_dir_target_leaf(&entry),
        _ => entry.join("zz-mortis"),
    }
}

/// VCS directories ignored by Portage `_recursive_file_list`.
const VCS_DIRS: &[&str] = &[
    "CVS", "RCS", "SCCS", ".svn", ".git", ".hg", "_darcs", ".bzr",
];

/// Walks `dir` in ascending lexicographic DFS order (matching Portage
/// `_recursive_file_list`, skipping dotfiles, `*~` backups, VCS directories,
/// dangling symlinks, and directory cycles) and returns the last regular file.
fn find_last_config_file(dir: &Path) -> Option<PathBuf> {
    let root_meta = fs::metadata(dir).ok()?;
    if !root_meta.is_dir() {
        return None;
    }
    let mut visited = BTreeSet::new();
    visited.insert((root_meta.dev(), root_meta.ino()));
    let mut stack = vec![(dir.to_path_buf(), true)];
    let mut last_file = None;

    while let Some((cur, is_dir)) = stack.pop() {
        if !is_dir {
            last_file = Some(cur);
            continue;
        }
        let Ok(entries) = fs::read_dir(&cur) else {
            continue;
        };
        let mut children: Vec<(String, PathBuf)> = entries
            .flatten()
            .filter_map(|e| {
                let name = e.file_name().to_string_lossy().into_owned();
                (!name.starts_with('.') && !name.ends_with('~')).then(|| (name, e.path()))
            })
            .collect();
        children.sort_by(|a, b| b.0.cmp(&a.0));
        for (name, child) in children {
            let Ok(meta) = fs::metadata(&child) else {
                continue;
            };
            if meta.is_dir() {
                if !VCS_DIRS.contains(&name.as_str()) && visited.insert((meta.dev(), meta.ino())) {
                    stack.push((child, true));
                }
            } else if meta.is_file() {
                stack.push((child, false));
            }
        }
    }
    last_file
}

/// Selects `zz-mortis` inside `dir` when it sorts at or after all existing
/// config files, or the lexicographically last regular file when an existing
/// entry sorts after `zz-mortis` (matching Portage's last-file semantics so
/// written autounmask rules are never shadowed by later files like `zzz-local`).
fn choose_dir_target_leaf(dir: &Path) -> PathBuf {
    if let Some(last) = find_last_config_file(dir)
        && let Ok(rel) = last.strip_prefix(dir)
        && let Some(first) = rel.components().next()
        && first.as_os_str().to_string_lossy().as_ref() > "zz-mortis"
    {
        return last;
    }
    dir.join("zz-mortis")
}

pub(super) struct RollbackEntry {
    path: PathBuf,
    original: Option<(Vec<u8>, Option<AtomicFileMeta>)>,
}

pub(super) fn create_dir_all_0755(
    dir: &Path,
    created_dirs: &mut Vec<PathBuf>,
) -> std::io::Result<()> {
    let mut missing = Vec::new();
    let mut cur = dir;
    loop {
        match fs::symlink_metadata(cur) {
            Ok(_) => break,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                missing.push(cur.to_path_buf());
                match cur.parent() {
                    Some(parent) if !parent.as_os_str().is_empty() && parent != cur => {
                        cur = parent;
                    }
                    _ => break,
                }
            }
            Err(e) => return Err(e),
        }
    }
    for component_dir in missing.into_iter().rev() {
        match fs::create_dir(&component_dir) {
            Ok(()) => {
                created_dirs.push(component_dir.clone());
                fs::set_permissions(&component_dir, fs::Permissions::from_mode(0o755))?;
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {
                if !fs::metadata(&component_dir).is_ok_and(|m| m.is_dir()) {
                    return Err(e);
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub(super) fn rollback_writes(backups: &[RollbackEntry], created_dirs: &[PathBuf]) {
    for entry in backups.iter().rev() {
        match &entry.original {
            Some((bytes, meta)) => {
                let mode = meta.map_or(0o644, |m| m.mode);
                let _ = atomic_write_safe(&entry.path, bytes, mode, None, *meta);
            }
            None => {
                let _ = fs::remove_file(&entry.path);
            }
        }
    }
    for dir in created_dirs.iter().rev() {
        let _ = fs::remove_dir(dir);
    }
}

/// Applies `changes` directly under `<config_root>/etc/portage/package.*`
/// using the built-in `zz-mortis` fallback writer (`docs/HOOKS.md` §4.3).
///
/// Returns the list of target file paths modified on disk (empty if all rules
/// were already effectively present).
pub(crate) fn write_builtin_zz_mortis(
    config_root: &Path,
    changes: &[ConfigChange],
) -> Result<Vec<PathBuf>, String> {
    write_builtin_zz_mortis_with_security(config_root, changes, is_effective_root())
}

pub(crate) fn write_builtin_zz_mortis_with_security(
    config_root: &Path,
    changes: &[ConfigChange],
    enforce_root_security: bool,
) -> Result<Vec<PathBuf>, String> {
    if changes.is_empty() {
        return Ok(Vec::new());
    }

    let mut grouped: BTreeMap<PackageFileKind, Vec<&ConfigChange>> = BTreeMap::new();
    for change in changes {
        grouped
            .entry(PackageFileKind::from_change(change))
            .or_default()
            .push(change);
    }

    let etc_portage = config_root.join("etc/portage");

    // Pre-resolve and validate every target path before mutating any file so an
    // invalid/dangling/unsafe symlink or ancestor never leaves half-applied writes.
    let mut resolved_targets: Vec<(PackageFileKind, TargetSpec, Vec<&ConfigChange>)> = Vec::new();
    for (kind, group) in grouped {
        let spec =
            resolve_target_spec(&etc_portage.join(kind.entry_name()), enforce_root_security)?;
        resolved_targets.push((kind, spec, group));
    }

    let mut written_paths = Vec::new();
    let mut backups: Vec<RollbackEntry> = Vec::new();
    let mut created_dirs: Vec<PathBuf> = Vec::new();

    for (kind, spec, group) in resolved_targets {
        if let Some(dir_to_create) = &spec.create_dir {
            if let Err(e) = create_dir_all_0755(dir_to_create, &mut created_dirs) {
                rollback_writes(&backups, &created_dirs);
                return Err(format!("create directory {}: {e}", dir_to_create.display()));
            }
            if enforce_root_security && let Err(e) = verify_root_safe_dir(dir_to_create) {
                rollback_writes(&backups, &created_dirs);
                return Err(format!(
                    "unsafe target directory {}: {e}",
                    dir_to_create.display()
                ));
            }
        }

        let existing_raw = match fs::read(&spec.write_path) {
            Ok(bytes) => Some(bytes),
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => {
                rollback_writes(&backups, &created_dirs);
                return Err(format!("read {}: {e}", spec.write_path.display()));
            }
        };
        let existing_lossy = existing_raw
            .as_deref()
            .map(String::from_utf8_lossy)
            .unwrap_or_default();

        let additions = compute_effective_additions(kind, &existing_lossy, &group);
        if additions.is_empty() {
            continue;
        }

        let existing_meta = existing_raw
            .as_ref()
            .and_then(|_| AtomicFileMeta::from_path(&spec.write_path));
        let mut updated = existing_raw.clone().unwrap_or_default();
        if !updated.is_empty() && !updated.ends_with(b"\n") {
            updated.push(b'\n');
        }
        for line in additions {
            updated.extend_from_slice(line.as_bytes());
            updated.push(b'\n');
        }

        if let Err(e) =
            atomic_write_safe(&spec.write_path, &updated, 0o644, Some(config_root), None)
        {
            rollback_writes(&backups, &created_dirs);
            return Err(format!("write {}: {e}", spec.write_path.display()));
        }
        backups.push(RollbackEntry {
            path: spec.write_path.clone(),
            original: existing_raw.map(|bytes| (bytes, existing_meta)),
        });
        written_paths.push(spec.write_path);
    }

    Ok(written_paths)
}

#[derive(Debug, Clone)]
struct TargetSpec {
    write_path: PathBuf,
    create_dir: Option<PathBuf>,
}

/// Resolves `<config_root>/etc/portage/package.<type>` across absent, directory,
/// flat-file, and symlink layouts (`docs/HOOKS.md` §4.3), enforcing full §2.5
/// root ancestor/symlink verification whenever `enforce_root_security` is true.
fn resolve_target_spec(
    entry_path: &Path,
    enforce_root_security: bool,
) -> Result<TargetSpec, String> {
    let lmeta = match fs::symlink_metadata(entry_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if enforce_root_security {
                verify_root_safe_ancestry(entry_path).map_err(|err| {
                    format!("unsafe target ancestry for {}: {err}", entry_path.display())
                })?;
            }
            return Ok(TargetSpec {
                write_path: entry_path.join("zz-mortis"),
                create_dir: Some(entry_path.to_path_buf()),
            });
        }
        Err(e) => {
            return Err(format!("inspect {}: {e}", entry_path.display()));
        }
    };

    let ft = lmeta.file_type();
    if ft.is_file() {
        let write_path = if enforce_root_security {
            verify_root_safe_target(entry_path)
                .map_err(|e| format!("unsafe target {}: {e}", entry_path.display()))?
        } else {
            entry_path.to_path_buf()
        };
        return Ok(TargetSpec {
            write_path,
            create_dir: None,
        });
    }

    if ft.is_dir() {
        let dir = if enforce_root_security {
            verify_root_safe_dir(entry_path)
                .map_err(|e| format!("unsafe target directory {}: {e}", entry_path.display()))?
        } else {
            entry_path.to_path_buf()
        };
        return resolve_leaf_in_dir(&dir, enforce_root_security);
    }

    if ft.is_symlink() {
        let target_meta = fs::metadata(entry_path).map_err(|e| {
            let link_dest = fs::read_link(entry_path)
                .map(|p| format!(" -> {}", p.display()))
                .unwrap_or_default();
            format!(
                "symlink {}{link_dest} is dangling or inaccessible: {e} (fix or remove it before running --autounmask-write)",
                entry_path.display()
            )
        })?;

        if target_meta.is_file() {
            let resolved = if enforce_root_security {
                verify_root_safe_target(entry_path).map_err(|e| {
                    format!("unsafe symlink target for {}: {e}", entry_path.display())
                })?
            } else {
                fs::canonicalize(entry_path)
                    .map_err(|e| format!("resolve symlink {}: {e}", entry_path.display()))?
            };
            return Ok(TargetSpec {
                write_path: resolved,
                create_dir: None,
            });
        }

        if target_meta.is_dir() {
            let resolved_dir = if enforce_root_security {
                verify_root_safe_dir(entry_path).map_err(|e| {
                    format!("unsafe symlink directory for {}: {e}", entry_path.display())
                })?
            } else {
                fs::canonicalize(entry_path).map_err(|e| {
                    format!("resolve symlink directory {}: {e}", entry_path.display())
                })?
            };
            return resolve_leaf_in_dir(&resolved_dir, enforce_root_security);
        }

        return Err(format!(
            "symlink {} does not point to a regular file or directory",
            entry_path.display()
        ));
    }

    Err(format!(
        "{} is neither a regular file, directory, nor symlink",
        entry_path.display()
    ))
}

fn resolve_leaf_in_dir(dir: &Path, enforce_root_security: bool) -> Result<TargetSpec, String> {
    let leaf = choose_dir_target_leaf(dir);
    match fs::symlink_metadata(&leaf) {
        Ok(m) if m.file_type().is_file() => {
            let write_path = if enforce_root_security {
                verify_root_safe_target(&leaf)
                    .map_err(|e| format!("unsafe target {}: {e}", leaf.display()))?
            } else {
                leaf
            };
            Ok(TargetSpec {
                write_path,
                create_dir: None,
            })
        }
        Ok(m) if m.file_type().is_symlink() => {
            let target_meta = fs::metadata(&leaf).map_err(|e| {
                format!(
                    "symlink {} is dangling or inaccessible: {e}",
                    leaf.display()
                )
            })?;
            if !target_meta.is_file() {
                return Err(format!(
                    "symlink {} does not point to a regular file",
                    leaf.display()
                ));
            }
            let resolved = if enforce_root_security {
                verify_root_safe_target(&leaf)
                    .map_err(|e| format!("unsafe symlink target for {}: {e}", leaf.display()))?
            } else {
                fs::canonicalize(&leaf)
                    .map_err(|e| format!("resolve symlink {}: {e}", leaf.display()))?
            };
            Ok(TargetSpec {
                write_path: resolved,
                create_dir: None,
            })
        }
        Ok(_) => Err(format!(
            "{} exists and is not a regular file",
            leaf.display()
        )),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if enforce_root_security {
                verify_root_safe_ancestry(&leaf).map_err(|err| {
                    format!("unsafe target ancestry for {}: {err}", leaf.display())
                })?;
            }
            Ok(TargetSpec {
                write_path: leaf,
                create_dir: None,
            })
        }
        Err(e) => Err(format!("inspect {}: {e}", leaf.display())),
    }
}

fn apply_set_token(set: &mut BTreeSet<String>, tok: &str, clear_on_group_negation: bool) {
    if tok == "-*" || (clear_on_group_negation && tok.starts_with("-@")) {
        set.clear();
    } else if let Some(neg) = tok.strip_prefix('-') {
        set.remove(neg);
    } else {
        set.insert(tok.to_owned());
    }
}

fn invalidate_set_token(set: &mut BTreeSet<String>, tok: &str, clear_on_group_negation: bool) {
    if tok == "-*" || (clear_on_group_negation && tok.starts_with("-@")) {
        set.clear();
    } else if let Some(neg) = tok.strip_prefix('-') {
        set.remove(neg);
    }
}

struct ParsedAtom<'a> {
    cat: &'a str,
    pn: &'a str,
    exact_ver: Option<&'a str>,
    repo: Option<&'a str>,
}

fn parse_atom_shape(raw: &str) -> Option<ParsedAtom<'_>> {
    let (op, rest) = split_atom_op(raw);
    let (head, repo) = match rest.split_once("::") {
        Some((h, r)) => (h, Some(r)),
        None => (rest, None),
    };
    let head = head.split([':', '[']).next().unwrap_or(head);
    let (cat, pkg) = head.split_once('/')?;
    if cat.is_empty() || pkg.is_empty() {
        return None;
    }
    if op.is_empty() {
        return Some(ParsedAtom {
            cat,
            pn: pkg,
            exact_ver: None,
            repo,
        });
    }
    if op == "="
        && let Some(prefix) = pkg.strip_suffix('*')
    {
        let stripped = prefix.trim_end_matches(['.', '_', '-']);
        let candidate = stripped.strip_suffix("-r").unwrap_or(stripped);
        let (pn, _) = split_pf(candidate).or_else(|| split_pf(prefix.trim_end_matches('.')))?;
        return Some(ParsedAtom {
            cat,
            pn,
            exact_ver: None,
            repo,
        });
    }
    let (pn, ver) = split_pf(pkg)?;
    Some(ParsedAtom {
        cat,
        pn,
        exact_ver: (op == "=").then_some(ver),
        repo,
    })
}

fn glob_parts_may_overlap(a: &str, b: &str) -> bool {
    match (a.contains('*'), b.contains('*')) {
        (false, false) => a == b,
        (true, false) => glob_match(a, b, false, false),
        (false, true) => glob_match(b, a, false, false),
        (true, true) => true,
    }
}

/// Conservatively determines whether two Portage atoms can match a common
/// package (returning `true` on unparseable atoms or `@set` references so
/// negation/override rules never cause `--autounmask-write` stagnation).
fn atoms_may_overlap(existing: &str, target: &str) -> bool {
    if existing == target || existing == "*" || existing == "*/*" {
        return true;
    }
    let (Some(a), Some(b)) = (parse_atom_shape(existing), parse_atom_shape(target)) else {
        return true;
    };
    if !glob_parts_may_overlap(a.cat, b.cat) || !glob_parts_may_overlap(a.pn, b.pn) {
        return false;
    }
    if let (Some(ra), Some(rb)) = (a.repo, b.repo)
        && ra != rb
    {
        return false;
    }
    if let (Some(va), Some(vb)) = (a.exact_ver, b.exact_ver)
        && va != vb
    {
        return false;
    }
    true
}

fn eval_atom_token_sets(
    logical: &[Vec<String>],
    targets: impl Iterator<Item = String>,
    clear_on_group_negation: bool,
) -> BTreeMap<String, BTreeSet<String>> {
    let mut active: BTreeMap<String, BTreeSet<String>> =
        targets.map(|atom| (atom, BTreeSet::new())).collect();
    for tokens in logical {
        let line_atom = &tokens[0];
        for (target, set) in &mut active {
            if line_atom == target {
                for tok in &tokens[1..] {
                    apply_set_token(set, tok, clear_on_group_negation);
                }
            } else if atoms_may_overlap(line_atom, target) {
                for tok in &tokens[1..] {
                    invalidate_set_token(set, tok, clear_on_group_negation);
                }
            }
        }
    }
    active
}

/// Computes the minimal lines to append to `existing` after evaluating the
/// effective final state of the file (handling negations `-atom`, `-kw`,
/// `-lic`, `-@group`, `-*`, `-flag`, `USE_EXPAND:` colon syntax, and later
/// overlapping broader/narrower/wildcard atoms).
fn compute_effective_additions(
    kind: PackageFileKind,
    existing: &str,
    changes: &[&ConfigChange],
) -> Vec<String> {
    let logical = parse_logical_lines(existing);
    let mut additions = Vec::new();

    match kind {
        PackageFileKind::Unmask => {
            let mut active: BTreeMap<String, bool> = changes
                .iter()
                .filter_map(|c| match c {
                    ConfigChange::Unmask { atom, .. } => Some((atom.clone(), false)),
                    _ => None,
                })
                .collect();
            for tokens in &logical {
                let tok = &tokens[0];
                if tok == "-*" {
                    for val in active.values_mut() {
                        *val = false;
                    }
                } else if let Some(neg) = tok.strip_prefix('-') {
                    for (target, val) in &mut active {
                        if atoms_may_overlap(neg, target) {
                            *val = false;
                        }
                    }
                } else if let Some(val) = active.get_mut(tok) {
                    *val = true;
                }
            }
            for change in changes {
                if let ConfigChange::Unmask { atom, .. } = change
                    && active.get(atom) != Some(&true)
                {
                    active.insert(atom.clone(), true);
                    additions.push(atom.clone());
                }
            }
        }
        PackageFileKind::AcceptKeywords => {
            let mut active = eval_atom_token_sets(
                &logical,
                changes.iter().filter_map(|c| match c {
                    ConfigChange::Keyword { atom, .. } => Some(atom.clone()),
                    _ => None,
                }),
                false,
            );
            for change in changes {
                if let ConfigChange::Keyword { atom, keyword, .. } = change {
                    let set = active.entry(atom.clone()).or_default();
                    if set.insert(keyword.clone()) {
                        additions.push(format!("{atom} {keyword}"));
                    }
                }
            }
        }
        PackageFileKind::License => {
            let mut active = eval_atom_token_sets(
                &logical,
                changes.iter().filter_map(|c| match c {
                    ConfigChange::License { atom, .. } => Some(atom.clone()),
                    _ => None,
                }),
                true,
            );
            for change in changes {
                if let ConfigChange::License { atom, licenses, .. } = change {
                    let set = active.entry(atom.clone()).or_default();
                    let mut needed = Vec::new();
                    for lic in licenses {
                        if set.insert(lic.clone()) {
                            needed.push(lic.as_str());
                        }
                    }
                    if !needed.is_empty() {
                        additions.push(format!("{atom} {}", needed.join(" ")));
                    }
                }
            }
        }
        PackageFileKind::Use => {
            let mut active: BTreeMap<String, BTreeMap<String, bool>> = changes
                .iter()
                .filter_map(|c| match c {
                    ConfigChange::Use { atom, .. } => Some((atom.clone(), BTreeMap::new())),
                    _ => None,
                })
                .collect();
            for tokens in &logical {
                let line_atom = &tokens[0];
                let expanded = expand_colon_syntax(&tokens[1..]);
                for (target, map) in &mut active {
                    if line_atom == target {
                        for tok in &expanded {
                            if tok == "-*" {
                                for val in map.values_mut() {
                                    *val = false;
                                }
                            } else if let Some(neg) = tok.strip_prefix('-') {
                                if let Some(prefix) = neg.strip_suffix('*') {
                                    for (k, v) in map.iter_mut() {
                                        if k.starts_with(prefix) {
                                            *v = false;
                                        }
                                    }
                                } else {
                                    map.insert(neg.to_owned(), false);
                                }
                            } else {
                                let bare = tok.trim_start_matches('+');
                                if let Some(prefix) = bare.strip_suffix('*') {
                                    for (k, v) in map.iter_mut() {
                                        if k.starts_with(prefix) {
                                            *v = true;
                                        }
                                    }
                                } else if !bare.is_empty() {
                                    map.insert(bare.to_owned(), true);
                                }
                            }
                        }
                    } else if atoms_may_overlap(line_atom, target) {
                        for tok in &expanded {
                            if tok == "-*" {
                                map.retain(|_, v| !*v);
                            } else if let Some(neg) = tok.strip_prefix('-') {
                                if let Some(prefix) = neg.strip_suffix('*') {
                                    map.retain(|k, v| !(k.starts_with(prefix) && *v));
                                } else if map.get(neg) == Some(&true) {
                                    map.remove(neg);
                                }
                            } else {
                                let bare = tok.trim_start_matches('+');
                                if let Some(prefix) = bare.strip_suffix('*') {
                                    map.retain(|k, v| !(k.starts_with(prefix) && !*v));
                                } else if !bare.is_empty() && map.get(bare) == Some(&false) {
                                    map.remove(bare);
                                }
                            }
                        }
                    }
                }
            }
            for change in changes {
                if let ConfigChange::Use { atom, flags, .. } = change {
                    let map = active.entry(atom.clone()).or_default();
                    let mut needed = Vec::new();
                    for flag in flags {
                        let (bare, want) = match flag.strip_prefix('-') {
                            Some(b) => (b, false),
                            None => (flag.trim_start_matches('+'), true),
                        };
                        if bare.is_empty() {
                            continue;
                        }
                        if map.get(bare) != Some(&want) {
                            map.insert(bare.to_owned(), want);
                            needed.push(flag.as_str());
                        }
                    }
                    if !needed.is_empty() {
                        additions.push(format!("{atom} {}", needed.join(" ")));
                    }
                }
            }
        }
    }

    additions
}
