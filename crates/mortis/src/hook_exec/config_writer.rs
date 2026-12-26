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
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};

use mortis_plan::{ConfigChange, ConfigWriterRequest, HOOK_SCHEMA_VERSION, HookEvent, HookOnError};
use mortis_store::hooks::{
    HookDiscovery, is_effective_root, refresh_auto_stamp_after_write, verify_root_safe_target,
};

use crate::output::{ColorChoice, Style};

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
#[allow(dead_code)] // Wired in Stage 4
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
    WarnedNoFallback {
        /// Failing `config-writer` hook name.
        hook: String,
        /// Concise failure diagnostic.
        message: String,
    },
    /// External `SIGINT` / `SIGTERM` arrived during `config-writer` hook execution.
    Cancelled {
        /// External signal received.
        signal: CancelSignal,
        /// Standard exit code (`130` or `143`).
        exit_code: u8,
    },
}

/// Returns the active writer target label (`<hook-name>` or
/// `"/etc/portage/package.*/zz-mortis"`) for prompts and diagnostics.
#[allow(dead_code)] // Wired in Stage 4
pub(crate) fn config_writer_target_label(discovery: &HookDiscovery) -> String {
    discovery
        .config_writer()
        .map_or_else(|| BUILTIN_WRITER_LABEL.to_owned(), |h| h.name.clone())
}

/// Dispatches `changes` to the first lexicographic `config-writer` hook if
/// configured, or otherwise to the built-in `zz-mortis` writer (`docs/HOOKS.md` §4.3).
///
/// Strictly fail-closed: if a `config-writer` hook is configured and fails,
/// NEVER falls back to [`write_builtin_zz_mortis`].
#[allow(dead_code)] // Wired in Stage 4
pub(crate) fn apply_config_changes(
    discovery: &HookDiscovery,
    ctx: &HookContext,
    changes: &[ConfigChange],
    color: ColorChoice,
) -> ConfigWriteOutcome {
    let mut err = io::stderr().lock();
    apply_config_changes_with(
        discovery,
        ctx,
        changes,
        Style::for_stderr(color),
        &mut err,
        ExecLimits::DEFAULT,
        CancelSource::OsSignals,
    )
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
                ConfigWriteOutcome::Cancelled {
                    signal: sig,
                    exit_code: sig.exit_code(),
                }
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
                    HookOnError::Warn => ConfigWriteOutcome::WarnedNoFallback {
                        hook: hook.name.clone(),
                        message: fail.reason,
                    },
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
    const fn entry_name(self) -> &'static str {
        match self {
            Self::Unmask => "package.unmask",
            Self::AcceptKeywords => "package.accept_keywords",
            Self::License => "package.license",
            Self::Use => "package.use",
        }
    }
}

/// Applies `changes` directly under `<config_root>/etc/portage/package.*`
/// using the built-in `zz-mortis` fallback writer (`docs/HOOKS.md` §4.3).
///
/// Returns the list of target file paths modified on disk (empty if all rules
/// were already effectively present).
#[allow(dead_code)] // Wired in Stage 4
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
        let kind = match change {
            ConfigChange::Unmask { .. } => PackageFileKind::Unmask,
            ConfigChange::Keyword { .. } => PackageFileKind::AcceptKeywords,
            ConfigChange::License { .. } => PackageFileKind::License,
            ConfigChange::Use { .. } => PackageFileKind::Use,
        };
        grouped.entry(kind).or_default().push(change);
    }

    let etc_portage = config_root.join("etc/portage");

    // Pre-resolve and validate every target path before mutating any file so an
    // invalid/dangling/unsafe symlink never leaves half-applied writes behind.
    let mut resolved_targets: Vec<(PackageFileKind, TargetSpec, Vec<&ConfigChange>)> = Vec::new();
    for (kind, group) in grouped {
        let spec =
            resolve_target_spec(&etc_portage.join(kind.entry_name()), enforce_root_security)?;
        resolved_targets.push((kind, spec, group));
    }

    let mut written_paths = Vec::new();
    for (kind, spec, group) in resolved_targets {
        if let Some(dir_to_create) = &spec.create_dir {
            fs::create_dir_all(dir_to_create)
                .map_err(|e| format!("create directory {}: {e}", dir_to_create.display()))?;
            let _ = fs::set_permissions(dir_to_create, fs::Permissions::from_mode(0o755));
        }

        let existing = match fs::read_to_string(&spec.write_path) {
            Ok(text) => text,
            Err(e) if e.kind() == ErrorKind::NotFound => String::new(),
            Err(e) => {
                return Err(format!("read {}: {e}", spec.write_path.display()));
            }
        };

        let additions = compute_effective_additions(kind, &existing, &group);
        if additions.is_empty() {
            continue;
        }

        let mut updated = existing;
        if !updated.is_empty() && !updated.ends_with('\n') {
            updated.push('\n');
        }
        for line in additions {
            updated.push_str(&line);
            updated.push('\n');
        }

        atomic_write_dot_staged(&spec.write_path, updated.as_bytes())?;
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
/// flat-file, and symlink layouts (`docs/HOOKS.md` §4.3).
fn resolve_target_spec(
    entry_path: &Path,
    enforce_root_security: bool,
) -> Result<TargetSpec, String> {
    let lmeta = match fs::symlink_metadata(entry_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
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
        return Ok(TargetSpec {
            write_path: entry_path.to_path_buf(),
            create_dir: None,
        });
    }

    if ft.is_dir() {
        return resolve_leaf_in_dir(entry_path, enforce_root_security);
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
            if enforce_root_security {
                check_root_safe_metadata(entry_path, &lmeta, true)?;
                if let Some(parent) = entry_path.parent() {
                    check_root_safe_ancestors(parent)?;
                }
            }
            let resolved_dir = fs::canonicalize(entry_path)
                .map_err(|e| format!("resolve symlink directory {}: {e}", entry_path.display()))?;
            if enforce_root_security {
                check_root_safe_ancestors(&resolved_dir)?;
            }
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
    let leaf = dir.join("zz-mortis");
    match fs::symlink_metadata(&leaf) {
        Ok(m) if m.file_type().is_file() => Ok(TargetSpec {
            write_path: leaf,
            create_dir: None,
        }),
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
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(TargetSpec {
            write_path: leaf,
            create_dir: None,
        }),
        Err(e) => Err(format!("inspect {}: {e}", leaf.display())),
    }
}

fn check_root_safe_ancestors(dir: &Path) -> Result<(), String> {
    for ancestor in dir.ancestors() {
        let meta = fs::metadata(ancestor)
            .map_err(|e| format!("inspect ancestor {}: {e}", ancestor.display()))?;
        check_root_safe_metadata(ancestor, &meta, false)?;
    }
    Ok(())
}

fn check_root_safe_metadata(
    path: &Path,
    meta: &fs::Metadata,
    is_symlink: bool,
) -> Result<(), String> {
    if meta.uid() != 0 {
        return Err(format!(
            "unsafe ownership on {}: owned by uid {} (expected uid 0)",
            path.display(),
            meta.uid()
        ));
    }
    if !is_symlink && (meta.mode() & 0o022) != 0 {
        return Err(format!(
            "unsafe permissions on {}: mode {:04o} is group- or world-writable",
            path.display(),
            meta.mode() & 0o7777
        ));
    }
    Ok(())
}

/// Parses logical Portage tokens from a file (stripping blank lines, full-line
/// `#` comments, and inline `#...` comment tokens).
fn parse_logical_lines(content: &str) -> Vec<Vec<&str>> {
    let mut lines = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut tokens = Vec::new();
        for tok in trimmed.split_whitespace() {
            if tok.starts_with('#') {
                break;
            }
            tokens.push(tok);
        }
        if !tokens.is_empty() {
            lines.push(tokens);
        }
    }
    lines
}

/// Expands Portage `USE_EXPAND: tok1 tok2` colon syntax in `package.use` lines.
fn expand_use_colon_tokens(tokens: &[&str]) -> Vec<String> {
    let mut out = Vec::with_capacity(tokens.len());
    let mut prefix: Option<String> = None;
    for &tok in tokens {
        if let Some(var) = tok.strip_suffix(':') {
            prefix = Some(format!("{}_", var.to_ascii_lowercase()));
            continue;
        }
        match &prefix {
            Some(p) => {
                if let Some(neg) = tok.strip_prefix('-') {
                    out.push(format!("-{p}{neg}"));
                } else {
                    out.push(format!("{p}{tok}"));
                }
            }
            None => out.push(tok.to_owned()),
        }
    }
    out
}

/// Computes the minimal lines to append to `existing` after evaluating the
/// effective final state of the file (handling negations `-atom`, `-kw`,
/// `-lic`, `-*`, `-flag`, and `USE_EXPAND:` colon syntax).
fn compute_effective_additions(
    kind: PackageFileKind,
    existing: &str,
    changes: &[&ConfigChange],
) -> Vec<String> {
    let logical = parse_logical_lines(existing);
    let mut additions = Vec::new();

    match kind {
        PackageFileKind::Unmask => {
            let mut active = BTreeSet::<String>::new();
            for tokens in logical {
                let tok = tokens[0];
                if tok == "-*" {
                    active.clear();
                } else if let Some(neg) = tok.strip_prefix('-') {
                    active.remove(neg);
                } else {
                    active.insert(tok.to_owned());
                }
            }
            for change in changes {
                if let ConfigChange::Unmask { atom, .. } = change
                    && active.insert(atom.clone())
                {
                    additions.push(atom.clone());
                }
            }
        }
        PackageFileKind::AcceptKeywords => {
            let mut active: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for tokens in logical {
                let atom = tokens[0];
                let set = active.entry(atom.to_owned()).or_default();
                for &kw in &tokens[1..] {
                    if kw == "-*" {
                        set.clear();
                    } else if let Some(neg) = kw.strip_prefix('-') {
                        set.remove(neg);
                    } else {
                        set.insert(kw.to_owned());
                    }
                }
            }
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
            let mut active: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            for tokens in logical {
                let atom = tokens[0];
                let set = active.entry(atom.to_owned()).or_default();
                for &lic in &tokens[1..] {
                    if lic == "-*" {
                        set.clear();
                    } else if let Some(neg) = lic.strip_prefix('-') {
                        set.remove(neg);
                    } else {
                        set.insert(lic.to_owned());
                    }
                }
            }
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
            let mut active: BTreeMap<String, BTreeMap<String, bool>> = BTreeMap::new();
            for tokens in logical {
                let atom = tokens[0];
                let map = active.entry(atom.to_owned()).or_default();
                for tok in expand_use_colon_tokens(&tokens[1..]) {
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
                        if !bare.is_empty() {
                            map.insert(bare.to_owned(), true);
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

/// Atomically writes `bytes` to `target` via a dot-prefixed sibling temporary
/// file (`.<filename>.mortis.<pid>.tmp`), preserving existing permissions
/// (`0644` for newly created files), calling `sync_all()`, and renaming into
/// place (`docs/HOOKS.md` §4.3).
fn atomic_write_dot_staged(target: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = target
        .parent()
        .ok_or_else(|| format!("target {} has no parent directory", target.display()))?;
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("zz-mortis");
    let tmp_path = parent.join(format!(".{file_name}.mortis.{}.tmp", std::process::id()));
    let existing_perms = fs::metadata(target).ok().map(|m| m.permissions());

    let res = (|| -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .open(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        let perms = existing_perms.unwrap_or_else(|| fs::Permissions::from_mode(0o644));
        fs::set_permissions(&tmp_path, perms)?;
        fs::rename(&tmp_path, target)?;
        Ok(())
    })();

    if let Err(e) = res {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("write {}: {e}", target.display()));
    }
    Ok(())
}
