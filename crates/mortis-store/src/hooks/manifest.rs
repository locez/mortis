//! Strict `[hook]` INI manifest parser and schema validator (`docs/HOOKS.md`
//! §2.1 & §2.2).

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use mortis_plan::{HookEvent, HookOnError};

use crate::config::parse::split_quoted_tokens;

use super::{HookLoadError, auto_stamp_path};

/// Default wall-clock timeout (seconds) when `timeout` is omitted from `[hook]`.
pub const DEFAULT_HOOK_TIMEOUT_SECS: u64 = 30;

/// Validated `[hook]` manifest parsed from `<config_root>/etc/mortis/hooks.d/*.conf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookManifest {
    /// Path to the manifest `.conf` file.
    pub path: PathBuf,
    /// Unique logical hook name (`[A-Za-z0-9._-]+`, not `.` or `..`).
    pub name: String,
    /// Deduplicated lifecycle events subscribed by this hook.
    pub events: Vec<HookEvent>,
    /// Direct `execve` argv (`command[0]` guaranteed absolute).
    pub command: Vec<String>,
    /// Watched absolute file/directory paths (`pre-resolve` only; empty if disabled).
    pub watch: Vec<PathBuf>,
    /// Optional explicit read-only stamp file path (`pre-resolve` only).
    pub stamp: Option<PathBuf>,
    /// Wall-clock deadline in seconds (`>= 1`, default `30`).
    pub timeout: u64,
    /// Optional explicit `on_error` policy; `None` applies per-event defaults.
    pub on_error: Option<HookOnError>,
}

impl HookManifest {
    /// Returns `true` if this hook subscribes to `event`.
    pub fn subscribes(&self, event: HookEvent) -> bool {
        self.events.contains(&event)
    }

    /// Returns the effective failure policy for `event` (explicit `on_error` or
    /// the per-event default from [`HookEvent::default_on_error`]).
    pub fn effective_on_error(&self, event: HookEvent) -> HookOnError {
        self.on_error.unwrap_or_else(|| event.default_on_error())
    }

    /// Returns `argv[0]` as a [`Path`].
    pub fn argv0(&self) -> &Path {
        Path::new(&self.command[0])
    }

    /// Returns the explicit `stamp` path when configured, otherwise the
    /// auto-managed stamp path under `<config_root>/var/cache/mortis/hooks/`.
    pub fn effective_stamp_path(&self, config_root: &Path) -> PathBuf {
        self.stamp
            .clone()
            .unwrap_or_else(|| auto_stamp_path(config_root, &self.name))
    }
}

/// Parses and validates raw bytes of a `[hook]` manifest file per
/// `docs/HOOKS.md` §2.1 & §2.2.
///
/// Returns `(manifest, warnings)`. Unknown sections, unknown keys inside
/// `[hook]`, and `watch`/`stamp` keys that do not apply to the configured
/// events emit warnings and are ignored.
pub fn parse_hook_manifest(
    path: &Path,
    bytes: &[u8],
) -> Result<(HookManifest, Vec<String>), HookLoadError> {
    let text = std::str::from_utf8(bytes).map_err(|_| HookLoadError::InvalidUtf8 {
        path: path.to_path_buf(),
    })?;

    let mut warnings = Vec::new();
    let mut saw_any_section = false;
    let mut saw_hook_section = false;
    let mut in_hook_section = false;
    let mut seen_keys: BTreeSet<String> = BTreeSet::new();
    let mut fields: BTreeMap<String, (usize, String)> = BTreeMap::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }

        if let Some(rest) = trimmed.strip_prefix('[') {
            let Some(sec_raw) = rest.strip_suffix(']') else {
                return Err(HookLoadError::ManifestSyntax {
                    path: path.to_path_buf(),
                    line: line_no,
                    reason: "unterminated section header".into(),
                });
            };
            let sec = sec_raw.trim();
            if sec.is_empty() || sec.contains('[') || sec.contains(']') {
                return Err(HookLoadError::ManifestSyntax {
                    path: path.to_path_buf(),
                    line: line_no,
                    reason: format!("invalid section header '{trimmed}'"),
                });
            }
            saw_any_section = true;
            if sec == "hook" {
                if saw_hook_section {
                    return Err(HookLoadError::ManifestSyntax {
                        path: path.to_path_buf(),
                        line: line_no,
                        reason: "duplicate [hook] section".into(),
                    });
                }
                saw_hook_section = true;
                in_hook_section = true;
            } else {
                in_hook_section = false;
                warnings.push(format!(
                    "{}:{line_no}: ignoring unknown section '[{sec}]'",
                    path.display()
                ));
            }
            continue;
        }

        if !saw_any_section {
            return Err(HookLoadError::ManifestSyntax {
                path: path.to_path_buf(),
                line: line_no,
                reason: "key-value line before any [section] header".into(),
            });
        }
        if !in_hook_section {
            continue;
        }

        let Some((raw_key, raw_val)) = trimmed.split_once('=') else {
            return Err(HookLoadError::ManifestSyntax {
                path: path.to_path_buf(),
                line: line_no,
                reason: "expected 'key = value'".into(),
            });
        };
        let key = raw_key.trim();
        let val = raw_val.trim();
        if key.is_empty() {
            return Err(HookLoadError::ManifestSyntax {
                path: path.to_path_buf(),
                line: line_no,
                reason: "empty key before '='".into(),
            });
        }
        if !seen_keys.insert(key.to_owned()) {
            return Err(HookLoadError::ManifestSchema {
                path: path.to_path_buf(),
                reason: format!("line {line_no}: duplicate key '{key}' in [hook]"),
            });
        }

        match key {
            "name" | "events" | "command" | "watch" | "stamp" | "timeout" | "on_error" => {
                fields.insert(key.to_owned(), (line_no, val.to_owned()));
            }
            _ => {
                warnings.push(format!(
                    "{}:{line_no}: ignoring unknown key '{key}' in [hook]",
                    path.display()
                ));
            }
        }
    }

    if !saw_hook_section {
        return Err(HookLoadError::ManifestSchema {
            path: path.to_path_buf(),
            reason: "missing required [hook] section".into(),
        });
    }

    let name = parse_name(path, fields.get("name"))?;
    let events = parse_events(path, fields.get("events"))?;
    let command = parse_command(path, fields.get("command"))?;
    let has_pre_resolve = events.contains(&HookEvent::PreResolve);
    let watch = parse_watch(path, fields.get("watch"), has_pre_resolve, &mut warnings)?;
    let stamp = parse_stamp(
        path,
        fields.get("stamp"),
        has_pre_resolve,
        !watch.is_empty(),
        &mut warnings,
    )?;
    let timeout = parse_timeout(path, fields.get("timeout"))?;
    let on_error = parse_on_error(path, fields.get("on_error"))?;

    Ok((
        HookManifest {
            path: path.to_path_buf(),
            name,
            events,
            command,
            watch,
            stamp,
            timeout,
            on_error,
        },
        warnings,
    ))
}

fn schema_err(path: &Path, reason: impl Into<String>) -> HookLoadError {
    HookLoadError::ManifestSchema {
        path: path.to_path_buf(),
        reason: reason.into(),
    }
}

fn is_valid_hook_name(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn parse_name(path: &Path, entry: Option<&(usize, String)>) -> Result<String, HookLoadError> {
    let Some((line, val)) = entry else {
        return Err(schema_err(path, "missing required key 'name'"));
    };
    if !is_valid_hook_name(val) {
        return Err(schema_err(
            path,
            format!(
                "line {line}: invalid hook name '{val}' (must match [A-Za-z0-9._-]+ and not be '.' or '..')"
            ),
        ));
    }
    Ok(val.clone())
}

fn parse_events(
    path: &Path,
    entry: Option<&(usize, String)>,
) -> Result<Vec<HookEvent>, HookLoadError> {
    let Some((line, val)) = entry else {
        return Err(schema_err(path, "missing required key 'events'"));
    };
    let mut events = Vec::new();
    for tok in val
        .split(|c: char| c.is_ascii_whitespace() || c == ',')
        .filter(|s| !s.is_empty())
    {
        let ev =
            HookEvent::from_str(tok).map_err(|e| schema_err(path, format!("line {line}: {e}")))?;
        if !events.contains(&ev) {
            events.push(ev);
        }
    }
    if events.is_empty() {
        return Err(schema_err(
            path,
            format!("line {line}: 'events' must declare at least one event"),
        ));
    }
    Ok(events)
}

fn parse_command(
    path: &Path,
    entry: Option<&(usize, String)>,
) -> Result<Vec<String>, HookLoadError> {
    let Some((line, val)) = entry else {
        return Err(schema_err(path, "missing required key 'command'"));
    };
    let argv = split_quoted_tokens(val).map_err(|reason| HookLoadError::ManifestSyntax {
        path: path.to_path_buf(),
        line: *line,
        reason: format!("invalid 'command' quoting: {reason}"),
    })?;
    if argv.is_empty() {
        return Err(schema_err(
            path,
            format!("line {line}: 'command' must not be empty"),
        ));
    }
    if !argv[0].starts_with('/') {
        return Err(schema_err(
            path,
            format!(
                "line {line}: 'command' executable '{}' must be an absolute path starting with '/'",
                argv[0]
            ),
        ));
    }
    if argv.iter().any(|arg| arg.contains('\0')) {
        return Err(schema_err(
            path,
            format!("line {line}: 'command' must not contain NUL bytes"),
        ));
    }
    Ok(argv)
}

fn parse_watch(
    path: &Path,
    entry: Option<&(usize, String)>,
    has_pre_resolve: bool,
    warnings: &mut Vec<String>,
) -> Result<Vec<PathBuf>, HookLoadError> {
    let Some((line, val)) = entry else {
        return Ok(Vec::new());
    };
    if !has_pre_resolve {
        warnings.push(format!(
            "{}:{line}: ignoring 'watch' because 'pre-resolve' is not in 'events'",
            path.display()
        ));
        return Ok(Vec::new());
    }
    let tokens = split_quoted_tokens(val).map_err(|reason| HookLoadError::ManifestSyntax {
        path: path.to_path_buf(),
        line: *line,
        reason: format!("invalid 'watch' quoting: {reason}"),
    })?;
    if tokens.is_empty() {
        return Err(schema_err(
            path,
            format!("line {line}: 'watch' must specify at least one absolute path"),
        ));
    }
    let mut out = Vec::with_capacity(tokens.len());
    for tok in tokens {
        if !tok.starts_with('/') || tok.contains('\0') {
            return Err(schema_err(
                path,
                format!(
                    "line {line}: 'watch' path '{tok}' must be an absolute path starting with '/'"
                ),
            ));
        }
        out.push(PathBuf::from(tok));
    }
    Ok(out)
}

fn parse_stamp(
    path: &Path,
    entry: Option<&(usize, String)>,
    has_pre_resolve: bool,
    has_watch: bool,
    warnings: &mut Vec<String>,
) -> Result<Option<PathBuf>, HookLoadError> {
    let Some((line, val)) = entry else {
        return Ok(None);
    };
    if !has_pre_resolve {
        warnings.push(format!(
            "{}:{line}: ignoring 'stamp' because 'pre-resolve' is not in 'events'",
            path.display()
        ));
        return Ok(None);
    }
    if !has_watch {
        warnings.push(format!(
            "{}:{line}: ignoring 'stamp' because 'watch' is omitted",
            path.display()
        ));
        return Ok(None);
    }
    let tokens = split_quoted_tokens(val).map_err(|reason| HookLoadError::ManifestSyntax {
        path: path.to_path_buf(),
        line: *line,
        reason: format!("invalid 'stamp' quoting: {reason}"),
    })?;
    if tokens.len() != 1 {
        return Err(schema_err(
            path,
            format!(
                "line {line}: 'stamp' must yield exactly one absolute path (got {})",
                tokens.len()
            ),
        ));
    }
    let tok = &tokens[0];
    if !tok.starts_with('/') || tok.contains('\0') {
        return Err(schema_err(
            path,
            format!("line {line}: 'stamp' path '{tok}' must be an absolute path starting with '/'"),
        ));
    }
    Ok(Some(PathBuf::from(tok)))
}

fn parse_timeout(path: &Path, entry: Option<&(usize, String)>) -> Result<u64, HookLoadError> {
    let Some((line, val)) = entry else {
        return Ok(DEFAULT_HOOK_TIMEOUT_SECS);
    };
    let parsed = val.parse::<u64>().map_err(|_| {
        schema_err(
            path,
            format!("line {line}: invalid 'timeout' value '{val}' (expected integer >= 1)"),
        )
    })?;
    if parsed == 0 {
        return Err(schema_err(
            path,
            format!("line {line}: 'timeout' must be >= 1"),
        ));
    }
    Ok(parsed)
}

fn parse_on_error(
    path: &Path,
    entry: Option<&(usize, String)>,
) -> Result<Option<HookOnError>, HookLoadError> {
    let Some((line, val)) = entry else {
        return Ok(None);
    };
    let policy =
        HookOnError::from_str(val).map_err(|e| schema_err(path, format!("line {line}: {e}")))?;
    Ok(Some(policy))
}
