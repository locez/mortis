//! Wire contracts for `mortis` lifecycle hooks (`schema_version = 1`,
//! `docs/HOOKS.md` §2.2, §3.3, and §3.4).

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize};

use crate::ConfigChange;

/// Wire schema version for all lifecycle hook JSON envelopes (`MORTIS_HOOK_SCHEMA`).
pub const HOOK_SCHEMA_VERSION: u32 = 1;

fn deserialize_bool_or_null<'de, D>(deserializer: D) -> Result<bool, D::Error>
where
    D: Deserializer<'de>,
{
    Ok(Option::<bool>::deserialize(deserializer)?.unwrap_or(false))
}

/// Transaction-boundary lifecycle hook event (`docs/HOOKS.md` §2.2 & §3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookEvent {
    /// Fires before repository/VDB loading and dependency resolution.
    PreResolve,
    /// Structured `--autounmask-write` configuration writer delegation.
    ConfigWriter,
    /// Fires after a live `weave` / `upgrade` wave finishes `finalize_wave()`.
    PostWeave,
    /// Fires after a live `prune` wave finishes `finalize_wave()`.
    PostPrune,
    /// Fires after live standalone `mortis --deselect` updates `@world`.
    PostDeselect,
}

impl HookEvent {
    /// Wire and manifest kebab-case event name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PreResolve => "pre-resolve",
            Self::ConfigWriter => "config-writer",
            Self::PostWeave => "post-weave",
            Self::PostPrune => "post-prune",
            Self::PostDeselect => "post-deselect",
        }
    }

    /// Per-event default failure policy when `on_error` is omitted from a manifest.
    pub const fn default_on_error(self) -> HookOnError {
        match self {
            Self::PreResolve | Self::ConfigWriter => HookOnError::Abort,
            Self::PostWeave | Self::PostPrune | Self::PostDeselect => HookOnError::Warn,
        }
    }
}

impl fmt::Display for HookEvent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing an unrecognized [`HookEvent`] name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseHookEventError {
    /// Invalid event token encountered.
    pub input: String,
}

impl fmt::Display for ParseHookEventError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "unknown hook event '{}' (expected one of: pre-resolve, config-writer, post-weave, post-prune, post-deselect)",
            self.input
        )
    }
}

impl std::error::Error for ParseHookEventError {}

impl FromStr for HookEvent {
    type Err = ParseHookEventError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pre-resolve" => Ok(Self::PreResolve),
            "config-writer" => Ok(Self::ConfigWriter),
            "post-weave" => Ok(Self::PostWeave),
            "post-prune" => Ok(Self::PostPrune),
            "post-deselect" => Ok(Self::PostDeselect),
            _ => Err(ParseHookEventError {
                input: s.to_owned(),
            }),
        }
    }
}

/// Failure policy for a lifecycle hook (`docs/HOOKS.md` §2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookOnError {
    /// Log diagnostics and fail the command with exit `1`.
    Abort,
    /// Log diagnostics and continue (preserving command exit status on `post-*`).
    Warn,
}

impl HookOnError {
    /// Wire and manifest policy string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Abort => "abort",
            Self::Warn => "warn",
        }
    }
}

impl fmt::Display for HookOnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Error returned when parsing an unrecognized [`HookOnError`] policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseHookOnErrorError {
    /// Invalid `on_error` token encountered.
    pub input: String,
}

impl fmt::Display for ParseHookOnErrorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "invalid on_error policy '{}' (expected 'abort' or 'warn')",
            self.input
        )
    }
}

impl std::error::Error for ParseHookOnErrorError {}

impl FromStr for HookOnError {
    type Err = ParseHookOnErrorError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "abort" => Ok(Self::Abort),
            "warn" => Ok(Self::Warn),
            _ => Err(ParseHookOnErrorError {
                input: s.to_owned(),
            }),
        }
    }
}

/// `pre-resolve` hook request envelope (`docs/HOOKS.md` §3.4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreResolveRequest {
    /// Wire schema version (always [`HOOK_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Hook event (`HookEvent::PreResolve`).
    pub event: HookEvent,
    /// Canonical command name (`upgrade`, `weave`, `prune`, `resolve`, `fetch`).
    pub command: String,
    /// Normalized absolute effective target root.
    pub root: String,
    /// Normalized absolute effective Portage config root.
    pub config_root: String,
    /// True for pretend, dry-run, resolve, or `fetch --emit-plan`.
    pub read_only: bool,
    /// Raw CLI target specs.
    #[serde(default)]
    pub targets: Vec<String>,
    /// Non-empty `SUDO_USER` (falling back to `DOAS_USER`), or `None`.
    #[serde(default)]
    pub sudo_user: Option<String>,
}

/// `config-writer` hook request envelope (`docs/HOOKS.md` §3.4.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigWriterRequest {
    /// Wire schema version (always [`HOOK_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Hook event (`HookEvent::ConfigWriter`).
    pub event: HookEvent,
    /// Canonical command name (`upgrade` or `weave`).
    pub command: String,
    /// Normalized absolute effective target root.
    pub root: String,
    /// Normalized absolute effective Portage config root.
    pub config_root: String,
    /// Non-empty `SUDO_USER` (falling back to `DOAS_USER`), or `None`.
    #[serde(default)]
    pub sudo_user: Option<String>,
    /// Normalized, merged, contradiction-checked, deterministically sorted changes.
    #[serde(default)]
    pub changes: Vec<ConfigChange>,
}

/// `post-weave` hook request envelope (`docs/HOOKS.md` §3.4.3).
///
/// `weave` / `upgrade` never deselects `@world` atoms, so this payload
/// intentionally has no `deselected` field.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostWeaveRequest {
    /// Wire schema version (always [`HOOK_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Hook event (`HookEvent::PostWeave`).
    pub event: HookEvent,
    /// Canonical command name (`upgrade` or `weave`).
    pub command: String,
    /// Normalized absolute effective target root.
    pub root: String,
    /// Normalized absolute effective Portage config root.
    pub config_root: String,
    /// Non-empty `SUDO_USER` (falling back to `DOAS_USER`), or `None`.
    #[serde(default)]
    pub sudo_user: Option<String>,
    /// True when `-1` / `--oneshot` was active (`@world` not modified).
    #[serde(default)]
    pub oneshot: bool,
    /// True if the wave stopped early due to signal or fatal abort.
    #[serde(default)]
    pub aborted: bool,
    /// Canonicalized CLI target atoms or `@set` targets.
    #[serde(default)]
    pub explicit_targets: Vec<String>,
    /// All canonical atoms ensured in `<eroot>/var/lib/portage/world` by
    /// `finalize_wave()` for merged explicit targets.
    #[serde(default)]
    pub recorded_world: Vec<String>,
    /// Full `cat/pkg-ver` strings merged during the wave.
    #[serde(default)]
    pub merged: Vec<String>,
    /// Full `cat/pkg-ver` strings unmerged during the wave.
    #[serde(default)]
    pub unmerged: Vec<String>,
    /// Full `cat/pkg-ver` strings that failed during the wave.
    #[serde(default)]
    pub failed: Vec<String>,
}

/// `post-prune` hook request envelope (`docs/HOOKS.md` §3.4.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostPruneRequest {
    /// Wire schema version (always [`HOOK_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Hook event (`HookEvent::PostPrune`).
    pub event: HookEvent,
    /// Canonical command name (`prune`).
    pub command: String,
    /// Normalized absolute effective target root.
    pub root: String,
    /// Normalized absolute effective Portage config root.
    pub config_root: String,
    /// Non-empty `SUDO_USER` (falling back to `DOAS_USER`), or `None`.
    #[serde(default)]
    pub sudo_user: Option<String>,
    /// True if the prune wave aborted early.
    #[serde(default)]
    pub aborted: bool,
    /// Canonicalized CLI target atoms or `@set` targets (`[]` for whole-system depclean).
    #[serde(default)]
    pub explicit_targets: Vec<String>,
    /// Full `cat/pkg-ver` strings unmerged during the wave.
    #[serde(default)]
    pub unmerged: Vec<String>,
    /// Exact `@world` atoms actually removed from `<eroot>/var/lib/portage/world`
    /// on disk by `finalize_wave()`.
    #[serde(default)]
    pub deselected: Vec<String>,
    /// Full `cat/pkg-ver` strings whose unmerge failed.
    #[serde(default)]
    pub failed: Vec<String>,
}

/// `post-deselect` hook request envelope (`docs/HOOKS.md` §3.4.5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PostDeselectRequest {
    /// Wire schema version (always [`HOOK_SCHEMA_VERSION`]).
    pub schema_version: u32,
    /// Hook event (`HookEvent::PostDeselect`).
    pub event: HookEvent,
    /// Canonical command name (`deselect`).
    pub command: String,
    /// Normalized absolute effective target root.
    pub root: String,
    /// Normalized absolute effective Portage config root.
    pub config_root: String,
    /// Non-empty `SUDO_USER` (falling back to `DOAS_USER`), or `None`.
    #[serde(default)]
    pub sudo_user: Option<String>,
    /// Non-empty list of exact `@world` atom strings actually removed from disk.
    #[serde(default)]
    pub deselected: Vec<String>,
}

/// Standard hook response envelope (`docs/HOOKS.md` §3.3 & §3.4.1).
///
/// Unknown JSON fields are ignored for forward compatibility, and omitted or
/// `null` `changed` defaults to `false`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookResponse {
    /// Required success indicator (`true` on success, `false` on failure).
    pub ok: bool,
    /// Optional `pre-resolve` indicator that Portage configuration changed
    /// (defaults to `false` when omitted or `null`).
    #[serde(default, deserialize_with = "deserialize_bool_or_null")]
    pub changed: bool,
    /// Optional concise status or error reason for `stderr` diagnostics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}
