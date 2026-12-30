//! Structured `--autounmask*` policy flags and effective-permission evaluation
//! matching Portage 3.0.83 (`_emerge/create_depgraph_params.py:57-95` and
//! `_emerge/depgraph.py:7495-7540,10805-10990,11179-11181`).

use serde::{Deserialize, Serialize};

/// Solver-visible `--autounmask*` policy flags attached to
/// [`crate::ResolveRequest`].
///
/// Unset (`None`) fields preserve Mortis's documented `--autounmask-write`
/// defaults (`docs/HOOKS.md` §4.1), while explicit Portage safety guards
/// (`--autounmask=n`, `--autounmask-keep-masks=y`,
/// `--autounmask-keep-keywords=y`, `--autounmask-use=n`,
/// `--autounmask-license=n`, `--autounmask-unrestricted-atoms=y`) are enforced
/// identically to Portage 3.0.83.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutounmaskPolicy {
    /// `--autounmask[=y|n]`: `Some(false)` disables all autounmask proposals.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enabled: Option<bool>,
    /// `--autounmask-keep-masks[=y|n]`: `Some(true)` forbids both
    /// `package.unmask` entries and `**` missing/live keyword entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_masks: Option<bool>,
    /// `--autounmask-keep-keywords[=y|n]`: `Some(true)` forbids all
    /// `package.accept_keywords` entries (`~arch`, `arch`, and `**`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep_keywords: Option<bool>,
    /// `--autounmask-use[=y|n]`: `Some(false)` forbids `package.use` changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_use: Option<bool>,
    /// `--autounmask-license[=y|n]`: `Some(false)` forbids `package.license`
    /// changes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_license: Option<bool>,
    /// `--autounmask-unrestricted-atoms[=y|n]`: `Some(true)` emits `>=cat/pkg-ver`
    /// (when latest) or `>=cat/pkg-ver:slot` (when latest in slot) instead of
    /// `=cat/pkg-ver`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unrestricted_atoms: Option<bool>,
    /// `--autounmask-backtrack[=y|n]`: Portage compatibility option (the CDCL
    /// SAT solver explores the full space without backtrack cutoffs).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backtrack: Option<bool>,
}

impl AutounmaskPolicy {
    /// Returns `true` when every field is `None` (default wire omission).
    pub const fn is_default(&self) -> bool {
        self.enabled.is_none()
            && self.keep_masks.is_none()
            && self.keep_keywords.is_none()
            && self.allow_use.is_none()
            && self.allow_license.is_none()
            && self.unrestricted_atoms.is_none()
            && self.backtrack.is_none()
    }

    /// Computes effective autounmask permissions given legacy
    /// `autounmask_license` and explicit `binpkg_respect_use`.
    pub fn effective(
        self,
        legacy_autounmask_license: Option<bool>,
        binpkg_respect_use: Option<bool>,
    ) -> EffectiveAutounmaskPolicy {
        let enabled = self.enabled != Some(false);
        let keep_masks = self.keep_masks == Some(true);
        let keep_keywords = self.keep_keywords == Some(true);
        let raw_allow_license = self
            .allow_license
            .or(legacy_autounmask_license)
            .unwrap_or(true);
        // Portage `create_depgraph_params.py:64-68`: explicit
        // `--binpkg-respect-use=y` disables `--autounmask-use`.
        let raw_allow_use = if binpkg_respect_use == Some(true) {
            false
        } else {
            self.allow_use.unwrap_or(true)
        };
        EffectiveAutounmaskPolicy {
            enabled,
            allow_unmasks: enabled && !keep_masks,
            allow_unstable_keywords: enabled && !keep_keywords,
            allow_missing_keywords: enabled && !keep_keywords && !keep_masks,
            allow_license: enabled && raw_allow_license,
            allow_use: enabled && raw_allow_use,
            unrestricted_atoms: self.unrestricted_atoms == Some(true),
            keep_masks,
            keep_keywords,
            license_disabled_by_flag: enabled && !raw_allow_license,
            use_disabled_by_flag: enabled && !raw_allow_use,
        }
    }
}

/// Resolved per-category autounmask permissions evaluated by `mortis-solver`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveAutounmaskPolicy {
    /// False when `--autounmask=n` disables all autounmask proposals.
    pub enabled: bool,
    /// Whether `package.unmask` (`ConfigChange::Unmask`) proposals are allowed.
    pub allow_unmasks: bool,
    /// Whether `~arch` / `arch` keyword proposals are allowed.
    pub allow_unstable_keywords: bool,
    /// Whether `**` missing/live keyword proposals are allowed (requires BOTH
    /// `!keep_keywords` and `!keep_masks` per Portage `depgraph.py:7517-7520`).
    pub allow_missing_keywords: bool,
    /// Whether `package.license` proposals are allowed.
    pub allow_license: bool,
    /// Whether `package.use` proposals (USE-deps and `REQUIRED_USE`) are allowed.
    pub allow_use: bool,
    /// Whether `>=` unrestricted atoms are preferred for latest / latest-in-slot.
    pub unrestricted_atoms: bool,
    /// True when `--autounmask-keep-masks=y` is active.
    pub keep_masks: bool,
    /// True when `--autounmask-keep-keywords=y` is active.
    pub keep_keywords: bool,
    /// True when `--autounmask-license=n` (while autounmask is enabled) blocks licenses.
    pub license_disabled_by_flag: bool,
    /// True when `--autounmask-use=n` or `--binpkg-respect-use=y` blocks USE edits.
    pub use_disabled_by_flag: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn effective_policy_matches_portage_keep_masks_keywords_use_and_disable_matrix() {
        let def = AutounmaskPolicy::default().effective(None, None);
        assert!(
            def.enabled
                && def.allow_unmasks
                && def.allow_unstable_keywords
                && def.allow_missing_keywords
                && def.allow_license
                && def.allow_use
                && !def.unrestricted_atoms
        );

        let keep_masks = AutounmaskPolicy {
            keep_masks: Some(true),
            ..Default::default()
        }
        .effective(None, None);
        assert!(!keep_masks.allow_unmasks);
        assert!(!keep_masks.allow_missing_keywords);
        assert!(keep_masks.allow_unstable_keywords);
        assert!(keep_masks.allow_license && keep_masks.allow_use);

        let keep_kw = AutounmaskPolicy {
            keep_keywords: Some(true),
            ..Default::default()
        }
        .effective(None, None);
        assert!(keep_kw.allow_unmasks);
        assert!(!keep_kw.allow_unstable_keywords);
        assert!(!keep_kw.allow_missing_keywords);

        let disabled = AutounmaskPolicy {
            enabled: Some(false),
            keep_masks: Some(false),
            keep_keywords: Some(false),
            allow_use: Some(true),
            allow_license: Some(true),
            ..Default::default()
        }
        .effective(Some(true), None);
        assert!(
            !disabled.enabled
                && !disabled.allow_unmasks
                && !disabled.allow_unstable_keywords
                && !disabled.allow_missing_keywords
                && !disabled.allow_license
                && !disabled.allow_use
                && !disabled.license_disabled_by_flag
        );

        let binpkg_use = AutounmaskPolicy {
            allow_use: Some(true),
            ..Default::default()
        }
        .effective(None, Some(true));
        assert!(!binpkg_use.allow_use && binpkg_use.use_disabled_by_flag);
    }
}
