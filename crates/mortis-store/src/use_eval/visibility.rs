//! Package visibility checks: `package.mask`/`unmask`, `ACCEPT_KEYWORDS` +
//! `is_stable`, `ACCEPT_LICENSE` + `license_groups`, and `REQUIRED_USE`.

use std::collections::BTreeSet;

use mortis_pms::{RequiredUseExpr, parse_license};

use super::rules::{
    collect_license_names, eval_license_expr, eval_token_expr, missing_keywords, stack_atom_lists,
};
use super::{
    KeywordMismatch, LicenseMismatch, MaskInfo, PkgMeta, PropertiesMismatch, RequiredUseFailure,
    RestrictMismatch, UseEvaluator,
};

/// Portage `_emerge/resolver/output.py` mask/keyword status badge for a visible
/// package (`#` → `*` → `~` → none).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KeywordStatus {
    /// Accepted by global `ACCEPT_KEYWORDS` without unmasking.
    Accepted,
    /// Accepted via `package.accept_keywords` for a testing (`~arch`) keyword (`~`).
    Testing,
    /// Missing/foreign keyword accepted via `**` or `package.accept_keywords` (`*`).
    MissingKeyword,
    /// Matched `package.mask` and explicitly unmasked by `/etc/portage/package.unmask` (`#`).
    Unmasked,
}

impl UseEvaluator {
    fn raw_mask_atom(&self, pkg: &PkgMeta<'_>) -> Option<String> {
        self.effective_masks
            .matches(pkg)
            .into_iter()
            .last()
            .cloned()
    }

    /// Returns `Some(MaskInfo)` if `pkg` is masked by `package.mask` (repo,
    /// profile, or user) and not cancelled by `-atom` / `package.unmask`.
    pub fn check_mask(&self, pkg: &PkgMeta<'_>) -> Option<MaskInfo> {
        if !self.effective_unmasks.matches(pkg).is_empty() {
            return None;
        }
        self.raw_mask_atom(pkg).map(|atom| MaskInfo { atom })
    }

    /// Returns `true` when `pkg` matched a `package.mask` entry and was
    /// explicitly unmasked by `/etc/portage/package.unmask` (Portage `#` badge,
    /// matching `_emerge/Package.py::isHardMasked` on an unmasked package).
    pub fn was_unmasked(&self, pkg: &PkgMeta<'_>) -> bool {
        self.check_mask(pkg).is_none() && self.raw_mask_atom(pkg).is_some()
    }

    /// Returns `true` when `pkg` lacks any matching `arch` or `~arch` keyword
    /// under global `ACCEPT_KEYWORDS` (e.g. empty `KEYWORDS` accepted via `**`
    /// or foreign arch; Portage `*` badge, matching `Package.get_keyword_mask() == "missing"`).
    pub fn is_missing_keyword(&self, pkg: &PkgMeta<'_>) -> bool {
        self.raw_keyword_badge(pkg) == KeywordStatus::MissingKeyword
    }

    /// Returns `true` when `pkg` is unaccepted under global `ACCEPT_KEYWORDS`
    /// only because its matching keyword is testing (`~arch`), matching Portage
    /// `Package.get_keyword_mask() == "unstable"` (`~` badge).
    pub fn is_testing_keyword(&self, pkg: &PkgMeta<'_>) -> bool {
        self.raw_keyword_badge(pkg) == KeywordStatus::Testing
    }

    /// Computes Portage's exact priority badge (`#` → `*` → `~` → `Accepted`)
    /// matching `_emerge/resolver/output.py:132-147`.
    pub fn keyword_status(&self, pkg: &PkgMeta<'_>) -> KeywordStatus {
        if self.was_unmasked(pkg) {
            KeywordStatus::Unmasked
        } else {
            self.raw_keyword_badge(pkg)
        }
    }

    /// Effective ebuild `KEYWORDS` after stripping `-*` and stacking any
    /// matching `<profile>/package.keywords` rules (Portage `KeywordsManager.getKeywords`).
    fn effective_ebuild_keywords(&self, pkg: &PkgMeta<'_>) -> Vec<String> {
        let initial: Vec<String> = pkg
            .keywords
            .iter()
            .map(ToString::to_string)
            .filter(|k| k != "-*")
            .collect();
        if self.profile_ebuild_keywords.is_empty() {
            return initial;
        }
        let mut layers: Vec<&[String]> = vec![&initial];
        for tbl in &self.profile_ebuild_keywords {
            for rule in tbl.matches(pkg) {
                layers.push(rule.as_slice());
            }
        }
        stack_atom_lists(&layers, false)
    }

    fn raw_keyword_badge(&self, pkg: &PkgMeta<'_>) -> KeywordStatus {
        let global: BTreeSet<String> = self.global_accept_keywords.iter().cloned().collect();
        let mygroups = self.effective_ebuild_keywords(pkg);
        let missing = missing_keywords(&global, &mygroups);
        if missing.is_empty() {
            return KeywordStatus::Accepted;
        }
        if missing.iter().any(|k| k == "**") {
            return KeywordStatus::MissingKeyword;
        }
        if missing
            .iter()
            .any(|k| global.contains(k.trim_start_matches('~')))
        {
            KeywordStatus::Testing
        } else {
            KeywordStatus::MissingKeyword
        }
    }

    /// Checks whether `pkg`'s `KEYWORDS` are accepted by `ACCEPT_KEYWORDS` +
    /// `/etc/portage/package.accept_keywords`.
    pub fn check_keywords(&self, pkg: &PkgMeta<'_>) -> Result<(), KeywordMismatch> {
        let pgroups = self.accepted_keywords_with_extra(pkg, None);
        self.check_keywords_with_pgroups(pkg, &pgroups)
    }

    /// Checks whether `pkg`'s `KEYWORDS` would be accepted if an additional
    /// `/etc/portage/package.accept_keywords` rule with token list `rule_kws`
    /// (empty slice = bare atom expanding to profile/global `~arch` defaults)
    /// matched `pkg`, without cloning [`crate::config::PortageConfig`].
    pub fn check_keywords_with_extra_rule(
        &self,
        pkg: &PkgMeta<'_>,
        rule_kws: &[&str],
    ) -> Result<(), KeywordMismatch> {
        let pgroups = self.accepted_keywords_with_extra(pkg, Some(rule_kws));
        self.check_keywords_with_pgroups(pkg, &pgroups)
    }

    fn check_keywords_with_pgroups(
        &self,
        pkg: &PkgMeta<'_>,
        pgroups: &BTreeSet<String>,
    ) -> Result<(), KeywordMismatch> {
        let mygroups = self.effective_ebuild_keywords(pkg);
        let missing = missing_keywords(pgroups, &mygroups);
        if missing.is_empty() {
            Ok(())
        } else {
            Err(KeywordMismatch {
                missing_keywords: missing,
            })
        }
    }

    /// Returns `true` when Portage considers `pkg` stable for `use.stable.mask`
    /// / `use.stable.force` (`KeywordsManager.isStable`).
    pub fn is_stable(&self, pkg: &PkgMeta<'_>) -> bool {
        let pgroups = self.accepted_keywords_for(pkg);
        let mygroups = self.effective_ebuild_keywords(pkg);
        if !missing_keywords(&pgroups, &mygroups).is_empty() {
            return false;
        }
        let unstable: Vec<String> = mygroups
            .iter()
            .map(|kw| {
                if kw.starts_with('~') {
                    kw.clone()
                } else {
                    format!("~{kw}")
                }
            })
            .collect();
        !missing_keywords(&pgroups, &unstable).is_empty()
    }

    /// Global `ACCEPT_LICENSE` tokens (defaults to `["*", "-@EULA"]` when unset).
    pub fn global_accept_license(&self) -> &[String] {
        &self.global_accept_license
    }

    /// Global `ACCEPT_PROPERTIES` tokens (defaults to `["*"]` when unset).
    pub fn global_accept_properties(&self) -> &[String] {
        &self.global_accept_properties
    }

    /// Global `ACCEPT_RESTRICT` tokens (defaults to `["*"]` when unset).
    pub fn global_accept_restrict(&self) -> &[String] {
        &self.global_accept_restrict
    }

    /// Expands a `profiles/license_groups` group name (with or without a leading
    /// `@`) into its effective set of license names, handling nested `@group`
    /// references, cycles, and nested negations (`-lic`, `-@sub`).
    pub fn expand_license_group(&self, group: &str) -> BTreeSet<String> {
        let name = group.strip_prefix('@').unwrap_or(group);
        let mut expanded = Vec::new();
        self.expand_one_license(&format!("@{name}"), &mut BTreeSet::new(), &mut expanded);
        let mut out = BTreeSet::new();
        for tok in expanded {
            if tok == "-*" {
                out.clear();
            } else if let Some(neg) = tok.strip_prefix('-') {
                out.remove(neg);
            } else {
                out.insert(tok);
            }
        }
        out
    }

    /// Computes the effective set of accepted license names for `pkg` from
    /// global `ACCEPT_LICENSE`, indexed `/etc/portage/package.license` matches,
    /// and `profiles/license_groups`, expanding `*` against `all_licenses`.
    pub fn accepted_licenses_for(
        &self,
        pkg: &PkgMeta<'_>,
        all_licenses: &BTreeSet<String>,
    ) -> BTreeSet<String> {
        let mut tokens = self.global_accept_license.clone();
        for rule in self.package_license.matches(pkg) {
            tokens.extend(rule.iter().cloned());
        }
        let mut accepted = BTreeSet::new();
        for tok in self.expand_license_tokens(&tokens) {
            if tok == "*" {
                accepted.extend(all_licenses.iter().cloned());
            } else if tok == "-*" {
                accepted.clear();
            } else if let Some(neg) = tok.strip_prefix('-') {
                accepted.remove(neg);
            } else {
                accepted.insert(tok);
            }
        }
        accepted
    }

    /// Evaluates `pkg.license` under `enabled_use` against `ACCEPT_LICENSE`,
    /// `/etc/portage/package.license`, and `profiles/license_groups`.
    pub fn check_license(
        &self,
        pkg: &PkgMeta<'_>,
        enabled_use: &BTreeSet<String>,
    ) -> Result<(), LicenseMismatch> {
        if pkg.license.trim().is_empty() {
            return Ok(());
        }
        let Ok(expr) = parse_license(pkg.license) else {
            return Err(LicenseMismatch {
                missing_licenses: vec![format!("invalid LICENSE: {}", pkg.license.trim())],
            });
        };
        let mut all_licenses = BTreeSet::new();
        collect_license_names(&expr, &mut all_licenses);
        let accepted = self.accepted_licenses_for(pkg, &all_licenses);

        let empty_true = matches!(pkg.eapi.trim(), "0" | "1" | "2" | "3" | "4" | "5" | "6");
        let mut missing = Vec::new();
        eval_license_expr(&expr, empty_true, enabled_use, &accepted, &mut missing);
        if missing.is_empty() {
            Ok(())
        } else {
            missing.sort();
            missing.dedup();
            Err(LicenseMismatch {
                missing_licenses: missing,
            })
        }
    }

    /// Computes the effective set of accepted `PROPERTIES` tokens for `pkg` from
    /// global `ACCEPT_PROPERTIES` and `/etc/portage/package.properties`,
    /// expanding `*` against `all_tokens`.
    pub fn accepted_properties_for(
        &self,
        pkg: &PkgMeta<'_>,
        all_tokens: &BTreeSet<String>,
    ) -> BTreeSet<String> {
        eval_accept_tokens(
            &self.global_accept_properties,
            self.package_properties.matches(pkg),
            all_tokens,
        )
    }

    /// Evaluates `pkg.properties` under `enabled_use` against
    /// `ACCEPT_PROPERTIES` and `/etc/portage/package.properties` (Portage
    /// `_getMissingProperties`).
    pub fn check_properties(
        &self,
        pkg: &PkgMeta<'_>,
        enabled_use: &BTreeSet<String>,
    ) -> Result<(), PropertiesMismatch> {
        let raw = pkg.properties.trim();
        if raw.is_empty() {
            return Ok(());
        }
        if self.global_accept_properties.as_slice() == ["*"]
            && self.package_properties.is_empty()
            && !raw.contains(['(', ')', '|', '?'])
        {
            return Ok(());
        }
        let Ok(active) = eval_token_expr(raw, enabled_use) else {
            return Err(PropertiesMismatch {
                missing_properties: vec![format!("invalid PROPERTIES: {raw}")],
            });
        };
        if active.is_empty() {
            return Ok(());
        }
        let accepted = self.accepted_properties_for(pkg, &active);
        let missing: Vec<String> = active
            .into_iter()
            .filter(|tok| !accepted.contains(tok))
            .collect();
        if missing.is_empty() {
            Ok(())
        } else {
            Err(PropertiesMismatch {
                missing_properties: missing,
            })
        }
    }

    /// Computes the effective set of accepted `RESTRICT` tokens for `pkg` from
    /// global `ACCEPT_RESTRICT` and `/etc/portage/package.accept_restrict`,
    /// expanding `*` against `all_tokens`.
    pub fn accepted_restrict_for(
        &self,
        pkg: &PkgMeta<'_>,
        all_tokens: &BTreeSet<String>,
    ) -> BTreeSet<String> {
        eval_accept_tokens(
            &self.global_accept_restrict,
            self.package_accept_restrict.matches(pkg),
            all_tokens,
        )
    }

    /// Evaluates `pkg.restrict` under `enabled_use` against `ACCEPT_RESTRICT`
    /// and `/etc/portage/package.accept_restrict` (Portage `_getMissingRestrict`).
    pub fn check_restrict(
        &self,
        pkg: &PkgMeta<'_>,
        enabled_use: &BTreeSet<String>,
    ) -> Result<(), RestrictMismatch> {
        let raw = pkg.restrict.trim();
        if raw.is_empty() {
            return Ok(());
        }
        if self.global_accept_restrict.as_slice() == ["*"]
            && self.package_accept_restrict.is_empty()
            && !raw.contains(['(', ')', '|', '?'])
        {
            return Ok(());
        }
        let Ok(active) = eval_token_expr(raw, enabled_use) else {
            return Err(RestrictMismatch {
                missing_restrict: vec![format!("invalid RESTRICT: {raw}")],
            });
        };
        if active.is_empty() {
            return Ok(());
        }
        let accepted = self.accepted_restrict_for(pkg, &active);
        let missing: Vec<String> = active
            .into_iter()
            .filter(|tok| !accepted.contains(tok))
            .collect();
        if missing.is_empty() {
            Ok(())
        } else {
            Err(RestrictMismatch {
                missing_restrict: missing,
            })
        }
    }

    /// Checks whether `enabled_use` satisfies `REQUIRED_USE`.
    pub fn check_required_use(
        &self,
        eapi: &str,
        expr: &RequiredUseExpr,
        raw: &str,
        enabled_use: &BTreeSet<String>,
    ) -> Result<(), RequiredUseFailure> {
        let empty_true = eapi.parse::<u32>().unwrap_or(0) <= 6;
        if expr.evaluate(empty_true, &mut |f| enabled_use.contains(f)) {
            Ok(())
        } else {
            Err(RequiredUseFailure {
                expr: raw.to_owned(),
            })
        }
    }

    pub(super) fn accepted_keywords_for(&self, pkg: &PkgMeta<'_>) -> BTreeSet<String> {
        self.accepted_keywords_with_extra(pkg, None)
    }

    fn accepted_keywords_with_extra(
        &self,
        pkg: &PkgMeta<'_>,
        extra_user_rule: Option<&[&str]>,
    ) -> BTreeSet<String> {
        // Per Portage `KeywordsManager.py:101-106,194-200,249-260,341-357`:
        // 1. Start with global `ACCEPT_KEYWORDS`.
        // 2. Apply `<profile>/package.accept_keywords` (per profile, ordered by
        //    atom specificity; bare atoms expand from global `ACCEPT_KEYWORDS`).
        // 3. Apply `/etc/portage/package.{keywords,accept_keywords}` (bare atoms
        //    expand from profile-defaults `ACCEPT_KEYWORDS`, falling back to
        //    global `ACCEPT_KEYWORDS` / `~ARCH` when defaults omit it).
        // 4. Re-apply process-env `ACCEPT_KEYWORDS` last (`_getEgroups`) so
        //    `ACCEPT_KEYWORDS="-~amd64"` or `"-* amd64"` overrides per-package
        //    accept rules (Portage bug #139600).
        let expand_bare = |base: &[String]| -> Vec<String> {
            let mut out: Vec<String> = base
                .iter()
                .filter(|k| !k.starts_with('~') && !k.starts_with('-') && !k.contains('*'))
                .map(|k| format!("~{k}"))
                .collect();
            if out.is_empty()
                && base.is_empty()
                && let Some(arch) = self.arch.as_deref().filter(|a| !a.is_empty())
            {
                out.push(format!("~{arch}"));
            }
            out
        };

        let mut all = self.global_accept_keywords.clone();
        let profile_defaults = expand_bare(&self.global_accept_keywords);
        for tbl in &self.profile_package_keywords {
            for kws in tbl.matches(pkg) {
                if kws.is_empty() {
                    all.extend(profile_defaults.iter().cloned());
                } else {
                    all.extend(kws.iter().cloned());
                }
            }
        }

        let user_base = if self.defaults_accept_keywords.is_empty() {
            &self.global_accept_keywords
        } else {
            &self.defaults_accept_keywords
        };
        let user_defaults = expand_bare(user_base);
        for kws in self.user_package_keywords.matches(pkg) {
            if kws.is_empty() {
                all.extend(user_defaults.iter().cloned());
            } else {
                all.extend(kws.iter().cloned());
            }
        }
        if let Some(extra) = extra_user_rule {
            if extra.is_empty() {
                all.extend(user_defaults.iter().cloned());
            } else {
                all.extend(extra.iter().map(|s| (*s).to_owned()));
            }
        }

        all.extend(self.env_accept_keywords.iter().cloned());

        let mut set = BTreeSet::new();
        for kw in all {
            if kw == "-*" {
                set.clear();
            } else if let Some(neg) = kw.strip_prefix('-') {
                set.remove(neg);
            } else {
                set.insert(kw);
            }
        }
        set
    }

    fn expand_license_tokens(&self, tokens: &[String]) -> Vec<String> {
        let mut out = Vec::new();
        for tok in tokens {
            self.expand_one_license(tok, &mut BTreeSet::new(), &mut out);
        }
        out
    }

    fn expand_one_license(&self, token: &str, seen: &mut BTreeSet<String>, out: &mut Vec<String>) {
        let (negated, rest) = match token.strip_prefix('-') {
            Some(r) => (true, r),
            None => (false, token),
        };
        let Some(group) = rest.strip_prefix('@') else {
            out.push(token.to_owned());
            return;
        };
        if !seen.insert(group.to_owned()) {
            return;
        }
        if let Some(members) = self.license_groups.get(group) {
            for m in members {
                if negated {
                    let flipped = match m.strip_prefix('-') {
                        Some(pos) => pos.to_owned(),
                        None => format!("-{m}"),
                    };
                    self.expand_one_license(&flipped, seen, out);
                } else {
                    self.expand_one_license(m, seen, out);
                }
            }
        }
        seen.remove(group);
    }
}

fn eval_accept_tokens(
    global: &[String],
    per_pkg: Vec<&Vec<String>>,
    all_tokens: &BTreeSet<String>,
) -> BTreeSet<String> {
    let mut accepted = BTreeSet::new();
    for tok in global
        .iter()
        .chain(per_pkg.into_iter().flat_map(|v| v.iter()))
    {
        if tok == "*" {
            accepted.extend(all_tokens.iter().cloned());
        } else if tok == "-*" {
            accepted.clear();
        } else if let Some(neg) = tok.strip_prefix('-') {
            accepted.remove(neg);
        } else {
            accepted.insert(tok.clone());
        }
    }
    accepted
}

#[cfg(test)]
#[path = "visibility_tests.rs"]
mod tests;
