//! Lazy per-candidate PMS metadata validation helpers matching Portage
//! `_emerge/Package.py:163-168, 356-422` (invoked by `cached_repo_meta` and
//! `cached_binpkg_meta` strictly on touched candidates).

use std::collections::BTreeSet;

use mortis_pms::validate::{fast_dep_expr_ok, fast_misc_expr_ok};
use mortis_pms::{
    DepAtom, DepExpr, IuseEntry, RequiredUseExpr, SlotDep, parse_dep_expr, parse_license,
    parse_restrict_or_properties, valid_use_flag,
};

use crate::model::ExclusionTag;
use crate::provider::PortageProvider;

impl PortageProvider<'_> {
    /// Returns `true` when `flag` is an implicit pre-EAPI-5 flag (`ARCH`,
    /// `USE_EXPAND` prefix, `USE_EXPAND_UNPREFIXED`, `build`, `bootstrap`,
    /// `test`, or profile `IUSE_EFFECTIVE`). Only called on the rare EAPI < 5
    /// path when `flag` is absent from `iuse_effective`.
    pub(in crate::provider) fn eapi_pre5_implicit_flag(&self, flag: &str) -> bool {
        if self.evaluator.profile_iuse_effective().contains(flag)
            || matches!(flag, "build" | "bootstrap" | "test")
            || self
                .data
                .config
                .var("ARCH")
                .is_some_and(|a| a.trim() == flag)
        {
            return true;
        }
        if let Some(expand) = self.data.config.var("USE_EXPAND")
            && expand.split_whitespace().any(|var| {
                flag.len() > var.len() + 1
                    && flag.as_bytes()[var.len()] == b'_'
                    && flag[..var.len()].eq_ignore_ascii_case(var)
            })
        {
            return true;
        }
        if let Some(unpref) = self.data.config.var("USE_EXPAND_UNPREFIXED")
            && unpref.split_whitespace().any(|var| {
                self.data
                    .config
                    .var(var)
                    .is_some_and(|vals| vals.split_whitespace().any(|v| v == flag))
            })
        {
            return true;
        }
        false
    }

    /// Checks whether `eapi` is globally supported (EAPI 0–9). Note that
    /// `layout.conf` `eapis-banned` is QA-only in Portage (`repository/config.py:571`)
    /// and never masks candidates in SAT.
    pub(in crate::provider) fn check_eapi_exclusion(&self, eapi: &str) -> Option<ExclusionTag> {
        if !crate::depclean_dynamic::eapi_is_supported(eapi) {
            return Some(ExclusionTag::InvalidMetadata {
                detail: format!("EAPI {eapi} is not supported"),
            });
        }
        None
    }

    /// Matches Portage `_emerge/Package.py:163-168`: rejects `+`/`-` IUSE
    /// defaults on EAPI 0 unbuilt/binary candidates.
    pub(in crate::provider) fn check_iuse_defaults_eapi(
        eapi: &str,
        iuse: &[IuseEntry],
    ) -> Option<ExclusionTag> {
        if eapi == "0" && iuse.iter().any(|e| e.default.is_some()) {
            return Some(ExclusionTag::InvalidMetadata {
                detail: "EAPI 0 does not allow IUSE defaults".to_owned(),
            });
        }
        None
    }

    /// Validates `LICENSE`, `PROPERTIES`, and `RESTRICT` syntax and conditional
    /// USE flags lazily per candidate (`_emerge/Package.py:389-395`) using a
    /// zero-allocation linear fast path (falling back to full AST parsing only
    /// on syntax/flag errors for exact diagnostic text).
    pub(in crate::provider) fn validate_misc_exprs(
        &self,
        eapi_num: u32,
        iuse_effective: &BTreeSet<String>,
        license: &str,
        properties: &str,
        restrict: &str,
    ) -> Option<ExclusionTag> {
        let valid = |flag: &str| {
            iuse_effective.contains(flag) || (eapi_num < 5 && self.eapi_pre5_implicit_flag(flag))
        };
        for (field, raw, allow_any_of) in [
            ("LICENSE", license, true),
            ("PROPERTIES", properties, false),
            ("RESTRICT", restrict, false),
        ] {
            if raw.trim().is_empty() {
                continue;
            }
            if fast_misc_expr_ok(raw, allow_any_of, &valid) {
                continue;
            }
            let parsed = if allow_any_of {
                parse_license(raw)
            } else {
                parse_restrict_or_properties(raw)
            };
            let expr = match parsed {
                Ok(e) => e,
                Err(e) => {
                    return Some(ExclusionTag::InvalidMetadata {
                        detail: format!("{field}: {e}"),
                    });
                }
            };
            if let Some(bad) = first_undeclared_cond_flag(&expr, &valid) {
                return Some(ExclusionTag::InvalidMetadata {
                    detail: format!("{field}: USE flag '{bad}' is not in IUSE"),
                });
            }
        }
        None
    }

    /// Validates `*DEPEND` syntax, EAPI atom rules, undeclared conditional USE
    /// flags, and unbuilt `:slot/sub=` operators (`_emerge/Package.py:356-383`)
    /// using a zero-allocation linear fast path for EAPI 5+ (falling back to
    /// full AST parsing on EAPI < 5 or any non-trivial/invalid token for exact
    /// PMS diagnostics).
    pub(in crate::provider) fn validate_dep_fields(
        &self,
        eapi: &str,
        eapi_num: u32,
        is_built: bool,
        iuse_effective: &BTreeSet<String>,
        fields: [(&str, &str); 5],
    ) -> Option<ExclusionTag> {
        let valid = |flag: &str| {
            iuse_effective.contains(flag) || (eapi_num < 5 && self.eapi_pre5_implicit_flag(flag))
        };
        for (field, raw) in fields {
            if raw.trim().is_empty() {
                continue;
            }
            if eapi_num >= 5 && fast_dep_expr_ok(raw, is_built, &valid) {
                continue;
            }
            let expr = match parse_dep_expr(raw) {
                Ok(e) => e,
                Err(e) => {
                    return Some(ExclusionTag::InvalidMetadata {
                        detail: format!("{field}: {e}"),
                    });
                }
            };
            if let Some(detail) = validate_dep_expr_nodes(&expr, eapi, is_built, &valid) {
                return Some(ExclusionTag::InvalidMetadata {
                    detail: format!("{field}: {detail}"),
                });
            }
        }
        None
    }

    /// Validates `REQUIRED_USE` EAPI support (`>= 4`, `?? >= 5`) and declared
    /// flag references (`_emerge/Package.py:397-407`).
    pub(in crate::provider) fn validate_required_use_expr(
        &self,
        expr: &RequiredUseExpr,
        eapi: &str,
        eapi_num: u32,
        iuse_effective: &BTreeSet<String>,
    ) -> Option<ExclusionTag> {
        if let Err(e) = expr.validate_eapi(eapi) {
            return Some(ExclusionTag::InvalidMetadata {
                detail: format!("REQUIRED_USE: {e}"),
            });
        }
        let valid = |flag: &str| {
            iuse_effective.contains(flag) || (eapi_num < 5 && self.eapi_pre5_implicit_flag(flag))
        };
        let mut stack = vec![expr];
        while let Some(node) = stack.pop() {
            match node {
                RequiredUseExpr::Flag { name, .. } => {
                    if !valid(name) {
                        return Some(ExclusionTag::InvalidMetadata {
                            detail: format!("REQUIRED_USE: USE flag '{name}' is not in IUSE"),
                        });
                    }
                }
                RequiredUseExpr::UseCond { flag, body, .. } => {
                    if !valid(flag) {
                        return Some(ExclusionTag::InvalidMetadata {
                            detail: format!("REQUIRED_USE: USE flag '{flag}' is not in IUSE"),
                        });
                    }
                    stack.extend(body.iter().rev());
                }
                RequiredUseExpr::AllOf(v)
                | RequiredUseExpr::AnyOf(v)
                | RequiredUseExpr::ExactlyOneOf(v)
                | RequiredUseExpr::AtMostOneOf(v) => stack.extend(v.iter().rev()),
            }
        }
        None
    }

    /// Zero-allocation linear validator for `SRC_URI` matching Portage
    /// `use_reduce(..., is_src_uri=True)` (`_emerge/Package.py:409-422`) without
    /// allocating `SrcUriEntry` structs for large Rust/Go crate lists.
    pub(in crate::provider) fn validate_src_uri_fast(
        &self,
        raw: &str,
        eapi_num: u32,
        iuse_effective: &BTreeSet<String>,
    ) -> Option<ExclusionTag> {
        if raw.trim().is_empty() {
            return None;
        }
        let valid = |flag: &str| {
            iuse_effective.contains(flag) || (eapi_num < 5 && self.eapi_pre5_implicit_flag(flag))
        };
        let err = |msg: String| Some(ExclusionTag::InvalidMetadata { detail: msg });
        let mut depth: usize = 0;
        let mut need_bracket = false;
        let mut need_simple = false;
        let mut prev_open = false;
        for tok in raw.split_ascii_whitespace() {
            match tok {
                "(" => {
                    if need_simple {
                        return err("SRC_URI: expected filename after '->', got '('".into());
                    }
                    need_bracket = false;
                    prev_open = true;
                    depth += 1;
                }
                ")" => {
                    if need_bracket || need_simple || depth == 0 || prev_open {
                        return err("SRC_URI: malformed ')' group".into());
                    }
                    depth -= 1;
                    prev_open = false;
                }
                "||" => return err("SRC_URI: '||' is not allowed in SRC_URI".into()),
                "->" => {
                    if need_bracket || need_simple {
                        return err("SRC_URI: unexpected '->'".into());
                    }
                    if eapi_num < 2 {
                        return err("SRC_URI: '->' rename requires EAPI 2 or newer".into());
                    }
                    need_simple = true;
                    prev_open = false;
                }
                _ => {
                    if need_bracket {
                        return err(format!("SRC_URI: expected '(', got '{tok}'"));
                    }
                    if need_simple {
                        if tok.contains('/') {
                            return err(format!("SRC_URI: invalid rename filename '{tok}'"));
                        }
                        need_simple = false;
                        prev_open = false;
                    } else if tok.ends_with('?') && !tok.contains("://") {
                        let body = &tok[..tok.len() - 1];
                        let flag = body.strip_prefix('!').unwrap_or(body);
                        if !valid_use_flag(flag) || !valid(flag) {
                            return err(format!("SRC_URI: USE flag '{flag}' is not in IUSE"));
                        }
                        need_bracket = true;
                        prev_open = false;
                    } else {
                        if eapi_num < 8
                            && (tok.starts_with("fetch+") || tok.starts_with("mirror+"))
                            && tok.contains("://")
                        {
                            return err(
                                "SRC_URI: fetch+/mirror+ prefixes require EAPI 8 or newer".into()
                            );
                        }
                        prev_open = false;
                    }
                }
            }
        }
        if depth != 0 || need_bracket || need_simple {
            return err("SRC_URI: unterminated group or '->'".into());
        }
        None
    }
}

fn first_undeclared_cond_flag<'a, T>(
    expr: &'a DepExpr<T>,
    valid_flag: &impl Fn(&str) -> bool,
) -> Option<&'a str> {
    let mut stack = vec![expr];
    while let Some(node) = stack.pop() {
        match node {
            DepExpr::Item(_) => {}
            DepExpr::AllOf(v) | DepExpr::AnyOf(v) => stack.extend(v.iter().rev()),
            DepExpr::UseCond { flag, body, .. } => {
                if !valid_flag(flag) {
                    return Some(flag.as_str());
                }
                stack.extend(body.iter().rev());
            }
        }
    }
    None
}

fn validate_dep_expr_nodes(
    expr: &DepExpr<DepAtom>,
    eapi: &str,
    is_built: bool,
    valid_flag: &impl Fn(&str) -> bool,
) -> Option<String> {
    let mut stack = vec![expr];
    while let Some(node) = stack.pop() {
        match node {
            DepExpr::AllOf(v) | DepExpr::AnyOf(v) => stack.extend(v.iter().rev()),
            DepExpr::UseCond { flag, body, .. } => {
                if !valid_flag(flag) {
                    return Some(format!("USE flag '{flag}' is not in IUSE"));
                }
                stack.extend(body.iter().rev());
            }
            DepExpr::Item(atom) => {
                if let Err(e) = atom.validate_eapi(eapi) {
                    return Some(e.to_string());
                }
                if !is_built
                    && atom
                        .slot
                        .as_ref()
                        .is_some_and(SlotDep::is_built_slot_operator)
                {
                    return Some(format!(
                        "built slot operator not allowed in unbuilt ebuild: {atom}"
                    ));
                }
                for u in &atom.use_deps {
                    if u.is_conditional() && !valid_flag(&u.flag) {
                        return Some(format!(
                            "conditional USE flag '{}' in {atom} is not in IUSE",
                            u.flag
                        ));
                    }
                }
            }
        }
    }
    None
}
