//! Lazy per-candidate PMS metadata validation helpers matching Portage
//! `_emerge/Package.py:163-168, 356-422` (invoked by `cached_repo_meta` and
//! `cached_binpkg_meta` strictly on touched candidates).

use std::collections::BTreeSet;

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

/// Zero-allocation linear fast-path validator for `LICENSE` / `PROPERTIES` /
/// `RESTRICT`. Returns `false` on any syntax/flag anomaly so the caller falls
/// back to the full parser for exact diagnostic messages.
fn fast_misc_expr_ok(raw: &str, allow_any_of: bool, valid_flag: &impl Fn(&str) -> bool) -> bool {
    let mut depth: usize = 0;
    let mut need_open = false;
    for tok in raw.split_ascii_whitespace() {
        match tok {
            "(" => {
                need_open = false;
                depth += 1;
            }
            ")" => {
                if need_open || depth == 0 {
                    return false;
                }
                depth -= 1;
            }
            "||" => {
                if !allow_any_of || need_open {
                    return false;
                }
                need_open = true;
            }
            _ => {
                if need_open {
                    return false;
                }
                if let Some(body) = tok.strip_suffix('?') {
                    let flag = body.strip_prefix('!').unwrap_or(body);
                    if !valid_use_flag(flag) || !valid_flag(flag) {
                        return false;
                    }
                    need_open = true;
                } else if tok.contains(['(', ')', '?']) {
                    return false;
                }
            }
        }
    }
    depth == 0 && !need_open
}

/// Zero-allocation linear fast-path validator for EAPI >= 5 `*DEPEND` strings.
/// Soundness invariant: returns `true` ONLY when `parse_dep_expr` +
/// `validate_dep_expr_nodes` is guaranteed to accept `raw`; any edge case or
/// error returns `false` so the caller runs the full parser for exact errors.
fn fast_dep_expr_ok(raw: &str, is_built: bool, valid_flag: &impl Fn(&str) -> bool) -> bool {
    let mut depth: usize = 0;
    let mut need_open = false;
    for tok in raw.split_ascii_whitespace() {
        match tok {
            "(" => {
                need_open = false;
                depth += 1;
            }
            ")" => {
                if need_open || depth == 0 {
                    return false;
                }
                depth -= 1;
            }
            "||" => {
                if need_open {
                    return false;
                }
                need_open = true;
            }
            _ => {
                if need_open {
                    return false;
                }
                if let Some(body) = tok.strip_suffix('?') {
                    let flag = body.strip_prefix('!').unwrap_or(body);
                    if !valid_use_flag(flag) || !valid_flag(flag) {
                        return false;
                    }
                    need_open = true;
                } else if !fast_dep_atom_ok(tok, is_built, valid_flag) {
                    return false;
                }
            }
        }
    }
    depth == 0 && !need_open
}

fn fast_dep_atom_ok(tok: &str, is_built: bool, valid_flag: &impl Fn(&str) -> bool) -> bool {
    // Strip optional blocker (`!` or `!!`, never `!!!`).
    let s = if let Some(rest) = tok.strip_prefix("!!") {
        if rest.starts_with('!') {
            return false;
        }
        rest
    } else if let Some(rest) = tok.strip_prefix('!') {
        rest
    } else {
        tok
    };

    // Strip optional leading version operator.
    let (op, rest) = if let Some(r) = s.strip_prefix("<=") {
        (Some("<="), r)
    } else if let Some(r) = s.strip_prefix(">=") {
        (Some(">="), r)
    } else if let Some(r) = s.strip_prefix('<') {
        (Some("<"), r)
    } else if let Some(r) = s.strip_prefix('>') {
        (Some(">"), r)
    } else if let Some(r) = s.strip_prefix('=') {
        (Some("="), r)
    } else if let Some(r) = s.strip_prefix('~') {
        (Some("~"), r)
    } else {
        (None, s)
    };

    // Optional `[use_deps]` suffix.
    let before_use = if let Some(b_start) = rest.find('[') {
        let Some(use_inner) = rest[b_start + 1..].strip_suffix(']') else {
            return false;
        };
        if use_inner.is_empty() {
            return false;
        }
        for item in use_inner.split(',') {
            if !fast_use_dep_ok(item, valid_flag) {
                return false;
            }
        }
        &rest[..b_start]
    } else {
        if rest.contains(']') {
            return false;
        }
        rest
    };

    // Disallow `::repo` in ebuild `*DEPEND`.
    if before_use.contains("::") {
        return false;
    }

    // Optional `:slot` suffix.
    let cpn_or_cpv = if let Some((head, slot)) = before_use.split_once(':') {
        if !fast_slot_dep_ok(slot, is_built) {
            return false;
        }
        head
    } else {
        before_use
    };

    let Some((cat, pkg_tail)) = cpn_or_cpv.split_once('/') else {
        return false;
    };
    if pkg_tail.contains('/') || !fast_pms_category_ok(cat) {
        return false;
    }

    match op {
        None => fast_pms_pkg_name_ok(pkg_tail),
        Some(op_str) => {
            let (pkg_ver, is_glob) = if let Some(stripped) = pkg_tail.strip_suffix('*') {
                if op_str != "=" {
                    return false;
                }
                (stripped, true)
            } else {
                (pkg_tail, false)
            };
            // Find the version split (`-<digit>`).
            let Some((pn, ver)) = split_pn_ver_fast(pkg_ver) else {
                return false;
            };
            if !fast_pms_pkg_name_ok(pn) {
                return false;
            }
            if op_str == "~" && ver.contains("-r") {
                return false;
            }
            fast_pms_version_ok(ver, is_glob)
        }
    }
}

fn fast_use_dep_ok(raw: &str, valid_flag: &impl Fn(&str) -> bool) -> bool {
    let (prefix_neg, rest) = if let Some(r) = raw.strip_prefix('!') {
        (true, r)
    } else if let Some(r) = raw.strip_prefix('-') {
        (false, r)
    } else {
        (false, raw)
    };
    let (cond, rest) = if let Some(r) = rest.strip_suffix('?') {
        (true, r)
    } else if let Some(r) = rest.strip_suffix('=') {
        (true, r)
    } else {
        if prefix_neg {
            return false;
        }
        (false, rest)
    };
    let flag = rest
        .strip_suffix("(+)")
        .or_else(|| rest.strip_suffix("(-)"))
        .unwrap_or(rest);
    if !valid_use_flag(flag) {
        return false;
    }
    !cond || valid_flag(flag)
}

fn fast_slot_dep_ok(slot: &str, is_built: bool) -> bool {
    if slot.is_empty() || slot.contains(':') {
        return false;
    }
    if matches!(slot, "*" | "=") {
        return true;
    }
    let (core, has_eq) = match slot.strip_suffix('=') {
        Some(c) => (c, true),
        None => (slot, false),
    };
    if core.is_empty() {
        return false;
    }
    if let Some((main, sub)) = core.split_once('/') {
        if has_eq && !is_built {
            return false;
        }
        !sub.contains('/') && fast_pms_slot_seg_ok(main) && fast_pms_slot_seg_ok(sub)
    } else {
        fast_pms_slot_seg_ok(core)
    }
}

fn fast_pms_slot_seg_ok(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphanumeric() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'.' | b'-'))
}

fn fast_pms_category_ok(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphanumeric() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'.' | b'-'))
}

fn fast_pms_pkg_name_ok(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.is_empty() || !(bytes[0].is_ascii_alphanumeric() || bytes[0] == b'_') {
        return false;
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-'))
    {
        return false;
    }
    // PMS §3.1.2: package name cannot end with a hyphen followed by a version-like segment.
    if let Some(pos) = s.rfind('-') {
        let tail = &s[pos + 1..];
        if tail.as_bytes().first().is_some_and(u8::is_ascii_digit) {
            return false;
        }
    }
    true
}

fn split_pn_ver_fast(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut i = bytes.len();
    while i > 0 {
        i -= 1;
        if bytes[i] == b'-' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
            // Skip `-r<digits>` revision suffix when scanning backward for version start.
            let candidate_pn = &s[..i];
            let candidate_ver = &s[i + 1..];
            if i >= 2
                && bytes[i - 1] == b'r'
                && bytes[i - 2] == b'-'
                && candidate_ver.bytes().all(|b| b.is_ascii_digit())
            {
                continue;
            }
            return Some((candidate_pn, candidate_ver));
        }
    }
    None
}

fn fast_pms_version_ok(ver: &str, is_glob: bool) -> bool {
    if is_glob {
        // Rare `=cat/pkg-1.0*` glob: let full parser validate exact PMS glob rules.
        return false;
    }
    // Optional `-r<digits>` revision at end.
    let core = if let Some((head, rev)) = ver.rsplit_once("-r") {
        if rev.is_empty() || !rev.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        head
    } else {
        ver
    };
    let bytes = core.as_bytes();
    let mut i = 0;
    // Numeric components: `\d+(\.\d+)*`
    if i >= bytes.len() || !bytes[i].is_ascii_digit() {
        return false;
    }
    while i < bytes.len() && bytes[i].is_ascii_digit() {
        i += 1;
    }
    while i < bytes.len() && bytes[i] == b'.' {
        i += 1;
        let start = i;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
        if i == start {
            return false;
        }
    }
    // Optional single lowercase letter `[a-z]`
    if i < bytes.len() && bytes[i].is_ascii_lowercase() {
        i += 1;
    }
    // Zero or more `_(alpha|beta|pre|rc|p)\d*` suffixes
    while i < bytes.len() {
        if bytes[i] != b'_' {
            return false;
        }
        i += 1;
        let rest = &core[i..];
        let kw_len = if rest.starts_with("alpha") {
            5
        } else if rest.starts_with("beta") {
            4
        } else if rest.starts_with("pre") {
            3
        } else if rest.starts_with("rc") {
            2
        } else if rest.starts_with('p') {
            1
        } else {
            return false;
        };
        i += kw_len;
        while i < bytes.len() && bytes[i].is_ascii_digit() {
            i += 1;
        }
    }
    true
}
