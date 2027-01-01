//! Zero-allocation linear fast-path validators for PMS metadata expressions
//! (`LICENSE`, `PROPERTIES`, `RESTRICT`, `*DEPEND`, `SRC_URI`), dependency
//! atoms, and package versions.
//!
//! # Soundness Invariant
//!
//! Every `fast_*_ok` function is **fail-closed**: returning `true` guarantees
//! that the corresponding full AST parser in `mortis-pms` (plus EAPI checks,
//! `!is_built` built-slot checks, and conditional USE flag checks) accepts the
//! input. Any syntax anomaly, non-ASCII input, unsupported edge case, or
//! undeclared conditional USE flag returns `false` so callers can fall back to
//! the full AST parser for exact diagnostics.

use crate::VerOp;
use crate::cpv::{
    split_pf, valid_category, valid_license_name, valid_package_name, valid_restrict_or_property,
    valid_slot_name, valid_use_flag,
};
use crate::expr::{MAX_NESTING_DEPTH, valid_src_uri_filename, valid_uri_scheme};

/// Maximum distinct USE dependency flags tracked on the stack inside a single
/// `[...]` block before falling back to the full AST parser.
const MAX_FAST_USE_DEPS: usize = 32;

/// Zero-allocation linear fast-path validator for `LICENSE`
/// (`allow_any_of = true`) and `PROPERTIES` / `RESTRICT`
/// (`allow_any_of = false`).
///
/// Returns `true` only when [`crate::parse_license`] (when `allow_any_of`) or
/// [`crate::parse_restrict_or_properties`] (when `!allow_any_of`) is
/// guaranteed to accept `raw` and every USE conditional flag satisfies
/// `valid_flag`.
pub fn fast_misc_expr_ok(
    raw: &str,
    allow_any_of: bool,
    valid_flag: &impl Fn(&str) -> bool,
) -> bool {
    fast_expr_ok(raw, allow_any_of, valid_flag, |tok| {
        if allow_any_of {
            valid_license_name(tok)
        } else {
            valid_restrict_or_property(tok)
        }
    })
}

/// Zero-allocation linear fast-path validator for EAPI 5–9 `*DEPEND` strings.
///
/// Callers MUST gate this on `EAPI >= 5` so EAPI 0–4 expressions always run
/// full AST validation via [`crate::DepExpr::validate_eapi`].
///
/// Returns `true` only when [`crate::parse_dep_expr`] plus
/// [`crate::DepExpr::validate_eapi`] (for EAPI 5–9), the `!is_built`
/// built-slot operator check (`:slot/subslot=`), and `valid_flag` on every
/// conditional USE flag are guaranteed to accept `raw`.
pub fn fast_dep_expr_ok(raw: &str, is_built: bool, valid_flag: &impl Fn(&str) -> bool) -> bool {
    fast_expr_ok(raw, true, valid_flag, |tok| {
        fast_dep_atom_ok(tok, is_built, valid_flag)
    })
}

/// Zero-allocation linear fast-path validator for `SRC_URI` (EAPI 0–9).
///
/// Returns `true` only when [`crate::parse_src_uri`] plus
/// [`crate::DepExpr::validate_eapi`] (for `eapi_num`) and `valid_flag` on
/// every USE conditional flag are guaranteed to accept `raw`.
pub fn fast_src_uri_ok(raw: &str, eapi_num: u32, valid_flag: &impl Fn(&str) -> bool) -> bool {
    if eapi_num > u32::from(crate::MAX_SUPPORTED_EAPI) || !raw.is_ascii() {
        return false;
    }
    let mut depth: usize = 0;
    let mut iter = raw.split_ascii_whitespace().peekable();
    while let Some(tok) = iter.next() {
        match tok {
            ")" => {
                if depth == 0 {
                    return false;
                }
                depth -= 1;
            }
            "(" => {
                depth += 1;
                if depth > MAX_NESTING_DEPTH {
                    return false;
                }
            }
            "||" | "->" | "^^" | "??" => return false,
            _ if tok.ends_with('?') && !tok.contains("://") => {
                let body = &tok[..tok.len() - 1];
                let flag = body.strip_prefix('!').unwrap_or(body);
                if !valid_use_flag(flag) || !valid_flag(flag) {
                    return false;
                }
                if iter.next() != Some("(") {
                    return false;
                }
                depth += 1;
                if depth > MAX_NESTING_DEPTH {
                    return false;
                }
            }
            _ => {
                if tok.bytes().any(|b| b.is_ascii_control()) {
                    return false;
                }
                let (has_restrict, url) = if let Some(rest) = tok.strip_prefix("fetch+")
                    && rest.contains("://")
                {
                    (true, rest)
                } else if let Some(rest) = tok.strip_prefix("mirror+")
                    && rest.contains("://")
                {
                    (true, rest)
                } else {
                    (false, tok)
                };
                if has_restrict && eapi_num < 8 {
                    return false;
                }
                if let Some((scheme, _)) = url.split_once("://") {
                    if !valid_uri_scheme(scheme) {
                        return false;
                    }
                    if has_restrict
                        && (scheme.starts_with("fetch+") || scheme.starts_with("mirror+"))
                    {
                        return false;
                    }
                }
                if iter.peek() == Some(&"->") {
                    if eapi_num < 2 || !url.contains("://") {
                        return false;
                    }
                    iter.next();
                    let Some(target) = iter.next() else {
                        return false;
                    };
                    if !valid_src_uri_filename(target)
                        || matches!(target, "(" | ")" | "->" | "||" | "^^" | "??")
                        || target.ends_with('?')
                    {
                        return false;
                    }
                } else if let Some((_, after_scheme)) = url.split_once("://") {
                    let tail = after_scheme.rsplit_once('/').map(|(_, t)| t).unwrap_or("");
                    if !valid_src_uri_filename(tail) {
                        return false;
                    }
                } else if !valid_src_uri_filename(url) {
                    return false;
                }
            }
        }
    }
    depth == 0
}

/// Zero-allocation fast-path validator for a single EAPI 5–9 ebuild
/// dependency atom token.
///
/// Rejects `::repo` repository atoms, built-slot operators (`:slot/subslot=`)
/// when `!is_built`, conflicting USE dependency defaults within `[...]`,
/// `~` atoms with `-rN` revisions, and undeclared conditional USE flags.
pub fn fast_dep_atom_ok(tok: &str, is_built: bool, valid_flag: &impl Fn(&str) -> bool) -> bool {
    if !tok.is_ascii() {
        return false;
    }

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
    let (op, rest) = if let Some(r) = s.strip_prefix(">=") {
        (Some(VerOp::Ge), r)
    } else if let Some(r) = s.strip_prefix("<=") {
        (Some(VerOp::Le), r)
    } else if let Some(r) = s.strip_prefix('>') {
        (Some(VerOp::Gt), r)
    } else if let Some(r) = s.strip_prefix('<') {
        (Some(VerOp::Lt), r)
    } else if let Some(r) = s.strip_prefix('=') {
        (Some(VerOp::Eq), r)
    } else if let Some(r) = s.strip_prefix('~') {
        (Some(VerOp::Tilde), r)
    } else {
        (None, s)
    };

    // Optional `[use_deps]` suffix.
    let before_use = if let Some(b_start) = rest.find('[') {
        if !fast_use_block_ok(&rest[b_start..], valid_flag) {
            return false;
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
    if pkg_tail.contains('/') || !valid_category(cat) {
        return false;
    }

    match op {
        None => valid_package_name(pkg_tail),
        Some(ver_op) => {
            let (pkg_ver, is_glob) = if let Some(stripped) = pkg_tail.strip_suffix('*') {
                if ver_op != VerOp::Eq {
                    return false;
                }
                (stripped, true)
            } else {
                (pkg_tail, false)
            };
            let Some((pn, ver)) = split_pf(pkg_ver) else {
                return false;
            };
            if !valid_package_name(pn) {
                return false;
            }
            if ver_op == VerOp::Tilde && ver.contains('-') {
                return false;
            }
            fast_pms_version_ok(ver, is_glob)
        }
    }
}

/// Zero-allocation validator for a PMS §3.2 package version string.
///
/// When `is_glob` is `false`, returns `true` iff `ver.parse::<Version>().is_ok()`.
/// When `is_glob` is `true`, returns `false` conservatively so rare `=cat/pkg-1.0*`
/// glob atoms fall back to the full AST parser.
pub fn fast_pms_version_ok(ver: &str, is_glob: bool) -> bool {
    if is_glob || !ver.is_ascii() {
        return false;
    }
    let main = match ver.split_once('-') {
        Some((head, rev)) => {
            let Some(digits) = rev.strip_prefix('r') else {
                return false;
            };
            if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            head
        }
        None => ver,
    };
    let mut parts = main.split('_');
    let mut head = parts.next().unwrap_or_default();
    if head.as_bytes().last().is_some_and(u8::is_ascii_lowercase) {
        head = &head[..head.len() - 1];
    }
    if !head
        .split('.')
        .all(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    parts.all(|part| {
        ["alpha", "beta", "pre", "rc", "p"].iter().any(|name| {
            part.strip_prefix(name)
                .is_some_and(|num| num.bytes().all(|b| b.is_ascii_digit()))
        })
    })
}

fn fast_expr_ok(
    raw: &str,
    allow_any_of: bool,
    valid_flag: &impl Fn(&str) -> bool,
    mut valid_leaf: impl FnMut(&str) -> bool,
) -> bool {
    if !raw.is_ascii() {
        return false;
    }
    let mut depth: usize = 0;
    let mut need_open = false;
    for tok in raw.split_ascii_whitespace() {
        match tok {
            "(" => {
                need_open = false;
                depth += 1;
                if depth > MAX_NESTING_DEPTH {
                    return false;
                }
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
                } else if !valid_leaf(tok) {
                    return false;
                }
            }
        }
    }
    depth == 0 && !need_open
}

fn fast_use_block_ok(block: &str, valid_flag: &impl Fn(&str) -> bool) -> bool {
    let Some(inner) = block.strip_prefix('[').and_then(|r| r.strip_suffix(']')) else {
        return false;
    };
    if inner.is_empty() || inner.contains(['[', ']']) {
        return false;
    }
    let mut seen: [(&str, Option<bool>); MAX_FAST_USE_DEPS] = [("", None); MAX_FAST_USE_DEPS];
    let mut seen_len = 0usize;
    for item in inner.split(',') {
        let Some((flag, default)) = fast_use_dep_parse(item, valid_flag) else {
            return false;
        };
        if let Some((_, prev_default)) = seen[..seen_len].iter().find(|&&(f, _)| f == flag) {
            if *prev_default != default {
                return false;
            }
        } else {
            if seen_len == MAX_FAST_USE_DEPS {
                return false;
            }
            seen[seen_len] = (flag, default);
            seen_len += 1;
        }
    }
    true
}

fn fast_use_dep_parse<'a>(
    raw: &'a str,
    valid_flag: &impl Fn(&str) -> bool,
) -> Option<(&'a str, Option<bool>)> {
    let (prefix, rest) = match raw.as_bytes().first() {
        Some(b'!') => (Some(b'!'), &raw[1..]),
        Some(b'-') => (Some(b'-'), &raw[1..]),
        _ => (None, raw),
    };
    let (suffix, rest) = match rest.as_bytes().last() {
        Some(b'?') => (Some(b'?'), &rest[..rest.len() - 1]),
        Some(b'=') => (Some(b'='), &rest[..rest.len() - 1]),
        _ => (None, rest),
    };
    let is_cond = match (prefix, suffix) {
        (None, None) | (Some(b'-'), None) => false,
        (None, Some(b'?'))
        | (Some(b'!'), Some(b'?'))
        | (None, Some(b'='))
        | (Some(b'!'), Some(b'=')) => true,
        _ => return None,
    };
    let (flag, default) = if let Some(f) = rest.strip_suffix("(+)") {
        (f, Some(true))
    } else if let Some(f) = rest.strip_suffix("(-)") {
        (f, Some(false))
    } else {
        (rest, None)
    };
    if !valid_use_flag(flag) {
        return None;
    }
    if is_cond && !valid_flag(flag) {
        return None;
    }
    Some((flag, default))
}

fn fast_slot_dep_ok(slot: &str, is_built: bool) -> bool {
    if matches!(slot, "*" | "=") {
        return true;
    }
    let (core, has_eq) = match slot.strip_suffix('=') {
        Some(c) => (c, true),
        None => (slot, false),
    };
    if let Some((main, sub)) = core.split_once('/') {
        if has_eq && !is_built {
            return false;
        }
        valid_slot_name(main) && valid_slot_name(sub)
    } else {
        valid_slot_name(core)
    }
}

#[cfg(test)]
#[path = "validate_tests.rs"]
mod tests;
