//! Recursive-descent parsers and AST types for PMS §8.2 expressions:
//! `*DEPEND`, `SRC_URI`, `LICENSE`, and `REQUIRED_USE`.

use std::fmt;

use crate::cpv::{valid_license_name, valid_use_flag};
use crate::{DepAtom, ParseError};

const MAX_NESTING_DEPTH: usize = 256;

/// Generic PMS dependency expression AST for `*DEPEND`, `SRC_URI`, and `LICENSE`.
///
/// Top-level parsers always return `DepExpr::AllOf(items)`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum DepExpr<T> {
    /// A single leaf item (`DepAtom`, `SrcUriEntry`, or license name).
    Item(T),
    /// Conjunction (`( a b c )`): all children apply.
    AllOf(Vec<Self>),
    /// Disjunction (`|| ( a b c )`): at least one child must be satisfied.
    AnyOf(Vec<Self>),
    /// USE-conditional group (`flag? ( ... )` or `!flag? ( ... )`).
    UseCond {
        /// Condition USE flag name.
        flag: String,
        /// `true` for `!flag?`, `false` for `flag?`.
        negated: bool,
        /// Sub-expressions active when the condition holds.
        body: Vec<Self>,
    },
}

/// EAPI 8 selective `SRC_URI` restriction prefix (`fetch+` / `mirror+`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SrcUriRestrict {
    /// `fetch+` prefix (exempts URI from `RESTRICT=fetch`).
    Fetch,
    /// `mirror+` prefix (exempts URI from `RESTRICT=mirror`).
    Mirror,
}

/// A single `SRC_URI` leaf entry: URI (or bare filename) with optional `-> rename`
/// and EAPI 8 selective restriction prefix.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SrcUriEntry {
    /// URI (with any EAPI 8 `fetch+`/`mirror+` prefix stripped into `restrict`)
    /// or bare filename (for `RESTRICT=fetch` ebuilds).
    pub url: String,
    /// Optional local filename override from `-> <filename>`.
    pub rename: Option<String>,
    /// Optional EAPI 8 `fetch+` / `mirror+` prefix.
    pub restrict: Option<SrcUriRestrict>,
}

impl SrcUriEntry {
    /// Effective local distfile name (`rename` if given, otherwise trailing path segment of `url`).
    pub fn filename(&self) -> &str {
        self.rename
            .as_deref()
            .unwrap_or_else(|| self.url.rsplit('/').next().unwrap_or(&self.url))
    }
}

impl fmt::Display for SrcUriEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.restrict {
            Some(SrcUriRestrict::Fetch) => f.write_str("fetch+")?,
            Some(SrcUriRestrict::Mirror) => f.write_str("mirror+")?,
            None => {}
        }
        f.write_str(&self.url)?;
        if let Some(rename) = &self.rename {
            write!(f, " -> {rename}")?;
        }
        Ok(())
    }
}

/// AST for PMS `REQUIRED_USE` constraints (EAPI 4–8).
///
/// [`parse_required_use`] always returns `RequiredUseExpr::AllOf(items)` at the top level.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RequiredUseExpr {
    /// A single USE flag literal: `flag` (`negated: false`) or `!flag` (`negated: true`).
    Flag {
        /// USE flag name.
        name: String,
        /// `true` for `!flag`, `false` for `flag`.
        negated: bool,
    },
    /// Conjunction (`( ... )`): all children must hold.
    AllOf(Vec<Self>),
    /// Disjunction (`|| ( ... )`): at least one child must hold.
    AnyOf(Vec<Self>),
    /// Exclusive-or (`^^ ( ... )`): exactly one child must hold.
    ExactlyOneOf(Vec<Self>),
    /// At-most-one (`?? ( ... )`): zero or one child may hold.
    AtMostOneOf(Vec<Self>),
    /// Conditional (`flag? ( ... )` / `!flag? ( ... )`).
    UseCond {
        /// Condition USE flag name.
        flag: String,
        /// `true` for `!flag?`, `false` for `flag?`.
        negated: bool,
        /// Body expressions active when the condition holds.
        body: Vec<Self>,
    },
}

impl RequiredUseExpr {
    /// Evaluates whether the flag set defined by `is_enabled` satisfies this expression.
    ///
    /// Pass `empty_groups_always_true = true` for EAPI ≤ 6 and `false` for EAPI 7+
    /// (controls empty `|| ( )` and `^^ ( )`, including groups emptied after
    /// eliding inactive `flag? ( ... )` conditionals per Portage `check_required_use`).
    pub fn evaluate<F>(&self, empty_groups_always_true: bool, is_enabled: &mut F) -> bool
    where
        F: FnMut(&str) -> bool,
    {
        self.eval_opt(empty_groups_always_true, is_enabled)
            .unwrap_or(true)
    }

    fn eval_opt<F>(&self, empty_groups_always_true: bool, is_enabled: &mut F) -> Option<bool>
    where
        F: FnMut(&str) -> bool,
    {
        match self {
            Self::Flag { name, negated } => Some(is_enabled(name) != *negated),
            Self::AllOf(items) => {
                let mut any_active = false;
                let mut all_ok = true;
                for e in items {
                    if let Some(ok) = e.eval_opt(empty_groups_always_true, is_enabled) {
                        any_active = true;
                        if !ok {
                            all_ok = false;
                        }
                    }
                }
                any_active.then_some(all_ok)
            }
            Self::AnyOf(items) => {
                let mut any_active = false;
                let mut any_ok = false;
                for e in items {
                    if let Some(ok) = e.eval_opt(empty_groups_always_true, is_enabled) {
                        any_active = true;
                        any_ok |= ok;
                    }
                }
                Some(if any_active {
                    any_ok
                } else {
                    empty_groups_always_true
                })
            }
            Self::ExactlyOneOf(items) => {
                let mut any_active = false;
                let mut true_count = 0usize;
                for e in items {
                    if let Some(ok) = e.eval_opt(empty_groups_always_true, is_enabled) {
                        any_active = true;
                        if ok {
                            true_count += 1;
                        }
                    }
                }
                Some(if any_active {
                    true_count == 1
                } else {
                    empty_groups_always_true
                })
            }
            Self::AtMostOneOf(items) => {
                let mut true_count = 0usize;
                for e in items {
                    if e.eval_opt(empty_groups_always_true, is_enabled) == Some(true) {
                        true_count += 1;
                    }
                }
                Some(true_count <= 1)
            }
            Self::UseCond {
                flag,
                negated,
                body,
            } => {
                if is_enabled(flag) != *negated {
                    let mut all_ok = true;
                    for e in body {
                        if let Some(ok) = e.eval_opt(empty_groups_always_true, is_enabled)
                            && !ok
                        {
                            all_ok = false;
                        }
                    }
                    // Active `flag? ( ... )` always evaluates (vacuously `true` if its
                    // body only contained inactive nested conditionals), matching Portage
                    // `check_required_use` (`is_satisfied("flag?", []) == True`).
                    Some(all_ok)
                } else {
                    // Inactive conditional is elided from parent `||`, `^^`, `??` groups.
                    None
                }
            }
        }
    }
}

struct Cursor<'a> {
    input: &'a str,
    tokens: Vec<&'a str>,
    pos: usize,
}

impl<'a> Cursor<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            tokens: input.split_ascii_whitespace().collect(),
            pos: 0,
        }
    }

    fn peek(&self) -> Option<&'a str> {
        self.tokens.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<&'a str> {
        let tok = self.peek()?;
        self.pos += 1;
        Some(tok)
    }

    fn err(&self, reason: &'static str) -> ParseError {
        ParseError::new(self.input, reason)
    }

    fn expect_open_paren(&mut self) -> Result<(), ParseError> {
        match self.next() {
            Some("(") => Ok(()),
            _ => Err(self.err("expected '(' after operator or conditional")),
        }
    }
}

fn parse_use_cond(tok: &str, full: &str) -> Result<(String, bool), ParseError> {
    let body = tok
        .strip_suffix('?')
        .ok_or_else(|| ParseError::new(full, "expected '?' conditional"))?;
    let (negated, flag) = match body.strip_prefix('!') {
        Some(f) => (true, f),
        None => (false, body),
    };
    if !valid_use_flag(flag) {
        return Err(ParseError::new(full, "invalid USE flag in conditional"));
    }
    Ok((flag.to_owned(), negated))
}

fn parse_dep_group<T, F>(
    cur: &mut Cursor<'_>,
    allow_any_of: bool,
    is_src_uri: bool,
    depth: usize,
    parse_leaf: &mut F,
) -> Result<Vec<DepExpr<T>>, ParseError>
where
    F: FnMut(&mut Cursor<'_>, &str) -> Result<T, ParseError>,
{
    if depth > MAX_NESTING_DEPTH {
        return Err(cur.err("expression nesting too deep"));
    }
    let mut out = Vec::new();
    while let Some(tok) = cur.peek() {
        if tok == ")" {
            if depth == 0 {
                return Err(cur.err("unmatched ')'"));
            }
            cur.next();
            return Ok(out);
        }
        cur.next();
        if tok == "(" {
            let body = parse_dep_group(cur, allow_any_of, is_src_uri, depth + 1, parse_leaf)?;
            out.push(DepExpr::AllOf(body));
        } else if tok == "||" {
            if !allow_any_of {
                return Err(cur.err("'||' is not allowed in this expression"));
            }
            cur.expect_open_paren()?;
            let body = parse_dep_group(cur, allow_any_of, is_src_uri, depth + 1, parse_leaf)?;
            out.push(DepExpr::AnyOf(body));
        } else if tok.ends_with('?') && !(is_src_uri && tok.contains("://")) {
            let (flag, negated) = parse_use_cond(tok, cur.input)?;
            cur.expect_open_paren()?;
            let body = parse_dep_group(cur, allow_any_of, is_src_uri, depth + 1, parse_leaf)?;
            out.push(DepExpr::UseCond {
                flag,
                negated,
                body,
            });
        } else {
            out.push(DepExpr::Item(parse_leaf(cur, tok)?));
        }
    }
    if depth != 0 {
        return Err(cur.err("unclosed '('"));
    }
    Ok(out)
}

/// Parses a Portage `*DEPEND` string (`DEPEND`, `RDEPEND`, `BDEPEND`, `IDEPEND`, `PDEPEND`).
pub fn parse_dep_expr(input: &str) -> Result<DepExpr<DepAtom>, ParseError> {
    let mut cur = Cursor::new(input);
    let items = parse_dep_group(&mut cur, true, false, 0, &mut |c, tok| {
        if matches!(tok, "^^" | "??" | "->") {
            return Err(c.err("unexpected operator in dependency string"));
        }
        tok.parse::<DepAtom>()
            .map_err(|_| c.err("invalid dependency atom"))
    })?;
    Ok(DepExpr::AllOf(items))
}

/// Parses a Portage `SRC_URI` string (supporting `->` renames, `mirror://`,
/// EAPI 8 `fetch+`/`mirror+` prefixes, bare filenames, and USE conditionals).
pub fn parse_src_uri(input: &str) -> Result<DepExpr<SrcUriEntry>, ParseError> {
    let mut cur = Cursor::new(input);
    let items = parse_dep_group(&mut cur, false, true, 0, &mut |c, tok| {
        if matches!(tok, "->" | "^^" | "??") {
            return Err(c.err("unexpected operator in SRC_URI"));
        }
        let (restrict, url) = if let Some(rest) = tok.strip_prefix("fetch+")
            && rest.contains("://")
        {
            (Some(SrcUriRestrict::Fetch), rest)
        } else if let Some(rest) = tok.strip_prefix("mirror+")
            && rest.contains("://")
        {
            (Some(SrcUriRestrict::Mirror), rest)
        } else {
            (None, tok)
        };
        let rename = if c.peek() == Some("->") {
            // PMS §8.2.5: `-> filename` rename is only valid on a URI containing `://`.
            if !url.contains("://") {
                return Err(c.err("'->' rename requires a URI with '://'"));
            }
            c.next();
            let target = c
                .next()
                .ok_or_else(|| c.err("missing filename after '->'"))?;
            if target.contains('/')
                || matches!(target, "(" | ")" | "->" | "||")
                || target.ends_with('?')
            {
                return Err(c.err("invalid rename filename after '->'"));
            }
            Some(target.to_owned())
        } else {
            None
        };
        Ok(SrcUriEntry {
            url: url.to_owned(),
            rename,
            restrict,
        })
    })?;
    Ok(DepExpr::AllOf(items))
}

/// Parses a Portage `LICENSE` string (`all-of`, `||`, and USE conditionals).
pub fn parse_license(input: &str) -> Result<DepExpr<String>, ParseError> {
    let mut cur = Cursor::new(input);
    let items = parse_dep_group(&mut cur, true, false, 0, &mut |c, tok| {
        if !valid_license_name(tok) {
            return Err(c.err("invalid license name"));
        }
        Ok(tok.to_owned())
    })?;
    Ok(DepExpr::AllOf(items))
}

fn parse_req_use_group(
    cur: &mut Cursor<'_>,
    depth: usize,
) -> Result<Vec<RequiredUseExpr>, ParseError> {
    if depth > MAX_NESTING_DEPTH {
        return Err(cur.err("expression nesting too deep"));
    }
    let mut out = Vec::new();
    while let Some(tok) = cur.peek() {
        if tok == ")" {
            if depth == 0 {
                return Err(cur.err("unmatched ')'"));
            }
            cur.next();
            return Ok(out);
        }
        cur.next();
        match tok {
            "(" => {
                out.push(RequiredUseExpr::AllOf(parse_req_use_group(cur, depth + 1)?));
            }
            "||" => {
                cur.expect_open_paren()?;
                out.push(RequiredUseExpr::AnyOf(parse_req_use_group(cur, depth + 1)?));
            }
            "^^" => {
                cur.expect_open_paren()?;
                out.push(RequiredUseExpr::ExactlyOneOf(parse_req_use_group(
                    cur,
                    depth + 1,
                )?));
            }
            "??" => {
                cur.expect_open_paren()?;
                out.push(RequiredUseExpr::AtMostOneOf(parse_req_use_group(
                    cur,
                    depth + 1,
                )?));
            }
            _ if tok.ends_with('?') => {
                let (flag, negated) = parse_use_cond(tok, cur.input)?;
                cur.expect_open_paren()?;
                let body = parse_req_use_group(cur, depth + 1)?;
                out.push(RequiredUseExpr::UseCond {
                    flag,
                    negated,
                    body,
                });
            }
            _ => {
                let (negated, name) = match tok.strip_prefix('!') {
                    Some(f) => (true, f),
                    None => (false, tok),
                };
                if !valid_use_flag(name) {
                    return Err(cur.err("invalid USE flag in REQUIRED_USE"));
                }
                out.push(RequiredUseExpr::Flag {
                    name: name.to_owned(),
                    negated,
                });
            }
        }
    }
    if depth != 0 {
        return Err(cur.err("unclosed '('"));
    }
    Ok(out)
}

/// Parses a Portage `REQUIRED_USE` string (`||`, `^^`, `??`, `( ... )`, `flag?`, `!flag?`, `flag`, `!flag`).
pub fn parse_required_use(input: &str) -> Result<RequiredUseExpr, ParseError> {
    let mut cur = Cursor::new(input);
    Ok(RequiredUseExpr::AllOf(parse_req_use_group(&mut cur, 0)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn parses_nested_dep_expr() {
        let expr = parse_dep_expr(
            "|| ( ( dev-libs/a[x=] dev-libs/b:= ) dev-libs/c[-y(+)] ) foo? ( !bar? ( !!<sys-libs/glibc-2.34 ) )",
        )
        .unwrap();
        let DepExpr::AllOf(top) = expr else {
            panic!("expected top AllOf");
        };
        assert_eq!(top.len(), 2);
        let DepExpr::AnyOf(alts) = &top[0] else {
            panic!("expected AnyOf");
        };
        assert_eq!(alts.len(), 2);
        assert!(matches!(&alts[0], DepExpr::AllOf(v) if v.len() == 2));
        assert!(matches!(&alts[1], DepExpr::Item(a) if a.cpn.package == "c"));
        let DepExpr::UseCond {
            flag,
            negated,
            body,
        } = &top[1]
        else {
            panic!("expected UseCond");
        };
        assert_eq!(flag, "foo");
        assert!(!negated);
        assert!(matches!(
            &body[0],
            DepExpr::UseCond { flag, negated: true, body } if flag == "bar" && body.len() == 1
        ));
    }

    #[test]
    fn parses_src_uri_with_arrows_mirrors_and_restricts() {
        let s = "
            https://example.com/v1.0.tar.gz -> foo-1.0.tar.gz
            mirror://gnu/gcc/gcc-14.2.0.tar.xz
            doc? ( fetch+https://example.com/manual.pdf -> foo-manual.pdf )
            !minimal? ( mirror+http://example.com/data.bin )
            setup_game_1.9_(28044).exe
        ";
        let DepExpr::AllOf(top) = parse_src_uri(s).unwrap() else {
            panic!("expected AllOf");
        };
        assert_eq!(top.len(), 5);
        assert_eq!(
            top[0],
            DepExpr::Item(SrcUriEntry {
                url: "https://example.com/v1.0.tar.gz".into(),
                rename: Some("foo-1.0.tar.gz".into()),
                restrict: None,
            })
        );
        let DepExpr::Item(e1) = &top[1] else {
            panic!("expected Item");
        };
        assert_eq!(e1.filename(), "gcc-14.2.0.tar.xz");
        let DepExpr::UseCond { flag, body, .. } = &top[2] else {
            panic!("expected UseCond");
        };
        assert_eq!(flag, "doc");
        assert_eq!(
            body[0],
            DepExpr::Item(SrcUriEntry {
                url: "https://example.com/manual.pdf".into(),
                rename: Some("foo-manual.pdf".into()),
                restrict: Some(SrcUriRestrict::Fetch),
            })
        );
        let DepExpr::Item(bare) = &top[4] else {
            panic!("expected bare item");
        };
        assert_eq!(bare.filename(), "setup_game_1.9_(28044).exe");

        assert!(parse_src_uri("|| ( https://a/b )").is_err());
        assert!(parse_src_uri("https://a/b ->").is_err());
        assert!(parse_src_uri("https://a/b -> sub/file").is_err());
        assert!(parse_src_uri("-> foo.tar.gz").is_err());
        assert!(parse_src_uri("bare-file.tar.gz -> renamed.tar.gz").is_err());
    }

    #[test]
    fn parses_license_and_rejects_bad() {
        let DepExpr::AllOf(top) =
            parse_license("GPL-2+ || ( MIT Apache-2.0 ) extra? ( LGPL-2.1 )").unwrap()
        else {
            panic!("expected AllOf");
        };
        assert_eq!(top.len(), 3);
        assert_eq!(top[0], DepExpr::Item("GPL-2+".into()));
        assert!(matches!(&top[1], DepExpr::AnyOf(v) if v.len() == 2));
        assert!(parse_license("^^ ( MIT BSD )").is_err());
        assert!(parse_license("-INVALID").is_err());
    }

    #[test]
    fn parses_and_evaluates_required_use() {
        let req = parse_required_use(
            "^^ ( python_single_target_3_12 python_single_target_3_13 ) ?? ( a b ) foo? ( || ( c !d ) )",
        )
        .unwrap();
        let eval = |flags: &[&str]| {
            let set: HashSet<&str> = flags.iter().copied().collect();
            req.evaluate(false, &mut |f| set.contains(f))
        };
        assert!(eval(&["python_single_target_3_13"]));
        assert!(!eval(&[]));
        assert!(!eval(&[
            "python_single_target_3_12",
            "python_single_target_3_13"
        ]));
        assert!(!eval(&["python_single_target_3_13", "a", "b"]));
        assert!(eval(&["python_single_target_3_13", "foo", "c", "d"]));
        assert!(!eval(&["python_single_target_3_13", "foo", "d"]));
        assert!(eval(&["python_single_target_3_13", "foo"])); // !d holds

        let empty_or = parse_required_use("|| ( )").unwrap();
        assert!(empty_or.evaluate(true, &mut |_| false));
        assert!(!empty_or.evaluate(false, &mut |_| false));

        // Active `foo? ( bar? ( a ) )` with `foo` ON and `bar` OFF evaluates to `true`
        // (vacuous active conditional, NOT elided), matching Portage `check_required_use`.
        let xor_nested = parse_required_use("^^ ( foo? ( bar? ( a ) ) b )").unwrap();
        let any_nested = parse_required_use("|| ( foo? ( bar? ( a ) ) )").unwrap();
        let amo_nested = parse_required_use("?? ( foo? ( bar? ( a ) ) b )").unwrap();
        for empty_true in [true, false] {
            let foo_b = |f: &str| matches!(f, "foo" | "b");
            let foo_only = |f: &str| f == "foo";
            let none = |_: &str| false;
            assert!(!xor_nested.evaluate(empty_true, &mut |f| foo_b(f)));
            assert!(xor_nested.evaluate(empty_true, &mut |f| foo_only(f)));
            assert!(!xor_nested.evaluate(empty_true, &mut |f| none(f)));
            assert!(any_nested.evaluate(empty_true, &mut |f| foo_only(f)));
            assert_eq!(
                any_nested.evaluate(empty_true, &mut |f| none(f)),
                empty_true
            );
            assert!(!amo_nested.evaluate(empty_true, &mut |f| foo_b(f)));
            assert!(amo_nested.evaluate(empty_true, &mut |f| foo_only(f)));
            assert!(amo_nested.evaluate(empty_true, &mut |f| none(f)));
        }

        for bad in [
            "(", ")", "|| foo", "^^ ( a", "foo? bar", "!? ( a )", "!!foo", "_bad",
        ] {
            assert!(parse_required_use(bad).is_err(), "{bad:?}");
        }
    }
}
