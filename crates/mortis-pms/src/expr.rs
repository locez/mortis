//! Iterative parsers and AST types for PMS §8.2 expressions:
//! `*DEPEND`, `SRC_URI`, `LICENSE`, `RESTRICT`/`PROPERTIES`, and `REQUIRED_USE`.

use std::fmt;
use std::hash::{Hash, Hasher};
use std::slice;

use crate::atom::parse_eapi_version;
use crate::cpv::{valid_license_name, valid_restrict_or_property, valid_use_flag};
use crate::{DepAtom, ParseError};

pub(crate) const MAX_NESTING_DEPTH: usize = 256;

/// Generic PMS dependency expression AST for `*DEPEND`, `SRC_URI`, and `LICENSE`.
///
/// Top-level parsers always return `DepExpr::AllOf(items)`.
#[derive(Debug, Eq)]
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

/// Shared iterative tree cloner (`O(1)` call stack) for recursive AST enums.
fn clone_tree_iter<'a, Node>(
    root: &'a Node,
    mut start: impl FnMut(&'a Node) -> Result<Node, (Node, slice::Iter<'a, Node>)>,
    mut push_child: impl FnMut(&mut Node, Node),
) -> Node {
    let mut frames: Vec<(Node, slice::Iter<'a, Node>)> = Vec::new();
    let mut cur: Option<&'a Node> = Some(root);
    let mut built: Option<Node> = None;

    loop {
        if let Some(node) = cur.take() {
            match start(node) {
                Ok(leaf) => built = Some(leaf),
                Err(frame) => frames.push(frame),
            }
            continue;
        }
        if let Some(val) = built.take() {
            let Some((frame, _)) = frames.last_mut() else {
                return val;
            };
            push_child(frame, val);
        }
        let Some((_, iter)) = frames.last_mut() else {
            unreachable!("root clone always produces a value");
        };
        if let Some(next) = iter.next() {
            cur = Some(next);
        } else {
            let (frame, _) = frames.pop().expect("frame exists");
            built = Some(frame);
        }
    }
}

impl<T> DepExpr<T> {
    fn push_child(&mut self, child: Self) {
        match self {
            Self::AllOf(v) | Self::AnyOf(v) | Self::UseCond { body: v, .. } => v.push(child),
            Self::Item(_) => unreachable!("leaf cannot hold children"),
        }
    }

    fn take_children(&mut self) -> Vec<Self> {
        match self {
            Self::Item(_) => Vec::new(),
            Self::AllOf(v) | Self::AnyOf(v) | Self::UseCond { body: v, .. } => std::mem::take(v),
        }
    }

    fn try_for_each_item<E>(&self, mut f: impl FnMut(&T) -> Result<(), E>) -> Result<(), E> {
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            match node {
                Self::Item(item) => f(item)?,
                Self::AllOf(items) | Self::AnyOf(items) | Self::UseCond { body: items, .. } => {
                    stack.extend(items.iter().rev());
                }
            }
        }
        Ok(())
    }
}

impl<T> Drop for DepExpr<T> {
    fn drop(&mut self) {
        let mut stack = self.take_children();
        while let Some(mut node) = stack.pop() {
            stack.extend(node.take_children());
        }
    }
}

impl<T: Clone> Clone for DepExpr<T> {
    fn clone(&self) -> Self {
        clone_tree_iter(
            self,
            |node| match node {
                Self::Item(item) => Ok(Self::Item(item.clone())),
                Self::AllOf(v) => Err((Self::AllOf(Vec::with_capacity(v.len())), v.iter())),
                Self::AnyOf(v) => Err((Self::AnyOf(Vec::with_capacity(v.len())), v.iter())),
                Self::UseCond {
                    flag,
                    negated,
                    body,
                } => Err((
                    Self::UseCond {
                        flag: flag.clone(),
                        negated: *negated,
                        body: Vec::with_capacity(body.len()),
                    },
                    body.iter(),
                )),
            },
            Self::push_child,
        )
    }
}

impl<T: PartialEq> PartialEq for DepExpr<T> {
    fn eq(&self, other: &Self) -> bool {
        let mut stack = vec![(self, other)];
        while let Some((a, b)) = stack.pop() {
            match (a, b) {
                (Self::Item(x), Self::Item(y)) if x == y => {}
                (Self::AllOf(xs), Self::AllOf(ys)) | (Self::AnyOf(xs), Self::AnyOf(ys))
                    if xs.len() == ys.len() =>
                {
                    stack.extend(xs.iter().zip(ys));
                }
                (
                    Self::UseCond {
                        flag: f1,
                        negated: n1,
                        body: b1,
                    },
                    Self::UseCond {
                        flag: f2,
                        negated: n2,
                        body: b2,
                    },
                ) if f1 == f2 && n1 == n2 && b1.len() == b2.len() => {
                    stack.extend(b1.iter().zip(b2));
                }
                _ => return false,
            }
        }
        true
    }
}

impl<T: Hash> Hash for DepExpr<T> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            match node {
                Self::Item(item) => {
                    0u8.hash(state);
                    item.hash(state);
                }
                Self::AllOf(items) => {
                    1u8.hash(state);
                    items.len().hash(state);
                    stack.extend(items.iter().rev());
                }
                Self::AnyOf(items) => {
                    2u8.hash(state);
                    items.len().hash(state);
                    stack.extend(items.iter().rev());
                }
                Self::UseCond {
                    flag,
                    negated,
                    body,
                } => {
                    3u8.hash(state);
                    flag.hash(state);
                    negated.hash(state);
                    body.len().hash(state);
                    stack.extend(body.iter().rev());
                }
            }
        }
    }
}

impl DepExpr<DepAtom> {
    /// Validates that every [`DepAtom`] in this expression uses only syntax
    /// permitted in `eapi` (0–9).
    pub fn validate_eapi(&self, eapi: &str) -> Result<(), ParseError> {
        let ver = parse_eapi_version(eapi)?;
        self.try_for_each_item(|atom| atom.validate_eapi_num(ver))
    }
}

impl DepExpr<SrcUriEntry> {
    /// Validates that every [`SrcUriEntry`] in this expression uses only syntax
    /// permitted in `eapi` (0–9).
    pub fn validate_eapi(&self, eapi: &str) -> Result<(), ParseError> {
        let ver = parse_eapi_version(eapi)?;
        self.try_for_each_item(|entry| entry.validate_eapi_num(ver))
    }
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

    /// Validates that this `SRC_URI` entry uses only PMS syntax permitted in `eapi` (0–9).
    pub fn validate_eapi(&self, eapi: &str) -> Result<(), ParseError> {
        let ver = parse_eapi_version(eapi)?;
        self.validate_eapi_num(ver)
    }

    pub(crate) fn validate_eapi_num(&self, ver: u32) -> Result<(), ParseError> {
        if self.rename.is_some() && ver < 2 {
            return Err(ParseError::new(
                self.to_string(),
                "SRC_URI '->' rename requires EAPI 2 or newer",
            ));
        }
        if self.restrict.is_some() && ver < 8 {
            return Err(ParseError::new(
                self.to_string(),
                "SRC_URI fetch+/mirror+ prefixes require EAPI 8 or newer",
            ));
        }
        Ok(())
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

/// AST for PMS `REQUIRED_USE` constraints (EAPI 4–9).
///
/// [`parse_required_use`] always returns `RequiredUseExpr::AllOf(items)` at the top level.
#[derive(Debug, Eq)]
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

enum EvalState {
    AllOf { any_active: bool, all_ok: bool },
    AnyOf { any_active: bool, any_ok: bool },
    ExactlyOneOf { any_active: bool, true_count: usize },
    AtMostOneOf { true_count: usize },
    UseCond { all_ok: bool },
}

impl EvalState {
    fn feed(&mut self, ok: bool) {
        match self {
            Self::AllOf { any_active, all_ok } => {
                *any_active = true;
                *all_ok &= ok;
            }
            Self::AnyOf { any_active, any_ok } => {
                *any_active = true;
                *any_ok |= ok;
            }
            Self::ExactlyOneOf {
                any_active,
                true_count,
            } => {
                *any_active = true;
                *true_count += usize::from(ok);
            }
            Self::AtMostOneOf { true_count } => *true_count += usize::from(ok),
            Self::UseCond { all_ok } => *all_ok &= ok,
        }
    }

    fn finish(self, empty_groups_always_true: bool) -> Option<bool> {
        match self {
            Self::AllOf { any_active, all_ok } => any_active.then_some(all_ok),
            Self::AnyOf { any_active, any_ok } => Some(if any_active {
                any_ok
            } else {
                empty_groups_always_true
            }),
            Self::ExactlyOneOf {
                any_active,
                true_count,
            } => Some(if any_active {
                true_count == 1
            } else {
                empty_groups_always_true
            }),
            Self::AtMostOneOf { true_count } => Some(true_count <= 1),
            Self::UseCond { all_ok } => Some(all_ok),
        }
    }
}

impl RequiredUseExpr {
    fn push_child(&mut self, child: Self) {
        match self {
            Self::AllOf(v)
            | Self::AnyOf(v)
            | Self::ExactlyOneOf(v)
            | Self::AtMostOneOf(v)
            | Self::UseCond { body: v, .. } => v.push(child),
            Self::Flag { .. } => unreachable!("leaf cannot hold children"),
        }
    }

    fn take_children(&mut self) -> Vec<Self> {
        match self {
            Self::Flag { .. } => Vec::new(),
            Self::AllOf(v)
            | Self::AnyOf(v)
            | Self::ExactlyOneOf(v)
            | Self::AtMostOneOf(v)
            | Self::UseCond { body: v, .. } => std::mem::take(v),
        }
    }

    /// Validates that this `REQUIRED_USE` expression uses only PMS syntax
    /// permitted in `eapi` (0–9): non-empty requires EAPI 4+, `??` requires EAPI 5+.
    pub fn validate_eapi(&self, eapi: &str) -> Result<(), ParseError> {
        let ver = parse_eapi_version(eapi)?;
        if matches!(self, Self::AllOf(items) if items.is_empty()) {
            return Ok(());
        }
        if ver < 4 {
            return Err(ParseError::new(
                eapi,
                "REQUIRED_USE requires EAPI 4 or newer",
            ));
        }
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            match node {
                Self::Flag { .. } => {}
                Self::AtMostOneOf(items) => {
                    if ver < 5 {
                        return Err(ParseError::new(
                            "??",
                            "REQUIRED_USE '??' requires EAPI 5 or newer",
                        ));
                    }
                    stack.extend(items.iter().rev());
                }
                Self::AllOf(items)
                | Self::AnyOf(items)
                | Self::ExactlyOneOf(items)
                | Self::UseCond { body: items, .. } => stack.extend(items.iter().rev()),
            }
        }
        Ok(())
    }

    /// Evaluates whether the flag set defined by `is_enabled` satisfies this expression.
    ///
    /// Pass `empty_groups_always_true = true` for EAPI ≤ 6 and `false` for EAPI 7+
    /// (controls empty `|| ( )` and `^^ ( )`, including groups emptied after
    /// eliding inactive `flag? ( ... )` conditionals per Portage `check_required_use`).
    pub fn evaluate<F>(&self, empty_groups_always_true: bool, is_enabled: &mut F) -> bool
    where
        F: FnMut(&str) -> bool,
    {
        let mut stack: Vec<(EvalState, slice::Iter<'_, Self>)> = Vec::new();
        let mut cur: Option<&Self> = Some(self);
        let mut child_res: Option<Option<bool>> = None;

        loop {
            if let Some(node) = cur.take() {
                match node {
                    Self::Flag { name, negated } => {
                        child_res = Some(Some(is_enabled(name) != *negated));
                    }
                    Self::AllOf(v) => stack.push((
                        EvalState::AllOf {
                            any_active: false,
                            all_ok: true,
                        },
                        v.iter(),
                    )),
                    Self::AnyOf(v) => stack.push((
                        EvalState::AnyOf {
                            any_active: false,
                            any_ok: false,
                        },
                        v.iter(),
                    )),
                    Self::ExactlyOneOf(v) => stack.push((
                        EvalState::ExactlyOneOf {
                            any_active: false,
                            true_count: 0,
                        },
                        v.iter(),
                    )),
                    Self::AtMostOneOf(v) => {
                        stack.push((EvalState::AtMostOneOf { true_count: 0 }, v.iter()));
                    }
                    Self::UseCond {
                        flag,
                        negated,
                        body,
                    } => {
                        if is_enabled(flag) != *negated {
                            // Active `flag? ( ... )` evaluates vacuously `true` if its body
                            // contains only inactive conditionals (Portage `check_required_use`).
                            stack.push((EvalState::UseCond { all_ok: true }, body.iter()));
                        } else {
                            // Inactive conditional is elided from parent `||`, `^^`, `??` groups.
                            child_res = Some(None);
                        }
                    }
                }
                continue;
            }
            if let Some(res) = child_res.take() {
                let Some((state, _)) = stack.last_mut() else {
                    return res.unwrap_or(true);
                };
                if let Some(ok) = res {
                    state.feed(ok);
                }
            }
            let Some((_, iter)) = stack.last_mut() else {
                unreachable!("root evaluation always produces a result");
            };
            if let Some(next) = iter.next() {
                cur = Some(next);
            } else {
                let (state, _) = stack.pop().expect("top frame exists");
                child_res = Some(state.finish(empty_groups_always_true));
            }
        }
    }
}

impl Drop for RequiredUseExpr {
    fn drop(&mut self) {
        let mut stack = self.take_children();
        while let Some(mut node) = stack.pop() {
            stack.extend(node.take_children());
        }
    }
}

impl Clone for RequiredUseExpr {
    fn clone(&self) -> Self {
        clone_tree_iter(
            self,
            |node| match node {
                Self::Flag { name, negated } => Ok(Self::Flag {
                    name: name.clone(),
                    negated: *negated,
                }),
                Self::AllOf(v) => Err((Self::AllOf(Vec::with_capacity(v.len())), v.iter())),
                Self::AnyOf(v) => Err((Self::AnyOf(Vec::with_capacity(v.len())), v.iter())),
                Self::ExactlyOneOf(v) => {
                    Err((Self::ExactlyOneOf(Vec::with_capacity(v.len())), v.iter()))
                }
                Self::AtMostOneOf(v) => {
                    Err((Self::AtMostOneOf(Vec::with_capacity(v.len())), v.iter()))
                }
                Self::UseCond {
                    flag,
                    negated,
                    body,
                } => Err((
                    Self::UseCond {
                        flag: flag.clone(),
                        negated: *negated,
                        body: Vec::with_capacity(body.len()),
                    },
                    body.iter(),
                )),
            },
            Self::push_child,
        )
    }
}

impl PartialEq for RequiredUseExpr {
    fn eq(&self, other: &Self) -> bool {
        let mut stack = vec![(self, other)];
        while let Some((a, b)) = stack.pop() {
            match (a, b) {
                (
                    Self::Flag {
                        name: n1,
                        negated: g1,
                    },
                    Self::Flag {
                        name: n2,
                        negated: g2,
                    },
                ) if n1 == n2 && g1 == g2 => {}
                (Self::AllOf(xs), Self::AllOf(ys))
                | (Self::AnyOf(xs), Self::AnyOf(ys))
                | (Self::ExactlyOneOf(xs), Self::ExactlyOneOf(ys))
                | (Self::AtMostOneOf(xs), Self::AtMostOneOf(ys))
                    if xs.len() == ys.len() =>
                {
                    stack.extend(xs.iter().zip(ys));
                }
                (
                    Self::UseCond {
                        flag: f1,
                        negated: n1,
                        body: b1,
                    },
                    Self::UseCond {
                        flag: f2,
                        negated: n2,
                        body: b2,
                    },
                ) if f1 == f2 && n1 == n2 && b1.len() == b2.len() => {
                    stack.extend(b1.iter().zip(b2));
                }
                _ => return false,
            }
        }
        true
    }
}

impl Hash for RequiredUseExpr {
    fn hash<H: Hasher>(&self, state: &mut H) {
        let mut stack = vec![self];
        while let Some(node) = stack.pop() {
            match node {
                Self::Flag { name, negated } => {
                    0u8.hash(state);
                    name.hash(state);
                    negated.hash(state);
                }
                Self::AllOf(items) => {
                    1u8.hash(state);
                    items.len().hash(state);
                    stack.extend(items.iter().rev());
                }
                Self::AnyOf(items) => {
                    2u8.hash(state);
                    items.len().hash(state);
                    stack.extend(items.iter().rev());
                }
                Self::ExactlyOneOf(items) => {
                    3u8.hash(state);
                    items.len().hash(state);
                    stack.extend(items.iter().rev());
                }
                Self::AtMostOneOf(items) => {
                    4u8.hash(state);
                    items.len().hash(state);
                    stack.extend(items.iter().rev());
                }
                Self::UseCond {
                    flag,
                    negated,
                    body,
                } => {
                    5u8.hash(state);
                    flag.hash(state);
                    negated.hash(state);
                    body.len().hash(state);
                    stack.extend(body.iter().rev());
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

fn push_bounded<N>(stack: &mut Vec<N>, cur: &Cursor<'_>, frame: N) -> Result<(), ParseError> {
    if stack.len() > MAX_NESTING_DEPTH {
        return Err(cur.err("expression nesting too deep"));
    }
    stack.push(frame);
    Ok(())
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

fn parse_dep_expr_inner<T, F>(
    input: &str,
    allow_any_of: bool,
    is_src_uri: bool,
    mut parse_leaf: F,
) -> Result<DepExpr<T>, ParseError>
where
    F: FnMut(&mut Cursor<'_>, &str) -> Result<T, ParseError>,
{
    let mut cur = Cursor::new(input);
    let mut stack = vec![DepExpr::AllOf(Vec::new())];

    while let Some(tok) = cur.next() {
        if tok == ")" {
            if stack.len() == 1 {
                return Err(cur.err("unmatched ')'"));
            }
            let finished = stack.pop().expect("len > 1");
            stack.last_mut().expect("root frame").push_child(finished);
        } else if tok == "(" {
            push_bounded(&mut stack, &cur, DepExpr::AllOf(Vec::new()))?;
        } else if tok == "||" {
            if !allow_any_of {
                return Err(cur.err("'||' is not allowed in this expression"));
            }
            cur.expect_open_paren()?;
            push_bounded(&mut stack, &cur, DepExpr::AnyOf(Vec::new()))?;
        } else if tok.ends_with('?') && !(is_src_uri && tok.contains("://")) {
            let (flag, negated) = parse_use_cond(tok, cur.input)?;
            cur.expect_open_paren()?;
            push_bounded(
                &mut stack,
                &cur,
                DepExpr::UseCond {
                    flag,
                    negated,
                    body: Vec::new(),
                },
            )?;
        } else {
            let item = parse_leaf(&mut cur, tok)?;
            stack
                .last_mut()
                .expect("root frame")
                .push_child(DepExpr::Item(item));
        }
    }
    if stack.len() != 1 {
        return Err(cur.err("unclosed '('"));
    }
    Ok(stack.pop().expect("root frame"))
}

/// Parses a Portage `*DEPEND` string (`DEPEND`, `RDEPEND`, `BDEPEND`, `IDEPEND`, `PDEPEND`).
pub fn parse_dep_expr(input: &str) -> Result<DepExpr<DepAtom>, ParseError> {
    parse_dep_expr_inner(input, true, false, |c, tok| {
        if matches!(tok, "^^" | "??" | "->") {
            return Err(c.err("unexpected operator in dependency string"));
        }
        tok.parse::<DepAtom>()
            .map_err(|_| c.err("invalid dependency atom"))
    })
}

/// RFC 3986 §3.1 URI scheme: `[A-Za-z][A-Za-z0-9+.-]*`.
pub(crate) fn valid_uri_scheme(scheme: &str) -> bool {
    let mut bytes = scheme.bytes();
    bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
}

pub(crate) fn valid_src_uri_filename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.bytes().any(|b| b.is_ascii_control())
}

/// Parses a Portage `SRC_URI` string (supporting `->` renames, `mirror://`,
/// EAPI 8 `fetch+`/`mirror+` prefixes, bare filenames, and USE conditionals).
///
/// Rejects invalid URI schemes, stacked `fetch+`/`mirror+` prefixes, ASCII
/// control bytes, and unsafe local distfile filenames (`.`, `..`, empty, or
/// containing `/`, `\`, or control bytes) in `->` renames, trailing URL path
/// segments, and bare filenames.
pub fn parse_src_uri(input: &str) -> Result<DepExpr<SrcUriEntry>, ParseError> {
    parse_dep_expr_inner(input, false, true, |c, tok| {
        if matches!(tok, "->" | "^^" | "??") {
            return Err(c.err("unexpected operator in SRC_URI"));
        }
        if tok.bytes().any(|b| b.is_ascii_control()) {
            return Err(c.err("invalid control byte in SRC_URI"));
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
        if let Some((scheme, _)) = url.split_once("://") {
            if !valid_uri_scheme(scheme) {
                return Err(c.err("invalid URI scheme in SRC_URI"));
            }
            if restrict.is_some() && (scheme.starts_with("fetch+") || scheme.starts_with("mirror+"))
            {
                return Err(c.err("duplicate fetch+/mirror+ prefix in SRC_URI"));
            }
        }
        let rename = if c.peek() == Some("->") {
            // PMS §8.2.5: `-> filename` rename is only valid on a URI containing `://`.
            if !url.contains("://") {
                return Err(c.err("'->' rename requires a URI with '://'"));
            }
            c.next();
            let target = c
                .next()
                .ok_or_else(|| c.err("missing filename after '->'"))?;
            if !valid_src_uri_filename(target)
                || matches!(target, "(" | ")" | "->" | "||" | "^^" | "??")
                || target.ends_with('?')
            {
                return Err(c.err("invalid rename filename after '->'"));
            }
            Some(target.to_owned())
        } else {
            if let Some((_, after_scheme)) = url.split_once("://") {
                let tail = after_scheme.rsplit_once('/').map(|(_, t)| t).unwrap_or("");
                if !valid_src_uri_filename(tail) {
                    return Err(c.err("invalid trailing filename in SRC_URI URL"));
                }
            } else if !valid_src_uri_filename(url) {
                return Err(c.err("invalid bare filename in SRC_URI"));
            }
            None
        };
        Ok(SrcUriEntry {
            url: url.to_owned(),
            rename,
            restrict,
        })
    })
}

/// Parses a Portage `LICENSE` string (`all-of`, `||`, and USE conditionals).
pub fn parse_license(input: &str) -> Result<DepExpr<String>, ParseError> {
    parse_dep_expr_inner(input, true, false, |c, tok| {
        if !valid_license_name(tok) {
            return Err(c.err("invalid license name"));
        }
        Ok(tok.to_owned())
    })
}

/// Parses a Portage `RESTRICT` or `PROPERTIES` string (`all-of` and USE
/// conditionals per PMS §8.2, explicitly rejecting `|| ( ... )`).
pub fn parse_restrict_or_properties(input: &str) -> Result<DepExpr<String>, ParseError> {
    parse_dep_expr_inner(input, false, false, |c, tok| {
        if matches!(tok, "^^" | "??" | "->") {
            return Err(c.err("unexpected operator in RESTRICT/PROPERTIES"));
        }
        if !valid_restrict_or_property(tok) {
            return Err(c.err("invalid RESTRICT/PROPERTIES token"));
        }
        Ok(tok.to_owned())
    })
}

/// Parses a Portage `REQUIRED_USE` string (`||`, `^^`, `??`, `( ... )`, `flag?`, `!flag?`, `flag`, `!flag`).
pub fn parse_required_use(input: &str) -> Result<RequiredUseExpr, ParseError> {
    let mut cur = Cursor::new(input);
    let mut stack = vec![RequiredUseExpr::AllOf(Vec::new())];

    while let Some(tok) = cur.next() {
        match tok {
            ")" => {
                if stack.len() == 1 {
                    return Err(cur.err("unmatched ')'"));
                }
                let finished = stack.pop().expect("len > 1");
                stack.last_mut().expect("root frame").push_child(finished);
            }
            "(" => push_bounded(&mut stack, &cur, RequiredUseExpr::AllOf(Vec::new()))?,
            "||" => {
                cur.expect_open_paren()?;
                push_bounded(&mut stack, &cur, RequiredUseExpr::AnyOf(Vec::new()))?;
            }
            "^^" => {
                cur.expect_open_paren()?;
                push_bounded(&mut stack, &cur, RequiredUseExpr::ExactlyOneOf(Vec::new()))?;
            }
            "??" => {
                cur.expect_open_paren()?;
                push_bounded(&mut stack, &cur, RequiredUseExpr::AtMostOneOf(Vec::new()))?;
            }
            _ if tok.ends_with('?') => {
                let (flag, negated) = parse_use_cond(tok, cur.input)?;
                cur.expect_open_paren()?;
                push_bounded(
                    &mut stack,
                    &cur,
                    RequiredUseExpr::UseCond {
                        flag,
                        negated,
                        body: Vec::new(),
                    },
                )?;
            }
            _ => {
                let (negated, name) = match tok.strip_prefix('!') {
                    Some(f) => (true, f),
                    None => (false, tok),
                };
                if !valid_use_flag(name) {
                    return Err(cur.err("invalid USE flag in REQUIRED_USE"));
                }
                stack
                    .last_mut()
                    .expect("root frame")
                    .push_child(RequiredUseExpr::Flag {
                        name: name.to_owned(),
                        negated,
                    });
            }
        }
    }
    if stack.len() != 1 {
        return Err(cur.err("unclosed '('"));
    }
    Ok(stack.pop().expect("root frame"))
}

#[cfg(test)]
#[path = "expr_tests.rs"]
mod tests;
