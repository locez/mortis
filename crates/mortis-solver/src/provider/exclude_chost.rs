//! Anchored `ACCEPT_CHOSTS` / `CHOST` regex matcher (`portage/package/ebuild/config.py:_accept_chost`).

use mortis_store::config::PortageConfig;

/// Extracts accepted `CHOST` regex patterns from `ACCEPT_CHOSTS`, falling back
/// to `[CHOST]` when `ACCEPT_CHOSTS` is unset/empty (Portage `config.py:_accept_chost`).
pub(crate) fn accept_chosts_from_config(config: &PortageConfig) -> Vec<String> {
    if let Some(raw) = config.var("ACCEPT_CHOSTS") {
        let toks: Vec<String> = raw.split_whitespace().map(str::to_owned).collect();
        if !toks.is_empty() {
            return toks;
        }
    }
    if let Some(chost) = config.var("CHOST").map(str::trim).filter(|s| !s.is_empty()) {
        return vec![chost.to_owned()];
    }
    Vec::new()
}

/// Anchored regex matcher for Portage `ACCEPT_CHOSTS` patterns (supporting
/// literals, `.`, `*`, `+`, `?`, `[...]` classes/ranges/negation, `(a|b)`
/// alternations, `\x` escapes, and optional leading `^` / trailing `$`).
pub(crate) fn chost_matches_pattern(chost: &str, pattern: &str) -> bool {
    let trimmed = pattern
        .strip_prefix('^')
        .unwrap_or(pattern)
        .strip_suffix('$')
        .unwrap_or_else(|| pattern.strip_prefix('^').unwrap_or(pattern));
    if trimmed == chost {
        return true;
    }
    let Some(alts) = parse_chost_alts(trimmed.as_bytes()) else {
        return false;
    };
    let mut budget = 4096usize;
    let bytes = chost.as_bytes();
    alts.iter().any(|seq| {
        let refs: Vec<&ChostNode> = seq.iter().collect();
        match_chost_refs(&refs, bytes, &mut budget)
    })
}

#[derive(Debug)]
enum ChostNode {
    Lit(u8),
    Any,
    Class {
        neg: bool,
        ranges: Vec<(u8, u8)>,
    },
    Group(Vec<Vec<ChostNode>>),
    Rep {
        inner: Box<ChostNode>,
        min: usize,
        max: Option<usize>,
    },
}

fn parse_chost_alts(src: &[u8]) -> Option<Vec<Vec<ChostNode>>> {
    let mut pos = 0;
    let alts = parse_chost_alts_at(src, &mut pos, false)?;
    (pos == src.len()).then_some(alts)
}

fn parse_chost_alts_at(src: &[u8], pos: &mut usize, in_group: bool) -> Option<Vec<Vec<ChostNode>>> {
    let mut alts = Vec::new();
    loop {
        let mut seq = Vec::new();
        while *pos < src.len() {
            match src[*pos] {
                b'|' => break,
                b')' if in_group => break,
                b')' => return None,
                b'(' => {
                    *pos += 1;
                    let inner = parse_chost_alts_at(src, pos, true)?;
                    if src.get(*pos) != Some(&b')') {
                        return None;
                    }
                    *pos += 1;
                    seq.push(apply_quantifier(src, pos, ChostNode::Group(inner)));
                }
                b'[' => {
                    *pos += 1;
                    let cls = parse_chost_class(src, pos)?;
                    seq.push(apply_quantifier(src, pos, cls));
                }
                b'.' => {
                    *pos += 1;
                    seq.push(apply_quantifier(src, pos, ChostNode::Any));
                }
                b'\\' => {
                    *pos += 1;
                    let ch = *src.get(*pos)?;
                    *pos += 1;
                    seq.push(apply_quantifier(src, pos, ChostNode::Lit(ch)));
                }
                ch => {
                    *pos += 1;
                    seq.push(apply_quantifier(src, pos, ChostNode::Lit(ch)));
                }
            }
        }
        alts.push(seq);
        if src.get(*pos) == Some(&b'|') {
            *pos += 1;
            continue;
        }
        break;
    }
    Some(alts)
}

fn parse_chost_class(src: &[u8], pos: &mut usize) -> Option<ChostNode> {
    let neg = src.get(*pos) == Some(&b'^');
    if neg {
        *pos += 1;
    }
    let mut ranges = Vec::new();
    let mut first = true;
    while *pos < src.len() {
        let b = src[*pos];
        if b == b']' && !first {
            *pos += 1;
            return Some(ChostNode::Class { neg, ranges });
        }
        first = false;
        let start = if b == b'\\' {
            *pos += 1;
            let esc = *src.get(*pos)?;
            *pos += 1;
            esc
        } else {
            *pos += 1;
            b
        };
        if src.get(*pos) == Some(&b'-') && src.get(*pos + 1).is_some_and(|&n| n != b']') {
            *pos += 1;
            let end = if src[*pos] == b'\\' {
                *pos += 1;
                let esc = *src.get(*pos)?;
                *pos += 1;
                esc
            } else {
                let c = src[*pos];
                *pos += 1;
                c
            };
            ranges.push((start.min(end), start.max(end)));
        } else {
            ranges.push((start, start));
        }
    }
    None
}

fn apply_quantifier(src: &[u8], pos: &mut usize, node: ChostNode) -> ChostNode {
    match src.get(*pos) {
        Some(&b'*') => {
            *pos += 1;
            ChostNode::Rep {
                inner: Box::new(node),
                min: 0,
                max: None,
            }
        }
        Some(&b'+') => {
            *pos += 1;
            ChostNode::Rep {
                inner: Box::new(node),
                min: 1,
                max: None,
            }
        }
        Some(&b'?') => {
            *pos += 1;
            ChostNode::Rep {
                inner: Box::new(node),
                min: 0,
                max: Some(1),
            }
        }
        _ => node,
    }
}

fn match_chost_refs(nodes: &[&ChostNode], s: &[u8], budget: &mut usize) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget -= 1;
    let Some((first, rest)) = nodes.split_first() else {
        return s.is_empty();
    };
    match first {
        ChostNode::Lit(ch) => s.first() == Some(ch) && match_chost_refs(rest, &s[1..], budget),
        ChostNode::Any => !s.is_empty() && match_chost_refs(rest, &s[1..], budget),
        ChostNode::Class { neg, ranges } => {
            let Some(&b) = s.first() else {
                return false;
            };
            let hit = ranges.iter().any(|&(lo, hi)| b >= lo && b <= hi);
            (hit != *neg) && match_chost_refs(rest, &s[1..], budget)
        }
        ChostNode::Group(alts) => alts.iter().any(|alt| {
            let mut combined: Vec<&ChostNode> = Vec::with_capacity(alt.len() + rest.len());
            combined.extend(alt.iter());
            combined.extend(rest.iter());
            match_chost_refs(&combined, s, budget)
        }),
        ChostNode::Rep { inner, min, max } => {
            match_chost_rep_refs(inner, *min, *max, rest, s, 0, budget)
        }
    }
}

fn match_chost_single(node: &ChostNode, s: &[u8], budget: &mut usize) -> Vec<usize> {
    match node {
        ChostNode::Lit(ch) => {
            if s.first() == Some(ch) {
                vec![1]
            } else {
                Vec::new()
            }
        }
        ChostNode::Any => {
            if !s.is_empty() {
                vec![1]
            } else {
                Vec::new()
            }
        }
        ChostNode::Class { neg, ranges } => {
            if let Some(&b) = s.first()
                && (ranges.iter().any(|&(lo, hi)| b >= lo && b <= hi) != *neg)
            {
                vec![1]
            } else {
                Vec::new()
            }
        }
        ChostNode::Group(alts) => {
            let mut consumed = Vec::new();
            for end in 0..=s.len() {
                if alts.iter().any(|alt| {
                    let refs: Vec<&ChostNode> = alt.iter().collect();
                    match_chost_refs(&refs, &s[..end], budget)
                }) {
                    consumed.push(end);
                }
            }
            consumed
        }
        ChostNode::Rep { .. } => Vec::new(),
    }
}

fn match_chost_rep_refs(
    inner: &ChostNode,
    min: usize,
    max: Option<usize>,
    rest: &[&ChostNode],
    s: &[u8],
    count: usize,
    budget: &mut usize,
) -> bool {
    if *budget == 0 {
        return false;
    }
    if count >= min && match_chost_refs(rest, s, budget) {
        return true;
    }
    if max.is_some_and(|m| count >= m) {
        return false;
    }
    for step in match_chost_single(inner, s, budget) {
        if step == 0 {
            continue;
        }
        if match_chost_rep_refs(inner, min, max, rest, &s[step..], count + 1, budget) {
            return true;
        }
    }
    false
}
