//! Zero-dependency fuzzy matching, bounded Damerau-Levenshtein edit distance,
//! and "did you mean?" suggestion helpers shared across `mortis-solver` and
//! the `mortis` CLI (`search`, `completions`, subcommand & target typo hints).

use mortis_pms::Cpn;

/// 5-tier case-insensitive match quality returned by [`match_tier`], ordered
/// from strongest ([`MatchTier::Exact`]) to weakest ([`MatchTier::Subsequence`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum MatchTier {
    /// Exact ASCII case-insensitive match (or empty query).
    Exact = 0,
    /// Prefix match from the start of the string.
    Prefix = 1,
    /// Prefix immediately following a `-`, `_`, `/`, or space separator.
    SegmentPrefix = 2,
    /// Contiguous substring match anywhere inside the string.
    Substring = 3,
    /// In-order character subsequence match (only for queries of length >= 2).
    Subsequence = 4,
}

impl MatchTier {
    /// Returns the numeric tier rank (`0..=4`, lower is stronger).
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Evaluates the 5-tier ASCII case-insensitive match rank of `query` against
/// `haystack` without allocating.
///
/// An empty `query` returns `Some(MatchTier::Exact)`. Subsequence matches
/// require `query` to have at least 2 characters.
pub fn match_tier(haystack: &str, query: &str) -> Option<MatchTier> {
    if query.is_empty() {
        return Some(MatchTier::Exact);
    }
    let hb = haystack.as_bytes();
    let qb = query.as_bytes();
    if qb.len() > hb.len() {
        return None;
    }
    if hb.len() == qb.len() && hb.eq_ignore_ascii_case(qb) {
        return Some(MatchTier::Exact);
    }
    if hb[..qb.len()].eq_ignore_ascii_case(qb) {
        return Some(MatchTier::Prefix);
    }
    let last_start = hb.len() - qb.len();
    let mut has_substring = false;
    for start in 1..=last_start {
        if hb[start..start + qb.len()].eq_ignore_ascii_case(qb) {
            if matches!(hb[start - 1], b'-' | b'_' | b'/' | b' ') {
                return Some(MatchTier::SegmentPrefix);
            }
            has_substring = true;
        }
    }
    if has_substring {
        return Some(MatchTier::Substring);
    }
    if has_at_least_two_chars(query) && is_subsequence_ascii_ci(hb, qb) {
        return Some(MatchTier::Subsequence);
    }
    None
}

/// Returns the default maximum edit distance used for typo suggestions on a
/// query of length `query_len` (in characters):
/// - `0..=2` -> `0` (rely on exact/prefix matches to avoid noisy short-word hits)
/// - `3..=5` -> `1`
/// - `6..=11` -> `2`
/// - `12..` -> `3`
pub const fn max_edit_distance(query_len: usize) -> usize {
    match query_len {
        0..=2 => 0,
        3..=5 => 1,
        6..=11 => 2,
        _ => 3,
    }
}

/// Computes the ASCII case-insensitive restricted Damerau-Levenshtein
/// (Optimal String Alignment) distance between `a` and `b`, returning `None`
/// as soon as the distance is known to exceed `max_dist`.
///
/// Counts insertions, deletions, substitutions, and adjacent transpositions
/// (e.g. `upgarde` <-> `upgrade`) as cost `1`. Allocates nothing for ASCII
/// strings where `b.len() <= 64`.
pub fn damerau_levenshtein_bounded(a: &str, b: &str, max_dist: usize) -> Option<usize> {
    if a.is_ascii() && b.is_ascii() {
        osa_bounded(a.as_bytes(), b.as_bytes(), max_dist, |x, y| {
            x.eq_ignore_ascii_case(&y)
        })
    } else {
        let ac: Vec<char> = a.chars().collect();
        let bc: Vec<char> = b.chars().collect();
        osa_bounded(&ac, &bc, max_dist, |x, y| x.eq_ignore_ascii_case(&y))
    }
}

/// Returns up to `limit` deduplicated "did you mean?" suggestions from
/// `candidates` for `query`, ranked by edit distance and prefix/substring fit.
///
/// Suitable for CLI subcommands (`upgarde` -> `upgrade`), package sets, USE
/// flags, or repository names.
pub fn suggest<'a, I>(query: &str, candidates: I, limit: usize) -> Vec<&'a str>
where
    I: IntoIterator<Item = &'a str>,
{
    let q = query.trim();
    if q.is_empty() || limit == 0 {
        return Vec::new();
    }
    let q_chars = char_len(q);
    let max_d = max_edit_distance(q_chars);

    let mut ranked: Vec<(SuggestRank, &'a str)> = candidates
        .into_iter()
        .filter_map(|cand| score_term(cand, q, q_chars, max_d).map(|rank| (rank, cand)))
        .collect();
    ranked.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(b.1)));
    dedup_take(ranked.into_iter().map(|(_, cand)| cand), limit)
}

/// Returns up to `limit` deduplicated package (`cat/pkg`) suggestions from
/// `candidates` for a missing target `query`.
///
/// Handles both bare package names (`ripgrp` -> `sys-apps/ripgrep`) and
/// category-qualified targets, including package typos (`sys-apps/ripgrp`),
/// category typos (`sys-aps/ripgrep`), combined typos (`sys-aps/ripgrp`), and
/// exact package matches in another category (`app-misc/ripgrep` ->
/// `sys-apps/ripgrep`). Leading atom operators (`>=`, `=`, `~`, ...) and
/// trailing `:slot`/`::repo` qualifiers are stripped before matching.
pub fn suggest_cpns<'a, I>(query: &str, candidates: I, limit: usize) -> Vec<&'a Cpn>
where
    I: IntoIterator<Item = &'a Cpn>,
{
    let q = strip_atom_affixes(query.trim());
    if q.is_empty() || limit == 0 {
        return Vec::new();
    }

    if let Some((cat_q, pkg_q)) = q.split_once('/') {
        if cat_q.is_empty() || pkg_q.is_empty() || pkg_q.contains('/') {
            return Vec::new();
        }
        return suggest_qualified_cpns(cat_q, pkg_q, candidates, limit);
    }

    let q_chars = char_len(q);
    let max_d = max_edit_distance(q_chars);
    let mut ranked: Vec<(SuggestRank, &'a Cpn)> = candidates
        .into_iter()
        .filter_map(|cpn| score_term(&cpn.package, q, q_chars, max_d).map(|rank| (rank, cpn)))
        .collect();
    ranked.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.category.cmp(&b.1.category))
            .then_with(|| a.1.package.cmp(&b.1.package))
    });
    dedup_take(ranked.into_iter().map(|(_, cpn)| cpn), limit)
}

fn suggest_qualified_cpns<'a, I>(
    cat_q: &str,
    pkg_q: &str,
    candidates: I,
    limit: usize,
) -> Vec<&'a Cpn>
where
    I: IntoIterator<Item = &'a Cpn>,
{
    let cat_chars = char_len(cat_q);
    let pkg_chars = char_len(pkg_q);
    let cat_max_d = max_edit_distance(cat_chars);
    let pkg_max_d = max_edit_distance(pkg_chars);

    let mut ranked: Vec<((u8, SuggestRank), &'a Cpn)> = Vec::new();
    for cpn in candidates {
        let cat_exact = cpn.category.eq_ignore_ascii_case(cat_q);
        let pkg_exact = cpn.package.eq_ignore_ascii_case(pkg_q);

        let key = if cat_exact && pkg_exact {
            Some((
                0,
                SuggestRank {
                    bucket: 0,
                    dist: 0,
                    len_diff: 0,
                    cand_len: cpn.package.len(),
                },
            ))
        } else if cat_exact {
            score_term(&cpn.package, pkg_q, pkg_chars, pkg_max_d).map(|rank| {
                let group = if rank.bucket <= 2 { 1 } else { 3 };
                (group, rank)
            })
        } else if pkg_exact {
            if let Some(cd) = damerau_levenshtein_bounded(&cpn.category, cat_q, cat_max_d) {
                Some((
                    1,
                    SuggestRank {
                        bucket: 2,
                        dist: cd,
                        len_diff: cpn.category.len().abs_diff(cat_q.len()),
                        cand_len: cpn.category.len(),
                    },
                ))
            } else {
                Some((
                    2,
                    SuggestRank {
                        bucket: 0,
                        dist: 0,
                        len_diff: cpn.category.len().abs_diff(cat_q.len()),
                        cand_len: cpn.category.len(),
                    },
                ))
            }
        } else if let Some(cd) = damerau_levenshtein_bounded(&cpn.category, cat_q, cat_max_d)
            && let Some(pd) = damerau_levenshtein_bounded(&cpn.package, pkg_q, pkg_max_d)
            && cd + pd <= 3
        {
            Some((
                4,
                SuggestRank {
                    bucket: 4,
                    dist: cd + pd,
                    len_diff: cpn.package.len().abs_diff(pkg_q.len())
                        + cpn.category.len().abs_diff(cat_q.len()),
                    cand_len: cpn.package.len(),
                },
            ))
        } else {
            None
        };

        if let Some(k) = key {
            ranked.push((k, cpn));
        }
    }

    ranked.sort_by(|a, b| {
        a.0.cmp(&b.0)
            .then_with(|| a.1.category.cmp(&b.1.category))
            .then_with(|| a.1.package.cmp(&b.1.package))
    });
    dedup_take(ranked.into_iter().map(|(_, cpn)| cpn), limit)
}

fn dedup_take<T: Eq>(iter: impl Iterator<Item = T>, limit: usize) -> Vec<T> {
    let mut out: Vec<T> = Vec::with_capacity(limit);
    for item in iter {
        if !out.contains(&item) {
            out.push(item);
            if out.len() == limit {
                break;
            }
        }
    }
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct SuggestRank {
    bucket: u8,
    dist: usize,
    len_diff: usize,
    cand_len: usize,
}

fn score_term(cand: &str, query: &str, query_chars: usize, max_d: usize) -> Option<SuggestRank> {
    let tier = match_tier(cand, query);
    let dist = damerau_levenshtein_bounded(cand, query, max_d);
    let len_diff = cand.len().abs_diff(query.len());
    let cand_len = cand.len();

    let (bucket, rank_dist) = match (tier, dist) {
        (Some(MatchTier::Exact), _) | (_, Some(0)) => (0, 0),
        (Some(MatchTier::Prefix), Some(1)) => (1, 1),
        (_, Some(1)) => (2, 1),
        (Some(MatchTier::Prefix), _) if query_chars >= 2 => (3, 0),
        (_, Some(2)) => (4, 2),
        (Some(MatchTier::SegmentPrefix), _) if query_chars >= 2 => (5, 0),
        (_, Some(d)) => (6, d),
        (Some(MatchTier::Substring), _) if query_chars >= 3 => (7, 0),
        _ => return None,
    };

    Some(SuggestRank {
        bucket,
        dist: rank_dist,
        len_diff,
        cand_len,
    })
}

fn strip_atom_affixes(raw: &str) -> &str {
    let mut s = raw;
    for op in ["!!", ">=", "<=", "=", ">", "<", "~", "!"] {
        if let Some(rest) = s.strip_prefix(op) {
            s = rest;
            break;
        }
    }
    if let Some((head, _)) = s.split_once(':') {
        s = head;
    }
    s
}

fn char_len(s: &str) -> usize {
    if s.is_ascii() {
        s.len()
    } else {
        s.chars().count()
    }
}

fn has_at_least_two_chars(s: &str) -> bool {
    if s.is_ascii() {
        s.len() >= 2
    } else {
        s.chars().nth(1).is_some()
    }
}

fn is_subsequence_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    let mut hi = 0;
    for &nb in needle {
        let n = nb.to_ascii_lowercase();
        while hi < haystack.len() && haystack[hi].to_ascii_lowercase() != n {
            hi += 1;
        }
        if hi == haystack.len() {
            return false;
        }
        hi += 1;
    }
    true
}

fn osa_bounded<T: Copy>(
    a: &[T],
    b: &[T],
    max_dist: usize,
    eq: impl Fn(T, T) -> bool,
) -> Option<usize> {
    let m = a.len();
    let n = b.len();
    if m.abs_diff(n) > max_dist {
        return None;
    }
    if max_dist == 0 {
        return (m == n && a.iter().zip(b).all(|(&x, &y)| eq(x, y))).then_some(0);
    }
    if m == 0 {
        return Some(n);
    }
    if n == 0 {
        return Some(m);
    }
    if n <= 64 {
        let mut prev2 = [0usize; 65];
        let mut prev = [0usize; 65];
        let mut curr = [0usize; 65];
        osa_bounded_with_bufs(
            a,
            b,
            max_dist,
            &eq,
            &mut prev2[..=n],
            &mut prev[..=n],
            &mut curr[..=n],
        )
    } else {
        let mut prev2 = vec![0usize; n + 1];
        let mut prev = vec![0usize; n + 1];
        let mut curr = vec![0usize; n + 1];
        osa_bounded_with_bufs(a, b, max_dist, &eq, &mut prev2, &mut prev, &mut curr)
    }
}

fn osa_bounded_with_bufs<'a, T: Copy>(
    a: &[T],
    b: &[T],
    max_dist: usize,
    eq: &impl Fn(T, T) -> bool,
    mut prev2: &'a mut [usize],
    mut prev: &'a mut [usize],
    mut curr: &'a mut [usize],
) -> Option<usize> {
    let m = a.len();
    let n = b.len();
    for (j, cell) in prev.iter_mut().enumerate() {
        *cell = j;
    }

    for i in 1..=m {
        curr[0] = i;
        let mut row_min = i;
        let ai = a[i - 1];
        for j in 1..=n {
            let cost = usize::from(!eq(ai, b[j - 1]));
            let del = prev[j] + 1;
            let ins = curr[j - 1] + 1;
            let sub = prev[j - 1] + cost;
            let mut best = del.min(ins).min(sub);
            if i > 1 && j > 1 && eq(ai, b[j - 2]) && eq(a[i - 2], b[j - 1]) {
                best = best.min(prev2[j - 2] + 1);
            }
            curr[j] = best;
            if best < row_min {
                row_min = best;
            }
        }
        if row_min > max_dist {
            return None;
        }
        std::mem::swap(&mut prev2, &mut prev);
        std::mem::swap(&mut prev, &mut curr);
    }

    (prev[n] <= max_dist).then_some(prev[n])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn osa_unbounded_ref(a: &[u8], b: &[u8]) -> usize {
        let m = a.len();
        let n = b.len();
        let mut dp = vec![vec![0usize; n + 1]; m + 1];
        for (i, row) in dp.iter_mut().enumerate() {
            row[0] = i;
        }
        for (j, cell) in dp[0].iter_mut().enumerate() {
            *cell = j;
        }
        for i in 1..=m {
            for j in 1..=n {
                let cost = usize::from(!a[i - 1].eq_ignore_ascii_case(&b[j - 1]));
                let mut best = (dp[i - 1][j] + 1)
                    .min(dp[i][j - 1] + 1)
                    .min(dp[i - 1][j - 1] + cost);
                if i > 1
                    && j > 1
                    && a[i - 1].eq_ignore_ascii_case(&b[j - 2])
                    && a[i - 2].eq_ignore_ascii_case(&b[j - 1])
                {
                    best = best.min(dp[i - 2][j - 2] + 1);
                }
                dp[i][j] = best;
            }
        }
        dp[m][n]
    }

    #[test]
    fn match_tier_ranks_all_five_tiers_case_insensitively() {
        assert_eq!(match_tier("ripgrep", ""), Some(MatchTier::Exact));
        assert_eq!(match_tier("RipGrep", "ripgrep"), Some(MatchTier::Exact));
        assert_eq!(match_tier("ripgrep", "RIP"), Some(MatchTier::Prefix));
        assert_eq!(
            match_tier("systemd-ctl", "ctl"),
            Some(MatchTier::SegmentPrefix)
        );
        assert_eq!(
            match_tier("rust_analyzer", "ana"),
            Some(MatchTier::SegmentPrefix)
        );
        assert_eq!(
            match_tier("sys-apps/ripgrep", "ripg"),
            Some(MatchTier::SegmentPrefix)
        );
        // Segment prefix wins even when a non-segment substring appears earlier.
        assert_eq!(
            match_tier("xfoo-foo", "foo"),
            Some(MatchTier::SegmentPrefix)
        );
        assert_eq!(match_tier("ripgrep", "grep"), Some(MatchTier::Substring));
        assert_eq!(match_tier("ripgrep", "rg"), Some(MatchTier::Subsequence));
        assert_eq!(match_tier("ripgrep", "rgrp"), Some(MatchTier::Subsequence));
        // Single-char queries do not trigger subsequence matches.
        assert_eq!(match_tier("ripgrep", "z"), None);
        assert_eq!(match_tier("ripgrep", "g"), Some(MatchTier::Substring));
        assert_eq!(match_tier("ab", "ba"), None);
        assert_eq!(MatchTier::Exact.as_u8(), 0);
        assert_eq!(MatchTier::Subsequence.as_u8(), 4);
        assert!(MatchTier::Exact < MatchTier::Prefix);
        assert!(MatchTier::SegmentPrefix < MatchTier::Substring);
    }

    #[test]
    fn damerau_levenshtein_bounded_handles_typos_unicode_and_long_strings() {
        assert_eq!(
            damerau_levenshtein_bounded("upgrade", "UPGRADE", 0),
            Some(0)
        );
        assert_eq!(
            damerau_levenshtein_bounded("upgrade", "upgarde", 1),
            Some(1)
        );
        assert_eq!(damerau_levenshtein_bounded("weave", "waeve", 1), Some(1));
        assert_eq!(damerau_levenshtein_bounded("ripgrep", "ripgrp", 1), Some(1));
        assert_eq!(
            damerau_levenshtein_bounded("ripgrep", "rpirgep", 2),
            Some(2)
        );
        assert_eq!(damerau_levenshtein_bounded("ripgrep", "rpirgep", 1), None);
        assert_eq!(damerau_levenshtein_bounded("", "abc", 3), Some(3));
        assert_eq!(damerau_levenshtein_bounded("", "abc", 2), None);
        // Non-ASCII path.
        assert_eq!(damerau_levenshtein_bounded("café", "caef", 2), Some(2));
        assert_eq!(damerau_levenshtein_bounded("café", "café", 0), Some(0));
        // > 64 bytes exercises heap-allocated buffer path.
        let long_a = "a".repeat(70);
        let mut long_b = "a".repeat(69);
        long_b.push('b');
        assert_eq!(damerau_levenshtein_bounded(&long_a, &long_b, 1), Some(1));
        assert_eq!(damerau_levenshtein_bounded(&long_a, &long_b, 0), None);
    }

    #[test]
    fn damerau_levenshtein_bounded_matches_unbounded_reference_exhaustively() {
        let alphabet = *b"abc";
        let mut strings: Vec<String> = vec![String::new()];
        for len in 1..=4 {
            let mut next = Vec::new();
            for s in strings.iter().filter(|s| s.len() == len - 1) {
                for &ch in &alphabet {
                    let mut cand = s.clone();
                    cand.push(ch as char);
                    next.push(cand);
                }
            }
            strings.extend(next);
        }

        for a in &strings {
            for b in &strings {
                let exact = osa_unbounded_ref(a.as_bytes(), b.as_bytes());
                for bound in 0..=4 {
                    let expected = (exact <= bound).then_some(exact);
                    assert_eq!(
                        damerau_levenshtein_bounded(a, b, bound),
                        expected,
                        "mismatch for a={a:?}, b={b:?}, bound={bound}"
                    );
                }
            }
        }
    }

    #[test]
    fn suggest_ranks_subcommand_typos_and_rejects_noise() {
        let cmds = [
            "upgrade",
            "weave",
            "prune",
            "resolve",
            "fetch",
            "search",
            "why",
            "show",
            "completions",
        ];
        assert_eq!(suggest("upgarde", cmds, 1), vec!["upgrade"]);
        assert_eq!(suggest("waeve", cmds, 1), vec!["weave"]);
        assert_eq!(suggest("prun", cmds, 1), vec!["prune"]);
        assert_eq!(suggest("serach", cmds, 1), vec!["search"]);
        assert_eq!(suggest("shwo", cmds, 1), vec!["show"]);
        assert_eq!(suggest("wh", cmds, 1), vec!["why"]);
        assert!(suggest("xyzzy", cmds, 3).is_empty());
        assert!(suggest("", cmds, 3).is_empty());
        assert!(suggest("upgrade", cmds, 0).is_empty());
        // Deduplicates duplicate candidate entries.
        assert_eq!(suggest("waeve", ["weave", "weave"], 3), vec!["weave"]);
    }

    #[test]
    fn suggest_cpns_handles_bare_qualified_wrong_category_and_operators() {
        let cpns: Vec<Cpn> = [
            "sys-apps/ripgrep",
            "sys-apps/ripgrep-all",
            "sys-apps/fd",
            "dev-libs/openssl",
            "app-misc/screen",
            "dev-lang/python",
        ]
        .into_iter()
        .map(|s| s.parse().unwrap())
        .collect();

        let to_strs =
            |v: Vec<&Cpn>| -> Vec<String> { v.into_iter().map(ToString::to_string).collect() };

        // Bare typo & transposition.
        assert_eq!(
            to_strs(suggest_cpns("ripgrp", &cpns, 3)),
            vec!["sys-apps/ripgrep"]
        );
        assert_eq!(
            to_strs(suggest_cpns("opnessl", &cpns, 3)),
            vec!["dev-libs/openssl"]
        );
        assert_eq!(
            to_strs(suggest_cpns("pytohn", &cpns, 3)),
            vec!["dev-lang/python"]
        );
        // Exact category + package typo, including operator and slot affixes.
        assert_eq!(
            to_strs(suggest_cpns(">=sys-apps/ripgrp:0", &cpns, 3)),
            vec!["sys-apps/ripgrep"]
        );
        // Wrong category + exact package name.
        assert_eq!(
            to_strs(suggest_cpns("app-misc/ripgrep", &cpns, 3)),
            vec!["sys-apps/ripgrep"]
        );
        // Category typo + exact package name.
        assert_eq!(
            to_strs(suggest_cpns("sys-aps/ripgrep", &cpns, 3)),
            vec!["sys-apps/ripgrep"]
        );
        // Combined category + package typo.
        assert_eq!(
            to_strs(suggest_cpns("sys-aps/ripgrp", &cpns, 3)),
            vec!["sys-apps/ripgrep"]
        );
        // Unrelated garbage produces no suggestions.
        assert!(suggest_cpns("totally-nonexistent-xyz", &cpns, 3).is_empty());
        assert!(suggest_cpns("fake-cat/zzzzzz", &cpns, 3).is_empty());
        assert!(suggest_cpns("sys-apps/", &cpns, 3).is_empty());
    }
}
