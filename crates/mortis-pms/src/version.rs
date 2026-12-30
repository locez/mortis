//! PMS package version (`1.2.3b_alpha4_p5-r6`) with PMS §3.3 ordering,
//! matching Portage `versions.vercmp`, plus `~` and `=*` atom matching helpers.

use std::cmp::Ordering;
use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use crate::ParseError;

/// Version suffix kinds in ascending PMS order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum SuffixKind {
    Alpha,
    Beta,
    Pre,
    Rc,
    P,
}

impl SuffixKind {
    /// Longest names first so `pre` is not taken for `p`.
    const NAMES: [(&'static str, Self); 5] = [
        ("alpha", Self::Alpha),
        ("beta", Self::Beta),
        ("pre", Self::Pre),
        ("rc", Self::Rc),
        ("p", Self::P),
    ];
}

/// A parsed package version; `Ord`, `Eq`, and `Hash` follow the PMS comparison
/// algorithm (so `1.0`, `1.00` and `1.0-r0` compare equal and hash identically).
#[derive(Debug, Clone)]
pub struct Version {
    text: Box<str>,
    numbers: Box<[Box<str>]>,
    letter: Option<u8>,
    suffixes: Box<[(SuffixKind, Box<str>)]>,
    revision: Option<Box<str>>,
}

impl Version {
    /// The original version string.
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// Digits of the `-rN` revision as written, if present.
    pub fn revision(&self) -> Option<&str> {
        self.revision.as_deref()
    }

    /// The base version string without any `-rN` revision suffix.
    pub fn without_revision(&self) -> &str {
        self.text
            .split_once('-')
            .map_or(&self.text, |(base, _)| base)
    }

    /// Compares two versions according to PMS §3.3 while ignoring revisions.
    pub fn cmp_without_revision(&self, other: &Self) -> Ordering {
        let (a, b) = (&self.numbers, &other.numbers);
        cmp_int(&a[0], &b[0])
            .then_with(|| {
                a[1..]
                    .iter()
                    .zip(&b[1..])
                    .map(|(x, y)| cmp_component(x, y))
                    .find(|o| o.is_ne())
                    .unwrap_or_else(|| a.len().cmp(&b.len()))
            })
            .then_with(|| self.letter.cmp(&other.letter))
            .then_with(|| cmp_suffixes(&self.suffixes, &other.suffixes))
    }

    /// Revision-insensitive match for the PMS `~` operator (`~cat/pkg-1.2`).
    ///
    /// Matches Portage `match_from_list`, requiring exact base-version string
    /// equality (so `1.0` matches `1.0-r1`, but not `1.00` or `01.0`).
    pub fn matches_tilde(&self, base: &Self) -> bool {
        self.without_revision() == base.without_revision()
    }

    /// Version-prefix glob match for the PMS `=*` operator (`=cat/pkg-1.2*`).
    ///
    /// Matches Portage `match_from_list` (incl. bug #560466 boundary rule so
    /// `=cat/pkg-1*` does not match `10`, and `=cat/pkg-1.0_p*` does not match
    /// `1.0_pre1`).
    pub fn matches_glob(&self, prefix: &Self) -> bool {
        let cand = norm_glob_str(&self.text);
        let pat = norm_glob_str(&prefix.text);
        let Some(rest) = cand.strip_prefix(pat) else {
            return false;
        };
        let Some(&next) = rest.as_bytes().first() else {
            return true;
        };
        let last = *pat.as_bytes().last().expect("version is non-empty");
        matches!(next, b'.' | b'_' | b'-') || (last.is_ascii_digit() != next.is_ascii_digit())
    }
}

/// Strips redundant leading zeros from the first numeric component while
/// keeping at least one leading digit (e.g. `01.2` → `1.2`, `00.2` → `0.2`).
fn norm_glob_str(s: &str) -> &str {
    let trimmed = s.trim_start_matches('0');
    if trimmed.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        trimmed
    } else {
        &s[s.len() - trimmed.len() - 1..]
    }
}

fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Parses a Portage multi-instance binary-package `BUILD_ID` (`0` or `[1-9][0-9]*`,
/// rejecting leading zeros matching `portage/dep/__init__.py:2072-2079`).
pub(crate) fn parse_build_id(s: &str) -> Option<u64> {
    if !is_digits(s) || (s.len() > 1 && s.starts_with('0')) {
        return None;
    }
    s.parse::<u64>().ok()
}

impl FromStr for Version {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = |reason| ParseError::new(s, reason);
        let (main, revision) = match s.split_once('-') {
            Some((main, rev)) => {
                let digits = rev.strip_prefix('r').filter(|d| is_digits(d));
                (
                    main,
                    Some(Box::<str>::from(digits.ok_or(err("bad revision"))?)),
                )
            }
            None => (s, None),
        };
        let mut parts = main.split('_');
        let mut head = parts.next().unwrap_or_default();
        let mut letter = None;
        if let Some(&last) = head.as_bytes().last()
            && last.is_ascii_lowercase()
        {
            letter = Some(last);
            head = &head[..head.len() - 1];
        }
        let numbers: Box<[Box<str>]> = head.split('.').map(Box::<str>::from).collect();
        if !numbers.iter().all(|n| is_digits(n)) {
            return Err(err("bad numeric component"));
        }
        let suffixes: Box<[(SuffixKind, Box<str>)]> = parts
            .map(|part| {
                SuffixKind::NAMES
                    .iter()
                    .find_map(|(name, kind)| {
                        let num = part.strip_prefix(name)?;
                        (num.is_empty() || is_digits(num)).then(|| (*kind, Box::<str>::from(num)))
                    })
                    .ok_or(err("bad suffix"))
            })
            .collect::<Result<Vec<_>, _>>()?
            .into_boxed_slice();
        Ok(Self {
            text: Box::<str>::from(s),
            numbers,
            letter,
            suffixes,
            revision,
        })
    }
}

impl fmt::Display for Version {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

/// Compares decimal digit strings of any length as integers.
fn cmp_int(a: &str, b: &str) -> Ordering {
    let (a, b) = (a.trim_start_matches('0'), b.trim_start_matches('0'));
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

/// PMS algorithm 3.3 for the second and later numeric components.
fn cmp_component(a: &str, b: &str) -> Ordering {
    if a.starts_with('0') || b.starts_with('0') {
        a.trim_end_matches('0').cmp(b.trim_end_matches('0'))
    } else {
        cmp_int(a, b)
    }
}

/// PMS algorithm 3.5/3.6: a missing suffix sorts above everything except `_p`.
fn cmp_suffixes(a: &[(SuffixKind, Box<str>)], b: &[(SuffixKind, Box<str>)]) -> Ordering {
    for (x, y) in a.iter().zip(b) {
        let ord = x.0.cmp(&y.0).then_with(|| cmp_int(&x.1, &y.1));
        if ord != Ordering::Equal {
            return ord;
        }
    }
    let extra = |s: &[(SuffixKind, Box<str>)], n| match s.get(n) {
        Some((SuffixKind::P, _)) => Ordering::Greater,
        _ => Ordering::Less,
    };
    match a.len().cmp(&b.len()) {
        Ordering::Greater => extra(a, b.len()),
        Ordering::Less => extra(b, a.len()).reverse(),
        Ordering::Equal => Ordering::Equal,
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.cmp_without_revision(other).then_with(|| {
            cmp_int(
                self.revision.as_deref().unwrap_or(""),
                other.revision.as_deref().unwrap_or(""),
            )
        })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl PartialEq for Version {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}

impl Eq for Version {}

impl Hash for Version {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.numbers[0].trim_start_matches('0').hash(state);
        self.numbers.len().hash(state);
        for comp in &self.numbers[1..] {
            if comp.starts_with('0') {
                true.hash(state);
                comp.trim_end_matches('0').hash(state);
            } else {
                false.hash(state);
                comp.hash(state);
            }
        }
        self.letter.hash(state);
        self.suffixes.len().hash(state);
        for (kind, num) in &self.suffixes {
            kind.hash(state);
            num.trim_start_matches('0').hash(state);
        }
        self.revision
            .as_deref()
            .unwrap_or("")
            .trim_start_matches('0')
            .hash(state);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::hash_map::DefaultHasher;

    fn v(s: &str) -> Version {
        s.parse().unwrap()
    }

    fn hash_of(ver: &Version) -> u64 {
        let mut h = DefaultHasher::new();
        ver.hash(&mut h);
        h.finish()
    }

    /// `version-order.txt` is Portage's own `vercmp` sort of the versions,
    /// one equivalence class per line; check every pair.
    #[test]
    fn total_order_matches_portage_vercmp() {
        let text = include_str!("../tests/fixtures/version-order.txt");
        let classes: Vec<Vec<Version>> = text
            .lines()
            .filter(|l| !l.starts_with('#'))
            .map(|l| l.split_whitespace().map(v).collect())
            .collect();
        assert!(classes.len() > 40);
        for (i, ci) in classes.iter().enumerate() {
            for (j, cj) in classes.iter().enumerate() {
                for a in ci {
                    for b in cj {
                        assert_eq!(a.cmp(b), i.cmp(&j), "{a} vs {b}");
                        if i == j {
                            assert_eq!(hash_of(a), hash_of(b), "hash mismatch: {a} vs {b}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn rejects_invalid_syntax() {
        for bad in [
            "", "a", "1.", ".1", "1..2", "1a2", "1_", "1_gamma", "1_p_", "1-r", "1-1", "1-r1-r2",
            "1AB", "1A", "1.0-R1", "1_prc", "01-rx",
        ] {
            assert!(bad.parse::<Version>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn keeps_text_and_revision() {
        let ver = v("1.2.3b_alpha4_p5-r06");
        assert_eq!(ver.as_str(), "1.2.3b_alpha4_p5-r06");
        assert_eq!(ver.to_string(), "1.2.3b_alpha4_p5-r06");
        assert_eq!(ver.revision(), Some("06"));
        assert_eq!(ver.without_revision(), "1.2.3b_alpha4_p5");
        assert_eq!(v("1").revision(), None);
        assert_eq!(v("1").without_revision(), "1");
    }

    #[test]
    fn tilde_and_glob_matching() {
        assert!(v("1.0").matches_tilde(&v("1.0")));
        assert!(v("1.0-r0").matches_tilde(&v("1.0")));
        assert!(v("1.0-r15").matches_tilde(&v("1.0")));
        assert!(v("1.00-r1").matches_tilde(&v("1.00")));
        assert!(!v("1.00").matches_tilde(&v("1.0")));
        assert!(!v("1.00-r1").matches_tilde(&v("1.0")));
        assert!(!v("01.0").matches_tilde(&v("1.0")));
        assert!(!v("1.0_p0").matches_tilde(&v("1.0_p")));
        assert!(!v("1.0.0").matches_tilde(&v("1.0")));
        assert!(!v("1.0_p1").matches_tilde(&v("1.0")));
        assert!(!v("1.1").matches_tilde(&v("1.0")));

        assert!(v("3.13").matches_glob(&v("3.13")));
        assert!(v("3.13.0").matches_glob(&v("3.13")));
        assert!(v("3.13.1-r1").matches_glob(&v("3.13")));
        assert!(v("3.13_rc1").matches_glob(&v("3.13")));
        assert!(!v("3.130").matches_glob(&v("3.13")));
        assert!(!v("3.12.9").matches_glob(&v("3.13")));

        assert!(v("1.0_p").matches_glob(&v("1.0_p")));
        assert!(v("1.0_p1").matches_glob(&v("1.0_p")));
        assert!(!v("1.0_pre1").matches_glob(&v("1.0_p")));

        assert!(v("1.2.3").matches_glob(&v("01.2")));
        assert!(v("001.2.0").matches_glob(&v("01.2")));
        assert!(!v("1.20").matches_glob(&v("01.2")));

        assert!(v("1.0-r1").matches_glob(&v("1.0-r1")));
        assert!(!v("1.0-r10").matches_glob(&v("1.0-r1")));
    }
}
