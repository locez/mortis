//! PMS package version (`1.2.3b_alpha4_p5-r6`) with PMS §3.3 ordering,
//! matching Portage `versions.vercmp`.

use std::cmp::Ordering;
use std::fmt;
use std::str::FromStr;

use crate::ParseError;

/// Version suffix kinds in ascending PMS order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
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

/// A parsed package version; `Ord` follows the PMS comparison algorithm
/// (so `1.0`, `1.00` and `1.0-r0` compare equal).
#[derive(Debug, Clone)]
pub struct Version {
    text: String,
    numbers: Vec<String>,
    letter: Option<u8>,
    suffixes: Vec<(SuffixKind, String)>,
    revision: Option<String>,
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
}

fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

impl FromStr for Version {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = |reason| ParseError {
            input: s.to_owned(),
            reason,
        };
        let (main, revision) = match s.split_once('-') {
            Some((main, rev)) => {
                let digits = rev.strip_prefix('r').filter(|d| is_digits(d));
                (main, Some(digits.ok_or(err("bad revision"))?.to_owned()))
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
        let numbers: Vec<String> = head.split('.').map(str::to_owned).collect();
        if !numbers.iter().all(|n| is_digits(n)) {
            return Err(err("bad numeric component"));
        }
        let suffixes = parts
            .map(|part| {
                SuffixKind::NAMES
                    .iter()
                    .find_map(|(name, kind)| {
                        let num = part.strip_prefix(name)?;
                        (num.is_empty() || is_digits(num)).then(|| (*kind, num.to_owned()))
                    })
                    .ok_or(err("bad suffix"))
            })
            .collect::<Result<_, _>>()?;
        Ok(Self {
            text: s.to_owned(),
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
fn cmp_suffixes(a: &[(SuffixKind, String)], b: &[(SuffixKind, String)]) -> Ordering {
    for (x, y) in a.iter().zip(b) {
        let ord = x.0.cmp(&y.0).then_with(|| cmp_int(&x.1, &y.1));
        if ord != Ordering::Equal {
            return ord;
        }
    }
    let extra = |s: &[(SuffixKind, String)], n| match s.get(n) {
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
            .then_with(|| {
                let rev = |v: &Self| v.revision.clone().unwrap_or_default();
                cmp_int(&rev(self), &rev(other))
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

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &str) -> Version {
        s.parse().unwrap()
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
        assert_eq!(v("1").revision(), None);
    }
}
