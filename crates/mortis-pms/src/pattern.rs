//! Portage `/etc/portage/package.*` extended wildcard patterns (`PackagePattern`),
//! supporting both strict PMS [`DepAtom`]s and wildcard patterns such as
//! `*/*`, `*/*::repo`, `dev-python/*:0`, and `=dev-lang/python-*3*`.

use std::fmt;
use std::str::FromStr;

use crate::atom::{matches_slot_opt, split_slot_and_repo};
use crate::{Cpn, Cpv, DepAtom, ParseError, Slot, SlotDep};

/// Package matcher for `/etc/portage/package.*` files supporting both strict
/// [`DepAtom`]s and Portage extended wildcard atoms.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PackagePattern {
    /// Standard PMS dependency atom (indexable by exact [`Cpn`]).
    Exact(DepAtom),
    /// Extended wildcard atom used in user configuration files.
    Wildcard {
        /// Category glob pattern (e.g. `*`, `dev-*`, `dev-python`).
        category: String,
        /// Package name glob pattern (e.g. `*`, `lib*`).
        package: String,
        /// Optional `=*<needle>*` version substring matcher from `=cat/pkg-*needle*`.
        version_substring: Option<String>,
        /// Optional slot constraint.
        slot: Option<SlotDep>,
        /// Optional repository constraint.
        repo: Option<String>,
    },
}

impl PackagePattern {
    /// Returns the exact [`Cpn`] if this pattern is non-wildcard (useful for map indexing).
    pub fn cpn(&self) -> Option<&Cpn> {
        match self {
            Self::Exact(atom) => Some(&atom.cpn),
            Self::Wildcard { .. } => None,
        }
    }

    /// Returns `true` if a package with `(cpv, slot, repo)` matches this pattern.
    pub fn matches_pkg(&self, cpv: &Cpv, slot: Option<&Slot>, repo: Option<&str>) -> bool {
        match self {
            Self::Exact(atom) => atom.matches_pkg(cpv, slot, repo),
            Self::Wildcard {
                category,
                package,
                version_substring,
                slot: want_slot,
                repo: want_repo,
            } => {
                if !glob_match(category, &cpv.category) || !glob_match(package, &cpv.package) {
                    return false;
                }
                if let Some(sub) = version_substring
                    && !cpv.version.as_str().contains(sub.as_str())
                {
                    return false;
                }
                if let Some(want) = want_repo
                    && repo != Some(want.as_str())
                {
                    return false;
                }
                matches_slot_opt(want_slot.as_ref(), slot)
            }
        }
    }
}

fn valid_wildcard_segment(s: &str, extra: &[u8]) -> bool {
    if s.is_empty() || s.contains("**") {
        return false;
    }
    let mut bytes = s.bytes();
    let first_ok = bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'*'));
    first_ok && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'*' || extra.contains(&b))
}

/// Non-backtracking `*`-only glob matcher for single category/package segments.
fn glob_match(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0, 0);
    let mut star_pi = None;
    let mut star_ti = 0;

    while ti < t.len() {
        if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

impl FromStr for PackagePattern {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Ok(atom) = s.parse::<DepAtom>() {
            return Ok(Self::Exact(atom));
        }
        let err = |reason| ParseError::new(s, reason);
        if s.starts_with('!') || s.contains('[') || s.contains(']') {
            return Err(err("invalid package pattern"));
        }
        let (core, slot, repo) = split_slot_and_repo(s, s)?;
        if let Some(rest) = core.strip_prefix('=') {
            let (cat, tail) = rest.split_once('/').ok_or(err("missing category"))?;
            let (pkg, ver) = tail.rsplit_once('-').ok_or(err("missing version glob"))?;
            let inner = ver
                .strip_prefix('*')
                .and_then(|v| v.strip_suffix('*'))
                .filter(|v| {
                    !v.is_empty() && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                })
                .ok_or(err("invalid wildcard version"))?;
            if !valid_wildcard_segment(cat, b"+_.-") || !valid_wildcard_segment(pkg, b"+_-") {
                return Err(err("invalid wildcard category or package"));
            }
            return Ok(Self::Wildcard {
                category: cat.to_owned(),
                package: pkg.to_owned(),
                version_substring: Some(inner.to_owned()),
                slot,
                repo,
            });
        }
        if !core.contains('*') {
            return Err(err("invalid package atom"));
        }
        let (cat, pkg) = core.split_once('/').ok_or(err("missing category"))?;
        if !valid_wildcard_segment(cat, b"+_.-") || !valid_wildcard_segment(pkg, b"+_-") {
            return Err(err("invalid wildcard category or package"));
        }
        Ok(Self::Wildcard {
            category: cat.to_owned(),
            package: pkg.to_owned(),
            version_substring: None,
            slot,
            repo,
        })
    }
}

impl fmt::Display for PackagePattern {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(atom) => write!(f, "{atom}"),
            Self::Wildcard {
                category,
                package,
                version_substring,
                slot,
                repo,
            } => {
                if let Some(sub) = version_substring {
                    write!(f, "={category}/{package}-*{sub}*")?;
                } else {
                    write!(f, "{category}/{package}")?;
                }
                if let Some(slot) = slot {
                    write!(f, ":{slot}")?;
                }
                if let Some(repo) = repo {
                    write!(f, "::{repo}")?;
                }
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn package_pattern_wildcards() {
        let p_repo: PackagePattern = "*/*::locez".parse().unwrap();
        assert_eq!(p_repo.cpn(), None);
        assert_eq!(p_repo.to_string(), "*/*::locez");
        let cpv: Cpv = "dev-python/foo-1.0".parse().unwrap();
        let slot: Slot = "0".parse().unwrap();
        assert!(p_repo.matches_pkg(&cpv, Some(&slot), Some("locez")));
        assert!(!p_repo.matches_pkg(&cpv, Some(&slot), Some("gentoo")));

        let p_cat: PackagePattern = "dev-python/*:0".parse().unwrap();
        assert!(p_cat.matches_pkg(&cpv, Some(&slot), None));
        assert!(!p_cat.matches_pkg(&"dev-libs/foo-1.0".parse().unwrap(), Some(&slot), None));

        let p_ver: PackagePattern = "=dev-lang/python-*3*".parse().unwrap();
        assert!(p_ver.matches_pkg(&"dev-lang/python-3.13".parse().unwrap(), None, None));
        assert!(!p_ver.matches_pkg(&"dev-lang/python-2.7".parse().unwrap(), None, None));

        let p_exact: PackagePattern = ">=dev-libs/openssl-3.0".parse().unwrap();
        assert_eq!(
            p_exact.cpn(),
            Some(&"dev-libs/openssl".parse::<Cpn>().unwrap())
        );

        assert!("**/*".parse::<PackagePattern>().is_err());
        assert!("!cat/pkg".parse::<PackagePattern>().is_ok());
        assert!("!*/*".parse::<PackagePattern>().is_err());
    }
}
