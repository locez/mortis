//! `category/package-version` (CPV), parsed like Portage `catpkgsplit`,
//! plus shared PMS §3.1 identifier validators.

use std::fmt;
use std::str::FromStr;

use crate::{Cpn, ParseError, Version};

/// A category/package/version triple, e.g. `dev-libs/openssl-3.4.0-r1`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cpv {
    /// Category, e.g. `dev-libs`.
    pub category: String,
    /// Package name, e.g. `openssl`.
    pub package: String,
    /// Version including any revision, e.g. `3.4.0-r1`.
    pub version: Version,
}

impl Cpv {
    /// `category/package` (Portage `cpv.cp`).
    pub fn cp(&self) -> String {
        format!("{}/{}", self.category, self.package)
    }

    /// Typed `category/package` (`Cpn`) for this CPV.
    pub fn cpn(&self) -> Cpn {
        Cpn {
            category: self.category.clone(),
            package: self.package.clone(),
        }
    }

    /// `package-version` (PMS `PF`), e.g. `openssl-3.4.0-r1`.
    pub fn pf(&self) -> String {
        format!("{}-{}", self.package, self.version)
    }
}

/// PMS §3.1.1: `[A-Za-z0-9_][A-Za-z0-9+_.-]*`.
pub(crate) fn valid_category(s: &str) -> bool {
    valid_ident(s, true, b"+_.-")
}

/// PMS §3.1.2: `[A-Za-z0-9_][A-Za-z0-9+_-]*`, must not end in `-<version>`.
pub(crate) fn valid_package_name(s: &str) -> bool {
    let ends_in_version = split_pf(s).is_some_and(|(_, v)| v.parse::<Version>().is_ok());
    valid_ident(s, true, b"+_-") && !ends_in_version
}

/// PMS §3.1.3: `[A-Za-z0-9_][A-Za-z0-9+_.-]*`.
pub(crate) fn valid_slot_name(s: &str) -> bool {
    valid_ident(s, true, b"+_.-")
}

/// PMS §3.1.4 / Portage `_useflag_re`: `[A-Za-z0-9][A-Za-z0-9+_@-]*`.
pub(crate) fn valid_use_flag(s: &str) -> bool {
    valid_ident(s, false, b"+_@-")
}

/// PMS §3.1.5 / Portage `_repo_name_re`: `[A-Za-z0-9_][A-Za-z0-9_-]*`.
pub(crate) fn valid_repo_name(s: &str) -> bool {
    valid_ident(s, true, b"_-")
}

/// PMS §3.1.6: `[A-Za-z0-9_][A-Za-z0-9+_.-]*`.
pub(crate) fn valid_license_name(s: &str) -> bool {
    valid_ident(s, true, b"+_.-")
}

/// PMS §8.2 `RESTRICT`/`PROPERTIES` token: `[A-Za-z0-9_][A-Za-z0-9+_.-]*`.
pub(crate) fn valid_restrict_or_property(s: &str) -> bool {
    valid_ident(s, true, b"+_.-")
}

/// PMS §3.1.7: `[A-Za-z0-9_][A-Za-z0-9_-]*`.
pub(crate) fn valid_keyword_arch(s: &str) -> bool {
    valid_ident(s, true, b"_-")
}

fn valid_ident(s: &str, allow_leading_underscore: bool, extra: &[u8]) -> bool {
    let mut bytes = s.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphanumeric() || (allow_leading_underscore && b == b'_'))
        && bytes.all(|b| b.is_ascii_alphanumeric() || extra.contains(&b))
}

/// Splits `pf` into `(pn, version)`: the version is the last `-` token, plus
/// the one before it when the last is `rN`.
pub(crate) fn split_pf(pf: &str) -> Option<(&str, &str)> {
    let (rest, last) = pf.rsplit_once('-')?;
    let is_rev = |t: &str| {
        t.strip_prefix('r')
            .is_some_and(|d| !d.is_empty() && d.bytes().all(|b| b.is_ascii_digit()))
    };
    if is_rev(last)
        && let Some((pn, _)) = rest.rsplit_once('-')
    {
        return Some((pn, &pf[pn.len() + 1..]));
    }
    Some((rest, last))
}

impl FromStr for Cpv {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = |reason| ParseError::new(s, reason);
        let (category, pf) = s.split_once('/').ok_or(err("missing category"))?;
        if !valid_category(category) {
            return Err(err("invalid category"));
        }
        let (package, version) = split_pf(pf).ok_or(err("missing version"))?;
        let version: Version = version.parse().map_err(|_| err("invalid version"))?;
        if !valid_package_name(package) {
            return Err(err("invalid package name"));
        }
        Ok(Self {
            category: category.to_owned(),
            package: package.to_owned(),
            version,
        })
    }
}

impl fmt::Display for Cpv {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}-{}", self.category, self.package, self.version)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `cpv.tsv` holds Portage `catpkgsplit` results (`INVALID` = `None`).
    #[test]
    fn matches_portage_catpkgsplit() {
        let text = include_str!("../tests/fixtures/cpv.tsv");
        for row in text.lines().filter(|l| !l.starts_with('#')) {
            let cols: Vec<&str> = row.split('\t').collect();
            let parsed = cols[0].parse::<Cpv>();
            match cols[1..] {
                ["INVALID"] | ["null", ..] => assert!(parsed.is_err(), "{row}"),
                [cat, pn, ver, rev] => {
                    let cpv = parsed.unwrap_or_else(|e| panic!("{row}: {e}"));
                    assert_eq!((cpv.category.as_str(), cpv.package.as_str()), (cat, pn));
                    let without_rev = cpv.version.as_str().split('-').next().unwrap();
                    assert_eq!(without_rev, ver, "{row}");
                    let r = cpv
                        .version
                        .revision()
                        .unwrap_or("0")
                        .trim_start_matches('0');
                    assert_eq!(rev.trim_start_matches(['r', '0']), r, "{row}");
                    assert_eq!(cpv.to_string(), cols[0]);
                }
                _ => panic!("bad row {row}"),
            }
        }
    }

    #[test]
    fn cp_pf_and_ordering() {
        let a: Cpv = "dev-libs/openssl-3.4.0-r1".parse().unwrap();
        assert_eq!(a.cp(), "dev-libs/openssl");
        assert_eq!(a.cpn(), "dev-libs/openssl".parse().unwrap());
        assert_eq!(a.pf(), "openssl-3.4.0-r1");
        let b: Cpv = "dev-libs/openssl-3.10".parse().unwrap();
        assert!(a < b);
        let c: Cpv = "dev-libs/openssl-3.4.0-r01".parse().unwrap();
        assert_eq!(a, c);
    }
}
