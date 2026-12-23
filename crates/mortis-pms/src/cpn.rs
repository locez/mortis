//! Unversioned `category/package` name (`Cpn`), per PMS §3.1.1–§3.1.2.

use std::fmt;
use std::str::FromStr;

use crate::ParseError;
use crate::cpv::{valid_category, valid_package_name};

/// An unversioned `category/package` identifier, e.g. `dev-libs/openssl`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Cpn {
    /// Category, e.g. `dev-libs`.
    pub category: String,
    /// Package name, e.g. `openssl`.
    pub package: String,
}

impl FromStr for Cpn {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = |reason| ParseError::new(s, reason);
        let (category, package) = s.split_once('/').ok_or(err("missing category"))?;
        if !valid_category(category) {
            return Err(err("invalid category"));
        }
        if !valid_package_name(package) {
            return Err(err("invalid package name"));
        }
        Ok(Self {
            category: category.to_owned(),
            package: package.to_owned(),
        })
    }
}

impl fmt::Display for Cpn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.category, self.package)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_cpn() {
        for s in [
            "dev-libs/openssl",
            "x11-libs/gtk+",
            "dev-lang/python",
            "cat.sub/pkg_name-r1",
            "media-libs/libv4l",
        ] {
            let cpn: Cpn = s.parse().unwrap();
            assert_eq!(cpn.to_string(), s);
        }
    }

    #[test]
    fn rejects_invalid_cpn() {
        for bad in [
            "",
            "openssl",
            "/openssl",
            "dev-libs/",
            "dev-libs/openssl-3.4.0",
            "dev-libs/openssl-1",
            ".cat/pkg",
            "cat/-pkg",
            "cat/+pkg",
            "cat/pkg/extra",
            "cat/p.k",
        ] {
            assert!(bad.parse::<Cpn>().is_err(), "{bad:?}");
        }
    }
}
