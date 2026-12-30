//! Portage `/etc/portage/package.*` extended wildcard patterns (`PackagePattern`),
//! supporting both strict PMS [`DepAtom`]s and wildcard patterns such as
//! `*/*`, `*/*::repo`, `dev-python/*:0`, `>=kde-plasma/*-6.0`,
//! `=dev-qt/*-6.8*`, `~kde-frameworks/*-6.5.0`, and `=dev-lang/python-*3.13*`.

use std::fmt;
use std::str::FromStr;

use crate::atom::{matches_slot_opt, matches_ver_op, parse_dep_atom, split_slot_and_repo};
use crate::cpv::{split_pf, valid_category, valid_package_name};
use crate::{Cpn, Cpv, DepAtom, ParseError, Slot, SlotDep, VerOp, Version};

/// Syntax gates controlling which Portage atom extensions
/// [`PackagePattern::parse_with_options`] accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatternOptions {
    /// Permit category/package wildcards (`*/*`, `dev-python/*`, `=cat/pkg-*sub*`).
    pub allow_wildcard: bool,
    /// Permit `::repo` repository constraints.
    pub allow_repo: bool,
    /// Permit `[use]` dependency constraints.
    pub allow_use: bool,
    /// Permit multi-instance binpkg build IDs (`=cat/pkg-ver-BUILD_ID`).
    pub allow_build_id: bool,
    /// Permit versioned category/package wildcards (`>=cat/*-1.0`, `=cat/*-1.0*`, `~cat/*-1.0`),
    /// gated strictly to CLI `--exclude` filters (rejected in Portage `package.*` rules).
    pub allow_versioned_wildcard: bool,
}

impl PatternOptions {
    /// User `/etc/portage/package.{mask,unmask,properties,accept_restrict,env}`:
    /// wildcards, `::repo`, `[use]`, and build IDs allowed; versioned wildcards rejected.
    pub const fn user_config() -> Self {
        Self {
            allow_wildcard: true,
            allow_repo: true,
            allow_use: true,
            allow_build_id: true,
            allow_versioned_wildcard: false,
        }
    }

    /// User `/etc/portage/package.{use,keywords,accept_keywords}`: same as
    /// [`Self::user_config`] with `allow_use: false`.
    pub const fn user_config_no_use() -> Self {
        Self {
            allow_use: false,
            ..Self::user_config()
        }
    }

    /// CLI `--exclude` / `--usepkg-*` filter syntax (used by [`FromStr`]).
    pub const fn cli_filter() -> Self {
        Self {
            allow_wildcard: true,
            allow_repo: true,
            allow_use: true,
            allow_build_id: false,
            allow_versioned_wildcard: true,
        }
    }
}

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
        /// Optional version constraint for wildcard atoms: either a version
        /// substring (`needle` from `=cat/pkg-*needle*`) or an operator-prefixed
        /// PMS version constraint (`>=6.0`, `=6.8*`, `~6.5.0`, etc.).
        version_substring: Option<String>,
        /// Optional slot constraint.
        slot: Option<SlotDep>,
        /// Optional repository constraint.
        repo: Option<String>,
    },
}

enum WildcardVersion<'a> {
    Op(VerOp, Version),
    Substring(&'a str),
}

fn parse_wildcard_version(raw: &str) -> Option<WildcardVersion<'_>> {
    let (op, rest) = if let Some(r) = raw.strip_prefix(">=") {
        (VerOp::Ge, r)
    } else if let Some(r) = raw.strip_prefix("<=") {
        (VerOp::Le, r)
    } else if let Some(r) = raw.strip_prefix('>') {
        (VerOp::Gt, r)
    } else if let Some(r) = raw.strip_prefix('<') {
        (VerOp::Lt, r)
    } else if let Some(r) = raw.strip_prefix('~') {
        (VerOp::Tilde, r)
    } else if let Some(r) = raw.strip_prefix('=') {
        if let Some(stripped) = r.strip_suffix('*') {
            (VerOp::EqGlob, stripped)
        } else {
            (VerOp::Eq, r)
        }
    } else {
        return Some(WildcardVersion::Substring(raw));
    };
    let ver: Version = rest.parse().ok()?;
    Some(WildcardVersion::Op(op, ver))
}

fn split_op_prefix(s: &str) -> Option<(&'static str, &str)> {
    for prefix in [">=", "<=", ">", "<", "~", "="] {
        if let Some(rest) = s.strip_prefix(prefix) {
            return Some((prefix, rest));
        }
    }
    None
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
        self.matches_pkg_with_build_id(cpv, slot, repo, None)
    }

    /// Returns `true` if a package with `(cpv, slot, repo, build_id)` matches this pattern.
    pub fn matches_pkg_with_build_id(
        &self,
        cpv: &Cpv,
        slot: Option<&Slot>,
        repo: Option<&str>,
        build_id: Option<u64>,
    ) -> bool {
        match self {
            Self::Exact(atom) => atom.matches_pkg_with_build_id(cpv, slot, repo, build_id),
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
                if let Some(sub) = version_substring {
                    let matched = match parse_wildcard_version(sub) {
                        Some(WildcardVersion::Op(op, ver)) => {
                            matches_ver_op(op, &ver, &cpv.version)
                        }
                        Some(WildcardVersion::Substring(needle)) => {
                            cpv.version.as_str().contains(needle)
                        }
                        None => false,
                    };
                    if !matched {
                        return false;
                    }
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

    /// Parses a package pattern enforcing Portage per-file syntax gates (`opts`).
    pub fn parse_with_options(s: &str, opts: PatternOptions) -> Result<Self, ParseError> {
        let err = |reason| ParseError::new(s, reason);
        if s.starts_with('!') {
            return Err(err("blocker atom not allowed in package pattern"));
        }
        if let Ok(atom) = parse_dep_atom(s, opts.allow_build_id) {
            if !opts.allow_repo && atom.repo.is_some() {
                return Err(err("repository atom not allowed here"));
            }
            if !opts.allow_use && !atom.use_deps.is_empty() {
                return Err(err("USE dependency not allowed here"));
            }
            return Ok(Self::Exact(atom));
        }
        if !opts.allow_wildcard {
            return Err(err("wildcard atom not allowed here"));
        }
        if s.contains('[') || s.contains(']') {
            return Err(err("invalid package pattern"));
        }

        let (op_opt, rest) = strip_ver_op(s);
        let (core, slot, repo) = split_slot_and_repo(rest, s)?;
        if !opts.allow_repo && repo.is_some() {
            return Err(err("repository atom not allowed here"));
        }
        let (cat, tail) = core.split_once('/').ok_or(err("missing category"))?;
        if !valid_wildcard_cat(cat) {
            return Err(err("invalid wildcard category"));
        }

        if let Some(op) = op_opt {
            // 1. Versioned category/package wildcards (`>=kde-plasma/*-6.0`,
            //    `=dev-qt/*-6.8*`, `=dev-qt/qt-*-6.8*`, `~kde-frameworks/*-6.5.0`)
            //    are gated strictly to CLI `--exclude` (`allow_versioned_wildcard`).
            if opts.allow_versioned_wildcard {
                let (eff_op, pf) = if op == VerOp::Eq
                    && let Some(stripped) = tail.strip_suffix('*')
                {
                    (VerOp::EqGlob, stripped)
                } else {
                    (op, tail)
                };
                if let Some((pkg, ver_str)) = split_pf(pf)
                    && (cat.contains('*') || pkg.contains('*'))
                    && valid_wildcard_pkg(pkg)
                    && let Ok(ver) = ver_str.parse::<Version>()
                {
                    if eff_op == VerOp::Tilde && ver.revision().is_some() {
                        return Err(err("tilde operator forbids a revision"));
                    }
                    return Ok(Self::Wildcard {
                        category: cat.to_owned(),
                        package: pkg.to_owned(),
                        version_substring: Some(encode_ver_op(eff_op, &ver)),
                        slot,
                        repo,
                    });
                }
            }

            // 2. Portage `=cat/pkg-*needle*` version substring pattern.
            if op == VerOp::Eq
                && let Some(before_end_star) = tail.strip_suffix('*')
                && let Some((pkg, inner)) = before_end_star.rsplit_once("-*")
                && valid_version_substring(inner)
                && valid_wildcard_pkg(pkg)
            {
                return Ok(Self::Wildcard {
                    category: cat.to_owned(),
                    package: pkg.to_owned(),
                    version_substring: Some(inner.to_owned()),
                    slot,
                    repo,
                });
            }

            return Err(err("invalid wildcard version pattern"));
        }

        if !cat.contains('*') && !tail.contains('*') {
            return Err(err("invalid package atom"));
        }
        if !valid_wildcard_pkg(tail) {
            return Err(err("invalid wildcard package"));
        }
        Ok(Self::Wildcard {
            category: cat.to_owned(),
            package: tail.to_owned(),
            version_substring: None,
            slot,
            repo,
        })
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

fn valid_wildcard_cat(s: &str) -> bool {
    if s.contains('*') {
        valid_wildcard_segment(s, b"+_.-")
    } else {
        valid_category(s)
    }
}

fn valid_wildcard_pkg(s: &str) -> bool {
    if s.contains('*') {
        valid_wildcard_segment(s, b"+_-")
    } else {
        valid_package_name(s)
    }
}

fn valid_version_substring(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

/// Linear-time `O(|pattern| + |text|)` `*`-only glob matcher.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    let mut parts = pattern.split('*');
    let first = parts.next().expect("split yields at least one part");
    let Some(last) = parts.next_back() else {
        return pattern == text;
    };
    let Some(mut rem) = text.strip_prefix(first) else {
        return false;
    };
    let Some(stripped) = rem.strip_suffix(last) else {
        return false;
    };
    rem = stripped;
    for chunk in parts {
        if chunk.is_empty() {
            continue;
        }
        let Some(idx) = rem.find(chunk) else {
            return false;
        };
        rem = &rem[idx + chunk.len()..];
    }
    true
}

fn strip_ver_op(s: &str) -> (Option<VerOp>, &str) {
    if let Some(r) = s.strip_prefix(">=") {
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
    }
}

fn encode_ver_op(op: VerOp, ver: &Version) -> String {
    match op {
        VerOp::Lt => format!("<{ver}"),
        VerOp::Le => format!("<={ver}"),
        VerOp::Eq => format!("={ver}"),
        VerOp::EqGlob => format!("={ver}*"),
        VerOp::Tilde => format!("~{ver}"),
        VerOp::Ge => format!(">={ver}"),
        VerOp::Gt => format!(">{ver}"),
    }
}

impl FromStr for PackagePattern {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_with_options(s, PatternOptions::cli_filter())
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
                    if let Some((op_str, rest)) = split_op_prefix(sub) {
                        write!(f, "{op_str}{category}/{package}-{rest}")?;
                    } else {
                        write!(f, "={category}/{package}-*{sub}*")?;
                    }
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

        // Dotted and hyphenated version substrings.
        let p_dot: PackagePattern = "=dev-lang/python-*3.13*".parse().unwrap();
        assert_eq!(p_dot.to_string(), "=dev-lang/python-*3.13*");
        assert!(p_dot.matches_pkg(&"dev-lang/python-3.13.2-r1".parse().unwrap(), None, None));
        assert!(!p_dot.matches_pkg(&"dev-lang/python-3.12.9".parse().unwrap(), None, None));

        let p_hyph: PackagePattern = "=dev-lang/python-*3.13-r1*".parse().unwrap();
        assert_eq!(p_hyph.to_string(), "=dev-lang/python-*3.13-r1*");
        assert!(p_hyph.matches_pkg(&"dev-lang/python-3.13-r1".parse().unwrap(), None, None));
        assert!(!p_hyph.matches_pkg(&"dev-lang/python-3.13-r2".parse().unwrap(), None, None));

        // Versioned category/package globs.
        let p_kde: PackagePattern = ">=kde-plasma/*-6.0".parse().unwrap();
        assert_eq!(p_kde.to_string(), ">=kde-plasma/*-6.0");
        assert!(p_kde.matches_pkg(&"kde-plasma/kwin-6.2.4".parse().unwrap(), None, None));
        assert!(!p_kde.matches_pkg(&"kde-plasma/kwin-5.27.11".parse().unwrap(), None, None));
        assert!(!p_kde.matches_pkg(&"kde-apps/dolphin-24.08".parse().unwrap(), None, None));

        let p_qt: PackagePattern = "=dev-qt/*-6.8*::gentoo".parse().unwrap();
        assert_eq!(p_qt.to_string(), "=dev-qt/*-6.8*::gentoo");
        assert!(p_qt.matches_pkg(
            &"dev-qt/qtbase-6.8.1-r1".parse().unwrap(),
            None,
            Some("gentoo")
        ));
        assert!(!p_qt.matches_pkg(
            &"dev-qt/qtbase-6.80.0".parse().unwrap(),
            None,
            Some("gentoo")
        ));
        assert!(!p_qt.matches_pkg(
            &"dev-qt/qtbase-6.8.1".parse().unwrap(),
            None,
            Some("overlay")
        ));

        let p_kf: PackagePattern = "~kde-frameworks/*-6.5.0:6".parse().unwrap();
        assert_eq!(p_kf.to_string(), "~kde-frameworks/*-6.5.0:6");
        let s6: Slot = "6".parse().unwrap();
        assert!(p_kf.matches_pkg(
            &"kde-frameworks/kcoreaddons-6.5.0-r2".parse().unwrap(),
            Some(&s6),
            None
        ));
        assert!(!p_kf.matches_pkg(
            &"kde-frameworks/kcoreaddons-6.5.1".parse().unwrap(),
            Some(&s6),
            None
        ));

        let p_exact: PackagePattern = ">=dev-libs/openssl-3.0".parse().unwrap();
        assert_eq!(
            p_exact.cpn(),
            Some(&"dev-libs/openssl".parse::<Cpn>().unwrap())
        );

        for bad in [
            "**/*",
            "!cat/pkg",
            "!!cat/pkg",
            "!*/*",
            "~kde-frameworks/*-6.5.0-r1",
            "=dev-lang/python-**",
            "=dev-lang/python-*-foo*",
        ] {
            assert!(bad.parse::<PackagePattern>().is_err(), "{bad:?}");
        }

        // Hyphen-star package globs with `=ver*` must parse as EqGlob, not version_substring.
        let p_qt_dash: PackagePattern = "=dev-qt/qt-*-6.8*".parse().unwrap();
        assert_eq!(p_qt_dash.to_string(), "=dev-qt/qt-*-6.8*");
        assert!(p_qt_dash.matches_pkg(&"dev-qt/qt-base-6.8.1".parse().unwrap(), None, None));
        assert!(!p_qt_dash.matches_pkg(&"dev-qt/qt-base-6.80.0".parse().unwrap(), None, None));

        let p_qt_mid: PackagePattern = "=dev-qt/qt-*base-6.8*".parse().unwrap();
        assert_eq!(p_qt_mid.to_string(), "=dev-qt/qt-*base-6.8*");
        assert!(p_qt_mid.matches_pkg(&"dev-qt/qt-foo-base-6.8.1".parse().unwrap(), None, None));

        // Wildcard package combined with version substring still works.
        let p_both: PackagePattern = "=dev-lang/python-*-*3.13*".parse().unwrap();
        assert_eq!(p_both.to_string(), "=dev-lang/python-*-*3.13*");
        assert!(p_both.matches_pkg(&"dev-lang/python-exec-3.13.2".parse().unwrap(), None, None));
    }

    #[test]
    fn glob_match_edge_cases() {
        assert!(glob_match("", ""));
        assert!(!glob_match("", "a"));
        assert!(glob_match("*", ""));
        assert!(glob_match("**", "abc"));
        assert!(!glob_match("a*a", "a"));
        assert!(glob_match("a*a", "aa"));
        assert!(glob_match("*a*b*", "xxayybzz"));
        assert!(!glob_match("*a*b*", "xxbyyazz"));
        assert!(glob_match("dev-*", "dev-libs"));
        assert!(!glob_match("dev-*", "sys-libs"));
    }

    #[test]
    fn r2_mask2_pat1_atom1_parse_with_options_gates() {
        let cpv: Cpv = "app-misc/foo-1.0".parse().unwrap();
        let cpv_rev: Cpv = "app-misc/foo-1.0-r1".parse().unwrap();
        let slot: Slot = "0".parse().unwrap();

        // MASK-2: `=cat/pkg-ver-BUILD_ID` accepted when `allow_build_id = true`,
        // rejected by strict `DepAtom::from_str` / `validate_eapi`, and rejects leading zeros.
        let bid = PackagePattern::parse_with_options(
            "=app-misc/foo-1.0-2",
            PatternOptions::user_config(),
        )
        .unwrap();
        assert_eq!(bid.to_string(), "=app-misc/foo-1.0-2");
        assert!(bid.matches_pkg_with_build_id(&cpv, Some(&slot), Some("gentoo"), Some(2)));
        assert!(!bid.matches_pkg_with_build_id(&cpv, Some(&slot), Some("gentoo"), Some(1)));
        assert!(!bid.matches_pkg_with_build_id(&cpv, Some(&slot), Some("gentoo"), None));
        assert!(!bid.matches_pkg(&cpv, Some(&slot), Some("gentoo")));

        let bid_rev = PackagePattern::parse_with_options(
            "=app-misc/foo-1.0-r1-0:0::gentoo",
            PatternOptions::user_config(),
        )
        .unwrap();
        assert_eq!(bid_rev.to_string(), "=app-misc/foo-1.0-r1-0:0::gentoo");
        assert!(bid_rev.matches_pkg_with_build_id(&cpv_rev, Some(&slot), Some("gentoo"), Some(0)));
        assert!(!bid_rev.matches_pkg_with_build_id(&cpv_rev, Some(&slot), Some("gentoo"), Some(1)));
        if let PackagePattern::Exact(atom) = &bid {
            assert_eq!(atom.build_id, Some(2));
            assert!(atom.validate_eapi("8").is_err());
        } else {
            panic!("expected Exact atom");
        }
        for bad_bid in [
            "=app-misc/foo-1.0-02",
            "=app-misc/foo-1.0-00",
            ">=app-misc/foo-1.0-2",
            "~app-misc/foo-1.0-2",
            "=app-misc/foo-1.0-2*",
        ] {
            assert!(
                PackagePattern::parse_with_options(bad_bid, PatternOptions::user_config()).is_err(),
                "must reject {bad_bid:?}"
            );
        }
        assert!("=app-misc/foo-1.0-2".parse::<DepAtom>().is_err());

        // PAT-1: versioned wildcards rejected in `package.*` (`user_config`),
        // accepted in CLI `--exclude` (`cli_filter` / `FromStr`); `=cat/pkg-*sub*` stays allowed.
        for ver_wild in [
            ">=kde-plasma/*-6.0",
            "=dev-qt/*-6.8*",
            "~kde-frameworks/*-6.5.0",
            "=dev-qt/qt-*-6.8*",
        ] {
            assert!(
                PackagePattern::parse_with_options(ver_wild, PatternOptions::user_config())
                    .is_err(),
                "user_config must reject versioned wildcard {ver_wild:?}"
            );
            assert!(
                ver_wild.parse::<PackagePattern>().is_ok(),
                "cli_filter FromStr must still accept {ver_wild:?}"
            );
        }
        assert!(
            PackagePattern::parse_with_options(
                "=dev-lang/python-*3.13*",
                PatternOptions::user_config()
            )
            .is_ok()
        );

        // ATOM-1: `[use]` rejected when `allow_use = false`, accepted when `allow_use = true`.
        assert!(
            PackagePattern::parse_with_options(
                "app-misc/foo[ssl]",
                PatternOptions::user_config_no_use()
            )
            .is_err()
        );
        assert!(
            PackagePattern::parse_with_options("app-misc/foo[ssl]", PatternOptions::user_config())
                .is_ok()
        );

        // PROF-1: `allow_wildcard = false` / `allow_repo = false` gating.
        let strict = PatternOptions {
            allow_wildcard: false,
            allow_repo: false,
            allow_use: false,
            allow_build_id: false,
            allow_versioned_wildcard: false,
        };
        assert!(PackagePattern::parse_with_options("app-misc/foo", strict).is_ok());
        assert!(PackagePattern::parse_with_options("app-misc/*", strict).is_err());
        assert!(PackagePattern::parse_with_options("app-misc/foo::gentoo", strict).is_err());
        assert!(PackagePattern::parse_with_options("=app-misc/foo-1.0-2", strict).is_err());
    }
}
