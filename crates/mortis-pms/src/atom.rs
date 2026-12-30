//! PMS package dependency atoms (`DepAtom`) and USE dependencies (`UseDep`).

use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

use crate::cpv::{valid_repo_name, valid_use_flag};
use crate::version::parse_build_id;
use crate::{Cpn, Cpv, ParseError, Slot, SlotDep, Version};

/// Blocker strength prefix on a [`DepAtom`] (PMS §8.2.6.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum Blocker {
    /// Normal (non-blocking) dependency atom.
    #[default]
    None,
    /// Soft blocker (`!`): packages may temporarily overlap during replacement.
    Soft,
    /// Hard blocker (`!!`): packages may never be installed simultaneously.
    Hard,
}

impl Blocker {
    /// Returns `true` if this is a soft or hard blocker.
    pub fn is_blocker(self) -> bool {
        !matches!(self, Self::None)
    }
}

/// Version comparison operator on a [`DepAtom`] (PMS §8.3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum VerOp {
    /// `<`
    Lt,
    /// `<=`
    Le,
    /// `=`
    Eq,
    /// `=...*` version prefix glob
    EqGlob,
    /// `~` any revision of the base version
    Tilde,
    /// `>=`
    Ge,
    /// `>`
    Gt,
}

/// Kind of USE flag constraint inside `[...]` on a [`DepAtom`] (PMS §8.2.6.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum UseDepKind {
    /// `flag` — target must have `flag` enabled.
    Enabled,
    /// `-flag` — target must have `flag` disabled.
    Disabled,
    /// `flag?` — if parent has `flag` enabled, target must have it enabled.
    CondEnabled,
    /// `!flag?` — if parent has `flag` disabled, target must have it disabled.
    CondDisabled,
    /// `flag=` — target state must match parent state.
    Equal,
    /// `!flag=` — target state must be opposite to parent state.
    NotEqual,
}

/// A single USE dependency entry inside `[...]` (PMS §8.2.6.4).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UseDep {
    /// USE flag name.
    pub flag: String,
    /// Constraint kind.
    pub kind: UseDepKind,
    /// Optional missing-flag default: `Some(true)` for `(+)`, `Some(false)` for `(-)`.
    pub default: Option<bool>,
}

impl UseDep {
    /// Returns `true` if this USE dependency depends on the parent package's USE state.
    pub fn is_conditional(&self) -> bool {
        matches!(
            self.kind,
            UseDepKind::CondEnabled
                | UseDepKind::CondDisabled
                | UseDepKind::Equal
                | UseDepKind::NotEqual
        )
    }

    /// Evaluates the required target flag state given the parent's flag state.
    /// Returns `None` when a conditional (`flag?` / `!flag?`) imposes no constraint.
    pub fn required_state(&self, parent_enabled: bool) -> Option<bool> {
        match self.kind {
            UseDepKind::Enabled => Some(true),
            UseDepKind::Disabled => Some(false),
            UseDepKind::CondEnabled => parent_enabled.then_some(true),
            UseDepKind::CondDisabled => (!parent_enabled).then_some(false),
            UseDepKind::Equal => Some(parent_enabled),
            UseDepKind::NotEqual => Some(!parent_enabled),
        }
    }

    /// Evaluates PMS §8.2.6.4 USE dependency satisfaction against a candidate target.
    ///
    /// When `target_in_iuse` is `false`:
    /// - If `self.default` is `None`, the target never matches (even if a conditional
    ///   evaluates to no constraint, matching Portage `match_from_list`).
    /// - If `self.default` is `Some(def)`, the missing flag assumes `def`.
    pub fn matches_target(
        &self,
        parent_enabled: bool,
        target_in_iuse: bool,
        target_enabled: bool,
    ) -> bool {
        let effective = if target_in_iuse {
            target_enabled
        } else {
            let Some(def) = self.default else {
                return false;
            };
            def
        };
        self.required_state(parent_enabled)
            .is_none_or(|req| effective == req)
    }
}

impl FromStr for UseDep {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = |reason| ParseError::new(s, reason);
        let (prefix, rest) = match s.as_bytes().first() {
            Some(b'!') => (Some(b'!'), &s[1..]),
            Some(b'-') => (Some(b'-'), &s[1..]),
            _ => (None, s),
        };
        let (suffix, rest) = match rest.as_bytes().last() {
            Some(b'?') => (Some(b'?'), &rest[..rest.len() - 1]),
            Some(b'=') => (Some(b'='), &rest[..rest.len() - 1]),
            _ => (None, rest),
        };
        let kind = match (prefix, suffix) {
            (None, None) => UseDepKind::Enabled,
            (Some(b'-'), None) => UseDepKind::Disabled,
            (None, Some(b'?')) => UseDepKind::CondEnabled,
            (Some(b'!'), Some(b'?')) => UseDepKind::CondDisabled,
            (None, Some(b'=')) => UseDepKind::Equal,
            (Some(b'!'), Some(b'=')) => UseDepKind::NotEqual,
            _ => return Err(err("invalid USE dependency operator combination")),
        };
        let (flag, default) = if let Some(f) = rest.strip_suffix("(+)") {
            (f, Some(true))
        } else if let Some(f) = rest.strip_suffix("(-)") {
            (f, Some(false))
        } else {
            (rest, None)
        };
        if !valid_use_flag(flag) {
            return Err(err("invalid USE flag in USE dependency"));
        }
        Ok(Self {
            flag: flag.to_owned(),
            kind,
            default,
        })
    }
}

impl fmt::Display for UseDep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.kind {
            UseDepKind::Disabled => f.write_str("-")?,
            UseDepKind::CondDisabled | UseDepKind::NotEqual => f.write_str("!")?,
            UseDepKind::Enabled | UseDepKind::CondEnabled | UseDepKind::Equal => {}
        }
        f.write_str(&self.flag)?;
        match self.default {
            Some(true) => f.write_str("(+)")?,
            Some(false) => f.write_str("(-)")?,
            None => {}
        }
        match self.kind {
            UseDepKind::CondEnabled | UseDepKind::CondDisabled => f.write_str("?")?,
            UseDepKind::Equal | UseDepKind::NotEqual => f.write_str("=")?,
            UseDepKind::Enabled | UseDepKind::Disabled => {}
        }
        Ok(())
    }
}

/// A parsed Portage/PMS package dependency atom.
///
/// Grammar: `[!!|!] [op] cat/pkg[-ver[*]] [:slot[/subslot][=|*]] [::repo] [[use_deps]]`.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DepAtom {
    /// Blocker prefix (`None`, `Soft` `!`, `Hard` `!!`).
    pub blocker: Blocker,
    /// Version comparison operator (`Some` iff `version` is `Some`).
    pub op: Option<VerOp>,
    /// Unversioned `category/package` target.
    pub cpn: Cpn,
    /// Target version (`Some` iff `op` is `Some`).
    pub version: Option<Version>,
    /// Optional multi-instance binary package build ID (`=cat/pkg-ver-BUILD_ID`).
    pub build_id: Option<u64>,
    /// Optional slot / slot-operator constraint.
    pub slot: Option<SlotDep>,
    /// Optional repository constraint (`::repo`).
    pub repo: Option<String>,
    /// Optional USE dependency constraints (`[...]`).
    pub use_deps: Vec<UseDep>,
}

impl DepAtom {
    /// Returns `true` if `cpv` matches this atom's category, package, and version constraint.
    pub fn matches_cpv(&self, cpv: &Cpv) -> bool {
        if self.cpn.category != cpv.category || self.cpn.package != cpv.package {
            return false;
        }
        match (self.op, &self.version) {
            (None, None) => true,
            (Some(op), Some(v)) => matches_ver_op(op, v, &cpv.version),
            _ => false,
        }
    }

    /// Returns `true` if `slot` satisfies this atom's slot constraint (if any).
    pub fn matches_slot(&self, slot: &Slot) -> bool {
        self.slot.as_ref().is_none_or(|sd| sd.matches(slot))
    }

    /// Returns `true` if `repo` satisfies this atom's `::repo` constraint (if any).
    pub fn matches_repo(&self, repo: Option<&str>) -> bool {
        match (&self.repo, repo) {
            (Some(want), Some(have)) => want == have,
            (Some(_), None) => false,
            (None, _) => true,
        }
    }

    /// Returns `true` if a package with `(cpv, slot, repo)` matches this atom
    /// (ignoring blocker prefix and USE dependencies; requires `build_id` to
    /// be unset on this atom).
    ///
    /// If this atom requires a specific slot and `slot` is `None`, returns `false`.
    pub fn matches_pkg(&self, cpv: &Cpv, slot: Option<&Slot>, repo: Option<&str>) -> bool {
        self.matches_pkg_with_build_id(cpv, slot, repo, None)
    }

    /// Returns `true` if a package with `(cpv, slot, repo, build_id)` matches
    /// this atom (ignoring blocker prefix and USE dependencies).
    ///
    /// When `self.build_id` is `Some(want)`, matches only when `build_id == Some(want)`.
    pub fn matches_pkg_with_build_id(
        &self,
        cpv: &Cpv,
        slot: Option<&Slot>,
        repo: Option<&str>,
        build_id: Option<u64>,
    ) -> bool {
        self.matches_cpv(cpv)
            && self.matches_repo(repo)
            && matches_slot_opt(self.slot.as_ref(), slot)
            && self.build_id.is_none_or(|want| build_id == Some(want))
    }

    /// Validates that this atom uses only PMS syntax permitted in `eapi` (0–9).
    ///
    /// Rejects unsupported EAPI strings, `::repo` repository atoms (Portage
    /// config extension, disallowed in ebuild `*DEPEND`), and syntax gated on
    /// newer EAPIs (`:slot` >= 1, `!!` / `[use]` >= 2, `(+)`/`(-)` >= 4,
    /// sub-slots / slot operators >= 5).
    pub fn validate_eapi(&self, eapi: &str) -> Result<(), ParseError> {
        let ver = parse_eapi_version(eapi)?;
        self.validate_eapi_num(ver)
    }

    pub(crate) fn validate_eapi_num(&self, ver: u32) -> Result<(), ParseError> {
        let err = |reason| ParseError::new(self.to_string(), reason);
        if self.repo.is_some() {
            return Err(err(
                "repository atoms are not allowed in ebuild dependencies",
            ));
        }
        if self.build_id.is_some() {
            return Err(err("build-id atoms are not allowed in ebuild dependencies"));
        }
        if self.blocker == Blocker::Hard && ver < 2 {
            return Err(err("hard blockers require EAPI 2 or newer"));
        }
        if let Some(slot) = &self.slot {
            if ver < 1 {
                return Err(err("slot dependencies require EAPI 1 or newer"));
            }
            if ver < 5
                && (slot.subslot().is_some()
                    || slot.is_slot_operator_equal()
                    || matches!(slot, SlotDep::Star))
            {
                return Err(err(
                    "sub-slot dependencies and slot operators require EAPI 5 or newer",
                ));
            }
        }
        if !self.use_deps.is_empty() {
            if ver < 2 {
                return Err(err("USE dependencies require EAPI 2 or newer"));
            }
            if ver < 4 && self.use_deps.iter().any(|u| u.default.is_some()) {
                return Err(err("USE dependency defaults require EAPI 4 or newer"));
            }
        }
        Ok(())
    }
}

pub(crate) fn parse_eapi_version(eapi: &str) -> Result<u32, ParseError> {
    match eapi.trim_ascii() {
        "0" => Ok(0),
        "1" => Ok(1),
        "2" => Ok(2),
        "3" => Ok(3),
        "4" => Ok(4),
        "5" => Ok(5),
        "6" => Ok(6),
        "7" => Ok(7),
        "8" => Ok(8),
        "9" => Ok(9),
        _ => Err(ParseError::new(eapi, "unsupported EAPI")),
    }
}

pub(crate) fn matches_ver_op(op: VerOp, target: &Version, candidate: &Version) -> bool {
    match op {
        VerOp::Lt => candidate < target,
        VerOp::Le => candidate <= target,
        VerOp::Eq => candidate == target,
        VerOp::Ge => candidate >= target,
        VerOp::Gt => candidate > target,
        VerOp::Tilde => candidate.matches_tilde(target),
        VerOp::EqGlob => candidate.matches_glob(target),
    }
}

pub(crate) fn matches_slot_opt(dep: Option<&SlotDep>, slot: Option<&Slot>) -> bool {
    match (dep, slot) {
        (None, _) | (Some(SlotDep::Star | SlotDep::Equal), None) => true,
        (Some(sd), Some(s)) => sd.matches(s),
        (Some(_), None) => false,
    }
}

fn parse_use_block(s: &str, full: &str) -> Result<Vec<UseDep>, ParseError> {
    let err = |reason| ParseError::new(full, reason);
    let inner = s
        .strip_prefix('[')
        .and_then(|r| r.strip_suffix(']'))
        .ok_or(err("unclosed USE dependency bracket"))?;
    if inner.is_empty() || inner.contains('[') || inner.contains(']') {
        return Err(err("malformed USE dependency list"));
    }
    let mut deps = Vec::new();
    // Portage rejects conflicting missing-flag defaults for the same flag within one `[...]`.
    let mut seen_defaults: HashMap<String, Option<bool>> = HashMap::new();
    for item in inner.split(',') {
        let ud: UseDep = item.parse().map_err(|_| err("invalid USE dependency"))?;
        if let Some(&prev) = seen_defaults.get(&ud.flag) {
            if prev != ud.default {
                return Err(err("conflicting USE dependency defaults for same flag"));
            }
        } else {
            seen_defaults.insert(ud.flag.clone(), ud.default);
        }
        deps.push(ud);
    }
    Ok(deps)
}

pub(crate) fn split_slot_and_repo<'a>(
    s: &'a str,
    full: &str,
) -> Result<(&'a str, Option<SlotDep>, Option<String>), ParseError> {
    let err = |reason| ParseError::new(full, reason);
    let (before_repo, repo) = match s.split_once("::") {
        Some((head, r)) => {
            if !valid_repo_name(r) {
                return Err(err("invalid repository name"));
            }
            (head, Some(r.to_owned()))
        }
        None => (s, None),
    };
    let (core, slot) = match before_repo.split_once(':') {
        Some((head, sl)) => {
            let sd: SlotDep = sl.parse().map_err(|_| err("invalid slot dependency"))?;
            (head, Some(sd))
        }
        None => (before_repo, None),
    };
    Ok((core, slot, repo))
}

pub(crate) fn parse_dep_atom(s: &str, allow_build_id: bool) -> Result<DepAtom, ParseError> {
    let err = |reason| ParseError::new(s, reason);
    let (blocker, rest) = if let Some(r) = s.strip_prefix("!!") {
        (Blocker::Hard, r)
    } else if let Some(r) = s.strip_prefix('!') {
        (Blocker::Soft, r)
    } else {
        (Blocker::None, s)
    };

    let (mut op, rest) = if let Some(r) = rest.strip_prefix(">=") {
        (Some(VerOp::Ge), r)
    } else if let Some(r) = rest.strip_prefix("<=") {
        (Some(VerOp::Le), r)
    } else if let Some(r) = rest.strip_prefix('>') {
        (Some(VerOp::Gt), r)
    } else if let Some(r) = rest.strip_prefix('<') {
        (Some(VerOp::Lt), r)
    } else if let Some(r) = rest.strip_prefix('=') {
        (Some(VerOp::Eq), r)
    } else if let Some(r) = rest.strip_prefix('~') {
        (Some(VerOp::Tilde), r)
    } else {
        (None, rest)
    };

    let (before_use, use_deps) = match rest.find('[') {
        Some(idx) => (&rest[..idx], parse_use_block(&rest[idx..], s)?),
        None => {
            if rest.contains(']') {
                return Err(err("stray closing bracket"));
            }
            (rest, Vec::new())
        }
    };

    let (mut core, slot, repo) = split_slot_and_repo(before_use, s)?;

    // Portage 3.0.83 (`portage.dep.Atom` / `use_reduce` in EAPI 5-8) accepts
    // slot operators (`:*`, `:=`, `:slot=`, `:slot/subslot=`) on blocker atoms,
    // and live `::gentoo` ebuilds rely on `!<...:*`.

    if op == Some(VerOp::Eq)
        && let Some(stripped) = core.strip_suffix('*')
    {
        op = Some(VerOp::EqGlob);
        core = stripped;
    }

    let (cpn, version, build_id) = if op.is_some() {
        if let Ok(cpv) = core.parse::<Cpv>() {
            // PMS §8.3.1: `~` operator forbids an explicit `-rN` revision.
            if op == Some(VerOp::Tilde) && cpv.version.revision().is_some() {
                return Err(err("tilde operator forbids a revision"));
            }
            (cpv.cpn(), Some(cpv.version), None)
        } else if allow_build_id
            && op == Some(VerOp::Eq)
            && let Some((prefix, bid_str)) = core.rsplit_once('-')
            && let Some(bid) = parse_build_id(bid_str)
            && let Ok(cpv) = prefix.parse::<Cpv>()
        {
            (cpv.cpn(), Some(cpv.version), Some(bid))
        } else {
            return Err(err(
                "versioned atom requires valid category/package-version",
            ));
        }
    } else {
        let cpn: Cpn = core
            .parse()
            .map_err(|_| err("unversioned atom requires valid category/package"))?;
        (cpn, None, None)
    };

    Ok(DepAtom {
        blocker,
        op,
        cpn,
        version,
        build_id,
        slot,
        repo,
        use_deps,
    })
}

impl FromStr for DepAtom {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        parse_dep_atom(s, false)
    }
}

impl fmt::Display for DepAtom {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.blocker {
            Blocker::None => {}
            Blocker::Soft => f.write_str("!")?,
            Blocker::Hard => f.write_str("!!")?,
        }
        match self.op {
            None => {}
            Some(VerOp::Lt) => f.write_str("<")?,
            Some(VerOp::Le) => f.write_str("<=")?,
            Some(VerOp::Eq | VerOp::EqGlob) => f.write_str("=")?,
            Some(VerOp::Tilde) => f.write_str("~")?,
            Some(VerOp::Ge) => f.write_str(">=")?,
            Some(VerOp::Gt) => f.write_str(">")?,
        }
        write!(f, "{}", self.cpn)?;
        if let Some(ver) = &self.version {
            write!(f, "-{ver}")?;
            if let Some(bid) = self.build_id {
                write!(f, "-{bid}")?;
            }
            if self.op == Some(VerOp::EqGlob) {
                f.write_str("*")?;
            }
        }
        if let Some(slot) = &self.slot {
            write!(f, ":{slot}")?;
        }
        if let Some(repo) = &self.repo {
            write!(f, "::{repo}")?;
        }
        if !self.use_deps.is_empty() {
            f.write_str("[")?;
            for (i, ud) in self.use_deps.iter().enumerate() {
                if i > 0 {
                    f.write_str(",")?;
                }
                write!(f, "{ud}")?;
            }
            f.write_str("]")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_dep_atom_roundtrip() {
        let samples = [
            "dev-libs/openssl",
            "dev-libs/openssl:0/3=",
            "dev-libs/openssl:=",
            "dev-libs/openssl:*",
            "dev-libs/openssl:0=",
            ">=dev-libs/openssl-3.0.0:0/3=::gentoo[ssl(+),-static-libs(-),abi_x86_64?,!minimal?,threads=,!foo=]",
            "=dev-lang/python-3.13*",
            "~app-foo/bar-1.0",
            "!app-misc/foo",
            "!!<sys-libs/glibc-2.34",
            "cat/pkg::my-overlay",
        ];
        for s in samples {
            let atom: DepAtom = s.parse().unwrap_or_else(|e| panic!("{s}: {e}"));
            assert_eq!(atom.to_string(), s);
        }
    }

    #[test]
    fn rejects_invalid_atoms() {
        for bad in [
            "",
            "cat/pkg-1.0",
            "!cat/pkg-1.0",
            "!!!cat/pkg",
            ">=cat/pkg",
            "cat/pkg:0*",
            "cat/pkg:0/1*",
            "cat/pkg:",
            "cat/pkg::",
            "cat/pkg:::repo",
            "cat/pkg[]",
            "cat/pkg[foo,]",
            "cat/pkg[foo(+),foo]",
            "cat/pkg[foo(+),foo(-)]",
            "cat/pkg[-foo?]",
            "cat/pkg[!foo]",
            "cat/pkg[foo][bar]",
            "*/*",
            "~cat/pkg-1.0-r1",
            "~cat/pkg-1.0-r0",
        ] {
            assert!(bad.parse::<DepAtom>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn accepts_blocker_slot_operators_for_portage_parity() {
        for raw in [
            "!cat/pkg:*",
            "!!cat/pkg:*",
            "!<kde-plasma/kde-cli-tools-6.1.4-r2:*[kdesu(+)]",
            "!cat/pkg:=",
            "!cat/pkg:0=",
            "!cat/pkg:0/1=",
            "!cat/pkg:0",
            "!!cat/pkg:0/1",
        ] {
            let atom: DepAtom = raw.parse().unwrap_or_else(|e| panic!("{raw}: {e}"));
            assert!(atom.blocker.is_blocker(), "{raw}");
            assert_eq!(atom.to_string(), raw);
        }

        let cpv: Cpv = "cat/pkg-1.0".parse().unwrap();
        let s0: Slot = "0".parse().unwrap();
        let s6: Slot = "6/6.1".parse().unwrap();
        for raw in ["!cat/pkg:*", "!cat/pkg:="] {
            let atom: DepAtom = raw.parse().unwrap();
            assert!(atom.matches_pkg(&cpv, Some(&s0), None), "{raw} vs 0");
            assert!(atom.matches_pkg(&cpv, Some(&s6), None), "{raw} vs 6/6.1");
            assert!(atom.matches_pkg(&cpv, None, None), "{raw} vs None");
        }

        let kde_blocker: DepAtom = "!<kde-plasma/kde-cli-tools-6.1.4-r2:*[kdesu(+)]"
            .parse()
            .unwrap();
        let old_kde: Cpv = "kde-plasma/kde-cli-tools-6.1.4-r1".parse().unwrap();
        let new_kde: Cpv = "kde-plasma/kde-cli-tools-6.1.4-r2".parse().unwrap();
        assert!(kde_blocker.matches_pkg(&old_kde, Some(&s6), Some("gentoo")));
        assert!(kde_blocker.matches_pkg(&old_kde, Some(&s0), Some("gentoo")));
        assert!(kde_blocker.matches_pkg(&old_kde, None, Some("gentoo")));
        assert!(!kde_blocker.matches_pkg(&new_kde, Some(&s6), Some("gentoo")));
    }

    #[test]
    fn matches_cpv_slot_and_repo() {
        let py3130: Cpv = "dev-lang/python-3.13.0-r1".parse().unwrap();
        let py3130_big: Cpv = "dev-lang/python-3.130".parse().unwrap();
        let glob: DepAtom = "=dev-lang/python-3.13*".parse().unwrap();
        assert!(glob.matches_cpv(&py3130));
        assert!(!glob.matches_cpv(&py3130_big));

        let tilde: DepAtom = "~app-foo/bar-1.0".parse().unwrap();
        assert!(tilde.matches_cpv(&"app-foo/bar-1.0".parse().unwrap()));
        assert!(tilde.matches_cpv(&"app-foo/bar-1.0-r0".parse().unwrap()));
        assert!(tilde.matches_cpv(&"app-foo/bar-1.0-r9".parse().unwrap()));
        assert!(!tilde.matches_cpv(&"app-foo/bar-1.0.1".parse().unwrap()));

        let atom: DepAtom = ">=dev-libs/openssl-3.0:0/3=::gentoo".parse().unwrap();
        let s3: Slot = "0/3".parse().unwrap();
        let s1: Slot = "0/1".parse().unwrap();
        let cpv: Cpv = "dev-libs/openssl-3.4.0".parse().unwrap();
        assert!(atom.matches_pkg(&cpv, Some(&s3), Some("gentoo")));
        assert!(!atom.matches_pkg(&cpv, Some(&s1), Some("gentoo")));
        assert!(!atom.matches_pkg(&cpv, Some(&s3), Some("overlay")));
        assert!(!atom.matches_pkg(&cpv, None, Some("gentoo")));
    }

    #[test]
    fn use_dep_matches_target_per_pms() {
        let req_en: UseDep = "ssl".parse().unwrap();
        assert!(req_en.matches_target(false, true, true));
        assert!(!req_en.matches_target(false, true, false));
        assert!(!req_en.matches_target(false, false, false));

        let cond_no_def: UseDep = "ssl?".parse().unwrap();
        // Missing from target IUSE without default fails even when parent flag is off!
        assert!(!cond_no_def.matches_target(false, false, false));
        assert!(cond_no_def.matches_target(false, true, false));
        assert!(cond_no_def.matches_target(true, true, true));
        assert!(!cond_no_def.matches_target(true, true, false));

        let cond_def: UseDep = "ssl(-)?".parse().unwrap();
        assert!(cond_def.matches_target(false, false, false));
        assert!(!cond_def.matches_target(true, false, false));

        let neg_def: UseDep = "-y(+)".parse().unwrap();
        assert!(neg_def.matches_target(false, true, false));
        assert!(!neg_def.matches_target(false, false, false));
    }

    #[test]
    fn dep_atom_validate_eapi_gates_pms_capabilities() {
        let plain: DepAtom = ">=dev-libs/foo-1.0".parse().unwrap();
        let slot: DepAtom = "dev-libs/foo:0".parse().unwrap();
        let hard: DepAtom = "!!dev-libs/foo".parse().unwrap();
        let use_dep: DepAtom = "dev-libs/foo[ssl]".parse().unwrap();
        let use_def: DepAtom = "dev-libs/foo[ssl(+)]".parse().unwrap();
        let subslot: DepAtom = "dev-libs/foo:0/1".parse().unwrap();
        let slot_eq: DepAtom = "dev-libs/foo:=".parse().unwrap();
        let slot_star: DepAtom = "dev-libs/foo:*".parse().unwrap();
        let repo_atom: DepAtom = "dev-libs/foo::gentoo".parse().unwrap();

        assert!(plain.validate_eapi("0").is_ok());
        assert!(plain.validate_eapi("8").is_ok());
        assert!(plain.validate_eapi(" 8\n").is_ok());
        assert!(plain.validate_eapi("9").is_ok());
        for bad_eapi in [
            "",
            "00",
            "08",
            "0000000008",
            "\u{00a0}8",
            "\u{2003}8\u{2003}",
            "10",
            "foo",
            "-1",
            "8-r1",
        ] {
            assert!(plain.validate_eapi(bad_eapi).is_err(), "{bad_eapi:?}");
        }

        assert!(slot.validate_eapi("0").is_err());
        assert!(slot.validate_eapi("1").is_ok());

        assert!(hard.validate_eapi("1").is_err());
        assert!(hard.validate_eapi("2").is_ok());

        assert!(use_dep.validate_eapi("1").is_err());
        assert!(use_dep.validate_eapi("2").is_ok());

        assert!(use_def.validate_eapi("3").is_err());
        assert!(use_def.validate_eapi("4").is_ok());

        for s in [&subslot, &slot_eq, &slot_star] {
            assert!(s.validate_eapi("4").is_err(), "{s}");
            assert!(s.validate_eapi("5").is_ok(), "{s}");
        }

        assert!(repo_atom.validate_eapi("8").is_err());
        assert!(repo_atom.validate_eapi("0").is_err());
    }
}
