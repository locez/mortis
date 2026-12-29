//! Package `SLOT` / sub-slot (`slot/subslot`) and dependency slot operators
//! (`:slot`, `:slot/subslot`, `:=`, `:*`, `:slot=`, `:slot/subslot=`) per PMS §7.2 & §8.2.6.3.

use std::fmt;
use std::str::FromStr;

use crate::ParseError;
use crate::cpv::valid_slot_name;

/// A package's declared `SLOT` metadata (`slot` or `slot/subslot`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Slot {
    /// Main slot name, e.g. `0` or `3.13`.
    pub slot: String,
    /// Optional explicit sub-slot name, e.g. `Some("75")` in `0/75`.
    pub subslot: Option<String>,
}

impl Slot {
    /// Effective sub-slot per PMS §7.2: the explicit sub-slot if present,
    /// otherwise the main slot name.
    pub fn effective_subslot(&self) -> &str {
        self.subslot.as_deref().unwrap_or(&self.slot)
    }

    /// Returns `true` if `self` and `other` have the same main slot and
    /// effective sub-slot per PMS §7.2 (so `0` and `0/0` are equivalent).
    pub fn same_effective(&self, other: &Self) -> bool {
        self.slot == other.slot && self.effective_subslot() == other.effective_subslot()
    }
}

impl FromStr for Slot {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = |reason| ParseError::new(s, reason);
        match s.split_once('/') {
            Some((slot, sub)) => {
                if !valid_slot_name(slot) {
                    return Err(err("invalid slot name"));
                }
                if !valid_slot_name(sub) {
                    return Err(err("invalid sub-slot name"));
                }
                Ok(Self {
                    slot: slot.to_owned(),
                    subslot: Some(sub.to_owned()),
                })
            }
            None => {
                if !valid_slot_name(s) {
                    return Err(err("invalid slot name"));
                }
                Ok(Self {
                    slot: s.to_owned(),
                    subslot: None,
                })
            }
        }
    }
}

impl fmt::Display for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.subslot {
            Some(sub) => write!(f, "{}/{}", self.slot, sub),
            None => f.write_str(&self.slot),
        }
    }
}

/// Slot dependency specification on a [`crate::DepAtom`] (without the leading `:`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SlotDep {
    /// `:slot` or `:slot/subslot` — match exact slot (and optional sub-slot).
    Exact(String, Option<String>),
    /// `:=` — match any slot and trigger rebuild on sub-slot change.
    Equal,
    /// `:*` — match any slot and ignore sub-slot changes.
    Star,
    /// `:slot=` — match specific slot and trigger rebuild on sub-slot change.
    SlotEqual(String),
    /// `:slot/subslot=` — bound slot/sub-slot recorded after build (e.g. VDB/binpkg).
    SlotSubslotEqual(String, String),
}

impl SlotDep {
    /// Main slot constrained by this dependency, if any.
    pub fn slot(&self) -> Option<&str> {
        match self {
            Self::Exact(s, _) | Self::SlotEqual(s) | Self::SlotSubslotEqual(s, _) => Some(s),
            Self::Equal | Self::Star => None,
        }
    }

    /// Sub-slot constrained by this dependency, if any.
    pub fn subslot(&self) -> Option<&str> {
        match self {
            Self::Exact(_, sub) => sub.as_deref(),
            Self::SlotSubslotEqual(_, sub) => Some(sub),
            Self::Equal | Self::Star | Self::SlotEqual(_) => None,
        }
    }

    /// `true` for any `=` slot operator (`:=`, `:slot=`, `:slot/subslot=`).
    pub fn is_slot_operator_equal(&self) -> bool {
        matches!(
            self,
            Self::Equal | Self::SlotEqual(_) | Self::SlotSubslotEqual(_, _)
        )
    }

    /// `true` for a built/bound slot operator (`:slot/subslot=`).
    pub fn is_built_slot_operator(&self) -> bool {
        matches!(self, Self::SlotSubslotEqual(_, _))
    }

    /// Returns `true` if `pkg_slot` satisfies this slot dependency.
    pub fn matches(&self, pkg_slot: &Slot) -> bool {
        match self {
            Self::Equal | Self::Star => true,
            Self::Exact(s, None) | Self::SlotEqual(s) => pkg_slot.slot == *s,
            Self::Exact(s, Some(sub)) | Self::SlotSubslotEqual(s, sub) => {
                pkg_slot.slot == *s && pkg_slot.effective_subslot() == sub
            }
        }
    }
}

impl FromStr for SlotDep {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = |reason| ParseError::new(s, reason);
        match s {
            "" => return Err(err("empty slot dependency")),
            "=" => return Ok(Self::Equal),
            "*" => return Ok(Self::Star),
            _ => {}
        }
        if let Some(rest) = s.strip_suffix('=') {
            let parsed: Slot = rest.parse().map_err(|_| err("invalid slot operator"))?;
            return Ok(match parsed.subslot {
                Some(sub) => Self::SlotSubslotEqual(parsed.slot, sub),
                None => Self::SlotEqual(parsed.slot),
            });
        }
        let parsed: Slot = s.parse().map_err(|_| err("invalid slot dependency"))?;
        Ok(Self::Exact(parsed.slot, parsed.subslot))
    }
}

impl fmt::Display for SlotDep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exact(s, None) => f.write_str(s),
            Self::Exact(s, Some(sub)) => write!(f, "{s}/{sub}"),
            Self::Equal => f.write_str("="),
            Self::Star => f.write_str("*"),
            Self::SlotEqual(s) => write!(f, "{s}="),
            Self::SlotSubslotEqual(s, sub) => write!(f, "{s}/{sub}="),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slot_parse_and_effective_subslot() {
        let s0: Slot = "0".parse().unwrap();
        assert_eq!(s0.slot, "0");
        assert_eq!(s0.subslot, None);
        assert_eq!(s0.effective_subslot(), "0");
        assert_eq!(s0.to_string(), "0");

        let s1: Slot = "0/75.1".parse().unwrap();
        assert_eq!(s1.slot, "0");
        assert_eq!(s1.subslot.as_deref(), Some("75.1"));
        assert_eq!(s1.effective_subslot(), "75.1");
        assert_eq!(s1.to_string(), "0/75.1");

        for bad in ["", "-0", ".0", "+0", "0/", "/0", "0/1/2", "0=1"] {
            assert!(bad.parse::<Slot>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn slot_same_effective_treats_implicit_and_explicit_subslot_equal() {
        let s0: Slot = "0".parse().unwrap();
        let s00: Slot = "0/0".parse().unwrap();
        let s01: Slot = "0/1".parse().unwrap();
        let s02: Slot = "0/2".parse().unwrap();
        let s1: Slot = "1".parse().unwrap();
        let s11: Slot = "1/1".parse().unwrap();

        assert_ne!(s0, s00);
        assert!(s0.same_effective(&s00));
        assert!(s00.same_effective(&s0));
        assert!(s1.same_effective(&s11));
        assert!(!s0.same_effective(&s01));
        assert!(!s00.same_effective(&s01));
        assert!(!s01.same_effective(&s02));
        assert!(!s01.same_effective(&s11));
    }

    #[test]
    fn slot_dep_parse_display_and_match() {
        let s_plain: Slot = "0".parse().unwrap();
        let s_sub: Slot = "0/75".parse().unwrap();
        let s_other: Slot = "0/76".parse().unwrap();
        let s_two: Slot = "2/2".parse().unwrap();

        let cases = [
            ("0", SlotDep::Exact("0".into(), None)),
            ("0/75", SlotDep::Exact("0".into(), Some("75".into()))),
            ("=", SlotDep::Equal),
            ("*", SlotDep::Star),
            ("0=", SlotDep::SlotEqual("0".into())),
            ("0/75=", SlotDep::SlotSubslotEqual("0".into(), "75".into())),
        ];
        for (raw, expected) in cases {
            let parsed: SlotDep = raw.parse().unwrap();
            assert_eq!(parsed, expected);
            assert_eq!(parsed.to_string(), raw);
        }

        assert!(SlotDep::Star.matches(&s_two));
        assert!(SlotDep::Equal.matches(&s_sub));
        assert!(SlotDep::Exact("0".into(), None).matches(&s_sub));
        assert!(!SlotDep::Exact("0".into(), None).matches(&s_two));
        assert!(SlotDep::Exact("0".into(), Some("0".into())).matches(&s_plain));
        assert!(SlotDep::SlotSubslotEqual("0".into(), "75".into()).matches(&s_sub));
        assert!(!SlotDep::SlotSubslotEqual("0".into(), "75".into()).matches(&s_other));

        for bad in ["", "0*", "0/1*", "==", "*=", "0/1/2=", "/0=", "0/="] {
            assert!(bad.parse::<SlotDep>().is_err(), "{bad:?}");
        }
    }
}
