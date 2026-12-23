//! PMS `KEYWORDS` and `IUSE` token types (PMS §7.2).

use std::fmt;
use std::str::FromStr;

use crate::ParseError;
use crate::cpv::{valid_keyword_arch, valid_use_flag};

/// A single Portage keyword entry (`KEYWORDS`, `ACCEPT_KEYWORDS`, `package.accept_keywords`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Keyword {
    /// Stable architecture keyword, e.g. `amd64`, `arm64`, `amd64-linux`.
    Stable(String),
    /// Testing architecture keyword, e.g. `~amd64`.
    Testing(String),
    /// Masked/unsupported architecture keyword, e.g. `-sparc`, `-x86`.
    Masked(String),
    /// `*` — any stable keyword.
    AllStable,
    /// `~*` — any testing keyword.
    AllTesting,
    /// `**` — any keyword, including packages with empty `KEYWORDS`.
    All,
    /// `-*` — package does not work on unlisted architectures / resets `ACCEPT_KEYWORDS`.
    Reset,
}

impl FromStr for Keyword {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = |reason| ParseError::new(s, reason);
        match s {
            "*" => return Ok(Self::AllStable),
            "~*" => return Ok(Self::AllTesting),
            "**" => return Ok(Self::All),
            "-*" => return Ok(Self::Reset),
            _ => {}
        }
        if let Some(arch) = s.strip_prefix('~') {
            if !valid_keyword_arch(arch) {
                return Err(err("invalid testing keyword arch"));
            }
            return Ok(Self::Testing(arch.to_owned()));
        }
        if let Some(arch) = s.strip_prefix('-') {
            if !valid_keyword_arch(arch) {
                return Err(err("invalid masked keyword arch"));
            }
            return Ok(Self::Masked(arch.to_owned()));
        }
        if !valid_keyword_arch(s) {
            return Err(err("invalid keyword arch"));
        }
        Ok(Self::Stable(s.to_owned()))
    }
}

impl fmt::Display for Keyword {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Stable(arch) => f.write_str(arch),
            Self::Testing(arch) => write!(f, "~{arch}"),
            Self::Masked(arch) => write!(f, "-{arch}"),
            Self::AllStable => f.write_str("*"),
            Self::AllTesting => f.write_str("~*"),
            Self::All => f.write_str("**"),
            Self::Reset => f.write_str("-*"),
        }
    }
}

/// Parses a whitespace-separated `KEYWORDS` or `ACCEPT_KEYWORDS` string.
pub fn parse_keywords(input: &str) -> Result<Vec<Keyword>, ParseError> {
    input.split_ascii_whitespace().map(str::parse).collect()
}

/// A single `IUSE` entry with optional `+`/`-` EAPI 1+ default (PMS §7.2).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IuseEntry {
    /// USE flag name.
    pub flag: String,
    /// Optional default state: `Some(true)` for `+flag`, `Some(false)` for `-flag`.
    pub default: Option<bool>,
}

impl FromStr for IuseEntry {
    type Err = ParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let (default, flag) = if let Some(f) = s.strip_prefix('+') {
            (Some(true), f)
        } else if let Some(f) = s.strip_prefix('-') {
            (Some(false), f)
        } else {
            (None, s)
        };
        if !valid_use_flag(flag) {
            return Err(ParseError::new(s, "invalid IUSE flag"));
        }
        Ok(Self {
            flag: flag.to_owned(),
            default,
        })
    }
}

impl fmt::Display for IuseEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.default {
            Some(true) => write!(f, "+{}", self.flag),
            Some(false) => write!(f, "-{}", self.flag),
            None => f.write_str(&self.flag),
        }
    }
}

/// Parses a whitespace-separated `IUSE` string.
pub fn parse_iuse(input: &str) -> Result<Vec<IuseEntry>, ParseError> {
    input.split_ascii_whitespace().map(str::parse).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keywords_roundtrip_and_rejects_bad() {
        let kws = parse_keywords("-* amd64 ~arm64 -sparc amd64-linux * ~* **").unwrap();
        assert_eq!(
            kws,
            vec![
                Keyword::Reset,
                Keyword::Stable("amd64".into()),
                Keyword::Testing("arm64".into()),
                Keyword::Masked("sparc".into()),
                Keyword::Stable("amd64-linux".into()),
                Keyword::AllStable,
                Keyword::AllTesting,
                Keyword::All,
            ]
        );
        let rendered: Vec<String> = kws.iter().map(ToString::to_string).collect();
        assert_eq!(
            rendered.join(" "),
            "-* amd64 ~arm64 -sparc amd64-linux * ~* **"
        );
        for bad in ["~", "-", "~~amd64", "--amd64", "-~amd64", "~-amd64", "***"] {
            assert!(bad.parse::<Keyword>().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn iuse_roundtrip_and_rejects_bad() {
        let entries =
            parse_iuse("+ssl -debug wayland python_targets_python3_13 abi_x86_64").unwrap();
        assert_eq!(entries.len(), 5);
        assert_eq!(
            entries[0],
            IuseEntry {
                flag: "ssl".into(),
                default: Some(true)
            }
        );
        assert_eq!(
            entries[1],
            IuseEntry {
                flag: "debug".into(),
                default: Some(false)
            }
        );
        assert_eq!(
            entries[2],
            IuseEntry {
                flag: "wayland".into(),
                default: None
            }
        );
        let rendered: Vec<String> = entries.iter().map(ToString::to_string).collect();
        assert_eq!(
            rendered.join(" "),
            "+ssl -debug wayland python_targets_python3_13 abi_x86_64"
        );
        for bad in ["", "+", "-", "++ssl", "+-ssl", "_bad", "bad!"] {
            assert!(bad.parse::<IuseEntry>().is_err(), "{bad:?}");
        }
    }
}
