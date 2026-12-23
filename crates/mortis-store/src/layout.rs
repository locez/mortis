//! Mirror `layout.conf` (`[structure]` entries) and the distfile path/URL
//! mapping of Portage 3.0.83 `MirrorLayoutConfig` / `async_mirror_url`.
//!
//! Portage stores downloads flat in the local `DISTDIR`; layouts only decide
//! where a file lives on a mirror (`<mirror>/distfiles/<path>`).

use std::collections::{BTreeMap, BTreeSet};

use mortis_plan::Digests;

use crate::StoreError;
use crate::digest::HashAlgo;

/// Hash names Portage 3.0.83 accepts in `layout.conf` (`get_valid_checksum_keys`).
const PORTAGE_HASHES: [&str; 10] = [
    "BLAKE2B",
    "BLAKE2S",
    "MD5",
    "RMD160",
    "SHA1",
    "SHA256",
    "SHA3_256",
    "SHA3_512",
    "SHA512",
    "WHIRLPOOL",
];

/// One supported `[structure]` entry of a `layout.conf`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Layout {
    /// `flat`: files directly under `distfiles/`.
    Flat,
    /// `filename-hash <algo> <cutoffs>`: directories from the filename digest.
    FilenameHash {
        /// Hash of the UTF-8 file name.
        algo: HashAlgo,
        /// Bit cutoffs per directory level (multiples of 4), e.g. `[8, 16]`.
        cutoffs: Vec<usize>,
    },
    /// `content-hash <ALGO> <cutoffs>`: path derived from the content digest
    /// alone; usable only for files whose digests include `algo`.
    ContentHash {
        /// Portage hash name looked up in the distfile digests.
        algo: String,
        /// Bit cutoffs per directory level (multiples of 4).
        cutoffs: Vec<usize>,
    },
}

impl Layout {
    /// Relative path of `filename` (with Manifest `digests`) under this layout;
    /// `None` when a content-hash layout lacks the needed digest.
    pub fn path_for(&self, filename: &str, digests: &Digests) -> Option<String> {
        match self {
            Self::Flat => Some(filename.to_owned()),
            Self::FilenameHash { algo, cutoffs } => {
                let hash = algo.hex_digest(filename.as_bytes());
                Some(hashed_dirs(&hash, cutoffs) + filename)
            }
            Self::ContentHash { algo, cutoffs } => {
                let hash = digests.get(algo)?;
                Some(hashed_dirs(hash, cutoffs) + hash)
            }
        }
    }

    /// Portage `validate_structure` + construction for one entry's tokens;
    /// `None` for invalid or unsupported entries (skipped by the caller).
    fn from_tokens(tokens: &[&str]) -> Option<Self> {
        match tokens {
            ["flat"] => Some(Self::Flat),
            ["filename-hash", algo, cutoffs] => Some(Self::FilenameHash {
                algo: HashAlgo::from_portage_name(algo)?,
                cutoffs: parse_cutoffs(cutoffs)?,
            }),
            // Portage upper-cases for the digest check but then also requires
            // the literal name to be valid, so only upper-case names work.
            ["content-hash", algo, cutoffs] if PORTAGE_HASHES.contains(algo) => {
                Some(Self::ContentHash {
                    algo: (*algo).to_owned(),
                    cutoffs: parse_cutoffs(cutoffs)?,
                })
            }
            _ => None,
        }
    }
}

fn parse_cutoffs(text: &str) -> Option<Vec<usize>> {
    text.split(':')
        .map(|c| c.trim().parse::<usize>().ok().filter(|c| c % 4 == 0))
        .collect()
}

/// `FilenameHashLayout.get_path` directory prefix: `c/4` hex chars per level.
fn hashed_dirs(hash: &str, cutoffs: &[usize]) -> String {
    let mut rest = hash;
    let mut out = String::new();
    for c in cutoffs {
        let (head, tail) = rest.split_at((c / 4).min(rest.len()));
        out.push_str(head);
        out.push('/');
        rest = tail;
    }
    out
}

/// Parses `layout.conf` text, returning the valid entries of `[structure]`
/// (`0`, `1`, ... until the first missing index) in preference order.
/// Invalid or unsupported entries are skipped, as Portage's
/// `get_best_supported_layout` does. An `Err` corresponds to Portage's
/// `ConfigParserError` path, where the mirror is treated as flat.
///
/// Known divergences (pathological input only): `filename-hash` with a hash
/// mortis cannot compute (`BLAKE2S`, `SHA3_*`, `RMD160`, `WHIRLPOOL`) is
/// skipped, and any `%` interpolation other than `%%` ends the list.
pub fn parse_layout_conf(text: &str) -> Result<Vec<Layout>, StoreError> {
    let ini = Ini::parse(text)?;
    let mut layouts = Vec::new();
    for i in 0.. {
        let Some(value) = ini.get("structure", &i.to_string()) else {
            break;
        };
        let tokens: Vec<&str> = value.split_whitespace().collect();
        layouts.extend(Layout::from_tokens(&tokens));
    }
    Ok(layouts)
}

/// `get_best_supported_layout(filename).get_path(filename)`: the first layout
/// usable for this file, falling back to flat.
pub fn mirror_path(layouts: &[Layout], filename: &str, digests: &Digests) -> String {
    layouts
        .iter()
        .find_map(|l| l.path_for(filename, digests))
        .unwrap_or_else(|| filename.to_owned())
}

/// Full URL of `filename` on `mirror` (a `GENTOO_MIRRORS` entry or a local
/// `/dir` mirror), exactly as Portage `async_mirror_url` builds it: the path is
/// percent-quoted for `http`/`https`/`ftp`, and remote mirrors get
/// `/distfiles/` appended.
pub fn mirror_url(mirror: &str, layouts: &[Layout], filename: &str, digests: &Digests) -> String {
    let mut path = mirror_path(layouts, filename, digests);
    let mirror = mirror.trim_end_matches('/');
    if matches!(scheme(mirror).as_deref(), Some("http" | "https" | "ftp")) {
        path = url_quote(&path);
    }
    if mirror.starts_with('/') {
        // os.path.join semantics.
        if path.starts_with('/') {
            path
        } else {
            format!("{mirror}/{path}")
        }
    } else {
        format!("{mirror}/distfiles/{path}")
    }
}

/// `urllib.parse.urlparse(url).scheme` (lower-cased).
fn scheme(url: &str) -> Option<String> {
    let (scheme, _) = url.split_once(':')?;
    let mut chars = scheme.chars();
    let valid = chars.next()?.is_ascii_alphabetic()
        && chars.all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c));
    valid.then(|| scheme.to_ascii_lowercase())
}

/// `urllib.parse.quote(path)` with the default `safe='/'`.
fn url_quote(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    for b in path.bytes() {
        if b.is_ascii_alphanumeric() || b"_.-~/".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The subset of Python `configparser.ConfigParser` (strict mode, `=`/`:`
/// delimiters, full-line `#`/`;` comments, indented continuation lines,
/// `[DEFAULT]` fallback) that `MirrorLayoutConfig.read_from_file` relies on.
#[derive(Debug, Default)]
struct Ini {
    sections: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    defaults: BTreeMap<String, Vec<String>>,
}

impl Ini {
    fn parse(text: &str) -> Result<Self, StoreError> {
        let mut ini = Self::default();
        let mut seen = BTreeSet::new();
        let mut section: Option<String> = None;
        let mut option: Option<String> = None;
        let mut indent_level = 0;
        let mut errors = Vec::new();
        for (lineno, line) in text.lines().enumerate() {
            let err = |reason: &str| StoreError::Parse {
                what: "layout.conf".to_owned(),
                line: Some(lineno + 1),
                reason: reason.to_owned(),
            };
            let value = line.trim();
            let is_comment = value.starts_with('#') || value.starts_with(';');
            if value.is_empty() || is_comment {
                if !is_comment && let Some(v) = ini.current(&section, &option) {
                    v.push(String::new());
                }
                continue;
            }
            let cur_indent = line.len() - line.trim_start().len();
            if section.is_some() && option.is_some() && cur_indent > indent_level {
                ini.current(&section, &option)
                    .expect("current option exists")
                    .push(value.to_owned());
                continue;
            }
            indent_level = cur_indent;
            if let Some(name) = value
                .strip_prefix('[')
                .and_then(|v| v.rfind(']').map(|end| &v[..end]))
                .filter(|name| !name.is_empty())
            {
                if name != "DEFAULT" && !seen.insert((name.to_owned(), None)) {
                    return Err(err("duplicate section"));
                }
                if name != "DEFAULT" {
                    ini.sections.entry(name.to_owned()).or_default();
                }
                section = Some(name.to_owned());
                option = None;
                continue;
            }
            let Some(sect) = &section else {
                return Err(err("option before any section header"));
            };
            let Some(pos) = value.find(['=', ':']) else {
                errors.push(err("expected `key = value`"));
                continue;
            };
            let key = value[..pos].trim_end().to_lowercase();
            if key.is_empty() {
                errors.push(err("empty option name"));
                continue;
            }
            if !seen.insert((sect.clone(), Some(key.clone()))) {
                return Err(err("duplicate option"));
            }
            let target = match sect.as_str() {
                "DEFAULT" => &mut ini.defaults,
                name => ini.sections.get_mut(name).expect("section created"),
            };
            target.insert(key.clone(), vec![value[pos + 1..].trim().to_owned()]);
            option = Some(key);
        }
        match errors.into_iter().next() {
            Some(e) => Err(e),
            None => Ok(ini),
        }
    }

    fn current(
        &mut self,
        section: &Option<String>,
        option: &Option<String>,
    ) -> Option<&mut Vec<String>> {
        let map = match section.as_deref()? {
            "DEFAULT" => &mut self.defaults,
            name => self.sections.get_mut(name)?,
        };
        map.get_mut(option.as_deref()?)
    }

    /// `ConfigParser.get` with basic interpolation; `None` where Python would
    /// raise (missing section/option, unsupported `%` syntax).
    fn get(&self, section: &str, option: &str) -> Option<String> {
        let lines = self
            .sections
            .get(section)?
            .get(option)
            .or_else(|| self.defaults.get(option))?;
        let joined = lines.join("\n");
        let value = joined.trim_end();
        let rest = value.replace("%%", "");
        (!rest.contains('%')).then(|| value.replace("%%", "%"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/layout");

    fn fixture_digests() -> Digests {
        let text = std::fs::read_to_string(format!("{FIXTURES}/digests.txt")).unwrap();
        text.lines()
            .map(|l| {
                let (k, v) = l.split_once(' ').unwrap();
                (k.to_owned(), v.to_owned())
            })
            .collect()
    }

    /// Every row of `expected.tsv` was produced by Portage's own
    /// `MirrorLayoutConfig.get_best_supported_layout(...).get_path(...)`.
    #[test]
    fn matches_portage_generated_fixture() {
        let digests = fixture_digests();
        let expected = std::fs::read_to_string(format!("{FIXTURES}/expected.tsv")).unwrap();
        let mut rows = 0;
        for row in expected.lines().filter(|l| !l.starts_with('#')) {
            let [conf, name, with, want] = row.split('\t').collect::<Vec<_>>()[..] else {
                panic!("bad row {row:?}");
            };
            let text = std::fs::read_to_string(format!("{FIXTURES}/{conf}")).unwrap();
            let layouts = parse_layout_conf(&text).unwrap();
            let d = if with == "digests" {
                digests.clone()
            } else {
                Digests::new()
            };
            assert_eq!(
                mirror_path(&layouts, name, &d),
                want,
                "{conf} {name} {with}"
            );
            rows += 1;
        }
        assert_eq!(rows, 72);
    }

    #[test]
    fn parses_entries_in_order_and_skips_invalid() {
        let text = "[structure]\n0=filename-hash BLAKE2B 8:16\n1=content-hash SHA512 8\n\
                    2=filename-hash BLAKE2B 6\n3=flat x\n4=flat\n6=flat\n";
        let layouts = parse_layout_conf(text).unwrap();
        assert_eq!(
            layouts,
            vec![
                Layout::FilenameHash {
                    algo: HashAlgo::Blake2b,
                    cutoffs: vec![8, 16]
                },
                Layout::ContentHash {
                    algo: "SHA512".into(),
                    cutoffs: vec![8]
                },
                Layout::Flat,
            ]
        );
    }

    #[test]
    fn config_errors_like_python_configparser() {
        for bad in [
            "0=flat\n",
            "[structure]\n0=flat\n0=flat\n",
            "[structure]\n[structure]\n",
            "[structure]\nnot an option\n",
            "[structure]\n=flat\n",
        ] {
            assert!(parse_layout_conf(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn defaults_comments_and_interpolation() {
        let text = "[DEFAULT]\n1 = flat\n[structure]\n; c\n0 = filename-hash BLAKE2B 8\n";
        assert_eq!(parse_layout_conf(text).unwrap().len(), 2);
        let pct = "[structure]\n0=flat\n1=filename-hash %(x)s 8\n2=flat\n";
        assert_eq!(parse_layout_conf(pct).unwrap(), vec![Layout::Flat]);
        let escaped = "[structure]\n0=flat%%\n1=flat\n";
        assert_eq!(parse_layout_conf(escaped).unwrap(), vec![Layout::Flat]);
    }

    #[test]
    fn cutoff_zero_and_oversized_follow_python_slicing() {
        let layout = Layout::FilenameHash {
            algo: HashAlgo::Md5,
            cutoffs: vec![0, 200, 8],
        };
        let hash = HashAlgo::Md5.hex_digest(b"x");
        assert_eq!(
            layout.path_for("x", &Digests::new()).unwrap(),
            format!("/{hash}//x")
        );
    }

    #[test]
    fn mirror_url_quotes_and_joins_like_portage() {
        let gentoo = vec![Layout::FilenameHash {
            algo: HashAlgo::Blake2b,
            cutoffs: vec![8],
        }];
        let none = Digests::new();
        assert_eq!(
            mirror_url(
                "https://m.example/gentoo/",
                &gentoo,
                "a b+c%d~e.tar.xz",
                &none
            ),
            "https://m.example/gentoo/distfiles/ed/a%20b%2Bc%25d~e.tar.xz"
        );
        assert_eq!(
            mirror_url("HTTP://m", &gentoo, "ünïcode-ß.zip", &none),
            "HTTP://m/distfiles/d9/%C3%BCn%C3%AFcode-%C3%9F.zip"
        );
        assert_eq!(
            mirror_url("rsync://m", &gentoo, "a b", &none),
            format!("rsync://m/distfiles/{}", mirror_path(&gentoo, "a b", &none))
        );
        assert_eq!(
            mirror_url("/srv/mirror", &[], "a b", &none),
            "/srv/mirror/a b"
        );
        assert_eq!(
            url_quote("x/y:z@w!$&()*,;='"),
            "x/y%3Az%40w%21%24%26%28%29%2A%2C%3B%3D%27"
        );
    }
}
