//! Ebuild repository `Manifest` (`DIST` entries), parsed like Portage
//! `manifest.py` `parseManifest2` + `Manifest._parseDigests`.

use std::collections::HashMap;
use std::path::Path;

use mortis_plan::Digests;

use crate::{StoreError, read_file_capped};

/// Upper bound on an ebuild `Manifest` file read from disk (16 MiB).
pub const MAX_MANIFEST_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// One `DIST <file> <size> <HASH> <hex>...` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistEntry {
    /// Distfile name.
    pub filename: String,
    /// Size in bytes.
    pub size: u64,
    /// Digests keyed by Portage hash name.
    pub digests: Digests,
}

/// Reads and parses an ebuild `Manifest` file from disk, enforcing the
/// [`MAX_MANIFEST_FILE_BYTES`] upper size cap.
pub fn load_manifest(path: &Path) -> Result<Vec<DistEntry>, StoreError> {
    let bytes = read_file_capped(path, MAX_MANIFEST_FILE_BYTES, "Manifest")?;
    let text = String::from_utf8_lossy(&bytes);
    Ok(parse_manifest(&text))
}

/// Parses the `DIST` entries of a Manifest in first-seen order. Like Portage,
/// lines not matching `^(AUX|MISC|DIST|EBUILD) (\S+)( \d+( \S+ \S+)+)$` are
/// silently ignored, other entry types are skipped, and repeated names are
/// merged (later size and digests win). Sizes beyond `u64` are ignored.
pub fn parse_manifest(text: &str) -> Vec<DistEntry> {
    let mut entries: Vec<DistEntry> = Vec::new();
    let mut by_name: HashMap<String, usize> = HashMap::new();
    for line in text.lines() {
        let tokens: Vec<&str> = line.split(' ').collect();
        let well_formed = tokens.len() >= 5
            && tokens.len() % 2 == 1
            && tokens
                .iter()
                .all(|t| !t.is_empty() && !t.contains(char::is_whitespace));
        let &["DIST", name, size, ref hashes @ ..] = tokens.as_slice() else {
            continue;
        };
        let Some(size) = size
            .bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| size.parse::<u64>().ok())
            .flatten()
            .filter(|_| well_formed)
        else {
            continue;
        };
        let pairs = hashes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&[algo, hex]| (algo.to_owned(), hex.to_owned()));
        if let Some(&idx) = by_name.get(name) {
            entries[idx].size = size;
            entries[idx].digests.extend(pairs);
        } else {
            let idx = entries.len();
            by_name.insert(name.to_owned(), idx);
            entries.push(DistEntry {
                filename: name.to_owned(),
                size,
                digests: pairs.collect(),
            });
        }
    }
    entries
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `expected.tsv` is what Portage's `Manifest(...).fhashdict["DIST"]`
    /// yields for the fixture (a real ::gentoo Manifest plus edge cases).
    #[test]
    fn matches_portage_parse() {
        let manifest = include_str!("../tests/fixtures/manifest/Manifest");
        let expected = include_str!("../tests/fixtures/manifest/expected.tsv");
        let want: Vec<DistEntry> = expected
            .lines()
            .filter(|l| !l.starts_with('#'))
            .filter_map(|row| {
                let [name, size, digests] = row.split('\t').collect::<Vec<_>>()[..] else {
                    panic!("bad row {row}");
                };
                let digests: Vec<&str> = digests.split(' ').collect();
                Some(DistEntry {
                    filename: name.to_owned(),
                    // Portage has unbounded ints; mortis skips u64 overflow.
                    size: size.parse().ok()?,
                    digests: digests
                        .as_chunks::<2>()
                        .0
                        .iter()
                        .map(|&[algo, hex]| (algo.to_owned(), hex.to_owned()))
                        .collect(),
                })
            })
            .collect();
        assert_eq!(want.len(), 7);
        assert_eq!(parse_manifest(manifest), want);
    }

    #[test]
    fn ignores_non_dist_and_malformed_lines() {
        let text =
            "EBUILD a 1 BLAKE2B 00\nDIST b 1 BLAKE2B\nDIST c x BLAKE2B 00\nDIST d 2 SHA512 ff";
        let entries = parse_manifest(text);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].filename, "d");
        assert_eq!(entries[0].digests["SHA512"], "ff");
    }
}
