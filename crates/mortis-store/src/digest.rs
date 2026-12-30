//! Streaming multi-digest hashing and size+digest verification
//! (Portage `checksum.py` `verify_all`: size first, then every digest).

use std::fs::File;
use std::io::{ErrorKind, Read};
use std::path::Path;

use blake2::Blake2b512;
use md5::Md5;
use mortis_plan::Digests;
use sha1::Sha1;
use sha2::{Digest, Sha256, Sha512};

use crate::StoreError;

/// Hash algorithms Portage uses in Manifests and `Packages` indexes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashAlgo {
    /// `BLAKE2B` (512-bit).
    Blake2b,
    /// `SHA512`.
    Sha512,
    /// `SHA256`.
    Sha256,
    /// `SHA1` (binhost `Packages`).
    Sha1,
    /// `MD5` (binhost `Packages`).
    Md5,
}

impl HashAlgo {
    const ALL: [Self; 5] = [
        Self::Blake2b,
        Self::Sha512,
        Self::Sha256,
        Self::Sha1,
        Self::Md5,
    ];

    /// Maps a Portage hash name (`"BLAKE2B"`, case-sensitive like Portage);
    /// `None` if unsupported.
    pub fn from_portage_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|a| a.portage_name() == name)
    }

    /// The Portage hash name.
    pub fn portage_name(self) -> &'static str {
        match self {
            Self::Blake2b => "BLAKE2B",
            Self::Sha512 => "SHA512",
            Self::Sha256 => "SHA256",
            Self::Sha1 => "SHA1",
            Self::Md5 => "MD5",
        }
    }

    /// Returns `true` for collision-resistant digests required for ebuild
    /// distfile `Manifest`s and GPKG `Manifest`s (`BLAKE2B`, `SHA512`, `SHA256`).
    pub const fn is_strong(self) -> bool {
        matches!(self, Self::Blake2b | Self::Sha512 | Self::Sha256)
    }

    /// Lowercase hex digest of `data` (Portage `checksum_str`).
    pub fn hex_digest(self, data: &[u8]) -> String {
        let mut state = State::new(self);
        state.update(data);
        state.finish_hex()
    }
}

/// Computes the raw 16-byte MD5 digest of `data` without heap allocation
/// (used for fast `_md5_` ebuild freshness checks).
pub fn md5_digest(data: &[u8]) -> [u8; 16] {
    Md5::digest(data).into()
}

#[derive(Debug)]
enum State {
    Blake2b(Blake2b512),
    Sha512(Sha512),
    Sha256(Sha256),
    Sha1(Sha1),
    Md5(Md5),
}

impl State {
    fn new(algo: HashAlgo) -> Self {
        match algo {
            HashAlgo::Blake2b => Self::Blake2b(Blake2b512::new()),
            HashAlgo::Sha512 => Self::Sha512(Sha512::new()),
            HashAlgo::Sha256 => Self::Sha256(Sha256::new()),
            HashAlgo::Sha1 => Self::Sha1(Sha1::new()),
            HashAlgo::Md5 => Self::Md5(Md5::new()),
        }
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Blake2b(h) => h.update(data),
            Self::Sha512(h) => h.update(data),
            Self::Sha256(h) => h.update(data),
            Self::Sha1(h) => h.update(data),
            Self::Md5(h) => h.update(data),
        }
    }

    fn finish_hex(self) -> String {
        let bytes = match self {
            Self::Blake2b(h) => h.finalize().to_vec(),
            Self::Sha512(h) => h.finalize().to_vec(),
            Self::Sha256(h) => h.finalize().to_vec(),
            Self::Sha1(h) => h.finalize().to_vec(),
            Self::Md5(h) => h.finalize().to_vec(),
        };
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Digest strength policy for [`MultiHasher::verify_with_policy`] and
/// [`verify_file_with_policy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestPolicy {
    /// Require at least one strong digest (`BLAKE2B`, `SHA512`, or `SHA256`),
    /// while still verifying any `SHA1`/`MD5` digests if present. Default for
    /// ebuild distfile `Manifest`s and GPKG `Manifest`s.
    StrongRequired,
    /// Allow `SHA1`/`MD5`-only verification strictly for legacy binhost
    /// `Packages` indexes that lack strong digests.
    AllowLegacyWeak,
}

/// Parsed `PORTAGE_CHECKSUM_FILTER` selector (`portage/checksum.py::_hash_filter`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChecksumFilter {
    tokens_rev: Vec<String>,
}

impl ChecksumFilter {
    /// Parses a `PORTAGE_CHECKSUM_FILTER` token string (e.g. `"* -sha512"`,
    /// `"-* blake2b sha256"`). Empty input or a list ending in `"*"` is
    /// transparent (accepts all algorithms).
    pub fn parse(raw: &str) -> Self {
        let mut tokens: Vec<String> = raw
            .split_whitespace()
            .map(|t| t.to_ascii_uppercase())
            .collect();
        if tokens.last().is_some_and(|t| t == "*") {
            tokens.clear();
        }
        tokens.reverse();
        Self { tokens_rev: tokens }
    }

    /// Returns `true` when this filter accepts every algorithm unchanged.
    pub fn is_transparent(&self) -> bool {
        self.tokens_rev.is_empty()
    }

    /// Returns `true` when `algo` passes the filter tokens.
    pub fn allows(&self, algo: HashAlgo) -> bool {
        if self.tokens_rev.is_empty() {
            return true;
        }
        let name = algo.portage_name();
        for tok in &self.tokens_rev {
            if tok == "*" || tok == name {
                return true;
            }
            if let Some(neg) = tok.strip_prefix('-')
                && (neg == "*" || neg == name)
            {
                return false;
            }
        }
        false
    }

    /// Filters `expected` digests per Portage `_apply_hash_filter`:
    /// - preserves at least one supported digest whenever `expected` has any,
    /// - enforces the [`DigestPolicy::StrongRequired`] floor by preserving the
    ///   strongest available strong digest whenever `expected` contains a
    ///   strong digest (so `PORTAGE_CHECKSUM_FILTER="-* md5"` can never weaken
    ///   verification below a strong digest).
    pub fn apply(&self, expected: &Digests, policy: DigestPolicy) -> Digests {
        if self.is_transparent() {
            return expected.clone();
        }
        let supported: Vec<HashAlgo> = HashAlgo::ALL
            .into_iter()
            .filter(|a| expected.contains_key(a.portage_name()))
            .collect();
        if supported.is_empty() {
            return expected.clone();
        }
        let mut kept: Vec<HashAlgo> = supported
            .iter()
            .copied()
            .filter(|&a| self.allows(a))
            .collect();
        if policy == DigestPolicy::StrongRequired
            && !kept.iter().any(|a| a.is_strong())
            && let Some(&strongest) = supported.iter().find(|a| a.is_strong())
        {
            kept.push(strongest);
        }
        if kept.is_empty() {
            kept.push(supported[0]);
        }
        kept.into_iter()
            .map(|a| {
                let name = a.portage_name().to_owned();
                let val = expected[&name].clone();
                (name, val)
            })
            .collect()
    }
}

/// Returns `true` when `digests` contains at least one strong digest algorithm
/// (`BLAKE2B`, `SHA512`, or `SHA256`).
pub fn has_strong_digest(digests: &Digests) -> bool {
    digests
        .keys()
        .filter_map(|name| HashAlgo::from_portage_name(name))
        .any(HashAlgo::is_strong)
}

/// Incremental hasher computing several digests in one pass.
#[derive(Debug)]
pub struct MultiHasher {
    states: Vec<(HashAlgo, State)>,
    size: u64,
}

impl MultiHasher {
    /// Hasher for the supported algorithms named in `expected`; unsupported
    /// names (e.g. `SHA3_256`) are ignored.
    pub fn for_digests(expected: &Digests) -> Self {
        let states = expected
            .keys()
            .filter_map(|name| HashAlgo::from_portage_name(name))
            .map(|algo| (algo, State::new(algo)))
            .collect();
        Self { states, size: 0 }
    }

    /// Hasher for `expected` after applying `filter` under `policy`
    /// (`PORTAGE_CHECKSUM_FILTER`), preserving the [`DigestPolicy::StrongRequired`]
    /// floor.
    pub fn for_digests_filtered(
        expected: &Digests,
        filter: &ChecksumFilter,
        policy: DigestPolicy,
    ) -> Self {
        if filter.is_transparent() {
            return Self::for_digests(expected);
        }
        let filtered = filter.apply(expected, policy);
        Self::for_digests(&filtered)
    }

    /// Feeds bytes.
    pub fn update(&mut self, data: &[u8]) {
        self.size += data.len() as u64;
        for (_, state) in &mut self.states {
            state.update(data);
        }
    }

    /// Checks `size` (if given), requires at least one strong digest
    /// (`BLAKE2B`, `SHA512`, or `SHA256`), and then checks every computed
    /// digest against `expected` (including any `MD5`/`SHA1` if present,
    /// compared case-insensitively).
    pub fn verify(self, size: Option<u64>, expected: &Digests) -> Result<(), StoreError> {
        self.verify_with_policy(size, expected, DigestPolicy::StrongRequired)
    }

    /// Like [`Self::verify`], with an explicit [`DigestPolicy`] allowing legacy
    /// binhost `Packages` indexes (`SHA1`/`MD5`-only) to opt in via
    /// [`DigestPolicy::AllowLegacyWeak`].
    pub fn verify_with_policy(
        self,
        size: Option<u64>,
        expected: &Digests,
        policy: DigestPolicy,
    ) -> Result<(), StoreError> {
        check_size(size, self.size)?;
        if self.states.is_empty() {
            return Err(insufficient(expected));
        }
        if policy == DigestPolicy::StrongRequired
            && !self.states.iter().any(|(algo, _)| algo.is_strong())
        {
            return Err(weak_only(expected));
        }
        for (algo, state) in self.states {
            let name = algo.portage_name();
            let actual = state.finish_hex();
            let want = &expected[name];
            if !want.eq_ignore_ascii_case(&actual) {
                return Err(StoreError::Mismatch {
                    field: name.to_owned(),
                    expected: want.clone(),
                    actual,
                });
            }
        }
        Ok(())
    }
}

fn check_size(expected: Option<u64>, actual: u64) -> Result<(), StoreError> {
    match expected {
        Some(want) if want != actual => Err(StoreError::Mismatch {
            field: "SIZE".to_owned(),
            expected: want.to_string(),
            actual: actual.to_string(),
        }),
        _ => Ok(()),
    }
}

fn insufficient(expected: &Digests) -> StoreError {
    let got: Vec<&str> = expected.keys().map(String::as_str).collect();
    StoreError::Parse {
        what: "digests".to_owned(),
        line: None,
        reason: format!(
            "insufficient data for checksum verification (got [{}])",
            got.join(" ")
        ),
    }
}

fn weak_only(expected: &Digests) -> StoreError {
    let got: Vec<&str> = expected.keys().map(String::as_str).collect();
    StoreError::Parse {
        what: "digests".to_owned(),
        line: None,
        reason: format!(
            "no strong cryptographic digest (require BLAKE2B, SHA512, or SHA256; got [{}])",
            got.join(" ")
        ),
    }
}

/// Verifies an existing file's size (checked first, from metadata, without
/// hashing) and digests under [`DigestPolicy::StrongRequired`].
pub fn verify_file(path: &Path, size: Option<u64>, expected: &Digests) -> Result<(), StoreError> {
    verify_file_with_policy(path, size, expected, DigestPolicy::StrongRequired)
}

/// Like [`verify_file`], with an explicit [`DigestPolicy`].
pub fn verify_file_with_policy(
    path: &Path,
    size: Option<u64>,
    expected: &Digests,
    policy: DigestPolicy,
) -> Result<(), StoreError> {
    let io_err = |source| StoreError::Io {
        path: path.to_owned(),
        source,
    };
    let mut file = File::open(path).map_err(io_err)?;
    check_size(size, file.metadata().map_err(io_err)?.len())?;
    let mut hasher = MultiHasher::for_digests(expected);
    let mut buf = vec![0u8; 1 << 16];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == ErrorKind::Interrupted => {}
            Err(e) => return Err(io_err(e)),
        }
    }
    hasher.verify_with_policy(size, expected, policy)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Reference values from Portage: `checksum_str(b"abc", "<ALGO>")`.
    const ABC: [(&str, &str); 5] = [
        (
            "BLAKE2B",
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d17d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923",
        ),
        (
            "SHA512",
            "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
        ),
        (
            "SHA256",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        ("SHA1", "a9993e364706816aba3e25717850c26c9cd0d89d"),
        ("MD5", "900150983cd24fb0d6963f7d28e17f72"),
    ];

    fn digests(pairs: &[(&str, &str)]) -> Digests {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    #[test]
    fn names_round_trip_and_are_case_sensitive() {
        for algo in HashAlgo::ALL {
            assert_eq!(HashAlgo::from_portage_name(algo.portage_name()), Some(algo));
        }
        assert_eq!(HashAlgo::from_portage_name("blake2b"), None);
        assert_eq!(HashAlgo::from_portage_name("SHA3_256"), None);
    }

    #[test]
    fn hex_digest_matches_portage() {
        for (name, hex) in ABC {
            let algo = HashAlgo::from_portage_name(name).unwrap();
            assert_eq!(algo.hex_digest(b"abc"), hex, "{name}");
        }
    }

    #[test]
    fn verify_checks_all_supported_and_ignores_unknown() {
        let mut expected = digests(&ABC);
        expected.insert("SHA3_256".into(), "ignored".into());
        let mut h = MultiHasher::for_digests(&expected);
        h.update(b"a");
        h.update(b"bc");
        h.verify(Some(3), &expected).unwrap();
    }

    #[test]
    fn verify_reports_size_before_digest() {
        let expected = digests(&[("SHA1", "00")]);
        let mut h = MultiHasher::for_digests(&expected);
        h.update(b"abc");
        let err = h.verify(Some(4), &expected).unwrap_err();
        assert!(matches!(err, StoreError::Mismatch { ref field, .. } if field == "SIZE"));
    }

    #[test]
    fn verify_rejects_digest_mismatch_and_missing_digests() {
        let expected = digests(&[ABC[0], ("SHA1", "00")]);
        let mut h = MultiHasher::for_digests(&expected);
        h.update(b"abc");
        let err = h.verify(None, &expected).unwrap_err();
        assert!(matches!(err, StoreError::Mismatch { ref field, .. } if field == "SHA1"));

        let only_unknown = digests(&[("WHIRLPOOL", "00")]);
        let h = MultiHasher::for_digests(&only_unknown);
        assert!(matches!(
            h.verify(Some(0), &only_unknown),
            Err(StoreError::Parse { .. })
        ));
    }

    #[test]
    fn verify_file_reads_from_disk() {
        let dir = std::env::temp_dir().join(format!("mortis-digest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("abc");
        std::fs::write(&path, b"abc").unwrap();
        verify_file(&path, Some(3), &digests(&ABC)).unwrap();
        assert!(verify_file(&path, Some(2), &digests(&ABC)).is_err());
        assert!(matches!(
            verify_file(&dir.join("missing"), None, &digests(&ABC)),
            Err(StoreError::Io { .. })
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
