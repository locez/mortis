//! Streaming multi-digest hashing and size+digest verification.

use std::path::Path;

use mortis_plan::Digests;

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
    /// Maps a Portage hash name (`"BLAKE2B"`); `None` if unsupported.
    pub fn from_portage_name(_name: &str) -> Option<Self> {
        todo!("store")
    }

    /// The Portage hash name.
    pub fn portage_name(self) -> &'static str {
        todo!("store")
    }
}

/// Incremental hasher computing several digests in one pass.
#[derive(Debug)]
pub struct MultiHasher {
    algos: Vec<HashAlgo>,
    size: u64,
}

impl MultiHasher {
    /// Hasher for the supported algorithms named in `expected`.
    pub fn for_digests(_expected: &Digests) -> Self {
        todo!("store")
    }

    /// Feeds bytes.
    pub fn update(&mut self, _data: &[u8]) {
        todo!("store")
    }

    /// Checks size and every computed digest against expectations.
    pub fn verify(self, _size: Option<u64>, _expected: &Digests) -> Result<(), StoreError> {
        let _ = (&self.algos, self.size);
        todo!("store")
    }
}

/// Verifies an existing file's size and digests.
pub fn verify_file(
    _path: &Path,
    _size: Option<u64>,
    _expected: &Digests,
) -> Result<(), StoreError> {
    todo!("store")
}
