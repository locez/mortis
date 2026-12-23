//! Trusted public keys from a GnuPG home (`pubring.kbx` keybox or legacy
//! `pubring.gpg`), returned as raw binary OpenPGP keyblocks.

use std::path::Path;

use crate::StoreError;

/// Reads all OpenPGP public keyblocks from `gnupg_home`.
pub fn load_keyblocks(_gnupg_home: &Path) -> Result<Vec<Vec<u8>>, StoreError> {
    todo!("store: keybox blob type 2 (OpenPGP) extraction + pubring.gpg fallback")
}
