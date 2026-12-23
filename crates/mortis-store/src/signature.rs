//! Seam: OpenPGP signature verification, with the pure-Rust `pgp` provider.

use crate::StoreError;

/// Consumer-facing verification seam; tests inject mocks.
pub trait SignatureVerifier: Send + Sync {
    /// Verifies a detached (armored or binary) signature over `data`.
    fn verify_detached(&self, data: &[u8], signature: &[u8]) -> Result<(), StoreError>;

    /// Verifies a cleartext-signed message, returning the signed text.
    fn verify_cleartext(&self, message: &[u8]) -> Result<Vec<u8>, StoreError>;
}

/// Provider backed by the `pgp` crate.
#[derive(Debug)]
pub struct PgpVerifier {
    keyblocks: Vec<Vec<u8>>,
}

impl PgpVerifier {
    /// Builds a verifier trusting the given binary keyblocks.
    pub fn from_keyblocks(keyblocks: Vec<Vec<u8>>) -> Result<Self, StoreError> {
        Ok(Self { keyblocks })
    }
}

impl SignatureVerifier for PgpVerifier {
    fn verify_detached(&self, _data: &[u8], _signature: &[u8]) -> Result<(), StoreError> {
        let _ = &self.keyblocks;
        todo!("store: pgp crate")
    }

    fn verify_cleartext(&self, _message: &[u8]) -> Result<Vec<u8>, StoreError> {
        todo!("store: pgp crate")
    }
}
