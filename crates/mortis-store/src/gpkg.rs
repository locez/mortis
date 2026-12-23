//! GPKG (`.gpkg.tar`) outer-container verification: member digests from the
//! signed `Manifest` plus detached member signatures (Portage `gpkg.py`).

use std::path::Path;

use crate::StoreError;
use crate::signature::SignatureVerifier;

/// Verifies a downloaded gpkg's signatures with `verifier`.
pub fn verify_gpkg(_path: &Path, _verifier: &dyn SignatureVerifier) -> Result<(), StoreError> {
    todo!("store: read outer ustar, check Manifest signature and member digests")
}
