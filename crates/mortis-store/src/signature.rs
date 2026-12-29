//! Seam: OpenPGP signature verification, with the pure-Rust `pgp` provider.
//!
//! Trust model follows Portage's binpkg verification: every key handed to
//! [`PgpVerifier::from_keyblocks`] (i.e. `PORTAGE_GPG_DIR`) is fully trusted,
//! and a signature counts only when GnuPG would report `GOODSIG` — made by a
//! signing-capable, unrevoked, unexpired primary key or bound subkey.

use std::fmt::Display;
use std::io::{self, BufRead, BufReader, Read};
use std::sync::{Arc, Mutex};

use pgp::armor::{BlockType, Dearmor};
use pgp::composed::{CleartextSignedMessage, Deserializable, DetachedSignature, SignedPublicKey};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{
    KeyFlags, Packet, PacketParser, PublicKey, PublicSubkey, Signature, SignatureConfig,
    SignatureType, SignatureVersion, SignatureVersionSpecific,
};
use pgp::types::{
    ExpirationDuration, KeyDetails, KeyVersion, SignatureBytes, Tag, Timestamp, VerifyingKey,
};
use sha2::digest::DynDigest;

use crate::StoreError;

/// Clock-skew grace window for signature creation timestamps (5 minutes).
const MAX_CLOCK_SKEW_SECS: u32 = 300;
/// Maximum allowed byte size of a detached OpenPGP signature payload (64 KiB).
pub const MAX_DETACHED_SIG_BYTES: usize = 64 * 1024;
/// Upper bound on parsed signature packets accepted from a single detached or
/// cleartext signature block.
const MAX_PARSED_SIGNATURES: usize = 64;
/// Upper bound on candidate `(signature, signer)` pairs evaluated per stream.
const MAX_DETACHED_CANDIDATES: usize = 64;

/// Strong-hash allowlist enforced across data signatures, self-signatures,
/// UID certifications, subkey bindings, and backsigs.
fn is_strong_hash(alg: HashAlgorithm) -> bool {
    matches!(
        alg,
        HashAlgorithm::Sha256
            | HashAlgorithm::Sha384
            | HashAlgorithm::Sha512
            | HashAlgorithm::Sha3_256
            | HashAlgorithm::Sha3_512
    )
}

/// Consumer-facing verification seam; tests inject mocks.
pub trait SignatureVerifier: Send + Sync {
    /// Verifies a detached (armored or binary) `signature` over the bytes
    /// streamed from `data`, in a single pass (`data` may be multi-GB).
    fn verify_detached(&self, data: &mut dyn Read, signature: &[u8]) -> Result<(), StoreError>;

    /// Verifies a cleartext-signed message, returning the dash-unescaped
    /// signed text with `\n` line endings (what `gpg --output - --verify`
    /// prints).
    fn verify_cleartext(&self, message: &[u8]) -> Result<Vec<u8>, StoreError>;
}

/// Provider backed by the `pgp` crate.
#[derive(Debug)]
pub struct PgpVerifier {
    signers: Vec<Signer>,
}

/// A key allowed to make data signatures.
#[derive(Debug)]
struct Signer {
    key: SignerKey,
    /// Unix time the key stops being valid (primary expiry included).
    expires: Option<u32>,
}

#[derive(Debug)]
enum SignerKey {
    Primary(PublicKey),
    Subkey(PublicSubkey),
}

impl PgpVerifier {
    /// Builds a verifier trusting the given keyblocks (binary or armored;
    /// one blob may hold several concatenated keys, like a legacy
    /// `pubring.gpg`). Unparsable blobs and packets are skipped; fails when
    /// no key at all could be parsed.
    pub fn from_keyblocks(keyblocks: Vec<Vec<u8>>) -> Result<Self, StoreError> {
        let mut parsed = 0usize;
        let mut signers = Vec::new();
        for blob in &keyblocks {
            for key in parse_keyblock(blob) {
                parsed += 1;
                signers.extend(signers_of(&key));
            }
        }
        if parsed == 0 {
            return Err(StoreError::Signature(
                "no OpenPGP public keys found in keyring".to_owned(),
            ));
        }
        Ok(Self { signers })
    }

    /// Collects all `(signature, signer)` pairs whose issuer matches a usable
    /// key and passes hash-algorithm and timestamp policy at `now`; returns an
    /// error explaining the last rejection when none qualify.
    fn select_all<'a>(
        &'a self,
        signatures: &'a [Signature],
        now: Timestamp,
    ) -> Result<Vec<(&'a Signature, &'a Signer)>, StoreError> {
        let mut why = "no signature from a trusted signing key";
        let mut out = Vec::new();
        for sig in signatures {
            if !matches!(sig.typ(), Some(SignatureType::Binary | SignatureType::Text)) {
                continue;
            }
            for signer in self.signers.iter().filter(|s| s.key.issued(sig)) {
                match signer.check_policy(sig, now) {
                    Ok(()) => {
                        if out.len() < MAX_DETACHED_CANDIDATES {
                            out.push((sig, signer));
                        }
                    }
                    Err(reason) => why = reason,
                }
            }
        }
        if out.is_empty() {
            Err(StoreError::Signature(why.to_owned()))
        } else {
            Ok(out)
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
struct HashStreamKey {
    alg: HashAlgorithm,
    text_mode: bool,
    salt: Vec<u8>,
}

struct StreamHasher {
    hasher: Box<dyn DynDigest + Send>,
    text_mode: bool,
    last_was_cr: bool,
}

impl StreamHasher {
    fn new(key: &HashStreamKey) -> Result<Self, StoreError> {
        let mut hasher = key.alg.new_hasher().map_err(sig_err)?;
        if !key.salt.is_empty() {
            if key.alg.salt_len() != Some(key.salt.len()) {
                return Err(StoreError::Signature(format!(
                    "invalid V6 salt length {} for {:?}",
                    key.salt.len(),
                    key.alg
                )));
            }
            hasher.update(&key.salt);
        }
        Ok(Self {
            hasher,
            text_mode: key.text_mode,
            last_was_cr: false,
        })
    }

    fn update(&mut self, mut buf: &[u8]) {
        if buf.is_empty() {
            return;
        }
        if !self.text_mode {
            self.hasher.update(buf);
            return;
        }
        // RFC 9580 canonical text-mode CRLF normalization, matching
        // `pgp::util::NormalizingHasher`.
        if self.last_was_cr {
            if let [b'\n', rest @ ..] = buf {
                self.hasher.update(b"\n");
                buf = rest;
            }
            self.last_was_cr = false;
        }
        while !buf.is_empty() {
            match buf.iter().position(|&b| b == b'\r' || b == b'\n') {
                None => {
                    self.hasher.update(buf);
                    break;
                }
                Some(pos) => {
                    self.hasher.update(&buf[..pos]);
                    buf = &buf[pos..];
                    match buf {
                        [b'\n', rest @ ..] => {
                            self.hasher.update(b"\r\n");
                            buf = rest;
                        }
                        [b'\r', b'\n', rest @ ..] => {
                            self.hasher.update(b"\r\n");
                            buf = rest;
                        }
                        [b'\r', rest @ ..] if !rest.is_empty() => {
                            self.hasher.update(b"\r");
                            buf = rest;
                        }
                        [b'\r'] => {
                            self.hasher.update(b"\r");
                            self.last_was_cr = true;
                            break;
                        }
                        _ => unreachable!(),
                    }
                }
            }
        }
    }
}

/// Tiny `DynDigest` sink capturing the exact bytes fed by
/// `SignatureConfig::hash_signature_data` so a cloned `Box<dyn DynDigest>` can
/// be finalized without spawning worker threads.
#[derive(Clone)]
struct CaptureDigest(Arc<Mutex<Vec<u8>>>);

impl DynDigest for CaptureDigest {
    fn update(&mut self, data: &[u8]) {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .extend_from_slice(data);
    }

    fn finalize_into(self, _buf: &mut [u8]) -> Result<(), sha2::digest::InvalidBufferSize> {
        Ok(())
    }

    fn finalize_into_reset(
        &mut self,
        _out: &mut [u8],
    ) -> Result<(), sha2::digest::InvalidBufferSize> {
        Ok(())
    }

    fn reset(&mut self) {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    fn output_size(&self) -> usize {
        0
    }

    fn box_clone(&self) -> Box<dyn DynDigest> {
        Box::new(self.clone())
    }
}

fn verify_candidate_with_base_hasher(
    signer: &Signer,
    sig: &Signature,
    base_hasher: &dyn DynDigest,
) -> Result<(), StoreError> {
    let config = sig
        .config()
        .ok_or_else(|| StoreError::Signature("unsupported signature version".to_owned()))?;
    let sig_bytes = sig
        .signature()
        .ok_or_else(|| StoreError::Signature("missing signature bytes".to_owned()))?;
    let signed_hash_value = sig
        .signed_hash_value()
        .ok_or_else(|| StoreError::Signature("missing signed hash value".to_owned()))?;

    let key_is_v6 = signer.key.version() == KeyVersion::V6;
    let sig_is_v6 = config.version() == SignatureVersion::V6;
    if key_is_v6 != sig_is_v6 {
        return Err(StoreError::Signature(
            "signature version does not align with signing key version".to_owned(),
        ));
    }

    let captured = Arc::new(Mutex::new(Vec::with_capacity(128)));
    let mut sink: Box<dyn DynDigest + Send> = Box::new(CaptureDigest(Arc::clone(&captured)));
    let sig_data_len = config.hash_signature_data(&mut sink).map_err(sig_err)?;
    let trailer = config.trailer(sig_data_len).map_err(sig_err)?;

    let mut hasher = base_hasher.box_clone();
    hasher.update(&captured.lock().unwrap_or_else(|e| e.into_inner()));
    hasher.update(&trailer);
    let digest = hasher.finalize();

    if digest.get(0..2) != Some(&signed_hash_value[..]) {
        return Err(StoreError::Signature(
            "signature: invalid signed hash value".to_owned(),
        ));
    }
    signer
        .key
        .verify_digest(config.hash_alg, &digest, sig_bytes)
        .map_err(sig_err)
}

fn stream_key_for(config: &SignatureConfig) -> HashStreamKey {
    let salt = match &config.version_specific {
        SignatureVersionSpecific::V6 { salt } => salt.clone(),
        _ => Vec::new(),
    };
    HashStreamKey {
        alg: config.hash_alg,
        text_mode: config.typ == SignatureType::Text,
        salt,
    }
}

impl SignatureVerifier for PgpVerifier {
    fn verify_detached(&self, data: &mut dyn Read, signature: &[u8]) -> Result<(), StoreError> {
        if signature.len() > MAX_DETACHED_SIG_BYTES {
            return Err(StoreError::Signature(format!(
                "detached signature exceeds {MAX_DETACHED_SIG_BYTES}-byte limit"
            )));
        }
        let (sigs, _) = DetachedSignature::from_reader_many(signature).map_err(sig_err)?;
        let sigs: Vec<Signature> = sigs
            .flatten()
            .take(MAX_PARSED_SIGNATURES + 1)
            .map(|d| d.signature)
            .collect();
        if sigs.len() > MAX_PARSED_SIGNATURES {
            return Err(StoreError::Signature(format!(
                "detached signature exceeds {MAX_PARSED_SIGNATURES}-packet limit"
            )));
        }
        let candidates = self.select_all(&sigs, Timestamp::now())?;
        if candidates.len() == 1 {
            let (sig, signer) = candidates[0];
            return signer.key.verify(sig, data).map_err(sig_err);
        }

        // Single-pass, zero-thread streaming: deduplicate payload hashers by
        // `(HashAlgorithm, text_mode, v6_salt)` so even 64 candidate signatures
        // hash the payload at most once per unique hash algorithm.
        let mut keys: Vec<HashStreamKey> = Vec::new();
        let mut hashers: Vec<StreamHasher> = Vec::new();
        let mut cand_hasher_idx: Vec<Option<usize>> = Vec::with_capacity(candidates.len());
        let mut last_err =
            StoreError::Signature("no signature from a trusted signing key".to_owned());

        for &(sig, _) in &candidates {
            let Some(config) = sig.config() else {
                cand_hasher_idx.push(None);
                last_err = StoreError::Signature("unsupported signature version".to_owned());
                continue;
            };
            let key = stream_key_for(config);
            if let Some(pos) = keys.iter().position(|k| k == &key) {
                cand_hasher_idx.push(Some(pos));
            } else {
                match StreamHasher::new(&key) {
                    Ok(sh) => {
                        let pos = hashers.len();
                        keys.push(key);
                        hashers.push(sh);
                        cand_hasher_idx.push(Some(pos));
                    }
                    Err(e) => {
                        cand_hasher_idx.push(None);
                        last_err = e;
                    }
                }
            }
        }

        if hashers.is_empty() {
            return Err(last_err);
        }

        let mut buf = [0u8; 64 * 1024];
        loop {
            match data.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    for sh in &mut hashers {
                        sh.update(&buf[..n]);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(StoreError::Signature(format!("read error: {e}"))),
            }
        }

        for (&(sig, signer), maybe_idx) in candidates.iter().zip(cand_hasher_idx) {
            let Some(idx) = maybe_idx else {
                continue;
            };
            match verify_candidate_with_base_hasher(signer, sig, hashers[idx].hasher.as_ref()) {
                Ok(()) => return Ok(()),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    fn verify_cleartext(&self, message: &[u8]) -> Result<Vec<u8>, StoreError> {
        let (msg, _) = CleartextSignedMessage::from_armor(message).map_err(sig_err)?;
        if msg.signatures().len() > MAX_PARSED_SIGNATURES {
            return Err(StoreError::Signature(format!(
                "cleartext signature exceeds {MAX_PARSED_SIGNATURES}-packet limit"
            )));
        }
        let now = Timestamp::now();
        let signed = msg.signed_text();
        let mut last_err =
            StoreError::Signature("no signature from a trusted signing key".to_owned());
        for sig in msg.signatures() {
            if !matches!(sig.typ(), Some(SignatureType::Binary | SignatureType::Text)) {
                continue;
            }
            for signer in self.signers.iter().filter(|s| s.key.issued(sig)) {
                match signer.check_policy(sig, now) {
                    Ok(()) => match signer.key.verify(sig, signed.as_bytes()) {
                        Ok(()) => {
                            let mut text = signed.replace("\r\n", "\n");
                            if !text.is_empty() {
                                text.push('\n');
                            }
                            return Ok(text.into_bytes());
                        }
                        Err(e) => last_err = sig_err(e),
                    },
                    Err(reason) => last_err = StoreError::Signature(reason.to_owned()),
                }
            }
        }
        Err(last_err)
    }
}

impl Signer {
    /// GnuPG 2.3+-equivalent hash-algorithm and timestamp checks (`EXPKEYSIG`,
    /// `EXPSIG`, future creation time beyond 5-minute clock-skew grace, key
    /// newer than signature, and strong-hash allowlist).
    fn check_policy(&self, sig: &Signature, now: Timestamp) -> Result<(), &'static str> {
        match sig.hash_alg() {
            Some(alg) if is_strong_hash(alg) => {}
            Some(_) => {
                return Err(
                    "signature uses weak hash algorithm (require SHA256/SHA384/SHA512/SHA3-256/SHA3-512)",
                );
            }
            None => return Err("signature has no hash algorithm"),
        }
        let created = sig.created().ok_or("signature has no creation time")?;
        if created.as_secs() > now.as_secs().saturating_add(MAX_CLOCK_SKEW_SECS) {
            return Err("signature creation time is in the future");
        }
        if created.as_secs() < self.key.created().as_secs() {
            return Err("signature predates its key");
        }
        if self
            .expires
            .is_some_and(|t| t <= now.as_secs() || t <= created.as_secs())
        {
            return Err("signing key expired");
        }
        if expiry(created, sig.signature_expiration_time()).is_some_and(|t| t <= now.as_secs()) {
            return Err("signature expired");
        }
        Ok(())
    }
}

impl SignerKey {
    fn created(&self) -> Timestamp {
        match self {
            Self::Primary(k) => k.created_at(),
            Self::Subkey(k) => k.created_at(),
        }
    }

    fn version(&self) -> KeyVersion {
        match self {
            Self::Primary(k) => k.version(),
            Self::Subkey(k) => k.version(),
        }
    }

    fn issued(&self, sig: &Signature) -> bool {
        match self {
            Self::Primary(k) => issued_by(sig, k),
            Self::Subkey(k) => issued_by(sig, k),
        }
    }

    fn verify(&self, sig: &Signature, data: impl Read) -> pgp::errors::Result<()> {
        match self {
            Self::Primary(k) => sig.verify(k, data),
            Self::Subkey(k) => sig.verify(k, data),
        }
    }

    fn verify_digest(
        &self,
        hash: HashAlgorithm,
        digest: &[u8],
        sig: &SignatureBytes,
    ) -> pgp::errors::Result<()> {
        match self {
            Self::Primary(k) => k.verify(hash, digest, sig),
            Self::Subkey(k) => k.verify(hash, digest, sig),
        }
    }
}

/// Parses all transferable public keys in a binary or ASCII-armored blob.
///
/// Strips `Packet::Trust` (tag 12, embedded inside GnuPG `pubring.kbx`
/// keyblocks), `Marker`, `Padding`, and unsupported packets before handing the
/// stream to `SignedPublicKey::from_packets` so UIDs and subkeys after a trust
/// packet are preserved.
fn parse_keyblock(blob: &[u8]) -> Vec<SignedPublicKey> {
    let Some(&first) = blob.first() else {
        return Vec::new();
    };
    if first & 0x80 != 0 {
        parse_public_keys(blob)
    } else {
        let mut dearmor = Dearmor::new(blob);
        if dearmor.read_header().is_err()
            || !matches!(dearmor.typ, Some(BlockType::PublicKey | BlockType::File))
        {
            return Vec::new();
        }
        parse_public_keys(BufReader::new(dearmor))
    }
}

fn parse_public_keys<R: BufRead>(reader: R) -> Vec<SignedPublicKey> {
    let packets = PacketParser::new(reader)
        .filter_map(filter_key_packet)
        .peekable();
    SignedPublicKey::from_packets(packets).flatten().collect()
}

fn filter_key_packet(p: pgp::errors::Result<Packet>) -> Option<pgp::errors::Result<Packet>> {
    match p {
        Ok(Packet::Trust(_) | Packet::Marker(_) | Packet::Padding(_)) => None,
        Ok(pkt) => Some(Ok(pkt)),
        Err(pgp::errors::Error::Unsupported { .. }) => None,
        Err(pgp::errors::Error::InvalidPacketContent { ref source })
            if matches!(source.as_ref(), pgp::errors::Error::Unsupported { .. }) =>
        {
            None
        }
        Err(e) => Some(Err(e)),
    }
}

/// Checks hash strength, creation time (not future-dated beyond clock skew),
/// and signature expiration on a key self-signature, UID certification, subkey
/// binding, or back-signature.
fn check_binding_sig_policy(sig: &Signature, now: Timestamp) -> bool {
    if !sig.hash_alg().is_some_and(is_strong_hash) {
        return false;
    }
    let Some(created) = sig.created() else {
        return false;
    };
    if created.as_secs() > now.as_secs().saturating_add(MAX_CLOCK_SKEW_SECS) {
        return false;
    }
    if expiry(created, sig.signature_expiration_time()).is_some_and(|t| t <= now.as_secs()) {
        return false;
    }
    true
}

/// Usable data-signing keys of `key`: nothing if the primary is revoked or
/// lacks a valid self-signature; the primary if its newest self-signature
/// allows signing; every subkey with a valid, unrevoked signing binding.
fn signers_of(key: &SignedPublicKey) -> Vec<Signer> {
    signers_of_at(key, Timestamp::now())
}

fn signers_of_at(key: &SignedPublicKey, now: Timestamp) -> Vec<Signer> {
    let primary = &key.primary_key;
    let details = &key.details;
    if details
        .revocation_signatures
        .iter()
        .any(|s| s.verify_key(primary).is_ok())
    {
        return Vec::new();
    }
    let direct = details
        .direct_signatures
        .iter()
        .filter(|s| check_binding_sig_policy(s, now) && s.verify_key(primary).is_ok());
    let certs = details.users.iter().flat_map(|user| {
        let mut revoked_unconditionally = false;
        let mut newest_rev: Option<u32> = None;
        for s in &user.signatures {
            if s.typ() == Some(SignatureType::CertRevocation)
                && issued_by(s, primary)
                && s.verify_certification(primary, Tag::UserId, &user.id)
                    .is_ok()
            {
                match s.created().map(Timestamp::as_secs) {
                    Some(t) => newest_rev = Some(newest_rev.map_or(t, |cur| cur.max(t))),
                    None => revoked_unconditionally = true,
                }
            }
        }
        user.signatures.iter().filter(move |s| {
            if revoked_unconditionally
                || s.typ() == Some(SignatureType::CertRevocation)
                || !issued_by(s, primary)
                || !check_binding_sig_policy(s, now)
                || s.verify_certification(primary, Tag::UserId, &user.id)
                    .is_err()
            {
                return false;
            }
            match newest_rev {
                Some(rev_t) => s
                    .created()
                    .map(Timestamp::as_secs)
                    .is_some_and(|t| t > rev_t),
                None => true,
            }
        })
    });
    let Some(self_sig) = newest(direct.chain(certs)) else {
        return Vec::new();
    };
    let self_sig_exp = self_sig
        .created()
        .and_then(|c| expiry(c, self_sig.signature_expiration_time()));
    let key_exp = expiry(primary.created_at(), self_sig.key_expiration_time());
    let expires = [key_exp, self_sig_exp].into_iter().flatten().min();
    let flags = self_sig.key_flags();
    let mut signers = Vec::new();
    // Without a key-flags subpacket the algorithm decides (RFC 9580 §5.2.3.29).
    if flags.sign() || (flags == KeyFlags::default() && primary.algorithm().can_sign()) {
        signers.push(Signer {
            key: SignerKey::Primary(primary.clone()),
            expires,
        });
    }
    for sub in &key.public_subkeys {
        if sub.signatures.iter().any(|s| {
            s.typ() == Some(SignatureType::SubkeyRevocation)
                && s.verify_subkey_binding(primary, &sub.key).is_ok()
        }) {
            continue;
        }
        let valid_bindings = sub.signatures.iter().filter(|s| {
            s.typ() == Some(SignatureType::SubkeyBinding)
                && check_binding_sig_policy(s, now)
                && s.verify_subkey_binding(primary, &sub.key).is_ok()
        });
        let Some(binding) = newest(valid_bindings).filter(|b| b.key_flags().sign()) else {
            continue;
        };
        let Some(backsig) = binding.embedded_signature() else {
            continue;
        };
        if !check_binding_sig_policy(backsig, now)
            || backsig
                .verify_primary_key_binding(&sub.key, primary)
                .is_err()
        {
            continue;
        }
        let sub_expires = expiry(sub.key.created_at(), binding.key_expiration_time());
        let binding_sig_exp = binding
            .created()
            .and_then(|c| expiry(c, binding.signature_expiration_time()));
        let backsig_exp = backsig
            .created()
            .and_then(|c| expiry(c, backsig.signature_expiration_time()));
        signers.push(Signer {
            key: SignerKey::Subkey(sub.key.clone()),
            expires: [expires, sub_expires, binding_sig_exp, backsig_exp]
                .into_iter()
                .flatten()
                .min(),
        });
    }
    signers
}

fn issued_by(sig: &Signature, key: &impl KeyDetails) -> bool {
    let fpr = key.fingerprint();
    let id = key.legacy_key_id();
    sig.issuer_fingerprint().into_iter().any(|f| *f == fpr)
        || sig.issuer_key_id().into_iter().any(|k| *k == id)
}

fn newest<'a>(sigs: impl Iterator<Item = &'a Signature>) -> Option<&'a Signature> {
    sigs.max_by_key(|s| s.created().map(Timestamp::as_secs))
}

/// Absolute unix expiry of something created at `created` with lifetime `d`.
fn expiry(created: Timestamp, d: Option<ExpirationDuration>) -> Option<u32> {
    d.and_then(ExpirationDuration::as_secs)
        .map(|secs| created.as_secs().saturating_add(secs))
}

fn sig_err(e: impl Display) -> StoreError {
    StoreError::Signature(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    macro_rules! fixture {
        ($name:literal) => {
            include_bytes!(concat!("../tests/fixtures/pgp/", $name)).as_slice()
        };
    }

    const DATA: &[u8] = fixture!("data.txt");

    fn verifier(keys: &[&[u8]]) -> PgpVerifier {
        PgpVerifier::from_keyblocks(keys.iter().map(|k| k.to_vec()).collect()).unwrap()
    }

    fn detached(v: &PgpVerifier, mut data: &[u8], sig: &[u8]) -> Result<(), StoreError> {
        v.verify_detached(&mut data, sig)
    }

    fn signature_err(r: Result<(), StoreError>) -> String {
        match r {
            Err(StoreError::Signature(msg)) => msg,
            other => panic!("expected signature error, got {other:?}"),
        }
    }

    #[test]
    fn keyblocks_skip_garbage_and_accept_concatenated_keys() {
        let ring = [fixture!("signer.pub.gpg"), fixture!("other.pub.gpg")].concat();
        let v = PgpVerifier::from_keyblocks(vec![b"garbage".to_vec(), ring]).unwrap();
        detached(&v, DATA, fixture!("data.txt.sig")).unwrap();
        detached(&v, DATA, fixture!("data.txt.other.sig")).unwrap();
        assert!(matches!(
            PgpVerifier::from_keyblocks(vec![b"garbage".to_vec()]),
            Err(StoreError::Signature(_))
        ));
        assert!(PgpVerifier::from_keyblocks(Vec::new()).is_err());
    }

    #[test]
    fn detached_binary_and_armored_from_signing_subkey() {
        let v = verifier(&[fixture!("signer.pub.gpg")]);
        // The signer's primary is certify-only: only the subkey may sign.
        assert_eq!(v.signers.len(), 1);
        assert!(matches!(v.signers[0].key, SignerKey::Subkey(_)));
        detached(&v, DATA, fixture!("data.txt.sig")).unwrap();
        detached(&v, DATA, fixture!("data.txt.asc")).unwrap();
    }

    #[test]
    fn keybox_blob_with_embedded_trust_packets_preserves_subkey() {
        let v = verifier(&[fixture!("signer.kbx.keyblock")]);
        assert_eq!(v.signers.len(), 1);
        assert!(matches!(v.signers[0].key, SignerKey::Subkey(_)));
        detached(&v, DATA, fixture!("data.txt.sig")).unwrap();
        let text = v.verify_cleartext(fixture!("cleartext.asc")).unwrap();
        assert_eq!(text, b"DATA a 1\n- dashed line\nFrom here\n");
    }

    #[test]
    fn detached_from_primary_key() {
        let v = verifier(&[fixture!("other.pub.gpg")]);
        detached(&v, DATA, fixture!("data.txt.other.sig")).unwrap();
    }

    #[test]
    fn detached_rejects_tampered_data_wrong_key_and_garbage() {
        let v = verifier(&[fixture!("signer.pub.gpg")]);
        signature_err(detached(
            &v,
            b"mortis test payloaD\n",
            fixture!("data.txt.sig"),
        ));
        let msg = signature_err(detached(&v, DATA, fixture!("data.txt.other.sig")));
        assert!(msg.contains("no signature from a trusted"), "{msg}");
        signature_err(detached(&v, DATA, b"not a signature"));
    }

    #[test]
    fn detached_rejects_expired_and_revoked_keys() {
        let v = verifier(&[fixture!("expired.pub.gpg")]);
        let msg = signature_err(detached(&v, DATA, fixture!("data.txt.expired.sig")));
        assert!(msg.contains("expired"), "{msg}");

        let v = verifier(&[fixture!("revoked.pub.gpg")]);
        assert!(v.signers.is_empty());
        signature_err(detached(&v, DATA, fixture!("data.txt.revoked.sig")));
    }

    #[test]
    fn cleartext_returns_dash_unescaped_text() {
        let v = verifier(&[fixture!("signer.pub.gpg")]);
        let text = v.verify_cleartext(fixture!("cleartext.asc")).unwrap();
        assert_eq!(text, b"DATA a 1\n- dashed line\nFrom here\n");
    }

    #[test]
    fn cleartext_rejects_tampering_wrong_key_and_plain_text() {
        let v = verifier(&[fixture!("signer.pub.gpg")]);
        let tampered = String::from_utf8(fixture!("cleartext.asc").to_vec())
            .unwrap()
            .replace("DATA a 1", "DATA a 2");
        assert!(matches!(
            v.verify_cleartext(tampered.as_bytes()),
            Err(StoreError::Signature(_))
        ));
        let other = verifier(&[fixture!("other.pub.gpg")]);
        assert!(other.verify_cleartext(fixture!("cleartext.asc")).is_err());
        assert!(v.verify_cleartext(b"DATA a 1\n").is_err());
    }

    #[test]
    fn rejects_future_dated_and_weak_sha1_signatures_within_skew_policy() {
        let v = verifier(&[fixture!("signer.pub.gpg")]);
        let (sigs, _) = DetachedSignature::from_reader_many(fixture!("data.txt.sig")).unwrap();
        let sig = sigs.flatten().next().unwrap().signature;
        let created = sig.created().unwrap().as_secs();

        // Within 5-minute clock-skew grace: accepted.
        assert!(
            v.signers[0]
                .check_policy(&sig, Timestamp::from_secs(created - 60))
                .is_ok()
        );
        // Beyond 5-minute clock-skew grace: rejected as future-dated.
        let future_err = v.signers[0]
            .check_policy(
                &sig,
                Timestamp::from_secs(created - MAX_CLOCK_SKEW_SECS - 1),
            )
            .unwrap_err();
        assert!(future_err.contains("future"), "{future_err}");

        // Weak SHA-1 detached signature is rejected.
        let v_uid = verifier(&[fixture!("uid-revoked.pub.gpg")]);
        let sha1_err = signature_err(detached(&v_uid, DATA, fixture!("data.txt.sha1.sig")));
        assert!(sha1_err.contains("weak hash"), "{sha1_err}");
    }

    #[test]
    fn verify_detached_tries_all_issuer_matching_signatures() {
        let v = verifier(&[fixture!("signer.pub.gpg")]);
        let mut tampered = fixture!("data.txt.sig").to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        // Sanity check: tampered signature alone fails cryptographic verify.
        assert!(detached(&v, DATA, &tampered).is_err());

        // Concatenated [bad_sig, valid_sig] from the SAME issuer must succeed.
        let combined = [tampered.as_slice(), fixture!("data.txt.sig")].concat();
        detached(&v, DATA, &combined).unwrap();

        // Two bad signatures from the same issuer still fail cleanly.
        let both_bad = [tampered.as_slice(), tampered.as_slice()].concat();
        assert!(detached(&v, DATA, &both_bad).is_err());
    }

    #[test]
    fn signers_of_excludes_cert_revoked_user_ids() {
        let keys = parse_keyblock(fixture!("uid-revoked.pub.gpg"));
        assert_eq!(keys.len(), 1);
        let key = &keys[0];
        assert_eq!(key.details.users.len(), 2);

        // With both UIDs (1 revoked, 1 valid), the non-revoked UID still keeps the key usable.
        assert_eq!(signers_of(key).len(), 1);

        // Retaining ONLY the CertRevocation-revoked UID must yield zero usable signers.
        let mut only_revoked = key.clone();
        only_revoked.details.users.retain(|u| {
            u.signatures
                .iter()
                .any(|s| s.typ() == Some(SignatureType::CertRevocation))
        });
        assert_eq!(only_revoked.details.users.len(), 1);
        assert!(
            signers_of(&only_revoked).is_empty(),
            "key with only a CertRevocation-revoked UserID must not produce signers"
        );
    }

    #[test]
    fn strong_hash_allowlist_and_binding_policy_and_detached_limits() {
        // 1. Strong-hash allowlist rejects MD5/SHA1/RIPEMD160/SHA224 and accepts SHA256+.
        for weak in [
            HashAlgorithm::Md5,
            HashAlgorithm::Sha1,
            HashAlgorithm::Ripemd160,
            HashAlgorithm::Sha224,
        ] {
            assert!(!is_strong_hash(weak), "{weak:?} must be rejected");
        }
        for strong in [
            HashAlgorithm::Sha256,
            HashAlgorithm::Sha384,
            HashAlgorithm::Sha512,
            HashAlgorithm::Sha3_256,
            HashAlgorithm::Sha3_512,
        ] {
            assert!(is_strong_hash(strong), "{strong:?} must be allowed");
        }

        // 2. RIPEMD160 in check_policy is rejected.
        let v = verifier(&[fixture!("signer.pub.gpg")]);
        let (sigs, _) = DetachedSignature::from_reader_many(fixture!("data.txt.sig")).unwrap();
        let valid_sig = sigs.flatten().next().unwrap().signature;
        let created = valid_sig.created().unwrap();
        let mut ripemd_cfg = valid_sig.config().unwrap().clone();
        ripemd_cfg.hash_alg = HashAlgorithm::Ripemd160;
        let ripemd_sig = Signature::from_config(
            ripemd_cfg,
            valid_sig.signed_hash_value().unwrap(),
            valid_sig.signature().unwrap().clone(),
        )
        .unwrap();
        let err = v.signers[0].check_policy(&ripemd_sig, created).unwrap_err();
        assert!(err.contains("weak hash"), "{err}");

        // 3. Binding policy enforces future-creation, signature expiration, and strong hash.
        let keys = parse_keyblock(fixture!("signer.pub.gpg"));
        let key = &keys[0];
        let sub_binding = key.public_subkeys[0]
            .signatures
            .iter()
            .find(|s| s.typ() == Some(SignatureType::SubkeyBinding))
            .unwrap();
        let bind_created = sub_binding.created().unwrap().as_secs();
        assert!(
            !signers_of_at(key, Timestamp::from_secs(bind_created)).is_empty(),
            "valid binding at creation time must produce signer"
        );
        assert!(
            signers_of_at(
                key,
                Timestamp::from_secs(bind_created.saturating_sub(MAX_CLOCK_SKEW_SECS + 1))
            )
            .is_empty(),
            "future-dated binding signature must produce zero signers"
        );
        assert!(
            !check_binding_sig_policy(&ripemd_sig, created),
            "weak-hash binding signature must fail policy"
        );
        let mut exp_cfg = valid_sig.config().unwrap().clone();
        exp_cfg.hashed_subpackets.push(
            pgp::packet::Subpacket::regular(pgp::packet::SubpacketData::SignatureExpirationTime(
                ExpirationDuration::from_secs(std::num::NonZeroU32::new(60).unwrap()),
            ))
            .unwrap(),
        );
        let exp_sig = Signature::from_config(
            exp_cfg,
            valid_sig.signed_hash_value().unwrap(),
            valid_sig.signature().unwrap().clone(),
        )
        .unwrap();
        assert!(check_binding_sig_policy(
            &exp_sig,
            Timestamp::from_secs(created.as_secs() + 30)
        ));
        assert!(
            !check_binding_sig_policy(&exp_sig, Timestamp::from_secs(created.as_secs() + 60)),
            "expired binding signature must fail policy"
        );

        // 4. Detached signature size (>64 KiB) and packet-count (>64) caps fail closed.
        let oversized = vec![0u8; MAX_DETACHED_SIG_BYTES + 1];
        let size_err = signature_err(detached(&v, DATA, &oversized));
        assert!(size_err.contains("limit"), "{size_err}");

        let one_sig = fixture!("data.txt.sig");
        let many_sigs = one_sig.repeat(MAX_PARSED_SIGNATURES + 1);
        assert!(many_sigs.len() <= MAX_DETACHED_SIG_BYTES);
        let pkt_err = signature_err(detached(&v, DATA, &many_sigs));
        assert!(pkt_err.contains("packet limit"), "{pkt_err}");
    }
}
