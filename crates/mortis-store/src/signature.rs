//! Seam: OpenPGP signature verification, with the pure-Rust `pgp` provider.
//!
//! Trust model follows Portage's binpkg verification: every key handed to
//! [`PgpVerifier::from_keyblocks`] (i.e. `PORTAGE_GPG_DIR`) is fully trusted,
//! and a signature counts only when GnuPG would report `GOODSIG` — made by a
//! signing-capable, unrevoked, unexpired primary key or bound subkey.

use std::fmt::Display;
use std::io::{self, BufRead, BufReader, Read};
use std::sync::{Arc, Mutex};

use pgp::armor::{BlockType, Dearmor, DearmorOptions};
use pgp::composed::{CleartextSignedMessage, Deserializable, SignedPublicKey};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{
    Packet, PacketParser, PacketTrait, PublicKey, PublicSubkey, Signature, SignatureConfig,
    SignatureType, SignatureVersion, SignatureVersionSpecific, SubpacketData,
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

    /// Verifies `data` in a single pass against up to `MAX_DETACHED_CANDIDATES`
    /// issuer-matching, policy-compliant signatures, deduplicating payload
    /// hashers by `(HashAlgorithm, text_mode, v6_salt)`.
    fn verify_candidates(&self, data: &mut dyn Read, sigs: &[Signature]) -> Result<(), StoreError> {
        let candidates = self.select_all(sigs, Timestamp::now())?;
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
}

/// Dearmors an ASCII-armored OpenPGP block into raw packet bytes, enforcing
/// `allowed_types`, `pgp`'s 64 KiB armor header/footer cap (via [`BufReader`]),
/// and a hard `max_bytes` output ceiling.
///
/// Draining `Dearmor` with `read_to_end` guarantees `Dearmor::read` is never
/// polled again after an error (preventing `pgp`'s `Part::Temp` panic) and
/// fails closed on missing, truncated, or mismatched armor footers.
fn dearmor_to_vec(
    input: &[u8],
    allowed_types: &[BlockType],
    max_bytes: usize,
) -> Result<Vec<u8>, StoreError> {
    let opts = DearmorOptions::default().set_limit(max_bytes);
    let mut dearmor = Dearmor::with_options(BufReader::new(input), opts);
    dearmor.read_header().map_err(sig_err)?;
    let Some(typ) = dearmor.typ else {
        return Err(StoreError::Signature(
            "missing OpenPGP armor block type".to_owned(),
        ));
    };
    if !allowed_types.contains(&typ) {
        return Err(StoreError::Signature(format!(
            "unexpected OpenPGP armor block type: {typ}"
        )));
    }
    let mut out = Vec::new();
    let cap = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    (&mut dearmor)
        .take(cap.saturating_add(1))
        .read_to_end(&mut out)
        .map_err(sig_err)?;
    if out.len() > max_bytes {
        return Err(StoreError::Signature(format!(
            "armored OpenPGP payload exceeds {max_bytes}-byte limit"
        )));
    }
    Ok(out)
}

/// Parses a binary or ASCII-armored detached signature payload fail-closed:
/// enforces [`MAX_DETACHED_SIG_BYTES`], validates armor footers before packet
/// parsing, rejects corrupt/truncated/unexpected packets instead of silently
/// dropping errors, and caps parsed signature packets at
/// [`MAX_PARSED_SIGNATURES`].
fn parse_detached_signatures(signature: &[u8]) -> Result<Vec<Signature>, StoreError> {
    if signature.len() > MAX_DETACHED_SIG_BYTES {
        return Err(StoreError::Signature(format!(
            "detached signature exceeds {MAX_DETACHED_SIG_BYTES}-byte limit"
        )));
    }
    let Some(&first) = signature.first() else {
        return Err(StoreError::Signature("empty detached signature".to_owned()));
    };
    let decoded;
    let mut rest: &[u8] = if first & 0x80 != 0 {
        signature
    } else {
        decoded = dearmor_to_vec(signature, &[BlockType::Signature], MAX_DETACHED_SIG_BYTES)?;
        &decoded
    };
    let mut sigs = Vec::new();
    let mut skipped_packets = 0usize;
    while !rest.is_empty() {
        let mut parser = PacketParser::new(&mut rest);
        match parser.next() {
            Some(Ok(Packet::Signature(sig))) => {
                if sigs.len() >= MAX_PARSED_SIGNATURES {
                    return Err(StoreError::Signature(format!(
                        "detached signature exceeds {MAX_PARSED_SIGNATURES}-packet limit"
                    )));
                }
                sigs.push(sig);
            }
            Some(Ok(Packet::Marker(_) | Packet::Padding(_))) => {
                skipped_packets += 1;
                if skipped_packets > MAX_PARSED_SIGNATURES {
                    return Err(StoreError::Signature(format!(
                        "detached signature exceeds {MAX_PARSED_SIGNATURES}-packet limit"
                    )));
                }
            }
            Some(Ok(other)) => {
                return Err(StoreError::Signature(format!(
                    "unexpected packet {:?} in detached signature",
                    other.tag()
                )));
            }
            Some(Err(e)) => return Err(sig_err(e)),
            None => {
                return Err(StoreError::Signature(
                    "truncated packet header in detached signature".to_owned(),
                ));
            }
        }
    }
    Ok(sigs)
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
        let sigs = parse_detached_signatures(signature)?;
        self.verify_candidates(data, &sigs)
    }

    fn verify_cleartext(&self, message: &[u8]) -> Result<Vec<u8>, StoreError> {
        let sig_start = locate_cleartext_signature_start(message)?;
        let sig_tail = &message[sig_start..];
        if sig_tail.len() > MAX_DETACHED_SIG_BYTES {
            return Err(StoreError::Signature(format!(
                "cleartext signature exceeds {MAX_DETACHED_SIG_BYTES}-byte limit"
            )));
        }
        // Pre-validate and packet-cap the bounded signature armor tail before
        // buffering/normalizing a potentially multi-MiB cleartext body.
        let _ = parse_detached_signatures(sig_tail)?;

        let opts = DearmorOptions::default().set_limit(MAX_DETACHED_SIG_BYTES);
        let (msg, _) = CleartextSignedMessage::from_armor_buf(BufReader::new(message), opts)
            .map_err(sig_err)?;
        if msg.signatures().len() > MAX_PARSED_SIGNATURES {
            return Err(StoreError::Signature(format!(
                "cleartext signature exceeds {MAX_PARSED_SIGNATURES}-packet limit"
            )));
        }
        let signed = msg.signed_text();
        let mut cursor = signed.as_bytes();
        self.verify_candidates(&mut cursor, msg.signatures())?;
        let mut text = signed.replace("\r\n", "\n");
        if !text.is_empty() {
            text.push('\n');
        }
        Ok(text.into_bytes())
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
        let Ok(decoded) =
            dearmor_to_vec(blob, &[BlockType::PublicKey, BlockType::File], blob.len())
        else {
            return Vec::new();
        };
        parse_public_keys(decoded.as_slice())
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
    let mut signers = Vec::new();
    if primary_allows_signing(self_sig, primary) {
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

/// Returns whether `primary` may issue data signatures under `self_sig`.
///
/// Without a `KeyFlags` hashed subpacket, the key algorithm decides
/// (RFC 9580 §5.2.3.29); an explicit `KeyFlags` subpacket with the sign bit
/// cleared (including `KeyFlags([0x00])`) forbids data signing.
fn primary_allows_signing(self_sig: &Signature, primary: &PublicKey) -> bool {
    match self_sig.config().and_then(|c| {
        c.hashed_subpackets().find_map(|p| match &p.data {
            SubpacketData::KeyFlags(flags) => Some(flags),
            _ => None,
        })
    }) {
        Some(flags) => flags.sign(),
        None => primary.algorithm().can_sign(),
    }
}

/// Locates the byte offset where the signature armor block begins in a
/// cleartext-signed OpenPGP message, matching RFC 9580 §7.1 and `pgp`'s
/// `read_cleartext_body` without false-matching dash-escaped body lines.
///
/// Enforces a [`MAX_DETACHED_SIG_BYTES`] cap on the cleartext header section
/// and requires the first unescaped `-----`-prefixed body line to be an exact
/// `-----BEGIN PGP SIGNATURE-----` header line so arbitrary unverified text
/// cannot be smuggled between the body and signature block.
fn locate_cleartext_signature_start(message: &[u8]) -> Result<usize, StoreError> {
    const HEADER: &[u8] = b"-----BEGIN PGP SIGNED MESSAGE-----";
    const SIG_HEADER: &[u8] = b"-----BEGIN PGP SIGNATURE-----";
    let header_slice = &message[..message.len().min(MAX_DETACHED_SIG_BYTES + 1)];
    let next_header_line = |start: usize| -> Option<(&[u8], usize)> {
        if start >= header_slice.len() {
            return None;
        }
        let rel_nl = header_slice[start..].iter().position(|&b| b == b'\n')?;
        let raw_line = &header_slice[start..start + rel_nl];
        let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
        Some((line, start + rel_nl + 1))
    };

    let Some((first_line, mut pos)) = next_header_line(0) else {
        return Err(StoreError::Signature(
            "invalid cleartext message: missing header".to_owned(),
        ));
    };
    if !first_line
        .strip_prefix(HEADER)
        .is_some_and(|rest| rest.iter().all(|&b| b == b' ' || b == b'\t'))
    {
        return Err(StoreError::Signature(
            "invalid cleartext message: missing PGP signed message header".to_owned(),
        ));
    }

    let body_start = loop {
        let Some((line, next_pos)) = next_header_line(pos) else {
            if message.len() > MAX_DETACHED_SIG_BYTES {
                return Err(StoreError::Signature(format!(
                    "cleartext header exceeds {MAX_DETACHED_SIG_BYTES}-byte limit"
                )));
            }
            return Err(StoreError::Signature(
                "invalid cleartext message: missing header/body blank line".to_owned(),
            ));
        };
        if next_pos > MAX_DETACHED_SIG_BYTES {
            return Err(StoreError::Signature(format!(
                "cleartext header exceeds {MAX_DETACHED_SIG_BYTES}-byte limit"
            )));
        }
        pos = next_pos;
        if line.iter().all(|&b| b == b' ' || b == b'\t') {
            break pos;
        }
    };

    let mut scan = body_start;
    while scan < message.len() {
        if message[scan..].starts_with(b"-----") {
            let line_end = message[scan..]
                .iter()
                .position(|&b| b == b'\n')
                .map_or(message.len(), |rel| scan + rel);
            let raw_line = &message[scan..line_end];
            let line = raw_line.strip_suffix(b"\r").unwrap_or(raw_line);
            if line != SIG_HEADER {
                return Err(StoreError::Signature(
                    "invalid cleartext message: unexpected armor delimiter before PGP signature"
                        .to_owned(),
                ));
            }
            return Ok(scan);
        }
        match message[scan..].iter().position(|&b| b == b'\n') {
            Some(rel_nl) => scan += rel_nl + 1,
            None => break,
        }
    }
    Err(StoreError::Signature(
        "invalid cleartext message: missing PGP signature block".to_owned(),
    ))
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
#[path = "signature_tests.rs"]
mod tests;
