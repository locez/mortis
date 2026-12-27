//! Seam: OpenPGP signature verification, with the pure-Rust `pgp` provider.
//!
//! Trust model follows Portage's binpkg verification: every key handed to
//! [`PgpVerifier::from_keyblocks`] (i.e. `PORTAGE_GPG_DIR`) is fully trusted,
//! and a signature counts only when GnuPG would report `GOODSIG` — made by a
//! signing-capable, unrevoked, unexpired primary key or bound subkey.

use std::fmt::Display;
use std::io::{self, BufRead, BufReader, Read};
use std::sync::Arc;
use std::sync::mpsc::{self, Receiver};

use pgp::armor::{BlockType, Dearmor};
use pgp::composed::{CleartextSignedMessage, Deserializable, DetachedSignature, SignedPublicKey};
use pgp::crypto::hash::HashAlgorithm;
use pgp::packet::{
    KeyFlags, Packet, PacketParser, PublicKey, PublicSubkey, Signature, SignatureType,
};
use pgp::types::{ExpirationDuration, KeyDetails, Tag, Timestamp};

use crate::StoreError;

/// Clock-skew grace window for signature creation timestamps (5 minutes).
const MAX_CLOCK_SKEW_SECS: u32 = 300;
/// Upper bound on concurrent candidate signature verifiers in a single stream.
const MAX_DETACHED_CANDIDATES: usize = 64;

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

struct ChunkReceiverReader {
    rx: Receiver<Arc<[u8]>>,
    cur: Option<Arc<[u8]>>,
    offset: usize,
}

impl Read for ChunkReceiverReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            if let Some(chunk) = &self.cur {
                let avail = &chunk[self.offset..];
                if !avail.is_empty() {
                    let n = avail.len().min(buf.len());
                    buf[..n].copy_from_slice(&avail[..n]);
                    self.offset += n;
                    return Ok(n);
                }
                self.cur = None;
                self.offset = 0;
            }
            match self.rx.recv() {
                Ok(chunk) => {
                    self.cur = Some(chunk);
                    self.offset = 0;
                }
                Err(_) => return Ok(0),
            }
        }
    }
}

impl SignatureVerifier for PgpVerifier {
    fn verify_detached(&self, data: &mut dyn Read, signature: &[u8]) -> Result<(), StoreError> {
        let (sigs, _) = DetachedSignature::from_reader_many(signature).map_err(sig_err)?;
        let sigs: Vec<Signature> = sigs.flatten().map(|d| d.signature).collect();
        let candidates = self.select_all(&sigs, Timestamp::now())?;
        if candidates.len() == 1 {
            let (sig, signer) = candidates[0];
            return signer.key.verify(sig, data).map_err(sig_err);
        }

        // Single-pass fan-out across all policy-valid issuer-matching candidates
        // so a failing first signature does not mask a subsequent valid one.
        let mut senders = Vec::with_capacity(candidates.len());
        let mut receivers = Vec::with_capacity(candidates.len());
        for _ in 0..candidates.len() {
            let (tx, rx) = mpsc::sync_channel::<Arc<[u8]>>(4);
            senders.push(Some(tx));
            receivers.push(rx);
        }

        let mut results: Vec<Result<(), StoreError>> = Vec::with_capacity(candidates.len());
        let mut read_err: Option<io::Error> = None;

        std::thread::scope(|s| {
            let handles: Vec<_> = candidates
                .iter()
                .zip(receivers)
                .map(|(&(sig, signer), rx)| {
                    s.spawn(move || {
                        let reader = ChunkReceiverReader {
                            rx,
                            cur: None,
                            offset: 0,
                        };
                        signer.key.verify(sig, reader).map_err(sig_err)
                    })
                })
                .collect();

            let mut buf = vec![0u8; 64 * 1024];
            loop {
                match data.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let chunk: Arc<[u8]> = Arc::from(&buf[..n]);
                        for slot in &mut senders {
                            if let Some(tx) = slot
                                && tx.send(Arc::clone(&chunk)).is_err()
                            {
                                *slot = None;
                            }
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        read_err = Some(e);
                        break;
                    }
                }
            }
            drop(senders);

            for h in handles {
                results
                    .push(h.join().unwrap_or_else(|_| {
                        Err(StoreError::Signature("verifier panicked".into()))
                    }));
            }
        });

        if let Some(err) = read_err {
            return Err(StoreError::Signature(format!("read error: {err}")));
        }
        let mut last_err =
            StoreError::Signature("no signature from a trusted signing key".to_owned());
        for res in results {
            match res {
                Ok(()) => return Ok(()),
                Err(e) => last_err = e,
            }
        }
        Err(last_err)
    }

    fn verify_cleartext(&self, message: &[u8]) -> Result<Vec<u8>, StoreError> {
        let (msg, _) = CleartextSignedMessage::from_armor(message).map_err(sig_err)?;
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
    /// newer than signature, and MD5/SHA-1 rejection).
    fn check_policy(&self, sig: &Signature, now: Timestamp) -> Result<(), &'static str> {
        match sig.hash_alg() {
            Some(HashAlgorithm::Md5 | HashAlgorithm::Sha1) => {
                return Err("signature uses weak hash algorithm (MD5/SHA-1)");
            }
            None => return Err("signature has no hash algorithm"),
            Some(_) => {}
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

/// Usable data-signing keys of `key`: nothing if the primary is revoked or
/// lacks a valid self-signature; the primary if its newest self-signature
/// allows signing; every subkey with a valid, unrevoked signing binding.
fn signers_of(key: &SignedPublicKey) -> Vec<Signer> {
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
        .filter(|s| s.verify_key(primary).is_ok());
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
    let expires = expiry(primary.created_at(), self_sig.key_expiration_time());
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
                && s.verify_subkey_binding(primary, &sub.key).is_ok()
        });
        let Some(binding) = newest(valid_bindings).filter(|b| b.key_flags().sign()) else {
            continue;
        };
        let Some(backsig) = binding.embedded_signature() else {
            continue;
        };
        if backsig
            .verify_primary_key_binding(&sub.key, primary)
            .is_err()
        {
            continue;
        }
        let sub_expires = expiry(sub.key.created_at(), binding.key_expiration_time());
        signers.push(Signer {
            key: SignerKey::Subkey(sub.key.clone()),
            expires: [expires, sub_expires].into_iter().flatten().min(),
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
}
