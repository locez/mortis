use pgp::composed::DetachedSignature;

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

#[test]
fn cleartext_preparse_signature_cap_handles_crlf_empty_body_and_dash_escaping() {
    let v = verifier(&[fixture!("signer.pub.gpg")]);

    // 1. Oversized signature armor block (> 64 KiB) is rejected pre-parse for
    //    both LF and CRLF messages, including empty cleartext bodies.
    let huge_sig = format!(
        "-----BEGIN PGP SIGNATURE-----\n\n{}\n-----END PGP SIGNATURE-----\n",
        "A".repeat(MAX_DETACHED_SIG_BYTES + 128)
    );
    for msg in [
        format!("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nbody\n{huge_sig}"),
        format!("-----BEGIN PGP SIGNED MESSAGE-----\r\nHash: SHA512\r\n\r\nbody\r\n{huge_sig}"),
        format!("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n{huge_sig}"),
        format!("-----BEGIN PGP SIGNED MESSAGE-----\r\n\r\n{huge_sig}"),
    ] {
        let err = match v.verify_cleartext(msg.as_bytes()) {
            Err(StoreError::Signature(m)) => m,
            other => panic!("expected signature limit error, got {other:?}"),
        };
        assert!(err.contains("limit"), "{err}");
    }

    // 2. Dash-escaped `- -----BEGIN PGP SIGNATURE-----` inside a > 64 KiB body
    //    must NEVER falsely trigger the signature cap; scanner must locate the
    //    real unescaped signature block at the end.
    let mut big_body = String::from(
        "-----BEGIN PGP SIGNED MESSAGE-----\r\nHash: SHA512\r\n\r\n\
         - -----BEGIN PGP SIGNATURE-----\r\n",
    );
    for _ in 0..1024 {
        big_body.push_str(
            "DATA a 1 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\r\n",
        );
    }
    let expected_sig_start = big_body.len();
    big_body
        .push_str("-----BEGIN PGP SIGNATURE-----\r\n\r\nabcd\r\n-----END PGP SIGNATURE-----\r\n");
    assert!(big_body.len() > MAX_DETACHED_SIG_BYTES);
    assert_eq!(
        locate_cleartext_signature_start(big_body.as_bytes()).unwrap(),
        expected_sig_start
    );

    // 3. Valid CRLF fixture still passes pre-parse scan and verifies cleanly.
    let valid_crlf = String::from_utf8(fixture!("cleartext.asc").to_vec())
        .unwrap()
        .replace('\n', "\r\n");
    assert_eq!(
        v.verify_cleartext(valid_crlf.as_bytes()).unwrap(),
        b"DATA a 1\n- dashed line\nFrom here\n"
    );
}

#[test]
fn explicit_zero_key_flags_forbids_signing_unlike_absent_subpacket() {
    use pgp::packet::{KeyFlags, Subpacket};

    let keys = parse_keyblock(fixture!("other.pub.gpg"));
    let key = &keys[0];
    let primary = &key.primary_key;
    assert!(primary.algorithm().can_sign());
    let base_sig = &key.details.users[0].signatures[0];
    let sig_bytes = base_sig.signature().unwrap().clone();
    let hash_prefix = base_sig.signed_hash_value().unwrap();

    // 1. Explicit KeyFlags([0x00]) subpacket MUST be rejected (not treated as absent).
    let mut zero_cfg = base_sig.config().unwrap().clone();
    zero_cfg
        .hashed_subpackets
        .retain(|s| !matches!(s.data, SubpacketData::KeyFlags(_)));
    let zero_flags = KeyFlags::try_from_reader(&[0x00][..]).unwrap();
    assert_eq!(zero_flags, KeyFlags::default());
    zero_cfg
        .hashed_subpackets
        .push(Subpacket::regular(SubpacketData::KeyFlags(zero_flags)).unwrap());
    let zero_sig = Signature::from_config(zero_cfg, hash_prefix, sig_bytes.clone()).unwrap();
    assert!(
        !primary_allows_signing(&zero_sig, primary),
        "explicit KeyFlags([0x00]) must NOT allow signing"
    );

    // 2. Absent KeyFlags subpacket falls back to algorithm.can_sign() (RFC 9580 §5.2.3.29).
    let mut absent_cfg = base_sig.config().unwrap().clone();
    absent_cfg
        .hashed_subpackets
        .retain(|s| !matches!(s.data, SubpacketData::KeyFlags(_)));
    let absent_sig = Signature::from_config(absent_cfg, hash_prefix, sig_bytes).unwrap();
    assert!(
        primary_allows_signing(&absent_sig, primary),
        "absent KeyFlags subpacket should defer to primary.algorithm().can_sign()"
    );
}

#[test]
fn detached_rejects_trailing_corrupt_packets_and_unexpected_tags() {
    let v = verifier(&[fixture!("signer.pub.gpg")]);

    // 1. Valid signature + trailing truncated packet body fails closed.
    let mut with_corrupt = fixture!("data.txt.sig").to_vec();
    with_corrupt.extend_from_slice(&[0xC2, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x04, 0x00]);
    assert!(detached(&v, DATA, &with_corrupt).is_err());

    // 2. Valid signature + trailing truncated 1-byte packet header fails closed.
    let mut with_trunc_hdr = fixture!("data.txt.sig").to_vec();
    with_trunc_hdr.push(0xC2);
    let err = signature_err(detached(&v, DATA, &with_trunc_hdr));
    assert!(err.contains("truncated packet header"), "{err}");

    // 3. Valid signature + unexpected non-signature packet (PublicKey) fails closed.
    let with_pubkey = [fixture!("data.txt.sig"), fixture!("other.pub.gpg")].concat();
    let err = signature_err(detached(&v, DATA, &with_pubkey));
    assert!(err.contains("unexpected packet"), "{err}");
}

#[test]
fn cleartext_scanner_rejects_spoofed_delimiters_and_oversized_headers() {
    let v = verifier(&[fixture!("signer.pub.gpg")]);
    let orig = std::str::from_utf8(fixture!("cleartext.asc")).unwrap();

    // 1. Unescaped `-----SPOOFED` before `-----BEGIN PGP SIGNATURE-----` fails closed.
    let smuggled = orig.replace(
        "-----BEGIN PGP SIGNATURE-----",
        "-----SPOOFED\nDIST evil.tar.gz 1 SHA512 deadbeef\n-----BEGIN PGP SIGNATURE-----",
    );
    let err = match v.verify_cleartext(smuggled.as_bytes()) {
        Err(StoreError::Signature(m)) => m,
        other => panic!("expected signature error, got {other:?}"),
    };
    assert!(err.contains("unexpected armor delimiter"), "{err}");

    // 2. Oversized cleartext header (> 64 KiB) is rejected pre-parse.
    let mut huge_hdr = b"-----BEGIN PGP SIGNED MESSAGE-----\n".to_vec();
    for _ in 0..6_000 {
        huge_hdr.extend_from_slice(b"Hash: SHA512\n");
    }
    huge_hdr.extend_from_slice(b"\nDATA a 1\n");
    huge_hdr.extend_from_slice(fixture!("data.txt.asc"));
    let err = match locate_cleartext_signature_start(&huge_hdr) {
        Err(StoreError::Signature(m)) => m,
        other => panic!("expected header limit error, got {other:?}"),
    };
    assert!(err.contains("header exceeds"), "{err}");

    // 3. Oversized armored keyblock header (> 64 KiB) is safely rejected by dearmor_to_vec.
    let huge_key_hdr = format!(
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\n{}\nAAAA\n-----END PGP PUBLIC KEY BLOCK-----\n",
        "Comment: x\n".repeat(7_000)
    );
    assert!(parse_keyblock(huge_key_hdr.as_bytes()).is_empty());

    // 4. Cleartext multi-candidate path (`[tampered_sig, valid_sig]`) exercises
    //    `verify_candidates` + `StreamHasher` deduplication and succeeds.
    let ct = fixture!("cleartext.asc");
    let sig_start = locate_cleartext_signature_start(ct).unwrap();
    let valid_sig_raw = dearmor_to_vec(
        &ct[sig_start..],
        &[BlockType::Signature],
        MAX_DETACHED_SIG_BYTES,
    )
    .unwrap();
    let mut bad_sig_raw = valid_sig_raw.clone();
    *bad_sig_raw.last_mut().unwrap() ^= 0xFF;
    let combined_raw = [bad_sig_raw.as_slice(), valid_sig_raw.as_slice()].concat();
    let combined_sigs: Vec<DetachedSignature> = parse_detached_signatures(&combined_raw)
        .unwrap()
        .into_iter()
        .map(DetachedSignature::new)
        .collect();
    let mut armored = Vec::new();
    pgp::armor::write(
        &combined_sigs.as_slice(),
        BlockType::Signature,
        &mut armored,
        None,
        true,
    )
    .unwrap();
    let multi_ct = [&ct[..sig_start], armored.as_slice()].concat();
    assert_eq!(
        v.verify_cleartext(&multi_ct).unwrap(),
        b"DATA a 1\n- dashed line\nFrom here\n"
    );
}
