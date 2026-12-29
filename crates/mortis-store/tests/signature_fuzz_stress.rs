//! Stress, mutation-fuzz, and security regression suite for
//! `mortis_store::signature` (`PgpVerifier`).
//!
//! Pure-Rust deterministic PRNG byte-mutation + structured extreme OpenPGP
//! armor/packet/cleartext corpus covering:
//! - malformed OpenPGP ASCII armor (CRC24, base64, duplicate/huge headers,
//!   truncated/mismatched/missing footers, >8 KiB dearmor boundaries, >64 KiB
//!   armored keyrings)
//! - malformed binary OpenPGP packets (old/new lengths, indeterminate &
//!   partial body lengths, `u32::MAX` lengths, truncated/zero/nested
//!   subpackets, MPI boundaries, trailing corrupt packets, unexpected tags)
//! - cleartext pre-parse tail-block scanning (abnormal `\r`/`\r\n`/mixed/EOF
//!   newlines, spoofed headers & `-----` smuggling, dash-escaping, multi-byte
//!   UTF-8 boundaries, invalid UTF-8)
//! - `MAX_DETACHED_SIG_BYTES`, packet/candidate caps, and single-pass
//!   cleartext hasher deduplication.

use std::io::{self, Read};
use std::panic::{self, AssertUnwindSafe};
use std::time::Instant;

use mortis_store::signature::{MAX_DETACHED_SIG_BYTES, PgpVerifier, SignatureVerifier};

macro_rules! fixture {
    ($name:literal) => {
        include_bytes!(concat!("fixtures/pgp/", $name)).as_slice()
    };
}

const DATA: &[u8] = fixture!("data.txt");
const SIG_BIN: &[u8] = fixture!("data.txt.sig");
const SIG_ASC: &[u8] = fixture!("data.txt.asc");
const SIG_OTHER: &[u8] = fixture!("data.txt.other.sig");
const CLEARTEXT_ASC: &[u8] = fixture!("cleartext.asc");
const SIGNER_PUB: &[u8] = fixture!("signer.pub.gpg");
const SIGNER_KBX: &[u8] = fixture!("signer.kbx.keyblock");
const OTHER_PUB: &[u8] = fixture!("other.pub.gpg");
const EXPIRED_PUB: &[u8] = fixture!("expired.pub.gpg");
const REVOKED_PUB: &[u8] = fixture!("revoked.pub.gpg");
const UID_REVOKED_PUB: &[u8] = fixture!("uid-revoked.pub.gpg");

/// Deterministic pure-Rust SplitMix64 PRNG (zero external dependencies).
#[derive(Clone)]
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn next_usize(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }

    fn next_u8(&mut self) -> u8 {
        self.next_u64() as u8
    }
}

/// Minimal standard Base64 encoder (RFC 4648, 64-char lines).
fn encode_base64_lines(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut raw = Vec::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        raw.push(TABLE[((n >> 18) & 63) as usize]);
        raw.push(TABLE[((n >> 12) & 63) as usize]);
        raw.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 63) as usize]
        } else {
            b'='
        });
        raw.push(if chunk.len() > 2 {
            TABLE[(n & 63) as usize]
        } else {
            b'='
        });
    }
    let mut out = String::with_capacity(raw.len() + raw.len() / 64 + 1);
    for line in raw.chunks(64) {
        out.push_str(std::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out
}

fn armor_block(block_type: &str, headers: &str, body: &[u8], footer: &str) -> Vec<u8> {
    let mut s = format!("-----BEGIN {block_type}-----\n{headers}\n");
    s.push_str(&encode_base64_lines(body));
    s.push_str(footer);
    s.into_bytes()
}

fn signer_verifier() -> PgpVerifier {
    PgpVerifier::from_keyblocks(vec![SIGNER_PUB.to_vec()]).unwrap()
}

fn multi_key_verifier() -> PgpVerifier {
    PgpVerifier::from_keyblocks(vec![SIGNER_PUB.to_vec(), OTHER_PUB.to_vec()]).unwrap()
}

fn panic_payload_string(payload: Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_owned()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "<non-string panic payload>".to_owned()
    }
}

/// Applies 1..=4 deterministic structural/byte mutations to `seed`.
fn mutate(rng: &mut Rng, seed: &[u8], max_len: usize) -> Vec<u8> {
    const TOKENS: &[&[u8]] = &[
        b"\r",
        b"\n",
        b"\r\n",
        b"\r\r\n",
        b"-----",
        b"-----BEGIN PGP SIGNED MESSAGE-----\n",
        b"-----BEGIN PGP SIGNATURE-----\n",
        b"-----END PGP SIGNATURE-----\n",
        b"-----END PGP MESSAGE-----\n",
        b"- ",
        b"- -----",
        b"Hash: SHA512\n",
        b"=",
        b"=AAAA\n",
        b"\x00",
        b"\xff\xff\xff\xff\xff",
        b"\xc2\xff\xff\xff\xff\xff",
        b"\xc2\xfe",
        b"\x88\x00",
        b"\x8b",
        "é".as_bytes(),
        "中".as_bytes(),
        "🦀".as_bytes(),
        &[0xef, 0xbb, 0xbf],
        &[0xc0, 0xaf],
        &[0xf4, 0x90, 0x80, 0x80],
    ];
    const EXTREME: &[u8] = &[
        0x00, 0x01, 0x0a, 0x0d, 0x20, 0x2d, 0x3d, 0x7f, 0x80, 0xbf, 0xc0, 0xc2, 0xe0, 0xfe, 0xff,
    ];

    let mut buf = seed.to_vec();
    let ops = 1 + rng.next_usize(4);
    for _ in 0..ops {
        match rng.next_usize(8) {
            0 if !buf.is_empty() => {
                let idx = rng.next_usize(buf.len());
                buf[idx] ^= 1u8 << rng.next_usize(8);
            }
            1 if !buf.is_empty() => {
                let idx = rng.next_usize(buf.len());
                buf[idx] = EXTREME[rng.next_usize(EXTREME.len())];
            }
            2 if !buf.is_empty() => {
                let cut = rng.next_usize(buf.len());
                buf.truncate(cut);
            }
            3 if !buf.is_empty() => {
                let start = rng.next_usize(buf.len());
                let del = 1 + rng.next_usize((buf.len() - start).min(32));
                buf.drain(start..start + del);
            }
            4 => {
                let tok = TOKENS[rng.next_usize(TOKENS.len())];
                if buf.len() + tok.len() <= max_len {
                    let pos = rng.next_usize(buf.len() + 1);
                    buf.splice(pos..pos, tok.iter().copied());
                }
            }
            5 if !buf.is_empty() => {
                let start = rng.next_usize(buf.len());
                let len = (1 + rng.next_usize(32)).min(buf.len() - start);
                if buf.len() + len <= max_len {
                    let chunk = buf[start..start + len].to_vec();
                    let dst = rng.next_usize(buf.len() + 1);
                    buf.splice(dst..dst, chunk);
                }
            }
            6 if !buf.is_empty() => {
                let start = rng.next_usize(buf.len());
                let span = (1 + rng.next_usize(16)).min(buf.len() - start);
                for b in &mut buf[start..start + span] {
                    *b = rng.next_u8();
                }
            }
            _ => {
                let repl: &[u8] = if rng.next_usize(2) == 0 {
                    b"\r"
                } else {
                    b"\r\n"
                };
                let mut out = Vec::with_capacity(buf.len() + 32);
                for &b in &buf {
                    if b == b'\n' && out.len() + repl.len() <= max_len {
                        out.extend_from_slice(repl);
                    } else if out.len() < max_len {
                        out.push(b);
                    }
                }
                buf = out;
            }
        }
    }
    buf
}

/// Chunked reader returning at most `step` bytes per `read` to stress
/// `StreamHasher` CR/LF split-boundary handling.
struct ChunkedReader<'a> {
    data: &'a [u8],
    step: usize,
}

impl Read for ChunkedReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.data.is_empty() {
            return Ok(0);
        }
        let n = self.data.len().min(buf.len()).min(self.step.max(1));
        buf[..n].copy_from_slice(&self.data[..n]);
        self.data = &self.data[n..];
        Ok(n)
    }
}

#[test]
fn probe_armored_detached_over_8k_bad_footer_no_panic() {
    let v = signer_verifier();
    // 56 copies of SIG_BIN = 8,232 binary bytes (> 8 KiB BufReader capacity),
    // ~11.2 KiB ASCII armor (well under MAX_DETACHED_SIG_BYTES = 64 KiB).
    let big_bin = SIG_BIN.repeat(56);
    let mut single_span = vec![0xC2, 0xFF, 0x00, 0x00, 0x30, 0x00];
    single_span.resize(8400, 0x04);
    let mut valid_plus_span = SIG_BIN.to_vec();
    valid_plus_span.extend_from_slice(&single_span);

    let cases: [(&str, Vec<u8>); 8] = [
        (
            "56_sigs_missing_footer",
            armor_block("PGP SIGNATURE", "", &big_bin, ""),
        ),
        (
            "56_sigs_truncated_footer",
            armor_block("PGP SIGNATURE", "", &big_bin, "-----END PGP"),
        ),
        (
            "56_sigs_invalid_footer",
            armor_block("PGP SIGNATURE", "", &big_bin, "-----END GARBAGE-----\n"),
        ),
        (
            "56_sigs_mismatched_footer",
            armor_block("PGP SIGNATURE", "", &big_bin, "-----END PGP MESSAGE-----\n"),
        ),
        (
            "span_8400_missing_footer",
            armor_block("PGP SIGNATURE", "", &single_span, ""),
        ),
        (
            "span_8400_invalid_footer",
            armor_block("PGP SIGNATURE", "", &single_span, "-----END INVALID-----\n"),
        ),
        (
            "valid_sig_plus_span_missing_footer",
            armor_block("PGP SIGNATURE", "", &valid_plus_span, ""),
        ),
        (
            "valid_sig_plus_span_mismatched_footer",
            armor_block(
                "PGP SIGNATURE",
                "",
                &valid_plus_span,
                "-----END PGP MESSAGE-----\n",
            ),
        ),
    ];

    for (name, armored) in &cases {
        assert!(armored.len() <= MAX_DETACHED_SIG_BYTES, "{name}");
        let res = panic::catch_unwind(AssertUnwindSafe(|| {
            let mut d = DATA;
            v.verify_detached(&mut d, armored)
        }));
        match res {
            Err(p) => panic!(
                "PANIC in {name} (len={}): {}",
                armored.len(),
                panic_payload_string(p)
            ),
            Ok(Ok(())) => panic!("ACCEPTED malformed armor in {name} (len={})", armored.len()),
            Ok(Err(_)) => {}
        }
    }
}

#[test]
fn probe_armored_keyblock_over_8k_bad_footer_and_large_valid_keyring() {
    let many_keys = SIGNER_PUB.repeat(15); // 8,880 B (> 8 KiB BufReader)
    let mut single_span = SIGNER_PUB.to_vec();
    single_span.extend_from_slice(&[0xC6, 0xFF, 0x00, 0x00, 0x30, 0x00]);
    single_span.resize(8400, 0x04);

    let malformed = [
        ("pubkey_15x_missing_footer", armor_block("PGP PUBLIC KEY BLOCK", "", &many_keys, "")),
        ("pubkey_15x_invalid_footer", armor_block("PGP PUBLIC KEY BLOCK", "", &many_keys, "-----END BAD-----\n")),
        ("pubkey_span_missing_footer", armor_block("PGP PUBLIC KEY BLOCK", "", &single_span, "")),
        ("armored_file_span_invalid_footer", armor_block("PGP ARMORED FILE", "", &single_span, "-----END BAD-----\n")),
        (
            "pubkey_oversized_header_70k",
            format!(
                "-----BEGIN PGP PUBLIC KEY BLOCK-----\n{}\n{}\n-----END PGP PUBLIC KEY BLOCK-----\n",
                "Comment: pad\n".repeat(6_000),
                encode_base64_lines(SIGNER_PUB)
            )
            .into_bytes(),
        ),
    ];

    for (name, armored) in malformed {
        let res = panic::catch_unwind(AssertUnwindSafe(|| {
            PgpVerifier::from_keyblocks(vec![armored.clone()])
        }));
        match res {
            Err(p) => panic!("PANIC in {name}: {}", panic_payload_string(p)),
            Ok(Ok(_)) => panic!("unexpectedly parsed malformed keyblock {name}"),
            Ok(Err(_)) => {}
        }
    }

    // Valid ASCII-armored keyring larger than MAX_DETACHED_SIG_BYTES (~100 KiB)
    // must still parse cleanly (only headers/footers are capped at 64 KiB).
    let large_valid_ring = armor_block(
        "PGP PUBLIC KEY BLOCK",
        "Version: test\n",
        &SIGNER_PUB.repeat(130),
        "-----END PGP PUBLIC KEY BLOCK-----\n",
    );
    assert!(large_valid_ring.len() > MAX_DETACHED_SIG_BYTES);
    let v = PgpVerifier::from_keyblocks(vec![large_valid_ring]).unwrap();
    let mut d = DATA;
    v.verify_detached(&mut d, SIG_BIN).unwrap();
}

#[test]
fn probe_cleartext_smuggling_and_spoofed_headers() {
    let v = signer_verifier();
    let orig = std::str::from_utf8(CLEARTEXT_ASC).unwrap();
    assert_eq!(
        v.verify_cleartext(CLEARTEXT_ASC).unwrap(),
        b"DATA a 1\n- dashed line\nFrom here\n"
    );

    let must_reject: Vec<(&str, Vec<u8>)> = vec![
        (
            "smuggled_spoofed_marker",
            orig.replace(
                "-----BEGIN PGP SIGNATURE-----",
                "-----SPOOFED\nDIST evil.tar.gz 1 SHA512 deadbeef\n-----BEGIN PGP SIGNATURE-----",
            )
            .into_bytes(),
        ),
        (
            "smuggled_bare_five_dashes",
            orig.replace(
                "-----BEGIN PGP SIGNATURE-----",
                "-----\nINJECTED\n-----BEGIN PGP SIGNATURE-----",
            )
            .into_bytes(),
        ),
        (
            "smuggled_fake_end_marker",
            orig.replace(
                "-----BEGIN PGP SIGNATURE-----",
                "-----END PGP SIGNED MESSAGE-----\nINJECTED\n-----BEGIN PGP SIGNATURE-----",
            )
            .into_bytes(),
        ),
        (
            "smuggled_nested_begin_signed_message_before_sig",
            orig.replace(
                "-----BEGIN PGP SIGNATURE-----",
                "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nevil\n-----BEGIN PGP SIGNATURE-----",
            )
            .into_bytes(),
        ),
        ("leading_garbage", format!("junk\n{orig}").into_bytes()),
        ("utf8_bom_prefix", [&[0xEF, 0xBB, 0xBF][..], CLEARTEXT_ASC].concat()),
        ("trailing_garbage", format!("{orig}\nextra\n").into_bytes()),
        ("duplicate_sig_block_after_end", format!("{orig}\n{}", std::str::from_utf8(SIG_ASC).unwrap()).into_bytes()),
        ("not_dash_escaped_header", orig.replace("Hash: SHA512\n", "Hash: SHA512\nNotDashEscaped: yes\n").into_bytes()),
        ("bare_cr_only", orig.replace('\n', "\r").into_bytes()),
        ("double_cr_lf_header_sep", orig.replace("Hash: SHA512\n\n", "Hash: SHA512\r\n\r\r\n").into_bytes()),
        ("missing_blank_line", orig.replace("Hash: SHA512\n\n", "Hash: SHA512\n").into_bytes()),
        ("invalid_utf8_in_body", {
            let mut b = CLEARTEXT_ASC.to_vec();
            let pos = b.windows(4).position(|w| w == b"DATA").unwrap();
            b.splice(pos..pos, [0xff, 0xfe]);
            b
        }),
        (
            "utf8_multibyte_adjacent_to_markers",
            format!(
                "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n\
                 🦀é中\n- 🦀-----BEGIN PGP SIGNATURE-----\r\n\
                 é中🦀\r-----FAKE\n\
                 -----BEGIN PGP SIGNATURE-----\n\n{}\n-----END PGP SIGNATURE-----",
                "AAAA".repeat(16)
            )
            .into_bytes(),
        ),
        ("utf8_no_trailing_newline_eof", "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n🦀é中".as_bytes().to_vec()),
        ("utf8_trunc_at_five_dashes_no_nl", "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n🦀é中\n-----".as_bytes().to_vec()),
        ("cleartext_over_8k_sig_missing_footer", {
            let mut m = b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nbody\n".to_vec();
            m.extend_from_slice(&armor_block("PGP SIGNATURE", "", &SIG_BIN.repeat(56), ""));
            m
        }),
        ("cleartext_over_8k_sig_invalid_footer", {
            let mut m = b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nbody\n".to_vec();
            m.extend_from_slice(&armor_block("PGP SIGNATURE", "", &SIG_BIN.repeat(56), "-----END INVALID-----\n"));
            m
        }),
    ];

    for (name, input) in &must_reject {
        let res = panic::catch_unwind(AssertUnwindSafe(|| v.verify_cleartext(input)));
        match res {
            Err(p) => panic!("PANIC in {name}: {}", panic_payload_string(p)),
            Ok(Ok(out)) => panic!(
                "ACCEPTED {name} (output {:?})",
                String::from_utf8_lossy(&out)
            ),
            Ok(Err(_)) => {}
        }
    }

    // Valid edge cases: no trailing newline after END, and mixed LF/CRLF endings.
    assert_eq!(
        v.verify_cleartext(orig.trim_end_matches('\n').as_bytes())
            .unwrap(),
        b"DATA a 1\n- dashed line\nFrom here\n"
    );
    let mixed = orig
        .replace("DATA a 1\n", "DATA a 1\r\n")
        .replace("- - dashed line\n", "- - dashed line\r\n");
    assert_eq!(
        v.verify_cleartext(mixed.as_bytes()).unwrap(),
        b"DATA a 1\n- dashed line\nFrom here\n"
    );
}

#[test]
fn probe_memory_caps_and_extreme_packets() {
    let v = multi_key_verifier();

    // 1. Exact MAX_DETACHED_SIG_BYTES boundary (65535, 65536, 65537)
    for delta in [-1isize, 0, 1] {
        let len = (MAX_DETACHED_SIG_BYTES as isize + delta) as usize;
        let payload = vec![0xC2u8; len];
        let mut d = DATA;
        let err = v.verify_detached(&mut d, &payload).unwrap_err().to_string();
        if delta > 0 {
            assert!(
                err.contains("limit"),
                "expected size limit error, got {err}"
            );
        }
    }

    // 2. Cleartext signature tail exact MAX_DETACHED_SIG_BYTES boundary
    let prefix = b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nbody\n";
    for delta in [-1isize, 0, 1] {
        let sig_len = (MAX_DETACHED_SIG_BYTES as isize + delta) as usize;
        let mut msg = prefix.to_vec();
        let hdr = b"-----BEGIN PGP SIGNATURE-----\n\n";
        let ftr = b"\n-----END PGP SIGNATURE-----\n";
        msg.extend_from_slice(hdr);
        msg.resize(prefix.len() + sig_len - ftr.len(), b'A');
        msg.extend_from_slice(ftr);
        assert_eq!(msg.len() - prefix.len(), sig_len);
        let err = v.verify_cleartext(&msg).unwrap_err().to_string();
        if delta > 0 {
            assert!(
                err.contains("limit"),
                "expected cleartext size limit, got {err}"
            );
        }
    }

    // 3. Huge cleartext Hash header (> 64 KiB) rejected pre-parse
    let mut huge_hdr = b"-----BEGIN PGP SIGNED MESSAGE-----\n".to_vec();
    for _ in 0..6_000 {
        huge_hdr.extend_from_slice(b"Hash: SHA512\n");
    }
    huge_hdr.extend_from_slice(b"\nbody\n");
    huge_hdr.extend_from_slice(SIG_ASC);
    let hdr_err = v.verify_cleartext(&huge_hdr).unwrap_err().to_string();
    assert!(hdr_err.contains("header exceeds"), "{hdr_err}");

    // 4. Cleartext with 15,000 tiny unknown-version Signature packets inside 64 KiB
    //    must fail fast at the 64-packet limit.
    let tiny_unknown_sigs = [0xC2u8, 0x01, 0x05].repeat(15_000);
    let armored_many = armor_block(
        "PGP SIGNATURE",
        "",
        &tiny_unknown_sigs,
        "-----END PGP SIGNATURE-----\n",
    );
    assert!(armored_many.len() <= MAX_DETACHED_SIG_BYTES);
    let mut ct_many = b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nbody\n".to_vec();
    ct_many.extend_from_slice(&armored_many);
    let t0 = Instant::now();
    let many_err = v.verify_cleartext(&ct_many).unwrap_err().to_string();
    assert!(many_err.contains("packet limit"), "{many_err}");
    assert!(
        t0.elapsed().as_secs() < 2,
        "15k unknown sigs took {:?}",
        t0.elapsed()
    );

    // 5. Detached binary with valid sig + trailing corrupt/truncated/unexpected packets
    //    MUST fail closed (matching GnuPG).
    for trailing in [
        vec![0xC2, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x04, 0x00],
        vec![0xC2],
        OTHER_PUB.to_vec(),
    ] {
        let mut combined = SIG_BIN.to_vec();
        combined.extend_from_slice(&trailing);
        let mut d = DATA;
        assert!(v.verify_detached(&mut d, &combined).is_err());
    }

    // 6. Extreme crafted binary OpenPGP packets & armor edge cases (no panic, no OOM)
    let extreme_packets: Vec<(&str, Vec<u8>)> = vec![
        ("old_tag2_u32_max", vec![0x8A, 0xFF, 0xFF, 0xFF, 0xFF, 0x04, 0x00, 0x01, 0x08]),
        ("old_tag2_indet", vec![0x8B, 0x04, 0x00, 0x16, 0x08, 0x00, 0x00, 0x00, 0x00]),
        ("new_tag2_u32_max", vec![0xC2, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x04, 0x00]),
        ("new_tag2_partial_512", vec![0xC2, 0xE9, 0x04, 0x00]),
        ("new_tag2_partial_1gb", vec![0xC2, 0xFE, 0x04, 0x00]),
        ("new_tag2_partial_1b", vec![0xC2, 0xE0, 0x04, 0x00]),
        ("new_tag11_partial_1gb", vec![0xCB, 0xFE, b'b', 0x00, 0, 0, 0, 0]),
        ("new_tag8_partial_1gb", vec![0xC8, 0xFE, 0x01, 0x00]),
        ("v6_sig_hsub_u32_max", vec![0xC2, 0x10, 0x06, 0x00, 0x16, 0x08, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]),
        ("v4_sig_zero_subpacket", vec![0xC2, 0x0B, 0x04, 0x00, 0x16, 0x08, 0x00, 0x02, 0x00, 0x02, 0, 0, 0]),
        ("v4_sig_subpkt_u32_max", vec![0xC2, 0x0E, 0x04, 0x00, 0x16, 0x08, 0x00, 0x06, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02, 0, 0]),
        ("v4_nested_embedded_sig", vec![
            0xC2, 0x20, 0x04, 0x18, 0x16, 0x08, 0x00, 0x18, 0x17, 0x20, 0x04, 0x19,
            0x16, 0x08, 0x00, 0x0E, 0x0D, 0x20, 0x04, 0x19, 0x16, 0x08, 0x00, 0x04,
            0x03, 0x20, 0x04, 0x19, 0, 0, 0, 0, 0, 0,
        ]),
        ("v4_sig_rsa_mpi_65535", vec![0xC2, 0x0E, 0x04, 0x00, 0x01, 0x08, 0, 0, 0, 0, 0xAA, 0xBB, 0xFF, 0xFF, 0x01, 0x02]),
        ("v4_sig_rsa_mpi_16384_trunc", vec![0xC2, 0x0E, 0x04, 0x00, 0x01, 0x08, 0, 0, 0, 0, 0xAA, 0xBB, 0x40, 0x00, 0x01, 0x02]),
        ("all_64_tags_zero_len", (0u8..64).flat_map(|tag| [0xC0 | tag, 0x00]).collect()),
        ("armor_bad_crc24", String::from_utf8(SIG_ASC.to_vec()).unwrap().replace("=RAA9", "=ZZZZ").into_bytes()),
        ("armor_huge_equals_footer", format!("-----BEGIN PGP SIGNATURE-----\n\nAAAA\n{}\n-----END PGP SIGNATURE-----\n", "=".repeat(60_000)).into_bytes()),
        ("armor_huge_headers_60k", format!("-----BEGIN PGP SIGNATURE-----\n{}\nAAAA\n-----END PGP SIGNATURE-----\n", "X-Test: value\n".repeat(4_000)).into_bytes()),
        ("armor_duplicate_headers", format!("-----BEGIN PGP SIGNATURE-----\nVersion: 1\nVersion: 2\nComment:\n\n{}\n-----END PGP SIGNATURE-----\n", encode_base64_lines(SIG_BIN)).into_bytes()),
        ("pubkey_v4_rsa_zero_mpis", vec![0xC6, 0x0A, 0x04, 0x65, 0, 0, 0, 0x01, 0, 0, 0, 0]),
        ("pubkey_v3_rsa_zero_mpis", vec![0xC6, 0x0C, 0x03, 0x65, 0, 0, 0, 0, 0, 0x01, 0, 0, 0, 0]),
        ("pubkey_v4_dsa_zero_mpis", vec![0xC6, 0x0E, 0x04, 0x65, 0, 0, 0, 0x11, 0, 0, 0, 0, 0, 0, 0, 0]),
        ("pubkey_v4_ecdsa_empty_mpi", vec![0xC6, 0x11, 0x04, 0x65, 0, 0, 0, 0x13, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0, 0]),
        ("skesk_v6_argon2_extreme", vec![0xC3, 0x1A, 0x06, 0x18, 0x09, 0x02, 0x14, 0x04, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0x00]),
    ];

    for (name, pkt) in &extreme_packets {
        let res = panic::catch_unwind(AssertUnwindSafe(|| {
            let mut d = DATA;
            let _ = v.verify_detached(&mut d, pkt);
            let _ = PgpVerifier::from_keyblocks(vec![pkt.clone()]);
        }));
        assert!(
            res.is_ok(),
            "PANIC on extreme packet {name}: {}",
            panic_payload_string(res.unwrap_err())
        );
    }

    // 7. Crafted issuer-matching signatures exercising both single-candidate and
    //    multi-candidate (`StreamHasher` + `verify_candidate_with_base_hasher`) paths.
    let issuer_key_id = [0x73u8, 0xa6, 0x7e, 0xb6, 0xe2, 0x26, 0x91, 0xa0];
    let created = [0x6bu8, 0x2b, 0xac, 0xac];
    let build_v4 = |sig_type: u8, pub_alg: u8, hash_alg: u8, extra_hsub: &[u8], sig_tail: &[u8]| {
        let mut hsub = vec![
            0x05, 0x02, created[0], created[1], created[2], created[3], 0x09, 0x10,
        ];
        hsub.extend_from_slice(&issuer_key_id);
        hsub.extend_from_slice(extra_hsub);
        let mut body = vec![0x04, sig_type, pub_alg, hash_alg];
        body.extend_from_slice(&(hsub.len() as u16).to_be_bytes());
        body.extend_from_slice(&hsub);
        body.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // usub_len=0 + ls_hash
        body.extend_from_slice(sig_tail);
        let mut pkt = vec![0xC2, body.len() as u8];
        pkt.extend_from_slice(&body);
        pkt
    };
    let build_v3 = |sig_type: u8, pub_alg: u8, hash_alg: u8, sig_tail: &[u8]| {
        let mut body = vec![0x03, 0x05, sig_type];
        body.extend_from_slice(&created);
        body.extend_from_slice(&issuer_key_id);
        body.extend_from_slice(&[pub_alg, hash_alg, 0x00, 0x00]);
        body.extend_from_slice(sig_tail);
        let mut pkt = vec![0xC2, body.len() as u8];
        pkt.extend_from_slice(&body);
        pkt
    };

    let issuer_crafted: Vec<(&str, Vec<u8>)> = vec![
        (
            "v4_issuer_rsa_zero_mpi",
            build_v4(0x00, 0x01, 0x08, &[], &[0x00, 0x00]),
        ),
        (
            "v4_issuer_eddsa_zero_mpis",
            build_v4(0x00, 0x16, 0x08, &[], &[0, 0, 0, 0]),
        ),
        ("v4_issuer_eddsa_33b_mpi", {
            let mut tail = vec![0x01, 0x08];
            tail.extend_from_slice(&[0xFF; 33]);
            tail.extend_from_slice(&[0x00, 0x08, 0x01]);
            build_v4(0x00, 0x16, 0x08, &[], &tail)
        }),
        (
            "v4_issuer_ed25519_native",
            build_v4(0x00, 0x1B, 0x08, &[], &[0xAB; 64]),
        ),
        (
            "v4_issuer_unknown_pubalg",
            build_v4(0x00, 99, 0x08, &[], &[0x01, 0x02]),
        ),
        (
            "v4_issuer_text_mode",
            build_v4(0x01, 0x16, 0x08, &[], &[0x00, 0x08, 0x01, 0x00, 0x08, 0x02]),
        ),
        (
            "v4_issuer_critical_unknown_subpkt",
            build_v4(0x00, 0x16, 0x08, &[0x02, 0x80 | 99, 0x42], &[0, 0, 0, 0]),
        ),
        ("v3_issuer_eddsa", build_v3(0x00, 0x16, 0x08, &[0, 0, 0, 0])),
        ("v6_issuer_vs_v4_key", {
            let hsub = [&[0x05u8, 0x02][..], &created, &[0x09, 0x10], &issuer_key_id].concat();
            let mut body = vec![0x06, 0x00, 0x16, 0x08];
            body.extend_from_slice(&(hsub.len() as u32).to_be_bytes());
            body.extend_from_slice(&hsub);
            body.extend_from_slice(&[0, 0, 0, 0, 0, 0, 16]);
            body.extend_from_slice(&[0x11; 16]);
            body.extend_from_slice(&[0, 0, 0, 0]);
            let mut pkt = vec![0xC2, body.len() as u8];
            pkt.extend_from_slice(&body);
            pkt
        }),
    ];

    let text_payload = b"line1\r\nline2\nline3\rline4\r\r\nend\r";
    for (name, sig) in &issuer_crafted {
        let mut r1 = ChunkedReader {
            data: text_payload,
            step: 1,
        };
        assert!(v.verify_detached(&mut r1, sig).is_err(), "single {name}");
        let doubled = [sig.as_slice(), sig.as_slice()].concat();
        let mut r2 = ChunkedReader {
            data: text_payload,
            step: 1,
        };
        assert!(
            v.verify_detached(&mut r2, &doubled).is_err(),
            "multi {name}"
        );
    }

    // 8. Multi-candidate streaming across 1-byte chunks
    let mut bad_sig = SIG_BIN.to_vec();
    *bad_sig.last_mut().unwrap() ^= 0xFF;
    let combined = [bad_sig.as_slice(), SIG_BIN].concat();
    for step in [1usize, 2, 3, 7, 64] {
        let mut r = ChunkedReader { data: DATA, step };
        v.verify_detached(&mut r, &combined).unwrap();
    }

    // 9. Cleartext single-pass deduplication + MAX_DETACHED_CANDIDATES under
    //    duplicate keyring entries (4x same key x 64 forged matching sigs over 256 KiB).
    let dup_v = PgpVerifier::from_keyblocks(vec![SIGNER_PUB.to_vec(); 4]).unwrap();
    let forged_64 = bad_sig.repeat(64);
    let armored_64 = armor_block(
        "PGP SIGNATURE",
        "",
        &forged_64,
        "-----END PGP SIGNATURE-----\n",
    );
    assert!(armored_64.len() <= MAX_DETACHED_SIG_BYTES);
    let mut big_ct = b"-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n".to_vec();
    for _ in 0..4096 {
        big_ct.extend_from_slice(
            b"DATA pkg 1 0123456789abcdef0123456789abcdef0123456789abcdef01234567\n",
        );
    }
    big_ct.extend_from_slice(&armored_64);
    let t_ct = Instant::now();
    assert!(dup_v.verify_cleartext(&big_ct).is_err());
    eprintln!(
        "cleartext 256KiB x 64 forged sigs x 4 dup keys (deduped): {:?}",
        t_ct.elapsed()
    );
}

#[test]
fn fuzz_detached_binary_and_armored_mutations() {
    let v = multi_key_verifier();
    let multi_sig = [SIG_OTHER, SIG_BIN].concat();
    let seeds: &[&[u8]] = &[SIG_BIN, SIG_ASC, &multi_sig];

    let mut rng = Rng::new(0x516_DE7A_C4ED_0001);
    let iterations = 4_000usize;
    let start = Instant::now();
    let wrong_data = b"tampered payload\n";

    for iter in 0..iterations {
        let seed = seeds[iter % seeds.len()];
        let mutated = mutate(&mut rng, seed, MAX_DETACHED_SIG_BYTES + 256);
        let res = panic::catch_unwind(AssertUnwindSafe(|| {
            let mut d = wrong_data.as_slice();
            v.verify_detached(&mut d, &mutated)
        }));
        match res {
            Err(p) => panic!(
                "detached fuzz panic at iter={iter} len={}: {}",
                mutated.len(),
                panic_payload_string(p)
            ),
            Ok(Ok(())) => panic!("detached fuzz forgery at iter={iter}"),
            Ok(Err(_)) => {}
        }
    }
    eprintln!("fuzz_detached: {iterations} iters in {:?}", start.elapsed());
}

#[test]
fn fuzz_cleartext_mutations_and_abnormal_newlines() {
    let v = multi_key_verifier();
    let crlf_ct = String::from_utf8(CLEARTEXT_ASC.to_vec())
        .unwrap()
        .replace('\n', "\r\n")
        .into_bytes();
    let utf8_ct = format!(
        "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n\
         héllo 🦀 世界\n- -----BEGIN PGP SIGNATURE-----\n{}",
        std::str::from_utf8(SIG_ASC).unwrap()
    )
    .into_bytes();
    let empty_ct = format!(
        "-----BEGIN PGP SIGNED MESSAGE-----\r\nHash: SHA512\r\n\r\n{}",
        std::str::from_utf8(SIG_ASC).unwrap()
    )
    .into_bytes();

    let seeds: &[&[u8]] = &[CLEARTEXT_ASC, &crlf_ct, &utf8_ct, &empty_ct];
    let mut rng = Rng::new(0x516_C1EA_47E8_0002);
    let iterations = 3_000usize;
    let start = Instant::now();

    for iter in 0..iterations {
        let seed = seeds[iter % seeds.len()];
        let mutated = mutate(&mut rng, seed, MAX_DETACHED_SIG_BYTES + 256);
        let res = panic::catch_unwind(AssertUnwindSafe(|| v.verify_cleartext(&mutated)));
        match res {
            Err(p) => panic!(
                "cleartext fuzz panic at iter={iter} len={}: {}",
                mutated.len(),
                panic_payload_string(p)
            ),
            Ok(Ok(verified)) => {
                assert_eq!(
                    verified, b"DATA a 1\n- dashed line\nFrom here\n",
                    "iter={iter}: unexpected cleartext accepted!"
                );
            }
            Ok(Err(_)) => {}
        }
    }
    eprintln!(
        "fuzz_cleartext: {iterations} iters in {:?}",
        start.elapsed()
    );
}

#[test]
fn fuzz_keyblock_binary_and_armored_mutations() {
    let armored_pub = armor_block(
        "PGP PUBLIC KEY BLOCK",
        "Version: test\n",
        SIGNER_PUB,
        "-----END PGP PUBLIC KEY BLOCK-----\n",
    );
    let armored_file = armor_block(
        "PGP ARMORED FILE",
        "",
        OTHER_PUB,
        "-----END PGP ARMORED FILE-----\n",
    );
    let seeds: &[&[u8]] = &[
        SIGNER_PUB,
        SIGNER_KBX,
        OTHER_PUB,
        EXPIRED_PUB,
        REVOKED_PUB,
        UID_REVOKED_PUB,
        &armored_pub,
        &armored_file,
    ];

    let mut rng = Rng::new(0x516_6E7B_10C6_0003);
    let iterations = 2_000usize;
    let start = Instant::now();

    for iter in 0..iterations {
        let seed = seeds[iter % seeds.len()];
        let mutated = mutate(&mut rng, seed, 16 * 1024);
        let res = panic::catch_unwind(AssertUnwindSafe(|| {
            PgpVerifier::from_keyblocks(vec![mutated.clone()])
        }));
        if let Err(p) = res {
            panic!(
                "keyblock fuzz panic at iter={iter} len={}: {}",
                mutated.len(),
                panic_payload_string(p)
            );
        }
    }
    eprintln!("fuzz_keyblock: {iterations} iters in {:?}", start.elapsed());
}
