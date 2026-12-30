use super::*;
use crate::cache::parse_md5_cache_entry;
use crate::cache::snapshot::{
    CatStamp, DirStamp, FileStamp, GitFingerprint, LayoutStamp, StampedText,
};

fn sample_fingerprint() -> RepoFingerprint {
    RepoFingerprint {
        repo_name: "test-repo".into(),
        repo_location: "/var/db/repos/test-repo".into(),
        timestamp_chk: Some(StampedText {
            stamp: FileStamp {
                mtime_sec: 1_735_000_000,
                mtime_nsec: 123_456_789,
                size: 32,
            },
            text: "Fri, 26 Dec 2026 12:00:00 +0000".into(),
        }),
        layout_conf: Some(LayoutStamp {
            stamp: FileStamp {
                mtime_sec: 1_735_000_001,
                mtime_nsec: 0,
                size: 48,
            },
            content_hash: Some(0xdead_beef_cafe_babe),
        }),
        git: Some(GitFingerprint {
            head: Some(StampedText {
                stamp: FileStamp {
                    mtime_sec: 1_735_000_002,
                    mtime_nsec: 42,
                    size: 21,
                },
                text: "ref: refs/heads/main".into(),
            }),
            loose_ref: None,
            packed_refs_stamp: Some(FileStamp {
                mtime_sec: 1_735_000_003,
                mtime_nsec: 99,
                size: 128,
            }),
            packed_ref_line: Some(
                "0123456789abcdef0123456789abcdef01234567 refs/heads/main".into(),
            ),
            index_stamp: Some(FileStamp {
                mtime_sec: 1_735_000_003,
                mtime_nsec: 123,
                size: 512,
            }),
        }),
        md5_cache_dir: DirStamp {
            mtime_sec: 1_735_000_004,
            mtime_nsec: 10,
        },
        md5_cache_categories: vec![
            (
                "app-misc".into(),
                CatStamp {
                    dir: DirStamp {
                        mtime_sec: 1_735_000_005,
                        mtime_nsec: 20,
                    },
                    file_count: 1,
                    files_hash: 0x1111_2222_3333_4444,
                },
            ),
            (
                "dev-libs".into(),
                CatStamp {
                    dir: DirStamp {
                        mtime_sec: 1_735_000_006,
                        mtime_nsec: 30,
                    },
                    file_count: 2,
                    files_hash: 0x5555_6666_7777_8888,
                },
            ),
        ],
        eclass_stamp: None,
        repo_root_dir: DirStamp {
            mtime_sec: 1_735_000_007,
            mtime_nsec: 40,
        },
    }
}

fn decode_full_bytes(bytes: &[u8], expected_fp: &RepoFingerprint) -> Option<SnapshotPayload> {
    let hdr_arr: &[u8; HEADER_LEN] = bytes.get(..HEADER_LEN)?.try_into().ok()?;
    let header = decode_header(hdr_arr, bytes.len() as u64)?;
    let meta_start = header.meta.offset as usize;
    let meta_end = header.meta.end()? as usize;
    let meta = decode_meta(bytes.get(meta_start..meta_end)?, header.meta.hash)?;
    if &meta.fingerprint != expected_fp {
        return None;
    }
    decode_full_parallel(bytes.get(meta_end..)?, header.hot_toc.offset, &header, meta)
}

#[test]
fn snapshot_codec_round_trips_sorted_multi_chunk_and_empty_repos() {
    let fp = sample_fingerprint();
    let pkg1 = parse_md5_cache_entry(
        &"dev-libs/openssl-3.4.0-r01".parse().unwrap(),
        "test-repo",
        "EAPI=8\nSLOT=0/3\nKEYWORDS=-* amd64 ~arm64 -sparc * ~* **\n\
         IUSE=+asm -debug static-libs\n\
         DEPEND=sys-libs/zlib\nRDEPEND=sys-libs/zlib:0=\nBDEPEND=dev-lang/perl\n\
         IDEPEND=app-misc/ca-certificates\nPDEPEND=app-misc/post\n\
         SRC_URI=https://example.invalid/openssl.tar.gz\n\
         LICENSE=Apache-2.0\nDESCRIPTION=Crypto library — naïve UTF-8 ✓\n\
         HOMEPAGE=https://example.invalid/\nREQUIRED_USE=asm? ( !debug )\n\
         RESTRICT=test\nPROPERTIES=live\nDEFINED_PHASES=compile configure install\n\
         _md5_=0123456789abcdef0123456789ABCDEF\n",
    )
    .unwrap();
    assert_eq!(
        pkg1.ebuild_md5,
        Some([
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x01, 0x23, 0x45, 0x67, 0x89, 0xab,
            0xcd, 0xef,
        ])
    );
    let pkg2 = parse_md5_cache_entry(
        &"app-misc/minimal-1.0".parse().unwrap(),
        "test-repo",
        "SLOT=0\n",
    )
    .unwrap();
    assert_eq!(pkg2.ebuild_md5, None);
    let warnings = vec!["non-fatal warning".to_owned()];

    let encoded = encode_snapshot(&fp, &[pkg1.clone(), pkg2.clone()], &warnings).unwrap();
    assert_eq!(&encoded[0..4], MAGIC);
    assert_eq!(
        u32::from_le_bytes(encoded[4..8].try_into().unwrap()),
        SNAPSHOT_VERSION
    );

    let decoded = decode_full_bytes(&encoded, &fp).expect("valid snapshot must decode");
    assert_eq!(decoded.packages, vec![pkg2, pkg1]);
    assert_eq!(decoded.warnings, warnings);
    assert_eq!(decoded.packages[1].cpv.version.as_str(), "3.4.0-r01");

    let empty = encode_snapshot(&fp, &[], &warnings).unwrap();
    let empty_decoded = decode_full_bytes(&empty, &fp).expect("empty repo must decode");
    assert!(empty_decoded.packages.is_empty());
    assert_eq!(empty_decoded.warnings, warnings);
}

#[test]
fn decoder_rejects_truncation_bitflips_unsupported_version_trailing_bytes_and_huge_counts() {
    let fp = sample_fingerprint();
    let pkg = parse_md5_cache_entry(
        &"app-misc/hello-1.0".parse().unwrap(),
        "test-repo",
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=Hello\n",
    )
    .unwrap();
    let valid = encode_snapshot(&fp, &[pkg], &[]).unwrap();

    for cut in 0..valid.len() {
        assert_eq!(decode_full_bytes(&valid[..cut], &fp), None, "cut={cut}");
    }
    for pos in 0..valid.len() {
        let mut flipped = valid.clone();
        flipped[pos] ^= 0x01;
        assert_eq!(decode_full_bytes(&flipped, &fp), None, "pos={pos}");
    }

    let mut unsupported_ver = valid.clone();
    unsupported_ver[4..8].copy_from_slice(&(SNAPSHOT_VERSION + 1).to_le_bytes());
    let h = fast_hash64(&unsupported_ver[..HEADER_LEN - 8]);
    unsupported_ver[HEADER_LEN - 8..HEADER_LEN].copy_from_slice(&h.to_le_bytes());
    assert_eq!(decode_full_bytes(&unsupported_ver, &fp), None);

    // Older v1 snapshot header must be cleanly rejected so callers regenerate v2.
    let mut legacy_v1 = valid.clone();
    legacy_v1[4..8].copy_from_slice(&1u32.to_le_bytes());
    let h1 = fast_hash64(&legacy_v1[..HEADER_LEN - 8]);
    legacy_v1[HEADER_LEN - 8..HEADER_LEN].copy_from_slice(&h1.to_le_bytes());
    assert_eq!(decode_full_bytes(&legacy_v1, &fp), None);

    let mut trailing = valid.clone();
    trailing.push(0x00);
    assert_eq!(decode_full_bytes(&trailing, &fp), None);

    let mut bad_meta = BinWriter::with_capacity(128);
    bad_meta.write_fingerprint(&fp);
    bad_meta.write_varuint(usize::MAX);
    let bad_hash = fast_hash64(&bad_meta.buf);
    assert_eq!(decode_meta(&bad_meta.buf, bad_hash), None);
}

#[test]
fn offset_at_handles_max_index_without_overflow_and_varuint_rejects_overlong() {
    assert_eq!(offset_at(&[0u8; 8], usize::MAX / 4), None);
    assert_eq!(offset_at(&[0u8; 8], usize::MAX), None);

    // Non-canonical overlong varuint encodings must be rejected.
    for overlong in [&[0x80u8, 0x00][..], &[0x81, 0x00], &[0x80, 0x80, 0x00]] {
        let mut r = BinReader::new(overlong);
        assert_eq!(r.read_varuint(), None, "overlong={overlong:?}");
    }
    // Canonical zero and multi-byte values decode cleanly.
    for val in [0usize, 1, 127, 128, 16_384, usize::MAX] {
        let mut w = BinWriter::with_capacity(16);
        w.write_varuint(val);
        let mut r = BinReader::new(&w.buf);
        assert_eq!(r.read_varuint(), Some(val));
        assert_eq!(r.remaining(), 0);
    }
}

#[test]
fn encode_snapshot_rejects_oversized_meta_section() {
    let fp = sample_fingerprint();
    let huge_warnings = vec!["w".repeat(1024); (MAX_META_BYTES as usize / 1024) + 2];
    assert_eq!(encode_snapshot(&fp, &[], &huge_warnings), None);
}

#[test]
fn decode_hot_toc_chunks_rejects_zero_cpn_count_when_packages_exist() {
    let fp = sample_fingerprint();
    let pkg = parse_md5_cache_entry(
        &"app-misc/hello-1.0".parse().unwrap(),
        "test-repo",
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\n",
    )
    .unwrap();
    let valid = encode_snapshot(&fp, &[pkg], &[]).unwrap();
    let hdr_arr: &[u8; HEADER_LEN] = valid[..HEADER_LEN].try_into().unwrap();
    let mut header = decode_header(hdr_arr, valid.len() as u64).unwrap();
    let mut hot_toc =
        valid[header.hot_toc.offset as usize..header.hot_toc.end().unwrap() as usize].to_vec();
    // Overwrite `cpn_count` (right after 24-byte chunk desc) with 0 while `total_pkgs == 1`.
    hot_toc[CHUNK_DESC_LEN..CHUNK_DESC_LEN + 4].copy_from_slice(&0u32.to_le_bytes());
    header.hot_toc.hash = fast_hash64(&hot_toc);
    assert_eq!(decode_hot_toc_chunks(&hot_toc, &header), None);
}
