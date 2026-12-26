//! Zero-dependency compact little-endian binary codec for `md5-cache`
//! repository snapshots (`b"MRTS"` + `u32` version + [`RepoFingerprint`] +
//! warnings + [`RepoPkg`]s + trailing 32-byte BLAKE2b-256 digest).

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use mortis_pms::{Cpn, Cpv, IuseEntry, Keyword, Slot, Version};

use super::RepoPkg;
use super::snapshot::{
    DirStamp, FileStamp, GitFingerprint, LayoutStamp, RepoFingerprint, SnapshotPayload, StampedText,
};

type Blake2b256 = Blake2b<U32>;

const MAGIC: &[u8; 4] = b"MRTS";
const FORMAT_VERSION: u32 = 1;
const BLAKE2B_LEN: usize = 32;
const HEADER_LEN: usize = MAGIC.len() + 4;

struct BinWriter {
    buf: Vec<u8>,
}

impl BinWriter {
    fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    fn write_u32_le(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_u64_le(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_i64_le(&mut self, v: i64) {
        self.buf.extend_from_slice(&v.to_le_bytes());
    }

    fn write_varuint(&mut self, v: usize) {
        let mut val = v as u64;
        loop {
            let byte = (val & 0x7f) as u8;
            val >>= 7;
            if val == 0 {
                self.buf.push(byte);
                break;
            }
            self.buf.push(byte | 0x80);
        }
    }

    fn write_str(&mut self, s: &str) {
        self.write_varuint(s.len());
        self.buf.extend_from_slice(s.as_bytes());
    }

    fn write_opt<T>(&mut self, opt: Option<&T>, f: impl FnOnce(&mut Self, &T)) {
        match opt {
            None => self.write_u8(0),
            Some(v) => {
                self.write_u8(1);
                f(self, v);
            }
        }
    }

    fn write_file_stamp(&mut self, s: &FileStamp) {
        self.write_i64_le(s.mtime_sec);
        self.write_i64_le(s.mtime_nsec);
        self.write_u64_le(s.size);
    }

    fn write_dir_stamp(&mut self, s: &DirStamp) {
        self.write_i64_le(s.mtime_sec);
        self.write_i64_le(s.mtime_nsec);
    }

    fn write_stamped_text(&mut self, s: &StampedText) {
        self.write_file_stamp(&s.stamp);
        self.write_str(&s.text);
    }

    fn write_layout_stamp(&mut self, s: &LayoutStamp) {
        self.write_file_stamp(&s.stamp);
        self.write_opt(s.content_hash.as_ref(), |w, &h| w.write_u64_le(h));
    }

    fn write_git_fingerprint(&mut self, g: &GitFingerprint) {
        self.write_opt(g.head.as_ref(), Self::write_stamped_text);
        self.write_opt(g.loose_ref.as_ref(), Self::write_stamped_text);
        self.write_opt(g.packed_refs_stamp.as_ref(), Self::write_file_stamp);
        self.write_opt(g.packed_ref_line.as_ref(), |w, s| w.write_str(s));
    }

    fn write_fingerprint(&mut self, fp: &RepoFingerprint) {
        self.write_str(&fp.repo_name);
        self.write_str(&fp.repo_location);
        self.write_opt(fp.timestamp_chk.as_ref(), Self::write_stamped_text);
        self.write_opt(fp.layout_conf.as_ref(), Self::write_layout_stamp);
        self.write_opt(fp.git.as_ref(), Self::write_git_fingerprint);
        self.write_dir_stamp(&fp.md5_cache_dir);
        self.write_varuint(fp.md5_cache_categories.len());
        for (cat, stamp) in &fp.md5_cache_categories {
            self.write_str(cat);
            self.write_dir_stamp(stamp);
        }
        self.write_dir_stamp(&fp.repo_root_dir);
    }

    fn write_pkg(&mut self, pkg: &RepoPkg) {
        self.write_str(&pkg.cpv.category);
        self.write_str(&pkg.cpv.package);
        self.write_str(pkg.cpv.version.as_str());
        self.write_str(&pkg.eapi);
        self.write_str(&pkg.slot.slot);
        self.write_opt(pkg.slot.subslot.as_ref(), |w, s| w.write_str(s));

        self.write_varuint(pkg.keywords.len());
        for kw in &pkg.keywords {
            match kw {
                Keyword::Stable(arch) => {
                    self.write_u8(0);
                    self.write_str(arch);
                }
                Keyword::Testing(arch) => {
                    self.write_u8(1);
                    self.write_str(arch);
                }
                Keyword::Masked(arch) => {
                    self.write_u8(2);
                    self.write_str(arch);
                }
                Keyword::AllStable => self.write_u8(3),
                Keyword::AllTesting => self.write_u8(4),
                Keyword::All => self.write_u8(5),
                Keyword::Reset => self.write_u8(6),
            }
        }

        self.write_varuint(pkg.iuse.len());
        for entry in &pkg.iuse {
            let tag = match entry.default {
                None => 0,
                Some(false) => 1,
                Some(true) => 2,
            };
            self.write_u8(tag);
            self.write_str(&entry.flag);
        }

        self.write_str(&pkg.depend);
        self.write_str(&pkg.rdepend);
        self.write_str(&pkg.bdepend);
        self.write_str(&pkg.idepend);
        self.write_str(&pkg.pdepend);
        self.write_str(&pkg.src_uri);
        self.write_str(&pkg.license);
        self.write_str(&pkg.description);
        self.write_str(&pkg.homepage);
        self.write_str(&pkg.required_use);
        self.write_str(&pkg.restrict);
        self.write_str(&pkg.properties);

        self.write_varuint(pkg.defined_phases.len());
        for phase in &pkg.defined_phases {
            self.write_str(phase);
        }
    }
}

struct BinReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn read_exact(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.data.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn read_u8(&mut self) -> Option<u8> {
        let b = *self.data.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_u64_le(&mut self) -> Option<u64> {
        let bytes: [u8; 8] = self.read_exact(8)?.try_into().ok()?;
        Some(u64::from_le_bytes(bytes))
    }

    fn read_i64_le(&mut self) -> Option<i64> {
        let bytes: [u8; 8] = self.read_exact(8)?.try_into().ok()?;
        Some(i64::from_le_bytes(bytes))
    }

    fn read_varuint(&mut self) -> Option<usize> {
        let first = self.read_u8()?;
        if first < 0x80 {
            return Some(usize::from(first));
        }
        let mut val = u64::from(first & 0x7f);
        let mut shift = 7u32;
        loop {
            if shift >= 64 {
                return None;
            }
            let b = self.read_u8()?;
            if shift == 63 && b > 1 {
                return None;
            }
            val |= u64::from(b & 0x7f) << shift;
            if b < 0x80 {
                return usize::try_from(val).ok();
            }
            shift += 7;
        }
    }

    fn read_str(&mut self) -> Option<&'a str> {
        let len = self.read_varuint()?;
        let bytes = self.read_exact(len)?;
        std::str::from_utf8(bytes).ok()
    }

    fn read_string(&mut self) -> Option<String> {
        self.read_str().map(str::to_owned)
    }

    fn read_opt<T>(&mut self, f: impl FnOnce(&mut Self) -> Option<T>) -> Option<Option<T>> {
        match self.read_u8()? {
            0 => Some(None),
            1 => Some(Some(f(self)?)),
            _ => None,
        }
    }

    fn read_vec<T>(
        &mut self,
        min_item_bytes: usize,
        mut f: impl FnMut(&mut Self) -> Option<T>,
    ) -> Option<Vec<T>> {
        let count = self.read_varuint()?;
        if count > self.remaining() / min_item_bytes.max(1) {
            return None;
        }
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(f(self)?);
        }
        Some(out)
    }

    fn read_file_stamp(&mut self) -> Option<FileStamp> {
        Some(FileStamp {
            mtime_sec: self.read_i64_le()?,
            mtime_nsec: self.read_i64_le()?,
            size: self.read_u64_le()?,
        })
    }

    fn read_dir_stamp(&mut self) -> Option<DirStamp> {
        Some(DirStamp {
            mtime_sec: self.read_i64_le()?,
            mtime_nsec: self.read_i64_le()?,
        })
    }

    fn read_stamped_text(&mut self) -> Option<StampedText> {
        Some(StampedText {
            stamp: self.read_file_stamp()?,
            text: self.read_string()?,
        })
    }

    fn read_layout_stamp(&mut self) -> Option<LayoutStamp> {
        Some(LayoutStamp {
            stamp: self.read_file_stamp()?,
            content_hash: self.read_opt(Self::read_u64_le)?,
        })
    }

    fn read_git_fingerprint(&mut self) -> Option<GitFingerprint> {
        Some(GitFingerprint {
            head: self.read_opt(Self::read_stamped_text)?,
            loose_ref: self.read_opt(Self::read_stamped_text)?,
            packed_refs_stamp: self.read_opt(Self::read_file_stamp)?,
            packed_ref_line: self.read_opt(Self::read_string)?,
        })
    }

    fn read_fingerprint(&mut self) -> Option<RepoFingerprint> {
        let repo_name = self.read_string()?;
        let repo_location = self.read_string()?;
        let timestamp_chk = self.read_opt(Self::read_stamped_text)?;
        let layout_conf = self.read_opt(Self::read_layout_stamp)?;
        let git = self.read_opt(Self::read_git_fingerprint)?;
        let md5_cache_dir = self.read_dir_stamp()?;
        let md5_cache_categories = self.read_vec(17, |r| {
            let cat = r.read_string()?;
            let stamp = r.read_dir_stamp()?;
            Some((cat, stamp))
        })?;
        let repo_root_dir = self.read_dir_stamp()?;
        Some(RepoFingerprint {
            repo_name,
            repo_location,
            timestamp_chk,
            layout_conf,
            git,
            md5_cache_dir,
            md5_cache_categories,
            repo_root_dir,
        })
    }

    fn read_pkg(&mut self, repo_name: &str) -> Option<RepoPkg> {
        let category = self.read_string()?;
        let package = self.read_string()?;
        let version: Version = self.read_str()?.parse().ok()?;
        let cpn = Cpn {
            category: category.clone(),
            package: package.clone(),
        };
        let cpv = Cpv {
            category,
            package,
            version,
        };
        let eapi = self.read_string()?;
        let slot = Slot {
            slot: self.read_string()?,
            subslot: self.read_opt(Self::read_string)?,
        };
        let keywords = self.read_vec(1, |r| match r.read_u8()? {
            0 => Some(Keyword::Stable(r.read_string()?)),
            1 => Some(Keyword::Testing(r.read_string()?)),
            2 => Some(Keyword::Masked(r.read_string()?)),
            3 => Some(Keyword::AllStable),
            4 => Some(Keyword::AllTesting),
            5 => Some(Keyword::All),
            6 => Some(Keyword::Reset),
            _ => None,
        })?;
        let iuse = self.read_vec(2, |r| {
            let default = match r.read_u8()? {
                0 => None,
                1 => Some(false),
                2 => Some(true),
                _ => return None,
            };
            let flag = r.read_string()?;
            Some(IuseEntry { flag, default })
        })?;
        let depend = self.read_string()?;
        let rdepend = self.read_string()?;
        let bdepend = self.read_string()?;
        let idepend = self.read_string()?;
        let pdepend = self.read_string()?;
        let src_uri = self.read_string()?;
        let license = self.read_string()?;
        let description = self.read_string()?;
        let homepage = self.read_string()?;
        let required_use = self.read_string()?;
        let restrict = self.read_string()?;
        let properties = self.read_string()?;
        let defined_phases = self.read_vec(1, Self::read_string)?;

        Some(RepoPkg {
            cpv,
            cpn,
            repo: repo_name.to_owned(),
            eapi,
            slot,
            keywords,
            iuse,
            depend,
            rdepend,
            bdepend,
            idepend,
            pdepend,
            src_uri,
            license,
            description,
            homepage,
            required_use,
            restrict,
            properties,
            defined_phases,
        })
    }
}

/// Serializes `fp`, `warnings`, and `packages` into the compact binary format
/// with a trailing 32-byte BLAKE2b-256 integrity digest.
pub(super) fn encode_snapshot(
    fp: &RepoFingerprint,
    packages: &[RepoPkg],
    warnings: &[String],
) -> Vec<u8> {
    let est_cap = HEADER_LEN + 256 + packages.len().saturating_mul(384) + BLAKE2B_LEN;
    let mut w = BinWriter::with_capacity(est_cap);
    w.buf.extend_from_slice(MAGIC);
    w.write_u32_le(FORMAT_VERSION);
    w.write_fingerprint(fp);
    w.write_varuint(warnings.len());
    for warn in warnings {
        w.write_str(warn);
    }
    w.write_varuint(packages.len());
    for pkg in packages {
        w.write_pkg(pkg);
    }
    let digest = Blake2b256::digest(&w.buf);
    w.buf.extend_from_slice(&digest);
    w.buf
}

/// Validates header, fingerprint match, trailing BLAKE2b-256 digest, and
/// decodes the payload. Returns `None` on any mismatch or malformed input
/// without panicking.
pub(super) fn decode_snapshot(
    bytes: &[u8],
    expected_fp: &RepoFingerprint,
) -> Option<SnapshotPayload> {
    if bytes.len() < HEADER_LEN + BLAKE2B_LEN {
        return None;
    }
    if bytes.get(0..4) != Some(MAGIC.as_slice()) {
        return None;
    }
    let version = u32::from_le_bytes(bytes.get(4..8)?.try_into().ok()?);
    if version != FORMAT_VERSION {
        return None;
    }

    let (body, trailing_digest) = bytes.split_at(bytes.len() - BLAKE2B_LEN);
    let mut reader = BinReader::new(body.get(HEADER_LEN..)?);

    // Fast-reject stale snapshots by checking the small fingerprint prefix
    // before hashing the full multi-megabyte body.
    let stored_fp = reader.read_fingerprint()?;
    if &stored_fp != expected_fp {
        return None;
    }

    // Verify full-file cryptographic integrity before decoding any packages.
    let computed = Blake2b256::digest(body);
    if computed.as_slice() != trailing_digest {
        return None;
    }

    let warnings = reader.read_vec(1, BinReader::read_string)?;
    let packages = reader.read_vec(20, |r| r.read_pkg(&stored_fp.repo_name))?;
    if reader.remaining() != 0 {
        return None;
    }

    Some(SnapshotPayload { packages, warnings })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cache::parse_md5_cache_entry;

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
            }),
            md5_cache_dir: DirStamp {
                mtime_sec: 1_735_000_004,
                mtime_nsec: 10,
            },
            md5_cache_categories: vec![
                (
                    "app-misc".into(),
                    DirStamp {
                        mtime_sec: 1_735_000_005,
                        mtime_nsec: 20,
                    },
                ),
                (
                    "dev-libs".into(),
                    DirStamp {
                        mtime_sec: 1_735_000_006,
                        mtime_nsec: 30,
                    },
                ),
            ],
            repo_root_dir: DirStamp {
                mtime_sec: 1_735_000_007,
                mtime_nsec: 40,
            },
        }
    }

    #[test]
    fn binary_codec_round_trips_all_repo_pkg_fields_and_variants() {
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
             RESTRICT=test\nPROPERTIES=live\nDEFINED_PHASES=compile configure install\n",
        )
        .unwrap();
        let pkg2 = parse_md5_cache_entry(
            &"app-misc/minimal-1.0".parse().unwrap(),
            "test-repo",
            "SLOT=0\n",
        )
        .unwrap();
        let warnings = vec!["non-fatal warning".to_owned()];

        let encoded = encode_snapshot(&fp, &[pkg1.clone(), pkg2.clone()], &warnings);
        assert_eq!(&encoded[0..4], MAGIC);
        assert_eq!(u32::from_le_bytes(encoded[4..8].try_into().unwrap()), 1);

        let decoded = decode_snapshot(&encoded, &fp).expect("valid snapshot must decode");
        assert_eq!(decoded.packages, vec![pkg1, pkg2]);
        assert_eq!(decoded.warnings, warnings);
        // Exact original version text preserved (`-r01`).
        assert_eq!(decoded.packages[0].cpv.version.as_str(), "3.4.0-r01");
    }

    #[test]
    fn decoder_rejects_corrupt_truncated_wrong_version_and_bitflipped_inputs_without_panicking() {
        let fp = sample_fingerprint();
        let pkg = parse_md5_cache_entry(
            &"app-misc/hello-1.0".parse().unwrap(),
            "test-repo",
            "EAPI=8\nSLOT=0\nKEYWORDS=amd64\n",
        )
        .unwrap();
        let valid = encode_snapshot(&fp, &[pkg], &[]);

        // Truncations at every single byte offset.
        for cut in 0..valid.len() {
            assert_eq!(decode_snapshot(&valid[..cut], &fp), None, "cut={cut}");
        }

        // Single bit-flip at every single byte offset.
        for pos in 0..valid.len() {
            let mut flipped = valid.clone();
            flipped[pos] ^= 0x01;
            assert_eq!(decode_snapshot(&flipped, &fp), None, "pos={pos}");
        }

        // Wrong format version with recomputed checksum.
        let mut bad_ver = valid.clone();
        bad_ver[4..8].copy_from_slice(&2u32.to_le_bytes());
        let body_len = bad_ver.len() - BLAKE2B_LEN;
        let digest = Blake2b256::digest(&bad_ver[..body_len]);
        bad_ver[body_len..].copy_from_slice(&digest);
        assert_eq!(decode_snapshot(&bad_ver, &fp), None);

        // Trailing garbage byte with recomputed checksum.
        let mut trailing = valid[..body_len].to_vec();
        trailing.push(0x00);
        let digest = Blake2b256::digest(&trailing);
        trailing.extend_from_slice(&digest);
        assert_eq!(decode_snapshot(&trailing, &fp), None);

        // Adversarial huge varuint count inside a checksum-valid payload must
        // return None immediately without OOM panic.
        let mut huge = Vec::new();
        huge.extend_from_slice(MAGIC);
        huge.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        let mut w = BinWriter::with_capacity(128);
        w.write_fingerprint(&fp);
        w.write_varuint(usize::MAX); // absurd warnings count
        huge.extend_from_slice(&w.buf);
        let digest = Blake2b256::digest(&huge);
        huge.extend_from_slice(&digest);
        assert_eq!(decode_snapshot(&huge, &fp), None);
    }
}
