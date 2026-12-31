//! Integration tests for the columnar, multi-chunk binary
//! `md5-cache` repository snapshot cache (`mortis_store::cache::{load_repos,
//! load_repos_summary, load_repos_for_query, warm_repo_snapshot}`).

mod common;

use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;

use common::TempRoot;
use mortis_pms::{Cpn, Cpv};
use mortis_store::cache::{
    RepoIndex, load_repos, load_repos_for_cpns, load_repos_for_query, load_repos_summary,
    warm_repo_cache, warm_repo_snapshot,
};
use mortis_store::config::{PortageConfig, RepoConfig};
use mortis_store::fuzzy::suggest_cpns;
use mortis_store::sys::safe_fs::is_effective_root;

const NO_CACHE_CHILD_ENV: &str = "MORTIS_TEST_NO_REPO_CACHE_CHILD";
const SAMPLE_OPENSSL_V1: &str = "\
EAPI=8
SLOT=0/3
KEYWORDS=amd64 ~arm64 -sparc
IUSE=+asm -debug static-libs
DEPEND=sys-libs/zlib
RDEPEND=sys-libs/zlib:0=
BDEPEND=dev-lang/perl
IDEPEND=app-misc/ca-certificates
PDEPEND=app-misc/post
SRC_URI=https://example.invalid/openssl-3.4.0.tar.gz
LICENSE=Apache-2.0
DESCRIPTION=Original cached description
HOMEPAGE=https://example.invalid/openssl
REQUIRED_USE=asm? ( !debug )
RESTRICT=test
PROPERTIES=live
DEFINED_PHASES=compile configure install
";

struct SnapshotFixture {
    tmp: TempRoot,
    repo_dir: PathBuf,
    repo: RepoConfig,
}

impl SnapshotFixture {
    fn new(tag: &str) -> Self {
        let tmp = TempRoot::new(tag);
        let repo_dir = tmp.0.join("repos/primary");
        tmp.write(
            "repos/primary/metadata/timestamp.chk",
            "Sat, 26 Dec 2026 12:00:00 +0000\n",
        );
        tmp.write(
            "repos/primary/metadata/layout.conf",
            "masters =\nthin-manifests = true\n",
        );
        tmp.write(
            "repos/primary/metadata/md5-cache/dev-libs/openssl-3.4.0-r1",
            SAMPLE_OPENSSL_V1,
        );
        tmp.write(
            "repos/primary/metadata/md5-cache/app-misc/hello-1.0",
            "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=Hello world\n",
        );
        let repo = RepoConfig {
            name: "primary".into(),
            location: repo_dir.clone(),
            priority: -1000,
            ..RepoConfig::default()
        };
        Self {
            tmp,
            repo_dir,
            repo,
        }
    }

    fn config(&self) -> PortageConfig {
        PortageConfig {
            config_root: self.tmp.0.clone(),
            root: self.tmp.0.clone(),
            repos: vec![self.repo.clone()],
            ..Default::default()
        }
    }

    fn cache_dir(&self) -> PathBuf {
        self.tmp.0.join("var/cache/mortis")
    }

    fn snapshot_files(&self) -> Vec<PathBuf> {
        let Ok(rd) = fs::read_dir(self.cache_dir()) else {
            return Vec::new();
        };
        let mut files: Vec<PathBuf> = rd
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("repo-index-") && n.ends_with(".bin"))
            })
            .collect();
        files.sort();
        files
    }

    fn single_snapshot(&self) -> PathBuf {
        let files = self.snapshot_files();
        assert_eq!(files.len(), 1, "expected 1 snapshot file, found {files:?}");
        let name = files[0].file_name().unwrap().to_str().unwrap();
        // `repo-index-` (11) + 16 lowercase hex chars + `.bin` (4) = 31 bytes.
        assert_eq!(name.len(), 31, "unexpected snapshot filename: {name}");
        assert!(
            name[11..27]
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "expected 16 lowercase hex chars in {name}"
        );
        // No stray temp files may remain after atomic rename.
        let stray_tmp: Vec<PathBuf> = fs::read_dir(self.cache_dir())
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.ends_with(".tmp"))
            })
            .collect();
        assert!(stray_tmp.is_empty(), "stray tmp files: {stray_tmp:?}");
        files.into_iter().next().unwrap()
    }

    /// Path to the sample `openssl` `md5-cache` entry.
    fn openssl_cache_path(&self) -> PathBuf {
        self.repo_dir
            .join("metadata/md5-cache/dev-libs/openssl-3.4.0-r1")
    }

    /// Rewrites an existing `md5-cache` file in-place without changing the
    /// category directory `mtime` (or `timestamp.chk` / `layout.conf` / `.git`).
    fn rewrite_openssl_description(&self, new_desc: &str) {
        let updated = SAMPLE_OPENSSL_V1.replace(
            "DESCRIPTION=Original cached description",
            &format!("DESCRIPTION={new_desc}"),
        );
        self.tmp.write(
            "repos/primary/metadata/md5-cache/dev-libs/openssl-3.4.0-r1",
            &updated,
        );
    }

    /// Runs `f` with `openssl-3.4.0-r1` set to mode `0o000` (so `stat` still
    /// succeeds with identical `(mtime, size, ino)` for a snapshot hit, while
    /// any live `md5-cache` file read fails with `EACCES`).
    fn with_unreadable_openssl<T>(&self, f: impl FnOnce() -> T) -> T {
        let path = self.openssl_cache_path();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
        let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f));
        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o644));
        match res {
            Ok(v) => v,
            Err(payload) => std::panic::resume_unwind(payload),
        }
    }

    fn openssl_desc(idx: &RepoIndex) -> String {
        let cpv: Cpv = "dev-libs/openssl-3.4.0-r1".parse().unwrap();
        idx.find(&cpv, Some("primary"))
            .expect("openssl present")
            .description
            .clone()
    }
}

fn file_ino(path: &Path) -> u64 {
    fs::metadata(path).unwrap().ino()
}

/// Deterministically sets `mtime` on a file or directory using `utimensat`
/// without any wall-clock `thread::sleep`.
#[allow(unsafe_code)]
fn set_mtime_secs(path: &Path, secs: i64) {
    let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: secs as _,
            tv_nsec: 0,
        },
    ];
    // SAFETY: `c_path` is a valid NUL-terminated path and `times` is an
    // initialized 2-element `timespec` array as required by POSIX `utimensat`.
    let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c_path.as_ptr(), times.as_ptr(), 0) };
    assert_eq!(
        rc,
        0,
        "utimensat({}) failed: {}",
        path.display(),
        std::io::Error::last_os_error()
    );
}

#[test]
fn load_repos_variants_are_strictly_readonly_on_empty_and_ro_cache() {
    if is_effective_root() {
        return;
    }
    let fx = SnapshotFixture::new("strictly-readonly");
    let cfg = fx.config();
    let ssl_cpn: Cpn = "dev-libs/openssl".parse().unwrap();
    let cpns: std::collections::HashSet<Cpn> = [ssl_cpn.clone()].into_iter().collect();

    assert!(!fx.cache_dir().exists());

    // None of the read-only load_repos* entrypoints may create var/cache/mortis
    // or any repo-index-*.bin snapshot file.
    assert_eq!(load_repos(&cfg).unwrap().len(), 2);
    assert_eq!(load_repos_summary(&cfg).unwrap().len(), 2);
    assert_eq!(
        load_repos_for_query(&cfg, Some(&ssl_cpn), None)
            .unwrap()
            .index
            .len(),
        1
    );
    assert_eq!(load_repos_for_cpns(&cfg, &cpns).unwrap().len(), 1);
    assert!(
        !fx.cache_dir().exists(),
        "load_repos* must never create <config_root>/var/cache/mortis on cold reads"
    );
    assert!(fx.snapshot_files().is_empty());

    // Even when var/cache/mortis exists and is read-only (0555), all loaders
    // succeed with zero writes.
    fs::create_dir_all(fx.cache_dir()).unwrap();
    fs::set_permissions(fx.cache_dir(), fs::Permissions::from_mode(0o555)).unwrap();
    assert_eq!(load_repos(&cfg).unwrap().len(), 2);
    assert_eq!(load_repos_summary(&cfg).unwrap().len(), 2);
    assert_eq!(
        load_repos_for_query(&cfg, Some(&ssl_cpn), None)
            .unwrap()
            .index
            .len(),
        1
    );
    assert_eq!(load_repos_for_cpns(&cfg, &cpns).unwrap().len(), 1);
    assert!(fx.snapshot_files().is_empty());
    fs::set_permissions(fx.cache_dir(), fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn warm_repo_cache_writes_snapshot_and_warm_hit_is_exact_match() {
    if is_effective_root() {
        return;
    }
    let fx = SnapshotFixture::new("exact-eq");
    let local_ov_dir = fx.tmp.0.join("repos/local-ov");
    fx.tmp.write(
        "repos/local-ov/app-misc/custom/custom-1.0.ebuild",
        "EAPI=8\nSLOT=0\n",
    );

    let mut cfg = fx.config();
    cfg.repos.push(RepoConfig {
        name: "local-ov".into(),
        location: local_ov_dir,
        priority: 50,
        ..RepoConfig::default()
    });

    // Fresh reference scan without using cache (empty config_root bypasses snapshot).
    let mut fresh_cfg = cfg.clone();
    fresh_cfg.config_root = PathBuf::new();
    let fresh = load_repos(&fresh_cfg).unwrap();

    // Cold scan is strictly read-only and creates zero snapshot files.
    let cold = load_repos(&cfg).unwrap();
    assert_eq!(cold, fresh);
    assert!(fx.snapshot_files().is_empty());

    // Explicit Phase-0 warm creates exactly one snapshot (only for `primary`, never `local-ov`).
    assert_eq!(warm_repo_cache(&cfg).unwrap(), 1);
    let _snap = fx.single_snapshot();

    // Warm scan hits snapshot and produces a 100% identical RepoIndex
    // (`packages`, `by_cpn`, `uncached_by_cpn`, `warnings`, and `find()` by CPV).
    let warm = load_repos(&cfg).unwrap();
    assert_eq!(warm, fresh);
    assert_eq!(warm.by_cpn, fresh.by_cpn);
    for pkg in &fresh.packages {
        assert_eq!(warm.find(&pkg.cpv, Some(&pkg.repo)), Some(pkg));
    }

    // Prove the warm load actually read from the snapshot (never opening md5-cache files).
    let snap = fx.single_snapshot();
    let ino_before = file_ino(&snap);
    let hit = fx.with_unreadable_openssl(|| load_repos(&cfg).unwrap());
    assert!(hit.warnings.is_empty(), "{:?}", hit.warnings);
    assert_eq!(
        SnapshotFixture::openssl_desc(&hit),
        "Original cached description",
        "warm load must hit the snapshot without re-scanning md5-cache"
    );
    assert_eq!(file_ino(&snap), ino_before);
    assert_eq!(hit.uncached_len(), 1, "uncached overlay must remain live");
}

#[test]
fn invalidates_on_timestamp_chk_and_layout_conf_changes() {
    if is_effective_root() {
        return;
    }
    let fx = SnapshotFixture::new("ts-layout");
    let cfg = fx.config();

    assert_eq!(warm_repo_cache(&cfg).unwrap(), 1);
    let snap = fx.single_snapshot();
    let ino0 = file_ino(&snap);

    // 1. Edit metadata/timestamp.chk -> must invalidate snapshot on read (without mutating it).
    let hit0 = fx.with_unreadable_openssl(|| load_repos(&cfg).unwrap());
    assert_eq!(
        SnapshotFixture::openssl_desc(&hit0),
        "Original cached description"
    );
    assert_eq!(file_ino(&snap), ino0);

    fx.tmp.write(
        "repos/primary/metadata/timestamp.chk",
        "Sat, 26 Dec 2026 13:00:00 +0000\n",
    );
    let miss1 = fx.with_unreadable_openssl(|| load_repos(&cfg).unwrap());
    assert!(
        !miss1.warnings.is_empty(),
        "timestamp.chk update must invalidate snapshot and fall back to live md5-cache"
    );
    assert_eq!(
        file_ino(&snap),
        ino0,
        "load_repos must not mutate stale snapshot on read"
    );
    assert_eq!(warm_repo_cache(&cfg).unwrap(), 1);
    let ino1 = file_ino(&snap);
    assert_ne!(ino1, ino0);

    // 2. Edit metadata/layout.conf (same byte length, even within same tick) -> must invalidate.
    fx.tmp.write(
        "repos/primary/metadata/layout.conf",
        "masters =\nthin-manifests = false\n",
    );
    let miss2 = fx.with_unreadable_openssl(|| load_repos(&cfg).unwrap());
    assert!(
        !miss2.warnings.is_empty(),
        "layout.conf change must invalidate snapshot"
    );
    assert_eq!(file_ino(&snap), ino1);
    assert_eq!(warm_repo_cache(&cfg).unwrap(), 1);
    let ino2 = file_ino(&snap);
    assert_ne!(ino2, ino1);
}

#[test]
fn invalidates_on_git_loose_ref_packed_refs_and_detached_head() {
    if is_effective_root() {
        return;
    }
    let fx = SnapshotFixture::new("git-refs");
    fx.tmp
        .write("repos/primary/.git/HEAD", "ref: refs/heads/main\n");
    fx.tmp.write(
        "repos/primary/.git/refs/heads/main",
        "1111111111111111111111111111111111111111\n",
    );
    let cfg = fx.config();

    assert_eq!(warm_repo_cache(&cfg).unwrap(), 1);
    let snap = fx.single_snapshot();
    let ino0 = file_ino(&snap);
    let hit0 = fx.with_unreadable_openssl(|| load_repos(&cfg).unwrap());
    assert_eq!(
        SnapshotFixture::openssl_desc(&hit0),
        "Original cached description"
    );
    assert_eq!(file_ino(&snap), ino0);

    // 1. Advance loose `.git/refs/heads/main` commit.
    fx.tmp.write(
        "repos/primary/.git/refs/heads/main",
        "2222222222222222222222222222222222222222\n",
    );
    assert!(
        !fx.with_unreadable_openssl(|| load_repos(&cfg).unwrap())
            .warnings
            .is_empty(),
        "loose ref advance must invalidate snapshot"
    );
    assert_eq!(warm_repo_cache(&cfg).unwrap(), 1);
    let ino1 = file_ino(&snap);
    assert_ne!(ino1, ino0);

    // 2. Switch to packed ref (remove loose ref, add `.git/packed-refs`).
    fs::remove_file(fx.repo_dir.join(".git/refs/heads/main")).unwrap();
    fx.tmp.write(
        "repos/primary/.git/packed-refs",
        "# pack-refs with: peeled fully-peeled sorted\n\
         2222222222222222222222222222222222222222 refs/heads/main\n",
    );
    assert!(
        !fx.with_unreadable_openssl(|| load_repos(&cfg).unwrap())
            .warnings
            .is_empty(),
        "packing refs must invalidate snapshot"
    );
    assert_eq!(warm_repo_cache(&cfg).unwrap(), 1);
    let ino2 = file_ino(&snap);
    assert_ne!(ino2, ino1);

    // Confirm packed-refs state hits snapshot when unchanged.
    let hit_packed = fx.with_unreadable_openssl(|| load_repos(&cfg).unwrap());
    assert!(hit_packed.warnings.is_empty());
    assert_eq!(file_ino(&snap), ino2);

    // 3. Advance commit inside `.git/packed-refs` (same byte size!).
    fx.tmp.write(
        "repos/primary/.git/packed-refs",
        "# pack-refs with: peeled fully-peeled sorted\n\
         3333333333333333333333333333333333333333 refs/heads/main\n",
    );
    assert!(
        !fx.with_unreadable_openssl(|| load_repos(&cfg).unwrap())
            .warnings
            .is_empty(),
        "packed-refs advance must invalidate snapshot"
    );
    assert_eq!(warm_repo_cache(&cfg).unwrap(), 1);
    let ino3 = file_ino(&snap);
    assert_ne!(ino3, ino2);

    // 4. Detached HEAD commit advance.
    fx.tmp.write(
        "repos/primary/.git/HEAD",
        "4444444444444444444444444444444444444444\n",
    );
    assert!(
        !fx.with_unreadable_openssl(|| load_repos(&cfg).unwrap())
            .warnings
            .is_empty(),
        "detached HEAD advance must invalidate snapshot"
    );
    assert_eq!(warm_repo_cache(&cfg).unwrap(), 1);
    let ino4 = file_ino(&snap);
    assert_ne!(ino4, ino3);
}

#[test]
fn invalidates_on_category_dir_add_delete_and_repo_root_change() {
    if is_effective_root() {
        return;
    }
    let fx = SnapshotFixture::new("cat-mtime");
    let cfg = fx.config();

    assert_eq!(warm_repo_cache(&cfg).unwrap(), 1);
    let initial = load_repos(&cfg).unwrap();
    assert_eq!(initial.len(), 2);
    let snap = fx.single_snapshot();

    // 1. Add a new ebuild cache entry inside `metadata/md5-cache/dev-libs/`.
    let extra = fx.tmp.write(
        "repos/primary/metadata/md5-cache/dev-libs/zlib-1.3.1",
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\n",
    );
    let after_add = load_repos(&cfg).unwrap();
    assert_eq!(after_add.len(), 3);
    assert!(
        after_add
            .find(&"dev-libs/zlib-1.3.1".parse().unwrap(), Some("primary"))
            .is_some()
    );

    // 2. Delete the file inside `metadata/md5-cache/dev-libs/`.
    fs::remove_file(&extra).unwrap();
    let after_del = load_repos(&cfg).unwrap();
    assert_eq!(after_del.len(), 2);
    assert!(
        after_del
            .find(&"dev-libs/zlib-1.3.1".parse().unwrap(), Some("primary"))
            .is_none()
    );

    // 3. New directory added directly under repo root catches repo_root_dir mtime.
    assert_eq!(warm_repo_cache(&cfg).unwrap(), 1);
    let ino_before = file_ino(&snap);
    fs::create_dir_all(fx.repo_dir.join("net-misc")).unwrap();
    set_mtime_secs(&fx.repo_dir, 1_800_000_000);
    assert!(
        !fx.with_unreadable_openssl(|| load_repos(&cfg).unwrap())
            .warnings
            .is_empty(),
        "repo root dir change must invalidate snapshot"
    );
    assert_eq!(file_ino(&snap), ino_before);
}

fn read_u32_le(bytes: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap())
}

fn read_u64_le(bytes: &[u8], off: usize) -> u64 {
    u64::from_le_bytes(bytes[off..off + 8].try_into().unwrap())
}

/// Parses snapshot header layout offsets for surgical per-section corruption tests.
struct SnapshotLayout {
    version: u32,
    chunk_count: u32,
    meta_off: usize,
    hot_toc_off: usize,
    cold_toc_off: usize,
    first_hot_chunk_off: usize,
    first_cold_chunk_off: usize,
}

fn parse_snapshot_layout(bytes: &[u8]) -> SnapshotLayout {
    assert_eq!(&bytes[0..4], b"MRTS");
    let version = read_u32_le(bytes, 4);
    let chunk_count = read_u32_le(bytes, 8);
    let meta_off = read_u64_le(bytes, 24) as usize;
    let hot_toc_off = read_u64_le(bytes, 48) as usize;
    let cold_toc_off = read_u64_le(bytes, 72) as usize;
    let first_hot_chunk_off = read_u64_le(bytes, hot_toc_off) as usize;
    let first_cold_chunk_off = read_u64_le(bytes, cold_toc_off) as usize;
    SnapshotLayout {
        version,
        chunk_count,
        meta_off,
        hot_toc_off,
        cold_toc_off,
        first_hot_chunk_off,
        first_cold_chunk_off,
    }
}

/// Builds a synthetic 56-package multi-category fixture spanning all 16 chunks,
/// including multi-version CPNs (`1.0-r01`, `2.0`, `10.0`), overlapping
/// package name prefixes (`item` vs `item-alt`), and a bare name (`shared`)
/// present in two distinct categories.
fn build_multi_chunk_fixture(tag: &str) -> SnapshotFixture {
    let fx = SnapshotFixture::new(tag);
    for cat_idx in 0..8 {
        let cat = format!("cat-{cat_idx:02}");
        for pkg_idx in 0..6 {
            let pn = format!("pkg{pkg_idx:02}");
            let content = format!(
                "EAPI=8\nSLOT=0/{cat_idx}\nKEYWORDS=amd64 ~arm64\n\
                 IUSE=+feat{pkg_idx} debug\n\
                 DEPEND=sys-libs/zlib\nRDEPEND=cat-00/pkg00:0=\n\
                 LICENSE=MIT\nDESCRIPTION=Synthetic {cat}/{pn} summary\n\
                 HOMEPAGE=https://example.invalid/{cat}/{pn}\n\
                 DEFINED_PHASES=compile install\n"
            );
            fx.tmp.write(
                &format!("repos/primary/metadata/md5-cache/{cat}/{pn}-1.0"),
                &content,
            );
        }
    }
    // Multi-version + prefix-collision CPNs verify `(cpn, cpv)` canonical grouping.
    for (pf, desc) in [
        ("item-1.0-r01", "Item rev 01"),
        ("item-2.0", "Item v2"),
        ("item-10.0", "Item v10"),
        ("item-alt-1.0", "Item-alt v1"),
    ] {
        fx.tmp.write(
            &format!("repos/primary/metadata/md5-cache/cat-00/{pf}"),
            &format!(
                "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nIUSE=+alpha\n\
                 DEPEND=dev-libs/openssl\nLICENSE=Apache-2.0\n\
                 DESCRIPTION={desc}\nHOMEPAGE=https://example.invalid/{pf}\n"
            ),
        );
    }
    // Bare package name `shared` present in two distant categories (different chunks).
    for (cat, ver) in [("cat-00", "1.2"), ("cat-07", "3.4")] {
        fx.tmp.write(
            &format!("repos/primary/metadata/md5-cache/{cat}/shared-{ver}"),
            &format!(
                "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nIUSE=+shared\n\
                 DEPEND=sys-libs/zlib\nLICENSE=BSD\n\
                 DESCRIPTION=Shared in {cat}\nHOMEPAGE=https://example.invalid/{cat}/shared\n"
            ),
        );
    }
    fx
}

#[test]
fn corrupt_truncated_unsupported_version_and_per_section_bitflips_fallback_readonly() {
    if is_effective_root() {
        return;
    }
    let fx = SnapshotFixture::new("corrupt-fallback");
    let cfg = fx.config();

    assert_eq!(warm_repo_cache(&cfg).unwrap(), 1);
    let snap = fx.single_snapshot();
    let valid_bytes = fs::read(&snap).unwrap();
    let layout = parse_snapshot_layout(&valid_bytes);
    assert_eq!(layout.version, 2);

    // Case 1: Truncated snapshot silently falls back to full scan without mutating file;
    // explicit warm heals it.
    fs::write(&snap, &valid_bytes[..valid_bytes.len() / 2]).unwrap();
    let ino_trunc = file_ino(&snap);
    let fallback1 = load_repos(&cfg).unwrap();
    assert_eq!(
        SnapshotFixture::openssl_desc(&fallback1),
        "Original cached description"
    );
    assert_eq!(file_ino(&snap), ino_trunc);
    assert_eq!(warm_repo_cache(&cfg).unwrap(), 1);
    assert_ne!(file_ino(&snap), ino_trunc);
    // Subsequent load hits the healed snapshot without touching disk.
    let hit1 = fx.with_unreadable_openssl(|| load_repos(&cfg).unwrap());
    assert_eq!(
        SnapshotFixture::openssl_desc(&hit1),
        "Original cached description"
    );

    // Case 2: Unsupported snapshot version (`version = 99`) and legacy `version = 1`
    // fall back cleanly on read without mutating the file, and warm heals to `2`.
    for bad_ver in [99u32, 1u32] {
        let mut unsupported_blob = b"MRTS".to_vec();
        unsupported_blob.extend_from_slice(&bad_ver.to_le_bytes());
        unsupported_blob.extend_from_slice(&[0u8; 160]);
        fs::write(&snap, &unsupported_blob).unwrap();
        let ino_ver = file_ino(&snap);
        let fallback = load_repos(&cfg).unwrap();
        assert_eq!(
            SnapshotFixture::openssl_desc(&fallback),
            "Original cached description"
        );
        assert_eq!(file_ino(&snap), ino_ver);
        assert_eq!(warm_repo_cache(&cfg).unwrap(), 1);
        assert_eq!(parse_snapshot_layout(&fs::read(&snap).unwrap()).version, 2);
    }

    // Case 3: Single bit-flip in EACH distinct snapshot section (header, meta, hot TOC,
    // cold TOC, hot chunk, cold chunk) is caught by 64-bit checksum and falls back
    // to live scan without mutating the snapshot file.
    let cases = [
        ("header", 12usize),
        ("meta", 0),
        ("hot_toc", 0),
        ("cold_toc", 0),
        ("hot_chunk", 0),
        ("cold_chunk", 0),
    ];
    for (label, fixed_off) in cases {
        let mut bytes = valid_bytes.clone();
        let cur = parse_snapshot_layout(&bytes);
        let flip_pos = match label {
            "header" => fixed_off,
            "meta" => cur.meta_off,
            "hot_toc" => cur.hot_toc_off,
            "cold_toc" => cur.cold_toc_off,
            "hot_chunk" => cur.first_hot_chunk_off,
            "cold_chunk" => cur.first_cold_chunk_off,
            _ => unreachable!(),
        };
        bytes[flip_pos] ^= 0x01;
        fs::write(&snap, &bytes).unwrap();
        let ino_bad = file_ino(&snap);
        let miss = fx.with_unreadable_openssl(|| load_repos(&cfg).unwrap());
        assert!(
            !miss.warnings.is_empty(),
            "bit-flip in {label} (offset {flip_pos}) must reject corrupt snapshot"
        );
        let fallback = load_repos(&cfg).unwrap();
        assert_eq!(
            SnapshotFixture::openssl_desc(&fallback),
            "Original cached description"
        );
        assert_eq!(
            file_ino(&snap),
            ino_bad,
            "load_repos must remain strictly read-only on corrupt {label}"
        );
    }

    // Case 4: Bad magic bytes fall back cleanly on read.
    fs::write(&snap, b"NOPE\x01\x00\x00\x00garbage").unwrap();
    let ino_magic = file_ino(&snap);
    let fallback4 = load_repos(&cfg).unwrap();
    assert_eq!(
        SnapshotFixture::openssl_desc(&fallback4),
        "Original cached description"
    );
    assert_eq!(file_ino(&snap), ino_magic);
}

#[test]
fn multi_chunk_snapshot_full_summary_and_query_match_fresh_and_skip_cold_chunks() {
    if is_effective_root() {
        return;
    }
    let fx = build_multi_chunk_fixture("multi-chunk-snapshot");
    let local_ov = fx.tmp.0.join("repos/local-ov");
    fx.tmp.write(
        "repos/local-ov/app-misc/overlay-only/overlay-only-1.0.ebuild",
        "EAPI=8\nSLOT=0\n",
    );
    let mut cfg = fx.config();
    cfg.repos.push(RepoConfig {
        name: "local-ov".into(),
        location: local_ov,
        priority: 50,
        ..RepoConfig::default()
    });

    // Fresh baseline without snapshots.
    let mut fresh_cfg = cfg.clone();
    fresh_cfg.config_root = PathBuf::new();
    let fresh = load_repos(&fresh_cfg).unwrap();
    assert!(fresh.len() >= 56, "expected >50 pkgs, got {}", fresh.len());

    // Cold scan is strictly read-only; explicit warm writes columnar snapshot spanning 16 chunks.
    let cold = load_repos(&cfg).unwrap();
    assert_eq!(cold, fresh);
    assert!(fx.snapshot_files().is_empty());
    assert_eq!(warm_repo_cache(&cfg).unwrap(), 1);
    let snap = fx.single_snapshot();
    let layout = parse_snapshot_layout(&fs::read(&snap).unwrap());
    assert_eq!(layout.version, 2);
    assert_eq!(layout.chunk_count, 16);

    // Warm full load exercises parallel 16-chunk decode and matches fresh 100%.
    let warm = load_repos(&cfg).unwrap();
    assert_eq!(warm, fresh);

    // Summary load (`mortis search`) hits hot chunks only: hot fields match
    // fresh 100%, cold fields are empty, and uncached overlay remains live.
    let summary = load_repos_summary(&cfg).unwrap();
    assert_eq!(summary.len(), fresh.len());
    assert_eq!(summary.by_cpn, fresh.by_cpn);
    assert_eq!(summary.uncached_by_cpn, fresh.uncached_by_cpn);
    for (got, want) in summary.packages.iter().zip(&fresh.packages) {
        assert_eq!(got.cpv, want.cpv);
        assert_eq!(got.cpn, want.cpn);
        assert_eq!(got.repo, want.repo);
        assert_eq!(got.slot, want.slot);
        assert_eq!(got.keywords, want.keywords);
        assert_eq!(got.description, want.description);
        assert!(got.depend.is_empty() && got.rdepend.is_empty());
        assert!(got.iuse.is_empty() && got.homepage.is_empty() && got.license.is_empty());
    }

    // Targeted query by exact CPN returns complete RepoPkg (all cold fields!).
    let item_cpn: Cpn = "cat-00/item".parse().unwrap();
    let exact = load_repos_for_query(&cfg, Some(&item_cpn), None).unwrap();
    let fresh_items: Vec<_> = fresh.get(&item_cpn).cloned().collect();
    assert_eq!(exact.index.packages, fresh_items);
    assert_eq!(exact.index.len(), 3);
    assert_eq!(exact.index.packages[0].cpv.version.as_str(), "1.0-r01");
    assert_eq!(exact.index.packages[0].depend, "dev-libs/openssl");
    assert_eq!(exact.index.packages[0].license, "Apache-2.0");
    assert_eq!(
        exact.index.packages[0].homepage,
        "https://example.invalid/item-1.0-r01"
    );
    assert_eq!(exact.index.packages[0].iuse.len(), 1);
    assert!(exact.index.uncached_by_cpn.is_empty());

    // Targeted query by bare name returns matches across distant chunks.
    let bare = load_repos_for_query(&cfg, None, Some("shared")).unwrap();
    assert_eq!(bare.index.len(), 2);
    assert_eq!(bare.index.packages[0].cpn.to_string(), "cat-00/shared");
    assert_eq!(bare.index.packages[1].cpn.to_string(), "cat-07/shared");
    assert_eq!(bare.index.packages[1].depend, "sys-libs/zlib");
    assert_eq!(
        bare.index.packages[1].homepage,
        "https://example.invalid/cat-07/shared"
    );

    // Targeted query matching an uncached overlay returns it cleanly.
    let ov_cpn: Cpn = "app-misc/overlay-only".parse().unwrap();
    let ov_q = load_repos_for_query(&cfg, Some(&ov_cpn), None).unwrap();
    assert!(ov_q.index.packages.is_empty());
    assert!(ov_q.index.has_uncached(&ov_cpn));

    // Unmatched query returns empty index AND complete `all_cpns` for fuzzy hints.
    let miss = load_repos_for_query(&cfg, None, Some("opensl")).unwrap();
    assert!(miss.index.is_empty());
    assert!(miss.index.uncached_by_cpn.is_empty());
    assert!(miss.all_cpns.contains(&ov_cpn));
    assert!(miss.all_cpns.contains(&"dev-libs/openssl".parse().unwrap()));
    let hints = suggest_cpns("opensl", miss.all_cpns.iter(), 3);
    assert_eq!(hints[0].to_string(), "dev-libs/openssl");

    // Prove columnar & chunk isolation: flip a byte inside Cold Chunk 0 ONLY.
    // - `load_repos_summary` STILL hits the snapshot (never reads Cold Chunks!).
    // - `load_repos_for_query` for `dev-libs/openssl` (last chunk) STILL hits the snapshot
    //   (never reads Cold Chunk 0!).
    // - `load_repos_for_query` for `app-misc/hello` (Chunk 0) catches the bad
    //   cold chunk checksum, falls back to fresh scan, and self-heals!
    let mut bytes = fs::read(&snap).unwrap();
    let orig_byte = bytes[layout.first_cold_chunk_off];
    bytes[layout.first_cold_chunk_off] ^= 0x40;
    fs::write(&snap, &bytes).unwrap();
    let ino_corrupt = file_ino(&snap);

    let (sum_hit, last_chunk_hit) = fx.with_unreadable_openssl(|| {
        let sum = load_repos_summary(&cfg).unwrap();
        let ssl_cpn: Cpn = "dev-libs/openssl".parse().unwrap();
        let q = load_repos_for_query(&cfg, Some(&ssl_cpn), None).unwrap();
        (sum, q)
    });
    assert!(sum_hit.warnings.is_empty());
    assert_eq!(
        SnapshotFixture::openssl_desc(&sum_hit),
        "Original cached description",
        "load_repos_summary must never read cold chunks"
    );
    assert!(last_chunk_hit.index.warnings.is_empty());
    assert_eq!(
        SnapshotFixture::openssl_desc(&last_chunk_hit.index),
        "Original cached description",
        "load_repos_for_query must not read unrelated cold chunks"
    );
    assert_eq!(file_ino(&snap), ino_corrupt);

    let hello_cpn: Cpn = "app-misc/hello".parse().unwrap();
    let fallback_q = load_repos_for_query(&cfg, Some(&hello_cpn), None).unwrap();
    assert_eq!(fallback_q.index.len(), 1);
    assert_eq!(
        file_ino(&snap),
        ino_corrupt,
        "load_repos_for_query must fall back without mutating snapshot"
    );
    assert_eq!(warm_repo_cache(&cfg).unwrap(), 1);
    assert_ne!(file_ino(&snap), ino_corrupt, "explicit warm heals snapshot");
    assert_eq!(
        fs::read(&snap).unwrap()[layout.first_cold_chunk_off],
        orig_byte
    );
}

#[test]
fn warm_repo_cache_enables_warm_hits_across_all_load_variants() {
    if is_effective_root() {
        return;
    }
    let fx = SnapshotFixture::new("warm-all-variants");
    let cfg = fx.config();
    let ssl_cpn: Cpn = "dev-libs/openssl".parse().unwrap();
    let cpns: std::collections::HashSet<Cpn> = [ssl_cpn.clone()].into_iter().collect();

    // Cold loads remain read-only and create no snapshot files.
    let cold_sum = load_repos_summary(&cfg).unwrap();
    let cold_q = load_repos_for_query(&cfg, Some(&ssl_cpn), None).unwrap();
    assert_eq!(cold_sum.len(), 2);
    assert_eq!(cold_q.index.len(), 1);
    assert!(fx.snapshot_files().is_empty());

    // Explicit warm populates the snapshot once; all load variants hit it.
    assert_eq!(warm_repo_cache(&cfg).unwrap(), 1);
    let _ = fx.single_snapshot();
    let (warm_full, warm_sum, warm_q, warm_cpns) = fx.with_unreadable_openssl(|| {
        (
            load_repos(&cfg).unwrap(),
            load_repos_summary(&cfg).unwrap(),
            load_repos_for_query(&cfg, Some(&ssl_cpn), None).unwrap(),
            load_repos_for_cpns(&cfg, &cpns).unwrap(),
        )
    });
    assert!(warm_full.warnings.is_empty());
    assert!(warm_sum.warnings.is_empty());
    assert!(warm_q.index.warnings.is_empty());
    assert!(warm_cpns.warnings.is_empty());
    assert_eq!(
        SnapshotFixture::openssl_desc(&warm_full),
        "Original cached description"
    );
    assert_eq!(
        SnapshotFixture::openssl_desc(&warm_sum),
        "Original cached description"
    );
    assert_eq!(warm_q, cold_q);
    assert_eq!(
        SnapshotFixture::openssl_desc(&warm_cpns),
        "Original cached description"
    );
}

#[test]
fn readonly_cache_dir_allows_unprivileged_reads_and_skips_writes() {
    if is_effective_root() {
        return;
    }
    let fx = SnapshotFixture::new("ro-cache");
    let cfg = fx.config();
    let cache_dir = fx.cache_dir();

    // 1. Read-only cache directory when no snapshot exists: load succeeds, warm returns Ok(false).
    fs::create_dir_all(&cache_dir).unwrap();
    fs::set_permissions(&cache_dir, fs::Permissions::from_mode(0o555)).unwrap();

    let cold_ro = load_repos(&cfg).unwrap();
    assert_eq!(cold_ro.len(), 2);
    assert!(fx.snapshot_files().is_empty());
    assert!(!warm_repo_snapshot(&fx.tmp.0, &fx.repo).unwrap());

    // 2. Pre-warm snapshot while writable, then lock cache dir read-only (0555).
    fs::set_permissions(&cache_dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(warm_repo_snapshot(&fx.tmp.0, &fx.repo).unwrap());
    let snap = fx.single_snapshot();
    fs::set_permissions(&cache_dir, fs::Permissions::from_mode(0o555)).unwrap();

    // Unprivileged user hits the pre-warmed snapshot without needing write access.
    let hit_ro = fx.with_unreadable_openssl(|| load_repos(&cfg).unwrap());
    assert!(hit_ro.warnings.is_empty());
    assert_eq!(
        SnapshotFixture::openssl_desc(&hit_ro),
        "Original cached description"
    );

    // When fingerprint invalidates under read-only cache dir, load falls back cleanly without error.
    fx.rewrite_openssl_description("Live edit under ro cache");
    let fallback_ro = load_repos(&cfg).unwrap();
    assert_eq!(
        SnapshotFixture::openssl_desc(&fallback_ro),
        "Live edit under ro cache"
    );
    assert!(snap.exists());

    // Restore permissions so TempRoot Drop can clean up cleanly.
    fs::set_permissions(&cache_dir, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn symlinked_snapshot_file_is_ignored() {
    if is_effective_root() {
        return;
    }
    let fx = SnapshotFixture::new("symlink-ignore");
    let cfg = fx.config();

    // Build a genuine valid snapshot first, then relocate it and symlink the cache path to it.
    assert_eq!(warm_repo_cache(&cfg).unwrap(), 1);
    let snap = fx.single_snapshot();
    let external = fx.tmp.0.join("external-snapshot.bin");
    fs::rename(&snap, &external).unwrap();
    let external_before = fs::read(&external).unwrap();
    symlink(&external, &snap).unwrap();

    // With openssl unreadable, following the symlinked snapshot would have returned
    // "Original cached description" with zero warnings; ignoring it attempts a live read.
    let miss = fx.with_unreadable_openssl(|| load_repos(&cfg).unwrap());
    assert!(
        !miss.warnings.is_empty(),
        "symlinked snapshot file must be ignored"
    );

    // Live load reads cleanly without touching the symlink; explicit warm replaces
    // the symlink atomically without modifying `external`.
    let loaded = load_repos(&cfg).unwrap();
    assert_eq!(
        SnapshotFixture::openssl_desc(&loaded),
        "Original cached description"
    );
    assert!(
        fs::symlink_metadata(&snap)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(warm_repo_cache(&cfg).unwrap(), 1);
    assert!(
        !fs::symlink_metadata(&snap)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(&external).unwrap(), external_before);
}

#[test]
fn env_opt_out_bypasses_reading_and_writing_snapshots() {
    if is_effective_root() {
        return;
    }
    let fx = SnapshotFixture::new("env-opt-out-read");
    let cfg = fx.config();

    assert!(warm_repo_snapshot(&fx.tmp.0, &fx.repo).unwrap());
    let snap = fx.single_snapshot();
    let snap_before = fs::read(&snap).unwrap();

    // Verify parent hits the snapshot without touching disk.
    let hit = fx.with_unreadable_openssl(|| load_repos(&cfg).unwrap());
    assert!(hit.warnings.is_empty());
    assert_eq!(
        SnapshotFixture::openssl_desc(&hit),
        "Original cached description"
    );

    // Run opt-out assertions in an isolated child process with MORTIS_NO_REPO_CACHE=1
    // (avoids mutating process env across parallel tests and requires zero `unsafe`).
    let output = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "env_opt_out_child", "--nocapture"])
        .env(NO_CACHE_CHILD_ENV, "1")
        .env("MORTIS_NO_REPO_CACHE", "1")
        .env("MORTIS_TEST_PREWARMED_ROOT", &fx.tmp.0)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "opt-out child failed: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        fs::read(&snap).unwrap(),
        snap_before,
        "MORTIS_NO_REPO_CACHE=1 must not rewrite existing snapshot"
    );
}

#[test]
fn env_opt_out_child() {
    if std::env::var_os(NO_CACHE_CHILD_ENV).is_none() {
        return;
    }
    let fx = SnapshotFixture::new("env-opt-out-write");
    let cfg = fx.config();

    // 1. Cold load and warm_repo_snapshot must bypass writing snapshots.
    let cold = load_repos(&cfg).unwrap();
    assert_eq!(cold.len(), 2);
    assert!(fx.snapshot_files().is_empty());
    assert!(!warm_repo_snapshot(&fx.tmp.0, &fx.repo).unwrap());
    assert!(fx.snapshot_files().is_empty());

    // 2. Existing snapshot from parent must be bypassed on read (reading live disk).
    let prewarmed_root = PathBuf::from(std::env::var_os("MORTIS_TEST_PREWARMED_ROOT").unwrap());
    let pre_cfg = PortageConfig {
        config_root: prewarmed_root.clone(),
        root: prewarmed_root.clone(),
        repos: vec![RepoConfig {
            name: "primary".into(),
            location: prewarmed_root.join("repos/primary"),
            priority: -1000,
            ..RepoConfig::default()
        }],
        ..Default::default()
    };
    let openssl_path =
        prewarmed_root.join("repos/primary/metadata/md5-cache/dev-libs/openssl-3.4.0-r1");
    fs::set_permissions(&openssl_path, fs::Permissions::from_mode(0o000)).unwrap();
    let loaded = load_repos(&pre_cfg).unwrap();
    fs::set_permissions(&openssl_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(
        !loaded.warnings.is_empty(),
        "MORTIS_NO_REPO_CACHE=1 must read live md5-cache instead of prewarmed snapshot"
    );
}

#[test]
fn warm_repo_snapshot_populates_cached_repo_and_skips_uncached_overlay() {
    if is_effective_root() {
        return;
    }
    let fx = SnapshotFixture::new("warm-helper");
    let cfg = fx.config();

    // Warm populates snapshot cleanly before any load_repos call.
    assert!(fx.snapshot_files().is_empty());
    assert!(warm_repo_snapshot(&fx.tmp.0, &fx.repo).unwrap());
    let _snap = fx.single_snapshot();

    // Subsequent load_repos hits the warmed snapshot directly without reading disk.
    let loaded = fx.with_unreadable_openssl(|| load_repos(&cfg).unwrap());
    assert!(loaded.warnings.is_empty());
    assert_eq!(
        SnapshotFixture::openssl_desc(&loaded),
        "Original cached description"
    );

    // In-place edit invalidates immediately, and warm_repo_snapshot refreshes it.
    fx.rewrite_openssl_description("Edited after warm");
    assert!(warm_repo_snapshot(&fx.tmp.0, &fx.repo).unwrap());
    let refreshed = fx.with_unreadable_openssl(|| load_repos(&cfg).unwrap());
    assert_eq!(
        SnapshotFixture::openssl_desc(&refreshed),
        "Edited after warm"
    );

    // Uncached overlay (no metadata/md5-cache) returns Ok(false) and writes no snapshot.
    let overlay_dir = fx.tmp.0.join("repos/uncached-ov");
    fx.tmp.write(
        "repos/uncached-ov/app-misc/foo/foo-1.0.ebuild",
        "EAPI=8\nSLOT=0\n",
    );
    let overlay = RepoConfig {
        name: "uncached-ov".into(),
        location: overlay_dir,
        priority: 50,
        ..RepoConfig::default()
    };
    assert!(!warm_repo_snapshot(&fx.tmp.0, &overlay).unwrap());
    assert_eq!(fx.snapshot_files().len(), 1);

    // Empty config_root returns Ok(false) without touching CWD.
    assert!(!warm_repo_snapshot(Path::new(""), &fx.repo).unwrap());
}

#[test]
fn warm_repo_cache_honors_configured_categories_with_stray_non_category_ebuild_dir() {
    if is_effective_root() {
        return;
    }
    let fx = SnapshotFixture::new("warm-stray-cat");
    // Restrict valid categories to `app-misc` and `dev-libs`, then drop a stray
    // non-category directory containing an `.ebuild` (e.g. `docs/` or `stray-dir/`).
    fx.tmp
        .write("repos/primary/profiles/categories", "app-misc\ndev-libs\n");
    fx.tmp.write(
        "repos/primary/stray-dir/sample/sample-1.0.ebuild",
        "EAPI=8\nSLOT=0\n",
    );

    let cfg = fx.config();
    // `warm_repo_cache` MUST pass `load_configured_categories(config)` to
    // `inspect_repo_fast_path` (matching `load_repos*`) so the stray dir does
    // not falsely disqualify the repo from snapshot warming.
    assert_eq!(warm_repo_cache(&cfg).unwrap(), 1);
    let _snap = fx.single_snapshot();

    // Prove subsequent `load_repos` actually hits the warmed snapshot.
    let hit = fx.with_unreadable_openssl(|| load_repos(&cfg).unwrap());
    assert!(hit.warnings.is_empty(), "{:?}", hit.warnings);
    assert_eq!(
        SnapshotFixture::openssl_desc(&hit),
        "Original cached description"
    );
}
