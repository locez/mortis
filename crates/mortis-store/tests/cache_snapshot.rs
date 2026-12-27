//! Integration tests for the columnar, multi-chunk binary
//! `md5-cache` repository snapshot cache (`mortis_store::cache::{load_repos,
//! load_repos_summary, load_repos_for_query, warm_repo_snapshot}`).

mod common;

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::Duration;

use common::TempRoot;
use mortis_pms::{Cpn, Cpv};
use mortis_store::cache::{
    RepoIndex, load_repos, load_repos_for_query, load_repos_summary, warm_repo_snapshot,
};
use mortis_store::config::{PortageConfig, RepoConfig};
use mortis_store::fuzzy::suggest_cpns;
use mortis_store::hooks::is_effective_root;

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

    /// Rewrites an existing `md5-cache` file in-place without changing the
    /// category directory `mtime` (or `timestamp.chk` / `layout.conf` / `.git`).
    ///
    /// A snapshot hit therefore still observes the old description, whereas a
    /// snapshot miss or invalidation immediately observes `new_desc`.
    fn probe_in_place_description(&self, new_desc: &str) {
        let updated = SAMPLE_OPENSSL_V1.replace(
            "DESCRIPTION=Original cached description",
            &format!("DESCRIPTION={new_desc}"),
        );
        self.tmp.write(
            "repos/primary/metadata/md5-cache/dev-libs/openssl-3.4.0-r1",
            &updated,
        );
    }

    fn openssl_desc(idx: &RepoIndex) -> String {
        let cpv: Cpv = "dev-libs/openssl-3.4.0-r1".parse().unwrap();
        idx.find(&cpv, Some("primary"))
            .expect("openssl present")
            .description
            .clone()
    }
}

fn dir_mtime(dir: &Path) -> (i64, i64) {
    let meta = fs::metadata(dir).unwrap();
    (meta.mtime(), meta.mtime_nsec())
}

/// Sleeps past Linux's coarse filesystem mtime tick (~1-10ms) before mutating
/// a directory so the kernel records a strictly newer directory `mtime`.
fn wait_for_mtime_tick() {
    thread::sleep(Duration::from_millis(20));
}

#[test]
fn cold_scan_writes_snapshot_and_warm_hit_is_exact_match() {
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

    // Cold scan creates exactly one snapshot (only for `primary`, never `local-ov`).
    let cold = load_repos(&cfg).unwrap();
    assert_eq!(cold, fresh);
    let _snap = fx.single_snapshot();

    // Warm scan hits snapshot and produces a 100% identical RepoIndex
    // (`packages`, `by_cpn`, `uncached_by_cpn`, `warnings`, and `find()` by CPV).
    let warm = load_repos(&cfg).unwrap();
    assert_eq!(warm, fresh);
    assert_eq!(warm.by_cpn, fresh.by_cpn);
    for pkg in &fresh.packages {
        assert_eq!(warm.find(&pkg.cpv, Some(&pkg.repo)), Some(pkg));
    }

    // Prove the warm load actually read from the snapshot (not md5-cache files).
    fx.probe_in_place_description("Edited in place");
    let hit = load_repos(&cfg).unwrap();
    assert_eq!(
        SnapshotFixture::openssl_desc(&hit),
        "Original cached description",
        "warm load must hit the snapshot without re-scanning md5-cache"
    );
    assert_eq!(hit.uncached_len(), 1, "uncached overlay must remain live");
}

#[test]
fn invalidates_on_timestamp_chk_and_layout_conf_changes() {
    if is_effective_root() {
        return;
    }
    let fx = SnapshotFixture::new("ts-layout");
    let cfg = fx.config();

    let _ = load_repos(&cfg).unwrap();
    let _ = fx.single_snapshot();

    // 1. Edit metadata/timestamp.chk -> must invalidate snapshot.
    fx.probe_in_place_description("After timestamp update");
    assert_eq!(
        SnapshotFixture::openssl_desc(&load_repos(&cfg).unwrap()),
        "Original cached description"
    );
    fx.tmp.write(
        "repos/primary/metadata/timestamp.chk",
        "Sat, 26 Dec 2026 13:00:00 +0000\n",
    );
    let after_ts = load_repos(&cfg).unwrap();
    assert_eq!(
        SnapshotFixture::openssl_desc(&after_ts),
        "After timestamp update",
        "timestamp.chk update must invalidate snapshot"
    );

    // 2. Edit metadata/layout.conf (same byte length, even within same tick) -> must invalidate.
    fx.probe_in_place_description("After layout update");
    assert_eq!(
        SnapshotFixture::openssl_desc(&load_repos(&cfg).unwrap()),
        "After timestamp update"
    );
    fx.tmp.write(
        "repos/primary/metadata/layout.conf",
        "masters =\nthin-manifests = false\n",
    );
    let after_layout = load_repos(&cfg).unwrap();
    assert_eq!(
        SnapshotFixture::openssl_desc(&after_layout),
        "After layout update",
        "layout.conf change must invalidate snapshot"
    );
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

    let _ = load_repos(&cfg).unwrap();
    fx.probe_in_place_description("After loose ref advance");
    assert_eq!(
        SnapshotFixture::openssl_desc(&load_repos(&cfg).unwrap()),
        "Original cached description"
    );

    // 1. Advance loose `.git/refs/heads/main` commit.
    fx.tmp.write(
        "repos/primary/.git/refs/heads/main",
        "2222222222222222222222222222222222222222\n",
    );
    assert_eq!(
        SnapshotFixture::openssl_desc(&load_repos(&cfg).unwrap()),
        "After loose ref advance"
    );

    // 2. Switch to packed ref (remove loose ref, add `.git/packed-refs`).
    fs::remove_file(fx.repo_dir.join(".git/refs/heads/main")).unwrap();
    fx.tmp.write(
        "repos/primary/.git/packed-refs",
        "# pack-refs with: peeled fully-peeled sorted\n\
         2222222222222222222222222222222222222222 refs/heads/main\n",
    );
    fx.probe_in_place_description("After packing refs");
    assert_eq!(
        SnapshotFixture::openssl_desc(&load_repos(&cfg).unwrap()),
        "After packing refs"
    );

    // Confirm packed-refs state hits snapshot when unchanged.
    fx.probe_in_place_description("After packed-refs commit advance");
    assert_eq!(
        SnapshotFixture::openssl_desc(&load_repos(&cfg).unwrap()),
        "After packing refs"
    );

    // 3. Advance commit inside `.git/packed-refs` (same byte size!).
    fx.tmp.write(
        "repos/primary/.git/packed-refs",
        "# pack-refs with: peeled fully-peeled sorted\n\
         3333333333333333333333333333333333333333 refs/heads/main\n",
    );
    assert_eq!(
        SnapshotFixture::openssl_desc(&load_repos(&cfg).unwrap()),
        "After packed-refs commit advance"
    );

    // 4. Detached HEAD commit advance.
    fx.tmp.write(
        "repos/primary/.git/HEAD",
        "4444444444444444444444444444444444444444\n",
    );
    fx.probe_in_place_description("After detached HEAD");
    assert_eq!(
        SnapshotFixture::openssl_desc(&load_repos(&cfg).unwrap()),
        "After detached HEAD"
    );
}

#[test]
fn invalidates_on_category_dir_add_delete_and_repo_root_change() {
    if is_effective_root() {
        return;
    }
    let fx = SnapshotFixture::new("cat-mtime");
    let cfg = fx.config();
    let dev_libs_dir = fx.repo_dir.join("metadata/md5-cache/dev-libs");

    let initial = load_repos(&cfg).unwrap();
    assert_eq!(initial.len(), 2);

    // 1. Add a new ebuild cache entry inside `metadata/md5-cache/dev-libs/`.
    let before_add = dir_mtime(&dev_libs_dir);
    wait_for_mtime_tick();
    let extra = fx.tmp.write(
        "repos/primary/metadata/md5-cache/dev-libs/zlib-1.3.1",
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\n",
    );
    if dir_mtime(&dev_libs_dir) == before_add {
        // Fallback for coarse 1-second filesystems.
        thread::sleep(Duration::from_millis(1100));
        let _ = fs::remove_file(&extra);
        fx.tmp.write(
            "repos/primary/metadata/md5-cache/dev-libs/zlib-1.3.1",
            "EAPI=8\nSLOT=0\nKEYWORDS=amd64\n",
        );
    }
    let after_add = load_repos(&cfg).unwrap();
    assert_eq!(after_add.len(), 3);
    assert!(
        after_add
            .find(&"dev-libs/zlib-1.3.1".parse().unwrap(), Some("primary"))
            .is_some()
    );

    // 2. Delete the file inside `metadata/md5-cache/dev-libs/`.
    let before_del = dir_mtime(&dev_libs_dir);
    wait_for_mtime_tick();
    fs::remove_file(&extra).unwrap();
    if dir_mtime(&dev_libs_dir) == before_del {
        thread::sleep(Duration::from_millis(1100));
        let marker = dev_libs_dir.join(".tick");
        fs::write(&marker, b"").unwrap();
        fs::remove_file(&marker).unwrap();
    }
    let after_del = load_repos(&cfg).unwrap();
    assert_eq!(after_del.len(), 2);
    assert!(
        after_del
            .find(&"dev-libs/zlib-1.3.1".parse().unwrap(), Some("primary"))
            .is_none()
    );

    // 3. New directory added directly under repo root catches repo_root_dir mtime.
    fx.probe_in_place_description("After repo root dir added");
    assert_eq!(
        SnapshotFixture::openssl_desc(&load_repos(&cfg).unwrap()),
        "Original cached description"
    );
    let before_root = dir_mtime(&fx.repo_dir);
    wait_for_mtime_tick();
    fs::create_dir_all(fx.repo_dir.join("net-misc")).unwrap();
    if dir_mtime(&fx.repo_dir) == before_root {
        thread::sleep(Duration::from_millis(1100));
        fs::create_dir_all(fx.repo_dir.join("net-misc-2")).unwrap();
    }
    assert_eq!(
        SnapshotFixture::openssl_desc(&load_repos(&cfg).unwrap()),
        "After repo root dir added"
    );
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
fn corrupt_truncated_unsupported_version_and_per_section_bitflips_fallback_and_heal() {
    if is_effective_root() {
        return;
    }
    let fx = SnapshotFixture::new("corrupt-heal");
    let cfg = fx.config();

    let _ = load_repos(&cfg).unwrap();
    let snap = fx.single_snapshot();
    let valid_bytes = fs::read(&snap).unwrap();
    let layout = parse_snapshot_layout(&valid_bytes);
    assert_eq!(layout.version, 1);

    // Case 1: Truncated snapshot silently falls back to full scan and heals.
    fx.probe_in_place_description("Healed after truncation");
    fs::write(&snap, &valid_bytes[..valid_bytes.len() / 2]).unwrap();
    let healed1 = load_repos(&cfg).unwrap();
    assert_eq!(
        SnapshotFixture::openssl_desc(&healed1),
        "Healed after truncation"
    );
    // Subsequent load hits the healed snapshot.
    fx.probe_in_place_description("Probe after heal 1");
    assert_eq!(
        SnapshotFixture::openssl_desc(&load_repos(&cfg).unwrap()),
        "Healed after truncation"
    );

    // Case 2: Unsupported snapshot version (`version = 99`) is rejected cleanly and healed to `1`.
    let mut unsupported_blob = b"MRTS".to_vec();
    unsupported_blob.extend_from_slice(&99u32.to_le_bytes());
    unsupported_blob.extend_from_slice(&[0u8; 160]);
    fs::write(&snap, &unsupported_blob).unwrap();
    let healed_ver = load_repos(&cfg).unwrap();
    assert_eq!(
        SnapshotFixture::openssl_desc(&healed_ver),
        "Probe after heal 1"
    );
    assert_eq!(parse_snapshot_layout(&fs::read(&snap).unwrap()).version, 1);

    // Case 3: Single bit-flip in EACH distinct snapshot section (header, meta, hot TOC,
    // cold TOC, hot chunk, cold chunk) is caught by 64-bit checksum and heals.
    let cases = [
        ("header", 12usize),
        ("meta", 0),
        ("hot_toc", 0),
        ("cold_toc", 0),
        ("hot_chunk", 0),
        ("cold_chunk", 0),
    ];
    for (label, fixed_off) in cases {
        let probe = format!("Healed after {label} flip");
        fx.probe_in_place_description(&probe);
        let mut bytes = fs::read(&snap).unwrap();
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
        let healed = load_repos(&cfg).unwrap();
        assert_eq!(
            SnapshotFixture::openssl_desc(&healed),
            probe,
            "bit-flip in {label} (offset {flip_pos}) must fallback and heal"
        );
    }

    // Case 4: Bad magic bytes fall back and heal.
    fx.probe_in_place_description("Healed after bad magic");
    fs::write(&snap, b"NOPE\x01\x00\x00\x00garbage").unwrap();
    let healed4 = load_repos(&cfg).unwrap();
    assert_eq!(
        SnapshotFixture::openssl_desc(&healed4),
        "Healed after bad magic"
    );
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

    // Cold scan writes columnar snapshot spanning all 16 chunks.
    let cold = load_repos(&cfg).unwrap();
    assert_eq!(cold, fresh);
    let snap = fx.single_snapshot();
    let layout = parse_snapshot_layout(&fs::read(&snap).unwrap());
    assert_eq!(layout.version, 1);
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
    fx.probe_in_place_description("Live edit hidden during hit");
    let mut bytes = fs::read(&snap).unwrap();
    bytes[layout.first_cold_chunk_off] ^= 0x40;
    fs::write(&snap, &bytes).unwrap();

    let sum_hit = load_repos_summary(&cfg).unwrap();
    assert_eq!(
        SnapshotFixture::openssl_desc(&sum_hit),
        "Original cached description",
        "load_repos_summary must never read cold chunks"
    );
    let ssl_cpn: Cpn = "dev-libs/openssl".parse().unwrap();
    let last_chunk_hit = load_repos_for_query(&cfg, Some(&ssl_cpn), None).unwrap();
    assert_eq!(
        SnapshotFixture::openssl_desc(&last_chunk_hit.index),
        "Original cached description",
        "load_repos_for_query must not read unrelated cold chunks"
    );
    let hello_cpn: Cpn = "app-misc/hello".parse().unwrap();
    let healed_q = load_repos_for_query(&cfg, Some(&hello_cpn), None).unwrap();
    assert_eq!(healed_q.index.len(), 1);
    // Self-healed snapshot now carries the live openssl description!
    let post_heal = load_repos(&cfg).unwrap();
    assert_eq!(
        SnapshotFixture::openssl_desc(&post_heal),
        "Live edit hidden during hit"
    );
}

#[test]
fn summary_and_query_cold_misses_populate_snapshot() {
    if is_effective_root() {
        return;
    }
    // 1. Cold `load_repos_summary` populates the snapshot for subsequent hits.
    let fx1 = SnapshotFixture::new("cold-summary");
    let cfg1 = fx1.config();
    assert!(fx1.snapshot_files().is_empty());
    let cold_sum = load_repos_summary(&cfg1).unwrap();
    assert_eq!(cold_sum.len(), 2);
    let _ = fx1.single_snapshot();
    fx1.probe_in_place_description("Edited after cold summary");
    let warm_sum = load_repos_summary(&cfg1).unwrap();
    assert_eq!(
        SnapshotFixture::openssl_desc(&warm_sum),
        "Original cached description"
    );

    // 2. Cold `load_repos_for_query` populates the snapshot and matches warm hit.
    let fx2 = SnapshotFixture::new("cold-query");
    let cfg2 = fx2.config();
    let ssl_cpn: Cpn = "dev-libs/openssl".parse().unwrap();
    let cold_q = load_repos_for_query(&cfg2, Some(&ssl_cpn), None).unwrap();
    let _ = fx2.single_snapshot();
    let warm_q = load_repos_for_query(&cfg2, Some(&ssl_cpn), None).unwrap();
    assert_eq!(warm_q, cold_q);
    assert_eq!(warm_q.index.len(), 1);
    assert_eq!(warm_q.all_cpns.len(), 2);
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
    fx.probe_in_place_description("Live edit under ro cache");
    let hit_ro = load_repos(&cfg).unwrap();
    assert_eq!(
        SnapshotFixture::openssl_desc(&hit_ro),
        "Original cached description"
    );

    // When fingerprint invalidates under read-only cache dir, load falls back cleanly without error.
    fx.tmp.write(
        "repos/primary/metadata/timestamp.chk",
        "Sat, 26 Dec 2026 14:00:00 +0000\n",
    );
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
    let _ = load_repos(&cfg).unwrap();
    let snap = fx.single_snapshot();
    let external = fx.tmp.0.join("external-snapshot.bin");
    fs::rename(&snap, &external).unwrap();
    let external_before = fs::read(&external).unwrap();
    symlink(&external, &snap).unwrap();

    // Edit in-place without invalidating fingerprint: if the symlink were followed,
    // load_repos would return "Original cached description".
    fx.probe_in_place_description("Bypassed symlinked snapshot");
    let loaded = load_repos(&cfg).unwrap();
    assert_eq!(
        SnapshotFixture::openssl_desc(&loaded),
        "Bypassed symlinked snapshot",
        "symlinked snapshot file must be ignored"
    );

    // Atomic rename on write must never follow the symlink into `external`.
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

    // Mutate in-place so a snapshot hit would return the old description.
    fx.probe_in_place_description("Live edit bypassed cached snapshot");
    assert_eq!(
        SnapshotFixture::openssl_desc(&load_repos(&cfg).unwrap()),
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

    // 2. Existing snapshot from parent must be bypassed on read.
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
    let loaded = load_repos(&pre_cfg).unwrap();
    assert_eq!(
        SnapshotFixture::openssl_desc(&loaded),
        "Live edit bypassed cached snapshot"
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

    // Subsequent load_repos hits the warmed snapshot directly.
    fx.probe_in_place_description("Edited after warm");
    let loaded = load_repos(&cfg).unwrap();
    assert_eq!(
        SnapshotFixture::openssl_desc(&loaded),
        "Original cached description"
    );

    // Calling warm_repo_snapshot again refreshes the snapshot with the live disk content.
    assert!(warm_repo_snapshot(&fx.tmp.0, &fx.repo).unwrap());
    let refreshed = load_repos(&cfg).unwrap();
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
