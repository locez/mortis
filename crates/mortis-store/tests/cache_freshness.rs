//! Integration tests for Issue #12: fast `md5-cache` `_md5_` persistence in
//! v2 `repo-index-*.bin` snapshots, always-on `/var/cache/edb/dep` overlaying,
//! lazy per-CPN `_md5_` freshness validation, and targeted VDB hydration.

mod common;

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, UNIX_EPOCH};

use common::TempRoot;
use mortis_pms::Cpn;
use mortis_store::StoreError;
use mortis_store::cache::{
    EbuildHydrator, HydrateOutput, UncachedEbuild, load_repo_pkgs_for_vdb, load_repos,
    load_repos_cached_summary, load_repos_for_cpns, load_repos_for_query, load_repos_summary,
    parse_md5_cache_entry, warm_repo_cache,
};
use mortis_store::config::{PortageConfig, RepoConfig};
use mortis_store::digest::{HashAlgo, md5_digest};
use mortis_store::sys::safe_fs::is_effective_root;

fn set_mtime_secs(path: &Path, secs: u64) {
    let ts = UNIX_EPOCH + Duration::from_secs(secs);
    fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(ts)
        .unwrap();
}

#[derive(Debug, Default)]
struct RecordingHydrator {
    batches: Mutex<Vec<Vec<String>>>,
    rdepend: String,
    description: String,
}

impl RecordingHydrator {
    fn new(rdepend: &str, description: &str) -> Self {
        Self {
            batches: Mutex::new(Vec::new()),
            rdepend: rdepend.to_owned(),
            description: description.to_owned(),
        }
    }

    fn calls(&self) -> usize {
        self.batches.lock().unwrap().len()
    }

    fn hydrated_cpvs(&self) -> Vec<String> {
        self.batches
            .lock()
            .unwrap()
            .iter()
            .flatten()
            .cloned()
            .collect()
    }
}

impl EbuildHydrator for RecordingHydrator {
    fn hydrate(
        &self,
        _config: &PortageConfig,
        items: &[UncachedEbuild],
    ) -> Result<HydrateOutput, StoreError> {
        let cpvs: Vec<String> = items.iter().map(|i| i.cpv.to_string()).collect();
        self.batches.lock().unwrap().push(cpvs);
        let mut out = HydrateOutput::default();
        for item in items {
            let pkg = parse_md5_cache_entry(
                &item.cpv,
                &item.repo,
                &format!(
                    "EAPI=8\nSLOT=0/414\nKEYWORDS=amd64\nRDEPEND={}\nDESCRIPTION={}\n",
                    self.rdepend, self.description
                ),
            )
            .unwrap();
            out.packages.push(pkg);
        }
        Ok(out)
    }
}

struct FreshnessFixture {
    tmp: TempRoot,
    gentoo: PathBuf,
    opencv_414_md5: [u8; 16],
    opencv_413_md5: [u8; 16],
}

impl FreshnessFixture {
    fn new(tag: &str) -> Self {
        let tmp = TempRoot::new(tag);
        let gentoo = tmp.0.join("repos/gentoo");
        tmp.write("repos/gentoo/profiles/repo_name", "gentoo\n");
        tmp.write("repos/gentoo/metadata/layout.conf", "masters =\n");
        let ts_path = tmp.write(
            "repos/gentoo/metadata/timestamp.chk",
            "Tue, 30 Dec 2026 09:00:00 +0000\n",
        );
        set_mtime_secs(&ts_path, 1_750_000_500);

        let eb_414 = "EAPI=8\nSLOT=\"0/414\"\nKEYWORDS=\"amd64\"\nRDEPEND=\"<media-video/ffmpeg-9:=\"\nDESCRIPTION=\"OpenCV stale\"\n";
        let md5_414_hex = HashAlgo::Md5.hex_digest(eb_414.as_bytes());
        let opencv_414_md5 = md5_digest(eb_414.as_bytes());
        tmp.write(
            "repos/gentoo/media-libs/opencv/opencv-4.14.0.ebuild",
            eb_414,
        );
        tmp.write(
            "repos/gentoo/metadata/md5-cache/media-libs/opencv-4.14.0",
            &format!(
                "EAPI=8\nSLOT=0/414\nKEYWORDS=amd64\nRDEPEND=<media-video/ffmpeg-9:=\nDESCRIPTION=OpenCV stale\n_md5_={md5_414_hex}\n"
            ),
        );

        let eb_413 = "EAPI=8\nSLOT=\"0/413\"\nKEYWORDS=\"amd64\"\nRDEPEND=\"<media-video/ffmpeg-8:=\"\nDESCRIPTION=\"OpenCV 4.13\"\n";
        let md5_413_hex = HashAlgo::Md5.hex_digest(eb_413.as_bytes());
        let opencv_413_md5 = md5_digest(eb_413.as_bytes());
        tmp.write(
            "repos/gentoo/media-libs/opencv/opencv-4.13.0.ebuild",
            eb_413,
        );
        tmp.write(
            "repos/gentoo/metadata/md5-cache/media-libs/opencv-4.13.0",
            &format!(
                "EAPI=8\nSLOT=0/413\nKEYWORDS=amd64\nRDEPEND=<media-video/ffmpeg-8:=\nDESCRIPTION=OpenCV 4.13\n_md5_={md5_413_hex}\n"
            ),
        );

        Self {
            tmp,
            gentoo,
            opencv_414_md5,
            opencv_413_md5,
        }
    }

    fn config(&self) -> PortageConfig {
        PortageConfig {
            config_root: self.tmp.0.clone(),
            root: self.tmp.0.clone(),
            main_repo: "gentoo".into(),
            repos: vec![RepoConfig {
                name: "gentoo".into(),
                location: self.gentoo.clone(),
                priority: -1000,
                volatile: Some(false),
                ..RepoConfig::default()
            }],
            ..Default::default()
        }
    }

    fn snapshot_path(&self) -> PathBuf {
        let dir = self.tmp.0.join("var/cache/mortis");
        let mut snaps: Vec<PathBuf> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("repo-index-") && n.ends_with(".bin"))
            })
            .collect();
        assert_eq!(snaps.len(), 1, "expected 1 snapshot, got {snaps:?}");
        snaps.pop().unwrap()
    }

    fn patch_opencv_414_ebuild(&self) -> String {
        let patched = "EAPI=8\nSLOT=\"0/414\"\nKEYWORDS=\"amd64\"\nRDEPEND=\"media-video/ffmpeg:=\"\nDESCRIPTION=\"OpenCV patched\"\n";
        self.tmp.write(
            "repos/gentoo/media-libs/opencv/opencv-4.14.0.ebuild",
            patched,
        );
        HashAlgo::Md5.hex_digest(patched.as_bytes())
    }

    fn edb_dep_path(&self, cat: &str, pf: &str) -> PathBuf {
        self.tmp.0.join(format!(
            "var/cache/edb/dep/{}/{cat}/{pf}",
            self.gentoo.to_string_lossy().trim_start_matches('/')
        ))
    }
}

#[test]
fn warmed_snapshot_preserves_ebuild_md5_detects_local_edit_and_replaces_in_place() {
    let fx = FreshnessFixture::new("snap-md5-edit");
    let cfg = fx.config();
    let opencv_cpn: Cpn = "media-libs/opencv".parse().unwrap();

    // 1. Cold read-only scan + explicit warm of v2 repo-index-*.bin; warm load preserves `ebuild_md5`.
    let cold = load_repos(&cfg).unwrap();
    assert_eq!(cold.len(), 2);
    assert!(cold.has_md5_entries());
    if !is_effective_root() {
        assert_eq!(warm_repo_cache(&cfg).unwrap(), 1);
        let snap = fx.snapshot_path();
        let bytes = fs::read(&snap).unwrap();
        assert!(bytes.starts_with(b"MRTS\x02\x00\x00\x00"));

        // Overwriting snapshot with legacy v1 header falls back read-only; explicit warm regenerates v2.
        let mut legacy = b"MRTS\x01\x00\x00\x00".to_vec();
        legacy.extend_from_slice(&[0u8; 160]);
        fs::write(&snap, &legacy).unwrap();
        let fallback = load_repos(&cfg).unwrap();
        assert_eq!(fallback.len(), 2);
        assert_eq!(warm_repo_cache(&cfg).unwrap(), 1);
        assert!(
            fs::read(&snap)
                .unwrap()
                .starts_with(b"MRTS\x02\x00\x00\x00")
        );
    }

    let mut warm = load_repos(&cfg).unwrap();
    assert_eq!(
        warm.find(&"media-libs/opencv-4.14.0".parse().unwrap(), Some("gentoo"))
            .unwrap()
            .ebuild_md5,
        Some(fx.opencv_414_md5)
    );
    assert_eq!(
        warm.find(&"media-libs/opencv-4.13.0".parse().unwrap(), Some("gentoo"))
            .unwrap()
            .ebuild_md5,
        Some(fx.opencv_413_md5)
    );

    // 2. Manually edit ONLY `opencv-4.14.0.ebuild` on disk (without touching md5-cache,
    //    timestamp.chk, or /var/cache/edb/dep).
    let _patched_md5 = fx.patch_opencv_414_ebuild();

    // Lazy `_md5_` check detects ONLY the edited 4.14.0 version, leaving clean 4.13.0 untouched.
    let summary = warm.validate_stale_ebuilds_for_cpns(&cfg, std::slice::from_ref(&opencv_cpn));
    assert_eq!(summary.refreshed_from_dep_cache, 0);
    assert_eq!(summary.enqueued_for_hydration, 1);
    assert!(!warm.has_unvalidated_md5(&opencv_cpn));

    let pending = warm.take_uncached(std::slice::from_ref(&opencv_cpn));
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].cpv.to_string(), "media-libs/opencv-4.14.0");

    // Re-validating the same CPN is O(1) cached and does not re-enqueue anything.
    let second = warm.validate_stale_ebuilds_for_cpns(&cfg, std::slice::from_ref(&opencv_cpn));
    assert!(!second.any_stale());

    // Hydrate and insert: MUST replace stale 4.14.0 in place with zero duplicates.
    let hydrator = RecordingHydrator::new("media-video/ffmpeg:=", "OpenCV hydrated");
    let out = hydrator.hydrate(&cfg, &pending).unwrap();
    warm.insert_packages(out.packages);
    assert_eq!(warm.len(), 2, "must replace in place without duplicates");
    assert_eq!(warm.get(&opencv_cpn).count(), 2);
    let fresh_414 = warm
        .find(&"media-libs/opencv-4.14.0".parse().unwrap(), Some("gentoo"))
        .unwrap();
    assert_eq!(fresh_414.rdepend, "media-video/ffmpeg:=");
    assert_eq!(fresh_414.description, "OpenCV hydrated");
    let clean_413 = warm
        .find(&"media-libs/opencv-4.13.0".parse().unwrap(), Some("gentoo"))
        .unwrap();
    assert_eq!(clean_413.rdepend, "<media-video/ffmpeg-8:=");

    // 3. `refresh_stale_ebuilds_for_cpns` hydrates stale md5-cache in place while
    //    preserving pre-existing overlay entries in `uncached_by_cpn`.
    let mut warm2 = load_repos(&cfg).unwrap();
    warm2.uncached_by_cpn.insert(
        opencv_cpn.clone(),
        vec![UncachedEbuild {
            repo: "local-ov".into(),
            repo_location: fx.tmp.0.join("repos/local-ov"),
            cpv: "media-libs/opencv-9999".parse().unwrap(),
            ebuild_path: fx
                .tmp
                .0
                .join("repos/local-ov/media-libs/opencv/opencv-9999.ebuild"),
        }],
    );
    let hydrator2 = RecordingHydrator::new("media-video/ffmpeg:=", "OpenCV refreshed");
    let res =
        warm2.refresh_stale_ebuilds_for_cpns(&cfg, std::slice::from_ref(&opencv_cpn), &hydrator2);
    assert_eq!(res.hydrated, 1);
    assert_eq!(hydrator2.calls(), 1);
    assert_eq!(hydrator2.hydrated_cpvs(), ["media-libs/opencv-4.14.0"]);
    assert_eq!(
        warm2
            .find(&"media-libs/opencv-4.14.0".parse().unwrap(), Some("gentoo"))
            .unwrap()
            .rdepend,
        "media-video/ffmpeg:="
    );
    assert_eq!(
        warm2.uncached_by_cpn[&opencv_cpn].len(),
        1,
        "pre-existing uncached overlay entry must remain untouched"
    );
}

#[test]
fn fresh_edb_dep_overlays_fast_md5_cache_even_when_older_than_timestamp_chk() {
    let fx = FreshnessFixture::new("edb-overlay-older-ts");
    let cfg = fx.config();
    let opencv_cpn: Cpn = "media-libs/opencv".parse().unwrap();

    // Warm snapshot BEFORE editing ebuild or creating `/var/cache/edb/dep`.
    let _ = warm_repo_cache(&cfg).unwrap();
    let _ = load_repos(&cfg).unwrap();
    let snap_bytes_before = (!is_effective_root()).then(|| fs::read(fx.snapshot_path()).unwrap());

    // Patch ebuild and write a fresh `/var/cache/edb/dep` entry whose mtime is
    // strictly OLDER than `metadata/timestamp.chk`.
    let patched_md5 = fx.patch_opencv_414_ebuild();
    let dep_file = fx.edb_dep_path("media-libs", "opencv-4.14.0");
    fs::create_dir_all(dep_file.parent().unwrap()).unwrap();
    fs::write(
        &dep_file,
        format!(
            "EAPI=8\nSLOT=0/414\nKEYWORDS=amd64\nRDEPEND=media-video/ffmpeg:=\nDESCRIPTION=OpenCV from EDB\n_md5_={patched_md5}\n"
        ),
    )
    .unwrap();
    set_mtime_secs(&dep_file, 1_750_000_100);

    // Full load (warm snapshot hit + dep overlay) replaces stale entry with 0 duplicates.
    let mut full = load_repos(&cfg).unwrap();
    assert_eq!(full.len(), 2);
    assert_eq!(full.get(&opencv_cpn).count(), 2);
    let pkg = full
        .find(&"media-libs/opencv-4.14.0".parse().unwrap(), Some("gentoo"))
        .unwrap();
    assert_eq!(pkg.rdepend, "media-video/ffmpeg:=");
    assert_eq!(pkg.description, "OpenCV from EDB");

    // Lazy `_md5_` check sees the overlaid fresh `_md5_` -> 0 stale, 0 hydrator calls.
    let hydrator = RecordingHydrator::new("unused", "unused");
    let val =
        full.refresh_stale_ebuilds_for_cpns(&cfg, std::slice::from_ref(&opencv_cpn), &hydrator);
    assert!(!val.any_stale());
    assert_eq!(hydrator.calls(), 0);

    // Targeted query, CPNs, summary, and cached_summary ALL observe the fresh EDB overlay.
    let query = load_repos_for_query(&cfg, Some(&opencv_cpn), None).unwrap();
    assert_eq!(
        query
            .index
            .find(&"media-libs/opencv-4.14.0".parse().unwrap(), Some("gentoo"))
            .unwrap()
            .rdepend,
        "media-video/ffmpeg:="
    );
    let cpns: HashSet<Cpn> = [opencv_cpn.clone()].into_iter().collect();
    let by_cpns = load_repos_for_cpns(&cfg, &cpns).unwrap();
    assert_eq!(
        by_cpns
            .find(&"media-libs/opencv-4.14.0".parse().unwrap(), Some("gentoo"))
            .unwrap()
            .rdepend,
        "media-video/ffmpeg:="
    );
    let summary = load_repos_summary(&cfg).unwrap();
    assert_eq!(
        summary
            .find(&"media-libs/opencv-4.14.0".parse().unwrap(), Some("gentoo"))
            .unwrap()
            .description,
        "OpenCV from EDB"
    );
    if let Some(before) = snap_bytes_before {
        let cached = load_repos_cached_summary(&cfg).expect("warm snapshot hit");
        assert_eq!(
            cached
                .find(&"media-libs/opencv-4.14.0".parse().unwrap(), Some("gentoo"))
                .unwrap()
                .description,
            "OpenCV from EDB"
        );
        // `repo-index-*.bin` on disk MUST remain pure `<repo>/metadata/md5-cache`!
        let after = fs::read(fx.snapshot_path()).unwrap();
        assert_eq!(
            after, before,
            "repo-index-*.bin must stay pure metadata/md5-cache without EDB contamination"
        );
    }

    // Removing `/var/cache/edb/dep` immediately exposes the stale pure snapshot entry again.
    fs::remove_file(&dep_file).unwrap();
    let mut reloaded = load_repos(&cfg).unwrap();
    assert_eq!(
        reloaded
            .find(&"media-libs/opencv-4.14.0".parse().unwrap(), Some("gentoo"))
            .unwrap()
            .rdepend,
        "<media-video/ffmpeg-9:="
    );
    let check = reloaded.validate_stale_ebuilds_for_cpns(&cfg, std::slice::from_ref(&opencv_cpn));
    assert_eq!(check.enqueued_for_hydration, 1);
}

#[test]
fn load_repo_pkgs_for_vdb_validates_md5_overlays_edb_and_hydrates_stale() {
    let fx = FreshnessFixture::new("vdb-md5-check");
    let cfg = fx.config();
    let queries = vec![
        (
            "media-libs/opencv-4.14.0".parse().unwrap(),
            "gentoo".to_owned(),
        ),
        (
            "media-libs/opencv-4.13.0".parse().unwrap(),
            "gentoo".to_owned(),
        ),
    ];

    // 1. Clean repo: both entries return fresh with 0 hydrator calls.
    let hydrator = RecordingHydrator::new("media-video/ffmpeg:=", "OpenCV hydrated");
    let clean = load_repo_pkgs_for_vdb(&cfg, &queries, Some(&hydrator));
    assert_eq!(clean.len(), 2);
    assert_eq!(clean[&0].rdepend, "<media-video/ffmpeg-9:=");
    assert_eq!(hydrator.calls(), 0);

    // 2. Patch 4.14.0 on disk without EDB cache:
    //    - `hydrator = None` rejects stale 4.14.0 and returns only clean 4.13.0.
    //    - `hydrator = Some(...)` hydrates ONLY stale 4.14.0.
    let patched_md5 = fx.patch_opencv_414_ebuild();
    let without_hydrator = load_repo_pkgs_for_vdb(&cfg, &queries, None);
    assert!(!without_hydrator.contains_key(&0));
    assert!(without_hydrator.contains_key(&1));

    let with_hydrator = load_repo_pkgs_for_vdb(&cfg, &queries, Some(&hydrator));
    assert_eq!(with_hydrator.len(), 2);
    assert_eq!(with_hydrator[&0].rdepend, "media-video/ffmpeg:=");
    assert_eq!(hydrator.calls(), 1);
    assert_eq!(hydrator.hydrated_cpvs(), ["media-libs/opencv-4.14.0"]);

    // 3. Write fresh `/var/cache/edb/dep` older than `timestamp.chk` -> 0 hydrator calls!
    let dep_file = fx.edb_dep_path("media-libs", "opencv-4.14.0");
    fs::create_dir_all(dep_file.parent().unwrap()).unwrap();
    fs::write(
        &dep_file,
        format!(
            "EAPI=8\nSLOT=0/414\nKEYWORDS=amd64\nRDEPEND=media-video/ffmpeg:=\nDESCRIPTION=EDB\n_md5_={patched_md5}\n"
        ),
    )
    .unwrap();
    set_mtime_secs(&dep_file, 1_750_000_100);

    let hydrator2 = RecordingHydrator::new("unused", "unused");
    let from_edb = load_repo_pkgs_for_vdb(&cfg, &queries, Some(&hydrator2));
    assert_eq!(from_edb.len(), 2);
    assert_eq!(from_edb[&0].rdepend, "media-video/ffmpeg:=");
    assert_eq!(from_edb[&0].description, "EDB");
    assert_eq!(hydrator2.calls(), 0);
}
