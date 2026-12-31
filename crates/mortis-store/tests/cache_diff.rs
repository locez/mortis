//! Integration tests for `load_repos_cached_summary`, `load_repos_for_cpns`,
//! `diff_repo_indexes` end-to-end flows, and `load_vdb_pkg`.

mod common;

use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::PathBuf;

use common::TempRoot;
use mortis_pms::{Cpn, Cpv};
use mortis_store::cache::{
    diff_repo_indexes, load_repos, load_repos_cached_summary, load_repos_for_cpns,
    load_repos_summary, warm_repo_snapshot,
};
use mortis_store::config::{PortageConfig, RepoConfig};
use mortis_store::sys::safe_fs::is_effective_root;
use mortis_store::vdb::{load_vdb, load_vdb_pkg};

const RICH_OPENSSL: &str = "\
EAPI=8
SLOT=0/3
KEYWORDS=amd64 ~arm64
IUSE=+asm -debug static-libs
DEPEND=sys-libs/zlib
RDEPEND=sys-libs/zlib:0=
BDEPEND=dev-lang/perl
LICENSE=Apache-2.0
DESCRIPTION=OpenSSL cryptographic toolkit
HOMEPAGE=https://www.openssl.org/
REQUIRED_USE=asm? ( !debug )
RESTRICT=test
PROPERTIES=live
DEFINED_PHASES=compile configure install
";

struct DiffFixture {
    tmp: TempRoot,
    primary: RepoConfig,
}

impl DiffFixture {
    fn new(tag: &str) -> Self {
        let tmp = TempRoot::new(tag);
        let primary_dir = tmp.0.join("repos/primary");
        tmp.write(
            "repos/primary/metadata/timestamp.chk",
            "Sat, 26 Dec 2026 12:00:00 +0000\n",
        );
        tmp.write(
            "repos/primary/metadata/md5-cache/dev-libs/openssl-3.4.0",
            RICH_OPENSSL,
        );
        tmp.write(
            "repos/primary/metadata/md5-cache/dev-libs/foo-1.0",
            "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nIUSE=ssl\nLICENSE=MIT\nHOMEPAGE=https://foo.invalid\nDESCRIPTION=Foo base\n",
        );
        tmp.write(
            "repos/primary/metadata/md5-cache/dev-libs/foo-bar-1.0",
            "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=Foo bar sibling\n",
        );
        // Seed >20 distinct CPNs across multiple categories to exercise multi-chunk snapshot layout.
        for i in 0..20 {
            let cat = if i % 2 == 0 { "app-misc" } else { "sys-apps" };
            tmp.write(
                &format!("repos/primary/metadata/md5-cache/{cat}/pkg{i:02}-1.0"),
                &format!(
                    "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nIUSE=flag{i}\nLICENSE=GPL-2\nHOMEPAGE=https://pkg{i}.invalid\nDESCRIPTION=Package {i}\n"
                ),
            );
        }

        let primary = RepoConfig {
            name: "primary".into(),
            location: primary_dir,
            priority: -1000,
            ..RepoConfig::default()
        };
        Self { tmp, primary }
    }

    fn config(&self, extra_repos: Vec<RepoConfig>) -> PortageConfig {
        let mut repos = vec![self.primary.clone()];
        repos.extend(extra_repos);
        PortageConfig {
            config_root: self.tmp.0.clone(),
            root: self.tmp.0.clone(),
            repos,
            ..Default::default()
        }
    }

    fn snapshot_files(&self) -> Vec<PathBuf> {
        let Ok(rd) = fs::read_dir(self.tmp.0.join("var/cache/mortis")) else {
            return Vec::new();
        };
        rd.flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with("repo-index-") && n.ends_with(".bin"))
            })
            .collect()
    }
}

fn cpn_set(names: &[&str]) -> HashSet<Cpn> {
    names.iter().map(|s| s.parse().unwrap()).collect()
}

fn dir_mtime_ns(path: &std::path::Path) -> i128 {
    let st = fs::metadata(path).unwrap();
    i128::from(st.mtime()) * 1_000_000_000 + i128::from(st.mtime_nsec())
}

#[test]
fn cached_summary_handles_missing_fresh_stale_corrupt_and_end_to_end_diff() {
    if is_effective_root() {
        return;
    }
    let fx = DiffFixture::new("cached-summary");
    let cfg = fx.config(Vec::new());

    // 1. Missing snapshot: returns None and writes NOTHING to disk.
    assert!(load_repos_cached_summary(&cfg).is_none());
    assert!(
        !fx.tmp.0.join("var/cache/mortis").exists(),
        "load_repos_cached_summary must be strictly read-only"
    );

    // Empty config_root or empty repos also returns None.
    let mut no_root = cfg.clone();
    no_root.config_root = PathBuf::new();
    assert!(load_repos_cached_summary(&no_root).is_none());
    let mut no_repos = cfg.clone();
    no_repos.repos.clear();
    assert!(load_repos_cached_summary(&no_repos).is_none());

    // 2. Warm snapshot, then verify cached summary hits snapshot without scanning md5-cache.
    assert!(warm_repo_snapshot(&cfg.config_root, &fx.primary).unwrap());
    let snap_path = fx.snapshot_files().into_iter().next().unwrap();

    // Lock openssl-3.4.0 unreadable (0000): stat() still sees identical (mtime, size, ino)
    // so a snapshot hit succeeds without opening the file, while a live scan would fail.
    let openssl_path = fx
        .tmp
        .0
        .join("repos/primary/metadata/md5-cache/dev-libs/openssl-3.4.0");
    fs::set_permissions(&openssl_path, fs::Permissions::from_mode(0o000)).unwrap();
    let before = load_repos_cached_summary(&cfg).expect("fresh snapshot should hit");
    fs::set_permissions(&openssl_path, fs::Permissions::from_mode(0o644)).unwrap();
    let ssl = before
        .find(&"dev-libs/openssl-3.4.0".parse().unwrap(), Some("primary"))
        .expect("openssl present");
    // Hot fields populated; cold fields empty on summary snapshot hit.
    assert_eq!(ssl.slot.slot, "0");
    assert_eq!(ssl.slot.subslot.as_deref(), Some("3"));
    assert!(!ssl.keywords.is_empty());
    assert_eq!(ssl.description, "OpenSSL cryptographic toolkit");
    assert!(ssl.iuse.is_empty());
    assert!(ssl.homepage.is_empty());
    assert!(ssl.license.is_empty());

    // 3. Corrupt snapshot returns None cleanly.
    let orig_bytes = fs::read(&snap_path).unwrap();
    let mut corrupt = orig_bytes.clone();
    corrupt[0] ^= 0xff;
    fs::write(&snap_path, &corrupt).unwrap();
    assert!(load_repos_cached_summary(&cfg).is_none());
    fs::write(&snap_path, &orig_bytes).unwrap();
    assert!(load_repos_cached_summary(&cfg).is_some());

    // 4. Stale snapshot (in-place md5-cache edit or timestamp.chk change) returns None cleanly.
    fx.tmp.write(
        "repos/primary/metadata/md5-cache/dev-libs/openssl-3.4.0",
        &RICH_OPENSSL.replace("OpenSSL cryptographic toolkit", "LIVE DISK EDIT"),
    );
    assert!(load_repos_cached_summary(&cfg).is_none());
    fx.tmp.write(
        "repos/primary/metadata/timestamp.chk",
        "Sun, 27 Dec 2026 00:00:00 +0000\n",
    );
    assert!(load_repos_cached_summary(&cfg).is_none());

    // 5. Simulate a sync adding/updating/removing packages and refreshing snapshot,
    //    then diff `before` against `after`.
    fx.tmp.write(
        "repos/primary/metadata/md5-cache/dev-libs/openssl-3.4.1",
        RICH_OPENSSL,
    );
    fx.tmp.write(
        "repos/primary/metadata/md5-cache/app-misc/brand-new-1.0",
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=New\n",
    );
    fs::remove_file(
        fx.tmp
            .0
            .join("repos/primary/metadata/md5-cache/dev-libs/foo-bar-1.0"),
    )
    .unwrap();
    let after = load_repos_summary(&cfg).unwrap();
    let diff = diff_repo_indexes(&before, &after);
    assert_eq!(diff.added_cpns, vec!["app-misc/brand-new".parse().unwrap()]);
    assert_eq!(diff.removed_cpns, vec!["dev-libs/foo-bar".parse().unwrap()]);
    assert_eq!(diff.updated_cpns, vec!["dev-libs/openssl".parse().unwrap()]);
}

#[test]
fn cached_summary_multi_repo_requires_all_md5_snapshots_and_includes_overlays() {
    if is_effective_root() {
        return;
    }
    let fx = DiffFixture::new("cached-multi");

    // Second md5-cache repo without a snapshot yet.
    let sec_dir = fx.tmp.0.join("repos/secondary");
    fx.tmp.write(
        "repos/secondary/metadata/md5-cache/app-misc/sec-1.0",
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\n",
    );
    let secondary = RepoConfig {
        name: "secondary".into(),
        location: sec_dir,
        priority: 10,
        ..RepoConfig::default()
    };

    // Local overlay without metadata/md5-cache.
    let ov_dir = fx.tmp.0.join("repos/local-ov");
    fx.tmp.write(
        "repos/local-ov/app-misc/custom/custom-1.0.ebuild",
        "EAPI=8\nSLOT=0\n",
    );
    let overlay = RepoConfig {
        name: "local-ov".into(),
        location: ov_dir,
        priority: 50,
        ..RepoConfig::default()
    };

    let cfg = fx.config(vec![secondary.clone(), overlay]);

    // Only primary warmed -> secondary missing snapshot -> must return None (no partial baseline).
    assert!(warm_repo_snapshot(&cfg.config_root, &fx.primary).unwrap());
    assert!(load_repos_cached_summary(&cfg).is_none());

    // Warm secondary too -> now returns Some including primary, secondary, AND local-ov uncached.
    assert!(warm_repo_snapshot(&cfg.config_root, &secondary).unwrap());
    let before = load_repos_cached_summary(&cfg).expect("all md5-cache repos warmed");
    assert!(before.has_uncached(&"app-misc/custom".parse().unwrap()));

    // No changes yet -> diff against load_repos_summary is completely empty!
    let after_same = load_repos_summary(&cfg).unwrap();
    assert!(diff_repo_indexes(&before, &after_same).is_empty());

    // Add a new overlay ebuild -> detected in diff!
    fx.tmp.write(
        "repos/local-ov/app-misc/custom/custom-2.0.ebuild",
        "EAPI=8\nSLOT=0\n",
    );
    let after_ov = load_repos_summary(&cfg).unwrap();
    let diff = diff_repo_indexes(&before, &after_ov);
    assert!(diff.added_cpns.is_empty());
    assert!(diff.removed_cpns.is_empty());
    assert_eq!(diff.updated_cpns, vec!["app-misc/custom".parse().unwrap()]);
}

#[test]
fn load_repos_for_cpns_matches_full_load_on_warm_snapshot_cold_fallback_and_overlay() {
    if is_effective_root() {
        return;
    }
    let fx = DiffFixture::new("for-cpns");

    // Add an overlay providing another version of dev-libs/foo plus an overlay-only package.
    let ov_dir = fx.tmp.0.join("repos/local-ov");
    fx.tmp.write(
        "repos/local-ov/dev-libs/foo/foo-2.0.ebuild",
        "EAPI=8\nSLOT=0\n",
    );
    fx.tmp.write(
        "repos/local-ov/app-misc/ovonly/ovonly-1.0.ebuild",
        "EAPI=8\nSLOT=0\n",
    );
    let overlay = RepoConfig {
        name: "local-ov".into(),
        location: ov_dir,
        priority: 50,
        ..RepoConfig::default()
    };
    let cfg = fx.config(vec![overlay]);

    // Empty CPN set returns empty index without error.
    let empty = load_repos_for_cpns(&cfg, &HashSet::new()).unwrap();
    assert!(empty.is_empty() && empty.uncached_by_cpn.is_empty());

    let targets = cpn_set(&[
        "dev-libs/openssl",
        "dev-libs/foo",
        "app-misc/pkg00",
        "sys-apps/pkg19",
        "app-misc/ovonly",
        "net-misc/does-not-exist",
    ]);

    // 1. Cold fallback (no snapshot yet): must hydrate full fields and NOT include `dev-libs/foo-bar`.
    let cold = load_repos_for_cpns(&cfg, &targets).unwrap();
    assert!(fx.snapshot_files().is_empty(), "must not write snapshot");
    assert_eq!(cold.len(), 4);
    assert!(
        !cold
            .by_cpn
            .contains_key(&"dev-libs/foo-bar".parse().unwrap())
    );
    assert!(cold.has_uncached(&"dev-libs/foo".parse().unwrap()));
    assert!(cold.has_uncached(&"app-misc/ovonly".parse().unwrap()));

    let ssl_cold = cold
        .find(&"dev-libs/openssl-3.4.0".parse().unwrap(), Some("primary"))
        .unwrap();
    assert_eq!(ssl_cold.eapi, "8");
    assert_eq!(ssl_cold.slot.subslot.as_deref(), Some("3"));
    assert_eq!(ssl_cold.iuse.len(), 3);
    assert_eq!(ssl_cold.homepage, "https://www.openssl.org/");
    assert_eq!(ssl_cold.license, "Apache-2.0");
    assert_eq!(ssl_cold.rdepend, "sys-libs/zlib:0=");
    assert_eq!(
        ssl_cold.defined_phases,
        vec!["compile", "configure", "install"]
    );

    // 2. Warm snapshot explicitly, then verify load_repos_for_cpns exact parity.
    let full = load_repos(&cfg).unwrap();
    assert!(
        fx.snapshot_files().is_empty(),
        "load_repos must be read-only"
    );
    assert!(warm_repo_snapshot(&cfg.config_root, &fx.primary).unwrap());
    assert_eq!(fx.snapshot_files().len(), 1);
    let warm = load_repos_for_cpns(&cfg, &targets).unwrap();
    assert_eq!(warm.packages, cold.packages);
    assert_eq!(warm.by_cpn, cold.by_cpn);
    assert_eq!(warm.uncached_by_cpn, cold.uncached_by_cpn);

    // Every hydrated package must equal the full load_repos package field-for-field.
    for pkg in &warm.packages {
        let expected = full.find(&pkg.cpv, Some(&pkg.repo)).unwrap();
        assert_eq!(pkg, expected);
    }

    // 3. Prove warm snapshot path ran without opening md5-cache files, and that
    //    an in-place md5-cache edit immediately invalidates and observes live disk.
    let openssl_path = fx
        .tmp
        .0
        .join("repos/primary/metadata/md5-cache/dev-libs/openssl-3.4.0");
    fs::set_permissions(&openssl_path, fs::Permissions::from_mode(0o000)).unwrap();
    let warm_again = load_repos_for_cpns(&cfg, &cpn_set(&["dev-libs/openssl"])).unwrap();
    fs::set_permissions(&openssl_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(warm_again.warnings.is_empty());
    assert_eq!(
        warm_again.packages[0].description,
        "OpenSSL cryptographic toolkit"
    );

    fx.tmp.write(
        "repos/primary/metadata/md5-cache/dev-libs/openssl-3.4.0",
        &RICH_OPENSSL.replace("OpenSSL cryptographic toolkit", "INPLACE DISK EDIT"),
    );
    let invalidated = load_repos_for_cpns(&cfg, &cpn_set(&["dev-libs/openssl"])).unwrap();
    assert_eq!(invalidated.packages[0].description, "INPLACE DISK EDIT");

    let mut no_cache_cfg = cfg.clone();
    no_cache_cfg.config_root = PathBuf::new();
    let uncached = load_repos_for_cpns(&no_cache_cfg, &cpn_set(&["dev-libs/openssl"])).unwrap();
    assert_eq!(uncached.packages[0].description, "INPLACE DISK EDIT");
}

#[test]
fn load_vdb_pkg_honors_format1_fallback_missing_non_dir_and_parse_errors() {
    let tmp = TempRoot::new("vdb-single");

    // 1. Missing VDB root -> Ok(None).
    let missing_cpv: Cpv = "app-misc/absent-1.0".parse().unwrap();
    assert_eq!(load_vdb_pkg(&tmp.0, &missing_cpv).unwrap(), None);

    // 2. Fresh consolidated #format=1 metadata (differs from individual SLOT to prove fast path).
    let fresh_dir = tmp.0.join("var/db/pkg/sys-libs/pam-1.7.4");
    fs::create_dir_all(&fresh_dir).unwrap();
    tmp.write("var/db/pkg/sys-libs/pam-1.7.4/SLOT", "99\n");
    tmp.write(
        "var/db/pkg/sys-libs/pam-1.7.4/IUSE_EFFECTIVE",
        "nls amd64\n",
    );
    tmp.write("var/db/pkg/sys-libs/pam-1.7.4/SIZE", "65536\n");
    tmp.write("var/db/pkg/sys-libs/pam-1.7.4/BINPKGMD5", "cafe1234\n");
    let meta_path = fresh_dir.join("metadata");
    fs::write(
        &meta_path,
        "#format=1\nEAPI=8\nSLOT=0/2\nUSE=nls\nIUSE=+nls debug\nLICENSE=BSD\nDESCRIPTION=Linux-PAM\nHOMEPAGE=https://pam.invalid\nrepository=gentoo\nCOUNTER=7\nBUILD_TIME=1700000001\nBUILD_ID=2\n",
    )
    .unwrap();
    let mtime_ns = dir_mtime_ns(&fresh_dir);
    let mut meta = fs::read_to_string(&meta_path).unwrap();
    meta.push_str(&format!("#dir_mtime={mtime_ns}\n"));
    fs::write(&meta_path, meta).unwrap();

    // 3. Stale #format=1 metadata -> falls back to individual files.
    tmp.write(
        "var/db/pkg/dev-libs/stale-1.0/metadata",
        "#format=1\nSLOT=wrong\n#dir_mtime=1\n",
    );
    tmp.write("var/db/pkg/dev-libs/stale-1.0/SLOT", "0/5\n");
    tmp.write("var/db/pkg/dev-libs/stale-1.0/EAPI", "8\n");
    tmp.write("var/db/pkg/dev-libs/stale-1.0/USE", "ssl\n");
    tmp.write("var/db/pkg/dev-libs/stale-1.0/repository", "overlay\n");
    tmp.write(
        "var/db/pkg/dev-libs/stale-1.0/DESCRIPTION",
        "Stale fallback\n",
    );

    // 4. Plain file instead of directory -> Ok(None).
    tmp.write("var/db/pkg/app-misc/filepkg-1.0", "not a dir\n");

    // 5. Malformed SLOT -> coerces to "0" matching Portage `vartree.py:964-968`.
    tmp.write("var/db/pkg/app-misc/badslot-1.0/SLOT", "not/a/valid/slot\n");

    let full_vdb = load_vdb(&tmp.0).unwrap();

    let pam_cpv: Cpv = "sys-libs/pam-1.7.4".parse().unwrap();
    let pam = load_vdb_pkg(&tmp.0, &pam_cpv).unwrap().expect("pam found");
    assert_eq!(&pam, full_vdb.find(&pam_cpv).unwrap());
    assert_eq!(pam.slot.slot, "0");
    assert_eq!(pam.slot.subslot.as_deref(), Some("2"));
    assert_eq!(pam.size, 65_536);
    assert_eq!(pam.binpkg_md5.as_deref(), Some("cafe1234"));
    assert!(pam.iuse_effective.as_ref().unwrap().contains("amd64"));

    let stale_cpv: Cpv = "dev-libs/stale-1.0".parse().unwrap();
    let stale = load_vdb_pkg(&tmp.0, &stale_cpv)
        .unwrap()
        .expect("stale found");
    assert_eq!(&stale, full_vdb.find(&stale_cpv).unwrap());
    assert_eq!(stale.slot.subslot.as_deref(), Some("5"));
    assert_eq!(stale.repo, "overlay");
    assert_eq!(stale.description, "Stale fallback");

    assert_eq!(
        load_vdb_pkg(&tmp.0, &"app-misc/filepkg-1.0".parse().unwrap()).unwrap(),
        None
    );

    let badslot_cpv: Cpv = "app-misc/badslot-1.0".parse().unwrap();
    let badslot = load_vdb_pkg(&tmp.0, &badslot_cpv)
        .unwrap()
        .expect("badslot coerces to slot 0");
    assert_eq!(&badslot, full_vdb.find(&badslot_cpv).unwrap());
    assert_eq!(badslot.slot.slot, "0");
    assert_eq!(badslot.slot.subslot, None);
    assert!(
        full_vdb
            .warnings
            .iter()
            .any(|w| w.contains("app-misc/badslot-1.0") && w.contains("defaulting to '0'")),
        "expected corrupt SLOT warning, got {:?}",
        full_vdb.warnings
    );
}
