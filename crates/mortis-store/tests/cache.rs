//! Integration tests for `mortis_store::cache` (md5-cache, uncached/stale
//! overlay discovery, `RepoIndex` mutation helpers, and `EbuildHydrator` seam).

use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use mortis_pms::Cpn;
use mortis_store::StoreError;
use mortis_store::cache::{
    EbuildHydrator, HydrateOutput, PortageHydrator, UncachedEbuild, load_repo_pkgs_for_vdb,
    load_repos, parse_md5_cache_entry,
};
use mortis_store::config::{PortageConfig, RepoConfig};
use mortis_store::digest::HashAlgo;

struct TempTree(PathBuf);

impl TempTree {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-cache-it-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
        p
    }
}

impl Drop for TempTree {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn repo_cfg(name: &str, location: PathBuf, priority: i32) -> RepoConfig {
    RepoConfig {
        name: name.into(),
        location,
        priority,
        masters: Vec::new(),
        auto_sync: true,
        profile_formats: Vec::new(),
        profile_eapi_when_unspecified: None,
    }
}

#[derive(Debug)]
struct MockHydrator;

impl EbuildHydrator for MockHydrator {
    fn hydrate(
        &self,
        _config: &PortageConfig,
        items: &[UncachedEbuild],
    ) -> Result<HydrateOutput, StoreError> {
        let mut out = HydrateOutput::default();
        for item in items {
            let pkg = parse_md5_cache_entry(
                &item.cpv,
                &item.repo,
                "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\nRDEPEND=sys-libs/zlib\n",
            )
            .unwrap();
            out.packages.push(pkg);
        }
        Ok(out)
    }
}

#[test]
fn loads_md5_cache_and_edb_dep_with_ghost_filtering_and_canonical_lookup() {
    let tmp = TempTree::new("mixed");
    let gentoo = tmp.0.join("repos/gentoo");
    let overlay_real = tmp.0.join("repos/overlay-real");
    let overlay_link = tmp.0.join("repos/overlay-link");

    // ::gentoo uses metadata/md5-cache (zero .ebuild walks).
    tmp.write(
        "repos/gentoo/metadata/md5-cache/dev-libs/openssl-3.4.0-r1",
        "EAPI=8\nSLOT=0/3\nKEYWORDS=amd64 ~arm64\nIUSE=+asm static-libs\nDESCRIPTION=Full-strength general purpose cryptography library\nHOMEPAGE=https://www.openssl.org/\nRDEPEND=sys-libs/zlib\nDEFINED_PHASES=compile install\n",
    );

    // ::overlay has NO metadata/md5-cache; cache is stored under canonical path.
    let alive_src = "EAPI=8\nSLOT=0\n";
    let alive_md5 = HashAlgo::Md5.hex_digest(alive_src.as_bytes());
    tmp.write(
        "repos/overlay-real/app-misc/alive/alive-1.0.ebuild",
        alive_src,
    );
    symlink(&overlay_real, &overlay_link).unwrap();

    let canon_real = fs::canonicalize(&overlay_real).unwrap();
    let ov_dep_prefix = format!(
        "var/cache/edb/dep/{}",
        canon_real.to_string_lossy().trim_start_matches('/')
    );
    tmp.write(
        &format!("{ov_dep_prefix}/app-misc/alive-1.0"),
        &format!(
            "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\nRDEPEND=dev-libs/openssl:0=\n_md5_={alive_md5}\n"
        ),
    );
    // Ghost entry in /var/cache/edb/dep whose .ebuild was deleted must be ignored.
    tmp.write(
        &format!("{ov_dep_prefix}/app-misc/ghost-2.0"),
        "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n",
    );

    let cfg = PortageConfig {
        root: tmp.0.clone(),
        repos: vec![
            repo_cfg("gentoo", gentoo, -1000),
            repo_cfg("overlay", overlay_link, 50),
        ],
        ..Default::default()
    };

    let idx = load_repos(&cfg).unwrap();
    assert_eq!(idx.len(), 2, "ghost overlay ebuild must be filtered out");
    assert_eq!(idx.uncached_len(), 0);

    let ssl = idx
        .find(
            &"dev-libs/openssl-3.4.0-r1".parse().unwrap(),
            Some("gentoo"),
        )
        .unwrap();
    assert_eq!(ssl.slot.slot, "0");
    assert_eq!(ssl.slot.subslot.as_deref(), Some("3"));
    assert_eq!(ssl.iuse.len(), 2);
    assert_eq!(ssl.iuse[0].default, Some(true));
    assert_eq!(
        ssl.description,
        "Full-strength general purpose cryptography library"
    );
    assert_eq!(ssl.homepage, "https://www.openssl.org/");
    assert!(ssl.parse_rdepend().is_ok());

    let alive = idx
        .find(&"app-misc/alive-1.0".parse().unwrap(), Some("overlay"))
        .unwrap();
    assert_eq!(alive.repo, "overlay");
    assert!(alive.description.is_empty());
    assert!(alive.homepage.is_empty());
    assert_eq!(
        idx.ebuild_path(&cfg, alive),
        Some(
            cfg.repo("overlay")
                .unwrap()
                .location
                .join("app-misc/alive/alive-1.0.ebuild")
        )
    );
    let mut unknown = alive.clone();
    unknown.repo = "nonexistent".into();
    assert_eq!(idx.ebuild_path(&cfg, &unknown), None);
    assert!(
        idx.find(&"app-misc/ghost-2.0".parse().unwrap(), None)
            .is_none()
    );
}

#[test]
fn discovers_uncached_and_stale_overlay_ebuilds_and_mutates_index() {
    let tmp = TempTree::new("uncached");
    let brand_new = tmp.0.join("repos/brand-new");
    let partial = tmp.0.join("repos/partial");
    let missing_repo = tmp.0.join("repos/does-not-exist");

    // Brand-new overlay: zero /var/cache/edb/dep dir at all.
    tmp.write("repos/brand-new/profiles/repo_name", "brand-new\n");
    tmp.write("repos/brand-new/eclass/fake.eclass", "# ignored\n");
    tmp.write("repos/brand-new/licenses/MIT", "# ignored\n");
    tmp.write("repos/brand-new/scripts/helper.sh", "# ignored\n");
    tmp.write(
        "repos/brand-new/app-portage/mortis/mortis-0.2.0.ebuild",
        "EAPI=8\n",
    );
    // Mismatched pn/pf ebuild must be ignored.
    tmp.write(
        "repos/brand-new/app-portage/mortis/other-1.0.ebuild",
        "EAPI=8\n",
    );

    // Partial overlay: fresh (_md5_), stale (_md5_), fresh (mtime fallback),
    // stale (mtime fallback), and completely uncached.
    let dep_prefix = format!(
        "var/cache/edb/dep/{}",
        partial.to_string_lossy().trim_start_matches('/')
    );
    let fresh_src = "EAPI=8\n# fresh\n";
    let fresh_md5 = HashAlgo::Md5.hex_digest(fresh_src.as_bytes());
    tmp.write("repos/partial/app-misc/fresh/fresh-1.0.ebuild", fresh_src);
    tmp.write(
        &format!("{dep_prefix}/app-misc/fresh-1.0"),
        &format!("EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n_md5_={fresh_md5}\n"),
    );

    tmp.write(
        "repos/partial/app-misc/stale/stale-1.0.ebuild",
        "EAPI=8\n# edited\n",
    );
    tmp.write(
        &format!("{dep_prefix}/app-misc/stale-1.0"),
        "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n_md5_=00000000000000000000000000000000\n",
    );

    let now = SystemTime::now();
    let older = now - Duration::from_secs(60);
    let newer = now + Duration::from_secs(60);

    let m_ok_eb = tmp.write(
        "repos/partial/app-misc/mtime-ok/mtime-ok-1.0.ebuild",
        "EAPI=8\n",
    );
    let m_ok_cache = tmp.write(
        &format!("{dep_prefix}/app-misc/mtime-ok-1.0"),
        "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n",
    );
    fs::File::options()
        .write(true)
        .open(&m_ok_eb)
        .unwrap()
        .set_modified(older)
        .unwrap();
    fs::File::options()
        .write(true)
        .open(&m_ok_cache)
        .unwrap()
        .set_modified(now)
        .unwrap();

    let m_bad_eb = tmp.write(
        "repos/partial/app-misc/mtime-bad/mtime-bad-1.0.ebuild",
        "EAPI=8\n",
    );
    let m_bad_cache = tmp.write(
        &format!("{dep_prefix}/app-misc/mtime-bad-1.0"),
        "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n",
    );
    fs::File::options()
        .write(true)
        .open(&m_bad_cache)
        .unwrap()
        .set_modified(older)
        .unwrap();
    fs::File::options()
        .write(true)
        .open(&m_bad_eb)
        .unwrap()
        .set_modified(newer)
        .unwrap();

    tmp.write(
        "repos/partial/app-misc/missing/missing-1.0.ebuild",
        "EAPI=8\n",
    );

    let cfg = PortageConfig {
        root: tmp.0.clone(),
        repos: vec![
            repo_cfg("brand-new", brand_new, 10),
            repo_cfg("partial", partial, 20),
            repo_cfg("absent", missing_repo, 30),
        ],
        ..Default::default()
    };

    let mut idx = load_repos(&cfg).unwrap();
    // Only the absent repo location should emit a warning; brand-new overlay emits none.
    assert_eq!(idx.warnings.len(), 1, "warnings: {:?}", idx.warnings);
    assert!(idx.warnings[0].contains("absent"));
    assert_eq!(idx.len(), 2);
    assert!(
        idx.find(&"app-misc/fresh-1.0".parse().unwrap(), Some("partial"))
            .is_some()
    );
    assert!(
        idx.find(&"app-misc/mtime-ok-1.0".parse().unwrap(), Some("partial"))
            .is_some()
    );

    // 4 uncached/stale: brand-new mortis-0.2.0, partial stale-1.0, mtime-bad-1.0, missing-1.0.
    assert_eq!(idx.uncached_len(), 4);
    let mortis_cpn: Cpn = "app-portage/mortis".parse().unwrap();
    let stale_cpn: Cpn = "app-misc/stale".parse().unwrap();
    let mtime_bad_cpn: Cpn = "app-misc/mtime-bad".parse().unwrap();
    let missing_cpn: Cpn = "app-misc/missing".parse().unwrap();
    assert!(idx.has_uncached(&mortis_cpn));
    assert!(idx.has_uncached(&stale_cpn));
    assert!(idx.has_uncached(&mtime_bad_cpn));
    assert!(idx.has_uncached(&missing_cpn));
    assert!(!idx.has_uncached(&"app-misc/fresh".parse().unwrap()));

    let taken = idx.take_uncached(&[mortis_cpn.clone(), mortis_cpn.clone(), stale_cpn.clone()]);
    assert_eq!(taken.len(), 2);
    assert_eq!(taken[0].repo, "brand-new");
    assert_eq!(taken[0].cpv.to_string(), "app-portage/mortis-0.2.0");
    assert_eq!(taken[1].repo, "partial");
    assert_eq!(taken[1].cpv.to_string(), "app-misc/stale-1.0");
    assert!(!idx.has_uncached(&mortis_cpn));
    assert_eq!(idx.uncached_len(), 2);

    // Hydrate through the Cordis EbuildHydrator trait object seam and insert.
    let hydrator: &dyn EbuildHydrator = &MockHydrator;
    let out = hydrator.hydrate(&cfg, &taken).unwrap();
    assert_eq!(out.packages.len(), 2);
    idx.insert_packages(out.packages);
    assert_eq!(idx.len(), 4);

    // Re-inserting a duplicate (cpv, repo) replaces in place without growing packages.
    let updated = parse_md5_cache_entry(
        &"app-portage/mortis-0.2.0".parse().unwrap(),
        "brand-new",
        "EAPI=8\nSLOT=0/2\nKEYWORDS=amd64\n",
    )
    .unwrap();
    idx.insert_packages(vec![updated]);
    assert_eq!(idx.len(), 4, "duplicate (cpv, repo) must replace in place");
    let got = idx
        .find(
            &"app-portage/mortis-0.2.0".parse().unwrap(),
            Some("brand-new"),
        )
        .unwrap();
    assert_eq!(got.slot.subslot.as_deref(), Some("2"));
    assert_eq!(idx.get(&mortis_cpn).count(), 1);
}

#[test]
fn real_portage_hydrator_hydrates_temp_minimal_overlay() {
    // Only executes on hosts with Portage installed (skips cleanly on Ubuntu CI).
    let has_portage = Command::new("python3")
        .args(["-c", "import portage"])
        .status()
        .is_ok_and(|s| s.success());
    if !has_portage {
        return;
    }

    let tmp = TempTree::new("hydrate-smoke");
    let overlay = tmp.0.join("demo-ov");
    tmp.write("demo-ov/profiles/repo_name", "demo-ov\n");
    tmp.write(
        "demo-ov/metadata/layout.conf",
        "masters = gentoo\nthin-manifests = true\n",
    );
    tmp.write(
        "demo-ov/app-misc/demo-pkg/demo-pkg-1.0.ebuild",
        "EAPI=8\n\
         DESCRIPTION=\"Mortis hydrator smoke test\"\n\
         HOMEPAGE=\"https://example.invalid\"\n\
         SLOT=\"0/1\"\n\
         KEYWORDS=\"~amd64 ~arm64\"\n\
         IUSE=\"+foo bar\"\n\
         RDEPEND=\"sys-libs/zlib foo? ( dev-libs/expat )\"\n\
         src_install() { :; }\n\
         pkg_postinst() { :; }\n",
    );
    // Deliberately broken ebuild (missing eclass) verifies per-item error isolation in the batch.
    tmp.write(
        "demo-ov/app-misc/broken-pkg/broken-pkg-1.0.ebuild",
        "EAPI=8\ninherit nonexistent-eclass-for-mortis-test\nSLOT=0\n",
    );

    let cfg = PortageConfig {
        config_root: PathBuf::from("/"),
        root: tmp.0.join("root"),
        repos: vec![RepoConfig {
            name: "demo-ov".into(),
            location: overlay,
            priority: 50,
            masters: vec!["gentoo".into()],
            auto_sync: false,
            profile_formats: Vec::new(),
            profile_eapi_when_unspecified: None,
        }],
        ..Default::default()
    };

    let mut idx = load_repos(&cfg).unwrap();
    assert!(idx.warnings.is_empty(), "warnings: {:?}", idx.warnings);
    assert_eq!(idx.len(), 0);
    assert_eq!(idx.uncached_len(), 2);

    let pending = idx.take_uncached(&[
        "app-misc/demo-pkg".parse().unwrap(),
        "app-misc/broken-pkg".parse().unwrap(),
    ]);
    assert_eq!(pending.len(), 2);

    let hydrated = PortageHydrator.hydrate(&cfg, &pending).unwrap();
    assert_eq!(
        hydrated.packages.len(),
        1,
        "warnings: {:?}",
        hydrated.warnings
    );
    assert_eq!(hydrated.warnings.len(), 1);
    assert!(hydrated.warnings[0].contains("app-misc/broken-pkg-1.0::demo-ov"));

    idx.insert_packages(hydrated.packages);
    let pkg = idx
        .find(&"app-misc/demo-pkg-1.0".parse().unwrap(), Some("demo-ov"))
        .unwrap();
    assert_eq!(pkg.eapi, "8");
    assert_eq!(pkg.slot.slot, "0");
    assert_eq!(pkg.slot.subslot.as_deref(), Some("1"));
    assert_eq!(pkg.keywords.len(), 2);
    assert_eq!(pkg.rdepend, "sys-libs/zlib foo? ( dev-libs/expat )");
    assert_eq!(pkg.description, "Mortis hydrator smoke test");
    assert_eq!(pkg.homepage, "https://example.invalid");
    assert_eq!(pkg.defined_phases, vec!["install", "postinst"]);
}

#[test]
fn load_repo_pkgs_for_vdb_hits_fresh_caches_and_skips_stale_ghost_or_unconfigured() {
    let tmp = TempTree::new("vdb-targeted");
    let gentoo = tmp.0.join("repos/gentoo");
    let overlay_real = tmp.0.join("repos/overlay-real");
    let overlay_link = tmp.0.join("repos/overlay-link");

    tmp.write(
        "repos/gentoo/metadata/md5-cache/sys-libs/zlib-1.3.1",
        "EAPI=8\nSLOT=0/1\nKEYWORDS=amd64\nRDEPEND=virtual/libc\n",
    );
    // Unqueried ebuild in md5-cache must not appear in targeted lookup output.
    tmp.write(
        "repos/gentoo/metadata/md5-cache/app-misc/unqueried-1.0",
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\n",
    );

    let fresh_src = "EAPI=8\nSLOT=0\n";
    let fresh_md5 = HashAlgo::Md5.hex_digest(fresh_src.as_bytes());
    tmp.write(
        "repos/overlay-real/app-misc/fresh/fresh-1.0.ebuild",
        fresh_src,
    );
    tmp.write(
        "repos/overlay-real/app-misc/stale/stale-1.0.ebuild",
        "EAPI=8\n# modified\n",
    );
    symlink(&overlay_real, &overlay_link).unwrap();

    let canon_real = fs::canonicalize(&overlay_real).unwrap();
    let dep_prefix = format!(
        "var/cache/edb/dep/{}",
        canon_real.to_string_lossy().trim_start_matches('/')
    );
    tmp.write(
        &format!("{dep_prefix}/app-misc/fresh-1.0"),
        &format!("EAPI=8\nSLOT=0\nKEYWORDS=~amd64\nRDEPEND=sys-libs/zlib\n_md5_={fresh_md5}\n"),
    );
    tmp.write(
        &format!("{dep_prefix}/app-misc/stale-1.0"),
        "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n_md5_=00000000000000000000000000000000\n",
    );
    // Ghost cache entry whose .ebuild no longer exists on disk.
    tmp.write(
        &format!("{dep_prefix}/app-misc/ghost-1.0"),
        "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n",
    );

    let queries = vec![
        ("sys-libs/zlib-1.3.1".parse().unwrap(), "gentoo".to_owned()),
        ("app-misc/fresh-1.0".parse().unwrap(), "overlay".to_owned()),
        ("app-misc/stale-1.0".parse().unwrap(), "overlay".to_owned()),
        ("app-misc/ghost-1.0".parse().unwrap(), "overlay".to_owned()),
        (
            "sys-libs/zlib-1.3.1".parse().unwrap(),
            "unknown-repo".to_owned(),
        ),
        ("sys-libs/zlib-1.3.1".parse().unwrap(), String::new()),
    ];

    // Empty config.repos immediately returns an empty map.
    let empty_cfg = PortageConfig::default();
    assert!(load_repo_pkgs_for_vdb(&empty_cfg, &queries).is_empty());

    let cfg = PortageConfig {
        root: tmp.0.clone(),
        repos: vec![
            repo_cfg("gentoo", gentoo, -1000),
            repo_cfg("overlay", overlay_link, 50),
        ],
        ..Default::default()
    };
    assert!(load_repo_pkgs_for_vdb(&cfg, &[]).is_empty());

    let hits = load_repo_pkgs_for_vdb(&cfg, &queries);
    assert_eq!(hits.len(), 2);
    assert_eq!(hits[&0].cpv.to_string(), "sys-libs/zlib-1.3.1");
    assert_eq!(hits[&0].rdepend, "virtual/libc");
    assert_eq!(hits[&1].cpv.to_string(), "app-misc/fresh-1.0");
    assert_eq!(hits[&1].rdepend, "sys-libs/zlib");
    assert!(!hits.contains_key(&2)); // stale _md5_
    assert!(!hits.contains_key(&3)); // deleted ghost .ebuild
    assert!(!hits.contains_key(&4)); // unconfigured repo
    assert!(!hits.contains_key(&5)); // empty repo name
}
