//! Focused unit tests for H9 (fast-path `_eclasses_` validation without
//! `timestamp.chk`, master `eclass/` validation, deleted `.ebuild` ghost
//! removal, lazy per-CPN newly added `.ebuild` discovery) and M15
//! (`PORTAGE_DEPCACHEDIR` and host dep-cache resolution under `ROOT != /`).

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_pms::Cpn;

use super::super::hydrate::{EbuildHydrator, HydrateOutput};
use super::super::scan::resolve_dep_cache_bases;
use super::super::{UncachedEbuild, load_repo_pkgs_for_vdb, load_repos, parse_md5_cache_entry};
use crate::StoreError;
use crate::config::{PortageConfig, RepoConfig};
use crate::digest::HashAlgo;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-fresh-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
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

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[allow(unsafe_code)]
fn set_mtime_secs(path: &Path, secs: i64) {
    let c = CString::new(path.as_os_str().as_bytes()).unwrap();
    let times = [
        libc::timespec {
            tv_sec: secs,
            tv_nsec: 0,
        },
        libc::timespec {
            tv_sec: secs,
            tv_nsec: 0,
        },
    ];
    // SAFETY: `c` is a valid NUL-terminated path and `times` points to 2 `timespec`s.
    let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), 0) };
    assert_eq!(rc, 0, "utimensat({}) failed", path.display());
}

#[derive(Debug)]
struct StubHydrator(&'static str);

impl EbuildHydrator for StubHydrator {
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
                &format!("EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION={}\n", self.0),
            )
            .unwrap();
            out.packages.push(pkg);
        }
        Ok(out)
    }
}

#[test]
fn h9_lazy_validates_eclasses_without_timestamp_chk_and_across_masters() {
    let tmp = TempDir::new("h9-eclasses");
    let gentoo = tmp.0.join("repos/gentoo");
    let sub = tmp.0.join("repos/sub");

    let ec_v1 = "# v1\n";
    let ec_v1_md5 = HashAlgo::Md5.hex_digest(ec_v1.as_bytes());
    tmp.write("repos/gentoo/eclass/shared.eclass", ec_v1);
    tmp.write("repos/gentoo/metadata/layout.conf", "masters =\n");

    // Git-synced main repo: NO `metadata/timestamp.chk` at all!
    let g_eb = "EAPI=8\ninherit shared\nSLOT=0\n";
    let g_md5 = HashAlgo::Md5.hex_digest(g_eb.as_bytes());
    tmp.write("repos/gentoo/app-misc/gpkg/gpkg-1.0.ebuild", g_eb);
    tmp.write(
        "repos/gentoo/metadata/md5-cache/app-misc/gpkg-1.0",
        &format!(
            "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=old-g\n_md5_={g_md5}\n_eclasses_=shared\t{ec_v1_md5}\n"
        ),
    );

    // Negative-priority fast-path repo inheriting `shared.eclass` from master `gentoo`, WITH timestamp.chk.
    let s_eb = "EAPI=8\ninherit shared\nSLOT=0\n";
    let s_md5 = HashAlgo::Md5.hex_digest(s_eb.as_bytes());
    tmp.write("repos/sub/metadata/layout.conf", "masters = gentoo\n");
    let ts_path = tmp.write("repos/sub/metadata/timestamp.chk", "ts\n");
    set_mtime_secs(&ts_path, 1_750_000_500);
    tmp.write("repos/sub/app-misc/spkg/spkg-1.0.ebuild", s_eb);
    tmp.write(
        "repos/sub/metadata/md5-cache/app-misc/spkg-1.0",
        &format!(
            "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=old-s\n_md5_={s_md5}\n_eclasses_=shared\t{ec_v1_md5}\n"
        ),
    );
    set_mtime_secs(&gentoo.join("eclass/shared.eclass"), 1_750_000_100);
    set_mtime_secs(&gentoo.join("eclass"), 1_750_000_100);

    let cfg = PortageConfig {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        main_repo: "gentoo".into(),
        repos: vec![
            RepoConfig {
                name: "gentoo".into(),
                location: gentoo.clone(),
                priority: -1000,
                volatile: Some(false),
                ..Default::default()
            },
            RepoConfig {
                name: "sub".into(),
                location: sub.clone(),
                priority: -500,
                masters: vec!["gentoo".into()],
                volatile: Some(false),
                ..Default::default()
            },
        ],
        ..Default::default()
    };

    // Baseline clean: lazy validation finds zero stale entries.
    let mut idx = load_repos(&cfg).unwrap();
    let g_cpn: Cpn = "app-misc/gpkg".parse().unwrap();
    let s_cpn: Cpn = "app-misc/spkg".parse().unwrap();
    let clean = idx.validate_stale_ebuilds_for_cpns(&cfg, &[g_cpn.clone(), s_cpn.clone()]);
    assert!(!clean.any_stale());

    // Edit `gentoo/eclass/shared.eclass` in place while KEEPING both file and dir mtime <= sub's timestamp.chk!
    let ec_path = tmp.write("repos/gentoo/eclass/shared.eclass", "# v2-edited\n");
    set_mtime_secs(&ec_path, 1_750_000_200);
    set_mtime_secs(&gentoo.join("eclass"), 1_750_000_200);

    // 1. Fast-path load stays fast (no full walk), and lazy validation detects BOTH
    //    `gpkg` (missing timestamp.chk) AND `spkg` (master eclass edit)!
    let mut idx2 = load_repos(&cfg).unwrap();
    let stale = idx2.refresh_stale_ebuilds_for_cpns(
        &cfg,
        &[g_cpn.clone(), s_cpn.clone()],
        &StubHydrator("hydrated-after-eclass-edit"),
    );
    assert_eq!(stale.hydrated, 2);
    assert_eq!(
        idx2.find(&"app-misc/gpkg-1.0".parse().unwrap(), Some("gentoo"))
            .unwrap()
            .description,
        "hydrated-after-eclass-edit"
    );
    assert_eq!(
        idx2.find(&"app-misc/spkg-1.0".parse().unwrap(), Some("sub"))
            .unwrap()
            .description,
        "hydrated-after-eclass-edit"
    );

    // 2. Targeted `load_repo_pkgs_for_vdb` ALSO rejects stale `_eclasses_` when hydrator=None
    //    and refreshes when hydrator=Some!
    let q = vec![
        ("app-misc/gpkg-1.0".parse().unwrap(), "gentoo".to_owned()),
        ("app-misc/spkg-1.0".parse().unwrap(), "sub".to_owned()),
    ];
    assert!(load_repo_pkgs_for_vdb(&cfg, &q, None).is_empty());
    let hydrated_vdb = load_repo_pkgs_for_vdb(&cfg, &q, Some(&StubHydrator("vdb-refreshed")));
    assert_eq!(hydrated_vdb.len(), 2);
    assert_eq!(hydrated_vdb[&0].description, "vdb-refreshed");
    assert_eq!(hydrated_vdb[&1].description, "vdb-refreshed");

    // 3. When master `eclass/` mtime IS newer than `sub`'s `timestamp.chk`, `sub` falls back to
    //    `OverlayTree` immediately during `load_repos`.
    set_mtime_secs(&ec_path, 1_750_000_900);
    let idx3 = load_repos(&cfg).unwrap();
    assert!(idx3.has_uncached(&s_cpn));
}

#[test]
fn h9_lazy_removes_deleted_ebuild_ghosts_and_discovers_added_ebuilds() {
    let tmp = TempDir::new("h9-ghost-and-added");
    let gentoo = tmp.0.join("repos/gentoo");
    tmp.write("repos/gentoo/metadata/layout.conf", "masters =\n");

    let eb1 = "EAPI=8\nSLOT=0\nKEYWORDS=amd64\n";
    let md5_1 = HashAlgo::Md5.hex_digest(eb1.as_bytes());
    tmp.write("repos/gentoo/app-misc/foo/foo-1.0.ebuild", eb1);
    tmp.write(
        "repos/gentoo/metadata/md5-cache/app-misc/foo-1.0",
        &format!("EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=v1\n_md5_={md5_1}\n"),
    );
    // Ghost entry: md5-cache exists, on-disk `.ebuild` was deleted!
    tmp.write(
        "repos/gentoo/metadata/md5-cache/app-misc/foo-2.0",
        &format!("EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=ghost\n_md5_={md5_1}\n"),
    );
    // Newly added version of existing CPN `app-misc/foo` absent from md5-cache:
    tmp.write("repos/gentoo/app-misc/foo/foo-3.0.ebuild", eb1);
    // Newly added brand-new package inside existing category `app-misc` absent from md5-cache:
    tmp.write("repos/gentoo/app-misc/brandnew/brandnew-1.0.ebuild", eb1);

    let cfg = PortageConfig {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        main_repo: "gentoo".into(),
        repos: vec![RepoConfig {
            name: "gentoo".into(),
            location: gentoo,
            priority: -1000,
            volatile: Some(false),
            ..Default::default()
        }],
        ..Default::default()
    };

    let mut idx = load_repos(&cfg).unwrap();
    let foo_cpn: Cpn = "app-misc/foo".parse().unwrap();
    let new_cpn: Cpn = "app-misc/brandnew".parse().unwrap();
    // Before lazy validation, brand-new CPN is flagged as unvalidated so solver Stage 1/2 triggers!
    assert!(idx.has_unvalidated_md5(&foo_cpn));
    assert!(idx.has_unvalidated_md5(&new_cpn));

    let res = idx.refresh_stale_ebuilds_for_cpns(
        &cfg,
        &[foo_cpn.clone(), new_cpn.clone()],
        &StubHydrator("discovered-new"),
    );
    assert_eq!(res.removed_ghosts, 1);
    assert_eq!(res.hydrated, 2);
    assert!(res.any_updated());
    assert!(
        idx.find(&"app-misc/foo-1.0".parse().unwrap(), Some("gentoo"))
            .is_some()
    );
    assert!(
        idx.find(&"app-misc/foo-2.0".parse().unwrap(), Some("gentoo"))
            .is_none(),
        "deleted .ebuild ghost must be removed"
    );
    assert_eq!(
        idx.find(&"app-misc/foo-3.0".parse().unwrap(), Some("gentoo"))
            .unwrap()
            .description,
        "discovered-new"
    );
    assert_eq!(
        idx.find(&"app-misc/brandnew-1.0".parse().unwrap(), Some("gentoo"))
            .unwrap()
            .description,
        "discovered-new"
    );

    // Targeted VDB lookup must ALSO drop deleted `.ebuild` ghost while discovering added `.ebuild`.
    let vdb_q = vec![
        ("app-misc/foo-1.0".parse().unwrap(), "gentoo".to_owned()),
        ("app-misc/foo-2.0".parse().unwrap(), "gentoo".to_owned()),
        ("app-misc/foo-3.0".parse().unwrap(), "gentoo".to_owned()),
    ];
    let vdb_hits = load_repo_pkgs_for_vdb(&cfg, &vdb_q, Some(&StubHydrator("vdb-new")));
    assert!(vdb_hits.contains_key(&0));
    assert!(
        !vdb_hits.contains_key(&1),
        "ghost must not return in VDB lookup"
    );
    assert_eq!(vdb_hits[&2].description, "vdb-new");
}

#[test]
fn m15_honors_portage_depcachedir_and_host_depcache_under_cross_root() {
    let tmp = TempDir::new("m15-depcachedir");
    let ov = tmp.0.join("repos/ov");
    let target_root = tmp.0.join("target-root");
    let custom_dep = tmp.0.join("custom-depcache");
    let host_pfx = tmp.0.join("host-pfx");
    fs::create_dir_all(&target_root).unwrap();

    let eb = "EAPI=8\nSLOT=0\n";
    let md5 = HashAlgo::Md5.hex_digest(eb.as_bytes());
    tmp.write("repos/ov/app-misc/demo/demo-1.0.ebuild", eb);

    let ov_rel = ov.to_string_lossy().trim_start_matches('/').to_owned();
    // Write fresh entry in custom PORTAGE_DEPCACHEDIR and a different one in <target_root>/var/cache/edb/dep.
    tmp.write(
        &format!("custom-depcache/{ov_rel}/app-misc/demo-1.0"),
        &format!(
            "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=FROM_CUSTOM_DEPCACHEDIR\n_md5_={md5}\n"
        ),
    );
    tmp.write(
        &format!("target-root/var/cache/edb/dep/{ov_rel}/app-misc/demo-1.0"),
        &format!("EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=FROM_TARGET_ROOT\n_md5_={md5}\n"),
    );
    tmp.write(
        &format!("host-pfx/var/cache/edb/dep/{ov_rel}/app-misc/demo-1.0"),
        &format!("EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=FROM_HOST_EPREFIX\n_md5_={md5}\n"),
    );

    // 1. Explicit PORTAGE_DEPCACHEDIR takes exclusive precedence over target_root & host.
    let cfg_explicit = PortageConfig {
        config_root: tmp.0.clone(),
        root: target_root.clone(),
        env_overrides: BTreeMap::from([(
            "PORTAGE_DEPCACHEDIR".to_owned(),
            custom_dep.to_string_lossy().into_owned(),
        )]),
        repos: vec![RepoConfig {
            name: "ov".into(),
            location: ov.clone(),
            priority: 50,
            ..Default::default()
        }],
        ..Default::default()
    };
    assert_eq!(resolve_dep_cache_bases(&cfg_explicit), vec![custom_dep]);
    let idx1 = load_repos(&cfg_explicit).unwrap();
    assert_eq!(
        idx1.find(&"app-misc/demo-1.0".parse().unwrap(), Some("ov"))
            .unwrap()
            .description,
        "FROM_CUSTOM_DEPCACHEDIR"
    );

    // 2. Unset PORTAGE_DEPCACHEDIR with writable host PORTAGE_OVERRIDE_EPREFIX under ROOT != /
    //    uses host `<host_eprefix>/var/cache/edb/dep` FIRST (matching Portage config.py:1116-1118)!
    let cfg_host_pfx = PortageConfig {
        config_root: tmp.0.clone(),
        root: target_root,
        env_overrides: BTreeMap::from([(
            "PORTAGE_OVERRIDE_EPREFIX".to_owned(),
            host_pfx.to_string_lossy().into_owned(),
        )]),
        repos: vec![RepoConfig {
            name: "ov".into(),
            location: ov,
            priority: 50,
            ..Default::default()
        }],
        ..Default::default()
    };
    let bases = resolve_dep_cache_bases(&cfg_host_pfx);
    assert_eq!(bases[0], host_pfx.join("var/cache/edb/dep"));
    let idx2 = load_repos(&cfg_host_pfx).unwrap();
    assert_eq!(
        idx2.find(&"app-misc/demo-1.0".parse().unwrap(), Some("ov"))
            .unwrap()
            .description,
        "FROM_HOST_EPREFIX"
    );
}
