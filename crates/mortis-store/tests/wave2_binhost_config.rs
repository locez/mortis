//! Regression tests for `PAR-2` (`binrepos.conf` `[DEFAULT]` inheritance,
//! `getbinpkg-exclude`/`getbinpkg-include` parsing & overlap cancellation) and
//! `PAR-11` (`PORTAGE_RO_DISTDIRS` parsing).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_store::config::{BinrepoConfig, LoadOptions, PortageConfig};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(tag: &str) -> Self {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-wave2-cfg-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, rel: &str, content: &str) {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn par2_binrepos_conf_inherits_defaults_and_cancels_overlaps_matching_portage() {
    let tmp = TempRoot::new("par2-defaults");
    tmp.write("etc/portage/make.conf", "");
    tmp.write(
        "etc/portage/binrepos.conf",
        concat!(
            "[DEFAULT]\n",
            "priority = 42\n",
            "location = %(EROOT)s/var/cache/custom-binhost\n",
            "getbinpkg-exclude = sys-kernel/* app-misc/both >=bad/op-1.0 !bad/blk bad/use[ssl] bad/repo::ov\n",
            "getbinpkg-include = app-misc/both\n",
            "\n",
            "[repo1]\n",
            "sync-uri = https://bin1.example/amd64/\n",
            "\n",
            "[repo2]\n",
            "sync-uri = https://bin2.example/amd64\n",
            "priority = 10\n",
            "location = /srv/custom2\n",
            "getbinpkg-exclude = app-misc/only2\n",
            "getbinpkg-include = app-misc/only2 dev-libs/*\n",
        ),
    );

    let opts = LoadOptions {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        ..Default::default()
    };
    let cfg = PortageConfig::load(&opts).unwrap();
    let by_name: BTreeMap<&str, &BinrepoConfig> =
        cfg.binrepos.iter().map(|b| (b.name.as_str(), b)).collect();

    // repo1 inherits [DEFAULT] priority, location (with %(EROOT)s), and getbinpkg-*
    // with bad atoms rejected and overlap `app-misc/both` cancelled in both lists!
    let r1 = by_name["repo1"];
    assert_eq!(r1.priority, 42);
    assert_eq!(
        r1.location.as_deref(),
        Some(tmp.0.join("var/cache/custom-binhost").as_path())
    );
    assert_eq!(r1.getbinpkg_exclude, vec!["sys-kernel/*"]);
    assert!(r1.getbinpkg_include.is_empty());

    // repo2 overrides priority, location, and getbinpkg-*; overlap `app-misc/only2` cancels!
    let r2 = by_name["repo2"];
    assert_eq!(r2.priority, 10);
    assert_eq!(r2.location.as_deref(), Some(Path::new("/srv/custom2")));
    assert!(r2.getbinpkg_exclude.is_empty());
    assert_eq!(r2.getbinpkg_include, vec!["dev-libs/*"]);

    // Sorting reflects inherited priority (10 < 42 -> repo2 first, repo1 last = higher priority).
    let names: Vec<&str> = cfg.binrepos.iter().map(|b| b.name.as_str()).collect();
    assert_eq!(names, vec!["repo2", "repo1"]);

    // Warnings emitted for bad atoms and overlaps.
    assert!(
        cfg.warnings
            .iter()
            .any(|w| w.contains("invalid atoms in getbinpkg-exclude")),
        "{:?}",
        cfg.warnings
    );
    assert!(
        cfg.warnings
            .iter()
            .any(|w| w.contains("overlapping entries in getbinpkg-exclude and getbinpkg-include")),
        "{:?}",
        cfg.warnings
    );
}

#[test]
fn par11_parses_portage_ro_distdirs_from_make_conf_and_env() {
    let tmp = TempRoot::new("par11-cfg");
    tmp.write(
        "etc/portage/make.conf",
        "PORTAGE_RO_DISTDIRS=\"/mnt/ro1 '/mnt/ro with space' /mnt/ro2\"\n",
    );
    let mut opts = LoadOptions {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        ..Default::default()
    };
    let cfg = PortageConfig::load(&opts).unwrap();
    assert_eq!(
        cfg.ro_distdirs,
        vec![
            PathBuf::from("/mnt/ro1"),
            PathBuf::from("/mnt/ro with space"),
            PathBuf::from("/mnt/ro2"),
        ]
    );
    assert_eq!(cfg.effective_ro_distdirs(), cfg.ro_distdirs);

    // Env override takes precedence over make.conf.
    opts.env_overrides.insert(
        "PORTAGE_RO_DISTDIRS".into(),
        "/srv/env-ro /srv/env-ro2".into(),
    );
    let cfg_env = PortageConfig::load(&opts).unwrap();
    assert_eq!(
        cfg_env.ro_distdirs,
        vec![PathBuf::from("/srv/env-ro"), PathBuf::from("/srv/env-ro2")]
    );
}
