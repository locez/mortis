//! Wave 1 modern Portage parity regression tests for `mortis-store`
//! covering P-01, P-03, P-05, P-06, P-07, P-08, P-10, P-11, P-12, P-13,
//! P-14, P-15(d), and P-16.

mod common;

use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, symlink};
use std::path::Path;
use std::time::{Duration, SystemTime};

use common::TempRoot;
use mortis_pms::{Cpv, Slot, parse_iuse, parse_keywords};
use mortis_store::StoreError;
use mortis_store::cache::load_repos;
use mortis_store::config::{
    LoadOptions, PortageConfig, ProfileNode, RepoUpdates, discover_set_names,
};
use mortis_store::digest::HashAlgo;
use mortis_store::use_eval::{PkgMeta, UseEvaluator, eval_token_expr};
use mortis_store::vdb::{load_vdb, load_vdb_names, read_vdb_field};

fn load_cfg(root: &TempRoot) -> PortageConfig {
    PortageConfig::load(&LoadOptions {
        config_root: root.0.clone(),
        root: root.0.clone(),
        ..Default::default()
    })
    .unwrap()
}

fn load_cfg_res(root: &TempRoot) -> Result<PortageConfig, StoreError> {
    PortageConfig::load(&LoadOptions {
        config_root: root.0.clone(),
        root: root.0.clone(),
        ..Default::default()
    })
}

fn set_mtime(path: &Path, secs: u64) {
    let f = OpenOptions::new().write(true).open(path).unwrap();
    let t = SystemTime::UNIX_EPOCH + Duration::from_secs(secs);
    f.set_modified(t).unwrap();
}

fn stamp_vdb_metadata(pkg_dir: &Path, body: &str) {
    let meta_path = pkg_dir.join("metadata");
    fs::write(&meta_path, body).unwrap();
    let st = fs::metadata(pkg_dir).unwrap();
    let mtime_ns = i128::from(st.mtime()) * 1_000_000_000 + i128::from(st.mtime_nsec());
    let mut full = body.to_owned();
    if !full.ends_with('\n') {
        full.push('\n');
    }
    full.push_str(&format!("#dir_mtime={mtime_ns}\n"));
    fs::write(&meta_path, full).unwrap();
}

// ============================================================================
// P-01 & P-03: eval_token_expr strictness + EAPI < 5 USE_EXPAND_HIDDEN
// ============================================================================

#[test]
fn p01_p03_restrict_no_anyof_no_leak_and_eapi4_hidden_iuse_effective() {
    let flags = BTreeSet::from(["on".to_owned()]);
    assert!(eval_token_expr("|| ( test fetch )", &flags).is_err());
    assert!(eval_token_expr("off? ( || ( test fetch ) )", &flags).is_err());
    assert!(eval_token_expr("off? ( test ) bad(token", &flags).is_err());
    assert_eq!(
        eval_token_expr("on? ( fetch ) off? ( test )", &flags).unwrap(),
        BTreeSet::from(["fetch".to_owned()])
    );

    // P-01: Malformed RESTRICT with inactive conditional must NOT leak `test` into disabling test.
    let mut prof = ProfileNode {
        eapi: "8".into(),
        ..Default::default()
    };
    prof.make_defaults.insert("ARCH".into(), "amd64".into());
    prof.make_defaults
        .insert("USE_EXPAND".into(), "KERNEL".into());
    prof.make_defaults
        .insert("USE_EXPAND_HIDDEN".into(), "KERNEL".into());
    prof.make_defaults
        .insert("USE_EXPAND_VALUES_KERNEL".into(), "linux FreeBSD".into());
    prof.make_defaults.insert("KERNEL".into(), "linux".into());
    let mut vars = prof.make_defaults.clone();
    vars.insert("ACCEPT_KEYWORDS".into(), "amd64".into());
    let cfg = PortageConfig {
        vars,
        profiles: vec![prof],
        features: BTreeSet::from(["test".to_owned()]),
        ..Default::default()
    };
    let eval = UseEvaluator::new(&cfg);
    let cpv: Cpv = "app-misc/demo-1.0".parse().unwrap();
    let slot: Slot = "0".parse().unwrap();
    let kws = parse_keywords("amd64").unwrap();
    let iuse = parse_iuse("test off").unwrap();

    let pkg_bad_restrict = PkgMeta {
        cpv: &cpv,
        slot: &slot,
        repo: Some("gentoo"),
        eapi: "8",
        keywords: &kws,
        iuse: &iuse,
        restrict: "off? ( test ) (unclosed",
        properties: "",
        license: "",
        build_id: None,
    };
    assert!(
        eval.eval_use(&pkg_bad_restrict).enabled.contains("test"),
        "inactive conditional must not leak via whitespace fallback"
    );

    // P-03: EAPI 4 package populates USE_EXPAND_HIDDEN into iuse_effective so
    // enabled ⊆ iuse_effective AND `RESTRICT="kernel_linux? ( test )"` disables test.
    let pkg_eapi4 = PkgMeta {
        eapi: "4",
        restrict: "kernel_linux? ( test )",
        ..pkg_bad_restrict
    };
    let eff = eval.eval_use(&pkg_eapi4);
    assert!(
        eff.iuse_effective.contains("kernel_linux"),
        "EAPI 4 iuse_effective must include USE_EXPAND_HIDDEN flag: {:?}",
        eff.iuse_effective
    );
    assert!(eff.enabled.contains("kernel_linux"));
    assert!(
        eff.enabled.is_subset(&eff.iuse_effective),
        "enabled must be a subset of iuse_effective"
    );
    assert!(
        !eff.enabled.contains("test"),
        "RESTRICT=\"kernel_linux? ( test )\" must disable test in EAPI 4"
    );
}

// ============================================================================
// P-05: Profile hygiene (empty parent, bad EAPI, non-recursive packages, formats)
// ============================================================================

#[test]
fn p05_profile_empty_parent_bad_eapi_nonrecursive_packages_and_formats() {
    // 1. Empty (comment-only) parent file rejected.
    let tmp = TempRoot::new("p05-empty-parent");
    let repo = tmp.0.join("repos/gentoo");
    tmp.write(
        "etc/portage/repos.conf",
        &format!("[gentoo]\nlocation = {}\n", repo.display()),
    );
    tmp.write("repos/gentoo/profiles/p/eapi", "8\n");
    tmp.write("repos/gentoo/profiles/p/parent", "# only comment\n\n");
    symlink(
        repo.join("profiles/p"),
        tmp.0.join("etc/portage/make.profile"),
    )
    .unwrap();
    assert!(matches!(
        load_cfg_res(&tmp),
        Err(StoreError::Parse { ref reason, .. }) if reason.contains("empty")
    ));

    // 2. Unsupported profile EAPI rejected.
    let tmp2 = TempRoot::new("p05-bad-eapi");
    let repo2 = tmp2.0.join("repos/gentoo");
    tmp2.write(
        "etc/portage/repos.conf",
        &format!("[gentoo]\nlocation = {}\n", repo2.display()),
    );
    tmp2.write("repos/gentoo/profiles/p/eapi", "99\n");
    symlink(
        repo2.join("profiles/p"),
        tmp2.0.join("etc/portage/make.profile"),
    )
    .unwrap();
    assert!(matches!(
        load_cfg_res(&tmp2),
        Err(StoreError::Parse { ref reason, .. }) if reason.contains("unsupported profile EAPI")
    ));

    // 3. `<profile>/packages` as a directory is NOT recursively walked; explicit
    //    `profile-formats = portage-1` rejects `repo:path` colon parent.
    let tmp3 = TempRoot::new("p05-formats");
    let repo3 = tmp3.0.join("repos/gentoo");
    tmp3.write(
        "etc/portage/repos.conf",
        &format!("[gentoo]\nlocation = {}\n", repo3.display()),
    );
    tmp3.write(
        "repos/gentoo/metadata/layout.conf",
        "masters =\nprofile-formats = portage-1\n",
    );
    tmp3.write("repos/gentoo/profiles/base/eapi", "8\n");
    tmp3.write(
        "repos/gentoo/profiles/base/packages/00-sub",
        "*sys-apps/should-not-load\n",
    );
    symlink(
        repo3.join("profiles/base"),
        tmp3.0.join("etc/portage/make.profile"),
    )
    .unwrap();
    let cfg = load_cfg(&tmp3);
    assert!(
        cfg.sets.system.is_empty(),
        "packages/ directory must not be read recursively"
    );

    // Adding `gentoo:base` parent under `profile-formats = portage-1` fails.
    tmp3.write("repos/gentoo/profiles/child/eapi", "8\n");
    tmp3.write("repos/gentoo/profiles/child/parent", "gentoo:base\n");
    fs::remove_file(tmp3.0.join("etc/portage/make.profile")).unwrap();
    symlink(
        repo3.join("profiles/child"),
        tmp3.0.join("etc/portage/make.profile"),
    )
    .unwrap();
    assert!(matches!(
        load_cfg_res(&tmp3),
        Err(StoreError::Parse { ref reason, .. }) if reason.contains("not found")
    ));
}

// ============================================================================
// P-06: ACCEPT_PROPERTIES, ACCEPT_RESTRICT, package.properties, package.accept_restrict
// ============================================================================

#[test]
fn p06_accept_properties_and_accept_restrict_visibility() {
    let tmp = TempRoot::new("p06-prop-restrict");
    let repo = tmp.0.join("repos/gentoo");
    tmp.write(
        "etc/portage/repos.conf",
        &format!("[gentoo]\nlocation = {}\n", repo.display()),
    );
    tmp.write("repos/gentoo/profiles/p/eapi", "8\n");
    tmp.write("repos/gentoo/profiles/p/make.defaults", "ARCH=\"amd64\"\n");
    symlink(
        repo.join("profiles/p"),
        tmp.0.join("etc/portage/make.profile"),
    )
    .unwrap();
    tmp.write("usr/share/portage/config/make.globals", "");
    tmp.write(
        "etc/portage/make.conf",
        "ACCEPT_PROPERTIES=\"* -interactive\"\nACCEPT_RESTRICT=\"* -fetch\"\n",
    );
    tmp.write(
        "etc/portage/package.properties",
        "app-misc/allowed interactive\n",
    );
    tmp.write(
        "etc/portage/package.accept_restrict",
        "app-misc/allowed fetch\n",
    );

    let cfg = load_cfg(&tmp);
    let eval = UseEvaluator::new(&cfg);
    assert_eq!(eval.global_accept_properties(), &["*", "-interactive"]);
    assert_eq!(eval.global_accept_restrict(), &["*", "-fetch"]);

    let slot: Slot = "0".parse().unwrap();
    let kws = parse_keywords("amd64").unwrap();
    let cpv_blocked: Cpv = "app-misc/blocked-1.0".parse().unwrap();
    let cpv_allowed: Cpv = "app-misc/allowed-1.0".parse().unwrap();
    let use_on = BTreeSet::from(["need_net".to_owned()]);
    let use_off = BTreeSet::new();

    let blocked = PkgMeta {
        cpv: &cpv_blocked,
        slot: &slot,
        repo: Some("gentoo"),
        eapi: "8",
        keywords: &kws,
        iuse: &[],
        restrict: "need_net? ( fetch )",
        properties: "interactive live",
        license: "",
        build_id: None,
    };
    assert_eq!(
        eval.check_properties(&blocked, &use_on)
            .unwrap_err()
            .missing_properties,
        vec!["interactive"]
    );
    assert_eq!(
        eval.check_restrict(&blocked, &use_on)
            .unwrap_err()
            .missing_restrict,
        vec!["fetch"]
    );
    // Inactive conditional in RESTRICT is accepted cleanly.
    assert!(eval.check_restrict(&blocked, &use_off).is_ok());

    let allowed = PkgMeta {
        cpv: &cpv_allowed,
        ..blocked
    };
    assert!(eval.check_properties(&allowed, &use_on).is_ok());
    assert!(eval.check_restrict(&allowed, &use_on).is_ok());

    // Default config (unset ACCEPT_PROPERTIES / ACCEPT_RESTRICT) defaults to "*" accepting both.
    let default_eval = UseEvaluator::new(&PortageConfig::default());
    assert_eq!(default_eval.global_accept_properties(), &["*"]);
    assert_eq!(default_eval.global_accept_restrict(), &["*"]);
    assert!(default_eval.check_properties(&blocked, &use_on).is_ok());
    assert!(default_eval.check_restrict(&blocked, &use_on).is_ok());
}

// ============================================================================
// P-07, P-08, P-10, P-11, P-12: Config / UseManager / INI / Sets / Updates
// ============================================================================

#[test]
fn p07_p08_p10_p11_p12_config_repos_use_sets_and_updates_parity() {
    let tmp = TempRoot::new("p07-p12");
    let gentoo = tmp.0.join("repos/gentoo");
    let ov_a = tmp.0.join("repos/ov-a");
    let ov_b = tmp.0.join("repos/ov-b");
    fs::create_dir_all(&gentoo).unwrap();
    fs::create_dir_all(&ov_a).unwrap();
    fs::create_dir_all(&ov_b).unwrap();

    // P-07 + P-10: general INI %(key)s interpolation, %% unescaping, and
    // usepkg-exclude/usepkg-include overlap cancellation.
    tmp.write(
        "etc/portage/repos.conf",
        &format!(
            concat!(
                "[DEFAULT]\n",
                "main-repo = gentoo\n",
                "repos_base = {}\n",
                "escaped_note = 100%% literal %%(ROOT)s\n",
                "[gentoo]\n",
                "location = %(repos_base)s/gentoo\n",
                "sync-uri = https://mirror.example/%%20/gentoo\n",
                "[ov-a]\n",
                "location = %(repos_base)s/ov-a\n",
                "usepkg-exclude = */* app-misc/overlap\n",
                "usepkg-include = dev-libs/keep app-misc/overlap\n",
                "[ov-b]\n",
                "location = %(repos_base)s/ov-b\n",
            ),
            tmp.0.join("repos").display()
        ),
    );
    tmp.write("repos/gentoo/metadata/layout.conf", "masters =\n");
    tmp.write("repos/ov-a/metadata/layout.conf", "masters = gentoo\n");
    tmp.write("repos/ov-b/metadata/layout.conf", "masters = gentoo\n");

    // P-08 + P-10: stacked non-USE INCREMENTALS in defaults_scope, single-flag
    // use.mask rejection of multi-token / -*, repo colon-syntax rejection,
    // user-profile colon-syntax + wildcard removal.
    tmp.write(
        "usr/share/portage/config/make.globals",
        "FEATURES=\"sandbox\"\n",
    );
    tmp.write("repos/gentoo/profiles/base/eapi", "8\n");
    tmp.write(
        "repos/gentoo/profiles/base/make.defaults",
        "ARCH=\"amd64\"\nFEATURES=\"userpriv\"\nUSE_EXPAND=\"PYTHON_TARGETS\"\n",
    );
    tmp.write(
        "repos/gentoo/profiles/base/use.mask",
        concat!(
            "python_targets_python3_12\n",
            "python_targets_python3_13\n",
            "good_mask\n",
            "bad_multi_a bad_multi_b\n",
        ),
    );
    tmp.write(
        "repos/gentoo/profiles/base/package.use",
        "app-misc/colon-test PYTHON_TARGETS: python3_13\n",
    );
    tmp.write("repos/gentoo/profiles/child/eapi", "8\n");
    tmp.write("repos/gentoo/profiles/child/parent", "../base\n");
    tmp.write(
        "repos/gentoo/profiles/child/make.defaults",
        "FEATURES=\"pid-sandbox\"\n",
    );
    tmp.write("repos/gentoo/profiles/child/use.mask", "-*\n");
    symlink(
        gentoo.join("profiles/child"),
        tmp.0.join("etc/portage/make.profile"),
    )
    .unwrap();
    // User profile (no eapi file!) uses colon syntax; per Portage
    // `UseManager.py:320`, `PYTHON_TARGETS: -*` (`-python_targets_*`) is
    // rejected while explicit `-python3_12` expands and unmasks cleanly.
    tmp.write(
        "etc/portage/profile/package.use.mask",
        "app-misc/colon-test PYTHON_TARGETS: -* -python3_12\n",
    );
    tmp.write(
        "etc/portage/make.conf",
        "FEATURES=\"${FEATURES} test\" EXTRA_A=\"x\" EXTRA_B='y' # comment\n",
    );

    // P-11: nested /etc/portage/sets/sub/myset + skip *.metadata.
    tmp.write("etc/portage/sets/myset", "app-misc/root-set\n");
    tmp.write("etc/portage/sets/sub/myset", "app-misc/nested-set\n");
    tmp.write("etc/portage/sets/myset.metadata", "description = ignored\n");
    tmp.write(
        "etc/portage/sets/sub/myset.metadata",
        "description = ignored\n",
    );

    // P-12: per-repo updates + implicit subslot slotmove (`0/0` matching `0`).
    tmp.write(
        "repos/gentoo/profiles/updates/1Q-2026",
        "move dev-libs/g-old dev-libs/g-new\nslotmove dev-libs/g-new 0/0 1\n",
    );
    tmp.write(
        "repos/ov-a/profiles/updates/1Q-2026",
        "move dev-libs/a-old dev-libs/a-new\n",
    );

    let cfg = load_cfg(&tmp);

    // P-07 assertions:
    let ra = cfg.repo("ov-a").unwrap();
    assert_eq!(ra.usepkg_exclude, vec!["*/*"]);
    assert_eq!(ra.usepkg_include, vec!["dev-libs/keep"]);
    assert!(
        cfg.warnings
            .iter()
            .any(|w| w.contains("usepkg-exclude") && w.contains("app-misc/overlap")),
        "{:?}",
        cfg.warnings
    );

    // P-10 assertions:
    assert_eq!(
        cfg.repo("gentoo").unwrap().sync_uri.as_deref(),
        Some("https://mirror.example/%20/gentoo")
    );
    assert_eq!(cfg.make_conf["EXTRA_A"], "x");
    assert_eq!(cfg.make_conf["EXTRA_B"], "y");
    // Per Portage `config.py:678-715` (`CONF-3`), `make.conf` expands against
    // the raw last-profile `expand_map` (`pid-sandbox`), while effective
    // `cfg.features` still stacks all layers (`sandbox userpriv pid-sandbox test`).
    assert_eq!(cfg.make_conf["FEATURES"], "pid-sandbox test");
    for feat in ["sandbox", "userpriv", "pid-sandbox", "test"] {
        assert!(
            cfg.features.contains(feat),
            "cfg.features={:?} missing stacked {feat}",
            cfg.features
        );
    }

    // P-08 assertions:
    assert!(
        cfg.warnings.iter().any(|w| w.contains("multi-token")),
        "{:?}",
        cfg.warnings
    );
    assert!(
        cfg.warnings.iter().any(|w| w.contains("-*")),
        "{:?}",
        cfg.warnings
    );
    let eval = UseEvaluator::new(&cfg);
    let cpv: Cpv = "app-misc/colon-test-1.0".parse().unwrap();
    let slot: Slot = "0".parse().unwrap();
    let kws = parse_keywords("amd64").unwrap();
    let iuse =
        parse_iuse("+good_mask bad_multi_a +python_targets_python3_12 python_targets_python3_13")
            .unwrap();
    let pkg = PkgMeta {
        cpv: &cpv,
        slot: &slot,
        repo: Some("gentoo"),
        eapi: "8",
        keywords: &kws,
        iuse: &iuse,
        restrict: "",
        properties: "",
        license: "",
        build_id: None,
    };
    let eff = eval.eval_use(&pkg);
    // `-*` in child use.mask was rejected, so `good_mask` stays masked!
    assert!(eff.masked.contains("good_mask"));
    assert!(!eff.enabled.contains("good_mask"));
    // Multi-token line `bad_multi_a bad_multi_b` was rejected!
    assert!(!eff.masked.contains("bad_multi_a"));
    // User profile `PYTHON_TARGETS: -*` was rejected (`python_targets_python3_13`
    // stays masked), while explicit `PYTHON_TARGETS: -python3_12` expanded via
    // colon syntax and unmasked `python_targets_python3_12`!
    assert!(!eff.masked.contains("python_targets_python3_12"));
    assert!(eff.masked.contains("python_targets_python3_13"));
    assert!(eff.enabled.contains("python_targets_python3_12"));
    // Repo profile `PYTHON_TARGETS: python3_13` did NOT expand colon syntax.
    assert!(!eff.enabled.contains("python_targets_python3_13"));

    // P-11 assertions:
    assert_eq!(cfg.sets.custom["myset"], vec!["app-misc/root-set"]);
    assert_eq!(cfg.sets.custom["sub/myset"], vec!["app-misc/nested-set"]);
    assert!(!cfg.sets.custom.contains_key("myset.metadata"));
    assert!(!cfg.sets.custom.contains_key("sub/myset.metadata"));
    let disc = discover_set_names(&tmp.0);
    assert!(disc.contains_key("myset"));
    assert!(disc.contains_key("sub/myset"));
    assert!(!disc.contains_key("myset.metadata"));
    assert!(!disc.contains_key("sub/myset.metadata"));

    // P-12 assertions:
    let g_upd = cfg.updates_for_repo(Some("gentoo"));
    let a_upd = cfg.updates_for_repo(Some("ov-a"));
    let b_upd = cfg.updates_for_repo(Some("ov-b"));
    assert_eq!(
        g_upd
            .rewrite_cpn(&"dev-libs/a-old".parse().unwrap())
            .to_string(),
        "dev-libs/a-old",
        "overlay move must not leak into gentoo"
    );
    assert_eq!(
        b_upd
            .rewrite_cpn(&"dev-libs/a-old".parse().unwrap())
            .to_string(),
        "dev-libs/a-old",
        "ov-a move must not leak into unrelated ov-b"
    );
    assert_eq!(
        a_upd
            .rewrite_cpn(&"dev-libs/a-old".parse().unwrap())
            .to_string(),
        "dev-libs/a-new"
    );
    assert_eq!(
        a_upd
            .rewrite_cpn(&"dev-libs/g-old".parse().unwrap())
            .to_string(),
        "dev-libs/g-new",
        "ov-a inherits direct master gentoo updates"
    );
    let implicit_zero: Slot = "0".parse().unwrap();
    let explicit_sub2: Slot = "0/2".parse().unwrap();
    assert_eq!(
        g_upd
            .rewrite_slot(&"dev-libs/g-new-1.0".parse().unwrap(), &implicit_zero)
            .to_string(),
        "1",
        "slotmove 0/0 -> 1 must match implicit subslot SLOT=0"
    );
    assert_eq!(
        g_upd
            .rewrite_slot(&"dev-libs/g-new-1.0".parse().unwrap(), &explicit_sub2)
            .to_string(),
        "0/2"
    );

    // Direct RepoUpdates::parse_str check as well.
    let u = RepoUpdates {
        entries: RepoUpdates::parse_str("slotmove dev-libs/z 0/0 2\n"),
    };
    assert_eq!(
        u.rewrite_slot(&"dev-libs/z-1.0".parse().unwrap(), &implicit_zero)
            .to_string(),
        "2"
    );
}

// ============================================================================
// P-13 & P-14: Cache invalidation (eclass mtime, dep file mtime, _mtime_, numeric _eclasses_)
// ============================================================================

#[test]
fn p13_p14_cache_eclass_mtime_dep_file_and_exact_mtime_validation() {
    let tmp = TempRoot::new("p13-p14-cache");
    let gentoo = tmp.0.join("repos/gentoo");
    let ov = tmp.0.join("repos/ov");

    // 1. Non-volatile main repo (`gentoo`): editing an `.eclass` with mtime > timestamp.chk
    //    must disable `use_fast_md5_cache` and surface stale ebuild as uncached!
    let ec_path = tmp.write("repos/gentoo/eclass/demo.eclass", "# v1\n");
    let ec_v1_md5 = HashAlgo::Md5.hex_digest(b"# v1\n");
    let eb_src = "EAPI=8\ninherit demo\nSLOT=0\n";
    let eb_md5 = HashAlgo::Md5.hex_digest(eb_src.as_bytes());
    tmp.write("repos/gentoo/app-misc/demo/demo-1.0.ebuild", eb_src);
    let ts_path = tmp.write("repos/gentoo/metadata/timestamp.chk", "ts\n");
    tmp.write(
        "repos/gentoo/metadata/md5-cache/app-misc/demo-1.0",
        &format!("EAPI=8\nSLOT=0\nKEYWORDS=amd64\n_md5_={eb_md5}\n_eclasses_=demo\t{ec_v1_md5}\n"),
    );
    set_mtime(&ec_path, 1_700_000_000);
    set_mtime(&ts_path, 1_700_000_100);

    // 2. Overlay tests P-14: `_mtime_=` exact integer equality + numeric `_eclasses_` mtime.
    let ov_ec = tmp.write("repos/ov/eclass/num.eclass", "# num\n");
    set_mtime(&ov_ec, 1_700_000_200);
    let ov_eb_fresh = tmp.write("repos/ov/app-misc/fresh/fresh-1.0.ebuild", "EAPI=8\n");
    set_mtime(&ov_eb_fresh, 1_700_000_300);
    let ov_eb_rolled_back = tmp.write("repos/ov/app-misc/rolled/rolled-1.0.ebuild", "EAPI=8\n");
    // Older than cache file mtime AND different from `_mtime_=`!
    set_mtime(&ov_eb_rolled_back, 1_700_000_050);
    tmp.write("repos/ov/metadata/layout.conf", "masters = gentoo\n");

    let ov_dep_base = format!(
        "var/cache/edb/dep/{}",
        ov.to_string_lossy().trim_start_matches('/')
    );
    tmp.write(
        &format!("{ov_dep_base}/app-misc/fresh-1.0"),
        "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n_mtime_=1700000300\n_eclasses_=num\t/eclass\t1700000200\n",
    );
    let rolled_cache = tmp.write(
        &format!("{ov_dep_base}/app-misc/rolled-1.0"),
        "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n_mtime_=1700000300\n",
    );
    set_mtime(&rolled_cache, 1_700_000_500);

    tmp.write(
        "etc/portage/repos.conf",
        &format!(
            "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\nvolatile = no\n[ov]\nlocation = {}\npriority = 50\n",
            gentoo.display(),
            ov.display(),
        ),
    );
    let cfg = load_cfg(&tmp);

    // Baseline: gentoo uses fast path; ov loads fresh `_mtime_`+numeric `_eclasses_` and rejects rolled-back `_mtime_`!
    let idx1 = load_repos(&cfg).unwrap();
    assert!(
        idx1.find(&"app-misc/demo-1.0".parse().unwrap(), Some("gentoo"))
            .is_some()
    );
    assert!(
        idx1.find(&"app-misc/fresh-1.0".parse().unwrap(), Some("ov"))
            .is_some(),
        "exact _mtime_ + numeric _eclasses_ tuple must validate fresh"
    );
    assert!(
        idx1.has_uncached(&"app-misc/rolled".parse().unwrap()),
        "older ebuild whose mtime != _mtime_ must NOT pass via <= cache_mtime"
    );

    // Now edit `gentoo/eclass/demo.eclass` in place with mtime > timestamp.chk:
    // fast path MUST fall back and flag `app-misc/demo-1.0` as uncached!
    fs::write(&ec_path, "# v2-edited\n").unwrap();
    set_mtime(&ec_path, 1_700_000_500);
    let idx2 = load_repos(&cfg).unwrap();
    assert!(
        idx2.has_uncached(&"app-misc/demo".parse().unwrap()),
        "eclass edit newer than timestamp.chk must bypass fast md5-cache"
    );

    // Restore eclass mtime & content, then write a newer file inside
    // `/var/cache/edb/dep/<gentoo>/app-misc/demo-1.0` while resetting `<cat>` dir mtime
    // to older than `timestamp.chk`: dep_cache_newer_than must STILL inspect files inside <cat>/!
    fs::write(&ec_path, "# v1\n").unwrap();
    set_mtime(&ec_path, 1_700_000_000);
    let g_dep_file = tmp.write(
        &format!(
            "var/cache/edb/dep/{}/app-misc/demo-1.0",
            gentoo.to_string_lossy().trim_start_matches('/')
        ),
        &format!(
            "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nDESCRIPTION=EDB_OVERRIDE\n_md5_={eb_md5}\n_eclasses_=demo\t{ec_v1_md5}\n"
        ),
    );
    set_mtime(&g_dep_file, 1_700_000_900);
    // Backdate parent dep dirs so ONLY the inner file is newer than timestamp.chk!
    let cat_dep_dir = g_dep_file.parent().unwrap();
    let repo_dep_dir = cat_dep_dir.parent().unwrap();
    for d in [cat_dep_dir, repo_dep_dir] {
        let c = CString::new(d.as_os_str().as_bytes()).unwrap();
        let times = [
            libc::timespec {
                tv_sec: 1_700_000_000,
                tv_nsec: 0,
            },
            libc::timespec {
                tv_sec: 1_700_000_000,
                tv_nsec: 0,
            },
        ];
        #[allow(unsafe_code)]
        let rc = unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), 0) };
        assert_eq!(rc, 0);
    }
    let idx3 = load_repos(&cfg).unwrap();
    let demo = idx3
        .find(&"app-misc/demo-1.0".parse().unwrap(), Some("gentoo"))
        .unwrap();
    assert_eq!(demo.description, "EDB_OVERRIDE");
}

// ============================================================================
// P-16 & P-15(d): VDB authoritative #format=1, symlinked dirs, lenient tokens
// ============================================================================

#[test]
fn p16_p15d_vdb_authoritative_format1_symlink_dirs_and_lenient_tokens() {
    let tmp = TempRoot::new("p16-vdb");

    // 1. Fresh #format=1 metadata omitting RESTRICT must return None from read_vdb_field
    //    even if a stale individual RESTRICT file exists on disk!
    let pkg_dir = tmp.0.join("var/db/pkg/dev-libs/auth-1.0");
    fs::create_dir_all(&pkg_dir).unwrap();
    tmp.write("var/db/pkg/dev-libs/auth-1.0/RESTRICT", "stale-restrict\n");
    tmp.write("var/db/pkg/dev-libs/auth-1.0/BINPKGMD5", "abc123\n");
    stamp_vdb_metadata(
        &pkg_dir,
        "#format=1\nSLOT=0\nEAPI=8\nKEYWORDS=amd64 ~~bad ~arm64\nIUSE=+ssl bad/flag nls\n",
    );

    assert_eq!(
        read_vdb_field(&pkg_dir, "RESTRICT"),
        None,
        "fresh #format=1 metadata must not fall back to stale individual consolidated file"
    );
    assert_eq!(
        read_vdb_field(&pkg_dir, "BINPKGMD5").as_deref(),
        Some("abc123"),
        "non-consolidated files must still be read individually"
    );

    // 2. Symlinked VDB category directory and symlinked package directory.
    let real_cat = tmp.0.join("external-vdb/app-misc");
    let real_pkg = tmp.0.join("external-vdb/real-sympkg-2.0");
    fs::create_dir_all(&real_cat).unwrap();
    fs::create_dir_all(&real_pkg).unwrap();
    fs::write(real_pkg.join("SLOT"), "0\n").unwrap();
    symlink(&real_pkg, real_cat.join("sympkg-2.0")).unwrap();
    symlink(&real_cat, tmp.0.join("var/db/pkg/app-misc")).unwrap();

    let full = load_vdb(&tmp.0).unwrap();
    let shallow = load_vdb_names(&tmp.0).unwrap();

    let auth = full.find(&"dev-libs/auth-1.0".parse().unwrap()).unwrap();
    assert_eq!(auth.keywords, parse_keywords("amd64 ~arm64").unwrap());
    assert_eq!(auth.iuse, parse_iuse("+ssl nls").unwrap());
    assert!(
        full.warnings.iter().any(|w| w.contains("KEYWORDS"))
            && full.warnings.iter().any(|w| w.contains("IUSE")),
        "bad VDB tokens must emit warnings: {:?}",
        full.warnings
    );

    assert!(
        full.find(&"app-misc/sympkg-2.0".parse().unwrap()).is_some(),
        "load_vdb must follow symlinked category and package directories"
    );
    assert_eq!(
        shallow.get(&"app-misc/sympkg".parse().unwrap()).len(),
        1,
        "load_vdb_names must follow symlinked category and package directories"
    );
}
