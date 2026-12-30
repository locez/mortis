//! Round 2 Portage 3.0.83 parity regression tests covering:
//! `MASK-1`, `MASK-2`, `PAT-1`, `ATOM-1`, `KW-1`, `KW-2`, `KW-4`, `LIC-1`,
//! `LIC-3`, `ENV-2`, `CONF-1`, `CONF-2`, `CONF-3`, `USE-1`, `USE-2`, `USE-3`,
//! and all 5 sub-fixes of `PROF-1`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_pms::{Cpv, IuseEntry, Keyword, Slot, parse_iuse, parse_keywords};
use mortis_store::config::{INCREMENTALS, LoadOptions, PortageConfig};
use mortis_store::use_eval::{PkgMeta, UseEvaluator};

struct RuleFixture {
    root: PathBuf,
    env: BTreeMap<String, String>,
}

impl RuleFixture {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "mortis-r2-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let fx = Self {
            root,
            env: BTreeMap::new(),
        };
        let gentoo = fx.root.join("repos/gentoo");
        fx.write(
            "etc/portage/repos.conf",
            &format!(
                "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n",
                gentoo.display()
            ),
        );
        fx.write(
            "repos/gentoo/metadata/layout.conf",
            "masters =\nprofile-formats = portage-2\n",
        );
        fx.write("repos/gentoo/profiles/repo_name", "gentoo\n");
        fx.write("repos/gentoo/profiles/p/eapi", "8\n");
        fx.write(
            "repos/gentoo/profiles/p/make.defaults",
            "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\nUSE_EXPAND=\"ABI_X86 PYTHON_TARGETS\"\nUSE_EXPAND_IMPLICIT=\"ARCH ABI_X86\"\nUSE_EXPAND_UNPREFIXED=\"ARCH\"\nUSE_EXPAND_VALUES_ARCH=\"amd64\"\nUSE_EXPAND_VALUES_ABI_X86=\"32 64\"\n",
        );
        fx.write(
            "usr/share/portage/config/make.globals",
            "ACCEPT_PROPERTIES=\"*\"\nACCEPT_RESTRICT=\"*\"\nFEATURES=\"sandbox\"\n",
        );
        symlink(
            gentoo.join("profiles/p"),
            fx.root.join("etc/portage/make.profile"),
        )
        .unwrap();
        fx
    }

    fn write(&self, rel: &str, content: &str) {
        let p = self.root.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, content).unwrap();
    }

    fn load(&self) -> PortageConfig {
        PortageConfig::load(&LoadOptions {
            config_root: self.root.clone(),
            root: self.root.clone(),
            repo_overrides: Vec::new(),
            env_overrides: self.env.clone(),
        })
        .unwrap()
    }
}

impl Drop for RuleFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

struct TestPkg {
    cpv: Cpv,
    slot: Slot,
    repo: Option<String>,
    eapi: String,
    keywords: Vec<Keyword>,
    iuse: Vec<IuseEntry>,
    restrict: String,
    properties: String,
    license: String,
    build_id: Option<u64>,
}

impl TestPkg {
    fn new(cpv: &str) -> Self {
        Self {
            cpv: cpv.parse().unwrap(),
            slot: "0".parse().unwrap(),
            repo: Some("gentoo".into()),
            eapi: "8".into(),
            keywords: parse_keywords("amd64").unwrap(),
            iuse: Vec::new(),
            restrict: String::new(),
            properties: String::new(),
            license: String::new(),
            build_id: None,
        }
    }

    fn meta(&self) -> PkgMeta<'_> {
        PkgMeta {
            cpv: &self.cpv,
            slot: &self.slot,
            repo: self.repo.as_deref(),
            eapi: &self.eapi,
            keywords: &self.keywords,
            iuse: &self.iuse,
            restrict: &self.restrict,
            properties: &self.properties,
            license: &self.license,
            build_id: self.build_id,
        }
    }
}

#[test]
fn r2_mask1_minus_star_rejected_in_package_mask_and_unmask() {
    let fx = RuleFixture::new("mask1");
    fx.write("repos/gentoo/profiles/package.mask", "app-misc/foo\n");
    fx.write("etc/portage/package.mask", "-*\n");
    let cfg = fx.load();
    assert!(
        cfg.warnings.iter().any(|w| w.contains("-*")),
        "expected invalid atom warning for -* in package.mask: {:?}",
        cfg.warnings
    );
    let eval = UseEvaluator::new(&cfg);
    let pkg = TestPkg::new("app-misc/foo-1.0");
    assert!(
        eval.check_mask(&pkg.meta()).is_some(),
        "-* in /etc/portage/package.mask must NOT clear repo package.mask"
    );

    // `-*` in /etc/portage/package.unmask must NOT clear profile package.unmask.
    fx.write("repos/gentoo/profiles/p/package.unmask", "app-misc/foo\n");
    fx.write("etc/portage/package.mask", "");
    fx.write("etc/portage/package.unmask", "-*\n");
    let cfg2 = fx.load();
    assert!(
        cfg2.warnings.iter().any(|w| w.contains("-*")),
        "expected invalid atom warning for -* in package.unmask: {:?}",
        cfg2.warnings
    );
    let eval2 = UseEvaluator::new(&cfg2);
    assert!(
        eval2.check_mask(&pkg.meta()).is_none(),
        "-* in /etc/portage/package.unmask must NOT clear profile package.unmask"
    );
}

#[test]
fn r2_mask2_build_id_atoms_match_across_user_package_rules() {
    let fx = RuleFixture::new("mask2");
    fx.write(
        "etc/portage/make.conf",
        "ACCEPT_PROPERTIES=\"-*\"\nACCEPT_RESTRICT=\"-*\"\n",
    );
    fx.write("etc/portage/package.mask", "=app-misc/masked-1.0-2\n");
    fx.write("repos/gentoo/profiles/package.mask", "app-misc/unm\n");
    fx.write("etc/portage/package.unmask", "=app-misc/unm-1.0-2\n");
    fx.write(
        "etc/portage/package.accept_keywords",
        "=app-misc/kw-1.0-r1-2 ~amd64\n",
    );
    fx.write(
        "etc/portage/package.properties",
        "=app-misc/prop-1.0-2 interactive\n",
    );
    fx.write(
        "etc/portage/package.accept_restrict",
        "=app-misc/rest-1.0-2 fetch\n",
    );

    let cfg = fx.load();
    let eval = UseEvaluator::new(&cfg);
    let empty_use = BTreeSet::new();

    let mut masked_b1 = TestPkg::new("app-misc/masked-1.0");
    masked_b1.build_id = Some(1);
    let mut masked_b2 = TestPkg::new("app-misc/masked-1.0");
    masked_b2.build_id = Some(2);
    let masked_eb = TestPkg::new("app-misc/masked-1.0");
    assert!(eval.check_mask(&masked_b1.meta()).is_none());
    assert!(eval.check_mask(&masked_b2.meta()).is_some());
    assert!(eval.check_mask(&masked_eb.meta()).is_none());

    let mut unm_b1 = TestPkg::new("app-misc/unm-1.0");
    unm_b1.build_id = Some(1);
    let mut unm_b2 = TestPkg::new("app-misc/unm-1.0");
    unm_b2.build_id = Some(2);
    assert!(eval.check_mask(&unm_b1.meta()).is_some());
    assert!(eval.check_mask(&unm_b2.meta()).is_none());

    let mut kw_b1 = TestPkg::new("app-misc/kw-1.0-r1");
    kw_b1.keywords = parse_keywords("~amd64").unwrap();
    kw_b1.build_id = Some(1);
    let mut kw_b2 = TestPkg::new("app-misc/kw-1.0-r1");
    kw_b2.keywords = parse_keywords("~amd64").unwrap();
    kw_b2.build_id = Some(2);
    assert!(eval.check_keywords(&kw_b1.meta()).is_err());
    assert!(eval.check_keywords(&kw_b2.meta()).is_ok());

    let mut prop_b1 = TestPkg::new("app-misc/prop-1.0");
    prop_b1.properties = "interactive".into();
    prop_b1.build_id = Some(1);
    let mut prop_b2 = TestPkg::new("app-misc/prop-1.0");
    prop_b2.properties = "interactive".into();
    prop_b2.build_id = Some(2);
    assert!(eval.check_properties(&prop_b1.meta(), &empty_use).is_err());
    assert!(eval.check_properties(&prop_b2.meta(), &empty_use).is_ok());

    let mut rest_b1 = TestPkg::new("app-misc/rest-1.0");
    rest_b1.restrict = "fetch".into();
    rest_b1.build_id = Some(1);
    let mut rest_b2 = TestPkg::new("app-misc/rest-1.0");
    rest_b2.restrict = "fetch".into();
    rest_b2.build_id = Some(2);
    assert!(eval.check_restrict(&rest_b1.meta(), &empty_use).is_err());
    assert!(eval.check_restrict(&rest_b2.meta(), &empty_use).is_ok());
}

#[test]
fn r2_pat1_and_atom1_reject_versioned_wildcards_and_use_deps_in_package_rules() {
    let fx = RuleFixture::new("pat1-atom1");
    fx.write(
        "etc/portage/package.mask",
        ">=app-misc/*-1.0\n=app-misc/*-1.0*\n~app-misc/*-1.0\n",
    );
    fx.write(
        "etc/portage/package.use",
        ">=app-misc/*-1.0 wflag\napp-misc/a[x] y\n",
    );
    fx.write(
        "etc/portage/package.accept_keywords",
        ">=app-misc/*-1.0 ~amd64\napp-misc/a[x] ~amd64\n",
    );

    let cfg = fx.load();
    let eval = UseEvaluator::new(&cfg);
    let mut pkg = TestPkg::new("app-misc/a-1.0");
    pkg.keywords = parse_keywords("~amd64").unwrap();
    pkg.iuse = parse_iuse("+x y wflag").unwrap();

    assert!(
        eval.check_mask(&pkg.meta()).is_none(),
        "PAT-1: versioned wildcards must be rejected in package.mask"
    );
    assert!(
        eval.check_keywords(&pkg.meta()).is_err(),
        "PAT-1 + ATOM-1: versioned wildcards & [use] must be rejected in package.accept_keywords"
    );
    let eff = eval.eval_use(&pkg.meta());
    assert!(eff.enabled.contains("x"));
    assert!(
        !eff.enabled.contains("y"),
        "ATOM-1: [use] atom in package.use must be rejected"
    );
    assert!(
        !eff.enabled.contains("wflag"),
        "PAT-1: versioned wildcard in package.use must be rejected"
    );
}

#[test]
fn r2_kw1_user_package_keywords_merges_across_files_before_bare_expansion() {
    let fx = RuleFixture::new("kw1");
    // 1. 01-a sets `-*`, 02-b is bare -> merged `["-*"]` (non-empty), must NOT expand `~amd64`.
    fx.write(
        "etc/portage/package.accept_keywords/01-a",
        "app-misc/c1 -*\n",
    );
    fx.write("etc/portage/package.accept_keywords/02-b", "app-misc/c1\n");
    // 2. 01-a sets `~arm64`, 02-b is bare -> merged `["~arm64"]`, must NOT expand `~amd64`.
    fx.write(
        "etc/portage/package.accept_keywords/03-a",
        "app-misc/c2 ~arm64\n",
    );
    fx.write("etc/portage/package.accept_keywords/04-b", "app-misc/c2\n");
    // 3. legacy `package.keywords` bare + `package.accept_keywords` `~arm64` -> merged `["~arm64"]`.
    fx.write("etc/portage/package.keywords", "app-misc/c3\n");
    fx.write(
        "etc/portage/package.accept_keywords/05-c3",
        "app-misc/c3 ~arm64\n",
    );
    // 4. Two bare lines for same atom -> merged `[]` -> expands `~amd64` once!
    fx.write("etc/portage/package.accept_keywords/06-a", "app-misc/c4\n");
    fx.write("etc/portage/package.accept_keywords/07-b", "app-misc/c4\n");

    let cfg = fx.load();
    let eval = UseEvaluator::new(&cfg);
    for (cpv, want_ok) in [
        ("app-misc/c1-1.0", false),
        ("app-misc/c2-1.0", false),
        ("app-misc/c3-1.0", false),
        ("app-misc/c4-1.0", true),
    ] {
        let mut p = TestPkg::new(cpv);
        p.keywords = parse_keywords("~amd64").unwrap();
        assert_eq!(eval.check_keywords(&p.meta()).is_ok(), want_ok, "{cpv}");
    }
}

#[test]
fn r2_kw2_effective_ebuild_keywords_always_stacks_incrementally() {
    let fx = RuleFixture::new("kw2");
    let cfg = fx.load();
    let eval = UseEvaluator::new(&cfg);

    let mut canceled = TestPkg::new("app-misc/canceled-1.0");
    canceled.keywords = parse_keywords("amd64 -amd64").unwrap();
    let err = eval.check_keywords(&canceled.meta()).unwrap_err();
    assert_eq!(err.missing_keywords, vec!["**"]);

    let mut broken = TestPkg::new("app-misc/broken-1.0");
    broken.keywords = parse_keywords("-amd64").unwrap();
    let err2 = eval.check_keywords(&broken.meta()).unwrap_err();
    assert_eq!(err2.missing_keywords, vec!["**"]);
}

#[test]
fn r2_kw4_bare_atom_uses_raw_defaults_accept_keywords_only() {
    // Sub-case 1: make.defaults omits ACCEPT_KEYWORDS; make.conf sets ACCEPT_KEYWORDS="amd64".
    let fx1 = RuleFixture::new("kw4-a");
    fx1.write("repos/gentoo/profiles/p/make.defaults", "ARCH=\"amd64\"\n");
    fx1.write("etc/portage/make.conf", "ACCEPT_KEYWORDS=\"amd64\"\n");
    fx1.write("etc/portage/package.accept_keywords", "app-misc/foo\n");
    let eval1 = UseEvaluator::new(&fx1.load());
    let mut pkg = TestPkg::new("app-misc/foo-1.0");
    pkg.keywords = parse_keywords("~amd64").unwrap();
    assert!(
        eval1.check_keywords(&pkg.meta()).is_err(),
        "bare package.accept_keywords must NOT fall back to make.conf/ARCH when defaults omits ACCEPT_KEYWORDS"
    );

    // Sub-case 2: parent make.defaults sets `amd64`, child sets `-amd64 arm64`;
    // Portage raw `defaults["ACCEPT_KEYWORDS"] == "amd64 -amd64 arm64"` yields `~amd64 ~arm64`.
    let fx2 = RuleFixture::new("kw4-b");
    fx2.write("repos/gentoo/profiles/parent/eapi", "8\n");
    fx2.write(
        "repos/gentoo/profiles/parent/make.defaults",
        "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\n",
    );
    fx2.write("repos/gentoo/profiles/p/parent", "../parent\n");
    fx2.write(
        "repos/gentoo/profiles/p/make.defaults",
        "ACCEPT_KEYWORDS=\"-amd64 arm64\"\n",
    );
    fx2.write("etc/portage/package.accept_keywords", "app-misc/foo\n");
    let eval2 = UseEvaluator::new(&fx2.load());
    assert!(
        eval2.check_keywords(&pkg.meta()).is_ok(),
        "bare package.accept_keywords must use raw concatenated defaults ACCEPT_KEYWORDS without stacking away -amd64"
    );
}

#[test]
fn r2_lic1_and_lic3_license_groups_skip_negations_and_user_overwrites_profile() {
    let fx = RuleFixture::new("lic1-lic3");
    fx.write(
        "repos/gentoo/metadata/layout.conf",
        "masters =\nprofile-formats = portage-2 profile-license\n",
    );
    fx.write(
        "repos/gentoo/profiles/license_groups",
        "MYGRP GoodLic BadLic -BadLic\n",
    );
    fx.write("etc/portage/make.conf", "ACCEPT_LICENSE=\"-* @MYGRP\"\n");
    fx.write(
        "repos/gentoo/profiles/p/package.license",
        "*/* ProfStar\napp-misc/foo ProfLic\napp-misc/keep KeepLic\n",
    );
    fx.write(
        "etc/portage/package.license",
        "*/* UserStar\napp-misc/foo OtherLic\n",
    );

    let cfg = fx.load();
    assert!(
        cfg.warnings.iter().any(|w| w.contains("-BadLic")),
        "LIC-1: expected warning for -BadLic in license_groups: {:?}",
        cfg.warnings
    );
    let eval = UseEvaluator::new(&cfg);
    let empty = BTreeSet::new();

    // LIC-1: `-BadLic` inside MYGRP was skipped, so BadLic stays accepted!
    let mut bad = TestPkg::new("app-misc/bar-1.0");
    bad.license = "BadLic".into();
    assert!(eval.check_license(&bad.meta(), &empty).is_ok());

    // LIC-3: user `app-misc/foo OtherLic` OVERWROTE profile `app-misc/foo ProfLic`.
    let mut foo_prof = TestPkg::new("app-misc/foo-1.0");
    foo_prof.license = "ProfLic".into();
    assert!(eval.check_license(&foo_prof.meta(), &empty).is_err());
    let mut foo_user = TestPkg::new("app-misc/foo-1.0");
    foo_user.license = "OtherLic".into();
    assert!(eval.check_license(&foo_user.meta(), &empty).is_ok());

    // LIC-3: user `*/* UserStar` OVERWROTE profile `*/* ProfStar`.
    let mut star_prof = TestPkg::new("app-misc/other-1.0");
    star_prof.license = "ProfStar".into();
    assert!(eval.check_license(&star_prof.meta(), &empty).is_err());
    let mut star_user = TestPkg::new("app-misc/other-1.0");
    star_user.license = "UserStar".into();
    assert!(eval.check_license(&star_user.meta(), &empty).is_ok());

    // Non-overwritten profile rule remains intact.
    let mut keep = TestPkg::new("app-misc/keep-1.0");
    keep.license = "KeepLic".into();
    assert!(eval.check_license(&keep.meta(), &empty).is_ok());
}

#[test]
fn r2_env2_package_env_cross_file_var_expansion_across_multiple_files() {
    let fx = RuleFixture::new("env2");
    fx.write(
        "etc/portage/env/first.conf",
        "MY_FLAGS=\"u1\"\nCFLAGS=\"-O2\"\n",
    );
    fx.write(
        "etc/portage/env/second.conf",
        "USE=\"${MY_FLAGS} u2\"\nCFLAGS=\"${CFLAGS} -fno-lto\"\n",
    );
    fx.write(
        "etc/portage/package.env",
        "app-misc/same first.conf second.conf\napp-misc/* first.conf\napp-misc/split second.conf\n",
    );

    let cfg = fx.load();
    let eval = UseEvaluator::new(&cfg);

    for cpv_str in ["app-misc/same-1.0", "app-misc/split-1.0"] {
        let mut pkg = TestPkg::new(cpv_str);
        pkg.iuse = parse_iuse("u1 u2").unwrap();
        let eff = eval.eval_use(&pkg.meta());
        assert!(
            eff.enabled.contains("u1") && eff.enabled.contains("u2"),
            "{cpv_str}: expected cross-file MY_FLAGS expansion to enable u1 & u2, got {:?}",
            eff.enabled
        );
        assert_eq!(
            cfg.resolve_pkg_var("CFLAGS", cpv_str, "0", Some("gentoo"))
                .as_deref(),
            Some("-O2 -fno-lto"),
            "{cpv_str}: expected cross-file CFLAGS expansion"
        );
        let eff_vars = cfg.effective_vars_for_pkg(&pkg.cpv, Some(&pkg.slot), Some("gentoo"));
        assert_eq!(eff_vars["CFLAGS"], "-O2 -fno-lto");
    }
}

#[test]
fn r2_conf1_star_package_rules_precede_star_package_env_and_accept_license_replaces() {
    assert!(!INCREMENTALS.contains(&"ACCEPT_LICENSE"));

    let fx = RuleFixture::new("conf1");
    fx.write("etc/portage/make.conf", "ACCEPT_LICENSE=\"-* MIT\"\n");
    fx.write("etc/portage/package.use", "*/* -foo bar\n");
    fx.write("etc/portage/package.license", "*/* CustomLic\n");
    fx.write("etc/portage/package.properties", "*/* interactive\n");
    fx.write("etc/portage/package.accept_restrict", "*/* fetch\n");
    fx.write("etc/portage/package.env", "*/* g.conf\n");
    fx.write(
        "etc/portage/env/g.conf",
        "USE=\"foo -bar\"\nACCEPT_LICENSE=\"EULA\"\nACCEPT_PROPERTIES=\"-*\"\nACCEPT_RESTRICT=\"-*\"\n",
    );

    let cfg = fx.load();
    let eval = UseEvaluator::new(&cfg);
    let empty = BTreeSet::new();

    // 1. `*/* package.env` beats `*/* package.use`.
    let mut pkg = TestPkg::new("app-misc/demo-1.0");
    pkg.iuse = parse_iuse("foo bar").unwrap();
    let eff = eval.eval_use(&pkg.meta());
    assert!(eff.enabled.contains("foo"));
    assert!(!eff.enabled.contains("bar"));

    // 2. `*/* package.env` REPLACES `make.conf` + `*/* package.license` `ACCEPT_LICENSE`.
    let mut p_mit = TestPkg::new("app-misc/demo-1.0");
    p_mit.license = "MIT".into();
    let mut p_custom = TestPkg::new("app-misc/demo-1.0");
    p_custom.license = "CustomLic".into();
    let mut p_eula = TestPkg::new("app-misc/demo-1.0");
    p_eula.license = "EULA".into();
    assert!(eval.check_license(&p_mit.meta(), &empty).is_err());
    assert!(eval.check_license(&p_custom.meta(), &empty).is_err());
    assert!(eval.check_license(&p_eula.meta(), &empty).is_ok());

    // 3. `*/* package.env` beats `*/* package.properties` & `*/* package.accept_restrict`.
    let mut p_pr = TestPkg::new("app-misc/demo-1.0");
    p_pr.properties = "interactive".into();
    p_pr.restrict = "fetch".into();
    assert!(eval.check_properties(&p_pr.meta(), &empty).is_err());
    assert!(eval.check_restrict(&p_pr.meta(), &empty).is_err());
}

#[test]
fn r2_conf2_symlinked_etc_make_conf_not_double_parsed() {
    let fx = RuleFixture::new("conf2");
    fx.write(
        "etc/portage/make.conf",
        "USE=\"${MY_X}\"\nMY_X=\"u2\"\nPORTAGE_TMPDIR=\"${PORTAGE_TMPDIR}/sub\"\n",
    );
    fx.write(
        "usr/share/portage/config/make.globals",
        "PORTAGE_TMPDIR=\"/var/tmp\"\n",
    );
    symlink("portage/make.conf", fx.root.join("etc/make.conf")).unwrap();

    let cfg = fx.load();
    assert_eq!(cfg.make_conf["USE"].trim(), "");
    assert_eq!(cfg.make_conf["PORTAGE_TMPDIR"], "/var/tmp/sub");
}

#[test]
fn r2_conf3_make_conf_expand_map_matches_portage_last_profile_and_use_pop() {
    let fx = RuleFixture::new("conf3");
    fx.write("repos/gentoo/profiles/parent/eapi", "8\n");
    fx.write(
        "repos/gentoo/profiles/parent/make.defaults",
        "ARCH=\"amd64\"\nFEATURES=\"u_parent\"\n",
    );
    fx.write("repos/gentoo/profiles/p/parent", "../parent\n");
    fx.write(
        "repos/gentoo/profiles/p/make.defaults",
        "FEATURES=\"u_child\"\nUSE=\"bar\"\n",
    );
    fx.write("repos/gentoo/profiles/p/package.use", "app-misc/a -bar\n");
    fx.write("etc/portage/make.conf", "USE=\"${USE} ${FEATURES} foo\"\n");

    // Without `/etc/portage/profile`, leaf `USE="bar"` and raw last-profile
    // `FEATURES="u_child"` (NOT stacked `u_parent`) expand in `make.conf`.
    let cfg = fx.load();
    let eval = UseEvaluator::new(&cfg);
    let mut pkg = TestPkg::new("app-misc/a-1.0");
    pkg.iuse = parse_iuse("bar foo u_parent u_child").unwrap();
    let eff = eval.eval_use(&pkg.meta());
    assert!(eff.enabled.contains("bar"));
    assert!(eff.enabled.contains("foo"));
    assert!(eff.enabled.contains("u_child"));
    assert!(
        !eff.enabled.contains("u_parent"),
        "make.conf expand_map must NOT stack parent FEATURES: {:?}",
        eff.enabled
    );
}

#[test]
fn r2_use1_strict_use_flag_validation_across_all_non_user_use_files() {
    let fx = RuleFixture::new("use1");
    fx.write(
        "repos/gentoo/profiles/p/use.mask",
        "m1\nm2\nfoo_a\nfoo_b\n+p1\n",
    );
    fx.write(
        "repos/gentoo/profiles/p/package.use.mask",
        "app-misc/a -*\napp-misc/b -foo_*\n",
    );
    fx.write("etc/portage/profile/package.use", "app-misc/c -* u1\n");

    let cfg = fx.load();
    assert!(
        cfg.warnings.iter().any(|w| w.contains("+p1")),
        "expected invalid USE flag warning for +p1: {:?}",
        cfg.warnings
    );
    let eval = UseEvaluator::new(&cfg);

    let mut pa = TestPkg::new("app-misc/a-1.0");
    pa.iuse = parse_iuse("+m1 +m2 +foo_a +foo_b +p1").unwrap();
    let eff_a = eval.eval_use(&pa.meta());
    for f in ["m1", "m2", "foo_a", "foo_b"] {
        assert!(eff_a.masked.contains(f), "a: {f} must stay masked");
        assert!(!eff_a.enabled.contains(f), "a: {f} must stay disabled");
    }
    assert!(
        eff_a.enabled.contains("p1") && !eff_a.masked.contains("p1"),
        "+p1 in use.mask must be rejected"
    );

    let mut pb = TestPkg::new("app-misc/b-1.0");
    pb.iuse = parse_iuse("+m1 +foo_a +foo_b").unwrap();
    let eff_b = eval.eval_use(&pb.meta());
    assert!(eff_b.masked.contains("foo_a") && eff_b.masked.contains("foo_b"));

    let mut pc = TestPkg::new("app-misc/c-1.0");
    pc.iuse = parse_iuse("+u0 u1").unwrap();
    let eff_c = eval.eval_use(&pc.meta());
    assert!(
        eff_c.enabled.contains("u0") && eff_c.enabled.contains("u1"),
        "-* in /etc/portage/profile/package.use must be rejected: {:?}",
        eff_c.enabled
    );
}

#[test]
fn r2_use2_use_expand_wildcard_prefers_explicit_iuse_before_effective_fallback() {
    let fx = RuleFixture::new("use2");
    fx.write("repos/gentoo/profiles/p/use.mask", "abi_x86_32\n");
    fx.write(
        "etc/portage/package.use",
        "app-misc/explicit ABI_X86: *\napp-misc/implicit ABI_X86: *\n",
    );
    let eval = UseEvaluator::new(&fx.load());

    // Explicit `IUSE="abi_x86_32"` matches `abi_x86_` -> MUST NOT enable implicit `abi_x86_64`!
    let mut p_exp = TestPkg::new("app-misc/explicit-1.0");
    p_exp.iuse = parse_iuse("abi_x86_32").unwrap();
    let eff_exp = eval.eval_use(&p_exp.meta());
    assert!(
        !eff_exp.enabled.contains("abi_x86_64"),
        "explicit IUSE match must stop ABI_X86: * from enabling implicit abi_x86_64: {:?}",
        eff_exp.enabled
    );

    // Zero explicit `abi_x86_*` flags -> falls back to `iuse_effective \ usemask` (`abi_x86_64` only).
    let p_imp = TestPkg::new("app-misc/implicit-1.0");
    let eff_imp = eval.eval_use(&p_imp.meta());
    assert!(eff_imp.enabled.contains("abi_x86_64"));
    assert!(!eff_imp.enabled.contains("abi_x86_32"));
}

#[test]
fn r2_use3_eapi_lt_5_iuse_effective_includes_portage_archlist() {
    let fx = RuleFixture::new("use3");
    fx.write("repos/gentoo/profiles/arch.list", "amd64\nx86\n");
    fx.write("etc/portage/make.conf", "USE=\"x86\"\n");
    let eval = UseEvaluator::new(&fx.load());

    let mut p4 = TestPkg::new("app-misc/old-1.0");
    p4.eapi = "4".into();
    let eff4 = eval.eval_use(&p4.meta());
    assert!(eff4.iuse_effective.contains("x86"));
    assert!(eff4.enabled.contains("x86"));

    let mut p5 = TestPkg::new("app-misc/new-1.0");
    p5.eapi = "5".into();
    let eff5 = eval.eval_use(&p5.meta());
    assert!(!eff5.iuse_effective.contains("x86"));
}

#[test]
fn r2_prof1_all_five_profile_and_repo_gating_subfixes() {
    // 1. `@profile` gated on `profile-set` (NOT `eapi >= 7`); `/etc/portage/profile` always has it.
    let fx1 = RuleFixture::new("prof1-a");
    fx1.write("repos/gentoo/profiles/p/packages", "app-misc/no-set\n");
    fx1.write("etc/portage/profile/eapi", "5\n");
    fx1.write("etc/portage/profile/packages", "app-misc/user-set\n");
    let cfg1 = fx1.load();
    assert_eq!(
        cfg1.sets.profile,
        vec!["app-misc/user-set"],
        "repo without profile-set must not populate @profile; /etc/portage/profile with eapi=5 must"
    );

    // 2. `profile_eapi_when_unspecified` gated on `profile-default-eapi`.
    let fx2 = RuleFixture::new("prof1-b");
    fs::remove_file(fx2.root.join("repos/gentoo/profiles/p/eapi")).unwrap();
    fx2.write(
        "repos/gentoo/metadata/layout.conf",
        "masters =\nprofile-formats = portage-2\nprofile_eapi_when_unspecified = 8\n",
    );
    fx2.write("repos/gentoo/profiles/p/use.stable.mask", "smask\n");
    let cfg2 = fx2.load();
    assert!(
        cfg2.warnings
            .iter()
            .any(|w| w.contains("profile-default-eapi")),
        "{:?}",
        cfg2.warnings
    );
    assert_eq!(cfg2.profiles[0].eapi, "0");
    let mut ps = TestPkg::new("app-misc/s-1.0");
    ps.iuse = parse_iuse("+smask").unwrap();
    assert!(
        UseEvaluator::new(&cfg2)
            .eval_use(&ps.meta())
            .enabled
            .contains("smask")
    );

    // 3 & 4. `/etc/portage/profile`: no `parent` recursion, no load without `make.profile`,
    // honors explicit `eapi` for `use.stable*`, ignores `package.license`, AND `license_groups`
    // ignored in `<make.profile>` and `/etc/portage/profile`.
    let fx3 = RuleFixture::new("prof1-c");
    fx3.write("repos/gentoo/profiles/extra/eapi", "8\n");
    fx3.write("repos/gentoo/profiles/extra/use.mask", "from_parent\n");
    fx3.write("etc/portage/profile/parent", "gentoo:extra\n");
    fx3.write("etc/portage/profile/eapi", "4\n");
    fx3.write("etc/portage/profile/use.stable.mask", "smask\n");
    fx3.write("etc/portage/profile/package.license", "app-misc/lic EULA\n");
    fx3.write("repos/gentoo/profiles/p/license_groups", "BADGRP EULA\n");
    fx3.write("etc/portage/profile/license_groups", "USERPROFGRP EULA\n");
    fx3.write(
        "etc/portage/make.conf",
        "ACCEPT_LICENSE=\"-* @BADGRP @USERPROFGRP\"\n",
    );
    let cfg3 = fx3.load();
    let eval3 = UseEvaluator::new(&cfg3);
    let mut p3 = TestPkg::new("app-misc/lic-1.0");
    p3.iuse = parse_iuse("+from_parent +smask").unwrap();
    p3.license = "EULA".into();
    let eff3 = eval3.eval_use(&p3.meta());
    assert!(eff3.enabled.contains("from_parent"), "parent ignored");
    assert!(
        eff3.enabled.contains("smask"),
        "explicit eapi=4 rejects use.stable.mask"
    );
    assert!(
        eval3.check_license(&p3.meta(), &eff3.enabled).is_err(),
        "/etc/portage/profile/package.license and profile license_groups must be ignored"
    );

    // Explicit eapi=8 in /etc/portage/profile rejects `use.stable` (EAPI 9+).
    fx3.write("etc/portage/profile/eapi", "8\n");
    fx3.write("etc/portage/profile/use.stable", "ustab\n");
    let mut p3b = TestPkg::new("app-misc/lic-1.0");
    p3b.iuse = parse_iuse("ustab").unwrap();
    assert!(
        !UseEvaluator::new(&fx3.load())
            .eval_use(&p3b.meta())
            .enabled
            .contains("ustab")
    );

    // Without `make.profile`, `/etc/portage/profile` is NOT loaded.
    fs::remove_file(fx3.root.join("etc/portage/make.profile")).unwrap();
    assert!(fx3.load().profiles.is_empty());

    // 5. Profile/repo `package.{use*,mask,unmask,keywords,accept_keywords}` gating:
    // `::repo` requires `profile-repo-deps` (or `eapi is None`), wildcards rejected
    // outside `/etc/portage/profile` for `package.use*` and ALWAYS for mask/keywords.
    let fx5 = RuleFixture::new("prof1-d");
    fx5.write(
        "repos/gentoo/profiles/p/package.use",
        "app-misc/a::gentoo rflag\napp-misc/* wflag\napp-misc/a pflag\n",
    );
    fx5.write(
        "repos/gentoo/profiles/package.mask",
        "app-misc/m::gentoo\napp-misc/*\n",
    );
    fx5.write(
        "repos/gentoo/profiles/p/package.mask",
        "app-misc/m::gentoo\napp-misc/*\n",
    );
    fx5.write(
        "etc/portage/profile/package.mask",
        "app-misc/*\napp-misc/m_repo::gentoo\n",
    );
    fx5.write(
        "etc/portage/profile/package.accept_keywords",
        "app-misc/* ~amd64\n",
    );
    let eval5 = UseEvaluator::new(&fx5.load());
    let mut pa = TestPkg::new("app-misc/a-1.0");
    pa.iuse = parse_iuse("rflag wflag pflag").unwrap();
    let eff5 = eval5.eval_use(&pa.meta());
    assert!(eff5.enabled.contains("pflag"));
    assert!(!eff5.enabled.contains("rflag"));
    assert!(!eff5.enabled.contains("wflag"));

    let mut pm = TestPkg::new("app-misc/m-1.0");
    pm.keywords = parse_keywords("~amd64").unwrap();
    assert!(
        eval5.check_mask(&pm.meta()).is_none(),
        "wildcards & non-repo-deps ::repo rejected"
    );
    assert!(
        eval5.check_keywords(&pm.meta()).is_err(),
        "wildcards rejected in /etc/portage/profile/package.accept_keywords"
    );
    // `/etc/portage/profile` without `eapi` file has `eapi is None`, so `::gentoo` IS accepted!
    let pm_repo = TestPkg::new("app-misc/m_repo-1.0");
    assert!(eval5.check_mask(&pm_repo.meta()).is_some());
}
