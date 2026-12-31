//! Regression tests for Wave-1 Portage config, profile, overlay, USE, and
//! cache parity hardening (`CFG-2..5`, `CFG-7..9`, `CFG-12..15`).

mod common;

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::Command;

use common::TempRoot;
use mortis_pms::{Cpn, Cpv, Slot, parse_iuse, parse_keywords};
use mortis_store::cache::{
    EbuildHydrator, PortageHydrator, load_repo_pkgs_for_vdb, load_repos, load_repos_for_cpns,
};
use mortis_store::config::{LoadOptions, PortageConfig, load_sync_repos};
use mortis_store::digest::HashAlgo;
use mortis_store::use_eval::{KeywordStatus, PkgMeta, UseEvaluator};

/// Shared fixture builder for isolated Portage config/repo/profile tests.
struct CfgFixture {
    tmp: TempRoot,
    env_overrides: BTreeMap<String, String>,
    repo_overrides: Vec<(String, PathBuf)>,
}

impl CfgFixture {
    fn new(tag: &str) -> Self {
        let fx = Self {
            tmp: TempRoot::new(tag),
            env_overrides: BTreeMap::new(),
            repo_overrides: Vec::new(),
        };
        fx.write("repos/gentoo/metadata/layout.conf", "masters =\n");
        fx.write("repos/gentoo/profiles/base/eapi", "8\n");
        fx.write(
            "repos/gentoo/profiles/base/make.defaults",
            concat!(
                "ARCH=\"amd64\"\n",
                "ACCEPT_KEYWORDS=\"amd64\"\n",
                "PROFILE_ONLY_VARIABLES=\"ARCH ELIBC MY_LOCKED\"\n",
                "ELIBC=\"glibc\"\n",
                "MY_LOCKED=\"from_profile\"\n",
                "USE_EXPAND=\"VIDEO_CARDS INPUT_DEVICES LLVM_TARGETS GRUB_PLATFORMS CUSTOM_TARGETS\"\n",
                "USE_EXPAND_IMPLICIT=\"ARCH\"\n",
                "USE_EXPAND_UNPREFIXED=\"ARCH\"\n",
                "USE_EXPAND_VALUES_ARCH=\"amd64 arm64\"\n",
            ),
        );
        fx.write(
            "repos/gentoo/profiles/license_groups",
            "FREE GPL-2 MIT\nEULA NVIDIA\n",
        );
        fx.write(
            "usr/share/portage/config/make.globals",
            "ACCEPT_LICENSE=\"* -@EULA\"\n",
        );
        fx.set_profile("repos/gentoo/profiles/base");
        fx.set_repos_conf(&[("gentoo", "repos/gentoo", None)]);
        fx
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        self.tmp.write(rel, content)
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.tmp.0.join(rel)
    }

    fn set_profile(&self, rel: &str) {
        let link = self.path("etc/portage/make.profile");
        if let Some(p) = link.parent() {
            fs::create_dir_all(p).unwrap();
        }
        let _ = fs::remove_file(&link);
        symlink(self.path(rel), &link).unwrap();
    }

    fn set_repos_conf(&self, entries: &[(&str, &str, Option<&str>)]) {
        let mut text = String::from("[DEFAULT]\nmain-repo = gentoo\n");
        for &(name, rel_loc, extra) in entries {
            text.push_str(&format!(
                "\n[{name}]\nlocation = {}\n",
                self.path(rel_loc).display()
            ));
            if let Some(body) = extra {
                text.push_str(body);
                if !body.ends_with('\n') {
                    text.push('\n');
                }
            }
        }
        self.write("etc/portage/repos.conf", &text);
    }

    fn load(&self) -> PortageConfig {
        PortageConfig::load(&LoadOptions {
            config_root: self.tmp.0.clone(),
            root: self.tmp.0.clone(),
            repo_overrides: self.repo_overrides.clone(),
            env_overrides: self.env_overrides.clone(),
        })
        .unwrap()
    }
}

fn eval_meta<'a>(
    cpv: &'a Cpv,
    slot: &'a Slot,
    repo: Option<&'a str>,
    keywords: &'a [mortis_pms::Keyword],
    iuse: &'a [mortis_pms::IuseEntry],
    license: &'a str,
) -> PkgMeta<'a> {
    PkgMeta {
        cpv,
        slot,
        repo,
        eapi: "8",
        keywords,
        iuse,
        restrict: "",
        properties: "",
        license,
        build_id: None,
    }
}

#[test]
fn cfg2_mask_manager_repo_scoping_profile_unmask_and_user_negation() {
    let fx = CfgFixture::new("cfg2-mask");
    fx.write(
        "repos/gentoo/profiles/package.mask",
        "=dev-libs/g-masked-1.0\n=dev-libs/ov-unmasked-1.0\n=dev-libs/repo-unmask-test-1.0\n",
    );
    fx.write(
        "repos/ov1/metadata/layout.conf",
        "masters = gentoo\nprofile-formats = portage-1\n",
    );
    fx.write(
        "repos/ov1/profiles/package.mask",
        "=dev-libs/ov1-only-1.0\n-=dev-libs/ov-unmasked-1.0\n",
    );
    fx.write(
        "repos/ov1/profiles/package.unmask",
        "=dev-libs/repo-unmask-test-1.0\n",
    );
    fx.write("repos/ov2/metadata/layout.conf", "masters =\n");
    fx.set_repos_conf(&[
        ("gentoo", "repos/gentoo", None),
        ("ov1", "repos/ov1", Some("priority = 10")),
        ("ov2", "repos/ov2", Some("priority = 20")),
    ]);

    fx.write(
        "repos/gentoo/profiles/base/package.mask",
        "=dev-libs/prof-masked-1.0\n",
    );
    fx.write(
        "etc/portage/profile/package.unmask",
        "=dev-libs/prof-masked-1.0\n",
    );
    fx.write(
        "etc/portage/package.mask",
        concat!(
            "=dev-libs/user-a-1.0\n",
            "=dev-libs/user-b-1.0\n",
            "-=dev-libs/user-a-1.0\n",
            "-=dev-libs/g-masked-1.0\n",
        ),
    );
    fx.write(
        "etc/portage/package.unmask",
        concat!(
            "=dev-libs/user-b-1.0\n",
            "-=dev-libs/user-b-1.0\n",
            "=dev-libs/u-keep-1.0\n",
        ),
    );

    let cfg = fx.load();
    let eval = UseEvaluator::new(&cfg);
    let slot: Slot = "0".parse().unwrap();
    let kw = parse_keywords("amd64").unwrap();

    // Overlay `package.mask` masks ::ov1 only, never ::gentoo or ::ov2.
    let ov1_only: Cpv = "dev-libs/ov1-only-1.0".parse().unwrap();
    assert!(
        eval.check_mask(&eval_meta(&ov1_only, &slot, Some("ov1"), &kw, &[], ""))
            .is_some()
    );
    assert!(
        eval.check_mask(&eval_meta(&ov1_only, &slot, Some("gentoo"), &kw, &[], ""))
            .is_none()
    );
    assert!(
        eval.check_mask(&eval_meta(&ov1_only, &slot, Some("ov2"), &kw, &[], ""))
            .is_none()
    );

    // Overlay `-atom` cancels master's mask ONLY for ::ov1; ::gentoo remains masked;
    // ::ov2 (`masters =`) never inherited ::gentoo's mask.
    let ov_unmasked: Cpv = "dev-libs/ov-unmasked-1.0".parse().unwrap();
    assert!(
        eval.check_mask(&eval_meta(&ov_unmasked, &slot, Some("ov1"), &kw, &[], ""))
            .is_none()
    );
    assert!(
        eval.check_mask(&eval_meta(
            &ov_unmasked,
            &slot,
            Some("gentoo"),
            &kw,
            &[],
            ""
        ))
        .is_some()
    );
    assert!(
        eval.check_mask(&eval_meta(&ov_unmasked, &slot, Some("ov2"), &kw, &[], ""))
            .is_none()
    );

    // Repo `profiles/package.unmask` is also scoped to ::ov1, never unmasking ::gentoo.
    let repo_unmask: Cpv = "dev-libs/repo-unmask-test-1.0".parse().unwrap();
    assert!(
        eval.check_mask(&eval_meta(&repo_unmask, &slot, Some("ov1"), &kw, &[], ""))
            .is_none()
    );
    assert!(
        eval.check_mask(&eval_meta(
            &repo_unmask,
            &slot,
            Some("gentoo"),
            &kw,
            &[],
            ""
        ))
        .is_some()
    );

    // `/etc/portage/profile/package.unmask` unmasks profile `package.mask`.
    let prof_masked: Cpv = "dev-libs/prof-masked-1.0".parse().unwrap();
    let prof_meta = eval_meta(&prof_masked, &slot, Some("gentoo"), &kw, &[], "");
    assert!(eval.check_mask(&prof_meta).is_none());
    assert!(eval.was_unmasked(&prof_meta));

    // User `package.mask` `-atom` cancels earlier user mask AND repo mask (`ignore_repo=True`).
    let user_a: Cpv = "dev-libs/user-a-1.0".parse().unwrap();
    assert!(
        eval.check_mask(&eval_meta(&user_a, &slot, Some("gentoo"), &kw, &[], ""))
            .is_none()
    );
    let g_masked: Cpv = "dev-libs/g-masked-1.0".parse().unwrap();
    let g_meta = eval_meta(&g_masked, &slot, Some("gentoo"), &kw, &[], "");
    assert!(eval.check_mask(&g_meta).is_none());
    assert!(
        !eval.was_unmasked(&g_meta),
        "removed mask must not trigger `#` badge"
    );

    // User `package.unmask` `-atom` cancels earlier unmask, leaving user-b masked.
    let user_b: Cpv = "dev-libs/user-b-1.0".parse().unwrap();
    assert!(
        eval.check_mask(&eval_meta(&user_b, &slot, Some("gentoo"), &kw, &[], ""))
            .is_some()
    );
}

#[test]
fn cfg3_ordered_by_atom_specificity_and_global_star_extraction() {
    let mut fx = CfgFixture::new("cfg3-spec");
    fx.write(
        "etc/portage/package.use",
        concat!(
            "=dev-libs/foo-1.5 exact_win\n",
            ">=dev-libs/foo-1.4 closer_win\n",
            ">=dev-libs/foo-1.0 -closer_win\n",
            "dev-libs/foo:0 slot_win\n",
            "dev-libs/foo::overlay repo_win\n",
            "dev-libs/foo -exact_win -slot_win -repo_win\n",
            "dev-libs/* cat_win\n",
            "*/* -cat_win -env_beats_star\n",
        ),
    );
    fx.write("etc/portage/package.env", "dev-libs/foo env_on.conf\n");
    fx.write("etc/portage/env/env_on.conf", "USE=\"env_beats_star\"\n");
    fx.write(
        "etc/portage/package.accept_keywords",
        "=dev-libs/foo-1.5 ~amd64\ndev-libs/foo -~amd64\n",
    );
    fx.write(
        "etc/portage/package.license",
        concat!(
            "=dev-libs/foo-1.5 NVIDIA\n",
            "dev-libs/foo -NVIDIA\n",
            "*/* @EULA\n",
        ),
    );
    // Process env `ACCEPT_LICENSE` beats extracted `*/*` in `conf`, while per-pkg
    // `=dev-libs/foo-1.5 NVIDIA` still overrides global `ACCEPT_LICENSE`.
    fx.env_overrides
        .insert("ACCEPT_LICENSE".into(), "-@EULA".into());

    let cfg = fx.load();
    let eval = UseEvaluator::new(&cfg);
    let slot: Slot = "0".parse().unwrap();
    let kw_testing = parse_keywords("~amd64").unwrap();
    let iuse = parse_iuse("exact_win closer_win slot_win repo_win cat_win env_beats_star").unwrap();

    let cpv15: Cpv = "dev-libs/foo-1.5".parse().unwrap();
    let pkg15 = eval_meta(&cpv15, &slot, Some("overlay"), &kw_testing, &iuse, "NVIDIA");
    let eff = eval.eval_use(&pkg15);
    for want in [
        "exact_win",
        "closer_win",
        "slot_win",
        "repo_win",
        "cat_win",
        "env_beats_star",
    ] {
        assert!(
            eff.enabled.contains(want),
            "expected {want} enabled; got {:?}",
            eff.enabled
        );
    }
    assert!(
        eval.check_keywords(&pkg15).is_ok(),
        "=cpv ~amd64 must beat later unversioned -~amd64"
    );
    assert!(
        eval.check_license(&pkg15, &eff.enabled).is_ok(),
        "=cpv NVIDIA must beat later unversioned -NVIDIA and env -@EULA"
    );

    // Other package: `*/* @EULA` was extracted into `conf` so env `-@EULA` wins.
    let other: Cpv = "app-misc/bar-1.0".parse().unwrap();
    let pkg_other = eval_meta(&other, &slot, Some("gentoo"), &kw_testing, &[], "NVIDIA");
    assert!(eval.check_license(&pkg_other, &BTreeSet::new()).is_err());
}

#[test]
fn cfg4_overlay_volatile_partial_md5_cache_validation_and_clean_main_fast_path() {
    let fx = CfgFixture::new("cfg4-cache");

    // 1. Clean non-volatile main repo (`gentoo`): preserves fast snapshot path.
    let g_src = "EAPI=8\nSLOT=0\nKEYWORDS=amd64\n";
    let g_md5 = HashAlgo::Md5.hex_digest(g_src.as_bytes());
    fx.write("repos/gentoo/app-misc/mainpkg/mainpkg-1.0.ebuild", g_src);
    fx.write(
        "repos/gentoo/metadata/timestamp.chk",
        "Sun, 27 Dec 2026 00:00:00 +0000\n",
    );
    fx.write(
        "repos/gentoo/metadata/md5-cache/app-misc/mainpkg-1.0",
        &format!("EAPI=8\nSLOT=0\nKEYWORDS=amd64\n_md5_={g_md5}\n"),
    );

    // 2. Overlay (`priority = 50`) WITH `metadata/md5-cache` + real `.ebuild` files:
    //    - fresh: `_md5_` + `_eclasses_` valid -> loads from pregen md5-cache
    //    - added: `.ebuild` absent from md5-cache -> discovered as uncached
    //    - edited: `.ebuild` modified -> stale md5-cache rejected -> `/var/cache/edb/dep` fallback
    //    - ghost: deleted `.ebuild` still in md5-cache -> filtered out
    //    - ecstale: eclass modified -> stale md5-cache rejected -> uncached
    let ec_v1 = "# v1\n";
    let ec_v1_md5 = HashAlgo::Md5.hex_digest(ec_v1.as_bytes());
    fx.write("repos/ov/metadata/layout.conf", "masters = gentoo\n");
    fx.write("repos/ov/eclass/ov-ec.eclass", "# v2-edited\n");
    fx.write("repos/ov/eclass/fresh-ec.eclass", ec_v1);

    let fresh_src = "EAPI=8\ninherit fresh-ec\nSLOT=0\n";
    let fresh_md5 = HashAlgo::Md5.hex_digest(fresh_src.as_bytes());
    fx.write("repos/ov/app-misc/fresh/fresh-1.0.ebuild", fresh_src);
    fx.write(
        "repos/ov/metadata/md5-cache/app-misc/fresh-1.0",
        &format!(
            "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n_md5_={fresh_md5}\n_eclasses_=fresh-ec\t{ec_v1_md5}\n"
        ),
    );
    fx.write(
        "repos/ov/app-misc/added/added-1.0.ebuild",
        "EAPI=8\nSLOT=0\n",
    );
    let edited_src = "EAPI=8\nSLOT=0\n# edited\n";
    let edited_md5 = HashAlgo::Md5.hex_digest(edited_src.as_bytes());
    fx.write("repos/ov/app-misc/edited/edited-1.0.ebuild", edited_src);
    fx.write(
        "repos/ov/metadata/md5-cache/app-misc/edited-1.0",
        "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\nDESCRIPTION=STALE\n_md5_=00000000000000000000000000000000\n",
    );
    let ov_dep = format!(
        "var/cache/edb/dep/{}/app-misc/edited-1.0",
        fx.path("repos/ov")
            .to_string_lossy()
            .trim_start_matches('/')
    );
    fx.write(
        &ov_dep,
        &format!("EAPI=8\nSLOT=0\nKEYWORDS=~amd64\nDESCRIPTION=FROM_EDB\n_md5_={edited_md5}\n"),
    );
    fx.write(
        "repos/ov/metadata/md5-cache/app-misc/ghost-1.0",
        "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n",
    );
    let ecstale_src = "EAPI=8\ninherit ov-ec\nSLOT=0\n";
    let ecstale_md5 = HashAlgo::Md5.hex_digest(ecstale_src.as_bytes());
    fx.write("repos/ov/app-misc/ecstale/ecstale-1.0.ebuild", ecstale_src);
    fx.write(
        "repos/ov/metadata/md5-cache/app-misc/ecstale-1.0",
        &format!(
            "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n_md5_={ecstale_md5}\n_eclasses_=ov-ec\t{ec_v1_md5}\n"
        ),
    );

    // 3. Repo with `cache-formats = pms` ignores `metadata/md5-cache`.
    fx.write(
        "repos/pmsonly/metadata/layout.conf",
        "masters = gentoo\ncache-formats = pms\n",
    );
    fx.write(
        "repos/pmsonly/app-misc/pms/pms-1.0.ebuild",
        "EAPI=8\nSLOT=0\n",
    );
    fx.write(
        "repos/pmsonly/metadata/md5-cache/app-misc/pms-1.0",
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\n",
    );

    fx.set_repos_conf(&[
        ("gentoo", "repos/gentoo", Some("volatile = no")),
        ("ov", "repos/ov", Some("priority = 50")),
        ("pmsonly", "repos/pmsonly", Some("priority = 60")),
    ]);

    let cfg = fx.load();
    let idx = load_repos(&cfg).unwrap();

    // `load_repos` is strictly read-only; explicit `warm_repo_cache` snapshots ONLY clean main repo.
    assert!(!fx.path("var/cache/mortis").exists());
    assert_eq!(mortis_store::cache::warm_repo_cache(&cfg).unwrap(), 1);
    let snaps: Vec<_> = fs::read_dir(fx.path("var/cache/mortis"))
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".bin"))
        .collect();
    assert_eq!(snaps.len(), 1, "only clean main repo should snapshot");

    assert!(
        idx.find(&"app-misc/mainpkg-1.0".parse().unwrap(), Some("gentoo"))
            .is_some()
    );
    assert!(
        idx.find(&"app-misc/fresh-1.0".parse().unwrap(), Some("ov"))
            .is_some()
    );
    let edited = idx
        .find(&"app-misc/edited-1.0".parse().unwrap(), Some("ov"))
        .expect("fresh /var/cache/edb/dep must override stale md5-cache");
    assert_eq!(edited.description, "FROM_EDB");
    assert!(
        idx.find(&"app-misc/ghost-1.0".parse().unwrap(), Some("ov"))
            .is_none(),
        "deleted .ebuild ghost entry in md5-cache must not appear"
    );
    assert!(idx.has_uncached(&"app-misc/added".parse().unwrap()));
    assert!(idx.has_uncached(&"app-misc/ecstale".parse().unwrap()));
    assert!(idx.has_uncached(&"app-misc/pms".parse().unwrap()));

    // Targeted `load_repos_for_cpns` & `load_repo_pkgs_for_vdb` follow the exact same rules.
    let targets: HashSet<Cpn> = [
        "app-misc/edited",
        "app-misc/ghost",
        "app-misc/added",
        "app-misc/ecstale",
    ]
    .into_iter()
    .map(|s| s.parse().unwrap())
    .collect();
    let targeted = load_repos_for_cpns(&cfg, &targets).unwrap();
    assert_eq!(targeted.len(), 1);
    assert_eq!(targeted.packages[0].description, "FROM_EDB");
    assert!(targeted.has_uncached(&"app-misc/added".parse().unwrap()));
    assert!(targeted.has_uncached(&"app-misc/ecstale".parse().unwrap()));

    let vdb_q = vec![
        ("app-misc/fresh-1.0".parse().unwrap(), "ov".to_owned()),
        ("app-misc/edited-1.0".parse().unwrap(), "ov".to_owned()),
        ("app-misc/ghost-1.0".parse().unwrap(), "ov".to_owned()),
        ("app-misc/ecstale-1.0".parse().unwrap(), "ov".to_owned()),
    ];
    let vdb_hits = load_repo_pkgs_for_vdb(&cfg, &vdb_q, None);
    assert!(vdb_hits.contains_key(&0));
    assert_eq!(vdb_hits[&1].description, "FROM_EDB");
    assert!(!vdb_hits.contains_key(&2));
    assert!(!vdb_hits.contains_key(&3));

    // Marking `gentoo` `volatile = yes` forces `.ebuild` walk and catches edits immediately.
    fx.write(
        "repos/gentoo/app-misc/mainpkg/mainpkg-1.0.ebuild",
        "EAPI=8\nSLOT=0\n# local edit\n",
    );
    fx.set_repos_conf(&[("gentoo", "repos/gentoo", Some("volatile = yes"))]);
    let vol_cfg = fx.load();
    let vol_idx = load_repos(&vol_cfg).unwrap();
    assert_eq!(vol_idx.len(), 0);
    assert!(vol_idx.has_uncached(&"app-misc/mainpkg".parse().unwrap()));
}

#[test]
fn cfg5_host_env_captures_arbitrary_use_expand_variables() {
    let mut fx = CfgFixture::new("cfg5-env");
    // Simulate process env carrying USE_EXPAND vars missing from the old 34-key list.
    fx.env_overrides
        .insert("INPUT_DEVICES".into(), "libinput".into());
    fx.env_overrides
        .insert("LLVM_TARGETS".into(), "X86 AMDGPU".into());
    fx.env_overrides
        .insert("GRUB_PLATFORMS".into(), "efi-64".into());
    fx.env_overrides
        .insert("CUSTOM_TARGETS".into(), "alpha".into());

    let cfg = fx.load();
    let eval = UseEvaluator::new(&cfg);
    let cpv: Cpv = "app-misc/expand-1.0".parse().unwrap();
    let slot: Slot = "0".parse().unwrap();
    let kw = parse_keywords("amd64").unwrap();
    let iuse = parse_iuse(
        "input_devices_libinput llvm_targets_X86 llvm_targets_AMDGPU grub_platforms_efi-64 custom_targets_alpha",
    )
    .unwrap();
    let eff = eval.eval_use(&eval_meta(&cpv, &slot, Some("gentoo"), &kw, &iuse, ""));
    for want in [
        "input_devices_libinput",
        "llvm_targets_X86",
        "llvm_targets_AMDGPU",
        "grub_platforms_efi-64",
        "custom_targets_alpha",
    ] {
        assert!(eff.enabled.contains(want), "missing {want}");
    }
}

#[test]
fn cfg7_masters_default_empty_direct_only_and_eclass_overrides() {
    let fx = CfgFixture::new("cfg7-masters");
    let gentoo_ec = "# gentoo eclass\n";
    let override_ec = "# overridden eclass\n";
    let override_md5 = HashAlgo::Md5.hex_digest(override_ec.as_bytes());
    let gentoo_md5 = HashAlgo::Md5.hex_digest(gentoo_ec.as_bytes());

    fx.write("repos/gentoo/eclass/shared.eclass", gentoo_ec);
    fx.write("repos/ec-ov/metadata/layout.conf", "masters =\n");
    fx.write("repos/ec-ov/eclass/shared.eclass", override_ec);

    // `ov-unset` omits `masters` -> defaults to `[gentoo]`.
    fx.write(
        "repos/ov-unset/metadata/layout.conf",
        "thin-manifests = true\n",
    );
    // `ov-empty` sets explicit empty `masters =` -> stays `[]`.
    fx.write("repos/ov-empty/metadata/layout.conf", "masters =\n");
    // `ov-ec` overrides `shared.eclass` via `eclass-overrides = ec-ov`.
    fx.write("repos/ov-ec/metadata/layout.conf", "masters = gentoo\n");
    let eb = "EAPI=8\ninherit shared\nSLOT=0\n";
    let eb_md5 = HashAlgo::Md5.hex_digest(eb.as_bytes());
    fx.write("repos/ov-ec/app-misc/ecuser/ecuser-1.0.ebuild", eb);
    let dep_path = format!(
        "var/cache/edb/dep/{}/app-misc/ecuser-1.0",
        fx.path("repos/ov-ec")
            .to_string_lossy()
            .trim_start_matches('/')
    );
    // Cache entry recorded gentoo's hash -> must be invalidated because ec-ov overrides it!
    fx.write(
        &dep_path,
        &format!(
            "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n_md5_={eb_md5}\n_eclasses_=shared\t{gentoo_md5}\n"
        ),
    );

    fx.set_repos_conf(&[
        ("gentoo", "repos/gentoo", None),
        ("ec-ov", "repos/ec-ov", Some("priority = 5")),
        ("ov-unset", "repos/ov-unset", Some("priority = 10")),
        ("ov-empty", "repos/ov-empty", Some("priority = 20")),
        (
            "ov-ec",
            "repos/ov-ec",
            Some("priority = 30\neclass-overrides = ec-ov"),
        ),
    ]);

    let cfg = fx.load();
    assert_eq!(cfg.repo("ov-unset").unwrap().masters, vec!["gentoo"]);
    assert!(cfg.repo("ov-empty").unwrap().masters.is_empty());
    assert_eq!(cfg.repo("ov-ec").unwrap().eclass_overrides, vec!["ec-ov"]);

    let idx_stale = load_repos(&cfg).unwrap();
    assert!(
        idx_stale.has_uncached(&"app-misc/ecuser".parse().unwrap()),
        "eclass-overrides must invalidate cache hashed against gentoo eclass"
    );

    // Updating dep cache to ec-ov's hash makes it fresh.
    fx.write(
        &dep_path,
        &format!(
            "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n_md5_={eb_md5}\n_eclasses_=shared\t{override_md5}\n"
        ),
    );
    let idx_fresh = load_repos(&cfg).unwrap();
    assert!(
        idx_fresh
            .find(&"app-misc/ecuser-1.0".parse().unwrap(), Some("ov-ec"))
            .is_some()
    );
}

#[test]
fn cfg8_profile_only_vars_profile_package_keywords_legacy_keywords_and_env() {
    let mut fx = CfgFixture::new("cfg8-kw");
    fx.write(
        "etc/portage/make.conf",
        "MY_LOCKED=\"from_make_conf\"\nARCH=\"arm64\"\n",
    );
    fx.env_overrides
        .insert("MY_LOCKED".into(), "from_env".into());
    // `<profile>/package.keywords` mutates ebuild KEYWORDS (NOT ACCEPT_KEYWORDS!).
    fx.write(
        "repos/gentoo/profiles/base/package.keywords",
        concat!(
            "app-misc/demoted -amd64 ~amd64\n",
            "app-misc/promoted amd64\n",
        ),
    );
    // Legacy `/etc/portage/package.keywords` loaded before `package.accept_keywords`.
    fx.write(
        "etc/portage/package.keywords",
        "app-misc/legacy-kw ~amd64\n",
    );
    fx.write(
        "etc/portage/package.accept_keywords",
        "app-misc/legacy-kw -~amd64\napp-misc/legacy-kept ~amd64\n",
    );
    // Keep one legacy-only entry in `/etc/portage/package.keywords`.
    fx.write(
        "etc/portage/package.keywords",
        "app-misc/legacy-kw ~amd64\napp-misc/legacy-only ~amd64\n",
    );

    let cfg = fx.load();
    assert_eq!(cfg.var("MY_LOCKED"), Some("from_profile"));
    assert_eq!(cfg.var("ARCH"), Some("amd64"));
    assert!(!cfg.make_conf.contains_key("MY_LOCKED"));
    assert!(!cfg.env_overrides.contains_key("MY_LOCKED"));

    let eval = UseEvaluator::new(&cfg);
    let slot: Slot = "0".parse().unwrap();
    let kw_stable = parse_keywords("amd64").unwrap();
    let kw_testing = parse_keywords("~amd64").unwrap();

    // `app-misc/demoted` had KEYWORDS="amd64" demoted to "~amd64" by `<profile>/package.keywords`.
    let demoted: Cpv = "app-misc/demoted-1.0".parse().unwrap();
    let demoted_meta = eval_meta(&demoted, &slot, Some("gentoo"), &kw_stable, &[], "");
    assert!(eval.check_keywords(&demoted_meta).is_err());
    assert!(!eval.is_stable(&demoted_meta));
    assert_eq!(eval.keyword_status(&demoted_meta), KeywordStatus::Testing);

    // `app-misc/promoted` had empty KEYWORDS promoted to "amd64" by `<profile>/package.keywords`.
    let promoted: Cpv = "app-misc/promoted-1.0".parse().unwrap();
    let promoted_meta = eval_meta(&promoted, &slot, Some("gentoo"), &[], &[], "");
    assert!(eval.check_keywords(&promoted_meta).is_ok());
    assert!(eval.is_stable(&promoted_meta));

    // Legacy `/etc/portage/package.keywords` accepted `legacy-only`, while
    // `package.accept_keywords` overrode `legacy-kw`.
    let legacy_only: Cpv = "app-misc/legacy-only-1.0".parse().unwrap();
    assert!(
        eval.check_keywords(&eval_meta(
            &legacy_only,
            &slot,
            Some("gentoo"),
            &kw_testing,
            &[],
            ""
        ))
        .is_ok()
    );
    let legacy_kw: Cpv = "app-misc/legacy-kw-1.0".parse().unwrap();
    assert!(
        eval.check_keywords(&eval_meta(
            &legacy_kw,
            &slot,
            Some("gentoo"),
            &kw_testing,
            &[],
            ""
        ))
        .is_err()
    );

    // Process env `ACCEPT_KEYWORDS="-~amd64"` overrides `package.accept_keywords`.
    fx.env_overrides
        .insert("ACCEPT_KEYWORDS".into(), "-~amd64".into());
    let eval_env = UseEvaluator::new(&fx.load());
    let kept: Cpv = "app-misc/legacy-kept-1.0".parse().unwrap();
    assert!(
        eval_env
            .check_keywords(&eval_meta(
                &kept,
                &slot,
                Some("gentoo"),
                &kw_testing,
                &[],
                ""
            ))
            .is_err()
    );
}

#[test]
fn cfg9_repo_make_defaults_user_license_groups_and_profile_package_license() {
    let fx = CfgFixture::new("cfg9-repo-lic");
    fx.write(
        "repos/gentoo/metadata/layout.conf",
        "masters =\nprofile-formats = portage-2 profile-license\n",
    );
    fx.write("repos/ov/metadata/layout.conf", "masters = gentoo\n");
    fx.write(
        "repos/ov/profiles/make.defaults",
        "USE=\"repo_default_flag\"\nVIDEO_CARDS=\"amdgpu\"\n",
    );
    fx.write(
        "repos/gentoo/profiles/base/package.license",
        "app-misc/prof-lic-ok NVIDIA\n",
    );
    fx.write("etc/portage/license_groups", "MYCUSTOM Proprietary-Z\n");
    fx.write("etc/portage/make.conf", "ACCEPT_LICENSE=\"-* @MYCUSTOM\"\n");
    fx.set_repos_conf(&[
        ("gentoo", "repos/gentoo", None),
        ("ov", "repos/ov", Some("priority = 10")),
    ]);

    let cfg = fx.load();
    let eval = UseEvaluator::new(&cfg);
    let slot: Slot = "0".parse().unwrap();
    let kw = parse_keywords("amd64").unwrap();
    let iuse = parse_iuse("repo_default_flag video_cards_amdgpu").unwrap();

    // `<repo>/profiles/make.defaults` applies to ::ov packages, not ::gentoo packages.
    let cpv: Cpv = "app-misc/demo-1.0".parse().unwrap();
    let eff_ov = eval.eval_use(&eval_meta(&cpv, &slot, Some("ov"), &kw, &iuse, ""));
    assert!(eff_ov.enabled.contains("repo_default_flag"));
    assert!(eff_ov.enabled.contains("video_cards_amdgpu"));
    let eff_g = eval.eval_use(&eval_meta(&cpv, &slot, Some("gentoo"), &kw, &iuse, ""));
    assert!(!eff_g.enabled.contains("repo_default_flag"));

    // `/etc/portage/license_groups` `@MYCUSTOM` accepted; `<profile>/package.license` accepted.
    assert!(
        eval.check_license(
            &eval_meta(&cpv, &slot, Some("gentoo"), &kw, &[], "Proprietary-Z"),
            &BTreeSet::new()
        )
        .is_ok()
    );
    let prof_lic: Cpv = "app-misc/prof-lic-ok-1.0".parse().unwrap();
    assert!(
        eval.check_license(
            &eval_meta(&prof_lic, &slot, Some("gentoo"), &kw, &[], "NVIDIA"),
            &BTreeSet::new()
        )
        .is_ok()
    );

    // Without `profile-license` in `layout.conf`, `<profile>/package.license` is ignored.
    fx.write("repos/gentoo/metadata/layout.conf", "masters =\n");
    let eval_no_pl = UseEvaluator::new(&fx.load());
    assert!(
        eval_no_pl
            .check_license(
                &eval_meta(&prof_lic, &slot, Some("gentoo"), &kw, &[], "NVIDIA"),
                &BTreeSet::new()
            )
            .is_err()
    );
}

#[test]
fn cfg12_repos_conf_eprefix_rsync_extra_opts_repo_name_and_aliases() {
    let mut fx = CfgFixture::new("cfg12-repos");
    fx.env_overrides.insert("EPREFIX".into(), "/opt/pfx".into());
    fx.write(
        "opt/pfx/repos/prefixed/metadata/layout.conf",
        "masters =\nrepo-name = canonical-main\naliases = section-name gentoo-alias\n",
    );
    fx.write("opt/pfx/repos/prefixed/profiles/base/eapi", "8\n");
    fx.write(
        "opt/pfx/repos/prefixed/profiles/base/make.defaults",
        "ARCH=\"amd64\"\n",
    );
    fx.write(
        "repos/ov/metadata/layout.conf",
        "masters = gentoo-alias\nprofile-formats = portage-2\n",
    );
    fx.write("repos/ov/profiles/child/parent", "gentoo-alias:base\n");
    fx.set_profile("repos/ov/profiles/child");
    fx.write(
        "usr/share/portage/config/make.globals",
        "ACCEPT_LICENSE=\"* -@EULA\"\nPORTAGE_RSYNC_EXTRA_OPTS=\"--timeout=10\"\n",
    );
    fx.write(
        "etc/portage/make.conf",
        "PORTAGE_RSYNC_EXTRA_OPTS=\"--timeout=45 '--exclude=/keep'\"\n",
    );
    fx.write(
        "etc/portage/repos.conf",
        &format!(
            concat!(
                "[DEFAULT]\n",
                "main-repo = gentoo-alias\n",
                "[section-name]\n",
                "location = {root}%(EPREFIX)s/repos/prefixed\n",
                "[ov]\n",
                "location = {ov}\n",
                "priority = 50\n",
                "sync-rsync-extra-opts = --bwlimit=100\n",
            ),
            root = fx.tmp.0.display(),
            ov = fx.path("repos/ov").display(),
        ),
    );

    let cfg = fx.load();
    assert_eq!(cfg.main_repo, "canonical-main");
    let main = cfg.repo("canonical-main").expect("canonical repo found");
    assert_eq!(main.location, fx.path("opt/pfx/repos/prefixed"));
    assert_eq!(main.priority, -1000);
    assert!(cfg.repo("gentoo-alias").is_some(), "alias lookup works");
    assert_eq!(
        main.sync_rsync_extra_opts,
        vec!["--timeout=45", "--exclude=/keep"]
    );

    let ov = cfg.repo("ov").unwrap();
    assert_eq!(ov.masters, vec!["canonical-main"]);
    assert_eq!(ov.sync_rsync_extra_opts, vec!["--bwlimit=100"]);
    assert_eq!(cfg.profiles.len(), 2, "alias-qualified parent resolved");

    let (sync_main, sync_repos, _) = load_sync_repos(&LoadOptions {
        config_root: fx.tmp.0.clone(),
        root: fx.tmp.0.clone(),
        env_overrides: fx.env_overrides.clone(),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(sync_main, "canonical-main");
    assert_eq!(
        sync_repos
            .iter()
            .find(|r| r.name == "canonical-main")
            .unwrap()
            .sync_rsync_extra_opts,
        vec!["--timeout=45", "--exclude=/keep"]
    );
}

#[test]
fn cfg13_portage_hydrator_handles_repo_override_via_portage_repositories() {
    let has_portage = Command::new("python3")
        .args(["-c", "import portage"])
        .status()
        .is_ok_and(|s| s.success());
    if !has_portage {
        return;
    }

    let fx = CfgFixture::new("cfg13-hydrate");
    // Override `gentoo` to a synthetic temp repo with a custom eclass, and hydrate
    // an overlay ebuild inheriting that eclass. Previously `PORTDIR_OVERLAY` could
    // not shadow an existing repo name or honor `PORTAGE_REPOSITORIES`.
    fx.write("repos/override-gentoo/profiles/repo_name", "gentoo\n");
    fx.write(
        "repos/override-gentoo/metadata/layout.conf",
        "masters =\nthin-manifests = true\n",
    );
    fx.write(
        "repos/override-gentoo/eclass/override-sentinel.eclass",
        "DESCRIPTION=\"Hydrated from overridden master\"\n",
    );

    fx.write("repos/custom-ov/profiles/repo_name", "custom-ov\n");
    fx.write(
        "repos/custom-ov/metadata/layout.conf",
        "masters = gentoo\nthin-manifests = true\n",
    );
    fx.write(
        "repos/custom-ov/app-misc/ov-pkg/ov-pkg-1.0.ebuild",
        "EAPI=8\ninherit override-sentinel\nSLOT=0\nKEYWORDS=\"~amd64\"\n",
    );

    let repos_ini = format!(
        "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n[custom-ov]\nlocation = {}\n",
        fx.path("repos/gentoo").display(),
        fx.path("repos/custom-ov").display(),
    );
    let mut fx = fx;
    fx.env_overrides
        .insert("PORTAGE_REPOSITORIES".into(), repos_ini);
    fx.repo_overrides
        .push(("gentoo".into(), fx.path("repos/override-gentoo")));

    let cfg = fx.load();
    let mut idx = load_repos(&cfg).unwrap();
    let pending = idx.take_uncached(&["app-misc/ov-pkg".parse().unwrap()]);
    assert_eq!(pending.len(), 1);

    let out = PortageHydrator.hydrate(&cfg, &pending).unwrap();
    assert_eq!(out.packages.len(), 1, "warnings: {:?}", out.warnings);
    assert_eq!(
        out.packages[0].description,
        "Hydrated from overridden master"
    );
}

#[test]
fn cfg14_env_files_expand_pre_env_overrides_and_strip_profile_only_vars() {
    let mut fx = CfgFixture::new("cfg14-env-files");
    fx.write(
        "etc/portage/make.conf",
        "MY_BASE=\"from_conf\"\nUSE=\"from_conf_use\"\n",
    );
    fx.write(
        "etc/portage/env/custom.conf",
        concat!(
            "CAPTURED=\"${MY_BASE}\"\n",
            "USE=\"${USE} from_env_file\"\n",
            "MY_LOCKED=\"hacked\"\n",
            "PF=\"spoofed\"\n",
        ),
    );
    fx.env_overrides
        .insert("MY_BASE".into(), "from_proc_env".into());
    fx.env_overrides
        .insert("USE".into(), "-* from_proc_use".into());

    let cfg = fx.load();
    let env_map = &cfg.env_files["custom.conf"];
    assert_eq!(env_map["CAPTURED"], "from_conf");
    assert_eq!(env_map["USE"], "from_conf_use from_env_file");
    assert!(!env_map.contains_key("MY_LOCKED"));
    assert!(!env_map.contains_key("PF"));
}

#[test]
fn cfg15_symlink_cycle_guard_and_sets_conf_static_file_set_in_world_sets() {
    let fx = CfgFixture::new("cfg15-sets-cycles");
    fx.write("etc/portage/package.use/00-real", "app-misc/a foo\n");
    symlink(
        fx.path("etc/portage/package.use"),
        fx.path("etc/portage/package.use/loop"),
    )
    .unwrap();

    fx.write(
        "etc/portage/custom-set.list",
        "app-misc/from-static-set\n@repo-static\n",
    );
    fx.write("repos/gentoo/sets/extra", "app-misc/from-repo-static\n");
    fx.write(
        "etc/portage/sets.conf",
        concat!(
            "[my-static]\n",
            "class = portage.sets.files.StaticFileSet\n",
            "filename = %(PORTAGE_CONFIGROOT)setc/portage/custom-set.list\n\n",
            "[repo-static]\n",
            "class = portage.sets.files.StaticFileSet\n",
            "filename = ${repository:gentoo}/sets/extra\n",
        ),
    );
    fx.write("var/lib/portage/world_sets", "@my-static\n");

    let cfg = fx.load();
    assert_eq!(cfg.user_package_use.len(), 1);
    assert_eq!(
        cfg.sets.world_sets_atoms,
        vec!["app-misc/from-static-set", "app-misc/from-repo-static"]
    );
    assert_eq!(
        cfg.sets.selected,
        vec!["app-misc/from-static-set", "app-misc/from-repo-static"]
    );
}
