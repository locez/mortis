//! Round 2 regression tests for:
//! - `AU-1`: full Portage 3.0.83 `--autounmask*` policy enforcement (`enabled`,
//!   `keep_masks`, `keep_keywords`, `allow_use`, `allow_license`,
//!   `unrestricted_atoms`, explicit `binpkg_respect_use=y`)
//! - `AU-2`: Gentoo Prefix `host_arch_from_config` (`ARCH="amd64"` +
//!   `ACCEPT_KEYWORDS="amd64-linux"` -> `~amd64-linux` instead of `**`)
//! - `PROP-1`: `SolverConfig.env_overrides` (`ACCEPT_PROPERTIES` / `ACCEPT_RESTRICT`)
//!   overriding `make.conf` and host env.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::sync::atomic::{AtomicU64, Ordering};

use common::{EcoBuilder, req};
use mortis_plan::{AutounmaskPolicy, ConfigChange, ResolveRequest, ResolveStatus};
use mortis_solver::{Engine, SolverConfig};

static TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn fresh_tempdir(tag: &str) -> std::path::PathBuf {
    let id = TEMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "mortis-solver-round2-{tag}-{}-{id}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn req_with_policy(targets: &[&str], policy: AutounmaskPolicy) -> ResolveRequest {
    ResolveRequest {
        autounmask: policy,
        ..req(targets)
    }
}

#[test]
fn au1_keep_masks_keep_keywords_use_and_disabled_guards_enforce_portage_matrix() {
    let mut eco = EcoBuilder::new();
    eco.make_use("foo bar");
    eco.config
        .user_package_mask
        .push("=app-misc/masked-1.0".into());
    eco.config
        .user_package_mask
        .push("=app-misc/both-1.0".into());
    eco.repo("app-misc/masked-1.0").keywords("amd64");
    eco.repo("app-misc/live-9999").keywords("");
    eco.repo("app-misc/testing-1.0").keywords("~amd64");
    eco.repo("app-misc/both-1.0").keywords("~amd64");
    eco.repo("dev-libs/dep-1.0").iuse("feat");
    eco.repo("app-misc/needuse-1.0")
        .rdepend("dev-libs/dep[feat]");
    eco.repo("app-misc/requse-1.0")
        .iuse("foo bar")
        .required_use("^^ ( foo bar )");
    eco.repo("app-misc/eula-1.0").license("Proprietary-EULA");
    eco.repo("app-misc/multi-9999").keywords("");
    eco.repo("app-misc/multi-1.0").keywords("~amd64");
    eco.repo("app-misc/anyof-use-1.0")
        .rdepend("|| ( app-misc/needuse app-misc/testing )");
    let data = eco.build();

    // 1. Gentoo's recommended safety guard combo:
    //    `--autounmask-keep-masks=y --autounmask-keep-keywords=y --autounmask-use=n`
    //    must propose ZERO changes on masked, live (**), testing (~amd64), USE-dep, and REQUIRED_USE.
    let all_guards = AutounmaskPolicy {
        keep_masks: Some(true),
        keep_keywords: Some(true),
        allow_use: Some(false),
        ..Default::default()
    };
    for target in [
        "app-misc/masked",
        "app-misc/live",
        "app-misc/testing",
        "app-misc/needuse",
        "app-misc/requse",
    ] {
        let c = Engine::resolve_loaded(&data, &req_with_policy(&[target], all_guards))
            .conflict
            .unwrap();
        assert!(
            !c.is_purely_fixable(),
            "{target} must not be auto-fixable under safety guards: {c:?}"
        );
        assert!(
            c.config_changes.is_empty(),
            "{target} must propose 0 changes under safety guards: {:?}",
            c.config_changes
        );
    }

    // 2. `--autounmask-keep-masks=y` alone blocks BOTH `package.unmask` AND `**`
    //    missing/live keywords (Portage `depgraph.py:7517-7520,11179-11181`), while
    //    still permitting `~amd64` unstable keywords and preferring `1.0` over `9999`.
    let keep_masks = AutounmaskPolicy {
        keep_masks: Some(true),
        ..Default::default()
    };
    for blocked in ["app-misc/masked", "app-misc/live", "app-misc/both"] {
        let c = Engine::resolve_loaded(&data, &req_with_policy(&[blocked], keep_masks))
            .conflict
            .unwrap();
        assert!(
            !c.is_purely_fixable(),
            "keep_masks must block {blocked}: {c:?}"
        );
        assert!(
            !c.config_changes
                .iter()
                .any(|ch| matches!(ch, ConfigChange::Unmask { .. })
                    || matches!(ch, ConfigChange::Keyword { keyword, .. } if keyword == "**")),
            "keep_masks leaked unmask/** for {blocked}: {:?}",
            c.config_changes
        );
    }
    let testing_ok =
        Engine::resolve_loaded(&data, &req_with_policy(&["app-misc/testing"], keep_masks))
            .conflict
            .unwrap();
    assert!(testing_ok.is_purely_fixable(), "{testing_ok:?}");
    assert_eq!(
        testing_ok.config_changes,
        vec![ConfigChange::Keyword {
            atom: "=app-misc/testing-1.0".into(),
            keyword: "~amd64".into(),
            reason: Some("accept ~amd64 keyword".into()),
        }]
    );
    let multi_pick =
        Engine::resolve_loaded(&data, &req_with_policy(&["app-misc/multi"], keep_masks))
            .conflict
            .unwrap();
    assert!(multi_pick.is_purely_fixable(), "{multi_pick:?}");
    assert_eq!(
        multi_pick.config_changes,
        vec![ConfigChange::Keyword {
            atom: "=app-misc/multi-1.0".into(),
            keyword: "~amd64".into(),
            reason: Some("accept ~amd64 keyword".into()),
        }]
    );

    // 3. `--autounmask-keep-keywords=y` alone blocks BOTH `~amd64` and `**`,
    //    while still permitting `package.unmask` on stable masked packages.
    let keep_kw = AutounmaskPolicy {
        keep_keywords: Some(true),
        ..Default::default()
    };
    for blocked in ["app-misc/testing", "app-misc/live", "app-misc/both"] {
        let c = Engine::resolve_loaded(&data, &req_with_policy(&[blocked], keep_kw))
            .conflict
            .unwrap();
        assert!(
            !c.is_purely_fixable(),
            "keep_keywords must block {blocked}: {c:?}"
        );
        assert!(
            !c.config_changes
                .iter()
                .any(|ch| matches!(ch, ConfigChange::Keyword { .. })),
            "keep_keywords leaked keyword for {blocked}: {:?}",
            c.config_changes
        );
    }
    let mask_ok = Engine::resolve_loaded(&data, &req_with_policy(&["app-misc/masked"], keep_kw))
        .conflict
        .unwrap();
    assert!(mask_ok.is_purely_fixable(), "{mask_ok:?}");
    assert_eq!(mask_ok.config_changes.len(), 1);
    assert!(matches!(
        &mask_ok.config_changes[0],
        ConfigChange::Unmask { atom, .. } if atom == "=app-misc/masked-1.0"
    ));

    // 4. `--autounmask-use=n` blocks USE-dep and post-selection REQUIRED_USE,
    //    while allowing disjunctive `|| ( needuse testing )` to pick `testing`.
    let no_use = AutounmaskPolicy {
        allow_use: Some(false),
        ..Default::default()
    };
    for blocked in ["app-misc/needuse", "app-misc/requse"] {
        let c = Engine::resolve_loaded(&data, &req_with_policy(&[blocked], no_use))
            .conflict
            .unwrap();
        assert!(
            !c.is_purely_fixable(),
            "allow_use=false must block {blocked}: {c:?}"
        );
        assert!(c.config_changes.is_empty(), "{:?}", c.config_changes);
    }
    let anyof_ok = Engine::resolve_loaded(&data, &req_with_policy(&["app-misc/anyof-use"], no_use))
        .conflict
        .unwrap();
    assert!(anyof_ok.is_purely_fixable(), "{anyof_ok:?}");
    assert_eq!(
        anyof_ok.config_changes,
        vec![ConfigChange::Keyword {
            atom: "=app-misc/testing-1.0".into(),
            keyword: "~amd64".into(),
            reason: Some("accept ~amd64 keyword".into()),
        }]
    );

    // 5. `--autounmask=n` disables ALL autounmask changes across every category.
    let disabled = AutounmaskPolicy {
        enabled: Some(false),
        ..Default::default()
    };
    for target in [
        "app-misc/masked",
        "app-misc/testing",
        "app-misc/eula",
        "app-misc/needuse",
        "app-misc/requse",
    ] {
        let c = Engine::resolve_loaded(&data, &req_with_policy(&[target], disabled))
            .conflict
            .unwrap();
        assert!(
            !c.is_purely_fixable(),
            "--autounmask=n must block {target}: {c:?}"
        );
        assert!(
            c.config_changes.is_empty(),
            "{target}: {:?}",
            c.config_changes
        );
    }

    // 6. Explicit `--binpkg-respect-use=y` disables USE autounmask (Portage
    //    `create_depgraph_params.py:64-68`).
    let mut respect_use_req = req(&["app-misc/needuse"]);
    respect_use_req.binpkg.binpkg_respect_use = Some(true);
    let c_bru = Engine::resolve_loaded(&data, &respect_use_req)
        .conflict
        .unwrap();
    assert!(!c_bru.is_purely_fixable(), "{c_bru:?}");
    assert!(
        c_bru.config_changes.is_empty(),
        "{:?}",
        c_bru.config_changes
    );
}

#[test]
fn au1_unrestricted_atoms_emits_ge_latest_and_slot_atoms_matching_portage() {
    let mut eco = EcoBuilder::new();
    // Latest overall in single slot: foo-2.0 > foo-1.0 -> `>=app-misc/foo-2.0`.
    eco.repo("app-misc/foo-1.0").keywords("amd64");
    eco.repo("app-misc/foo-2.0").keywords("~amd64");
    // Latest in slot 1 (while slot 2 has higher 2.0) -> `>=app-misc/bar-1.5:1`.
    eco.repo("app-misc/bar-1.5").slot("1").keywords("~amd64");
    eco.repo("app-misc/bar-2.0").slot("2").keywords("amd64");
    // Older version in same slot -> stays exact `=app-misc/baz-1.0`.
    eco.repo("app-misc/baz-1.0").keywords("~amd64");
    eco.repo("app-misc/baz-2.0").keywords("~amd64");
    // USE fix with check_visibility=true (Portage bug #536392):
    // dep-1.0 is latest *visible* because dep-2.0 is ~amd64 -> `>=dev-libs/dep-1.0 feat`.
    eco.repo("dev-libs/dep-1.0").keywords("amd64").iuse("feat");
    eco.repo("dev-libs/dep-2.0").keywords("~amd64").iuse("feat");
    eco.repo("app-misc/consumer-1.0")
        .rdepend("dev-libs/dep[feat]");
    let data = eco.build();

    let unres = AutounmaskPolicy {
        unrestricted_atoms: Some(true),
        ..Default::default()
    };

    let c_latest = Engine::resolve_loaded(&data, &req_with_policy(&[">=app-misc/foo-2.0"], unres))
        .conflict
        .unwrap();
    assert_eq!(c_latest.config_changes[0].atom(), ">=app-misc/foo-2.0");

    let c_slot = Engine::resolve_loaded(&data, &req_with_policy(&["app-misc/bar:1"], unres))
        .conflict
        .unwrap();
    assert_eq!(c_slot.config_changes[0].atom(), ">=app-misc/bar-1.5:1");

    let c_older = Engine::resolve_loaded(&data, &req_with_policy(&["=app-misc/baz-1.0"], unres))
        .conflict
        .unwrap();
    assert_eq!(c_older.config_changes[0].atom(), "=app-misc/baz-1.0");

    let c_use = Engine::resolve_loaded(&data, &req_with_policy(&["app-misc/consumer"], unres))
        .conflict
        .unwrap();
    assert_eq!(
        c_use.config_changes,
        vec![ConfigChange::Use {
            atom: ">=dev-libs/dep-1.0".into(),
            flags: vec!["feat".into()],
            reason: Some("required by dev-libs/dep[feat]".into()),
        }]
    );
}

#[test]
fn au2_prefix_host_arch_proposes_tilde_prefix_arch_instead_of_double_star() {
    // 1. Gentoo Prefix: ARCH="amd64", ACCEPT_KEYWORDS="amd64-linux"
    //    ebuild KEYWORDS="~amd64-linux" -> MUST propose `~amd64-linux`, NOT `**`!
    let mut eco = EcoBuilder::new();
    eco.config.vars.insert("ARCH".into(), "amd64".into());
    eco.config
        .vars
        .insert("ACCEPT_KEYWORDS".into(), "amd64-linux".into());
    eco.repo("app-misc/pref-1.0").keywords("~amd64-linux");

    let c = Engine::resolve_loaded(&eco.build(), &req(&["app-misc/pref"]))
        .conflict
        .unwrap();
    assert!(c.is_purely_fixable(), "{c:?}");
    assert_eq!(
        c.config_changes,
        vec![ConfigChange::Keyword {
            atom: "=app-misc/pref-1.0".into(),
            keyword: "~amd64-linux".into(),
            reason: Some("accept ~amd64-linux keyword".into()),
        }]
    );

    // 2. When ARCH IS present in multi-token ACCEPT_KEYWORDS (`~arm64 amd64`),
    //    keep ARCH (`amd64`) rather than taking the first token (`arm64`).
    let mut eco_multi = EcoBuilder::new();
    eco_multi.config.vars.insert("ARCH".into(), "amd64".into());
    eco_multi
        .config
        .vars
        .insert("ACCEPT_KEYWORDS".into(), "~arm64 amd64".into());
    eco_multi.repo("app-misc/norm-1.0").keywords("~amd64");
    let c_multi = Engine::resolve_loaded(&eco_multi.build(), &req(&["app-misc/norm"]))
        .conflict
        .unwrap();
    assert_eq!(
        c_multi.config_changes,
        vec![ConfigChange::Keyword {
            atom: "=app-misc/norm-1.0".into(),
            keyword: "~amd64".into(),
            reason: Some("accept ~amd64 keyword".into()),
        }]
    );

    // 3. When ACCEPT_KEYWORDS has no concrete arch token (e.g. empty), fall back to ARCH.
    let mut eco_empty = EcoBuilder::new();
    eco_empty.config.vars.insert("ARCH".into(), "amd64".into());
    eco_empty
        .config
        .vars
        .insert("ACCEPT_KEYWORDS".into(), "".into());
    eco_empty.repo("app-misc/emp-1.0").keywords("~amd64");
    let c_empty = Engine::resolve_loaded(&eco_empty.build(), &req(&["app-misc/emp"]))
        .conflict
        .unwrap();
    assert_eq!(
        c_empty.config_changes,
        vec![ConfigChange::Keyword {
            atom: "=app-misc/emp-1.0".into(),
            keyword: "~amd64".into(),
            reason: Some("accept ~amd64 keyword".into()),
        }]
    );
}

#[test]
fn prop1_solver_config_env_overrides_control_accept_properties_and_restrict() {
    let dir = fresh_tempdir("prop1");
    let etc = dir.join("etc/portage");
    let repo = dir.join("var/db/repos/gentoo");
    let prof = repo.join("profiles/default");
    fs::create_dir_all(&etc).unwrap();
    fs::create_dir_all(&prof).unwrap();
    fs::create_dir_all(repo.join("metadata/md5-cache/app-misc")).unwrap();
    fs::create_dir_all(dir.join("var/db/pkg")).unwrap();
    fs::write(prof.join("eapi"), "8\n").unwrap();
    fs::write(
        prof.join("make.defaults"),
        "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(&prof, etc.join("make.profile")).unwrap();
    fs::write(
        etc.join("repos.conf"),
        format!(
            "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n",
            repo.display()
        ),
    )
    .unwrap();
    fs::write(
        etc.join("make.conf"),
        "ACCEPT_LICENSE=\"*\"\nACCEPT_PROPERTIES=\"*\"\nACCEPT_RESTRICT=\"*\"\n",
    )
    .unwrap();
    fs::write(
        repo.join("metadata/md5-cache/app-misc/inter-1.0"),
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nLICENSE=MIT\nPROPERTIES=interactive\n",
    )
    .unwrap();
    fs::write(
        repo.join("metadata/md5-cache/app-misc/manual-1.0"),
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nLICENSE=MIT\nRESTRICT=fetch\n",
    )
    .unwrap();

    let base_cfg = SolverConfig {
        config_root: dir.clone(),
        root: dir.clone(),
        ..Default::default()
    };
    let (data_ok, _) = Engine::new(base_cfg.clone())
        .with_host_env(false)
        .load_data()
        .unwrap();
    assert_eq!(
        Engine::resolve_loaded(&data_ok, &req(&["app-misc/inter"])).status,
        ResolveStatus::Resolved
    );
    assert_eq!(
        Engine::resolve_loaded(&data_ok, &req(&["app-misc/manual"])).status,
        ResolveStatus::Resolved
    );

    let mut env_overrides = BTreeMap::new();
    env_overrides.insert("ACCEPT_PROPERTIES".into(), "-interactive".into());
    env_overrides.insert("ACCEPT_RESTRICT".into(), "-fetch".into());
    let override_cfg = SolverConfig {
        env_overrides,
        ..base_cfg
    };
    let (data_masked, _) = Engine::new(override_cfg)
        .with_host_env(false)
        .load_data()
        .unwrap();
    assert_eq!(
        Engine::resolve_loaded(&data_masked, &req(&["app-misc/inter"])).status,
        ResolveStatus::Unsat
    );
    assert_eq!(
        Engine::resolve_loaded(&data_masked, &req(&["app-misc/manual"])).status,
        ResolveStatus::Unsat
    );

    let _ = fs::remove_dir_all(&dir);
}
