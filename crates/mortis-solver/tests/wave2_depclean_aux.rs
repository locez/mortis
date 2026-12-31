//! Wave 2 depclean, conflict, fetch-bridge, sets, visibility, and updates
//! regression tests covering D-09, D-10, D-11, D-12, D-16, D-18, D-19, D-21,
//! P-06, P-07, and P-12.

mod common;

use std::fs;

use common::{EcoBuilder, TempFsRoot, configured_set, cpvs, req, write_file};
use mortis_plan::{ActionKind, ConflictReason, DepcleanRequest, ResolveStatus};
use mortis_solver::{DepsTreeOptions, Engine, FetchPlanner, deps_tree, why, why_all};
use mortis_store::config::{RepoConfig, RepoUpdates, UpdateEntry};

#[test]
fn d09_dynamic_deps_rewrites_unbound_slot_op_in_place_and_keeps_unmatched_bound() {
    let tmp = TempFsRoot::new("d09");
    let repo_dir = tmp.path().join("gentoo");
    // Live repo ebuild has unbound `dev-libs/foo:=` and dropped `dev-libs/removed:=`.
    write_file(
        &repo_dir.join("metadata/md5-cache/app-misc/app-1.0"),
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nLICENSE=MIT\nRDEPEND=dev-libs/foo:=\n",
    );

    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("gentoo", repo_dir, -1000);
    eco.vdb("app-misc/app-1.0")
        .rdepend("dev-libs/foo:1/1.2= dev-libs/removed:0/5=");
    eco.vdb("dev-libs/foo-1.2").slot("1/1.2");
    eco.vdb("dev-libs/foo-2.0").slot("2/2.0");
    eco.vdb("dev-libs/removed-5.0").slot("0/5");
    eco.world(&["app-misc/app"]);
    let data = eco.build();

    let plan = Engine::depclean_loaded(
        &data.config,
        &data.vdb,
        &DepcleanRequest {
            dynamic_deps: true,
            ..Default::default()
        },
    )
    .unwrap();
    let removed: Vec<&str> = plan.remove.iter().map(|e| e.cpv.as_str()).collect();
    // `dev-libs/foo:=` must be rewritten in place to `dev-libs/foo:1/1.2=` so
    // orphan `foo:2` IS removed, while `foo:1` and unmatched bound `removed:0/5=` stay kept!
    assert_eq!(removed, ["dev-libs/foo-2.0"]);
}

#[test]
fn d10_and_d21_private_bundled_so_cannot_mask_missing_system_lib_and_why_explains_it() {
    let tmp = TempFsRoot::new("d10");
    let root = tmp.path();
    fs::create_dir_all(root.join("usr/lib64/firefox")).unwrap();

    // Kept curl binary needs libssl.so.3 (default system search path /usr/lib64).
    // NEEDED.ELF.2 fields: arch;filename;soname;rpath;needed;multilib_category
    tmp.write(
        "var/db/pkg/net-misc/curl-1.0/NEEDED.ELF.2",
        "ELF 64-bit LSB pie executable, x86-64;/usr/bin/curl;;;libssl.so.3;x86_64\n",
    );
    // Kept firefox bundles a PRIVATE /usr/lib64/firefox/libssl.so.3 (NOT on curl's search path).
    tmp.write(
        "var/db/pkg/www-client/firefox-1.0/NEEDED.ELF.2",
        "ELF 64-bit LSB shared object, x86-64;/usr/lib64/firefox/libssl.so.3;libssl.so.3;;;x86_64\n",
    );
    // Orphan openssl provides the real system /usr/lib64/libssl.so.3.
    tmp.write(
        "var/db/pkg/dev-libs/openssl-3.0/NEEDED.ELF.2",
        "ELF 64-bit LSB shared object, x86-64;/usr/lib64/libssl.so.3;libssl.so.3;;;x86_64\n",
    );

    let mut eco = EcoBuilder::new();
    eco.config.root = root.to_path_buf();
    eco.vdb("net-misc/curl-1.0");
    eco.vdb("www-client/firefox-1.0");
    eco.vdb("dev-libs/openssl-3.0");
    eco.world(&["net-misc/curl", "www-client/firefox"]);
    let data = eco.build();

    let dc = Engine::depclean_loaded(&data.config, &data.vdb, &DepcleanRequest::default()).unwrap();
    assert!(
        dc.remove.is_empty(),
        "system /usr/lib64/libssl.so.3 must be protected despite private firefox copy: {:?}",
        dc.remove
    );

    // D-21: `why` also surfaces the `needed-elf:<abi>:libssl.so.3` retention chain!
    let report = why(&data.config, &data.vdb, "dev-libs/openssl").unwrap();
    assert!(report.targets[0].protected);
    assert!(
        report.targets[0].chains.iter().any(|c| c
            .nodes
            .iter()
            .any(|n| n.cpv == "net-misc/curl-1.0"
                && n.atom.starts_with("needed-elf:")
                && n.atom.ends_with(":libssl.so.3"))),
        "expected needed-elf:*:libssl.so.3 chain in why report: {:?}",
        report.targets[0].chains
    );
}

#[test]
fn d11_merged_autounmask_use_rechecks_required_use_and_license() {
    // Part A: Two parents independently require [a] and [b] on a package with REQUIRED_USE="?? ( a b )".
    let mut eco_req = EcoBuilder::new();
    eco_req
        .repo("dev-libs/x-1.0")
        .iuse("a b")
        .required_use("?? ( a b )");
    eco_req.repo("app-misc/p1-1.0").rdepend("dev-libs/x[a]");
    eco_req.repo("app-misc/p2-1.0").rdepend("dev-libs/x[b]");
    let plan_req = Engine::resolve_loaded(&eco_req.build(), &req(&["app-misc/p1", "app-misc/p2"]));
    assert_eq!(plan_req.status, ResolveStatus::Unsat);
    let creq = plan_req.conflict.as_ref().unwrap();
    assert!(
        creq.config_changes.is_empty(),
        "merged USE violating REQUIRED_USE must not be emitted: {:?}",
        creq.config_changes
    );
    assert!(creq.has_unfixable_conjunctive);

    // Part B: Merged USE activates unaccepted LICENSE under --autounmask-license=n.
    let mut eco_lic = EcoBuilder::new();
    eco_lic
        .repo("dev-libs/y-1.0")
        .iuse("prop")
        .license("MIT prop? ( Proprietary-EULA )");
    eco_lic
        .repo("app-misc/parent-1.0")
        .rdepend("dev-libs/y[prop]");
    let mut r_lic = req(&["app-misc/parent"]);
    r_lic.autounmask.allow_license = Some(false);
    let plan_lic = Engine::resolve_loaded(&eco_lic.build(), &r_lic);
    assert_eq!(plan_lic.status, ResolveStatus::Unsat);
    let clic = plan_lic.conflict.as_ref().unwrap();
    assert!(clic.withheld_license_conflict);
    assert!(
        clic.config_changes.is_empty(),
        "must not emit USE change when resulting LICENSE is withheld: {:?}",
        clic.config_changes
    );
    assert!(clic.has_unfixable_conjunctive);
}

#[test]
fn d12_fetch_bridge_propagates_pkgdir_io_errors_and_matches_moved_and_binhost_binpkgs() {
    let tmp = TempFsRoot::new("d12");
    // Part A: Regular file blocking `$PKGDIR/app-misc` triggers ENOTDIR on metadata/read_dir.
    // Must immediately return Err instead of spinning infinitely in allocate_pkgdir_path!
    let pkgdir = tmp.path().join("pkgdir");
    write_file(&pkgdir.join("app-misc"), "not a directory");
    let mut eco_io = EcoBuilder::new();
    eco_io.config.pkgdir = pkgdir;
    eco_io
        .config
        .features
        .insert("binpkg-multi-instance".into());
    eco_io.repo("app-misc/pkg-1.0");
    eco_io
        .binpkg("app-misc/pkg-1.0", 1)
        .remote("main", "https://binhost.example", None);
    let data_io = eco_io.build();
    let mut r = req(&["app-misc/pkg"]);
    r.binpkg.getbinpkg = true;
    let plan_io = Engine::resolve_loaded(&data_io, &r);
    assert!(plan_io.is_resolved(), "{:?}", plan_io.conflict);
    let err = FetchPlanner::new(&data_io)
        .manifest_for_plan(&plan_io)
        .unwrap_err();
    assert!(
        err.to_string().contains("PKGDIR"),
        "expected PKGDIR I/O error, got: {err}"
    );

    // Part B: Moved binpkg + size=None (download_size=0) + binhost disambiguation.
    let mut eco_mv = EcoBuilder::new();
    eco_mv.config.pkgdir = tmp.path().join("pkgdir_ok");
    eco_mv.config.updates.entries.push(UpdateEntry::Move {
        old: "old-cat/pkg".parse().unwrap(),
        new: "new-cat/pkg".parse().unwrap(),
    });
    eco_mv.repo("new-cat/pkg-1.0");
    // Remote binpkg from bh-a & bh-b with size=None (download_size=0) under pre-move CPV!
    eco_mv
        .binpkg("old-cat/pkg-1.0", 7)
        .size(None)
        .build_time(100)
        .remote("bh-a", "https://a.example", None);
    eco_mv
        .binpkg("old-cat/pkg-1.0", 7)
        .size(None)
        .build_time(200)
        .remote("bh-b", "https://b.example", None);
    let data_mv = eco_mv.build();
    let mut r_mv = req(&["new-cat/pkg"]);
    r_mv.binpkg.getbinpkg = true;
    let plan_mv = Engine::resolve_loaded(&data_mv, &r_mv);
    assert!(plan_mv.is_resolved(), "{:?}", plan_mv.conflict);
    assert_eq!(plan_mv.actions[0].cpv, "new-cat/pkg-1.0");
    assert!(plan_mv.actions[0].is_remote_binpkg);
    assert_eq!(plan_mv.actions[0].binhost.as_deref(), Some("bh-b"));
    assert_eq!(plan_mv.actions[0].download_size, 0);

    let manifest = FetchPlanner::new(&data_mv)
        .manifest_for_plan(&plan_mv)
        .unwrap();
    assert_eq!(manifest.binpkgs.len(), 1);
    assert_eq!(manifest.binpkgs[0].binhost, "bh-b");
    assert!(manifest.binpkgs[0].uris[0].starts_with("https://b.example/"));
}

#[test]
fn d16_required_use_solver_handles_many_flags_past_24_with_multi_flag_flip() {
    let mut eco = EcoBuilder::new();
    let flags: Vec<String> = (0..30).map(|i| format!("f{i:02}")).collect();
    let iuse_str = flags.join(" ");
    // Make f27 enabled via make.conf; clause requires f27 -> f28 and f28 -> f29 (2-flag flip past index 24!).
    eco.make_use("f27");
    eco.repo("app-misc/manyflags-1.0")
        .iuse(&iuse_str)
        .required_use("f27? ( f28 ) f28? ( f29 )");
    let plan = Engine::resolve_loaded(&eco.build(), &req(&["app-misc/manyflags"]));
    assert_eq!(plan.status, ResolveStatus::Unsat);
    let c = plan.conflict.as_ref().unwrap();
    assert_eq!(c.reason, ConflictReason::UseConflict);
    assert!(
        !c.config_changes.is_empty(),
        "clause-directed backtracking must find fix for flags past index 24: {c:?}"
    );
}

#[test]
fn d18_variable_set_eval_token_expr_and_static_file_set_config_root() {
    let tmp = TempFsRoot::new("d18");
    let cfg_root = tmp.path().join("my_cfg_root");
    write_file(
        &cfg_root.join("etc/portage/sets/extra"),
        "app-misc/from-static\n",
    );

    let mut eco = EcoBuilder::new();
    eco.config.config_root = cfg_root;
    // Live property gated behind USE flag `git`.
    eco.vdb("app-misc/not-live-1.0")
        .iuse("git")
        .iuse_effective(&["amd64", "git"])
        .properties("git? ( live )");
    eco.vdb("app-misc/is-live-1.0")
        .iuse("git")
        .iuse_effective(&["amd64", "git"])
        .use_flags(&["git"])
        .properties("git? ( live )");
    eco.vdb("app-misc/from-static-1.0");
    eco.repo("app-misc/not-live-1.0").iuse("git");
    eco.repo("app-misc/is-live-1.0").iuse("git");
    eco.repo("app-misc/from-static-1.0");

    eco.config.sets.configured_sets.insert(
        "extra".into(),
        configured_set(
            "portage.sets.files.StaticFileSet",
            &[("filename", "/etc/portage/sets/extra")],
        ),
    );
    let data = eco.build();

    // 1. `@live-rebuild` evaluates `git? ( live )` against enabled USE flags.
    let plan_live = Engine::resolve_loaded(&data, &req(&["@live-rebuild"]));
    assert!(plan_live.is_resolved(), "{:?}", plan_live.conflict);
    assert_eq!(cpvs(&plan_live), ["app-misc/is-live-1.0"]);

    // 2. `@extra` resolves `/etc/portage/sets/extra` anchored under `config.config_root`.
    let plan_static = Engine::resolve_loaded(&data, &req(&["@extra"]));
    assert!(plan_static.is_resolved(), "{:?}", plan_static.conflict);
    assert_eq!(cpvs(&plan_static), ["app-misc/from-static-1.0"]);
}

#[test]
fn d19_depclean_entry_populates_real_deps_subslot_and_defined_phases() {
    let mut eco = EcoBuilder::new();
    eco.vdb("sys-apps/keep-1.0");
    eco.vdb("app-misc/orphan-a-1.0")
        .slot("1/1.2")
        .defined_phases(&["prerm", "postrm"]);
    eco.vdb("app-misc/orphan-b-1.0")
        .slot("0/3")
        .rdepend("app-misc/orphan-c")
        .defined_phases(&["postrm"]);
    eco.vdb("app-misc/orphan-c-1.0").slot("0");
    eco.world(&["sys-apps/keep"]);
    let data = eco.build();

    let plan =
        Engine::depclean_loaded(&data.config, &data.vdb, &DepcleanRequest::default()).unwrap();
    plan.validate().unwrap();
    assert_eq!(plan.remove.len(), 3);

    let pos = |cpv: &str| plan.remove.iter().position(|e| e.cpv == cpv).unwrap();
    let pa = pos("app-misc/orphan-a-1.0");
    let pb = pos("app-misc/orphan-b-1.0");
    let pc = pos("app-misc/orphan-c-1.0");

    assert_eq!(plan.remove[pa].subslot.as_deref(), Some("1.2"));
    assert_eq!(plan.remove[pa].defined_phases, ["prerm", "postrm"]);
    assert_eq!(plan.remove[pa].deps, Some(vec![]));
    assert_eq!(plan.remove[pb].deps, Some(vec![]));
    assert_eq!(plan.remove[pc].deps, Some(vec![pb]));

    let rplan = plan.to_uninstall_resolve_plan();
    assert!(rplan.actions[pa].deps.is_empty());
    assert!(rplan.actions[pb].deps.is_empty());
    assert_eq!(rplan.actions[pc].deps.len(), 1);
    assert_eq!(rplan.actions[pc].deps[0].target_index, pb);
}

#[test]
fn p06_accept_properties_and_accept_restrict_visibility_and_diagnostics() {
    // 1. ACCEPT_PROPERTIES="-interactive" blocks PROPERTIES="interactive", unblocked by package.properties.
    let mut eco = EcoBuilder::new();
    eco.config
        .vars
        .insert("ACCEPT_PROPERTIES".into(), "* -interactive".into());
    eco.repo("app-misc/interactive-1.0")
        .properties("interactive");
    let plan = Engine::resolve_loaded(&eco.build(), &req(&["app-misc/interactive"]));
    assert_eq!(plan.status, ResolveStatus::Unsat);
    let c = plan.conflict.as_ref().unwrap();
    let msg = format!("{}\n{}", c.summary, c.explanation);
    assert!(
        msg.contains("PROPERTIES") || msg.contains("interactive"),
        "expected PROPERTIES diagnostic: {msg}"
    );

    let mut eco_ok = EcoBuilder::new();
    eco_ok
        .config
        .vars
        .insert("ACCEPT_PROPERTIES".into(), "* -interactive".into());
    eco_ok
        .config
        .user_package_properties
        .push(("app-misc/interactive".into(), vec!["interactive".into()]));
    eco_ok
        .repo("app-misc/interactive-1.0")
        .properties("interactive");
    let plan_ok = Engine::resolve_loaded(&eco_ok.build(), &req(&["app-misc/interactive"]));
    assert!(plan_ok.is_resolved(), "{:?}", plan_ok.conflict);

    // 2. ACCEPT_RESTRICT="-fetch" blocks RESTRICT="fetch", unblocked by package.accept_restrict.
    let mut eco_r = EcoBuilder::new();
    eco_r
        .config
        .vars
        .insert("ACCEPT_RESTRICT".into(), "* -fetch".into());
    eco_r.repo("app-misc/manual-1.0").restrict("fetch");
    let plan_r = Engine::resolve_loaded(&eco_r.build(), &req(&["app-misc/manual"]));
    assert_eq!(plan_r.status, ResolveStatus::Unsat);
    let cr = plan_r.conflict.as_ref().unwrap();
    let rmsg = format!("{}\n{}", cr.summary, cr.explanation);
    assert!(
        rmsg.contains("RESTRICT") || rmsg.contains("fetch"),
        "expected RESTRICT diagnostic: {rmsg}"
    );

    let mut eco_rok = EcoBuilder::new();
    eco_rok
        .config
        .vars
        .insert("ACCEPT_RESTRICT".into(), "* -fetch".into());
    eco_rok
        .config
        .user_package_accept_restrict
        .push(("app-misc/manual".into(), vec!["fetch".into()]));
    eco_rok.repo("app-misc/manual-1.0").restrict("fetch");
    let plan_rok = Engine::resolve_loaded(&eco_rok.build(), &req(&["app-misc/manual"]));
    assert!(plan_rok.is_resolved(), "{:?}", plan_rok.conflict);
}

#[test]
fn p07_repo_usepkg_exclude_and_include_scoping() {
    // Portage 3.0.83 precedence: category wildcard `usepkg-include` + specific `usepkg-exclude`,
    // strictly scoped to `[overlay]` without leaking onto `::gentoo`.
    let mut eco = EcoBuilder::new();
    eco.config.repos.push(RepoConfig {
        name: "overlay".into(),
        location: "/nonexistent/overlay".into(),
        priority: 10,
        masters: vec!["gentoo".into()],
        usepkg_include: vec!["app-misc/*".into()],
        usepkg_exclude: vec!["app-misc/blocked".into()],
        ..RepoConfig::default()
    });
    eco.repo("app-misc/blocked-1.0").repo_name("overlay");
    eco.binpkg("app-misc/blocked-1.0", 1).repo_name("overlay");
    eco.repo("app-misc/allowed-1.0").repo_name("overlay");
    eco.binpkg("app-misc/allowed-1.0", 1).repo_name("overlay");
    eco.repo("dev-libs/unlisted-1.0").repo_name("overlay");
    eco.binpkg("dev-libs/unlisted-1.0", 1).repo_name("overlay");
    eco.repo("dev-libs/gentoo-pkg-1.0").repo_name("gentoo");
    eco.binpkg("dev-libs/gentoo-pkg-1.0", 1).repo_name("gentoo");

    let mut r = req(&[
        "app-misc/blocked",
        "app-misc/allowed",
        "dev-libs/unlisted",
        "dev-libs/gentoo-pkg",
    ]);
    r.binpkg.usepkg = true;
    let plan = Engine::resolve_loaded(&eco.build(), &r);
    assert!(plan.is_resolved(), "{:?}", plan.conflict);

    let kind_of = |cpv: &str| plan.actions.iter().find(|a| a.cpv == cpv).unwrap().kind;
    assert_eq!(
        kind_of("app-misc/blocked-1.0"),
        ActionKind::Ebuild,
        "overlay usepkg-exclude must exclude overlay binpkg"
    );
    assert_eq!(
        kind_of("app-misc/allowed-1.0"),
        ActionKind::Binpkg,
        "overlay usepkg-include allows matching category binpkg"
    );
    assert_eq!(
        kind_of("dev-libs/unlisted-1.0"),
        ActionKind::Ebuild,
        "overlay usepkg-include rejects non-matching overlay category"
    );
    assert_eq!(
        kind_of("dev-libs/gentoo-pkg-1.0"),
        ActionKind::Ebuild,
        "Portage M4: repo usepkg-include merges as atom::repo into global whitelist, restricting ::gentoo too"
    );

    // Without `usepkg-include`, `[overlay] usepkg-exclude` stays scoped to `::overlay` and
    // does NOT leak onto `::gentoo`.
    let mut eco_ex = EcoBuilder::new();
    eco_ex.config.repos.push(RepoConfig {
        name: "overlay".into(),
        location: "/nonexistent/overlay".into(),
        priority: 10,
        masters: vec!["gentoo".into()],
        usepkg_exclude: vec!["app-misc/blocked".into()],
        ..RepoConfig::default()
    });
    eco_ex.repo("app-misc/blocked-1.0").repo_name("overlay");
    eco_ex
        .binpkg("app-misc/blocked-1.0", 1)
        .repo_name("overlay");
    eco_ex.repo("dev-libs/gentoo-pkg-1.0").repo_name("gentoo");
    eco_ex
        .binpkg("dev-libs/gentoo-pkg-1.0", 1)
        .repo_name("gentoo");
    let mut r_ex = req(&["app-misc/blocked", "dev-libs/gentoo-pkg"]);
    r_ex.binpkg.usepkg = true;
    let plan_ex = Engine::resolve_loaded(&eco_ex.build(), &r_ex);
    assert!(plan_ex.is_resolved(), "{:?}", plan_ex.conflict);
    let kind_ex = |cpv: &str| plan_ex.actions.iter().find(|a| a.cpv == cpv).unwrap().kind;
    assert_eq!(kind_ex("app-misc/blocked-1.0"), ActionKind::Ebuild);
    assert_eq!(kind_ex("dev-libs/gentoo-pkg-1.0"), ActionKind::Binpkg);
}

#[test]
fn p12_and_d21_per_repo_updates_isolation_and_secondary_query_paths() {
    let mut eco = EcoBuilder::new();
    eco.config.repos.push(RepoConfig {
        name: "overlay_a".into(),
        location: "/nonexistent/overlay_a".into(),
        priority: 10,
        masters: vec!["gentoo".into()],
        ..RepoConfig::default()
    });
    eco.config.repos.push(RepoConfig {
        name: "overlay_b".into(),
        location: "/nonexistent/overlay_b".into(),
        priority: 10,
        masters: vec!["gentoo".into()],
        ..RepoConfig::default()
    });
    let mut ov_a_updates = RepoUpdates::default();
    ov_a_updates.entries.push(UpdateEntry::Move {
        old: "dev-libs/legacy".parse().unwrap(),
        new: "dev-libs/modern".parse().unwrap(),
    });
    eco.config
        .repo_updates
        .insert("overlay_a".into(), ov_a_updates.clone());
    // Also populate global updates as PortageConfig::load does, so scoped isolation
    // proves overlay_b does NOT inherit overlay_a's move!
    eco.config.updates = ov_a_updates;

    eco.vdb("dev-libs/legacy-1.0").repo_name("overlay_a");
    eco.vdb("app-misc/consumer-a-1.0")
        .repo_name("overlay_a")
        .rdepend("dev-libs/legacy");
    eco.repo("dev-libs/modern-1.0").repo_name("overlay_a");
    eco.repo("app-misc/consumer-a-1.0")
        .repo_name("overlay_a")
        .rdepend("dev-libs/legacy");
    // Unrelated package in overlay_b still depends on `dev-libs/legacy` (NOT moved in overlay_b!).
    eco.repo("dev-libs/legacy-1.0").repo_name("overlay_b");
    eco.repo("app-misc/consumer-b-1.0")
        .repo_name("overlay_b")
        .rdepend("dev-libs/legacy");
    eco.world(&["app-misc/consumer-a"]);

    let data = eco.build();

    // 1. why resolves moved VDB package under its post-move name `dev-libs/modern`.
    let w = why(&data.config, &data.vdb, "dev-libs/modern").unwrap();
    assert!(w.targets[0].protected);
    assert!(
        w.targets[0]
            .chains
            .iter()
            .any(|c| c.nodes.iter().any(|n| n.cpv == "app-misc/consumer-a-1.0"))
    );

    // 2. why_all finds overlay_a's consumer via rewritten dep AND isolates overlay_b!
    let wa = why_all(&data.config, &data.repos, &data.vdb, "dev-libs/modern").unwrap();
    let dep_cpns: Vec<&str> = wa.dependents.iter().map(|d| d.cpn.as_str()).collect();
    assert!(
        dep_cpns.contains(&"app-misc/consumer-a"),
        "expected consumer-a in why_all(modern): {dep_cpns:?}"
    );
    assert!(
        !dep_cpns.contains(&"app-misc/consumer-b"),
        "overlay_a move must NOT leak onto overlay_b in why_all: {dep_cpns:?}"
    );

    // 3. deps_tree rewrites overlay_a's `dev-libs/legacy` dep to installed `dev-libs/modern-1.0`.
    let tree = deps_tree(&data, "app-misc/consumer-a", DepsTreeOptions::default()).unwrap();
    assert!(
        tree.root
            .children
            .iter()
            .any(|ch| ch.cpn == "dev-libs/modern" && ch.installed),
        "expected deps_tree to resolve moved dep to installed modern: {:?}",
        tree.root.children
    );
}

#[test]
fn world_move_uses_the_installed_packages_repository() {
    for (origin, expected) in [("gentoo", "legacy"), ("overlay", "modern")] {
        let mut eco = EcoBuilder::new();
        eco.add_repo_cfg("overlay", "/nonexistent/overlay".into(), 10);
        scoped_move(&mut eco, "overlay", "dev-libs/legacy", "dev-libs/modern");
        eco.vdb("dev-libs/legacy-1.0").repo_name(origin);
        eco.repo("dev-libs/legacy-2.0").repo_name("gentoo");
        eco.repo("dev-libs/modern-2.0").repo_name("overlay");
        eco.world(&["dev-libs/legacy"]);
        let data = eco.build();

        let clean =
            Engine::depclean_loaded(&data.config, &data.vdb, &DepcleanRequest::default()).unwrap();
        assert!(clean.remove.is_empty(), "{origin}: {:?}", clean.remove);
        let report = why(&data.config, &data.vdb, "dev-libs/legacy").unwrap();
        assert!(report.targets[0].protected);
        for target in ["@world", "dev-libs/legacy", "=dev-libs/legacy-2.0"] {
            let mut request = req(&[target]);
            request.upgrade.update = true;
            let plan = Engine::resolve_loaded(&data, &request);
            assert_eq!(
                cpvs(&plan),
                [format!("dev-libs/{expected}-2.0")],
                "{origin}, {target}"
            );
        }
    }
}

fn scoped_move(eco: &mut EcoBuilder, repo: &str, old: &str, new: &str) {
    let entry = UpdateEntry::Move {
        old: old.parse().unwrap(),
        new: new.parse().unwrap(),
    };
    eco.config.updates.entries.push(entry.clone());
    eco.config
        .repo_updates
        .entry(repo.into())
        .or_default()
        .entries
        .push(entry);
}

#[test]
fn post_update_roots_match_unmigrated_vdb_before_unrelated_moves() {
    for slot_move in [true, false] {
        let mut eco = EcoBuilder::new();
        eco.add_repo_cfg("overlay", "/nonexistent/overlay".into(), 10);
        let target = if slot_move {
            let entry = UpdateEntry::SlotMove {
                atom: Box::new("dev-libs/mid".parse().unwrap()),
                old_slot: "0".parse().unwrap(),
                new_slot: "1".parse().unwrap(),
            };
            eco.config.updates.entries.push(entry.clone());
            eco.config
                .repo_updates
                .entry("gentoo".into())
                .or_default()
                .entries
                .push(entry);
            eco.vdb("dev-libs/mid-1");
            "dev-libs/mid:1"
        } else {
            scoped_move(&mut eco, "gentoo", "dev-libs/old", "dev-libs/mid");
            eco.vdb("dev-libs/old-1").slot("1");
            "dev-libs/mid"
        };
        scoped_move(&mut eco, "overlay", "dev-libs/mid", "dev-libs/other");
        eco.repo("dev-libs/mid-2").slot("1");
        eco.repo("dev-libs/other-2").slot("1").repo_name("overlay");
        eco.world(&[target]);
        let data = eco.build();
        let clean =
            Engine::depclean_loaded(&data.config, &data.vdb, &DepcleanRequest::default()).unwrap();
        assert!(clean.remove.is_empty(), "{target}: {:?}", clean.remove);
        assert!(why(&data.config, &data.vdb, target).unwrap().targets[0].protected);
        let mut r = req(&["@world"]);
        r.upgrade.update = true;
        assert_eq!(cpvs(&Engine::resolve_loaded(&data, &r)), ["dev-libs/mid-2"]);
        assert_eq!(
            deps_tree(&data, target, DepsTreeOptions::default())
                .unwrap()
                .root
                .cpn,
            "dev-libs/mid"
        );
        assert_eq!(
            why_all(&data.config, &data.repos, &data.vdb, target)
                .unwrap()
                .target_cpn,
            "dev-libs/mid"
        );
        let targeted = DepcleanRequest {
            targets: vec![target.into()],
            deselect: true,
            ..Default::default()
        };
        assert_eq!(
            Engine::depclean_loaded(&data.config, &data.vdb, &targeted)
                .unwrap()
                .deselect_atoms,
            [target]
        );
    }
}

#[test]
fn upgrade_and_fresh_targets_do_not_inherit_unrelated_moves() {
    for repo in [Some("gentoo"), Some(""), Some("removed"), None] {
        let mut eco = EcoBuilder::new();
        eco.add_repo_cfg("overlay", "/nonexistent/overlay".into(), 10);
        scoped_move(&mut eco, "overlay", "dev-libs/legacy", "dev-libs/modern");
        if let Some(origin) = repo {
            eco.vdb("dev-libs/legacy-1").repo_name(origin);
            eco.world(&["dev-libs/legacy"]);
        }
        eco.repo("dev-libs/legacy-2").slot("2");
        eco.repo("dev-libs/modern-2").slot("2").repo_name("overlay");
        eco.repo("app-misc/block-1").rdepend("!dev-libs/legacy");
        let data = eco.build();
        for atom in [
            "=dev-libs/legacy-2",
            ">=dev-libs/legacy-2",
            "dev-libs/legacy:2",
        ] {
            let mut r = req(&[atom]);
            r.upgrade.update = true;
            let plan = Engine::resolve_loaded(&data, &r);
            assert_eq!(cpvs(&plan), ["dev-libs/legacy-2"], "{atom} {repo:?}");
        }
        assert_eq!(
            cpvs(&Engine::resolve_loaded(
                &data,
                &req(&["dev-libs/legacy::overlay"])
            )),
            ["dev-libs/modern-2"]
        );
        if repo.is_some() {
            assert!(
                why(&data.config, &data.vdb, "dev-libs/legacy")
                    .unwrap()
                    .targets[0]
                    .protected
            );
            let plan = Engine::resolve_loaded(&data, &req(&["app-misc/block"]));
            assert_eq!(plan.conflict.unwrap().reason, ConflictReason::Blocker);
        }
    }
}

#[test]
fn unslotted_mixed_origins_follow_best_match_but_slot_pins_win() {
    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("overlay", "/nonexistent/overlay".into(), 10);
    scoped_move(&mut eco, "overlay", "dev-libs/legacy", "dev-libs/modern");
    eco.vdb("dev-libs/legacy-1").slot("1");
    eco.vdb("dev-libs/legacy-2").slot("2").repo_name("overlay");
    eco.repo("dev-libs/legacy-1.1").slot("1");
    eco.repo("dev-libs/modern-2.1")
        .slot("2")
        .repo_name("overlay");
    eco.world(&["dev-libs/legacy"]);
    let data = eco.build();
    for (atom, expected) in [
        ("@world", "dev-libs/modern-2.1"),
        ("dev-libs/legacy:1", "dev-libs/legacy-1.1"),
    ] {
        let mut r = req(&[atom]);
        r.upgrade.update = true;
        assert_eq!(cpvs(&Engine::resolve_loaded(&data, &r)), [expected]);
    }
}

#[test]
fn variable_set_filters_follow_installed_repositories() {
    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("overlay", "/nonexistent/overlay".into(), 10);
    for pkg in ["rust", "skip", "excluded"] {
        scoped_move(
            &mut eco,
            "overlay",
            &format!("dev-lang/{pkg}"),
            &format!("dev-lang/{pkg}-other"),
        );
    }
    eco.config.sets.configured_sets.insert(
        "rust-filter".into(),
        configured_set(
            "portage.sets.dbapi.VariableSet",
            &[
                ("variable", "BDEPEND"),
                ("includes", "dev-lang/rust"),
                ("excludes", "dev-lang/skip"),
                ("excludes_output", "dev-lang/excluded"),
            ],
        ),
    );
    eco.vdb("dev-lang/rust-1");
    eco.vdb("dev-lang/skip-1");
    for (pkg, dep) in [
        ("app-misc/keep-1", "dev-lang/rust"),
        ("app-misc/drop-1", "dev-lang/rust dev-lang/skip"),
        ("dev-lang/excluded-1", "dev-lang/rust"),
    ] {
        eco.vdb(pkg).bdepend(dep);
        eco.repo(pkg);
    }
    assert_eq!(
        cpvs(&Engine::resolve_loaded(
            &eco.build(),
            &req(&["@rust-filter"])
        )),
        ["app-misc/keep-1"]
    );
}
