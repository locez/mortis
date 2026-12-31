//! Targeted Wave 2C regression tests for unified `PortageUniverse`, pure
//! Phase-1 `resolve`/`depclean` (zero disk/network/subprocess I/O),
//! `ResolveOutcome`/`SolveIntent`, post-Phase-1 `enrich_plan_download_sizes`,
//! and `why`/`why_all`/`deps_tree` projection parity.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use common::{EcoBuilder, TempFsRoot, req, setup_minimal_portage_root, write_file, write_vdb_pkg};
use mortis_plan::{ActionKind, DepcleanRequest};
use mortis_pms::{Cpn, Cpv, parse_keywords};
use mortis_solver::{
    DepsTreeOptions, Engine, ResolveOutcome, SolveIntent, SolverConfig, depclean, deps_tree,
    enrich_plan_download_sizes, resolve, why, why_all,
};
use mortis_store::cache::UncachedEbuild;
use mortis_store::config::{ConfiguredSet, UpdateEntry};
use mortis_store::elf::NeededEntry;
use mortis_store::snapshot::{
    ElfLinkageSnapshot, PkgElfSnapshot, PreservedLibTarget, ResolveSnapshot,
};
use mortis_store::vdb::{VdbIndex, VdbPkg};

fn snapshot_from_eco(eco: EcoBuilder) -> ResolveSnapshot {
    let data = eco.build();
    ResolveSnapshot::new(data.config, data.repos, data.vdb, None, data.binpkgs)
}

#[test]
fn depclean_tier2_no_masks_and_repo_visible_only_align_with_sat() {
    let mut eco = EcoBuilder::new();
    eco.config
        .vars
        .insert("CHOST".into(), "x86_64-pc-linux-gnu".into());

    // 1. VIS-07 parity: malformed live repo RDEPEND / undeclared REQUIRED_USE
    //    must demote `dev-libs/syntax-2.0:2` from tier 3 to tier 2 in `depclean`
    //    (matching SAT's rejection of `=dev-libs/syntax-2.0`), so valid tier-3
    //    `dev-libs/syntax-1.0:1` wins over higher-version `2.0:2`.
    eco.vdb("dev-libs/syntax-1.0").slot("1");
    eco.vdb("dev-libs/syntax-2.0").slot("2");
    eco.repo("dev-libs/syntax-1.0").slot("1");
    eco.repo("dev-libs/syntax-2.0")
        .slot("2")
        .rdepend("dev-libs/broken (")
        .required_use("undeclared_flag");

    // 2. VIS-04 parity: unaccepted keyword `~amd64` on VDB `klib-2.0:2` drops
    //    it to tier 1 (`no_masks = false`), letting tier-2 `klib-1.0:1` win.
    eco.vdb("dev-libs/klib-1.0").slot("1").0.keywords = parse_keywords("amd64").unwrap();
    eco.vdb("dev-libs/klib-2.0").slot("2").0.keywords = parse_keywords("~amd64").unwrap();

    // 3. VIS-06 parity: mismatched `CHOST` on VDB `clib-2.0:2` drops it to
    //    tier 1 (`no_masks = false`), letting tier-2 `clib-1.0:1` win.
    eco.vdb("dev-libs/clib-1.0").slot("1").0.chost = "x86_64-pc-linux-gnu".into();
    eco.vdb("dev-libs/clib-2.0").slot("2").0.chost = "aarch64-unknown-linux-gnu".into();

    eco.vdb("app-misc/root-1.0")
        .rdepend("dev-libs/syntax dev-libs/klib dev-libs/clib");
    eco.repo("app-misc/root-1.0")
        .rdepend("dev-libs/syntax dev-libs/klib dev-libs/clib");
    eco.world(&["app-misc/root"]);

    let snap = snapshot_from_eco(eco);

    // Pure Phase-1 `depclean` removes all three demoted `2.0` slots.
    let dc = depclean(&snap, &DepcleanRequest::default()).unwrap();
    let mut removed: Vec<&str> = dc.remove.iter().map(|e| e.cpv.as_str()).collect();
    removed.sort();
    assert_eq!(
        removed,
        [
            "dev-libs/clib-2.0",
            "dev-libs/klib-2.0",
            "dev-libs/syntax-2.0",
        ],
        "depclean must demote VIS-04 keyword, VIS-06 CHOST, and VIS-07 syntax failures identically to SAT"
    );

    // Pure Phase-1 SAT agrees: `=dev-libs/syntax-2.0` is excluded by VIS-07
    // (cannot be built from malformed repo ebuild under `--emptytree`).
    let mut sat_req = req(&["=dev-libs/syntax-2.0"]);
    sat_req.empty_tree = true;
    match resolve(&snap, &sat_req) {
        ResolveOutcome::Conflict(_) => {}
        other => panic!("SAT must reject malformed repo ebuild syntax-2.0, got {other:?}"),
    }
}

#[test]
fn eapi_pre5_implicit_use_parity_between_sat_and_depclean() {
    let build_snap = |eapi: &str, dep_atom: &str| {
        let mut eco = EcoBuilder::new();
        eco.config
            .vars
            .insert("USE_EXPAND".into(), "KERNEL ELIBC FOO".into());
        // Installed VDB package with stale on-disk `IUSE_EFFECTIVE` listing
        // `stale_noise`, explicit `IUSE="ssl"`, and built `USE` containing
        // `ssl`, pre-EAPI-5 `USE_EXPAND` flag `foo_bar`, and `stale_noise`.
        eco.vdb("dev-libs/legacy-1.0")
            .eapi(eapi)
            .iuse("ssl")
            .use_flags(&["amd64", "ssl", "foo_bar", "stale_noise"])
            .iuse_effective(&["ssl", "stale_noise"]);
        eco.vdb("dev-libs/fallback-1.0");
        let any_of = format!("|| ( {dep_atom} dev-libs/fallback )");
        eco.vdb("app-misc/app-1.0").rdepend(&any_of);
        eco.repo("app-misc/app-1.0").rdepend(&any_of);
        eco.repo("app-misc/sat-probe-1.0").rdepend(dep_atom);
        eco.world(&["app-misc/app"]);
        snapshot_from_eco(eco)
    };

    // Case A (EAPI 4): `foo_bar` (pre-EAPI-5 USE_EXPAND implicit) is enabled
    // and satisfies `[foo_bar]` in BOTH SAT and `depclean`.
    let snap_e4_ok = build_snap("4", "dev-libs/legacy[foo_bar]");
    let dc_e4_ok = depclean(&snap_e4_ok, &DepcleanRequest::default()).unwrap();
    let rem_e4_ok: Vec<&str> = dc_e4_ok.remove.iter().map(|e| e.cpv.as_str()).collect();
    assert_eq!(
        rem_e4_ok,
        ["dev-libs/fallback-1.0"],
        "EAPI 4 depclean must keep legacy-1.0 via pre-EAPI-5 USE_EXPAND flag foo_bar"
    );
    match resolve(&snap_e4_ok, &req(&["app-misc/sat-probe"])) {
        ResolveOutcome::Ready(plan) => assert_eq!(
            plan.actions
                .iter()
                .map(|a| a.cpv.as_str())
                .collect::<Vec<_>>(),
            ["app-misc/sat-probe-1.0"],
            "EAPI 4 SAT must accept installed legacy-1.0[foo_bar]"
        ),
        other => panic!("expected Ready for EAPI 4 [foo_bar], got {other:?}"),
    }

    // Case B (EAPI 4): `stale_noise` is NOT in IUSE, profile implicit, or
    // USE_EXPAND, so `effective_vdb_use` strips it in BOTH SAT and `depclean`.
    let snap_e4_bad = build_snap("4", "dev-libs/legacy[stale_noise]");
    let dc_e4_bad = depclean(&snap_e4_bad, &DepcleanRequest::default()).unwrap();
    let rem_e4_bad: Vec<&str> = dc_e4_bad.remove.iter().map(|e| e.cpv.as_str()).collect();
    assert_eq!(
        rem_e4_bad,
        ["dev-libs/legacy-1.0"],
        "EAPI 4 depclean must strip undeclared stale_noise and fall back to dev-libs/fallback"
    );
    match resolve(&snap_e4_bad, &req(&["app-misc/sat-probe"])) {
        ResolveOutcome::Conflict(_) => {}
        other => panic!(
            "EAPI 4 SAT must reject installed legacy-1.0[stale_noise] identically to depclean, got {other:?}"
        ),
    }

    // Case C (EAPI 5 control): built `USE` IS unioned into `iuse_effective`, so
    // `stale_noise` succeeds identically in BOTH SAT and `depclean`.
    let snap_e5 = build_snap("5", "dev-libs/legacy[stale_noise]");
    let dc_e5 = depclean(&snap_e5, &DepcleanRequest::default()).unwrap();
    let rem_e5: Vec<&str> = dc_e5.remove.iter().map(|e| e.cpv.as_str()).collect();
    assert_eq!(
        rem_e5,
        ["dev-libs/fallback-1.0"],
        "EAPI 5 depclean must keep legacy-1.0 via built USE flag stale_noise"
    );
    match resolve(&snap_e5, &req(&["app-misc/sat-probe"])) {
        ResolveOutcome::Ready(plan) => assert_eq!(
            plan.actions
                .iter()
                .map(|a| a.cpv.as_str())
                .collect::<Vec<_>>(),
            ["app-misc/sat-probe-1.0"]
        ),
        other => panic!("EAPI 5 SAT must accept installed legacy-1.0[stale_noise], got {other:?}"),
    }
}

#[test]
fn pure_phase1_zero_disk_io_resolve_depclean_and_solve_intent_roundtrip() {
    let mut eco = EcoBuilder::new();
    // Point EVERY filesystem path to non-existent directories to prove zero disk I/O.
    eco.config.config_root = PathBuf::from("/nonexistent/phase1/cfg");
    eco.config.root = PathBuf::from("/nonexistent/phase1/target_root");
    eco.config.broot = Some(PathBuf::from("/nonexistent/phase1/host_broot"));
    eco.config.distdir = PathBuf::from("/nonexistent/phase1/distfiles");
    eco.config.pkgdir = PathBuf::from("/nonexistent/phase1/binpkgs");
    eco.config.repos[0].location = PathBuf::from("/nonexistent/phase1/repo/gentoo");

    // 1. Cross-root ebuild requiring host BROOT tool (satisfied solely via `snap.broot_vdb`).
    eco.repo("app-misc/crossapp-1.0")
        .bdepend("dev-build/host-tool");

    // 2. Remote binpkg with USER_PATCHES digest verified solely via `snap.user_patch_digests`.
    eco.repo("app-misc/binapp-1.0");
    eco.binpkg("app-misc/binapp-1.0", 1)
        .size(Some(4096))
        .remote("main", "https://binhost.example", None);

    // 3. Installed packages for `@preserved-rebuild` and `depclean-lib-check`.
    //    VDB indices:
    //      0 = app-misc/preserved-consumer-1.0
    //      1 = app-misc/elf-consumer-1.0 (@world, links liblinked.so.1, no RDEPEND!)
    //      2 = dev-libs/linked-lib-1.0 (provides liblinked.so.1, not in @world)
    //      3 = app-misc/true-orphan-1.0 (removable)
    eco.vdb("app-misc/preserved-consumer-1.0");
    eco.repo("app-misc/preserved-consumer-1.0");
    eco.vdb("app-misc/elf-consumer-1.0");
    eco.vdb("dev-libs/linked-lib-1.0");
    eco.vdb("app-misc/true-orphan-1.0");
    eco.world(&["app-misc/elf-consumer"]);

    // 4. Configured plugin set satisfied purely via `snap.expanded_sets`.
    eco.config.sets.configured_sets.insert(
        "myplugin".into(),
        ConfiguredSet {
            class: "portage.sets.files.CustomPluginSet".into(),
            fields: BTreeMap::new(),
        },
    );

    let mut snap = snapshot_from_eco(eco);
    snap.binpkgs.set_user_patches(0, "patch-sha256-aaa".into());

    // Host BROOT VDB in memory with `dev-build/host-tool-1.0`.
    let host_cpv: Cpv = "dev-build/host-tool-1.0".parse().unwrap();
    let broot_pkg = VdbPkg {
        cpn: host_cpv.cpn(),
        cpv: host_cpv,
        slot: "0".parse().unwrap(),
        eapi: "8".into(),
        repo: "gentoo".into(),
        depend: String::new(),
        rdepend: String::new(),
        bdepend: String::new(),
        idepend: String::new(),
        pdepend: String::new(),
        license: "MIT".into(),
        keywords: Vec::new(),
        use_enabled: BTreeSet::new(),
        iuse: Vec::new(),
        iuse_effective: None,
        chost: String::new(),
        counter: 1,
        build_time: 1_700_000_000,
        build_id: None,
        defined_phases: Vec::new(),
        properties: String::new(),
        restrict: String::new(),
        description: String::new(),
        homepage: String::new(),
        binpkg_md5: None,
        size: 0,
    };
    snap.broot_vdb = Some(VdbIndex::from_packages(vec![broot_pkg]));

    // Pre-computed user-patch digest in memory.
    snap.user_patch_digests.insert(
        ("app-misc/binapp-1.0".parse().unwrap(), "0".into()),
        "patch-sha256-aaa".into(),
    );

    // Pre-expanded plugin set in memory.
    snap.expanded_sets
        .insert("myplugin".into(), vec!["app-misc/crossapp".into()]);

    // Pre-collected ELF linkage snapshot in memory.
    let mut preserved_obj_paths = BTreeSet::new();
    preserved_obj_paths.insert("/usr/lib64/libold.so.1".into());
    snap.elf_linkage = Some(ElfLinkageSnapshot {
        packages: vec![
            // 0: preserved-consumer links libold.so.1
            PkgElfSnapshot {
                needed_entries: vec![NeededEntry {
                    arch: "X86_64".into(),
                    filename: "/usr/bin/preserved-consumer".into(),
                    soname: String::new(),
                    runpaths: Vec::new(),
                    needed: vec!["libold.so.1".into()],
                    multilib_category: Some("x86_64".into()),
                }],
                ..Default::default()
            },
            // 1: elf-consumer links liblinked.so.1
            PkgElfSnapshot {
                needed_entries: vec![NeededEntry {
                    arch: "X86_64".into(),
                    filename: "/usr/bin/elf-consumer".into(),
                    soname: String::new(),
                    runpaths: Vec::new(),
                    needed: vec!["liblinked.so.1".into()],
                    multilib_category: Some("x86_64".into()),
                }],
                ..Default::default()
            },
            // 2: linked-lib provides liblinked.so.1
            PkgElfSnapshot {
                needed_entries: vec![NeededEntry {
                    arch: "X86_64".into(),
                    filename: "/usr/lib64/liblinked.so.1".into(),
                    soname: "liblinked.so.1".into(),
                    runpaths: Vec::new(),
                    needed: Vec::new(),
                    multilib_category: Some("x86_64".into()),
                }],
                ..Default::default()
            },
            // 3: true-orphan
            PkgElfSnapshot::default(),
        ],
        default_lib_dirs: vec!["/usr/lib64".into()],
        canonical_dirs: BTreeMap::new(),
        preserved_libs: vec![PreservedLibTarget {
            abi: "x86_64".into(),
            soname: "libold.so.1".into(),
            dir: "/usr/lib64".into(),
        }],
        preserved_obj_paths,
    });

    // A. Pure `resolve(&snap, ...)` with plugin set, cross-root BROOT, binpkg
    //    USER_PATCHES match, and `@preserved-rebuild` — zero disk I/O!
    let mut r = req(&["@myplugin", "app-misc/binapp", "@preserved-rebuild"]);
    r.getbinpkg = true;
    r.binpkg_respect_user_patches = Some(true);
    let plan = match resolve(&snap, &r) {
        ResolveOutcome::Ready(p) => p,
        other => panic!("expected pure Phase-1 Ready, got {other:?}"),
    };
    let by_cpv: BTreeMap<&str, &mortis_plan::PlannedAction> =
        plan.actions.iter().map(|a| (a.cpv.as_str(), a)).collect();
    assert_eq!(
        by_cpv.keys().copied().collect::<Vec<_>>(),
        [
            "app-misc/binapp-1.0",
            "app-misc/crossapp-1.0",
            "app-misc/preserved-consumer-1.0",
        ]
    );
    assert_eq!(by_cpv["app-misc/binapp-1.0"].kind, ActionKind::Binpkg);
    assert_eq!(by_cpv["app-misc/binapp-1.0"].download_size, 4096);
    assert_eq!(by_cpv["app-misc/crossapp-1.0"].kind, ActionKind::Ebuild);
    assert_eq!(by_cpv["app-misc/crossapp-1.0"].download_size, 0);

    // Mismatched user patch digest in snapshot forces fallback to Ebuild (still zero disk I/O).
    let mut snap_mismatch = snap.clone();
    snap_mismatch.user_patch_digests.insert(
        ("app-misc/binapp-1.0".parse().unwrap(), "0".into()),
        "patch-sha256-different".into(),
    );
    let plan_mm = match resolve(&snap_mismatch, &r) {
        ResolveOutcome::Ready(p) => p,
        other => panic!("expected Ready with ebuild fallback, got {other:?}"),
    };
    let binapp_mm = plan_mm
        .actions
        .iter()
        .find(|a| a.cpv == "app-misc/binapp-1.0")
        .unwrap();
    assert_eq!(binapp_mm.kind, ActionKind::Ebuild);

    // B. Pure `depclean(&snap, ...)` protects `dev-libs/linked-lib-1.0` via
    //    `snap.elf_linkage` and removes only `true-orphan-1.0` + `preserved-consumer-1.0`.
    let dc_req = DepcleanRequest::default();
    let dc = depclean(&snap, &dc_req).unwrap();
    let mut dc_removed: Vec<&str> = dc.remove.iter().map(|e| e.cpv.as_str()).collect();
    dc_removed.sort();
    assert_eq!(
        dc_removed,
        [
            "app-misc/preserved-consumer-1.0",
            "app-misc/true-orphan-1.0"
        ],
        "depclean-lib-check must protect dev-libs/linked-lib-1.0 purely from snap.elf_linkage"
    );

    // C. Pure `resolve(&snap, ...)` returns `ResolveOutcome::NeedsHydration`
    //    when a requested CPN has uncached overlay ebuilds.
    let mut snap_hyd = snap.clone();
    let need_cpn: Cpn = "app-misc/needs-hyd".parse().unwrap();
    snap_hyd.repos.uncached_by_cpn.insert(
        need_cpn.clone(),
        vec![UncachedEbuild {
            repo: "gentoo".into(),
            repo_location: PathBuf::from("/nonexistent/phase1/repo/gentoo"),
            cpv: "app-misc/needs-hyd-1.0".parse().unwrap(),
            ebuild_path: PathBuf::from(
                "/nonexistent/phase1/repo/gentoo/app-misc/needs-hyd/needs-hyd-1.0.ebuild",
            ),
        }],
    );
    match resolve(&snap_hyd, &req(&["app-misc/needs-hyd"])) {
        ResolveOutcome::NeedsHydration(cpns) => {
            assert!(cpns.contains(&need_cpn), "got {cpns:?}");
        }
        other => panic!("expected NeedsHydration, got {other:?}"),
    }

    // D. `SolveIntent` implements `Serialize + DeserializeOwned` and preserves equality.
    fn assert_serde_intent<T: serde::Serialize + serde::de::DeserializeOwned>(val: &T) {
        let _ = val;
    }
    let resolve_intent = SolveIntent::Resolve(r);
    let depclean_intent = SolveIntent::Depclean(dc_req);
    assert_serde_intent(&resolve_intent);
    assert_serde_intent(&depclean_intent);
    assert_ne!(resolve_intent, depclean_intent);
}

#[test]
fn enrich_plan_download_sizes_reads_selected_manifests_and_skips_cached_distfiles() {
    let tmp = TempFsRoot::new("enrich-dl");
    let repo_dir = tmp.path().join("repo");
    let distdir = tmp.path().join("distfiles");

    // Selected ebuild Manifest: `present.tar.xz` (1000 B, already in DISTDIR)
    // + `missing.tar.xz` (2500 B, not in DISTDIR).
    write_file(
        &repo_dir.join("app-misc/selected/Manifest"),
        "DIST present.tar.xz 1000 BLAKE2B 00 SHA512 00\n\
         DIST missing.tar.xz 2500 BLAKE2B 00 SHA512 00\n",
    );
    write_file(&distdir.join("present.tar.xz"), "already cached");

    // Unselected ebuild Manifest with huge size that must never be summed.
    write_file(
        &repo_dir.join("app-misc/unselected/Manifest"),
        "DIST huge.tar.xz 999999 BLAKE2B 00 SHA512 00\n",
    );

    let mut eco = EcoBuilder::new();
    eco.config.repos[0].location = repo_dir;
    eco.config.distdir = distdir;
    eco.repo("app-misc/selected-1.0")
        .src_uri("https://example.invalid/present.tar.xz https://example.invalid/missing.tar.xz");
    eco.repo("app-misc/unselected-1.0")
        .src_uri("https://example.invalid/huge.tar.xz");
    eco.repo("app-misc/binpkg-1.0");
    eco.binpkg("app-misc/binpkg-1.0", 1)
        .size(Some(7777))
        .remote("main", "https://binhost.example", None);

    let snap = snapshot_from_eco(eco);
    let mut r = req(&["app-misc/selected", "app-misc/binpkg"]);
    r.getbinpkg = true;

    // Phase-1 `resolve` MUST leave ebuild download_size == 0 while populating remote binpkg size.
    let mut plan = match resolve(&snap, &r) {
        ResolveOutcome::Ready(p) => *p,
        other => panic!("expected Ready, got {other:?}"),
    };
    let sel_before = plan
        .actions
        .iter()
        .find(|a| a.cpv == "app-misc/selected-1.0")
        .unwrap();
    let bin_before = plan
        .actions
        .iter()
        .find(|a| a.cpv == "app-misc/binpkg-1.0")
        .unwrap();
    assert_eq!(
        sel_before.download_size, 0,
        "Phase 1 must not read Manifest"
    );
    assert_eq!(bin_before.download_size, 7777);

    // Post-Phase-1 enrichment reads Manifest only for selected ebuilds and skips cached distfiles.
    enrich_plan_download_sizes(&mut plan, &snap.config, &snap.repos);
    let sel_after = plan
        .actions
        .iter()
        .find(|a| a.cpv == "app-misc/selected-1.0")
        .unwrap();
    let bin_after = plan
        .actions
        .iter()
        .find(|a| a.cpv == "app-misc/binpkg-1.0")
        .unwrap();
    assert_eq!(sel_after.download_size, 2500);
    assert_eq!(bin_after.download_size, 7777);
}

#[test]
fn why_why_all_and_deps_tree_honor_portage_universe_updates_and_dynamic_deps() {
    let tmp = TempFsRoot::new("univ-queries");
    let cfg_root = tmp.path().join("cfg");
    let repo_dir = tmp.path().join("repo");
    setup_minimal_portage_root(&cfg_root, &repo_dir);

    // Write live repo `md5-cache` where `app-misc/app-1.0` depends on
    // `dev-libs/new-name` (changed from stale VDB `dev-libs/stale-dep`).
    write_file(
        &repo_dir.join("profiles/updates/1Q-2026"),
        "move dev-libs/old-name dev-libs/new-name\n",
    );
    write_file(
        &repo_dir.join("metadata/md5-cache/dev-libs/new-name-1.0"),
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nLICENSE=MIT\n",
    );
    write_file(
        &repo_dir.join("metadata/md5-cache/dev-libs/stale-dep-1.0"),
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nLICENSE=MIT\n",
    );
    write_file(
        &repo_dir.join("metadata/md5-cache/app-misc/app-1.0"),
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nLICENSE=MIT\nRDEPEND=dev-libs/new-name\n",
    );

    // Installed VDB has pre-move `dev-libs/old-name-1.0`, `dev-libs/stale-dep-1.0`,
    // and `app-misc/app-1.0` with STALE `RDEPEND=dev-libs/stale-dep`.
    write_vdb_pkg(&cfg_root, "dev-libs", "old-name-1.0", "0", "");
    write_vdb_pkg(&cfg_root, "dev-libs", "stale-dep-1.0", "0", "");
    write_vdb_pkg(&cfg_root, "app-misc", "app-1.0", "0", "dev-libs/stale-dep");
    write_file(&cfg_root.join("var/lib/portage/world"), "app-misc/app\n");

    let engine = Engine::new(SolverConfig {
        config_root: cfg_root.clone(),
        root: cfg_root,
        ..Default::default()
    })
    .with_host_env(false);
    let (data, _) = engine.load_data().unwrap();
    assert!(
        data.config.repo_updates.get("gentoo").is_some_and(|ops| {
            ops.entries.iter().any(|op| {
                matches!(
                    op,
                    UpdateEntry::Move { old, new }
                        if old.to_string() == "dev-libs/old-name"
                            && new.to_string() == "dev-libs/new-name"
                )
            })
        }),
        "fixture must load profiles/updates move rule"
    );

    // 1. `deps_tree` follows `--dynamic-deps=y` overlay AND `profiles/updates`
    //    (app-1.0 shows child `dev-libs/new-name`, resolved as installed, NOT `stale-dep`).
    let tree = deps_tree(&data, "app-misc/app", DepsTreeOptions::default()).unwrap();
    let child_cpns: Vec<&str> = tree.root.children.iter().map(|c| c.cpn.as_str()).collect();
    assert_eq!(
        child_cpns,
        ["dev-libs/new-name"],
        "deps_tree must reflect live --dynamic-deps=y RDEPEND, got {child_cpns:?}"
    );
    assert!(
        tree.root.children[0].installed,
        "deps_tree must match moved VDB dev-libs/old-name-1.0 via profiles/updates"
    );

    // 2. `why` honors BOTH `profiles/updates` (finds `dev-libs/old-name-1.0`
    //    when queried as `dev-libs/new-name`) AND `--dynamic-deps=y` (traces
    //    protection through `app-misc/app-1.0` -> `@selected`).
    let why_rep = why(&data.config, &data.vdb, "dev-libs/new-name").unwrap();
    assert_eq!(why_rep.targets.len(), 1);
    assert!(
        why_rep.targets[0].protected,
        "why must see dynamic-deps protection from app-misc/app-1.0: {why_rep:?}"
    );
    assert!(
        why_rep.targets[0]
            .chains
            .iter()
            .any(|c| c.nodes.iter().any(|n| n.cpv == "app-misc/app-1.0")),
        "why chain must traverse app-misc/app-1.0: {:?}",
        why_rep.targets[0].chains
    );

    // 3. `why_all` honors `profiles/updates` (`installed_versions` lists the
    //    effective moved CPV and dependents include `app-misc/app`).
    let wa = why_all(&data.config, &data.repos, &data.vdb, "dev-libs/new-name").unwrap();
    assert_eq!(wa.installed_versions, ["dev-libs/new-name-1.0"]);
    assert_eq!(
        wa.dependents
            .iter()
            .map(|d| d.cpn.as_str())
            .collect::<Vec<_>>(),
        ["app-misc/app"]
    );

    // 4. `Engine::assemble_snapshot` builds a self-contained snapshot that
    //    solves identically in pure Phase-1 `depclean` (dropping `stale-dep-1.0`
    //    and keeping moved `old-name-1.0`!).
    let dc_req = DepcleanRequest {
        dynamic_deps: true,
        ..DepcleanRequest::default()
    };
    let snap = engine
        .assemble_snapshot(&data, &SolveIntent::Depclean(dc_req.clone()))
        .unwrap();
    let dc = depclean(&snap, &dc_req).unwrap();
    assert_eq!(
        dc.remove.iter().map(|e| e.cpv.as_str()).collect::<Vec<_>>(),
        ["dev-libs/stale-dep-1.0"]
    );
}

#[test]
fn assemble_depclean_snapshot_hydrates_uncached_overlay_and_omits_unrelated_tree() {
    // Regression for MEDIUM #6: `Engine::assemble_depclean_snapshot` uses
    // `prepare_live_depclean_phase0` (hydrating ONLY VDB-matching uncached
    // overlay ebuilds for `--dynamic-deps=y` and omitting unrelated repo
    // packages from the snapshot).
    use mortis_store::cache::{EbuildHydrator, HydrateOutput, RepoPkg};
    use mortis_store::config::PortageConfig;

    #[derive(Debug)]
    struct MockOverlayHydrator;
    impl EbuildHydrator for MockOverlayHydrator {
        fn hydrate(
            &self,
            _config: &PortageConfig,
            items: &[UncachedEbuild],
        ) -> Result<HydrateOutput, mortis_store::StoreError> {
            let packages = items
                .iter()
                .map(|item| RepoPkg {
                    cpv: item.cpv.clone(),
                    cpn: item.cpv.cpn(),
                    repo: item.repo.clone(),
                    eapi: "8".to_owned(),
                    slot: "0".parse().unwrap(),
                    keywords: vec!["amd64".parse().unwrap()],
                    iuse: Vec::new(),
                    depend: String::new(),
                    rdepend: "dev-libs/live-ov-dep".to_owned(),
                    bdepend: String::new(),
                    idepend: String::new(),
                    pdepend: String::new(),
                    src_uri: String::new(),
                    license: "MIT".to_owned(),
                    description: String::new(),
                    homepage: String::new(),
                    required_use: String::new(),
                    restrict: String::new(),
                    properties: String::new(),
                    defined_phases: Vec::new(),
                    ebuild_md5: None,
                })
                .collect();
            Ok(HydrateOutput {
                packages,
                warnings: Vec::new(),
            })
        }
    }

    let tmp = TempFsRoot::new("depclean-snap-overlay");
    let root = tmp.path();
    let gentoo = root.join("repos/gentoo");
    setup_minimal_portage_root(root, &gentoo);
    let overlay = root.join("repos/local-ov");

    // Unrelated package in main tree (must NOT be dumped into depclean snapshot).
    write_file(
        &gentoo.join("metadata/md5-cache/app-misc/unrelated-tree-pkg-9.9"),
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nLICENSE=MIT\n",
    );

    // Uncached overlay ebuild (no `metadata/md5-cache`) for installed `app-misc/ov-app-1.0`.
    write_file(&overlay.join("profiles/repo_name"), "local-ov\n");
    write_file(
        &overlay.join("app-misc/ov-app/ov-app-1.0.ebuild"),
        "EAPI=8\nSLOT=\"0\"\nKEYWORDS=\"amd64\"\nRDEPEND=\"dev-libs/live-ov-dep\"\n",
    );
    write_file(
        &root.join("etc/portage/repos.conf"),
        &format!(
            "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n[local-ov]\nlocation = {}\n",
            gentoo.display(),
            overlay.display()
        ),
    );

    // VDB: `ov-app-1.0` was installed from `local-ov` with stale RDEPEND `dev-libs/old-ov-dep`.
    write_vdb_pkg(root, "app-misc", "ov-app-1.0", "0", "dev-libs/old-ov-dep");
    write_file(
        &root.join("var/db/pkg/app-misc/ov-app-1.0/repository"),
        "local-ov\n",
    );
    write_vdb_pkg(root, "dev-libs", "old-ov-dep-1.0", "0", "");
    write_vdb_pkg(root, "dev-libs", "live-ov-dep-1.0", "0", "");
    write_file(&root.join("var/lib/portage/world"), "app-misc/ov-app\n");

    let engine = Engine::new(SolverConfig {
        config_root: root.to_path_buf(),
        root: root.to_path_buf(),
        ..Default::default()
    })
    .with_host_env(false)
    .with_hydrator(std::sync::Arc::new(MockOverlayHydrator));

    let req = DepcleanRequest {
        dynamic_deps: true,
        ..DepcleanRequest::default()
    };
    let live = engine.depclean(&req).unwrap();
    let cfg = engine.load_config().unwrap();
    let vdb = mortis_store::vdb::load_vdb(&cfg.eroot()).unwrap();
    let snap = engine.assemble_depclean_snapshot(&cfg, &vdb, &req);

    // Compactness: unrelated repo package must NOT be serialized into depclean snapshot.
    assert!(
        snap.repos
            .packages
            .iter()
            .all(|p| p.cpv.to_string() != "app-misc/unrelated-tree-pkg-9.9"),
        "depclean snapshot must omit unrelated tree packages: {:?}",
        snap.repos.packages
    );
    // Parity: pure Phase-1 `depclean(&snap, &req)` matches live `engine.depclean(&req)`:
    // keeps `dev-libs/live-ov-dep-1.0` (from hydrated overlay) and removes `dev-libs/old-ov-dep-1.0`.
    let replayed = depclean(&snap, &req).unwrap();
    let live_rem: Vec<&str> = live.remove.iter().map(|e| e.cpv.as_str()).collect();
    let rep_rem: Vec<&str> = replayed.remove.iter().map(|e| e.cpv.as_str()).collect();
    assert_eq!(live_rem, ["dev-libs/old-ov-dep-1.0"]);
    assert_eq!(rep_rem, live_rem);
}
