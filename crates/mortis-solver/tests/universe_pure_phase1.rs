//! Targeted Wave 2C regression tests for unified `PortageUniverse`, pure
//! Phase-1 `resolve`/`depclean` (zero disk/network/subprocess I/O),
//! `ResolveOutcome`/`SolveIntent`, post-Phase-1 `enrich_plan_download_sizes`,
//! and `why`/`why_all`/`deps_tree` projection parity.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use common::{
    EcoBuilder, TempFsRoot, configured_set, req, setup_minimal_portage_root, write_file,
    write_vdb_pkg,
};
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
    sat_req.upgrade.empty_tree = true;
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
            .insert("PORTAGE_ARCHLIST".into(), "amd64 arm64".into());
        eco.config
            .vars
            .insert("USE_EXPAND".into(), "KERNEL ELIBC FOO".into());
        eco.config
            .vars
            .insert("USE_EXPAND_HIDDEN".into(), "KERNEL ELIBC".into());
        eco.config
            .vars
            .insert("USE_EXPAND_IMPLICIT".into(), "ABI_X86".into());
        eco.config
            .vars
            .insert("USE_EXPAND_VALUES_ABI_X86".into(), "32 64".into());
        eco.config
            .vars
            .insert("IUSE_IMPLICIT".into(), "abi_x86_64 eapi5_only".into());
        eco.config.profiles[0].use_force.push("prof_forced".into());
        eco.config.profiles[0].use_mask.push("prof_masked".into());
        // Installed VDB package with stale on-disk `IUSE_EFFECTIVE`, explicit
        // `IUSE="ssl"`, and built `USE` containing EAPI < 5 implicit flags
        // (`kernel_linux`, `arm64`, `prof_forced`, `prof_masked`) PLUS non-pre5
        // flags (`foo_bar` from non-hidden USE_EXPAND, `eapi5_only` from
        // profile_iuse_effective, `test`, and `stale_noise`).
        eco.vdb("dev-libs/legacy-1.0")
            .eapi(eapi)
            .iuse("ssl")
            .use_flags(&[
                "amd64",
                "arm64",
                "ssl",
                "kernel_linux",
                "prof_forced",
                "prof_masked",
                "foo_bar",
                "eapi5_only",
                "test",
                "stale_noise",
            ])
            .iuse_effective(&["ssl", "stale_noise", "foo_bar", "eapi5_only", "test"]);
        eco.vdb("dev-libs/fallback-1.0");
        let any_of = format!("|| ( {dep_atom} dev-libs/fallback )");
        eco.vdb("app-misc/app-1.0").rdepend(&any_of);
        eco.repo("app-misc/app-1.0").rdepend(&any_of);
        eco.repo("app-misc/sat-probe-1.0").rdepend(dep_atom);
        eco.world(&["app-misc/app"]);
        snapshot_from_eco(eco)
    };

    // Case A (EAPI 4): `USE_EXPAND_HIDDEN` (`kernel_linux`), `PORTAGE_ARCHLIST`
    // (`arm64`), profile `use.force` (`prof_forced`), and profile `use.mask`
    // (`prof_masked`) ARE implicit in EAPI < 5 across BOTH SAT and `depclean`.
    for flag in ["kernel_linux", "arm64", "prof_forced", "prof_masked"] {
        let snap = build_snap("4", &format!("dev-libs/legacy[{flag}]"));
        let dc = depclean(&snap, &DepcleanRequest::default()).unwrap();
        let rem: Vec<&str> = dc.remove.iter().map(|e| e.cpv.as_str()).collect();
        assert_eq!(
            rem,
            ["dev-libs/fallback-1.0"],
            "EAPI 4 depclean must keep legacy-1.0 via pre-EAPI-5 implicit flag {flag}"
        );
        match resolve(&snap, &req(&["app-misc/sat-probe"])) {
            ResolveOutcome::Ready(plan) => assert_eq!(
                plan.actions
                    .iter()
                    .map(|a| a.cpv.as_str())
                    .collect::<Vec<_>>(),
                ["app-misc/sat-probe-1.0"],
                "EAPI 4 SAT must accept installed legacy-1.0[{flag}]"
            ),
            other => panic!("expected Ready for EAPI 4 [{flag}], got {other:?}"),
        }
    }

    // Case B (EAPI 4): non-hidden `USE_EXPAND` (`foo_bar`), EAPI 5+
    // `profile_iuse_effective` (`eapi5_only`), `"test"`, and `stale_noise` are
    // NOT implicit in EAPI < 5 and MUST be stripped in BOTH SAT and `depclean`.
    for flag in ["foo_bar", "eapi5_only", "test", "stale_noise"] {
        let snap = build_snap("4", &format!("dev-libs/legacy[{flag}]"));
        let dc = depclean(&snap, &DepcleanRequest::default()).unwrap();
        let rem: Vec<&str> = dc.remove.iter().map(|e| e.cpv.as_str()).collect();
        assert_eq!(
            rem,
            ["dev-libs/legacy-1.0"],
            "EAPI 4 depclean must strip non-implicit flag {flag} and fall back to dev-libs/fallback"
        );
        match resolve(&snap, &req(&["app-misc/sat-probe"])) {
            ResolveOutcome::Conflict(_) => {}
            other => panic!(
                "EAPI 4 SAT must reject installed legacy-1.0[{flag}] identically to depclean, got {other:?}"
            ),
        }
    }

    // Case C (EAPI 5 control): built `USE` IS unioned into `iuse_effective`, so
    // `stale_noise` / `eapi5_only` / `foo_bar` / `test` succeed in BOTH SAT and `depclean`.
    for flag in ["stale_noise", "eapi5_only", "foo_bar", "test"] {
        let snap_e5 = build_snap("5", &format!("dev-libs/legacy[{flag}]"));
        let dc_e5 = depclean(&snap_e5, &DepcleanRequest::default()).unwrap();
        let rem_e5: Vec<&str> = dc_e5.remove.iter().map(|e| e.cpv.as_str()).collect();
        assert_eq!(
            rem_e5,
            ["dev-libs/fallback-1.0"],
            "EAPI 5 depclean must keep legacy-1.0 via built USE flag {flag}"
        );
        match resolve(&snap_e5, &req(&["app-misc/sat-probe"])) {
            ResolveOutcome::Ready(plan) => assert_eq!(
                plan.actions
                    .iter()
                    .map(|a| a.cpv.as_str())
                    .collect::<Vec<_>>(),
                ["app-misc/sat-probe-1.0"]
            ),
            other => {
                panic!("EAPI 5 SAT must accept installed legacy-1.0[{flag}], got {other:?}")
            }
        }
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
    r.binpkg.getbinpkg = true;
    r.binpkg.binpkg_respect_user_patches = Some(true);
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

    // D. `SolveIntent` real JSON+zstd encode/decode round-trip preserves exact equality.
    let intent_tmp = TempFsRoot::new("solve-intent-rt");
    let resolve_intent = SolveIntent::Resolve(r);
    let depclean_intent = SolveIntent::Depclean(dc_req);
    let r_bundle = intent_tmp.path().join("resolve.json.zst");
    let d_bundle = intent_tmp.path().join("depclean.json.zst");
    let raw_opts = mortis_store::snapshot::SnapshotSanitizeOptions { raw_paths: true };
    mortis_store::snapshot::write_snapshot_bundle(&r_bundle, &snap, &resolve_intent, &raw_opts)
        .unwrap();
    let (_, dec_r): (_, SolveIntent) =
        mortis_store::snapshot::read_snapshot_bundle(&r_bundle).unwrap();
    assert_eq!(dec_r, resolve_intent);
    mortis_store::snapshot::write_snapshot_bundle(&d_bundle, &snap, &depclean_intent, &raw_opts)
        .unwrap();
    let (_, dec_d): (_, SolveIntent) =
        mortis_store::snapshot::read_snapshot_bundle(&d_bundle).unwrap();
    assert_eq!(dec_d, depclean_intent);
    assert_ne!(resolve_intent, depclean_intent);
}

#[test]
fn enrich_plan_download_sizes_reads_selected_manifests_and_skips_cached_distfiles() {
    let tmp = TempFsRoot::new("enrich-dl");
    let repo_dir = tmp.path().join("repo");
    let distdir = tmp.path().join("distfiles");
    let ro_distdir = tmp.path().join("ro-distfiles");

    // Selected ebuild Manifest: `present.tar.xz` (1000 B, already in DISTDIR),
    // `ro-cached.tar.xz` (1500 B, in PORTAGE_RO_DISTDIRS), and `missing.tar.xz` (2500 B).
    write_file(
        &repo_dir.join("app-misc/selected/Manifest"),
        "DIST present.tar.xz 1000 BLAKE2B 00 SHA512 00\n\
         DIST ro-cached.tar.xz 1500 BLAKE2B 00 SHA512 00\n\
         DIST missing.tar.xz 2500 BLAKE2B 00 SHA512 00\n",
    );
    write_file(&distdir.join("present.tar.xz"), "already cached");
    write_file(&ro_distdir.join("ro-cached.tar.xz"), "ro cached");

    // Unselected ebuild Manifest with huge size that must never be summed.
    write_file(
        &repo_dir.join("app-misc/unselected/Manifest"),
        "DIST huge.tar.xz 999999 BLAKE2B 00 SHA512 00\n",
    );

    let mut eco = EcoBuilder::new();
    eco.config.repos[0].location = repo_dir;
    eco.config.distdir = distdir;
    eco.config.vars.insert(
        "PORTAGE_RO_DISTDIRS".into(),
        ro_distdir.to_string_lossy().into_owned(),
    );
    eco.repo("app-misc/selected-1.0").src_uri(
        "https://example.invalid/present.tar.xz \
         https://example.invalid/ro-cached.tar.xz \
         https://example.invalid/missing.tar.xz",
    );
    eco.repo("app-misc/unselected-1.0")
        .src_uri("https://example.invalid/huge.tar.xz");
    eco.repo("app-misc/binpkg-1.0");
    eco.binpkg("app-misc/binpkg-1.0", 1)
        .size(Some(7777))
        .remote("main", "https://binhost.example", None);

    let snap = snapshot_from_eco(eco);
    let mut r = req(&["app-misc/selected", "app-misc/binpkg"]);
    r.binpkg.getbinpkg = true;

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
    let snap = engine.assemble_depclean_snapshot(&cfg, &vdb, &req).unwrap();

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

#[test]
fn blocker3_set_errors_static_file_categories_and_preserved_rebuild_slice() {
    use mortis_store::config::SetPluginExpander;

    #[derive(Debug)]
    struct FailingPluginExpander;
    impl SetPluginExpander for FailingPluginExpander {
        fn expand_set(
            &self,
            _config_root: &std::path::Path,
            _root: &std::path::Path,
            name: &str,
        ) -> Result<Vec<String>, String> {
            Err(format!("ModuleNotFoundError: no module for @{name}"))
        }
    }

    // 1. Broken `StaticFileSet` (`${repository:missing}`) in `@world_sets`:
    //    `expand_and_record` preserves the non-"failed to expand" TargetError,
    //    failing closed in BOTH live `depclean` (D-01) AND `assemble_depclean_snapshot`
    //    AND pure Phase-1 `depclean(&snap, ...)`.
    let mut eco = EcoBuilder::new();
    eco.vdb("app-misc/protected-1.0");
    eco.vdb("app-misc/other-1.0");
    eco.config.sets.world_sets.push("broken-static".into());
    eco.config.sets.configured_sets.insert(
        "broken-static".into(),
        ConfiguredSet {
            class: "portage.sets.files.StaticFileSet".into(),
            fields: BTreeMap::from([(
                "filename".into(),
                "${repository:missing}/sets/protected".into(),
            )]),
        },
    );
    let data = eco.build();
    let dc_req = DepcleanRequest::default();

    let live_err = Engine::depclean_loaded(&data.config, &data.vdb, &dc_req)
        .expect_err("live depclean must fail closed on broken StaticFileSet in @world_sets");
    assert!(
        live_err.to_string().contains("missing"),
        "expected missing-repository error, got: {live_err}"
    );

    let engine = Engine::new(SolverConfig::default());
    let snap_err = engine
        .assemble_depclean_snapshot(&data.config, &data.vdb, &dc_req)
        .expect_err("assemble_depclean_snapshot must fail closed on broken StaticFileSet");
    assert!(snap_err.to_string().contains("missing"), "{snap_err}");

    let raw_snap = ResolveSnapshot::new(
        data.config.clone(),
        data.repos.clone(),
        data.vdb.clone(),
        None,
        data.binpkgs.clone(),
    );
    let pure_err = depclean(&raw_snap, &dc_req)
        .expect_err("pure Phase-1 depclean must fail closed on broken StaticFileSet");
    assert!(pure_err.to_string().contains("missing"), "{pure_err}");

    // 2. Pure Phase-1 missing pre-expanded StaticFileSet (valid path, absent from
    //    `snap.expanded_sets`) fails closed instead of silently returning Vec::new().
    let mut eco_unpre = EcoBuilder::new();
    eco_unpre.vdb("app-misc/protected-1.0");
    eco_unpre.config.sets.world_sets.push("unpre".into());
    eco_unpre.config.sets.configured_sets.insert(
        "unpre".into(),
        ConfiguredSet {
            class: "portage.sets.files.StaticFileSet".into(),
            fields: BTreeMap::from([("filename".into(), "/etc/portage/sets/unpre".into())]),
        },
    );
    let snap_unpre = snapshot_from_eco(eco_unpre);
    let unpre_err = depclean(&snap_unpre, &dc_req)
        .expect_err("missing pre-expanded StaticFileSet must fail closed in pure Phase 1");
    assert!(
        unpre_err.to_string().contains("Phase-0 pre-expansion"),
        "{unpre_err}"
    );

    // 3. `ResolveSnapshot.configured_categories` wired into Phase-1 CategorySet
    //    (single vartree invalid category fails closed; multiset skips legacy
    //    unconfigured VDB category).
    let mut eco_cat = EcoBuilder::new();
    eco_cat.vdb("app-misc/ok-1.0");
    eco_cat.vdb("legacy-cat/old-1.0");
    eco_cat.repo("app-misc/ok-1.0");
    eco_cat.config.sets.configured_sets.insert(
        "bad-cat".into(),
        ConfiguredSet {
            class: "portage.sets.dbapi.CategorySet".into(),
            fields: BTreeMap::from([
                ("category".into(), "legacy-cat".into()),
                ("repository".into(), "vartree".into()),
            ]),
        },
    );
    eco_cat.config.sets.multiset_configs.insert(
        "vartree-cats".into(),
        ConfiguredSet {
            class: "portage.sets.dbapi.CategorySet".into(),
            fields: BTreeMap::from([
                ("name_pattern".into(), "inst/$category".into()),
                ("repository".into(), "vartree".into()),
            ]),
        },
    );
    let mut snap_cat = snapshot_from_eco(eco_cat);
    snap_cat.configured_categories = Some(BTreeSet::from(["app-misc".to_owned()]));

    match resolve(&snap_cat, &req(&["@bad-cat"])) {
        ResolveOutcome::Conflict(plan) => {
            let sum = &plan.conflict.as_ref().unwrap().summary;
            assert!(
                sum.contains("invalid category name 'legacy-cat'"),
                "expected invalid category diagnostic, got: {sum}"
            );
        }
        other => panic!("expected Conflict for invalid vartree CategorySet, got {other:?}"),
    }
    match resolve(&snap_cat, &req(&["@inst/legacy-cat"])) {
        ResolveOutcome::Conflict(plan) => {
            let sum = &plan.conflict.as_ref().unwrap().summary;
            assert!(
                sum.contains("unknown package set '@inst/legacy-cat'"),
                "unconfigured legacy VDB category must NOT expand via multiset: {sum}"
            );
        }
        other => panic!("expected Conflict for unconfigured multiset category, got {other:?}"),
    }

    // 4. `assemble_snapshot` and `assemble_depclean_snapshot` preserve
    //    `ModuleNotFoundError` plugin diagnostics.
    let mut eco_plug = EcoBuilder::new();
    eco_plug.vdb("app-misc/foo-1.0");
    eco_plug.config.sets.world_sets.push("plugset".into());
    eco_plug.config.sets.configured_sets.insert(
        "plugset".into(),
        ConfiguredSet {
            class: "custom.MissingPluginSet".into(),
            fields: BTreeMap::new(),
        },
    );
    let plug_data = eco_plug.build();
    let plug_engine = Engine::new(SolverConfig::default())
        .with_set_expander(std::sync::Arc::new(FailingPluginExpander));
    let err_res = plug_engine
        .assemble_snapshot(&plug_data, &SolveIntent::Resolve(req(&["@plugset"])))
        .expect_err("assemble_snapshot must preserve plugin ModuleNotFoundError");
    assert!(
        err_res.to_string().contains("ModuleNotFoundError"),
        "{err_res}"
    );
    let err_dc = plug_engine
        .assemble_depclean_snapshot(&plug_data.config, &plug_data.vdb, &dc_req)
        .expect_err("assemble_depclean_snapshot must preserve plugin ModuleNotFoundError");
    assert!(
        err_dc.to_string().contains("ModuleNotFoundError"),
        "{err_dc}"
    );

    // 5. `@preserved-rebuild` expanded AFTER prior unrelated atoms in a custom
    //    set must ONLY mark `@preserved-rebuild` atoms as `preserved_slots`,
    //    NEVER forcing rebuild of the prior unrelated installed package.
    let mut eco_pr = EcoBuilder::new();
    eco_pr.vdb("app-misc/unrelated-1.0");
    eco_pr.repo("app-misc/unrelated-1.0");
    eco_pr.vdb("app-misc/consumer-1.0");
    eco_pr.repo("app-misc/consumer-1.0");
    eco_pr.config.sets.custom.insert(
        "combo".into(),
        vec!["app-misc/unrelated".into(), "@preserved-rebuild".into()],
    );
    let mut snap_pr = snapshot_from_eco(eco_pr);
    snap_pr.expanded_sets.insert(
        "preserved-rebuild".into(),
        vec!["app-misc/consumer:0".into()],
    );
    let mut r_pr = req(&["@combo"]);
    r_pr.upgrade.update = true; // selective: unrelated must stay kept, consumer force-rebuilt!
    match resolve(&snap_pr, &r_pr) {
        ResolveOutcome::Ready(plan) => {
            let cpvs: Vec<&str> = plan.actions.iter().map(|a| a.cpv.as_str()).collect();
            assert_eq!(
                cpvs,
                ["app-misc/consumer-1.0"],
                "prior unrelated target before @preserved-rebuild must NOT be force-rebuilt"
            );
        }
        other => panic!("expected Ready for @combo, got {other:?}"),
    }

    // 6. Pure-snapshot `OwnerSet`, `ConfigFileSet` (single & multiset), and
    //    sanitized `StaticFileSet` (with `filename` stripped, shadowing a
    //    custom set of the same name) MUST all fail closed when absent from
    //    `expanded_sets` instead of silently returning empty or reading custom!
    let mut eco_own = EcoBuilder::new();
    eco_own.vdb("app-misc/modpkg-1.0");
    eco_own.config.sets.world_sets.push("module-rebuild".into());
    let snap_own = snapshot_from_eco(eco_own);
    assert!(
        depclean(&snap_own, &dc_req).is_err(),
        "pure_snapshot depclean must fail closed when OwnerSet @module-rebuild is absent from expanded_sets"
    );

    let mut eco_cfg_multi = EcoBuilder::new();
    eco_cfg_multi.vdb("app-misc/usepkg-1.0");
    eco_cfg_multi
        .config
        .sets
        .world_sets
        .push("sets/package_use".into());
    eco_cfg_multi.config.sets.multiset_configs.insert(
        "package-use-multi".into(),
        configured_set("portage.sets.files.ConfigFileSet", &[]),
    );
    let snap_cfg_multi = snapshot_from_eco(eco_cfg_multi);
    assert!(
        depclean(&snap_cfg_multi, &dc_req).is_err(),
        "pure_snapshot depclean must fail closed when multiset ConfigFileSet is absent from expanded_sets"
    );

    let mut eco_cfg_single = EcoBuilder::new();
    eco_cfg_single.vdb("app-misc/usepkg-1.0");
    eco_cfg_single
        .config
        .sets
        .world_sets
        .push("my-cfg-set".into());
    eco_cfg_single.config.sets.configured_sets.insert(
        "my-cfg-set".into(),
        configured_set(
            "portage.sets.files.ConfigFileSet",
            &[("filename", "/etc/portage/package.use")],
        ),
    );
    let snap_cfg_single = snapshot_from_eco(eco_cfg_single);
    assert!(
        depclean(&snap_cfg_single, &dc_req).is_err(),
        "pure_snapshot depclean must fail closed when single ConfigFileSet is absent from expanded_sets"
    );

    let mut eco_san_static = EcoBuilder::new();
    eco_san_static.vdb("app-misc/protected-1.0");
    eco_san_static
        .config
        .sets
        .custom
        .insert("shadowed-static".into(), vec!["app-misc/protected".into()]);
    // Simulate `sanitize_set_fields` stripping `filename` from a configured
    // `StaticFileSet` whose Phase-0 expansion failed (absent from `expanded_sets`).
    eco_san_static.config.sets.configured_sets.insert(
        "shadowed-static".into(),
        configured_set("portage.sets.files.StaticFileSet", &[]),
    );
    eco_san_static
        .config
        .sets
        .world_sets
        .push("shadowed-static".into());
    let snap_san_static = snapshot_from_eco(eco_san_static);
    assert!(
        depclean(&snap_san_static, &dc_req).is_err(),
        "sanitized configured StaticFileSet missing from expanded_sets must fail closed instead of falling back to custom set"
    );
}

#[test]
fn blocker4_usepkgonly_retains_propagated_header_for_eapi4_built_use_sets() {
    // Under `--usepkgonly`, `PortageUniverse::from_parts` must retain the
    // `propagated_header`-merged `PortageConfig` (not discard it after
    // constructing `UseEvaluator`), so:
    // 1. EAPI 4 built USE sets see `propagated_header["ARCH"]` when local
    //    `config.vars["ARCH"]` is unset;
    // 2. EAPI 8 built USE sets and `plan.use_expand` see propagated
    //    `IUSE_IMPLICIT` / `USE_EXPAND_IMPLICIT` / `USE_EXPAND_VALUES_*`.
    let mut eco = EcoBuilder::new();
    eco.config.vars.remove("ARCH");
    eco.config.profiles[0].make_defaults.remove("ARCH");
    eco.config
        .vars
        .insert("ACCEPT_KEYWORDS".into(), "amd64 riscv".into());
    eco.vdb("dev-libs/legacy-1.0")
        .eapi("4")
        .iuse("ssl")
        .use_flags(&["riscv", "ssl"]);
    eco.vdb("dev-libs/modern-1.0")
        .eapi("8")
        .iuse("ssl")
        .use_flags(&["amd64", "ssl", "extra_bin_val"]);
    eco.binpkg("app-misc/app-1.0", 1)
        .rdepend("dev-libs/legacy[riscv] dev-libs/modern[extra_bin_val]");
    let mut snap = snapshot_from_eco(eco);
    snap.binpkgs
        .propagated_header
        .insert("ARCH".into(), "riscv".into());
    snap.binpkgs
        .propagated_header
        .insert("USE_EXPAND".into(), "EXTRA_BIN".into());
    snap.binpkgs
        .propagated_header
        .insert("USE_EXPAND_IMPLICIT".into(), "EXTRA_BIN".into());
    snap.binpkgs
        .propagated_header
        .insert("USE_EXPAND_VALUES_EXTRA_BIN".into(), "val".into());

    let mut r = req(&["app-misc/app"]);
    r.binpkg.usepkg = true;
    r.binpkg.usepkgonly = true;
    match resolve(&snap, &r) {
        ResolveOutcome::Ready(plan) => {
            let cpvs: Vec<&str> = plan.actions.iter().map(|a| a.cpv.as_str()).collect();
            assert_eq!(cpvs, ["app-misc/app-1.0"]);
            assert!(
                plan.use_expand.iter().any(|u| u == "EXTRA_BIN"),
                "retained propagated_header config must populate plan.use_expand: {:?}",
                plan.use_expand
            );
        }
        other => panic!(
            "--usepkgonly must retain propagated_header for EAPI 4 & EAPI 8 built USE sets, got {other:?}"
        ),
    }
}

#[test]
fn sf4_cross_root_without_broot_vdb_fails_closed_with_broot_unsatisfied() {
    let mut eco = EcoBuilder::new();
    eco.config.root = PathBuf::from("/nonexistent/target-root");
    eco.config.broot = Some(PathBuf::from("/nonexistent/host-broot"));
    eco.repo("app-misc/eb-1.0").bdepend("dev-build/host-tool");
    eco.repo("dev-build/host-tool-1.0");
    eco.binpkg("app-misc/bp-1.0", 1)
        .idepend("dev-util/host-itool");
    eco.repo("dev-util/host-itool-1.0");
    eco.repo("app-misc/eb-blk-1.0").bdepend("!dev-build/bad");
    eco.repo("app-misc/eb-anyof-blk-1.0")
        .bdepend("|| ( !dev-build/bad dev-build/good )");
    eco.binpkg("app-misc/bp-blk-1.0", 1)
        .idepend("!dev-util/bad");

    // Deliberately leave `snap.broot_vdb = None`!
    let snap = snapshot_from_eco(eco);
    assert!(snap.broot_vdb.is_none());

    for target in ["app-misc/eb", "app-misc/eb-blk", "app-misc/eb-anyof-blk"] {
        match resolve(&snap, &req(&[target])) {
            ResolveOutcome::Conflict(plan) => {
                let c = plan.conflict.as_ref().unwrap();
                let text = format!("{} {}", c.summary, c.explanation);
                assert!(
                    text.contains("BROOT") || text.contains("BDEPEND"),
                    "cross-root {target} with missing broot_vdb must fail closed on BROOT, got: {text}"
                );
            }
            other => {
                panic!("must NOT fail open on {target} when broot_vdb is None, got {other:?}")
            }
        }
    }

    for target in ["app-misc/bp", "app-misc/bp-blk"] {
        let mut r_bp = req(&[target]);
        r_bp.binpkg.usepkg = true;
        r_bp.binpkg.usepkgonly = true;
        match resolve(&snap, &r_bp) {
            ResolveOutcome::Conflict(plan) => {
                let c = plan.conflict.as_ref().unwrap();
                let text = format!("{} {}", c.summary, c.explanation);
                assert!(
                    text.contains("BROOT") || text.contains("IDEPEND"),
                    "cross-root binpkg {target} with missing broot_vdb must fail closed on BROOT IDEPEND, got: {text}"
                );
            }
            other => {
                panic!("binpkg {target} must fail closed when broot_vdb is None, got {other:?}")
            }
        }
    }
}

#[test]
fn sf5_bare_target_move_dedup_and_installed_ambiguity_marker() {
    use mortis_solver::canonicalize_target;

    // 1. `move dev-util/meson dev-build/meson` with VDB `dev-util/meson-1.0`
    //    and repo `dev-build/meson-1.1`: bare `"meson"` resolves unambiguously
    //    across canonicalize_target, deps_tree, why, why_all, and depclean.
    let mut eco = EcoBuilder::new();
    eco.config.updates.entries.push(UpdateEntry::Move {
        old: "dev-util/meson".parse().unwrap(),
        new: "dev-build/meson".parse().unwrap(),
    });
    eco.vdb("dev-util/meson-1.0");
    eco.repo("dev-build/meson-1.1");
    eco.world(&["dev-build/meson"]);
    let data = eco.build();

    assert_eq!(
        canonicalize_target(&data, "meson").unwrap(),
        "dev-build/meson"
    );
    let tree = deps_tree(&data, "meson", DepsTreeOptions::default()).unwrap();
    assert_eq!(tree.root.cpn, "dev-build/meson");
    let why_rep = why(&data.config, &data.vdb, "meson").unwrap();
    assert_eq!(why_rep.resolved_atom, "dev-build/meson");
    let wa = why_all(&data.config, &data.repos, &data.vdb, "meson").unwrap();
    assert_eq!(wa.target_cpn, "dev-build/meson");

    // 2. Genuine ambiguity where one category was installed under its pre-move
    //    CPN: ambiguity explanation marks the post-move CPN with `[installed]`.
    let mut eco_amb = EcoBuilder::new();
    eco_amb.config.updates.entries.push(UpdateEntry::Move {
        old: "dev-util/dup".parse().unwrap(),
        new: "dev-build/dup".parse().unwrap(),
    });
    eco_amb.vdb("dev-util/dup-1.0");
    eco_amb.repo("dev-build/dup-1.0");
    eco_amb.repo("app-misc/dup-1.0");
    let data_amb = eco_amb.build();
    let err = canonicalize_target(&data_amb, "dup")
        .unwrap_err()
        .to_string();
    assert!(
        err.contains("dev-build/dup [installed]"),
        "ambiguity output must mark post-move VDB package [installed]: {err}"
    );
}

#[test]
fn sf6_dynamic_deps_empty_vdb_repo_never_overlays_and_live_move_merges_slot_op() {
    // 1. Empty `vdb.repo` MUST NOT overlay arbitrary live repo deps or reverse
    //    blockers under --dynamic-deps=y.
    let mut eco_empty = EcoBuilder::new();
    eco_empty.vdb("app-misc/app-1.0").repo_name("");
    eco_empty
        .repo("app-misc/app-1.0")
        .rdepend("dev-libs/live-only !app-misc/victim");
    eco_empty.repo("dev-libs/live-only-1.0");
    eco_empty.repo("app-misc/victim-1.0");
    eco_empty.world(&["app-misc/app"]);
    let data_empty = eco_empty.build();
    let mut r_e = req(&["@world"]);
    r_e.upgrade.update = true;
    r_e.upgrade.deep = true;
    r_e.graph.dynamic_deps = true;
    let plan_e = Engine::resolve_loaded(&data_empty, &r_e);
    assert!(plan_e.is_resolved(), "{:?}", plan_e.conflict);
    assert!(
        plan_e.actions.is_empty(),
        "empty vdb.repo must not cross-repo overlay live-only dep: {:?}",
        plan_e.actions
    );
    let mut r_blk = req(&["app-misc/victim"]);
    r_blk.graph.dynamic_deps = true;
    let plan_blk = Engine::resolve_loaded(&data_empty, &r_blk);
    assert!(
        plan_blk.is_resolved(),
        "empty vdb.repo must not inherit live repo reverse blocker: {:?}",
        plan_blk.conflict
    );
    assert_eq!(
        plan_blk
            .actions
            .iter()
            .map(|a| a.cpv.as_str())
            .collect::<Vec<_>>(),
        ["app-misc/victim-1.0"]
    );

    // 2. Live repo dep `dev-libs/oldlib:=` rewritten via `move oldlib -> newlib`
    //    BEFORE merging preserved VDB `dev-libs/oldlib:0/1=` matches in-place
    //    and preserves subslot binding cleanly.
    let mut eco_mv = EcoBuilder::new();
    eco_mv.config.updates.entries.push(UpdateEntry::Move {
        old: "dev-libs/oldlib".parse().unwrap(),
        new: "dev-libs/newlib".parse().unwrap(),
    });
    eco_mv.vdb("dev-libs/oldlib-1.0").slot("0/1");
    eco_mv
        .vdb("app-misc/consumer-1.0")
        .rdepend("dev-libs/oldlib:0/1=");
    eco_mv.repo("dev-libs/newlib-1.0").slot("0/1");
    eco_mv.repo("dev-libs/newlib-2.0").slot("0/2");
    eco_mv
        .repo("app-misc/consumer-1.0")
        .rdepend("dev-libs/oldlib:=");
    eco_mv.world(&["app-misc/consumer"]);
    let data_mv = eco_mv.build();
    let mut r_mv = req(&["dev-libs/newlib"]);
    r_mv.upgrade.update = true;
    r_mv.graph.dynamic_deps = true;
    let plan_mv = Engine::resolve_loaded(&data_mv, &r_mv);
    assert!(plan_mv.is_resolved(), "{:?}", plan_mv.conflict);
    let cpvs: Vec<&str> = plan_mv.actions.iter().map(|a| a.cpv.as_str()).collect();
    assert_eq!(cpvs, ["dev-libs/newlib-2.0", "app-misc/consumer-1.0"]);
}

#[test]
fn blocker7_and_sf9_sf10_hydration_fallback_why_fast_fail_elf_gate_and_conflict_warnings() {
    use mortis_store::cache::{EbuildHydrator, HydrateOutput};
    use mortis_store::config::PortageConfig;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Debug)]
    struct CountingFailHydrator(Arc<AtomicUsize>);
    impl EbuildHydrator for CountingFailHydrator {
        fn hydrate(
            &self,
            _config: &PortageConfig,
            _batch: &[UncachedEbuild],
        ) -> Result<HydrateOutput, mortis_store::StoreError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Err(mortis_store::StoreError::Signature(
                "mock hydrate fail".into(),
            ))
        }
    }

    // 1. Blocker 7: `resolve_with_hydration_and_snapshot` preserves `::gentoo`
    //    fallback when overlay hydration returns `updated == 0`, AND the settled
    //    snapshot replays identically to `::gentoo` (not `NeedsHydration`).
    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("local-ov", PathBuf::from("/nonexistent/local-ov"), 50);
    eco.repo("app-misc/foo-1.0").repo_name("gentoo");
    let mut data = eco.build();
    data.repos.uncached_by_cpn.insert(
        "app-misc/foo".parse().unwrap(),
        vec![UncachedEbuild {
            repo: "local-ov".into(),
            repo_location: PathBuf::from("/nonexistent/local-ov"),
            cpv: "app-misc/foo-2.0".parse().unwrap(),
            ebuild_path: PathBuf::from("/nonexistent/local-ov/app-misc/foo/foo-2.0.ebuild"),
        }],
    );
    let calls = Arc::new(AtomicUsize::new(0));
    let engine = Engine::new(SolverConfig::default())
        .with_hydrator(Arc::new(CountingFailHydrator(Arc::clone(&calls))));
    let r = req(&["app-misc/foo"]);
    let (plan, settled_snap) = engine
        .resolve_with_hydration_and_snapshot(&mut data, &r, 0)
        .unwrap();
    assert!(
        plan.is_resolved(),
        "must fall back to ::gentoo: {:?}",
        plan.conflict
    );
    assert_eq!(plan.actions[0].cpv, "app-misc/foo-1.0");
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    match resolve(&settled_snap, &r) {
        ResolveOutcome::Ready(replayed) => assert_eq!(replayed.actions[0].cpv, "app-misc/foo-1.0"),
        other => panic!("settled snapshot must replay ::gentoo fallback cleanly, got {other:?}"),
    }

    // 2. SF 9: `why` verifies installed BEFORE repo hydration, and
    //    `assemble_depclean_snapshot` skips ELF scan when `FEATURES=preserve-libs`
    //    is set without `RESTRICT=preserve-libs` or `@preserved-rebuild`.
    let tmp = TempFsRoot::new("sf9-fast");
    let root = tmp.path();
    let repo_dir = root.join("repos/gentoo");
    setup_minimal_portage_root(root, &repo_dir);
    write_vdb_pkg(root, "app-misc", "installed-1.0", "0", "");
    write_file(&root.join("var/lib/portage/world"), "app-misc/installed\n");
    let why_calls = Arc::new(AtomicUsize::new(0));
    let eng_why = Engine::new(SolverConfig {
        config_root: root.to_path_buf(),
        root: root.to_path_buf(),
        ..Default::default()
    })
    .with_host_env(false)
    .with_hydrator(Arc::new(CountingFailHydrator(Arc::clone(&why_calls))));
    assert!(eng_why.why("app-misc/not-installed").is_err());
    assert_eq!(
        why_calls.load(Ordering::SeqCst),
        0,
        "why must not invoke repo hydration for non-installed targets"
    );

    let mut cfg_pl = eng_why.load_config().unwrap();
    let vdb_pl = mortis_store::vdb::load_vdb(&cfg_pl.eroot()).unwrap();
    cfg_pl.features.insert("preserve-libs".into());
    let snap_no_elf = eng_why
        .assemble_depclean_snapshot(&cfg_pl, &vdb_pl, &DepcleanRequest::default())
        .unwrap();
    assert!(
        snap_no_elf.elf_linkage.is_none(),
        "depclean with FEATURES=preserve-libs and no RESTRICT=preserve-libs must skip ELF scan"
    );
    cfg_pl.features.remove("preserve-libs");
    let snap_with_elf = eng_why
        .assemble_depclean_snapshot(&cfg_pl, &vdb_pl, &DepcleanRequest::default())
        .unwrap();
    assert!(
        snap_with_elf.elf_linkage.is_some(),
        "depclean without FEATURES=preserve-libs must collect ELF linkage"
    );

    // 3. SF 10: `ResolveOutcome::Conflict` preserves `warnings` (incl. `filter_warnings`).
    let mut eco_c = EcoBuilder::new();
    eco_c.config.warnings.push("cfg-warn-preserved".into());
    let snap_c = snapshot_from_eco(eco_c);
    let mut r_c = req(&["app-misc/missing-target"]);
    r_c.selection.usepkg_exclude = vec!["app-misc/foo".into()];
    r_c.selection.usepkg_include = vec!["app-misc/foo".into()];
    match resolve(&snap_c, &r_c) {
        ResolveOutcome::Conflict(unsat_plan) => {
            assert!(
                unsat_plan
                    .warnings
                    .iter()
                    .any(|w| w == "cfg-warn-preserved"),
                "ResolveOutcome::Conflict must carry config warnings: {:?}",
                unsat_plan.warnings
            );
            assert!(
                unsat_plan
                    .warnings
                    .iter()
                    .any(|w| w.contains("--usepkg-exclude") && w.contains("--usepkg-include")),
                "ResolveOutcome::Conflict must carry filter_warnings: {:?}",
                unsat_plan.warnings
            );
        }
        other => panic!("expected Conflict, got {other:?}"),
    }
}
