//! Integration tests for the Cordis `NativePlanSource` -> `FetchManifest`
//! bridge (Portage `fetch()` / `probe.py` parity + Cordis `EffectPlan`
//! fail-fast digest collision detection).

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use common::{EcoBuilder, req};
use mortis_plan::{ActionKind, PlanSource, SignaturePolicy};
use mortis_solver::{Engine, FetchPlanner, NativePlanSource, SolverConfig};
use mortis_store::config::BinrepoConfig;

#[test]
fn native_plan_source_fetch_manifest_parity() {
    let tmp = std::env::temp_dir().join(format!("mortis-solver-bridge-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let repo_dir = tmp.join("repo");
    fs::create_dir_all(repo_dir.join("app-misc/alpha")).unwrap();
    fs::create_dir_all(repo_dir.join("app-misc/beta")).unwrap();
    fs::create_dir_all(repo_dir.join("app-misc/gamma")).unwrap();

    fs::write(
        repo_dir.join("app-misc/alpha/Manifest"),
        "DIST alpha-1.0.tar.gz 1000 BLAKE2B aa11 SHA512 bb22\n\
         DIST alpha-data.bin 3000 BLAKE2B cc33 SHA512 dd44\n\
         DIST common-1.tar.gz 500 BLAKE2B ee55 SHA512 ff66\n",
    )
    .unwrap();
    fs::write(
        repo_dir.join("app-misc/beta/Manifest"),
        "DIST beta-2.0.zip 2000 BLAKE2B 1122 SHA512 3344\n\
         DIST beta-free.tar.gz 2500 BLAKE2B 5566 SHA512 7788\n",
    )
    .unwrap();
    fs::write(
        repo_dir.join("app-misc/gamma/Manifest"),
        "DIST gamma-1.0.tar.gz 4000 BLAKE2B 99aa SHA512 bbcc\n\
         DIST common-1.tar.gz 500 BLAKE2B ee55 SHA512 ff66\n",
    )
    .unwrap();

    let mut eco = EcoBuilder::new();
    eco.add_repo_cfg("gentoo", repo_dir.clone(), -1000);
    eco.config.distdir = tmp.join("distfiles");
    eco.config.pkgdir = tmp.join("binpkgs");
    eco.config.local_mirrors = vec!["https://local.example/mirror".into()];
    eco.config.gentoo_mirrors = vec!["https://mirror.example/gentoo".into()];
    eco.config.thirdparty_mirrors.insert(
        "gnu".into(),
        vec![
            "https://ftp.example.org/gnu".into(),
            "https://alt.example.net/gnu".into(),
        ],
    );
    eco.config
        .custom_mirrors
        .insert("gnu".into(), vec!["https://custom.example/gnu".into()]);
    eco.config.binrepos.push(BinrepoConfig {
        name: "testbin".into(),
        sync_uri: "https://binhost.example/amd64".into(),
        location: Some(tmp.join("cache/binhost/testbin")),
        priority: 10,
        verify_signature: Some(true),
        frozen: false,
        ..Default::default()
    });

    eco.repo("app-misc/alpha-1.0")
        .iuse("doc")
        .src_uri(
            "https://a.example/alpha-1.0.tar.gz https://b.example/alpha-1.0.tar.gz \
             https://a.example/get?id=7 -> alpha-data.bin \
             doc? ( https://a.example/alpha-doc.tar.gz ) \
             https://a.example/common-1.tar.gz",
        )
        .rdepend("app-misc/beta app-misc/gamma dev-libs/delta");
    eco.repo("app-misc/beta-2.0").restrict("fetch").src_uri(
        "https://beta.example/beta-2.0.zip \
             fetch+https://beta.example/beta-free.tar.gz",
    );
    eco.repo("app-misc/gamma-1.0")
        .restrict("primaryuri mirror")
        .src_uri("https://g1.example/gamma-1.0.tar.gz mirror://gnu/gamma/gamma-1.0.tar.gz https://g1.example/common-1.tar.gz");
    eco.repo("app-misc/hybrid-live-9999")
        .properties("live")
        .src_uri("https://h.example/vendor.tar.gz");
    eco.binpkg("dev-libs/delta-1.0", 3).remote(
        "testbin",
        "https://binhost.example/amd64",
        Some(true),
    );

    let data = eco.build();
    let mut r = req(&["app-misc/alpha", "app-misc/hybrid-live"]);
    r.binpkg.getbinpkg = true;
    let manifest = Engine::build_manifest_loaded(&data, &r).unwrap();

    // Parity: building a FetchManifest from an already-resolved ResolvePlan via
    // `Engine::build_manifest_for_plan` and `FetchPlanner` matches `build_manifest_loaded`.
    let plan = Engine::resolve_loaded(&data, &r);
    assert!(plan.is_resolved());
    let from_plan = Engine::build_manifest_for_plan(&data, &plan).unwrap();
    assert_eq!(from_plan, manifest);

    // Per-action manifest via reusable `FetchPlanner` returns only that action's
    // distfiles or remote binpkg.
    let mut planner = FetchPlanner::new(&data);
    let beta_action = plan
        .actions
        .iter()
        .find(|a| a.cpv == "app-misc/beta-2.0")
        .unwrap();
    let beta_manifest = planner.manifest_for_action(beta_action).unwrap();
    assert_eq!(beta_manifest.distfiles.len(), 2);
    assert!(beta_manifest.binpkgs.is_empty());
    assert!(
        beta_manifest
            .distfiles
            .iter()
            .all(|d| d.owners == ["app-misc/beta-2.0::gentoo"])
    );

    let delta_action = plan
        .actions
        .iter()
        .find(|a| a.cpv == "dev-libs/delta-1.0" && a.kind == ActionKind::Binpkg)
        .unwrap();
    let delta_manifest = Engine::build_manifest_for_action(&data, delta_action).unwrap();
    assert!(delta_manifest.distfiles.is_empty());
    assert_eq!(delta_manifest.binpkgs.len(), 1);
    assert_eq!(delta_manifest.binpkgs[0].cpv, "dev-libs/delta-1.0");
    assert_eq!(delta_manifest.binpkgs[0].build_id, Some(3));

    // Unsat plans fail cleanly in `build_manifest_for_plan`.
    let unsat = Engine::resolve_loaded(&data, &req(&["app-misc/nonexistent"]));
    assert!(!unsat.is_resolved());
    assert!(Engine::build_manifest_for_plan(&data, &unsat).is_err());

    assert_eq!(
        manifest.settings.local_mirrors,
        ["https://local.example/mirror"]
    );
    assert_eq!(manifest.settings.mirrors, ["https://mirror.example/gentoo"]);

    let get = |name: &str| {
        manifest
            .distfiles
            .iter()
            .find(|d| d.filename == name)
            .unwrap_or_else(|| panic!("missing distfile {name}"))
    };
    assert!(
        !manifest
            .distfiles
            .iter()
            .any(|d| d.filename == "alpha-doc.tar.gz")
    );
    assert_eq!(
        get("alpha-1.0.tar.gz").uris,
        [
            "https://b.example/alpha-1.0.tar.gz",
            "https://a.example/alpha-1.0.tar.gz"
        ]
    );
    assert_eq!(get("alpha-data.bin").uris, ["https://a.example/get?id=7"]);
    assert_eq!(get("alpha-data.bin").size, Some(3000));

    let beta = get("beta-2.0.zip");
    assert!(beta.restrict.fetch && beta.restrict.mirror && beta.uris.is_empty());
    let beta_free = get("beta-free.tar.gz");
    assert!(!beta_free.restrict.fetch && beta_free.restrict.mirror);
    assert_eq!(beta_free.uris, ["https://beta.example/beta-free.tar.gz"]);

    let gamma = get("gamma-1.0.tar.gz");
    assert!(gamma.restrict.primaryuri && gamma.restrict.mirror);
    assert_eq!(
        gamma.uris,
        [
            "https://g1.example/gamma-1.0.tar.gz",
            "https://ftp.example.org/gnu/gamma/gamma-1.0.tar.gz",
            "https://alt.example.net/gnu/gamma/gamma-1.0.tar.gz",
            "https://custom.example/gnu/gamma/gamma-1.0.tar.gz"
        ]
    );

    let common = get("common-1.tar.gz");
    assert_eq!(common.owners.len(), 2);
    assert!(common.restrict.mirror && common.restrict.primaryuri);

    assert_eq!(
        get("vendor.tar.gz").uris,
        ["https://h.example/vendor.tar.gz"]
    );

    assert_eq!(manifest.binpkgs.len(), 1);
    let b = &manifest.binpkgs[0];
    assert_eq!(b.cpv, "dev-libs/delta-1.0");
    assert_eq!(b.build_id, Some(3));
    assert_eq!(b.signature, SignaturePolicy::Required);
    assert_eq!(
        b.base_dir.as_deref(),
        Some(tmp.join("cache/binhost/testbin").as_path())
    );
    assert_eq!(b.path, Path::new("dev-libs/delta/delta-1.0-3.gpkg.tar"));
    assert_eq!(
        b.uris,
        ["https://binhost.example/amd64/dev-libs/delta/delta-1.0-3.gpkg.tar"]
    );

    // Cordis EffectPlan fail-fast on conflicting Manifest digests!
    fs::write(
        repo_dir.join("app-misc/gamma/Manifest"),
        "DIST gamma-1.0.tar.gz 4000 BLAKE2B 99aa SHA512 bbcc\n\
         DIST common-1.tar.gz 999 BLAKE2B 0000 SHA512 0000\n",
    )
    .unwrap();
    let coll = Engine::build_manifest_loaded(&data, &r).unwrap_err();
    assert!(
        coll.to_string().contains("effect collision"),
        "expected EffectCollision, got: {coll}"
    );

    // End-to-end on-disk `NativePlanSource::load` via `SolverConfig`.
    write_disk_fixture(&tmp);
    let nps = NativePlanSource::new(
        SolverConfig {
            config_root: tmp.join("fs"),
            root: tmp.join("fs"),
            ..Default::default()
        },
        req(&["app-misc/diskpkg"]),
    )
    .with_host_env(false);
    let disk_manifest = nps.load().unwrap();
    assert_eq!(disk_manifest.distfiles.len(), 1);
    assert_eq!(disk_manifest.distfiles[0].filename, "diskpkg-1.0.tar.xz");
    assert_eq!(disk_manifest.distfiles[0].size, Some(1234));

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn portage_binhost_pkgdir_allocation_and_collisions() {
    let tmp = std::env::temp_dir().join(format!("mortis-pkgdir-alloc-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp);
    let pkgdir = tmp.join("pkgdir");
    fs::create_dir_all(&pkgdir).unwrap();

    let make_data = |multi: bool| {
        let mut eco = EcoBuilder::new();
        eco.config.pkgdir = pkgdir.clone();
        if multi {
            eco.config.features.insert("binpkg-multi-instance".into());
        }
        eco.config.binrepos.push(BinrepoConfig {
            name: "hostbin".into(),
            sync_uri: "https://binhost.example/amd64".into(),
            location: None,
            priority: 10,
            verify_signature: None,
            frozen: false,
            ..Default::default()
        });
        eco.binpkg("dev-libs/delta-1.0", 3).remote(
            "hostbin",
            "https://binhost.example/amd64",
            None,
        );
        eco.build()
    };

    let mut r = req(&["dev-libs/delta"]);
    r.binpkg.getbinpkg = true;

    // (a) Without binpkg-multi-instance: flat `<cpv>.gpkg.tar`.
    let m_flat = Engine::build_manifest_loaded(&make_data(false), &r).unwrap();
    assert_eq!(m_flat.binpkgs[0].base_dir, None);
    assert_eq!(
        m_flat.binpkgs[0].path,
        Path::new("dev-libs/delta-1.0.gpkg.tar")
    );
    assert_eq!(m_flat.binpkgs[0].signature, SignaturePolicy::IfPresent);

    // (b) With binpkg-multi-instance and empty PKGDIR: `<cat>/<pkg>/<pf>-3.gpkg.tar`.
    let data_multi = make_data(true);
    let m_free = Engine::build_manifest_loaded(&data_multi, &r).unwrap();
    let expected_rel = Path::new("dev-libs/delta/delta-1.0-3.gpkg.tar");
    assert_eq!(m_free.binpkgs[0].path, expected_rel);

    // (c) Colliding file at `-3.gpkg.tar` (different size/mtime) -> bumps to `-4.gpkg.tar`.
    let slot3 = pkgdir.join(expected_rel);
    fs::create_dir_all(slot3.parent().unwrap()).unwrap();
    fs::write(&slot3, b"colliding-bytes").unwrap();
    let m_bump = Engine::build_manifest_loaded(&data_multi, &r).unwrap();
    assert_eq!(
        m_bump.binpkgs[0].path,
        Path::new("dev-libs/delta/delta-1.0-4.gpkg.tar")
    );

    // (d) Matching (size, mtime) at `-3.gpkg.tar` -> idempotent reuse of `-3.gpkg.tar`.
    let matched_bytes = vec![0u8; 4096];
    fs::write(&slot3, &matched_bytes).unwrap();
    let mtime = std::fs::metadata(&slot3).unwrap();
    use std::os::unix::fs::MetadataExt;
    let mut eco_idem = EcoBuilder::new();
    eco_idem.config.pkgdir = pkgdir.clone();
    eco_idem
        .config
        .features
        .insert("binpkg-multi-instance".into());
    eco_idem.config.binrepos.push(BinrepoConfig {
        name: "hostbin".into(),
        sync_uri: "https://binhost.example/amd64".into(),
        location: None,
        priority: 10,
        verify_signature: None,
        frozen: false,
        ..Default::default()
    });
    let mut bm = eco_idem.binpkg("dev-libs/delta-1.0", 3);
    bm.remote("hostbin", "https://binhost.example/amd64", None);
    bm.0.mtime = Some(mtime.mtime());
    let m_idem = Engine::build_manifest_loaded(&eco_idem.build(), &r).unwrap();
    assert_eq!(m_idem.binpkgs[0].path, expected_rel);

    let _ = fs::remove_dir_all(&tmp);
}

fn write_disk_fixture(base: &Path) {
    let root = base.join("fs");
    let repo = root.join("var/db/repos/test");
    let prof = repo.join("profiles/default");
    fs::create_dir_all(root.join("etc/portage/repos.conf")).unwrap();
    fs::create_dir_all(&prof).unwrap();
    fs::create_dir_all(repo.join("metadata/md5-cache/app-misc")).unwrap();
    fs::create_dir_all(repo.join("app-misc/diskpkg")).unwrap();

    fs::write(
        root.join("etc/portage/repos.conf/test.conf"),
        format!(
            "[DEFAULT]\nmain-repo = test\n[test]\nlocation = {}\n",
            repo.display()
        ),
    )
    .unwrap();
    fs::write(prof.join("eapi"), "8\n").unwrap();
    fs::write(
        prof.join("make.defaults"),
        "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\nACCEPT_LICENSE=\"*\"\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(&prof, root.join("etc/portage/make.profile")).unwrap();
    fs::write(
        root.join("etc/portage/make.conf"),
        format!(
            "DISTDIR=\"{}\"\nPKGDIR=\"{}\"\n",
            root.join("dist").display(),
            root.join("pkg").display()
        ),
    )
    .unwrap();
    fs::write(
        repo.join("metadata/md5-cache/app-misc/diskpkg-1.0"),
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\nLICENSE=MIT\nSRC_URI=https://example.org/diskpkg-1.0.tar.xz\n",
    )
    .unwrap();
    fs::write(
        repo.join("app-misc/diskpkg/Manifest"),
        "DIST diskpkg-1.0.tar.xz 1234 BLAKE2B 1234abcd SHA512 5678ef01\n",
    )
    .unwrap();
}

#[test]
fn sec7_fetch_bridge_propagates_cross_origin_and_rejects_downgrade_and_par11_ro_distdirs() {
    let mut eco = EcoBuilder::new();
    eco.config.ro_distdirs = vec![
        PathBuf::from("/mnt/ro-dist1"),
        PathBuf::from("/mnt/ro-dist2"),
    ];
    eco.config.binrepos.push(BinrepoConfig {
        name: "same".into(),
        sync_uri: "https://binhost.example/amd64".into(),
        priority: 10,
        ..Default::default()
    });
    eco.config.binrepos.push(BinrepoConfig {
        name: "cross".into(),
        sync_uri: "https://binhost.example/amd64".into(),
        priority: 10,
        ..Default::default()
    });
    eco.config.binrepos.push(BinrepoConfig {
        name: "downgrade".into(),
        sync_uri: "https://secure.example/amd64".into(),
        priority: 10,
        ..Default::default()
    });

    eco.binpkg("app-misc/same-1.0", 1)
        .remote("same", "https://binhost.example:443/subpath", None);
    eco.binpkg("app-misc/cross-1.0", 1)
        .remote("cross", "https://cdn.other.example/amd64", None);
    eco.binpkg("app-misc/down-1.0", 1)
        .remote("downgrade", "http://secure.example/amd64", None);

    let data = eco.build();
    let mut r_ok = req(&["app-misc/same", "app-misc/cross"]);
    r_ok.binpkg.getbinpkg = true;
    let m = Engine::build_manifest_loaded(&data, &r_ok).unwrap();
    assert_eq!(
        m.settings.ro_distdirs,
        vec![
            PathBuf::from("/mnt/ro-dist1"),
            PathBuf::from("/mnt/ro-dist2"),
        ]
    );
    let b_same = m
        .binpkgs
        .iter()
        .find(|b| b.cpv == "app-misc/same-1.0")
        .unwrap();
    let b_cross = m
        .binpkgs
        .iter()
        .find(|b| b.cpv == "app-misc/cross-1.0")
        .unwrap();
    assert!(
        !b_same.cross_origin,
        "same origin must not set cross_origin"
    );
    assert!(
        b_cross.cross_origin,
        "different host URI must set cross_origin"
    );

    // HTTPS -> HTTP downgrade in remote binpkg base_uri fails closed in fetch_bridge.
    let mut r_down = req(&["app-misc/down"]);
    r_down.binpkg.getbinpkg = true;
    let err = Engine::build_manifest_loaded(&data, &r_down).unwrap_err();
    assert!(err.to_string().contains("downgrade"), "{err}");
}
