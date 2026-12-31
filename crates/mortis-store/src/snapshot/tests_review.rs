use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::os::unix::fs::symlink;
use std::path::PathBuf;

use mortis_pms::{Cpv, IuseEntry, Keyword, Slot};

use crate::StoreError;
use crate::cache::{RepoIndex, UncachedEbuild};
use crate::config::{BinrepoConfig, ConfiguredSet, LoadOptions, PortageConfig, RepoConfig};
use crate::elf::scan_elf_file;
use crate::packages::BinpkgIndex;
use crate::use_eval::{PkgMeta, UseEvaluator};
use crate::vdb::VdbIndex;

use super::elf::{ElfLinkageSnapshot, PkgElfSnapshot, collect_elf_linkage};
use super::tests::{
    DummyIntent, TempDir, build_minimal_elf64_so, build_rich_snapshot, sample_repo_pkg,
    sample_vdb_pkg,
};
use super::{
    ResolveSnapshot, SNAPSHOT_SCHEMA_VERSION, SnapshotSanitizeOptions, SnapshotWireDto,
    read_snapshot_bundle, read_snapshot_bundle_with_limits, sanitize_snapshot,
    write_snapshot_bundle,
};

#[test]
fn blocker2_is_user_profile_with_explicit_eapi_preserves_updates_across_sanitized_replay() {
    let dir = TempDir::new("user-profile-replay");
    let gentoo = dir.0.join("repos/gentoo");
    dir.write(
        "etc/portage/repos.conf/gentoo.conf",
        format!(
            "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n",
            gentoo.display()
        ),
    );
    dir.write("repos/gentoo/profiles/repo_name", "gentoo\n");
    dir.write("repos/gentoo/profiles/base/eapi", "8\n");
    dir.write(
        "repos/gentoo/profiles/base/make.defaults",
        "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\n",
    );
    dir.write(
        "repos/gentoo/profiles/updates/1Q-2025",
        "move dev-libs/old-pkg dev-libs/new-pkg\n",
    );
    fs::create_dir_all(dir.0.join("etc/portage")).unwrap();
    symlink(
        gentoo.join("profiles/base"),
        dir.0.join("etc/portage/make.profile"),
    )
    .unwrap();
    // `/etc/portage/profile` WITH explicit `eapi = 8` (`user_config == false`,
    // `is_user_profile == true`).
    dir.write("etc/portage/profile/eapi", "8\n");
    dir.write(
        "etc/portage/profile/package.use",
        "dev-libs/old-pkg from_user_prof\n",
    );

    let cfg = PortageConfig::load(&LoadOptions {
        config_root: dir.0.clone(),
        root: dir.0.clone(),
        ..Default::default()
    })
    .unwrap();
    let user_node = cfg.profiles.last().unwrap();
    assert!(user_node.is_user_profile);
    assert!(!user_node.user_config);

    let raw_snap = ResolveSnapshot::new(
        cfg,
        RepoIndex::default(),
        VdbIndex::default(),
        None,
        BinpkgIndex::default(),
    );
    let bundle = dir.0.join("user-profile.json.zst");
    let intent = DummyIntent {
        mode: "resolve".into(),
        targets: vec!["dev-libs/new-pkg".into()],
    };
    write_snapshot_bundle(
        &bundle,
        &raw_snap,
        &intent,
        &SnapshotSanitizeOptions { raw_paths: false },
    )
    .unwrap();

    // Delete the entire host profile tree before replay to guarantee zero disk I/O.
    fs::remove_dir_all(dir.0.join("etc")).unwrap();

    let (replayed, _): (_, DummyIntent) = read_snapshot_bundle(&bundle).unwrap();
    assert_eq!(
        replayed.config.profiles.last().unwrap().path,
        PathBuf::from("/profiles/1")
    );
    assert!(replayed.config.profiles.last().unwrap().is_user_profile);

    let eval = UseEvaluator::new(&replayed.config);
    let cpv: Cpv = "dev-libs/new-pkg-1.0".parse().unwrap();
    let slot: Slot = "0".parse().unwrap();
    let kws = [Keyword::Stable("amd64".into())];
    let iuse = [IuseEntry {
        flag: "from_user_prof".into(),
        default: None,
    }];
    let meta = PkgMeta {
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
    assert!(
        eval.eval_use(&meta).enabled.contains("from_user_prof"),
        "replayed /etc/portage/profile with explicit eapi must still rewrite profiles/updates"
    );
}

#[test]
fn blocker2_package_env_source_and_chained_expansion_zero_fs_phase1_and_replay_parity() {
    let dir = TempDir::new("pkg-env-zero-fs");
    let gentoo = dir.0.join("repos/gentoo");
    dir.write(
        "etc/portage/repos.conf/gentoo.conf",
        format!(
            "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n",
            gentoo.display()
        ),
    );
    dir.write("repos/gentoo/profiles/repo_name", "gentoo\n");
    dir.write("repos/gentoo/profiles/base/eapi", "8\n");
    dir.write(
        "repos/gentoo/profiles/base/make.defaults",
        "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\n",
    );
    fs::create_dir_all(dir.0.join("etc/portage")).unwrap();
    symlink(
        gentoo.join("profiles/base"),
        dir.0.join("etc/portage/make.profile"),
    )
    .unwrap();

    dir.write(
        "etc/portage/env/helper.conf",
        "MY_HELPER=\"u1\"\nSECRET_TOKEN=\"must_never_leak\"\n",
    );
    dir.write(
        "etc/portage/env/first.conf",
        "source helper.conf\nUSE=\"${MY_HELPER}\"\n",
    );
    dir.write(
        "etc/portage/env/second.conf",
        "USE=\"${MY_HELPER} u2\"\nALLOW_TEST=\"network\"\n",
    );
    dir.write(
        "etc/portage/package.env",
        "app-misc/same first.conf second.conf\napp-misc/* first.conf\napp-misc/split second.conf\n",
    );

    let cfg = PortageConfig::load(&LoadOptions {
        config_root: dir.0.clone(),
        root: dir.0.clone(),
        ..Default::default()
    })
    .unwrap();

    // Delete `/etc/portage/env` BEFORE Phase-1 `UseEvaluator` runs to prove zero FS I/O.
    fs::remove_dir_all(dir.0.join("etc/portage/env")).unwrap();

    let eval_live = UseEvaluator::new(&cfg);
    let slot: Slot = "0".parse().unwrap();
    let kws = [Keyword::Stable("amd64".into())];
    let iuse = [
        IuseEntry {
            flag: "u1".into(),
            default: None,
        },
        IuseEntry {
            flag: "u2".into(),
            default: None,
        },
    ];
    for cpv_str in ["app-misc/same-1.0", "app-misc/split-1.0"] {
        let cpv: Cpv = cpv_str.parse().unwrap();
        let meta = PkgMeta {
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
        let eff = eval_live.eval_use(&meta);
        assert!(
            eff.enabled.contains("u1") && eff.enabled.contains("u2"),
            "live zero-FS Phase 1 must expand sourced & chained package.env for {cpv_str}: {:?}",
            eff.enabled
        );
    }

    // Round-trip through sanitized snapshot bundle: secrets stripped, USE identical!
    let raw_snap = ResolveSnapshot::new(
        cfg,
        RepoIndex::default(),
        VdbIndex::default(),
        None,
        BinpkgIndex::default(),
    );
    let bundle = dir.0.join("env-replay.json.zst");
    write_snapshot_bundle(
        &bundle,
        &raw_snap,
        &DummyIntent {
            mode: "resolve".into(),
            targets: vec![],
        },
        &SnapshotSanitizeOptions { raw_paths: false },
    )
    .unwrap();

    let mut json_text = String::new();
    zstd::stream::read::Decoder::new(fs::File::open(&bundle).unwrap())
        .unwrap()
        .read_to_string(&mut json_text)
        .unwrap();
    assert!(!json_text.contains("must_never_leak"));
    assert!(!json_text.contains("MY_HELPER"));

    let (replayed, _): (_, DummyIntent) = read_snapshot_bundle(&bundle).unwrap();
    let eval_replay = UseEvaluator::new(&replayed.config);
    for cpv_str in ["app-misc/same-1.0", "app-misc/split-1.0"] {
        let cpv: Cpv = cpv_str.parse().unwrap();
        let meta = PkgMeta {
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
        let eff = eval_replay.eval_use(&meta);
        assert!(
            eff.enabled.contains("u1") && eff.enabled.contains("u2"),
            "replayed sanitized snapshot must match live chained package.env for {cpv_str}: {:?}",
            eff.enabled
        );
    }
}

#[test]
fn blocker3_configured_categories_roundtrips_none_empty_and_populated() {
    let dir = TempDir::new("cfg-cats");
    let intent = DummyIntent {
        mode: "resolve".into(),
        targets: vec![],
    };

    for cats in [
        None,
        Some(BTreeSet::new()),
        Some(BTreeSet::from([
            "app-misc".to_owned(),
            "dev-libs".to_owned(),
        ])),
    ] {
        let mut snap = ResolveSnapshot::new(
            PortageConfig::default(),
            RepoIndex::default(),
            VdbIndex::default(),
            None,
            BinpkgIndex::default(),
        );
        snap.configured_categories = cats.clone();
        let path = dir.0.join(format!("cats-{}.json.zst", cats.is_some()));
        write_snapshot_bundle(&path, &snap, &intent, &SnapshotSanitizeOptions::default()).unwrap();
        let (loaded, _): (_, DummyIntent) = read_snapshot_bundle(&path).unwrap();
        assert_eq!(loaded.configured_categories, cats);
    }
}

#[test]
fn blocker5_home_root_left_boundary_and_single_pass_non_cascading() {
    let mut snap = build_rich_snapshot("/home", false);
    snap.config.vars.insert("HOME".into(), "/root".into());
    snap.config
        .env_overrides
        .insert("HOME".into(), "/home/alice".into());
    snap.config.distdir = PathBuf::from("/tmp/my-dist");
    snap.config.root = PathBuf::from("/distfiles");
    snap.config.warnings = vec![
        "/usr/lib64/root/libCore.so".into(),
        "https://mirror.example/root/gentoo".into(),
        "prefix-/root/stay and prefix_/root/stay".into(),
        "/root/.bashrc".into(),
        "file:///root/repo".into(),
        "LD_LIBRARY_PATH=/opt:/root/lib".into(),
        "/home/alice/project".into(),
        "/tmp/my-dist/foo.tar.xz".into(),
    ];

    let san = sanitize_snapshot(&snap, &SnapshotSanitizeOptions { raw_paths: false });
    let w = &san.config.warnings;

    // Must NOT corrupt `/usr/lib64/root/...`, URL paths, or dash/underscore-preceded `/root`.
    assert_eq!(w[0], "/usr/lib64/root/libCore.so");
    assert_eq!(w[1], "https://mirror.example/root/gentoo");
    assert_eq!(w[2], "prefix-/root/stay and prefix_/root/stay");

    // Must scrub valid left-boundary occurrences of `/root`.
    assert_eq!(w[3], "/home/redacted/.bashrc");
    assert_eq!(w[4], "file:///home/redacted/repo");
    assert_eq!(w[5], "LD_LIBRARY_PATH=/opt:/home/redacted/lib");

    // Must NOT cascade `/home/alice` -> `/home/redacted` through `config_root=/home -> /`!
    assert_eq!(w[6], "/home/redacted/project");
    // Must NOT cascade `/tmp/my-dist` -> `/distfiles` through `root=/distfiles -> /target-root`!
    assert_eq!(w[7], "/distfiles/foo.tar.xz");
}

#[test]
fn blocker6_sf1_sf3_clears_sync_opts_sets_conf_allowlists_vars_and_redacts_uris() {
    let host_prefix = "/home/alice/work";
    let mut snap = build_rich_snapshot(host_prefix, false);

    // Blocker 6: rsync `-c --password-file`, bundled `-aze`, git proxy/sslCert/--config-env.
    snap.config.repos[0].sync_rsync_extra_opts = vec![
        "-c".into(),
        "--password-file".into(),
        "/etc/rsync.secret".into(),
        "-aze".into(),
        "ssh -i /home/alice/.ssh/id_ed25519".into(),
    ];
    snap.config.repos[0].sync_git_clone_extra_opts = vec![
        "-c".into(),
        "http.proxy=http://u:p@proxy.corp:8080".into(),
        "-c".into(),
        "http.sslCert=/etc/certs/client.pem".into(),
        "--config-env=http.extraHeader=SECRET_HDR".into(),
    ];
    snap.config.repos[0].sync_git_pull_extra_opts = vec!["--rebase".into()];

    // Blocker 6: sets.conf & configured_sets/multiset_configs secrets vs Phase-1 keys.
    snap.config.sets.sets_conf.insert(
        "secret-plugin".into(),
        BTreeMap::from([("api_key".into(), "sets_conf_secret".into())]),
    );
    snap.config.sets.configured_sets.insert(
        "var-and-secrets".into(),
        ConfiguredSet {
            class: "portage.sets.dbapi.VariableSet".into(),
            fields: BTreeMap::from([
                ("variable".into(), "PROPERTIES".into()),
                ("includes".into(), "live".into()),
                ("api_key".into(), "cfg_set_api_secret".into()),
                ("token".into(), "cfg_set_tok".into()),
                ("password".into(), "cfg_set_pw".into()),
                ("http_proxy".into(), "http://proxy.internal".into()),
                ("directory".into(), "/srv/private/sets".into()),
                ("filename".into(), "/srv/private/set.txt".into()),
                ("files".into(), "/srv/private/owned".into()),
            ]),
        },
    );
    snap.config.sets.multiset_configs.insert(
        "cats".into(),
        ConfiguredSet {
            class: "portage.sets.dbapi.CategorySet".into(),
            fields: BTreeMap::from([
                ("categories".into(), "app-misc dev-libs".into()),
                ("repository".into(), "vartree".into()),
                ("name_pattern".into(), "$category/*".into()),
                ("token".into(), "multiset_tok_secret".into()),
                ("directory".into(), "/srv/private/multi".into()),
            ]),
        },
    );

    // SF 1: ALLOW_TEST + USE_EXPAND_HIDDEN survive; overly broad prefixes stripped.
    snap.config
        .vars
        .insert("ALLOW_TEST".into(), "network".into());
    snap.config
        .vars
        .insert("USE_EXPAND_HIDDEN".into(), "ELIBC KERNEL".into());
    snap.config.vars.insert("ELIBC".into(), "glibc".into());
    snap.config.vars.insert("KERNEL".into(), "linux".into());
    snap.config.vars.insert("ABI".into(), "amd64".into());
    snap.config.vars.insert("ABI_X86".into(), "64".into());
    snap.config
        .vars
        .insert("ACCEPT_CHOSTS".into(), "x86_64-*".into());
    snap.config
        .vars
        .insert("CONFIG_PROTECT_MASK".into(), "/etc/env.d".into());
    snap.config
        .vars
        .insert("ACCEPT_CUSTOM_LEAK".into(), "bad_accept".into());
    snap.config
        .vars
        .insert("CONFIG_PROTECT_EXTRA".into(), "bad_cp".into());
    snap.config
        .vars
        .insert("ABIGAIL_PRIVATE".into(), "bad_abi".into());
    snap.config
        .vars
        .insert("USE_EXPAND_CUSTOM".into(), "bad_ue".into());

    // SF 3: RepoPkg/VdbPkg `file://`, `file:/`, host prefixes, plus `sanitize_uri_or_local` variants.
    let mut rpkg = sample_repo_pkg("app-misc/uris-1.0", "gentoo");
    rpkg.src_uri = format!(
        "file:///srv/secret/a.tar.xz file:/srv/secret/b.tar {host_prefix}/dist/c.tar.xz https://u:p@d.example/d.tar?AWSAccessKeyId=AKIASECRET"
    );
    rpkg.homepage = format!("file:///srv/secret/docs {host_prefix}/docs");
    snap.repos = RepoIndex::from_packages(vec![rpkg]);
    let mut vpkg = sample_vdb_pkg("app-misc/uris-1.0", "gentoo");
    vpkg.homepage = format!("file:///srv/vdb-secret/index.html {host_prefix}/vdb-docs");
    snap.vdb = VdbIndex::from_packages(vec![vpkg]);
    snap.config.repos[0].sync_uri = Some("alice:secretpw@git.corp.example:team/gentoo.git".into());
    snap.config.binrepos[0].sync_uri = "bob:rsyncpw@rsync.corp.example::private-binpkgs".into();
    snap.config.gentoo_mirrors = vec![
        "file:/srv/single-slash-mirror".into(),
        "~/private-mirror/dist".into(),
        "carol@[2001:db8::1]:mirrors/gentoo".into(),
    ];

    let san = sanitize_snapshot(&snap, &SnapshotSanitizeOptions { raw_paths: false });
    let wire = SnapshotWireDto::from_snapshot(&san);
    let json = serde_json::to_string(&wire).unwrap();

    for forbidden in [
        "/etc/rsync.secret",
        "id_ed25519",
        "proxy.corp",
        "client.pem",
        "SECRET_HDR",
        "sets_conf_secret",
        "cfg_set_api_secret",
        "cfg_set_tok",
        "cfg_set_pw",
        "proxy.internal",
        "/srv/private/",
        "multiset_tok_secret",
        "bad_accept",
        "bad_cp",
        "bad_abi",
        "bad_ue",
        "/srv/secret/",
        "/srv/vdb-secret/",
        "AKIASECRET",
        "alice:secretpw",
        "bob:rsyncpw",
        "carol@",
        "single-slash-mirror",
        "private-mirror",
        host_prefix,
    ] {
        assert!(
            !json.contains(forbidden),
            "sanitized JSON leaked {forbidden:?}"
        );
    }

    assert!(san.config.repos[0].sync_rsync_extra_opts.is_empty());
    assert!(san.config.repos[0].sync_git_clone_extra_opts.is_empty());
    assert!(san.config.repos[0].sync_git_pull_extra_opts.is_empty());
    assert!(san.config.sets.sets_conf.is_empty());
    assert_eq!(
        san.config.sets.configured_sets["var-and-secrets"].fields,
        BTreeMap::from([
            ("includes".into(), "live".into()),
            ("variable".into(), "PROPERTIES".into()),
        ])
    );
    assert_eq!(
        san.config.sets.multiset_configs["cats"].fields,
        BTreeMap::from([
            ("categories".into(), "app-misc dev-libs".into()),
            ("name_pattern".into(), "$category/*".into()),
            ("repository".into(), "vartree".into()),
        ])
    );

    // SF 1 surviving allowlisted vars.
    for keep in [
        "ALLOW_TEST",
        "USE_EXPAND_HIDDEN",
        "ELIBC",
        "KERNEL",
        "ABI",
        "ABI_X86",
        "ACCEPT_CHOSTS",
        "CONFIG_PROTECT_MASK",
    ] {
        assert!(
            san.config.vars.contains_key(keep),
            "expected allowlisted var {keep:?} to survive"
        );
    }

    // SF 3 sanitized URIs preserve host/module without credentials.
    assert_eq!(
        san.config.repos[0].sync_uri.as_deref(),
        Some("git.corp.example:team/gentoo.git")
    );
    assert_eq!(
        san.config.binrepos[0].sync_uri,
        "rsync.corp.example::private-binpkgs"
    );
    assert_eq!(
        san.config.gentoo_mirrors,
        vec![
            "file:///redacted-local/gentoo-mirror-0",
            "/redacted-local/gentoo-mirror-1",
            "[2001:db8::1]:mirrors/gentoo",
        ]
    );
    assert!(
        san.repos.packages[0]
            .src_uri
            .contains("file:///redacted-local")
    );
    assert!(
        san.vdb.packages[0]
            .homepage
            .contains("file:///redacted-local")
    );
}

#[test]
fn sf2_skippable_frame_cap_into_snapshot_validation_and_uncached_order() {
    let dir = TempDir::new("sf2-wire");

    // 1. Compressed input cap defeats RFC 8878 skippable-frame padding DoS.
    let skip_path = dir.0.join("skippable.json.zst");
    let mut payload = Vec::new();
    // Valid RFC 8878 skippable frame: magic 0x184D2A50 + 4096-byte payload + tiny zstd frame.
    payload.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
    payload.extend_from_slice(&4096u32.to_le_bytes());
    payload.resize(payload.len() + 4096, 0u8);
    payload.extend_from_slice(&zstd::stream::encode_all(b"{}".as_slice(), 3).unwrap());
    fs::write(&skip_path, &payload).unwrap();
    let cap_err =
        read_snapshot_bundle_with_limits::<DummyIntent>(&skip_path, 1024, 65536).unwrap_err();
    assert!(
        matches!(cap_err, StoreError::Parse { ref reason, .. } if reason.contains("compressed limit")),
        "unexpected error: {cap_err:?}"
    );

    // 2. Direct `SnapshotWireDto::into_snapshot()` rejects wrong schema_version AND elf_linkage mismatch.
    let mut snap = ResolveSnapshot::new(
        PortageConfig::default(),
        RepoIndex::default(),
        VdbIndex::from_packages(vec![sample_vdb_pkg("dev-libs/a-1.0", "gentoo")]),
        None,
        BinpkgIndex::default(),
    );
    let mut bad_ver_dto = SnapshotWireDto::from_snapshot(&snap);
    bad_ver_dto.schema_version = 42;
    let err = bad_ver_dto.into_snapshot().unwrap_err();
    assert!(matches!(err, StoreError::Parse { ref reason, .. } if reason.contains("42")));

    snap.elf_linkage = Some(ElfLinkageSnapshot {
        packages: vec![PkgElfSnapshot::default(), PkgElfSnapshot::default()],
        ..Default::default()
    });
    let bad_elf_dto = SnapshotWireDto::from_snapshot(&snap);
    let elf_err = bad_elf_dto.into_snapshot().unwrap_err();
    assert!(
        matches!(elf_err, StoreError::Parse { ref reason, .. } if reason.contains("elf_linkage.packages length 2 does not match vdb.packages length 1")),
        "unexpected error: {elf_err:?}"
    );

    // 3. Envelope vs inner schema_version mismatch reports BOTH versions accurately.
    snap.elf_linkage = None;
    let mut inner_bad = SnapshotWireDto::from_snapshot(&snap);
    inner_bad.schema_version = 77;
    let env_json = serde_json::json!({
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "snapshot": inner_bad,
        "intent": DummyIntent { mode: "resolve".into(), targets: vec![] },
    });
    let mismatch_path = dir.0.join("mismatch.json.zst");
    fs::write(
        &mismatch_path,
        zstd::stream::encode_all(serde_json::to_vec(&env_json).unwrap().as_slice(), 3).unwrap(),
    )
    .unwrap();
    let mismatch_err = read_snapshot_bundle::<DummyIntent>(&mismatch_path).unwrap_err();
    assert!(
        matches!(
            mismatch_err,
            StoreError::Parse { ref reason, .. }
                if reason.contains("envelope=1") && reason.contains("snapshot=77")
        ),
        "unexpected mismatch error: {mismatch_err:?}"
    );

    // 4. `uncached_by_cpn` preserves per-CPN Vec order losslessly across round-trip.
    let cpv2: Cpv = "app-misc/multi-2.0".parse().unwrap();
    let cpv1: Cpv = "app-misc/multi-1.0".parse().unwrap();
    let mut repos = RepoIndex::default();
    repos.uncached_by_cpn.insert(
        cpv1.cpn(),
        vec![
            UncachedEbuild {
                repo: "ov-z".into(),
                repo_location: PathBuf::from("/repos/ov-z"),
                cpv: cpv2,
                ebuild_path: PathBuf::from("/repos/ov-z/app-misc/multi/multi-2.0.ebuild"),
            },
            UncachedEbuild {
                repo: "ov-a".into(),
                repo_location: PathBuf::from("/repos/ov-a"),
                cpv: cpv1,
                ebuild_path: PathBuf::from("/repos/ov-a/app-misc/multi/multi-1.0.ebuild"),
            },
        ],
    );
    let ordered_snap = ResolveSnapshot::new(
        PortageConfig::default(),
        repos,
        VdbIndex::default(),
        None,
        BinpkgIndex::default(),
    );
    let decoded = SnapshotWireDto::from_snapshot(&ordered_snap)
        .into_snapshot()
        .unwrap();
    assert_eq!(decoded, ordered_snap);
}

#[test]
fn sf4_sf10_and_nits_cross_root_ld_conf_cap_elf_nofollow_unique_slug_eprefix_and_long_stem() {
    let dir = TempDir::new("sf4-sf10-nits");

    // SF 4: PortageConfig::is_cross_root & broot_eroot.
    let mut cfg = PortageConfig {
        root: PathBuf::from("/"),
        eprefix: "/opt/gentoo".into(),
        ..Default::default()
    };
    assert!(!cfg.is_cross_root());
    assert_eq!(cfg.broot_eroot(), PathBuf::from("/"));
    cfg.root = PathBuf::from("/mnt/target");
    assert!(cfg.is_cross_root());
    cfg.broot = Some(PathBuf::from("/mnt/target/opt/gentoo"));
    assert!(!cfg.is_cross_root());
    assert_eq!(cfg.broot_eroot(), PathBuf::from("/mnt/target/opt/gentoo"));

    // SF 10a: `ld.so.conf` recursion depth cap (depth 0..=16 included, depth 20 dropped).
    for d in 0..22usize {
        let name = if d == 0 {
            "etc/ld.so.conf".to_owned()
        } else {
            format!("etc/ld.so.conf.d/d{d:02}.conf")
        };
        let next = d + 1;
        dir.write(
            &name,
            format!("/opt/depth-{d:02}\ninclude /etc/ld.so.conf.d/d{next:02}.conf\n"),
        );
    }
    let elf_cfg = PortageConfig {
        config_root: dir.0.clone(),
        root: dir.0.clone(),
        ..Default::default()
    };
    let elf = collect_elf_linkage(&elf_cfg, &VdbIndex::default());
    assert!(elf.default_lib_dirs.contains(&"/opt/depth-05".to_owned()));
    assert!(
        !elf.default_lib_dirs.contains(&"/opt/depth-20".to_owned()),
        "ld.so.conf recursion must stop at MAX_LD_SO_CONF_DEPTH"
    );

    // SF 10b: `scan_elf_file` uses `open_regular_nofollow` and rejects symlinks.
    let real_so = dir.write("real.so", build_minimal_elf64_so("libreal.so.1"));
    let link_so = dir.0.join("link.so");
    symlink(&real_so, &link_so).unwrap();
    assert!(
        scan_elf_file(&real_so, "/usr/lib64/real.so")
            .unwrap()
            .is_some()
    );
    assert!(
        scan_elf_file(&link_so, "/usr/lib64/link.so").is_err(),
        "scan_elf_file must reject symlink via O_NOFOLLOW"
    );

    // Nits: `unique_slug` on `["a-2", "a", "a"]`, `EPREFIX == "/"`, lexical host prefix, long filename stem.
    let mut nit_snap = ResolveSnapshot::new(
        PortageConfig {
            config_root: PathBuf::from("/"),
            root: PathBuf::from("/"),
            eprefix: "/".into(),
            vars: BTreeMap::from([("EPREFIX".into(), "/".into())]),
            distdir: PathBuf::from("/tmp/raw/sub/../dist"),
            repos: vec![
                RepoConfig {
                    name: "a-2".into(),
                    location: PathBuf::from("/srv/r0"),
                    ..Default::default()
                },
                RepoConfig {
                    name: "a".into(),
                    location: PathBuf::from("/srv/r1"),
                    ..Default::default()
                },
                RepoConfig {
                    name: "a".into(),
                    location: PathBuf::from("/srv/r2"),
                    ..Default::default()
                },
            ],
            warnings: vec!["normalized /tmp/raw/dist/file.tar.xz".into()],
            ..Default::default()
        },
        RepoIndex::default(),
        VdbIndex::default(),
        None,
        BinpkgIndex::default(),
    );
    let nit_san = sanitize_snapshot(&nit_snap, &SnapshotSanitizeOptions { raw_paths: false });
    let locs: Vec<&str> = nit_san
        .config
        .repos
        .iter()
        .map(|r| r.location.to_str().unwrap())
        .collect();
    assert_eq!(locs, vec!["/repos/a-2", "/repos/a", "/repos/a-3"]);
    assert_eq!(
        nit_san.config.eprefix, "",
        "EPREFIX == '/' must NOT be misclassified as '/eprefix'"
    );
    assert_eq!(
        nit_san.config.vars.get("EPREFIX").map(String::as_str),
        Some("")
    );
    assert_eq!(
        nit_san.config.warnings[0], "normalized /distfiles/file.tar.xz",
        "lexically normalized distdir form must also be scrubbed"
    );

    // Long filename (>220 bytes) succeeds in `atomic_write_private` without ENAMETOOLONG.
    nit_snap.config.eprefix.clear();
    let long_name = format!("{}.json.zst", "x".repeat(230));
    let long_path = dir.0.join(long_name);
    write_snapshot_bundle(
        &long_path,
        &nit_snap,
        &DummyIntent {
            mode: "resolve".into(),
            targets: vec![],
        },
        &SnapshotSanitizeOptions::default(),
    )
    .unwrap();
    assert!(long_path.is_file());
}

#[test]
fn redteam_b2_sf5_nit6_scp_at_in_path_cross_root_eroot_and_binrepo_slug_parity() {
    let mut snap = ResolveSnapshot::new(
        PortageConfig {
            config_root: PathBuf::from("/"),
            root: PathBuf::from("/mnt/arm64"),
            eprefix: "/home/alice/gentoo-prefix".into(),
            vars: BTreeMap::from([("EPREFIX".into(), "/home/alice/gentoo-prefix".into())]),
            repos: vec![
                RepoConfig {
                    name: "r1".into(),
                    location: PathBuf::from("/srv/r1"),
                    sync_uri: Some("alice:secretpw@git.corp.example:team/repo@v2.git".into()),
                    ..Default::default()
                },
                RepoConfig {
                    name: "r2".into(),
                    location: PathBuf::from("/srv/r2"),
                    sync_uri: Some("alice:secretpw@git.corp.example:repo@v2".into()),
                    ..Default::default()
                },
            ],
            binrepos: vec![
                BinrepoConfig {
                    name: "dup".into(),
                    sync_uri: "bob:rsyncpw@rsync.corp.example::private/mod@2026".into(),
                    location: None,
                    ..Default::default()
                },
                BinrepoConfig {
                    name: "dup".into(),
                    sync_uri: "https://bin.example/dup".into(),
                    location: Some(PathBuf::from("/var/cache/binhost/secret-dup")),
                    ..Default::default()
                },
            ],
            warnings: vec![
                "ld.so.conf at /mnt/arm64/home/alice/gentoo-prefix/etc/ld.so.conf".into(),
                "binhost cache /var/cache/binhost/secret-dup/Packages".into(),
            ],
            ..Default::default()
        },
        RepoIndex::default(),
        VdbIndex::default(),
        None,
        BinpkgIndex::default(),
    );

    let san = sanitize_snapshot(&snap, &SnapshotSanitizeOptions { raw_paths: false });
    let wire = SnapshotWireDto::from_snapshot(&san);
    let json = serde_json::to_string(&wire).unwrap();

    // Red-team Blocker 2: SCP/rsync with `@` in path or module strips credentials completely.
    assert!(!json.contains("secretpw"));
    assert!(!json.contains("rsyncpw"));
    assert_eq!(
        san.config.repos[0].sync_uri.as_deref(),
        Some("git.corp.example:team/repo@v2.git")
    );
    assert_eq!(
        san.config.repos[1].sync_uri.as_deref(),
        Some("git.corp.example:repo@v2")
    );
    assert_eq!(
        san.config.binrepos[0].sync_uri,
        "rsync.corp.example::private/mod@2026"
    );

    // Red-team SF 5: composite `cfg.eroot()` scrubs cross-root Prefix cleanly without leaking `alice`.
    assert!(!json.contains("alice"));
    assert!(!json.contains("gentoo-prefix"));
    assert_eq!(
        san.config.warnings[0],
        "ld.so.conf at /target-root/eprefix/etc/ld.so.conf"
    );

    // Red-team Nit 6: binrepo slug numbering matches between `sanitize_config` and `PathScrubber`.
    assert_eq!(
        san.config.binrepos[1].location,
        Some(PathBuf::from("/binhosts/dup-1"))
    );
    assert_eq!(
        san.config.warnings[1],
        "binhost cache /binhosts/dup-1/Packages"
    );

    // Non-credential SCP path containing `@` stays untouched.
    snap.config.repos[0].sync_uri = Some("git.corp.example:team/repo@v2.git".into());
    let san_no_cred = sanitize_snapshot(&snap, &SnapshotSanitizeOptions { raw_paths: true });
    assert_eq!(
        san_no_cred.config.repos[0].sync_uri.as_deref(),
        Some("git.corp.example:team/repo@v2.git")
    );
}

#[test]
fn redteam_sf4_pkg_env_chains_tier2_permutations_cap_starvation_and_reset_override() {
    let dir = TempDir::new("pkg-env-sf4");
    let gentoo = dir.0.join("repos/gentoo");
    dir.write(
        "etc/portage/repos.conf/gentoo.conf",
        format!(
            "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n",
            gentoo.display()
        ),
    );
    dir.write("repos/gentoo/profiles/repo_name", "gentoo\n");
    dir.write("repos/gentoo/profiles/base/eapi", "8\n");
    dir.write(
        "repos/gentoo/profiles/base/make.defaults",
        "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\n",
    );
    fs::create_dir_all(dir.0.join("etc/portage")).unwrap();
    symlink(
        gentoo.join("profiles/base"),
        dir.0.join("etc/portage/make.profile"),
    )
    .unwrap();

    // Counterexample B: 3 earlier CPNs with 8 independent env rules each (would starve
    // a pre-filter 512 candidate cap: 247 + 247 + 18 = 512), PLUS bystander rule on target CPN.
    let mut pkg_env = String::new();
    for g in 0..3usize {
        for r in 0..8usize {
            let fname = format!("indep_{g}_{r}.conf");
            dir.write(
                &format!("etc/portage/env/{fname}"),
                format!("CFLAGS=\"-O2 -DG{g}R{r}\"\n"),
            );
            pkg_env.push_str(&format!("cat-a/indep-{g} {fname}\n"));
        }
    }
    dir.write("etc/portage/env/bystander.conf", "FEATURES=\"-test\"\n");

    // Counterexample A: 3-rule tier-2 range order (`>=foo-2.0 b`, `>=foo-1.0 a`, `foo c`)
    // where `foo-2.5` evaluates `[bystander, c, a, b]` -> `USE="f1 f2"`.
    dir.write("etc/portage/env/c.conf", "X=\"f1\"\n");
    dir.write("etc/portage/env/a.conf", "Y=\"f2\"\n");
    dir.write("etc/portage/env/b.conf", "USE=\"${X} ${Y}\"\n");
    pkg_env.push_str(concat!(
        "app-misc/* bystander.conf\n",
        ">=app-misc/foo-2.0 b.conf\n",
        ">=app-misc/foo-1.0 a.conf\n",
        "app-misc/foo c.conf\n",
    ));

    // Later CPN `dev-libs/z` after the 3x8 independent CPNs MUST NOT be starved.
    dir.write("etc/portage/env/z1.conf", "ZFLAG=\"z_ok\"\n");
    dir.write("etc/portage/env/z2.conf", "USE=\"${ZFLAG}\"\n");
    pkg_env.push_str("dev-libs/z z1.conf z2.conf\n");

    // Subsequence soundness: `r2.conf` resets `RFLAG=""` between `r1.conf` and `r3.conf`
    // while `dev-libs/keep` matches `[r1, r3]` -> `USE="r_on"`, and `dev-libs/reset`
    // matches `[r1, r2, r3]` -> `USE=""` (must NOT project onto `[r1, r3]`!).
    dir.write("etc/portage/env/r1.conf", "RFLAG=\"r_on\"\n");
    dir.write("etc/portage/env/r2.conf", "RFLAG=\"\"\n");
    dir.write("etc/portage/env/r3.conf", "USE=\"${RFLAG}\"\n");
    pkg_env.push_str(concat!(
        "dev-libs/rpkg r1.conf\n",
        ">=dev-libs/rpkg-2.0 r2.conf\n",
        "dev-libs/rpkg:0 r3.conf\n",
    ));

    dir.write("etc/portage/package.env", &pkg_env);

    let cfg = PortageConfig::load(&LoadOptions {
        config_root: dir.0.clone(),
        root: dir.0.clone(),
        ..Default::default()
    })
    .unwrap();
    fs::remove_dir_all(dir.0.join("etc/portage/env")).unwrap();

    // Test BOTH live and sanitized-replayed `UseEvaluator`!
    let raw_snap = ResolveSnapshot::new(
        cfg.clone(),
        RepoIndex::default(),
        VdbIndex::default(),
        None,
        BinpkgIndex::default(),
    );
    let san_snap = sanitize_snapshot(&raw_snap, &SnapshotSanitizeOptions { raw_paths: false });
    let wire_snap = SnapshotWireDto::from_snapshot(&san_snap)
        .into_snapshot()
        .unwrap();

    let slot: Slot = "0".parse().unwrap();
    let kws = [Keyword::Stable("amd64".into())];
    let iuse = [
        IuseEntry {
            flag: "f1".into(),
            default: None,
        },
        IuseEntry {
            flag: "f2".into(),
            default: None,
        },
        IuseEntry {
            flag: "z_ok".into(),
            default: None,
        },
        IuseEntry {
            flag: "r_on".into(),
            default: None,
        },
    ];

    for (label, eval_cfg) in [("live", &cfg), ("replayed", &wire_snap.config)] {
        let eval = UseEvaluator::new(eval_cfg);
        let eval_cpv = |cpv_str: &str| {
            let cpv: Cpv = cpv_str.parse().unwrap();
            let meta = PkgMeta {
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
            eval.eval_use(&meta)
        };

        // Counterexample A: `app-misc/foo-2.5` gets `[bystander, c, a, b]` -> `f1` + `f2`.
        let foo_eff = eval_cpv("app-misc/foo-2.5");
        assert!(
            foo_eff.enabled.contains("f1") && foo_eff.enabled.contains("f2"),
            "{label}: 3-rule tier-2 order + bystander must enable f1 & f2, got {:?}",
            foo_eff.enabled
        );

        // Counterexample B: `dev-libs/z-1.0` not starved by 3x8 independent earlier CPNs.
        let z_eff = eval_cpv("dev-libs/z-1.0");
        assert!(
            z_eff.enabled.contains("z_ok"),
            "{label}: dev-libs/z chain must not be starved by earlier independent CPNs"
        );

        // Reset override: `rpkg-1.0` matches `[r1, r3]` (`r_on` ON); `rpkg-2.0` matches `[r1, r2, r3]` (`r_on` OFF).
        assert!(
            eval_cpv("dev-libs/rpkg-1.0").enabled.contains("r_on"),
            "{label}: [r1, r3] must enable r_on"
        );
        assert!(
            !eval_cpv("dev-libs/rpkg-2.0").enabled.contains("r_on"),
            "{label}: [r1, r2, r3] with middle reset must NOT fall back to [r1, r3]"
        );
    }
}
