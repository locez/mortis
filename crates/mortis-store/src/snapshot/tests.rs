use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_pms::{Cpn, Cpv, DepAtom, IuseEntry, Keyword, Slot};
use serde::{Deserialize, Serialize};

use crate::StoreError;
use crate::cache::{RepoIndex, RepoPkg, UncachedEbuild};
use crate::config::{
    BinrepoConfig, ConfiguredSet, PackageSets, PortageConfig, PreservedLib, ProfileNode,
    RepoConfig, RepoProfileRules, RepoUpdates, StaticSetMeta, UpdateEntry,
};
use crate::elf::NeededEntry;
use crate::packages::{BinpkgEntry, BinpkgIndex, UserPatchCache};
use crate::vdb::{VdbIndex, VdbPkg};

use super::elf::{ElfLinkageSnapshot, PkgElfSnapshot, PreservedLibTarget, collect_elf_linkage};
use super::{
    SNAPSHOT_SCHEMA_VERSION, SnapshotSanitizeOptions, SnapshotWireDto, collect_user_patch_digests,
    read_snapshot_bundle, read_snapshot_bundle_with_limit, sanitize_snapshot,
    write_snapshot_bundle,
};

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(0);

pub(super) struct TempDir(pub(super) PathBuf);

impl TempDir {
    pub(super) fn new(tag: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("mortis-snap-ir-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub(super) fn write(&self, rel: &str, content: impl AsRef<[u8]>) -> PathBuf {
        let path = self.0.join(rel);
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(&path, content).unwrap();
        path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct DummyIntent {
    pub(super) mode: String,
    pub(super) targets: Vec<String>,
}

pub(super) fn sample_repo_pkg(cpv: &str, repo: &str) -> RepoPkg {
    let cpv: Cpv = cpv.parse().unwrap();
    RepoPkg {
        cpn: cpv.cpn(),
        cpv,
        repo: repo.to_owned(),
        eapi: "8".to_owned(),
        slot: "0/3".parse::<Slot>().unwrap(),
        keywords: vec![
            Keyword::Stable("amd64".into()),
            Keyword::Testing("arm64".into()),
        ],
        iuse: vec![
            "+ssl".parse::<IuseEntry>().unwrap(),
            "-debug".parse::<IuseEntry>().unwrap(),
        ],
        depend: "sys-libs/zlib".to_owned(),
        rdepend: "sys-libs/zlib:0/1=".to_owned(),
        bdepend: "dev-lang/perl".to_owned(),
        idepend: "app-misc/ca-certificates".to_owned(),
        pdepend: String::new(),
        src_uri: "https://alice:pw@dist.example/pkg-1.0.tar.xz?token=srcsecret".to_owned(),
        license: "Apache-2.0".to_owned(),
        description: "Sample repo package".to_owned(),
        homepage: "https://example.org/pkg".to_owned(),
        required_use: "ssl? ( !debug )".to_owned(),
        restrict: "test".to_owned(),
        properties: String::new(),
        defined_phases: vec!["compile".into(), "install".into()],
        ebuild_md5: Some([
            0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0, 1, 2, 3, 4, 5, 6, 7, 8,
        ]),
    }
}

pub(super) fn sample_vdb_pkg(cpv: &str, repo: &str) -> VdbPkg {
    let cpv: Cpv = cpv.parse().unwrap();
    VdbPkg {
        cpn: cpv.cpn(),
        cpv,
        slot: "0/3".parse().unwrap(),
        eapi: "8".to_owned(),
        repo: repo.to_owned(),
        depend: "sys-libs/zlib".to_owned(),
        rdepend: "sys-libs/zlib:0/1=".to_owned(),
        bdepend: String::new(),
        idepend: String::new(),
        pdepend: String::new(),
        license: "MIT".to_owned(),
        description: "Installed package".to_owned(),
        homepage: "https://u:p@home.example/vdb?api_key=vdbkey".to_owned(),
        keywords: vec![Keyword::Stable("amd64".into())],
        use_enabled: ["ssl".to_owned()].into_iter().collect(),
        iuse: vec!["+ssl".parse().unwrap()],
        iuse_effective: Some(["amd64".to_owned(), "ssl".to_owned()].into_iter().collect()),
        chost: "x86_64-pc-linux-gnu".to_owned(),
        counter: 42,
        build_time: 1_735_000_000,
        build_id: Some(7),
        binpkg_md5: Some("deadbeef".to_owned()),
        size: 123_456,
        defined_phases: vec!["install".into()],
        restrict: String::new(),
        properties: String::new(),
    }
}

fn sample_binpkg(cpv: &str, is_remote: bool) -> BinpkgEntry {
    let cpv: Cpv = cpv.parse().unwrap();
    BinpkgEntry {
        cpn: cpv.cpn(),
        cpv,
        slot: "0/3".parse().unwrap(),
        build_id: Some(3),
        build_time: 1_735_000_123,
        mtime: Some(1_735_000_124),
        size: Some(4096),
        digests: BTreeMap::from([("SHA256".to_owned(), "abcd".to_owned())]),
        path: PathBuf::from("dev-libs/openssl-3.4.0-3.gpkg.tar"),
        base_uri: is_remote.then(|| {
            "https://bot:superpass@binhost.example:8443/amd64?X-Amz-Signature=s3sig&arch=amd64"
                .to_owned()
        }),
        cross_origin_uri: false,
        binhost: is_remote.then(|| "corp".to_owned()),
        is_remote,
        verify_signature: Some(true),
        chost: Some("x86_64-pc-linux-gnu".to_owned()),
        repo: "gentoo".to_owned(),
        eapi: "8".to_owned(),
        keywords: vec![Keyword::Stable("amd64".into())],
        iuse: vec!["+ssl".parse().unwrap()],
        iuse_effective: Some(["ssl".to_owned()].into_iter().collect()),
        use_enabled: ["ssl".to_owned()].into_iter().collect(),
        rdepend: "sys-libs/zlib:0/1=".to_owned(),
        idepend: String::new(),
        pdepend: String::new(),
        depend: String::new(),
        bdepend: String::new(),
        license: "Apache-2.0".to_owned(),
        restrict: String::new(),
        properties: String::new(),
        defined_phases: vec!["install".into()],
    }
}

pub(super) fn build_rich_snapshot(host_prefix: &str, cross_root: bool) -> super::ResolveSnapshot {
    let mut vars = BTreeMap::new();
    vars.insert("ARCH".into(), "amd64".into());
    vars.insert("ACCEPT_KEYWORDS".into(), "amd64 ~amd64".into());
    vars.insert("ACCEPT_LICENSE".into(), "*".into());
    vars.insert("USE".into(), "ssl -debug".into());
    vars.insert("FEATURES".into(), "sandbox preserve-libs".into());
    vars.insert("USE_EXPAND".into(), "VIDEO_CARDS PYTHON_TARGETS".into());
    vars.insert("VIDEO_CARDS".into(), "amdgpu".into());
    vars.insert("CHOST".into(), "x86_64-pc-linux-gnu".into());
    vars.insert("CPU_FLAGS_X86".into(), "aes avx2".into());
    vars.insert(
        "LD_LIBRARY_PATH".into(),
        format!("{host_prefix}/custom/lib:/opt/lib"),
    );
    // Adversarial secrets & ambient vars that MUST be stripped:
    vars.insert("AWS_SECRET_ACCESS_KEY".into(), "wJalrXUtnFEMI".into());
    vars.insert("GITHUB_TOKEN".into(), "ghp_secret123".into());
    vars.insert("MY_PASS".into(), "hunter2".into());
    vars.insert("DB_PASSWORD".into(), "pw123".into());
    vars.insert("CUSTOM_AUTH_HEADER".into(), "Bearer xyz".into());
    vars.insert("HTTP_PROXY".into(), "http://u:p@proxy.corp:3128".into());
    vars.insert("https_proxy".into(), "http://u2:p2@proxy.corp:3128".into());
    vars.insert("HOME".into(), "/home/secretuser".into());
    vars.insert("USER".into(), "secretuser".into());
    vars.insert("SUDO_USER".into(), "realadmin".into());
    vars.insert("LOGNAME".into(), "secretuser".into());
    vars.insert("NETRC".into(), "/home/secretuser/.netrc".into());
    vars.insert("GNUPGHOME".into(), "/home/secretuser/.gnupg".into());
    vars.insert("SSH_AUTH_SOCK".into(), "/tmp/ssh-agent.sock".into());
    vars.insert("RANDOM_UNLISTED_VAR".into(), "should_not_leak".into());

    let mut env_files = BTreeMap::new();
    env_files.insert(
        "custom.conf".into(),
        BTreeMap::from([
            ("FEATURES".into(), "-test".into()),
            ("USE".into(), "custom_flag".into()),
            ("VIDEO_CARDS".into(), "intel".into()),
            ("MY_API_KEY".into(), "secret_in_env_file".into()),
            ("CFLAGS_PRIVATE".into(), "-O2 -DSECRET=1".into()),
        ]),
    );

    let mut env_file_chains = BTreeMap::new();
    env_file_chains.insert(
        vec!["base.conf".into(), "custom.conf".into()],
        vec![
            BTreeMap::from([("SECRET_RAW_LINE".into(), "topsecret_raw_env".into())]),
            BTreeMap::from([
                ("USE".into(), "chained_flag".into()),
                ("MY_TOKEN".into(), "drop_me".into()),
            ]),
        ],
    );

    let updates = RepoUpdates {
        entries: vec![
            UpdateEntry::Move {
                old: "dev-libs/old-pkg".parse::<Cpn>().unwrap(),
                new: "dev-libs/new-pkg".parse::<Cpn>().unwrap(),
            },
            UpdateEntry::SlotMove {
                atom: Box::new("dev-libs/openssl".parse::<DepAtom>().unwrap()),
                old_slot: "0".parse().unwrap(),
                new_slot: "0/3".parse().unwrap(),
            },
        ],
    };

    let mut sets = PackageSets {
        system: vec!["sys-apps/baselayout".into()],
        selected_packages: vec!["dev-libs/openssl".into()],
        selected: vec!["dev-libs/openssl".into()],
        preserved_rebuild: vec![PreservedLib {
            key: "dev-libs/openssl:0".into(),
            cpv: "dev-libs/openssl-3.3.0".into(),
            counter: "1".into(),
            paths: vec!["/usr/lib64/libssl.so.3".into()],
        }],
        preserved_rebuild_error: Some(format!(
            "cannot read {host_prefix}/var/lib/portage/preserved_libs_registry"
        )),
        ..PackageSets::default()
    };
    sets.custom_set_meta.insert(
        "mytools".into(),
        StaticSetMeta {
            path: PathBuf::from(format!("{host_prefix}/etc/portage/sets/mytools")),
            greedy: true,
            world_candidate: true,
            creator: "usersets".into(),
        },
    );
    sets.configured_sets.insert(
        "owned".into(),
        ConfiguredSet {
            class: "portage.sets.dbapi.OwnerSet".into(),
            fields: BTreeMap::from([("files".into(), format!("{host_prefix}/usr/bin/tool"))]),
        },
    );

    let config = PortageConfig {
        config_root: PathBuf::from(host_prefix),
        root: if cross_root {
            PathBuf::from(format!("{host_prefix}/sysroot-arm64"))
        } else {
            PathBuf::from("/")
        },
        broot: cross_root.then(|| PathBuf::from(format!("{host_prefix}/host-broot"))),
        eprefix: String::new(),
        main_repo: "gentoo".into(),
        repos: vec![RepoConfig {
            name: "gentoo".into(),
            location: PathBuf::from(format!("{host_prefix}/var/db/repos/gentoo")),
            priority: -1000,
            sync_type: Some("git".into()),
            sync_uri: Some(
                "https://gituser:gittoken@git.example/gentoo.git?private_token=gtok&branch=main"
                    .into(),
            ),
            sync_openpgp_key_path: Some(PathBuf::from("/home/secretuser/keys/openpgp.asc")),
            sync_user: Some("portage:portage".into()),
            sync_git_clone_extra_opts: vec![
                "--depth=1".into(),
                "http.extraHeader=Authorization: Bearer secret".into(),
                "--origin=https://u:p@mirror.example/repo?secret=abc".into(),
            ],
            sync_rsync_extra_opts: vec![
                "--compress".into(),
                "--password-file".into(),
                "/etc/rsync.secret".into(),
            ],
            ..RepoConfig::default()
        }],
        binrepos: vec![BinrepoConfig {
            name: "corp".into(),
            sync_uri: "https://binuser:binpass@binhost.example/amd64?access_token=btok&v=1#sig=f"
                .into(),
            location: Some(PathBuf::from(format!(
                "{host_prefix}/var/cache/binhost/corp"
            ))),
            priority: 10,
            verify_signature: Some(true),
            frozen: false,
            getbinpkg_exclude: vec!["sys-kernel/*".into()],
            getbinpkg_include: vec![],
        }],
        make_globals: BTreeMap::from([("USE_ORDER".into(), "env:pkg:conf:defaults".into())]),
        make_conf: vars.clone(),
        env_overrides: vars.clone(),
        vars,
        profiles: vec![ProfileNode {
            path: PathBuf::from(format!(
                "{host_prefix}/var/db/repos/gentoo/profiles/default/linux/amd64"
            )),
            eapi: "8".into(),
            repo: Some("gentoo".into()),
            make_defaults: BTreeMap::from([
                ("ARCH".into(), "amd64".into()),
                ("AWS_SESSION_TOKEN".into(), "must_strip".into()),
            ]),
            ..ProfileNode::default()
        }],
        repo_rules: vec![RepoProfileRules {
            repo: "gentoo".into(),
            eapi: "8".into(),
            make_defaults: BTreeMap::from([
                ("IUSE_IMPLICIT".into(), "abi_x86_64".into()),
                ("GITHUB_SECRET".into(), "must_strip".into()),
            ]),
            package_mask: vec!["=dev-libs/broken-9999".into()],
            ..RepoProfileRules::default()
        }],
        user_package_env: vec![("dev-libs/openssl".into(), vec!["custom.conf".into()])],
        env_files,
        env_file_chains,
        profile_only_vars: ["ARCH".to_owned()].into_iter().collect(),
        license_groups: BTreeMap::from([("FREE".into(), vec!["MIT".into(), "Apache-2.0".into()])]),
        thirdparty_mirrors: BTreeMap::from([(
            "corp".into(),
            vec!["https://u:p@tp.example/files?api_key=tpkey".into()],
        )]),
        custom_mirrors: BTreeMap::from([(
            "private".into(),
            vec!["https://u:p@cm.example/files?password=cmpw".into()],
        )]),
        local_mirrors: vec!["https://u:p@local.example/dist?session=sess1".into()],
        gentoo_mirrors: vec!["https://u:p@gm.example/gentoo?credential=cred1&ok=1".into()],
        distdir: PathBuf::from(format!("{host_prefix}/var/cache/distfiles")),
        ro_distdirs: vec![PathBuf::from(format!("{host_prefix}/mnt/ro-dist"))],
        pkgdir: PathBuf::from(format!("{host_prefix}/var/cache/binpkgs")),
        gpg_dir: Some(PathBuf::from("/home/secretuser/.gnupg/portage")),
        features: ["sandbox".to_owned(), "preserve-libs".to_owned()]
            .into_iter()
            .collect(),
        emerge_default_opts: vec!["--jobs=4".into()],
        sets,
        updates: updates.clone(),
        repo_updates: BTreeMap::from([("gentoo".into(), updates)]),
        warnings: vec![format!(
            "warn at {host_prefix}/var/db/repos/gentoo using https://u:p@w.example/x?token=wtok"
        )],
        ..PortageConfig::default()
    };

    let mut repos = RepoIndex::from_packages(vec![
        sample_repo_pkg("dev-libs/openssl-3.4.0", "gentoo"),
        sample_repo_pkg("sys-libs/zlib-1.3.1", "gentoo"),
    ]);
    let uncached_cpv: Cpv = "app-misc/overlay-pkg-1.0".parse().unwrap();
    repos.uncached_by_cpn.insert(
        uncached_cpv.cpn(),
        vec![UncachedEbuild {
            repo: "gentoo".into(),
            repo_location: PathBuf::from(format!("{host_prefix}/var/db/repos/gentoo")),
            ebuild_path: PathBuf::from(format!(
                "{host_prefix}/var/db/repos/gentoo/app-misc/overlay-pkg/overlay-pkg-1.0.ebuild"
            )),
            cpv: uncached_cpv,
        }],
    );
    repos
        .warnings
        .push(format!("repo warn under {host_prefix}/var/db/repos/gentoo"));

    let mut vdb = VdbIndex::from_packages(vec![sample_vdb_pkg("dev-libs/openssl-3.3.0", "gentoo")]);
    vdb.warnings
        .push(format!("vdb warn under {host_prefix}/var/db/pkg"));

    let broot_vdb = cross_root
        .then(|| VdbIndex::from_packages(vec![sample_vdb_pkg("dev-lang/perl-5.40.0", "gentoo")]));

    let mut binpkgs = BinpkgIndex::from_packages(vec![
        sample_binpkg("dev-libs/openssl-3.4.0", false),
        sample_binpkg("dev-libs/openssl-3.4.0", true),
    ]);
    binpkgs.set_user_patches(0, "a".repeat(64));
    binpkgs
        .propagated_header
        .insert("ARCH".into(), "amd64".into());
    binpkgs
        .propagated_header
        .insert("AWS_SECRET_KEY".into(), "strip_header_secret".into());
    binpkgs
        .warnings
        .push(format!("binpkg warn in {host_prefix}/var/cache/binpkgs"));

    let mut snap = super::ResolveSnapshot::new(config, repos, vdb, broot_vdb, binpkgs);
    snap.user_patch_digests.insert(
        ("dev-libs/openssl-3.4.0".parse().unwrap(), "0".into()),
        "b".repeat(64),
    );
    snap.expanded_sets
        .insert("live-rebuild".into(), vec!["=dev-libs/openssl-9999".into()]);
    snap.elf_linkage = Some(ElfLinkageSnapshot {
        packages: vec![PkgElfSnapshot {
            needed_entries: vec![NeededEntry {
                arch: "X86_64".into(),
                filename: "/usr/bin/openssl".into(),
                soname: String::new(),
                runpaths: vec!["$ORIGIN/../lib64".into()],
                needed: vec!["libssl.so.3".into()],
                multilib_category: Some("x86_64".into()),
            }],
            fallback_provides: BTreeSet::from([("x86_64".into(), "libfb.so.1".into())]),
            fallback_needs: BTreeSet::from([("x86_64".into(), "libneed.so.1".into())]),
        }],
        default_lib_dirs: vec!["/usr/lib64".into(), "/usr/lib".into()],
        canonical_dirs: BTreeMap::from([("/lib64".into(), "/usr/lib64".into())]),
        preserved_libs: vec![PreservedLibTarget {
            abi: "x86_64".into(),
            soname: "libssl.so.3".into(),
            dir: "/usr/lib64".into(),
        }],
        preserved_obj_paths: BTreeSet::from(["/usr/lib64/libssl.so.3".into()]),
    });
    snap
}

#[test]
fn bundle_roundtrip_fidelity_rebuilds_by_cpn_and_uses_only_string_json_keys() {
    let dir = TempDir::new("roundtrip");
    let host_prefix = "/home/alice/mortis-work";
    let raw_snap = build_rich_snapshot(host_prefix, true);
    let intent = DummyIntent {
        mode: "resolve".into(),
        targets: vec!["dev-libs/openssl".into(), "@world".into()],
    };

    let bundle_path = dir.0.join("nested/report.json.zst");
    let opts = SnapshotSanitizeOptions::default();
    write_snapshot_bundle(&bundle_path, &raw_snap, &intent, &opts).unwrap();

    // Inspect raw decompressed JSON to verify wire invariants:
    // 1. Valid JSON (proves zero non-string map key errors).
    // 2. Derived `by_cpn` maps are omitted on wire.
    let raw_file = fs::File::open(&bundle_path).unwrap();
    let mut decoder = zstd::stream::read::Decoder::new(raw_file).unwrap();
    let mut json_text = String::new();
    decoder.read_to_string(&mut json_text).unwrap();
    let parsed_json: serde_json::Value = serde_json::from_str(&json_text).unwrap();
    assert_eq!(parsed_json["schema_version"], SNAPSHOT_SCHEMA_VERSION);
    assert!(parsed_json["snapshot"]["repos"].get("by_cpn").is_none());
    assert!(parsed_json["snapshot"]["vdb"].get("by_cpn").is_none());
    assert!(parsed_json["snapshot"]["binpkgs"].get("by_cpn").is_none());
    assert!(parsed_json["snapshot"]["user_patch_digests"].is_array());

    // Roundtrip back and compare 100% against sanitized snapshot.
    let expected = sanitize_snapshot(&raw_snap, &opts);
    let (loaded_snap, loaded_intent): (_, DummyIntent) =
        read_snapshot_bundle(&bundle_path).unwrap();
    assert_eq!(loaded_intent, intent);
    assert_eq!(loaded_snap, expected);

    // Verify derived `by_cpn` lookup tables were deterministically rebuilt.
    let openssl_cpn: Cpn = "dev-libs/openssl".parse().unwrap();
    assert_eq!(loaded_snap.repos.get(&openssl_cpn).count(), 1);
    assert_eq!(loaded_snap.vdb.get(&openssl_cpn).count(), 1);
    assert_eq!(loaded_snap.binpkgs.get(&openssl_cpn).count(), 2);
    assert_eq!(loaded_snap.binpkgs.user_patches(0), "a".repeat(64).as_str());
    assert_eq!(
        loaded_snap
            .broot_vdb
            .as_ref()
            .unwrap()
            .get(&"dev-lang/perl".parse().unwrap())
            .count(),
        1
    );
    assert_eq!(loaded_snap.repos.uncached_len(), 1);
    assert_eq!(loaded_snap.user_patch_digests.len(), 1);
    assert_eq!(
        loaded_snap.expanded_sets["live-rebuild"],
        vec!["=dev-libs/openssl-9999"]
    );
    assert_eq!(loaded_snap.elf_linkage, expected.elf_linkage);
}

#[test]
fn adversarial_sanitization_strips_all_credentials_secrets_raw_env_and_host_paths() {
    let dir = TempDir::new("adversarial");
    let host_prefix = "/home/alice/private-machine";
    let raw_snap = build_rich_snapshot(host_prefix, true);
    let intent = DummyIntent {
        mode: "resolve".into(),
        targets: vec!["@world".into()],
    };

    let bundle_path = dir.0.join("sanitized.json.zst");
    write_snapshot_bundle(
        &bundle_path,
        &raw_snap,
        &intent,
        &SnapshotSanitizeOptions { raw_paths: false },
    )
    .unwrap();

    // Inspect raw decompressed JSON text as an attacker/auditor: NONE of these
    // sensitive substrings may appear ANYWHERE in the serialized bundle!
    let mut decoder =
        zstd::stream::read::Decoder::new(fs::File::open(&bundle_path).unwrap()).unwrap();
    let mut json_text = String::new();
    decoder.read_to_string(&mut json_text).unwrap();

    let forbidden = [
        "alice:pw",
        "srcsecret",
        "vdbkey",
        "bot:superpass",
        "s3sig",
        "gituser:gittoken",
        "gtok",
        "binuser:binpass",
        "btok",
        "tpkey",
        "cmpw",
        "sess1",
        "cred1",
        "wtok",
        "wJalrXUtnFEMI",
        "ghp_secret123",
        "hunter2",
        "pw123",
        "Bearer xyz",
        "proxy.corp",
        "secretuser",
        "realadmin",
        ".netrc",
        ".gnupg",
        "openpgp.asc",
        "ssh-agent.sock",
        "should_not_leak",
        "secret_in_env_file",
        "topsecret_raw_env",
        "CFLAGS_PRIVATE",
        "must_strip",
        "drop_me",
        "strip_header_secret",
        "/etc/rsync.secret",
        "extraHeader",
        host_prefix,
    ];
    for needle in forbidden {
        assert!(
            !json_text.contains(needle),
            "sanitized snapshot JSON leaked forbidden string {needle:?}!"
        );
    }

    // Verify allowlisted solver variables & cross-root replay fidelity SURVIVED!
    let (loaded, _): (_, DummyIntent) = read_snapshot_bundle(&bundle_path).unwrap();
    assert_eq!(
        loaded.config.vars.get("ARCH").map(String::as_str),
        Some("amd64")
    );
    assert_eq!(
        loaded.config.vars.get("USE").map(String::as_str),
        Some("ssl -debug")
    );
    assert_eq!(
        loaded.config.vars.get("VIDEO_CARDS").map(String::as_str),
        Some("amdgpu"),
        "dynamic USE_EXPAND var must survive sanitization"
    );
    assert_eq!(
        loaded.config.env_files["custom.conf"]
            .get("FEATURES")
            .map(String::as_str),
        Some("-test")
    );
    assert_eq!(
        loaded.config.env_file_chains[&vec!["base.conf".to_owned(), "custom.conf".to_owned()]][1]
            .get("USE")
            .map(String::as_str),
        Some("chained_flag")
    );
    assert!(loaded.config.gpg_dir.is_none());
    assert!(loaded.config.repos[0].sync_openpgp_key_path.is_none());
    assert!(loaded.config.repos[0].sync_user.is_none());

    // Cross-root fidelity preserved: ROOT != / maps to /target-root, BROOT -> /broot.
    assert_eq!(loaded.config.config_root, PathBuf::from("/"));
    assert_eq!(loaded.config.root, PathBuf::from("/target-root"));
    assert_eq!(loaded.config.broot, Some(PathBuf::from("/broot")));
    assert_eq!(
        loaded.config.repos[0].location,
        PathBuf::from("/repos/gentoo")
    );
    assert_eq!(loaded.config.distdir, PathBuf::from("/distfiles"));
    assert_eq!(loaded.config.pkgdir, PathBuf::from("/binpkgs"));
    assert_eq!(loaded.config.profiles[0].path, PathBuf::from("/profiles/0"));

    // Non-sensitive query params stay intact while sensitive ones become REDACTED.
    assert_eq!(
        loaded.config.binrepos[0].sync_uri,
        "https://binhost.example/amd64?access_token=REDACTED&v=1#sig=REDACTED"
    );
    assert_eq!(
        loaded.config.gentoo_mirrors[0],
        "https://gm.example/gentoo?credential=REDACTED&ok=1"
    );

    // Single-root snapshot normalizes `root` to `/`.
    let single_root_raw = build_rich_snapshot(host_prefix, false);
    let single_san = sanitize_snapshot(
        &single_root_raw,
        &SnapshotSanitizeOptions { raw_paths: false },
    );
    assert_eq!(single_san.config.root, PathBuf::from("/"));
    assert!(single_san.config.broot.is_none());

    // `raw_paths: true` preserves host paths while STILL stripping secrets & credentials!
    let raw_paths_san = sanitize_snapshot(&raw_snap, &SnapshotSanitizeOptions { raw_paths: true });
    assert_eq!(raw_paths_san.config.config_root, PathBuf::from(host_prefix));
    assert_eq!(
        raw_paths_san.config.repos[0].location,
        PathBuf::from(format!("{host_prefix}/var/db/repos/gentoo"))
    );
    assert!(raw_paths_san.config.gpg_dir.is_none());
    assert!(!raw_paths_san.config.vars.contains_key("GITHUB_TOKEN"));
    assert!(
        !raw_paths_san.config.binrepos[0]
            .sync_uri
            .contains("binpass")
    );
}

#[test]
fn collect_user_patch_digests_fast_path_and_populated_hashing() {
    let dir = TempDir::new("user-patches");
    let cfg = PortageConfig {
        config_root: dir.0.clone(),
        root: dir.0.clone(),
        ..PortageConfig::default()
    };
    let binpkgs = BinpkgIndex::from_packages(vec![
        sample_binpkg("dev-libs/openssl-3.4.0", false),
        sample_binpkg("sys-libs/zlib-1.3.1", false),
    ]);

    // 1. Absent `etc/portage/patches`: single read_dir fast path returns empty map.
    assert!(collect_user_patch_digests(&cfg, &binpkgs).is_empty());

    // 2. Empty `etc/portage/patches`: still empty.
    fs::create_dir_all(dir.0.join("etc/portage/patches")).unwrap();
    assert!(collect_user_patch_digests(&cfg, &binpkgs).is_empty());

    // 3. Populated patch dir for `dev-libs/openssl` hashes only matching binpkg.
    dir.write(
        "etc/portage/patches/dev-libs/openssl/01-fix.patch",
        "--- a/foo\n+++ b/foo\n",
    );
    let digests = collect_user_patch_digests(&cfg, &binpkgs);
    assert_eq!(digests.len(), 1);
    let cpv: Cpv = "dev-libs/openssl-3.4.0".parse().unwrap();
    let expected = UserPatchCache::from_config(&cfg)
        .digest(&cpv, "0")
        .to_owned();
    assert!(!expected.is_empty());
    assert_eq!(
        digests.get(&(cpv, "0".to_owned())).map(String::as_str),
        Some(expected.as_str())
    );
}

/// Builds a minimal valid ELF64 LE shared library with `DT_SONAME = soname` so
/// `collect_elf_linkage` can exercise live `scan_elf_file` + shadow checking.
pub(super) fn build_minimal_elf64_so(soname: &str) -> Vec<u8> {
    let ehdr_len = 64usize;
    let phdr_len = 56usize;
    let phdrs_len = phdr_len * 2;
    let dyn_off = ehdr_len + phdrs_len;
    let dyn_len = 4 * 16usize; // DT_STRTAB, DT_STRSZ, DT_SONAME, DT_NULL
    let strtab_off = dyn_off + dyn_len;
    let mut strtab = vec![0u8];
    let soname_idx = strtab.len() as u64;
    strtab.extend_from_slice(soname.as_bytes());
    strtab.push(0);
    let total_len = strtab_off + strtab.len();

    let mut buf = vec![0u8; total_len];
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // EV_CURRENT
    buf[32..40].copy_from_slice(&(ehdr_len as u64).to_le_bytes()); // e_phoff
    buf[52..54].copy_from_slice(&(ehdr_len as u16).to_le_bytes()); // e_ehsize
    buf[54..56].copy_from_slice(&(phdr_len as u16).to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

    // PT_LOAD covering entire file at vaddr 0
    let p0 = ehdr_len;
    buf[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[p0 + 8..p0 + 16].copy_from_slice(&0u64.to_le_bytes());
    buf[p0 + 16..p0 + 24].copy_from_slice(&0u64.to_le_bytes());
    buf[p0 + 32..p0 + 40].copy_from_slice(&(total_len as u64).to_le_bytes());
    buf[p0 + 40..p0 + 48].copy_from_slice(&(total_len as u64).to_le_bytes());

    // PT_DYNAMIC
    let p1 = ehdr_len + phdr_len;
    buf[p1..p1 + 4].copy_from_slice(&2u32.to_le_bytes());
    buf[p1 + 8..p1 + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
    buf[p1 + 16..p1 + 24].copy_from_slice(&(dyn_off as u64).to_le_bytes());
    buf[p1 + 32..p1 + 40].copy_from_slice(&(dyn_len as u64).to_le_bytes());
    buf[p1 + 40..p1 + 48].copy_from_slice(&(dyn_len as u64).to_le_bytes());

    // Dynamic entries
    let entries: [(u64, u64); 4] = [
        (5, strtab_off as u64),    // DT_STRTAB
        (10, strtab.len() as u64), // DT_STRSZ
        (14, soname_idx),          // DT_SONAME
        (0, 0),                    // DT_NULL
    ];
    for (i, (tag, val)) in entries.iter().enumerate() {
        let o = dyn_off + i * 16;
        buf[o..o + 8].copy_from_slice(&tag.to_le_bytes());
        buf[o + 8..o + 16].copy_from_slice(&val.to_le_bytes());
    }
    buf[strtab_off..].copy_from_slice(&strtab);
    buf
}

#[test]
fn collect_elf_linkage_captures_merged_usr_ld_conf_needed_fallback_and_preserved_libs() {
    let dir = TempDir::new("elf-collect");
    fs::create_dir_all(dir.0.join("usr/lib64")).unwrap();
    fs::create_dir_all(dir.0.join("opt/extra/lib")).unwrap();
    // Merged-usr symlink `/lib64 -> usr/lib64`.
    symlink("usr/lib64", dir.0.join("lib64")).unwrap();

    // `/etc/ld.so.conf` with `include` glob.
    dir.write(
        "etc/ld.so.conf",
        "include /etc/ld.so.conf.d/*.conf\n/lib64\n",
    );
    dir.write("etc/ld.so.conf.d/10-extra.conf", "/opt/extra/lib\n");

    // VDB package 0 with NEEDED.ELF.2
    dir.write(
        "var/db/pkg/app-misc/app-1.0/NEEDED.ELF.2",
        "X86_64;/usr/bin/app;;$ORIGIN/../lib64;libold.so.1;x86_64\n",
    );
    // VDB package 1 with legacy PROVIDES/REQUIRES fallback (no NEEDED.ELF.2)
    dir.write(
        "var/db/pkg/dev-libs/legacy-1.0/PROVIDES",
        "x86_64: liblegacy.so.1\n",
    );
    dir.write(
        "var/db/pkg/dev-libs/legacy-1.0/REQUIRES",
        "x86_64: libc.so.6\n",
    );

    // Active unshadowed preserved library `/usr/lib64/libold.so.1`.
    dir.write(
        "usr/lib64/libold.so.1",
        build_minimal_elf64_so("libold.so.1"),
    );
    // Shadowed preserved library: `libshadow.so.1.old` has SONAME `libshadow.so.1`,
    // while `/usr/lib64/libshadow.so.1` exists as a distinct inode.
    dir.write(
        "usr/lib64/libshadow.so.1.old",
        build_minimal_elf64_so("libshadow.so.1"),
    );
    dir.write(
        "usr/lib64/libshadow.so.1",
        build_minimal_elf64_so("libshadow.so.1"),
    );

    let mut cfg = PortageConfig {
        config_root: dir.0.clone(),
        root: dir.0.clone(),
        ..PortageConfig::default()
    };
    cfg.sets.preserved_rebuild.push(PreservedLib {
        key: "dev-libs/old:0".into(),
        cpv: "dev-libs/old-1.0".into(),
        counter: "1".into(),
        paths: vec![
            "/usr/lib64/libold.so.1".into(),
            "/usr/lib64/libshadow.so.1.old".into(),
        ],
    });

    let vdb = VdbIndex::from_packages(vec![
        sample_vdb_pkg("app-misc/app-1.0", "gentoo"),
        sample_vdb_pkg("dev-libs/legacy-1.0", "gentoo"),
    ]);

    let elf = collect_elf_linkage(&cfg, &vdb);
    assert_eq!(elf.packages.len(), 2);
    assert_eq!(elf.packages[0].needed_entries.len(), 1);
    assert_eq!(
        elf.packages[0].needed_entries[0].needed,
        vec!["libold.so.1"]
    );
    assert!(elf.packages[1].needed_entries.is_empty());
    assert!(
        elf.packages[1]
            .fallback_provides
            .contains(&("x86_64".into(), "liblegacy.so.1".into()))
    );
    assert!(
        elf.packages[1]
            .fallback_needs
            .contains(&("x86_64".into(), "libc.so.6".into()))
    );

    // Merged-usr canonical equivalence captured purely as logical paths (no dev/ino).
    assert_eq!(elf.canonical_dir("/lib64"), "/usr/lib64");
    assert_eq!(elf.canonical_dir("/usr/lib64"), "/usr/lib64");
    assert!(elf.default_lib_dirs.contains(&"/opt/extra/lib".to_owned()));
    assert!(elf.default_lib_dirs.contains(&"/usr/lib64".to_owned()));

    // Unshadowed preserved lib recorded; shadowed preserved lib excluded.
    assert_eq!(
        elf.preserved_libs,
        vec![PreservedLibTarget {
            abi: "x86_64".into(),
            soname: "libold.so.1".into(),
            dir: "/usr/lib64".into(),
        }]
    );
    assert!(elf.is_preserved_obj("/usr/lib64/libold.so.1"));

    // Wire DTO roundtrip preserves ElfLinkageSnapshot cleanly.
    let mut snap =
        super::ResolveSnapshot::new(cfg, RepoIndex::default(), vdb, None, BinpkgIndex::default());
    snap.elf_linkage = Some(elf.clone());
    let wire = SnapshotWireDto::from_snapshot(&snap);
    let json = serde_json::to_string(&wire).unwrap();
    let decoded: SnapshotWireDto = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded.into_snapshot().unwrap().elf_linkage, Some(elf));
}

#[test]
fn read_snapshot_bundle_enforces_decompression_cap_and_schema_version() {
    let dir = TempDir::new("limits");

    // 1. Decompression bomb defense: compress 64 KiB of zeros (tiny on disk) and
    //    reject when read with a 1 KiB decompressed limit.
    let bomb_path = dir.0.join("bomb.json.zst");
    let compressed_bomb = zstd::stream::encode_all(vec![b' '; 64 * 1024].as_slice(), 3).unwrap();
    assert!(compressed_bomb.len() < 256);
    fs::write(&bomb_path, &compressed_bomb).unwrap();
    let err = read_snapshot_bundle_with_limit::<DummyIntent>(&bomb_path, 1024).unwrap_err();
    assert!(
        matches!(err, StoreError::Parse { ref reason, .. } if reason.contains("decompressed limit")),
        "unexpected error: {err:?}"
    );

    // 2. Unsupported schema_version rejected fail-closed.
    let snap = super::ResolveSnapshot::new(
        PortageConfig::default(),
        RepoIndex::default(),
        VdbIndex::default(),
        None,
        BinpkgIndex::default(),
    );
    let mut wire = SnapshotWireDto::from_snapshot(&snap);
    wire.schema_version = 999;
    let bad_envelope = serde_json::json!({
        "schema_version": 999,
        "snapshot": wire,
        "intent": DummyIntent { mode: "resolve".into(), targets: vec![] },
    });
    let bad_path = dir.0.join("bad-ver.json.zst");
    let bad_zst =
        zstd::stream::encode_all(serde_json::to_vec(&bad_envelope).unwrap().as_slice(), 3).unwrap();
    fs::write(&bad_path, &bad_zst).unwrap();
    let ver_err = read_snapshot_bundle::<DummyIntent>(&bad_path).unwrap_err();
    assert!(
        matches!(ver_err, StoreError::Parse { ref reason, .. } if reason.contains("schema_version")),
        "unexpected error: {ver_err:?}"
    );

    // 3. Non-regular file (directory) rejected cleanly.
    let dir_err = read_snapshot_bundle::<DummyIntent>(Path::new(&dir.0)).unwrap_err();
    assert!(matches!(dir_err, StoreError::Parse { .. }));
}

#[test]
fn redteam_single_root_prefix_preserves_single_root_and_normalizes_eprefix() {
    let dir = TempDir::new("prefix-roundtrip");
    let raw_eprefix = "/home/alice/gentoo-prefix";
    let mut snap = build_rich_snapshot("/home/alice/private-box", false);
    snap.config.root = PathBuf::from("/");
    snap.config.broot = None;
    snap.config.eprefix = raw_eprefix.into();
    snap.config
        .vars
        .insert("EPREFIX".into(), raw_eprefix.into());
    // Case 1: `PORTAGE_OVERRIDE_EPREFIX` unset — exercises `sanitize::is_cross_root`'s
    // `root == "/"` single-root Prefix guard directly (`eroot != "/"`).
    snap.config.env_overrides.remove("PORTAGE_OVERRIDE_EPREFIX");
    snap.config
        .warnings
        .push(format!("prefix warning under {raw_eprefix}/etc/portage"));

    let bundle_path = dir.0.join("prefix.json.zst");
    let intent = DummyIntent {
        mode: "depclean".into(),
        targets: vec![],
    };
    write_snapshot_bundle(
        &bundle_path,
        &snap,
        &intent,
        &SnapshotSanitizeOptions { raw_paths: false },
    )
    .unwrap();

    let mut decoder =
        zstd::stream::read::Decoder::new(fs::File::open(&bundle_path).unwrap()).unwrap();
    let mut json_text = String::new();
    decoder.read_to_string(&mut json_text).unwrap();
    assert!(
        !json_text.contains(raw_eprefix),
        "raw host eprefix leaked into sanitized JSON"
    );

    let (loaded, _): (_, DummyIntent) = read_snapshot_bundle(&bundle_path).unwrap();
    assert_eq!(
        loaded.config.root,
        PathBuf::from("/"),
        "single-root Gentoo Prefix must NOT flip to /target-root"
    );
    assert!(loaded.config.broot.is_none());
    assert_eq!(loaded.config.eprefix, "/eprefix");
    assert_eq!(
        loaded.config.vars.get("EPREFIX").map(String::as_str),
        Some("/eprefix")
    );
    assert!(
        loaded
            .config
            .warnings
            .iter()
            .any(|w| w.contains("/eprefix/etc/portage"))
    );

    // Case 2: `PORTAGE_OVERRIDE_EPREFIX` set — normalized to `"/eprefix"` while remaining single-root.
    snap.config
        .env_overrides
        .insert("PORTAGE_OVERRIDE_EPREFIX".into(), raw_eprefix.into());
    let san_override = sanitize_snapshot(&snap, &SnapshotSanitizeOptions { raw_paths: false });
    assert_eq!(san_override.config.root, PathBuf::from("/"));
    assert_eq!(
        san_override
            .config
            .env_overrides
            .get("PORTAGE_OVERRIDE_EPREFIX")
            .map(String::as_str),
        Some("/eprefix")
    );

    // Case 3: Explicit `broot == eroot` in single-root Prefix must also remain single-root.
    snap.config.broot = Some(PathBuf::from(raw_eprefix));
    let san_explicit = sanitize_snapshot(&snap, &SnapshotSanitizeOptions { raw_paths: false });
    assert_eq!(san_explicit.config.root, PathBuf::from("/"));
    assert_eq!(san_explicit.config.broot, Some(PathBuf::from("/eprefix")));
}

#[test]
fn redteam_sanitizes_emerge_default_opts_local_uris_sync_opts_infix_vars_and_nested_paths() {
    let dir = TempDir::new("redteam-hardening");
    let host_prefix = "/home/alice/private-box";
    let mut snap = build_rich_snapshot(host_prefix, false);

    // HIGH #2: emerge_default_opts
    snap.config.emerge_default_opts = vec![
        "--jobs=4".into(),
        format!("--config-root={host_prefix}"),
        "--extra=https://edou:edopw@ex.invalid/a?token=edotok".into(),
    ];

    // HIGH #3: file:// and bare local paths in sync URIs, mirrors, and binpkg base_uri
    snap.config.repos[0].sync_uri = Some(format!("file://{host_prefix}/upstream-mirror.git"));
    snap.config.binrepos[0].sync_uri = format!("file://{host_prefix}/binhost-dir");
    snap.config.gentoo_mirrors = vec![
        format!("file://{host_prefix}/gm-local"),
        "https://m.example/dist?a=1;token=semi_secret#/cb?token=frag_path_secret".into(),
    ];
    snap.config.local_mirrors = vec![format!("{host_prefix}/local-distfiles")];
    snap.config.custom_mirrors.insert(
        "localfs".into(),
        vec!["file:///srv/secret-custom/dist".into()],
    );
    snap.config
        .thirdparty_mirrors
        .insert("tpfs".into(), vec!["/srv/secret-tp/dist".into()]);
    snap.binpkgs.packages[1].base_uri = Some(format!("file://{host_prefix}/binhost-dir"));

    // MEDIUM #4: -c git config pairs + SSH/cookie/askpass/sslkey + rsync -e/--rsh/--header
    snap.config.repos[0].sync_git_clone_extra_opts = vec![
        "-c".into(),
        "http.extraHeader=Authorization: Bearer hdrsecret".into(),
        "-c".into(),
        "core.sshCommand=ssh -i /home/alice/.ssh/deploy_ed25519".into(),
        "-c".into(),
        "http.cookieFile=/home/alice/.gitcookies".into(),
        "-c".into(),
        "core.askPass=/home/alice/bin/askpass".into(),
        "-c".into(),
        "http.sslKey=/home/alice/ssl/client.key".into(),
        "-c".into(),
        "fetch.prune=true".into(),
        "--depth=1".into(),
    ];
    snap.config.repos[0].sync_rsync_extra_opts = vec![
        "--compress".into(),
        "-e".into(),
        "ssh -i /home/alice/.ssh/rsync_key".into(),
        "--rsh=ssh -i /home/alice/.ssh/rsync_key2".into(),
        "--header".into(),
        "Authorization: Bearer rsynctok".into(),
        "--password-file=/etc/rsync.pw".into(),
    ];

    // MEDIUM #5: infix _TOKEN_ / _KEY_ vars, expanded_sets, preserved_rebuild.paths, elf_linkage
    snap.config
        .vars
        .insert("ACCEPT_TOKEN_ID".into(), "tok_infix_leak".into());
    snap.config
        .vars
        .insert("ACCEPT_KEY_RING".into(), "key_infix_leak".into());
    snap.expanded_sets.insert(
        "custom-url".into(),
        vec![
            format!("{host_prefix}/set-atom"),
            "https://su:sp@set.example/p?a=1;token=set_semi_tok#/x?token=set_frag_tok".into(),
        ],
    );
    snap.config.sets.preserved_rebuild[0]
        .paths
        .push(format!("{host_prefix}/usr/lib64/libpriv.so.1"));
    if let Some(elf) = snap.elf_linkage.as_mut() {
        elf.packages[0].needed_entries[0].filename = format!("{host_prefix}/usr/bin/privapp");
        elf.packages[0].needed_entries[0]
            .runpaths
            .push(format!("{host_prefix}/opt/priv/lib"));
        elf.preserved_libs[0].dir = format!("{host_prefix}/usr/lib64");
        elf.preserved_obj_paths
            .insert(format!("{host_prefix}/usr/lib64/libpriv.so.1"));
    }

    // NIT #9b: ambient process $HOME scrubbed even when not present in config maps
    let ambient_home = std::env::var("HOME").ok().filter(|h| h.trim().len() > 1);
    if let Some(ref home) = ambient_home {
        snap.config.vars.insert(
            "LD_LIBRARY_PATH".into(),
            format!("{home}/my-private-libs:/opt/lib"),
        );
    }

    let bundle_path = dir.0.join("redteam.json.zst");
    let intent = DummyIntent {
        mode: "resolve".into(),
        targets: vec!["@world".into()],
    };
    write_snapshot_bundle(
        &bundle_path,
        &snap,
        &intent,
        &SnapshotSanitizeOptions { raw_paths: false },
    )
    .unwrap();

    let mut decoder =
        zstd::stream::read::Decoder::new(fs::File::open(&bundle_path).unwrap()).unwrap();
    let mut json_text = String::new();
    decoder.read_to_string(&mut json_text).unwrap();

    let forbidden = [
        host_prefix,
        "edou:edopw",
        "edotok",
        "upstream-mirror.git",
        "binhost-dir",
        "local-distfiles",
        "secret-custom",
        "secret-tp",
        "semi_secret",
        "frag_path_secret",
        "hdrsecret",
        "deploy_ed25519",
        ".gitcookies",
        "askpass",
        "client.key",
        "rsync_key",
        "rsynctok",
        "/etc/rsync.pw",
        "tok_infix_leak",
        "key_infix_leak",
        "set_semi_tok",
        "set_frag_tok",
        "su:sp",
    ];
    for needle in forbidden {
        assert!(
            !json_text.contains(needle),
            "red-team sanitized JSON leaked {needle:?}"
        );
    }
    if let Some(ref home) = ambient_home {
        assert!(
            !json_text.contains(home.as_str()),
            "sanitized JSON leaked ambient $HOME {home:?}"
        );
    }

    let (loaded, _): (_, DummyIntent) = read_snapshot_bundle(&bundle_path).unwrap();

    // Phase 1 never runs sync, so sync extra opts are cleared fail-closed.
    assert!(loaded.config.repos[0].sync_git_clone_extra_opts.is_empty());
    assert!(loaded.config.repos[0].sync_rsync_extra_opts.is_empty());

    // Local `file://` and bare local URIs normalized deterministically.
    assert_eq!(
        loaded.config.repos[0].sync_uri.as_deref(),
        Some("file:///redacted-local/repo-gentoo")
    );
    assert_eq!(
        loaded.config.binrepos[0].sync_uri,
        "file:///redacted-local/binrepo-corp"
    );
    assert_eq!(
        loaded.binpkgs.packages[1].base_uri.as_deref(),
        Some("file:///redacted-local/binrepo-corp")
    );
    assert_eq!(
        loaded.config.local_mirrors,
        vec!["/redacted-local/local-mirror-0"]
    );

    // Benign ACCEPT_KEYWORDS survives while ACCEPT_TOKEN_ID / ACCEPT_KEY_RING were stripped.
    assert!(loaded.config.vars.contains_key("ACCEPT_KEYWORDS"));
    assert!(!loaded.config.vars.contains_key("ACCEPT_TOKEN_ID"));
    assert!(!loaded.config.vars.contains_key("ACCEPT_KEY_RING"));

    // ELF linkage & preserved_rebuild & expanded_sets scrubbed cleanly.
    let elf = loaded.elf_linkage.as_ref().unwrap();
    assert_eq!(
        elf.packages[0].needed_entries[0].filename,
        "/usr/bin/privapp"
    );
    assert!(
        elf.packages[0].needed_entries[0]
            .runpaths
            .iter()
            .any(|r| r == "/opt/priv/lib")
    );
    assert_eq!(elf.preserved_libs[0].dir, "/usr/lib64");
    assert!(elf.preserved_obj_paths.contains("/usr/lib64/libpriv.so.1"));
    assert!(
        loaded.config.sets.preserved_rebuild[0]
            .paths
            .contains(&"/usr/lib64/libpriv.so.1".to_owned())
    );
    assert!(
        loaded.expanded_sets["custom-url"]
            .iter()
            .any(|s| s == "/set-atom")
    );
}
