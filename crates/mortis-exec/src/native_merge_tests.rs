use super::*;
use mortis_store::StoreError;
use mortis_store::gpkg::gpkg_has_signature;
use std::fs::{self, Permissions};
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

static SEQ: AtomicU64 = AtomicU64::new(0);

fn mk_tmp(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "mortis-native-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn build_raw_outer_tar(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut tar = Vec::new();
    for &(name, data) in members {
        let mut hdr = [0u8; 512];
        hdr[..name.len()].copy_from_slice(name.as_bytes());
        hdr[100..108].copy_from_slice(b"0000644\0");
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        hdr[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        hdr[136..148].copy_from_slice(b"00000000000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = b'0';
        hdr[257..265].copy_from_slice(b"ustar\x0000");
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        tar.extend_from_slice(&hdr);
        tar.extend_from_slice(data);
        tar.resize(tar.len() + (512 - data.len() % 512) % 512, 0);
    }
    tar.extend_from_slice(&[0u8; 1024]);
    tar
}

struct CountingVerifier(Arc<AtomicUsize>, bool);

impl SignatureVerifier for CountingVerifier {
    fn verify_detached(&self, _: &mut dyn Read, _: &[u8]) -> Result<(), StoreError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        if self.1 {
            Ok(())
        } else {
            Err(StoreError::Signature("bad signature".into()))
        }
    }

    fn verify_cleartext(&self, msg: &[u8]) -> Result<Vec<u8>, StoreError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        if self.1 {
            Ok(msg.to_vec())
        } else {
            Err(StoreError::Signature("bad cleartext signature".into()))
        }
    }
}

#[test]
fn native_merge_provider_merges_staged_zero_hook_and_collects_elogs_without_daemon() {
    let dir = mk_tmp("merge-test");
    let root = dir.join("root");
    let build_dir = dir.join("work/pkg");
    let image_dir = build_dir.join("image");
    let build_info = build_dir.join("build-info");
    let logging_dir = build_dir.join("temp/logging");
    fs::create_dir_all(image_dir.join("usr/bin")).unwrap();
    fs::create_dir_all(&build_info).unwrap();
    fs::create_dir_all(&logging_dir).unwrap();
    fs::write(image_dir.join("usr/bin/hello"), b"#!/bin/sh\necho hi\n").unwrap();
    fs::write(build_info.join("CATEGORY"), "app-misc\n").unwrap();
    fs::write(build_info.join("PF"), "hello-1.0\n").unwrap();
    fs::write(build_info.join("SLOT"), "0\n").unwrap();
    fs::write(build_info.join("EAPI"), "8\n").unwrap();
    fs::write(build_info.join("DEFINED_PHASES"), "compile install\n").unwrap();
    fs::write(
        logging_dir.join("compile"),
        "WARN build-phase warning preserved\nLOG build-phase log preserved\n",
    )
    .unwrap();

    let merge_cfg = MergeConfig {
        root: root.clone(),
        eroot: root.clone(),
        config_root: root.clone(),
        vdb_dir: root.join("var/db/pkg"),
        tmpdir: dir.join("tmp"),
        config_protect: vec!["/etc".into()],
        config_protect_mask: Vec::new(),
        collision_ignore: Vec::new(),
        xattr_exclude: Vec::new(),
        install_mask: Vec::new(),
        has_user_bashrc: false,
        features: mortis_merge::MergeFeatures::default(),
    };
    // Point python_bin to a non-existent binary: proves zero-hook merge NEVER spawns Python!
    let daemon = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: PathBuf::from("/nonexistent/must-not-spawn-python"),
        config_root: root.clone(),
        root: root.clone(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    });
    let provider = NativeMergeProvider::new(merge_cfg, daemon, None, BTreeMap::new(), false);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let outcome = rt
        .block_on(provider.merge_ebuild(&StagedBuild {
            cpv: "app-misc/hello-1.0".into(),
            slot: "0".into(),
            ebuild_path: dir.join("hello-1.0.ebuild"),
            image_dir: Some(image_dir),
            build_dir: Some(build_dir.clone()),
            log_path: None,
            elapsed_ms: 1,
        }))
        .unwrap();
    assert!(outcome.notices.is_empty());
    assert_eq!(
        fs::read(root.join("usr/bin/hello")).unwrap(),
        b"#!/bin/sh\necho hi\n"
    );
    assert!(
        root.join("var/db/pkg/app-misc/hello-1.0/metadata")
            .is_file()
    );
    assert!(
        root.join("var/db/pkg/app-misc/hello-1.0/CONTENTS")
            .is_file()
    );
    assert!(
        !build_dir.exists(),
        "build_dir should be cleaned when noclean=false"
    );

    // Pure-Rust finalize_wave MUST return build-phase elogs captured before cleanup!
    let fin = rt.block_on(provider.finalize_wave(&[], &[])).unwrap();
    assert_eq!(fin.elogs.len(), 1);
    assert_eq!(fin.elogs[0].cpv, "app-misc/hello-1.0");
    assert_eq!(
        fin.elogs[0].messages,
        vec![
            "  * [WARN] build-phase warning preserved",
            "  * [LOG] build-phase log preserved",
        ]
    );

    // Unmerge zero-hook package also runs purely in Rust without spawning Python!
    rt.block_on(provider.unmerge("app-misc/hello-1.0", "test"))
        .unwrap();
    assert!(!root.join("usr/bin/hello").exists());
    assert!(!root.join("var/db/pkg/app-misc/hello-1.0").exists());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_binpkg_signature_skips_prepass_when_disabled_or_unsigned() {
    let dir = mk_tmp("sig-test");
    let tar = build_raw_outer_tar(&[
        ("demo-1.0/gpkg-1", b""),
        ("demo-1.0/Manifest", b"DATA gpkg-1 0\n"),
    ]);
    let pkg = dir.join("demo-1.0.gpkg.tar");
    fs::write(&pkg, &tar).unwrap();
    assert!(!gpkg_has_signature(&pkg).unwrap());

    let calls = Arc::new(AtomicUsize::new(0));
    let verifier: Arc<dyn SignatureVerifier> = Arc::new(CountingVerifier(Arc::clone(&calls), true));
    let cfg = MergeConfig::from_portage_config(&PortageConfig::default());
    let daemon = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: PathBuf::from("/nonexistent"),
        config_root: dir.clone(),
        root: dir.clone(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    });
    let task = BinpkgMergeTask {
        cpv: "app-misc/demo-1.0".into(),
        slot: "0".into(),
        pkg_path: pkg,
        build_id: None,
        repo: Some("gentoo".into()),
        binhost: Some("local".into()),
    };

    // 1. Optional (`IfPresent`) with unsigned archive skips verify_gpkg completely.
    let p_opt = NativeMergeProvider::new(
        cfg.clone(),
        daemon.clone(),
        Some(Arc::clone(&verifier)),
        BTreeMap::new(),
        false,
    );
    p_opt.open_and_verify_binpkg(&task).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 1b. Optional (`IfPresent`) with verifier == None accepts structurally valid unsigned archive.
    let p_opt_none =
        NativeMergeProvider::new(cfg.clone(), daemon.clone(), None, BTreeMap::new(), false);
    p_opt_none.open_and_verify_binpkg(&task).unwrap();

    // 2. `binpkg-ignore-signature` skips verify_gpkg even when repo has verify=true.
    let mut req_map = BTreeMap::new();
    req_map.insert("local".to_owned(), Some(true));
    let p_ign = NativeMergeProvider::new(
        cfg.clone(),
        daemon.clone(),
        Some(Arc::clone(&verifier)),
        req_map.clone(),
        false,
    )
    .with_ignore_signature(true);
    p_ign.open_and_verify_binpkg(&task).unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    // 3. Required policy rejects unsigned archive cleanly.
    let p_req = NativeMergeProvider::new(cfg, daemon, Some(verifier), req_map, false);
    assert!(p_req.open_and_verify_binpkg(&task).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn verify_binpkg_signature_fails_closed_on_ifpresent_without_verifier_and_over_64k_manifest() {
    let dir = mk_tmp("sig-fail-closed");

    // 1. Signed archive with >64 KiB clearsigned Manifest (previously bypassed 64 KiB cap!).
    let mut big_manifest = String::from("-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n");
    big_manifest.push_str("DATA gpkg-1 0\n");
    for i in 0..2500 {
        big_manifest.push_str(&format!(
            "# padding line {i:04} to exceed 64 KiB threshold\n"
        ));
    }
    big_manifest.push_str("-----BEGIN PGP SIGNATURE-----\nfake-sig\n-----END PGP SIGNATURE-----\n");
    assert!(big_manifest.len() > 64 * 1024);

    let big_pkg = dir.join("big-1.0.gpkg.tar");
    fs::write(
        &big_pkg,
        build_raw_outer_tar(&[
            ("big-1.0/gpkg-1", b""),
            ("big-1.0/Manifest", big_manifest.as_bytes()),
        ]),
    )
    .unwrap();
    assert!(gpkg_has_signature(&big_pkg).unwrap());

    // 2. Archive with detached `.sig` member.
    let sig_pkg = dir.join("det-1.0.gpkg.tar");
    fs::write(
        &sig_pkg,
        build_raw_outer_tar(&[
            ("det-1.0/gpkg-1", b""),
            ("det-1.0/metadata.tar.zst.sig", b"fake-sig"),
            ("det-1.0/Manifest", b"DATA gpkg-1 0\n"),
        ]),
    )
    .unwrap();
    assert!(gpkg_has_signature(&sig_pkg).unwrap());

    let cfg = MergeConfig::from_portage_config(&PortageConfig::default());
    let daemon = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: PathBuf::from("/nonexistent"),
        config_root: dir.clone(),
        root: dir.clone(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    });

    // Under `IfPresent` + `verifier == None`, BOTH signed archives MUST fail closed!
    let p_no_verifier =
        NativeMergeProvider::new(cfg.clone(), daemon.clone(), None, BTreeMap::new(), false);
    for pkg in [&big_pkg, &sig_pkg] {
        let task = BinpkgMergeTask {
            cpv: "app-misc/signed-1.0".into(),
            slot: "0".into(),
            pkg_path: pkg.clone(),
            build_id: None,
            repo: None,
            binhost: None,
        };
        let err = p_no_verifier.open_and_verify_binpkg(&task).unwrap_err();
        assert!(
            err.to_string().contains("no OpenPGP keyring"),
            "expected fail-closed error for {}: {err}",
            pkg.display()
        );
    }

    // Under `IfPresent` + `verifier == Some(rejecting)`, the >64 KiB manifest MUST be verified and rejected!
    let calls = Arc::new(AtomicUsize::new(0));
    let rejecting: Arc<dyn SignatureVerifier> =
        Arc::new(CountingVerifier(Arc::clone(&calls), false));
    let p_with_verifier =
        NativeMergeProvider::new(cfg, daemon, Some(rejecting), BTreeMap::new(), false);
    let big_task = BinpkgMergeTask {
        cpv: "app-misc/big-1.0".into(),
        slot: "0".into(),
        pkg_path: big_pkg,
        build_id: None,
        repo: None,
        binhost: None,
    };
    assert!(p_with_verifier.open_and_verify_binpkg(&big_task).is_err());
    assert!(
        calls.load(Ordering::SeqCst) >= 1,
        ">64 KiB signed manifest must invoke OpenPGP verifier under IfPresent"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn native_merge_provider_finalize_wave_forwards_structured_world_fields() {
    let dir = mk_tmp("finalize-world");
    fs::create_dir_all(dir.join("var/lib/portage")).unwrap();
    fs::write(dir.join("var/lib/portage/world"), "app-misc/rm\n").unwrap();
    let fake_py = dir.join("fake-py.sh");
    // Slim `merge_helper.py` omits @world fields from `env-update` finalize
    // responses so Rust's `update_world_locked_in_root` owns @world updates.
    let script = "#!/bin/sh\n\
        while IFS= read -r line; do\n\
          case \"$line\" in\n\
            *'\"cmd\":\"quit\"'*) printf '{\"ok\":true,\"notices\":[]}\\n'; exit 0 ;;\n\
            *) printf '{\"ok\":true,\"notices\":[]}\\n' ;;\n\
          esac\n\
        done\n";
    fs::write(&fake_py, script).unwrap();
    fs::set_permissions(&fake_py, Permissions::from_mode(0o755)).unwrap();

    let mut cfg = MergeConfig::from_portage_config(&PortageConfig::default());
    cfg.root = dir.clone();
    cfg.eroot = dir.clone();
    cfg.config_root = dir.clone();
    cfg.vdb_dir = dir.join("var/db/pkg");
    let daemon = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: fake_py,
        config_root: dir.clone(),
        root: dir.clone(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    });
    let provider = NativeMergeProvider::new(cfg, daemon, None, BTreeMap::new(), false);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // Daemon path (when daemon_started or touched_env_d is set) updates @world in Rust
    // and returns structured `recorded_world`/`deselected_world` fields.
    provider.wave_flags.mark_daemon_started();
    let rec = rt
        .block_on(provider.finalize_wave(
            &[
                MergedSummary {
                    cpv: "app-misc/already-1.0".into(),
                    slot: "0".into(),
                    record_world: true,
                    world_atom: Some("app-misc/already".into()),
                },
                MergedSummary {
                    cpv: "app-misc/new-1.0".into(),
                    slot: "0".into(),
                    record_world: true,
                    world_atom: Some("app-misc/new".into()),
                },
            ],
            &[],
        ))
        .unwrap();
    assert_eq!(rec.recorded_world, vec!["app-misc/already", "app-misc/new"]);
    assert!(rec.deselected_world.is_empty());

    provider.wave_flags.record_touch(true, false, false);
    let oneshot = rt
        .block_on(provider.finalize_wave(
            &[MergedSummary {
                cpv: "app-misc/new-1.0".into(),
                slot: "0".into(),
                record_world: false,
                world_atom: None,
            }],
            &[],
        ))
        .unwrap();
    assert!(oneshot.recorded_world.is_empty());
    assert!(oneshot.deselected_world.is_empty());

    provider.wave_flags.mark_daemon_started();
    let desel = rt
        .block_on(provider.finalize_wave(
            &[],
            &["app-misc/rm".to_owned(), "app-misc/absent".to_owned()],
        ))
        .unwrap();
    assert!(desel.recorded_world.is_empty());
    assert_eq!(desel.deselected_world, vec!["app-misc/rm"]);

    // Pure-Rust fast path (after wave flags auto-reset): updates world directly with no daemon.
    let fast = rt
        .block_on(provider.finalize_wave(
            &[MergedSummary {
                cpv: "app-misc/pure-1.0".into(),
                slot: "0".into(),
                record_world: true,
                world_atom: Some("app-misc/pure".into()),
            }],
            &[],
        ))
        .unwrap();
    assert_eq!(fast.recorded_world, vec!["app-misc/pure"]);
    assert_eq!(
        fs::read_to_string(dir.join("var/lib/portage/world")).unwrap(),
        "app-misc/already\napp-misc/new\napp-misc/pure\n"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn prepare_binpkg_returns_none_for_tbz2_and_needs_instprep() {
    let dir = mk_tmp("prep-fallback");
    let daemon = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: PathBuf::from("/nonexistent/must-not-run"),
        config_root: dir.clone(),
        root: dir.clone(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    });
    let mut cfg = MergeConfig::from_portage_config(&PortageConfig::default());
    cfg.root = dir.clone();
    cfg.eroot = dir.clone();
    cfg.tmpdir = dir.join("tmp");

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // 1. Legacy .tbz2 returns Ok(None) so Scheduler falls back to serialized merge_binpkg.
    let p_normal =
        NativeMergeProvider::new(cfg.clone(), daemon.clone(), None, BTreeMap::new(), false);
    assert!(p_normal.supports_parallel_binpkg_staging());
    let tbz2_task = BinpkgMergeTask {
        cpv: "app-misc/old-1.0".into(),
        slot: "0".into(),
        pkg_path: dir.join("old-1.0.tbz2"),
        build_id: None,
        repo: None,
        binhost: None,
    };
    assert!(
        rt.block_on(p_normal.prepare_binpkg(&tbz2_task))
            .unwrap()
            .is_none()
    );

    // 2. FEATURES requiring instprep returns Ok(None) even for .gpkg.tar.
    cfg.features.needs_instprep = true;
    let p_instprep = NativeMergeProvider::new(cfg, daemon, None, BTreeMap::new(), false);
    let gpkg_task = BinpkgMergeTask {
        cpv: "app-misc/new-1.0".into(),
        slot: "0".into(),
        pkg_path: dir.join("new-1.0.gpkg.tar"),
        build_id: None,
        repo: None,
        binhost: None,
    };
    assert!(
        rt.block_on(p_instprep.prepare_binpkg(&gpkg_task))
            .unwrap()
            .is_none()
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn e2_01_effective_sig_flags_respect_env_over_package_env_and_features_reset() {
    let mut cfg = PortageConfig::default();
    cfg.make_conf
        .insert("FEATURES".into(), "binpkg-ignore-signature".into());
    cfg.user_package_env
        .push(("app-misc/demo".into(), vec!["nosig.conf".into()]));
    cfg.env_files.insert(
        "nosig.conf".into(),
        BTreeMap::from([("FEATURES".into(), "-* -binpkg-request-signature".into())]),
    );
    cfg.env_overrides
        .insert("FEATURES".into(), "binpkg-request-signature".into());
    cfg.features.insert("binpkg-request-signature".into());

    let provider = NativeMergeProvider::from_config(&cfg, None);
    let task = BinpkgMergeTask {
        cpv: "app-misc/demo-1.0".into(),
        slot: "0".into(),
        pkg_path: PathBuf::from("/tmp/demo-1.0.gpkg.tar"),
        build_id: None,
        repo: Some("gentoo".into()),
        binhost: None,
    };
    let (req_sig, ign_sig) = provider.effective_sig_flags(&task);
    assert!(
        req_sig,
        "env FEATURES=\"binpkg-request-signature\" must beat package.env -binpkg-request-signature"
    );
    assert!(
        !ign_sig,
        "package.env FEATURES=\"-*\" must clear pre-env binpkg-ignore-signature"
    );
}

#[test]
fn merge10_lz4_lzip_lzop_gpkg_delegates_to_portage_preserving_soft_blockers() {
    use mortis_plan::{
        ActionKind, BlockerKind, ChangeKind, PlannedAction, PlannedBlocker, ResolvePlan,
        ResolveStats, ResolveStatus, SCHEMA_VERSION,
    };

    let dir = mk_tmp("merge10-comp-delegate");
    let rpc_log = dir.join("daemon-rpc.log");
    let fake_py = dir.join("fake-py.sh");
    let script = format!(
        "#!/bin/sh\n\
         while IFS= read -r line; do\n\
           printf '%s\\n' \"$line\" >> '{}'\n\
           case \"$line\" in\n\
             *'\"cmd\":\"quit\"'*) printf '{{\"ok\":true,\"notices\":[]}}\\n'; exit 0 ;;\n\
             *) printf '{{\"ok\":true,\"notices\":[],\"protected_files\":[],\"preserved_libs\":[]}}\\n' ;;\n\
           esac\n\
         done\n",
        rpc_log.display()
    );
    fs::write(&fake_py, script).unwrap();
    fs::set_permissions(&fake_py, Permissions::from_mode(0o755)).unwrap();

    let mut cfg = MergeConfig::from_portage_config(&PortageConfig::default());
    cfg.features = mortis_merge::MergeFeatures::default();
    cfg.root = dir.join("root");
    cfg.eroot = cfg.root.clone();
    cfg.config_root = cfg.root.clone();
    cfg.vdb_dir = cfg.root.join("var/db/pkg");
    cfg.tmpdir = dir.join("tmp");
    fs::create_dir_all(&cfg.vdb_dir).unwrap();
    fs::create_dir_all(&cfg.tmpdir).unwrap();

    let daemon = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: fake_py,
        config_root: cfg.config_root.clone(),
        root: cfg.root.clone(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    });
    let provider = NativeMergeProvider::new(cfg.clone(), daemon, None, BTreeMap::new(), false);

    // Configure wave plan with a resolved soft blocker for all 3 packages so we verify
    // `soft_blockers` survives delegation into `merge_helper.py`!
    let mk_action = |cpv: &str| PlannedAction {
        kind: ActionKind::Binpkg,
        change: ChangeKind::New,
        cpv: cpv.into(),
        old_cpv: None,
        old_repo: None,
        slot: "0".into(),
        subslot: None,
        repo: Some("gentoo".into()),
        binhost: None,
        is_remote_binpkg: false,
        build_id: Some(1),
        use_flags: Vec::new(),
        download_size: 0,
        keyword_tag: None,
        in_world: false,
        in_system: false,
        defined_phases: Vec::new(),
        ebuild_path: None,
        deps: Vec::new(),
    };
    let plan = ResolvePlan {
        schema_version: SCHEMA_VERSION,
        status: ResolveStatus::Resolved,
        actions: vec![
            mk_action("app-misc/comp-lz4-1.0"),
            mk_action("app-misc/comp-lzip-1.0"),
            mk_action("app-misc/comp-lzop-1.0"),
        ],
        nomerge_nodes: Vec::new(),
        blockers: vec![
            PlannedBlocker {
                kind: BlockerKind::Soft,
                atom: "!app-misc/old-conflict".into(),
                owner: "app-misc/comp-lz4-1.0".into(),
                blocked: vec!["app-misc/old-conflict-0.9".into()],
                resolved: true,
            },
            PlannedBlocker {
                kind: BlockerKind::Soft,
                atom: "!app-misc/old-conflict".into(),
                owner: "app-misc/comp-lzip-1.0".into(),
                blocked: vec!["app-misc/old-conflict-0.9".into()],
                resolved: true,
            },
            PlannedBlocker {
                kind: BlockerKind::Soft,
                atom: "!app-misc/old-conflict".into(),
                owner: "app-misc/comp-lzop-1.0".into(),
                blocked: vec!["app-misc/old-conflict-0.9".into()],
                resolved: true,
            },
        ],
        warnings: Vec::new(),
        conflict: None,
        stats: ResolveStats::default(),
        skipped_updates: Vec::new(),
        rebuild_causes: Vec::new(),
        use_expand: Vec::new(),
        use_expand_hidden: Vec::new(),
        autounmask_applied: false,
        applied_changes: Vec::new(),
    };
    provider.configure_wave_plan(&plan);

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    let cases: [(&str, &str, &[u8]); 3] = [
        (
            "app-misc/comp-lz4-1.0",
            "lz4",
            b"\x04\x22\x4d\x18payload-lz4",
        ),
        ("app-misc/comp-lzip-1.0", "lz", b"LZIP\x01payload-lzip"),
        (
            "app-misc/comp-lzop-1.0",
            "lzo",
            b"\x89LZO\x00\x0d\x0a\x1a\x0apayload-lzop",
        ),
    ];

    for (cpv, ext, magic) in cases {
        let stem = cpv.split('/').nth(1).unwrap();
        let pkg_path = dir.join(format!("{stem}-1.gpkg.tar"));
        let outer = build_raw_outer_tar(&[
            (&format!("{stem}-1/gpkg-1"), b""),
            (&format!("{stem}-1/metadata.tar"), &build_raw_outer_tar(&[])),
            (&format!("{stem}-1/image.tar.{ext}"), magic),
        ]);
        fs::write(&pkg_path, outer).unwrap();

        let task = BinpkgMergeTask {
            cpv: cpv.into(),
            slot: "0".into(),
            pkg_path,
            build_id: Some(1),
            repo: Some("gentoo".into()),
            binhost: None,
        };

        // 1. `prepare_binpkg` returns Ok(None) cleanly (never errors on unsupported compression).
        assert!(
            rt.block_on(provider.prepare_binpkg(&task))
                .unwrap()
                .is_none(),
            "{cpv} ({ext}) must skip native prepare_binpkg"
        );

        // 2. `merge_binpkg` delegates to Portage daemon cleanly instead of failing native extraction.
        let outcome = rt.block_on(provider.merge_binpkg(&task)).unwrap();
        assert!(outcome.notices.is_empty());
    }

    // 3. Verify all 3 delegations sent `merge_binpkg` RPC with `soft_blockers` preserved!
    let log_text = fs::read_to_string(&rpc_log).unwrap();
    for (cpv, _, _) in cases {
        let line = log_text
            .lines()
            .find(|l| l.contains("\"cmd\":\"merge-binpkg\"") && l.contains(cpv))
            .unwrap_or_else(|| panic!("missing delegated merge-binpkg RPC for {cpv}:\n{log_text}"));
        assert!(
            line.contains("app-misc/old-conflict-0.9"),
            "soft_blockers must be preserved on delegated merge_binpkg for {cpv}: {line}"
        );
    }

    // 4. Control: valid uncompressed GPKG still merges natively after fd rewind (no extra RPC!).
    let ok_stem = "native-ok-1.0-1";
    let meta_tar = build_raw_outer_tar(&[
        ("metadata/CATEGORY", b"app-misc\n"),
        ("metadata/PF", b"native-ok-1.0\n"),
        ("metadata/SLOT", b"0\n"),
        ("metadata/EAPI", b"8\n"),
        ("metadata/DEFINED_PHASES", b"-\n"),
    ]);
    let img_tar = build_raw_outer_tar(&[("image/usr/share/ok.txt", b"native-rewind-ok\n")]);
    let mut ok_manifest = String::new();
    for (name, data) in [
        ("gpkg-1", &b""[..]),
        ("metadata.tar", &meta_tar[..]),
        ("image.tar", &img_tar[..]),
    ] {
        let b2 = mortis_store::digest::HashAlgo::Blake2b.hex_digest(data);
        let s512 = mortis_store::digest::HashAlgo::Sha512.hex_digest(data);
        ok_manifest.push_str(&format!(
            "DATA {name} {} BLAKE2B {b2} SHA512 {s512}\n",
            data.len()
        ));
    }
    let ok_pkg = dir.join("native-ok-1.0-1.gpkg.tar");
    fs::write(
        &ok_pkg,
        build_raw_outer_tar(&[
            (&format!("{ok_stem}/gpkg-1"), b""),
            (&format!("{ok_stem}/metadata.tar"), &meta_tar),
            (&format!("{ok_stem}/image.tar"), &img_tar),
            (&format!("{ok_stem}/Manifest"), ok_manifest.as_bytes()),
        ]),
    )
    .unwrap();
    let ok_task = BinpkgMergeTask {
        cpv: "app-misc/native-ok-1.0".into(),
        slot: "0".into(),
        pkg_path: ok_pkg,
        build_id: Some(1),
        repo: Some("gentoo".into()),
        binhost: None,
    };
    let ok_provider = NativeMergeProvider::new(
        cfg,
        PortageMergeProvider::new(PortageMergeConfig {
            python_bin: PathBuf::from("/nonexistent/must-not-spawn-python"),
            config_root: dir.join("root"),
            root: dir.join("root"),
            eprefix: String::new(),
            binrepo_verify_signature: BTreeMap::new(),
            portage_tmpdir: None,
        }),
        None,
        BTreeMap::new(),
        false,
    );
    assert!(
        rt.block_on(ok_provider.prepare_binpkg(&ok_task))
            .unwrap()
            .is_some(),
        "valid uncompressed GPKG must succeed native prepare_binpkg after fd rewind"
    );
    rt.block_on(ok_provider.merge_binpkg(&ok_task)).unwrap();
    assert_eq!(
        fs::read_to_string(dir.join("root/usr/share/ok.txt")).unwrap(),
        "native-rewind-ok\n"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn package_env_symlinked_portage_tmpdir_and_portage_subdir_succeed_in_native_merge_hook() {
    let dir = mk_tmp("pkgenv-sym-tmpdir");
    let root = dir.join("root");
    let global_tmp = dir.join("global-tmp");
    let real_fast = dir.join("mnt-nvme/fast");
    let tmpfs_portage = dir.join("mnt-tmpfs/portage");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&global_tmp).unwrap();
    fs::create_dir_all(real_fast.join("tmp")).unwrap();
    fs::create_dir_all(tmpfs_portage.join("app-misc/fastpkg-1.0/image/usr/bin")).unwrap();
    fs::create_dir_all(tmpfs_portage.join("app-misc/fastpkg-1.0/build-info")).unwrap();

    let fast_link = dir.join("fast");
    std::os::unix::fs::symlink(&real_fast, &fast_link).unwrap();
    std::os::unix::fs::symlink(&tmpfs_portage, real_fast.join("tmp/portage")).unwrap();

    let pkg_tmpdir = fast_link.join("tmp");
    let build_dir = pkg_tmpdir.join("portage/app-misc/fastpkg-1.0");
    let real_bdir = tmpfs_portage.join("app-misc/fastpkg-1.0");
    fs::write(real_bdir.join("image/usr/bin/fastbin"), b"ok\n").unwrap();
    fs::write(real_bdir.join("build-info/CATEGORY"), "app-misc\n").unwrap();
    fs::write(real_bdir.join("build-info/PF"), "fastpkg-1.0\n").unwrap();
    fs::write(real_bdir.join("build-info/SLOT"), "0\n").unwrap();
    fs::write(real_bdir.join("build-info/EAPI"), "8\n").unwrap();
    fs::write(real_bdir.join("build-info/DEFINED_PHASES"), "postinst\n").unwrap();
    {
        use std::io::Write;
        let mut enc = bzip2::write::BzEncoder::new(Vec::new(), bzip2::Compression::fast());
        enc.write_all(b"export PKGENV_TMPDIR_OK=1\n").unwrap();
        fs::write(
            real_bdir.join("build-info/environment.bz2"),
            enc.finish().unwrap(),
        )
        .unwrap();
    }

    let fake_py = dir.join("fake-py.sh");
    let rpc_log = dir.join("rpc.jsonl");
    fs::write(
        &fake_py,
        format!(
            "#!/bin/sh\n\
             while IFS= read -r line; do\n\
               printf '%s\\n' \"$line\" >> \"{}\"\n\
               case \"$line\" in\n\
                 *'\"cmd\":\"quit\"'*) printf '{{\"ok\":true,\"notices\":[]}}\\n'; exit 0 ;;\n\
                 *) printf '{{\"ok\":true,\"notices\":[]}}\\n' ;;\n\
               esac\n\
             done\n",
            rpc_log.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_py, Permissions::from_mode(0o755)).unwrap();

    let mut pcfg = PortageConfig {
        config_root: root.clone(),
        root: root.clone(),
        ..PortageConfig::default()
    };
    pcfg.features.insert("noclean".into());
    pcfg.vars.insert(
        "PORTAGE_TMPDIR".into(),
        global_tmp.to_string_lossy().into_owned(),
    );
    pcfg.user_package_env
        .push(("app-misc/fastpkg".into(), vec!["fast.conf".into()]));
    pcfg.env_files.insert(
        "fast.conf".into(),
        BTreeMap::from([(
            "PORTAGE_TMPDIR".into(),
            pkg_tmpdir.to_string_lossy().into_owned(),
        )]),
    );

    let mut provider = NativeMergeProvider::from_config(&pcfg, None);
    provider.portage_daemon = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: fake_py,
        config_root: root.clone(),
        root: root.clone(),
        portage_tmpdir: Some(global_tmp),
        ..PortageMergeConfig::default()
    });

    let staged = StagedBuild {
        cpv: "app-misc/fastpkg-1.0".into(),
        slot: "0".into(),
        ebuild_path: real_bdir.join("build-info/fastpkg-1.0.ebuild"),
        build_dir: Some(build_dir),
        image_dir: Some(pkg_tmpdir.join("portage/app-misc/fastpkg-1.0/image")),
        log_path: None,
        elapsed_ms: 1,
    };

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(provider.merge_ebuild(&staged)).unwrap();
    assert!(root.join("usr/bin/fastbin").is_file());
    assert_eq!(
        fs::read_to_string(real_bdir.join("temp/environment")).unwrap(),
        "export PKGENV_TMPDIR_OK=1\n"
    );

    let log_text = fs::read_to_string(&rpc_log).unwrap();
    assert!(
        log_text.contains("\"cmd\":\"run-phase\"") && log_text.contains("\"phase\":\"postinst\""),
        "expected postinst run-phase RPC:\n{log_text}"
    );
    assert!(
        !log_text.contains("\"portage_tmpdir\""),
        "portage_tmpdir must be stripped before wire RPC:\n{log_text}"
    );

    let _ = fs::remove_dir_all(&dir);
}
