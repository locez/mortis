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
    });
    let task = BinpkgMergeTask {
        cpv: "app-misc/demo-1.0".into(),
        slot: "0".into(),
        pkg_path: pkg,
        build_id: None,
        repo: Some("local".into()),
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
    let fake_py = dir.join("fake-py.sh");
    let script = "#!/bin/sh\n\
        while IFS= read -r line; do\n\
          case \"$line\" in\n\
            *'\"cmd\":\"quit\"'*) printf '{\"ok\":true,\"notices\":[]}\\n'; exit 0 ;;\n\
            *'\"record_world\":true'*) printf '{\"ok\":true,\"notices\":[],\"world_notices\":[\"recorded app-misc/ignored-notice in @world\"],\"recorded_world\":[\"app-misc/already\",\"app-misc/new\",\"app-misc/already\"],\"deselected_world\":[]}\\n' ;;\n\
            *'\"deselect\":[\"app-misc/rm\"'*) printf '{\"ok\":true,\"notices\":[],\"world_notices\":[\"deselected app-misc/rm from @world\"],\"recorded_world\":[],\"deselected_world\":[\"app-misc/rm\",\"app-misc/rm\"]}\\n' ;;\n\
            *) printf '{\"ok\":true,\"notices\":[],\"world_notices\":[],\"recorded_world\":[],\"deselected_world\":[]}\\n' ;;\n\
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
    });
    let provider = NativeMergeProvider::new(cfg, daemon, None, BTreeMap::new(), false);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // Daemon path (when daemon_started or touched_env_d is set) forwards structured fields.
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
        "app-misc/pure\n"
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
