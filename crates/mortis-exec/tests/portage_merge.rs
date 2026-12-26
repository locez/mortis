//! Hermetic integration tests for [`PortageMergeProvider`]'s persistent
//! `merge_helper.py daemon` lifecycle: PID reuse, process-group isolation,
//! heavy stderr draining (>128 KiB without deadlock), and crash respawn.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use mortis_exec::{
    BinpkgMergeTask, ExecError, MergeProvider, MergedSummary, NativeMergeProvider,
    PortageMergeConfig, PortageMergeProvider, StagedBuild,
};
use mortis_merge::{MergeConfig, MergeFeatures};

use common::{rt, temp_dir};

fn write_exec_script(path: &Path, body: &str) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn persistent_daemon_reuses_same_pid_isolates_pgid_forwards_verify_and_quits() {
    let dir = temp_dir("merge-persist");
    let fake_py = dir.join("fake-py.sh");
    let log_file = dir.join("requests.jsonl");
    let script = format!(
        "#!/bin/sh\n\
         [ \"$3\" = \"daemon\" ] || exit 99\n\
         PGID=$(ps -o pgid= -p $$ | tr -d ' ')\n\
         while IFS= read -r line; do\n\
           printf '%s\\n' \"$line\" >> \"{}\"\n\
           case \"$line\" in\n\
             *'\"cmd\":\"quit\"'*) printf '{{\"ok\":true,\"notices\":[]}}\\n'; exit 0 ;;\n\
             *) printf '{{\"ok\":true,\"notices\":[\"pid=%s pgid=%s\"]}}\\n' \"$$\" \"$PGID\" ;;\n\
           esac\n\
         done\n",
        log_file.display()
    );
    write_exec_script(&fake_py, &script);

    let mut verify_map = BTreeMap::new();
    verify_map.insert("local-unsigned".to_owned(), Some(false));
    let provider = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: fake_py,
        config_root: dir.join("cfg"),
        root: dir.join("root"),
        binrepo_verify_signature: verify_map,
    });

    let runtime = rt();
    let out1 = runtime
        .block_on(provider.merge_binpkg(&BinpkgMergeTask {
            cpv: "app-misc/bin-1.0".into(),
            slot: "0".into(),
            pkg_path: dir.join("bin-1.0.gpkg.tar"),
            build_id: Some(1),
            repo: Some("local-unsigned".into()),
        }))
        .unwrap();
    let out2 = runtime
        .block_on(provider.merge_ebuild(&StagedBuild {
            cpv: "app-misc/src-1.0".into(),
            slot: "0".into(),
            ebuild_path: dir.join("src-1.0.ebuild"),
            image_dir: None,
            build_dir: None,
            log_path: None,
            elapsed_ms: 1,
        }))
        .unwrap();
    runtime
        .block_on(provider.unmerge("app-misc/old-0.1", "blocker"))
        .unwrap();
    let fin = runtime.block_on(provider.finalize_wave(&[], &[])).unwrap();

    let parse_pid_pgid = |note: &str| -> (String, String) {
        let mut parts = note.split_whitespace();
        let pid = parts.next().unwrap().strip_prefix("pid=").unwrap().into();
        let pgid = parts.next().unwrap().strip_prefix("pgid=").unwrap().into();
        (pid, pgid)
    };
    let (pid1, pgid1) = parse_pid_pgid(&out1.notices[0]);
    let (pid2, pgid2) = parse_pid_pgid(&out2.notices[0]);
    let (pid_fin, pgid_fin) = parse_pid_pgid(&fin.notices[0]);

    assert_eq!(
        pid1, pgid1,
        "merge daemon must run in its own process group"
    );
    assert_eq!(
        pid1, pid2,
        "sequential merges must reuse the same daemon PID"
    );
    assert_eq!(
        pid1, pid_fin,
        "finalize_wave must reuse the same daemon PID"
    );
    assert_eq!(pid2, pgid2);
    assert_eq!(pid_fin, pgid_fin);

    // After finalize_wave cleanly shuts down the daemon, a subsequent call spawns a new PID.
    let next_fin = runtime.block_on(provider.finalize_wave(&[], &[])).unwrap();
    let (pid_next, pgid_next) = parse_pid_pgid(&next_fin.notices[0]);
    assert_eq!(pid_next, pgid_next);
    assert_ne!(
        pid1, pid_next,
        "finalize_wave must shut down the old daemon so the next wave spawns fresh"
    );

    let lines: Vec<serde_json::Value> = fs::read_to_string(&log_file)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(
        lines.len(),
        7,
        "expected 4 ops + quit + fin + quit: {lines:?}"
    );
    assert_eq!(lines[0]["cmd"], "merge-binpkg");
    assert_eq!(lines[0]["verify_signature"], serde_json::Value::Bool(false));
    assert_eq!(lines[1]["cmd"], "merge-ebuild");
    assert_eq!(lines[2]["cmd"], "unmerge");
    assert_eq!(lines[3]["cmd"], "finalize-wave");
    assert_eq!(lines[4]["cmd"], "quit");
    assert_eq!(lines[5]["cmd"], "finalize-wave");
    assert_eq!(lines[6]["cmd"], "quit");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn heavy_stderr_above_128kib_does_not_deadlock_and_preserves_error_tail() {
    let dir = temp_dir("merge-stderr-flood");
    let fake_py = dir.join("fake-py.sh");
    // Emits ~200 KiB (3000 lines * ~68 bytes) to stderr before returning ok=false
    // without an explicit `error` field, exercising continuous drain + tailing.
    let script = "#!/bin/sh\n\
        while IFS= read -r line; do\n\
          case \"$line\" in\n\
            *'\"cmd\":\"quit\"'*) printf '{\"ok\":true,\"notices\":[]}\\n'; exit 0 ;;\n\
          esac\n\
          i=1\n\
          while [ $i -le 3000 ]; do\n\
            printf 'stderr-flood-padding-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx-line-%04d\\n' \"$i\" >&2\n\
            i=$((i + 1))\n\
          done\n\
          printf '{\"ok\":false,\"notices\":[]}\\n'\n\
        done\n";
    write_exec_script(&fake_py, script);

    let provider = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: fake_py,
        config_root: dir.join("cfg"),
        root: dir.join("root"),
        binrepo_verify_signature: BTreeMap::new(),
    });

    let err = rt()
        .block_on(async {
            tokio::time::timeout(
                Duration::from_secs(10),
                provider.unmerge("app-misc/noisy-1.0", "test"),
            )
            .await
            .expect("heavy stderr must not deadlock the merge daemon")
        })
        .unwrap_err();

    match err {
        ExecError::Merge { message, .. } => {
            assert!(
                message.contains("line-3000"),
                "missing last line: {message}"
            );
            assert!(
                message.contains("line-2961"),
                "missing 40th-from-end line: {message}"
            );
            assert!(
                !message.contains("line-0001"),
                "should retain only last 40 lines: {message}"
            );
        }
        other => panic!("expected Merge error, got {other:?}"),
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn crashed_worker_is_detected_and_subsequent_call_respawns_fresh_worker() {
    let dir = temp_dir("merge-crash-respawn");
    let fake_py = dir.join("fake-py.sh");
    let marker = dir.join("crashed-once");
    let script = format!(
        "#!/bin/sh\n\
         while IFS= read -r line; do\n\
           case \"$line\" in\n\
             *'\"cmd\":\"quit\"'*) printf '{{\"ok\":true,\"notices\":[]}}\\n'; exit 0 ;;\n\
           esac\n\
           if [ ! -f \"{}\" ]; then\n\
             touch \"{}\"\n\
             printf 'fatal-crash-diagnostic-line\\n' >&2\n\
             exit 42\n\
           fi\n\
           printf '{{\"ok\":true,\"notices\":[\"respawned-pid=%s\"]}}\\n' \"$$\"\n\
         done\n",
        marker.display(),
        marker.display()
    );
    write_exec_script(&fake_py, &script);

    let provider = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: fake_py,
        config_root: dir.join("cfg"),
        root: dir.join("root"),
        binrepo_verify_signature: BTreeMap::new(),
    });

    let runtime = rt();
    let err = runtime
        .block_on(provider.unmerge("app-misc/crash-1.0", "first"))
        .unwrap_err();
    match err {
        ExecError::Merge { message, .. } => {
            assert!(
                message.contains("42") && message.contains("fatal-crash-diagnostic-line"),
                "expected exit code 42 and stderr diagnostic: {message}"
            );
        }
        other => panic!("expected Merge error, got {other:?}"),
    }

    // Subsequent call must transparently spawn a fresh worker and succeed.
    let fin = runtime.block_on(provider.finalize_wave(&[], &[])).unwrap();
    assert_eq!(fin.notices.len(), 1);
    assert!(
        fin.notices[0].starts_with("respawned-pid="),
        "{:?}",
        fin.notices
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn run_phase_uses_warm_daemon_and_injects_roots() {
    let dir = temp_dir("merge-run-phase");
    let fake_py = dir.join("fake-py.sh");
    let log_file = dir.join("phase.jsonl");
    let script = format!(
        "#!/bin/sh\n\
         while IFS= read -r line; do\n\
           printf '%s\\n' \"$line\" >> \"{}\"\n\
           case \"$line\" in\n\
             *'\"cmd\":\"quit\"'*) printf '{{\"ok\":true,\"notices\":[]}}\\n'; exit 0 ;;\n\
             *) printf '{{\"ok\":true,\"notices\":[\"pid=%s\"]}}\\n' \"$$\" ;;\n\
           esac\n\
         done\n",
        log_file.display()
    );
    write_exec_script(&fake_py, &script);

    let cfg_root = dir.join("cfg");
    let target_root = dir.join("root");
    let provider = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: fake_py,
        config_root: cfg_root.clone(),
        root: target_root.clone(),
        binrepo_verify_signature: BTreeMap::new(),
    });

    let runtime = rt();
    let n1 = runtime
        .block_on(provider.run_phase(
            serde_json::json!({
                "phase": "postinst",
                "cpv": "app-misc/demo-1.0",
                "slot": "0",
                "merge_type": "binary",
            }),
            "app-misc/demo-1.0",
        ))
        .unwrap();
    let fin = runtime.block_on(provider.finalize_wave(&[], &[])).unwrap();
    assert_eq!(
        n1, fin.notices,
        "run_phase and finalize_wave must share daemon PID"
    );

    let lines: Vec<serde_json::Value> = fs::read_to_string(&log_file)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines[0]["cmd"], "run-phase");
    assert_eq!(lines[0]["phase"], "postinst");
    assert_eq!(lines[0]["config_root"], cfg_root.to_string_lossy().as_ref());
    assert_eq!(lines[0]["root"], target_root.to_string_lossy().as_ref());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn native_merge_source_postinst_handles_repo_and_vdb_ebuild_without_keyerror() {
    // Only executes on hosts with Portage installed (skips cleanly on Ubuntu CI).
    let has_portage = std::process::Command::new("python3")
        .args(["-c", "import portage"])
        .status()
        .is_ok_and(|s| s.success());
    if !has_portage {
        return;
    }

    let dir = temp_dir("native-src-postinst");
    let cfg_root = dir.join("cfg");
    let root = dir.join("root");
    let tmpdir = dir.join("tmp");
    let overlay = dir.join("overlay");
    fs::create_dir_all(cfg_root.join("etc/portage/make.profile")).unwrap();
    fs::create_dir_all(root.join("var/db/pkg")).unwrap();
    fs::create_dir_all(&tmpdir).unwrap();
    fs::create_dir_all(overlay.join("profiles")).unwrap();
    fs::create_dir_all(overlay.join("metadata")).unwrap();
    fs::write(
        cfg_root.join("etc/portage/make.profile/make.defaults"),
        "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\n",
    )
    .unwrap();
    fs::write(cfg_root.join("etc/portage/make.profile/eapi"), "8\n").unwrap();
    fs::write(
        cfg_root.join("etc/portage/make.conf"),
        format!(
            "PORTAGE_TMPDIR=\"{}\"\n\
             DISTDIR=\"{}\"\n\
             PKGDIR=\"{}\"\n\
             FEATURES=\"-sandbox -usersandbox -userpriv -fakeroot -ipc-sandbox -network-sandbox -pid-sandbox -mount-sandbox\"\n",
            tmpdir.display(),
            dir.join("dist").display(),
            dir.join("pkgs").display()
        ),
    )
    .unwrap();
    fs::write(
        cfg_root.join("etc/portage/repos.conf"),
        format!(
            "[DEFAULT]\nmain-repo = gentoo\n\n\
             [gentoo]\nlocation = {}\n",
            dir.join("main-repo").display()
        ),
    )
    .unwrap();
    fs::create_dir_all(dir.join("main-repo/profiles")).unwrap();
    fs::create_dir_all(dir.join("main-repo/metadata")).unwrap();
    fs::write(dir.join("main-repo/profiles/repo_name"), "gentoo\n").unwrap();
    fs::write(dir.join("main-repo/profiles/categories"), "app-misc\n").unwrap();
    fs::write(
        dir.join("main-repo/metadata/layout.conf"),
        "masters =\nthin-manifests = true\n",
    )
    .unwrap();
    fs::write(overlay.join("profiles/repo_name"), "mortis-test-overlay\n").unwrap();
    fs::write(overlay.join("profiles/categories"), "app-misc\n").unwrap();
    fs::write(
        overlay.join("metadata/layout.conf"),
        "masters = gentoo\nthin-manifests = true\n",
    )
    .unwrap();

    let ebuild_src = |tag: &str| {
        format!(
            "EAPI=8\n\
             DESCRIPTION=\"mortis source hook regression\"\n\
             SLOT=\"0\"\n\
             KEYWORDS=\"amd64 arm64\"\n\
             pkg_preinst() {{\n\
                 printf '%s\\n' \"preinst-{tag}\" > \"${{ROOT}}/preinst-{tag}.ran\" || die\n\
             }}\n\
             pkg_postinst() {{\n\
                 printf '%s\\n' \"postinst-{tag}\" > \"${{ROOT}}/postinst-{tag}.ran\" || die\n\
             }}\n"
        )
    };

    let stage_source = |pf: &str, tag: &str| {
        let build_dir = tmpdir.join(format!("work-{tag}"));
        let image_dir = build_dir.join("image");
        let build_info = build_dir.join("build-info");
        fs::create_dir_all(image_dir.join("usr/bin")).unwrap();
        fs::create_dir_all(&build_info).unwrap();
        fs::write(image_dir.join("usr/bin/hooktest"), format!("{tag}\n")).unwrap();
        for (k, v) in [
            ("CATEGORY", "app-misc"),
            ("PF", pf),
            ("SLOT", "0"),
            ("EAPI", "8"),
            ("DEFINED_PHASES", "install preinst postinst"),
        ] {
            fs::write(build_info.join(k), format!("{v}\n")).unwrap();
        }
        fs::write(build_info.join(format!("{pf}.ebuild")), ebuild_src(tag)).unwrap();
        (build_dir, image_dir)
    };

    let merge_cfg = MergeConfig {
        root: root.clone(),
        eroot: root.clone(),
        config_root: cfg_root.clone(),
        vdb_dir: root.join("var/db/pkg"),
        tmpdir: tmpdir.clone(),
        config_protect: vec!["/etc".into()],
        config_protect_mask: Vec::new(),
        collision_ignore: Vec::new(),
        xattr_exclude: Vec::new(),
        install_mask: Vec::new(),
        has_user_bashrc: false,
        features: MergeFeatures::default(),
    };
    let daemon = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: PathBuf::from("python3"),
        config_root: cfg_root,
        root: root.clone(),
        binrepo_verify_signature: BTreeMap::new(),
    });
    let provider =
        NativeMergeProvider::new(merge_cfg, daemon.clone(), None, BTreeMap::new(), false);
    let runtime = rt();

    // Case 1: Custom overlay repo ebuild path -> registers overlay via _ensure_repo_in_portdb
    // and runs both pkg_preinst & pkg_postinst with 0 warnings / 0 KeyError.
    let repo_ebuild = overlay.join("app-misc/hooktest/hooktest-1.0.ebuild");
    fs::create_dir_all(repo_ebuild.parent().unwrap()).unwrap();
    fs::write(&repo_ebuild, ebuild_src("repo")).unwrap();
    let (b1, img1) = stage_source("hooktest-1.0", "repo");
    let out1 = runtime
        .block_on(provider.merge_ebuild(&StagedBuild {
            cpv: "app-misc/hooktest-1.0".into(),
            slot: "0".into(),
            ebuild_path: repo_ebuild,
            image_dir: Some(img1),
            build_dir: Some(b1),
            log_path: None,
            elapsed_ms: 1,
        }))
        .unwrap();
    assert!(
        out1.notices.is_empty(),
        "repo source merge must produce 0 postinst warnings: {:?}",
        out1.notices
    );
    assert_eq!(
        fs::read_to_string(root.join("preinst-repo.ran"))
            .unwrap()
            .trim(),
        "preinst-repo"
    );
    assert_eq!(
        fs::read_to_string(root.join("postinst-repo.ran"))
            .unwrap()
            .trim(),
        "postinst-repo"
    );

    // Case 2: Non-existent repo ebuild path -> falls back to build-info/VDB ebuild path
    // under `<root>/var/db/pkg/...` without raising `KeyError: '/var/db/pkg'`.
    let (b2, img2) = stage_source("hooktest-2.0", "vdb");
    let out2 = runtime
        .block_on(provider.merge_ebuild(&StagedBuild {
            cpv: "app-misc/hooktest-2.0".into(),
            slot: "0".into(),
            ebuild_path: dir.join("missing/app-misc/hooktest/hooktest-2.0.ebuild"),
            image_dir: Some(img2),
            build_dir: Some(b2),
            log_path: None,
            elapsed_ms: 1,
        }))
        .unwrap();
    assert!(
        out2.notices.is_empty(),
        "VDB-fallback source merge must produce 0 postinst warnings: {:?}",
        out2.notices
    );
    assert_eq!(
        fs::read_to_string(root.join("preinst-vdb.ran"))
            .unwrap()
            .trim(),
        "preinst-vdb"
    );
    assert_eq!(
        fs::read_to_string(root.join("postinst-vdb.ran"))
            .unwrap()
            .trim(),
        "postinst-vdb"
    );

    // Case 3: Direct run-phase(source, postinst) with explicit VDB ebuild_path
    // (`<root>/var/db/pkg/...`) must never raise `KeyError: '/var/db/pkg'`.
    fs::remove_file(root.join("postinst-vdb.ran")).unwrap();
    let vdb_dir = root.join("var/db/pkg/app-misc/hooktest-2.0");
    let vdb_ebuild = vdb_dir.join("hooktest-2.0.ebuild");
    let direct_notices = runtime
        .block_on(daemon.run_phase(
            serde_json::json!({
                "phase": "postinst",
                "cpv": "app-misc/hooktest-2.0",
                "slot": "0",
                "ebuild_path": vdb_ebuild,
                "vdb_dir": vdb_dir,
                "merge_type": "source",
            }),
            "app-misc/hooktest-2.0",
        ))
        .unwrap();
    assert!(
        direct_notices.is_empty(),
        "direct VDB source postinst must succeed cleanly: {direct_notices:?}"
    );
    assert_eq!(
        fs::read_to_string(root.join("postinst-vdb.ran"))
            .unwrap()
            .trim(),
        "postinst-vdb"
    );

    // Cleanly shut down the warm daemon before cleaning temp dir.
    let _ = runtime.block_on(provider.finalize_wave(&[], &[]));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn portage_merge_provider_parses_structured_finalize_payload() {
    use mortis_plan::{ElogEntry, PreservedLib};

    let dir = temp_dir("merge-structured-finalize");
    let fake_py = dir.join("fake-py.sh");
    let script = "#!/bin/sh\n\
        while IFS= read -r line; do\n\
          case \"$line\" in\n\
            *'\"cmd\":\"quit\"'*) printf '{\"ok\":true,\"notices\":[]}\\n'; exit 0 ;;\n\
            *) printf '{\"ok\":true,\"notices\":[\"ad-hoc\"],\"elogs\":[{\"cpv\":\"app-misc/foo-1.0\",\"messages\":[\"  * [LOG] hi\"]}],\"protected_files\":[\"/etc/._cfg0000_foo\"],\"preserved_libs\":[{\"cpv\":\"dev-libs/bar-1.0\",\"paths\":[\"/usr/lib64/libbar.so.1\"]}],\"world_notices\":[\"recorded app-misc/notice-only in @world\"],\"recorded_world\":[\"app-misc/foo\",\"dev-lang/python:3.13\",\"app-misc/foo\"],\"deselected_world\":[\"app-misc/old\",\"app-misc/old\"]}\\n' ;;\n\
          esac\n\
        done\n";
    write_exec_script(&fake_py, script);

    let provider = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: fake_py,
        config_root: dir.join("cfg"),
        root: dir.join("root"),
        binrepo_verify_signature: BTreeMap::new(),
    });
    let fin = rt().block_on(provider.finalize_wave(&[], &[])).unwrap();
    assert_eq!(
        fin.elogs,
        vec![ElogEntry {
            cpv: "app-misc/foo-1.0".into(),
            messages: vec!["  * [LOG] hi".into()],
        }]
    );
    assert_eq!(fin.protected_files, vec!["/etc/._cfg0000_foo"]);
    assert_eq!(
        fin.preserved_libs,
        vec![PreservedLib {
            cpv: "dev-libs/bar-1.0".into(),
            paths: vec!["/usr/lib64/libbar.so.1".into()],
        }]
    );
    assert_eq!(
        fin.world_notices,
        vec!["recorded app-misc/notice-only in @world"]
    );
    assert_eq!(
        fin.recorded_world,
        vec!["app-misc/foo", "dev-lang/python:3.13"]
    );
    assert_eq!(fin.deselected_world, vec!["app-misc/old"]);
    assert_eq!(fin.notices, vec!["ad-hoc"]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn real_portage_finalize_wave_populates_recorded_and_deselected_world() {
    let has_portage = std::process::Command::new("python3")
        .args(["-c", "import portage"])
        .status()
        .is_ok_and(|s| s.success());
    if !has_portage {
        return;
    }

    let dir = temp_dir("real-portage-world-fields");
    let cfg_root = dir.join("cfg");
    let root = dir.join("root");
    let tmpdir = dir.join("tmp");
    fs::create_dir_all(cfg_root.join("etc/portage/make.profile")).unwrap();
    fs::create_dir_all(root.join("var/db/pkg")).unwrap();
    fs::create_dir_all(root.join("var/lib/portage")).unwrap();
    fs::create_dir_all(&tmpdir).unwrap();
    fs::write(
        cfg_root.join("etc/portage/make.profile/make.defaults"),
        "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\n",
    )
    .unwrap();
    fs::write(cfg_root.join("etc/portage/make.profile/eapi"), "8\n").unwrap();
    fs::write(
        cfg_root.join("etc/portage/make.conf"),
        format!("PORTAGE_TMPDIR=\"{}\"\n", tmpdir.display()),
    )
    .unwrap();

    let world_file = root.join("var/lib/portage/world");
    fs::write(
        &world_file,
        "app-misc/already-present\napp-misc/to-remove\napp-misc/keep\n",
    )
    .unwrap();

    let portage_cfg = PortageMergeConfig {
        python_bin: PathBuf::from("python3"),
        config_root: cfg_root.clone(),
        root: root.clone(),
        binrepo_verify_signature: BTreeMap::new(),
    };
    let portage_provider = PortageMergeProvider::new(portage_cfg.clone());
    let native_provider = NativeMergeProvider::new(
        MergeConfig {
            root: root.clone(),
            eroot: root.clone(),
            config_root: cfg_root,
            vdb_dir: root.join("var/db/pkg"),
            tmpdir,
            config_protect: vec!["/etc".into()],
            config_protect_mask: Vec::new(),
            collision_ignore: Vec::new(),
            xattr_exclude: Vec::new(),
            install_mask: Vec::new(),
            has_user_bashrc: false,
            features: MergeFeatures::default(),
        },
        PortageMergeProvider::new(portage_cfg),
        None,
        BTreeMap::new(),
        false,
    );

    let runtime = rt();

    // 1. Recording includes BOTH already-present and newly added atoms, deduplicated
    //    in order, while skipping items with `record_world == false`.
    let rec = runtime
        .block_on(portage_provider.finalize_wave(
            &[
                MergedSummary {
                    cpv: "app-misc/already-present-1.0".into(),
                    slot: "0".into(),
                    record_world: true,
                    world_atom: Some("app-misc/already-present".into()),
                },
                MergedSummary {
                    cpv: "app-misc/newly-added-1.0".into(),
                    slot: "0".into(),
                    record_world: true,
                    world_atom: Some("app-misc/newly-added".into()),
                },
                MergedSummary {
                    cpv: "app-misc/newly-added-2.0".into(),
                    slot: "2".into(),
                    record_world: true,
                    world_atom: Some("app-misc/newly-added".into()),
                },
                MergedSummary {
                    cpv: "dev-lang/python-3.13.1".into(),
                    slot: "3.13".into(),
                    record_world: true,
                    world_atom: Some("dev-lang/python:3.13".into()),
                },
                MergedSummary {
                    cpv: "app-misc/fallback-cp-1.2.3".into(),
                    slot: "0".into(),
                    record_world: true,
                    world_atom: None,
                },
                MergedSummary {
                    cpv: "dev-libs/implicit-dep-1.0".into(),
                    slot: "0".into(),
                    record_world: false,
                    world_atom: None,
                },
            ],
            &[],
        ))
        .unwrap();
    assert_eq!(
        rec.recorded_world,
        vec![
            "app-misc/already-present",
            "app-misc/newly-added",
            "dev-lang/python:3.13",
            "app-misc/fallback-cp",
        ]
    );
    assert!(rec.deselected_world.is_empty());
    let world_after_rec: Vec<String> = fs::read_to_string(&world_file)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    for expected in [
        "app-misc/already-present",
        "app-misc/newly-added",
        "dev-lang/python:3.13",
        "app-misc/fallback-cp",
        "app-misc/to-remove",
        "app-misc/keep",
    ] {
        assert!(
            world_after_rec.iter().any(|l| l == expected),
            "missing {expected} in @world: {world_after_rec:?}"
        );
    }
    assert!(!world_after_rec.iter().any(|l| l == "dev-libs/implicit-dep"));

    // 2. NativeMergeProvider oneshot (`record_world == false`) produces empty `recorded_world`.
    let oneshot = runtime
        .block_on(native_provider.finalize_wave(
            &[MergedSummary {
                cpv: "app-misc/oneshot-pkg-1.0".into(),
                slot: "0".into(),
                record_world: false,
                world_atom: None,
            }],
            &[],
        ))
        .unwrap();
    assert!(oneshot.recorded_world.is_empty());
    assert!(oneshot.deselected_world.is_empty());

    // 3. NativeMergeProvider deselect removes ONLY atoms present on disk, deduplicated.
    let desel = runtime
        .block_on(native_provider.finalize_wave(
            &[],
            &[
                "app-misc/to-remove".into(),
                "app-misc/not-in-world".into(),
                "app-misc/to-remove".into(),
            ],
        ))
        .unwrap();
    assert!(desel.recorded_world.is_empty());
    assert_eq!(desel.deselected_world, vec!["app-misc/to-remove"]);
    let world_after_desel = fs::read_to_string(&world_file).unwrap();
    assert!(!world_after_desel.contains("app-misc/to-remove"));
    assert!(world_after_desel.contains("app-misc/keep"));

    // 4. Deselecting only absent atoms (e.g. orphan-only prune) yields empty `deselected_world`.
    let absent = runtime
        .block_on(portage_provider.finalize_wave(&[], &["app-misc/not-in-world".into()]))
        .unwrap();
    assert!(absent.deselected_world.is_empty());
    assert!(absent.world_notices.is_empty());

    let _ = fs::remove_dir_all(&dir);
}
