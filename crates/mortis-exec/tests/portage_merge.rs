//! Hermetic integration tests for [`PortageMergeProvider`]'s persistent
//! `merge_helper.py daemon` lifecycle: PID reuse, process-group isolation,
//! heavy stderr draining (>128 KiB without deadlock), and crash respawn.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::Duration;

use mortis_exec::{
    BinpkgMergeTask, ExecError, MergeProvider, MergedSummary, PortageMergeConfig,
    PortageMergeProvider, StagedBuild,
};

use common::{
    RealPortageEnv, has_python_portage, init_portage_repo, rt, temp_dir, write_build_info,
};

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
         [ \"$1\" = \"-I\" ] && [ \"$2\" = \"-B\" ] && [ \"$3\" = \"-X\" ] && [ \"$4\" = \"utf8\" ] && [ \"$5\" = \"-c\" ] && [ \"$7\" = \"daemon\" ] || exit 99\n\
         [ -z \"${{PYTHONSAFEPATH-}}\" ] || exit 98\n\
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
        eprefix: String::new(),
        binrepo_verify_signature: verify_map,
        portage_tmpdir: None,
    });

    let runtime = rt();
    let out1 = runtime
        .block_on(provider.merge_binpkg(&BinpkgMergeTask {
            cpv: "app-misc/bin-1.0".into(),
            slot: "0".into(),
            pkg_path: dir.join("bin-1.0.gpkg.tar"),
            build_id: Some(1),
            repo: Some("gentoo".into()),
            binhost: Some("local-unsigned".into()),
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
    assert_eq!(lines[0]["repo"], "gentoo");
    assert_eq!(lines[0]["binhost"], "local-unsigned");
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
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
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
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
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
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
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
    if !has_python_portage() {
        return;
    }

    let env = RealPortageEnv::new("native-src-postinst", "").with_main_repo();
    let root = &env.root;
    let overlay = env.dir.join("overlay");
    init_portage_repo(&overlay, "mortis-test-overlay", "gentoo");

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
        let build_dir = env.tmpdir.join(format!("work-{tag}"));
        let image_dir = build_dir.join("image");
        fs::create_dir_all(image_dir.join("usr/bin")).unwrap();
        fs::write(image_dir.join("usr/bin/hooktest"), format!("{tag}\n")).unwrap();
        write_build_info(
            &build_dir.join("build-info"),
            "app-misc",
            pf,
            "install preinst postinst",
            Some(&ebuild_src(tag)),
        );
        (build_dir, image_dir)
    };

    let daemon = env.portage_provider();
    let provider = env.native_provider_with(daemon.clone());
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
        .block_on(
            provider.merge_ebuild(&StagedBuild {
                cpv: "app-misc/hooktest-2.0".into(),
                slot: "0".into(),
                ebuild_path: env
                    .dir
                    .join("missing/app-misc/hooktest/hooktest-2.0.ebuild"),
                image_dir: Some(img2),
                build_dir: Some(b2),
                log_path: None,
                elapsed_ms: 1,
            }),
        )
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

    // Cleanly shut down the warm daemon before temp dir cleanup.
    let _ = runtime.block_on(provider.finalize_wave(&[], &[]));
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
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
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
    if !has_python_portage() {
        return;
    }

    let env = RealPortageEnv::new("real-portage-world-fields", "");
    fs::create_dir_all(env.root.join("var/lib/portage")).unwrap();

    let world_file = env.root.join("var/lib/portage/world");
    fs::write(
        &world_file,
        "app-misc/already-present\napp-misc/to-remove\napp-misc/keep\n",
    )
    .unwrap();

    let portage_provider = env.portage_provider();
    let native_provider = env.native_provider();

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
}

#[test]
fn portage_merge_provider_finalize_wave_regenerates_info_dir_unless_noinfo() {
    if !Path::new("/usr/bin/install-info").exists() {
        return;
    }

    let dir = temp_dir("portage-info-dir");
    let root = dir.join("root");
    let info_dir = root.join("usr/share/info");
    fs::create_dir_all(&info_dir).unwrap();
    fs::write(info_dir.join("demo.info"), common::gpkg::DEMO_INFO_FILE).unwrap();

    let mk_provider = |noinfo: bool, tag: &str| {
        let fake_py = dir.join(format!("fake-py-{tag}.sh"));
        let script = format!(
            "#!/bin/sh\n\
             while IFS= read -r line; do\n\
               case \"$line\" in\n\
                 *'\"cmd\":\"quit\"'*) printf '{{\"ok\":true,\"notices\":[]}}\\n'; exit 0 ;;\n\
                 *) printf '{{\"ok\":true,\"notices\":[],\"eroot\":\"{}\",\"noinfo\":{}}}\\n' ;;\n\
               esac\n\
             done\n",
            root.display(),
            noinfo
        );
        write_exec_script(&fake_py, &script);
        PortageMergeProvider::new(PortageMergeConfig {
            python_bin: fake_py,
            config_root: dir.join("cfg"),
            root: root.clone(),
            eprefix: String::new(),
            binrepo_verify_signature: BTreeMap::new(),
            portage_tmpdir: None,
        })
    };

    let merged = [MergedSummary {
        cpv: "app-misc/demo-1.0".into(),
        slot: "0".into(),
        record_world: false,
        world_atom: None,
    }];
    let runtime = rt();

    // 1. `noinfo: true` skips info dir regeneration.
    let p_noinfo = mk_provider(true, "noinfo");
    runtime
        .block_on(p_noinfo.finalize_wave(&merged, &[]))
        .unwrap();
    assert!(!info_dir.join("dir").exists());

    // 2. `noinfo: false` with non-empty merged wave generates `usr/share/info/dir`.
    let p_info = mk_provider(false, "info");
    runtime
        .block_on(p_info.finalize_wave(&merged, &[]))
        .unwrap();
    let content = fs::read_to_string(info_dir.join("dir")).unwrap();
    assert!(
        content.contains("* Demo: (demo)."),
        "expected regenerated info dir, got: {content}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn native_bridge_only_spawns_slim_helper_and_cold_path_spawns_fallback() {
    let dir = temp_dir("helper-script-routing");
    let script_log = dir.join("spawned-scripts.log");
    let fake_py = dir.join("fake-py.sh");
    // Classify argv[6] (`-c <script>`) by inspecting whether it contains `_cmd_merge_ebuild`.
    let wrapper = format!(
        "#!/bin/sh\n\
         case \"$6\" in\n\
           *\"def _cmd_merge_ebuild\"*) tag=\"fallback\" ;;\n\
           *\"def _cmd_run_phase\"*) tag=\"native\" ;;\n\
           *) tag=\"unknown\" ;;\n\
         esac\n\
         printf '%s\\n' \"$tag\" >> \"{}\"\n\
         while IFS= read -r line; do\n\
           case \"$line\" in\n\
             *'\"cmd\":\"quit\"'*) printf '{{\"ok\":true,\"notices\":[]}}\\n'; exit 0 ;;\n\
             *) printf '{{\"ok\":true,\"notices\":[\"%s\"]}}\\n' \"$tag\" ;;\n\
           esac\n\
         done\n",
        script_log.display()
    );
    write_exec_script(&fake_py, &wrapper);

    let provider = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: fake_py,
        config_root: dir.join("cfg"),
        root: dir.join("root"),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    });
    let runtime = rt();

    // 1. Native lifecycle phase + wave finalize uses ONLY the slim native bridge.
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
    let fin1 = runtime.block_on(provider.finalize_wave(&[], &[])).unwrap();
    assert_eq!(n1, vec!["native"]);
    assert_eq!(fin1.notices, vec!["native"]);

    // 2. Cold-path `--merge=portage` unmerge + wave finalize spawns ONLY the fallback script.
    let u1 = runtime
        .block_on(provider.unmerge("app-misc/old-1.0", "test"))
        .unwrap();
    let fin2 = runtime.block_on(provider.finalize_wave(&[], &[])).unwrap();
    assert_eq!(u1.notices, vec!["fallback"]);
    assert_eq!(fin2.notices, vec!["fallback"]);

    let spawned: Vec<String> = fs::read_to_string(&script_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert_eq!(spawned, vec!["native", "fallback"]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn native_bridge_finalize_does_not_duplicate_elogs_and_mixed_wave_shuts_down_both_workers() {
    let dir = temp_dir("mixed-wave-and-elog-dedup");
    let event_log = dir.join("events.log");
    let fake_py = dir.join("fake-py.sh");
    let wrapper = format!(
        "#!/bin/sh\n\
         case \"$6\" in\n\
           *\"def _cmd_merge_ebuild\"*) tag=\"fallback\" ;;\n\
           *\"def _cmd_run_phase\"*) tag=\"native\" ;;\n\
           *) tag=\"unknown\" ;;\n\
         esac\n\
         printf 'spawn:%s\\n' \"$tag\" >> \"{}\"\n\
         while IFS= read -r line; do\n\
           case \"$line\" in\n\
             *'\"cmd\":\"quit\"'*)\n\
               printf 'quit:%s\\n' \"$tag\" >> \"{}\"\n\
               printf '{{\"ok\":true,\"notices\":[]}}\\n'\n\
               exit 0 ;;\n\
             *'\"cmd\":\"env-update\"'*)\n\
               printf 'env-update:%s\\n' \"$tag\" >> \"{}\"\n\
               printf '{{\"ok\":true,\"notices\":[],\"elogs\":[{{\"cpv\":\"app-misc/demo-1.0\",\"messages\":[\"  * [LOG] hello once\"]}}]}}\\n' ;;\n\
             *)\n\
               printf 'rpc:%s\\n' \"$tag\" >> \"{}\"\n\
               printf '{{\"ok\":true,\"notices\":[\"%s\"]}}\\n' \"$tag\" ;;\n\
           esac\n\
         done\n",
        event_log.display(),
        event_log.display(),
        event_log.display(),
        event_log.display()
    );
    write_exec_script(&fake_py, &wrapper);

    let provider = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: fake_py,
        config_root: dir.join("cfg"),
        root: dir.join("root"),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    });
    let runtime = rt();

    // 1. Native-only wave finalize (`env-update` with `finalize: true`) must NOT
    //    duplicate `resp.elogs` returned during shutdown finalization.
    runtime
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
    let fin1 = runtime.block_on(provider.finalize_wave(&[], &[])).unwrap();
    assert_eq!(fin1.elogs.len(), 1, "elogs={:?}", fin1.elogs);
    assert_eq!(
        fin1.elogs[0].messages,
        vec!["  * [LOG] hello once"],
        "finalize env-update must not double-record resp.elogs"
    );

    // 2. Mixed wave: BOTH native bridge (`run_phase`) AND fallback (`unmerge`)
    //    are live simultaneously before `finalize_wave`. Finalization must send
    //    `quit` to the native bridge (`extra_to_shutdown`) AND to the fallback.
    fs::write(&event_log, "").unwrap();
    runtime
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
    runtime
        .block_on(provider.unmerge("app-misc/old-1.0", "test"))
        .unwrap();
    let fin2 = runtime.block_on(provider.finalize_wave(&[], &[])).unwrap();
    assert_eq!(fin2.notices, vec!["fallback"]);

    let events: Vec<String> = fs::read_to_string(&event_log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    assert!(
        events.iter().any(|e| e == "quit:native"),
        "expected extra native worker to receive quit in mixed wave: {events:?}"
    );
    assert!(
        events.iter().any(|e| e == "quit:fallback"),
        "expected fallback worker to receive quit in mixed wave: {events:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}
