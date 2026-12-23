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
    BinpkgMergeTask, ExecError, MergeProvider, PortageMergeConfig, PortageMergeProvider,
    StagedBuild,
};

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
    let fin_notices = runtime.block_on(provider.finalize_wave(&[])).unwrap();

    let parse_pid_pgid = |note: &str| -> (String, String) {
        let mut parts = note.split_whitespace();
        let pid = parts.next().unwrap().strip_prefix("pid=").unwrap().into();
        let pgid = parts.next().unwrap().strip_prefix("pgid=").unwrap().into();
        (pid, pgid)
    };
    let (pid1, pgid1) = parse_pid_pgid(&out1.notices[0]);
    let (pid2, pgid2) = parse_pid_pgid(&out2.notices[0]);
    let (pid_fin, pgid_fin) = parse_pid_pgid(&fin_notices[0]);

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
    let next_notices = runtime.block_on(provider.finalize_wave(&[])).unwrap();
    let (pid_next, pgid_next) = parse_pid_pgid(&next_notices[0]);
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
    let notices = runtime.block_on(provider.finalize_wave(&[])).unwrap();
    assert_eq!(notices.len(), 1);
    assert!(notices[0].starts_with("respawned-pid="), "{notices:?}");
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
    let n2 = runtime.block_on(provider.finalize_wave(&[])).unwrap();
    assert_eq!(n1, n2, "run_phase and finalize_wave must share daemon PID");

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
