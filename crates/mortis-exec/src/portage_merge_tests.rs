use std::process::Command as StdCommand;
use std::sync::atomic::{AtomicU64, Ordering};

use super::*;

fn unit_tmp(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "mortis-pm-unit-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn embedded_helpers_enforce_split_protocol_early_exit_guard_and_symlink_binfo() {
    // Behavioral & AST verification of BOTH embedded Python helpers without
    // requiring `portage` to be installed on the test host.
    let probe = r#"
import ast, io, json, os, subprocess, sys, tempfile, types

helper_src, fallback_src = sys.argv[1], sys.argv[2]

def check_ast(src, label):
    tree = ast.parse(src, filename=label)
    imported = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    for forbidden_mod in ("bz2", "tempfile"):
        assert forbidden_mod not in imported, f"{label} must not import {forbidden_mod}"

check_ast(helper_src, "merge_helper.py")
check_ast(fallback_src, "portage_merge_fallback.py")

# Load both modules into isolated namespaces and verify dispatch command splits.
helper_ns, fallback_ns = {}, {}
exec(compile(helper_src, "merge_helper.py", "exec"), helper_ns)
exec(compile(fallback_src, "portage_merge_fallback.py", "exec"), fallback_ns)

assert set(helper_ns["_HANDLERS"].keys()) == {"run-phase", "elog-process", "env-update"}
assert set(fallback_ns["_HANDLERS"].keys()) == {
    "merge-ebuild",
    "merge-binpkg",
    "unmerge",
    "finalize-wave",
}

# Both combined helpers must share `_emit()` calling `_flush_logs()` before emitting JSON.
for label, ns in (("merge_helper.py", helper_ns), ("portage_merge_fallback.py", fallback_ns)):
    flushes = []
    class _SpyStream:
        def __init__(self, tag):
            self.tag = tag
        def flush(self):
            flushes.append(self.tag)
    orig_out, orig_err = sys.stdout, sys.stderr
    try:
        sys.stdout, sys.stderr = _SpyStream("stdout"), _SpyStream("stderr")
        buf = io.StringIO()
        ns["_emit"](buf, {"ok": True, "notices": []})
    finally:
        sys.stdout, sys.stderr = orig_out, orig_err
    assert flushes == ["stdout", "stderr"], f"{label} _emit must flush stdout+stderr: {flushes}"
    assert json.loads(buf.getvalue()) == {"ok": True, "notices": []}

# Fallback reset hook clears cached bintree population state on root/overlay switches.
fallback_ns["_bintree_populated"] = True
fallback_ns["_on_portage_reset"]()
assert fallback_ns["_bintree_populated"] is False

# Guarded event-loop shutdown must NOT trigger reverse `portage` imports when
# `portage.util._eventloop.global_event_loop` is absent from `sys.modules`.
class _BlockPortageImport:
    def find_spec(self, fullname, path, target=None):
        if fullname == "portage" or fullname.startswith("portage."):
            raise AssertionError(f"unexpected reverse import: {fullname}")
        return None

sys.meta_path.insert(0, _BlockPortageImport())
try:
    sys.modules.pop("portage.util._eventloop.global_event_loop", None)
    helper_ns["_close_event_loop"]()
    fallback_ns["_close_event_loop"]()
finally:
    sys.meta_path.pop(0)

# Early-exit (missing command) on BOTH scripts emits valid JSON error, exits 2,
# and produces empty stderr (no reverse-import traceback on finally).
for label, src in (("merge_helper.py", helper_src), ("portage_merge_fallback.py", fallback_src)):
    proc = subprocess.run(
        [sys.executable, "-I", "-B", "-X", "utf8", "-c", src],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 2, f"{label} rc={proc.returncode} stderr={proc.stderr}"
    payload = json.loads(proc.stdout.strip())
    assert payload["ok"] is False and "missing command" in payload["error"], payload
    assert proc.stderr == "", f"{label} unexpected stderr on early exit: {proc.stderr}"

# Verify merge_helper._cmd_run_phase ignores symlinked build-info and falls back to vdb_dir.
td = tempfile.mkdtemp(prefix="mortis-binfo-sym-")
try:
    bdir = os.path.join(td, "bdir")
    os.makedirs(bdir)
    evil = os.path.join(td, "evil-binfo")
    os.makedirs(evil)
    with open(os.path.join(evil, "demo-1.0.ebuild"), "w") as fh:
        fh.write("EVIL\n")
    os.symlink(evil, os.path.join(bdir, "build-info"))

    fake_portage = types.ModuleType("portage")
    fake_portage.catsplit = lambda cpv: tuple(cpv.split("/", 1))
    fake_portage.elog = types.ModuleType("portage.elog")
    fake_sched_mod = types.ModuleType("portage.util._async.SchedulerInterface")
    fake_sched_mod.SchedulerInterface = object
    fake_loop_mod = types.ModuleType("portage.util._eventloop.global_event_loop")
    fake_loop_mod.global_event_loop = lambda: None
    fake_phase_mod = types.ModuleType("_emerge.EbuildPhase")
    fake_phase_mod.EbuildPhase = object

    saved = {}
    injected = {
        "portage": fake_portage,
        "portage.elog": fake_portage.elog,
        "portage.util._async.SchedulerInterface": fake_sched_mod,
        "portage.util._eventloop.global_event_loop": fake_loop_mod,
        "_emerge.EbuildPhase": fake_phase_mod,
    }
    for k, v in injected.items():
        saved[k] = sys.modules.get(k)
        sys.modules[k] = v
    try:
        ok, notices, err = helper_ns["_cmd_run_phase"](
            fake_portage,
            {"phase": "postinst", "cpv": "app-misc/demo-1.0", "build_dir": bdir},
        )
        assert not ok and "ebuild does not exist" in err, (ok, notices, err)

        ok2, _, err2 = helper_ns["_cmd_run_phase"](
            fake_portage,
            {"phase": "bogus", "cpv": "app-misc/demo-1.0", "build_dir": bdir},
        )
        assert not ok2 and "unsupported phase" in err2, (ok2, err2)
    finally:
        for k, prev in saved.items():
            if prev is None:
                sys.modules.pop(k, None)
            else:
                sys.modules[k] = prev
finally:
    import shutil
    shutil.rmtree(td, ignore_errors=True)

print("PROTOCOL_OK")
"#;

    let out = StdCommand::new("python3")
        .args([
            "-I",
            "-B",
            "-X",
            "utf8",
            "-c",
            probe,
            MERGE_HELPER_PY,
            PORTAGE_MERGE_FALLBACK_PY,
        ])
        .output()
        .expect("run python3 helper protocol check");
    assert!(
        out.status.success() && String::from_utf8_lossy(&out.stdout).contains("PROTOCOL_OK"),
        "embedded helper protocol check failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Minimal anti-bloat boundary: Rust-owned @world / CONFIG_PROTECT /
    // preserved-libs / environment.bz2 extraction must never creep back into Python.
    for forbidden in [
        "def _extract_phase_environment",
        "def _find_cfg_updates",
        "def _resolve_in_root",
        "display_preserved_libs",
        "_plib_registry",
        "emerge @preserved-rebuild",
    ] {
        assert!(
            !MERGE_HELPER_PY.contains(forbidden),
            "merge_helper.py must not reintroduce Rust-owned logic: {forbidden}"
        );
        assert!(
            !PORTAGE_MERGE_FALLBACK_PY.contains(forbidden),
            "portage_merge_fallback.py must not reintroduce Rust-owned logic: {forbidden}"
        );
    }
    for fallback_only in ["portage.merge(", "portage.unmerge(", "def _rmtree_force"] {
        assert!(
            !MERGE_HELPER_PY.contains(fallback_only),
            "slim merge_helper.py must not contain fallback-only symbol: {fallback_only}"
        );
    }

    // Shared RPC/fd-isolation/locale/elog preamble must live strictly in `merge_common.py`.
    let raw_helper = include_str!("merge_helper.py");
    let raw_fallback = include_str!("portage_merge_fallback.py");
    for shared_def in [
        "def _emit(",
        "def _flush_logs(",
        "def _setup_io(",
        "def _run_daemon(",
        "def _drain_elogs(",
        "def _setup_posixish_locale(",
        "def _sanitize_json_value(",
    ] {
        assert!(
            !raw_helper.contains(shared_def),
            "merge_helper.py must inherit {shared_def} from merge_common.py"
        );
        assert!(
            !raw_fallback.contains(shared_def),
            "portage_merge_fallback.py must inherit {shared_def} from merge_common.py"
        );
    }
}

#[test]
fn run_phase_rejects_invalid_phase_before_staging_and_config_wires_portage_tmpdir() {
    use std::os::unix::fs::PermissionsExt;

    // 1. PortageMergeConfig::from_config propagates PORTAGE_TMPDIR cleanly.
    let mut pcfg = PortageConfig::default();
    assert_eq!(PortageMergeConfig::from_config(&pcfg).portage_tmpdir, None);
    pcfg.vars
        .insert("PORTAGE_TMPDIR".into(), "/var/tmp/custom-portage".into());
    assert_eq!(
        PortageMergeConfig::from_config(&pcfg).portage_tmpdir,
        Some(PathBuf::from("/var/tmp/custom-portage"))
    );

    // 2. Invalid phase is rejected BEFORE creating any temp build dir or spawning Python.
    let dir = unit_tmp("invalid-phase");
    let ptmp = dir.join("ptmp");
    fs::create_dir_all(&ptmp).unwrap();
    let prov = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: PathBuf::from("/nonexistent/must-not-spawn"),
        config_root: dir.clone(),
        root: dir.clone(),
        portage_tmpdir: Some(ptmp.clone()),
        ..PortageMergeConfig::default()
    });
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let err = rt
        .block_on(prov.run_phase(
            serde_json::json!({
                "phase": "not-a-real-phase",
                "cpv": "app-misc/demo-1.0",
            }),
            "app-misc/demo-1.0",
        ))
        .unwrap_err();
    assert!(err.to_string().contains("unsupported phase"), "{err}");
    assert_eq!(
        fs::read_dir(&ptmp).unwrap().count(),
        0,
        "invalid phase must not create any staging dir under portage_tmpdir"
    );

    // 3. finalize_wave payloads omit unconsumed `merged`/`deselect` fields on the wire.
    let log_file = dir.join("wire.jsonl");
    let fake_py = dir.join("fake-py.sh");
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
            log_file.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_py, fs::Permissions::from_mode(0o755)).unwrap();

    let wire_prov = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: fake_py,
        config_root: dir.clone(),
        root: dir.join("missing-root"),
        portage_tmpdir: Some(ptmp),
        ..PortageMergeConfig::default()
    });
    // 2b. Per-package symlinked `portage_tmpdir` payload override succeeds and is stripped from wire JSON.
    let real_fast = dir.join("real-fast");
    fs::create_dir_all(real_fast.join("tmp/portage/app-misc/pkg-1.0")).unwrap();
    let fast_link = dir.join("fast");
    std::os::unix::fs::symlink(&real_fast, &fast_link).unwrap();
    let pkg_tmpdir = fast_link.join("tmp");
    let pkg_bdir = pkg_tmpdir.join("portage/app-misc/pkg-1.0");
    rt.block_on(wire_prov.run_phase(
        serde_json::json!({
            "phase": "postinst",
            "cpv": "app-misc/pkg-1.0",
            "build_dir": pkg_bdir,
            "portage_tmpdir": pkg_tmpdir,
        }),
        "app-misc/pkg-1.0",
    ))
    .unwrap();
    assert!(real_fast.join("tmp/portage/app-misc/pkg-1.0/temp").is_dir());

    let merged = [MergedSummary {
        cpv: "app-misc/demo-1.0".into(),
        slot: "0".into(),
        record_world: true,
        world_atom: Some("app-misc/demo".into()),
    }];
    let deselect = vec!["app-misc/old".to_owned()];
    rt.block_on(wire_prov.finalize_wave_daemon_only(&merged, &deselect))
        .unwrap();
    rt.block_on(wire_prov.finalize_wave(&merged, &deselect))
        .unwrap();
    let all_reqs: Vec<serde_json::Value> = fs::read_to_string(&log_file)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let phase_req = all_reqs
        .iter()
        .find(|v| v["cmd"].as_str() == Some("run-phase"))
        .expect("run-phase wire request");
    assert!(
        phase_req.get("portage_tmpdir").is_none(),
        "run-phase wire payload must strip Rust-only portage_tmpdir: {phase_req}"
    );
    let reqs: Vec<&serde_json::Value> = all_reqs
        .iter()
        .filter(|v| matches!(v["cmd"].as_str(), Some("env-update" | "finalize-wave")))
        .collect();
    assert_eq!(reqs.len(), 2, "reqs={reqs:?}");
    for req in reqs {
        assert!(
            req.get("merged").is_none() && req.get("deselect").is_none(),
            "finalize payload must not send unconsumed merged/deselect fields: {req}"
        );
    }

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn parse_helper_response_reads_structured_world_arrays_without_parsing_notices() {
    let payload = serde_json::json!({
        "ok": true,
        "notices": [],
        "world_notices": [
            "recorded app-misc/from-notice-only in @world",
            "deselected app-misc/from-notice-only from @world"
        ],
        "recorded_world": [
            "app-misc/existing",
            "dev-lang/python:3.13",
            "app-misc/existing",
            "   "
        ],
        "deselected_world": [
            "app-misc/removed",
            "",
            "app-misc/removed"
        ]
    });
    let resp = parse_helper_response(&payload);
    assert_eq!(
        resp.recorded_world,
        vec!["app-misc/existing", "dev-lang/python:3.13"]
    );
    assert_eq!(resp.deselected_world, vec!["app-misc/removed"]);

    // Missing structured arrays must yield empty vectors, never regex-fallback to notices.
    let legacy = serde_json::json!({
        "ok": true,
        "world_notices": [
            "recorded app-misc/should-not-be-parsed in @world",
            "deselected app-misc/should-not-be-parsed from @world"
        ]
    });
    let legacy_resp = parse_helper_response(&legacy);
    assert!(legacy_resp.recorded_world.is_empty());
    assert!(legacy_resp.deselected_world.is_empty());
}

#[test]
fn merge_worker_build_command_wires_scrub_profile_root_env_and_both_scripts() {
    use std::ffi::OsStr;

    for (script, expected_src) in [
        (HelperScript::NativeBridge, MERGE_HELPER_PY),
        (HelperScript::PortageFallback, PORTAGE_MERGE_FALLBACK_PY),
    ] {
        let cmd = MergeWorker::build_command(&PortageMergeConfig::default(), script);
        let std_cmd = cmd.as_std();
        let args: Vec<&OsStr> = std_cmd.get_args().collect();
        assert_eq!(
            &args[..5],
            &[
                OsStr::new("-I"),
                OsStr::new("-B"),
                OsStr::new("-X"),
                OsStr::new("utf8"),
                OsStr::new("-c"),
            ]
        );
        assert_eq!(args[5], OsStr::new(expected_src));
        assert_eq!(args[6], OsStr::new("daemon"));
        assert_eq!(std_cmd.get_current_dir(), Some(Path::new("/")));
        let envs: BTreeMap<String, Option<String>> = std_cmd
            .get_envs()
            .map(|(k, v)| {
                (
                    k.to_string_lossy().into_owned(),
                    v.map(|s| s.to_string_lossy().into_owned()),
                )
            })
            .collect();
        for expected in [
            "PYTHONPATH",
            "PYTHONSAFEPATH",
            "SANDBOX_ACTIVE",
            "BASH_ENV",
            "MAKEFLAGS",
        ] {
            assert_eq!(
                envs.get(expected),
                Some(&None),
                "MergeWorker({script:?}) must scrub {expected}"
            );
        }
        assert_eq!(envs.get("PYTHONNOUSERSITE"), Some(&Some("1".into())));
        assert!(!envs.contains_key("PYTHONDONTWRITEBYTECODE"));
        assert_eq!(envs.get("PORTAGE_CONFIGROOT"), Some(&Some("/".into())));
        assert_eq!(envs.get("ROOT"), Some(&Some("/".into())));
        assert_eq!(envs.get("SYSROOT"), Some(&Some("/".into())));
        assert_eq!(envs.get("EPREFIX"), Some(&Some(String::new())));
    }

    let cross_cmd = MergeWorker::build_command(
        &PortageMergeConfig {
            config_root: PathBuf::from("/mnt/cfg"),
            root: PathBuf::from("/mnt/sys"),
            eprefix: "/opt/gentoo".into(),
            ..PortageMergeConfig::default()
        },
        HelperScript::NativeBridge,
    );
    let cross_envs: BTreeMap<String, Option<String>> = cross_cmd
        .as_std()
        .get_envs()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.map(|s| s.to_string_lossy().into_owned()),
            )
        })
        .collect();
    assert_eq!(cross_envs.get("ROOT"), Some(&Some("/mnt/sys".into())));
    assert_eq!(cross_envs.get("EPREFIX"), Some(&Some("/opt/gentoo".into())));
    assert!(!cross_envs.contains_key("SYSROOT"));
}

#[test]
fn format_crash_error_reports_sigkill_signal_number_clearly() {
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;

    let sigkill_status = ExitStatus::from_raw(libc::SIGKILL);
    let err = format_crash_error(
        "merge-ebuild",
        "app-misc/foo-1.0",
        Some(sigkill_status),
        "oom line",
        None,
    )
    .to_string();
    assert!(err.contains("signal 9") && err.contains("SIGKILL"), "{err}");
    assert!(err.contains("oom line"), "{err}");
}
