use super::*;
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::{AtomicU64, Ordering};

fn mk_tmp(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "mortis-pmerge-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn embedded_merge_helper_has_daemon_cleanup_elog_signal_and_binpkg_guards() {
    assert!(MERGE_HELPER_PY.contains("def _cmd_merge_ebuild"));
    assert!(MERGE_HELPER_PY.contains("def _cmd_merge_binpkg"));
    assert!(MERGE_HELPER_PY.contains("def _cmd_unmerge"));
    assert!(MERGE_HELPER_PY.contains("def _cmd_finalize_wave"));
    assert!(MERGE_HELPER_PY.contains("def _cmd_run_phase"));
    assert!(MERGE_HELPER_PY.contains("def _cmd_elog_process"));
    assert!(MERGE_HELPER_PY.contains("def _setup_posixish_locale"));
    assert!(MERGE_HELPER_PY.contains("split_LC_ALL"));
    assert!(MERGE_HELPER_PY.contains("def _reload_portage_settings"));
    assert!(MERGE_HELPER_PY.contains("def _clear_vardb_cache"));
    assert!(MERGE_HELPER_PY.contains("def _drain_orphaned_elogs"));
    assert!(MERGE_HELPER_PY.contains("def _restore_initial_portdir_overlay"));
    assert!(MERGE_HELPER_PY.contains("def _sanitize_sysroot"));
    assert!(MERGE_HELPER_PY.contains("\"run-phase\": _cmd_run_phase"));
    assert!(MERGE_HELPER_PY.contains("\"elog-process\": _cmd_elog_process"));
    assert!(MERGE_HELPER_PY.contains("os.dup(0)"));
    assert!(MERGE_HELPER_PY.contains("os.devnull"));
    assert!(MERGE_HELPER_PY.contains("def _sanitize_json_value"));
    assert!(MERGE_HELPER_PY.contains("BrokenPipeError"));
    assert!(MERGE_HELPER_PY.contains("def _rmtree_force"));
    assert!(MERGE_HELPER_PY.contains("_METADATA_FILE_FIELDS"));
    assert!(MERGE_HELPER_PY.contains("_read_metadata_file"));
    assert!(MERGE_HELPER_PY.contains("def _run_daemon"));
    assert!(MERGE_HELPER_PY.contains("if cmd == \"daemon\":"));
    assert!(MERGE_HELPER_PY.contains("if cmd == \"quit\":"));
    assert!(MERGE_HELPER_PY.contains("_bintree_populated"));
    assert!(MERGE_HELPER_PY.contains("portage.merge("));
    assert!(MERGE_HELPER_PY.contains("portage.unmerge("));
    assert!(MERGE_HELPER_PY.contains("portage.env_update("));
    assert!(MERGE_HELPER_PY.contains("signal.SIG_IGN"));
    assert!(MERGE_HELPER_PY.contains("portage.elog.elog_process"));
    assert!(MERGE_HELPER_PY.contains("\"noclean\" not in settings.features"));
    assert!(MERGE_HELPER_PY.contains("bintree.populate()"));
    assert!(MERGE_HELPER_PY.contains("allocated_pkg_path=pkg_path"));
    assert!(MERGE_HELPER_PY.contains("verify_signature"));
    assert!(MERGE_HELPER_PY.contains("tempfile.mkdtemp"));
    assert!(MERGE_HELPER_PY.contains("\"mortis-phase\""));
    assert!(MERGE_HELPER_PY.contains("_rmtree_force(tmp_build_dir"));
    assert!(!MERGE_HELPER_PY.contains("emerge @preserved-rebuild"));
    assert!(!MERGE_HELPER_PY.contains("def _find_cfg_updates"));
    assert!(!MERGE_HELPER_PY.contains("def _resolve_in_root"));
    assert!(!MERGE_HELPER_PY.contains("display_preserved_libs"));
    assert!(!MERGE_HELPER_PY.contains("_plib_registry"));
    assert!(!MERGE_HELPER_PY.contains("_CONSOLIDATED_VDB_FIELDS"));
    assert!(MERGE_HELPER_PY.contains("\"elogs\""));
    assert!(MERGE_HELPER_PY.contains("\"config_protect\""));
    assert!(MERGE_HELPER_PY.contains("\"config_protect_mask\""));
}

#[test]
fn resolve_system_python_skips_virtual_env_and_empty_path_and_prefers_system() {
    let tmp = mk_tmp("syspy");
    let venv = tmp.join("venv");
    let venv_bin = venv.join("bin");
    let sys_dir = tmp.join("sysbin");
    let missing_default = tmp.join("missing/usr/bin/python3");
    let present_default = tmp.join("usr/bin/python3");
    fs::create_dir_all(&venv_bin).unwrap();
    fs::create_dir_all(&sys_dir).unwrap();
    fs::create_dir_all(present_default.parent().unwrap()).unwrap();

    for p in [
        venv_bin.join("python3"),
        sys_dir.join("python3"),
        present_default.clone(),
    ] {
        fs::write(&p, b"#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&p, Permissions::from_mode(0o755)).unwrap();
    }

    let path_env = format!(":{}:{}", venv_bin.display(), sys_dir.display());
    // Active VIRTUAL_ENV/bin and leading empty PATH entry must be skipped.
    assert_eq!(
        resolve_system_python_with(
            "",
            Some(OsStr::new(&path_env)),
            Some(venv.as_os_str()),
            &missing_default,
        ),
        sys_dir.join("python3")
    );
    // Present system `/usr/bin/python3` takes precedence over PATH.
    assert_eq!(
        resolve_system_python_with(
            "",
            Some(OsStr::new(&path_env)),
            Some(venv.as_os_str()),
            &present_default,
        ),
        present_default
    );
    let _ = fs::remove_dir_all(&tmp);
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
fn scrub_portage_subprocess_env_removes_shell_sandbox_make_and_python_vars() {
    use std::collections::BTreeMap;

    use mortis_store::sys::env_scrub::{ScrubProfile, scrub_command_env};

    let mut cmd = tokio::process::Command::new("/bin/true");
    cmd.env("PYTHONSAFEPATH", "1");
    scrub_command_env(cmd.as_std_mut(), ScrubProfile::PortageSubprocess);
    let envs: BTreeMap<String, Option<String>> = cmd
        .as_std()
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
        "PYTHONHOME",
        "PYTHONUSERBASE",
        "PYTHONSAFEPATH",
        "EPYTHON",
        "SANDBOX_ACTIVE",
        "SANDBOX_ON",
        "PORTAGE_QUIET",
        "EBUILD_DEFAULT_OPTS",
        "BASH_ENV",
        "ENV",
        "IFS",
        "CDPATH",
        "SHELLOPTS",
        "BASHOPTS",
        "MAKEFLAGS",
        "GNUMAKEFLAGS",
        "MFLAGS",
    ] {
        assert_eq!(
            envs.get(expected),
            Some(&None),
            "ScrubProfile::PortageSubprocess must remove {expected}"
        );
    }
    assert_eq!(envs.get("PYTHONNOUSERSITE"), Some(&Some("1".into())));
    assert!(
        !envs.contains_key("PYTHONDONTWRITEBYTECODE"),
        "ScrubProfile::PortageSubprocess must not force PYTHONDONTWRITEBYTECODE"
    );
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
