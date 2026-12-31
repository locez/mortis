use super::*;

#[test]
fn embedded_helpers_split_native_bridge_and_portage_fallback_cleanly() {
    // 1. Slim native bridge (`merge_helper.py`): ONLY `run-phase`, `elog-process`, `env-update`.
    for required in [
        "def _cmd_run_phase",
        "def _cmd_elog_process",
        "def _cmd_env_update",
        "\"run-phase\": _cmd_run_phase",
        "\"elog-process\": _cmd_elog_process",
        "\"env-update\": _cmd_env_update",
        "def _setup_posixish_locale",
        "split_LC_ALL",
        "def _reload_portage_settings",
        "def _clear_vardb_cache",
        "def _drain_orphaned_elogs",
        "def _restore_initial_portdir_overlay",
        "def _sanitize_sysroot",
        "PYTHONSAFEPATH",
        "os.dup(0)",
        "os.devnull",
        "def _sanitize_json_value",
        "BrokenPipeError",
        "_METADATA_FILE_FIELDS",
        "_read_metadata_file",
        "def _run_daemon",
        "== \"daemon\":",
        "if cmd == \"quit\":",
        "portage.env_update(",
        "signal.SIG_IGN",
        "portage.elog.elog_process",
        "\"elogs\"",
        "\"config_protect\"",
        "\"config_protect_mask\"",
    ] {
        assert!(
            MERGE_HELPER_PY.contains(required),
            "merge_helper.py missing required symbol/invariant: {required}"
        );
    }
    for forbidden in [
        "def _cmd_merge_ebuild",
        "def _cmd_merge_binpkg",
        "def _cmd_unmerge",
        "def _cmd_finalize_wave",
        "def _extract_phase_environment",
        "def _rmtree_force",
        "def _write_file_nofollow",
        "import bz2",
        "tempfile.mkdtemp",
        "_bintree_populated",
        "portage.merge(",
        "portage.unmerge(",
        "emerge @preserved-rebuild",
        "def _find_cfg_updates",
        "def _resolve_in_root",
        "display_preserved_libs",
        "_plib_registry",
        "_CONSOLIDATED_VDB_FIELDS",
    ] {
        assert!(
            !MERGE_HELPER_PY.contains(forbidden),
            "slim merge_helper.py must NOT contain {forbidden}"
        );
    }

    // 2. Cold-path fallback (`portage_merge_fallback.py`): `merge-ebuild`, `merge-binpkg`,
    //    `unmerge`, `finalize-wave` with full security & environment invariants and zero dead code.
    for required in [
        "def _cmd_merge_ebuild",
        "def _cmd_merge_binpkg",
        "def _cmd_unmerge",
        "def _cmd_finalize_wave",
        "def _setup_posixish_locale",
        "split_LC_ALL",
        "def _reload_portage_settings",
        "def _clear_vardb_cache",
        "def _drain_orphaned_elogs",
        "def _restore_initial_portdir_overlay",
        "def _sanitize_sysroot",
        "PYTHONSAFEPATH",
        "os.dup(0)",
        "os.devnull",
        "def _sanitize_json_value",
        "BrokenPipeError",
        "def _rmtree_force",
        "def _write_file_nofollow",
        "def _run_daemon",
        "if cmd == \"daemon\":",
        "if cmd == \"quit\":",
        "_bintree_populated",
        "portage.merge(",
        "portage.unmerge(",
        "portage.env_update(",
        "signal.SIG_IGN",
        "portage.elog.elog_process",
        "\"noclean\" not in settings.features",
        "bintree.populate()",
        "allocated_pkg_path=pkg_path",
        "verify_signature",
        "\"elogs\"",
        "\"config_protect\"",
        "\"config_protect_mask\"",
    ] {
        assert!(
            PORTAGE_MERGE_FALLBACK_PY.contains(required),
            "portage_merge_fallback.py missing required symbol/invariant: {required}"
        );
    }
    for forbidden in [
        "def _cmd_run_phase",
        "def _cmd_elog_process",
        "def _extract_phase_environment",
        "import bz2",
        "tempfile.mkdtemp",
        "emerge @preserved-rebuild",
        "def _find_cfg_updates",
        "def _resolve_in_root",
        "display_preserved_libs",
        "_plib_registry",
    ] {
        assert!(
            !PORTAGE_MERGE_FALLBACK_PY.contains(forbidden),
            "portage_merge_fallback.py must NOT contain dead code: {forbidden}"
        );
    }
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
