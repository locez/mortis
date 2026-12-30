use super::*;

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
fn merge_worker_build_command_wires_scrub_profile_and_root_env() {
    use std::ffi::OsStr;

    let cmd = MergeWorker::build_command(&PortageMergeConfig::default());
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
            "MergeWorker must scrub {expected}"
        );
    }
    assert_eq!(envs.get("PYTHONNOUSERSITE"), Some(&Some("1".into())));
    assert!(!envs.contains_key("PYTHONDONTWRITEBYTECODE"));
    assert_eq!(envs.get("PORTAGE_CONFIGROOT"), Some(&Some("/".into())));
    assert_eq!(envs.get("ROOT"), Some(&Some("/".into())));
    assert_eq!(envs.get("SYSROOT"), Some(&Some("/".into())));
    assert_eq!(envs.get("EPREFIX"), Some(&Some(String::new())));

    let cross_cmd = MergeWorker::build_command(&PortageMergeConfig {
        config_root: PathBuf::from("/mnt/cfg"),
        root: PathBuf::from("/mnt/sys"),
        eprefix: "/opt/gentoo".into(),
        ..PortageMergeConfig::default()
    });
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
