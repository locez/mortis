use super::*;
use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::sync::atomic::AtomicU64;

fn mk_tmp(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "mortis-nfin-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_exec_stub(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn build_record_atoms_matches_merge_helper_canonicalization() {
    let merged = vec![
        MergedSummary {
            cpv: "app-misc/foo-1.0".into(),
            slot: "0".into(),
            record_world: true,
            world_atom: Some("  app-misc/foo  ".into()),
        },
        MergedSummary {
            cpv: "dev-lang/python-3.13.1".into(),
            slot: "3.13".into(),
            record_world: true,
            world_atom: Some("dev-lang/python:3.13".into()),
        },
        MergedSummary {
            cpv: "app-misc/fallback-1.2.3-r1".into(),
            slot: "0".into(),
            record_world: true,
            world_atom: None,
        },
        MergedSummary {
            cpv: "app-misc/blank-atom-2.0".into(),
            slot: "0".into(),
            record_world: true,
            world_atom: Some("   ".into()),
        },
        MergedSummary {
            cpv: "dev-libs/implicit-1.0".into(),
            slot: "0".into(),
            record_world: false,
            world_atom: Some("dev-libs/implicit".into()),
        },
    ];

    assert_eq!(
        build_record_atoms(&merged),
        vec![
            "app-misc/foo",
            "dev-lang/python:3.13",
            "app-misc/fallback",
            "app-misc/blank-atom",
        ]
    );
}

#[test]
fn wave_flags_reset_cleanly_on_take_all() {
    let flags = WaveFlags::default();
    assert_eq!(flags.take_all(), WaveFlagsSnapshot::default());

    flags.mark_daemon_started();
    flags.record_touch(true, false, true);
    assert_eq!(
        flags.take_all(),
        WaveFlagsSnapshot {
            daemon_started: true,
            touched_env_d: true,
            touched_shared_libs: false,
            touched_info_dir: true,
            elogs: Vec::new(),
        }
    );
    assert_eq!(flags.take_all(), WaveFlagsSnapshot::default());

    flags.record_touch(false, true, false);
    assert_eq!(
        flags.take_all(),
        WaveFlagsSnapshot {
            daemon_started: false,
            touched_env_d: false,
            touched_shared_libs: true,
            touched_info_dir: false,
            elogs: Vec::new(),
        }
    );
    assert_eq!(flags.take_all(), WaveFlagsSnapshot::default());
}

#[test]
fn collect_build_dir_elogs_parses_filters_and_cleans_logging_files() {
    let tmp = mk_tmp("elogs");
    let log_dir = tmp.join("temp/logging");
    fs::create_dir_all(&log_dir).unwrap();
    fs::write(
        log_dir.join("compile"),
        "INFO compiling fast\nWARN deprecated api\nLOG note to user\n",
    )
    .unwrap();
    fs::write(
        log_dir.join("install"),
        "ERROR missing helper\nQA bad rpath\n",
    )
    .unwrap();
    assert!(has_non_empty_build_dir_elogs(&tmp));

    let entry = collect_build_dir_elogs(&tmp, "app-misc/demo-1.0", None, None).unwrap();
    assert_eq!(entry.cpv, "app-misc/demo-1.0");
    assert_eq!(
        entry.messages,
        vec![
            "  * [WARN] deprecated api",
            "  * [LOG] note to user",
            "  * [ERROR] missing helper",
        ]
    );
    // Processed files are unlinked to prevent duplicate emission.
    assert!(!log_dir.join("compile").exists());
    assert!(!log_dir.join("install").exists());
    assert!(!has_non_empty_build_dir_elogs(&tmp));

    // E2-12: explicit PORTAGE_ELOG_CLASSES="" emits nothing (does NOT fall back to LOG WARN ERROR).
    fs::write(log_dir.join("compile"), "WARN warn-msg\nERROR err-msg\n").unwrap();
    assert!(collect_build_dir_elogs(&tmp, "app-misc/demo-1.0", Some("echo"), Some("")).is_none());
    assert!(!log_dir.join("compile").exists());

    // E2-12: explicit PORTAGE_ELOG_SYSTEM="" suppresses echo even when PORTAGE_ELOG_CLASSES="*".
    fs::write(log_dir.join("compile"), "WARN warn-msg\nERROR err-msg\n").unwrap();
    assert!(collect_build_dir_elogs(&tmp, "app-misc/demo-1.0", Some(""), Some("*")).is_none());

    // E2-12: per-module `echo:warn,error` filters classes and overrides empty PORTAGE_ELOG_CLASSES.
    fs::write(
        log_dir.join("compile"),
        "INFO info-msg\nLOG log-msg\nWARN warn-msg\nERROR err-msg\nQA qa-msg\n",
    )
    .unwrap();
    let filtered =
        collect_build_dir_elogs(&tmp, "app-misc/demo-1.0", Some("echo:warn,error"), Some(""))
            .unwrap();
    assert_eq!(
        filtered.messages,
        vec!["  * [WARN] warn-msg", "  * [ERROR] err-msg"]
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn has_non_echo_elog_modules_detects_persistent_modules() {
    assert!(!has_non_echo_elog_modules(None));
    assert!(!has_non_echo_elog_modules(Some("")));
    assert!(!has_non_echo_elog_modules(Some("echo")));
    assert!(!has_non_echo_elog_modules(Some("echo:warn,error")));
    assert!(has_non_echo_elog_modules(Some("save")));
    assert!(has_non_echo_elog_modules(Some(
        "save_summary:log,warn,error,qa echo"
    )));
    assert!(has_non_echo_elog_modules(Some("echo mail syslog")));
}

#[test]
fn resolve_info_dirs_parses_profile_env_and_config_infopath() {
    let tmp = mk_tmp("infopath");
    fs::create_dir_all(tmp.join("etc")).unwrap();
    fs::write(
        tmp.join("etc/profile.env"),
        "export INFOPATH='/usr/share/info:/usr/share/gcc-data/x86_64-pc-linux-gnu/14/info'\n\
         export INFODIR=\"/usr/share/binutils-data/x86_64-pc-linux-gnu/2.43/info\"\n",
    )
    .unwrap();

    let dirs = resolve_info_dirs(
        &tmp,
        &tmp,
        Some("/usr/local/share/info:/usr/share/info"),
        None,
    );
    assert_eq!(
        dirs,
        vec![
            "/usr/local/share/info",
            "/usr/share/info",
            "/usr/share/gcc-data/x86_64-pc-linux-gnu/14/info",
            "/usr/share/binutils-data/x86_64-pc-linux-gnu/2.43/info",
        ]
    );

    let empty_tmp = mk_tmp("infopath-empty");
    assert_eq!(
        resolve_info_dirs(&empty_tmp, &empty_tmp, None, None),
        vec!["/usr/share/info"]
    );

    let _ = fs::remove_dir_all(&tmp);
    let _ = fs::remove_dir_all(&empty_tmp);
}

#[test]
fn is_root_slash_handles_root_and_isolated_paths() {
    assert!(is_root_slash(Path::new("/")));
    assert!(is_root_slash(Path::new("//")));
    assert!(!is_root_slash(Path::new("/tmp/root")));
    assert!(!is_root_slash(Path::new("relative")));
}

#[test]
fn ldconfig_resolution_for_root_slash_uses_sbin_or_path_fallback() {
    let tmp = mk_tmp("ldcfg-slash");
    let fake_ldc = tmp.join("bin/ldconfig");
    write_exec_stub(&fake_ldc, "#!/bin/sh\nexit 0\n");

    let resolved = resolve_ldconfig_bin(
        Path::new("/"),
        Path::new("/"),
        None,
        None,
        Some(tmp.join("bin").as_os_str()),
    );
    if is_executable_file(Path::new("/sbin/ldconfig")) {
        assert_eq!(resolved, Some(PathBuf::from("/sbin/ldconfig")));
    } else {
        assert_eq!(resolved, Some(fake_ldc));
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn ldconfig_skipped_for_non_slash_root_without_target_or_cross_binary() {
    let tmp = mk_tmp("ldcfg-skip");
    let root = tmp.join("root");
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::write(root.join("etc/ld.so.conf"), b"/usr/lib64\n").unwrap();

    // Non-executable stub must still be ignored.
    fs::create_dir_all(root.join("sbin")).unwrap();
    fs::write(root.join("sbin/ldconfig"), b"not-exec").unwrap();
    fs::set_permissions(root.join("sbin/ldconfig"), Permissions::from_mode(0o644)).unwrap();

    assert_eq!(
        resolve_ldconfig_bin(
            &root,
            &root,
            Some("x86_64-pc-linux-gnu"),
            Some("x86_64-pc-linux-gnu"),
            Some(OsStr::new(""))
        ),
        None
    );

    run_ldconfig_best_effort(&root, &root, None, None);
    assert!(
        !root.join("var/cache/ldconfig/aux-cache").exists(),
        "isolated glibc-less root must not get spurious aux-cache"
    );
    assert!(!root.join("etc/ld.so.cache").exists());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn ldconfig_runs_for_non_slash_root_with_target_sbin_usr_sbin_or_chost_binary() {
    let tmp = mk_tmp("ldcfg-present");
    let root = tmp.join("root");
    fs::create_dir_all(root.join("etc")).unwrap();
    let marker = tmp.join("args.txt");

    // 1. `<eroot>/sbin/ldconfig` present -> resolved and invoked with `-X -r <root>`.
    let target_sbin = root.join("sbin/ldconfig");
    write_exec_stub(
        &target_sbin,
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"{}\"\n",
            marker.display()
        ),
    );
    assert_eq!(
        resolve_ldconfig_bin(&root, &root, None, None, Some(OsStr::new(""))),
        Some(target_sbin.clone())
    );
    run_ldconfig_best_effort(&root, &root, None, None);
    assert_eq!(
        fs::read_to_string(&marker).unwrap().trim(),
        format!("-X -r {}", root.display())
    );

    // 1b. E3-12: when CHOST != CBUILD (cross-arch root), MUST NOT fall back to target `<eroot>/sbin/ldconfig`!
    assert_eq!(
        resolve_ldconfig_bin(
            &root,
            &root,
            Some("aarch64-unknown-linux-gnu"),
            Some("x86_64-pc-linux-gnu"),
            Some(OsStr::new("")),
        ),
        None
    );
    // Same-arch CHOST == CBUILD still allows `<eroot>/sbin/ldconfig`.
    assert_eq!(
        resolve_ldconfig_bin(
            &root,
            &root,
            Some("x86_64-pc-linux-gnu"),
            Some("x86_64-pc-linux-gnu"),
            Some(OsStr::new("")),
        ),
        Some(target_sbin.clone())
    );

    // 2. `<eroot>/usr/sbin/ldconfig` fallback when `sbin/ldconfig` is absent.
    fs::remove_file(&target_sbin).unwrap();
    let target_usr_sbin = root.join("usr/sbin/ldconfig");
    write_exec_stub(&target_usr_sbin, "#!/bin/sh\nexit 0\n");
    assert_eq!(
        resolve_ldconfig_bin(&root, &root, None, None, Some(OsStr::new(""))),
        Some(target_usr_sbin)
    );

    // 3. `{chost}-ldconfig` in PATH takes precedence for cross-compile roots.
    let cross_bin = tmp.join("cross/aarch64-unknown-linux-gnu-ldconfig");
    write_exec_stub(&cross_bin, "#!/bin/sh\nexit 0\n");
    assert_eq!(
        resolve_ldconfig_bin(
            &root,
            &root,
            Some("aarch64-unknown-linux-gnu"),
            Some("x86_64-pc-linux-gnu"),
            Some(tmp.join("cross").as_os_str()),
        ),
        Some(cross_bin)
    );

    let _ = fs::remove_dir_all(&tmp);
}
