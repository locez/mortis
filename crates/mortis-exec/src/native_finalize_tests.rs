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
fn ldconfig_prefers_host_binary_never_executes_guest_and_confines_root_sec5() {
    use std::os::unix::fs::symlink;

    let tmp = mk_tmp("ldcfg-sec5");
    let root = tmp.join("root");
    fs::create_dir_all(root.join("etc")).unwrap();
    let guest_pwn_marker = tmp.join("guest-executed.txt");
    let host_args_marker = tmp.join("host-args.txt");

    // Host ldconfig stub (representing host `/sbin/ldconfig` or `PATH` `ldconfig`).
    let host_ldc = tmp.join("host-sbin/ldconfig");
    write_exec_stub(
        &host_ldc,
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"{}\"\n",
            host_args_marker.display()
        ),
    );

    // Malicious guest `<eroot>/sbin/ldconfig` must NEVER be returned or executed on host!
    let guest_sbin = root.join("sbin/ldconfig");
    write_exec_stub(
        &guest_sbin,
        &format!(
            "#!/bin/sh\necho PWNED > \"{}\"\n",
            guest_pwn_marker.display()
        ),
    );

    // 1. Same-arch root with guest `sbin/ldconfig` resolves HOST ldconfig with `-r <eroot>`,
    //    NEVER executing guest `<eroot>/sbin/ldconfig`.
    let resolved =
        resolve_ldconfig_invocation(&root, &root, None, None, Some(OsStr::new("")), &host_ldc);
    assert_eq!(resolved, Some((host_ldc.clone(), Some(root.clone()))));
    assert_ne!(
        resolved.as_ref().map(|(b, _)| b),
        Some(&guest_sbin),
        "SEC-5: guest <eroot>/sbin/ldconfig must never be selected for host execution"
    );

    // Running `run_ldconfig_best_effort` against the root must NEVER execute guest binary.
    run_ldconfig_best_effort(&root, &root, None, None);
    assert!(
        !guest_pwn_marker.exists(),
        "SEC-5: guest <eroot>/sbin/ldconfig was executed on the host!"
    );

    // 1b. E3-12: when CHOST != CBUILD (cross-arch root), MUST NOT run host native ldconfig!
    assert_eq!(
        resolve_ldconfig_invocation(
            &root,
            &root,
            Some("aarch64-unknown-linux-gnu"),
            Some("x86_64-pc-linux-gnu"),
            Some(OsStr::new("")),
            &host_ldc,
        ),
        None
    );
    // Same-arch CHOST == CBUILD selects HOST ldconfig (not guest).
    assert_eq!(
        resolve_ldconfig_invocation(
            &root,
            &root,
            Some("x86_64-pc-linux-gnu"),
            Some("x86_64-pc-linux-gnu"),
            Some(OsStr::new("")),
            &host_ldc,
        ),
        Some((host_ldc.clone(), Some(root.clone())))
    );

    // 2. Guest `<eroot>/usr/sbin/ldconfig` presence also selects HOST ldconfig.
    fs::remove_file(&guest_sbin).unwrap();
    let guest_usr_sbin = root.join("usr/sbin/ldconfig");
    write_exec_stub(&guest_usr_sbin, "#!/bin/sh\nexit 1\n");
    assert_eq!(
        resolve_ldconfig_invocation(&root, &root, None, None, Some(OsStr::new("")), &host_ldc,),
        Some((host_ldc.clone(), Some(root.clone())))
    );

    // 2b. Symlink leaf `<eroot>/sbin/ldconfig` is rejected (`SEC-5`).
    fs::remove_file(&guest_usr_sbin).unwrap();
    symlink(&host_ldc, &guest_sbin).unwrap();
    assert_eq!(
        resolve_ldconfig_invocation(&root, &root, None, None, Some(OsStr::new("")), &host_ldc,),
        None
    );

    // 3. `{chost}-ldconfig` in PATH takes precedence for cross-compile roots.
    let cross_bin = tmp.join("cross/aarch64-unknown-linux-gnu-ldconfig");
    write_exec_stub(&cross_bin, "#!/bin/sh\nexit 0\n");
    assert_eq!(
        resolve_ldconfig_invocation(
            &root,
            &root,
            Some("aarch64-unknown-linux-gnu"),
            Some("x86_64-pc-linux-gnu"),
            Some(tmp.join("cross").as_os_str()),
            &host_ldc,
        ),
        Some((cross_bin, Some(root.clone())))
    );

    // 4. Escaping symlink `<root2>/etc -> /etc` stays confined inside `root2` (returns None).
    let root2 = tmp.join("root-escape");
    fs::create_dir_all(&root2).unwrap();
    symlink("/etc", root2.join("etc")).unwrap();
    assert_eq!(
        resolve_ldconfig_invocation(&root2, &root2, None, None, Some(OsStr::new("")), &host_ldc,),
        None
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn e09_sec5_run_ldconfig_with_host_isolates_pgrp_and_scrubs_env() {
    use std::os::unix::fs::symlink;

    let tmp = mk_tmp("ldcfg-pgrp-scrub");
    let root = tmp.join("root");
    fs::create_dir_all(root.join("etc")).unwrap();
    let host_out = tmp.join("host-ldc.out");
    let guest_out = tmp.join("guest-ldc.ran");

    write_exec_stub(
        &root.join("sbin/ldconfig"),
        &format!("#!/bin/sh\necho PWN > \"{}\"\n", guest_out.display()),
    );
    let host_ldc = tmp.join("host-bin/ldconfig");
    write_exec_stub(
        &host_ldc,
        &format!(
            "#!/bin/sh\n\
             PGID=$(ps -o pgid= -p $$ | tr -d ' ')\n\
             printf 'ARGS=%s\\nPID=%s\\nPGID=%s\\nLC_ALL=%s\\nLANG=%s\\nLANGUAGE=%s\\nPYTHONNOUSERSITE=%s\\nBASH_ENV=%s\\nPYTHONPATH=%s\\nLD_PRELOAD=%s\\nLD_AUDIT=%s\\nGCONV_PATH=%s\\n' \
               \"$*\" \"$$\" \"$PGID\" \
               \"${{LC_ALL-__UNSET__}}\" \"${{LANG-__UNSET__}}\" \"${{LANGUAGE-__UNSET__}}\" \"${{PYTHONNOUSERSITE-__UNSET__}}\" \
               \"${{BASH_ENV-__UNSET__}}\" \"${{PYTHONPATH-__UNSET__}}\" \
               \"${{LD_PRELOAD-__UNSET__}}\" \"${{LD_AUDIT-__UNSET__}}\" \"${{GCONV_PATH-__UNSET__}}\" > \"{}\"\n",
            host_out.display()
        ),
    );

    // Verify `build_ldconfig_command` wires `ScrubProfile::HostTool` (unconditional
    // LD_PRELOAD/LD_AUDIT/GCONV_PATH/shell/Python removals + C locale pins).
    let cmd = build_ldconfig_command(&host_ldc, Some(&root));
    let envs: BTreeMap<String, Option<String>> = cmd
        .get_envs()
        .map(|(k, v)| {
            (
                k.to_string_lossy().into_owned(),
                v.map(|s| s.to_string_lossy().into_owned()),
            )
        })
        .collect();
    for key in [
        "LD_PRELOAD",
        "LD_AUDIT",
        "GCONV_PATH",
        "BASH_ENV",
        "PYTHONPATH",
    ] {
        assert_eq!(
            envs.get(key),
            Some(&None),
            "HostTool ldconfig command must unconditionally scrub {key}"
        );
    }
    assert_eq!(envs.get("LC_ALL"), Some(&Some("C".into())));
    assert_eq!(envs.get("LANG"), Some(&Some("C".into())));
    assert_eq!(envs.get("LANGUAGE"), Some(&Some("C".into())));
    assert_eq!(envs.get("PYTHONNOUSERSITE"), Some(&Some("1".into())));

    run_ldconfig_with_host(&root, &root, None, None, Some(OsStr::new("")), &host_ldc);
    assert!(!guest_out.exists(), "guest ldconfig must never execute");
    let dumped = fs::read_to_string(&host_out).expect("host ldconfig should have run");
    assert!(
        dumped.contains(&format!("ARGS=-X -r {}\n", root.display())),
        "{dumped}"
    );
    let pid = dumped.lines().find_map(|l| l.strip_prefix("PID=")).unwrap();
    let pgid = dumped
        .lines()
        .find_map(|l| l.strip_prefix("PGID="))
        .unwrap();
    assert_eq!(pid, pgid, "host ldconfig must run in its own process group");
    assert!(dumped.contains("LC_ALL=C\n"), "{dumped}");
    assert!(dumped.contains("LANG=C\n"), "{dumped}");
    assert!(dumped.contains("LANGUAGE=C\n"), "{dumped}");
    assert!(dumped.contains("PYTHONNOUSERSITE=1\n"), "{dumped}");
    assert!(dumped.contains("BASH_ENV=__UNSET__\n"), "{dumped}");
    assert!(dumped.contains("PYTHONPATH=__UNSET__\n"), "{dumped}");
    assert!(dumped.contains("LD_PRELOAD=__UNSET__\n"), "{dumped}");
    assert!(dumped.contains("LD_AUDIT=__UNSET__\n"), "{dumped}");
    assert!(dumped.contains("GCONV_PATH=__UNSET__\n"), "{dumped}");

    // `resolve_info_dirs` must refuse symlinked `<root>/etc/profile.env` (`SEC-5`).
    let secret = tmp.join("host-profile.env");
    fs::write(&secret, "export INFOPATH='/host/leaked/info'\n").unwrap();
    symlink(&secret, root.join("etc/profile.env")).unwrap();
    assert_eq!(
        resolve_info_dirs(&root, &root, None, None),
        vec!["/usr/share/info"]
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn sec3_collect_build_dir_elogs_defeats_symlink_dir_fifo_and_size_cap() {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::symlink;

    let tmp = mk_tmp("sec3-elogs");

    // 1. Symlinked `<build_dir>/temp/logging -> victim_dir` must NEVER read or delete victim files!
    let victim_dir = tmp.join("victim-bin");
    fs::create_dir_all(&victim_dir).unwrap();
    for name in ["install", "test", "info", "compile"] {
        fs::write(victim_dir.join(name), format!("WARN secret-{name}\n")).unwrap();
    }
    let bdir1 = tmp.join("bdir-symlink-logging");
    fs::create_dir_all(bdir1.join("temp")).unwrap();
    symlink(&victim_dir, bdir1.join("temp/logging")).unwrap();
    assert!(!has_non_empty_build_dir_elogs(&bdir1));
    assert!(collect_build_dir_elogs(&bdir1, "app-misc/evil-1.0", None, None).is_none());
    for name in ["install", "test", "info", "compile"] {
        assert!(
            victim_dir.join(name).is_file(),
            "SEC-3: victim file '{name}' must NEVER be deleted via symlinked temp/logging"
        );
    }

    // 2. Symlinked `<build_dir>/temp -> victim_parent` must NEVER be traversed!
    let victim_parent = tmp.join("victim-parent");
    fs::create_dir_all(victim_parent.join("logging")).unwrap();
    fs::write(victim_parent.join("logging/install"), "ERROR leaked\n").unwrap();
    let bdir2 = tmp.join("bdir-symlink-temp");
    fs::create_dir_all(&bdir2).unwrap();
    symlink(&victim_parent, bdir2.join("temp")).unwrap();
    assert!(!has_non_empty_build_dir_elogs(&bdir2));
    assert!(collect_build_dir_elogs(&bdir2, "app-misc/evil-1.0", None, None).is_none());
    assert!(victim_parent.join("logging/install").is_file());

    // 3. Real `temp/logging` containing a symlinked phase file, a FIFO, an oversized
    //    file (> MAX_ELOG_PHASE_BYTES), and a legitimate regular file.
    let bdir3 = tmp.join("bdir-mixed");
    let log_dir = bdir3.join("temp/logging");
    fs::create_dir_all(&log_dir).unwrap();
    let victim_file = tmp.join("outside.txt");
    fs::write(&victim_file, "ERROR must-not-read-or-delete\n").unwrap();
    symlink(&victim_file, log_dir.join("install")).unwrap();

    let fifo = log_dir.join("compile");
    let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    #[allow(unsafe_code)]
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(rc, 0);

    // Oversized file exceeding 4 MiB phase cap: tail message beyond cap must not be read.
    let mut huge = vec![b'x'; crate::build_elogs::MAX_ELOG_PHASE_BYTES as usize + 128];
    huge.extend_from_slice(b"\nWARN beyond-cap-must-not-appear\n");
    fs::write(log_dir.join("test"), &huge).unwrap();
    fs::write(log_dir.join("setup"), "WARN legit-setup-msg\n").unwrap();

    let collected = collect_build_dir_elogs(&bdir3, "app-misc/ok-1.0", None, None).unwrap();
    assert_eq!(collected.messages, vec!["  * [WARN] legit-setup-msg"]);
    assert!(
        victim_file.is_file(),
        "SEC-3: symlinked phase target must not be unlinked"
    );
    assert!(
        fs::symlink_metadata(log_dir.join("install")).is_ok(),
        "symlink entry should remain untouched (not followed)"
    );
    assert!(
        !log_dir.join("setup").exists(),
        "regular setup log unlinked"
    );
    assert!(
        !log_dir.join("test").exists(),
        "regular huge test log unlinked"
    );

    let _ = fs::remove_dir_all(&tmp);
}
