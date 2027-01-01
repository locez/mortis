use super::*;
use crate::seam::{BuildPhaseKind, BuildRuntimeHandle, ExecEvent};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::Mutex;

fn dummy_build_ctx() -> (Arc<BuildRuntimeHandle>, tokio::sync::watch::Receiver<bool>) {
    (
        Arc::new(BuildRuntimeHandle::default()),
        tokio::sync::watch::channel(false).1,
    )
}

fn make_fake_runner(label: &str, script: &str) -> (PathBuf, PortageBuildRunner, BuildTask) {
    let dir = std::env::temp_dir().join(format!(
        "mortis-runner-{label}-{}-{}",
        std::process::id(),
        LOG_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&dir).unwrap();
    let fake_bin = dir.join("fake-ebuild.sh");
    fs::write(&fake_bin, script).unwrap();
    fs::set_permissions(&fake_bin, fs::Permissions::from_mode(0o755)).unwrap();
    let runner = PortageBuildRunner::new(PortageRunnerConfig {
        ebuild_bin: fake_bin,
        config_root: dir.join("cfg"),
        root: dir.join("root"),
        portage_tmpdir: dir.join("tmp"),
        log_dir: dir.join("logs"),
        portage_config: None,
    });
    let task = BuildTask {
        cpv: "app-misc/demo-1.0".into(),
        slot: "0".into(),
        ebuild_path: dir.join("demo-1.0.ebuild"),
        repo: Some("gentoo".into()),
        defined_phases: vec!["compile".into(), "install".into()],
        ..BuildTask::default()
    };
    (dir, runner, task)
}

#[test]
fn build_phase_args_never_include_merge_or_qmerge_and_support_buildpkg() {
    for run_tests in [false, true] {
        for build_pkg in [false, true] {
            let phases = build_phase_args(run_tests, build_pkg);
            assert!(!phases.contains(&"merge"), "must never invoke ebuild merge");
            assert!(
                !phases.contains(&"qmerge"),
                "must never invoke ebuild qmerge"
            );
            assert_eq!(phases.first(), Some(&"clean"));
            assert_eq!(phases.contains(&"test"), run_tests);
            assert_eq!(phases.contains(&"package"), build_pkg);
            assert_eq!(
                phases.last(),
                Some(if build_pkg { &"package" } else { &"install" })
            );
        }
    }
}

#[test]
fn should_build_pkg_honors_buildpkg_buildsyspkg_and_package_env() {
    let mut cfg = PortageConfig::default();
    cfg.features.insert("buildsyspkg".into());
    let runner = PortageBuildRunner::from_config(&cfg);
    let mut task = BuildTask {
        cpv: "sys-apps/coreutils-9.5".into(),
        slot: "0".into(),
        ebuild_path: PathBuf::from("/tmp/coreutils-9.5.ebuild"),
        repo: Some("gentoo".into()),
        defined_phases: vec!["compile".into(), "install".into()],
        ..BuildTask::default()
    };
    assert!(!runner.should_build_pkg(&task));
    task.in_system = true;
    assert!(runner.should_build_pkg(&task));

    // Explicit package.env `-buildsyspkg` disables it per package.
    cfg.user_package_env
        .push(("sys-apps/coreutils".into(), vec!["nobin".into()]));
    cfg.env_files.insert(
        "nobin".into(),
        std::collections::BTreeMap::from([("FEATURES".into(), "-buildsyspkg".into())]),
    );
    let runner_env = PortageBuildRunner::from_config(&cfg);
    assert!(!runner_env.should_build_pkg(&task));

    // `buildpkg` enables package phase for non-@system packages too.
    let mut cfg2 = PortageConfig::default();
    cfg2.features.insert("buildpkg".into());
    task.in_system = false;
    assert!(PortageBuildRunner::from_config(&cfg2).should_build_pkg(&task));
}

#[test]
fn process_group_guard_disarm_prevents_signal_and_source_order_is_safe() {
    // Verify disarm sets armed=false without signalling an arbitrary pid.
    let mut guard = ProcessGroupGuard::new(999_999).expect("valid pid");
    assert!(guard.is_armed());
    guard.disarm();
    assert!(!guard.is_armed());
    drop(guard);

    // Verify pid <= 1 is refused.
    assert!(ProcessGroupGuard::new(0).is_none());
    assert!(ProcessGroupGuard::new(1).is_none());

    // Regression guard: `guard.disarm()` must appear BEFORE `watcher.stop()`
    // in `run_ebuild_logged` so cancellation during watcher teardown never
    // kills a reaped PID.
    let src = include_str!("portage_runner.rs");
    let wait_pos = src
        .find("wait_child_with_graceful_cancel(&mut child, cancel, runtime.as_deref()).await;")
        .unwrap();
    let after_wait = &src[wait_pos..];
    let disarm_pos = after_wait.find("guard.disarm();").unwrap();
    let stop_pos = after_wait.find("guard.stop().await;").unwrap();
    assert!(
        disarm_pos < stop_pos,
        "pg_guard.disarm() must execute before watcher.stop().await"
    );

    // O-03 regression guard: `copy_image_tree_for_pkg` and `ensure_packdebug_tarball`
    // must use `run_command_pgrp_*` (setting `.process_group(0)`, `.kill_on_drop(true)`,
    // and `ProcessGroupGuard`).
    assert!(src.contains("run_command_pgrp_status(&mut cmd)"));
    assert!(src.contains("run_command_pgrp_stderr(&mut cmd)"));
}

#[test]
fn portage_build_runner_logs_and_tails_on_failure_with_fake_ebuild() {
    let args_dir = std::env::temp_dir().join(format!(
        "mortis-runner-args-{}-{}",
        std::process::id(),
        LOG_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&args_dir).unwrap();
    let args_record = args_dir.join("args.txt");
    let script = format!(
        "#!/bin/sh\nprintf '%s\\n' \"$*\" >> \"{}\"\n\
         printf 'NINJA=%s CARGO=%s\\n' \"$NINJAOPTS\" \"$CARGO_BUILD_JOBS\"\n\
         if [ \"$FAIL_BUILD\" = \"1\" ]; then\n\
           echo '>>> Unpacking source...'\n\
           echo '>>> Compiling source in /tmp/work ...'\n\
           i=1; while [ $i -le 50 ]; do echo \"err-line-$i\"; i=$((i+1)); done\n\
           echo 'src/main.c:12:5: fatal error: missing.h: No such file or directory'\n\
           echo ' * ERROR: app-misc/demo-1.0::gentoo failed (compile phase):'\n\
           echo ' *   emake failed'\n\
           exit 1\n\
         fi\nexit 0\n",
        args_record.display()
    );
    let (dir, runner, task_no_pretend) = make_fake_runner("fail", &script);
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();

    // Skips subprocess when "pretend" is absent.
    rt.block_on(runner.pretend(&task_no_pretend)).unwrap();
    assert!(!args_record.exists());

    // Build captures log + passes --ignore-default-opts and clean..install (never merge/qmerge).
    let env = BuildEnv {
        parallel_jobs: 3,
        jobserver_fifo: None,
        env_vars: vec![
            ("NINJAOPTS".into(), "-j3".into()),
            ("CARGO_BUILD_JOBS".into(), "3".into()),
        ],
        ..BuildEnv::default()
    };
    let (brt, cancel) = dummy_build_ctx();
    let staged = rt
        .block_on(runner.build(&task_no_pretend, &env, None, brt, cancel))
        .unwrap();
    let recorded = fs::read_to_string(&args_record).unwrap();
    assert!(recorded.contains("--ignore-default-opts"));
    assert!(recorded.contains("clean setup unpack prepare configure compile install"));
    assert!(!recorded.contains("merge"));
    let log_path = staged.log_path.unwrap();
    let log_body = fs::read_to_string(&log_path).unwrap();
    assert!(log_body.contains("NINJA=-j3 CARGO=3"));
    assert_eq!(
        fs::symlink_metadata(&log_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777
            & !0o640,
        0,
        "log file must not be more permissive than 0640"
    );

    // Failure captures concise phase + exit_code + headline + log_path without inlining raw tail.
    let mut fail_env = env;
    fail_env.env_vars.push(("FAIL_BUILD".into(), "1".into()));
    let (brt, cancel) = dummy_build_ctx();
    let err = rt
        .block_on(runner.build(&task_no_pretend, &fail_env, None, brt, cancel))
        .unwrap_err();
    match &err {
        ExecError::Build(fail) => {
            assert_eq!(fail.phase.as_deref(), Some("compile"));
            assert_eq!(fail.exit_code, Some(1));
            assert_eq!(
                fail.headline.as_deref(),
                Some("src/main.c:12:5: fatal error: missing.h: No such file or directory")
            );
            let lp = fail.log_path.as_ref().expect("log_path present");
            assert!(!fail.message.contains("--- last "));
            assert!(!fail.message.contains(&lp.display().to_string()));
            assert!(!fail.message.contains('\n'));
            assert!(fail.message.contains("compile phase failed (exit 1)"));
            assert!(fail.message.contains("missing.h"));
            assert!(!err.to_string().contains(&lp.display().to_string()));
            let disk_tail = read_log_tail(lp, FAILURE_LOG_TAIL_LINES);
            assert!(disk_tail.contains("err-line-50"));
            assert!(!disk_tail.contains("err-line-1\n"));
        }
        other => panic!("expected Build error, got {other:?}"),
    }

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&args_dir);
}

#[test]
fn portage_build_runner_emits_live_build_phase_transitions() {
    struct PhaseCollector(Mutex<Vec<(String, String)>>);
    impl ExecEventSink for PhaseCollector {
        fn event(&self, event: &ExecEvent<'_>) {
            if let ExecEvent::BuildPhase { cpv, phase } = event {
                self.0
                    .lock()
                    .unwrap()
                    .push(((*cpv).to_owned(), (*phase).to_owned()));
            }
        }
    }

    let script = "#!/bin/sh\n\
        echo '>>> Unpacking source...'\n\
        echo '>>> Unpacking demo-1.0.tar.xz to /work'\n\
        sleep 0.38\n\
        echo '>>> Compiling source in /work ...'\n\
        sleep 0.38\n\
        echo '>>> Install app-misc/demo-1.0 into /image'\n\
        sleep 0.38\n";
    let (dir, runner, task) = make_fake_runner("phases", script);
    let collector = Arc::new(PhaseCollector(Mutex::new(Vec::new())));
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (brt, cancel) = dummy_build_ctx();
    rt.block_on(runner.build(
        &task,
        &BuildEnv::default(),
        Some(Arc::clone(&collector) as Arc<dyn ExecEventSink>),
        Arc::clone(&brt),
        cancel,
    ))
    .unwrap();
    assert_eq!(brt.phase(), BuildPhaseKind::Install);

    let seen: Vec<String> = collector
        .0
        .lock()
        .unwrap()
        .iter()
        .map(|(cpv, ph)| {
            assert_eq!(cpv, "app-misc/demo-1.0");
            ph.clone()
        })
        .collect();
    assert_eq!(seen, vec!["unpack", "compile", "install"]);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn backfill_build_id_reads_matching_cpv_and_md5_from_packages_index() {
    let dir = std::env::temp_dir().join(format!(
        "mortis-bid-{}-{}",
        std::process::id(),
        LOG_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let binfo = dir.join("build-info");
    let pkgdir = dir.join("pkgdir");
    fs::create_dir_all(&binfo).unwrap();
    fs::create_dir_all(&pkgdir).unwrap();
    fs::write(
        binfo.join("BINPKGMD5"),
        "deadbeef0123456789abcdef01234567\n",
    )
    .unwrap();
    fs::write(
        pkgdir.join("Packages"),
        "VERSION: 0\n\nCPV: app-misc/demo-1.0\nBUILD_ID: 1\nMD5: 0000\n\nCPV: app-misc/demo-1.0\nBUILD_ID: 3\nMD5: deadbeef0123456789abcdef01234567\n",
    )
    .unwrap();
    backfill_build_id_from_pkgdir(&binfo, &pkgdir, "app-misc/demo-1.0");
    assert_eq!(fs::read_to_string(binfo.join("BUILD_ID")).unwrap(), "3\n");

    // Also falls back to parsing `-<id>.gpkg.tar` from `PATH:` when `BUILD_ID:` is absent.
    fs::remove_file(binfo.join("BUILD_ID")).unwrap();
    fs::write(
        pkgdir.join("Packages"),
        "VERSION: 0\n\nCPV: app-misc/demo-1.0\nPATH: app-misc/demo/demo-1.0-7.gpkg.tar\nMD5: deadbeef0123456789abcdef01234567\n",
    )
    .unwrap();
    backfill_build_id_from_pkgdir(&binfo, &pkgdir, "app-misc/demo-1.0");
    assert_eq!(fs::read_to_string(binfo.join("BUILD_ID")).unwrap(), "7\n");

    // S-06: Non-digit BUILD_ID in Packages index is refused.
    fs::remove_file(binfo.join("BUILD_ID")).unwrap();
    fs::write(
        pkgdir.join("Packages"),
        "VERSION: 0\n\nCPV: app-misc/demo-1.0\nBUILD_ID: ../pwn\nMD5: deadbeef0123456789abcdef01234567\n",
    )
    .unwrap();
    backfill_build_id_from_pkgdir(&binfo, &pkgdir, "app-misc/demo-1.0");
    assert!(!binfo.join("BUILD_ID").exists());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn s03_default_log_dir_uses_private_0700_random_dir_and_rejects_unsafe_dirs() {
    let base = std::env::temp_dir().join(format!(
        "mortis-s03-{}-{}",
        std::process::id(),
        LOG_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&base).unwrap();

    // 1. Unset PORTAGE_LOGDIR must NOT use predictable `<tmpdir>/mortis-logs`.
    let mut cfg = PortageConfig::default();
    cfg.vars
        .insert("PORTAGE_TMPDIR".into(), base.display().to_string());
    let rc1 = PortageRunnerConfig::from_config(&cfg);
    let rc2 = PortageRunnerConfig::from_config(&cfg);
    assert_ne!(rc1.log_dir, base.join("mortis-logs"));
    assert_ne!(rc1.log_dir, rc2.log_dir);
    let runner = PortageBuildRunner::new(rc1.clone());
    let (log_path, _file) = runner
        .create_log_file("app-misc/demo-1.0", "build")
        .unwrap();
    assert_eq!(
        fs::symlink_metadata(&rc1.log_dir)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert!(log_path.starts_with(&rc1.log_dir));

    // 2. Symlink log_dir is rejected fail-closed.
    let target = base.join("real-target");
    fs::create_dir_all(&target).unwrap();
    let link_dir = base.join("symlink-logs");
    symlink(&target, &link_dir).unwrap();
    let sym_runner = PortageBuildRunner::new(PortageRunnerConfig {
        log_dir: link_dir,
        ..rc1.clone()
    });
    assert_eq!(
        sym_runner
            .create_log_file("app-misc/demo-1.0", "build")
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );

    // 3. World-writable (0777) log_dir is rejected fail-closed.
    let ww_dir = base.join("ww-logs");
    fs::create_dir_all(&ww_dir).unwrap();
    fs::set_permissions(&ww_dir, fs::Permissions::from_mode(0o777)).unwrap();
    let ww_runner = PortageBuildRunner::new(PortageRunnerConfig {
        log_dir: ww_dir.clone(),
        ..rc1
    });
    assert_eq!(
        ww_runner
            .create_log_file("app-misc/demo-1.0", "build")
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );
    let _ = fs::set_permissions(&ww_dir, fs::Permissions::from_mode(0o700));
    let _ = fs::remove_dir_all(&base);
}

#[test]
fn s06_packdebug_rejects_bad_build_id_eprefix_and_symlink_ancestors() {
    let base = std::env::temp_dir().join(format!(
        "mortis-s06-{}-{}",
        std::process::id(),
        LOG_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let build_dir = base.join("build");
    let image_dir = build_dir.join("image");
    let build_info = build_dir.join("build-info");
    let escape_dir = base.join("outside");
    fs::create_dir_all(&escape_dir).unwrap();
    fs::create_dir_all(&build_info).unwrap();
    fs::create_dir_all(image_dir.join("usr/lib/debug")).unwrap();
    fs::write(image_dir.join("usr/lib/debug/foo.debug"), b"dbg").unwrap();

    // 1. EPREFIX traversal (`../outside`) rejected by `sanitize_eprefix`.
    assert!(sanitize_eprefix("/../outside").is_err());
    assert!(sanitize_eprefix("opt/../etc").is_err());
    assert_eq!(
        sanitize_eprefix("/opt/gentoo/").unwrap(),
        PathBuf::from("opt/gentoo")
    );
    assert_eq!(sanitize_eprefix("/").unwrap(), PathBuf::new());

    // 2. Non-digit BUILD_ID (`../../pwn`) rejected fail-closed by `ensure_packdebug_tarball`.
    fs::write(build_info.join("BUILD_ID"), "../../pwn\n").unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let err = rt
        .block_on(ensure_packdebug_tarball(
            &build_dir,
            &image_dir,
            &build_info,
            Path::new(""),
            "app-misc/demo-1.0",
        ))
        .unwrap_err();
    assert!(err.to_string().contains("BUILD_ID"), "got: {err}");

    // 3. Symlink ancestor `image/usr/lib/debug -> outside` rejected fail-closed.
    fs::write(build_info.join("BUILD_ID"), "42\n").unwrap();
    fs::remove_dir_all(image_dir.join("usr/lib/debug")).unwrap();
    symlink(&escape_dir, image_dir.join("usr/lib/debug")).unwrap();
    let err = rt
        .block_on(ensure_packdebug_tarball(
            &build_dir,
            &image_dir,
            &build_info,
            Path::new(""),
            "app-misc/demo-1.0",
        ))
        .unwrap_err();
    assert!(
        err.to_string().contains("symlink") || err.to_string().contains("PermissionDenied"),
        "got: {err}"
    );
    assert!(!escape_dir.join(".tarball").exists());

    // 4. Symlink `image/usr/lib` rejected by `RestoreImageGuard::restore_now` without touching outside!
    let orig_dir = build_dir.join("image.mortis-orig");
    fs::create_dir_all(orig_dir.join("usr/lib")).unwrap();
    symlink(&escape_dir, orig_dir.join("usr/lib/debug")).unwrap();
    fs::remove_file(image_dir.join("usr/lib/debug")).unwrap();
    fs::create_dir_all(image_dir.join("usr/lib/debug/.tarball")).unwrap();
    fs::write(image_dir.join("usr/lib/debug/.tarball/x"), b"payload").unwrap();
    let mut guard = RestoreImageGuard {
        image_dir: image_dir.clone(),
        orig_dir: orig_dir.clone(),
        eprefix_rel: PathBuf::new(),
        preserve_packdebug_tarball: true,
        active: true,
    };
    guard.restore_now().unwrap();
    assert!(
        !escape_dir.join(".tarball").exists(),
        "RestoreImageGuard must never write through a symlinked usr/lib/debug"
    );

    // 5. Symlinked build-info/BUILD_ID is rejected fail-closed (`S-06`).
    let secret = base.join("secret-bid");
    fs::write(&secret, "99\n").unwrap();
    fs::remove_file(build_info.join("BUILD_ID")).unwrap();
    symlink(&secret, build_info.join("BUILD_ID")).unwrap();
    let _ = fs::remove_file(image_dir.join("usr/lib/debug"));
    fs::create_dir_all(image_dir.join("usr/lib/debug")).unwrap();
    let _ = fs::remove_dir_all(image_dir.join("usr/lib/debug/.tarball"));
    let err = rt
        .block_on(ensure_packdebug_tarball(
            &build_dir,
            &image_dir,
            &build_info,
            Path::new(""),
            "app-misc/demo-1.0",
        ))
        .unwrap_err();
    assert!(err.to_string().contains("BUILD_ID"), "got: {err}");

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn o03_pgrp_command_helpers_kill_descendants_on_abort() {
    use std::time::Duration;

    let base = std::env::temp_dir().join(format!(
        "mortis-o03-{}-{}",
        std::process::id(),
        LOG_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    fs::create_dir_all(&base).unwrap();
    let pid_file = base.join("grandchild.pid");
    let script = format!("sleep 30 &\necho $! > \"{}\"\nwait\n", pid_file.display());

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let pf = pid_file.clone();
        let mut cmd = Command::new("sh");
        cmd.args(["-c", &script])
            .stdin(Stdio::null())
            .stdout(Stdio::null());
        let handle = tokio::spawn(async move {
            let _ = run_command_pgrp_stderr(&mut cmd).await;
        });

        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        let grandchild_pid: libc::pid_t = loop {
            if let Ok(raw) = fs::read_to_string(&pf)
                && let Ok(pid) = raw.trim().parse::<libc::pid_t>()
                && pid > 1
            {
                break pid;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting for grandchild pid"
            );
            tokio::time::sleep(Duration::from_millis(15)).await;
        };

        handle.abort();
        let _ = handle.await;

        // Wait briefly for SIGKILL to reap grandchild in the killed process group.
        let kill_deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        loop {
            #[allow(unsafe_code)]
            let alive = unsafe { libc::kill(grandchild_pid, 0) } == 0;
            if !alive {
                break;
            }
            assert!(
                tokio::time::Instant::now() < kill_deadline,
                "grandchild pid {grandchild_pid} survived ProcessGroupGuard drop"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn wave3_ebuild_env_scrub_roots_niceness_ionice_fail_clean_and_test_policy() {
    use std::collections::BTreeMap;

    let base = std::env::temp_dir().join(format!(
        "mortis-w3-runner-{}-{}",
        std::process::id(),
        LOG_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).unwrap();

    // 1. Verify env scrubbing (E1-02/E1-08/E3-07/E3-08/E3-10), --ignore-default-opts,
    //    PORTAGE_NICENESS (E2-12), and PORTAGE_IONICE_COMMAND (E2-12).
    let env_dump = base.join("env.txt");
    let ionice_log = base.join("ionice.txt");
    let fake_ionice = base.join("fake-ionice.sh");
    fs::write(
        &fake_ionice,
        format!(
            "#!/bin/sh\nprintf '%s\\n' \"$*\" > \"{}\"\n",
            ionice_log.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_ionice, fs::Permissions::from_mode(0o755)).unwrap();

    let fake_ebuild = base.join("fake-ebuild.sh");
    fs::write(
        &fake_ebuild,
        format!(
            "#!/bin/sh\n\
             NICE_VAL=$(cut -d' ' -f19 /proc/self/stat 2>/dev/null || echo unknown)\n\
             printf 'ARGS=%s\\nPID=%s\\nNICE=%s\\nPWD=%s\\n' \"$*\" \"$$\" \"$NICE_VAL\" \"$PWD\" > \"{out}\"\n\
             for k in PYTHONPATH PYTHONHOME PYTHONUSERBASE PYTHONWARNINGS PYTHONIOENCODING \
               PYTHONSAFEPATH PYTHONNOUSERSITE GNUMAKEFLAGS MFLAGS MAKEFLAGS MAKEOPTS \
               SANDBOX_ACTIVE SANDBOX_ON PORTAGE_QUIET EBUILD_DEFAULT_OPTS \
               PORTAGE_CONFIGROOT ROOT EPREFIX SYSROOT; do\n\
               eval \"v=\\${{$k-__UNSET__}}\"\n\
               printf '%s=%s\\n' \"$k\" \"$v\" >> \"{out}\"\n\
             done\n\
             sleep 0.15\n",
            out = env_dump.display(),
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_ebuild, fs::Permissions::from_mode(0o755)).unwrap();

    let mut cfg = PortageConfig {
        config_root: PathBuf::from("/"),
        root: PathBuf::from("/"),
        eprefix: "/opt/pfx".into(),
        ..PortageConfig::default()
    };
    cfg.make_conf.insert("PORTAGE_NICENESS".into(), "5".into());
    cfg.make_conf.insert(
        "PORTAGE_IONICE_COMMAND".into(),
        format!("{} -c 3 -p ${{PID}}", fake_ionice.display()),
    );
    let parent_nice = {
        #[allow(unsafe_code)]
        unsafe {
            libc::getpriority(libc::PRIO_PROCESS, 0)
        }
    };
    let expected_nice = parent_nice.saturating_add(5).clamp(-20, 19);

    let runner = PortageBuildRunner::new(PortageRunnerConfig {
        ebuild_bin: fake_ebuild.clone(),
        config_root: PathBuf::from("/"),
        root: PathBuf::from("/"),
        portage_tmpdir: base.join("tmp"),
        log_dir: base.join("logs"),
        portage_config: Some(cfg),
    });
    let task = BuildTask {
        cpv: "app-misc/demo-1.0".into(),
        slot: "0".into(),
        ebuild_path: base.join("demo-1.0.ebuild"),
        repo: Some("gentoo".into()),
        defined_phases: vec!["compile".into(), "install".into()],
        ..BuildTask::default()
    };
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (brt, cancel) = dummy_build_ctx();
    rt.block_on(runner.build(&task, &BuildEnv::default(), None, brt, cancel))
        .unwrap();

    let dumped = fs::read_to_string(&env_dump).unwrap();
    assert!(dumped.contains("ARGS=--ignore-default-opts "));
    assert!(dumped.contains("PWD=/\n"), "{dumped}");
    assert!(dumped.contains("PYTHONNOUSERSITE=1\n"), "{dumped}");
    for scrubbed in [
        "PYTHONPATH",
        "PYTHONHOME",
        "PYTHONUSERBASE",
        "PYTHONWARNINGS",
        "PYTHONIOENCODING",
        "PYTHONSAFEPATH",
        "GNUMAKEFLAGS",
        "MFLAGS",
        "MAKEFLAGS",
        "MAKEOPTS",
        "SANDBOX_ACTIVE",
        "SANDBOX_ON",
        "PORTAGE_QUIET",
        "EBUILD_DEFAULT_OPTS",
    ] {
        assert!(
            dumped.contains(&format!("{scrubbed}=__UNSET__\n")),
            "expected {scrubbed} scrubbed, got:\n{dumped}"
        );
    }
    assert!(dumped.contains("PORTAGE_CONFIGROOT=/\n"), "{dumped}");
    assert!(dumped.contains("ROOT=/\n"), "{dumped}");
    assert!(dumped.contains("EPREFIX=/opt/pfx\n"), "{dumped}");
    assert!(dumped.contains("SYSROOT=/\n"), "{dumped}");
    assert!(
        dumped.contains(&format!("NICE={expected_nice}\n")),
        "expected child nice={expected_nice}, got:\n{dumped}"
    );
    let child_pid = dumped.lines().find_map(|l| l.strip_prefix("PID=")).unwrap();
    let ionice_args = fs::read_to_string(&ionice_log).unwrap();
    assert_eq!(ionice_args.trim(), format!("-c 3 -p {child_pid}"));

    // 2. E3-10 fail-clean: deletes build_dir on failure when fail-clean is active
    //    and noclean is not; retains when noclean is enabled.
    let tmpdir = base.join("fc-tmp");
    let bdir = tmpdir.join("portage/app-misc/failpkg-1.0");
    let fail_bin = base.join("fail-ebuild.sh");
    fs::write(
        &fail_bin,
        format!(
            "#!/bin/sh\nmkdir -p \"{}\"\necho dirty > \"{}/marker\"\nexit 1\n",
            bdir.display(),
            bdir.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&fail_bin, fs::Permissions::from_mode(0o755)).unwrap();

    let mut fc_cfg = PortageConfig::default();
    fc_cfg
        .make_conf
        .insert("PORTAGE_TMPDIR".into(), tmpdir.display().to_string());
    fc_cfg
        .make_conf
        .insert("FEATURES".into(), "fail-clean".into());
    fc_cfg.features.insert("fail-clean".into());
    let fc_runner = PortageBuildRunner::new(PortageRunnerConfig {
        ebuild_bin: fail_bin.clone(),
        config_root: base.join("cfg"),
        root: base.join("root"),
        portage_tmpdir: tmpdir.clone(),
        log_dir: base.join("fc-logs"),
        portage_config: Some(fc_cfg.clone()),
    });
    let fc_task = BuildTask {
        cpv: "app-misc/failpkg-1.0".into(),
        slot: "0".into(),
        ebuild_path: base.join("failpkg-1.0.ebuild"),
        repo: Some("gentoo".into()),
        defined_phases: vec!["compile".into()],
        ..BuildTask::default()
    };
    let (brt, cancel) = dummy_build_ctx();
    assert!(
        rt.block_on(fc_runner.build(&fc_task, &BuildEnv::default(), None, brt, cancel))
            .is_err()
    );
    assert!(
        !bdir.exists(),
        "FEATURES=fail-clean must remove failed build_dir"
    );

    // With noclean active (via env_overrides), build_dir MUST be preserved.
    fc_cfg
        .env_overrides
        .insert("FEATURES".into(), "noclean".into());
    let noclean_runner = PortageBuildRunner::new(PortageRunnerConfig {
        ebuild_bin: fail_bin,
        config_root: base.join("cfg"),
        root: base.join("root"),
        portage_tmpdir: tmpdir,
        log_dir: base.join("fc-logs"),
        portage_config: Some(fc_cfg),
    });
    let (brt, cancel) = dummy_build_ctx();
    assert!(
        rt.block_on(noclean_runner.build(&fc_task, &BuildEnv::default(), None, brt, cancel))
            .is_err()
    );
    assert!(
        bdir.join("marker").is_file(),
        "FEATURES=noclean must preserve failed build_dir even with fail-clean"
    );

    // 3. E3-06: should_run_tests must NOT force "test" when IUSE="test" is
    //    disabled via package.use `-test`, profile use.mask, or RESTRICT="test".
    let eb_iuse = base.join("iuse-test-1.0.ebuild");
    fs::write(&eb_iuse, "EAPI=8\nIUSE=\"test foo\"\nSLOT=\"0\"\n").unwrap();
    let eb_restrict = base.join("restrict-test-1.0.ebuild");
    fs::write(
        &eb_restrict,
        "EAPI=8\nIUSE=\"test\"\nRESTRICT=\"test\"\nSLOT=\"0\"\n",
    )
    .unwrap();
    let eb_no_iuse = base.join("no-iuse-1.0.ebuild");
    fs::write(&eb_no_iuse, "EAPI=8\nIUSE=\"foo\"\nSLOT=\"0\"\n").unwrap();

    let mut tcfg = PortageConfig::default();
    tcfg.make_conf.insert("FEATURES".into(), "test".into());
    tcfg.features.insert("test".into());
    tcfg.user_package_use
        .push(("app-misc/iuse-test".into(), vec!["-test".into()]));
    let trunner = PortageBuildRunner::from_config(&tcfg);
    let mk_t = |cpv: &str, eb: &Path| BuildTask {
        cpv: cpv.into(),
        slot: "0".into(),
        ebuild_path: eb.to_path_buf(),
        repo: Some("gentoo".into()),
        defined_phases: vec!["compile".into(), "test".into(), "install".into()],
        run_tests: true,
        ..BuildTask::default()
    };
    assert!(
        !trunner.should_run_tests(&mk_t("app-misc/iuse-test-1.0", &eb_iuse)),
        "package.use `-test` must prevent passing `test` to ebuild(1)"
    );
    assert!(
        !trunner.should_run_tests(&mk_t("app-misc/restrict-test-1.0", &eb_restrict)),
        "RESTRICT=test must prevent passing `test` to ebuild(1)"
    );
    assert!(
        trunner.should_run_tests(&mk_t("app-misc/no-iuse-1.0", &eb_no_iuse)),
        "ebuild without IUSE=test or RESTRICT=test runs tests under FEATURES=test"
    );

    // ALLOW_TEST="all" in env_overrides beats package.env ALLOW_TEST="none" (E2-01 + E3-06).
    tcfg.user_package_env
        .push(("app-misc/restrict-test".into(), vec!["notest.conf".into()]));
    tcfg.env_files.insert(
        "notest.conf".into(),
        BTreeMap::from([("ALLOW_TEST".into(), "none".into())]),
    );
    tcfg.env_overrides.insert("ALLOW_TEST".into(), "all".into());
    let trunner_allow = PortageBuildRunner::from_config(&tcfg);
    assert!(
        trunner_allow.should_run_tests(&mk_t("app-misc/restrict-test-1.0", &eb_restrict)),
        "env ALLOW_TEST=all must beat package.env ALLOW_TEST=none"
    );

    // E1-09 regression guard: ensure_packdebug_tarball scrubs TAR_OPTIONS/XZ_OPT/XZ_DEFAULTS & sets LC_ALL=C.
    let src = include_str!("portage_runner.rs");
    assert!(src.contains(".env_remove(\"TAR_OPTIONS\")"));
    assert!(src.contains(".env_remove(\"XZ_OPT\")"));
    assert!(src.contains(".env_remove(\"XZ_DEFAULTS\")"));
    assert!(src.contains(".env(\"LC_ALL\", \"C\")"));
    assert!(src.contains(".arg(\"--force-local\")"));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn par4_par7_sec4_precomputed_test_meta_multiline_iuse_buildpkg_live_and_packdebug_hardening() {
    let dir = std::env::temp_dir().join(format!(
        "mortis-runner-w4-{}-{}",
        std::process::id(),
        LOG_SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 1. PAR-4: ebuild inherits `IUSE="test"` from eclass (`virtualx`), so raw `.ebuild`
    //    omits `test` while declaring `RESTRICT="!test? ( test )"`. With `test_meta_precomputed = true`
    //    (from Scheduler's md5-cache metadata), `should_run_tests` MUST trust `task.run_tests`.
    let dconf_eb = dir.join("dconf-0.49.0.ebuild");
    fs::write(
        &dconf_eb,
        "EAPI=8\ninherit virtualx\nIUSE=\"gtk-doc\"\nRESTRICT=\"!test? ( test )\"\nSLOT=\"0\"\n",
    )
    .unwrap();
    let mut tcfg = PortageConfig::default();
    tcfg.make_conf.insert("FEATURES".into(), "test".into());
    tcfg.features.insert("test".into());
    let trunner = PortageBuildRunner::from_config(&tcfg);
    let precomputed_task = BuildTask {
        cpv: "gnome-base/dconf-0.49.0".into(),
        slot: "0".into(),
        ebuild_path: dconf_eb,
        repo: Some("gentoo".into()),
        defined_phases: vec!["compile".into(), "test".into(), "install".into()],
        run_tests: true,
        test_meta_precomputed: true,
        ..BuildTask::default()
    };
    assert!(
        trunner.should_run_tests(&precomputed_task),
        "PAR-4: precomputed md5-cache test decision must not be overridden by raw ebuild scan"
    );

    // 1b. PAR-4 fallback: standalone caller (`test_meta_precomputed: false`) with multiline IUSE.
    let multi_eb = dir.join("multi-1.0.ebuild");
    fs::write(
        &multi_eb,
        "EAPI=8\nIUSE=\"\n\tgtk-doc\n\ttest\n\tdebug\n\"\nRESTRICT=\"\n\t!test? ( test )\n\"\nSLOT=\"0\"\n",
    )
    .unwrap();
    let scanned = scan_ebuild_test_meta(&multi_eb).expect("multiline ebuild scanned");
    assert!(
        scanned.iuse.iter().any(|e| e.flag == "test"),
        "PAR-4: multiline IUSE must include test: {:?}",
        scanned.iuse
    );
    let fallback_task = BuildTask {
        cpv: "app-misc/multi-1.0".into(),
        slot: "0".into(),
        ebuild_path: multi_eb,
        repo: Some("gentoo".into()),
        defined_phases: vec!["compile".into(), "test".into(), "install".into()],
        run_tests: true,
        test_meta_precomputed: false,
        ..BuildTask::default()
    };
    assert!(
        trunner.should_run_tests(&fallback_task),
        "PAR-4: multiline IUSE=test fallback must allow src_test under FEATURES=test"
    );

    // 2. PAR-7: `FEATURES="-buildpkg-live"` disables binpkg creation for `is_live` ebuilds.
    let mut live_task = BuildTask {
        cpv: "app-misc/livepkg-9999".into(),
        slot: "0".into(),
        ebuild_path: dir.join("livepkg-9999.ebuild"),
        repo: Some("gentoo".into()),
        defined_phases: vec!["compile".into(), "install".into()],
        in_system: true,
        is_live: true,
        ..BuildTask::default()
    };
    let mut bcfg = PortageConfig::default();
    bcfg.features.insert("buildpkg".into());
    // Without `buildpkg-live`, live package skips packaging.
    assert!(!PortageBuildRunner::from_config(&bcfg).should_build_pkg(&live_task));
    // With `buildpkg-live`, live package builds binpkg.
    bcfg.features.insert("buildpkg-live".into());
    assert!(PortageBuildRunner::from_config(&bcfg).should_build_pkg(&live_task));
    // `package.env` `FEATURES="-buildpkg-live"` disables it per package.
    bcfg.user_package_env
        .push(("app-misc/livepkg".into(), vec!["nolive.conf".into()]));
    bcfg.env_files.insert(
        "nolive.conf".into(),
        std::collections::BTreeMap::from([("FEATURES".into(), "-buildpkg-live".into())]),
    );
    assert!(!PortageBuildRunner::from_config(&bcfg).should_build_pkg(&live_task));
    // `buildsyspkg` without `buildpkg-live` also skips live `@system` packages.
    let mut scfg = PortageConfig::default();
    scfg.features.insert("buildsyspkg".into());
    assert!(!PortageBuildRunner::from_config(&scfg).should_build_pkg(&live_task));
    // Non-live package still builds binpkg without `buildpkg-live`.
    live_task.is_live = false;
    assert!(PortageBuildRunner::from_config(&scfg).should_build_pkg(&live_task));

    // 3. SEC-4: `ensure_packdebug_tarball` stages outside `PORTAGE_BUILDDIR`, resists
    //    planted `temp/.tarball` symlink, and handles colons in `PORTAGE_BUILDDIR` (`--force-local`).
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let victim_dir = dir.join("victim-dir");
    fs::create_dir_all(&victim_dir).unwrap();
    let bdir = dir.join("host:colon/app-misc/dbg-1.0");
    let image_dir = bdir.join("image");
    let binfo = bdir.join("build-info");
    fs::create_dir_all(image_dir.join("usr/lib/debug")).unwrap();
    fs::create_dir_all(bdir.join("temp")).unwrap();
    fs::create_dir_all(&binfo).unwrap();
    fs::write(image_dir.join("usr/lib/debug/app.debug"), b"debug-syms").unwrap();
    fs::write(binfo.join("BUILD_ID"), "42\n").unwrap();
    // Attacker plants `temp/.tarball -> victim_dir` inside portage-owned build_dir!
    symlink(&victim_dir, bdir.join("temp/.tarball")).unwrap();

    rt.block_on(ensure_packdebug_tarball(
        &bdir,
        &image_dir,
        &binfo,
        Path::new(""),
        "app-misc/dbg-1.0",
    ))
    .expect("packdebug should stage in private 0700 dir and succeed");
    assert!(
        fs::read_dir(&victim_dir).unwrap().next().is_none(),
        "SEC-4: planted temp/.tarball symlink target must remain untouched"
    );
    assert!(
        image_dir
            .join("usr/lib/debug/.tarball/app-misc/dbg/dbg-1.0-42-debug.tar.xz")
            .is_file(),
        "packdebug tarball must be installed into image/usr/lib/debug/.tarball"
    );

    let _ = fs::remove_dir_all(&dir);
}
