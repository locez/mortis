use std::time::Duration;

use super::*;

#[test]
fn fifo_token_round_trip_and_drop_cleanup() {
    let js = FifoJobserver::new(4).expect("create FIFO jobserver");
    assert_eq!(js.capacity(), 4);
    assert_eq!(js.initial_tokens(), 3);
    let fifo_path = js.path().to_path_buf();
    let dir_path = js.dir().to_path_buf();
    assert!(fifo_path.exists());

    // Acquire all 3 tokens (N - 1); 4th attempt must report WouldBlock (None).
    let mut acquired = Vec::new();
    for _ in 0..3 {
        acquired.push(js.try_acquire_token().unwrap().expect("token expected"));
    }
    assert_eq!(acquired, vec![b'+', b'+', b'+']);
    assert_eq!(js.try_acquire_token().unwrap(), None);

    // Release tokens back and verify another reader can acquire them.
    for tok in acquired {
        js.release_token(tok).unwrap();
    }
    let external = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(&fifo_path)
        .unwrap();
    let mut buf = [0u8; 3];
    assert_eq!((&external).read(&mut buf).unwrap(), 3);
    assert_eq!(&buf, b"+++");
    (&external).write_all(&buf).unwrap();

    drop(external);
    drop(js);
    assert!(!fifo_path.exists(), "FIFO removed on drop");
    assert!(!dir_path.exists(), "private dir removed on drop");
}

#[test]
fn capacity_one_has_zero_explicit_tokens() {
    let js = FifoJobserver::new(1).unwrap();
    assert_eq!(js.initial_tokens(), 0);
    assert_eq!(js.try_acquire_token().unwrap(), None);
}

#[test]
fn makeflags_and_sandbox_write_formatting() {
    let js = FifoJobserver::new(4).unwrap();
    let p = js.path().display().to_string();

    assert_eq!(
        js.makeflags_value(None, 4),
        format!("-j4 --jobserver-auth=fifo:{p}")
    );
    assert_eq!(
        js.makeflags_value(Some("-w -j12 --jobserver-auth=3,4 -s"), 4),
        format!("-w -s -j4 --jobserver-auth=fifo:{p}")
    );
    // O-15 / E1-08: strip bare `-j`, `--jobs`, `--jobs=`, packed short flags,
    // legacy `--jobserver-fds=*`, and `--jobserver-style=*`.
    assert_eq!(
        js.makeflags_value(
            Some("-w -j --jobs --jobs= --jobserver-fds=3,4 --jobserver-style=fifo --keep-going"),
            4
        ),
        format!("-w --keep-going -j4 --jobserver-auth=fifo:{p}")
    );
    assert_eq!(
        js.makeflags_value(Some("kwj4 --jobserver-style pipe -s"), 4),
        format!("kw -s -j4 --jobserver-auth=fifo:{p}")
    );
    assert_eq!(
        js.makeflags_value(Some("-kj 8 -- -j9"), 4),
        format!("-k -j4 --jobserver-auth=fifo:{p} -- -j9")
    );
    assert_eq!(
        js.makeflags_value(Some("-- FOO=1"), 4),
        format!("-j4 --jobserver-auth=fifo:{p} -- FOO=1")
    );

    assert_eq!(js.sandbox_write_value(None), p);
    assert_eq!(
        js.sandbox_write_value(Some("/dev/null:/var/tmp")),
        format!("/dev/null:/var/tmp:{p}")
    );
    // No duplicate append when path already listed.
    assert_eq!(
        js.sandbox_write_value(Some(&format!("/dev/null:{p}"))),
        format!("/dev/null:{p}")
    );
    // E1-01: lossless non-UTF-8 SANDBOX_WRITE preservation.
    let raw_non_utf8 = OsString::from_vec(b"/dev/null:/tmp/bad\xff\xfedir".to_vec());
    let joined = js.sandbox_write_value_os(Some(&raw_non_utf8));
    assert!(
        joined
            .as_bytes()
            .starts_with(b"/dev/null:/tmp/bad\xff\xfedir:")
    );
    assert!(
        joined
            .as_bytes()
            .ends_with(js.path().as_os_str().as_bytes())
    );
}

#[test]
fn build_makeflags_with_jobserver_preserves_emake_flags_and_orders_before_double_dash() {
    let fifo = Path::new("/tmp/js.fifo");
    assert_eq!(
        build_makeflags_with_jobserver(Some("-j16 -l12 -Otarget -k"), 6, fifo),
        "-l12 -Otarget -k -j6 --jobserver-auth=fifo:/tmp/js.fifo"
    );
    assert_eq!(
        build_makeflags_with_jobserver(Some("-j16"), 4, fifo),
        "-j4 --jobserver-auth=fifo:/tmp/js.fifo"
    );
    assert_eq!(
        build_makeflags_with_jobserver(Some("-kj16 -Oline -- -j99 V=1"), 3, fifo),
        "-k -Oline -j3 --jobserver-auth=fifo:/tmp/js.fifo -- -j99 V=1"
    );
    assert_eq!(
        build_makeflags_with_jobserver(Some("  "), 0, fifo),
        "-j1 --jobserver-auth=fifo:/tmp/js.fifo"
    );
}

#[test]
fn e1_07_rejects_unsafe_tmpdir_chars_and_untraversable_root_dir_with_fallback() {
    let base = std::env::temp_dir().join(format!(
        "mortis-js-e107-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&base);
    let space_dir = base.join("has space");
    let colon_dir = base.join("has:colon");
    let private_dir = base.join("root-only");
    fs::create_dir_all(&space_dir).unwrap();
    fs::create_dir_all(&colon_dir).unwrap();
    fs::create_dir_all(&private_dir).unwrap();
    fs::set_permissions(&private_dir, Permissions::from_mode(0o700)).unwrap();

    assert_eq!(
        FifoJobserver::new_in(&space_dir, 4).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );
    assert_eq!(
        FifoJobserver::new_in(&colon_dir, 4).unwrap_err().kind(),
        io::ErrorKind::InvalidInput
    );

    // Simulate root running with a 0700 TMPDIR that portage (different uid/gid) cannot traverse.
    let other_gid = fs::metadata(&private_dir).unwrap().gid().wrapping_add(1);
    let other_uid = fs::metadata(&private_dir).unwrap().uid().wrapping_add(1);
    assert_eq!(
        validate_jobserver_base_dir(&private_dir, true, Some((Some(other_uid), other_gid)))
            .unwrap_err()
            .kind(),
        io::ErrorKind::PermissionDenied
    );

    // Fallback cleanly recovers on `/tmp` when preferred base dir has whitespace/`:`.
    let js = FifoJobserver::new_with_fallback(&space_dir, Path::new("/tmp"), 2).unwrap();
    assert!(js.dir().starts_with("/tmp"));
    drop(js);

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn journal_rollback_removes_fifo_cleanly() {
    let js = FifoJobserver::new(2).unwrap();
    let fifo = js.path().to_path_buf();
    let dir = js.dir().to_path_buf();
    let mut journal = Journal::default();
    js.register_in_journal(&mut journal);
    let failures = journal.rollback();
    assert!(failures.is_empty());
    assert!(!fifo.exists());
    assert!(!dir.exists());
    // Dropping afterwards must remain idempotent.
    drop(js);
}

#[test]
fn reseed_tokens_replenishes_leaked_tokens_to_initial_capacity() {
    let js = FifoJobserver::new(5).unwrap();
    assert_eq!(js.initial_tokens(), 4);

    // Simulate SIGKILLed children leaking 3 of the 4 tokens.
    for _ in 0..3 {
        assert_eq!(js.try_acquire_token().unwrap(), Some(b'+'));
    }
    assert_eq!(js.reseed_tokens().unwrap(), 3);

    // Full capacity (4 explicit tokens) is available again.
    for _ in 0..4 {
        assert_eq!(js.try_acquire_token().unwrap(), Some(b'+'));
    }
    assert_eq!(js.try_acquire_token().unwrap(), None);

    // Reseeding an empty FIFO restores all 4 tokens.
    assert_eq!(js.reseed_tokens().unwrap(), 4);
    assert_eq!(js.reseed_tokens().unwrap(), 0);
}

#[test]
fn userpriv_permissions_support_portage_group_and_refuse_world_writable_fallback() {
    let js = FifoJobserver::new(2).unwrap();
    let mode_of = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;

    // Non-root stays strictly 0700 / 0600.
    configure_userpriv_access(js.dir(), &js.handle, false, Some((Some(250), 250))).unwrap();
    assert_eq!(mode_of(js.dir()), 0o700);
    assert_eq!(mode_of(js.path()), 0o600);

    // Root with accessible group keeps dir owned by original UID (not switched to
    // portage UID!) with 0750 dir + 0660 FIFO.
    let self_meta = fs::metadata(js.dir()).unwrap();
    configure_userpriv_access(
        js.dir(),
        &js.handle,
        true,
        Some((Some(self_meta.uid().wrapping_add(1)), self_meta.gid())),
    )
    .unwrap();
    assert_eq!(fs::metadata(js.dir()).unwrap().uid(), self_meta.uid());
    assert_eq!(mode_of(js.dir()), 0o750);
    assert_eq!(mode_of(js.path()), 0o660);

    // Non-FIFO handle MUST be rejected fail-closed (`S-13`).
    let reg_path = js.dir().join("not-a-fifo");
    let reg_file = File::create(&reg_path).unwrap();
    assert_eq!(
        configure_userpriv_access(js.dir(), &reg_file, false, None)
            .unwrap_err()
            .kind(),
        io::ErrorKind::InvalidInput
    );
    let _ = fs::remove_file(&reg_path);

    // Root without portage group MUST fail closed (never chmod to world-writable 0666).
    let err = configure_userpriv_access(js.dir(), &js.handle, true, None).unwrap_err();
    assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
    assert_ne!(mode_of(js.path()), 0o666);

    // `open_fifo_nofollow` MUST reject a symlink pointing to the FIFO (`S-13`).
    let sym_fifo = js.dir().join("symlink.fifo");
    std::os::unix::fs::symlink(js.path(), &sym_fifo).unwrap();
    assert!(open_fifo_nofollow(&sym_fifo).is_err());
    let _ = fs::remove_file(&sym_fifo);
}

fn run_async<F: std::future::Future<Output = ()>>(fut: F) {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(fut);
}

#[test]
fn jobserver_vault_conservation_predrain_release_and_fionread() {
    run_async(async {
        let js = Arc::new(FifoJobserver::new(8).unwrap());
        let mut vault = JobserverVault::new(Arc::clone(&js)).unwrap();
        assert_eq!(vault.capacity(), 8);
        assert_eq!(vault.t_max(), 7);
        assert_eq!(vault.vault_len(), 0);
        assert_eq!(vault.target_vault(), 0);
        assert!(!vault.needs_reclaim());
        assert_eq!(vault.jobserver().path(), js.path());

        // Pre-drain before spawning 1st FIFO build at target=4 (1 implicit + 3 explicit).
        vault.reconcile(4, 1, 0);
        assert_eq!(vault.target_vault(), 4);
        assert_eq!(vault.vault_len(), 4);
        assert!(!vault.needs_reclaim());
        #[cfg(target_os = "linux")]
        {
            assert_eq!(vault.fionread_unread(), Some(3));
            assert_eq!(vault.active_fifo_workers(1), Some(1));
        }

        // Simulate a child borrowing 2 explicit tokens from the FIFO.
        let c1 = js.try_acquire_token().unwrap().expect("token 1");
        let c2 = js.try_acquire_token().unwrap().expect("token 2");
        #[cfg(target_os = "linux")]
        {
            assert_eq!(vault.fionread_unread(), Some(1));
            assert_eq!(vault.active_fifo_workers(1), Some(3));
        }

        // Non-FIFO build reserves 3 slots at target=4 -> desired_explicit=0, target_vault=7.
        // Synchronous pre-drain grabs the 1 idle byte; 2 remain held by child -> needs_reclaim.
        vault.reconcile(4, 1, 3);
        assert_eq!(vault.target_vault(), 7);
        assert_eq!(vault.vault_len(), 5);
        assert!(vault.needs_reclaim());

        // Release child tokens in background; wait_and_reclaim captures both via AsyncFd EPOLLIN.
        let js_bg = Arc::clone(&js);
        let releaser = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(15)).await;
            js_bg.release_token(c1).unwrap();
            tokio::time::sleep(Duration::from_millis(15)).await;
            js_bg.release_token(c2).unwrap();
        });
        let got = tokio::time::timeout(Duration::from_secs(2), vault.wait_and_reclaim())
            .await
            .expect("reclaim must not hang")
            .unwrap();
        releaser.await.unwrap();
        assert_eq!(got, 2);
        assert_eq!(vault.vault_len(), 7);
        assert!(!vault.needs_reclaim());
        assert_eq!(js.try_acquire_token().unwrap(), None);

        // Growing target_global_slots releases vaulted bytes without ever exceeding t_max.
        vault.reconcile(8, 1, 0);
        assert_eq!(vault.target_vault(), 0);
        assert_eq!(vault.vault_len(), 0);
        #[cfg(target_os = "linux")]
        assert_eq!(vault.fionread_unread(), Some(7));

        // Dropping a vault with withheld tokens returns them to the FIFO cleanly.
        vault.reconcile(2, 1, 0);
        assert_eq!(vault.vault_len(), 6);
        drop(vault);
        let mut back = 0usize;
        while js.try_acquire_token().unwrap().is_some() {
            back += 1;
        }
        assert_eq!(back, 7);
    });
}

#[test]
fn jobserver_vault_reseed_when_idle_recovers_leaked_tokens_and_clears_flags() {
    run_async(async {
        let js = Arc::new(FifoJobserver::new(6).unwrap());
        let mut vault = JobserverVault::new(Arc::clone(&js)).unwrap();
        vault.reconcile(4, 1, 0); // target_vault=2, FIFO=3
        assert_eq!(vault.vault_len(), 2);

        // Simulate SIGKILL leaking 2 explicit tokens from FIFO (leaving 1 in FIFO + 2 in vault = 3/5).
        assert_eq!(js.try_acquire_token().unwrap(), Some(b'+'));
        assert_eq!(js.try_acquire_token().unwrap(), Some(b'+'));
        vault.mark_suspected_leak();
        vault.set_drain_to_reseed(true);
        assert!(vault.suspected_leak());
        assert!(vault.drain_to_reseed());

        // Once active_fifo_builds == 0, reseed_when_idle restores exact t_max=5 for target=4 (3 FIFO, 2 vault).
        let leaked = vault.reseed_when_idle(4).unwrap();
        assert_eq!(leaked, 2);
        assert!(!vault.suspected_leak());
        assert!(!vault.drain_to_reseed());
        assert_eq!(vault.vault_len(), 2);
        assert_eq!(vault.target_vault(), 2);
        #[cfg(target_os = "linux")]
        assert_eq!(vault.fionread_unread(), Some(3));

        // Reseed at capacity=1 edge case (t_max=0) stays zero-token no-op.
        let js1 = Arc::new(FifoJobserver::new(1).unwrap());
        let mut v1 = JobserverVault::new(js1).unwrap();
        v1.reconcile(1, 1, 0);
        assert_eq!(v1.vault_len(), 0);
        assert!(!v1.needs_reclaim());
        assert_eq!(v1.reseed_when_idle(1).unwrap(), 0);
    });
}

#[cfg(target_os = "linux")]
#[test]
fn jobserver_vault_live_asyncfd_reclaim_against_make_and_ninja() {
    run_async(async {
        use tokio::process::Command;

        async fn assert_live_reclaim(
            vault: &mut JobserverVault,
            js: &FifoJobserver,
            mut cmd: Command,
            label: &str,
        ) {
            let Ok(mut child) = cmd
                .env(
                    "MAKEFLAGS",
                    build_makeflags_with_jobserver(None, 6, js.path()),
                )
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
            else {
                return;
            };
            tokio::time::sleep(Duration::from_millis(30)).await;
            vault.reconcile(1, 1, 0);
            let _ = tokio::time::timeout(Duration::from_secs(3), vault.wait_and_reclaim()).await;
            assert_eq!(
                vault.vault_len(),
                5,
                "AsyncFd EPOLLIN must capture all 5 tokens mid-build from {label}"
            );
            vault.reconcile(6, 1, 0);
            let status = tokio::time::timeout(Duration::from_secs(5), child.wait())
                .await
                .unwrap_or_else(|_| panic!("{label} must not deadlock"))
                .unwrap();
            assert!(status.success());
            assert_eq!(vault.fionread_unread(), Some(5));
        }

        let js = Arc::new(FifoJobserver::new(6).unwrap());
        let mut vault = JobserverVault::new(Arc::clone(&js)).unwrap();
        let mf = js.dir().join("Makefile");
        let targets = (0..12)
            .map(|i| format!("t{i}"))
            .collect::<Vec<_>>()
            .join(" ");
        fs::write(&mf, format!("all: {targets}\n{targets}:\n\t@sleep 0.08\n")).unwrap();
        let mut make_cmd = Command::new("make");
        make_cmd.arg("-f").arg(&mf);
        assert_live_reclaim(&mut vault, &js, make_cmd, "GNU Make").await;

        let ninja_13 = std::process::Command::new("ninja")
            .arg("--version")
            .output()
            .ok()
            .filter(|o| o.status.success())
            .and_then(|o| {
                let s = String::from_utf8_lossy(&o.stdout);
                let mut p = s.trim().split('.');
                let maj: u32 = p.next()?.parse().ok()?;
                let min: u32 = p.next()?.parse().ok()?;
                Some((maj, min) >= (1, 13))
            })
            .unwrap_or(false);
        if ninja_13 {
            let nf = js.dir().join("build.ninja");
            let ninja_src: String = std::iter::once("rule s\n  command = sleep 0.08\n".to_owned())
                .chain((0..12).map(|i| format!("build n{i}: s\n")))
                .collect();
            fs::write(&nf, ninja_src).unwrap();
            let mut ninja_cmd = Command::new("ninja");
            ninja_cmd.arg("-C").arg(js.dir()).arg("-f").arg(&nf);
            assert_live_reclaim(&mut vault, &js, ninja_cmd, "Ninja >= 1.13").await;
        }
    });
}
