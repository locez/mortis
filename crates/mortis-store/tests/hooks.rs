//! Integration tests for lifecycle hooks discovery, strict `[hook]` INI
//! validation, path normalization, security target verification, and pure-Rust
//! `watch`/`stamp` `stat` fast-path (`docs/HOOKS.md` §2.1–§2.5, §3.2).

use std::fs::{self, File};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_plan::{HookEvent, HookOnError};
use mortis_store::hooks::{
    DEFAULT_HOOK_TIMEOUT_SECS, FileTimestamp, HookLoadError, HookSecurityError, StampUpdateOutcome,
    WatchVerdict, auto_stamp_path, check_watch_freshness, discover_hooks, is_effective_root,
    normalize_abs_path, parse_hook_manifest, refresh_auto_stamp_after_write, update_auto_stamp,
    verify_root_safe_executable, verify_root_safe_target,
};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-hooks-int-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
        p
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[allow(unsafe_code)]
fn set_path_mtime(path: &Path, secs: i64, nanos: i64) {
    let f = File::open(path).unwrap();
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: secs as libc::time_t,
            tv_nsec: nanos as libc::c_long,
        },
    ];
    // SAFETY: `f` is a valid open descriptor and `times` is a valid 2-element array.
    let rc = unsafe { libc::futimens(f.as_raw_fd(), times.as_ptr()) };
    assert_eq!(rc, 0, "futimens failed on {}", path.display());
}

#[allow(unsafe_code)]
fn set_symlink_mtime(path: &Path, secs: i64, nanos: i64) {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let c_path = CString::new(path.as_os_str().as_bytes()).unwrap();
    let times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_OMIT,
        },
        libc::timespec {
            tv_sec: secs as libc::time_t,
            tv_nsec: nanos as libc::c_long,
        },
    ];
    // SAFETY: `c_path` is NUL-terminated and `times` is initialized.
    let rc = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            times.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    assert_eq!(rc, 0, "utimensat failed on {}", path.display());
}

#[test]
fn normalize_abs_path_handles_lexical_collapse_trailing_slashes_and_nonexistent_paths() {
    let cwd = Path::new("/home/alice/work");
    assert_eq!(normalize_abs_path(Path::new("/"), cwd), PathBuf::from("/"));
    assert_eq!(
        normalize_abs_path(Path::new("///"), cwd),
        PathBuf::from("/")
    );
    assert_eq!(
        normalize_abs_path(Path::new("/mnt/newroot/"), cwd),
        PathBuf::from("/mnt/newroot")
    );
    assert_eq!(
        normalize_abs_path(Path::new("/mnt/a/../b/./c///"), cwd),
        PathBuf::from("/mnt/b/c")
    );
    assert_eq!(
        normalize_abs_path(Path::new("/../../x"), cwd),
        PathBuf::from("/x")
    );
    assert_eq!(
        normalize_abs_path(Path::new("rel/./sub/../target/"), cwd),
        PathBuf::from("/home/alice/work/rel/target")
    );
    assert_eq!(
        normalize_abs_path(Path::new(""), cwd),
        PathBuf::from("/home/alice/work")
    );
    assert_eq!(
        auto_stamp_path(Path::new("/"), "demo"),
        PathBuf::from("/var/cache/mortis/hooks/demo.stamp")
    );
    assert_eq!(
        auto_stamp_path(Path::new("/mnt/stage3/"), "demo"),
        PathBuf::from("/mnt/stage3/var/cache/mortis/hooks/demo.stamp")
    );
}

#[test]
fn parse_hook_manifest_validates_strict_ini_quoting_comments_and_schema() {
    let p = Path::new("/etc/mortis/hooks.d/10-demo.conf");
    let valid = concat!(
        "# leading comment\n",
        "   ; indented semicolon comment\n",
        "\n",
        "[future_section]\n",
        "ignored_key = anything\n",
        "\n",
        "[hook]\n",
        "name = demo.hook_1-a\n",
        "events = pre-resolve, config-writer pre-resolve post-weave\n",
        "command = /usr/local/bin/demo-ctl --msg \"hello # literal; \\\"q\\\" \\\\x\" 'a b' c\\ d\n",
        "watch = \"/path/with space\" /etc/host.conf\n",
        "stamp = '/var/lib/demo app/state.json'\n",
        "timeout = 45\n",
        "on_error = warn\n",
        "unknown_future_key = 123\n",
    );

    let (m, warnings) = parse_hook_manifest(p, valid.as_bytes()).unwrap();
    assert_eq!(m.name, "demo.hook_1-a");
    assert_eq!(
        m.events,
        vec![
            HookEvent::PreResolve,
            HookEvent::ConfigWriter,
            HookEvent::PostWeave,
        ]
    );
    assert_eq!(
        m.command,
        vec![
            "/usr/local/bin/demo-ctl",
            "--msg",
            "hello # literal; \"q\" \\x",
            "a b",
            "c d",
        ]
    );
    assert_eq!(
        m.watch,
        vec![
            PathBuf::from("/path/with space"),
            PathBuf::from("/etc/host.conf"),
        ]
    );
    assert_eq!(m.stamp, Some(PathBuf::from("/var/lib/demo app/state.json")));
    assert_eq!(m.timeout, 45);
    assert_eq!(m.on_error, Some(HookOnError::Warn));
    assert_eq!(
        m.effective_on_error(HookEvent::PreResolve),
        HookOnError::Warn
    );
    assert_eq!(warnings.len(), 2);
    assert!(warnings[0].contains("future_section"));
    assert!(warnings[1].contains("unknown_future_key"));

    // Defaults when timeout / on_error omitted, and warnings when watch/stamp do not apply.
    let minimal_post = concat!(
        "[hook]\n",
        "name = notify\n",
        "events = post-weave post-prune\n",
        "command = /usr/bin/true\n",
        "watch = /ignored/path\n",
        "stamp = /ignored/stamp\n",
    );
    let (m2, w2) = parse_hook_manifest(p, minimal_post.as_bytes()).unwrap();
    assert_eq!(m2.timeout, DEFAULT_HOOK_TIMEOUT_SECS);
    assert_eq!(m2.on_error, None);
    assert_eq!(
        m2.effective_on_error(HookEvent::PostWeave),
        HookOnError::Warn
    );
    assert_eq!(
        m2.effective_on_error(HookEvent::PreResolve),
        HookOnError::Abort
    );
    assert!(m2.watch.is_empty());
    assert!(m2.stamp.is_none());
    assert_eq!(w2.len(), 2);

    // Stamp without watch on pre-resolve warns and is ignored.
    let stamp_no_watch = concat!(
        "[hook]\n",
        "name = pre\n",
        "events = pre-resolve\n",
        "command = /usr/bin/true\n",
        "stamp = /var/lib/x.stamp\n",
    );
    let (m3, w3) = parse_hook_manifest(p, stamp_no_watch.as_bytes()).unwrap();
    assert!(m3.stamp.is_none());
    assert_eq!(w3.len(), 1);

    // Error cases
    assert!(matches!(
        parse_hook_manifest(p, b"[hook]\nname = \xff\n"),
        Err(HookLoadError::InvalidUtf8 { .. })
    ));
    for bad in [
        "name = before-section\n[hook]\nevents = pre-resolve\ncommand = /bin/true\n",
        "[hook\nname = a\nevents = pre-resolve\ncommand = /bin/true\n",
        "[hook]\nname = a\n[hook]\nevents = pre-resolve\ncommand = /bin/true\n",
        "[hook]\nname = a\nname = b\nevents = pre-resolve\ncommand = /bin/true\n",
        "[hook]\nname = ..\nevents = pre-resolve\ncommand = /bin/true\n",
        "[hook]\nname = bad/name\nevents = pre-resolve\ncommand = /bin/true\n",
        "[hook]\nname = a\nevents = unknown-event\ncommand = /bin/true\n",
        "[hook]\nname = a\nevents = pre-resolve\ncommand = relative/bin\n",
        "[hook]\nname = a\nevents = pre-resolve\ncommand = /bin/true 'unclosed\n",
        "[hook]\nname = a\nevents = pre-resolve\ncommand = /bin/true\nwatch = relative/path\n",
        "[hook]\nname = a\nevents = pre-resolve\ncommand = /bin/true\nwatch = /abs\nstamp = /a /b\n",
        "[hook]\nname = a\nevents = pre-resolve\ncommand = /bin/true\nwatch = /abs\nstamp = rel\n",
        "[hook]\nname = a\nevents = pre-resolve\ncommand = /bin/true\ntimeout = 0\n",
        "[hook]\nname = a\nevents = pre-resolve\ncommand = /bin/true\non_error = ignore\n",
    ] {
        assert!(
            parse_hook_manifest(p, bad.as_bytes()).is_err(),
            "expected error for manifest:\n{bad}"
        );
    }
}

#[test]
fn discover_hooks_sorting_filtering_duplicate_name_config_writer_and_fail_closed() {
    let tmp = TempRoot::new("discover");

    // Non-existent hooks.d -> silent empty no-op.
    let empty = discover_hooks(&tmp.0, true).unwrap();
    assert!(empty.hooks.is_empty() && empty.warnings.is_empty());

    // Populate hooks.d with valid manifests, dotfiles, subdirs, non-.conf files.
    tmp.write(
        "etc/mortis/hooks.d/20-second.conf",
        "[hook]\nname = second\nevents = config-writer post-weave\ncommand = /usr/bin/true\n",
    );
    tmp.write(
        "etc/mortis/hooks.d/10-first.conf",
        "[hook]\nname = first\nevents = pre-resolve config-writer\ncommand = /usr/bin/true\n",
    );
    tmp.write(
        "etc/mortis/hooks.d/.05-hidden.conf",
        "invalid syntax that must be ignored\n",
    );
    tmp.write(
        "etc/mortis/hooks.d/30-disabled.conf.bak",
        "invalid syntax that must be ignored\n",
    );
    tmp.write("etc/mortis/hooks.d/README", "docs\n");
    fs::create_dir_all(tmp.0.join("etc/mortis/hooks.d/99-subdir.conf")).unwrap();

    if !is_effective_root() {
        let disc = discover_hooks(&tmp.0, true).unwrap();
        assert_eq!(
            disc.hooks
                .iter()
                .map(|h| h.name.as_str())
                .collect::<Vec<_>>(),
            ["first", "second"]
        );
        // Only the first hook owns config-writer; second triggers a warning.
        assert_eq!(disc.config_writer().unwrap().name, "first");
        assert_eq!(disc.for_event(HookEvent::ConfigWriter).len(), 1);
        assert_eq!(disc.for_event(HookEvent::PostWeave).len(), 1);
        assert!(
            disc.warnings.iter().any(|w| w.contains("second")
                && w.contains("first")
                && w.contains("config-writer"))
        );

        // Duplicate name fails closed when fail_closed == true, naming both files.
        tmp.write(
            "etc/mortis/hooks.d/30-dup.conf",
            "[hook]\nname = first\nevents = post-prune\ncommand = /usr/bin/true\n",
        );
        let err = discover_hooks(&tmp.0, true).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("10-first.conf") && msg.contains("30-dup.conf"));

        // With fail_closed == false (unprivileged read-only), broken/dup manifests
        // emit warnings and are skipped while valid manifests remain loaded.
        tmp.write("etc/mortis/hooks.d/40-broken.conf", "not valid ini\n");
        let relaxed = discover_hooks(&tmp.0, false).unwrap();
        assert_eq!(
            relaxed
                .hooks
                .iter()
                .map(|h| h.name.as_str())
                .collect::<Vec<_>>(),
            ["first", "second"]
        );
        assert!(relaxed.warnings.iter().any(|w| w.contains("30-dup.conf")));
        assert!(
            relaxed
                .warnings
                .iter()
                .any(|w| w.contains("40-broken.conf"))
        );
    }
}

#[test]
fn root_safe_target_and_executable_enforce_root_chain() {
    // /etc/hosts and /usr/bin/true (or /bin/true) are root-owned 0644/0755 on Linux.
    if Path::new("/etc/hosts").is_file() {
        let resolved = verify_root_safe_target(Path::new("/etc/hosts")).unwrap();
        assert_eq!(resolved, PathBuf::from("/etc/hosts"));
        assert!(matches!(
            verify_root_safe_executable(Path::new("/etc/hosts")),
            Err(HookSecurityError::NotExecutable { .. })
        ));
    }
    let true_bin = [Path::new("/usr/bin/true"), Path::new("/bin/true")]
        .into_iter()
        .find(|p| p.is_file());
    if let Some(bin) = true_bin {
        assert!(verify_root_safe_executable(bin).is_ok());
    }

    // Anything under /tmp fails root-safety check because /tmp is 01777 (world-writable).
    let tmp = TempRoot::new("root-safe");
    let f = tmp.write("package.use", "cat/pkg foo\n");
    assert!(matches!(
        verify_root_safe_target(&f),
        Err(HookSecurityError::UnsafePermissions { .. } | HookSecurityError::UnsafeOwner { .. })
    ));
    assert!(matches!(
        verify_root_safe_target(Path::new("relative/file")),
        Err(HookSecurityError::NotAbsolute { .. })
    ));
}

#[test]
fn watch_fast_path_symlinks_cycles_vcs_nanoseconds_and_race_free_stamp() {
    let tmp = TempRoot::new("watch");
    let cfg_file = tmp.write("host/host.conf", "v1\n");
    let mixins = tmp.0.join("host/mixins");
    fs::create_dir_all(&mixins).unwrap();
    let external_target = tmp.write("external/frag.conf", "f1\n");
    let frag_link = mixins.join("frag.conf");
    symlink(&external_target, &frag_link).unwrap();
    // Directory symlink cycle inside watched dir MUST NOT infinite-loop.
    symlink(&mixins, mixins.join("self-loop")).unwrap();
    // VCS directory inside watched dir MUST be ignored.
    let git_head = tmp.write("host/mixins/.git/HEAD", "ref: refs/heads/main\n");

    // Set deterministic nanosecond timestamps (all <= 1_700_000_000.500_000_000).
    let t0 = FileTimestamp {
        secs: 1_700_000_000,
        nanos: 500_000_000,
    };
    set_path_mtime(&cfg_file, t0.secs, t0.nanos);
    set_path_mtime(&external_target, t0.secs, t0.nanos - 100);
    set_symlink_mtime(&frag_link, t0.secs, t0.nanos - 200);
    set_symlink_mtime(&mixins.join("self-loop"), t0.secs, t0.nanos - 200);
    set_path_mtime(&mixins, t0.secs, t0.nanos - 10);
    // Make .git/HEAD much newer — must NOT trigger dirty!
    set_path_mtime(&git_head, t0.secs + 500, 0);

    let manifest_text = format!(
        "[hook]\nname = demo\nevents = pre-resolve config-writer\ncommand = /usr/bin/true\nwatch = {} {}\n",
        cfg_file.display(),
        mixins.display()
    );
    let (hook, _) = parse_hook_manifest(
        &tmp.0.join("etc/mortis/hooks.d/10-demo.conf"),
        manifest_text.as_bytes(),
    )
    .unwrap();

    // 1. Missing stamp -> dirty, but still captures T_watch = t0!
    let c1 = check_watch_freshness(&hook, &tmp.0, true);
    assert_eq!(c1.verdict, WatchVerdict::Dirty);
    assert!(c1.scan_complete);
    assert_eq!(c1.max_watch_mtime, Some(t0));

    // 2. read_only == true && changed == false leaves auto-stamp untouched.
    assert_eq!(
        update_auto_stamp(&hook, &tmp.0, &c1, true, false).unwrap(),
        StampUpdateOutcome::SkippedReadOnly
    );
    assert!(!auto_stamp_path(&tmp.0, "demo").exists());

    // 3. Concurrent edit happens AFTER pre-spawn scan c1 (t0 + 1ns) BEFORE update_auto_stamp.
    set_path_mtime(&cfg_file, t0.secs, t0.nanos + 1);
    let upd = update_auto_stamp(&hook, &tmp.0, &c1, false, true).unwrap();
    assert_eq!(upd, StampUpdateOutcome::Updated(t0));

    // 4. Because auto-stamp used pre-spawn T_watch (t0, NOT now!), the concurrent
    //    +1ns edit MUST still register as Dirty!
    let c2 = check_watch_freshness(&hook, &tmp.0, true);
    assert_eq!(c2.verdict, WatchVerdict::Dirty);
    assert_eq!(
        c2.max_watch_mtime,
        Some(FileTimestamp {
            secs: t0.secs,
            nanos: t0.nanos + 1
        })
    );

    // 5. Update stamp to c2's T_watch -> next check is Clean (even with newer .git/HEAD)!
    update_auto_stamp(&hook, &tmp.0, &c2, false, false).unwrap();
    let c3 = check_watch_freshness(&hook, &tmp.0, true);
    assert_eq!(c3.verdict, WatchVerdict::Clean);

    // 6. initial_config_ok == false forces Dirty even when T_watch <= T_stamp.
    let c_cold = check_watch_freshness(&hook, &tmp.0, false);
    assert_eq!(c_cold.verdict, WatchVerdict::Dirty);

    // 7. Modifying the external symlink target makes watch Dirty.
    set_path_mtime(&external_target, t0.secs + 1, 0);
    assert_eq!(
        check_watch_freshness(&hook, &tmp.0, true).verdict,
        WatchVerdict::Dirty
    );

    // 8. Post-config-writer refresh advances stamp to new T_watch -> Clean again!
    let refreshed = refresh_auto_stamp_after_write(&hook, &tmp.0).unwrap();
    assert_eq!(
        refreshed.outcome,
        StampUpdateOutcome::Updated(FileTimestamp {
            secs: t0.secs + 1,
            nanos: 0
        })
    );
    assert_eq!(
        check_watch_freshness(&hook, &tmp.0, true).verdict,
        WatchVerdict::Clean
    );

    // 9. Retargeting / touching the symlink itself (even when target is older)
    //    registers as Dirty via max(mtime(lstat), mtime(stat)).
    set_symlink_mtime(&frag_link, t0.secs + 2, 0);
    assert_eq!(
        check_watch_freshness(&hook, &tmp.0, true).verdict,
        WatchVerdict::Dirty
    );

    // 10. Dangling symlink inside watched dir -> Dirty + incomplete scan + blocks
    //     post-config-writer refresh, while pre-resolve update_auto_stamp falls
    //     back to pre-scan T_start (not `now`).
    symlink(tmp.0.join("missing-target"), mixins.join("dangling.conf")).unwrap();
    let c_dang = check_watch_freshness(&hook, &tmp.0, true);
    assert_eq!(c_dang.verdict, WatchVerdict::Dirty);
    assert!(!c_dang.scan_complete);
    assert!(c_dang.max_watch_mtime.is_none());
    let ref_dang = refresh_auto_stamp_after_write(&hook, &tmp.0).unwrap();
    assert_eq!(ref_dang.outcome, StampUpdateOutcome::SkippedIncompleteScan);
    let fallback_upd = update_auto_stamp(&hook, &tmp.0, &c_dang, false, true).unwrap();
    assert_eq!(fallback_upd, StampUpdateOutcome::Updated(c_dang.scan_start));

    // 10b. Symlink placed at auto-managed stamp path is refused via O_NOFOLLOW.
    let stamp_file = auto_stamp_path(&tmp.0, "demo");
    fs::remove_file(&stamp_file).unwrap();
    symlink(&cfg_file, &stamp_file).unwrap();
    assert!(matches!(
        update_auto_stamp(&hook, &tmp.0, &c2, false, true),
        Err(HookSecurityError::SymlinkNotAllowed { .. })
    ));
    fs::remove_file(&stamp_file).unwrap();

    // 11. Explicit stamp is strictly read-only to mortis.
    let explicit_stamp = tmp.0.join("external/state.stamp");
    let explicit_manifest = format!(
        "[hook]\nname = ext\nevents = pre-resolve config-writer\ncommand = /usr/bin/true\nwatch = {}\nstamp = {}\n",
        cfg_file.display(),
        explicit_stamp.display()
    );
    let (ext_hook, _) = parse_hook_manifest(
        &tmp.0.join("etc/mortis/hooks.d/20-ext.conf"),
        explicit_manifest.as_bytes(),
    )
    .unwrap();
    let c_ext = check_watch_freshness(&ext_hook, &tmp.0, true);
    assert_eq!(c_ext.verdict, WatchVerdict::Dirty);
    assert_eq!(
        update_auto_stamp(&ext_hook, &tmp.0, &c_ext, false, true).unwrap(),
        StampUpdateOutcome::SkippedExplicit
    );
    assert!(
        !explicit_stamp.exists(),
        "mortis must never create explicit stamp"
    );
    assert_eq!(
        refresh_auto_stamp_after_write(&ext_hook, &tmp.0)
            .unwrap()
            .outcome,
        StampUpdateOutcome::SkippedExplicit
    );

    // 12. Unprivileged EACCES on cache dir skips auto-stamp cleanly without error.
    if !is_effective_root() {
        let ro_root = TempRoot::new("ro-cache");
        let ro_var = ro_root.0.join("var");
        fs::create_dir_all(&ro_var).unwrap();
        fs::set_permissions(&ro_var, fs::Permissions::from_mode(0o555)).unwrap();
        let ro_outcome = update_auto_stamp(&hook, &ro_root.0, &c2, false, true).unwrap();
        fs::set_permissions(&ro_var, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(ro_outcome, StampUpdateOutcome::SkippedUnwritable);
    }
}
