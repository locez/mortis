use std::ffi::OsStr;
use std::os::unix::fs::symlink;
use std::process::Command;

use mortis_store::sys::env_scrub::{ScrubProfile, scrub_command_env_with_root};

use crate::sys_unix::is_writable;

use super::*;

fn mk_tmp(tag: &str) -> PathBuf {
    static SEQ: AtomicU64 = AtomicU64::new(0);
    let dir = std::env::temp_dir().join(format!(
        "mortis-finalize-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn write_fake_install_info(path: &Path, log: &Path, create_dir_file: bool) {
    let body = if create_dir_file {
        format!(
            "#!/bin/sh\n\
             printf '%s|%s|%s|%s|%s|%s\\n' \"$LC_ALL\" \"$LANG\" \"$LANGUAGE\" \"$(pwd)\" \"$1\" \"$2\" >> \"{}\"\n\
             df=\"${{1#--dir-file=}}\"\n\
             printf '%s\\n' \"$(basename \"$2\")\" >> \"$df\"\n",
            log.display()
        )
    } else {
        format!(
            "#!/bin/sh\n\
             printf '%s|%s\\n' \"$1\" \"$2\" >> \"{}\"\n\
             echo 'install-info: malformed input' >&2\n\
             exit 1\n",
            log.display()
        )
    };
    fs::write(path, body).unwrap();
    fs::set_permissions(path, Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn regen_info_dirs_matches_portage_filtering_backup_cleanup_and_env() {
    let tmp = mk_tmp("info-filter");
    let eroot = tmp.join("eroot");
    let info = eroot.join("usr/share/info");
    fs::create_dir_all(info.join("subdir")).unwrap();

    // Real info files (unsorted) + files that MUST be skipped.
    fs::write(info.join("zeta.info.gz"), b"z").unwrap();
    fs::write(info.join("alpha.info"), b"a").unwrap();
    fs::write(info.join("dircolors.info"), b"dc").unwrap();
    fs::write(info.join(".hidden.info"), b"h").unwrap();
    fs::write(info.join("dir"), b"stale-dir").unwrap();
    fs::write(info.join("dir.gz"), b"stale-dir-gz").unwrap();
    fs::write(info.join("dir.xz.old"), b"stale-old").unwrap();

    let fake_bin = tmp.join("install-info");
    let log = tmp.join("calls.log");
    write_fake_install_info(&fake_bin, &log, true);

    // Missing install-info binary is a silent no-op.
    regen_info_dirs_with(&eroot, &[], &tmp.join("missing-install-info"));
    assert_eq!(fs::read_to_string(info.join("dir")).unwrap(), "stale-dir");

    // Run with fake install-info and empty info_dirs (defaults to /usr/share/info).
    regen_info_dirs_with(&eroot, &[], &fake_bin);

    let lines: Vec<String> = fs::read_to_string(&log)
        .unwrap()
        .lines()
        .map(str::to_owned)
        .collect();
    let expected_df = format!("--dir-file={}", info.join("dir").display());
    assert_eq!(
        lines,
        vec![
            format!(
                "C|C|C|/|{expected_df}|{}",
                info.join("alpha.info").display()
            ),
            format!(
                "C|C|C|/|{expected_df}|{}",
                info.join("dircolors.info").display()
            ),
            format!(
                "C|C|C|/|{expected_df}|{}",
                info.join("zeta.info.gz").display()
            ),
        ]
    );
    assert_eq!(
        fs::read_to_string(info.join("dir")).unwrap(),
        "alpha.info\ndircolors.info\nzeta.info.gz\n"
    );
    // Old dir backups & stale .old cruft must all be removed.
    for gone in ["dir.old", "dir.gz", "dir.gz.old", "dir.xz.old"] {
        assert!(!info.join(gone).exists(), "{gone} should have been removed");
    }

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn resolve_install_info_prefers_host_skips_empty_path_and_requires_exec_bit() {
    let tmp = mk_tmp("info-resolve");
    let default_bin = tmp.join("host/usr/bin/install-info");
    let non_exec_dir = tmp.join("noexec");
    let exec_dir = tmp.join("exec");
    fs::create_dir_all(default_bin.parent().unwrap()).unwrap();
    fs::create_dir_all(&non_exec_dir).unwrap();
    fs::create_dir_all(&exec_dir).unwrap();

    // Non-executable default_bin and non-executable PATH candidate must be skipped.
    fs::write(&default_bin, b"#!/bin/sh\n").unwrap();
    fs::set_permissions(&default_bin, Permissions::from_mode(0o644)).unwrap();
    let non_exec = non_exec_dir.join("install-info");
    fs::write(&non_exec, b"#!/bin/sh\n").unwrap();
    fs::set_permissions(&non_exec, Permissions::from_mode(0o644)).unwrap();
    let good = exec_dir.join("install-info");
    fs::write(&good, b"#!/bin/sh\n").unwrap();
    fs::set_permissions(&good, Permissions::from_mode(0o755)).unwrap();

    // Empty leading PATH segment (`:noexec:exec`) must NEVER resolve CWD `./install-info`.
    let path_val = format!(":{}:{}", non_exec_dir.display(), exec_dir.display());
    assert_eq!(
        resolve_install_info_bin_with(&default_bin, Some(OsStr::new(&path_val))),
        Some(good.clone())
    );
    assert_eq!(
        resolve_install_info_bin_with(&default_bin, Some(OsStr::new(":"))),
        None
    );

    // Once host default_bin is executable, it wins over PATH.
    fs::set_permissions(&default_bin, Permissions::from_mode(0o755)).unwrap();
    assert_eq!(
        resolve_install_info_bin_with(&default_bin, Some(OsStr::new(&path_val))),
        Some(default_bin)
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn regen_info_dirs_skips_keepinfodir_and_restores_old_dir_when_all_fail() {
    let tmp = mk_tmp("info-guards");
    let eroot = tmp.join("eroot");
    let kept = eroot.join("usr/share/info-keep");
    let broken = eroot.join("usr/share/info-broken");
    fs::create_dir_all(&kept).unwrap();
    fs::create_dir_all(&broken).unwrap();

    fs::write(kept.join(".keepinfodir-custom"), b"").unwrap();
    fs::write(kept.join("foo.info"), b"f").unwrap();
    fs::write(kept.join("dir"), b"original-kept").unwrap();

    fs::write(broken.join("bad.info"), b"bad").unwrap();
    fs::write(broken.join("dir"), b"original-broken").unwrap();

    let fake_fail = tmp.join("install-info-fail");
    let log = tmp.join("fail.log");
    write_fake_install_info(&fake_fail, &log, false);

    regen_info_dirs_with(
        &eroot,
        &["/usr/share/info-keep", "/usr/share/info-broken"],
        &fake_fail,
    );

    let recorded = fs::read_to_string(&log).unwrap();
    assert!(!recorded.contains("info-keep"), ".keepinfodir must skip");
    assert!(recorded.contains("bad.info"));
    assert_eq!(
        fs::read_to_string(kept.join("dir")).unwrap(),
        "original-kept"
    );
    // Malformed info produced no new `dir` -> old `dir` restored and `dir.old` cleaned!
    assert_eq!(
        fs::read_to_string(broken.join("dir")).unwrap(),
        "original-broken"
    );
    assert!(!broken.join("dir.old").exists());

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn regen_info_dirs_real_install_info_generates_valid_dir_index() {
    if !Path::new(INSTALL_INFO_BIN).exists() {
        return;
    }
    let tmp = mk_tmp("info-real");
    let eroot = tmp.join("eroot");
    let info = eroot.join("usr/share/info");
    fs::create_dir_all(&info).unwrap();
    // Place a bogus non-executable/unrunnable target `<eroot>/usr/bin/install-info`
    // (simulating cross-arch ELF) to verify host `/usr/bin/install-info` runs instead!
    fs::create_dir_all(eroot.join("usr/bin")).unwrap();
    fs::write(
        eroot.join("usr/bin/install-info"),
        b"\x7fELF-cross-arch-bad",
    )
    .unwrap();
    fs::set_permissions(
        eroot.join("usr/bin/install-info"),
        Permissions::from_mode(0o755),
    )
    .unwrap();
    fs::write(
        info.join("mortis-demo.info"),
        b"This is mortis-demo.info, produced by test.\n\n\
          INFO-DIR-SECTION Miscellaneous\n\
          START-INFO-DIR-ENTRY\n\
          * MortisDemo: (mortis-demo).    Demo entry for parity test.\n\
          END-INFO-DIR-ENTRY\n\n\
          File: mortis-demo.info,  Node: Top,  Up: (dir)\n",
    )
    .unwrap();

    regen_info_dirs(&eroot, &[]);

    let dir_txt = fs::read_to_string(info.join("dir")).unwrap();
    assert!(
        dir_txt.contains("* MortisDemo: (mortis-demo)."),
        "unexpected dir content: {dir_txt}"
    );
    assert!(!info.join("dir.old").exists());

    // Read-only directory is skipped cleanly when non-writable.
    let ro_info = eroot.join("usr/share/info-ro");
    fs::create_dir_all(&ro_info).unwrap();
    fs::write(ro_info.join("ro.info"), b"not-processed").unwrap();
    fs::set_permissions(&ro_info, Permissions::from_mode(0o555)).unwrap();
    if !is_writable(&ro_info) {
        regen_info_dirs(&eroot, &["/usr/share/info-ro"]);
        assert!(!ro_info.join("dir").exists());
    }
    fs::set_permissions(&ro_info, Permissions::from_mode(0o755)).unwrap();

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn e09_regen_info_dirs_spawns_install_info_in_own_process_group() {
    let tmp = mk_tmp("info-pgrp");
    let eroot = tmp.join("eroot");
    let info = eroot.join("usr/share/info");
    fs::create_dir_all(&info).unwrap();
    fs::write(info.join("demo.info"), b"info").unwrap();

    let log = tmp.join("pgrp.log");
    let script = tmp.join("fake-install-info");
    fs::write(
        &script,
        format!(
            "#!/bin/sh\n\
             stat=$(cat /proc/$$/stat)\n\
             rest=${{stat#*) }}\n\
             set -- $rest\n\
             printf '%s|%s\\n' \"$$\" \"$3\" >> \"{}\"\n",
            log.display()
        ),
    )
    .unwrap();
    fs::set_permissions(&script, Permissions::from_mode(0o755)).unwrap();

    regen_info_dirs_with(&eroot, &[], &script);

    let line = fs::read_to_string(&log).unwrap();
    let (pid_s, pgrp_s) = line.trim().split_once('|').unwrap();
    let child_pid: i32 = pid_s.parse().unwrap();
    let child_pgrp: i32 = pgrp_s.parse().unwrap();
    #[allow(unsafe_code)]
    let self_pgrp = unsafe { libc::getpgrp() };
    assert_eq!(
        child_pid, child_pgrp,
        "install-info must lead its own process group (pid={child_pid}, pgrp={child_pgrp})"
    );
    assert_ne!(
        child_pgrp, self_pgrp,
        "install-info must not share the parent process group"
    );

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn sec5_regen_info_dirs_rejects_symlink_dir_leaf_even_with_dir_old_blocker() {
    let tmp = mk_tmp("info-sec5");
    let eroot = tmp.join("eroot");
    let info = eroot.join("usr/share/info");
    fs::create_dir_all(&info).unwrap();
    fs::write(info.join("demo.info"), b"info").unwrap();

    let victim = tmp.join("host-victim");
    fs::write(&victim, b"untouched").unwrap();
    symlink(&victim, info.join("dir")).unwrap();
    // Guest pre-creates non-empty `dir.old/` directory so naive `rename("dir", "dir.old")` fails!
    fs::create_dir_all(info.join("dir.old")).unwrap();
    fs::write(info.join("dir.old/blocker"), b"x").unwrap();

    let fake_bin = tmp.join("install-info");
    let log = tmp.join("calls.log");
    write_fake_install_info(&fake_bin, &log, true);

    regen_info_dirs_with(&eroot, &[], &fake_bin);
    assert!(
        !log.exists(),
        "install-info must never run when info/dir is a symlink"
    );
    assert_eq!(fs::read(&victim).unwrap(), b"untouched");

    // Also test symlink `dir` WITHOUT `dir.old`.
    let _ = fs::remove_dir_all(info.join("dir.old"));
    regen_info_dirs_with(&eroot, &[], &fake_bin);
    assert!(!log.exists(), "install-info must skip symlink info/dir");
    assert_eq!(fs::read(&victim).unwrap(), b"untouched");

    let _ = fs::remove_dir_all(&tmp);
}

#[test]
fn sec6_install_info_scrubs_root_env_and_caps_runaway_pipe_output() {
    let mut cmd = Command::new("/bin/true");
    cmd.env("LD_PRELOAD", "/tmp/evil.so")
        .env("LD_LIBRARY_PATH", "/tmp/evil")
        .env("LD_AUDIT", "/tmp/audit.so")
        .env("LD_CUSTOM_HIJACK", "1")
        .env("BASH_FUNC_pwn%%", "() { :; }")
        .env("BASH_ENV", "/tmp/evil.sh")
        .env("ENV", "/tmp/evil.sh")
        .env("IFS", "/")
        .env("CDPATH", "/tmp")
        .env("SHELLOPTS", "xtrace")
        .env("BASHOPTS", "extdebug")
        .env("PYTHONPATH", "/tmp/py")
        .env("PYTHONSAFEPATH", "1")
        .env("EPYTHON", "python3.14")
        .env("PERL5OPT", "-Mstrict")
        .env("RUBYOPT", "-rfoo");
    scrub_command_env_with_root(&mut cmd, ScrubProfile::HostTool, true);

    let envs: BTreeMap<_, _> = cmd
        .get_envs()
        .map(|(k, v)| (k.to_os_string(), v.map(OsStr::to_os_string)))
        .collect();
    for removed in [
        "LD_PRELOAD",
        "LD_LIBRARY_PATH",
        "LD_AUDIT",
        "LD_CUSTOM_HIJACK",
        "BASH_FUNC_pwn%%",
        "BASH_ENV",
        "ENV",
        "IFS",
        "CDPATH",
        "SHELLOPTS",
        "BASHOPTS",
        "PYTHONPATH",
        "PYTHONSAFEPATH",
        "EPYTHON",
        "PERL5OPT",
        "RUBYOPT",
    ] {
        assert_eq!(
            envs.get(OsStr::new(removed)),
            Some(&None),
            "{removed} must be explicitly removed from install-info env"
        );
    }
    assert_eq!(
        envs.get(OsStr::new("LC_ALL")).and_then(|v| v.as_deref()),
        Some(OsStr::new("C"))
    );
    assert_eq!(
        envs.get(OsStr::new("PYTHONNOUSERSITE"))
            .and_then(|v| v.as_deref()),
        Some(OsStr::new("1"))
    );
    assert_ne!(
        envs.get(OsStr::new("PYTHONDONTWRITEBYTECODE"))
            .and_then(|v| v.as_deref()),
        Some(OsStr::new("1"))
    );

    // Bounded pipe drain terminates a runaway install-info emitting >2 MiB cleanly.
    let tmp = mk_tmp("info-sec6-flood");
    let eroot = tmp.join("eroot");
    let info = eroot.join("usr/share/info");
    fs::create_dir_all(&info).unwrap();
    fs::write(info.join("flood.info"), b"info").unwrap();

    let flood_bin = tmp.join("flood-install-info");
    fs::write(&flood_bin, "#!/bin/sh\nexec head -c 4194304 /dev/zero\n").unwrap();
    fs::set_permissions(&flood_bin, Permissions::from_mode(0o755)).unwrap();

    regen_info_dirs_with(&eroot, &[], &flood_bin);
    let _ = fs::remove_dir_all(&tmp);
}
