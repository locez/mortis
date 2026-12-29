//! Unit tests for `config-writer` dispatch and built-in `zz-mortis` writer
//! (`config_writer.rs`).

use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::Path;

use mortis_plan::{ConfigChange, HookEvent, HookOnError};
use mortis_store::hooks::{HookDiscovery, auto_stamp_path};

use super::HookContext;
use super::config_writer::{
    BUILTIN_WRITER_LABEL, ConfigWriteOutcome, apply_config_changes_with,
    config_writer_target_label, display_target_path, write_builtin_zz_mortis,
    write_builtin_zz_mortis_with_security,
};
use super::runner::{CancelSource, ExecLimits};
use super::tests_support::{PLAIN, TempTestDir, dir_entries, make_manifest};

#[test]
fn zz_mortis_directory_layout_atomic_staging_and_idempotency() {
    let tmp = TempTestDir::new("zz-dir");
    let changes = vec![
        ConfigChange::Unmask {
            atom: "=app-misc/foo-9999".into(),
            reason: None,
        },
        ConfigChange::Keyword {
            atom: "=app-misc/foo-9999".into(),
            keyword: "**".into(),
            reason: None,
        },
        ConfigChange::License {
            atom: "=app-misc/foo-9999".into(),
            licenses: vec!["LicA".into(), "LicB".into()],
            reason: None,
        },
        ConfigChange::Use {
            atom: "=app-misc/foo-9999".into(),
            flags: vec!["-minimal".into(), "ssl".into()],
            reason: None,
        },
    ];

    let written = write_builtin_zz_mortis(tmp.path(), &changes).unwrap();
    assert_eq!(written.len(), 4);

    let etc = tmp.path().join("etc/portage");
    for (dir_name, expected_line) in [
        ("package.unmask", "=app-misc/foo-9999\n"),
        ("package.accept_keywords", "=app-misc/foo-9999 **\n"),
        ("package.license", "=app-misc/foo-9999 LicA LicB\n"),
        ("package.use", "=app-misc/foo-9999 -minimal ssl\n"),
    ] {
        let dir = etc.join(dir_name);
        assert_eq!(
            fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o755
        );
        assert_eq!(dir_entries(&dir), ["zz-mortis"]);
        let file = dir.join("zz-mortis");
        assert_eq!(fs::read_to_string(&file).unwrap(), expected_line);
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o644
        );
    }

    let second = write_builtin_zz_mortis(tmp.path(), &changes).unwrap();
    assert!(second.is_empty());
    assert_eq!(
        fs::read_to_string(etc.join("package.use/zz-mortis")).unwrap(),
        "=app-misc/foo-9999 -minimal ssl\n"
    );
}

#[test]
fn zz_mortis_flat_file_symlink_preservation_dangling_and_root_security() {
    let tmp = TempTestDir::new("zz-layouts");
    let etc = tmp.path().join("etc/portage");
    let dotfiles = tmp.path().join("dotfiles");
    fs::create_dir_all(&etc).unwrap();
    fs::create_dir_all(&dotfiles).unwrap();

    // 1. Flat file at `package.accept_keywords` (mode 0640, no trailing newline).
    let flat_kw = etc.join("package.accept_keywords");
    fs::write(&flat_kw, "# existing comment\n=dev-libs/other-1.0 ~amd64").unwrap();
    fs::set_permissions(&flat_kw, fs::Permissions::from_mode(0o640)).unwrap();

    // 2. Symlink at `package.use` pointing to a regular file in `dotfiles/` (mode 0640).
    let real_use = dotfiles.join("my-package.use");
    fs::write(&real_use, "# managed in dotfiles\n").unwrap();
    fs::set_permissions(&real_use, fs::Permissions::from_mode(0o640)).unwrap();
    let link_use = etc.join("package.use");
    symlink("../../dotfiles/my-package.use", &link_use).unwrap();

    // 3. Symlink at `package.license` pointing to a directory in `dotfiles/`.
    let real_lic_dir = dotfiles.join("lic-dir");
    fs::create_dir_all(&real_lic_dir).unwrap();
    let link_lic = etc.join("package.license");
    symlink(&real_lic_dir, &link_lic).unwrap();

    let changes = vec![
        ConfigChange::Keyword {
            atom: "=app-misc/foo-1.0".into(),
            keyword: "~amd64".into(),
            reason: None,
        },
        ConfigChange::Use {
            atom: "=app-misc/foo-1.0".into(),
            flags: vec!["ssl".into()],
            reason: None,
        },
        ConfigChange::License {
            atom: "=app-misc/foo-1.0".into(),
            licenses: vec!["PROPRIETARY".into()],
            reason: None,
        },
    ];
    let written = write_builtin_zz_mortis(tmp.path(), &changes).unwrap();
    assert_eq!(written.len(), 3);

    assert_eq!(
        fs::read_to_string(&flat_kw).unwrap(),
        "# existing comment\n=dev-libs/other-1.0 ~amd64\n=app-misc/foo-1.0 ~amd64\n"
    );
    assert_eq!(
        fs::metadata(&flat_kw).unwrap().permissions().mode() & 0o777,
        0o640
    );

    assert!(
        fs::symlink_metadata(&link_use)
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(
        fs::read_to_string(&real_use).unwrap(),
        "# managed in dotfiles\n=app-misc/foo-1.0 ssl\n"
    );
    assert_eq!(
        fs::metadata(&real_use).unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert!(!dir_entries(&dotfiles).iter().any(|n| n.ends_with(".tmp")));

    assert_eq!(
        fs::read_to_string(real_lic_dir.join("zz-mortis")).unwrap(),
        "=app-misc/foo-1.0 PROPRIETARY\n"
    );

    // 4. Dangling symlink fails clearly with actionable diagnostic.
    let dangling = etc.join("package.unmask");
    symlink(tmp.path().join("does-not-exist"), &dangling).unwrap();
    let err = write_builtin_zz_mortis(
        tmp.path(),
        &[ConfigChange::Unmask {
            atom: "=app-misc/bad-1.0".into(),
            reason: None,
        }],
    )
    .unwrap_err();
    assert!(err.contains("dangling or inaccessible"), "{err}");

    // 5. Enforcing root security rejects `/tmp`-rooted symlink file AND symlink directory targets.
    let sec_err = write_builtin_zz_mortis_with_security(
        tmp.path(),
        &[ConfigChange::Use {
            atom: "=app-misc/sec-1.0".into(),
            flags: vec!["foo".into()],
            reason: None,
        }],
        true,
    )
    .unwrap_err();
    assert!(sec_err.contains("unsafe symlink target"), "{sec_err}");

    let dir_sec_err = write_builtin_zz_mortis_with_security(
        tmp.path(),
        &[ConfigChange::License {
            atom: "=app-misc/sec-1.0".into(),
            licenses: vec!["PROPRIETARY".into()],
            reason: None,
        }],
        true,
    )
    .unwrap_err();
    assert!(
        dir_sec_err.contains("unsafe symlink directory"),
        "{dir_sec_err}"
    );
}

#[test]
fn zz_mortis_effective_final_state_dedup_handles_negations_and_colon_syntax() {
    let tmp = TempTestDir::new("zz-negations");
    let etc = tmp.path().join("etc/portage");
    for d in [
        "package.unmask",
        "package.accept_keywords",
        "package.license",
        "package.use",
    ] {
        fs::create_dir_all(etc.join(d)).unwrap();
    }

    fs::write(
        etc.join("package.unmask/zz-mortis"),
        "=a/b-1.0\n-=a/b-1.0\n=a/keep-1.0\n",
    )
    .unwrap();
    fs::write(
        etc.join("package.accept_keywords/zz-mortis"),
        "=a/b-1.0 ~amd64\n=a/b-1.0 -~amd64\n=a/star-1.0 ~amd64\n=a/star-1.0 -*\n",
    )
    .unwrap();
    fs::write(
        etc.join("package.license/zz-mortis"),
        "=a/b-1.0 LicA LicB\n=a/b-1.0 -LicB\n",
    )
    .unwrap();
    fs::write(
        etc.join("package.use/zz-mortis"),
        concat!(
            "=a/b-1.0 ssl -minimal\n",
            "=a/b-1.0 -ssl minimal\n",
            "=a/b-1.0 PYTHON_TARGETS: python3_13\n",
            "=a/b-1.0 -python_targets_python3_13\n",
            "=a/wild-1.0 foo\n",
            "=a/wild-1.0 -*\n",
        ),
    )
    .unwrap();

    let changes = vec![
        ConfigChange::Unmask {
            atom: "=a/b-1.0".into(),
            reason: None,
        },
        ConfigChange::Unmask {
            atom: "=a/keep-1.0".into(),
            reason: None,
        },
        ConfigChange::Keyword {
            atom: "=a/b-1.0".into(),
            keyword: "~amd64".into(),
            reason: None,
        },
        ConfigChange::Keyword {
            atom: "=a/star-1.0".into(),
            keyword: "~amd64".into(),
            reason: None,
        },
        ConfigChange::License {
            atom: "=a/b-1.0".into(),
            licenses: vec!["LicA".into(), "LicB".into()],
            reason: None,
        },
        ConfigChange::Use {
            atom: "=a/b-1.0".into(),
            flags: vec![
                "-minimal".into(),
                "python_targets_python3_13".into(),
                "ssl".into(),
            ],
            reason: None,
        },
        ConfigChange::Use {
            atom: "=a/wild-1.0".into(),
            flags: vec!["foo".into()],
            reason: None,
        },
    ];

    let written = write_builtin_zz_mortis(tmp.path(), &changes).unwrap();
    assert_eq!(written.len(), 4);

    let unmask_txt = fs::read_to_string(etc.join("package.unmask/zz-mortis")).unwrap();
    assert!(unmask_txt.ends_with("=a/b-1.0\n"), "{unmask_txt}");
    assert_eq!(unmask_txt.matches("=a/keep-1.0").count(), 1);

    let kw_txt = fs::read_to_string(etc.join("package.accept_keywords/zz-mortis")).unwrap();
    assert!(
        kw_txt.ends_with("=a/b-1.0 ~amd64\n=a/star-1.0 ~amd64\n"),
        "{kw_txt}"
    );

    let lic_txt = fs::read_to_string(etc.join("package.license/zz-mortis")).unwrap();
    assert!(lic_txt.ends_with("=a/b-1.0 LicB\n"), "{lic_txt}");

    let use_txt = fs::read_to_string(etc.join("package.use/zz-mortis")).unwrap();
    assert!(
        use_txt.ends_with("=a/b-1.0 -minimal python_targets_python3_13 ssl\n=a/wild-1.0 foo\n"),
        "{use_txt}"
    );

    assert!(
        write_builtin_zz_mortis(tmp.path(), &changes)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn config_writer_fail_closed_never_falls_back_and_refreshes_auto_stamp() {
    let tmp = TempTestDir::new("cw-failclosed");
    let ctx =
        HookContext::with_cwd_and_sudo("weave", Path::new("/"), tmp.path(), Path::new("/"), None);
    let changes = vec![ConfigChange::Keyword {
        atom: "=app-misc/foo-1.0".into(),
        keyword: "~amd64".into(),
        reason: None,
    }];

    let fail_script = tmp.write_script(
        "fail_cw.py",
        "#!/usr/bin/env python3\nimport json\nprint(json.dumps({'ok': False, 'message': 'denied'}))\n",
    );

    let abort_disc = HookDiscovery {
        hooks: vec![make_manifest(
            "ext-writer",
            vec![HookEvent::ConfigWriter],
            vec![fail_script.display().to_string()],
            10,
            Some(HookOnError::Abort),
        )],
        warnings: Vec::new(),
    };
    assert_eq!(config_writer_target_label(&abort_disc), "ext-writer");
    assert_eq!(
        config_writer_target_label(&HookDiscovery::default()),
        BUILTIN_WRITER_LABEL
    );
    let mut err_buf = Vec::new();
    let res = apply_config_changes_with(
        &abort_disc,
        &ctx,
        &changes,
        PLAIN,
        &mut err_buf,
        ExecLimits::DEFAULT,
        CancelSource::OsSignals,
    );
    assert!(
        matches!(res, ConfigWriteOutcome::Aborted { ref target, .. } if target == "ext-writer")
    );
    assert!(
        !tmp.path()
            .join("etc/portage/package.accept_keywords")
            .exists()
    );

    let warn_disc = HookDiscovery {
        hooks: vec![make_manifest(
            "ext-writer",
            vec![HookEvent::ConfigWriter],
            vec![fail_script.display().to_string()],
            10,
            Some(HookOnError::Warn),
        )],
        warnings: Vec::new(),
    };
    err_buf.clear();
    let res_warn = apply_config_changes_with(
        &warn_disc,
        &ctx,
        &changes,
        PLAIN,
        &mut err_buf,
        ExecLimits::DEFAULT,
        CancelSource::OsSignals,
    );
    assert_eq!(res_warn, ConfigWriteOutcome::WarnedNoFallback);
    let warn_err = String::from_utf8(err_buf.clone()).unwrap();
    assert!(
        warn_err.contains("ext-writer") && warn_err.contains("denied"),
        "{warn_err}"
    );
    assert!(
        !tmp.path()
            .join("etc/portage/package.accept_keywords")
            .exists()
    );

    let watched = tmp.path().join("host.conf");
    fs::write(&watched, "v1\n").unwrap();
    let ok_script = tmp.write_script(
        "ok_cw.py",
        "#!/usr/bin/env python3\nimport json\nprint(json.dumps({'ok': True, 'message': 'ok'}))\n",
    );
    let mut dual = make_manifest(
        "dual-ctl",
        vec![HookEvent::PreResolve, HookEvent::ConfigWriter],
        vec![ok_script.display().to_string()],
        10,
        None,
    );
    dual.watch = vec![watched];
    let dual_disc = HookDiscovery {
        hooks: vec![dual],
        warnings: Vec::new(),
    };
    let res_ok = apply_config_changes_with(
        &dual_disc,
        &ctx,
        &changes,
        PLAIN,
        &mut err_buf,
        ExecLimits::DEFAULT,
        CancelSource::OsSignals,
    );
    assert!(
        matches!(res_ok, ConfigWriteOutcome::Applied { ref target_label, .. } if target_label == "dual-ctl")
    );
    assert!(auto_stamp_path(tmp.path(), "dual-ctl").exists());
}

#[test]
fn zz_mortis_enforces_root_ancestry_on_non_symlink_targets() {
    let tmp = TempTestDir::new("zz-root-ancestry");
    let etc = tmp.path().join("etc/portage");
    fs::create_dir_all(&etc).unwrap();

    // 1. Regular flat file under `/tmp` must be rejected under root security.
    fs::write(etc.join("package.use"), "app-misc/old ssl\n").unwrap();
    let err_flat = write_builtin_zz_mortis_with_security(
        tmp.path(),
        &[ConfigChange::Use {
            atom: "=app-misc/foo-1.0".into(),
            flags: vec!["ssl".into()],
            reason: None,
        }],
        true,
    )
    .unwrap_err();
    assert!(err_flat.contains("unsafe target"), "{err_flat}");

    // 2. Regular directory under `/tmp` must be rejected under root security.
    fs::create_dir_all(etc.join("package.accept_keywords")).unwrap();
    let err_dir = write_builtin_zz_mortis_with_security(
        tmp.path(),
        &[ConfigChange::Keyword {
            atom: "=app-misc/foo-1.0".into(),
            keyword: "~amd64".into(),
            reason: None,
        }],
        true,
    )
    .unwrap_err();
    assert!(err_dir.contains("unsafe target directory"), "{err_dir}");

    // 3. Absent target under `/tmp` must ALSO fail ancestry verification.
    let err_missing = write_builtin_zz_mortis_with_security(
        tmp.path(),
        &[ConfigChange::Unmask {
            atom: "=app-misc/foo-1.0".into(),
            reason: None,
        }],
        true,
    )
    .unwrap_err();
    assert!(
        err_missing.contains("unsafe target ancestry"),
        "{err_missing}"
    );
}

#[test]
fn zz_mortis_lossy_non_utf8_preserves_bytes_mode_and_rolls_back_on_partial_failure() {
    let tmp = TempTestDir::new("zz-lossy-rollback");
    let etc = tmp.path().join("etc/portage");
    fs::create_dir_all(&etc).unwrap();

    // 1. Flat file containing invalid UTF-8 bytes in a comment + mode 0640.
    let flat_kw = etc.join("package.accept_keywords");
    let orig_bytes = b"# legacy latin1 comment: \xff\xfe\n=dev-libs/keep-1.0 ~amd64";
    fs::write(&flat_kw, orig_bytes).unwrap();
    fs::set_permissions(&flat_kw, fs::Permissions::from_mode(0o640)).unwrap();

    // Legacy predictable temp-file symlink trap must never be followed.
    let trap_victim = tmp.path().join("victim");
    fs::write(&trap_victim, b"safe").unwrap();
    symlink(
        &trap_victim,
        etc.join(format!(
            ".package.accept_keywords.mortis.{}.tmp",
            std::process::id()
        )),
    )
    .unwrap();

    let written = write_builtin_zz_mortis(
        tmp.path(),
        &[ConfigChange::Keyword {
            atom: "=app-misc/new-1.0".into(),
            keyword: "~amd64".into(),
            reason: None,
        }],
    )
    .unwrap();
    assert_eq!(written, vec![flat_kw.clone()]);
    let after = fs::read(&flat_kw).unwrap();
    assert!(
        after.starts_with(orig_bytes),
        "raw bytes altered: {after:?}"
    );
    assert!(after.ends_with(b"\n=app-misc/new-1.0 ~amd64\n"));
    assert_eq!(
        fs::metadata(&flat_kw).unwrap().permissions().mode() & 0o777,
        0o640
    );
    assert_eq!(fs::read(&trap_victim).unwrap(), b"safe");

    // 2. Multi-file rollback: fail on file #2 (`package.use` read-only dir) after
    //    file #1 (`package.accept_keywords`) and new `package.unmask/` succeed.
    let ro_use_dir = etc.join("package.use");
    fs::create_dir_all(&ro_use_dir).unwrap();
    fs::set_permissions(&ro_use_dir, fs::Permissions::from_mode(0o555)).unwrap();
    let can_block = fs::write(ro_use_dir.join("probe"), b"x").is_err();
    if can_block {
        let before_kw = fs::read(&flat_kw).unwrap();
        let err = write_builtin_zz_mortis(
            tmp.path(),
            &[
                ConfigChange::Unmask {
                    atom: "=app-misc/rolled-1.0".into(),
                    reason: None,
                },
                ConfigChange::Keyword {
                    atom: "=app-misc/rolled-1.0".into(),
                    keyword: "~amd64".into(),
                    reason: None,
                },
                ConfigChange::Use {
                    atom: "=app-misc/rolled-1.0".into(),
                    flags: vec!["ssl".into()],
                    reason: None,
                },
            ],
        )
        .unwrap_err();
        assert!(err.contains("write "), "{err}");
        assert_eq!(fs::read(&flat_kw).unwrap(), before_kw);
        assert_eq!(
            fs::metadata(&flat_kw).unwrap().permissions().mode() & 0o777,
            0o640
        );
        assert!(!etc.join("package.unmask/zz-mortis").exists());
        assert!(!etc.join("package.unmask").exists());
    }
    let _ = fs::set_permissions(&ro_use_dir, fs::Permissions::from_mode(0o755));
}

#[test]
fn zz_mortis_overlapping_atoms_invalidate_prior_rules_without_stagnation() {
    let tmp = TempTestDir::new("zz-overlap");
    let etc = tmp.path().join("etc/portage");
    for d in [
        "package.unmask",
        "package.accept_keywords",
        "package.license",
        "package.use",
    ] {
        fs::create_dir_all(etc.join(d)).unwrap();
    }

    fs::write(
        etc.join("package.unmask/zz-mortis"),
        "=a/b-1.0\n-a/b\n=a/keep-1.0\n-a/other\n",
    )
    .unwrap();
    fs::write(
        etc.join("package.accept_keywords/zz-mortis"),
        concat!(
            "=a/b-1.0 ~amd64\n",
            "a/b -~amd64\n",
            "=a/c-1.0 ~amd64\n",
            "*/* -*\n",
            "=a/keep-1.0 ~amd64\n",
            "=a/keep-2.0 -~amd64\n",
        ),
    )
    .unwrap();
    fs::write(
        etc.join("package.license/zz-mortis"),
        "=a/b-1.0 NVIDIA\n*/* -@EULA\n=a/c-1.0 LicA\na/* -LicA\n",
    )
    .unwrap();
    fs::write(
        etc.join("package.use/zz-mortis"),
        concat!(
            "=a/b-1.0 bar\n",
            "a/b -bar\n",
            "=a/c-1.0 -bar\n",
            "*/* bar\n",
            "=a/d-1.0 python_targets_python3_13\n",
            "a/d PYTHON_TARGETS: -*\n",
            "=a/keep-1.0 bar\n",
            "a/other -bar\n",
            "=a/keep-2.0 -bar\n",
        ),
    )
    .unwrap();

    let changes = vec![
        ConfigChange::Unmask {
            atom: "=a/b-1.0".into(),
            reason: None,
        },
        ConfigChange::Unmask {
            atom: "=a/keep-1.0".into(),
            reason: None,
        },
        ConfigChange::Keyword {
            atom: "=a/b-1.0".into(),
            keyword: "~amd64".into(),
            reason: None,
        },
        ConfigChange::Keyword {
            atom: "=a/c-1.0".into(),
            keyword: "~amd64".into(),
            reason: None,
        },
        ConfigChange::Keyword {
            atom: "=a/keep-1.0".into(),
            keyword: "~amd64".into(),
            reason: None,
        },
        ConfigChange::License {
            atom: "=a/b-1.0".into(),
            licenses: vec!["NVIDIA".into()],
            reason: None,
        },
        ConfigChange::License {
            atom: "=a/c-1.0".into(),
            licenses: vec!["LicA".into()],
            reason: None,
        },
        ConfigChange::Use {
            atom: "=a/b-1.0".into(),
            flags: vec!["bar".into()],
            reason: None,
        },
        ConfigChange::Use {
            atom: "=a/c-1.0".into(),
            flags: vec!["-bar".into()],
            reason: None,
        },
        ConfigChange::Use {
            atom: "=a/d-1.0".into(),
            flags: vec!["python_targets_python3_13".into()],
            reason: None,
        },
        ConfigChange::Use {
            atom: "=a/keep-1.0".into(),
            flags: vec!["bar".into()],
            reason: None,
        },
    ];

    let written = write_builtin_zz_mortis(tmp.path(), &changes).unwrap();
    assert_eq!(written.len(), 4);

    let unmask_txt = fs::read_to_string(etc.join("package.unmask/zz-mortis")).unwrap();
    assert!(unmask_txt.ends_with("=a/b-1.0\n"), "{unmask_txt}");
    assert_eq!(unmask_txt.matches("=a/keep-1.0").count(), 1);

    let kw_txt = fs::read_to_string(etc.join("package.accept_keywords/zz-mortis")).unwrap();
    assert!(
        kw_txt.ends_with("=a/b-1.0 ~amd64\n=a/c-1.0 ~amd64\n"),
        "{kw_txt}"
    );
    assert_eq!(kw_txt.matches("=a/keep-1.0 ~amd64").count(), 1);

    let lic_txt = fs::read_to_string(etc.join("package.license/zz-mortis")).unwrap();
    assert!(
        lic_txt.ends_with("=a/b-1.0 NVIDIA\n=a/c-1.0 LicA\n"),
        "{lic_txt}"
    );

    let use_txt = fs::read_to_string(etc.join("package.use/zz-mortis")).unwrap();
    assert!(
        use_txt.ends_with("=a/b-1.0 bar\n=a/c-1.0 -bar\n=a/d-1.0 python_targets_python3_13\n"),
        "{use_txt}"
    );
    assert_eq!(use_txt.matches("=a/keep-1.0 bar").count(), 1);

    // Second run must be strictly idempotent.
    assert!(
        write_builtin_zz_mortis(tmp.path(), &changes)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn zz_mortis_targets_lexicographically_last_file_when_entries_sort_after_zz_mortis() {
    let tmp = TempTestDir::new("zz-lastfile");
    let etc = tmp.path().join("etc/portage");

    // 1. Entries sorting <= zz-mortis (plus ignored dot/backup files) keep zz-mortis.
    let kw_dir = etc.join("package.accept_keywords");
    fs::create_dir_all(&kw_dir).unwrap();
    fs::write(kw_dir.join("00-base"), "=a/base-1.0 ~amd64\n").unwrap();
    fs::write(kw_dir.join("zz-local"), "=a/local-1.0 ~amd64\n").unwrap();
    fs::write(kw_dir.join(".zzz-hidden"), "=a/hidden-1.0 -~amd64\n").unwrap();
    fs::write(kw_dir.join("zzz-backup~"), "=a/backup-1.0 -~amd64\n").unwrap();
    let kw_change = ConfigChange::Keyword {
        atom: "=a/foo-1.0".into(),
        keyword: "~amd64".into(),
        reason: None,
    };
    assert_eq!(
        display_target_path(tmp.path(), &kw_change),
        kw_dir.join("zz-mortis")
    );

    // 2. Flat entry `zzz-local` sorting after `zz-mortis` is targeted directly so
    //    newly written rules are not shadowed by `zzz-local`.
    let use_dir = etc.join("package.use");
    fs::create_dir_all(&use_dir).unwrap();
    fs::write(use_dir.join("zz-mortis"), "=a/b-1.0 bar\n").unwrap();
    fs::write(use_dir.join("zzz-local"), "a/b -bar\n").unwrap();
    let use_change = ConfigChange::Use {
        atom: "=a/b-1.0".into(),
        flags: vec!["bar".into()],
        reason: None,
    };
    assert_eq!(
        display_target_path(tmp.path(), &use_change),
        use_dir.join("zzz-local")
    );

    // 3. Nested subdirectory `zzz/99-override` (ignoring empty `zzzz-empty/`) is targeted.
    let lic_dir = etc.join("package.license");
    fs::create_dir_all(lic_dir.join("zzz")).unwrap();
    fs::create_dir_all(lic_dir.join("zzzz-empty")).unwrap();
    fs::write(lic_dir.join("zzz/10-first"), "=a/b-1.0 -LicA\n").unwrap();
    fs::write(lic_dir.join("zzz/99-override"), "a/b -LicA\n").unwrap();
    let lic_change = ConfigChange::License {
        atom: "=a/b-1.0".into(),
        licenses: vec!["LicA".into()],
        reason: None,
    };
    assert_eq!(
        display_target_path(tmp.path(), &lic_change),
        lic_dir.join("zzz/99-override")
    );

    let written =
        write_builtin_zz_mortis(tmp.path(), &[kw_change, use_change, lic_change]).unwrap();
    assert_eq!(written.len(), 3);
    assert!(
        fs::read_to_string(kw_dir.join("zz-mortis"))
            .unwrap()
            .contains("=a/foo-1.0 ~amd64")
    );
    assert_eq!(
        fs::read_to_string(use_dir.join("zzz-local")).unwrap(),
        "a/b -bar\n=a/b-1.0 bar\n"
    );
    assert_eq!(
        fs::read_to_string(lic_dir.join("zzz/99-override")).unwrap(),
        "a/b -LicA\n=a/b-1.0 LicA\n"
    );
}

#[test]
fn zz_mortis_intermediate_dirs_use_0755_under_umask_0002_and_rollback_completely() {
    use std::process::Command;

    const CHILD_ENV: &str = "MORTIS_ZZ_UMASK_0002_CHILD";

    let tmp = TempTestDir::new("zz-umask-0002");
    let exe = std::env::current_exe().unwrap();
    let out = Command::new("/bin/sh")
        .args([
            "-c",
            "umask 0002 && exec \"$1\" --exact hook_exec::tests_writer::zz_mortis_umask_0002_child --nocapture",
            "--",
        ])
        .arg(&exe)
        .env(CHILD_ENV, tmp.path())
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "umask 0002 child failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );

    // Every newly created intermediate directory (`etc`, `etc/portage`, `package.use`)
    // must have explicit mode 0755 despite `umask 0002`.
    for rel in ["etc", "etc/portage", "etc/portage/package.use"] {
        let p = tmp.path().join(rel);
        let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o755,
            "expected 0755 for {rel} under umask 0002, got {mode:04o}"
        );
    }

    // Rollback cleans up ALL newly created intermediate dirs (`etc`, `etc/portage`,
    // `package.unmask`) when a subsequent root-security check fails on `/tmp`.
    let rb_tmp = TempTestDir::new("zz-rb-interm");
    let err = write_builtin_zz_mortis_with_security(
        rb_tmp.path(),
        &[ConfigChange::Unmask {
            atom: "=app-misc/foo-1.0".into(),
            reason: None,
        }],
        true,
    )
    .unwrap_err();
    assert!(err.contains("unsafe target ancestry"), "{err}");
    assert!(!rb_tmp.path().join("etc").exists());
}

#[test]
fn zz_mortis_umask_0002_child() {
    let Some(root) = std::env::var_os("MORTIS_ZZ_UMASK_0002_CHILD") else {
        return;
    };
    let root = Path::new(&root);
    let written = write_builtin_zz_mortis(
        root,
        &[ConfigChange::Use {
            atom: "=app-misc/umask-1.0".into(),
            flags: vec!["ssl".into()],
            reason: None,
        }],
    )
    .unwrap();
    assert_eq!(written.len(), 1);

    // Also verify multi-level intermediate directory creation & rollback under
    // umask 0002 when `etc/portage` does not yet exist.
    let abs_root = root.join("abs-rb");
    fs::create_dir_all(&abs_root).unwrap();
    let mut created = Vec::new();
    super::config_writer::create_dir_all_0755(
        &abs_root.join("etc/portage/package.unmask"),
        &mut created,
    )
    .unwrap();
    assert_eq!(
        created,
        vec![
            abs_root.join("etc"),
            abs_root.join("etc/portage"),
            abs_root.join("etc/portage/package.unmask"),
        ]
    );
    for dir in &created {
        let mode = fs::metadata(dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o755, "dir={} mode={mode:04o}", dir.display());
    }
    super::config_writer::rollback_writes(&[], &created);
    assert!(
        !abs_root.join("etc").exists(),
        "rollback must remove all newly created intermediate dirs"
    );
}
