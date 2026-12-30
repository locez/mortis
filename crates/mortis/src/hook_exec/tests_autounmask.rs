//! Unit tests for the bounded `--autounmask-write` re-solve loop (`autounmask.rs`).

use std::io::Cursor;

use mortis_plan::{HookEvent, HookOnError, ResolvePlan, ResolveRequest};
use mortis_store::hooks::HookDiscovery;

use crate::args::{Output, Verbosity};

use super::autounmask::{
    AutounmaskContinue, AutounmaskIo, AutounmaskOptions, AutounmaskOutcome, MAX_AUTOUNMASK_ROUNDS,
    format_apply_question, render_proposed_changes, resolve_with_autounmask_io,
};
use super::config_writer::BUILTIN_WRITER_LABEL;
use super::runner::{CancelSource, ExecLimits};
use super::tests_support::{PLAIN, SyntheticPortage, make_manifest};

#[allow(clippy::too_many_arguments)]
fn run_case(
    portage: &SyntheticPortage,
    req: &ResolveRequest,
    opts: AutounmaskOptions,
    discovery: &HookDiscovery,
    read_only: bool,
    ask_active: bool,
    is_tty: bool,
    stdin_bytes: &[u8],
    output: Output,
) -> (Result<AutounmaskOutcome, String>, String, String) {
    let (solver, mut data, ctx) = portage.solver_and_data();
    let mut stdin = Cursor::new(stdin_bytes.to_vec());
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut io_ctx = AutounmaskIo {
        is_tty,
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
        err_style: PLAIN,
        limits: ExecLimits::DEFAULT,
        reload_load_opts: Some(portage.load_opts()),
    };
    let res = resolve_with_autounmask_io(
        &solver,
        &mut data,
        req,
        0,
        opts,
        discovery,
        &ctx,
        read_only,
        ask_active,
        output,
        Verbosity::Normal,
        &mut io_ctx,
        || CancelSource::OsSignals,
    );
    (
        res,
        String::from_utf8(stdout).unwrap(),
        String::from_utf8(stderr).unwrap(),
    )
}

#[test]
fn autounmask_multi_round_warm_index_solve_converges_and_populates_applied_changes() {
    let portage = SyntheticPortage::new("aw-multi");
    portage.add_pkg(
        "app-misc",
        "top-1.0",
        "~amd64",
        "MIT",
        "",
        "dev-libs/mid[ssl]",
    );
    portage.add_pkg(
        "dev-libs",
        "mid-1.0",
        "~amd64",
        "PROPRIETARY",
        "ssl",
        "dev-libs/leaf",
    );
    portage.add_pkg("dev-libs", "leaf-1.0", "~amd64", "MIT", "", "");
    portage.mask_atom("=dev-libs/leaf-1.0");

    let req = ResolveRequest {
        targets: vec!["app-misc/top".into()],
        ..Default::default()
    };
    let opts = AutounmaskOptions {
        write: true,
        continue_mode: AutounmaskContinue::Yes,
        license: true,
        only: false,
    };

    let (res, out_s, err_s) = run_case(
        &portage,
        &req,
        opts,
        &HookDiscovery::default(),
        false,
        false,
        false,
        b"",
        Output::Human,
    );
    let AutounmaskOutcome::Resolved(plan) = res.unwrap() else {
        panic!("expected Resolved\nstderr={err_s}");
    };
    assert!(plan.autounmask_applied);
    assert!(
        plan.applied_changes.len() >= 5,
        "{:?}",
        plan.applied_changes
    );
    assert_eq!(plan.actions.len(), 3);
    assert!(out_s.is_empty());
    assert!(!err_s.contains('\x1b'));
    assert!(err_s.contains("LICENSE NOTICE"), "{err_s}");
}

#[test]
fn autounmask_stagnation_detection_and_cumulative_json_ndjson_state() {
    let portage = SyntheticPortage::new("aw-stagnate");
    portage.add_pkg("app-misc", "alpha-1.0", "~amd64", "MIT", "", "");

    let noop_hook = portage.tmp.write_script(
        "noop_cw.py",
        "#!/usr/bin/env python3\nimport json\nprint(json.dumps({'ok': True, 'message': 'did nothing'}))\n",
    );
    let discovery = HookDiscovery {
        hooks: vec![make_manifest(
            "noop-ctl",
            vec![HookEvent::ConfigWriter],
            vec![noop_hook.display().to_string()],
            10,
            None,
        )],
        warnings: Vec::new(),
    };
    let req = ResolveRequest {
        targets: vec!["app-misc/alpha".into()],
        ..Default::default()
    };
    let opts = AutounmaskOptions {
        write: true,
        continue_mode: AutounmaskContinue::Yes,
        license: true,
        only: false,
    };

    let (res_json, out_json, err_json) = run_case(
        &portage,
        &req,
        opts,
        &discovery,
        false,
        false,
        false,
        b"",
        Output::Json,
    );
    assert!(matches!(
        res_json.unwrap(),
        AutounmaskOutcome::Stop { exit_code: 1 }
    ));
    let plan = ResolvePlan::from_json(&out_json).unwrap();
    assert!(plan.autounmask_applied);
    assert_eq!(plan.applied_changes.len(), 1);
    assert!(err_json.contains("stagnated after round 1"), "{err_json}");
    assert!(
        err_json.contains("without materializing changes"),
        "{err_json}"
    );
    assert!(
        err_json.contains("Environment variables (USE, ACCEPT_KEYWORDS, ACCEPT_LICENSE)"),
        "{err_json}"
    );
    assert!(
        err_json.contains("lexicographically later file"),
        "{err_json}"
    );
    assert!(!err_json.contains('\x1b'));

    let (res_nd, out_nd, _) = run_case(
        &portage,
        &req,
        opts,
        &discovery,
        false,
        false,
        false,
        b"",
        Output::Ndjson,
    );
    assert!(matches!(
        res_nd.unwrap(),
        AutounmaskOutcome::Stop { exit_code: 1 }
    ));
    let lines: Vec<serde_json::Value> = out_nd
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 2, "{out_nd}");
    assert_eq!(lines[0]["event"], "autounmask_applied");
    assert_eq!(lines[0]["continued"], true);
    assert_eq!(lines[1]["event"], "unsat");
    assert_eq!(lines[1]["plan"]["autounmask_applied"], true);
    assert_eq!(
        lines[1]["plan"]["applied_changes"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn autounmask_eight_round_cap_stops_cleanly_with_cumulative_state() {
    let portage = SyntheticPortage::new("aw-cap8");
    for i in 0..9 {
        let rdep = if i < 8 {
            format!("dev-libs/pkg{}", i + 1)
        } else {
            String::new()
        };
        portage.add_pkg(
            "dev-libs",
            &format!("pkg{i}-1.0"),
            "~amd64",
            "MIT",
            "",
            &rdep,
        );
    }

    let req = ResolveRequest {
        targets: vec!["dev-libs/pkg0".into()],
        ..Default::default()
    };
    let opts = AutounmaskOptions {
        write: true,
        continue_mode: AutounmaskContinue::Yes,
        license: true,
        only: false,
    };

    let (res, out_s, err_s) = run_case(
        &portage,
        &req,
        opts,
        &HookDiscovery::default(),
        false,
        false,
        false,
        b"",
        Output::Json,
    );
    assert!(matches!(
        res.unwrap(),
        AutounmaskOutcome::Stop { exit_code: 1 }
    ));
    let plan = ResolvePlan::from_json(&out_s).unwrap();
    assert!(!plan.is_resolved());
    assert!(plan.autounmask_applied);
    assert_eq!(plan.applied_changes.len(), MAX_AUTOUNMASK_ROUNDS);
    assert!(err_s.contains("maximum limit of 8 rounds"), "{err_s}");
    assert!(!err_s.contains('\x1b'));
}

#[test]
fn autounmask_ask_tty_non_tty_continue_n_and_license_alternatives() {
    assert!(AutounmaskContinue::Auto.effective(true));
    assert!(!AutounmaskContinue::Auto.effective(false));
    assert!(AutounmaskContinue::Yes.effective(false));
    assert!(!AutounmaskContinue::No.effective(true));
    assert_eq!(
        format_apply_question(1, "example-ctl", true),
        "Apply 1 change via example-ctl and continue?"
    );
    assert_eq!(
        format_apply_question(3, BUILTIN_WRITER_LABEL, false),
        "Apply 3 changes via /etc/portage/package.*/zz-mortis?"
    );

    let portage = SyntheticPortage::new("aw-matrix");
    portage.add_pkg(
        "app-misc",
        "lic-1.0",
        "~amd64",
        "|| ( PROPRIETARY EULA-ALT )",
        "",
        "",
    );
    let req = ResolveRequest {
        targets: vec!["app-misc/lic".into()],
        ..Default::default()
    };
    let empty = HookDiscovery::default();

    // 1. write = false: strictly read-only + adds `--autounmask-write` hint.
    let (r1, _, err1) = run_case(
        &portage,
        &req,
        AutounmaskOptions::default(),
        &empty,
        false,
        false,
        false,
        b"",
        Output::Human,
    );
    assert!(matches!(
        r1.unwrap(),
        AutounmaskOutcome::Stop { exit_code: 1 }
    ));
    assert!(err1.contains("pass --autounmask-write to apply"), "{err1}");
    assert!(
        !portage
            .root()
            .join("etc/portage/package.accept_keywords")
            .exists()
    );

    // 2. --ask on non-TTY: fails immediately BEFORE writing anything.
    let (r2, _, _) = run_case(
        &portage,
        &req,
        AutounmaskOptions {
            write: true,
            continue_mode: AutounmaskContinue::Auto,
            license: true,
            only: false,
        },
        &empty,
        false,
        true,
        false,
        b"y\n",
        Output::Human,
    );
    assert_eq!(r2.unwrap_err(), "--ask requires an interactive terminal");
    assert!(
        !portage
            .root()
            .join("etc/portage/package.accept_keywords")
            .exists()
    );

    // 3. --ask on TTY declined (`typo\nn\n`): re-prompts, prints Quitting., exits 1, zero writes.
    let (r3, _, err3) = run_case(
        &portage,
        &req,
        AutounmaskOptions {
            write: true,
            continue_mode: AutounmaskContinue::Auto,
            license: true,
            only: false,
        },
        &empty,
        false,
        true,
        true,
        b"typo\nn\n",
        Output::Human,
    );
    assert!(matches!(
        r3.unwrap(),
        AutounmaskOutcome::Stop { exit_code: 1 }
    ));
    assert!(err3.contains("LICENSE NOTICE"), "{err3}");
    assert!(err3.contains("LICENSE ALTERNATIVES"), "{err3}");
    assert!(err3.contains("response 'typo' not understood"), "{err3}");
    assert!(
        err3.contains(
            "Apply 2 changes via /etc/portage/package.*/zz-mortis and continue? [Yes/No]"
        )
    );
    assert!(err3.ends_with("Quitting.\n"), "{err3}");
    assert!(!err3.contains('\x1b'));
    assert!(
        !portage
            .root()
            .join("etc/portage/package.accept_keywords")
            .exists()
    );

    // 4. Non-TTY without --ask and Auto continue (= n) under --ndjson: single line + writes.
    let (r4, out4, _) = run_case(
        &portage,
        &req,
        AutounmaskOptions {
            write: true,
            continue_mode: AutounmaskContinue::Auto,
            license: true,
            only: false,
        },
        &empty,
        false,
        false,
        false,
        b"",
        Output::Ndjson,
    );
    assert!(matches!(
        r4.unwrap(),
        AutounmaskOutcome::Stop { exit_code: 1 }
    ));
    assert_eq!(out4.lines().count(), 1, "{out4}");
    let ev: serde_json::Value = serde_json::from_str(out4.trim()).unwrap();
    assert_eq!(ev["event"], "autounmask_applied");
    assert_eq!(ev["continued"], false);
    assert_eq!(ev["plan"]["autounmask_applied"], true);
    assert_eq!(ev["changes"].as_array().unwrap().len(), 2);

    // 5. --ask on TTY accepted (`bad\n\n`): applies and resolves with zero ANSI under PLAIN.
    let fresh = SyntheticPortage::new("aw-ask-yes");
    fresh.add_pkg("app-misc", "solo-1.0", "~amd64", "MIT", "", "");
    let solo_req = ResolveRequest {
        targets: vec!["app-misc/solo".into()],
        ..Default::default()
    };
    let (r5, _, err5) = run_case(
        &fresh,
        &solo_req,
        AutounmaskOptions {
            write: true,
            continue_mode: AutounmaskContinue::Auto,
            license: true,
            only: false,
        },
        &empty,
        false,
        true,
        true,
        b"bad\n\n",
        Output::Human,
    );
    let AutounmaskOutcome::Resolved(plan5) = r5.unwrap() else {
        panic!("expected Resolved");
    };
    assert!(plan5.autounmask_applied);
    assert_eq!(plan5.applied_changes.len(), 1);
    assert!(
        err5.contains("Apply 1 change via /etc/portage/package.*/zz-mortis and continue? [Yes/No]")
    );
    assert!(!err5.contains('\x1b'));

    // 6. --json with continue_mode = No: single valid ResolvePlan on stdout.
    let fresh_json = SyntheticPortage::new("aw-json-stop");
    fresh_json.add_pkg("app-misc", "solo-1.0", "~amd64", "MIT", "", "");
    let (r6, out6, _) = run_case(
        &fresh_json,
        &solo_req,
        AutounmaskOptions {
            write: true,
            continue_mode: AutounmaskContinue::No,
            license: true,
            only: false,
        },
        &empty,
        false,
        false,
        false,
        b"",
        Output::Json,
    );
    assert!(matches!(
        r6.unwrap(),
        AutounmaskOutcome::Stop { exit_code: 1 }
    ));
    let plan6 = ResolvePlan::from_json(&out6).unwrap();
    assert!(plan6.autounmask_applied);
    assert_eq!(plan6.applied_changes.len(), 1);
}

#[test]
fn autounmask_guards_readonly_withheld_license_mixed_unsat_and_hook_warn_abort() {
    let portage = SyntheticPortage::new("aw-guards");
    portage.add_pkg("app-misc", "prop-1.0", "~amd64", "PROPRIETARY", "", "");
    portage.add_pkg("app-misc", "kw-1.0", "~amd64", "MIT", "", "");
    let empty = HookDiscovery::default();
    let kw_req = ResolveRequest {
        targets: vec!["app-misc/kw".into()],
        ..Default::default()
    };

    // 1. read_only = true with write = true: NEVER writes to disk.
    let (r1, _, _) = run_case(
        &portage,
        &kw_req,
        AutounmaskOptions {
            write: true,
            continue_mode: AutounmaskContinue::Yes,
            license: true,
            only: false,
        },
        &empty,
        true,
        false,
        false,
        b"",
        Output::Human,
    );
    assert!(matches!(
        r1.unwrap(),
        AutounmaskOutcome::Stop { exit_code: 1 }
    ));
    assert!(
        !portage
            .root()
            .join("etc/portage/package.accept_keywords")
            .exists()
    );

    // 2. --autounmask-license=n withholds PROPRIETARY license -> refuses partial write.
    let (r2, _, _) = run_case(
        &portage,
        &ResolveRequest {
            targets: vec!["app-misc/prop".into()],
            ..Default::default()
        },
        AutounmaskOptions {
            write: true,
            continue_mode: AutounmaskContinue::Yes,
            license: false,
            only: false,
        },
        &empty,
        false,
        false,
        false,
        b"",
        Output::Human,
    );
    assert!(matches!(
        r2.unwrap(),
        AutounmaskOutcome::Stop { exit_code: 1 }
    ));
    assert!(
        !portage
            .root()
            .join("etc/portage/package.accept_keywords")
            .exists()
    );
    assert!(!portage.root().join("etc/portage/package.license").exists());

    // 3. Mixed UNSAT (missing package + fixable ~amd64 package): refuses write.
    let (r3, _, _) = run_case(
        &portage,
        &ResolveRequest {
            targets: vec!["app-misc/kw".into(), "app-misc/nonexistent".into()],
            ..Default::default()
        },
        AutounmaskOptions {
            write: true,
            continue_mode: AutounmaskContinue::Yes,
            license: true,
            only: false,
        },
        &empty,
        false,
        false,
        false,
        b"",
        Output::Human,
    );
    assert!(matches!(
        r3.unwrap(),
        AutounmaskOutcome::Stop { exit_code: 1 }
    ));
    assert!(
        !portage
            .root()
            .join("etc/portage/package.accept_keywords")
            .exists()
    );

    // 4. Failing config-writer hook inside loop: warn falls through, abort emits JSON/NDJSON error.
    let fail_script = portage.tmp.write_script(
        "fail_loop_cw.py",
        "#!/usr/bin/env python3\nimport json\nprint(json.dumps({'ok': False, 'message': 'writer rejected'}))\n",
    );
    for (policy, output, expect_machine_err) in [
        (HookOnError::Warn, Output::Human, false),
        (HookOnError::Abort, Output::Json, true),
        (HookOnError::Abort, Output::Ndjson, true),
    ] {
        let discovery = HookDiscovery {
            hooks: vec![make_manifest(
                "strict-cw",
                vec![HookEvent::ConfigWriter],
                vec![fail_script.display().to_string()],
                10,
                Some(policy),
            )],
            warnings: Vec::new(),
        };
        let (res, out_s, err_s) = run_case(
            &portage,
            &kw_req,
            AutounmaskOptions {
                write: true,
                continue_mode: AutounmaskContinue::Yes,
                license: true,
                only: false,
            },
            &discovery,
            false,
            false,
            false,
            b"",
            output,
        );
        assert!(matches!(
            res.unwrap(),
            AutounmaskOutcome::Stop { exit_code: 1 }
        ));
        assert!(
            !portage
                .root()
                .join("etc/portage/package.accept_keywords")
                .exists()
        );
        if expect_machine_err {
            let v: serde_json::Value = serde_json::from_str(out_s.trim()).unwrap();
            if output == Output::Json {
                assert!(
                    v["error"]["message"]
                        .as_str()
                        .unwrap()
                        .contains("writer rejected")
                );
            } else {
                assert_eq!(v["event"], "hook_error");
                assert_eq!(v["hook"], "strict-cw");
            }
        } else {
            assert!(err_s.contains("refusing to fall back to built-in zz-mortis"));
            assert!(err_s.contains("missing ACCEPT_KEYWORDS"));
        }
    }
}

#[test]
fn render_proposed_changes_reflects_flat_file_and_config_root() {
    use mortis_plan::{ConfigChange, ConflictReason, ConflictReport};

    let portage = SyntheticPortage::new("aw-headers");
    let etc = portage.root().join("etc/portage");
    std::fs::create_dir_all(&etc).unwrap();
    // `package.use` is a flat file; `package.accept_keywords` is absent (will use zz-mortis).
    std::fs::write(etc.join("package.use"), "# flat\n").unwrap();

    let changes = vec![
        ConfigChange::Use {
            atom: "=app-misc/a-1.0".into(),
            flags: vec!["ssl".into()],
            reason: None,
        },
        ConfigChange::Keyword {
            atom: "=app-misc/a-1.0".into(),
            keyword: "~amd64".into(),
            reason: None,
        },
    ];
    let conflict = ConflictReport {
        reason: ConflictReason::Keyword,
        summary: String::new(),
        explanation: String::new(),
        hints: Vec::new(),
        config_fixes: Vec::new(),
        config_changes: changes.clone(),
        has_unfixable_conjunctive: false,
        withheld_license_conflict: false,
        license_alternatives: Vec::new(),
    };
    let mut buf = Vec::new();
    render_proposed_changes(portage.root(), &changes, &conflict, PLAIN, &mut buf);
    let text = String::from_utf8(buf).unwrap();
    assert!(
        text.contains(&format!("# {}/package.use\n", etc.display())),
        "flat file header missing:\n{text}"
    );
    assert!(
        !text.contains("package.use/zz-mortis"),
        "flat file must not claim zz-mortis:\n{text}"
    );
    assert!(
        text.contains(&format!(
            "# {}/package.accept_keywords/zz-mortis\n",
            etc.display()
        )),
        "config_root dir header missing:\n{text}"
    );
}

#[test]
fn autounmask_ask_prompt_wait_excluded_from_load_ms() {
    use std::io::{self, BufRead, Read};
    use std::time::Duration;

    struct DelayedCursor {
        inner: Cursor<Vec<u8>>,
        delay: Duration,
        slept: bool,
    }

    impl Read for DelayedCursor {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            self.inner.read(buf)
        }
    }

    impl BufRead for DelayedCursor {
        fn fill_buf(&mut self) -> io::Result<&[u8]> {
            if !self.slept {
                self.slept = true;
                std::thread::sleep(self.delay);
            }
            self.inner.fill_buf()
        }

        fn consume(&mut self, amt: usize) {
            self.inner.consume(amt);
        }
    }

    let portage = SyntheticPortage::new("aw-ask-timing");
    portage.add_pkg("app-misc", "kw-1.0", "~amd64", "MIT", "", "");
    let (solver, mut data, ctx) = portage.solver_and_data();
    let req = ResolveRequest {
        targets: vec!["app-misc/kw".into()],
        ..Default::default()
    };
    let opts = AutounmaskOptions {
        write: true,
        continue_mode: AutounmaskContinue::Yes,
        license: true,
        only: false,
    };
    let mut stdin = DelayedCursor {
        inner: Cursor::new(b"y\n".to_vec()),
        delay: Duration::from_millis(50),
        slept: false,
    };
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut io_ctx = AutounmaskIo {
        is_tty: true,
        stdin: &mut stdin,
        stdout: &mut stdout,
        stderr: &mut stderr,
        err_style: PLAIN,
        limits: ExecLimits::DEFAULT,
        reload_load_opts: Some(portage.load_opts()),
    };
    let res = resolve_with_autounmask_io(
        &solver,
        &mut data,
        &req,
        0,
        opts,
        &HookDiscovery::default(),
        &ctx,
        false,
        true,
        Output::Human,
        Verbosity::Normal,
        &mut io_ctx,
        || CancelSource::OsSignals,
    )
    .unwrap();
    let AutounmaskOutcome::Resolved(plan) = res else {
        panic!("expected Resolved");
    };
    assert!(
        plan.stats.load_ms < 50,
        "autounmask --ask prompt wait leaked into load_ms: {} ms",
        plan.stats.load_ms
    );
}
