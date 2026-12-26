//! Integration tests for Stage 2b execution telemetry, structured post-wave
//! results, `build_elapsed_ms`, and bare-name `@world` recording.

mod common;

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use mortis_exec::{
    AdmissionConfig, HostMetrics, MemSnapshot, MergeProvider, NativeMergeProvider,
    PortageMergeConfig, PortageMergeProvider, PsiSnapshot, Scheduler, StagedBuild, TmpdirSnapshot,
    WorldDeselect, WorldTargets,
};
use mortis_merge::{MergeConfig, MergeFeatures};
use mortis_plan::{
    ActionKind, Distfile, ElogEntry, ExecOptions, ExecReport, FetchManifest, PreservedLib,
    Restrict, SCHEMA_VERSION, Settings,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use common::{
    GIB, Gate, MockMerger, MockRunner, StaticProbe, TraceState, action, ample_metrics, base_caps,
    digests_of, empty_solver_data, plan, rt, temp_dir,
};

#[test]
fn pretend_progress_and_finalize_started_events_emitted_in_order() {
    let trace = TraceState::new();
    let mut a = action(ActionKind::Ebuild, "app-misc/p1-1.0");
    a.defined_phases = vec!["pretend".into(), "compile".into(), "install".into()];
    let mut b = action(ActionKind::Ebuild, "app-misc/p2-1.0");
    b.defined_phases = vec!["pretend".into(), "compile".into(), "install".into()];
    let p = plan(vec![a, b]);

    let caps = base_caps(
        &trace,
        MockRunner::new(Arc::clone(&trace)),
        MockMerger::new(Arc::clone(&trace)),
        StaticProbe::new(ample_metrics()),
    );
    let sched = Scheduler::new(
        ExecOptions {
            jobs: 2,
            ..Default::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let report = rt()
        .block_on(sched.run(&empty_solver_data(), &p, &caps))
        .unwrap();
    assert!(report.is_success());

    let events = trace.events.lock().unwrap();
    let start_pos = events
        .iter()
        .position(|e| e == "pretend_start:2")
        .expect("PretendStarted");
    let prog1_pos = events
        .iter()
        .position(|e| e.starts_with("pretend_prog:1/2:"))
        .expect("PretendProgress 1/2");
    let prog2_pos = events
        .iter()
        .position(|e| e.starts_with("pretend_prog:2/2:"))
        .expect("PretendProgress 2/2");
    let end_pos = events
        .iter()
        .position(|e| e == "pretend_end")
        .expect("PretendFinished");
    let fin_pos = events
        .iter()
        .position(|e| e == "finalize_start")
        .expect("FinalizeStarted");
    let sum_pos = events
        .iter()
        .position(|e| e.starts_with("summary:"))
        .expect("WaveSummary");
    assert!(start_pos < prog1_pos && prog1_pos < prog2_pos && prog2_pos < end_pos);
    assert!(end_pos < fin_pos && fin_pos < sum_pos);
}

#[test]
fn fetch_retry_forwards_mortis_fetch_failover_to_exec_event() {
    let dir = temp_dir("fetch-retry");
    let trace = TraceState::new();
    let payload = b"recovered-tarball-payload".to_vec();

    let report = rt().block_on(async {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let body = payload.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let body = body.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let Ok(n) = stream.read(&mut buf).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    if path == "/fail/pkg.tar.gz" {
                        let _ = stream
                            .write_all(
                                b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                            )
                            .await;
                    } else if path == "/ok/pkg.tar.gz" {
                        let head = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = stream.write_all(head.as_bytes()).await;
                        let _ = stream.write_all(&body).await;
                    }
                    let _ = stream.shutdown().await;
                });
            }
        });

        let manifest = FetchManifest {
            schema_version: SCHEMA_VERSION,
            settings: Settings {
                distdir: dir.join("distfiles"),
                pkgdir: dir.join("binpkgs"),
                mirrors: Vec::new(),
                local_mirrors: Vec::new(),
                gpg_dir: None,
            },
            distfiles: vec![Distfile {
                filename: "pkg.tar.gz".into(),
                size: Some(payload.len() as u64),
                digests: digests_of(&payload),
                uris: vec![
                    format!("http://{addr}/fail/pkg.tar.gz"),
                    format!("http://{addr}/ok/pkg.tar.gz"),
                ],
                restrict: Restrict::default(),
                owners: vec!["app-misc/retry-1.0::gentoo".into()],
            }],
            binpkgs: Vec::new(),
        };

        let p = plan(vec![action(ActionKind::Ebuild, "app-misc/retry-1.0")]);
        let mut caps = base_caps(
            &trace,
            MockRunner::new(Arc::clone(&trace)),
            MockMerger::new(Arc::clone(&trace)),
            StaticProbe::new(ample_metrics()),
        );
        caps.provide(manifest).unwrap();

        let sched = Scheduler::new(
            ExecOptions {
                jobs: 1,
                fetch_jobs: 2,
                ..Default::default()
            },
            Arc::new(AtomicBool::new(false)),
        );
        sched.run(&empty_solver_data(), &p, &caps).await.unwrap()
    });

    assert!(report.is_success());
    let events = trace.events.lock().unwrap();
    assert!(
        events.iter().any(|e| {
            e.starts_with("fetch_retry:app-misc/retry-1.0:pkg.tar.gz:")
                && e.contains("/fail/pkg.tar.gz:")
        }),
        "expected forwarded FetchRetry event, got: {events:?}"
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn admission_status_emits_on_state_transitions_and_clears_without_spam() {
    let trace = TraceState::new();
    let probe = StaticProbe::new(HostMetrics {
        psi: Some(PsiSnapshot {
            some_avg10: 12.0,
            full_avg10: 0.0,
        }),
        mem: Some(MemSnapshot {
            total_bytes: 32 * GIB,
            available_bytes: 24 * GIB,
        }),
        tmpdir: Some(TmpdirSnapshot {
            free_bytes: 20 * GIB,
            is_tmpfs: true,
        }),
        load_avg_1m: Some(1.0),
        total_cores: 8,
    });

    let release_llvm = Gate::new();
    let mut runner = MockRunner::new(Arc::clone(&trace));
    runner
        .build_gates
        .insert("llvm-core/llvm-19.1.0".into(), Arc::clone(&release_llvm));
    let mut caps = base_caps(
        &trace,
        runner,
        MockMerger::new(Arc::clone(&trace)),
        Arc::clone(&probe),
    );
    caps.provide(AdmissionConfig {
        max_jobs: 4,
        ..AdmissionConfig::default()
    })
    .unwrap();

    let p = plan(vec![
        action(ActionKind::Ebuild, "llvm-core/llvm-19.1.0"),
        action(ActionKind::Ebuild, "dev-lang/rust-1.85.0"),
    ]);

    let probe_bg = Arc::clone(&probe);
    let gate_bg = Arc::clone(&release_llvm);
    let trace_bg = Arc::clone(&trace);
    let report = rt().block_on(async move {
        let controller = tokio::spawn(async move {
            // Let multiple 25ms ticks elapse under PSI pressure (verifies no spam).
            tokio::time::sleep(Duration::from_millis(80)).await;
            let mut cool = probe_bg.0.lock().unwrap().clone();
            cool.psi = Some(PsiSnapshot {
                some_avg10: 0.0,
                full_avg10: 0.0,
            });
            probe_bg.set(cool);
            // Wait until MEGA limit triggers while llvm is held open.
            let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
            loop {
                let seen_mega = trace_bg
                    .events
                    .lock()
                    .unwrap()
                    .iter()
                    .any(|e| e == "admission:MEGA limit:waiting=1");
                if seen_mega {
                    break;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "expected MEGA limit admission event: {:?}",
                    trace_bg.events.lock().unwrap()
                );
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            gate_bg.open();
        });
        let sched = Scheduler::new(
            ExecOptions {
                jobs: 4,
                ..Default::default()
            },
            Arc::new(AtomicBool::new(false)),
        );
        let rep = sched.run(&empty_solver_data(), &p, &caps).await.unwrap();
        controller.await.unwrap();
        rep
    });
    assert!(report.is_success());

    let admission_events: Vec<String> = trace
        .events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.starts_with("admission:"))
        .cloned()
        .collect();
    assert_eq!(
        admission_events,
        vec![
            "admission:PSI memory:waiting=2",
            "admission:MEGA limit:waiting=1",
            "admission:clear:waiting=0",
        ],
        "expected exact transition-only AdmissionStatus sequence"
    );
}

#[test]
fn structured_report_build_elapsed_ms_and_bare_world_targets() {
    let trace = TraceState::new();
    let mut rg = action(ActionKind::Ebuild, "sys-apps/ripgrep-14.1.1");
    rg.repo = Some("gentoo".into());
    let mut py = action(ActionKind::Binpkg, "dev-lang/python-3.13.1");
    py.slot = "3.13".into();
    py.repo = Some("gentoo".into());
    let mut mb = action(ActionKind::Binpkg, "app-portage/mortis-bin-0.5.0");
    mb.repo = Some("locez".into());
    let un = action(ActionKind::Uninstall, "app-misc/obsolete-1.0");

    let mut runner = MockRunner::new(Arc::clone(&trace));
    runner
        .build_elapsed_ms
        .insert("sys-apps/ripgrep-14.1.1".into(), 11_800);

    let mut merger = MockMerger::new(Arc::clone(&trace));
    merger.merge_protected_files.insert(
        "sys-apps/ripgrep-14.1.1".into(),
        vec![
            "/etc/._cfg0000_b.conf".into(),
            "/etc/._cfg0000_a.conf".into(),
        ],
    );
    merger.merge_preserved_libs.insert(
        "dev-lang/python-3.13.1".into(),
        vec![PreservedLib {
            cpv: "dev-lang/python-3.13.1".into(),
            paths: vec!["/usr/lib64/libpython3.13.so.1.0".into()],
        }],
    );
    merger.finalize_outcome.elogs = vec![
        ElogEntry {
            cpv: "sys-apps/ripgrep-14.1.1".into(),
            messages: vec!["  * [LOG] installed rg".into()],
        },
        ElogEntry {
            cpv: "sys-apps/ripgrep-14.1.1".into(),
            messages: vec!["  * [WARN] check completions".into()],
        },
    ];
    merger.finalize_outcome.protected_files = vec![
        "/etc/._cfg0000_a.conf".into(),
        "/etc/._cfg0000_c.conf".into(),
    ];
    merger.finalize_outcome.preserved_libs = vec![
        PreservedLib {
            cpv: "dev-lang/python-3.13.1".into(),
            paths: vec![
                "/usr/lib64/libpython3.13.so.1.0".into(),
                "/usr/lib64/libpython3.13.so".into(),
            ],
        },
        PreservedLib {
            cpv: "app-misc/foo-1.0".into(),
            paths: vec!["/usr/lib64/libfoo.so.1".into()],
        },
    ];
    merger.finalize_outcome.world_notices = vec![
        "recorded sys-apps/ripgrep in @world".into(),
        "recorded sys-apps/ripgrep in @world".into(),
        "recorded dev-lang/python:3.13 in @world".into(),
    ];
    merger.finalize_outcome.recorded_world = vec![
        "sys-apps/ripgrep".into(),
        String::new(),
        "sys-apps/ripgrep".into(),
        "dev-lang/python:3.13".into(),
        "app-portage/mortis-bin".into(),
    ];
    merger.finalize_outcome.deselected_world = vec![
        "app-misc/obsolete".into(),
        String::new(),
        "app-misc/obsolete".into(),
    ];
    merger.finalize_outcome.notices = vec!["ad-hoc non-structured notice".into()];

    let mut caps = base_caps(&trace, runner, merger, StaticProbe::new(ample_metrics()));
    caps.provide(WorldTargets(vec![
        "world".into(),
        "system".into(),
        "@custom".into(),
        "ripgrep".into(),
        "python:3.13".into(),
        "mortis-bin::locez".into(),
    ]))
    .unwrap();
    caps.provide(WorldDeselect(vec!["app-misc/obsolete".into()]))
        .unwrap();

    let sched = Scheduler::new(
        ExecOptions {
            jobs: 2,
            ..Default::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let report = rt()
        .block_on(sched.run(&empty_solver_data(), &plan(vec![rg, py, mb, un]), &caps))
        .unwrap();
    assert!(report.is_success());

    // 1. build_elapsed_ms set ONLY for merged ebuilds, None for binpkg & uninstall.
    assert_eq!(report.items[0].build_elapsed_ms, Some(11_800));
    assert_eq!(report.items[1].build_elapsed_ms, None);
    assert_eq!(report.items[2].build_elapsed_ms, None);
    assert_eq!(report.items[3].build_elapsed_ms, None);

    // 2. Bare-name @world recording resolved canonical cat/pkg and cat/pkg:slot.
    let fin = trace.finalized.lock().unwrap();
    let summaries = &fin[0];
    let by_cpv: HashMap<&str, (&bool, Option<&str>)> = summaries
        .iter()
        .map(|s| (s.cpv.as_str(), (&s.record_world, s.world_atom.as_deref())))
        .collect();
    assert_eq!(
        by_cpv["sys-apps/ripgrep-14.1.1"],
        (&true, Some("sys-apps/ripgrep"))
    );
    assert_eq!(
        by_cpv["dev-lang/python-3.13.1"],
        (&true, Some("dev-lang/python:3.13"))
    );
    assert_eq!(
        by_cpv["app-portage/mortis-bin-0.5.0"],
        (&true, Some("app-portage/mortis-bin"))
    );

    // 3. Deduplicated & sorted structured ExecReport fields.
    assert_eq!(report.elogs.len(), 1);
    assert_eq!(report.elogs[0].cpv, "sys-apps/ripgrep-14.1.1");
    assert_eq!(
        report.elogs[0].messages,
        vec!["  * [LOG] installed rg", "  * [WARN] check completions"]
    );
    assert_eq!(
        report.protected_files,
        vec![
            "/etc/._cfg0000_a.conf",
            "/etc/._cfg0000_b.conf",
            "/etc/._cfg0000_c.conf",
        ]
    );
    assert_eq!(
        report.preserved_libs,
        vec![
            PreservedLib {
                cpv: "app-misc/foo-1.0".into(),
                paths: vec!["/usr/lib64/libfoo.so.1".into()],
            },
            PreservedLib {
                cpv: "dev-lang/python-3.13.1".into(),
                paths: vec![
                    "/usr/lib64/libpython3.13.so".into(),
                    "/usr/lib64/libpython3.13.so.1.0".into(),
                ],
            },
        ]
    );
    assert_eq!(
        report.world_notices,
        vec![
            "recorded sys-apps/ripgrep in @world",
            "recorded dev-lang/python:3.13 in @world",
        ]
    );
    assert_eq!(
        report.recorded_world,
        vec![
            "sys-apps/ripgrep",
            "dev-lang/python:3.13",
            "app-portage/mortis-bin",
        ]
    );
    assert_eq!(report.deselected_world, vec!["app-misc/obsolete"]);

    // 4. ExecReport JSON round-trip preserves structured @world fields.
    let json = serde_json::to_string(&report).unwrap();
    assert!(json.contains("\"recorded_world\""));
    assert!(json.contains("\"deselected_world\""));
    assert_eq!(ExecReport::from_json(&json).unwrap(), report);

    // 5. Only ad-hoc non-structured notice emitted as ExecEvent::Notice.
    let notice_events: Vec<String> = trace
        .events
        .lock()
        .unwrap()
        .iter()
        .filter(|e| e.starts_with("notice:"))
        .cloned()
        .collect();
    assert_eq!(notice_events, vec!["notice:ad-hoc non-structured notice"]);
}

#[test]
fn native_merge_and_portage_finalize_surface_structured_config_protect_paths() {
    let dir = temp_dir("native-protected");
    let root = dir.join("root");
    let cfg_root = dir.join("cfg");
    let tmpdir = dir.join("tmp");
    let build_dir = dir.join("work/cfgpkg-1.0");
    let image_dir = build_dir.join("image");
    let build_info = build_dir.join("build-info");

    // Pre-existing user-modified file in /etc triggers CONFIG_PROTECT -> ._cfg0000_demo.conf.
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::write(root.join("etc/demo.conf"), "user-edited=1\n").unwrap();
    fs::create_dir_all(image_dir.join("etc")).unwrap();
    fs::create_dir_all(&build_info).unwrap();
    fs::write(image_dir.join("etc/demo.conf"), "upstream-default=2\n").unwrap();
    for (k, v) in [
        ("CATEGORY", "app-misc"),
        ("PF", "cfgpkg-1.0"),
        ("SLOT", "0"),
        ("EAPI", "8"),
        ("DEFINED_PHASES", "install"),
    ] {
        fs::write(build_info.join(k), format!("{v}\n")).unwrap();
    }

    let merge_cfg = MergeConfig {
        root: root.clone(),
        eroot: root.clone(),
        config_root: cfg_root.clone(),
        vdb_dir: root.join("var/db/pkg"),
        tmpdir: tmpdir.clone(),
        config_protect: vec!["/etc".into()],
        config_protect_mask: Vec::new(),
        collision_ignore: Vec::new(),
        xattr_exclude: Vec::new(),
        install_mask: Vec::new(),
        has_user_bashrc: false,
        features: MergeFeatures::default(),
    };
    let daemon = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: PathBuf::from("python3"),
        config_root: cfg_root.clone(),
        root: root.clone(),
        binrepo_verify_signature: BTreeMap::new(),
    });
    let provider = NativeMergeProvider::new(merge_cfg, daemon, None, BTreeMap::new(), false);

    let runtime = rt();
    let outcome = runtime
        .block_on(provider.merge_ebuild(&StagedBuild {
            cpv: "app-misc/cfgpkg-1.0".into(),
            slot: "0".into(),
            ebuild_path: dir.join("cfgpkg-1.0.ebuild"),
            image_dir: Some(image_dir),
            build_dir: Some(build_dir),
            log_path: None,
            elapsed_ms: 1,
        }))
        .unwrap();
    assert_eq!(outcome.protected_files.len(), 1);
    assert!(
        outcome.protected_files[0].ends_with("/etc/._cfg0000_demo.conf"),
        "expected ._cfg0000_demo.conf in MergeOutcome.protected_files: {:?}",
        outcome.protected_files
    );

    // If real Portage is installed, also verify finalize_wave surfaces the exact same path!
    let has_portage = std::process::Command::new("python3")
        .args(["-c", "import portage"])
        .status()
        .is_ok_and(|s| s.success());
    if has_portage {
        fs::create_dir_all(cfg_root.join("etc/portage/make.profile")).unwrap();
        fs::write(
            cfg_root.join("etc/portage/make.profile/make.defaults"),
            "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\n",
        )
        .unwrap();
        fs::write(cfg_root.join("etc/portage/make.profile/eapi"), "8\n").unwrap();
        fs::write(
            cfg_root.join("etc/portage/make.conf"),
            format!(
                "CONFIG_PROTECT=\"/etc\"\nPORTAGE_TMPDIR=\"{}\"\n",
                tmpdir.display()
            ),
        )
        .unwrap();
        let fin = runtime.block_on(provider.finalize_wave(&[], &[])).unwrap();
        assert_eq!(fin.protected_files, outcome.protected_files);
        assert!(
            fin.notices.is_empty(),
            "structured protected_files must not be duplicated into ad-hoc notices: {:?}",
            fin.notices
        );
    }

    let _ = fs::remove_dir_all(&dir);
}
