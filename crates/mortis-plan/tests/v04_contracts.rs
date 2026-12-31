//! Wire contract tests for v0.4.0 additive schemas (`ConfigChange`,
//! `ConflictReport`, `ResolvePlan`, `ExecReport`, `hooks`, and `sync`).

use std::path::PathBuf;
use std::str::FromStr;

use mortis_plan::{
    AutounmaskPolicy, ConfigChange, ConfigWriterRequest, ConflictReason, ConflictReport,
    ExecReport, HOOK_SCHEMA_VERSION, HookEvent, HookOnError, HookResponse, LicenseAlternative,
    PlanError, PostDeselectRequest, PostPruneRequest, PostWeaveRequest, PreResolveRequest,
    RepoSyncResult, RepoSyncStatus, ResolvePlan, ResolveRequest, ResolveStats, ResolveStatus,
    SCHEMA_VERSION, SyncReport, UseContradiction, normalize_config_changes,
};

#[test]
fn config_change_tagged_serde_rank_and_normalization() {
    let raw = vec![
        ConfigChange::Use {
            atom: "=dev-libs/foo-2.0".into(),
            flags: vec!["ssl".into(), "zlib".into()],
            reason: Some("required by bar".into()),
        },
        ConfigChange::License {
            atom: "=sys-kernel/linux-firmware-20260101".into(),
            licenses: vec!["no-source-code".into()],
            reason: None,
        },
        ConfigChange::Keyword {
            atom: "=app-i18n/librime-1.18.0".into(),
            keyword: "~amd64".into(),
            reason: Some("accept ~amd64 keyword".into()),
        },
        ConfigChange::Unmask {
            atom: "=net-misc/bar-9999".into(),
            reason: Some("masked by >=net-misc/bar-9999".into()),
        },
        ConfigChange::Use {
            atom: "=dev-libs/foo-2.0".into(),
            flags: vec!["-minimal".into(), "ssl".into()],
            reason: Some("required by baz".into()),
        },
        ConfigChange::License {
            atom: "=sys-kernel/linux-firmware-20260101".into(),
            licenses: vec!["linux-fw-redistributable".into(), "no-source-code".into()],
            reason: Some("accept required license(s)".into()),
        },
        ConfigChange::Unmask {
            atom: "=net-misc/bar-9999".into(),
            reason: None,
        },
        ConfigChange::Keyword {
            atom: "=app-i18n/librime-1.18.0".into(),
            keyword: "~amd64".into(),
            reason: Some("accept ~amd64 keyword".into()),
        },
        ConfigChange::Use {
            atom: "=dev-libs/empty-1.0".into(),
            flags: Vec::new(),
            reason: None,
        },
    ];

    let normalized = normalize_config_changes(raw.clone()).unwrap();
    let reversed_norm = normalize_config_changes(raw.into_iter().rev().collect()).unwrap();
    assert_eq!(
        normalized, reversed_norm,
        "normalization must be order-independent"
    );
    assert_eq!(
        normalize_config_changes(normalized.clone()).unwrap(),
        normalized,
        "normalization must be idempotent"
    );

    assert_eq!(normalized.len(), 4);
    assert_eq!(normalized[0].kind_rank(), 0);
    assert_eq!(normalized[0].atom(), "=net-misc/bar-9999");
    assert_eq!(normalized[1].kind_rank(), 1);
    assert_eq!(normalized[1].atom(), "=app-i18n/librime-1.18.0");
    assert_eq!(normalized[2].kind_rank(), 2);
    assert_eq!(normalized[2].atom(), "=sys-kernel/linux-firmware-20260101");
    assert_eq!(normalized[3].kind_rank(), 3);
    assert_eq!(normalized[3].atom(), "=dev-libs/foo-2.0");

    assert_eq!(
        normalized[2],
        ConfigChange::License {
            atom: "=sys-kernel/linux-firmware-20260101".into(),
            licenses: vec!["linux-fw-redistributable".into(), "no-source-code".into(),],
            reason: Some("accept required license(s)".into()),
        }
    );
    assert_eq!(
        normalized[3],
        ConfigChange::Use {
            atom: "=dev-libs/foo-2.0".into(),
            flags: vec!["-minimal".into(), "ssl".into(), "zlib".into()],
            reason: Some("required by bar; required by baz".into()),
        }
    );

    let json = serde_json::to_value(&normalized).unwrap();
    assert_eq!(json[0]["kind"], "unmask");
    assert_eq!(json[1]["kind"], "keyword");
    assert_eq!(json[1]["keyword"], "~amd64");
    assert_eq!(json[2]["kind"], "license");
    assert_eq!(
        json[2]["licenses"],
        serde_json::json!(["linux-fw-redistributable", "no-source-code"])
    );
    assert_eq!(json[3]["kind"], "use");
    assert_eq!(
        json[3]["flags"],
        serde_json::json!(["-minimal", "ssl", "zlib"])
    );

    let no_reason = ConfigChange::Unmask {
        atom: "=cat/a-1".into(),
        reason: None,
    };
    let no_reason_val = serde_json::to_value(&no_reason).unwrap();
    assert!(no_reason_val.get("reason").is_none());
}

#[test]
fn normalize_config_changes_rejects_contradictory_use_flags() {
    let err = normalize_config_changes(vec![
        ConfigChange::Use {
            atom: "=dev-libs/foo-2.0".into(),
            flags: vec!["ssl".into()],
            reason: None,
        },
        ConfigChange::Use {
            atom: "=dev-libs/foo-2.0".into(),
            flags: vec!["-ssl".into()],
            reason: None,
        },
    ])
    .unwrap_err();
    assert_eq!(
        err,
        UseContradiction {
            atom: "=dev-libs/foo-2.0".into(),
            flag: "ssl".into(),
        }
    );
    assert!(err.to_string().contains("=dev-libs/foo-2.0"));
    assert!(err.to_string().contains("ssl"));

    // Contradiction with leading `+` in a single entry is also caught.
    let err2 = normalize_config_changes(vec![ConfigChange::Use {
        atom: "=dev-libs/bar-1.0".into(),
        flags: vec!["+icu".into(), "-icu".into()],
        reason: None,
    }])
    .unwrap_err();
    assert_eq!(err2.flag, "icu");
}

#[test]
fn conflict_report_fixability_and_resolve_plan_autounmask_fields() {
    let base = ConflictReport {
        reason: ConflictReason::Keyword,
        summary: "missing keyword".into(),
        explanation: "need ~amd64".into(),
        hints: Vec::new(),
        config_fixes: Vec::new(),
        config_changes: Vec::new(),
        has_unfixable_conjunctive: false,
        withheld_license_conflict: false,
        license_alternatives: Vec::new(),
    };
    assert!(!base.is_purely_fixable(), "empty changes cannot be fixable");

    let mut fixable = base;
    fixable.config_changes.push(ConfigChange::Keyword {
        atom: "=app-i18n/librime-1.18.0".into(),
        keyword: "~amd64".into(),
        reason: None,
    });
    assert!(fixable.is_purely_fixable());

    let mut mixed = fixable.clone();
    mixed.has_unfixable_conjunctive = true;
    assert!(!mixed.is_purely_fixable());

    let mut withheld = fixable.clone();
    withheld.withheld_license_conflict = true;
    assert!(!withheld.is_purely_fixable());

    fixable.license_alternatives.push(LicenseAlternative {
        atom: "=app-misc/dual-1.0".into(),
        chosen: vec!["MIT".into()],
        alternatives: vec![vec!["MIT".into()], vec!["Proprietary-EULA".into()]],
    });

    let plan = ResolvePlan {
        schema_version: SCHEMA_VERSION,
        status: ResolveStatus::Unsat,
        actions: Vec::new(),
        nomerge_nodes: Vec::new(),
        blockers: Vec::new(),
        warnings: Vec::new(),
        conflict: Some(fixable),
        stats: ResolveStats::default(),
        skipped_updates: Vec::new(),
        rebuild_causes: Vec::new(),
        use_expand: Vec::new(),
        use_expand_hidden: Vec::new(),
        autounmask_applied: true,
        applied_changes: vec![ConfigChange::Unmask {
            atom: "=net-misc/bar-9999".into(),
            reason: None,
        }],
    };
    let json = serde_json::to_string(&plan).unwrap();
    let val: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(val["autounmask_applied"], true);
    assert_eq!(val["applied_changes"][0]["kind"], "unmask");
    assert!(val["conflict"].get("has_unfixable_conjunctive").is_none());
    assert!(val["conflict"].get("withheld_license_conflict").is_none());
    assert_eq!(
        val["conflict"]["license_alternatives"][0]["chosen"],
        serde_json::json!(["MIT"])
    );
    assert_eq!(ResolvePlan::from_json(&json).unwrap(), plan);

    // Legacy v1 ResolvePlan omitting all new fields deserializes and omits defaults.
    let legacy = r#"{"schema_version":1,"status":"resolved"}"#;
    let parsed = ResolvePlan::from_json(legacy).unwrap();
    assert!(parsed.nomerge_nodes.is_empty());
    assert!(!parsed.autounmask_applied);
    assert!(parsed.applied_changes.is_empty());
    let re_val = serde_json::to_value(&parsed).unwrap();
    assert!(re_val.get("nomerge_nodes").is_none());
    assert!(re_val.get("autounmask_applied").is_none());
    assert!(re_val.get("applied_changes").is_none());

    // ResolveRequest.autounmask.allow_license defaults to None and graph.dynamic_deps defaults to true (omitted on wire).
    let legacy_req: ResolveRequest = serde_json::from_str(r#"{"targets":["@world"]}"#).unwrap();
    assert_eq!(legacy_req.autounmask.allow_license, None);
    assert!(legacy_req.graph.dynamic_deps);
    let legacy_req_val = serde_json::to_value(&legacy_req).unwrap();
    assert!(legacy_req_val.get("autounmask_license").is_none());
    assert!(legacy_req_val.get("autounmask").is_none());
    assert!(legacy_req_val.get("dynamic_deps").is_none());

    // Legacy top-level `autounmask_license` deserializes into `autounmask.allow_license`,
    // while re-serialization emits nested `autounmask` and never emits `autounmask_license`.
    let legacy_no_lic: ResolveRequest =
        serde_json::from_str(r#"{"targets":["app-misc/eula"],"autounmask_license":false}"#)
            .unwrap();
    let no_lic_req = ResolveRequest {
        targets: vec!["app-misc/eula".into()],
        autounmask: AutounmaskPolicy {
            allow_license: Some(false),
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(legacy_no_lic, no_lic_req);
    let no_lic_json = serde_json::to_string(&no_lic_req).unwrap();
    let no_lic_val: serde_json::Value = serde_json::from_str(&no_lic_json).unwrap();
    assert!(no_lic_val.get("autounmask_license").is_none());
    assert_eq!(no_lic_val["autounmask"]["allow_license"], false);
    assert_eq!(
        serde_json::from_str::<ResolveRequest>(&no_lic_json).unwrap(),
        no_lic_req
    );
}

#[test]
fn exec_report_world_fields_round_trip_and_compat() {
    let legacy = r#"{
        "schema_version": 1,
        "dry_run": false,
        "items": [],
        "summary": {},
        "aborted": false
    }"#;
    let parsed = ExecReport::from_json(legacy).unwrap();
    assert!(parsed.recorded_world.is_empty());
    assert!(parsed.deselected_world.is_empty());
    let v = serde_json::to_value(&parsed).unwrap();
    assert!(v.get("recorded_world").is_none());
    assert!(v.get("deselected_world").is_none());

    let mut rich = parsed;
    rich.recorded_world = vec!["app-i18n/librime".into()];
    rich.deselected_world = vec!["app-misc/old".into()];
    let json = serde_json::to_string(&rich).unwrap();
    assert_eq!(ExecReport::from_json(&json).unwrap(), rich);
}

#[test]
fn hook_events_policies_and_wire_envelopes() {
    assert_eq!(HOOK_SCHEMA_VERSION, 1);

    let cases = [
        (HookEvent::PreResolve, "pre-resolve", HookOnError::Abort),
        (HookEvent::ConfigWriter, "config-writer", HookOnError::Abort),
        (HookEvent::PostWeave, "post-weave", HookOnError::Warn),
        (HookEvent::PostPrune, "post-prune", HookOnError::Warn),
        (HookEvent::PostDeselect, "post-deselect", HookOnError::Warn),
    ];
    for (ev, name, default_err) in cases {
        assert_eq!(ev.as_str(), name);
        assert_eq!(ev.to_string(), name);
        assert_eq!(HookEvent::from_str(name).unwrap(), ev);
        assert_eq!(ev.default_on_error(), default_err);
        assert_eq!(serde_json::to_value(ev).unwrap(), serde_json::json!(name));
    }
    assert!(HookEvent::from_str("post-sync").is_err());
    assert_eq!(HookOnError::from_str("abort").unwrap(), HookOnError::Abort);
    assert_eq!(HookOnError::from_str("warn").unwrap(), HookOnError::Warn);
    assert!(HookOnError::from_str("ignore").is_err());

    // PreResolveRequest with null sudo_user keeps `"sudo_user": null` on the wire.
    let pre = PreResolveRequest {
        schema_version: HOOK_SCHEMA_VERSION,
        event: HookEvent::PreResolve,
        command: "upgrade".into(),
        root: "/".into(),
        config_root: "/".into(),
        read_only: false,
        targets: vec!["@world".into()],
        sudo_user: None,
    };
    let pre_val = serde_json::to_value(&pre).unwrap();
    assert_eq!(pre_val["schema_version"], 1);
    assert_eq!(pre_val["event"], "pre-resolve");
    assert!(pre_val.get("sudo_user").is_some_and(|v| v.is_null()));
    assert_eq!(
        serde_json::from_value::<PreResolveRequest>(pre_val).unwrap(),
        pre
    );

    // ConfigWriterRequest
    let cw = ConfigWriterRequest {
        schema_version: HOOK_SCHEMA_VERSION,
        event: HookEvent::ConfigWriter,
        command: "weave".into(),
        root: "/".into(),
        config_root: "/".into(),
        sudo_user: Some("alice".into()),
        changes: vec![ConfigChange::Keyword {
            atom: "=app-i18n/librime-1.18.0".into(),
            keyword: "~amd64".into(),
            reason: Some("accept ~amd64 keyword".into()),
        }],
    };
    let cw_json = serde_json::to_string(&cw).unwrap();
    assert_eq!(
        serde_json::from_str::<ConfigWriterRequest>(&cw_json).unwrap(),
        cw
    );

    // PostWeaveRequest MUST NOT contain `deselected`.
    let pw = PostWeaveRequest {
        schema_version: HOOK_SCHEMA_VERSION,
        event: HookEvent::PostWeave,
        command: "weave".into(),
        root: "/".into(),
        config_root: "/".into(),
        sudo_user: Some("alice".into()),
        oneshot: false,
        aborted: false,
        explicit_targets: vec!["app-i18n/librime".into()],
        recorded_world: vec!["app-i18n/librime".into()],
        merged: vec!["app-i18n/librime-1.18.0".into()],
        unmerged: Vec::new(),
        failed: Vec::new(),
    };
    let pw_val = serde_json::to_value(&pw).unwrap();
    assert!(
        pw_val.get("deselected").is_none(),
        "post-weave must not have a deselected field"
    );
    assert_eq!(
        serde_json::from_value::<PostWeaveRequest>(pw_val).unwrap(),
        pw
    );

    // PostPruneRequest & PostDeselectRequest
    let pp = PostPruneRequest {
        schema_version: HOOK_SCHEMA_VERSION,
        event: HookEvent::PostPrune,
        command: "prune".into(),
        root: "/".into(),
        config_root: "/".into(),
        sudo_user: Some("alice".into()),
        aborted: false,
        explicit_targets: vec!["app-i18n/librime".into()],
        unmerged: vec!["app-i18n/librime-1.18.0".into()],
        deselected: vec!["app-i18n/librime".into()],
        failed: Vec::new(),
    };
    let pp_json = serde_json::to_string(&pp).unwrap();
    assert_eq!(
        serde_json::from_str::<PostPruneRequest>(&pp_json).unwrap(),
        pp
    );

    let pd = PostDeselectRequest {
        schema_version: HOOK_SCHEMA_VERSION,
        event: HookEvent::PostDeselect,
        command: "deselect".into(),
        root: "/".into(),
        config_root: "/".into(),
        sudo_user: None,
        deselected: vec!["app-misc/ripgrep".into()],
    };
    let pd_json = serde_json::to_string(&pd).unwrap();
    assert_eq!(
        serde_json::from_str::<PostDeselectRequest>(&pd_json).unwrap(),
        pd
    );

    // HookResponse forward compatibility & null/omitted changed handling
    let r_min: HookResponse = serde_json::from_str(r#"{"ok": true}"#).unwrap();
    assert!(r_min.ok && !r_min.changed && r_min.message.is_none());

    let r_null: HookResponse =
        serde_json::from_str(r#"{"ok": true, "changed": null, "message": null}"#).unwrap();
    assert!(r_null.ok && !r_null.changed && r_null.message.is_none());

    let r_extra: HookResponse = serde_json::from_str(
        r#"{"ok": true, "changed": true, "message": "synced", "extra_v2": {"nested": 42}}"#,
    )
    .unwrap();
    assert_eq!(
        r_extra,
        HookResponse {
            ok: true,
            changed: true,
            message: Some("synced".into()),
        }
    );

    assert!(serde_json::from_str::<HookResponse>(r#"{"changed": true}"#).is_err());
    assert!(serde_json::from_str::<HookResponse>(r#"{"ok": true, "changed": "yes"}"#).is_err());
}

#[test]
fn sync_report_round_trip_and_status_wire_names() {
    let report = SyncReport {
        schema_version: SCHEMA_VERSION,
        dry_run: false,
        repos: vec![
            RepoSyncResult {
                repo: "gentoo".into(),
                location: PathBuf::from("/var/db/repos/gentoo"),
                sync_type: Some("git".into()),
                sync_uri: Some("https://github.com/gentoo-mirror/gentoo.git".into()),
                status: RepoSyncStatus::Updated,
                elapsed_ms: 1200,
                message: Some("fast-forwarded".into()),
                warnings: Vec::new(),
            },
            RepoSyncResult {
                repo: "local".into(),
                location: PathBuf::from("/var/db/repos/local"),
                sync_type: None,
                sync_uri: None,
                status: RepoSyncStatus::Skipped,
                elapsed_ms: 0,
                message: Some("auto-sync disabled".into()),
                warnings: vec!["no sync-uri configured".into()],
            },
        ],
        elapsed_ms: 1205,
        warnings: Vec::new(),
        diff: None,
    };
    assert!(report.is_success());
    let json = serde_json::to_string(&report).unwrap();
    let v: serde_json::Value = serde_json::from_str(&json).unwrap();
    assert_eq!(v["repos"][0]["status"], "updated");
    assert_eq!(v["repos"][1]["status"], "skipped");
    assert!(v["repos"][1].get("sync_type").is_none());
    assert_eq!(SyncReport::from_json(&json).unwrap(), report);

    assert_eq!(
        serde_json::to_value(RepoSyncStatus::UpToDate).unwrap(),
        "up_to_date"
    );
    assert_eq!(
        serde_json::to_value(RepoSyncStatus::DryRun).unwrap(),
        "dry_run"
    );

    let mut failed = report;
    failed.repos[0].status = RepoSyncStatus::Failed;
    assert!(!failed.is_success());

    let bad = json.replace("\"schema_version\":1", "\"schema_version\":99");
    assert!(matches!(
        SyncReport::from_json(&bad),
        Err(PlanError::Schema { found: 99 })
    ));
}
