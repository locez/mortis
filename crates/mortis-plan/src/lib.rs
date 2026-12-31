//! `mortis-plan`: versioned `serde` wire contracts and seam traits for
//! `mortis` resolution, prefetching, and execution.

use std::fmt;

mod autounmask;
mod depclean;
mod exec;
mod hooks;
mod manifest;
mod report;
mod request;
mod resolve;
mod sync;

pub use autounmask::{AutounmaskPolicy, EffectiveAutounmaskPolicy};
pub use depclean::{DepcleanEntry, DepcleanPlan, DepcleanRequest, ProtectedTarget, ReverseDep};
pub use exec::{
    ElogEntry, ExecItemOutcome, ExecItemReport, ExecOptions, ExecReport, ExecSummary, PreservedLib,
};
pub use hooks::{
    ConfigWriterRequest, HOOK_SCHEMA_VERSION, HookEvent, HookOnError, HookResponse,
    ParseHookEventError, ParseHookOnErrorError, PostDeselectRequest, PostPruneRequest,
    PostWeaveRequest, PreResolveRequest,
};
pub use manifest::{Binpkg, Digests, Distfile, FetchManifest, Restrict, Settings, SignaturePolicy};
pub use report::{FetchReport, ItemKind, ItemReport, Outcome};
pub use request::{BinpkgPolicy, GraphPolicy, ResolveRequest, SelectionPolicy, UpgradePolicy};
pub use resolve::{
    ActionKind, BlockerKind, ChangeKind, ConfigChange, ConfigFixHint, ConflictReason,
    ConflictReport, DepEdgeKind, KeywordTag, LicenseAlternative, NomergeDep, NomergeNode,
    NomergeTarget, PlannedAction, PlannedBlocker, PlannedDep, RebuildCause, ResolvePlan,
    ResolveStats, ResolveStatus, SkippedUpdate, UseContradiction, UseFlagState,
    normalize_config_changes,
};
pub use sync::{
    RepoSyncResult, RepoSyncStatus, SyncDiffSummary, SyncRemovedInstalled, SyncReport,
    SyncUpgradableEntry,
};

/// Wire schema version of [`FetchManifest`], [`FetchReport`], [`ResolvePlan`],
/// and [`ExecReport`].
pub const SCHEMA_VERSION: u32 = 1;

/// Seam: anything that can produce a [`FetchManifest`].
pub trait PlanSource {
    /// Produces the manifest.
    fn load(&self) -> Result<FetchManifest, PlanError>;
}

/// Seam: anything that resolves Portage targets into a [`ResolvePlan`].
pub trait Resolver: Send + Sync {
    /// Computes the merge plan or structured UNSAT conflict for `request`.
    fn resolve(&self, request: &ResolveRequest) -> Result<ResolvePlan, PlanError>;
}

/// Plan loading failure.
#[derive(Debug)]
pub enum PlanError {
    /// Malformed JSON.
    Json(serde_json::Error),
    /// Unsupported `schema_version`.
    Schema {
        /// Version found in the input.
        found: u32,
    },
    /// Source-specific failure (probe crashed, file unreadable, ...).
    Source(String),
}

impl fmt::Display for PlanError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(e) => write!(f, "invalid plan JSON: {e}"),
            Self::Schema { found } => {
                write!(
                    f,
                    "unsupported plan schema_version {found} (expected {SCHEMA_VERSION})"
                )
            }
            Self::Source(msg) => write!(f, "plan source failed: {msg}"),
        }
    }
}

impl std::error::Error for PlanError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Json(e) => Some(e),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMAL: &str = r#"{
        "schema_version": 1,
        "settings": {"distdir": "/var/cache/distfiles", "pkgdir": "/var/cache/binpkgs"},
        "distfiles": [{"filename": "a.tar.gz", "size": 3, "digests": {"BLAKE2B": "00"},
                       "uris": ["https://example.org/a.tar.gz"], "restrict": {"mirror": true}}],
        "binpkgs": [{"cpv": "dev-libs/a-1", "binhost": "main", "uris": ["https://b/a-1.gpkg.tar"],
                     "path": "dev-libs/a/a-1-1.gpkg.tar", "signature": "required"}]
    }"#;

    #[test]
    fn minimal_manifest_round_trips_with_defaults() {
        let m = FetchManifest::from_json(MINIMAL).unwrap();
        assert!(m.distfiles[0].restrict.mirror && !m.distfiles[0].restrict.fetch);
        assert_eq!(m.binpkgs[0].signature, SignaturePolicy::Required);
        assert!(
            m.settings.mirrors.is_empty()
                && m.settings.local_mirrors.is_empty()
                && m.settings.gpg_dir.is_none()
        );
        let again = FetchManifest::from_json(&serde_json::to_string(&m).unwrap()).unwrap();
        assert_eq!(m, again);
    }

    #[test]
    fn report_success_and_outcome_wire_names() {
        let item = |outcome| ItemReport {
            kind: ItemKind::Binpkg,
            name: "dev-libs/a-1".into(),
            path: "/p/a.gpkg.tar".into(),
            outcome,
            bytes: 0,
            uri: None,
            message: None,
        };
        let report = |outcomes: &[Outcome]| FetchReport {
            schema_version: SCHEMA_VERSION,
            items: outcomes.iter().map(|&o| item(o)).collect(),
        };
        assert!(report(&[Outcome::Present, Outcome::Fetched, Outcome::Planned]).is_success());
        for bad in [Outcome::Restricted, Outcome::Invalid, Outcome::Failed] {
            assert!(!report(&[Outcome::Fetched, bad]).is_success());
        }
        let json = serde_json::to_value(item(Outcome::Invalid)).unwrap();
        assert_eq!(
            (json["kind"].as_str(), json["outcome"].as_str()),
            (Some("binpkg"), Some("invalid"))
        );
        assert_eq!(
            serde_json::to_value(Outcome::Restricted).unwrap(),
            "restricted"
        );
    }

    #[test]
    fn resolve_plan_and_request_round_trip() {
        // ResolveRequest JSON omitting `dynamic_deps` defaults to `true`
        // (matching Portage 3.0.83) and omits `dynamic_deps` when re-serialized.
        let legacy_req: ResolveRequest =
            serde_json::from_str(r#"{"targets":["@world"],"update":true}"#).unwrap();
        assert!(legacy_req.graph.dynamic_deps);
        assert_eq!(legacy_req.binpkg.rebuilt_binaries, None);
        assert_eq!(legacy_req.binpkg.binpkg_changed_deps, None);
        let legacy_val = serde_json::to_value(&legacy_req).unwrap();
        assert!(legacy_val.get("dynamic_deps").is_none());
        assert!(legacy_val.get("rebuilt_binaries").is_none());
        assert!(legacy_val.get("binpkg_changed_deps").is_none());

        let req = ResolveRequest {
            targets: vec!["@world".into()],
            upgrade: UpgradePolicy {
                update: true,
                deep: true,
                newuse: true,
                ..Default::default()
            },
            binpkg: BinpkgPolicy {
                rebuilt_binaries: Some(false),
                binpkg_changed_deps: Some(true),
                ..Default::default()
            },
            graph: GraphPolicy {
                with_bdeps: Some(false),
                dynamic_deps: false,
                ..Default::default()
            },
            ..ResolveRequest::default()
        };
        let req_json = serde_json::to_string(&req).unwrap();
        let req_val: serde_json::Value = serde_json::from_str(&req_json).unwrap();
        assert_eq!(req_val["dynamic_deps"], false);
        assert_eq!(req_val["rebuilt_binaries"], false);
        assert_eq!(req_val["binpkg_changed_deps"], true);
        let req_again: ResolveRequest = serde_json::from_str(&req_json).unwrap();
        assert_eq!(req, req_again);

        let plan = ResolvePlan {
            schema_version: SCHEMA_VERSION,
            status: ResolveStatus::Resolved,
            actions: vec![
                PlannedAction {
                    kind: ActionKind::Ebuild,
                    change: ChangeKind::New,
                    cpv: "dev-libs/base-1.0".into(),
                    old_cpv: None,
                    old_repo: None,
                    slot: "0".into(),
                    subslot: None,
                    repo: Some("gentoo".into()),
                    binhost: None,
                    is_remote_binpkg: false,
                    build_id: None,
                    use_flags: Vec::new(),
                    download_size: 1024,
                    keyword_tag: None,
                    in_world: false,
                    in_system: false,
                    defined_phases: Vec::new(),
                    ebuild_path: None,
                    deps: Vec::new(),
                },
                PlannedAction {
                    kind: ActionKind::Ebuild,
                    change: ChangeKind::SlotRebuild,
                    cpv: "dev-libs/foo-2.0".into(),
                    old_cpv: Some("dev-libs/foo-1.0".into()),
                    old_repo: Some("gentoo".into()),
                    slot: "0".into(),
                    subslot: Some("2".into()),
                    repo: Some("gentoo".into()),
                    binhost: None,
                    is_remote_binpkg: false,
                    build_id: None,
                    use_flags: vec![UseFlagState {
                        name: "ssl".into(),
                        enabled: true,
                        changed: true,
                        added: false,
                        removed: false,
                        forced: false,
                        masked: false,
                    }],
                    download_size: 4096,
                    keyword_tag: Some(KeywordTag::Testing),
                    in_world: true,
                    in_system: false,
                    defined_phases: vec!["compile".into(), "install".into()],
                    ebuild_path: Some("/var/db/repos/gentoo/dev-libs/foo/foo-2.0.ebuild".into()),
                    deps: vec![PlannedDep {
                        target_index: 0,
                        kind: DepEdgeKind::Rdepend,
                        satisfied_by_vdb: true,
                    }],
                },
            ],
            nomerge_nodes: vec![
                NomergeNode {
                    cpv: "app-misc/parent-1.0".into(),
                    slot: "0".into(),
                    subslot: None,
                    repo: "gentoo".into(),
                    in_world: true,
                    in_system: false,
                    deps: vec![NomergeDep {
                        target: NomergeTarget::Nomerge(1),
                        kind: DepEdgeKind::Rdepend,
                        vdb_only: false,
                    }],
                },
                NomergeNode {
                    cpv: "dev-libs/mid-1.0".into(),
                    slot: "0".into(),
                    subslot: Some("1".into()),
                    repo: "gentoo".into(),
                    in_world: false,
                    in_system: false,
                    deps: vec![NomergeDep {
                        target: NomergeTarget::Action(0),
                        kind: DepEdgeKind::Bdepend,
                        vdb_only: true,
                    }],
                },
            ],
            blockers: vec![PlannedBlocker {
                kind: BlockerKind::Soft,
                atom: "!<dev-libs/foo-2".into(),
                owner: "dev-libs/bar-1".into(),
                blocked: vec!["dev-libs/foo-1.0".into()],
                resolved: true,
            }],
            warnings: Vec::new(),
            conflict: None,
            stats: ResolveStats {
                load_ms: 120,
                solve_ms: 45,
                order_ms: 15,
                vdb_pkgs: 1373,
                repo_pkgs: 34000,
            },
            skipped_updates: vec![SkippedUpdate {
                cp_slot: "app-i18n/librime-lua:0".into(),
                selected: "app-i18n/librime-lua-20250707183812".into(),
                skipped: "app-i18n/librime-lua-20261129110132".into(),
                reason: "unsatisfied dependencies".into(),
                required_atom: Some(">=app-i18n/librime-1.18:0=".into()),
                candidates: vec!["app-i18n/librime-1.18.0::gentoo (masked by: ~amd64)".into()],
            }],
            rebuild_causes: vec![RebuildCause {
                trigger_cpv: "app-i18n/opencc-1.4.2".into(),
                trigger_slot: "0/1.4".into(),
                rebuilt: vec!["app-i18n/librime-1.16.1-r1".into()],
            }],
            use_expand: vec!["L10N".into(), "PYTHON_TARGETS".into()],
            use_expand_hidden: vec!["ABI_X86".into()],
            autounmask_applied: false,
            applied_changes: Vec::new(),
        };
        assert!(plan.is_resolved());
        let json = serde_json::to_string(&plan).unwrap();
        assert_eq!(ResolvePlan::from_json(&json).unwrap(), plan);
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["status"], "resolved");
        assert_eq!(v["actions"][1]["change"], "slot_rebuild");
        assert_eq!(v["actions"][1]["keyword_tag"], "testing");
        assert_eq!(v["actions"][1]["deps"][0]["kind"], "rdepend");
        assert_eq!(v["nomerge_nodes"][0]["cpv"], "app-misc/parent-1.0");
        assert_eq!(v["nomerge_nodes"][0]["deps"][0]["target_kind"], "nomerge");
        assert_eq!(v["nomerge_nodes"][0]["deps"][0]["target_index"], 1);
        assert!(v["nomerge_nodes"][0]["deps"][0].get("vdb_only").is_none());
        assert_eq!(v["nomerge_nodes"][1]["deps"][0]["target_kind"], "action");
        assert_eq!(v["nomerge_nodes"][1]["deps"][0]["target_index"], 0);
        assert_eq!(v["nomerge_nodes"][1]["deps"][0]["vdb_only"], true);
        assert_eq!(v["blockers"][0]["kind"], "soft");

        let unsat = ResolvePlan {
            schema_version: SCHEMA_VERSION,
            status: ResolveStatus::Unsat,
            actions: Vec::new(),
            nomerge_nodes: Vec::new(),
            blockers: Vec::new(),
            warnings: Vec::new(),
            conflict: Some(ConflictReport {
                reason: ConflictReason::UseConflict,
                summary: "REQUIRED_USE unsatisfied".into(),
                explanation: "foo requires either a or b".into(),
                hints: vec!["enable +a".into()],
                config_fixes: vec![ConfigFixHint {
                    file: "/etc/portage/package.use".into(),
                    line: "=dev-libs/foo-2.0 a".into(),
                    note: Some("satisfies ^^ ( a b )".into()),
                }],
                config_changes: Vec::new(),
                has_unfixable_conjunctive: false,
                withheld_license_conflict: false,
                license_alternatives: Vec::new(),
            }),
            stats: ResolveStats::default(),
            skipped_updates: Vec::new(),
            rebuild_causes: Vec::new(),
            use_expand: Vec::new(),
            use_expand_hidden: Vec::new(),
            autounmask_applied: false,
            applied_changes: Vec::new(),
        };
        assert!(!unsat.is_resolved());
        assert_eq!(
            ResolvePlan::from_json(&serde_json::to_string(&unsat).unwrap()).unwrap(),
            unsat
        );
        let bad = json.replace("\"schema_version\":1", "\"schema_version\":9");
        assert!(matches!(
            ResolvePlan::from_json(&bad),
            Err(PlanError::Schema { found: 9 })
        ));
    }

    #[test]
    fn exec_options_and_report_round_trip() {
        let opts = ExecOptions {
            jobs: 4,
            load_average: Some(12.5),
            keep_going: true,
            ..ExecOptions::default()
        };
        let opts_again: ExecOptions =
            serde_json::from_str(&serde_json::to_string(&opts).unwrap()).unwrap();
        assert_eq!(opts, opts_again);

        let ok = ExecReport {
            schema_version: SCHEMA_VERSION,
            dry_run: false,
            items: vec![ExecItemReport {
                kind: ActionKind::Ebuild,
                cpv: "app-misc/hello-2.12.3".into(),
                slot: "0".into(),
                outcome: ExecItemOutcome::Merged,
                barrier: false,
                log_path: Some("/var/tmp/mortis/hello.log".into()),
                elapsed_ms: 850,
                build_elapsed_ms: Some(11_800),
                message: None,
            }],
            summary: ExecSummary {
                planned: 0,
                merged: 1,
                unmerged: 0,
                skipped: 0,
                failed: 0,
                elapsed_ms: 900,
            },
            aborted: false,
            elogs: vec![ElogEntry {
                cpv: "app-misc/hello-2.12.3".into(),
                messages: vec!["  * [LOG] hello installed".into()],
            }],
            protected_files: vec!["/etc/._cfg0000_hello.conf".into()],
            preserved_libs: vec![PreservedLib {
                cpv: "dev-libs/foo-1.0".into(),
                paths: vec!["/usr/lib64/libfoo.so.1".into()],
            }],
            world_notices: vec!["recorded app-misc/hello in @world".into()],
            recorded_world: vec!["app-misc/hello".into()],
            deselected_world: Vec::new(),
        };
        assert!(ok.is_success());
        let json = serde_json::to_string(&ok).unwrap();
        assert_eq!(ExecReport::from_json(&json).unwrap(), ok);
        let mut failed = ok.clone();
        failed.aborted = true;
        assert!(!failed.is_success());
        failed.aborted = false;
        failed.items[0].outcome = ExecItemOutcome::Failed;
        assert!(!failed.is_success());
        let bad = json.replace("\"schema_version\":1", "\"schema_version\":3");
        assert!(matches!(
            ExecReport::from_json(&bad),
            Err(PlanError::Schema { found: 3 })
        ));
    }

    #[test]
    fn depclean_plan_round_trip_and_uninstall_resolve_plan() {
        let req_default: DepcleanRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(req_default, DepcleanRequest::default());
        assert!(req_default.deselect);
        assert!(req_default.dynamic_deps);

        let plan = DepcleanPlan {
            schema_version: SCHEMA_VERSION,
            remove: vec![
                DepcleanEntry {
                    cpv: "app-misc/top-1.0".into(),
                    slot: "0".into(),
                    subslot: None,
                    repo: "gentoo".into(),
                    protected_versions: Vec::new(),
                    omitted_versions: Vec::new(),
                    size_bytes: 4096,
                    defined_phases: Vec::new(),
                    deps: None,
                },
                DepcleanEntry {
                    cpv: "dev-libs/lib-1.0".into(),
                    slot: "1".into(),
                    subslot: None,
                    repo: "gentoo".into(),
                    protected_versions: vec!["2.0".into()],
                    omitted_versions: vec!["3.0".into()],
                    size_bytes: 8192,
                    defined_phases: Vec::new(),
                    deps: None,
                },
            ],
            protected: vec![ProtectedTarget {
                cpv: "sys-libs/zlib-1.3".into(),
                slot: "0".into(),
                pulled_by: vec![ReverseDep {
                    parent: "@system".into(),
                    atom: "sys-libs/zlib".into(),
                }],
            }],
            deselect_atoms: vec!["app-misc/top".into()],
            installed_count: 10,
            world_count: 2,
            system_count: 3,
            profile_count: 4,
            required_count: 8,
            total_size_bytes: 12_288,
            warnings: vec!["note".into()],
            elapsed_ms: 17,
        };
        let json = serde_json::to_string(&plan).unwrap();
        assert_eq!(DepcleanPlan::from_json(&json).unwrap(), plan);
        let bad = json.replace("\"schema_version\":1", "\"schema_version\":4");
        assert!(matches!(
            DepcleanPlan::from_json(&bad),
            Err(PlanError::Schema { found: 4 })
        ));

        let rplan = plan.to_uninstall_resolve_plan();
        assert!(rplan.is_resolved());
        assert_eq!(rplan.actions.len(), 2);
        assert_eq!(rplan.actions[0].kind, ActionKind::Uninstall);
        assert_eq!(rplan.actions[0].change, ChangeKind::Uninstall);
        assert!(rplan.actions[0].deps.is_empty());
        assert_eq!(
            rplan.actions[1].deps,
            vec![PlannedDep {
                target_index: 0,
                kind: DepEdgeKind::Rdepend,
                satisfied_by_vdb: false,
            }]
        );
    }

    #[test]
    fn rejects_unknown_schema_version() {
        let text = MINIMAL.replace("\"schema_version\": 1", "\"schema_version\": 2");
        assert!(matches!(
            FetchManifest::from_json(&text),
            Err(PlanError::Schema { found: 2 })
        ));
    }

    #[test]
    fn resolve_plan_v1_backwards_compat_and_additive_fields() {
        // Legacy v1 resolved plan JSON omitting `binhost` and `is_remote_binpkg`.
        let legacy_resolved = r#"{
            "schema_version": 1,
            "status": "resolved",
            "actions": [{
                "kind": "binpkg",
                "change": "upgrade",
                "cpv": "app-misc/hello-2.12.3",
                "slot": "0"
            }]
        }"#;
        let parsed = ResolvePlan::from_json(legacy_resolved).unwrap();
        assert_eq!(parsed.actions[0].binhost, None);
        assert!(!parsed.actions[0].is_remote_binpkg);

        // Default additive fields are omitted when re-serialized.
        let v = serde_json::to_value(&parsed).unwrap();
        assert!(v["actions"][0].get("binhost").is_none());
        assert!(v["actions"][0].get("is_remote_binpkg").is_none());

        // Populated remote binpkg provenance round-trips cleanly.
        let mut remote = parsed;
        remote.actions[0].binhost = Some("gentoo-binhost".into());
        remote.actions[0].is_remote_binpkg = true;
        let remote_json = serde_json::to_string(&remote).unwrap();
        let remote_val: serde_json::Value = serde_json::from_str(&remote_json).unwrap();
        assert_eq!(remote_val["actions"][0]["binhost"], "gentoo-binhost");
        assert_eq!(remote_val["actions"][0]["is_remote_binpkg"], true);
        assert_eq!(ResolvePlan::from_json(&remote_json).unwrap(), remote);

        // Legacy v1 UNSAT plan JSON omitting `config_fixes`.
        let legacy_unsat = r#"{
            "schema_version": 1,
            "status": "unsat",
            "conflict": {
                "reason": "keyword",
                "summary": "missing ACCEPT_KEYWORDS",
                "explanation": "app-i18n/librime-1.18.0 missing ~amd64",
                "hints": ["Accept ~amd64"]
            }
        }"#;
        let unsat = ResolvePlan::from_json(legacy_unsat).unwrap();
        let conflict = unsat.conflict.as_ref().unwrap();
        assert!(conflict.config_fixes.is_empty());
        let unsat_val = serde_json::to_value(&unsat).unwrap();
        assert!(unsat_val["conflict"].get("config_fixes").is_none());

        // Populated `ConfigFixHint` with `note: None` omits `note` and round-trips.
        let mut with_fix = unsat;
        with_fix
            .conflict
            .as_mut()
            .unwrap()
            .config_fixes
            .push(ConfigFixHint {
                file: "/etc/portage/package.accept_keywords".into(),
                line: "=app-i18n/librime-1.18.0 ~amd64".into(),
                note: None,
            });
        let fix_val = serde_json::to_value(&with_fix).unwrap();
        assert!(fix_val["conflict"]["config_fixes"][0].get("note").is_none());
        assert_eq!(
            ResolvePlan::from_json(&serde_json::to_string(&with_fix).unwrap()).unwrap(),
            with_fix
        );
    }

    #[test]
    fn exec_report_v1_backwards_compat_and_additive_fields() {
        // Legacy v1 ExecReport JSON omitting `build_elapsed_ms`, `elogs`,
        // `protected_files`, `preserved_libs`, and `world_notices`.
        let legacy = r#"{
            "schema_version": 1,
            "dry_run": false,
            "items": [{
                "kind": "ebuild",
                "cpv": "app-misc/hello-2.12.3",
                "slot": "0",
                "outcome": "merged",
                "elapsed_ms": 420
            }],
            "summary": {"merged": 1, "elapsed_ms": 500},
            "aborted": false
        }"#;
        let parsed = ExecReport::from_json(legacy).unwrap();
        assert_eq!(parsed.items[0].build_elapsed_ms, None);
        assert!(parsed.elogs.is_empty());
        assert!(parsed.protected_files.is_empty());
        assert!(parsed.preserved_libs.is_empty());
        assert!(parsed.world_notices.is_empty());

        // Default/empty additive fields are omitted when re-serialized.
        let v = serde_json::to_value(&parsed).unwrap();
        assert!(v["items"][0].get("build_elapsed_ms").is_none());
        for key in [
            "elogs",
            "protected_files",
            "preserved_libs",
            "world_notices",
        ] {
            assert!(v.get(key).is_none(), "expected empty {key} to be omitted");
        }

        // Populated additive fields round-trip cleanly.
        let mut rich = parsed;
        rich.items[0].build_elapsed_ms = Some(11_800);
        rich.elogs.push(ElogEntry {
            cpv: "app-misc/hello-2.12.3".into(),
            messages: vec![
                "  * [WARN] check /etc/hello.conf".into(),
                "  * [LOG] done".into(),
            ],
        });
        rich.protected_files
            .push("/etc/._cfg0000_hello.conf".into());
        rich.preserved_libs.push(PreservedLib {
            cpv: "dev-libs/foo-1.0".into(),
            paths: vec!["/usr/lib64/libfoo.so.1".into()],
        });
        rich.world_notices
            .push("recorded app-misc/hello in @world".into());

        let json = serde_json::to_string(&rich).unwrap();
        let rich_val: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(rich_val["items"][0]["build_elapsed_ms"], 11_800);
        assert_eq!(rich_val["elogs"][0]["cpv"], "app-misc/hello-2.12.3");
        assert_eq!(rich_val["protected_files"][0], "/etc/._cfg0000_hello.conf");
        assert_eq!(rich_val["preserved_libs"][0]["cpv"], "dev-libs/foo-1.0");
        assert_eq!(
            rich_val["world_notices"][0],
            "recorded app-misc/hello in @world"
        );
        assert_eq!(ExecReport::from_json(&json).unwrap(), rich);
    }
}
