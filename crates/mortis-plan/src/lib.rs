//! `mortis-plan`: versioned `serde` wire contracts and seam traits for
//! `mortis` resolution, prefetching, and execution.

use std::fmt;

mod depclean;
mod exec;
mod manifest;
mod report;
mod resolve;

pub use depclean::{DepcleanEntry, DepcleanPlan, DepcleanRequest, ProtectedTarget, ReverseDep};
pub use exec::{ExecItemOutcome, ExecItemReport, ExecOptions, ExecReport, ExecSummary};
pub use manifest::{Binpkg, Digests, Distfile, FetchManifest, Restrict, Settings, SignaturePolicy};
pub use report::{FetchReport, ItemKind, ItemReport, Outcome};
pub use resolve::{
    ActionKind, BlockerKind, ChangeKind, ConflictReason, ConflictReport, DepEdgeKind, KeywordTag,
    PlannedAction, PlannedBlocker, PlannedDep, RebuildCause, ResolvePlan, ResolveRequest,
    ResolveStats, ResolveStatus, SkippedUpdate, UseFlagState,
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
        let req = ResolveRequest {
            targets: vec!["@world".into()],
            update: true,
            deep: true,
            newuse: true,
            with_bdeps: Some(false),
            ..ResolveRequest::default()
        };
        let req_again: ResolveRequest =
            serde_json::from_str(&serde_json::to_string(&req).unwrap()).unwrap();
        assert_eq!(req, req_again);

        let plan = ResolvePlan {
            schema_version: SCHEMA_VERSION,
            status: ResolveStatus::Resolved,
            actions: vec![PlannedAction {
                kind: ActionKind::Ebuild,
                change: ChangeKind::SlotRebuild,
                cpv: "dev-libs/foo-2.0".into(),
                old_cpv: Some("dev-libs/foo-1.0".into()),
                old_repo: Some("gentoo".into()),
                slot: "0".into(),
                subslot: Some("2".into()),
                repo: Some("gentoo".into()),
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
            }],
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
        };
        assert!(plan.is_resolved());
        let json = serde_json::to_string(&plan).unwrap();
        assert_eq!(ResolvePlan::from_json(&json).unwrap(), plan);
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(v["status"], "resolved");
        assert_eq!(v["actions"][0]["change"], "slot_rebuild");
        assert_eq!(v["actions"][0]["keyword_tag"], "testing");
        assert_eq!(v["actions"][0]["deps"][0]["kind"], "rdepend");
        assert_eq!(v["blockers"][0]["kind"], "soft");

        let unsat = ResolvePlan {
            schema_version: SCHEMA_VERSION,
            status: ResolveStatus::Unsat,
            actions: Vec::new(),
            blockers: Vec::new(),
            warnings: Vec::new(),
            conflict: Some(ConflictReport {
                reason: ConflictReason::UseConflict,
                summary: "REQUIRED_USE unsatisfied".into(),
                explanation: "foo requires either a or b".into(),
                hints: vec!["enable +a".into()],
            }),
            stats: ResolveStats::default(),
            skipped_updates: Vec::new(),
            rebuild_causes: Vec::new(),
            use_expand: Vec::new(),
            use_expand_hidden: Vec::new(),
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
                    repo: "gentoo".into(),
                    protected_versions: Vec::new(),
                    omitted_versions: Vec::new(),
                    size_bytes: 4096,
                },
                DepcleanEntry {
                    cpv: "dev-libs/lib-1.0".into(),
                    slot: "1".into(),
                    repo: "gentoo".into(),
                    protected_versions: vec!["2.0".into()],
                    omitted_versions: vec!["3.0".into()],
                    size_bytes: 8192,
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
}
