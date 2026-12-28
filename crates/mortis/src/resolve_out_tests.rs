//! Unit tests for `resolve_out` (Q2 verbosity, Q3 scanability polish, Q5
//! unified dry-run preview, fixed conflict highlighter, and `ConfigFixHint`).

use mortis_plan::{ExecItemOutcome, ExecItemReport, ExecSummary, SCHEMA_VERSION};

use super::*;

const PLAIN: Style = Style::new(false);
const ANSI: Style = Style::new(true);

fn flag(name: &str, enabled: bool) -> UseFlagState {
    UseFlagState {
        name: name.into(),
        enabled,
        changed: false,
        added: false,
        removed: false,
        forced: false,
        masked: false,
    }
}

fn sample_plan() -> ResolvePlan {
    let mut quic = flag("quic", true);
    quic.changed = true;
    let mut sslv3 = flag("sslv3", false);
    sslv3.masked = true;
    let mut zstd = flag("zstd", true);
    zstd.changed = true;
    zstd.added = true;
    let mut abi_mips = flag("abi_mips_n32", false);
    abi_mips.masked = true;

    ResolvePlan {
        schema_version: SCHEMA_VERSION,
        status: ResolveStatus::Resolved,
        actions: vec![
            PlannedAction {
                kind: ActionKind::Ebuild,
                change: ChangeKind::Upgrade,
                cpv: "dev-libs/openssl-3.4.0".into(),
                old_cpv: Some("dev-libs/openssl-3.3.2".into()),
                old_repo: Some("gentoo".into()),
                slot: "0".into(),
                subslot: Some("3".into()),
                repo: Some("gentoo".into()),
                binhost: None,
                is_remote_binpkg: false,
                build_id: None,
                use_flags: vec![
                    sslv3,
                    flag("l10n_zh-CN", true),
                    flag("l10n_ach", false),
                    abi_mips,
                    flag("abi_x86_64", true),
                    flag("abi_x86_32", false),
                    flag("asm", true),
                    quic,
                    zstd,
                ],
                download_size: 2 * 1024 * 1024,
                keyword_tag: Some(KeywordTag::Testing),
                in_world: true,
                in_system: true,
                defined_phases: Vec::new(),
                ebuild_path: None,
                deps: Vec::new(),
            },
            PlannedAction {
                kind: ActionKind::Binpkg,
                change: ChangeKind::SlotRebuild,
                cpv: "net-misc/curl-8.11.0".into(),
                old_cpv: Some("net-misc/curl-8.11.0".into()),
                old_repo: Some("gentoo".into()),
                slot: "0".into(),
                subslot: None,
                repo: Some("binhost".into()),
                binhost: None,
                is_remote_binpkg: false,
                build_id: Some(2),
                use_flags: vec![flag("http2", true), flag("ldap", false)],
                download_size: 1024 * 1024,
                keyword_tag: Some(KeywordTag::Unmasked),
                in_world: false,
                in_system: false,
                defined_phases: Vec::new(),
                ebuild_path: None,
                deps: Vec::new(),
            },
            PlannedAction {
                kind: ActionKind::Uninstall,
                change: ChangeKind::Uninstall,
                cpv: "dev-libs/old-0.9".into(),
                old_cpv: Some("dev-libs/old-0.9".into()),
                old_repo: None,
                slot: "0".into(),
                subslot: None,
                repo: None,
                binhost: None,
                is_remote_binpkg: false,
                build_id: None,
                use_flags: Vec::new(),
                download_size: 0,
                keyword_tag: None,
                in_world: false,
                in_system: false,
                defined_phases: Vec::new(),
                ebuild_path: None,
                deps: Vec::new(),
            },
        ],
        nomerge_nodes: Vec::new(),
        blockers: vec![
            PlannedBlocker {
                kind: BlockerKind::Soft,
                atom: "!<dev-libs/old-1".into(),
                owner: "dev-libs/openssl-3.4.0".into(),
                blocked: vec!["dev-libs/old-0.9".into()],
                resolved: true,
            },
            PlannedBlocker {
                kind: BlockerKind::Hard,
                atom: "!!app-misc/conflict".into(),
                owner: "dev-libs/openssl-3.4.0".into(),
                blocked: Vec::new(),
                resolved: false,
            },
        ],
        warnings: vec!["overlay foo missing md5-cache".into()],
        conflict: None,
        stats: ResolveStats {
            load_ms: 120,
            solve_ms: 45,
            order_ms: 15,
            vdb_pkgs: 1373,
            repo_pkgs: 33590,
        },
        skipped_updates: vec![SkippedUpdate {
            cp_slot: "app-i18n/librime-lua:0".into(),
            selected: "app-i18n/librime-lua-20250707183812".into(),
            skipped: "app-i18n/librime-lua-20261129110132".into(),
            reason: "unsatisfied dependencies".into(),
            required_atom: Some(">=app-i18n/librime-1.18:0=".into()),
            candidates: vec![
                "app-i18n/librime-1.18.0::gentoo (masked by: ~amd64 keyword)".into(),
                "required by installed app-emulation/qemu-10.2.3-r4".into(),
            ],
        }],
        rebuild_causes: vec![RebuildCause {
            trigger_cpv: "app-i18n/opencc-1.4.2".into(),
            trigger_slot: "0/1.4".into(),
            rebuilt: vec!["app-i18n/librime-1.16.1-r1".into()],
        }],
        use_expand: vec!["ABI_MIPS".into(), "ABI_X86".into(), "L10N".into()],
        use_expand_hidden: vec!["ABI_MIPS".into()],
        autounmask_applied: false,
        applied_changes: Vec::new(),
    }
}

#[test]
fn renders_actions_use_expand_keyword_tags_causes_and_skipped_updates() {
    let plan = sample_plan();
    let text = format_plan(&plan, PLAIN);
    assert!(text.contains("!!! overlay foo missing md5-cache"), "{text}");
    assert!(
        text.contains(
            "[blocks  b   ] !<dev-libs/old-1 (from dev-libs/openssl-3.4.0) (is blocking dev-libs/old-0.9)"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "[blocks  B   ] !!app-misc/conflict (from dev-libs/openssl-3.4.0) [UNRESOLVED]"
        ),
        "{text}"
    );
    // Q3(a): unchanged `::gentoo` omitted in `[3.3.2]`; cross-repo `[8.11.0::gentoo]` kept.
    assert!(
        text.contains(
            "[ebuild  U  ~] dev-libs/openssl-3.4.0:0/3::gentoo [3.3.2] \
             USE=\"asm +quic* +zstd%* (-sslv3)\" ABI_X86=\"64 -32\" L10N=\"zh-CN -ach\" 2.0 MiB"
        ),
        "{text}"
    );
    assert!(!text.contains("ABI_MIPS"), "{text}");
    assert!(
        text.contains(
            "[binary  rR #] net-misc/curl-8.11.0-2:0::binhost [8.11.0::gentoo] USE=\"http2 -ldap\" 1.0 MiB"
        ),
        "{text}"
    );
    assert!(
        text.contains("[uninstall   ] dev-libs/old-0.9:0\n"),
        "{text}"
    );

    // Q3(b): clear `1 binary, 1 ebuild` breakdown AND `Total:` placed BELOW causes & skipped.
    let total_line = "Total: 3 packages (1 upgrade, 1 slot rebuild, 1 uninstall; 1 binary, 1 ebuild), Size of downloads: 3.0 MiB";
    assert!(text.contains(total_line), "{text}");
    let causes_pos = text
        .find("The following packages are causing rebuilds:")
        .unwrap();
    let skipped_pos = text
        .find("The following update has been skipped due to unsatisfied dependencies:")
        .unwrap();
    let total_pos = text.find(total_line).unwrap();
    assert!(
        causes_pos < skipped_pos && skipped_pos < total_pos,
        "Total: must appear below rebuild_causes and skipped_updates:\n{text}"
    );
    // Verbose mode includes full timing breakdown.
    assert!(
        text.contains(
            "Resolved in 180 ms (load: 120 ms, solve: 45 ms, order: 15 ms; 1373 VDB, 33590 repo)"
        ),
        "{text}"
    );
    assert!(
        !text.contains('\x1b'),
        "plain output must omit ANSI: {text}"
    );

    // Bold system/world, cyan :slot, dim ::repo, Gentoo USE palette, blockers & notices.
    let colored = format_plan(&plan, ANSI);
    for needle in [
        "\x1b[36;1mdev-libs/openssl-3.4.0\x1b[0m",
        "\x1b[36m:0/3\x1b[0m",
        "\x1b[2m::gentoo\x1b[0m",
        "\x1b[35mnet-misc/curl-8.11.0-2\x1b[0m",
        "\x1b[31;1masm\x1b[0m",
        "\x1b[32;1m+quic*\x1b[0m",
        "\x1b[33;1m+zstd%*\x1b[0m",
        "\x1b[34;1m-ldap\x1b[0m",
        "\x1b[34;1mU\x1b[0m",
        "\x1b[33;1mrR\x1b[0m",
        "\x1b[33;1m~\x1b[0m",
        "\x1b[33;1mblocks  b   \x1b[0m",
        "\x1b[31;1mblocks  B   \x1b[0m",
        "\x1b[31;1m[UNRESOLVED]\x1b[0m",
        "\x1b[1mThe following packages are causing rebuilds:\x1b[0m",
        "\x1b[36;1mapp-i18n/opencc-1.4.2:0/1.4\x1b[0m",
        "\x1b[32mapp-i18n/librime-1.16.1-r1\x1b[0m",
        "\x1b[31;1m!!!\x1b[0m",
        "\x1b[35;1mapp-i18n/librime-lua-20250707183812\x1b[0m",
        "\x1b[32;1mapp-i18n/librime-lua-20261129110132\x1b[0m",
        "\x1b[33;1m>=app-i18n/librime-1.18:0=\x1b[0m",
        "\x1b[31;1mmasked by:\x1b[0m",
        "\x1b[35mapp-emulation/qemu-10.2.3-r4\x1b[0m",
    ] {
        assert!(colored.contains(needle), "missing {needle:?} in {colored}");
    }

    for (change, expected) in [
        (ChangeKind::New, "\x1b[32;1mN\x1b[0m"),
        (ChangeKind::NewSlot, "\x1b[32;1mNS\x1b[0m"),
        (ChangeKind::Downgrade, "\x1b[33;1mUD\x1b[0m"),
        (ChangeKind::Reinstall, "\x1b[33;1mR\x1b[0m"),
    ] {
        assert!(format_change(change, ANSI).contains(expected));
        assert!(!format_change(change, PLAIN).contains('\x1b'));
    }
}

#[test]
fn verbosity_modes_implement_q2_diff_only_normal_verbose_and_quiet() {
    let plan = sample_plan();

    // Normal: diff-only USE flags (only `*` / `%` shown; curl has zero USE changes so USE omitted).
    let normal = format_plan_with(&plan, Verbosity::Normal, PLAIN);
    assert!(
        normal.contains(
            "[ebuild  U  ~] dev-libs/openssl-3.4.0:0/3::gentoo [3.3.2] USE=\"+quic* +zstd%*\" 2.0 MiB"
        ),
        "{normal}"
    );
    assert!(
        normal.contains(
            "[binary  rR #] net-misc/curl-8.11.0-2:0::binhost [8.11.0::gentoo] 1.0 MiB\n"
        ),
        "packages without USE changes must omit USE=\"...\":\n{normal}"
    );
    assert!(!normal.contains("ABI_X86"), "{normal}");
    assert!(!normal.contains("L10N"), "{normal}");
    assert!(normal.contains("Resolved in 180 ms\n"), "{normal}");
    assert!(!normal.contains("load: 120 ms"), "{normal}");

    // Quiet: no USE flags at all, compact 1 line per package, no timing line.
    let quiet = format_plan_with(&plan, Verbosity::Quiet, PLAIN);
    assert!(!quiet.contains("USE="), "{quiet}");
    assert!(
        quiet.contains("[ebuild  U  ~] dev-libs/openssl-3.4.0:0/3::gentoo [3.3.2] 2.0 MiB\n"),
        "{quiet}"
    );
    assert!(!quiet.contains("Resolved in "), "{quiet}");
}

#[test]
fn unified_dry_run_renders_inline_barrier_tags_and_barrier_summary() {
    let plan = sample_plan();
    let report = ExecReport {
        schema_version: SCHEMA_VERSION,
        dry_run: true,
        items: vec![
            ExecItemReport {
                kind: ActionKind::Ebuild,
                cpv: "dev-libs/openssl-3.4.0".into(),
                slot: "0".into(),
                outcome: ExecItemOutcome::Planned,
                barrier: true,
                log_path: None,
                elapsed_ms: 0,
                build_elapsed_ms: None,
                message: Some("merge-wait drain barrier".into()),
            },
            ExecItemReport {
                kind: ActionKind::Binpkg,
                cpv: "net-misc/curl-8.11.0".into(),
                slot: "0".into(),
                outcome: ExecItemOutcome::Planned,
                barrier: false,
                log_path: None,
                elapsed_ms: 0,
                build_elapsed_ms: None,
                message: None,
            },
            ExecItemReport {
                kind: ActionKind::Uninstall,
                cpv: "dev-libs/old-0.9".into(),
                slot: "0".into(),
                outcome: ExecItemOutcome::Planned,
                barrier: false,
                log_path: None,
                elapsed_ms: 0,
                build_elapsed_ms: None,
                message: None,
            },
        ],
        summary: ExecSummary {
            planned: 3,
            elapsed_ms: 14,
            ..ExecSummary::default()
        },
        aborted: false,
        elogs: Vec::new(),
        protected_files: Vec::new(),
        preserved_libs: Vec::new(),
        world_notices: Vec::new(),
        recorded_world: Vec::new(),
        deselected_world: Vec::new(),
    };
    let dry = format_plan_dry_run(
        &plan,
        &report,
        CommandKind::Upgrade,
        Verbosity::Normal,
        false,
        PLAIN,
    );
    assert!(
        dry.contains("[ebuild  U  ~] dev-libs/openssl-3.4.0:0/3::gentoo [3.3.2] [barrier]"),
        "{dry}"
    );
    assert!(
        !dry.contains("net-misc/curl-8.11.0-2:0::binhost [8.11.0::gentoo] [barrier]"),
        "{dry}"
    );
    assert!(
        dry.contains("mortis upgrade (dry-run): 3 actions planned, 1 merge-wait barrier (14 ms)"),
        "{dry}"
    );
    let dry_ansi = format_plan_dry_run(
        &plan,
        &report,
        CommandKind::Weave,
        Verbosity::Normal,
        false,
        ANSI,
    );
    assert!(
        dry_ansi.contains("\x1b[33;1m[barrier]\x1b[0m"),
        "{dry_ansi}"
    );

    // Tree dry-run preserves inline [barrier] tags and dry-run summary.
    let dry_tree = format_plan_dry_run(
        &plan,
        &report,
        CommandKind::Upgrade,
        Verbosity::Normal,
        true,
        PLAIN,
    );
    assert!(
        dry_tree.contains("[ebuild  U  ~] dev-libs/openssl-3.4.0:0/3::gentoo [3.3.2] [barrier]"),
        "{dry_tree}"
    );
    assert!(
        dry_tree
            .contains("mortis upgrade (dry-run): 3 actions planned, 1 merge-wait barrier (14 ms)"),
        "{dry_tree}"
    );
    assert!(!dry_tree.contains('\x1b'), "{dry_tree}");
}

#[test]
fn hidden_use_expand_shown_when_flag_changed() {
    let mut changed_hidden = flag("abi_mips_n32", true);
    changed_hidden.changed = true;
    let expand = ExpandLayout::new(&["ABI_MIPS".into()], &["ABI_MIPS".into()]);
    assert_eq!(
        format_use_groups(&[changed_hidden], &expand, PLAIN),
        "ABI_MIPS=\"+n32*\""
    );
}

#[test]
fn renders_empty_plan_conflict_highlights_and_deduplicated_config_fixes() {
    let empty = ResolvePlan {
        schema_version: SCHEMA_VERSION,
        status: ResolveStatus::Resolved,
        actions: Vec::new(),
        nomerge_nodes: Vec::new(),
        blockers: Vec::new(),
        warnings: Vec::new(),
        conflict: None,
        stats: ResolveStats::default(),
        skipped_updates: Vec::new(),
        rebuild_causes: Vec::new(),
        use_expand: Vec::new(),
        use_expand_hidden: Vec::new(),
        autounmask_applied: false,
        applied_changes: Vec::new(),
    };
    let empty_plain = format_plan(&empty, PLAIN);
    assert!(empty_plain.starts_with("Nothing to merge.\n"));
    assert!(!empty_plain.contains('\x1b'));

    let conflict = ConflictReport {
        reason: ConflictReason::Keyword,
        summary: "app-misc/foo-2.0 is missing ~amd64 keyword".into(),
        explanation: concat!(
            "All ebuilds that could satisfy app-misc/foo have been masked.\n",
            "  app-misc/foo-2.0 is excluded because it is masked by package.mask (=app-misc/foo-2.0)\n",
            "  app-misc/foo-2.1 is excluded because it has missing keyword (~amd64)\n",
            "  app-misc/foo-2.2 is excluded because it has unaccepted license (FOO)\n",
            "  app-misc/foo-2.3 is excluded because REQUIRED_USE unsatisfied: ^^ ( a b )\n",
            "  did you mean: app-misc/food, app-misc/foot?",
        )
        .into(),
        hints: vec![
            // Duplicate of config_fixes below -> must be suppressed.
            "Add '=app-misc/foo-2.1 ~amd64' to /etc/portage/package.accept_keywords/zz-mortis"
                .into(),
            // Non-config hint -> must be preserved!
            "Remove -G/--usepkgonly to allow building from source ebuilds".into(),
        ],
        config_fixes: vec![ConfigFixHint {
            file: "/etc/portage/package.accept_keywords/zz-mortis".into(),
            line: "=app-misc/foo-2.1 ~amd64".into(),
            note: Some("accept ~amd64 keyword".into()),
        }],
        config_changes: Vec::new(),
        has_unfixable_conjunctive: false,
        withheld_license_conflict: false,
        license_alternatives: vec![mortis_plan::LicenseAlternative {
            atom: "=app-misc/foo-2.2".into(),
            chosen: vec!["MIT".into()],
            alternatives: vec![vec!["MIT".into()], vec!["PROPRIETARY".into()]],
        }],
    };
    let text = format_conflict(&conflict, PLAIN);
    assert!(!text.contains('\x1b'), "{text}");
    assert!(text.contains("!!! [keyword] app-misc/foo-2.0"), "{text}");
    assert!(text.contains("Suggested Portage configuration:"), "{text}");
    assert!(
        text.contains("  # /etc/portage/package.accept_keywords/zz-mortis\n  =app-misc/foo-2.1 ~amd64  # accept ~amd64 keyword"),
        "{text}"
    );
    assert!(
        text.contains("LICENSE ALTERNATIVES for =app-misc/foo-2.2: selected 'MIT' from || ( MIT | PROPRIETARY )"),
        "{text}"
    );
    assert_eq!(
        text.matches("=app-misc/foo-2.1 ~amd64").count(),
        1,
        "duplicate hint matching config_fixes must be suppressed:\n{text}"
    );
    assert!(
        text.contains("hint: Remove -G/--usepkgonly to allow building from source ebuilds"),
        "{text}"
    );

    let colored = format_conflict(&conflict, ANSI);
    for needle in [
        "\x1b[31;1m!!!\x1b[0m",
        "\x1b[33;1mkeyword\x1b[0m",
        "\x1b[31;1mmasked by package.mask\x1b[0m",
        "\x1b[33;1mmissing keyword\x1b[0m",
        "\x1b[33;1munaccepted license\x1b[0m",
        "\x1b[31;1mREQUIRED_USE unsatisfied\x1b[0m",
        "\x1b[36;1mdid you mean:\x1b[0m",
        "\x1b[36;1mSuggested Portage configuration:\x1b[0m",
        "\x1b[32;1m=app-misc/foo-2.1 ~amd64\x1b[0m",
        "\x1b[36;1mhint:\x1b[0m",
    ] {
        assert!(colored.contains(needle), "missing {needle:?} in {colored}");
    }
}

fn tree_action(
    cpv: &str,
    in_world: bool,
    use_flags: Vec<UseFlagState>,
    deps: Vec<mortis_plan::PlannedDep>,
) -> PlannedAction {
    PlannedAction {
        kind: ActionKind::Ebuild,
        change: ChangeKind::New,
        cpv: cpv.into(),
        old_cpv: None,
        old_repo: None,
        slot: "0".into(),
        subslot: None,
        repo: Some("gentoo".into()),
        binhost: None,
        is_remote_binpkg: false,
        build_id: None,
        use_flags,
        download_size: 0,
        keyword_tag: None,
        in_world,
        in_system: false,
        defined_phases: Vec::new(),
        ebuild_path: None,
        deps,
    }
}

fn dep(target_index: usize, kind: mortis_plan::DepEdgeKind) -> mortis_plan::PlannedDep {
    mortis_plan::PlannedDep {
        target_index,
        kind,
        satisfied_by_vdb: false,
    }
}

fn plan_with_actions(actions: Vec<PlannedAction>) -> ResolvePlan {
    ResolvePlan {
        schema_version: SCHEMA_VERSION,
        status: ResolveStatus::Resolved,
        actions,
        nomerge_nodes: Vec::new(),
        blockers: Vec::new(),
        warnings: Vec::new(),
        conflict: None,
        stats: ResolveStats {
            load_ms: 10,
            solve_ms: 20,
            order_ms: 5,
            vdb_pkgs: 42,
            repo_pkgs: 1000,
        },
        skipped_updates: Vec::new(),
        rebuild_causes: Vec::new(),
        use_expand: Vec::new(),
        use_expand_hidden: Vec::new(),
        autounmask_applied: false,
        applied_changes: Vec::new(),
    }
}

#[test]
fn tree_view_renders_multilevel_badges_verbosity_notices_and_ansi() {
    use mortis_plan::DepEdgeKind;

    let mut plan = sample_plan();
    // Build a 3-level tree:
    //   openssl (root, in_world) -> curl (RDEPEND) -> gamma (DEPEND)
    //   old-0.9 (uninstall root, non-world)
    let mut gamma = tree_action("dev-libs/gamma-1.0", false, vec![flag("pic", true)], vec![]);
    gamma.keyword_tag = Some(KeywordTag::MissingKeyword);
    gamma.download_size = 512 * 1024;
    plan.actions.push(gamma); // index 3
    plan.actions[0].deps = vec![dep(1, DepEdgeKind::Rdepend)];
    plan.actions[1].deps = vec![dep(3, DepEdgeKind::Depend)];

    // Verbose (-v): full USE + USE_EXPAND, badges, keyword tags, notices, Total, full timing.
    let verbose = resolve_tree::format_plan_tree(&plan, Verbosity::Verbose, PLAIN);
    assert!(!verbose.contains('\x1b'), "{verbose}");
    assert!(
        verbose.contains("!!! overlay foo missing md5-cache"),
        "{verbose}"
    );
    assert!(
        verbose.contains("[blocks  b   ] !<dev-libs/old-1"),
        "{verbose}"
    );
    assert!(
        verbose.contains(
            "[ebuild  U  ~] dev-libs/openssl-3.4.0:0/3::gentoo [3.3.2] \
             USE=\"asm +quic* +zstd%* (-sslv3)\" ABI_X86=\"64 -32\" L10N=\"zh-CN -ach\" 2.0 MiB\n\
             [binary  rR #] └─ net-misc/curl-8.11.0-2:0::binhost [8.11.0::gentoo] (RDEPEND) \
             USE=\"http2 -ldap\" 1.0 MiB\n\
             [ebuild  N  *]    └─ dev-libs/gamma-1.0:0::gentoo (DEPEND) USE=\"pic\" 512.0 KiB\n\
             [uninstall   ] dev-libs/old-0.9:0\n"
        ),
        "unexpected verbose tree:\n{verbose}"
    );
    assert!(
        verbose.contains("The following packages are causing rebuilds:"),
        "{verbose}"
    );
    assert!(
        verbose.contains("The following update has been skipped due to unsatisfied dependencies:"),
        "{verbose}"
    );
    assert!(
        verbose.contains("Total: 4 packages (1 upgrade, 1 new, 1 slot rebuild, 1 uninstall; 1 binary, 2 ebuild), Size of downloads: 3.5 MiB"),
        "{verbose}"
    );
    assert!(
        verbose.contains(
            "Resolved in 180 ms (load: 120 ms, solve: 45 ms, order: 15 ms; 1373 VDB, 33590 repo)"
        ),
        "{verbose}"
    );

    // Normal: diff-only USE flags, short timing, edge kinds kept.
    let normal = resolve_tree::format_plan_tree(&plan, Verbosity::Normal, PLAIN);
    assert!(!normal.contains('\x1b'), "{normal}");
    assert!(
        normal.contains(
            "[ebuild  U  ~] dev-libs/openssl-3.4.0:0/3::gentoo [3.3.2] USE=\"+quic* +zstd%*\" 2.0 MiB\n\
             [binary  rR #] └─ net-misc/curl-8.11.0-2:0::binhost [8.11.0::gentoo] (RDEPEND) 1.0 MiB\n\
             [ebuild  N  *]    └─ dev-libs/gamma-1.0:0::gentoo (DEPEND) 512.0 KiB\n"
        ),
        "unexpected normal tree:\n{normal}"
    );
    assert!(normal.contains("Resolved in 180 ms\n"), "{normal}");
    assert!(!normal.contains("load: 120 ms"), "{normal}");

    // Quiet (-q): no USE flags, no edge-kind annotations, no timing line.
    let quiet = resolve_tree::format_plan_tree(&plan, Verbosity::Quiet, PLAIN);
    assert!(!quiet.contains('\x1b'), "{quiet}");
    assert!(!quiet.contains("USE="), "{quiet}");
    assert!(!quiet.contains("(RDEPEND)"), "{quiet}");
    assert!(!quiet.contains("Resolved in "), "{quiet}");
    assert!(
        quiet.contains(
            "[ebuild  U  ~] dev-libs/openssl-3.4.0:0/3::gentoo [3.3.2] 2.0 MiB\n\
             [binary  rR #] └─ net-misc/curl-8.11.0-2:0::binhost [8.11.0::gentoo] 1.0 MiB\n\
             [ebuild  N  *]    └─ dev-libs/gamma-1.0:0::gentoo 512.0 KiB\n"
        ),
        "unexpected quiet tree:\n{quiet}"
    );

    // ANSI colors badges, CPVs, slots, repos, USE flags, and dim tree connectors.
    let colored = resolve_tree::format_plan_tree(&plan, Verbosity::Verbose, ANSI);
    for needle in [
        "\x1b[36;1mdev-libs/openssl-3.4.0\x1b[0m",
        "\x1b[2m└─ \x1b[0m",
        "\x1b[2m(RDEPEND)\x1b[0m",
        "\x1b[31;1m*\x1b[0m",
        "\x1b[32;1m+quic*\x1b[0m",
    ] {
        assert!(colored.contains(needle), "missing {needle:?} in {colored}");
    }
}

#[test]
fn tree_view_deduplicates_diamonds_and_handles_cycles_and_empty_plan() {
    use mortis_plan::DepEdgeKind;

    // 1. Diamond with a subtree under the shared node:
    //    app -> left (RDEPEND), app -> right (DEPEND)
    //    left -> shared (DEPEND), right -> shared (RDEPEND)
    //    shared -> leaf (BDEPEND)
    let mut shared = tree_action(
        "dev-libs/shared-1.0",
        false,
        vec![flag("ssl", true)],
        vec![dep(0, DepEdgeKind::Bdepend)],
    );
    shared.download_size = 1024 * 1024;
    let diamond = plan_with_actions(vec![
        tree_action("dev-libs/leaf-1.0", false, vec![], vec![]), // 0
        shared,                                                  // 1
        tree_action(
            "dev-libs/left-1.0",
            false,
            vec![],
            vec![dep(1, DepEdgeKind::Depend)],
        ), // 2
        tree_action(
            "dev-libs/right-1.0",
            false,
            vec![],
            vec![dep(1, DepEdgeKind::Rdepend)],
        ), // 3
        tree_action(
            "app-misc/app-1.0",
            true,
            vec![],
            vec![
                dep(2, DepEdgeKind::Rdepend),
                dep(3, DepEdgeKind::Depend),
                // Duplicate edge kind to the same child must be collapsed.
                dep(3, DepEdgeKind::Rdepend),
            ],
        ), // 4
    ]);
    let d_out = resolve_tree::format_plan_tree(&diamond, Verbosity::Verbose, PLAIN);
    assert!(!d_out.contains('\x1b'), "{d_out}");
    assert!(
        d_out.contains(
            "[ebuild  N   ] app-misc/app-1.0:0::gentoo\n\
             [ebuild  N   ] ├─ dev-libs/left-1.0:0::gentoo (RDEPEND)\n\
             [ebuild  N   ] │  └─ dev-libs/shared-1.0:0::gentoo (DEPEND) USE=\"ssl\" 1.0 MiB\n\
             [ebuild  N   ] │     └─ dev-libs/leaf-1.0:0::gentoo (BDEPEND)\n\
             [ebuild  N   ] └─ dev-libs/right-1.0:0::gentoo (DEPEND)\n\
             [ebuild  N   ]    └─ dev-libs/shared-1.0:0::gentoo (RDEPEND) [already shown]\n"
        ),
        "unexpected diamond tree:\n{d_out}"
    );
    assert_eq!(
        d_out.matches("dev-libs/leaf-1.0").count(),
        1,
        "shared subtree must not be duplicated:\n{d_out}"
    );

    // 2. Cycles: reachable cycle + self-loop + disconnected 2-node cycle.
    let cyclic = plan_with_actions(vec![
        tree_action(
            "app-misc/root-1.0",
            true,
            vec![],
            vec![
                dep(0, DepEdgeKind::Depend),  // self-loop ignored
                dep(1, DepEdgeKind::Rdepend), // enters cycle a <-> b
            ],
        ), // 0
        tree_action(
            "dev-libs/a-1.0",
            false,
            vec![],
            vec![dep(2, DepEdgeKind::Depend)],
        ), // 1
        tree_action(
            "dev-libs/b-1.0",
            false,
            vec![],
            vec![dep(1, DepEdgeKind::Rdepend)],
        ), // 2
        tree_action(
            "dev-libs/iso-x-1.0",
            false,
            vec![],
            vec![dep(4, DepEdgeKind::Depend)],
        ), // 3
        tree_action(
            "dev-libs/iso-y-1.0",
            false,
            vec![],
            vec![dep(3, DepEdgeKind::Rdepend)],
        ), // 4
    ]);
    let c_out = resolve_tree::format_plan_tree(&cyclic, Verbosity::Normal, PLAIN);
    assert!(!c_out.contains('\x1b'), "{c_out}");
    for expected in [
        "[ebuild  N   ] app-misc/root-1.0:0::gentoo",
        "[ebuild  N   ] └─ dev-libs/a-1.0:0::gentoo (RDEPEND)",
        "[ebuild  N   ]    └─ dev-libs/b-1.0:0::gentoo (DEPEND)",
        "[ebuild  N   ]       └─ dev-libs/a-1.0:0::gentoo (RDEPEND) [cycle]",
        "[ebuild  N   ] dev-libs/iso-x-1.0:0::gentoo",
        "[ebuild  N   ] └─ dev-libs/iso-y-1.0:0::gentoo (DEPEND)",
        "[ebuild  N   ]    └─ dev-libs/iso-x-1.0:0::gentoo (RDEPEND) [cycle]",
        "Total: 5 packages",
    ] {
        assert!(
            c_out.contains(expected),
            "missing {expected:?} in:\n{c_out}"
        );
    }
    let c_ansi = resolve_tree::format_plan_tree(&cyclic, Verbosity::Normal, ANSI);
    assert!(c_ansi.contains("\x1b[33;1m[cycle]\x1b[0m"), "{c_ansi}");

    // 3. Empty plan in tree mode.
    let empty = plan_with_actions(Vec::new());
    let e_out = resolve_tree::format_plan_tree(&empty, Verbosity::Normal, PLAIN);
    assert!(e_out.starts_with("Nothing to merge.\n"), "{e_out}");
    assert!(!e_out.contains('\x1b'), "{e_out}");
}

#[test]
fn tree_view_renders_nomerge_context_chains_vdb_only_and_dedup() {
    use mortis_plan::{DepEdgeKind, NomergeDep, NomergeNode, NomergeTarget};

    let mut automake = tree_action("dev-build/automake-1.18.0", false, vec![], vec![]);
    automake.change = ChangeKind::NewSlot;
    automake.slot = "1.18".into();
    let stale = tree_action("dev-libs/stale-1.0", false, vec![], vec![]);
    let leaf = tree_action("dev-libs/leaf-1.0", false, vec![], vec![]);

    let mut plan = plan_with_actions(vec![automake, stale, leaf]);
    plan.nomerge_nodes = vec![
        NomergeNode {
            cpv: "app-misc/world-parent-1.0".into(),
            slot: "0".into(),
            subslot: None,
            repo: "gentoo".into(),
            in_world: true,
            in_system: false,
            deps: vec![
                NomergeDep {
                    target: NomergeTarget::Action(0),
                    kind: DepEdgeKind::Rdepend,
                    vdb_only: false,
                },
                NomergeDep {
                    target: NomergeTarget::Action(1),
                    kind: DepEdgeKind::Bdepend,
                    vdb_only: true,
                },
            ],
        },
        NomergeNode {
            cpv: "app-misc/top-1.0".into(),
            slot: "0".into(),
            subslot: None,
            repo: "gentoo".into(),
            in_world: true,
            in_system: true,
            deps: vec![NomergeDep {
                target: NomergeTarget::Nomerge(2),
                kind: DepEdgeKind::Rdepend,
                vdb_only: false,
            }],
        },
        NomergeNode {
            cpv: "dev-libs/mid-1.0".into(),
            slot: "0".into(),
            subslot: Some("2".into()),
            repo: "gentoo".into(),
            in_world: false,
            in_system: false,
            deps: vec![NomergeDep {
                target: NomergeTarget::Action(2),
                kind: DepEdgeKind::Rdepend,
                vdb_only: true,
            }],
        },
    ];

    let normal = resolve_tree::format_plan_tree(&plan, Verbosity::Normal, PLAIN);
    assert!(!normal.contains('\x1b'), "{normal}");
    assert!(
        normal.contains(
            "[nomerge     ] app-misc/world-parent-1.0:0::gentoo\n\
             [ebuild  NS  ] ├─ dev-build/automake-1.18.0:1.18::gentoo (RDEPEND)\n\
             [ebuild  N   ] └─ dev-libs/stale-1.0:0::gentoo (BDEPEND; VDB only)\n\
             [nomerge     ] app-misc/top-1.0:0::gentoo\n\
             [nomerge     ] └─ dev-libs/mid-1.0:0/2::gentoo (RDEPEND)\n\
             [ebuild  N   ]    └─ dev-libs/leaf-1.0:0::gentoo (RDEPEND; VDB only)\n"
        ),
        "unexpected nomerge tree:\n{normal}"
    );
    // Pulled children must NOT also appear as duplicate top-level orphan roots.
    assert_eq!(normal.matches("dev-build/automake-1.18.0").count(), 1);
    assert_eq!(normal.matches("dev-libs/stale-1.0").count(), 1);
    assert_eq!(normal.matches("dev-libs/leaf-1.0").count(), 1);
    // Totals count ONLY planned actions, never nomerge context nodes.
    assert!(normal.contains("Total: 3 packages"), "{normal}");

    // Quiet mode hides edge annotations including `(VDB only)`, while keeping nomerge structure.
    let quiet = resolve_tree::format_plan_tree(&plan, Verbosity::Quiet, PLAIN);
    assert!(quiet.contains("[nomerge     ] app-misc/world-parent-1.0:0::gentoo"));
    assert!(!quiet.contains("VDB only"), "{quiet}");
    assert!(!quiet.contains("(RDEPEND)"), "{quiet}");

    // ANSI styles [nomerge     ] badge (cyan), @world/@system CPVs, and yellow VDB-only tag.
    let ansi = resolve_tree::format_plan_tree(&plan, Verbosity::Normal, ANSI);
    for needle in [
        "[\x1b[36mnomerge     \x1b[0m]",
        "\x1b[32;1mapp-misc/world-parent-1.0\x1b[0m",
        "\x1b[36;1mapp-misc/top-1.0\x1b[0m",
        "\x1b[33m(BDEPEND; VDB only)\x1b[0m",
        "\x1b[33m(RDEPEND; VDB only)\x1b[0m",
    ] {
        assert!(ansi.contains(needle), "missing {needle:?} in:\n{ansi}");
    }

    // Cyclic nomerge nodes pointing to an action still guarantee the action renders.
    let mut cyclic = plan_with_actions(vec![tree_action("dev-libs/x-1.0", false, vec![], vec![])]);
    cyclic.nomerge_nodes = vec![
        NomergeNode {
            cpv: "app-misc/nm-a-1.0".into(),
            slot: "0".into(),
            subslot: None,
            repo: "gentoo".into(),
            in_world: false,
            in_system: false,
            deps: vec![
                NomergeDep {
                    target: NomergeTarget::Nomerge(1),
                    kind: DepEdgeKind::Rdepend,
                    vdb_only: false,
                },
                NomergeDep {
                    target: NomergeTarget::Action(0),
                    kind: DepEdgeKind::Rdepend,
                    vdb_only: false,
                },
            ],
        },
        NomergeNode {
            cpv: "app-misc/nm-b-1.0".into(),
            slot: "0".into(),
            subslot: None,
            repo: "gentoo".into(),
            in_world: false,
            in_system: false,
            deps: vec![NomergeDep {
                target: NomergeTarget::Nomerge(0),
                kind: DepEdgeKind::Rdepend,
                vdb_only: false,
            }],
        },
    ];
    let cyc_out = resolve_tree::format_plan_tree(&cyclic, Verbosity::Normal, PLAIN);
    assert!(
        cyc_out.contains("dev-libs/x-1.0:0::gentoo"),
        "action must still render under cyclic nomerge nodes:\n{cyc_out}"
    );
}
