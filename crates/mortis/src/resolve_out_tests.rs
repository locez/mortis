//! Unit tests for `resolve_out` (plain + ANSI TTY formatting).

use mortis_plan::SCHEMA_VERSION;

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

#[test]
fn renders_actions_use_expand_keyword_tags_causes_and_skipped_updates() {
    let mut quic = flag("quic", true);
    quic.changed = true;
    let mut sslv3 = flag("sslv3", false);
    sslv3.masked = true;
    let mut zstd = flag("zstd", true);
    zstd.changed = true;
    zstd.added = true;
    let mut abi_mips = flag("abi_mips_n32", false);
    abi_mips.masked = true;

    let plan = ResolvePlan {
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
                use_flags: Vec::new(),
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
    };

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
    // Compact [old_ver::old_repo], enabled-first USE, USE_EXPAND grouped, ABI_MIPS hidden.
    assert!(
        text.contains(
            "[ebuild  U  ~] dev-libs/openssl-3.4.0:0/3::gentoo [3.3.2::gentoo] \
             USE=\"asm +quic* +zstd%* (-sslv3)\" ABI_X86=\"64 -32\" L10N=\"zh-CN -ach\" 2.0 MiB"
        ),
        "{text}"
    );
    assert!(!text.contains("ABI_MIPS"), "{text}");
    assert!(
        text.contains("[binary  rR #] net-misc/curl-8.11.0-2:0::binhost [8.11.0::gentoo] 1.0 MiB"),
        "{text}"
    );
    assert!(
        text.contains("[uninstall   ] dev-libs/old-0.9:0\n"),
        "{text}"
    );
    assert!(
        text.contains(
            "Total: 3 packages (1 upgrade, 1 slot rebuild, 1 uninstall, 1 binary), Size of downloads: 3.0 MiB"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "app-i18n/opencc-1.4.2:0/1.4 causes rebuilds for:\n    app-i18n/librime-1.16.1-r1"
        ),
        "{text}"
    );
    assert!(
        text.contains("!!! The following update has been skipped due to unsatisfied dependencies:"),
        "{text}"
    );
    assert!(
        text.contains("required: >=app-i18n/librime-1.18:0="),
        "{text}"
    );
    assert!(
        !text.contains('\x1b'),
        "plain output must omit ANSI: {text}"
    );

    // Bold system/world, colored change codes, blockers, rebuild causes, and skipped updates.
    let colored = format_plan(&plan, ANSI);
    for needle in [
        "\x1b[36;1mdev-libs/openssl-3.4.0\x1b[0m",
        "\x1b[35mnet-misc/curl-8.11.0-2\x1b[0m",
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

    // Verify all ChangeKind codes color cleanly and stay ANSI-free when plain.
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
fn renders_empty_plan_and_unsat_conflict() {
    let empty = ResolvePlan {
        schema_version: SCHEMA_VERSION,
        status: ResolveStatus::Resolved,
        actions: Vec::new(),
        blockers: Vec::new(),
        warnings: Vec::new(),
        conflict: None,
        stats: ResolveStats::default(),
        skipped_updates: Vec::new(),
        rebuild_causes: Vec::new(),
        use_expand: Vec::new(),
        use_expand_hidden: Vec::new(),
    };
    let empty_plain = format_plan(&empty, PLAIN);
    assert!(empty_plain.starts_with("Nothing to merge.\n"));
    assert!(!empty_plain.contains('\x1b'));

    let conflict = ConflictReport {
        reason: ConflictReason::Keyword,
        summary: "app-misc/foo-2.0 is missing ~amd64 keyword".into(),
        explanation: "All ebuilds that could satisfy app-misc/foo have been masked.\n  app-misc/foo-2.0::gentoo (masked by: ~amd64 keyword)".into(),
        hints: vec!["add `app-misc/foo ~amd64` to /etc/portage/package.accept_keywords".into()],
        config_fixes: Vec::new(),
    };
    let text = format_conflict(&conflict, PLAIN);
    assert!(!text.contains('\x1b'), "{text}");
    assert!(text.contains("!!! [keyword] app-misc/foo-2.0"), "{text}");
    assert!(
        text.contains("  All ebuilds that could satisfy app-misc/foo"),
        "{text}"
    );
    assert!(text.contains("hint: add `app-misc/foo ~amd64`"), "{text}");

    let colored = format_conflict(&conflict, ANSI);
    assert!(colored.contains("\x1b[31;1m!!!\x1b[0m"), "{colored}");
    assert!(colored.contains("\x1b[33;1mkeyword\x1b[0m"), "{colored}");
    assert!(
        colored.contains(
            "\x1b[31;1mAll ebuilds that could satisfy app-misc/foo have been masked.\x1b[0m"
        ),
        "{colored}"
    );
    assert!(colored.contains("\x1b[31;1mmasked by:\x1b[0m"), "{colored}");
    assert!(colored.contains("\x1b[33;1mhint:\x1b[0m"), "{colored}");
}
