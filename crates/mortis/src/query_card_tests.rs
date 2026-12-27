use super::*;

const PLAIN: Style = Style::new(false);

fn mk_flag(name: &str, enabled: bool, masked: bool) -> CardUseFlag {
    CardUseFlag {
        name: name.into(),
        enabled,
        masked,
        ..Default::default()
    }
}

fn mk_avail(
    cpn: &str,
    ver: &str,
    slot: &str,
    badge: &'static str,
    installed: bool,
    bin: bool,
) -> CardAvailable {
    CardAvailable {
        cpv: format!("{cpn}-{ver}"),
        version: ver.into(),
        slot: slot.into(),
        base_slot: slot.into(),
        repo: "gentoo".into(),
        badge,
        installed,
        binpkgs: bin.then(|| "local".into()).into_iter().collect(),
        ..Default::default()
    }
}

#[test]
fn formats_detailed_card_ansi_uninstalled_and_multislot_inline() {
    let mut card = PkgCard {
        cpn: "sys-apps/ripgrep".into(),
        repo: "gentoo".into(),
        in_world: true,
        description: "Fast grep".into(),
        homepage: "https://example.invalid".into(),
        license: "MIT".into(),
        installed: vec![CardInstalled {
            cpv: "sys-apps/ripgrep-14.1.1".into(),
            version: "14.1.1".into(),
            slot: "0".into(),
            repo: "gentoo".into(),
            size: 4 * 1024 * 1024,
            use_flags: vec![
                mk_flag("pcre2", true, false),
                mk_flag("debug", false, false),
            ],
        }],
        available: vec![
            mk_avail("sys-apps/ripgrep", "9999", "0", "*", false, false),
            mk_avail("sys-apps/ripgrep", "14.2.0", "0", "~", false, false),
            mk_avail("sys-apps/ripgrep", "14.1.1", "0", " ", true, true),
        ],
        use_flags: vec![mk_flag("pcre2", true, false), mk_flag("debug", false, true)],
        ..Default::default()
    };
    let plain = format_search_detailed_card(&card, "gentoo", Verbosity::Normal, PLAIN);
    for s in [
        "*  sys-apps/ripgrep  [@world]\n",
        "Installed:    14.1.1:0::gentoo  (4.0 MiB)\n",
        "USE: pcre2 -debug\n",
        "Available:    slot 0: *14.1.1 [bin]  ~14.2.0  [M]9999\n",
    ] {
        assert!(plain.contains(s), "missing {s:?} in:\n{plain}");
    }
    assert!(!plain.contains('\x1b'));

    let ansi = format_search_detailed_card(&card, "gentoo", Verbosity::Normal, Style::new(true));
    for s in [
        "\x1b[31;1mpcre2\x1b[0m",
        "\x1b[34;1m-debug\x1b[0m",
        "\x1b[35;1m[bin]\x1b[0m",
        "\x1b[36;1m[@world]\x1b[0m",
    ] {
        assert!(ansi.contains(s), "{ansi}");
    }

    card.installed.clear();
    card.in_world = false;
    card.repo = "locez".into();
    let u = format_search_detailed_card(&card, "gentoo", Verbosity::Normal, PLAIN);
    assert!(
        u.contains("*  sys-apps/ripgrep::locez\n") && u.contains("Effective USE: pcre2 (-debug)\n"),
        "{u}"
    );

    // Input intentionally unsorted lexicographically (`3.10` before `3.8`).
    let slots = [
        SlotUpgrade {
            slot: "3.10".into(),
            installed: "3.10.16".into(),
            available: Some("3.10.16".into()),
            upgradable: false,
            has_binpkg: false,
        },
        SlotUpgrade {
            slot: "3.8".into(),
            installed: "3.8.20".into(),
            available: Some("3.8.21".into()),
            upgradable: true,
            has_binpkg: true,
        },
        SlotUpgrade {
            slot: "3.9".into(),
            installed: "3.9.20".into(),
            available: Some("3.9.20".into()),
            upgradable: false,
            has_binpkg: false,
        },
    ];
    assert_eq!(
        render_slot_upgrades_inline(&slots, PLAIN),
        "3.8.20:3.8 -> 3.8.21 [bin], 3.9.20:3.9 (latest), 3.10.16:3.10 (latest)"
    );

    for (raw, want) in [
        ("sys-apps/ripgrep", Some("sys-apps/ripgrep")),
        ("dev-lang/python:3.12", Some("dev-lang/python")),
        (
            "app-portage/mortis-bin::locez",
            Some("app-portage/mortis-bin"),
        ),
        (
            ">=sys-apps/ripgrep-14.0:0/0=[pcre2]",
            Some("sys-apps/ripgrep"),
        ),
        ("=sys-apps/ripgrep-14.1*", Some("sys-apps/ripgrep")),
        ("@world", None),
    ] {
        assert_eq!(extract_atom_cpn(raw).as_deref(), want, "{raw}");
    }
}

#[test]
fn compare_slots_orders_numeric_runs_and_suffixes_naturally() {
    let expected = [
        "0", "2", "2.7", "3.8", "3.9", "3.10", "3.13", "3.13t", "3.14", "3.14t", "3.16", "3.16t",
        "10", "?",
    ];
    let mut shuffled = vec![
        "?", "3.16t", "3.8", "10", "3.13t", "3.10", "2.7", "0", "3.9", "3.14", "3.16", "3.13", "2",
        "3.14t",
    ];
    shuffled.sort_by(|a, b| compare_slots(a, b));
    assert_eq!(shuffled, expected);

    // Total order sanity: leading-zero tie-break stays antisymmetric and transitive.
    let zeros = ["0", "00", "01", "1", "01a", "1a"];
    for (i, a) in zeros.iter().enumerate() {
        assert_eq!(compare_slots(a, a), Ordering::Equal);
        for b in &zeros[i + 1..] {
            assert_eq!(compare_slots(a, b), Ordering::Less, "{a} vs {b}");
            assert_eq!(compare_slots(b, a), Ordering::Greater, "{b} vs {a}");
        }
    }
}

#[test]
fn detailed_card_sorts_available_slots_naturally_and_groups_use_expand() {
    let flags = vec![
        mk_flag("abi_mips_n32", true, false),
        mk_flag("abi_x86_64", true, false),
        mk_flag("python_targets_python3_12", true, false),
        mk_flag("ssl", true, false),
        mk_flag("abi_x86_32", false, false),
        mk_flag("debug", false, false),
        mk_flag("python_targets_python3_13", false, false),
    ];
    let mut card = PkgCard {
        cpn: "dev-lang/python".into(),
        repo: "gentoo".into(),
        description: "Python".into(),
        installed: vec![CardInstalled {
            cpv: "dev-lang/python-3.12.8".into(),
            version: "3.12.8".into(),
            slot: "3.12".into(),
            repo: "gentoo".into(),
            size: 1024,
            use_flags: flags.clone(),
        }],
        available: vec![
            mk_avail("dev-lang/python", "3.16.0", "3.16t", "~", false, false),
            mk_avail("dev-lang/python", "3.10.16", "3.10", " ", false, false),
            mk_avail("dev-lang/python", "3.9.20", "3.9", " ", false, false),
            mk_avail("dev-lang/python", "3.8.20", "3.8", " ", false, false),
        ],
        use_flags: flags,
        use_expand: vec!["PYTHON_TARGETS".into(), "ABI_X86".into(), "ABI_MIPS".into()],
        use_expand_hidden: vec!["ABI_MIPS".into()],
        ..Default::default()
    };

    let normal = format_search_detailed_card(&card, "gentoo", Verbosity::Normal, PLAIN);
    assert!(
        normal.contains("                   USE: ssl -debug\n"),
        "{normal}"
    );
    assert!(
        normal.contains("                   ABI_X86: 64 -32\n"),
        "{normal}"
    );
    assert!(
        normal.contains("                   PYTHON_TARGETS: python3_12 -python3_13\n"),
        "{normal}"
    );
    assert!(!normal.contains("ABI_MIPS:"), "{normal}");
    assert!(!normal.contains("python_targets_"), "{normal}");
    assert!(!normal.contains('\x1b'));

    let slot_lines: Vec<&str> = normal.lines().filter(|l| l.contains("slot ")).collect();
    assert_eq!(
        slot_lines,
        [
            "     Available:    slot 3.8: 3.8.20",
            "                   slot 3.9: 3.9.20",
            "                   slot 3.10: 3.10.16",
            "                   slot 3.16t: ~3.16.0",
        ]
    );

    // Verbose (`-v`) reveals `USE_EXPAND_HIDDEN` (`ABI_MIPS`).
    let verbose = format_search_detailed_card(&card, "gentoo", Verbosity::Verbose, PLAIN);
    assert!(
        verbose.contains("                   ABI_MIPS: n32\n"),
        "{verbose}"
    );

    // Uninstalled `Effective USE:` uses the same grouping and honors `USE_EXPAND_HIDDEN`.
    card.installed.clear();
    let eff_normal = format_search_detailed_card(&card, "gentoo", Verbosity::Normal, PLAIN);
    assert!(
        eff_normal.contains(
            "     Effective USE: ssl -debug\n                   ABI_X86: 64 -32\n                   PYTHON_TARGETS: python3_12 -python3_13\n"
        ),
        "{eff_normal}"
    );
    assert!(!eff_normal.contains("ABI_MIPS:"), "{eff_normal}");
    let eff_verbose = format_search_detailed_card(&card, "gentoo", Verbosity::Verbose, PLAIN);
    assert!(
        eff_verbose.contains("                   ABI_MIPS: n32\n"),
        "{eff_verbose}"
    );

    // Uninstalled package with ONLY `USE_EXPAND` flags (no plain USE flags).
    card.use_flags = vec![
        mk_flag("python_targets_python3_12", true, false),
        mk_flag("python_targets_python3_13", false, false),
    ];
    let expand_only = format_search_detailed_card(&card, "gentoo", Verbosity::Normal, PLAIN);
    assert!(
        expand_only.contains("     Effective USE: PYTHON_TARGETS: python3_12 -python3_13\n"),
        "{expand_only}"
    );
}
