//! Integration tests covering real-world `::gentoo` PMS EAPI 0–8 syntax,
//! version matching edge cases, nested expressions, and wildcard patterns.

use std::collections::{HashMap, HashSet};

use mortis_pms::{
    Blocker, Cpn, Cpv, DepAtom, DepExpr, IuseEntry, Keyword, PackagePattern, RequiredUseExpr, Slot,
    SlotDep, SrcUriEntry, SrcUriRestrict, UseDep, UseDepKind, VerOp, Version, parse_dep_expr,
    parse_iuse, parse_keywords, parse_license, parse_required_use, parse_src_uri,
};

#[test]
fn real_gentoo_nested_depend_expressions() {
    let dep = "
        >=dev-libs/openssl-3.0.0:0/3=[static-libs(+)?]
        || (
            ( dev-libs/a[x=] dev-libs/b:= )
            dev-libs/c[-y(+)]
        )
        python_targets_python3_13? ( =dev-lang/python-3.13*:=[sqlite?,ssl] )
        !minimal? (
            !!<sys-libs/glibc-2.34
            !app-misc/old-tool:*
            ~app-foo/bar-1.0:2/2=[abi_x86_64(-)?,!debug=]
        )
        virtual/pkgconfig::gentoo
    ";

    let dep_expr = parse_dep_expr(dep).unwrap();
    let DepExpr::AllOf(top) = &dep_expr else {
        panic!("expected top-level AllOf");
    };
    assert_eq!(top.len(), 5);

    // 1: >=dev-libs/openssl-3.0.0:0/3=[static-libs(+)?]
    let DepExpr::Item(openssl) = &top[0] else {
        panic!("expected openssl item");
    };
    assert_eq!(openssl.blocker, Blocker::None);
    assert_eq!(openssl.op, Some(VerOp::Ge));
    assert_eq!(openssl.cpn, "dev-libs/openssl".parse().unwrap());
    assert_eq!(openssl.version, Some("3.0.0".parse().unwrap()));
    assert_eq!(
        openssl.slot,
        Some(SlotDep::SlotSubslotEqual("0".into(), "3".into()))
    );
    assert_eq!(
        openssl.use_deps,
        vec![UseDep {
            flag: "static-libs".into(),
            kind: UseDepKind::CondEnabled,
            default: Some(true),
        }]
    );

    // 2: || ( ( dev-libs/a[x=] dev-libs/b:= ) dev-libs/c[-y(+)] )
    let DepExpr::AnyOf(alts) = &top[1] else {
        panic!("expected AnyOf");
    };
    assert_eq!(alts.len(), 2);
    let DepExpr::AllOf(branch0) = &alts[0] else {
        panic!("expected nested AllOf");
    };
    assert_eq!(branch0.len(), 2);
    let DepExpr::Item(b_atom) = &branch0[1] else {
        panic!("expected b atom");
    };
    assert_eq!(b_atom.slot, Some(SlotDep::Equal));
    assert!(b_atom.slot.as_ref().unwrap().is_slot_operator_equal());
    assert!(!b_atom.slot.as_ref().unwrap().is_built_slot_operator());

    let DepExpr::Item(c_atom) = &alts[1] else {
        panic!("expected c atom");
    };
    assert_eq!(
        c_atom.use_deps,
        vec![UseDep {
            flag: "y".into(),
            kind: UseDepKind::Disabled,
            default: Some(true),
        }]
    );

    // 3: =dev-lang/python-3.13*:=[sqlite?,ssl]
    let DepExpr::UseCond {
        flag,
        negated,
        body,
    } = &top[2]
    else {
        panic!("expected UseCond");
    };
    assert_eq!(flag, "python_targets_python3_13");
    assert!(!negated);
    let DepExpr::Item(py) = &body[0] else {
        panic!("expected python item");
    };
    assert_eq!(py.op, Some(VerOp::EqGlob));
    assert_eq!(py.slot, Some(SlotDep::Equal));
    assert!(py.matches_cpv(&"dev-lang/python-3.13.2-r1".parse().unwrap()));
    assert!(!py.matches_cpv(&"dev-lang/python-3.130.0".parse().unwrap()));

    // 4: !minimal? ( !!<sys-libs/glibc-2.34 !app-misc/old-tool:* ~app-foo/bar-1.0:2/2=[...] )
    let DepExpr::UseCond {
        flag,
        negated,
        body,
    } = &top[3]
    else {
        panic!("expected !minimal UseCond");
    };
    assert_eq!(flag, "minimal");
    assert!(*negated);
    assert_eq!(body.len(), 3);
    let DepExpr::Item(glibc) = &body[0] else {
        panic!("expected glibc blocker");
    };
    assert_eq!(glibc.blocker, Blocker::Hard);
    assert_eq!(glibc.op, Some(VerOp::Lt));
    assert!(glibc.matches_cpv(&"sys-libs/glibc-2.33-r9".parse().unwrap()));
    assert!(!glibc.matches_cpv(&"sys-libs/glibc-2.34".parse().unwrap()));

    let DepExpr::Item(old_tool) = &body[1] else {
        panic!("expected soft blocker");
    };
    assert_eq!(old_tool.blocker, Blocker::Soft);
    assert_eq!(old_tool.slot, Some(SlotDep::Star));

    let DepExpr::Item(bar) = &body[2] else {
        panic!("expected tilde atom");
    };
    assert_eq!(bar.op, Some(VerOp::Tilde));
    assert!(bar.matches_cpv(&"app-foo/bar-1.0-r42".parse().unwrap()));
    assert!(!bar.matches_cpv(&"app-foo/bar-1.0.1".parse().unwrap()));
    assert!(bar.slot.as_ref().unwrap().is_built_slot_operator());

    // 5: virtual/pkgconfig::gentoo
    let DepExpr::Item(virt) = &top[4] else {
        panic!("expected virtual");
    };
    assert_eq!(virt.repo.as_deref(), Some("gentoo"));
    assert!(virt.matches_repo(Some("gentoo")));
    assert!(!virt.matches_repo(Some("overlay")));
    assert!(!virt.matches_repo(None));
}

#[test]
fn real_gentoo_src_uri_patterns() {
    let src = "
        mirror://gnu/gcc/gcc-14.2.0/gcc-14.2.0.tar.xz
        https://github.com/org/proj/archive/v2.5.tar.gz -> proj-2.5.tar.gz
        l10n_ja? ( fetch+https://vendor.example/ja-pack.zip -> proj-ja-2.5.zip )
        !minimal? ( mirror+https://cdn.example/extras.tar.zst )
        proprietary-blob-1.0_(linux64).bin
    ";
    let src_expr = parse_src_uri(src).unwrap();
    let DepExpr::AllOf(items) = &src_expr else {
        panic!("expected AllOf");
    };
    assert_eq!(items.len(), 5);
    assert_eq!(
        items[0],
        DepExpr::Item(SrcUriEntry {
            url: "mirror://gnu/gcc/gcc-14.2.0/gcc-14.2.0.tar.xz".into(),
            rename: None,
            restrict: None,
        })
    );
    assert_eq!(
        items[1],
        DepExpr::Item(SrcUriEntry {
            url: "https://github.com/org/proj/archive/v2.5.tar.gz".into(),
            rename: Some("proj-2.5.tar.gz".into()),
            restrict: None,
        })
    );
    let DepExpr::Item(e1) = &items[1] else {
        unreachable!()
    };
    assert_eq!(e1.filename(), "proj-2.5.tar.gz");
    assert_eq!(
        e1.to_string(),
        "https://github.com/org/proj/archive/v2.5.tar.gz -> proj-2.5.tar.gz"
    );

    let DepExpr::UseCond { flag, body, .. } = &items[2] else {
        panic!("expected UseCond");
    };
    assert_eq!(flag, "l10n_ja");
    let DepExpr::Item(e2) = &body[0] else {
        unreachable!()
    };
    assert_eq!(e2.restrict, Some(SrcUriRestrict::Fetch));
    assert_eq!(e2.url, "https://vendor.example/ja-pack.zip");
    assert_eq!(e2.filename(), "proj-ja-2.5.zip");
    assert_eq!(
        e2.to_string(),
        "fetch+https://vendor.example/ja-pack.zip -> proj-ja-2.5.zip"
    );

    let DepExpr::UseCond {
        flag,
        negated,
        body,
    } = &items[3]
    else {
        panic!("expected !minimal");
    };
    assert_eq!(flag, "minimal");
    assert!(*negated);
    let DepExpr::Item(e3) = &body[0] else {
        unreachable!()
    };
    assert_eq!(e3.restrict, Some(SrcUriRestrict::Mirror));
    assert_eq!(e3.filename(), "extras.tar.zst");

    let DepExpr::Item(e4) = &items[4] else {
        unreachable!()
    };
    assert_eq!(e4.restrict, None);
    assert_eq!(e4.filename(), "proprietary-blob-1.0_(linux64).bin");
}

#[test]
fn real_gentoo_required_use_and_license() {
    let ru = "
        || ( python_targets_python3_12 python_targets_python3_13 )
        ^^ ( openssl gnutls )
        ?? ( wayland X )
        vulkan? ( !headless ( || ( wayland X ) ) )
    ";
    let parsed = parse_required_use(ru).unwrap();
    assert!(matches!(parsed, RequiredUseExpr::AllOf(ref v) if v.len() == 4));

    let ok_set: HashSet<&str> = ["python_targets_python3_13", "openssl", "wayland", "vulkan"]
        .into_iter()
        .collect();
    assert!(parsed.evaluate(false, &mut |f| ok_set.contains(f)));

    let both_tls: HashSet<&str> = [
        "python_targets_python3_13",
        "openssl",
        "gnutls",
        "wayland",
        "vulkan",
    ]
    .into_iter()
    .collect();
    assert!(!parsed.evaluate(false, &mut |f| both_tls.contains(f)));

    let vulkan_headless: HashSet<&str> = [
        "python_targets_python3_13",
        "openssl",
        "wayland",
        "vulkan",
        "headless",
    ]
    .into_iter()
    .collect();
    assert!(!parsed.evaluate(false, &mut |f| vulkan_headless.contains(f)));

    let lic = "GPL-2+ LGPL-2.1+ || ( MPL-2.0 MIT Apache-2.0 ) bindist? ( !free? ( all-rights-reserved ) )";
    let lic_expr = parse_license(lic).unwrap();
    let DepExpr::AllOf(lic_items) = &lic_expr else {
        panic!("expected AllOf");
    };
    assert_eq!(lic_items.len(), 4);
    assert_eq!(lic_items[0], DepExpr::Item("GPL-2+".into()));
    assert!(matches!(&lic_items[2], DepExpr::AnyOf(v) if v.len() == 3));
}

#[test]
fn hash_keys_and_metadata_collections() {
    let mut slots: HashMap<(Cpn, Slot), Vec<Cpv>> = HashMap::new();
    let cpv1: Cpv = "dev-lang/python-3.13.0".parse().unwrap();
    let cpv2: Cpv = "dev-lang/python-3.13.0-r0".parse().unwrap();
    assert_eq!(cpv1, cpv2);

    let key = (cpv1.cpn(), "3.13/3.13".parse::<Slot>().unwrap());
    slots.entry(key.clone()).or_default().push(cpv1);
    assert_eq!(slots[&key].len(), 1);

    // Equal versions under PMS §3.3 must collide in HashSet.
    let mut vers: HashSet<Version> = HashSet::new();
    vers.insert("1.0".parse().unwrap());
    vers.insert("1.00".parse().unwrap());
    vers.insert("1.0-r0".parse().unwrap());
    assert_eq!(vers.len(), 1);

    let kws = parse_keywords("-* amd64 ~arm64 -x86").unwrap();
    assert_eq!(kws[0], Keyword::Reset);
    assert_eq!(kws[1], Keyword::Stable("amd64".into()));
    assert_eq!(kws[2], Keyword::Testing("arm64".into()));
    assert_eq!(kws[3], Keyword::Masked("x86".into()));

    let iuse = parse_iuse("+ssl -static-libs cpu_flags_x86_avx2").unwrap();
    assert_eq!(
        iuse,
        vec![
            IuseEntry {
                flag: "ssl".into(),
                default: Some(true)
            },
            IuseEntry {
                flag: "static-libs".into(),
                default: Some(false)
            },
            IuseEntry {
                flag: "cpu_flags_x86_avx2".into(),
                default: None
            },
        ]
    );

    let pat: PackagePattern = "*/*::locez".parse().unwrap();
    let atom: DepAtom = "dev-libs/foo:0/1=::locez".parse().unwrap();
    let target_cpv: Cpv = "dev-libs/foo-1.2-r1".parse().unwrap();
    let target_slot: Slot = "0/1".parse().unwrap();
    assert!(pat.matches_pkg(&target_cpv, Some(&target_slot), Some("locez")));
    assert!(atom.matches_pkg(&target_cpv, Some(&target_slot), Some("locez")));
    assert!(!atom.matches_pkg(&target_cpv, Some(&"0/2".parse().unwrap()), Some("locez")));

    // Portage 3.0.83 accepts slot operators on blocker atoms (`:*` / `:=`).
    assert!(parse_dep_expr("!app-misc/old-tool:*").is_ok());
    assert!(parse_dep_expr("!!app-misc/old-tool:=").is_ok());
    // PMS §8.2.5 / §8.3.1 strict rejections + re-exported glob_match.
    assert!(parse_dep_expr("~app-foo/bar-1.0-r1").is_err());
    assert!(parse_src_uri("bare.tar.gz -> renamed.tar.gz").is_err());
    assert!("!dev-libs/foo".parse::<PackagePattern>().is_err());
    assert!(mortis_pms::glob_match("kde-*", "kde-plasma"));
    assert!(!mortis_pms::glob_match("kde-*", "dev-qt"));
}
