use super::*;
use std::collections::HashSet;

#[test]
fn parses_nested_dep_expr() {
    let expr = parse_dep_expr(
        "|| ( ( dev-libs/a[x=] dev-libs/b:= ) dev-libs/c[-y(+)] ) foo? ( !bar? ( !!<sys-libs/glibc-2.34 ) )",
    )
    .unwrap();
    let DepExpr::AllOf(top) = &expr else {
        panic!("expected top AllOf");
    };
    assert_eq!(top.len(), 2);
    let DepExpr::AnyOf(alts) = &top[0] else {
        panic!("expected AnyOf");
    };
    assert_eq!(alts.len(), 2);
    assert!(matches!(&alts[0], DepExpr::AllOf(v) if v.len() == 2));
    assert!(matches!(&alts[1], DepExpr::Item(a) if a.cpn.package == "c"));
    let DepExpr::UseCond {
        flag,
        negated,
        body,
    } = &top[1]
    else {
        panic!("expected UseCond");
    };
    assert_eq!(flag, "foo");
    assert!(!negated);
    assert!(matches!(
        &body[0],
        DepExpr::UseCond { flag, negated: true, body } if flag == "bar" && body.len() == 1
    ));
}

#[test]
fn parses_src_uri_with_arrows_mirrors_and_restricts() {
    let s = "
        https://example.com/v1.0.tar.gz -> foo-1.0.tar.gz
        mirror://gnu/gcc/gcc-14.2.0.tar.xz
        doc? ( fetch+https://example.com/manual.pdf -> foo-manual.pdf )
        !minimal? ( mirror+http://example.com/data.bin )
        setup_game_1.9_(28044).exe
        git+https://example.com/repo.tar.gz
        https://example.com/download? -> query.tar.gz
    ";
    let parsed = parse_src_uri(s).unwrap();
    let DepExpr::AllOf(top) = &parsed else {
        panic!("expected AllOf");
    };
    assert_eq!(top.len(), 7);
    assert_eq!(
        top[0],
        DepExpr::Item(SrcUriEntry {
            url: "https://example.com/v1.0.tar.gz".into(),
            rename: Some("foo-1.0.tar.gz".into()),
            restrict: None,
        })
    );
    let DepExpr::Item(e1) = &top[1] else {
        panic!("expected Item");
    };
    assert_eq!(e1.filename(), "gcc-14.2.0.tar.xz");
    let DepExpr::UseCond { flag, body, .. } = &top[2] else {
        panic!("expected UseCond");
    };
    assert_eq!(flag, "doc");
    assert_eq!(
        body[0],
        DepExpr::Item(SrcUriEntry {
            url: "https://example.com/manual.pdf".into(),
            rename: Some("foo-manual.pdf".into()),
            restrict: Some(SrcUriRestrict::Fetch),
        })
    );
    let DepExpr::Item(bare) = &top[4] else {
        panic!("expected bare item");
    };
    assert_eq!(bare.filename(), "setup_game_1.9_(28044).exe");

    assert!(parse_src_uri("|| ( https://a/b )").is_err());
    assert!(parse_src_uri("https://a/b ->").is_err());
    assert!(parse_src_uri("https://a/b -> sub/file").is_err());
    assert!(parse_src_uri("-> foo.tar.gz").is_err());
    assert!(parse_src_uri("bare-file.tar.gz -> renamed.tar.gz").is_err());
    // Unsafe rename, trailing URL segment, bare filename traversal, invalid URI schemes,
    // stacked fetch+/mirror+ prefixes, and ASCII control bytes.
    for bad in [
        "https://a/b -> .",
        "https://a/b -> ..",
        "https://a/b -> a\\b",
        "https://a/b -> a\0b",
        "https://a/b -> \x1b[31mevil.tar.gz",
        "https://a/b -> ^^",
        "https://a/.",
        "https://a/..",
        "https://a/",
        "https://example.com",
        "https://a/b\\c",
        "https://a/b\0c",
        "https://a/b\0c -> safe.tar.gz",
        "https://a/b\x0bc",
        "https://a/b\x7fc",
        "://foo/bar.tar.gz",
        "fetch+://foo/bar.tar.gz",
        ":// -> safe.tar.gz",
        "../evil://host/a.tar.gz",
        "fetch+foo/bar://host/a.tar.gz",
        "123://host/a.tar.gz",
        "fetch+mirror+https://example.com/a.tar.gz",
        "mirror+fetch+https://example.com/a.tar.gz",
        "fetch+fetch+https://example.com/a.tar.gz",
        ".",
        "..",
        "../escape.tar.gz",
        "sub/file.tar.gz",
        "sub\\file.tar.gz",
        "bad\0file.tar.gz",
        "bad\x0bfile.tar.gz",
        "bad\x7ffile.tar.gz",
    ] {
        assert!(parse_src_uri(bad).is_err(), "expected err for {bad:?}");
    }
    // Trailing slash / non-filename URL IS allowed when renamed to a safe filename.
    let renamed = parse_src_uri("https://example.com/download/ -> safe-1.0.tar.gz").unwrap();
    let DepExpr::AllOf(items) = &renamed else {
        panic!("expected AllOf");
    };
    assert_eq!(items.len(), 1);
    assert!(matches!(&items[0], DepExpr::Item(e) if e.filename() == "safe-1.0.tar.gz"));
}

#[test]
fn parses_restrict_or_properties_and_rejects_any_of() {
    let parsed = parse_restrict_or_properties(
        "mirror !test? ( test ) ( network-sandbox preserve-libs ) live? ( test_network )",
    )
    .unwrap();
    let DepExpr::AllOf(top) = &parsed else {
        panic!("expected AllOf");
    };
    assert_eq!(top.len(), 4);
    assert_eq!(top[0], DepExpr::Item("mirror".into()));
    assert!(matches!(
        &top[1],
        DepExpr::UseCond { flag, negated: true, body }
        if flag == "test" && body == &[DepExpr::Item("test".into())]
    ));
    assert!(matches!(&top[2], DepExpr::AllOf(v) if v.len() == 2));
    assert!(parse_restrict_or_properties("").unwrap() == DepExpr::AllOf(Vec::new()));

    for bad in [
        "|| ( mirror fetch )",
        "foo? ( || ( test strip ) )",
        "^^ ( test strip )",
        "?? ( test strip )",
        "foo -> bar",
        "-test",
        "!test",
        "test?",
        "( mirror",
        "mirror )",
    ] {
        assert!(
            parse_restrict_or_properties(bad).is_err(),
            "expected err for {bad:?}"
        );
    }
}

#[test]
fn expr_eapi_validation_gates_dep_src_uri_and_required_use() {
    let dep = parse_dep_expr("foo? ( dev-libs/a:0/1=[ssl(+)] )").unwrap();
    assert!(dep.validate_eapi("4").is_err());
    assert!(dep.validate_eapi("5").is_ok());

    let src_rename = parse_src_uri("https://example.com/a -> b.tar.gz").unwrap();
    assert!(src_rename.validate_eapi("1").is_err());
    assert!(src_rename.validate_eapi("2").is_ok());

    let src_fetch = parse_src_uri("fetch+https://example.com/a.tar.gz").unwrap();
    assert!(src_fetch.validate_eapi("7").is_err());
    assert!(src_fetch.validate_eapi("8").is_ok());

    let empty_ru = parse_required_use("").unwrap();
    assert!(empty_ru.validate_eapi("0").is_ok());
    assert!(empty_ru.validate_eapi("99").is_err());

    let ru_xor = parse_required_use("^^ ( a b )").unwrap();
    assert!(ru_xor.validate_eapi("3").is_err());
    assert!(ru_xor.validate_eapi("4").is_ok());

    let ru_amo = parse_required_use("foo? ( ?? ( a b ) )").unwrap();
    assert!(ru_amo.validate_eapi("4").is_err());
    assert!(ru_amo.validate_eapi("5").is_ok());
}

#[test]
fn parses_license_and_rejects_bad() {
    let parsed = parse_license("GPL-2+ || ( MIT Apache-2.0 ) extra? ( LGPL-2.1 )").unwrap();
    let DepExpr::AllOf(top) = &parsed else {
        panic!("expected AllOf");
    };
    assert_eq!(top.len(), 3);
    assert_eq!(top[0], DepExpr::Item("GPL-2+".into()));
    assert!(matches!(&top[1], DepExpr::AnyOf(v) if v.len() == 2));
    assert!(parse_license("^^ ( MIT BSD )").is_err());
    assert!(parse_license("-INVALID").is_err());
}

#[test]
fn parses_and_evaluates_required_use() {
    let req = parse_required_use(
        "^^ ( python_single_target_3_12 python_single_target_3_13 ) ?? ( a b ) foo? ( || ( c !d ) )",
    )
    .unwrap();
    let eval = |flags: &[&str]| {
        let set: HashSet<&str> = flags.iter().copied().collect();
        req.evaluate(false, &mut |f| set.contains(f))
    };
    assert!(eval(&["python_single_target_3_13"]));
    assert!(!eval(&[]));
    assert!(!eval(&[
        "python_single_target_3_12",
        "python_single_target_3_13"
    ]));
    assert!(!eval(&["python_single_target_3_13", "a", "b"]));
    assert!(eval(&["python_single_target_3_13", "foo", "c", "d"]));
    assert!(!eval(&["python_single_target_3_13", "foo", "d"]));
    assert!(eval(&["python_single_target_3_13", "foo"])); // !d holds

    let empty_or = parse_required_use("|| ( )").unwrap();
    assert!(empty_or.evaluate(true, &mut |_| false));
    assert!(!empty_or.evaluate(false, &mut |_| false));

    // Active `foo? ( bar? ( a ) )` with `foo` ON and `bar` OFF evaluates to `true`
    // (vacuous active conditional, NOT elided), matching Portage `check_required_use`.
    let xor_nested = parse_required_use("^^ ( foo? ( bar? ( a ) ) b )").unwrap();
    let any_nested = parse_required_use("|| ( foo? ( bar? ( a ) ) )").unwrap();
    let amo_nested = parse_required_use("?? ( foo? ( bar? ( a ) ) b )").unwrap();
    for empty_true in [true, false] {
        let foo_b = |f: &str| matches!(f, "foo" | "b");
        let foo_only = |f: &str| f == "foo";
        let none = |_: &str| false;
        assert!(!xor_nested.evaluate(empty_true, &mut |f| foo_b(f)));
        assert!(xor_nested.evaluate(empty_true, &mut |f| foo_only(f)));
        assert!(!xor_nested.evaluate(empty_true, &mut |f| none(f)));
        assert!(any_nested.evaluate(empty_true, &mut |f| foo_only(f)));
        assert_eq!(
            any_nested.evaluate(empty_true, &mut |f| none(f)),
            empty_true
        );
        assert!(!amo_nested.evaluate(empty_true, &mut |f| foo_b(f)));
        assert!(amo_nested.evaluate(empty_true, &mut |f| foo_only(f)));
        assert!(amo_nested.evaluate(empty_true, &mut |f| none(f)));
    }

    for bad in [
        "(", ")", "|| foo", "^^ ( a", "foo? bar", "!? ( a )", "!!foo", "_bad",
    ] {
        assert!(parse_required_use(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn nesting_depth_limit_and_iterative_clone_eq() {
    let at_limit = format!(
        "{}dev-libs/a{}",
        "foo? ( ".repeat(MAX_NESTING_DEPTH),
        " )".repeat(MAX_NESTING_DEPTH)
    );
    let expr = parse_dep_expr(&at_limit).unwrap();
    assert_eq!(expr, expr.clone());
    assert!(expr.validate_eapi("8").is_ok());

    let over_limit = format!(
        "{}dev-libs/a{}",
        "( ".repeat(MAX_NESTING_DEPTH + 1),
        " )".repeat(MAX_NESTING_DEPTH + 1)
    );
    assert!(parse_dep_expr(&over_limit).is_err());

    let ru_at_limit = format!(
        "{}a{}",
        "foo? ( ".repeat(MAX_NESTING_DEPTH),
        " )".repeat(MAX_NESTING_DEPTH)
    );
    let ru = parse_required_use(&ru_at_limit).unwrap();
    assert_eq!(ru, ru.clone());
    assert!(ru.validate_eapi("8").is_ok());
    assert!(ru.evaluate(false, &mut |_| true));

    let ru_over = format!(
        "{}a{}",
        "foo? ( ".repeat(MAX_NESTING_DEPTH + 1),
        " )".repeat(MAX_NESTING_DEPTH + 1)
    );
    assert!(parse_required_use(&ru_over).is_err());
}
