use super::*;
use crate::{
    DepAtom, DepExpr, SlotDep, Version, parse_dep_expr, parse_license,
    parse_restrict_or_properties, parse_src_uri,
};

/// Deterministic SplitMix64 PRNG (zero external dependencies).
struct Rng(u64);

impl Rng {
    const fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.gen_range(items.len())]
    }
}

const EAPI_5_TO_9: &[&str] = &["5", "6", "7", "8", "9"];

fn oracle_misc_expr_ok(raw: &str, allow_any_of: bool, valid_flag: &impl Fn(&str) -> bool) -> bool {
    let parsed = if allow_any_of {
        parse_license(raw)
    } else {
        parse_restrict_or_properties(raw)
    };
    let Ok(expr) = parsed else {
        return false;
    };
    let mut stack = vec![&expr];
    while let Some(node) = stack.pop() {
        match node {
            DepExpr::Item(_) => {}
            DepExpr::AllOf(v) | DepExpr::AnyOf(v) => stack.extend(v.iter().rev()),
            DepExpr::UseCond { flag, body, .. } => {
                if !valid_flag(flag) {
                    return false;
                }
                stack.extend(body.iter().rev());
            }
        }
    }
    true
}

fn oracle_dep_atom_ok(
    tok: &str,
    eapi: &str,
    is_built: bool,
    valid_flag: &impl Fn(&str) -> bool,
) -> bool {
    let Ok(atom) = tok.parse::<DepAtom>() else {
        return false;
    };
    if atom.validate_eapi(eapi).is_err() {
        return false;
    }
    if !is_built
        && atom
            .slot
            .as_ref()
            .is_some_and(SlotDep::is_built_slot_operator)
    {
        return false;
    }
    atom.use_deps
        .iter()
        .all(|u| !u.is_conditional() || valid_flag(&u.flag))
}

fn oracle_dep_expr_ok(
    raw: &str,
    eapi: &str,
    is_built: bool,
    valid_flag: &impl Fn(&str) -> bool,
) -> bool {
    let Ok(expr) = parse_dep_expr(raw) else {
        return false;
    };
    let mut stack = vec![&expr];
    while let Some(node) = stack.pop() {
        match node {
            DepExpr::AllOf(v) | DepExpr::AnyOf(v) => stack.extend(v.iter().rev()),
            DepExpr::UseCond { flag, body, .. } => {
                if !valid_flag(flag) {
                    return false;
                }
                stack.extend(body.iter().rev());
            }
            DepExpr::Item(atom) => {
                if atom.validate_eapi(eapi).is_err() {
                    return false;
                }
                if !is_built
                    && atom
                        .slot
                        .as_ref()
                        .is_some_and(SlotDep::is_built_slot_operator)
                {
                    return false;
                }
                if atom
                    .use_deps
                    .iter()
                    .any(|u| u.is_conditional() && !valid_flag(&u.flag))
                {
                    return false;
                }
            }
        }
    }
    true
}

fn assert_dep_atom_sound(tok: &str, is_built: bool, valid_flag: &impl Fn(&str) -> bool) {
    if fast_dep_atom_ok(tok, is_built, valid_flag) {
        for &eapi in EAPI_5_TO_9 {
            assert!(
                oracle_dep_atom_ok(tok, eapi, is_built, valid_flag),
                "soundness violation in fast_dep_atom_ok({tok:?}, is_built={is_built}) for EAPI {eapi}"
            );
        }
    }
}

fn assert_dep_expr_sound(raw: &str, is_built: bool, valid_flag: &impl Fn(&str) -> bool) {
    if fast_dep_expr_ok(raw, is_built, valid_flag) {
        for &eapi in EAPI_5_TO_9 {
            assert!(
                oracle_dep_expr_ok(raw, eapi, is_built, valid_flag),
                "soundness violation in fast_dep_expr_ok({raw:?}, is_built={is_built}) for EAPI {eapi}"
            );
        }
    }
}

fn assert_misc_expr_sound(raw: &str, allow_any_of: bool, valid_flag: &impl Fn(&str) -> bool) {
    if fast_misc_expr_ok(raw, allow_any_of, valid_flag) {
        assert!(
            oracle_misc_expr_ok(raw, allow_any_of, valid_flag),
            "soundness violation in fast_misc_expr_ok({raw:?}, allow_any_of={allow_any_of})"
        );
    }
}

fn oracle_src_uri_ok(raw: &str, eapi: &str, valid_flag: &impl Fn(&str) -> bool) -> bool {
    let Ok(expr) = parse_src_uri(raw) else {
        return false;
    };
    if expr.validate_eapi(eapi).is_err() {
        return false;
    }
    let mut stack = vec![&expr];
    while let Some(node) = stack.pop() {
        match node {
            DepExpr::Item(_) => {}
            DepExpr::AllOf(v) | DepExpr::AnyOf(v) => stack.extend(v.iter().rev()),
            DepExpr::UseCond { flag, body, .. } => {
                if !valid_flag(flag) {
                    return false;
                }
                stack.extend(body.iter().rev());
            }
        }
    }
    true
}

fn assert_src_uri_sound(raw: &str, eapi_num: u32, valid_flag: &impl Fn(&str) -> bool) {
    if fast_src_uri_ok(raw, eapi_num, valid_flag) {
        let eapi = eapi_num.to_string();
        assert!(
            oracle_src_uri_ok(raw, &eapi, valid_flag),
            "soundness violation in fast_src_uri_ok({raw:?}, eapi={eapi_num})"
        );
    }
}

#[test]
fn misc_expr_handcrafted_edge_cases() {
    let valid_flag = |f: &str| matches!(f, "foo" | "bar" | "test" | "doc");

    for (raw, allow_any_of, expected) in [
        ("", true, true),
        ("", false, true),
        ("   \t\n\r  ", true, true),
        ("GPL-2+ || ( MIT Apache-2.0 ) foo? ( LGPL-2.1 )", true, true),
        ("mirror !test? ( test ) ( network-sandbox )", false, true),
        ("( )", true, true),
        ("|| ( )", true, true),
        ("foo? ( )", true, true),
        ("( ( ) )", false, true),
        // Invalid characters / operators that old fast_misc_expr_ok falsely accepted:
        ("bad$char", true, false),
        ("bad$char", false, false),
        ("!foo", true, false),
        ("!foo", false, false),
        ("@group", true, false),
        ("@group", false, false),
        ("^^ ( MIT BSD )", true, false),
        ("?? ( MIT BSD )", true, false),
        ("MIT -> BSD", true, false),
        ("MIT -> BSD", false, false),
        ("foo/bar", true, false),
        ("foo\\bar", false, false),
        ("bad\0nul", true, false),
        ("bad\x0bvt", true, false),
        ("bad\x1besc", false, false),
        ("bad\x7fdel", false, false),
        ("-INVALID", true, false),
        (".INVALID", false, false),
        ("+INVALID", true, false),
        // Non-ASCII & Unicode whitespace:
        ("MIT\u{00a0}BSD", true, false),
        ("\u{2003}MIT", true, false),
        ("MIT é", true, false),
        // Structural errors:
        ("()", true, false),
        ("|| ()", true, false),
        ("foo? ()", true, false),
        ("|| ( mirror fetch )", false, false),
        ("foo? ( || ( test strip ) )", false, false),
        ("(", true, false),
        (")", true, false),
        ("( MIT", true, false),
        ("MIT )", true, false),
        ("||", true, false),
        ("|| MIT", true, false),
        ("foo?", true, false),
        ("foo? MIT", true, false),
        ("!? ( MIT )", true, false),
        ("? ( MIT )", true, false),
        ("!!foo? ( MIT )", true, false),
        // Undeclared conditional USE flag:
        ("undeclared? ( MIT )", true, false),
        ("!undeclared? ( test )", false, false),
    ] {
        assert_eq!(
            fast_misc_expr_ok(raw, allow_any_of, &valid_flag),
            expected,
            "fast_misc_expr_ok({raw:?}, allow_any_of={allow_any_of})"
        );
        assert_eq!(
            oracle_misc_expr_ok(raw, allow_any_of, &valid_flag),
            expected,
            "oracle mismatch for {raw:?}"
        );
    }
}

#[test]
fn nesting_depth_matches_max_nesting_depth_exactly() {
    let valid_flag = |f: &str| f == "foo";

    for prefix in ["( ", "|| ( ", "foo? ( "] {
        let at_limit_dep = format!(
            "{}dev-libs/a{}",
            prefix.repeat(MAX_NESTING_DEPTH),
            " )".repeat(MAX_NESTING_DEPTH)
        );
        let over_limit_dep = format!(
            "{}dev-libs/a{}",
            prefix.repeat(MAX_NESTING_DEPTH + 1),
            " )".repeat(MAX_NESTING_DEPTH + 1)
        );
        assert!(fast_dep_expr_ok(&at_limit_dep, false, &valid_flag));
        assert!(oracle_dep_expr_ok(&at_limit_dep, "8", false, &valid_flag));
        assert!(!fast_dep_expr_ok(&over_limit_dep, false, &valid_flag));
        assert!(!oracle_dep_expr_ok(
            &over_limit_dep,
            "8",
            false,
            &valid_flag
        ));

        let at_limit_lic = format!(
            "{}MIT{}",
            prefix.repeat(MAX_NESTING_DEPTH),
            " )".repeat(MAX_NESTING_DEPTH)
        );
        let over_limit_lic = format!(
            "{}MIT{}",
            prefix.repeat(MAX_NESTING_DEPTH + 1),
            " )".repeat(MAX_NESTING_DEPTH + 1)
        );
        assert!(fast_misc_expr_ok(&at_limit_lic, true, &valid_flag));
        assert!(oracle_misc_expr_ok(&at_limit_lic, true, &valid_flag));
        assert!(!fast_misc_expr_ok(&over_limit_lic, true, &valid_flag));
        assert!(!oracle_misc_expr_ok(&over_limit_lic, true, &valid_flag));
    }
}

#[test]
fn dep_atom_handcrafted_edge_cases() {
    let valid_flag = |f: &str| matches!(f, "foo" | "bar" | "ssl" | "threads");

    // Cases where fast_dep_atom_ok must agree identically with oracle (EAPI 5-9):
    for (tok, is_built, expected) in [
        // Valid atoms:
        ("dev-libs/openssl", false, true),
        ("dev-libs/openssl:0", false, true),
        ("dev-libs/openssl:0/3", false, true),
        ("dev-libs/openssl:0=", false, true),
        ("dev-libs/openssl:=", false, true),
        ("dev-libs/openssl:*", false, true),
        ("dev-libs/openssl:0/3=", true, true),
        ("dev-libs/openssl:0/3=", false, false),
        ("=cat/pkg-1.0-r1", false, true),
        ("=cat/pkg-r-1", false, true),
        ("cat/pkg-r1", false, true),
        ("cat/pkg-3dfx", false, true),
        ("~cat/pkg-1.0", false, true),
        ("~cat/pkg-r1-1.0", false, true),
        ("!cat/pkg:*", false, true),
        ("!<cat/pkg-1.0:0/1=", true, true),
        ("!<cat/pkg-1.0:0/1=", false, false),
        (
            "!!>=cat/pkg-1.2.3b_alpha1_p2-r0[ssl(+),-static(-),foo?,!bar?,threads=,!foo=]",
            false,
            true,
        ),
        // Non-conditional USE deps do NOT need to be in valid_flag:
        ("cat/pkg[undeclared,-other(+),third(-)]", false, true),
        // Duplicate flag with identical default is allowed:
        ("cat/pkg[foo(+),foo(+)]", false, true),
        ("cat/pkg[foo(+),-foo(+)]", false, true),
        ("cat/pkg[foo,foo]", false, true),
        // Invalid USE deps (including old soundness bugs -foo?, -foo=, conflicting defaults):
        ("cat/pkg[-foo?]", false, false),
        ("cat/pkg[-foo=]", false, false),
        ("cat/pkg[-foo(+)?]", false, false),
        ("cat/pkg[-foo(-)=]", false, false),
        ("cat/pkg[!foo]", false, false),
        ("cat/pkg[!foo(+)]", false, false),
        ("cat/pkg[foo(+),foo]", false, false),
        ("cat/pkg[foo(+),foo(-)]", false, false),
        ("cat/pkg[foo(+),-foo]", false, false),
        ("cat/pkg[undeclared?]", false, false),
        ("cat/pkg[!undeclared?]", false, false),
        ("cat/pkg[undeclared=]", false, false),
        ("cat/pkg[!undeclared=]", false, false),
        ("cat/pkg[]", false, false),
        ("cat/pkg[foo,]", false, false),
        ("cat/pkg[foo][bar]", false, false),
        ("cat/pkg[foo", false, false),
        ("cat/pkgfoo]", false, false),
        // Invalid package names / CPV splits (including old bug cat/pkg-1.0-r1 & =cat/pkg-1.0-r1-2.0):
        ("cat/pkg-1.0", false, false),
        ("cat/pkg-1.0-r1", false, false),
        ("=cat/pkg-1.0-r1-2.0", false, false),
        ("=cat/pkg-1.0-1", false, false),
        ("=cat/pkg", false, false),
        ("~cat/pkg-1.0-r0", false, false),
        ("~cat/pkg-1.0-r1", false, false),
        // Glob edge cases (invalid):
        (">=cat/pkg-1.0*", false, false),
        ("cat/pkg*", false, false),
        ("=cat/pkg*", false, false),
        ("=cat/pkg-1.0**", false, false),
        // Repo atoms forbidden in ebuild *DEPEND:
        ("cat/pkg::gentoo", false, false),
        ("cat/pkg::gentoo", true, false),
        ("cat/pkg:0::gentoo", true, false),
        ("cat/pkg::", false, false),
        ("cat/pkg:::gentoo", false, false),
        // Slot edge cases:
        ("cat/pkg:0/*", false, false),
        ("cat/pkg:0/", false, false),
        ("cat/pkg:/1", false, false),
        ("cat/pkg:0/1/2", false, false),
        ("cat/pkg:0*", false, false),
        ("cat/pkg:==", false, false),
        ("cat/pkg:*=", false, false),
        ("cat/pkg:", false, false),
        ("cat/pkg:0:1", false, false),
        // Blockers / operators / illegal chars / non-ASCII:
        ("!!!cat/pkg", false, false),
        ("cat/pkg$", false, false),
        ("cat/pkg@1", false, false),
        ("cat/pkg/sub", false, false),
        ("cat\\pkg", false, false),
        ("cat/pkg\0", false, false),
        ("cat/pkg\u{00a0}", false, false),
        ("cat/pkgé", false, false),
    ] {
        assert_eq!(
            fast_dep_atom_ok(tok, is_built, &valid_flag),
            expected,
            "fast_dep_atom_ok({tok:?}, is_built={is_built})"
        );
        for &eapi in EAPI_5_TO_9 {
            assert_eq!(
                oracle_dep_atom_ok(tok, eapi, is_built, &valid_flag),
                expected,
                "oracle mismatch for {tok:?} EAPI {eapi}"
            );
        }
    }

    // Rare `=cat/pkg-1.0*` globs conservatively return false on fast path (fail-closed)
    // while the full AST parser accepts them:
    for glob_atom in ["=cat/pkg-1.0*", "=cat/pkg-1.0-r0*", "=cat/pkg-1.0*:0/1"] {
        assert!(!fast_dep_atom_ok(glob_atom, false, &valid_flag));
        assert!(oracle_dep_atom_ok(glob_atom, "8", false, &valid_flag));
    }

    // >32 distinct USE deps conservatively fall back to full AST (fail-closed):
    let many_flags: Vec<String> = (0..33).map(|i| format!("f{i}")).collect();
    let big_atom = format!("cat/pkg[{}]", many_flags.join(","));
    assert!(!fast_dep_atom_ok(&big_atom, false, &valid_flag));
    assert!(oracle_dep_atom_ok(&big_atom, "8", false, &valid_flag));

    // 40 identical flags still stay on fast path (1 distinct slot):
    let repeated = format!("cat/pkg[{}]", vec!["ssl"; 40].join(","));
    assert!(fast_dep_atom_ok(&repeated, false, &valid_flag));
    assert!(oracle_dep_atom_ok(&repeated, "8", false, &valid_flag));
}

#[test]
fn dep_expr_eapi_0_to_4_vs_5_to_9_gating() {
    let valid_flag = |f: &str| f == "foo";

    // These are valid in EAPI 5-9 (so fast_dep_expr_ok accepts them),
    // but rejected in earlier EAPIs (callers MUST gate fast_dep_expr_ok on eapi >= 5):
    let eapi_gated = [
        ("dev-libs/a:0", "0"),
        ("!!dev-libs/a", "1"),
        ("dev-libs/a[ssl]", "1"),
        ("dev-libs/a[ssl(+)]", "3"),
        ("dev-libs/a:0/1", "4"),
        ("dev-libs/a:=", "4"),
        ("dev-libs/a:*", "4"),
        ("foo? ( dev-libs/a:0= )", "4"),
    ];
    for (expr, old_eapi) in eapi_gated {
        assert!(fast_dep_expr_ok(expr, false, &valid_flag), "{expr}");
        assert!(
            !oracle_dep_expr_ok(expr, old_eapi, false, &valid_flag),
            "{expr} must fail in EAPI {old_eapi}"
        );
        for &eapi in EAPI_5_TO_9 {
            assert!(
                oracle_dep_expr_ok(expr, eapi, false, &valid_flag),
                "{expr} must pass in EAPI {eapi}"
            );
        }
    }
}

#[test]
fn version_fast_matches_version_from_str_exact() {
    let cases = [
        "",
        "0",
        "1",
        "1.0",
        "1.2.3b_alpha4_beta5_pre6_rc7_p8-r09",
        "1.0_p",
        "1.0_p0",
        "1.0-r0",
        "1.0-r",
        "1.0-1",
        "1.0-r1-r2",
        "1.0-R1",
        "a",
        "1.",
        ".1",
        "1..2",
        "1a2",
        "1ab",
        "1.a",
        "1_",
        "1_gamma",
        "1_p_",
        "1_prc",
        "1_pre1",
        "1.0*",
        "1.0\u{00a0}",
        "1.0é",
    ];
    for s in cases {
        assert_eq!(
            fast_pms_version_ok(s, false),
            s.parse::<Version>().is_ok(),
            "exact mismatch for version {s:?}"
        );
        assert!(!fast_pms_version_ok(s, true), "glob must be conservative");
    }

    // Seeded random version mutations: fast_pms_version_ok(s, false) MUST be
    // 100% identical to Version::from_str(s).is_ok()!
    let mut rng = Rng::new(0x5645_5253_494f_4e01);
    let frags = [
        "0", "1", "23", ".", "a", "z", "A", "_", "alpha", "beta", "pre", "rc", "p", "gamma", "-r",
        "-r0", "-r12", "-", "*", " ", "\0", "é",
    ];
    for _ in 0..3_000 {
        let len = rng.gen_range(8);
        let mut s = String::new();
        for _ in 0..len {
            s.push_str(rng.pick(&frags));
        }
        assert_eq!(
            fast_pms_version_ok(&s, false),
            s.parse::<Version>().is_ok(),
            "version differential mismatch on {s:?}"
        );
    }
}

fn gen_valid_version(rng: &mut Rng, allow_rev: bool) -> String {
    let mut v = format!("{}", rng.gen_range(20));
    for _ in 0..rng.gen_range(3) {
        v.push('.');
        v.push_str(&rng.gen_range(100).to_string());
    }
    if rng.gen_range(4) == 0 {
        v.push((b'a' + (rng.gen_range(26) as u8)) as char);
    }
    let suffixes = ["_alpha", "_beta", "_pre", "_rc", "_p"];
    for _ in 0..rng.gen_range(3) {
        v.push_str(rng.pick(&suffixes));
        if rng.gen_range(2) == 0 {
            v.push_str(&rng.gen_range(10).to_string());
        }
    }
    if allow_rev && rng.gen_range(3) == 0 {
        v.push_str("-r");
        v.push_str(&rng.gen_range(5).to_string());
    }
    v
}

fn gen_valid_dep_atom(rng: &mut Rng, is_built: bool, allow_glob: bool) -> String {
    let blockers = ["", "", "", "!", "!!"];
    let ops = ["", "", "<", "<=", "=", "~", ">=", ">"];
    let cats = ["dev-libs", "sys-apps", "app_misc", "x11-libs", "cat.sub+1"];
    let pkgs = ["openssl", "gtk+", "pkg-r1", "foo-3dfx", "bar_baz", "pkg-r"];
    let declared = ["foo", "bar", "ssl", "threads", "debug"];
    let all_flags = ["foo", "bar", "ssl", "threads", "debug", "undeclared"];

    let mut atom = String::new();
    atom.push_str(rng.pick(&blockers));
    let op = *rng.pick(&ops);
    atom.push_str(op);
    atom.push_str(rng.pick(&cats));
    atom.push('/');
    atom.push_str(rng.pick(&pkgs));
    if !op.is_empty() {
        atom.push('-');
        atom.push_str(&gen_valid_version(rng, op != "~"));
        if allow_glob && op == "=" && rng.gen_range(10) == 0 {
            atom.push('*');
        }
    }
    match rng.gen_range(7) {
        0 => atom.push_str(":0"),
        1 => atom.push_str(":0/3"),
        2 => atom.push_str(":="),
        3 => atom.push_str(":*"),
        4 => atom.push_str(":0="),
        5 if is_built => atom.push_str(":0/3="),
        _ => {}
    }
    if rng.gen_range(2) == 0 {
        let n = 1 + rng.gen_range(4);
        atom.push('[');
        // Use distinct flags so generated atoms never trip conflicting defaults.
        for i in 0..n {
            if i > 0 {
                atom.push(',');
            }
            let kind = rng.gen_range(6);
            let flag = if kind <= 1 {
                all_flags[i % all_flags.len()]
            } else {
                declared[i % declared.len()]
            };
            let def = match rng.gen_range(3) {
                0 => "(+)",
                1 => "(-)",
                _ => "",
            };
            match kind {
                0 => atom.push_str(&format!("{flag}{def}")),
                1 => atom.push_str(&format!("-{flag}{def}")),
                2 => atom.push_str(&format!("{flag}{def}?")),
                3 => atom.push_str(&format!("!{flag}{def}?")),
                4 => atom.push_str(&format!("{flag}{def}=")),
                _ => atom.push_str(&format!("!{flag}{def}=")),
            }
        }
        atom.push(']');
    }
    atom
}

fn mutate(rng: &mut Rng, base: &str) -> String {
    let mut s = base.to_owned();
    let inserts = [
        "(", ")", "||", "^^", "??", "->", "!", "!!", "?", "=", "*", ":", "::", "/", "-", "+", "_",
        ".", "[", "]", ",", "(+)", "(-)", "~", ">=", "$", "@", "\\", "\0", "\x0b", "\u{00a0}", "é",
        " ", " -r1", " foo? ", " bad? ",
    ];
    let ops = 1 + rng.gen_range(4);
    for _ in 0..ops {
        let op = rng.gen_range(4);
        let char_boundaries: Vec<usize> =
            s.char_indices().map(|(i, _)| i).chain([s.len()]).collect();
        match op {
            0 => {
                let pos = *rng.pick(&char_boundaries);
                s.insert_str(pos, rng.pick(&inserts));
            }
            1 if char_boundaries.len() > 1 => {
                let idx = rng.gen_range(char_boundaries.len() - 1);
                s.drain(char_boundaries[idx]..char_boundaries[idx + 1]);
            }
            2 if char_boundaries.len() > 1 => {
                let idx = rng.gen_range(char_boundaries.len() - 1);
                s.replace_range(
                    char_boundaries[idx]..char_boundaries[idx + 1],
                    rng.pick(&inserts),
                );
            }
            _ => {
                s.push_str(rng.pick(&inserts));
            }
        }
    }
    s
}

#[test]
fn differential_fuzz_dep_atoms_and_exprs_and_misc() {
    let mut rng = Rng::new(0xdead_beef_cafe_1234);
    let valid_flag = |f: &str| matches!(f, "foo" | "bar" | "ssl" | "threads" | "debug");

    // 1. Valid generated EAPI 5-9 atoms (without globs) MUST achieve 100% fast-path hit rate,
    //    and mutated atoms MUST satisfy fail-closed soundness.
    let mut valid_atoms = 0usize;
    let mut fast_atom_hits = 0usize;
    for i in 0..2_000 {
        let is_built = i % 2 == 0;
        let atom = gen_valid_dep_atom(&mut rng, is_built, false);
        assert!(
            oracle_dep_atom_ok(&atom, "8", is_built, &valid_flag),
            "generator produced invalid atom {atom:?}"
        );
        valid_atoms += 1;
        if fast_dep_atom_ok(&atom, is_built, &valid_flag) {
            fast_atom_hits += 1;
        }
        assert_dep_atom_sound(&atom, is_built, &valid_flag);

        let mutated = mutate(&mut rng, &atom);
        assert_dep_atom_sound(&mutated, false, &valid_flag);
        assert_dep_atom_sound(&mutated, true, &valid_flag);
    }
    assert_eq!(
        fast_atom_hits, valid_atoms,
        "expected 100% fast-path hit rate on non-glob valid atoms"
    );

    // 2. Generated valid dep expressions (including occasional globs) -> >= 90% hit rate,
    //    and mutated dep expressions -> 100% fail-closed soundness.
    let mut valid_exprs = 0usize;
    let mut fast_expr_hits = 0usize;
    for i in 0..1_000 {
        let is_built = i % 2 == 0;
        let a1 = gen_valid_dep_atom(&mut rng, is_built, true);
        let a2 = gen_valid_dep_atom(&mut rng, is_built, false);
        let a3 = gen_valid_dep_atom(&mut rng, is_built, false);
        let expr = match i % 5 {
            0 => format!("{a1} {a2}"),
            1 => format!("|| ( {a1} ( {a2} {a3} ) )"),
            2 => format!("foo? ( !bar? ( {a1} ) ) {a2}"),
            3 => format!("( {a1} ) || ( ssl? ( {a2} ) {a3} )"),
            _ => format!("debug? ( ) {a2} {a3}"),
        };
        assert!(
            oracle_dep_expr_ok(&expr, "8", is_built, &valid_flag),
            "{expr:?}"
        );
        valid_exprs += 1;
        if fast_dep_expr_ok(&expr, is_built, &valid_flag) {
            fast_expr_hits += 1;
        }
        assert_dep_expr_sound(&expr, is_built, &valid_flag);

        let mutated = mutate(&mut rng, &expr);
        assert_dep_expr_sound(&mutated, false, &valid_flag);
        assert_dep_expr_sound(&mutated, true, &valid_flag);
    }
    assert!(
        fast_expr_hits * 100 >= valid_exprs * 95,
        "fast_dep_expr_ok hit rate too low: {fast_expr_hits}/{valid_exprs}"
    );

    // 3. Generated valid and mutated LICENSE / RESTRICT / PROPERTIES expressions:
    let licenses = [
        "MIT",
        "GPL-2+",
        "Apache-2.0",
        "LGPL-2.1",
        "BSD_2",
        "public-domain",
    ];
    let restricts = [
        "mirror",
        "fetch",
        "test",
        "strip",
        "network-sandbox",
        "preserve-libs",
    ];
    let mut valid_misc = 0usize;
    let mut fast_misc_hits = 0usize;
    for i in 0..1_000 {
        let allow_any_of = i % 2 == 0;
        let pool = if allow_any_of { &licenses } else { &restricts };
        let t1 = *rng.pick(pool);
        let t2 = *rng.pick(pool);
        let expr = if allow_any_of && i % 4 == 0 {
            format!("foo? ( || ( {t1} {t2} ) )")
        } else if i % 3 == 0 {
            format!("!bar? ( ( {t1} ) {t2} )")
        } else {
            format!("{t1} {t2}")
        };
        assert!(
            oracle_misc_expr_ok(&expr, allow_any_of, &valid_flag),
            "{expr:?}"
        );
        valid_misc += 1;
        if fast_misc_expr_ok(&expr, allow_any_of, &valid_flag) {
            fast_misc_hits += 1;
        }
        assert_misc_expr_sound(&expr, allow_any_of, &valid_flag);

        let mutated = mutate(&mut rng, &expr);
        assert_misc_expr_sound(&mutated, true, &valid_flag);
        assert_misc_expr_sound(&mutated, false, &valid_flag);
    }
    assert_eq!(
        fast_misc_hits, valid_misc,
        "expected 100% fast-path hit rate on valid misc expressions"
    );
}

#[test]
fn src_uri_handcrafted_eapi_gating_and_differential_fuzz() {
    let valid_flag = |f: &str| matches!(f, "foo" | "bar" | "doc" | "minimal");

    for (raw, eapi_num, expected) in [
        ("", 8, true),
        ("   \t\n  ", 0, true),
        ("https://example.com/a.tar.gz", 0, true),
        ("mirror://gnu/gcc/gcc-14.2.0.tar.xz", 0, true),
        ("bare-file_1.0.tar.gz", 0, true),
        ("fetch+bare.tar.gz", 0, true),
        ("foo? ( https://example.com/a.tar.gz )", 0, true),
        ("!bar? ( ( bare.tar.gz ) )", 8, true),
        ("foo? ( )", 8, true),
        ("( )", 8, true),
        // `->` rename requires EAPI >= 2 and URI with `://`:
        ("https://example.com/v1.tar.gz -> foo-1.tar.gz", 1, false),
        ("https://example.com/v1.tar.gz -> foo-1.tar.gz", 2, true),
        ("https://example.com/download/ -> safe.tar.gz", 2, true),
        ("https://example.com/download? -> query.tar.gz", 8, true),
        ("bare.tar.gz -> renamed.tar.gz", 8, false),
        // `fetch+` / `mirror+` require EAPI >= 8:
        ("fetch+https://example.com/a.tar.gz", 7, false),
        ("mirror+https://example.com/a.tar.gz", 7, false),
        ("fetch+https://example.com/a.tar.gz", 8, true),
        ("mirror+http://example.com/a.tar.gz -> b.tar.gz", 8, true),
        ("fetch+https://example.com/a.tar.gz", 9, true),
        // Unsupported EAPI > 9:
        ("https://example.com/a.tar.gz", 10, false),
        // Syntax / operator / filename / scheme / flag errors:
        ("|| ( https://a/b.tar.gz )", 8, false),
        ("^^ ( https://a/b.tar.gz )", 8, false),
        ("?? ( https://a/b.tar.gz )", 8, false),
        ("-> foo.tar.gz", 8, false),
        ("https://a/b.tar.gz ->", 8, false),
        ("https://a/b.tar.gz -> sub/file.tar.gz", 8, false),
        ("https://a/b.tar.gz -> ..", 8, false),
        ("https://a/b.tar.gz -> .", 8, false),
        ("https://a/b.tar.gz -> (", 8, false),
        ("https://a/b.tar.gz -> foo?", 8, false),
        ("https://a/b.tar.gz -> a.tar.gz -> b.tar.gz", 8, false),
        ("https://example.com", 8, false),
        ("https://example.com/", 8, false),
        ("https://example.com/..", 8, false),
        ("123://example.com/a.tar.gz", 8, false),
        ("://example.com/a.tar.gz", 8, false),
        ("fetch+mirror+https://example.com/a.tar.gz", 8, false),
        ("mirror+fetch+https://example.com/a.tar.gz", 8, false),
        ("..", 8, false),
        ("sub/file.tar.gz", 8, false),
        ("sub\\file.tar.gz", 8, false),
        ("https://a/b\x07c.tar.gz", 8, false),
        ("undeclared? ( https://example.com/a.tar.gz )", 8, false),
        ("foo? https://example.com/a.tar.gz", 8, false),
        ("foo?", 8, false),
        ("( https://example.com/a.tar.gz", 8, false),
        ("https://example.com/a.tar.gz )", 8, false),
    ] {
        let eapi = eapi_num.to_string();
        assert_eq!(
            fast_src_uri_ok(raw, eapi_num, &valid_flag),
            expected,
            "fast_src_uri_ok({raw:?}, eapi={eapi_num})"
        );
        assert_eq!(
            oracle_src_uri_ok(raw, &eapi, &valid_flag),
            expected,
            "oracle mismatch for {raw:?} eapi={eapi_num}"
        );
    }

    // Non-ASCII conservatively returns false on fast path (fail-closed) while AST accepts UTF-8.
    let utf8_uri = "https://example.com/café.tar.gz";
    assert!(!fast_src_uri_ok(utf8_uri, 8, &valid_flag));
    assert!(oracle_src_uri_ok(utf8_uri, "8", &valid_flag));

    // Nesting depth matches MAX_NESTING_DEPTH exactly.
    let at_limit = format!(
        "{}https://example.com/a.tar.gz{}",
        "foo? ( ".repeat(MAX_NESTING_DEPTH),
        " )".repeat(MAX_NESTING_DEPTH)
    );
    let over_limit = format!(
        "{}https://example.com/a.tar.gz{}",
        "foo? ( ".repeat(MAX_NESTING_DEPTH + 1),
        " )".repeat(MAX_NESTING_DEPTH + 1)
    );
    assert!(fast_src_uri_ok(&at_limit, 8, &valid_flag));
    assert!(oracle_src_uri_ok(&at_limit, "8", &valid_flag));
    assert!(!fast_src_uri_ok(&over_limit, 8, &valid_flag));
    assert!(!oracle_src_uri_ok(&over_limit, "8", &valid_flag));

    // Seeded differential fuzz over generated valid and mutated SRC_URI strings across EAPI 0-9.
    let mut rng = Rng::new(0x5352_4355_5249_0001);
    let entries = [
        "https://example.com/pkg-1.0.tar.gz",
        "mirror://gnu/foo/foo-2.tar.xz",
        "https://example.com/dl/ -> renamed-1.0.tar.gz",
        "https://example.com/get? -> query-1.0.tar.gz",
        "fetch+https://example.com/manual.pdf -> manual-1.pdf",
        "mirror+http://example.com/data.bin",
        "bare_distfile-1.0.tar.bz2",
    ];
    let mut valid_count = 0usize;
    let mut fast_hits = 0usize;
    for i in 0..1_500 {
        let eapi_num = (i % 10) as u32;
        let eapi = eapi_num.to_string();
        let e1 = *rng.pick(&entries);
        let e2 = *rng.pick(&entries);
        let expr = match i % 4 {
            0 => format!("{e1} {e2}"),
            1 => format!("foo? ( {e1} !bar? ( {e2} ) )"),
            2 => format!("( {e1} ) doc? ( {e2} )"),
            _ => format!("!minimal? ( ) {e1}"),
        };
        let oracle = oracle_src_uri_ok(&expr, &eapi, &valid_flag);
        let fast = fast_src_uri_ok(&expr, eapi_num, &valid_flag);
        assert_eq!(
            fast, oracle,
            "exact ASCII mismatch for eapi={eapi_num} expr={expr:?}"
        );
        if oracle {
            valid_count += 1;
            if fast {
                fast_hits += 1;
            }
        }
        let mutated = mutate(&mut rng, &expr);
        for check_eapi in [0, 1, 2, 7, 8, 9, 10] {
            assert_src_uri_sound(&mutated, check_eapi, &valid_flag);
        }
    }
    assert!(valid_count > 0);
    assert_eq!(
        fast_hits, valid_count,
        "expected 100% fast-path hit rate on valid ASCII SRC_URI expressions"
    );
}
