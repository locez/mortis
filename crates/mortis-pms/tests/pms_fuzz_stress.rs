//! Phase 1/2 deterministic PRNG byte-mutation, structured extreme-corpus,
//! deep-nesting stack safety, algorithmic complexity, and EAPI 5-9 corner-syntax
//! probe & stress suite for `mortis-pms`.
//!
//! Pure Rust, zero external dependencies, deterministic seeds.

use std::cmp::Ordering;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::process::Command;
use std::time::{Duration, Instant};

use mortis_pms::{
    AcceptKeyword, Cpn, Cpv, DepAtom, DepExpr, IuseEntry, Keyword, PackagePattern, RequiredUseExpr,
    Slot, SlotDep, SrcUriEntry, UseDep, Version, glob_match, parse_accept_keywords, parse_dep_expr,
    parse_ebuild_keywords, parse_iuse, parse_keywords, parse_license, parse_required_use,
    parse_restrict_or_properties, parse_src_uri,
};

/// Deterministic SplitMix64 PRNG (zero external dependencies).
#[derive(Clone)]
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
        if upper == 0 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.gen_range(items.len())]
    }
}

fn hash_of<T: Hash>(v: &T) -> u64 {
    let mut h = DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

const SEED_CORPUS: &[&str] = &[
    "",
    " ",
    "dev-libs/openssl",
    "dev-libs/openssl-3.4.0-r1",
    "1.2.3b_alpha4_beta5_pre6_rc7_p8-r09",
    "0",
    "00",
    "0.0",
    "00.00",
    "1.0-r0",
    "1.00",
    "01.0",
    "1.0_p",
    "1.0_p0",
    "0/75.1",
    "0/75=",
    ":=",
    ":*",
    ":0=",
    ":0/1=",
    ">=dev-libs/openssl-3.0.0:0/3=::gentoo[ssl(+),-static-libs(-),abi_x86_64?,!minimal?,threads=,!foo=]",
    "=dev-lang/python-3.13*",
    "=dev-lang/python-3.13-r0*",
    "~app-foo/bar-1.0",
    "~app-foo/bar-1.0-r1",
    "!app-misc/foo:*",
    "!!<sys-libs/glibc-2.34:2.2/2.2=[crypt(+)]",
    "=dev-qt/*-6.8*::gentoo",
    "=dev-qt/qt-*-6.8*",
    "=dev-lang/python-*3.13*",
    "*/*::overlay",
    "|| ( ( dev-libs/a[x=] dev-libs/b:= ) dev-libs/c[-y(+)] ) foo? ( !bar? ( !!<sys-libs/glibc-2.34 ) )",
    "^^ ( python_single_target_3_12 python_single_target_3_13 ) ?? ( a b ) foo? ( || ( c !d ) )",
    "|| ( ) ^^ ( ) ?? ( ) ( ) foo? ( )",
    "fetch+https://example.com/a.tar.gz -> b.tar.gz",
    "mirror+https://example.com/a? -> b.tar.gz",
    "fetch+mirror+https://example.com/a.tar.gz",
    "://foo/bar",
    "GPL-2+ || ( MIT Apache-2.0 ) extra? ( LGPL-2.1 )",
    "mirror !test? ( test ) ( network-sandbox preserve-libs )",
    "-* amd64 ~arm64 -sparc -~amd64 * ~* ** -~* -**",
    "+ssl -debug wayland python_targets_python3_13 foo@bar",
];

#[rustfmt::skip]
const INTERESTING_TOKENS: &[&str] = &[
    "(", ")", "||", "^^", "??", "->", "!", "!!", "?", "=", "*", "**", ":", "::", "/", "-", "+",
    "_", ".", "[", "]", ",", "(+)", "(-)", "~", ">=", "<=", ">", "<", "0", "00", "9", "r0", "r1",
    "r999999999999999999999999999999999", "_alpha", "_beta", "_pre", "_rc", "_p", "fetch+",
    "mirror+", "://", "https://", "foo?", "!foo?", "cat/pkg", "cat/pkg-1.0", "\0", "\x0b", "\x0c",
    "\x1b", "\x7f", "\u{00a0}", "\u{2003}", "\u{1f600}", "é", "中",
];

fn mutate_string(rng: &mut Rng, base: &str) -> String {
    let mut bytes = base.as_bytes().to_vec();
    let ops = 1 + rng.gen_range(5);
    for _ in 0..ops {
        match rng.gen_range(7) {
            0 => {
                // Flip a random byte or set to interesting ASCII/control/high byte.
                if !bytes.is_empty() {
                    let idx = rng.gen_range(bytes.len());
                    bytes[idx] = match rng.gen_range(4) {
                        0 => rng.next_u64() as u8,
                        1 => *rng.pick(b"!?:/*-+=<>~[](),.^@_ \t\n\r\x00\x0b\x0c\x1b\x7f"),
                        2 => b'0' + (rng.gen_range(10) as u8),
                        _ => bytes[idx].wrapping_add(1),
                    };
                }
            }
            1 => {
                // Insert interesting token.
                let tok = rng.pick(INTERESTING_TOKENS).as_bytes();
                let pos = rng.gen_range(bytes.len() + 1);
                if bytes.len() + tok.len() <= 512 {
                    bytes.splice(pos..pos, tok.iter().copied());
                }
            }
            2 => {
                // Delete slice.
                if !bytes.is_empty() {
                    let a = rng.gen_range(bytes.len());
                    let b = a + 1 + rng.gen_range((bytes.len() - a).min(16));
                    bytes.drain(a..b.min(bytes.len()));
                }
            }
            3 => {
                // Duplicate slice.
                if !bytes.is_empty() && bytes.len() < 256 {
                    let a = rng.gen_range(bytes.len());
                    let b = (a + 1 + rng.gen_range(16)).min(bytes.len());
                    let chunk = bytes[a..b].to_vec();
                    let pos = rng.gen_range(bytes.len() + 1);
                    bytes.splice(pos..pos, chunk);
                }
            }
            4 => {
                // Splice with another corpus entry.
                let other = rng.pick(SEED_CORPUS).as_bytes();
                if bytes.len() + other.len() <= 512 {
                    let pos = rng.gen_range(bytes.len() + 1);
                    let take = rng.gen_range(other.len().min(32) + 1);
                    bytes.splice(pos..pos, other[..take].iter().copied());
                }
            }
            5 => {
                // Truncate at random point.
                let n = rng.gen_range(bytes.len() + 1);
                bytes.truncate(n);
            }
            _ => {
                // Insert valid UTF-8 multibyte character or control byte.
                let ch = *rng.pick(&["\0", "\x01", "\x0b", "\x1b", "\u{00a0}", "ß", "λ", "🦀"]);
                let pos = rng.gen_range(bytes.len() + 1);
                if bytes.len() + ch.len() <= 512 {
                    bytes.splice(pos..pos, ch.as_bytes().iter().copied());
                }
            }
        }
    }
    String::from_utf8(bytes).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

fn check_roundtrip<T>(raw: &str, v: &T)
where
    T: std::str::FromStr + std::fmt::Display + std::fmt::Debug + PartialEq + Hash,
    T::Err: std::fmt::Display,
{
    let rendered = v.to_string();
    let rt: T = rendered
        .parse()
        .unwrap_or_else(|e| panic!("roundtrip failed for {raw:?} -> {rendered:?}: {e}"));
    assert_eq!(v, &rt, "roundtrip mismatch for {raw:?} -> {rendered:?}");
    assert_eq!(hash_of(v), hash_of(&rt));
}

fn exercise_all_parsers(s: &str, sample_cpv: &Cpv, sample_slot: &Slot) -> usize {
    let mut accepted = 0usize;

    if let Ok(v) = s.parse::<Cpn>() {
        accepted += 1;
        check_roundtrip(s, &v);
    }
    if let Ok(v) = s.parse::<Cpv>() {
        accepted += 1;
        let _ = (v.cp(), v.cpn(), v.pf());
        check_roundtrip(s, &v);
    }
    if let Ok(v) = s.parse::<Version>() {
        accepted += 1;
        let _ = (v.as_str(), v.revision(), v.without_revision());
        assert_eq!(v.cmp(&v), Ordering::Equal);
        assert_eq!(v.cmp_without_revision(&v), Ordering::Equal);
        assert!(v.matches_tilde(&v), "tilde not reflexive for {s:?}");
        assert!(v.matches_glob(&v), "glob not reflexive for {s:?}");
        check_roundtrip(s, &v);
    }
    if let Ok(v) = s.parse::<Slot>() {
        accepted += 1;
        let _ = v.effective_subslot();
        assert!(v.same_effective(&v));
        check_roundtrip(s, &v);
    }
    if let Ok(v) = s.parse::<SlotDep>() {
        accepted += 1;
        let _ = (
            v.slot(),
            v.subslot(),
            v.is_slot_operator_equal(),
            v.is_built_slot_operator(),
            v.matches(sample_slot),
        );
        check_roundtrip(s, &v);
    }
    if let Ok(v) = s.parse::<UseDep>() {
        accepted += 1;
        let _ = v.is_conditional();
        for p in [false, true] {
            let _ = v.required_state(p);
            for ti in [false, true] {
                for te in [false, true] {
                    let _ = v.matches_target(p, ti, te);
                }
            }
        }
        check_roundtrip(s, &v);
    }
    if let Ok(v) = s.parse::<DepAtom>() {
        accepted += 1;
        let _ = (
            v.blocker.is_blocker(),
            v.matches_cpv(sample_cpv),
            v.matches_slot(sample_slot),
            v.matches_repo(Some("gentoo")),
            v.matches_pkg(sample_cpv, Some(sample_slot), Some("gentoo")),
            v.matches_pkg(sample_cpv, None, None),
        );
        for eapi in ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"] {
            let _ = v.validate_eapi(eapi);
        }
        check_roundtrip(s, &v);
    }
    if let Ok(v) = s.parse::<Keyword>() {
        accepted += 1;
        let _ = v.is_valid_ebuild_keyword();
        check_roundtrip(s, &v);
    }
    accepted += usize::from(parse_keywords(s).is_ok());
    accepted += usize::from(parse_ebuild_keywords(s).is_ok());
    if let Ok(v) = s.parse::<AcceptKeyword>() {
        accepted += 1;
        check_roundtrip(s, &v);
    }
    accepted += usize::from(parse_accept_keywords(s).is_ok());
    if let Ok(v) = s.parse::<IuseEntry>() {
        accepted += 1;
        for eapi in ["0", "1", "8", "9"] {
            let _ = v.validate_eapi(eapi);
        }
        check_roundtrip(s, &v);
    }
    accepted += usize::from(parse_iuse(s).is_ok());
    if let Ok(v) = s.parse::<PackagePattern>() {
        accepted += 1;
        let _ = (
            v.cpn(),
            v.matches_pkg(sample_cpv, Some(sample_slot), Some("gentoo")),
            v.matches_pkg(sample_cpv, None, None),
        );
        check_roundtrip(s, &v);
    }
    if let Ok(expr) = parse_dep_expr(s) {
        accepted += 1;
        for eapi in ["0", "4", "5", "8", "9"] {
            let _ = expr.validate_eapi(eapi);
        }
    }
    if let Ok(expr) = parse_src_uri(s) {
        accepted += 1;
        for eapi in ["0", "2", "7", "8", "9"] {
            let _ = expr.validate_eapi(eapi);
        }
        fn check_entries(e: &DepExpr<SrcUriEntry>) {
            match e {
                DepExpr::Item(entry) => {
                    let _ = (
                        entry.filename(),
                        entry.to_string(),
                        entry.validate_eapi("8"),
                    );
                }
                DepExpr::AllOf(v) | DepExpr::AnyOf(v) | DepExpr::UseCond { body: v, .. } => {
                    v.iter().for_each(check_entries);
                }
            }
        }
        check_entries(&expr);
    }
    accepted += usize::from(parse_license(s).is_ok());
    accepted += usize::from(parse_restrict_or_properties(s).is_ok());
    if let Ok(expr) = parse_required_use(s) {
        accepted += 1;
        for eapi in ["0", "3", "4", "5", "6", "7", "8", "9"] {
            let _ = expr.validate_eapi(eapi);
        }
        for empty_true in [false, true] {
            let _ = expr.evaluate(empty_true, &mut |f| f.len().is_multiple_of(2));
            let _ = expr.evaluate(empty_true, &mut |_| false);
            let _ = expr.evaluate(empty_true, &mut |_| true);
        }
    }

    let _ = glob_match(s, "dev-libs/openssl");
    let _ = glob_match("dev-*", s);
    accepted
}

#[test]
fn deterministic_prng_byte_mutation_all_entrypoints() {
    let start = Instant::now();
    let mut rng = Rng::new(0x504d_535f_4655_5a5a);
    let sample_cpv: Cpv = "dev-libs/openssl-3.4.0-r1".parse().unwrap();
    let sample_slot: Slot = "0/3".parse().unwrap();

    let mut total_cases = 0usize;
    let mut total_accepted = 0usize;

    // 1. Direct seed corpus.
    for &seed in SEED_CORPUS {
        total_cases += 1;
        total_accepted += exercise_all_parsers(seed, &sample_cpv, &sample_slot);
    }

    // 2. 10,000 deterministic PRNG byte/token mutations.
    for i in 0..10_000usize {
        let base = *rng.pick(SEED_CORPUS);
        let mutated = mutate_string(&mut rng, base);
        total_cases += 1;
        let acc = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            exercise_all_parsers(&mutated, &sample_cpv, &sample_slot)
        }))
        .unwrap_or_else(|_| panic!("PANIC on mutation #{i} input={mutated:?}"));
        total_accepted += acc;
    }

    // 3. 2,000 pure random UTF-8 / control / punctuation strings.
    for i in 0..2_000usize {
        let len = rng.gen_range(96);
        let mut s = String::with_capacity(len);
        for _ in 0..len {
            let tok = *rng.pick(INTERESTING_TOKENS);
            s.push_str(tok);
            if s.len() >= len {
                break;
            }
        }
        total_cases += 1;
        let acc = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            exercise_all_parsers(&s, &sample_cpv, &sample_slot)
        }))
        .unwrap_or_else(|_| panic!("PANIC on random token string #{i} input={s:?}"));
        total_accepted += acc;
    }

    let elapsed = start.elapsed();
    eprintln!(
        "[pms_fuzz] byte_mutation: cases={total_cases} accepted_parses={total_accepted} elapsed={elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(10),
        "byte mutation sweep too slow: {elapsed:?}"
    );
}

#[test]
fn extreme_version_ordering_hash_and_matching_stress() {
    let start = Instant::now();
    let big_9 = "9".repeat(20_000);
    let big_8 = format!("{}8", "9".repeat(19_999));
    let big_0 = "0".repeat(20_000);
    let many_dots = vec!["1"; 5_000].join(".");
    let many_suffixes = format!("1.0{}", "_alpha1_beta2_pre3_rc4_p5".repeat(500));

    #[rustfmt::skip]
    let raw_versions = vec![
        "0".to_owned(), "00".to_owned(), big_0.clone(), "0.0".to_owned(), "00.00".to_owned(),
        "0.000".to_owned(), format!("{big_0}.0"), "0.01".to_owned(), "0.010".to_owned(),
        "0.1".to_owned(), "1".to_owned(), "01".to_owned(), format!("{big_0}1"), "1.0".to_owned(),
        "1.00".to_owned(), "1.0-r0".to_owned(), "1.0-r00".to_owned(), format!("1.0-r{big_0}"),
        "1.0-r1".to_owned(), "1.0-r01".to_owned(), format!("1.0-r{big_8}"), format!("1.0-r{big_9}"),
        "1.0_alpha".to_owned(), "1.0_alpha0".to_owned(), "1.0_alpha00".to_owned(),
        format!("1.0_alpha{big_9}"), "1.0_beta".to_owned(), "1.0_pre".to_owned(),
        "1.0_rc".to_owned(), "1.0_p".to_owned(), "1.0_p0".to_owned(), "1.0_p00".to_owned(),
        format!("1.0_p{big_9}"), "1.0_p_alpha".to_owned(), "1.0_alpha_p".to_owned(),
        "1.0_p_p".to_owned(), "1.0a".to_owned(), "1.0z".to_owned(), "1.0.0".to_owned(),
        "1.01".to_owned(), "1.010".to_owned(), "1.0001".to_owned(), "1.001".to_owned(),
        "1.1".to_owned(), "1.10".to_owned(), format!("1.{big_8}"), format!("1.{big_9}"),
        format!("1.0{big_9}"), big_8.clone(), big_9.clone(), many_dots, many_suffixes,
    ];

    let mut versions: Vec<Version> = raw_versions
        .iter()
        .map(|s| {
            s.parse::<Version>()
                .unwrap_or_else(|e| panic!("failed to parse extreme version len={}: {e}", s.len()))
        })
        .collect();

    // Verify Eq/Ord/Hash total-order axioms across all pairs.
    versions.sort();
    for (i, a) in versions.iter().enumerate() {
        assert_eq!(a.cmp(a), Ordering::Equal);
        assert!(a.matches_tilde(a));
        assert!(a.matches_glob(a));
        for (j, b) in versions.iter().enumerate() {
            let ab = a.cmp(b);
            let ba = b.cmp(a);
            assert_eq!(ab, ba.reverse(), "antisymmetry failed at ({i},{j})");
            assert_eq!(
                ab == Ordering::Equal,
                a == b,
                "Eq/Ord mismatch at ({i},{j})"
            );
            if i <= j {
                assert!(
                    ab != Ordering::Greater,
                    "transitivity/sort violated at ({i},{j})"
                );
            }
            if ab == Ordering::Equal {
                assert_eq!(
                    hash_of(a),
                    hash_of(b),
                    "Hash/Eq mismatch between len={} and len={}",
                    a.as_str().len(),
                    b.as_str().len()
                );
            }
            let _ = a.matches_tilde(b);
            let _ = a.matches_glob(b);
        }
    }

    // Super-long CPV and DepAtom parse & compare without integer overflow.
    let huge_cpv_str = format!("cat/pkg-{big_9}-r{big_9}");
    let huge_cpv: Cpv = huge_cpv_str.parse().unwrap();
    let huge_atom: DepAtom = format!(">={huge_cpv_str}").parse().unwrap();
    assert!(huge_atom.matches_cpv(&huge_cpv));

    let elapsed = start.elapsed();
    eprintln!(
        "[pms_fuzz] extreme_versions: count={} pairs={} elapsed={elapsed:?}",
        versions.len(),
        versions.len() * versions.len()
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "extreme version stress too slow: {elapsed:?}"
    );
}

#[test]
fn structured_grammar_expression_and_eapi_fuzzer() {
    let start = Instant::now();
    let mut rng = Rng::new(0x4541_5049_5f35_3939);

    fn gen_dep(rng: &mut Rng, depth: usize, out: &mut String) {
        let n = 1 + rng.gen_range(3);
        for _ in 0..n {
            if depth < 5 && rng.gen_range(3) == 0 {
                match rng.gen_range(4) {
                    0 => out.push_str(" ( "),
                    1 => out.push_str(" || ( "),
                    2 => out.push_str(" foo? ( "),
                    _ => out.push_str(" !bar? ( "),
                }
                if rng.gen_range(5) != 0 {
                    gen_dep(rng, depth + 1, out);
                }
                out.push_str(" ) ");
            } else {
                let atom = *rng.pick(&[
                    "dev-libs/a",
                    ">=dev-libs/a-1.0:0/1=[ssl(+),-debug(-)]",
                    "=dev-lang/python-3.13*:=[sqlite?]",
                    "~app-foo/bar-1.0",
                    "!cat/blk:*",
                    "!!<cat/blk-2.0:0",
                    "cat/pkg:0=",
                    "cat/pkg:=",
                    "cat/pkg:*",
                    "cat/pkg::gentoo",
                    "cat/pkg[a?,!b?,c=,!d=]",
                ]);
                out.push(' ');
                out.push_str(atom);
            }
        }
    }

    fn gen_ru(rng: &mut Rng, depth: usize, out: &mut String) {
        let n = 1 + rng.gen_range(3);
        for _ in 0..n {
            if depth < 5 && rng.gen_range(2) == 0 {
                let op = *rng.pick(&["(", "|| (", "^^ (", "?? (", "a? (", "!b? ("]);
                out.push(' ');
                out.push_str(op);
                if rng.gen_range(5) != 0 {
                    gen_ru(rng, depth + 1, out);
                }
                out.push_str(" ) ");
            } else {
                let tok = *rng.pick(&["a", "!a", "b", "!b", "c", "!c", "d", "!d"]);
                out.push(' ');
                out.push_str(tok);
            }
        }
    }

    for _ in 0..2_000 {
        let mut dep = String::new();
        gen_dep(&mut rng, 0, &mut dep);
        let parsed =
            parse_dep_expr(&dep).unwrap_or_else(|e| panic!("gen_dep failed: {dep:?}: {e}"));
        for eapi in ["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"] {
            let _ = parsed.validate_eapi(eapi);
        }

        let mut ru = String::new();
        gen_ru(&mut rng, 0, &mut ru);
        let parsed_ru =
            parse_required_use(&ru).unwrap_or_else(|e| panic!("gen_ru failed: {ru:?}: {e}"));
        for eapi in ["0", "3", "4", "5", "6", "7", "8", "9"] {
            let _ = parsed_ru.validate_eapi(eapi);
        }
        let mask = rng.next_u64();
        for empty_true in [false, true] {
            let _ = parsed_ru.evaluate(empty_true, &mut |f| match f {
                "a" => (mask & 1) != 0,
                "b" => (mask & 2) != 0,
                "c" => (mask & 4) != 0,
                _ => (mask & 8) != 0,
            });
        }
    }

    let elapsed = start.elapsed();
    eprintln!("[pms_fuzz] structured_grammar: 2000 dep + 2000 ru elapsed={elapsed:?}");
    assert!(
        elapsed < Duration::from_secs(5),
        "structured grammar fuzz too slow: {elapsed:?}"
    );
}

#[test]
fn large_input_linear_time_boundaries() {
    let start = Instant::now();

    // 50,000 flat atoms in DEPEND.
    let flat_dep = "dev-libs/a ".repeat(20_000);
    let t0 = Instant::now();
    let dep = parse_dep_expr(&flat_dep).unwrap();
    assert!(dep.validate_eapi("8").is_ok());
    let dt_dep = t0.elapsed();

    // 50,000 unclosed '(' should hit MAX_NESTING_DEPTH immediately without stack overflow.
    let deep_unclosed = "( ".repeat(50_000);
    let t1 = Instant::now();
    assert!(parse_dep_expr(&deep_unclosed).is_err());
    assert!(parse_required_use(&deep_unclosed).is_err());
    assert!(parse_src_uri(&deep_unclosed).is_err());
    assert!(parse_license(&deep_unclosed).is_err());
    assert!(parse_restrict_or_properties(&deep_unclosed).is_err());
    let dt_unclosed = t1.elapsed();

    // 5,000 USE deps inside a single DepAtom `[f0,f1,...]`.
    let many_use = format!(
        "dev-libs/a[{}]",
        (0..5_000)
            .map(|i| format!("f{i}(+)"))
            .collect::<Vec<_>>()
            .join(",")
    );
    let t2 = Instant::now();
    let atom: DepAtom = many_use.parse().unwrap();
    assert_eq!(atom.use_deps.len(), 5_000);
    assert!(atom.validate_eapi("8").is_ok());
    let dt_use = t2.elapsed();

    eprintln!(
        "[pms_fuzz] large_inputs: flat_dep={dt_dep:?} deep_unclosed={dt_unclosed:?} many_use={dt_use:?} total={:?}",
        start.elapsed()
    );
    assert!(start.elapsed() < Duration::from_secs(5));
}

/// Probe 1: Verify `glob_match` runs in linear `O(N+M)` time on both trailing-chunk
/// (`*a...ab`) and interior-chunk (`*a...ab*`, `*a...ab*a...ab*`) worst cases, and matches
/// a reference DP matcher across random short inputs.
#[test]
fn probe_glob_match_quadratic_blowup() {
    let mut times = Vec::new();
    for &n in &[2_000usize, 4_000, 8_000, 16_000, 32_000] {
        let pat_tail = format!("*{}b", "a".repeat(n / 2));
        let pat_mid = format!("*{}b*", "a".repeat(n / 2));
        let pat_two = format!("*{}b*{}b*", "a".repeat(n / 4), "a".repeat(n / 4));
        let txt = "a".repeat(n);
        let t0 = Instant::now();
        assert!(!glob_match(&pat_tail, &txt));
        assert!(!glob_match(&pat_mid, &txt));
        assert!(!glob_match(&pat_two, &txt));
        times.push((n, t0.elapsed()));
    }
    eprintln!("[probe_glob_match] timings: {times:?}");

    // Also test via PackagePattern::matches_pkg (category wildcard).
    let n = 16_000usize;
    let pat_str = format!("*{}b/*", "a".repeat(n / 2));
    let cpv_str = format!("{}/pkg-1.0", "a".repeat(n));
    let pat: PackagePattern = pat_str.parse().unwrap();
    let cpv: Cpv = cpv_str.parse().unwrap();
    let t0 = Instant::now();
    assert!(!pat.matches_pkg(&cpv, None, None));
    let dt_pkg = t0.elapsed();
    eprintln!("[probe_glob_match] PackagePattern::matches_pkg(n={n}) elapsed={dt_pkg:?}");

    // Reference DP equivalence across 1,000 random short (pattern, text) pairs.
    fn dp_glob(pat: &[u8], txt: &[u8]) -> bool {
        let mut dp = vec![false; txt.len() + 1];
        dp[0] = true;
        for &p in pat {
            if p == b'*' {
                for i in 1..=txt.len() {
                    dp[i] |= dp[i - 1];
                }
            } else {
                for i in (1..=txt.len()).rev() {
                    dp[i] = dp[i - 1] && p == txt[i - 1];
                }
                dp[0] = false;
            }
        }
        dp[txt.len()]
    }
    let mut rng = Rng::new(0x676c_6f62_5f64_7031);
    for _ in 0..1_000 {
        let plen = rng.gen_range(12);
        let tlen = rng.gen_range(16);
        let p: String = (0..plen).map(|_| *rng.pick(&['a', 'b', '*'])).collect();
        let t: String = (0..tlen).map(|_| *rng.pick(&['a', 'b'])).collect();
        assert_eq!(
            glob_match(&p, &t),
            dp_glob(p.as_bytes(), t.as_bytes()),
            "glob_match mismatch on pat={p:?} txt={t:?}"
        );
    }

    let t32 = times.last().unwrap().1;
    assert!(
        t32 < Duration::from_millis(15),
        "BUG TRIGGERED: glob_match exhibits quadratic O(N*M) blowup: {times:?}"
    );
}

/// Probe 2: `PackagePattern::from_str` misparses `=cat/pkg-*-ver*` as `version_substring`.
#[test]
fn probe_package_pattern_eqglob_with_hyphen_star_pkg() {
    for (pat_raw, should_match, should_not_match) in [
        (
            "=dev-qt/qt-*-6.8*",
            "dev-qt/qt-base-6.8.1",
            "dev-qt/qt-base-6.80.0",
        ),
        (
            "=dev-qt/qt-*base-6.8*",
            "dev-qt/qt-foo-base-6.8.1",
            "dev-qt/qt-foo-base-6.7.0",
        ),
        (
            "=kde-frameworks/k-*-6.5.0*",
            "kde-frameworks/k-core-6.5.0-r1",
            "kde-frameworks/k-core-6.5.1",
        ),
        ("=cat/*-*-1.0*", "cat/a-b-1.0.2", "cat/a-b-1.00.0"),
        // Non-regression: `=cat/pkg-*needle*` version substring patterns still work.
        (
            "=dev-lang/python-*3.13*",
            "dev-lang/python-3.13.2-r1",
            "dev-lang/python-3.12.9",
        ),
        (
            "=dev-lang/python-*3.13-r1*",
            "dev-lang/python-3.13-r1",
            "dev-lang/python-3.13-r2",
        ),
        (
            "=dev-lang/python-*-*3.13*",
            "dev-lang/python-exec-3.13.2",
            "dev-lang/python-exec-3.12.9",
        ),
    ] {
        let pat: PackagePattern = pat_raw.parse().unwrap();
        let cpv_yes: Cpv = should_match.parse().unwrap();
        let cpv_no: Cpv = should_not_match.parse().unwrap();
        assert_eq!(pat.to_string(), pat_raw);
        assert!(
            pat.matches_pkg(&cpv_yes, None, None),
            "BUG TRIGGERED: {pat_raw:?} parsed as {pat:?} failed to match {should_match:?}"
        );
        assert!(
            !pat.matches_pkg(&cpv_no, None, None),
            "{pat_raw:?} falsely matched {should_not_match:?}"
        );
    }
    assert!("=dev-lang/python-*-foo*".parse::<PackagePattern>().is_err());
}

/// Probe 3: `parse_eapi_version` accepts leading-zero and Unicode-whitespace EAPIs.
#[test]
fn probe_eapi_validation_leading_zero_and_unicode_ws() {
    let atom: DepAtom = "dev-libs/foo".parse().unwrap();
    let bad_eapis = [
        "00",
        "01",
        "08",
        "09",
        "0000000000000000000000000008",
        "\u{00a0}8",
        "\u{2003}8\u{2003}",
    ];
    let mut falsely_accepted = Vec::new();
    for eapi in bad_eapis {
        if atom.validate_eapi(eapi).is_ok() {
            falsely_accepted.push(eapi);
        }
    }
    eprintln!("[probe_eapi] falsely accepted EAPIs: {falsely_accepted:?}");
    assert!(
        falsely_accepted.is_empty(),
        "BUG TRIGGERED: parse_eapi_version accepted non-canonical EAPIs: {falsely_accepted:?}"
    );
}

/// Probe 4: `parse_src_uri` accepts empty/invalid URI schemes, stacked `fetch+mirror+`,
/// and ASCII control bytes (including `\x0b` vertical tab and `\x1b` ESC).
#[test]
fn probe_src_uri_scheme_restrict_and_control_bytes() {
    let invalid_src_uris = [
        "://foo/bar.tar.gz",
        "fetch+://foo/bar.tar.gz",
        ":// -> safe.tar.gz",
        "../evil://host/a.tar.gz",
        "fetch+foo/bar://host/a.tar.gz",
        "123://host/a.tar.gz",
        "fetch+mirror+https://example.com/a.tar.gz",
        "mirror+fetch+https://example.com/a.tar.gz",
        "fetch+fetch+https://example.com/a.tar.gz",
        "https://example.com/a.tar.gz -> \x1b[31mevil.tar.gz",
        "https://example.com/a\x0b/b.tar.gz",
        "bare\x0bname.tar.gz",
        "bare\x7fname.tar.gz",
        "https://example.com/a\x01b.tar.gz -> safe.tar.gz",
    ];
    let mut falsely_accepted = Vec::new();
    for s in invalid_src_uris {
        if let Ok(parsed) = parse_src_uri(s) {
            falsely_accepted.push((s, parsed));
        }
    }
    eprintln!(
        "[probe_src_uri] falsely accepted count={}: {:?}",
        falsely_accepted.len(),
        falsely_accepted.iter().map(|(s, _)| *s).collect::<Vec<_>>()
    );
    assert!(
        falsely_accepted.is_empty(),
        "BUG TRIGGERED: parse_src_uri accepted invalid URIs/control bytes: {:?}",
        falsely_accepted.iter().map(|(s, _)| *s).collect::<Vec<_>>()
    );
    // Valid schemes, EAPI 8 prefixes, renames, and bare filenames remain accepted.
    for valid in [
        "https://example.com/a.tar.gz",
        "http://example.com/a.tar.gz -> b.tar.gz",
        "ftp://example.com/a.tar.gz",
        "mirror://gnu/gcc/gcc-14.2.0.tar.xz",
        "fetch+https://example.com/a.tar.gz",
        "mirror+http://example.com/a.tar.gz -> b.tar.gz",
        "git+https://example.com/a.tar.gz",
        "https://example.com/a? -> query.tar.gz",
        "fetch+bare.tar.gz",
    ] {
        assert!(parse_src_uri(valid).is_ok(), "falsely rejected {valid:?}");
    }
}

/// Helper invoked in an isolated subprocess to safely probe stack overflow without
/// aborting the main test process.
#[test]
#[ignore]
fn subprocess_stack_probe_worker() {
    let mode = std::env::var("PMS_STACK_PROBE_MODE").unwrap_or_default();
    let stack_kb: usize = std::env::var("PMS_STACK_PROBE_KB")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(512);
    let depth: usize = std::env::var("PMS_STACK_PROBE_DEPTH")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(256);

    let handle = std::thread::Builder::new()
        .name("pms-stack-probe".into())
        .stack_size(stack_kb * 1024)
        .spawn(move || match mode.as_str() {
            "parse_dep_256" => {
                let s = format!(
                    "{}dev-libs/a{}",
                    "foo? ( ".repeat(depth),
                    " )".repeat(depth)
                );
                let expr = parse_dep_expr(&s).expect("depth within MAX_NESTING_DEPTH");
                expr.validate_eapi("8").unwrap();
                let cloned = expr.clone();
                assert_eq!(expr, cloned);
                drop(cloned);
                drop(expr);
            }
            "parse_ru_256" => {
                let s = format!("{}a{}", "foo? ( ".repeat(depth), " )".repeat(depth));
                let expr = parse_required_use(&s).expect("depth within MAX_NESTING_DEPTH");
                expr.validate_eapi("8").unwrap();
                assert!(expr.evaluate(false, &mut |_| true));
                drop(expr);
            }
            "parse_src_256" => {
                let s = format!(
                    "{}https://example.com/a.tar.gz{}",
                    "foo? ( ".repeat(depth),
                    " )".repeat(depth)
                );
                let expr = parse_src_uri(&s).expect("depth within MAX_NESTING_DEPTH");
                expr.validate_eapi("8").unwrap();
                drop(expr);
            }
            "programmatic_drop_dep" => {
                let mut expr = DepExpr::Item("dev-libs/a".parse::<DepAtom>().unwrap());
                for _ in 0..depth {
                    expr = DepExpr::AllOf(vec![expr]);
                }
                drop(expr);
            }
            "programmatic_validate_dep" => {
                let mut expr = DepExpr::Item("dev-libs/a".parse::<DepAtom>().unwrap());
                for _ in 0..depth {
                    expr = DepExpr::AllOf(vec![expr]);
                }
                expr.validate_eapi("8").unwrap();
                drop(expr);
            }
            "programmatic_eval_ru" => {
                let mut expr = RequiredUseExpr::Flag {
                    name: "a".into(),
                    negated: false,
                };
                for _ in 0..depth {
                    expr = RequiredUseExpr::AllOf(vec![expr]);
                }
                assert!(expr.evaluate(false, &mut |_| true));
                drop(expr);
            }
            "programmatic_validate_ru" => {
                let mut expr = RequiredUseExpr::Flag {
                    name: "a".into(),
                    negated: false,
                };
                for _ in 0..depth {
                    expr = RequiredUseExpr::AllOf(vec![expr]);
                }
                expr.validate_eapi("8").unwrap();
                drop(expr);
            }
            other => panic!("unknown probe mode {other:?}"),
        })
        .expect("spawn stack probe thread");
    handle.join().expect("stack probe thread panicked");
}

fn run_stack_probe(mode: &str, stack_kb: usize, depth: usize) -> std::process::ExitStatus {
    let exe = std::env::current_exe().expect("current_exe");
    Command::new(exe)
        .args([
            "--exact",
            "subprocess_stack_probe_worker",
            "--ignored",
            "--nocapture",
        ])
        .env("PMS_STACK_PROBE_MODE", mode)
        .env("PMS_STACK_PROBE_KB", stack_kb.to_string())
        .env("PMS_STACK_PROBE_DEPTH", depth.to_string())
        .status()
        .expect("spawn stack probe subprocess")
}

/// Probe 5: Controlled-stack deep nesting & Drop recursion probe (safe subprocess).
#[test]
fn probe_deep_nesting_stack_safety() {
    let matrix = [
        ("parse_dep_256", 128usize, 256usize),
        ("parse_dep_256", 256, 256),
        ("parse_dep_256", 512, 256),
        ("parse_dep_256", 1024, 256),
        ("parse_ru_256", 256, 256),
        ("parse_ru_256", 512, 256),
        ("parse_src_256", 512, 256),
        ("programmatic_drop_dep", 2048, 50_000),
        ("programmatic_validate_dep", 2048, 50_000),
        ("programmatic_eval_ru", 2048, 50_000),
        ("programmatic_validate_ru", 2048, 50_000),
    ];
    let mut results = Vec::new();
    for (mode, stack_kb, depth) in matrix {
        let status = run_stack_probe(mode, stack_kb, depth);
        eprintln!(
            "[probe_stack] mode={mode:22} stack={stack_kb:4}KB depth={depth:5} -> success={} status={status}",
            status.success()
        );
        results.push((mode, stack_kb, depth, status.success(), format!("{status}")));
    }

    // Standard 2MB worker stack MUST handle MAX_NESTING_DEPTH=256 cleanly; report any failures.
    let failed_parser_2mb: Vec<_> = results
        .iter()
        .filter(|(m, kb, _, ok, _)| m.starts_with("parse_") && *kb >= 1024 && !*ok)
        .collect();
    let failed_any: Vec<_> = results.iter().filter(|(_, _, _, ok, _)| !*ok).collect();
    eprintln!("[probe_stack] failed_any={failed_any:?}");
    assert!(
        failed_parser_2mb.is_empty(),
        "BUG TRIGGERED: parser stack overflow on >=1MB stack at MAX_NESTING_DEPTH=256: {failed_parser_2mb:?}"
    );
    assert!(
        failed_any.is_empty(),
        "BUG TRIGGERED: stack overflow on deep nesting / recursive Drop/eval: {failed_any:?}"
    );
}
