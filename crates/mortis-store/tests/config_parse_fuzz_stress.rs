//! Phase 1/2 fuzzing, stress, and adversarial boundary test suite targeting
//! `crates/mortis-store/src/config/parse.rs` (and closely related `config/`
//! expansion/recursion helpers reachable through `PortageConfig::load` and
//! `load_sync_repos`).

mod common;

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use common::TempRoot;
use mortis_store::config::{
    LoadOptions, PortageConfig, load_sync_repos, parse_fetch_resume_min_size, parse_logical_lines,
};
use mortis_store::hooks::discover_hooks;

/// Minimal deterministic PRNG (xorshift64*) so every fuzz run is 100% reproducible.
struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    fn mutate_bytes(&mut self, seed_corpus: &[&[u8]], max_len: usize) -> Vec<u8> {
        const INTERESTING: &[u8] = b"\"'\\${}=#;\n\r \t./()%:[]019aAzZ_\0\x7f\x80\xc2\xe2\xf0\xff";
        let base = seed_corpus[self.gen_range(seed_corpus.len())];
        let mut buf = base.to_vec();
        let ops = 1 + self.gen_range(8);
        for _ in 0..ops {
            match self.gen_range(6) {
                0 if !buf.is_empty() => {
                    // Bit/byte flip.
                    let idx = self.gen_range(buf.len());
                    buf[idx] ^= 1u8 << (self.gen_range(8) as u32);
                }
                1 if buf.len() < max_len => {
                    // Insert interesting byte.
                    let idx = self.gen_range(buf.len() + 1);
                    let b = INTERESTING[self.gen_range(INTERESTING.len())];
                    buf.insert(idx, b);
                }
                2 if !buf.is_empty() => {
                    // Delete slice.
                    let start = self.gen_range(buf.len());
                    let del = 1 + self.gen_range((buf.len() - start).min(16));
                    buf.drain(start..start + del);
                }
                3 if buf.len() < max_len => {
                    // Insert multi-byte UTF-8 or interesting token.
                    const TOKENS: &[&[u8]] = &[
                        b"${A}",
                        b"${",
                        b"$A",
                        b"\\\n",
                        b"\\\r\n",
                        b"\\\"",
                        b"\\\\",
                        b"export ",
                        b"source ",
                        b". ",
                        b"=\"",
                        b"='",
                        b"#",
                        b";",
                        "é".as_bytes(),
                        "😀".as_bytes(),
                        b"\xff\xfe\x80",
                        b"%(a)s",
                        b"%%",
                        b"\\uD83D\\uDE00",
                        b"\\uD83D",
                        b"\\u+041",
                    ];
                    let tok = TOKENS[self.gen_range(TOKENS.len())];
                    let idx = self.gen_range(buf.len() + 1);
                    if buf.len() + tok.len() <= max_len {
                        buf.splice(idx..idx, tok.iter().copied());
                    }
                }
                4 if !buf.is_empty() => {
                    // Duplicate a small slice.
                    let start = self.gen_range(buf.len());
                    let len = 1 + self.gen_range((buf.len() - start).min(12));
                    if buf.len() + len <= max_len {
                        let copy = buf[start..start + len].to_vec();
                        let dst = self.gen_range(buf.len() + 1);
                        buf.splice(dst..dst, copy);
                    }
                }
                _ => {
                    // Replace a byte with an arbitrary byte.
                    if !buf.is_empty() {
                        let idx = self.gen_range(buf.len());
                        buf[idx] = (self.next_u64() & 0xff) as u8;
                    }
                }
            }
        }
        buf
    }
}

/// Isolated `config_root` with empty local global configs so `PortageConfig::load`
/// never touches host `/usr/share/portage/config/*` and stays sub-millisecond.
struct IsolatedConfig {
    tmp: TempRoot,
}

impl IsolatedConfig {
    fn new(tag: &str) -> Self {
        let tmp = TempRoot::new(tag);
        tmp.write("usr/share/portage/config/make.globals", "");
        tmp.write("usr/share/portage/config/repos.conf", "");
        tmp.write("usr/share/portage/config/binrepos.conf", "");
        fs::create_dir_all(tmp.0.join("usr/share/portage/config/sets")).unwrap();
        fs::create_dir_all(tmp.0.join("etc/portage")).unwrap();
        Self { tmp }
    }

    fn path(&self, rel: &str) -> PathBuf {
        self.tmp.0.join(rel)
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        self.tmp.write(rel, content)
    }

    fn load_opts(&self) -> LoadOptions {
        LoadOptions {
            config_root: self.tmp.0.clone(),
            root: self.tmp.0.clone(),
            repo_overrides: Vec::new(),
            env_overrides: BTreeMap::new(),
        }
    }

    fn load(&self) -> Result<PortageConfig, mortis_store::StoreError> {
        PortageConfig::load(&self.load_opts())
    }
}

fn assert_guarded_child_ok(test_name: &str, timeout: Duration, label: &str) {
    match run_guarded_child(test_name, timeout) {
        ChildOutcome::Exited(Some(0), out) => {
            eprintln!("[probe] {label}: OK ({out})");
        }
        ChildOutcome::Exited(code, out) => {
            panic!("CRASH / STACK OVERFLOW in {label}: exit_code={code:?}, output={out}");
        }
        ChildOutcome::TimedOut(out) => {
            panic!("TIMEOUT / HANG in {label}: {out}");
        }
    }
}

/// Runs a dedicated `#[ignore]` child test inside this test binary with a hard
/// timeout so stack overflows, infinite loops, and blocking reads are detected
/// cleanly without aborting or hanging the parent test runner.
enum ChildOutcome {
    Exited(Option<i32>, String),
    TimedOut(String),
}

fn run_guarded_child(test_name: &str, timeout: Duration) -> ChildOutcome {
    let exe = std::env::current_exe().expect("current test exe");
    let mut child = Command::new(exe)
        .args(["--exact", test_name, "--ignored", "--nocapture"])
        .env("MORTIS_CONFIG_PROBE_CHILD", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn child probe");

    let start = Instant::now();
    loop {
        if let Some(status) = child.try_wait().expect("try_wait") {
            let output = child.wait_with_output().expect("wait_with_output");
            let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
            text.push_str(&String::from_utf8_lossy(&output.stderr));
            return ChildOutcome::Exited(status.code(), text);
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let output = child.wait_with_output().expect("wait_with_output");
            let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
            text.push_str(&String::from_utf8_lossy(&output.stderr));
            return ChildOutcome::TimedOut(text);
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

// ============================================================================
// SECTION 1: High-throughput deterministic PRNG fuzzing (solid boundary checks)
// ============================================================================

#[test]
fn fuzz_make_conf_byte_mutations_no_panic_or_hang() {
    let iso = IsolatedConfig::new("fuzz-make-conf");
    let make_conf = iso.path("etc/portage/make.conf");
    // Avoid generating real `source` targets on disk; keep `source` pointing to missing paths.
    const SEEDS: &[&[u8]] = &[
        b"CFLAGS=\"-O2 -pipe\"\nUSE=\"${USE} ssl -nls\"\n",
        b"A='single'\nB=\"$A \\\"escaped\\\" \\$lit \\`bt\\`\"\n",
        b"export FOO=bar\\\nbaz # trailing comment\nBAR=1; BAZ=2\n",
        "UTF8=\"\\é\\😀\" UNQ=\\é\\😀\n".as_bytes(),
        b"A=\"unclosed\nB='unclosed2\nC=trailing\\",
        b"A=\"${UNCLOSED\"\nB=\"${}\"\nC=\"$$$1${_}\"\n",
        b"A=\"$B\"\nB=\"$A\"\nC='$D'\nD=\"$C\"\n",
        b"A=\"a\\\r\nb\"\nB=x\\\r\ny\nC=\"\r\"\n",
        b"=== ;;; ### export source . _=1 1=2\n",
        b"\xff\xfeA=\"\x80\xc2\"\nB=\\\xff\n",
    ];

    let mut rng = Rng::new(0xC0FF_EE06_2026_0001);
    let iterations = 4_000;
    let start = Instant::now();
    for iter in 0..iterations {
        let mut mutated = rng.mutate_bytes(SEEDS, 512);
        // Strip accidental `source /` or `. /` to avoid reading host special files like `/dev/zero`.
        if mutated.windows(2).any(|w| w == b" /") {
            mutated.retain(|&b| b != b'/');
        }
        fs::write(&make_conf, &mutated).unwrap();
        let _ = iso.load().unwrap_or_else(|e| {
            // Structured StoreError is acceptable; only panics/hangs fail this boundary check.
            let _ = e;
            PortageConfig::default()
        });
        assert!(
            start.elapsed() < Duration::from_secs(15),
            "fuzz_make_conf stalled at iter {iter} (seed=0xC0FFEE0620260001)"
        );
    }
    eprintln!(
        "[probe] fuzz_make_conf_byte_mutations: {iterations} iterations OK in {:?}",
        start.elapsed()
    );
}

#[test]
fn fuzz_parse_logical_lines_and_fetch_size_mutations() {
    const SEEDS: &[&[u8]] = &[
        b"dev-libs/foo bar -baz # comment\n",
        b"  # full comment\n\tcat/pkg foo#bar # trailing\n",
        b"350K",
        b"1024 M",
        b"99999999999999999999999E",
        b"0Z",
        b"bogusY",
        "\x00\r\n\t #é😀".as_bytes(),
    ];
    let mut rng = Rng::new(0xC0FF_EE06_2026_0002);
    let iterations = 20_000;
    let start = Instant::now();
    for _ in 0..iterations {
        let bytes = rng.mutate_bytes(SEEDS, 256);
        let text = String::from_utf8_lossy(&bytes);
        let _ = parse_logical_lines(&text);
        let _ = parse_fetch_resume_min_size(&text);
    }
    eprintln!(
        "[probe] fuzz_parse_logical_lines_and_fetch_size: {iterations} iterations OK in {:?}",
        start.elapsed()
    );
}

#[test]
fn fuzz_repos_ini_and_split_quoted_tokens_mutations() {
    let iso = IsolatedConfig::new("fuzz-ini-quotes");
    const INI_SEEDS: &[&[u8]] = &[
        b"[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = /nonexistent\nsync-rsync-extra-opts = \"--foo=bar\" 'baz' \\a\n",
        b"  indented = before-section\n[sec]\nk : v\n  cont1\n  [cont2]\n",
        b"[s]\na = %(EROOT)s/x %% %(missing)s %(\nlocation = /nonexistent\n",
        b"[s]\nsync-rsync-extra-opts = 'unclosed \"double \\",
    ];
    let mut rng = Rng::new(0xC0FF_EE06_2026_0003);
    let iterations = 4_000;
    let start = Instant::now();
    for _ in 0..iterations {
        let bytes = rng.mutate_bytes(INI_SEEDS, 512);
        let ini_text = String::from_utf8_lossy(&bytes).into_owned();
        // Avoid accidental self-referential exponential %(a)s chains in this non-adversarial fuzz loop.
        let safe_ini = ini_text.replace("%(", "%_");
        let mut opts = iso.load_opts();
        opts.env_overrides
            .insert("PORTAGE_REPOSITORIES".to_owned(), safe_ini);
        let _ = load_sync_repos(&opts);
    }

    // Also fuzz `split_quoted_tokens` directly via hook manifests.
    let hook_iso = TempRoot::new("fuzz-hooks-quotes");
    let hook_file = hook_iso.0.join("etc/mortis/hooks.d/00-fuzz.conf");
    fs::create_dir_all(hook_file.parent().unwrap()).unwrap();
    const QUOTE_SEEDS: &[&[u8]] = &[
        b"/bin/true 'arg 1' \"arg \\\"2\\\" \\\\ \" arg\\ 3",
        b"\"unterminated\\",
        b"'unterminated",
        b"trailing\\",
        "\\é \"\\é\" '\\é' \"😀\"".as_bytes(),
    ];
    let quote_iters = 2_000;
    for _ in 0..quote_iters {
        let bytes = rng.mutate_bytes(QUOTE_SEEDS, 200);
        let cmd = String::from_utf8_lossy(&bytes).replace(['\n', '\r'], " ");
        let manifest = format!("[hook]\nname = fuzz\nevents = pre-resolve\ncommand = {cmd}\n");
        fs::write(&hook_file, manifest).unwrap();
        let _ = discover_hooks(&hook_iso.0, true);
    }
    eprintln!(
        "[probe] fuzz_repos_ini ({iterations}) + split_quoted_tokens ({quote_iters}) OK in {:?}",
        start.elapsed()
    );
}

#[test]
fn fuzz_preserved_libs_json_mutations() {
    let iso = IsolatedConfig::new("fuzz-preserved-json");
    let reg = iso.path("var/lib/portage/preserved_libs_registry");
    const JSON_SEEDS: &[&[u8]] = &[
        br#"{"dev-libs/foo:0": ["dev-libs/foo-1.0", "42", ["/usr/lib/libfoo.so.1"]]}"#,
        r#"{"k": ["a", 123, ["\uD83D\uDE00", "\u00e9", "café", "\\\"/\b\f\n\r\t"]]}"#.as_bytes(),
        br#"{"k": ["a", "1", ["\uD83D"]]}"#,
        br#"{"k": ["a", "1", ["\uDE00"]]}"#,
        br#"{"k": ["a", "1", ["\u12"]}"#,
        br#"{}"#,
        br#""#,
    ];
    let mut rng = Rng::new(0xC0FF_EE06_2026_0004);
    let iterations = 3_000;
    let start = Instant::now();
    for _ in 0..iterations {
        let bytes = rng.mutate_bytes(JSON_SEEDS, 512);
        fs::create_dir_all(reg.parent().unwrap()).unwrap();
        fs::write(&reg, &bytes).unwrap();
        let _ = iso.load();
    }
    eprintln!(
        "[probe] fuzz_preserved_libs_json_mutations: {iterations} iterations OK in {:?}",
        start.elapsed()
    );
}

#[test]
fn structured_quotes_escapes_utf8_cyclic_vars_and_source_cycles_safe() {
    let iso = IsolatedConfig::new("structured-safe");

    // 1. Direct, mutual, and hardlink `source` cycles terminate cleanly.
    let a_path = iso.write(
        "etc/portage/a.conf",
        "FROM_A=1\nsource b.conf\nsource a_hard.conf\n",
    );
    fs::hard_link(&a_path, iso.path("etc/portage/a_hard.conf")).unwrap();
    iso.write("etc/portage/b.conf", "FROM_B=2\nsource a.conf\n");
    iso.write(
        "etc/portage/make.conf",
        concat!(
            "source a.conf\n",
            "source make.conf\n",
            "CYC_A=\"$CYC_B\"\n",
            "CYC_B=\"$CYC_A\"\n",
            "LIT='$CYC_D'\n",
            "CYC_D=\"$LIT\"\n",
            "CYC_E=\"$CYC_D\"\n",
            "SELF=\"$SELF\"\n",
            "UTF8_DBL=\"\\é\\😀\"\n",
            "UTF8_UNQ=\\é\\😀\n",
            "BS_EOF_UNQ=abc\\",
        ),
    );
    let cfg = iso.load().unwrap();
    assert_eq!(cfg.make_conf["FROM_A"], "1");
    assert_eq!(cfg.make_conf["FROM_B"], "2");
    assert_eq!(cfg.make_conf["CYC_A"], "");
    assert_eq!(cfg.make_conf["CYC_B"], "");
    // Single-quoted literal `$CYC_D` is NOT re-expanded recursively.
    assert_eq!(cfg.make_conf["CYC_D"], "$CYC_D");
    assert_eq!(cfg.make_conf["CYC_E"], "$CYC_D");
    assert_eq!(cfg.make_conf["SELF"], "");
    assert_eq!(cfg.make_conf["UTF8_DBL"], "\\é\\😀");
    assert_eq!(cfg.make_conf["UTF8_UNQ"], "é😀");
    assert_eq!(cfg.make_conf["BS_EOF_UNQ"], "abc\\");

    // 2. Directory symlink loop + deep nested make.conf/ directory (150 levels)
    //    must not stack-overflow or infinite-loop (`walk_config_files` is iterative).
    let mc_dir = iso.path("etc/portage/make.conf");
    fs::remove_file(&mc_dir).unwrap();
    fs::create_dir_all(&mc_dir).unwrap();
    symlink(&mc_dir, mc_dir.join("loop")).unwrap();
    let mut cur = mc_dir.clone();
    for depth in 0..120 {
        cur = cur.join(format!("d{depth:03}"));
    }
    fs::create_dir_all(&cur).unwrap();
    fs::write(cur.join("leaf.conf"), "DEEP_LEAF=ok\n").unwrap();
    let cfg2 = iso.load().unwrap();
    assert_eq!(cfg2.make_conf["DEEP_LEAF"], "ok");
}

// ============================================================================
// SECTION 2: Adversarial bug probes (guarded against OOM / crash / hang)
// ============================================================================

#[test]
fn probe_billion_laughs_and_quadratic_var_expansion_bounded() {
    // 1. Exponential DAG ("billion laughs") at controlled OOM-safe depth (k=18):
    //    Input is ~230 bytes; without a cap, V18 alone expands to 16 * 2^18 = 4 MiB
    //    (sum V0..V18 = 8 MiB, >36,000x blowup; at k=30 (~370 bytes) -> 32 GiB OOM!).
    let iso = IsolatedConfig::new("probe-billion-laughs");
    let mut dag = String::from("V0=\"0123456789abcdef\"\n");
    for k in 1..=18 {
        dag.push_str(&format!(
            "V{k}=\"${{V{prev}}}${{V{prev}}}\"\n",
            prev = k - 1
        ));
    }
    iso.write("etc/portage/make.conf", &dag);
    let dag_res = iso.load();

    // 2. Single-variable self-doubling (`MY_A="$MY_A$MY_A"` repeated 18 times, ~290 bytes).
    //    (Avoid `A`, which is in `ENV_BLACKLIST` and gets stripped AFTER allocating 4 MiB.)
    let mut self_dbl = String::from("MY_A=\"0123456789abcdef\"\n");
    for _ in 0..18 {
        self_dbl.push_str("MY_A=\"$MY_A$MY_A\"\n");
    }
    iso.write("etc/portage/make.conf", &self_dbl);
    let self_res = iso.load();

    // 3. Quadratic 2-line expansion (`P` = 16 KiB, `Q` = `$P` * 512 -> 8 MiB from ~18 KiB).
    let quad = format!(
        "P=\"{}\"\nQ=\"{}\"\n",
        "x".repeat(16 * 1024),
        "$P".repeat(512)
    );
    iso.write("etc/portage/make.conf", &quad);
    let quad_res = iso.load();

    // 4. Multi-file `make.conf/` directory doubling across files (`paths.rs:load_make_conf`).
    let mc_path = iso.path("etc/portage/make.conf");
    fs::remove_file(&mc_path).unwrap();
    iso.write("etc/portage/make.conf/00.conf", "M=\"0123456789abcdef\"\n");
    for k in 1..=18 {
        iso.write(
            &format!("etc/portage/make.conf/{k:02}.conf"),
            "M=\"$M$M\"\n",
        );
    }
    let multi_res = iso.load();

    assert!(
        dag_res.is_err(),
        "expected fail-closed StoreError on exponential DAG expansion"
    );
    assert!(
        self_res.is_err(),
        "expected fail-closed StoreError on self-doubling expansion"
    );
    assert!(
        quad_res.is_err(),
        "expected fail-closed StoreError on quadratic expansion"
    );
    assert!(
        multi_res.is_err(),
        "expected fail-closed StoreError on cross-file make.conf/ expansion"
    );

    // 5. Cumulative total expansion budget (34 x 512 KiB values -> exceeds 16 MiB cap).
    let mc_dir = iso.path("etc/portage/make.conf");
    fs::remove_dir_all(&mc_dir).unwrap();
    let mut cum = format!("SEED=\"{}\"\n", "x".repeat(512 * 1024));
    for k in 0..34 {
        cum.push_str(&format!("K{k}=\"$SEED\"\n"));
    }
    iso.write("etc/portage/make.conf", &cum);
    assert!(
        iso.load().is_err(),
        "expected fail-closed StoreError on cumulative shell total expansion cap"
    );
}

#[test]
fn probe_deep_source_recursion_bounded() {
    assert_guarded_child_ok(
        "child_probe_deep_source_recursion",
        Duration::from_secs(5),
        "parse_shell_file_inner 1500-deep source chain",
    );
}

#[test]
#[ignore]
fn child_probe_deep_source_recursion() {
    if std::env::var_os("MORTIS_CONFIG_PROBE_CHILD").is_none() {
        return;
    }
    let handle = std::thread::Builder::new()
        .name("deep-source-probe".to_owned())
        .stack_size(256 * 1024)
        .spawn(|| {
            let iso = IsolatedConfig::new("child-deep-source");
            let depth = 1_500usize;
            iso.write("etc/portage/make.conf", "source chain/f0000.conf\n");
            for i in 0..depth {
                let body = if i + 1 < depth {
                    format!("V{i}=1\nsource f{:04}.conf\n", i + 1)
                } else {
                    format!("V{i}=1\nLEAF=reached\n")
                };
                iso.write(&format!("etc/portage/chain/f{i:04}.conf"), &body);
            }
            let res = iso.load();
            match res {
                Ok(cfg) => {
                    assert!(
                        !cfg.make_conf.contains_key("LEAF"),
                        "1500-deep source chain bypassed depth limit and reached LEAF"
                    );
                }
                Err(e) => {
                    eprintln!("cleanly rejected deep source chain: {e}");
                }
            }
        })
        .unwrap();
    handle.join().unwrap();
}

#[test]
fn probe_source_dev_zero_and_fifo_bounded() {
    assert_guarded_child_ok(
        "child_probe_source_special_files",
        Duration::from_secs(2),
        "source <fifo> / /dev/zero",
    );
}

#[test]
#[ignore]
fn child_probe_source_special_files() {
    if std::env::var_os("MORTIS_CONFIG_PROBE_CHILD").is_none() {
        return;
    }
    let iso = IsolatedConfig::new("child-source-fifo");
    let fifo = iso.path("etc/portage/trap.fifo");
    let c_fifo = CString::new(fifo.as_os_str().as_bytes()).unwrap();
    #[allow(unsafe_code)]
    let rc = unsafe { libc::mkfifo(c_fifo.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo failed");
    iso.write("etc/portage/make.conf", "source trap.fifo\nAFTER=ok\n");
    assert!(
        iso.load().is_err(),
        "source <fifo> must fail closed without hanging"
    );
    if std::path::Path::new("/dev/zero").exists() {
        iso.write("etc/portage/make.conf", "source /dev/zero\nAFTER=ok\n");
        assert!(
            iso.load().is_err(),
            "source /dev/zero must fail closed without OOM"
        );
    }
    // Also verify `source` propagates parse errors from sourced files.
    iso.write("etc/portage/bad_sub.conf", "SUB=\"unterminated\n");
    iso.write("etc/portage/make.conf", "source bad_sub.conf\n");
    assert!(
        iso.load().is_err(),
        "parse error in sourced file must propagate"
    );
}

#[test]
fn probe_unclosed_brace_does_not_swallow_subsequent_assignments() {
    let iso = IsolatedConfig::new("probe-unclosed-brace");
    iso.write(
        "etc/portage/make.conf",
        concat!("X=\"${UNCLOSED\"\n", "B=\"important\"\n", "C=\"${B}\"\n",),
    );
    let cfg = iso.load().unwrap();
    eprintln!(
        "[probe] unclosed_brace parsed make_conf={:?}",
        cfg.make_conf
    );
    assert_eq!(
        cfg.make_conf.get("B").map(String::as_str),
        Some("important"),
        "UNCLOSED ${{ SWALLOWED SUBSEQUENT LINES: make_conf={:?}",
        cfg.make_conf
    );
    assert_eq!(
        cfg.make_conf.get("C").map(String::as_str),
        Some("important"),
        "UNCLOSED ${{ CORRUPTED LATER EXPANSION: make_conf={:?}",
        cfg.make_conf
    );

    // Also test unquoted unclosed `${` across newline.
    iso.write("etc/portage/make.conf", "X=${UNCLOSED\nB=ok\n");
    let cfg2 = iso.load().unwrap();
    assert_eq!(
        cfg2.make_conf.get("B").map(String::as_str),
        Some("ok"),
        "UNQUOTED UNCLOSED ${{ SWALLOWED NEXT LINE: make_conf={:?}",
        cfg2.make_conf
    );
}

#[test]
fn probe_unclosed_quotes_rejected_like_portage() {
    let iso = IsolatedConfig::new("probe-unclosed-quotes");
    for (label, content) in [
        ("unclosed_double", "MY_VAR=\"unclosed\n"),
        ("unclosed_single", "MY_VAR='unclosed\n"),
        ("unclosed_double_bs_eof", "MY_VAR=\"abc\\"),
    ] {
        iso.write("etc/portage/make.conf", content);
        let res = iso.load();
        eprintln!(
            "[probe] unclosed_quote({label}): is_err={}, val={:?}",
            res.is_err(),
            res.as_ref().ok().and_then(|c| c.make_conf.get("MY_VAR"))
        );
        assert!(
            res.is_err(),
            "unclosed quote ({label}) silently accepted instead of returning StoreError::Parse"
        );
    }
}

#[test]
fn probe_export_and_source_variable_assignments() {
    let iso = IsolatedConfig::new("probe-kw-assign");
    iso.write("etc/portage/make.conf", "export=1\nsource=2\nKEEP=yes\n");
    // Also place a file literally named `=2` to verify `source=2` does NOT source it!
    iso.write("etc/portage/=2", "HIJACKED=1\n");
    let cfg = iso.load().unwrap();
    eprintln!(
        "[probe] export=/source= parsed make_conf={:?}",
        cfg.make_conf
    );
    assert!(
        !cfg.make_conf.contains_key("HIJACKED"),
        "`source=2` misparsed as `source` directive and sourced file `./=2`!"
    );
    assert_eq!(cfg.make_conf.get("export").map(String::as_str), Some("1"));
    assert_eq!(cfg.make_conf.get("source").map(String::as_str), Some("2"));
}

#[test]
fn probe_ini_interp_cyclic_and_exponential_bounded() {
    // Controlled branching factor 3 at MAX_INTERP_DEPTH=10:
    // 3^10 = 59,049 expansions (~885 KiB from 52 bytes of INI!).
    // With branching factor 8, this is 8^10 = 1.07 billion calls (~40 GiB OOM + hang).
    let iso = IsolatedConfig::new("probe-ini-interp");
    let bomb = concat!(
        "[gentoo]\n",
        "a = %(a)s%(a)s%(a)s\n",
        "location = /nonexistent/%(a)s\n",
    );
    let mut opts = iso.load_opts();
    opts.env_overrides
        .insert("PORTAGE_REPOSITORIES".to_owned(), bomb.to_owned());
    let start = Instant::now();
    let (_, repos, _) = load_sync_repos(&opts).unwrap();
    let loc_len = repos
        .first()
        .map(|r| r.location.as_os_str().len())
        .unwrap_or(0);
    eprintln!(
        "[probe] ini_interp cyclic bomb (45B INI, fanout=3): location len={}B in {:?}",
        loc_len,
        start.elapsed()
    );
    assert!(
        loc_len <= 64 * 1024,
        "EXPONENTIAL CYCLIC INI INTERPOLATION BLOWUP in `repos.rs:interp_ini_inner`: 45B INI expanded to {loc_len}B"
    );

    // Non-cyclic billion-laughs DAG in INI (fanout=8, depth=9) must stay <= 64 KiB and fast.
    let mut dag_ini = String::from("[gentoo]\nv0 = 0123456789abcdef\n");
    for k in 1..=9 {
        dag_ini.push_str(&format!("v{k} = {}\n", format!("%(v{})s", k - 1).repeat(8)));
    }
    dag_ini.push_str("location = /nonexistent/%(v9)s\n");
    let mut opts_dag = iso.load_opts();
    opts_dag
        .env_overrides
        .insert("PORTAGE_REPOSITORIES".to_owned(), dag_ini);
    let dag_start = Instant::now();
    let (_, dag_repos, _) = load_sync_repos(&opts_dag).unwrap();
    let dag_loc_len = dag_repos
        .first()
        .map(|r| r.location.as_os_str().len())
        .unwrap_or(0);
    assert!(
        dag_loc_len <= 64 * 1024 && dag_start.elapsed() < Duration::from_millis(200),
        "INI DAG blowup not bounded: len={dag_loc_len}, elapsed={:?}",
        dag_start.elapsed()
    );

    // Legitimate non-cyclic diamond INI reference still expands properly.
    let mut opts_ok = iso.load_opts();
    opts_ok.env_overrides.insert(
        "PORTAGE_REPOSITORIES".to_owned(),
        "[gentoo]\nseg = foo\nlocation = /%(seg)s/%(seg)s\n".to_owned(),
    );
    let (_, ok_repos, _) = load_sync_repos(&opts_ok).unwrap();
    assert_eq!(ok_repos[0].location, PathBuf::from("/foo/foo"));
}

#[test]
fn probe_ini_interp_quadratic_unclosed_percent_paren() {
    // Both 25,000 copies of `%(` with no closing `)s` AND with a trailing `)s`
    // must remain strictly linear (no O(N^2) rescanning).
    let iso = IsolatedConfig::new("probe-ini-quad");
    for suffix in ["", ")s"] {
        let repeated = format!("{}{suffix}", "%(".repeat(25_000));
        let ini = format!("[gentoo]\nlocation = /nonexistent/{repeated}\n");
        let mut opts = iso.load_opts();
        opts.env_overrides
            .insert("PORTAGE_REPOSITORIES".to_owned(), ini);
        let start = Instant::now();
        let _ = load_sync_repos(&opts).unwrap();
        let elapsed = start.elapsed();
        eprintln!(
            "[probe] ini_interp quadratic 50KiB `%(` x 25000 (suffix={suffix:?}) elapsed={elapsed:?}"
        );
        assert!(
            elapsed < Duration::from_millis(100),
            "QUADRATIC O(N^2) SCAN in `repos.rs:interp_ini_inner` (suffix={suffix:?}): took {elapsed:?}"
        );
    }
}

#[test]
fn probe_deep_world_set_recursion_bounded() {
    assert_guarded_child_ok(
        "child_probe_deep_world_sets",
        Duration::from_secs(5),
        "sets.rs:expand_world_set_atoms 1500-deep chain",
    );
}

#[test]
#[ignore]
fn child_probe_deep_world_sets() {
    if std::env::var_os("MORTIS_CONFIG_PROBE_CHILD").is_none() {
        return;
    }
    let handle = std::thread::Builder::new()
        .name("deep-world-sets-probe".to_owned())
        .stack_size(256 * 1024)
        .spawn(|| {
            let iso = IsolatedConfig::new("child-deep-sets");
            let depth = 1_500usize;
            for i in 0..depth {
                let body = if i + 1 < depth {
                    format!("@s{:04}\n", i + 1)
                } else {
                    "app-misc/leaf\n".to_owned()
                };
                iso.write(&format!("etc/portage/sets/s{i:04}"), &body);
            }
            iso.write("var/lib/portage/world_sets", "@s0000\n");
            let cfg = iso.load().unwrap();
            assert!(
                !cfg.sets
                    .world_sets_atoms
                    .iter()
                    .any(|a| a == "app-misc/leaf"),
                "1500-deep custom set chain bypassed depth cap and expanded leaf"
            );
        })
        .unwrap();
    handle.join().unwrap();
}

#[test]
fn probe_substitute_repo_vars_self_referential_terminates() {
    assert_guarded_child_ok(
        "child_probe_substitute_repo_vars",
        Duration::from_secs(2),
        "sets.rs:substitute_repo_vars self-referential location",
    );
}

#[test]
#[ignore]
fn child_probe_substitute_repo_vars() {
    if std::env::var_os("MORTIS_CONFIG_PROBE_CHILD").is_none() {
        return;
    }
    let iso = IsolatedConfig::new("child-sub-repo-vars");
    let tricky_repo = iso.path("repos/${repository:evil}");
    fs::create_dir_all(&tricky_repo).unwrap();
    iso.write("repos/${repository:evil}/sets/list", "app-misc/from-evil\n");
    iso.write(
        "etc/portage/repos.conf",
        &format!(
            "[DEFAULT]\nmain-repo = evil\n[evil]\nlocation = {}\n",
            tricky_repo.display()
        ),
    );
    iso.write(
        "etc/portage/sets.conf",
        "[boom]\nclass = portage.sets.files.StaticFileSet\nfilename = ${repository:evil}/sets/list\n",
    );
    iso.write("var/lib/portage/world_sets", "@boom\n");
    let cfg = iso.load().unwrap();
    assert_eq!(cfg.sets.world_sets_atoms, vec!["app-misc/from-evil"]);
}

#[test]
fn probe_deep_profile_parent_chain_bounded() {
    assert_guarded_child_ok(
        "child_probe_deep_profile_parents",
        Duration::from_secs(5),
        "profile.rs:visit_profile 1100-deep parent chain",
    );
}

#[test]
#[ignore]
fn child_probe_deep_profile_parents() {
    if std::env::var_os("MORTIS_CONFIG_PROBE_CHILD").is_none() {
        return;
    }
    let handle = std::thread::Builder::new()
        .name("deep-profile-probe".to_owned())
        .stack_size(256 * 1024)
        .spawn(|| {
            let iso = IsolatedConfig::new("child-deep-profile");
            let depth = 1_100usize;
            let repo = iso.path("repos/gentoo");
            iso.write(
                "etc/portage/repos.conf",
                &format!(
                    "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n",
                    repo.display()
                ),
            );
            for i in 0..depth {
                let dir = format!("repos/gentoo/profiles/p{i:04}");
                iso.write(&format!("{dir}/eapi"), "8\n");
                if i + 1 < depth {
                    iso.write(&format!("{dir}/parent"), &format!("../p{:04}\n", i + 1));
                }
            }
            symlink(
                repo.join("profiles/p0000"),
                iso.path("etc/portage/make.profile"),
            )
            .unwrap();
            let cfg = iso.load().unwrap();
            assert!(
                cfg.profiles.len() <= 1024,
                "MAX_PROFILE_NODES (1024) bypassed on linear parent chain: got {} nodes",
                cfg.profiles.len()
            );
        })
        .unwrap();
    handle.join().unwrap();
}

#[test]
fn probe_json_cursor_strict_hex_and_trailing_bytes() {
    let iso = IsolatedConfig::new("probe-json-strict");
    // 1. `\u+041` and `\u-041` rejected by strict hex digit check in `parse.rs`.
    iso.write(
        "var/lib/portage/preserved_libs_registry",
        r#"{"k": ["a", "1", ["\u+041"]]}"#,
    );
    let plus_hex = iso.load();
    iso.write(
        "var/lib/portage/preserved_libs_registry",
        r#"{"k": ["a", "1", ["\u-041"]]}"#,
    );
    let minus_hex = iso.load();
    // 2. Trailing garbage after both non-empty and empty root `{}` rejected.
    iso.write(
        "var/lib/portage/preserved_libs_registry",
        r#"{"k": ["a", "1", ["/lib/a.so"]]} GARBAGE_TRAILING"#,
    );
    let trailing = iso.load();
    iso.write(
        "var/lib/portage/preserved_libs_registry",
        r#"{} GARBAGE_EMPTY"#,
    );
    let trailing_empty = iso.load();

    eprintln!(
        "[probe] json strictness: plus_hex_ok={}, minus_hex_ok={}, trailing_ok={}, trailing_empty_ok={}",
        plus_hex.is_ok(),
        minus_hex.is_ok(),
        trailing.is_ok(),
        trailing_empty.is_ok()
    );
    assert!(
        plus_hex.is_err() && minus_hex.is_err(),
        "JsonCursor accepted signed non-hex \\u escape"
    );
    assert!(
        trailing.is_err() && trailing_empty.is_err(),
        "parse_preserved_libs_json ignored trailing bytes after root object"
    );
}

#[test]
fn probe_fetch_resume_min_size_malformed_z_y_suffix() {
    assert_eq!(
        parse_fetch_resume_min_size("Z"),
        None,
        "bare 'Z' should not parse as u64::MAX"
    );
    assert_eq!(
        parse_fetch_resume_min_size("bogusY"),
        None,
        "non-digit 'bogusY' should not parse as u64::MAX"
    );
    assert_eq!(
        parse_fetch_resume_min_size("0Z"),
        Some(0),
        "'0Z' should parse as 0, not u64::MAX"
    );
    assert_eq!(parse_fetch_resume_min_size("0Y"), Some(0));
    assert_eq!(parse_fetch_resume_min_size("1Z"), Some(u64::MAX));
    assert_eq!(parse_fetch_resume_min_size("350K"), Some(350 * 1024));
}
