#!/usr/bin/env python3
"""Unit tests for scripts/check-arch.py (stdlib unittest only)."""

from __future__ import annotations

import importlib.util
import io
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

_MODULE_PATH = Path(__file__).resolve().parent / "check-arch.py"
_SPEC = importlib.util.spec_from_file_location("check_arch", _MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
arch = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(arch)

CRATES = (
    "mortis",
    "mortis-exec",
    "mortis-fetch",
    "mortis-kernel",
    "mortis-merge",
    "mortis-plan",
    "mortis-pms",
    "mortis-solver",
    "mortis-store",
)


def _write(root: Path, rel: str, content: str) -> Path:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    return path


def _make_clean_repo(root: Path) -> None:
    for crate in CRATES:
        _write(root, f"crates/{crate}/Cargo.toml", f'[package]\nname = "{crate}"\n\n[dependencies]\n')
        _write(root, f"crates/{crate}/src/lib.rs", "pub fn ok() {}\n")
    _write(root, "crates/mortis-kernel/src/tx.rs", "pub struct DurableTx;\n" * 50)
    _write(root, "docs/SEMANTICS.md", "# Semantics\n" * 100)
    _write(
        root,
        "crates/mortis-store/src/sys/safe_fs.rs",
        "pub fn open_dir_nofollow() {}\npub fn resolve_in_root_path() {}\n",
    )
    _write(
        root,
        "crates/mortis-store/src/sys/env_scrub.rs",
        'pub enum ScrubProfile { PortageSubprocess }\npub const TMP: &str = "PORTAGE_TMPDIR";\n',
    )
    _write(
        root,
        "crates/mortis-solver/src/provider/mod.rs",
        "pub fn pure() {}\n\n#[cfg(test)]\nmod tests {\n    use std::fs;\n    fn t() { let _ = std::process::id(); }\n}\n",
    )
    _write(
        root,
        "crates/mortis-solver/src/dag/download.rs",
        "pub fn enrich() { let _ = std::fs::metadata(\"/tmp\"); }\n",
    )


class CheckArchTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        _make_clean_repo(self.root)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_clean_synthetic_repo_passes_and_cli_exits_zero(self) -> None:
        # Large test files and inline #[cfg(test)] I/O must not trigger false positives.
        _write(self.root, "crates/mortis/tests/big.rs", "fn t() {}\n" * 1200)
        _write(self.root, "crates/mortis/src/args_tests.rs", "fn t() {}\n" * 1200)
        _write(self.root, "crates/mortis/src/args_tests_extra.rs", "fn t() {}\n" * 1200)
        _write(self.root, "crates/mortis/src/sync/tests.rs", "fn t() {}\n" * 1200)
        _write(self.root, "crates/mortis/src/sync/tests_e2e.rs", "fn t() {}\n" * 1200)
        self.assertEqual(arch.check_repo(self.root), [])

        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = arch.main(["--root", str(self.root)])
        self.assertEqual(rc, 0)
        self.assertIn("OK", out.getvalue())
        self.assertEqual(err.getvalue(), "")

    def test_rule1_prod_line_ceiling(self) -> None:
        _write(self.root, "crates/mortis/src/huge.rs", "fn f() {}\n" * 1000)
        errs = arch.check_repo(self.root)
        self.assertEqual(len(errs), 1)
        self.assertIn("[R1]", errs[0])
        self.assertIn("crates/mortis/src/huge.rs", errs[0])

    def test_rule2_crate_count(self) -> None:
        _write(self.root, "crates/mortis-extra/Cargo.toml", '[package]\nname = "mortis-extra"\n')
        errs = arch.check_repo(self.root)
        self.assertEqual(len(errs), 1)
        self.assertIn("[R2]", errs[0])
        self.assertIn("found 10", errs[0])

    def test_rule3_zero_dep_l0_and_tx_limit(self) -> None:
        # [dev-dependencies] in L0 crates is allowed (passing case).
        _write(
            self.root,
            "crates/mortis-kernel/Cargo.toml",
            '[package]\nname = "mortis-kernel"\n\n[dependencies]\n\n[dev-dependencies]\ntempfile = "3"\n',
        )
        self.assertEqual(arch.check_repo(self.root), [])

        # Top-level [dependencies], [build-dependencies], and [target.<cfg>.*] all fail [R3].
        _write(
            self.root,
            "crates/mortis-kernel/Cargo.toml",
            '[package]\nname = "mortis-kernel"\n\n'
            '[dependencies]\nserde = "1"\n\n'
            '[build-dependencies]\ncc = "1"\n\n'
            "[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n\n"
            "[target.'cfg(unix)'.build-dependencies]\npkg-config = \"0.3\"\n",
        )
        _write(
            self.root,
            "crates/mortis-pms/Cargo.toml",
            '[package]\nname = "mortis-pms"\n\n'
            "[target.'cfg(target_os = \"linux\")'.dependencies]\nlibc = \"0.2\"\n",
        )
        _write(self.root, "crates/mortis-kernel/src/tx.rs", "pub struct T;\n" * 200)
        errs = arch.check_repo(self.root)
        self.assertEqual(len(errs), 3, f"expected 3 R3 errors: {errs}")
        self.assertTrue(all(e.startswith("[R3]") for e in errs))
        kernel_err = next(e for e in errs if "mortis-kernel/Cargo.toml" in e)
        for needle in (
            "dependencies:serde",
            "build-dependencies:cc",
            "target.cfg(unix).dependencies:libc",
            "target.cfg(unix).build-dependencies:pkg-config",
        ):
            self.assertIn(needle, kernel_err)
        pms_err = next(e for e in errs if "mortis-pms/Cargo.toml" in e)
        self.assertIn("target.cfg(target_os = \"linux\").dependencies:libc", pms_err)

    def test_rule4_semantics_line_limit(self) -> None:
        _write(self.root, "docs/SEMANTICS.md", "line\n" * 301)
        errs = arch.check_repo(self.root)
        self.assertEqual(len(errs), 1)
        self.assertIn("[R4]", errs[0])

    def test_rule5_depgraph_line_refs(self) -> None:
        _write(
            self.root,
            "crates/mortis-solver/src/model.rs",
            "// see _emerge/depgraph.py:3149-3175\npub fn x() {}\n",
        )
        # Test files are excluded from prod depgraph check.
        _write(
            self.root,
            "crates/mortis-solver/tests/parity.rs",
            "// depgraph.py:7653\n",
        )
        errs = arch.check_repo(self.root)
        self.assertEqual(len(errs), 1)
        self.assertIn("[R5]", errs[0])
        self.assertIn("crates/mortis-solver/src/model.rs:1", errs[0])

    def test_rule6_kernel_and_sys_domain_isolation(self) -> None:
        _write(self.root, "crates/mortis-kernel/src/leak.rs", "pub struct PortageHook;\n// Ebuild\n")
        _write(
            self.root,
            "crates/mortis-store/src/sys/leak.rs",
            "use mortis_pms::DepAtom;\npub struct VdbView;\n",
        )
        errs = arch.check_repo(self.root)
        self.assertEqual(len(errs), 4, f"expected 4 domain leaks: {errs}")
        self.assertTrue(all(e.startswith("[R6]") for e in errs))

    def test_rule7_duplicate_sys_helpers(self) -> None:
        _write(
            self.root,
            "crates/mortis-merge/src/dup.rs",
            "fn open_dir_nofollow() {}\npub fn resolve_in_root_path() {}\n",
        )
        errs = arch.check_repo(self.root)
        self.assertEqual(len(errs), 2)
        self.assertTrue(all(e.startswith("[R7]") for e in errs))

    def test_rule8_phase1_fs_and_process_ban(self) -> None:
        _write(
            self.root,
            "crates/mortis-solver/src/policy/bad.rs",
            "pub fn f() { let _ = std::fs::read(\"a\"); }\n"
            "#[cfg(test)]\n"
            "mod tests { fn ok() { let _ = std::process::Command::new(\"x\"); } }\n"
            "pub fn after_test_mod() { let _ = std::process::id(); }\n",
        )
        _write(
            self.root,
            "crates/mortis-solver/src/universe/bad.rs",
            "// Pure module: never calls std::fs or std::process.\n"
            "use std::fs;\n",
        )
        errs = arch.check_repo(self.root)
        self.assertEqual(len(errs), 3, f"unexpected errors: {errs}")
        self.assertTrue(all(e.startswith("[R8]") for e in errs))
        self.assertTrue(any("policy/bad.rs:1" in e for e in errs))
        self.assertTrue(any("policy/bad.rs:4" in e for e in errs))
        self.assertTrue(any("universe/bad.rs:2" in e for e in errs))

        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            rc = arch.main(["--root", str(self.root)])
        self.assertEqual(rc, 1)
        self.assertIn("FAILED", err.getvalue())

    def test_rule8_single_line_cfg_test_literals_and_grouped_std_imports(self) -> None:
        # Passing: clean grouped std import + single-line #[cfg(test)] items + tricky literals
        # inside #[cfg(test)] blocks (char '{'/'}', raw strings r#"{"#, nested /* } */ comments).
        _write(
            self.root,
            "crates/mortis-solver/src/provider/clean.rs",
            "use std::{collections::BTreeMap, path::Path};\n"
            "use std::{\n"
            "    collections::HashSet,\n"
            "    fmt,\n"
            "};\n"
            "pub fn lifetime_ok<'a>(s: &'a str) -> &'a str { s }\n"
            "#[cfg(test)] use std::fs;\n"
            "#[cfg(test)] use std::{fs as tfs, process::Command};\n"
            "#[cfg(test)] mod t1 { fn a() { let _ = std::fs::read(\"x\"); } }\n"
            "#[cfg(test)]\n"
            "mod t2 {\n"
            "    fn tricky() {\n"
            "        let _ = ('{', '}', '\\u{7b}', b'{', r#\"{{{\"#, \"}}}}\");\n"
            "        /* nested /* }}}} */ {{{ */\n"
            "        let _ = std::process::id();\n"
            "    }\n"
            "}\n"
            "pub fn still_pure() {}\n",
        )
        self.assertEqual(arch.check_repo(self.root), [])

        # Failing: production leaks immediately after single-line #[cfg(test)] items, after
        # brace-tricky test blocks, and via single-line / multi-line / nested grouped `use std::{...}`.
        _write(
            self.root,
            "crates/mortis-solver/src/conflict/leaks.rs",
            "#[cfg(test)] mod one_line { fn t() { let _ = std::fs::read(\"x\"); } }\n"
            "pub fn leak_after_mod() { let _ = std::fs::read(\"a\"); }\n"
            "#[cfg(test)] use std::fs;\n"
            "pub fn leak_after_use() { let _ = std::process::id(); }\n"
            "#[cfg(test)]\n"
            "mod brace_literals {\n"
            "    fn t() { let _ = ('}', r#\"}}}\"#); }\n"
            "}\n"
            "pub fn leak_after_literals() { let _ = std::fs::metadata(\"/\"); }\n"
            "use std::{fs, path::Path};\n"
            "use std::{\n"
            "    collections::BTreeMap,\n"
            "    process::Command,\n"
            "};\n"
            "use std::{io::{self, Read}, fs::{File, OpenOptions}};\n",
        )
        errs = arch.check_repo(self.root)
        self.assertEqual(len(errs), 6, f"expected 6 R8 leaks: {errs}")
        self.assertTrue(all(e.startswith("[R8]") for e in errs))
        for lineno in (2, 4, 9, 10, 13, 15):
            self.assertTrue(
                any(f"conflict/leaks.rs:{lineno}:" in e for e in errs),
                f"missing leak on line {lineno}: {errs}",
            )


if __name__ == "__main__":
    unittest.main()
