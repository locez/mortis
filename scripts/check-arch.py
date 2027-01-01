#!/usr/bin/env python3
"""Stdlib-only architecture and anti-rot CI gate for mortis."""

from __future__ import annotations

import argparse
import re
import sys
import tomllib
from pathlib import Path
from typing import Iterator

PROD_LINE_LIMIT, EXPECTED_CRATES, TX_LINE_LIMIT, SEMANTICS_LINE_LIMIT = 1000, 9, 200, 300
ZERO_DEP_CRATES = ("mortis-kernel", "mortis-pms")
PHASE1_DIRS = ("policy", "universe", "provider", "conflict", "dag")

DEPGRAPH_RE = re.compile(r"\bdepgraph\.py:\d+")
KERNEL_DOMAIN_RE = re.compile(
    r"\b(?:Portage|Ebuild|Vdb|DepAtom|mortis_pms|mortis_store|USE_ORDER|PRESERVED_LIBS)"
)
SYS_DOMAIN_RE = re.compile(r"\b(?:mortis_pms|Ebuild|Vdb|DepAtom)")
DUP_SYS_FN_RE = re.compile(r"\bfn\s+(?:open_dir_nofollow|resolve_in_root\w*)\b")
PHASE1_IO_RE = re.compile(r"\bstd::(?:fs|process)\b")
STD_GROUP_START_RE = re.compile(r"\bstd::\{")
GROUP_TOKEN_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*|[{}(),;:]")
CFG_TEST_RE = re.compile(r"#\[\s*cfg\s*\((?![^\]]*\bnot\s*\(\s*test\s*\))[^\]]*\btest\b[^\]]*\)\s*\]")
ATTR_RE = re.compile(r"#\[[^\]]*\]")
CHAR_LIT_RE = re.compile(r"'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]+\}|.)|[^'\\])'")
RAW_START_RE = re.compile(r'(?<![A-Za-z0-9_])(?:[bc])?r(#*)"')
LINE_COMMENT_RE = re.compile(r"(?<!:)//.*")


def is_test_rs(rel: Path) -> bool:
    n = rel.name
    return (
        any(p in ("tests", "benches") for p in rel.parts)
        or n == "tests.rs" or n.startswith("tests_") or n.endswith("_tests.rs") or "_tests_" in n
    )


def strip_code(line: str) -> str:
    return LINE_COMMENT_RE.sub("", line)


def _strip_rust_lines(lines: list[str]) -> Iterator[tuple[int, str]]:
    """Yield (1-based lineno, code) with comments, strings, raw strings, and char literals blanked."""
    block, in_str, raw_h = 0, False, None
    for lineno, raw in enumerate(lines, 1):
        out, i, n = [], 0, len(raw)
        while i < n:
            if block:
                step = 1 if raw[i : i + 2] == "/*" else (-1 if raw[i : i + 2] == "*/" else 0)
                block, i = block + step, i + (2 if step else 1)
            elif raw_h is not None:
                if (pos := raw.find('"' + "#" * raw_h, i)) == -1:
                    break
                raw_h, i = None, pos + 1 + raw_h
                out.append(" ")
            elif in_str:
                if raw[i] == "\\":
                    i += 2
                elif raw[i] == '"':
                    in_str, i = False, i + 1
                    out.append(" ")
                else:
                    i += 1
            elif raw[i : i + 2] == "//":
                break
            elif raw[i : i + 2] == "/*":
                block, i = 1, i + 2
            elif raw[i] in "rbc" and (m := RAW_START_RE.match(raw, i)):
                raw_h, i = len(m.group(1)), m.end()
            elif raw[i] == '"':
                in_str, i = True, i + 1
            elif raw[i] == "'" and (m := CHAR_LIT_RE.match(raw, i)):
                out.append(" ")
                i = m.end()
            else:
                out.append(raw[i])
                i += 1
        yield lineno, "".join(out)


def iter_prod_lines(lines: list[str]) -> Iterator[tuple[int, str]]:
    """Yield (1-based lineno, sanitized_code) outside #[cfg(test)] items/modules."""
    pending, depth = False, 0
    for lineno, clean in _strip_rust_lines(lines):
        if depth > 0:
            depth = max(0, depth + clean.count("{") - clean.count("}"))
            continue
        text = CFG_TEST_RE.sub("", clean)
        if text != clean:
            pending = True
        if pending:
            if not (body := ATTR_RE.sub("", text).strip()):
                continue
            opens, closes = body.count("{"), body.count("}")
            if opens > closes:
                depth, pending = opens - closes, False
            elif ";" in body or (opens > 0 and opens == closes):
                pending = False
            continue
        yield lineno, clean


def _find_phase1_io(prod_lines: Iterator[tuple[int, str]]) -> list[tuple[int, str]]:
    """Detect direct (`std::fs`) and grouped/multi-line (`use std::{fs, ...}`) I/O."""
    hits, depth, at_start = [], 0, False
    for lineno, code in prod_lines:
        hits.extend((lineno, m.group(0)) for m in PHASE1_IO_RE.finditer(code))
        pos = 0
        while True:
            if depth == 0:
                if not (m := STD_GROUP_START_RE.search(code, pos)):
                    break
                depth, at_start, pos = 1, True, m.end()
            for tm in GROUP_TOKEN_RE.finditer(code, pos):
                tok = tm.group(0)
                if tok == "{":
                    depth, at_start = depth + 1, False
                elif tok == "}" or (depth == 1 and tok == ";"):
                    depth = 0 if tok == ";" else depth - 1
                    if depth <= 0:
                        depth, at_start, pos = 0, False, tm.end()
                        break
                elif depth == 1 and tok == ",":
                    at_start = True
                elif depth == 1 and at_start and tok[0].isalpha():
                    if tok in ("fs", "process"):
                        hits.append((lineno, f"std::{tok}"))
                    at_start = False
            else:
                break
    return hits


def _manifest_prod_deps(manifest: dict[str, object]) -> list[str]:
    targets = manifest.get("target")
    tables = [("", manifest)] + (
        [(f"target.{c}.", t) for c, t in sorted(targets.items()) if isinstance(t, dict)]
        if isinstance(targets, dict) else []
    )
    return [
        f"{pfx}{key}:{k}"
        for pfx, tbl in tables
        for key in ("dependencies", "build-dependencies")
        if isinstance(deps := tbl.get(key), dict)
        for k in sorted(deps)
    ]


def check_repo(root: Path) -> list[str]:
    errs, crates_dir = [], root / "crates"
    if len(manifests := sorted(crates_dir.glob("*/Cargo.toml"))) != EXPECTED_CRATES:
        errs.append(f"[R2] expected {EXPECTED_CRATES} crates, found {len(manifests)}")
    for crate in ZERO_DEP_CRATES:
        cargo = crates_dir / crate / "Cargo.toml"
        if not cargo.is_file():
            errs.append(f"[R3] missing {cargo.relative_to(root)}")
        elif deps := _manifest_prod_deps(tomllib.loads(cargo.read_text("utf-8"))):
            errs.append(f"[R3] {cargo.relative_to(root)} has dependencies: {deps}")
    for tag, rel, limit, inclusive in (
        ("[R3]", "crates/mortis-kernel/src/tx.rs", TX_LINE_LIMIT, False),
        ("[R4]", "docs/SEMANTICS.md", SEMANTICS_LINE_LIMIT, True),
    ):
        p = root / rel
        if not p.is_file():
            errs.append(f"{tag} missing {rel}")
        elif (n := len(p.read_text("utf-8").splitlines())) > limit or (not inclusive and n == limit):
            op = ">" if inclusive else ">="
            errs.append(f"{tag} {rel} has {n} lines ({op} {limit})")
    for path in sorted(crates_dir.rglob("*.rs")):
        if is_test_rs(rel := path.relative_to(root)):
            continue
        rs, lines = rel.as_posix(), path.read_text("utf-8").splitlines()
        if len(lines) >= PROD_LINE_LIMIT:
            errs.append(f"[R1] {rs} has {len(lines)} lines (>= {PROD_LINE_LIMIT})")
        in_k, in_s = rs.startswith("crates/mortis-kernel/src/"), rs.startswith("crates/mortis-store/src/sys/")
        in_p1 = any(rs.startswith(f"crates/mortis-solver/src/{d}/") for d in PHASE1_DIRS) and rs != "crates/mortis-solver/src/dag/download.rs"
        for ln, line in enumerate(lines, 1):
            if DEPGRAPH_RE.search(line):
                errs.append(f"[R5] {rs}:{ln}: depgraph.py line reference")
            if in_k and (m := KERNEL_DOMAIN_RE.search(line)):
                errs.append(f"[R6] {rs}:{ln}: domain symbol '{m.group(0)}' in mortis-kernel")
            if in_s and (m := SYS_DOMAIN_RE.search(line)):
                errs.append(f"[R6] {rs}:{ln}: domain symbol '{m.group(0)}' in mortis_store::sys")
            if not in_s and (m := DUP_SYS_FN_RE.search(strip_code(line))):
                errs.append(f"[R7] {rs}:{ln}: duplicate sys helper '{m.group(0)}'")
        if in_p1:
            errs.extend(f"[R8] {rs}:{ln}: '{sym}' in pure Phase-1 solver" for ln, sym in _find_phase1_io(iter_prod_lines(lines)))
    return errs


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check mortis architecture invariants.")
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent)
    if errs := check_repo(parser.parse_args(argv).root.resolve()):
        print("\n".join(errs), file=sys.stderr)
        print(f"check-arch: FAILED ({len(errs)} violation(s))", file=sys.stderr)
        return 1
    print("check-arch: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
