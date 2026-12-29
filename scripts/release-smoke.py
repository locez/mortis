#!/usr/bin/env python3
"""Lightweight runtime smoke test for released static musl mortis binaries.

Builds a self-contained synthetic Portage root under a temporary directory (no
host /etc/portage or /usr/share/portage required) and verifies core commands
against the compiled binary:
  resolve --json, weave --dry-run, prune --dry-run, search, show, use,
  doctor --json, deps, why, files, belongs, completions, --deselect -p.
"""

import argparse
import hashlib
import json
import os
import subprocess
import sys
import tempfile
from pathlib import Path


def _target_arch(target: str) -> str:
    if target.startswith("aarch64-") or target.startswith("arm64"):
        return "arm64"
    return "amd64"


def _write_pkg(repo: Path, pn: str, ver: str, rdepend: str = "", iuse: str = ""):
    pf = f"{pn}-{ver}"
    eb_lines = [
        "EAPI=8",
        f'DESCRIPTION="synthetic smoke package {pf}"',
        'SLOT="0"',
        'KEYWORDS="amd64 arm64"',
        'LICENSE="MIT"',
    ]
    if iuse:
        eb_lines.append(f'IUSE="{iuse}"')
    if rdepend:
        eb_lines.append(f'RDEPEND="{rdepend}"')
    eb_bytes = ("\n".join(eb_lines) + "\n").encode()
    pkg_dir = repo / "app-misc" / pn
    pkg_dir.mkdir(parents=True, exist_ok=True)
    (pkg_dir / f"{pf}.ebuild").write_bytes(eb_bytes)

    kv = [
        "DEFINED_PHASES=-",
        f"DESCRIPTION=synthetic smoke package {pf}",
        "EAPI=8",
        "KEYWORDS=amd64 arm64",
        "LICENSE=MIT",
        "SLOT=0",
        f"_md5_={hashlib.md5(eb_bytes).hexdigest()}",
    ]
    if iuse:
        kv.append(f"IUSE={iuse}")
    if rdepend:
        kv.append(f"RDEPEND={rdepend}")
    cache_dir = repo / "metadata/md5-cache/app-misc"
    cache_dir.mkdir(parents=True, exist_ok=True)
    (cache_dir / pf).write_text("\n".join(sorted(kv)) + "\n")


def _write_vdb(root: Path, pn: str, ver: str, counter: int, rdepend: str = "", contents: str = "", size: int = 0):
    pf = f"{pn}-{ver}"
    vdir = root / "var/db/pkg/app-misc" / pf
    vdir.mkdir(parents=True, exist_ok=True)
    fields = {
        "CATEGORY": "app-misc",
        "PF": pf,
        "SLOT": "0",
        "EAPI": "8",
        "KEYWORDS": "amd64 arm64",
        "DEFINED_PHASES": "-",
        "RDEPEND": rdepend,
        "COUNTER": str(counter),
        "SIZE": str(size),
        "repository": "smoke",
        "CONTENTS": contents,
    }
    for k, v in fields.items():
        (vdir / k).write_text(f"{v}\n" if v else "")


def run_smoke(mortis_bin: Path, target: str) -> int:
    arch = _target_arch(target)
    with tempfile.TemporaryDirectory(prefix="mortis-release-smoke-") as td:
        root = Path(td)
        repo = root / "repo"
        home = root / "home"
        for d in (
            root / "usr/share/portage/config/sets",
            root / "etc/portage/repos.conf",
            root / "var/db/pkg",
            root / "var/lib/portage",
            root / "var/cache/edb",
            root / "usr/bin",
            repo / "profiles/default",
            repo / "metadata",
            home,
        ):
            d.mkdir(parents=True, exist_ok=True)

        (root / "usr/share/portage/config/make.globals").write_text(
            'USE_ORDER="env:pkg:conf:defaults:pkginternal:features:repo:env.d"\n'
        )
        repos_conf = f"[DEFAULT]\nmain-repo = smoke\n\n[smoke]\nlocation = {repo}\n"
        (root / "usr/share/portage/config/repos.conf").write_text(repos_conf)
        (root / "etc/portage/repos.conf/repos.conf").write_text(repos_conf)
        (root / "etc/portage/make.conf").write_text(f'ACCEPT_KEYWORDS="{arch}"\nACCEPT_LICENSE="*"\n')

        (repo / "profiles/repo_name").write_text("smoke\n")
        (repo / "profiles/categories").write_text("app-misc\n")
        (repo / "profiles/arch.list").write_text("amd64\narm64\n")
        (repo / "profiles/use.desc").write_text("feat - synthetic smoke feature\n")
        (repo / "metadata/layout.conf").write_text("thin-manifests = true\ncache-formats = md5-dict\n")
        (repo / "profiles/default/eapi").write_text("8\n")
        (repo / "profiles/default/make.defaults").write_text(f'ARCH="{arch}"\nACCEPT_KEYWORDS="{arch}"\n')
        os.symlink(repo / "profiles/default", root / "etc/portage/make.profile")

        _write_pkg(repo, "smoke-lib", "1.0")
        _write_pkg(repo, "smoke-app", "1.0", "app-misc/smoke-lib", iuse="feat")
        _write_pkg(repo, "smoke-app", "2.0", "app-misc/smoke-lib", iuse="feat")

        payload = b"#!/bin/sh\necho smoke\n"
        (root / "usr/bin/smoke-app").write_bytes(payload)
        md5 = hashlib.md5(payload).hexdigest()
        contents = f"dir /usr\ndir /usr/bin\nobj /usr/bin/smoke-app {md5} 1700000000"

        _write_vdb(root, "smoke-lib", "1.0", counter=1)
        _write_vdb(root, "smoke-app", "1.0", counter=2, rdepend="app-misc/smoke-lib", contents=contents, size=len(payload))
        (root / "var/lib/portage/world").write_text("app-misc/smoke-app\n")

        env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(home),
            "XDG_CACHE_HOME": str(home / ".cache"),
            "NO_COLOR": "1",
        }
        common = ["--ignore-default-opts", "--config-root", str(root), "--root", str(root)]

        def invoke(label: str, *args: str) -> str:
            proc = subprocess.run([str(mortis_bin), *args], env=env, text=True, capture_output=True)
            if proc.returncode != 0:
                raise RuntimeError(
                    f"[{label}] exited {proc.returncode}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}"
                )
            return proc.stdout

        res = json.loads(invoke("resolve", "resolve", *common, "--json", "-uDN", "@world"))
        cpvs = [a["cpv"] for a in res.get("actions", [])]
        if res.get("status") != "resolved" or cpvs != ["app-misc/smoke-app-2.0"]:
            raise RuntimeError(f"[resolve] unexpected plan: status={res.get('status')!r} actions={cpvs!r}")

        search_out = invoke("search", "search", *common, "smoke-app")
        if "app-misc/smoke-app" not in search_out:
            raise RuntimeError(f"[search] missing app-misc/smoke-app in:\n{search_out}")

        doc = json.loads(invoke("doctor", "doctor", *common, "--json"))
        if not doc.get("healthy") or doc.get("issue_count") != 0:
            raise RuntimeError(f"[doctor] expected healthy root, got: {doc}")

        deps_out = invoke("deps", "deps", *common, "app-misc/smoke-app")
        if "app-misc/smoke-lib" not in deps_out:
            raise RuntimeError(f"[deps] missing app-misc/smoke-lib in:\n{deps_out}")

        why_out = invoke("why", "why", *common, "app-misc/smoke-lib")
        if "app-misc/smoke-app" not in why_out:
            raise RuntimeError(f"[why] missing app-misc/smoke-app in:\n{why_out}")

        files_out = invoke("files", "files", *common, "app-misc/smoke-app")
        if "/usr/bin/smoke-app" not in files_out:
            raise RuntimeError(f"[files] missing /usr/bin/smoke-app in:\n{files_out}")

        belongs_out = invoke("belongs", "belongs", *common, "/usr/bin/smoke-app")
        if "app-misc/smoke-app" not in belongs_out:
            raise RuntimeError(f"[belongs] missing app-misc/smoke-app in:\n{belongs_out}")

        weave_dry = invoke("weave --dry-run", "weave", "--dry-run", *common, "-uDN", "@world")
        if "app-misc/smoke-app-2.0" not in weave_dry or "dry-run" not in weave_dry:
            raise RuntimeError(f"[weave --dry-run] unexpected output:\n{weave_dry}")

        prune_dry = json.loads(invoke("prune --dry-run", "prune", "--dry-run", *common, "--json"))
        if prune_dry.get("remove") != []:
            raise RuntimeError(f"[prune --dry-run] expected empty remove list, got: {prune_dry}")

        show_out = invoke("show", "show", *common, "app-misc/smoke-app")
        if "app-misc/smoke-app" not in show_out:
            raise RuntimeError(f"[show] missing app-misc/smoke-app in:\n{show_out}")

        use_out = invoke("use", "use", *common, "feat")
        if "synthetic smoke feature" not in use_out:
            raise RuntimeError(f"[use] missing feat description in:\n{use_out}")

        for shell in ("bash", "zsh", "fish"):
            comp_out = invoke(f"completions {shell}", "completions", shell)
            if "mortis" not in comp_out or len(comp_out.strip()) < 64:
                raise RuntimeError(f"[completions {shell}] unexpectedly short output")

        world_before = (root / "var/lib/portage/world").read_text()
        deselect_out = invoke("--deselect -p", "--deselect", "-p", *common, "app-misc/smoke-app")
        if "app-misc/smoke-app" not in deselect_out:
            raise RuntimeError(f"[--deselect -p] missing app-misc/smoke-app in:\n{deselect_out}")
        if (root / "var/lib/portage/world").read_text() != world_before:
            raise RuntimeError("[--deselect -p] unexpectedly mutated var/lib/portage/world")

    print(
        f"[OK] release smoke passed for {mortis_bin} (arch={arch}): "
        "resolve, weave --dry-run, prune --dry-run, search, show, use, doctor, "
        "deps, why, files, belongs, completions, --deselect -p"
    )
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--mortis", type=Path, required=True, help="Path to compiled mortis binary")
    ap.add_argument("--target", default="x86_64-unknown-linux-musl", help="Target triple (selects amd64/arm64)")
    args = ap.parse_args()
    mortis_bin = args.mortis.resolve()
    if not mortis_bin.is_file():
        print(f"error: mortis binary not found: {mortis_bin}", file=sys.stderr)
        return 2
    try:
        return run_smoke(mortis_bin, args.target)
    except Exception as exc:
        print(f"FAIL: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
