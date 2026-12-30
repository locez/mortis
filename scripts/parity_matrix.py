#!/usr/bin/env python3
"""Tier 2: Synthetic Disposable-Root SAT Matrix (PORTAGE_OVERRIDE_EPREFIX).

Builds a fully isolated ~30-package synthetic Gentoo repository, aged VDB,
local PKGDIR, and localhost HTTP PORTAGE_BINHOST under /tmp (zero root,
zero host VDB or /var/db/repos/gentoo leakage) and runs differential
SAT cells against real `emerge -pv`, comparing `(cpv, kind, slot, USE)`.
"""

import hashlib
import http.server
import json
import os
import platform
import re
import shutil
import threading
import time
from pathlib import Path

from parity_eapi import run_eapi_parity_cases
from parity_extra import (
    compare_sat_case,
    diff_common_sat_actions,
    parse_emerge_pc,
    parse_emerge_pv,
    parse_mortis_resolve,
    portage_nonroot_env,
    run_cmd,
    run_parallel_buffered,
    verify_mortis_unsat_json,
    write_synthetic_vdb,
)


def _host_arch() -> tuple[str, str]:
    mach = platform.machine().lower()
    if mach in ("aarch64", "arm64"):
        return "arm64", "aarch64-unknown-linux-gnu"
    return "amd64", "x86_64-pc-linux-gnu"


def _cpv_to_cp(cpv: str) -> str:
    cat, pf = cpv.split("/", 1)
    m = re.match(r"^(.*?)-\d", pf)
    return f"{cat}/{m.group(1)}" if m else cpv


def _write_ebuild_and_cache(
    repo: Path,
    cat: str,
    pf: str,
    *,
    eapi: str = "8",
    slot: str = "0",
    iuse: str = "",
    rdepend: str = "",
    depend: str = "",
    bdepend: str = "",
    pdepend: str = "",
    idepend: str = "",
    required_use: str = "",
    restrict: str = "",
    properties: str = "",
    license: str = "MIT",
    keywords: str = "amd64 arm64",
):
    pn = _cpv_to_cp(f"{cat}/{pf}").split("/", 1)[1]
    eb_dir = repo / cat / pn
    eb_dir.mkdir(parents=True, exist_ok=True)
    lines = [
        f"EAPI={eapi}",
        f'DESCRIPTION="synthetic parity package {cat}/{pf}"',
        f'SLOT="{slot}"',
        f'KEYWORDS="{keywords}"',
        f'LICENSE="{license}"',
    ]
    for key, val in (
        ("IUSE", iuse),
        ("RDEPEND", rdepend),
        ("DEPEND", depend),
        ("BDEPEND", bdepend),
        ("PDEPEND", pdepend),
        ("IDEPEND", idepend),
        ("REQUIRED_USE", required_use),
        ("RESTRICT", restrict),
        ("PROPERTIES", properties),
    ):
        if val:
            lines.append(f'{key}="{val}"')
    eb_bytes = ("\n".join(lines) + "\n").encode()
    (eb_dir / f"{pf}.ebuild").write_bytes(eb_bytes)

    cache_dir = repo / "metadata/md5-cache" / cat
    cache_dir.mkdir(parents=True, exist_ok=True)
    kv = {
        "DEFINED_PHASES": "-",
        "DESCRIPTION": f"synthetic parity package {cat}/{pf}",
        "EAPI": eapi,
        "KEYWORDS": keywords,
        "LICENSE": license,
        "SLOT": slot,
        "_md5_": hashlib.md5(eb_bytes).hexdigest(),
    }
    for key, val in (
        ("IUSE", iuse),
        ("RDEPEND", rdepend),
        ("DEPEND", depend),
        ("BDEPEND", bdepend),
        ("PDEPEND", pdepend),
        ("IDEPEND", idepend),
        ("REQUIRED_USE", required_use),
        ("RESTRICT", restrict),
        ("PROPERTIES", properties),
    ):
        if val:
            kv[key] = val
    (cache_dir / pf).write_text("\n".join(f"{k}={v}" for k, v in sorted(kv.items())) + "\n")


def _write_binpkg_catalog(base_dir: Path, arch: str, chost: str, specs: list[dict]):
    base_dir.mkdir(parents=True, exist_ok=True)
    blocks = []
    for sp in specs:
        cpv = sp["CPV"]
        cp = _cpv_to_cp(cpv)
        pf = cpv.split("/", 1)[1]
        bid = str(sp.get("BUILD_ID", 1))
        ext = sp.get("EXT", ".gpkg.tar")
        rel = Path(cp) / f"{pf}-{bid}{ext}"
        dest = base_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        payload = sp.get("PAYLOAD")
        if payload is None:
            payload = f"synthetic-gpkg:{cpv}:{bid}\n".encode()
        dest.write_bytes(payload)
        st = dest.stat()
        d = {
            "CPV": cpv,
            "BUILD_ID": bid,
            "BUILD_TIME": str(sp.get("BUILD_TIME", 1700000000)),
            "EAPI": sp.get("EAPI", "8"),
            "KEYWORDS": sp.get("KEYWORDS", arch),
            "LICENSE": sp.get("LICENSE", "MIT"),
            "SLOT": sp.get("SLOT", "0"),
            "CHOST": sp.get("CHOST", chost),
            "REPO": sp.get("REPO", "synth"),
            "USE": sp.get("USE", ""),
            "IUSE": sp.get("IUSE", ""),
            "DEFINED_PHASES": "-",
            "RDEPEND": sp.get("RDEPEND", ""),
            "DEPEND": sp.get("DEPEND", ""),
            "BDEPEND": sp.get("BDEPEND", ""),
            "PDEPEND": sp.get("PDEPEND", ""),
            "IDEPEND": sp.get("IDEPEND", ""),
            "PROPERTIES": sp.get("PROPERTIES", ""),
            "PATH": "" if sp.get("OMIT_PATH") else rel.as_posix(),
            "SIZE": str(st.st_size),
            "MD5": hashlib.md5(payload).hexdigest(),
            "SHA1": hashlib.sha1(payload).hexdigest(),
            "MTIME": str(sp.get("MTIME", int(st.st_mtime))),
        }
        blocks.append("\n".join(f"{k}: {v}" for k, v in d.items() if v != "" or k in ("USE", "IUSE")))
    (base_dir / "Packages").write_text(
        f"VERSION: 0\nTIMESTAMP: 1700000100\nPACKAGES: {len(blocks)}\n\n" + "\n\n".join(blocks) + "\n"
    )


def _mirror_portage_share(tmp_root: Path, repos_txt: str):
    """Mirror /usr/share/portage except config/repos.conf so host repos never leak."""
    host_portage_share = Path("/usr/share/portage")
    for item in host_portage_share.iterdir():
        if item.name != "config":
            os.symlink(item, tmp_root / "usr/share/portage" / item.name)
    for item in (host_portage_share / "config").iterdir():
        if item.name != "repos.conf":
            os.symlink(item, tmp_root / "usr/share/portage/config" / item.name)
    (tmp_root / "usr/share/portage/config/repos.conf").write_text(repos_txt)
    (tmp_root / "etc/portage/repos.conf/repos.conf").write_text(repos_txt)


def _setup_isolated_eprefix(tmp_root: Path, repo: Path, pkgdir: Path, binhost_url: str, arch: str, chost: str):
    for d in (
        tmp_root / "usr/share/portage/config",
        tmp_root / "etc/portage/repos.conf",
        tmp_root / "var/db/pkg",
        tmp_root / "var/lib/portage",
        tmp_root / "var/cache/edb",
        tmp_root / "var/tmp",
        tmp_root / "distfiles",
        repo / "profiles/default",
        repo / "metadata/md5-cache/app-misc",
        repo / "metadata/md5-cache/dev-libs",
    ):
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(tmp_root / "var/tmp", 0o1777)

    repos_txt = f"[DEFAULT]\nmain-repo = synth\n\n[synth]\nlocation = {repo}\n"
    _mirror_portage_share(tmp_root, repos_txt)

    (repo / "profiles/repo_name").write_text("synth\n")
    (repo / "profiles/categories").write_text("app-misc\ndev-libs\n")
    (repo / "profiles/arch.list").write_text("amd64\narm64\n")
    (repo / "profiles/profiles.desc").write_text("amd64 default stable\narm64 default stable\n")
    (repo / "profiles/use.desc").write_text(
        "alpha - synthetic alpha feature\n"
        "bar - synthetic bar feature\n"
        "ensurepip - synthetic ensurepip feature\n"
        "foo - synthetic foo feature\n"
    )
    (repo / "metadata/layout.conf").write_text("thin-manifests = true\ncache-formats = md5-dict\n")
    (repo / "profiles/default/eapi").write_text("8\n")
    (repo / "profiles/default/make.defaults").write_text(
        f'ARCH="{arch}"\nACCEPT_KEYWORDS="{arch}"\nCHOST="{chost}"\nUSE=""\n'
    )
    (repo / "profiles/default/packages").write_text("*app-misc/base-sys\n")
    os.symlink(repo / "profiles/default", tmp_root / "etc/portage/make.profile")

    (tmp_root / "etc/portage/make.conf").write_text(
        f'PORTAGE_TMPDIR="{tmp_root}/var/tmp"\n'
        f'PKGDIR="{pkgdir}"\n'
        f'DISTDIR="{tmp_root}/distfiles"\n'
        f'PORTAGE_BINHOST="{binhost_url}"\n'
        f'ACCEPT_KEYWORDS="{arch}"\n'
        'ACCEPT_LICENSE="*"\n'
        'FEATURES="-sandbox -usersandbox -userpriv -fakeroot -ipc-sandbox -network-sandbox '
        '-pid-sandbox -mount-sandbox -news -binpkg-request-signature binpkg-ignore-signature"\n'
    )
    # Classic Gentoo flat-file /etc/portage/package.use (scoped to dev-libs/flat-use-pkg so M01-M67 are unaffected).
    (tmp_root / "etc/portage/package.use").write_text(
        "# Classic Gentoo flat-file /etc/portage/package.use\n"
        "dev-libs/flat-use-pkg foo -bar\n"
    )


def _populate_fixture(tmp_root: Path, repo: Path, pkgdir: Path, binhost_dir: Path, arch: str, chost: str):
    eb = lambda pf, **kw: _write_ebuild_and_cache(repo, "app-misc", pf, **kw)
    eb_dl = lambda pf, **kw: _write_ebuild_and_cache(repo, "dev-libs", pf, **kw)
    vdb = lambda pf, **kw: write_synthetic_vdb(tmp_root, "app-misc", pf, repo="synth", with_bin=False, **kw)
    vdb_dl = lambda pf, **kw: write_synthetic_vdb(tmp_root, "dev-libs", pf, repo="synth", with_bin=False, **kw)

    # 1. @system base + installed python-like slot 3.14
    eb("base-sys-1.0")
    vdb("base-sys-1.0", counter=1)

    eb("py-sim-3.14.0", slot="3.14")
    vdb("py-sim-3.14.0", slot="3.14", counter=2)
    eb("py-sim-3.12.0", slot="3.12")
    eb("py-sim-3.11.0", slot="3.11", iuse="+ensurepip", pdepend="ensurepip? ( app-misc/ensurepip-sim )")
    eb("ensurepip-sim-1.0")

    # 2. Multi-layer chain: app-target -> mid-lib -> deep-lib -> newuse-only-lib -> base-sys
    #    Plus legacy-py-user under mid-lib for the exact 7-package frozen-BDEPEND screenshot replica!
    eb("newuse-only-lib-1.0", iuse="bar", rdepend="app-misc/base-sys")
    vdb("newuse-only-lib-1.0", iuse="", use="", rdepend="app-misc/base-sys", counter=3)

    eb("deep-lib-1.0", iuse="+foo", rdepend="app-misc/newuse-only-lib app-misc/base-sys")
    vdb("deep-lib-1.0", iuse="foo", use="", rdepend="app-misc/newuse-only-lib app-misc/base-sys", counter=4)

    eb("bdep-installed-1.0")
    eb("bdep-installed-2.0")
    vdb("bdep-installed-1.0", counter=5)

    eb("bdep-stale-1.0")
    eb("bdep-depcleaned-1.0")

    # legacy-py-user: frozen VDB requires uninstalled py-sim:3.11 (which PDEPENDs ensurepip-sim);
    # live repo updated to || ( py-sim:3.14 py-sim:3.12 ), satisfied by installed py-sim:3.14.
    eb("legacy-py-user-1.0", bdepend="|| ( app-misc/py-sim:3.14 app-misc/py-sim:3.12 )")
    vdb("legacy-py-user-1.0", bdepend="app-misc/py-sim:3.11", counter=6)

    # mid-lib stays at 1.0 so VDB dynamic-deps vs frozen-VDB BDEPEND is directly exercised in -uDN @world!
    eb(
        "mid-lib-1.0",
        rdepend="app-misc/deep-lib app-misc/legacy-py-user",
        bdepend="app-misc/bdep-installed app-misc/bdep-depcleaned || ( app-misc/py-sim:3.14 app-misc/py-sim:3.12 )",
    )
    vdb(
        "mid-lib-1.0",
        rdepend="app-misc/deep-lib app-misc/legacy-py-user",
        bdepend="app-misc/bdep-installed app-misc/bdep-stale app-misc/bdep-depcleaned || ( app-misc/py-sim:3.12 app-misc/py-sim:3.11 )",
        counter=7,
    )

    eb("app-target-1.0", rdepend="app-misc/mid-lib")
    eb("app-target-2.0", rdepend="app-misc/mid-lib")
    vdb("app-target-1.0", rdepend="app-misc/mid-lib", counter=8)

    # 3. Treecleaned package in @world (NO live ebuild in repo!) with uninstalled BDEPEND bdep-orphan
    eb("bdep-orphan-1.0")
    vdb("treecleaned-pkg-1.0", bdepend="app-misc/bdep-orphan", counter=9)

    # 4. := sub-slot bump (slot-lib 0/1 -> 0/2 + slot-consumer bound to :0/1=)
    eb("slot-lib-1.0", slot="0/1")
    eb("slot-lib-2.0", slot="0/2")
    vdb("slot-lib-1.0", slot="0/1", counter=10)
    eb("slot-consumer-1.0", rdepend="app-misc/slot-lib:=")
    vdb("slot-consumer-1.0", rdepend="app-misc/slot-lib:0/1=", counter=11)

    # 5. Soft (!), hard (!!), replacement, and protected (@system/@world) blockers + PDEPEND cycle
    eb("blk-provider-1.0")
    eb("blk-provider-2.0")
    vdb("blk-provider-1.0", counter=12)
    eb("blk-soft-1.0", rdepend="!<app-misc/blk-provider-2.0 app-misc/blk-provider")
    eb("blk-soft-ge-1.0", rdepend="!<app-misc/blk-provider-2.0 >=app-misc/blk-provider-2.0")
    eb("blk-hard-ge-1.0", rdepend="!!<app-misc/blk-provider-2.0 >=app-misc/blk-provider-2.0")
    eb("old-orphan-1.0")
    vdb("old-orphan-1.0", counter=13)
    eb("replaces-orphan-soft-1.0", rdepend="!app-misc/old-orphan")
    eb("replaces-orphan-hard-1.0", rdepend="!!app-misc/old-orphan")
    eb("blk-conflict-1.0", rdepend="!!app-misc/base-sys")
    eb("blk-soft-world-1.0", rdepend="!app-misc/app-target")

    eb("pdep-parent-1.0", pdepend="app-misc/pdep-child")
    eb("pdep-child-1.0", rdepend="app-misc/pdep-parent")

    # 6. Fresh-install || ( heavy light ) when light is already unconditionally pulled via PDEPEND
    eb("anyof-heavy-1.0")
    eb("anyof-light-1.0")
    eb("anyof-theme-1.0", rdepend="|| ( app-misc/anyof-heavy app-misc/anyof-light )")
    eb("anyof-top-1.0", rdepend="app-misc/anyof-theme", pdepend="app-misc/anyof-light")

    # 7. Local & remote binpkg targets (including USE-mismatch, rebuilt-binaries, and changed-deps)
    eb("local-only-bin-1.0")
    eb("remote-only-bin-1.0")
    eb("bin-use-pkg-1.0", iuse="+alpha")
    eb("rebuilt-newer-1.0")
    vdb("rebuilt-newer-1.0", counter=14, build_time=1700000000)
    eb("rebuilt-older-1.0")
    vdb("rebuilt-older-1.0", counter=15, build_time=1700000900)
    eb("rebuilt-same-1.0")
    vdb("rebuilt-same-1.0", counter=16, build_time=1700000000)
    eb("dep-drift-bin-1.0", rdepend="app-misc/base-sys app-misc/slot-lib:=")
    eb("stable-subslot-lib-1.0", slot="0/1")
    vdb("stable-subslot-lib-1.0", slot="0/1", counter=17)
    eb("slot-norm-bin-1.0", rdepend="app-misc/stable-subslot-lib:=")

    # 8. Separate dev-libs category for --exclude / --usepkg-* / --getbinpkg-* / --usepkg-exclude-live
    #    (kept outside @world and @system so existing M01-M49 @world cases remain untouched).
    eb_dl("excl-foo-1.0")
    eb_dl("excl-foo-2.0")
    vdb_dl("excl-foo-1.0", counter=18)
    eb_dl("excl-bar-1.0")
    eb_dl("excl-bar-2.0")
    vdb_dl("excl-bar-1.0", counter=19)
    eb_dl("excl-ver-1.5")
    eb_dl("excl-ver-2.0")
    eb_dl("excl-slot-1.0", slot="1")
    eb_dl("excl-slot-1.1", slot="1")
    vdb_dl("excl-slot-1.0", slot="1", counter=20)
    eb_dl("excl-slot-2.0", slot="2")
    eb_dl("excl-slot-2.1", slot="2")
    vdb_dl("excl-slot-2.0", slot="2", counter=21)
    eb_dl("excl-req-dep-1.0")
    eb_dl("excl-consumer-1.0", rdepend="dev-libs/excl-req-dep")
    eb_dl("dual-bin-1.0")
    eb_dl("remote-bin-a-1.0")
    eb_dl("remote-bin-b-1.0")
    eb_dl("live-bin-9999", properties="live")

    # 9. EAPI 8 IDEPEND (source + binpkg retention vs BDEPEND drop) & flat-file /etc/portage/package.use
    eb_dl("idep-tool-1.0")
    eb_dl("idep-btool-1.0")
    eb_dl("idep-opt-tool-1.0")
    eb_dl(
        "idep-consumer-1.0",
        iuse="+foo",
        bdepend="dev-libs/idep-btool",
        idepend="dev-libs/idep-tool foo? ( dev-libs/idep-opt-tool )",
        rdepend="app-misc/base-sys",
    )
    eb_dl("flat-use-dep-foo-1.0")
    eb_dl("flat-use-dep-bar-1.0")
    eb_dl(
        "flat-use-pkg-1.0",
        iuse="foo +bar",
        rdepend="foo? ( dev-libs/flat-use-dep-foo ) bar? ( dev-libs/flat-use-dep-bar )",
        idepend="foo? ( dev-libs/idep-tool )",
    )

    (tmp_root / "var/lib/portage/world").write_text(
        "app-misc/app-target\n"
        "app-misc/py-sim\n"
        "app-misc/treecleaned-pkg\n"
        "app-misc/slot-consumer\n"
    )

    _write_binpkg_catalog(
        pkgdir,
        arch,
        chost,
        [
            {"CPV": "app-misc/app-target-2.0", "BUILD_ID": 1, "BUILD_TIME": 1700000000, "RDEPEND": "app-misc/mid-lib"},
            {"CPV": "app-misc/local-only-bin-1.0", "BUILD_ID": 1, "BUILD_TIME": 1700000000},
            {"CPV": "app-misc/bin-use-pkg-1.0", "BUILD_ID": 1, "BUILD_TIME": 1700000000, "IUSE": "+alpha", "USE": ""},
            {"CPV": "dev-libs/excl-foo-2.0", "BUILD_ID": 1, "BUILD_TIME": 1700000000},
            {"CPV": "dev-libs/excl-bar-2.0", "BUILD_ID": 1, "BUILD_TIME": 1700000000},
            {"CPV": "dev-libs/dual-bin-1.0", "BUILD_ID": 1, "BUILD_TIME": 1700000000},
            {"CPV": "dev-libs/live-bin-9999", "BUILD_ID": 1, "BUILD_TIME": 1700000000, "PROPERTIES": "live"},
            {
                "CPV": "dev-libs/idep-consumer-1.0",
                "BUILD_ID": 1,
                "BUILD_TIME": 1700000000,
                "IUSE": "+foo",
                "USE": "foo",
                "BDEPEND": "dev-libs/idep-btool",
                "IDEPEND": "dev-libs/idep-tool foo? ( dev-libs/idep-opt-tool )",
                "RDEPEND": "app-misc/base-sys",
            },
        ],
    )
    _write_binpkg_catalog(
        binhost_dir,
        arch,
        chost,
        [
            {"CPV": "app-misc/app-target-2.0", "BUILD_ID": 2, "BUILD_TIME": 1700000100, "RDEPEND": "app-misc/mid-lib"},
            {"CPV": "app-misc/remote-only-bin-1.0", "BUILD_ID": 1, "BUILD_TIME": 1700000000},
            {"CPV": "app-misc/bin-use-pkg-1.0", "BUILD_ID": 2, "BUILD_TIME": 1700000100, "IUSE": "+alpha", "USE": ""},
            {"CPV": "app-misc/rebuilt-newer-1.0", "BUILD_ID": 2, "BUILD_TIME": 1700000500},
            {"CPV": "app-misc/rebuilt-older-1.0", "BUILD_ID": 1, "BUILD_TIME": 1700000100},
            {"CPV": "app-misc/rebuilt-same-1.0", "BUILD_ID": 1, "BUILD_TIME": 1700000000},
            {"CPV": "app-misc/dep-drift-bin-1.0", "BUILD_ID": 1, "BUILD_TIME": 1700000100, "RDEPEND": "app-misc/base-sys"},
            {"CPV": "app-misc/slot-norm-bin-1.0", "BUILD_ID": 1, "BUILD_TIME": 1700000100, "RDEPEND": "app-misc/stable-subslot-lib:0/1="},
            {"CPV": "dev-libs/excl-foo-2.0", "BUILD_ID": 2, "BUILD_TIME": 1700000100},
            {"CPV": "dev-libs/excl-bar-2.0", "BUILD_ID": 2, "BUILD_TIME": 1700000100},
            {"CPV": "dev-libs/dual-bin-1.0", "BUILD_ID": 2, "BUILD_TIME": 1700000200},
            {"CPV": "dev-libs/remote-bin-a-1.0", "BUILD_ID": 1, "BUILD_TIME": 1700000100},
            {"CPV": "dev-libs/remote-bin-b-1.0", "BUILD_ID": 1, "BUILD_TIME": 1700000100},
            {"CPV": "dev-libs/live-bin-9999", "BUILD_ID": 2, "BUILD_TIME": 1700000100, "PROPERTIES": "live"},
            {
                "CPV": "dev-libs/idep-consumer-1.0",
                "BUILD_ID": 2,
                "BUILD_TIME": 1700000100,
                "IUSE": "+foo",
                "USE": "foo",
                "BDEPEND": "dev-libs/idep-btool",
                "IDEPEND": "dev-libs/idep-tool foo? ( dev-libs/idep-opt-tool )",
                "RDEPEND": "app-misc/base-sys",
            },
        ],
    )


# Documented intentional mortis improvements over Portage 3.0.83:
# 1. Non-deep soft blocker (`M24`): mortis SAT auto-upgrades `blk-provider 1.0 -> 2.0`
#    instead of erroring out like Portage's non-deep depgraph.
# 2. Versioned `--exclude` (`M54`): mortis accepts version operators in `--exclude`
#    whereas Portage `_find_bad_atoms(less_strict=False)` rejects them (rc=2).


def _verify_nondeep_blocker_sat_upgrade(
    name: str,
    e_cmd: list[str],
    m_cmd: list[str],
    *,
    emerge_env: dict,
    mortis_env: dict,
) -> list[str]:
    """Assert mortis's intentional SAT blocker auto-upgrade on non-deep `-1 blk-soft`."""
    pe = run_cmd(e_cmd, env=emerge_env)
    pm = run_cmd(m_cmd, env=mortis_env)
    if pe.returncode == 0:
        msg = f"[{name}] expected emerge non-deep blocker failure, got rc=0"
        print(f"  [FAIL] {msg}")
        return [msg]
    if pm.returncode != 0:
        msg = f"[{name}] expected mortis SAT upgrade rc=0, got rc={pm.returncode}"
        print(f"  [FAIL] {msg}")
        return [msg]
    m_norm = {c: (v["kind"], v["slot"], v["repo"]) for c, v in parse_mortis_resolve(pm.stdout).items()}
    want = {
        "app-misc/blk-provider-2.0": ("ebuild", "0", "synth"),
        "app-misc/blk-soft-1.0": ("ebuild", "0", "synth"),
    }
    if m_norm != want:
        msg = f"[{name}] unexpected mortis plan: got={m_norm} want={want}"
        print(f"  [FAIL] {msg}")
        return [msg]
    print(f"  [OK] {name}: 2 actions exact match (intentional SAT upgrade: emerge rc={pe.returncode}, mortis upgrades blk-provider 1.0->2.0)")
    return []


def _verify_versioned_exclude_extension(
    name: str,
    e_cmd: list[str],
    m_cmd: list[str],
    *,
    emerge_env: dict,
    mortis_env: dict,
) -> list[str]:
    """Assert mortis's intentional superset allowing versioned atoms in `--exclude`.

    Portage 3.0.83 `_emerge/main.py:_find_bad_atoms(less_strict=False)` rejects
    version operators in `--exclude` (rc=2), whereas `mortis` accepts versioned
    atoms like `>=dev-libs/excl-ver-2.0` and resolves the highest non-excluded
    version (`dev-libs/excl-ver-1.5`).
    """
    pe = run_cmd(e_cmd, env=emerge_env)
    pm = run_cmd(m_cmd, env=mortis_env)
    if pe.returncode != 2:
        msg = f"[{name}] expected emerge versioned --exclude rejection rc=2, got rc={pe.returncode}"
        print(f"  [FAIL] {msg}")
        return [msg]
    if pm.returncode != 0:
        msg = f"[{name}] expected mortis versioned --exclude rc=0, got rc={pm.returncode}"
        print(f"  [FAIL] {msg}")
        return [msg]
    m_norm = {c: (v["kind"], v["slot"], v["repo"]) for c, v in parse_mortis_resolve(pm.stdout).items()}
    want = {"dev-libs/excl-ver-1.5": ("ebuild", "0", "synth")}
    if m_norm != want:
        msg = f"[{name}] unexpected mortis plan: got={m_norm} want={want}"
        print(f"  [FAIL] {msg}")
        return [msg]
    print(f"  [OK] {name}: 1 actions exact match (intentional versioned --exclude superset: emerge rc={pe.returncode}, mortis selects excl-ver-1.5)")
    return []


def _run_eapi5_profile_set_cases(
    mortis_bin: Path,
    base: Path,
    arch: str,
    chost: str,
    nonroot: dict,
) -> list[str]:
    """Verify EAPI 5 `profile-formats = portage-2 profile-set` `@profile` vs `@system` parity."""
    sub = base / "eapi5_profile_set"
    eprefix = sub / "eprefix"
    repo = sub / "repo"
    for d in (
        eprefix / "usr/share/portage/config",
        eprefix / "etc/portage/repos.conf",
        eprefix / "var/db/pkg",
        eprefix / "var/lib/portage",
        eprefix / "var/cache/edb",
        eprefix / "var/tmp",
        repo / "profiles/default",
        repo / "metadata/md5-cache/app-misc",
    ):
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(eprefix / "var/tmp", 0o1777)

    repos_txt = f"[DEFAULT]\nmain-repo = synth-eapi5\n\n[synth-eapi5]\nlocation = {repo}\n"
    _mirror_portage_share(eprefix, repos_txt)
    (repo / "profiles/repo_name").write_text("synth-eapi5\n")
    (repo / "profiles/categories").write_text("app-misc\n")
    (repo / "profiles/arch.list").write_text("amd64\narm64\n")
    (repo / "profiles/profiles.desc").write_text("amd64 default stable\narm64 default stable\n")
    (repo / "metadata/layout.conf").write_text(
        "masters =\nthin-manifests = true\ncache-formats = md5-dict\nprofile-formats = portage-2 profile-set\n"
    )
    (repo / "profiles/default/eapi").write_text("5\n")
    (repo / "profiles/default/make.defaults").write_text(
        f'ARCH="{arch}"\nACCEPT_KEYWORDS="{arch}"\nCHOST="{chost}"\nUSE=""\n'
    )
    (repo / "profiles/default/packages").write_text("*app-misc/sys-only\napp-misc/prof-only\n")
    os.symlink(repo / "profiles/default", eprefix / "etc/portage/make.profile")
    (eprefix / "etc/portage/make.conf").write_text(
        f'PORTAGE_TMPDIR="{eprefix}/var/tmp"\n'
        f'ACCEPT_KEYWORDS="{arch}"\n'
        'ACCEPT_LICENSE="*"\n'
        'FEATURES="-sandbox -usersandbox -userpriv -fakeroot -ipc-sandbox -network-sandbox '
        '-pid-sandbox -mount-sandbox -news"\n'
    )
    _write_ebuild_and_cache(repo, "app-misc", "sys-only-1.0")
    _write_ebuild_and_cache(repo, "app-misc", "prof-only-1.0")

    base_env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("ROOT", "PORTAGE_CONFIGROOT", "EPREFIX", "PORTAGE_OVERRIDE_EPREFIX")
    }
    emerge_env = {**base_env, **nonroot, "PORTAGE_OVERRIDE_EPREFIX": str(eprefix)}

    failures = []
    for name, target in (
        ("M75-eapi5-profile-set", "@profile"),
        ("M76-eapi5-profile-set-system", "@system"),
        ("M77-eapi5-profile-set-world", "@world"),
    ):
        e_cmd = ["emerge", "-pv", "--color=n", "--ignore-default-opts", "--dynamic-deps=n", target]
        m_cmd = [
            str(mortis_bin),
            "resolve",
            "--ignore-default-opts",
            "--json",
            "--dynamic-deps=n",
            target,
        ]
        failures.extend(
            compare_sat_case(
                name,
                e_cmd,
                m_cmd,
                emerge_env=emerge_env,
                mortis_env=emerge_env,
                check_repo=True,
            )
        )
    return failures


def run_matrix_suite(mortis_bin: Path, workdir: Path, jobs: int = 1) -> list[str]:
    print("=== Tier 2: Synthetic Disposable-Root SAT Matrix (PORTAGE_OVERRIDE_EPREFIX) ===")
    base = workdir / "sat_matrix"
    shutil.rmtree(base, ignore_errors=True)
    tmp_root = base / "eprefix"
    repo = base / "repo"
    pkgdir = base / "pkgdir"
    binhost_dir = base / "binhost_srv"
    binhost_dir.mkdir(parents=True, exist_ok=True)
    arch, chost = _host_arch()

    class BinhostHandler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(binhost_dir), **kwargs)

        def log_message(self, format, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), BinhostHandler)
    port = srv.server_address[1]
    srv_thread = threading.Thread(target=srv.serve_forever, daemon=True)
    srv_thread.start()
    binhost_url = f"http://127.0.0.1:{port}/"

    try:
        _setup_isolated_eprefix(tmp_root, repo, pkgdir, binhost_url, arch, chost)
        _populate_fixture(tmp_root, repo, pkgdir, binhost_dir, arch, chost)

        nonroot = portage_nonroot_env()
        clean_env = {
            k: v
            for k, v in os.environ.items()
            if k not in ("ROOT", "PORTAGE_CONFIGROOT", "EPREFIX", "PORTAGE_OVERRIDE_EPREFIX")
        }
        emerge_env = {**clean_env, **nonroot, "PORTAGE_OVERRIDE_EPREFIX": str(tmp_root)}
        mortis_env = emerge_env

        cases = [
            # Non-deep single-target & sub-slot cascade
            ("M01-nondeep-bare", ["--dynamic-deps=n", "app-misc/app-target"]),
            ("M02-nondeep-1-dyn-n", ["-1", "--dynamic-deps=n", "app-misc/app-target"]),
            ("M03-nondeep-1-dyn-y", ["-1", "--dynamic-deps=y", "app-misc/app-target"]),
            ("M04-nondeep-u1-dyn-n", ["-u1", "--dynamic-deps=n", "app-misc/app-target"]),
            ("M05-nondeep-u1-dyn-y", ["-u1", "--dynamic-deps=y", "app-misc/app-target"]),
            ("M06-nondeep-subslot-cascade", ["-1", "--dynamic-deps=n", "app-misc/slot-lib"]),
            # Non-deep @world
            ("M07-nondeep-world-u-dyn-n", ["-u", "--dynamic-deps=n", "@world"]),
            ("M08-nondeep-world-u-dyn-y", ["-u", "--dynamic-deps=y", "@world"]),
            # Deep @world: --dynamic-deps x -N / -U / plain -uD
            ("M09-deep-uDN-dyn-n", ["-uDN", "--dynamic-deps=n", "@world"]),
            ("M10-deep-uDN-dyn-y", ["-uDN", "--dynamic-deps=y", "@world"]),
            ("M11-deep-uDU-dyn-n", ["-uDU", "--dynamic-deps=n", "@world"]),
            ("M12-deep-uDU-dyn-y", ["-uDU", "--dynamic-deps=y", "@world"]),
            ("M13-deep-uD-no-use", ["-uD", "--dynamic-deps=n", "@world"]),
            # Deep @world: --with-bdeps=y|n x --dynamic-deps=n|y (frozen VDB ghosts + py-sim multi-slot + treecleaned)
            ("M14-deep-bdeps-y-dyn-n", ["-uDN", "--with-bdeps=y", "--dynamic-deps=n", "@world"]),
            ("M15-deep-bdeps-y-dyn-y", ["-uDN", "--with-bdeps=y", "--dynamic-deps=y", "@world"]),
            ("M16-deep-bdeps-n-dyn-n", ["-uDN", "--with-bdeps=n", "--dynamic-deps=n", "@world"]),
            ("M17-deep-bdeps-n-dyn-y", ["-uDN", "--with-bdeps=n", "--dynamic-deps=y", "@world"]),
            # --noreplace (-n), PDEPEND cycle, --emptytree (-e)
            ("M18-noreplace-installed", ["-n", "--dynamic-deps=n", "app-misc/app-target"]),
            ("M19-noreplace-uninstalled-pdep", ["-n", "--dynamic-deps=n", "app-misc/pdep-parent"]),
            ("M20-emptytree-target", ["-e", "-1", "--dynamic-deps=n", "app-misc/app-target"]),
            # Blockers: soft (!), hard (!!), orphan uninstall, and protected @system/@world conflicts
            ("M21-blocker-soft-upgrade", ["-1", "--dynamic-deps=n", "app-misc/blk-soft-ge"]),
            ("M22-blocker-hard-upgrade", ["-1", "--dynamic-deps=n", "app-misc/blk-hard-ge"]),
            ("M23-blocker-soft-uD1", ["-uD1", "--dynamic-deps=n", "app-misc/blk-soft"]),
            ("M24-blocker-soft-nondeep", ["-1", "--dynamic-deps=n", "app-misc/blk-soft"]),
            ("M25-blocker-soft-orphan-uninstall", ["-1", "--dynamic-deps=n", "app-misc/replaces-orphan-soft"]),
            ("M26-blocker-hard-orphan-unsat", ["-1", "--dynamic-deps=n", "app-misc/replaces-orphan-hard"]),
            ("M27-blocker-hard-system-unsat", ["-1", "--dynamic-deps=n", "app-misc/blk-conflict"]),
            ("M28-blocker-soft-world-unsat", ["-1", "--dynamic-deps=n", "app-misc/blk-soft-world"]),
            # Fresh-install || ( ... ) preferring already-required branch in graph
            ("M29-anyof-in-graph-fresh", ["-1", "--dynamic-deps=n", "app-misc/anyof-top"]),
            # Local & remote binpkg x --with-bdeps x --binpkg-respect-use
            ("M30-binpkg-local-uDNk", ["-uDNk", "--dynamic-deps=n", "@world"]),
            ("M31-binpkg-local-uDNk-bdeps-y", ["-uDNk", "--with-bdeps=y", "--dynamic-deps=y", "@world"]),
            ("M32-binpkg-local-1K", ["-1K", "--dynamic-deps=n", "app-misc/local-only-bin"]),
            ("M33-binpkg-remote-uDNg", ["-uDNg", "--dynamic-deps=n", "@world"]),
            ("M34-binpkg-remote-1g", ["-1g", "--dynamic-deps=n", "app-misc/remote-only-bin"]),
            ("M35-binpkg-remote-1G", ["-1G", "--dynamic-deps=n", "app-misc/remote-only-bin"]),
            ("M36-binpkg-use-y-local", ["-1k", "--binpkg-respect-use=y", "--dynamic-deps=n", "app-misc/bin-use-pkg"]),
            ("M37-binpkg-use-n-local", ["-1k", "--binpkg-respect-use=n", "--dynamic-deps=n", "app-misc/bin-use-pkg"]),
            ("M38-binpkg-use-y-remote", ["-1g", "--binpkg-respect-use=y", "--dynamic-deps=n", "app-misc/bin-use-pkg"]),
            ("M39-binpkg-use-n-remote", ["-1g", "--binpkg-respect-use=n", "--dynamic-deps=n", "app-misc/bin-use-pkg"]),
            # --rebuilt-binaries (auto on -uDNG for newer & older BUILD_TIME, off on -uDNg, explicit =y/=n)
            (
                "M40-rebuilt-binaries-uDNG-auto",
                ["-uDNG", "--dynamic-deps=n", "app-misc/rebuilt-newer", "app-misc/rebuilt-older", "app-misc/rebuilt-same"],
            ),
            (
                "M41-rebuilt-binaries-uDNg-auto-off",
                ["-uDNg", "--dynamic-deps=n", "app-misc/rebuilt-newer", "app-misc/rebuilt-older", "app-misc/rebuilt-same"],
            ),
            (
                "M42-rebuilt-binaries-uDNg-explicit-y",
                [
                    "-uDNg", "--rebuilt-binaries=y", "--dynamic-deps=n",
                    "app-misc/rebuilt-newer", "app-misc/rebuilt-older", "app-misc/rebuilt-same",
                ],
            ),
            (
                "M43-rebuilt-binaries-uDNG-explicit-n",
                [
                    "-uDNG", "--rebuilt-binaries=n", "--dynamic-deps=n",
                    "app-misc/rebuilt-newer", "app-misc/rebuilt-older", "app-misc/rebuilt-same",
                ],
            ),
            # --binpkg-changed-deps (auto under -1g for dyn=n & dyn=y, off under -1G, explicit =y/=n, := strip_slots)
            ("M44-binpkg-changed-deps-auto-dyn-n", ["-1g", "--dynamic-deps=n", "app-misc/dep-drift-bin"]),
            ("M45-binpkg-changed-deps-auto-dyn-y", ["-1g", "--dynamic-deps=y", "app-misc/dep-drift-bin"]),
            ("M46-binpkg-changed-deps-explicit-n", ["-1g", "--binpkg-changed-deps=n", "--dynamic-deps=n", "app-misc/dep-drift-bin"]),
            ("M47-binpkg-changed-deps-1G-auto-off", ["-1G", "--dynamic-deps=n", "app-misc/dep-drift-bin"]),
            ("M48-binpkg-changed-deps-1G-explicit-y", ["-1G", "--binpkg-changed-deps=y", "--dynamic-deps=n", "app-misc/dep-drift-bin"]),
            ("M49-binpkg-changed-deps-subslot-norm", ["-1g", "--dynamic-deps=n", "app-misc/slot-norm-bin"]),
            # --exclude (installed @world exemption, bare name, wildcard, slot atom, versioned extension, required-dep UNSAT)
            ("M50-exclude-world-keep-installed", ["-uDN", "--with-bdeps=n", "--dynamic-deps=n", "--exclude", "app-misc/app-target", "@world"]),
            ("M51-exclude-bare-name", ["-uDN", "--with-bdeps=n", "--dynamic-deps=n", "--exclude", "app-target", "@world"]),
            ("M52-exclude-wildcard-cat", ["-u1", "--dynamic-deps=n", "--exclude", "dev-libs/*", "dev-libs/excl-foo", "app-misc/app-target"]),
            ("M53-exclude-slot-atom", ["-u1", "--dynamic-deps=n", "--exclude", "dev-libs/excl-slot:2", "dev-libs/excl-slot:1", "dev-libs/excl-slot:2"]),
            ("M54-exclude-versioned-atom", ["-1", "--dynamic-deps=n", "--exclude", ">=dev-libs/excl-ver-2.0", "dev-libs/excl-ver"]),
            ("M55-exclude-required-dep-unsat", ["-1", "--dynamic-deps=n", "--exclude", "dev-libs/excl-req-dep", "dev-libs/excl-consumer"]),
            # --usepkg-exclude & --usepkg-include (binary/source split, whitelist, combined, exact-overlap cancel, exclude-wins)
            ("M56-usepkg-exclude-split-k", ["-1k", "--dynamic-deps=n", "--usepkg-exclude", "dev-libs/excl-bar", "dev-libs/excl-foo", "dev-libs/excl-bar"]),
            ("M57-usepkg-include-whitelist-g", ["-1g", "--dynamic-deps=n", "--usepkg-include", "dev-libs/excl-foo", "dev-libs/excl-foo", "dev-libs/excl-bar"]),
            (
                "M58-usepkg-include-cat-exclude-pkg-g",
                [
                    "-1g", "--dynamic-deps=n",
                    "--usepkg-include", "dev-libs/*",
                    "--usepkg-exclude", "dev-libs/excl-bar",
                    "dev-libs/excl-foo", "dev-libs/excl-bar", "app-misc/app-target",
                ],
            ),
            (
                "M59-usepkg-exact-overlap-cancel-k",
                [
                    "-1k", "--dynamic-deps=n",
                    "--usepkg-exclude", "dev-libs/excl-foo",
                    "--usepkg-include", "dev-libs/excl-foo",
                    "dev-libs/excl-foo",
                ],
            ),
            (
                "M60-usepkg-exclude-wins-over-include-k",
                [
                    "-1k", "--dynamic-deps=n",
                    "--usepkg-exclude", "*/*",
                    "--usepkg-include", "dev-libs/excl-foo",
                    "dev-libs/excl-foo",
                ],
            ),
            # --getbinpkg-exclude & --getbinpkg-include (remote gated while local $PKGDIR stays usable under -kg)
            ("M61-getbinpkg-exclude-local-fallback-kg", ["-1kg", "--dynamic-deps=n", "--getbinpkg-exclude", "dev-libs/*", "dev-libs/dual-bin", "dev-libs/remote-bin-a"]),
            (
                "M62-getbinpkg-include-remote-split-kg",
                [
                    "-1kg", "--dynamic-deps=n",
                    "--getbinpkg-include", "dev-libs/remote-bin-a",
                    "dev-libs/dual-bin", "dev-libs/remote-bin-a", "dev-libs/remote-bin-b",
                ],
            ),
            # --usepkg-exclude-live (default disabled vs =y fallback to source vs =y under -G UNSAT)
            ("M63-usepkg-exclude-live-default-g", ["-1g", "--dynamic-deps=n", "dev-libs/live-bin"]),
            ("M64-usepkg-exclude-live-y-g", ["-1g", "--usepkg-exclude-live=y", "--dynamic-deps=n", "dev-libs/live-bin"]),
            ("M65-usepkg-exclude-live-y-G-unsat", ["-1G", "--usepkg-exclude-live=y", "--dynamic-deps=n", "dev-libs/live-bin"]),
            # EAPI 8 IDEPEND (kept for binpkg while BDEPEND drops; mandatory under -K; USE-conditional)
            ("M68-idepend-source-1", ["-1", "--dynamic-deps=n", "dev-libs/idep-consumer"]),
            ("M69-idepend-binpkg-local-1k", ["-1k", "--dynamic-deps=n", "dev-libs/idep-consumer"]),
            ("M70-idepend-binpkg-remote-1g", ["-1g", "--dynamic-deps=n", "dev-libs/idep-consumer"]),
            ("M71-idepend-binpkg-only-1K", ["-1K", "--dynamic-deps=n", "dev-libs/idep-consumer"]),
            ("M72-idepend-with-bdeps-n", ["-1", "--with-bdeps=n", "--dynamic-deps=n", "dev-libs/idep-consumer"]),
            # Classic flat-file /etc/portage/package.use (+ conditional RDEPEND and IDEPEND)
            ("M73-flat-file-package-use", ["-1", "--dynamic-deps=n", "dev-libs/flat-use-pkg"]),
        ]

        # Cases exercising EMERGE_DEFAULT_OPTS inheritance (run without --ignore-default-opts).
        default_opts_cases = [
            (
                "M66-default-opts-exclude-and-usepkg-exclude",
                ["-u1k", "--dynamic-deps=n", "app-misc/app-target", "dev-libs/excl-foo", "dev-libs/excl-bar"],
                "--exclude=app-misc/app-target --usepkg-exclude=dev-libs/excl-bar",
            ),
            (
                "M67-default-opts-prepend-cli-exclude",
                ["-u1k", "--dynamic-deps=n", "--exclude", "dev-libs/excl-foo", "app-misc/app-target", "dev-libs/excl-foo", "dev-libs/excl-bar"],
                "--exclude=app-misc/app-target --usepkg-exclude=dev-libs/excl-bar",
            ),
        ]

        # Pre-create Portage's remote binhost cache dir so concurrent `-g` queries never race on mkdir.
        (tmp_root / "var/cache/edb/binhost/127.0.0.1").mkdir(parents=True, exist_ok=True)

        case_tasks = []
        for name, flags in cases:
            e_cmd = ["emerge", "-pv", "--color=n", "--ignore-default-opts", *flags]
            m_cmd = [
                str(mortis_bin),
                "resolve",
                "--ignore-default-opts",
                "--json",
                *flags,
            ]
            if name == "M24-blocker-soft-nondeep":
                case_tasks.append(
                    lambda n=name, ec=e_cmd, mc=m_cmd: _verify_nondeep_blocker_sat_upgrade(
                        n, ec, mc, emerge_env=emerge_env, mortis_env=mortis_env,
                    )
                )
            elif name == "M54-exclude-versioned-atom":
                case_tasks.append(
                    lambda n=name, ec=e_cmd, mc=m_cmd: _verify_versioned_exclude_extension(
                        n, ec, mc, emerge_env=emerge_env, mortis_env=mortis_env,
                    )
                )
            else:
                case_tasks.append(
                    lambda n=name, ec=e_cmd, mc=m_cmd: compare_sat_case(
                        n, ec, mc, emerge_env=emerge_env, mortis_env=mortis_env, check_repo=True,
                    )
                )
        for name, flags, default_opts in default_opts_cases:
            e_cmd = ["emerge", "-pv", "--color=n", *flags]
            m_cmd = [
                str(mortis_bin),
                "resolve",
                "--json",
                *flags,
            ]
            e_env = {**emerge_env, "EMERGE_DEFAULT_OPTS": default_opts}
            m_env = {**mortis_env, "EMERGE_DEFAULT_OPTS": default_opts}
            case_tasks.append(
                lambda n=name, ec=e_cmd, mc=m_cmd, ee=e_env, me=m_env: compare_sat_case(
                    n, ec, mc, emerge_env=ee, mortis_env=me, check_repo=True,
                )
            )
        # True Gentoo Prefix parity: invoke mortis with ONLY `PORTAGE_OVERRIDE_EPREFIX`
        # (no `--root` or `--config-root`), verifying end-to-end EPREFIX config/VDB/world parity.
        eprefix_flags = ["-uDN", "--with-bdeps=n", "--dynamic-deps=n", "@world"]
        case_tasks.append(
            lambda: compare_sat_case(
                "M74-eprefix-env-only",
                ["emerge", "-pv", "--color=n", "--ignore-default-opts", *eprefix_flags],
                [str(mortis_bin), "resolve", "--ignore-default-opts", "--json", *eprefix_flags],
                emerge_env=emerge_env,
                mortis_env=emerge_env,
                check_repo=True,
            )
        )

        failures: list[str] = []
        for res in run_parallel_buffered(case_tasks, jobs):
            failures.extend(res)

        # Isolated sub-matrices (each owns a distinct subdir under `base`).
        sub_tasks = [
            # EAPI 5 `profile-formats = portage-2 profile-set` `@profile` / `@system` / `@world` parity.
            lambda: _run_eapi5_profile_set_cases(mortis_bin, base, arch, chost, nonroot),
            # Targeted EAPI 0–9 semantic differential parity (M78–M88).
            lambda: run_eapi_parity_cases(mortis_bin, base, arch, chost, nonroot),
            # Targeted SAT Safety Matrix (M89–M96).
            lambda: _run_safety_matrix_m89_m96(mortis_bin, base, arch, chost, clean_env, nonroot),
            # Default --dynamic-deps=y and -t [nomerge] tree parity (M97a–c).
            lambda: _run_dynamic_deps_and_nomerge_tree_m97(mortis_bin, base, arch, chost, clean_env, nonroot),
            # Portage 3.0.83 bdeps="auto" parity (M98a–c).
            lambda: _run_bdeps_auto_m98(mortis_bin, base, arch, chost, clean_env, nonroot),
            # Atom-scoped _equiv_ebuild_visible, AnyOf same-CPN slot upgrades, & binpkg --with-bdeps=y (M99a–c).
            lambda: _run_binpkg_bdeps_and_anyof_m99(mortis_bin, base, arch, chost, clean_env, nonroot),
            # Wave 1 SAT parity regressions: H1/M19, H3, H4, H6, M3, M6 (M100a–f).
            lambda: _run_wave1_sat_parity_m100(mortis_bin, base, arch, chost, clean_env, nonroot),
            # Wave 2 SAT parity regressions: H5, H7, M7, M10 (M101a–d).
            lambda: _run_wave2_sat_parity_m101(mortis_bin, base, arch, chost, clean_env, nonroot),
        ]
        for res in run_parallel_buffered(sub_tasks, jobs):
            failures.extend(res)
        return failures
    finally:
        srv.shutdown()
        srv.server_close()


def _init_safety_root(
    sub: Path,
    arch: str,
    chost: str,
    *,
    repo_name: str = "safety",
    extra_make: str = "",
    features_extra: str = "",
) -> tuple[Path, Path, Path]:
    shutil.rmtree(sub, ignore_errors=True)
    eprefix = sub / "eprefix"
    repo = sub / "repo"
    pkgdir = sub / "pkgdir"
    for d in (
        eprefix / "usr/share/portage/config",
        eprefix / "etc/portage/repos.conf",
        eprefix / "var/db/pkg",
        eprefix / "var/lib/portage",
        eprefix / "var/cache/edb",
        eprefix / "var/tmp",
        eprefix / "distfiles",
        pkgdir,
        repo / "profiles/default",
        repo / "metadata/md5-cache/app-misc",
        repo / "metadata/md5-cache/dev-libs",
        repo / "licenses",
    ):
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(eprefix / "var/tmp", 0o1777)

    repos_txt = f"[DEFAULT]\nmain-repo = {repo_name}\n\n[{repo_name}]\nlocation = {repo}\n"
    _mirror_portage_share(eprefix, repos_txt)
    (repo / "profiles/repo_name").write_text(f"{repo_name}\n")
    (repo / "profiles/categories").write_text("app-misc\ndev-libs\nsys-devel\n")
    (repo / "profiles/arch.list").write_text("amd64\narm64\n")
    (repo / "profiles/profiles.desc").write_text("amd64 default stable\narm64 default stable\n")
    (repo / "profiles/use.desc").write_text(
        "a - flag a\nb - flag b\nc - flag c\nfeat - feature\nfoo - foo\nssl - ssl\nx - flag x\n"
    )
    for lic in ("MIT", "EULA-TEST"):
        (repo / "licenses" / lic).write_text(f"{lic}\n")
    (repo / "metadata/layout.conf").write_text("masters =\nthin-manifests = true\ncache-formats = md5-dict\n")
    (repo / "profiles/default/eapi").write_text("8\n")
    (repo / "profiles/default/make.defaults").write_text(
        f'ARCH="{arch}"\nACCEPT_KEYWORDS="{arch}"\nCHOST="{chost}"\n'
        'USE=""\nUSE_EXPAND="VIDEO_CARDS"\n'
    )
    (repo / "profiles/default/packages").write_text("")
    os.symlink(repo / "profiles/default", eprefix / "etc/portage/make.profile")
    (eprefix / "var/lib/portage/world").write_text("")
    (eprefix / "etc/portage/make.conf").write_text(
        f'PORTAGE_TMPDIR="{eprefix}/var/tmp"\n'
        f'PKGDIR="{pkgdir}"\n'
        f'DISTDIR="{eprefix}/distfiles"\n'
        f'ACCEPT_KEYWORDS="{arch}"\n'
        'ACCEPT_LICENSE="*"\n'
        'FEATURES="-sandbox -usersandbox -userpriv -fakeroot -ipc-sandbox -network-sandbox '
        '-pid-sandbox -mount-sandbox -news -binpkg-request-signature binpkg-ignore-signature'
        f'{(" " + features_extra) if features_extra else ""}"\n'
        f"{extra_make}"
    )
    return eprefix, repo, pkgdir


def _write_vdb_files(eprefix: Path, cat: str, pf: str, **files: str):
    vdb_dir = eprefix / "var/db/pkg" / cat / pf
    for name, content in files.items():
        (vdb_dir / name).write_text(content)


def _compare_depclean_case(
    name: str,
    eprefix: Path,
    mortis_bin: Path,
    flags: list[str],
    clean_env: dict,
    nonroot: dict,
    *,
    extra_env: dict | None = None,
    expect_fail: bool = False,
    expected_remove: set[str] | None = None,
) -> list[str]:
    base_e = {**clean_env, **nonroot, **(extra_env or {})}
    em_env = {**base_e, "PORTAGE_OVERRIDE_EPREFIX": str(eprefix)}
    t0 = time.monotonic()
    pe = run_cmd(["emerge", "-pc", "--color=n", "--ignore-default-opts", *flags], env=em_env)
    te = time.monotonic() - t0
    t1 = time.monotonic()
    pm = run_cmd(
        [str(mortis_bin), "prune", "-p", "--ignore-default-opts", "--json", *flags],
        env=em_env,
    )
    tm = time.monotonic() - t1

    if expect_fail:
        if pe.returncode == 0 or pm.returncode == 0:
            msg = f"[{name}] expected both to fail closed, got emerge={pe.returncode} mortis={pm.returncode}"
            print(f"  [FAIL] {msg}")
            return [msg]
        print(f"  [OK] {name}: both failed closed (emerge rc={pe.returncode} {te:.2f}s / mortis rc={pm.returncode} {tm:.2f}s)")
        return []

    if pe.returncode != 0 or pm.returncode != 0:
        msg = (
            f"[{name}] unexpected depclean failure: emerge={pe.returncode} mortis={pm.returncode} "
            f"(emerge={(pe.stderr or pe.stdout).strip().splitlines()[-3:]!r}, "
            f"mortis={(pm.stderr or pm.stdout).strip().splitlines()[-3:]!r})"
        )
        print(f"  [FAIL] {msg}")
        return [msg]

    e_set = parse_emerge_pc(pe.stdout)
    m_set = {r["cpv"] for r in json.loads(pm.stdout).get("remove", [])}
    diffs = []
    if e_set != m_set:
        diffs.append(f"only_emerge={sorted(e_set - m_set)} only_mortis={sorted(m_set - e_set)}")
    if expected_remove is not None and m_set != expected_remove:
        diffs.append(f"got={sorted(m_set)} expected={sorted(expected_remove)}")
    if diffs:
        msg = f"[{name}] {'; '.join(diffs)}"
        print(f"  [FAIL] {msg}")
        return [msg]
    print(f"  [OK] {name}: {len(m_set)} depclean removal(s) exact match {sorted(m_set)} (emerge {te:.2f}s vs mortis {tm:.2f}s)")
    return []


def _compare_ordered_sat_case(
    name: str,
    eprefix: Path,
    mortis_bin: Path,
    flags: list[str],
    clean_env: dict,
    nonroot: dict,
    *,
    extra_env: dict | None = None,
    want_order: list[str] | None = None,
) -> tuple[list[str], dict | None]:
    base_e = {**clean_env, **nonroot, **(extra_env or {})}
    em_env = {**base_e, "PORTAGE_OVERRIDE_EPREFIX": str(eprefix)}
    e_cmd = ["emerge", "-pv", "--color=n", "--ignore-default-opts", *flags]
    m_cmd = [
        str(mortis_bin), "resolve", "--ignore-default-opts", "--json", *flags,
    ]
    pe = run_cmd(e_cmd, env=em_env)
    pm = run_cmd(m_cmd, env=em_env)
    if pe.returncode != pm.returncode:
        msg = f"[{name}] exit code mismatch: emerge={pe.returncode} mortis={pm.returncode}"
        print(f"  [FAIL] {msg}")
        return [msg], None
    if pe.returncode != 0:
        if pe.returncode == 1 and pm.returncode == 1:
            if (err := verify_mortis_unsat_json(name, pm)) is not None:
                print(f"  [FAIL] {err}")
                return [err], None
        print(f"  [OK] {name}: both exited {pe.returncode}")
        return [], None
    e_map = parse_emerge_pv(pe.stdout)
    m_doc = json.loads(pm.stdout)
    m_map = parse_mortis_resolve(pm.stdout)
    e_order = list(e_map.keys())
    m_order = [a["cpv"] for a in m_doc.get("actions", [])]
    diffs = diff_common_sat_actions(e_map, m_map, check_repo=True)
    if set(e_map) != set(m_map):
        diffs.append(f"only_emerge={sorted(set(e_map) - set(m_map))} only_mortis={sorted(set(m_map) - set(e_map))}")
    if e_order != m_order:
        diffs.append(f"order mismatch: emerge={e_order} mortis={m_order}")
    if want_order is not None and m_order != want_order:
        diffs.append(f"unexpected order: got={m_order} want={want_order}")
    if diffs:
        msg = f"[{name}] {'; '.join(diffs)}"
        print(f"  [FAIL] {msg}")
        return [msg], m_doc
    print(f"  [OK] {name}: order={m_order} exact match")
    return [], m_doc


def _run_safety_matrix_m89_m96(
    mortis_bin: Path,
    base: Path,
    arch: str,
    chost: str,
    clean_env: dict,
    nonroot: dict,
) -> list[str]:
    print("=== Tier 3e: SAT Safety Matrix (M89–M96) ===")
    sbase = base / "sat_safety_m89_m96"
    shutil.rmtree(sbase, ignore_errors=True)
    failures: list[str] = []
    elf_arch = "aarch64" if arch == "arm64" else "x86_64"
    elf_desc = "ARM aarch64" if arch == "arm64" else "x86-64"
    musl_chost = "aarch64-unknown-linux-musl" if arch == "arm64" else "x86_64-pc-linux-musl"

    def run_sat(eprefix: Path, name: str, flags: list[str], extra_env: dict | None = None):
        base_e = {**clean_env, **nonroot, **(extra_env or {})}
        em_env = {**base_e, "PORTAGE_OVERRIDE_EPREFIX": str(eprefix)}
        failures.extend(
            compare_sat_case(
                name,
                ["emerge", "-pv", "--color=n", "--ignore-default-opts", *flags],
                [
                    str(mortis_bin), "resolve", "--ignore-default-opts", "--json", *flags,
                ],
                emerge_env=em_env,
                mortis_env=em_env,
                check_repo=True,
            )
        )

    # --- M89: depclean fail-closed on unsatisfied static/dynamic dep + depclean-lib-check ---
    ep89a, repo89a, _ = _init_safety_root(sbase / "m89a", arch, chost)
    _write_ebuild_and_cache(repo89a, "app-misc", "dc-app-1.0", rdepend="dev-libs/dc-missing")
    _write_ebuild_and_cache(repo89a, "app-misc", "dc-orphan-1.0")
    write_synthetic_vdb(ep89a, "app-misc", "dc-app-1.0", rdepend="dev-libs/dc-missing", repo="safety", counter=1, with_bin=False)
    write_synthetic_vdb(ep89a, "app-misc", "dc-orphan-1.0", repo="safety", counter=2, with_bin=False)
    (ep89a / "var/lib/portage/world").write_text("app-misc/dc-app\n")
    failures.extend(_compare_depclean_case("M89a-depclean-unsat-static-fail-closed", ep89a, mortis_bin, ["--dynamic-deps=n"], clean_env, nonroot, expect_fail=True))

    ep89b, repo89b, _ = _init_safety_root(sbase / "m89b", arch, chost)
    _write_ebuild_and_cache(repo89b, "app-misc", "dc-dyn-1.0", rdepend="|| ( dev-libs/dc-miss-a dev-libs/dc-miss-b )")
    _write_ebuild_and_cache(repo89b, "app-misc", "dc-orphan-1.0")
    write_synthetic_vdb(ep89b, "app-misc", "dc-dyn-1.0", rdepend="", repo="safety", counter=1, with_bin=False)
    write_synthetic_vdb(ep89b, "app-misc", "dc-orphan-1.0", repo="safety", counter=2, with_bin=False)
    (ep89b / "var/lib/portage/world").write_text("app-misc/dc-dyn\n")
    failures.extend(_compare_depclean_case("M89b-depclean-unsat-dynamic-anyof-fail-closed", ep89b, mortis_bin, ["--dynamic-deps=y"], clean_env, nonroot, expect_fail=True))

    def _setup_m89_elf(tag: str, *, features_extra: str, restrict_libfoo: str = "") -> Path:
        ep, rp, _ = _init_safety_root(sbase / tag, arch, chost, features_extra=features_extra)
        _write_ebuild_and_cache(rp, "app-misc", "dc-elf-app-1.0")
        _write_ebuild_and_cache(rp, "dev-libs", "dc-libfoo-1.0", rdepend="dev-libs/dc-libbar", restrict=restrict_libfoo)
        _write_ebuild_and_cache(rp, "dev-libs", "dc-libbar-1.0")
        _write_ebuild_and_cache(rp, "app-misc", "dc-orphan-1.0")
        write_synthetic_vdb(ep, "app-misc", "dc-elf-app-1.0", repo="safety", counter=1, with_bin=False)
        write_synthetic_vdb(ep, "dev-libs", "dc-libfoo-1.0", rdepend="dev-libs/dc-libbar", repo="safety", counter=2, with_bin=False)
        write_synthetic_vdb(ep, "dev-libs", "dc-libbar-1.0", repo="safety", counter=3, with_bin=False)
        write_synthetic_vdb(ep, "app-misc", "dc-orphan-1.0", repo="safety", counter=4, with_bin=False)
        # Populate real on-disk objects, CONTENTS, and ld.so.conf so Portage's LinkageMapELF
        # and mortis's depclean_libs both inspect real link-level consumers.
        (ep / "etc/ld.so.conf").write_text(f"{ep}/usr/lib64\n")
        for rel, cat, pf, needed, extra in (
            (
                "usr/bin/dc-elf-app", "app-misc", "dc-elf-app-1.0",
                f"ELF 64-bit LSB pie executable, {elf_desc};{ep}/usr/bin/dc-elf-app;;{ep}/usr/lib64;libdcfoo.so.1,libc.so.6;{elf_arch}\n",
                {},
            ),
            (
                "usr/lib64/libdcfoo.so.1", "dev-libs", "dc-libfoo-1.0",
                f"ELF 64-bit LSB shared object, {elf_desc};{ep}/usr/lib64/libdcfoo.so.1;libdcfoo.so.1;;libc.so.6;{elf_arch}\n",
                {"RESTRICT": f"{restrict_libfoo}\n"} if restrict_libfoo else {},
            ),
            (
                "usr/lib64/libdcbar.so.1", "dev-libs", "dc-libbar-1.0",
                f"ELF 64-bit LSB shared object, {elf_desc};{ep}/usr/lib64/libdcbar.so.1;libdcbar.so.1;;libc.so.6;{elf_arch}\n",
                {},
            ),
        ):
            fp = ep / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            payload = f"synthetic-elf:{pf}\n".encode()
            fp.write_bytes(payload)
            md5 = hashlib.md5(payload).hexdigest()
            mt = int(fp.stat().st_mtime)
            _write_vdb_files(
                ep, cat, pf,
                CONTENTS=f"obj {ep}/{rel} {md5} {mt}\n",
                **{"NEEDED.ELF.2": needed, **extra},
            )
        (ep / "var/lib/portage/world").write_text("app-misc/dc-elf-app\n")
        return ep

    ep89c = _setup_m89_elf("m89c", features_extra="-preserve-libs")
    failures.extend(
        _compare_depclean_case(
            "M89c-depclean-lib-check-no-preserve-libs",
            ep89c, mortis_bin, ["--dynamic-deps=n"], clean_env, nonroot,
            expected_remove={"app-misc/dc-orphan-1.0"},
        )
    )
    ep89d_pl = _setup_m89_elf("m89d_pl", features_extra="preserve-libs")
    failures.extend(
        _compare_depclean_case(
            "M89d-depclean-lib-check-preserve-libs-on",
            ep89d_pl, mortis_bin, ["--dynamic-deps=n"], clean_env, nonroot,
            expected_remove={"app-misc/dc-orphan-1.0", "dev-libs/dc-libbar-1.0", "dev-libs/dc-libfoo-1.0"},
        )
    )
    ep89d_rs = _setup_m89_elf("m89d_rs", features_extra="preserve-libs", restrict_libfoo="preserve-libs")
    failures.extend(
        _compare_depclean_case(
            "M89e-depclean-lib-check-restrict-preserve-libs",
            ep89d_rs, mortis_bin, ["--dynamic-deps=n"], clean_env, nonroot,
            expected_remove={"app-misc/dc-orphan-1.0"},
        )
    )

    ep89f, repo89f, _ = _init_safety_root(sbase / "m89f", arch, chost)
    _write_ebuild_and_cache(
        repo89f, "app-misc", "dc-kept-1.0",
        rdepend="dev-libs/dc-missing dev-libs/dc-needed",
        bdepend="dev-build/dc-missing-bdep",
    )
    _write_ebuild_and_cache(repo89f, "dev-libs", "dc-needed-1.0")
    _write_ebuild_and_cache(repo89f, "app-misc", "dc-target-1.0")
    write_synthetic_vdb(
        ep89f, "app-misc", "dc-kept-1.0",
        rdepend="dev-libs/dc-missing dev-libs/dc-needed",
        bdepend="dev-build/dc-missing-bdep",
        repo="safety", counter=1, with_bin=False,
    )
    write_synthetic_vdb(ep89f, "dev-libs", "dc-needed-1.0", repo="safety", counter=2, with_bin=False)
    write_synthetic_vdb(ep89f, "app-misc", "dc-target-1.0", repo="safety", counter=3, with_bin=False)
    (ep89f / "var/lib/portage/world").write_text("app-misc/dc-kept\n")
    failures.extend(
        _compare_depclean_case(
            "M89f-global-depclean-missing-rdep-fail-closed",
            ep89f, mortis_bin, ["--dynamic-deps=n"], clean_env, nonroot,
            expect_fail=True,
        )
    )
    failures.extend(
        _compare_depclean_case(
            "M89f-targeted-depclean-allows-unrelated-missing-rdep",
            ep89f, mortis_bin, ["--dynamic-deps=n", "=app-misc/dc-target-1.0", "=dev-libs/dc-needed-1.0"],
            clean_env, nonroot,
            expected_remove={"app-misc/dc-target-1.0"},
        )
    )

    ep89g, repo89g, _ = _init_safety_root(sbase / "m89g", arch, chost)
    _write_ebuild_and_cache(
        repo89g, "app-misc", "dc-build-1.0",
        depend="dev-libs/dc-missing-dep dev-libs/dc-present-dep",
        bdepend="dev-build/dc-missing-bdep dev-build/dc-present-bdep",
    )
    _write_ebuild_and_cache(repo89g, "dev-libs", "dc-present-dep-1.0")
    _write_ebuild_and_cache(repo89g, "dev-build", "dc-present-bdep-1.0")
    _write_ebuild_and_cache(repo89g, "app-misc", "dc-orphan-1.0")
    write_synthetic_vdb(
        ep89g, "app-misc", "dc-build-1.0",
        depend="dev-libs/dc-missing-dep dev-libs/dc-present-dep",
        bdepend="dev-build/dc-missing-bdep dev-build/dc-present-bdep",
        repo="safety", counter=1, with_bin=False,
    )
    write_synthetic_vdb(ep89g, "dev-libs", "dc-present-dep-1.0", repo="safety", counter=2, with_bin=False)
    write_synthetic_vdb(ep89g, "dev-build", "dc-present-bdep-1.0", repo="safety", counter=3, with_bin=False)
    write_synthetic_vdb(ep89g, "app-misc", "dc-orphan-1.0", repo="safety", counter=4, with_bin=False)
    (ep89g / "var/lib/portage/world").write_text("app-misc/dc-build\n")
    failures.extend(
        _compare_depclean_case(
            "M89g-global-depclean-ignores-missing-soft-bdeps",
            ep89g, mortis_bin, ["--dynamic-deps=n", "--with-bdeps=y"], clean_env, nonroot,
            expected_remove={"app-misc/dc-orphan-1.0"},
        )
    )

    # --- M90: non-deep -u1/-1 complete_if_new_ver / complete_if_new_use protecting @world reverse deps ---
    ep90, repo90, _ = _init_safety_root(sbase / "m90", arch, chost, extra_make='USE="ssl"\n')
    _write_ebuild_and_cache(repo90, "dev-libs", "nd-lib-1.0", iuse="ssl")
    _write_ebuild_and_cache(repo90, "dev-libs", "nd-lib-2.0", iuse="ssl")
    _write_ebuild_and_cache(repo90, "app-misc", "nd-app-1.0", rdepend="<dev-libs/nd-lib-2.0 dev-libs/nd-lib[ssl]")
    write_synthetic_vdb(ep90, "dev-libs", "nd-lib-1.0", iuse="ssl", use="ssl", repo="safety", counter=1, with_bin=False)
    write_synthetic_vdb(ep90, "app-misc", "nd-app-1.0", rdepend="<dev-libs/nd-lib-2.0 dev-libs/nd-lib[ssl]", repo="safety", counter=2, with_bin=False)
    (ep90 / "var/lib/portage/world").write_text("app-misc/nd-app\n")
    run_sat(ep90, "M90a-nondeep-u1-holdback-rdep-ceiling", ["-u1", "--dynamic-deps=n", "dev-libs/nd-lib"])
    run_sat(ep90, "M90b-nondeep-1-pin-rdep-conflict-unsat", ["-1", "--dynamic-deps=n", "=dev-libs/nd-lib-2.0"])
    run_sat(ep90, "M90d-nondeep-1-use-flip-protects-rdep", ["-1", "--dynamic-deps=n", "dev-libs/nd-lib"], extra_env={"USE": "-ssl"})

    ep90c, repo90c, _ = _init_safety_root(sbase / "m90c", arch, chost)
    _write_ebuild_and_cache(repo90c, "dev-libs", "nd-co-lib-1.0")
    _write_ebuild_and_cache(repo90c, "dev-libs", "nd-co-lib-2.0")
    _write_ebuild_and_cache(repo90c, "app-misc", "nd-co-app-1.0", rdepend="<dev-libs/nd-co-lib-2.0")
    _write_ebuild_and_cache(repo90c, "app-misc", "nd-co-app-2.0", rdepend=">=dev-libs/nd-co-lib-1.0")
    write_synthetic_vdb(ep90c, "dev-libs", "nd-co-lib-1.0", repo="safety", counter=1, with_bin=False)
    write_synthetic_vdb(ep90c, "app-misc", "nd-co-app-1.0", rdepend="<dev-libs/nd-co-lib-2.0", repo="safety", counter=2, with_bin=False)
    (ep90c / "var/lib/portage/world").write_text("app-misc/nd-co-app\n")
    # Strict 1:1 co-upgrade under -uD @world
    run_sat(ep90c, "M90c-world-uD-co-upgrades-rdep", ["-uD", "--dynamic-deps=n", "@world"])
    # On non-deep `-1 =dev-libs/nd-co-lib-2.0`, Portage refuses (rc=1) to avoid breaking
    # installed nd-co-app-1.0 while mortis SAT safely co-upgrades both (never leaving nd-co-app-1.0 broken).
    pe90 = run_cmd(
        ["emerge", "-pv", "--color=n", "--ignore-default-opts", "-1", "--dynamic-deps=n", "=dev-libs/nd-co-lib-2.0"],
        env={**clean_env, **nonroot, "PORTAGE_OVERRIDE_EPREFIX": str(ep90c)},
    )
    pm90 = run_cmd(
        [
            str(mortis_bin), "resolve", "--ignore-default-opts", "--json",
            "-1", "--dynamic-deps=n", "=dev-libs/nd-co-lib-2.0",
        ],
        env={**clean_env, **nonroot, "PORTAGE_OVERRIDE_EPREFIX": str(ep90c)},
    )
    m90_cpvs = sorted(parse_mortis_resolve(pm90.stdout)) if pm90.returncode == 0 else []
    if pe90.returncode == 0 or pm90.returncode != 0 or m90_cpvs != ["app-misc/nd-co-app-2.0", "dev-libs/nd-co-lib-2.0"]:
        msg = f"[M90e-nondeep-1-pin-co-upgrades-rdep] emerge_rc={pe90.returncode} mortis_rc={pm90.returncode} mortis={m90_cpvs}"
        print(f"  [FAIL] {msg}")
        failures.append(msg)
    else:
        print("  [OK] M90e-nondeep-1-pin-co-upgrades-rdep: emerge refused (rc=1); mortis safely co-upgraded ['app-misc/nd-co-app-2.0', 'dev-libs/nd-co-lib-2.0']")

    # --- M91: CHOST musl-vs-glibc binpkg rejection & ACCEPT_CHOSTS regex ---
    ep91, repo91, pkgdir91 = _init_safety_root(
        sbase / "m91", arch, chost,
        extra_make=f'ACCEPT_CHOSTS="{chost} i[3-6]86-pc-linux-gnu"\n',
    )
    _write_ebuild_and_cache(repo91, "app-misc", "chost-musl-1.0")
    _write_ebuild_and_cache(repo91, "app-misc", "chost-i686-1.0")
    _write_binpkg_catalog(
        pkgdir91, arch, chost,
        [
            {"CPV": "app-misc/chost-musl-1.0", "BUILD_ID": 1, "CHOST": musl_chost, "REPO": "safety"},
            {"CPV": "app-misc/chost-i686-1.0", "BUILD_ID": 1, "CHOST": "i686-pc-linux-gnu", "REPO": "safety"},
        ],
    )
    run_sat(ep91, "M91a-chost-musl-k-fallback-ebuild", ["-1k", "--dynamic-deps=n", "app-misc/chost-musl"])
    run_sat(ep91, "M91b-chost-musl-K-unsat", ["-1K", "--dynamic-deps=n", "app-misc/chost-musl"])
    run_sat(ep91, "M91c-accept-chosts-regex-accept-i686", ["-1K", "--dynamic-deps=n", "app-misc/chost-i686"])
    # Verify M91b conflict in mortis is marked unfixable with zero config_changes
    pm91 = run_cmd(
        [
            str(mortis_bin), "resolve", "--ignore-default-opts", "--json",
            "-1K", "--dynamic-deps=n", "app-misc/chost-musl",
        ],
        env={**clean_env, **nonroot, "PORTAGE_OVERRIDE_EPREFIX": str(ep91)},
    )
    conf91 = json.loads(pm91.stdout).get("conflict") or {}
    if conf91.get("config_changes") or not conf91.get("has_unfixable_conjunctive"):
        msg = f"[M91b-non-autounmask] expected unfixable CHOST conflict with empty config_changes, got {conf91!r}"
        print(f"  [FAIL] {msg}")
        failures.append(msg)

    # --- M92: slotmove 0 1 with bound :0/0= + versioned guard + soft-blocker (!) takeover ---
    ep92, repo92, _ = _init_safety_root(sbase / "m92", arch, chost)
    upd92 = repo92 / "profiles/updates"
    upd92.mkdir(parents=True, exist_ok=True)
    (upd92 / "1Q-2026").write_text(
        "slotmove dev-libs/sm-foo 0 1\n"
        "slotmove >=dev-libs/sm-bar-2.0 0 1\n"
    )
    _write_ebuild_and_cache(repo92, "dev-libs", "sm-foo-1.0", slot="1")
    _write_ebuild_and_cache(repo92, "dev-libs", "sm-bar-1.0", slot="0")
    _write_ebuild_and_cache(repo92, "app-misc", "sm-app-1.0", rdepend="dev-libs/sm-foo:1= dev-libs/sm-bar:0")
    _write_ebuild_and_cache(repo92, "app-misc", "tk-old-1.0")
    _write_ebuild_and_cache(repo92, "app-misc", "tk-new-1.0", rdepend="!app-misc/tk-old")
    _write_ebuild_and_cache(repo92, "app-misc", "tk-app-1.0", rdepend="app-misc/tk-new")
    write_synthetic_vdb(ep92, "dev-libs", "sm-foo-1.0", slot="0", repo="safety", counter=1, with_bin=False)
    write_synthetic_vdb(ep92, "dev-libs", "sm-bar-1.0", slot="0", repo="safety", counter=2, with_bin=False)
    write_synthetic_vdb(ep92, "app-misc", "sm-app-1.0", rdepend="dev-libs/sm-foo:0/0= dev-libs/sm-bar:0", repo="safety", counter=3, with_bin=False)
    write_synthetic_vdb(ep92, "app-misc", "tk-old-1.0", repo="safety", counter=4, with_bin=False)
    (ep92 / "var/lib/portage/world").write_text("app-misc/sm-app\n")
    run_sat(ep92, "M92a-slotmove-bound-subslot-zero-spurious-rebuilds", ["-uD", "--dynamic-deps=n", "@world"])
    run_sat(ep92, "M92b-soft-blocker-takeover-resolution", ["-1", "--dynamic-deps=n", "app-misc/tk-app"])

    # --- M93: multi-slot @world (gcc:13+14 -> 15) + -N/-U downgrade prevention ---
    ep93a, repo93a, _ = _init_safety_root(sbase / "m93a", arch, chost)
    for ver, sl in (("13.2", "13"), ("14.2", "14"), ("15.1", "15")):
        _write_ebuild_and_cache(repo93a, "sys-devel", f"ms-gcc-{ver}", slot=sl)
    write_synthetic_vdb(ep93a, "sys-devel", "ms-gcc-13.2", slot="13", repo="safety", counter=1, with_bin=False)
    write_synthetic_vdb(ep93a, "sys-devel", "ms-gcc-14.2", slot="14", repo="safety", counter=2, with_bin=False)
    (ep93a / "var/lib/portage/world").write_text("sys-devel/ms-gcc\n")
    run_sat(ep93a, "M93a-multislot-world-installs-new-slot-15", ["-u", "--dynamic-deps=n", "@world"])

    ep93b, repo93b, _ = _init_safety_root(sbase / "m93b", arch, chost)
    _write_ebuild_and_cache(repo93b, "sys-devel", "ms-gcc-14.2", slot="14")
    _write_ebuild_and_cache(repo93b, "sys-devel", "ms-gcc-15.1", slot="15", rdepend="!sys-devel/ms-gcc:13")
    write_synthetic_vdb(ep93b, "sys-devel", "ms-gcc-13.2", slot="13", repo="safety", counter=1, with_bin=False)
    write_synthetic_vdb(ep93b, "sys-devel", "ms-gcc-14.2", slot="14", repo="safety", counter=2, with_bin=False)
    (ep93b / "var/lib/portage/world").write_text("sys-devel/ms-gcc\n")
    run_sat(ep93b, "M93b-multislot-world-unblocks-obsolete-slot", ["-u", "--dynamic-deps=n", "@world"])

    # M93c/d: SAT-9 downgrade prevention under -uDN/-uDU when 2.0 hits a masked dep (or held-back subslot)
    ep93c, repo93c, _ = _init_safety_root(sbase / "m93c", arch, chost, extra_make='USE="ssl"\n')
    (repo93c / "profiles/package.mask").write_text("app-misc/dg-masked\n")
    _write_ebuild_and_cache(repo93c, "app-misc", "dg-masked-1.0")
    _write_ebuild_and_cache(repo93c, "app-misc", "dg-pkg-1.0", iuse="ssl")
    _write_ebuild_and_cache(repo93c, "app-misc", "dg-pkg-2.0", iuse="ssl", rdepend="ssl? ( app-misc/dg-masked )")
    write_synthetic_vdb(ep93c, "app-misc", "dg-pkg-2.0", iuse="ssl", use="", repo="safety", counter=1, with_bin=False)
    _write_ebuild_and_cache(repo93c, "dev-libs", "dg-lib-1.0", slot="0/1")
    _write_ebuild_and_cache(repo93c, "dev-libs", "dg-lib-2.0", slot="0/2")
    _write_ebuild_and_cache(repo93c, "app-misc", "dg-pin-1.0", rdepend="=dev-libs/dg-lib-1.0")
    _write_ebuild_and_cache(repo93c, "app-misc", "dg-user-1.0", rdepend="dev-libs/dg-lib:=")
    _write_ebuild_and_cache(repo93c, "app-misc", "dg-user-2.0", rdepend="dev-libs/dg-lib:=")
    write_synthetic_vdb(ep93c, "dev-libs", "dg-lib-1.0", slot="0/1", repo="safety", counter=2, with_bin=False)
    write_synthetic_vdb(ep93c, "app-misc", "dg-pin-1.0", rdepend="=dev-libs/dg-lib-1.0", repo="safety", counter=3, with_bin=False)
    write_synthetic_vdb(ep93c, "app-misc", "dg-user-2.0", rdepend="dev-libs/dg-lib:0/1=", repo="safety", counter=4, with_bin=False)
    (ep93c / "var/lib/portage/world").write_text("app-misc/dg-pkg\ndev-libs/dg-lib\napp-misc/dg-pin\napp-misc/dg-user\n")
    # Strict 1:1 on -uD (both hold back dg-lib and neither rebuilds/downgrades dg-user-2.0).
    run_sat(ep93c, "M93c-heldback-subslot-no-downgrade-uD", ["-uD", "--dynamic-deps=n", "@world"])
    # Under -uDN/-uDU when dg-pkg-2.0 +ssl hits masked dep, Portage falls back to downgrading
    # dg-pkg-2.0 -> 1.0, whereas mortis (SAT-9) intentionally holds back dg-pkg-2.0 (0 actions).
    for tag, flag in (("M93d-newuse-no-silent-downgrade", "-uDN"), ("M93e-changed-use-no-silent-downgrade", "-uDU")):
        pe93 = run_cmd(
            ["emerge", "-pv", "--color=n", "--ignore-default-opts", flag, "--dynamic-deps=n", "@world"],
            env={**clean_env, **nonroot, "PORTAGE_OVERRIDE_EPREFIX": str(ep93c)},
        )
        pm93 = run_cmd(
            [
                str(mortis_bin), "resolve", "--ignore-default-opts", "--json",
                flag, "--dynamic-deps=n", "@world",
            ],
            env={**clean_env, **nonroot, "PORTAGE_OVERRIDE_EPREFIX": str(ep93c)},
        )
        e93 = sorted(parse_emerge_pv(pe93.stdout)) if pe93.returncode == 0 else None
        m93 = sorted(parse_mortis_resolve(pm93.stdout)) if pm93.returncode == 0 else None
        if pe93.returncode != 0 or pm93.returncode != 0 or e93 != ["app-misc/dg-pkg-1.0"] or m93 != []:
            msg = f"[{tag}] emerge_rc={pe93.returncode}({e93}) mortis_rc={pm93.returncode}({m93})"
            print(f"  [FAIL] {msg}")
            failures.append(msg)
        else:
            print(f"  [OK] {tag}: mortis held back dg-pkg-2.0 (0 actions; Portage downgraded to {e93})")

    # --- M94: DEPEND+PDEPEND cycle order + RDEPEND(:=)/!! build-order safety ---
    ep94a, repo94a, _ = _init_safety_root(sbase / "m94a", arch, chost)
    _write_ebuild_and_cache(repo94a, "app-misc", "cyc-a-2.0", depend=">=app-misc/cyc-b-1.0")
    _write_ebuild_and_cache(repo94a, "app-misc", "cyc-b-2.0", pdepend=">=app-misc/cyc-a-2.0")
    write_synthetic_vdb(ep94a, "app-misc", "cyc-a-1.0", repo="safety", counter=1, with_bin=False)
    write_synthetic_vdb(ep94a, "app-misc", "cyc-b-1.0", repo="safety", counter=2, with_bin=False)
    (ep94a / "var/lib/portage/world").write_text("app-misc/cyc-a\napp-misc/cyc-b\n")
    f94a, _ = _compare_ordered_sat_case(
        "M94a-depend-pdepend-cycle-order",
        ep94a, mortis_bin, ["-u", "--dynamic-deps=n", "@world"], clean_env, nonroot,
        want_order=["app-misc/cyc-b-2.0", "app-misc/cyc-a-2.0"],
    )
    failures.extend(f94a)

    ep94b, repo94b, pkgdir94b = _init_safety_root(sbase / "m94b", arch, chost)
    _write_ebuild_and_cache(repo94b, "dev-libs", "ord-lib-2.0", slot="0/2")
    _write_ebuild_and_cache(repo94b, "app-misc", "ord-app-1.0", rdepend="dev-libs/ord-lib:=")
    _write_ebuild_and_cache(repo94b, "app-misc", "hb-old-2.0")
    _write_ebuild_and_cache(repo94b, "app-misc", "hb-new-1.0", depend="!!<app-misc/hb-old-2.0 >=app-misc/hb-old-2.0")
    write_synthetic_vdb(ep94b, "dev-libs", "ord-lib-1.0", slot="0/1", repo="safety", counter=1, with_bin=False)
    write_synthetic_vdb(ep94b, "app-misc", "ord-app-1.0", rdepend="dev-libs/ord-lib:0/1=", repo="safety", counter=2, with_bin=False)
    write_synthetic_vdb(ep94b, "app-misc", "hb-old-1.0", repo="safety", counter=3, with_bin=False)
    _write_binpkg_catalog(
        pkgdir94b, arch, chost,
        [
            {"CPV": "dev-libs/ord-lib-2.0", "BUILD_ID": 1, "SLOT": "0/2", "REPO": "safety"},
            {"CPV": "app-misc/ord-app-1.0", "BUILD_ID": 1, "RDEPEND": "dev-libs/ord-lib:0/2=", "REPO": "safety"},
        ],
    )
    (ep94b / "var/lib/portage/world").write_text("dev-libs/ord-lib\napp-misc/ord-app\n")
    f94b_src, doc94b_src = _compare_ordered_sat_case(
        "M94b-rdepend-subslot-source-order",
        ep94b, mortis_bin, ["-uD", "--dynamic-deps=n", "@world"], clean_env, nonroot,
        want_order=["dev-libs/ord-lib-2.0", "app-misc/ord-app-1.0"],
    )
    failures.extend(f94b_src)
    if doc94b_src:
        app_deps = doc94b_src["actions"][1].get("deps", [])
        if not any(d.get("target_index") == 0 and d.get("kind") == "depend" for d in app_deps):
            msg = f"[M94b-rdepend-subslot-dep-edge] expected kind='depend' on ebuild RDEPEND(:=), got {app_deps!r}"
            print(f"  [FAIL] {msg}")
            failures.append(msg)
    f94b_bin, doc94b_bin = _compare_ordered_sat_case(
        "M94c-rdepend-subslot-binpkg-order",
        ep94b, mortis_bin, ["-uDk", "--dynamic-deps=n", "@world"], clean_env, nonroot,
        want_order=["dev-libs/ord-lib-2.0", "app-misc/ord-app-1.0"],
    )
    failures.extend(f94b_bin)
    if doc94b_bin:
        bin_deps = doc94b_bin["actions"][1].get("deps", [])
        if not any(d.get("target_index") == 0 and d.get("kind") == "rdepend" for d in bin_deps):
            msg = f"[M94c-rdepend-subslot-binpkg-edge] expected kind='rdepend' on binpkg, got {bin_deps!r}"
            print(f"  [FAIL] {msg}")
            failures.append(msg)

    f94d, _ = _compare_ordered_sat_case(
        "M94d-hard-blocker-depend-build-order",
        ep94b, mortis_bin, ["-1", "--dynamic-deps=n", "app-misc/hb-new"], clean_env, nonroot,
        want_order=["app-misc/hb-old-2.0", "app-misc/hb-new-1.0"],
    )
    failures.extend(f94d)
    p_hb_dry = run_cmd(
        [
            str(mortis_bin), "weave", "--dry-run", "--json", "--no-hooks", "--ignore-default-opts",
            "-1", "--dynamic-deps=n", "app-misc/hb-new",
        ],
        env={**clean_env, **nonroot, "PORTAGE_OVERRIDE_EPREFIX": str(ep94b)},
    )
    if p_hb_dry.returncode != 0 or not any(i.get("cpv") == "app-misc/hb-old-2.0" and i.get("barrier") for i in json.loads(p_hb_dry.stdout).get("items", [])):
        msg = f"[M94d-hard-blocker-barrier] expected hb-old-2.0 barrier before hb-new-1.0 build, rc={p_hb_dry.returncode} out={p_hb_dry.stdout[:300]!r}"
        print(f"  [FAIL] {msg}")
        failures.append(msg)

    # --- M95: depclean_dynamic [!ssl?] round-trip + REQUIRED_USE active vacuous flag? inside ^^/||/?? ---
    ep95, repo95, _ = _init_safety_root(sbase / "m95", arch, chost)
    _write_ebuild_and_cache(repo95, "app-misc", "dyn-app-1.0", iuse="ssl", rdepend="dev-libs/dyn-foo:=[!ssl?]")
    _write_ebuild_and_cache(repo95, "dev-libs", "dyn-foo-1.0", slot="0/1", iuse="ssl")
    _write_ebuild_and_cache(repo95, "dev-libs", "dyn-orphan-1.0")
    write_synthetic_vdb(ep95, "app-misc", "dyn-app-1.0", iuse="ssl", use="ssl", rdepend="dev-libs/dyn-foo:0/1=[!ssl?]", repo="safety", counter=1, with_bin=False)
    _write_vdb_files(ep95, "app-misc", "dyn-app-1.0", IUSE_EFFECTIVE=f"ssl {arch}\n")
    write_synthetic_vdb(ep95, "dev-libs", "dyn-foo-1.0", slot="0/1", iuse="ssl", use="", repo="safety", counter=2, with_bin=False)
    _write_vdb_files(ep95, "dev-libs", "dyn-foo-1.0", IUSE_EFFECTIVE=f"ssl {arch}\n")
    write_synthetic_vdb(ep95, "dev-libs", "dyn-orphan-1.0", repo="safety", counter=3, with_bin=False)
    (ep95 / "var/lib/portage/world").write_text("app-misc/dyn-app\n")
    failures.extend(
        _compare_depclean_case(
            "M95a-depclean-dynamic-negated-use-roundtrip",
            ep95, mortis_bin, ["--dynamic-deps=y"], clean_env, nonroot,
            expected_remove={"dev-libs/dyn-orphan-1.0"},
        )
    )
    run_sat(ep95, "M95a2-resolve-dynamic-negated-use-roundtrip", ["-uD", "--dynamic-deps=y", "@world"])

    _write_ebuild_and_cache(repo95, "app-misc", "req-vac-xor-1.0", iuse="a b c x", required_use="^^ ( a b? ( c? ( x ) ) )")
    _write_ebuild_and_cache(repo95, "app-misc", "req-vac-or-1.0", iuse="a b c x", required_use="|| ( a b? ( c? ( x ) ) )")
    _write_ebuild_and_cache(repo95, "app-misc", "req-vac-atmost-1.0", iuse="a b c x", required_use="?? ( a b? ( c? ( x ) ) )")
    run_sat(ep95, "M95b-requse-vacuous-active-xor-2true-unsat", ["-1", "--dynamic-deps=n", "=app-misc/req-vac-xor-1.0"], extra_env={"USE": "a b"})
    run_sat(ep95, "M95c-requse-vacuous-active-xor-1true-sat", ["-1", "--dynamic-deps=n", "=app-misc/req-vac-xor-1.0"], extra_env={"USE": "b"})
    run_sat(ep95, "M95d-requse-vacuous-active-or-sat", ["-1", "--dynamic-deps=n", "=app-misc/req-vac-or-1.0"], extra_env={"USE": "b"})
    run_sat(ep95, "M95e-requse-vacuous-active-atmost-2true-unsat", ["-1", "--dynamic-deps=n", "=app-misc/req-vac-atmost-1.0"], extra_env={"USE": "a b"})

    # --- M96: --autounmask-write -> emerge -pv end-to-end interop + unfixable refusals ---
    def _verify_autounmask_to_emerge(
        name: str,
        eprefix: Path,
        targets: list[str],
        *,
        extra_env: dict | None = None,
        max_rounds: int = 4,
    ):
        base_e = {**clean_env, **nonroot, **(extra_env or {})}
        em_env = {**base_e, "PORTAGE_OVERRIDE_EPREFIX": str(eprefix)}
        e_cmd = ["emerge", "-pv", "--color=n", "--ignore-default-opts", "-1", "--dynamic-deps=n", *targets]
        m_res_cmd = [
            str(mortis_bin), "resolve", "--ignore-default-opts", "--json",
            "-1", "--dynamic-deps=n", *targets,
        ]
        m_au_cmd = [
            str(mortis_bin), "weave", "--autounmask-write", "--autounmask-continue=n",
            "--no-hooks", "--ignore-default-opts", "--json",
            "-1", "--dynamic-deps=n", *targets,
        ]
        # Confirm both reject before autounmask-write
        if run_cmd(e_cmd, env=em_env).returncode == 0 or run_cmd(m_res_cmd, env=em_env).returncode == 0:
            msg = f"[{name}] fixture was unexpectedly resolvable before --autounmask-write"
            print(f"  [FAIL] {msg}")
            failures.append(msg)
            return
        applied_total = 0
        last_pau = None
        for _ in range(max_rounds):
            pau = run_cmd(m_au_cmd, env=em_env)
            last_pau = pau
            try:
                doc = json.loads(pau.stdout)
            except Exception as exc:
                msg = f"[{name}] autounmask-write produced invalid JSON (rc={pau.returncode}): {exc} stderr={pau.stderr[:200]!r} stdout={pau.stdout[:300]!r}"
                print(f"  [FAIL] {msg}")
                failures.append(msg)
                return
            if doc.get("autounmask_applied"):
                applied_total += len(doc.get("applied_changes", []))
            if run_cmd(m_res_cmd, env=em_env).returncode == 0:
                break
            if not doc.get("autounmask_applied"):
                break
        if applied_total == 0:
            err_tail = (
                f" rc={last_pau.returncode} stderr={last_pau.stderr[:300]!r} stdout={last_pau.stdout[:300]!r}"
                if last_pau is not None
                else ""
            )
            msg = f"[{name}] --autounmask-write applied 0 changes{err_tail}"
            print(f"  [FAIL] {msg}")
            failures.append(msg)
            return
        # Now BOTH emerge -pv and mortis resolve MUST immediately succeed with identical plans!
        pe = run_cmd(e_cmd, env=em_env)
        pm = run_cmd(m_res_cmd, env=em_env)
        if pe.returncode != 0 or pm.returncode != 0:
            msg = (
                f"[{name}] post-autounmask resolve failed: emerge={pe.returncode} mortis={pm.returncode} "
                f"(emerge={(pe.stderr or pe.stdout).strip().splitlines()[-4:]!r})"
            )
            print(f"  [FAIL] {msg}")
            failures.append(msg)
            return
        failures.extend(compare_sat_case(name, e_cmd, m_res_cmd, emerge_env=em_env, mortis_env=em_env, check_repo=True))

    # M96a: flat-file package.{unmask,accept_keywords,license,use} + USE_EXPAND
    ep96a, repo96a, _ = _init_safety_root(sbase / "m96a", arch, chost, extra_make='ACCEPT_LICENSE="-* MIT"\n')
    (repo96a / "profiles/package.mask").write_text("=app-misc/au-full-1.0\n")
    _write_ebuild_and_cache(repo96a, "dev-libs", "au-dep-1.0", iuse="feat video_cards_amdgpu")
    _write_ebuild_and_cache(
        repo96a, "app-misc", "au-full-1.0",
        keywords=f"~{arch}", license="EULA-TEST",
        rdepend="dev-libs/au-dep[feat,video_cards_amdgpu]",
    )
    for fname in ("package.unmask", "package.accept_keywords", "package.license", "package.use"):
        (ep96a / "etc/portage" / fname).write_text("# flat file\n")
    _verify_autounmask_to_emerge("M96a-autounmask-write-flat-all-4-types-to-emerge", ep96a, ["app-misc/au-full"])

    # M96b: overlapping atoms inside directory with zzz-local sorting after zz-mortis (CFG-6)
    ep96b, repo96b, _ = _init_safety_root(sbase / "m96b", arch, chost)
    _write_ebuild_and_cache(repo96b, "dev-libs", "au-ov-1.0", iuse="feat")
    _write_ebuild_and_cache(repo96b, "app-misc", "au-ov-app-1.0", rdepend="dev-libs/au-ov[feat]")
    pu_dir = ep96b / "etc/portage/package.use"
    pu_dir.mkdir(parents=True, exist_ok=True)
    # `dev-libs/au-ov feat` is later negated by `dev-libs/au-ov -feat` in `zzz-local`
    # (sorting after `zz-mortis`), exercising both CFG-6 overlapping-atom invalidation and last-file targeting.
    (pu_dir / "zzz-local").write_text("dev-libs/au-ov feat\ndev-libs/au-ov -feat\n")
    _verify_autounmask_to_emerge("M96b-autounmask-write-overlapping-and-zzz-local-to-emerge", ep96b, ["app-misc/au-ov-app"])

    # M96e: versioned `>=dev-libs/au-ov-1.0 -feat` (Portage's own autounmask format) in `zzz-local`
    # must not shadow `--autounmask-write` under CFG-3 `ordered_by_atom_specificity`.
    ep96e, repo96e, _ = _init_safety_root(sbase / "m96e", arch, chost)
    _write_ebuild_and_cache(repo96e, "dev-libs", "au-ov-1.0", iuse="feat")
    _write_ebuild_and_cache(repo96e, "app-misc", "au-ov-app-1.0", rdepend="dev-libs/au-ov[feat]")
    pu_dir_e = ep96e / "etc/portage/package.use"
    pu_dir_e.mkdir(parents=True, exist_ok=True)
    (pu_dir_e / "zzz-local").write_text(">=dev-libs/au-ov-1.0 -feat\n")
    _verify_autounmask_to_emerge("M96e-autounmask-write-versioned-specificity-to-emerge", ep96e, ["app-misc/au-ov-app"])

    def _cfg_contains(cfg_path: Path, tok: str) -> bool:
        if cfg_path.is_file():
            return tok in cfg_path.read_text()
        if cfg_path.is_dir():
            return any(tok in f.read_text() for f in cfg_path.rglob("*") if f.is_file())
        return False

    emerge_au_base = ["emerge", "-pv", "--color=n", "--ignore-default-opts", "-1", "--dynamic-deps=n"]
    mortis_au_base = [
        str(mortis_bin), "weave", "--autounmask-write", "--autounmask-continue=n",
        "--no-hooks", "--ignore-default-opts", "--json", "-1", "--dynamic-deps=n",
    ]

    # M96c: KEYWORDS="-<arch>" stacks incrementally to [] (Portage KeywordsManager.getKeywords, KW-2):
    # - With --autounmask-keep-masks=y (AU-1), BOTH emerge and mortis refuse proposing/writing `**`.
    # - With default --autounmask=y / --autounmask-write, BOTH propose/write `=app-misc/au-neg-arch-1.0 **`
    #   and subsequently resolve identically.
    ep96c, repo96c, _ = _init_safety_root(sbase / "m96c", arch, chost, extra_make='ACCEPT_LICENSE="-* MIT"\n')
    _write_ebuild_and_cache(repo96c, "app-misc", "au-neg-arch-1.0", keywords=f"-{arch}")
    tag96c = "M96c-autounmask-minus-arch-and-keep-masks"
    em_env96c = {**clean_env, **nonroot, "PORTAGE_OVERRIDE_EPREFIX": str(ep96c)}
    expected_kw_line = "=app-misc/au-neg-arch-1.0 **"
    pak96c = ep96c / "etc/portage/package.accept_keywords"

    pe_keep = run_cmd([*emerge_au_base, "--autounmask=y", "--autounmask-keep-masks=y", "app-misc/au-neg-arch"], env=em_env96c)
    pau_keep = run_cmd([*mortis_au_base, "--autounmask-keep-masks=y", "app-misc/au-neg-arch"], env=em_env96c)
    doc_keep = json.loads(pau_keep.stdout)
    keep_changes = (doc_keep.get("conflict") or {}).get("config_changes") or []
    keep_leaked = _cfg_contains(pak96c, "**")
    if (
        pe_keep.returncode == 0
        or expected_kw_line in (pe_keep.stdout + pe_keep.stderr)
        or pau_keep.returncode == 0
        or doc_keep.get("autounmask_applied")
        or keep_changes
        or keep_leaked
    ):
        msg = (
            f"[{tag96c}] --autounmask-keep-masks=y unexpectedly proposed/wrote '**': "
            f"emerge_rc={pe_keep.returncode} mortis_rc={pau_keep.returncode} "
            f"applied={doc_keep.get('autounmask_applied')} changes={keep_changes!r} leaked={keep_leaked}"
        )
        print(f"  [FAIL] {msg}")
        failures.append(msg)
    else:
        pe_au = run_cmd([*emerge_au_base, "--autounmask=y", "app-misc/au-neg-arch"], env=em_env96c)
        pau_au = run_cmd([*mortis_au_base, "app-misc/au-neg-arch"], env=em_env96c)
        doc_au = json.loads(pau_au.stdout)
        applied_kw = any(
            c.get("kind") == "keyword"
            and c.get("atom") == "=app-misc/au-neg-arch-1.0"
            and c.get("keyword") == "**"
            for c in doc_au.get("applied_changes", [])
        )
        written_kw = _cfg_contains(pak96c, expected_kw_line)
        emerge_proposed = expected_kw_line in (pe_au.stdout + pe_au.stderr)
        if (
            pe_au.returncode == 0
            or not emerge_proposed
            or pau_au.returncode == 0
            or not doc_au.get("autounmask_applied")
            or not applied_kw
            or not written_kw
        ):
            msg = (
                f"[{tag96c}] default --autounmask did not propose/write '**': "
                f"emerge_rc={pe_au.returncode} emerge_proposed={emerge_proposed} "
                f"mortis_rc={pau_au.returncode} applied={doc_au.get('autounmask_applied')} "
                f"applied_kw={applied_kw} written_kw={written_kw}"
            )
            print(f"  [FAIL] {msg}")
            failures.append(msg)
        else:
            failures.extend(
                compare_sat_case(
                    tag96c,
                    [*emerge_au_base, "app-misc/au-neg-arch"],
                    [str(mortis_bin), "resolve", "--ignore-default-opts", "--json", "-1", "--dynamic-deps=n", "app-misc/au-neg-arch"],
                    emerge_env=em_env96c,
                    mortis_env=em_env96c,
                    check_repo=True,
                )
            )

    # M96d: empty EAPI 8 LICENSE must NEVER autounmask-write __const__/empty-any-of
    ep96d, repo96d, _ = _init_safety_root(sbase / "m96d", arch, chost, extra_make='ACCEPT_LICENSE="-* MIT"\n')
    _write_ebuild_and_cache(repo96d, "app-misc", "au-empty-lic-1.0", iuse="ssl", license="|| ( ssl? ( MIT ) )")
    tag96d = "M96d-autounmask-refuses-empty-eapi8-license"
    em_env96d = {**clean_env, **nonroot, "PORTAGE_OVERRIDE_EPREFIX": str(ep96d)}
    pe96d = run_cmd([*emerge_au_base, "app-misc/au-empty-lic"], env=em_env96d)
    pau96d = run_cmd([*mortis_au_base, "app-misc/au-empty-lic"], env=em_env96d)
    doc96d = json.loads(pau96d.stdout)
    leaked96d = _cfg_contains(ep96d / "etc/portage/package.license", "empty-any-of")
    if pe96d.returncode == 0 or pau96d.returncode == 0 or doc96d.get("autounmask_applied") or leaked96d:
        msg = f"[{tag96d}] unexpected autounmask/accept: emerge_rc={pe96d.returncode} mortis_rc={pau96d.returncode} applied={doc96d.get('autounmask_applied')} leaked={leaked96d}"
        print(f"  [FAIL] {msg}")
        failures.append(msg)
    else:
        print(f"  [OK] {tag96d}: both rejected (emerge rc={pe96d.returncode}, mortis applied=False, no 'empty-any-of' written)")

    return failures


def _check_nomerge_tree_output(
    tool: str,
    stdout: str,
    chain_cpvs: list[str],
    child_cpv: str,
    *,
    expect_ns: bool = False,
    expect_vdb_only: bool = False,
    forbid_vdb_only_cpv: str | None = None,
) -> list[str]:
    """Verify Portage-style `-t` `[nomerge]` parent chain above an indented child (no orphan root)."""
    lines = stdout.splitlines()
    errs: list[str] = []

    def _find_line(prefix: str, cpv: str) -> tuple[int, str] | None:
        for idx, line in enumerate(lines):
            if line.startswith(prefix) and cpv in line:
                return idx, line
        return None

    def _is_indented(line: str, cpv: str, depth: int) -> bool:
        if "]" not in line:
            return False
        after_bracket = line.split("]", 1)[1]
        before_cpv = after_bracket.split(cpv, 1)[0]
        if tool == "emerge":
            return after_bracket.startswith(" " * (depth + 1))
        return ("└─" in before_cpv) or ("├─" in before_cpv) or after_bracket.startswith("  ")

    prev_idx = -1
    for depth, parent_cpv in enumerate(chain_cpvs):
        hit = _find_line("[nomerge", parent_cpv)
        if hit is None:
            errs.append(f"{tool} missing [nomerge] line for {parent_cpv}")
            continue
        p_idx, p_line = hit
        if p_idx <= prev_idx:
            errs.append(f"{tool} [nomerge] order invalid for {parent_cpv} (line {p_idx} <= {prev_idx})")
        if depth > 0 and not _is_indented(p_line, parent_cpv, depth):
            errs.append(f"{tool} nested [nomerge] {parent_cpv} is not indented: {p_line!r}")
        prev_idx = p_idx

    child_hits = [
        (idx, line)
        for idx, line in enumerate(lines)
        if (line.startswith("[ebuild") or line.startswith("[binary")) and child_cpv in line
    ]
    if not child_hits:
        errs.append(f"{tool} missing action line for {child_cpv}")
        return errs
    if len(child_hits) != 1:
        errs.append(f"{tool} expected 1 action line for {child_cpv}, got {len(child_hits)}")
    c_idx, c_line = child_hits[0]
    if prev_idx >= 0 and c_idx <= prev_idx:
        errs.append(f"{tool} child {child_cpv} (line {c_idx}) is not below [nomerge] parent (line {prev_idx})")
    if expect_ns and "NS" not in c_line.split("]", 1)[0]:
        errs.append(f"{tool} expected NS badge for {child_cpv}, got: {c_line!r}")
    if not _is_indented(c_line, child_cpv, len(chain_cpvs)):
        errs.append(f"{tool} rendered {child_cpv} as orphan root instead of under [nomerge]: {c_line!r}")
    if expect_vdb_only and "VDB only" not in c_line:
        errs.append(f"{tool} missing 'VDB only' annotation on stale VDB dep {child_cpv}: {c_line!r}")
    if forbid_vdb_only_cpv is not None:
        live_hit = _find_line("[ebuild", forbid_vdb_only_cpv) or _find_line("[binary", forbid_vdb_only_cpv)
        if live_hit is None:
            errs.append(f"{tool} missing action line for live dep {forbid_vdb_only_cpv}")
        elif "VDB only" in live_hit[1]:
            errs.append(f"{tool} falsely annotated live dep {forbid_vdb_only_cpv} as 'VDB only': {live_hit[1]!r}")
    return errs


def _run_dynamic_deps_and_nomerge_tree_m97(
    mortis_bin: Path,
    base: Path,
    arch: str,
    chost: str,
    clean_env: dict,
    nonroot: dict,
) -> list[str]:
    print("=== Tier 3e-2: Default --dynamic-deps=y & -t [nomerge] Tree Parity (M97a–c) ===")
    sbase = base / "sat_m97"
    shutil.rmtree(sbase, ignore_errors=True)
    failures: list[str] = []
    base_clean = {k: v for k, v in clean_env.items() if k != "EMERGE_DEFAULT_OPTS"}

    def _run_m97_sat(
        name: str,
        eprefix: Path,
        flags: list[str],
        *,
        want_cpvs: set[str],
        ignore_default_opts: bool = True,
        extra_env: dict | None = None,
    ):
        base_e = {**base_clean, **nonroot, **(extra_env or {})}
        em_env = {**base_e, "PORTAGE_OVERRIDE_EPREFIX": str(eprefix)}
        ign = ["--ignore-default-opts"] if ignore_default_opts else []
        e_cmd = ["emerge", "-pv", "--color=n", *ign, *flags]
        m_cmd = [
            str(mortis_bin), "resolve", *ign, "--json", *flags,
        ]
        t0 = time.monotonic()
        pe = run_cmd(e_cmd, env=em_env)
        t_e = time.monotonic() - t0
        t1 = time.monotonic()
        pm = run_cmd(m_cmd, env=em_env)
        t_m = time.monotonic() - t1
        if pe.returncode != 0 or pm.returncode != 0:
            msg = f"[{name}] unexpected rc: emerge={pe.returncode} mortis={pm.returncode}"
            print(f"  [FAIL] {msg}")
            failures.append(msg)
            return
        e_map = parse_emerge_pv(pe.stdout)
        m_map = parse_mortis_resolve(pm.stdout)
        diffs = diff_common_sat_actions(e_map, m_map, check_repo=True)
        if set(e_map) != want_cpvs:
            diffs.append(f"emerge={sorted(e_map)} want={sorted(want_cpvs)}")
        if set(m_map) != want_cpvs:
            diffs.append(f"mortis={sorted(m_map)} want={sorted(want_cpvs)}")
        if diffs:
            msg = f"[{name}] {'; '.join(diffs)}"
            print(f"  [FAIL] {msg}")
            failures.append(msg)
        else:
            sp = (t_e / t_m) if t_m > 0 else 0.0
            print(f"  [OK] {name}: {len(m_map)} actions exact match {sorted(m_map)} (emerge {t_e:.2f}s vs mortis {t_m:.2f}s, {sp:.1f}x)")

    # --- M97a & M97b: Live ebuild drops stale VDB dep ---
    ep97ab, repo97ab, _ = _init_safety_root(sbase / "m97ab", arch, chost)
    _write_ebuild_and_cache(repo97ab, "dev-libs", "stale-vdb-dep-1.0")
    _write_ebuild_and_cache(repo97ab, "dev-libs", "kept-live-dep-1.0")
    _write_ebuild_and_cache(repo97ab, "dev-libs", "kept-live-dep-2.0")
    _write_ebuild_and_cache(repo97ab, "app-misc", "dyn-parent-1.0", rdepend="dev-libs/kept-live-dep")
    write_synthetic_vdb(ep97ab, "dev-libs", "kept-live-dep-1.0", repo="safety", counter=1, with_bin=False)
    write_synthetic_vdb(
        ep97ab, "app-misc", "dyn-parent-1.0",
        rdepend="dev-libs/kept-live-dep dev-libs/stale-vdb-dep",
        repo="safety", counter=2, with_bin=False,
    )
    (ep97ab / "var/lib/portage/world").write_text("app-misc/dyn-parent\n")

    # M97a: default (NO --dynamic-deps flag!) drops stale-vdb-dep on BOTH emerge and mortis
    _run_m97_sat(
        "M97a-default-dynamic-deps-y-drops-stale-vdb-dep",
        ep97ab, ["-uDN", "@world"],
        want_cpvs={"dev-libs/kept-live-dep-2.0"},
    )
    # M97b: explicit --dynamic-deps=n AND EMERGE_DEFAULT_OPTS="--dynamic-deps=n" keep/pull stale-vdb-dep
    _run_m97_sat(
        "M97b-cli-dynamic-deps-n-keeps-stale-vdb-dep",
        ep97ab, ["-uDN", "--dynamic-deps=n", "@world"],
        want_cpvs={"dev-libs/kept-live-dep-2.0", "dev-libs/stale-vdb-dep-1.0"},
    )
    _run_m97_sat(
        "M97b2-default-opts-dynamic-deps-n-keeps-stale-vdb-dep",
        ep97ab, ["-uDN", "@world"],
        want_cpvs={"dev-libs/kept-live-dep-2.0", "dev-libs/stale-vdb-dep-1.0"},
        ignore_default_opts=False,
        extra_env={"EMERGE_DEFAULT_OPTS": "--dynamic-deps=n"},
    )

    # --- M97c: -t / --tree [nomerge] differential parity vs emerge -pvuDNt @world ---
    ep97c, repo97c, _ = _init_safety_root(sbase / "m97c", arch, chost)
    _write_ebuild_and_cache(repo97c, "dev-libs", "slot-child-1.0", slot="1")
    _write_ebuild_and_cache(repo97c, "dev-libs", "slot-child-2.0", slot="2")
    _write_ebuild_and_cache(repo97c, "app-misc", "world-parent-1.0", rdepend="dev-libs/slot-child:2")
    _write_ebuild_and_cache(repo97c, "dev-libs", "slot-deep-1.0", slot="1")
    _write_ebuild_and_cache(repo97c, "dev-libs", "slot-deep-2.0", slot="2")
    _write_ebuild_and_cache(repo97c, "app-misc", "mid-unchanged-1.0", rdepend="dev-libs/slot-deep:2")
    _write_ebuild_and_cache(repo97c, "app-misc", "world-grandparent-1.0", rdepend="app-misc/mid-unchanged")
    write_synthetic_vdb(ep97c, "dev-libs", "slot-child-1.0", slot="1", repo="safety", counter=1, with_bin=False)
    write_synthetic_vdb(ep97c, "app-misc", "world-parent-1.0", rdepend="dev-libs/slot-child:1", repo="safety", counter=2, with_bin=False)
    write_synthetic_vdb(ep97c, "dev-libs", "slot-deep-1.0", slot="1", repo="safety", counter=3, with_bin=False)
    write_synthetic_vdb(ep97c, "app-misc", "mid-unchanged-1.0", rdepend="dev-libs/slot-deep:1", repo="safety", counter=4, with_bin=False)
    write_synthetic_vdb(ep97c, "app-misc", "world-grandparent-1.0", rdepend="app-misc/mid-unchanged", repo="safety", counter=5, with_bin=False)
    (ep97c / "var/lib/portage/world").write_text("app-misc/world-parent\napp-misc/world-grandparent\n")

    def _run_m97_tree(
        name: str,
        eprefix: Path,
        flags: list[str],
        checks: list[tuple[list[str], str, bool, bool, str | None]],
    ):
        base_e = {**base_clean, **nonroot}
        em_env = {**base_e, "PORTAGE_OVERRIDE_EPREFIX": str(eprefix)}
        pe = run_cmd(["emerge", "-pv", "--color=n", "--ignore-default-opts", *flags], env=em_env)
        pm = run_cmd(
            [
                str(mortis_bin), "resolve", "--ignore-default-opts", "--color=n", *flags,
            ],
            env=em_env,
        )
        if pe.returncode != 0 or pm.returncode != 0:
            msg = f"[{name}] unexpected rc: emerge={pe.returncode} mortis={pm.returncode}"
            print(f"  [FAIL] {msg}")
            failures.append(msg)
            return
        errs: list[str] = []
        for chain, child, expect_ns, expect_vdb_only, forbid_live in checks:
            errs.extend(_check_nomerge_tree_output("emerge", pe.stdout, chain, child, expect_ns=expect_ns))
            errs.extend(
                _check_nomerge_tree_output(
                    "mortis", pm.stdout, chain, child,
                    expect_ns=expect_ns, expect_vdb_only=expect_vdb_only, forbid_vdb_only_cpv=forbid_live,
                )
            )
        if errs:
            msg = f"[{name}] {'; '.join(errs)}"
            print(f"  [FAIL] {msg}")
            failures.append(msg)
        else:
            print(f"  [OK] {name}: emerge -t & mortis -t both render [nomerge] parent chain(s) cleanly")

    # M97c1: default -uDNt @world shows [nomerge] 1-hop & 2-hop chains above [NS] children (no orphan roots!)
    _run_m97_tree(
        "M97c1-tree-nomerge-world-parent-ns-child",
        ep97c, ["-uDNt", "@world"],
        [
            (["app-misc/world-parent-1.0"], "dev-libs/slot-child-2.0", True, False, None),
            (["app-misc/world-grandparent-1.0", "app-misc/mid-unchanged-1.0"], "dev-libs/slot-deep-2.0", True, False, None),
        ],
    )
    # M97c2: --dynamic-deps=n -uDNt @world shows [nomerge] + parent + 'VDB only' on stale VDB dep (not live dep)
    _run_m97_tree(
        "M97c2-tree-nomerge-vdb-only-annotation",
        ep97ab, ["-uDNt", "--dynamic-deps=n", "@world"],
        [
            (["app-misc/dyn-parent-1.0"], "dev-libs/stale-vdb-dep-1.0", False, True, "dev-libs/kept-live-dep-2.0"),
            (["app-misc/dyn-parent-1.0"], "dev-libs/kept-live-dep-2.0", False, False, None),
        ],
    )

    return failures


def _run_exact_sat_case(
    mortis_bin: Path,
    name: str,
    eprefix: Path,
    flags: list[str],
    base_clean: dict,
    nonroot: dict,
    failures: list[str],
    *,
    want_cpvs: set[str] | None,
    want_kinds: dict[str, str] | None = None,
    want_enabled: dict[str, set[str]] | None = None,
    want_disabled: dict[str, set[str]] | None = None,
    check_warn_substr: str | None = None,
):
    em_env = {**base_clean, **nonroot, "PORTAGE_OVERRIDE_EPREFIX": str(eprefix)}
    e_cmd = ["emerge", "-pv", "--color=n", "--ignore-default-opts", *flags]
    m_cmd = [str(mortis_bin), "resolve", "--ignore-default-opts", "--json", *flags]
    t0 = time.monotonic()
    pe = run_cmd(e_cmd, env=em_env)
    t_e = time.monotonic() - t0
    t1 = time.monotonic()
    pm = run_cmd(m_cmd, env=em_env)
    t_m = time.monotonic() - t1
    if want_cpvs is None:
        m_unsat = pm.returncode == 1 and verify_mortis_unsat_json(name, pm) is None
        if pe.returncode == 0 or not m_unsat:
            msg = (
                f"[{name}] expected UNSAT: emerge={pe.returncode} mortis={pm.returncode} "
                f"(mortis={(pm.stderr or pm.stdout).strip().splitlines()[-3:]!r})"
            )
            print(f"  [FAIL] {msg}")
            failures.append(msg)
        else:
            print(f"  [OK] {name}: both exited UNSAT (emerge {t_e:.2f}s / mortis {t_m:.2f}s)")
        return
    if pe.returncode != 0 or pm.returncode != 0:
        msg = (
            f"[{name}] unexpected rc: emerge={pe.returncode} mortis={pm.returncode} "
            f"(emerge={(pe.stderr or pe.stdout).strip().splitlines()[-3:]!r}, "
            f"mortis={(pm.stderr or pm.stdout).strip().splitlines()[-3:]!r})"
        )
        print(f"  [FAIL] {msg}")
        failures.append(msg)
        return
    e_map = parse_emerge_pv(pe.stdout)
    m_map = parse_mortis_resolve(pm.stdout)
    diffs = diff_common_sat_actions(e_map, m_map, check_repo=True)
    if set(e_map) != want_cpvs:
        diffs.append(f"emerge={sorted(e_map)} want={sorted(want_cpvs)}")
    if set(m_map) != want_cpvs:
        diffs.append(f"mortis={sorted(m_map)} want={sorted(want_cpvs)}")
    for cpv, kind in (want_kinds or {}).items():
        if m_map.get(cpv, {}).get("kind") != kind:
            diffs.append(f"{cpv} kind={m_map.get(cpv, {}).get('kind')} want={kind}")
    for cpv, en in (want_enabled or {}).items():
        if m_map.get(cpv, {}).get("enabled") != en:
            diffs.append(f"{cpv} enabled={sorted(m_map.get(cpv, {}).get('enabled', ()))} want={sorted(en)}")
    for cpv, dis in (want_disabled or {}).items():
        if m_map.get(cpv, {}).get("disabled") != dis:
            diffs.append(f"{cpv} disabled={sorted(m_map.get(cpv, {}).get('disabled', ()))} want={sorted(dis)}")
    if check_warn_substr:
        e_all = pe.stdout + pe.stderr
        m_doc = json.loads(pm.stdout)
        m_warns = "\n".join(str(w) for w in m_doc.get("warnings", [])) + "\n" + pm.stderr
        if check_warn_substr not in e_all:
            diffs.append(f"emerge missing warning {check_warn_substr!r}")
        if check_warn_substr not in m_warns:
            diffs.append(f"mortis missing warning {check_warn_substr!r}")
    if diffs:
        msg = f"[{name}] {'; '.join(diffs)}"
        print(f"  [FAIL] {msg}")
        failures.append(msg)
    else:
        sp = (t_e / t_m) if t_m > 0 else 0.0
        print(f"  [OK] {name}: {len(m_map)} actions exact match {sorted(m_map)} (emerge {t_e:.2f}s vs mortis {t_m:.2f}s, {sp:.1f}x)")


def _run_bdeps_auto_m98(
    mortis_bin: Path,
    base: Path,
    arch: str,
    chost: str,
    clean_env: dict,
    nonroot: dict,
) -> list[str]:
    print('=== Tier 3e-3: Portage 3.0.83 bdeps="auto" Parity (M98a–c) ===')
    sbase = base / "sat_m98"
    shutil.rmtree(sbase, ignore_errors=True)
    failures: list[str] = []
    base_clean = {k: v for k, v in clean_env.items() if k != "EMERGE_DEFAULT_OPTS"}

    def _run_m98_case(name: str, eprefix: Path, flags: list[str], *, want_cpvs: set[str]):
        _run_exact_sat_case(
            mortis_bin, name, eprefix, flags, base_clean, nonroot, failures, want_cpvs=want_cpvs
        )

    # --- M98a & M98c: Binpkg-installed dev-vcs/git with available repo BDEPEND (not in VDB) ---
    ep98a, repo98a, _ = _init_safety_root(sbase / "m98a", arch, chost)
    (repo98a / "profiles/categories").write_text("app-misc\ndev-libs\ndev-lang\ndev-vcs\nsys-devel\n")
    _write_ebuild_and_cache(repo98a, "dev-lang", "rust-bin-1.99.1", slot="stable/1.99")
    _write_ebuild_and_cache(repo98a, "dev-lang", "rust-1.99.1", slot="1.99")
    _write_ebuild_and_cache(
        repo98a, "dev-vcs", "git-2.56.1",
        iuse="+rust",
        bdepend="rust? ( || ( >=dev-lang/rust-bin-1.90.0:* >=dev-lang/rust-1.90.0:* ) )",
    )
    write_synthetic_vdb(
        ep98a, "dev-vcs", "git-2.56.1",
        iuse="+rust", use="rust",
        bdepend="|| ( >=dev-lang/rust-bin-1.90.0:* >=dev-lang/rust-1.90.0:* )",
        repo="safety", counter=1, with_bin=False,
    )
    # M98a: default bdeps="auto" (no --with-bdeps, no -k) -> BOTH pull rust-bin
    _run_m98_case(
        "M98a-bdeps-auto-pulls-available-repo-bdep",
        ep98a, ["-uDN1", "--dynamic-deps=n", "dev-vcs/git"],
        want_cpvs={"dev-lang/rust-bin-1.99.1"},
    )
    # M98c: explicit --with-bdeps=n AND separately -k -> NEITHER pulls rust-bin
    _run_m98_case(
        "M98c1-with-bdeps-n-skips-repo-bdep",
        ep98a, ["-uDN1", "--with-bdeps=n", "--dynamic-deps=n", "dev-vcs/git"],
        want_cpvs=set(),
    )
    _run_m98_case(
        "M98c2-usepkg-k-skips-repo-bdep",
        ep98a, ["-uDN1k", "--dynamic-deps=n", "dev-vcs/git"],
        want_cpvs=set(),
    )

    # --- M98b: Installed package with removed AND masked historic BDEPEND ---
    ep98b, repo98b, _ = _init_safety_root(sbase / "m98b", arch, chost)
    _write_ebuild_and_cache(repo98b, "dev-libs", "masked-bdep-1.0")
    (repo98b / "profiles/package.mask").write_text("dev-libs/masked-bdep\n")
    _write_ebuild_and_cache(
        repo98b, "app-misc", "historic-pkg-1.0",
        bdepend="dev-libs/removed-bdep dev-libs/masked-bdep",
    )
    write_synthetic_vdb(
        ep98b, "app-misc", "historic-pkg-1.0",
        bdepend="dev-libs/removed-bdep dev-libs/masked-bdep",
        repo="safety", counter=1, with_bin=False,
    )
    _run_m98_case(
        "M98b-bdeps-auto-skips-removed-and-masked-bdep",
        ep98b, ["-uDN1", "--dynamic-deps=n", "app-misc/historic-pkg"],
        want_cpvs=set(),
    )

    return failures


def _run_binpkg_bdeps_and_anyof_m99(
    mortis_bin: Path,
    base: Path,
    arch: str,
    chost: str,
    clean_env: dict,
    nonroot: dict,
) -> list[str]:
    print("=== Tier 3e-4: Atom-Scoped _equiv_ebuild_visible, AnyOf Multi-Slot & Binpkg BDEPEND (M99a–c) ===")
    sbase = base / "sat_m99"
    shutil.rmtree(sbase, ignore_errors=True)
    failures: list[str] = []
    base_clean = {k: v for k, v in clean_env.items() if k != "EMERGE_DEFAULT_OPTS"}

    def _run_m99(name: str, eprefix: Path, flags: list[str], *, want_cpvs: set[str] | None):
        _run_exact_sat_case(
            mortis_bin, name, eprefix, flags, base_clean, nonroot, failures, want_cpvs=want_cpvs
        )

    # M99a: Live binpkg ahead of repo snapshot (`automake-1.20` + `automake-wrapper` mirror)
    ep99a, repo99a, pkg99a = _init_safety_root(sbase / "m99a", arch, chost)
    _write_ebuild_and_cache(repo99a, "app-misc", "wrap-1", slot="0")
    _write_ebuild_and_cache(repo99a, "app-misc", "wrap-2", slot="0", keywords=f"~{arch}")
    _write_ebuild_and_cache(repo99a, "app-misc", "am-1.0", slot="1", rdepend=">=app-misc/wrap-1")
    _write_ebuild_and_cache(repo99a, "app-misc", "am-2.0", slot="2", keywords=f"~{arch}", rdepend=">=app-misc/wrap-2")
    _write_ebuild_and_cache(
        repo99a, "app-misc", "zlib-sim-1.0",
        bdepend="|| ( >=app-misc/am-2.0:2 >=app-misc/am-1.0:1 )",
    )
    _write_ebuild_and_cache(repo99a, "app-misc", "libtool-sim-1.0", rdepend=">=app-misc/am-1.0:*")
    _write_ebuild_and_cache(repo99a, "app-misc", "ahead-1.0")
    write_synthetic_vdb(ep99a, "app-misc", "wrap-1", repo="safety", counter=1, with_bin=False)
    write_synthetic_vdb(ep99a, "app-misc", "am-1.0", slot="1", rdepend=">=app-misc/wrap-1", repo="safety", counter=2, with_bin=False)
    write_synthetic_vdb(
        ep99a, "app-misc", "zlib-sim-1.0",
        bdepend="|| ( >=app-misc/am-2.0:2 >=app-misc/am-1.0:1 )",
        repo="safety", counter=3, with_bin=False,
    )
    write_synthetic_vdb(ep99a, "app-misc", "libtool-sim-1.0", rdepend=">=app-misc/am-1.0:*", repo="safety", counter=4, with_bin=False)
    write_synthetic_vdb(ep99a, "app-misc", "ahead-1.0", repo="safety", counter=5, with_bin=False)
    _write_binpkg_catalog(
        pkg99a,
        arch,
        chost,
        [
            {"CPV": "app-misc/am-2.0", "SLOT": "2", "REPO": "safety", "KEYWORDS": arch, "RDEPEND": ">=app-misc/wrap-2"},
            {"CPV": "app-misc/wrap-2", "SLOT": "0", "REPO": "safety", "KEYWORDS": arch},
            {"CPV": "app-misc/ahead-2.0", "SLOT": "0", "REPO": "safety", "KEYWORDS": arch},
        ],
    )
    (ep99a / "var/lib/portage/world").write_text("app-misc/zlib-sim\napp-misc/am:1\napp-misc/ahead\n")
    _run_m99(
        "M99a1-binhost-ahead-anyof-uDNk-bdeps-y",
        ep99a, ["-uDNk", "--with-bdeps=y", "--dynamic-deps=n", "@world"],
        want_cpvs={"app-misc/am-2.0", "app-misc/wrap-2"},
    )
    _run_m99(
        "M99a2-binhost-ahead-uDNk-default-skips-bdeps",
        ep99a, ["-uDNk", "--dynamic-deps=n", "@world"],
        want_cpvs=set(),
    )
    _run_m99(
        "M99a3-binhost-ahead-source-uDN-bdeps-y",
        ep99a, ["-uDN", "--with-bdeps=y", "--dynamic-deps=n", "@world"],
        want_cpvs=set(),
    )
    _run_m99(
        "M99a4-star-atom-visible-repo-blocks-binpkg-ahead",
        ep99a, ["-uDN1k", "--with-bdeps=y", "--dynamic-deps=n", "app-misc/libtool-sim"],
        want_cpvs=set(),
    )
    # Blocked visible repo ebuild must NOT silently fall back to unverified binpkg,
    # unless another active atom has zero visible repo ebuilds (`need2`).
    _write_ebuild_and_cache(repo99a, "app-misc", "foo-1.0")
    _write_ebuild_and_cache(repo99a, "app-misc", "foo-2.0", keywords=f"~{arch}")
    _write_ebuild_and_cache(repo99a, "app-misc", "blk-1.0", rdepend="!<=app-misc/foo-1.0")
    _write_ebuild_and_cache(repo99a, "app-misc", "need2-1.0", rdepend=">=app-misc/foo-2.0")
    _write_ebuild_and_cache(repo99a, "app-misc", "ms-1.0", slot="1")
    _write_ebuild_and_cache(repo99a, "app-misc", "ms-2.0", slot="2", keywords=f"~{arch}")
    _write_ebuild_and_cache(repo99a, "app-misc", "msblk-1.0", rdepend="!app-misc/ms:1")
    _write_binpkg_catalog(
        pkg99a,
        arch,
        chost,
        [
            {"CPV": "app-misc/am-2.0", "SLOT": "2", "REPO": "safety", "KEYWORDS": arch, "RDEPEND": ">=app-misc/wrap-2"},
            {"CPV": "app-misc/wrap-2", "SLOT": "0", "REPO": "safety", "KEYWORDS": arch},
            {"CPV": "app-misc/ahead-2.0", "SLOT": "0", "REPO": "safety", "KEYWORDS": arch},
            {"CPV": "app-misc/foo-2.0", "SLOT": "0", "REPO": "safety", "KEYWORDS": arch},
            {"CPV": "app-misc/ms-2.0", "SLOT": "2", "REPO": "safety", "KEYWORDS": arch},
        ],
    )
    _run_m99(
        "M99a5-same-slot-blocked-no-unequiv-binpkg-fallback",
        ep99a, ["-1k", "app-misc/foo", "app-misc/blk"],
        want_cpvs=None,
    )
    _run_m99(
        "M99a6-multi-slot-blocked-no-unequiv-binpkg-fallback",
        ep99a, ["-1k", "app-misc/ms", "app-misc/msblk"],
        want_cpvs=None,
    )
    _run_m99(
        "M99a7-shared-slot-justified-unequiv-binpkg",
        ep99a, ["-1k", "app-misc/foo", "app-misc/need2", "app-misc/blk"],
        want_cpvs={"app-misc/blk-1.0", "app-misc/foo-2.0", "app-misc/need2-1.0"},
    )

    # M99b: Same-CPN multi-slot AnyOf upgrade (forward, reversed, non-deep keep,
    # no-downgrade, in-graph tier 2/3, --exclude slot scope, virtual/* multi-slot)
    ep99b, repo99b, _ = _init_safety_root(sbase / "m99b", arch, chost)
    (repo99b / "profiles/categories").write_text("app-misc\ndev-libs\nsys-devel\nvirtual\n")
    (repo99b / "metadata/md5-cache/virtual").mkdir(parents=True, exist_ok=True)
    _write_ebuild_and_cache(repo99b, "app-misc", "am-1.0", slot="1")
    _write_ebuild_and_cache(repo99b, "app-misc", "am-2.0", slot="2")
    _write_ebuild_and_cache(repo99b, "app-misc", "sd-1.0", slot="1")
    _write_ebuild_and_cache(repo99b, "app-misc", "sd-2.0", slot="2")
    _write_ebuild_and_cache(repo99b, "app-misc", "rev-parent-1.0", rdepend="|| ( >=app-misc/am-1.0:1 >=app-misc/am-2.0:2 )")
    _write_ebuild_and_cache(repo99b, "app-misc", "sd-parent-1.0", rdepend="|| ( app-misc/sd:1 app-misc/sd:2 )")
    _write_ebuild_and_cache(repo99b, "app-misc", "up-parent-1.0")
    _write_ebuild_and_cache(repo99b, "app-misc", "up-parent-2.0", rdepend="|| ( >=app-misc/am-2.0:2 >=app-misc/am-1.0:1 )")
    _write_ebuild_and_cache(repo99b, "app-misc", "ingraph-1.0")
    _write_ebuild_and_cache(repo99b, "app-misc", "bar-1.0", slot="1")
    _write_ebuild_and_cache(repo99b, "app-misc", "bar-1.5", slot="1")
    _write_ebuild_and_cache(repo99b, "app-misc", "bar-2.0", slot="2")
    _write_ebuild_and_cache(repo99b, "app-misc", "pfwd-1.0", rdepend="|| ( app-misc/ingraph app-misc/bar:2 )")
    _write_ebuild_and_cache(repo99b, "app-misc", "prev-1.0", rdepend="|| ( app-misc/bar:2 app-misc/ingraph )")
    _write_ebuild_and_cache(repo99b, "virtual", "vam-1.0", slot="1")
    _write_ebuild_and_cache(repo99b, "virtual", "vam-2.0", slot="2")
    _write_ebuild_and_cache(repo99b, "app-misc", "vpar-1.0", rdepend="|| ( >=virtual/vam-1.0:1 >=virtual/vam-2.0:2 )")
    write_synthetic_vdb(ep99b, "app-misc", "am-1.0", slot="1", repo="safety", counter=1, with_bin=False)
    write_synthetic_vdb(ep99b, "app-misc", "sd-2.0", slot="2", repo="safety", counter=2, with_bin=False)
    write_synthetic_vdb(ep99b, "app-misc", "rev-parent-1.0", rdepend="|| ( >=app-misc/am-1.0:1 >=app-misc/am-2.0:2 )", repo="safety", counter=3, with_bin=False)
    write_synthetic_vdb(ep99b, "app-misc", "sd-parent-1.0", rdepend="|| ( app-misc/sd:1 app-misc/sd:2 )", repo="safety", counter=4, with_bin=False)
    write_synthetic_vdb(ep99b, "app-misc", "up-parent-1.0", repo="safety", counter=5, with_bin=False)
    write_synthetic_vdb(ep99b, "app-misc", "bar-1.0", slot="1", repo="safety", counter=6, with_bin=False)
    write_synthetic_vdb(ep99b, "virtual", "vam-1.0", slot="1", repo="safety", counter=7, with_bin=False)
    write_synthetic_vdb(ep99b, "app-misc", "vpar-1.0", rdepend="|| ( >=virtual/vam-1.0:1 >=virtual/vam-2.0:2 )", repo="safety", counter=8, with_bin=False)
    (ep99b / "var/lib/portage/world").write_text("app-misc/rev-parent\napp-misc/am:1\napp-misc/sd-parent\n")
    _run_m99(
        "M99b1-anyof-reversed-same-cpn-upgrades-no-downgrade",
        ep99b, ["-uDN", "--dynamic-deps=n", "@world"],
        want_cpvs={"app-misc/am-2.0"},
    )
    _run_m99(
        "M99b2-anyof-nondeep-u1-keeps-installed-slot",
        ep99b, ["-u1", "--dynamic-deps=n", "app-misc/up-parent"],
        want_cpvs={"app-misc/up-parent-2.0"},
    )
    _run_m99(
        "M99b3a-anyof-ingraph-beats-orphan-vdb-fwd",
        ep99b, ["-uD1", "--dynamic-deps=n", "app-misc/ingraph", "app-misc/pfwd"],
        want_cpvs={"app-misc/ingraph-1.0", "app-misc/pfwd-1.0"},
    )
    _run_m99(
        "M99b3b-anyof-ingraph-beats-orphan-vdb-rev",
        ep99b, ["-uD1", "--dynamic-deps=n", "app-misc/ingraph", "app-misc/prev"],
        want_cpvs={"app-misc/ingraph-1.0", "app-misc/prev-1.0"},
    )
    _run_m99(
        "M99b4a-anyof-exclude-old-slot-still-upgrades-new-slot",
        ep99b, ["-uDN", "--exclude", "app-misc/am:1", "--dynamic-deps=n", "@world"],
        want_cpvs={"app-misc/am-2.0"},
    )
    _run_m99(
        "M99b4b-anyof-exclude-new-slot-keeps-installed-slot",
        ep99b, ["-uDN", "--exclude", "app-misc/am:2", "--dynamic-deps=n", "@world"],
        want_cpvs=set(),
    )
    _run_m99(
        "M99b5-anyof-virtual-multislot-upgrades",
        ep99b, ["-uDN1", "--dynamic-deps=n", "app-misc/vpar"],
        want_cpvs={"virtual/vam-2.0"},
    )

    # M99c: Binpkg optional DEPEND/BDEPEND under --with-bdeps=y (skipping ghost/blocker) vs default
    ep99c, repo99c, pkg99c = _init_safety_root(sbase / "m99c", arch, chost)
    _write_ebuild_and_cache(repo99c, "app-misc", "blk-victim-1.0")
    _write_ebuild_and_cache(repo99c, "app-misc", "real-bdep-1.0")
    _write_ebuild_and_cache(repo99c, "app-misc", "real-dep-1.0")
    _write_ebuild_and_cache(repo99c, "app-misc", "bin-cons-1.0")
    _write_ebuild_and_cache(repo99c, "app-misc", "bin-cons-2.0", depend="app-misc/real-dep", bdepend="app-misc/real-bdep")
    write_synthetic_vdb(ep99c, "app-misc", "blk-victim-1.0", repo="safety", counter=1, with_bin=False)
    write_synthetic_vdb(ep99c, "app-misc", "bin-cons-1.0", repo="safety", counter=2, with_bin=False)
    _write_binpkg_catalog(
        pkg99c,
        arch,
        chost,
        [
            {
                "CPV": "app-misc/bin-cons-2.0", "REPO": "safety", "KEYWORDS": arch,
                "DEPEND": "app-misc/real-dep",
                "BDEPEND": "app-misc/real-bdep app-misc/ghost-missing !app-misc/blk-victim",
            },
            {"CPV": "app-misc/real-bdep-1.0", "REPO": "safety", "KEYWORDS": arch},
            {"CPV": "app-misc/real-dep-1.0", "REPO": "safety", "KEYWORDS": arch},
        ],
    )
    (ep99c / "var/lib/portage/world").write_text("app-misc/bin-cons\napp-misc/blk-victim\n")
    _run_m99(
        "M99c1-binpkg-bdeps-y-pulls-optional-bdep-and-dep",
        ep99c, ["-uDNk", "--binpkg-changed-deps=n", "--with-bdeps=y", "--dynamic-deps=n", "@world"],
        want_cpvs={"app-misc/bin-cons-2.0", "app-misc/real-bdep-1.0", "app-misc/real-dep-1.0"},
    )
    _run_m99(
        "M99c2-binpkg-default-skips-bdep-and-dep",
        ep99c, ["-uDNk", "--binpkg-changed-deps=n", "--dynamic-deps=n", "@world"],
        want_cpvs={"app-misc/bin-cons-2.0"},
    )

    return failures


def _run_wave1_sat_parity_m100(
    mortis_bin: Path,
    base: Path,
    arch: str,
    chost: str,
    clean_env: dict,
    nonroot: dict,
) -> list[str]:
    """Wave 1 Portage 3.0.83 parity regressions (H1/M19, H3, H4, H6, M3, M6)."""
    print("=== Tier 3e-5: Wave 1 SAT/Binpkg/VDB Parity Regressions (M100a–f) ===")
    sbase = base / "sat_m100"
    shutil.rmtree(sbase, ignore_errors=True)
    failures: list[str] = []
    base_clean = {k: v for k, v in clean_env.items() if k != "EMERGE_DEFAULT_OPTS"}

    def _run_m100_sat(name: str, eprefix: Path, flags: list[str], **kw):
        _run_exact_sat_case(mortis_bin, name, eprefix, flags, base_clean, nonroot, failures, **kw)

    # --- M100a (H1 + M19): Unsigned remote Packages index under default verify-signature = true ---
    # Default /usr/share/portage/config/binrepos.conf sets `[DEFAULT] verify-signature = true`.
    # Both Portage and mortis must load `.gpkg.tar` entries from an unsigned remote `Packages`
    # index while rejecting `.tbz2` (XPAK) and PATH-less legacy entries under `gpkg_only`.
    h1_bh_dir = sbase / "m100a_binhost"
    h1_bh_dir.mkdir(parents=True, exist_ok=True)
    _write_binpkg_catalog(
        h1_bh_dir,
        arch,
        chost,
        [
            {"CPV": "app-misc/h1-gpkg-1.0", "REPO": "safety", "KEYWORDS": arch, "EXT": ".gpkg.tar"},
            {"CPV": "app-misc/h1-xpak-1.0", "REPO": "safety", "KEYWORDS": arch, "EXT": ".tbz2"},
            {"CPV": "app-misc/h1-nopath-1.0", "REPO": "safety", "KEYWORDS": arch, "EXT": ".tbz2", "OMIT_PATH": True},
        ],
    )

    # --- M100d (H6) & M100e (M3) shared remote binhost ---
    h6_bh_dir = sbase / "m100de_binhost"
    h6_bh_dir.mkdir(parents=True, exist_ok=True)
    _write_binpkg_catalog(
        h6_bh_dir,
        arch,
        chost,
        [
            # H6: same (CPV, BUILD_ID=1) as local PKGDIR, but different BUILD_TIME, SIZE, MTIME, and USE
            {
                "CPV": "app-misc/shadow-bin-1.0",
                "BUILD_ID": 1,
                "BUILD_TIME": 1700000200,
                "MTIME": 1700000200,
                "REPO": "safety",
                "KEYWORDS": arch,
                "IUSE": "+feat",
                "USE": "feat",
                "PAYLOAD": b"remote-binpkg-distinct-size-and-payload-for-h6\n",
            },
            # M3 remote: older BUILD_ID=1 matches USE="feat"; newer BUILD_ID=2 has USE=""
            {
                "CPV": "app-misc/rank-rbin-1.0",
                "BUILD_ID": 1,
                "BUILD_TIME": 1700000100,
                "REPO": "safety",
                "KEYWORDS": arch,
                "IUSE": "feat",
                "USE": "feat",
            },
            {
                "CPV": "app-misc/rank-rbin-1.0",
                "BUILD_ID": 2,
                "BUILD_TIME": 1700000500,
                "REPO": "safety",
                "KEYWORDS": arch,
                "IUSE": "feat",
                "USE": "",
            },
        ],
    )

    class _DispatchHandler(http.server.SimpleHTTPRequestHandler):
        def translate_path(self, path):
            clean = path.split("?", 1)[0].split("#", 1)[0]
            if clean.startswith("/h1/"):
                rel = clean[len("/h1/"):].lstrip("/")
                return str(h1_bh_dir / rel)
            if clean.startswith("/h6/"):
                rel = clean[len("/h6/"):].lstrip("/")
                return str(h6_bh_dir / rel)
            return str(sbase / "__nonexistent__")

        def log_message(self, format, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _DispatchHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    try:
        # M100a fixture (NOTE: NO -binpkg-request-signature, NO binpkg-ignore-signature, NO verify-signature = false!)
        ep100a, repo100a, pkg100a = _init_safety_root(sbase / "m100a", arch, chost)
        (ep100a / "etc/portage/make.conf").write_text(
            f'PORTAGE_TMPDIR="{ep100a}/var/tmp"\n'
            f'PKGDIR="{pkg100a}"\n'
            f'DISTDIR="{ep100a}/distfiles"\n'
            f'ACCEPT_KEYWORDS="{arch}"\n'
            'ACCEPT_LICENSE="*"\n'
            'FEATURES="-sandbox -usersandbox -userpriv -fakeroot -ipc-sandbox -network-sandbox '
            '-pid-sandbox -mount-sandbox -news"\n'
        )
        (ep100a / "etc/portage/binrepos.conf").mkdir(parents=True, exist_ok=True)
        (ep100a / "etc/portage/binrepos.conf/test.conf").write_text(
            f"[test-h1]\npriority = 10\nsync-uri = http://127.0.0.1:{port}/h1/\n"
        )
        (ep100a / "var/cache/edb/binhost/127.0.0.1").mkdir(parents=True, exist_ok=True)
        for pf in ("h1-gpkg-1.0", "h1-xpak-1.0", "h1-nopath-1.0"):
            _write_ebuild_and_cache(repo100a, "app-misc", pf)

        _run_m100_sat(
            "M100a1-h1-unsigned-index-default-verify-sig-gpkg-vs-xpak-g",
            ep100a, ["-1g", "--dynamic-deps=n", "app-misc/h1-gpkg", "app-misc/h1-xpak", "app-misc/h1-nopath"],
            want_cpvs={"app-misc/h1-gpkg-1.0", "app-misc/h1-xpak-1.0", "app-misc/h1-nopath-1.0"},
            want_kinds={
                "app-misc/h1-gpkg-1.0": "binary",
                "app-misc/h1-xpak-1.0": "ebuild",
                "app-misc/h1-nopath-1.0": "ebuild",
            },
        )
        _run_m100_sat(
            "M100a2-h1-unsigned-index-default-verify-sig-gpkg-G",
            ep100a, ["-1G", "--dynamic-deps=n", "app-misc/h1-gpkg"],
            want_cpvs={"app-misc/h1-gpkg-1.0"},
            want_kinds={"app-misc/h1-gpkg-1.0": "binary"},
        )
        _run_m100_sat(
            "M100a3-h1-unsigned-index-xpak-rejected-G-unsat",
            ep100a, ["-1G", "--dynamic-deps=n", "app-misc/h1-xpak"],
            want_cpvs=None,
        )
        _run_m100_sat(
            "M100a4-m19-pathless-xpak-rejected-G-unsat",
            ep100a, ["-1G", "--dynamic-deps=n", "app-misc/h1-nopath"],
            want_cpvs=None,
        )

        # --- M100b (H3): Default --rebuild-if-new-slot=y rebuilding := consumer onto new main slot ---
        ep100b, repo100b, _ = _init_safety_root(sbase / "m100b", arch, chost)
        _write_ebuild_and_cache(repo100b, "dev-libs", "ns-lib-1.0", slot="1/1")
        _write_ebuild_and_cache(repo100b, "dev-libs", "ns-lib-2.0", slot="2/2")
        _write_ebuild_and_cache(repo100b, "app-misc", "ns-consumer-1.0", rdepend="dev-libs/ns-lib:=")
        _write_ebuild_and_cache(repo100b, "app-misc", "ns-capped-1.0", rdepend="<dev-libs/ns-lib-2:=")
        write_synthetic_vdb(ep100b, "dev-libs", "ns-lib-1.0", slot="1/1", repo="safety", counter=1, with_bin=False)
        write_synthetic_vdb(
            ep100b, "app-misc", "ns-consumer-1.0",
            rdepend="dev-libs/ns-lib:1/1=", repo="safety", counter=2, with_bin=False,
        )
        write_synthetic_vdb(
            ep100b, "app-misc", "ns-capped-1.0",
            rdepend="dev-libs/ns-lib:1/1=", repo="safety", counter=3, with_bin=False,
        )
        (ep100b / "var/lib/portage/world").write_text("app-misc/ns-consumer\n")
        _run_m100_sat(
            "M100b1-h3-default-rebuild-if-new-slot-rebuilds-consumer",
            ep100b, ["-uDN", "@world"],
            want_cpvs={"dev-libs/ns-lib-2.0", "app-misc/ns-consumer-1.0"},
        )
        (ep100b / "var/lib/portage/world").write_text("app-misc/ns-capped\n")
        _run_m100_sat(
            "M100b2-h3-capped-slot-operator-stays-on-old-slot",
            ep100b, ["-uDN", "@world"],
            want_cpvs=set(),
        )

        # --- M100c (H4): Stale/missing atom in /var/lib/portage/world warns & continues ---
        ep100c, repo100c, _ = _init_safety_root(sbase / "m100c", arch, chost)
        _write_ebuild_and_cache(repo100c, "app-misc", "live-world-pkg-1.0")
        _write_ebuild_and_cache(repo100c, "app-misc", "live-world-pkg-2.0")
        write_synthetic_vdb(ep100c, "app-misc", "live-world-pkg-1.0", repo="safety", counter=1, with_bin=False)
        (ep100c / "var/lib/portage/world").write_text("app-misc/vanished-world-atom\napp-misc/live-world-pkg\n")
        _run_m100_sat(
            "M100c-h4-stale-world-atom-warns-and-continues",
            ep100c, ["-uDN", "@world"],
            want_cpvs={"app-misc/live-world-pkg-2.0"},
            check_warn_substr="app-misc/vanished-world-atom",
        )

        # --- M100d (H6) & M100e (M3): 5-tuple binpkg shadowing & -K/-G BUILD_TIME ranking ---
        ep100de, repo100de, pkg100de = _init_safety_root(
            sbase / "m100de",
            arch,
            chost,
            extra_make=f'PORTAGE_BINHOST="http://127.0.0.1:{port}/h6/"\nUSE="feat"\n',
        )
        (ep100de / "var/cache/edb/binhost/127.0.0.1").mkdir(parents=True, exist_ok=True)
        _write_ebuild_and_cache(repo100de, "app-misc", "shadow-bin-1.0", iuse="+feat")
        _write_ebuild_and_cache(repo100de, "app-misc", "rank-lbin-1.0", iuse="feat")
        _write_ebuild_and_cache(repo100de, "app-misc", "rank-rbin-1.0", iuse="feat")
        _write_binpkg_catalog(
            pkg100de,
            arch,
            chost,
            [
                # H6 local: same (CPV, BUILD_ID=1) as remote, but older BUILD_TIME, shorter SIZE, USE=""
                {
                    "CPV": "app-misc/shadow-bin-1.0",
                    "BUILD_ID": 1,
                    "BUILD_TIME": 1700000100,
                    "MTIME": 1700000100,
                    "REPO": "safety",
                    "KEYWORDS": arch,
                    "IUSE": "+feat",
                    "USE": "",
                    "PAYLOAD": b"local-short\n",
                },
                # M3 local: older BUILD_ID=1 matches USE="feat"; newer BUILD_ID=2 has USE=""
                {
                    "CPV": "app-misc/rank-lbin-1.0",
                    "BUILD_ID": 1,
                    "BUILD_TIME": 1700000100,
                    "REPO": "safety",
                    "KEYWORDS": arch,
                    "IUSE": "feat",
                    "USE": "feat",
                },
                {
                    "CPV": "app-misc/rank-lbin-1.0",
                    "BUILD_ID": 2,
                    "BUILD_TIME": 1700000500,
                    "REPO": "safety",
                    "KEYWORDS": arch,
                    "IUSE": "feat",
                    "USE": "",
                },
            ],
        )
        _run_m100_sat(
            "M100d1-h6-local-same-buildid-diff-tuple-uses-remote-g",
            ep100de, ["-1g", "--binpkg-respect-use=y", "--dynamic-deps=n", "app-misc/shadow-bin"],
            want_cpvs={"app-misc/shadow-bin-1.0"},
            want_kinds={"app-misc/shadow-bin-1.0": "binary"},
            want_enabled={"app-misc/shadow-bin-1.0": {"feat"}},
        )
        _run_m100_sat(
            "M100d2-h6-local-same-buildid-diff-tuple-uses-remote-G",
            ep100de, ["-1G", "--binpkg-respect-use=y", "--dynamic-deps=n", "app-misc/shadow-bin"],
            want_cpvs={"app-misc/shadow-bin-1.0"},
            want_kinds={"app-misc/shadow-bin-1.0": "binary"},
            want_enabled={"app-misc/shadow-bin-1.0": {"feat"}},
        )
        _run_m100_sat(
            "M100e1-m3-usepkgonly-K-newer-build-time-beats-use-match",
            ep100de, ["-1K", "--dynamic-deps=n", "app-misc/rank-lbin"],
            want_cpvs={"app-misc/rank-lbin-1.0"},
            want_kinds={"app-misc/rank-lbin-1.0": "binary"},
            want_enabled={"app-misc/rank-lbin-1.0": set()},
            want_disabled={"app-misc/rank-lbin-1.0": {"feat"}},
        )
        _run_m100_sat(
            "M100e2-m3-getbinpkgonly-G-newer-build-time-beats-use-match",
            ep100de, ["-1G", "--dynamic-deps=n", "app-misc/rank-rbin"],
            want_cpvs={"app-misc/rank-rbin-1.0"},
            want_kinds={"app-misc/rank-rbin-1.0": "binary"},
            want_enabled={"app-misc/rank-rbin-1.0": set()},
            want_disabled={"app-misc/rank-rbin-1.0": {"feat"}},
        )

        # --- M100f (M6): --dynamic-deps=y overlaying KEYWORDS from live ebuild ---
        ep100f, repo100f, _ = _init_safety_root(sbase / "m100f", arch, chost)
        _write_ebuild_and_cache(repo100f, "dev-libs", "kw-dyn-1.0", slot="1", keywords=arch)
        _write_ebuild_and_cache(repo100f, "dev-libs", "kw-dyn-2.0", slot="2", keywords=f"~{arch}")
        _write_ebuild_and_cache(repo100f, "app-misc", "kw-user-1.0", rdepend="|| ( dev-libs/kw-dyn:2 dev-libs/kw-dyn:1 )")
        write_synthetic_vdb(ep100f, "dev-libs", "kw-dyn-1.0", slot="1", repo="safety", counter=1, with_bin=False)
        write_synthetic_vdb(ep100f, "dev-libs", "kw-dyn-2.0", slot="2", repo="safety", counter=2, with_bin=False)
        write_synthetic_vdb(
            ep100f, "app-misc", "kw-user-1.0",
            rdepend="|| ( dev-libs/kw-dyn:2 dev-libs/kw-dyn:1 )", repo="safety", counter=3, with_bin=False,
        )
        (ep100f / "var/lib/portage/world").write_text("app-misc/kw-user\n")
        failures.extend(
            _compare_depclean_case(
                "M100f1-m6-dynamic-deps-y-overlays-live-keywords-depclean",
                ep100f, mortis_bin, ["--dynamic-deps=y"], base_clean, nonroot,
                expected_remove={"dev-libs/kw-dyn-2.0"},
            )
        )
        failures.extend(
            _compare_depclean_case(
                "M100f2-m6-dynamic-deps-n-keeps-vdb-keywords-depclean",
                ep100f, mortis_bin, ["--dynamic-deps=n"], base_clean, nonroot,
                expected_remove={"dev-libs/kw-dyn-1.0"},
            )
        )
    finally:
        srv.shutdown()
        srv.server_close()

    return failures


def _run_wave2_sat_parity_m101(
    mortis_bin: Path,
    base: Path,
    arch: str,
    chost: str,
    clean_env: dict,
    nonroot: dict,
) -> list[str]:
    """Wave 2 Portage 3.0.83 parity regressions (H5, H7, M7, M10)."""
    print("=== Tier 3e-6: Wave 2 SAT/CLI/Binpkg Parity Regressions (M101a–d) ===")
    sbase = base / "sat_m101"
    shutil.rmtree(sbase, ignore_errors=True)
    failures: list[str] = []
    base_clean = {k: v for k, v in clean_env.items() if k != "EMERGE_DEFAULT_OPTS"}

    def _run_m101_sat(name: str, eprefix: Path, flags: list[str], **kw):
        _run_exact_sat_case(mortis_bin, name, eprefix, flags, base_clean, nonroot, failures, **kw)

    # --- M101a (H5): --getbinpkg=n disables FEATURES="getbinpkg" ---
    h5_bh_dir = sbase / "m101a_binhost"
    h5_bh_dir.mkdir(parents=True, exist_ok=True)
    _write_binpkg_catalog(
        h5_bh_dir,
        arch,
        chost,
        [{"CPV": "app-misc/h5-pkg-1.0", "REPO": "safety", "KEYWORDS": arch}],
    )

    class _H5Handler(http.server.SimpleHTTPRequestHandler):
        def translate_path(self, path):
            rel = path.split("?", 1)[0].split("#", 1)[0].lstrip("/")
            return str(h5_bh_dir / rel)

        def log_message(self, format, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _H5Handler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()

    try:
        ep101a, repo101a, _ = _init_safety_root(
            sbase / "m101a",
            arch,
            chost,
            extra_make=f'PORTAGE_BINHOST="http://127.0.0.1:{port}/"\n',
            features_extra="getbinpkg",
        )
        (ep101a / "var/cache/edb/binhost/127.0.0.1").mkdir(parents=True, exist_ok=True)
        _write_ebuild_and_cache(repo101a, "app-misc", "h5-pkg-1.0")

        _run_m101_sat(
            "M101a1-h5-features-getbinpkg-uses-remote-binpkg",
            ep101a, ["-1", "--dynamic-deps=n", "app-misc/h5-pkg"],
            want_cpvs={"app-misc/h5-pkg-1.0"},
            want_kinds={"app-misc/h5-pkg-1.0": "binary"},
        )
        _run_m101_sat(
            "M101a2-h5-getbinpkg-n-disables-features-getbinpkg",
            ep101a, ["-1", "--getbinpkg=n", "--dynamic-deps=n", "app-misc/h5-pkg"],
            want_cpvs={"app-misc/h5-pkg-1.0"},
            want_kinds={"app-misc/h5-pkg-1.0": "ebuild"},
        )
        _run_m101_sat(
            "M101a3-h5-usepkg-n-does-not-disable-features-getbinpkg",
            ep101a, ["-1", "--usepkg=n", "--dynamic-deps=n", "app-misc/h5-pkg"],
            want_cpvs={"app-misc/h5-pkg-1.0"},
            want_kinds={"app-misc/h5-pkg-1.0": "binary"},
        )

        # --- M101b (H7): /etc/portage/patches + --binpkg-respect-user-patches=y|n ---
        ep101b, repo101b, pkg101b = _init_safety_root(sbase / "m101b", arch, chost)
        _write_ebuild_and_cache(repo101b, "app-misc", "h7-pkg-1.0")
        _write_binpkg_catalog(
            pkg101b,
            arch,
            chost,
            [{"CPV": "app-misc/h7-pkg-1.0", "REPO": "safety", "KEYWORDS": arch}],
        )
        patch_dir = ep101b / "etc/portage/patches/app-misc/h7-pkg"
        patch_dir.mkdir(parents=True, exist_ok=True)
        (patch_dir / "01-local.patch").write_text("diff --git a/x b/x\n")

        _run_m101_sat(
            "M101b1-h7-default-user-patches-falls-back-to-ebuild",
            ep101b, ["-1k", "--dynamic-deps=n", "app-misc/h7-pkg"],
            want_cpvs={"app-misc/h7-pkg-1.0"},
            want_kinds={"app-misc/h7-pkg-1.0": "ebuild"},
        )
        _run_m101_sat(
            "M101b2-h7-binpkg-respect-user-patches-n-uses-binpkg",
            ep101b, ["-1k", "--binpkg-respect-user-patches=n", "--dynamic-deps=n", "app-misc/h7-pkg"],
            want_cpvs={"app-misc/h7-pkg-1.0"},
            want_kinds={"app-misc/h7-pkg-1.0": "binary"},
        )
        _run_m101_sat(
            "M101b3-h7-usepkgonly-with-user-patches-unsat",
            ep101b, ["-1K", "--dynamic-deps=n", "app-misc/h7-pkg"],
            want_cpvs=None,
        )

        # --- M101c (M7): finite --deep=1 and --ignore-built-slot-operator-deps=y ---
        ep101c, repo101c, _ = _init_safety_root(sbase / "m101c", arch, chost)
        _write_ebuild_and_cache(repo101c, "app-misc", "d-leaf-1.0")
        _write_ebuild_and_cache(repo101c, "app-misc", "d-leaf-2.0")
        _write_ebuild_and_cache(repo101c, "app-misc", "d-mid-1.0", rdepend="app-misc/d-leaf")
        _write_ebuild_and_cache(repo101c, "app-misc", "d-top-1.0", rdepend="app-misc/d-mid")
        write_synthetic_vdb(ep101c, "app-misc", "d-leaf-1.0", repo="safety", counter=1, with_bin=False)
        write_synthetic_vdb(ep101c, "app-misc", "d-mid-1.0", rdepend="app-misc/d-leaf", repo="safety", counter=2, with_bin=False)
        write_synthetic_vdb(ep101c, "app-misc", "d-top-1.0", rdepend="app-misc/d-mid", repo="safety", counter=3, with_bin=False)
        _run_m101_sat(
            "M101c1-m7-finite-deep-1-skips-depth-2-leaf",
            ep101c, ["-u", "--deep=1", "app-misc/d-top"],
            want_cpvs=set(),
        )
        _run_m101_sat(
            "M101c2-m7-finite-deep-2-upgrades-depth-2-leaf",
            ep101c, ["-u", "--deep=2", "app-misc/d-top"],
            want_cpvs={"app-misc/d-leaf-2.0"},
        )

        _write_ebuild_and_cache(repo101c, "dev-libs", "so-lib-1.0", slot="0/1")
        _write_ebuild_and_cache(repo101c, "dev-libs", "so-lib-2.0", slot="0/2")
        _write_ebuild_and_cache(repo101c, "app-misc", "so-app-1.0", rdepend="dev-libs/so-lib:=")
        write_synthetic_vdb(ep101c, "dev-libs", "so-lib-1.0", slot="0/1", repo="safety", counter=4, with_bin=False)
        write_synthetic_vdb(
            ep101c, "app-misc", "so-app-1.0",
            rdepend="dev-libs/so-lib:0/1=", repo="safety", counter=5, with_bin=False,
        )
        (ep101c / "var/lib/portage/world").write_text("app-misc/so-app\n")
        _run_m101_sat(
            "M101c3-m7-default-subslot-rebuilds-consumer",
            ep101c, ["-uD", "@world"],
            want_cpvs={"dev-libs/so-lib-2.0", "app-misc/so-app-1.0"},
        )
        _run_m101_sat(
            "M101c4-m7-ignore-built-slot-operator-deps-skips-rebuild",
            ep101c, ["-uD", "--ignore-built-slot-operator-deps=y", "@world"],
            want_cpvs={"dev-libs/so-lib-2.0"},
        )

        # --- M101d (M10): FEATURES="buildpkg buildpkg-proactive" + --buildpkg-exclude ---
        ep101d, repo101d, pkg101d = _init_safety_root(
            sbase / "m101d",
            arch,
            chost,
            features_extra="buildpkg buildpkg-proactive",
        )
        _write_ebuild_and_cache(repo101d, "app-misc", "pro-pkg-1.0")
        write_synthetic_vdb(ep101d, "app-misc", "pro-pkg-1.0", repo="safety", counter=1, with_bin=False)
        _run_m101_sat(
            "M101d1-m10-buildpkg-proactive-rebuilds-without-binpkg",
            ep101d, ["-u", "app-misc/pro-pkg"],
            want_cpvs={"app-misc/pro-pkg-1.0"},
            want_kinds={"app-misc/pro-pkg-1.0": "ebuild"},
        )
        _run_m101_sat(
            "M101d2-m10-buildpkg-proactive-honors-buildpkg-exclude",
            ep101d, ["-u", "--buildpkg-exclude", "app-misc/pro-pkg", "app-misc/pro-pkg"],
            want_cpvs=set(),
        )
        _write_binpkg_catalog(
            pkg101d,
            arch,
            chost,
            [{"CPV": "app-misc/pro-pkg-1.0", "REPO": "safety", "KEYWORDS": arch}],
        )
        _run_m101_sat(
            "M101d3-m10-buildpkg-proactive-skips-when-binpkg-exists",
            ep101d, ["-u", "app-misc/pro-pkg"],
            want_cpvs=set(),
        )
    finally:
        srv.shutdown()
        srv.server_close()

    return failures
