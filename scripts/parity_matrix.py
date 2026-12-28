#!/usr/bin/env python3
"""Tier 2: Synthetic Disposable-Root SAT Matrix (PORTAGE_OVERRIDE_EPREFIX).

Builds a fully isolated ~30-package synthetic Gentoo repository, aged VDB,
local PKGDIR, and localhost HTTP PORTAGE_BINHOST under /tmp (zero root,
zero host VDB or /var/db/repos/gentoo leakage) and runs differential
SAT cells against real `emerge -pv`, comparing `(cpv, kind, slot, USE)`.
"""

import hashlib
import http.server
import os
import platform
import re
import shutil
import threading
from pathlib import Path

from parity_eapi import run_eapi_parity_cases
from parity_extra import (
    compare_sat_case,
    diff_common_sat_actions,
    parse_emerge_pv,
    parse_mortis_resolve,
    portage_nonroot_env,
    run_cmd,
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
    slot: str = "0",
    iuse: str = "",
    rdepend: str = "",
    depend: str = "",
    bdepend: str = "",
    pdepend: str = "",
    idepend: str = "",
    properties: str = "",
    keywords: str = "amd64 arm64",
):
    pn = _cpv_to_cp(f"{cat}/{pf}").split("/", 1)[1]
    eb_dir = repo / cat / pn
    eb_dir.mkdir(parents=True, exist_ok=True)
    lines = [
        "EAPI=8",
        f'DESCRIPTION="synthetic parity package {cat}/{pf}"',
        f'SLOT="{slot}"',
        f'KEYWORDS="{keywords}"',
        'LICENSE="MIT"',
    ]
    for key, val in (
        ("IUSE", iuse),
        ("RDEPEND", rdepend),
        ("DEPEND", depend),
        ("BDEPEND", bdepend),
        ("PDEPEND", pdepend),
        ("IDEPEND", idepend),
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
        "EAPI": "8",
        "KEYWORDS": keywords,
        "LICENSE": "MIT",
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
        rel = Path(cp) / f"{pf}-{bid}.gpkg.tar"
        dest = base_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        payload = f"synthetic-gpkg:{cpv}:{bid}\n".encode()
        dest.write_bytes(payload)
        st = dest.stat()
        d = {
            "CPV": cpv,
            "BUILD_ID": bid,
            "BUILD_TIME": str(sp.get("BUILD_TIME", 1700000000)),
            "EAPI": "8",
            "KEYWORDS": arch,
            "LICENSE": "MIT",
            "SLOT": sp.get("SLOT", "0"),
            "CHOST": chost,
            "REPO": "synth",
            "USE": sp.get("USE", ""),
            "IUSE": sp.get("IUSE", ""),
            "DEFINED_PHASES": "-",
            "RDEPEND": sp.get("RDEPEND", ""),
            "DEPEND": sp.get("DEPEND", ""),
            "BDEPEND": sp.get("BDEPEND", ""),
            "PDEPEND": sp.get("PDEPEND", ""),
            "IDEPEND": sp.get("IDEPEND", ""),
            "PROPERTIES": sp.get("PROPERTIES", ""),
            "PATH": rel.as_posix(),
            "SIZE": str(st.st_size),
            "MD5": hashlib.md5(payload).hexdigest(),
            "SHA1": hashlib.sha1(payload).hexdigest(),
            "MTIME": str(int(st.st_mtime)),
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
# 1. Deep `with_bdeps=auto` (omitted, no -k/-g): mortis keeps auto-bdeps VDB-only so
#    `mortis upgrade` under default `--dynamic-deps=n` never resurrects depcleaned/stale
#    VDB BDEPEND ghosts while still upgrading already-installed BDEPENDs (explicit
#    `--with-bdeps=y` and `--with-bdeps=n` remain strict 1:1 in M14-M17).
_AUTO_BDEPS_GHOSTS_DYN_N = frozenset({
    "app-misc/bdep-depcleaned-1.0",
    "app-misc/bdep-orphan-1.0",
    "app-misc/bdep-stale-1.0",
    "app-misc/ensurepip-sim-1.0",
    "app-misc/py-sim-3.11.0",
    "app-misc/py-sim-3.12.0",
})
_AUTO_BDEPS_GHOSTS_DYN_Y = frozenset({
    "app-misc/bdep-depcleaned-1.0",
    "app-misc/bdep-orphan-1.0",
})


def _verify_auto_bdeps_case(
    name: str,
    e_cmd: list[str],
    m_cmd: list[str],
    *,
    emerge_env: dict,
    mortis_env: dict,
    expected_only_emerge: frozenset[str],
) -> list[str]:
    """Assert mortis's intentional VDB-only `with_bdeps=auto` advantage in --deep mode."""
    pe = run_cmd(e_cmd, env=emerge_env)
    pm = run_cmd(m_cmd, env=mortis_env)
    if pe.returncode != 0 or pm.returncode != 0:
        msg = f"[{name}] unexpected exit code: emerge={pe.returncode} mortis={pm.returncode}"
        print(f"  [FAIL] {msg}")
        return [msg]
    e_map = parse_emerge_pv(pe.stdout)
    m_map = parse_mortis_resolve(pm.stdout)
    only_e = frozenset(set(e_map) - set(m_map))
    only_m = sorted(set(m_map) - set(e_map))
    diffs = []
    if only_e != expected_only_emerge:
        diffs.append(f"only_emerge={sorted(only_e)} expected={sorted(expected_only_emerge)}")
    if only_m:
        diffs.append(f"only_mortis={only_m}")
    if "app-misc/bdep-installed-2.0" not in m_map:
        diffs.append("missing installed BDEPEND upgrade app-misc/bdep-installed-2.0")
    diffs.extend(diff_common_sat_actions(e_map, m_map, check_repo=True))
    if diffs:
        print(f"  [FAIL] {name}: {'; '.join(diffs)}")
        return [f"[{name}] {'; '.join(diffs)}"]
    print(
        f"  [OK] {name}: {len(m_map)} actions exact match "
        f"(intentional VDB-only auto-bdeps skipped {len(only_e)} uninstalled ghosts; bdep-installed upgraded)"
    )
    return []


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
    mortis_env = {**base_env, **nonroot}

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
            "--config-root",
            str(eprefix),
            "--root",
            str(eprefix),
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
                mortis_env=mortis_env,
                check_repo=True,
            )
        )
    return failures


def run_matrix_suite(mortis_bin: Path, workdir: Path) -> list[str]:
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
        mortis_env = {**clean_env, **nonroot}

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

        auto_bdeps_expected = {
            "M09-deep-uDN-dyn-n": _AUTO_BDEPS_GHOSTS_DYN_N,
            "M10-deep-uDN-dyn-y": _AUTO_BDEPS_GHOSTS_DYN_Y,
            "M11-deep-uDU-dyn-n": _AUTO_BDEPS_GHOSTS_DYN_N,
            "M12-deep-uDU-dyn-y": _AUTO_BDEPS_GHOSTS_DYN_Y,
            "M13-deep-uD-no-use": _AUTO_BDEPS_GHOSTS_DYN_N,
        }

        failures = []
        for name, flags in cases:
            e_cmd = ["emerge", "-pv", "--color=n", "--ignore-default-opts", *flags]
            m_cmd = [
                str(mortis_bin),
                "resolve",
                "--ignore-default-opts",
                "--config-root",
                str(tmp_root),
                "--root",
                str(tmp_root),
                "--json",
                *flags,
            ]
            if name in auto_bdeps_expected:
                failures.extend(
                    _verify_auto_bdeps_case(
                        name,
                        e_cmd,
                        m_cmd,
                        emerge_env=emerge_env,
                        mortis_env=mortis_env,
                        expected_only_emerge=auto_bdeps_expected[name],
                    )
                )
            elif name == "M24-blocker-soft-nondeep":
                failures.extend(
                    _verify_nondeep_blocker_sat_upgrade(
                        name,
                        e_cmd,
                        m_cmd,
                        emerge_env=emerge_env,
                        mortis_env=mortis_env,
                    )
                )
            elif name == "M54-exclude-versioned-atom":
                failures.extend(
                    _verify_versioned_exclude_extension(
                        name,
                        e_cmd,
                        m_cmd,
                        emerge_env=emerge_env,
                        mortis_env=mortis_env,
                    )
                )
            else:
                failures.extend(
                    compare_sat_case(
                        name,
                        e_cmd,
                        m_cmd,
                        emerge_env=emerge_env,
                        mortis_env=mortis_env,
                        check_repo=True,
                    )
                )
        for name, flags, default_opts in default_opts_cases:
            e_cmd = ["emerge", "-pv", "--color=n", *flags]
            m_cmd = [
                str(mortis_bin),
                "resolve",
                "--config-root",
                str(tmp_root),
                "--root",
                str(tmp_root),
                "--json",
                *flags,
            ]
            failures.extend(
                compare_sat_case(
                    name,
                    e_cmd,
                    m_cmd,
                    emerge_env={**emerge_env, "EMERGE_DEFAULT_OPTS": default_opts},
                    mortis_env={**mortis_env, "EMERGE_DEFAULT_OPTS": default_opts},
                    check_repo=True,
                )
            )
        # True Gentoo Prefix parity: invoke mortis with ONLY `PORTAGE_OVERRIDE_EPREFIX`
        # (no `--root` or `--config-root`), verifying end-to-end EPREFIX config/VDB/world parity.
        eprefix_flags = ["-uDN", "--with-bdeps=n", "--dynamic-deps=n", "@world"]
        failures.extend(
            compare_sat_case(
                "M74-eprefix-env-only",
                ["emerge", "-pv", "--color=n", "--ignore-default-opts", *eprefix_flags],
                [str(mortis_bin), "resolve", "--ignore-default-opts", "--json", *eprefix_flags],
                emerge_env=emerge_env,
                mortis_env=emerge_env,
                check_repo=True,
            )
        )
        # EAPI 5 `profile-formats = portage-2 profile-set` `@profile` / `@system` / `@world` parity.
        failures.extend(_run_eapi5_profile_set_cases(mortis_bin, base, arch, chost, nonroot))
        # Targeted EAPI 0–9 semantic differential parity (M78–M88).
        failures.extend(run_eapi_parity_cases(mortis_bin, base, arch, chost, nonroot))
        return failures
    finally:
        srv.shutdown()
        srv.server_close()
