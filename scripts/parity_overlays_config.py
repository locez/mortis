#!/usr/bin/env python3
"""Tier 3f: Multi-Repo/Overlay Stacking, Rich /etc/portage Layering, and Package Sets Parity.

Differential parity suite comparing `mortis` against real host Portage 3.0.83
(`emerge -pv` / `emerge -pc`) inside isolated disposable `PORTAGE_OVERRIDE_EPREFIX`
roots across:
- O01–O07: Multi-repo & overlay stacking (repo-scoped `package.mask`/`unmask` & `-atom`,
           `<repo>/profiles/make.defaults`, omitted vs empty vs 2-hop `masters`,
           `eclass-overrides`, stale/partial `metadata/md5-cache` + edited/added/deleted
           `.ebuild`/`.eclass` + `/var/cache/edb/dep` fallback + `--repo-override`,
           `repos.conf` `%(EPREFIX)s` interpolation, `layout.conf` `repo-name`, `aliases`,
           same-CPV priority shadowing, overlay priority overriding installed-repo affinity
           on `-u` (`O06`), `profiles/categories` + `/etc/portage/categories` incl. `-cat` (`O07`)).
- C01–C15: Rich `/etc/portage` layering (`ordered_by_atom_specificity` & `*/*`-last across
           `package.{use,accept_keywords,license,env}`, dotfiles/`*~` ignored, user
           `package.mask` `-atom`, `/etc/portage/profile/package.unmask`,
           `PROFILE_ONLY_VARIABLES`, arbitrary process-env `USE_EXPAND` (`INPUT_DEVICES`,
           `LLVM_TARGETS`), env `ACCEPT_KEYWORDS="-~arch"`, `<profile>/package.keywords`,
           legacy `/etc/portage/package.keywords`, `/etc/portage/license_groups`,
           `profile-formats = profile-license`, `/etc/portage/env/*` pre-env scope,
           child/user `profiles/packages` & `package.provided` `-*` resets (`C13`),
           `repos.conf` `usepkg-exclude` CLI override & `usepkg-include` global whitelist (`C14`),
           in-memory `profiles/updates` rewrite on `/etc/portage/package.{use,mask}` (`C15`)).
- S01–S07: Package sets & `world_sets` (`/etc/portage/sets/*`, `sets.conf` `StaticFileSet`/
           `VariableSet`/`OwnerSet`, `world_sets`, `@preserved-rebuild`, `@live-rebuild`,
           `@golang-rebuild`, `@rust-rebuild`, `@module-rebuild`).
- A01:     Multi-repo `--autounmask-write -> emerge -pv` interop (overlay mask + USE_EXPAND
           + keyword + license under directory layout).
"""

import hashlib
import json
import os
import re
import shutil
import time
from pathlib import Path

from parity_extra import (
    compare_sat_case,
    parse_emerge_pc,
    parse_emerge_pv,
    parse_mortis_resolve,
    portage_nonroot_env,
    run_cmd,
    run_parallel_buffered,
    write_synthetic_vdb,
)
from parity_matrix import (
    _host_arch,
    _mirror_portage_share,
    _write_binpkg_catalog,
    _write_ebuild_and_cache,
)


def _clean_env() -> dict[str, str]:
    return {
        k: v
        for k, v in os.environ.items()
        if k not in (
            "ROOT", "PORTAGE_CONFIGROOT", "EPREFIX", "PORTAGE_OVERRIDE_EPREFIX",
            "USE", "ACCEPT_KEYWORDS", "ACCEPT_LICENSE", "INPUT_DEVICES", "LLVM_TARGETS",
            "VIDEO_CARDS", "PORTAGE_REPOSITORIES",
        )
    }


def _init_repo_dir(
    repo: Path,
    name: str,
    *,
    masters: str | None = "",
    layout_extra: str = "",
    categories: str = "app-misc\ndev-libs\ndev-build\ndev-lang\n",
    repo_name_file: bool = True,
    with_md5_cache: bool = True,
):
    shutil.rmtree(repo, ignore_errors=True)
    (repo / "profiles").mkdir(parents=True, exist_ok=True)
    (repo / "metadata").mkdir(parents=True, exist_ok=True)
    (repo / "licenses").mkdir(parents=True, exist_ok=True)
    if with_md5_cache:
        (repo / "metadata/md5-cache/app-misc").mkdir(parents=True, exist_ok=True)
    if repo_name_file:
        (repo / "profiles/repo_name").write_text(f"{name}\n")
    (repo / "profiles/categories").write_text(categories)
    (repo / "profiles/arch.list").write_text("amd64\narm64\n")
    (repo / "profiles/use.desc").write_text(
        "alias_masked - alias masked flag\nfeat - feature\nmaster_masked - master masked flag\n"
        "ov_default - overlay default\nfrom_conf - from conf\nfrom_pkg_env - from pkg env\nfrom_proc - from proc\n"
    )
    for lic in ("MIT", "EULA-TEST", "EULA-PROF"):
        (repo / "licenses" / lic).write_text(f"{lic}\n")
    layout_lines = ["thin-manifests = true", "sign-manifests = false"]
    if with_md5_cache:
        layout_lines.append("cache-formats = md5-dict")
    if masters is not None:
        layout_lines.append(f"masters = {masters}".rstrip())
    if layout_extra:
        layout_lines.append(layout_extra.strip())
    (repo / "metadata/layout.conf").write_text("\n".join(layout_lines) + "\n")


def _init_eprefix(
    eprefix: Path,
    repos_conf_text: str,
    profile_dir: Path,
    arch: str,
    chost: str,
    *,
    make_conf_extra: str = "",
    accept_license: str = "*",
    clean: bool = True,
):
    if clean:
        shutil.rmtree(eprefix, ignore_errors=True)
    for d in (
        eprefix / "usr/share/portage/config",
        eprefix / "etc/portage/repos.conf",
        eprefix / "var/db/pkg",
        eprefix / "var/lib/portage",
        eprefix / "var/cache/edb",
        eprefix / "var/tmp",
    ):
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(eprefix / "var/tmp", 0o1777)
    _mirror_portage_share(eprefix, repos_conf_text)
    os.symlink(profile_dir, eprefix / "etc/portage/make.profile")
    (eprefix / "var/lib/portage/world").write_text("")
    (eprefix / "etc/portage/make.conf").write_text(
        f'PORTAGE_TMPDIR="{eprefix}/var/tmp"\n'
        f'ACCEPT_KEYWORDS="{arch}"\n'
        f'ACCEPT_LICENSE="{accept_license}"\n'
        'FEATURES="-sandbox -usersandbox -userpriv -fakeroot -ipc-sandbox -network-sandbox '
        '-pid-sandbox -mount-sandbox -news"\n'
        f"{make_conf_extra}"
    )


def _write_raw_ebuild(repo: Path, cat: str, pf: str, body: str) -> bytes:
    pn = re.match(r"^(.*?)-\d", pf).group(1)
    eb_dir = repo / cat / pn
    eb_dir.mkdir(parents=True, exist_ok=True)
    data = body.encode()
    (eb_dir / f"{pf}.ebuild").write_bytes(data)
    return data


def _write_md5_cache(repo: Path, cat: str, pf: str, kv: dict[str, str]):
    cdir = repo / "metadata/md5-cache" / cat
    cdir.mkdir(parents=True, exist_ok=True)
    (cdir / pf).write_text("\n".join(f"{k}={v}" for k, v in sorted(kv.items())) + "\n")


def _sat_pair(
    mortis_bin: Path,
    eprefix: Path,
    name: str,
    flags: list[str],
    *,
    clean_env: dict,
    nonroot: dict,
    extra_env: dict | None = None,
    mortis_extra_args: list[str] | None = None,
) -> list[str]:
    base_e = {**clean_env, **nonroot, **(extra_env or {})}
    em_env = {**base_e, "PORTAGE_OVERRIDE_EPREFIX": str(eprefix)}
    e_cmd = ["emerge", "-pv", "--color=n", "--ignore-default-opts", *flags]
    m_cmd = [str(mortis_bin), "resolve", "--ignore-default-opts", "--json", *(mortis_extra_args or []), *flags]
    return compare_sat_case(name, e_cmd, m_cmd, emerge_env=em_env, mortis_env=em_env, check_repo=True)


# ---------------------------------------------------------------------------
# Section 1: Multi-Repo & Overlay Stacking (O01–O05)
# ---------------------------------------------------------------------------


def _run_overlay_stacking_cases(mortis_bin: Path, base: Path, arch: str, chost: str, clean_env: dict, nonroot: dict) -> list[str]:
    print("=== Tier 3f-1: Multi-Repo & Overlay Stacking Parity (O01–O05) ===")
    failures: list[str] = []

    # --- O01 & O02 & O03: Mask isolation, <repo>/profiles/make.defaults, masters (omitted/empty/1-hop/2-hop) ---
    sub = base / "ov_stack"
    main_r = sub / "main"
    ov_iso = sub / "ov-iso"
    ov_omitted = sub / "ov-omitted"
    ov_empty = sub / "ov-empty"
    ov_hop1 = sub / "ov-hop1"
    ov_hop2 = sub / "ov-hop2"

    _init_repo_dir(main_r, "main-repo", masters="")
    prof = main_r / "profiles/default"
    prof.mkdir(parents=True, exist_ok=True)
    (prof / "eapi").write_text("8\n")
    (prof / "make.defaults").write_text(f'ARCH="{arch}"\nACCEPT_KEYWORDS="{arch}"\nCHOST="{chost}"\nUSE=""\n')
    (main_r / "profiles/use.mask").write_text("master_masked\n")
    (main_r / "profiles/package.mask").write_text("app-misc/master-masked\napp-misc/unmask-iso\n")
    (main_r / "eclass").mkdir(parents=True, exist_ok=True)
    (main_r / "eclass/base-ec.eclass").write_text('RDEPEND="app-misc/ec-base-dep"\n')

    _write_ebuild_and_cache(main_r, "app-misc", "ec-base-dep-1.0", keywords=arch)
    _write_ebuild_and_cache(main_r, "app-misc", "ov-masked-1.0", keywords=arch)
    _write_ebuild_and_cache(main_r, "app-misc", "master-masked-1.0", keywords=arch)
    _write_ebuild_and_cache(main_r, "app-misc", "unmask-iso-1.0", keywords=arch)
    _write_ebuild_and_cache(main_r, "app-misc", "main-md-1.0", iuse="ov_default", keywords=arch)

    # ov-iso: masks ov-masked (scoped to ::ov-iso), cancels master-masked via -atom (scoped to ::ov-iso),
    # unmasks unmask-iso via profiles/package.unmask (scoped to ::ov-iso), and sets profiles/make.defaults USE=ov_default.
    _init_repo_dir(ov_iso, "ov-iso", masters="main-repo")
    (ov_iso / "profiles/package.mask").write_text("app-misc/ov-masked\n-app-misc/master-masked\n")
    (ov_iso / "profiles/package.unmask").write_text("app-misc/unmask-iso\n")
    (ov_iso / "profiles/make.defaults").write_text('USE="ov_default"\n')
    _write_ebuild_and_cache(ov_iso, "app-misc", "ov-masked-1.0", keywords=arch)
    _write_ebuild_and_cache(ov_iso, "app-misc", "master-masked-1.0", keywords=arch)
    _write_ebuild_and_cache(ov_iso, "app-misc", "unmask-iso-1.0", keywords=arch)
    _write_ebuild_and_cache(ov_iso, "app-misc", "repo-md-1.0", iuse="ov_default", keywords=arch)

    # ov-omitted: omits `masters` -> Portage defaults to [main-repo] (inherits master_masked & base-ec.eclass)
    _init_repo_dir(ov_omitted, "ov-omitted", masters=None, with_md5_cache=False)
    _write_raw_ebuild(
        ov_omitted, "app-misc", "masters-omitted-1.0",
        f'EAPI=8\ninherit base-ec\nDESCRIPTION="omitted"\nSLOT="0"\nKEYWORDS="{arch}"\nLICENSE="MIT"\nIUSE="+master_masked"\n',
    )
    # ov-empty: explicit `masters =` -> NO masters (does NOT inherit master_masked)
    _init_repo_dir(ov_empty, "ov-empty", masters="")
    _write_ebuild_and_cache(ov_empty, "app-misc", "masters-empty-1.0", iuse="+master_masked", keywords=arch)
    # ov-hop1: direct master main-repo -> inherits master_masked
    _init_repo_dir(ov_hop1, "ov-hop1", masters="main-repo")
    _write_ebuild_and_cache(ov_hop1, "app-misc", "masters-hop1-1.0", iuse="+master_masked", keywords=arch)
    # ov-hop2: masters = ov-hop1 (2-hop -> NOT transitive, does NOT inherit main-repo's master_masked)
    _init_repo_dir(ov_hop2, "ov-hop2", masters="ov-hop1")
    _write_ebuild_and_cache(ov_hop2, "app-misc", "masters-hop2-1.0", iuse="+master_masked", keywords=arch)

    repos_txt = (
        "[DEFAULT]\nmain-repo = main-repo\n\n"
        f"[main-repo]\nlocation = {main_r}\n\n"
        f"[ov-iso]\nlocation = {ov_iso}\npriority = 50\n\n"
        f"[ov-omitted]\nlocation = {ov_omitted}\npriority = 40\n\n"
        f"[ov-empty]\nlocation = {ov_empty}\npriority = 30\n\n"
        f"[ov-hop1]\nlocation = {ov_hop1}\npriority = 20\n\n"
        f"[ov-hop2]\nlocation = {ov_hop2}\npriority = 10\n"
    )
    ep = sub / "eprefix"
    _init_eprefix(ep, repos_txt, prof, arch, chost)

    for name, flags in (
        ("O01a-overlay-mask-isolated-picks-main", ["-1", "--dynamic-deps=n", "app-misc/ov-masked"]),
        ("O01b-overlay-mask-blocks-ov-iso", ["-1", "--dynamic-deps=n", "app-misc/ov-masked::ov-iso"]),
        ("O01c-overlay-neg-mask-unmasks-ov-iso", ["-1", "--dynamic-deps=n", "app-misc/master-masked::ov-iso"]),
        ("O01d-overlay-neg-mask-keeps-main-masked", ["-1", "--dynamic-deps=n", "app-misc/master-masked::main-repo"]),
        ("O01e-overlay-pkg-unmask-scoped-ov-iso", ["-1", "--dynamic-deps=n", "app-misc/unmask-iso::ov-iso"]),
        ("O01f-overlay-pkg-unmask-keeps-main-masked", ["-1", "--dynamic-deps=n", "app-misc/unmask-iso::main-repo"]),
        ("O02a-repo-make-defaults-applies-to-ov", ["-1", "--dynamic-deps=n", "app-misc/repo-md"]),
        ("O02b-repo-make-defaults-does-not-leak-main", ["-1", "--dynamic-deps=n", "app-misc/main-md"]),
        ("O03a-masters-omitted-defaults-main-repo", ["-1", "--dynamic-deps=n", "app-misc/masters-omitted"]),
        ("O03b-masters-empty-no-inheritance", ["-1", "--dynamic-deps=n", "app-misc/masters-empty"]),
        ("O03c-masters-1hop-inherits-use-mask", ["-1", "--dynamic-deps=n", "app-misc/masters-hop1"]),
        ("O03d-masters-2hop-non-transitive", ["-1", "--dynamic-deps=n", "app-misc/masters-hop2"]),
    ):
        failures.extend(_sat_pair(mortis_bin, ep, name, flags, clean_env=clean_env, nonroot=nonroot))

    # --- O04: Stale/partial md5-cache + edited/added/deleted ebuild/eclass + edb/dep + eclass-overrides + --repo-override ---
    sub4 = base / "ov_cache"
    main4 = sub4 / "main"
    ov_c = sub4 / "ov-cache"
    ov_ec = sub4 / "ov-ec-ovr"
    ov_alt = sub4 / "ov-alt"

    _init_repo_dir(main4, "main4", masters="")
    prof4 = main4 / "profiles/default"
    prof4.mkdir(parents=True, exist_ok=True)
    (prof4 / "eapi").write_text("8\n")
    (prof4 / "make.defaults").write_text(f'ARCH="{arch}"\nACCEPT_KEYWORDS="{arch}"\nCHOST="{chost}"\nUSE=""\n')
    (main4 / "eclass").mkdir(parents=True, exist_ok=True)
    (main4 / "eclass/shared-ec.eclass").write_text('RDEPEND="app-misc/base-ec-dep"\n')
    for pn in ("cache-dep", "ec-dep-v1", "ec-dep-v2", "base-ec-dep", "ovr-ec-dep"):
        _write_ebuild_and_cache(main4, "app-misc", f"{pn}-1.0", keywords=arch)

    _init_repo_dir(ov_ec, "ov-ec-ovr", masters="main4", with_md5_cache=False)
    (ov_ec / "eclass").mkdir(parents=True, exist_ok=True)
    (ov_ec / "eclass/shared-ec.eclass").write_text('RDEPEND="app-misc/ovr-ec-dep"\n')

    _init_repo_dir(ov_c, "ov-cache", masters="main4", with_md5_cache=True)
    (ov_c / "eclass").mkdir(parents=True, exist_ok=True)
    live_ec_v1 = 'RDEPEND="app-misc/ec-dep-v1"\n'
    (ov_c / "eclass/live-ec.eclass").write_text(live_ec_v1)

    # (a) Added uncached ebuild (NO md5-cache entry)
    _write_raw_ebuild(
        ov_c, "app-misc", "cache-added-1.0",
        f'EAPI=8\nDESCRIPTION="added"\nSLOT="0"\nKEYWORDS="{arch}"\nLICENSE="MIT"\n',
    )
    # (b) Edited ebuild: md5-cache has stale empty RDEPEND & old _md5_, real ebuild has RDEPEND="app-misc/cache-dep"
    old_eb = _write_raw_ebuild(
        ov_c, "app-misc", "cache-edited-1.0",
        f'EAPI=8\nDESCRIPTION="old"\nSLOT="0"\nKEYWORDS="{arch}"\nLICENSE="MIT"\n',
    )
    _write_md5_cache(ov_c, "app-misc", "cache-edited-1.0", {
        "DEFINED_PHASES": "-", "DESCRIPTION": "old", "EAPI": "8",
        "KEYWORDS": arch, "LICENSE": "MIT", "SLOT": "0",
        "_md5_": hashlib.md5(old_eb).hexdigest(),
    })
    _write_raw_ebuild(
        ov_c, "app-misc", "cache-edited-1.0",
        f'EAPI=8\nDESCRIPTION="edited"\nSLOT="0"\nKEYWORDS="{arch}"\nLICENSE="MIT"\nRDEPEND="app-misc/cache-dep"\n',
    )
    # (c) Deleted ebuild with ghost md5-cache entry
    _write_md5_cache(ov_c, "app-misc", "cache-deleted-1.0", {
        "DEFINED_PHASES": "-", "DESCRIPTION": "ghost", "EAPI": "8",
        "KEYWORDS": arch, "LICENSE": "MIT", "SLOT": "0",
        "_md5_": "0" * 32,
    })
    # (d) Ebuild inheriting live-ec.eclass with initially-valid md5-cache, later invalidated by eclass edit
    ec_eb = _write_raw_ebuild(
        ov_c, "app-misc", "cache-eclass-1.0",
        f'EAPI=8\ninherit live-ec\nDESCRIPTION="ec"\nSLOT="0"\nKEYWORDS="{arch}"\nLICENSE="MIT"\n',
    )
    _write_md5_cache(ov_c, "app-misc", "cache-eclass-1.0", {
        "DEFINED_PHASES": "-", "DESCRIPTION": "ec", "EAPI": "8",
        "KEYWORDS": arch, "LICENSE": "MIT", "SLOT": "0", "RDEPEND": "app-misc/ec-dep-v1",
        "_md5_": hashlib.md5(ec_eb).hexdigest(),
        "_eclasses_": f"live-ec\t{hashlib.md5(live_ec_v1.encode()).hexdigest()}",
    })
    # (e) Ebuild inheriting shared-ec.eclass overridden by `eclass-overrides = ov-ec-ovr`
    _write_raw_ebuild(
        ov_c, "app-misc", "ec-override-pkg-1.0",
        f'EAPI=8\ninherit shared-ec\nDESCRIPTION="ovr"\nSLOT="0"\nKEYWORDS="{arch}"\nLICENSE="MIT"\n',
    )
    # (f) Original shadow-pkg-1.0 in ov-cache vs 2.0 in ov-alt for `--repo-override ov-cache=...`
    _write_ebuild_and_cache(ov_c, "app-misc", "shadow-pkg-1.0", keywords=arch)
    _init_repo_dir(ov_alt, "ov-cache", masters="main4", with_md5_cache=False)
    _write_raw_ebuild(
        ov_alt, "app-misc", "shadow-pkg-2.0",
        f'EAPI=8\nDESCRIPTION="alt"\nSLOT="0"\nKEYWORDS="{arch}"\nLICENSE="MIT"\n',
    )

    repos4_txt = (
        "[DEFAULT]\nmain-repo = main4\n\n"
        f"[main4]\nlocation = {main4}\n\n"
        f"[ov-ec-ovr]\nlocation = {ov_ec}\npriority = 20\n\n"
        f"[ov-cache]\nlocation = {ov_c}\npriority = 50\nvolatile = true\neclass-overrides = ov-ec-ovr\n"
    )
    ep4 = sub4 / "eprefix"
    _init_eprefix(ep4, repos4_txt, prof4, arch, chost)

    for name, flags in (
        ("O04a-partial-md5cache-added-ebuild", ["-1", "--dynamic-deps=n", "app-misc/cache-added"]),
        ("O04b-stale-md5cache-edited-ebuild", ["-1", "--dynamic-deps=n", "app-misc/cache-edited"]),
        ("O04c-stale-md5cache-deleted-ebuild-unsat", ["-1", "--dynamic-deps=n", "app-misc/cache-deleted"]),
        ("O04d-eclass-v1-initial-cache", ["-1", "--dynamic-deps=n", "app-misc/cache-eclass"]),
        ("O04e-eclass-overrides-picks-ovr-dep", ["-1", "--dynamic-deps=n", "app-misc/ec-override-pkg"]),
    ):
        failures.extend(_sat_pair(mortis_bin, ep4, name, flags, clean_env=clean_env, nonroot=nonroot))

    # Now edit live-ec.eclass in place (invalidating BOTH md5-cache AND /var/cache/edb/dep!)
    (ov_c / "eclass/live-ec.eclass").write_text('RDEPEND="app-misc/ec-dep-v2"\n')
    failures.extend(
        _sat_pair(mortis_bin, ep4, "O04f-edited-eclass-invalidates-md5-and-edb-dep", ["-1", "--dynamic-deps=n", "app-misc/cache-eclass"], clean_env=clean_env, nonroot=nonroot)
    )
    # --repo-override shadowing existing `ov-cache` repo name (vs emerge with PORTAGE_REPOSITORIES pointing ov-cache to ov_alt)
    alt_repos_txt = repos4_txt.replace(f"location = {ov_c}", f"location = {ov_alt}")
    failures.extend(
        compare_sat_case(
            "O04g-repo-override-shadows-existing-repo",
            ["emerge", "-pv", "--color=n", "--ignore-default-opts", "-1", "--dynamic-deps=n", "app-misc/shadow-pkg"],
            [
                str(mortis_bin), "resolve", "--ignore-default-opts", "--json",
                "--repo-override", f"ov-cache={ov_alt}",
                "-1", "--dynamic-deps=n", "app-misc/shadow-pkg",
            ],
            emerge_env={**clean_env, **nonroot, "PORTAGE_OVERRIDE_EPREFIX": str(ep4), "PORTAGE_REPOSITORIES": alt_repos_txt},
            mortis_env={**clean_env, **nonroot, "PORTAGE_OVERRIDE_EPREFIX": str(ep4)},
            check_repo=True,
        )
    )

    # --- O05: repos.conf %(EPREFIX)s interpolation + layout.conf repo-name + aliases + same-CPV priority ---
    sub5 = base / "ov_interp"
    ep5 = sub5 / "eprefix"
    main5 = ep5 / "var/db/repos/main5"
    ov_ren = ep5 / "var/db/repos/ov-interp"
    _init_repo_dir(main5, "main5", masters="")
    prof5 = main5 / "profiles/default"
    prof5.mkdir(parents=True, exist_ok=True)
    (prof5 / "eapi").write_text("8\n")
    (prof5 / "make.defaults").write_text(f'ARCH="{arch}"\nACCEPT_KEYWORDS="{arch}"\nCHOST="{chost}"\nUSE=""\n')
    _write_ebuild_and_cache(main5, "app-misc", "prio-pkg-1.0", keywords=arch)

    # Omit profiles/repo_name and set `repo-name = custom-named` in metadata/layout.conf!
    _init_repo_dir(ov_ren, "custom-named", masters="main5", layout_extra="repo-name = custom-named\n", repo_name_file=False)
    (ov_ren / "profiles/use.mask").write_text("alias_masked\n")
    _write_ebuild_and_cache(ov_ren, "app-misc", "prio-pkg-1.0", keywords=arch)

    # Child overlay declaring `masters = ov-alias` (resolved through `aliases = ov-alias` on `custom-named`)
    ov_child = ep5 / "var/db/repos/ov-alias-child"
    _init_repo_dir(ov_child, "ov-alias-child", masters="ov-alias")
    _write_ebuild_and_cache(ov_child, "app-misc", "alias-master-pkg-1.0", iuse="+alias_masked", keywords=arch)

    repos5_txt = (
        "[DEFAULT]\nmain-repo = main5\n\n"
        "[main5]\nlocation = %(EPREFIX)s/var/db/repos/main5\n\n"
        "[custom-named]\nlocation = %(EPREFIX)s/var/db/repos/ov-interp\npriority = 50\naliases = ov-alias\n\n"
        "[ov-alias-child]\nlocation = %(EPREFIX)s/var/db/repos/ov-alias-child\npriority = 40\n"
    )
    _init_eprefix(ep5, repos5_txt, prof5, arch, chost, clean=False)
    for name, flags in (
        ("O05a-eprefix-interp-and-priority-shadow", ["-1", "--dynamic-deps=n", "app-misc/prio-pkg"]),
        ("O05b-layout-conf-repo-name-explicit", ["-1", "--dynamic-deps=n", "app-misc/prio-pkg::custom-named"]),
        ("O05c-repos-conf-alias-in-masters", ["-1", "--dynamic-deps=n", "app-misc/alias-master-pkg"]),
    ):
        failures.extend(_sat_pair(mortis_bin, ep5, name, flags, clean_env=clean_env, nonroot=nonroot))

    return failures


# ---------------------------------------------------------------------------
# Section 2: Rich /etc/portage Layering (C01–C08)
# ---------------------------------------------------------------------------


def _run_config_layering_cases(mortis_bin: Path, base: Path, arch: str, chost: str, clean_env: dict, nonroot: dict) -> list[str]:
    print("=== Tier 3f-2: Rich /etc/portage Layering Parity (C01–C08) ===")
    failures: list[str] = []
    other_arch = "amd64" if arch == "arm64" else "arm64"

    sub = base / "cfg_layer"
    repo = sub / "repo"
    _init_repo_dir(repo, "cfg-repo", masters="", layout_extra="profile-formats = portage-2 profile-license\n")
    prof = repo / "profiles/default"
    prof.mkdir(parents=True, exist_ok=True)
    (prof / "eapi").write_text("8\n")
    (prof / "make.defaults").write_text(
        f'ARCH="{arch}"\nACCEPT_KEYWORDS="{arch}"\nCHOST="{chost}"\nELIBC="glibc"\n'
        'USE=""\nPROFILE_ONLY_VARIABLES="ARCH ELIBC KERNEL USERLAND"\n'
        'USE_EXPAND="INPUT_DEVICES LLVM_TARGETS VIDEO_CARDS"\n'
    )
    (prof / "package.keywords").write_text(f"=app-misc/prof-kw-drop-1.0 -{arch}\n")
    (prof / "package.license").write_text("app-misc/prof-lic-pkg EULA-PROF\n")
    (repo / "profiles/package.mask").write_text("=app-misc/um-neg-1.0\n=app-misc/um-prof-1.0\n")

    _write_ebuild_and_cache(repo, "app-misc", "spec-use-1.0", iuse="feat", keywords=arch)
    _write_ebuild_and_cache(repo, "app-misc", "spec-kw-1.0", keywords=f"~{arch}")
    _write_ebuild_and_cache(repo, "app-misc", "spec-lic-1.0", license="EULA-TEST", keywords=arch)
    _write_ebuild_and_cache(repo, "app-misc", "spec-env-1.0", iuse="feat", keywords=arch)
    _write_ebuild_and_cache(repo, "app-misc", "um-neg-1.0", keywords=arch)
    _write_ebuild_and_cache(repo, "app-misc", "um-prof-1.0", keywords=arch)
    _write_ebuild_and_cache(repo, "app-misc", "arch-check-1.0", keywords=arch)
    _write_ebuild_and_cache(
        repo, "app-misc", "use-expand-env-1.0",
        iuse="input_devices_libinput input_devices_evdev llvm_targets_X86 llvm_targets_AArch64",
        keywords=arch,
    )
    _write_ebuild_and_cache(repo, "app-misc", "env-kw-1.0", keywords=f"~{arch}")
    _write_ebuild_and_cache(repo, "app-misc", "prof-kw-drop-1.0", keywords=arch)
    _write_ebuild_and_cache(repo, "app-misc", "legacy-kw-1.0", keywords=f"~{arch}")
    _write_ebuild_and_cache(repo, "app-misc", "lg-pkg-1.0", license="EULA-TEST", keywords=arch)
    _write_ebuild_and_cache(repo, "app-misc", "prof-lic-pkg-1.0", license="EULA-PROF", keywords=arch)
    _write_ebuild_and_cache(repo, "app-misc", "env-scope-1.0", iuse="from_conf from_pkg_env from_proc", keywords=arch)

    ep = sub / "eprefix"
    repos_txt = f"[DEFAULT]\nmain-repo = cfg-repo\n\n[cfg-repo]\nlocation = {repo}\n"
    _init_eprefix(
        ep, repos_txt, prof, arch, chost,
        accept_license="-* MIT",
        # Attempt to overwrite PROFILE_ONLY_VARIABLES (ARCH, ELIBC) in make.conf!
        make_conf_extra=f'ARCH="{other_arch}"\nELIBC="musl"\nUSE="from_conf"\n',
    )

    # C01: ordered_by_atom_specificity + */*-last + dotfiles/backup~ ignored across package.{use,accept_keywords,license,env}
    for dname in ("package.use", "package.accept_keywords", "package.license", "package.env", "env", "profile"):
        (ep / "etc/portage" / dname).mkdir(parents=True, exist_ok=True)
    (ep / "etc/portage/package.use/01-spec").write_text("=app-misc/spec-use-1.0 feat\n")
    (ep / "etc/portage/package.use/99-gen").write_text("app-misc/spec-use -feat\n*/* -feat\n")
    (ep / "etc/portage/package.use/.hidden-ignored").write_text("=app-misc/spec-use-1.0 -feat\n")
    (ep / "etc/portage/package.use/zz-backup~").write_text("=app-misc/spec-use-1.0 -feat\n")

    (ep / "etc/portage/package.accept_keywords/01-spec").write_text(f"=app-misc/spec-kw-1.0 ~{arch}\napp-misc/env-kw ~{arch}\n")
    (ep / "etc/portage/package.accept_keywords/99-gen").write_text(f"app-misc/spec-kw -~{arch}\n*/* -~{arch}\n")

    (ep / "etc/portage/package.license/01-spec").write_text("=app-misc/spec-lic-1.0 EULA-TEST\n")
    (ep / "etc/portage/package.license/99-gen").write_text("app-misc/spec-lic -EULA-TEST\n*/* -EULA-TEST\n")

    (ep / "etc/portage/env/env-on.conf").write_text('USE="feat"\n')
    (ep / "etc/portage/env/env-off.conf").write_text('USE="-feat"\n')
    (ep / "etc/portage/env/scope.conf").write_text('USE="${USE} from_pkg_env"\n')
    (ep / "etc/portage/package.env/01-spec").write_text("=app-misc/spec-env-1.0 env-on.conf\napp-misc/env-scope scope.conf\n")
    (ep / "etc/portage/package.env/99-gen").write_text("app-misc/spec-env env-off.conf\n")

    # C02: user package.mask -atom + /etc/portage/profile/package.unmask
    (ep / "etc/portage/package.mask").write_text("-=app-misc/um-neg-1.0\n")
    (ep / "etc/portage/profile/package.unmask").write_text("=app-misc/um-prof-1.0\n")

    # C06: legacy /etc/portage/package.keywords
    (ep / "etc/portage/package.keywords").write_text(f"app-misc/legacy-kw ~{arch}\n")

    # C07: /etc/portage/license_groups
    (ep / "etc/portage/license_groups").write_text("CORP_GROUP EULA-TEST\n")

    for name, flags, extra_env in (
        ("C01a-specificity-and-star-last-package-use", ["-1", "--dynamic-deps=n", "app-misc/spec-use"], None),
        ("C01b-specificity-and-star-last-accept-keywords", ["-1", "--dynamic-deps=n", "app-misc/spec-kw"], None),
        ("C01c-specificity-and-star-last-package-license", ["-1", "--dynamic-deps=n", "app-misc/spec-lic"], None),
        ("C01d-specificity-package-env", ["-1", "--dynamic-deps=n", "app-misc/spec-env"], None),
        ("C02a-user-package-mask-negation-atom", ["-1", "--dynamic-deps=n", "app-misc/um-neg"], None),
        ("C02b-user-profile-package-unmask", ["-1", "--dynamic-deps=n", "app-misc/um-prof"], None),
        ("C03-profile-only-variables-blocks-make-conf-arch", ["-1", "--dynamic-deps=n", "app-misc/arch-check"], None),
        (
            "C05-env-accept-keywords-overrides-pkg-accept-kw",
            ["-1", "--dynamic-deps=n", "app-misc/env-kw"],
            {"ACCEPT_KEYWORDS": f"-~{arch}"},
        ),
        ("C06a-profile-package-keywords-mutates-ebuild-kw", ["-1", "--dynamic-deps=n", "app-misc/prof-kw-drop"], None),
        ("C06b-legacy-etc-portage-package-keywords", ["-1", "--dynamic-deps=n", "app-misc/legacy-kw"], None),
        (
            "C07a-etc-portage-license-groups",
            ["-1", "--dynamic-deps=n", "app-misc/lg-pkg"],
            {"ACCEPT_LICENSE": "-* @CORP_GROUP"},
        ),
        ("C07b-profile-formats-profile-license", ["-1", "--dynamic-deps=n", "app-misc/prof-lic-pkg"], None),
        (
            "C08-env-file-pre-env-overrides-scope",
            ["-1", "--dynamic-deps=n", "app-misc/env-scope"],
            {"USE": "-* from_proc"},
        ),
    ):
        failures.extend(_sat_pair(mortis_bin, ep, name, flags, clean_env=clean_env, nonroot=nonroot, extra_env=extra_env))

    # C04: Verify process-env USE_EXPAND parity AND assert non-empty USE_EXPAND flags were parsed
    # symmetrically (preventing P-17 vacuous passes if USE_EXPAND parsing ever regresses).
    c04_env = {"INPUT_DEVICES": "libinput", "LLVM_TARGETS": "X86"}
    c04_flags = ["-1", "--dynamic-deps=n", "app-misc/use-expand-env"]
    failures.extend(
        _sat_pair(
            mortis_bin, ep, "C04-process-env-arbitrary-use-expand", c04_flags,
            clean_env=clean_env, nonroot=nonroot, extra_env=c04_env,
        )
    )
    pe_c04 = run_cmd(
        ["emerge", "-pv", "--color=n", "--ignore-default-opts", *c04_flags],
        env={**clean_env, **nonroot, **c04_env, "PORTAGE_OVERRIDE_EPREFIX": str(ep)},
    )
    e_c04 = parse_emerge_pv(pe_c04.stdout).get("app-misc/use-expand-env-1.0", {})
    want_en = {"input_devices_libinput", "llvm_targets_X86"}
    want_dis = {"input_devices_evdev", "llvm_targets_AArch64"}
    if e_c04.get("enabled") != want_en or e_c04.get("disabled") != want_dis:
        msg = (
            f"[C04-nonvacuous-check] parse_emerge_pv missed USE_EXPAND flags: "
            f"en={sorted(e_c04.get('enabled', ()))} dis={sorted(e_c04.get('disabled', ()))}"
        )
        print(f"  [FAIL] {msg}")
        failures.append(msg)

    return failures


# ---------------------------------------------------------------------------
# Section 2b: Wave 1-3 Config, Binpkg, Nested Sets & Hostile Env Parity
# (P-06, P-07, P-11, E2-01, E2-09, E1-01/E1-02/E2-02/E3-01)
# ---------------------------------------------------------------------------


def _run_wave13_config_and_env_cases(
    mortis_bin: Path, base: Path, arch: str, chost: str, clean_env: dict, nonroot: dict
) -> list[str]:
    print("=== Tier 3f-5: Wave 1-3 Config, Nested Sets & Hostile Env Parity (C09-C12, S08, H_ENV) ===")
    failures: list[str] = []

    sub = base / "wave13_cfg"
    repo = sub / "repo"
    pkgdir = sub / "pkgdir"
    _init_repo_dir(repo, "w13-repo", masters="")
    prof = repo / "profiles/default"
    prof.mkdir(parents=True, exist_ok=True)
    (prof / "eapi").write_text("8\n")
    (prof / "make.defaults").write_text(
        f'ARCH="{arch}"\nACCEPT_KEYWORDS="{arch}"\nCHOST="{chost}"\nUSE=""\nUSE_EXPAND="VIDEO_CARDS"\n'
    )
    (repo / "licenses/EULA-STAR").write_text("EULA-STAR\n")
    (repo / "profiles/use.desc").write_text(
        "feat - feature\ntest - run tests\nstar_flag - star global flag\n"
    )

    _write_ebuild_and_cache(repo, "app-misc", "prop-blk-1.0", properties="interactive", keywords=arch)
    _write_ebuild_and_cache(repo, "app-misc", "prop-ok-1.0", properties="interactive", keywords=arch)
    _write_ebuild_and_cache(repo, "app-misc", "res-blk-1.0", restrict="fetch", keywords=arch)
    _write_ebuild_and_cache(repo, "app-misc", "res-ok-1.0", restrict="fetch", keywords=arch)
    _write_ebuild_and_cache(repo, "app-misc", "repo-usepkg-ex-1.0", keywords=arch)
    _write_ebuild_and_cache(repo, "app-misc", "repo-usepkg-ok-1.0", keywords=arch)
    _write_ebuild_and_cache(repo, "app-misc", "sub-pkg-1.0", keywords=arch)
    _write_ebuild_and_cache(repo, "app-misc", "penv-use-1.0", iuse="feat", keywords=arch)
    _write_ebuild_and_cache(repo, "app-misc", "test-dep-1.0", keywords=arch)
    _write_ebuild_and_cache(
        repo, "app-misc", "penv-test-1.0", iuse="test", depend="test? ( app-misc/test-dep )", keywords=arch
    )
    _write_ebuild_and_cache(
        repo, "app-misc", "star-penv-1.0",
        iuse="star_flag video_cards_nouveau video_cards_intel",
        license="EULA-STAR",
        keywords=arch,
    )

    # Local $PKGDIR binpkgs for P-07 per-repo `usepkg-exclude` parity.
    pkg_blocks = []
    for pn in ("repo-usepkg-ex", "repo-usepkg-ok"):
        pf = f"{pn}-1.0"
        rel = Path("app-misc") / pn / f"{pf}-1.gpkg.tar"
        dest = pkgdir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        payload = f"w13-dummy:{pf}\n".encode()
        dest.write_bytes(payload)
        st = dest.stat()
        pkg_blocks.append("\n".join([
            f"CPV: app-misc/{pf}",
            "BUILD_ID: 1",
            "BUILD_TIME: 1700000000",
            "EAPI: 8",
            f"KEYWORDS: {arch}",
            "LICENSE: MIT",
            "SLOT: 0",
            f"CHOST: {chost}",
            "REPO: w13-repo",
            "USE: ",
            "IUSE: ",
            "DEFINED_PHASES: -",
            f"PATH: {rel.as_posix()}",
            f"SIZE: {st.st_size}",
            f"MD5: {hashlib.md5(payload).hexdigest()}",
            f"SHA1: {hashlib.sha1(payload).hexdigest()}",
            f"MTIME: {int(st.st_mtime)}",
        ]))
    (pkgdir / "Packages").write_text(
        f"VERSION: 0\nTIMESTAMP: 1700000000\nPACKAGES: {len(pkg_blocks)}\n\n"
        + "\n\n".join(pkg_blocks)
        + "\n"
    )

    ep = sub / "eprefix"
    repos_txt = (
        "[DEFAULT]\nmain-repo = w13-repo\n\n"
        f"[w13-repo]\nlocation = {repo}\nusepkg-exclude = app-misc/repo-usepkg-ex\n"
    )
    _init_eprefix(
        ep, repos_txt, prof, arch, chost,
        accept_license="-* MIT",
        make_conf_extra=(
            f'PKGDIR="{pkgdir}"\n'
            'ACCEPT_PROPERTIES="* -interactive"\n'
            'ACCEPT_RESTRICT="* -fetch"\n'
            'FEATURES="${FEATURES} -binpkg-request-signature binpkg-ignore-signature"\n'
        ),
    )
    # P-06: package.properties & package.accept_restrict
    (ep / "etc/portage/package.properties").write_text("app-misc/prop-ok interactive\n")
    (ep / "etc/portage/package.accept_restrict").write_text("app-misc/res-ok fetch\n")
    # P-11: nested /etc/portage/sets/sub/myset + ignored *.metadata
    (ep / "etc/portage/sets/sub").mkdir(parents=True, exist_ok=True)
    (ep / "etc/portage/sets/sub/myset").write_text("app-misc/sub-pkg\n")
    (ep / "etc/portage/sets/sub/myset.metadata").write_text("description = ignored\n")
    # E2-01 + E2-09: package.env vs env precedence + `*/*` promotion to `"conf"` layer
    (ep / "etc/portage/env").mkdir(parents=True, exist_ok=True)
    (ep / "etc/portage/env/penv-off.conf").write_text('USE="-feat"\n')
    (ep / "etc/portage/env/no-test.conf").write_text('FEATURES="-test"\n')
    (ep / "etc/portage/env/star-global.conf").write_text(
        'USE="star_flag"\nVIDEO_CARDS="nouveau"\nACCEPT_LICENSE="${ACCEPT_LICENSE} EULA-STAR"\n'
    )
    (ep / "etc/portage/package.env").write_text(
        "*/* star-global.conf\n"
        "app-misc/penv-use penv-off.conf\n"
        "app-misc/penv-test no-test.conf\n"
    )
    (ep / "etc/portage/package.use").write_text(
        "app-misc/star-penv VIDEO_CARDS: -nouveau intel\n"
    )

    for name, flags, extra_env in (
        ("C09a-p06-accept-properties-blocks-interactive", ["-1", "--dynamic-deps=n", "app-misc/prop-blk"], None),
        ("C09b-p06-package-properties-unblocks", ["-1", "--dynamic-deps=n", "app-misc/prop-ok"], None),
        ("C09c-p06-accept-restrict-blocks-fetch", ["-1", "--dynamic-deps=n", "app-misc/res-blk"], None),
        ("C09d-p06-package-accept-restrict-unblocks", ["-1", "--dynamic-deps=n", "app-misc/res-ok"], None),
        ("C10a-p07-repo-usepkg-exclude-falls-back-ebuild", ["-1k", "--binpkg-respect-use=n", "--dynamic-deps=n", "app-misc/repo-usepkg-ex"], None),
        ("C10b-p07-repo-usepkg-exclude-allows-sibling-binpkg", ["-1k", "--binpkg-respect-use=n", "--dynamic-deps=n", "app-misc/repo-usepkg-ok"], None),
        ("S08a-p11-nested-etc-portage-sets-sub-myset", ["-1", "--dynamic-deps=n", "@sub/myset"], None),
        ("S08b-p11-nested-set-not-folded-to-basename", ["-1", "--dynamic-deps=n", "@myset"], None),
        ("C11a-e201-env-use-overrides-package-env", ["-1", "--dynamic-deps=n", "app-misc/penv-use"], {"USE": "feat"}),
        ("C11b-e201-env-features-overrides-package-env-test", ["-1", "--dynamic-deps=n", "app-misc/penv-test"], {"FEATURES": "test"}),
        ("C12a-e209-package-env-star-promotes-to-conf-layer", ["-1", "--dynamic-deps=n", "app-misc/star-penv"], None),
    ):
        failures.extend(_sat_pair(mortis_bin, ep, name, flags, clean_env=clean_env, nonroot=nonroot, extra_env=extra_env))

    # Hostile environment matrix smoke test: non-UTF-8 ambient env var, LC_ALL=C.UTF-8,
    # poison PYTHONPATH/CWD, and empty SSL_CERT_FILE="" must never crash or hijack mortis.
    poison_dir = sub / "poison_py"
    poison_dir.mkdir(parents=True, exist_ok=True)
    (poison_dir / "portage.py").write_text('raise SystemExit("HIJACKED_PORTAGE_PY")\n')
    (poison_dir / "json.py").write_text('raise SystemExit("HIJACKED_JSON_PY")\n')
    hostile_env = {
        **clean_env,
        **nonroot,
        "PORTAGE_OVERRIDE_EPREFIX": str(ep),
        "LC_ALL": "C.UTF-8",
        "MORTIS_NONUTF8_TEST": os.fsdecode(b"\xff\xfe"),
        "PYTHONPATH": f"/tmp/nonexistent:{poison_dir}",
        "SSL_CERT_FILE": "",
    }
    common = ["--ignore-default-opts"]
    for tag, cmd, expect_substr, ok_rcs in (
        ("H_ENV-resolve", [str(mortis_bin), "resolve", *common, "--json", "-1", "--dynamic-deps=n", "app-misc/star-penv"], '"app-misc/star-penv-1.0"', (0,)),
        ("H_ENV-show", [str(mortis_bin), "show", *common, "app-misc/star-penv"], "app-misc/star-penv", (0,)),
        # `doctor --json` exits 1 whenever health findings are reported (e.g. C11b's uninstalled package.env atom).
        ("H_ENV-doctor", [str(mortis_bin), "doctor", *common, "--json"], '"healthy"', (0, 1)),
    ):
        p = __import__("subprocess").run(cmd, env=hostile_env, cwd=str(poison_dir), text=True, capture_output=True)
        bad_rc = p.returncode not in ok_rcs
        hijacked = "HIJACKED_" in p.stdout or "HIJACKED_" in p.stderr
        bad_stderr = tag == "H_ENV-doctor" and p.stderr.strip() != ""
        if bad_rc or expect_substr not in p.stdout or hijacked or bad_stderr:
            msg = f"[{tag}] hostile env failed rc={p.returncode}: stderr={p.stderr[-300:]!r} stdout={p.stdout[-200:]!r}"
            print(f"  [FAIL] {msg}")
            failures.append(msg)
        else:
            print(f"  [OK] {tag}: survived hostile env (LC_ALL=C.UTF-8, non-UTF-8 var, poison PYTHONPATH/CWD, SSL_CERT_FILE='')")

    return failures


# ---------------------------------------------------------------------------
# Section 3: Package Sets & world_sets (S01–S07)
# ---------------------------------------------------------------------------


def _run_sets_cases(mortis_bin: Path, base: Path, arch: str, chost: str, clean_env: dict, nonroot: dict) -> list[str]:
    print("=== Tier 3f-3: Package Sets & world_sets Parity (S01–S07) ===")
    failures: list[str] = []
    elf_arch = "aarch64" if arch == "arm64" else "x86_64"
    elf_desc = "ARM aarch64" if arch == "arm64" else "x86-64"

    sub = base / "sets_parity"
    repo = sub / "repo"
    _init_repo_dir(repo, "sets-repo", masters="")
    prof = repo / "profiles/default"
    prof.mkdir(parents=True, exist_ok=True)
    (prof / "eapi").write_text("8\n")
    (prof / "make.defaults").write_text(f'ARCH="{arch}"\nACCEPT_KEYWORDS="{arch}"\nCHOST="{chost}"\nUSE=""\n')

    for cat, pf, kw in (
        ("app-misc", "set-a-1.0", {}),
        ("app-misc", "set-a-2.0", {}),
        ("app-misc", "set-b-1.0", {}),
        ("app-misc", "set-static-1.0", {}),
        ("app-misc", "set-static-2.0", {}),
        ("app-misc", "set-orphan-1.0", {}),
        ("dev-build", "set-cmake-1.0", {}),
        ("dev-build", "set-ninja-1.0", {}),
        ("app-misc", "var-only-cmake-1.0", {"bdepend": "dev-build/set-cmake"}),
        ("app-misc", "var-exc-first-1.0", {"bdepend": "dev-build/set-ninja dev-build/set-cmake"}),
        ("app-misc", "var-inc-first-1.0", {"bdepend": "dev-build/set-cmake dev-build/set-ninja"}),
        ("app-misc", "var-inh-keep-1.0", {}),
        ("app-misc", "var-inh-skip-1.0", {}),
        ("app-misc", "own-pkg-1.0", {}),
        ("app-misc", "live-pkg-9999", {"properties": "live"}),
        ("dev-lang", "go-1.24.0", {}),
        ("dev-lang", "rust-1.85.0", {}),
        ("app-misc", "go-app-1.0", {"bdepend": "dev-lang/go"}),
        ("app-misc", "rust-app-1.0", {"bdepend": "dev-lang/rust"}),
        ("app-misc", "kmod-pkg-1.0", {}),
        ("app-misc", "ksrc-pkg-1.0", {}),
        ("dev-libs", "plib-lib-2.0", {}),
        ("app-misc", "plib-consumer-1.0", {"rdepend": "dev-libs/plib-lib"}),
    ):
        _write_ebuild_and_cache(repo, cat, pf, keywords=arch, **kw)

    ep = sub / "eprefix"
    repos_txt = f"[DEFAULT]\nmain-repo = sets-repo\n\n[sets-repo]\nlocation = {repo}\n"
    _init_eprefix(ep, repos_txt, prof, arch, chost, make_conf_extra='FEATURES="${FEATURES} preserve-libs"\n')

    # Populate VDB
    vdb_items = [
        ("app-misc", "set-a-1.0", {}),
        ("app-misc", "set-b-1.0", {}),
        ("app-misc", "set-static-1.0", {}),
        ("app-misc", "set-orphan-1.0", {}),
        ("dev-build", "set-cmake-1.0", {}),
        ("dev-build", "set-ninja-1.0", {}),
        ("app-misc", "var-only-cmake-1.0", {"bdepend": "dev-build/set-cmake"}),
        ("app-misc", "var-exc-first-1.0", {"bdepend": "dev-build/set-ninja dev-build/set-cmake"}),
        ("app-misc", "var-inc-first-1.0", {"bdepend": "dev-build/set-cmake dev-build/set-ninja"}),
        ("app-misc", "var-inh-keep-1.0", {}),
        ("app-misc", "var-inh-skip-1.0", {}),
        ("app-misc", "own-pkg-1.0", {}),
        ("app-misc", "live-pkg-9999", {}),
        ("dev-lang", "go-1.24.0", {}),
        ("dev-lang", "rust-1.85.0", {}),
        ("app-misc", "go-app-1.0", {"bdepend": "dev-lang/go"}),
        ("app-misc", "rust-app-1.0", {"bdepend": "dev-lang/rust"}),
        ("app-misc", "kmod-pkg-1.0", {}),
        ("app-misc", "ksrc-pkg-1.0", {}),
        ("dev-libs", "plib-lib-2.0", {}),
        ("app-misc", "plib-consumer-1.0", {"rdepend": "dev-libs/plib-lib"}),
    ]
    for idx, (cat, pf, kw) in enumerate(vdb_items, 1):
        write_synthetic_vdb(ep, cat, pf, repo="sets-repo", counter=idx, with_bin=False, **kw)
    (ep / "var/db/pkg/app-misc/live-pkg-9999/PROPERTIES").write_text("live\n")
    (ep / "var/db/pkg/app-misc/var-inh-keep-1.0/INHERITED").write_text("my-ec\n")
    (ep / "var/db/pkg/app-misc/var-inh-skip-1.0/INHERITED").write_text("my-ec skip-ec\n")

    # Populate owned files (including parent dir lines in CONTENTS) for OwnerSet & @module-rebuild
    def _place_owned(root_dir: Path, cat: str, pf: str, rels: list[str], *, prefix_in_contents: bool, needed: str | None = None):
        seen_dirs: set[str] = set()
        lines: list[str] = []
        pfx = str(root_dir) if prefix_in_contents else ""
        for rel in rels:
            parts = Path(rel).parts[:-1]
            cur = ""
            for part in parts:
                cur = f"{cur}/{part}"
                if cur not in seen_dirs:
                    seen_dirs.add(cur)
                    lines.append(f"dir {pfx}{cur}")
            fp = root_dir / rel
            fp.parent.mkdir(parents=True, exist_ok=True)
            data = f"owned:{pf}:{rel}\n".encode()
            fp.write_bytes(data)
            lines.append(f"obj {pfx}/{rel} {hashlib.md5(data).hexdigest()} {int(fp.stat().st_mtime)}")
        vdir = root_dir / "var/db/pkg" / cat / pf
        (vdir / "CONTENTS").write_text("\n".join(lines) + "\n")
        if needed:
            (vdir / "NEEDED.ELF.2").write_text(needed)

    # Build real minimal ELF shared libraries & consumer binary so Portage LinkageMapELF / scanelf
    # evaluates `@preserved-rebuild` identically to a live system.
    (ep / "usr/bin").mkdir(parents=True, exist_ok=True)
    scanelf_host = shutil.which("scanelf")
    if scanelf_host:
        os.symlink(scanelf_host, ep / "usr/bin/scanelf")
    elf_src = ep / "var/tmp/elfsrc"
    elf_src.mkdir(parents=True, exist_ok=True)
    (elf_src / "lib.c").write_text("int plib_fn(void) { return 42; }\n")
    (elf_src / "app.c").write_text("extern int plib_fn(void); int main(void) { return plib_fn() == 42 ? 0 : 1; }\n")
    lib1 = ep / "usr/lib64/libplib.so.1"
    lib2 = ep / "usr/lib64/libplib.so.2"
    app_bin = ep / "usr/bin/plib-consumer"
    lib1.parent.mkdir(parents=True, exist_ok=True)
    cc = shutil.which("gcc") or shutil.which("cc")
    if cc:
        run_cmd([cc, "-shared", "-fPIC", "-Wl,-soname,libplib.so.1", "-o", str(lib1), str(elf_src / "lib.c")], check=True)
        run_cmd([cc, "-shared", "-fPIC", "-Wl,-soname,libplib.so.2", "-o", str(lib2), str(elf_src / "lib.c")], check=True)
        run_cmd([cc, "-o", str(app_bin), str(elf_src / "app.c"), str(lib1), f"-Wl,-rpath,{ep}/usr/lib64"], check=True)
    else:
        lib1.write_bytes(b"preserved-lib\n")
        lib2.write_bytes(b"new-lib\n")
        app_bin.write_bytes(b"consumer\n")
    (ep / "etc/ld.so.conf").write_text(f"{ep}/usr/lib64\n")
    for cat, pf, fp, dirs, needed in (
        (
            "app-misc", "plib-consumer-1.0", app_bin, ["usr", "usr/bin"],
            f"ELF 64-bit LSB pie executable, {elf_desc};{app_bin};;{ep}/usr/lib64;libplib.so.1,libc.so.6;{elf_arch}\n",
        ),
        (
            "dev-libs", "plib-lib-2.0", lib2, ["usr", "usr/lib64"],
            f"ELF 64-bit LSB shared object, {elf_desc};{lib2};libplib.so.2;;libc.so.6;{elf_arch}\n",
        ),
    ):
        data = fp.read_bytes()
        vdir = ep / "var/db/pkg" / cat / pf
        (vdir / "CONTENTS").write_text(
            "".join(f"dir {ep}/{d}\n" for d in dirs)
            + f"obj {fp} {hashlib.md5(data).hexdigest()} {int(fp.stat().st_mtime)}\n"
        )
        (vdir / "NEEDED.ELF.2").write_text(needed)
    (ep / "var/lib/portage/preserved_libs_registry").write_text(
        json.dumps({"dev-libs/plib-lib:0": ["dev-libs/plib-lib-1.0", "1", [str(lib1)]]}) + "\n"
    )

    # Custom /etc/portage/sets/* + sets.conf (StaticFileSet, VariableSet with includes+excludes, OwnerSet)
    (ep / "etc/portage/sets").mkdir(parents=True, exist_ok=True)
    (ep / "etc/portage/sets/my-tools").write_text("app-misc/set-a\n@my-extra\n")
    (ep / "etc/portage/sets/my-extra").write_text("app-misc/set-b\n")
    (ep / "etc/portage/custom-static.set").write_text("app-misc/set-static\n")
    (ep / "etc/portage/sets.conf").write_text(
        "[my-static]\n"
        "class = portage.sets.files.StaticFileSet\n"
        f"filename = {ep}/etc/portage/custom-static.set\n\n"
        "[my-cmake-only]\n"
        "class = portage.sets.dbapi.VariableSet\n"
        "variable = BDEPEND\n"
        "includes = dev-build/set-cmake\n"
        "excludes = dev-build/set-ninja\n\n"
        "[my-inh-only]\n"
        "class = portage.sets.dbapi.VariableSet\n"
        "variable = INHERITED\n"
        "includes = my-ec\n"
        "excludes = skip-ec\n\n"
        "[my-owner]\n"
        "class = portage.sets.dbapi.OwnerSet\n"
        "files = /opt/custom-mods\n"
    )
    (ep / "var/lib/portage/world_sets").write_text("@my-tools\n@my-static\n")

    for name, flags in (
        ("S01-etc-portage-sets-nested", ["-1", "--dynamic-deps=n", "@my-tools"]),
        ("S02a-sets-conf-static-file-set", ["-1", "--dynamic-deps=n", "@my-static"]),
        ("S02b-sets-conf-variable-set-non-depend-excludes", ["-1", "--dynamic-deps=n", "@my-inh-only"]),
        ("S03a-world-sets-upgrade-via-world", ["-uDN", "--with-bdeps=n", "--dynamic-deps=n", "@world"]),
        ("S03b-world-sets-selected-sets", ["-u", "--dynamic-deps=n", "@selected-sets"]),
        ("S04-builtin-preserved-rebuild", ["-1", "--dynamic-deps=n", "@preserved-rebuild"]),
        ("S05-builtin-live-rebuild", ["-1", "--dynamic-deps=n", "@live-rebuild"]),
        ("S06a-builtin-golang-rebuild", ["-1", "--dynamic-deps=n", "@golang-rebuild"]),
        ("S06b-builtin-rust-rebuild", ["-1", "--dynamic-deps=n", "@rust-rebuild"]),
    ):
        failures.extend(
            _sat_pair(mortis_bin, ep, name, flags, clean_env=clean_env, nonroot=nonroot)
        )

    # S02b2: VariableSet *DEPEND excludes (Portage 3.0.83 early-returns on includes before checking later
    # excludes, so Portage excludes `var-exc-first-1.0` while missing `var-inc-first-1.0`; mortis SAT-14
    # excludes both regardless of atom order).
    em_env_v = {**clean_env, **nonroot, "PORTAGE_OVERRIDE_EPREFIX": str(ep)}
    pe_v = run_cmd(["emerge", "-pv", "--color=n", "--ignore-default-opts", "-1", "--dynamic-deps=n", "@my-cmake-only"], env=em_env_v)
    pm_v = run_cmd(
        [str(mortis_bin), "resolve", "--ignore-default-opts", "--json", "-1", "--dynamic-deps=n", "@my-cmake-only"],
        env=em_env_v,
    )
    e_v = sorted(parse_emerge_pv(pe_v.stdout)) if pe_v.returncode == 0 else None
    m_v = sorted(parse_mortis_resolve(pm_v.stdout)) if pm_v.returncode == 0 else None
    if pe_v.returncode != 0 or pm_v.returncode != 0 or e_v != ["app-misc/var-inc-first-1.0", "app-misc/var-only-cmake-1.0"] or m_v != ["app-misc/var-only-cmake-1.0"]:
        msg = f"[S02b2-variable-set-depend-excludes-sat14] emerge={e_v} mortis={m_v}"
        print(f"  [FAIL] {msg}")
        failures.append(msg)
    else:
        print(f"  [OK] S02b2-variable-set-depend-excludes-sat14: mortis excluded both orderings ({m_v}; Portage missed inc-first {e_v})")

    # S02c & S07: OwnerSet (`@my-owner`) & `@module-rebuild` compared directly against real Portage 3.0.83
    # `portage._sets.load_default_config` on a standard non-Prefix root (`eprefix=""`, `target_root=rroot`),
    # avoiding Portage's own `OwnerSet.mapPathsToAtoms` EROOT/ROOT strip bug under `PORTAGE_OVERRIDE_EPREFIX`.
    rroot = sub / "owner_root"
    shutil.copytree(ep, rroot, symlinks=True)
    _place_owned(rroot, "app-misc", "own-pkg-1.0", ["opt/custom-mods/plugin.so"], prefix_in_contents=False)
    _place_owned(rroot, "app-misc", "kmod-pkg-1.0", ["lib/modules/6.12.0/extra/demo.ko"], prefix_in_contents=False)
    _place_owned(rroot, "app-misc", "ksrc-pkg-1.0", ["lib/modules/6.12.0/build/Kconfig", "usr/src/linux-6.12/Kconfig"], prefix_in_contents=False)
    (rroot / "etc/portage/sets.conf").write_text((ep / "etc/portage/sets.conf").read_text().replace(str(ep), str(rroot)))
    (rroot / "var/cache/edb/vdb_metadata.pickle").unlink(missing_ok=True)
    py_sets = (
        "import json, sys, portage, portage._sets; "
        "rr = sys.argv[1]; "
        "trees = portage.create_trees(config_root=rr, target_root=rr, eprefix=''); "
        "eroot = next(iter(trees)); "
        "sc = portage._sets.load_default_config(trees[eroot]['vartree'].settings, trees[eroot]); "
        "print(json.dumps({n: sorted(str(a) for a in sc.getSetAtoms(n)) for n in ('my-owner', 'module-rebuild')}))"
    )
    p_ref = run_cmd(["python3", "-c", py_sets, str(rroot)], env={**clean_env, **nonroot})
    if p_ref.returncode != 0:
        failures.append(f"[S02c-S07-portage-setconfig] failed rc={p_ref.returncode}: {p_ref.stderr[:300]}")
    else:
        ref_sets = json.loads(p_ref.stdout)
        for tag, set_name, expected_cpvs in (
            ("S02c-sets-conf-owner-set", "my-owner", ["app-misc/own-pkg-1.0"]),
            ("S07-builtin-module-rebuild", "module-rebuild", ["app-misc/kmod-pkg-1.0"]),
        ):
            pm_o = run_cmd(
                [str(mortis_bin), "resolve", "--ignore-default-opts", "--config-root", str(rroot), "--root", str(rroot), "--json", "-1", "--dynamic-deps=n", f"@{set_name}"],
                env={**clean_env, **nonroot},
            )
            if pm_o.returncode != 0:
                failures.append(f"[{tag}] mortis failed rc={pm_o.returncode}: {pm_o.stderr[:200]}")
                continue
            m_actions = parse_mortis_resolve(pm_o.stdout)
            m_atoms = sorted(f"{re.match(r'^(.*?)-\d', c).group(1)}:{v['slot']}" for c, v in m_actions.items())
            p_atoms = ref_sets[set_name]
            if m_atoms != p_atoms or sorted(m_actions) != expected_cpvs:
                msg = f"[{tag}] mismatch: portage={p_atoms} mortis={m_atoms} cpvs={sorted(m_actions)}"
                print(f"  [FAIL] {msg}")
                failures.append(msg)
            else:
                print(f"  [OK] {tag}: exact match {m_atoms} vs Portage SetConfig")

    # S03c: depclean protects world_sets members (including StaticFileSet) while removing set-orphan
    base_e = {**clean_env, **nonroot}
    em_env = {**base_e, "PORTAGE_OVERRIDE_EPREFIX": str(ep)}
    pe = run_cmd(["emerge", "-pc", "--color=n", "--ignore-default-opts", "--dynamic-deps=n", "--with-bdeps=n"], env=em_env)
    pm = run_cmd(
        [str(mortis_bin), "prune", "-p", "--ignore-default-opts", "--json", "--dynamic-deps=n", "--with-bdeps=n"],
        env=em_env,
    )
    if pe.returncode != 0 or pm.returncode != 0:
        msg = f"[S03c-world-sets-depclean-protection] rc mismatch: emerge={pe.returncode} mortis={pm.returncode}"
        print(f"  [FAIL] {msg}")
        failures.append(msg)
    else:
        e_rem = parse_emerge_pc(pe.stdout)
        m_rem = {r["cpv"] for r in json.loads(pm.stdout).get("remove", [])}
        protected_set = {"app-misc/set-a-1.0", "app-misc/set-b-1.0", "app-misc/set-static-1.0"}
        if e_rem != m_rem or (m_rem & protected_set) or "app-misc/set-orphan-1.0" not in m_rem:
            msg = f"[S03c-world-sets-depclean-protection] only_emerge={sorted(e_rem - m_rem)} only_mortis={sorted(m_rem - e_rem)} removed={sorted(m_rem)}"
            print(f"  [FAIL] {msg}")
            failures.append(msg)
        else:
            print(f"  [OK] S03c-world-sets-depclean-protection: {len(m_rem)} depclean removal(s) exact match (all world_sets protected)")

    return failures


# ---------------------------------------------------------------------------
# Section 4: Multi-Repo --autounmask-write -> emerge -pv Interop (A01)
# ---------------------------------------------------------------------------


def _run_autounmask_overlay_interop(mortis_bin: Path, base: Path, arch: str, chost: str, clean_env: dict, nonroot: dict) -> list[str]:
    print("=== Tier 3f-4: Multi-Repo --autounmask-write -> emerge -pv Interop (A01) ===")
    sub = base / "au_overlay"
    main_r = sub / "main"
    ov = sub / "ov"
    _init_repo_dir(main_r, "au-main", masters="")
    prof = main_r / "profiles/default"
    prof.mkdir(parents=True, exist_ok=True)
    (prof / "eapi").write_text("8\n")
    (prof / "make.defaults").write_text(f'ARCH="{arch}"\nACCEPT_KEYWORDS="{arch}"\nCHOST="{chost}"\nUSE=""\nUSE_EXPAND="VIDEO_CARDS"\n')
    _write_ebuild_and_cache(main_r, "dev-libs", "au-main-dep-1.0", iuse="feat video_cards_amdgpu", keywords=arch)

    _init_repo_dir(ov, "au-ov", masters="au-main")
    (ov / "profiles/package.mask").write_text("=app-misc/au-ov-target-1.0\n")
    _write_ebuild_and_cache(
        ov, "app-misc", "au-ov-target-1.0",
        keywords=f"~{arch}", license="EULA-TEST",
        rdepend="dev-libs/au-main-dep[feat,video_cards_amdgpu]",
    )

    ep = sub / "eprefix"
    repos_txt = f"[DEFAULT]\nmain-repo = au-main\n\n[au-main]\nlocation = {main_r}\n\n[au-ov]\nlocation = {ov}\npriority = 50\n"
    _init_eprefix(ep, repos_txt, prof, arch, chost, accept_license="-* MIT")
    for d in ("package.unmask", "package.accept_keywords", "package.license", "package.use"):
        (ep / "etc/portage" / d).mkdir(parents=True, exist_ok=True)
        (ep / "etc/portage" / d / "zzz-user").write_text("# existing user file sorting after zz-mortis\n")

    base_e = {**clean_env, **nonroot}
    em_env = {**base_e, "PORTAGE_OVERRIDE_EPREFIX": str(ep)}
    e_cmd = ["emerge", "-pv", "--color=n", "--ignore-default-opts", "-1", "--dynamic-deps=n", "app-misc/au-ov-target"]
    m_res_cmd = [
        str(mortis_bin), "resolve", "--ignore-default-opts", "--json",
        "-1", "--dynamic-deps=n", "app-misc/au-ov-target",
    ]
    m_au_cmd = [
        str(mortis_bin), "weave", "--autounmask-write", "--autounmask-continue=n",
        "--no-hooks", "--ignore-default-opts", "--json",
        "-1", "--dynamic-deps=n", "app-misc/au-ov-target",
    ]
    if run_cmd(e_cmd, env=em_env).returncode == 0:
        return ["[A01-overlay-autounmask-to-emerge] unexpectedly resolvable before autounmask-write"]
    applied_total = 0
    last_pau = None
    for _ in range(4):
        pau = run_cmd(m_au_cmd, env=em_env)
        last_pau = pau
        try:
            doc = json.loads(pau.stdout)
        except Exception as exc:
            msg = (
                f"[A01-overlay-autounmask-to-emerge] autounmask-write produced invalid JSON "
                f"(rc={pau.returncode}): {exc} stderr={pau.stderr[:200]!r} stdout={pau.stdout[:300]!r}"
            )
            print(f"  [FAIL] {msg}")
            return [msg]
        if doc.get("autounmask_applied"):
            applied_total += len(doc.get("applied_changes", []))
        if run_cmd(m_res_cmd, env=em_env).returncode == 0 or not doc.get("autounmask_applied"):
            break
    if applied_total == 0:
        err_tail = (
            f" rc={last_pau.returncode} stderr={last_pau.stderr[:300]!r} stdout={last_pau.stdout[:300]!r}"
            if last_pau is not None
            else ""
        )
        msg = f"[A01-overlay-autounmask-to-emerge] --autounmask-write applied 0 changes{err_tail}"
        print(f"  [FAIL] {msg}")
        return [msg]
    pe = run_cmd(e_cmd, env=em_env)
    pm = run_cmd(m_res_cmd, env=em_env)
    if pe.returncode != 0 or pm.returncode != 0:
        au_diag = f" last_au_stderr={last_pau.stderr[:200]!r}" if last_pau is not None and last_pau.stderr else ""
        msg = (
            f"[A01-overlay-autounmask-to-emerge] post-autounmask failed: emerge={pe.returncode} mortis={pm.returncode} "
            f"(emerge={(pe.stderr or pe.stdout).strip().splitlines()[-4:]!r}){au_diag}"
        )
        print(f"  [FAIL] {msg}")
        return [msg]
    return compare_sat_case("A01-overlay-autounmask-to-emerge", e_cmd, m_res_cmd, emerge_env=em_env, mortis_env=em_env, check_repo=True)


# ---------------------------------------------------------------------------
# Section 5: Wave 1 Overlays, Categories, Profile Resets, Repo Filters & Updates
# (O06–O07, C13–C15: H2, H8, H12, M4, Cross-cutting #1)
# ---------------------------------------------------------------------------


def _run_wave1_overlays_config_cases(
    mortis_bin: Path, base: Path, arch: str, chost: str, clean_env: dict, nonroot: dict
) -> list[str]:
    print("=== Tier 3f-6: Wave 1 Overlays/Categories/Profile-Reset/M4/Updates Parity (O06–O07, C13–C15) ===")
    failures: list[str] = []
    sub = base / "wave1_ov_cfg"
    shutil.rmtree(sub, ignore_errors=True)

    # --- O06 (H2): Overlay higher priority overrides installed-repo affinity on -u ---
    sub_h2 = sub / "h2_prio"
    main_h2 = sub_h2 / "main"
    ov_h2 = sub_h2 / "ov"
    _init_repo_dir(main_h2, "h2-main", masters="")
    prof_h2 = main_h2 / "profiles/default"
    prof_h2.mkdir(parents=True, exist_ok=True)
    (prof_h2 / "eapi").write_text("8\n")
    (prof_h2 / "make.defaults").write_text(f'ARCH="{arch}"\nACCEPT_KEYWORDS="{arch}"\nCHOST="{chost}"\nUSE=""\n')
    _write_ebuild_and_cache(main_h2, "app-misc", "prio-up-1.0", keywords=arch)
    _write_ebuild_and_cache(main_h2, "app-misc", "prio-up-2.0", keywords=arch)

    _init_repo_dir(ov_h2, "h2-ov", masters="h2-main")
    _write_ebuild_and_cache(ov_h2, "app-misc", "prio-up-2.0", keywords=arch)

    ep_h2 = sub_h2 / "eprefix"
    repos_h2 = (
        "[DEFAULT]\nmain-repo = h2-main\n\n"
        f"[h2-main]\nlocation = {main_h2}\n\n"
        f"[h2-ov]\nlocation = {ov_h2}\npriority = 50\n"
    )
    _init_eprefix(ep_h2, repos_h2, prof_h2, arch, chost)
    write_synthetic_vdb(ep_h2, "app-misc", "prio-up-1.0", repo="h2-main", counter=1, with_bin=False)
    (ep_h2 / "var/lib/portage/world").write_text("app-misc/prio-up\n")
    for name, flags in (
        ("O06a-h2-overlay-priority-overrides-installed-repo-u1", ["-u1", "--dynamic-deps=n", "app-misc/prio-up"]),
        ("O06b-h2-overlay-priority-overrides-installed-repo-world", ["-uDN", "--dynamic-deps=n", "@world"]),
    ):
        failures.extend(_sat_pair(mortis_bin, ep_h2, name, flags, clean_env=clean_env, nonroot=nonroot))
    pm_h2 = run_cmd(
        [str(mortis_bin), "resolve", "--ignore-default-opts", "--json", "-u1", "--dynamic-deps=n", "app-misc/prio-up"],
        env={**clean_env, **nonroot, "PORTAGE_OVERRIDE_EPREFIX": str(ep_h2)},
    )
    m_h2 = parse_mortis_resolve(pm_h2.stdout) if pm_h2.returncode == 0 else {}
    if m_h2.get("app-misc/prio-up-2.0", {}).get("repo") != "h2-ov":
        msg = f"[O06-nonvacuous] expected app-misc/prio-up-2.0::h2-ov, got {m_h2!r}"
        print(f"  [FAIL] {msg}")
        failures.append(msg)

    # --- O07 (H8): profiles/categories + /etc/portage/categories (including -cat exclusion) ---
    sub_h8 = sub / "h8_cats"
    repo_h8 = sub_h8 / "repo"
    _init_repo_dir(repo_h8, "h8-repo", masters="", categories="app-misc\nx-excluded\n")
    prof_h8 = repo_h8 / "profiles/default"
    prof_h8.mkdir(parents=True, exist_ok=True)
    (prof_h8 / "eapi").write_text("8\n")
    (prof_h8 / "make.defaults").write_text(f'ARCH="{arch}"\nACCEPT_KEYWORDS="{arch}"\nCHOST="{chost}"\nUSE=""\n')
    _write_ebuild_and_cache(repo_h8, "app-misc", "cat-ok-1.0", keywords=arch)
    _write_ebuild_and_cache(repo_h8, "x-unlisted", "cat-hide-1.0", keywords=arch)
    _write_ebuild_and_cache(repo_h8, "x-user-added", "cat-add-1.0", keywords=arch)
    _write_ebuild_and_cache(repo_h8, "x-excluded", "cat-drop-1.0", keywords=arch)

    ep_h8 = sub_h8 / "eprefix"
    repos_h8 = f"[DEFAULT]\nmain-repo = h8-repo\n\n[h8-repo]\nlocation = {repo_h8}\n"
    _init_eprefix(ep_h8, repos_h8, prof_h8, arch, chost)
    (ep_h8 / "etc/portage/categories").write_text("x-user-added\n-x-excluded\n")
    for name, flags in (
        ("O07a-h8-profiles-categories-listed-visible", ["-1", "--dynamic-deps=n", "app-misc/cat-ok"]),
        ("O07b-h8-unlisted-category-hidden", ["-1", "--dynamic-deps=n", "x-unlisted/cat-hide"]),
        ("O07c-h8-etc-portage-categories-adds-category", ["-1", "--dynamic-deps=n", "x-user-added/cat-add"]),
        ("O07d-h8-etc-portage-categories-minus-excludes", ["-1", "--dynamic-deps=n", "x-excluded/cat-drop"]),
    ):
        failures.extend(_sat_pair(mortis_bin, ep_h8, name, flags, clean_env=clean_env, nonroot=nonroot))

    # --- C13 (H12): Bare -* reset in child & user profiles/packages and package.provided ---
    sub_h12 = sub / "h12_reset"
    repo_h12 = sub_h12 / "repo"
    _init_repo_dir(
        repo_h12, "h12-repo", masters="",
        layout_extra="profile-formats = portage-2 profile-set\n",
    )
    prof_parent = repo_h12 / "profiles/parent-p"
    prof_child = repo_h12 / "profiles/child-p"
    prof_parent.mkdir(parents=True, exist_ok=True)
    prof_child.mkdir(parents=True, exist_ok=True)
    (prof_parent / "eapi").write_text("6\n")
    (prof_parent / "make.defaults").write_text(f'ARCH="{arch}"\nACCEPT_KEYWORDS="{arch}"\nCHOST="{chost}"\nUSE=""\n')
    (prof_parent / "packages").write_text("*app-misc/parent-sys\napp-misc/parent-prof\n")
    (prof_parent / "package.provided").write_text("dev-libs/parent-prov-1.0\n")

    (prof_child / "eapi").write_text("6\n")
    (prof_child / "parent").write_text("../parent-p\n")
    (prof_child / "packages").write_text("-*\n*app-misc/child-sys\napp-misc/child-prof\n")
    (prof_child / "package.provided").write_text("-*\ndev-libs/child-prov-1.0\n")

    for cat, pf, kw in (
        ("app-misc", "parent-sys-1.0", {}),
        ("app-misc", "parent-prof-1.0", {}),
        ("app-misc", "child-sys-1.0", {}),
        ("app-misc", "child-prof-1.0", {}),
        ("app-misc", "user-sys-1.0", {}),
        ("app-misc", "user-prof-1.0", {}),
        ("dev-libs", "parent-prov-1.0", {}),
        ("dev-libs", "child-prov-1.0", {}),
        ("app-misc", "prov-consumer-1.0", {"rdepend": "dev-libs/parent-prov dev-libs/child-prov"}),
    ):
        _write_ebuild_and_cache(repo_h12, cat, pf, keywords=arch, **kw)

    ep_h12 = sub_h12 / "eprefix"
    repos_h12 = f"[DEFAULT]\nmain-repo = h12-repo\n\n[h12-repo]\nlocation = {repo_h12}\n"
    _init_eprefix(ep_h12, repos_h12, prof_child, arch, chost)
    for name, flags in (
        ("C13a-h12-child-packages-reset-system", ["-1", "--dynamic-deps=n", "@system"]),
        ("C13b-h12-child-packages-reset-profile", ["-1", "--dynamic-deps=n", "@profile"]),
        ("C13c-h12-child-package-provided-reset", ["-1", "--dynamic-deps=n", "app-misc/prov-consumer"]),
    ):
        failures.extend(_sat_pair(mortis_bin, ep_h12, name, flags, clean_env=clean_env, nonroot=nonroot))

    # User /etc/portage/profile/packages -* reset clears child @system/@profile too.
    (ep_h12 / "etc/portage/profile").mkdir(parents=True, exist_ok=True)
    (ep_h12 / "etc/portage/profile/packages").write_text("-*\n*app-misc/user-sys\napp-misc/user-prof\n")
    for name, flags in (
        ("C13d1-h12-user-profile-packages-reset-system", ["-1", "--dynamic-deps=n", "@system"]),
        ("C13d2-h12-user-profile-packages-reset-profile", ["-1", "--dynamic-deps=n", "@profile"]),
    ):
        failures.extend(_sat_pair(mortis_bin, ep_h12, name, flags, clean_env=clean_env, nonroot=nonroot))

    # --- C14 (M4): repos.conf usepkg-exclude CLI override & usepkg-include global whitelist ---
    sub_m4 = sub / "m4_usepkg"
    m4_main = sub_m4 / "main"
    m4_ov = sub_m4 / "ov"
    pkg_m4 = sub_m4 / "pkgdir"
    _init_repo_dir(m4_main, "m4-main", masters="")
    prof_m4 = m4_main / "profiles/default"
    prof_m4.mkdir(parents=True, exist_ok=True)
    (prof_m4 / "eapi").write_text("8\n")
    (prof_m4 / "make.defaults").write_text(f'ARCH="{arch}"\nACCEPT_KEYWORDS="{arch}"\nCHOST="{chost}"\nUSE=""\n')
    _write_ebuild_and_cache(m4_main, "app-misc", "m4-ex-1.0", keywords=arch)
    _write_ebuild_and_cache(m4_main, "app-misc", "m4-inc-1.0", keywords=arch)

    _init_repo_dir(m4_ov, "m4-ov", masters="m4-main")
    _write_ebuild_and_cache(m4_ov, "app-misc", "m4-other-1.0", keywords=arch)

    _write_binpkg_catalog(
        pkg_m4,
        arch,
        chost,
        [
            {"CPV": "app-misc/m4-ex-1.0", "REPO": "m4-main", "KEYWORDS": arch},
            {"CPV": "app-misc/m4-inc-1.0", "REPO": "m4-main", "KEYWORDS": arch},
            {"CPV": "app-misc/m4-other-1.0", "REPO": "m4-ov", "KEYWORDS": arch},
        ],
    )
    m4_make_extra = (
        f'PKGDIR="{pkg_m4}"\n'
        'FEATURES="${FEATURES} -binpkg-request-signature binpkg-ignore-signature"\n'
    )

    ep_m4a = sub_m4 / "eprefix_a"
    repos_m4a = (
        "[DEFAULT]\nmain-repo = m4-main\n\n"
        f"[m4-main]\nlocation = {m4_main}\nusepkg-exclude = app-misc/m4-ex\n\n"
        f"[m4-ov]\nlocation = {m4_ov}\npriority = 50\n"
    )
    _init_eprefix(ep_m4a, repos_m4a, prof_m4, arch, chost, make_conf_extra=m4_make_extra)
    failures.extend(
        _sat_pair(
            mortis_bin, ep_m4a,
            "C14a-m4-cli-usepkg-include-overrides-repo-usepkg-exclude",
            ["-1k", "--binpkg-respect-use=n", "--dynamic-deps=n", "--usepkg-include", "app-misc/m4-ex", "app-misc/m4-ex"],
            clean_env=clean_env, nonroot=nonroot,
        )
    )

    ep_m4b = sub_m4 / "eprefix_b"
    repos_m4b = (
        "[DEFAULT]\nmain-repo = m4-main\n\n"
        f"[m4-main]\nlocation = {m4_main}\nusepkg-include = app-misc/m4-inc\n\n"
        f"[m4-ov]\nlocation = {m4_ov}\npriority = 50\n"
    )
    _init_eprefix(ep_m4b, repos_m4b, prof_m4, arch, chost, make_conf_extra=m4_make_extra)
    failures.extend(
        _sat_pair(
            mortis_bin, ep_m4b,
            "C14b-m4-repo-usepkg-include-global-whitelist-restricts-other-repo",
            ["-1k", "--binpkg-respect-use=n", "--dynamic-deps=n", "app-misc/m4-inc", "app-misc/m4-other"],
            clean_env=clean_env, nonroot=nonroot,
        )
    )
    pm_m4b = run_cmd(
        [
            str(mortis_bin), "resolve", "--ignore-default-opts", "--json",
            "-1k", "--binpkg-respect-use=n", "--dynamic-deps=n", "app-misc/m4-inc", "app-misc/m4-other",
        ],
        env={**clean_env, **nonroot, "PORTAGE_OVERRIDE_EPREFIX": str(ep_m4b)},
    )
    m_m4b = parse_mortis_resolve(pm_m4b.stdout) if pm_m4b.returncode == 0 else {}
    if (
        m_m4b.get("app-misc/m4-inc-1.0", {}).get("kind") != "binary"
        or m_m4b.get("app-misc/m4-other-1.0", {}).get("kind") != "ebuild"
    ):
        msg = f"[C14b-nonvacuous] expected m4-inc=binary and m4-other=ebuild, got {m_m4b!r}"
        print(f"  [FAIL] {msg}")
        failures.append(msg)

    # --- C15 (Cross-cutting #1): profiles/updates move rewrites /etc/portage/package.{use,mask} in-memory ---
    # Compare mortis (untouched /etc/portage/package.*) directly against real Portage 3.0.83 after
    # Portage's own `portage.update.update_config_files` rewrites a copy of the eprefix on disk.
    sub_c15 = sub / "c15_updates"
    repo_c15 = sub_c15 / "repo"
    _init_repo_dir(repo_c15, "upd-repo", masters="")
    prof_c15 = repo_c15 / "profiles/default"
    prof_c15.mkdir(parents=True, exist_ok=True)
    (prof_c15 / "eapi").write_text("8\n")
    (prof_c15 / "make.defaults").write_text(f'ARCH="{arch}"\nACCEPT_KEYWORDS="{arch}"\nCHOST="{chost}"\nUSE=""\n')
    upd_dir = repo_c15 / "profiles/updates"
    upd_dir.mkdir(parents=True, exist_ok=True)
    (upd_dir / "1Q-2026").write_text("move app-misc/upd-old app-misc/upd-new\n")
    _write_ebuild_and_cache(repo_c15, "app-misc", "upd-new-1.0", iuse="feat", keywords=arch)
    _write_ebuild_and_cache(repo_c15, "app-misc", "upd-new-2.0", iuse="feat", keywords=arch)

    ep_c15_m = sub_c15 / "eprefix_mortis"
    repos_c15 = f"[DEFAULT]\nmain-repo = upd-repo\n\n[upd-repo]\nlocation = {repo_c15}\n"
    _init_eprefix(ep_c15_m, repos_c15, prof_c15, arch, chost)
    orig_pkg_use = "app-misc/upd-old feat\n"
    orig_pkg_mask = ">=app-misc/upd-old-2.0\n"
    (ep_c15_m / "etc/portage/package.use").write_text(orig_pkg_use)
    (ep_c15_m / "etc/portage/package.mask").write_text(orig_pkg_mask)

    ep_c15_e = sub_c15 / "eprefix_portage"
    shutil.copytree(ep_c15_m, ep_c15_e, symlinks=True)
    py_upd = (
        "import pathlib, sys, portage.update as pu\n"
        "ep, upd_file = sys.argv[1], sys.argv[2]\n"
        "cmds, errs = pu.parse_updates(pathlib.Path(upd_file).read_text())\n"
        "assert not errs, errs\n"
        "pu.update_config_files(ep, [], [], {'upd-repo': cmds})\n"
    )
    p_upd = run_cmd(["python3", "-c", py_upd, str(ep_c15_e), str(upd_dir / "1Q-2026")], env={**clean_env, **nonroot})
    if p_upd.returncode != 0:
        msg = f"[C15-portage-update-config-files] failed rc={p_upd.returncode}: {p_upd.stderr[:300]}"
        print(f"  [FAIL] {msg}")
        failures.append(msg)
    else:
        c15_flags = ["-1", "--dynamic-deps=n", "app-misc/upd-new"]
        failures.extend(
            compare_sat_case(
                "C15-crosscut1-profiles-updates-inmemory-package-use-and-mask",
                ["emerge", "-pv", "--color=n", "--ignore-default-opts", *c15_flags],
                [str(mortis_bin), "resolve", "--ignore-default-opts", "--json", *c15_flags],
                emerge_env={**clean_env, **nonroot, "PORTAGE_OVERRIDE_EPREFIX": str(ep_c15_e)},
                mortis_env={**clean_env, **nonroot, "PORTAGE_OVERRIDE_EPREFIX": str(ep_c15_m)},
                check_repo=True,
            )
        )
        pm_c15 = run_cmd(
            [str(mortis_bin), "resolve", "--ignore-default-opts", "--json", *c15_flags],
            env={**clean_env, **nonroot, "PORTAGE_OVERRIDE_EPREFIX": str(ep_c15_m)},
        )
        m_c15 = parse_mortis_resolve(pm_c15.stdout) if pm_c15.returncode == 0 else {}
        if (
            set(m_c15) != {"app-misc/upd-new-1.0"}
            or m_c15["app-misc/upd-new-1.0"]["enabled"] != {"feat"}
            or (ep_c15_m / "etc/portage/package.use").read_text() != orig_pkg_use
            or (ep_c15_m / "etc/portage/package.mask").read_text() != orig_pkg_mask
        ):
            msg = (
                f"[C15-nonvacuous] expected app-misc/upd-new-1.0 with USE=feat and untouched disk configs, "
                f"got actions={m_c15!r}"
            )
            print(f"  [FAIL] {msg}")
            failures.append(msg)

    return failures


def run_overlays_config_suite(mortis_bin: Path, workdir: Path, jobs: int = 1) -> list[str]:
    t0 = time.monotonic()
    base = workdir / "overlays_config"
    shutil.rmtree(base, ignore_errors=True)
    arch, chost = _host_arch()
    clean_env = _clean_env()
    nonroot = portage_nonroot_env()

    tasks = [
        lambda: _run_overlay_stacking_cases(mortis_bin, base, arch, chost, clean_env, nonroot),
        lambda: _run_config_layering_cases(mortis_bin, base, arch, chost, clean_env, nonroot),
        lambda: _run_wave13_config_and_env_cases(mortis_bin, base, arch, chost, clean_env, nonroot),
        lambda: _run_sets_cases(mortis_bin, base, arch, chost, clean_env, nonroot),
        lambda: _run_autounmask_overlay_interop(mortis_bin, base, arch, chost, clean_env, nonroot),
        lambda: _run_wave1_overlays_config_cases(mortis_bin, base, arch, chost, clean_env, nonroot),
    ]
    failures: list[str] = []
    for res in run_parallel_buffered(tasks, jobs):
        failures.extend(res)
    print(f"  Overlays/Config/Sets parity finished in {time.monotonic() - t0:.2f}s")
    return failures
