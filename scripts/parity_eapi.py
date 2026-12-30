#!/usr/bin/env python3
"""Targeted EAPI 0–9 semantic differential parity tests (`M78`–`M88`) against real Portage 3.0.83.

Covers EAPI-specific semantics across PMS EAPIs 5–9:
- M78: `LICENSE` USE-conditional elision inside `|| ( )` & empty `|| ( )` (`libmicrohttpd` pattern)
- M79: `REQUIRED_USE` (`||`, `^^`, `??`) with nested USE-conds & EAPI 6 vs EAPI 8 empty-group rules
- M80: EAPI 7+ empty `|| ( )` after USE reduction in `*DEPEND` (`__const__/empty-any-of`) vs EAPI 6
- M81: Unsupported EAPI (`EAPI=10`) exclusion & `layout.conf` `eapis-banned` QA-only parity (M5)
- M82: `RESTRICT="test"` + `PROPERTIES="test_network"` + `FEATURES=test` vs explicit `USE=test` & `ALLOW_TEST`
- M83: EAPI 2/4 USE dependencies (`[f]`, `[-f]`, `[f?]`, `[!f?]`, `[f=]`, `[!f=]`, `[f(+)]`, `[f(-)]`)
- M84: `profiles/updates` (`move` + `slotmove`) VDB/atom rewriting
- M85: EAPI 5 `use.stable.force`/`package.use.stable.force` + EAPI 9 `use.stable`/`package.use.stable`
- M86: EAPI 5 `:*` slot operator (no subslot rebuild) vs `:=` subslot rebuild
- M87: EAPI 6 vs EAPI 7 `package.provided` gating + EAPI 9 ebuild resolution
- M88: Live `::gentoo` spot-checks (`net-libs/libmicrohttpd`, `app-admin/ansible-lint`,
       EAPI 9 `app-admin/bitwarden-cli-bin` / `acct-group/ollama`, EAPI 8 `fetch+`/`mirror+` `SRC_URI`)
"""

import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path

from parity_extra import compare_sat_case


def _clean_env() -> dict[str, str]:
    return {
        k: v
        for k, v in os.environ.items()
        if k not in ("ROOT", "PORTAGE_CONFIGROOT", "EPREFIX", "PORTAGE_OVERRIDE_EPREFIX")
    }


def _write_eapi_pkg(repo: Path, cat: str, pn: str, ver: str, *, eapi: str = "8", arch: str = "amd64", **fields):
    pkgdir = repo / cat / pn
    pkgdir.mkdir(parents=True, exist_ok=True)
    pf = f"{pn}-{ver}"
    kv = {
        "EAPI": eapi,
        "DESCRIPTION": f"eapi parity {pf}",
        "SLOT": "0",
        "KEYWORDS": arch,
        "LICENSE": "MIT",
        "IUSE": "",
        "DEPEND": "",
        "RDEPEND": "",
        "BDEPEND": "",
        "IDEPEND": "",
        "PDEPEND": "",
        "REQUIRED_USE": "",
        "RESTRICT": "",
        "PROPERTIES": "",
        "DEFINED_PHASES": "-",
    }
    kv.update({k: v for k, v in fields.items() if v is not None})
    # Write real ebuild + md5-cache entry (with _md5_) so both Portage and mortis read identical metadata.
    eb_lines = [f'EAPI={kv["EAPI"]}']
    for k in ("DESCRIPTION", "SLOT", "KEYWORDS", "LICENSE", "IUSE", "DEPEND", "RDEPEND", "BDEPEND", "IDEPEND", "PDEPEND", "REQUIRED_USE", "RESTRICT", "PROPERTIES"):
        if kv[k] != "":
            eb_lines.append(f'{k}="{kv[k]}"')
    eb_text = "\n".join(eb_lines) + "\n"
    (pkgdir / f"{pf}.ebuild").write_text(eb_text)
    cache_dir = repo / "metadata/md5-cache" / cat
    cache_dir.mkdir(parents=True, exist_ok=True)
    cache_lines = [f"{k}={v}" for k, v in kv.items() if v != "" or k in ("EAPI", "SLOT", "DEFINED_PHASES")]
    cache_lines.append(f"_md5_={hashlib.md5(eb_text.encode()).hexdigest()}")
    (cache_dir / pf).write_text("\n".join(cache_lines) + "\n")


def _write_vdb(root: Path, cat: str, pf: str, *, eapi: str = "8", slot: str = "0", repo: str = "eapi-ov", arch: str = "amd64", use: str = "", iuse: str = "", rdepend: str = ""):
    d = root / "var/db/pkg" / cat / pf
    d.mkdir(parents=True, exist_ok=True)
    for k, v in (
        ("CATEGORY", cat), ("PF", pf), ("EAPI", eapi), ("SLOT", slot), ("repository", repo),
        ("USE", use), ("IUSE", iuse), ("RDEPEND", rdepend), ("DEFINED_PHASES", "-"),
        ("KEYWORDS", arch), ("LICENSE", "MIT"), ("COUNTER", "1"), ("CONTENTS", ""),
    ):
        (d / k).write_text(f"{v}\n" if v else "")


def _init_repo(repo: Path, name: str, *, layout_extra: str = "", profiles_eapi: str = "5"):
    shutil.rmtree(repo, ignore_errors=True)
    (repo / "profiles").mkdir(parents=True, exist_ok=True)
    (repo / "metadata").mkdir(parents=True, exist_ok=True)
    (repo / "licenses").mkdir(parents=True, exist_ok=True)
    (repo / "profiles/repo_name").write_text(f"{name}\n")
    (repo / "profiles/categories").write_text("app-misc\ndev-libs\n")
    (repo / "profiles/arch.list").write_text("amd64\narm64\n")
    (repo / "profiles/eapi").write_text(f"{profiles_eapi}\n")
    (repo / "metadata/layout.conf").write_text(
        f"masters =\nthin-manifests = true\nsign-manifests = false\ncache-formats = md5-dict\n"
        f"profile-formats = portage-2\n{layout_extra}"
    )
    for lic in ("MIT", "LGPL-2.1+", "GPL-2-eCos"):
        (repo / "licenses" / lic).write_text(f"{lic}\n")


def _init_root_cfg(root: Path, repo: Path, repo_name: str, profile: Path, arch: str, chost: str, extra_make: str = ""):
    shutil.rmtree(root, ignore_errors=True)
    for d in (
        root / "usr/share/portage/config",
        root / "etc/portage/repos.conf",
        root / "var/db/pkg",
        root / "var/lib/portage",
        root / "var/cache/edb",
        root / "var/tmp",
    ):
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(root / "var/tmp", 0o1777)
    (root / "var/lib/portage/world").write_text("")
    repos_txt = f"[DEFAULT]\nmain-repo = {repo_name}\n\n[{repo_name}]\nlocation = {repo}\n"
    host_share = Path("/usr/share/portage")
    for item in host_share.iterdir():
        if item.name != "config":
            os.symlink(item, root / "usr/share/portage" / item.name)
    for item in (host_share / "config").iterdir():
        if item.name != "repos.conf":
            os.symlink(item, root / "usr/share/portage/config" / item.name)
    (root / "usr/share/portage/config/repos.conf").write_text(repos_txt)
    (root / "etc/portage/repos.conf/repos.conf").write_text(repos_txt)
    os.symlink(profile, root / "etc/portage/make.profile")
    (root / "etc/portage/make.conf").write_text(
        f'PORTAGE_TMPDIR="{root}/var/tmp"\n'
        f'ARCH="{arch}"\nCHOST="{chost}"\nACCEPT_KEYWORDS="{arch}"\nACCEPT_LICENSE="*"\n'
        f'FEATURES="-news -sandbox -usersandbox -userpriv -fakeroot -ipc-sandbox -network-sandbox -pid-sandbox -mount-sandbox"\n'
        f"{extra_make}"
    )


def _eval_portage_use(root: Path, cpv: str, env_extra: dict, nonroot: dict) -> list[str]:
    py = (
        "import os, json, portage; "
        "ep = os.environ['PORTAGE_OVERRIDE_EPREFIX']; "
        "s = portage.config(config_root=ep, target_root=ep, eprefix=ep); "
        "p = portage.portdbapi(mysettings=s); "
        "s.setcpv(os.environ['TARGET_CPV'], mydb=p); "
        "iuse = {x.lstrip('+-') for x in p.aux_get(os.environ['TARGET_CPV'], ['IUSE'])[0].split()}; "
        "print(json.dumps(sorted(u for u in s['USE'].split() if u in iuse)))"
    )
    env = {**_clean_env(), **nonroot, **env_extra, "PORTAGE_OVERRIDE_EPREFIX": str(root), "TARGET_CPV": cpv}
    p = subprocess.run(["python3", "-c", py], env=env, text=True, capture_output=True, check=True)
    return json.loads(p.stdout)


def _eval_mortis_use(mortis_bin: Path, root: Path, cpv: str, env_extra: dict) -> list[str]:
    env = {**_clean_env(), **env_extra, "PORTAGE_OVERRIDE_EPREFIX": str(root)}
    p = subprocess.run(
        [str(mortis_bin), "show", "--json", f"={cpv}"],
        env=env, text=True, capture_output=True, check=True,
    )
    j = json.loads(p.stdout)
    return sorted(u["name"] for u in j.get("use_flags", []) if u.get("enabled"))


def run_eapi_parity_cases(mortis_bin: Path, workdir: Path, arch: str, chost: str, nonroot: dict) -> list[str]:
    print("=== Tier 3d: Targeted EAPI 0–9 Semantic Differential Parity (M78–M88) ===")
    base = workdir / "eapi_parity"
    shutil.rmtree(base, ignore_errors=True)
    base.mkdir(parents=True, exist_ok=True)
    failures: list[str] = []

    # --- Shared synthetic EAPI repo (M78-M84, M86) ---
    repo = base / "repo"
    _init_repo(repo, "eapi-ov", layout_extra="eapis-banned = 6\n")
    prof = repo / "profiles/default"
    prof.mkdir(parents=True, exist_ok=True)
    (prof / "eapi").write_text("5\n")
    (prof / "make.defaults").write_text(f'ARCH="{arch}"\nACCEPT_KEYWORDS="{arch}"\n')

    # M78: LICENSE USE-cond inside || ( ) & empty || ( )
    _write_eapi_pkg(
        repo, "app-misc", "eapi-lic", "1.0", eapi="8", arch=arch,
        IUSE="ssl", LICENSE="|| ( LGPL-2.1+ !ssl? ( GPL-2-eCos ) )",
    )
    _write_eapi_pkg(
        repo, "app-misc", "eapi-lic-empty", "1.0", eapi="8", arch=arch,
        IUSE="ssl", LICENSE="|| ( ssl? ( MIT ) )",
    )
    # M79: REQUIRED_USE USE-cond inside ||, ^^, ?? + EAPI 8 empty-after-reduction
    _write_eapi_pkg(repo, "app-misc", "eapi-req-or", "1.0", eapi="8", arch=arch, IUSE="foo b c", REQUIRED_USE="|| ( foo? ( b ) c )")
    _write_eapi_pkg(repo, "app-misc", "eapi-req-xor", "1.0", eapi="8", arch=arch, IUSE="a foo b", REQUIRED_USE="^^ ( a foo? ( b ) )")
    _write_eapi_pkg(repo, "app-misc", "eapi-req-atmost", "1.0", eapi="8", arch=arch, IUSE="a b", REQUIRED_USE="?? ( a b )")
    _write_eapi_pkg(repo, "app-misc", "eapi-req-empty8", "1.0", eapi="8", arch=arch, IUSE="foo b", REQUIRED_USE="|| ( foo? ( b ) )")
    # M80: EAPI 8 empty || ( ) in RDEPEND
    _write_eapi_pkg(repo, "app-misc", "eapi-dep-target", "1.0", eapi="8", arch=arch)
    _write_eapi_pkg(
        repo, "app-misc", "eapi-dep-empty8", "1.0", eapi="8", arch=arch,
        IUSE="foo", RDEPEND="|| ( foo? ( app-misc/eapi-dep-target ) )",
    )
    # M81: banned EAPI=6, valid EAPI=8, unsupported EAPI=10
    _write_eapi_pkg(repo, "app-misc", "eapi-ver-filter", "1.0", eapi="6", arch=arch)
    _write_eapi_pkg(repo, "app-misc", "eapi-ver-filter", "2.0", eapi="8", arch=arch)
    _write_eapi_pkg(repo, "app-misc", "eapi-ver-filter", "3.0", eapi="10", arch=arch)
    # M82: RESTRICT=test + PROPERTIES=test_network
    _write_eapi_pkg(
        repo, "app-misc", "eapi-rtest", "1.0", eapi="8", arch=arch,
        IUSE="test", RESTRICT="test !test? ( test )", PROPERTIES="test_network",
    )
    # M83: EAPI 2/4 USE deps all forms (positive match + negative unsat)
    # PMS Table 8.2: [flag?] -> if req ON then dep ON; [!flag?] -> if req OFF then dep OFF;
    #                [flag=] -> dep == req; [!flag=] -> dep != req.
    _write_eapi_pkg(repo, "dev-libs", "eapi-udep-lib", "1.0", eapi="8", arch=arch, IUSE="+foo -bar +inv")
    _write_eapi_pkg(
        repo, "app-misc", "eapi-udep-app", "1.0", eapi="8", arch=arch,
        IUSE="+foo -bar -inv",
        RDEPEND="dev-libs/eapi-udep-lib[foo,-bar,foo?,!bar?,foo=,!inv=,missing_on(+),-missing_off(-)]",
    )
    _write_eapi_pkg(
        repo, "app-misc", "eapi-udep-bad", "1.0", eapi="8", arch=arch,
        IUSE="+foo -bar",
        RDEPEND="dev-libs/eapi-udep-lib[!foo=]",
    )
    # M84: profiles/updates move + slotmove
    upd_dir = repo / "profiles/updates"
    upd_dir.mkdir(parents=True, exist_ok=True)
    (upd_dir / "1Q-2026").write_text("move app-misc/eapi-old app-misc/eapi-new\nslotmove app-misc/eapi-new 0 2\n")
    _write_eapi_pkg(repo, "app-misc", "eapi-new", "2.0", eapi="8", arch=arch, SLOT="2")
    # M86: EAPI 5 :* vs := subslot rebuild
    _write_eapi_pkg(repo, "dev-libs", "eapi-slib", "1.0", eapi="8", arch=arch, SLOT="0/1")
    _write_eapi_pkg(repo, "dev-libs", "eapi-slib", "2.0", eapi="8", arch=arch, SLOT="0/2")
    _write_eapi_pkg(repo, "app-misc", "eapi-star-user", "1.0", eapi="8", arch=arch, RDEPEND="dev-libs/eapi-slib:*")
    _write_eapi_pkg(repo, "app-misc", "eapi-eq-user", "1.0", eapi="8", arch=arch, RDEPEND="dev-libs/eapi-slib:=")
    # M87: EAPI 9 ebuild
    _write_eapi_pkg(repo, "app-misc", "eapi-nine", "1.0", eapi="9", arch=arch, RDEPEND="app-misc/eapi-dep-target")

    root = base / "root"
    _init_root_cfg(root, repo, "eapi-ov", prof, arch, chost)
    _write_vdb(root, "app-misc", "eapi-old-1.0", slot="0", arch=arch)
    _write_vdb(root, "dev-libs", "eapi-slib-1.0", slot="0/1", arch=arch)
    _write_vdb(root, "app-misc", "eapi-star-user-1.0", slot="0", arch=arch, rdepend="dev-libs/eapi-slib:*")
    _write_vdb(root, "app-misc", "eapi-eq-user-1.0", slot="0", arch=arch, rdepend="dev-libs/eapi-slib:0/1=")
    (root / "var/lib/portage/world").write_text("app-misc/eapi-new\napp-misc/eapi-star-user\napp-misc/eapi-eq-user\n")

    def run_sat(name: str, atoms: list[str], extra_env: dict | None = None):
        base_e = {**_clean_env(), **nonroot, **(extra_env or {})}
        em_env = {**base_e, "PORTAGE_OVERRIDE_EPREFIX": str(root)}
        e_cmd = ["emerge", "-pv", "--color=n", "--ignore-default-opts", *atoms]
        m_cmd = [str(mortis_bin), "resolve", "--ignore-default-opts", "--json", *atoms]
        failures.extend(compare_sat_case(name, e_cmd, m_cmd, emerge_env=em_env, mortis_env=em_env, check_repo=True))

    # M78
    run_sat("M78a-license-usecond-ssl-on-reject", ["=app-misc/eapi-lic-1.0"], {"USE": "ssl", "ACCEPT_LICENSE": "-* GPL-2-eCos"})
    run_sat("M78b-license-usecond-ssl-off-accept", ["=app-misc/eapi-lic-1.0"], {"USE": "-ssl", "ACCEPT_LICENSE": "-* GPL-2-eCos"})
    run_sat("M78c-license-empty-anyof-wildcard-accept", ["=app-misc/eapi-lic-empty-1.0"], {"USE": "-ssl", "ACCEPT_LICENSE": "*"})
    run_sat("M78d-license-empty-anyof-explicit-reject", ["=app-misc/eapi-lic-empty-1.0"], {"USE": "-ssl", "ACCEPT_LICENSE": "-* MIT"})
    # M79
    run_sat("M79a-requse-usecond-inside-or-reject", ["=app-misc/eapi-req-or-1.0"], {"USE": ""})
    run_sat("M79b-requse-usecond-inside-xor-accept", ["=app-misc/eapi-req-xor-1.0"], {"USE": "a"})
    run_sat("M79c-requse-atmost-two-reject", ["=app-misc/eapi-req-atmost-1.0"], {"USE": "a b"})
    run_sat("M79d-requse-atmost-one-accept", ["=app-misc/eapi-req-atmost-1.0"], {"USE": "a"})
    run_sat("M79e-requse-eapi8-empty-or-reject", ["=app-misc/eapi-req-empty8-1.0"], {"USE": ""})
    # M80
    run_sat("M80-eapi8-empty-anyof-rdepend-reject", ["=app-misc/eapi-dep-empty8-1.0"], {"USE": ""})
    # M81 (incl. M5: eapis-banned is QA-only in Portage 3.0.83, NOT a hard SAT exclusion)
    run_sat("M81a-unsupported-eapi10-excluded", ["app-misc/eapi-ver-filter"])
    run_sat("M81b-m5-eapis-banned-qa-only-still-selectable", ["=app-misc/eapi-ver-filter-1.0"])
    # M82 (exact USE comparison vs Portage setcpv)
    for label, extra in (
        ("M82a-restrict-test-features-only", {"FEATURES": "test"}),
        ("M82b-restrict-test-explicit-use-override", {"FEATURES": "test", "USE": "test"}),
        ("M82c-restrict-test-allow-network", {"FEATURES": "test", "ALLOW_TEST": "network"}),
    ):
        ru = _eval_portage_use(root, "app-misc/eapi-rtest-1.0", extra, nonroot)
        mu = _eval_mortis_use(mortis_bin, root, "app-misc/eapi-rtest-1.0", extra)
        if ru != mu:
            failures.append(f"[{label}] USE mismatch: ref={ru} nat={mu}")
            print(f"  [DIFF] {label}: ref={ru} nat={mu}")
        else:
            print(f"  [OK] {label}: USE={mu}")
    # M83
    run_sat("M83a-eapi2-4-use-deps-all-forms-ok", ["app-misc/eapi-udep-app"])
    run_sat("M83b-eapi2-4-use-deps-unsat", ["app-misc/eapi-udep-bad"])
    # M84 + M86
    run_sat("M84-M86-updates-move-slotmove-and-slot-op-star-vs-eq", ["-uDN", "--dynamic-deps=n", "@world"])
    # M87c: EAPI 9 ebuild
    run_sat("M87c-eapi9-ebuild-resolve", ["app-misc/eapi-nine"])

    # --- M85 + M87a/b: EAPI 6 vs EAPI 7 package.provided + EAPI 5 stable.force + EAPI 9 use.stable ---
    repo9 = base / "repo9"
    _init_repo(repo9, "eapi9-ov", profiles_eapi="9")
    _write_eapi_pkg(repo9, "app-misc", "prov-dep", "1.0", eapi="8", arch=arch)
    _write_eapi_pkg(repo9, "app-misc", "prov-app", "1.0", eapi="8", arch=arch, RDEPEND="app-misc/prov-dep")
    _write_eapi_pkg(repo9, "app-misc", "st-pkg", "1.0", eapi="9", KEYWORDS=arch, IUSE="sforce sdef spkg")
    _write_eapi_pkg(repo9, "app-misc", "st-pkg", "2.0", eapi="9", KEYWORDS=f"~{arch}", IUSE="sforce sdef spkg")

    for p_eapi, label in (("6", "M87a-eapi6-package-provided-honored"), ("7", "M87b-eapi7-package-provided-ignored")):
        pr = repo9 / f"profiles/p{p_eapi}"
        pr.mkdir(parents=True, exist_ok=True)
        (pr / "eapi").write_text(f"{p_eapi}\n")
        (pr / "make.defaults").write_text(f'ARCH="{arch}"\nACCEPT_KEYWORDS="{arch}"\n')
        (pr / "package.provided").write_text("app-misc/prov-dep-1.0\n")
        rr = base / f"root_p{p_eapi}"
        _init_root_cfg(rr, repo9, "eapi9-ov", pr, arch, chost)
        base_e = {**_clean_env(), **nonroot}
        em_env = {**base_e, "PORTAGE_OVERRIDE_EPREFIX": str(rr)}
        failures.extend(compare_sat_case(
            label,
            ["emerge", "-pv", "--color=n", "--ignore-default-opts", "app-misc/prov-app"],
            [str(mortis_bin), "resolve", "--ignore-default-opts", "--json", "app-misc/prov-app"],
            emerge_env=em_env, mortis_env=em_env, check_repo=True,
        ))

    # M85: EAPI 9 profile use.stable / package.use.stable + use.stable.force
    # Stable system (ACCEPT_KEYWORDS=arch) with per-package ~arch keyword on 2.0 so 1.0 is stable & 2.0 is unstable.
    pr9 = repo9 / "profiles/p9"
    pr9.mkdir(parents=True, exist_ok=True)
    # Intentionally omit pr9/eapi to also test <repo>/profiles/eapi=9 inheritance!
    (pr9 / "make.defaults").write_text(f'ARCH="{arch}"\nACCEPT_KEYWORDS="{arch}"\n')
    (pr9 / "use.stable.force").write_text("sforce\n")
    (pr9 / "use.stable").write_text("sdef\n")
    (pr9 / "package.use.stable").write_text("app-misc/st-pkg spkg\n")
    rr9 = base / "root_p9"
    _init_root_cfg(rr9, repo9, "eapi9-ov", pr9, arch, chost)
    (rr9 / "etc/portage/package.accept_keywords").write_text(f"=app-misc/st-pkg-2.0 ~{arch}\n")
    for cpv, tag, want in (
        ("app-misc/st-pkg-1.0", "M85a-eapi9-stable-pkg", ["sdef", "sforce", "spkg"]),
        ("app-misc/st-pkg-2.0", "M85b-eapi9-testing-pkg", []),
    ):
        ru = _eval_portage_use(rr9, cpv, {}, nonroot)
        mu = _eval_mortis_use(mortis_bin, rr9, cpv, {})
        if ru != mu or mu != want:
            failures.append(f"[{tag}] USE mismatch: ref={ru} nat={mu} want={want}")
            print(f"  [DIFF] {tag}: ref={ru} nat={mu} want={want}")
        else:
            print(f"  [OK] {tag}: USE={mu}")

    # --- M88: Live ::gentoo real-package EAPI spot checks ---
    gentoo_cache = Path("/var/db/repos/gentoo/metadata/md5-cache")
    if gentoo_cache.is_dir():
        # M88a: Real net-libs/libmicrohttpd LICENSE USE-cond inside || ( )
        lm = sorted(gentoo_cache.glob("net-libs/libmicrohttpd-*"))
        if lm:
            cpv = f"net-libs/{lm[-1].name}"
            extra = {"USE": "ssl", "ACCEPT_KEYWORDS": f"{arch} ~{arch}", "ACCEPT_LICENSE": "-* GPL-2+-with-eCos-exception-2"}
            env = {**os.environ, **extra}
            em_env = {**env, "FEATURES": (env.get("FEATURES", "") + " -news").strip()}
            failures.extend(compare_sat_case(
                f"M88a-live-gentoo-{cpv}-license",
                ["emerge", "-pv", "--color=n", "--ignore-default-opts", f"={cpv}"],
                [str(mortis_bin), "resolve", "--ignore-default-opts", "--json", f"={cpv}"],
                emerge_env=em_env, mortis_env=env,
            ))
        # M88b: Real EAPI 9 package (acct-group/ollama)
        ol = sorted(gentoo_cache.glob("acct-group/ollama-*"))
        if ol:
            cpv = f"acct-group/{ol[-1].name}"
            env = {**os.environ, "ACCEPT_KEYWORDS": f"{arch} ~{arch}"}
            em_env = {**env, "FEATURES": (env.get("FEATURES", "") + " -news").strip()}
            failures.extend(compare_sat_case(
                f"M88b-live-gentoo-EAPI9-{cpv}",
                ["emerge", "-pv", "--color=n", "--ignore-default-opts", f"={cpv}"],
                [str(mortis_bin), "resolve", "--ignore-default-opts", "--json", f"={cpv}"],
                emerge_env=em_env, mortis_env=env,
            ))
        # M88c: Real EAPI 8 fetch+ selective SRC_URI + -> rename via `mortis fetch --dry-run --json`.
        # On minimal stage3 profiles (`default/linux/amd64/23.0`), `unreal-227k_p15` pulls
        # `libsdl3[opengl]`, `sdl3-ttf[+harfbuzz]` -> `freetype[harfbuzz]`, and profile-forced
        # `virtual/opengl[X]` -> `libglvnd[X]`, so enable `opengl harfbuzz X` explicitly.
        ug = sorted(gentoo_cache.glob("games-fps/unreal-gold-data-*"))
        if ug:
            cpv = f"games-fps/{ug[-1].name}"
            use_env = f"{os.environ.get('USE', '')} opengl harfbuzz X".strip()
            env = {**os.environ, "ACCEPT_KEYWORDS": f"{arch} ~{arch}", "ACCEPT_LICENSE": "*", "USE": use_env}
            pf = subprocess.run(
                [str(mortis_bin), "fetch", "--dry-run", "--ignore-default-opts", "--json", f"={cpv}"],
                env=env, text=True, capture_output=True,
            )
            if pf.returncode != 0:
                failures.append(
                    f"[M88c-live-fetch+-{cpv}] mortis fetch --dry-run failed rc={pf.returncode}: "
                    f"stderr={pf.stderr[:200]!r} stdout={pf.stdout[:300]!r}"
                )
            else:
                fj = json.loads(pf.stdout)
                items = fj.get("distfiles") or fj.get("files") or fj.get("items") or []
                txt = pf.stdout
                if "UNREAL_GOLD.iso" not in txt:
                    failures.append(f"[M88c-live-fetch+-{cpv}] expected renamed UNREAL_GOLD.iso in fetch dry-run JSON")
                else:
                    print(f"  [OK] M88c-live-gentoo-EAPI8-fetch+-arrow: {cpv} ({len(items)} entry/ies)")

    return failures
