#!/usr/bin/env python3
"""Extra parity suites (H1/H2 overlay builder, H3 uncached overlay SAT, H4 depclean)."""

import grp, hashlib, json, os, pwd, re, shutil, subprocess, time
from pathlib import Path

EMERGE_LINE_RE = re.compile(r"^\[(?P<kind>ebuild|binary|uninstall)[^\]]*\]\s+(?P<spec>\S+)(?P<rest>.*)$")
USE_ATTR_RE = re.compile(r'\bUSE="([^"]*)"')
DEPCLEAN_CP_RE = re.compile(r"^ ([a-zA-Z0-9+_.-]+/[a-zA-Z0-9+_.-]+)\s*$")
DEPCLEAN_SEL_RE = re.compile(r"^\s+selected:\s+(.+?)\s*$")


def run_cmd(cmd, env=None, check=False):
    p = subprocess.run(cmd, text=True, capture_output=True, env=env)
    if check and p.returncode != 0:
        raise RuntimeError(
            f"command failed (rc={p.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{p.stdout[-1500:]}\nSTDERR:\n{p.stderr[-1500:]}"
        )
    return p


def portage_nonroot_env() -> dict:
    if os.geteuid() == 0:
        return {}
    env = {"PORTAGE_INST_UID": str(os.getuid()), "PORTAGE_INST_GID": str(os.getgid())}
    for k, fn in (
        ("PORTAGE_USERNAME", lambda: pwd.getpwuid(os.getuid()).pw_name),
        ("PORTAGE_GRPNAME", lambda: grp.getgrgid(os.getgid()).gr_name),
    ):
        try:
            env[k] = fn()
        except KeyError:
            pass
    return env


def parse_emerge_pv(stdout: str):
    actions = {}
    for line in stdout.splitlines():
        if not (m := EMERGE_LINE_RE.match(line)):
            continue
        spec, _, repo = m.group("spec").partition("::")
        cpv, _, slot_part = spec.partition(":")
        en, dis = set(), set()
        if um := USE_ATTR_RE.search(m.group("rest")):
            for tok in (t.strip("()*%") for t in um.group(1).split()):
                (dis if tok.startswith("-") else en).add(tok.lstrip("+-")) if tok else None
        actions[cpv] = {
            "slot": slot_part.split("/", 1)[0] if slot_part else "0",
            "repo": repo or None,
            "enabled": en,
            "disabled": dis,
        }
    return actions


def parse_emerge_pc(stdout: str) -> set[str]:
    selected, cur_cp = set(), None
    for line in stdout.splitlines():
        if m_cp := DEPCLEAN_CP_RE.match(line):
            cur_cp = m_cp.group(1)
            continue
        if cur_cp and (m_sel := DEPCLEAN_SEL_RE.match(line)):
            val = m_sel.group(1).strip()
            if val != "none":
                for ver in val.split():
                    selected.add(f"{cur_cp}-{ver}")
            cur_cp = None
    return selected


# --- H3: Uncached Overlay Hydration SAT Parity ---


def run_uncached_overlay_sat(mortis_bin: Path, workdir: Path) -> list[str]:
    base = workdir / "sat_h3"
    ov, cfg, cfg_ov, root, tmp = base / "ov", base / "cfg", base / "cfg_ov", base / "root", base / "tmp"
    for d in (ov / "profiles", ov / "metadata", ov / "app-portage/parity-dep", ov / "app-portage/parity-demo", root / "var/db/pkg", tmp):
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(tmp, 0o1777)
    (ov / "profiles/repo_name").write_text("parity-uncached\n")
    (ov / "profiles/categories").write_text("app-portage\n")
    (ov / "metadata/layout.conf").write_text("masters = gentoo\nthin-manifests = true\n")
    (ov / "app-portage/parity-dep/parity-dep-1.0.ebuild").write_text('EAPI=8\nDESCRIPTION="dep"\nSLOT="0"\nKEYWORDS="~amd64 ~arm64"\n')
    (ov / "app-portage/parity-demo/parity-demo-0.2.0.ebuild").write_text(
        'EAPI=8\nDESCRIPTION="demo"\nSLOT="0/2"\nKEYWORDS="~amd64 ~arm64"\nRDEPEND="app-portage/parity-dep"\n'
    )
    for cdir, with_ov in ((cfg, True), (cfg_ov, False)):
        (cdir / "etc/portage/repos.conf").mkdir(parents=True, exist_ok=True)
        (cdir / "etc/portage/package.accept_keywords").mkdir(parents=True, exist_ok=True)
        os.symlink("/var/db/repos/gentoo/profiles/default/linux/amd64/23.0", cdir / "etc/portage/make.profile")
        repos = "[DEFAULT]\nmain-repo = gentoo\n\n[gentoo]\nlocation = /var/db/repos/gentoo\n"
        if with_ov:
            repos += f"\n[parity-uncached]\nlocation = {ov}\npriority = 50\n"
        (cdir / "etc/portage/repos.conf/repos.conf").write_text(repos)
        (cdir / "etc/portage/package.accept_keywords/ov").write_text(
            "app-portage/parity-demo ~amd64 ~arm64\napp-portage/parity-dep ~amd64 ~arm64\n"
        )
        (cdir / "etc/portage/make.conf").write_text(f'PORTAGE_TMPDIR="{tmp}"\nFEATURES="-getbinpkg -news"\n')

    env = {**os.environ, **portage_nonroot_env(), "PORTAGE_TMPDIR": str(tmp)}
    failures, mortis_maps = [], []
    checks = [
        ("H3-uncached-qualified", ["--config-root", str(cfg), "--root", str(root), "app-portage/parity-demo"]),
        ("H3-uncached-bare", ["--config-root", str(cfg), "--root", str(root), "parity-demo"]),
        ("H3-repo-override", ["--config-root", str(cfg_ov), "--root", str(root), "--repo-override", f"parity-uncached={ov}", "parity-demo"]),
    ]
    # Run mortis BEFORE emerge (wiping dep cache per check) so hydration is genuinely uncached.
    for label, extra in checks:
        shutil.rmtree(root / "var/cache/edb/dep", ignore_errors=True)
        pm = run_cmd([str(mortis_bin), "resolve", "--ignore-default-opts", "--json", *extra], env=env)
        if pm.returncode != 0:
            msg = f"[{label}] mortis rc={pm.returncode}: {(pm.stderr or pm.stdout)[-400:]}"
            print(f"  [FAIL] {msg}")
            failures.append(msg)
        else:
            mortis_maps.append((label, {a["cpv"]: (a["slot"], a.get("repo")) for a in json.loads(pm.stdout).get("actions", [])}))
    mp = Path("/etc/portage/make.profile")
    emerge_cmd = ["emerge", "-pv", "--color=n", "--ignore-default-opts", "--dynamic-deps=n", f"--config-root={cfg}"]
    if mp.exists() and mp.resolve().is_relative_to(Path("/var/db/repos/gentoo")):
        emerge_cmd.append(f"--root={root}")
    pe = run_cmd([*emerge_cmd, "app-portage/parity-demo"], env=env)
    if pe.returncode != 0:
        msg = f"[H3-uncached-overlay] emerge failed rc={pe.returncode}: {(pe.stderr or pe.stdout)[-400:]}"
        print(f"  [FAIL] {msg}")
        return [*failures, msg]
    e_norm = {c: (v["slot"], v["repo"]) for c, v in parse_emerge_pv(pe.stdout).items()}
    for label, m_map in mortis_maps:
        if m_map != e_norm:
            msg = f"[{label}] mismatch emerge={e_norm} mortis={m_map}"
            print(f"  [FAIL] {msg}")
            failures.append(msg)
        else:
            print(f"  [OK] {label}: {len(m_map)} uncached overlay actions exact match")
    return failures


# --- H1/H2: Lifecycle Hook & INSTALL_MASK/sfperms Overlay Builder ---


def setup_hook_overlay(overlay: Path):
    for d in (overlay / "profiles", overlay / "metadata", overlay / "app-misc/parity-hooks", overlay / "app-misc/parity-mask"):
        d.mkdir(parents=True, exist_ok=True)
    (overlay / "profiles/repo_name").write_text("parity-ov\n")
    (overlay / "profiles/categories").write_text("app-misc\n")
    (overlay / "metadata/layout.conf").write_text("masters = gentoo\nthin-manifests = true\n")
    (overlay / "app-misc/parity-hooks/parity-hooks-1.0.ebuild").write_text(
        'EAPI=8\nDESCRIPTION="H1 v1"\nSLOT="0"\nKEYWORDS="amd64 arm64"\nS="${WORKDIR}"\n'
        'src_install() { mkdir -p "${ED}/usr/bin" || die; printf "v1\\n" > "${ED}/usr/bin/parity-hooks" || die; }\n'
        'pkg_prerm() { printf "token-from-prerm-1.0" > "${T}/handoff.tok" || die; elog "h1-prerm-1.0"; }\n'
        'pkg_postrm() { cat "${T}/handoff.tok" > "${EROOT}/usr/h1-handoff.txt" || die "missing T"; ewarn "h1-postrm-nonfatal"; die "nonfatal postrm"; }\n'
    )
    (overlay / "app-misc/parity-hooks/parity-hooks-2.0.ebuild").write_text(
        'EAPI=8\nDESCRIPTION="H1 v2"\nSLOT="0"\nKEYWORDS="amd64 arm64"\nS="${WORKDIR}"\n'
        'pkg_pretend() { [[ "${REPLACING_VERSIONS}" == "1.0" ]] || die "pretend RV=${REPLACING_VERSIONS}"; }\n'
        'pkg_setup() { [[ "${REPLACING_VERSIONS}" == "1.0" ]] || die "setup RV=${REPLACING_VERSIONS}"; }\n'
        'src_install() { mkdir -p "${ED}/usr/bin" || die; printf "v2\\n" > "${ED}/usr/bin/parity-hooks" || die; }\n'
        'pkg_preinst() { [[ "${REPLACING_VERSIONS}" == "1.0" ]] || die "preinst RV=${REPLACING_VERSIONS}"; }\n'
        'pkg_postinst() { [[ "${REPLACING_VERSIONS}" == "1.0" ]] || die "postinst RV=${REPLACING_VERSIONS}"; elog "h1-postinst-2.0-ok"; ewarn "h1-postinst-2.0-warn"; }\n'
    )
    (overlay / "app-misc/parity-mask/parity-mask-1.0.ebuild").write_text(
        'EAPI=8\nDESCRIPTION="H2 mask+sfperms"\nSLOT="0"\nKEYWORDS="amd64 arm64"\nS="${WORKDIR}"\n'
        'src_install() {\n'
        '    mkdir -p "${ED}/usr/bin" "${ED}/usr/lib64" "${ED}/usr/share/doc/${PF}" || die\n'
        '    printf "bin\\n" > "${ED}/usr/bin/suid-tool" && chmod 4755 "${ED}/usr/bin/suid-tool" || die\n'
        '    printf "la\\n" > "${ED}/usr/lib64/libfoo.la" && printf "doc\\n" > "${ED}/usr/share/doc/${PF}/README" || die\n'
        '}\n'
    )


# --- Suite H4: Depclean Parity (H4a live host oracle + H4b isolated live prune) ---


def run_depclean_sat_parity(mortis_bin: Path) -> list[str]:
    print("=== Suite H4a: Live Depclean Parity (emerge -pc vs mortis prune -p --json) ===")
    emerge_env = {**os.environ, "FEATURES": f"{os.environ.get('FEATURES', '')} -news".strip()}
    failures = []
    cases = (
        ("H4a-depclean-default", []),
        ("H4a-depclean-no-dynamic-deps", ["--dynamic-deps=n"]),
        ("H4a-depclean-no-bdeps", ["--with-bdeps=n"]),
    )
    for label, flags in cases:
        t0 = time.monotonic()
        pe = run_cmd(["emerge", "-pc", "--color=n", "--ignore-default-opts", *flags], env=emerge_env)
        t_e = time.monotonic() - t0
        t1 = time.monotonic()
        pm = run_cmd([str(mortis_bin), "prune", "-p", "--ignore-default-opts", "--json", *flags], env=os.environ)
        t_m = time.monotonic() - t1
        if pe.returncode != pm.returncode:
            e_tail = (pe.stderr or pe.stdout).strip().splitlines()[-3:]
            m_tail = (pm.stderr or pm.stdout).strip().splitlines()[-3:]
            msg = f"[{label}] exit code mismatch: emerge={pe.returncode} mortis={pm.returncode} (emerge={e_tail!r}, mortis={m_tail!r})"
            print(f"  [FAIL] {msg}")
            failures.append(msg)
            continue
        if pe.returncode != 0:
            print(f"  [OK] {label}: both exited {pe.returncode} (emerge {t_e:.2f}s / mortis {t_m:.2f}s)")
            continue
        e_set = parse_emerge_pc(pe.stdout)
        m_set = {r["cpv"] for r in json.loads(pm.stdout).get("remove", [])}
        only_e, only_m = sorted(e_set - m_set), sorted(m_set - e_set)
        if only_e or only_m:
            msg = f"[{label}] removal set mismatch (only_emerge={only_e}, only_mortis={only_m})"
            print(f"  [FAIL] {msg}")
            failures.append(msg)
        else:
            sp = (t_e / t_m) if t_m > 0 else 0.0
            print(f"  [OK] {label}: {len(m_set)} removals exact match (emerge {t_e:.2f}s vs mortis {t_m:.2f}s, {sp:.1f}x)")
    return failures


def _install_synthetic_vdb(root: Path, cat: str, pf: str, *, rdepend: str = "", counter: int = 1):
    pn = pf.rsplit("-", 1)[0]
    bin_path = root / "usr/bin" / pn
    bin_path.parent.mkdir(parents=True, exist_ok=True)
    payload = f"#!/bin/sh\necho {pf}\n".encode()
    bin_path.write_bytes(payload)
    os.chmod(bin_path, 0o755)
    md5 = hashlib.md5(payload).hexdigest()
    mtime = int(bin_path.stat().st_mtime)
    vdb = root / "var/db/pkg" / cat / pf
    vdb.mkdir(parents=True, exist_ok=True)
    fields = {
        "CATEGORY": cat,
        "PF": pf,
        "SLOT": "0",
        "EAPI": "8",
        "DEFINED_PHASES": "-",
        "RDEPEND": rdepend,
        "DEPEND": "",
        "BDEPEND": "",
        "PDEPEND": "",
        "IDEPEND": "",
        "USE": "",
        "IUSE": "",
        "COUNTER": str(counter),
        "SIZE": str(len(payload)),
        "repository": "parity-prune",
        "CONTENTS": f"dir /usr\ndir /usr/bin\nobj /usr/bin/{pn} {md5} {mtime}",
        f"{pf}.ebuild": 'EAPI=8\nSLOT="0"\nKEYWORDS="amd64 arm64"',
    }
    for k, v in fields.items():
        (vdb / k).write_text(f"{v}\n" if v else "")


def run_depclean_live_transaction(mortis_bin: Path, workdir: Path) -> list[str]:
    print("=== Suite H4b: Isolated Live Prune Transaction (/tmp root) ===")
    base = workdir / "depclean_h4b"
    shutil.rmtree(base, ignore_errors=True)
    repo, cfg, root, tmp = base / "repo", base / "cfg", base / "root", base / "tmp"
    for d in (
        repo / "profiles/default",
        repo / "metadata",
        cfg / "etc/portage/repos.conf",
        root / "usr/bin",
        root / "etc/env.d",
        root / "var/db/pkg",
        root / "var/lib/portage",
        root / "var/cache/edb",
        tmp,
    ):
        d.mkdir(parents=True, exist_ok=True)
    os.chmod(base, 0o755)
    os.chmod(tmp, 0o1777)

    (repo / "profiles/repo_name").write_text("parity-prune\n")
    (repo / "profiles/categories").write_text("app-misc\n")
    (repo / "metadata/layout.conf").write_text("thin-manifests = true\n")
    (repo / "profiles/default/eapi").write_text("8\n")
    (repo / "profiles/default/make.defaults").write_text('ARCH="amd64"\nACCEPT_KEYWORDS="amd64"\n')
    (repo / "profiles/default/packages").write_text("*app-misc/base-sys\n")
    os.symlink(repo / "profiles/default", cfg / "etc/portage/make.profile")
    (cfg / "etc/portage/repos.conf/repos.conf").write_text(
        f"[DEFAULT]\nmain-repo = parity-prune\n\n[parity-prune]\nlocation = {repo}\n"
    )
    (cfg / "etc/portage/make.conf").write_text(
        f'PORTAGE_TMPDIR="{tmp}"\nACCEPT_KEYWORDS="amd64 ~amd64 arm64 ~arm64"\n'
        'FEATURES="-sandbox -usersandbox -userpriv -fakeroot -ipc-sandbox -network-sandbox -pid-sandbox -mount-sandbox -news"\n'
    )
    world_file = root / "var/lib/portage/world"
    world_file.write_text("app-misc/world-app\napp-misc/deselect-demo\n")

    _install_synthetic_vdb(root, "app-misc", "base-sys-1.0", counter=1)
    _install_synthetic_vdb(root, "app-misc", "shared-lib-1.0", counter=2)
    _install_synthetic_vdb(root, "app-misc", "world-app-1.0", rdepend="app-misc/shared-lib", counter=3)
    _install_synthetic_vdb(root, "app-misc", "orphan-pkg-1.0", counter=4)
    _install_synthetic_vdb(root, "app-misc", "deselect-demo-1.0", counter=5)

    env = {
        **os.environ,
        **portage_nonroot_env(),
        "PORTAGE_CONFIGROOT": str(cfg),
        "ROOT": str(root),
        "PORTAGE_TMPDIR": str(tmp),
    }
    base_args = [str(mortis_bin), "prune", "--ignore-default-opts", "--config-root", str(cfg), "--root", str(root)]
    vdb_of = lambda pf: root / "var/db/pkg/app-misc" / pf
    bin_of = lambda pn: root / "usr/bin" / pn
    world_atoms = lambda: [ln.strip() for ln in world_file.read_text().splitlines() if ln.strip()]

    # 0. Unsafe -C refusal must exit 2 and leave root untouched.
    p0 = run_cmd([str(mortis_bin), "-C", "--config-root", str(cfg), "--root", str(root), "shared-lib"], env=env)
    if p0.returncode != 2 or not vdb_of("shared-lib-1.0").is_dir():
        msg = f"[H4b-0] expected -C refusal rc=2, got rc={p0.returncode} stderr={p0.stderr.strip()!r}"
        print(f"  [FAIL] {msg}")
        return [msg]

    # 1. Targeted prune of required dependency must refuse (exit 1) with reverse-dep reason.
    p1 = run_cmd([*base_args, "shared-lib"], env=env)
    if p1.returncode != 1 or "pulled in by" not in p1.stdout or "world-app" not in p1.stdout or not vdb_of("shared-lib-1.0").is_dir():
        msg = f"[H4b-1] expected protected refusal for shared-lib: rc={p1.returncode} out={p1.stdout!r} err={p1.stderr!r}"
        print(f"  [FAIL] {msg}")
        return [msg]

    # 1b. Standalone `mortis -p --deselect` is read-only; live `mortis --deselect` edits @world without unmerging.
    ds_base = [str(mortis_bin), "--deselect", "--ignore-default-opts", "--config-root", str(cfg), "--root", str(root)]
    pd_p = run_cmd([*ds_base, "-p", "deselect-demo"], env=env)
    if (
        pd_p.returncode != 0
        or "Would deselect" not in pd_p.stdout
        or "app-misc/deselect-demo" not in world_atoms()
        or not vdb_of("deselect-demo-1.0").is_dir()
    ):
        msg = f"[H4b-1b-pretend] expected read-only deselect preview: rc={pd_p.returncode} out={pd_p.stdout!r} err={pd_p.stderr!r}"
        print(f"  [FAIL] {msg}")
        return [msg]
    pd_l = run_cmd([*ds_base, "deselect-demo"], env=env)
    if (
        pd_l.returncode != 0
        or "app-misc/deselect-demo" in world_atoms()
        or "app-misc/world-app" not in world_atoms()
        or not vdb_of("deselect-demo-1.0").is_dir()
        or not bin_of("deselect-demo").is_file()
    ):
        msg = f"[H4b-1b-live] standalone --deselect mismatch: rc={pd_l.returncode} world={world_atoms()!r} err={pd_l.stderr!r}"
        print(f"  [FAIL] {msg}")
        return [msg]

    # 2. Full prune removes orphan-pkg AND newly deselected deselect-demo, keeping world-app, shared-lib, and base-sys.
    p2 = run_cmd(base_args, env=env)
    if (
        p2.returncode != 0
        or vdb_of("orphan-pkg-1.0").exists()
        or bin_of("orphan-pkg").exists()
        or vdb_of("deselect-demo-1.0").exists()
        or bin_of("deselect-demo").exists()
        or not vdb_of("world-app-1.0").is_dir()
        or not vdb_of("shared-lib-1.0").is_dir()
        or not vdb_of("base-sys-1.0").is_dir()
    ):
        msg = f"[H4b-2] full prune mismatch: rc={p2.returncode} out={p2.stdout[-400:]!r} err={p2.stderr[-400:]!r}"
        print(f"  [FAIL] {msg}")
        return [msg]

    # 3. Targeted prune of world-app removes it AND deselects it from @world.
    p3 = run_cmd([*base_args, "world-app"], env=env)
    world_after = world_atoms()
    if (
        p3.returncode != 0
        or vdb_of("world-app-1.0").exists()
        or bin_of("world-app").exists()
        or "app-misc/world-app" in world_after
        or not vdb_of("shared-lib-1.0").is_dir()
    ):
        msg = f"[H4b-3] world-app prune/deselect mismatch: rc={p3.returncode} world={world_after!r} err={p3.stderr[-400:]!r}"
        print(f"  [FAIL] {msg}")
        return [msg]

    # 4. Subsequent full prune now cascades to remove newly orphaned shared-lib, keeping @system base-sys.
    p4 = run_cmd(base_args, env=env)
    if (
        p4.returncode != 0
        or vdb_of("shared-lib-1.0").exists()
        or bin_of("shared-lib").exists()
        or not vdb_of("base-sys-1.0").is_dir()
        or not bin_of("base-sys").is_file()
    ):
        msg = f"[H4b-4] cascade prune mismatch: rc={p4.returncode} out={p4.stdout[-400:]!r} err={p4.stderr[-400:]!r}"
        print(f"  [FAIL] {msg}")
        return [msg]

    print("  [OK] H4b-depclean-live: -C refused, shared-lib protected, standalone --deselect verified, orphan+deselected pruned, world-app deselected, shared-lib cascade-pruned")
    return []
