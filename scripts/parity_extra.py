#!/usr/bin/env python3
"""Extra parity suites (H1/H2 overlay builder, H3 uncached overlay SAT, H4 depclean, H5 mtimedb resume) & unroot helpers."""

import concurrent.futures, grp, hashlib, io, json, os, pwd, re, shutil, subprocess, sys, tarfile, tempfile, threading, time
from pathlib import Path

import parity_non_goals

_STDOUT_LOCK = threading.Lock()
_STDOUT_DEPTH = 0
_STDOUT_ORIG = None
_STDOUT_TLS = threading.local()


class _ThreadLocalStdout:
    """Thread-local stdout proxy so parallel workers buffer output without interleaving."""

    def __init__(self, orig):
        self._orig = orig

    def write(self, s):
        buf = getattr(_STDOUT_TLS, "buf", None)
        if buf is not None:
            return buf.write(s)
        return self._orig.write(s)

    def flush(self):
        buf = getattr(_STDOUT_TLS, "buf", None)
        if buf is not None:
            return buf.flush()
        return self._orig.flush()

    def isatty(self):
        if getattr(_STDOUT_TLS, "buf", None) is not None:
            return False
        return self._orig.isatty()

    def __getattr__(self, name):
        return getattr(self._orig, name)


def run_parallel_buffered(tasks, jobs: int):
    """Execute callables across up to `jobs` threads, flushing stdout in deterministic order."""
    tasks = list(tasks)
    if jobs <= 1 or len(tasks) <= 1:
        return [t() for t in tasks]

    global _STDOUT_DEPTH, _STDOUT_ORIG
    with _STDOUT_LOCK:
        if _STDOUT_DEPTH == 0:
            _STDOUT_ORIG = sys.stdout
            sys.stdout = _ThreadLocalStdout(_STDOUT_ORIG)
        _STDOUT_DEPTH += 1

    def _wrapped(fn):
        prev = getattr(_STDOUT_TLS, "buf", None)
        buf = io.StringIO()
        _STDOUT_TLS.buf = buf
        try:
            return True, fn(), buf.getvalue()
        except BaseException as exc:
            return False, exc, buf.getvalue()
        finally:
            _STDOUT_TLS.buf = prev

    results = []
    first_exc = None
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(jobs, len(tasks))) as ex:
            futs = [ex.submit(_wrapped, t) for t in tasks]
            for fut in futs:
                ok, val, text = fut.result()
                if text:
                    sys.stdout.write(text)
                    sys.stdout.flush()
                if ok:
                    results.append(val)
                elif first_exc is None:
                    first_exc = val
    finally:
        with _STDOUT_LOCK:
            _STDOUT_DEPTH -= 1
            if _STDOUT_DEPTH == 0 and _STDOUT_ORIG is not None:
                sys.stdout = _STDOUT_ORIG
                _STDOUT_ORIG = None
    if first_exc is not None:
        raise first_exc
    return results

UNROOT_PERSIST_ENV = (
    "TERM,LANG,LC_ALL,NO_COLOR,CLICOLOR,"
    "http_proxy,https_proxy,HTTP_PROXY,HTTPS_PROXY,no_proxy,NO_PROXY,all_proxy,ALL_PROXY,"
    "SSL_CERT_FILE,SSL_CERT_DIR,REQUESTS_CA_BUNDLE"
)

EMERGE_LINE_RE = re.compile(
    r"^\[(?P<kind>ebuild|binary|uninstall)(?P<flags>[^\]]*)\]\s+(?P<spec>\S+)(?P<rest>.*)$"
)
USE_EXPAND_ATTR_RE = re.compile(r'\b([A-Z0-9_]+)="([^"]*)"')
_PMS_CPV_RE = re.compile(
    r"^[A-Za-z0-9+_.-]+/[A-Za-z0-9+_][A-Za-z0-9+_.-]*-\d+(?:\.\d+)*[a-z]?(?:_(?:alpha|beta|pre|rc|p)\d*)*(?:-r\d+)?$"
)
_TRAILING_BUILD_ID_RE = re.compile(r"^(.+)-(\d+)$")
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


def _split_binary_build_id(cpv: str) -> tuple[str, str | None]:
    """Split Portage's binpkg-multi-instance trailing -<BUILD_ID> suffix."""
    if (m := _TRAILING_BUILD_ID_RE.match(cpv)) and _PMS_CPV_RE.match(m.group(1)):
        return m.group(1), m.group(2)
    return cpv, None


def parse_emerge_pv(stdout: str):
    actions = {}
    for line in stdout.splitlines():
        if not (m := EMERGE_LINE_RE.match(line)):
            continue
        kind = m.group("kind")
        flags = "".join(m.group("flags").split())
        spec, _, repo = m.group("spec").partition("::")
        cpv, _, slot_part = spec.partition(":")
        build_id = None
        if kind == "binary":
            cpv, build_id = _split_binary_build_id(cpv)
        en, dis, printed_vars = set(), set(), set()
        for am in USE_EXPAND_ATTR_RE.finditer(m.group("rest")):
            var, raw_vals = am.group(1), am.group(2)
            printed_vars.add(var)
            prefix = "" if var == "USE" else f"{var.lower()}_"
            for raw_tok in raw_vals.split():
                tok = raw_tok.strip("()*%")
                if not tok:
                    continue
                is_dis = tok.startswith("-")
                flag = tok.lstrip("+-")
                if not flag:
                    continue
                (dis if is_dis else en).add(f"{prefix}{flag}")
        actions[cpv] = {
            "kind": kind,
            "flags": flags,
            "cpn": parity_non_goals.cpv_to_cpn(cpv),
            "build_id": build_id,
            "slot": parity_non_goals.canonical_slot(slot_part),
            "repo": repo or None,
            "enabled": en,
            "disabled": dis,
            "printed_vars": printed_vars,
        }
    return actions


def parse_mortis_resolve(stdout: str):
    doc = json.loads(stdout)
    hidden_vars = {v.upper() for v in doc.get("use_expand_hidden", []) if v}
    actions = {}
    for a in doc.get("actions", []):
        raw_kind = a.get("kind", "ebuild")
        kind = "binary" if raw_kind == "binpkg" else raw_kind
        actions[a["cpv"]] = {
            "kind": kind,
            "slot": parity_non_goals.canonical_slot(a["slot"], a.get("subslot")),
            "repo": a.get("repo"),
            "enabled": {u["name"] for u in a.get("use_flags", []) if u.get("enabled")},
            "disabled": {u["name"] for u in a.get("use_flags", []) if not u.get("enabled")},
            "hidden_vars": hidden_vars,
        }
    return actions


def diff_common_sat_actions(e_map: dict, m_map: dict, *, check_repo: bool = False) -> list[str]:
    diffs = []
    for cpv in sorted(set(e_map) & set(m_map)):
        ea, ma = e_map[cpv], m_map[cpv]
        if ea["kind"] != ma["kind"]:
            diffs.append(f"{cpv} kind emerge={ea['kind']} mortis={ma['kind']}")
        if ea["slot"] != ma["slot"]:
            diffs.append(f"{cpv} slot emerge={ea['slot']} mortis={ma['slot']}")
        if check_repo and ea["repo"] != ma["repo"]:
            diffs.append(f"{cpv} repo emerge={ea['repo']} mortis={ma['repo']}")
        hidden_vars = ma.get("hidden_vars", set())
        printed_vars = ea.get("printed_vars", set())
        omitted_pfxs = tuple(f"{v.lower()}_" for v in (hidden_vars - printed_vars))
        m_en = {f for f in ma["enabled"] if not f.startswith(omitted_pfxs)} if omitted_pfxs else ma["enabled"]
        m_dis = {f for f in ma["disabled"] if not f.startswith(omitted_pfxs)} if omitted_pfxs else ma["disabled"]
        if ea["enabled"] != m_en or ea["disabled"] != m_dis:
            e_only_en = sorted(ea["enabled"] - m_en)
            m_only_en = sorted(m_en - ea["enabled"])
            e_only_dis = sorted(ea["disabled"] - m_dis)
            m_only_dis = sorted(m_dis - ea["disabled"])
            diffs.append(
                f"{cpv} USE mismatch ("
                f"emerge_only_en={e_only_en}, mortis_only_en={m_only_en}, "
                f"emerge_only_dis={e_only_dis}, mortis_only_dis={m_only_dis})"
            )
    return diffs


def verify_mortis_unsat_json(name: str, pm: subprocess.CompletedProcess) -> str | None:
    """When both emerge and mortis exit 1 on a JSON resolve case, verify mortis
    emitted a structured UNSAT report (`status == 'unsat'`) rather than an error."""
    try:
        doc = json.loads(pm.stdout)
    except ValueError as exc:
        m_tail = (pm.stderr or pm.stdout).strip().splitlines()[-4:]
        return f"[{name}] mortis rc=1 did not emit valid JSON ({exc}; output={m_tail!r})"
    if not isinstance(doc, dict) or doc.get("status") != "unsat":
        got = doc.get("status") if isinstance(doc, dict) else type(doc).__name__
        m_tail = (pm.stderr or pm.stdout).strip().splitlines()[-4:]
        return f"[{name}] mortis rc=1 expected JSON status='unsat', got {got!r} (output={m_tail!r})"
    return None


def compare_sat_case(
    name: str,
    emerge_cmd: list[str],
    mortis_cmd: list[str],
    *,
    emerge_env: dict,
    mortis_env: dict,
    skip_uncached_fn=None,
    check_repo: bool = False,
    vdb_entries=None,
    dep_lookup=None,
    set_lookup=None,
    implicit_use: frozenset[str] | set[str] | None = None,
) -> list[str]:
    """Run emerge and mortis symmetrically and compare (cpv, kind, slot, USE[, repo])."""
    t0 = time.monotonic()
    pe = run_cmd(emerge_cmd, env=emerge_env)
    t_e = time.monotonic() - t0
    t1 = time.monotonic()
    pm = run_cmd(mortis_cmd, env=mortis_env)
    t_m = time.monotonic() - t1

    if pe.returncode != pm.returncode:
        e_tail = (pe.stderr or pe.stdout).strip().splitlines()[-4:]
        m_tail = (pm.stderr or pm.stdout).strip().splitlines()[-4:]
        msg = f"[{name}] exit code mismatch: emerge={pe.returncode} mortis={pm.returncode} (emerge={e_tail!r}, mortis={m_tail!r})"
        print(f"  [FAIL] {msg}")
        return [msg]
    if pe.returncode != 0:
        if pe.returncode == 1 and pm.returncode == 1:
            if (err := verify_mortis_unsat_json(name, pm)) is not None:
                print(f"  [FAIL] {err}")
                return [err]
        print(f"  [OK] {name}: both exited {pe.returncode} (emerge {t_e:.2f}s / mortis {t_m:.2f}s)")
        return []

    e_map = parse_emerge_pv(pe.stdout)
    m_map = parse_mortis_resolve(pm.stdout)
    only_e, only_m, skipped = sorted(set(e_map) - set(m_map)), sorted(set(m_map) - set(e_map)), []
    if skip_uncached_fn is not None:
        skipped = [f"{c}::{e_map[c]['repo']}" for c in only_e if skip_uncached_fn(c, e_map[c]["repo"])]
        only_e = [c for c in only_e if not skip_uncached_fn(c, e_map[c]["repo"])]

    waived_by_rule: dict[str, list[str]] = {}
    if only_e:
        only_e, waived_by_rule = parity_non_goals.classify_sat_non_goals(
            only_e,
            e_map,
            m_map,
            emerge_cmd,
            emerge_env=emerge_env,
            vdb_entries=vdb_entries,
            dep_lookup=dep_lookup,
            set_lookup=set_lookup,
            implicit_use=implicit_use,
        )

    diffs = (
        ([f"only_emerge={only_e}"] if only_e else [])
        + ([f"only_mortis={only_m}"] if only_m else [])
        + diff_common_sat_actions(e_map, m_map, check_repo=check_repo)
    )

    notes: list[str] = []
    if skipped:
        notes.append(f"skipped uncached overlay: {', '.join(skipped)}")
    for rule_id, cpvs in waived_by_rule.items():
        notes.append(f"known non-goal {parity_non_goals.NON_GOAL_DOC_REF} [{rule_id}]: {', '.join(cpvs)}")
    note = f" ({'; '.join(notes)})" if notes else ""
    if diffs:
        print(f"  [FAIL] {name}: {'; '.join(diffs)}{note}")
        return [f"[{name}] {'; '.join(diffs)}"]
    n_bin = sum(1 for a in m_map.values() if a["kind"] == "binary")
    n_un = sum(1 for a in m_map.values() if a["kind"] == "uninstall")
    extra = (
        f" [{n_bin} binary]" if n_bin else ""
    ) + (f" [{n_un} uninstall]" if n_un else "")
    sp = (t_e / t_m) if t_m > 0 else 0.0
    match_lbl = "match" if waived_by_rule else "exact match"
    print(f"  [OK] {name}: {len(m_map)} actions{extra} {match_lbl} (emerge {t_e:.2f}s vs mortis {t_m:.2f}s, {sp:.1f}x){note}")
    return []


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
        pm = run_cmd([str(mortis_bin), "resolve", "--ignore-default-opts", "--dynamic-deps=n", "--json", *extra], env=env)
        if pm.returncode != 0:
            msg = f"[{label}] mortis rc={pm.returncode}: {(pm.stderr or pm.stdout)[-400:]}"
            print(f"  [FAIL] {msg}")
            failures.append(msg)
        else:
            mortis_maps.append((label, {c: (v["kind"], v["slot"], v["repo"]) for c, v in parse_mortis_resolve(pm.stdout).items()}))
    mp = Path("/etc/portage/make.profile")
    emerge_cmd = ["emerge", "-pv", "--color=n", "--ignore-default-opts", "--dynamic-deps=n", f"--config-root={cfg}"]
    if mp.exists() and mp.resolve().is_relative_to(Path("/var/db/repos/gentoo")):
        emerge_cmd.append(f"--root={root}")
    pe = run_cmd([*emerge_cmd, "app-portage/parity-demo"], env=env)
    if pe.returncode != 0:
        msg = f"[H3-uncached-overlay] emerge failed rc={pe.returncode}: {(pe.stderr or pe.stdout)[-400:]}"
        print(f"  [FAIL] {msg}")
        return [*failures, msg]
    e_norm = {c: (v["kind"], v["slot"], v["repo"]) for c, v in parse_emerge_pv(pe.stdout).items()}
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


def run_depclean_sat_parity(mortis_bin: Path, jobs: int = 1) -> list[str]:
    print("=== Suite H4a: Live Depclean Parity (emerge -pc vs mortis prune -p --json) ===")
    emerge_env = {**os.environ, "FEATURES": f"{os.environ.get('FEATURES', '')} -news".strip()}
    cases = (
        ("H4a-depclean-default", []),
        ("H4a-depclean-no-dynamic-deps", ["--dynamic-deps=n"]),
        ("H4a-depclean-no-bdeps", ["--with-bdeps=n"]),
    )

    def _run_one(label: str, flags: list[str]) -> list[str]:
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
            return [msg]
        if pe.returncode != 0:
            print(f"  [OK] {label}: both exited {pe.returncode} (emerge {t_e:.2f}s / mortis {t_m:.2f}s)")
            return []
        e_set = parse_emerge_pc(pe.stdout)
        m_set = {r["cpv"] for r in json.loads(pm.stdout).get("remove", [])}
        only_e, only_m = sorted(e_set - m_set), sorted(m_set - e_set)
        if only_e or only_m:
            msg = f"[{label}] removal set mismatch (only_emerge={only_e}, only_mortis={only_m})"
            print(f"  [FAIL] {msg}")
            return [msg]
        sp = (t_e / t_m) if t_m > 0 else 0.0
        print(f"  [OK] {label}: {len(m_set)} removals exact match (emerge {t_e:.2f}s vs mortis {t_m:.2f}s, {sp:.1f}x)")
        return []

    failures: list[str] = []
    for res in run_parallel_buffered([lambda l=label, f=flags: _run_one(l, f) for label, flags in cases], jobs):
        failures.extend(res)
    return failures


def write_synthetic_vdb(
    root: Path,
    cat: str,
    pf: str,
    *,
    slot: str = "0",
    rdepend: str = "",
    depend: str = "",
    bdepend: str = "",
    pdepend: str = "",
    idepend: str = "",
    use: str = "",
    iuse: str = "",
    repo: str = "parity-prune",
    counter: int = 1,
    build_time: int | None = None,
    keywords: str = "amd64 arm64",
    with_bin: bool = True,
):
    pn = re.match(r"^(.*?)-\d", pf).group(1)
    contents = ""
    size = 0
    if with_bin:
        bin_path = root / "usr/bin" / pn
        bin_path.parent.mkdir(parents=True, exist_ok=True)
        payload = f"#!/bin/sh\necho {pf}\n".encode()
        bin_path.write_bytes(payload)
        os.chmod(bin_path, 0o755)
        md5 = hashlib.md5(payload).hexdigest()
        mtime = int(bin_path.stat().st_mtime)
        size = len(payload)
        contents = f"dir /usr\ndir /usr/bin\nobj /usr/bin/{pn} {md5} {mtime}"
    vdb = root / "var/db/pkg" / cat / pf
    vdb.mkdir(parents=True, exist_ok=True)
    fields = {
        "CATEGORY": cat,
        "PF": pf,
        "SLOT": slot,
        "EAPI": "8",
        "KEYWORDS": keywords,
        "DEFINED_PHASES": "-",
        "RDEPEND": rdepend,
        "DEPEND": depend,
        "BDEPEND": bdepend,
        "PDEPEND": pdepend,
        "IDEPEND": idepend,
        "USE": use,
        "IUSE": iuse,
        "COUNTER": str(counter),
        "SIZE": str(size),
        "repository": repo,
        "CONTENTS": contents,
        f"{pf}.ebuild": f'EAPI=8\nSLOT="{slot}"\nKEYWORDS="amd64 arm64"',
    }
    if build_time is not None:
        fields["BUILD_TIME"] = str(build_time)
    for k, v in fields.items():
        (vdb / k).write_text(f"{v}\n" if v else "")


_install_synthetic_vdb = write_synthetic_vdb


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


# --- Suite H5: Bidirectional Portage 3.0.83 mtimedb --resume / --skipfirst Parity ---


def _tar_bytes_simple(entries) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for kind, name, mode, data in entries:
            ti = tarfile.TarInfo(name)
            ti.mtime, ti.mode = 1_700_000_000, mode
            if kind == "dir":
                ti.type = tarfile.DIRTYPE
                tf.addfile(ti)
            else:
                ti.type, ti.size = tarfile.REGTYPE, len(data)
                tf.addfile(ti, io.BytesIO(data))
    return buf.getvalue()


def _write_resume_pkg(repo: Path, pkgdir: Path, cat: str, pf: str, rdepend: str = "", *, corrupt: bool = False) -> dict:
    pn = re.match(r"^(.*?)-\d", pf).group(1)
    ebuild_txt = f'EAPI=8\nDESCRIPTION="resume parity {pf}"\nSLOT="0"\nKEYWORDS="amd64 arm64"\nRDEPEND="{rdepend}"\n'
    (repo / cat / pn).mkdir(parents=True, exist_ok=True)
    (repo / cat / pn / f"{pf}.ebuild").write_text(ebuild_txt)
    cache_dir = repo / "metadata/md5-cache" / cat
    cache_dir.mkdir(parents=True, exist_ok=True)
    eb_md5 = hashlib.md5(ebuild_txt.encode()).hexdigest()
    cache_lines = [
        "DEFINED_PHASES=-", "EAPI=8", "KEYWORDS=amd64 arm64", "LICENSE=MIT", "SLOT=0", f"_md5_={eb_md5}",
    ]
    if rdepend:
        cache_lines.append(f"RDEPEND={rdepend}")
    (cache_dir / pf).write_text("\n".join(cache_lines) + "\n")

    rel = Path(cat) / pn / f"{pf}-1.gpkg.tar"
    dest = pkgdir / rel
    dest.parent.mkdir(parents=True, exist_ok=True)
    if corrupt:
        dest.write_bytes(b"corrupt-gpkg-payload")
    else:
        payload = f"#!/bin/sh\necho {pf}\n".encode()
        img_tar = _tar_bytes_simple([
            ("dir", "image", 0o755, b""), ("dir", "image/usr", 0o755, b""),
            ("dir", "image/usr/bin", 0o755, b""), ("file", f"image/usr/bin/{pn}", 0o755, payload),
        ])
        meta_entries = [("dir", "metadata", 0o755, b"")] + [
            ("file", f"metadata/{k}", 0o644, f"{v}\n".encode())
            for k, v in (
                ("CATEGORY", cat), ("PF", pf), ("SLOT", "0"), ("EAPI", "8"),
                ("KEYWORDS", "amd64 arm64"), ("LICENSE", "MIT"), ("DEFINED_PHASES", "-"),
                ("BUILD_ID", "1"), ("BUILD_TIME", "1700000000"), ("CHOST", "x86_64-pc-linux-gnu"),
                ("SIZE", str(len(payload))), ("repository", "parity-resume"), ("RDEPEND", rdepend),
            )
        ] + [("file", f"metadata/{pf}.ebuild", 0o644, ebuild_txt.encode())]
        meta_tar = _tar_bytes_simple(meta_entries)
        members = [("gpkg-1", b""), ("metadata.tar", meta_tar), ("image.tar", img_tar)]
        manifest = "".join(
            f"DATA {n} {len(p)} BLAKE2B {hashlib.blake2b(p).hexdigest()} SHA512 {hashlib.sha512(p).hexdigest()}\n"
            for n, p in members
        ).encode()
        prefix = f"{pf}-1"
        dest.write_bytes(_tar_bytes_simple(
            [("file", f"{prefix}/{n}", 0o644, p) for n, p in [*members, ("Manifest", manifest)]]
        ))

    raw = dest.read_bytes()
    st = dest.stat()
    meta = {
        "CPV": f"{cat}/{pf}", "BUILD_ID": "1", "BUILD_TIME": "1700000000", "EAPI": "8",
        "KEYWORDS": "amd64 arm64", "LICENSE": "MIT", "SLOT": "0", "CHOST": "x86_64-pc-linux-gnu",
        "REPO": "parity-resume", "DEFINED_PHASES": "-", "USE": "", "IUSE": "",
        "PATH": rel.as_posix(), "SIZE": str(len(raw)),
        "MD5": hashlib.md5(raw).hexdigest(), "SHA1": hashlib.sha1(raw).hexdigest(),
        "MTIME": str(int(st.st_mtime)),
    }
    if rdepend:
        meta["RDEPEND"] = rdepend
    return meta


def _flush_resume_packages(pkgdir: Path, metas: list[dict]):
    blocks = ["\n".join(f"{k}: {v}" for k, v in m.items()) for m in metas]
    (pkgdir / "Packages").write_text(
        f"VERSION: 0\nTIMESTAMP: 1700000000\nPACKAGES: {len(blocks)}\n\n" + "\n\n".join(blocks) + "\n"
    )


def run_mtimedb_resume_parity(mortis_bin: Path, workdir: Path, repo_locs: dict[str, Path]) -> list[str]:
    print("=== Suite H5: Bidirectional Portage 3.0.83 mtimedb --resume / --skipfirst Parity ===")
    base = workdir / "resume_h5"
    shutil.rmtree(base, ignore_errors=True)
    repo, pkgdir, cfg, root1, root2, tmp = (
        base / "repo", base / "pkgdir", base / "cfg", base / "root1", base / "root2", base / "tmp",
    )
    for d in (repo / "profiles", repo / "metadata", pkgdir, cfg / "etc/portage/repos.conf", tmp):
        d.mkdir(parents=True, exist_ok=True)
    for r in (root1, root2):
        for sub in ("usr/bin", "etc/env.d", "var/db/pkg", "var/lib/portage", "var/cache/edb"):
            (r / sub).mkdir(parents=True, exist_ok=True)
    os.chmod(tmp, 0o1777)

    (repo / "profiles/repo_name").write_text("parity-resume\n")
    (repo / "profiles/categories").write_text("app-misc\ndev-libs\n")
    (repo / "metadata/layout.conf").write_text("masters = gentoo\nthin-manifests = true\n")

    profile_target = Path("/var/db/repos/gentoo/profiles/default/linux/amd64/23.0")
    if not profile_target.is_dir():
        return [f"[H5] missing Gentoo profile at {profile_target}"]
    os.symlink(profile_target, cfg / "etc/portage/make.profile")
    extra_repos = "".join(
        f"\n[{rname}]\nlocation = {rloc}\npriority = -9999\nauto-sync = no\n"
        for rname, rloc in host_profile_repos(repo_locs)
        if rname not in ("gentoo", "parity-resume")
    )
    (cfg / "etc/portage/repos.conf/repos.conf").write_text(
        f"[DEFAULT]\nmain-repo = gentoo\n\n[gentoo]\nlocation = /var/db/repos/gentoo\n\n"
        f"[parity-resume]\nlocation = {repo}\npriority = 50\n{extra_repos}"
    )
    (cfg / "etc/portage/make.conf").write_text(
        f'PKGDIR="{pkgdir}"\nPORTAGE_TMPDIR="{tmp}"\n'
        'ACCEPT_KEYWORDS="amd64 ~amd64 arm64 ~arm64"\nACCEPT_LICENSE="*"\n'
        'FEATURES="pkgdir-index-trusted -sandbox -usersandbox -userpriv -fakeroot '
        '-ipc-sandbox -network-sandbox -pid-sandbox -mount-sandbox '
        '-binpkg-request-signature binpkg-ignore-signature -news"\n'
    )

    m_fail = _write_resume_pkg(repo, pkgdir, "dev-libs", "res-fail-1.0", corrupt=True)
    m_dep = _write_resume_pkg(repo, pkgdir, "app-misc", "res-dep-1.0", rdepend="dev-libs/res-fail")
    m_indep = _write_resume_pkg(repo, pkgdir, "app-misc", "res-indep-1.0")
    m_extra = _write_resume_pkg(repo, pkgdir, "app-misc", "res-extra-1.0")
    _flush_resume_packages(pkgdir, [m_fail, m_dep, m_indep, m_extra])

    env_base = {**os.environ, **portage_nonroot_env(), "PORTAGE_TMPDIR": str(tmp)}
    env1 = {**env_base, "PORTAGE_CONFIGROOT": str(cfg), "ROOT": str(root1)}
    env2 = {**env_base, "PORTAGE_CONFIGROOT": str(cfg), "ROOT": str(root2)}

    # Direction 1: mortis writes real mtimedb (with --keep-going live mark_merged +
    # failed-first promotion), then real Portage `emerge --resume -p` reads it!
    p_fail = run_cmd(
        [
            str(mortis_bin), "weave", "-K", "--keep-going", "--binpkg-respect-use=n",
            "--ignore-default-opts", "--config-root", str(cfg), "--root", str(root1),
            "app-misc/res-dep", "app-misc/res-indep",
        ],
        env=env1,
    )
    if p_fail.returncode != 1 or not (root1 / "var/db/pkg/app-misc/res-indep-1.0").is_dir():
        msg = f"[H5-1-mortis-write] unexpected rc={p_fail.returncode}: {(p_fail.stderr or p_fail.stdout)[-400:]}"
        print(f"  [FAIL] {msg}")
        return [msg]

    # Repair res-fail-1.0 so Portage can resolve the remaining resume entries cleanly.
    m_fail_ok = _write_resume_pkg(repo, pkgdir, "dev-libs", "res-fail-1.0", corrupt=False)
    _flush_resume_packages(pkgdir, [m_fail_ok, m_dep, m_indep, m_extra])

    pe1 = run_cmd(
        ["emerge", "--resume", "-p", "--color=n", "--ignore-default-opts", "--config-root", str(cfg), "--root", str(root1)],
        env=env1,
    )
    if pe1.returncode != 0:
        msg = f"[H5-1-emerge-read] emerge --resume -p failed rc={pe1.returncode}: {(pe1.stderr or pe1.stdout)[-400:]}"
        print(f"  [FAIL] {msg}")
        return [msg]
    e1_map = parse_emerge_pv(pe1.stdout)
    pm1 = run_cmd(
        [str(mortis_bin), "--resume", "-p", "--json", "--ignore-default-opts", "--config-root", str(cfg), "--root", str(root1)],
        env=env1,
    )
    if pm1.returncode != 0:
        msg = f"[H5-1-mortis-preview] mortis --resume -p failed rc={pm1.returncode}: {(pm1.stderr or pm1.stdout)[-400:]}"
        print(f"  [FAIL] {msg}")
        return [msg]
    m1_map = parse_mortis_resolve(pm1.stdout)
    want1 = {"dev-libs/res-fail-1.0", "app-misc/res-dep-1.0"}
    if set(e1_map) != want1 or set(m1_map) != want1 or any(v["kind"] != "binary" for v in e1_map.values()):
        msg = f"[H5-1-parity] mismatch emerge={sorted(e1_map)} mortis={sorted(m1_map)} want={sorted(want1)}"
        print(f"  [FAIL] {msg}")
        return [msg]
    print("  [OK] H5-1 (mortis -> emerge --resume -p): exact 2-pkg binary resume match")

    # Direction 2: real Portage MtimeDB writes mtimedb -> mortis --resume -p/--skipfirst
    # matches emerge 1:1 AND live mortis --resume completes + preserves Portage metadata!
    from portage.util.mtimedb import MtimeDB

    eroot2 = str(root2).rstrip("/") + "/"
    mdb_path = root2 / "var/cache/edb/mtimedb"
    mdb = MtimeDB(str(mdb_path))
    mdb["info"] = {"/usr/share/info": 1700000333}
    mdb["ldpath"] = {"/usr/lib64": 1700000111}
    mdb["updates"] = {"/var/db/repos/gentoo/profiles/updates/1Q-2026": 1700000222}
    mdb["resume"] = {
        "favorites": ["app-misc/res-dep", "app-misc/res-extra"],
        "mergelist": [
            ["binary", eroot2, "dev-libs/res-fail-1.0", "merge"],
            ["binary", eroot2, "app-misc/res-dep-1.0", "merge"],
            ["binary", eroot2, "app-misc/res-extra-1.0", "merge"],
        ],
        "myopts": {"--usepkgonly": True, "--binpkg-respect-use": "n", "--keep-going": True},
    }
    mdb.commit()

    for label, extra_flags, want in (
        ("H5-2a-portage-resume", [], {"dev-libs/res-fail-1.0", "app-misc/res-dep-1.0", "app-misc/res-extra-1.0"}),
        ("H5-2b-portage-skipfirst", ["--skipfirst"], {"app-misc/res-extra-1.0"}),
    ):
        pe = run_cmd(
            ["emerge", "--resume", "-p", "--color=n", "--ignore-default-opts", "--config-root", str(cfg), "--root", str(root2), *extra_flags],
            env=env2,
        )
        pm = run_cmd(
            [str(mortis_bin), "--resume", "-p", "--json", "--ignore-default-opts", "--config-root", str(cfg), "--root", str(root2), *extra_flags],
            env=env2,
        )
        if pe.returncode != 0 or pm.returncode != 0:
            msg = f"[{label}] rc emerge={pe.returncode} mortis={pm.returncode} e={pe.stderr[-250:]!r} m={pm.stderr[-250:]!r}"
            print(f"  [FAIL] {msg}")
            return [msg]
        e_set, m_set = set(parse_emerge_pv(pe.stdout)), set(parse_mortis_resolve(pm.stdout))
        if e_set != want or m_set != want:
            msg = f"[{label}] mismatch emerge={sorted(e_set)} mortis={sorted(m_set)} want={sorted(want)}"
            print(f"  [FAIL] {msg}")
            return [msg]

    # Snapshot Portage's full `updates` table (populated by real `emerge` above)
    # right before live `mortis --resume --skipfirst` so we prove `mortis` preserves
    # every Portage `info`, `ldpath`, and `updates` entry verbatim.
    mdb_before_skip = MtimeDB(str(mdb_path))
    expected_updates = dict(mdb_before_skip["updates"])
    p_live_skip = run_cmd(
        [str(mortis_bin), "--resume", "--skipfirst", "--ignore-default-opts", "--config-root", str(cfg), "--root", str(root2)],
        env=env2,
    )
    world2 = [l.strip() for l in (root2 / "var/lib/portage/world").read_text().splitlines() if l.strip()] if (root2 / "var/lib/portage/world").is_file() else []
    mdb_after_skip = MtimeDB(str(mdb_path))
    if (
        p_live_skip.returncode != 0
        or not (root2 / "var/db/pkg/app-misc/res-extra-1.0").is_dir()
        or (root2 / "var/db/pkg/dev-libs/res-fail-1.0").exists()
        or (root2 / "var/db/pkg/app-misc/res-dep-1.0").exists()
        or world2 != ["app-misc/res-extra"]
        or "resume" in mdb_after_skip
        or mdb_after_skip["info"] != {"/usr/share/info": 1700000333}
        or mdb_after_skip["ldpath"] != {"/usr/lib64": 1700000111}
        or mdb_after_skip["updates"] != expected_updates
    ):
        msg = (
            f"[H5-2c-live-skipfirst] rc={p_live_skip.returncode} world={world2} "
            f"info={mdb_after_skip.get('info')} ldpath={mdb_after_skip.get('ldpath')} "
            f"updates={mdb_after_skip.get('updates')} keys={list(mdb_after_skip.keys())} "
            f"err={p_live_skip.stderr[-300:]!r}"
        )
        print(f"  [FAIL] {msg}")
        return [msg]

    # Live `mortis --resume` completes the remaining Portage-written list on root1.
    p_live = run_cmd(
        [str(mortis_bin), "--resume", "--ignore-default-opts", "--config-root", str(cfg), "--root", str(root1)],
        env=env1,
    )
    world1 = [l.strip() for l in (root1 / "var/lib/portage/world").read_text().splitlines() if l.strip()] if (root1 / "var/lib/portage/world").is_file() else []
    mdb_after_live = MtimeDB(str(root1 / "var/cache/edb/mtimedb"))
    if (
        p_live.returncode != 0
        or not (root1 / "var/db/pkg/dev-libs/res-fail-1.0").is_dir()
        or not (root1 / "var/db/pkg/app-misc/res-dep-1.0").is_dir()
        or sorted(world1) != ["app-misc/res-dep", "app-misc/res-indep"]
        or "resume" in mdb_after_live
    ):
        msg = f"[H5-2d-live-resume] rc={p_live.returncode} world={world1} keys={list(mdb_after_live.keys())} err={p_live.stderr[-300:]!r}"
        print(f"  [FAIL] {msg}")
        return [msg]

    print("  [OK] H5-2 (Portage MtimeDB <-> mortis --resume / --skipfirst): 1:1 preview + live completion + @world + metadata preserved")
    return []


# --- Rootless sys-apps/unroot Namespace Re-Exec Helpers ---


def host_profile_repos(locs: dict[str, Path]) -> list[tuple[str, Path]]:
    """Return non-gentoo host repos referenced by /etc/portage/make.profile's parent chain.

    Portage's create_trees() initializes BROOT (`/`) using host `/etc/portage/make.profile`
    while inheriting target `PORTAGE_REPOSITORIES`; declaring those profile repos at
    `priority = -9999` keeps `emerge --config-root ... --root ...` working on hosts whose
    profile lives in a custom overlay without shadowing `gentoo` or `parity-ov`.
    """
    mp = Path("/etc/portage/make.profile")
    if not mp.exists():
        return []
    resolved_locs = {k: v.resolve() for k, v in locs.items() if v.is_dir()}
    visited, needed, queue = set(), set(), [mp.resolve()]
    while queue:
        pdir = queue.pop()
        if pdir in visited or not pdir.is_dir():
            continue
        visited.add(pdir)
        for name, loc in resolved_locs.items():
            if name != "gentoo" and pdir.is_relative_to(loc):
                needed.add(name)
        pf = pdir / "parent"
        if not pf.is_file():
            continue
        for raw in pf.read_text(errors="replace").splitlines():
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            if ":" in line:
                rname, rel = line.split(":", 1)
                if rname in resolved_locs:
                    if rname != "gentoo":
                        needed.add(rname)
                    queue.append((resolved_locs[rname] / "profiles" / rel).resolve())
            else:
                queue.append((pdir / line).resolve())
    return [(name, locs[name]) for name in sorted(needed) if locs[name].is_dir()]


def probe_unroot() -> dict:
    """Inspect host `unroot` binary and namespace capabilities without mutating the host."""
    unroot_bin = shutil.which("unroot")
    if not unroot_bin:
        return {
            "available": False,
            "bin": None,
            "rich_helpers": False,
            "reason": "unroot binary not found in PATH (install sys-apps/unroot)",
        }
    try:
        p = subprocess.run([unroot_bin, "inspect", "host", "--json"], text=True, capture_output=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"available": False, "bin": unroot_bin, "rich_helpers": False, "reason": f"unroot inspect failed: {exc}"}

    if p.returncode == 0:
        try:
            data = json.loads(p.stdout)
            ns = data.get("namespaces", {})
            u_info, m_info = ns.get("user", {}), ns.get("mount", {})
            u_st, m_st = u_info.get("status", "unknown"), m_info.get("status", "unknown")
            if u_st == "available" and m_st == "available":
                helpers = data.get("helpers", {})
                rich_ok = all(
                    helpers.get(k, {}).get("status") == "available"
                    for k in ("newuidmap", "newgidmap", "unroot_util")
                )
                return {"available": True, "bin": unroot_bin, "rich_helpers": rich_ok, "reason": ""}
            parts = []
            if u_st != "available":
                parts.append(f"user={u_st}" + (f" ({u_info.get('detail')})" if u_info.get("detail") else ""))
            if m_st != "available":
                parts.append(f"mount={m_st}" + (f" ({m_info.get('detail')})" if m_info.get("detail") else ""))
            return {
                "available": False,
                "bin": unroot_bin,
                "rich_helpers": False,
                "reason": "namespaces unavailable: " + ", ".join(parts),
            }
        except json.JSONDecodeError:
            pass

    # Plain-text fallback for older unroot versions without --json.
    try:
        pt = subprocess.run([unroot_bin, "inspect", "host"], text=True, capture_output=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"available": False, "bin": unroot_bin, "rich_helpers": False, "reason": f"unroot inspect failed: {exc}"}
    if pt.returncode != 0:
        err = (pt.stderr or pt.stdout).strip().splitlines()[-1:] or [f"rc={pt.returncode}"]
        return {"available": False, "bin": unroot_bin, "rich_helpers": False, "reason": err[0]}
    statuses = {}
    for line in pt.stdout.splitlines():
        m = re.match(r"^\s*(user|mount|newuidmap|newgidmap|unroot-util)\s+(available|unavailable|inconclusive)\b", line)
        if m:
            statuses[m.group(1)] = m.group(2)
    if statuses.get("user") == "available" and statuses.get("mount") == "available":
        rich_ok = all(statuses.get(k) == "available" for k in ("newuidmap", "newgidmap", "unroot-util"))
        return {"available": True, "bin": unroot_bin, "rich_helpers": rich_ok, "reason": ""}
    return {
        "available": False,
        "bin": unroot_bin,
        "rich_helpers": False,
        "reason": f"namespaces unavailable (user={statuses.get('user', 'unknown')}, mount={statuses.get('mount', 'unknown')})",
    }


def _dedup_ro_maps(paths: list[Path]) -> list[Path]:
    """Deduplicate existing read-only bind-mount paths without mapping `/` or redundant subpaths."""
    kept: list[Path] = []
    for raw in sorted((p for p in paths if p.exists() and p != Path("/")), key=lambda x: (len(x.parts), str(x))):
        if any(raw == prev or (prev.is_dir() and raw.is_relative_to(prev)) for prev in kept):
            continue
        kept.append(raw)
    return kept


def _host_top_layout() -> tuple[list[str], list[tuple[str, str]]]:
    """Inspect host `/bin`, `/sbin`, `/lib`, `/lib64` to mirror merged-usr or split-usr accurately."""
    dirs, links = [], []
    for name in ("bin", "sbin", "lib", "lib64"):
        p = Path("/") / name
        if p.is_symlink():
            target = os.readlink(p).lstrip("/")
            links.append((name, target))
        elif p.is_dir():
            dirs.append(name)
    return dirs, links


def _write_ephemeral_skeleton_tar(tar_path: Path, extra_dirs: list[str], links: list[tuple[str, str]]):
    with tarfile.open(tar_path, "w") as tf:
        for d in ("usr", "etc", "var", "var/db", "var/db/repos", "tmp", "proc", "dev", "sys", "run", "root", *extra_dirs):
            ti = tarfile.TarInfo(d)
            ti.type = tarfile.DIRTYPE
            ti.mode = 0o1777 if d == "tmp" else (0o700 if d == "root" else 0o755)
            tf.addfile(ti)
        for name, target in links:
            ti = tarfile.TarInfo(name)
            ti.type = tarfile.SYMTYPE
            ti.linkname = target
            tf.addfile(ti)


def _cleanup_ephemeral_unroot(unroot_bin: str, base: Path, root: Path, is_rich: bool):
    if is_rich and root.is_dir():
        # Must clean subuid-owned dirs (e.g. /var/log/portage) AND dotfiles in
        # /tmp & /root inside the namespace BEFORE host shutil.rmtree deletes
        # root/.unroot/meta.json.
        subprocess.run(
            [
                unroot_bin, "enter", str(root),
                "--map-ro", "/usr",
                "--", "/bin/sh", "-c",
                "rm -rf /var/cache /var/lib /var/log /var/tmp 2>/dev/null || true; "
                "find /tmp /root -mindepth 1 -maxdepth 1 -exec rm -rf -- {} + 2>/dev/null || true",
            ],
            capture_output=True,
        )
    shutil.rmtree(base, ignore_errors=True)


def run_in_unroot(
    script_path: Path,
    mortis_bin: Path,
    workdir: Path,
    suite: str,
    *,
    binhost: str,
    no_real_binpkgs: bool,
    strict_overlays: bool,
    unroot_root: Path | None,
    clean_workdir: bool,
    subsuite: bool,
    extra_repo_locs: list[Path],
    probe: dict,
    binhost_cache: Path | None = None,
    jobs: int | None = None,
    allow_skips: bool = False,
) -> tuple[int, str | None]:
    """Re-execute `scripts/portage-parity.py` inside a rootless `sys-apps/unroot` namespace.

    Returns `(exit_code, setup_error)`. When `setup_error` is not None, the child was never
    executed so callers in `--unroot=auto` mode can fall back cleanly.
    """
    unroot_bin = probe["bin"]
    ephemeral_base: Path | None = None
    is_rich = False
    single_mode = False
    ro_maps: list[Path] = [script_path.parent, mortis_bin.parent]
    unroot_env = dict(os.environ)

    try:
        if unroot_root is not None:
            target_root = unroot_root
            is_rich = (target_root / ".unroot/meta.json").is_file()
            single_mode = not is_rich
            if not (target_root / "var/db/repos/gentoo").is_dir() and Path("/var/db/repos/gentoo").is_dir():
                ro_maps.append(Path("/var/db/repos/gentoo"))
        else:
            ephemeral_base = Path(tempfile.mkdtemp(prefix="mortis-unroot-"))
            target_root = ephemeral_base / "root"
            split_dirs, merged_links = _host_top_layout()
            need_opt = Path("/opt").is_dir()
            extra_skeleton = [*split_dirs, *(["opt"] if need_opt else [])]

            if probe.get("rich_helpers"):
                tar_path = ephemeral_base / "skeleton.tar"
                _write_ephemeral_skeleton_tar(tar_path, extra_skeleton, merged_links)
                p_unp = subprocess.run(
                    [unroot_bin, "unpack", "--inject=-*", "--discard-dev", str(tar_path), str(target_root)],
                    text=True,
                    capture_output=True,
                )
                if p_unp.returncode == 0:
                    is_rich = True
                else:
                    shutil.rmtree(target_root, ignore_errors=True)
                    detail = ((p_unp.stderr or p_unp.stdout).strip().splitlines() or [f"rc={p_unp.returncode}"])[-1]
                    if (suite == "merge" and not no_real_binpkgs) or suite == "binhost-merge":
                        msg = (
                            f"subordinate UID/GID ranges unavailable for multi-user emerge parity ({detail}); "
                            "configure /etc/subuid & /etc/subgid, pass --unroot-root <DIR>, or use --no-real-binpkgs"
                        )
                        return 2, msg
                    single_mode = True
            else:
                if (suite == "merge" and not no_real_binpkgs) or suite == "binhost-merge":
                    msg = (
                        "newuidmap/newgidmap/unroot-util unavailable for multi-user emerge parity; "
                        "install shadow subuid helpers, pass --unroot-root <DIR>, or use --no-real-binpkgs"
                    )
                    return 2, msg
                single_mode = True

            if single_mode:
                for d in ("usr", "etc", "var/db/repos", "tmp", "proc", "dev", "sys", "run", "root", *extra_skeleton):
                    (target_root / d).mkdir(parents=True, exist_ok=True)
                os.chmod(target_root / "tmp", 0o1777)
                for name, target in merged_links:
                    os.symlink(target, target_root / name)

            ro_maps.extend([Path("/usr"), Path("/etc"), Path("/var/db/repos"), *(Path("/") / d for d in split_dirs)])
            if need_opt:
                ro_maps.append(Path("/opt"))
            if suite in ("sat", "depclean") and Path("/var/db/pkg").is_dir():
                ro_maps.append(Path("/var/db/pkg"))
            for loc in extra_repo_locs:
                if loc.is_dir():
                    ro_maps.append(loc)
                    if (rl := loc.resolve()) != loc:
                        ro_maps.append(rl)

            # Preserve host DNS when /etc/resolv.conf symlinks into /run (e.g. systemd-resolved).
            if Path("/etc/resolv.conf").exists():
                resolv_real = Path("/etc/resolv.conf").resolve()
                if resolv_real.exists() and not resolv_real.is_relative_to(Path("/etc")):
                    ro_maps.append(resolv_real)
                    if resolv_real.is_relative_to(Path("/run")):
                        cur_feat = unroot_env.get("UNROOT_FEATURES", "")
                        unroot_env["UNROOT_FEATURES"] = f"{cur_feat},-run".lstrip(",")

        enter_cmd = [unroot_bin, "enter"]
        if single_mode:
            enter_cmd.append("--single")
        enter_cmd.append(str(target_root))
        for mp in _dedup_ro_maps(ro_maps):
            enter_cmd.extend(["--map-ro", str(mp)])
        enter_cmd.extend(["--map", str(workdir), "--cwd", str(workdir), "--persist-env", UNROOT_PERSIST_ENV])
        if binhost_cache is not None:
            enter_cmd.extend(["--map", str(binhost_cache)])
        enter_cmd.extend(["--env", "MORTIS_IN_UNROOT=1", "--env", "HOME=/root"])
        if clean_workdir:
            enter_cmd.extend(["--env", "MORTIS_UNROOT_CLEAN_WORKDIR=1"])
        if subsuite:
            enter_cmd.extend(["--env", "MORTIS_UNROOT_SUBSUITE=1"])
        if single_mode:
            enter_cmd.extend([
                "--env", "PORTAGE_USERNAME=root",
                "--env", "PORTAGE_GRPNAME=root",
                "--env", "PORTAGE_INST_UID=0",
                "--env", "PORTAGE_INST_GID=0",
            ])

        child_cmd = [
            "python3",
            str(script_path),
            "--mortis", str(mortis_bin),
            "--suite", suite,
            "--binhost", binhost,
            "--workdir", str(workdir),
            "--unroot", "never",
        ]
        if no_real_binpkgs:
            child_cmd.append("--no-real-binpkgs")
        if strict_overlays:
            child_cmd.append("--strict-overlays")
        if allow_skips:
            child_cmd.append("--allow-skips")
        if binhost_cache is not None:
            child_cmd.extend(["--binhost-cache", str(binhost_cache)])
        if jobs is not None:
            child_cmd.extend(["--jobs", str(jobs)])

        if suite in ("merge", "binhost-merge"):
            print(f"[unroot] re-executing --suite {suite} inside rootless unroot namespace for real emerge parity", flush=True)
        else:
            print(f"[unroot] re-executing --suite {suite} inside rootless unroot namespace", flush=True)
        proc = subprocess.run([*enter_cmd, "--", *child_cmd], env=unroot_env)
        return proc.returncode, None
    finally:
        if ephemeral_base is not None:
            _cleanup_ephemeral_unroot(unroot_bin, ephemeral_base, ephemeral_base / "root", is_rich)
