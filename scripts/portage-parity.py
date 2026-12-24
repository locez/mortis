#!/usr/bin/env python3
"""Live Gentoo Portage differential parity suite for mortis (Python 3 stdlib only).

Runs read-only SAT checks against the host/container Portage tree and isolated
merge parity checks inside temporary merged-usr roots under /tmp (never touches /).
"""

import argparse, grp, hashlib, io, json, os, pwd, re, shutil, stat, struct, subprocess, sys
import tarfile, tempfile, time, urllib.error, urllib.request
from pathlib import Path

DEFAULT_BINHOST = "https://distfiles.gentoo.org/releases/amd64/binpackages/23.0/x86-64"
USER_AGENT = "mortis-portage-parity/1 (https://github.com/locez/mortis)"
IGNORED_REL_PREFIXES = (
    "tmp/", "var/lib/gentoo/", "var/cache/edb/", "var/lib/portage/", "var/log/", "var/tmp/",
    "etc/ld.so.cache", "etc/profile.env", "etc/csh.env", "etc/env.d/00basic",
)
VDB_CHECK_KEYS = ("SIZE", "BINPKGMD5", "SLOT", "EAPI", "DEFINED_PHASES", "NEEDED.ELF.2", "CATEGORY", "PF")
REAL_BINPKGS = (
    "app-arch/zstd", "sys-libs/zlib", "dev-libs/libffi", "sys-apps/gawk",
    "sys-apps/less", "app-misc/ca-certificates", "sys-apps/shadow",
    "net-misc/iputils", "dev-vcs/git",
)
DROP_DEPEND_KEYS = {"DEPEND", "RDEPEND", "BDEPEND", "IDEPEND", "PDEPEND"}
EMERGE_LINE_RE = re.compile(r"^\[(?P<kind>ebuild|binary|uninstall)[^\]]*\]\s+(?P<spec>\S+)(?P<rest>.*)$")
USE_ATTR_RE = re.compile(r'\bUSE="([^"]*)"')


def run_cmd(cmd, env=None, check=False):
    p = subprocess.run(cmd, text=True, capture_output=True, env=env)
    if check and p.returncode != 0:
        raise RuntimeError(
            f"command failed (rc={p.returncode}): {' '.join(cmd)}\n"
            f"STDOUT:\n{p.stdout[-1500:]}\nSTDERR:\n{p.stderr[-1500:]}"
        )
    return p


def fetch_url(url: str, dest: Path):
    dest.parent.mkdir(parents=True, exist_ok=True)
    if dest.is_file() and dest.stat().st_size > 0:
        return
    tmp = dest.with_suffix(dest.suffix + ".part")
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=60) as resp, open(tmp, "wb") as out:
                shutil.copyfileobj(resp, out, 128 * 1024)
            os.replace(tmp, dest)
            return
        except (urllib.error.URLError, TimeoutError, OSError):
            if attempt == 2:
                raise
            time.sleep(2.0 * (attempt + 1))


def hash_file(path: Path, algo: str) -> str:
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        while chunk := f.read(128 * 1024):
            h.update(chunk)
    return h.hexdigest()


# --- Suite 1: Live SAT Solver Parity (emerge -pv vs mortis resolve --json) ---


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
        actions[cpv] = {"slot": slot_part.split("/", 1)[0] if slot_part else "0", "repo": repo or None, "enabled": en, "disabled": dis}
    return actions


def repo_locations():
    locs, base, cur = {"gentoo": Path("/var/db/repos/gentoo")}, Path("/etc/portage/repos.conf"), None
    files = sorted(base.rglob("*")) if base.is_dir() else ([base] if base.is_file() else [])
    for f in (p for p in files if p.is_file()):
        for line in (r.strip() for r in f.read_text(errors="replace").splitlines()):
            if line.startswith("[") and line.endswith("]"):
                cur = line[1:-1].strip()
            elif cur and "=" in line and not line.startswith("#"):
                k, v = (x.strip() for x in line.split("=", 1))
                if k == "location":
                    locs[cur] = Path(v)
    return locs


def is_uncached_overlay_cpv(cpv: str, repo: str | None, locs: dict) -> bool:
    if not repo or repo == "gentoo" or repo not in locs:
        return False
    loc, (cat, pf) = locs[repo], cpv.split("/", 1)
    return (
        not (loc / "metadata/md5-cache" / cat / pf).is_file()
        and not (Path("/var/cache/edb/dep") / str(loc).lstrip("/") / cat / pf).is_file()
    )


def portage_nonroot_env() -> dict:
    if os.geteuid() == 0:
        return {}
    env = {"PORTAGE_INST_UID": str(os.getuid()), "PORTAGE_INST_GID": str(os.getgid())}
    for k, fn in (("PORTAGE_USERNAME", lambda: pwd.getpwuid(os.getuid()).pw_name), ("PORTAGE_GRPNAME", lambda: grp.getgrgid(os.getgid()).gr_name)):
        try:
            env[k] = fn()
        except KeyError:
            pass
    return env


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
        (cdir / "etc/portage/package.accept_keywords/ov").write_text("app-portage/parity-demo ~amd64 ~arm64\napp-portage/parity-dep ~amd64 ~arm64\n")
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


def run_sat_suite(mortis_bin: Path, strict_overlays: bool, workdir: Path) -> list[str]:
    print("=== Suite 1: Live SAT Solver Parity (emerge -pv vs mortis resolve --json) ===")
    locs = repo_locations()
    scenarios = [
        ("world-uDN", ["-uDN", "@world"], {}),
        ("world-uD-changed-use", ["-uD", "--changed-use", "@world"], {}),
        ("world-bdeps-y", ["--with-bdeps=y", "-uDN", "@world"], {}),
        ("world-bdeps-n", ["--with-bdeps=n", "-uDN", "@world"], {}),
        ("leaf-expat", ["-1", "dev-libs/expat"], {}),
        ("leaf-zstd", ["-1", "app-arch/zstd"], {}),
        ("leaf-expat-use-env", ["-1", "dev-libs/expat"], {"USE": "examples"}),
    ]
    failures = []
    for name, flags, extra_env in scenarios:
        env = {**os.environ, **extra_env}
        emerge_env = {**env, "FEATURES": f"{env.get('FEATURES', '')} -news".strip()}
        t0 = time.monotonic()
        pe = run_cmd(["emerge", "-pv", "--color=n", "--ignore-default-opts", "--dynamic-deps=n", *flags], env=emerge_env)
        t_e = time.monotonic() - t0
        t1 = time.monotonic()
        pm = run_cmd([str(mortis_bin), "resolve", "--ignore-default-opts", "--json", *flags], env=env)
        t_m = time.monotonic() - t1
        if pe.returncode != pm.returncode:
            e_tail = (pe.stderr or pe.stdout).strip().splitlines()[-3:]
            m_tail = (pm.stderr or pm.stdout).strip().splitlines()[-3:]
            msg = f"[{name}] exit code mismatch: emerge={pe.returncode} mortis={pm.returncode} (emerge={e_tail!r}, mortis={m_tail!r})"
            print(f"  [FAIL] {msg}")
            failures.append(msg)
            continue
        if pe.returncode != 0:
            print(f"  [OK] {name}: both exited {pe.returncode} (emerge {t_e:.2f}s / mortis {t_m:.2f}s)")
            continue
        e_map = parse_emerge_pv(pe.stdout)
        m_map = {
            a["cpv"]: {
                "slot": a["slot"],
                "enabled": {u["name"] for u in a.get("use_flags", []) if u.get("enabled")},
                "disabled": {u["name"] for u in a.get("use_flags", []) if not u.get("enabled")},
            }
            for a in json.loads(pm.stdout).get("actions", [])
        }
        only_e, only_m, skipped = sorted(set(e_map) - set(m_map)), sorted(set(m_map) - set(e_map)), []
        if not strict_overlays:
            skipped = [f"{c}::{e_map[c]['repo']}" for c in only_e if is_uncached_overlay_cpv(c, e_map[c]["repo"], locs)]
            only_e = [c for c in only_e if not is_uncached_overlay_cpv(c, e_map[c]["repo"], locs)]

        diffs = ([f"only_emerge={only_e}"] if only_e else []) + ([f"only_mortis={only_m}"] if only_m else [])
        for cpv in sorted(set(e_map) & set(m_map)):
            if e_map[cpv]["slot"] != m_map[cpv]["slot"]:
                diffs.append(f"{cpv} slot emerge={e_map[cpv]['slot']} mortis={m_map[cpv]['slot']}")
            w_en, w_dis = sorted(e_map[cpv]["enabled"] - m_map[cpv]["enabled"]), sorted(e_map[cpv]["disabled"] - m_map[cpv]["disabled"])
            if w_en or w_dis:
                diffs.append(f"{cpv} USE mismatch (missing_en={w_en}, missing_dis={w_dis})")

        note = f" (skipped uncached overlay: {', '.join(skipped)})" if skipped else ""
        if diffs:
            print(f"  [FAIL] {name}: {'; '.join(diffs)}")
            failures.append(f"[{name}] {'; '.join(diffs)}")
        else:
            sp = (t_e / t_m) if t_m > 0 else 0.0
            print(f"  [OK] {name}: {len(m_map)} actions exact match (emerge {t_e:.2f}s vs mortis {t_m:.2f}s, {sp:.1f}x){note}")
    failures.extend(run_uncached_overlay_sat(mortis_bin, workdir))
    return failures


# --- Suite 2: Live Native Merge Parity (Portage vs mortis --merge=native) ---


def parse_packages_index(text: str):
    out = []
    for blk in text.strip().split("\n\n")[1:]:
        d = {k.strip(): v.strip() for line in blk.splitlines() if ":" in line for k, v in [line.split(":", 1)]}
        if "CPV" in d:
            out.append(d)
    return out


def cpv_to_cp(cpv: str) -> str:
    cat, pf = cpv.split("/", 1)
    m = re.match(r"^(.*?)-\d", pf)
    return f"{cat}/{m.group(1)}" if m else cpv


def build_minimal_elf64(is_shared: bool, soname: str = "", needed: str = "") -> bytes:
    """Valid ELF64 LE binary with PT_LOAD, PT_DYNAMIC, and section headers for scanelf."""
    dynstr, dyn_entries = b"\x00", []
    if soname:
        dyn_entries.append((14, len(dynstr)))
        dynstr += soname.encode() + b"\x00"
    if needed:
        dyn_entries.append((1, len(dynstr)))
        dynstr += needed.encode() + b"\x00"
    strtab_off, dyn_off, shstr_off, sh_off = 0x200, 0x100, 0x280, 0x300
    dyn_entries.extend([(5, strtab_off), (10, len(dynstr)), (0, 0)])
    dyn_bytes = b"".join(struct.pack("<QQ", t, v) for t, v in dyn_entries)
    shstr = b"\x00.dynamic\x00.dynstr\x00.shstrtab\x00"
    buf = bytearray(sh_off + 4 * 64)
    buf[0:64] = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9, 3 if is_shared else 2, 62, 1, 0, 64, sh_off, 0, 64, 56, 2, 64, 4, 3,
    )
    buf[64:120] = struct.pack("<IIQQQQQQ", 1, 5, 0, 0, 0, sh_off, sh_off, 0x1000)
    buf[120:176] = struct.pack("<IIQQQQQQ", 2, 6, dyn_off, dyn_off, dyn_off, len(dyn_bytes), len(dyn_bytes), 8)
    buf[dyn_off : dyn_off + len(dyn_bytes)] = dyn_bytes
    buf[strtab_off : strtab_off + len(dynstr)] = dynstr
    buf[shstr_off : shstr_off + len(shstr)] = shstr
    sh_fmt = "<IIQQQQIIQQ"
    buf[sh_off + 64 : sh_off + 128] = struct.pack(sh_fmt, 1, 6, 3, dyn_off, dyn_off, len(dyn_bytes), 2, 0, 8, 16)
    buf[sh_off + 128 : sh_off + 192] = struct.pack(sh_fmt, 10, 3, 2, strtab_off, strtab_off, len(dynstr), 0, 0, 1, 0)
    buf[sh_off + 192 : sh_off + 256] = struct.pack(sh_fmt, 18, 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0)
    return bytes(buf)


def xform_bytes(data: bytes, cmd: list[str]) -> bytes:
    return subprocess.run(cmd, input=data, capture_output=True, check=True).stdout


def make_tar_bytes(entries) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as tf:
        for item in entries:
            ti = tarfile.TarInfo(item[1])
            ti.mtime = 1_700_000_000
            if item[0] == "dir":
                ti.type, ti.mode = tarfile.DIRTYPE, item[2]
                tf.addfile(ti)
            elif item[0] == "file":
                ti.type, ti.mode, ti.size = tarfile.REGTYPE, item[2], len(item[3])
                tf.addfile(ti, io.BytesIO(item[3]))
            elif item[0] == "sym":
                ti.type, ti.mode, ti.linkname = tarfile.SYMTYPE, 0o777, item[2]
                tf.addfile(ti)
    return buf.getvalue()


def build_gpkg(dest: Path, prefix: str, meta_tar: bytes, img_tar: bytes, codec: str):
    ext, cmd = {
        "zst": ("zst", ["zstd", "-q", "-1", "-c"]),
        "xz_bcj": ("xz", ["xz", "--x86", "--lzma2", "-c"]),
        "bz2": ("bz2", ["bzip2", "-1", "-c"]),
        "gz": ("gz", ["gzip", "-1", "-c"]),
    }[codec]
    members = [("gpkg-1", b""), (f"metadata.tar.{ext}", xform_bytes(meta_tar, cmd)), (f"image.tar.{ext}", xform_bytes(img_tar, cmd))]
    manifest = "".join(
        f"DATA {n} {len(p)} BLAKE2B {hashlib.blake2b(p).hexdigest()} SHA512 {hashlib.sha512(p).hexdigest()}\n"
        for n, p in members
    ).encode()
    dest.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(dest, "w", format=tarfile.USTAR_FORMAT) as tf:
        for name, payload in [*members, ("Manifest", manifest)]:
            ti = tarfile.TarInfo(f"{prefix}/{name}")
            ti.size, ti.mode, ti.mtime = len(payload), 0o644, 1_700_000_000
            tf.addfile(ti, io.BytesIO(payload))


def repack_real_gpkg(src_gpkg: Path, dest: Path, cat: str, pf: str, codec: str):
    dec = {".zst": ["zstd", "-d", "-q", "-c"], ".xz": ["xz", "-d", "-c"], ".bz2": ["bzip2", "-d", "-c"], ".gz": ["gzip", "-d", "-c"]}
    parts_raw = {}
    with tarfile.open(src_gpkg, "r") as tf:
        for m in tf.getmembers():
            base = m.name.split("/", 1)[-1]
            if base.endswith(".sig"):
                continue
            for key in ("metadata.tar", "image.tar"):
                if base.startswith(key):
                    ext, raw = base[len(key) :], tf.extractfile(m).read()
                    parts_raw[key] = xform_bytes(raw, dec[ext]) if ext in dec else raw
    drop_meta = DROP_DEPEND_KEYS | {"CATEGORY", "PF", "SLOT", "DEFINED_PHASES", "SIZE", "NEEDED.ELF.2", "PROVIDES", "REQUIRES"}
    meta_entries, orig_needed = [], {}
    with tarfile.open(fileobj=io.BytesIO(parts_raw["metadata.tar"]), mode="r:*") as mtf:
        for m in (x for x in mtf.getmembers() if x.isfile()):
            base, data = m.name.lstrip("./").split("/", 1)[-1], mtf.extractfile(m).read()
            if base == "NEEDED.ELF.2":
                orig_needed = {p[1]: p for line in data.decode(errors="replace").splitlines() if len(p := line.split(";")) >= 2}
            elif base not in drop_meta and not base.endswith(".ebuild"):
                meta_entries.append(("file", f"metadata/{base}", 0o644, data))
    img_entries = [("dir", p, 0o755) for p in ("image", "image/usr", "image/usr/share", "image/usr/share/mortis-parity", f"image/usr/share/mortis-parity/{codec}")]
    size_sum, remapped_needed = 0, []
    with tarfile.open(fileobj=io.BytesIO(parts_raw["image.tar"]), mode="r:*") as itf:
        for idx, m in enumerate(x for x in itf.getmembers() if x.isfile()):
            if idx >= 12:
                break
            data = itf.extractfile(m).read()
            size_sum += len(data)
            orig_rel = "/" + m.name.lstrip("./").removeprefix("image/").lstrip("/")
            new_rel = f"/usr/share/mortis-parity/{codec}/{idx}_{os.path.basename(m.name)}"
            img_entries.append(("file", f"image{new_rel}", m.mode & 0o777, data))
            if orig_rel in orig_needed:
                remapped_needed.append(";".join([orig_needed[orig_rel][0], new_rel, *orig_needed[orig_rel][2:]]))
    meta_entries.extend(
        [("file", f"metadata/{k}", 0o644, f"{v}\n".encode()) for k, v in (("CATEGORY", cat), ("PF", pf), ("SLOT", "0"), ("DEFINED_PHASES", "-"), ("SIZE", str(size_sum)))]
        + [("file", f"metadata/{pf}.ebuild", 0o644, b'EAPI=8\nSLOT="0"\nKEYWORDS="amd64"\n')]
        + ([("file", "metadata/NEEDED.ELF.2", 0o644, ("\n".join(remapped_needed) + "\n").encode())] if remapped_needed else [])
    )
    build_gpkg(dest, f"{pf}-1", make_tar_bytes(meta_entries), make_tar_bytes(img_entries), codec)


def build_synthetic_parity_gpkgs(pkgdir: Path):
    lib1 = build_minimal_elf64(True, soname="libparity.so.1")
    lib2 = build_minimal_elf64(True, soname="libparity.so.2")
    app = build_minimal_elf64(False, needed="libparity.so.1")
    env_bz2 = xform_bytes(b'declare -x EAPI="8"\n', ["bzip2", "-1", "-c"])
    specs = [
        ("dev-libs", "mortis-parity-lib-1.0", "0/1",
         "X86_64;/usr/lib64/libparity.so.1.0.0;libparity.so.1;;;x86_64\n", "x86_64: libparity.so.1\n", "",
         [("dir", p, 0o755) for p in ("image", "image/etc", "image/etc/env.d", "image/lib64", "image/usr", "image/usr/lib64")] +
         [("file", "image/usr/lib64/libparity.so.1.0.0", 0o755, lib1), ("sym", "image/usr/lib64/libparity.so.1", "libparity.so.1.0.0"),
          ("sym", "image/usr/lib64/libparity.so", "libparity.so.1"), ("file", "image/lib64/parity-merged.txt", 0o644, b"v1-merged-usr\n"),
          ("file", "image/etc/parity.conf", 0o644, b"mode=v1\n"), ("file", "image/etc/env.d/99parity", 0o644, b"PARITY=1\n")]),
        ("app-misc", "mortis-parity-app-1.0", "0",
         "X86_64;/usr/bin/parity-app;;;libparity.so.1;x86_64\n", "", "x86_64: libparity.so.1\n",
         [("dir", p, 0o755) for p in ("image", "image/usr", "image/usr/bin")] + [("file", "image/usr/bin/parity-app", 0o755, app)]),
        ("dev-libs", "mortis-parity-lib-2.0", "0/2",
         "X86_64;/usr/lib64/libparity.so.2.0.0;libparity.so.2;;;x86_64\n", "x86_64: libparity.so.2\n", "",
         [("dir", p, 0o755) for p in ("image", "image/etc", "image/etc/env.d", "image/usr", "image/usr/lib64")] +
         [("file", "image/usr/lib64/libparity.so.2.0.0", 0o755, lib2), ("sym", "image/usr/lib64/libparity.so.2", "libparity.so.2.0.0"),
          ("sym", "image/usr/lib64/libparity.so", "libparity.so.2"), ("file", "image/usr/lib64/parity-merged.txt", 0o644, b"v2-merged-usr\n"),
          ("file", "image/etc/parity.conf", 0o644, b"mode=v2\n"), ("file", "image/etc/env.d/99parity", 0o644, b"PARITY=2\n")]),
    ]
    out = []
    for cat, pf, slot, needed2, provides, requires, img_entries in specs:
        rel = Path(cpv_to_cp(f"{cat}/{pf}")) / f"{pf}-1.gpkg.tar"
        dest = pkgdir / rel
        size_sum = sum(len(e[3]) for e in img_entries if e[0] == "file")
        meta = [
            ("file", f"metadata/{k}", 0o644, f"{v}\n".encode())
            for k, v in (("CATEGORY", cat), ("PF", pf), ("SLOT", slot), ("EAPI", "8"), ("KEYWORDS", "amd64"),
                         ("LICENSE", "MIT"), ("DEFINED_PHASES", "-"), ("BUILD_ID", "1"), ("BUILD_TIME", "1700000000"),
                         ("CHOST", "x86_64-pc-linux-gnu"), ("SIZE", str(size_sum)), ("repository", "gentoo"))
        ] + [
            ("file", "metadata/NEEDED.ELF.2", 0o644, needed2.encode()),
            ("file", "metadata/PROVIDES", 0o644, provides.encode()),
            ("file", "metadata/REQUIRES", 0o644, requires.encode()),
            ("file", "metadata/environment.bz2", 0o644, env_bz2),
            ("file", f"metadata/{pf}.ebuild", 0o644, f'EAPI=8\nSLOT="{slot}"\nKEYWORDS="amd64"\n'.encode()),
        ]
        build_gpkg(dest, f"{pf}-1", make_tar_bytes(meta), make_tar_bytes(img_entries), "zst")
        out.append(({"CPV": f"{cat}/{pf}", "SLOT": slot, "BUILD_ID": "1", "DEFINED_PHASES": "-",
                     "PROVIDES": provides.strip(), "REQUIRES": requires.strip()}, rel, dest))
    return out


def write_packages_index(pkgdir: Path, entries):
    blocks = []
    for base_meta, rel, path in entries:
        st = path.stat()
        d = {
            "BUILD_ID": "1", "BUILD_TIME": "1700000000", "EAPI": "8", "KEYWORDS": "amd64",
            "LICENSE": "MIT", "SLOT": "0", "CHOST": "x86_64-pc-linux-gnu", "REPO": "gentoo",
            "USE": "", "IUSE": "", "DEFINED_PHASES": "-",
        }
        d.update({k: v for k, v in base_meta.items() if k not in DROP_DEPEND_KEYS})
        d.update({"PATH": rel.as_posix(), "SIZE": str(st.st_size), "MD5": hash_file(path, "md5"),
                  "SHA1": hash_file(path, "sha1"), "MTIME": str(int(st.st_mtime))})
        blocks.append("\n".join(f"{k}: {v}" for k, v in d.items() if v != "" or k in ("USE", "IUSE")))
    (pkgdir / "Packages").write_text(f"VERSION: 0\nTIMESTAMP: 1700000000\nPACKAGES: {len(entries)}\n\n" + "\n\n".join(blocks) + "\n")


def init_merged_usr_root(root: Path):
    for d in ("usr/bin", "usr/lib64", "usr/lib", "etc/env.d", "var/db/pkg", "var/lib/portage", "var/cache/edb"):
        (root / d).mkdir(parents=True, exist_ok=True)
    for link, target in (("bin", "usr/bin"), ("sbin", "usr/bin"), ("lib", "usr/lib"), ("lib64", "usr/lib64")):
        os.symlink(target, root / link)
    (root / "etc/env.d/00basic").write_text('LDPATH="/usr/lib64:/usr/lib"\n')
    (root / "etc/ld.so.conf").write_text("/usr/lib64\n/usr/lib\n")


def snapshot_tree(root: Path, check_ownership: bool):
    entries, inodes = {}, {}
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        for name in sorted(dirnames + filenames):
            p = dp / name
            rel = p.relative_to(root).as_posix()
            if rel.startswith("var/db/pkg/") or any(rel == x.rstrip("/") or rel.startswith(x) for x in IGNORED_REL_PREFIXES):
                continue
            st = os.lstat(p)
            mode = stat.S_IMODE(st.st_mode)
            if stat.S_ISLNK(st.st_mode):
                entries[rel] = ("sym", os.readlink(p))
            elif stat.S_ISDIR(st.st_mode):
                entries[rel] = ("dir", mode, st.st_uid, st.st_gid) if check_ownership else ("dir", mode)
            elif stat.S_ISREG(st.st_mode):
                xattrs = ()
                if check_ownership and hasattr(os, "listxattr"):
                    try:
                        xattrs = tuple(sorted((k, os.getxattr(p, k, follow_symlinks=False)) for k in os.listxattr(p, follow_symlinks=False) if k == "security.capability"))
                    except OSError:
                        pass
                rec = ("reg", mode, hash_file(p, "sha256"))
                entries[rel] = (*rec, st.st_uid, st.st_gid, xattrs) if check_ownership else rec
                if st.st_nlink > 1:
                    inodes.setdefault((st.st_dev, st.st_ino), []).append(rel)
            else:
                entries[rel] = ("other", stat.S_IFMT(st.st_mode), mode)
    return entries, sorted(sorted(v) for v in inodes.values() if len(v) > 1)


def parse_contents_norm(path: Path):
    items = set()
    for line in path.read_text(errors="replace").splitlines():
        if line.startswith(("dir ", "fif ")):
            items.add((line[:3], line[4:]))
        elif line.startswith("obj "):
            parts = line[4:].rsplit(" ", 2)
            items.add(("obj", parts[0], parts[1]))
        elif line.startswith("sym "):
            left, right = line[4:].split(" -> ", 1)
            items.add(("sym", left, right.rsplit(" ", 1)[0]))
    return items


def parse_vdb_metadata(pkgdir: Path):
    if not (mp := pkgdir / "metadata").is_file():
        return None, False
    kv, dir_mtime = {}, None
    for line in mp.read_text(errors="replace").splitlines():
        if line.startswith("#dir_mtime="):
            dir_mtime = int(line.split("=", 1)[1])
        elif not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            if k not in ("COUNTER", "BUILD_TIME"):
                kv[k] = v
    return kv, dir_mtime == pkgdir.stat().st_mtime_ns


def diff_roots(root_ref: Path, root_nat: Path, check_ownership: bool) -> list[str]:
    e_ref, hl_ref = snapshot_tree(root_ref, check_ownership)
    e_nat, hl_nat = snapshot_tree(root_nat, check_ownership)
    diffs = (
        [f"missing in native: {p}" for p in sorted(set(e_ref) - set(e_nat))]
        + [f"extra in native: {p}" for p in sorted(set(e_nat) - set(e_ref))]
        + [f"fs mismatch {p}: ref={e_ref[p]} nat={e_nat[p]}" for p in sorted(set(e_ref) & set(e_nat)) if e_ref[p] != e_nat[p]]
    )
    if hl_ref != hl_nat:
        diffs.append(f"hardlink groups mismatch: ref={hl_ref} nat={hl_nat}")

    vdb_ref = {p.relative_to(root_ref / "var/db/pkg").as_posix(): p for p in (root_ref / "var/db/pkg").glob("*/*") if p.is_dir()}
    vdb_nat = {p.relative_to(root_nat / "var/db/pkg").as_posix(): p for p in (root_nat / "var/db/pkg").glob("*/*") if p.is_dir()}
    if set(vdb_ref) != set(vdb_nat):
        diffs.append(f"VDB pkg set mismatch: ref={sorted(vdb_ref)} nat={sorted(vdb_nat)}")
    for cpv in sorted(set(vdb_ref) & set(vdb_nat)):
        dr, dn = vdb_ref[cpv], vdb_nat[cpv]
        if parse_contents_norm(dr / "CONTENTS") != parse_contents_norm(dn / "CONTENTS"):
            diffs.append(f"VDB {cpv} CONTENTS mismatch")
        for key in VDB_CHECK_KEYS:
            vr = (dr / key).read_text(errors="replace").strip() if (dr / key).is_file() else None
            vn = (dn / key).read_text(errors="replace").strip() if (dn / key).is_file() else None
            if vr != vn:
                diffs.append(f"VDB {cpv} {key} mismatch: ref={vr!r} nat={vn!r}")
        (mr, _), (mn, fresh_n) = parse_vdb_metadata(dr), parse_vdb_metadata(dn)
        if not fresh_n:
            diffs.append(f"VDB {cpv} native metadata #dir_mtime is stale or missing")
        if mr is not None and mn != mr:
            diffs.append(f"VDB {cpv} #format=1 metadata mismatch")

    pr, pn = root_ref / "var/lib/portage/config", root_nat / "var/lib/portage/config"
    if pr.is_file() != pn.is_file() or (pr.is_file() and pr.read_text() != pn.read_text()):
        diffs.append("var/lib/portage/config mismatch")
    pr_reg, pn_reg = root_ref / "var/lib/portage/preserved_libs_registry", root_nat / "var/lib/portage/preserved_libs_registry"
    if pr_reg.is_file() or pn_reg.is_file():
        def load_reg(p: Path):
            txt = p.read_text().strip() if p.is_file() else ""
            return {k: (v[0], sorted(v[2])) for k, v in (json.loads(txt) if txt else {}).items()}
        if load_reg(pr_reg) != load_reg(pn_reg):
            diffs.append(f"preserved_libs_registry mismatch: ref={load_reg(pr_reg)} nat={load_reg(pn_reg)}")
    return diffs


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


def run_merge_suite(mortis_bin: Path, binhost: str, workdir: Path, no_real_binpkgs: bool = False) -> list[str]:
    print(f"=== Suite 2: Live Native Merge Parity (binhost={'disabled' if no_real_binpkgs else binhost}) ===")
    is_root = os.geteuid() == 0
    print(f"  running as {'root (reference=emerge -1)' if is_root else 'non-root (reference=mortis --merge=portage)'}")

    cache_dir, pkgdir, cfg, cfg_h2 = workdir / "cache", workdir / "pkgdir", workdir / "cfg", workdir / "cfg_h2"
    root_ref, root_nat, tmpdir, overlay = workdir / "root_ref", workdir / "root_nat", workdir / "tmp", workdir / "parity_ov"
    shutil.rmtree(pkgdir, ignore_errors=True)
    for d in (cache_dir, pkgdir, workdir / "distfiles", tmpdir):
        d.mkdir(parents=True, exist_ok=True)
    for r in (root_ref, root_nat):
        shutil.rmtree(r, ignore_errors=True)
        init_merged_usr_root(r)
    setup_hook_overlay(overlay)

    profile_target = Path("/var/db/repos/gentoo/profiles/default/linux/amd64/23.0")
    if not profile_target.is_dir():
        return [f"missing Gentoo profile at {profile_target}"]
    repos_txt = f"[DEFAULT]\nmain-repo = gentoo\n\n[gentoo]\nlocation = /var/db/repos/gentoo\n\n[parity-ov]\nlocation = {overlay}\npriority = 50\n"
    base_feats = (
        "preserve-libs protect-owned xattr config-protect-if-modified pkgdir-index-trusted "
        "binpkg-docompress binpkg-dostrip -sandbox -usersandbox -userpriv -fakeroot "
        "-ipc-sandbox -network-sandbox -pid-sandbox -mount-sandbox -binpkg-request-signature binpkg-ignore-signature"
    )
    for cdir, extra_conf in (
        (cfg, f'FEATURES="{base_feats}"\n'),
        (cfg_h2, f'INSTALL_MASK="*.la"\nFEATURES="{base_feats} nodoc sfperms"\n'),
    ):
        (cdir / "etc/portage/repos.conf").mkdir(parents=True, exist_ok=True)
        mp = cdir / "etc/portage/make.profile"
        mp.unlink(missing_ok=True)
        os.symlink(profile_target, mp)
        (cdir / "etc/portage/repos.conf/repos.conf").write_text(repos_txt)
        (cdir / "etc/portage/make.conf").write_text(
            f'DISTDIR="{workdir}/distfiles"\nPKGDIR="{pkgdir}"\nPORTAGE_TMPDIR="{tmpdir}"\n'
            'ACCEPT_KEYWORDS="amd64 ~amd64"\nACCEPT_LICENSE="*"\n'
            'PORTAGE_ELOG_SYSTEM="echo"\nPORTAGE_ELOG_CLASSES="log warn error qa"\n'
            f'CONFIG_PROTECT="/etc"\nCONFIG_PROTECT_MASK="/etc/env.d"\n{extra_conf}'
        )

    pkg_entries, wave1_atoms, downloaded_libffi = [], [], None
    if not no_real_binpkgs:
        idx_path = cache_dir / "Packages"
        fetch_url(f"{binhost.rstrip('/')}/Packages", idx_path)
        by_cp = {}
        for st in parse_packages_index(idx_path.read_text(errors="replace")):
            by_cp.setdefault(cpv_to_cp(st["CPV"]), []).append(st)

        for cp in REAL_BINPKGS:
            if not (cands := by_cp.get(cp)):
                print(f"  [WARN] {cp} not found in binhost index, skipping")
                continue
            pool = [c for c in cands if "selinux" not in c.get("USE", "").split()] or cands
            ml = [c for c in pool if "abi_x86_32" in c.get("USE", "").split()] if cp in ("app-arch/zstd", "sys-libs/zlib") else []
            chosen = ml[-1] if ml else pool[-1]
            cpv, bid = chosen["CPV"], chosen.get("BUILD_ID", "1")
            rel_remote = chosen.get("PATH") or f"{cp}/{cpv.split('/', 1)[1]}-{bid}.gpkg.tar"
            if not rel_remote.endswith(".gpkg.tar"):
                continue
            cached = cache_dir / rel_remote
            fetch_url(f"{binhost.rstrip('/')}/{rel_remote.lstrip('/')}", cached)
            local_rel = Path(cp) / f"{cpv.split('/', 1)[1]}-{bid}.gpkg.tar"
            local_dest = pkgdir / local_rel
            local_dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(cached, local_dest)
            pkg_entries.append((chosen, local_rel, local_dest))
            wave1_atoms.append(f"={cpv}")
            if cp == "dev-libs/libffi":
                downloaded_libffi = local_dest

        if downloaded_libffi is not None:
            for codec, name in (("zst", "parity-zst-1.0"), ("xz_bcj", "parity-xz-bcj-1.0"), ("bz2", "parity-bz2-1.0"), ("gz", "parity-gz-1.0")):
                rel = Path("dev-libs") / name.rsplit("-", 1)[0] / f"{name}-1.gpkg.tar"
                dest = pkgdir / rel
                repack_real_gpkg(downloaded_libffi, dest, "dev-libs", name, codec)
                pkg_entries.append(({"CPV": f"dev-libs/{name}", "SLOT": "0", "BUILD_ID": "1", "DEFINED_PHASES": "-"}, rel, dest))
                wave1_atoms.append(f"=dev-libs/{name}")

    pkg_entries.extend(build_synthetic_parity_gpkgs(pkgdir))
    write_packages_index(pkgdir, pkg_entries)
    packages_idx_snapshot = (pkgdir / "Packages").read_text()

    nonroot_env = portage_nonroot_env()

    def merge_atoms(atoms, use_binpkg: bool, cfg_dir: Path = cfg):
        timings, outputs = {}, {}
        for side, root in (("ref", root_ref), ("nat", root_nat)):
            (pkgdir / "Packages").write_text(packages_idx_snapshot)
            env = {
                **os.environ, **nonroot_env, "PORTAGE_CONFIGROOT": str(cfg_dir), "ROOT": str(root),
                "PORTAGE_TMPDIR": str(tmpdir), "PORTAGE_INST_UID": str(os.getuid()), "PORTAGE_INST_GID": str(os.getgid()),
            }
            if side == "ref" and is_root:
                cmd = ["emerge", "--ignore-default-opts", "--color=n", "--config-root", str(cfg_dir), "--root", str(root), "-1", "--nodeps"]
            else:
                backend = "portage" if side == "ref" else "native"
                cmd = [str(mortis_bin), "weave", f"--merge={backend}", "--ignore-default-opts", "--config-root", str(cfg_dir), "--root", str(root), "-1"]
            if use_binpkg:
                cmd.extend(["-K", "--binpkg-respect-use=n"])
            t0 = time.monotonic()
            proc = run_cmd([*cmd, *atoms], env=env, check=True)
            timings[side], outputs[side] = time.monotonic() - t0, proc.stdout + "\n" + proc.stderr
        return timings, outputs

    t_a, _ = merge_atoms([*wave1_atoms, "=dev-libs/mortis-parity-lib-1.0", "=app-misc/mortis-parity-app-1.0"], True)
    print(f"  Phase A ({len(wave1_atoms) + 2} GPKGs): ref={t_a['ref']:.2f}s nat={t_a['nat']:.2f}s")

    for r in (root_ref, root_nat):
        (r / "etc/parity.conf").write_text("mode=user-edited\n")
        (r / "etc/env.d/99parity").write_text("PARITY=user-edited\n")
        for rel_cfg in ("etc/profile.d/gawk.sh", "etc/env.d/70less"):
            if (p := r / rel_cfg).is_file():
                p.write_text(p.read_text() + "\n# parity user edit\n")

    reinstalls = [a for a in wave1_atoms if a.startswith(("=sys-apps/gawk-", "=sys-apps/less-"))]
    t_b, _ = merge_atoms(["=dev-libs/mortis-parity-lib-2.0", *reinstalls], True)
    print(f"  Phase B (preserved-libs + merged-usr + CONFIG_PROTECT): ref={t_b['ref']:.2f}s nat={t_b['nat']:.2f}s")

    t_c, _ = merge_atoms(["app-misc/editor-wrapper"], False)
    print(f"  Phase C (real source merge_ebuild editor-wrapper): ref={t_c['ref']:.2f}s nat={t_c['nat']:.2f}s")

    t_h1a, _ = merge_atoms(["=app-misc/parity-hooks-1.0"], False)
    t_h1b, out_h1 = merge_atoms(["=app-misc/parity-hooks-2.0"], False)
    print(f"  Phase H1 (hooks + REPLACING_VERSIONS + T handoff + non-fatal postrm + elog): ref={t_h1a['ref']+t_h1b['ref']:.2f}s nat={t_h1a['nat']+t_h1b['nat']:.2f}s")

    t_h2, _ = merge_atoms(["=app-misc/parity-mask-1.0"], False, cfg_dir=cfg_h2)
    print(f"  Phase H2 (INSTALL_MASK + nodoc + sfperms): ref={t_h2['ref']:.2f}s nat={t_h2['nat']:.2f}s")

    diffs = diff_roots(root_ref, root_nat, check_ownership=is_root)
    for rel_chk, is_sym, label in (
        ("etc/._cfg0000_parity.conf", False, "/etc/._cfg0000_parity.conf"),
        ("usr/lib64/libparity.so.1.0.0", False, "preserved libparity.so.1.0.0"),
        ("usr/lib64/libparity.so.1", True, "preserved SONAME symlink libparity.so.1"),
    ):
        if not ((root_nat / rel_chk).is_symlink() if is_sym else (root_nat / rel_chk).is_file()):
            diffs.append(f"{label} missing in native root")
    handoff = root_nat / "usr/h1-handoff.txt"
    if not handoff.is_file() or handoff.read_text() != "token-from-prerm-1.0":
        diffs.append(f"H1 prerm->postrm T handoff mismatch: {handoff.read_text() if handoff.is_file() else 'missing'!r}")
    for token in ("Messages for app-misc/parity-hooks-2.0:", "h1-postinst-2.0-ok", "h1-postinst-2.0-warn", "h1-prerm-1.0"):
        if token not in out_h1["nat"]:
            diffs.append(f"H1 elog token {token!r} missing from mortis output")
    for masked in ("usr/share/doc/parity-mask-1.0/README", "usr/lib64/libfoo.la"):
        if (root_nat / masked).exists():
            diffs.append(f"H2 masked path still present: {masked}")
    suid = root_nat / "usr/bin/suid-tool"
    if not suid.is_file() or stat.S_IMODE(suid.stat().st_mode) != 0o4711:
        diffs.append(f"H2 sfperms expected 0o4711, got {oct(stat.S_IMODE(suid.stat().st_mode)) if suid.is_file() else 'missing'}")
    if is_root:
        for rel_bin, want in (("usr/bin/chage", 0o2755), ("usr/bin/passwd", 0o4755)):
            if (bp := root_nat / rel_bin).is_file() and stat.S_IMODE(bp.stat().st_mode) != want:
                diffs.append(f"{rel_bin} expected {oct(want)}, got {oct(stat.S_IMODE(bp.stat().st_mode))}")
    if diffs:
        print("\n".join(f"  [DIFF] {d}" for d in diffs[:30]) + (f"\n  ... +{len(diffs) - 30} more" if len(diffs) > 30 else ""))
        return diffs
    print("  [OK] Merge parity: 0 filesystem/VDB/hook/mask/preserved-libs/CONFIG_PROTECT diffs!")
    return []


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--mortis", type=Path, default=Path("target/release/mortis"))
    ap.add_argument("--suite", choices=("sat", "merge", "all"), default="all")
    ap.add_argument("--binhost", default=DEFAULT_BINHOST)
    ap.add_argument("--workdir", type=Path, default=None)
    ap.add_argument("--keep", action="store_true", help="keep workdir after completion")
    ap.add_argument("--strict-overlays", action="store_true", help="fail on uncached overlay ebuilds")
    ap.add_argument("--no-real-binpkgs", action="store_true", help="skip downloading Gentoo binhost GPKGs")
    args = ap.parse_args()
    mortis_bin = args.mortis.resolve()
    if not mortis_bin.is_file():
        print(f"error: mortis binary not found: {mortis_bin}", file=sys.stderr)
        return 2
    owned_tmp = args.workdir is None
    workdir = args.workdir or Path(tempfile.mkdtemp(prefix="mortis-portage-parity-"))
    workdir.mkdir(parents=True, exist_ok=True)
    os.chmod(workdir, 0o755)
    failures = []
    try:
        if args.suite in ("sat", "all"):
            failures.extend(run_sat_suite(mortis_bin, args.strict_overlays, workdir))
        if args.suite in ("merge", "all"):
            failures.extend(run_merge_suite(mortis_bin, args.binhost, workdir, args.no_real_binpkgs))
    finally:
        if owned_tmp and not args.keep:
            shutil.rmtree(workdir, ignore_errors=True)
        else:
            print(f"workdir preserved: {workdir}")
    if failures:
        print(f"\nFAILED ({len(failures)} issue(s))", file=sys.stderr)
        return 1
    print("\nALL PARITY CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
