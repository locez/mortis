#!/usr/bin/env python3
"""Live Gentoo Portage differential parity suite for mortis (Python 3 stdlib only).

Runs read-only SAT checks against the host/container Portage tree and isolated
merge parity checks inside temporary merged-usr roots under /tmp (never touches /).
"""

import argparse, concurrent.futures, hashlib, http.server, io, json, os, re, shutil, stat, struct, subprocess, sys
import tarfile, tempfile, threading, time, urllib.error, urllib.request
from collections import Counter
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from parity_extra import (
    compare_sat_case,
    host_profile_repos,
    parse_emerge_pv,
    portage_nonroot_env,
    probe_unroot,
    run_cmd,
    run_depclean_live_transaction,
    run_depclean_sat_parity,
    run_in_unroot,
    run_mtimedb_resume_parity,
    run_parallel_buffered,
    run_uncached_overlay_sat,
    setup_hook_overlay,
)
from parity_binhost_merge import run_binhost_merge_suite
from parity_matrix import run_matrix_suite
from parity_merge_deep import run_merge_deep_suite
from parity_merge_torture import run_merge_torture_suite
from parity_overlays_config import run_overlays_config_suite
from parity_sync import run_sync_parity_suite
from parity_tree import run_tree_parity_suite

DEFAULT_BINHOST = "https://distfiles.gentoo.org/releases/amd64/binpackages/23.0/x86-64"
USER_AGENT = "mortis-portage-parity/1 (https://github.com/locez/mortis)"
IGNORED_REL_PREFIXES = (
    "tmp/", "var/lib/gentoo/", "var/cache/edb/", "var/lib/portage/", "var/log/", "var/tmp/",
    "etc/ld.so.cache", "etc/profile.env", "etc/csh.env", "etc/env.d/00basic",
)
VDB_CHECK_KEYS = ("SIZE", "BINPKGMD5", "SLOT", "EAPI", "DEFINED_PHASES", "NEEDED.ELF.2", "CATEGORY", "PF", "INSTALL_MASK")
REAL_BINPKGS = (
    "app-arch/zstd", "sys-libs/zlib", "dev-libs/libffi", "sys-apps/gawk",
    "sys-apps/less", "app-misc/ca-certificates", "sys-apps/shadow",
    "net-misc/iputils", "dev-vcs/git",
)
DROP_DEPEND_KEYS = {"DEPEND", "RDEPEND", "BDEPEND", "IDEPEND", "PDEPEND"}


_DIGEST_KEYS = (
    ("BLAKE2B", "blake2b"),
    ("SHA512", "sha512"),
    ("SHA256", "sha256"),
    ("SHA1", "sha1"),
    ("MD5", "md5"),
)
_PACKAGES_INDEX_LOCK = threading.Lock()
_PACKAGES_INDEX_FETCHED: dict[tuple[str, str], Path] = {}


def fetch_url(url: str, dest: Path, *, force: bool = False):
    dest.parent.mkdir(parents=True, exist_ok=True)
    if not force and dest.is_file() and dest.stat().st_size > 0:
        return
    tmp = dest.with_name(f".{dest.name}.{os.getpid()}.{threading.get_ident()}.part")
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=60) as resp, open(tmp, "wb") as out:
                shutil.copyfileobj(resp, out, 128 * 1024)
            os.replace(tmp, dest)
            return
        except (urllib.error.URLError, TimeoutError, OSError):
            tmp.unlink(missing_ok=True)
            if attempt == 2:
                raise
            time.sleep(2.0 * (attempt + 1))


def verify_binpkg_file(path: Path, meta: dict | None, *, require_digest: bool = True) -> bool:
    """Validate file size and every supported Packages digest (BLAKE2B/SHA512/SHA256/SHA1/MD5)."""
    if not path.is_file():
        return False
    try:
        st = path.stat()
    except OSError:
        return False
    if st.st_size <= 0 or not meta:
        return False
    if "SIZE" in meta:
        try:
            want_size = int(meta["SIZE"])
        except (TypeError, ValueError):
            return False
        if want_size <= 0 or st.st_size != want_size:
            return False
    checks = []
    for key, algo in _DIGEST_KEYS:
        val = (meta.get(key) or "").strip().lower()
        if val:
            checks.append((algo, val, hashlib.new(algo)))
    if not checks:
        return not require_digest
    try:
        with open(path, "rb") as f:
            while chunk := f.read(128 * 1024):
                for _, _, hasher in checks:
                    hasher.update(chunk)
    except OSError:
        return False
    return all(hasher.hexdigest().lower() == want for _, want, hasher in checks)


def _safe_rel_cache_path(cache_dir: Path, rel_remote: str) -> Path:
    rel = Path(rel_remote.lstrip("/"))
    if not rel.parts or rel.is_absolute() or ".." in rel.parts:
        raise ValueError(f"unsafe binhost relative path: {rel_remote!r}")
    return cache_dir / rel


def fetch_packages_index(binhost: str, workdir: Path, *, force: bool = False) -> Path:
    """Fetch fresh binhost `Packages` index once per `(binhost, workdir)` inside ephemeral `workdir`."""
    base_url = binhost.rstrip("/")
    key = (base_url, str(workdir.resolve()))
    with _PACKAGES_INDEX_LOCK:
        cached = _PACKAGES_INDEX_FETCHED.get(key)
        if not force and cached is not None and cached.is_file() and cached.stat().st_size > 0:
            return cached
        slug = hashlib.sha256(base_url.encode()).hexdigest()[:12]
        dest = workdir / "binhost_index" / f"Packages-{slug}"
        fetch_url(f"{base_url}/Packages", dest, force=True)
        _PACKAGES_INDEX_FETCHED[key] = dest
        return dest


def fetch_binpkg_cached(binhost: str, rel_remote: str, meta: dict, cache_dir: Path) -> tuple[Path, bool]:
    """Fetch a `.gpkg.tar` using `cache_dir`, always validating size & digests against fresh `Packages`."""
    dest = _safe_rel_cache_path(cache_dir, rel_remote)
    if verify_binpkg_file(dest, meta, require_digest=True):
        try:
            os.utime(dest, None)
        except OSError:
            pass
        return dest, True
    dest.parent.mkdir(parents=True, exist_ok=True)
    url = f"{binhost.rstrip('/')}/{rel_remote.lstrip('/')}"
    tmp = dest.with_name(f".{dest.name}.{os.getpid()}.{threading.get_ident()}.part")
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=60) as resp, open(tmp, "wb") as out:
                shutil.copyfileobj(resp, out, 128 * 1024)
            if not verify_binpkg_file(tmp, meta, require_digest=False):
                raise RuntimeError(f"digest/size verification failed for downloaded {rel_remote} from {url}")
            os.replace(tmp, dest)
            return dest, False
        except (urllib.error.URLError, TimeoutError, OSError, RuntimeError):
            tmp.unlink(missing_ok=True)
            if attempt == 2:
                raise
            time.sleep(2.0 * (attempt + 1))
    raise RuntimeError(f"failed to fetch {url}")


def prune_binhost_cache(
    cache_dir: Path,
    *,
    max_age_days: int = 7,
    max_bytes: int = 1024 * 1024 * 1024,
    now: float | None = None,
) -> dict[str, int]:
    """Prune leftover `.part` temp files and stale/oversized `.gpkg.tar` files from `cache_dir`."""
    stats = {
        "pruned_files": 0,
        "pruned_bytes": 0,
        "pruned_parts": 0,
        "kept_files": 0,
        "kept_bytes": 0,
    }
    if max_age_days < 0:
        raise ValueError(f"max_age_days must be >= 0, got {max_age_days}")
    if max_bytes < 0:
        raise ValueError(f"max_bytes must be >= 0, got {max_bytes}")
    cache_dir = Path(cache_dir)
    if not cache_dir.is_dir():
        return stats

    now_ts = time.time() if now is None else float(now)
    cutoff = now_ts - max_age_days * 86400
    remaining: list[tuple[int, str, Path, int]] = []

    for dirpath, _dirnames, filenames in os.walk(cache_dir, topdown=True, followlinks=False):
        dp = Path(dirpath)
        for name in filenames:
            if not (name.endswith(".part") or name.endswith(".gpkg.tar")):
                continue
            path = dp / name
            try:
                st = os.lstat(path)
            except OSError:
                continue
            if not stat.S_ISREG(st.st_mode):
                continue
            if name.endswith(".part"):
                try:
                    path.unlink()
                except OSError:
                    continue
                stats["pruned_parts"] += 1
                continue
            if st.st_mtime < cutoff:
                try:
                    path.unlink()
                except OSError:
                    remaining.append((st.st_mtime_ns, str(path), path, st.st_size))
                else:
                    stats["pruned_files"] += 1
                    stats["pruned_bytes"] += st.st_size
            else:
                remaining.append((st.st_mtime_ns, str(path), path, st.st_size))

    remaining.sort(key=lambda item: (item[0], item[1]))
    total_bytes = sum(item[3] for item in remaining)
    for _mtime_ns, _key, path, size in remaining:
        if total_bytes > max_bytes:
            try:
                path.unlink()
            except OSError:
                stats["kept_files"] += 1
                stats["kept_bytes"] += size
            else:
                stats["pruned_files"] += 1
                stats["pruned_bytes"] += size
                total_bytes -= size
        else:
            stats["kept_files"] += 1
            stats["kept_bytes"] += size

    for dirpath, _dirnames, _filenames in os.walk(cache_dir, topdown=False, followlinks=False):
        dp = Path(dirpath)
        if dp == cache_dir or dp.is_symlink():
            continue
        try:
            dp.rmdir()
        except OSError:
            pass

    return stats


def hash_file(path: Path, algo: str) -> str:
    h = hashlib.new(algo)
    with open(path, "rb") as f:
        while chunk := f.read(128 * 1024):
            h.update(chunk)
    return h.hexdigest()


# --- Suite 1: Live SAT Solver Parity (emerge -pv vs mortis resolve --json) ---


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


# Cross-ecosystem real-package pools (autotools/C, meson/glib/gui, cmake, python, perl, rust/cli/editors).
# Filtered dynamically against /var/db/repos/gentoo and /var/db/pkg so Tier 1 adapts cleanly to stage3 & desktop hosts.
LIVE_ECOSYSTEM_POOLS = (
    ("gui-meson", ("x11-libs/libnotify", "x11-libs/cairo", "media-libs/harfbuzz", "dev-libs/glib", "dev-build/meson")),
    ("cmake", ("dev-build/cmake", "net-dns/c-ares", "dev-libs/json-c")),
    ("python", ("dev-python/requests", "dev-python/pip", "dev-python/packaging", "dev-lang/python")),
    ("perl", ("dev-perl/HTML-Parser", "dev-perl/URI", "dev-lang/perl")),
    ("rust-cli", ("sys-apps/ripgrep", "sys-apps/fd", "dev-vcs/git", "app-editors/vim", "app-misc/tmux", "app-misc/jq")),
    ("core-c", ("net-misc/curl", "net-misc/openssh", "dev-libs/openssl", "dev-libs/libxml2", "app-arch/zstd", "dev-libs/expat")),
)
LIVE_UNINSTALLED_CANDIDATES = (
    "dev-python/pip",
    "dev-vcs/git",
    "dev-build/cmake",
    "dev-build/meson",
    "app-editors/vim",
    "net-misc/curl",
    "app-editors/nano",
    "app-misc/screen",
    "app-misc/jq",
    "net-misc/wget",
    "sys-process/htop",
)


def _repo_has_pkg(cp: str, repo_root: Path = Path("/var/db/repos/gentoo")) -> bool:
    cat, pn = cp.split("/", 1)
    pkg_dir = repo_root / cat / pn
    return pkg_dir.is_dir() and any(pkg_dir.glob("*.ebuild"))


def _vdb_installed_pfs(cp: str, vdb_root: Path = Path("/var/db/pkg")) -> list[str]:
    cat, pn = cp.split("/", 1)
    cat_dir = vdb_root / cat
    if not cat_dir.is_dir():
        return []
    prefix = f"{pn}-"
    return sorted(
        p.name for p in cat_dir.iterdir()
        if p.is_dir() and p.name.startswith(prefix) and len(p.name) > len(prefix) and p.name[len(prefix)].isdigit()
    )


def _pick_live_pkg_scenarios() -> list[tuple[str, list[str], dict]]:
    eco_inst: dict[str, list[str]] = {}
    all_inst: list[str] = []
    for eco, cands in LIVE_ECOSYSTEM_POOLS:
        picks = [cp for cp in cands if _repo_has_pkg(cp) and _vdb_installed_pfs(cp)]
        if picks:
            eco_inst[eco] = picks
            all_inst.extend(cp for cp in picks if cp not in all_inst)
    uninstalled = [cp for cp in LIVE_UNINSTALLED_CANDIDATES if _repo_has_pkg(cp) and not _vdb_installed_pfs(cp)]
    out: list[tuple[str, list[str], dict]] = []

    if all_inst:
        pick = lambda idx: all_inst[idx % len(all_inst)]
        p0, p1, p2, p3, p4, p5 = (pick(i) for i in range(6))
        out.extend([
            (f"pkg-bare-dyn-n-{p0.split('/')[1]}", ["--dynamic-deps=n", p0], {}),
            (f"pkg-bare-dyn-y-{p0.split('/')[1]}", ["--dynamic-deps=y", p0], {}),
            (f"pkg-1-dyn-n-{p1.split('/')[1]}", ["-1", "--dynamic-deps=n", p1], {}),
            (f"pkg-1-dyn-y-{p1.split('/')[1]}", ["-1", "--dynamic-deps=y", p1], {}),
            (f"pkg-u1-dyn-n-{p2.split('/')[1]}", ["-u1", "--dynamic-deps=n", p2], {}),
            (f"pkg-u1-dyn-y-{p2.split('/')[1]}", ["-u1", "--dynamic-deps=y", p2], {}),
            (f"pkg-uDN1-dyn-n-{p3.split('/')[1]}", ["-uDN1", "--dynamic-deps=n", p3], {}),
            (f"pkg-uDN1-dyn-y-{p3.split('/')[1]}", ["-uDN1", "--dynamic-deps=y", p3], {}),
            (f"pkg-uDU1-dyn-n-{p4.split('/')[1]}", ["-uDU1", "--dynamic-deps=n", p4], {}),
            (f"pkg-uDU1-dyn-y-{p4.split('/')[1]}", ["-uDU1", "--dynamic-deps=y", p4], {}),
            (f"pkg-noreplace-inst-{p5.split('/')[1]}", ["-n", "--dynamic-deps=n", p5], {}),
            (f"pkg-1-bdeps-y-{p4.split('/')[1]}", ["-1", "--with-bdeps=y", "--dynamic-deps=n", p4], {}),
            (f"pkg-1-bdeps-n-{p1.split('/')[1]}", ["-1", "--with-bdeps=n", "--dynamic-deps=n", p1], {}),
        ])
        # One representative per active ecosystem (autotools/C, meson/gui, cmake, python, perl, rust/cli).
        eco_reps = [picks[0] for picks in eco_inst.values()]
        for eco, picks in eco_inst.items():
            rep = picks[0]
            out.append((f"eco-{eco}-uDN1-n-{rep.split('/')[1]}", ["-uDN1", "--dynamic-deps=n", rep], {}))
        # Multi-target non-deep & deep batches across ecosystems (matching multi-pkg weave workflows).
        if len(eco_reps) >= 2:
            batch3 = eco_reps[:3]
            out.extend([
                ("pkg-batch3-nondeep-dyn-n", ["-1", "--dynamic-deps=n", *batch3], {}),
                ("pkg-batch3-nondeep-dyn-y", ["-1", "--dynamic-deps=y", *batch3], {}),
                ("pkg-batch3-uD1-dyn-n", ["-uD1", "--dynamic-deps=n", *batch3], {}),
                ("pkg-batch3-uDU1-dyn-y", ["-uDU1", "--dynamic-deps=y", *batch3], {}),
            ])
        if len(eco_reps) >= 4:
            batch5 = eco_reps[:5]
            out.extend([
                ("pkg-batch5-eco-dyn-n", ["-1", "--dynamic-deps=n", *batch5], {}),
                ("pkg-batch5-eco-dyn-y", ["-1", "--dynamic-deps=y", *batch5], {}),
            ])

    for idx, upkg in enumerate(uninstalled[:3]):
        slug = upkg.split("/")[1]
        out.append((f"pkg-uninst-1-dyn-n-{slug}", ["-1", "--dynamic-deps=n", upkg], {}))
        if idx == 0:
            out.append((f"pkg-uninst-1-dyn-y-{slug}", ["-1", "--dynamic-deps=y", upkg], {}))
            out.append((f"pkg-uninst-noreplace-{slug}", ["-n", "--dynamic-deps=n", upkg], {}))
    if len(uninstalled) >= 2:
        out.append(("pkg-uninst-batch-dyn-n", ["-1", "--dynamic-deps=n", *uninstalled[:3]], {}))

    if _repo_has_pkg("dev-libs/expat"):
        out.append(("leaf-expat-use-env", ["-1", "--dynamic-deps=n", "dev-libs/expat"], {"USE": "examples"}))
    for leaf in ("app-arch/zstd", "dev-libs/expat"):
        if _repo_has_pkg(leaf):
            out.append((f"leaf-emptytree-{leaf.split('/')[1]}", ["-e", "-1", "--dynamic-deps=n", leaf], {}))
            break
    return out


def _run_live_binhost_sat(
    mortis_bin: Path, binhost: str, workdir: Path, skip_uncached_fn, jobs: int = 1
) -> list[str]:
    print(f"--- Suite 1b: Live Binhost SAT Parity ({binhost}) ---")
    try:
        idx_path = fetch_packages_index(binhost, workdir)
    except Exception as exc:
        msg = f"[live-binhost-fetch] failed to fetch {binhost}/Packages: {exc}"
        print(f"  [FAIL] {msg}")
        return [msg]

    sat_bin = workdir / "sat_binhost"
    shutil.rmtree(sat_bin, ignore_errors=True)
    cfg, loc_dir, srv_dir, pkgdir = sat_bin / "cfg", sat_bin / "loc", sat_bin / "srv", sat_bin / "pkgdir"
    for d in (cfg / "etc/portage", loc_dir, srv_dir, pkgdir):
        d.mkdir(parents=True, exist_ok=True)
    for item in Path("/etc/portage").iterdir():
        if item.name not in ("binrepos.conf", "make.conf"):
            os.symlink(item, cfg / "etc/portage" / item.name)
    raw_index = idx_path.read_text(errors="replace")
    (srv_dir / "Packages").write_text(raw_index)
    (loc_dir / "Packages").write_text(raw_index)

    # Pick real packages present in both the Gentoo repo and the binhost Packages index.
    by_cp = {}
    for st in parse_packages_index(raw_index):
        by_cp.setdefault(cpv_to_cp(st["CPV"]), []).append(st)
    avail = [
        cp for cp in (
            "dev-libs/expat", "app-arch/zstd", "sys-libs/zlib", "net-misc/curl",
            "dev-vcs/git", "app-editors/vim", "dev-build/cmake", "app-misc/jq",
        )
        if cp in by_cp and _repo_has_pkg(cp)
    ]

    # Build a small local PKGDIR catalog from the real binhost entries (dummy .gpkg.tar files for -k/-K SAT).
    local_blocks = []
    for cp in avail[:3]:
        entry = dict(by_cp[cp][-1])
        cpv, bid = entry["CPV"], entry.get("BUILD_ID", "1")
        rel = Path(cp) / f"{cpv.split('/', 1)[1]}-{bid}.gpkg.tar"
        dest = pkgdir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        payload = f"live-sat-dummy:{cpv}\n".encode()
        dest.write_bytes(payload)
        st = dest.stat()
        entry["PATH"] = rel.as_posix()
        entry["SIZE"] = str(st.st_size)
        entry["MD5"] = hashlib.md5(payload).hexdigest()
        entry["SHA1"] = hashlib.sha1(payload).hexdigest()
        entry["MTIME"] = str(int(st.st_mtime))
        local_blocks.append("\n".join(f"{k}: {v}" for k, v in entry.items()))
    (pkgdir / "Packages").write_text(
        f"VERSION: 0\nTIMESTAMP: 1700000000\nPACKAGES: {len(local_blocks)}\n\n" + "\n\n".join(local_blocks) + "\n"
    )

    class _BinHandler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=str(srv_dir), **kwargs)

        def log_message(self, format, *args):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _BinHandler)
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        orig_mc = Path("/etc/portage/make.conf").read_text() if Path("/etc/portage/make.conf").is_file() else ""
        (cfg / "etc/portage/make.conf").write_text(
            orig_mc
            + f'\nPKGDIR="{pkgdir}"\nPORTAGE_BINHOST=""\n'
            + 'FEATURES="${FEATURES} -news -binpkg-request-signature binpkg-ignore-signature"\n'
        )
        (cfg / "etc/portage/binrepos.conf").write_text(
            f"[parity-binhost]\npriority = 99\nsync-uri = http://127.0.0.1:{port}/\n"
            f"location = {loc_dir}\nverify-signature = false\n"
        )
        env = {**os.environ, **portage_nonroot_env()}
        emerge_env = {**env, "FEATURES": f"{env.get('FEATURES', '')} -news".strip()}
        cases = [
            ("binhost-world-uDNk-dyn-n", ["-uDNk", "--dynamic-deps=n", "@world"]),
            ("binhost-world-uDNk-dyn-y", ["-uDNk", "--dynamic-deps=y", "@world"]),
            ("binhost-world-uDNg-dyn-n", ["-uDNg", "--dynamic-deps=n", "@world"]),
            ("binhost-world-uDNg-dyn-y", ["-uDNg", "--dynamic-deps=y", "@world"]),
            ("binhost-world-uDNg-bdeps-y", ["-uDNg", "--with-bdeps=y", "--dynamic-deps=n", "@world"]),
            ("binhost-world-uDNG-dyn-n", ["-uDNG", "--dynamic-deps=n", "@world"]),
        ]
        for idx, cp in enumerate(avail[:3]):
            slug = cp.split("/")[1]
            cases.extend([
                (f"binhost-1k-use-n-{slug}", ["-1k", "--binpkg-respect-use=n", "--dynamic-deps=n", cp]),
                (f"binhost-1g-use-y-{slug}", ["-1g", "--binpkg-respect-use=y", "--dynamic-deps=n", cp]),
                (f"binhost-1g-use-n-{slug}", ["-1g", "--binpkg-respect-use=n", "--dynamic-deps=n", cp]),
                (f"binhost-1G-use-n-{slug}", ["-1G", "--binpkg-respect-use=n", "--dynamic-deps=n", cp]),
            ])
            if idx == 0:
                cases.append((f"binhost-1K-use-n-{slug}", ["-1K", "--binpkg-respect-use=n", "--dynamic-deps=n", cp]))
        tasks = []
        for name, flags in cases:
            e_cmd = ["emerge", "-pv", "--color=n", "--ignore-default-opts", "--config-root", str(cfg), *flags]
            m_cmd = [str(mortis_bin), "resolve", "--ignore-default-opts", "--config-root", str(cfg), "--json", *flags]
            tasks.append(
                lambda n=name, ec=e_cmd, mc=m_cmd: compare_sat_case(
                    n, ec, mc, emerge_env=emerge_env, mortis_env=env, skip_uncached_fn=skip_uncached_fn,
                )
            )
        failures: list[str] = []
        for res in run_parallel_buffered(tasks, jobs):
            failures.extend(res)
        return failures
    finally:
        srv.shutdown()
        srv.server_close()


def run_sat_suite(
    mortis_bin: Path,
    strict_overlays: bool,
    workdir: Path,
    binhost: str = "",
    no_real_binpkgs: bool = False,
    jobs: int = 1,
) -> list[str]:
    print("=== Suite 1: Live SAT Solver Parity (emerge -pv vs mortis resolve --json) ===")
    locs = repo_locations()
    skip_fn = None if strict_overlays else (lambda cpv, repo: is_uncached_overlay_cpv(cpv, repo, locs))
    scenarios = [
        ("world-uDN-dyn-n", ["-uDN", "--dynamic-deps=n", "@world"], {}),
        ("world-uDN-dyn-y", ["-uDN", "--dynamic-deps=y", "@world"], {}),
        ("world-uDU-dyn-n", ["-uDU", "--dynamic-deps=n", "@world"], {}),
        ("world-uDU-dyn-y", ["-uDU", "--dynamic-deps=y", "@world"], {}),
        ("world-u-dyn-n", ["-u", "--dynamic-deps=n", "@world"], {}),
        ("world-u-dyn-y", ["-u", "--dynamic-deps=y", "@world"], {}),
        ("world-bdeps-y-dyn-n", ["--with-bdeps=y", "-uDN", "--dynamic-deps=n", "@world"], {}),
        ("world-bdeps-y-dyn-y", ["--with-bdeps=y", "-uDN", "--dynamic-deps=y", "@world"], {}),
        ("world-bdeps-n-dyn-n", ["--with-bdeps=n", "-uDN", "--dynamic-deps=n", "@world"], {}),
        ("world-bdeps-n-dyn-y", ["--with-bdeps=n", "-uDN", "--dynamic-deps=y", "@world"], {}),
        *_pick_live_pkg_scenarios(),
    ]
    tasks = []
    for name, flags, extra_env in scenarios:
        env = {**os.environ, **extra_env}
        emerge_env = {**env, "FEATURES": f"{env.get('FEATURES', '')} -news".strip()}
        e_cmd = ["emerge", "-pv", "--color=n", "--ignore-default-opts", *flags]
        m_cmd = [str(mortis_bin), "resolve", "--ignore-default-opts", "--json", *flags]
        tasks.append(
            lambda n=name, ec=e_cmd, mc=m_cmd, ee=emerge_env, me=env: compare_sat_case(
                n, ec, mc, emerge_env=ee, mortis_env=me, skip_uncached_fn=skip_fn,
            )
        )
    failures: list[str] = []
    for res in run_parallel_buffered(tasks, jobs):
        failures.extend(res)
    if binhost and not no_real_binpkgs:
        failures.extend(_run_live_binhost_sat(mortis_bin, binhost, workdir, skip_fn, jobs=jobs))
    failures.extend(run_uncached_overlay_sat(mortis_bin, workdir))
    failures.extend(run_depclean_sat_parity(mortis_bin, jobs=jobs))
    return failures


# --- Suite 2: Live Native Merge Parity (Portage vs mortis --merge=native) ---


def _unwrap_clearsigned(text: str) -> str:
    """Strip an RFC 4880 PGP clearsign envelope (and dash-escaping) when present."""
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = norm.splitlines()
    start = 0
    while start < len(lines) and not lines[start].strip():
        start += 1
    if start >= len(lines) or lines[start].strip() != "-----BEGIN PGP SIGNED MESSAGE-----":
        return norm
    idx = start + 1
    while idx < len(lines) and lines[idx].strip():
        idx += 1
    if idx < len(lines):
        idx += 1  # skip blank separator after Hash/armor headers
    body: list[str] = []
    for line in lines[idx:]:
        if line.strip() == "-----BEGIN PGP SIGNATURE-----":
            break
        if line.startswith("- "):
            line = line[2:]
        body.append(line)
    return "\n".join(body)


def parse_packages_index(text: str):
    out = []
    body = _unwrap_clearsigned(text)
    for blk in re.split(r"\n[ \t]*\n+", body.strip()):
        d = {k.strip(): v.strip() for line in blk.splitlines() if ":" in line for k, v in [line.split(":", 1)]}
        if "CPV" in d:
            out.append(d)
    return out


def cpv_to_cp(cpv: str) -> str:
    cat, pf = cpv.split("/", 1)
    m = re.match(r"^(.*?)-\d", pf)
    return f"{cat}/{m.group(1)}" if m else cpv


def build_minimal_elf64(is_shared: bool, soname: str = "", needed="", runpath: str = "") -> bytes:
    """Valid ELF64 LE binary with PT_LOAD, PT_DYNAMIC, and section headers for scanelf."""
    dynstr, dyn_entries = b"\x00", []
    if soname:
        dyn_entries.append((14, len(dynstr)))
        dynstr += soname.encode() + b"\x00"
    needed_list = [needed] if isinstance(needed, str) and needed else list(needed or ())
    for dep in needed_list:
        dyn_entries.append((1, len(dynstr)))
        dynstr += dep.encode() + b"\x00"
    if runpath:
        dyn_entries.append((29, len(dynstr)))
        dynstr += runpath.encode() + b"\x00"
    dyn_off, strtab_off, shstr_off, sh_off = 0x100, 0x200, 0x300, 0x380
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


def make_tar_bytes(entries, tar_format: int = tarfile.PAX_FORMAT) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tar_format) as tf:
        for item in entries:
            ti = tarfile.TarInfo(item[1])
            ti.mtime = 1_700_000_000
            if item[0] == "dir":
                ti.type, ti.mode = tarfile.DIRTYPE, item[2]
                tf.addfile(ti)
            elif item[0] == "file":
                ti.type, ti.mode, ti.size = tarfile.REGTYPE, item[2], len(item[3])
                if len(item) > 4 and item[4]:
                    ti.pax_headers = {
                        f"SCHILY.xattr.{k}": v.decode("utf-8") if isinstance(v, bytes) else str(v)
                        for k, v in item[4].items()
                    }
                tf.addfile(ti, io.BytesIO(item[3]))
            elif item[0] == "sym":
                ti.type, ti.mode, ti.linkname = tarfile.SYMTYPE, 0o777, item[2]
                tf.addfile(ti)
            elif item[0] == "link":
                ti.type, ti.linkname = tarfile.LNKTYPE, item[2]
                tf.addfile(ti)
            elif item[0] == "fifo":
                ti.type, ti.mode = tarfile.FIFOTYPE, item[2]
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
    (root / "etc/env.d/00basic").write_text('LDPATH="/usr/lib64:/usr/lib"\nINFOPATH="/usr/share/info"\n')
    (root / "etc/ld.so.conf").write_text("/usr/lib64\n/usr/lib\n")


def _read_path_xattrs(p: Path, check_ownership: bool) -> tuple[tuple[str, bytes], ...]:
    if not hasattr(os, "listxattr"):
        return ()
    try:
        names = os.listxattr(p, follow_symlinks=False)
    except OSError:
        return ()
    out = []
    for k in sorted(names):
        if k in ("security.selinux", "security.evm", "security.ima") or k.startswith("trusted.overlay."):
            continue
        if k == "security.capability" and not check_ownership:
            continue
        if k.startswith(("user.", "system.posix_acl_")) or k == "security.capability":
            try:
                out.append((k, os.getxattr(p, k, follow_symlinks=False)))
            except OSError:
                pass
    return tuple(out)


def snapshot_tree(root: Path, check_ownership: bool, eprefix: str = "", check_xattrs: bool = True):
    entries, inodes = {}, {}
    pfx = eprefix.strip("/")
    ignored = IGNORED_REL_PREFIXES + (tuple(f"{pfx}/{x}" for x in IGNORED_REL_PREFIXES) if pfx else ())
    vdb_pfx = f"{pfx}/var/db/pkg/" if pfx else "var/db/pkg/"
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dp = Path(dirpath)
        for name in sorted(dirnames + filenames):
            p = dp / name
            rel = p.relative_to(root).as_posix()
            if rel.startswith(vdb_pfx) or rel == vdb_pfx.rstrip("/") or any(rel == x.rstrip("/") or rel.startswith(x) for x in ignored):
                continue
            st = os.lstat(p)
            mode = stat.S_IMODE(st.st_mode)
            if stat.S_ISLNK(st.st_mode):
                entries[rel] = ("sym", os.readlink(p))
            elif stat.S_ISDIR(st.st_mode):
                xattrs = _read_path_xattrs(p, check_ownership) if check_xattrs else ()
                rec = ("dir", mode, st.st_uid, st.st_gid) if check_ownership else ("dir", mode)
                entries[rel] = (*rec, xattrs) if xattrs else rec
            elif stat.S_ISREG(st.st_mode):
                xattrs = _read_path_xattrs(p, check_ownership) if check_xattrs else ()
                rec = ("reg", mode, hash_file(p, "sha256"), xattrs)
                entries[rel] = (*rec, st.st_uid, st.st_gid) if check_ownership else rec
                if st.st_nlink > 1:
                    inodes.setdefault((st.st_dev, st.st_ino), []).append(rel)
            else:
                entries[rel] = ("other", stat.S_IFMT(st.st_mode), mode)
    return entries, sorted(sorted(v) for v in inodes.values() if len(v) > 1)


def parse_contents_norm(path: Path) -> Counter:
    items: Counter = Counter()
    for lineno, line in enumerate(path.read_text(errors="replace").splitlines(), 1):
        if not line:
            continue
        if line.startswith(("dir ", "fif ", "dev ")):
            target = line[4:]
            if not target:
                raise ValueError(f"{path}:{lineno}: empty path in {line[:3]!r} CONTENTS line")
            items[(line[:3], target)] += 1
        elif line.startswith("obj "):
            parts = line[4:].rsplit(" ", 2)
            if len(parts) != 3 or not parts[0] or not parts[1]:
                raise ValueError(f"{path}:{lineno}: malformed obj CONTENTS line: {line!r}")
            items[("obj", parts[0], parts[1])] += 1
        elif line.startswith("sym "):
            body = line[4:]
            if " -> " not in body:
                raise ValueError(f"{path}:{lineno}: malformed sym CONTENTS line: {line!r}")
            left, right = body.split(" -> ", 1)
            rparts = right.rsplit(" ", 1)
            if len(rparts) != 2 or not left or not rparts[0]:
                raise ValueError(f"{path}:{lineno}: malformed sym CONTENTS line: {line!r}")
            items[("sym", left, rparts[0])] += 1
        else:
            raise ValueError(f"{path}:{lineno}: unknown CONTENTS line: {line!r}")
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


def diff_roots(
    root_ref: Path,
    root_nat: Path,
    check_ownership: bool,
    eprefix: str = "",
    extra_vdb_keys: tuple[str, ...] = (),
    ignore_vdb_keys: tuple[str, ...] = (),
    check_xattrs: bool = True,
) -> list[str]:
    e_ref, hl_ref = snapshot_tree(root_ref, check_ownership, eprefix=eprefix, check_xattrs=check_xattrs)
    e_nat, hl_nat = snapshot_tree(root_nat, check_ownership, eprefix=eprefix, check_xattrs=check_xattrs)
    diffs = (
        [f"missing in native: {p}" for p in sorted(set(e_ref) - set(e_nat))]
        + [f"extra in native: {p}" for p in sorted(set(e_nat) - set(e_ref))]
        + [f"fs mismatch {p}: ref={e_ref[p]} nat={e_nat[p]}" for p in sorted(set(e_ref) & set(e_nat)) if e_ref[p] != e_nat[p]]
    )
    if hl_ref != hl_nat:
        diffs.append(f"hardlink groups mismatch: ref={hl_ref} nat={hl_nat}")

    pfx = eprefix.strip("/")
    eroot_ref = root_ref / pfx if pfx else root_ref
    eroot_nat = root_nat / pfx if pfx else root_nat
    vdb_ref = {p.relative_to(eroot_ref / "var/db/pkg").as_posix(): p for p in (eroot_ref / "var/db/pkg").glob("*/*") if p.is_dir()}
    vdb_nat = {p.relative_to(eroot_nat / "var/db/pkg").as_posix(): p for p in (eroot_nat / "var/db/pkg").glob("*/*") if p.is_dir()}
    if set(vdb_ref) != set(vdb_nat):
        diffs.append(f"VDB pkg set mismatch: ref={sorted(vdb_ref)} nat={sorted(vdb_nat)}")
    for cpv in sorted(set(vdb_ref) & set(vdb_nat)):
        dr, dn = vdb_ref[cpv], vdb_nat[cpv]
        try:
            ref_contents = parse_contents_norm(dr / "CONTENTS")
            nat_contents = parse_contents_norm(dn / "CONTENTS")
        except ValueError as exc:
            diffs.append(f"VDB {cpv} invalid CONTENTS: {exc}")
        else:
            if ref_contents != nat_contents:
                diffs.append(f"VDB {cpv} CONTENTS mismatch")
        for key in (*VDB_CHECK_KEYS, *extra_vdb_keys):
            if key in ignore_vdb_keys:
                continue
            vr = (dr / key).read_text(errors="replace").strip() if (dr / key).is_file() else None
            vn = (dn / key).read_text(errors="replace").strip() if (dn / key).is_file() else None
            if vr != vn:
                diffs.append(f"VDB {cpv} {key} mismatch: ref={vr!r} nat={vn!r}")
        (mr, _), (mn, fresh_n) = parse_vdb_metadata(dr), parse_vdb_metadata(dn)
        if not fresh_n:
            diffs.append(f"VDB {cpv} native metadata #dir_mtime is stale or missing")
        if mr is not None:
            mr_cmp = {k: v for k, v in mr.items() if k not in ignore_vdb_keys}
            mn_cmp = {k: v for k, v in mn.items() if k not in ignore_vdb_keys}
            if mn_cmp != mr_cmp:
                m_diff = [
                    f"{k}: ref={mr_cmp.get(k)!r} nat={mn_cmp.get(k)!r}"
                    for k in sorted(set(mr_cmp) | set(mn_cmp))
                    if mr_cmp.get(k) != mn_cmp.get(k)
                ]
                diffs.append(f"VDB {cpv} #format=1 metadata mismatch: {m_diff[:5]}")

    pr, pn = eroot_ref / "var/lib/portage/config", eroot_nat / "var/lib/portage/config"
    if pr.is_file() != pn.is_file() or (
        pr.is_file() and sorted(pr.read_text().splitlines()) != sorted(pn.read_text().splitlines())
    ):
        rt = sorted(pr.read_text().splitlines()) if pr.is_file() else []
        nt = sorted(pn.read_text().splitlines()) if pn.is_file() else []
        diffs.append(f"var/lib/portage/config mismatch: ref={rt!r} nat={nt!r}")
    pr_reg, pn_reg = eroot_ref / "var/lib/portage/preserved_libs_registry", eroot_nat / "var/lib/portage/preserved_libs_registry"
    if pr_reg.is_file() or pn_reg.is_file():
        def load_reg(p: Path):
            txt = p.read_text().strip() if p.is_file() else ""
            return {k: (v[0], sorted(v[2])) for k, v in (json.loads(txt) if txt else {}).items()}
        if load_reg(pr_reg) != load_reg(pn_reg):
            diffs.append(f"preserved_libs_registry mismatch: ref={load_reg(pr_reg)} nat={load_reg(pn_reg)}")
    return diffs


def _run_core_merge_suite(
    mortis_bin: Path,
    binhost: str,
    workdir: Path,
    profile_target: Path,
    extra_profile_repos: str,
    *,
    no_real_binpkgs: bool = False,
    binhost_cache: Path | None = None,
    jobs: int = 1,
    allow_skips: bool = False,
) -> list[str]:
    print(f"=== Suite 2: Live Native Merge Parity (binhost={'disabled' if no_real_binpkgs else binhost}) ===")
    is_root = os.geteuid() == 0
    in_unroot = os.environ.get("MORTIS_IN_UNROOT") == "1"
    if is_root and in_unroot:
        mode_desc = "root (unroot namespace, reference=emerge -1)"
    elif is_root:
        mode_desc = "root (reference=emerge -1)"
    else:
        mode_desc = "non-root (reference=mortis --merge=portage)"
    print(f"  running as {mode_desc}")

    cache_dir = binhost_cache if binhost_cache is not None else (workdir / "cache")
    pkgdir, cfg, cfg_h2 = workdir / "pkgdir", workdir / "cfg", workdir / "cfg_h2"
    root_ref, root_nat, tmpdir, overlay = workdir / "root_ref", workdir / "root_nat", workdir / "tmp", workdir / "parity_ov"
    shutil.rmtree(pkgdir, ignore_errors=True)
    for d in (cache_dir, pkgdir, workdir / "distfiles", tmpdir):
        d.mkdir(parents=True, exist_ok=True)
    for r in (root_ref, root_nat):
        shutil.rmtree(r, ignore_errors=True)
        init_merged_usr_root(r)
    setup_hook_overlay(overlay)

    repos_txt = (
        f"[DEFAULT]\nmain-repo = gentoo\n\n[gentoo]\nlocation = /var/db/repos/gentoo\n\n"
        f"[parity-ov]\nlocation = {overlay}\npriority = 50\n{extra_profile_repos}"
    )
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
        t_dl = time.monotonic()
        idx_path = fetch_packages_index(binhost, workdir)
        by_cp = {}
        for st in parse_packages_index(idx_path.read_text(errors="replace")):
            by_cp.setdefault(cpv_to_cp(st["CPV"]), []).append(st)

        selected = []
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
            selected.append((cp, cpv, bid, chosen, rel_remote))

        def _fetch_one(item):
            cp, cpv, bid, chosen, rel_remote = item
            cached, hit = fetch_binpkg_cached(binhost, rel_remote, chosen, cache_dir)
            return cp, cpv, bid, chosen, cached, hit

        if jobs > 1 and len(selected) > 1:
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(jobs, len(selected))) as ex:
                fetched = list(ex.map(_fetch_one, selected))
        else:
            fetched = [_fetch_one(it) for it in selected]

        cache_hits = 0
        for cp, cpv, bid, chosen, cached, hit in fetched:
            if hit:
                cache_hits += 1
            local_rel = Path(cp) / f"{cpv.split('/', 1)[1]}-{bid}.gpkg.tar"
            local_dest = pkgdir / local_rel
            local_dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(cached, local_dest)
            pkg_entries.append((chosen, local_rel, local_dest))
            wave1_atoms.append(f"={cpv}")
            if cp == "dev-libs/libffi":
                downloaded_libffi = local_dest
        print(
            f"  Fetched {len(fetched)} real GPKGs "
            f"({cache_hits} cached, {len(fetched) - cache_hits} downloaded) in {time.monotonic() - t_dl:.1f}s"
        )

        if downloaded_libffi is not None:
            for codec, name in (("zst", "parity-zst-1.0"), ("xz_bcj", "parity-xz-bcj-1.0"), ("bz2", "parity-bz2-1.0"), ("gz", "parity-gz-1.0")):
                rel = Path("dev-libs") / name.rsplit("-", 1)[0] / f"{name}-1.gpkg.tar"
                dest = pkgdir / rel
                repack_real_gpkg(downloaded_libffi, dest, "dev-libs", name, codec)
                pkg_entries.append(({"CPV": f"dev-libs/{name}", "SLOT": "0", "BUILD_ID": "1", "DEFINED_PHASES": "-"}, rel, dest))
                wave1_atoms.append(f"=dev-libs/{name}")
        elif allow_skips:
            print("  [SKIP] real-GPKG codec repack (zst/xz_bcj/bz2/gz): dev-libs/libffi missing from binhost")
        else:
            msg = "[Suite2-codec-repack] dev-libs/libffi missing from binhost (pass --allow-skips to allow)"
            print(f"  [FAIL] {msg}")
            return [msg]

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


def run_merge_suite(
    mortis_bin: Path,
    binhost: str,
    workdir: Path,
    no_real_binpkgs: bool = False,
    binhost_cache: Path | None = None,
    jobs: int = 1,
    allow_skips: bool = False,
) -> list[str]:
    profile_target = Path("/var/db/repos/gentoo/profiles/default/linux/amd64/23.0")
    if not profile_target.is_dir():
        return [f"missing Gentoo profile at {profile_target}"]
    locs = repo_locations()
    extra_profile_repos = "".join(
        f"\n[{rname}]\nlocation = {rloc}\npriority = -9999\nauto-sync = no\n"
        for rname, rloc in host_profile_repos(locs)
        if rname not in ("gentoo", "parity-ov")
    )
    torture_helpers = {
        "build_gpkg": build_gpkg,
        "build_minimal_elf64": build_minimal_elf64,
        "cpv_to_cp": cpv_to_cp,
        "diff_roots": diff_roots,
        "init_merged_usr_root": init_merged_usr_root,
        "make_tar_bytes": make_tar_bytes,
        "write_packages_index": write_packages_index,
        "xform_bytes": xform_bytes,
    }
    torture_jobs = min(jobs, 2) if jobs > 1 else 1
    sub_tasks = [
        lambda: _run_core_merge_suite(
            mortis_bin, binhost, workdir, profile_target, extra_profile_repos,
            no_real_binpkgs=no_real_binpkgs, binhost_cache=binhost_cache, jobs=jobs,
            allow_skips=allow_skips,
        ),
        lambda: run_depclean_live_transaction(mortis_bin, workdir),
        lambda: run_mtimedb_resume_parity(mortis_bin, workdir, locs),
        lambda: run_merge_torture_suite(
            mortis_bin, workdir, profile_target, extra_profile_repos, torture_helpers, jobs=torture_jobs,
        ),
        lambda: run_merge_deep_suite(mortis_bin, workdir, profile_target, extra_profile_repos, torture_helpers),
    ]
    failures: list[str] = []
    for res in run_parallel_buffered(sub_tasks, min(jobs, 4)):
        failures.extend(res)
    return failures


def _is_root_safe_traversable_dir(path: Path) -> bool:
    """Return True iff `path` and every ancestor/symlink up to `/` satisfies
    `docs/HOOKS.md` §2.5 `OwnerPolicy::ROOT` (`uid == 0`, `(mode & 0o022) == 0`)
    and other-execute traversal (`(mode & 0o001) != 0`) for user `portage`."""
    if not path.is_absolute():
        return False

    def _safe_dir(st: os.stat_result) -> bool:
        return (
            stat.S_ISDIR(st.st_mode)
            and st.st_uid == 0
            and (st.st_mode & 0o022) == 0
            and (st.st_mode & 0o001) != 0
        )

    try:
        if not _safe_dir(os.lstat("/")):
            return False
    except OSError:
        return False
    pending = [p for p in path.parts[1:] if p not in ("", ".")]
    cur = Path("/")
    hops = 0
    while pending:
        seg = pending.pop(0)
        if seg == "..":
            cur = cur.parent
            continue
        nxt = cur / seg
        try:
            st = os.lstat(nxt)
        except OSError:
            return False
        if stat.S_ISLNK(st.st_mode):
            hops += 1
            if hops > 40 or st.st_uid != 0:
                return False
            try:
                target = Path(os.readlink(nxt))
            except OSError:
                return False
            if target.is_absolute():
                cur = Path("/")
            tgt_parts = [p for p in target.parts if p not in ("", "/", ".")]
            pending = tgt_parts + pending
            continue
        if not _safe_dir(st):
            return False
        cur = nxt
    return True


def _make_default_workdir(prefix: str = "mortis-portage-parity-") -> Path:
    """Create the default temporary workdir.

    When running as `euid == 0` (e.g. `gentoo/stage3:latest` CI), `/tmp` (`1777`)
    is intentionally rejected by `mortis`'s `OwnerPolicy::ROOT` ancestor check
    (`docs/HOOKS.md` §2.5). Pick a root-safe, `portage`-traversable parent such as
    `/var/cache` instead so `--autounmask-write` and Portage privilege drops both work.
    """
    if os.geteuid() == 0:
        candidates: list[Path] = []
        for raw in (tempfile.gettempdir(), "/var/cache", "/var/lib", "/run"):
            cand = Path(raw)
            if cand not in candidates:
                candidates.append(cand)
        for cand in candidates:
            if not _is_root_safe_traversable_dir(cand):
                continue
            try:
                return Path(tempfile.mkdtemp(prefix=prefix, dir=str(cand))).resolve()
            except OSError:
                continue
    return Path(tempfile.mkdtemp(prefix=prefix)).resolve()


def main(argv: list[str] | None = None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--mortis", type=Path, default=Path("target/release/mortis"))
    ap.add_argument("--suite", choices=("sat", "matrix", "overlays-config", "sync", "merge", "binhost-merge", "tree", "depclean", "all"), default="all")
    ap.add_argument(
        "--binhost",
        default=DEFAULT_BINHOST,
        help="Gentoo binhost base URL (e.g. https://mirrors.ustc.edu.cn/gentoo/releases/amd64/binpackages/23.0/x86-64)",
    )
    ap.add_argument("--binhost-cache", type=Path, default=None, help="persistent digest-validated cache dir for binhost .gpkg.tar downloads")
    ap.add_argument(
        "--prune-binhost-cache",
        action="store_true",
        help="prune stale .gpkg.tar & .part files from --binhost-cache after suites finish",
    )
    ap.add_argument(
        "--binhost-cache-max-age-days",
        type=int,
        default=7,
        help="max age in days for cached .gpkg.tar files when pruning --binhost-cache (default: 7)",
    )
    ap.add_argument(
        "--binhost-cache-max-mib",
        type=int,
        default=1024,
        help="max total size in MiB for cached .gpkg.tar files when pruning --binhost-cache (default: 1024)",
    )
    ap.add_argument(
        "-j", "--jobs",
        type=int,
        default=min(os.cpu_count() or 1, 4),
        help="max parallel worker count across independent parity checks (1 = sequential debug; default: min(cpu_count, 4))",
    )
    ap.add_argument("--workdir", type=Path, default=None)
    ap.add_argument("--keep", action="store_true", help="keep workdir after completion")
    ap.add_argument("--strict-overlays", action="store_true", help="fail on uncached overlay ebuilds")
    ap.add_argument("--no-real-binpkgs", action="store_true", help="skip downloading Gentoo binhost GPKGs")
    ap.add_argument(
        "--allow-skips",
        action="store_true",
        help="allow skipping checks when optional host tools or binhost packages are unavailable",
    )
    ap.add_argument(
        "--unroot",
        choices=("auto", "always", "never"),
        default="auto",
        help="run --suite merge inside sys-apps/unroot rootless namespace for real emerge parity when non-root (default: auto)",
    )
    ap.add_argument(
        "--unroot-root",
        type=Path,
        default=None,
        help="custom unpacked rootfs directory for unroot enter (default: ephemeral read-only host bind rootfs)",
    )
    args = ap.parse_args(argv)
    if args.jobs < 1:
        print(f"error: --jobs must be >= 1, got {args.jobs}", file=sys.stderr)
        return 2
    if args.binhost_cache_max_age_days < 0:
        print(f"error: --binhost-cache-max-age-days must be >= 0, got {args.binhost_cache_max_age_days}", file=sys.stderr)
        return 2
    if args.binhost_cache_max_mib < 1:
        print(f"error: --binhost-cache-max-mib must be >= 1, got {args.binhost_cache_max_mib}", file=sys.stderr)
        return 2
    mortis_bin = args.mortis.resolve()
    if not mortis_bin.is_file():
        print(f"error: mortis binary not found: {mortis_bin}", file=sys.stderr)
        return 2

    unroot_root = None
    if args.unroot_root is not None:
        unroot_root = args.unroot_root.resolve()
        if not unroot_root.is_dir():
            print(f"error: --unroot-root directory not found: {unroot_root}", file=sys.stderr)
            return 2
        if unroot_root == Path("/"):
            print("error: --unroot-root must name a distinct root filesystem (not /)", file=sys.stderr)
            return 2

    in_unroot = os.environ.get("MORTIS_IN_UNROOT") == "1"
    is_subsuite = os.environ.get("MORTIS_UNROOT_SUBSUITE") == "1"
    clean_workdir_inner = os.environ.get("MORTIS_UNROOT_CLEAN_WORKDIR") == "1"
    want_unroot_for_merge = (
        args.suite in ("merge", "binhost-merge", "all")
        and args.unroot != "never"
        and not in_unroot
        and os.geteuid() != 0
    )
    want_unroot_whole = (
        args.suite not in ("merge", "binhost-merge", "all")
        and args.unroot == "always"
        and not in_unroot
        and os.geteuid() != 0
    )

    unroot_probe = None
    if want_unroot_for_merge or want_unroot_whole:
        unroot_probe = probe_unroot()
        if not unroot_probe["available"]:
            if args.unroot == "always":
                print(f"error: --unroot=always requested but unroot is unavailable: {unroot_probe['reason']}", file=sys.stderr)
                return 2
            unroot_probe = None

    if os.geteuid() == 0:
        # Ensure directories/files created under workdir are never group/world-writable
        # even if the host/container inherited a permissive umask (e.g. 0002).
        prev_umask = os.umask(0o022)
        os.umask(prev_umask | 0o022)

    owned_tmp = args.workdir is None
    workdir = args.workdir.resolve() if args.workdir is not None else _make_default_workdir()
    workdir.mkdir(parents=True, exist_ok=True)
    os.chmod(workdir, 0o755)
    script_path = Path(__file__).resolve()
    extra_repo_locs = list(repo_locations().values())
    binhost_cache = args.binhost_cache.resolve() if args.binhost_cache is not None else None
    if binhost_cache is not None:
        binhost_cache.mkdir(parents=True, exist_ok=True)
    exec_unroot = lambda suite, subsuite: run_in_unroot(
        script_path, mortis_bin, workdir, suite,
        binhost=args.binhost, no_real_binpkgs=args.no_real_binpkgs,
        strict_overlays=args.strict_overlays, unroot_root=unroot_root,
        clean_workdir=owned_tmp and not args.keep, subsuite=subsuite,
        extra_repo_locs=extra_repo_locs, probe=unroot_probe,
        binhost_cache=binhost_cache, jobs=args.jobs, allow_skips=args.allow_skips,
    )
    failures = []
    try:
        if want_unroot_whole and unroot_probe is not None:
            rc, err = exec_unroot(args.suite, False)
            if err:
                print(f"error: {err}", file=sys.stderr)
                return 2
            return rc

        if args.suite in ("sat", "all"):
            failures.extend(run_sat_suite(mortis_bin, args.strict_overlays, workdir, args.binhost, args.no_real_binpkgs, jobs=args.jobs))
        if args.suite in ("matrix", "all"):
            failures.extend(run_matrix_suite(mortis_bin, workdir, jobs=args.jobs))
        if args.suite == "all" and args.jobs > 1:
            ov_jobs = max(1, args.jobs // 2)
            tree_jobs = max(1, args.jobs - 1)
            mid_tasks = [
                lambda: run_overlays_config_suite(mortis_bin, workdir, jobs=ov_jobs),
                lambda: run_sync_parity_suite(mortis_bin, workdir, allow_skips=args.allow_skips),
                lambda: run_tree_parity_suite(mortis_bin, workdir, jobs=tree_jobs),
            ]
            for res in run_parallel_buffered(mid_tasks, min(args.jobs, len(mid_tasks))):
                failures.extend(res)
        else:
            if args.suite in ("overlays-config", "all"):
                failures.extend(run_overlays_config_suite(mortis_bin, workdir, jobs=args.jobs))
            if args.suite in ("sync", "all"):
                failures.extend(run_sync_parity_suite(mortis_bin, workdir, allow_skips=args.allow_skips))
            if args.suite in ("tree", "all"):
                failures.extend(run_tree_parity_suite(mortis_bin, workdir, jobs=args.jobs))
        if args.suite in ("merge", "all"):
            ran_merge_in_unroot = False
            if want_unroot_for_merge and unroot_probe is not None:
                rc, err = exec_unroot("merge", args.suite == "all")
                if err is not None:
                    if args.unroot == "always":
                        print(f"error: {err}", file=sys.stderr)
                        return 2
                    print(f"[unroot] {err}; falling back to non-root --merge=portage")
                else:
                    ran_merge_in_unroot = True
                    if args.suite == "merge":
                        return rc
                    if rc != 0:
                        failures.append(f"unroot merge suite failed (rc={rc})")
            if not ran_merge_in_unroot:
                failures.extend(
                    run_merge_suite(
                        mortis_bin, args.binhost, workdir, args.no_real_binpkgs,
                        binhost_cache=binhost_cache, jobs=args.jobs, allow_skips=args.allow_skips,
                    )
                )
        if args.suite == "binhost-merge":
            if want_unroot_for_merge and unroot_probe is not None:
                rc, err = exec_unroot("binhost-merge", False)
                if err is not None:
                    if args.unroot == "always":
                        print(f"error: {err}", file=sys.stderr)
                        return 2
                    print(f"[unroot] {err}; falling back to non-root --merge=portage")
                else:
                    return rc
            bh_helpers = {
                "cpv_to_cp": cpv_to_cp,
                "diff_roots": diff_roots,
                "fetch_binpkg_cached": fetch_binpkg_cached,
                "fetch_packages_index": fetch_packages_index,
                "fetch_url": fetch_url,
                "init_merged_usr_root": init_merged_usr_root,
                "parse_packages_index": parse_packages_index,
                "repo_locations": repo_locations,
                "write_packages_index": write_packages_index,
            }
            failures.extend(
                run_binhost_merge_suite(
                    mortis_bin, args.binhost, workdir, binhost_cache, bh_helpers,
                    jobs=args.jobs, allow_skips=args.allow_skips,
                )
            )
        if args.suite == "depclean":
            failures.extend(run_depclean_sat_parity(mortis_bin, jobs=args.jobs))
            failures.extend(run_depclean_live_transaction(mortis_bin, workdir))
    finally:
        if args.prune_binhost_cache and binhost_cache is not None and not in_unroot:
            stats = prune_binhost_cache(
                binhost_cache,
                max_age_days=args.binhost_cache_max_age_days,
                max_bytes=args.binhost_cache_max_mib * 1024 * 1024,
            )
            mib = 1024 * 1024
            print(
                f"[binhost-cache] pruned {stats['pruned_files']} stale gpkg(s) "
                f"({stats['pruned_bytes'] / mib:.1f} MiB), {stats['pruned_parts']} temp file(s); "
                f"kept {stats['kept_files']} gpkg(s) ({stats['kept_bytes'] / mib:.1f} MiB)"
            )
        if in_unroot:
            if clean_workdir_inner:
                for child in list(workdir.iterdir()):
                    if child.is_dir() and not child.is_symlink():
                        shutil.rmtree(child, ignore_errors=True)
                    else:
                        child.unlink(missing_ok=True)
        elif owned_tmp and not args.keep:
            shutil.rmtree(workdir, ignore_errors=True)
        else:
            print(f"workdir preserved: {workdir}")
    if failures:
        if not is_subsuite:
            for item in failures:
                print(f"  [FAIL] {item}", file=sys.stderr)
            print(f"\nFAILED ({len(failures)} issue(s))", file=sys.stderr)
        return 1
    if not is_subsuite:
        print("\nALL PARITY CHECKS PASSED")
    return 0


if __name__ == "__main__":
    sys.exit(main())
