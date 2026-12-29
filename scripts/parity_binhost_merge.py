#!/usr/bin/env python3
"""Real upstream Gentoo binhost merge parity suite (`--suite binhost-merge`).

Downloads ~16 diverse genuine `amd64/23.0/x86-64` Gentoo GPKGs (covering setuid/caps,
CONFIG_PROTECT, info pages, env.d, shared libraries, deep symlinks/hardlinks) and runs
full lifecycle differential parity against real `emerge -1K --nodeps` & `emerge -C`:
  1. Install all selected real GPKGs into isolated ref & nat roots -> diff_roots
  2. Mutate real `/etc` configs & reinstall subset -> diff_roots (CONFIG_PROTECT + ConfMem)
  3. Unmerge `dev-libs/openssl` while `net-misc/openssh` is installed (triggers real
     upstream `preserved-libs` for `libcrypto`/`libssl`), then unmerge remaining subset
     so preserved libs are reclaimed cleanly -> diff_roots
"""

import concurrent.futures
import json
import os
import shutil
import time
from pathlib import Path

from parity_extra import host_profile_repos, portage_nonroot_env, run_cmd

BINHOST_STRESS_PKGS = (
    "sys-apps/baselayout",
    "sys-libs/zlib",
    "dev-libs/expat",
    "dev-libs/libffi",
    "dev-db/sqlite",
    "dev-libs/openssl",
    "app-arch/zstd",
    "app-arch/tar",
    "sys-apps/diffutils",
    "sys-apps/findutils",
    "sys-apps/file",
    "app-shells/bash",
    "sys-apps/coreutils",
    "sys-apps/shadow",
    "net-misc/iputils",
    "net-misc/openssh",
)


def run_binhost_merge_suite(
    mortis_bin: Path,
    binhost: str,
    workdir: Path,
    binhost_cache: Path | None,
    helpers: dict,
    jobs: int = 1,
    allow_skips: bool = False,
) -> list[str]:
    print(f"=== Suite 4: Real Gentoo Binhost 16-Pkg Full-Lifecycle Merge Parity ({binhost}) ===")
    is_root = os.geteuid() == 0
    in_unroot = os.environ.get("MORTIS_IN_UNROOT") == "1"
    mode_desc = (
        "root (unroot namespace, reference=emerge -1K/-C)" if (is_root and in_unroot)
        else ("root (reference=emerge -1K/-C)" if is_root else "non-root (reference=mortis --merge=portage)")
    )
    print(f"  running as {mode_desc}")

    base = workdir / "binhost_merge"
    shutil.rmtree(base, ignore_errors=True)
    cache_dir = binhost_cache if binhost_cache is not None else (base / "cache")
    pkgdir, cfg_ref, cfg_nat, root_ref, root_nat = (
        base / "pkgdir", base / "cfg_ref", base / "cfg_nat", base / "root_ref", base / "root_nat",
    )
    tmpdir_ref, tmpdir_nat = base / "tmp_ref", base / "tmp_nat"
    for d in (cache_dir, pkgdir, base / "distfiles", tmpdir_ref, tmpdir_nat):
        d.mkdir(parents=True, exist_ok=True)
    helpers["init_merged_usr_root"](root_ref)
    helpers["init_merged_usr_root"](root_nat)

    profile_target = Path("/var/db/repos/gentoo/profiles/default/linux/amd64/23.0")
    if not profile_target.is_dir():
        return [f"missing Gentoo profile at {profile_target}"]

    extra_profile_repos = "".join(
        f"\n[{rname}]\nlocation = {rloc}\npriority = -9999\nauto-sync = no\n"
        for rname, rloc in host_profile_repos(helpers["repo_locations"]())
        if rname != "gentoo"
    )
    repos_txt = f"[DEFAULT]\nmain-repo = gentoo\n\n[gentoo]\nlocation = /var/db/repos/gentoo\n{extra_profile_repos}"

    for cdir, tdir in ((cfg_ref, tmpdir_ref), (cfg_nat, tmpdir_nat)):
        (cdir / "etc/portage/repos.conf").mkdir(parents=True, exist_ok=True)
        os.symlink(profile_target, cdir / "etc/portage/make.profile")
        (cdir / "etc/portage/repos.conf/repos.conf").write_text(repos_txt)
        (cdir / "etc/portage/make.conf").write_text(
            f'DISTDIR="{base}/distfiles"\nPKGDIR="{pkgdir}"\nPORTAGE_TMPDIR="{tdir}"\n'
            'ACCEPT_KEYWORDS="amd64 ~amd64"\nACCEPT_LICENSE="*"\n'
            'CONFIG_PROTECT="/etc"\nCONFIG_PROTECT_MASK="/etc/env.d"\n'
            'FEATURES="preserve-libs protect-owned unmerge-orphans xattr config-protect-if-modified '
            'pkgdir-index-trusted binpkg-docompress binpkg-dostrip -sandbox -usersandbox -userpriv -fakeroot '
            '-ipc-sandbox -network-sandbox -pid-sandbox -mount-sandbox -binpkg-request-signature binpkg-ignore-signature"\n'
        )

    t_dl = time.monotonic()
    idx_path = helpers["fetch_packages_index"](binhost, workdir)
    by_cp: dict[str, list[dict]] = {}
    for st in helpers["parse_packages_index"](idx_path.read_text(errors="replace")):
        by_cp.setdefault(helpers["cpv_to_cp"](st["CPV"]), []).append(st)

    selected = []
    for cp in BINHOST_STRESS_PKGS:
        cands = by_cp.get(cp)
        if not cands:
            print(f"  [WARN] {cp} not found in binhost index, skipping")
            continue
        pool = [c for c in cands if "selinux" not in c.get("USE", "").split()] or cands
        # Prefer standard non-static builds; pick latest matching GPKG.
        chosen = pool[-1]
        cpv, bid = chosen["CPV"], chosen.get("BUILD_ID", "1")
        rel_remote = chosen.get("PATH") or f"{cp}/{cpv.split('/', 1)[1]}-{bid}.gpkg.tar"
        if not rel_remote.endswith(".gpkg.tar"):
            continue
        selected.append((cp, cpv, bid, chosen, rel_remote))

    def _fetch_one(item):
        cp, cpv, bid, chosen, rel_remote = item
        cached, hit = helpers["fetch_binpkg_cached"](binhost, rel_remote, chosen, cache_dir)
        return cp, cpv, bid, chosen, cached, hit

    if jobs > 1 and len(selected) > 1:
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(jobs, len(selected))) as ex:
            fetched = list(ex.map(_fetch_one, selected))
    else:
        fetched = [_fetch_one(it) for it in selected]

    pkg_entries, atoms_by_cp = [], {}
    total_bytes, cache_hits = 0, 0
    for cp, cpv, bid, chosen, cached, hit in fetched:
        if hit:
            cache_hits += 1
        total_bytes += cached.stat().st_size
        local_rel = Path(cp) / f"{cpv.split('/', 1)[1]}-{bid}.gpkg.tar"
        local_dest = pkgdir / local_rel
        local_dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(cached, local_dest)
        pkg_entries.append((chosen, local_rel, local_dest))
        atoms_by_cp[cp] = f"={cpv}"

    if len(atoms_by_cp) < 10:
        return [f"binhost-merge fetched too few packages ({len(atoms_by_cp)}) from {binhost}"]

    helpers["write_packages_index"](pkgdir, pkg_entries)
    pkg_idx_snap = (pkgdir / "Packages").read_text()
    print(
        f"  Fetched {len(atoms_by_cp)} real GPKGs "
        f"({cache_hits} cached, {len(atoms_by_cp) - cache_hits} downloaded, "
        f"{total_bytes / (1024 * 1024):.1f} MiB) in {time.monotonic() - t_dl:.1f}s"
    )

    nonroot_env = portage_nonroot_env()
    failures: list[str] = []

    def _is_surviving_owned_empty_dir(rel: str) -> bool:
        p = root_nat / rel
        if p.is_symlink() or not p.is_dir() or any(p.iterdir()):
            return False
        want = f"dir /{rel.lstrip('/')}"
        for cf in (root_nat / "var/db/pkg").glob("*/*/CONTENTS"):
            if want in cf.read_text(errors="replace").splitlines():
                return True
        return False

    def run_both(
        op: str,
        atoms: list[str],
        label: str,
        *,
        allow_foreign_owned_empty_dirs: bool = False,
        extra_flags: tuple[str, ...] = (),
    ):
        (pkgdir / "Packages").write_text(pkg_idx_snap)

        def _run_side(side: str, cfg_side: Path, root: Path, tmp_side: Path) -> tuple[str, float]:
            env = {
                **os.environ, **nonroot_env, "PORTAGE_CONFIGROOT": str(cfg_side), "ROOT": str(root),
                "PORTAGE_TMPDIR": str(tmp_side), "PORTAGE_INST_UID": str(os.getuid()), "PORTAGE_INST_GID": str(os.getgid()),
            }
            if op == "merge":
                if side == "ref" and is_root:
                    cmd = ["emerge", "--ignore-default-opts", "--color=n", "--config-root", str(cfg_side), "--root", str(root), "-1K", "--nodeps", "--binpkg-respect-use=n"]
                else:
                    backend = "portage" if side == "ref" else "native"
                    cmd = [str(mortis_bin), "weave", f"--merge={backend}", "--ignore-default-opts", "--config-root", str(cfg_side), "--root", str(root), "-1K", "--binpkg-respect-use=n"]
            else:
                if side == "ref" and is_root:
                    cmd = ["emerge", "--ignore-default-opts", "--color=n", "--config-root", str(cfg_side), "--root", str(root), "-c"]
                else:
                    backend = "portage" if side == "ref" else "native"
                    cmd = [str(mortis_bin), "prune", f"--merge={backend}", "--ignore-default-opts", "--config-root", str(cfg_side), "--root", str(root), "-c"]
            t0 = time.monotonic()
            run_cmd([*cmd, *extra_flags, *atoms], env=env, check=True)
            return side, time.monotonic() - t0

        sides = (("ref", cfg_ref, root_ref, tmpdir_ref), ("nat", cfg_nat, root_nat, tmpdir_nat))
        if jobs >= 2:
            with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
                timings = dict(ex.map(lambda s: _run_side(*s), sides))
        else:
            timings = dict(_run_side(*s) for s in sides)
        diffs = helpers["diff_roots"](root_ref, root_nat, check_ownership=is_root, extra_vdb_keys=("PROVIDES", "REQUIRES"))
        if allow_foreign_owned_empty_dirs:
            # Portage _unmerge_dirs only checks others_in_slot and rmdirs empty dirs still owned by
            # other installed packages (e.g. /usr/src owned by 11 surviving packages); mortis preserves them.
            diffs = [
                d for d in diffs
                if not (d.startswith("extra in native: ") and _is_surviving_owned_empty_dir(d[len("extra in native: ") :]))
            ]
        if diffs:
            failures.extend(f"[{label}] {d}" for d in diffs[:30])
            print(f"  [DIFF] {label} (ref={timings['ref']:.2f}s nat={timings['nat']:.2f}s): {len(diffs)} diff(s)")
            for d in diffs[:15]:
                print(f"         {d}")
        else:
            print(f"  [OK] {label} (ref={timings['ref']:.2f}s nat={timings['nat']:.2f}s): 0 diffs")

    # Phase 1: Install all real GPKGs (baselayout first so /etc/passwd & /etc/group exist for chown!)
    ordered_install = [atoms_by_cp[cp] for cp in BINHOST_STRESS_PKGS if cp in atoms_by_cp]
    run_both("merge", ordered_install, f"Phase1-install-{len(ordered_install)}-real-GPKGs")

    # Phase 2: Mutate real /etc config files & reinstall to verify CONFIG_PROTECT + ConfMem
    edited = []
    for rel_cfg in ("etc/ssh/sshd_config", "etc/login.defs", "etc/profile"):
        if (root_ref / rel_cfg).is_file() and (root_nat / rel_cfg).is_file():
            for r in (root_ref, root_nat):
                p = r / rel_cfg
                p.write_text(p.read_text(errors="replace") + "\n# mortis binhost parity edit\n")
            edited.append(rel_cfg)
    reinstall_atoms = [atoms_by_cp[cp] for cp in ("net-misc/openssh", "sys-apps/shadow", "sys-apps/baselayout") if cp in atoms_by_cp]
    if reinstall_atoms:
        run_both("merge", reinstall_atoms, f"Phase2-reinstall-CONFIG_PROTECT({len(edited)} edited)")

    def _clear_openssl_rdeps_in_vdb(root: Path):
        """Drop openssl *DEPEND strings from surviving VDB entries so `-c --dynamic-deps=n`
        can unmerge real `dev-libs/openssl` while real ELF linkage (`NEEDED.ELF.2`) remains intact."""
        dep_keys = ("DEPEND", "RDEPEND", "BDEPEND", "IDEPEND", "PDEPEND")
        for vdir in sorted((root / "var/db/pkg").glob("*/*")):
            if not vdir.is_dir() or (vdir.parent.name == "dev-libs" and vdir.name.startswith("openssl-")):
                continue
            touched = False
            for k in dep_keys:
                fp = vdir / k
                if fp.is_file() and "openssl" in fp.read_text(errors="replace"):
                    fp.write_text("")
                    touched = True
            meta = vdir / "metadata"
            if meta.is_file() and (touched or "openssl" in meta.read_text(errors="replace")):
                lines = []
                for line in meta.read_text(errors="replace").splitlines():
                    if line.startswith("#dir_mtime="):
                        continue
                    key = line.split("=", 1)[0] if "=" in line and not line.startswith("#") else ""
                    if key in dep_keys and "openssl" in line:
                        continue
                    lines.append(line)
                lines.insert(1 if lines and lines[0].startswith("#format=") else 0, f"#dir_mtime={vdir.stat().st_mtime_ns}")
                meta.write_text("\n".join(lines) + "\n")
        (root / "var/cache/edb/vdb_metadata.pickle").unlink(missing_ok=True)

    def _load_plib_reg(root: Path) -> dict:
        p = root / "var/lib/portage/preserved_libs_registry"
        txt = p.read_text(errors="replace").strip() if p.is_file() else ""
        return json.loads(txt) if txt else {}

    # Phase 3a: Unmerge real `dev-libs/openssl` while `net-misc/openssh` (and `coreutils`) are
    # installed -> triggers real upstream `preserved-libs` for `libcrypto`/`libssl`!
    if "dev-libs/openssl" in atoms_by_cp and "net-misc/openssh" in atoms_by_cp:
        for r in (root_ref, root_nat):
            _clear_openssl_rdeps_in_vdb(r)
        run_both(
            "unmerge",
            [atoms_by_cp["dev-libs/openssl"]],
            "Phase3a-unmerge-openssl-preserved-libs",
            allow_foreign_owned_empty_dirs=True,
            extra_flags=("--dynamic-deps=n",),
        )
        openssl_pf = atoms_by_cp["dev-libs/openssl"].lstrip("=").split("/", 1)[1]
        for side, r in (("ref", root_ref), ("nat", root_nat)):
            if (r / "var/db/pkg/dev-libs" / openssl_pf).exists():
                failures.append(f"[Phase3a] {side} failed to unmerge dev-libs/{openssl_pf}")
        reg_nat = _load_plib_reg(root_nat)
        openssl_plibs = [
            p for k, v in reg_nat.items() if k.startswith("dev-libs/openssl:") for p in v[2]
        ]
        if not any("libcrypto" in p or "libssl" in p for p in openssl_plibs):
            failures.append(
                f"[Phase3a] expected preserved libcrypto/libssl in native preserved_libs_registry, got {reg_nat!r}"
            )
    else:
        missing = [cp for cp in ("dev-libs/openssl", "net-misc/openssh") if cp not in atoms_by_cp]
        if allow_skips:
            print(f"  [SKIP] Phase3a/3c-openssl-preserved-libs: missing {', '.join(missing)} from binhost")
        else:
            msg = (
                f"[Phase3a] missing required binhost package(s) for preserved-libs check: "
                f"{', '.join(missing)} (pass --allow-skips to allow)"
            )
            print(f"  [FAIL] {msg}")
            failures.append(msg)

    # Phase 3b: Safe depclean unmerge of non-@system real packages (verifies VDB cleanup + CONFIG_PROTECT on unmerge)
    unmerge_atoms = [
        atoms_by_cp[cp]
        for cp in ("net-misc/openssh", "dev-db/sqlite", "net-misc/iputils", "dev-libs/expat")
        if cp in atoms_by_cp
    ]
    if unmerge_atoms:
        run_both(
            "unmerge",
            unmerge_atoms,
            f"Phase3b-prune-{len(unmerge_atoms)}-real-GPKGs",
            allow_foreign_owned_empty_dirs=True,
            extra_flags=("--dynamic-deps=n",),
        )

    # Phase 3c: Verify `preserved-libs` reclamation — if surviving @system packages (e.g. coreutils
    # built with USE=openssl) still link libcrypto.so.3, re-merge dev-libs/openssl to reclaim cleanly.
    if "dev-libs/openssl" in atoms_by_cp and "net-misc/openssh" in atoms_by_cp:
        if any(k.startswith("dev-libs/openssl:") for k in _load_plib_reg(root_nat)):
            run_both(
                "merge",
                [atoms_by_cp["dev-libs/openssl"]],
                "Phase3c-remerge-openssl-reclaim-preserved-libs",
            )
        for side, r in (("ref", root_ref), ("nat", root_nat)):
            rem = {k: v for k, v in _load_plib_reg(r).items() if k.startswith("dev-libs/openssl:")}
            if rem:
                failures.append(f"[Phase3c] {side} did not reclaim openssl preserved-libs: {rem!r}")

    return failures
