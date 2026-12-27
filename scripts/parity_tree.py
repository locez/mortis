#!/usr/bin/env python3
"""Multi-profile UseEvaluator & visibility differential parity vs real Portage 3.0.83.

Read-only (no package installs or builds): switches temporary `make.profile`
symlinks across official Gentoo 23.0 profiles and compares `mortis show --json`
against `portage.config.setcpv()` for effective USE flags, forced/masked flags,
and per-version visibility (mask / missing keyword / license).
"""

import concurrent.futures
import json
import os
import platform
import shutil
import time
from pathlib import Path

from parity_extra import portage_nonroot_env, run_cmd

PROFILES_AMD64 = (
    ("default-23.0", "default/linux/amd64/23.0", ""),
    ("plasma-systemd", "default/linux/amd64/23.0/desktop/plasma/systemd", ""),
    ("plasma-tilde", "default/linux/amd64/23.0/desktop/plasma/systemd", 'ACCEPT_KEYWORDS="~amd64"\n'),
    ("gnome-systemd", "default/linux/amd64/23.0/desktop/gnome/systemd", ""),
    ("no-multilib", "default/linux/amd64/23.0/no-multilib/systemd", ""),
    ("hardened", "default/linux/amd64/23.0/hardened", ""),
    ("musl", "default/linux/amd64/23.0/musl", ""),
)

PROFILES_ARM64 = (
    ("default-23.0", "default/linux/arm64/23.0", ""),
    ("plasma-systemd", "default/linux/arm64/23.0/desktop/plasma/systemd", ""),
    ("gnome-systemd", "default/linux/arm64/23.0/desktop/gnome/systemd", ""),
    ("hardened", "default/linux/arm64/23.0/hardened", ""),
    ("musl", "default/linux/arm64/23.0/musl", ""),
)

SAMPLE_CPNS = (
    "sys-libs/libxcrypt",
    "virtual/libcrypt",
    "sys-libs/zlib",
    "dev-libs/openssl",
    "media-video/ffmpeg",
    "dev-lang/python",
    "sys-devel/gcc",
    "sys-libs/glibc",
    "media-libs/mesa",
    "kde-plasma/kde-cli-tools-common",
    "dev-qt/qtbase",
    "sys-apps/systemd",
    "app-arch/zstd",
    "net-misc/curl",
    "dev-vcs/git",
    "dev-lang/perl",
    "dev-lang/rust-bin",
    "virtual/libc",
    "virtual/pkgconfig",
    "sys-apps/portage",
    "app-editors/vim",
    "dev-libs/glib",
    "media-video/pipewire",
    "sys-apps/shadow",
    "dev-libs/icu",
)


def _portage_eval_profile(cfg_dir: Path, empty_root: Path, cpns: list[str]) -> dict:
    """Evaluates visibility & effective USE for every version of `cpns` via real Portage."""
    import portage
    from portage.versions import catpkgsplit

    settings = portage.config(
        config_root=str(cfg_dir),
        target_root=str(empty_root),
        config_profile_path=str(cfg_dir / "etc/portage/make.profile"),
    )
    portdb = portage.portdbapi(mysettings=settings)
    keys = ("EAPI", "SLOT", "KEYWORDS", "IUSE", "LICENSE", "RESTRICT", "PROPERTIES")

    out = {}
    for cpn in cpns:
        cpvs = portdb.cp_list(cpn, mytree="/var/db/repos/gentoo")
        versions = {}
        for cpv in cpvs:
            try:
                vals = portdb.aux_get(cpv, keys, myrepo="gentoo")
            except Exception:
                continue
            meta = dict(zip(keys, vals))
            meta["repository"] = "gentoo"
            settings.setcpv(cpv, mydb=meta)
            meta["USE"] = settings["USE"]

            # Visibility classification matching mortis show (`""`, `"masked"`, `"missing keyword"`, `"unaccepted license"`)
            if settings._mask_manager.getMaskAtom(cpv, meta["SLOT"], "gentoo"):
                vis = "masked"
            elif settings._getMissingKeywords(cpv, meta):
                vis = "missing keyword"
            else:
                missing_lic = settings._getMissingLicenses(cpv, meta)
                vis = "unaccepted license" if missing_lic else ""

            iuse_eff = settings._iuse_effective
            raw_iuse = {t.lstrip("+-") for t in meta["IUSE"].split()}
            eapi_num = int(meta["EAPI"]) if meta["EAPI"].isdigit() else 0
            if eapi_num >= 5:
                in_iuse = lambda f: (f in raw_iuse) or (f in iuse_eff)
            else:
                in_iuse = lambda f: (f in raw_iuse) or (f in settings.useforce) or (f in settings.usemask) or f == settings.get("ARCH", "") or f in ("build", "bootstrap")

            enabled = sorted(f for f in settings["USE"].split() if in_iuse(f))
            forced = sorted(f for f in settings.useforce if in_iuse(f))
            masked = sorted(f for f in settings.usemask if in_iuse(f))
            versions[cpv] = {
                "visibility": vis,
                "enabled": enabled,
                "forced": forced,
                "masked": masked,
            }
        out[cpn] = versions
    return out


def _normalize_vis(v: str) -> str:
    if not v:
        return ""
    if v == "M" or "M" in v or "mask" in v:
        return "masked"
    if v in ("~", "*") or "~" in v or "*" in v or "keyword" in v:
        return "missing keyword"
    if v == "L" or "L" in v or "license" in v:
        return "unaccepted license"
    return v


def run_tree_parity_suite(mortis_bin: Path, workdir: Path) -> list[str]:
    print("=== Tier 4: Multi-Profile UseEvaluator & Visibility Parity (vs Portage 3.0.83) ===")
    repo_root = Path("/var/db/repos/gentoo")
    if not (repo_root / "metadata/md5-cache").is_dir():
        return [f"missing Gentoo md5-cache at {repo_root}"]

    mach = platform.machine()
    profiles_spec = PROFILES_ARM64 if mach in ("aarch64", "arm64") else PROFILES_AMD64
    profiles = [
        (label, repo_root / "profiles" / rel, extra_conf)
        for label, rel, extra_conf in profiles_spec
        if (repo_root / "profiles" / rel).is_dir()
    ]
    cpns = [c for c in SAMPLE_CPNS if (repo_root / "metadata/md5-cache" / c.split("/")[0]).is_dir() and list((repo_root / "metadata/md5-cache" / c.split("/")[0]).glob(f"{c.split('/')[1]}-*"))]
    if not profiles or not cpns:
        return ["no matching official profiles or sample packages found"]

    base = workdir / "tree_parity"
    shutil.rmtree(base, ignore_errors=True)
    empty_root = base / "empty_root"
    (empty_root / "var/db/pkg").mkdir(parents=True, exist_ok=True)
    nonroot = portage_nonroot_env()

    failures = []
    t_total = time.monotonic()

    for label, prof_dir, extra_conf in profiles:
        t0 = time.monotonic()
        cfg = base / f"cfg_{label}"
        (cfg / "etc/portage/repos.conf").mkdir(parents=True, exist_ok=True)
        os.symlink(prof_dir, cfg / "etc/portage/make.profile")
        (cfg / "etc/portage/repos.conf/gentoo.conf").write_text(
            "[DEFAULT]\nmain-repo = gentoo\n\n[gentoo]\nlocation = /var/db/repos/gentoo\n"
        )
        (cfg / "etc/portage/make.conf").write_text(
            f'ACCEPT_LICENSE="*"\n{extra_conf}'
        )
        # Ensure make.globals resolves under isolated config_root
        gdir = cfg / "usr/share/portage/config"
        gdir.mkdir(parents=True, exist_ok=True)
        os.symlink("/usr/share/portage/config/make.globals", gdir / "make.globals")

        portage_data = _portage_eval_profile(cfg, empty_root, cpns)

        env = {**os.environ, **nonroot}
        for k in ("USE", "ACCEPT_KEYWORDS", "ACCEPT_LICENSE", "ABI_X86", "VIDEO_CARDS", "CPU_FLAGS_X86", "PORTAGE_CONFIGROOT", "ROOT", "EPREFIX", "PORTAGE_OVERRIDE_EPREFIX"):
            env.pop(k, None)

        def _query_mortis(cpn: str):
            p = run_cmd(
                [str(mortis_bin), "show", "--json", "--config-root", str(cfg), "--root", str(empty_root), cpn],
                env=env, check=False,
            )
            return cpn, p

        prof_diffs = []
        checked_versions = 0
        checked_use = 0
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(os.cpu_count() or 4, 8)) as ex:
            results = list(ex.map(_query_mortis, cpns))

        for cpn, proc in results:
            if proc.returncode != 0:
                prof_diffs.append(f"{cpn}: mortis show failed rc={proc.returncode}: {proc.stderr.strip()}")
                continue
            doc = json.loads(proc.stdout)
            p_vers = portage_data.get(cpn, {})
            m_avail = doc.get("available", [])

            # 1. Compare visibility for EVERY version
            chosen_cpv = None
            for av in m_avail:
                cpv = av["cpv"]
                if cpv not in p_vers:
                    continue
                checked_versions += 1
                m_vis = _normalize_vis(av.get("visibility", ""))
                p_vis = p_vers[cpv]["visibility"]
                if m_vis != p_vis:
                    prof_diffs.append(f"{cpv} visibility: portage={p_vis!r} mortis={m_vis!r}")
                if chosen_cpv is None and m_vis == "":
                    chosen_cpv = cpv
            if chosen_cpv is None and m_avail:
                chosen_cpv = m_avail[0]["cpv"]

            # 2. Compare effective USE flags (enabled / forced / masked) for `chosen_cpv`
            if chosen_cpv and chosen_cpv in p_vers:
                checked_use += 1
                pv = p_vers[chosen_cpv]
                m_flags = doc.get("use_flags", [])
                m_names = {f["name"] for f in m_flags}
                m_en = sorted(f["name"] for f in m_flags if f.get("enabled"))
                m_fo = sorted(f["name"] for f in m_flags if f.get("forced"))
                m_ma = sorted(f["name"] for f in m_flags if f.get("masked"))
                # Compare over the explicit+effective flag universe reported by `mortis show`
                p_en = sorted(f for f in pv["enabled"] if f in m_names)
                p_fo = sorted(f for f in pv["forced"] if f in m_names)
                p_ma = sorted(f for f in pv["masked"] if f in m_names)
                if m_en != p_en:
                    only_p = sorted(set(p_en) - set(m_en))
                    only_m = sorted(set(m_en) - set(p_en))
                    prof_diffs.append(f"{chosen_cpv} USE diff: only_portage={only_p} only_mortis={only_m}")
                if m_fo != p_fo:
                    prof_diffs.append(f"{chosen_cpv} forced diff: portage={p_fo} mortis={m_fo}")
                if m_ma != p_ma:
                    prof_diffs.append(f"{chosen_cpv} masked diff: portage={p_ma} mortis={m_ma}")

        dt = time.monotonic() - t0
        if prof_diffs:
            print(f"  [FAIL] profile={label} ({checked_versions} versions, {checked_use} USE cards, {dt:.2f}s): {len(prof_diffs)} diff(s)")
            for d in prof_diffs[:10]:
                print(f"    [DIFF] {d}")
            failures.extend(f"[{label}] {d}" for d in prof_diffs[:10])
        else:
            print(f"  [OK] profile={label}: {checked_versions} versions + {checked_use} USE cards exact match ({dt:.2f}s)")

    print(f"  Multi-profile UseEvaluator parity finished in {time.monotonic() - t_total:.2f}s")
    return failures
