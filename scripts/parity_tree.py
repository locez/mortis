#!/usr/bin/env python3
"""Multi-profile UseEvaluator & visibility differential parity vs real Portage 3.0.83.

Read-only (no package installs or builds): switches temporary `make.profile`
symlinks across official Gentoo 23.0 profiles and compares `mortis show --json`
against `portage.config.setcpv()` for effective USE flags, forced/masked flags,
and per-version visibility (mask / missing keyword / license).
"""

import concurrent.futures
import hashlib
import json
import os
import platform
import re
import shutil
import threading
import time
from pathlib import Path

from parity_extra import parse_mortis_resolve, portage_nonroot_env, run_cmd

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


def _portage_eval_profile(cfg_dir: Path, empty_root: Path, cpns: list[str]) -> tuple[dict, list[str], list[str], list[str], list[str]]:
    """Evaluates visibility, explicit IUSE, and IUSE_EFFECTIVE for every version via real Portage."""
    import portage

    settings = portage.config(
        config_root=str(cfg_dir),
        target_root=str(empty_root),
        config_profile_path=str(cfg_dir / "etc/portage/make.profile"),
    )
    portdb = portage.portdbapi(mysettings=settings)
    keys = ("EAPI", "SLOT", "KEYWORDS", "IUSE", "LICENSE", "RESTRICT", "PROPERTIES")

    # Probe profile-level implicit IUSE_EFFECTIVE & enabled implicit flags on an empty-IUSE EAPI 8 package.
    probe_meta = {
        "EAPI": "8",
        "SLOT": "0",
        "KEYWORDS": settings.get("ARCH", "amd64"),
        "IUSE": "",
        "LICENSE": "MIT",
        "RESTRICT": "",
        "PROPERTIES": "",
        "repository": "gentoo",
    }
    settings.setcpv("app-misc/iuse-eff-probe-1.0", mydb=probe_meta)
    profile_iuse_eff = sorted(settings._iuse_effective)
    profile_eff_set = set(profile_iuse_eff)
    profile_implicit_enabled = sorted(f for f in settings["USE"].split() if f in profile_eff_set)
    # Also compute which probe flags (implicit + sentinels) survive when all are requested in USE
    # (verifies exact IUSE_EFFECTIVE membership: no missing AND no extraneous implicit flags).
    probe_sentinels = sorted(
        profile_eff_set | {"abi_x86_32", "abi_x86_64", "abi_x86_x32", "elibc_glibc", "elibc_musl", "not_in_iuse_eff_sentinel"}
    )
    settings_forced_use = portage.config(
        config_root=str(cfg_dir),
        target_root=str(empty_root),
        config_profile_path=str(cfg_dir / "etc/portage/make.profile"),
        env={"USE": " ".join(probe_sentinels)},
    )
    settings_forced_use.setcpv("app-misc/iuse-eff-probe-1.0", mydb=probe_meta)
    probe_all_enabled = sorted(
        f for f in settings_forced_use["USE"].split() if f in settings_forced_use._iuse_effective
    )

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

            raw_iuse_set = {t.lstrip("+-") for t in meta["IUSE"].split()}
            raw_iuse = sorted(raw_iuse_set)
            # Evaluate explicit IUSE flags directly without filtering by mortis's output.
            enabled = sorted(f for f in settings["USE"].split() if f in raw_iuse_set)
            forced = sorted(f for f in settings.useforce if f in raw_iuse_set)
            masked = sorted(f for f in settings.usemask if f in raw_iuse_set)
            versions[cpv] = {
                "visibility": vis,
                "raw_iuse": raw_iuse,
                "enabled": enabled,
                "forced": forced,
                "masked": masked,
            }
        out[cpn] = versions
    return out, profile_iuse_eff, profile_implicit_enabled, probe_sentinels, probe_all_enabled


def _write_iuse_eff_probe_overlay(
    probe_repo: Path,
    valid_flags: list[str],
    neg_sentinels: list[str],
    arch: str,
) -> tuple[dict[str, str], list[tuple[str, str]]]:
    """Create a tiny overlay probing profile-implicit IUSE_EFFECTIVE flags via RDEPEND.

    - `app-misc/iuse-eff-probe` references every flag in Portage's `profile_iuse_eff`
      (must resolve cleanly under EAPI 8 metadata validation and enable the exact subset).
    - One `app-misc/iuse-eff-neg-<idx>` ebuild per non-implicit sentinel references that
      undeclared flag (must be rejected as `invalid metadata` matching Portage 3.0.83).
    """
    shutil.rmtree(probe_repo, ignore_errors=True)
    (probe_repo / "profiles").mkdir(parents=True, exist_ok=True)
    (probe_repo / "metadata/md5-cache/app-misc").mkdir(parents=True, exist_ok=True)
    (probe_repo / "profiles/repo_name").write_text("iuse-eff-probe\n")
    (probe_repo / "profiles/categories").write_text("app-misc\n")
    (probe_repo / "metadata/layout.conf").write_text(
        "masters = gentoo\nthin-manifests = true\ncache-formats = md5-dict\n"
    )

    def _emit(pn: str, rdepend: str = ""):
        pf = f"{pn}-1.0"
        eb_dir = probe_repo / "app-misc" / pn
        eb_dir.mkdir(parents=True, exist_ok=True)
        lines = [
            "EAPI=8",
            f'DESCRIPTION="probe {pn}"',
            'SLOT="0"',
            f'KEYWORDS="{arch}"',
            'LICENSE="MIT"',
        ]
        if rdepend:
            lines.append(f'RDEPEND="{rdepend}"')
        eb_bytes = ("\n".join(lines) + "\n").encode()
        (eb_dir / f"{pf}.ebuild").write_bytes(eb_bytes)
        kv = {
            "DEFINED_PHASES": "-",
            "DESCRIPTION": f"probe {pn}",
            "EAPI": "8",
            "KEYWORDS": arch,
            "LICENSE": "MIT",
            "SLOT": "0",
            "_md5_": hashlib.md5(eb_bytes).hexdigest(),
        }
        if rdepend:
            kv["RDEPEND"] = rdepend
        (probe_repo / "metadata/md5-cache/app-misc" / pf).write_text(
            "\n".join(f"{k}={v}" for k, v in sorted(kv.items())) + "\n"
        )

    dep_to_flag: dict[str, str] = {}
    rdep_terms = []
    for idx, flag in enumerate(valid_flags):
        safe = re.sub(r"[^a-zA-Z0-9+_-]", "_", flag)
        pn = f"probe-flag-{idx:03d}-{safe}"
        _emit(pn)
        dep_to_flag[f"app-misc/{pn}-1.0"] = flag
        rdep_terms.append(f"{flag}? ( app-misc/{pn} )")
    _emit("iuse-eff-probe", " ".join(rdep_terms))

    _emit("probe-neg-dep")
    neg_targets: list[tuple[str, str]] = []
    for idx, flag in enumerate(neg_sentinels):
        pn = f"iuse-eff-neg-{idx:02d}-pkg"
        _emit(pn, f"{flag}? ( app-misc/probe-neg-dep )")
        neg_targets.append((flag, f"app-misc/{pn}"))

    return dep_to_flag, neg_targets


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


def run_tree_parity_suite(mortis_bin: Path, workdir: Path, jobs: int = 1) -> list[str]:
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
    arch = "arm64" if mach in ("aarch64", "arm64") else "amd64"
    portage_lock = threading.Lock()
    t_total = time.monotonic()

    def _run_profile(
        label: str,
        prof_dir: Path,
        extra_conf: str,
        mortis_pool: concurrent.futures.ThreadPoolExecutor | None,
    ) -> tuple[list[str], list[str]]:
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

        with portage_lock:
            portage_data, profile_iuse_eff, profile_implicit_enabled, probe_sentinels, probe_all_enabled = (
                _portage_eval_profile(cfg, empty_root, cpns)
            )

        env = {**os.environ, **nonroot}
        for k in ("USE", "ACCEPT_KEYWORDS", "ACCEPT_LICENSE", "ABI_X86", "VIDEO_CARDS", "CPU_FLAGS_X86", "PORTAGE_CONFIGROOT", "ROOT", "EPREFIX", "PORTAGE_OVERRIDE_EPREFIX"):
            env.pop(k, None)

        def _query_mortis(target: str):
            p = run_cmd(
                [str(mortis_bin), "show", "--json", "--ignore-default-opts", "--config-root", str(cfg), "--root", str(empty_root), target],
                env=env, check=False,
            )
            return target, p

        def _map_queries(fn, items):
            if mortis_pool is None:
                return [fn(it) for it in items]
            futs = [mortis_pool.submit(fn, it) for it in items]
            return [f.result() for f in futs]

        def _check_use_doc(cpv: str, doc: dict, pv: dict):
            m_flags = doc.get("use_flags", [])
            m_names = sorted(f["name"] for f in m_flags)
            if m_names != pv["raw_iuse"]:
                only_p = sorted(set(pv["raw_iuse"]) - set(m_names))
                only_m = sorted(set(m_names) - set(pv["raw_iuse"]))
                prof_diffs.append(f"{cpv} IUSE set diff: only_portage={only_p} only_mortis={only_m}")
            m_en = sorted(f["name"] for f in m_flags if f.get("enabled"))
            m_fo = sorted(f["name"] for f in m_flags if f.get("forced"))
            m_ma = sorted(f["name"] for f in m_flags if f.get("masked"))
            if m_en != pv["enabled"]:
                only_p = sorted(set(pv["enabled"]) - set(m_en))
                only_m = sorted(set(m_en) - set(pv["enabled"]))
                prof_diffs.append(f"{cpv} USE diff: only_portage={only_p} only_mortis={only_m}")
            if m_fo != pv["forced"]:
                prof_diffs.append(f"{cpv} forced diff: portage={pv['forced']} mortis={m_fo}")
            if m_ma != pv["masked"]:
                prof_diffs.append(f"{cpv} masked diff: portage={pv['masked']} mortis={m_ma}")

        prof_diffs: list[str] = []
        checked_versions = 0
        checked_use = 0
        extra_cpv_targets = []
        results = _map_queries(_query_mortis, cpns)

        for cpn, proc in results:
            if proc.returncode != 0:
                prof_diffs.append(f"{cpn}: mortis show failed rc={proc.returncode}: {proc.stderr.strip()}")
                continue
            doc = json.loads(proc.stdout)
            p_vers = portage_data.get(cpn, {})
            m_avail = doc.get("available", [])
            m_cpvs = {av["cpv"] for av in m_avail}
            p_cpvs = set(p_vers)
            if m_cpvs != p_cpvs:
                prof_diffs.append(
                    f"{cpn} version set diff: only_portage={sorted(p_cpvs - m_cpvs)} only_mortis={sorted(m_cpvs - p_cpvs)}"
                )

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

            # 2. Check USE for chosen_cpv (from the CPN card) and queue EVERY remaining version
            #    (stable, ~arch, and masked) so use.stable.* and version-scoped rules are all verified.
            if chosen_cpv and chosen_cpv in p_vers:
                checked_use += 1
                _check_use_doc(chosen_cpv, doc, p_vers[chosen_cpv])
            for cpv in sorted(p_vers):
                if cpv != chosen_cpv:
                    extra_cpv_targets.append((cpn, cpv))

        extra_results = _map_queries(lambda item: (item[0], item[1], _query_mortis(f"={item[1]}")[1]), extra_cpv_targets)
        for cpn, cpv, proc in extra_results:
            if proc.returncode != 0:
                prof_diffs.append(f"{cpv}: mortis show failed rc={proc.returncode}: {proc.stderr.strip()}")
                continue
            checked_use += 1
            _check_use_doc(cpv, json.loads(proc.stdout), portage_data[cpn][cpv])

        # 3. Verify profile-implicit IUSE_EFFECTIVE flags (default values + exact membership
        #    with sentinel rejection) end-to-end against Portage's settings._iuse_effective.
        probe_repo = base / f"probe_repo_{label}"
        neg_sentinels = sorted(set(probe_sentinels) - set(profile_iuse_eff))
        dep_to_flag, neg_targets = _write_iuse_eff_probe_overlay(
            probe_repo, profile_iuse_eff, neg_sentinels, arch
        )
        probe_cfg = base / f"cfg_probe_{label}"
        (probe_cfg / "etc/portage/repos.conf").mkdir(parents=True, exist_ok=True)
        os.symlink(prof_dir, probe_cfg / "etc/portage/make.profile")
        (probe_cfg / "etc/portage/repos.conf/repos.conf").write_text(
            "[DEFAULT]\nmain-repo = gentoo\n\n"
            "[gentoo]\nlocation = /var/db/repos/gentoo\n\n"
            f"[iuse-eff-probe]\nlocation = {probe_repo}\npriority = 50\n"
        )
        (probe_cfg / "etc/portage/make.conf").write_text(f'ACCEPT_LICENSE="*"\n{extra_conf}')
        p_gdir = probe_cfg / "usr/share/portage/config"
        p_gdir.mkdir(parents=True, exist_ok=True)
        os.symlink("/usr/share/portage/config/make.globals", p_gdir / "make.globals")
        probe_base_cmd = [
            str(mortis_bin), "resolve", "--json", "--ignore-default-opts",
            "--config-root", str(probe_cfg), "--root", str(empty_root),
            "-1", "--dynamic-deps=n",
        ]
        probe_specs = (
            ("default", env, profile_implicit_enabled),
            ("membership", {**env, "USE": " ".join(probe_sentinels)}, probe_all_enabled),
        )
        probe_results = _map_queries(
            lambda item: (
                item[0],
                item[2],
                run_cmd([*probe_base_cmd, "app-misc/iuse-eff-probe"], env=item[1], check=False),
            ),
            probe_specs,
        )
        for probe_tag, expected_flags, p_res in probe_results:
            if p_res.returncode != 0:
                prof_diffs.append(f"iuse-eff-probe({probe_tag}) resolve failed rc={p_res.returncode}: {(p_res.stderr or p_res.stdout).strip()[:200]}")
            else:
                m_actions = parse_mortis_resolve(p_res.stdout)
                m_implicit_en = sorted(dep_to_flag[c] for c in m_actions if c in dep_to_flag)
                if m_implicit_en != expected_flags:
                    only_p = sorted(set(expected_flags) - set(m_implicit_en))
                    only_m = sorted(set(m_implicit_en) - set(expected_flags))
                    prof_diffs.append(f"profile IUSE_EFFECTIVE({probe_tag}) diff: only_portage={only_p} only_mortis={only_m}")

        neg_env = {**env, "USE": " ".join(probe_sentinels)}
        neg_results = _map_queries(
            lambda item: (
                item[0],
                run_cmd([*probe_base_cmd, item[1]], env=neg_env, check=False),
            ),
            neg_targets,
        )
        for flag, n_res in neg_results:
            out_txt = (n_res.stdout or "") + (n_res.stderr or "")
            if n_res.returncode == 0 or "invalid metadata" not in out_txt:
                prof_diffs.append(
                    f"profile IUSE_EFFECTIVE sentinel '{flag}' was not rejected as invalid metadata (rc={n_res.returncode}): {out_txt.strip()[:200]}"
                )

        dt = time.monotonic() - t0
        lines: list[str] = []
        if prof_diffs:
            lines.append(f"  [FAIL] profile={label} ({checked_versions} versions, {checked_use} USE cards, {len(profile_iuse_eff)} implicit flags, {dt:.2f}s): {len(prof_diffs)} diff(s)")
            for d in prof_diffs[:10]:
                lines.append(f"    [DIFF] {d}")
            return lines, [f"[{label}] {d}" for d in prof_diffs[:10]]
        lines.append(f"  [OK] profile={label}: {checked_versions} versions + {checked_use} USE cards + {len(profile_iuse_eff)} IUSE_EFFECTIVE flags exact match ({dt:.2f}s)")
        return lines, []

    failures: list[str] = []
    if jobs <= 1 or len(profiles) <= 1:
        for label, prof_dir, extra_conf in profiles:
            lines, prof_fails = _run_profile(label, prof_dir, extra_conf, None)
            for ln in lines:
                print(ln)
            failures.extend(prof_fails)
    else:
        with (
            concurrent.futures.ThreadPoolExecutor(max_workers=jobs) as mortis_pool,
            concurrent.futures.ThreadPoolExecutor(max_workers=min(jobs, len(profiles))) as prof_pool,
        ):
            futs = [
                prof_pool.submit(_run_profile, label, prof_dir, extra_conf, mortis_pool)
                for label, prof_dir, extra_conf in profiles
            ]
            for fut in futs:
                lines, prof_fails = fut.result()
                for ln in lines:
                    print(ln)
                failures.extend(prof_fails)

    print(f"  Multi-profile UseEvaluator parity finished in {time.monotonic() - t_total:.2f}s")
    return failures
