#!/usr/bin/env python3
"""Portage version watch, ~arch drift probe, and deduplicated GitHub Issue reporter.

Stdlib-only Python 3 script working on both Gentoo (live Portage) and Ubuntu CI.
"""

from __future__ import annotations

import argparse
import datetime as dt
import functools
import json
import os
import platform
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

try:
    import portage as _portage  # type: ignore[import-not-found]
    from portage.versions import vercmp as _portage_vercmp  # type: ignore[import-not-found]
except ImportError:
    _portage = None
    _portage_vercmp = None

USER_AGENT = "mortis-portage-watch/1 (https://github.com/locez/mortis)"
GITHUB_API_VERSION = "2022-11-28"
DEFAULT_API_BASE = "https://api.github.com"
DEFAULT_REPO_DIR = Path("/var/db/repos/gentoo")
DEFAULT_VDB_DIR = Path("/var/db/pkg")

_PMS_VERSION_RE = re.compile(
    r"^(?P<nums>\d+(?:\.\d+)*)"
    r"(?P<letter>[a-z])?"
    r"(?P<suffixes>(?:_(?:alpha|beta|pre|rc|p)\d*)*)"
    r"(?:-r(?P<rev>\d+))?$"
)
_PMS_SUFFIX_RE = re.compile(r"_(alpha|beta|pre|rc|p)(\d*)")
_SUFFIX_RANK = {"alpha": -4, "beta": -3, "pre": -2, "rc": -1, "p": 1}
_REV_STRIP_RE = re.compile(r"-r\d+$")
_PORTAGE_PF_RE = re.compile(r"^portage-(.+)$")
_REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")
_LINK_NEXT_RE = re.compile(r'<([^>]+)>;\s*rel="next"')

_ARCH_MAP = {
    "x86_64": "amd64",
    "amd64": "amd64",
    "aarch64": "arm64",
    "arm64": "arm64",
    "i686": "x86",
    "i386": "x86",
    "ppc64le": "ppc64",
    "riscv64": "riscv",
}

MARKER_PREFIX = "mortis-portage-watch"
PARITY_FAILURE_MARKER = f"<!-- {MARKER_PREFIX}:parity-failure -->"
PARITY_FAILURE_TITLE = "[CI] Scheduled Portage parity failure"


def _cmp(a: Any, b: Any) -> int:
    return (a > b) - (a < b)


def is_valid_pms_version(version: str) -> bool:
    return bool(version and _PMS_VERSION_RE.match(version))


def _parse_pms_version(
    version: str,
) -> tuple[list[str], str, list[tuple[int, int]], int]:
    match = _PMS_VERSION_RE.match(version)
    if not match:
        raise ValueError(f"invalid PMS version: {version!r}")
    nums = match.group("nums").split(".")
    letter = match.group("letter") or ""
    suffixes = [
        (_SUFFIX_RANK[kind], int(num) if num else 0)
        for kind, num in _PMS_SUFFIX_RE.findall(match.group("suffixes"))
    ]
    rev = int(match.group("rev")) if match.group("rev") is not None else 0
    return nums, letter, suffixes, rev


def _vercmp_pure(a: str, b: str) -> int:
    """Pure-Python PMS Section 3.2/3.3 version comparison returning -1, 0, or 1."""
    na, la, sa, ra = _parse_pms_version(a)
    nb, lb, sb, rb = _parse_pms_version(b)

    # Algorithm 3.2 / 3.3: integer compare first component; dot components with leading 0
    # strip trailing zeros and compare lexicographically.
    c = _cmp(int(na[0]), int(nb[0]))
    if c:
        return c
    for ca, cb in zip(na[1:], nb[1:]):
        if ca.startswith("0") or cb.startswith("0"):
            c = _cmp(ca.rstrip("0"), cb.rstrip("0"))
        else:
            c = _cmp(int(ca), int(cb))
        if c:
            return c
    c = _cmp(len(na), len(nb))
    if c:
        return c

    # Letter suffix
    c = _cmp(la, lb)
    if c:
        return c

    # _alpha / _beta / _pre / _rc / _p suffixes
    for (ka, va), (kb, vb) in zip(sa, sb):
        c = _cmp(ka, kb)
        if c:
            return c
        c = _cmp(va, vb)
        if c:
            return c
    if len(sa) != len(sb):
        extra_rank = sa[len(sb)][0] if len(sa) > len(sb) else sb[len(sa)][0]
        longer_wins = 1 if extra_rank > 0 else -1
        return longer_wins if len(sa) > len(sb) else -longer_wins

    # Revision (-rN)
    return _cmp(ra, rb)


def vercmp(a: str, b: str) -> int:
    """Compare two PMS version strings, returning -1, 0, or 1."""
    if _portage_vercmp is not None:
        res = _portage_vercmp(a, b)
        if res is None:
            raise ValueError(f"invalid PMS version: {a!r} vs {b!r}")
        return 1 if res > 0 else (-1 if res < 0 else 0)
    return _vercmp_pure(a, b)


def strip_revision(pvr: str) -> str:
    return _REV_STRIP_RE.sub("", pvr)


def is_live_version(pv: str) -> bool:
    return pv == "9999" or pv.endswith(".9999")


def detect_arch(explicit: str | None = None) -> str:
    if explicit:
        return explicit.strip()
    if _portage is not None:
        try:
            arch = (_portage.settings.get("ARCH") or "").strip()
            if arch:
                return arch
        except Exception:
            pass
    machine = platform.machine().lower()
    return _ARCH_MAP.get(machine, machine or "amd64")


def _extract_portage_pvr(name: str) -> str | None:
    match = _PORTAGE_PF_RE.match(name)
    if not match:
        return None
    pvr = match.group(1)
    return pvr if is_valid_pms_version(pvr) else None


def _max_pvr(versions: list[str]) -> str:
    if not versions:
        return ""
    return max(versions, key=functools.cmp_to_key(vercmp))


def _scan_installed_portage(vdb_dir: Path) -> tuple[str, str, str]:
    """Return (cpv, pvr, pv) for installed sys-apps/portage."""
    cat_dir = vdb_dir / "sys-apps"
    found: list[str] = []
    if cat_dir.is_dir():
        for entry in cat_dir.iterdir():
            if not entry.is_dir():
                continue
            pvr = _extract_portage_pvr(entry.name)
            if pvr:
                found.append(pvr)
    if found:
        pvr = _max_pvr(found)
        return f"sys-apps/portage-{pvr}", pvr, strip_revision(pvr)

    # Live fallback to portage.VERSION only when probing the live default VDB.
    if _portage is not None and vdb_dir.resolve() == DEFAULT_VDB_DIR.resolve():
        live_ver = getattr(_portage, "VERSION", "") or ""
        if is_valid_pms_version(live_ver):
            return f"sys-apps/portage-{live_ver}", live_ver, strip_revision(live_ver)

    return "", "", ""


def _read_md5_cache_keywords(path: Path) -> set[str]:
    try:
        with path.open("r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("KEYWORDS="):
                    return set(line.split("=", 1)[1].split())
    except OSError:
        return set()
    return set()


def _scan_tree_portage(repo_dir: Path, arch: str) -> tuple[str, str]:
    """Scan md5-cache for highest stable and testing sys-apps/portage PVRs."""
    cache_dir = repo_dir / "metadata" / "md5-cache" / "sys-apps"
    stable: list[str] = []
    testing: list[str] = []
    tilde_arch = f"~{arch}"

    if cache_dir.is_dir():
        for entry in cache_dir.iterdir():
            if not entry.is_file():
                continue
            pvr = _extract_portage_pvr(entry.name)
            if not pvr:
                continue
            pv = strip_revision(pvr)
            if is_live_version(pv):
                continue
            keywords = _read_md5_cache_keywords(entry)
            if arch in keywords:
                stable.append(pvr)
                testing.append(pvr)
            elif tilde_arch in keywords:
                testing.append(pvr)

    return _max_pvr(stable), _max_pvr(testing)


def probe_portage(
    baseline: str,
    repo_dir: Path = DEFAULT_REPO_DIR,
    vdb_dir: Path = DEFAULT_VDB_DIR,
    arch: str | None = None,
    now: dt.datetime | None = None,
) -> dict[str, Any]:
    """Probe installed and ::gentoo sys-apps/portage versions and compute drift."""
    baseline = baseline.strip()
    if not is_valid_pms_version(baseline):
        raise ValueError(f"invalid --baseline PMS version: {baseline!r}")

    resolved_arch = detect_arch(arch)
    installed_cpv, installed_pvr, installed_pv = _scan_installed_portage(vdb_dir)
    tree_stable_pvr, tree_testing_pvr = _scan_tree_portage(repo_dir, resolved_arch)

    tree_stable_pv = strip_revision(tree_stable_pvr) if tree_stable_pvr else ""
    tree_stable_cpv = f"sys-apps/portage-{tree_stable_pvr}" if tree_stable_pvr else ""
    tree_testing_pv = strip_revision(tree_testing_pvr) if tree_testing_pvr else ""
    tree_testing_cpv = f"sys-apps/portage-{tree_testing_pvr}" if tree_testing_pvr else ""

    baseline_has_rev = bool(_REV_STRIP_RE.search(baseline))

    if baseline_has_rev:
        stable_drifted = (
            (bool(installed_pvr) and vercmp(installed_pvr, baseline) > 0)
            or (bool(tree_stable_pvr) and vercmp(tree_stable_pvr, baseline) > 0)
        )
        testing_drifted = bool(tree_testing_pvr) and vercmp(tree_testing_pvr, baseline) > 0
    else:
        stable_drifted = (
            (bool(installed_pv) and vercmp(installed_pv, baseline) > 0)
            or (bool(tree_stable_pv) and vercmp(tree_stable_pv, baseline) > 0)
            or (
                bool(installed_pvr)
                and bool(tree_stable_pvr)
                and vercmp(tree_stable_pvr, installed_pvr) > 0
            )
        )
        testing_drifted = (
            (bool(tree_testing_pv) and vercmp(tree_testing_pv, baseline) > 0)
            or (
                bool(installed_pvr)
                and bool(tree_testing_pvr)
                and vercmp(tree_testing_pvr, installed_pvr) > 0
            )
        )
    any_drifted = stable_drifted or testing_drifted
    should_run_testing = (
        bool(tree_testing_pvr)
        and bool(installed_pvr)
        and vercmp(tree_testing_pvr, installed_pvr) > 0
    )

    pvr_candidates = [v for v in (installed_pvr, tree_stable_pvr, tree_testing_pvr) if v]
    newest_pvr = max(pvr_candidates, key=functools.cmp_to_key(vercmp)) if pvr_candidates else ""
    newest_pv = strip_revision(newest_pvr) if newest_pvr else ""
    if not newest_pvr:
        newest_channel = ""
    elif installed_pvr == newest_pvr:
        newest_channel = "stage3"
    elif tree_stable_pvr == newest_pvr:
        newest_channel = "stable"
    else:
        newest_channel = f"~{resolved_arch}"

    utc_now = (now or dt.datetime.now(dt.timezone.utc)).astimezone(dt.timezone.utc)
    is_weekly = utc_now.isoweekday() == 1

    return {
        "baseline": baseline,
        "arch": resolved_arch,
        "installed_cpv": installed_cpv,
        "installed_pvr": installed_pvr,
        "installed_pv": installed_pv,
        "tree_stable_cpv": tree_stable_cpv,
        "tree_stable_pvr": tree_stable_pvr,
        "tree_stable_pv": tree_stable_pv,
        "tree_testing_cpv": tree_testing_cpv,
        "tree_testing_pvr": tree_testing_pvr,
        "tree_testing_pv": tree_testing_pv,
        "newest_pvr": newest_pvr,
        "newest_pv": newest_pv,
        "newest_channel": newest_channel,
        "stable_drifted": stable_drifted,
        "testing_drifted": testing_drifted,
        "any_drifted": any_drifted,
        "should_run_testing": should_run_testing,
        "is_weekly": is_weekly,
    }


def _format_output_value(val: Any) -> str:
    if isinstance(val, bool):
        return "true" if val else "false"
    return str(val).replace("\r", "").replace("\n", " ")


def write_github_output(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        for key, val in data.items():
            fh.write(f"{key}={_format_output_value(val)}\n")


def format_probe_markdown(data: dict[str, Any]) -> str:
    def code(val: Any) -> str:
        text = _format_output_value(val)
        return f"`{text}`" if text else "_(none)_"

    newest_disp = data.get("newest_pvr") or data["newest_pv"]
    newest = (
        f"`{newest_disp}` (`{data['newest_channel']}`)"
        if newest_disp
        else "_(none)_"
    )
    drift = (
        f"stable=`{_format_output_value(data['stable_drifted'])}`, "
        f"testing=`{_format_output_value(data['testing_drifted'])}`, "
        f"any=`{_format_output_value(data['any_drifted'])}`"
    )
    lines = [
        "### Portage Version Probe",
        "",
        "| Field | Value |",
        "| --- | --- |",
        f"| Baseline | {code(data['baseline'])} |",
        f"| Arch | {code(data['arch'])} |",
        f"| Installed (`stage3`) | {code(data['installed_cpv'])} |",
        f"| Tree stable | {code(data['tree_stable_cpv'])} |",
        f"| Tree testing | {code(data['tree_testing_cpv'])} |",
        f"| Newest PV / channel | {newest} |",
        f"| Drift | {drift} |",
        f"| Run `~{data['arch']}` parity | {code(data['should_run_testing'])} |",
        f"| Weekly full-tree solve | {code(data['is_weekly'])} |",
        "",
    ]
    return "\n".join(lines)


def write_step_summary(path: Path, markdown: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(markdown)
        if not markdown.endswith("\n"):
            fh.write("\n")


def parse_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    return str(value or "").strip().lower() in ("1", "true", "yes", "on")


def _marker(key: str, value: str | None = None) -> str:
    if value is None:
        return f"<!-- {MARKER_PREFIX}:{key} -->"
    return f"<!-- {MARKER_PREFIX}:{key}:{value} -->"


def extract_marker(body: str, key: str) -> str:
    match = re.search(
        rf"<!--\s*{re.escape(MARKER_PREFIX)}:{re.escape(key)}:(.*?)\s*-->",
        body or "",
    )
    return match.group(1).strip() if match else ""


def _channel_rank(channel: str) -> int:
    if channel == "stage3":
        return 2
    if channel == "stable":
        return 1
    if channel.startswith("~"):
        return 0
    return -1


def _find_matching_issue(
    existing_issues: list[dict[str, Any]],
    marker: str,
    *,
    open_only: bool = False,
) -> dict[str, Any] | None:
    open_matches: list[dict[str, Any]] = []
    closed_matches: list[dict[str, Any]] = []
    for issue in existing_issues:
        if "pull_request" in issue:
            continue
        body = issue.get("body") or ""
        if marker not in body:
            continue
        if issue.get("state") == "open":
            open_matches.append(issue)
        elif not open_only:
            closed_matches.append(issue)
    if open_matches:
        return max(open_matches, key=lambda i: int(i.get("number", 0)))
    if closed_matches:
        return max(closed_matches, key=lambda i: int(i.get("number", 0)))
    return None


def _run_link(run_url: str) -> str:
    return f"[Actions run]({run_url})" if run_url else "_(run URL unavailable)_"


def _report_version(state: dict[str, Any]) -> str:
    """Select the canonical Track 1 version string (PV vs PVR) for issue deduplication.

    Uses PVR when `baseline` explicitly pins a `-rN` revision or when drift came from a
    revision bump within the baseline PV (e.g. `3.0.83` -> `3.0.83-r1` / `3.0.83-r3`);
    otherwise uses upstream PV (`3.0.84`) so `-rN` rebuilds of the same upstream release
    deduplicate cleanly onto one issue.
    """
    baseline = str(state.get("baseline") or "").strip()
    newest_pv = str(state.get("newest_pv") or "").strip()
    newest_pvr = str(state.get("newest_pvr") or "").strip()
    if newest_pvr and (
        bool(_REV_STRIP_RE.search(baseline))
        or (
            baseline
            and strip_revision(newest_pvr) == strip_revision(baseline)
            and newest_pvr != strip_revision(newest_pvr)
        )
    ):
        return newest_pvr
    return newest_pv or newest_pvr


def _render_state_tables(state: dict[str, Any]) -> list[str]:
    def cell(key: str) -> str:
        val = str(state.get(key) or "").strip()
        return f"`{val}`" if val else "_(unavailable)_"

    newest_label = _report_version(state)
    newest_cell = f"`{newest_label}`" if newest_label else "_(unavailable)_"

    rows = [
        "#### Detected Portage Versions",
        "",
        "| Source | Version |",
        "| --- | --- |",
        f"| Baseline (`PORTAGE_BASELINE`) | {cell('baseline')} |",
        f"| Installed (`stage3`) | {cell('installed_pvr')} |",
        f"| `::gentoo` stable | {cell('tree_stable_cpv')} |",
        f"| `::gentoo` testing | {cell('tree_testing_cpv')} |",
        f"| Newest detected | {newest_cell} ({cell('newest_channel')}) |",
        "",
        "#### Parity Job Outcomes",
        "",
        "| Job | Outcome |",
        "| --- | --- |",
    ]
    if str(state.get("prep_outcome") or "").strip():
        rows.append(f"| `prep` | {cell('prep_outcome')} |")
    rows.append(f"| `parity-stable` | {cell('stable_outcome')} |")
    if str(state.get("full_tree_outcome") or "").strip():
        rows.append(f"| `full-tree-solve` | {cell('full_tree_outcome')} |")
    rows.extend(
        [
            f"| `parity-testing` | {cell('testing_outcome')} |",
            f"| Trigger | {cell('event')} |",
            f"| Workflow run | {_run_link(str(state.get('run_url') or ''))} |",
        ]
    )
    return rows


def _format_outcome_summary(
    *,
    prep_outcome: str,
    stable_outcome: str,
    full_tree_outcome: str,
    testing_outcome: str,
    testing_default: str,
) -> str:
    parts: list[str] = []
    if prep_outcome:
        parts.append(f"`prep`: `{prep_outcome}`")
    parts.append(f"`parity-stable`: `{stable_outcome or 'unknown'}`")
    if full_tree_outcome:
        parts.append(f"`full-tree-solve`: `{full_tree_outcome}`")
    parts.append(f"`parity-testing`: `{testing_outcome or testing_default}`")
    return ", ".join(parts)


def _render_version_body(state: dict[str, Any], status: str) -> str:
    report_ver = _report_version(state)
    newest_channel = str(state.get("newest_channel") or "")
    run_url = str(state.get("run_url") or "")

    summary = (
        f"Automated Portage watch detected **`sys-apps/portage-{report_ver}`** "
        f"(channel: `{newest_channel}`), newer than baseline `{state.get('baseline') or 'unknown'}`. "
        f"Latest parity status: **`{status}`**."
    )
    lines = [
        summary,
        "",
        *_render_state_tables(state),
        "",
        "#### Baseline Update Checklist",
        "",
        f"- [ ] Inspect upstream Portage `{report_ver}` changes and verify any parity diffs",
        "- [ ] Update `PORTAGE_BASELINE` in `.github/workflows/portage-parity.yml`",
        "- [ ] Update Portage version references in `docs/COMPATIBILITY.md`",
        "",
        _marker("version", report_ver),
        _marker("channel", newest_channel),
        _marker("status", status),
        _marker("last-run", run_url),
    ]
    return "\n".join(lines) + "\n"


def _render_failure_body(state: dict[str, Any]) -> str:
    run_url = str(state.get("run_url") or "")
    lines = [
        "Scheduled Portage parity failed. This issue is deduplicated across runs and will "
        "auto-close once a subsequent run passes cleanly.",
        "",
        *_render_state_tables(state),
        "",
        PARITY_FAILURE_MARKER,
        _marker("last-run", run_url),
    ]
    return "\n".join(lines) + "\n"


def plan_issue_actions(
    state: dict[str, Any],
    existing_issues: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Pure planner mapping watch/parity state + existing issues -> GitHub API actions."""
    actions: list[dict[str, Any]] = []

    any_drifted = parse_bool(state.get("any_drifted"))
    report_ver = _report_version(state)
    newest_channel = str(state.get("newest_channel") or "").strip()
    prep_outcome = str(state.get("prep_outcome") or "").strip().lower()
    stable_outcome = str(state.get("stable_outcome") or "").strip().lower()
    full_tree_outcome = str(state.get("full_tree_outcome") or "").strip().lower()
    testing_outcome = str(state.get("testing_outcome") or "").strip().lower()
    run_url = str(state.get("run_url") or "").strip()

    # Track 1: Portage version drift
    if any_drifted and report_ver:
        version_failed = testing_outcome == "failure" or (
            newest_channel in ("stage3", "stable")
            and "failure" in (prep_outcome, stable_outcome, full_tree_outcome)
        )
        status = "FAIL" if version_failed else "PASS"
        title = (
            f"[Portage {report_ver}] Parity FAILURE ({newest_channel})"
            if version_failed
            else f"[Portage {report_ver}] New Portage version detected ({newest_channel}) — parity PASS"
        )
        body = _render_version_body(state, status)
        marker = _marker("version", report_ver)
        existing = _find_matching_issue(existing_issues, marker, open_only=False)

        if existing is None:
            actions.append(
                {"action": "create", "track": "version", "title": title, "body": body}
            )
        else:
            number = int(existing["number"])
            prev_body = existing.get("body") or ""
            prev_status = extract_marker(prev_body, "status")
            prev_channel = extract_marker(prev_body, "channel")
            status_flipped = bool(prev_status) and prev_status != status
            channel_changed = bool(prev_channel) and prev_channel != newest_channel
            channel_graduated = (
                _channel_rank(prev_channel) >= 0
                and _channel_rank(newest_channel) > _channel_rank(prev_channel)
            )

            if existing.get("state") == "open":
                if existing.get("title") != title or prev_body != body:
                    actions.append(
                        {
                            "action": "update",
                            "track": "version",
                            "number": number,
                            "title": title,
                            "body": body,
                        }
                    )
                if status_flipped or channel_changed:
                    changes: list[str] = []
                    if status_flipped:
                        changes.append(f"parity status `{prev_status}` -> `{status}`")
                    if channel_changed:
                        changes.append(f"channel `{prev_channel}` -> `{newest_channel}`")
                    actions.append(
                        {
                            "action": "comment",
                            "track": "version",
                            "number": number,
                            "body": (
                                f"Update for Portage `{report_ver}`: "
                                f"{', '.join(changes)} ({_run_link(run_url)})."
                            ),
                        }
                    )
            else:
                # Closed issue: reopen only on parity failure or channel graduation.
                if version_failed or channel_graduated:
                    reasons: list[str] = []
                    if version_failed:
                        reasons.append("parity failed")
                    if channel_graduated:
                        reasons.append(
                            f"channel graduated `{prev_channel}` -> `{newest_channel}`"
                        )
                    actions.append(
                        {
                            "action": "update",
                            "track": "version",
                            "number": number,
                            "state": "open",
                            "title": title,
                            "body": body,
                        }
                    )
                    actions.append(
                        {
                            "action": "comment",
                            "track": "version",
                            "number": number,
                            "body": (
                                f"Reopening for Portage `{report_ver}`: "
                                f"{', '.join(reasons)} ({_run_link(run_url)})."
                            ),
                        }
                    )

    # Track 2: Scheduled parity failure (prep/stable/full-tree failures + non-drift testing failures)
    track2_failed = (
        "failure" in (prep_outcome, stable_outcome, full_tree_outcome)
        or (testing_outcome == "failure" and not any_drifted)
    )
    track2_recovered = (
        prep_outcome in ("success", "")
        and stable_outcome == "success"
        and full_tree_outcome in ("success", "skipped", "")
        and testing_outcome in ("success", "skipped", "")
    )
    open_failure = _find_matching_issue(
        existing_issues, PARITY_FAILURE_MARKER, open_only=True
    )

    if track2_failed:
        body = _render_failure_body(state)
        if open_failure is None:
            actions.append(
                {
                    "action": "create",
                    "track": "parity-failure",
                    "title": PARITY_FAILURE_TITLE,
                    "body": body,
                }
            )
        else:
            number = int(open_failure["number"])
            prev_body = open_failure.get("body") or ""
            prev_last_run = extract_marker(prev_body, "last-run")
            if open_failure.get("title") != PARITY_FAILURE_TITLE or prev_body != body:
                actions.append(
                    {
                        "action": "update",
                        "track": "parity-failure",
                        "number": number,
                        "title": PARITY_FAILURE_TITLE,
                        "body": body,
                    }
                )
            if run_url and prev_last_run != run_url:
                summary = _format_outcome_summary(
                    prep_outcome=prep_outcome,
                    stable_outcome=stable_outcome,
                    full_tree_outcome=full_tree_outcome,
                    testing_outcome=testing_outcome,
                    testing_default="unknown",
                )
                actions.append(
                    {
                        "action": "comment",
                        "track": "parity-failure",
                        "number": number,
                        "body": f"Still failing in {_run_link(run_url)} ({summary}).",
                    }
                )
    elif track2_recovered and open_failure is not None:
        number = int(open_failure["number"])
        summary = _format_outcome_summary(
            prep_outcome=prep_outcome,
            stable_outcome=stable_outcome,
            full_tree_outcome=full_tree_outcome,
            testing_outcome=testing_outcome,
            testing_default="skipped",
        )
        actions.append(
            {
                "action": "comment",
                "track": "parity-failure",
                "number": number,
                "body": f"Portage parity recovered in {_run_link(run_url)} ({summary}). Auto-closing.",
            }
        )
        actions.append(
            {
                "action": "update",
                "track": "parity-failure",
                "number": number,
                "state": "closed",
            }
        )

    return actions


class GitHubClient:
    """Minimal stdlib GitHub REST API client for issue deduplication and reporting."""

    def __init__(
        self,
        repo: str,
        token: str | None,
        api_base: str = DEFAULT_API_BASE,
        opener: Any = None,
    ) -> None:
        if not _REPO_RE.match(repo):
            raise ValueError(f"invalid GitHub repository slug: {repo!r}")
        self.repo = repo
        self.token = (token or "").strip()
        self.api_base = api_base.rstrip("/")
        self._open = opener or urllib.request.urlopen

    def _request(
        self,
        method: str,
        url: str,
        payload: dict[str, Any] | None = None,
    ) -> tuple[Any, dict[str, str]]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": GITHUB_API_VERSION,
            "User-Agent": USER_AGENT,
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        data: bytes | None = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"

        req = urllib.request.Request(url, data=data, headers=headers, method=method)
        for attempt in range(3):
            try:
                with self._open(req, timeout=30) as resp:
                    raw = resp.read().decode("utf-8")
                    resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                    return (json.loads(raw) if raw else None), resp_headers
            except urllib.error.HTTPError as exc:
                try:
                    if exc.code not in (429, 500, 502, 503, 504) or attempt == 2:
                        detail = ""
                        try:
                            detail = exc.read().decode("utf-8", errors="replace")[:400]
                        except Exception:
                            pass
                        raise RuntimeError(
                            f"GitHub API {method} {url} failed ({exc.code}): {detail}"
                        ) from exc
                finally:
                    exc.close()
                time.sleep(2.0 * (attempt + 1))
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                if attempt == 2:
                    raise RuntimeError(
                        f"GitHub API {method} {url} network error: {exc}"
                    ) from exc
                time.sleep(2.0 * (attempt + 1))
        raise RuntimeError(f"GitHub API {method} {url} failed after retries")

    def list_issues(self, state: str = "all") -> list[dict[str, Any]]:
        query = urllib.parse.urlencode({"state": state, "per_page": 100, "page": 1})
        next_url: str | None = f"{self.api_base}/repos/{self.repo}/issues?{query}"
        issues: list[dict[str, Any]] = []
        seen_urls: set[str] = set()
        while next_url and next_url not in seen_urls:
            seen_urls.add(next_url)
            page_items, headers = self._request("GET", next_url)
            if not isinstance(page_items, list):
                break
            issues.extend(item for item in page_items if "pull_request" not in item)
            link = headers.get("link", "")
            match = _LINK_NEXT_RE.search(link)
            next_url = match.group(1) if match else None
        return issues

    def create_issue(self, title: str, body: str) -> dict[str, Any]:
        url = f"{self.api_base}/repos/{self.repo}/issues"
        res, _ = self._request("POST", url, {"title": title, "body": body})
        return res

    def update_issue(
        self,
        number: int,
        *,
        title: str | None = None,
        body: str | None = None,
        state: str | None = None,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {}
        if title is not None:
            payload["title"] = title
        if body is not None:
            payload["body"] = body
        if state is not None:
            payload["state"] = state
        url = f"{self.api_base}/repos/{self.repo}/issues/{number}"
        res, _ = self._request("PATCH", url, payload)
        return res

    def comment_issue(self, number: int, body: str) -> dict[str, Any]:
        url = f"{self.api_base}/repos/{self.repo}/issues/{number}/comments"
        res, _ = self._request("POST", url, {"body": body})
        return res


def execute_actions(
    client: GitHubClient, actions: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Execute planned issue actions through GitHubClient."""
    results: list[dict[str, Any]] = []
    for act in actions:
        kind = act["action"]
        if kind == "create":
            res = client.create_issue(act["title"], act["body"])
        elif kind == "update":
            res = client.update_issue(
                int(act["number"]),
                title=act.get("title"),
                body=act.get("body"),
                state=act.get("state"),
            )
        elif kind == "comment":
            res = client.comment_issue(int(act["number"]), act["body"])
        else:
            raise ValueError(f"unknown issue action: {kind!r}")
        results.append({"action": kind, "track": act.get("track"), "response": res})
    return results


def _cmd_probe(args: argparse.Namespace) -> int:
    data = probe_portage(
        baseline=args.baseline,
        repo_dir=args.repo_dir,
        vdb_dir=args.vdb_dir,
        arch=args.arch,
    )
    if args.github_output:
        write_github_output(args.github_output, data)
    if args.step_summary:
        write_step_summary(args.step_summary, format_probe_markdown(data))
    if args.json:
        print(json.dumps(data, indent=2, sort_keys=True))
    else:
        print(
            f"baseline={data['baseline']} arch={data['arch']} "
            f"installed={data['installed_cpv'] or 'none'} "
            f"stable={data['tree_stable_cpv'] or 'none'} "
            f"testing={data['tree_testing_cpv'] or 'none'} "
            f"newest={data['newest_pv'] or 'none'} ({data['newest_channel'] or 'none'}) "
            f"any_drifted={_format_output_value(data['any_drifted'])} "
            f"should_run_testing={_format_output_value(data['should_run_testing'])} "
            f"is_weekly={_format_output_value(data['is_weekly'])}"
        )
    return 0


def _cmd_report(args: argparse.Namespace) -> int:
    state = {
        "repo": args.repo,
        "event": args.event,
        "run_url": args.run_url,
        "baseline": args.baseline,
        "installed_pv": args.installed_pv,
        "installed_pvr": args.installed_pvr,
        "tree_stable_cpv": args.tree_stable_cpv,
        "tree_testing_cpv": args.tree_testing_cpv,
        "newest_pvr": args.newest_pvr,
        "newest_pv": args.newest_pv,
        "newest_channel": args.newest_channel,
        "any_drifted": parse_bool(args.any_drifted),
        "prep_outcome": args.prep_outcome,
        "stable_outcome": args.stable_outcome,
        "full_tree_outcome": args.full_tree_outcome,
        "testing_outcome": args.testing_outcome,
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if args.dry_run:
        if token:
            client = GitHubClient(args.repo, token)
            existing = client.list_issues(state="all")
        else:
            existing = []
        actions = plan_issue_actions(state, existing)
        print(json.dumps({"dry_run": True, "actions": actions}, indent=2))
        return 0

    if not token:
        print("portage-watch report: GITHUB_TOKEN is required", file=sys.stderr)
        return 2

    client = GitHubClient(args.repo, token)
    existing = client.list_issues(state="all")
    actions = plan_issue_actions(state, existing)
    if not actions:
        print("portage-watch report: no issue actions needed")
        return 0

    results = execute_actions(client, actions)
    for item in results:
        resp = item.get("response") or {}
        ident = resp.get("html_url") or resp.get("number") or "ok"
        print(f"portage-watch report: {item['track']} {item['action']} -> {ident}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="subcommand", required=True)

    probe = sub.add_parser("probe", help="Probe installed and ::gentoo Portage versions")
    probe.add_argument("--baseline", required=True, help="Baseline Portage PV (e.g. 3.0.83)")
    probe.add_argument("--repo-dir", type=Path, default=DEFAULT_REPO_DIR)
    probe.add_argument("--vdb-dir", type=Path, default=DEFAULT_VDB_DIR)
    probe.add_argument("--arch", default=None, help="Target Gentoo arch (auto-detected if omitted)")
    probe.add_argument("--github-output", type=Path, default=None)
    probe.add_argument("--step-summary", type=Path, default=None)
    probe.add_argument("--json", action="store_true", help="Emit JSON output")
    probe.set_defaults(func=_cmd_probe)

    report = sub.add_parser("report", help="Create/update/close deduplicated GitHub Issues")
    report.add_argument("--repo", required=True, help="GitHub owner/repo")
    report.add_argument("--event", default="", help="GitHub event name")
    report.add_argument("--run-url", default="", help="GitHub Actions run URL")
    report.add_argument("--baseline", default="", help="Baseline Portage PV")
    report.add_argument("--installed-pv", default="")
    report.add_argument("--installed-pvr", default="")
    report.add_argument("--tree-stable-cpv", default="")
    report.add_argument("--tree-testing-cpv", default="")
    report.add_argument("--newest-pvr", default="")
    report.add_argument("--newest-pv", default="")
    report.add_argument("--newest-channel", default="")
    report.add_argument("--any-drifted", default="false")
    report.add_argument("--prep-outcome", default="")
    report.add_argument("--stable-outcome", default="")
    report.add_argument("--full-tree-outcome", default="")
    report.add_argument("--testing-outcome", default="")
    report.add_argument("--dry-run", action="store_true")
    report.set_defaults(func=_cmd_report)

    return ap


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
