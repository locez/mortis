#!/usr/bin/env python3
"""Unit tests for scripts/portage-watch.py (stdlib unittest only)."""

from __future__ import annotations

import datetime as dt
import email.message
import importlib.util
import io
import json
import os
import tempfile
import unittest
import urllib.error
from pathlib import Path
from unittest import mock

_MODULE_PATH = Path(__file__).resolve().parent / "portage-watch.py"
_SPEC = importlib.util.spec_from_file_location("portage_watch", _MODULE_PATH)
assert _SPEC is not None and _SPEC.loader is not None
pw = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(pw)


def _make_state(**overrides) -> dict:
    base = {
        "repo": "locez/mortis",
        "event": "schedule",
        "run_url": "https://github.com/locez/mortis/actions/runs/1001",
        "baseline": "3.0.83",
        "installed_pv": "3.0.83",
        "installed_pvr": "3.0.83-r2",
        "tree_stable_cpv": "sys-apps/portage-3.0.83-r2",
        "tree_testing_cpv": "sys-apps/portage-3.0.84-r1",
        "newest_pv": "3.0.84",
        "newest_channel": "~amd64",
        "any_drifted": True,
        "stable_outcome": "success",
        "testing_outcome": "success",
    }
    base.update(overrides)
    return base


def _make_issue(
    number: int,
    *,
    state: str = "open",
    title: str = "Title",
    body: str = "",
    is_pr: bool = False,
) -> dict:
    issue = {"number": number, "state": state, "title": title, "body": body}
    if is_pr:
        issue["pull_request"] = {"url": "https://api.github.com/pulls/1"}
    return issue


def _make_version_issue(
    number: int,
    version: str,
    *,
    channel: str = "~amd64",
    status: str = "PASS",
    last_run: str = "https://github.com/locez/mortis/actions/runs/900",
    state: str = "open",
    title: str | None = None,
) -> dict:
    body = "\n".join(
        [
            "body",
            f"<!-- mortis-portage-watch:version:{version} -->",
            f"<!-- mortis-portage-watch:channel:{channel} -->",
            f"<!-- mortis-portage-watch:status:{status} -->",
            f"<!-- mortis-portage-watch:last-run:{last_run} -->",
        ]
    )
    return _make_issue(
        number,
        state=state,
        title=title or f"[Portage {version}] status ({channel})",
        body=body,
    )


def _make_failure_issue(
    number: int,
    *,
    last_run: str = "https://github.com/locez/mortis/actions/runs/900",
    state: str = "open",
) -> dict:
    body = "\n".join(
        [
            "failure body",
            "<!-- mortis-portage-watch:parity-failure -->",
            f"<!-- mortis-portage-watch:last-run:{last_run} -->",
        ]
    )
    return _make_issue(
        number, state=state, title=pw.PARITY_FAILURE_TITLE, body=body
    )


class _FakeHTTPResponse:
    def __init__(self, payload, headers: dict[str, str] | None = None) -> None:
        self._raw = json.dumps(payload).encode("utf-8")
        self.headers = email.message.Message()
        for key, value in (headers or {}).items():
            self.headers[key] = value

    def read(self) -> bytes:
        return self._raw

    def __enter__(self) -> "_FakeHTTPResponse":
        return self

    def __exit__(self, *args) -> None:
        return None


class TestVercmp(unittest.TestCase):
    CASES = [
        ("3.0.83", "3.0.83", 0),
        ("3.0.83", "3.0.83-r0", 0),
        ("3.0.83", "3.0.83-r1", -1),
        ("3.0.83-r2", "3.0.83-r10", -1),
        ("3.0.83-r10", "3.0.83-r2", 1),
        ("3.0.82.2", "3.0.83", -1),
        ("3.0.83", "3.0.84", -1),
        ("3.0.84", "3.0.83", 1),
        ("1.0", "1.0.0", -1),
        ("1.0.0", "1.0", 1),
        ("01.0", "1.0", 0),
        ("1.01", "1.1", -1),
        ("1.010", "1.01", 0),
        ("1.02", "1.003", 1),
        ("1.01", "1.001", 1),
        ("1.0", "1.0a", -1),
        ("1.0a", "1.0b", -1),
        ("1.0b", "1.0a", 1),
        ("1.0_alpha", "1.0_alpha0", 0),
        ("1.0_alpha1", "1.0_alpha2", -1),
        ("1.0_alpha", "1.0_beta", -1),
        ("1.0_beta", "1.0_pre", -1),
        ("1.0_pre", "1.0_rc", -1),
        ("1.0_rc1", "1.0", -1),
        ("1.0", "1.0_p1", -1),
        ("1.0_p1", "1.0_p2", -1),
        ("1.0_p1", "1.0_p1_rc1", 1),
        ("1.0_p1", "1.0_p1_p1", -1),
        ("1.0_alpha1_p2", "1.0_alpha1", 1),
        ("1.0_p1", "1.0.0_alpha1", -1),
    ]

    def test_pure_vercmp_and_portage_parity(self) -> None:
        for a, b, expected in self.CASES:
            with self.subTest(a=a, b=b):
                self.assertEqual(pw._vercmp_pure(a, b), expected)
                self.assertEqual(pw.vercmp(a, b), expected)
                with mock.patch.object(pw, "_portage_vercmp", None):
                    self.assertEqual(pw.vercmp(a, b), expected)

    def test_detect_arch_fallback_mapping(self) -> None:
        with mock.patch.object(pw, "_portage", None):
            with mock.patch("platform.machine", return_value="x86_64"):
                self.assertEqual(pw.detect_arch(), "amd64")
            with mock.patch("platform.machine", return_value="aarch64"):
                self.assertEqual(pw.detect_arch(), "arm64")

    def test_invalid_versions_rejected(self) -> None:
        for bad in ("", "abc", "1.0-r", "1.0_foo", "portage-3.0.83"):
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    pw._vercmp_pure(bad, "1.0")
                with self.assertRaises(ValueError):
                    pw.vercmp(bad, "1.0")


class TestProbe(unittest.TestCase):
    def _build_fixture(
        self,
        installed_pvrs: list[str],
        tree_entries: dict[str, str],
        *,
        extra_vdb_dirs: list[str] | None = None,
        extra_cache_files: dict[str, str] | None = None,
    ) -> tuple[Path, Path]:
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        root = Path(td.name)
        repo_dir = root / "repo"
        vdb_dir = root / "vdb"

        vdb_cat = vdb_dir / "sys-apps"
        vdb_cat.mkdir(parents=True)
        for pvr in installed_pvrs:
            (vdb_cat / f"portage-{pvr}").mkdir()
        for dirname in extra_vdb_dirs or []:
            (vdb_cat / dirname).mkdir()

        cache_cat = repo_dir / "metadata" / "md5-cache" / "sys-apps"
        cache_cat.mkdir(parents=True)
        for pvr, keywords in tree_entries.items():
            content = f"EAPI=8\nKEYWORDS={keywords}\nSLOT=0\n" if keywords is not None else "EAPI=8\nSLOT=0\n"
            (cache_cat / f"portage-{pvr}").write_text(content, encoding="utf-8")
        for fname, content in (extra_cache_files or {}).items():
            (cache_cat / fname).write_text(content, encoding="utf-8")

        return repo_dir, vdb_dir

    def test_all_matched_no_drift(self) -> None:
        repo_dir, vdb_dir = self._build_fixture(
            ["3.0.83-r2"],
            {"3.0.82.2-r1": "amd64", "3.0.83-r2": "amd64 arm64"},
        )
        tuesday = dt.datetime(2026, 12, 29, 3, 0, tzinfo=dt.timezone.utc)
        res = pw.probe_portage("3.0.83", repo_dir, vdb_dir, arch="amd64", now=tuesday)

        self.assertEqual(res["installed_cpv"], "sys-apps/portage-3.0.83-r2")
        self.assertEqual(res["tree_stable_cpv"], "sys-apps/portage-3.0.83-r2")
        self.assertEqual(res["tree_testing_cpv"], "sys-apps/portage-3.0.83-r2")
        self.assertEqual(res["newest_pv"], "3.0.83")
        self.assertEqual(res["newest_channel"], "stage3")
        self.assertFalse(res["stable_drifted"])
        self.assertFalse(res["testing_drifted"])
        self.assertFalse(res["any_drifted"])
        self.assertFalse(res["should_run_testing"])
        self.assertFalse(res["is_weekly"])

    def test_tilde_amd64_newer_and_live_ebuilds_excluded(self) -> None:
        repo_dir, vdb_dir = self._build_fixture(
            ["3.0.83-r2"],
            {
                "3.0.83-r2": "amd64 ~arm64",
                "3.0.84-r1": "~amd64 ~arm64",
                "3.0.9999": "amd64 ~amd64",
                "9999": "amd64 ~amd64",
            },
            extra_vdb_dirs=["-MERGING-portage-3.0.99", "portage-utils-0.97"],
            extra_cache_files={"portage-utils-9.9": "KEYWORDS=amd64\n"},
        )
        monday = dt.datetime(2026, 12, 28, 3, 0, tzinfo=dt.timezone.utc)
        res = pw.probe_portage("3.0.83", repo_dir, vdb_dir, arch="amd64", now=monday)

        self.assertEqual(res["tree_stable_cpv"], "sys-apps/portage-3.0.83-r2")
        self.assertEqual(res["tree_testing_cpv"], "sys-apps/portage-3.0.84-r1")
        self.assertEqual(res["newest_pv"], "3.0.84")
        self.assertEqual(res["newest_channel"], "~amd64")
        self.assertFalse(res["stable_drifted"])
        self.assertTrue(res["testing_drifted"])
        self.assertTrue(res["any_drifted"])
        self.assertTrue(res["should_run_testing"])
        self.assertTrue(res["is_weekly"])

    def test_stage3_bumped_above_baseline(self) -> None:
        repo_dir, vdb_dir = self._build_fixture(
            ["3.0.84-r1"],
            {"3.0.84-r1": "amd64"},
        )
        res = pw.probe_portage("3.0.83", repo_dir, vdb_dir, arch="amd64")
        self.assertEqual(res["newest_pv"], "3.0.84")
        self.assertEqual(res["newest_channel"], "stage3")
        self.assertTrue(res["stable_drifted"])
        self.assertTrue(res["testing_drifted"])
        self.assertTrue(res["any_drifted"])
        self.assertFalse(res["should_run_testing"])

    def test_tree_stable_graduated_ahead_of_stage3(self) -> None:
        repo_dir, vdb_dir = self._build_fixture(
            ["3.0.83-r2"],
            {"3.0.83-r2": "amd64", "3.0.84-r1": "amd64"},
        )
        res = pw.probe_portage("3.0.83", repo_dir, vdb_dir, arch="amd64")
        self.assertEqual(res["newest_pv"], "3.0.84")
        self.assertEqual(res["newest_channel"], "stable")
        self.assertTrue(res["stable_drifted"])
        self.assertTrue(res["any_drifted"])
        self.assertTrue(res["should_run_testing"])

    def test_revision_bump_within_baseline_pv(self) -> None:
        repo_dir, vdb_dir = self._build_fixture(
            ["3.0.83-r2"],
            {"3.0.83-r2": "amd64", "3.0.83-r3": "~amd64"},
        )
        res = pw.probe_portage("3.0.83", repo_dir, vdb_dir, arch="amd64")
        self.assertEqual(res["tree_testing_cpv"], "sys-apps/portage-3.0.83-r3")
        self.assertFalse(res["stable_drifted"])
        self.assertTrue(res["testing_drifted"])
        self.assertTrue(res["any_drifted"])
        self.assertTrue(res["should_run_testing"])
        self.assertEqual(res["newest_pvr"], "3.0.83-r3")
        self.assertEqual(res["newest_pv"], "3.0.83")
        self.assertEqual(res["newest_channel"], "~amd64")

    def test_revision_bump_r1_and_explicit_rev_baseline_alignment(self) -> None:
        # Baseline 3.0.83 with stage3=3.0.83 and ~amd64=3.0.83-r1:
        # PVR drift detection and should_run_testing must agree and route to Track 1.
        repo_dir, vdb_dir = self._build_fixture(
            ["3.0.83"],
            {"3.0.83": "amd64", "3.0.83-r1": "~amd64"},
        )
        res = pw.probe_portage("3.0.83", repo_dir, vdb_dir, arch="amd64")
        self.assertFalse(res["stable_drifted"])
        self.assertTrue(res["testing_drifted"])
        self.assertTrue(res["any_drifted"])
        self.assertTrue(res["should_run_testing"])
        self.assertEqual(res["newest_pvr"], "3.0.83-r1")
        self.assertEqual(res["newest_pv"], "3.0.83")
        self.assertEqual(res["newest_channel"], "~amd64")

        # Explicit revision baseline (`3.0.83-r1`) detects stage3 bump to `3.0.83-r2`.
        repo_dir2, vdb_dir2 = self._build_fixture(
            ["3.0.83-r2"],
            {"3.0.83-r2": "amd64"},
        )
        res2 = pw.probe_portage("3.0.83-r1", repo_dir2, vdb_dir2, arch="amd64")
        self.assertTrue(res2["stable_drifted"])
        self.assertTrue(res2["testing_drifted"])
        self.assertTrue(res2["any_drifted"])
        self.assertFalse(res2["should_run_testing"])
        self.assertEqual(res2["newest_pvr"], "3.0.83-r2")
        self.assertEqual(res2["newest_channel"], "stage3")

    def test_github_output_and_step_summary_files(self) -> None:
        repo_dir, vdb_dir = self._build_fixture(
            ["3.0.83-r2"], {"3.0.83-r2": "amd64", "3.0.84-r1": "~amd64"}
        )
        with tempfile.TemporaryDirectory() as td:
            out_path = Path(td) / "github_output.txt"
            sum_path = Path(td) / "summary.md"
            buf = io.StringIO()
            with mock.patch("sys.stdout", buf):
                rc = pw.main(
                    [
                        "probe",
                        "--baseline",
                        "3.0.83",
                        "--repo-dir",
                        str(repo_dir),
                        "--vdb-dir",
                        str(vdb_dir),
                        "--arch",
                        "amd64",
                        "--github-output",
                        str(out_path),
                        "--step-summary",
                        str(sum_path),
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0)
            parsed = json.loads(buf.getvalue())
            self.assertEqual(parsed["newest_pv"], "3.0.84")
            gh_lines = dict(
                line.split("=", 1)
                for line in out_path.read_text(encoding="utf-8").splitlines()
            )
            self.assertEqual(gh_lines["newest_pv"], "3.0.84")
            self.assertEqual(gh_lines["should_run_testing"], "true")
            self.assertEqual(gh_lines["stable_drifted"], "false")
            self.assertIn("Portage Version Probe", sum_path.read_text(encoding="utf-8"))


class TestPlanIssueActions(unittest.TestCase):
    def test_track1_create_pass(self) -> None:
        actions = pw.plan_issue_actions(_make_state(), [])
        self.assertEqual(len(actions), 1)
        act = actions[0]
        self.assertEqual(act["action"], "create")
        self.assertEqual(act["track"], "version")
        self.assertEqual(
            act["title"],
            "[Portage 3.0.84] New Portage version detected (~amd64) — parity PASS",
        )
        self.assertIn("<!-- mortis-portage-watch:version:3.0.84 -->", act["body"])
        self.assertIn("<!-- mortis-portage-watch:channel:~amd64 -->", act["body"])
        self.assertIn("<!-- mortis-portage-watch:status:PASS -->", act["body"])
        self.assertIn("PORTAGE_BASELINE", act["body"])
        self.assertIn("docs/COMPATIBILITY.md", act["body"])

    def test_track1_create_fail(self) -> None:
        actions = pw.plan_issue_actions(
            _make_state(testing_outcome="failure"), []
        )
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["action"], "create")
        self.assertEqual(actions[0]["title"], "[Portage 3.0.84] Parity FAILURE (~amd64)")
        self.assertIn("<!-- mortis-portage-watch:status:FAIL -->", actions[0]["body"])

    def test_track1_dedup_open_no_comment_spam(self) -> None:
        existing = [_make_version_issue(42, "3.0.84", channel="~amd64", status="PASS")]
        actions = pw.plan_issue_actions(_make_state(), existing)
        self.assertEqual([a["action"] for a in actions], ["update"])
        self.assertEqual(actions[0]["number"], 42)
        self.assertNotIn("state", actions[0])

    def test_track1_status_flip_comments(self) -> None:
        existing_pass = [
            _make_version_issue(42, "3.0.84", channel="~amd64", status="PASS")
        ]
        acts_fail = pw.plan_issue_actions(
            _make_state(testing_outcome="failure"), existing_pass
        )
        self.assertEqual([a["action"] for a in acts_fail], ["update", "comment"])
        self.assertIn("`PASS` -> `FAIL`", acts_fail[1]["body"])

        existing_fail = [
            _make_version_issue(42, "3.0.84", channel="~amd64", status="FAIL")
        ]
        acts_pass = pw.plan_issue_actions(
            _make_state(testing_outcome="success"), existing_fail
        )
        self.assertEqual([a["action"] for a in acts_pass], ["update", "comment"])
        self.assertIn("`FAIL` -> `PASS`", acts_pass[1]["body"])

    def test_track1_channel_change_comments(self) -> None:
        existing = [_make_version_issue(42, "3.0.84", channel="~amd64", status="PASS")]
        actions = pw.plan_issue_actions(
            _make_state(newest_channel="stable"), existing
        )
        self.assertEqual([a["action"] for a in actions], ["update", "comment"])
        self.assertIn("`~amd64` -> `stable`", actions[1]["body"])

    def test_track1_closed_issue_stays_closed_when_acknowledged_and_pass(self) -> None:
        existing = [
            _make_version_issue(
                42, "3.0.84", channel="~amd64", status="PASS", state="closed"
            )
        ]
        actions = pw.plan_issue_actions(_make_state(newest_channel="~amd64"), existing)
        self.assertEqual(actions, [])

    def test_track1_closed_issue_reopens_on_failure(self) -> None:
        existing = [
            _make_version_issue(
                42, "3.0.84", channel="~amd64", status="PASS", state="closed"
            )
        ]
        actions = pw.plan_issue_actions(
            _make_state(testing_outcome="failure"), existing
        )
        self.assertEqual([a["action"] for a in actions], ["update", "comment"])
        self.assertEqual(actions[0]["state"], "open")
        self.assertIn("parity failed", actions[1]["body"])

    def test_track1_closed_issue_reopens_on_channel_graduation(self) -> None:
        existing = [
            _make_version_issue(
                42, "3.0.84", channel="~amd64", status="PASS", state="closed"
            )
        ]
        actions = pw.plan_issue_actions(
            _make_state(newest_channel="stable"), existing
        )
        self.assertEqual([a["action"] for a in actions], ["update", "comment"])
        self.assertEqual(actions[0]["state"], "open")
        self.assertIn("channel graduated", actions[1]["body"])

    def test_track2_pre_probe_stable_failure_creates_issue(self) -> None:
        state = _make_state(
            installed_pv="",
            installed_pvr="",
            tree_stable_cpv="",
            tree_testing_cpv="",
            newest_pv="",
            newest_channel="",
            any_drifted=False,
            stable_outcome="failure",
            testing_outcome="skipped",
        )
        actions = pw.plan_issue_actions(state, [])
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["action"], "create")
        self.assertEqual(actions[0]["track"], "parity-failure")
        self.assertEqual(actions[0]["title"], pw.PARITY_FAILURE_TITLE)
        self.assertIn(pw.PARITY_FAILURE_MARKER, actions[0]["body"])

    def test_track1_revision_bump_routes_consistently_on_pass_and_fail(self) -> None:
        base = _make_state(
            baseline="3.0.83",
            installed_pv="3.0.83",
            installed_pvr="3.0.83",
            tree_stable_cpv="sys-apps/portage-3.0.83",
            tree_testing_cpv="sys-apps/portage-3.0.83-r1",
            newest_pvr="3.0.83-r1",
            newest_pv="3.0.83",
            newest_channel="~amd64",
            any_drifted=True,
            stable_outcome="success",
            testing_outcome="failure",
        )
        acts_fail = pw.plan_issue_actions(base, [])
        self.assertEqual(len(acts_fail), 1)
        self.assertEqual(acts_fail[0]["track"], "version")
        self.assertEqual(acts_fail[0]["title"], "[Portage 3.0.83-r1] Parity FAILURE (~amd64)")
        self.assertIn("<!-- mortis-portage-watch:version:3.0.83-r1 -->", acts_fail[0]["body"])
        self.assertIn("<!-- mortis-portage-watch:status:FAIL -->", acts_fail[0]["body"])

        acts_pass = pw.plan_issue_actions({**base, "testing_outcome": "success"}, [])
        self.assertEqual(len(acts_pass), 1)
        self.assertEqual(acts_pass[0]["track"], "version")
        self.assertEqual(
            acts_pass[0]["title"],
            "[Portage 3.0.83-r1] New Portage version detected (~amd64) — parity PASS",
        )
        self.assertIn("<!-- mortis-portage-watch:version:3.0.83-r1 -->", acts_pass[0]["body"])

    def test_track2_testing_failure_without_drift_creates_issue(self) -> None:
        state = _make_state(
            tree_testing_cpv="sys-apps/portage-3.0.83-r3",
            newest_pv="3.0.83",
            newest_channel="stage3",
            any_drifted=False,
            stable_outcome="success",
            testing_outcome="failure",
        )
        actions = pw.plan_issue_actions(state, [])
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["track"], "parity-failure")
        self.assertEqual(actions[0]["action"], "create")

    def test_track2_dedup_new_run_comments_and_same_run_skips_comment(self) -> None:
        state = _make_state(
            any_drifted=False,
            newest_pv="3.0.83",
            newest_channel="stage3",
            stable_outcome="failure",
            testing_outcome="skipped",
            run_url="https://github.com/locez/mortis/actions/runs/2000",
        )
        existing_diff = [
            _make_failure_issue(
                77, last_run="https://github.com/locez/mortis/actions/runs/1999"
            )
        ]
        acts_diff = pw.plan_issue_actions(state, existing_diff)
        self.assertEqual([a["action"] for a in acts_diff], ["update", "comment"])
        self.assertEqual(acts_diff[0]["number"], 77)

        existing_same = [
            _make_failure_issue(
                77, last_run="https://github.com/locez/mortis/actions/runs/2000"
            )
        ]
        acts_same = pw.plan_issue_actions(state, existing_same)
        self.assertEqual([a["action"] for a in acts_same], ["update"])

    def test_track2_auto_closes_on_full_recovery(self) -> None:
        state = _make_state(
            any_drifted=False,
            newest_pv="3.0.83",
            newest_channel="stage3",
            stable_outcome="success",
            testing_outcome="skipped",
        )
        existing = [_make_failure_issue(77)]
        actions = pw.plan_issue_actions(state, existing)
        self.assertEqual([a["action"] for a in actions], ["comment", "update"])
        self.assertIn("Auto-closing", actions[0]["body"])
        self.assertEqual(actions[1]["state"], "closed")
        self.assertEqual(actions[1]["number"], 77)

    def test_track2_ignores_closed_failure_and_ignores_pull_requests(self) -> None:
        state = _make_state(
            any_drifted=False,
            newest_pv="3.0.83",
            newest_channel="stage3",
            stable_outcome="failure",
            testing_outcome="skipped",
        )
        existing = [
            _make_failure_issue(50, state="closed"),
            _make_issue(
                51,
                state="open",
                body=pw.PARITY_FAILURE_MARKER,
                is_pr=True,
            ),
        ]
        actions = pw.plan_issue_actions(state, existing)
        self.assertEqual(len(actions), 1)
        self.assertEqual(actions[0]["action"], "create")

    def test_simultaneous_stable_failure_and_tilde_drift_pass(self) -> None:
        state = _make_state(
            newest_pv="3.0.84",
            newest_channel="~amd64",
            any_drifted=True,
            stable_outcome="failure",
            testing_outcome="success",
        )
        actions = pw.plan_issue_actions(state, [])
        self.assertEqual([a["track"] for a in actions], ["version", "parity-failure"])
        self.assertIn("parity PASS", actions[0]["title"])
        self.assertEqual(actions[1]["title"], pw.PARITY_FAILURE_TITLE)

    def test_track2_prep_failure_creates_issue_with_outcome_table(self) -> None:
        state = _make_state(
            installed_pv="",
            installed_pvr="",
            tree_stable_cpv="",
            tree_testing_cpv="",
            newest_pv="",
            newest_channel="",
            any_drifted=False,
            prep_outcome="failure",
            stable_outcome="skipped",
            full_tree_outcome="skipped",
            testing_outcome="skipped",
        )
        actions = pw.plan_issue_actions(state, [])
        self.assertEqual(len(actions), 1)
        act = actions[0]
        self.assertEqual(act["action"], "create")
        self.assertEqual(act["track"], "parity-failure")
        self.assertIn("| `prep` | `failure` |", act["body"])
        self.assertIn("| `parity-stable` | `skipped` |", act["body"])
        self.assertIn("| `full-tree-solve` | `skipped` |", act["body"])
        self.assertIn("| `parity-testing` | `skipped` |", act["body"])

    def test_track2_full_tree_failure_creates_and_updates_existing_issue(self) -> None:
        state = _make_state(
            newest_pv="3.0.83",
            newest_channel="stage3",
            any_drifted=False,
            prep_outcome="success",
            stable_outcome="success",
            full_tree_outcome="failure",
            testing_outcome="skipped",
            run_url="https://github.com/locez/mortis/actions/runs/3001",
        )
        created = pw.plan_issue_actions(state, [])
        self.assertEqual(len(created), 1)
        self.assertEqual(created[0]["action"], "create")
        self.assertEqual(created[0]["track"], "parity-failure")
        self.assertIn("| `prep` | `success` |", created[0]["body"])
        self.assertIn("| `full-tree-solve` | `failure` |", created[0]["body"])

        existing = [
            _make_failure_issue(
                88, last_run="https://github.com/locez/mortis/actions/runs/3000"
            )
        ]
        updated = pw.plan_issue_actions(state, existing)
        self.assertEqual([a["action"] for a in updated], ["update", "comment"])
        self.assertIn("`prep`: `success`", updated[1]["body"])
        self.assertIn("`full-tree-solve`: `failure`", updated[1]["body"])

    def test_track1_stage3_and_stable_fail_on_prep_or_full_tree_failure(self) -> None:
        for channel in ("stage3", "stable"):
            for overrides in (
                {
                    "prep_outcome": "failure",
                    "stable_outcome": "skipped",
                    "full_tree_outcome": "skipped",
                    "testing_outcome": "skipped",
                },
                {
                    "prep_outcome": "success",
                    "stable_outcome": "success",
                    "full_tree_outcome": "failure",
                    "testing_outcome": "skipped",
                },
            ):
                with self.subTest(channel=channel, overrides=overrides):
                    state = _make_state(
                        newest_pv="3.0.84",
                        newest_channel=channel,
                        any_drifted=True,
                        **overrides,
                    )
                    actions = pw.plan_issue_actions(state, [])
                    self.assertEqual(
                        [a["track"] for a in actions], ["version", "parity-failure"]
                    )
                    self.assertEqual(
                        actions[0]["title"],
                        f"[Portage 3.0.84] Parity FAILURE ({channel})",
                    )
                    self.assertIn(
                        "<!-- mortis-portage-watch:status:FAIL -->", actions[0]["body"]
                    )

    def test_track1_tilde_arch_ignores_full_tree_failure_while_track2_reports(self) -> None:
        state = _make_state(
            newest_pv="3.0.84",
            newest_channel="~amd64",
            any_drifted=True,
            prep_outcome="success",
            stable_outcome="success",
            full_tree_outcome="failure",
            testing_outcome="success",
        )
        actions = pw.plan_issue_actions(state, [])
        self.assertEqual([a["track"] for a in actions], ["version", "parity-failure"])
        self.assertIn("parity PASS", actions[0]["title"])
        self.assertEqual(actions[1]["title"], pw.PARITY_FAILURE_TITLE)

    def test_track2_auto_close_with_all_four_outcomes_and_guards(self) -> None:
        existing = [_make_failure_issue(77)]

        for full_tree, testing in (
            ("success", "success"),
            ("success", "skipped"),
            ("skipped", "skipped"),
        ):
            with self.subTest(full_tree=full_tree, testing=testing):
                state = _make_state(
                    any_drifted=False,
                    newest_pv="3.0.83",
                    newest_channel="stage3",
                    prep_outcome="success",
                    stable_outcome="success",
                    full_tree_outcome=full_tree,
                    testing_outcome=testing,
                )
                actions = pw.plan_issue_actions(state, existing)
                self.assertEqual([a["action"] for a in actions], ["comment", "update"])
                self.assertIn("`prep`: `success`", actions[0]["body"])
                self.assertIn(f"`full-tree-solve`: `{full_tree}`", actions[0]["body"])
                self.assertIn("Auto-closing", actions[0]["body"])
                self.assertEqual(actions[1]["state"], "closed")

        # Non-clean outcomes must NOT auto-close an open Track 2 failure issue.
        base_recovery = {
            "any_drifted": False,
            "newest_pv": "3.0.83",
            "newest_channel": "stage3",
            "prep_outcome": "success",
            "stable_outcome": "success",
            "full_tree_outcome": "success",
            "testing_outcome": "skipped",
        }
        for bad_overrides in (
            {"prep_outcome": "cancelled"},
            {"full_tree_outcome": "cancelled"},
            {"testing_outcome": "cancelled"},
            {
                "any_drifted": True,
                "newest_pv": "3.0.84",
                "newest_channel": "~amd64",
                "testing_outcome": "failure",
            },
        ):
            with self.subTest(bad_overrides=bad_overrides):
                state = _make_state(**(base_recovery | bad_overrides))
                actions = pw.plan_issue_actions(state, existing)
                self.assertFalse(
                    any(
                        a.get("track") == "parity-failure" and a.get("state") == "closed"
                        for a in actions
                    )
                )

    def test_legacy_outcome_table_omits_empty_prep_and_full_tree(self) -> None:
        actions = pw.plan_issue_actions(_make_state(), [])
        self.assertEqual(len(actions), 1)
        self.assertNotIn("| `prep` |", actions[0]["body"])
        self.assertNotIn("| `full-tree-solve` |", actions[0]["body"])


class TestGitHubClient(unittest.TestCase):
    def test_pagination_filters_pull_requests_and_sends_headers(self) -> None:
        requests_seen: list[tuple[str, str, dict[str, str]]] = []
        responses = [
            _FakeHTTPResponse(
                [
                    {"number": 1, "state": "open", "body": "issue 1"},
                    {"number": 2, "state": "open", "body": "pr", "pull_request": {}},
                ],
                headers={
                    "Link": (
                        '<https://api.example/repos/locez/mortis/issues?state=all&per_page=100&page=1>; rel="prev", '
                        '<https://api.example/repos/locez/mortis/issues?state=all&per_page=100&page=2>; rel="next", '
                        '<https://api.example/repos/locez/mortis/issues?state=all&per_page=100&page=2>; rel="last"'
                    )
                },
            ),
            _FakeHTTPResponse(
                [{"number": 3, "state": "closed", "body": "issue 3"}],
                headers={},
            ),
        ]

        def fake_open(req, timeout=30):
            requests_seen.append((req.get_method(), req.full_url, dict(req.header_items())))
            return responses.pop(0)

        client = pw.GitHubClient(
            "locez/mortis",
            "secret-token",
            api_base="https://api.example",
            opener=fake_open,
        )
        issues = client.list_issues(state="all")

        self.assertEqual([i["number"] for i in issues], [1, 3])
        self.assertEqual(len(requests_seen), 2)
        headers = {k.lower(): v for k, v in requests_seen[0][2].items()}
        self.assertEqual(headers["authorization"], "Bearer secret-token")
        self.assertEqual(headers["accept"], "application/vnd.github+json")
        self.assertEqual(headers["x-github-api-version"], "2022-11-28")

    def test_execute_actions_create_update_comment(self) -> None:
        calls: list[tuple[str, str, dict | None]] = []

        def fake_open(req, timeout=30):
            body = json.loads(req.data.decode("utf-8")) if req.data else None
            calls.append((req.get_method(), req.full_url, body))
            return _FakeHTTPResponse({"number": 99, "html_url": "https://github.com/locez/mortis/issues/99"})

        client = pw.GitHubClient(
            "locez/mortis",
            "tok",
            api_base="https://api.example",
            opener=fake_open,
        )
        actions = [
            {"action": "create", "track": "version", "title": "T1", "body": "B1"},
            {"action": "update", "track": "version", "number": 42, "state": "open", "title": "T2", "body": "B2"},
            {"action": "comment", "track": "parity-failure", "number": 42, "body": "C1"},
        ]
        results = pw.execute_actions(client, actions)
        self.assertEqual(len(results), 3)
        self.assertEqual(
            calls,
            [
                ("POST", "https://api.example/repos/locez/mortis/issues", {"title": "T1", "body": "B1"}),
                ("PATCH", "https://api.example/repos/locez/mortis/issues/42", {"title": "T2", "body": "B2", "state": "open"}),
                ("POST", "https://api.example/repos/locez/mortis/issues/42/comments", {"body": "C1"}),
            ],
        )

    def test_retries_transient_http_error(self) -> None:
        attempts = 0

        def fake_open(req, timeout=30):
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise urllib.error.HTTPError(
                    req.full_url, 502, "Bad Gateway", hdrs=None, fp=io.BytesIO(b"retry")
                )
            return _FakeHTTPResponse([])

        client = pw.GitHubClient(
            "locez/mortis",
            "tok",
            api_base="https://api.example",
            opener=fake_open,
        )
        with mock.patch("time.sleep"):
            self.assertEqual(client.list_issues(), [])
        self.assertEqual(attempts, 2)

    def _run_report_cli_dry_run(self, **overrides: str) -> dict:
        flags = {
            "--repo": "locez/mortis",
            "--event": "schedule",
            "--run-url": "https://github.com/locez/mortis/actions/runs/5",
            "--baseline": "3.0.83",
            "--installed-pv": "3.0.83",
            "--installed-pvr": "3.0.83-r2",
            "--tree-stable-cpv": "sys-apps/portage-3.0.83-r2",
            "--tree-testing-cpv": "sys-apps/portage-3.0.84-r1",
            "--newest-pv": "3.0.84",
            "--newest-channel": "~amd64",
            "--any-drifted": "true",
            "--stable-outcome": "success",
            "--testing-outcome": "success",
        }
        for key, val in overrides.items():
            flags[f"--{key.replace('_', '-')}"] = val
        argv = ["report"]
        for flag, val in flags.items():
            argv.extend([flag, val])
        argv.append("--dry-run")

        buf = io.StringIO()
        env = {k: v for k, v in os.environ.items() if k != "GITHUB_TOKEN"}
        with mock.patch.dict(os.environ, env, clear=True), mock.patch("sys.stdout", buf):
            rc = pw.main(argv)
        self.assertEqual(rc, 0)
        return json.loads(buf.getvalue())

    def test_report_cli_dry_run_without_token(self) -> None:
        out = self._run_report_cli_dry_run()
        self.assertTrue(out["dry_run"])
        self.assertEqual(len(out["actions"]), 1)
        self.assertEqual(out["actions"][0]["action"], "create")

    def test_report_cli_dry_run_with_prep_and_full_tree_outcomes(self) -> None:
        out = self._run_report_cli_dry_run(
            run_url="https://github.com/locez/mortis/actions/runs/6",
            tree_testing_cpv="sys-apps/portage-3.0.83-r2",
            newest_pv="3.0.83",
            newest_channel="stage3",
            any_drifted="false",
            prep_outcome="success",
            stable_outcome="success",
            full_tree_outcome="failure",
            testing_outcome="skipped",
        )
        self.assertTrue(out["dry_run"])
        self.assertEqual(len(out["actions"]), 1)
        act = out["actions"][0]
        self.assertEqual(act["track"], "parity-failure")
        self.assertEqual(act["action"], "create")
        self.assertIn("| `prep` | `success` |", act["body"])
        self.assertIn("| `full-tree-solve` | `failure` |", act["body"])


if __name__ == "__main__":
    unittest.main()
