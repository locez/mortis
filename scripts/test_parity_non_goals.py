#!/usr/bin/env python3
"""Unit tests for proof-based Portage non-goal classification in `scripts/parity_non_goals.py`."""

import io
import json
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import parity_extra as pe
import parity_non_goals as png


# --- Shared fixture builders (Rule of Two) ---


def make_action(
    cpv: str,
    *,
    kind: str = "ebuild",
    flags: str = "",
    slot: str = "0",
    repo: str | None = "gentoo",
    enabled=(),
    disabled=(),
    build_id: str | None = None,
) -> dict:
    return {
        "kind": kind,
        "flags": flags,
        "cpn": png.cpv_to_cpn(cpv),
        "build_id": build_id,
        "slot": slot,
        "repo": repo,
        "enabled": set(enabled),
        "disabled": set(disabled),
        "printed_vars": {"USE"},
    }


def make_vdb(
    cpv: str,
    *,
    slot: str = "0",
    repo: str | None = "gentoo",
    enabled=(),
    disabled=(),
    deps: dict[str, str] | None = None,
    eapi: str = "8",
    use_known: bool = True,
) -> dict:
    return {
        "cpv": cpv,
        "slot": slot,
        "repo": repo,
        "enabled": set(enabled),
        "disabled": set(disabled),
        "use_known": use_known,
        "eapi": eapi,
        "deps": deps if deps is not None else {},
    }


def make_dep_lookup(table: dict[str, dict[str, str] | None]):
    """Injectable `dep_lookup` returning `None` (fail-closed) when a CPV is absent."""
    return lambda cpv, kind, repo: table.get(cpv)


def make_rebuilt_ns_case(
    *,
    emerge_cmd: list[str] | None = None,
    cand_cpv: str = "dev-java/openjdk-bin-21.0.9_p10",
    cand_kind: str = "binary",
    cand_flags: str = "NSg",
    cand_slot: str = "21",
    cand_enabled=("alsa",),
    cand_disabled=("doc",),
    extra_e: dict | None = None,
    extra_m: dict | None = None,
    vdb: list[dict] | None = None,
    deps: dict[str, dict[str, str] | None] | None = None,
    set_lookup=None,
    implicit_use=(),
    emerge_env: dict | None = None,
):
    cmd = emerge_cmd or ["emerge", "-pv", "--color=n", "--ignore-default-opts", "-uDNG", "--dynamic-deps=n", "@world"]
    e_map = {
        cand_cpv: make_action(
            cand_cpv,
            kind=cand_kind,
            flags=cand_flags,
            slot=cand_slot,
            enabled=cand_enabled,
            disabled=cand_disabled,
            build_id="1" if cand_kind == "binary" else None,
        ),
        **(extra_e or {}),
    }
    m_map = dict(extra_m or {})
    vdb_list = (
        vdb
        if vdb is not None
        else [make_vdb("dev-java/openjdk-bin-25.0.5.1_p2", slot="25", enabled=("alsa",), disabled=("doc",))]
    )
    dep_table = deps if deps is not None else {}
    only_e = sorted(set(e_map) - set(m_map))
    return png.classify_sat_non_goals(
        only_e,
        e_map,
        m_map,
        cmd,
        emerge_env=emerge_env,
        vdb_entries=vdb_list,
        dep_lookup=make_dep_lookup(dep_table),
        set_lookup=set_lookup,
        implicit_use=frozenset(implicit_use),
    )


def make_emptytree_anyof_case(
    *,
    emerge_cmd: list[str] | None = None,
    cand_cpv: str = "dev-build/automake-1.19",
    cand_flags: str = "R",
    cand_slot: str = "1.19",
    cand_kind: str = "ebuild",
    other_cpv: str | None = "dev-build/automake-1.20",
    other_slot: str = "1.20",
    other_in_e: bool = True,
    other_in_m: bool = True,
    other_kind_m: str = "ebuild",
    other_enabled=(),
    other_disabled=("test", "doc"),
    python_bdepend: str = "|| ( >=dev-build/automake-1.20:1.20 >=dev-build/automake-1.19:1.19 )",
    python_enabled=(),
    python_disabled=("legacy",),
    libtool_rdepend: str = ">=dev-build/automake-1.13:*",
    extra_common: dict | None = None,
    extra_deps: dict[str, dict[str, str] | None] | None = None,
    vdb: list[dict] | None = None,
    set_lookup=None,
    implicit_use=(),
):
    cmd = emerge_cmd or ["emerge", "-pv", "--color=n", "--ignore-default-opts", "-e", "-1", "--dynamic-deps=n", "app-arch/zstd"]
    e_map = {
        cand_cpv: make_action(cand_cpv, kind=cand_kind, flags=cand_flags, slot=cand_slot, disabled=("test",)),
        "dev-build/libtool-2.6.2": make_action("dev-build/libtool-2.6.2", flags="U", slot="2"),
        "dev-lang/python-3.14.10_p1": make_action(
            "dev-lang/python-3.14.10_p1", flags="R", slot="3.14", enabled=python_enabled, disabled=python_disabled
        ),
        **(extra_common or {}),
    }
    m_map = {
        "dev-build/libtool-2.6.2": make_action("dev-build/libtool-2.6.2", slot="2"),
        "dev-lang/python-3.14.10_p1": make_action(
            "dev-lang/python-3.14.10_p1", slot="3.14", enabled=python_enabled, disabled=python_disabled
        ),
        **(extra_common or {}),
    }
    if other_cpv is not None:
        if other_in_e:
            e_map[other_cpv] = make_action(
                other_cpv, flags="NS", slot=other_slot, enabled=other_enabled, disabled=other_disabled
            )
        if other_in_m:
            m_map[other_cpv] = make_action(
                other_cpv, kind=other_kind_m, slot=other_slot, enabled=other_enabled, disabled=other_disabled
            )
    dep_table: dict[str, dict[str, str] | None] = {
        "dev-build/libtool-2.6.2": {"EAPI": "8", "DEPEND": libtool_rdepend, "RDEPEND": libtool_rdepend},
        "dev-lang/python-3.14.10_p1": {"EAPI": "8", "BDEPEND": python_bdepend},
    }
    if other_cpv is not None:
        dep_table[other_cpv] = {"EAPI": "8", "RDEPEND": "dev-lang/perl"}
    if extra_deps:
        dep_table.update(extra_deps)
    only_e = sorted(set(e_map) - set(m_map))
    return png.classify_sat_non_goals(
        only_e,
        e_map,
        m_map,
        cmd,
        vdb_entries=vdb if vdb is not None else [],
        dep_lookup=make_dep_lookup(dep_table),
        set_lookup=set_lookup,
        implicit_use=frozenset(implicit_use),
    )


def run_compare_mocked(
    name: str,
    emerge_cmd: list[str],
    emerge_stdout: str,
    mortis_actions: list[dict],
    *,
    vdb_entries=None,
    deps: dict[str, dict[str, str] | None] | None = None,
    implicit_use=(),
) -> tuple[list[str], str]:
    mortis_json = json.dumps({"status": "resolved", "use_expand_hidden": [], "actions": mortis_actions})
    pe_cp = subprocess.CompletedProcess(args=emerge_cmd, returncode=0, stdout=emerge_stdout, stderr="")
    pm_cp = subprocess.CompletedProcess(args=["mortis"], returncode=0, stdout=mortis_json, stderr="")
    buf = io.StringIO()
    with mock.patch.object(pe, "run_cmd", side_effect=[pe_cp, pm_cp]), redirect_stdout(buf):
        errs = pe.compare_sat_case(
            name,
            emerge_cmd,
            ["mortis", "resolve", "--json"],
            emerge_env={},
            mortis_env={},
            vdb_entries=vdb_entries if vdb_entries is not None else [],
            dep_lookup=make_dep_lookup(deps or {}),
            implicit_use=frozenset(implicit_use),
        )
    return errs, buf.getvalue()


# --- Tests ---


class TestParseEmergePvAndCli(unittest.TestCase):
    def test_parse_emerge_pv_captures_flags_cpn_and_build_id(self):
        out = "\n".join([
            '[binary  NSg   ] dev-java/openjdk-bin-21.0.9_p10-1:21::gentoo [25.0.5.1_p2:25::gentoo] USE="alsa -doc" 0 KiB',
            '[binary   R  g ] sys-devel/binutils-2.45-r1-2:2.45::gentoo  USE="nls" 0 KiB',
            '[binary     UDg] app-misc/demo-1.0-3:0/1::ov  USE="foo" 0 KiB',
            '[ebuild   R    ] dev-build/automake-1.19:1.19::gentoo  USE="-test -verify-sig" 0 KiB',
            '[ebuild  NS    ] dev-build/automake-1.20:1.20::gentoo [1.19:1.19::gentoo] USE="-test" 1,655 KiB',
            '[ebuild  N     ] dev-libs/fresh-1.0::gentoo  USE="" 0 KiB',
            '[uninstall     ] app-misc/old-1.0::gentoo',
        ])
        parsed = pe.parse_emerge_pv(out)
        self.assertEqual(parsed["dev-java/openjdk-bin-21.0.9_p10"]["flags"], "NSg")
        self.assertEqual(parsed["dev-java/openjdk-bin-21.0.9_p10"]["cpn"], "dev-java/openjdk-bin")
        self.assertEqual(parsed["dev-java/openjdk-bin-21.0.9_p10"]["build_id"], "1")
        self.assertEqual(parsed["dev-java/openjdk-bin-21.0.9_p10"]["slot"], "21")
        self.assertEqual(parsed["sys-devel/binutils-2.45-r1"]["flags"], "Rg")
        self.assertEqual(parsed["sys-devel/binutils-2.45-r1"]["build_id"], "2")
        self.assertEqual(parsed["app-misc/demo-1.0"]["flags"], "UDg")
        self.assertEqual(parsed["app-misc/demo-1.0"]["slot"], "0/1")
        self.assertEqual(parsed["dev-build/automake-1.19"]["flags"], "R")
        self.assertEqual(parsed["dev-build/automake-1.19"]["cpn"], "dev-build/automake")
        self.assertEqual(parsed["dev-build/automake-1.20"]["flags"], "NS")
        self.assertEqual(parsed["dev-libs/fresh-1.0"]["flags"], "N")
        self.assertEqual(parsed["app-misc/old-1.0"]["flags"], "")
        self.assertEqual(parsed["app-misc/old-1.0"]["kind"], "uninstall")

    def test_parse_emerge_cli_clusters_double_dash_and_rebuilt_binaries(self):
        c1 = png.parse_emerge_cli(["emerge", "-pv", "-uDNG", "--dynamic-deps=n", "@world"])
        self.assertTrue(c1.rebuilt_binaries_enabled and c1.usepkgonly and not c1.dynamic_deps and not c1.bdeps_for_built)
        self.assertEqual(c1.targets, ("@world",))

        c2 = png.parse_emerge_cli(["emerge", "-uDNK", "@world"])
        self.assertTrue(c2.rebuilt_binaries_enabled)

        c3 = png.parse_emerge_cli(["emerge", "-uDNg", "@world"])
        self.assertFalse(c3.rebuilt_binaries_enabled)

        c4 = png.parse_emerge_cli(["emerge", "-uDNg", "--rebuilt-binaries=y", "@world"])
        self.assertTrue(c4.rebuilt_binaries_enabled)

        c5 = png.parse_emerge_cli(["emerge", "-uDNG", "--rebuilt-binaries=n", "@world"])
        self.assertFalse(c5.rebuilt_binaries_enabled)

        c6 = png.parse_emerge_cli(["emerge", "-uG", "--deep=1", "@world"])
        self.assertFalse(c6.rebuilt_binaries_enabled)

        c7 = png.parse_emerge_cli(["emerge", "-pve", "-1", "app-arch/zstd"])
        self.assertTrue(c7.emptytree and not c7.update)

        c8 = png.parse_emerge_cli(["emerge", "-eu", "app-arch/zstd"])
        self.assertTrue(c8.emptytree and c8.update)

        c9 = png.parse_emerge_cli(["emerge", "-e", "--", "-u", "app-arch/zstd"])
        self.assertTrue(c9.emptytree and not c9.update)
        self.assertEqual(c9.targets, ("-u", "app-arch/zstd"))

        c10 = png.parse_emerge_cli(["emerge", "-e1", "app-arch/zstd"], {"EMERGE_DEFAULT_OPTS": "--update"})
        self.assertTrue(c10.update)
        c11 = png.parse_emerge_cli(
            ["emerge", "--ignore-default-opts", "-e1", "app-arch/zstd"],
            {"EMERGE_DEFAULT_OPTS": "--update"},
        )
        self.assertFalse(c11.update)


class TestRule1RebuiltBinariesOlderSlotNs(unittest.TestCase):
    def test_positive_auto_uDNG_uDNK_and_explicit_rebuilt_binaries(self):
        for flags in (
            ["-uDNG", "--dynamic-deps=n", "@world"],
            ["-uDNK", "--dynamic-deps=n", "@world"],
            ["-uDNg", "--rebuilt-binaries=y", "--dynamic-deps=n", "@world"],
            ["-uDNg", "--rebuilt-binaries", "@world"],
        ):
            rem, waived = make_rebuilt_ns_case(emerge_cmd=["emerge", "-pv", "--ignore-default-opts", *flags])
            self.assertEqual(rem, [], flags)
            self.assertEqual(waived, {png.RULE_REBUILT_BINARIES_OLDER_SLOT_NS: ["dev-java/openjdk-bin-21.0.9_p10"]}, flags)

    def test_positive_satisfied_unslotted_dep_disabled_use_and_binary_bdepend_ignored(self):
        app = "dev-java/tool-1.0"
        rem, waived = make_rebuilt_ns_case(
            extra_e={app: make_action(app, kind="binary", flags="Ug", disabled=("legacy",))},
            extra_m={app: make_action(app, kind="binary", disabled=("legacy",))},
            vdb=[
                make_vdb("dev-java/openjdk-bin-25.0.5.1_p2", slot="25", enabled=("alsa",)),
                make_vdb("dev-java/kept-1.0", deps={"RDEPEND": ">=dev-java/openjdk-bin-17:*[alsa]"}),
            ],
            deps={
                app: {
                    "EAPI": "8",
                    "RDEPEND": ">=dev-java/openjdk-bin-17:* legacy? ( dev-java/openjdk-bin:21 )",
                    "BDEPEND": "dev-java/openjdk-bin:21",  # ignored on binary under -uDNG (bdeps=auto off)
                }
            },
        )
        self.assertEqual(rem, [])
        self.assertEqual(waived, {png.RULE_REBUILT_BINARIES_OLDER_SLOT_NS: ["dev-java/openjdk-bin-21.0.9_p10"]})

    def test_positive_multiple_waivers_and_upgraded_higher_slot_in_m_map(self):
        binutils_old = "sys-devel/binutils-2.45-r1"
        jdk_new = "dev-java/openjdk-bin-25.0.6"
        rem, waived = make_rebuilt_ns_case(
            extra_e={
                binutils_old: make_action(binutils_old, kind="binary", flags="NSg", slot="2.45", build_id="2"),
                jdk_new: make_action(jdk_new, kind="binary", flags="Ug", slot="25", build_id="1"),
            },
            extra_m={jdk_new: make_action(jdk_new, kind="binary", slot="25")},
            vdb=[
                make_vdb("dev-java/openjdk-bin-25.0.5.1_p2", slot="25"),
                make_vdb("sys-devel/binutils-2.47", slot="2.47"),
            ],
            deps={
                "dev-java/openjdk-bin-21.0.9_p10": {"EAPI": "8", "RDEPEND": "sys-libs/zlib"},
                binutils_old: {"EAPI": "8", "RDEPEND": ">=sys-devel/binutils-config-3"},
                jdk_new: {"EAPI": "8", "RDEPEND": "sys-libs/zlib"},
            },
        )
        self.assertEqual(rem, [])
        self.assertEqual(
            waived,
            {png.RULE_REBUILT_BINARIES_OLDER_SLOT_NS: ["dev-java/openjdk-bin-21.0.9_p10", binutils_old]},
        )

    def test_negative_same_slot_R_U_UD_fresh_N_and_ebuild_NS_fail(self):
        for kind, flags in (
            ("binary", "Rg"),
            ("binary", "Ug"),
            ("binary", "UDg"),
            ("binary", "Ng"),
            ("binary", "NSUg"),
            ("ebuild", "NS"),
        ):
            rem, waived = make_rebuilt_ns_case(cand_kind=kind, cand_flags=flags)
            self.assertEqual(rem, ["dev-java/openjdk-bin-21.0.9_p10"], (kind, flags))
            self.assertEqual(waived, {}, (kind, flags))

    def test_negative_newer_slot_equal_version_same_base_slot_and_uninstalled_vdb_fail(self):
        cases = [
            ("newer-slot-ns", [make_vdb("dev-java/openjdk-bin-17.0.10", slot="17")], {}),
            ("equal-ver-diff-slot", [make_vdb("dev-java/openjdk-bin-21.0.9_p10", slot="25")], {}),
            ("same-base-slot-subslot", [make_vdb("dev-java/openjdk-bin-25.0.5.1_p2", slot="21/2")], {}),
            ("empty-vdb", [], {}),
            (
                "higher-slot-uninstalled",
                [make_vdb("dev-java/openjdk-bin-25.0.5.1_p2", slot="25")],
                {"dev-java/openjdk-bin-25.0.5.1_p2": make_action("dev-java/openjdk-bin-25.0.5.1_p2", kind="uninstall", slot="25")},
            ),
        ]
        for label, vdb, extra_m in cases:
            rem, waived = make_rebuilt_ns_case(vdb=vdb, extra_m=extra_m)
            self.assertEqual(rem, ["dev-java/openjdk-bin-21.0.9_p10"], label)
            self.assertEqual(waived, {}, label)

    def test_negative_flag_gating_rebuilt_binaries_disabled(self):
        for flags in (
            ["-uDNG", "--rebuilt-binaries=n", "@world"],
            ["-uDNg", "@world"],
            ["-uNG", "@world"],
            ["-DNG", "@world"],
            ["-uG", "--deep=1", "@world"],
            ["-uDNG", "--deep=0", "@world"],
            ["-uD", "-K", "--usepkgonly=n", "@world"],
            ["-uD", "-G", "--getbinpkgonly=n", "@world"],
        ):
            rem, waived = make_rebuilt_ns_case(emerge_cmd=["emerge", "-pv", "--ignore-default-opts", *flags])
            self.assertEqual(rem, ["dev-java/openjdk-bin-21.0.9_p10"], flags)
            self.assertEqual(waived, {}, flags)

    def test_negative_mandatory_old_slot_dep_in_plan_vdb_use_anyof_or_bdeps_y_fails(self):
        app = "dev-java/consumer-1.0"
        # 1. Mandatory :21 dep on plan package.
        rem, waived = make_rebuilt_ns_case(
            extra_e={app: make_action(app, kind="binary", flags="Ug")},
            extra_m={app: make_action(app, kind="binary")},
            deps={app: {"EAPI": "8", "RDEPEND": "dev-java/openjdk-bin:21"}},
        )
        self.assertEqual((rem, waived), (["dev-java/openjdk-bin-21.0.9_p10"], {}))

        # 2. Mandatory :21 dep on kept VDB package.
        rem, waived = make_rebuilt_ns_case(
            vdb=[
                make_vdb("dev-java/openjdk-bin-25.0.5.1_p2", slot="25"),
                make_vdb("dev-java/legacy-1.0", deps={"RDEPEND": "dev-java/openjdk-bin:21"}),
            ],
        )
        self.assertEqual((rem, waived), (["dev-java/openjdk-bin-21.0.9_p10"], {}))

        # 3. Implicit USE-gated mandatory dep (`kernel_linux?`).
        rem, waived = make_rebuilt_ns_case(
            extra_e={app: make_action(app, kind="binary", flags="Ug")},
            extra_m={app: make_action(app, kind="binary")},
            deps={app: {"EAPI": "8", "RDEPEND": "kernel_linux? ( dev-java/openjdk-bin:21 )"}},
            implicit_use={"kernel_linux"},
        )
        self.assertEqual((rem, waived), (["dev-java/openjdk-bin-21.0.9_p10"], {}))

        # 4. Unslotted mandatory dep with USE flag NOT satisfied by kept VDB :25.
        rem, waived = make_rebuilt_ns_case(
            extra_e={app: make_action(app, kind="binary", flags="Ug")},
            extra_m={app: make_action(app, kind="binary")},
            vdb=[make_vdb("dev-java/openjdk-bin-25.0.5.1_p2", slot="25", disabled=("alsa",))],
            deps={app: {"EAPI": "8", "RDEPEND": "dev-java/openjdk-bin[alsa]"}},
        )
        self.assertEqual((rem, waived), (["dev-java/openjdk-bin-21.0.9_p10"], {}))

        # 5. Sole satisfier of an `||` group.
        rem, waived = make_rebuilt_ns_case(
            extra_e={app: make_action(app, kind="binary", flags="Ug")},
            extra_m={app: make_action(app, kind="binary")},
            deps={app: {"EAPI": "8", "RDEPEND": "|| ( dev-java/openjdk-bin:21 dev-java/openjdk:21 )"}},
        )
        self.assertEqual((rem, waived), (["dev-java/openjdk-bin-21.0.9_p10"], {}))

        # 6. Binary BDEPEND enforced when `--with-bdeps=y`.
        rem, waived = make_rebuilt_ns_case(
            emerge_cmd=["emerge", "-pv", "--ignore-default-opts", "-uDNG", "--with-bdeps=y", "@world"],
            extra_e={app: make_action(app, kind="binary", flags="Ug")},
            extra_m={app: make_action(app, kind="binary")},
            deps={app: {"EAPI": "8", "BDEPEND": "dev-java/openjdk-bin:21"}},
        )
        self.assertEqual((rem, waived), (["dev-java/openjdk-bin-21.0.9_p10"], {}))

        # 7. Missing metadata (`dep_lookup -> None`) and malformed `*DEPEND` fail closed.
        rem, waived = make_rebuilt_ns_case(
            extra_e={app: make_action(app, kind="binary", flags="Ug")},
            extra_m={app: make_action(app, kind="binary")},
            deps={},
        )
        self.assertEqual((rem, waived), (["dev-java/openjdk-bin-21.0.9_p10"], {}))

        rem, waived = make_rebuilt_ns_case(
            extra_e={app: make_action(app, kind="binary", flags="Ug")},
            extra_m={app: make_action(app, kind="binary")},
            deps={app: {"EAPI": "8", "RDEPEND": "( broken dev-java/openjdk-bin:21"}},
        )
        self.assertEqual((rem, waived), (["dev-java/openjdk-bin-21.0.9_p10"], {}))

        # 8. Unknown USE flags (`use_known=False`) on VDB entry mentioning cand MUST fail closed!
        rem, waived = make_rebuilt_ns_case(
            vdb=[
                make_vdb("dev-java/openjdk-bin-25.0.5.1_p2", slot="25"),
                make_vdb(
                    "dev-java/unknown-use-1.0",
                    use_known=False,
                    deps={"RDEPEND": "foo? ( dev-java/openjdk-bin:21 )"},
                ),
            ],
        )
        self.assertEqual((rem, waived), (["dev-java/openjdk-bin-21.0.9_p10"], {}))

    def test_set_targets_world_system_and_custom_sets(self):
        # Unslotted `dev-java/openjdk-bin` in @world is satisfied by kept VDB :25 -> still waives.
        rem, waived = make_rebuilt_ns_case(
            emerge_cmd=["emerge", "-pv", "--ignore-default-opts", "-uDNG", "@world"],
            set_lookup=lambda s: ("dev-java/openjdk-bin",) if s == "world" else None,
        )
        self.assertEqual((rem, waived), ([], {png.RULE_REBUILT_BINARIES_OLDER_SLOT_NS: ["dev-java/openjdk-bin-21.0.9_p10"]}))

        # @world or bare `world` pinning :21 MUST refuse waiver.
        for tgt in ("@world", "world", "@system", "system"):
            rem, waived = make_rebuilt_ns_case(
                emerge_cmd=["emerge", "-pv", "--ignore-default-opts", "-uDNG", tgt],
                set_lookup=lambda s: ("dev-java/openjdk-bin:21",),
            )
            self.assertEqual((rem, waived), (["dev-java/openjdk-bin-21.0.9_p10"], {}), tgt)

        # Unknown `@custom-set` MUST fail closed (both default unit lookup and explicit None).
        for sl in (None, lambda s: None):
            rem, waived = make_rebuilt_ns_case(
                emerge_cmd=["emerge", "-pv", "--ignore-default-opts", "-uDNG", "@custom-set"],
                set_lookup=sl,
            )
            self.assertEqual((rem, waived), (["dev-java/openjdk-bin-21.0.9_p10"], {}), sl)

    def test_negative_cli_target_matching_old_slot_fails(self):
        for target in (
            "dev-java/openjdk-bin:21",
            "=dev-java/openjdk-bin-21.0.9_p10",
            "<dev-java/openjdk-bin-22",
            "openjdk-bin:21",
            "dev-java/openjdk-bin",
            "dev-java/*",
        ):
            rem, waived = make_rebuilt_ns_case(
                emerge_cmd=["emerge", "-pv", "--ignore-default-opts", "-uDNG", target],
            )
            self.assertEqual(rem, ["dev-java/openjdk-bin-21.0.9_p10"], target)
            self.assertEqual(waived, {}, target)


class TestRule2EmptytreeRedundantOlderSlotAnyof(unittest.TestCase):
    def test_positive_emptytree_flag_variants_and_nested_anyof(self):
        for cmd in (
            ["emerge", "-pv", "--ignore-default-opts", "-e", "-1", "--dynamic-deps=n", "app-arch/zstd"],
            ["emerge", "-pve", "-1", "app-arch/zstd"],
            ["emerge", "-e1", "app-arch/zstd"],
            ["emerge", "--emptytree", "--", "-u", "app-arch/zstd"],
            ["emerge", "-e1", "dev-build/automake:1.20"],  # pins NEW slot, not 1.19
        ):
            rem, waived = make_emptytree_anyof_case(emerge_cmd=cmd)
            self.assertEqual(rem, [], cmd)
            self.assertEqual(waived, {png.RULE_EMPTYTREE_REDUNDANT_OLDER_SLOT_ANYOF: ["dev-build/automake-1.19"]}, cmd)

        # Nested AND-branch `( >=automake-1.20:1.20 app-misc/helper )` satisfied when helper is in m_map.
        helper = "app-misc/helper-1.0"
        rem, waived = make_emptytree_anyof_case(
            python_bdepend="|| ( ( >=dev-build/automake-1.20:1.20 app-misc/helper ) >=dev-build/automake-1.19:1.19 ) legacy? ( dev-build/automake:1.19 )",
            extra_common={helper: make_action(helper, flags="R")},
            extra_deps={helper: {"EAPI": "8"}},
        )
        self.assertEqual(rem, [])
        self.assertEqual(waived, {png.RULE_EMPTYTREE_REDUNDANT_OLDER_SLOT_ANYOF: ["dev-build/automake-1.19"]})

    def test_negative_update_or_missing_emptytree_fails(self):
        for cmd in (
            ["emerge", "-pv", "-e", "-u", "app-arch/zstd"],
            ["emerge", "-pveu", "app-arch/zstd"],
            ["emerge", "-eu", "app-arch/zstd"],
            ["emerge", "-e", "--update", "app-arch/zstd"],
            ["emerge", "-e", "--update-if-installed", "app-arch/zstd"],
            ["emerge", "-pv", "-1", "app-arch/zstd"],
        ):
            rem, waived = make_emptytree_anyof_case(emerge_cmd=cmd)
            self.assertEqual(rem, ["dev-build/automake-1.19"], cmd)
            self.assertEqual(waived, {}, cmd)

    def test_negative_fresh_N_NS_U_UD_flags_fail(self):
        for flags in ("N", "NS", "U", "UD", "NR", ""):
            rem, waived = make_emptytree_anyof_case(cand_flags=flags)
            self.assertEqual(rem, ["dev-build/automake-1.19"], flags)
            self.assertEqual(waived, {}, flags)

    def test_negative_mandatory_hard_dep_and_bdeps_n_on_ebuild_fail(self):
        # 1. Mandatory dep on :1.19 alongside valid `||` group.
        rem, waived = make_emptytree_anyof_case(
            libtool_rdepend=">=dev-build/automake-1.20:1.20 dev-build/automake:1.19",
        )
        self.assertEqual((rem, waived), (["dev-build/automake-1.19"], {}))

        # 2. Mandatory dep on :1.19 inside ebuild BDEPEND even with `--with-bdeps=n`.
        rem, waived = make_emptytree_anyof_case(
            emerge_cmd=["emerge", "-pv", "-e", "-1", "--with-bdeps=n", "app-arch/zstd"],
            python_bdepend="|| ( >=dev-build/automake-1.20:1.20 >=dev-build/automake-1.19:1.19 ) dev-build/automake:1.19",
        )
        self.assertEqual((rem, waived), (["dev-build/automake-1.19"], {}))

        # 3. USE-enabled mandatory dep on :1.19.
        rem, waived = make_emptytree_anyof_case(
            python_bdepend="|| ( >=dev-build/automake-1.20:1.20 >=dev-build/automake-1.19:1.19 ) legacy? ( dev-build/automake:1.19 )",
            python_enabled=("legacy",),
            python_disabled=(),
        )
        self.assertEqual((rem, waived), (["dev-build/automake-1.19"], {}))

        # 8. Unknown USE flags (`use_known=False`) on VDB entry mentioning cand MUST fail closed!
        rem, waived = make_rebuilt_ns_case(
            vdb=[
                make_vdb("dev-java/openjdk-bin-25.0.5.1_p2", slot="25"),
                make_vdb(
                    "dev-java/unknown-use-1.0",
                    use_known=False,
                    deps={"RDEPEND": "foo? ( dev-java/openjdk-bin:21 )"},
                ),
            ],
        )
        self.assertEqual((rem, waived), (["dev-java/openjdk-bin-21.0.9_p10"], {}))

    def test_set_targets_world_system_and_custom_sets(self):
        # Unslotted `dev-java/openjdk-bin` in @world is satisfied by kept VDB :25 -> still waives.
        rem, waived = make_rebuilt_ns_case(
            emerge_cmd=["emerge", "-pv", "--ignore-default-opts", "-uDNG", "@world"],
            set_lookup=lambda s: ("dev-java/openjdk-bin",) if s == "world" else None,
        )
        self.assertEqual((rem, waived), ([], {png.RULE_REBUILT_BINARIES_OLDER_SLOT_NS: ["dev-java/openjdk-bin-21.0.9_p10"]}))

        # @world or bare `world` pinning :21 MUST refuse waiver.
        for tgt in ("@world", "world", "@system", "system"):
            rem, waived = make_rebuilt_ns_case(
                emerge_cmd=["emerge", "-pv", "--ignore-default-opts", "-uDNG", tgt],
                set_lookup=lambda s: ("dev-java/openjdk-bin:21",),
            )
            self.assertEqual((rem, waived), (["dev-java/openjdk-bin-21.0.9_p10"], {}), tgt)

        # Unknown `@custom-set` MUST fail closed (both default unit lookup and explicit None).
        for sl in (None, lambda s: None):
            rem, waived = make_rebuilt_ns_case(
                emerge_cmd=["emerge", "-pv", "--ignore-default-opts", "-uDNG", "@custom-set"],
                set_lookup=sl,
            )
            self.assertEqual((rem, waived), (["dev-java/openjdk-bin-21.0.9_p10"], {}), sl)

    def test_negative_cli_target_matching_old_slot_fails(self):
        for target in (
            "dev-build/automake:1.19",
            "=dev-build/automake-1.19",
            "<dev-build/automake-1.20",
            "dev-build/automake",
            "automake",
            "automake:1.19",
        ):
            rem, waived = make_emptytree_anyof_case(emerge_cmd=["emerge", "-pv", "-e", "-1", target])
            self.assertEqual(rem, ["dev-build/automake-1.19"], target)
            self.assertEqual(waived, {}, target)

    def test_negative_unsatisfied_anyof_orphan_and_missing_common_slot_fail(self):
        # 1. `|| (...)` with no satisfied sibling in m_map.
        rem, waived = make_emptytree_anyof_case(
            python_bdepend="|| ( >=dev-build/automake-1.19:1.19 >=dev-build/automake-1.18:1.18 )",
        )
        self.assertEqual((rem, waived), (["dev-build/automake-1.19"], {}))

        # 2. Sibling branch fails USE dep (`automake:1.20[doc]` while `doc` disabled).
        rem, waived = make_emptytree_anyof_case(
            python_bdepend="|| ( >=dev-build/automake-1.20:1.20[doc] >=dev-build/automake-1.19:1.19 )",
        )
        self.assertEqual((rem, waived), (["dev-build/automake-1.19"], {}))

        # 3. Nested AND sibling missing companion package in m_map.
        rem, waived = make_emptytree_anyof_case(
            python_bdepend="|| ( ( >=dev-build/automake-1.20:1.20 app-misc/missing ) >=dev-build/automake-1.19:1.19 )",
        )
        self.assertEqual((rem, waived), (["dev-build/automake-1.19"], {}))

        # 4. Sibling only in VDB (NOT rebuilt in m_map!) MUST FAIL under -e.
        rem, waived = make_emptytree_anyof_case(
            python_bdepend="|| ( >=dev-build/automake-1.18:1.18 >=dev-build/automake-1.19:1.19 )",
            vdb=[make_vdb("dev-build/automake-1.18", slot="1.18")],
        )
        self.assertEqual((rem, waived), (["dev-build/automake-1.19"], {}))

        # 5. Unrelated satisfied package in `||` (not same-CPN different-slot sibling).
        rem, waived = make_emptytree_anyof_case(
            python_bdepend="|| ( dev-build/libtool >=dev-build/automake-1.19:1.19 )",
        )
        self.assertEqual((rem, waived), (["dev-build/automake-1.19"], {}))

        # 6. Unexplained orphan `only_emerge` (not referenced in any `||` group at all).
        rem, waived = make_emptytree_anyof_case(python_bdepend="sys-devel/gnuconfig")
        self.assertEqual((rem, waived), (["dev-build/automake-1.19"], {}))

        # 7. Other slot not in `e_map ∩ m_map` or uninstalled in m_map.
        for kw, want_rem in (
            ({"other_in_e": False}, ["dev-build/automake-1.19"]),
            ({"other_in_m": False}, ["dev-build/automake-1.19", "dev-build/automake-1.20"]),
            ({"other_kind_m": "uninstall"}, ["dev-build/automake-1.19"]),
        ):
            rem, waived = make_emptytree_anyof_case(**kw)
            self.assertEqual((rem, waived), (want_rem, {}), kw)

        # 8. Missing dep metadata fails closed.
        rem, waived = make_emptytree_anyof_case(extra_deps={"dev-lang/python-3.14.10_p1": None})
        self.assertEqual((rem, waived), (["dev-build/automake-1.19"], {}))

        # 9. `@world` / bare `world` pinning :1.19 and unknown `@custom-set` fail closed in Rule 2.
        for tgt, sl in (
            ("@world", lambda s: ("dev-build/automake:1.19",)),
            ("world", lambda s: ("dev-build/automake:1.19",)),
            ("@custom-set", None),
        ):
            rem, waived = make_emptytree_anyof_case(
                emerge_cmd=["emerge", "-pv", "-e", "-1", tgt],
                set_lookup=sl,
            )
            self.assertEqual((rem, waived), (["dev-build/automake-1.19"], {}), tgt)


class TestCompareSatCaseAnnotationsAndLiveContext(unittest.TestCase):
    def test_compare_sat_case_annotates_known_non_goals_and_never_suppresses_silently(self):
        # Rule 1 positive via compare_sat_case.
        e1 = '[binary  NSg   ] dev-java/openjdk-bin-21.0.9_p10-1:21::gentoo [25.0.5.1_p2:25::gentoo] USE="alsa" 0 KiB\n'
        errs, out = run_compare_mocked(
            "binhost-world-uDNG-dyn-n",
            ["emerge", "-pv", "--color=n", "--ignore-default-opts", "-uDNG", "--dynamic-deps=n", "@world"],
            e1,
            [],
            vdb_entries=[make_vdb("dev-java/openjdk-bin-25.0.5.1_p2", slot="25", enabled=("alsa",))],
        )
        self.assertEqual(errs, [])
        self.assertIn("[OK] binhost-world-uDNG-dyn-n:", out)
        self.assertIn(
            f"(known non-goal {png.NON_GOAL_DOC_REF} [{png.RULE_REBUILT_BINARIES_OLDER_SLOT_NS}]: dev-java/openjdk-bin-21.0.9_p10)",
            out,
        )

        # Rule 2 positive via compare_sat_case.
        e2 = (
            '[ebuild   R    ] dev-build/automake-1.19:1.19::gentoo  USE="-test" 0 KiB\n'
            '[ebuild  NS    ] dev-build/automake-1.20:1.20::gentoo [1.19:1.19::gentoo] USE="-test" 0 KiB\n'
            '[ebuild   R    ] dev-lang/python-3.14.10_p1:3.14::gentoo  USE="" 0 KiB\n'
        )
        m2 = [
            {"kind": "ebuild", "cpv": "dev-build/automake-1.20", "slot": "1.20", "repo": "gentoo", "use_flags": [{"name": "test", "enabled": False}]},
            {"kind": "ebuild", "cpv": "dev-lang/python-3.14.10_p1", "slot": "3.14", "repo": "gentoo", "use_flags": []},
        ]
        errs2, out2 = run_compare_mocked(
            "leaf-emptytree-zstd",
            ["emerge", "-pv", "--color=n", "--ignore-default-opts", "-e", "-1", "--dynamic-deps=n", "app-arch/zstd"],
            e2,
            m2,
            deps={
                "dev-build/automake-1.20": {"EAPI": "8"},
                "dev-lang/python-3.14.10_p1": {
                    "EAPI": "8",
                    "BDEPEND": "|| ( >=dev-build/automake-1.20:1.20 >=dev-build/automake-1.19:1.19 )",
                },
            },
        )
        self.assertEqual(errs2, [])
        self.assertIn("[OK] leaf-emptytree-zstd:", out2)
        self.assertIn(
            f"(known non-goal {png.NON_GOAL_DOC_REF} [{png.RULE_EMPTYTREE_REDUNDANT_OLDER_SLOT_ANYOF}]: dev-build/automake-1.19)",
            out2,
        )

        # Partial failure: 1 valid waiver + 1 genuine unexplained `only_emerge` MUST STILL FAIL!
        e3 = e1 + '[binary  N   g ] app-misc/real-bug-1.0-1::gentoo  USE="" 0 KiB\n'
        errs3, out3 = run_compare_mocked(
            "binhost-partial-bug",
            ["emerge", "-pv", "--color=n", "--ignore-default-opts", "-uDNG", "--dynamic-deps=n", "@world"],
            e3,
            [],
            vdb_entries=[make_vdb("dev-java/openjdk-bin-25.0.5.1_p2", slot="25", enabled=("alsa",))],
            deps={"app-misc/real-bug-1.0": {"EAPI": "8"}},
        )
        self.assertEqual(len(errs3), 1)
        self.assertIn("only_emerge=['app-misc/real-bug-1.0']", errs3[0])
        self.assertIn("[FAIL] binhost-partial-bug:", out3)
        self.assertIn(png.RULE_REBUILT_BINARIES_OLDER_SLOT_NS, out3)

    def test_live_context_reads_clearsigned_packages_and_both_vdb_formats(self):
        with tempfile.TemporaryDirectory(prefix="mortis-nongoal-live-") as td:
            base = Path(td)
            cfg, root, loc, repo = base / "cfg", base / "root", base / "loc", base / "repo"
            for d in (cfg / "etc/portage/repos.conf", root / "var/db/pkg/dev-java", loc, repo / "metadata/md5-cache/dev-libs"):
                d.mkdir(parents=True)
            (cfg / "etc/portage/repos.conf/r.conf").write_text(f"[gentoo]\nlocation = {repo}\n")
            (cfg / "etc/portage/binrepos.conf").write_text(f"[bh]\nlocation = {loc}\n")
            (loc / "Packages").write_text(
                "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\n"
                "VERSION: 0\nPACKAGES: 1\n\n"
                "CPV: dev-java/openjdk-bin-21.0.9_p10\nSLOT: 21\nBUILD_ID: 1\nEAPI: 8\nREPO: gentoo\n"
                "RDEPEND: sys-libs/zlib\n"
                "-----BEGIN PGP SIGNATURE-----\nfake\n-----END PGP SIGNATURE-----\n"
            )
            (repo / "metadata/md5-cache/dev-libs/foo-1.0").write_text("EAPI=8\nRDEPEND=dev-java/openjdk-bin:21\n")
            # Consolidated #format=1 VDB entry.
            v1 = root / "var/db/pkg/dev-java/openjdk-bin-25.0.5.1_p2"
            v1.mkdir()
            (v1 / "metadata").write_text("#format=1\nEAPI=8\nSLOT=25\nUSE=alsa\nIUSE=alsa doc\nrepository=gentoo\n")
            # Individual-file VDB entry (legacy layout) + skipped -MERGING- dir.
            v2 = root / "var/db/pkg/dev-java/helper-1.0"
            v2.mkdir()
            (v2 / "SLOT").write_text("0\n")
            (v2 / "RDEPEND").write_text(">=dev-java/openjdk-bin-17:*\n")
            (root / "var/db/pkg/dev-java/-MERGING-openjdk-bin-21.0.9_p10").mkdir()

            cmd = [
                "emerge", "-pv", "--ignore-default-opts",
                "--config-root", str(cfg), "--root", str(root),
                "-uDNG", "--dynamic-deps=n", "@world",
            ]
            e_map = pe.parse_emerge_pv(
                '[binary  NSg   ] dev-java/openjdk-bin-21.0.9_p10-1:21::gentoo [25.0.5.1_p2:25::gentoo] USE="alsa"\n'
            )
            rem, waived = png.classify_sat_non_goals(sorted(e_map), e_map, {}, cmd, emerge_env={})
            self.assertEqual(rem, [])
            self.assertEqual(waived, {png.RULE_REBUILT_BINARIES_OLDER_SLOT_NS: ["dev-java/openjdk-bin-21.0.9_p10"]})

            # Adding dev-libs/foo-1.0 (whose md5-cache has hard dep on :21) into plan MUST refuse waiver!
            e_map2 = {**e_map, "dev-libs/foo-1.0": make_action("dev-libs/foo-1.0", flags="N")}
            m_map2 = {"dev-libs/foo-1.0": make_action("dev-libs/foo-1.0")}
            rem2, waived2 = png.classify_sat_non_goals(
                ["dev-java/openjdk-bin-21.0.9_p10"], e_map2, m_map2, cmd, emerge_env={}
            )
            self.assertEqual(rem2, ["dev-java/openjdk-bin-21.0.9_p10"])
            self.assertEqual(waived2, {})

            # Live @world pinning :21 and unknown @custom-set MUST refuse waiver!
            (root / "var/lib/portage").mkdir(parents=True, exist_ok=True)
            (root / "var/lib/portage/world").write_text("dev-java/openjdk-bin:21\n")
            rem3, waived3 = png.classify_sat_non_goals(sorted(e_map), e_map, {}, cmd, emerge_env={})
            self.assertEqual((rem3, waived3), (["dev-java/openjdk-bin-21.0.9_p10"], {}))
            (root / "var/lib/portage/world").write_text("dev-java/openjdk-bin\n")
            cmd_custom = [*cmd[:-1], "@custom-set"]
            rem4, waived4 = png.classify_sat_non_goals(sorted(e_map), e_map, {}, cmd_custom, emerge_env={})
            self.assertEqual((rem4, waived4), (["dev-java/openjdk-bin-21.0.9_p10"], {}))

    def test_live_context_isolation_portage_repositories_unknown_repo_and_env(self):
        with tempfile.TemporaryDirectory(prefix="mortis-nongoal-iso-") as td:
            base = Path(td)
            cfg, root, repo_a, repo_b = base / "cfg", base / "root", base / "repo_a", base / "repo_b"
            for d in (
                cfg / "etc/portage/repos.conf",
                root / "var/db/pkg",
                repo_a / "metadata/md5-cache/dev-libs",
                repo_b / "metadata/md5-cache/dev-libs",
            ):
                d.mkdir(parents=True)
            (cfg / "etc/portage/repos.conf/r.conf").write_text(f"[repo-a]\nlocation = {repo_a}\n")
            (repo_a / "metadata/md5-cache/dev-libs/foo-1.0").write_text("EAPI=8\nRDEPEND=dev-libs/from-a\n")
            (repo_b / "metadata/md5-cache/dev-libs/foo-1.0").write_text("EAPI=8\nRDEPEND=dev-libs/from-b\n")

            cli = png.parse_emerge_cli(["emerge", "--config-root", str(cfg), "--root", str(root), "@world"])
            # 1. Isolated config_root != / must NOT fall back to host /var/db/repos/gentoo.
            ctx_iso = png._LiveNonGoalContext(cli, {})
            self.assertEqual(ctx_iso._get_repo_locs(), {"repo-a": repo_a})
            # 2. Explicit unknown repo MUST fail closed (return None, never scan repo-a).
            self.assertIsNone(ctx_iso.dep_lookup("dev-libs/foo-1.0", "ebuild", "nonexistent-repo"))
            self.assertEqual(ctx_iso.dep_lookup("dev-libs/foo-1.0", "ebuild", "repo-a")["RDEPEND"], "dev-libs/from-a")
            # 3. PORTAGE_REPOSITORIES overrides repos.conf and never falls back to host gentoo.
            ctx_env = png._LiveNonGoalContext(
                cli,
                {"PORTAGE_REPOSITORIES": f"[repo-b]\nlocation = {repo_b}\n", "USE": "customflag"},
            )
            self.assertEqual(ctx_env._get_repo_locs(), {"repo-b": repo_b})
            self.assertEqual(ctx_env.dep_lookup("dev-libs/foo-1.0", "ebuild", "repo-b")["RDEPEND"], "dev-libs/from-b")
            self.assertIsNone(ctx_env.dep_lookup("dev-libs/foo-1.0", "ebuild", "repo-a"))
            self.assertIn("customflag", ctx_env._portage_cfg()["USE"].split())

            # 4. Live set_lookup handles mixed str + portage.dep.Atom entries in cfg.packages.
            from portage.dep import Atom

            fake_cfg = mock.Mock(packages=("*sys-devel/binutils", Atom("dev-java/openjdk-bin:21")))
            with mock.patch.object(ctx_iso, "_portage_cfg", return_value=fake_cfg):
                self.assertEqual(ctx_iso.set_lookup("system"), ("sys-devel/binutils",))
                self.assertEqual(ctx_iso.set_lookup("profile"), ("dev-java/openjdk-bin:21",))
                self.assertEqual(ctx_iso.set_lookup("world"), ("sys-devel/binutils", "dev-java/openjdk-bin:21"))


if __name__ == "__main__":
    unittest.main()
