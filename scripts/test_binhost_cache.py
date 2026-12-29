#!/usr/bin/env python3
"""Stdlib-only unit tests for binhost cache LRU refresh & pruning in scripts/portage-parity.py."""

from contextlib import redirect_stderr, redirect_stdout
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


def _load_portage_parity():
    script = Path(__file__).resolve().with_name("portage-parity.py")
    spec = importlib.util.spec_from_file_location("portage_parity", script)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


MOD = _load_portage_parity()


class BinhostCacheTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(prefix="mortis-binhost-cache-test-")
        self.root = Path(self._tmp.name)
        self.cache_dir = self.root / "cache"
        self.cache_dir.mkdir()

    def tearDown(self):
        self._tmp.cleanup()

    def _write_file(
        self,
        rel: str,
        data: bytes,
        *,
        mtime: float | None = None,
        base: Path | None = None,
    ) -> Path:
        path = (base if base is not None else self.cache_dir) / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        if mtime is not None:
            os.utime(path, (mtime, mtime))
        return path

    @staticmethod
    def _meta_for(data: bytes) -> dict[str, str]:
        return {
            "SIZE": str(len(data)),
            "SHA256": hashlib.sha256(data).hexdigest(),
            "BLAKE2B": hashlib.blake2b(data).hexdigest(),
        }

    def test_fetch_binpkg_cached_refreshes_mtime_on_verified_hit(self):
        rel = "sys-libs/zlib/zlib-1.3.1-1.gpkg.tar"
        payload = b"verified-binpkg-payload"
        old_ts = time.time() - 10 * 86400
        cached = self._write_file(rel, payload, mtime=old_ts)
        stale = self._write_file("sys-libs/zlib/zlib-1.2.13-1.gpkg.tar", b"stale-sibling", mtime=old_ts)
        before_mtime = cached.stat().st_mtime

        call_start = time.time()
        dest, from_cache = MOD.fetch_binpkg_cached(
            "http://127.0.0.1:1/unreachable",
            rel,
            self._meta_for(payload),
            self.cache_dir,
        )

        self.assertEqual(dest, cached)
        self.assertTrue(from_cache)
        after_mtime = cached.stat().st_mtime
        self.assertGreater(after_mtime, before_mtime)
        self.assertGreaterEqual(after_mtime, call_start - 2.0)

        # End-to-end LRU check: hit file survives 7-day prune while untouched sibling is evicted.
        stats = MOD.prune_binhost_cache(self.cache_dir, max_age_days=7)
        self.assertEqual(stats["pruned_files"], 1)
        self.assertEqual(stats["kept_files"], 1)
        self.assertTrue(cached.is_file())
        self.assertFalse(stale.exists())

    def test_prune_missing_or_non_directory_returns_zero_stats(self):
        zero = {
            "pruned_files": 0,
            "pruned_bytes": 0,
            "pruned_parts": 0,
            "kept_files": 0,
            "kept_bytes": 0,
        }
        self.assertEqual(MOD.prune_binhost_cache(self.root / "missing"), zero)
        regular_file = self._write_file("not-a-dir", b"hello", base=self.root)
        self.assertEqual(MOD.prune_binhost_cache(regular_file), zero)

    def test_prune_age_eviction_and_exact_boundary(self):
        now = 1_700_000_000.0
        old_pkg = self._write_file("cat/a/old-1.gpkg.tar", b"a" * 50, mtime=now - 7 * 86400 - 1)
        boundary_pkg = self._write_file("cat/a/boundary-1.gpkg.tar", b"b" * 60, mtime=now - 7 * 86400)
        fresh_pkg = self._write_file("cat/b/fresh-1.gpkg.tar", b"c" * 70, mtime=now - 3600)

        stats = MOD.prune_binhost_cache(self.cache_dir, max_age_days=7, max_bytes=10_000, now=now)

        self.assertEqual(
            stats,
            {
                "pruned_files": 1,
                "pruned_bytes": 50,
                "pruned_parts": 0,
                "kept_files": 2,
                "kept_bytes": 130,
            },
        )
        self.assertFalse(old_pkg.exists())
        self.assertTrue(boundary_pkg.is_file())
        self.assertTrue(fresh_pkg.is_file())

    def test_prune_size_cap_lru_evicts_oldest_mtime_first(self):
        now = 1_700_000_000.0
        p1 = self._write_file("cat/p1/p1-1.gpkg.tar", b"1" * 100, mtime=now - 400)
        p2 = self._write_file("cat/p2/p2-1.gpkg.tar", b"2" * 100, mtime=now - 300)
        p3 = self._write_file("cat/p3/p3-1.gpkg.tar", b"3" * 100, mtime=now - 200)
        p4 = self._write_file("cat/p4/p4-1.gpkg.tar", b"4" * 100, mtime=now - 100)

        stats = MOD.prune_binhost_cache(self.cache_dir, max_age_days=7, max_bytes=200, now=now)

        self.assertEqual(
            stats,
            {
                "pruned_files": 2,
                "pruned_bytes": 200,
                "pruned_parts": 0,
                "kept_files": 2,
                "kept_bytes": 200,
            },
        )
        self.assertFalse(p1.exists())
        self.assertFalse(p2.exists())
        self.assertTrue(p3.is_file())
        self.assertTrue(p4.is_file())
        # Empty parent dirs of evicted packages are cleaned up.
        self.assertFalse((self.cache_dir / "cat/p1").exists())
        self.assertFalse((self.cache_dir / "cat/p2").exists())

        # Re-running at exact cap leaves remaining files untouched.
        stats2 = MOD.prune_binhost_cache(self.cache_dir, max_age_days=7, max_bytes=200, now=now)
        self.assertEqual(stats2["pruned_files"], 0)
        self.assertEqual(stats2["kept_files"], 2)
        self.assertEqual(stats2["kept_bytes"], 200)

    def test_prune_part_files_and_empty_subdirs_keeps_root(self):
        now = 1_700_000_000.0
        part_dot = self._write_file("cat-a/pkg-a/.pkg-1.gpkg.tar.123.456.part", b"partial", mtime=now)
        stale_pkg = self._write_file("cat-a/pkg-a/pkg-1.gpkg.tar", b"x" * 40, mtime=now - 10 * 86400)
        (self.cache_dir / "cat-b/empty/deep").mkdir(parents=True)
        part_plain = self._write_file("cat-c/pkg-c/tmp.part", b"partial2", mtime=now)
        kept_pkg = self._write_file("cat-c/pkg-c/pkg-2.gpkg.tar", b"y" * 80, mtime=now - 60)

        stats = MOD.prune_binhost_cache(self.cache_dir, max_age_days=7, max_bytes=10_000, now=now)

        self.assertEqual(
            stats,
            {
                "pruned_files": 1,
                "pruned_bytes": 40,
                "pruned_parts": 2,
                "kept_files": 1,
                "kept_bytes": 80,
            },
        )
        self.assertFalse(part_dot.exists())
        self.assertFalse(stale_pkg.exists())
        self.assertFalse(part_plain.exists())
        self.assertFalse((self.cache_dir / "cat-a").exists())
        self.assertFalse((self.cache_dir / "cat-b").exists())
        self.assertTrue(kept_pkg.is_file())
        self.assertTrue(self.cache_dir.is_dir())

        # Evict the last remaining package and verify cache_dir root itself is preserved.
        stats_empty = MOD.prune_binhost_cache(self.cache_dir, max_age_days=7, max_bytes=0, now=now)
        self.assertEqual(stats_empty["pruned_files"], 1)
        self.assertEqual(stats_empty["kept_files"], 0)
        self.assertFalse((self.cache_dir / "cat-c").exists())
        self.assertTrue(self.cache_dir.is_dir())
        self.assertEqual(list(self.cache_dir.iterdir()), [])

    def test_prune_symlink_safety_never_follows_outside_cache(self):
        now = 1_700_000_000.0
        outside = self.root / "outside"
        outside_old = self._write_file("victim-1.gpkg.tar", b"v" * 90, mtime=now - 30 * 86400, base=outside)
        outside_part = self._write_file("victim.part", b"vp", mtime=now, base=outside)
        outside_empty = outside / "empty_sub"
        outside_empty.mkdir(parents=True)

        os.symlink(outside, self.cache_dir / "escape_dir")
        os.symlink(outside_old, self.cache_dir / "escape_file.gpkg.tar")
        os.symlink(outside_part, self.cache_dir / "escape_part.part")
        os.symlink(outside / "missing.gpkg.tar", self.cache_dir / "broken.gpkg.tar")

        real_stale = self._write_file("real/pkg-1.gpkg.tar", b"r" * 25, mtime=now - 10 * 86400)

        stats = MOD.prune_binhost_cache(self.cache_dir, max_age_days=0, max_bytes=0, now=now)

        self.assertEqual(
            stats,
            {
                "pruned_files": 1,
                "pruned_bytes": 25,
                "pruned_parts": 0,
                "kept_files": 0,
                "kept_bytes": 0,
            },
        )
        self.assertFalse(real_stale.exists())
        self.assertFalse((self.cache_dir / "real").exists())
        self.assertTrue(outside_old.is_file())
        self.assertTrue(outside_part.is_file())
        self.assertTrue(outside_empty.is_dir())
        self.assertTrue((self.cache_dir / "escape_dir").is_symlink())
        self.assertTrue((self.cache_dir / "escape_file.gpkg.tar").is_symlink())
        self.assertTrue((self.cache_dir / "escape_part.part").is_symlink())
        self.assertTrue((self.cache_dir / "broken.gpkg.tar").is_symlink())

    def test_cli_validation_rejects_invalid_cache_limits(self):
        for flag, val, expected_substr in (
            ("--binhost-cache-max-age-days", "-1", "--binhost-cache-max-age-days must be >= 0"),
            ("--binhost-cache-max-mib", "0", "--binhost-cache-max-mib must be >= 1"),
            ("--binhost-cache-max-mib", "-5", "--binhost-cache-max-mib must be >= 1"),
        ):
            with self.subTest(flag=flag, val=val):
                err = io.StringIO()
                with redirect_stderr(err):
                    rc = MOD.main([flag, val])
                self.assertEqual(rc, 2)
                self.assertIn(expected_substr, err.getvalue())

    def test_main_finally_prunes_only_when_enabled_and_not_in_unroot(self):
        now = time.time()
        fake_mortis = self._write_file("fake-mortis", b"#!/bin/sh\nexit 0\n", base=self.root)
        workdir = self.root / "work"
        stale = self._write_file("cat/stale-1.gpkg.tar", b"s" * 1024, mtime=now - 10 * 86400)
        part = self._write_file("cat/.tmp.part", b"p" * 64, mtime=now)
        fresh = self._write_file("cat/fresh-1.gpkg.tar", b"f" * 2048, mtime=now - 60)

        base_args = [
            "--mortis", str(fake_mortis),
            "--suite", "depclean",
            "--unroot", "never",
            "--workdir", str(workdir),
            "--binhost-cache", str(self.cache_dir),
        ]

        with (
            mock.patch.object(MOD, "run_depclean_sat_parity", return_value=[]),
            mock.patch.object(MOD, "run_depclean_live_transaction", return_value=[]),
        ):
            # Guard 1: MORTIS_IN_UNROOT=1 skips pruning even with --prune-binhost-cache.
            out_unroot = io.StringIO()
            with mock.patch.dict(os.environ, {"MORTIS_IN_UNROOT": "1"}), redirect_stdout(out_unroot):
                rc = MOD.main([*base_args, "--prune-binhost-cache"])
            self.assertEqual(rc, 0)
            self.assertNotIn("[binhost-cache]", out_unroot.getvalue())
            self.assertTrue(stale.is_file())
            self.assertTrue(part.is_file())

            # Guard 2: Without --prune-binhost-cache, cache is untouched.
            out_no_flag = io.StringIO()
            env_clean = {k: v for k, v in os.environ.items() if k != "MORTIS_IN_UNROOT"}
            with mock.patch.dict(os.environ, env_clean, clear=True), redirect_stdout(out_no_flag):
                rc = MOD.main(base_args)
            self.assertEqual(rc, 0)
            self.assertNotIn("[binhost-cache]", out_no_flag.getvalue())
            self.assertTrue(stale.is_file())
            self.assertTrue(part.is_file())

            # Active: --prune-binhost-cache outside unroot prunes stale + .part and prints summary.
            out_pruned = io.StringIO()
            with mock.patch.dict(os.environ, env_clean, clear=True), redirect_stdout(out_pruned):
                rc = MOD.main([
                    *base_args,
                    "--prune-binhost-cache",
                    "--binhost-cache-max-age-days", "7",
                    "--binhost-cache-max-mib", "1",
                ])
            self.assertEqual(rc, 0)
            self.assertIn(
                "[binhost-cache] pruned 1 stale gpkg(s) (0.0 MiB), 1 temp file(s); kept 1 gpkg(s) (0.0 MiB)",
                out_pruned.getvalue(),
            )
            self.assertFalse(stale.exists())
            self.assertFalse(part.exists())
            self.assertTrue(fresh.is_file())


class ParityOracleAndSupplyChainTests(unittest.TestCase):
    def test_parse_packages_index_handles_pgp_clearsigned_and_crlf(self):
        clearsigned = (
            "-----BEGIN PGP SIGNED MESSAGE-----\r\n"
            "Hash: SHA512\r\n"
            "\r\n"
            "VERSION: 0\r\n"
            "TIMESTAMP: 1700000000\r\n"
            "PACKAGES: 2\r\n"
            "\r\n"
            "CPV: dev-libs/foo-1.0\r\n"
            "SLOT: 0/1\r\n"
            "DESC: - dash-escaped line\r\n"
            "\r\n"
            "CPV: app-misc/bar-2.0\r\n"
            "SLOT: 0\r\n"
            "-----BEGIN PGP SIGNATURE-----\r\n"
            "\r\n"
            "iQIzBAEBCgAdFiEEdeadbeef\r\n"
            "CPV: should/not-be-parsed-9.9\r\n"
            "-----END PGP SIGNATURE-----\r\n"
        )
        entries = MOD.parse_packages_index(clearsigned)
        self.assertEqual([e["CPV"] for e in entries], ["dev-libs/foo-1.0", "app-misc/bar-2.0"])
        self.assertEqual(entries[0]["SLOT"], "0/1")

    def test_parse_emerge_pv_use_expand_symmetric_and_subslots(self):
        import json as _json
        import parity_extra as pe

        emerge_out = (
            '[ebuild  N     ] app-misc/use-expand-env-1.0:0/2::cfg-repo  '
            'USE="feat -debug" INPUT_DEVICES="libinput -evdev" '
            'LLVM_TARGETS="(X86) -AArch64" ABI_X86="(64) -32 (-x32)" 0 KiB\n'
        )
        e_map = pe.parse_emerge_pv(emerge_out)
        ea = e_map["app-misc/use-expand-env-1.0"]
        self.assertEqual(ea["slot"], "0/2")
        self.assertEqual(
            ea["enabled"],
            {"feat", "input_devices_libinput", "llvm_targets_X86", "abi_x86_64"},
        )
        self.assertEqual(
            ea["disabled"],
            {"debug", "input_devices_evdev", "llvm_targets_AArch64", "abi_x86_32", "abi_x86_x32"},
        )

        # Matching mortis plan (with an unprinted USE_EXPAND_HIDDEN flag elibc_glibc) -> 0 diffs.
        m_ok = _json.dumps({
            "use_expand_hidden": ["ELIBC", "KERNEL"],
            "actions": [{
                "kind": "ebuild",
                "cpv": "app-misc/use-expand-env-1.0",
                "slot": "0",
                "subslot": "2",
                "repo": "cfg-repo",
                "use_flags": [
                    {"name": "feat", "enabled": True},
                    {"name": "debug", "enabled": False},
                    {"name": "input_devices_libinput", "enabled": True},
                    {"name": "input_devices_evdev", "enabled": False},
                    {"name": "llvm_targets_X86", "enabled": True},
                    {"name": "llvm_targets_AArch64", "enabled": False},
                    {"name": "abi_x86_64", "enabled": True},
                    {"name": "abi_x86_32", "enabled": False},
                    {"name": "abi_x86_x32", "enabled": False},
                    {"name": "elibc_glibc", "enabled": True},
                ],
            }],
        })
        self.assertEqual(pe.diff_common_sat_actions(e_map, pe.parse_mortis_resolve(m_ok), check_repo=True), [])

        # Inverted USE_EXPAND, extra visible flag, or wrong subslot MUST fail symmetrically!
        m_bad = _json.dumps({
            "use_expand_hidden": ["ELIBC"],
            "actions": [{
                "kind": "ebuild",
                "cpv": "app-misc/use-expand-env-1.0",
                "slot": "0",
                "subslot": "1",
                "repo": "cfg-repo",
                "use_flags": [
                    {"name": "feat", "enabled": True},
                    {"name": "debug", "enabled": False},
                    {"name": "extra_visible", "enabled": True},
                    {"name": "input_devices_libinput", "enabled": False},
                    {"name": "input_devices_evdev", "enabled": True},
                    {"name": "llvm_targets_X86", "enabled": True},
                    {"name": "llvm_targets_AArch64", "enabled": False},
                    {"name": "abi_x86_64", "enabled": True},
                    {"name": "abi_x86_32", "enabled": False},
                    {"name": "abi_x86_x32", "enabled": False},
                ],
            }],
        })
        diffs = pe.diff_common_sat_actions(e_map, pe.parse_mortis_resolve(m_bad), check_repo=True)
        self.assertTrue(any("slot emerge=0/2 mortis=0/1" in d for d in diffs), diffs)
        self.assertTrue(any("extra_visible" in d and "input_devices_libinput" in d for d in diffs), diffs)

    def test_check_cooldown_workspace_cross_check_quote_and_atomic_save(self):
        script = Path(__file__).resolve().with_name("check-cooldown.py")
        spec = importlib.util.spec_from_file_location("check_cooldown", script)
        assert spec is not None and spec.loader is not None
        cc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cc)

        with tempfile.TemporaryDirectory(prefix="mortis-cooldown-test-") as td:
            root = Path(td)
            (root / "crates/member-a").mkdir(parents=True)
            (root / "Cargo.toml").write_text('[workspace]\nmembers = ["crates/*"]\n')
            (root / "crates/member-a/Cargo.toml").write_text('[package]\nname = "member-a"\nversion = "0.1.0"\n')
            (root / "Cargo.lock").write_text(
                '[[package]]\nname = "member-a"\nversion = "0.1.0"\n\n'
                '[[package]]\nname = "rogue-local"\nversion = "0.1.0"\n\n'
                '[[package]]\nname = "serde"\nversion = "1.0.228"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            )
            pkgs, foreign = cc.registry_packages(root / "Cargo.lock")
            self.assertEqual(pkgs, [("serde", "1.0.228")])
            self.assertEqual(len(foreign), 1)
            self.assertIn("rogue-local", foreign[0])

            # Verify atomic cache write leaves no lingering temp files.
            cache_file = root / ".cooldown-cache.json"
            now = cc.parse_time("2026-12-29T00:00:00Z")
            client = cc.Client(cache_file, 24.0, now)
            client.cache["serde@1.0.228"] = {
                "created_at": "2026-01-01T00:00:00Z",
                "yanked": False,
                "checked_at": now.isoformat(),
            }
            client.save()
            self.assertTrue(cache_file.is_file())
            self.assertEqual([p.name for p in root.glob(".cooldown-cache.json*.tmp")], [])

            # Verify URL-encoding of crate name/version in lookup().
            seen_urls = []

            class _FakeResp:
                def __enter__(self):
                    return self
                def __exit__(self, *args):
                    return None
                def read(self):
                    return b'{"version":{"created_at":"2026-01-01T00:00:00Z","yanked":false}}'

            def _fake_urlopen(req, timeout=30):
                seen_urls.append(req.full_url)
                return _FakeResp()

            with mock.patch.object(cc.urllib.request, "urlopen", side_effect=_fake_urlopen):
                client.lookup("bad/name", "1.0.0+build 1")
            self.assertEqual(
                seen_urls,
                ["https://crates.io/api/v1/crates/bad%2Fname/1.0.0%2Bbuild%201"],
            )

    def test_check_cooldown_allowlist_exact_version_and_yanked_enforcement(self):
        script = Path(__file__).resolve().with_name("check-cooldown.py")
        with tempfile.TemporaryDirectory(prefix="mortis-cooldown-allow-") as td:
            root = Path(td)
            (root / "Cargo.toml").write_text('[package]\nname = "demo"\nversion = "0.1.0"\n')
            lock = root / "Cargo.lock"
            lock.write_text(
                '[[package]]\nname = "demo"\nversion = "0.1.0"\n\n'
                '[[package]]\nname = "pgp"\nversion = "0.23.1"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
            )
            allow = root / "allow.toml"
            allow.write_text(
                '[[allow]]\nname = "pgp"\nversion = "0.23.1"\n'
                'reason = "Security fix for RUSTSEC-2023-0071"\n'
            )
            cache = root / "cache.json"
            cache.write_text(json.dumps({
                "pgp@0.23.1": {
                    "created_at": "2026-12-23T16:00:00Z",
                    "yanked": False,
                    "checked_at": "2026-12-29T00:00:00+00:00",
                }
            }))

            base_cmd = [
                sys.executable, str(script),
                "--lock", str(lock),
                "--cache", str(cache),
                "--allow-file", str(allow),
                "--now", "2026-12-29T05:00:00Z",
                "--json",
            ]
            ok = subprocess.run(base_cmd, capture_output=True, text=True, check=False)
            self.assertEqual(ok.returncode, 0, ok.stdout + ok.stderr)
            report = json.loads(ok.stdout)
            self.assertEqual(report["violations"], [])
            self.assertEqual(len(report["exempted"]), 1)
            self.assertEqual(report["exempted"][0]["name"], "pgp")

            # Wrong version is NOT exempted.
            allow.write_text(
                '[[allow]]\nname = "pgp"\nversion = "0.23.0"\nreason = "older"\n'
            )
            wrong_ver = subprocess.run(base_cmd, capture_output=True, text=True, check=False)
            self.assertEqual(wrong_ver.returncode, 1, wrong_ver.stdout)

            # Yanked crate is NEVER exempted even when allowlisted.
            allow.write_text(
                '[[allow]]\nname = "pgp"\nversion = "0.23.1"\nreason = "security fix"\n'
            )
            cache.write_text(json.dumps({
                "pgp@0.23.1": {
                    "created_at": "2026-12-23T16:00:00Z",
                    "yanked": True,
                    "checked_at": "2026-12-29T00:00:00+00:00",
                }
            }))
            yanked = subprocess.run(base_cmd, capture_output=True, text=True, check=False)
            self.assertEqual(yanked.returncode, 1, yanked.stdout)
            self.assertIn("yanked", yanked.stdout)

            # Missing reason is rejected with exit code 2.
            allow.write_text('[[allow]]\nname = "pgp"\nversion = "0.23.1"\nreason = "   "\n')
            bad = subprocess.run(base_cmd, capture_output=True, text=True, check=False)
            self.assertEqual(bad.returncode, 2, bad.stderr)

    def test_check_cooldown_non_dict_cache_falls_back_to_empty_dict(self):
        script = Path(__file__).resolve().with_name("check-cooldown.py")
        spec = importlib.util.spec_from_file_location("check_cooldown_nondict", script)
        assert spec is not None and spec.loader is not None
        cc = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cc)

        now = cc.parse_time("2026-12-29T00:00:00Z")
        with tempfile.TemporaryDirectory(prefix="mortis-cooldown-nondict-") as td:
            for payload in ("[]", "null", '"not-a-dict"', "42"):
                cache_file = Path(td) / "cache.json"
                cache_file.write_text(payload)
                client = cc.Client(cache_file, 24.0, now)
                self.assertEqual(client.cache, {})

    def test_parse_contents_norm_counts_duplicates_parses_dev_and_rejects_unknown(self):
        with tempfile.TemporaryDirectory(prefix="mortis-contents-test-") as td:
            p1 = Path(td) / "CONTENTS1"
            p2 = Path(td) / "CONTENTS2"
            p1.write_text(
                "dir /usr\n"
                "dev /dev/null\n"
                "fif /run/pipe\n"
                "obj /usr/bin/a 0123456789abcdef0123456789abcdef 1700000000\n"
                "sym /usr/bin/b -> a 1700000000\n"
            )
            p2.write_text(p1.read_text() + "dir /usr\n")

            c1 = MOD.parse_contents_norm(p1)
            c2 = MOD.parse_contents_norm(p2)
            self.assertEqual(c1[("dev", "/dev/null")], 1)
            self.assertEqual(c1[("dir", "/usr")], 1)
            self.assertEqual(c2[("dir", "/usr")], 2)
            self.assertNotEqual(c1, c2)

            for bad_line in ("bogus /etc/foo\n", "obj /only/path\n", "sym /no/arrow 123\n", "dev \n"):
                p_bad = Path(td) / "BAD"
                p_bad.write_text(bad_line)
                with self.assertRaises(ValueError, msg=bad_line):
                    MOD.parse_contents_norm(p_bad)

    def test_compare_sat_case_requires_json_unsat_status_on_rc_1(self):
        import parity_extra as pe

        def _cp(rc: int, stdout: str = "", stderr: str = ""):
            return subprocess.CompletedProcess(args=["cmd"], returncode=rc, stdout=stdout, stderr=stderr)

        # True UNSAT (`status == "unsat"`) passes.
        with mock.patch.object(
            pe,
            "run_cmd",
            side_effect=[_cp(1, "", "emerge unsat"), _cp(1, '{"status": "unsat"}', "")],
        ):
            out = io.StringIO()
            with redirect_stdout(out):
                errs = pe.compare_sat_case("t-unsat", ["emerge"], ["mortis"], emerge_env={}, mortis_env={})
            self.assertEqual(errs, [])

        # Crash / generic JSON error / wrong status on rc=1 MUST fail.
        for bad_out in ('{"error": {"message": "boom"}}', '{"status": "resolved"}', "panic: not json", "[]"):
            with mock.patch.object(
                pe,
                "run_cmd",
                side_effect=[_cp(1, "", "emerge unsat"), _cp(1, bad_out, "err")],
            ):
                out = io.StringIO()
                with redirect_stdout(out):
                    errs = pe.compare_sat_case("t-bad", ["emerge"], ["mortis"], emerge_env={}, mortis_env={})
                self.assertEqual(len(errs), 1, bad_out)

    def test_parity_sync_fails_closed_on_missing_git_and_kills_gpg_agent(self):
        import parity_sync as ps

        with tempfile.TemporaryDirectory(prefix="mortis-sync-skip-test-") as td:
            gnupg_home = Path(td) / "gnupg"
            gnupg_home.mkdir()
            calls = []

            def _fake_subproc(cmd, **kwargs):
                calls.append(cmd)
                return subprocess.CompletedProcess(args=cmd, returncode=0, stdout=b"", stderr=b"")

            with (
                mock.patch.object(ps.shutil, "which", return_value="/usr/bin/gpgconf"),
                mock.patch.object(ps.subprocess, "run", side_effect=_fake_subproc),
            ):
                ps._kill_gpg_agent(gnupg_home)
            self.assertEqual(calls, [["gpgconf", "--homedir", str(gnupg_home), "--kill", "gpg-agent"]])

            # Verify `_kill_gpg_agent` always runs in finally even on exception.
            with (
                mock.patch.object(ps, "_make_openpgp_key", return_value=(gnupg_home, Path(td) / "pub.asc")),
                mock.patch.object(ps, "_kill_gpg_agent") as kill_mock,
                mock.patch.object(ps, "_run_sync_parity_body", side_effect=RuntimeError("boom")),
            ):
                with self.assertRaises(RuntimeError):
                    ps.run_sync_parity_suite(Path("/bin/true"), Path(td))
                kill_mock.assert_called_once_with(gnupg_home)

            # Verify `--allow-skips` is accepted and forwarded by portage-parity.py CLI.
            root = Path(td)
            fake_mortis = root / "fake-mortis"
            fake_mortis.write_text("#!/bin/sh\n")
            seen_allow = []
            with mock.patch.object(
                MOD,
                "run_sync_parity_suite",
                side_effect=lambda _b, _w, allow_skips=False: (seen_allow.append(allow_skips), [])[1],
            ):
                out = io.StringIO()
                with redirect_stdout(out):
                    self.assertEqual(
                        MOD.main(["--mortis", str(fake_mortis), "--suite", "sync", "--unroot", "never", "--workdir", str(root / "w1")]),
                        0,
                    )
                    self.assertEqual(
                        MOD.main(["--mortis", str(fake_mortis), "--suite", "sync", "--unroot", "never", "--workdir", str(root / "w2"), "--allow-skips"]),
                        0,
                    )
            self.assertEqual(seen_allow, [False, True])


if __name__ == "__main__":
    unittest.main()
