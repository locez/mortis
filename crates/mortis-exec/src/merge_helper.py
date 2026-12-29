"""Audited Portage 3.0.83 serialized merge helper for mortis-exec.

Protocol:
  Single-shot:
    python3 -c <script> <merge-ebuild|merge-binpkg|unmerge|finalize-wave>
    stdin:  JSON object with command parameters
    stdout: single JSON object {"ok": bool, "notices": [str], "error": str?,
            "elogs": [...]?, "protected_files": [...]?, "preserved_libs": [...]?,
            "world_notices": [...]?, "recorded_world": [...]?,
            "deselected_world": [...]?}

  Persistent daemon (warm portage import + db + bintree across an entire wave):
    python3 -c <script> daemon
    stdin:  newline-delimited JSON objects {"cmd": "...", ...} ("quit" exits 0)
    stdout: one JSON line per request with the same JSON object shape above.

All Portage console chatter is redirected to stderr before importing portage
so stdout remains strictly machine-readable JSON.
"""

import bz2
from collections import deque
import json
import os
import shutil
import signal
import stat
import sys
import tempfile

_bintree_populated = False
_MAX_SYMLINK_HOPS = 40
_INITIAL_PORTDIR_OVERLAY = os.environ.get("PORTDIR_OVERLAY")


def _restore_initial_portdir_overlay():
    if _INITIAL_PORTDIR_OVERLAY is None:
        os.environ.pop("PORTDIR_OVERLAY", None)
    else:
        os.environ["PORTDIR_OVERLAY"] = _INITIAL_PORTDIR_OVERLAY


def _sanitize_sysroot():
    if os.path.normpath(os.environ.get("ROOT") or "/") == "/":
        os.environ["SYSROOT"] = "/"


def _reload_portage_settings(portage):
    settings = portage.settings
    was_locked = bool(getattr(settings, "locked", 0))
    if was_locked:
        settings.unlock()
    try:
        settings.reload()
        settings.regenerate()
    finally:
        if was_locked:
            settings.lock()


def _clear_vardb_cache(vardb):
    if vardb is not None and hasattr(vardb, "_clear_cache"):
        vardb._clear_cache()


def _drain_orphaned_elogs(portage, key):
    try:
        import portage.elog.messages as elog_messages

        elog_messages.collect_messages(key=key)
    except Exception:
        pass


def _setup_io():
    """Reserve original stdout fd strictly for final JSON response."""
    result_fd = os.dup(1)
    os.dup2(2, 1)
    return os.fdopen(result_fd, "w", encoding="utf-8")


def _ignore_termination_signals():
    """Keep serialized merge/unmerge/finalize atomic against terminal Ctrl-C."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)


def _emit(out_stream, payload):
    out_stream.write(json.dumps(payload) + "\n")
    out_stream.flush()


def _apply_roots(req):
    config_root = req.get("config_root")
    if config_root:
        os.environ["PORTAGE_CONFIGROOT"] = str(config_root)
    root = req.get("root")
    if root:
        os.environ["ROOT"] = str(root)
    if "eprefix" in req and req["eprefix"] is not None:
        os.environ["EPREFIX"] = str(req["eprefix"])
    _sanitize_sysroot()


def _import_portage():
    import portage

    portage._internal_caller = True
    return portage


def _setup_posixish_locale(portage, settings, loop=None):
    """Applies Portage's EAPI >= 6 `posixish_locale` (`split_LC_ALL` +
    `async_check_locale`) before any `settings.environ()` call so non-empty
    `LC_ALL` (e.g. `LC_ALL=C.UTF-8`) never raises `config.environ()`'s
    `AssertionError`, while keeping `settings["LC_ALL"] = ""` so
    `settings.reset()` restores the original state cleanly.
    """
    from portage.eapi import eapi_requires_posixish_locale
    from portage.util.locale import split_LC_ALL

    if not eapi_requires_posixish_locale(settings.get("EAPI", "0")):
        return
    split_LC_ALL(settings)
    try:
        from _emerge.EbuildPhase import _setup_locale
        from portage.util._eventloop.global_event_loop import global_event_loop

        ev_loop = loop if loop is not None else global_event_loop()
        ev_loop.run_until_complete(_setup_locale(settings))
    except Exception:
        pass


def _ensure_repo_in_portdb(portage, ebuild_path):
    global _bintree_populated
    ebuild = portage.normalize_path(os.path.abspath(ebuild_path))
    ebuild_portdir = os.path.realpath(
        os.path.dirname(os.path.dirname(os.path.dirname(ebuild)))
    )
    ebuild = os.path.join(ebuild_portdir, *ebuild.split(os.path.sep)[-3:])
    if ebuild_portdir not in portage.portdb.porttrees:
        import shlex

        prev = portage.settings.get("PORTDIR_OVERLAY", "")
        os.environ["PORTDIR_OVERLAY"] = (
            f"{prev} {shlex.quote(ebuild_portdir)}".strip()
        )
        portage._reset_legacy_globals()
        _bintree_populated = False
    return ebuild, ebuild_portdir


def _set_replacing_versions(portage, settings, vardb, cpv_str, slot):
    from portage.eapi import eapi_exports_replace_vars

    settings.pop("REPLACED_BY_VERSION", None)
    eapi = settings.get("EAPI", "0")
    if not eapi_exports_replace_vars(eapi):
        settings.pop("REPLACING_VERSIONS", None)
        return
    cat, pf = portage.catsplit(cpv_str)
    ps = portage.catpkgsplit(cpv_str)
    cp = f"{ps[0]}/{ps[1]}" if ps else f"{cat}/{pf}"
    matches = list(vardb.match(f"={cpv_str}"))
    if slot:
        base_slot = str(slot).split("/", 1)[0].strip()
        if base_slot:
            matches.extend(vardb.match(f"{cp}:{base_slot}"))
    settings["REPLACING_VERSIONS"] = " ".join(
        sorted({portage.versions.cpv_getversion(x) for x in matches})
    )
    settings.backup_changes("REPLACING_VERSIONS")


def _normalize_metadata(portage, cpv_in, raw):
    from _emerge.Package import Package

    cat, pf = portage.catsplit(cpv_in)
    raw.setdefault("CATEGORY", cat)
    raw.setdefault("PF", pf)
    raw.setdefault("EAPI", "0")
    raw.setdefault("SLOT", "0")
    return {k: raw.get(k, "") for k in Package.metadata_keys}


def _make_pkg(portage, settings, trees, dbapi, cpv_in, metadata, type_name):
    from _emerge.Package import Package
    from _emerge.RootConfig import RootConfig

    cpv_obj = portage.versions._pkg_str(
        cpv_in, metadata=metadata, settings=settings, db=dbapi
    )
    return Package(
        built=(type_name in ("binary", "installed")),
        cpv=cpv_obj,
        installed=(type_name == "installed"),
        metadata=metadata,
        root_config=RootConfig(portage.settings, trees, None),
        type_name=type_name,
    )


def _cmd_merge_ebuild(portage, req):
    from _emerge.Package import Package

    cpv_in = req["cpv"]
    ebuild_in = req["ebuild_path"]
    if not os.path.isfile(ebuild_in):
        return False, [], f"ebuild does not exist: {ebuild_in}"

    ebuild, ebuild_portdir = _ensure_repo_in_portdb(portage, ebuild_in)
    eroot = portage.settings["EROOT"]
    trees = portage.db[eroot]
    portdb = trees["porttree"].dbapi
    vartree = trees["vartree"]
    _clear_vardb_cache(vartree.dbapi)
    myrepo = portdb.getRepositoryName(ebuild_portdir)

    settings = portage.config(clone=portdb.doebuild_settings)
    metadata = dict(
        zip(
            Package.metadata_keys,
            portdb.aux_get(cpv_in, Package.metadata_keys, myrepo=myrepo),
        )
    )
    settings.setcpv(
        _make_pkg(portage, settings, trees, portdb, cpv_in, metadata, "ebuild")
    )
    try:
        portage.doebuild_environment(ebuild, "setup", settings=settings, db=portdb)
        _setup_posixish_locale(portage, settings)

        req_build = req.get("build_dir")
        build_dir = (
            req_build
            if (req_build and os.path.isdir(req_build))
            else settings["PORTAGE_BUILDDIR"]
        )
        req_image = req.get("image_dir")
        pkgloc = req_image if (req_image and os.path.isdir(req_image)) else settings["D"]
        infloc = os.path.join(build_dir, "build-info")
        if not os.path.isdir(pkgloc):
            return False, [], f"staged image dir missing: {pkgloc}"
        if not os.path.isdir(infloc):
            return False, [], f"staged build-info dir missing: {infloc}"

        cat, pf = portage.catsplit(cpv_in)
        norm_default_bdir = os.path.normpath(settings["PORTAGE_BUILDDIR"])
        norm_build_dir = os.path.normpath(build_dir)
        if norm_build_dir != norm_default_bdir:
            expected_tail = os.path.join("portage", cat, pf)
            if norm_build_dir.endswith(os.sep + expected_tail):
                derived_tmpdir = (
                    norm_build_dir[: -(len(expected_tail) + 1)] or os.sep
                )
                settings["PORTAGE_TMPDIR"] = derived_tmpdir
                settings.backup_changes("PORTAGE_TMPDIR")
                portage.doebuild_environment(
                    ebuild, "setup", settings=settings, db=portdb
                )
                _setup_posixish_locale(portage, settings)
            else:
                portage.prepare_build_dirs(settings["ROOT"], settings, cleanup=False)
                settings["PORTAGE_BUILDDIR"] = norm_build_dir
                settings["T"] = os.path.join(norm_build_dir, "temp")
                settings["HOME"] = os.path.join(norm_build_dir, "homedir")
                settings["WORKDIR"] = os.path.join(norm_build_dir, "work")
                settings["SANDBOX_LOG"] = os.path.join(settings["T"], "sandbox.log")
                settings["FILESDIR"] = os.path.join(norm_build_dir, "files")
            settings["D"] = pkgloc.rstrip(os.sep) + os.sep
            eprefix = settings.get("EPREFIX", "").lstrip(os.sep)
            settings["ED"] = (
                os.path.join(pkgloc, eprefix).rstrip(os.sep) + os.sep
                if eprefix
                else settings["D"]
            )
            portage.prepare_build_dirs(settings["ROOT"], settings, cleanup=False)
        elif os.path.normpath(pkgloc) != os.path.normpath(settings["D"]):
            settings["D"] = pkgloc.rstrip(os.sep) + os.sep
            eprefix = settings.get("EPREFIX", "").lstrip(os.sep)
            settings["ED"] = (
                os.path.join(pkgloc, eprefix).rstrip(os.sep) + os.sep
                if eprefix
                else settings["D"]
            )

        if req.get("log_path"):
            settings["PORTAGE_LOG_FILE"] = req["log_path"]
        settings.configdict["pkg"]["EMERGE_FROM"] = "ebuild"
        settings.configdict["pkg"]["MERGE_TYPE"] = "source"
        _set_replacing_versions(portage, settings, vartree.dbapi, cpv_in, req.get("slot"))

        ldpath_mtimes = {}
        ret = portage.merge(
            cat,
            pf,
            pkgloc,
            infloc,
            settings=settings,
            myebuild=ebuild,
            mytree="porttree",
            mydbapi=portdb,
            vartree=vartree,
            prev_mtimes=ldpath_mtimes,
        )
        notices = []
        if ret in (os.EX_OK, portage.const.RETURNCODE_POSTINST_FAILURE):
            import portage.elog

            portage.elog.elog_process(cpv_in, settings)
        if ret == portage.const.RETURNCODE_POSTINST_FAILURE:
            notices.append(f"pkg_postinst reported non-zero status for {cpv_in}")
            return True, notices, None
        if ret != os.EX_OK:
            return False, notices, f"portage.merge returned exit code {ret}"
        if "noclean" not in settings.features and os.path.isdir(build_dir):
            portage.doebuild(
                ebuild,
                "clean",
                settings=settings,
                tree="porttree",
                vartree=vartree,
            )
            if os.path.isdir(build_dir):
                shutil.rmtree(build_dir, ignore_errors=True)
        return True, notices, None
    finally:
        _drain_orphaned_elogs(portage, cpv_in)
        settings.reset()


def _require_binpkg_signature(settings, gpkg_args):
    """Portage gpkg.py:818-843 precedence:
    binpkg-request-signature > binpkg-ignore-signature > verify-signature.
    """
    if "binpkg-request-signature" in settings.features:
        return True
    if "binpkg-ignore-signature" in settings.features:
        return False
    return gpkg_args.get("verify_signature") is True


def _resolve_gpkg_verify_signature(req, bintree, cpv_in):
    if req.get("verify_signature") is not None:
        return {"verify_signature": bool(req["verify_signature"])}
    try:
        repoconfig = bintree.get_local_repo(cpv_in)
        if repoconfig is not None and repoconfig.verify_signature is not None:
            return {"verify_signature": repoconfig.verify_signature}
    except Exception:
        pass
    return {}


def _read_binpkg_metadata(portage, settings, cpv_in, pkg_path, fmt):
    """Reads binary package metadata solely to populate `settings.setcpv(...)`.

    GPKG OpenPGP signature enforcement is deferred until after `setcpv()` so
    per-package `/etc/portage/package.env` `FEATURES` overrides apply (`M-13`).
    """
    from _emerge.Package import Package

    raw = {}
    if fmt == "gpkg":
        meta_settings = portage.config(clone=settings)
        meta_settings.features.discard("binpkg-request-signature")
        meta_settings.features.add("binpkg-ignore-signature")
        meta_bytes = portage.gpkg.gpkg(
            meta_settings, cpv_in, pkg_path, verify_signature=False
        ).unpack_metadata()
        for k, v in meta_bytes.items():
            if isinstance(v, bytes):
                raw[k] = v.decode("utf-8", errors="replace").strip()
            else:
                raw[k] = str(v).strip()
    elif fmt == "xpak":
        tbz = portage.xpak.tbz2(pkg_path)
        for k in Package.metadata_keys:
            val = tbz.getfile(k)
            if val is not None:
                raw[k] = (
                    val.decode("utf-8", errors="replace").strip()
                    if isinstance(val, bytes)
                    else str(val).strip()
                )
    return _normalize_metadata(portage, cpv_in, raw)


def _cmd_merge_binpkg(portage, req):
    global _bintree_populated
    from portage.binpkg import get_binpkg_format
    from portage.util._async.SchedulerInterface import SchedulerInterface
    from portage.util._eventloop.global_event_loop import global_event_loop
    from _emerge.BinpkgEnvExtractor import BinpkgEnvExtractor
    from _emerge.BinpkgExtractorAsync import BinpkgExtractorAsync
    from _emerge.EbuildBuildDir import EbuildBuildDir
    from _emerge.EbuildPhase import EbuildPhase

    cpv_in = req["cpv"]
    pkg_path = req["pkg_path"]
    if not os.path.isfile(pkg_path):
        return False, [], f"binpkg file does not exist: {pkg_path}"

    eroot = portage.settings["EROOT"]
    trees = portage.db[eroot]
    bintree = trees["bintree"]
    vartree = trees["vartree"]
    _clear_vardb_cache(vartree.dbapi)
    settings = portage.config(clone=portage.settings)

    fmt = get_binpkg_format(pkg_path)
    if fmt not in ("gpkg", "xpak"):
        return False, [], f"unsupported binary package format: {fmt}"

    gpkg_args = _resolve_gpkg_verify_signature(req, bintree, cpv_in)
    metadata = _read_binpkg_metadata(portage, settings, cpv_in, pkg_path, fmt)
    settings.setcpv(
        _make_pkg(portage, settings, trees, bintree.dbapi, cpv_in, metadata, "binary")
    )

    if fmt == "xpak" and _require_binpkg_signature(settings, gpkg_args):
        return (
            False,
            [],
            f"legacy xpak/tbz2 binary package cannot be verified under signature enforcement: {pkg_path}",
        )

    cat, pf = portage.catsplit(cpv_in)
    dir_path = os.path.join(
        os.path.realpath(settings["PORTAGE_TMPDIR"]), "portage", cat, pf
    )
    image_dir = os.path.join(dir_path, "image")
    infloc = os.path.join(dir_path, "build-info")
    ebuild_path = os.path.join(infloc, f"{pf}.ebuild")

    settings["EBUILD"] = ebuild_path
    settings["PORTAGE_BINPKG_FILE"] = pkg_path
    settings.configdict["pkg"]["EMERGE_FROM"] = "binary"
    settings.configdict["pkg"]["MERGE_TYPE"] = "binary"
    portage.doebuild_environment(
        ebuild_path, "setup", settings=settings, db=bintree.dbapi
    )

    loop = global_event_loop()
    _setup_posixish_locale(portage, settings, loop=loop)
    scheduler = SchedulerInterface(loop)
    build_dir = EbuildBuildDir(scheduler=scheduler, settings=settings)
    loop.run_until_complete(build_dir.async_lock())
    try:
        if os.path.isdir(dir_path):
            shutil.rmtree(dir_path)
        for d in (dir_path, image_dir, infloc):
            portage.util.ensure_dirs(
                d,
                uid=portage.data.portage_uid,
                gid=portage.data.portage_gid,
                mode=0o755,
            )
        portage.prepare_build_dirs(settings["ROOT"], settings, 1)

        if fmt == "gpkg":
            g = portage.gpkg.gpkg(settings, cpv_in, pkg_path, **gpkg_args)
            g.unpack_metadata(infloc)
        else:
            portage.xpak.tbz2(pkg_path).unpackinfo(infloc)

        # Register in PKGDIR/Packages only after signature & metadata checks pass.
        pkgdir_real = os.path.realpath(settings["PKGDIR"])
        pkg_real = os.path.realpath(pkg_path)
        if pkg_real.startswith(pkgdir_real + os.sep):
            try:
                if not _bintree_populated:
                    bintree.populate()
                    _bintree_populated = True
                bintree.inject(
                    cpv_in,
                    current_pkg_path=pkg_path,
                    allocated_pkg_path=pkg_path,
                )
            except Exception:
                pass

        for key, val in (("CATEGORY", cat), ("PF", pf)):
            p = os.path.join(infloc, key)
            if not os.path.exists(p):
                with open(p, "w", encoding="utf-8") as f:
                    f.write(f"{val}\n")
        if req.get("build_id") is not None:
            bid_path = os.path.join(infloc, "BUILD_ID")
            if not os.path.exists(bid_path):
                with open(bid_path, "w", encoding="utf-8") as f:
                    f.write(f"{req['build_id']}\n")

        md5sum = portage.checksum.perform_md5(pkg_path)
        with open(os.path.join(infloc, "BINPKGMD5"), "w", encoding="utf-8") as f:
            f.write(f"{md5sum}\n")

        _set_replacing_versions(
            portage, settings, vartree.dbapi, cpv_in, req.get("slot")
        )

        env_ext = BinpkgEnvExtractor(
            background=False, scheduler=scheduler, settings=settings
        )
        env_ext.start()
        if env_ext.wait() != os.EX_OK:
            return False, [], f"failed to extract environment for {cpv_in}"

        defined_phases = set(str(metadata.get("DEFINED_PHASES", "")).split())
        dp_path = os.path.join(infloc, "DEFINED_PHASES")
        if os.path.isfile(dp_path):
            try:
                with open(dp_path, "r", encoding="utf-8", errors="replace") as f:
                    defined_phases.update(f.read().split())
            except OSError:
                pass

        if "pretend" in defined_phases:
            pretend = EbuildPhase(
                background=False,
                phase="pretend",
                scheduler=scheduler,
                settings=settings,
            )
            pretend.start()
            if pretend.wait() != os.EX_OK:
                return False, [], f"pkg_pretend failed for binary {cpv_in}"

        setup = EbuildPhase(
            background=False, phase="setup", scheduler=scheduler, settings=settings
        )
        setup.start()
        if setup.wait() != os.EX_OK:
            return False, [], f"pkg_setup failed for binary {cpv_in}"

        if fmt == "gpkg":
            g.decompress(image_dir)
        else:
            extractor = BinpkgExtractorAsync(
                background=False,
                env=settings.environ(),
                features=settings.features,
                image_dir=image_dir,
                pkg=cpv_in,
                pkg_path=pkg_path,
                scheduler=scheduler,
            )
            extractor.start()
            if extractor.wait() != os.EX_OK:
                return False, [], f"failed to extract xpak archive: {pkg_path}"

        if (
            "binpkg-docompress" not in settings.features
            or "binpkg-dostrip" not in settings.features
        ):
            portage.doebuild_environment(
                ebuild_path, "instprep", settings=settings, db=bintree.dbapi
            )
            _setup_posixish_locale(portage, settings, loop=loop)
            instprep = EbuildPhase(
                background=False,
                phase="instprep",
                scheduler=scheduler,
                settings=settings,
            )
            instprep.start()
            if instprep.wait() != os.EX_OK:
                return False, [], f"instprep failed for binary {cpv_in}"

        ldpath_mtimes = {}
        ret = portage.merge(
            cat,
            pf,
            image_dir,
            infloc,
            settings=settings,
            myebuild=ebuild_path,
            mytree="bintree",
            mydbapi=bintree.dbapi,
            vartree=vartree,
            prev_mtimes=ldpath_mtimes,
            scheduler=scheduler,
        )
        notices = []
        if ret in (os.EX_OK, portage.const.RETURNCODE_POSTINST_FAILURE):
            import portage.elog

            portage.elog.elog_process(cpv_in, settings)
        if ret == portage.const.RETURNCODE_POSTINST_FAILURE:
            notices.append(f"pkg_postinst reported non-zero status for {cpv_in}")
            return True, notices, None
        if ret != os.EX_OK:
            return False, notices, f"portage.merge(bintree) returned {ret}"
        if "noclean" not in settings.features and os.path.isdir(dir_path):
            shutil.rmtree(dir_path, ignore_errors=True)
        return True, notices, None
    finally:
        _drain_orphaned_elogs(portage, cpv_in)
        try:
            loop.run_until_complete(build_dir.async_unlock())
        except Exception:
            pass
        settings.reset()


def _cmd_unmerge(portage, req):
    cpv_in = req["cpv"]
    eroot = portage.settings["EROOT"]
    vartree = portage.db[eroot]["vartree"]
    _clear_vardb_cache(vartree.dbapi)
    settings = portage.config(clone=portage.settings)
    cat, pf = portage.catsplit(cpv_in)
    try:
        try:
            (vdb_eapi,) = vartree.dbapi.aux_get(cpv_in, ["EAPI"])
            if vdb_eapi:
                settings["EAPI"] = vdb_eapi
        except Exception:
            pass
        settings.pop("REPLACING_VERSIONS", None)
        settings["REPLACED_BY_VERSION"] = str(req.get("replaced_by_version") or "")
        settings.backup_changes("REPLACED_BY_VERSION")
        _setup_posixish_locale(portage, settings)
        ret = portage.unmerge(cat, pf, settings=settings, vartree=vartree)
        if ret != os.EX_OK:
            return False, [], f"portage.unmerge returned exit code {ret}"
        return True, [], None
    finally:
        _drain_orphaned_elogs(portage, cpv_in)
        settings.reset()


def _drain_elogs(portage):
    from portage.elog import mod_echo

    items = list(getattr(mod_echo, "_items", ()))
    mod_echo._items = []
    by_cpv = {}
    order = []
    for _root, key, logentries, _logfile, _binary in items:
        lines = []
        for phase in portage.const.EBUILD_PHASES:
            for msgtype, msgcontent in logentries.get(phase, ()):
                chunks = [msgcontent] if isinstance(msgcontent, str) else list(msgcontent)
                for chunk in chunks:
                    for part in str(chunk).splitlines():
                        text = part.strip()
                        if text:
                            lines.append(f"  * [{msgtype}] {text}")
        if lines:
            cpv = str(key)
            if cpv not in by_cpv:
                by_cpv[cpv] = []
                order.append(cpv)
            by_cpv[cpv].extend(lines)
    return [{"cpv": cpv, "messages": by_cpv[cpv]} for cpv in order]


def _cmd_finalize_wave(portage, req):
    from portage._sets import load_default_config
    from portage.util._dyn_libs.display_preserved_libs import display_preserved_libs

    eroot = portage.settings["EROOT"]
    trees = portage.db[eroot]
    vardb = trees["vartree"].dbapi
    _clear_vardb_cache(vardb)
    settings = portage.config(clone=portage.settings)
    notices = []
    world_notices = []
    recorded_world = []
    recorded_seen = set()
    deselected_world = []
    deselected_seen = set()

    portage.env_update(
        makelinks=1,
        target_root=settings["ROOT"],
        env=settings,
        vardbapi=vardb,
    )
    _reload_portage_settings(portage)
    settings = portage.config(clone=portage.settings)

    merged = req.get("merged") or []
    to_record = [item for item in merged if item.get("record_world")]
    deselect = [str(a).strip() for a in (req.get("deselect") or []) if str(a).strip()]
    if to_record or deselect:
        setconfig = load_default_config(settings, trees)
        world_set = setconfig.getSets().get("selected")
        if world_set is not None:
            locked = False
            try:
                if hasattr(world_set, "lock"):
                    world_set.lock()
                    locked = True
                if hasattr(world_set, "load"):
                    world_set.load()
                for item in to_record:
                    atom = str(item.get("world_atom") or "").strip()
                    if not atom:
                        ps = portage.catpkgsplit(item["cpv"])
                        atom = f"{ps[0]}/{ps[1]}" if ps else str(item["cpv"]).strip()
                    if atom and hasattr(world_set, "add"):
                        world_set.add(atom)
                        if atom not in recorded_seen:
                            recorded_seen.add(atom)
                            recorded_world.append(atom)
                        world_notices.append(f"recorded {atom} in @world")
                for atom in deselect:
                    if atom in world_set and hasattr(world_set, "remove"):
                        world_set.remove(atom)
                        if atom not in deselected_seen:
                            deselected_seen.add(atom)
                            deselected_world.append(atom)
                        world_notices.append(f"deselected {atom} from @world")
            finally:
                if locked:
                    world_set.unlock()

    elogs = _drain_elogs(portage)

    # Structured preserved libraries (consumers run `mortis weave @preserved-rebuild`).
    preserved_libs = []
    if vardb._plib_registry is not None:
        vardb._plib_registry.load()
        if vardb._plib_registry.hasEntries():
            display_preserved_libs(vardb, verbose=False)
            plib_map = vardb._plib_registry.getPreservedLibs()
            for owner in sorted(plib_map.keys()):
                paths = sorted({str(p) for p in plib_map[owner] if p})
                preserved_libs.append({"cpv": str(owner), "paths": paths})

    config_protect = settings.get("CONFIG_PROTECT", "").split()
    config_protect_mask = settings.get("CONFIG_PROTECT_MASK", "").split()
    protected_files = _find_cfg_updates(
        settings["EROOT"],
        config_protect,
        config_protect_mask,
        root=settings["ROOT"],
    )
    return True, notices, None, {
        "elogs": elogs,
        "protected_files": protected_files,
        "preserved_libs": preserved_libs,
        "world_notices": world_notices,
        "recorded_world": recorded_world,
        "deselected_world": deselected_world,
        "eroot": settings["EROOT"],
        "noinfo": "noinfo" in settings.features,
        "infopath": settings.get("INFOPATH", ""),
        "infodir": settings.get("INFODIR", ""),
    }


def _effective_config_protect(config_protect):
    active = []
    for tok in config_protect:
        if not tok:
            continue
        if tok == "-*":
            active.clear()
        elif tok.startswith("-"):
            target = tok[1:].rstrip(os.sep) or os.sep
            active = [p for p in active if (p.rstrip(os.sep) or os.sep) != target]
        else:
            active.append(tok)
    return active


def _is_cfg_update_file(fname):
    return (
        fname.startswith("._cfg")
        and len(fname) > 10
        and fname[5:9].isascii()
        and fname[5:9].isdigit()
        and fname[9] == "_"
        and not fname.endswith("~")
        and not fname.lower().endswith(".bak")
    )


def _normalize_rel_components(rel):
    parts = []
    for comp in str(rel).split(os.sep):
        if not comp or comp == ".":
            continue
        if comp == "..":
            if parts:
                parts.pop()
        else:
            parts.append(comp)
    return parts


def _eprefix_rel_parts(root, eroot):
    root_norm = os.path.normpath(os.path.abspath(root))
    eroot_norm = os.path.normpath(os.path.abspath(eroot))
    if eroot_norm == root_norm:
        return []
    prefix = os.sep if root_norm == os.sep else root_norm + os.sep
    if eroot_norm.startswith(prefix):
        return _normalize_rel_components(eroot_norm[len(prefix) :])
    return []


def _resolve_in_root(root, rel_parts, follow_final=True):
    """Resolves `rel_parts` strictly inside `root` without escaping via symlinks
    or `..` components, failing closed (`None`) after `_MAX_SYMLINK_HOPS` (`M-02`).
    """
    root_norm = os.path.normpath(os.path.abspath(root))
    stack = []
    pending = deque(rel_parts)
    hops = 0
    while pending:
        comp = pending.popleft()
        if not comp or comp == ".":
            continue
        if comp == "..":
            if stack:
                stack.pop()
            continue
        stack.append(comp)
        is_last = not pending
        cur = root_norm if not stack else os.path.join(root_norm, *stack)
        if not is_last or follow_final:
            try:
                st = os.lstat(cur)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                hops += 1
                if hops > _MAX_SYMLINK_HOPS:
                    return None
                try:
                    target = os.readlink(cur)
                except OSError:
                    return None
                stack.pop()
                if target.startswith(os.sep):
                    stack.clear()
                target_parts = [p for p in target.split(os.sep) if p and p != "."]
                for p in reversed(target_parts):
                    pending.appendleft(p)
    return root_norm if not stack else os.path.join(root_norm, *stack)


def _resolve_rule_path(root, eprefix_parts, rel):
    rel_parts = eprefix_parts + _normalize_rel_components(rel)
    resolved = _resolve_in_root(root, rel_parts, follow_final=True)
    if resolved is None:
        return None, False
    return resolved, os.path.isdir(resolved)


def _rule_matches(rule, rule_is_dir, target):
    if rule is None:
        return False
    if target == rule:
        return True
    if not rule_is_dir:
        return False
    if rule == os.sep:
        return target.startswith(os.sep)
    return target.startswith(rule + os.sep)


def _is_path_masked(target, protect_rules, mask_rules):
    if not mask_rules:
        return False
    best_protect = 0
    for rule, is_dir in protect_rules:
        if _rule_matches(rule, is_dir, target):
            best_protect = max(best_protect, len(rule))
    best_mask = 0
    for rule, is_dir in mask_rules:
        if _rule_matches(rule, is_dir, target):
            best_mask = max(best_mask, len(rule))
    return best_mask > 0 and best_mask >= best_protect


def _find_cfg_updates(eroot, config_protect, config_protect_mask=(), root=None):
    if root is None:
        root = eroot
    effective_protect = _effective_config_protect(config_protect)
    if not effective_protect:
        return []
    effective_mask = _effective_config_protect(config_protect_mask)
    eprefix_parts = _eprefix_rel_parts(root, eroot)
    protect_rules = [
        _resolve_rule_path(root, eprefix_parts, rel) for rel in effective_protect
    ]
    mask_rules = [
        _resolve_rule_path(root, eprefix_parts, rel) for rel in effective_mask
    ]

    found = set()
    seen_dirs = set()
    for rel in effective_protect:
        rel_parts = eprefix_parts + _normalize_rel_components(rel)
        resolved = _resolve_in_root(root, rel_parts, follow_final=True)
        if resolved is None:
            continue
        if os.path.isdir(resolved):
            if resolved in seen_dirs:
                continue
            seen_dirs.add(resolved)
            try:
                for dirpath, dirs, files in os.walk(resolved, followlinks=False):
                    dirs[:] = [
                        d
                        for d in dirs
                        if not d.startswith(".")
                        and not os.path.islink(os.path.join(dirpath, d))
                    ]
                    for fname in files:
                        if not _is_cfg_update_file(fname):
                            continue
                        real_target = os.path.join(dirpath, fname[10:])
                        if not _is_path_masked(real_target, protect_rules, mask_rules):
                            found.add(os.path.join(dirpath, fname))
            except OSError:
                pass
        else:
            if not rel_parts:
                continue
            parent_parts, base = rel_parts[:-1], rel_parts[-1]
            real_parent = _resolve_in_root(root, parent_parts, follow_final=True)
            if real_parent is not None and os.path.isdir(real_parent):
                real_target = os.path.join(real_parent, base)
                if _is_path_masked(real_target, protect_rules, mask_rules):
                    continue
                suffix = f"_{base}"
                try:
                    for fname in os.listdir(real_parent):
                        if _is_cfg_update_file(fname) and fname[9:] == suffix:
                            found.add(os.path.join(real_parent, fname))
                except OSError:
                    pass
    return sorted(found)


_CONSOLIDATED_VDB_FIELDS = frozenset(
    {
        "BDEPEND",
        "BUILD_ID",
        "BUILD_TIME",
        "CHOST",
        "COUNTER",
        "DEFINED_PHASES",
        "DEPEND",
        "DESCRIPTION",
        "EAPI",
        "HOMEPAGE",
        "IDEPEND",
        "IUSE",
        "KEYWORDS",
        "LICENSE",
        "PDEPEND",
        "PROPERTIES",
        "PROVIDES",
        "RDEPEND",
        "REQUIRES",
        "RESTRICT",
        "SLOT",
        "USE",
        "repository",
    }
)


def _parse_consolidated_metadata(meta_dir):
    meta_file = os.path.join(meta_dir, "metadata")
    if not os.path.isfile(meta_file):
        return None
    try:
        from portage.dbapi import vartree as _vartree

        if hasattr(_vartree, "_read_metadata_file"):
            return _vartree._read_metadata_file(meta_file)
    except Exception:
        pass
    try:
        dir_mtime_ns = os.stat(meta_dir).st_mtime_ns
        version = None
        recorded_mtime = None
        parsed = {}
        with open(meta_file, "r", encoding="utf-8", errors="replace") as f:
            for raw_line in f:
                line = raw_line.rstrip("\r\n")
                if line.startswith("#"):
                    if line.startswith("#format="):
                        version = int(line[len("#format=") :].strip())
                        if version != 1:
                            return None
                    elif line.startswith("#dir_mtime="):
                        recorded_mtime = int(line[len("#dir_mtime=") :].strip())
                    continue
                if "=" in line:
                    k, v = line.split("=", 1)
                    parsed[k] = v
        if version == 1 and recorded_mtime == dir_mtime_ns:
            return parsed
    except (OSError, ValueError):
        pass
    return None


def _read_metadata_dir(portage, meta_dir, cpv_in):
    from _emerge.Package import Package

    raw = {}
    if meta_dir and os.path.isdir(meta_dir):
        consolidated = _parse_consolidated_metadata(meta_dir)
        for key in Package.metadata_keys:
            if consolidated is not None and key in _CONSOLIDATED_VDB_FIELDS:
                val = consolidated.get(key, "").strip()
                if val:
                    raw[key] = val
                continue
            path = os.path.join(meta_dir, key)
            if os.path.isfile(path):
                try:
                    with open(path, "r", encoding="utf-8", errors="replace") as f:
                        raw[key] = f.read().strip()
                except OSError:
                    pass
    return _normalize_metadata(portage, cpv_in, raw)


def _is_under_dir(path, base):
    if not path or not base:
        return False
    rp, rb = os.path.realpath(path), os.path.realpath(base)
    return rp == rb or rp.startswith(rb + os.sep)


def _cmd_run_phase(portage, req):
    from portage.util._async.SchedulerInterface import SchedulerInterface
    from portage.util._eventloop.global_event_loop import global_event_loop
    from _emerge.EbuildPhase import EbuildPhase

    phase = req.get("phase")
    if phase not in ("pretend", "setup", "instprep", "preinst", "postinst", "prerm", "postrm"):
        return False, [], f"unsupported phase: {phase}"

    cpv_in = req["cpv"]
    cat, pf = portage.catsplit(cpv_in)
    merge_type = req.get("merge_type") or "binary"
    build_dir, image_dir, vdb_dir = req.get("build_dir"), req.get("image_dir"), req.get("vdb_dir")
    build_info_dir = os.path.join(build_dir, "build-info") if build_dir else None
    ebuild_path = req.get("ebuild_path")
    if not ebuild_path or not os.path.isfile(ebuild_path):
        bases = (vdb_dir, build_info_dir)
        ebuild_path = next((os.path.join(b, f"{pf}.ebuild") for b in bases if b and os.path.isfile(os.path.join(b, f"{pf}.ebuild"))), None)
    if not ebuild_path or not os.path.isfile(ebuild_path):
        return False, [], f"ebuild does not exist for {phase}: {ebuild_path}"

    is_rm = phase in ("prerm", "postrm")
    vdb_root = os.path.join(portage.settings["EROOT"], portage.const.VDB_PATH)
    is_non_repo = (
        _is_under_dir(ebuild_path, vdb_dir)
        or _is_under_dir(ebuild_path, vdb_root)
        or _is_under_dir(ebuild_path, build_info_dir)
    )
    use_portdb = False
    if not is_rm and merge_type != "binary" and not is_non_repo:
        cand_portdir = os.path.realpath(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(ebuild_path)))))
        if os.path.isdir(os.path.join(cand_portdir, "profiles")) or os.path.isdir(os.path.join(cand_portdir, "metadata")):
            ebuild_path, ebuild_portdir = _ensure_repo_in_portdb(portage, ebuild_path)
            trees = portage.db[portage.settings["EROOT"]]
            use_portdb = ebuild_portdir in trees["porttree"].dbapi.repositories.location_map
        else:
            trees = portage.db[portage.settings["EROOT"]]
    else:
        trees = portage.db[portage.settings["EROOT"]]
    _clear_vardb_cache(trees["vartree"].dbapi)

    if is_rm:
        dbapi = trees["vartree"].dbapi
    elif merge_type == "binary":
        dbapi = trees["bintree"].dbapi
    elif use_portdb:
        dbapi = trees["porttree"].dbapi
    else:
        dbapi = trees["vartree"].dbapi
    settings = portage.config(clone=portage.settings)
    meta_dir = (vdb_dir if (is_rm or phase == "postinst") else None) or build_info_dir or vdb_dir
    metadata = _read_metadata_dir(portage, meta_dir, cpv_in)
    if req.get("slot") and not metadata.get("SLOT"):
        metadata["SLOT"] = req["slot"]
    type_name = "installed" if dbapi is trees["vartree"].dbapi else ("binary" if merge_type == "binary" else "ebuild")
    settings.setcpv(_make_pkg(portage, settings, trees, dbapi, cpv_in, metadata, type_name))
    settings["EBUILD"] = ebuild_path
    settings.configdict["pkg"]["EMERGE_FROM"] = "binary" if merge_type == "binary" else "ebuild"
    settings.configdict["pkg"]["MERGE_TYPE"] = merge_type
    portage.doebuild_environment(ebuild_path, phase, settings=settings, db=dbapi)

    tmp_build_dir = None
    if not build_dir:
        tmp_base = os.path.join(os.path.realpath(settings["PORTAGE_TMPDIR"]), "mortis-phase", cat)
        portage.util.ensure_dirs(tmp_base)
        tmp_build_dir = tempfile.mkdtemp(prefix=f"{pf}-{phase}-", dir=tmp_base)
        portage.util.apply_secpass_permissions(
            tmp_build_dir, uid=portage.data.portage_uid, gid=portage.data.portage_gid, mode=0o755
        )
        eff_build_dir = tmp_build_dir
    else:
        portage.util.ensure_dirs(build_dir)
        eff_build_dir = build_dir
    settings["PORTAGE_BUILDDIR"] = eff_build_dir
    settings["T"] = os.path.join(eff_build_dir, "temp")
    settings["HOME"] = os.path.join(eff_build_dir, "homedir")
    settings["WORKDIR"] = os.path.join(eff_build_dir, "work")
    settings["SANDBOX_LOG"] = os.path.join(settings["T"], "sandbox.log")
    settings["FILESDIR"] = os.path.join(eff_build_dir, "files")
    try:
        loop = global_event_loop()
        _setup_posixish_locale(portage, settings, loop=loop)
        portage.prepare_build_dirs(settings["ROOT"], settings, cleanup=False)
        if image_dir:
            settings["D"] = image_dir.rstrip(os.sep) + os.sep
            eprefix = settings.get("EPREFIX", "").lstrip(os.sep)
            settings["ED"] = os.path.join(image_dir, eprefix).rstrip(os.sep) + os.sep if eprefix else settings["D"]
        if is_rm:
            settings.pop("REPLACING_VERSIONS", None)
            settings["REPLACED_BY_VERSION"] = str(req.get("replaced_by_version") or "")
            settings.backup_changes("REPLACED_BY_VERSION")
        else:
            settings.pop("REPLACED_BY_VERSION", None)
            settings["REPLACING_VERSIONS"] = str(req.get("replacing_versions") or "")
            settings.backup_changes("REPLACING_VERSIONS")
        if phase == "postinst" and vdb_dir:
            settings["PORTAGE_UPDATE_ENV"] = os.path.join(vdb_dir, "environment.bz2")
            settings.backup_changes("PORTAGE_UPDATE_ENV")

        scheduler = SchedulerInterface(loop)
        env_dest = os.path.join(settings["T"], "environment")
        if not os.path.isfile(env_dest):
            cands = (vdb_dir,) if is_rm else (os.path.join(eff_build_dir, "build-info"), vdb_dir)
            env_bz2 = next(
                (
                    os.path.join(d, "environment.bz2")
                    for d in cands
                    if d and os.path.isfile(os.path.join(d, "environment.bz2"))
                ),
                None,
            )
            if env_bz2:
                try:
                    with bz2.open(env_bz2, "rb") as src_f, open(env_dest, "wb") as dst_f:
                        shutil.copyfileobj(src_f, dst_f, length=65536)
                    with open(env_dest + ".raw", "wb"):
                        pass
                except OSError as exc:
                    try:
                        os.unlink(env_dest)
                    except OSError:
                        pass
                    return (
                        False,
                        [],
                        f"failed to extract environment for {phase} ({cpv_in}): {exc}",
                    )

        task = EbuildPhase(background=False, phase=phase, scheduler=scheduler, settings=settings)
        task.start()
        ret = task.wait()
        import portage.elog

        portage.elog.elog_process(cpv_in, settings)
        if ret == os.EX_OK:
            return True, [], None
        if phase in ("postinst", "prerm", "postrm"):
            return True, [f"pkg_{phase} reported non-zero status {ret} for {cpv_in}"], None
        return False, [], f"pkg_{phase} failed with exit code {ret} for {cpv_in}"
    finally:
        _drain_orphaned_elogs(portage, cpv_in)
        settings.reset()
        if tmp_build_dir:
            shutil.rmtree(tmp_build_dir, ignore_errors=True)


def _cmd_elog_process(portage, req):
    """Runs `portage.elog.elog_process` for a natively merged source build so
    non-`echo` `PORTAGE_ELOG_SYSTEM` modules (`save`, `save_summary`, `mail`,
    `syslog`, etc.) receive build-phase messages (`M-14`).
    """
    import portage.elog

    cpv_in = req["cpv"]
    build_dir = req.get("build_dir")
    if not build_dir or not os.path.isdir(build_dir):
        return True, [], None

    eroot = portage.settings["EROOT"]
    trees = portage.db[eroot]
    vardb = trees["vartree"].dbapi
    _clear_vardb_cache(vardb)
    settings = portage.config(clone=portage.settings)
    meta_dir = os.path.join(build_dir, "build-info")
    if not os.path.isdir(meta_dir):
        cat, pf = portage.catsplit(cpv_in)
        meta_dir = os.path.join(eroot, portage.const.VDB_PATH, cat, pf)
    metadata = _read_metadata_dir(portage, meta_dir, cpv_in)
    if req.get("slot") and not metadata.get("SLOT"):
        metadata["SLOT"] = req["slot"]
    try:
        settings.setcpv(
            _make_pkg(portage, settings, trees, vardb, cpv_in, metadata, "installed")
        )
        _setup_posixish_locale(portage, settings)
        settings["PORTAGE_BUILDDIR"] = build_dir
        settings["T"] = os.path.join(build_dir, "temp")
        if req.get("log_path"):
            settings["PORTAGE_LOG_FILE"] = req["log_path"]
        portage.elog.elog_process(cpv_in, settings)
        return True, [], None
    finally:
        _drain_orphaned_elogs(portage, cpv_in)
        settings.reset()


def _cmd_env_update(portage, req):
    eroot = portage.settings["EROOT"]
    trees = portage.db[eroot]
    vardb = trees["vartree"].dbapi
    _clear_vardb_cache(vardb)
    settings = portage.config(clone=portage.settings)
    portage.env_update(
        makelinks=1,
        target_root=settings["ROOT"],
        env=settings,
        vardbapi=vardb,
    )
    _reload_portage_settings(portage)
    return True, [], None


def _handlers():
    return {
        "merge-ebuild": _cmd_merge_ebuild,
        "merge-binpkg": _cmd_merge_binpkg,
        "unmerge": _cmd_unmerge,
        "env-update": _cmd_env_update,
        "elog-process": _cmd_elog_process,
        "finalize-wave": _cmd_finalize_wave,
        "run-phase": _cmd_run_phase,
    }


def _flush_logs():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except Exception:
            pass


def _close_event_loop():
    try:
        from portage.util._eventloop.global_event_loop import global_event_loop

        global_event_loop().close()
    except Exception:
        pass


def _dispatch_one(out, portage, handlers, cmd, req):
    handler = handlers.get(cmd)
    if handler is None:
        _flush_logs()
        _emit(out, {"ok": False, "notices": [], "error": f"unknown cmd: {cmd}"})
        return False
    res = handler(portage, req)
    if len(res) == 4:
        ok, notices, err, extra = res
    else:
        ok, notices, err = res
        extra = None
    payload = {"ok": bool(ok), "notices": notices}
    if extra:
        payload.update(extra)
    if err:
        payload["error"] = err
    _flush_logs()
    _emit(out, payload)
    return bool(ok)


def _run_daemon(out):
    global _bintree_populated
    _sanitize_sysroot()
    portage = _import_portage()
    handlers = _handlers()
    cur_config_root = os.environ.get("PORTAGE_CONFIGROOT")
    cur_root = os.environ.get("ROOT")
    cur_eprefix = os.environ.get("EPREFIX", "")
    while True:
        raw_line = sys.stdin.readline()
        if not raw_line:
            return 0
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            cmd = req.get("cmd")
            if cmd == "quit":
                _flush_logs()
                _emit(out, {"ok": True, "notices": []})
                return 0
            req_cfg = req.get("config_root")
            req_root = req.get("root")
            has_eprefix = "eprefix" in req and req["eprefix"] is not None
            req_eprefix = str(req["eprefix"]) if has_eprefix else cur_eprefix
            if (
                (req_cfg and req_cfg != cur_config_root)
                or (req_root and req_root != cur_root)
                or (has_eprefix and req_eprefix != cur_eprefix)
            ):
                _restore_initial_portdir_overlay()
                _apply_roots(req)
                portage._reset_legacy_globals()
                _bintree_populated = False
                cur_config_root = os.environ.get("PORTAGE_CONFIGROOT")
                cur_root = os.environ.get("ROOT")
                cur_eprefix = os.environ.get("EPREFIX", "")
            _dispatch_one(out, portage, handlers, cmd, req)
        except Exception as exc:
            _flush_logs()
            _emit(out, {"ok": False, "notices": [], "error": f"{type(exc).__name__}: {exc}"})


def main():
    out = _setup_io()
    _ignore_termination_signals()
    if len(sys.argv) < 2:
        _emit(out, {"ok": False, "notices": [], "error": "missing command"})
        return 2
    cmd = sys.argv[1]
    try:
        if cmd == "daemon":
            return _run_daemon(out)
        req = json.loads(sys.stdin.read() or "{}")
        _apply_roots(req)
        ok = _dispatch_one(out, _import_portage(), _handlers(), cmd, req)
        return 0 if ok else 1
    except Exception as exc:
        _flush_logs()
        _emit(out, {"ok": False, "notices": [], "error": f"{type(exc).__name__}: {exc}"})
        return 1
    finally:
        _close_event_loop()


if __name__ == "__main__":
    sys.exit(main())
