"""Shared JSON-RPC daemon, fd-isolation, Portage bootstrap, locale, and elog
preamble concatenated ahead of `merge_helper.py` and
`portage_merge_fallback.py` by `portage_merge_worker.rs`.

Isolates fd 0 -> /dev/null and fd 1 -> stderr before importing portage so child
processes never inherit live JSON-RPC pipes and stdout stays strict JSON lines.
"""

import errno
import json
import os
import signal
import stat
import sys

_MAX_META_BYTES = 4 * 1024 * 1024
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_INITIAL_PORTDIR_OVERLAY = os.environ.get("PORTDIR_OVERLAY")
_HANDLERS = {}


def _on_portage_reset():
    """Hook overridden by workers that cache per-root Portage state."""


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
    """Isolate RPC stdin/stdout before importing portage so child processes
    never inherit the live JSON-RPC pipes (fd 0 -> /dev/null, fd 1 -> stderr).
    """
    req_fd = os.dup(0)
    devnull_fd = os.open(os.devnull, os.O_RDONLY)
    try:
        os.dup2(devnull_fd, 0)
    finally:
        os.close(devnull_fd)
    result_fd = os.dup(1)
    os.dup2(2, 1)
    in_stream = os.fdopen(req_fd, "r", encoding="utf-8", errors="replace")
    out_stream = os.fdopen(result_fd, "w", encoding="utf-8")
    return in_stream, out_stream


def _ignore_termination_signals():
    """Keep serialized merge/phase/env-update operations atomic against Ctrl-C."""
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    signal.signal(signal.SIGTERM, signal.SIG_IGN)


def _sanitize_str(text):
    return text.encode("utf-8", errors="replace").decode("utf-8")


def _sanitize_json_value(val):
    if isinstance(val, str):
        return _sanitize_str(val)
    if isinstance(val, dict):
        return {
            (_sanitize_str(k) if isinstance(k, str) else k): _sanitize_json_value(v)
            for k, v in val.items()
        }
    if isinstance(val, (list, tuple)):
        return [_sanitize_json_value(v) for v in val]
    return val


def _flush_logs():
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except Exception:
            pass


def _emit(out_stream, payload):
    _flush_logs()
    out_stream.write(json.dumps(_sanitize_json_value(payload)) + "\n")
    out_stream.flush()


def _open_dir_nofollow(path, dir_fd=None):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _O_CLOEXEC
    return os.open(path, flags, dir_fd=dir_fd)


def _read_file_nofollow_capped(dir_fd, name, max_bytes=_MAX_META_BYTES):
    fd = os.open(
        name,
        os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | _O_CLOEXEC,
        dir_fd=dir_fd,
    )
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EPERM, f"refusing non-regular file: {name}")
    except BaseException:
        os.close(fd)
        raise
    with os.fdopen(fd, "rb") as fp:
        data = fp.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise ValueError(f"file '{name}' exceeds {max_bytes}-byte limit")
    return data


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
    # `-I` isolates this script itself (`sys.flags.safe_path == True`), but
    # does not strip `PYTHONSAFEPATH` from `os.environ`. Pop it before
    # initializing Portage so child ebuild phases never inherit
    # `PYTHONSAFEPATH=1` and break sibling-module Python imports.
    os.environ.pop("PYTHONSAFEPATH", None)
    import portage

    portage._internal_caller = True
    return portage


def _setup_posixish_locale(portage, settings, loop=None):
    """Applies Portage's EAPI >= 6 `posixish_locale` (`split_LC_ALL` +
    `async_check_locale`) before any `settings.environ()` call.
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
    ebuild = portage.normalize_path(os.path.abspath(ebuild_path))
    portdir = os.path.realpath(
        os.path.dirname(os.path.dirname(os.path.dirname(ebuild)))
    )
    ebuild = os.path.join(portdir, *ebuild.split(os.path.sep)[-3:])
    if portdir not in portage.portdb.porttrees:
        import shlex

        prev = portage.settings.get("PORTDIR_OVERLAY", "")
        os.environ["PORTDIR_OVERLAY"] = f"{prev} {shlex.quote(portdir)}".strip()
        portage._reset_legacy_globals()
        _on_portage_reset()
    return ebuild, portdir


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
                chunks = (
                    [msgcontent] if isinstance(msgcontent, str) else list(msgcontent)
                )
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


def _close_event_loop():
    if "portage.util._eventloop.global_event_loop" not in sys.modules:
        return
    try:
        from portage.util._eventloop.global_event_loop import global_event_loop

        global_event_loop().close()
    except Exception:
        pass


def _dispatch_one(out, portage, cmd, req):
    handler = _HANDLERS.get(cmd)
    if handler is None:
        _emit(out, {"ok": False, "notices": [], "error": f"unknown cmd: {cmd}"})
        return False
    res = handler(portage, req)
    if len(res) == 4:
        ok, notices, err, extra = res
    else:
        ok, notices, err = res
        extra = None
    # Drain mod_echo._items on every RPC that may invoke elog_process so
    # accumulated elogs survive mid-wave daemon respawn or skipped finalize.
    extra_elogs = _drain_elogs(portage)
    payload = {"ok": bool(ok), "notices": notices}
    if extra:
        payload.update(extra)
    if extra_elogs:
        existing = payload.get("elogs")
        if existing:
            payload["elogs"] = list(existing) + extra_elogs
        else:
            payload["elogs"] = extra_elogs
    if err:
        payload["error"] = err
    _emit(out, payload)
    return bool(ok)


def _run_daemon(in_stream, out):
    _sanitize_sysroot()
    portage = _import_portage()
    cur_config_root = os.environ.get("PORTAGE_CONFIGROOT")
    cur_root = os.environ.get("ROOT")
    cur_eprefix = os.environ.get("EPREFIX", "")
    while True:
        raw_line = in_stream.readline()
        if not raw_line:
            return 0
        line = raw_line.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
            cmd = req.get("cmd")
            if cmd == "quit":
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
                _on_portage_reset()
                cur_config_root = os.environ.get("PORTAGE_CONFIGROOT")
                cur_root = os.environ.get("ROOT")
                cur_eprefix = os.environ.get("EPREFIX", "")
            _dispatch_one(out, portage, cmd, req)
        except BrokenPipeError:
            return 0
        except Exception as exc:
            try:
                _emit(
                    out,
                    {
                        "ok": False,
                        "notices": [],
                        "error": f"{type(exc).__name__}: {exc}",
                    },
                )
            except BrokenPipeError:
                return 0


def main():
    in_stream, out = _setup_io()
    _ignore_termination_signals()
    if len(sys.argv) < 2:
        try:
            _emit(out, {"ok": False, "notices": [], "error": "missing command"})
        except BrokenPipeError:
            return 0
        return 2
    cmd = sys.argv[1]
    try:
        if cmd == "daemon":
            return _run_daemon(in_stream, out)
        req = json.loads(in_stream.read() or "{}")
        _apply_roots(req)
        ok = _dispatch_one(out, _import_portage(), cmd, req)
        return 0 if ok else 1
    except BrokenPipeError:
        return 0
    except Exception as exc:
        try:
            _emit(
                out,
                {
                    "ok": False,
                    "notices": [],
                    "error": f"{type(exc).__name__}: {exc}",
                },
            )
        except BrokenPipeError:
            return 0
        return 1
    finally:
        _close_event_loop()
