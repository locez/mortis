#!/usr/bin/env python3
# mortis Portage fetch-plan probe. Read-only: builds the emerge depgraph with
# pretend semantics through Portage's own API (no package moves, no mtimedb
# commit, no VDB/tree writes) and prints a mortis-plan FetchManifest
# (schema_version 1) as JSON on stdout. Portage chatter goes to stderr.
#
#   probe.py plan [emerge-args...]       -> FetchManifest JSON, exit 0
#   probe.py inject < [{"cpv","path"}]  -> register landed binpkgs in PKGDIR
#
# Any failure prints {"error": {"kind", "message", "detail"}} and exits 2.
#
# Binpkg reuse contract (bintree.py, Binpkg.py, BinpkgFetcher.py, 3.0.83):
# a local binpkg shadows the remote one only if the bindbapi instance key
# (cpv, BUILD_ID, SIZE, BUILD_TIME, mtime) matches, so the landed file's
# mtime must equal the index _mtime_; with FEATURES=pkgdir-index-trusted
# PKGDIR is not rescanned, so files must also be added to $PKGDIR/Packages
# (`inject` mode, bintree.inject(): Portage's own locked index update).
import contextlib
import io
import json
import os
import shlex
import sys
import traceback

SCHEMA_VERSION = 1


class ProbeError(Exception):
    def __init__(self, kind, message, detail=""):
        super().__init__(message)
        self.kind, self.message, self.detail = kind, message, detail


def _parse_opts(args):
    from _emerge.main import parse_opts

    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err):
            return parse_opts(list(args), silent=True)
    except SystemExit:
        raise ProbeError("usage", "invalid emerge arguments", err.getvalue())


def _apply_root_opts(opts):
    for opt, var in (
        ("--config-root", "PORTAGE_CONFIGROOT"),
        ("--root", "ROOT"),
        ("--sysroot", "SYSROOT"),
        ("--prefix", "EPREFIX"),
        ("--accept-properties", "ACCEPT_PROPERTIES"),
        ("--accept-restrict", "ACCEPT_RESTRICT"),
    ):
        if opt in opts:
            os.environ[var] = opts[opt]
    if "--sysroot" not in opts and os.environ.get("ROOT", "/").rstrip("/") in ("", "/"):
        if os.environ.get("SYSROOT", "").rstrip("/") not in ("", "/"):
            os.environ["SYSROOT"] = "/"


def _load_config(args):
    """Mirror emerge_main(): env overrides, then EMERGE_DEFAULT_OPTS reparse."""
    from _emerge.actions import load_emerge_config

    action, opts, files = _parse_opts(args)
    _apply_root_opts(opts)
    cfg = load_emerge_config(action=action, args=files, opts=opts)
    if "--ignore-default-opts" not in opts:
        defaults = cfg.target_config.settings.get("EMERGE_DEFAULT_OPTS", "")
        action, opts, files = _parse_opts(shlex.split(defaults) + list(args))
    if action is not None:
        raise ProbeError("usage", f"emerge action '--{action}' cannot be planned")
    cfg.action, cfg.opts, cfg.args = action, opts, files
    return cfg


def _normalize_binpkg_opts(opts, settings):
    """The option implications run_action() applies before resolving."""
    if "getbinpkg" in settings.features and opts.get("--getbinpkg") is not False:
        opts["--getbinpkg"] = True
    if opts.get("--getbinpkgonly") is True:
        opts["--getbinpkg"] = True
        opts["--usepkgonly"] = True
    if opts.get("--getbinpkg") is True or opts.get("--usepkgonly") is True:
        opts["--usepkg"] = True
    if "--fetch-all-uri" in opts:
        opts["--fetchonly"] = True
    opts["--pretend"] = True
    # Structured JSON errors must never embed ANSI escapes even on an
    # interactive TTY or with --color=y / EMERGE_DEFAULT_OPTS / NOCOLOR=false.
    opts["--color"] = "n"
    opts.pop("--ask", None)


def _resolve(cfg):
    from _emerge.actions import adjust_configs, expand_set_arguments
    from _emerge.create_depgraph_params import create_depgraph_params
    from _emerge.depgraph import backtrack_depgraph
    from _emerge.main import profile_check

    opts, settings = cfg.opts, cfg.target_config.settings
    _normalize_binpkg_opts(opts, settings)
    if opts.get("--usepkg") is True:
        kwargs = {"pretend": True}
        for k in ("--getbinpkg-exclude", "--getbinpkg-include"):
            if k in opts:
                kwargs[k[2:].replace("-", "_")] = opts[k]
        for trees in cfg.trees.values():
            trees["bintree"].populate(
                getbinpkgs=opts.get("--getbinpkg") is True,
                getbinpkg_refresh=True,
                **kwargs,
            )
    adjust_configs(opts, cfg.trees)
    if profile_check(cfg.trees, cfg.action) != os.EX_OK:
        raise ProbeError("profile", "the Portage profile is invalid")
    for trees in cfg.trees.values():
        trees["porttree"].dbapi.freeze()
    if not cfg.args:
        raise ProbeError("usage", "no package targets specified")
    args, rv = expand_set_arguments(cfg.args, cfg.action, cfg.target_config)
    if rv != os.EX_OK:
        raise ProbeError("set", "package set expansion failed")
    if not args:
        return []
    params = create_depgraph_params(opts, cfg.action)
    try:
        # spinner=None: no "Calculating dependencies" / merge-list banner.
        ok, graph, _ = backtrack_depgraph(
            settings, cfg.trees, opts, params, cfg.action, args, None
        )
    except Exception as e:  # PackageSetNotFound, CorruptionKeyError, ...
        raise ProbeError("resolve", f"{type(e).__name__}: {e}")
    if not ok:
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            graph.display_problems()
        raise ProbeError("resolve", "dependency resolution failed", out.getvalue())
    return graph.altlist()


def _custom_mirrors(settings):
    from portage.const import CUSTOM_MIRRORS_FILE
    from portage.util import grabdict

    path = os.path.join(settings["PORTAGE_CONFIGROOT"], CUSTOM_MIRRORS_FILE)
    return grabdict(path, recursive=1)


def _file_uris(uris, restrict, features, thirdparty, custom, warnings):
    """Upstream candidates for one distfile, in the order fetch() tries them
    (GENTOO_MIRRORS excluded), plus effective per-file restrictions."""
    rfetch = "fetch" in restrict
    rmirror = "mirror" in restrict or "nomirror" in restrict
    override_mirror = bool(uris) and uris[0].startswith("mirror+")
    no_mirror = (rfetch or rmirror) and not override_mirror
    force_mirror = "force-mirror" in features and not rmirror
    expanded, primary, third = [], [], []
    fetch_override = False
    for uri in uris:
        override = uri.startswith(("mirror+", "fetch+"))
        if override:
            uri = uri.partition("+")[2]
            fetch_override = True
        if uri.startswith("mirror://"):
            name, sep, path = uri[9:].partition("/")
            if not sep:
                warnings.append(f"invalid mirror URI: {uri}")
                continue
            expanded += [m.rstrip("/") + "/" + path for m in custom.get(name, ())]
            mirrors = [m.rstrip("/") + "/" + path for m in thirdparty.get(name, ())]
            expanded += mirrors
            third += mirrors
            if name not in custom and name not in thirdparty:
                warnings.append(f"no known mirror by the name: {name}")
        elif not ((rfetch and not override) or force_mirror):
            primary.append(uri)
    primary.reverse()  # fetch() reverses SRC_URI order for primary URIs
    primary += third
    primaryuri = "primaryuri" in restrict
    ordered = primary + expanded if primaryuri else expanded + primary
    restrictions = {
        "fetch": rfetch and not fetch_override,
        "mirror": no_mirror,
        "primaryuri": primaryuri,
    }
    return list(dict.fromkeys(ordered)), restrictions


def _distfiles(pkg, fetchall, files, skipped, warnings, mirror_cache):
    is_live = "live" in pkg.properties
    settings = pkg.root_config.settings
    portdb = pkg.root_config.trees["porttree"].dbapi
    ebuild = portdb.findname(pkg.cpv, myrepo=pkg.repo)
    if ebuild is None:
        raise ProbeError("metadata", f"ebuild not found for {pkg.cpv}::{pkg.repo}")
    pkgdir = os.path.dirname(ebuild)
    tree = os.path.dirname(os.path.dirname(pkgdir))
    use = None if fetchall else pkg.use.enabled
    uri_map = portdb.getFetchMap(pkg.cpv, useflags=use, mytree=tree)
    if is_live:
        reason = (
            "live ebuild (VCS checkout happens at unpack)"
            if uri_map
            else "live ebuild, nothing to prefetch"
        )
        skipped.append({"cpv": str(pkg.cpv), "reason": reason})
        if not uri_map:
            return
    repo = settings.repositories.get_repo_for_location(tree)
    digests = repo.load_manifest(pkgdir, None).getTypeDigests("DIST")
    mirrors = mirror_cache.get(id(settings))
    if mirrors is None:
        mirrors = (settings.thirdpartymirrors(), _custom_mirrors(settings))
        mirror_cache[id(settings)] = mirrors
    thirdparty, custom = mirrors
    owner = f"{pkg.cpv}::{pkg.repo}"
    for name, uris in uri_map.items():
        ordered, restrict = _file_uris(
            uris, set(pkg.restrict), settings.features, thirdparty, custom, warnings
        )
        d = dict(digests.get(name, {}))
        size = d.pop("size", None)
        entry = files.get(name)
        if entry is None:
            files[name] = {
                "filename": name,
                "size": size,
                "digests": d,
                "uris": ordered,
                "restrict": restrict,
                "owners": [owner],
            }
            continue
        if (entry["size"], entry["digests"]) != (size, d):
            raise ProbeError(
                "digest-conflict",
                f"{name}: Manifest digests differ between "
                f"{entry['owners'][0]} and {owner}",
            )
        entry["uris"] = list(dict.fromkeys(entry["uris"] + ordered))
        entry["owners"].append(owner)
        for k, v in restrict.items():  # most restrictive wins
            entry["restrict"][k] = entry["restrict"][k] or v


def _pkgdir_path(bintree, cpv, fmt, meta):
    """Path native emerge allocates for a fetched remote binpkg in PKGDIR
    (bintree._allocate_filename{,_multi}), without creating placeholders.
    An existing file with the remote SIZE and _mtime_ is a previous mortis
    landing of this very instance and is reused (idempotent re-runs)."""
    from portage.versions import catsplit

    suffix = "xpak" if fmt == "xpak" else "gpkg.tar"
    if not bintree._multi_instance:
        ext = ".tbz2" if fmt == "xpak" else ".gpkg.tar"
        return os.path.join(bintree.pkgdir, cpv + ext)

    def free(path):
        try:
            st = os.stat(path)
        except FileNotFoundError:
            return True
        try:
            return st.st_size == int(meta["SIZE"]) and int(st.st_mtime) == int(
                meta["_mtime_"]
            )
        except (KeyError, ValueError):
            return False

    base = os.path.join(bintree.pkgdir, cpv.cp, catsplit(cpv)[1])
    if cpv.build_id and free(f"{base}-{cpv.build_id}.{suffix}"):
        return f"{base}-{cpv.build_id}.{suffix}"
    build_id = bintree._max_build_id(cpv) + 1
    while not free(f"{base}-{build_id}.{suffix}"):
        build_id += 1
    return f"{base}-{build_id}.{suffix}"


def _signature_policy(features, repo):
    """gpkg.__init__ precedence: request-signature > ignore-signature > repo."""
    if "binpkg-request-signature" in features:
        return "required"
    if "binpkg-ignore-signature" in features:
        return "ignore"
    if repo.verify_signature is True:
        return "required"
    if repo.verify_signature is False:
        return "ignore"
    return "if_present"


def _binpkg(pkg):
    from portage.binpkg import get_binpkg_format

    bintree = pkg.root_config.trees["bintree"]
    meta = bintree._remotepkgs[bintree.dbapi._instance_key(pkg.cpv)]
    rel = meta.get("PATH") or pkg.cpv + ".tbz2"
    fmt = get_binpkg_format(rel, remote=True)
    location = bintree.get_local_repo_location(pkg.cpv)
    if location:
        # binrepos.conf `location`: download_required() checks SIZE and
        # _mtime_ of <location>/<PATH>; no index update is involved.
        path = rel
        base_dir = location
    else:
        # Relative to PKGDIR: the caller registers it with `inject`.
        path = os.path.relpath(_pkgdir_path(bintree, pkg.cpv, fmt, meta), bintree.pkgdir)
        base_dir = None
    digests = bintree._get_digests(pkg)
    size = digests.pop("size", None)
    repo = meta["CPV"]._repoconfig
    entry = {
        "cpv": str(pkg.cpv),
        "build_id": pkg.cpv.build_id,
        "binhost": repo.name or repo.name_fallback,
        "uris": [meta["BASE_URI"].rstrip("/") + "/" + rel.lstrip("/")],
        "path": path,
        "size": size,
        "mtime": int(meta["_mtime_"]) if meta.get("_mtime_") else None,
        "digests": digests,
        "signature": _signature_policy(pkg.root_config.settings.features, repo),
    }
    if base_dir is not None:
        entry["base_dir"] = base_dir
    return entry


def _settings(cfg, warnings):
    settings = cfg.target_config.settings
    # fetch() treats /etc/portage/mirrors `local` entries and GENTOO_MIRRORS
    # separately: both are layout.conf-aware, but `local` is tried first and
    # never skipped by RESTRICT=mirror or RESTRICT=fetch. Filesystem mirrors
    # ("/path") are not transport URLs and are left to emerge.
    def urls(raw):
        out = []
        for m in raw:
            if "://" in m:
                out.append(m.rstrip("/"))
            else:
                warnings.append(f"ignoring filesystem mirror {m}")
        return list(dict.fromkeys(out))

    return {
        "distdir": settings["DISTDIR"],
        "pkgdir": settings["PKGDIR"],
        "local_mirrors": urls(_custom_mirrors(settings).get("local", ())),
        "mirrors": urls(settings.get("GENTOO_MIRRORS", "").split()),
        # gpkg.py verifies binpkg signatures against this GnuPG home.
        "gpg_dir": settings.get("BINPKG_GPG_VERIFY_GPG_HOME") or None,
        "ro_distdirs": [
            x for x in shlex.split(settings.get("PORTAGE_RO_DISTDIRS", "")) if x
        ],
    }


def _disable_color():
    """Disable Portage and Python stdlib (argparse) ANSI colorization so
    structured JSON errors never contain escape sequences on interactive TTYs."""
    from portage.output import nocolor

    # Under `python3 -I`, Python 3.14 `_colorize.can_colorize()` ignores
    # `PYTHON_COLORS` (`sys.flags.ignore_environment`), so pin `NO_COLOR=1`
    # and drop `FORCE_COLOR` as well.
    os.environ["PYTHON_COLORS"] = "0"
    os.environ["NO_COLOR"] = "1"
    os.environ.pop("FORCE_COLOR", None)
    nocolor()


def plan(args):
    from _emerge.Package import Package

    _disable_color()
    cfg = _load_config(args)
    tasks = _resolve(cfg)
    fetchall = "--fetch-all-uri" in cfg.opts
    files, binpkgs, skipped, warnings, mirror_cache = {}, [], [], [], {}
    for pkg in tasks:
        if not isinstance(pkg, Package) or pkg.operation != "merge":
            continue
        if pkg.type_name == "ebuild":
            _distfiles(pkg, fetchall, files, skipped, warnings, mirror_cache)
        elif pkg.type_name == "binary":
            if pkg.root_config.trees["bintree"].isremote(pkg.cpv):
                binpkgs.append(_binpkg(pkg))
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "settings": _settings(cfg, warnings),
        "distfiles": sorted(files.values(), key=lambda f: f["filename"]),
        "binpkgs": binpkgs,
    }
    for s in skipped:
        warnings.append(f"{s['cpv']}: {s['reason']}")
    for w in dict.fromkeys(warnings):
        sys.stderr.write(f"mortis-probe: warning: {w}\n")
    return manifest


def _already_indexed(bintree, pkgindex, path):
    rel = os.path.relpath(path, bintree.pkgdir)
    try:
        st = os.lstat(path)
    except OSError:
        return False
    for d in pkgindex.packages:
        if d.get("PATH") != rel:
            continue
        try:
            if int(d["SIZE"]) == st.st_size and int(d["_mtime_"]) == int(st.st_mtime):
                return True
        except (KeyError, ValueError):
            continue
    return False


def inject(entries, args=()):
    """Register binpkgs mortis landed in PKGDIR via bintree.inject(), which
    locks and rewrites $PKGDIR/Packages exactly like emerge's own fetch does
    (needed with FEATURES=pkgdir-index-trusted)."""
    from _emerge.actions import load_emerge_config

    _disable_color()
    if args:
        _, opts, _ = _parse_opts(args)
        _apply_root_opts(opts)
    bintree = load_emerge_config().target_config.trees["bintree"]
    bintree.populate()
    pkgindex = bintree._load_pkgindex()
    results = []
    for e in entries:
        if _already_indexed(bintree, pkgindex, e["path"]):
            results.append({"path": e["path"], "ok": True, "detail": ""})
            continue
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            res = bintree.inject(
                e["cpv"], current_pkg_path=e["path"], allocated_pkg_path=e["path"]
            )
        results.append({"path": e["path"], "ok": res is not None, "detail": out.getvalue()})
    return {"injected": results}


def _setup_io():
    """Reserve original OS fd 1 strictly for final JSON response; redirect fd 1 -> fd 2
    so child subprocesses spawned by Portage cannot corrupt JSON stdout."""
    sys.stdout.flush()
    out_fd = os.dup(1)
    os.dup2(2, 1)
    return os.fdopen(out_fd, "w", encoding="utf-8")


def main(argv):
    out = _setup_io()
    code = 0
    try:
        if argv[:1] == ["plan"]:
            result = plan(argv[1:])
        elif argv[:1] == ["inject"]:
            result = inject(json.load(sys.stdin), argv[1:])
        else:
            raise ProbeError("usage", "usage: probe.py plan|inject [args...]")
    except ProbeError as e:
        result, code = {"error": {"kind": e.kind, "message": e.message, "detail": e.detail}}, 2
    except BaseException as e:  # noqa: BLE001 - must always answer in JSON
        detail = traceback.format_exc()
        result, code = {"error": {"kind": "internal", "message": repr(e), "detail": detail}}, 2
    json.dump(result, out, sort_keys=True)
    out.write("\n")
    out.flush()
    out.close()
    return code


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
