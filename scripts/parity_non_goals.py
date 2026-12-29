#!/usr/bin/env python3
"""Proof-based, fail-closed Portage non-goal classification for SAT differential parity.

Verifies `docs/COMPATIBILITY.md §5` intentional boundaries without ever silently
dropping unexplained `only_emerge` differences.
"""

import os
import re
import shlex
from dataclasses import dataclass
from pathlib import Path

NON_GOAL_DOC_REF = "docs/COMPATIBILITY.md §5"
RULE_REBUILT_BINARIES_OLDER_SLOT_NS = "rebuilt-binaries-older-slot-ns"
RULE_EMPTYTREE_REDUNDANT_OLDER_SLOT_ANYOF = "emptytree-redundant-older-slot-anyof"

_LEADING_VER_OP_RE = re.compile(r"^(<=|>=|<|>|=|~)?(.*)$")
_ALL_DEP_KEYS = ("DEPEND", "RDEPEND", "BDEPEND", "PDEPEND", "IDEPEND")
_RUNTIME_DEP_KEYS = ("RDEPEND", "PDEPEND", "IDEPEND")
_LEGACY_BARE_SETS = frozenset({"world", "system"})
_BUILTIN_SETS = frozenset({"world", "selected", "selected-packages", "selected-sets", "system", "profile"})

_EMERGE_REQUIRED_VALUE_OPTS = frozenset({
    "--accept-properties", "--accept-restrict", "--autounmask-backtrack", "--autounmask-license",
    "--autounmask-use", "--backtrack", "--buildpkg-exclude", "--color", "--complete-graph-if-new-use",
    "--complete-graph-if-new-ver", "--config-root", "--dynamic-deps", "--exclude", "--getbinpkg-exclude",
    "--getbinpkg-include", "--ignore-built-slot-operator-deps", "--ignore-soname-deps",
    "--implicit-system-deps", "--jobs-tmpdir-require-free-gb", "--merge-wait-scope",
    "--misspell-suggestions", "--pkg-format", "--prefix", "--quickpkg-direct", "--quickpkg-direct-root",
    "--rebuild-exclude", "--rebuild-ignore", "--rebuilt-binaries-timestamp", "--regex-search-auto",
    "--reinstall", "--reinstall-atoms", "--root", "--search-index", "--search-similarity",
    "--sync-submodule", "--sysroot", "--useoldpkg-atoms", "--usepkg-exclude", "--usepkg-include",
    "--with-bdeps", "--with-bdeps-auto",
})
_EMERGE_OPTIONAL_YN_OPTS = frozenset({
    "--alert", "--ask", "--autounmask", "--autounmask-continue", "--autounmask-keep-keywords",
    "--autounmask-keep-masks", "--autounmask-only", "--autounmask-unrestricted-atoms",
    "--autounmask-write", "--binpkg-changed-deps", "--binpkg-respect-use",
    "--binpkg-respect-user-patches", "--buildpkg", "--changed-deps", "--changed-deps-report",
    "--changed-slot", "--complete-graph", "--depclean-lib-check", "--deselect", "--fail-clean",
    "--fuzzy-search", "--getbinpkg", "--getbinpkgonly", "--ignore-world", "--keep-going",
    "--onlydeps-with-ideps", "--onlydeps-with-rdeps", "--package-moves", "--quiet", "--quiet-build",
    "--quiet-fail", "--read-news", "--rebuild-if-new-rev", "--rebuild-if-new-slot",
    "--rebuild-if-new-ver", "--rebuild-if-unbuilt", "--rebuilt-binaries", "--select", "--selective",
    "--use-ebuild-visibility", "--usepkg", "--usepkg-exclude-live", "--usepkgonly", "--verbose",
    "--verbose-missing-ebuilds", "--verbose-slot-rebuilds", "--with-test-deps",
})


def cpv_to_cpn(cpv: str) -> str | None:
    """Extract `category/pn` from a PMS CPV using Portage's `catpkgsplit`."""
    try:
        from portage.versions import catpkgsplit

        parts = catpkgsplit(cpv)
        return f"{parts[0]}/{parts[1]}" if parts else None
    except ImportError:
        m = re.match(
            r"^([A-Za-z0-9+_.-]+/[A-Za-z0-9+_][A-Za-z0-9+_.-]*)-\d+(?:\.\d+)*[a-z]?(?:_(?:alpha|beta|pre|rc|p)\d*)*(?:-r\d+)?$",
            cpv,
        )
        return m.group(1) if m else None


def base_slot(slot: str) -> str:
    return (slot.partition("/")[0] if slot else "") or "0"


def canonical_slot(slot: str, subslot: str | None = None) -> str:
    """Canonicalize `(slot, subslot)` to `slot` when `subslot == slot` else `slot/subslot`."""
    if subslot is None and "/" in slot:
        base, _, sub = slot.partition("/")
    else:
        base, sub = slot, (subslot or "")
    base = base or "0"
    return f"{base}/{sub}" if (sub and sub != base) else base


@dataclass(frozen=True)
class EmergeCli:
    emptytree: bool
    update: bool
    deep: bool | int | None
    usepkg: bool
    usepkgonly: bool
    rebuilt_binaries_enabled: bool
    dynamic_deps: bool
    binpkg_changed_deps: bool
    bdeps_for_built: bool
    root: str | None
    config_root: str | None
    prefix: str | None
    targets: tuple[str, ...]


def parse_emerge_cli(emerge_cmd: list[str], emerge_env: dict | None = None) -> EmergeCli:
    """Parse emerge CLI flags/targets matching modern Portage option semantics."""
    argv = list(emerge_cmd[1:]) if emerge_cmd and os.path.basename(emerge_cmd[0]) == "emerge" else list(emerge_cmd)
    pre_dd = argv[: argv.index("--")] if "--" in argv else argv
    if "--ignore-default-opts" not in pre_dd and emerge_env and emerge_env.get("EMERGE_DEFAULT_OPTS"):
        try:
            argv = [*shlex.split(emerge_env["EMERGE_DEFAULT_OPTS"]), *argv]
        except ValueError:
            pass

    opts: dict[str, object] = {}
    targets: list[str] = []
    short_bool = {"e": "--emptytree", "u": "--update", "D": "--deep", "K": "--usepkgonly",
                  "G": "--getbinpkgonly", "k": "--usepkg", "g": "--getbinpkg", "O": "--nodeps"}
    i = 0
    while i < len(argv):
        tok = argv[i]
        if tok == "--":
            targets.extend(argv[i + 1 :])
            break
        if tok.startswith("--"):
            opt, eq, val = tok.partition("=")
            if opt in _EMERGE_REQUIRED_VALUE_OPTS:
                if not eq and i + 1 < len(argv):
                    i += 1
                    val = argv[i]
                opts[opt] = val
            elif opt in _EMERGE_OPTIONAL_YN_OPTS:
                if eq:
                    v = val
                elif i + 1 < len(argv) and argv[i + 1] in ("y", "n", "True"):
                    i += 1
                    v = argv[i]
                else:
                    v = "y"
                opts[opt] = True if v in ("y", "True") else (False if v == "n" else None)
            elif opt == "--deep":
                if eq:
                    raw_d = val
                elif i + 1 < len(argv) and (argv[i + 1] == "True" or argv[i + 1].isdigit()):
                    i += 1
                    raw_d = argv[i]
                else:
                    raw_d = "True"
                opts["--deep"] = True if raw_d in ("True", "y") else (int(raw_d) if raw_d.isdigit() else None)
            elif opt in ("--jobs", "--load-average"):
                if not eq and i + 1 < len(argv) and (
                    argv[i + 1].replace(".", "", 1).isdigit() or argv[i + 1] in ("y", "n", "True")
                ):
                    i += 1
            elif opt == "--root-deps":
                if not eq and i + 1 < len(argv) and argv[i + 1] in ("rdeps", "True"):
                    i += 1
            elif opt in ("--emptytree", "--update", "--update-if-installed", "--nodeps"):
                opts["--update" if opt == "--update-if-installed" else opt] = True
        elif tok.startswith("-") and len(tok) > 1:
            cluster = tok[1:]
            for idx, ch in enumerate(cluster):
                if ch in short_bool:
                    opts[short_bool[ch]] = True
                elif ch in ("j", "l"):
                    rest = cluster[idx + 1 :]
                    if rest and rest.replace(".", "", 1).isdigit():
                        break
                    if not rest and i + 1 < len(argv) and argv[i + 1].replace(".", "", 1).isdigit():
                        i += 1
        else:
            targets.append(tok)
        i += 1

    # Match _emerge/actions.py & _emerge/create_depgraph_params.py implications.
    getbinpkgonly = opts.get("--getbinpkgonly") is True
    usepkgonly = getbinpkgonly or (opts.get("--usepkgonly") is True)
    usepkg = usepkgonly or (opts.get("--getbinpkg") is True) or (opts.get("--usepkg") is True)
    nodeps = opts.get("--nodeps") is True
    eff_deep = None if nodeps else opts.get("--deep")
    update = opts.get("--update") is True
    rb = opts.get("--rebuilt-binaries")
    rebuilt_binaries_enabled = (rb is True) or (rb is not False and usepkgonly and eff_deep is True and update)
    with_bdeps = opts.get("--with-bdeps")
    bcd = opts.get("--binpkg-changed-deps")
    return EmergeCli(
        emptytree=opts.get("--emptytree") is True,
        update=update,
        deep=eff_deep,
        usepkg=usepkg,
        usepkgonly=usepkgonly,
        rebuilt_binaries_enabled=rebuilt_binaries_enabled,
        dynamic_deps=(opts.get("--dynamic-deps") != "n") and (not nodeps),
        binpkg_changed_deps=(bcd is not False) if bcd is not None else (not usepkgonly),
        bdeps_for_built=(with_bdeps == "y") or (with_bdeps is None and opts.get("--with-bdeps-auto") != "n" and not usepkg),
        root=opts.get("--root"),
        config_root=opts.get("--config-root"),
        prefix=opts.get("--prefix"),
        targets=tuple(targets),
    )


@dataclass(frozen=True)
class _PkgRecord:
    cpv: str
    cpn: str
    cat: str
    pn: str
    slot: str
    base_slot: str
    repo: str | None
    enabled: frozenset[str]
    disabled: frozenset[str]
    use_known: bool
    pkg_str: object
    kind: str = "ebuild"
    eapi: str = "8"
    deps: dict[str, str] | None = None


def _make_pkg_record(
    cpv: str,
    *,
    slot: str,
    repo: str | None,
    enabled: frozenset[str] | set[str] | None,
    disabled: frozenset[str] | set[str] | None,
    implicit_use: frozenset[str],
    use_known: bool,
    kind: str = "ebuild",
    eapi: str = "8",
    deps: dict[str, str] | None = None,
) -> _PkgRecord | None:
    from portage.versions import _pkg_str, catpkgsplit

    parts = catpkgsplit(cpv)
    if not parts:
        return None
    cat, pn = parts[0], parts[1]
    cpn = f"{cat}/{pn}"
    c_slot = canonical_slot(slot or "0")
    dis = frozenset(disabled or ())
    en = frozenset(enabled or ()) | (implicit_use - dis)
    meta = {"SLOT": c_slot, "EAPI": eapi or "8"}
    if repo:
        meta["repository"] = repo
    pstr = _pkg_str(cpv, metadata=meta)
    return _PkgRecord(
        cpv=cpv,
        cpn=cpn,
        cat=cat,
        pn=pn,
        slot=c_slot,
        base_slot=base_slot(c_slot),
        repo=repo or None,
        enabled=en,
        disabled=dis,
        use_known=use_known,
        pkg_str=pstr,
        kind=kind,
        eapi=eapi or "8",
        deps=deps,
    )


def _cpv_vercmp(cpv_a: str, cpv_b: str) -> int:
    from portage.versions import catpkgsplit, vercmp

    pa, pb = catpkgsplit(cpv_a), catpkgsplit(cpv_b)
    if not pa or not pb:
        raise ValueError(f"invalid CPV for vercmp: {cpv_a!r} vs {cpv_b!r}")
    res = vercmp(f"{pa[2]}-{pa[3]}", f"{pb[2]}-{pb[3]}")
    if res is None:
        raise ValueError(f"incomparable CPVs: {cpv_a!r} vs {cpv_b!r}")
    return int(res)


def _active_dep_keys(kind: str, cli: EmergeCli) -> tuple[str, ...]:
    """Return active *DEPEND keys per Portage depgraph.py:4209-4262."""
    if kind == "ebuild":
        return _ALL_DEP_KEYS
    return _ALL_DEP_KEYS if cli.bdeps_for_built else _RUNTIME_DEP_KEYS


def _atom_version_slot_match(atom, pkg: _PkgRecord, *, ignore_missing_repo: bool = False) -> bool:
    from portage.dep import match_from_list

    if atom.cp != pkg.cpn:
        return False
    check_atom = atom.without_use
    if ignore_missing_repo and pkg.repo is None and check_atom.repo is not None:
        check_atom = check_atom.without_repo
    return bool(match_from_list(check_atom, [pkg.pkg_str]))


def _atom_satisfied_by(atom, prov: _PkgRecord) -> bool:
    """Strict, fail-closed check that `prov` satisfies non-blocker `atom` (incl. USE)."""
    if atom.blocker:
        return False
    if not _atom_version_slot_match(atom, prov, ignore_missing_repo=False):
        return False
    if atom.use is not None:
        if not prov.use_known:
            return False
        prov_iuse = prov.enabled | prov.disabled
        for flag in atom.use.enabled:
            if flag in prov.enabled:
                continue
            if flag in atom.use.missing_enabled and flag not in prov_iuse:
                continue
            return False
        for flag in atom.use.disabled:
            if flag in prov.disabled:
                continue
            if flag in atom.use.missing_disabled and flag not in prov_iuse:
                continue
            return False
    return True


def _atom_matches_cand(atom, cand: _PkgRecord, *, conservative: bool) -> bool:
    """Check if non-blocker `atom` matches `cand` (conservative for hard deps, strict for any-of proof)."""
    if atom.blocker:
        return False
    if not _atom_version_slot_match(atom, cand, ignore_missing_repo=conservative):
        return False
    if atom.use is None:
        return True
    if not conservative:
        return _atom_satisfied_by(atom, cand)
    if not cand.use_known:
        return True
    for flag in atom.use.enabled:
        if flag in cand.disabled:
            return False
    for flag in atom.use.disabled:
        if flag in cand.enabled:
            return False
    return True


def _target_set_name(raw: str) -> str | None:
    """Normalize `@set` and bare legacy `world`/`system` CLI targets to a set name."""
    tok = raw.strip()
    if tok.startswith("@"):
        return tok[1:]
    if tok in _LEGACY_BARE_SETS:
        return tok
    return None


def _cli_targets_match_pkg(targets: tuple[str, ...], cand: _PkgRecord) -> bool:
    """Return True if any explicit non-set CLI target matches `cand` (fail-closed)."""
    from portage.dep import Atom, InvalidAtom, match_from_list

    pn_pat = re.compile(rf"(?:^|[/=<>~]){re.escape(cand.pn)}(?:$|[-:\[])")
    for raw in targets:
        tok = raw.strip()
        if not tok or tok.startswith("-") or _target_set_name(tok) is not None:
            continue
        norm = tok
        if "/" not in tok:
            op_m = _LEADING_VER_OP_RE.match(tok)
            op = (op_m.group(1) or "") if op_m else ""
            rest = op_m.group(2) if op_m else tok
            norm = f"{op}{cand.cat}/{rest}"
        try:
            atom = Atom(norm, allow_repo=True, allow_wildcard=True)
        except InvalidAtom:
            if cand.cpn in tok or pn_pat.search(tok):
                return True
            continue
        check_atom = atom.without_use
        if cand.repo is None and check_atom.repo is not None:
            check_atom = check_atom.without_repo
        if match_from_list(check_atom, [cand.pkg_str]):
            return True
    return False


def _cli_set_targets_require_cand(
    targets: tuple[str, ...],
    *,
    cand: _PkgRecord,
    providers: list[_PkgRecord],
    set_lookup,
) -> bool:
    """Return True if any targeted set requires `cand` (unsatisfied by `providers`) or is unknown (fail-closed)."""
    from portage.dep import Atom, InvalidAtom

    for raw in targets:
        set_name = _target_set_name(raw)
        if set_name is None:
            continue
        if not set_name:
            return True
        atoms = set_lookup(set_name)
        if atoms is None:
            return True
        for raw_atom in atoms:
            a_tok = str(raw_atom).strip()
            if not a_tok or a_tok.startswith("#"):
                continue
            if a_tok.startswith("@"):
                return True
            try:
                atom = Atom(a_tok, allow_repo=True, allow_wildcard=True)
            except InvalidAtom:
                return True
            if atom.blocker:
                continue
            if _atom_matches_cand(atom, cand, conservative=True) and not _eval_node_satisfied(atom, providers):
                return True
    return False


def _eval_node_satisfied(node, providers: list[_PkgRecord], *, parent_cpv: str | None = None) -> bool:
    """Evaluate whether a `use_reduce` AST node is completely satisfied by `providers`."""
    from portage.dep import Atom

    if isinstance(node, Atom):
        if node.blocker:
            # Blocker is satisfied iff no other provider matches the blocked atom.
            return not any(
                (p.cpv != parent_cpv) and _atom_version_slot_match(node, p, ignore_missing_repo=True)
                for p in providers
            )
        return any(_atom_satisfied_by(node, p) for p in providers)
    if isinstance(node, list):
        i = 0
        while i < len(node):
            if node[i] == "||" and i + 1 < len(node) and isinstance(node[i + 1], list):
                if not any(_eval_node_satisfied(b, providers, parent_cpv=parent_cpv) for b in node[i + 1]):
                    return False
                i += 2
            else:
                if not _eval_node_satisfied(node[i], providers, parent_cpv=parent_cpv):
                    return False
                i += 1
        return True
    return False


def _ast_mentions_cand(node, cand: _PkgRecord, *, conservative: bool) -> bool:
    from portage.dep import Atom

    if isinstance(node, Atom):
        return _atom_matches_cand(node, cand, conservative=conservative)
    if isinstance(node, list):
        return any(_ast_mentions_cand(item, cand, conservative=conservative) for item in node if item != "||")
    return False


def _satisfied_branch_uses_any(
    node,
    providers: list[_PkgRecord],
    target_pkgs: list[_PkgRecord],
    *,
    parent_cpv: str | None = None,
) -> bool:
    """Return True if a satisfied AST branch uses at least one package in `target_pkgs`."""
    from portage.dep import Atom

    if isinstance(node, Atom):
        return (not node.blocker) and any(_atom_satisfied_by(node, p) for p in target_pkgs)
    if isinstance(node, list):
        i = 0
        while i < len(node):
            if node[i] == "||" and i + 1 < len(node) and isinstance(node[i + 1], list):
                if any(
                    _eval_node_satisfied(b, providers, parent_cpv=parent_cpv)
                    and _satisfied_branch_uses_any(b, providers, target_pkgs, parent_cpv=parent_cpv)
                    for b in node[i + 1]
                ):
                    return True
                i += 2
            else:
                if _satisfied_branch_uses_any(node[i], providers, target_pkgs, parent_cpv=parent_cpv):
                    return True
                i += 1
    return False


def _parse_dep_ast(raw_dep: str, *, uselist: frozenset[str], eapi: str):
    """Parse a PMS `*DEPEND` string with `use_reduce`; returns `None` on parse error (fail-closed)."""
    if not raw_dep or not raw_dep.strip():
        return []
    from portage.dep import Atom, InvalidDependString, use_reduce

    def _ctor(s, **kw):
        return Atom(s, allow_repo=True, **kw)

    try:
        return use_reduce(raw_dep, uselist=uselist, eapi=eapi or "8", token_class=_ctor)
    except InvalidDependString:
        return None


def _check_dep_ast_against_cand(
    nodes,
    *,
    cand: _PkgRecord,
    providers: list[_PkgRecord],
    parent_cpv: str,
    from_common: bool = False,
    other_slot_pkgs: list[_PkgRecord] | None = None,
) -> tuple[bool, bool, bool]:
    """Verify no top-level mandatory dep or `||` group referencing `cand` is unsatisfied.

    Returns `(ok, seen_anyof_ref, seen_same_cpn_sibling)`.
    """
    from portage.dep import Atom

    seen_anyof = False
    seen_sibling = False
    i = 0
    while i < len(nodes):
        if nodes[i] == "||" and i + 1 < len(nodes) and isinstance(nodes[i + 1], list):
            branches = nodes[i + 1]
            # Conservative check for unsatisfied `||` groups; strict check for positive any-of credit.
            mentions_loose = _ast_mentions_cand(branches, cand, conservative=True)
            mentions_strict = _ast_mentions_cand(branches, cand, conservative=False)
            if mentions_loose or mentions_strict:
                sat_branches = [
                    b for b in branches if _eval_node_satisfied(b, providers, parent_cpv=parent_cpv)
                ]
                if not sat_branches:
                    return False, False, False
                if from_common and mentions_strict:
                    seen_anyof = True
                    if other_slot_pkgs and any(
                        _satisfied_branch_uses_any(b, providers, other_slot_pkgs, parent_cpv=parent_cpv)
                        for b in sat_branches
                    ):
                        seen_sibling = True
            i += 2
        elif isinstance(nodes[i], list):
            ok, sub_anyof, sub_sib = _check_dep_ast_against_cand(
                nodes[i],
                cand=cand,
                providers=providers,
                parent_cpv=parent_cpv,
                from_common=from_common,
                other_slot_pkgs=other_slot_pkgs,
            )
            if not ok:
                return False, False, False
            seen_anyof = seen_anyof or sub_anyof
            seen_sibling = seen_sibling or sub_sib
            i += 1
        elif isinstance(nodes[i], Atom):
            if _atom_matches_cand(nodes[i], cand, conservative=True):
                if not _eval_node_satisfied(nodes[i], providers, parent_cpv=parent_cpv):
                    return False, False, False
            i += 1
        else:
            return False, False, False
    return True, seen_anyof, seen_sibling


def _check_pkg_deps(
    meta: dict[str, str],
    *,
    rec: _PkgRecord,
    cli: EmergeCli,
    cand: _PkgRecord,
    providers: list[_PkgRecord],
    from_common: bool = False,
    other_slot_pkgs: list[_PkgRecord] | None = None,
) -> tuple[bool, bool, bool]:
    """Check every active `*DEPEND` key of `rec` against `cand` and `providers`."""
    eapi = meta.get("EAPI") or rec.eapi
    seen_anyof = False
    seen_sibling = False
    for key in _active_dep_keys(rec.kind, cli):
        raw = meta.get(key, "")
        if not raw or cand.cpn not in raw:
            continue
        if not rec.use_known:
            return False, False, False
        ast = _parse_dep_ast(raw, uselist=rec.enabled, eapi=eapi)
        if ast is None:
            return False, False, False
        ok, sub_anyof, sub_sib = _check_dep_ast_against_cand(
            ast,
            cand=cand,
            providers=providers,
            parent_cpv=rec.cpv,
            from_common=from_common,
            other_slot_pkgs=other_slot_pkgs,
        )
        if not ok:
            return False, False, False
        seen_anyof = seen_anyof or sub_anyof
        seen_sibling = seen_sibling or sub_sib
    return True, seen_anyof, seen_sibling


def _match_rebuilt_binaries_older_slot_ns(
    cand: _PkgRecord,
    ea: dict,
    *,
    cli: EmergeCli,
    e_records: dict[str, _PkgRecord],
    m_records: dict[str, _PkgRecord],
    e_build_ids: dict[str, str | None],
    vdb_records: list[_PkgRecord],
    kept_vdb: list[_PkgRecord],
    dep_lookup,
    set_lookup,
) -> bool:
    """Rule 1 (`rebuilt-binaries-older-slot-ns`): proof-based check for cross-slot older `[binary NS]`."""
    flags = ea.get("flags", "")
    if not cli.rebuilt_binaries_enabled or ea.get("kind") != "binary":
        return False
    if "NS" not in flags or any(ch in flags for ch in ("R", "U", "D")):
        return False
    if any(v.cpn == cand.cpn and v.base_slot == cand.base_slot for v in vdb_records):
        return False
    providers = [*m_records.values(), *kept_vdb]
    try:
        if not any(
            v.cpn == cand.cpn and v.base_slot != cand.base_slot and _cpv_vercmp(v.cpv, cand.cpv) > 0
            for v in vdb_records
        ):
            return False
        if not any(
            p.cpn == cand.cpn and p.base_slot != cand.base_slot and _cpv_vercmp(p.cpv, cand.cpv) > 0
            for p in providers
        ):
            return False
    except ValueError:
        return False
    if _cli_targets_match_pkg(cli.targets, cand) or _cli_set_targets_require_cand(
        cli.targets, cand=cand, providers=providers, set_lookup=set_lookup
    ):
        return False
    for cpv in sorted((set(e_records) | set(m_records)) - {cand.cpv}):
        rec = m_records.get(cpv) or e_records[cpv]
        meta = dep_lookup(cpv, rec.kind, rec.repo, build_id=e_build_ids.get(cpv))
        if meta is None or not _check_pkg_deps(meta, rec=rec, cli=cli, cand=cand, providers=providers)[0]:
            return False
    for vrec in kept_vdb:
        meta = dep_lookup(vrec.cpv, "ebuild", vrec.repo, build_id=None) if cli.dynamic_deps else None
        if meta is None:
            meta = vrec.deps if vrec.deps is not None else {}
        if not _check_pkg_deps(meta, rec=vrec, cli=cli, cand=cand, providers=providers)[0]:
            return False
    return True


def _match_emptytree_redundant_older_slot_anyof(
    cand: _PkgRecord,
    ea: dict,
    *,
    cli: EmergeCli,
    e_records: dict[str, _PkgRecord],
    m_records: dict[str, _PkgRecord],
    e_build_ids: dict[str, str | None],
    dep_lookup,
    set_lookup,
) -> bool:
    """Rule 2 (`emptytree-redundant-older-slot-anyof`): proof-based check for redundant `-e` (no `-u`) `||` rebuild."""
    flags = ea.get("flags", "")
    if not cli.emptytree or cli.update or "R" not in flags or any(ch in flags for ch in ("N", "S", "U", "D")):
        return False
    common_cpvs = sorted(set(e_records) & set(m_records))
    other_slot_pkgs = [
        m_records[c]
        for c in common_cpvs
        if m_records[c].cpn == cand.cpn and m_records[c].base_slot != cand.base_slot
    ]
    providers = list(m_records.values())
    if (
        not other_slot_pkgs
        or _cli_targets_match_pkg(cli.targets, cand)
        or _cli_set_targets_require_cand(cli.targets, cand=cand, providers=providers, set_lookup=set_lookup)
    ):
        return False
    common_set = set(common_cpvs)
    seen_anyof = False
    seen_sibling = False
    for cpv in sorted((set(e_records) | set(m_records)) - {cand.cpv}):
        rec = m_records.get(cpv) or e_records[cpv]
        meta = dep_lookup(cpv, rec.kind, rec.repo, build_id=e_build_ids.get(cpv))
        if meta is None:
            return False
        ok, sub_anyof, sub_sib = _check_pkg_deps(
            meta,
            rec=rec,
            cli=cli,
            cand=cand,
            providers=providers,
            from_common=cpv in common_set,
            other_slot_pkgs=other_slot_pkgs,
        )
        if not ok:
            return False
        seen_anyof = seen_anyof or sub_anyof
        seen_sibling = seen_sibling or sub_sib
    return seen_anyof and seen_sibling


def classify_sat_non_goals(
    only_e: list[str],
    e_map: dict,
    m_map: dict,
    emerge_cmd: list[str],
    *,
    emerge_env: dict | None = None,
    vdb_entries=None,
    dep_lookup=None,
    set_lookup=None,
    implicit_use: frozenset[str] | set[str] | None = None,
) -> tuple[list[str], dict[str, list[str]]]:
    """Classify `only_e` entries against documented `docs/COMPATIBILITY.md §5` non-goals.

    Pure & injectable: when `vdb_entries` / `dep_lookup` are passed, never touches host `/var/db/pkg`.
    Returns `(remaining_only_e, waived_by_rule)`.
    """
    if not only_e:
        return [], {}
    try:
        import portage.dep  # noqa: F401
        import portage.versions  # noqa: F401
    except ImportError:
        return list(only_e), {}

    cli = parse_emerge_cli(emerge_cmd, emerge_env)
    injected_mode = vdb_entries is not None or dep_lookup is not None
    live_ctx = None
    if dep_lookup is None or vdb_entries is None or implicit_use is None or (set_lookup is None and not injected_mode):
        live_ctx = _LiveNonGoalContext(cli, emerge_env or {})

    imp_use = frozenset(implicit_use) if implicit_use is not None else live_ctx.implicit_use()
    effective_dep_lookup = dep_lookup if dep_lookup is not None else live_ctx.dep_lookup
    if set_lookup is not None:
        effective_set_lookup = set_lookup
    elif injected_mode:
        effective_set_lookup = lambda name: () if name in _BUILTIN_SETS else None
    else:
        effective_set_lookup = live_ctx.set_lookup

    # Normalize callable signature: allow unit-test `dep_lookup(cpv, kind, repo)` OR `(..., build_id=...)`.
    def _lookup(cpv: str, kind: str, repo: str | None, *, build_id: str | None = None):
        try:
            return effective_dep_lookup(cpv, kind, repo, build_id=build_id)
        except TypeError:
            return effective_dep_lookup(cpv, kind, repo)

    def _build_records(action_map: dict) -> tuple[dict[str, _PkgRecord], set[str]]:
        recs: dict[str, _PkgRecord] = {}
        uninstalled: set[str] = set()
        for cpv, act in action_map.items():
            if act.get("kind") == "uninstall":
                uninstalled.add(cpv)
                continue
            rec = _make_pkg_record(
                cpv,
                slot=act.get("slot", "0"),
                repo=act.get("repo"),
                enabled=act.get("enabled"),
                disabled=act.get("disabled"),
                implicit_use=imp_use,
                use_known=("enabled" in act and "disabled" in act),
                kind=act.get("kind", "ebuild"),
            )
            if rec is not None:
                recs[cpv] = rec
        return recs, uninstalled

    e_records, _ = _build_records(e_map)
    e_build_ids = {cpv: e_map[cpv].get("build_id") for cpv in e_records}
    m_records, uninstalled_m = _build_records(m_map)
    replaced_slots = {(r.cpn, r.base_slot) for r in m_records.values()}

    vdb_records_cache: list[_PkgRecord] | None = None
    kept_vdb_cache: list[_PkgRecord] | None = None

    def _get_vdb() -> tuple[list[_PkgRecord], list[_PkgRecord]]:
        nonlocal vdb_records_cache, kept_vdb_cache
        if vdb_records_cache is not None and kept_vdb_cache is not None:
            return vdb_records_cache, kept_vdb_cache
        raw_vdb = vdb_entries if vdb_entries is not None else live_ctx.load_vdb()
        recs: list[_PkgRecord] = []
        for entry in raw_vdb:
            en = entry.get("enabled")
            dis = entry.get("disabled")
            use_known = entry.get("use_known", (en is not None or dis is not None))
            rec = _make_pkg_record(
                entry["cpv"],
                slot=entry.get("slot", "0"),
                repo=entry.get("repo"),
                enabled=en,
                disabled=dis,
                implicit_use=imp_use if use_known else frozenset(),
                use_known=use_known,
                kind="vdb",
                eapi=entry.get("eapi", "8"),
                deps=entry.get("deps"),
            )
            if rec is not None:
                recs.append(rec)
        kept = [
            v
            for v in recs
            if v.cpv not in uninstalled_m and (v.cpn, v.base_slot) not in replaced_slots
        ]
        vdb_records_cache, kept_vdb_cache = recs, kept
        return recs, kept

    remaining: list[str] = []
    waived_by_rule: dict[str, list[str]] = {}
    for cand_cpv in only_e:
        ea = e_map.get(cand_cpv)
        cand = e_records.get(cand_cpv)
        if ea is None or cand is None:
            remaining.append(cand_cpv)
            continue
        matched_rule: str | None = None
        if cli.rebuilt_binaries_enabled and ea.get("kind") == "binary" and "NS" in ea.get("flags", ""):
            vdb_recs, kept_vdb = _get_vdb()
            if _match_rebuilt_binaries_older_slot_ns(
                cand,
                ea,
                cli=cli,
                e_records=e_records,
                m_records=m_records,
                e_build_ids=e_build_ids,
                vdb_records=vdb_recs,
                kept_vdb=kept_vdb,
                dep_lookup=_lookup,
                set_lookup=effective_set_lookup,
            ):
                matched_rule = RULE_REBUILT_BINARIES_OLDER_SLOT_NS
        if matched_rule is None and cli.emptytree and not cli.update and "R" in ea.get("flags", ""):
            if _match_emptytree_redundant_older_slot_anyof(
                cand,
                ea,
                cli=cli,
                e_records=e_records,
                m_records=m_records,
                e_build_ids=e_build_ids,
                dep_lookup=_lookup,
                set_lookup=effective_set_lookup,
            ):
                matched_rule = RULE_EMPTYTREE_REDUNDANT_OLDER_SLOT_ANYOF
        if matched_rule is not None:
            waived_by_rule.setdefault(matched_rule, []).append(cand_cpv)
        else:
            remaining.append(cand_cpv)
    return remaining, waived_by_rule


def _parse_kv_file(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in path.read_text(errors="replace").splitlines():
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k] = v
    return out


def _unwrap_clearsigned_text(text: str) -> str:
    norm = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = norm.splitlines()
    start = 0
    while start < len(lines) and not lines[start].strip():
        start += 1
    if start >= len(lines) or lines[start].strip() != "-----BEGIN PGP SIGNED MESSAGE-----":
        return norm
    idx = start + 1
    while idx < len(lines) and lines[idx].strip():
        idx += 1
    if idx < len(lines):
        idx += 1
    body: list[str] = []
    for line in lines[idx:]:
        if line.strip() == "-----BEGIN PGP SIGNATURE-----":
            break
        if line.startswith("- "):
            line = line[2:]
        body.append(line)
    return "\n".join(body)


def _iter_conf_files(path: Path) -> list[Path]:
    if not path.exists():
        return []
    resolved = path.resolve()
    if resolved.is_file():
        return [resolved]
    if resolved.is_dir():
        return sorted(p for p in resolved.rglob("*") if p.is_file())
    return []


def _parse_repo_locations_text(text: str, locs: dict[str, Path]) -> None:
    cur = None
    for raw in text.splitlines():
        line = raw.strip()
        if line.startswith("[") and line.endswith("]"):
            cur = line[1:-1].strip()
        elif cur and "=" in line and not line.startswith("#"):
            k, v = (x.strip() for x in line.split("=", 1))
            if k == "location":
                locs[cur] = Path(v)


def _read_set_lines(path: Path) -> list[str]:
    if not path.is_file():
        return []
    return [ln.strip() for ln in path.read_text(errors="replace").splitlines() if ln.strip() and not ln.strip().startswith("#")]


class _LiveNonGoalContext:
    """Lazy target-root VDB / repo / binhost / set metadata loader for `compare_sat_case`."""

    def __init__(self, cli: EmergeCli, emerge_env: dict):
        self._cli = cli
        self._env = emerge_env
        root_raw = cli.root or emerge_env.get("ROOT") or "/"
        ep_raw = cli.prefix or emerge_env.get("PORTAGE_OVERRIDE_EPREFIX") or emerge_env.get("EPREFIX") or ""
        ep_clean = ep_raw.strip("/")
        self._eprefix = f"/{ep_clean}" if ep_clean else ""
        self._eroot = Path(root_raw) / ep_clean if ep_clean else Path(root_raw)
        if cli.config_root:
            self._config_root = Path(cli.config_root)
        elif emerge_env.get("PORTAGE_CONFIGROOT"):
            self._config_root = Path(emerge_env["PORTAGE_CONFIGROOT"])
        elif ep_clean:
            self._config_root = Path("/") / ep_clean
        else:
            self._config_root = Path("/")
        self._repo_locs: dict[str, Path] | None = None
        self._bin_index: dict[str, list[dict[str, str]]] | None = None
        self._ebuild_cache: dict[tuple[str, str | None], dict[str, str] | None] = {}
        self._implicit_cache: frozenset[str] | None = None
        self._cfg_loaded = False
        self._cfg_cache = None
        self._set_cache: dict[str, tuple[str, ...] | None] = {}

    def _portage_cfg(self):
        if self._cfg_loaded:
            return self._cfg_cache
        self._cfg_loaded = True
        try:
            import portage

            kwargs = {"config_root": str(self._config_root), "target_root": str(self._eroot)}
            if self._eprefix:
                kwargs["eprefix"] = self._eprefix
            if self._env:
                kwargs["env"] = dict(self._env)
            self._cfg_cache = portage.config(**kwargs)
        except Exception:
            self._cfg_cache = None
        return self._cfg_cache

    def implicit_use(self) -> frozenset[str]:
        if self._implicit_cache is not None:
            return self._implicit_cache
        cfg = self._portage_cfg()
        flags: set[str] = set()
        if cfg is not None:
            use = set(cfg["USE"].split())
            imp = set(cfg.get("IUSE_IMPLICIT", "").split())
            if cfg.get("ARCH"):
                imp.add(cfg["ARCH"])
            for var in cfg.get("USE_EXPAND_IMPLICIT", "").split():
                pfx = f"{var.lower()}_"
                imp.update(f for f in use if f.startswith(pfx))
            flags = use & imp
        self._implicit_cache = frozenset(flags)
        return self._implicit_cache

    def _expand_set(self, name: str, visiting: frozenset[str]) -> tuple[str, ...] | None:
        if name in self._set_cache:
            return self._set_cache[name]
        if name in visiting:
            return None
        next_vis = visiting | {name}
        res: tuple[str, ...] | None = None
        if name == "selected-packages":
            res = tuple(_read_set_lines(self._eroot / "var/lib/portage/world"))
        elif name == "selected-sets":
            atoms: list[str] = []
            for raw in _read_set_lines(self._eroot / "var/lib/portage/world_sets"):
                sub = self._expand_set(raw.lstrip("@"), next_vis)
                if sub is None:
                    return None
                atoms.extend(sub)
            res = tuple(atoms)
        elif name == "selected":
            p_atoms = self._expand_set("selected-packages", next_vis)
            s_atoms = self._expand_set("selected-sets", next_vis)
            res = (*p_atoms, *s_atoms) if (p_atoms is not None and s_atoms is not None) else None
        elif name == "system":
            cfg = self._portage_cfg()
            res = tuple(s[1:] for p in cfg.packages if (s := str(p)).startswith("*")) if cfg is not None else None
        elif name == "profile":
            cfg = self._portage_cfg()
            res = tuple(s for p in cfg.packages if not (s := str(p)).startswith("*")) if cfg is not None else None
        elif name == "world":
            parts = [self._expand_set(sub, next_vis) for sub in ("selected", "system", "profile")]
            res = tuple(a for part in parts if part is not None for a in part) if all(p is not None for p in parts) else None
        else:
            sets_dir = self._config_root / "etc/portage/sets"
            if sets_dir.is_dir():
                sets_root = sets_dir.resolve()
                cand_path = (sets_root / name).resolve()
                if cand_path.is_relative_to(sets_root) and cand_path.is_file():
                    atoms = []
                    for raw in _read_set_lines(cand_path):
                        if raw.startswith("@"):
                            sub = self._expand_set(raw[1:], next_vis)
                            if sub is None:
                                return None
                            atoms.extend(sub)
                        else:
                            atoms.append(raw)
                    res = tuple(atoms)
        self._set_cache[name] = res
        return res

    def set_lookup(self, name: str) -> tuple[str, ...] | None:
        return self._expand_set(name, frozenset())

    def _get_repo_locs(self) -> dict[str, Path]:
        if self._repo_locs is not None:
            return self._repo_locs
        locs: dict[str, Path] = {}
        env_repos = self._env.get("PORTAGE_REPOSITORIES")
        if env_repos:
            _parse_repo_locations_text(env_repos, locs)
        else:
            for f in _iter_conf_files(self._config_root / "etc/portage/repos.conf"):
                _parse_repo_locations_text(f.read_text(errors="replace"), locs)
            if "gentoo" not in locs and self._config_root == Path("/") and Path("/var/db/repos/gentoo").is_dir():
                locs["gentoo"] = Path("/var/db/repos/gentoo")
        self._repo_locs = locs
        return locs

    def _get_bin_index(self) -> dict[str, list[dict[str, str]]]:
        if self._bin_index is not None:
            return self._bin_index
        pkg_files: list[Path] = []
        # 1. Local PKGDIR (env or make.conf).
        pkgdir = self._env.get("PKGDIR")
        if not pkgdir:
            for mc in _iter_conf_files(self._config_root / "etc/portage/make.conf"):
                for line in mc.read_text(errors="replace").splitlines():
                    m = re.match(r'^\s*PKGDIR\s*=\s*(["\']?)(.+?)\1(?:\s+#.*)?\s*$', line)
                    if m:
                        pkgdir = m.group(2).strip()
        if pkgdir and (p := Path(pkgdir) / "Packages").is_file():
            pkg_files.append(p)
        # 2. binrepos.conf locations.
        for f in _iter_conf_files(self._config_root / "etc/portage/binrepos.conf"):
            for raw in f.read_text(errors="replace").splitlines():
                line = raw.strip()
                if "=" in line and not line.startswith("#"):
                    k, v = (x.strip() for x in line.split("=", 1))
                    if k == "location" and (p := Path(v) / "Packages").is_file():
                        pkg_files.append(p)
        # 3. Cached binhost indexes under <eroot>/var/cache/edb/binhost.
        bh_cache = self._eroot / "var/cache/edb/binhost"
        if bh_cache.is_dir():
            for p in sorted(bh_cache.rglob("Packages")):
                if p.is_file():
                    pkg_files.append(p)

        by_cpv: dict[str, list[dict[str, str]]] = {}
        seen: set[Path] = set()
        for pf in pkg_files:
            rp = pf.resolve()
            if rp in seen:
                continue
            seen.add(rp)
            body = _unwrap_clearsigned_text(rp.read_text(errors="replace"))
            for blk in re.split(r"\n[ \t]*\n+", body.strip()):
                stanza = {
                    k.strip(): v.strip()
                    for line in blk.splitlines()
                    if ":" in line
                    for k, v in [line.split(":", 1)]
                }
                if "CPV" in stanza:
                    by_cpv.setdefault(stanza["CPV"], []).append(stanza)
        self._bin_index = by_cpv
        return by_cpv

    def _lookup_ebuild(self, cpv: str, repo: str | None) -> dict[str, str] | None:
        key = (cpv, repo)
        if key in self._ebuild_cache:
            return self._ebuild_cache[key]
        cat, _, pf = cpv.partition("/")
        locs = self._get_repo_locs()
        if repo:
            if repo not in locs:
                self._ebuild_cache[key] = None
                return None
            cand_locs = [locs[repo]]
        else:
            cand_locs = list(locs.values())
        meta = None
        for loc in cand_locs:
            for p in (
                loc / "metadata/md5-cache" / cat / pf,
                self._eroot / "var/cache/edb/dep" / str(loc).lstrip("/") / cat / pf,
            ):
                if p.is_file():
                    meta = _parse_kv_file(p)
                    break
            if meta is not None:
                break
        self._ebuild_cache[key] = meta
        return meta

    def _lookup_binary(self, cpv: str, repo: str | None, build_id: str | None) -> dict[str, str] | None:
        stanzas = self._get_bin_index().get(cpv)
        if not stanzas:
            return None
        if build_id is not None:
            for st in stanzas:
                if st.get("BUILD_ID") == build_id and (not repo or st.get("REPO") in (None, repo)):
                    return st
            for st in stanzas:
                if st.get("BUILD_ID") == build_id:
                    return st
        if repo:
            for st in stanzas:
                if st.get("REPO") == repo:
                    return st
        return stanzas[0]

    def dep_lookup(
        self, cpv: str, kind: str, repo: str | None, *, build_id: str | None = None
    ) -> dict[str, str] | None:
        if kind == "binary":
            if self._cli.binpkg_changed_deps:
                return self._lookup_ebuild(cpv, repo) or self._lookup_binary(cpv, repo, build_id)
            return self._lookup_binary(cpv, repo, build_id) or self._lookup_ebuild(cpv, repo)
        return self._lookup_ebuild(cpv, repo)

    def load_vdb(self) -> list[dict]:
        vdb_dir = self._eroot / "var/db/pkg"
        if not vdb_dir.is_dir():
            return []
        entries: list[dict] = []
        for cat_dir in vdb_dir.iterdir():
            if not cat_dir.is_dir() or cat_dir.name.startswith("."):
                continue
            for pkg_dir in cat_dir.iterdir():
                name = pkg_dir.name
                if not pkg_dir.is_dir() or name.startswith(".") or "-MERGING-" in name:
                    continue
                cpv = f"{cat_dir.name}/{name}"
                meta_f = pkg_dir / "metadata"
                kv: dict[str, str] | None = None
                if meta_f.is_file():
                    txt = meta_f.read_text(errors="replace")
                    if txt.startswith("#format=1\n"):
                        kv = {}
                        dir_mtime = None
                        for line in txt.splitlines()[1:]:
                            if line.startswith("#dir_mtime="):
                                dir_mtime = line.partition("=")[2].strip()
                            elif "=" in line and not line.startswith("#"):
                                k, v = line.split("=", 1)
                                kv[k] = v
                        try:
                            if dir_mtime is not None and int(dir_mtime) != pkg_dir.stat().st_mtime_ns:
                                kv = None
                        except (OSError, ValueError):
                            kv = None
                if kv is None:
                    kv = {}
                    for fname in (
                        "SLOT", "EAPI", "USE", "IUSE", "IUSE_EFFECTIVE", "repository", *_ALL_DEP_KEYS
                    ):
                        f = pkg_dir / fname
                        if f.is_file():
                            kv[fname] = f.read_text(errors="replace").strip()
                elif (ie_f := pkg_dir / "IUSE_EFFECTIVE").is_file():
                    kv["IUSE_EFFECTIVE"] = ie_f.read_text(errors="replace").strip()
                enabled = frozenset(kv.get("USE", "").split())
                iuse_src = kv.get("IUSE_EFFECTIVE") or kv.get("IUSE") or ""
                iuse = {t.lstrip("+-") for t in iuse_src.split() if t.lstrip("+-")}
                disabled = frozenset(iuse - enabled)
                deps = {k: kv.get(k, "") for k in _ALL_DEP_KEYS if kv.get(k)}
                if kv.get("EAPI"):
                    deps["EAPI"] = kv["EAPI"]
                entries.append({
                    "cpv": cpv,
                    "slot": kv.get("SLOT", "0"),
                    "repo": kv.get("repository") or None,
                    "enabled": enabled,
                    "disabled": disabled,
                    "use_known": True,
                    "eapi": kv.get("EAPI", "8"),
                    "deps": deps,
                })
        return entries
