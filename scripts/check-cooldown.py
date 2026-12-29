#!/usr/bin/env python3
"""Supply-chain cooldown gate for Cargo.lock (Python 3.11+ stdlib only).

Every crates.io package in Cargo.lock (direct and transitive) must have been
published at least --days days ago and must not be yanked. Publish times and
yank state come from https://crates.io/api/v1/crates/<name>/<version>,
queried at most ~1 request/second. Answers are cached in a local JSON file
(gitignored) and re-queried once older than --max-cache-age hours, so yanks
are still noticed.

Exit status: 0 = all clean, 1 = violations, 2 = usage/network/parse error.
"""

import argparse
import datetime as dt
import json
import os
import sys
import tempfile
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

API = "https://crates.io/api/v1/crates/{name}/{version}"
USER_AGENT = "mortis-check-cooldown/1 (https://github.com/locez/mortis)"
CRATES_IO = (
    "registry+https://github.com/rust-lang/crates.io-index",
    "sparse+https://index.crates.io/",
)


def parse_time(text):
    return dt.datetime.fromisoformat(text.replace("Z", "+00:00"))


def workspace_member_names(manifest_path):
    """Return the set of `[package].name` values declared by root/workspace members."""
    manifest_path = Path(manifest_path)
    root_dir = manifest_path.parent
    with open(manifest_path, "rb") as f:
        manifest = tomllib.load(f)

    names = set()
    root_pkg = manifest.get("package")
    if isinstance(root_pkg, dict) and root_pkg.get("name"):
        names.add(root_pkg["name"])

    ws = manifest.get("workspace")
    if not isinstance(ws, dict):
        return names

    excluded = set()
    for pat in ws.get("exclude", []):
        matches = list(root_dir.glob(pat)) or ([root_dir / pat] if (root_dir / pat).exists() else [])
        for m in matches:
            excluded.add(m.resolve())

    for pat in ws.get("members", []):
        matches = list(root_dir.glob(pat)) or ([root_dir / pat] if (root_dir / pat).exists() else [])
        for m in matches:
            resolved = m.resolve()
            if resolved in excluded:
                continue
            member_toml = resolved / "Cargo.toml"
            if not member_toml.is_file():
                continue
            with open(member_toml, "rb") as mf:
                member_data = tomllib.load(mf)
            pkg = member_data.get("package")
            if isinstance(pkg, dict) and pkg.get("name"):
                names.add(pkg["name"])
    return names


def registry_packages(lock_path, manifest_path=None):
    lock_path = Path(lock_path)
    manifest = Path(manifest_path) if manifest_path is not None else (lock_path.parent / "Cargo.toml")
    member_names = workspace_member_names(manifest)
    with open(lock_path, "rb") as f:
        lock = tomllib.load(f)
    packages, foreign = [], []
    for pkg in lock.get("package", []):
        source = pkg.get("source")
        if source is None:
            if pkg["name"] in member_names:
                continue  # verified workspace member
            foreign.append(f"{pkg['name']} {pkg['version']} (path dependency outside workspace)")
            continue
        if source in CRATES_IO:
            packages.append((pkg["name"], pkg["version"]))
        else:
            foreign.append(f"{pkg['name']} {pkg['version']} ({source})")
    return sorted(set(packages)), foreign


class Client:
    def __init__(self, cache_path, max_age_hours, now):
        self.cache_path = cache_path
        self.max_age = dt.timedelta(hours=max_age_hours)
        self.now = now
        self.last_request = 0.0
        self.cache = {}
        if cache_path and cache_path.exists():
            try:
                loaded = json.loads(cache_path.read_text())
                if isinstance(loaded, dict):
                    self.cache = loaded
            except (OSError, ValueError):
                self.cache = {}

    def lookup(self, name, version):
        key = f"{name}@{version}"
        hit = self.cache.get(key)
        if hit and self.now - parse_time(hit["checked_at"]) < self.max_age:
            return hit
        request = urllib.request.Request(
            API.format(
                name=urllib.parse.quote(name, safe=""),
                version=urllib.parse.quote(version, safe=""),
            ),
            headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        )
        for attempt in range(4):
            delay = 1.0 - (time.monotonic() - self.last_request)
            if delay > 0:
                time.sleep(delay)
            self.last_request = time.monotonic()
            try:
                with urllib.request.urlopen(request, timeout=30) as response:
                    data = json.load(response)["version"]
                break
            except urllib.error.HTTPError as e:
                if e.code not in (429, 500, 502, 503, 504) or attempt == 3:
                    raise
                time.sleep(2.0 * (attempt + 1))
            except (urllib.error.URLError, TimeoutError, OSError):
                if attempt == 3:
                    raise
                time.sleep(2.0 * (attempt + 1))
        entry = {
            "created_at": data["created_at"],
            "yanked": bool(data["yanked"]),
            "checked_at": self.now.isoformat(),
        }
        self.cache[key] = entry
        return entry

    def save(self):
        if not self.cache_path:
            return
        payload = json.dumps(self.cache, indent=1, sort_keys=True) + "\n"
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{self.cache_path.name}.",
            suffix=".tmp",
            dir=str(self.cache_path.parent),
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp_name, self.cache_path)
        except BaseException:
            try:
                os.unlink(tmp_name)
            except OSError:
                pass
            raise


def load_allowlist(allow_path):
    """Load exact `(name, version) -> reason` security-fix exemptions from TOML."""
    if allow_path is None or not allow_path.exists():
        return {}
    with open(allow_path, "rb") as f:
        data = tomllib.load(f)
    allowed_top = {"allow"}
    unknown_top = set(data) - allowed_top
    if unknown_top:
        raise ValueError(f"unknown top-level key(s) in {allow_path}: {sorted(unknown_top)}")
    entries = data.get("allow", [])
    if not isinstance(entries, list):
        raise ValueError(f"{allow_path}: 'allow' must be an array of tables")
    out = {}
    for idx, item in enumerate(entries):
        if not isinstance(item, dict):
            raise ValueError(f"{allow_path}: allow[{idx}] must be a table")
        unknown = set(item) - {"name", "version", "reason"}
        if unknown:
            raise ValueError(f"{allow_path}: allow[{idx}] has unknown key(s): {sorted(unknown)}")
        name = item.get("name")
        version = item.get("version")
        reason = item.get("reason")
        if not all(isinstance(v, str) and v.strip() for v in (name, version, reason)):
            raise ValueError(
                f"{allow_path}: allow[{idx}] requires non-empty string name, version, and reason"
            )
        out[(name.strip(), version.strip())] = reason.strip()
    return out


def main():
    root = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--lock", type=Path, default=root / "Cargo.lock")
    ap.add_argument("--days", type=int, default=15, help="minimum age (default 15)")
    ap.add_argument("--now", help="reference time, ISO-8601 (default: current UTC)")
    ap.add_argument("--cache", type=Path, default=root / ".cooldown-cache.json")
    ap.add_argument("--no-cache", action="store_true", help="neither read nor write the cache")
    ap.add_argument("--max-cache-age", type=float, default=24.0, help="hours (default 24)")
    ap.add_argument(
        "--allow-file",
        type=Path,
        default=root / ".cargo" / "cooldown-allow.toml",
        help="TOML file of exact (name, version, reason) security-fix exemptions",
    )
    ap.add_argument("--json", action="store_true", help="machine-readable report on stdout")
    args = ap.parse_args()

    now = parse_time(args.now) if args.now else dt.datetime.now(dt.timezone.utc)
    if now.tzinfo is None:
        now = now.replace(tzinfo=dt.timezone.utc)
    cutoff = now - dt.timedelta(days=args.days)
    try:
        packages, foreign = registry_packages(args.lock)
    except (OSError, tomllib.TOMLDecodeError) as e:
        print(f"check-cooldown: cannot read {args.lock}: {e}", file=sys.stderr)
        return 2
    try:
        allowlist = load_allowlist(args.allow_file)
    except (OSError, tomllib.TOMLDecodeError, ValueError) as e:
        print(f"check-cooldown: invalid allowlist {args.allow_file}: {e}", file=sys.stderr)
        return 2

    client = Client(None if args.no_cache else args.cache, args.max_cache_age, now)
    violations, exempted, checked = [], [], []
    used_allows = set()
    try:
        for name, version in packages:
            info = client.lookup(name, version)
            published = parse_time(info["created_at"])
            row = {"name": name, "version": version, "published": info["created_at"],
                   "yanked": info["yanked"]}
            checked.append(row)
            if info["yanked"]:
                violations.append({**row, "reason": "yanked"})
            elif published > cutoff:
                age = (now - published).days
                allow_reason = allowlist.get((name, version))
                if allow_reason is not None:
                    used_allows.add((name, version))
                    exempted.append({
                        **row,
                        "age_days": age,
                        "reason": allow_reason,
                    })
                else:
                    violations.append({**row, "reason": f"published {age}d ago (< {args.days}d)"})
    except (urllib.error.URLError, OSError, KeyError, ValueError) as e:
        print(f"check-cooldown: crates.io query failed: {e}", file=sys.stderr)
        return 2
    finally:
        client.save()

    violations += [{"name": f, "reason": "non-crates.io source (unvetted)"} for f in foreign]
    stale_allows = sorted(set(allowlist) - used_allows)
    if args.json:
        json.dump(
            {
                "cutoff": cutoff.isoformat(),
                "checked": checked,
                "exempted": exempted,
                "stale_allowlist": [f"{n}@{v}" for n, v in stale_allows],
                "violations": violations,
            },
            sys.stdout,
            indent=1,
        )
        print()
    else:
        newest = max(checked, key=lambda r: r["published"], default=None)
        for ex in exempted:
            print(
                f"EXEMPT {ex['name']} {ex['version']}: published {ex['age_days']}d ago "
                f"(< {args.days}d) — {ex['reason']}"
            )
        for n, v in stale_allows:
            print(f"NOTE stale/expired allowlist entry {n} {v} (safe to remove)")
        for v in violations:
            print(f"VIOLATION {v['name']} {v.get('version', '')}: {v['reason']}")
        print(f"checked {len(checked)} crates.io packages; cutoff {cutoff:%Y-%m-%dT%H:%M:%SZ}; "
              f"newest {newest['name']} {newest['version']} @ {newest['published'][:10]}"
              if newest else "no registry packages")
        print("FAIL" if violations else "OK")
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
