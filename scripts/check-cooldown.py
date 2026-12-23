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
import sys
import time
import tomllib
import urllib.error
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


def registry_packages(lock_path):
    with open(lock_path, "rb") as f:
        lock = tomllib.load(f)
    packages, foreign = [], []
    for pkg in lock.get("package", []):
        source = pkg.get("source")
        if source is None:
            continue  # workspace / path member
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
                self.cache = json.loads(cache_path.read_text())
            except (OSError, ValueError):
                self.cache = {}

    def lookup(self, name, version):
        key = f"{name}@{version}"
        hit = self.cache.get(key)
        if hit and self.now - parse_time(hit["checked_at"]) < self.max_age:
            return hit
        request = urllib.request.Request(
            API.format(name=name, version=version),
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
        if self.cache_path:
            self.cache_path.write_text(json.dumps(self.cache, indent=1, sort_keys=True) + "\n")


def main():
    root = Path(__file__).resolve().parent.parent
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--lock", type=Path, default=root / "Cargo.lock")
    ap.add_argument("--days", type=int, default=15, help="minimum age (default 15)")
    ap.add_argument("--now", help="reference time, ISO-8601 (default: current UTC)")
    ap.add_argument("--cache", type=Path, default=root / ".cooldown-cache.json")
    ap.add_argument("--no-cache", action="store_true", help="neither read nor write the cache")
    ap.add_argument("--max-cache-age", type=float, default=24.0, help="hours (default 24)")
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

    client = Client(None if args.no_cache else args.cache, args.max_cache_age, now)
    violations, checked = [], []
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
                violations.append({**row, "reason": f"published {age}d ago (< {args.days}d)"})
    except (urllib.error.URLError, OSError, KeyError, ValueError) as e:
        print(f"check-cooldown: crates.io query failed: {e}", file=sys.stderr)
        return 2
    finally:
        client.save()

    violations += [{"name": f, "reason": "non-crates.io source (unvetted)"} for f in foreign]
    if args.json:
        json.dump({"cutoff": cutoff.isoformat(), "checked": checked, "violations": violations},
                  sys.stdout, indent=1)
        print()
    else:
        newest = max(checked, key=lambda r: r["published"], default=None)
        for v in violations:
            print(f"VIOLATION {v['name']} {v.get('version', '')}: {v['reason']}")
        print(f"checked {len(checked)} crates.io packages; cutoff {cutoff:%Y-%m-%dT%H:%M:%SZ}; "
              f"newest {newest['name']} {newest['version']} @ {newest['published'][:10]}"
              if newest else "no registry packages")
        print("FAIL" if violations else "OK")
    return 1 if violations else 0


if __name__ == "__main__":
    sys.exit(main())
