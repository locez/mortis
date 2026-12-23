# mortis

A modern Gentoo Portage frontend in Rust:
- **`mortis resolve`** (Phase 2): sub-second pure-Rust `resolvo` SAT
  dependency resolver (`-pv`-style plan or `--json`) reading Portage config,
  profiles, `md5-cache` / `/var/cache/edb/dep`, and `/var/db/pkg` directly.
- **`mortis fetch`** (Phase 1): concurrent prefetcher for source distfiles
  *and* remote binhost `.gpkg.tar` packages (using either the Portage probe
  or `--native` pure-Rust resolution), so a following `emerge` finds
  everything already downloaded and verified.

All on-disk state stays 100 % Portage compatible. See [DESIGN.md](DESIGN.md)
for architecture, the wire contract, and the Phase 3 (exec/merge) roadmap.

## Usage

```sh
mortis resolve -uDN @world                      # fast pure-Rust -pv solve
mortis resolve --json --config-root /mnt @world # machine-readable ResolvePlan
mortis fetch --native -- -uDN @world            # 100% pure-Rust solve + fetch
mortis fetch @world                             # Portage probe + concurrent fetch
mortis fetch --dry-run --json foo/bar           # plan only, machine-readable report
mortis fetch --emit-plan @world > plan.json
mortis fetch --plan plan.json                   # execute a pre-computed FetchManifest
mortis fetch --config-root /mnt/target @system
```

## Build & check

```sh
cargo build --release --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python3 scripts/check-cooldown.py               # supply-chain cooldown gate
```

Requires Rust 1.99 (edition 2024). Runtime: `mortis resolve` and
`mortis fetch --native` are pure Rust; the optional `--solver=portage` probe
and `PKGDIR` binpkg injection use Portage + `python3`.

## Supply-chain cooldown

Every locked crate version must be at least 15 days old and not yanked.
Regenerate the lockfile with a publish-time cutoff, then verify:

```sh
RUSTC_BOOTSTRAP=1 cargo generate-lockfile -Zunstable-options \
    --publish-time 2026-12-08T00:00:00Z
python3 scripts/check-cooldown.py
```

## License

GPL-2.0-only.
