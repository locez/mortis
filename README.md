# mortis

A modern Gentoo Portage frontend in Rust. Phase 1 ships **`mortis fetch`**:
a concurrent prefetcher for source distfiles *and* remote binhost
`.gpkg.tar` packages, so a following `emerge` finds everything already
downloaded and verified. All on-disk state stays 100 % Portage compatible.

See [DESIGN.md](DESIGN.md) for architecture, the wire contract and the
roadmap (`mortis resolve`, exec/merge).

## Usage

```sh
mortis fetch @world                    # probe Portage, fetch everything needed
mortis fetch --dry-run --json foo/bar  # plan only, machine-readable report
mortis fetch --emit-plan @world > plan.json
mortis fetch --plan plan.json          # execute a pre-computed FetchManifest
mortis fetch --config-root /mnt/target @system
```

## Build & check

```sh
cargo build --release --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
python3 scripts/check-cooldown.py      # supply-chain cooldown gate
```

Requires Rust 1.99 (edition 2024). Runtime: Portage (for the probe) and
`python3`.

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
