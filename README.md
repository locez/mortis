# mortis

A fast, modern Gentoo Portage frontend in Rust — **100% compatible with native `emerge`**.

`mortis` pairs a pure-Rust SAT dependency resolver, concurrent async prefetcher, and pipelined execution scheduler with Portage's own `ebuild(1)` build phases and serialized merge layer. Every on-disk format (`/var/db/pkg`, `DISTDIR`, `PKGDIR`, `.gpkg.tar`, lockfiles, `/var/log/emerge.log`) stays strictly Portage-compatible so `emerge` can inspect, resume, or take over at any time.

## Highlights

- **Sub-second pure-Rust SAT resolution (`mortis resolve`)**: Powered by `resolvo` (CDCL) with parallel `std::thread::scope` loading of `metadata/md5-cache`, `/var/cache/edb/dep` overlay caches, and Portage 3.0.83 `#format=1` VDB metadata. Enforces Portage `USE_ORDER`, `IUSE_EFFECTIVE`, multi-slot coexistence, sub-slot `:=` rebuild cascades, asymmetric `|| ( )` groups, and soft/hard blockers.
- **Readable Portage-grade diagnostics**: Grouped `USE_EXPAND` display (enabled flags A–Z first, `USE_EXPAND_HIDDEN` tucked away), `[ebuild U ~/#/*]` keyword/unmask badges, bold `@world`/`@system` highlighting, skipped-update dependency explanations, and sub-slot rebuild cause summaries.
- **High-throughput concurrent prefetcher (`mortis fetch`)**: Async HTTP/1.1 + `rustls` (`ring`) engine handling both source distfiles (`layout.conf` `flat`/`filename-hash`/`content-hash`, `Range` resume, safe ≥ 16 MiB strong-ETag chunking, per-host AIMD backoff) and remote `.gpkg.tar` binpkgs with pure-Rust OpenPGP (`pgp`) verification directly against `/etc/portage/gnupg` `pubring.kbx`.
- **Hybrid dual-track pipelined execution (`mortis weave` / `mortis upgrade`)**: Overlaps per-package fetching, 4-gate OOM-proof parallel `ebuild clean..install` source builds (Linux PSI + predictive RAM/`tmpfs`/`MEGA` gating + bounded `NINJAOPTS`/`CARGO_BUILD_JOBS` + pure-Rust Linux FIFO jobserver), `merge-wait` drain barriers with non-barrier merge bypass, process-group abort cleanup, and strictly serialized merges.
- **Ergonomic CLI & observability**: Automatically inherits `EMERGE_DEFAULT_OPTS` from `make.conf` / environment (opt out with `--ignore-default-opts`), supports emerge muscle-memory invocations (`mortis -pvuDN @world`), renders a zero-flicker DEC 2026 vertical-tree live TTY dashboard, writes `qlop`-compatible `/var/log/emerge.log`, and exposes `--config-root`, `--root`, `--repo-override`, `--json`, and `--ndjson` for automation.

## Benchmarks

Measured read-only on live Gentoo systems (Portage 3.0.83, Rust 1.99 `--release` binary):

| Workload | Native `emerge` | `mortis` | Speedup | Parity |
| --- | ---: | ---: | ---: | --- |
| `@world` resolve (`-uDN @world`, 1,373 VDB / 33,754 repo pkgs) | 20.75 s | **0.59 s** | **35x** | 34/34 exact match |
| Prefetch dry-run (`-uDN @world`, 64 distfiles) | 21.98 s | **0.61 s** | **36x** | 64/64 verified |
| Headless GPKG VPS resolve (`-uDNG @world`, 217 pkgs, warm) | 23.10 s | **3.89 s** | **~6x** | GPKG USE-matched |

## Quickstart

```sh
# Familiar emerge muscle-memory preview (read-only)
mortis -pvuDN @world

# Upgrade @world (shorthand for `mortis weave -uDN @world`; inherits EMERGE_DEFAULT_OPTS)
sudo mortis upgrade
mortis upgrade -p                           # dry-run preview
sudo mortis upgrade -G                      # remote binpkgs only

# Explicit weave / resolve / fetch commands
sudo mortis weave -auDN @world              # ask, then pipelined fetch + parallel build + merge
sudo mortis weave -auDNG @world             # remote GPKG binpkg wave
mortis resolve -uDN @world                  # pure-Rust -pv dependency plan
mortis resolve --json -uDN @world           # machine-readable ResolvePlan JSON
mortis fetch -uDN @world                    # native pure-Rust resolve + concurrent prefetch
mortis fetch --dry-run -uDN @world          # preview fetch plan without downloading
```

### Automation & Root Overrides

```sh
# Alternate roots and local repository overrides (repeatable)
mortis resolve --config-root /mnt/target --root /mnt/target @system
mortis resolve --repo-override myoverlay=/srv/repos/myoverlay dev-libs/foo

# Ignore EMERGE_DEFAULT_OPTS from make.conf / environment
mortis upgrade --ignore-default-opts -p

# Scripted FetchManifest pipelines and legacy Portage probe fallback
mortis fetch --emit-plan -uDN @world > plan.json
mortis fetch --plan plan.json
mortis fetch --solver=portage -uDN @world
```

### Commands & Exit Codes

| Command | Purpose |
| --- | --- |
| `mortis upgrade [OPTS] [targets...]` | Shorthand for `weave -uDN` (defaults to `@world`) |
| `mortis weave [OPTS] <targets...>` | Native resolve + pipelined fetch, parallel build, and serialized merge |
| `mortis resolve [OPTS] <targets...>` | Read-only pure-Rust `-pv` / `--json` dependency solver |
| `mortis fetch [OPTS] <targets...>` | Concurrent distfile & `.gpkg.tar` prefetcher (defaults to `--solver=native`) |
| `mortis completions <fish\|zsh\|bash>` | Generate dynamic shell completion scripts (`@sets`, flags, live `cat/pkg`) |
| `mortis -<flags> <targets...>` | Top-level emerge shorthand dispatching directly to `weave` |

Exit status: `0` success, `1` error or UNSAT conflict, `2` CLI usage error, `3` manual fetch required (`RESTRICT=fetch`), `4` digest or OpenPGP verification failure.

### Shell Completions

Dynamic completions (`< 5 ms`, completing flags, `@sets`, and live `category/package` atoms across configured repositories and overlays):

```sh
# Fish
mortis completions fish > ~/.config/fish/completions/mortis.fish
# Zsh
mortis completions zsh > "${fpath[1]}/_mortis"
# Bash
mortis completions bash > ~/.local/share/bash-completion/completions/mortis
```

## Architecture

### Workspace Crate DAG & Cordis Primitives

Dependencies flow strictly downward (`L0 -> L1 -> L2 -> L3 -> L4`) with zero sibling imports. Shared Cordis primitives in `mortis-kernel` provide typed keyed effects (`EffectPlan`), LIFO rollback (`Journal`), and typed capability wiring (`Capabilities` + `Fiber` + `weave`), while provider/consumer seams (`PlanSource`, `Resolver`, `Transport`, `EventSink`, `SignatureVerifier`, `BuildRunner`, `MergeProvider`, `ExecEventSink`) decouple every boundary.

```mermaid
flowchart TD
    cli["mortis-cli (L4 bin: upgrade / weave / resolve / fetch)"]
    exec["mortis-exec (L3: Pipelined Scheduler + Admission + FIFO Jobserver)"]
    fetch["mortis-fetch (L2: Async HTTP/TLS Prefetcher)"]
    solver["mortis-solver (L2: resolvo SAT + 5-Class DAG + NativePlanSource)"]
    store["mortis-store (L1: Config, Profiles, md5-cache, VDB, USE, Manifest, GPKG/rpgp)"]
    kernel["mortis-kernel (L0: EffectPlan, Journal, Capabilities + weave)"]
    pms["mortis-pms (L0: PMS EAPI 0-8 Grammar & Version Ordering)"]
    plan["mortis-plan (L0: Wire Contract v1 + PlanSource & Resolver Seams)"]

    cli --> exec
    cli --> fetch
    cli --> solver
    cli --> store
    cli --> plan
    cli --> kernel

    exec --> fetch
    exec --> solver
    exec --> store
    exec --> plan
    exec --> pms
    exec --> kernel

    fetch --> store
    fetch --> plan
    fetch --> kernel

    solver --> store
    solver --> plan
    solver --> pms
    solver --> kernel

    store --> pms
    store --> plan
```

### Hybrid Dual-Track Execution Pipeline

Source builds and binary packages stream concurrently through decoupled fetch, admission, build, barrier, and serialized merge stages. `mortis` delegates only `ebuild clean..install` (never `ebuild merge`/`qmerge`) so merges stay strictly serialized behind `MergeProvider`, leaving `/var/db/pkg` and `/var/log/emerge.log` 100% Portage-compatible.

```mermaid
flowchart LR
    resolve["Resolve (resolvo SAT + 5-Class DAG)"]
    fetch["Async Fetch (distfiles + .gpkg.tar + rpgp)"]
    admit["4-Gate Admission (PSI / RAM / tmpfs / FIFO Jobserver)"]
    modeA["Mode A: Source (ebuild clean..install)"]
    modeB["Mode B: Binpkg (verified .gpkg.tar)"]
    barrier["merge-wait Drain Barrier & Non-Barrier Bypass"]
    merge["Serialized MergeProvider (dblink / unmerge / finalize_wave)"]
    state["Portage VDB + /var/log/emerge.log (qlop)"]

    resolve --> fetch
    fetch --> admit
    admit --> modeA
    fetch --> modeB
    modeA --> barrier
    modeB --> barrier
    barrier --> merge
    merge --> state
```

For full design details, Cordis mappings, PMS/SAT invariants, Portage compatibility contracts, and the native merge roadmap, see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Building & Testing

Requires Rust 1.99+ (edition 2024). Runtime: `mortis resolve` and `mortis fetch` (native) are pure Rust; `mortis weave` / `mortis upgrade` delegate source build phases to Portage's `ebuild` and serialized merges to Portage's Python `dblink` API.

```sh
cargo build --release --locked
cargo fmt --all --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
```

## License

Dual-licensed under either of:

- [Apache License, Version 2.0](LICENSE-APACHE)
- [MIT License](LICENSE-MIT)

at your option.
