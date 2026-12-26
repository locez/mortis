# mortis

A fast, modern Gentoo Portage frontend in Rust — **100% compatible with Portage's on-disk state and formats**, with cleaner defaults and modern UX.

`mortis` pairs a pure-Rust SAT resolver, concurrent prefetcher, parallel scheduler, and native package merge engine with Portage's `ebuild(1)` build phases and on-disk formats, so `emerge` can always inspect, resume, or take over. See [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) for compatibility guarantees and deliberate differences from `emerge`.

## Features

- **Fast SAT resolver**: Pure-Rust `resolvo` dependency resolution with Portage-style `-pv` output, diff-only default USE flags, copy-pasteable `/etc/portage` conflict hints, safe bounded `--autounmask-write`, and `--json`
- **Parallel repository sync**: `mortis sync` and `mortis upgrade --sync` synchronize configured `repos.conf` repositories concurrently (`git`, `rsync`, and `emaint` fallback) with OpenPGP/MetaManifest verification, `sync-user` support, live progress dashboard, and `/etc/portage/repo.postsync.d/*` execution
- **Instant package queries**: Fast VDB-only `mortis why`, ranked `mortis search` (`-s`/`-S`), and instant `mortis show` package cards
- **Concurrent prefetcher**: Async downloads for source distfiles and `.gpkg.tar` binpkgs with live vertical-tree progress/ETA, resume, and pure-Rust OpenPGP verification
- **Hybrid parallel executor & native merger**: Overlaps fetching, resource-gated `ebuild` builds with live build-phase & admission telemetry, pure-Rust serialized merges (`CONFIG_PROTECT`, `preserved-libs`, merged-usr VDB; `--merge=portage` fallback), and a unified End-of-Run Summary
- **Lifecycle hooks & drop-in Portage compatibility**: Native `/var/db/pkg`, `DISTDIR`/`PKGDIR`, `EMERGE_DEFAULT_OPTS`, `NO_COLOR`/`--color`, `OSC 9;4` progress, `/var/log/emerge.log` (`qlop`), and an external JSON lifecycle hook & `config-writer` protocol ([docs/HOOKS.md](docs/HOOKS.md))

## Benchmarks

Measured on live Gentoo systems (Portage 3.0.83, Rust 1.99 `--release`):
- **Desktop**: AMD Ryzen 9 9950X3D (16C/32T)
- **VPS**: 4 vCPU Intel Xeon E5-2690 v2 @ 3.00 GHz

| Host | Workload | `emerge` / Portage | `mortis` | Speedup |
| --- | --- | ---: | ---: | ---: |
| Desktop | `@world` resolve (`-uDN`, 1,373 installed) | 20.75 s | **0.59 s** | **35x** |
| Desktop | Prefetch dry-run (`-uDN @world`, 64 distfiles) | 21.98 s | **0.61 s** | **36x** |
| Desktop | 43 zero-hook GPKG merges (`--root`) | 17.12 s | **2.13 s** | **8.1x** |
| Desktop | 72-pkg GPKG wave + 11 unmerges (`--root`) | 34.55 s | **10.96 s** | **3.2x** |
| VPS | Binpkg `@world` resolve (`-uDNG`, 217 pkgs, warm) | 23.10 s | **3.89 s** | **~6x** |
| VPS | 19-pkg real-root GPKG wave (`--root`) | 61.38 s | **7.39 s** | **8.3x** |

## Usage

```sh
mortis -pvuDN @world          # emerge-style preview (-v full USE; default diff-only)
sudo mortis sync              # sync configured repositories in parallel ([repos...])
sudo mortis upgrade --sync    # sync repositories, then upgrade @world (weave -uDN @world)
sudo mortis upgrade -G        # upgrade @world using remote binpkgs only
sudo mortis weave --autounmask-write -a <pkg> # apply fixable config changes & continue
mortis -pc                    # safe depclean preview (alias: mortis prune -p)
sudo mortis -ac <pkg>         # safely remove pkg & deselect from @world (alias: mortis prune -a <pkg>)
sudo mortis -a --deselect <pkg> # remove atom from @world without unmerging
mortis search <query>         # fuzzy search packages (aliases: -s name, -S name+desc)
mortis why <pkg>              # instant VDB-only reverse-dependency trace to @world
mortis show <pkg>             # instant package card (versions, binpkgs, USE flags)
mortis resolve -uDN @world    # read-only dependency plan (--json supported)
mortis fetch -uDN @world      # concurrent distfile & binpkg prefetcher
mortis --help                 # or `mortis <cmd> --help` for full options
```

## Shell Completions

Includes sub-10ms dynamic `@sets`, configured `repos.conf` repository names for `mortis sync`, fuzzy bare-package / partial-category completion (e.g. `mortis weave ripg<TAB>`, `mortis weave util/mag<TAB>`), and VDB-only `prune` (`-c`) completion:

```sh
mortis completions fish > ~/.config/fish/completions/mortis.fish
mortis completions zsh > "${fpath[1]}/_mortis"
mortis completions bash > ~/.local/share/bash-completion/completions/mortis
```

## Architecture

```mermaid
flowchart LR
    resolve["Resolve (resolvo SAT)"]
    fetch["Async Fetch (distfiles & GPKG)"]
    src["Parallel Source Builds (ebuild)"]
    bin["Verified Binpkgs (OpenPGP)"]
    merge["Native Rust Merge (or --merge=portage)"]
    vdb["Portage VDB & emerge.log"]

    resolve --> fetch
    fetch --> src
    fetch --> bin
    src --> merge
    bin --> merge
    merge --> vdb
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the crate DAG, Cordis architecture, and SAT invariants, [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) for Portage on-disk guarantees, default options, and deliberate differences from `emerge`, and [docs/HOOKS.md](docs/HOOKS.md) for the external lifecycle hooks and `config-writer` protocol.

## Install & Build

### Gentoo Overlay ([`locez-overlay`](https://github.com/locez/locez-overlay))

```sh
eselect repository add locez git https://github.com/locez/locez-overlay.git
emaint sync -r locez
emerge -a app-portage/mortis          # build from source (or app-portage/mortis-bin for prebuilt)
```

### Prebuilt Static Binaries, crates.io, or Source

Static `x86_64` / `aarch64` `musl` binaries are available on [GitHub Releases](https://github.com/locez/mortis/releases). Building from crates.io or source requires Rust 1.99+ (edition 2024):

```sh
cargo install --locked mortis

# Or build and test from source:
cargo build --release --locked
cargo test --workspace --locked
```

To run live Portage differential parity checks safely inside `/tmp`, see `scripts/portage-parity.py` and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md#7-portage-parity--ci).

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
