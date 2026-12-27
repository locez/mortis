# mortis

A fast, modern Gentoo Portage frontend in Rust — **100% compatible with Portage's on-disk state and formats**, with cleaner defaults and modern UX.

`mortis` pairs a pure-Rust SAT resolver, concurrent prefetcher, parallel scheduler, and native package merge engine with Portage's `ebuild(1)` build phases and on-disk formats, so `emerge` can always inspect, resume, or take over. See [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) for compatibility guarantees and deliberate differences from `emerge`.

## Features

- **Fast SAT resolver**: Pure-Rust `resolvo` dependency resolution with Portage-style `-pv` and `-t`/`--tree` indented plan output (inheriting `EMERGE_DEFAULT_OPTS="--tree"`), diff-only default USE flags, full Portage 3.0.83 `--exclude` / `--usepkg-{exclude,include}` / `--getbinpkg-{exclude,include}` / `--usepkg-exclude-live` filtering, copy-pasteable `/etc/portage` conflict hints (including USE-flag and binpkg build-cycle diagnostics), safe bounded `--autounmask-write`, and `--json`
- **Parallel repository sync & change summary**: `mortis sync` (`--sync`) and `mortis upgrade --sync` synchronize configured `repos.conf` repositories concurrently (`git`, `rsync`, and `emaint` fallback) with OpenPGP/MetaManifest verification, `sync-user` support, live progress dashboard, `/etc/portage/repo.postsync.d/*` execution, and an in-memory post-sync diff summarizing newly upgradable packages, removed-while-installed warnings, and tree deltas
- **Instant package queries & diagnostics**: Fast VDB-only `mortis why` (plus parallel full-repository `mortis why -a`/`--all` replacing `equery d -a`), `mortis deps` (USE-evaluated forward dependency tree with `--depth` and `--with-bdeps`, replacing `equery g`), `mortis files`, and parallel `mortis belongs`; filtered `mortis search` (`-s`/`-S`/`-I`/`--upgradable`/`--overlay`/`--repo`) with `< 5`-hit automatic multi-slot/USE card expansion; `mortis show` (`-v` USE descriptions); `mortis use` (`profiles/use*.desc` lookup); and read-only `mortis doctor` system/config audits
- **Concurrent prefetcher**: Async downloads (`mortis fetch` / `-f` / `--fetchonly`) for source distfiles and `.gpkg.tar` binpkgs with live vertical-tree progress/ETA, resume, and pure-Rust OpenPGP verification
- **Hybrid parallel executor & native merger**: Overlaps fetching, resource-gated `ebuild` builds with live build-phase & admission telemetry, pure-Rust serialized merges (`CONFIG_PROTECT`, `preserved-libs`, merged-usr VDB; `--merge=portage` fallback), `--resume`/`--skipfirst` transaction recovery with `--keep-going`, and a unified End-of-Run Summary
- **Lifecycle hooks & drop-in Portage compatibility**: Native `/var/db/pkg`, `/var/cache/edb/mtimedb` (bidirectional `mortis`/`emerge` `--resume`/`--skipfirst`), `DISTDIR`/`PKGDIR`, `EMERGE_DEFAULT_OPTS`, `NO_COLOR`/`--color`, `OSC 9;4` progress, `/var/log/emerge.log` (`qlop`), and an external JSON lifecycle hook & `config-writer` protocol ([docs/HOOKS.md](docs/HOOKS.md))

## Benchmarks

Measured on live Gentoo systems (Portage 3.0.83, Rust 1.99 `--release`):
- **Desktop**: AMD Ryzen 9 9950X3D (16C/32T, 1,381 installed packages; 3–5 run medians; isolated merges/prunes via rootless `sys-apps/unroot`)
- **VPS**: 4 vCPU Intel Xeon E5-2690 v2 @ 3.00 GHz (isolated `--root`)

### Resolve, Merge & Prune

All merge waves and the Desktop live prune verified at **0 FS/VDB/CONTENTS diffs** against live `emerge`; zero-hook native waves spawn **0 Python processes**.

| Host | Workload | `emerge` (3.0.83) | `mortis` | Speedup |
| --- | --- | ---: | ---: | ---: |
| Desktop | `@world` resolve (`-uDN --dynamic-deps=n`, 1,381 installed, warm cache) | 12.59 s | **1.08 s** *(1.24 s cold)* | **11.7x** |
| Desktop | Depclean preview (`-pc --dynamic-deps=n`, 1,381 installed) | 1.94 s | **0.104 s** | **18.8x** |
| Desktop | 60 zero-hook real GPKG merges (`-1K`, 5,636 FS, 0 diffs, 0 Python) | 19.39 s | **0.44 s** (`native -j16`) | **44.1x** |
| Desktop | Live prune of 15 real pkgs from 60-pkg VDB (`-c`, 0 diffs, 0 Python) | 7.35 s | **0.043 s** (`prune`) | **170x** |
| VPS | `@world` resolve (`-uDN`, 484-pkg VDB, 101/101 exact match) | 34.77 s | **3.29 s** | **10.6x** |
| VPS | 202 real GPKG wave (55 hooked, 26,927 FS, 0 diffs) | 654.05 s | **114.01 s** (`native -j4`) | **5.7x** |
| VPS | 146 zero-hook real GPKG wave (8,266 FS, 0 diffs, 0 Python) | 428.10 s | **11.57 s** (`native -j4`) | **37.0x** |
| VPS | Split merge (`-uDNkg`: 34 binpkgs + 3 source + 8 `--exclude`, 0 diffs) | 170.34 s | **28.60 s** (`native -j4`) | **6.0x** |
| VPS | Live prune of 15 real pkgs (7 `postrm`, 9 info, 204-pkg VDB) | 41.40 s | **10.55 s** (`prune`) | **3.9x** |
| VPS | Live prune of 3 hookless real pkgs from 62-pkg VDB | 21.52 s | **0.24 s** (`prune`) | **90.3x** |

### Instant Queries & Diagnostics

5-run medians on Desktop (1,381 installed packages in `/var/db/pkg`, 33,694 ebuilds in `/var/db/repos/gentoo`) using the warm `mortis` repository snapshot (`var/cache/mortis/repo-index-*.bin`) and warm host `eix` cache:

| Workload | Portage / `equery` / `eix` | `mortis` | Speedup |
| --- | --- | ---: | ---: |
| Installed search (`ripgrep`, `<5` auto-expand card) | `emerge -s`: 302 ms / `eix -I`: 18.8 ms | **12.8 ms** (`-I`) | **23.7x** vs `emerge` (**1.5x** vs `eix`) |
| Repo name search (`ripgrep`) | `emerge -s`: 302 ms | **55.5 ms** (`-s`) | **5.4x** |
| Full repo search (`ripgrep`, name + desc) | `emerge -S`: 830 ms / `eix -S`: 22.4 ms | **62.5 ms** (`search`) | **13.3x** vs `emerge` |
| Package files (`sys-apps/ripgrep`) | `equery f`: 143 ms | **7.9 ms** (`files`) | **18.3x** |
| Reverse file owner (`/usr/bin/rg`) | `equery b`: 1.89 s | **24.9 ms** (`belongs`) | **75.8x** |
| Reverse dependencies (`sys-libs/zlib`) | `equery d`: 822 ms | **103 ms** (`why`, full `@world` chain) | **8.0x** |
| System & config audit | `eix-test-obsolete`: 2.20 s | **129 ms** (`doctor`) | **17.1x** |

## Usage

```sh
mortis -pvuDN @world          # emerge-style preview (-v full USE; default diff-only)
mortis -pvuDNt @world         # indented dependency tree preview (-t/--tree; honors EMERGE_DEFAULT_OPTS="--tree")
sudo mortis sync              # sync repos in parallel + post-sync change summary (alias: --sync)
sudo mortis upgrade --sync    # sync repositories, then upgrade @world (weave -uDN @world)
sudo mortis upgrade -G        # upgrade @world using remote binpkgs only
sudo mortis upgrade --exclude dev-lang/rust --usepkg-exclude 'media-libs/*'
sudo mortis weave --autounmask-write -a <pkg> # apply fixable config changes & continue
sudo mortis --resume          # resume interrupted build via Portage-native /var/cache/edb/mtimedb
sudo mortis --resume --skipfirst # resume while skipping the first failing package & its dependents
mortis -pc                    # safe depclean preview (alias: mortis prune -p)
sudo mortis -ac <pkg>         # safely remove pkg & deselect from @world (alias: mortis prune -a <pkg>)
sudo mortis -a --deselect <pkg> # remove atom from @world without unmerging
mortis -fuDN @world           # prefetch distfiles & binpkgs only (alias: mortis fetch -uDN @world)
mortis search <query>         # search packages (<5 hits auto-expand to slot+USE card; --compact/-v/-q)
mortis -I [query]             # search installed VDB (name-only; -SI for descriptions; -Iu upgradable)
mortis -I --repo <overlay>    # list installed packages originating from a specific overlay
mortis -Ie '*rust*'           # exact/glob installed match (-U <flag> USE filter, --overlay, --world)
mortis show -v <pkg>          # package card with versions, slots, binpkgs, and USE descriptions
mortis why <pkg>              # instant VDB-only reverse-dependency trace to @world
mortis why -a <pkg>           # full-repository reverse-dependency lookup (replaces equery d -a)
mortis deps <pkg>             # forward dependency tree (--depth N, --with-bdeps; replaces equery g)
mortis files <pkg>            # VDB-only file listing for an installed package (replaces equery f / qlist)
mortis belongs <path...>      # parallel VDB owner lookup with merged-usr & basename match (replaces equery b / qfile)
mortis use <flag>             # describe a USE flag from profiles/use*.desc (replaces equery u / quse)
mortis doctor                 # read-only audit of obsolete package.*, orphans, @world, preserved-libs, CONFIG_PROTECT
mortis resolve -uDN @world    # read-only dependency plan (-t/--tree, --json supported)
mortis --help                 # or `mortis <cmd> --help` for full options
```

Top-level shorthands follow emerge/eix precedence (`-c` -> `--deselect` -> standalone `--sync` -> `-f`/`--fetchonly` -> search triggers `-s`/`-S`/`-I`/`--installed`/`--upgradable`/`--overlay`/`--repo` -> `weave`). Flags `-u`, `-e`, `-U`, and `-c` keep their standard `emerge` meanings at top level and act as search filters only under `mortis search` or combined with a search trigger (e.g. `mortis -Iu`, `mortis -Ie git`, `mortis -IU wayland`).

## Shell Completions

Includes sub-10ms dynamic `@sets`, configured `repos.conf` repository names for `mortis sync` and `--repo`/`-r`, fuzzy bare-package / partial-category completion (e.g. `mortis weave ripg<TAB>`, `mortis weave util/mag<TAB>`), VDB-only completion for `prune` (`-c`), `files`, `why` (switching to repo+VDB atoms with `why -a`/`--all`), and `-I`/`--upgradable`, repo+VDB completion for `show` and `deps` (`-d`/`--depth`, `--with-bdeps[=y|n]`), `-t`/`--tree[=y|n]` and `--resume`/`--skipfirst` (suppressing target and `@set` completions after `--resume`), filter-atom completion for `--*exclude*`/`--*include*`, and shell path deferral for `belongs`:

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
