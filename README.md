# mortis

> [!NOTE]
> **Status & Expectations:** `mortis` is a personal, for-fun project built for my own Gentoo setups — it is not affiliated with Gentoo and has no intention of entering the official Gentoo tree/ecosystem. It is under active development and edge-case bugs are expected, so try read-only commands (`mortis -p`, `search`, `doctor`) first if you want to test it. Right now my focus is on core functionality and Portage parity; the current documentation (`README.md` and `docs/`) is largely AI-drafted placeholder text that I plan to revisit and rewrite properly once the codebase settles.

A fast Gentoo Portage frontend in Rust with **100% Portage 3.0.83 on-disk compatibility**, cleaner defaults, and modern terminal UX. `mortis` pairs a pure-Rust SAT resolver, parallel sync and fetcher, resource-gated `ebuild(1)` builds, a native package merger, and instant VDB/repository queries so `emerge` can always inspect, resume, or take over.

[Command Map](#command-comparison) · [Compatibility TL;DR](#portage-compatibility-tldr) · [Benchmarks](#benchmarks) · [Usage](#usage) · [Install](#install--build) · [Docs](#documentation)

## Command Comparison

| Portage / `eix` / `equery` | `mortis` | Notes |
| --- | --- | --- |
| `emerge -pvuDN @world` / `-t` | `mortis -pvuDN @world` / `mortis -pvuDNt @world` | Alias: `mortis upgrade -p` (`-t` tree view) |
| `emerge --sync` / `eix-sync` | `sudo mortis sync` (`--sync`) | Parallel sync, OpenPGP/MetaManifest verify, post-sync diff |
| `emerge --resume [--skipfirst]` | `sudo mortis --resume [--skipfirst]` | Shared `/var/cache/edb/mtimedb` (bidirectional) |
| `emerge -ac` / `--deselect` | `sudo mortis prune -a` (`-ac`) / `mortis --deselect` | Reverse-dep-checked safe removal & `@world` deselect |
| `emerge -fuDN @world` | `mortis fetch -uDN @world` (`-fuDN @world`) | Concurrent distfile & GPKG prefetcher |
| `eix -I <pkg>` / `--in-overlay <r>` / `-u` | `mortis -I <pkg>` / `mortis -I --repo <r>` / `mortis -Iu` | `<5` hits auto-expand to multi-slot + USE cards |
| `eix-test-obsolete` | `mortis doctor` | Read-only audit (`package.*`, orphans, `@world`, `CONFIG_PROTECT`) |
| `equery f <pkg>` / `qlist` | `mortis files <pkg>` | Instant VDB-only `CONTENTS` listing |
| `equery b <path>` / `qfile` | `mortis belongs <path>` | Parallel VDB owner lookup with merged-usr support |
| `equery u <pkg>` / `quse` | `mortis show -v <pkg>` / `mortis use <flag>` | Package card with USE descriptions / `profiles/use*.desc` |
| `equery d [-a] <pkg>` | `mortis why [-a] <pkg>` | VDB reverse-dep trace to `@world` (`-a`: full repository) |
| `equery g <pkg>` | `mortis deps <pkg>` | USE-evaluated forward dependency tree (`--depth`, `--with-bdeps`) |

## Portage Compatibility (TL;DR)

- **100% shared on-disk state**: Native `/var/db/pkg`, `@world`, `/var/cache/edb/mtimedb`, `preserved_libs_registry`, `CONFIG_PROTECT`, `/var/log/emerge.log`, `EMERGE_DEFAULT_OPTS`, `repos.conf`, `DISTDIR`/`PKGDIR`, and Portage OFD locks — switch between `mortis` and `emerge` anytime, including bidirectional `--resume`.
- **Hybrid execution**: Source builds (`ebuild(1)`) and declared bash lifecycle phases delegate to Portage; zero-hook merges and depcleans run natively in Rust (`--merge=portage` fallback available).
- **Key intentional differences**: `--dynamic-deps=n` by default (sound ABI); unchecked `-C`/`--unmerge` is refused in favor of reverse-dependency-checked `prune`; `--autounmask-write` targets `zz-mortis` (or an external `config-writer` hook) and continues after interactive `--ask` confirmation; USE flags default to diff-only (`-v` for full Portage flags).

See [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) for the complete compatibility contract, option defaults, and `--exclude`/`--usepkg-*` semantics.

## Benchmarks

Measured on live Gentoo systems (Portage 3.0.83, Rust 1.99 `--release`); all merge and prune waves verified at **0 FS/VDB/CONTENTS diffs** against `emerge` (normalizing volatile build metadata — `COUNTER`, `BUILD_TIME`, and `CONTENTS` timestamps — and excluding runtime scratch/cache paths in `IGNORED_REL_PREFIXES`; see `scripts/portage-parity.py`):

| Workload | Baseline | `mortis` | Speedup |
| --- | ---: | ---: | ---: |
| Desktop `@world` resolve (`-uDN`, 1,381 installed) | `emerge`: 12.27 s | **0.63 s** | **19.6x** |
| Desktop 60 zero-hook real GPKG merges (0 diffs, 0 Python) | `emerge`: 19.39 s | **0.44 s** | **44.1x** |
| Desktop 15-pkg live `prune` (0 diffs, 0 Python) | `emerge`: 7.35 s | **0.043 s** | **170x** |
| VPS 146 zero-hook real GPKG merges (0 diffs, 0 Python) | `emerge`: 428.10 s | **11.57 s** | **37.0x** |
| Desktop `mortis -I ripgrep` (`<5` auto-expand card) | `emerge -s`: 302 ms / `eix -I`: 18.8 ms | **12.8 ms** | **23.7x** / **1.5x** |
| Desktop `mortis belongs /usr/bin/rg` | `equery b`: 1.89 s | **24.9 ms** | **75.8x** |
| Desktop `mortis doctor` | `eix-test-obsolete`: 2.20 s | **129 ms** | **17.1x** |

See [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for full Desktop & VPS results and methodology.

## Usage

```sh
sudo mortis upgrade --sync                    # sync repos in parallel, then upgrade @world
sudo mortis upgrade -G                        # upgrade @world using remote binpkgs only
sudo mortis upgrade --exclude dev-lang/rust --usepkg-exclude 'media-libs/*'
sudo mortis weave --autounmask-write -a <pkg> # apply fixable /etc/portage rules & continue
sudo mortis --resume --skipfirst              # resume interrupted build, skipping first failure
sudo mortis -ac <pkg>                         # remove pkg safely & deselect from @world
mortis search <query>                         # search repo (<5 hits auto-expand; --compact/-v/-q)
mortis -Ie '*rust*'                           # exact/glob installed match (-U <flag>, --overlay, --world)
mortis show -v <pkg>                          # package card with versions, slots, binpkgs & USE docs
mortis resolve -uDNt @world --json            # read-only dependency plan (tree or structured JSON)
```

Top-level shorthands follow `emerge`/`eix` precedence (`-c` -> `--deselect` -> standalone `--sync` -> `-f` -> search triggers `-s`/`-S`/`-I`/`--upgradable`/`--overlay`/`--repo` -> `weave`). Flags `-u`, `-e`, `-U`, and `-c` keep their `emerge` meanings at top level and act as search filters under `mortis search` or with a search trigger (e.g. `mortis -Iu`, `mortis -Ie git`, `mortis -IU wayland`). Run `mortis <cmd> --help` for full options.

## Shell Completions

Includes sub-10ms dynamic completions for `@sets`, `repos.conf` repositories, fuzzy package names, VDB-scoped subcommands, and `--exclude`/`--usepkg-*` filter atoms:

```sh
mortis completions fish > ~/.config/fish/completions/mortis.fish
mortis completions zsh > "${fpath[1]}/_mortis"
mortis completions bash > ~/.local/share/bash-completion/completions/mortis
```

## Install & Build

**Gentoo Overlay ([`locez-overlay`](https://github.com/locez/locez-overlay)):**

```sh
eselect repository add locez git https://github.com/locez/locez-overlay.git
emaint sync -r locez
emerge -a app-portage/mortis          # build from source (or app-portage/mortis-bin for prebuilt)
```

**Prebuilt Static Binaries, crates.io, or Source** (Rust 1.99+, edition 2024; static `x86_64`/`aarch64` `musl` binaries on [GitHub Releases](https://github.com/locez/mortis/releases)):

```sh
cargo install --locked mortis
cargo build --release --locked && cargo test --workspace --locked
```

## Documentation

- [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) — Portage 3.0.83 on-disk guarantees, option defaults, deliberate differences, and filter semantics
- [docs/BENCHMARKS.md](docs/BENCHMARKS.md) — Full Desktop & VPS benchmark tables and measurement methodology
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Crate DAG, Cordis architecture, SAT solver invariants, and differential parity CI (`scripts/portage-parity.py`)
- [docs/HOOKS.md](docs/HOOKS.md) — External transaction lifecycle hooks and `config-writer` wire protocol

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
