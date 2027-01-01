# mortis

> [!NOTE]
> **Status & Expectations:** `mortis` is a personal, for-fun project built for my own Gentoo setups — it is not affiliated with Gentoo and has no intention of entering the official Gentoo tree/ecosystem. It is under active development and edge-case bugs are expected, so try read-only commands (`mortis -p`, `search`, `doctor`) first if you want to test it. Right now my focus is on core functionality and Portage parity; the current documentation (`README.md` and `docs/`) is largely AI-drafted placeholder text that I plan to revisit and rewrite properly once the codebase settles.

A fast Gentoo Portage frontend in Rust with **100% modern Portage on-disk compatibility**, cleaner defaults, and crisp terminal UX. `mortis` pairs a pure-Rust SAT solver, parallel sync and fetcher, resource-gated `ebuild(1)` builds, a native package merger, and instant VDB/repository queries — while keeping `/var/db/pkg`, `@world`, `mtimedb`, and locks fully interchangeable with `emerge`.

[Install](#install--build) · [Command Map](#command-map) · [Examples](#everyday-examples) · [Portage Compatibility](#safe-alongside-emerge) · [Benchmarks](#benchmarks) · [Docs](#documentation)

## Install & Build

**Gentoo Overlay ([`locez-overlay`](https://github.com/locez/locez-overlay)):**

```sh
eselect repository add locez git https://github.com/locez/locez-overlay.git
emaint sync -r locez
emerge -a app-portage/mortis          # build from source (or app-portage/mortis-bin for prebuilt)
```

**Prebuilt static binaries, crates.io, or source** (Rust 1.99+, edition 2024; static `x86_64`/`aarch64` `musl` binaries on [GitHub Releases](https://github.com/locez/mortis/releases)):

```sh
cargo install --locked mortis
cargo build --release --locked && cargo test --workspace --locked
```

## Command Map

| Portage / `eix` / `equery` | `mortis` | Notes |
| --- | --- | --- |
| `emerge -pvuDN @world` / `-t` | `mortis -pvuDN @world` / `-pvuDNt` | Alias: `mortis upgrade -p` (`-t` tree with `[nomerge]` context) |
| `emerge --sync` / `eix-sync` | `sudo mortis sync` (`--sync`) | Parallel sync, OpenPGP/MetaManifest verify, post-sync diff |
| `emerge --resume [--skipfirst]` | `sudo mortis --resume [--skipfirst]` | Bidirectional `/var/cache/edb/mtimedb` resume |
| `emerge -ac` / `--deselect` | `sudo mortis prune -a` (`-ac`) / `--deselect` | Reverse-dependency-checked removal & `@world` deselect |
| `emerge --config <pkg>` | `sudo mortis config <pkg>` (`--config`) | Delegates interactive `pkg_config` to `emerge --config` |
| `emerge -fuDN @world` | `mortis fetch -uDN @world` (`-fuDN`) | Concurrent distfile & GPKG prefetcher |
| `eix -I <pkg>` / `--in-overlay <r>` / `-u` | `mortis -I <pkg>` / `-I --repo <r>` / `-Iu` | `<5` hits auto-expand into multi-slot + USE cards |
| `eix-test-obsolete` | `mortis doctor` | Read-only audit (`package.*`, orphans, `@world`, `CONFIG_PROTECT`) |
| `equery f <pkg>` / `qlist` | `mortis files <pkg>` | Instant VDB-only `CONTENTS` listing |
| `equery b <path>` / `qfile` | `mortis belongs <path>` | Parallel VDB owner lookup with merged-usr support |
| `equery u <pkg>` / `quse` | `mortis show -v <pkg>` / `mortis use <flag>` | Package card with USE descriptions / `profiles/use*.desc` |
| `equery d [-a] <pkg>` | `mortis why [-a] <pkg>` | Reverse-dep trace to `@world` (`-a`: full repository) |
| `equery g <pkg>` | `mortis deps <pkg>` | USE-evaluated forward dependency tree (`--depth`, `--with-bdeps`) |
| *(offline bug repro)* | `mortis resolve --dump-snapshot <f>` / `mortis replay <f>` | Capture sanitized snapshot and replay solver offline (zero host I/O) |

## Everyday Examples

```sh
sudo mortis upgrade --sync                    # sync repos in parallel, then upgrade @world
sudo mortis upgrade -G                        # upgrade @world using remote binpkgs only
sudo mortis upgrade --exclude dev-lang/rust --usepkg-exclude 'media-libs/*'
sudo mortis weave --autounmask-write -a <pkg> # write fixable /etc/portage rules & continue
sudo mortis --resume --skipfirst              # resume interrupted build, skipping first failure
sudo mortis -ac <pkg>                         # remove pkg safely & deselect from @world
sudo mortis --config <pkg>                    # run interactive pkg_config via emerge
mortis -Ie '*rust*'                           # exact/glob installed match (-U <flag>, --overlay, --world)
mortis show -v <pkg>                          # package card with versions, slots, binpkgs & USE docs
mortis resolve -uDNt @world --json            # read-only dependency plan (tree or JSON)
```

`-u`, `-e`, and `-U` keep their `emerge` meanings at top level and switch to `eix`-style filters under `mortis search` or `-I`/`-s`/`-S` (`mortis -Iu`, `mortis -Ie git`, `mortis -IU wayland`); `-c` is always `--depclean`. See [docs/COMPATIBILITY.md §4](docs/COMPATIBILITY.md#4-cli-precedence--emerge_default_opts) for full shorthand routing, or run `mortis <cmd> --help`.

**Shell completions** (sub-10ms dynamic completions for `@sets`, repositories, packages, and filter atoms):

```sh
mortis completions fish > ~/.config/fish/completions/mortis.fish
mortis completions zsh > "${fpath[1]}/_mortis"
mortis completions bash > ~/.local/share/bash-completion/completions/mortis
```

## Safe Alongside `emerge`

- **100% shared on-disk state**: Native `/var/db/pkg`, `@world`, `mtimedb`, `CONFIG_PROTECT`, `preserved_libs_registry`, and Portage OFD locks — switch between `mortis` and `emerge` anytime, including bidirectional `--resume`.
- **Hybrid execution**: Source builds (`ebuild(1)`) and declared bash lifecycle phases delegate to Portage; zero-hook merges and depcleans run natively in Rust (`--merge=portage` fallback available anytime).
- **Safer guardrails**: Unchecked `-C`/`--unmerge` is refused in favor of reverse-dependency-checked `prune`, and `--autounmask-write` targets `zz-mortis` (or a `config-writer` hook) and continues after interactive `--ask` confirmation.
- **Cleaner output**: USE flags default to diff-only (`-v` for full Portage flags).

See [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) for the full compatibility contract, deliberate differences, and filter semantics.

## Benchmarks

Snapshot on live Gentoo systems (Dec 2026, `mortis v0.3.0–v0.4.0` vs `emerge` / `eix` / `equery`); all merge and prune waves verified at **0 filesystem, VDB, and `CONTENTS` diffs** against `emerge` (ignoring volatile timestamps/counters and scratch caches):

| Workload | Baseline | `mortis` | Speedup |
| --- | ---: | ---: | ---: |
| Desktop `@world` resolve (`-uDN --dynamic-deps=n`, 1,381 installed) | `emerge`: 12.27 s | **0.63 s** | **19.6x** |
| Desktop 60 zero-hook real GPKG merges (0 diffs, 0 Python) | `emerge`: 19.39 s | **0.44 s** | **44.1x** |
| Desktop 15-pkg live `prune` (0 diffs, 0 Python) | `emerge`: 7.35 s | **0.043 s** | **170x** |
| VPS 146 zero-hook real GPKG merges (0 diffs, 0 Python) | `emerge`: 428.10 s | **11.57 s** | **37.0x** |
| Desktop `mortis -I ripgrep` (`<5` auto-expand card) | `emerge -s`: 302 ms / `eix -I`: 18.8 ms | **12.8 ms** | **23.7x** / **1.5x** |
| Desktop `mortis belongs /usr/bin/rg` | `equery b`: 1.89 s | **24.9 ms** | **75.8x** |
| Desktop `mortis doctor` | `eix-test-obsolete`: 2.20 s | **129 ms** | **17.1x** |

See [docs/BENCHMARKS.md](docs/BENCHMARKS.md) for full Desktop & VPS tables and methodology.

## Documentation

- [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) — Shared Portage on-disk state, deliberate differences, filter rules, and non-goals
- [docs/BENCHMARKS.md](docs/BENCHMARKS.md) — Full Desktop & VPS benchmark results and methodology
- [docs/HOOKS.md](docs/HOOKS.md) — External transaction lifecycle hooks and `config-writer` wire protocol
- [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) — Workspace layout, three-phase dataflow, solver/merge design, and parity testing
- [docs/SCHEDULER.md](docs/SCHEDULER.md) — How Mortis schedules parallel builds: 4-tier sizing, dynamic FIFO Token-Vault, asymmetric AIMD, and host protection
- [docs/SEMANTICS.md](docs/SEMANTICS.md) — Normative solver rule IDs and Portage subsystem ownership map

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE).
