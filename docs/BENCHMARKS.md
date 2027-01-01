# mortis — Benchmarks

Live-system benchmark results comparing `mortis` against Portage (`emerge`), `gentoolkit` (`equery`), and `eix`. See [README.md](../README.md) for the short summary.

## 1. Environment & Methodology

- **Snapshot**: Measured **2026-12-27** (Rust 1.99 `--release`) against **Portage 3.0.83** on live Gentoo systems (`mortis v0.4.0` for Desktop resolve and depclean medians; `mortis v0.3.0` for the remaining Desktop and VPS rows).
- **Desktop**: AMD Ryzen 9 9950X3D (16C/32T), 1,381 installed packages in `/var/db/pkg`, 33,694 ebuilds in `/var/db/repos/gentoo`. Resolve/merge/prune timings are 3–5 run medians (isolated merges and prunes executed via rootless `sys-apps/unroot`); query timings are 5-run medians with warm `mortis` and `eix` caches.
- **VPS**: 4 vCPU Intel Xeon E5-2690 v2 @ 3.00 GHz; isolated `--root` staging for merge and prune waves.
- **Zero-diff verification**: Every merge wave and the Desktop live prune produced **0 filesystem, VDB, and `CONTENTS` diffs** against live `emerge` (ignoring volatile build timestamps/counters and runtime scratch caches; see `scripts/portage-parity.py`).
- **Zero-Python fast path**: Hookless native waves spawn **0 Python processes**; packages declaring ebuild bash phases (`pkg_setup`, `pkg_preinst`, `pkg_postinst`, `pkg_prerm`, `pkg_postrm`) delegate them to Portage.

## 2. Resolve, Merge & Prune

> [!NOTE]
> Desktop `@world` resolve and depclean previews below were measured with `--dynamic-deps=n`; `mortis` now defaults to `--dynamic-deps=y` (matching Portage).

| Host | Workload | `emerge` (3.0.83) | `mortis` | Speedup |
| --- | --- | ---: | ---: | ---: |
| Desktop | `@world` resolve (`-uDN --dynamic-deps=n`, 1,381 installed, warm cache) | 12.27 s *(12.65 s with `--dynamic-deps=y`)* | **0.63 s** | **19.6x** |
| Desktop | Depclean preview (`-pc --dynamic-deps=n`, 1,381 installed) | 1.82 s | **0.077 s** | **23.7x** |
| Desktop | 60 zero-hook real GPKG merges (`-1K`, 5,636 files, 0 diffs, 0 Python) | 19.39 s | **0.44 s** (`native -j16`) | **44.1x** |
| Desktop | Live prune of 15 real pkgs from 60-pkg VDB (`-c`, 0 diffs, 0 Python) | 7.35 s | **0.043 s** (`prune`) | **170x** |
| VPS | `@world` resolve (`-uDN`, 484-pkg VDB, 101/101 exact match) | 34.77 s | **3.29 s** | **10.6x** |
| VPS | 202 real GPKG wave (55 hooked, 26,927 files, 0 diffs) | 654.05 s | **114.01 s** (`native -j4`) | **5.7x** |
| VPS | 146 zero-hook real GPKG wave (8,266 files, 0 diffs, 0 Python) | 428.10 s | **11.57 s** (`native -j4`) | **37.0x** |
| VPS | Split merge (`-uDNkg`: 34 binpkgs + 3 source + 8 `--exclude`, 0 diffs) | 170.34 s | **28.60 s** (`native -j4`) | **6.0x** |
| VPS | Live prune of 15 real pkgs (7 `postrm`, 9 info, 204-pkg VDB) | 41.40 s | **10.55 s** (`prune`) | **3.9x** |
| VPS | Live prune of 3 hookless real pkgs from 62-pkg VDB | 21.52 s | **0.24 s** (`prune`) | **90.3x** |

## 3. Queries & Diagnostics

5-run medians on the Desktop host above (warm caches):

| Workload | Portage / `equery` / `eix` | `mortis` | Speedup |
| --- | --- | ---: | ---: |
| Installed search (`ripgrep`, `<5` auto-expand card) | `emerge -s`: 302 ms / `eix -I`: 18.8 ms | **12.8 ms** (`-I`) | **23.7x** vs `emerge` (**1.5x** vs `eix`) |
| Repo name search (`ripgrep`) | `emerge -s`: 302 ms | **55.5 ms** (`-s`) | **5.4x** |
| Full repo search (`ripgrep`, name + desc) | `emerge -S`: 830 ms / `eix -S`: 22.4 ms | **62.5 ms** (`search`) | **13.3x** vs `emerge` (0.36x vs `eix` prebuilt desc index) |
| Package files (`sys-apps/ripgrep`) | `equery f`: 143 ms | **7.9 ms** (`files`) | **18.3x** |
| Reverse file owner (`/usr/bin/rg`) | `equery b`: 1.89 s | **24.9 ms** (`belongs`) | **75.8x** |
| Reverse dependencies (`sys-libs/zlib`) | `equery d`: 822 ms | **103 ms** (`why`, full `@world` chain) | **8.0x** |
| System & config audit | `eix-test-obsolete`: 2.20 s | **129 ms** (`doctor`) | **17.1x** |

## 4. Reproducing Parity Checks

To run live Portage differential SAT and isolated `/tmp` merge checks on a Gentoo host, use `scripts/portage-parity.py` — see [docs/ARCHITECTURE.md](ARCHITECTURE.md#6-navigating-the-code--testing) for local commands.
