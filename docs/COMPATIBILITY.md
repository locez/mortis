# mortis — Portage Compatibility & Defaults

`mortis` is **100% compatible with Portage 3.0.83's on-disk state and formats**,
so native `emerge` can always inspect, resume, or take over without migration or
conversion. At the same time, `mortis` intentionally ships cleaner defaults,
safer guardrails, and modern terminal UX rather than cloning every quirk or
legacy flag of `emerge`.

## 1. 100% On-Disk Portage 3.0.83 Compatibility

Every persistent file `mortis` reads or writes matches Portage 3.0.83 directly:

| Subsystem | Compatibility Guarantee |
| --- | --- |
| **`/var/db/pkg` VDB** | Reads and writes Portage 3.0.83 consolidated `#format=1` `metadata` (with `#dir_mtime`) alongside legacy individual VDB files (`NEEDED.ELF.2`, `SIZE`, `BINPKGMD5`, `COUNTER`, `IUSE_EFFECTIVE`, etc.) and skips `-MERGING-*` staging dirs. |
| **`CONTENTS` & filesystem merge** | Emits exact Portage `CONTENTS` (`dir`, `obj`, `sym`) with merged-usr parent-inode collision/unmerge reconciliation, `lchown`-before-`chmod` SUID/SGID preservation, xattrs, and intra-package hardlinks. |
| **`CONFIG_PROTECT` / `confmem`** | Performs 3-way MD5 protection honoring `CONFIG_PROTECT`, `CONFIG_PROTECT_MASK`, `/var/lib/portage/config` (`confmem`), and `._cfgNNNN_` deduplication for `dispatch-conf` / `etc-update`. |
| **`preserved_libs_registry`** | Pure-Rust ELF32/ELF64 `PT_DYNAMIC` + `ld.so.conf`/`DT_RUNPATH` tracking writing Portage's `preserved_libs_registry` (preserving SONAME symlinks, updating VDB `CONTENTS`, and feeding `@preserved-rebuild`). |
| **OFD advisory locks** | Uses `0660` (`portage` group) Linux OFD `fcntl` `.portage_lockfile` locks — interlocking cleanly across processes with Portage's `fcntl.lockf` — on distfiles, binpkgs, VDB, and `@world`. |
| **`DISTDIR`, `PKGDIR`, GPKG & `Packages`** | Flat `DISTDIR` (`<file>.__download__`), mirror `layout.conf`, `.gpkg.tar` (`gpkg-1`) with pure-Rust OpenPGP verification (`pubring.kbx` / `pubring.gpg`), transparent Portage fallback for legacy `.tbz2`/xpak, `$PKGDIR/Packages` + `var/cache/edb/binhost/.../Packages`, and `bintree.inject()` for `FEATURES=pkgdir-index-trusted`. |
| **`EMERGE_DEFAULT_OPTS` & config** | Loads `make.globals`, `make.conf`, `repos.conf`, `binrepos.conf`, `PORTAGE_BINHOST`, cascading `make.profile` `parent` DAGs, `/etc/portage/{package.*,env,mirrors,sets,sets.conf}`, `metadata/md5-cache` + `/var/cache/edb/dep`, and `EMERGE_DEFAULT_OPTS` (explicit CLI flags always win; bypass with `--ignore-default-opts`). |
| **Package sets (`@sets`)** | Evaluates core and dynamic Portage sets natively in pure Rust (`@world`, `@system`, `@profile`, `@selected`, `@selected-packages`, `@selected-sets`, `@installed`, `@preserved-rebuild`, `@module-rebuild`, `@live-rebuild`, `@x11-module-rebuild`, `@golang-rebuild`, `@rust-rebuild`, `OwnerSet`/`VariableSet` from `sets.conf`, and `/etc/portage/sets/`), with strictly lazy on-demand Portage plugin expansion for external sets such as `@smart-live-rebuild` and `@security`. |
| **`/var/log/emerge.log` (`qlop`)** | Appends Portage-exact locked entries (`0660`, `portage` group, honoring `EMERGE_LOG_DIR`), verified with `qlop` (`-l`, `-m`, `-u`, `-t`). |
| **`ebuild(1)` build phases & hooks** | Delegates source builds (`pkg_pretend`, `clean..install`) directly to Portage's `ebuild(1)` and runs bash lifecycle hooks (`pkg_setup`/`pkg_preinst`/`pkg_postinst`/`pkg_prerm`/`pkg_postrm`) via Portage when declared in `DEFINED_PHASES` (`--merge=portage` is also available as a full Portage merge backend). |

## 2. Default Options & Deliberate Differences from `emerge`

| Area / Option | `emerge` Default | `mortis` Default | How to Match `emerge` | Rationale |
| --- | --- | --- | --- | --- |
| `--dynamic-deps=y\|n` | `y` everywhere | **`n`** on `resolve` / `weave` / `upgrade` / `fetch`; **`y`** on `prune` (`-c`) | Pass `--dynamic-deps=y` (or set it in `EMERGE_DEFAULT_OPTS`) | Keeps installed binary ABI and `RDEPEND` contracts sound during upgrades while preserving safe depclean parity on `prune`. |
| `--with-bdeps` (`auto`, omitted under `--deep`) | Pulls uninstalled VDB `BDEPEND`s when binpkgs are off | **VDB-only** under `--deep` (upgrades already-installed build tools without resurrecting depcleaned/stale `BDEPEND`s); `y` on `prune` | Pass `--with-bdeps=y` or `--with-bdeps=n` for strict 1:1 parity | Prevents stale or depcleaned build dependencies from re-installing under default `--dynamic-deps=n`. |
| `--rebuilt-binaries[=y\|n]` | `auto`: `y` on `-uDK`/`-uDG` when binpkg `BUILD_TIME` is non-zero and differs (`!=`) from installed VDB, `n` otherwise | **Matches Portage** (`auto`: `y` on `-uDK`/`-uDG` when non-zero binpkg `BUILD_TIME !=` installed VDB, `n` otherwise) | Already 1:1 (explicit `=y` / `=n` supported) | Keeps binpkg-only `@world` upgrades synchronized with rebuilt binary packages from the binhost. |
| `--binpkg-changed-deps[=y\|n]` | `auto`: `y` when not `--usepkgonly` (`-k`/`-g`), `n` on `-K`/`-G` (independent of `--dynamic-deps`) | **Matches Portage** (`auto`: `y` when `!usepkgonly`, `n` on `-K`/`-G`) | Already 1:1 (explicit `=y` / `=n` supported) | Falls back to source ebuilds when a binpkg's recorded dependencies drift from the live ebuild, unless `--usepkgonly` or `=n` is set. |
| Non-deep soft-blocker resolution (`-1`) | Fails on unversioned soft blockers (`!<pkg-2.0 pkg`) unless `-uD` is passed | SAT automatically upgrades the blocked dependency when a satisfying version exists in the repo | Deliberate improvement (produces the same upgrade as `emerge -uD1`) | Resolves upgradeable soft blockers in one pass instead of forcing a manual `-uD` retry. |
| `-C` / `--unmerge` | Unmerges immediately without reverse-dependency checks | **Intentionally refused (exit `2`)** | Use rdep-checked `mortis prune <pkg>` (`-c`), or run `emerge -C` if an unchecked removal is truly required | Prevents accidental system or ABI breakage; `prune` enforces `@system`/`@profile`/`@world` and reverse-dependency safety. |
| Blocker safety (`@system`, `@profile`, `@world`, `!!`) | Never auto-uninstalls `@system`, `@profile`, `@world`, or hard-blocked (`!!`) packages; allows soft (`!`) orphan uninstalls | **Matches Portage** (enforced in both SAT Stage A and DAG Stage B) | Already 1:1 | Ensures blockers can never silently remove protected sets or break runtime dependencies of kept packages. |
| Terminal UI, `-v` / `-q`, & prompts | Full `USE` + `USE_EXPAND` under `-v`; sequential build output; interactive non-root `--pretend` prompt | **Diff-only USE flags** by default (full Portage `USE` + `USE_EXPAND` under `-v` or `EMERGE_DEFAULT_OPTS="--verbose"`, minimal under `-q`); TTY compact 1-line milestones + live dashboard (`unpack`/`configure`/`compile`/`install` phases, admission throttle, `Finalize`); unified End-of-Run Summary; interactive `--ask` inspect keys (`v`/`t`/`?`) & non-root `--pretend` fallback prompt | Pass `-v` (or set `--verbose` in `EMERGE_DEFAULT_OPTS`) for full USE flags; redirect/pipe stderr for plain non-TTY output | Cuts noise on large `@world` plans while keeping full Portage detail one flag or keypress away and surfacing elogs/failures cleanly. |

**Additional command & inheritance defaults:**

- `mortis upgrade` is shorthand for `mortis weave -uDN @world`.
- `--merge` defaults to `native` (pure-Rust `mortis-merge` + lazy Portage hooks); pass `--merge=portage` to use the persistent Portage daemon.
- `-j` / `--jobs` defaults to `EMERGE_DEFAULT_OPTS` or `1` for source builds (bare `-j` = CPU count, gated by PSI/RAM/`tmpfs`/`MEGA` admission and a FIFO jobserver), `--fetch-jobs` defaults to `8`, and `--per-host` defaults to `4`.
- Harmless Portage-only options in `EMERGE_DEFAULT_OPTS` (such as `--backtrack`) are silently ignored; explicit CLI flags always override inherited defaults.

## 3. Core-Focused CLI Scope

`mortis` intentionally focuses on everyday core Gentoo package-management
workflows instead of 1:1 cloning every legacy `emerge` flag:

- **Subcommands**: `upgrade`, `weave`, `prune`, `resolve`, `fetch`, `search`, `why`, `show`, `--deselect`, and `completions` (`fish` / `zsh` / `bash`).
- **Supported `emerge` shorthands**: `-pvuDN`, `-auDNG`, `-pc`, `-ac`, `-s` / `-S`, and `--deselect` (plus common solver flags such as `-1`, `-e`, `-n`, `-U`, `-k`/`-g`/`-K`/`-G`, `--with-bdeps`, `--dynamic-deps`, `--rebuilt-binaries`, `--binpkg-changed-deps`, `--binpkg-respect-use`, `--changed-slot`, `--exclude`, `--keep-going`, `--root`, `--config-root`).
- **When to reach for native Portage tools**: Specialized or administrative workflows outside this core surface — such as repository syncing (`emaint sync` / `emerge --sync`), `--resume`, `--autounmask-write`, `--info`, or forced unchecked `-C` removals — can be run directly with `emerge` / `emaint` at any time thanks to 100% shared on-disk state.

## 4. Differential Parity Verification

Portage parity is verified continuously against real Portage 3.0.83 by two
stdlib-only Python harnesses (run weekly and on `main` pushes inside official
`gentoo/stage3:latest` containers):

- **`scripts/portage-parity.py`** — Read-only live SAT checks (`--suite sat`) comparing `(CPV, kind, SLOT, USE)` against `emerge -pv` across `@world`, cross-ecosystem real packages, live binhosts, uncached overlays, and `depclean`, plus isolated `/tmp` merged-usr merge parity checks (`--suite merge`) asserting zero filesystem and VDB diffs between `emerge` / `--merge=portage` and `--merge=native`.
- **`scripts/parity_matrix.py`** (`--suite matrix`) — Fully isolated `PORTAGE_OVERRIDE_EPREFIX` synthetic repo, aged VDB, local `$PKGDIR`, and localhost HTTP `PORTAGE_BINHOST` matrix testing solver flag interactions (`--dynamic-deps`, `--with-bdeps`, `--rebuilt-binaries`, `--binpkg-changed-deps`, `--binpkg-respect-use`, blocker safety, `||` in-graph preference, and `:=` sub-slot cascades) with zero host leakage.

See [docs/ARCHITECTURE.md](ARCHITECTURE.md#7-portage-parity--ci) for instructions on running the differential parity suite locally.
