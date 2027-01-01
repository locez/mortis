# mortis — Portage Compatibility & Design Boundaries

`mortis` maintains **100% on-disk compatibility with modern Portage**, so `emerge` can inspect, resume, or take over at any time without migration. At the same time, `mortis` ships cleaner defaults, safer guardrails, and deliberately rejects legacy Portage bloat.

[§5](#5-intentional-non-goals--anti-patterns) is a standing contract for both users and contributors: every rejected quirk and anti-pattern listed there is intentional.

## 1. Shared On-Disk State

Every persistent file `mortis` reads or writes matches modern Portage natively:

- **`/var/db/pkg` (VDB)**
  - Reads and writes consolidated `#format=1` `metadata` (with `#dir_mtime`) alongside legacy per-key VDB files (`NEEDED.ELF.2`, `SIZE`, `BINPKGMD5`, `COUNTER`, `CHOST`, `PROVIDES`, `REQUIRES`).
  - Skips `-MERGING-*` staging directories, deduplicates coexisting same-slot entries by strictly highest `COUNTER`, and validates `CHOST` against `ACCEPT_CHOSTS`.
  - Coerces corrupt non-empty `SLOT` to `"0"` with a warning, invalidates corrupt `*DEPEND` for replacement, and recomputes effective `IUSE` from active profile + `IUSE` + EAPI 5+ built `USE` (ignoring stale `IUSE_EFFECTIVE`).
- **`CONTENTS` & filesystem merge**
  - Emits Portage-exact `CONTENTS` (`dir`, `obj`, `sym`, `fif`, `dev`) with merged-usr duplicate and parent-inode reconciliation, `UNINSTALL_IGNORE`, and directory-symlink unmerge protection.
  - Preserves SUID/SGID (`lchown` before `chmod` + hardlink security checks), xattrs, and intra-package hardlinks; checks read-only mounts and `PORTAGE_PACKAGE_EMPTY_ABORT`.
  - Honors `FEATURES=merge-sync`, `suidctl`, `selinux`, and `packdebug`, and delegates `unmerge-backup` and `downgrade-backup` transparently to Portage.
- **`CONFIG_PROTECT` & `confmem`**
  - Performs 3-way MD5 protection honoring `CONFIG_PROTECT` (including regular-file-over-directory and `EPREFIX`-rooted paths) and `CONFIG_PROTECT_MASK`.
  - Maintains `/var/lib/portage/config` (`confmem`) and deduplicated `._cfgNNNN_` files for `dispatch-conf` / `etc-update`.
- **`preserved_libs_registry`**
  - Tracks ELF32/ELF64 dynamic symbols, `ld.so.conf`, and `DT_RUNPATH` natively in Rust.
  - Preserves SONAME symlinks (ignoring redirected symlinks per Gentoo bug #406837), hardlinked aliases, and transitive cross-package consumers.
  - Refreshes `env-update` before pruning when `env.d` changed, updates VDB `CONTENTS`, and feeds `@preserved-rebuild`.
- **Advisory locks**
  - Uses Linux OFD `fcntl` locks interlocking cleanly with Portage's `fcntl.lockf`: `.portage_lockfile` (`0660`, `portage` group) on distfiles, binpkgs, `$PKGDIR/Packages`, VDB transactions, `@world`/`world_sets`, `mtimedb`, and repo sync.
  - Uses direct target-file locks on `emerge.log`, `confmem`, and `preserved_libs_registry`.
  - Lock acquisition strictly follows `confmem -> preserved_libs_registry -> vdb_dir`, and all locks are released before ebuild phase hooks, `env-update`, or `ldconfig`.
- **`DISTDIR`, `PKGDIR`, GPKG & `Packages`**
  - Uses flat `DISTDIR` (`<file>.__download__`), mirror `layout.conf`, and `.gpkg.tar` (`gpkg-1`) with pure-Rust OpenPGP verification (`pubring.kbx` / `pubring.gpg`) enforced before legacy `.tbz2` delegation (including per-package `package.env` `FEATURES`).
  - Default `verify-signature = true` / `FEATURES="binpkg-request-signature"` enforces `gpkg`-only (rejecting `.tbz2` and PATH-less legacy stanzas) without rejecting unsigned remote `Packages` indexes.
  - Clearsigned `Packages` indexes always verify fail-closed unless `binpkg-ignore-signature` or `verify-signature = false` is set.
  - Supports `file://` and bare-path binhosts, multi-binhost `(priority, name)` and 5-tuple `(cpv, build_id, size, build_time, mtime)` deduplication, and local `$PKGDIR` metadata fallback under `-pkgdir-index-trusted`.
  - Checks `USER_PATCHES` SHA-256 digests against `/etc/portage/patches`, updates `$PKGDIR/Packages` under OFD lock, and builds binary packages via `ebuild` `package` under `FEATURES=buildpkg`/`buildsyspkg`.
- **Gentoo Prefix (`EPREFIX` / `PORTAGE_OVERRIDE_EPREFIX`)**
  - Full `eroot` parity across store, solver, merge, CLI queries, `doctor`, `prune`, `sync`, `emerge.log`, and `mtimedb`.
  - Validates binpkg `EPREFIX` and rejects `EPREFIX` inside config files (environment only).
  - Looks up global `/usr/share/portage/config` in `<config_root> -> <PORTAGE_OVERRIDE_EPREFIX> -> /` order and defaults `config_root` from `PORTAGE_OVERRIDE_EPREFIX` when `--config-root` / `PORTAGE_CONFIGROOT` are unset.
  - Routes EAPI 0–6 `DEPEND` to `BROOT` and defaults `PORTAGE_DEPCACHEDIR` to `<host_eprefix>/var/cache/edb/dep` under `ROOT != /`.
- **`profiles/updates` (`move`/`slotmove`)**
  - Applies `<repo>/profiles/updates/<Q>Q-<YYYY>` chronologically in memory across SAT resolution, `depclean`, `why`, sets, subslots, blockers, `/etc/portage/package.*` + `/etc/portage/profile/package.*`, and native merge slot replacements.
  - Preserves `mtimedb["updates"]` verbatim; on-disk VDB, `@world`, and `package.*` rewrites remain with `emerge`/`emaint`.
  - Unqualified roots follow the best installed match across original and updated names/slots (falling back to the installed name on version bumps or new slots).
  - Fresh targets without an installed match retain their name; slot-qualified roots track multiple slots independently; retired origins fall back to main-repository updates.
- **Portage config & metadata cache**
  - Loads `make.globals`, `make.conf` (multiline double-quote folding, fail-closed missing `source`), `binrepos.conf`, and `PORTAGE_BINHOST`.
  - Loads `repos.conf` with path interpolation, `auto-sync`, `volatile`, `sync-*`, `eclass-overrides`, per-repo `usepkg-{exclude,include}`, and QA-only `eapis-banned`.
  - Loads incremental `categories`, cascading `make.profile` `parent` DAGs (`portage-2` gating, `PROFILE_ONLY_VARIABLES`, `USE_ORDER`), and `/etc/portage/{package.*,env,license_groups,mirrors,sets,sets.conf}`.
  - Reads `metadata/md5-cache` and `/var/cache/edb/dep` with lazy `_md5_`/`_eclasses_`, ghost, and new-ebuild validation plus on-demand Portage hydration for uncached overlays.
- **Repository sync & `postsync.d`**
  - Honors `repos.conf` sync settings (initial clones, Portage-default `--depth 1`, `volatile` convergence, pre-checkout OpenPGP commit verification, rsync MetaManifest verification, `sync-user`).
  - Runs `/etc/portage/repo.postsync.d/*` and global `/etc/portage/postsync.d/*`, and reports an in-memory pre/post upgrade diff without writing extra files.
- **Package sets (`@sets`)**
  - Evaluates core and dynamic sets natively: `@world`, `@system`, `@profile` (incl. EAPI 5 `profile-set`), `@selected*`, `@installed`, `@preserved-rebuild`, `@module-rebuild`, `@live-rebuild`, `@x11-module-rebuild`, `@golang-rebuild`, and `@rust-rebuild`.
  - Supports `sets.conf` (`[DEFAULT]`, `multiset`, `[usersets]`) and nested `/etc/portage/sets/`, aborts SAT on unknown `world_sets` entries, and delegates external sets (`@smart-live-rebuild`, `@security`, etc.) lazily to Portage plugins.
- **`/var/cache/edb/mtimedb` & `/var/log/emerge.log`**
  - Writes tab-indented Portage JSON `mtimedb` live after each merge for bidirectional `--resume` / `--skipfirst`, honoring Portage's `len(mergelist) > 1` `resume_backup` rotation and promoting failed packages to index 0 under parallel builds.
  - Appends `qlop`-compatible `/var/log/emerge.log` entries (including sync completions).
- **`ebuild(1)` & bash phases**
  - Delegates source builds (`pkg_pretend`, `clean..install`, `package`) and declared bash phases (`pkg_setup`, `pkg_preinst`, `pkg_postinst`, `pkg_prerm`, `pkg_postrm`) to Portage. Pass `--merge=portage` anytime for full Portage merging.

## 2. Intentional Differences & Defaults vs `emerge`

Where modern Portage defaults are sound, `mortis` matches them 1:1:

- **Solver defaults:** `--dynamic-deps=y` (overlaying live `EAPI`, `KEYWORDS`, and `*DEPEND`), `--rebuild-if-new-slot=y`, and `--with-bdeps=auto` under `--deep` (`y` on `prune`).
- **Binpkg defaults:** `--binpkg-respect-user-patches=y`, `--binpkg-changed-deps=auto` (`y` unless `-K`/`-G`), and `--getbinpkg=n` overriding `FEATURES="getbinpkg"`.
- **Ranking & safety:** Candidates rank by `(version, repo.priority, repo.name)` DESC; stale uninstalled `@world` atoms warn and continue; `@system`, `@profile`, `@world`, and `!!` hard blockers are never auto-uninstalled.

Intentional differences:

| Area | `mortis` Behavior | How to Match `emerge` / Notes |
| --- | --- | --- |
| **`-C` / `--unmerge`** | **Refused (exit `2`)** to prevent dependency or ABI breakage. | Use reverse-dep-checked `mortis prune <pkg>` (`-c`), or run `emerge -C` directly. |
| **Terminal UI & USE flags** | Diff-only USE flags by default, live TTY dashboard, End-of-Run Summary, `--ask` inspect keys (`v`/`t`/`?`), and non-root `--pretend` prompt. `-t`/`--tree` shows `[nomerge]` context and `(VDB only)` notes. | Pass `-v` (or `EMERGE_DEFAULT_OPTS="--verbose"`) for full `USE` + `USE_EXPAND`. |
| **Native merge & parallelism** | `--merge=native` by default. Build `-j` precedence: `-j N` > bare `-j` (CPUs) > `EMERGE_DEFAULT_OPTS` > auto `1..=8` (cgroup/CPU/RAM/PSI/tmpfs/AIMD jobserver gated; see [SCHEDULER.md](SCHEDULER.md)). `sync` defaults `-j 4`, `fetch` `-j 8`, `--per-host 4`. | Pass `--merge=portage` or `-j1`. |
| **Parallel repo sync** | `mortis sync` / `upgrade --sync` syncs repos concurrently and prints an in-memory post-sync upgrade diff. | Pass `mortis sync -j1` for serial sync. |
| **Non-deep soft blockers** | Upgrades an upgradeable soft-blocked dependency in one pass even without `-uD`. | Matches `emerge -uD1` outcome without a retry. |
| **`--newrepo` sub-slot rebuilds** | Enables selective mode preferring higher repo priority then lexically later repo name (binary-only reinstalls only on same-CPV origin change), and schedules `:=` rebuilds if a repo switch changes sub-slot at the same version. | Deliberate safety improvement over deferring the switch. |
| **Lifecycle hooks** | Optional `<config_root>/etc/mortis/hooks.d/*.conf` hooks. Silent no-op when absent; never runs on read-only queries, `sync`, `config`, or `replay` (full scope table in [HOOKS.md](HOOKS.md#24-opt-outs--command-scope)). | Disable per run with `--no-hooks` or `MORTIS_NO_HOOKS=1`. |

### Autounmask & `zz-mortis`

- `--autounmask-write` targets `/etc/portage/package.{unmask,accept_keywords,license,use}/zz-mortis` (preserving flat-file and symlink layouts with dot-prefixed atomic staging and effective-state deduplication), or delegates to a `config-writer` hook ([docs/HOOKS.md](HOOKS.md)).
- `--autounmask-continue` defaults to **`auto`**: `y` when interactive `--ask` is active (prompting before applying and continuing to merge confirmation), and `n` unattended (writing changes and exiting `1` unless `--autounmask-continue=y` is passed).
- Supports `--autounmask`, `--autounmask-write`, `--autounmask-continue`, `--autounmask-license` (default `y`), `--autounmask-keep-masks`, `--autounmask-keep-keywords`, `--autounmask-use`, `--autounmask-unrestricted-atoms`, and `--autounmask-backtrack`.
- `--autounmask-only` writes or reports fixes without merging packages and exits `0`.
- Continuation loops are bounded to 8 rounds with warm index reuse, contradiction and mixed-UNSAT guards, and explicit prompts/warnings for license acceptances and `|| ( ... )` license choices.

### When to Reach for Native Portage Tools (and Roadmap)

- **Config merges (`CONFIG_PROTECT`):** Run `dispatch-conf` or `etc-update` to merge `._cfgNNNN_` files until a native `cfg-update` lands.
- **Binpkg authoring & admin:** Use `quickpkg` / `emaint binhost` for ad-hoc repacking and index signing, `emerge --info` for system reports, or `emerge -C` for forced unchecked removals.
- **Tracked for future releases:**
  - Opt-in `--ignore-soname-deps=n` binhost ABI SAT (`profiles/soname.provided`); today, `mortis` enforces shared-library safety via depclean lib checks and `@preserved-rebuild`.
  - Full `crossdev` multi-root `BROOT`/`SYSROOT`/`ESYSROOT` (`--sysroot`, `--root-deps`) merge planning; today, `mortis` supports `--root`, `--config-root`, Gentoo Prefix, and EAPI 0–6 `DEPEND` -> `BROOT`.

## 3. Package Filters & Binary Packages

All six package filter flags work on `resolve`, `weave`, `upgrade`, and native `fetch` (`--exclude` also works on `prune`):

- **`--exclude <ATOM>`**
  - Excludes matching repo ebuilds and binpkgs while exempting matching installed VDB packages from upgrades and rebuilds.
  - Under `--emptytree`, excluded VDB packages still have their dependencies traversed and rebuilt as under `--deep`. Required uninstalled matches fail with unfixable UNSAT.
- **`--usepkg-exclude` & `--usepkg-include`** (gates local `$PKGDIR` and remote binpkgs)
  - Exact-identical canonical atoms in both flags cancel out with a warning.
  - Per-repo `repos.conf` `usepkg-exclude` / `usepkg-include` entries interact symmetrically with CLI overrides (CLI cancels conflicting repo rules with a warning; surviving repo rules merge `::repo`-scoped into the global lists).
  - Exclude wins over non-identical include: a binpkg is excluded if it matches an exclude rule, or if an include list is non-empty and it does not match.
  - Excluded binpkgs fall back to source unless `-K`/`-G` (`--usepkgonly` / `--getbinpkgonly`) is active.
- **`--getbinpkg-exclude` & `--getbinpkg-include`:** Same overlap-cancellation and precedence rules, gating remote binhosts only.
- **`--usepkg-exclude-live[=y|n]`:** Defaults to `n` (matches Portage); when `y`, skips binpkgs declaring `PROPERTIES=live`.
- **Accepted filter atom syntax**
  - Whitespace-separated tokens: bare names (`rust`, `python:3.12`), wildcards (`*/*`, `dev-lang/*`, `app-misc/b*:2`), and slot atoms match Portage, **plus** versioned (`>=cat/pkg-2.0`) and repo-qualified (`*/*::overlay`) atoms.
  - Rejects `@set` (except `prune --exclude`), blockers, USE deps, and unprefixed versions.
- **Binpkg selection & rebuilds**
  - Under `-K`/`-G` with `--binpkg-respect-use` unset, newest `BUILD_TIME` wins, breaking equal-`BUILD_TIME` ties deterministically as `local > binrepo priority DESC > build_id DESC`.
  - `--rebuilt-binaries` defaults to `auto` (active on unlimited `-uDK`/`-uDG` when non-zero `BUILD_TIME` differs from VDB) and is restricted to same-slot replacements ([§5](#5-intentional-non-goals--anti-patterns)).

## 4. CLI Precedence & `EMERGE_DEFAULT_OPTS`

See [README.md](../README.md#command-map) for the subcommand overview and run `mortis <cmd> --help` for the authoritative Common and Advanced option lists.

- **Top-level flag-led routing** (checked before `--` in exact order):
  1. `--config <atom>` -> `config` (delegates one installed package to `emerge --config`, checking Prefix first then non-venv `PATH`; `--pretend`/`--dry-run` rejected)
  2. `-c` / `--depclean` -> `prune`
  3. standalone `--deselect` -> `deselect`
  4. standalone `--sync [repos...]` (without weave-only flags) -> `sync`
  5. `-f` / `--fetchonly` -> `fetch`
  6. search triggers (`-s`/`--search`, `-S`/`--searchdesc`, `-I`/`--installed`, `--upgradable`, `--overlay`, `--repo <NAME>`) -> `search`
  7. all other flag-led invocations (`-pvuDN`, `-auDNG`, `--resume`, etc.) -> `weave`
- **Dual-purpose short flags**
  - `-u`, `-e`, and `-U` keep their `emerge` meanings (`--update`, `--emptytree`, `--changed-use`) at top level and act as search filters (`--upgradable`, `--exact`, `--use`) inside `mortis search` or alongside a top-level search trigger (`mortis -Iu`, `mortis -Ie git`, `mortis -IU wayland`).
  - `-c` is always `--depclean` (`--compact` has no short flag).
- **`search`, `show`, & `replay`**
  - `mortis search` accepts empty queries whenever any filter is active (`-I`, `-u`, `-r`, `--overlay`, `--world`, `-U`); `1..=4` hits auto-expand into multi-slot + USE cards (`>=5` stay compact; override with `-v`, `--compact`, `-q`, `--json`).
  - `mortis show -v <pkg>` appends one-line USE flag descriptions from `profiles/use*.desc`.
  - `mortis resolve` / `prune --dump-snapshot <file>` captures a sanitized offline bundle (`--raw-paths` keeps host paths) that `mortis replay <file>` solves strictly in memory with zero host I/O, ignoring `EMERGE_DEFAULT_OPTS` and hooks.
- **`EMERGE_DEFAULT_OPTS`**
  - Explicit CLI flags always win; bypass entirely with `--ignore-default-opts`.
  - Filter atom lists (`--exclude`, `--usepkg-*`, `--getbinpkg-*`, `--buildpkg-exclude`) prepend `EMERGE_DEFAULT_OPTS` atoms ahead of CLI atoms.
  - Harmless Portage-only options like `--backtrack` are silently ignored in `EMERGE_DEFAULT_OPTS`; explicit CLI `--backtrack=<N>` is validated and prints a one-line notice (suppressed under `-q`) noting that `mortis` uses a complete CDCL SAT solver.

## 5. Intentional Non-Goals & Anti-Patterns

`mortis` uses live modern Portage differential testing as its correctness oracle while **deliberately refusing** to carry deprecated formats, unsafe flags, or accidental Portage bugs. Contributors and coding agents MUST NOT reintroduce any of these:

### Legacy Formats, Config & Metadata

- **No `cache-formats = pms` (`metadata/cache`):** Modern repos use `md5-dict` (`metadata/md5-cache`) or `/var/cache/edb/dep`, with on-demand Portage hydration for uncached overlays.
- **No legacy `profile-formats = pms` quirks:** Targets modern `portage-2`, `profile-bashrcs`, `profile-set`, and `profile-license` profiles (EAPI 5–9).
- **No EAPI < 4 `PROVIDE` virtuals:** Removed in EAPI 4+ (PMS §7.2); modern Gentoo uses `virtual/*` ebuilds.
- **No PMS-invalid `~cat/pkg-1.0-r0` in ebuild `*DEPEND`:** PMS §8.3.1 forbids an explicit `-rN` revision on `~` atoms; `mortis` enforces strict PMS validity on ebuild metadata.
- **No `/etc/env.d` in `USE_ORDER`:** Intentionally a no-op; configure `USE` in `make.conf`, `package.use`, `package.env`, or the process environment.
- **No deprecated `PORTDIR` / `PORTDIR_OVERLAY` / `SYNC` for repo loading:** Repositories come from `repos.conf` (`${PORTDIR}` and `${PORTDIR_OVERLAY}` still expand as string variables inside `make.conf`).
- **No `FETCHCOMMAND` / `RESUMECOMMAND` shell-outs:** HTTP(S) transfers run through the native async `rustls` fetcher rather than shelling out to `wget`, `curl`, or `ssh`.
- **No `ssh://` or `ftp://` binhosts:** `file://` and bare-path binhosts are supported; use HTTPS or `sshfs` + `file://` instead of `ssh://` or plaintext FTP.
- **No `repos.conf` `format = unavailable` or silent repo-name sanitization:** Reject `format = unavailable` and reject invalid repository names per PMS §3.1.5 rather than rewriting them.
- **No duplicate-section `PORTDIR` wipes:** Duplicate INI sections in `repos.conf` merge last-wins (matching `repos.conf/*.conf`) instead of discarding all repositories and falling back to `PORTDIR`.
- **Keep `md5-cache` active unless `volatile = true`:** Portage's unset-`volatile` heuristic outside `/var/db/repos` is sync-only and never disables metadata cache; do not treat unset `volatile` as disabling `md5-cache` (keep lazy `_md5_`/`_eclasses_`, ghost, and new-ebuild validation active).
- **Isolate self-contained `--config-root != /` repositories:** When `--config-root != /` defines its own `[DEFAULT] main-repo` and location without a local `usr/share/portage/config/repos.conf`, keep it isolated from host `/usr/share/portage/config/repos.conf`.
- **No Portage single-quote variable-expansion bug:** Preserve POSIX literal single quotes `'${VAR}'` (e.g. `$ORIGIN`) instead of expanding variables after stripping quotes, and accept POSIX `. file` alongside `source`.
- **Strict quarterly `profiles/updates` filenames:** Require PMS §5.2.9 `<Q>Q-<YYYY>` filenames for deterministic chronological replay.
- **Keep `_darcs` in ignored VCS directories:** Ignore `_darcs` alongside `.git`, `.hg`, `.svn`, `CVS`, `RCS`, `SCCS`, and `.bzr`.
- **Hermetic `PROFILE_ONLY_VARIABLES` baseline:** Provide a built-in default matching `profiles/base/make.defaults`, overridable via `-ARCH` or `-*`.
- **No earliest-wins config tie quirk:** Higher-specificity atoms win identically to Portage, refined with order-independent sub-tiers (`dev-libs/foo* > dev-libs/* > */*`, `::repo > unrepo'd`, `:slot > unslotted`) and predictable last-wins within equal tier.
- **Superset `=cat/pkg-*sub*` version wildcards:** Match Portage 1:1 on valid Portage wildcards while also accepting `.` and `-` substrings (such as `=dev-lang/python-*3.13*`).
- **No per-package `package.env` `ACCEPT_LICENSE` singleton leak:** Global `*/*` `package.env` `ACCEPT_LICENSE` stays 1:1, but per-package `package.env` will not replicate Portage's shared license-manager leak into subsequent packages (use `/etc/portage/package.license`).
- **No parameterized `@set{k=v}` CLI prototype:** Unfinished, undocumented Portage prototype that mutates parser state and breaks multisets; declare named sets in `/etc/portage/sets.conf` or `/etc/portage/sets/`.
- **No `VariableSet` `*DEPEND` `excludes` early-return bug:** Always evaluate `excludes` across all `*DEPEND` atoms regardless of order.

### Solver, Slot & Dependency Quirks

- **No cross-slot older-slot `--rebuilt-binaries` (`[binary NS]`) oscillation:** On unslotted atoms where newer slots lack a USE-matching binpkg, Portage can install an older extra slot alongside the newer installed slot, oscillating endlessly with `depclean`. `mortis` limits `--rebuilt-binaries` to same-slot replacements.
- **No `--emptytree` (without `-u`) redundant older-slot `|| ( ... )` rebuilds:** Prefer an already-in-graph slot over redundantly rebuilding an older installed VDB slot, while still preserving and rebuilding standalone installed alternatives when no sibling branch is in the graph.
- **No overlapping `|| ( ... )` DNF `minimize_slots` new-slot promotion:** Rank each `|| ( ... )` group directly without DNF Cartesian expansion, reusing an installed slot when it satisfies overlapping groups (such as `python-any-r1`) while keeping `-uD`, USE-required new slots, and single-group ascending `|| ( foo:1 foo:2 )` 1:1.
- **No `--dynamic-deps=y` flattening of `|| ( a:0/1= b )` disjunctions:** Rewrite slot-operator bindings in place instead of hoisting `a:0/1=` out as an unconditional dependency.
- **No silent skipping of corrupt `/var/lib/portage/world` lines during `prune`:** Fail closed on malformed `world` entries instead of risking accidental unmerge (valid lines with trailing tokens still parse, and `@world` SAT still warns & continues on valid uninstalled/removed atoms).
- **All-VDB reverse-dependency guard on partial targets:** Partial upgrades (`mortis -u libfoo`) check all installed VDB entries rather than only `@world`-reachable ones, protecting `-1`/oneshot binaries from silent runtime breakage.
- **No speculative no-revbump slot-change probing:** Changing `SLOT`/sub-slot without a revision bump violates Gentoo QA policy; require explicit `--changed-slot`.
- **No dead `USE=multislot` installed-slot fallback:** Obsolete PMS-violating dynamic-`SLOT` hack unused across `::gentoo`.

### Binary Packages & Fetching

- **No `usepkg_exclude` loop-`break` quirk:** Filter each binpkg candidate independently (`continue`), so excluding one binpkg never drops valid older-slot or other-repo binpkgs.
- **No accidental Timsort equal-`BUILD_TIME` binpkg inversion:** Never replicate Portage's tie-breaking inversion that prefers remote or lower-priority binhosts over an identical local `$PKGDIR` archive (see deterministic tie order in [§3](#3-package-filters--binary-packages)).
- **No remote `Packages.gz` 404 probe or stale HTTP `304` TTL:** Fetch plain `Packages` directly without a wasted 404 RTT, renew TTL timestamps on HTTP `304 Not Modified`, and fall back to file `mtime` so clearsigned indexes cache properly.

### CLI & Safety Boundaries

- **No unsafe or low-ROI legacy `emerge` flags:**
  - *Unsafe / graph-breaking:* `-C`/`--unmerge` (refused, exit `2`), `--nodeps` (`-O`), `--onlydeps`, `--ignore-world`, `--implicit-system-deps=n`.
  - *Pre-EAPI-5 / obsolete heuristics:* `--rebuild-if-new-rev`, `--rebuild-if-new-ver`, `--rebuild-if-unbuilt`, `--useoldpkg-atoms`, `--quickpkg-direct`.
  - *Low-ROI niche flags:* `--with-test-deps`, `--use-ebuild-visibility`, `--nobindeps`, `--complete-graph-if-new-ver`, `--complete-graph-if-new-use`, `--changed-deps-report`, `--update-if-installed`.
- **No filesystem path-as-target CLI arguments (`.ebuild`, `/usr/bin/foo`):** Target packages by canonical atom or unambiguous bare name (deprioritizing `acct-group`, `acct-user`, and `virtual` when a unique real package matches); use `mortis belongs <path>` for file ownership.

---

For differential parity verification against live Portage (`scripts/portage-parity.py`) and local test commands, see [docs/ARCHITECTURE.md](ARCHITECTURE.md#6-navigating-the-code--testing).
