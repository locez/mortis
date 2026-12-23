# mortis — Design RFC

Status: Phase 1 (`mortis fetch`) complete; Phase 2 (`mortis resolve` + native
`FetchManifest` bridge) in progress. Phase 3 (exec/merge) is roadmap only;
its crate does not exist yet on purpose.

## 1. Goal

A modern Gentoo Portage frontend in Rust with a **hybrid** architecture:
pure-Rust metadata, solving and fetching, while source builds stay delegated
to Portage's own `ebuild(1)`. Every on-disk artifact stays 100 % Portage
compatible (`/var/db/pkg`, `PKGDIR` `.gpkg.tar` + `Packages`, `DISTDIR` incl.
mirror `layout.conf` `filename-hash`/`content-hash`, `.<file>.portage_lockfile`
locks), so native `emerge` can coexist with or take over from mortis at any
time.

## 2. Hard rules

1. **Standalone & generic.** No dependency on any distro tooling beyond
   Portage itself. Drivable by other tools via `--config-root <dir>`,
   `--root <dir>`, `--repo-override <name>=<path>`, `--plan <file|->` and
   `--json` (versioned wire contract, §5–§6).
2. **Pure tests.** Unit/integration tests use static fixtures and in-process
   mock servers only. No VM/container/Stage3/ZFS harnesses, no root.
3. **Supply-chain cooldown.** Every crate version in `Cargo.lock` was
   published ≥ 15 days before locking and is not yanked (§8).
4. **Cordis architecture** (§4): keyed revertible effects, reactive
   coeffects, three-role seams; small, domain-free kernel.
5. **Lean diffs.** No speculative code, no duplicated blocks, files
   < ~800 lines, `rustfmt` + `clippy -D warnings` clean, edition 2024.

## 3. Layers and crate DAG

| Layer | Crate | Role |
| --- | --- | --- |
| L0 | `mortis-kernel` | Cordis primitives (effects, journal, coeffects). Zero deps, zero Gentoo strings. |
| L0 | `mortis-pms` | Pure-Rust PMS EAPI 0–8 grammar & AST (`Cpn`, `Cpv`, `Version`, `Slot`/`SlotDep`, `UseDep`, `Blocker`, `DepAtom`, `DepExpr`, `RequiredUseExpr`, `Keyword`, `IuseEntry`). Zero deps. |
| L0 | `mortis-plan` | Versioned serde wire contract (`schema_version = 1`): `FetchManifest`, `FetchReport`, `ResolveRequest`, `ResolvePlan`, `ConflictReport`; `PlanSource` & `Resolver` seams. |
| L1 | `mortis-store` | Portage-compatible on-disk readers: `layout.conf`, `Manifest`, binhost `Packages`, digests, locks, GnuPG keybox/keyring, `SignatureVerifier` seam (rpgp), gpkg verification; plus cascading config/profiles, parallel `md5-cache` + `/var/cache/edb/dep` loader, VDB reader, and PMS `USE_ORDER` evaluator. |
| L2 | `mortis-fetch` | Async prefetch engine: `Transport` seam (hyper + rustls/ring), `EventSink` seam, keyed fetch plan, AIMD scheduler. |
| L2 | `mortis-solver` | Pure-Rust `resolvo` SAT dependency solver (Stage A), 5-class DAG merge-order scheduler (Stage B), and `NativePlanSource` (`impl PlanSource`). |
| bin | `mortis-cli` | `mortis` binary (`fetch`, `resolve`): `lexopt` CLI, Portage probe (`PlanSource`), Cordis `weave` wiring. |

Dependencies only point downward (L0 → L1 → L2 → cli); crates within a
layer never import each other (`mortis-fetch` and `mortis-solver` are
siblings and stay decoupled via `mortis-plan`).

```mermaid
flowchart TD
    cli["mortis-cli (bin)"] --> fetch["mortis-fetch (L2)"]
    cli --> solver["mortis-solver (L2)"]
    cli --> store
    cli --> plan
    cli --> kernel
    fetch --> store["mortis-store (L1)"]
    fetch --> plan["mortis-plan (L0)"]
    fetch --> kernel["mortis-kernel (L0)"]
    solver --> store
    solver --> plan
    solver --> pms["mortis-pms (L0)"]
    solver --> kernel
    store --> pms
    store --> plan
    probe["Portage probe (python3 + portage API)"] -. "FetchManifest JSON" .-> cli
    solver -. "NativePlanSource (PlanSource seam)" .-> plan
```

## 4. Cordis mapping

| Primitive | Kernel API | Use in mortis |
| --- | --- | --- |
| Revertible typed effects | `Effect`, `EffectKey`, `EffectPlan::insert` | One `FetchEffect` per destination path. Two packages referencing the same distfile with identical size/digests/signature/mtime merge owners; conflicting content aborts the plan with `EffectCollision` before any I/O. The same plan feeds `--dry-run` and the real run. |
| Revertible apply | `Journal::{record, commit, rollback}` | Undo actions (e.g. restoring a set-aside existing file if no verified replacement lands) run LIFO on failure. |
| Reactive coeffects | `Capabilities::{provide, inject, optional}`, `CapId`, `Fiber`, `weave` | The CLI wires fibers (e.g. keyring → `Arc<dyn SignatureVerifier>` only when a GnuPG home with keys exists; progress → `Arc<dyn EventSink>`) and `weave` runs them providers-first in a deterministic order, rejecting missing providers, duplicates and cycles before anything runs. The engine reads the context: absent verifier ⇒ `if_present` binpkgs degrade to digest-only, `required` binpkgs are `invalid`. |
| Three-role seams | traits at module boundaries | `PlanSource` (plan) — Portage probe / JSON file / `NativePlanSource`; `Resolver` (plan) — `mortis-solver::Engine` / mock; `Transport` (fetch) — HTTP / test mock; `EventSink` (fetch) — TTY progress / NDJSON / silent; `SignatureVerifier` (store) — rpgp / test mock. Consumers depend on the trait only. |

## 5. Phase 1 — `mortis fetch`

```
mortis fetch [--config-root DIR] [--plan FILE|-] [--solver portage|native | --native]
             [--emit-plan] [--dry-run] [--jobs N] [--per-host N]
             [--distdir DIR] [--pkgdir DIR] [--json | --ndjson] [--] [ATOM|@SET ...]
```

1. **Plan.** Read a `FetchManifest` via any `PlanSource` provider: a JSON
   file/stdin (`--plan`), the embedded Portage Python probe
   (`--solver=portage`, honoring `PORTAGE_CONFIGROOT`), or the pure-Rust
   `mortis_solver::NativePlanSource` (`--solver=native` / `--native`, §6).
   The manifest carries settings (`DISTDIR`, `PKGDIR`, `GENTOO_MIRRORS`,
   `local` mirrors, GnuPG dir), distfiles (USE-evaluated `SRC_URI`, `->`
   renames resolved, `mirror://` third-party mirrors expanded, Manifest size
   + digests, `RESTRICT` fetch/mirror/primaryuri, owning CPVs), and remote
   binpkgs (CPV, `BUILD_ID`, remote URIs, `PKGDIR`-relative or absolute
   `location` path, `Packages` size/MD5/SHA1/… and `_mtime_`, resolved
   signature policy). `--emit-plan` prints it.
2. **Plan effects.** `mortis-fetch` folds the manifest into an
   `EffectPlan<FetchEffect>` keyed by absolute destination path. Candidate
   URLs follow Portage `fetch()` order. `uris` already holds the upstream
   URIs plus expanded third-party `mirror://` URIs and EAPI 8
   `fetch+`/`mirror+` overrides, in Portage's order. Mirror lists use
   `<mirror>/distfiles/<path>` (path from that mirror's `distfiles/layout.conf`:
   flat, `filename-hash` or `content-hash`; flat on error). Default:
   `local_mirrors` (`/etc/portage/mirrors` `local`, always allowed) then
   `GENTOO_MIRRORS`, then `uris`. `RESTRICT=primaryuri`: `uris` first, then
   `local_mirrors` and `GENTOO_MIRRORS`. `RESTRICT=mirror` or `fetch`:
   `GENTOO_MIRRORS` skipped (`local_mirrors` and third-party/override entries
   in `uris` are kept). For `RESTRICT=fetch`, `uris` holds only
   override-allowed URIs: if neither `local_mirrors` nor `uris` yields the
   file, a missing file is reported `restricted`.
3. **Execute.** Bounded global and per-host concurrency (with AIMD backoff on
   429/503); files already present and verified are skipped (`present`). Local
   `DISTDIR` is always flat. Distfiles stream into `DISTDIR/<file>.__download__`
   under the lock `DISTDIR/.<file>.portage_lockfile`; binpkgs into
   `<dest>.partial` under `.<dest-name>.partial.portage_lockfile` (Linux OFD
   `fcntl` locks, which conflict with Portage's `lockf`). Hashing happens on
   the fly (`MultiHasher`), `Range` resumes partial files (with safe ≥ 16 MiB
   ranged chunking when `Accept-Ranges: bytes` + strong ETag/`If-Range` are
   present), failures retry then fall back to the next candidate (Portage's
   checksum-failure limits honored), and atomic rename happens only after
   size + digest checks. gpkg signatures are verified before rename for
   `required` *and* `if_present` binpkgs (`if_present` accepts an unsigned
   package). A landed binpkg's mtime is set to `_mtime_` so Portage's bintree
   reuses it; the CLI then registers `PKGDIR` binpkgs through Portage's own
   `bintree.inject`.
4. **Report.** A `FetchReport` (`schema_version = 1`) — one `ItemReport`
   per effect: `present | fetched | planned | restricted | invalid | failed`,
   bytes, URI, message. Human summary on stderr, JSON on stdout with
   `--json`. Exit status 0 iff `is_success()` (3 = `RESTRICT=fetch`,
   4 = verification `invalid`).

A subsequent `emerge` finds every distfile and binpkg in place, verified.

### Wire contract rules

`schema_version` is bumped on any incompatible change; additive optional
fields use `#[serde(default)]`. Digests are keyed by Portage hash names
(`BLAKE2B`, `SHA512`, `SHA1`, `MD5`, …) with lowercase hex values.

## 6. Phase 2 — `mortis resolve` & native `FetchManifest` bridge

```
mortis resolve [-uDNUkgG1e] [--with-bdeps=y|n] [--noreplace] [--changed-slot]
               [--binpkg-respect-use=y|n] [--config-root DIR] [--root DIR]
               [--repo-override NAME=PATH]... [--json] [--] [ATOM|@SET ...]
```

Phase 1 profiling showed Portage's Python `backtrack_depgraph` accounts for
~98 % of cold `-uDN @world` wall time (~20.8 s vs ~0.16 s in Rust). Phase 2
replaces it with a pure-Rust store loader + `resolvo` SAT solver while
staying 100 % compatible with Portage's on-disk configuration, caches and
VDB.

### 6.1 Store layer (`mortis-store`)

- **Configuration & cascading profiles (`config.rs`)**: Reads `make.globals`,
  `repos.conf`, `binrepos.conf`, `make.conf` (quotes, comments, continuations,
  `${VAR}` expansion, incremental stacking), recursive `make.profile` `parent`
  DAG (relative and cross-repo `repo:relpath` parents, cycle guard, diamond
  deduplication, EAPI 7+ `@profile` bare atoms, `/etc/portage/profile/`),
  `/etc/portage/package.*` + `env/` + `mirrors` + `sets.conf`,
  `profiles/license_groups`, `profiles/thirdpartymirrors`, and sets
  (`@system`, `@profile`, `@selected`, `@world`, `@installed`,
  `@preserved-rebuild`). Honors `--config-root`, `--root`, and repeatable
  `--repo-override <name>=<path>`.
- **Parallel repository cache loader (`cache.rs`, `std::thread::scope`)**:
  Reads `<repo>/metadata/md5-cache/<cat>/<pf>` when present. Overlays often
  lack an in-tree `metadata/md5-cache`; for those, `cache.rs` falls back
  seamlessly to `<root>/var/cache/edb/dep/<repo_location_rel>/<cat>/<pf>`
  (identical `KEY=VALUE` format) while verifying the corresponding `.ebuild`
  still exists on disk so deleted overlay ebuilds are never resurrected as
  ghosts.
- **Parallel VDB reader (`vdb.rs`, `std::thread::scope`)**: Reads
  `<root>/var/db/pkg/<cat>/<pf>/metadata` (`#format=1` + `#dir_mtime=<ns>`)
  in one read when `#dir_mtime` matches the directory's current mtime,
  falling back automatically to individual VDB files when absent or stale.
- **PMS `USE_ORDER` & visibility evaluator (`use_eval.rs`)**: Exact
  `USE_ORDER` (`env:pkg:conf:defaults:pkginternal:features:repo:env.d`),
  profile-driven `USE_EXPAND` / `USE_EXPAND_HIDDEN` / `USE_EXPAND_UNPREFIXED`
  / `USE_EXPAND_IMPLICIT`, normalized `IUSE_EFFECTIVE`, cascading
  `use.{force,mask,stable.*}` & `package.use.*`, `REQUIRED_USE`,
  `ACCEPT_KEYWORDS`, `ACCEPT_LICENSE` (`@GROUP` expansion), and
  `package.mask`/`unmask`.

### 6.2 Stage A — `resolvo` Lazy CDCL Provider (`mortis-solver`)

Five Day-1 PMS invariants are enforced unconditionally:

1. **Fixed USE & upfront `REQUIRED_USE`**. USE flags are never free SAT
   variables. Each candidate's effective USE is computed deterministically
   before solving; candidates failing `REQUIRED_USE`, `package.mask`,
   `ACCEPT_KEYWORDS`, `ACCEPT_LICENSE`, or `--binpkg-respect-use` are placed
   in `Candidates.excluded` with structured `ExclusionReason` so
   `resolvo::Problem` generates actionable `ConflictReport` trees.
2. **`NameId = (Cpn, Slot)` & multi-variant `SolvableId`**. Solvable sets
   are keyed by `(cat/pkg, SLOT)` (`allow_multiple = false`), letting
   multi-slot packages (`python:3.12` + `3.13`, `llvm:18` + `19`) coexist
   while intra-slot versions stay mutually exclusive. Unslotted deps matching
   multiple slots encode as `Requirement::Union`. Per slot, distinct
   `SolvableId` variants represent `Vdb(cpv)`, `Binpkg(cpv, build_id)`, and
   `Ebuild(cpv, repo)`. Orphaned VDB packages have only `Vdb`. `Binpkg`
   requires `IDEPEND + RDEPEND + PDEPEND` (never dropping `IDEPEND`).
   Sub-slot `:=` rebuilds fall out naturally when a VDB's bound `RDEPEND`
   (`B:0/75=`) conflicts with upgraded `B:0/76`.
3. **Asymmetric `|| ( )` & nested conjunctions**. `|| ( ( a b ) c )` uses
   auxiliary synthetic `AnyOf` `NameId`s whose branches are ordered by
   Portage preference (installed VDB > already pulled > binpkg when `-k`/`-g`
   > strict leftmost) with top branch `favored`, plus a post-solve
   preference-tightening pass guarding against CDCL VSIDS drift.
4. **Soft `!` vs hard `!!` blockers & optional non-root VDB**. Blockers
   encode via `KnownDependencies::constrains` (exempting self-blocks like
   `!<cat/A-2` on `A-2`). Non-root VDB packages are favored/optional, never
   hard SAT roots, so obsolete blocked packages uninstall cleanly
   (`[blocks b]`).
5. **Traversal & ranking semantics**. Full support for `-u`, `-D`, `-N`
   (normalized `IUSE_EFFECTIVE`), `-U`, `--with-bdeps=y|n`, `--noreplace`,
   `--changed-slot`, `-k`/`-g`/`-G`, `--binpkg-respect-use`, `-1`, `-e`,
   repo priority, VDB repo affinity, and target sets.

### 6.3 Stage B — 5-Class DAG & Cycle Breaker

A typed dependency graph (`BDEPEND`, `DEPEND`, `IDEPEND`, `RDEPEND`,
`PDEPEND`, `HardBlocker`, `SoftBlocker`) applies **VDB-satisfaction
relaxation** (edges already satisfied by currently installed VDB do not form
upgrade cycles), then runs Tarjan SCC + tiered cycle breaking
(`PDEPEND`/`SoftBlocker` first, then `RDEPEND`; strict `BDEPEND ∪ DEPEND ∪
IDEPEND ∪ HardBlocker` cycles surface as `ConflictReason::Cycle`). Output is
a deterministic `ResolvePlan` (`schema_version = 1`) with `ResolveStats`
(`load_ms`, `solve_ms`, `order_ms`, `vdb_pkgs`, `repo_pkgs`).

### 6.4 Native `FetchManifest` bridge

`mortis_solver::NativePlanSource` implements `mortis_plan::PlanSource`,
turning a solved `ResolvePlan` plus `mortis-store` (`Manifest`,
`thirdpartymirrors`, `Packages`, config) directly into a `FetchManifest`.
`mortis fetch --native` plugs it into `mortis-fetch` with zero changes to
the fetch engine.

## 7. Phase 3 roadmap — exec / merge

`mortis-exec` (L2) DAG scheduler over the solved plan. Source builds are
**delegated** to `ebuild <ebuild> clean setup unpack prepare configure
compile test install` (never `ebuild merge`/`qmerge`); mortis then performs
the merge itself — or produces a gpkg via Portage and installs it — writing
`/var/db/pkg` entries, CONTENTS and world/set files in Portage's exact
formats, using kernel effects + journal for revertible, collision-checked
file installation. Binpkgs install directly. No phase may rely on mortis-only
state; Portage remains able to read and repair everything.

## 8. Dependency policy

- Minimal crates, `default-features = false`, only needed features; exact
  `=x.y.z` pins in root `[workspace.dependencies]`; workers request new deps
  from the architect.
- Pure Rust: `resolvo = "=0.13.0"` (`default-features = false`) for CDCL SAT
  solving, `std::thread::scope` for parallel store I/O (no `rayon`),
  hand-written recursive-descent PMS parsers (no `winnow`), rustls + `ring`
  (no aws-lc/cmake), RustCrypto digests on the `digest 0.10` line shared with
  `pgp`, `pgp` (rpgp) behind `SignatureVerifier`, `lexopt` instead of clap
  derive, hand-written error enums (no `thiserror`). Transitive proc-macros
  come only from `serde`, `pgp`, and `resolvo` (`futures-macro`,
  `tracing-attributes`).
- Lockfile resolution is time-limited at the source: cargo 1.99 supports
  `--publish-time` on `generate-lockfile` as an unstable flag, enabled on the
  stable toolchain with `RUSTC_BOOTSTRAP=1` (this affects resolution only,
  never compilation):

  ```sh
  RUSTC_BOOTSTRAP=1 cargo generate-lockfile -Zunstable-options \
      --publish-time <today-15d>T00:00:00Z
  ```

  Index entries without `pubtime` (very old releases) are accepted by cargo,
  so `scripts/check-cooldown.py` re-verifies every locked version against the
  crates.io API (publish date and yank state) and fails on violations.
  Fallback for individual crates: `cargo update -p <crate> --precise <ver>`.
