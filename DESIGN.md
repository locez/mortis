# mortis — Design RFC

Status: Phase 1 (`mortis fetch`) in progress. Phases 2–3 are roadmap only;
their crates do not exist yet on purpose.

## 1. Goal

A modern Gentoo Portage frontend in Rust with a **hybrid** architecture:
pure-Rust metadata, solving and fetching, while source builds stay delegated
to Portage's own `ebuild(1)`. Every on-disk artifact stays 100 % Portage
compatible (`/var/db/pkg`, `PKGDIR` `.gpkg.tar` + `Packages`, `DISTDIR` incl.
mirror `layout.conf` `filename-hash`/`content-hash`, `.<file>.portage_lockfile`
locks), so
native `emerge` can coexist with or take over from mortis at any time.

## 2. Hard rules

1. **Standalone & generic.** No dependency on any distro tooling beyond
   Portage itself. Drivable by other tools via `--config-root <dir>`,
   `--plan <file|->` and `--json` (versioned wire contract, §5).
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
| L0 | `mortis-pms` | Minimal PMS: `Cpv`, `Version` parsing + ordering. |
| L0 | `mortis-plan` | Versioned serde wire contract: `FetchManifest`, `FetchReport`, `PlanSource` seam. |
| L1 | `mortis-store` | On-disk readers: `layout.conf`, `Manifest`, binhost `Packages`, digests, Portage-compatible locks, GnuPG keybox/keyring, `SignatureVerifier` seam (rpgp provider), gpkg verification. |
| L2 | `mortis-fetch` | Async engine: `Transport` seam (hyper + rustls/ring provider), keyed fetch plan, scheduler. |
| bin | `mortis-cli` | `mortis` binary: argument parsing, Portage probe (`PlanSource`), wiring. |

Dependencies only point downward (L0 → L1 → L2 → cli); crates within a
layer never import each other.

```mermaid
flowchart TD
    cli["mortis-cli (bin)"] --> fetch["mortis-fetch (L2)"]
    cli --> store
    cli --> plan
    cli --> kernel
    fetch --> store["mortis-store (L1)"]
    fetch --> plan["mortis-plan (L0)"]
    fetch --> kernel["mortis-kernel (L0)"]
    store --> pms["mortis-pms (L0)"]
    store --> plan
    probe["Portage probe (python3 + portage API)"] -. "FetchManifest JSON" .-> cli
```

## 4. Cordis mapping

| Primitive | Kernel API | Use in mortis |
| --- | --- | --- |
| Revertible typed effects | `Effect`, `EffectKey`, `EffectPlan::insert` | One `FetchEffect` per destination path. Two packages referencing the same distfile with identical size/digests merge owners; differing digests abort the plan with `EffectCollision` before any I/O. The same plan feeds `--dry-run` and the real run. |
| Revertible apply | `Journal::{record, commit, rollback}` | Undo actions (e.g. restoring a set-aside existing file if no verified replacement lands) run LIFO on failure. |
| Reactive coeffects | `Capabilities::{provide, inject, optional}`, `CapId`, `Fiber`, `weave` | The CLI wires fibers (e.g. keyring → `Arc<dyn SignatureVerifier>` only when a GnuPG home with keys exists; progress → `Arc<dyn EventSink>`) and `weave` runs them providers-first in a deterministic order, rejecting missing providers, duplicates and cycles before anything runs. The engine reads the context: absent verifier ⇒ `if_present` binpkgs degrade to digest-only, `required` binpkgs are `invalid`. |
| Three-role seams | traits at module boundaries | `PlanSource` (plan) — probe / file / future resolver; `Transport` (fetch) — HTTP / test mock; `EventSink` (fetch) — TTY progress / silent; `SignatureVerifier` (store) — rpgp / test mock. Consumers depend on the trait only. |

## 5. Phase 1 — `mortis fetch`

```
mortis fetch [--config-root DIR] [--plan FILE|-] [--emit-plan] [--dry-run]
             [--jobs N] [--json] [ATOM|@SET ...]
```

1. **Plan.** Either read a `FetchManifest` (`--plan`) or run the Portage
   probe: an embedded Python script using the installed Portage API with
   `PORTAGE_CONFIGROOT` = `--config-root`. It computes the merge list for the
   given atoms like `emerge -p` (honoring binhost settings), then emits:
   settings (`DISTDIR`, `PKGDIR`, `GENTOO_MIRRORS`, `local` mirrors, GnuPG dir), every distfile (USE-evaluated `SRC_URI`,
   `->` renames resolved, `mirror://` third-party mirrors expanded, Manifest
   size + digests, `RESTRICT` fetch/mirror/primaryuri, owning CPVs) and every
   binpkg to download (CPV, `BUILD_ID`, remote URIs, `PKGDIR`-relative path,
   `Packages` size/MD5/SHA1/… and `_mtime_`, resolved signature policy). `--emit-plan` prints it.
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
3. **Execute.** Bounded global and per-host concurrency; files already
   present and verified are skipped (`present`). Local `DISTDIR` is always
   flat. Distfiles stream into `DISTDIR/<file>.__download__` under the lock
   `DISTDIR/.<file>.portage_lockfile`; binpkgs into `<dest>.partial` under
   `.<dest-name>.partial.portage_lockfile` (Linux OFD `fcntl` locks, which
   conflict with Portage's `lockf`). Hashing happens on the fly
   (`MultiHasher`), `Range` resumes partial files, failures retry then fall
   back to the next candidate (Portage's checksum-failure limits honored),
   and the final rename happens only after size + digest checks. gpkg
   signatures are verified before rename for `required` *and* `if_present`
   binpkgs (`if_present` accepts an unsigned package). A landed binpkg's
   mtime is set to the index `_mtime_` so Portage's bintree reuses it; the
   CLI then registers it through Portage's own `bintree.inject`.
4. **Report.** A `FetchReport` (`schema_version = 1`) — one `ItemReport`
   per effect: `present | fetched | planned | restricted | invalid | failed`, bytes,
   URI, message. Human summary on stderr, JSON on stdout with `--json`. Exit
   status 0 iff `is_success()`.

A subsequent `emerge` finds every distfile and binpkg in place, verified.

### Wire contract rules

`schema_version` is bumped on any incompatible change; additive optional
fields use `#[serde(default)]`. Digests are keyed by Portage hash names
(`BLAKE2B`, `SHA512`, `SHA1`, `MD5`, …) with lowercase hex values.

## 6. Phase 2 roadmap — `mortis resolve` (read-only `-pv`)

New crates (only when Phase 2 starts): `mortis-repo` (L1: md5-cache /
`metadata/md5-cache`, profiles, `/etc/portage` package.* files, VDB reader),
`mortis-solve` (L2: `resolvo` provider). Modeling rules:

- One solvable per (CPV, repo/binpkg instance); version order from
  `mortis-pms`; `SLOT`/`SUBSLOT` modeled by naming the solvable set
  `cat/pkg:slot` so different slots co-install while one slot is exclusive.
- USE is fixed before solving (profile + config + `package.use`); `REQUIRED_USE`
  violations filter candidates; USE-conditional deps are pre-evaluated.
  `||` groups become a virtual requirement with ordered alternatives.
- Blockers (`!`/`!!`) become `constrains`/exclusions; installed (VDB) and
  binpkg candidates get preference via candidate ordering, not hacks.
- Output: the same merge order and annotations as `emerge -pv`, plus a
  `FetchManifest`, so Phase 1 can consume solver output directly.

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
- Pure Rust: rustls + `ring` (no aws-lc/cmake), RustCrypto digests on the
  `digest 0.10` line shared with `pgp`, `pgp` (rpgp) behind
  `SignatureVerifier`, `lexopt` instead of clap derive, hand-written error
  enums (no `thiserror`). Transitive proc-macros come only from `serde` and
  `pgp`'s dependency tree.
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
