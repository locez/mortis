# mortis — Lifecycle Hooks & Config-Writer Protocol

> **Protocol version:** `schema_version = 1`
> **Introduced in:** `mortis v0.4.0`

This document is the formal external protocol reference for `mortis` lifecycle
hooks (`<config_root>/etc/mortis/hooks.d/*.conf`) and structured
`--autounmask-write` delegation (`config-writer`). It defines the normative
discovery, security, wire, CLI, and failure contracts for external control-plane
tools (such as declarative Gentoo host managers, configuration synthesizers, or
audit loggers) and Gentoo users.

For `mortis`'s crate architecture and Portage 3.0.83 on-disk compatibility
contracts, see [docs/ARCHITECTURE.md](ARCHITECTURE.md) and
[docs/COMPATIBILITY.md](COMPATIBILITY.md).

## 1. Purpose & Architectural Boundary

`mortis` is a Portage **execution plane**: it loads Portage configuration,
resolves dependencies via `resolvo`, prefetches distfiles and binary packages,
runs `ebuild(1)` build phases, and merges/unmerges packages while maintaining
100% Portage 3.0.83 on-disk state.

External control-plane tools frequently manage higher-level host intent
(declarative manifests, mixins, overlays, USE policies, or fleet inventories)
and project that state into `/etc/portage` or reconcile post-transaction
changes. `mortis` never hardcodes external orchestrators, host-manager schemas,
or non-Portage configuration formats. All integration crosses a narrow,
versioned boundary:

1. **Discovery & fast-path:** declarative INI manifests under
   `<config_root>/etc/mortis/hooks.d/*.conf` with a pure-Rust `watch`/`stamp`
   `mtime` check (`<0.2 ms` when clean).
2. **Invocation & wire contract:** direct `execve` subprocess invocation (never
   `sh -c`) exchanging UTF-8 JSON objects (`schema_version = 1`) over `stdin`
   and `stdout`, with `stderr` reserved for diagnostics.

`mortis` lifecycle hooks fire at the **transaction boundary** (`pre-resolve`,
`config-writer`, `post-weave`, `post-prune`, `post-deselect`). They complement
— and do not replace — Portage's native hooks:

- Per-package ebuild bash phases (`pkg_setup`, `pkg_preinst`, `pkg_postinst`,
  `pkg_prerm`, `pkg_postrm`) run via Portage whenever declared in
  `DEFINED_PHASES`.
- Repository sync hooks remain governed by Portage's standard
  `/etc/portage/repo.postsync.d/*` (per-repo) and `/etc/portage/postsync.d/*`
  (global, invoked once after repo syncs succeed) — executed by `mortis sync`,
  and by `mortis upgrade --sync` prior to `pre-resolve`.

**Startup, cold-start recovery, and reload idempotency:**

- `mortis` parses CLI arguments into a **pristine pre-`EMERGE_DEFAULT_OPTS`
  snapshot** (retaining which flags were set explicitly on the CLI).
- Basic write-permission preflight is decoupled from Portage configuration
  loading: `mortis` checks writability of `<eroot>/var/db/pkg` (or
  `<root>/var/db/pkg` when configuration has not yet loaded) before failing on
  a missing or broken `/etc/portage`.
- For `mortis upgrade --sync`, repository synchronization (including
  `/etc/portage/repo.postsync.d/*` and `/etc/portage/postsync.d/*`) completes
  before `pre-resolve` hooks run
  (`sync -> pre-resolve -> resolve/autounmask -> weave -> post-weave`).
- If initial Portage configuration loading succeeds, `EMERGE_DEFAULT_OPTS` is
  applied from the pristine CLI snapshot before `pre-resolve`. If initial
  configuration loading fails (for example, a cold-start host with missing
  `/etc/portage`, absent `make.profile`, or broken `make.conf`), `mortis` still
  invokes `pre-resolve` hooks first so a control plane can project
  `/etc/portage` from scratch or repair a broken configuration.
- Whenever any `pre-resolve` hook returns `"changed": true` (or initial
  configuration loading had failed), `mortis` reloads Portage configuration and
  replays `EMERGE_DEFAULT_OPTS` from the pristine CLI baseline — preserving any
  interactive non-root `--pretend` downgrade already chosen during write
  preflight (and re-checking `<eroot>/var/db/pkg` if a non-empty `EPREFIX` was
  loaded). Flags removed from `make.conf` by `pre-resolve` therefore reset
  cleanly instead of leaking across reloads. If Portage configuration still
  fails to load after `pre-resolve`, `mortis` aborts with that error.

```mermaid
flowchart TD
    cli["CLI parse (pristine baseline) + write preflight + best-effort config + optional upgrade --sync"]
    pre["pre-resolve hooks (watch/stamp stat fast-path; runs even on missing/broken config)"]
    reload1["Reload PortageConfig + replay EMERGE_DEFAULT_OPTS from clean baseline if changed=true or cold-start"]
    load["Load RepoIndex, VdbIndex, BinpkgIndex"]
    solve["SAT solve + 5-class DAG schedule"]
    outcome{"Resolution outcome"}
    aw{"Live weave/upgrade + --autounmask-write?"}
    cw["config-writer hook (or built-in zz-mortis writer)"]
    cont{"Continue? (--autounmask-continue)"}
    stop["Emit applied changes and exit 1"]
    reload2["Reload PortageConfig (keep RepoIndex/VdbIndex/BinpkgIndex warm)"]
    exec["Execute wave (fetch + build + merge/unmerge + finalize_wave)"]
    post["post-weave / post-prune hooks"]
    fail["Render ConflictReport and exit 1"]

    cli --> pre
    pre --> reload1
    reload1 --> load
    load --> solve
    solve --> outcome
    outcome -->|"Resolved"| exec
    outcome -->|"Unfixable or Mixed UNSAT"| fail
    outcome -->|"Purely Fixable UNSAT"| aw
    aw -->|"No"| fail
    aw -->|"Yes (max 8 rounds)"| cw
    cw --> cont
    cont -->|"n"| stop
    cont -->|"y"| reload2
    reload2 --> solve
    exec --> post
```

Standalone `mortis --deselect` skips dependency resolution and `pre-resolve`,
validates hook manifests fail-closed before editing `@world`, and invokes
`post-deselect` after live `@world` modification.

## 2. Discovery, INI Manifest Format, & Fast-Path

### 2.1 Discovery & Execution Order

- **Directory:** `<config_root>/etc/mortis/hooks.d/*.conf`, where
  `<config_root>` resolves from `--config-root`, falling back to non-empty
  `PORTAGE_CONFIGROOT`, then `/`.
- **File matching:** Non-recursive scan of `<config_root>/etc/mortis/hooks.d`.
  Only regular files (or symlinks resolving to regular files, subject to
  [Section 2.5](#25-security-checks)) whose basename ends in `.conf`
  (case-sensitive) and does not start with `.` are loaded. Subdirectories (and
  symlinks resolving to subdirectories), dotfiles, and non-`.conf` files
  (`*.conf.bak`, `*.conf.disabled`, `README`) are ignored silently.
- **Missing directory:** If `lstat(<config_root>/etc/mortis/hooks.d)` returns
  `ENOENT` or `ENOTDIR`, discovery is a silent no-op without inspecting
  ancestor directories (see [Section 2.5](#25-security-checks)).
- **Execution order:** Strict byte-wise lexicographic order on filename
  (`10-example-hook.conf`, `20-audit.conf`, `90-notify.conf`). Within an event,
  subscribed hooks execute sequentially in this order.
- **Duplicate `name` handling:** Hook names MUST be unique across all loaded
  manifests. The lexicographically first manifest claims the `name`; any
  subsequent manifest declaring the same `name` is a manifest validation error
  identifying both files.
- **Manifest validation (fail-closed):** Invalid UTF-8, INI syntax errors
  (including key-value lines before a section header or duplicate `[hook]`
  sections), missing required keys, duplicate keys within `[hook]`, unknown
  event names, invalid `name`, duplicate `name` across manifests, invalid
  `timeout` / `on_error` values, non-absolute `command` / `watch` / `stamp`
  paths, or security validation failures ([Section 2.5](#25-security-checks))
  **fail closed** whenever `euid == 0` or on any live mutating/fetch command
  (live `upgrade`, `weave`, `prune`, `deselect`, or live `fetch` — explicitly
  excluding `read_only` invocations such as `-p`/`--pretend`, `--dry-run`,
  `resolve`, and `fetch --emit-plan`, so non-root `mortis -pv` with
  `EMERGE_DEFAULT_OPTS="--autounmask-write"` stays on the unprivileged
  read-only path): `mortis` emits a diagnostic to `stderr` identifying the
  offending file and aborts immediately with exit `1`. For standalone
  `mortis --deselect`, manifest discovery and validation run before `@world` is
  modified on disk. This prevents a broken or tampered manifest from being
  silently skipped, bypassing a `pre-resolve` convergence gate, or falling back
  silently to the built-in `zz-mortis` writer. Users can pass `--no-hooks` (or
  `MORTIS_NO_HOOKS=1`) explicitly to bypass broken manifests. On unprivileged
  (`euid != 0`) strictly read-only commands (`resolve`, `-p`/`--dry-run`,
  `fetch --emit-plan`), manifest syntax/schema errors emit a diagnostic warning
  to `stderr` and skip the offending manifest so read-only inspection remains
  usable. Unknown `[section]` headers or unknown keys inside `[hook]` emit a
  warning to `stderr` and are ignored for forward compatibility.

### 2.2 INI Manifest Format (`[hook]`)

Manifests are UTF-8 INI files containing a single `[hook]` section. Blank lines
and full-line comments beginning with `#` or `;` (after optional leading
whitespace) are ignored. **Inline `#` or `;` comments on key-value lines are
not supported** — `#` and `;` appearing after `=` are treated as literal value
characters. Key-value lines use `key = value` with surrounding whitespace
trimmed.

```ini
[hook]
name = example-hook
events = pre-resolve config-writer post-weave post-prune post-deselect
command = /usr/local/bin/example-hook
watch = /path/to/config.conf /path/to/fragments
# Optional: omit to use mortis's auto-managed stamp under /var/cache/mortis/hooks/<name>.stamp
# stamp = /path/to/external-state-file
timeout = 30
on_error = abort
```

| Key | Required | Valid Events | Type / Format | Default | Semantics |
| --- | --- | --- | --- | --- | --- |
| `name` | Yes | All | Identifier matching `[A-Za-z0-9._-]+` (not `.` or `..`, no `/`) | — | Unique logical hook name used in diagnostics, `MORTIS_HOOK_NAME`, `--ask` prompts, and the auto-managed `stamp` filename. |
| `events` | Yes | All | Whitespace- and/or comma-separated list of event names (`pre-resolve`, `config-writer`, `post-weave`, `post-prune`, `post-deselect`) | — | Events subscribed by this hook. Duplicate entries in one manifest are deduplicated. |
| `command` | Yes | All | Quote-aware argv string (`'...'`, `"..."` with `\"`/`\\`, backslash escapes outside quotes, no NUL bytes). **Never passed to `sh -c`.** | — | Split into `argv[0..]` and executed directly via `execve`. `argv[0]` MUST be an absolute path starting with `/`. |
| `watch` | No | `pre-resolve` only | Quote-aware whitespace-separated list of one or more absolute file or directory paths (no NUL bytes; used verbatim, not prefixed with `<config_root>`) | Omitted (always run) | Enables pure-Rust `mtime` dirty-check fast-path before spawning `command` on `pre-resolve`. Ignored with a warning if `pre-resolve` is not in `events`. |
| `stamp` | No | `pre-resolve` only | Quote-aware single absolute file path (unwrapped using the same quote rules as `watch`/`command`; must yield exactly one path starting with `/`, no NUL bytes; used verbatim when set) | Auto-managed `<config_root>/var/cache/mortis/hooks/<name>.stamp` (`/var/cache/mortis/hooks/<name>.stamp` when `config_root = /`) | Freshness marker compared against `watch` mtimes. Ignored with a warning if `watch` is omitted or `pre-resolve` is not in `events`. |
| `timeout` | No | All | Positive integer (seconds, `>= 1`) | `30` | Wall-clock deadline per invocation. On expiry, `mortis` terminates the hook's process group (`SIGTERM`, 2 s grace, `SIGKILL`) and applies `on_error`. |
| `on_error` | No | All | `abort` or `warn` | `abort` for `pre-resolve` and `config-writer`; `warn` for `post-weave`, `post-prune`, `post-deselect` | Failure policy on spawn error, timeout, non-zero exit, unexpected internal signal kill, invalid JSON, stdout cap overflow, or `"ok": false` (overridden by external `SIGINT`/`SIGTERM` cancellation; see [Section 3.1](#31-transport-streams-pipe-safety--signal-handling)). When omitted, per-event defaults apply independently to each subscribed event. |

**`on_error` semantics by event class:**

- **`pre-resolve`:** `abort` (default) terminates the command immediately with
  exit `1` before repository/VDB loading or mutations. `warn` logs to `stderr`
  and continues with existing on-disk Portage configuration.
- **`config-writer`:** `abort` (default) aborts the `--autounmask-write`
  transaction immediately with exit `1`. `warn` logs to `stderr`, does not
  retry, and falls through to rendering the original `ConflictReport` (still
  exiting `1` because resolution remains UNSAT). A failed `config-writer` NEVER
  silently falls back to the built-in `zz-mortis` writer.
- **`post-weave` / `post-prune` / `post-deselect`:** `warn` (default) logs to
  `stderr` and preserves the command's exit status. `abort` logs to `stderr`
  and marks the command to exit `1` even if the Portage transaction succeeded
  (already committed merges, unmerges, and `@world` edits are not rolled back).
  When multiple hooks subscribe to a `post-*` event and an earlier hook fails
  with `on_error = abort`, `mortis` **still executes all remaining subscribed
  `post-*` hooks** in lexicographic order (so downstream audit or notification
  hooks are never dropped), then exits `1` after all `post-*` hooks finish.

### 2.3 `watch` / `stamp` Fast-Path Rules (`pre-resolve` Only)

Before spawning a `pre-resolve` hook, `mortis` performs a pure-Rust `mtime`
freshness check (`<0.2 ms` for typical config trees):

1. **Scope:** Applies exclusively to `pre-resolve`; other events ignore `watch`
   and `stamp`.
2. **Omitted `watch`:** Fast-path is disabled; the hook ALWAYS spawns.
3. **Stamp path:** Uses explicit `stamp` if configured; otherwise uses the
   auto-managed path `<config_root>/var/cache/mortis/hooks/<name>.stamp`
   (`/var/cache/mortis/hooks/<name>.stamp` on default `/`).
4. **Pre-scan timestamp & missing/unsafe stamp:** Record `T_start` (current
   system clock timestamp) **before** scanning any watched paths.
   - **Explicit `stamp` (`stamp` configured):** Call `stat(stamp)` (following
     symlinks). If missing or unreadable, mark as **dirty** and spawn the hook.
     Otherwise record `T_stamp = mtime(stamp)` at full filesystem nanosecond
     precision.
   - **Auto-managed `stamp` (`stamp` omitted):** Call `lstat(stamp)`, rejecting
     symlinks and non-regular files unconditionally. When `euid == 0`, also
     verify every ancestor directory and intermediate symlink up to `/` and
     require the stamp file itself to satisfy [Section 2.5](#25-security-checks)
     root ownership (`uid 0`) and non-group/world-writable mode
     (`mode & 0o022 == 0`). If the stamp is missing, unreadable, a symlink, a
     non-regular file, or violates §2.5 root security, mark as **dirty** (still
     scanning `watch` to capture `T_watch`) so the hook runs and the post-run
     auto-stamp update fails closed on any tampered stamp path. Otherwise record
     `T_stamp = mtime(stamp)` at full filesystem nanosecond precision.
5. **Watching paths (symlinks, VCS skips, and entry cap):** For each path `p`
   in `watch`:
   - `lstat(p)` and `stat(p)`. If missing, dangling, or unreadable,
     short-circuit as **dirty** and spawn the hook.
   - If `p` is a symlink, observe `max(mtime(lstat(p)), mtime(stat(p)))` so
     both symlink retargeting and target content changes register as dirty.
   - If the resolved target is a regular file, observe its `mtime`.
   - If the resolved target is a directory, recursively walk it, deduplicating
     traversed directories by `(st_dev, st_ino)` (from `stat`) for cycle-free
     traversal:
     - Observe the `lstat` `mtime` of every visited directory (including `p`
       itself, so file additions, renames, and deletions register as dirty).
     - For symlinks inside watched directories, follow symlinks pointing to
       regular files or directories using `max(mtime(lstat), mtime(stat))`
       (deduplicating symlinked directories by `(st_dev, st_ino)`), and treat
       any dangling or unreadable symlink as **dirty**.
     - Skip VCS metadata directories (and symlinks resolving to them) during
       traversal: `.git`, `.hg`, `.svn`, `CVS`, `RCS`, `SCCS`, `_darcs`, and
       `.bzr`.
     - Enforce a bounded traversal limit of **`4,096` visited entries** per
       hook. If the cap is exceeded, stop scanning, log a warning to `stderr`
       naming the hook and watched path, and treat the hook as **dirty**.
   - Let `T_watch` be the maximum observed `mtime` across all watched paths (if
     every watched path resolved cleanly within the entry cap).
6. **Comparison:**
   - If `T_stamp` exists, initial Portage configuration loaded cleanly, every
     watched path resolved cleanly within the cap, and `T_watch <= T_stamp`:
     **clean** — skip spawning the hook completely and proceed as if it
     returned `{"ok": true, "changed": false}`.
   - Otherwise (`T_watch > T_stamp`, missing stamp, initial Portage
     configuration load failed, missing/dangling watched path, or entry cap
     exceeded): **dirty** — spawn the hook.
7. **Post-run stamp update (race-free):**
   - **Explicit `stamp`:** Strictly read-only to `mortis`. `mortis` NEVER
     creates or touches an explicitly configured `stamp`; the hook updates it
     upon successful convergence (and should also refresh it after
     `config-writer` or `post-*` modifies watched files without leaving
     unprojected `/etc/portage` drift).
   - **Auto-managed `stamp`:** Updated after exit `0` + `"ok": true` **only
     when** `!read_only || changed == true`. `mortis` sets the stamp file's
     `mtime` (via `futimens`) to **`T_watch`** (captured **before** spawning
     the hook), falling back to **`T_start`** only if any watched path was
     missing, dangling, or unreadable, exceeded the entry cap, or yielded no
     valid `T_watch` — **NEVER `max(now, T_watch)`**. Using the pre-spawn
     `T_watch` ensures concurrent edits made while the hook is executing
     (`mtime > T_watch`) are never swallowed on the next invocation. Parent
     directories (`0755`) and the stamp file (`0644`) are verified/opened with
     `O_NOFOLLOW` per [Section 2.5](#25-security-checks). If `read_only == true`
     and `changed == false`, the auto-managed stamp is left untouched so a
     subsequent live command still converges. If an unprivileged invocation
     lacks write permission for the cache directory (`EACCES`, `EROFS`, or
     `EPERM`), the stamp write is skipped without failing the run; under
     `euid == 0`, security violations on the stamp path fail closed with exit
     `1`. On any hook failure, the stamp is never updated.
   - **Refresh after `config-writer`:** When a `config-writer` hook succeeds
     and that same hook also subscribes to `pre-resolve` with an **auto-managed**
     stamp (`watch` set, `stamp` omitted), `mortis` re-scans `watch` and
     refreshes that hook's auto-managed stamp to the new post-write `T_watch`
     **only if** the re-scan succeeds with all watched paths valid (no missing,
     dangling, or unreadable paths) and without hitting the `4,096`-entry cap.
     When all watched paths resolve cleanly within the cap, refreshing the
     stamp prevents the hook's own declarative updates from triggering a
     redundant `pre-resolve` run on the next command; if any watched path is
     invalid or the cap is hit, the stamp is left unrefreshed so the next run
     does not swallow an incomplete watch scan.
8. **Filesystem timestamp caveats:** Pure `mtime` comparison inherits
   filesystem timestamp limitations: coarse-tick mtime granularity (e.g.
   1-second resolution or kernel coarse timer ticks where two writes share the
   same tick as `T_stamp`) and timestamp-preserving operations (`cp -a`,
   `tar -p`, `git checkout` restoring an older file mtime, or system clock
   skew) can leave `T_watch <= T_stamp` despite content changes. Hooks
   requiring strict content-hash convergence should either omit `watch` or
   ensure their tooling touches watched files / advances their external `stamp`
   appropriately.

### 2.4 Global Opt-Outs & Command Scope Exclusions

All lifecycle hooks are disabled for an invocation when either:

- `--no-hooks` is passed on the CLI, or
- `MORTIS_NO_HOOKS=1` is set in the environment.

When hooks are disabled, no manifests are loaded or executed (bypassing
fail-closed manifest checks) and `--autounmask-write` falls back to the
built-in `zz-mortis` writer.

Hooks are **never** invoked for:

- `__complete` (dynamic shell completion hot path)
- `completions` (static shell completion script emission)
- `search` (`-s` / `-S` / `-I`)
- `why`
- `deps`
- `show`
- `files`
- `belongs`
- `use`
- `doctor`
- `sync` (honors standard Portage `/etc/portage/repo.postsync.d/*` and
  `/etc/portage/postsync.d/*`, not `hooks.d/`)
- `--help`, `--version`, bare `mortis` usage output, and
  `mortis fetch --plan <file>`

**Command-to-event matrix:**

| Command | `pre-resolve` | `config-writer` | `post-weave` | `post-prune` | `post-deselect` |
| --- | --- | --- | --- | --- | --- |
| `upgrade` / `weave` (live) | Yes (`read_only: false`) | If `--autounmask-write` + purely fixable UNSAT | Yes (when wave runs or `@world` targets are recorded) | No | No |
| `upgrade` / `weave` (`-p` / `--dry-run` / non-root pretend) | Yes (`read_only: true`) | Never | Never | No | No |
| `resolve` | Yes (`read_only: true`) | Never | Never | No | No |
| `fetch` (native) | Yes (`read_only: dry_run \|\| emit_plan`) | Never | Never | No | No |
| `fetch --solver=portage` (probe) | Yes (`read_only: dry_run \|\| emit_plan`; `targets` = non-flag args or `[]`) | Never | Never | No | No |
| `fetch --emit-plan` (native / probe) | Yes (`read_only: true`) | Never | Never | No | No |
| `prune` (live) | Yes (`read_only: false`) | No | No | Yes (when wave runs) | No |
| `prune` (`-p` / `--dry-run` / non-root pretend) | Yes (`read_only: true`) | No | No | Never | No |
| `--deselect` (live) | No | No | No | No | Yes (when `deselected` non-empty) |
| `--deselect` (`-p` / `--dry-run`) | No | No | No | No | Never |
| `__complete`, `completions`, `search`, `why`, `deps`, `show`, `files`, `belongs`, `use`, `doctor`, `sync`, `fetch --plan <file>` | Never | Never | Never | Never | Never |

Post-transaction hooks never fire when `--ask` is declined (`Quitting.`), when
non-root write preflight converts a command to `--pretend` or aborts, when
dependency resolution fails (UNSAT), or when the transaction makes no package
or `@world` changes (`Nothing to merge.` with no `@world` / `@world_sets`
records, `Nothing to clean.`, or `Nothing to deselect from @world.`). On a
live non-oneshot `weave` / `upgrade` whose merge action list is empty (for
example `--noreplace` on an already-installed package or an already-satisfied
`@custom-set`), `post-weave` DOES fire when `@world` / `@world_sets` targets
are recorded, after confirming `--ask` (if enabled) and emitting final
`--json` / `--ndjson` output.

### 2.5 Security Checks

**Existence-first discovery check:** During hook discovery, `mortis` calls
`lstat(<config_root>/etc/mortis/hooks.d)` **first**. If `lstat` returns
`ENOENT` or `ENOTDIR`, discovery returns immediately as a silent no-op
**without** inspecting ancestor directories. This prevents false fail-closed
errors on isolated `/tmp/...` `--config-root` directories (such as CI or test
roots whose `/tmp` parent has mode `01777`) when no `hooks.d` directory exists.
`mortis` runs the full ancestor and symlink security chain below **only** when
`<config_root>/etc/mortis/hooks.d` exists (including as a symlink, whether
valid or dangling).

When `mortis` runs with `euid == 0` (once `hooks.d` exists during discovery, or
when validating symlinked targets in the built-in writer per
[Section 4.3](#43-selection-precedence--built-in-fallback-writer)), it enforces
strict ownership, permission, ancestor, and TOCTOU checks before loading
manifests, executing hooks, or updating auto-managed stamp files. Any violation
**fails closed** (logs a clear diagnostic to `stderr` and aborts immediately
with exit `1`, overridable only via explicit `--no-hooks` /
`MORTIS_NO_HOOKS=1`):

1. **Ancestor & symlink chain verification:** For every protected path below
   (`hooks.d`, manifest `.conf`, `argv[0]`, and auto-managed stamp parent
   directories), walk **every ancestor directory up to `/`** and **every
   symlink component** encountered during path resolution (up to 40 symlink
   hops before rejecting as a loop):
   - Every ancestor directory MUST be owned by `uid 0` and MUST NOT be group-
     or world-writable (`mode & 0o022 == 0`).
   - Every symlink component MUST pass `lstat` ownership (`uid 0`), and its
     resolved target MUST pass `stat` ownership (`uid 0`) and mode
     (`mode & 0o022 == 0`) along with all ancestors of the resolved target up
     to `/`.
2. **Hook directory:** `<config_root>/etc/mortis/hooks.d` (and all ancestors /
   symlink components up to `/`) MUST resolve to a directory owned by `uid 0`
   with `mode & 0o022 == 0`.
3. **Manifest files (TOCTOU-safe open):** For each `*.conf` entry, verify the
   path chain per rule 1, open the verified leaf file with
   `O_RDONLY | O_CLOEXEC | O_NOFOLLOW` (plus `O_NONBLOCK` so a swapped FIFO
   cannot block), and call `fstat(fd)` to confirm the opened descriptor is a
   regular file owned by `uid 0` with `mode & 0o022 == 0` before reading from
   `fd`.
4. **Hook executable (`argv[0]`):** Verify `argv[0]` (and all symlink
   components and ancestor directories of both link and resolved target up to
   `/`) resolves to a regular file owned by `uid 0`, with `mode & 0o022 == 0`
   and at least one execute bit set (`mode & 0o111 != 0`).
5. **Auto-managed stamp files:** Before creating or updating
   `<config_root>/var/cache/mortis/hooks/<name>.stamp`, verify every ancestor
   directory up to `/` is owned by `uid 0` with `mode & 0o022 == 0` (creating
   missing cache directories with mode `0755`), open/create the stamp file
   itself with `O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC` (mode `0644`,
   refusing to follow a symlink at `<name>.stamp`), and confirm via `fstat(fd)`
   that it is a regular file owned by `uid 0` with `mode & 0o022 == 0`.

When `euid != 0` (e.g. unprivileged `mortis resolve`, `mortis -pv`, or rootless
`--config-root` testing), `uid 0` and `0o022` ownership/mode checks are relaxed
while manifest syntax, schema, and absolute `argv[0]` validation remain
enforced per [Section 2.1](#21-discovery--execution-order).

## 3. Wire Protocol (`schema_version = 1`)

### 3.1 Transport, Streams, Pipe Safety, & Signal Handling

- **Working directory & process isolation:** Every hook executes directly via
  `execve` with `cwd` set to `/` and in its own process group
  (`process_group(0)`).
- **Request (`stdin`):** `mortis` writes one UTF-8 JSON object (`\n`-terminated)
  to `stdin` and closes `stdin`.
- **Response (`stdout`):** The hook reads `stdin` to EOF, performs its work,
  writes one UTF-8 JSON object to `stdout`, and exits. `stdout` MUST contain no
  other bytes. `mortis` enforces a **`1 MiB` (`1,048,576` bytes) cap** on hook
  `stdout`; exceeding this cap terminates the hook process group (`SIGTERM`,
  2 s grace, `SIGKILL`) and triggers `on_error`.
- **Diagnostics (`stderr`):** Reserved exclusively for human diagnostics.
  `mortis` captures up to **`64 KiB` (`65,536` bytes)** of `stderr` for
  diagnostic rendering and **continues draining and discarding** all subsequent
  bytes until EOF (so chatty hooks are never killed by `SIGPIPE`; a truncation
  marker is appended when bytes were discarded). Captured `stderr` is rendered
  line-by-line to `mortis`'s `stderr` (prefixed with `[hook:<name>] `) after
  clearing any active spinner or live TTY dashboard. Hook output never touches
  `mortis`'s `stdout`.
- **Concurrent pipe I/O & `EPIPE` tolerance:** `mortis` writes `stdin`
  concurrently while reading `stdout` and draining `stderr` on dedicated I/O
  threads so large payloads exceeding Linux's 64 KiB pipe buffer (e.g. large
  `@world` waves) never deadlock. If the hook exits before reading all of
  `stdin`, `mortis` ignores `EPIPE` / `BrokenPipe` on the `stdin` write so any
  `stdout` JSON error (`{"ok": false, ...}`), `stderr` output, and exit status
  are still collected cleanly.
- **Timeout enforcement:** On expiry of `timeout` seconds (default `30`),
  `mortis` terminates the hook's process group (`SIGTERM`, 2 s grace, `SIGKILL`)
  and applies `on_error`.
- **Synchronous signal forwarding & exit codes:** `mortis` strictly separates
  external cancellation signals from unexpected internal hook crashes:
  - **External `SIGINT` / `SIGTERM` received by `mortis` and forwarded
    (`killpg`) to the hook:** `mortis` registers `SIGINT` and `SIGTERM`
    listeners before spawning any synchronous hook (`pre-resolve`,
    `config-writer`, `post-weave`, `post-prune`, `post-deselect`) and forwards
    signals to the active hook's process group (`killpg`: `SIGTERM`, 2 s grace,
    `SIGKILL`), preventing orphaned hook processes on Ctrl-C or `SIGTERM`. This
    external cancellation **ALWAYS overrides `on_error`** (even when
    `on_error = warn`) and exits **`130` (`SIGINT`)** or **`143` (`SIGTERM`)**
    (matching `mortis fetch`, `mortis sync`, and `mortis weave`). During live
    `weave` or `prune`, the **first** `SIGINT` stops the execution wave cleanly
    (`aborted: true`), runs `finalize_wave()`, and still invokes `post-weave` /
    `post-prune` normally so control planes can reconcile partial state; a
    **second** `SIGINT` (or `SIGTERM` during the hook) cancels the active
    `post-*` hook (overriding `on_error`) and exits `130` / `143`.
  - **Unexpected internal signal killing the hook (e.g. `SIGSEGV`, `SIGABRT`,
    or OOM `SIGKILL`):** Treated as a hook execution failure governed by
    `on_error` (`warn` logs diagnostics and continues; `abort` logs diagnostics
    and exits `1`), never as a `130`/`143` external cancellation.
- **Success condition:** A hook succeeds if and only if it exits with status
  `0` within `timeout`, writes a valid UTF-8 JSON object within the `1 MiB`
  limit to `stdout`, and sets `"ok": true`. Any spawn error, timeout,
  unexpected internal signal termination (e.g. `SIGSEGV`, `SIGABRT`, OOM
  `SIGKILL`), non-zero exit, stdout cap overflow, empty/invalid JSON, or
  `"ok": false` triggers `on_error` handling and displays `message` (best-effort
  parsed from `stdout` even on non-zero exit) plus captured `stderr`. External
  `SIGINT`/`SIGTERM` forwarded by `mortis` always overrides `on_error` and
  exits `130`/`143` as specified above.
- **`--json` / `--ndjson` stdout contract purity:**
  - When a `pre-resolve` or `config-writer` hook fails with `on_error = abort`
    (before any plan or execution report has been printed to `stdout`),
    `--json` emits a single `{"error": {"message": "hook '<name>': <reason>"}}`
    JSON object on `stdout`, `--ndjson` emits a single
    `{"event": "hook_error", "hook": "<name>", "message": "<reason>"}` line on
    `stdout`, diagnostics are written to `stderr`, and `mortis` exits `1`.
  - When a `post-*` hook fails with `on_error = abort` (after `ExecReport` or
    deselect JSON has already been emitted), `--json` `stdout` contains
    **only** the single valid `ExecReport` or deselect JSON object — `mortis`
    NEVER appends a second `{"error": ...}` JSON object to `stdout`; hook
    diagnostics go strictly to `stderr` and `mortis` exits `1` (or preserves an
    existing non-zero command exit code). Under `--ndjson`, `mortis` appends
    one valid
    `{"event": "hook_error", "hook": "<name>", "message": "<reason>"}` line per
    failing `abort` hook before exiting `1`.

### 3.2 Environment Variables

`mortis` inherits the caller's environment after scrubbing shell and
root-privilege injection hazards, then sets the `MORTIS_*` contract variables
below on every hook process (`MORTIS_ROOT` and `MORTIS_CONFIG_ROOT` are
**normalized absolute paths** — relative paths joined against startup `cwd`,
`.` and `..` lexically collapsed, trailing slashes stripped except `/` —
without requiring `canonicalize`, so cold-start nonexistent paths such as
`--root /mnt/newroot` do not fail with `ENOENT`):

- **Unconditionally scrubbed before `execve` (all users):** `BASH_ENV`, `ENV`,
  `IFS`, `CDPATH`, `SHELLOPTS`, `BASHOPTS`, and all exported Bash function
  variables (`BASH_FUNC_*`), preventing pre-line-1 shell injection into script
  hooks.
- **Additionally scrubbed when `euid == 0`:** all `LD_*` dynamic-linker
  environment variables (including `LD_PRELOAD`, `LD_AUDIT`, `LD_LIBRARY_PATH`,
  `LD_ORIGIN_PATH`, `LD_DEBUG_OUTPUT`, etc.) plus glibc and interpreter hijack
  variables `PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP`, `PYTHONUSERBASE`,
  `PYTHONINSPECT`, `PYTHONBREAKPOINT`, `PERL5OPT`, `PERL5LIB`, `PERLLIB`,
  `PERL5DB`, `RUBYOPT`, `RUBYLIB`, `NODE_OPTIONS`, `GCONV_PATH`, `LOCPATH`,
  `NLSPATH`, and `MALLOC_TRACE` (matching `sudo env_reset` hygiene while
  preserving `PATH`, `HOME`, and `SUDO_USER` / `DOAS_USER`).
- **Root / config-root alignment:** when CLI `--root` or `--config-root`
  overrides are supplied, `ROOT` / `PORTAGE_CONFIGROOT` are aligned with the
  effective normalized values alongside `MORTIS_ROOT` / `MORTIS_CONFIG_ROOT` so
  hooks never observe conflicting ambient shell values.

| Variable | Value |
| --- | --- |
| `MORTIS_HOOK_NAME` | Manifest `name` of the currently executing hook |
| `MORTIS_HOOK_EVENT` | Event name (`pre-resolve`, `config-writer`, `post-weave`, `post-prune`, `post-deselect`) |
| `MORTIS_HOOK_SCHEMA` | `"1"` (decimal `schema_version`) |
| `MORTIS_ROOT` | Normalized absolute effective target root (`--root` > non-empty `ROOT` > `"/"`) |
| `MORTIS_CONFIG_ROOT` | Normalized absolute effective Portage config root (`--config-root` > non-empty `PORTAGE_CONFIGROOT` > `"/"`) |
| `MORTIS_COMMAND` | Canonical command name (`upgrade`, `weave`, `prune`, `resolve`, `fetch`, `deselect`) |
| `MORTIS_NO_HOOKS` | `"1"` (recursion guard preventing nested `mortis` invocations inside hooks from re-entering hooks) |

### 3.3 Common Envelopes & Forward Compatibility

**Common request fields (present on every event):**

| Field | Type | Description |
| --- | --- | --- |
| `schema_version` | `integer` | Always `1`. Hooks MUST reject unsupported versions with `{"ok": false, "message": "..."}`. |
| `event` | `string` | Matches `MORTIS_HOOK_EVENT`. |
| `command` | `string` | Matches `MORTIS_COMMAND`. |
| `root` | `string` | Normalized absolute target root (lexically normalized without requiring target existence); matches `MORTIS_ROOT`. |
| `config_root` | `string` | Normalized absolute Portage config root (lexically normalized without requiring target existence); matches `MORTIS_CONFIG_ROOT`. |
| `sudo_user` | `string \| null` | Non-empty `SUDO_USER` (falling back to non-empty `DOAS_USER`), or `null` when unset. |

**Standard response envelope (used by all events; `pre-resolve` adds `changed`):**

| Field | Type | Required | Default | Description |
| --- | --- | --- | --- | --- |
| `ok` | `boolean` | Yes | — | `true` on success, `false` on failure. |
| `message` | `string \| null` | No | `null` | Optional concise status or error reason for `stderr` diagnostics. |

**Forward compatibility:**

- Both `mortis` and hooks MUST ignore unknown JSON fields in requests and
  responses (never reject unknown fields).
- Optional response fields (`changed`, `message`) default to `false` and `null`
  when omitted or `null`.
- Additive optional fields preserve `schema_version = 1`; breaking changes
  increment `schema_version` (`MORTIS_HOOK_SCHEMA`).

### 3.4 Event Schemas

#### 3.4.1 `pre-resolve`

Fires after CLI parsing, basic write preflight (`<eroot>/var/db/pkg` or
`<root>/var/db/pkg`), best-effort Portage configuration / `EMERGE_DEFAULT_OPTS`
initialization, and (for `upgrade --sync`) repository synchronization — even if
`<config_root>/etc/portage` is missing or broken (cold-start / repair path) —
and before loading repository, VDB, and binpkg indexes.

**Request** (common envelope with `command` in `upgrade|weave|prune|resolve|fetch`, plus):

| Field | Type | Description |
| --- | --- | --- |
| `read_only` | `boolean` | `true` for `-p`/`--pretend`, `--dry-run`, `resolve`, `fetch --emit-plan`, or after non-root `--pretend` downgrade; `false` for live mutating or live fetch runs. |
| `targets` | `string[]` | Raw CLI target specs (`["@world"]` for bare `upgrade`, `[]` for bare `prune`, non-flag args or `[]` for `fetch --solver=portage`). |

```json
{
  "schema_version": 1,
  "event": "pre-resolve",
  "command": "upgrade",
  "root": "/",
  "config_root": "/",
  "read_only": false,
  "targets": ["@world"],
  "sudo_user": "alice"
}
```

**Response** (standard envelope plus optional `changed: boolean`, default `false`):

```json
{
  "ok": true,
  "changed": true,
  "message": "synced 2 files under /etc/portage"
}
```

**Normative `read_only: true` contract:** When `read_only` is `true`,
`pre-resolve` hooks **MUST** operate strictly read-only — NEVER write to
`<config_root>/etc/portage`, NEVER mutate declarative manifests, and NEVER fail
on `EACCES` (e.g. unprivileged `mortis resolve` or `mortis -pv`). If the hook
detects configuration drift while `read_only == true`, it MAY print an
informational drift notice to `stderr` and MUST return
`{"ok": true, "changed": false}`.

**Reload idempotency:** Whenever any `pre-resolve` hook returns
`"changed": true` (or initial configuration loading failed), `mortis` reloads
Portage configuration and replays `EMERGE_DEFAULT_OPTS` from the pristine
pre-`EMERGE_DEFAULT_OPTS` CLI argument snapshot (preserving explicit CLI flags
and any interactive non-root `--pretend` downgrade already accepted during
write preflight). Flags removed from `make.conf` by the hook are cleanly reset
instead of leaking across reloads.

#### 3.4.2 `config-writer`

Fires during live `weave` / `upgrade` with `--autounmask-write` when SAT
resolution fails with purely actionable configuration fixes (see
[Section 4](#4---autounmask-write--config-writer-execution-matrix)), driven by
structured configuration-change records produced by the solver (never by
parsing human-readable hint strings).

**Request** (common envelope with `command` in `upgrade|weave`, plus):

| Field | Type | Description |
| --- | --- | --- |
| `changes` | `Change[]` | Non-empty, merged, contradiction-checked, deduplicated, deterministically sorted array of tagged change objects (tag field: `"kind"`). |

**Normalization & deterministic ordering guarantees:** Before prompting or
invoking `config-writer` (or the built-in writer), `mortis` guarantees:

1. **Same-atom merging:** Multiple `"use"` changes for the same `atom` are
   merged into one `"use"` entry with deduplicated, lexicographically sorted
   `flags`. Multiple `"license"` changes for the same `atom` are merged into
   one `"license"` entry with deduplicated, lexicographically sorted
   `licenses`. Identical `"unmask"` and `"keyword"` entries are deduplicated.
2. **Contradiction rejection:** If merging `"use"` entries for the same `atom`
   produces contradictory flags (both `flag` and `-flag`), `mortis` rejects the
   resolution as unfixable UNSAT **before** prompting or invoking
   `config-writer`.
3. **Deterministic sort:** `changes[]` is sorted by `(kind_rank, atom)` where
   `kind_rank` is: `"unmask"` (`0`), `"keyword"` (`1`), `"license"` (`2`),
   `"use"` (`3`).

**Tagged `changes[]` variants (`kind`):**

| `kind` | Required Fields | Optional Fields | Semantics |
| --- | --- | --- | --- |
| `"unmask"` | `atom` (`string`) | `reason` (`string \| null`) | Unmask `atom` in `package.unmask`. |
| `"keyword"` | `atom` (`string`), `keyword` (`string`) | `reason` (`string \| null`) | Accept single PMS keyword token (e.g. `"~amd64"`, `"**"`) for `atom` in `package.accept_keywords`. |
| `"license"` | `atom` (`string`), `licenses` (`string[]`) | `reason` (`string \| null`) | Accept non-empty sorted license names or `@GROUP` tokens for `atom` in `package.license`. |
| `"use"` | `atom` (`string`), `flags` (`string[]`) | `reason` (`string \| null`) | Apply non-empty sorted USE flag tokens (`"flag"` to enable, `"-flag"` to disable) for `atom` in `package.use`. |

Every `atom` is a valid whitespace-free Portage `package.*` atom (`=cat/pkg-ver`,
`cat/pkg:slot`, or `cat/pkg`). `reason` may be omitted or `null`.

```json
{
  "schema_version": 1,
  "event": "config-writer",
  "command": "weave",
  "root": "/",
  "config_root": "/",
  "sudo_user": "alice",
  "changes": [
    {
      "kind": "unmask",
      "atom": "=net-misc/bar-9999",
      "reason": "masked by >=net-misc/bar-9999"
    },
    {
      "kind": "keyword",
      "atom": "=app-i18n/librime-1.18.0",
      "keyword": "~amd64",
      "reason": "accept ~amd64 keyword"
    },
    {
      "kind": "license",
      "atom": "=sys-kernel/linux-firmware-20260101",
      "licenses": ["linux-fw-redistributable", "no-source-code"],
      "reason": "accept required license(s)"
    },
    {
      "kind": "use",
      "atom": "=dev-libs/foo-2.0",
      "flags": ["-minimal", "ssl"],
      "reason": "required by >=dev-libs/foo-2.0[ssl,-minimal]"
    }
  ]
}
```

**Response** (standard envelope):

```json
{
  "ok": true,
  "message": "applied 4 changes and refreshed /etc/portage"
}
```

**Mandatory post-condition:** Before returning `{"ok": true}`, the hook MUST
have already materialized all requested `changes` under
`<config_root>/etc/portage`. When continuing, `mortis` immediately reloads
Portage configuration in-process and re-solves without re-running `pre-resolve`.

#### 3.4.3 `post-weave`

Fires after a live `weave` / `upgrade` execution wave finishes
`finalize_wave()` (`env-update`, `ldconfig`, `@world` recording, `emerge.log`),
or after a live non-oneshot empty-plan `weave` / `upgrade` records explicit
targets into `@world` / `@world_sets` (such as `--noreplace` on an
already-installed package or an already-satisfied `@custom-set`, in which case
`merged`, `unmerged`, and `failed` are empty while `recorded_world` lists the
recorded entries). Also fires when a wave ends with partial failures or
`aborted: true` so control planes can reconcile partial system changes. `weave`
/ `upgrade` never deselects `@world` atoms, so `post-weave` has no `deselected`
field (`@world` removals are reported exclusively by `post-prune` and
`post-deselect`).

**Request** (common envelope with `command` in `upgrade|weave`, plus):

| Field | Type | Description |
| --- | --- | --- |
| `oneshot` | `boolean` | `true` when `-1`/`--oneshot` was active (`@world` not modified) |
| `aborted` | `boolean` | `true` if wave stopped early (`SIGINT`/`SIGTERM` or fatal abort; mirrors `ExecReport.aborted`) |
| `explicit_targets` | `string[]` | Canonicalized CLI target atoms where resolved (e.g. `cat/pkg`, `cat/pkg:slot`, `cat/pkg::repo`, or `@set` targets; bare Portage aliases `world` and `system` without `@` normalize to `@world` and `@system`; `["@world"]` for bare `upgrade`), symmetric with `post-prune` |
| `recorded_world` | `string[]` | ALL canonical atoms ensured in `<eroot>/var/lib/portage/world` by `finalize_wave()` for merged explicit targets (whether newly added or already present in `@world`, deduplicated), backed by structured wave-finalization output (never parsed from notice strings); `[]` when `oneshot == true` or no explicit targets merged. Mirrors Portage `@world` recording semantics so idempotent hooks can self-heal packages previously installed outside the control plane. |
| `merged` | `string[]` | Full `cat/pkg-ver` (CPV) strings merged during the wave |
| `unmerged` | `string[]` | CPV strings unmerged during the wave (e.g. soft-blocked replacements) |
| `failed` | `string[]` | CPV strings that failed during pretend, fetch, build, merge, or unmerge |

```json
{
  "schema_version": 1,
  "event": "post-weave",
  "command": "weave",
  "root": "/",
  "config_root": "/",
  "sudo_user": "alice",
  "oneshot": false,
  "aborted": false,
  "explicit_targets": ["app-i18n/librime"],
  "recorded_world": ["app-i18n/librime"],
  "merged": [
    "app-i18n/opencc-1.4.2",
    "app-i18n/librime-1.18.0"
  ],
  "unmerged": [],
  "failed": []
}
```

**Response** (standard envelope):

```json
{
  "ok": true,
  "message": "recorded app-i18n/librime"
}
```

#### 3.4.4 `post-prune`

Fires after a live `prune` (`-c` / `--depclean`) wave finishes
`finalize_wave()` (unmerges and `@world` deselection).

**Request** (common envelope with `command: "prune"`, plus):

| Field | Type | Description |
| --- | --- | --- |
| `aborted` | `boolean` | `true` if the prune wave aborted early |
| `explicit_targets` | `string[]` | Canonicalized CLI target atoms where resolved (e.g. `cat/pkg`, `cat/pkg:slot`, `cat/pkg::repo`, or `@set` targets; bare Portage aliases `world` and `system` without `@` normalize to `@world` and `@system`; `[]` for whole-system depclean), symmetric with `post-weave` |
| `unmerged` | `string[]` | CPV strings unmerged during the wave |
| `deselected` | `string[]` | Exact `@world` atoms actually removed from `<eroot>/var/lib/portage/world` on disk by `finalize_wave()` (backed by structured wave-finalization output); `[]` when `--deselect=n`, when only unreferenced orphans were removed, or when `prune` aborted or any planned uninstall failed so deselection was skipped |
| `failed` | `string[]` | CPV strings whose unmerge failed |

```json
{
  "schema_version": 1,
  "event": "post-prune",
  "command": "prune",
  "root": "/",
  "config_root": "/",
  "sudo_user": "alice",
  "aborted": false,
  "explicit_targets": ["app-i18n/librime"],
  "unmerged": [
    "app-i18n/librime-1.18.0",
    "app-i18n/opencc-1.4.2"
  ],
  "deselected": ["app-i18n/librime"],
  "failed": []
}
```

**Response** (standard envelope):

```json
{
  "ok": true,
  "message": "removed app-i18n/librime"
}
```

#### 3.4.5 `post-deselect`

Fires after live standalone `mortis --deselect` atomically removes at least one
matched atom from `<eroot>/var/lib/portage/world`.

**Request** (common envelope with `command: "deselect"`, plus):

| Field | Type | Description |
| --- | --- | --- |
| `deselected` | `string[]` | Non-empty list of exact `@world` atom strings actually removed from disk |

```json
{
  "schema_version": 1,
  "event": "post-deselect",
  "command": "deselect",
  "root": "/",
  "config_root": "/",
  "sudo_user": "alice",
  "deselected": ["app-misc/ripgrep"]
}
```

**Response** (standard envelope):

```json
{
  "ok": true,
  "message": "removed app-misc/ripgrep"
}
```

## 4. `--autounmask-write` & `config-writer` Execution Matrix

### 4.1 Flags, Safe Defaults, & `EMERGE_DEFAULT_OPTS` Inheritance

- **`--autounmask-write[=y|n]`** (default: **`n` / OFF**; bare
  `--autounmask-write` sets `y`): accepted on `weave`, `upgrade`, and top-level
  emerge shorthands, and inherited from `EMERGE_DEFAULT_OPTS` unless overridden
  explicitly on the CLI or suppressed via `--ignore-default-opts`.
- **`--autounmask-continue[=y|n|auto]`** (default: **`auto`**; bare
  `--autounmask-continue` sets `y`): accepted on CLI and in
  `EMERGE_DEFAULT_OPTS` for Portage parity. Explicit `--autounmask-continue=y`,
  `--autounmask-continue=n`, or `--autounmask-continue=auto` always wins
  (explicit CLI overriding `EMERGE_DEFAULT_OPTS`). When `auto`, `mortis`
  enforces a safe default aligned with Portage:
  - **When `--ask` is active** (interactive TTY prompt explicitly asks
    `Apply N changes via <target> and continue? [Yes/No]`): resolves to **`y`**
    — after the user confirms `Yes`, `mortis` applies the changes, reloads
    Portage configuration, re-solves, and continues to the final merge
    confirmation.
  - **When `--ask` is NOT active** (e.g. unattended runs, `-y`/`--yes`,
    `--json`/`--ndjson`, or legacy `EMERGE_DEFAULT_OPTS="--autounmask-write=y"`
    without `-a`): resolves to **`n`** — `mortis` applies the changes, reports
    what was written, and stops with exit `1` without starting builds or merges
    unless `--autounmask-continue=y` is explicitly passed.
  - When `--autounmask-write` is OFF, `--autounmask-continue` has no effect.
- **`--autounmask-license[=y|n]`** (default: **`y`** when
  `--autounmask-write` is enabled; bare `--autounmask-license` sets `y`):
  accepted on CLI and in `EMERGE_DEFAULT_OPTS`. When `n`, `mortis` excludes
  `license` entries from automated configuration changes so proprietary or
  EULA-gated packages require manual `ACCEPT_LICENSE` / `package.license`
  configuration. Whenever `--autounmask-license=n` filters out a required
  `license` change for a candidate, that withheld license requirement counts as
  an unfixable conflict in the Mixed UNSAT guard below — aborting cleanly with
  `ConflictReport` instead of partially writing `keyword`, `use`, or `unmask`
  changes that will still fail on the next round.

**Conflict analysis & fixability guards:**

- **Structured source:** Actionable changes come exclusively from structured
  configuration-change records on `ConflictReport` (`config_changes`), never by
  parsing human-readable hint strings. Printed copy-pasteable hints target
  `/etc/portage/package.*/zz-mortis`, matching the built-in writer paths.
- **Mixed UNSAT guard (structured fixability contract):** Conflict analysis
  distinguishes top-level conjunctive root conflicts from unsatisfied
  disjunctive `AnyOf` branches (e.g. `|| ( old-removed-pkg new-testing-pkg )`,
  where one dead alternative is `Missing` while another branch is fixable via
  `keyword`). `mortis` triggers `config-writer` (or built-in `zz-mortis`)
  **only** when `config_changes` is non-empty **AND** the conflict report
  confirms no unfixable top-level conjunctive conflict (`Missing`, `Blocker`,
  `Cycle`, unfixable `SlotConflict`, or a required `license` change withheld by
  `--autounmask-license=n`) guarantees the transaction will remain UNSAT
  anyway.
- **Multi-gap single-candidate extraction:** When analyzing an excluded
  candidate, `mortis` extracts **all** visibility gaps on that candidate in a
  single pass (`Masked` + `Keyword` + `License` + `RequiredUse`) rather than
  short-circuiting on the first exclusion tag, avoiding 2–4 wasted autounmask
  rounds per package. When `--autounmask-license=n` filters out a required
  `License` gap discovered on a candidate, that withheld license requirement
  marks the conflict unfixable in the Mixed UNSAT guard so `mortis` aborts
  cleanly with `ConflictReport` rather than partially writing `keyword`, `use`,
  or `unmask` changes that will still fail on the next round.
- **License transparency & `|| ( LicA LicB )` handling:** Because proprietary
  and `@EULA` licenses carry legal terms, `license` changes are highlighted
  explicitly in prompts and diagnostics with a clear notice that accepting them
  agrees to their license terms. When an ebuild's `LICENSE` contains an any-of
  group `|| ( LicA LicB )` and no branch is currently accepted, `mortis` does
  not silently accept every alternative in the disjunction: it selects a single
  deterministic preferred branch (preferring non-EULA / free alternatives when
  distinguishable, otherwise the first branch) and emits a prominent warning
  listing all alternative branches from `|| ( ... )` (or users may pass
  `--autounmask-license=n` to require manual selection).

### 4.2 Execution Matrix

| Command / Mode | `--autounmask-write` | `ask` Active | Effective `continue` | Terminal | Behavior |
| --- | --- | --- | --- | --- | --- |
| Any command | Off (default) | Any | — | Any | **Strictly read-only.** Renders `ConflictReport` + copy-pasteable `config_fixes` + hint (`pass --autounmask-write to apply`), exits `1`. |
| `-p` / `--pretend` / `--dry-run` / `resolve` | On (CLI or `EMERGE_DEFAULT_OPTS`) | Any | Any | Any | **Always strictly read-only.** Never invokes `config-writer` or writes `zz-mortis`; renders `ConflictReport` + `config_fixes`, exits `1`. |
| Live `weave` / `upgrade` (unfixable, contradictory USE, or mixed UNSAT) | On | Any | Any | Any | Guard refuses write (`config_changes` empty, contradictory USE flags on same atom, or structured fixability check reports an unfixable conjunctive conflict — `Missing`/`Blocker`/`Cycle`/`SlotConflict`, or a required `license` change withheld by `--autounmask-license=n`). Renders `ConflictReport`, exits `1`. |
| Live `weave` / `upgrade` (purely fixable UNSAT) | On | Active (`-a` or inherited `--ask`, not overridden by `-y`/`--yes`/`--ask=n`) | `y` (default under `--ask`) or explicit `n` | TTY | Prints proposed changes (highlighting any `license` changes and `|| ( ... )` alternatives) and prompts via `mortis`'s resilient `[Yes/No]` prompt (Enter/`y`/`yes` = Yes, `n`/`no`/EOF = No, re-prompt on typos): `Apply N changes via <hook-name \| /etc/portage/package.*/zz-mortis> and continue? [Yes/No]` (singular `1 change` when `N == 1`; omits `and continue` when effective `continue` is `n`). `Yes` applies; if `continue == y`, reloads Portage configuration, re-solves, and continues (final merge plan still prompts under `--ask`); if `continue == n`, reports applied changes and exits `1`. `No` / EOF writes nothing, prints `Quitting.`, exits `1`. |
| Live `weave` / `upgrade` (purely fixable UNSAT) | On | Active (`-a` or inherited `--ask`) | Any | Non-TTY | Exits `1` immediately with `--ask requires an interactive terminal` before writing anything. |
| Live `weave` / `upgrade` (purely fixable UNSAT) | On | Inactive (no `-a`, explicit `-y`/`--yes`/`--ask=n`, or `--json`/`--ndjson` suppressing inherited `--ask`) | `n` (safe default when `ask` inactive) | TTY or Non-TTY | Applies changes without prompting, reports applied changes, and stops with exit `1` without building/merging. Under `--json`, emits a single valid `ResolvePlan` JSON document with additive `"autounmask_applied": true` and `"applied_changes": [...]` metadata (never two JSON documents). Under `--ndjson`, emits one `{"event": "autounmask_applied", "changes": [...], "continued": false, "plan": ...}` line. |
| Live `weave` / `upgrade` (purely fixable UNSAT) | On | Inactive | Explicit `y` (`--autounmask-continue=y`) | TTY or Non-TTY | Applies changes without prompting (under `--ndjson`, emits `{"event": "autounmask_applied", "changes": [...], "continued": true}` per round), reloads Portage configuration keeping repository/VDB/binpkg indexes warm in memory, re-solves, and continues to execution. If a subsequent round fails (stagnation, max rounds, or remaining UNSAT), exits `1` while preserving cumulative `autounmask_applied` / `applied_changes` in the final `ResolvePlan` (see below). |

Explicit `--ask` combined with `--json` or `--ndjson` is a CLI parse error
(exit `2`); inherited `EMERGE_DEFAULT_OPTS="--ask"` is automatically suppressed
under `--json`/`--ndjson`.

**Cumulative multi-round `--json` / `--ndjson` state:** When
`--autounmask-continue=y` applies changes in one or more rounds and a
subsequent round fails due to stagnation, reaching `MAX_AUTOUNMASK_ROUNDS`, or
remaining UNSAT, the final `ResolvePlan` emitted on `stdout` before exiting `1`
retains cumulative `"autounmask_applied": true` and `"applied_changes"`
combining all changes applied across earlier rounds so machine callers never
lose track of already-applied mutations.

### 4.3 Selection Precedence & Built-In Fallback Writer

1. **Hook precedence:** The **first** valid hook (in lexicographic `.conf`
   order) declaring `config-writer` exclusively owns all `config-writer`
   requests. Additional manifests declaring `config-writer` trigger a warning
   on `stderr` and are ignored for `config-writer`.
2. **Built-in fallback:** When no hook declares `config-writer` (or hooks are
   disabled via `--no-hooks` / `MORTIS_NO_HOOKS=1`), `mortis` writes directly
   under `<config_root>/etc/portage/`:

| Change `kind` | Built-In Target Path | Line Format |
| --- | --- | --- |
| `unmask` | `package.unmask/zz-mortis` | `<atom>` |
| `keyword` | `package.accept_keywords/zz-mortis` | `<atom> <keyword>` |
| `license` | `package.license/zz-mortis` | `<atom> <lic1> [lic2...]` |
| `use` | `package.use/zz-mortis` | `<atom> <flag1> [flag2...]` |

3. **Built-in writer guarantees:**
   - **Pre-validation across all target files:** Before modifying any file,
     `mortis` resolves and validates all target paths across the change set so
     an invalid, dangling, or unsafe symlink never leaves half-applied writes
     behind.
   - **Directory vs. flat-file & symlink layout preservation:** If
     `<config_root>/etc/portage/package.<type>` exists as a regular file
     (flat-file Portage layout), `mortis` updates it in place rather than
     failing with `ENOTDIR`. If `package.<type>` (or a `zz-mortis` leaf inside
     a `package.<type>/` directory) is a symlink pointing to a regular file,
     `mortis` resolves the symlink target (enforcing
     [Section 2.5](#25-security-checks) ancestor/ownership checks when
     `euid == 0`), stages the atomic temporary file in the resolved target's
     directory so the symlink itself is preserved, or fails clearly with an
     actionable diagnostic if the symlink is dangling, unwritable, or unsafe.
     Symlinked `package.<type>` directories are similarly verified and traversed
     to `zz-mortis`. Otherwise `mortis` creates the directory (`0755`) if
     absent and writes `zz-mortis` inside it.
   - **Effective final-state deduplication:** Deduplicates against the
     **effective final parsed state** of the target file (not naive substring
     or line presence — honoring `-atom`, `-kw`, `-lic`, `-*`, `-flag`,
     `-prefix*`, and `USE_EXPAND:` colon syntax), so a previously written rule
     that was later negated is still appended cleanly while repeated identical
     runs remain idempotent.
   - **Dot-prefixed atomic staging:** Writes atomically via a nonce-hardened,
     `O_CREAT | O_EXCL | O_NOFOLLOW` dot-prefixed sibling temporary file
     (`.<filename>.mortis.<pid>.<nonce:016x>.tmp`, e.g.
     `.zz-mortis.mortis.<pid>.<nonce>.tmp`) + `fsync` + `rename`, preserving
     existing file permissions (`0644` for newly created files). Because both
     Portage and `mortis` ignore dotfiles under `/etc/portage`, crash remnants
     never corrupt `/etc/portage` parsing.
   - `zz-mortis` sorts after ordinary user config files while remaining
     distinct from Portage's `zz-autounmask`.

### 4.4 Bounded Re-Solve Loop & Warm Index Reuse

Keywording or unmasking one package may expose transitive dependencies that
also require config changes. Live `--autounmask-write` with active continuation
therefore loops under strict bounds:

- **Retry cap:** Maximum **`8` rounds** per invocation
  (`MAX_AUTOUNMASK_ROUNDS = 8`). When `ask` is active, each round prompts
  before writing newly discovered changes.
- **Warm index reuse:** After each write, `mortis` reloads **only** Portage
  configuration (~5 ms), keeping repository, VDB, and binpkg indexes warm in
  memory before re-solving. `pre-resolve` is not re-run inside this loop.
- **Stagnation guard:** `mortis` tracks all individual semantic change units
  applied across rounds (independent of `reason` strings). If a subsequent
  round produces an empty set or only changes already applied in an earlier
  round, `mortis` aborts immediately with exit `1` and a stagnation diagnostic
  noting common causes: a `config-writer` hook that returned `"ok": true`
  without materializing changes under `<config_root>/etc/portage`, environment
  variables (`USE`, `ACCEPT_KEYWORDS`, `ACCEPT_LICENSE`) shadowing
  `/etc/portage/package.*`, or a lexicographically later file in
  `/etc/portage/package.<type>/` overriding `zz-mortis`.
- **Cap exhaustion:** If still UNSAT after round `8`, `mortis` exits `1` and
  prints the latest `ConflictReport` noting the round limit. Under `--json` or
  `--ndjson`, both stagnation and cap-exhaustion exits retain cumulative
  `"autounmask_applied": true` and `"applied_changes"` from all earlier rounds
  in the final `ResolvePlan` per [Section 4.2](#42-execution-matrix).

## 5. Hook Author Guidance (Privilege, Atomicity & Semantics)

1. **Cross-root (`root` / `config_root`) guard:**
   Host-managing hooks MUST inspect `root` and `config_root` (or `MORTIS_ROOT`
   / `MORTIS_CONFIG_ROOT`) and cleanly no-op (`{"ok": true, "changed": false}`
   on `pre-resolve`, `{"ok": true}` on `post-*`) whenever `root != "/"` or
   `config_root != "/"` (unless the hook explicitly manages that target root).
   This prevents `--root` / `--config-root` chroot, container, staging-image,
   or test invocations from polluting the live host's declarative manifests.
2. **Strict `read_only: true` compliance on `pre-resolve`:**
   When `read_only` is `true`, `pre-resolve` hooks MUST NOT modify
   `<config_root>/etc/portage` or declarative files and MUST NOT fail with
   `EACCES` when invoked by an unprivileged user. Emit an optional drift note
   to `stderr` and return `{"ok": true, "changed": false}`.
3. **`sudo_user` ownership hygiene:**
   Live `mortis` runs typically execute under `sudo` or `doas` (`euid == 0`),
   while declarative repositories often reside in a user-owned working tree.
   When modifying user-owned files, hooks MUST preserve existing `uid:gid` on
   target files/directories — or resolve `sudo_user` via `getpwnam` for newly
   created files (ignoring `null` and `"root"`) — so root-owned files are never
   left in a non-root repository.
4. **Atomicity & rollback:**
   Stage every file write to a sibling temporary file in the same directory,
   `fsync`, restore mode and ownership, and `rename` into place. Never truncate
   in place. On error inside `config-writer`, leave `<config_root>/etc/portage`
   consistent and return `{"ok": false, "message": "..."}`.
5. **Idempotency & stamp hygiene:**
   Every event handler MUST be safe to run multiple times with identical
   payloads. `config-writer` MUST deduplicate rules; `post-weave` and
   `post-prune` MUST inspect `recorded_world`, `merged`, `unmerged`,
   `deselected`, `failed`, and `aborted` directly instead of assuming complete
   success. Hooks managing an explicit `stamp` file should refresh it after
   `pre-resolve`, `config-writer`, or `post-*` modifies watched files whenever
   `/etc/portage` remains converged, preventing redundant `pre-resolve` spawns.
6. **Timeout discipline & fast-path:**
   Keep hook latency well inside `timeout` (default `30` s). Never run network
   fetches, repo syncs, or builds inside a hook. Always set `watch` (and an
   external `stamp` if maintained) on `pre-resolve` hooks so clean runs never
   spawn a subprocess.
7. **Never auto-commit to Git:**
   Hooks MUST NOT run `git commit`, `git push`, `git reset`, or mutate Git
   history. Modifying only working-tree declarative files leaves an inspectable
   `git diff` for explicit human review and commit.
8. **Consuming `recorded_world` and `deselected` directly:**
   In `post-weave`:
   - Consume `recorded_world` directly to update persistent host package lists
     rather than attempting lossy PMS matching of `explicit_targets` against
     `merged` CPVs. `recorded_world` is already `[]` whenever `oneshot == true`
     (`mortis weave -1 ...`, `@preserved-rebuild`), when only `@set` targets
     were given, or when explicit targets failed/aborted before merge.
   In `post-prune` and `post-deselect`:
   - Remove host declarations strictly from `deselected` (never from every
     transitive orphan in `unmerged`).
9. **Stream & recursion discipline:**
   Redirect child utility stdout to `stderr` or `/dev/null` so hook `stdout`
   emits strictly one JSON object (under `1 MiB`). Do not invoke `mortis`
   recursively without `--no-hooks` / `MORTIS_NO_HOOKS=1` (`mortis` already
   sets `MORTIS_NO_HOOKS=1` in hook child environments).

## 6. Worked End-to-End Example (Non-Normative)

> **Note (Non-Normative):** `example-ctl` and all file, repository, and state
> paths below are purely illustrative. `mortis` never hardcodes, defaults to, or
> assumes any specific controller name, repository path, configuration format,
> or external state file.

This walkthrough shows a generic declarative Gentoo host controller
(`/usr/local/bin/example-ctl`) operating on a non-root user-owned Git
repository (`/home/alice/host-config/host.conf` and
`/home/alice/host-config/mixins/`, which may contain symlinked fragment files)
and projecting Portage configuration into `/etc/portage`.

### 6.1 Hook Manifest

`/etc/mortis/hooks.d/10-example-ctl.conf` (`root:root`, mode `0644`):

```ini
[hook]
name = example-ctl
events = pre-resolve config-writer post-weave post-prune post-deselect
command = /usr/local/bin/example-ctl mortis-hook
watch = /home/alice/host-config/host.conf /home/alice/host-config/mixins
timeout = 30
```

Omitting `stamp` delegates freshness tracking to `mortis`'s auto-managed stamp
at `/var/cache/mortis/hooks/example-ctl.stamp`, so no separate `.stamp` file is
required. If a controller already maintains its own convergence state file
(e.g. `/var/lib/example-ctl/state.json`), it may optionally point `stamp` at
that pre-existing file instead; `mortis` then treats it as read-only and relies
on the controller to update it upon convergence. Omitting `on_error` selects
`abort` for `pre-resolve` and `config-writer`, and `warn` for `post-weave`,
`post-prune`, and `post-deselect`.

### 6.2 Clean Fast-Path (`pre-resolve` Skipped)

```sh
mortis -pv @world
```

`mortis` stats `/var/cache/mortis/hooks/example-ctl.stamp` (or the configured
`stamp` state file, if set) and recursively stats
`/home/alice/host-config/host.conf` and `/home/alice/host-config/mixins`
(skipping `.git`, deduplicating traversed directories by `(st_dev, st_ino)`,
and following symlinked fragments inside `mixins/` via
`max(mtime(lstat), mtime(stat))` so both symlink retargeting and target edits
register as dirty). Because `max_mtime(watch) <= mtime(stamp)`, `mortis` skips
spawning `example-ctl` (`<0.2 ms`) and resolves directly. Even if watched files
were dirty during `mortis -pv @world`, `example-ctl` would receive
`"read_only": true`, log a drift note to `stderr` without touching
`/etc/portage` or `/home/alice/host-config`, and return
`{"ok": true, "changed": false}` (leaving the auto-managed stamp untouched).

### 6.3 Dirty `pre-resolve` Convergence

After editing `/home/alice/host-config/host.conf` (or a symlinked fragment
under `/home/alice/host-config/mixins/`), the user runs:

```sh
sudo mortis weave --autounmask-write -a app-i18n/librime
```

`mtime(/home/alice/host-config/host.conf) > mtime(/var/cache/mortis/hooks/example-ctl.stamp)`,
so `mortis` spawns `/usr/local/bin/example-ctl mortis-hook` with `cwd = /` and
environment:

```text
MORTIS_HOOK_NAME=example-ctl
MORTIS_HOOK_EVENT=pre-resolve
MORTIS_HOOK_SCHEMA=1
MORTIS_ROOT=/
MORTIS_CONFIG_ROOT=/
MORTIS_COMMAND=weave
MORTIS_NO_HOOKS=1
```

`stdin` -> `example-ctl`:

```json
{
  "schema_version": 1,
  "event": "pre-resolve",
  "command": "weave",
  "root": "/",
  "config_root": "/",
  "read_only": false,
  "targets": ["app-i18n/librime"],
  "sudo_user": "alice"
}
```

`stdout` <- `example-ctl` (after verifying `root == "/"` and
`config_root == "/"` and projecting `/etc/portage`):

```json
{
  "ok": true,
  "changed": true,
  "message": "converged /etc/portage (1 file updated)"
}
```

Because `example-ctl` succeeded with `read_only == false`, `mortis` updates
`/var/cache/mortis/hooks/example-ctl.stamp` to the pre-spawn `T_watch`
(race-free per [Section 2.3](#23-watch--stamp-fast-path-rules-pre-resolve-only)).
Because `changed == true`, `mortis` reloads Portage configuration, replays
`EMERGE_DEFAULT_OPTS` from the pristine CLI argument snapshot, loads
repository, VDB, and binpkg indexes, and runs the SAT solver.

### 6.4 UNSAT & `config-writer` Delegation

Suppose `=app-i18n/librime-1.18.0` requires `~amd64` and `=app-i18n/opencc-1.4.2`
requires USE flag `marisa`. With `--autounmask-write` and `-a` on a TTY
(`--autounmask-continue` defaults to `auto`, resolving to `y` under `--ask`),
`mortis` renders the proposed changes and prompts:

```text
Apply 2 changes via example-ctl and continue? [Yes/No] y
```

`mortis` invokes `example-ctl` with `MORTIS_HOOK_EVENT=config-writer`:

`stdin` -> `example-ctl`:

```json
{
  "schema_version": 1,
  "event": "config-writer",
  "command": "weave",
  "root": "/",
  "config_root": "/",
  "sudo_user": "alice",
  "changes": [
    {
      "kind": "keyword",
      "atom": "=app-i18n/librime-1.18.0",
      "keyword": "~amd64",
      "reason": "accept ~amd64 keyword"
    },
    {
      "kind": "use",
      "atom": "=app-i18n/opencc-1.4.2",
      "flags": ["marisa"],
      "reason": "required by >=app-i18n/opencc-1.4.2[marisa]"
    }
  ]
}
```

`example-ctl` atomically updates `/home/alice/host-config/host.conf`
(preserving `alice`'s file ownership via existing `uid:gid` / `sudo_user`, no
`git commit`), projects the changes into
`/etc/portage/package.accept_keywords` and `/etc/portage/package.use`, and
replies on `stdout`:

```json
{
  "ok": true,
  "message": "applied 2 changes to /home/alice/host-config/host.conf and /etc/portage"
}
```

Because `example-ctl` uses an auto-managed stamp and also subscribes to
`pre-resolve`, `mortis` re-scans `watch` and refreshes
`/var/cache/mortis/hooks/example-ctl.stamp` to the post-write `T_watch` (if
configured with an explicit `stamp` such as `/var/lib/example-ctl/state.json`,
`example-ctl` refreshes that file itself). `mortis` then reloads Portage
configuration keeping repository, VDB, and binpkg indexes warm in memory,
re-solves cleanly in round 2, prompts
`Would you like to merge these packages? [Yes/No]`, and executes the wave.

### 6.5 `post-weave` Reconciliation

After `finalize_wave()`, `mortis` invokes `example-ctl` with
`MORTIS_HOOK_EVENT=post-weave`:

`stdin` -> `example-ctl`:

```json
{
  "schema_version": 1,
  "event": "post-weave",
  "command": "weave",
  "root": "/",
  "config_root": "/",
  "sudo_user": "alice",
  "oneshot": false,
  "aborted": false,
  "explicit_targets": ["app-i18n/librime"],
  "recorded_world": ["app-i18n/librime"],
  "merged": [
    "app-i18n/opencc-1.4.2",
    "app-i18n/librime-1.18.0"
  ],
  "unmerged": [],
  "failed": []
}
```

`stdout` <- `example-ctl`:

```json
{
  "ok": true,
  "message": "recorded app-i18n/librime in /home/alice/host-config/host.conf"
}
```

`example-ctl` consumes `recorded_world` directly and atomically adds
`app-i18n/librime` to `/home/alice/host-config/host.conf` (preserving
`alice`'s ownership, no `git commit`) without tracking transitive dependency
`opencc`. With an auto-managed stamp, the next live command's `pre-resolve`
sees the updated `host.conf`, verifies `/etc/portage` is already converged,
returns `{"ok": true, "changed": false}`, and lets `mortis` advance the stamp
(a controller pointing `stamp` at its own state file such as
`/var/lib/example-ctl/state.json` can instead refresh that file directly
during `post-weave`). Under `sudo mortis weave -1 app-i18n/librime`, `oneshot`
is `true` and `recorded_world` is `[]`, so `example-ctl` leaves `host.conf`
unchanged.

### 6.6 `post-prune` & `post-deselect`

Removing the package via `sudo mortis prune app-i18n/librime` fires `post-prune`
after unmerging and `@world` deselection:

```json
{
  "schema_version": 1,
  "event": "post-prune",
  "command": "prune",
  "root": "/",
  "config_root": "/",
  "sudo_user": "alice",
  "aborted": false,
  "explicit_targets": ["app-i18n/librime"],
  "unmerged": [
    "app-i18n/librime-1.18.0",
    "app-i18n/opencc-1.4.2"
  ],
  "deselected": ["app-i18n/librime"],
  "failed": []
}
```

Standalone `sudo mortis --deselect app-misc/ripgrep` fires `post-deselect`:

```json
{
  "schema_version": 1,
  "event": "post-deselect",
  "command": "deselect",
  "root": "/",
  "config_root": "/",
  "sudo_user": "alice",
  "deselected": ["app-misc/ripgrep"]
}
```

In both cases `example-ctl` removes only the atoms listed in `deselected` from
`/home/alice/host-config/host.conf` (preserving `alice`'s ownership), returns
`{"ok": true, "message": "..."}`, and leaves the working tree dirty for human
review and commit (refreshing its own state file if configured with an
explicit `stamp`).
