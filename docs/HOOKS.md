# Lifecycle Hooks & `config-writer` Protocol

> **Wire schema:** `schema_version = 1` · **Config directory:** `<config_root>/etc/mortis/hooks.d/*.conf`

`mortis` lets external tools — declarative host managers, config generators, or audit loggers — hook into package transactions without hardcoding any non-Portage format into `mortis`. Hooks are declared as small INI files and speak line-delimited JSON over `stdin`/`stdout`.

## Quickstart

Create `/etc/mortis/hooks.d/10-audit.conf` (owned by `root:root`, mode `0644`):

```ini
[hook]
name = audit
events = post-weave post-prune post-deselect
command = /usr/local/bin/mortis-audit-hook
timeout = 10
```

Create `/usr/local/bin/mortis-audit-hook` (owned by `root:root`, mode `0755`):

```python
#!/usr/bin/env python3
import json, sys

req = json.load(sys.stdin)
if req.get("schema_version") != 1:
    print(json.dumps({"ok": False, "message": "unsupported schema_version"}))
    sys.exit(1)

if req["root"] == "/" and req["config_root"] == "/":
    event = req["event"]
    merged = len(req.get("merged", []))
    unmerged = len(req.get("unmerged", []))
    deselected = len(req.get("deselected", []))
    print(f"{event}: merged={merged} unmerged={unmerged} deselected={deselected}", file=sys.stderr)

print(json.dumps({"ok": True}))
```

That's it: `mortis` feeds one JSON object on `stdin`, displays any `stderr` lines prefixed with `[hook:audit]`, and expects one JSON object with `"ok": true` on `stdout`.

## 1. Lifecycle Overview

Hooks fire at **transaction boundaries** (`pre-resolve`, `config-writer`, `post-weave`, `post-prune`, `post-deselect`). They complement — and never replace — Portage's native hooks: ebuild phases (`pkg_setup`, `pkg_preinst`, `pkg_postinst`, `pkg_prerm`, `pkg_postrm`) still run via Portage, and repository sync hooks still use `/etc/portage/repo.postsync.d/*` and `/etc/portage/postsync.d/*`.

Execution order for a live transaction:

```text
[upgrade --sync] -> pre-resolve -> resolve (+ optional config-writer loop) -> fetch / build / merge or unmerge -> post-weave / post-prune
```

Standalone `mortis --deselect` skips `pre-resolve` and dependency resolution, validates manifests before editing `@world`, and runs `post-deselect` after removing entries.

**Cold-start and config reload:**

- **Cold-start recovery:** `mortis` runs basic write-permission preflight before requiring a valid `/etc/portage`. Even when `/etc/portage` is missing or broken, `pre-resolve` still runs so a controller can generate or repair it.
- **Clean reload:** Whenever any `pre-resolve` hook returns `"changed": true` (or initial config loading failed), `mortis` reloads Portage configuration and replays `EMERGE_DEFAULT_OPTS` cleanly on top of explicit CLI flags (preserving any non-root `--pretend` downgrade). Flags removed from `make.conf` reset cleanly instead of leaking across reloads.

## 2. Manifests, Fast-Path & Security

### 2.1 Discovery & Validation

- **Location:** `<config_root>/etc/mortis/hooks.d/*.conf`, where `<config_root>` resolves from `--config-root`, then non-empty `PORTAGE_CONFIGROOT`, then `/`.
- **Matching:** Non-recursive scan of regular files (or symlinks resolving to regular files) whose basename ends in `.conf` (case-sensitive), does not start with `.`, and is at most `256 KiB`. Subdirectories, dotfiles, and other filenames are ignored silently.
- **Missing directory:** If `hooks.d` does not exist (`ENOENT` or `ENOTDIR`), discovery is a silent no-op.
- **Order & uniqueness:** Manifests load and execute in byte-wise lexicographic filename order (`10-a.conf`, `20-b.conf`). Each manifest must declare a unique `name`.
- **Validation policy:**
  - *Errors:* invalid UTF-8 or INI syntax, missing or duplicate keys, unknown event names, duplicate `name`, non-absolute paths, or security failures.
  - *Fail-closed vs read-only:* aborts immediately (exit `1`) whenever `euid == 0` or on live mutating/fetch commands (`upgrade`, `weave`, `prune`, `deselect`, live `fetch`). On unprivileged strictly read-only runs (`resolve`, `-p`/`--dry-run`, `fetch --emit-plan`, or `weave --autounmask-only` without `--autounmask-write`), invalid manifests warn to `stderr` and are skipped.
  - *Forward compatibility:* unknown `[section]` headers or unknown keys inside `[hook]` warn to `stderr` and are ignored.

### 2.2 INI Format (`[hook]`)

Manifests are UTF-8 INI files with one `[hook]` section. Blank lines and full-line `#` or `;` comments are ignored; **inline `#`/`;` comments after `=` are not supported** (they are treated as part of the value).

| Key | Required | Events | Format & Default | Meaning |
| --- | --- | --- | --- | --- |
| `name` | Yes | All | `[A-Za-z0-9._-]+` (not `.` or `..`, no `/`) | Unique hook name used in logs, env vars, prompts, and auto-stamp filenames. |
| `events` | Yes | All | Space- and/or comma-separated event names | Subscribed events (`pre-resolve`, `config-writer`, `post-weave`, `post-prune`, `post-deselect`). |
| `command` | Yes | All | Quote-aware argv string (`'...'`, `"..."`, `\`); absolute `argv[0]` | Executed directly via `execve` (never `sh -c`). |
| `watch` | No | `pre-resolve` | Space-separated absolute paths (literal paths, not prefixed with `<config_root>`; no glob or `~`/`$VAR` expansion) | Enables pure-Rust `mtime` fast-path; omitted means always run. |
| `stamp` | No | `pre-resolve` | Single absolute file path (literal path, not prefixed with `<config_root>`; no glob or `~`/`$VAR` expansion) | External freshness stamp; default is `<config_root>/var/cache/mortis/hooks/<name>.stamp`. |
| `timeout` | No | All | Positive integer seconds (default: `30`) | Wall-clock deadline per invocation. |
| `on_error` | No | All | `abort` or `warn` (default: `abort` for `pre-resolve` / `config-writer`; `warn` for `post-*`) | Policy on spawn error, timeout, crash, non-zero exit, invalid JSON, stdout overflow, or `"ok": false`. |

- `pre-resolve`: `abort` stops before loading repositories (exit `1`); `warn` logs and continues with existing `/etc/portage`.
- `config-writer`: `abort` stops immediately (exit `1`); `warn` logs and falls through to printing the original conflict without retrying or falling back to built-in `zz-mortis`.
- `post-*`: `warn` logs and preserves the command's exit code; `abort` logs, still runs all remaining subscribed `post-*` hooks, and then exits `1` (already-committed package changes are not rolled back).

### 2.3 `watch` / `stamp` Fast-Path (`pre-resolve` Only)

When a `pre-resolve` hook sets `watch`, `mortis` skips spawning it (`<0.2 ms`) whenever nothing watched has changed:

1. **Scope:** Only `pre-resolve` uses `watch` and `stamp` (configuring them without `pre-resolve` emits a warning and is ignored).
2. **Stamp path:** Uses `stamp` if set (strictly read-only to `mortis`), otherwise the auto-managed `<config_root>/var/cache/mortis/hooks/<name>.stamp`.
3. **Start clock:** Record `T_start` before inspecting watched paths.
4. **Read stamp:** Explicit `stamp` uses `stat` (following symlinks); auto-managed stamp uses `lstat`, rejects symlinks/non-regular files, and enforces §2.5 root ownership/mode checks when `euid == 0`. A missing, unreadable, or unsafe stamp marks the hook dirty (still scanning `watch` for auto-managed stamps).
5. **Walk `watch`:** Compute `T_watch` as the maximum nanosecond `mtime` across all watched paths:
   - Missing, dangling, or unreadable entries mark the hook dirty immediately.
   - Symlinks contribute `max(mtime(lstat), mtime(stat))`.
   - Directories walk recursively (deduplicated by `(st_dev, st_ino)`), skipping VCS directories (`.git`, `.hg`, `.svn`, `CVS`, `RCS`, `SCCS`, `_darcs`, `.bzr`).
   - Traversal stops at **`4,096` entries** per hook (exceeding the cap warns and marks dirty).
6. **Decision:** Skip spawning iff a valid stamp exists, initial Portage config loaded cleanly, the scan completed within the cap, and `T_watch <= T_stamp`. Otherwise spawn the hook.
7. **Post-run auto-stamp update:** After `exit 0` + `"ok": true`:
   - Updated only when `!read_only || changed == true`, setting `mtime` (`futimens`) to the pre-spawn **`T_watch`** (falling back to `T_start` only if the scan was incomplete — never `now`, so edits made while the hook runs are not swallowed).
   - Unprivileged cache-dir permission errors (`EACCES`/`EROFS`/`EPERM`) skip writing silently; under `euid == 0`, stamp security violations fail closed (exit `1`).
   - After a successful `config-writer` run by the same hook, `mortis` re-scans `watch` and refreshes the auto-managed stamp to the new `T_watch` only if the re-scan completes cleanly within the cap.

Because this fast-path compares `mtime` only, same-tick writes or timestamp-preserving tools (`cp -a`, `tar -p`, `git checkout`) can keep `T_watch <= T_stamp`. Hooks needing strict content hashing should omit `watch` or maintain their own `stamp`.

### 2.4 Opt-Outs & Command Scope

Pass `--no-hooks` or set `MORTIS_NO_HOOKS=1` to disable all hooks for a run (this skips manifest loading/validation and routes `--autounmask-write` to built-in `zz-mortis`).

Hooks **never** run for: `config`, `replay`, `sync`, `search` (`-s`/`-S`/`-I`), `why`, `deps`, `show`, `files`, `belongs`, `use`, `doctor`, `completions`, `__complete`, `fetch --plan <file>` (replay saved plan), `--help`, or `--version`.

| Command | `pre-resolve` | `config-writer` | `post-*` |
| --- | --- | --- | --- |
| `upgrade` / `weave` (live) | `read_only: false` (`true` if `--autounmask-only` without `--autounmask-write`) | If `--autounmask-write` + purely fixable conflict | `post-weave` (when wave runs or `@world` targets are recorded; never under `--autounmask-only`) |
| `upgrade` / `weave` (`-p` / `--dry-run`) | `read_only: true` | Never | Never |
| `resolve` | `read_only: true` | Never | Never |
| `fetch` (native or `--solver=portage`) | `read_only: dry_run \|\| emit_plan` (`--emit-plan` = resolve-only plan output) | Never | Never |
| `prune` (live / `-p` / `--dry-run`) | `read_only: false` / `true` | Never | `post-prune` (live wave only) |
| `--deselect` (live / `-p`) | Never | Never | `post-deselect` (live, when atoms removed) |

`post-*` hooks never fire when `--ask` is declined, resolution fails, or no packages or `@world` entries change.

### 2.5 Root Security Checks

Discovery calls `lstat(<config_root>/etc/mortis/hooks.d)` **first**. If `hooks.d` is absent (`ENOENT`/`ENOTDIR`), `mortis` stops immediately without checking ancestor directories (so `/tmp/...` test roots with no `hooks.d` work cleanly).

When `euid == 0` and `hooks.d` exists (even as a symlink), `mortis` enforces five fail-closed checks (exit `1` on violation):

1. **Ancestry & symlinks:** Every ancestor directory up to `/` and every symlink hop (max `40`) plus its resolved target must be owned by `uid 0` and not group- or world-writable (`mode & 0o022 == 0`).
2. **Hook directory:** `hooks.d` must resolve to a root-safe directory passing rule 1.
3. **Manifest files:** Each `.conf` is verified per rule 1, opened with `O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK`, and confirmed via `fstat` to be a root-safe regular file.
4. **Hook executable:** `argv[0]` must pass rule 1, resolve to a regular file, and have at least one execute bit (`mode & 0o111 != 0`).
5. **Auto-managed stamps:** Parent directories (`0755`) must pass rule 1; `<name>.stamp` is opened with `O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC` (`0644`) and verified via `fstat` as a root-safe regular file.

When `euid != 0`, `uid 0` and `0o022` checks are relaxed while syntax, schema, and absolute-path checks still apply.

## 3. Wire Protocol (`schema_version = 1`)

### 3.1 Process Isolation, Streams, Signals & Machine Output

- **Isolation:** Executed via direct `execve` with `cwd = /` in its own process group.
- **Streams (concurrent pipe I/O):**
  - `stdin`: one `\n`-terminated UTF-8 JSON object followed by EOF (`EPIPE` on early hook exit is ignored).
  - `stdout`: strictly one UTF-8 JSON object under **`1 MiB`**.
  - `stderr`: human diagnostics only; first **`64 KiB`** captured and printed with `[hook:<name>] ` prefix, remainder drained so chatty hooks never get `SIGPIPE`.
- **Success:** Exit `0` within `timeout`, valid JSON on `stdout` under `1 MiB`, and `"ok": true`.
- **Timeouts:** On deadline expiry, `mortis` terminates the hook's process group (`SIGTERM`, 2 s grace, `SIGKILL`) and applies `on_error`.
- **External signals:** `SIGINT`/`SIGTERM` sent to `mortis` is forwarded to the hook's process group, **always overrides `on_error`**, and exits `130` (`SIGINT`) or `143` (`SIGTERM`). During live `weave`/`prune`, the first `SIGINT` stops the wave cleanly (`aborted: true`) and still runs `post-*`; a second `SIGINT` cancels the hook.
- **Crashes:** Unexpected internal signal kills (`SIGSEGV`, `SIGABRT`, OOM `SIGKILL`) follow `on_error`.
- **`--json` / `--ndjson` output purity:**
  - `pre-resolve` / `config-writer` abort: emits `{"error": {"message": "hook '<name>': <reason>"}}` (`--json`) or `{"event": "hook_error", "hook": "<name>", "message": "<reason>"}` (`--ndjson`).
  - `post-*` abort: never appends a second JSON document under `--json` (diagnostics go to `stderr`, exit `1`); under `--ndjson`, appends one `hook_error` line per aborting hook.

### 3.2 Environment Variables

`mortis` inherits the caller's environment after scrubbing injection hazards, aligns `ROOT` and `PORTAGE_CONFIGROOT` with the lexically normalized effective roots (without requiring paths to exist yet), and sets the `MORTIS_*` variables below:

- **Always scrubbed:** `BASH_ENV`, `ENV`, `IFS`, `CDPATH`, `SHELLOPTS`, `BASHOPTS`, and all `BASH_FUNC_*`.
- **Also scrubbed when `euid == 0`** (`PATH`, `HOME`, `SUDO_USER`, and `DOAS_USER` are preserved):
  - *Dynamic linker:* all `LD_*` variables
  - *Python:* `PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP`, `PYTHONUSERBASE`, `PYTHONINSPECT`, `PYTHONBREAKPOINT`, `EPYTHON`
  - *Perl:* `PERL5OPT`, `PERL5LIB`, `PERLLIB`, `PERL5DB`
  - *Ruby / Node / glibc:* `RUBYOPT`, `RUBYLIB`, `NODE_OPTIONS`, `GCONV_PATH`, `LOCPATH`, `NLSPATH`, `MALLOC_TRACE`

| Variable | Value |
| --- | --- |
| `MORTIS_HOOK_NAME` | Manifest `name` |
| `MORTIS_HOOK_EVENT` | Event name (`pre-resolve`, `config-writer`, `post-weave`, `post-prune`, `post-deselect`) |
| `MORTIS_HOOK_SCHEMA` | `"1"` |
| `MORTIS_ROOT` | Normalized absolute target root (`--root` > `ROOT` > `"/"`) |
| `MORTIS_CONFIG_ROOT` | Normalized absolute config root (`--config-root` > `PORTAGE_CONFIGROOT` > `"/"`) |
| `MORTIS_COMMAND` | Canonical command (`upgrade`, `weave`, `prune`, `resolve`, `fetch`, `deselect`) |
| `MORTIS_NO_HOOKS` | `"1"` (recursion guard for nested `mortis` calls) |

### 3.3 Common Request & Response Envelopes

Every request JSON object includes:

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | `integer` | Always `1`. Reject unknown versions with `{"ok": false, "message": "..."}`. |
| `event` | `string` | Matches `MORTIS_HOOK_EVENT`. |
| `command` | `string` | Matches `MORTIS_COMMAND`. |
| `root` | `string` | Matches `MORTIS_ROOT`. |
| `config_root` | `string` | Matches `MORTIS_CONFIG_ROOT`. |
| `sudo_user` | `string \| null` | Non-empty `SUDO_USER` (fallback `DOAS_USER`), or `null`. |

Every response JSON object uses `{"ok": true, "message": "..."}` (`ok` required; `message` optional/`null`; `pre-resolve` also accepts optional `changed: boolean`, default `false`). Both sides must ignore unknown JSON fields for forward compatibility.

### 3.4 Event Schemas

#### 3.4.1 `pre-resolve`

Adds `read_only` (`boolean`) and `targets` (`string[]`, raw CLI targets — `["@world"]` for bare `upgrade`, `[]` for bare `prune`, non-flag tokens for `fetch --solver=portage`). Response adds optional `changed` (`boolean`, default `false`).

When `read_only` is `true`, hooks **must not** modify `/etc/portage` or declarative files and **must not** fail on `EACCES`; print an optional drift notice to `stderr` and return `{"ok": true, "changed": false}`.

```json
{
  "schema_version": 1, "event": "pre-resolve", "command": "upgrade",
  "root": "/", "config_root": "/", "sudo_user": "alice",
  "read_only": false, "targets": ["@world"]
}
```
Response: `{"ok": true, "changed": true, "message": "updated 2 files in /etc/portage"}`

#### 3.4.2 `config-writer`

Adds `changes` (`Change[]`), guaranteed to be non-empty, merged per atom (`use` flags and `license` tokens deduplicated and sorted), checked against contradictory `flag`/`-flag` pairs, and sorted by `kind` (`unmask` → `keyword` → `license` → `use`) then `atom`.

| `kind` | Required fields | Optional | Target |
| --- | --- | --- | --- |
| `"unmask"` | `atom` (`string`) | `reason` (`string \| null`) | `package.unmask` |
| `"keyword"` | `atom` (`string`), `keyword` (`string`) | `reason` | `package.accept_keywords` |
| `"license"` | `atom` (`string`), `licenses` (`string[]`) | `reason` | `package.license` |
| `"use"` | `atom` (`string`), `flags` (`string[]`) | `reason` | `package.use` |

```json
{
  "schema_version": 1, "event": "config-writer", "command": "weave",
  "root": "/", "config_root": "/", "sudo_user": "alice",
  "changes": [
    {"kind": "keyword", "atom": "=app-i18n/librime-1.18.0", "keyword": "~amd64", "reason": "accept ~amd64 keyword"},
    {"kind": "use", "atom": "=dev-libs/foo-2.0", "flags": ["-minimal", "ssl"], "reason": "required by consumer"}
  ]
}
```

**Post-condition:** Before returning `{"ok": true}`, the hook must have already materialized every change under `<config_root>/etc/portage`.

#### 3.4.3 `post-weave`

Fires after a live `weave`/`upgrade` finishes (including partial failures, `aborted: true`, or empty-plan `@world` recording). Never deselects `@world` atoms, so it has no `deselected` field.

| Extra field | Type | Meaning |
| --- | --- | --- |
| `oneshot` | `boolean` | `true` when `-1`/`--oneshot` was active (`@world` untouched). |
| `aborted` | `boolean` | `true` if the wave stopped early due to signal or fatal error. |
| `explicit_targets` | `string[]` | Canonicalized CLI targets (`world`/`system` → `@world`/`@system`). |
| `recorded_world` | `string[]` | All canonical atoms ensured in `@world` (`[]` if `oneshot` or none recorded). |
| `merged` | `string[]` | Full `cat/pkg-ver` (CPV) strings merged during the wave. |
| `unmerged` | `string[]` | CPV strings unmerged during the wave (e.g. soft-blocked replacements). |
| `failed` | `string[]` | CPV strings that failed during pretend, fetch, build, merge, or unmerge. |

```json
{
  "schema_version": 1, "event": "post-weave", "command": "weave",
  "root": "/", "config_root": "/", "sudo_user": "alice",
  "oneshot": false, "aborted": false,
  "explicit_targets": ["app-i18n/librime"], "recorded_world": ["app-i18n/librime"],
  "merged": ["app-i18n/opencc-1.4.2", "app-i18n/librime-1.18.0"],
  "unmerged": [], "failed": []
}
```

#### 3.4.4 `post-prune`

Fires after a live `prune` wave finishes.

| Extra field | Type | Meaning |
| --- | --- | --- |
| `aborted` | `boolean` | `true` if the prune wave aborted early. |
| `explicit_targets` | `string[]` | Canonicalized CLI targets (`[]` for whole-system depclean). |
| `unmerged` | `string[]` | Full CPV strings unmerged during the wave. |
| `deselected` | `string[]` | Exact `@world` atoms removed on disk (`[]` on `--deselect=n`, orphan-only clean, or failure/abort). |
| `failed` | `string[]` | CPV strings whose unmerge failed. |

```json
{
  "schema_version": 1, "event": "post-prune", "command": "prune",
  "root": "/", "config_root": "/", "sudo_user": "alice",
  "aborted": false, "explicit_targets": ["app-i18n/librime"],
  "unmerged": ["app-i18n/librime-1.18.0", "app-i18n/opencc-1.4.2"],
  "deselected": ["app-i18n/librime"], "failed": []
}
```

#### 3.4.5 `post-deselect`

Fires after live standalone `mortis --deselect` removes at least one atom from `@world`. Extra field: `deselected` (non-empty `string[]` of exact removed atoms).

```json
{
  "schema_version": 1, "event": "post-deselect", "command": "deselect",
  "root": "/", "config_root": "/", "sudo_user": "alice",
  "deselected": ["sys-apps/ripgrep"]
}
```

## 4. `config-writer` Contract & Re-Solve Loop

For user-facing `--autounmask-*` behavior and the built-in `zz-mortis` writer, see [COMPATIBILITY.md](COMPATIBILITY.md). This section documents how those flags drive an external `config-writer` hook.

### 4.1 Trigger Flags & Scope Filters

- **`--autounmask-write=y`** (default: `n`): Required to invoke `config-writer` on live `weave`/`upgrade` runs, and only when every remaining conflict is fixable via config changes (never called if a missing package, blocker, cycle, or contradictory USE conflict remains).
- **`--autounmask-continue`** (default: `auto` → `y` with `--ask`, `n` unattended): Controls whether `mortis` reloads config and re-solves after `config-writer` returns `{"ok": true}`.
- **`--autounmask-only`**: Runs resolution and optional `config-writer` calls without merging; when used without `--autounmask-write`, `pre-resolve` receives `read_only: true`.
- **Pre-hook filters:** `--autounmask=n`, `--autounmask-license=n` (withholds license entries and treats required licenses as unfixable), `--autounmask-keep-masks`, `--autounmask-keep-keywords`, `--autounmask-use`, and `--autounmask-unrestricted-atoms` filter or shape `changes[]` before `config-writer` is invoked.

### 4.2 Prompting, Machine Output & Exit Codes

| Mode | Behavior | Exit code |
| --- | --- | --- |
| Read-only (`-p`, `--dry-run`, `resolve`) or `--autounmask-write=n` | Never invokes `config-writer`; prints conflict and exits. | `1` (`0` with `--autounmask-only`) |
| Live + `--ask` (TTY) | Shows proposed changes (highlighting license terms and `|| ( ... )` alternatives) and prompts `Apply N changes via <hook-name \| /etc/portage/package.*/zz-mortis>[ and continue]? [Yes/No]`. Non-TTY fails before writing. | `Yes`: follows `continue` below; `No` / non-TTY: `1` |
| Live unattended, `continue = n` | Invokes `config-writer` without prompting and stops. `--json` emits one plan with `"autounmask_applied": true` and `"applied_changes"`; `--ndjson` emits `{"event": "autounmask_applied", "changes": [...], "continued": false, "plan": ...}`. | `1` (`0` with `--autounmask-only`) |
| Live, `continue = y` | Invokes `config-writer` (`--ndjson` emits `{"event": "autounmask_applied", "changes": [...], "continued": true}` per round), reloads config, and re-solves. | Proceeds to merge, or `0` with `--autounmask-only` (`--ndjson` emits `{"event": "autounmask_only", "plan": ...}`) |

Explicit `--ask` combined with `--json` or `--ndjson` is a CLI error (exit `2`); inherited `EMERGE_DEFAULT_OPTS="--ask"` is suppressed automatically.

### 4.3 Selection Precedence & Built-In Fallback

- The **first** valid manifest (in lexicographic filename order) declaring `config-writer` exclusively owns all `config-writer` requests; subsequent manifests declaring `config-writer` emit a warning and are ignored for that event.
- If a configured `config-writer` hook fails (under either `abort` or `warn`), `mortis` **never** silently falls back to built-in `zz-mortis`.
- When no `config-writer` hook is configured (or hooks are disabled), `mortis` writes atomically to `<config_root>/etc/portage/package.{unmask,accept_keywords,license,use}/zz-mortis`, preserving flat-file and root-safe symlink layouts (subject to §2.5 checks when `euid == 0`).

### 4.4 Bounded Re-Solve Loop & Stagnation

- When continuing, `mortis` loops up to **8 rounds** without re-running `pre-resolve`, keeping repository, VDB, and binpkg indexes warm and reloading only Portage configuration between rounds.
- **Stagnation & round cap:** If a later round proposes only changes already applied earlier — usually because a hook returned `"ok": true` without writing to `/etc/portage`, or because env vars or later config files overrode the write — `mortis` stops immediately.
- **Stop behavior:** Both stagnation and exhausting round 8 exit `1` (`0` under `--autounmask-only`) while preserving cumulative `autounmask_applied` and `applied_changes` in `--json`/`--ndjson` output.

## 5. Hook Author Checklist

- **Guard cross-root runs:** Return a clean no-op (`{"ok": true, "changed": false}` / `{"ok": true}`) whenever `root != "/"` or `config_root != "/"` unless your tool explicitly manages that root.
- **Respect `read_only: true`:** Never write files or fail on `EACCES` during read-only `pre-resolve` calls.
- **Preserve user ownership:** Under `sudo`/`doas`, keep existing `uid:gid` (or resolve `sudo_user`) on user-owned repos so you never leave root-owned files behind.
- **Write atomically, never auto-commit:** Stage writes via sibling tempfile + `fsync` + `rename`; leave Git diffs dirty for human review.
- **Use `recorded_world` and `deselected` directly:** Track persistent packages from `recorded_world` (`post-weave`) and remove only `deselected` (`post-prune` / `post-deselect`), never raw transitive `merged`/`unmerged` lists.
- **Stay fast and offline:** Avoid network calls or builds in hooks, and configure `watch` on `pre-resolve` hooks so clean runs never spawn a subprocess.
- **Keep `stdout` clean:** Redirect child tool output to `stderr` or `/dev/null` so `stdout` emits only one JSON object under `1 MiB`.
