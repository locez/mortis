# How Mortis Schedules Builds

> **30-Second TL;DR**
> - **One dynamic jobserver, never detached for RAM:** Cooperating builds (`make`, Cargo, Ninja `>= 1.13`) share a single wave-wide Linux FIFO jobserver whose circulating tokens shrink and grow mid-build through a **token vault**—avoiding both `N x M` thread explosions and static `-j1` stalls.
> - **Count memory once, not twice:** Admission tracks only *unmaterialized* peak RAM (estimated peak minus live process memory) and per-mount `tmpfs` growth across Portage `pid-sandbox` namespaces, stopping cold-start OOM bursts without stalling steady-state builds.
> - **Protect your host automatically:** A `500ms` closed-loop controller reacts immediately to `MemAvailable`, memory/IO PSI, and swap-ins while build children default to `SCHED_BATCH`, `nice +10`, and lowest best-effort I/O priority.

Companion docs: [ARCHITECTURE.md](ARCHITECTURE.md) (workspace & merge safety),
[COMPATIBILITY.md](COMPATIBILITY.md) (Portage parity & CLI defaults), and
[SEMANTICS.md](SEMANTICS.md) (solver & DAG rules).

---

## 1. End-to-End Architecture (3 Coordinated Layers)

Instead of guessing one fixed `-j` up front, `mortis` separates build
scheduling into **macro admission and order** (which packages overlap),
**micro parallelism** (how many compiler threads circulate across them), and
**closed-loop host protection** (how quickly threads yield under pressure):

```mermaid
flowchart LR
    plan["Dependency Plan"] --> dag["DAG Priority & 4-Tier Profiles"]
    dag --> fetch["Parallel Fetch & Staging"]
    fetch --> gate["Macro Admission Gates"]
    gate -->|"Shared pool"| vault["Dynamic FIFO Token Vault"]
    gate -->|"Static cap"| st["Static-Capped Build (-jK)"]
    vault --> builds["Active ebuild Builds (SCHED_BATCH, nice +10)"]
    st --> builds
    builds --> merge["Serialized Merge (non-barrier bypass)"]
    builds -.->|"EMA peak RAM, time, tmp"| ema["build-profiles.json (ROOT == /)"]
    ema -.-> dag
    builds -.->|"Live RssAnon & phase"| tel["500ms Host & Cgroup v2 Telemetry"]
    tel --> aimd["Asymmetric AIMD Controller"]
    aimd -->|"Active thread budget"| vault
    aimd -->|"Pressure pause & ceiling"| gate
```

---

## 2. Hardware Envelope & Package Sizing

### Hardware Envelope (Cgroup v2 Aware)

`mortis` walks `/proc/self/cgroup` ancestors up to `/sys/fs/cgroup` and sizes
every limit to the tightest active host or container envelope:

| Limit | How It Is Computed | Examples |
| --- | --- | --- |
| Effective cores | `min(host logical cores, cpuset.cpus.effective, floor(cpu.max quota / period))` (`>= 1`) | `64c` host w/ `cpu.max=4c` → `4` |
| Effective total RAM | `min(host MemTotal, min(memory.max, memory.high))` | `256 GiB` host w/ `memory.max=6 GiB` → `6 GiB` |
| Effective available RAM | `min(host MemAvailable, cgroup limit - min(memory.current, anon + shmem + kernel))` | Reclaimable page cache does not falsely starve containers |
| RAM safety reserve | `15%` of effective total RAM, clamped between `min(512 MiB, 25% total)` and `2 GiB` | `1 GiB` → `256 MiB`, `6 GiB` → `0.90 GiB`, `16+ GiB` → `2.0 GiB` |
| Default `--jobs` | `min(cpu cap, ram cap)` clamped to `1..=8` (`cpu cap = cores` if `<= 2` else `cores / 2`; `ram cap = max(1, floor(GiB) / 2)`) | `4c / 6 GiB` → `2`, `16c / 16 GiB` → `8`, `32c / 128 GiB` → `8` |
| Jobserver pool ceiling | `min(MAKEOPTS -j, effective cores)` when set, else `effective cores` (`<= 4,096` preloaded tokens) | `16c` w/ `MAKEOPTS=-j16` → `16` (`15` explicit `+` tokens) |
| Heavy + Mega build cap | `min(clamp(cores / 4, 1, 4), ram cap)` (`ram cap = 1` below `14 GiB`, else `clamp(total RAM / 10 GiB, 2, 4)`) | `4c / 6 GiB` → `1`, `16c / 16 GiB` → `2`, `32c / 128 GiB` → `4` |

*(Memory pressure takes `max(host, cgroup)` from `/proc/pressure/memory` and cgroup `memory.pressure`; I/O pressure reads `/proc/pressure/io` with cgroup `io.pressure` as fallback.)*

### 4-Tier Package Profiles, `*FLAGS`, and Learned History

Assigned **once** per package at wave compile time (zero hot-loop disk scans):

| Tier | Matched Packages | Peak RAM | Per Thread | Link Reserve | Build Dir | Weight |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| **Light** | `virtual/*`, `acct-*`, `media-fonts`, `app-dicts`, `x11-themes`, `llvm-core/*-common` / `*-symlinks`, no `src_compile`, pure Python/Perl | `256 MiB` | `128 MiB` | `0` | `64 MiB` | `2` |
| **Standard** | Default C, autotools, small CMake/Meson | `1 GiB` | `384 MiB` | `256 MiB` | `256 MiB` | `8` |
| **Heavy (C++/Qt)** | `CHECKREQS_MEMORY >= 1 GiB`, VDB size `>= 64 MiB`, `dev-qt/*`, `kde-*/*`, `sci-*/*`, large C++/media builds (`mesa`, `qemu`, `ffmpeg`, etc.), or Qt/KDE/Boost/LLVM deps | `3 GiB` | `768 MiB` | `2 GiB` | `1.5 GiB` | `32` |
| **Heavy (Rust)** | Cargo crates (`BDEPEND` has `dev-lang/rust` or `virtual/rust`, excluding `dev-lang/rust`) | `5 GiB` | `1 GiB` | `2.5 GiB` | `1.5 GiB` | `32` |
| **Mega** | `CHECKREQS_MEMORY >= 4 GiB`, `llvm-core/*`, `gcc`, `rust`, `zig`, `ghc`, `chromium`, `firefox`, `webkit-gtk`, `nodejs`, `qtwebengine`, `libreoffice`, `zed`, `pytorch`, `tensorflow` | `8 GiB` | `1.5 GiB` | `5 GiB` | `6 GiB` | `128` |

- **`*FLAGS` modifiers** (`Standard`+, honoring `env > package.env > make.conf`): non-jobserver LTO (`-flto`, `-flto=auto`, `-flto=thin`, Rust `-C lto`) doubles link reserve and raises peak RAM (Heavy C++ LTO → `7 GiB` peak / `4 GiB` link; `-flto=jobserver` and `-fno-lto` opt out); `-g`/`-ggdb*`/`-gdwarf*` adds `+256 MiB/thread` and `+50%` link reserve to peak (when non-LTO); `-fuse-ld=lld`/`mold` adds `+50%` link reserve to peak (when non-LTO).
- **`CHECKREQS_*` floors:** `CHECKREQS_MEMORY` and `CHECKREQS_DISK_BUILD` act as hard floors on peak RAM and build-dir size (promoting tier at `>= 1 GiB` / `>= 4 GiB`).
- **Learned history (`build-profiles.json`):** Enabled on live `ROOT == /` runs only (`/var/cache/mortis/build-profiles.json` as root, `$XDG_CACHE_HOME/mortis/build-profiles.json` otherwise). Stores up to `4,096` per-package exponential moving averages (`alpha = 0.35`, clamped to `[0.5x, 2.5x]` of the static tier estimate, symlink-safe `<= 1 MiB` read, atomic `0600` temp-file rename).

---

## 3. Execution Order & Macro Admission Flow

To prevent long-tail stragglers, `mortis` computes each package's critical-path
length (its own weight plus the longest chain of downstream dependents) once per
wave:

- **Fetch queue:** barrier binpkgs → barrier prerequisites → longest critical path → fewest unmet build prerequisites.
- **Build queue:** unblocks a barrier → longest critical path → most transitive dependents → largest own weight.
- **Merge queue (1 at a time):** highest downstream critical path → most direct waiting ebuilds. While a `merge-wait` barrier (`@system`, core toolchains, or `!!` hard blocker) waits for active builds to drain to `0`, ready **non-barrier** merges bypass it immediately.

Each ready source build passes through the macro admission gates and drains
excess idle tokens **before** spawning:

```mermaid
flowchart TD
    cand["Next Ready Ebuild (critical-path sorted)"] --> cap{"Active builds at --jobs cap?"}
    cap -->|Yes| defer["Defer & report waiting reason"]
    cap -->|No| zero{"Zero builds currently active?"}
    zero -->|"Yes: zero-deadlock"| route["Choose Shared Pool vs Static Cap"]
    zero -->|No| g12{"Token reseed draining or host pressure/PSI hot?"}
    g12 -->|Yes| defer
    g12 -->|No| g3{"Opt-in --load-average exceeded?"}
    g3 -->|Yes| defer
    g3 -->|No| g4{"PORTAGE_TMPDIR mount space low?"}
    g4 -->|Yes| defer
    g4 -->|No| g5{"Mega at 2 or Heavy+Mega at tier cap?"}
    g5 -->|Yes| defer
    g5 -->|No| g6{"Remaining RAM headroom covers peak + tmpfs?"}
    g6 -->|No| defer
    g6 -->|Yes| g8{"Active builds + static caps below thread budget?"}
    g8 -->|No| defer
    g8 -->|Yes| route
    route -->|"Shared jobserver pool"| clamp["Clamp thread budget to RAM ceiling & sync pre-drain idle tokens"]
    route -->|"Static-capped build"| stmode["Compute RAM/tier-aware -jK & reserve K slots"]
    clamp --> spawn["Spawn ebuild(1) in isolated process group"]
    stmode --> spawn
```

- **Gate thresholds:** Pressure pauses during Shrink/Emergency, `3s` post-shrink hold, or live memory PSI `some > 5%` / `full > 2%`. Opt-in `--load-average` pauses above limit, resumes at `<= 90%`, and paces new launches by `2s` above `75%`. `PORTAGE_TMPDIR` preserves `512 MiB` free on `tmpfs` and `256 MiB` on disk mounts.

---

## 4. Zero-Double-Count RAM & `tmpfs` Lifecycle

Pure static reservations double-count RAM once compilers allocate memory; pure
live memory lets cold-start bursts slip through and OOM seconds later. `mortis`
reserves only the **unmaterialized** portion (`max(0, estimated peak - live RssAnon)`):

```mermaid
flowchart LR
    p1["1. unpack / configure - live 0.05G + reserve 2.95G = 3.0G"] --> p2["2. compile - live 2.2G + reserve 0.8G = 3.0G"]
    p2 --> p3["3. link - live 3.0G + reserve 0G = 3.0G"]
    p3 --> p4["4. install / package - live 0.1G, reserve 0G, tier slot freed"]
```

- **Across `FEATURES="pid-sandbox"`:** Scans `/proc/<pid>/stat` once using the union of parent-PID descendants and process group, summing `RssAnon` for live accounting (and `RssAnon + VmSwap` for learned peak history).
- **`hidepid=2` fallback:** When `/proc` hides child memory, the unmaterialized reserve decays linearly from estimated peak at `5s` down to the link reserve at `20s`.
- **Per-mount `PORTAGE_TMPDIR`:** Tracks written growth (`used - baseline`) separately per mount (`st_dev` + filesystem type). Written `tmpfs` pages already deduct from kernel `MemAvailable`, so only *unmaterialized* `tmpfs` growth reduces macro RAM headroom—and disk-backed `package.env` `notmpfs` builds never count against `tmpfs` RAM headroom.

---

## 5. Dynamic FIFO Token Vault & Asymmetric AIMD

### Token Vault Timeline

A wave creates one FIFO preloaded with `pool ceiling - 1` single-byte `+`
tokens (`in pipe + in children + in vault + leaked` stays strictly conserved;
tokens are **never** minted mid-wave). Whenever the controller needs fewer
active threads, it arms Linux `EPOLLIN` on the FIFO and pulls returning tokens
into the vault mid-build:

```mermaid
sequenceDiagram
    participant T as Telemetry
    participant S as Scheduler
    participant V as FIFO and Token Vault
    participant A as Build A
    participant B as Build B

    Note over S,V: 16-core / 16 GiB host (8 GiB avail, 2 GiB safety reserve, 15 explicit FIFO tokens)
    S->>V: Cold-start clamp budget=8, pre-vault 8 tokens before spawn (7 in FIFO)
    S->>A: Spawn Build A [js] (1 implicit slot + up to 7 FIFO tokens)
    S->>V: Build B joins (2 shared builds, budget=8), vault=9 (6 in FIFO)
    S->>B: Spawn Build B [js] (Build A and B share 8 total threads)

    Note over T: External workload spikes +3 GiB RAM (MemAvailable drops below 1.5 GiB)
    T->>S: Available RAM below 75% of reserve or PSI spike triggers Emergency
    S->>V: Halve thread budget 8 to 4 (vault target=13), arm EPOLLIN
    A-->>V: Compile unit finishes, returns '+' token (reclaimed into vault under 1s)
    B-->>V: Compile unit finishes, returns '+' token (reclaimed into vault under 1s)
    Note over A,B: Both builds smoothly drop to 4 total threads without exiting

    B->>S: Build B finishes (1 shared build left)
    T->>S: Memory frees up, after 4s quiet Green grows +1 every 2.5s up to 12
    S->>V: Vault target=4, release vaulted tokens back into FIFO
    V-->>A: Tail Build A absorbs freed tokens and scales up to 12 threads
```

### Asymmetric 3-Zone AIMD State Machine

Closed-loop control ticks every `500ms` **only while builds are active** (zero
idle `/proc` polling; `200ms` re-check while deferred on resources). Reactive
safety watches pure live `MemAvailable`, while the predictive RAM ceiling
estimates observed memory per active thread via O(1) kernel `FIONREAD` pipe
occupancy plus a link-spike buffer for Heavy/Mega builds:

```mermaid
stateDiagram-v2
    [*] --> Green
    Green : GREEN (+1 thread / 2.5s after 4s quiet, up to RAM and CPU ceilings)
    Hold : HOLD (deadband steady, 3s post-shrink admission pause)
    Shrink : SHRINK (-max(1, budget/6), 1.5s cooldown, pause admissions)
    Emergency : EMERGENCY (halve thread budget, 1.0s cooldown, pause admissions)

    Green --> Hold : avail RAM below reserve + 1 thread, mem PSI some 2%+ / full 0.5%+, io full 4%+, or pswpin 100+/s
    Green --> Shrink : avail RAM below reserve, mem PSI some 5%+ / fast full 0.5%+, io full 10%+, or pswpin 500+/s (2 ticks)
    Green --> Emergency : avail RAM below 75% reserve, mem PSI full 2%+ / fast some 15%+, or pswpin 2000+/s (2 ticks)
    Hold --> Green : all signals quiet
    Hold --> Shrink : shrink trigger
    Hold --> Emergency : emergency trigger
    Shrink --> Hold : pressure eases into deadband
    Shrink --> Green : all signals quiet (grows after 4s)
    Shrink --> Emergency : emergency trigger
    Emergency --> Shrink : pressure eases to shrink
    Emergency --> Hold : pressure eases into deadband
    Emergency --> Green : all signals quiet (grows after 4s)
```

### Zero-Inflation Leak Recovery

- **Graceful aborts:** On `SIGINT`, failure, or `--keep-going` cascades, `mortis` sends `-pgid` `SIGTERM` to aborted builds in parallel with a `250ms` grace window (shared `350ms` join deadline) so tools return borrowed tokens before escalating to `-pgid` `SIGKILL`.
- **Drain and reseed:** If a shared-pool build dies by signal (e.g., OOM killer or forced `SIGKILL`), `mortis` watches for sustained starvation (`>= 5s` with empty FIFO via `FIONREAD == 0` and build CPU `< 50%`). When detected, new shared-pool launches pause until running builds finish on their implicit slots, then the FIFO reseeds cleanly to full capacity.

---

## 6. Build-Tool Routing & Host Responsiveness

```mermaid
flowchart TD
    admit["Admitted Build"] --> ucap{"Per-package cap below pool ceiling? (package.env / MAKEOPTS / NINJAOPTS / CMAKE_BUILD_PARALLEL_LEVEL / CARGO_BUILD_JOBS)"}
    ucap -->|Yes| sb["Static-Capped Build (-jK)"]
    ucap -->|No| tool{"Build Tool"}
    tool -->|"GNU Make / emake"| fmake["Shared Pool: MAKEFLAGS keeps non -j flags + --jobserver-auth=fifo + SANDBOX_WRITE"]
    tool -->|"Cargo / rustc"| fcargo["Shared Pool: MAKEFLAGS + defense-in-depth CARGO_BUILD_JOBS"]
    tool -->|"Ninja / CMake / Meson / qtwebengine / chromium"| nprobe{"Build-host Ninja 1.13+? (VDB if ROOT == /, else ninja --version)"}
    nprobe -->|Yes| fninja["Shared Pool: strip -j from NINJAOPTS (emit NINJAOPTS='-l0' if make.conf had -jN) and clear CMAKE_BUILD_PARALLEL_LEVEL"]
    nprobe -->|"No: old Ninja / samu"| sb
    tool -->|"Go / scons / waf / bazel / rust x.py / firefox"| sb
    fmake --> pool["Shared Global Thread Budget (shared pool: 1 implicit + vaulted FIFO tokens)"]
    fcargo --> pool
    fninja --> pool
    sb -->|"Static cap: explicit -jK, deduct K slots from shared pool"| pool
```

*(Non-Ninja shared-pool builds also receive a bounded defense-in-depth `NINJAOPTS` whenever build-host Ninja is `< 1.13`, guarding against ebuilds that invoke `eninja` transitively.)*

### Keeping Interactive Systems Snappy

- **Default OS politeness:** When `PORTAGE_NICENESS` is unset, build children run with `SCHED_BATCH` + `nice +10`; when `PORTAGE_IONICE_COMMAND` is unset, `mortis` sets `IOPRIO_CLASS_BE` priority `7`. On an idle machine this costs ~0% throughput while letting desktop apps and SSH preempt immediately.
- **Foreground CPU courtesy:** When builds run niced (`nice > 0`) on `>= 4` cores *without* a cgroup CPU quota, if 2-second average `/proc/stat` non-nice `user%` reaches `>= 35%`, `mortis` softly trims the CPU ceiling (never below half of effective cores). Automatically disabled inside CPU-limited cgroup containers or when `PORTAGE_NICENESS="0"`.

---

## 7. User Controls & Reading the Dashboard

User configuration always wins in Portage order: **CLI > process env > `/etc/portage/package.env` > `make.conf`**.

| Knob | Behavior |
| --- | --- |
| `--jobs=N` / `-j N` | Max concurrent packages (`-j1` strictly serial). Bare `-j` uses logical CPUs; omitted uses hardware-aware auto `1..=8`. |
| `--load-average=L` / `-l L` | Opt-in load gate with `10%` hysteresis (`resume <= 90%`) and `2s` pacing above `75%` (never deadlocks when zero builds are active). |
| `MAKEOPTS="-jN ..."` | Globally caps jobserver pool to `min(N, effective cores)`; per-package `-jN` below pool runs static-capped; preserves non-`-j` flags (`-l`, `-O`, `-k`). |
| `NINJAOPTS` | Per-package `-jN` below pool caps Ninja; global `-jN` becomes `-l0` for shared FIFO Ninja `>= 1.13`, or explicit `-jK` for older Ninja/`samu`. |
| `CARGO_BUILD_JOBS` / `CMAKE_BUILD_PARALLEL_LEVEL` / `GOMAXPROCS` | Always respected as upper caps; `CARGO_BUILD_JOBS` or `CMAKE_BUILD_PARALLEL_LEVEL` below pool runs static-capped; `CMAKE_BUILD_PARALLEL_LEVEL` is cleared for shared Ninja `>= 1.13`; `GOMAXPROCS` is clamped downward when unset or above the active job cap. |
| `PORTAGE_TMPDIR` (`notmpfs`) | Tracked per mount (`st_dev` + filesystem type); disk-backed `notmpfs` builds never reduce `tmpfs` RAM headroom. |
| `PORTAGE_NICENESS` | Unset → `SCHED_BATCH` + `nice +10`. `"0"` or `""` → disables **both** `nice +10` and `SCHED_BATCH`. `"5"` → `+5` nice only. |
| `PORTAGE_IONICE_COMMAND` | Unset → `IOPRIO_CLASS_BE` prio `7`. Custom command → runs yours. `""` → disables default I/O throttling. |

### Reading the Live TTY Dashboard (`--ndjson` for Machine Streams)

```text
  Build    [2/8 jobs] [jobserver 12/16] (waiting: Heavy limit, 1 queued)
           ├─ app-emulation/qemu-9.2.0         compile  [js]  1m24s
           └─ dev-lang/rust-1.99.0             compile  -j8   2m05s
```

- **`[2/8 jobs]`** — active source builds / `--jobs` ceiling.
- **`[jobserver T/C]`** — live thread budget `T` / FIFO pool capacity `C` (**cyan** when `T == C`, **yellow** when throttling `T < C`).
- **`[js]`** (cyan) — attached to the shared dynamic FIFO pool; **`-jK`** (dim) — static-capped build reserving `K` slots out of `T`.
- **`(waiting: <reason>, N queued)`** — live hold reason (`RAM X.X GiB free`, `tmpfs X.X GiB free`, `PSI memory`, `PSI I/O`, `swap thrash`, `MEGA limit`, `Heavy limit`, `slot budget`, `jobserver reseed`, or `load X.X > Y.Y`). Under `--ndjson`, `jobserver_status` and `admission_status` stream as JSON lines.
