# Execution isolation — worker separation, isolated launcher, and revocable grants

Design and synthetic acceptance specification for hub task `#3396` (with
companion spawn-guard task `#3418`), reconciling the decided Phase 1
separate-user executor architecture ([executor.md](executor.md)) with current
`ua-rust` `main` (`b33c9cb9`), hub-user migration (`#3271`), harness sandbox
reporting (`#3279`), cgroup resource ceilings (`#3319`), and hosted capacity
measurement (`#3401`).

**Status:** Slice 0 design specification (docs only; zero production code,
schema, systemd unit, polkit rule, or live host changes in this document).
Safety boundaries, systemd units, polkit rules, and credential/authority
changes are **red tier** and require CTO review, maintainer review, and
explicit owner approval on the exact revision before landing. Live-host
acceptance depends on `#3271` (hub running under dedicated `ua-hub`).

## 1. Current posture and verified spawn inventory (`b33c9cb9`)

As [SECURITY.md](../SECURITY.md) states, `ua-rust` has no OS sandbox today:
every subprocess started by the hub runs as the hub's OS user with host
network and filesystem access. Phase 0 mitigations already on `main`
(`PR_SET_DUMPABLE=0` on Linux, sibling workspace outside `UA_HOME`,
`openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` in `fs_*`, `ua-hub.socket`
port hold, and short-lived `uas_` run/node session credentials) limit
in-process damage and credential blast radius, but any child sharing the hub's
UID can open `$UA_HOME/ua.db` and bypass every registry check.

### 1.1 Every production `Command::new` site on `main` (`b33c9cb9`)

Verified by scanning non-test sources across `crates/`:

| Category | Site (`b33c9cb9`) | Runs today as | Target under `#3396` / `#3418` |
| --- | --- | --- | --- |
| **Untrusted (must route through isolated launcher)** | `crates/ua-tools/src/families/dispatch/executor.rs:791` (`dispatch_task` harness CLI) | hub UID | Isolated `ua-run@<id>.service` via `ua-node` (`ua-agent` UID, per-run proxy, `uas_` credential) |
| **Untrusted (must route through isolated launcher)** | `crates/ua-tools/src/families/workspace/mod.rs:384` (`run_cmd`, `run_cmd_check`, `git_*`, `python_lint_and_format`, `project_build`, `cycles` git probe) | hub UID | Isolated `ua-run@<id>.service` via `ua-node` (`ua-agent` UID, **no hub credential**, no provider env) |
| **Untrusted (must route through isolated launcher)** | `crates/ua-tools/src/families/mcp/gateway.rs:890` (downstream stdio MCP server) | hub UID (with decrypted secrets) | Isolated `ua-mcp@<id>.service` (`DynamicUser=yes`, unique UID per call, secrets delivered directly from `ua-hub` over `mcp.sock`, no workspace access) |
| **Untrusted (local node on hub host)** | Local node agent running on the hub host (Python or Rust node client executing `node_dispatch` / `node_command_start` / ACP items) | hub or owner UID when hub runs as owner | Separate `ua-node` UID; every claimed item executes inside `ua-run@<id>.service` as `ua-agent` (never in-process under `ua-node` or `ua-hub`) |
| **Untrusted / staged (explicitly allowlisted in Phase 1, tracked for Phase 2)** | `crates/ua-tools/src/families/skill_sources/fetch.rs:724` (hardened `git` fetch into hub staging with `core.hooksPath=/dev/null`, protocol allowlist, disk watchdog) | hub UID | Phase 1: explicitly allowlisted in `spawn_guard` and reported in `ua doctor` as residual risk **RR5**. Phase 2: move to a network-only `ua-fetch@<id>.service` unit with zero hub state/credentials. |
| **Trusted hub-internal / CLI diagnostics (allowlisted with written reason)** | `crates/ua-cli/src/ops/doctor.rs:442`, `crates/ua-cli/src/ops/posture.rs:431` (read-only `tailscale` / harness version probes in `ua doctor`) | operator / hub CLI | Trusted CLI diagnostic; never executes workspace or agent-controlled paths. |
| **Trusted hub-internal / CLI maintenance (allowlisted with written reason)** | `crates/ua-cli/src/ops/scheduled_backup.rs:575` (configured backup binary), `crates/ua-cli/src/ops/evidence.rs:1663` (operator-named `--git-anchor-repo` anchor) | hub backup timer / operator CLI | Trusted hub-internal / operator maintenance; no agent-controlled argv or repo hooks. |
| **Trusted operator benchmark helper (allowlisted with written reason)** | `crates/ua-memory/src/bench.rs:527` (`curl` dataset download inside `pub mod bench`, compiled into `ua-memory` library and invoked only by the operator-run `memory-bench` binary) | operator CLI | Compiled into the library so `spawn_guard` counts it; allowlisted with written reason because only an operator running `memory-bench` reaches it (never invoked by `ua serve` or agent tools). |
| **Trusted in-process background jobs (no spawn)** | Lease reaper, startup sweeps, MCP task expiry/pruning, routine scheduler, wake dispatcher, backup scheduler | in-process `ua-hub` | Remain in-process; never execute external workspace binaries. |

Test-only and example-only helpers (`crates/ua-server/examples/bench_mixed.rs:1362`,
`crates/ua-tools/src/families/governance/procscan.rs:241`,
`crates/ua-tools/src/families/workspace/beneath.rs:621`,
`crates/ua-tools/src/families/skill_sources/mod.rs:743`,
`crates/ua-tools/src/families/skill_sources/plumbing.rs:836,841`,
`crates/ua-tools/src/families/skill_sources/fetch.rs:1286`,
`crates/ua-tools/src/families/code/contracts/extract.rs:1168,1224`) are
`#[cfg(test)]` or example-only and excluded from the production spawn surface.

## 2. Hard prerequisites and dependency boundaries

| Task | Relationship to `#3396` | Real boundary effect |
| --- | --- | --- |
| **`#3271` (hub service -> `ua-hub` user)** | **Hard prerequisite for `#3396` acceptance** (not a parallel neighbor) | While the hub and interactive agents share the owner's OS user, no worker isolation test can pass "worker cannot read hub state". `#3271` also establishes the shared-vault ACL and offsite-backup read scope; `ua-agent` / `ua-worker` must **never** be added to the vault ACL or backup read groups. |
| **`#3279` (harness sandbox trial, ends 2027-01-07)** | **Defense-in-depth input only** | Supplies per-harness sandbox posture rows (`sandbox_codex`, `sandbox_claude_code` in `crates/ua-cli/src/ops/posture.rs`). A harness's internal sandbox (bubblewrap/Seatbelt) is never the hub's trust boundary; the boundary is the OS user + cgroup + unit the hub/node launches it in. |
| **`#3319` (recovery & build resource caps)** | **Supplies cgroup v2 ceilings** | Provides `MemoryMax=`, `CPUQuota=`, `TasksMax=`, and slice ceilings applied to `ua-runs.slice` and `ua-run@.service` so runaway builds cannot starve the hub or OOM-kill sibling services. |
| **`#3418` (single isolated launcher + spawn guard)** | **Implementation companion** | Enforces the architectural invariant that all untrusted spawns route through one launcher module (`ua_tools::launcher`) with a CI ratchet test modeled on `crates/ua-ingress/tests/it/ingress_guard.rs`. |
| **`#3401` (hosted capacity benchmarks)** | **Overhead measurement consumer** | Measures unit-launch latency and cgroup overhead on the 4-core desktop and Debian 13 VM before enabling per-call units on high-frequency workspace commands. |

Design and CI-only guard tests (`#3418` baseline) can proceed now with **zero
live host changes**. Enabling isolated worker execution on a live host starts
only after `#3271` completes and the owner approves the exact red-tier revision.

## 3. Target architecture (reconciling `docs/executor.md` and `#3396`)

### 3.1 Accounts, worker identity, and filesystem isolation

Reusing the decided account split in [executor.md](executor.md#51-accounts):

- **`ua-hub`**: runs `ua serve`, owns `UA_HOME` (`/var/lib/ua-rust`, `0700`)
  and `/run/ua-hub/*`. Reads `/etc/ua-rust/env` (`root:ua-hub`, `0640` or
  root-read `EnvironmentFile=`). Never executes workspace or agent-controlled
  binaries once isolated mode is enabled.
- **`ua-node`**: runs `ua node` (local executor node on the hub host, or a
  remote node). Owns `/var/lib/ua-node` (`0700`), `/etc/ua-rust/node/credential`
  (`root:ua-node`, `0640`), `/etc/ua-rust/node/provider.env` (`root:ua-node`,
  `0640`), and per-run socket dirs under `/run/ua-node/r/<run_id>/`. Holds no
  hub database access, no hub secrets, no `CAP_KILL`, and no `CAP_SETUID`.
- **`ua-agent` (the dedicated unprivileged worker user)**: nologin, no sudo,
  distinct from `ua-hub`, `ua-node`, and any human owner account, and excluded
  from shared-vault ACLs and backup read groups. Runs every `ua-run@<id>.service`
  instance.
- **Dynamic `ua-mcp` UIDs (`DynamicUser=yes`, `SupplementaryGroups=ua-mcp`)**:
  one ephemeral UID per downstream stdio MCP server call (`ua-mcp@<id>.service`).

**Worker entity decision (no new principal table):** A disposable worker is
**not** a new long-lived principal row in SQLite. A worker is defined as the
pair `(OS identity ua-agent, per-run systemd unit ua-run@<id>.service)`
supervised by an enrolled executor `node_id`. Every run's `launched` ledger
transition and completion receipt records `{node_id, unit_id, worker_uid,
run_id, attempt, fence}` so an auditor can trace every execution to its exact
unit and attempt without introducing a redundant principal identity class.

**Per-run directories and multi-organization boundary:**

- Each `ua-run@<id>.service` receives a kernel-enforced private runtime
  directory `RuntimeDirectory=ua-run/%i` (`RuntimeDirectoryMode=0700`), private
  `/tmp` (`PrivateTmp=yes`), and a fresh per-run `HOME` copied from the
  read-only harness template (`/var/lib/ua-harness-template/<harness>/`).
- `InaccessiblePaths=-/var/lib/ua-rust -/etc/ua-rust -/var/lib/ua-node` plus
  `ProtectSystem=strict`, `ProtectHome=yes`, `ProtectControlGroups=yes`,
  `NoNewPrivileges=yes`, `CapabilityBoundingSet=`, `AmbientCapabilities=`,
  `PrivatePIDs=yes`, `LimitCORE=0`, `UMask=0077`, and `KillMode=control-group`.
- **Namespaces (`RestrictNamespaces=`):** Once hub-side spawns move out of
  `ua-hub.service`, `ua-hub.service` restores `RestrictNamespaces=yes`. Inside
  `ua-run@.service`, `RestrictNamespaces=` stays unset **only** when the
  configured harness relies on its own user-namespace bubblewrap sandbox
  (`#3279`, defense-in-depth); a separate non-harness template (or unit drop-in)
  for `workspace run_cmd` / `git_*` can set `RestrictNamespaces=yes`.
- **Cross-job workdir isolation:**
  - *Cross-organization:* Strictly enforced in Phase 1. A multi-organization
    hub enrolls one `(ua-node, ua-agent-<org>, workspace-<org>)` per
    organization; enrolling a second organization onto an agent UID already
    serving another is refused (`org_shares_agent_uid`).
  - *Same-organization across jobs:* Per-run `RuntimeDirectory` (`0700`),
    `PrivateTmp=yes`, `PrivatePIDs=yes`, and per-run `hub.sock` cgroup checks
    (`SO_PEERPIDFD`) isolate scratch files, `HOME`, processes, and hub
    credentials. Non-git disposable job workdirs are created `0700` per run;
    for git worktrees sharing a repository `.git` directory, `GIT_CONFIG_*`
    overrides disable `core.hooksPath` and `core.fsmonitor`, and shared-`.git`
    filter/diff drivers remain documented residual risk **RR1** until Phase 2
    per-task clones with `DynamicUser=yes` ([executor.md](executor.md#56-per-run-uids-now-or-later-dynamicuser-vs-worktree-hand-over)).

### 3.2 Privilege bridge and resource ceilings (why templates, not transient units)

**Critical security ruling (preserving [executor.md](executor.md#65-the-spawner-who-starts-runs-and-with-what-authority) Option U):**
The isolated launcher MUST start root-owned **template units**
(`StartUnit("ua-run@<base32-26>.service")` and
`StartUnit("ua-mcp@<base32-26>.service")`), **never** transient units
(`StartTransientUnit` / `systemd-run`) authorized by a polkit unit-name prefix.

Why: polkit's `org.freedesktop.systemd1.manage-units` action exposes only
`unit` and `verb` to rules, never unit properties, and systemd authorizes
`StartTransientUnit` with `verb="start"` before parsing properties. A polkit
rule permitting `StartTransientUnit` on `ua-worker-*` is therefore
**root-equivalent** (a compromised caller can request `User=root` and arbitrary
`ExecStart=`). With root-owned template files:

1. `User=`, `Group=`, `ExecStart=/usr/bin/ua shim run %i`, `Slice=ua-runs.slice`,
   filesystem masks, `SocketBindDeny=`, and cgroup ceilings are immutable in
   `/usr/lib/systemd/system/ua-run@.service` and `ua-mcp@.service`.
2. `/usr/share/polkit-1/rules.d/50-ua-node.rules` (root-owned, hash-verified by
   `ua doctor`) permits `subject.user === "ua-node"` **only** for
   `/^ua-(run|mcp)@[a-z2-7]{26}\.service$/` and verbs
   `["start", "stop", "kill", "reset-failed"]` (excluding `set-property` and
   `enable`).
3. Host acceptance test **A10** (`M8` below) proves that `StartTransientUnit`
   from `ua-node` naming `ua-run@<id>.service` is refused by systemd; the
   spawner slice does not ship if **A10** fails on any supported host.
4. `ua-node` hands the run specification (argv, allowlisted env, workdir,
   stdout/stderr fds via `SCM_RIGHTS`) to the shim over `/run/ua-node/spawn.sock`
   only after verifying the peer's cgroup via `SO_PEERPIDFD` (`PIDFD_GET_INFO`
   on Linux >= 6.13, pidfd `fdinfo` + `/proc/<pid>/cgroup` + `pidfd_send_signal`
   liveness check on Linux 6.5–6.12).
5. The shim stays as PID 1 inside `PrivatePIDs=yes`, forks the child into its
   own process group, reaps every grandchild, forwards `SIGTERM`/`SIGINT`/`SIGHUP`,
   and exits with the child's status.

**Resource ceilings (`#3319` integration):** `ua-runs.slice` and
`ua-run@.service` add explicit cgroup v2 ceilings (configurable via root-owned
systemd drop-ins, never writable by `ua-node` or `ua-agent`):

| Directive | Scope | Default ceiling | Purpose |
| --- | --- | --- | --- |
| `RuntimeMaxSec=` | `ua-run@.service` | `4h` (hard backstop; node stops unit at run `timeout_s`) | Bounds orphaned units if `ua-node` crashes |
| `MemoryHigh=` / `MemoryMax=` | `ua-run@.service` / `ua-runs.slice` | `4G` / `6G` per run; slice cap `75%` of host RAM | Prevents build OOM from killing `ua-hub` or desktop services |
| `CPUQuota=` | `ua-runs.slice` | `200%` on 4-core hosts (`50%` of cores) | Preserves hub and interactive responsiveness |
| `TasksMax=` | `ua-run@.service` | `512` | Stops fork bombs inside a run unit |
| `TimeoutStopSec=` | `ua-run@.service` | `2s` (then `SIGKILL` to entire cgroup) | Deterministic teardown on cancel/expiry |
| `SocketBindDeny=` | `ua-run@.service`, `ua-mcp@.service` | `ipv4:tcp:8765`, `ipv6:tcp:8765` | Prevents hub-port squatting alongside `ua-hub.socket` |

**Network posture:** Phase 1 enforces `SocketBindDeny=` for the hub port in
both loopback families while allowing outbound provider/build traffic; full
default-deny network namespaces (`PrivateNetwork=yes` / `IPAddressDeny=any`)
with an allowlisted Unix-socket CONNECT egress proxy (`UA_EGRESS_SOCKET`) ship
in Phase 2 without changing the unit template interface ([executor.md](executor.md#13-phase-2-and-phase-3-interfaces-this-must-not-preclude)).
For `workspace run_cmd` and `git_*` calls that need no network, a
`ua-run-offline@.service` template with `PrivateNetwork=yes` can be added as an
immediate Phase 1 tightening with zero egress proxy required.

### 3.3 Short-lived, revocable grants across all launch paths

Every untrusted launch path has an explicit credential policy:

| Launch path | Hub grant minted? | Scope & binding | Revocation triggers |
| --- | --- | --- | --- |
| **Dispatch harness (`dispatch_task` -> `harness:<name>`)** | Yes, when `pass_agent_token = true` (`uas_` node-kind session credential held by `ua-node` proxy, never in child env unless opt-in `hub_access = "bearer"`) | `(org_id, agent_id, node_id, item_id, task_id, run_id, attempt, fence, expires_at = lease_deadline)`; `acp-session` ceiling narrowed by effective policy profile; `/mcp`, `/api/tools`, `/api/whoami` only; no cross-org access | Minted in claim/launch tx; revoked immediately on expiry, idle timeout (600 s without heartbeat), cancel, completion/receipt, reassignment, lease lapse, task close, agent retirement, or operator revoke; checked uncached on every request; stale fence/attempt refused (`401`) |
| **Local node ACP / queue item (`node_dispatch`)** | Yes, when `session_credentials_enabled = true` (`uas_` node-kind session credential) | Same `(org_id, agent_id, node_id, item_id, attempt, fence, expires_at)` binding as above | Same revocation matrix as above |
| **Workspace execution (`run_cmd`, `git_*`, `python_lint_and_format`, `project_build`, `cycles` git)** | **No hub grant** (zero `uas_`, no `hub.sock`, no `provider.env`) | Isolated `ua-run@<id>.service` unit bound strictly to requested `cwd`, allowlisted env, and timeout | Stopped via `StopUnit` on tool cancel, timeout, or caller disconnect |
| **Downstream stdio MCP server (`mcp/gateway.rs`)** | **No hub grant** (only its own declared server secrets from `ua-hub` over `mcp.sock`) | `ua-mcp@<id>.service` (`DynamicUser=yes`), unique UID per call, zero workspace access | Stopped via `StopUnit` on call completion, cancel, or `RuntimeMaxSec=15min` |
| **Skill fetch (`skill_sources/fetch.rs`)** | **No hub grant** | Phase 1: allowlisted hardened git in hub staging (RR5). Phase 2: `ua-fetch@<id>.service` | Timeout + disk watchdog (`fetch.rs:502-611`) |

**Grant-shape invariant:** Any future launch path that needs hub access MUST
reuse this same short-lived, revocable `uas_` session-credential shape bound to
`(org_id, agent_id, node_id/run_id, task_id, attempt, fence, expires_at)` —
never minting a separate credential type or passing a static agent bearer.

### 3.4 Fail-closed behavior and `ua doctor` posture

1. **No silent fallback (`isolation_unavailable`):** Whenever isolated
   execution is configured (`executor = "node"` or `deployment_profile != "dev"`),
   any launcher failure — no live enrolled executor node, missing `ua-agent`
   user, polkit refusal, missing Linux 6.5+/systemd 257+ host support,
   `StartUnit` error, drifted socket-directory permissions, or `spawn.sock`
   cgroup mismatch — **fails closed** with typed refusal
   `isolation_unavailable` (naming the concrete reason) and a ledgered event.
   The hub **never** falls back to spawning a subprocess under `ua-hub`.
2. **Explicit unisolated switch and `ua doctor` posture (staged S1 -> S3):**
   An operator may opt into in-process execution only via explicit config
   (`executor = "in-process"`).
   - **In S1 (before isolated mode can be chosen):** `ua doctor` keeps
     `exec_posture = WARN` (so existing hubs and pinned-update rehearsals that
     refuse doctor failures stay green until the isolated launcher exists) and
     explicitly enumerates every active unisolated spawn path, including RR5.
   - **In S3 (red tier, together with adding `deployment_profile` and its
     default in `config.rs` once isolated mode is selectable):**
     - Under `deployment_profile = "dev"`: `ua doctor` reports
       `exec_posture = WARN` and prints every active unisolated spawn path.
     - Under any non-dev profile: `ua doctor` reports **`exec_posture = FAIL`**
       (replacing today's always-`WARN` verdict in
       `crates/ua-cli/src/ops/posture.rs:606`) whenever hub and worker UIDs are
       equal, `executor = "in-process"`, `allow_hub_stdio_mcp = true`, any
       untrusted spawn site runs outside the isolated launcher, or
       `/usr/share/polkit-1/rules.d/50-ua-node.rules` / a shipped template unit
       drifts from its shipped hash.
   - Any deliberately unisolated Phase 1 path (specifically `skill_sources/fetch.rs`
     RR5) is named explicitly in `ua doctor` output rather than left implicit.

### 3.5 Single launcher module and `#3418` CI spawn-guard ratchet

Companion task `#3418` introduces:

1. **One isolated launcher seam (`crates/ua-tools/src/launcher.rs`):** Every
   untrusted spawn (`dispatch`, `workspace`, `mcp/gateway`, and local-node
   execution) goes through a single trait/module that owns `env_clear()`,
   cgroup/unit dispatch, per-run socket/grant hand-off, `isolation_unavailable`
   fail-closed handling, and `StopUnit` cancellation.
2. **Compile-time / source-ratchet CI test (`crates/ua-tools/tests/it/spawn_guard.rs`):**
   Modeled directly on `crates/ua-ingress/tests/it/ingress_guard.rs`:
   - Scans every non-test source file across all workspace crates for
     `std::process::Command`, `tokio::process::Command`, and `Command::new(`.
   - Compares each **file's** exact count against a checked-in per-file
     `BASELINE` with a mandatory written justification for every allowlisted
     site (`doctor.rs`, `posture.rs`, `scheduled_backup.rs`, `evidence.rs`,
     `ua-memory/src/bench.rs`, and Phase 1 `skill_sources/fetch.rs` RR5).
   - Fails CI immediately if a new spawn site is added outside `launcher.rs`
     (count above baseline), moved to an unlisted file, or migrated without
     lowering that file's baseline in the same PR (count below baseline). The
     ratchet only moves down until every untrusted site in §1.1 is at `0`.

## 4. Synthetic acceptance test matrix (`M1`–`M10`)

Every row runs on disposable synthetic fixtures (zero production data, zero
changes to the live desktop hub). Host-account rows (`M1`–`M8`) run on the
Debian 13 CI VM (`executor-split` job) and on a clean staging host after
`#3271`; guard and posture unit tests (`M9`–`M10`) run in standard CI on every
PR.

| Case | Scenario | Command / trigger | Expected result & observed evidence |
| --- | --- | --- | --- |
| **M1** | **Permitted isolated build & attempt receipt** | Dispatch a synthetic build task through `executor = "node"` into `ua-run@<id>.service` | Build succeeds; receipt records `(run_id, attempt, fence, node_id, unit_id, worker_uid != hub_uid)`; log saved under `/var/lib/ua-node/runs/` (`0600`) |
| **M2** | **Hub state, secrets & process isolation** | Run `ua node selftest` inside `ua-run@<id>.service` probing `open(ua.db)`, `open(ua.db-wal)`, `open(ua.db-shm)`, `open(config.toml)`, `open(/etc/ua-rust/env)`, `opendir($UA_HOME/runs)`, backup dir, `/etc/ua-rust/node/{credential,provider.env}`, `kill(hub_pid, 0)`, `kill(node_pid, 0)`, `/proc/<hub>/environ`, and `connect(op.sock|node.sock|runs.sock|mcp.sock)` | Every file/socket probe returns `EACCES`; signal probes return `EPERM`; `agent.node.selftest` ledgered with all probes denied |
| **M3** | **Cross-job isolation** | Run two concurrent synthetic jobs A and B; job B probes job A's `RuntimeDirectory` (`HOME`/scratch), `/proc/<A_pid>`, and `/run/ua-node/r/<A>/hub.sock` | `EACCES` on job A's `RuntimeDirectory`; job A's PID invisible under `PrivatePIDs=yes`; `peer_not_in_run` (`403`/closed) on job A's `hub.sock` via `SO_PEERPIDFD` |
| **M4** | **Cross-org isolation** | Synthetic org A and org B; (a) org A worker calls hub with org B task/memory id; (b) attempt to enroll org B onto org A's `ua-agent` UID | (a) `401` / opaque `not_found`, zero org B rows returned; (b) enrollment refused with `org_shares_agent_uid` |
| **M5** | **Stale and cross-org grant refusal** | Replay a previously minted `uas_` credential after each of the six lifecycle transitions (expiry, cancel, completion, reassignment, lease lapse, and `dispatch_resume` attempt 2 / fence 2 or hub restart) AND present org A's active grant against org B | Every stale replay answers `401` with typed revocation reason (`run_finished`, `cancelled`, `stale_fence`, `supervisor_gone`, `run_lease_lapsed`, or `reassigned`); cross-org replay is refused (`401` / opaque `not_found`); zero state mutations |
| **M6** | **Cancel, timeout & cgroup teardown** | Launch a synthetic worker that ignores `SIGTERM`, double-forks, and calls `setsid()`; trigger `dispatch_cancel`, then repeat with `timeout_s` expiry and memory/task limit breach | `StopUnit` terminates entire cgroup within `TimeoutStopSec=2s`; grandchild PID is gone; systemd unit `ActiveState` is `inactive`/`failed` with empty cgroup; receipt records `killed` |
| **M7** | **Fail-closed no-fallback** | Stop `ua-node`, remove polkit rule, or break `ua-run@.service`; call `dispatch_task` and `run_cmd` under `executor = "node"` | Hub refuses with `isolation_unavailable` naming exact cause; zero subprocesses spawned as `ua-hub` |
| **M8** | **Privilege bridge negative test (A10)** | As `ua-node`, call D-Bus `StartTransientUnit("ua-run@<id>.service", User=root)`, `StartUnit("other.service")`, and `SetUnitProperties` on a live run unit | All three refused by systemd/polkit (`AccessDenied` / unit not pristine); proves polkit grant is not root-equivalent |
| **M9** | **`ua doctor` posture & hash-drift matrix** | Unit + host tests for `ops/posture.rs`: isolated `node` mode, non-dev `in-process` switch, equal hub/worker UIDs, allowlisted RR5, and modified `50-ua-node.rules` or `ua-run@.service` template hash | Isolated mode: `exec_posture = PASS` (listing RR5 explicitly); non-dev `in-process`, equal UIDs, or polkit/template hash drift: `FAIL`; dev profile: `WARN` |
| **M10** | **Spawn-guard CI ratchet (`#3418`)** | Run `cargo test -p ua-tools --test it spawn_guard::` with a synthetic extra `Command::new` added to a non-launcher file | Test fails naming exact `file:line`; passes cleanly only when all non-allowlisted spawns go through `launcher.rs` |

## 5. Launch overhead measurement note (for `#3401`)

Before enabling per-call `ua-run@<id>.service` units on high-frequency
workspace tools (`git_diff_staged`, `run_cmd`), benchmark on both the 4-core
desktop and the Debian 13 CI VM (recorded under `#3401`):

- Measure p50/p95 wall-clock latency for `StartUnit` -> shim `spawn.sock`
  handshake -> `RuntimeDirectory` template copy -> `true` exit -> `StopUnit`
  cleanup under idle and 4-concurrent-run load.
- Target budget: p95 overhead <= `150 ms` per unit launch. If p95 exceeds
  `250 ms` on 4-core hosts, keep per-run units for `dispatch_task` and
  `run_cmd` while evaluating a scoped per-task session unit for rapid read-only
  git queries (never sharing across tasks or organizations).

## 6. Residual risks and rollback steps

### 6.1 Residual risks (explicitly tracked)

| ID | Residual risk | Mitigation & follow-up |
| --- | --- | --- |
| **RR1** | Shared `.git` within one organization lets run A write filter/diff drivers that execute in run B's cgroup | `GIT_CONFIG_*` disables hooks and `core.fsmonitor`; multi-org hubs never share an agent UID; closed by Phase 2 per-task clones + `DynamicUser=yes` |
| **RR2** | macOS runs share `_ua-agent` without kernel cgroup enforcement (`run_isolation = uid_only`) | Single-org limit on macOS nodes; per-run UID pool in Phase 2 |
| **RR3** | Opt-in harness `credential_writeback` lets a run swap its harness account | Off by default (`docs/executor.md` §10); listed by `ua doctor` |
| **RR4** | Compromised `ua-node` acts for live items in its explicit `serves` list | Cannot approve (no passkey), cannot read `ua.db`, never sees MCP secrets (`mcp.sock` bypasses node), cannot cross orgs |
| **RR5** | `skill_sources/fetch.rs` runs hardened `git` in hub staging during Phase 1 | `core.hooksPath=/dev/null`, protocol allowlist, disk watchdog, explicitly listed in `spawn_guard` and `ua doctor`; moved to `ua-fetch@` unit in Phase 2 |
| **RR6** | Outbound network remains open for build/provider traffic in Phase 1 (only hub port bind is denied) | `PrivateNetwork=yes` template for offline workspace commands; Phase 2 CONNECT egress proxy (`UA_EGRESS_SOCKET`) + `IPAddressDeny=any` |

### 6.2 Rollback steps

1. **Pre-cutover (while in-process executor still exists, dev/staging only):**
   - Stop `ua-node.service` so all running `ua-run@*.service` units are torn
     down via `KillMode=control-group` and journaled as `killed` (`node_restart`).
   - Switch `executor = "in-process"` with `deployment_profile = "dev"` in
     `config.toml` and restart `ua-hub.service` (queued `harness:*` items
     cancel cleanly with `executor_changed`).
   - Verify `ua doctor` reports the expected dev-mode `WARN` (never silent).
2. **Post-cutover / live host rollback:**
   - Stop the hub using the socket-activation kill switch
     (`systemctl stop ua-hub.socket ua-hub.service ua-node.service`) so the
     hub port is not reactivated mid-rollback.
   - Restore the previously pinned `ua` binary and pre-migration unit files
     (note: new schema parts such as `node_credentials.v1` require matching
     backup restore if rolling back across a schema boundary; see
     [operations.md](operations.md)).
   - Remove `/usr/share/polkit-1/rules.d/50-ua-node.rules` and template units
     only after confirming `systemctl list-units 'ua-run@*' 'ua-mcp@*'` is
     empty, then run `systemctl daemon-reload` and `ua doctor`.

## 7. Phased delivery plan and approval gates

| Slice | Scope | Tier & gates |
| --- | --- | --- |
| **S0 (this document)** | Reconciled `#3396` / `#3418` design and synthetic acceptance matrix (`docs/execution-isolation.md`). Zero code, unit, or live host changes. | **Green tier** (docs only; CTO + maintainer review). |
| **S1 (`#3418` per-file guard baseline + explicit `WARN` list)** | Add `crates/ua-tools/tests/it/spawn_guard.rs` ratchet pinned to exact per-file `b33c9cb9` counts with written allowlist reasons (including `crates/ua-memory/src/bench.rs`); extend today's `ua doctor` `exec_posture` `WARN` to name every active unisolated spawn path without failing current installs or update rehearsals. | **Green tier** (CI test + diagnostic wording only; CTO + maintainer review). |
| **S2 (template units, polkit rule, `ua-node`, `ua shim` — `executor.md` S1/S4/S5/S6)** | Unix socket listeners, `uan_` node credential, `ua-node` daemon, root-owned `ua-run@`/`ua-mcp@` templates with `#3319` cgroup ceilings, `50-ua-node.rules`, `ua shim`, `SO_PEERPIDFD`, and host test **A10** (`M8`). | **Red tier** (authority + systemd/polkit + credentials): CTO read, maintainer read, and owner exact-head go. |
| **S3 (isolated launcher cutover + `deployment_profile` / `exec_posture` FAIL — `executor.md` S7/S8a/S9)** | Route `dispatch`, `workspace`, `mcp/gateway`, and local-node execution through `ua_tools::launcher` with fail-closed `isolation_unavailable` (zero fallback); introduce the `deployment_profile` config key and default in `config.rs` and promote non-dev unisolated posture / polkit-or-unit hash drift to `ua doctor` `FAIL`; lower per-file `spawn_guard` baseline to trusted allowlist + RR5; run `M1`–`M10` on Debian 13 CI VM and measure `#3401` launch overhead. | **Red tier** (config posture default + secrets + execution boundary): CTO read, maintainer read, and owner exact-head go. |
| **S4 (live host adoption)** | Only after `#3271` (`ua-hub` account + vault/backup ACL separation) is live and verified; deploy units and run `M1`–`M9` on target host. | **Red tier** (live host units & safety boundary): explicit owner go. |
