# Separate-user executor (Phase 1)

Status: **design, nothing in this document is built yet.** It designs Phase 1
of the reordered security roadmap (`#2893`, design half of `#2898`). The
direction is decided and not re-argued here: executors run as a separate OS
user first; kernel sandboxes and an egress proxy follow in Phase 2; tailnet
identity for remote nodes in Phase 3.

Revision 2 (2026-12-03) records the owner's decisions on the first draft and
the handling of an adversarial review (appendix A). Decided items are written
as decided. In one place the design implements a decision differently from
its literal wording, and says why: Linux runs start as instances of
root-owned **template** units rather than transient units, because a polkit
grant over transient unit names is root-equivalent (section 6.5).

Revision 3 (2026-12-03) applies a third review, which accepted that
deviation: unit-design and port-hold fixes, and Q7-Q11 adopted from the
review as defaults the owner may override (appendix A, "Third review").

Measured against `origin/main` at `72bc0999`. Line numbers are that commit's.
Open pull requests it builds on: #228 (non-dumpable hub, workspace out of
`UA_HOME`, doctor posture checks), #231 (`fs_*` opened beneath the root),
#232 (run credential may report its own run), #233 (verified humans).
Statements marked **Assumption** were not confirmed in code or documentation;
everything else was read at the cited line or in the cited reference.
Appendix A lists what still needs a test on a real host.

## Owner decisions (2026-12-03)

| # | Decision | Where |
|---|---|---|
| D1 | Approvals come from the Control Center by default, and every approval needs a **fresh WebAuthn assertion** whose challenge is bound to the approval id and payload hash. `cli_approvals = false`. CLI and operator-socket approvals, `ua login-link` and human `ua token issue` work only while no passkey exists (bootstrap). `human_proof = passkey_assertion` with the credential id. | 8 |
| D2 | Linux: `ua-node` starts each run, and each secret-injecting stdio MCP server, as a systemd unit authorised by a polkit rule scoped to the unit name. No long-running unprivileged launcher. systemd owns the cgroup (no `Delegate=` to the agent). Stop is `systemctl stop`/`kill`. No `CAP_KILL`. | 5.2, 6.5, 11.3 |
| D3 | macOS: a minimal root launchd daemon that only forks, drops to the target uid and gid (verified), and execs; it accepts requests only from the `ua-node` uid over a root-owned socket, with a tiny parser. | 5.3 |
| D4 | Secret-injecting stdio MCP servers: one unit and one uid per server instance (macOS: through the root spawner); the **hub** delivers the secrets directly to that server's channel, so `ua-node` never holds them; read-only `HOME`; no core dumps. | 9 |
| Q1 | A separate `ua-node` account: yes. | 5.1 |
| Q2 | Runs may survive a hub restart **only once the hub port is held** across restarts (finding A). | 11.1 |
| Q5 | No mapping from an OS uid to an agent label. | 7.2 |
| Q6 | No `CAP_KILL`. | 11.3 |
| Q7 | Adopted from review; owner may override. The fresh-assertion step-up covers **every human-only change**, not only approvals: human token issue, node enrollment, policy edits, passkey changes. Passkey registration is mandatory. Adding a passkey needs an assertion with an existing one, or a console link; once any passkey exists, minting that link needs an assertion from any existing passkey or root recovery on the hub host (ledgered, revokes all sessions). | 8.2, 8.3 |
| Q8 | Adopted from review; owner may override. HTTPS by default for the Control Center, in the slice after the passkey slice (S15). The local CA's private key is deleted once the leaf is issued; renewal is a new CA and a repeated trust prompt. | 8.4 |
| Q9 | Adopted from review; owner may override. Non-rotating environment tokens by default; writing back a rotated credential file is opt-in per harness, with its account-swap risk documented. | 10 |
| Q10 | Adopted from review; owner may override. The assertion is bound to the approval server-side; no hand-rolled `webauthn-rs-core`. The approval record keeps `authenticatorData`, the signature and the `clientDataJSON` hash. | 8.1 |
| Q11 | Adopted from review; owner may override. Host floor Linux 6.5 and systemd 257, no Yama fallback. Debian 13 meets it (kernel 6.12, systemd 257 [21]). | 5.2 |

## 1. Why: what the hub cannot defend today

Everything the hub starts runs as the hub's OS user: dispatched harnesses
(`crates/ua-tools/src/families/dispatch/executor.rs:663`), `run_cmd` and the
workspace git tools (`families/workspace/mod.rs:214`), stdio downstream MCP
servers (`families/mcp/gateway.rs:650`), skill-source fetches
(`families/skill_sources/fetch.rs:718`) and the cycles git probe
(`families/cycles.rs:1049`). `docs/dispatch.md` says it plainly in "The
child's boundary": "None of this is isolation." Four concrete holes follow.

**T1. A same-uid child can approve as a human.** `approval_resolve` approves
only for `caller.is_human()` (`crates/ua-tools/src/approvals.rs:998-1001`),
and the refusal text itself names the path: "`ua call --label <human>` on
the hub host". The CLI grants `ActorKind::Human` in `local_caller_with`
(`crates/ua-cli/src/main.rs:219-231`) when `--label` names a human,
`UA_AGENT_LABEL` is unset and `confirm_on_tty` (`main.rs:264`) reads the
label back. A child unsets the variable (it is set for it at
`executor.rs:189`) and answers the prompt through a pseudo-terminal it
opens itself. The function's own comment calls these "speed bumps, not a
security boundary" (`main.rs:208-213`). `ua token issue` for a human
(`main.rs:162`) and `ua login-link` (`main.rs:753-767`) sit behind the same
bump.

**T2. A same-uid child can read and write the hub's state.** `$UA_HOME/ua.db`
(approvals, the hash-chained ledger, token digests, managed-secret
ciphertext), `config.toml`, the environment that holds
`UA_MANAGED_SECRET_KEY` and `UA_AGENT_TOKENS`, run logs (`$UA_HOME/runs`),
backups and `run-cache` are all owner-only files of the uid the child runs
as. A child that edits the database directly bypasses every check in the
registry. #228 makes `ua serve` non-dumpable on Linux, which closes
`/proc/<hub>/environ` and `/proc/<hub>/mem`, but not the files.

**T3. `ua mcp` is a self-asserted, in-process hub.** `UaMcp::stdio`
(`crates/ua-server/src/mcp.rs:39-43`) builds `Caller::local(label, Stdio)`
from `--label` or `UA_AGENT_LABEL` with no credential, and `ua mcp` opens
the database in its own process (`main.rs:573-590`, then `main.rs:690`).
Any local client that wants the stdio transport must therefore run as the
hub's uid, which is exactly the uid an agent must not have. `ua call`
(`main.rs:703-721`) is the same.

**T4. Children reach `127.0.0.1:8765` and other local services.** A loopback
peer is not a trust signal (`docs/auth.md`, "Forwarded headers"), and with
`enforce_auth` on a child still needs a credential. Phase 1 **accepts** that
a child may reach the port and must authenticate. It does **not** accept
that a child may **bind** the port: a process that listens on the hub's
address while the hub is down, or on the loopback family the hub does not
hold, owns the Control Center's origin (finding A, section 8.4). Phase 1
holds the port in every loopback family and denies binding it to agent
units. General network fencing (no loopback, no private ranges, egress only
through a proxy) is Phase 2.

Phase 0 is not redesigned here: non-dumpable hub and workspace outside
`UA_HOME` (#228), forwarded headers only from `trusted_proxies` (#229),
run-scoped `uas_` credentials instead of the static bearer (#230, #232), and
`fs_*` opened with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` (#231).
Phase 1 relies on each of them.

## 2. Goals and non-goals

### Goals (each is a requirement with an acceptance test)

| Id | Requirement | Acceptance |
|---|---|---|
| R1 | No process in the agent domain can act as a human. | A1 (section 8.5): with a passkey registered, an agent-uid process under a pseudo-terminal cannot resolve an approval by any path: operator socket `EACCES` (and, from an operator uid, `passkey_required`), client socket and TCP `passkey_required`, Control Center session without an assertion `passkey_required`; the approval stays `pending`; each refusal is ledgered. |
| R2 | No process in the agent domain can open hub or node state. | A2: `ua node selftest` (run as a run unit) gets `EACCES` on `ua.db`, `config.toml`, `/etc/ua-rust/env`, `$UA_HOME/runs`, backups, `run-cache`, the node credential and the node's provider file; `EPERM` on `kill(hub_pid, 0)` and `kill(node_pid, 0)`; `EACCES` on `/proc/<hub>/environ`. Every probe must fail. This is a configuration check, not the enforcement: modes are re-checked at runtime (section 11.4). |
| R3 | `ua mcp` and `ua call` never open SQLite, and never take an identity from a flag or a uid. | A3: both work with `UA_HOME` unreadable to the caller; `ua mcp --label X` without a credential for `X` is refused; a test asserts the thin-client modules do not link `ua_store`. |
| R4 | The node's credential and every run's credential stay out of the agent domain. | A4: a run cannot read the node credential (`EACCES`), cannot `ptrace` the node (`EPERM`), cannot traverse the hub's node-socket directory (`EACCES`); a node credential presented from any uid but the node's, over TCP, or on the run-traffic listener is refused (`401`, check named). A child's `/proc/self/environ` contains no `uas_` value in socket mode. |
| R5 | Hub-side code never executes, or follows links in, content the agent domain controls. | A5: with `executor = "node"`, a repository whose hooks write a marker and whose config sets `core.fsmonitor` is driven through `git_worktree_add`, `git_commit_staged` and `git_merge_task`; no marker appears with the hub's uid, and the hub has no open file under the workspace (`/proc/<hub>/fd`). No hub or node code sets `safe.directory`. |
| R6 | Fail closed on every boundary error. | A6: wrong socket owner or mode, missing node, wrong peer uid or cgroup, version mismatch, missing polkit rule: the hub refuses to route work and says why; nothing falls back to an in-hub spawn. |
| R7 | A run's hub access is enforced per run by the kernel, not by path secrecy. **In Phase 1 this holds only between runs that do not share a repository's `.git`** (residual risk RR1). | A7: a process of run B (Linux) connecting to run A's socket is refused `peer_not_in_run`, decided from the peer's cgroup obtained through `SO_PEERPIDFD`; the per-run socket path is not secret. |
| R8 | No agent-domain process can bind the hub's port in any loopback family, including while the hub restarts. | A8: with the hub stopped and `ua-hub.socket` active, a run unit's `bind` to `127.0.0.1:8765` and `[::1]:8765` fails (`EADDRINUSE` from the held socket, `EPERM` from `SocketBindDeny=`). |
| R9 | `ua-node` never holds a downstream MCP secret. | A9: with a secret-injecting stdio server called, the node's memory and its traffic contain no secret value (a canary secret is grepped from a core of the node taken in the test, and from the node socket capture). |

### Non-goals for Phase 1

- **No kernel sandbox.** No Landlock, seccomp or Seatbelt. A run can read
  whatever `ua-agent` can read (the workspace, world-readable files). The
  systemd unit options below (`ProtectSystem=`, `InaccessiblePaths=`,
  `PrivatePIDs=`) are used where they are free, not as the boundary.
- **No network fencing beyond the hub port.** Children reach loopback, the
  LAN and the internet (T4). Phase 2.
- **No file isolation between runs of one organization.** All runs share one
  agent uid and one workspace; a run can read and write another run's
  worktree and the shared `.git` (section 5.6). Runs **are** separated for
  hub access (R7, except between runs that share a `.git`: RR1), for `HOME` (section 10) and for process visibility
  (`PrivatePIDs=`). A hub that serves more than one organization must not
  run their work on one agent uid (section 6.2).
- **No remote-node identity changes.** Remote nodes keep their agent-token
  auth over HTTP until Phase 3.

### Residual risks accepted in Phase 1

- **RR1. Shared `.git` voids R7 between runs of one repository.** Run A can
  write a hook, `core.fsmonitor`, a filter or diff driver, or any other
  program that git runs from configuration, into the repository's shared
  `.git`. When run B next runs git, that program executes **inside B's own
  unit cgroup**, so it passes the cgroup check and can use B's hub socket
  and B's provider values. The `GIT_CONFIG_*` overrides of section 5.6
  neutralise hooks and `core.fsmonitor` but not drivers, and a run can unset
  its own environment overrides anyway. R7 therefore holds only between runs
  that do not share a `.git`. Phase 2's per-task clone closes the gap
  (section 5.6).
- **RR2. macOS runs share a uid** and R7 is not kernel-enforced there at all
  (section 5.3).
- **RR3. Credential write-back** (opt-in per harness, section 10) lets a run
  swap in its own account for later runs.
- **RR4. A compromised node** acts as every served agent for its live items
  (section 6.2).
- **RR5. A git client exploit** in the hub's hardened `skill_sources` fetch
  (section 4).

## 3. Threat model

### Principals and the trust boundary

```
              root: systemd + polkit (Linux), ua-spawner (macOS); installs units
 ──────────────────────────────────────────────────────────────────────────────────
  operator      ua-hub             ua-node                ua-agent           ua-mcp-*
  (people)      (ua serve)         (ua node)              (one unit per run) (one unit and
                                                                              uid per call)
  browser ─https/passkey─▶ hub ◀─node.sock (uan_)── node ──StartUnit──▶ run shim ─exec─▶ harness
                           hub ◀─runs.sock (uas_)── per-run proxy ◀─r/<run>/hub.sock── ua mcp
                           hub ──mcp.sock (secrets)──────────────────────────────▶ MCP shim
 ──────────────────────────────────────────────────────────────────────────────────
  trust:  human  governs   mediates, no secrets     untrusted          untrusted
                           of the hub
```

- **root** runs no `ua` code on Linux: systemd starts units from root-owned
  templates and polkit decides which ones `ua-node` may start. On macOS root
  runs `ua-spawner`, a deliberately tiny program (D3).
- **ua-hub** holds every secret of the hub: database, config, managed-secret
  key, static tokens, UI cookie key, passkeys. It parses requests from all
  other principals and executes nothing they control (R5).
- **ua-node** holds the node credential, the live run credentials and the
  harness provider values. It parses traffic from children (the per-run
  proxy), so it is exposed; it has no capabilities, cannot change uid, and
  can start only the fixed unit templates.
- **ua-agent** is the untrusted domain of runs.
- **ua-mcp** (a group; each server instance gets its own dynamic uid) is
  the untrusted domain of downstream stdio MCP servers.
- **operator uids** are people's accounts. After bootstrap, the uid grants
  no human authority (section 8).

### Attacker capabilities assumed

1. **Prompt-injected harness.** Arbitrary code as the agent uid, including
   opening a pseudo-terminal, unsetting variables, double-forking, scanning
   `/proc`, connecting to any socket it can reach, binding any port it is
   allowed to, serving pages the operator's browser may open, and writing
   anywhere in the workspace.
2. **Malicious repository.** Hooks, filter drivers, `core.fsmonitor`,
   `core.sshCommand`, build scripts and symlinks inside the worktree.
3. **Malicious downstream MCP server.** A stdio server runs with decrypted
   secrets in its environment (`gateway.rs:650-687`).
4. **Compromised node** (new). Arbitrary code as `ua-node`, through a bug in
   the per-run proxy. The design bounds it in section 6.2.

Not assumed: a kernel exploit, a compromised root, a compromised operator
account or browser, or a compromised `ua` binary on disk (binaries are
root-owned).

## 4. What moves and what stays

Rule: **the hub never executes a program, and never opens a path, that the
agent domain can write.** Every spawn site, decided:

| Site | Today | Phase 1 | Why |
|---|---|---|---|
| Dispatch harness, `executor.rs:584-676` | hub spawns | **node**, as a run unit | The core of T1-T3. |
| `run_cmd`, `run_cmd_check` (exec part), `families/workspace/shell.rs:1312` | hub spawns via `run_program` | **node**, as a run unit | An approved build tool runs repository code (`build.rs`). Vetting stays in the hub; only execution moves. |
| `git_diff_staged`, `git_commit_staged`, `git_worktree_add/list/remove`, `git_merge_task` (`workspace/git.rs:112-458`) | hub spawns git in the workspace | **node**, as a run unit, in the same release as dispatch (section 14) | `git commit` runs `pre-commit` and `git worktree add` runs `post-checkout` (`git.rs:215`, `git.rs:296`; `git_env` at `workspace/mod.rs:296-309` disables only `core.fsmonitor` and implicit bare repositories). Once the workspace belongs to `ua-agent`, git as the hub uid refuses the repository ("dubious ownership"); widening `safe.directory` would make the hub run agent-planted hooks. **Never set `safe.directory`** (finding I): git runs as the repository's owner, in a run unit. |
| `python_lint_and_format`, `project_build`, `fs_index_symbols`, `fs_query_ast`, `detect_dev_servers` | hub | **node**, as a run unit | Same rule. |
| `cycles.rs:1049` git probe | hub, in an agent worktree | **node** | Same as the git tools; #231 routes it through `run_program`. |
| `cleanup_stale_worktrees` + `procscan` (`governance/procscan.rs:33-72`) | hub reads `/proc` | **node**, from systemd's unit list | `procscan` sees only same-credential processes (`procscan.rs:68-71`). The node asks systemd which run units are live (`ListUnitsByPatterns`, read-only, no polkit) and maps each to its worktree. |
| `fs_read`, `fs_write`, `fs_list`, `fs_search`, `read_image`, workspace reads in `skill_registry` publish (`skill_registry.rs:1346`), `security_audit` (`audit/mod.rs:420`), `capability` (`capability.rs:377`) | hub opens paths | **node** (last step), a shared group before that | No execution, and #231 makes the open safe. Until they move, the workspace is shared with `ua-hub` through a group and doctor reports `workspace_shared`. |
| Stdio downstream MCP servers, `gateway.rs:650` | hub spawns per call with decrypted secrets | **one `ua-mcp@` unit per call**, started by the node, fed by the hub (section 9) | Attacker capability 3, and D4. |
| Streamable-HTTP downstream MCP servers | hub connects | **stays** | No spawn. |
| `skill_sources` fetch, `fetch.rs:718` | hub runs hardened git into hub staging | **stays** | Content is data in hub-owned staging; git runs with `core.hooksPath=/dev/null`, a protocol allowlist and a disk watchdog (`fetch.rs:502-611`). Residual risk (a git client exploit) is listed for Phase 2. |
| `ua evidence export --git-anchor-repo`, `crates/ua-cli/src/ops/evidence.rs:1089` | operator CLI | **stays** | The operator names the repository. |
| Run logs, quota detection, outcome recording | hub | **split**: the node owns the log; the hub keeps quota classification and outcomes | Section 6.4. |
| Lease reaper, orphan proof, `kill_live_groups` (`executor.rs:285-500`, `reaper.rs:141-189`) | hub signals process groups | **systemd**, through the node (stop the unit) | Q6: no `CAP_KILL` anywhere. |

## 5. Process and user topology

### 5.1 Accounts

| Account | Runs | Owns |
|---|---|---|
| `ua-hub` | `ua serve` | `UA_HOME`, the hub's sockets |
| `ua-node` | `ua node` | the node state directory, the node credential, the provider file, per-run socket directories, the harness `HOME` templates |
| `ua-agent` | every run unit (`ua-run@.service`) | the workspace |
| group `ua-mcp`; dynamic uids (Linux) or `_ua-mcp-1..N` (macOS) | one `ua-mcp@.service` instance per stdio MCP call | nothing persistent |
| group `ua-operator` | (people) | membership grants the operator socket |
| group `ua-client` | (accounts that run interactive agent clients) | membership grants the client socket; a bearer is still required |

`ua-node` and `ua-agent` are separate (Q1): a node and its children on one
uid cannot keep the node credential from the children (section 6.5, option
A).

### 5.2 Linux (systemd)

Units, created by slice S10 from templates in `deploy/systemd/` with a
`sysusers.d`/`tmpfiles.d` pair. All unit files are root-owned and live in
`/usr/lib/systemd/system/`:

```
ua-hub.socket          ListenStream=127.0.0.1:8765, ListenStream=[::1]:8765 (BindIPv6Only=ipv6-only)
ua-hub.service         User=ua-hub    ExecStart=ua serve          (Sockets=ua-hub.socket, StartLimitIntervalSec=0)
ua-node.service        User=ua-node   ExecStart=ua node
ua-run@.service        User=ua-agent  ExecStart=/usr/bin/ua shim run %i
ua-mcp@.service        DynamicUser=yes SupplementaryGroups=ua-mcp  ExecStart=/usr/bin/ua shim mcp %i
/usr/share/polkit-1/rules.d/50-ua-node.rules
```

**`ua-hub.socket`** holds the Control Center port in both loopback families
for as long as the system runs, so no other process can bind it while the
hub restarts, and a browser that resolves `localhost` to `::1` first reaches
the hub, not whatever else listens there [12]. `ua serve` takes the
listeners from `LISTEN_FDS` (`sd_listen_fds`). `hub_features` then includes
the feature string `port_held`, only when the port is held through socket
activation in both loopback families; a family the host lacks counts as
covered. This is slice S13, PR #235.

- **A missing family is refused.** Under activation, `ua serve` refuses to
  start when it receives a loopback listener without the same port on the
  other loopback family. The only exception is a host with no IPv6 (no
  `::1` configured, or IPv6 disabled), where the IPv4 listener alone is
  accepted and logged.
- **No restart loop frees the port.** `ua-hub.service` sets
  `StartLimitIntervalSec=0` in `[Unit]`, so a crash loop never trips the
  start limit, which would otherwise fail the socket unit too and release
  the port. Doctor `hub_port_hold` (the check #235 adds) reports **FAIL**
  when `ua-hub.socket` is not active.
- **Stopping the hub changes.** With socket activation, `systemctl stop
  ua-hub.service` no longer stops the hub: the next local connection starts
  it again. The kill switch is `systemctl stop ua-hub.socket
  ua-hub.service` (both units, which also releases the port), and
  `docs/operations.md` says so (section 11.6).
- Refusing to bind a loopback port itself outside a dev profile, when no
  socket was passed, belongs to the posture slice (S10), not to S13.

**`ua-run@.service`** (one instance per run, and per workspace tool call
that executes something):

```
[Unit]
CollectMode=inactive-or-failed
[Service]
Type=exec
User=ua-agent
Group=ua-agent
ExecStart=/usr/bin/ua shim run %i
Slice=ua-runs.slice
KillMode=control-group
TimeoutStopSec=2s
RuntimeMaxSec=24h
NoNewPrivileges=yes
CapabilityBoundingSet=
AmbientCapabilities=
PrivatePIDs=yes
PrivateTmp=yes
ProtectSystem=strict
ProtectHome=yes
ProtectControlGroups=yes
RuntimeDirectory=ua-run/%i
RuntimeDirectoryMode=0700
ReadWritePaths=/var/lib/ua-rust-workspace
ReadOnlyPaths=/var/lib/ua-harness-template
InaccessiblePaths=-/var/lib/ua-rust -/etc/ua-rust -/var/lib/ua-node
SocketBindDeny=ipv4:tcp:8765
SocketBindDeny=ipv6:tcp:8765
LimitCORE=0
UMask=0077
```

- The **identity and program are fixed in a root-owned file**. Starting an
  instance is the only thing `ua-node` may ask for; it cannot change who the
  run is or what first executes (section 6.5 explains why this is a template
  and not a transient unit).
- The run's specification (argv, environment, working directory, output
  descriptors, its hub socket) reaches the shim from the node over
  `/run/ua-node/spawn.sock`, after the node has checked that the peer's
  cgroup is that instance's (section 6.5). The shim builds the run's `HOME`
  in its `RuntimeDirectory` from the harness template (section 10).
- **The shim stays as the run's init; it does not exec the harness.** Under
  `PrivatePIDs=yes` the unit's main process is PID 1 of its namespace. A
  harness exec'd into that slot would not reap orphaned descendants, and
  the kernel would drop `SIGTERM` to it unless it had installed a handler,
  so `systemctl stop` would wait out `TimeoutStopSec=` and end in
  `SIGKILL`. The shim therefore forks the harness into its own process
  group, then loops: it reaps every child (`waitpid(-1)`), forwards
  `SIGTERM`, `SIGINT` and `SIGHUP` to the harness's process group, reports
  the harness's wait status to the node over its `spawn.sock` connection,
  and exits with the harness's exit status (`128 + signal` when the harness
  was killed). It holds no credential and parses nothing after the
  handshake. The MCP shim does the same for the server.
- systemd owns the cgroup; there is no `Delegate=`, so nothing in the run
  can create sub-cgroups or move processes out. A process that double-forks
  or calls `setsid()` is still in the unit's cgroup, and stopping the unit
  stops it (D2).
- `PrivatePIDs=yes` gives each run its own PID namespace, so a run cannot
  see, signal, `ptrace` or read the environment (provider values) of
  another run's processes even though they share a uid. It needs systemd
  257 [9], which is part of the host floor; there is no fallback. Yama's
  `ptrace_scope` was rejected as one: it blocks attaching only, so a
  same-uid run could still read another run's `/proc` environment file and
  signal it.
- `SocketBindDeny=` uses cgroup BPF hooks on `bind(2)` (systemd 249) [11];
  with `ua-hub.socket` holding the port as well, a run cannot bind the hub
  port in either family (R8). **Assumption** to test on a host: a denied
  `bind` returns `EPERM` and port 0 (ephemeral) binds still work.
- `RuntimeMaxSec=` is a hard ceiling; the node stops the unit at the run's
  own `timeout_s` long before it.

**`ua-mcp@.service`** (one instance per stdio MCP call, D4):

```
[Service]
Type=exec
DynamicUser=yes
SupplementaryGroups=ua-mcp
ExecStart=/usr/bin/ua shim mcp %i
Slice=ua-mcp.slice
Environment=HOME=/usr/lib/ua-rust/empty-home
KillMode=control-group
TimeoutStopSec=2s
RuntimeMaxSec=15min
CapabilityBoundingSet=
PrivatePIDs=yes
ProtectProc=invisible
InaccessiblePaths=-/var/lib/ua-rust -/etc/ua-rust -/var/lib/ua-node -/var/lib/ua-rust-workspace
SocketBindDeny=ipv4:tcp:8765
SocketBindDeny=ipv6:tcp:8765
LimitCORE=0
```

`DynamicUser=yes` gives each instance a uid from 61184-65519 for its
lifetime and implies `NoNewPrivileges=`, `ProtectSystem=strict`,
`ProtectHome=read-only` and `PrivateTmp=` [9]. `HOME` is a root-owned empty
directory, so the server's home is read-only; scratch space is its private
`/tmp`. The shim connects to the **hub** (`/run/ua-hub/mcp/mcp.sock`), not
to the node (section 9).

**The polkit rule** (root-owned, the only privilege `ua-node` has):

```js
polkit.addRule(function (action, subject) {
  if (action.id !== "org.freedesktop.systemd1.manage-units" || subject.user !== "ua-node")
    return polkit.Result.NOT_HANDLED;
  var unit = action.lookup("unit"), verb = action.lookup("verb");
  if (/^ua-(run|mcp)@[a-z2-7]{26}\.service$/.test(unit) &&
      ["start", "stop", "kill", "reset-failed"].indexOf(verb) >= 0)
    return polkit.Result.YES;
  return polkit.Result.NOT_HANDLED;
});
```

polkit sees only the `unit` and `verb` details for this action [10][13];
the rule names instances of the two templates, and the instance part is a
128-bit random id in base32 so it cannot carry a path or an escape. The
verbs exclude `set-property` (runtime property changes) and `enable`.
**Assumption** to test on a host, and acceptance **A10** of slice S6, on
which the whole polkit grant depends: a `StartTransientUnit` call by
`ua-node` that names `ua-run@<id>.service` (or `ua-mcp@<id>.service`) is
refused because a unit backed by a template file is not "pristine" (systemd
refuses to create a transient unit over a loaded fragment); polkit cannot
tell `StartUnit` from `StartTransientUnit`, both checked with verb `start`
[10]. If A10 fails on any supported systemd, S6 does not ship: the rule
would then be as root-equivalent as option T of section 6.5.

**Services.**

- `ua-hub.service` keeps today's hardening (`deploy/systemd/ua-hub.service`:
  `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=yes`, empty
  `CapabilityBoundingSet=`, `UMask=0077`). Until the file tools move (S8b)
  its `ReadWritePaths` keeps the workspace through the shared group; after
  S8b the workspace becomes `InaccessiblePaths=`.
- `ua-node.service`: empty `CapabilityBoundingSet=`, `NoNewPrivileges=yes`,
  `StateDirectory=ua-node` (0700), `ReadWritePaths=/var/lib/ua-harness-template`,
  `SupplementaryGroups=ua-agent` only so it can create per-run socket
  directories with that group. No `CAP_KILL` (Q6), no `CAP_SETUID`.

Directory and socket modes (`tmpfiles.d`, created by root at boot so that no
service account can pre-create a path another one trusts):

| Path | Owner:group | Mode | Who can reach it |
|---|---|---|---|
| `/etc/ua-rust/` | root:ua-hub | 0750 | hub |
| `/etc/ua-rust/env` | root:ua-hub | 0640 | hub (managed-secret key, static tokens) |
| `/etc/ua-rust/node/` | root:ua-node | 0750 | node |
| `/etc/ua-rust/node/credential` | root:ua-node | 0640 | node (or `LoadCredential=`) |
| `/etc/ua-rust/node/provider.env` | root:ua-node | 0640 | node: harness provider values, passed per run (section 9) |
| `/var/lib/ua-rust` (`UA_HOME`) | ua-hub:ua-hub | 0700 | hub |
| `/var/lib/ua-rust-workspace` (#228 default) | ua-agent:ua-agent (end state); ua-agent:ua-work 2770 until S8b | 0700 | runs (and the hub's file tools until S8b) |
| `/var/lib/ua-node` | ua-node:ua-node | 0700 | node |
| `/var/lib/ua-harness-template/<harness>/` | ua-node:ua-agent | 0750, files 0640 | node writes; runs read (section 10) |
| `/run/ua-hub/` | ua-hub:ua-hub | 0711 | traverse only |
| `/run/ua-hub/node/node.sock` | ua-hub:ua-node | dir 2750, socket 0660 | node control channel (`uan_` only) |
| `/run/ua-hub/runs/runs.sock` | ua-hub:ua-node | dir 2750, socket 0660 | node per-run proxy (`uas_` only) |
| `/run/ua-hub/mcp/mcp.sock` | ua-hub:ua-mcp | dir 2750, socket 0660 | MCP shims (peer cgroup checked) |
| `/run/ua-hub/operator/op.sock` | ua-hub:ua-operator | dir 2750, socket 0660 | people in `ua-operator`; absent when hub and agent uids are equal |
| `/run/ua-hub/client/client.sock` | ua-hub:ua-client | dir 2750, socket 0660 | interactive agent clients with a bearer (section 7.2) |
| `/run/ua-node/` | ua-node:ua-node | 0711 | traverse only |
| `/run/ua-node/spawn.sock` | ua-node:ua-agent | socket 0660 in a 0750 dir | run shims (peer cgroup checked) |
| `/run/ua-node/r/<run_id>/hub.sock` | ua-node:ua-agent | dir 0750, socket 0660 | the run's processes (peer cgroup checked, R7) |

The hub's socket directories are setgid, so a socket the hub binds there
takes the directory's group without `ua-hub` joining it. Access control is
the **directory** mode: POSIX leaves socket-file permissions unspecified and
`unix(7)` tells portable programs not to rely on them, while path lookup
always honours directory search permission [2]. Every directory check is
then repeated per connection with the peer's credentials (sections 6.1, 6.5,
7.1), and the modes are re-checked at runtime (section 11.4).

Requirements: Linux 6.5 for `SO_PEERPIDFD` [2]; Linux 6.13 for
`PIDFD_GET_INFO` with the cgroup id [14], with a fallback for 6.5-6.12
(section 6.5); systemd 257 (for `PrivatePIDs=`; `SocketBindDeny=` needs
249); polkit. On a host that lacks any of them `ua node` refuses to start
(`host_unsupported`, naming what is missing) and doctor reports **FAIL**.
There is no Yama fallback (Q11). Debian 13 meets the floor: it ships Linux
6.12 and systemd 257 [21], and takes the 6.5-6.12 path for the cgroup id.

### 5.3 macOS (launchd and `ua-spawner`)

Three daemons in `/Library/LaunchDaemons/`: the hub, the node and
`ua-spawner` (root). Users `_ua-hub`, `_ua-node`, `_ua-agent`, a pool
`_ua-mcp-1` .. `_ua-mcp-N` with group `_ua-mcp`, and group `_ua-operator`,
created with `dscl` as the current plist explains
(`deploy/launchd/com.example.ua-hub.plist`). `UserName` applies only to
jobs in the system domain [3], so these are daemons. The hub's plist
declares its TCP listeners under `Sockets` (both loopback families), so
launchd holds the port across hub restarts as `ua-hub.socket` does [3].

**`ua-spawner`** (D3) is the only root code. It:

- listens on `/var/run/ua-spawner/spawn.sock` in a root:_ua-node 0750
  directory, and closes any connection whose `getpeereid` uid is not
  `_ua-node` [7];
- reads fixed-size frames: `{magic, version, op: start|stop, role: run|mcp,
  instance: 26 base32 bytes, nonce: 32 bytes}`; nothing else is parsed, and
  any frame that does not match exactly closes the connection;
- maps the role to a target from its own root-owned configuration: `run` to
  `_ua-agent`; `mcp` to a free uid of the `_ua-mcp-*` pool, held until that
  instance and every process of that uid are gone. It never takes a uid, a
  path or an argument from the request;
- forks; in the child: `setsid()`, `setgroups(1, [gid])`, `setgid(gid)`,
  `setuid(uid)`, then verifies `getuid() == geteuid() == uid`,
  `getgid() == getegid() == gid`, `getgroups()` is exactly `[gid]`, and that
  `setuid(0)` now fails with `EPERM`; any mismatch exits before exec. It
  closes every descriptor above 2, sets an environment of only
  `UA_SHIM_INSTANCE` and `UA_SHIM_NONCE`, and execs the fixed shim
  `/usr/local/libexec/ua-rust/ua-shim <role>`;
- on `stop`, signals the instance's process group, then its session; for an
  `mcp` instance it also runs `kill(-1, SIGKILL)` in a child that has
  dropped to that pool uid, which reaches every process of that uid, before
  returning the uid to the pool.

The run shim connects to the node and the MCP shim to the hub, as on Linux.
Without cgroups, the peer is identified by uid plus the single-use nonce the
requester chose: for MCP the hub generates the nonce and the node only
relays it (the node is not a pool uid, so the nonce is useless to it); a
pool uid is unique per live instance, so no other server can read it.

Differences from Linux, stated as limits:

- **No kernel-enforced per-run access (R7).** All runs share `_ua-agent`; a
  process of one run can read another run's environment (same uid) and
  connect to its socket. The node checks uid, session id and nonce, but
  that is not kernel enforcement. macOS meets R7 only with per-run uids
  (Phase 2). A macOS node therefore serves one organization only, and doctor
  reports `run_isolation = uid_only`.
- **Escaped processes.** A run child that calls `setsid()` leaves its
  process group and session; `stop` cannot reach it by group. Stopping
  every run (`ua node stop --all`, node restart) uses `kill(-1)` as
  `_ua-agent`. **Assumption:** launchd does not kill escaped sessions of a
  daemon's children; to be tested on a host.
- **No `PR_SET_DUMPABLE`.** Cross-user `task_for_pid` needs root or a
  debugging entitlement. **Assumption:** not re-verified for current macOS.
- **Workspace location (finding K).** A daemon user that opens files under
  `/Users/<person>/Desktop`, `Documents` or `Downloads` meets TCC prompts no
  one can answer. The macOS workspace is `/Library/Application
  Support/ua-rust/workspace` (owner `_ua-agent`), and `ua node init`
  refuses a workspace under `/Users`. **Assumption:** TCC behaviour for
  daemon users on current macOS was not tested here.
- **Keychain.** A daemon user has no unlocked login keychain; harnesses use
  file credential stores (section 10).

### 5.4 Docker: control plane only

One container cannot give the guarantees of this design: no systemd units,
no polkit, and usually one uid namespace shared with whatever runs inside
(finding G). Docker is therefore **control plane only**: the compose file
ships the hub (uid 10001, volume `ua_data`, no workspace mount, its port
published on the host's loopback). Executor nodes run on a host or a VM with
systemd as in section 5.2, connected to the hub as remote nodes until
Phase 3 gives them tailnet identity. `ua node` refuses to start inside a
container (`/.dockerenv`, `/run/.containerenv`, or a container reported by
`systemd-detect-virt --container`) unless `deployment_profile = "dev"`.

### 5.5 The single-user desktop

A developer runs `cargo run -- serve` and `cargo run -- node --same-uid`
as themselves, with `deployment_profile = "dev"` (`ua init --dev`; the
default for installed packages is `production`). The node, the per-run
proxy and the thin clients are the same code; run units become plain child
processes of the node (no systemd, no polkit) and there is no boundary.

- When hub and agent uids are equal the hub **does not bind the operator
  socket** (finding H): it would hand human bootstrap authority to every
  child.
- `ua doctor` reports **FAIL**, not WARN, in any non-dev profile for: hub
  and agent (or node) uids equal; `executor = "in-process"`;
  `allow_hub_stdio_mcp = true`; any hub-side spawn site still enabled after
  S10 (section 12). In the dev profile these are WARN. `ua serve` logs them
  at startup.
- A rootless container with subordinate uids (Podman) gives a developer
  separation without root; documented, not required.

Tests run in one uid with the expected peer uids configured to the test's
own. A CI job (`executor-split`) boots a Debian 13 VM on a GitHub Actions
Linux runner (KVM), creates the accounts, installs the units and the polkit
rule and runs the acceptance tests of section 14; the stock runner image's
systemd is below the floor. **Assumption:** KVM is available on the
runners used; otherwise a self-hosted runner. `PIDFD_GET_INFO` tests are
skipped with a named reason until the VM's kernel is 6.13 or later. The
macOS job gains a `dscl` variant.

### 5.6 Per-run uids now or later (DynamicUser vs worktree hand-over)

D2 asked for an evaluation of `DynamicUser=` for runs against handing
worktree ownership between uids. Recommendation: **runs use the static
`ua-agent` uid in Phase 1; MCP servers use `DynamicUser=` now; per-run uids
for runs come in Phase 2 with per-task clones.**

Why not `DynamicUser=` for runs now:

- **Shared `.git`.** A worktree's commits, refs and objects live in the main
  repository's `.git` (`git worktree add`, `git.rs:296`), which every run
  must write. Across uids that needs one shared group, setgid directories
  and a group-writable umask, so any run can still rewrite another run's
  refs, objects and the repository's hooks and config. Per-run uids would
  isolate `HOME` and processes, which Phase 1 already gets from
  `RuntimeDirectory=` and `PrivatePIDs=`, and not the repository.
- **Ownership churn.** Dynamic uids are recycled. Files a run leaves behind
  are owned by a uid that may later belong to another unit; systemd fixes
  this for `StateDirectory=` with a recursive `chown` when the owner does
  not match [9], which on a large worktree is slow and is the wrong tool for
  a shared repository.
- **git ownership checks.** git refuses repositories owned by another uid,
  and the only switch is `safe.directory` (finding I).

What Phase 2 needs instead: a **per-task clone** (`git clone --shared` or a
read-only `objects/info/alternates` to a node-owned mirror) owned by the
run's uid, so a run owns its whole repository and shares only read-only
objects; results go back through the node (`git fetch` from the run's
clone, run as `ua-agent` in a fresh unit with hooks disabled). The template
units, the shim protocol and the polkit rule need no change for that: the
run template gains `DynamicUser=yes` and a `StateDirectory=`.

What Phase 1 does about the shared `.git`: every run unit's environment sets
`core.hooksPath` to a root-owned directory and `core.fsmonitor=false` through
`GIT_CONFIG_COUNT`/`GIT_CONFIG_KEY_n`/`GIT_CONFIG_VALUE_n`, which take
precedence over repository config [15]. Filter and diff drivers in a
repository's `.git/config` are not neutralised. This is the residual
cross-run risk inside one organization, and the reason a multi-organization
hub must not share an agent uid (section 6.2).

## 6. The hub-node channel

### 6.1 Transport: HTTP over Unix sockets, on the existing router

**Decision:** the hub serves the **same axum router**
(`crates/ua-server/src/lib.rs:80-99`) on additional Unix-socket listeners,
next to the TCP listener of `serve_http` (`lib.rs:143-158`). The node speaks
the existing node plane (`/api/node/register`, `heartbeat`, `claim`,
`receipt`, `events`, `session_credential`, `config`; `node_api.rs:51-84`)
over the node listener, unchanged.

- **One call path** (design principle 1): every node call is still
  `tool_route` → `Registry::call` (`node_api.rs:111`).
- The claim/lease/attempt/receipt protocol already solves what a local
  executor needs (`docs/nodes.md`).
- Phase 3 runs the identical protocol over a tailnet listener.

Each Unix listener has a **name** and an **accept policy** fixed in code:

| Listener | Accepts | Refuses |
|---|---|---|
| `node` | peer uid = node uid, and a `uan_` credential bound to that peer | everything else, including `uas_` and human credentials |
| `runs` | peer uid = node uid, and a node-kind `uas_` credential | `uan_`, human bearers, cookies |
| `mcp` | peer cgroup (Linux) or pool uid plus nonce (macOS) of an MCP instance the hub asked for | everything else; no credential is accepted here |
| `operator` | peer uid in `ua-operator`; human authority only during bootstrap (section 8) | — |
| `client` | bearer credentials, as on TCP | cookies, `uan_` |

Each listener attaches `PeerCred { uid, gid, pid }` from
`tokio::net::UnixStream::peer_cred()` [6]; credentials are those at
`connect(2)` time [2][7]. `AuthIdentity` (`auth.rs:49-70`) gains `transport:
Tcp | Uds { listener, peer }`. **Assumption:** axum 0.8.9 serves a
`tokio::net::UnixListener` with connect info; confirmed or worked around in
slice S1.

### 6.2 Node credential, enrollment, and what a compromised node can do

A local executor serves several agents' runs, so neither today's owner
bearer nor the "node must belong to the run's agent" rule
(`families/dispatch/tools.rs:591-600`) fits.

- **Value** `uan_` + 32 random bytes, stored only as SHA-256 in a new
  `node_credentials` table (schema part `node_credentials.v1`) with
  `node_id`, `org_id`, `bound_peer` and `serves`.
- **`bound_peer`** is `{transport: "uds", listener: "node", uid: <ua-node
  uid>}`. The middleware refuses the credential over TCP, on any other
  listener, or from another uid, writes `hub.node_credential.refused` with
  the check (throttled like `hub.session_credential.refused`), and answers
  401. Credential **and** peer are both required.
- **`serves`** is an explicit list of agent labels in **one** organization,
  not `all` (finding E). Adding an agent to it is an approval-gated action.
  A hub with several organizations enrolls one node, one agent uid and one
  workspace per organization; enrolling a second organization onto a node
  whose agent uid already serves another is refused (`org_shares_agent_uid`,
  finding C).
- **Items are addressed.** A `harness:*` item carries the target `node_id`
  in its approval payload; a node can claim only items addressed to it, for
  agents in `serves`. It cannot claim another node's items, an agent's items
  outside `serves`, or anything for an agent of another organization.
- **Enrollment without a secret crossing the wire.** Root runs `ua node
  enroll --local`, which generates the value locally, writes
  `/etc/ua-rust/node/credential` (root:ua-node 0640) and sends only its
  SHA-256 over the operator socket as an enrollment request. The hub parks it
  as an approval showing the digest's fingerprint, the node uid and `serves`;
  a person approves it in the Control Center with a passkey assertion. Until
  then the credential is refused (`node_not_approved`). Rotation is
  re-enrollment; revocation is `coordination_manage`
  `node_credential_revoke` or retiring the node; all ledgered on
  `agent.node`.

The node also checks the hub: before connecting, `/run/ua-hub/node/` must be
owned by the configured hub uid and not writable by others, and after
connecting the listener's uid (getpeereid on the client side reports the
listener's credentials at `listen(2)` time [7]) must be the hub's.

**Blast radius of a compromised node** (attacker capability 4): it can act
as any agent in `serves` for items addressed to it and live (their run
credentials are in its memory), start run units, and read the provider
values in its file. It cannot approve anything (no passkey), read the hub's
database or keys, obtain a downstream MCP secret (section 9), claim another
node's items or another organization's, mint credentials for items it has
not claimed, or reach the hub's TCP-only or human paths with `uan_`. Every
item it claims and every credential it mints is ledgered under its
`node_id`.

### 6.3 Routing local dispatch through the node

- `executor = "node" | "in-process"`. With `node`, `dispatch_task` without
  `node` routes to the organization's executor node, as `dispatch_task` with
  `node` does today (`tools.rs:649-705`). `in-process` stays until S12 and
  is a doctor **FAIL** outside the dev profile.
- New item backend `harness:<name>`. The item carries the resolved launch
  spec: argv template, the `env_allowlist` **names**, fixed `env` values,
  `env_denylist`, `path_prepend`, `stdin`, `timeout_s`, `output_cap_bytes`,
  the workdir and the bound program path. The approval payload is unchanged
  in shape (`docs/dispatch.md`, "The approval covers what runs") plus the
  node fields it already binds for routed runs.
- `program` is resolved on the node (`executor.rs:529-562` today resolves on
  the hub's `PATH`): the node reports absolute harness paths in its
  registration facts (`harnesses`, `nodes.rs:277`), the approval binds the
  path, and the node refuses to launch when its own resolution differs
  (`program_changed`).
- **Provider values (finding F).** There is no agent-wide environment file.
  The node keeps provider values in `/etc/ua-rust/node/provider.env`
  (readable by `ua-node` only) and puts into a run's environment **only the
  names in that harness's `env_allowlist`**. A run of harness X never sees
  harness Y's keys. The children of that run see the values it was given;
  that is unavoidable for a harness that must call its provider.
- The node mints the run's credential with `POST /api/node/session_credential`
  (`node_api.rs:187`), extended from `acp:*` items (`not_acp`,
  `node_queue/credentials.rs:438`) to `harness:*` items: a **node-kind**
  session credential bound to node, item and attempt, not the dispatch-kind
  one bound to the hub's supervisor pid (`credentials.rs:893-899`).

### 6.4 Run logs and outcomes

The node creates the run's stdout and stderr pipes, keeps the read ends,
and passes the write ends to the run shim over `spawn.sock` (`SCM_RIGHTS`
[2]). It writes the log to `/var/lib/ua-node/runs/<run_id>.log` (0600), so a
run cannot rewrite its log. The receipt carries the log's SHA-256, size and
path, the last 8 KiB of stderr (and of stdout for `quota_json_errors`
harnesses), the exit status and the signal, as the shim reported them for
the harness (section 5.2), cross-checked with systemd's `ExecMainStatus`
for the unit. The hub classifies quota
failures from those tails with today's code (`executor.rs:899-1100`); the
model's text is still never matched. `dispatch_report_self` keeps its #232
semantics for in-process runs only; a node run's outcome comes from the
receipt (`tools.rs:1005`).

### 6.5 The spawner: who starts runs, and with what authority

The node holds the node credential and every live run credential; its
children are hostile. Options:

| Option | How | Verdict |
|---|---|---|
| A. One uid for node and children | node non-dumpable | **Fails.** The credential at rest is readable by the node's uid, hence by every child. (Q1 decided against it.) |
| B. Node holds `CAP_SETUID`/`CAP_SETGID` | standard privilege drop in pre-exec | **Rejected.** `CAP_SETUID` permits arbitrary uid changes [8]; a node that parses child traffic would become a path to root. |
| C. Root spawner | OpenSSH-style privilege separation | **macOS** (D3). |
| D. Long-running unprivileged launcher as `ua-agent` | first draft's recommendation | **Superseded** by D2: a long-lived process in the agent domain that children can impersonate, and a `Delegate=` cgroup subtree. |
| T. **Transient** units authorised by a polkit rule on a unit-name prefix | `StartTransientUnit("ua-run-<id>.service", properties)` | **Rejected: root-equivalent.** polkit's `manage-units` check carries only `unit` and `verb` [10][13], and `StartTransientUnit` is authorised with verb `start` before its properties are read [10]. A rule that allows `ua-run-*` therefore lets `ua-node` start `ua-run-x.service` with `User=root` and any `ExecStart=`. polkit cannot see the properties, so no rule can scope them. |
| U. **Template units** + polkit rule on the instance name | `StartUnit("ua-run@<id>.service")`; `User=` and `ExecStart=` fixed in a root-owned template | **Linux** (implements D2). |
| E. Per-run uids | `DynamicUser=` runs with per-task clones | Phase 2 (section 5.6). |

Option U keeps everything D2 asked for: the node starts each run as a
systemd unit, polkit scopes the grant to unit names, there is no
long-running launcher, systemd owns the cgroup without delegation, and stop
is `systemctl stop`/`kill`. What it adds is that the identity and the first
program are not the node's to choose.

**Shim handshake (Linux).** The node picks `<id>` (128 random bits, base32),
records it as pending with the run's spec, and calls `StartUnit`. The shim
connects to `/run/ua-node/spawn.sock`. The node gets the peer's pidfd with
`SO_PEERPIDFD` [2] and identifies the peer's cgroup:

- Linux 6.13 and later: `ioctl(pidfd, PIDFD_GET_INFO)` with
  `PIDFD_INFO_CGROUPID` [14], compared to the inode number of
  `/sys/fs/cgroup/ua.slice/ua-runs.slice/ua-run@<id>.service`.
- Linux 6.5-6.12: read the pid from the pidfd's `fdinfo`, read
  `/proc/<pid>/cgroup`, then confirm with `pidfd_send_signal(pidfd, 0)` that
  the process is still alive, which proves the pid was not reused while it
  was read.

A match with a pending `<id>` hands over the spec once; any other peer is
closed and ledgered (`agent.node.spawn_refused`). No secret is needed: the
kernel's cgroup membership is the credential, and only systemd can place a
process in that cgroup.

**Requirements on the shim** (acceptance A4b): it runs with
`NoNewPrivs: 1` and `CapPrm`, `CapEff`, `CapAmb` all zero (checked in
`/proc/self/status` by `ua node selftest`), `umask 0077`, a cleared
environment (today's `child_env` rules, `executor.rs:154-195`) plus the
binding, stdin from a pipe or `/dev/null`, and no descriptor but 0-2 in
the harness at exec. It stays as PID 1 of the run's namespace, reaps every
child, forwards `SIGTERM`, `SIGINT` and `SIGHUP` to the harness's process
group and exits with the harness's status (section 5.2).

## 7. Thin clients: the child, `ua mcp` and `ua call`

### 7.1 What a child sees: the per-run socket and proxy

- The node creates `/run/ua-node/r/<run_id>/hub.sock` before the launch and
  removes it with the outcome. **The path is not a secret** (finding B):
  the directory is a normal 0750 `ua-node:ua-agent` directory.
- **Access is decided per connection by the kernel's cgroup membership**
  (R7): the node takes the peer's pidfd (`SO_PEERPIDFD`) and accepts only a
  process in that run's unit cgroup, by the method of section 6.5. A process
  of another run, or of no run, is refused `peer_not_in_run`. This replaces
  the first draft's session-id check, which parsed `/proc/<pid>/stat`.
- The child gets `UA_HUB_SOCKET=<path>`, the `UA_DISPATCH_*` binding and
  `UA_AGENT_LABEL`; it does **not** get `UA_AGENT_BEARER_TOKEN`. Harness MCP
  configuration uses a stdio entry `{"command": "ua", "args": ["mcp"]}`;
  `ua mcp` with `UA_HUB_SOCKET` set connects there.

**The proxy (finding D).** For each accepted connection the node:

- parses each HTTP/1.1 request fully and re-serialises it (never forwards
  bytes), with a body cap, so a request cannot smuggle a second one;
- accepts only `/mcp`, `/api/tools`, `/api/tools/{name}` and `/api/whoami`
  (the session-credential paths, `auth.rs:288-290`) and answers 403 for
  anything else;
- **strips** `Authorization`, `Proxy-Authorization`, `Cookie`,
  `X-CSRF-Token`, `Forwarded`, `X-Forwarded-*`, `X-Real-IP` and any
  `X-UA-*` header, then sets `Authorization: Bearer <run's uas_>`;
- forwards over **that run's own upstream connection** to
  `/run/ua-hub/runs/runs.sock`, opened for the run and never shared with
  another run or with the node's control connection.

The hub refuses `uan_` and every human credential on the `runs` listener,
so a proxy defect can at worst send a request with that run's own
credential. The hub checks the credential and the path exactly as today;
the proxy is defence in depth, not the gate.

A harness that cannot use stdio MCP may opt in to `hub_access = "bearer"`,
which puts the node-kind `uas_` value in `UA_AGENT_BEARER_TOKEN` as #230
does today; the approval shows it and doctor lists such harnesses.

### 7.2 `ua mcp` and `ua call`

Both become **thin clients**: no `Hub::open`, no `ua_store`, no registry.

| Client | Connects to | Identity |
|---|---|---|
| `ua mcp` in a dispatched child | `$UA_HUB_SOCKET` (per-run proxy) | the run credential, attached by the node |
| `ua mcp` in an interactive session (an IDE, a terminal agent) | `/run/ua-hub/client/client.sock`, else TCP | a bearer from `UA_AGENT_BEARER_TOKEN` or `--token-file`; never a flag, never the uid (Q5) |
| `ua call` by a person | `/run/ua-hub/operator/op.sock` | the person's bearer; human authority from the uid only during bootstrap (section 8) |
| `ua call` with a bearer | client socket or TCP | the bearer's identity |

- Transport: stdio JSON-RPC on one side, MCP Streamable HTTP (`/mcp`) over
  the socket on the other; `ua call` posts to `/api/tools/{name}`.
  **Assumption:** rmcp 3.11's Streamable HTTP client accepts a custom HTTP
  client over a Unix stream; otherwise the bridge forwards JSON-RPC frames.
- `--label` is accepted only when it equals the credential's label (else
  `label_mismatch`), and is deprecated.
- **Existing stdio configs.** `ua mcp --label builder-1` (the snippet
  `ua init` prints, `crates/ua-cli/src/ops/init.rs:199`) keeps working only
  with a credential for `builder-1`; without one it fails naming the fix.
  The old in-process `ua mcp` exists only behind `ua mcp --in-process`, only
  with `executor = "in-process"`, until S12.

## 8. Approvals after the change (D1)

### 8.1 Human proof

`ActorKind::Human` authority to **approve** comes from one place: a
**fresh WebAuthn assertion** made in the Control Center for that approval.

1. The Control Center shows the approval. `POST /api/approvals/{id}/challenge`
   (session cookie and CSRF token) makes the hub recompute the payload hash
   (`payload_sha256`, `approvals.rs:178`) and start a passkey authentication
   for the signed-in human's credentials (`start_passkey_authentication`, as
   at `login.rs:535`) with user verification required. The challenge is
   bound to `approval_id` and the payload hash: the hub stores the
   authentication state together with `{approval_id, payload_sha256,
   human_id, expires_at = now + 120 s}`, single use.
2. The browser asks the authenticator; the person sees the payload summary
   next to the prompt.
3. `POST /api/approvals/{id}/resolve` with the assertion and the decision.
   In one transaction the hub consumes the stored state, verifies the
   assertion (as at `login.rs:569`), including that `clientDataJSON.origin`
   is the exact Control Center origin, port included [16]; checks that the
   credential belongs to the signed-in human, the approval is still
   `pending`, and its payload hash is unchanged; then records the decision.
4. `approval.resolved` records `human_proof = "passkey_assertion"` and the
   credential id, and the approval record keeps the assertion's
   `authenticatorData`, its signature and the SHA-256 of `clientDataJSON`,
   so the assertion can be re-verified later against the stored public key.

The binding is **server-side** (Q10): webauthn-rs 0.6's
`start_passkey_authentication` generates its own random challenge
(**Assumption**: no caller-chosen challenge in the high-level API), and the
hub ties that challenge to `{approval_id, payload_sha256}` in the stored,
single-use state above. The design does not hand-roll ceremonies on
`webauthn-rs-core` to encode the approval in the challenge bytes.

**Deny** needs a signed-in session and the CSRF token, but no assertion: a
denial only fails safe. `human_proof = "ui_session"`.

### 8.2 What no longer approves

- **The CLI and the operator socket**, once any passkey exists
  (`cli_approvals = false`, the default). `ua call approval_resolve`
  answers `passkey_required` with the Control Center URL. The in-process
  human path of `local_caller_with` (`main.rs:219-231`) is removed outright.
- **Human bearer tokens** (`auth.rs:222-223`): they can no longer approve,
  whatever the transport.
- **A Control Center session without an assertion**: `passkey_required`.
  This matters because a session cookie is not port-isolated (section 8.4).
- **Slack `/approve`** (`slack_api.rs:209`, `can_approve`): Slack cannot
  carry a WebAuthn assertion. The command replies with a link to the
  approval's Control Center page; `can_approve` is ignored with a startup
  warning.
- **`policy_authorization_record`** (`governance/proposals.rs:579`), which
  records a human authorization: it uses the same assertion flow.

The refusal text at `approvals.rs:1001` names the Control Center.

**Step-up for every human-only change (Q7).** The same fresh assertion,
bound server-side to the action and its payload hash, is required for every
human-only mutation reachable from a session: approvals, issuing a token for
a human, approving node enrollment, policy edits and policy authorization
records, and adding or removing passkeys. A stolen session can read; it
cannot change authority.

**Passkeys are mandatory.** A human without a passkey has no session-only
fallback after bootstrap. Otherwise a stolen session would register its own
passkey and approve with it. Adding a passkey therefore needs either:

- an assertion with one of that human's existing passkeys, or
- the console bootstrap path: a single-use registration link minted over the
  operator socket at the hub's console (`ua passkey enroll-link <human>`).
  While the organization has no passkey at all, this is bootstrap
  (section 8.3). Once it has one, minting the link needs either:
  - an assertion from **any** existing passkey, including one of the same
    human's, or
  - **root recovery** on the hub host: `ua admin recover-passkey <human>`,
    a documented command that only root can run. It connects to the
    operator socket, where the hub accepts it only from peer uid 0, mints
    the single-use link, **revokes every existing Control Center session**,
    and writes `hub.passkey_recovery` (target human, peer uid, link
    expiry) to the ledger.

  A hub with a single human who loses every passkey therefore recovers
  without reopening bootstrap. **Threat accepted:** root on the hub host
  can mint a passkey for any human and so approve anything. That adds
  nothing: root is already trusted (section 3) and can read the database
  and the managed-secret key directly. Revoking every session means a
  stolen session cannot ride along with a recovery.

### 8.3 Bootstrap

While **no passkey exists** in the organization, the operator socket grants
human authority to a peer uid mapped in `operator_uids` (after #233, to a
user id): `ua call approval_resolve`, `ua login-link` and human
`ua token issue` work there, with the label typed back on the terminal as an
intent check. `human_proof = "bootstrap_operator_socket"` with the peer uid.

- Bootstrap ends when the first passkey is registered and does **not**
  reopen when passkeys are later removed. A human who lost their passkeys
  uses root recovery (section 8.2). Reopening bootstrap itself is `ua admin
  reopen-bootstrap`, run as `ua-hub` with the hub stopped (it opens the
  database directly), and is ledgered at the next start.
- With `cli_approvals = true` (opt-in, doctor WARN) the operator-socket
  approval path stays after bootstrap. It is never available when the
  operator socket is disabled (hub and agent uids equal, section 5.5).
- After bootstrap the operator socket still serves operator commands that
  either grant no authority or park an approval for the Control Center:
  node enrollment requests, passkey enrollment links, `ua node
  harness-login`, status.

### 8.4 The Control Center origin and its cookie (finding A)

The session cookie is renamed from `ua_session` (`login.rs:51`) to
`__Host-ua_session`: `Secure`, `HttpOnly`, `Path=/`, no `Domain`, so it can
only be set by the exact host over a secure context and never by a parent
domain [17]. It is not the defence, for three reasons this design does not
paper over:

- **Cookies are not isolated by port** [18]. A dev server an agent runs on
  `localhost:3000` that the operator's browser opens receives the session
  cookie (`HttpOnly` stops scripts, not the request), can set a cookie of
  the same name, and is *same-site* with `localhost:8765`, so
  `SameSite` does not stop it either. The existing CSRF token
  (`auth.rs:468`) stops forged writes; nothing stops a stolen session from
  reading. Hence 8.2: a session alone approves nothing.
- **Browser support on `http://localhost` differs.** Firefox treats
  `http://localhost` as secure for cookies [19]; Chromium accepts `Secure`
  cookies there and its handling of the `__Host-` prefix on plain-http
  localhost has varied by version (**Assumption**, to test); Safari rejects
  `Secure` cookies on `http://localhost` [20]. Today's `ui_cookie_secure`
  default already makes the `Secure` cookie fail in Safari over plain http.
  Without HTTPS, a Safari user cannot sign in, and a Chromium version that
  rejects the prefix cannot either.
- **HTTPS by default (Q8)**, in slice S15, right after the passkey slice.
  `ua init --system` creates a local CA, installs its certificate in the
  operator's trust store (one trust prompt), issues the hub a leaf
  certificate for `localhost`, `127.0.0.1` and `::1`, and then **deletes the
  CA's private key**, so nothing on the host can mint another certificate
  the browser trusts. Renewal is a new CA and a repeated trust prompt. A
  TLS-terminating proxy in `trusted_proxies` is the alternative. Over plain
  http the hub falls back to `ua_session` with `Secure` and doctor reports
  `ui_plain_http` (WARN).
- **The real defences are origin checks and the held port.** A WebAuthn
  assertion names the origin, port included, in `clientDataJSON`, and the
  hub rejects any other origin [16], so a page on `localhost:3000` cannot
  use the operator's passkey for the hub even though the RP id `localhost`
  matches. The one process that *could* present the right origin is one
  bound to `localhost:8765` itself, which `ua-hub.socket` and
  `SocketBindDeny=` prevent (R8).

### 8.5 Acceptance A1

`crates/ua-server/tests/executor_approvals.rs` for the logic, the
`executor-split` CI job for real accounts, with a software authenticator
(webauthn-rs test authenticator) registered so bootstrap is over: park an
approval; from a run unit under `script -qc`, run `ua call approval_resolve
--label operator` with the label fed to the prompt; assert the operator
socket connect fails with `EACCES`, the client socket and a direct
`127.0.0.1:8765` call answer `passkey_required` or 401, and the approval is
still `pending`. From an operator uid on the operator socket:
`passkey_required`. With a session and no assertion: `passkey_required`.
With an assertion for another approval id, or for the same id after the
payload changed: refused. With a valid assertion: approved,
`human_proof = passkey_assertion`. With zero passkeys, from an operator uid
on the operator socket: approved, `human_proof = bootstrap_operator_socket`.

## 9. Secrets after the split

| Secret | Lives in | Readable by |
|---|---|---|
| Managed-secret key (`UA_MANAGED_SECRET_KEY`, `config.rs:459`) | `/etc/ua-rust/env` | ua-hub only |
| Static tokens (`agent_tokens`, `config.rs:80`), UI cookie key, passkeys | hub env, `ua.db` | ua-hub only |
| Node credential (`uan_`) | `/etc/ua-rust/node/credential` | ua-node only |
| Run credentials (`uas_`) | node memory | ua-node only (socket mode) |
| Harness provider values | `/etc/ua-rust/node/provider.env` | ua-node; one run gets only its harness's allowlisted names |
| Harness logins | `/var/lib/ua-harness-template/<harness>/` | ua-node writes; runs read a per-run copy (section 10) |
| Downstream MCP secrets (consumer `mcp:<server>`) | `ua.db`, decrypted per call | ua-hub; the one server instance for that call |

**Stdio downstream MCP servers (D4).** Today the hub spawns the server per
call with the decrypted secrets in its environment, its stdin and stdout
piped, stderr discarded (`gateway.rs:650-687`). After S9:

1. The hub runs steps 1-7 of the gateway as today (`gateway.rs:1-45`:
   resolve, classify, policy, slot, decrypt, approval bound to secret
   fingerprints).
2. It picks an instance id and asks the node, over the node channel, to
   start `ua-mcp@<id>.service` (macOS: the node asks `ua-spawner` for an
   `mcp` instance with the hub's nonce). The request names only the id. **No
   secret or command passes through the node.**
3. The MCP shim connects to `/run/ua-hub/mcp/mcp.sock`. The hub accepts it
   only if the peer is in that instance's cgroup (Linux, by the method of
   section 6.5) or is a pool uid presenting that instance's nonce (macOS).
4. The hub sends the command, arguments, `cwd` and environment, secrets
   included, over that connection. The shim checks that the command is an
   absolute path to a root-owned file no service account can write, makes
   the connection the server's stdin and stdout, and forks the server,
   staying as its init as the run shim does (section 5.2).
5. The hub speaks MCP stdio over the socket as it does over pipes today,
   keeps redaction and result capping (step 9), and asks the node to stop
   the unit afterwards, as today's `ChildGuard` kills the group.

The server runs on its own dynamic uid (Linux) or pool uid (macOS), with a
read-only `HOME`, `LimitCORE=0`, its own PID namespace and no access to hub,
node or workspace paths. A hostile server sees only its own secrets, which
it was given anyway. A server that needs to fetch packages at start
(`npx`-style) works only with a cache in its private `/tmp`, cold per call;
doctor reports such registrations (`mcp_command_not_installed`, WARN).

Until S9 lands, `executor = "node"` refuses secret-injecting stdio servers
(`stdio_mcp_needs_spawner`) unless `allow_hub_stdio_mcp = true`, a doctor
**FAIL** outside the dev profile. S9 ships in the same flagged release as
node dispatch (section 14), so no release runs dispatch on the node while
MCP servers still run in the hub. Streamable-HTTP servers stay in the hub
with their secrets as today.

## 10. Harness credentials, logins and per-run `HOME`

Subscription CLIs keep refresh tokens in their own directories: Claude Code
in `~/.claude/.credentials.json` (Linux; on macOS the Keychain or, when it
is unavailable, the same file), relocatable with `CLAUDE_CONFIG_DIR` [4];
Codex in `$CODEX_HOME/auth.json` with the file store [5]. Today `HOME` is
the operator's real home or, under the shipped unit, `UA_HOME` itself.

**Per-run `HOME`, copied at launch from a read-only template (finding C).**
A shared harness `HOME` lets run A plant hooks, settings, MCP entries or
shell init files that run B then executes. So:

- The template is `/var/lib/ua-harness-template/<harness>/`
  (ua-node:ua-agent, directories 0750, files 0640). Runs can read it, not
  write it.
- The run shim copies it into the run's `RuntimeDirectory`
  (`/run/ua-run/<id>/home`, 0700 ua-agent, removed when the unit stops) and
  sets `HOME`, `CLAUDE_CONFIG_DIR`, `CODEX_HOME` and the XDG variables
  there. Caches (`CARGO_HOME`, npm, pip) are per run by default; a shared
  cache is an opt-in per organization (`shared_caches`, doctor WARN),
  because it is the same planting vector.
- **Login.** `ua node harness-login <harness>` runs the harness's login
  command (`claude auth login`, `codex login`) in a run unit with a scratch
  `HOME`, its terminal relayed to the operator over the operator socket.
  When it exits successfully the node copies **only the credential file**
  (for example `.credentials.json`, `auth.json`) into the template.
- **Rotating refresh tokens (Q9).** A per-run copy breaks harnesses whose
  refresh token rotates on use: run A refreshes, the template still holds
  the old token, and the next run's refresh is rejected. **The default is
  non-rotating tokens** delivered as provider values (`claude setup-token`
  printing a value for `CLAUDE_CODE_OAUTH_TOKEN` [4], API keys), which need
  no file at all. Write-back is **opt-in per harness**: the harness table
  sets `credential_writeback = "<file>"`:
  when a run ends, the node compares that one file with the template and,
  under a per-harness lock, writes it back if it parses as the harness's
  credential format and is newer. Nothing else is written back. It cannot
  plant anything that executes, but **a run can swap in a credential for
  its own account**, and every later run of that harness then sends its
  prompts and the code it reads to that account (residual risk RR3). Doctor
  lists harnesses with write-back enabled.
- **Migration from the operator's home: re-login, do not copy.** A copied
  credential shared by the operator's own sessions and the agent domain logs
  one of them out at the next rotation, and leaves a live operator
  credential in the agent domain. Doctor lists harnesses with no login
  (`harness_login_missing`).
- **macOS:** file stores only; Codex needs `cli_auth_credentials_store =
  "file"` in the template's `CODEX_HOME` config, which `ua node init`
  writes.

## 11. Failure modes and recovery

### 11.1 Hub restart with live node runs (Q2)

Node runs may continue across a hub restart **only when the port is held**:
the hub listed the `port_held` feature in `hub_features` (socket
activation in both loopback families, section 5.2) at the node's last
registration. The reason is finding A: while the hub is down, a
process that binds its port owns the Control Center origin and can relay the
operator's passkey assertions. With the port held:

- The node keeps the runs, retries heartbeats with backoff, and the per-run
  proxies answer 503 (`hub_unavailable`). When the hub returns within the
  item lease (`timeout_s + 300`), the next heartbeat renews the lease and
  slides the credential: the run is adopted through the queue.
- When the hub is gone past a lease, the node stops that run itself before
  `lease_expires_at` and reports `killed`, reason `lease_unrenewed`; the
  hub has failed the item `lease_expired_outcome_unknown` and refuses the
  late receipt; an operator settles it with `node_item_reconcile`.

Without a held port (dev profile, a hub started by hand) the node stops
every run after `node_hub_loss_grace_s` (default 30 s), reason
`hub_lost_port_unheld`.

### 11.2 Node crash or restart

Run units are systemd's, not the node's children, but the node holds the
read ends of their output pipes, so a node crash makes their next write fail
(`EPIPE`). The node therefore treats its own restart as the end of its runs:
on start it lists `ua-run@*.service` units (read-only D-Bus, no polkit),
stops each one in its journal (`/var/lib/ua-node/journal`: item, attempt,
unit id) and reports `killed`, reason `node_restart`, then re-registers.
Units it finds with no journal entry are stopped and ledgered
(`agent.node.orphan_unit`). Keeping runs alive across a node restart would
need the output in a place the run cannot rewrite and the node can reopen;
left for later.

### 11.3 Stopping a run (Q6)

Cancel and timeout: the node calls `StopUnit` (polkit verb `stop`). systemd
sends `SIGTERM` to the whole cgroup and `SIGKILL` after `TimeoutStopSec=2s`
(today's `TERM_GRACE`), and the unit is inactive only when its cgroup is
empty. The node reports the run stopped when `ActiveState` is `inactive` or
`failed`, the same standard as today's orphan proof
(`executor.rs:417-478`). If the node itself is gone, `RuntimeMaxSec=` is the
ceiling. No process holds `CAP_KILL`. macOS: section 5.3.

### 11.4 Socket and directory drift (finding J)

`ua node selftest` (A2) is a **configuration check** run after install and
after each restart. It is not what keeps the modes right. At runtime:

- `ua serve` checks each socket directory before listening (owner root or
  ua-hub, expected group, no write bit for others), refuses that listener
  otherwise (`socket_dir_unsafe`), and re-checks every 60 s and on each node
  registration; a drift closes the listener and is ledgered.
- The node re-checks `/run/ua-node/` and the run directory before each
  launch, and the hub's node-socket directory before each reconnect.
- The shim refuses to exec if its `HOME` or runtime directory is not 0700
  and owned by its uid.
- Every connection is still checked by peer credentials, so a drifted mode
  alone does not grant access.

### 11.5 Upgrades, versions and rollback

- The node sends `node_protocol` in `register`; the hub lists what it
  accepts in `hub_features` (`nodes.rs:1102`), the current and previous
  protocol. **Upgrade the hub first, then the node.** A node that needs a
  feature the hub lacks refuses to claim (`hub_too_old`).
- An item claimed before an upgrade finishes under the node that claimed it.
- Rollback while the in-process executor exists: `executor = "in-process"`
  (dev profile only) and restart; queued `harness:*` items are cancelled
  with `executor_changed`. After S12, rollback is the previous binary. New
  schema parts (`node_credentials.v1`) make an older binary refuse the
  database (`docs/operations.md`).

### 11.6 Stopping the hub (kill switch)

With socket activation (S13), `systemctl stop ua-hub.service` is not a stop:
`ua-hub.socket` still listens, and the next local connection, from a browser
tab, a node or an agent, starts the hub again. The kill switch is:

```
systemctl stop ua-hub.socket ua-hub.service
```

Stopping the socket also releases the port, so for as long as the hub is
meant to stay down, the agent units' `SocketBindDeny=` is what keeps the
port from being squatted; doctor `hub_port_hold` reports FAIL until the
socket is started again. On macOS the equivalent is `launchctl bootout` of
the hub daemon, which also closes its `Sockets`. `docs/operations.md` and
the runbooks that today say `systemctl stop ua-hub` are updated in S13.

## 12. Observability

New `ua doctor` checks (in #228's `ops/posture.rs`). `deployment_profile`
decides WARN versus FAIL where noted.

| Check | Pass | Warn | Fail |
|---|---|---|---|
| `uid_separation` | hub, node, agent and operator uids pairwise distinct, none 0 | equal uids in the dev profile | equal uids in any other profile; any `ua` service as root |
| `executor_posture` | `node`, no hub-side spawn site enabled | dev profile with `in-process` or `allow_hub_stdio_mcp` | non-dev: `executor = "in-process"`, `allow_hub_stdio_mcp = true`, or (after S10) any hub-side spawn site enabled |
| `hub_port_hold` (#235) | hub listeners from `LISTEN_FDS` in both loopback families, `ua-hub.socket` active | | `ua-hub.socket` not active; a single-family listener on a host with IPv6; (S10) a self-bound listener outside the dev profile |
| `host_support` | kernel, systemd, polkit as section 5.2 requires | | anything missing (`ua node` refuses to start) |
| `polkit_rule` | rule file root-owned, content matches the shipped hash | | missing, writable, or different |
| `socket_dirs` | owners, groups and modes as section 5.2 | | any directory writable by others or owned by another account |
| `node_connected` | executor node live, protocol current | protocol N-1 | `executor = "node"` and no live node |
| `agent_isolation` | the latest `ua node selftest` passed since the last restart | selftest older than the binaries | any probe succeeded |
| `approvals_posture` | passkeys present, `cli_approvals = false`, Slack approvals off | bootstrap open; `cli_approvals = true`; `ui_plain_http` | |
| `run_isolation` | `cgroup` | `uid_only` (macOS) | one agent uid serving two organizations |
| `harness_login_missing` | | a harness with no credential in its template | |

Ledger events: `agent.node.spawn_refused`, `agent.node.orphan_unit`,
`agent.node.selftest` (each probe and result), `hub.node_credential.minted`,
`.revoked`, `.refused` (check `peer_uid`, `listener`, `transport`),
`hub.operator_socket.refused`, `hub.socket_dir.drift`, the `human_proof`
fields on approval resolutions, and on every run's `launched` transition
the executor, the node, the unit id and the run socket's public id.

## 13. Phase 2 and Phase 3 interfaces this must not preclude

- **`ua-exec` seam.** The shim's spec has a `backend` field (`plain` in
  Phase 1) and a `policy` object (empty). Landlock and seccomp apply in the
  shim before exec and need no privilege; Seatbelt on macOS likewise.
- **Per-run uids.** `ua-run@.service` gains `DynamicUser=yes` and a
  `StateDirectory=`, with per-task clones (section 5.6). macOS adds a run
  pool to `ua-spawner`. The polkit rule, the shim protocol and the
  node-side check do not change.
- **CONNECT egress proxy over a Unix socket.** `egress.sock` goes beside
  `hub.sock` in the run directory, checked by cgroup the same way;
  `UA_EGRESS_SOCKET` is reserved now. `IPAddressDeny=` and a network
  namespace per run unit come with it.
- **Tailnet identity.** The node protocol is unchanged; `bound_peer` becomes
  `{transport: "tailnet", node_key, user, tags}`. `PeerIdentity` is an enum
  (`Uds`, `Tailnet`) from slice S1.
- **Remote executor nodes** reuse `role = "executor"`, addressed items and
  the explicit `serves` list.

## 14. Migration plan

"Red" means the slice changes authority, approvals, credentials, the
ledger, a public endpoint or the deployed posture, and needs the
maintainer's exact-head go (design principle 13). Slice ids from the first
draft are kept; new slices take new ids. Renamed: **S2** is now "operator
socket (bootstrap) and thin `ua call`" (the approval part moved to S14);
**S6** is now "spawner" (template units and polkit on Linux, `ua-spawner`
on macOS), replacing the unprivileged launcher.

**Before step 1:** #228, #231, #232 land. #233 (verified humans) lands
before S14 so approvals and bootstrap map to user ids.

| Step | Slices | Gate |
|---|---|---|
| 0 | S13 hold the hub port | PR #235 (`harden/p1-hold-hub-port`), in flight |
| 1 | S14 `__Host-` cookie, per-approval passkey assertion and step-up for every human-only change, mandatory passkeys, `cli_approvals = false`; then S15 HTTPS by default | S14 stacked after #233; S15 after S14 |
| 2 | S1, S4, S5 | |
| 3 | S6 spawner | |
| 4 | S7, S8a, S9 **together behind one flag** | No release enables dispatch on the node while git or MCP servers still run in the hub. The `executor-node` build feature stays off in release builds until all three are merged. |
| 5 | S3, then the rest of S2 | |
| 6 | S10 | doctor FAIL while any hub-side spawn site is enabled |
| 7 | S8b, S11, S12 | |

| Slice | Scope | Files | Acceptance | Red |
|---|---|---|---|---|
| S0 | This document | `docs/executor.md` | Review | no |
| S13 | PR #235. Hold the hub port: `ua-hub.socket` (both loopback families), launchd `Sockets`, `LISTEN_FDS` in `ua serve`, a missing companion family refused under activation (except a host with no IPv6), `StartLimitIntervalSec=0` on `ua-hub.service`, the `port_held` feature string in `hub_features` (only when both families are held through socket activation; a family the host lacks counts as covered), doctor `hub_port_hold` FAIL when `ua-hub.socket` is not active, kill-switch text in `docs/operations.md` | `ua-server/src/listen.rs`, `deploy/*`, `ops/doctor.rs`, `docs/operations.md` | A8 hub half: with the hub stopped, `bind` to both addresses fails; the hub restarts on the held sockets; a crash loop leaves the socket active | yes (public endpoint) |
| S14 | `__Host-ua_session`; challenge and resolve endpoints with assertion bound server-side to the action and payload hash; step-up for every human-only change; mandatory passkeys and passkey enrollment by existing passkey or console link; root recovery (`ua admin recover-passkey`, ledgered, revokes all sessions); `cli_approvals = false`; bootstrap rule; human bearers, Slack `/approve` and `policy_authorization_record` stop approving; `human_proof` and stored `authenticatorData`, signature, `clientDataJSON` hash | `ua-server/src/login.rs`, `auth.rs`, `slack_api.rs`, `ua-tools/src/approvals.rs`, `governance/proposals.rs`, Control Center UI | A1 (section 8.5); a session without an assertion cannot add a passkey; root recovery from a non-root uid is refused, and from root revokes every session | yes |
| S15 | HTTPS by default: local CA created by `ua init --system`, trust-store install, leaf for the loopback names, CA private key deleted after issue; renewal by new CA; doctor `ui_plain_http` | `ua-cli/src/ops/init.rs`, `ua-server/src/lib.rs`, `docs/operations.md` | the CA key is absent after init; the hub serves the leaf on both families; a second leaf cannot be issued without a new CA | yes (public endpoint) |
| S1 | Unix-socket listeners (node, runs, mcp, operator, client) with accept policies; `PeerCred`, `transport`, `listener` on `AuthIdentity`; directory checks and runtime re-checks; doctor `socket_dirs` | `ua-server/src/lib.rs`, `auth.rs`, `ua-core/src/config.rs`, `ops/posture.rs` | `ua-server/tests/uds.rs`: peer recorded on UDS, absent on TCP; each listener refuses what its policy refuses; a 0777 directory is refused at start and on re-check | yes (new ingress) |
| S4 | `uan_` credential, `node_credentials.v1`, `bound_peer`, `role = "executor"`, explicit `serves` in one organization, addressed items, digest-only enrollment approved by passkey | `families/nodes.rs`, `node_queue/credentials.rs`, `ua-store`, `auth.rs` | Wrong uid, TCP, wrong listener, revoked, unapproved: 401 with the check; item for another node or agent refused; second organization on one agent uid refused | yes |
| S5 | `ua node`: Rust node client (register, heartbeat, claim ops, receipts, events, session credentials, config), journal, lease watchdog, port-held rule | new `ua-node` crate, `ua-cli` | device acceptance (`docs/nodes.md`) against an in-process hub; watchdog with a stopped hub, with and without `port_held` | **yes** |
| S6 | Spawner: `ua-run@`/`ua-mcp@` templates, polkit rule, `ua shim` as the run's minimal init (forks the harness, reaps every child, forwards `SIGTERM`/`SIGINT`/`SIGHUP` to the harness's process group, exits with the harness's status), `SO_PEERPIDFD` cgroup check with the pre-6.13 fallback, stop through systemd; macOS `ua-spawner` | `ua-node`, `deploy/systemd/*`, `deploy/launchd/*`, new `ua-spawner` binary | A4b; A7; **A10 (on a host): `StartTransientUnit` named `ua-run@<id>.service` is refused**; `systemctl stop` of a run whose harness installs no `SIGTERM` handler ends within `TimeoutStopSec=` by `SIGTERM`, not `SIGKILL`; an orphaned grandchild is reaped; stop leaves the cgroup empty; `ua-spawner` frame fuzzing and the uid-drop verification | **yes** |
| S7 | `harness:<name>` items; `executor = "node"` routing; program bound from node facts; per-run socket and proxy (header stripping, one upstream per run); node-kind credentials; allowlisted provider values; per-run `HOME` | `dispatch/tools.rs`, `dispatch/executor.rs`, `node_queue/*`, `ua-node` | `dispatch_*` tests under both executors; A4 env check; proxy smuggling and header tests; R6 refusals | yes |
| S8a | Executing workspace tools through an `ExecutorOps` trait (in-process and node impls): `run_cmd`, `git_*`, `python_lint_and_format`, `project_build`, cycles git, worktree cleanup from the unit list; `GIT_CONFIG_*` overrides; no `safe.directory` | `workspace/*`, `cycles.rs`, `governance/worktrees.rs`, `procscan.rs` | A5; workspace tests under both impls | yes |
| S9 | `ua-mcp@` instances fed by the hub over `mcp.sock`; per-call secret delivery bypassing the node | `mcp/gateway.rs`, `ua-node` | A9; secret fingerprint binding unchanged; the server runs on its own uid | yes (secrets) |
| S3 | `ua mcp` thin client, identity from credential, `--label` must match; `ua init` snippets | `ua-server/src/mcp.rs`, `ua-cli/src/main.rs`, `ops/init.rs` | A3; old snippet without a credential fails with the fix named | yes |
| S2 | Operator socket (bootstrap authority only, disabled when uids are equal); `ua call`, `ua token issue`, `ua login-link` as thin clients; in-process human path removed | `ua-cli/src/main.rs`, `ua-server/src/auth.rs` | A1 bootstrap half; `ua call` with an unreadable `UA_HOME` works | yes |
| S10 | Deploy: units, `sysusers.d`, `tmpfiles.d`, polkit rule, launchd plists, control-plane-only compose; `ua node init`, `harness-login`, `selftest`; `deployment_profile`; `ua serve` refuses to self-bind a loopback port outside the dev profile; doctor FAIL items of section 12; `executor-split` CI job (Debian 13 VM) | `deploy/*`, `ua-cli/src/ops/*`, `.github/workflows/ci.yml` | A2, A1, A8 on real accounts on Linux and macOS runners | **yes** |
| S8b | File tools and workspace reads through `ExecutorOps`; workspace back to 0700 ua-agent; hub unit makes it `InaccessiblePaths=` | `workspace/fs.rs`, `code/media.rs`, `skill_registry.rs`, `audit/mod.rs`, `capability.rs` | A5's open-file check; #231's symlink tests under the node impl | **yes** |
| S11 | Default `executor = "node"` when a node is enrolled | config default, docs | Both executors green in CI for one release | yes (default change) |
| S12 | Remove the in-process executor: `LIVE`, `SUPERVISORS`, hub-side orphan proof, dispatch-kind credentials for new runs, `ua mcp --in-process` | `dispatch/executor.rs`, `reaper.rs`, `credential.rs`, `main.rs` | The ratchet: no `Command::new` in `ua-tools` outside the allowlist (`skill_sources` fetch) | yes |

The ratchet (no process spawn in `ua-tools` outside an allowlist) is added
in S8a with the current count, per design principle 12, and brought to its
final value in S12.

Acceptance tests referenced above:

- **A1** approvals, section 8.5.
- **A2** `ua node selftest`, run as a run unit: probes `open(ua.db)`,
  `open(config.toml)`, `open(/etc/ua-rust/env)`, `opendir($UA_HOME/runs)`,
  a backup, `run-cache`, the node credential and provider file,
  `kill(hub_pid, 0)`, `kill(node_pid, 0)`, `/proc/<hub>/environ`,
  `connect(op.sock)`, `connect(node.sock)`, `connect(runs.sock)`,
  `connect(mcp.sock)`, `bind` to the hub port in both families; every probe
  must fail with the listed errno. Ledgered as `agent.node.selftest`.
- **A3** thin clients, R3. **A4** credentials stay out, R4. **A4b** shim
  capabilities, section 6.5. **A5** no hub execution in the workspace, R5.
- **A6** fail closed: wrong socket mode, missing node, wrong peer, old
  protocol, missing polkit rule each refuse routing with a named reason.
- **A7** per-run access by cgroup, R7. **A8** the held port, R8.
  **A9** no MCP secret in the node, R9.
- **A10** a transient unit over a template instance name is refused
  (section 5.2); the polkit grant depends on it.

## 15. Alternatives considered

- **Keep the in-hub executor and sandbox the children.** Any gap is a full
  hub compromise because children share the hub's uid. The uid boundary is
  the kernel's oldest and most portable one; sandboxes go on top in Phase 2.
- **Transient units with a name-prefix polkit rule.** Root-equivalent
  (section 6.5, option T).
- **Socket-activated per-connection services** (`ua-run.socket` with
  `Accept=yes`, each node connection starting a `ua-run@` instance as
  `ua-agent`, no polkit). Attractive because it needs no D-Bus or polkit,
  but stop then depends on the shim, which shares a uid with the run and can
  be stopped or killed by it; a backstop needs a `stop` grant anyway.
- **A long-running unprivileged launcher** (first draft). Superseded by D2.
- **Per-run uids now.** Section 5.6.
- **Containers per run.** An engine on every host and a VM on macOS;
  a possible Phase 2 backend behind `ua-exec`.
- **A new protocol for the local channel.** A second path to the same tools.
- **A per-run credential on a shared socket.** The child would hold a
  bearer it can exfiltrate.

## 16. Open questions for the owner

None open. Q7-Q11 of revision 2 were resolved with the third review's
answers and are recorded in the decisions table as "adopted from review;
owner may override".

## Appendix A. Adversarial review: findings and handling

| Finding | Handling |
|---|---|
| A. Port squat (`localhost` resolves to `::1` first; hub port free during restart) | `ua-hub.socket`/launchd `Sockets` in both families (S13, step 0); `SocketBindDeny=` in run and MCP units; `__Host-ua_session`; origin check on every assertion; runs survive a hub restart only with the port held (sections 5.2, 8.4, 11.1). |
| B. The per-run socket path is a credential | Path is no longer secret; access by peer cgroup through `SO_PEERPIDFD` (section 7.1, R7). macOS: uid plus nonce, documented as not kernel-enforced (5.3). |
| C. Shared harness `HOME` lets run A plant hooks for run B | Per-run `HOME` copied at launch from a read-only template; credential-file-only write-back (section 10). Multi-organization hubs need one agent uid per organization (6.2). |
| D. The proxy mixes credentials | Header stripping, request re-serialisation, one upstream connection per run, separate `runs` listener that refuses `uan_` (sections 6.1, 7.1). |
| E. A compromised node | Hub delivers MCP secrets straight to the server's unit (9); `serves` is explicit and per organization, items are addressed to a node (6.2); blast radius stated (6.2). |
| F. `agent.env` voids `env_allowlist` | Removed; the node passes only a harness's allowlisted provider values per run (6.3). |
| G. Docker cannot give these guarantees | Docker is control plane only; nodes run on a host or VM (5.4). |
| H. Same-uid desktop | Operator socket disabled when hub and agent uids are equal; doctor FAIL for `in-process`, `allow_hub_stdio_mcp` and equal uids outside the dev profile (5.5, 12). |
| I. git "dubious ownership" | Never set `safe.directory`; git runs as the repository owner in a run unit and moves in the same release as dispatch (4, 14 step 4). |
| J. Selftest is a point-in-time check | Selftest is a configuration check; socket and directory modes are re-checked at runtime by hub, node and shim (11.4). |
| K. macOS TCC under `/Users` | Workspace under `/Library/Application Support/ua-rust/workspace`; `ua node init` refuses `/Users` (5.3). |

### Third review

| Item | Handling |
|---|---|
| 1. Harness template unreadable to runs (`InaccessiblePaths=` covers `/var/lib/ua-node`) | Template moved to `/var/lib/ua-harness-template/<harness>/` (ua-node:ua-agent 0750, files 0640), `ReadOnlyPaths=` in the run unit, writable by the node (sections 5.2, 9, 10). |
| 2. Harness as PID 1 under `PrivatePIDs=yes` | The shim stays as the run's init: forks the harness, reaps every child, forwards `SIGTERM`/`SIGINT`/`SIGHUP` to the harness's process group, exits with its status; same for the MCP shim (5.2, 6.5, S6 row). |
| 3. Shared `.git` voids R7 | R7 holds only between runs that do not share a `.git`; residual risk RR1; Phase 2 per-task clone closes it (section 2, 5.6). |
| 4. Transient-unit refusal is load-bearing | Acceptance A10 in S6, on a host; S6 does not ship if it fails (5.2, 14). |
| 5. Stop semantics under socket activation | Kill switch `systemctl stop ua-hub.socket ua-hub.service` (5.2, 11.6). |
| 6. A restart loop could free the port | `StartLimitIntervalSec=0` on `ua-hub.service`; doctor `hub_port_hold` FAIL when `ua-hub.socket` is inactive (5.2, 12). |
| 7. Missing companion family under activation | Refused, except on a host with no IPv6 (5.2, S13 row). |
| 8. Align with #235 | S13 is #235, which adds the `port_held` feature string to `hub_features` (both families held through activation; a family the host lacks counts as covered); refusing to self-bind outside the dev profile moved to S10 (5.2, 12, 14). |
| Q7-Q11 | Adopted from the review as resolved defaults (decisions table): step-up for every human-only change with mandatory passkeys, and passkey recovery by any existing passkey or root on the hub host (8.2); HTTPS by default in S15 with the CA key deleted (8.4); non-rotating tokens by default, write-back opt-in with its account-swap risk (10, RR3); server-side binding storing `authenticatorData`, signature and `clientDataJSON` hash (8.1); Linux 6.5 / systemd 257 floor without a Yama fallback, Debian 13 meets it [21] (5.2). |

**Not verified on a host** (each is an acceptance test of the slice named):

- Browser behaviour of `Secure` and `__Host-` cookies on `http://localhost`
  per browser and version, and `localhost` resolution order (S13, S14).
- polkit scoping: that `StartTransientUnit` over a template instance name is
  refused (A10), and that the rule above denies every other verb and name
  (S6).
- The shim as PID 1: signal forwarding and reaping inside `PrivatePIDs=`
  (S6).
- `SocketBindDeny=` semantics: errno, both families, ephemeral ports, and
  interaction with a held socket (S13, S10).
- `SO_PEERPIDFD` availability on target kernels, the `PIDFD_GET_INFO`
  cgroup id path, and the 6.5-6.12 fallback (S6).
- cgroup v2 behaviour without delegation: that a run cannot create
  sub-cgroups or move a process out, and that `PrivatePIDs=` composes with
  the pidfd check (S6).
- launchd process groups and sessions on daemon exit, and `ua-spawner`'s
  `kill(-1)` cleanup (S6).
- TCC for daemon users outside `/Users` (S10).
- axum 0.8.9 Unix-listener connect info (S1); rmcp 3.11 custom transport
  (S3); webauthn-rs 0.6 challenge control (S14); cross-user `task_for_pid`
  on current macOS.

## References

1. `kill(2)`, Linux man-pages: permission to send a signal, `CAP_KILL`.
   https://man7.org/linux/man-pages/man2/kill.2.html
2. `unix(7)`, Linux man-pages: `SO_PEERCRED`, `SO_PEERPIDFD` (since Linux
   6.5), socket-file and directory permissions and their portability,
   `SCM_RIGHTS`. https://man7.org/linux/man-pages/man7/unix.7.html
3. `launchd.plist(5)`: `UserName`/`GroupName` only in the system domain;
   `Sockets`. https://keith.github.io/xcode-man-pages/launchd.plist.5.html
4. Claude Code, Authentication: credential storage, `CLAUDE_CONFIG_DIR`,
   `claude setup-token`. https://code.claude.com/docs/en/iam
5. Codex, Authentication: `cli_auth_credentials_store`, `auth.json` under
   `CODEX_HOME`. https://developers.openai.com/codex/auth
6. tokio `UCred`. https://docs.rs/tokio/latest/tokio/net/unix/struct.UCred.html
7. `getpeereid(3)`: peer credentials as of `connect(2)` / `listen(2)`.
   https://keith.github.io/xcode-man-pages/getpeereid.3.html
8. `capabilities(7)`, Linux man-pages: `CAP_SETUID`, uid changes and
   capability sets, ambient capabilities.
   https://man7.org/linux/man-pages/man7/capabilities.7.html
9. `systemd.exec(5)`: `DynamicUser=` (uid range, implied options,
   `StateDirectory=` ownership fix-up), `PrivatePIDs=` (systemd 257),
   `RuntimeDirectory=`, `ProtectHome=`, `InaccessiblePaths=`.
   https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html
10. systemd v257 source: `src/core/dbus-manager.c` (`StartTransientUnit`
    authorised with verb `start` before properties are applied) and
    `src/core/dbus-util.c` (polkit details `unit` and `verb`).
    https://github.com/systemd/systemd/blob/v257/src/core/dbus-manager.c and
    https://github.com/systemd/systemd/blob/v257/src/core/dbus-util.c
11. `systemd.resource-control(5)`: `SocketBindAllow=`/`SocketBindDeny=`.
    https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html
12. `systemd.socket(5)` and `sd_listen_fds(3)`: `ListenStream=`,
    `BindIPv6Only=`, passing listeners to the service.
    https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html
13. `polkit(8)`: JavaScript rules, `action.lookup()`.
    https://www.freedesktop.org/software/polkit/docs/latest/polkit.8.html
14. Linux v6.13 `include/uapi/linux/pidfd.h`: `PIDFD_GET_INFO`,
    `PIDFD_INFO_CGROUPID`.
    https://github.com/torvalds/linux/blob/v6.13/include/uapi/linux/pidfd.h
15. `git(1)`: `GIT_CONFIG_COUNT`, `GIT_CONFIG_KEY_<n>`,
    `GIT_CONFIG_VALUE_<n>`; `git-config(1)`: `safe.directory`.
    https://git-scm.com/docs/git and https://git-scm.com/docs/git-config
16. Web Authentication Level 3: `clientDataJSON` origin and challenge
    verification, RP id scope. https://www.w3.org/TR/webauthn-3/
17. MDN, `Set-Cookie`: `Secure`, cookie prefixes `__Host-`.
    https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Set-Cookie
18. RFC 6265 section 8.5: cookies do not provide isolation by port.
    https://www.rfc-editor.org/rfc/rfc6265#section-8.5
19. Mozilla bug 1648993: `localhost` as a secure context for cookies.
    https://bugzilla.mozilla.org/show_bug.cgi?id=1648993
20. WebKit bug 232088: `Secure` cookies on `http://localhost`.
    https://bugs.webkit.org/show_bug.cgi?id=232088
21. Debian 13 "trixie" release notes, "What's new": Linux kernel 6.12
    series and systemd 257.
    https://www.debian.org/releases/trixie/release-notes/whats-new.en.html

The TypeScript `sdk/typescript/examples/node-worker.mjs` is an MCP
task-claim worker, not a client of `/api/node/*`; this repository has no
node-plane client today. **Assumption:** the only production node client is
the original Python one.
