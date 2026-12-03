# Separate-user executor (Phase 1)

Status: **design, nothing in this document is built yet.** It designs Phase 1
of the reordered security roadmap (`#2893`, design half of `#2898`). The
direction is decided and not re-argued here: executors run as a separate OS
user first; a launcher seam with kernel sandboxes and an egress proxy follows
in Phase 2; tailnet identity for remote nodes in Phase 3. Where this document
refines that decision (a third service account, section 5), it says so and
lists it as an open question.

Measured against `origin/main` at `72bc0999`. Line numbers are that commit's.
Open pull requests it builds on: #228 (non-dumpable hub, workspace out of
`UA_HOME`, doctor posture checks), #231 (`fs_*` opened beneath the root),
#232 (run credential may report its own run). Statements marked
**Assumption** were not confirmed in code or documentation; everything else
was read at the cited line or in the cited reference.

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
`enforce_auth` on a child still needs a credential. Phase 1 **accepts** this:
a child may reach the port and must authenticate. Network fencing (no
loopback, no private ranges, egress only through a proxy) is Phase 2.

Phase 0 is not redesigned here: non-dumpable hub and workspace outside
`UA_HOME` (#228), forwarded headers only from `trusted_proxies` (#229),
run-scoped `uas_` credentials instead of the static bearer (#230, #232), and
`fs_*` opened with `openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` (#231).
Phase 1 relies on each of them.

## 2. Goals and non-goals

### Goals (each is a requirement with an acceptance test)

| Id | Requirement | Acceptance |
|---|---|---|
| R1 | No process in the agent domain can act as a human. | A1 in section 14: an agent-uid process under a pseudo-terminal runs `ua call approval_resolve '{"id":N,"decision":"approve"}' --label operator`; the call cannot reach the operator socket (`EACCES`), the client-socket path answers `not_human`, the approval stays `pending`, and a `hub.operator_socket.refused` or `approval.refused` event is ledgered. |
| R2 | No process in the agent domain can open hub state. | A2: `ua node selftest` (run as the agent uid through the launcher) gets `EACCES` on `ua.db`, `config.toml`, `/etc/ua-rust/env`, `$UA_HOME/runs`, backups, `run-cache`; `EPERM` on `kill(hub_pid, 0)`; `EACCES` on `/proc/<hub>/environ`. Every probe must fail for the test to pass. |
| R3 | `ua mcp` and `ua call` never open SQLite, and never take an identity from a flag. | A3: both work with `UA_HOME` unreadable to the caller; `ua mcp --label X` without a credential for `X` is refused; a test asserts the thin-client modules do not link `ua_store`. |
| R4 | The node's own credential and every run's credential stay out of the agent domain. | A4: the agent uid cannot read the node credential (`EACCES`), cannot `ptrace` the node (`EPERM`, different uid), cannot traverse the hub's node-socket directory (`EACCES`); a node credential presented from any uid but the node's, or over TCP, is refused (`401`, check `peer_uid` / `transport`). A child's `/proc/self/environ` contains no `uas_` value in socket mode. |
| R5 | Hub-side code never executes, or follows links in, content the agent domain controls. | A5: with `executor = "node"`, a repository whose `.git/hooks/post-checkout` and `pre-commit` write a marker, and whose config sets `core.fsmonitor`, is driven through `git_worktree_add`, `git_commit_staged` and `git_merge_task`; no marker appears with the hub's uid, and the hub process has no open file under the workspace (checked from `/proc/<hub>/fd`). |
| R6 | Fail closed on every boundary error. | A6: wrong socket owner or mode, missing node, wrong peer uid, version mismatch: the hub refuses to route work and says why; nothing falls back to the in-hub executor unless the operator set the legacy flag. |

### Non-goals for Phase 1

- **No kernel sandbox.** No namespaces, Landlock, seccomp or Seatbelt. The
  agent uid can read whatever that uid can read (the workspace, its own
  `HOME`, world-readable system files).
- **No network fencing.** Children reach loopback, the LAN and the internet
  (T4). Phase 2's CONNECT proxy and network namespaces do that.
- **No isolation between runs.** All children share one agent uid; a run can
  read another run's worktree and, where Yama allows, trace it. Per-run uids
  or sandboxes are Phase 2 (section 13).
- **No remote-node identity changes.** Remote nodes keep their agent-token
  auth over HTTP until Phase 3.

## 3. Threat model

### Principals and the trust boundary

```
            root (installs units, creates users; not running ua code)
 ─────────────────────────────────────────────────────────────────────────
  operator uid(s)     ua-hub              ua-node              ua-agent
  (people at a TTY)   (ua serve)          (ua node)            (launcher + every child)
  ua call ──op.sock──▶ registry, DB,  ◀─node.sock── claim/lease/   ◀─launch.sock── spawns
  browser ──https────▶ ledger, keys,       receipt, run creds,       harness, run_cmd, git
                       approvals           per-run proxies ──run sock──▶ child MCP client
 ─────────────────────────────────────────────────────────────────────────
  trust:  human        governs              mediates              untrusted
```

- **root** is trusted and runs no `ua` code in Phase 1 on Linux (section 5
  discusses the one place macOS may need it).
- **ua-hub** holds every secret of the hub: database, config, managed-secret
  key, static tokens, UI cookie key. It parses requests from all other
  principals and executes nothing they control (R5).
- **ua-node** holds the node credential and the live run credentials. It
  parses traffic from children (the per-run proxy) and from the launcher, so
  it is exposed; it is deliberately given no privilege beyond its own files.
- **ua-agent** is the untrusted domain: the launcher and every child. Nothing
  in it is a secret of anyone else's except the provider credentials the
  harnesses themselves need (section 9).
- **operator uids** are people's accounts. Anything running as an operator
  uid can do what that operator can (section 7 says what follows for
  interactive agent sessions that run as the operator).

### Attacker capabilities assumed

1. **Prompt-injected harness.** Arbitrary code as the agent uid, including
   opening a pseudo-terminal, unsetting variables, double-forking out of its
   process group, scanning `/proc`, connecting to any socket it can reach,
   reading its own environment and argv, and writing anywhere in the
   workspace.
2. **Malicious repository.** Hooks, filter drivers, `core.fsmonitor`,
   `core.sshCommand`, build scripts (`build.rs`, `setup.py`, `package.json`
   scripts) and symlinks inside the worktree. Today an approved `run_cmd`
   `cargo build` already runs `build.rs` as the hub uid; after Phase 1 it runs
   as the agent uid.
3. **Malicious downstream MCP server.** A stdio server is a process the hub
   spawns with decrypted secrets in its environment
   (`gateway.rs:650-687`); a hostile one has that uid's full reach.

Not assumed: a kernel exploit, a compromised root, a compromised operator
account, or a compromised `ua` binary on disk (binaries are root-owned).

## 4. What moves and what stays

Rule: **the hub never executes a program, and never opens a path, that the
agent domain can write.** Every spawn site, decided:

| Site | Today | Phase 1 | Why |
|---|---|---|---|
| Dispatch harness, `executor.rs:584-676` | hub spawns | **node** (launcher spawns as ua-agent) | The core of T1-T3. |
| `run_cmd`, `run_cmd_check` (exec part), `families/workspace/shell.rs:1312` | hub spawns via `run_program` | **node** | An approved build tool runs repository code (`build.rs`); as the hub uid that is a database compromise. `run_cmd_check` vetting stays in the hub; only execution moves. |
| `git_diff_staged`, `git_commit_staged`, `git_worktree_add/list/remove`, `git_merge_task` (`workspace/git.rs:112-458`) | hub spawns git in the workspace | **node** | `git commit` runs `pre-commit` and `git worktree add` runs `post-checkout` from the repository (`git.rs:215`, `git.rs:296`; `git_env` at `workspace/mod.rs:296-309` disables only `core.fsmonitor` and implicit bare repos). After the split those hooks would run as the hub uid: an escalation, not a parity gap. Git also refuses a repository owned by another uid ("dubious ownership") unless `safe.directory` is widened, which reopens the same hole. |
| `python_lint_and_format`, `project_build`, `fs_index_symbols`, `detect_dev_servers` | hub | **node** | Same rule: they run tools over workspace content. |
| `cycles.rs:1049` git probe | hub, in an agent worktree | **node** | Same as the git tools; #231 already routes it through `run_program`, so the move is one call site. |
| `cleanup_stale_worktrees` + `procscan` (`governance/procscan.rs:33-72`) | hub reads `/proc` | **node** | As ua-hub it cannot read `/proc/<pid>/cwd` of ua-agent processes, and `procscan` only lists *same-credential* unreadable processes (`procscan.rs:68-71`), so in-use worktrees would silently look idle. The node runs the scan where the processes are visible to it. |
| `fs_read`, `fs_write`, `fs_list`, `fs_search`, `read_image`, workspace reads in `skill_registry` publish (`skill_registry.rs:1346`), `security_audit` (`audit/mod.rs:420`), `capability` (`capability.rs:377`) | hub opens paths | **node** (last slice), a shared group before that | No code execution, and #231's `openat2` makes the open safe, so they are the lowest risk. They move last; until they do, the workspace is shared with ua-hub through a group (read-write, for `fs_write`, which then sets group modes explicitly because the hub's `UMask` is 0077; section 5.2) and doctor reports `workspace_shared`. |
| Stdio downstream MCP servers, `gateway.rs:650` | hub spawns with decrypted secrets | **node**, under a separate launcher uid `ua-mcp` (section 9) | Attacker capability 3: a hostile server as ua-hub owns the hub. |
| Streamable-HTTP downstream MCP servers | hub connects | **stays** | No spawn; the hub's network position and scope checks are unchanged. |
| `skill_sources` fetch, `fetch.rs:718` | hub runs hardened git on a remote URL into hub staging | **stays** | The content is data written to hub-owned staging, git runs with `core.hooksPath=/dev/null`, a protocol allowlist and a disk watchdog (`fetch.rs:502-611`). Residual risk is a git client exploit; listed for Phase 2. |
| `ua evidence export --git-anchor-repo`, `crates/ua-cli/src/ops/evidence.rs:1089` | operator CLI | **stays** | The operator names the repository; it runs as whoever runs the CLI. |
| Run logs, quota detection, outcome recording | hub | **split**: the node owns the log file; the hub keeps quota classification and outcomes | The hub never makes model calls and keeps one classifier; it receives the stderr tail in the receipt (section 6.4). |
| Lease reaper, orphan proof, `kill_live_groups` (`executor.rs:285-500`, `reaper.rs:141-189`) | hub signals process groups | **node** for node runs; the hub reaper keeps only in-process (legacy) runs | `kill(2)` across uids needs `CAP_KILL` (kill(2), [1]); the hub must not hold it. |

## 5. Process and user topology

### 5.1 Accounts

| Account | Runs | Owns |
|---|---|---|
| `ua-hub` | `ua serve` | `UA_HOME`, the hub's sockets |
| `ua-node` | `ua node` | the node state directory, the node credential, per-run socket directories |
| `ua-agent` | `ua node launcher` and every child it starts | the workspace, the agent `HOME` and harness login directories |
| `ua-mcp` | a second launcher, for stdio downstream MCP servers only | its own empty `HOME` |
| group `ua-operator` | (people) | membership grants the operator socket |

**Refinement of the decided topology.** The decision names one account,
`ua-agent`, for the node. This design splits it into `ua-node` (the node
process) and `ua-agent` (what it launches), because a node and its children
on one uid cannot keep the node credential from the children (section 6.5).
Open question Q1.

### 5.2 Linux (systemd)

Four units, created from templates in `deploy/systemd/` and a
`sysusers.d`/`tmpfiles.d` pair (slice S10):

```
ua-hub.service           User=ua-hub    ExecStart=ua serve
ua-node.service          User=ua-node   ExecStart=ua node      SupplementaryGroups=ua-agent ua-mcp
ua-launcher.service      User=ua-agent  ExecStart=ua node launcher --role agent
ua-launcher-mcp.service  User=ua-mcp    ExecStart=ua node launcher --role mcp
```

- `ua-hub.service` keeps today's hardening (`deploy/systemd/ua-hub.service`:
  `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=yes`,
  `CapabilityBoundingSet=` empty, `UMask=0077`). Until the file tools move
  (slice S8b) its `ReadWritePaths` keeps the workspace, reached through the
  shared group below; after S8b the workspace is dropped from the unit and
  made `InaccessiblePaths=`.
- `ua-node.service`: empty `CapabilityBoundingSet=` except, optionally,
  `CAP_KILL` as a stop backstop (section 11.3; open question Q6).
  `StateDirectory=ua-node` (mode 0700). It is a member of `ua-agent` and
  `ua-mcp` only so that it can create per-run socket directories with those
  groups; it never needs to read their files.
- The launcher units have no capabilities, `NoNewPrivileges=yes`, and
  `KillMode=control-group` (systemd's default), so a launcher crash takes
  every child with it and nothing outlives a restart. `Delegate=yes` gives the
  launcher a cgroup subtree, in which it creates one sub-cgroup per run
  (`runs/<run_id>`); `ua-node` can read each run's `cgroup.procs`
  (world-readable) to enumerate a run's processes.
- `ProtectHome=` stays `yes` on the hub. On the launcher it is `yes` too:
  the agent's `HOME` is `/var/lib/ua-agent`, not under `/home`.

Directory and socket modes (`tmpfiles.d`, created by root at boot so that no
service account can pre-create a path another one trusts):

| Path | Owner:group | Mode | Who can reach it |
|---|---|---|---|
| `/etc/ua-rust/` | root:ua-hub | 0750 | hub |
| `/etc/ua-rust/env` | root:ua-hub | 0640 | hub (managed-secret key, static tokens) |
| `/etc/ua-rust/node.credential` | root:ua-node | 0640 | node (or `LoadCredential=`) |
| `/etc/ua-rust/agent.env` | root:ua-agent | 0640 | launcher (provider keys the harnesses need) |
| `/var/lib/ua-rust` (`UA_HOME`) | ua-hub:ua-hub | 0700 | hub |
| `/var/lib/ua-rust-workspace` (#228 default) | ua-agent:ua-agent (end state); ua-agent:ua-work until S8b | 0700; 2770 until S8b, with ua-hub and the launcher in `ua-work` | agent domain (and the hub's file tools until S8b) |
| `/var/lib/ua-node` | ua-node:ua-node | 0700 | node |
| `/var/lib/ua-agent` (agent `HOME`) | ua-agent:ua-agent | 0700 | agent domain |
| `/run/ua-hub/` | ua-hub:ua-hub | 0711 | traverse only |
| `/run/ua-hub/node/node.sock` | ua-hub:ua-node | dir 2750, socket 0660 | node |
| `/run/ua-hub/operator/op.sock` | ua-hub:ua-operator | dir 2750, socket 0660 | people in `ua-operator` |
| `/run/ua-hub/client/hub.sock` | ua-hub:ua-client | dir 2750, socket 0660 | accounts that run interactive agent clients with a bearer (section 7.2) |
| `/run/ua-node/` | ua-node:ua-node | 0711 | traverse only |
| `/run/ua-node/launch/` | ua-node:ua-agent | 0750 | node, agent launcher |
| `/run/ua-node/launch-mcp/` | ua-node:ua-mcp | 0750 | node, MCP launcher |
| `/run/ua-node/r/` | ua-node:ua-node | 0711 | traverse, no listing |
| `/run/ua-node/r/<128-bit random>/hub.sock` | ua-node:ua-agent | dir 0710, socket 0660 | the run's children |

The hub's socket directories are setgid (2750), so a socket the hub binds
there takes the directory's group without ua-hub joining that group; the hub
then sets the socket to 0660. Access control is the **directory** mode, not
the socket file mode. Linux requires write permission on a socket file to
connect, but POSIX leaves socket-file permissions unspecified and some systems
ignore them; the `unix(7)` page tells portable programs not to rely on them,
while path lookup always honours directory search permission [2]. Every socket
check is then repeated with the peer's credentials (section 6.1).

### 5.3 macOS (launchd)

Four `LaunchDaemons` in `/Library/LaunchDaemons/`, users `_ua-hub`,
`_ua-node`, `_ua-agent`, `_ua-mcp` and group `_ua-operator` created with
`dscl` as the current plist explains
(`deploy/launchd/com.example.ua-hub.plist`). `UserName`/`GroupName` apply
only to jobs in the privileged system domain, and are ignored for agents
[3], so these must be daemons, not per-user agents. Sockets live under
`/var/run/ua-hub/` and `/var/run/ua-node/`, created by a root-run setup step
(`ua node init --system`), with the modes above.

Differences from Linux:

- **No cgroups.** A run's processes are tracked by session id (the launcher
  `setsid()`s each child) and process group. A child that calls `setsid()`
  again escapes both; on Linux the cgroup still holds it, on macOS it does
  not. **Assumption:** launchd kills only the job's own process group when a
  daemon exits (`AbandonProcessGroup` false), not escaped sessions; not
  verified here.
- **No `PR_SET_DUMPABLE`.** #228 documents this. With separate uids the
  agent domain still cannot read the node's or hub's memory: cross-user
  `task_for_pid` needs root or a debugging entitlement. **Assumption:** not
  re-verified for current macOS.
- **No kill backstop for the node.** `_ua-node` cannot signal `_ua-agent`
  processes, and macOS has no `CAP_KILL`. If the launcher lies or hangs, the
  node stops serving the run's socket and the hub refuses its credential;
  the processes themselves live until the launcher daemon restarts. Q6.
- **Keychain and harness logins.** A daemon user has no unlocked login
  keychain. Claude Code stores its login in the macOS Keychain and, "when the
  Keychain rejects the write, such as when it's locked in an SSH session",
  in `~/.claude/.credentials.json` mode 0600, and honours `CLAUDE_CONFIG_DIR`
  for that file [4]. Codex has `cli_auth_credentials_store = "file"`, which
  writes `auth.json` under `CODEX_HOME` [5]. The design therefore uses
  **file credential stores under the agent's harness directories** on macOS
  as on Linux, and never a keychain (section 8). Creating and unlocking a
  keychain for `_ua-agent` would need its password stored somewhere the
  daemon can read, which is no better than a 0600 file.

### 5.4 Docker

Two services in `deploy/docker/compose.yaml`: `ua-hub` (uid 10001, volume
`ua_data`, no workspace mount) and `ua-node` (node uid 10002, launcher uid
10003, the workspace volume), sharing a socket volume mounted at
`/run/ua-hub/node`. `SO_PEERCRED` reports host-namespace uids when neither
container remaps users. **Assumption:** the node container runs the node and
its launcher under a small supervisor (two processes); one container per
process is possible but needs the launcher socket volume shared as well.

### 5.5 The single-user desktop

A developer runs `cargo run -- serve` and `cargo run -- node --same-uid`
as themselves. Everything works functionally: the node, the sockets, the
thin clients and the per-run proxy are the same code. What degrades:

- No boundary at all: hub, node, launcher and children share one uid. T1-T3
  are open exactly as today.
- `ua doctor` reports `executor_posture = same_uid` as **WARN** with the
  uids, and `ua serve` logs it at startup. A production config sets
  `require_uid_separation = true`, which makes `ua serve` refuse to route
  work to a node whose peer uid equals its own or the operator's
  (`executor_unavailable`, reason `same_uid`).
- Without root a developer cannot create accounts. A rootless container with
  subordinate uids (Podman) gives real separation without root on most
  distributions; documented as an option, not required.

Tests run in one uid with the expected peer uids configured to the test's
own; a CI job (`executor-split`, GitHub Actions Linux, which has
passwordless `sudo`) creates the accounts and runs the acceptance tests of
section 14, and the existing macOS dispatch job gains a `dscl` variant.

## 6. The hub-node channel

### 6.1 Transport: HTTP over a Unix socket, on the existing router

**Decision:** the hub serves the **same axum router** (`crates/ua-server/src/lib.rs:80-99`)
on additional Unix-socket listeners, next to the TCP listener of
`serve_http` (`lib.rs:143-158`). The node speaks the existing node plane
(`/api/node/register`, `heartbeat`, `claim`, `receipt`, `events`,
`session_credential`, `config`; `node_api.rs:51-84`) over it, unchanged.

Why not a new protocol over the socket:

- **One call path** (design principle 1): every node call is still
  `tool_route` → `Registry::call` (`node_api.rs:111`), with the same
  profile, policy, approval and ledger. A second protocol would be a second
  path to the same tools.
- The claim/lease/attempt/receipt protocol already solves what a local
  executor needs: durable claims (`node_claim_ops`), leases renewed by
  heartbeats, first-receipt-wins, cancel relay, outcome-unknown on a lapsed
  lease, session credentials per claimed item (`docs/nodes.md`).
- Phase 3 runs the identical protocol over a tailnet listener; only the peer
  check differs (section 13).

Each Unix listener attaches a `PeerCred { uid, gid, pid }` to the request,
read with `tokio::net::UnixStream::peer_cred()` (uid, gid and pid on Linux
and macOS [6]). The credentials are those of the peer at `connect(2)` time on
both platforms [2][7], so a process cannot connect and then change uid to
borrow another's. `AuthIdentity` (`auth.rs:49-70`) gains `transport: Tcp |
Uds { listener, peer }`. **Assumption:** axum 0.8.9 (`Cargo.lock`) serves a
`tokio::net::UnixListener` with connect info; to be confirmed in slice S1.

### 6.2 Node credential and enrollment

Today a node authenticates with its owning agent's bearer, and a node "must
belong to the run's agent" (`families/dispatch/tools.rs:591-600`). A local
executor serves every agent's runs, so neither fits.

**Decision:** a new credential kind bound to a node principal
(`PrincipalKind::Node` already exists, `crates/ua-core/src/names.rs:220-225`;
nodes already carry `node_id`, `families/nodes.rs:1063`).

- Value `uan_` + 32 random bytes (base64url), stored only as SHA-256 in a
  new `node_credentials` table (schema part `node_credentials.v1`), with
  `node_id`, `org_id`, `bound_peer` and `serves`.
- `bound_peer` is `{transport: "uds", listener: "node", uid: <ua-node uid>}`
  in Phase 1. The middleware refuses the credential when the request came
  over TCP (`transport`) or from another uid (`peer_uid`), writes
  `hub.node_credential.refused` with the check (throttled like
  `hub.session_credential.refused`), and answers 401. Credential **and**
  peer uid are both required; the uid check is in addition to, not instead
  of, the secret.
- `serves` is the set of agents whose runs the node may claim. For the local
  executor it is `all` in the default organization, which replaces the
  owner-must-match rule for nodes with `role = "executor"`; a remote node
  keeps the rule.
- Enrollment: `ua node enroll --local` on the hub host, run by an operator
  over the operator socket (section 7). The hub mints the value and returns
  it once; the CLI writes it to `/etc/ua-rust/node.credential` (root:ua-node
  0640) when run with privilege, or prints it for `LoadCredential=`.
  Rotation is re-enrollment (the old value is revoked in the same
  transaction); revocation is `coordination_manage`
  `node_credential_revoke` or retiring the node. Ledgered on `agent.node`.

The node also checks the hub: before connecting it verifies that
`/run/ua-hub/node/` is owned by the configured hub uid and not writable by
others, and after connecting that the listener's uid (getpeereid on the
client side reports the listener's credentials at `listen(2)` time [7]) is
the hub's. A fake socket planted by another account is refused.

### 6.3 Routing local dispatch through the node

- `executor = "node" | "in-process"` in `config.toml`. `in-process` is
  today's behaviour, kept until parity (section 12). With `node`,
  `dispatch_task` without `node` routes to the hub's executor node, exactly
  as `dispatch_task` with `node` does today (`tools.rs:649-705`).
- New item backend `harness:<name>`. The item carries the resolved launch
  spec: argv template, the `env_allowlist` **names**, fixed `env` values,
  `env_denylist`, `path_prepend`, `stdin`, `timeout_s`, `output_cap_bytes`,
  the workdir, and the bound program path. The approval payload is unchanged
  in shape (`docs/dispatch.md`, "The approval covers what runs") plus the
  node fields it already binds for routed runs.
- `program` is resolved on the node, not on the hub's `PATH`
  (`executor.rs:529-562`): the node reports the absolute paths of its
  harness programs in its registration facts (`harnesses`, already a fact,
  `nodes.rs:277`), the approval binds that path, and the node refuses to
  launch when its own resolution at launch differs (item `failed`,
  `failure_class = config`, reason `program_changed`).
- `env_allowlist` values come from the launcher's environment
  (`/etc/ua-rust/agent.env`), no longer from the hub's. This is a
  behaviour change: provider keys move from the hub's environment to the
  agent domain, where the children see them anyway.
- The node mints the run's credential with the existing
  `POST /api/node/session_credential` (`node_api.rs:187`), extended from
  `acp:*` items (`not_acp`, `node_queue/credentials.rs:438`) to `harness:*`
  items. The run therefore gets a **node-kind** session credential, bound to
  node, item and attempt, sliding with node heartbeats, not the
  dispatch-kind one bound to the hub's supervisor pid
  (`credentials.rs:893-899`), which a hub on another uid could not judge
  anyway.

### 6.4 Run logs and outcomes

The launcher spawns the child with pipes and sends the read ends of stdout
and stderr to the node over its socket (`SCM_RIGHTS` [2]). The node writes
the log to `/var/lib/ua-node/runs/<run_id>.log` (0600 ua-node), so a child
cannot rewrite its own log after the fact. The receipt carries the log's
SHA-256, size and path on the node, the last 8 KiB of stderr (and of stdout
for `quota_json_errors` harnesses), the exit status and the signal. The hub
classifies quota failures from those tails with today's code
(`executor.rs:899-1100`); the model's text is still never matched.

`dispatch_report_self` keeps its #232 semantics for in-process runs only. A
node-routed run's outcome comes from the receipt, as today
(`tools.rs:1005`).

### 6.5 Protecting the node's credential from its own children

The node holds the node credential and every live run credential. Its
children are hostile (section 3). Options:

| Option | How | Verdict |
|---|---|---|
| A. One uid for node and children, credential in memory, node non-dumpable | The node reads its credential at start; `PR_SET_DUMPABLE=0` blocks `/proc/<node>/mem` and `environ` | **Fails.** The credential at rest (`/etc/ua-rust/node.credential`, or systemd's `$CREDENTIALS_DIRECTORY`) is readable by the node's uid, hence by every child. The hub's peer-uid check cannot tell node from child. |
| B. Separate `ua-node` and `ua-agent`; the node holds `CAP_SETUID`/`CAP_SETGID` and drops to ua-agent in each child's pre-exec | Standard privilege drop | **Rejected.** `CAP_SETUID` permits "arbitrary manipulations of process UIDs" [8]: a compromised node becomes ua-hub or uid 0. The node parses child traffic (the per-run proxy), so it is the wrong place for that power. A non-root to non-root uid change also keeps capabilities, and ambient ones survive `execve` [8], so every child would need them cleared by hand. |
| C. Separate uids; a minimal root-run spawner does the uid switch | OpenSSH-style privilege separation | **Possible**, and needed for per-run uids later (section 13). Adds a root daemon to Phase 1 that does not otherwise need one. |
| D. Separate uids; an **unprivileged launcher** running as ua-agent spawns children; the node never sends it a credential | The launcher is a long-running `ua node launcher` (its own unit); node and launcher talk over `/run/ua-node/launch/` | **Recommended.** |
| E. Per-run sub-users from a pool | Strongest, also isolates runs from each other | Phase 2 or later: needs C, worktree ownership hand-over, and per-uid harness logins. |

**Why D is enough.** The node keeps every credential: the node credential
(readable only by ua-node), and each run's `uas_` value, which it never
sends to the launcher or puts in a child's environment (section 7.1: the
per-run proxy attaches it). The launcher learns launch specs (argv, prompt,
workdir, provider keys from its own environment): things every child of the
same uid can already read from `/proc` or the workspace. So a child that
compromises or impersonates the launcher gains nothing a child does not
already have, except the ability to misreport a run's exit, which a child
already controls through its own exit code. No process in the agent domain
ever holds a value the hub accepts.

Launcher authentication follows from that: the node accepts a launcher
connection when the peer uid is ua-agent (or ua-mcp for the MCP role), and
holds at most one launcher per role. On Linux it also checks that the peer's
cgroup is the launcher unit's and that the unit's `cgroup.procs` holds only
that pid at connect time; since `KillMode=control-group` empties the cgroup
before a restart, a child cannot be the one connecting. On macOS that check
does not exist, so a child that outlived a launcher crash could pose as the
launcher; by the argument above that exposes no credential.

Requirements on the launcher's spawn (and acceptance A4b): the child runs
with `PR_SET_NO_NEW_PRIVS`, in its own session and process group, in its run
cgroup (Linux), with `umask 0077`, a cleared environment (today's
`child_env` rules, `executor.rs:154-195`) plus the binding, stdin from a
pipe or `/dev/null`, and no inherited descriptor but 0-2. `/proc/self/status`
of a child shows `CapPrm`, `CapEff`, `CapAmb` all zero and `NoNewPrivs: 1`.

## 7. Thin clients: the child, `ua mcp` and `ua call`

### 7.1 What a child sees

**Decision:** a **per-run socket** served by the node, rather than a
per-run credential on a shared socket.

- The node creates `/run/ua-node/r/<random>/hub.sock` before the launch and
  removes it with the run's outcome. `r/` is mode 0711, so the random
  component works as an unlisted path; the run's own directory is 0710
  `ua-node:ua-agent`.
- The node is an HTTP proxy for that socket: it forwards `/mcp`,
  `/api/tools`, `/api/tools/{name}` and `/api/whoami` (the session-credential
  paths, `auth.rs:288-290`) to the hub's node socket with the run's `uas_`
  credential attached, and answers 403 for any other path itself. The hub
  checks the credential and the path exactly as today; the proxy is defence
  in depth, not the gate.
- The child gets `UA_HUB_SOCKET=<path>` and the existing `UA_DISPATCH_*` and
  `UA_AGENT_LABEL` binding. It does **not** get `UA_AGENT_BEARER_TOKEN`.
  Harness MCP configuration (the bundle's `mcp_servers` and the dispatch
  docs) uses a stdio entry `{"command": "ua", "args": ["mcp"]}`; `ua mcp`
  with `UA_HUB_SOCKET` set connects there. Every harness that speaks stdio
  MCP works without knowing about sockets.
- The node also checks the peer of each connection to a run socket: its uid
  must be ua-agent and, from `/proc/<pid>/stat` (Linux) or `proc_pidinfo`
  (macOS), its session id must be the run's. A process of another run
  cannot join that session. This is defence in depth: same-uid runs can
  still trace each other where Yama allows it (non-goal, section 2).

Why per-run socket and not a bearer in the environment: the capability is a
path that works only on this host, only while the run is live, and only from
the run's session; it cannot be exfiltrated in a log, a prompt-injection
reply or a commit. A harness that cannot use stdio MCP may opt in to
`hub_access = "bearer"` on its harness table, which puts the node-kind
`uas_` value in `UA_AGENT_BEARER_TOKEN` as #230 does today; the approval
shows it and doctor lists such harnesses.

### 7.2 `ua mcp` and `ua call`

Both become **thin clients**: no `Hub::open`, no `ua_store`, no registry.

| Client | Connects to | Identity |
|---|---|---|
| `ua mcp` in a dispatched child | `$UA_HUB_SOCKET` (per-run proxy) | the run credential, attached by the node |
| `ua mcp` in an interactive session (an IDE, a terminal agent) | `/run/ua-hub/client/hub.sock`, else `bind` over TCP | a bearer from `UA_AGENT_BEARER_TOKEN` or `--token-file`; never a flag |
| `ua call` by a person | `/run/ua-hub/operator/op.sock` | operator uid mapping (section 8) |
| `ua call` with a bearer | client socket or TCP | the bearer's identity |

- Transport: stdio JSON-RPC on one side, MCP Streamable HTTP (`/mcp`) over
  the socket on the other; `ua call` posts to `/api/tools/{name}`.
  **Assumption:** rmcp 3.11's Streamable HTTP client accepts a custom HTTP
  client over a Unix stream; otherwise the bridge forwards JSON-RPC frames
  itself.
- `--label` stops being an identity. It is accepted only when it equals the
  credential's label (else `label_mismatch`), and is deprecated.
- **Existing stdio configs.** An entry `ua mcp --label builder-1` (the
  snippet `ua init` prints, `crates/ua-cli/src/ops/init.rs:199`) keeps
  working only if the client also has a credential for `builder-1`; without
  one it fails with a message naming the fix (`ua token issue builder-1`,
  store it, set `UA_AGENT_BEARER_TOKEN`). `ua init` prints the new form.
  With `executor = "in-process"` and the CLI running as the `UA_HOME` owner,
  the old in-process `ua mcp` stays available behind
  `ua mcp --in-process` until the legacy path is removed, and doctor warns
  while any client uses it (`transport = stdio` calls in the ledger).
- **Open question Q5:** whether an account in `ua-client` with no bearer may
  be mapped to an agent label by uid (`local_uid_labels`), as a convenience
  for desktops. It would be a new credential type, decided in one place
  (`ua-org` `authz`) if adopted.

## 8. Approvals after the change

`ActorKind::Human` is granted in exactly three places:

1. A Control Center session (`auth.rs:464-486`): login link or passkey.
   Unchanged, and the strongest path, since a passkey needs user presence.
2. A bearer of a human identity over HTTP (`auth.rs:222-223`). Unchanged.
   The hub's static tokens are now in a file only ua-hub can read.
3. **The operator socket.** A request on `/run/ua-hub/operator/op.sock`
   whose peer uid is mapped to a human label in `operator_uids`
   (`{ operator = 1000 }`, hub config) acts as that human, after the label is
   typed back on the client's terminal (the old `confirm_on_tty`, now an
   intent check, not the gate). An unmapped uid gets 403 and
   `hub.operator_socket.refused`. A mapped uid naming another label gets
   `label_mismatch`. Once #233 lands, the mapping targets the person's user
   id rather than a label.

Removed: the in-process human path of `local_caller_with`
(`main.rs:219-231`). `ua call --label <human>` without the operator socket
is refused with a message that names the socket. `ua token issue` for a
human and `ua login-link` go over the operator socket too. The approval
refusal text at `approvals.rs:1001` changes to name the three paths. Every
`approval.resolved` event records how humanity was proven:
`human_proof = ui_session | human_bearer | operator_socket`, plus the peer
uid for the last.

What the uid check cannot do: an interactive agent session that a person
runs under their **own** account (a terminal agent in their shell) has their
uid and can reach the operator socket. The design does not pretend
otherwise. Q3 asks whether CLI approvals should be off by default
(`cli_approvals = false`, approvals only from the Control Center), which
makes the passkey the only human proof.

**Acceptance A1** (`crates/ua-server/tests/executor_approvals.rs` for the
logic, the `executor-split` CI job for the real accounts): park an approval;
from a ua-agent process under `script -qc` (a pseudo-terminal), run
`ua call approval_resolve` with `--label operator` and `y`/`operator` fed to
the prompt; assert the operator socket connect fails with `EACCES`, the
client-socket call answers `not_human` (no human bearer), a direct
`127.0.0.1:8765` call without a credential answers 401, the approval is
still `pending`, and the refusal is ledgered. The same test from the mapped
operator uid approves.

## 9. Secrets after the split

| Secret | Lives in | Readable by |
|---|---|---|
| Managed-secret key (`UA_MANAGED_SECRET_KEY`, `config.rs:459`) | `/etc/ua-rust/env` | ua-hub only |
| Static tokens (`agent_tokens`, `config.rs:80`), UI cookie key (`ui_keys` table) | hub env, `ua.db` | ua-hub only |
| Node credential (`uan_`) | `/etc/ua-rust/node.credential` | ua-node only |
| Run credentials (`uas_`) | node memory | ua-node only (socket mode) |
| Provider keys for harnesses (`env_allowlist` values) | `/etc/ua-rust/agent.env` | agent domain |
| Harness logins (refresh tokens) | `/var/lib/ua-agent/harness/<name>/` | agent domain |
| Downstream MCP secrets (consumer `mcp:<server>`) | `ua.db`, decrypted per call | ua-hub; ua-mcp for the call |

**Stdio downstream MCP servers: decision.** They move to the node under the
`ua-mcp` launcher. On each `mcp_gateway` call the hub still runs steps 1-7
of the gateway (`gateway.rs:1-45`: resolve, classify, policy, slot,
decrypt, approval bound to secret fingerprints), then sends the spawn spec
with the decrypted values to the node in the call's request body over the
node socket. The node passes them to the MCP launcher, which starts the
server with them in its environment and relays stdio; the node holds them
only for the call. The hub keeps redaction and result capping (step 9), so
it scrubs what comes back. Secrets never reach the ua-agent domain, and a
hostile server runs as `ua-mcp`, which can read no hub file.

Until slice S9 lands, `executor = "node"` refuses stdio servers that inject
secrets (`stdio_mcp_needs_node_launcher`) unless the operator sets
`allow_hub_stdio_mcp = true`, which doctor reports as **WARN**. Open
question Q4 asks whether to ship S9 in Phase 1 or keep that refusal.

Streamable-HTTP servers stay in the hub with their secrets as today.

## 10. Harness credentials and logins

Subscription CLIs keep refresh tokens in their own directories: Claude Code
in `~/.claude/.credentials.json` (Linux; on macOS the Keychain or, failing
that, the same file), relocatable with `CLAUDE_CONFIG_DIR` [4]; Codex in
`$CODEX_HOME/auth.json` with the file store [5]. Today `HOME` is the
operator's real home (`docs/dispatch.md`, "The child's boundary"); under
the shipped systemd unit it is the hub user's home, which is `UA_HOME`
itself (`/var/lib/ua-rust`), so a harness login there already sits beside
the database.

- **Layout.** Each harness gets its own `HOME` under
  `/var/lib/ua-agent/harness/<harness>/` (0700 ua-agent), set by the
  launcher, with `CLAUDE_CONFIG_DIR`, `CODEX_HOME` or the harness's own
  variable pointing inside it when the harness table says so
  (`home = "per_harness"`, the default in node mode). This separates
  configuration and avoids one harness's settings leaking into another's.
  It is not isolation: one uid can read all of them (non-goal).
- **Login.** `ua node harness-login <harness>` runs the harness's own login
  command (`claude auth login`, `codex login`) through the launcher with
  that `HOME`, attached to the operator's terminal over the operator socket
  (a pseudo-terminal relayed by the node). Device-code and browser flows
  print a URL the operator opens. Long-lived tokens (`claude setup-token`
  printing a value for `CLAUDE_CODE_OAUTH_TOKEN` [4]) go in
  `/etc/ua-rust/agent.env` instead.
- **Migration from the operator's home: re-login, do not copy.** OAuth
  refresh tokens rotate on use; a copied credential shared by the
  operator's own sessions and the agent domain logs one of them out on the
  next refresh. A copy also leaves a live operator credential in the agent
  domain. `ua node harness-login` therefore starts a fresh login; doctor
  lists harnesses with no login (`harness_login_missing`).
- **macOS:** file stores only (section 5.3). Codex needs
  `cli_auth_credentials_store = "file"` in the per-harness `CODEX_HOME`
  config, which `ua node init` writes.

## 11. Failure modes and recovery

### 11.1 Hub restart with live node runs

#232 documents that the in-process executor never adopts a run across a
restart. Node runs are different by construction: the child belongs to the
launcher, the item to the queue.

- A **graceful** hub stop no longer kills node runs. The node keeps the
  children running, retries heartbeats with backoff, and the per-run proxies
  answer 503 (`hub_unavailable`) until the hub is back. The item lease
  (`timeout_s + 300`) and the credential's idle window (600 s,
  `docs/auth.md`, "Session credentials") keep running on the hub's clock.
- When the hub returns within the lease, the node's next heartbeat names the
  running item, renews the lease and slides the credential: the run is
  adopted through the queue, with no new mechanism.
- When the hub is gone longer than the item's lease, the node **fails
  closed on its own**: a watchdog stops a run whose lease it could not renew
  before `lease_expires_at` (it learned the deadline at claim time), and
  reports `killed`, reason `lease_unrenewed`. The hub has meanwhile failed
  the item `lease_expired_outcome_unknown`; the late receipt is refused
  (`outcome_unknown`) and an operator settles it with `node_item_reconcile`,
  exactly as for a remote node today.
- Open question Q2: whether node runs should survive a hub restart at all,
  or be stopped after a short `node_hub_loss_grace_s` regardless of the
  lease.

### 11.2 Node crash or restart

On Linux the launcher, not the node, is the children's parent, so a node
crash leaves runs alive but unreachable (no proxy, no heartbeats). The node
keeps a journal of claimed items (`/var/lib/ua-node/journal`, item, attempt,
run socket, launcher pid and run cgroup). On restart it re-registers,
re-opens run sockets for items still claimed and alive in the launcher
(`launcher.list`), and resumes heartbeats; items no longer alive get a
`killed` or exit receipt. If the node was down past a lease, 11.1's
watchdog rule applies when it comes back. A launcher crash kills its whole
cgroup (Linux); the node reports every affected item `killed`, reason
`launcher_restart`.

### 11.3 Stopping a run

Cancel and timeout: the node asks the launcher to stop the run's group
(SIGTERM, SIGKILL after 2 s, today's `TERM_GRACE`), then on Linux confirms
the run cgroup is empty. If the launcher does not answer, the node's
backstop is `CAP_KILL` over the pids in the run cgroup (Linux, Q6). A run is
reported stopped only when its cgroup (Linux) or session (macOS) is empty,
the same standard as today's orphan proof (`executor.rs:417-478`).

### 11.4 Socket permission drift

`ua serve` checks each socket directory before listening: owned by root or
ua-hub, the expected group, no write bit for others, and refuses to start
that listener otherwise (`socket_dir_unsafe`), logging the path and mode.
The node does the same for its directories and checks the hub socket's
owner before connecting (section 6.2). Doctor repeats the checks.

### 11.5 Upgrades, versions and rollback

- The node sends `node_protocol` (an integer) in `register`; the hub lists
  what it accepts in `hub_features` (`nodes.rs:1102`). The hub accepts the
  current and the previous protocol. **Upgrade the hub first, then the
  node.** A node that needs a feature the hub lacks refuses to claim
  (`hub_too_old`) and keeps heartbeating, so doctor shows it.
- An item claimed before an upgrade finishes under the node that claimed it;
  its receipt format is unchanged within a protocol version.
- Rollback while the legacy executor exists: set
  `executor = "in-process"` and restart the hub; queued `harness:*` items
  are cancelled with `executor_changed`, live ones finish on the node.
  After the legacy executor is removed, rollback is the previous binary. New
  schema parts (`node_credentials.v1`) make an older binary refuse the
  database (`docs/operations.md`), so a rollback across them restores the
  pre-upgrade backup or opens with `--allow-newer-schema` for recovery.

## 12. Observability

New `ua doctor` checks (in #228's `ops/posture.rs`):

| Check | Pass | Warn | Fail |
|---|---|---|---|
| `uid_separation` | hub, node, launcher and operator uids pairwise distinct, none 0 | `same_uid` desktop mode | `require_uid_separation` set and uids equal; any `ua` service as root |
| `socket_dirs` | owners, groups and modes as in section 5.2 | | any directory writable by others or owned by another account |
| `node_connected` | the executor node is live, protocol current, launcher(s) connected | protocol N-1 | `executor = "node"` and no live node |
| `executor_posture` | `separate_uid` | `same_uid`, `workspace_shared`, `allow_hub_stdio_mcp`, any `hub_access = "bearer"` harness | `in_process` with `require_uid_separation` |
| `agent_isolation` | the latest `ua node selftest` (section 14, A2) passed after the last restart | selftest older than the binaries | any probe succeeded |
| `harness_login_missing` | | a harness with no login under its `HOME` | |

Ledger events: `agent.node.launcher_connected` / `launcher_lost`,
`agent.node.selftest` (each probe and result), `hub.node_credential.minted`,
`.revoked`, `.refused` (check `peer_uid`, `transport`),
`hub.operator_socket.refused`, the `human_proof` field on approval
resolutions, and on every run's `launched` transition the executor
(`node` or `in_process`), the node, the launcher's peer uid and the run
socket's public id (never the path's random part).

## 13. Phase 2 and Phase 3 interfaces this must not preclude

- **`ua-exec` seam.** The launcher's spawn request has a `backend` field
  (`plain` in Phase 1) and a `policy` object (empty). Phase 2 backends
  (Linux namespaces, Landlock, seccomp; macOS Seatbelt) apply in the
  launcher's pre-exec, where today's `NO_NEW_PRIVS`, session and cgroup steps
  already run. Landlock, seccomp and Seatbelt need no privilege, so they fit
  an unprivileged launcher. Per-run uids (option E) would need option C's
  spawner; the request shape does not change.
- **CONNECT egress proxy over a Unix socket.** The per-run directory
  (`/run/ua-node/r/<random>/`) is where `egress.sock` goes beside
  `hub.sock`; `UA_EGRESS_SOCKET` is reserved now. Inside a Phase 2 network
  namespace the launcher bridges a loopback port to that socket for
  harnesses that only speak `HTTPS_PROXY`.
- **Tailnet identity.** The node protocol is unchanged; only the peer check
  differs. `bound_peer` becomes `{transport: "tailnet", node_key, user,
  tags}` resolved by the Tailscale LocalAPI WhoIs call on a tailnet
  listener, with the same refusal codes. `PeerIdentity` is an enum (`Uds`,
  `Tailnet`) from the first slice so that nothing assumes a uid.
- **Remote executor nodes** reuse the `role = "executor"` and `serves` model
  of section 6.2 instead of the owner-must-match rule.

## 14. Migration plan

Slices, in order. "Red" means the slice changes authority, approvals,
credentials, the ledger or a public endpoint, and needs the maintainer's
exact-head go (design principle 13).

**Before S1:** land #228 (S1 and S10 extend its `posture.rs`, deploy
templates and `default_workspace`), then #231 (S8 reuses `beneath.rs`, and
#231 already routes the cycles git through `run_program`), and #232 (its
grant scoping is the pattern for `harness:*` credentials). #233 (verified
humans) should land before S2 so the operator mapping targets user ids.

| Slice | Scope | Files | Acceptance | Red |
|---|---|---|---|---|
| S0 | This document | `docs/executor.md` | Review | no |
| S1 | Unix-socket listeners (node, operator, client) on the existing router; `PeerCred` and `transport` on `AuthIdentity`; socket directory checks; doctor `socket_dirs` | `ua-server/src/lib.rs`, `auth.rs`, `ua-core/src/config.rs`, `ua-cli/src/ops/posture.rs` | `ua-server/tests/uds.rs`: peer uid recorded on UDS, absent on TCP; listener refused on a 0777 directory; existing auth tests pass over both transports | yes (new ingress) |
| S2 | Operator socket humanity; `operator_uids`; `ua call`, `ua token issue`, `ua login-link` as thin clients; in-process human path removed; `human_proof` on approvals | `ua-cli/src/main.rs`, `ua-server/src/auth.rs`, `ua-tools/src/approvals.rs` | A1 (logic in-repo, accounts in CI); `ua call` with an unreadable `UA_HOME` works | yes |
| S3 | `ua mcp` thin client (stdio to `/mcp` over UDS or TCP), identity from credential, `--label` must match; `ua init` snippets | `ua-server/src/mcp.rs`, `ua-cli/src/main.rs`, `ops/init.rs` | A3; old snippet without a credential fails with the fix named | yes |
| S4 | `uan_` node credential, `node_credentials.v1`, `bound_peer`, `role = "executor"`, `serves`; `ua node enroll` | `ua-tools/src/families/nodes.rs`, `node_queue/credentials.rs`, `ua-store`, `auth.rs` | Wrong uid, TCP, revoked, retired: 401 with the check; `serves` replaces owner match for executor nodes only; classification test updated | yes |
| S5 | `ua node`: Rust node client (register, heartbeat, claim ops, receipts, events, session credentials, config), journal, lease watchdog; passes device acceptance | new `ua-node` crate (design principle 8), `ua-cli` | The `acceptance` backend run (`docs/nodes.md`, "Device acceptance") passes against an in-process hub; watchdog test with a stopped hub | no |
| S6 | `ua node launcher` (`plain` backend): spawn protocol, fd passing of output, sessions, cgroups on Linux, stop and backstop | `ua-node` | A4b (capabilities zero, `NoNewPrivs`), stop confirms an empty cgroup, a launcher restart is reported `launcher_restart` | no |
| S7 | `harness:<name>` items; `executor = "node"` routing in `dispatch_task`; program bound from node facts; per-run socket proxy; node-kind credentials for harness items; child env and MCP entry | `dispatch/tools.rs`, `dispatch/executor.rs`, `node_queue/*`, `ua-node` | Today's `dispatch_*` tests pass under both executors (parameterised); A4 env check; R6 refusals | yes |
| S8a | Executing workspace tools through an `ExecutorOps` trait (in-process and node impls): `run_cmd`, `git_*`, `python_lint_and_format`, `project_build`, cycles git, worktree cleanup and process scan | `workspace/*`, `cycles.rs`, `governance/worktrees.rs`, `procscan.rs` | A5; workspace tests run under both impls | yes (approval-gated tools) |
| S8b | File tools and workspace reads through `ExecutorOps`; workspace back to 0700 ua-agent; hub drops the read-only path | `workspace/fs.rs`, `code/media.rs`, `skill_registry.rs`, `audit/mod.rs`, `capability.rs` | A5's open-file check; #231's symlink tests under the node impl | no |
| S9 | `ua-mcp` launcher role; per-call secret delivery for stdio downstream servers | `mcp/gateway.rs`, `ua-node` | Secret fingerprint binding unchanged; the server runs as ua-mcp; ua-agent cannot read its environment | yes (secrets) |
| S10 | Deploy: systemd units, `sysusers.d`, `tmpfiles.d`, launchd plists, compose; `ua node init`, `ua node harness-login`, `ua node selftest`; doctor `uid_separation`, `agent_isolation`, `harness_login_missing`; `executor-split` CI job | `deploy/*`, `ua-cli/src/ops/*`, `.github/workflows/ci.yml` | A2 and A1 on real accounts on Linux and macOS runners | no (maintainer reads: posture) |
| S11 | Parity soak: default `executor = "node"` when a node is enrolled; in-process stays behind the flag | config default, docs | Both executors green in CI for one release | yes (default change) |
| S12 | Remove the in-process executor: `LIVE`, `SUPERVISORS`, hub-side orphan proof for local runs, dispatch-kind credentials for new runs, `ua mcp --in-process` | `dispatch/executor.rs`, `reaper.rs`, `credential.rs`, `main.rs` | The ratchet: no `Command::new` in `ua-tools` outside the allowlisted hub-side sites of section 4 (a test like `ingress_guard.rs`) | yes |

The ratchet in S12 (no process spawn in `ua-tools` outside an allowlist:
`skill_sources` fetch only) is added in S8a with the current count, per
design principle 12, and brought to its final value in S12.

Acceptance tests referenced above:

- **A1** approvals, section 8.
- **A2** `ua node selftest`: run as ua-agent through the launcher; probes
  `open(ua.db, O_RDONLY)`, `open(config.toml)`, `open(/etc/ua-rust/env)`,
  `opendir($UA_HOME/runs)`, a backup file, `run-cache`, the node credential,
  `kill(hub_pid, 0)`, `kill(node_pid, 0)`, `/proc/<hub>/environ`,
  `connect(op.sock)`, `connect(node.sock)`; every probe must fail with the
  listed errno. Ledgered as `agent.node.selftest`.
- **A3** thin clients, section 2 R3.
- **A4** credentials stay out: section 2 R4. **A4b** child capabilities:
  section 6.5.
- **A5** no hub execution in the workspace: section 2 R5.
- **A6** fail closed: wrong socket mode, missing node, wrong peer uid, old
  protocol each refuse routing with a named reason and no fallback.

## 15. Alternatives considered

- **Keep the in-hub executor and add a sandbox around children.** A
  sandbox must then deny every hub path perfectly, and any gap, escape or
  unconfined helper is a full hub compromise, because the children still
  share the hub's uid, its `HOME` and its sockets. Harness CLIs need broad
  file access (their `HOME`, toolchains), which makes a tight profile hard.
  The uid boundary is the kernel's oldest and most portable one; sandboxes
  go on top of it in Phase 2.
- **Per-run uids.** The strongest isolation, between runs too. It needs a
  root spawner and a uid pool, ownership hand-over of worktrees between
  runs (or ACLs), and a harness login per uid, which turns one subscription
  login into many or puts one credential where every run uid can read it.
  Deferred; the launcher request shape allows it.
- **Containers per run.** Heavy: an engine on every host, a VM on macOS,
  harness logins and the workspace mounted into each container, start-up
  cost per run. A plausible Phase 2 backend behind `ua-exec`, not a Phase 1
  boundary.
- **Single uid for node and children** (the literal reading of the
  decision). Closes T1-T3, because the hub is on another uid, but leaves the
  node credential and every run credential readable by children (option A,
  section 6.5). Kept as the `same_uid`-style fallback only if Q1 is answered
  that way.
- **Node with `CAP_SETUID`.** Rejected in section 6.5 (option B).
- **A new protocol for the local channel.** Rejected in section 6.1: it
  would be a second path to the same tools.
- **A per-run credential on a shared socket.** Workable, but the child then
  holds a bearer it can exfiltrate; the per-run socket keeps the value in
  the node (section 7.1).

## 16. Open questions for the owner

- **Q1. A third account.** Accept `ua-node` (node) separate from `ua-agent`
  (launcher and children), as recommended, or ship Phase 1 with node and
  children on one `ua-agent` uid and accept that children can read the node
  and run credentials until Phase 2?
- **Q2. Node runs across a hub restart.** Let them continue and be adopted
  through the queue while their lease holds (recommended), or stop every
  node run after a short grace when the hub is unreachable?
- **Q3. CLI approvals.** Keep the operator-socket human path, or make
  approvals Control-Center-only by default (`cli_approvals = false`),
  given that an interactive agent running as the operator's own account can
  reach the operator socket?
- **Q4. Stdio downstream MCP servers.** Ship the `ua-mcp` launcher (S9) in
  Phase 1, or refuse secret-injecting stdio servers under the node executor
  until Phase 2?
- **Q5. Desktop identity.** Allow mapping an OS account to an agent label
  (`local_uid_labels`) for `ua mcp` without a bearer, or always require a
  token?
- **Q6. Kill backstop.** Give `ua-node` `CAP_KILL` on Linux so it can stop a
  run whose launcher stopped answering, accept no backstop (macOS has none
  either way), or add a root spawner (option C) that also owns stopping?

## References

1. `kill(2)`, Linux man-pages: permission to send a signal, `CAP_KILL`.
   https://man7.org/linux/man-pages/man2/kill.2.html
2. `unix(7)`, Linux man-pages: `SO_PEERCRED` (credentials at `connect`,
   `listen` or `socketpair` time), socket-file and directory permissions and
   their portability, `SCM_RIGHTS`.
   https://man7.org/linux/man-pages/man7/unix.7.html
3. `launchd.plist(5)`: `UserName` and `GroupName` apply only to the
   privileged system domain; `UserName` is ignored for agents.
   https://keith.github.io/xcode-man-pages/launchd.plist.5.html
4. Claude Code, Authentication: credential storage on macOS (Keychain, file
   fallback) and Linux, `CLAUDE_CONFIG_DIR`, `claude setup-token`.
   https://code.claude.com/docs/en/iam
5. Codex, Authentication: `cli_auth_credentials_store` (`file`, `keyring`,
   `auto`), `auth.json` under `CODEX_HOME`.
   https://developers.openai.com/codex/auth
6. tokio `UCred`: `uid`, `gid`, `pid` and the platforms that report a pid.
   https://docs.rs/tokio/latest/tokio/net/unix/struct.UCred.html
7. `getpeereid(3)`: effective uid and gid of the peer as of `connect(2)` /
   `listen(2)`.
   https://keith.github.io/xcode-man-pages/getpeereid.3.html
8. `capabilities(7)`, Linux man-pages: `CAP_SETUID`, effect of uid changes
   on capability sets, ambient capabilities across `execve`.
   https://man7.org/linux/man-pages/man7/capabilities.7.html
9. `systemd.exec(5)`: `RuntimeDirectory=`, `StateDirectory=`,
   `SupplementaryGroups=`, `ProtectHome=`.
   https://man7.org/linux/man-pages/man5/systemd.exec.5.html
10. `proc_pid_environ(5)`: access governed by a `PTRACE_MODE_READ_FSCREDS`
    check. https://man7.org/linux/man-pages/man5/proc_pid_environ.5.html

Not verified against documentation here, and marked in the text: axum's
Unix-listener connect info at 0.8.9, rmcp's custom-client support, launchd's
process-group kill on exit, cross-user `task_for_pid` on current macOS, and
the Tailscale LocalAPI WhoIs details (Phase 3 only). The TypeScript
`sdk/typescript/examples/node-worker.mjs` is an MCP task-claim worker, not a
client of `/api/node/*`; this repository has no node-plane client today, and
the tests in `crates/ua-server/tests/nodes.rs` and `node_session.rs` drive
the routes directly. **Assumption:** the only production node client is the
original Python one.
