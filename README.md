# ua-rust

An agent-operations hub in Rust. One process gives every coding agent you run
(Claude Code, Codex, Cursor, OpenCode, Copilot and others) the same governed
tool surface: shared tasks, plans, delegation, messaging, memory and a
knowledge vault, behind one identity, policy and approval gate, with a
tamper-evident event ledger.

ua-rust is the next version of the Python unified-agent hub, not a copy of it.
Parity is measured at three levels, set out in [docs/parity.md](docs/parity.md):

- **Contract**: the tool names, argument shapes and HTTP routes a client
  depends on are kept, so an existing MCP client can point at this process
  unchanged for the families that are in. A change is deliberate and listed
  under that family's "Differences from the Python hub".
- **Capability**: what a person or an agent can get done is the measure. It is
  reached or exceeded.
- **Implementation**: how the Python hub does it is not preserved. Duplicated
  paths are merged, not ported.

That program is a separate codebase. Building and running this repository does
not require it. The storage schema and some of the user interface are new.

> **Status: alpha.** The core tool families are ported. List available tools with `ua tools --names`.
> It is not yet run in production. See [What is in](#what-is-in) and [Not yet ported](#not-yet-ported).

## How it fits together

```
 MCP (stdio, Streamable HTTP /mcp)   HTTP/JSON /api   Web UI /ui   CLI
                 \                        |              |          /
                  +---- one call wrapper: authenticate -> profile ->
                        policy -> approval gate -> tool -> ledger ----+
                                          |
                    SQLite (WAL): tasks, plans, delegations, messages,
                    approvals, sessions, memory (FTS5 + vectors),
                    hash-chained event log
```

Every interface reaches the same registered tools through the same wrapper, so
a rule is written once and holds for every client.

| Crate | Holds |
|---|---|
| `ua-core` | Config, identity, session profiles, errors, sandbox resolvers |
| `ua-ingress` | The boundary to other systems: the address classifier and the guarded outbound HTTP client with named destination policies ([docs/ingress.md](docs/ingress.md)) |
| `ua-store` | SQLite storage: the writer and reader connections, named schema parts, the event ledger, and backup, restore and database checks |
| `ua-memory` | Memory notes: schema, note model, save, hybrid search, ranking, embeddings, lifecycle |
| `ua-deliverables` | Deliverables: what a task produces, and its immutable, ordered revisions ([docs/deliverables.md](docs/deliverables.md)) |
| `ua-cost` | Cost ledger: integer micro-USD spend records, cost classes and rollups ([docs/cost-ledger.md](docs/cost-ledger.md)) |
| `ua-org` | Organization registry: offices, roles and seats ([docs/organization.md](docs/organization.md)) |
| `ua-tools` | Tool registry, the call wrapper and the tool families |
| `ua-server` | axum HTTP API, MCP adapter, auth, server-rendered UI |
| `ua-import` | `ua import python-hub`: copies a Python hub database, ledger chain intact |
| `ua-cli` | The `ua` binary |
| `ua-verify` | Standalone offline verifier for evidence bundles, built only from the open spec ([spec/evidence/SPEC.md](spec/evidence/SPEC.md)); how to download and use it: [docs/verify-evidence.md](docs/verify-evidence.md) |

The TypeScript SDK (protocol and client packages) is in `sdk/typescript`, and
the Slack routes and Socket Mode are described in [docs/slack.md](docs/slack.md).

Library choices and the reasons for them are in [docs/stack.md](docs/stack.md).

## Quick start

Install the latest release, set up a hub home, and start the hub. The process
listens on `127.0.0.1:8765`. Auth is on by default. `GET /healthz` does not
need a token.

The install line needs `curl`. Minimal container images often do not have
it; install it first (on Debian and Ubuntu, `apt-get install -y curl
ca-certificates`). Without `curl` the piped command prints `curl: command
not found` and still exits with status 0, so a script cannot tell that
nothing was installed.

```sh
curl -fsSL https://github.com/anonb3ll/ua-rust/releases/latest/download/install.sh | sh
export PATH="$HOME/.local/bin:$PATH"
ua init
ua serve
```

The script installs `ua` into `~/.local/bin`. The `export` line puts that
directory on `PATH` for the current shell; add the same line to your shell's
startup file (for example `~/.bashrc` or `~/.zshrc`) to keep it. Builds exist
for Linux x86_64 and aarch64 (glibc 2.39 or newer) and macOS on Apple
silicon. The script always checks the download's SHA-256; when
[cosign](https://github.com/sigstore/cosign) is installed it also verifies the
release signature. There is a container image too,
`ghcr.io/anonb3ll/ua-rust`. See [docs/operations.md](docs/operations.md) for
both.

`ua init` sets up the hub home, `~/.ua-rust` (`$UA_HOME` when set):

- `config.toml`, with `operator` as the human identity that signs in to the
  Control Center and resolves approvals;
- the workspace `~/.ua-rust-workspace`, the directory file and command tools
  (`fs_*`, `run_cmd`, `git_*`) are confined to. Without it those tools answer
  `the workspace root does not exist on this host`;
- the local embedding model for semantic memory search,
  `BAAI/bge-small-en-v1.5`, downloaded and checksum-verified
  (`--no-fetch-model` skips the download).

The home is created with mode `0700` and the database with `0600`. `ua init`
and `ua serve` also remove group and other access from a home and database
that an older version created wider, and say what they changed.

`ua serve` reads its configuration once, at startup. After `ua init`, or any
change to `config.toml`, restart a hub that is already running. Tokens are the
exception: a token issued with `ua token issue` works on a running hub at
once.

The release binaries include every feature in the [Build options](#build-options)
table, `embeddings` among them; only `otel` is left out. `ua --version` lists
the features of the binary you have.

To build from source instead, run `cargo build --release` and use
`./target/release/ua` in place of `ua`.

In a second shell, while `ua serve` is running:

```sh
curl -fsS http://127.0.0.1:8765/healthz
```

Every other route needs a bearer token (see [First run](#first-run)).

The database file is `$UA_HOME/ua.db` (`$HOME/.ua-rust/ua.db` when `UA_HOME`
is unset). Configuration is read from defaults, then `$UA_HOME/config.toml`
(or `$UA_CONFIG`), then `UA_*` environment variables. See
[config.example.toml](config.example.toml) and [.env.example](.env.example).
Every value in those files is a placeholder.

### Build options

`cargo build --release` builds everything in the table below except
`embeddings`. To leave the heavy dependencies out, build without default
features and add back what you want:

```sh
cargo build --release --no-default-features                          # smallest build
cargo build --release --no-default-features --features mcp-server    # MCP clients can still connect
cargo build --release --features embeddings                          # add semantic memory search
```

| Feature | Default | Enables | Without it |
|---|---|---|---|
| `code-intel` | on | tree-sitter code tools: `fs_index_symbols`, `fs_list_symbols`, `fs_search_symbols`, `fs_repo_map`, `fs_query_ast`, `fs_index_status`, `fs_reference_candidates`, `fs_call_graph`, `fs_change_impact`, `fs_contracts` | Those tools are not registered. |
| `readability` | on | dom_smoothie article extraction in `web_fetch` and `dash_view` | The whole page is converted (`extraction: "full-page"`). |
| `mcp-gateway` | on | `mcp_gateway`, the client for downstream MCP servers | `mcp_server_register` refuses. |
| `mcp-server` | on | The hub's own MCP server: `/mcp` and `ua mcp` | `ua serve` serves the JSON API and UI only, and warns at startup. |
| `slack-socket` | on | Slack Socket Mode: Slack over an outbound WebSocket, no public URL | `slack_socket_mode = true` is reported as not compiled in. |
| `embeddings` | off in `cargo build`, on in the release binaries | Semantic memory search with fastembed | Memory search is lexical (FTS5). |

`system_doctor` and `capability_catalog` report which features a build has
and which tools a missing feature leaves out. See
[docs/stack.md](docs/stack.md#cargo-features).

## First run

In a second shell, while `ua serve` runs, issue a token for an agent and make
a first governed call with it. Every step uses the same agent label,
`builder-1`, and `ua init` prints the same steps.

```sh
ua token issue builder-1          # prints the token once
export UA_TOKEN='<the token>'     # the value ua token issue printed
ua connect claude                 # add the hub to Claude Code's MCP config
ua connect claude --check         # list tools, make a governed call, find it in the ledger
ua login-link operator            # on the hub host, at an interactive terminal
```

`ua connect claude` adds an MCP server named `ua` to `~/.claude.json`. The
entry reads the token from `${UA_TOKEN}`; the token itself is never written
to the file. `ua connect claude --check` then calls `/mcp` with that token
and prints `PASS` with the caller (`builder-1`), its profile and the ledger
event its call wrote. For another harness, replace `claude` with `codex`,
`cursor`, `gemini`, `agy`, `copilot`, `opencode` or `hermes`; see
[docs/connect.md](docs/connect.md).

Any other MCP client connects over Streamable HTTP to
`http://127.0.0.1:8765/mcp` with the header `Authorization: Bearer <token>`,
for example:

```json
{
  "mcpServers": {
    "ua": {
      "type": "http",
      "url": "http://127.0.0.1:8765/mcp",
      "headers": { "Authorization": "Bearer <token>" }
    }
  }
}
```

A stdio client runs `ua mcp --label builder-1` on the hub host instead.
Without any client, `ua call task_add '{"title": "hello"}' --label builder-1`
on the hub host makes the same governed call from the command line. Remote
MCP clients can use OAuth 2.1 when `oauth_enabled` is set; see
[docs/auth.md](docs/auth.md).

### Signing in and approving

Some calls stop at the approval gate: they answer `approval_required` with an
approval id. A person listed in `human_identities` (`operator` after
`ua init`) resolves it, never the agent that asked.

- **In the Control Center.** `ua login-link operator` prints a single-use
  sign-in link, valid for 10 minutes (`login_link_ttl_secs`). It needs an
  interactive terminal on the hub host: it asks you to type the label
  (`operator`) to confirm, and refuses when there is no terminal. Open the
  link in the browser you will use.
- **The hub runs on a server or in a container.** The hub listens on
  `127.0.0.1` only. Forward its port to your own machine over SSH,
  `ssh -L 8765:127.0.0.1:8765 <user>@<hub-host>`, run `ua login-link
  operator` in that SSH session, and open the printed
  `http://127.0.0.1:8765/login/link?...` link in a browser on your own
  machine. For lasting remote access, see
  [docs/auth.md](docs/auth.md#remote-access).
- **Without a browser.** On the hub host, at an interactive terminal,
  `ua call approval_pending '{}' --label operator` lists the pending
  approvals, and
  `ua call approval_resolve '{"id": 1, "decision": "approve"}' --label operator`
  approves one (`"decision": "deny"` refuses it). Each asks you to type
  `operator` to confirm.

`ua serve` stops cleanly on Ctrl-C (SIGINT) or SIGTERM. Open requests, MCP
tool calls, dispatch runs and the background loops share a 10-second grace
period, and event streams end. Dispatch runs still going 3 seconds before
the deadline are stopped (SIGTERM, then SIGKILL) and recorded `retryable`
with a `hub_shutdown` receipt. The WAL is then checkpointed into the
database file. A second signal exits at once, killing the run process
groups. See [docs/dispatch.md](docs/dispatch.md#hub-shutdown).

## Security model

- The HTTP hub binds to `127.0.0.1` and enforces auth by default. For remote
  access use a TLS terminator on a private network (for example `tailscale
  serve`), and list the host in `allowed_hosts`.
- Tokens are opaque, compared in constant time and stored as SHA-256 digests.
- Every call passes the same wrapper: profile, policy rules, approval gate,
  typed arguments, then a `tool_calls` row and ledger events. Ledger
  verification (`event_log_verify`, `evidence_report`) fails on any row
  without a hash after the chain starts; only an imported legacy prefix may
  lack one, it must be exactly as long as the import recorded, and it is
  reported as `unhashed_legacy_prefix`.
- Approvals need a verified human. The approval payload binds the exact
  arguments, and for dispatch the resolved workdir, argv and prompt.
- `fs_*`, `run_cmd` and `git_*` are confined to a workspace root. Hook
  directories and credential files are refused. `run_cmd` runs allowlisted
  programs without a shell, with a fresh `HOME` per call; interpreters and
  build tools need approval.
- `/api` and `/ui` refuse unknown hosts (DNS rebinding) and cross-site
  writes; the UI uses CSRF tokens and a strict CSP.
- The GitHub webhook authenticates each delivery by HMAC-SHA256 and refuses
  replayed delivery ids; the GitHub token is read from an environment
  variable the config names and is never stored or logged; only
  repositories bound to a project are ever requested
  ([docs/github.md](docs/github.md#security-model)).
- The Slack routes are off by default. When enabled they check Slack's
  signature over the raw body before parsing or touching the database, act
  only for Slack users mapped to a human identity, and run commands through the
  same governed path ([docs/slack.md](docs/slack.md#threat-model)).
- Managed secrets are encrypted at rest with a key the database never holds,
  and no tool returns a value. Downstream MCP servers get them by reference
  and see only what their registration names.
- Run agents under a different OS user than the hub: anything running as the
  hub's user can edit its database directly.

Details are in [SECURITY.md](SECURITY.md), which also says how to report a
vulnerability.

## What is in

| Area | Tools and features | Docs |
|---|---|---|
| Kernel | Identity, bearer tokens, 10 session profiles, policy rules, approvals, hash-chained ledger | [policy](docs/policy.md) |
| Organizations | Several organizations on one hub: every tenant-scoped table carries `org_id`, and every read, write, approval and ledger row is scoped to the caller's organization, which comes from its credential; people, memberships, roles and per-organization approvers | [organization](docs/organization.md) |
| Cost ledger | Spend records in integer micro-USD (`cost_record`, `cost_rollup`), budgets in `policy.yaml` with warnings and hard stops, usage parsed from Claude Code, Codex and Antigravity runs, `ua usage`, `GET /api/costs` and `/ui/app/costs` | [cost ledger](docs/cost-ledger.md) |
| Coordination | Tasks and dependencies, goals, plans, delegation, messaging with typed handoffs and their grounding (`handoff_ground`), agents and sessions | |
| Memory and vault | Memory notes (FTS5, optional embeddings), Obsidian vault read/write, graph query, journal | |
| Workspace | `fs_*`, `run_cmd`, `git_*`, worktrees, code intelligence (tree-sitter), web search and fetch | |
| Execution | Dispatch with leases and fences, harness executor, workflows with checkpoints, cron routines, autonomous cycles | [dispatch](docs/dispatch.md) |
| Remote nodes | Node registry with derived liveness and operator retire, reassign and forget; a work queue: approval-bound `node_dispatch`, long-poll claims with attempt fences, leases and durable claim operations, idempotent receipts, cancel and restart, waits for offline nodes, supervised commands with fence tokens and owner notices, ACP events, follow-ups and permission prompts; `dispatch_task` runs routed to a node; per-item session credentials (`uas_…`) for ACP sessions; device acceptance runs with operator attestation and `node_require_acceptance`; idle-session wakes over the session's own agent's node long-poll (`/api/node/wake`, check and receipt) behind a session request and a human grant, with the original budget (debounce, floor, hourly caps, breaker) | [nodes](docs/nodes.md#idle-session-wakes) |
| Harness config | Versioned bundles of rules, skills and OAuth MCP servers published behind a human approval (`harness_config_publish`), served at `/api/node/config` rendered byte-for-byte as the Python hub renders them; drift reports park one `harness_config_apply` approval per surface, and a node writes only after consuming it; bundles are checked against TOML injection, hidden text, unsafe paths and unclean MCP URLs; the skills registry (`skill_registry`: immutable content-hash versions, staged and approved in full, pinned assignments to agents and profiles) feeds each node's bundle | [nodes](docs/nodes.md#harness-config-bundle) |
| Provider accounts | Operator registry of provider accounts (`provider_account_*`), quota observed from harness-declared signals (`quota_patterns` on stderr, Pi's JSON error events; `provider_quota_status`), `dispatch_task` refusals or same-provider, same-billing fallback on a disabled or rate-limited account; Pi as an ordinary harness (`env`, `env_denylist`, `path_prepend`, `stdin`) | [dispatch](docs/dispatch.md#provider-accounts) |
| Governance | One claim gate for every path that hands out work; agent lifecycle (pause, resume, terminate, retire with token revocation); task subtree holds; fenced operator claim release; work proposals whose approved items become tasks with a frozen contract; project repo bindings; `cleanup_stale_worktrees` and `audit_triage_tasks` | [policy](docs/policy.md#governance-controls) |
| Continuity | Task workflow record (stage, resume capsule, checks graded `verified` / `attested` / `unknown` at a head through a pluggable CI verifier); session handoff notes with `seal` as the commit point; conversation handoff to a task without copying messages; queue closure in its own task columns (`queue_park`, `queue_fold`, `queue_unpark`, a dry-run `queue_sweep`, `queue_health`, `task_list(parked=true)`), close-on-merge (`queue_close_merged`); the review queue (`task_list(stage="review")`) and a `review_ready` notification; delegation stats in `observability_manage` | [continuity](docs/continuity.md) |
| Deliverables | Immutable task revisions for repository commits and worktree files. File submission records SHA-256, and release requires independent approval for the exact revision and destination. | [deliverables](docs/deliverables.md) |
| GitHub | Native REST client scoped to bound repositories (no redirects, bounded, rate-limit aware); CI runs and jobs verify task checks; signed webhook `POST /api/github/webhook` with replay protection (merges close tasks, completed runs re-verify checks); ETag polling fallback; `policy_authorization_record` / `policy_authorization_list`, accepted by `git_merge_task` in place of a one-time approval for one exact head | [github](docs/github.md) |
| Planning and capability | Planning canvas (`graph_canvas_read` / `graph_canvas_write`: Excalidraw boards parsed into task and dependency suggestions, optimistic writes, per-agent and hub board caps; `graph_canvas_history` / `graph_canvas_restore`: every overwrite keeps the replaced scene, newest `graph_canvas_history_max` per board within `graph_canvas_history_max_bytes`; deleted elements are not parsed), `check_agent_capability` (a task's `[requires: ...]` against the agent's profile) and `capability_catalog` (agents, tools by family, programs, harnesses, workflows, skills, MCP surface; health, boundaries, agent hosts and the program allowlist for operators only; with a task and agent, readiness from tools, identity and an executor) | |
| Downstream MCP | `mcp_gateway` calls a catalogued tool on a registered MCP server (stdio or Streamable HTTP) with hub-held credentials: reads per profile, every write behind a one-time human approval bound to its arguments, address-scope and origin pinning, secrets injected by name and redacted from results, bounded size and time, one ledger event per call. `mcp_server_register` / `_review` / `_revoke` (approval-gated, with a review window) and `mcp_server_list`; servers may also be declared in `config.toml` | [mcp](docs/mcp.md) |
| Managed secrets | `managed_secret_set` (a verified human of the caller's organization; replacing a value is approval-gated), `managed_secret_list` (metadata and a keyed fingerprint only), `managed_secret_delete` (approval-gated): AES-256-GCM at rest under `managed_secret_key`, each secret bound to one organization and one consumer, no read path; `github_credential_set`, `github_credential_clear` and `github_credential_status` hold another organization's GitHub token and webhook secret | [mcp](docs/mcp.md#managed-secrets) |
| Public relay | `relay_manage`: an agent drafts a comment for an issue or pull request in an allowlisted GitHub repository; gates refuse secrets, hidden or bidirectional Unicode, private addresses and internal host names, home paths, personal data, over-long text and a private denylist, never rewriting the text; a human approves the exact text and target, the send repeats it byte for byte, and the token is a managed secret | [relay](docs/relay.md) |
| Slack | Off by default. Signed slash commands (`POST /api/slack/commands`) and Events API callbacks (`POST /api/slack/events`) behind `slack_enabled` and `UA_SLACK_SIGNING_SECRET`: the nine coordination commands run as the human identity a (`team_id`, `user_id`) pair is mapped to, through the governed call path (transport `slack`); `/approve` only for mappings with `can_approve`, as a verified human other than the requester; commands with no recorded outcome ledgered at startup; messages run only when marked (`!task`); replay and retry dedupe; slash-command results posted to `hooks.slack.com` only. Or, for a hub with no public URL, Socket Mode (`slack_socket_mode`, `UA_SLACK_APP_TOKEN`): the same admission and execution over an outbound WebSocket to Slack | [slack](docs/slack.md) |
| Quality | Security audit (with approved remediation), skill review, injection triage, observability, evidence and export | |
| Adapters | MCP (stdio, Streamable HTTP 2026-07-28 plus legacy sessions), HTTP/JSON and compatibility API, CLI | |
| TypeScript SDK | The SDK itself is in [`sdk/typescript`](sdk/typescript/README.md) (protocol and client packages; not published). The hub serves its `ControlCenterClient` platform routes: runs (`run_list` / `run_get`: dispatch runs, sessions, workflow runs and node items as one row shape), the platform object model (`platform_manifest` / `platform_object_get`, each kind gated by its own profile tool) and evidence (`evidence_append`: `sdk.` channels, caller-attributed, deduplicated per caller; `evidence_report`) | [sdk](docs/sdk.md) |
| Control Center | Server-rendered UI at `/ui`: inbox, work board, plans, agents, messages, memory, live activity | [ui](docs/ui.md) |
| Auth | OAuth 2.1 authorization server, passkeys, browser sessions, node session credentials | [auth](docs/auth.md) |
| Migration | `ua import python-hub` with a dry run, resumable and chain-verified | |

## Not yet ported

Native-session resume and adopt, cloud executors, Slack interactions,
bot-token posting and live chat (slash commands and events are in),
role workflows, GitHub writes other than the relay's approved comments
(labels, held PRs, the GitHub App installation flow), session-handoff
failover, the
provenance graph and evidence export (`/api/platform/*` paths other than the
manifest and objects, and `/api/evidence/export`, answer 501), discovered
native sessions (`/api/nodes/*` other than `/api/nodes/acceptance`, 501),
and billing (invoices and payments; the cost ledger above records spend).
The older hub's work
products are replaced by [deliverables](docs/deliverables.md), generic
deliverables reviewed through task stages rather than a port
([docs/parity.md](docs/parity.md)): deliverables and revisions of the commit
kind are in; handoff binding, release through approval and file deliverables
are not yet. The work-product routes (`/api/work-products*`) still answer 501.
The older hub's team specs, design panels, friction rollups, Approval Ledger
actions and its run, cost, allowance and eval reads in `observability_manage`
and `coordination_manage` answer `action_not_ported` with the replacement to
use ([docs/parity.md](docs/parity.md)). The Horizon 2 connector tools
(`horizon2_*`) and `/api/proposals` answer `not_implemented` (`501` over HTTP).
For one release, retired tool names such as `org_proposal` answer
`tool_not_ported` with migration guidance and stay out of the catalog.
File organization changes with `coordination_manage` action
`work_proposal_file` and read them at `/api/work-proposals`.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
