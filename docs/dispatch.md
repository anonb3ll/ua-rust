# Dispatch

`dispatch_task` hands a task to an agent harness: a CLI coding agent that the
hub starts as a child process. The hub tracks each attempt as a run, with a
lease and a fence, and records how it ended.

The rules for wakes, leases, fences and retries, across dispatch, the node
queue, routines and workflows, are in [dispatch-leases.md](dispatch-leases.md).

## Harnesses

A harness is a `[harnesses.<name>]` table in the hub config:

```toml
dispatch_lease_seconds = 300
# dispatch_reaper_interval_s = 100   # default: a third of the lease; 0 = off
# dispatch_log_retention_days = 30   # finished run-log retention; 0 = off

[harnesses.coder]
argv = ["agent-cli", "--print", "{prompt}"]
env_allowlist = ["PROVIDER_API_KEY"]
timeout_s = 3600
output_cap_bytes = 1048576
workdir = "~/projects/scratch"   # used when the task records no worktree
pass_agent_token = false         # true: give the child a run credential (below)
```

`argv` runs without a shell. The placeholders `{run_id}`, `{task_id}`,
`{agent}`, `{fence}`, `{worktree}`, `{prompt}` and `{prompt_json}` (the
prompt as one JSON string, quotes included) are substituted literally into
single arguments, in one pass: a value that itself contains `{run_id}` stays
as written.

Optional launch settings:

| Key | Meaning |
|---|---|
| `env` | Fixed, non-secret values for the child, e.g. `{ PI_SKIP_VERSION_CHECK = "1" }`. Values take the placeholders. A name in the `UA_` namespace, a hub secret or a binding name is never set. A credential-looking name (`*TOKEN*`, `*SECRET*`, `*_KEY`, ...) or value (a provider key, a bearer or basic credential, a password assignment, a URL with a password, a private key) is refused when the config loads. |
| `env_denylist` | Names never passed, whether inherited, allowlisted or fixed in `env`. |
| `path_prepend` | Absolute directories put in front of the child's `PATH` (`~` is expanded). A relative or empty entry, or one containing `:`, is refused when the config loads. The program in `argv[0]` is looked up on the child's `PATH` when the run is approved, and that absolute path is what runs. |
| `stdin` | Text written to the child's standard input, which is then closed. Takes the placeholders. Unset, standard input is empty. |
| `provider_account` | The [provider account](#provider-accounts) the harness bills. |
| `provider_fallback` | When that account cannot take a run, use another harness of the same provider and billing type (default `false`). |
| `provider_fallback_cross_billing` | Let `provider_fallback` pick an account of another billing type too (default `false`). |
| `quota_patterns` | Case-insensitive phrases that, on a line of the child's standard error, mark a failed run as hitting its provider's usage limit. Empty (the default), no run of the harness is a quota failure. |
| `quota_json_errors` | Also match `quota_patterns` against structured JSON error events on standard output, as Pi's `--mode json` writes them (default `false`). |

**Secrets.** A secret never goes in `env`: list its name in `env_allowlist`
and the child inherits it from the hub's own environment. A mapping from a
managed secret to a child environment name arrives once the managed secret
store is merged; until then the hub's environment is the only source.

## Who may dispatch and cancel

| Tool | Caller |
|---|---|
| `dispatch_task` | A verified caller that is the target `agent`, or an operator (a verified human). The lead of an approved plan may start that plan's tasks, each once, when a hub owner approved it with the plan ([plan-starts.md](plan-starts.md), off by default). A profile grants nothing. |
| `dispatch_report_self` | The run's agent only. A [run credential](#the-run-credential) may report on its own run, at its own fence, and on no other. |
| `dispatch_resume` | The run's agent only, with its own credential. A run credential cannot reach it. |
| `dispatch_cancel` | The run's agent, or an operator. The run records `cancelled_by`, and the cancel event says whether it acted for another agent. |
| `dispatch_retry_cancellation`, `dispatch_confirm_cancellation` | An operator (a verified human), under a profile that lists the tools. |

The shipped `operator` profile allowlist includes `dispatch_cancel` (plus
`dispatch_confirm_cancellation`, `dispatch_retry_cancellation`, and
`dispatch_kill_switch`), but does not include `dispatch_task`. Because
authenticated HTTP and browser sessions enforce their configured profile
(`enforce_profile = true`), a verified human running under `operator` cannot
call `dispatch_task` — the caller must also hold a profile that admits
`dispatch_task`, such as `coordinator` (which `ua init` writes for the initial
hub owner).

`dispatch_task` and `dispatch_resume` also run the governance claim gate
before any approval is asked for: a paused, terminated or retired target
agent (`agent_paused`, `agent_terminated`, `agent_retired`) or a task under
an active subtree hold (`task_held`) is refused. A task an approved work
proposal spawned must still match its frozen contract (`contract_mismatch`),
and a prompt built from such a task carries the contract block only, not
notes appended after it. See [policy.md](policy.md#governance-controls).

## The approval covers what runs

`dispatch_task` always needs a one-time human approval. The tool gates the
call itself rather than through the registry, because the approval must
cover values the hub resolves from the task and the config, not only the
call's arguments. The approval payload holds:

| Field | Meaning |
|---|---|
| `task_id`, `agent`, `harness`, `lease_seconds`, `prompt` | The call (`prompt` only when the caller supplied one). |
| `run_id` | The run that will be minted. It is derived from the task, its number of earlier runs and the agent, so it is the same when the approved call is retried. |
| `workdir` | The resolved, canonical directory the harness will run in. |
| `argv`, `env_allowlist` | The harness's argv template and environment allowlist. |
| `program` | The absolute path `argv[0]` resolves to (on the child's `PATH`, or joined to `workdir`); the launch runs exactly that file. `null` when nothing was found, which fails the launch with `failure_class = config`. |
| `prompt_source`, `prompt_sha256` | Where the prompt came from (`args` or `task`) and the SHA-256 of the exact prompt text. |
| `prompt_preview`, `prompt_bytes` | For a prompt the hub built from the task: its first 2,000 characters and its full length in bytes, so the approver sees what will run. |
| `passes_session_credential_of` | Present when the harness sets `pass_agent_token`: the agent whose [run credential](#the-run-credential) the child gets. |
| `env_sha256` | Present when the harness sets `env`: each name with the SHA-256 of its value. Values are never shown raw. |
| `env_denylist`, `path_prepend`, `stdin`, `provider_account` | Present when the harness sets them. |
| `rerouted_from` | Present when `provider_fallback` replaced the requested harness: `{harness, provider_account, billing, reason, to_provider_account, to_billing}`, both accounts' billing included. `harness` is then the harness that runs. |

The approved call is consumed only when every field still matches. If the
task's notes, its worktree, the harness config or the task's run count
changed after the approval, the call is refused with
`approval_binding_changed`. The refusal names the fields that changed and
requests a new approval for the current values. The consumed approval is
linked to the run in the same transaction. A receipt reports `approved` only
when such a linked row exists, and `unlinked` when it does not.

A pass that no longer matches what would run is reported as
`approval_binding_changed` only when it is within the pass TTL and among the
requester's 50 latest approved `dispatch_task` passes.

Because `dispatch_task` and `dispatch_resume` declare `gates_in_handler` and
own their resolved-payload approval gates, adding them to `approval_tools` or
matching them with a policy `require_approval` rule (including `preset:
balanced`'s `preset-balanced-approve-dispatch` rule) does not park a second
raw-argument approval: the registry forwards the matched policy rule name and
admission policy digest into the handler's gate so the single expanded-payload
approval still carries policy attribution, policy-digest drift refusal, and
separation-of-duties checks. Policy `deny`, `default_action: deny`, and
`rate_limit` rules still apply at admission before the handler runs.

**Opt-in hub-owner self-approval (`#3467`, default off).** By default,
`approval_resolve` in `default` requires a human approver distinct from the
requester (`self_approval`). Setting
`approval_owner_dispatch_self_approve_enabled = true` enables a narrow
exception for one-shot `dispatch_task` approvals only: a verified hub owner
in `default` on a direct top-level Control Center browser request
(`UiSessionFence` with the cookie-boundary direct self-approval capability,
preserved for the direct call at depth `0`, including when a policy file makes
the hub run that call in its own task, and stripped on nested (`depth > 0`) and
cancellable calls) may approve their own pending `dispatch_task` request (matching `user`
principal pair) when the live policy document names no separation-of-duties
rule covering `dispatch_task` (`sod_tools` or a `require_approval` rule with
`separation_of_duties` / `require_distinct_approver` / `different_approver:
true`) and matches the non-null park-time policy digest, recorded as
`self_approved: true`. Decision-side browser proof is enforced; the request
side is not proven to come from a browser. The config switch is enforced at
resolve and pass consumption (leaving the independent-approver path intact
when off). `dispatch_resume`, `dispatch_retry_cancellation`, reusable passes
(`pass_scope = "session"`), nested or cancellable calls, and non-browser
credentials keep the `self_approval` refusal.

## The run credential

A harness with `pass_agent_token = true` gets a hub credential in
`UA_AGENT_BEARER_TOKEN`, so the child can reach the hub. It is a session
credential (`uas_…`) the hub mints for that one run when it launches it,
not the agent's own bearer: the agent's static or managed token is never
passed to a child. The setting and the variable keep their names so
existing harness configs keep working.

**Behavior change.** Before the run credential, the child got the agent's
full, long-lived static bearer. It now gets a narrower credential that is
confined to the run's task and stops working with the run:

- **Authority.** The child runs as the run's agent under the `acp-session`
  ceiling, the same grant as a node session credential
  ([auth.md](auth.md#session-credentials)): `evidence_report`,
  `profile_status`, `session_packet`, `task_comment` and `task_list`,
  narrowed by the agent's own profile, with `task_comment` (append and
  list) and the task reads confined to the run's task. Progress notes go
  to the task as comments. On top of that ceiling, and only for this kind,
  the grant holds `dispatch_report_self` while the agent's effective
  profile allows it: the policy file's `profile_defaults` entry for the
  agent when there is one, whatever its rank, else its configured profile.
  That is checked at every request, so demoting the agent in the policy
  file also stops its run credential from reporting and hides the tool
  from its tool list, and a policy file that cannot be loaded withholds
  the tool. The grant confines it to the bound run: `run_id` must be the
  run's, and `fence` must be the bound fence (it is filled in when
  omitted). Any other run or fence is refused (`session_run_scope`) before
  the run is read. The report's own transaction then refuses a run that
  is already terminal (`already_terminal`) or that moved to a newer fence
  (`stale_fence`). A report ends the run, so it also revokes the
  credential. The `acp-session` profile itself does not list the tool, and
  a node session credential never holds it. Paths other than `/mcp`,
  `/api/tools` and `/api/whoami` answer 403.
- **Binding.** From rows the hub owns: the run's organization, agent (its
  label and agent id), task, run id and the fence it was launched at.
- **Expiry.** The harness's `timeout_s` from launch plus 60 seconds. There
  is no idle window.
- **Checked on every request**, nothing cached: not revoked or expired; the
  run still exists, is live (`claimed`, `launched` or `running`) at the
  bound fence, has no cancellation recorded and an unexpired lease, and the
  hub process recorded as its supervisor is still running; its task is
  open; its agent is not retired, revoked or a person; and
  `session_credentials_enabled` is still on. A failed run check is written
  as a revocation (`run_not_live`, `fence_changed`, `cancel_requested`,
  `run_lease_lapsed`, `supervisor_gone`).
- **Revoked** in the same transaction as the run's outcome, whatever it is
  (`run_finished`, `run_failed`, `run_blocked`, `run_retryable`,
  `hub_shutdown`, `lease_expired` from the reaper), when a cancel is
  requested (`cancelled`, before any stop is attempted), and when a newer
  launch of the run mints its own (`superseded`). A run left behind by a
  crashed hub is refused as soon as its supervisor is found gone or its
  lease lapses (see [across a hub restart](#across-a-hub-restart)).
  Retiring the agent and an operator revoke by `credential_id` reach it as
  they reach a node credential.
- **Not minted** when `session_credentials_enabled` is off, or when the
  run's agent is retired, revoked, a person, held by another organization
  or renamed since the dispatch, or the task is closed. The run then
  launches with no `UA_AGENT_BEARER_TOKEN` at all, never with the static
  bearer; the run log, the `launched` transition
  (`session_credential.refused`) and a `hub.session_credential.refused`
  event (`check = mint:<reason>`) say why.

The value is stored only as its SHA-256 and never written to the run log or
the ledger. The run log and the `launched` transition name the public
`credential_id`; the `hub.session_credential.minted` and `.revoked` events
carry it with `kind = dispatch`.

### Across a hub restart

Dispatch never adopts a live run across a hub restart. A run's supervisor
is a task inside the process that launched it. A later hub process
supervises none of the earlier process's runs. It only reconciles them,
once at startup and then on each reaper sweep, and only after their lease
has passed. An orphan proven to be the dead hub's is killed and the run is
handed back as `retryable`. Otherwise the run fails with
`lease_expired_outcome_unknown` (see
[leases, restarts and orphans](#leases-restarts-and-orphans)). Until then
the run row stays live, but nothing renews its lease.

The run credential fails closed in that window:

- **Graceful shutdown.** The run's `hub_shutdown` outcome revokes the
  credential (`hub_shutdown`) in the same transaction.
- **Crash.** The first request after the crash is refused with
  `supervisor_gone`, and the credential is written as revoked. The
  supervisor pid recorded on the run then names no process, or a process
  with another start time. Where the hub cannot inspect processes (not
  Linux or macOS), the refusal comes at the latest when the lease lapses
  (`run_lease_lapsed`).

The refusal only revokes the credential. It never changes the run's state,
signals the child or records an outcome, so the startup sweep and the
reaper decide the run's fate exactly as they would without a credential.
`dispatch_resume` of a `retryable` run launches at a new fence and mints a
new credential.

A run launched by a `ua call` or a stdio MCP session is supervised by that
process, not by `ua serve`. Restarting `ua serve` leaves that run's
supervisor, lease and credential alone.

## Provider accounts

A provider account is a registry row an operator keeps for each model
account harnesses bill. It is metadata only: provider, label, billing,
enabled, notes and cooldown. It holds no secret and no secret name (a
harness's credentials come from its `env_allowlist`), and notes that read
like a credential are refused.

| Tool | Caller | What |
|---|---|---|
| `provider_account_register` (`provider, label, billing, enabled?, notes?, cooldown_s?`) | An operator (a verified human) | Add an account. `billing` is `api`, `subscription` or `local`. `label` is what a harness names. |
| `provider_account_update` (`label`, any field, `rate_limited_until?`, `clear_error?`) | Operators | Change it, mark it rate-limited until a time (an empty string clears the limit), or forget its last error. |
| `provider_account_disable` (`label, reason?`) | Operators | Disable it; `provider_account_update(enabled=true)` re-enables. |
| `provider_account_list` (`include_disabled?`) | Any caller | The registry with its observed state. |
| `provider_quota_status` (`label?, recent?`) | Any caller | Per account: `availability` (`available`, `rate_limited`, `disabled`, or `unknown` when nothing was observed), `rate_limited_until`, the last error class, the harnesses that bill it, and a summary of its recent runs by state and failure class. Harnesses that name an unregistered account are listed under `unregistered_accounts`. |

Changes are ledgered on `provider.account`. The operator profile allowlist
includes all five tools; the reviewer profile cannot change accounts.

**What the hub observes.** Each dispatch run records its harness's account.
When a run fails, the hub reads only the signal its harness declares: one of
its `quota_patterns` on a line of the child's standard error (the last 8 KiB,
kept apart from the combined log), or, with `quota_json_errors`, in the
error text of a structured JSON error event on standard output (a JSON
object with `type = "error"`, or whose `message.stopReason` is `"error"`).
The model's own output is never matched. A match gives the run
`failure_class = provider_quota_exhausted` and marks the account
rate-limited for its `cooldown_s` (default 3600 seconds). The
`rate_limited_observed` event carries `signal: {source, line}`: `stderr` or
`json_error`, and the matched line, credentials redacted, at most 200
characters. A self-reported `failure_reason` that reads like a usage limit
is advisory: the run gets `failure_class = provider_quota_reported` and a
`quota_reported` event, and the account is not rate-limited. Any other
failure records the account's last error class, and a finished run its last
success. The hub never probes a provider to measure usage. An operator
lifts a limit with `provider_account_update(rate_limited_until="")`.

**What dispatch does with it.** Before any approval is asked for,
`dispatch_task` checks the harness's account:

| Reason code | When |
|---|---|
| `provider_account_unknown` | The harness names an account that is not registered. |
| `provider_account_disabled` | The account is disabled. |
| `provider_rate_limited` | The account is rate-limited until a future time. The message says until when. |
| `subscription_api_key_passthrough` | The account's billing is `subscription` and the harness's `env_allowlist` passes an `*_API_KEY` name its `env_denylist` does not deny, so the CLI could fall back to metered billing. |

With `provider_fallback = true` on the harness, dispatch instead runs the
first other harness (by name) whose account has the same `provider` and
`billing` (any billing with `provider_fallback_cross_billing = true`), is
available and passes the subscription key check, and reports
`rerouted_from` with both accounts' billing. The approval binds the harness that
runs. With no such harness the original refusal stands. `dispatch_resume`
never reroutes: a resume must run what was approved, so it is refused with
the same codes.

## Pi

[Pi](https://pi.dev) runs as an ordinary harness, not a separate tool. Print
mode runs one prompt and exits; `--mode json` writes its events as JSON
lines, which land in the run log:

```toml
[harnesses.pi]
argv = ["pi", "--print", "--mode", "json", "--provider", "openai-codex",
        "--model", "gpt-5.5", "--no-session", "{prompt}"]
env_denylist = ["OPENAI_API_KEY", "PI_API_KEY", "OPENROUTER_API_KEY",
                "ANTHROPIC_API_KEY", "GEMINI_API_KEY"]
path_prepend = ["~/.local/bin"]
timeout_s = 3600
provider_account = "pi-subscription"
quota_patterns = ["usage limit", "insufficient_quota", "rate_limit"]
quota_json_errors = true
```

The conventions carried over from the original hub's Pi runner:

- `--provider` and `--model` are always given, so Pi never takes a provider
  from its own settings file and bills an account nobody chose.
- Metered keys the subscription must not fall back to are denied with
  `env_denylist`, even when the hub's own environment holds them. Dispatch
  refuses a subscription harness whose `env_allowlist` passes an
  `*_API_KEY` name it does not deny (`subscription_api_key_passthrough`).
- A usage limit is read from Pi's JSON error events (`quota_json_errors`),
  never from the model's text.
- Pi usually lives in `~/.local/bin`, which `path_prepend` puts on the
  child's `PATH`.
- `UA_AGENT_LABEL` is the run's agent, from the dispatch binding.

To keep the prompt out of the process list, drop `{prompt}` from `argv` and
hand it over on standard input to a CLI that reads it there: `stdin =
"{prompt}"`, or a JSON request such as `stdin =
'{"type":"prompt","message":{prompt_json}}'`.

## Routing a run to a node

`dispatch_task` with `node` sends the run to a registered remote node instead
of starting a local harness. The node must belong to the run's `agent`.
`backend` defaults to the first backend the node advertises.

The working directory on the node can be chosen explicitly with `node_cwd`
(only with `node`):

- When `node_cwd` is supplied, it must be an absolute, `..`-free, NUL-free
  POSIX path inside one of the node's reported existing `worktree_roots`
  (failing closed with `invalid_argument` if outside roots, never falling back
  to a generic root).
- When `node_cwd` matches a repo reported by the node (`path` or `realpath`),
  the hub verifies `repo.realpath` lies inside `repo.root_realpath` and the
  node's existing roots (refusing root-escaping symlinks) and binds
  `cwd_realpath` into the approval payload and node work item so the node
  enforces checkout identity on launch (`cwd_realpath_changed`).
- For any other in-root path (such as a `.worktrees/<task>` subpath or a
  root itself), no `cwd_realpath` is bound; the node's own root check on the
  resolved path (`cwd_outside_worktree_roots`) is the guard against symlinks
  pointing outside the root.
- When `node_cwd` is approved and the dispatch executes, `tasks.worktree_path`
  is updated in the same approval-consuming transaction (never while parking a
  pending approval, and never on `dispatch_resume`).
- When `node_cwd` is omitted, existing resolution is preserved: the task's
  `worktree_path` when it lies under one of the node's existing roots, else
  the node's first existing root (with no `cwd_realpath` and no rewrite of
  `tasks.worktree_path`).

The approval binds `node`, `backend`, `node_cwd`, optional `cwd_realpath` and
`node_timeout_s`. Changing `node_cwd` or `cwd_realpath` invalidates a prior
approved pass (`approval_binding_changed`).

The run is launched as one node work item and records
`evidence_ref = node:<node>:<item>`. Only that item moves or closes the run:

| Event | Run |
|---|---|
| The node claims the item | `running` |
| The node's receipt reports `finished` | `finished` |
| The node's receipt reports `failed` or `killed` | `failed` |
| The item's wait or lease runs out | `failed` |

`dispatch_cancel` cancels a queued item at once (cessation `confirmed`). For
a claimed item it sets the cancel flag and records cessation `unknown`. The
node's receipt then confirms it.

Without a `prompt`, a routed run's prompt is built from the task and does
not ask the session to report: the node's receipt does. `dispatch_report_self`
refuses a node-routed run. The lease reaper leaves node-routed leases to the
queue, and finishes an interrupted `dispatch_cancel` through the run's item.
`dispatch_resume` refuses node-routed runs: dispatch the task again instead.
See [nodes](nodes.md).

## Kill switch

`dispatch_kill_switch` (`action`: `status`, `halt`, or `clear`; `scope`:
`org` (default) or `global`; optional `org_id` for hub operators targeting a
specific organization; required `reason` on `halt` and `clear`) provides a
persistent emergency stop backed by the `dispatch_halts` SQLite table
(`dispatch.v5.kill_switch`) rather than any workspace file an agent could edit.

- **Authority and reachability.** Only a verified human operator
  (`Authority::Operator`) may engage or clear a kill switch; the global switch
  and cross-organization targeting require a hub operator in the default
  organization. Agents, lifecycle operators, and dispatched run credentials
  (`uas_` / `acp-session`) are refused and cannot disable it. The tool is
  marked `.never_gated()` so neither `approval_tools` nor a policy
  `require_approval` rule can park an emergency stop behind the approval queue.
- **Per-organization and global scope.** An organization switch (`scope = "org"`)
  stops only that organization; the hub-wide switch (`scope = "global"`,
  stored under `scope = "*"` with `org_id = NULL`) stops every organization.
  Every toggle writes `dispatch_halts` and appends `agent.dispatch.kill_switch`
  to the ledger in the same write transaction with actor, scope, `org_id`, and
  reason (`default` for global, target `org_id` for per-org). Rows are never
  deleted (`dispatch_halts_no_delete`); clearing sets `halted = 0`.
- **Consulted at every step.** While halted, `dispatch_task`, `dispatch_resume`,
  `dispatch_report_self`, and `node_dispatch` refuse immediately with
  `dispatch_halted` before parking any approval. `executor::launch` and
  `launch_stub` halt runs rather than spawning or minting credentials;
  running supervisors check the switch on lease renewal; `node_claim` refuses
  queued items and `node_heartbeat` stops renewing leases and relays
  cancellation for running items.
- **Terminal halt semantics.** Engaging `halt` immediately stops every live
  dispatch run and open standalone node item in scope, revoking each run's
  `uas_` credential with reason `dispatch_halted` and finalizing the run to
  terminal `state = "cancelled"`, `failure_reason = "dispatch_halted"`,
  `failure_class = "halt"`. The lease reaper preserves `dispatch_halted` /
  `halt` during reconciliation and halts any live run it finds under an active
  switch without ever treating a halt as a crash or reclaiming it as
  `retryable`.

## Leases, restarts and orphans

A live supervisor renews its run's lease every third of
`dispatch_lease_seconds`. The lease reaper handles runs whose lease has
passed. `ua serve` runs one reaper sweep at startup, then one every
`dispatch_reaper_interval_s` seconds. Only `ua serve` runs the reaper. A
`ua call` or a stdio MCP session does not, so it never judges another
process's children. A sweep reads each run again just before it judges it and
once more in the write that ends it, so a lease renewed in between wins.

A supervisor whose renewal finds nothing to renew checks why:

- The run was cancelled or handed back, or is at a newer fence: it stops the
  child at once.
- The run ended by its own `dispatch_report_self`: the child has until the
  next renewal to exit, then it is stopped.
- A cancellation is under way: the cancel stops the child.

A child stopped this way changes nothing about the run's recorded outcome.

At launch the hub records the child's pid, process group and start time,
and its own pid and start time. On Linux the start times come from field 22
of `/proc/<pid>/stat`; on macOS from `proc_pidinfo(PROC_PIDTBSDINFO)`. The
child leads its own group, so the group id is its pid. A later hub process
judges a recorded run like this:

- If the pid now names a process with another start time, the pid was
  reused, which the OS allows only after the old group emptied: the run is
  `already_gone`.
- If the recorded child exited, or is still running in its group, the hub
  probes the group (`killpg(pgid, 0)`). An empty group is `already_gone`.
- If anything in the group still runs, the hub kills the whole group only
  when the hub process that started the child is gone. The run is then
  handed back as `retryable` (`lease_expired_orphan_killed`) or its
  cancellation is confirmed, once the group is empty.

Without that proof, for example when the starting hub is still alive or on
other platforms, the run is reported as `not_ours`. Nothing is signalled,
the expired run fails with `lease_expired_outcome_unknown`, and an operator
must confirm cessation.

### Runs that block their task

A task takes no new dispatch, and a failed run no resume, while an earlier
run on it may still be working:

| Refusal | Cause | Way out |
|---|---|---|
| `outcome_unknown` | The run failed with `lease_expired_outcome_unknown`. | `dispatch_retry_cancellation` stops the process if it is provably the hub's. Otherwise check that it is gone, then `dispatch_confirm_cancellation` with a note. |
| `outcome_unknown`, run routed to a node | The node's lease lapsed. | `node_item_reconcile` on the item, by the node's agent or an operator. For an item that was already reconciled: `dispatch_confirm_cancellation` on the run. |
| `process_alive` | The run reported its own end, but its recorded process still runs. | Wait for its supervisor to stop it, or `dispatch_retry_cancellation`. |

This holds for runs of any age, including those recorded before the rule.
Resolving a run records the actor, a receipt and the note, and sets its
`termination_outcome` to `confirmed`. The run stays `failed` with its reason.
`dispatch_confirm_cancellation` is refused while the recorded process is seen
running.

## Hub shutdown

On SIGINT or SIGTERM, `ua serve` drains against one 10-second deadline (see
`serve_until_shutdown` in `crates/ua-cli/src/main.rs`):

1. Every supervisor runs in one task tracker. Runs may finish on their own
   until 3 seconds before the deadline.
2. Each run still going then has its child's process group sent SIGTERM,
   SIGKILL after 2 seconds if it has not exited, and a final SIGKILL sweep
   so no grandchild outlives the run.
3. The run is recorded `retryable`, with failure reason and failure class
   `hub_shutdown` and a receipt whose source is `hub_shutdown`.
   `dispatch_resume` starts it again under a new fence.

A second signal exits at once. It SIGKILLs every live run's group and
records nothing; the next start's reaper sweep reconciles those runs as
described below. Runs left by a hub that was killed outright (SIGKILL, a
crash) are reconciled the same way.

MCP tool calls in flight run as their own tracked tasks, so the drain waits
for them (up to the deadline) even when the MCP session that asked is torn
down. A call still running at the deadline is dropped with the process; a
call that changes state does so inside its own transactions, so nothing is
half-written, but its client gets no answer.

Routine fires are marked `running` before their workflow starts. If that mark
cannot be written the workflow does not start (`status = not_started`), and
the fire counts as never started. At the
next start, a fire left `running` is marked `interrupted` and not repeated
(part of it may have run). A fire whose workflow never started runs it then
if the fire is less than a day old; an older one is marked `not_run`. Each
mark is ledgered as `agent.routine.fire_reconciled`.

## The child's boundary

- The environment starts empty. The child gets the process basics (`PATH`,
  `HOME`, locale, temp and XDG directories), the harness's `env_allowlist`,
  its fixed `env` values and `path_prepend`, minus its `env_denylist`, and
  the `UA_DISPATCH_*` binding. The program is the absolute path the
  approval bound. Hub secrets and anything in the `UA_`
  namespace are never passed. With `pass_agent_token`, the only hub
  credential the child gets is the run's own
  [run credential](#the-run-credential); the agent's bearer never is.
- The child leads its own process group. A timeout or a cancel kills the
  whole group.
- The working directory must be an existing absolute directory. It may not
  be the filesystem root or lie inside `$UA_HOME`, which holds the database
  and run logs.
- Run logs go to `$UA_HOME/runs/<run_id>.log`. The directory is created with
  mode 0700 and each log with 0600. Child stdout and stderr are scrubbed
  before writing to disk or buffering for quota detection: the run's minted
  `uas_` credential, any credential-named value inherited through
  `env_allowlist`, known credential shapes (provider API keys, GitHub/Slack
  tokens, JWTs, URL passwords, `Bearer` tokens), and PEM private key blocks
  are replaced with `[REDACTED_SECRET]` or `[REDACTED_PRIVATE_KEY]`. An
  unterminated `-----BEGIN ... PRIVATE KEY-----` header fails safe (subsequent
  lines remain suppressed until a matching `-----END ... PRIVATE KEY-----`
  line arrives), and `output_bytes` counts the redacted bytes produced. The
  lease reaper prunes finished `*.log` files older than
  `dispatch_log_retention_days` (default 30; `0` disables pruning), leaving
  active runs, symlinks, and other files untouched.
- A program that cannot be started because it is missing, not executable, or
  given too long an argument list fails the run with `failure_class =
  config`. Retrying would not help.
- `HOME` is the operator's real home, not a per-run scratch directory. This
  differs from `run_cmd`. Harness CLIs keep their login state and settings
  under `HOME`, and an empty `HOME` would sign them out.

None of this is isolation. The child runs as the hub's OS user. It can read
anything that user can read, including `$UA_HOME` through a path outside its
working directory. Real isolation needs a separate OS user for harnesses, or
a sandbox or container around them.
