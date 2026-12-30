# Policy file

Profiles decide which tools a session can see. The policy file decides
whether one visible call may run. Point `policy_file` in the hub config at a
YAML file:

```toml
policy_file = "~/.config/ua/policy.yaml"
```

The gateway reads the file on each governed call and caches the parsed result
by path. It reloads the file when its modification time or size changes, so
an edit takes effect on the next call without a restart.

## Fail-closed behaviour

| File state | Effect |
|---|---|
| `policy_file` unset | Built-in default policy: every call the profile allows goes on to the approval gate. |
| `policy_file` set, but the file is missing, unreadable, not valid YAML, or fails validation | Every governed call in every organization is refused with `policy_unavailable` until the file is fixed. |
| `policy_file` set and parses cleanly with no rules while enabled (empty, whitespace/comment-only, `{}`, `version: 1`, or `rules: []`) | Every governed call is denied (`policy_empty`, deny-all), and `ua doctor` / `system_doctor` mark it `MISCONFIGURED`. |
| `enabled: false` | The rules are ignored; calls are allowed. |

## Where it sits in the call path

1. Profile check (a `profile_defaults` overlay can lower an agent's profile first).
2. Policy rules: deny, rate limit, or `require_approval`.
3. Prod-action identity check for always-gated tools (below).
4. Approval gate. A `require_approval` match sends the call through the
   approval queue even when the tool is not in `approval_tools`.
5. Argument validation, then the tool runs.

Every refusal appends an `agent.gateway.decision` ledger event with
`decision: deny`, a `reason_code`, and `rule` naming the rule that fired.

A call of a tool that takes an `action` (`plan_manage`, `delegation_manage`,
...) runs steps 1-4 twice: under the tool's own name, and under the name of
the action it runs (see [Consolidated tools](#consolidated-tools)).

## Consolidated tools

Several tools dispatch on an `action` argument. Many of their actions run
the same handler as a standalone tool: `plan_manage` with
`{"action": "delete", "params": {"plan_id": ...}}` deletes exactly what
`plan_delete {"plan_id": ...}` deletes. A gate names a tool, so a gate on
`plan_delete` holds whichever of the two the caller uses:

- **Profile.** Besides the consolidated tool (and its action, for the
  profiles with action lists), the profile must allow the standalone tool.
  An allow-list profile may instead name it in its action list
  (`RESEARCH_ALLOWED_ACTIONS` lists `plan_create`, so `research` creates
  plans through `plan_manage` without seeing `plan_create`).
- **Policy rules.** Rules are evaluated for the consolidated tool's name on
  the call's arguments, and again for the standalone name on the action's
  `params` (so a `threshold` field path is the standalone tool's). Either
  refusal refuses the call. A rate limit or cooldown on the standalone name
  counts calls through the consolidated tool too. `default_action: deny` is
  applied to the consolidated tool's name only: a rule allowing
  `plan_manage` does not need one for each of its actions.
- **Approvals.** `approval_tools`, a `require_approval` rule and an
  always-gated flag on the standalone name gate the call. The approval binds
  the standalone tool's name and the action's `params` (through the
  standalone tool's `gate_payload` projection, when it has one): exactly
  what a direct call binds. A pass approved for `plan_delete {"plan_id":
  "p-1"}` therefore runs that delete once, through either tool, and nothing
  else. When the consolidated tool's own name is gated as well, the one
  approval covers the call; every other action still parks under the
  consolidated tool's name, as before.
- **Prod-action check.** An always-gated standalone tool's identity check
  applies to the consolidated call as well.

`handoff` is a door to `delegate` in the same way: it creates a delegation
with `callback: "none"`, so it is held to `delegate`'s profile entry, policy
rules and approval gate, on the arguments of the equivalent `delegate` call
(`agent` as `from_agent`, plus `callback: "none"`). A pass for that
`delegate` call serves the handoff, once.

An action with no standalone tool is gated under the key `tool:action`, for
example `plan_manage:close` or `coordination_manage:queue_park`. List it in
`approval_tools` or name it in a rule's `tool` (a glob such as
`plan_manage:step_*` works too); its approval binds the whole call
(`{action, params}`). An action of `export_data` that makes a governed call
itself (`manifest`, `compare`) is gated once, by that inner call, under its
own name. For a tool whose handler binds its own approval (`relay_manage`), its keys
take policy rules; an `approval_tools` entry adds nothing, since the handler
already asks a human for every send. The same holds for the own actions
whose handler asks a human itself (`oauth_device_manage:revoke` for
non-operator callers — verified organization operators revoke directly,
`coordination_manage:node_command_start`,
`coordination_manage:node_item_restart`, `config_revision_manage:commit`
and `:rollback`): a gated call takes that one approval, and a request ahead
answers `409` as for the tool itself. Any other own key the registry binds
can be requested ahead under its key.

A call with no `action` is the tool's default action (`list` for
`oauth_device_manage` and `config_revision_manage`, `call` for
`mcp_gateway`, `get` for `node_config`) and is gated as that action. Each
consolidated tool's handler dispatches on the action the table resolves, so
the registry and the handler always agree on which action runs.

An `action` that the routing table does not know is refused
(`invalid_argument`) before the tool runs. The `agent.gateway.decision`
event of a refused call names the tool called in `tool` and the action in
`action_tool`; an approval's `agent.approval.requested` and
`agent.approval.consumed` events carry `via` (the tool called) when it binds
a different name; the call's `tool_calls` row carries `action_tool`.

An `approval_tools` entry or a plain-named policy rule written
`tool:action` for an action that has a standalone tool also restricts that
tool (`plan_manage:delete` gates `plan_delete`, through either door), and an
alias spelling of an own action restricts its key. The reading only ever
restricts: a `deny`, `require_approval`, `role`, `threshold`, rate limit or
cooldown applies to the standalone tool too, while an `allow` stays literal
(it allows the `plan_manage` door's `delete` key, nothing else), and an
alias match never counts as a permission under `default_action: deny`. `system_doctor` still reports
such a spelling, and a `tool:action` name that matches nothing, as
`DEGRADED` (the policy file also logs a warning when it loads), naming the
name to write.

A platform object read through a consolidated tool (`platform_object_get`
for a `plan`, whose `profile_tool` is `plan_manage`) is also checked as that
tool's `get` action: `plan_get`'s profile entry, policy rules and
`approval_tools` entry apply to the read.

Other tools that share a handler or a creation path with a differently
named tool were checked: `handoff` (above) is the only second door to
another tool's operation. The rest are distinct operations with their own
names and gates: `graph_canvas_restore` writes a stored revision back and is
gated as itself, separately from `graph_canvas_write`. The scene it writes
once passed `graph_canvas_write`, but a deny on `graph_canvas_write` does
not stop a restore, so to freeze canvases deny both (`tool:
"graph_canvas_*"` covers them); `workflow_run`,
`langgraph_run`, `langgraph_workflow_run` and `routine_fire` start
different run kinds, and every step of a run is itself a governed call;
`dispatch_resume` and `dispatch_task` gate in their handlers under their own
names; agent lifecycle actions (`agent_terminate`, `agent_retire`) cancel
node items and runs and revoke credentials as consequences of the lifecycle
change, not as calls of `dispatch_cancel` or the revoke tools;
`profile_reset` and `profile_activate` share a binding helper only.

The table (`crates/ua-tools/src/routes.rs`) decides every action of every
such tool; a test fails when a tool or an action has no entry.

| Tool | Action → standalone tool | Gated as `tool:action` |
|---|---|---|
| `plan_manage` | `create` → `plan_create`, `update` → `plan_update`, `get` → `plan_get`, `list` → `plan_list`, `checkpoint` → `plan_checkpoint`, `resume` → `plan_resume`, `step_retry` → `plan_step_retry`, `step_claim` → `plan_step_claim`, `handoff` → `plan_handoff`, `delete` → `plan_delete` | `close`, `step_add`, `step_edit`, `step_remove`, `step_reorder`, `edit` |
| `delegation_manage` | `create` → `delegate`, `list` → `delegate_list`, `claim` → `delegate_claim`, `release` → `delegate_release`, `cancel` → `delegate_cancel`, `spec_check` → `delegation_spec_check`, `spec_template` → `delegation_spec_template`, `spec_build` → `delegation_spec_build` | `fail`, `complete`, `retry`, `get`, `lookup` |
| `observability_manage` | `activity` → `agent_activity`, `metrics` → `metrics_snapshot`, `anomalies` → `check_anomalies`, `performance` → `perf_summary`, `agents` → `agent_list`, `context` → `agent_context` | `delegation_stats` |
| `coordination_manage` | `agent_list` → `agent_list`, `agent_context` → `agent_context` | every other action (61) |
| `autonomous_cycle_manage` | `start`, `get`, `transition`, `kill`, `record_usage`, `list` → `autonomous_cycle_<action>` | `get_for_task` |
| `export_data` | `tasks` → `export_tasks`, `memory` → `export_memory`, `journal` → `export_journal`; `manifest` and `compare` call `export_migration_manifest` and `compare_migration_manifests` as governed calls | (`import` and `rollback` are refused) |
| `config_revision_manage`, `relay_manage`, `oauth_device_manage`, `mcp_gateway`, `skill_registry`, `node_config`, `task_comment`, `goal_manage` | none | every action |

Legacy spellings the tools accept (`plan_delete` as a `plan_manage` action,
`delegate_claim` for `delegation_manage`, `perf_summary` for
`observability_manage`) resolve to the same entry.

### Requesting an approval ahead of a call

`POST /api/approvals/request` runs steps 1-3 for the named tool and its
arguments (a refusal is the same `403` a call would get), checks the
arguments against the tool's typed argument struct, and parks the payload
the tool's gate would bind, without running anything or consuming a pass.
For a consolidated tool's action that is gated under its own name, the
request parks that name and payload, and the response's `tool` says so
(`plan_delete` for `plan_manage` action `delete`).
It answers `409` for a tool step 4 would not gate: only approval-gated tools
can be requested. It also answers `409` for a tool whose handler asks the
gate itself on values it resolves (marked `gates_in_handler`,
`handler_gates_with` or `handler_may_gate`; a test walks every
`approvals::gate` call site and fails for an unmarked tool). When a policy
`require_approval` rule matches a `gates_in_handler` tool such as
`dispatch_task` or `dispatch_resume`, the registry skips its own raw-argument
approval bind and passes the matched rule name and admission policy digest into
the handler's gate so the single expanded-payload approval still carries full
policy attribution and separation-of-duties enforcement. A tool with a
secret argument is marked `secret_args` and must bind a `gate_payload`
projection; without one, gating it is refused (`secret_args_unprojected`)
rather than store the secret. The full status table is in
[sdk.md](sdk.md#not-supported).

## Approvals in the audit record

A one-time approval binds one exact payload: the tool, the canonical form
of the payload its gate builds (sorted keys, no whitespace, as
`ua_core::canonical` writes it) and the requester. The payload is the
call's arguments unless the tool's handler resolves more: `dispatch_task`
binds the resolved harness, working directory and prompt hash, the relay
binds the exact text and target, and `git_merge_task` binds the head,
branch, target branch and bound repository it resolves at the call. A pass
expires `approval_pass_ttl_hours` after it was approved.

`git_merge_task` without `policy_authorization_id` checks the task, its
worktree and the workspace repository first, then asks for a one-time
approval of `{task_id, force, dry_run, allow_in_flight, branch, head,
target, repo, summary}`, where `head` is the full commit SHA of the task's
branch, `target` the branch merged into, `repo` the task project's bound
`owner/name` (`null` when unbound) and `summary` one line naming the commit
and the target for the approver ("Merge task 7 branch task-7 at commit
0123456789ab into main of example/widgets"). A call whose head, target or
repository differs from a live pass for the same task is refused with
`approval_binding_changed`, naming the changed fields; the refusal is
ledgered as `binding_changed`, the old pass stays unspent and a new
request for the current values is parked. Because the payload is resolved
by the handler, the merge cannot be requested ahead through
`POST /api/approvals/request` (`409`), and a call bound to fail (an unknown
task, a dirty worktree) is refused before a human is asked.

Each approval event carries `payload_sha256`, the SHA-256 of that canonical
payload, so the request, the decision, the use and any refusal can be tied
to one payload without the ledger holding it:

| Event | Carries |
| --- | --- |
| `agent.approval.requested` | `approval_id`, `tool`, `requested_by`, `payload_sha256`, `via` |
| `agent.approval.resolved` | `approval_id`, `tool`, `decision`, `resolved_by`, `transport`, `payload_sha256`; `expires_at` when approved (the expiry under the TTL configured at that moment; a later TTL change applies to the pass from then on) |
| `agent.approval.consumed` | `approval_id`, `tool`, `payload_sha256`, `via` |
| `agent.approval.refused` | see below |

The relay drops a message's text from its approval once decided; its hash
is taken over the payload without the text fields, which still binds the
text through `text_sha256`, so it is the same before and after the
decision. A policy authorization's `recorded` and `consumed` events carry
`payload_sha256` over what it binds: `{"head_sha", "repo", "task_id"}`
(repository in lower case).

A gated call refused because of its approval state appends one
`agent.approval.refused` event. Its `reason` is one of:

| `reason` | When |
| --- | --- |
| `expired` | The pass or policy authorization that covered the call has expired. A one-time pass is reported once, when the gate first finds it expired; the call parks a new request as before. |
| `binding_changed` | An approval exists for this action but the call's arguments, revision or target differ from what it bound (`dispatch_task`, `dispatch_resume`, the relay's send, a policy authorization's task, repository or head). |
| `no_matching_approval` | The call names an approval that does not exist or can no longer be used (`approval_status`: `consumed`, `revoked`), or a resume has no consumed `dispatch_task` approval. |
| `denied` | A human denied exactly this call (or revoked the relay draft's approval). |
| `not_covered` | A policy authorization binds the merge but not this mode of it (`detail`: `force`, `in_flight`). |
| `not_eligible` | The caller may not spend the authorization, or its author is no longer a human identity (`detail`: `self_spend`, `authorizer_not_human`). |

The event names what was refused without carrying it: `tool`,
`requested_by`, and where they apply `approval_id` or `authorization_id`,
`task_id`, `approved_payload_sha256`, `presented_payload_sha256`,
`changed_fields` (the top-level field names that differ, never their
values), `approval_status`, `expired_at`, `detail` and `via`. It never
holds payload content. Each approval event (`requested`, `resolved`,
`consumed`, `refused`) is written to its own organization's ledger
([org-approval-events.md](org-approval-events.md)), so another
organization's labels never enter the default organization's ledger. See
also [approvals.md](approvals.md) for the `#3185` / `#3186` design notes
on optional scoped reusable passes and client-asserted caller provenance.

## The approval queue and organizations

An approval belongs to its requester's organization (the gate caller's
`org_id`), and the queue is scoped to it (`docs/organization.md`, the
approvals family). A gate matches a denial, pass or pending request only
within the caller's organization, so a pass granted in one organization
never satisfies an identical call (same tool, payload and requester label)
in another, and expiry runs per organization. `approval_pending`, the
approval detail and list routes, the Control Center inbox, the session
packet, the evidence report, `platform_object_get` and the anomaly check
show only the reader's organization's approvals. `approval_resolve`, on
every transport (MCP, HTTP, UI, CLI, Slack), answers another
organization's approval exactly as a missing id. Approving needs a human in
the approval's organization; until memberships exist `ua_org::authz` admits
only the default organization's humans (`org_mismatch` otherwise), and the
requester may still deny or revoke its own request in its organization.

A refusal is often decided inside the refused call's write transaction,
which then fails and rolls back. The event is appended with
`ledger::append_surviving`: when the transaction commits it is committed
once with it, and when it rolls back the store appends it again in a
separate small transaction on the same writer before the call returns its
error. The error the caller sees is unchanged.

A call that parks a new request because nothing was decided for it yet is
not a refusal; its record is the `requested` event.

## Profiles

A profile is a capability tier bound to the verified identity and the client
session. `profiles` in the hub config sets each identity's default
(unlisted identities get `developer`, OAuth identities get `oauth_profile`);
**A profile is a permission set, never authority.** It decides which tools a
session sees. Who may act on another agent's work, read every mailbox or
conversation, see the hub's boundaries, or move vault notes comes from
identity (`ua_org::authz`): an operator is a verified caller of kind human
(a `human_identities` label that authenticated as itself), and an agent
explicitly listed in `lifecycle_operators` holds a separate fleet-maintenance
grant (closing, parking and folding tasks, releasing claims and holds,
worktree cleanup, handoff recovery, workflow records, wake handling, skill
registry changes, harness config status, node-queue administration including
node acceptance, and agent and node lifecycle), never operator authority.
Secret and provider-account administration, project repo bindings, harness
config publish, session credential revocation and node command adoption are
for an operator. An unattended routine runs as an agent under its owner's
label and so holds no operator authority; list its label in
`lifecycle_operators` to give it fleet-maintenance rights. An unset
`lifecycle_operators` defaults to `human_identities` for humans only. The
Python hub let the coordinator and operator profiles carry authority; ua-rust
does not. A coordinator agent that read every mailbox to route work cannot do
so any more; organization roles (`docs/organization.md`) are what replace it.

`profile_activate` moves a session to a profile no more privileged than that
default, and a `profile_defaults` overlay (below) can only lower it.

| Profile | Rank | Surface |
|---|---|---|
| `coordinator` | 8 | Every tool. A profile overlay may not demote the last identity configured with it (a lockout guard for config revisions). It grants no authority: moving vault notes and reading every mailbox need an operator (a verified human). |
| `lead` | 7 | The developer surface plus `LEAD_EXTRA_TOOLS` (today all of those are already visible to developer), ranked above it. |
| `approver` | — | The lead surface plus `approval_resolve`: an organization's owner by default (see [organization](organization.md#organization-settings)). It grants no authority: `approval_resolve` still checks the person, the organization and the role. An organization's own profiles cannot extend it. |
| `developer` | 6 | Every tool except approval resolution, config revisions, dispatch cancellation confirm/retry, commits and merges, `notify`, routine changes (`routine_add`, `routine_fire`, `routine_pause`; `routine_list` is visible), vault moves and archive plans, migration manifests (`export_migration_manifest`, `compare_migration_manifests`, also through `export_data`), and profile switching (deny list: new tools are visible). |
| `reviewer` | 5 | Reads and reviews (deny list): no file writes, commits, merges, worktrees, task claims or deletes, delegation, plan management, coordination, cycles, workflows, memory deletes or approvals. May update another agent's claimed task only to release an expired claim. |
| `operator` | 4 | Allow list: approvals, agent token management (human-only for issue/rotate), managed secrets, dispatch cancellation, event log, memory and task reads, run reads (`run_list`, `run_get`) and routine reads (`routine_list`), node listing. |
| `research` | 3 | Allow list: reads, memory, messages, vault, web, task and plan reads, plus listed `plan_manage` actions. |
| `acp-session` | 3 | Allow list (`ACP_SESSION_ALLOWED_TOOLS`): task listing and comments, profile status, session packet, evidence report (no memory tools). The profile of a node session credential, which narrows it further (see [auth](auth.md#session-credentials)). Never assignable: `profile_activate`, config `profiles` / `oauth_profile` and policy `profile_defaults` refuse it, and without a credential's grant it reaches no tool. |
| `remote-vault-curator` | 2 | The remote assistant surface plus vault access confined to `Wiki/` (and the daily journal). |
| `remote-assistant` | 1 | Allow list: memory reads, messages, task listing and the agent actions of `observability_manage`. |
| `public` | 0 | Allow list: task add and list, docs, profile status. |

The lists live in `crates/ua-core/src/profiles.json`; a test fails if a list
names a tool the hub does not register.

Five profiles had other names in the Python hub. Those names are accepted
for compatibility wherever a profile name is read (config `profiles` and
`oauth_profile`, `profile_activate`, `profile_defaults`, `roles`, profile
config revisions, stored session bindings). The hub always reports the
current name, and config revisions store it.

| Current name | Accepted alias |
|---|---|
| `coordinator` | `chief-of-staff` |
| `lead` | `cto` |
| `reviewer` | `steward` |
| `remote-assistant` | `cloud-assistant` |
| `remote-vault-curator` | `cloud-vault-steward` |

## Format

```yaml
version: 1
enabled: true
default_action: allow        # or deny: refuse tools no permission rule matches

# Identity -> profile. Applied only when it lowers the identity's configured
# default profile; it can never widen access.
profile_defaults:
  example_agent: research

rules:
  - name: no-shell-for-bench
    type: tool
    tool: "run_cmd*"           # glob: *, ?, [...]
    action: deny               # allow | deny | require_approval
    roles: [example_bench_agent]
    description: Bench agents do not run shell commands.

  - name: deletes-need-a-human
    type: tool
    tool: "task_delete"
    action: require_approval

  - name: admins-only
    type: role
    tool: "config_revision_manage"
    roles: [coordinator, example_lead_agent]   # profile names or identity labels

  - name: big-budgets
    type: threshold
    tool: "budget_*"
    field: limits.amount      # dotted path into the call arguments
    max: 500
    action: require_approval

  - name: search-rate
    type: rate_limit
    tool: "web_search"
    max_calls: 30             # 1..1000
    window_seconds: 60        # up to 3600

  - name: deploy-spacing
    type: cooldown
    tool: "deploy"
    cooldown_seconds: 300

  - name: project-scope
    type: tool
    tool: "fs_write"
    action: deny
    bind:
      agent: example_agent
      project: example-project
```

A key that is not a setting fails the load: a misspelled `action`, or a rule
that lost its indentation, would otherwise leave the meant setting at its
default. The error names each key by position (`rules[0].aciton`), never its
value, and lists the keys the file and a rule may use. As with any invalid
file, every governed call is refused with `policy_unavailable` until the file
is fixed; `ua doctor` fails the `policy_file` check with that error, and
`system_doctor` reports `MISCONFIGURED`. `bind`, `budgets` and `sync_guard`
refuse unknown keys the same way. Keys under `profile_defaults` and `bands`
are names you choose, not settings.

### Rule kinds

| `type` | Fields | Behaviour |
|---|---|---|
| `tool` | `tool`, `action` | Applies `action` to matching tools. `action` defaults to `deny`. |
| `role` | `tool`, `roles` | Allow-list: callers whose identity label or profile is not in `roles` are refused (`role_denied`). An entry `agent:<label>` names an identity, `profile:<name>` a profile; a bare entry is a profile when it is a profile name (current or legacy), else an identity label, so a label that equals a profile name never stands in for that profile. |
| `threshold` | `tool`, `field`, `max` and/or `min`, `action` | Applies `action` when the argument at `field` is above `max` or below `min` (`threshold_breached`). A missing or non-numeric value refuses the call (`threshold_invalid`). |
| `rate_limit` | `tool`, `max_calls`, `window_seconds` | At most `max_calls` completed calls of the tool by the same caller within the window, counted from the `tool_calls` table (`rate_limited`), including calls of a consolidated tool whose action runs it. Checked after every deny and before any approval is parked. Rule names must be unique among rate-limit rules. |
| `cooldown` | `tool`, `cooldown_seconds` | Minimum gap between two calls of the tool by the same caller (`episode_limited`). |
| `max_calls_per_episode`, `fatigue_band_cap` | `bands`, ... | Accepted and validated, but callers carry no episode here, so a matching rule refuses the call (`episode_limited`). A `cooldown` with `require_episode: true` does the same. |

A rule with no `type` is read as `max_calls_per_episode`, as in the original
hub; always set `type` explicitly.

### Common fields

- `name`: shown in refusals and ledger events.
- `tool`: glob, default `*`. It matches tool names and the `tool:action`
  keys of [consolidated tools](#consolidated-tools).
- `roles`: on kinds other than `role`, a filter; the rule applies only to
  callers whose authenticated agent label or profile is listed.
- `bind`: restricts the rule to a scope. Keys: `agent`, `project`, `task`,
  `company`. Agent bindings match authenticated agents. Project and task
  are read from those agents' active claims. A
  restrictive rule (deny, require_approval, rate limit) still matches when the
  caller has no claim to compare; an allow rule does not.
- `description`: appended to the refusal message.

Deny beats allow: an `allow` match never cancels another rule's deny, an
exhausted rate limit, or a `require_approval`.

### Sync fail-safe guard (`sync_guard`)

Bulk source-replacement operations (currently `fs_index_symbols` replacing
the symbols a view holds under a workspace path, and any future bulk vault, skill-source,
or replica replacement built on `ua_store::sync_guard`) check the number of
live items that would be removed against the source's current live count inside
the same write transaction before any delete runs:

- If **both** `removed > min_removed` (default `10`) **and**
  `removed / current > max_share` (default `0.75`), the replacement is refused
  with `sync_failsafe_refused` and nothing is modified.
- Passing `force: true` overrides a tripped guard and records
  `agent.sync.failsafe_overridden` (actor, timestamp, source, counts, share,
  and thresholds) on the source's organization ledger in the same transaction.
- Thresholds are configured in `config.toml` under `[sync_guard]`
  (`min_removed`, `max_share`, or `UA_SYNC_GUARD_MIN_REMOVED` /
  `UA_SYNC_GUARD_MAX_SHARE`) and may be overridden in the policy file:

```yaml
sync_guard:
  min_removed: 10     # non-negative integer
  max_share: 0.75     # finite float in 0.0..=1.0
```

An invalid `sync_guard` section fails policy loading closed
(`policy_unavailable`).

## Prod-action gate

Tools registered as always gated also check the caller's identity before an
approval pass is looked at, so a pass approved earlier cannot carry a call the
caller is no longer entitled to make:

- anonymous HTTP or MCP callers are refused (`anonymous_prod_action`);
- labels in `revoked_agents` are refused (`agent_revoked`);
- when `agent_scopes` is set, a label must list the action (`merge`,
  `delete`, `deploy`, `restart`, `revoke`, `dispatch`) or the tool name
  (`scope_denied`). An unlisted label has no scope.

```toml
revoked_agents = ["example_retired_agent"]

[agent_scopes]
example_lead_agent = "merge|deploy"
```

`git_merge_task` also accepts a **policy authorization** in place of the
one-time approval: a verified human records with
`policy_authorization_record` that a standing policy covers merging one
exact head of one task in its project's bound repository, with an expiry;
the merge names it as `policy_authorization_id` and spends it. The identity
checks above still run first. See [github](github.md#policy-authorizations).

## Governance controls

The policy file and profiles decide whether a call may run. The governance
controls decide who may take work and over which tasks. They are
`coordination_manage` actions (module docs:
`crates/ua-tools/src/families/governance/`), and every change appends a
ledger event in the same write transaction.

### The claim gate

Task and delegation claims name an agent. `task_claim` and `delegate_claim`
refuse every person caller, a hub owner included (`agent_claim_required`,
`agent_identity_required`); an operator moves work through `task_update` and
the governance tools instead.

One check, `claim_block`, runs inside the write transaction of every path
that hands out work: `task_claim` (renewals too), `task_update` into
`doing`, `dispatch_task`, `dispatch_resume`, every node enqueue
(`node_dispatch`, `node_command_start`, a node-routed dispatch, checked
before any approval is asked for), `node_claim` and, for the agent part,
`plan_step_claim`. It refuses with a stable reason code:

| Code | When |
|---|---|
| `agent_paused`, `agent_terminated`, `agent_retired` | The agent that would hold the work (the claimant, the dispatch target, or the node's owner) is in that state. |
| `task_held` | The task is a member of an active subtree hold. A live renewal by the current claimant passes. |
| `task_parked` | The task is parked or folded into a parked root (`queue_park`, see [continuity](continuity.md#queue-closure)). Unpark it first. |

`node_claim` refuses a stopped owner after its sweep has committed, and skips
a held task's items, which stay queued until the hold is released.

### Agent lifecycle

| Action | Who | Effect |
|---|---|---|
| `agent_state`, `agent_states` | Anyone | Read the state (`active` when never changed) and owner of record. |
| `agent_pause` (`agent`, `reason`) | An operator, or the agent itself | New work is refused. Live dispatch runs are cancelled (the `dispatch_cancel` path) and claimed node items flagged for the node; queued node items stay queued. |
| `agent_resume` (`agent`) | An operator, or the agent if it stopped itself | Back to `active`. Cannot undo a retirement. A stop an operator imposed is recorded (`imposed_by`) and survives the agent's own later transitions: an operator pause followed by a self-terminate still needs an operator to resume. |
| `agent_terminate` (`agent`, `reason`) | An operator, or the agent itself | As pause, and the agent's `doing` claims return to `open` and its queued node items are cancelled. |
| `agent_retire` (`agent`, `reason`, `owner`) | Lifecycle operators only | Refused while the agent holds `doing` claims. Revokes its `agent_tokens` rows and OAuth sign-ins; the HTTP adapter refuses its static token too. |
| `agent_unretire` (`agent`) | Lifecycle operators only | Back to `active`; re-issues nothing. |
| `agent_forget` (`agent`, `reason`) | Lifecycle operators only | Refused unless the agent is retired. Deletes its agent row, lifecycle row and profile bindings so the label can be registered again; its sessions, notes and revoked tokens stay as history in its organization. |

Every action works in the caller's organization, on a label local to it
([organization.md](organization.md#3-names-are-local-to-one-organization-and-one-resource-type)).
A label hub configuration names is the default organization's, and refused
elsewhere (`label_reserved`). `agent_retire` and
`agent_forget` take `any_org=true` for hub recovery by a hub owner
(`hub_owner_required` for anyone else, a `lifecycle_operators` agent
included), with `org_id` and `agent_id` in place of
`agent`: a label is refused (`ambiguous_target`), because another organization
may hold it too. That agent is retired or forgotten in its own organization, and
the answer for another organization's is only `{agent_id, org_id, changed,
retired or forgotten, hub_recovery}`.

An operator is a `lifecycle_operators` identity (default: the human
identities) or a human. Each result lists `stops` with an honest `control`
(`confirmed`, `requested`, `released`, `unsupported` for a self-picked-up
claim the hub has no process for).

### Task holds and claim release

`task_hold` (`root_task_id`, `mode`, `reason`, `release_policy`) holds a task
and its subtree as snapshotted at hold time. `pause` holds; `cancel` also
cancels the members' live dispatch runs and queued or claimed node items,
each under its own authority (the run's agent or an operator; the item's
requester, node agent, task claimant or an operator); `resume` releases;
`restore` releases once every run the cancel stopped has closed.
`release_policy: after_active_runs_finish` releases the hold by itself once
nothing in the subtree is running. Holding needs `task_update` in the
caller's profile; releasing needs the hold's creator or an operator, verified
either way (an unverified caller's `actor` names nobody).
`task_holds` and `task_hold_get` read.

`task_claim_release` (`task_id`, `expected_claimant`, `reason`,
`expected_run_id`, `expected_claimed_at`) lets an operator release another
agent's live claim. It is fenced on the claimant, the run and the claim
generation, refuses a done or cancelled task and a task with a live dispatch
run, and returns a `doing` task to `open`.

### Work proposals and project bindings

An agent files `work_proposal_file` (optional `goal` of at most 2000
characters, plus 1-50 items `{title, notes, scope: {repo, files}, priority,
planned_run?}`); a human decides each item with `work_proposal_decide`
(approve, with optional edits, or reject). An item's optional `planned_run`
carries `{agent, node, backend, cwd, timeout_s}` validated with the same
argument rules as `dispatch_task` (slug, node name, non-internal backend,
safe absolute POSIX path, timeout 1-21600 s, default 3600 s) and is included
in the item's frozen `contract_digest` when present (items without a planned
run keep the 3-field `{notes, scope, title}` digest byte for byte). Because
`node_prompt` truncates task notes at 8000 characters, any planned-run item
whose composed contract block would exceed 8000 characters is refused at
filing and after edits so its trailing markers are never cut. Each approved
item becomes one task whose notes start with the contract block: the item
notes, the markers carrying its frozen contract digest (and `[planned_run:
…]` when present), and a closing `[end contract]` line. Approving an item
with a planned run also sets the spawned task's `next_owner` to
`planned_run.agent` and `worktree_path` to `planned_run.cwd` in the same
transaction, without claiming or dispatching it; a hub owner may also approve
one start of it for the plan's lead ([plan-starts.md](plan-starts.md), off by
default). Editing an item on approval
(including changing or clearing `planned_run`) re-freezes `contract_digest`
while keeping `filed_digest` unchanged. `task_claim`, `task_update` into
`doing`, `dispatch_task` (local and node-routed), `dispatch_resume` and every
node enqueue bound to the task re-check the whole block and refuse a drifted
task with `contract_mismatch`. The block is the work order: text appended
after `[end contract]` (a claim line, a progress note) passes the check but
is commentary, and a prompt the hub builds from the task carries the block
only. Only a verified human caller decides (the `approval_resolve` rule); an
`approver` argument grants nothing and must name the caller.
`work_proposal_withdraw` (the proposer, before any decision),
`work_proposal_get`, `work_proposal_list` and `work_proposal_recover`
complete the set. Over HTTP, `GET /api/work-proposals` (query `status`,
`proposer`, `limit`) and `GET /api/work-proposals/{id}` read through
`coordination_manage` with the Python hub's shapes
(`crates/ua-server/src/proposals_api.rs`).

`project_repo_bind`, `project_repo_unbind`, `project_repo_get` and
`project_repo_list` bind a project stream to a normalized `owner/name`
repository on an allowed forge host. The binding is the repository a task's
CI checks are verified against and the repository merges and policy
authorizations name, and it is not approval-gated, so bind and unbind are for
an operator, a verified human (`operator_required` otherwise; a lifecycle
operator does not qualify), and are attributed to that caller; `bound_by` / `unbound_by`, when given, must name
it. Get and list are open.

### Maintenance tools

`cleanup_stale_worktrees` (`max_idle_days`, default 7 and at least 1;
`dry_run`, default true) reports stale task worktrees under the workspace's
`.worktrees/` (task `done` or deleted, or idle; a `blocked` task's worktree is
stale only once idle) and, when a human or lifecycle operator asks with
`dry_run=false`, removes only those with no uncommitted changes, no untracked
files and no ignored files (`git worktree remove` would delete an ignored
`.env` without asking) whose branch the base branch already contains, with
`git worktree remove` and never `--force`. A worktree a running process
uses is never stale; the process table is read from `/proc` on Linux and
through `proc_pidinfo` on macOS, and where it cannot be read every worktree
is kept.
`audit_triage_tasks` runs `security_audit` and files one deduplicated task
per group of findings; a clean audit files nothing.

## Outbound egress and third-party transports

Every outbound HTTP call from the hub goes through `ua_ingress::Outbound` with
a named destination `Policy` (`docs/ingress.md`), so destination classes,
private-network / cloud-metadata blocks, redirects, timeouts, and body caps are
enforced in one place.

A guard keyed only on source identifiers (`Client::builder(`) is defeated by a
dependency that opens connections on the caller's behalf — the same class of
evasion as aliasing a guarded module (`use ua_store::ledger as L`).
`crates/ua-ingress/tests/it/ingress_guard.rs` therefore enforces both source and
dependency ratchets (`ALLOWED_EGRESS_DEPS` over `Cargo.toml` manifests and
`ALLOWED_TRANSITIVE_EGRESS` over resolved third-party dependencies).

Any vendor SDK, analytics client, or telemetry exporter that brings its own
HTTP/gRPC transport is a **red-tier egress decision**:

- Preferred path: disable the dependency's built-in client features (for
  example `opentelemetry-otlp` with `default-features = false`) and inject
  `ua_ingress::Outbound` behind a named `Policy`.
- Exception path (only with explicit operator approval): record the dependency
  in `ALLOWED_EGRESS_DEPS`, name the destination class here in `docs/policy.md`,
  and state how credentials / bearer tokens are scoped and prevented from
  reaching loopback, private-network, or metadata endpoints.

## Config revisions

`config_revision_manage` keeps append-only revisions of the policy file, the
profile mapping, and the approval rules, each with a SHA-256 content hash.
Actions: `list`, `show`, `diff`, `capture`, `commit`, `rollback`. A `commit`
that changes the file and every `rollback` need a one-time approval from a
human other than the requester; the file is then written atomically
(temporary file and rename). See the module docs in
`crates/ua-tools/src/config_revisions.rs`.

## Direct `event_log` reader guard

`org_guard` (`crates/ua-core/tests/it/org_guard.rs`) ratchets who each ledger row
is written for. Beside it, `event_log_reader_guard`
(`crates/ua-core/tests/it/event_log_reader_guard.rs`) enforces a two-way
allow-list of production SQL-read-bearing string literals in `crates/*/src`
that reference the bare identifier `event_log` at a word boundary — including
`FROM event_log`, `JOIN event_log`, comma joins (`FROM tasks t, event_log e`),
quoted `"event_log"`, `main.event_log`, and `(event_log)` — excluding
`#[cfg(test)]` items, `#![cfg(test)]` files, and out-of-line `#[cfg(test)] mod`
files. Adding an unlisted direct read or increasing a file's count fails CI
until audited and recorded; deleting a direct read fails CI until its entry or
count is tightened.

A separate test in the same integration test file
(`no_production_code_calls_unfiltered_ledger_query`) forbids non-test
production calls or imports of unfiltered `ledger::query`, `ledger` module
aliases (`ledger as ...` / `ledger::{self as ...}`), glob imports
(`ledger::*`), and any `ledger::query_filtered` reference outside its two-way
allow-list (`ALLOWED_QUERY_FILTERED_CALLERS`, currently `EventReader::query` in
`ua-tools/src/families/events.rs`).

Limits of the static scan:
- The SQL scan inspects one string literal at a time, so SQL assembled across
  concatenated literals (`concat!`, `format!`, or `+`) is out of scope.
- Counts are tracked per file, so rewriting an existing read inside a listed
  file still requires diff review.
- `UPDATE event_log` and `DELETE FROM event_log` are out of scope because the
  ledger's append-only SQLite triggers refuse them.

Every allow-list entry names one or more reasons from the closed five-value
vocabulary (mixed files list every kind they rely on, and explain each group in
`reason`):

| Reason | Meaning |
|---|---|
| `scoped` | Carries `org_id = ?`, `VISIBLE_EVENT`, or joins from an org-scoped table (`message_index` filtered by `org_id = ?`). |
| `namespaced` | Keyed by an identifier that cannot cross organizations by construction (for example `ledger_conversation(&org, &cid)` or a verified caller-label throttle in a hub-only family), naming the construction. |
| `after-auth` | Reads by an unguessable or owning-row identifier only after an authorization check on the owning row, naming the check (for example `build_receipt` -> `run_object(conn, org, run_id)`). |
| `hub-wide` | Must see hub-wide ledger metadata (for example `MAX(seq)` as a stream cursor anchor before `EventReader` / `event_log_query` filters rows, or the global chain tip hash). |
| `hub-internal` | Store, importer, backup, migration, or CLI path that never takes a tenant caller. |

## Policy presets and per-organization layering (design — #3073)

> **Status: design note (amended after CTO review); operator red-tier go
> recorded 2026-12-16 for P1–P3.** This PR carries the design note and P1
> (see §6); P2 and P3 follow in separate PRs. No runtime policy code changes
> without each slice's own review and exact-head go.

Today a hub loads one hub-wide `policy_file` (`crates/ua-tools/src/policy.rs`),
requires operators to hand-author every rule, and keeps the red-tier path
list as a hardcoded regex (`RED_TIER_PATTERNS` in
`crates/ua-tools/src/families/cycles.rs:205`). This design adds three
auditable presets, a monotonic tightening rule, a per-organization policy
layer that agents cannot weaken, and a privacy-preserving `run_cmd` decision
digest.

### 1. Named presets (`observe`, `balanced`, `locked`)

A policy file may declare a top-level `preset:` key (`observe`, `balanced`, or
`locked`). At load time the parser expands the preset into a deterministic
baseline before merging any explicit `rules:` or `profile_defaults:`. An
unknown preset name fails closed (`policy_unavailable`).

#### `observe` — audit baseline (lowest friction)

Keeps `default_action: allow`, preserves every built-in always-gated tool and
prod-action check, adds only runaway abuse guards, and relies on
`agent.gateway.decision` for audit visibility:

```yaml
version: 1
preset: observe
# Expands to:
default_action: allow
rules:
  - name: preset-observe-web-search-rate
    type: rate_limit
    tool: "web_search"
    max_calls: 60
    window_seconds: 60
  - name: preset-observe-notify-rate
    type: rate_limit
    tool: "notify"
    max_calls: 30
    window_seconds: 300
  - name: preset-observe-dispatch-rate
    type: rate_limit
    tool: "dispatch_task"
    max_calls: 20
    window_seconds: 600
```

#### `balanced` — recommended default for autonomous engineering fleets

Keeps `default_action: allow` for normal read/write iteration, requires
one-time human approval on destructive, external-effect, or red-tier-path
mutations, and tightens execution rates:

```yaml
version: 1
preset: balanced
# Expands to:
default_action: allow
rules:
  - name: preset-balanced-approve-destructive
    type: tool
    tool: "*_delete"
    action: require_approval
  - name: preset-balanced-approve-git-merge
    type: tool
    tool: "git_merge_task"
    action: require_approval
  - name: preset-balanced-approve-config-commit
    type: tool
    tool: "config_revision_manage:commit"
    action: require_approval
  - name: preset-balanced-approve-config-rollback
    type: tool
    tool: "config_revision_manage:rollback"
    action: require_approval
  - name: preset-balanced-approve-relay
    type: tool
    tool: "relay_manage"
    action: require_approval
  - name: preset-balanced-approve-dispatch
    type: tool
    tool: "dispatch_task"
    action: require_approval
  - name: preset-balanced-approve-red-tier-paths
    type: path_guard          # proposed rule kind; see §3 below
    tool: "fs_write"
    paths: "@red_tier"        # built-in set matching cycles.rs RED_TIER_PATTERNS
    action: require_approval
  - name: preset-balanced-run-cmd-rate
    type: rate_limit
    tool: "run_cmd"
    max_calls: 60
    window_seconds: 60
  - name: preset-balanced-fs-write-rate
    type: rate_limit
    tool: "fs_write"
    max_calls: 120
    window_seconds: 60
  - name: preset-balanced-web-search-rate
    type: rate_limit
    tool: "web_search"
    max_calls: 30
    window_seconds: 60
  - name: preset-balanced-notify-rate
    type: rate_limit
    tool: "notify"
    max_calls: 15
    window_seconds: 300
```

#### `locked` — deny-by-default posture for untrusted or read-heavy sessions

Sets `default_action: deny`, explicitly allows read-only inspection and
coordination plus the dispatch stop/cancel controls (an operator must remain
able to stop runs), gates workspace/task/memory mutations behind human
approval, and denies shell execution, run-starting dispatch, outbound web
access, and merges outright:

```yaml
version: 1
preset: locked
# Expands to:
default_action: deny
rules:
  - name: preset-locked-allow-reads
    type: tool
    tool: "task_list"
    action: allow
  - name: preset-locked-allow-memory-reads
    type: tool
    tool: "memory_search"
    action: allow
  - name: preset-locked-allow-memory-get
    type: tool
    tool: "memory_get"
    action: allow
  - name: preset-locked-allow-context-pack
    type: tool
    tool: "context_pack"
    action: allow
  - name: preset-locked-allow-fs-reads
    type: tool
    tool: "fs_read"
    action: allow
  - name: preset-locked-allow-fs-list
    type: tool
    tool: "fs_list"
    action: allow
  - name: preset-locked-allow-fs-search
    type: tool
    tool: "fs_search"
    action: allow
  - name: preset-locked-allow-output-read
    type: tool
    tool: "tool_output_read"
    action: allow
  - name: preset-locked-allow-git-diff
    type: tool
    tool: "git_diff_staged"
    action: allow
  - name: preset-locked-allow-agent-activity
    type: tool
    tool: "agent_activity"
    action: allow
  - name: preset-locked-allow-agent-context
    type: tool
    tool: "agent_context"
    action: allow
  - name: preset-locked-allow-agent-list
    type: tool
    tool: "agent_list"
    action: allow
  - name: preset-locked-allow-agent-token-list
    type: tool
    tool: "agent_token_list"
    action: allow
  - name: preset-locked-allow-messages
    type: tool
    tool: "message_*"
    action: allow
  - name: preset-locked-allow-dispatch-kill-switch
    type: tool
    tool: "dispatch_kill_switch"
    action: allow
  - name: preset-locked-allow-dispatch-cancel
    type: tool
    tool: "dispatch_cancel"
    action: allow
  - name: preset-locked-allow-dispatch-confirm-cancellation
    type: tool
    tool: "dispatch_confirm_cancellation"
    action: allow
  - name: preset-locked-allow-dispatch-retry-cancellation
    type: tool
    tool: "dispatch_retry_cancellation"
    action: allow
  - name: preset-locked-approve-writes
    type: tool
    tool: "fs_write"
    action: require_approval
  - name: preset-locked-approve-task-writes
    type: tool
    tool: "task_add"
    action: require_approval
  - name: preset-locked-approve-task-updates
    type: tool
    tool: "task_update"
    action: require_approval
  - name: preset-locked-approve-memory-writes
    type: tool
    tool: "memory_save"
    action: require_approval
  - name: preset-locked-deny-shell
    type: tool
    tool: "run_cmd*"
    action: deny
  - name: preset-locked-deny-dispatch-run
    type: tool
    tool: "dispatch_run"
    action: deny
  - name: preset-locked-deny-dispatch-task
    type: tool
    tool: "dispatch_task"
    action: deny
  - name: preset-locked-deny-merge
    type: tool
    tool: "git_merge_task"
    action: deny
  - name: preset-locked-deny-relay
    type: tool
    tool: "relay_manage"
    action: deny
  - name: preset-locked-deny-web
    type: tool
    tool: "web_*"
    action: deny
  - name: preset-locked-message-rate
    type: rate_limit
    tool: "message_send"
    max_calls: 20
    window_seconds: 60
```

### 2. `preset:` key semantics — monotonic tightening only

Explicit settings alongside `preset:` may only **tighten** the preset's
posture, never weaken it:

| Field | Allowed with `preset:` | Refused at load time (`policy_unavailable`) |
|---|---|---|
| `enabled` | `true` (default) | `enabled: false` when `preset:` is set |
| `default_action` | Same as preset, or tighter (`allow` → `deny`) | Loosening `locked`'s `deny` to `allow` |
| `rules` (`tool` / `path_guard`) | Any `deny` or `require_approval` rule; an `allow` rule only when its tool pattern cannot match a tool the preset denies or gates (§2.1) | Overriding a preset `deny` or `require_approval` rule with `allow`, or any explicit rule named with the `preset-*` prefix |
| `rules` (`rate_limit` / `cooldown`) | Additional limits or stricter bounds (all matching limits run; the tightest cap fires) | Reusing a `preset-*` rule name to raise `max_calls` or lower `cooldown_seconds` |
| `profile_defaults` | Lowering a profile ceiling (existing lower-only invariant) | Raising a profile ceiling (already refused by `overlay_profile`) |

**2.1 One precedence-independent rule for explicit `allow`.** An explicit
`allow` rule (`tool`, `role` or `threshold`) is accepted only when its `tool`
pattern cannot match any tool matched by a preset `deny` or `require_approval`
rule: a literal tool name is checked against the preset's compiled globs, and
a glob is checked by pattern intersection (two patterns overlap when some
tool name matches both). If it can overlap, the file is refused at load
(`policy_unavailable`). Explicit `allow` rules for tools the preset neither
denies nor gates stay accepted, including under `locked`.

Reserve the `preset-*` rule-name prefix for expanded preset rules: any
explicit rule whose name starts with `preset-` is refused at load
(`policy_unavailable`). Additional `rate_limit` / `cooldown` rules only add
limits (all matching limits run and the tightest bound fires), so they can
only tighten. `ua doctor` and `config_revision_manage:show` display both the
declared `preset` and the expanded rule count.

### 3. Unifying red-tier paths as a policy rule (`path_guard`)

Today red-tier path detection lives only in `RED_TIER_PATTERNS` inside
`crates/ua-tools/src/families/cycles.rs:205`. Moving that table into a shared
`ua_core::safety::RED_TIER_PATTERNS` constant and adding a `type: path_guard`
policy rule lets autonomous cycles and live path-carrying tool calls (for
example `fs_write`) enforce the same boundary:

- `paths` accepts either `"@red_tier"` (the built-in pattern set) or an
  explicit list of path globs/regexes.
- The evaluator inspects normalized workspace-relative path arguments
  (`path`, `file_path`, `files`) after canonicalizing `..` segments so path
  traversal cannot dodge the match.
- **Scope: path-carrying tools only.** A `path_guard` rule matches a tool
  call only when the call carries one of those path arguments; a tool with
  no path argument is never matched. `git_merge_task` is one such tool
  (`MergeArgs` has `task_id`, `force`, `dry_run`, `allow_in_flight`,
  `policy_authorization_id` — no path) and is already `always_gated` behind a
  one-time human approval per merge, so its boundary stays that always-gated
  approval and the plain `tool: git_merge_task action: require_approval`
  rule in the presets; `path_guard` does not apply to it.
- `action` is restricted to `require_approval` or `deny` (`allow` is rejected
  at parse time).

### 4. Per-organization policy layer (agents cannot loosen)

Multi-organization hubs need per-organization tightening without allowing any
tenant or agent to weaken the hub operator's floor:

- **Two-layer evaluation (strictest wins).** Every governed call evaluates the
  hub-wide baseline policy first and the caller's organization policy second.
  - Action lattice: `deny` > `rate_limit` / `cooldown` > `require_approval` >
    `allow`. The combined decision is `max(hub_decision, org_decision)` — an
    organization policy can deny or require approval for a call the hub allows,
    or add tighter rate limits/cooldowns, but can never allow what the hub
    denies or bypass a hub approval gate.
  - `profile_defaults` combines by `min(hub_overlay, org_overlay)` (lower-only
    across both layers).
  - Neither layer may carry `enabled: false` to disable the other.
- **Per-org selector and storage.**
  - **Primary (multi-org / hosted):** per-org policy YAML lives in an
    org-scoped revision store managed exclusively through
    `config_revision_manage`, scoped to `caller.org_id`.
    **`config_revision_manage` scope decision:** today the tool is hub-global
    (`config_revisions.rs:481` writes every revision with `DEFAULT_ORG`).
    P3 extends it with an organization dimension rather than adding a second
    store: a new revision kind `org_policy` is stored per
    `(org_id, revision)`, and `commit` / `show` / `rollback` act on
    `caller.org_id` for that kind. The existing hub-global kinds (`policy`,
    `profile`, `approval_rule`) stay hub-global and `default`-only: a caller
    in another organization gets the same refusal as a missing revision and
    cannot read, commit or roll back the hub's history. For `org_policy`, only
    a verified human `org_owner` of that organization (or the hub operator in
    `default`) may approve a `commit` or `rollback`, and a person session of
    another organization gets `not_found`; `show` lists that organization's
    revisions only. `rollback` targets an existing revision of the same
    organization. Agent callers are refused `role_denied` before any approval
    can be finalized, so no agent can loosen its own organization's policy.
    Changing an existing red-tier tool's scope means P3 carries its own
    approval line and exact-head go.
  - **Optional self-hosted GitOps overlay:** a hub config key
    `org_policy_dir = "~/.config/ua/policies.d"` resolves
    `<org_policy_dir>/<org_id>.yaml`. **Ownership and path rules:**
    `org_policy_dir` is owned by the hub operator (directory mode `0700`,
    files `0600` or `0644`, not writable by agents or the hub process); the
    hub reads exactly one file per organization, where `<org_id>` is validated
    against the registry's id character set (ASCII letters, digits, `-` and
    `_`; no `/`, `..` or NUL). The resolved path is canonicalized and must
    still sit directly under the canonical `org_policy_dir`; a symlink
    escaping the directory, any other filename, or an unreadable file fails
    that organization closed (`policy_unavailable`). If both a file overlay
    and a DB revision exist for an org, both apply under the same
    strictest-wins intersection.
  - **Fail-closed semantics:** if an organization has a configured policy file
    or active DB revision that is unreadable, unparseable, or invalid, every
    governed call in that organization is refused `policy_unavailable` while
    other organizations continue unaffected. An organization with no org-layer
    policy configured inherits the hub baseline.
- **Audit prerequisite (`#3100`, fixed by `#409` at `6e44c730`).**
  `record_decision_routed` (`crates/ua-tools/src/registry.rs:1451`) appended
  `agent.gateway.decision` events to `DEFAULT_ORG` instead of `caller.org_id`.
  `#409` fixes it so every organization audits its own policy denials in its
  own ledger stream without cross-org leakage; P3 builds on that fix and its
  landing is a precondition for the per-org layer.

### 5. `run_cmd` decision logs: command hash recommendation

Gateway decision events (`agent.gateway.decision`, `registry.rs:1419`)
intentionally omit raw tool arguments so secrets passed on a command line
never reach the append-only ledger. For `run_cmd` denials, operators still
need to recognize repeated blocked commands without recording command text.

- **Do not log raw command text** (leaks tokens, file paths, and prompts into
  an immutable ledger).
- **Do not log an unkeyed `SHA-256(command)`** (short shell commands like
  `cat .env` or `printenv` are trivially reversed by a small dictionary, and an
  identical hash across organizations leaks that two tenants ran the same
  literal command).
- **Recommended shape:** when `tool == "run_cmd"`, add two non-secret fields
  to `agent.gateway.decision`:
  1. `command_program`: the parsed executable basename only (e.g. `"cargo"`,
     `"git"`, `"curl"` — no flags, paths, or arguments).
  2. `command_hmac_sha256` (optional): **32 lowercase hex characters — the
     first 16 bytes (128 bits) of** `HMAC-SHA256(subkey, org_id || 0x00 ||
     normalized_argv)`, where `subkey = HKDF-SHA256(ikm = managed_secret_key,
     salt = b"ua-audit-v1", info = org_id)` (the info string is the UTF-8
     organization id, so each organization has its own subkey). The field is
     omitted when `managed_secret_key` is not configured. **Rotation:**
     rotating `managed_secret_key` changes every subkey, so digests before and
     after a rotation do not correlate; an operator who needs continuity
     across a rotation keeps the old key available for the comparison window.
     Keying per-hub and domain-separating by `org_id` lets an operator
     correlate repeated denials inside one organization without exposing
     command text, enabling dictionary reversal, or correlating across
     organizations.

### 6. Implementation sequence (red tier — awaiting operator go)

No code is included in this design PR. Once approved by the operator, code
lands in four small, reviewable slices:

1. **P0 (`#3100`, red tier — PR `#409` at `6e44c730`):** scope
   `agent.gateway.decision` to `caller.org_id` in `registry.rs:1451` with
   two-org audit tests.
2. **P1 (red tier):** add `preset: observe | balanced | locked` expansion and
   monotonic tightening validation in `crates/ua-tools/src/policy.rs`, plus
   `ua doctor` and `config_revision_manage:show` reporting (`preset` and the
   expanded rule count). P1 expands the presets' `tool` and `rate_limit`
   rules; `balanced`'s `path_guard` rule joins when P2 adds that rule kind.
3. **P2 (red tier):** extract `RED_TIER_PATTERNS` to `ua-core`, add
   `type: path_guard` rules to `policy.rs`, and wire `command_program` +
   keyed `command_hmac_sha256` into `run_cmd` decision events.
4. **P3 (red tier):** add the per-org policy layer (`org_policies` revisions
   via `config_revision_manage` + optional `org_policy_dir`) with strictest-wins
   intersection and two-org tests proving agents cannot loosen org policy.
