# Standing dispatch grants and the dispatch picker

Status: **design, nothing in this document is built.** Hub task #2918, a
cutover blocker under #2701. The direction is decided: headless executors
move onto ua-rust dispatch ([dispatch.md](dispatch.md), [nodes.md](nodes.md)),
and the Python executor daemon is retired at the switch. ua-rust gets no
compatibility slice for the Python daemon's `run_history` or `failure_pair_*`
actions. This document designs the one piece that is still missing: a way to
run approved work **unattended** without weakening the approval rule.

This is a change to an approval gate, so it is red tier. The owner reads this
design, and later the diff, before anything merges.

## The problem

Today the fleet's headless executors (a Codex and an agy executor on the hub
host, an agy executor on the desktop) poll the `dispatch-ready` lane, claim a
task and run a CLI agent on it with no human in the loop. Standing autonomy
for claimed tasks is a fleet rule.

ua-rust can already launch those CLIs: a `[harnesses.<name>]` table covers
the argv template, environment allowlist, provider account, quota patterns,
lease and fence, and node routing covers a run on another machine. What it
cannot do is start a run **without a human**:

- `dispatch_task` always needs a one-time human approval of the exact
  resolved run ([dispatch.md](dispatch.md#the-approval-covers-what-runs)).
- Owner decision D1 ([executor.md](executor.md)) makes every approval a fresh
  passkey assertion bound to the approval id and payload hash.
- Nothing in the hub picks work: a caller has to call `dispatch_task`.

Moving the executors as they stand would put the owner in front of every
run. Dropping the approval for executor runs would undo D1. A grant is the
middle ground.

## What already exists to build on

| Piece | What it gives |
|---|---|
| Policy authorizations ([github.md](github.md#policy-authorizations)) | The precedent: a verified human records a bounded, expiring, revocable standing authorization that a gated tool spends in place of a one-time approval. The identity checks still run first. |
| Work proposals ([policy.md](policy.md#work-proposals-and-project-bindings)) | A human approves each work item. The task it spawns carries a frozen contract digest, and `dispatch_task` re-checks it (`contract_mismatch`). The approved item is the "what". |
| Project bindings | A project's bound repository. |
| Provider accounts and quota status ([dispatch.md](dispatch.md#provider-accounts)) | Billing type, rate-limit state, and refusal of an API-key passthrough on a subscription account. |
| Idle-session wake grants ([nodes.md](nodes.md#idle-session-wakes)) | A human grant that lets the hub act later within a budget (debounce, hourly caps, breaker). |
| Autonomous cycles | Budgets, a kill switch and one-time approvals for `pr` and `completed`, but "nothing runs a cycle without a caller". A granted run can drive a cycle. The grant does not replace the cycle's own gates. |
| Routines scheduler | A once-a-minute tick in `ua serve`, opt-in by config, idempotent per tick. The picker copies the pattern. |
| Node queue | Claim, lease, fence and receipt for a run on another machine. |

## The grant

A **dispatch grant** is a verified human's standing authorization for one
agent to have tasks of a defined class dispatched to one harness (or one
node backend) without a per-run approval, within limits, until it expires
or is revoked.

Every party a grant names is bound by its **immutable id**, never by a name
([organization.md](organization.md#2-identifiers-are-immutable-a-name-is-not-an-identity)).
A rename changes nothing. A re-enrolment, a rebind or a change of authority
makes the grant unusable (below), and a human has to issue a new one.

### Fields

| Field | Meaning |
|---|---|
| `id` | Grant id (`dg-<ulid>`). |
| `org_id` | The organization the grant belongs to. Every check runs inside it, and a grant is never visible to or spendable from another organization. |
| `issuer_user_id` | The `user_id` of the verified human who issued it, taken from the issuing credential. A name or an `issued_by` argument grants nothing. |
| `agent_id` | The executor agent the runs are dispatched as, by id. The agent's label is recorded for display only. The agent must be active; the claim gate (paused, terminated, retired) still applies to every run. |
| `harness` or `node_id` + `backend` | Exactly one target. A node is bound by `node_id`, never by node name. |
| `launch_digest` | SHA-256 over the **effective** launch profile at grant time (see below). A change makes the grant unusable (`grant_binding_changed`) until a human issues a new grant. |
| `repo_bindings` | The exact project-to-repository bindings the grant covers: a list of `{project, repo, binding_rev}`, where `binding_rev` is the binding's revision when the grant was issued. Each project must have a binding when the grant is issued (`project_unbound`). |
| `lanes` | Always `["dispatch-ready"]` in v1. |
| `max_runs_per_day`, `max_concurrent` | Per-grant limits, defaults 20 and 1. The same ceilings also apply per agent across all of its grants (see [Limits](#limits)). |
| `max_consecutive_failures` | Default 3. When reached, the grant moves to `suspended` until a human resumes it. |
| `expires_at` | Default 24 hours after issue, at most 7 days. There is no auto-renewal. |
| `policy_ref` | A short reference to the standing policy or decision, never conversation text. |
| `payload_sha256` | SHA-256 over the canonical grant payload: every field above except `id` and the state fields. This is the payload that the issuing assertion signs ([D1 for grants](#d1-for-grants)). |
| `human_proof` | The passkey assertion that issued the grant: credential id, `authenticatorData`, signature and `clientDataJSON` hash, with the challenge bound to `id` and `payload_sha256`. |
| `state` | `active`, `suspended`, `expired` or `revoked`. |

v1 has no "any task in the project" mode. A task is eligible only when it
was spawned from an approved work-proposal item and its contract block is
intact, because the contract is the only place a human approved the work
itself. A broader mode would be a later design change with its own owner
read, not a grant option.

**The effective launch profile.** `launch_digest` covers what would really
run, after provider fallback, not the harness the caller names:

- For a harness: `argv`, `program`, `env_allowlist`, `env` digests,
  `env_denylist`, `path_prepend`, `stdin`, `provider_account`, `timeout_s`
  and `pass_agent_token`, plus `provider_fallback` and
  `provider_fallback_cross_billing`.
- For a node: `node_id`, `backend`, the node's reported `code_sha`, and a
  digest of the backend and harness entries the node advertised when the
  grant was issued.

Provider fallback never reroutes a granted run. When the bound account
cannot take the run, the dispatch is refused (`grant_reroute_refused`)
instead of switching to another harness or account that the grant does not
name. The picker backs off until `rate_limited_until`.

**What makes a grant unusable.** The grant check refuses, with
`grant_binding_changed` and the reason, when any of these holds:

- The issuer is no longer a configured human identity of the organization,
  or the passkey that issued the grant has been revoked.
- `agent_id` no longer resolves to an active agent, or the label now
  resolves to a different id.
- A project's binding was unbound, or rebound to any repository (its
  `binding_rev` moved), even back to the same one.
- The current effective launch profile hashes to anything other than
  `launch_digest`. For a node this includes a re-registration that changes
  its backends or harnesses, a new `code_sha`, and a retire, forget or
  reassign. These are the same events that void a node's acceptance
  ([nodes.md](nodes.md#device-acceptance)).

The grant itself is not rewritten. It stays `active` but cannot be spent,
`dispatch_grant_list` shows the reason, and the human revokes it and issues
a new one.

### Tools

| Tool | Caller | Effect |
|---|---|---|
| `dispatch_grant_issue` | A verified human, with a fresh passkey assertion bound to the grant's `id` and `payload_sha256` ([D1 for grants](#d1-for-grants)) | Records a grant. It refuses: an issuing credential that is the `agent` itself (`self_grant`); a missing project binding (`project_unbound`); a subscription account whose harness passes an API key (`subscription_api_key_passthrough`, as dispatch does); an expiry over 7 days; and any limit above the agent-wide ceilings. |
| `dispatch_grant_list` | Any caller in the organization | Grants with their state, counters (runs today, in flight, consecutive failures), and the reason for any suspension or unusable binding. |
| `dispatch_grant_revoke` | A verified human | Revokes the grant. No new run starts under it, and queued node items are cancelled. A running run is not killed: its lease runs out normally, and `dispatch_cancel` stays available. |
| `dispatch_grant_resume` | A verified human, with a fresh assertion bound to the grant's `id` and `payload_sha256` | Resumes a `suspended` grant. A grant with a changed binding cannot be resumed. |

Ledger events: `agent.dispatch.grant.issued`, `.spent`, `.refused`,
`.suspended`, `.resumed`, `.revoked` and `.expired`.

## Spending a grant

`dispatch_task` gains an optional `grant_id`. With it, the approval step is
replaced by a grant check. Everything else in the call runs unchanged: the
identity and prod-action checks, the claim gate, the contract check,
provider-account checks and the fence.

**The work order is frozen.** A granted dispatch takes no caller text that
would reach the agent:

- `prompt` is refused (`grant_prompt_override`).
- The prompt is the one the hub builds from the task's contract block.
  Notes appended after `[end contract]` never reach it, as for any
  hub-built prompt ([policy.md](policy.md#work-proposals-and-project-bindings)).
- Any argument that changes the launch (`lease_seconds` above the harness's
  `timeout_s`, a `backend` other than the grant's) is refused
  (`grant_binding_changed`).

### The check at dispatch

At `dispatch_task`, in the same write transaction as the run insert, the
grant check passes only when all of these hold:

1. The grant is `active`, unexpired and usable (the binding conditions
   above).
2. The run's `agent_id`, and its harness (or `node_id` and `backend`), equal
   the grant's, and the effective launch profile hashes to `launch_digest`.
   No fallback reroute happened.
3. The task's project is in `repo_bindings` at the same `binding_rev`, its
   lane is `dispatch-ready`, and its contract block is intact.
4. The resolved `workdir` lies under the task's worktree or under the bound
   repository's checkout roots, never elsewhere.
5. The per-grant and per-agent limits have room ([Limits](#limits)).
6. The caller is the grant's agent or the hub's picker (below). Another
   agent cannot spend someone else's grant.

### The check at start (the fence)

Revocation, expiry and the limits are checked again where work actually
starts, not only at enqueue:

- **A local harness run** re-checks the grant in the transaction that moves
  the run from `claimed` to `launched`, just before the process is spawned.
- **A node-routed run** re-checks it in `node_claim`, in the transaction
  that hands the item to the node. A revoked, expired, suspended or unusable
  grant, or a limit with no room, fails the item instead of handing it out
  (`grant_revoked`, `grant_expired`, `grant_suspended`,
  `grant_binding_changed`, `grant_limit`). No process starts.

A refusal at start closes the run as `failed` with
`failure_class = grant_refused` and that reason, and writes
`agent.dispatch.grant.refused`. In the same transaction it releases the
task claim the dispatch took, so the task goes back to `open` and is not
stranded in `doing`. A refusal never counts toward the consecutive-failure
counter.

### Recording

The run records `authorized_by = grant:<id>`, along with the payload a
one-time approval would have bound (prompt digest, argv, program, workdir,
`launch_digest`). The receipt's approval field reports `granted` instead of
`approved` or `unlinked`. For every run, an auditor can therefore tell
which human authorized it, under which policy, and which exact command ran.

A failed run (`failure_class` other than `quota`, `cancelled` or
`grant_refused`) increments
the grant's consecutive-failure counter, and a finished run resets it. A
`quota` failure backs the picker off that provider account until
`rate_limited_until`, and counts toward neither.

### Limits

Limits are counted at start (the fence above), so a run counts once it is
handed out, whether it later succeeds or fails:

- **Per grant:** `max_runs_per_day` runs started in the trailing 24 hours,
  and `max_concurrent` runs started and not yet closed.
- **Per agent:** the same two ceilings (defaults 20 and 1) are summed over
  every grant naming that `agent_id`. Issuing a second overlapping grant
  does not raise what the executor may run. `dispatch_grant_issue` refuses
  a grant whose own limits exceed the agent ceiling.

The counters are read in the same transaction that hands out the work, so
two ticks or two nodes cannot both take the last slot.

## The picker

`ua serve` runs a picker tick when `dispatch_picker_enabled = true` (default
`false`), every `dispatch_picker_interval_s` (default 60). One tick:

1. Reads the active, usable grants.
2. For each grant with capacity, finds the oldest eligible task (the
   sections above) that is unclaimed, has no live run, and has no
   `waiting_on` or hold.
3. Claims it as the grant's agent and calls `dispatch_task` with
   `grant_id`. The claim and the run insert commit in one write
   transaction, so either both happen or neither does. A tick never
   leaves a claim without a run, and two hubs or two ticks cannot both
   start the same task.
4. Emits one `agent.dispatch.picker.tick` event with what it considered and
   why it skipped each candidate.

The picker is the hub acting as itself (`ActorKind::Hub`): it creates
nothing a grant does not cover. With the picker off, an executor agent can
still spend its own grant by calling `dispatch_task` with `grant_id`, which
is how a node-side executor that pulls its own work would use it.

## Moving the executors

| Today | On ua-rust |
|---|---|
| The Codex executor on the hub host | `[harnesses.codex]` on the hub, plus a grant for the Codex executor agent over the projects it serves today. |
| The agy executor on the hub host | `[harnesses.agy]`, plus a grant. |
| Desktop agy executor (`unified-agent-executor`) | The desktop's `ua-node` with an `agy` backend: grant target `node = <desktop node>, backend = agy`. |
| Python `run_history` / `failure_pair_gate` / `outcomes_awaiting_review` | No port. Run records, receipts and `provider_quota_status` cover run history. The grant's consecutive-failure suspension replaces the failure-pair gate. Review of outcomes stays with the normal review path. |

Done when, on the shadow hub (#2704), one task runs end to end on each of
the hub host and the desktop under a grant, with no Python database access
(#2918's done condition).

## D1 for grants

A grant is an approval that covers a class of future runs, so it needs the
strongest proof D1 gives, with no exceptions. This section is a **proposed
amendment to D1** ([executor.md](executor.md), decisions table and
[section 8](executor.md#8-approvals-after-the-change-d1)). The owner adopts
it before any grant can be used, and executor.md's D1 row is amended in the
same change that builds slice 4.

> **D1 amendment (proposed).** Issuing or resuming a dispatch grant needs a
> fresh WebAuthn assertion whose challenge is bound to the grant id and its
> canonical `payload_sha256`, every time and unconditionally. The bootstrap
> paths in section 8.3 (the operator socket, `cli_approvals = true`,
> `ua login-link`, human `ua token issue`) never issue or resume a grant,
> even while no passkey exists. `human_proof` must be `passkey_assertion`.
> No config setting relaxes this.

Until the amendment is adopted and the assertion flow is built,
`dispatch_grant_issue` and `dispatch_grant_resume` refuse every call
(`grant_issue_unavailable`). No config toggle changes that, so code from
slices 1-3 can land **inert**: the grant table stays empty, and a
`grant_id` names nothing a run could spend.

## Build slices

1. **Grants, inert.** The schema, `dispatch_grant_list` and
   `dispatch_grant_revoke`, and the canonical payload and its hash.
   `dispatch_grant_issue` exists but always refuses
   (`grant_issue_unavailable`). Tests seed grants directly in the test
   database and cover every issue-time refusal and every binding
   condition: an issuer who is no longer human, a revoked issuing passkey,
   agent re-enrolment, label reuse by another id, project unbind and
   rebind, a harness edit, a fallback change, node re-registration and a
   `code_sha` change.
2. **Spending.** `dispatch_task(grant_id)`: the dispatch check, the frozen
   work order (`grant_prompt_override`, no reroute), the start fence for
   local runs and in `node_claim`, the per-grant and per-agent limits, the
   run fields, the receipt and the events. The negative tests assert **no
   admitted run and no launch**: no run past `claimed`, no spawned process, no node item handed out. They cover revoke between
   enqueue and claim, expiry between enqueue and start, a limit reached by
   a concurrent run, overlapping grants for one agent, a wrong agent, a
   prompt override, a reroute, and contract drift.
3. **The picker**, opt-in, with claim and dispatch in one transaction: a
   two-ticks race test, and a test that a dispatch refused after the claim
   leaves the task `open` and unclaimed.
4. **The passkey flow** for issue and resume, after the owner adopts the D1
   amendment. This is the first slice that can create a usable grant, and
   it amends executor.md's D1 row.
5. **Harness and node configs** on the shadow hub, then the end-to-end run
   on both machines.

Slices 1-3 can land behind `dispatch_picker_enabled = false` and the
refusing issue tool. With no grant issued, nothing changes.

## Owner decisions

The CTO review (hub #2918 c540) recommends these defaults, and the design
now uses them:

- **Contract only.** v1 makes only tasks from approved work-proposal items
  eligible. There is no broader mode.
- **Expiry.** 24 hours by default, 7 days at most, never auto-renewed.
- **Limits.** 20 runs a day and 1 at a time per grant, with the same
  ceilings enforced per executor across overlapping grants.

Needed from the owner:

1. Adopt the [D1 amendment](#d1-for-grants), or change it. Nothing past
   slice 3 is built until this is decided.
2. Confirm or change the three defaults above.
