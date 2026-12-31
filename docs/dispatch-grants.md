# Standing dispatch grants and the dispatch picker

Status: **design, nothing in this document is built.** Hub task #2918, a
cutover blocker under #2701. The direction is decided: headless executors
move onto ua-rust dispatch ([dispatch.md](dispatch.md), [nodes.md](nodes.md)),
and the Python executor daemon is retired at the switch. ua-rust gets no
compatibility slice for the Python daemon's `run_history` or `failure_pair_*`
actions. This document designs the one piece that is still missing: a way to
run approved work **unattended** without weakening the approval rule. It also
proposes a second kind of grant, for a lead agent that starts other agents
([Lead grants](#lead-grants)).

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
| `repo_bindings` | The exact project-to-repository bindings the grant covers: a list of `{project, repo, binding_rev}`, where `binding_rev` is the binding's revision when the grant was issued (a new column, added in slice 1). Each project must have a binding when the grant is issued (`project_unbound`). |
| `lanes` | Always `["dispatch-ready"]` in v1. |
| `max_runs_per_day`, `max_concurrent` | Per-grant limits, defaults 20 and 1. The same ceilings also apply per agent across all of its grants (see [Limits](#limits)). |
| `max_consecutive_failures` | Default 3. When reached, the grant moves to `suspended` until a human resumes it. |
| `expires_at` | Default 24 hours after issue, at most 7 days. There is no auto-renewal. |
| `policy_ref` | A short reference to the standing policy or decision, never conversation text. |
| `payload_sha256` | SHA-256 over the canonical grant payload: every field above except `id` and the state fields. The issuing assertion is bound to it ([D1 for grants](#d1-for-grants)). |
| `human_proof` | The passkey assertion that issued the grant: credential id, `authenticatorData`, signature and `clientDataJSON` hash. The hub binds the challenge to `id` and `payload_sha256` on the server. |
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

- The issuer no longer holds operator authority in the organization,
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

In this table a **verified human** is a caller that `holds_org_operator`
admits ([org-operator-authority.md](org-operator-authority.md)): a human
operator, or the organization's owner. An approval role is not enough.

| Tool | Caller | Effect |
|---|---|---|
| `dispatch_grant_issue` | A verified human, with a fresh passkey assertion bound to the grant's `id` and `payload_sha256` ([D1 for grants](#d1-for-grants)) | Records a grant. It refuses: an issuing credential that is the `agent` itself (`self_grant`); a missing project binding (`project_unbound`); a subscription account whose harness passes an API key (`subscription_api_key_passthrough`, as dispatch does); an expiry over 7 days; and any limit above the agent-wide ceilings (a lead grant differs, see [its fields](#fields-that-differ)). |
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
   repository's checkout roots, never elsewhere. The hub stores no such
   roots today: slice 1 adds a list of them to each binding.
5. The per-grant and per-agent limits have room ([Limits](#limits)).
6. The caller is the grant's agent or the hub's picker (below). Another
   agent cannot spend someone else's grant. (A [lead grant](#lead-grants)
   replaces this check.)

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
strongest proof D1 gives, with no exceptions. This section **amends D1**
([executor.md](executor.md), decisions table and
[section 8](executor.md#8-approvals-after-the-change-d1)). The owner adopted
the amendment on 2026-12-29. executor.md's D1 row is amended in the same
change that builds slice 4.

> **D1 amendment (adopted 2026-12-29).** Issuing or resuming a dispatch
> grant needs a fresh WebAuthn assertion whose challenge is bound to the
> grant id and its canonical `payload_sha256`, every time and unconditionally. The bootstrap
> paths in section 8.3 (the operator socket, `cli_approvals = true`,
> `ua login-link`, human `ua token issue`) never issue or resume a grant,
> even while no passkey exists. `human_proof` must be `passkey_assertion`.
> No config setting relaxes this.

The binding is made on the server, as for an approval
([section 8.1](executor.md#81-human-proof), Q10): the passkey library picks
its own random challenge, and the hub ties it to the grant id and
`payload_sha256`. The stored signature alone therefore does not prove which
limits were approved: that link rests on the hub's own record.

Until the assertion flow is built, `dispatch_grant_issue` and
`dispatch_grant_resume` refuse every call (`grant_issue_unavailable`). No
config toggle changes that, so code from slices 1-3 can land **inert**: the
grant table stays empty, and a `grant_id` names nothing a run could spend.

## Lead grants

**Proposed extension, not built.** The grant above lets one executor agent
have approved tasks run as itself. It does not let one agent start others,
which is what a lead needs to split a goal across several workers. The owner
has chosen the direction: a standing grant with limits, instead of an
approval per batch or per run. The owner has also decided its limits and
where workers may run ([Owner decisions](#owner-decisions)).

**What plan starts already cover.** Since this was designed,
[plan starts](plan-starts.md) were built. A hub owner approves a plan and, in
the same decision, one start of each of its tasks, and the lead then starts
them itself. That is the narrower tool, because a person sees every prompt
first, and it is the better choice when the work is known up front. A lead
grant adds only what a plan start leaves out:

| | Plan start | Lead grant |
|---|---|---|
| Work orders | Fixed and shown at approval | Written by the lead as it goes, read by no human first |
| Starts | One per task, 10 per decision | Up to `max_runs`, retries and replacements included |
| At once | 2 per plan | `max_concurrent` |
| Spend limit | Policy budgets only | Policy budgets and its own |
| Approved with | The owner's live Control Center session | A fresh passkey assertion |

The two never mix: a run is started by one or the other. While a lead holds an
unspent plan start for a task, a `grant_id` on that task is refused.

A **lead grant** is a verified human's standing authorization for one named
lead agent to start runs as other named agents, on one goal, within count,
spend and time limits, until it expires or is revoked. The human approves
once with a passkey. The lead then starts, stops and replaces its workers
without a person in between.

Everything above applies to a lead grant unless this section says otherwise:
ids instead of names, the binding conditions, the two checks, the recording,
the consecutive-failure suspension and the D1 amendment.

### What one approval allows

This is the part to read closely, because it is wider than an executor grant.

- **Approved by the human:** the goal, the lead, each worker agent and what
  it runs on, the repositories, and every limit.
- **Written by the lead, and read by no human first:** the work order each
  worker gets.
- **Not enforced:** that a work order stays on the goal. The hub limits who
  runs, where, how many, for how long and at what cost. It cannot judge
  whether the text fits the goal. It records the exact text, so it can be
  checked afterwards.
- **Relied on, not checked:** that each worker's node runs under an OS
  account other than the hub's ([Where workers run](#where-workers-run)).
- **Not granted:** anything a worker could not already do. Each worker keeps
  its own profile, and every other gate (merges, prod actions, policy
  approvals) still asks a human.

### Fields that differ

| Field | Meaning |
|---|---|
| `kind` | `executor` (the grant above) or `lead`. |
| `lead_agent_id` | The only agent that may spend the grant. Replaces `agent_id`. |
| `goal_task_id`, `goal_digest` | The goal: one open task spawned from an approved work-proposal item, and its contract digest. A lead grant covers only delegations whose child task is below it. |
| `workers` | 1 to 8 entries of `{agent_id, node_id, backend, launch_digest}`. A local `harness` is refused for now ([Where workers run](#where-workers-run)). Each agent runs only on its own entry's target. The lead cannot be one of them, nor can a person. |
| `repo_bindings` | As above. The goal's project must be in it. |
| `max_runs` | Runs started over the grant's whole life, retries included. Default 10, at most 40. Replaces `max_runs_per_day`. |
| `max_concurrent` | Default 4, at most 8. |
| `max_spend_microusd` | Required, with no default. See [Spend](#spend). |
| `run_reserve_microusd` | Required and above zero: what an unpriced run counts as. |
| `max_run_s` | The longest one run may take. Default 3,600. It is the run's `node_timeout_s` when the lead gives none, and a larger value is refused. |
| `expires_at` | Default 8 hours, at most 24. Shorter than an executor grant because the lead writes the work orders. |

`payload_sha256` covers all of these, so the passkey assertion signs them. A
lead grant has no `lanes`, and the picker ignores it: only the lead spends it.

**The per-agent ceilings still apply** (20 runs a day and 1 at a time), to
each worker, at dispatch and at start. The check at issue that refuses a grant
whose own limits exceed them does not apply to `max_runs` and
`max_concurrent` here, because these count the runs of several agents. Three
workers at once therefore means three worker agents, which also keeps their
mail, claims and history apart. A node belongs to one agent, so it also means
three registered nodes. A lead has at most one lead grant that is
`active` or `suspended` (`lead_grant_exists`), so a second one cannot raise
its limits.

### Where workers run

A lead grant accepts only node targets. An entry that names a local
`harness` is refused at issue (`lead_grant_needs_isolation`).

The hub starts a local harness under its own OS account, and such a process
can open the hub's database and get around every check in this document
([execution-isolation.md](execution-isolation.md), section 1). With a
one-time approval a person has read the prompt first. With a lead grant
nobody has.

Each node must run under an OS account other than the hub's. It may be on the
hub's machine. The hub cannot verify the account from what a node reports, so
the approval page states the condition and the issuer confirms it.

Local harnesses may become valid targets once runs start through the isolated
launcher (#3396). That is a later change with its own owner read.

### Starting a worker

1. The lead calls `delegate` with the goal, or a task below it, as
   `parent_task_id`. This already creates the child task and stores the work
   order on the delegation row.
2. The lead calls `dispatch_task` with that child task, the worker as `agent`,
   the `grant_id`, and the worker's checkout as `node_cwd`
   ([dispatch.md](dispatch.md#routing-a-run-to-a-node)). The hub records that
   path on the child task in the transaction that spends the grant.

The second call replaces check 6 of [the check at dispatch](#the-check-at-dispatch)
and adds to the others. It passes only when:

- The caller is `lead_agent_id`, using its own credential. A
  [run credential](dispatch.md#the-run-credential) is always refused
  (`grant_run_credential`).
- The delegation was created by the lead, is addressed to the worker and is
  still open.
- The child task is below `goal_task_id` in the same organization, the goal
  is still open, and its contract still matches `goal_digest`.
- The resolved `workdir` is under a bound repository's roots and no other
  live run is using it (`workdir_in_use`). Two workers never share a checkout.
  A call without `node_cwd` is refused (`workdir_required`): the usual
  fallbacks to the task's recorded worktree and the node's first root do not
  apply. The checkout is where a run starts,
  [not a limit](plan-starts.md#the-folder-is-not-a-limit). What a worker can
  reach is set by its node's OS account and its backend's own sandbox.
- `max_runs`, `max_concurrent` and the spend limit have room.

**Policy still applies to every call.** A grant replaces only the approval
that `dispatch_task` asks for by default. It never satisfies or skips a
`require_approval` rule or an `approval_tools` entry that matches the call.

The grant check has to enforce this itself. `dispatch_task` gates in its
handler, so the registry no longer parks such a call: it hands the matched
rule to the handler's own approval step
([policy.md](policy.md#requesting-an-approval-ahead-of-a-call)), which is the
step a grant replaces. Skipping that step alone would skip the rule too. A
granted call, of either kind, that a rule or `approval_tools` gates is
therefore refused (`grant_blocked_by_policy`), and nothing is parked.

A lead grant is therefore useless under a policy that gates or denies
`dispatch_task`, as the `balanced` and `locked` presets do
([policy.md](policy.md#1-named-presets-observe-balanced-locked)).
`dispatch_grant_issue` evaluates the current policy for the lead and refuses
the grant when a rule would deny its `dispatch_task` calls or park them
(`grant_blocked_by_policy`, naming the rule). A rule added later makes every
later call refuse the same way.

The contract check moves from the child task to the goal, and
`dispatch-ready` is not required of the child. Every one of these is checked
again [at start](#the-check-at-start-the-fence).

**The prompt.** `prompt` stays refused. The hub builds it from two stored
texts: the goal's contract block, then the `task_spec` on the delegation row,
marked as written by the lead. It never reads the child task's notes, which
others can edit. The run records the SHA-256 of both, and the receipt shows
which human approved the goal and which agent wrote the order.

### Workers starting workers

Not in this version: the depth is always 1. A worker's run credential cannot
spend a grant, and a grant names one lead. For the same reason a lead that
was itself started by `dispatch_task` cannot spend one. A lead is a session
with the agent's own credential, on any machine.

### Spend

Spend is computed as the [cost ledger](cost-ledger.md#62-committed-spend-calculation)
does for a budget, over the runs that carry this `grant_id`:

- A start is refused (`grant_spend_limit`) when the committed amount plus one
  reserve would pass `max_spend_microusd`.
- When recorded spend crosses the limit, the hub halts the grant's live runs
  with the existing run-scoped halt and suspends the grant.

Budgets in `policy.yaml` apply as well, and the stricter one wins. Three
limits of the number itself, which the approval page has to state:

- A run on a subscription account counts as zero dollars. For those, only
  `max_runs`, `max_concurrent` and time limit the use.
- Spend that nobody reports is not seen, beyond the reserve per run.
- The hub records a run's cost when its receipt arrives, unless something
  reports it sooner. The limit then stops new runs, not live ones, and the
  overshoot can be the whole cost of every live run. Set
  `run_reserve_microusd` to the most one run may cost. A halt that does
  trigger takes effect at the next node heartbeat.

The lead's own session is not counted, because it is not a run of the grant.

### Time

After `expires_at` nothing starts. A run already started may finish within
its own timeout, so the last work ends at most `max_run_s` after expiry.

### Steering and stopping

- **The lead stops its own workers.** `dispatch_cancel` also admits the lead
  of the run's grant, and stays open to it after the grant has expired or
  been revoked. A slot is free again only once the stop is `confirmed`.
- **The lead hears how each run ended.** When a granted run closes, the hub
  sends the lead one message with the run, its task, its outcome and its
  failure class, in the same transaction. This covers a worker that died and
  never reported. The message counts as a trigger for
  [idle-session wakes](nodes.md#idle-session-wakes); their consent rules and
  budget do not change. Wakes stay at least 10 minutes apart, so a worker's
  question can wait that long, and a new session of the lead needs a new wake
  grant. This is a new way to wake a session, so it is red tier
  when built, and it reaches only sessions a human has already granted wakes.
- **Questions and corrections.** A worker's run credential gains two calls,
  both confined to its own run: send a message to its lead, and read messages
  from its lead. It can reach nobody else.
- **A finished run closes its delegation** as `completed`, in the same
  transaction, and the lead gets the run's message only, not a second one from
  the delegation. After any other outcome the delegation stays open, so the
  lead can start another run or cancel it. A worker's run credential cannot
  close it.
- **An unknown outcome.** When a node goes silent and its lease lapses, the
  hub cannot tell whether the work stopped. The run keeps its slot and its
  checkout, and its task takes no new run, until the node's agent or an
  operator records what happened. The lead is told, and may delegate the same
  work again as a new child task, with another worker and another checkout,
  within the limits.
- **A run handed back as `retryable`** counts as ended: its slot is free, the
  lead is told, and it is not a failure. The lead starts a new run, because
  `dispatch_resume` always needs a human approval.
- **The human stops everything.** `dispatch_grant_revoke` takes `stop_runs`.
  With it, the grant's live runs are cancelled too. Without it they finish,
  as for an executor grant. The kill switch works as before.

A child task whose runs under the grant failed twice in a row is refused
(`grant_task_exhausted`), so one bad task cannot suspend the grant by itself.
The grant's own counter still suspends it after three failures in a row
across all tasks.

### What gets recorded

Each run carries `grant_id`, the lead's agent id, the goal task, the
delegation and the two digests. From one grant, `dispatch_grant_list` gives
the lead, its workers, what each was told, how each ended, and the runs and
spend used against the limits. `agent.dispatch.grant.spent` carries the same
ids, never the text.

### Acceptance test

On the shadow hub, with one lead grant and no human act after it is issued
(the wake grant for the lead's session is given beforehand):

1. A lead splits one goal into three tasks for three workers, on at least two
   different node backends, each in its own checkout.
2. One worker asks a question and continues after the lead's answer.
3. One worker is killed. The lead hears of it and starts a replacement run.
4. One worker's node goes silent. The lead hears that the outcome is unknown
   and gives the work to another worker in another checkout.
5. All three outcomes reach the lead, and the lead reports on the goal.
6. A run over the count limit, one over the spend limit, one with an agent
   the grant does not name and one after revocation are each refused, with no
   process started.
7. A grant that names a local harness, and one issued under the `balanced`
   preset, are each refused.

## Build slices

1. **Grants, inert.** The schema, with `binding_rev` and the checkout roots on
   project bindings, `dispatch_grant_list` and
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
   run fields, the receipt and the events. A call that a `require_approval`
   rule or `approval_tools` gates is refused. The negative tests assert **no
   admitted run and no launch**: no run past `claimed`, no spawned process, no node item handed out. They cover revoke between
   enqueue and claim, expiry between enqueue and start, a limit reached by
   a concurrent run, overlapping grants for one agent, a wrong agent, a
   prompt override, a reroute, and contract drift.
3. **The picker**, opt-in, with claim and dispatch in one transaction: a
   two-ticks race test, and a test that a dispatch refused after the claim
   leaves the task `open` and unclaimed.
4. **The passkey flow** for issue and resume, under the adopted D1
   amendment. This is the first slice that can create a usable grant, and
   it amends executor.md's D1 row.
5. **Harness and node configs** on the shadow hub, then the end-to-end run
   on both machines.

Lead grants follow slice 2, each step inert until slice 4:

- **L1. Fields and issue rules.** `kind`, the fields above and every refusal
  at issue, `lead_grant_needs_isolation` and `grant_blocked_by_policy`
  included. No new way to start a run.
- **L2. Spending.** The lead's `dispatch_task` with a required `node_cwd`,
  still behind the policy file and every `require_approval` rule, the
  hub-built prompt, the spend and count limits at both checks, and `workdir_in_use`. The negative tests assert no
  launch: another agent, a run credential, an unnamed worker, a call a policy
  rule holds for approval, a worker on another entry's target, a task outside
  the goal, a delegation the lead did not write, a closed or changed goal, two
  workers in one checkout, two starts racing for the last slot, and the same
  ids presented from a second organization.
- **L3. Outcomes and stopping.** The message on every closed run, unknown and
  `retryable` outcomes included, closing the delegation, the lead's
  `dispatch_cancel`, and `stop_runs`.
- **L4. Questions.** The two confined calls on the run credential.
- **L5. The acceptance test** on the shadow hub, after slice 4.

Creating a checkout per worker automatically is a separate piece of work.
Until it exists, each checkout must already be on the worker's node:
`git_worktree_add` makes one on the hub only. Sending pull request feedback to
the task's owner is separate work too.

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

On 2026-12-29 the owner confirmed the expiry and the limits, and decided:

- **Passkey.** The [D1 amendment](#d1-for-grants) is adopted.
- **Lead grants.** The direction is a standing grant with limits. The lead
  writes each worker's work order under an approved goal, recorded but not
  read by a human first.
- **Lead limits.** 10 runs, 4 at once, 1 hour a run and 8 hours in total by
  default; 40 runs, 8 at once and 24 hours at most; a spend limit set by hand
  each time.
- **Where workers run.** Only on nodes under an OS account other than the
  hub's, until isolated launch exists ([Where workers run](#where-workers-run)).

**Contract only** stands as the CTO review's default; the owner has not been
asked about it separately. Building any slice is still red tier: the owner
reads the diff before it merges.
