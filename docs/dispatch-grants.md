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

### Fields

| Field | Meaning |
|---|---|
| `id` | Grant id (`dg-<ulid>`). |
| `agent` | The executor agent the runs are dispatched as, such as an agy or Codex executor label. It must be an active agent; the claim gate (paused, terminated, retired) still applies to every run. |
| `harness` or `node` + `backend` | Exactly one target. |
| `harness_digest` | SHA-256 over the harness's resolved launch config at grant time: `argv`, `program`, `env_allowlist`, `env` digests, `env_denylist`, `path_prepend`, `stdin`, `provider_account`, `timeout_s`, `pass_agent_token`. A config change makes the grant unusable (`grant_binding_changed`) until a human re-grants. Node targets bind the node id and backend instead. |
| `projects` | The project streams whose tasks are eligible. Each must have a repository binding. |
| `lanes` | Default `["dispatch-ready"]`. `tracking`, `operator-only` and `interactive-only` are refused. |
| `require_contract` | Default `true`: only tasks spawned from an approved work-proposal item, with the contract block intact, are eligible. With `false`, any task in the projects and lanes is eligible; the owner must choose this explicitly, and the grant record and every run show it. |
| `max_runs_per_day`, `max_concurrent` | Hard limits. Defaults 20 and 1. |
| `max_consecutive_failures` | Default 3. When reached, the grant moves to `suspended` until a human resumes it. |
| `expires_at` | At most 7 days after issue (default 24 hours). There is no auto-renewal. |
| `policy_ref` | A short reference to the standing policy or decision, never conversation text. |
| `issued_by`, `human_proof` | The verified human and the passkey assertion that issued it (D1: one fresh assertion, bound to the grant's canonical payload hash). |
| `state` | `active`, `suspended`, `expired` or `revoked`. |

### Tools

| Tool | Caller | Effect |
|---|---|---|
| `dispatch_grant_issue` | A verified human, with a fresh passkey assertion (D1, Q7) | Records a grant. Refuses a human who is the `agent` (`self_grant`), a missing project binding (`project_unbound`), a subscription account whose harness passes an API key (`subscription_api_key_passthrough`, as in dispatch), and an expiry over 7 days. |
| `dispatch_grant_list` | Any caller | Grants, with state, counters (runs today, in flight, consecutive failures) and the reason for any suspension. |
| `dispatch_grant_revoke` | A verified human | Revokes the grant. No new run starts under it; queued node items are cancelled. A running run is not killed. Its lease runs out normally, and `dispatch_cancel` stays available. |
| `dispatch_grant_resume` | A verified human, with a fresh assertion | Resumes a `suspended` grant. |

Ledger events: `agent.dispatch.grant.issued`, `.spent`, `.suspended`,
`.resumed`, `.revoked` and `.expired`.

## Spending a grant

`dispatch_task` gains an optional `grant_id`. With it, the approval step is
replaced by a grant check. Everything else in the call runs unchanged: the
identity and prod-action checks, the claim gate, the contract check,
provider-account checks and the fence. The grant check passes only when all
of these hold, each in the same write transaction as the run insert:

1. The grant is `active`, unexpired, and its issuer is still a configured
   human identity.
2. `agent`, and `harness` (or `node` and `backend`), equal the grant's, and
   the harness's current digest equals `harness_digest`.
3. The task's project is in `projects`, its lane is in `lanes`, and its
   contract block is intact when `require_contract` is set.
4. The resolved `workdir` lies under the task's worktree or under the
   bound repository's checkout roots, never elsewhere.
5. Runs today are below `max_runs_per_day`, and runs in flight are below
   `max_concurrent`.
6. The caller is the grant's `agent` or the hub's picker (below). Another
   agent cannot spend someone else's grant.

The run records `authorized_by = grant:<id>`, along with the payload a
one-time approval would have bound (prompt digest, argv, program, workdir).
The receipt's approval field reports `granted` instead of `approved` or
`unlinked`. An auditor can therefore tell, for every run, which human
authorized it, under which policy, and which exact command ran.

A failed run (`failure_class` other than `quota` or `cancelled`) increments
the grant's consecutive-failure counter, and a finished run resets it. A
`quota` failure backs the picker off that provider account until
`rate_limited_until`, and counts toward neither.

## The picker

`ua serve` runs a picker tick when `dispatch_picker_enabled = true` (default
`false`), every `dispatch_picker_interval_s` (default 60). One tick:

1. Reads the active grants.
2. For each grant with capacity, finds the oldest eligible task (the
   section above), unclaimed and with no live run, that has no `waiting_on`
   or hold.
3. Claims it as the grant's agent (`task_claim` semantics, lease from the
   harness's `timeout_s`) and calls `dispatch_task` with `grant_id`, in that
   order and fenced, so two hubs or two ticks cannot both start it.
4. Emits one `agent.dispatch.picker.tick` event with what it considered and
   why each candidate was skipped.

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

## Build slices

1. Schema, plus the `dispatch_grant_issue`, `_list` and `_revoke` tools
   without the passkey step, refusing to issue while
   `require_passkey_for_grants` is unset. Tests cover every refusal above.
2. `dispatch_task(grant_id)`: the grant check, the run fields, the receipt
   and events. Tests show that every changed binding refuses (harness edit,
   lane move, contract drift, expired grant, revoked grant, limit reached,
   wrong agent).
3. The picker tick, opt-in, with fenced claim-then-dispatch, plus a
   two-ticks race test.
4. Passkey binding once the D1 assertion flow lands, plus `_resume`.
5. Harness and node configs on the shadow hub, then the end-to-end run on
   both machines.

Slices 1-3 can land behind the off-by-default config before D1. With no
grant issued, nothing changes.

## Questions for the owner

1. **Contract by default.** Should only tasks from approved work proposals
   be eligible (`require_contract = true`), or is a `dispatch-ready` task
   in a granted project enough? The design defaults to the contract,
   because that is the only place a human has approved the work itself.
2. **Maximum expiry.** Is seven days the right ceiling, with a 24-hour
   default?
3. **Limits.** Are `max_runs_per_day = 20` and `max_concurrent = 1` per
   grant the right defaults for the current executors?
