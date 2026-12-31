# Proposed limits for organizations sharing a hub

**Partly built.** Step 1 of the [implementation order](#implementation-order)
is built and off unless configured (task #3452): request, write and in-flight
budgets on every tool call, HTTP route, page and MCP method, the refusal
response, and each organization's own numbers in `system_doctor` and
`metrics_snapshot`. See [Turning them on](#turning-them-on). Stream slots,
stored bytes, the [ledger summary](#keep-control-actions-reachable) of
refusals and the reserve for control traffic are still design (task #3442).
Keep limits off by default, including on a self-hosted hub. No existing feature requires a plan,
a license or an external service. Enabling limits on a shared hub needs a
separate decision and review.

## Turning them on

Point `organization_limits_file` in the hub config at a YAML file:

```yaml
enabled: true
ceiling:               # every field is required, 1 to 1,000,000
  requests_per_second: 4
  request_burst: 8
  writes_per_second: 3
  write_burst: 4
  in_flight: 4
  writes_in_flight: 2
organizations:         # optional; can only tighten the ceiling
  org-a: { in_flight: 2 }
```

The numbers are the first experiment [below](#demonstrate-fairness-before-rollout),
not a recommendation. It is a file of its own because the policy digest covers
the whole [policy file](policy.md): a limit edited there would retire every
open approval.

| State | Effect |
| --- | --- |
| Key unset, or the file does not say `enabled: true` | No limits: nothing is counted, refused or added to any output. |
| Enabled and valid | A call takes one request and one call slot, and a write also one write and one write slot, before anything is stored for it. Otherwise it is refused with `organization_limited`, and nothing is written. |
| Enabled and invalid, unreadable or missing, before any valid version was loaded | Every call except the controls is refused with `organization_limits_unavailable`. |
| Enabled and valid, in a process that cannot prove it holds the serve lock (see below) | The same, whatever was in force before, a valid `enabled: false` included. |
| Changed to something invalid later | What the last valid file said stays in force, limits or none, and the hub logs the fault. |

An empty file is invalid; `enabled: false` is how to turn limits off. Write a
new version beside the file and rename it into place, so the hub never reads
half of one.

A changed file applies from the next call. It never refills a budget or stops
a running call. Budgets start empty when `ua serve` starts.

Limits need one serving process per database. Only the process holding the
database's [serve lock](operations.md#one-ua-serve-per-database) counts.
`ua call` and `ua mcp` run in a process of their own, outside the budgets, so
do not give an organization's callers a shell with the hub's database. A
platform without that lock gives no proof.

### What is charged

The organization of the authenticated caller pays. On a hub that does not
enforce authentication every caller is the default organization; on one that
does, a request that is not signed in is refused before it reaches a budget,
and an unknown or suspended organization never gets one. Work the hub does on
its own behalf is not charged.

Calls the same caller makes inside a request share its budget entry, unless a
write is nested in a read. A call the profile or policy then refuses has still
spent its request; only the slot comes back. A call that searches memory is a
write, because it records what it served. A tool that does not exist is
answered as not found and costs nothing. Arguments a tool would not accept are
charged as a write, and so is every action of a manager tool that is not known
to only read, an unknown one included.

| Request | Charged as |
| --- | --- |
| A tool call over HTTP or MCP, or a route that makes one | That call: a read or a write |
| `/api/tasks`, `/api/board`, `/api/nodes`, a `/ui` page | One read, however many calls it makes. A refused one records nothing |
| A `/ui` action, `POST /api/inbox/session`, the agents page (it closes stale sessions) | One write |
| `POST /api/approvals/request` | One write, held while the approval is filed. Asking for one of the [controls](#what-is-never-charged) costs nothing: the caps on open and hourly requests bound it |
| An event stream | One read for its setup. It holds nothing while it delivers, and its authorization re-checks are free |
| MCP `tools/call` | Its call. A task it creates keeps the slot until the work ends; for `dispatch_task` that is the end of the launch, not of the run |
| MCP `tasks/get` | One read. It also expires or settles that one task, which needs no write budget |
| MCP `tasks/update` | One write, carried into the resumed work. A refused one leaves the task waiting for input |
| `node_claim` | One write, which covers its approval check and its first look at the queue, and one more for each later look. It holds no slot while it waits |
| Health, sign-in, OAuth, webhooks, static files, tool lists, MCP `initialize` and `tasks/cancel` | Nothing |

A claim with no budget for its first look is refused at once, like any other
write: no approval is spent and nothing is stored. It does not wait for the
time the runner asked for, so a runner that asks again before
`retry_after_seconds` has passed polls faster than an empty queue would let
it. One that runs out while it waits keeps trying, within the wait the runner
asked for. If the wait ends while it is still refused, the answer is
`organization_limited` and not an empty claim, so a runner can tell "no work"
from "not allowed to look". That call did look before, so it is recorded; a
`claim_op` stays open, and asking again under the same id continues it. If
the claim needed an approval, that call passed its gate and spent it: asking
again needs a new one.

`crates/ua-server/tests/it/route_guard.rs` lists every route and MCP method with
how it reaches the budget; a new one without its row fails the test.

### What a refused caller sees

An HTTP request gets status 429, a `Retry-After` header and exactly this body.
MCP puts the same three fields in its usual error result. A `/ui` page says so
in HTML, with the same status and header. A Slack command answers with the
reason as its text.

```json
{"error":"organization_limited","resource":"requests","retry_after_seconds":2}
```

`resource` is `requests`, `writes`, `in_flight`, `writes_in_flight` or, for an
organization past the 100,000 one process tracks, `organizations`. While
limits are enabled and invalid the status is 503 with
`{"error":"organization_limits_unavailable"}` and no `Retry-After`.

### Seeing them

While limits are in force, `system_doctor` has an `organization_limits` line
and `metrics_snapshot` an `organization_limits` object: the caller's own
organization's running calls and writes, its refusals by resource since the
process started, and the revision of the settings. Neither ever shows another
organization's numbers, whatever the reader may otherwise see. A fault in the
file is on the `organization_limits_file` line, which only the default
organization can read.

### What is never charged

These controls work with every budget spent. In this step nothing else is set aside for
them: only the existing authentication, policy and rate rules bound them, and a
reserve for control traffic is later work.

- `approval_pending`, `approval_resolve`, `approval_pass_revoke`,
  `policy_authorization_revoke`, `agent_token_revoke`
- `delegate_cancel`, `dispatch_cancel`, `dispatch_retry_cancellation`,
  `dispatch_confirm_cancellation`
- `autonomous_cycle_kill`, `routine_pause` (to pause, not to resume),
  `mcp_server_revoke`, `budget_override_revoke`, `provider_account_disable`
- `org_member_remove`, `user_suspend`, `org_suspend`, `org_reactivate`,
  `org_approver_recover`
- `system_doctor`, for its report. With `refresh: true` it also verifies the
  whole ledger and checks the database file, and that call is charged as one
  read like any other
- `oauth_device_manage`: `revoke`
- `dispatch_kill_switch`: `halt` and `status`
- `skill_registry`: `source_revoke`
- `config_revision_manage`: `capture`
- `coordination_manage`: `session_credential_revoke`,
  `handoff_receipt_revoke`, `node_item_cancel`, `agent_pause`,
  `agent_terminate`, `agent_retire`, `work_proposal_starts_stop`, and
  `task_hold` to pause or cancel

## Problem and success criterion

At revision `9a906271`, one busy organization shared a synthetic hub with
nine paced organizations. The paced callers completed nearly all their
offered work, yet their read and write latency rose sharply. Peak write-ahead
log (WAL) size was also well above the 64 MiB budget.

| Scheduled-time p95 or peak | Quiet, 10 organizations | 8 busy clients | 16 busy clients |
| --- | ---: | ---: | ---: |
| Paced reads | 48.9 ms | 350.4 ms | 522.0 ms |
| Paced writes | 10.1 ms | 177.3 ms | 154.8 ms |
| Peak WAL | 15.9 MiB | 696.7 MiB | 1,999.7 MiB |

The three runners had different CPUs and the load generator shared the
hub's cores. A controlled rerun is needed. These results cannot establish
a production capacity or safe default rate. The goal is to bound work
**before** it queues for a reader, the single SQLite writer or a stream
slot. Bounding WAL growth under overlapping readers remains separate work
(#3441).

## One admission path

Use one hub-owned admission controller for a single serving process per
database. Resolve the organization from the authenticated caller. Never
key a budget by a requested organization, token, display label, session
or remote address. Agents, people and all their credentials share it.
A second process with independent counters would multiply capacity.
Refuse to enable this mode for multiple serving processes until they can
share reservations. Keep offline maintenance outside the serving path.

1. Apply existing connection, authentication, body-size and route checks.
   Unauthenticated work cannot allocate an organization bucket. Resolve
   the canonical operation, including consolidated actions. Unknown or
   malformed operations cannot claim an exemption.
2. After authentication, before expensive work, reserve a request and
   an in-flight slot together. Pass a private permit into the registry.
   At `Registry::call`, acquire the same permit if absent, including for
   local tool transports. Validate the permit against the caller and
   operation. Never accept one from request data.
3. Keep grants, profiles, policy denials, caller limits and approvals in
   the existing [policy path](policy.md). A permit grants no authority.
   Preserve all existing checks for both a wrapper and its routed tool.
   A single routed action consumes one organization request. Each item
   of a client batch is separate. A bounded server-side projection such
   as the [board](../crates/ua-server/src/compat_api.rs) holds one permit
   across its internal reads. Bound its pages and bytes separately and
   retain per-call policy checks. Independent child actions need fresh
   admission. Do not wait for child slots while holding a parent slot.
4. Refuse immediately when a required budget is exhausted. Never park
   an approval, spend an approval, enqueue work or start an external
   effect on an admission refusal. Keep the permit until the underlying
   work exits, including detached blocking work after client cancellation.
   Release exactly once on success, error, timeout or panic. A queued
   worker acquires its own permit when it executes.

### Relation to existing rules

[Policy evaluation](../crates/ua-tools/src/policy.rs) counts recent
`tool_calls` by organization, caller and tool, including routed actions.
[Registry admission](../crates/ua-tools/src/registry.rs) evaluates and
reserves under the writer so concurrent calls see running reservations.
Keep that accounting and the meaning of `rate_limit` unchanged.

Add an optional organization scope to the same admission plan. The hub
operator sets a ceiling. An organization can only tighten it. Compile
matching ceilings to the tightest effective bounds for each dimension.
Check the fast organization budget before any policy write transaction.
A later policy denial still costs an admitted request, but releases its
slot. Caller limits still apply independently. Never add a second HTTP
counter or write a tool-call row just to count rejected traffic.

### Budgets

| Resource | Proposed accounting | Release or recovery |
| --- | --- | --- |
| Requests and writes | Monotonic token buckets for all requests and a narrower write budget. A write needs both. Check and debit atomically with the slot under a short lock. | Refill at the configured rates up to bounded bursts. No refund on an accepted retry or failure. |
| Calls in flight | Count active calls per organization, with a smaller cap for writes. Include time waiting on storage. | Return permits on actual completion. Use try-acquire and no unbounded waiting list. |
| Event streams | Charge the opening request, then hold a dedicated subscriber slot through replay and live delivery. Count all subscription routes together. | Drop the call slot after setup. Return the stream slot on disconnect, revocation, setup failure or slow-reader eviction. Reconnect pays again. |
| Stored bytes | Charge persisted organization-owned payloads, attachments and retained outputs by deterministic encoded byte length. Track committed bytes plus outstanding reservations. | Release on committed shrink or deletion. Reconcile abandoned reservations before reusing space. Keep immutable evidence until its existing retention rules permit removal. |

Use a bounded entry per provisioned organization. Never evict an active
permit or reset a bucket to full on config reload. Clamp remaining tokens
to new ceilings, drain excess calls and streams on completion, and start
empty on process restart. Keep the last valid configuration on a bad
reload. At startup with limits explicitly enabled and invalid settings,
leave normal traffic unavailable and expose the fault to the operator.

For storage, initialize a versioned usage inventory from a consistent
snapshot and reconcile concurrent changes before enforcement. Reserve a
conservative upper bound before starting work with persistent output.
Reject an unbounded write until it has a declared bound. Check the final
delta and update the counter in the same transaction as the mutation.
Stage files against reserved space and reconcile unfinished transfers
after a crash. Recheck idempotency so retries cannot allocate twice.
On an accounting discrepancy, stop growth, reconcile and keep reads and
space recovery available. Never silently delete data to meet a limit.

Logical bytes do not cover SQLite page overhead, indexes, the WAL,
backups or temporary space. Reserve physical disk headroom separately
for those and for control actions. Monitor the free-space floor and
refuse growth before consuming that reserve. Neither the storage counter
nor a post-run checkpoint proves peak WAL stayed within budget.

## Keep control actions reachable

Exempt health and readiness probes, viewing and resolving pending
approvals, credential and grant revocation, and authorized cancellation
and recovery from organization budgets. Reserve separate execution and
storage capacity for these paths. Preserve authentication, authorization,
existing safety limits and mandatory audit events. An ordinary action
that requests or uses an approval still needs normal capacity. Check the
resolved operation, never a tool prefix or caller-supplied priority.
Keep [stream authorization rechecks](../crates/ua-server/src/events.rs)
independent of request tokens. An exhausted bucket cannot delay revocation.

For a capacity refusal, return HTTP 429 with `Retry-After` in whole seconds
and a structured tool error. Use the same fields in a tool transport's
error result, preserving its protocol envelope. For example, a rate
refusal might return the following body.

```json
{"error":"organization_limited","resource":"requests","retry_after_seconds":2}
```

Round refill time up to at least one second. For concurrency and streams
give a bounded backoff hint with jitter on the client. For storage return
`resource=storage` and `retryable=false`, with a recheck interval rather
than an automatic write retry. Never expose another organization's use.
After a stream opens, signal a refusal through a terminal event. Preserve
existing policy refusal codes.

Aggregate refusals in bounded counters by organization, resource and
configuration revision. Append at most one scoped ledger summary per
active bucket per minute with the interval and count. Exclude arguments
and credentials. Suppress recursive accounting of the summary. Bound the
flush queue and expose lost summaries on restart or overflow. These are
operational counts, not an exact audit of every attempt. Record
configuration changes and privileged actions through normal audited
paths.

## Implementation order

1. Add in-memory request, write and in-flight budgets and the refusal
   response. Keep them off by default. This needs no schema change.
2. Add subscriber slots and test stream recovery and revocation. Measure
   fairness with these first two changes before taking on storage.
3. Decide separately whether to add stored-byte limits. They require a
   usage inventory, a new schema part and crash recovery. Their migration
   can proceed independently of request and stream limits.

## Demonstrate fairness before rollout

**Merge the WAL fix (#3441) before rerunning the quiet and burst cases.**
Admission limits alone cannot guarantee the 64 MiB peak while overlapping
readers prevent a checkpoint from resetting the WAL. Without that fix, a
WAL failure cannot tell us whether the limits protect other organizations.

First exercise a fake clock, simultaneous last-slot acquisitions, cancelled
requests, multiple credentials, routed calls, retry storms, stream teardown,
storage rollback and restart. With every budget exhausted, prove approval
and revocation still work, and prove rejected writes have zero effects.
Run the applicable tests at each step and repeat with limits off
to check existing self-hosted behavior.

Then repeat the zero-cost [mixed workload](../crates/ua-server/examples/bench_mixed.rs)
on one pinned release build with fixed seed `0x55414d4958454431`. Run the
quiet control and both burst sizes on the same runner class. Record CPU,
SQLite version, commit, settings, achieved rates and peak WAL since start.
Use 1,000 tasks and 1,000 notes per organization, four paced clients per
organization, 180 seconds of warmup and 300 seconds of measurement.
Keep 30-second buckets and scheduled-time latency.

- **A2** runs ten organizations at 120 calls per minute each with two
  event streams each. Retain per-organization results for the nine peers.
- **A3a and A3b** replace one paced organization with eight and sixteen
  unpaced clients respectively, 80% writes and eight stream attempts.
  Keep the other nine unchanged. Record accepted work and capacity
  refusals separately from expected policy denials. Exercise actual
  admission on registry and HTTP paths, including the board and streams.

For a first experiment only, try four requests per second (burst eight),
of which up to three per second may be writes (burst four), four calls in
flight including two writes, and eight subscribers per organization.
In step 3, allow for the largest seeded corpus plus expected run growth.
Test storage exhaustion separately. Record the exact settings before
measuring. First run with limits off, then repeat all three with
identical limits on. Require the quiet workload to fit and the busy
organization to complete writes in every measurement bucket. Never count
a throttled request as successful or omit it from the
denominator. Compare against the matching quiet control and publish both
baselines to prevent a slower control hiding a regression.

| Pass condition for both burst sizes | Required bound |
| --- | --- |
| Additional peer timeouts, 5xx, busy failures or capacity refusals | Zero. Internally retried burst-induced busy errors below 0.1%. |
| Peer read p95 | At most twice the quiet value and at most 200 ms |
| Peer write p95 | At most 2.5 times the quiet value and at most 500 ms |
| Peer throughput | At least 85% of the corresponding steady rate, normalized per peer |
| Peer stream delivery | p95 at most 1,000 ms and zero gaps |
| Peak WAL and free space | At most 64 MiB peak WAL and no disk exhaustion |

Fail on cross-organization disclosure, unhandled 5xx, panic, ledger
verification failure or an unrecovered busy or reader-wait error in
the quiet run. Report each peer and the aggregate. Hold rollout if either
burst fails. A passing relative test does not authorize a paid benchmark
or establish a maximum tenant count.

Roll out separately after approval. Start in measurement mode, compare
would-refuse counts with observed traffic, then enforce on one disposable
hub. Roll back to the previous reviewed configuration if a control fails.
Drain permits and reconcile storage before disabling accounting. Keep
the existing policy rules, data and audit history intact.
