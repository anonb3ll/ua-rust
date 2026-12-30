# Cost Ledger and Budget Hard-Stops (Design)

> **Status.** S0 (this design, task #3003) was signed off by the operator on
> 2026-12-15, with all three decisions of §11 approved as recommended.
> S1 is built (task #3077): the `ua-cost` crate, the `cost.v1` schema part
> and its tenant part, `cost_record` and `cost_rollup` (§8.1), and the
> `agent.cost.recorded` egress rule. S2 is built (task #3078): the `budgets:`
> block in `policy.yaml` with hub-wide fail-closed validation, `budget_status`
> (with `uncovered_unknown_runs` / `uncovered_unknown_microusd`), deduplicated
> `agent.budget.warning` emission from `cost_record`, `budget_override_request`
> / `budget_override_revoke` consuming a human `Authority::Operator` approval
> receipt, and egress rules for `agent.budget.*`. S3 is built (task #3079):
> additive `dispatch.v6.run_halt` (`dispatch_run_halts`) and
> `organization.v1.dispatch_run_halt` schema parts, `active_run_halt` query
> split (global/org `active_halt` for admissions vs per-run `active_run_halt`
> for item claim, executor launch/supervise, reaper, and node heartbeat),
> `BEGIN IMMEDIATE` hard-stop and warn gates in `task_claim` (admission and
> lease renewal), `task_update(status="doing")`, `dispatch_task` /
> `dispatch_resume`, `node_dispatch`, and atomic in-flight `cost_record`
> run-halts with `budget_stop: true` and deduplicated `agent.budget.blocked` /
> `agent.budget.run_stop` events. S4 is built (task #3080): Claude Code, Codex,
> and Antigravity stream/receipt usage parsers with billing detection and
> sticky `cost_complete`, the `ua usage measure` / `ua usage hook` interactive
> transcript reporter, and read-only `GET /api/costs` + `/ui/app/costs`
> (legacy `/ui/costs` redirects).
> Slice 2 of epic #3191 (task #3193, [team-board-and-steering.md](team-board-and-steering.md))
> extends `policy.yaml` `budgets:` with optional `limit_tokens`
> (`input_tokens + output_tokens` across all billing classes, with cache and
> reasoning stored as non-double-counted breakdown columns) and task-scope
> `include_descendants`, adds `task_id` + `include_descendants` mission/subtree
> filtering to `cost_rollup`, `GET /api/costs`, and `budget_status`, and adds
> Pi (`--mode json`) and ACP usage parsers to `ua-cost::usage`.

## 1. Purpose

Any operator running an AI fleet across multiple harnesses (Claude Code, Codex,
Cursor, Gemini CLI, Antigravity, Copilot, OpenCode, Hermes) needs one
authoritative answer to two questions:

1. **What did this organization, agent, or task spend?** (Tamper-evident,
   principal-attributed, org-scoped spend history across harness-reported,
   executor-parsed, and gateway-reported usage.)
2. **Stop before spend exceeds budget.** (Warn at a threshold and fail closed
   at the limit across new claims, dispatches, and active runs, with operator
   overrides routed through the existing human approval gate.)

The same append-only, idempotency-keyed spend records stay authoritative in
local SQLite (self-hosted deployments work 100% offline) and can feed an
optional warehouse/billing export sink (`ua_cost`) so invoices reconcile
directly against signed evidence bundles.

## 2. Alignment with Design Principles

Every choice below follows [design-principles.md](design-principles.md):

- **One call path (#1):** Recording spend, reading rollups, and requesting
  budget overrides all enter through the governed `Registry` call wrapper.
- **Authority from identity (#2):** Who may view another agent's spend or
  approve a budget override comes from `ua-org::authz`, never from a session
  profile.
- **One mechanism per concern (#3):** Budget overrides use the existing
  `approvals` queue and cryptographic approval receipts — never a second
  bypass table or magic flag. Stopping an active run that crosses a `block`
  budget extends the existing `ua_store::dispatch_halt` module
  (`crates/ua-store/src/dispatch_halt.rs`) with an additive run-halt schema
  part (`dispatch.v6.run_halt`) and a dedicated run-scoped query
  (`active_run_halt`), keeping global/org admission checks (`active_halt`)
  separate — never inventing a parallel halt subsystem.
- **Provable history (#4):** Every recorded spend event, budget warning,
  budget refusal, and override grant appends a hash-chained `event_log` row
  carrying `org_id` and a stamped principal `actor: {org_id, kind, id}`.
- **Tenant-aware from the start (#5):** Every new table is a classified tenant
  table carrying `org_id NOT NULL`, indexed on `org_id`, and covered by
  two-organization isolation tests.
- **Fail closed (#6):** A malformed `budgets:` block in `policy.yaml` refuses
  claims and dispatches (`policy_unavailable`) until repaired. Missing pricing
  never silently becomes `$0`.
- **Forward-only schema (#7) & crates by family (#8):** Storage lives in a new
  `ua-store` schema part (`cost.v1`); business logic lives in a dedicated
  `crates/ua-cost/` crate rather than expanding `ua-tools`.
- **Hub governs; agents do the work (#9):** The hub makes no model calls and
  never fabricates provider prices.
- **Off by default (#11):** Omitting `budgets:` from `policy.yaml` disables
  budget enforcement with zero claim/dispatch overhead.

## 3. Cost Model and Classification

### 3.1 Integer Microdollars

All monetary values in storage, ledger payloads, policy evaluation, and API
responses are stored and compared as signed 64-bit integer **microdollars**
(`cost_microusd: i64`, where `$1.00 == 1_000_000` microusd).

- Eliminates binary floating-point rounding drift across thousands of micro-cent
  token charges and hard-stop boundary comparisons (`committed >= limit`).
- Human-facing YAML (`limit_usd`, `run_reserve_usd`) and JSON inputs parse
  exact decimal strings or finite non-negative numbers into `i64` microdollars,
  refusing `NaN`, infinity, negative values, sub-microdollar precision loss
  beyond 6 decimal places (rounded up conservatively on spend, down on limits),
  and overflow.

### 3.2 Cost Classes

Every recorded spend item belongs to exactly one mutually exclusive cost class
(carried forward from the Python-hub accounting design). Dollar budget charges
aggregate **per distinct run** (with standalone events where `run_id IS NULL`
treated as their own single-event run):

| Class | Meaning | Per-run dollar budget charge |
|---|---|---|
| `priced` | Explicit `cost_microusd` reported, `cost_complete: true`, `billing: "api"` | Exact `sum(cost_microusd)` |
| `unknown_cost` | No USD reported or `cost_complete: false` (e.g., cut-short run, CLI prints tokens only, mixed retry with an unpriced attempt) | `sum(known_microusd) + run_reserve_microusd` (one reserve per distinct unknown-cost run, not per item or attempt) |
| `subscription` | `billing: "subscription"` (native OAuth / seat-based subscription login) | `0` microusd; tokens tracked separately |
| `local` | `billing: "local"` (local model inference) | `0` microusd by definition |

Invariants:

1. **Sticky `cost_complete: false`:** Once any attempt of a run is recorded
   with unknown or incomplete pricing, `cost_complete` remains `false` across
   later heartbeats, retries, and finishes. Missing telemetry never turns into
   `$0`. Note that `cost_complete: false` is sticky for classification: when
   `run_reserve_usd` is left at its `0` default, an unpriced run contributes
   `0` reserve to `committed`, so `budget_status` (§8) and
   `agent.budget.warning` (§5) explicitly report `uncovered_unknown_runs` and
   `uncovered_unknown_microusd` so operators see unpriced-harness blind spots
   in tooling and the ledger rather than discovering them in an incident.
2. **Sticky `api` billing:** Across retries or replays of a single run, once
   any attempt is billed as `api`, a later report cannot reclassify that run as
   `subscription` or `local` to exempt prior API spend.
3. **No invented prices:** When a harness or transcript reports token counts
   without a dollar figure, the hub stores the tokens and classifies the event
   as `unknown_cost` (charging one `run_reserve_microusd` for that run, not
   once per attempt). Optional operator-managed rate cards are out of scope for
   S1–S3; if added later they must be stamped `price_source: "catalog"`
   distinct from `"reported"`.
4. **Explicit token breakdown:** `input_tokens`, `output_tokens`,
   `cache_read_tokens`, `cache_write_tokens`, and `reasoning_tokens` are stored
   as non-negative `i64` columns so cache-heavy workloads remain auditable.

### 3.3 Usage Sources

Each `cost_events` row records its `source`:

- `executor_parsed`: parsed by the hub or node executor from harness output
  streams after child completion (e.g., Claude Code `stream-json` result,
  Codex `turn.completed.usage`, Antigravity `result.usage`).
- `harness_reported`: reported by an interactive harness session or hook via
  `cost_record` (bounded to the caller's own verified principal and active or
  recently closed run).
- `gateway_reported`: emitted by a governed gateway or downstream MCP server
  when metering tool/model calls directly.
- `manual_reconcile`: operator-entered adjustment (requires `Authority::Operator`)
  to settle an `unknown_cost` run with an actual provider invoice figure.

## 4. Storage Schema (`cost.v1`)

To avoid scanning `event_log` JSON payloads inside hot `BEGIN IMMEDIATE` claim
and dispatch transactions, `ua-store` adds one forward-only schema part
`cost.v1` with two classified tenant tables:

### 4.1 `cost_events`

```sql
CREATE TABLE cost_events (
    id                 TEXT PRIMARY KEY,               -- ULID
    org_id             TEXT NOT NULL REFERENCES orgs(id),
    principal_kind     TEXT NOT NULL,                  -- 'agent' | 'node' | 'user'
    principal_id       TEXT NOT NULL,                  -- stable UUID/ID (survives renames)
    agent_label        TEXT NOT NULL,                  -- label at record time (informational)
    run_id             TEXT,                           -- dispatch_runs.id or session run id
    task_id            INTEGER,                        -- tasks.id (nullable)
    session_id         TEXT,                           -- session id (nullable; #3070)
    attempt            INTEGER NOT NULL DEFAULT 1,
    idempotency_key    TEXT NOT NULL,                  -- unique per org_id
    source             TEXT NOT NULL,                  -- executor_parsed | harness_reported | gateway_reported | manual_reconcile
    billing            TEXT NOT NULL,                  -- api | subscription | local | unknown
    provider           TEXT NOT NULL DEFAULT '',
    model              TEXT NOT NULL DEFAULT '',
    input_tokens       INTEGER NOT NULL DEFAULT 0,
    output_tokens      INTEGER NOT NULL DEFAULT 0,
    cache_read_tokens  INTEGER NOT NULL DEFAULT 0,
    cache_write_tokens INTEGER NOT NULL DEFAULT 0,
    reasoning_tokens   INTEGER NOT NULL DEFAULT 0,
    cost_microusd      INTEGER,                        -- NULL when unknown
    cost_complete      INTEGER NOT NULL DEFAULT 1,     -- 0 | 1 (sticky false per run)
    recorded_at        TEXT NOT NULL,                  -- RFC 3339 UTC
    ledger_ulid        TEXT NOT NULL,                  -- paired event_log.ulid
    UNIQUE (org_id, idempotency_key)
);

CREATE INDEX idx_cost_events_org_time
    ON cost_events (org_id, recorded_at);
CREATE INDEX idx_cost_events_org_principal_time
    ON cost_events (org_id, principal_id, recorded_at);
CREATE INDEX idx_cost_events_org_task_time
    ON cost_events (org_id, task_id, recorded_at)
    WHERE task_id IS NOT NULL;
CREATE INDEX idx_cost_events_org_run
    ON cost_events (org_id, run_id)
    WHERE run_id IS NOT NULL;
```

As built in S1 (`crates/ua-cost/src/schema.rs`), the table differs from the
sketch above in four ways: `session_id` (nullable) lets a rollup group by
session (approved in #3070); every object is created `IF NOT EXISTS`, as
every schema part in this repository is; `CHECK` constraints hold the
documented domains (non-negative tokens and cost, `attempt >= 1`,
`cost_complete IN (0,1)`, the known `source` and `billing` values, and
`principal_kind IN ('agent','node','user','system')`, `system` being a
`PrincipalKind` a verified credential can carry); and the generated
`cost_events_org_exists` / `cost_events_org_immutable` triggers and no-move
guards come from the tenant part `organization.v1.cost`, registered right
after `cost.v1`.

### 4.2 `budget_overrides`

```sql
CREATE TABLE budget_overrides (
    id                 TEXT PRIMARY KEY,               -- ULID
    org_id             TEXT NOT NULL REFERENCES orgs(id),
    budget_name        TEXT NOT NULL,
    scope_kind         TEXT NOT NULL,                  -- 'org' | 'agent' | 'task'
    scope_id           TEXT NOT NULL,                  -- org_id | principal_id | canonical decimal task_id (e.g. "42")
    extra_microusd     INTEGER NOT NULL,               -- > 0
    reason             TEXT NOT NULL,
    approval_id        INTEGER NOT NULL,               -- FK / reference to approvals.id
    granted_by_kind    TEXT NOT NULL,                  -- 'user'
    granted_by_id      TEXT NOT NULL,
    created_at         TEXT NOT NULL,
    expires_at         TEXT NOT NULL,                  -- UTC RFC 3339; must be > created_at
    revoked_at         TEXT,
    ledger_ulid        TEXT NOT NULL
);

CREATE INDEX idx_budget_overrides_active
    ON budget_overrides (org_id, budget_name, scope_kind, scope_id, expires_at)
    WHERE revoked_at IS NULL;
```

As built in S1, `approval_id` is `INTEGER NOT NULL REFERENCES approvals(id)`,
the comments' domains are `CHECK` constraints (`scope_kind`,
`extra_microusd > 0`, `expires_at > created_at`), and the table takes the
same generated organization triggers from `organization.v1.cost`. Nothing
writes it until S2.

**`scope_id` encoding (`TEXT` vs `tasks.id INTEGER`):** `scope_id` is a
polymorphic `TEXT` key spanning `orgs.id` (`TEXT`), `principal_id` (`TEXT`),
and `tasks.id` (`INTEGER`). For `scope_kind = 'task'`, `scope_id` MUST store
the canonical base-10 decimal string form of `tasks.id` (positive integer, no
leading zeros, no sign — e.g., `"42"`, formatted via `task_id.to_string()` and
validated on write against an existing task in `org_id`). Every lookup or join
against task-scoped overrides MUST bind the canonical decimal string parameter
(`scope_kind = 'task' AND scope_id = ?` with `task_id.to_string()`) rather than
relying on SQLite implicit `TEXT`/`INTEGER` affinity casts, ensuring queries
hit `idx_budget_overrides_active` directly without type mismatches or
index-defeating casts.

### 4.3 Atomicity and Idempotency

- Inserting into `cost_events` and appending `agent.cost.recorded` to
  `event_log` execute inside a **single `BEGIN IMMEDIATE` transaction**.
- Replaying an existing `(org_id, idempotency_key)` returns the original
  `{ cost_event_id, ledger_ulid, duplicate: true }` without inserting a second
  row or appending a second ledger event.
- If a caller submits a different payload under an already-used
  `idempotency_key`, the hub refuses with `idempotency_conflict`.
- `UNIQUE (org_id, idempotency_key)` is org-scoped; callers should namespace
  keys by principal and run (e.g., `<principal_id>:<run_id>:<attempt>`) so
  independent agents in the same org do not collide on key names.
- `cost_events` rows are append-only: the `cost.v1` triggers
  `cost_events_append_only_update` and `cost_events_append_only_delete`
  abort every `UPDATE` and `DELETE`. Corrections (e.g., settling an `unknown_cost` run or recording an
  incremental delta) append a new event referencing the same `run_id`; per-run
  rollups aggregate monotonically and preserve sticky `cost_complete = 0` and
  sticky `billing = 'api'`.

## 5. Ledger Channels and Bundle Export

All new channels leave `"actor"` absent in the writer payload so
`ledger::stamp_actor` stamps the verified principal `{org_id, kind, id}`
automatically (matching #2887 and #2995).

Budget warning, block, and run-stop events are deduplicated using a canonical
UTC **`period_key`** that identifies the active budget window:

- `period: day` → `YYYY-MM-DD` (UTC calendar day, e.g., `2026-12-12`)
- `period: month` → `YYYY-MM` (UTC calendar month, e.g., `2026-12`)
- `period: lifetime` (`scope: task` only) → `"total"`
- Rolling windows (if added in a later slice) → `rolling:<seconds>:<window_start_rfc3339_utc>`

| Channel | Exported in bundle (`crates/ua-store/src/evidence_bundle/export_schema.rs`) | Deduplication | Key fields |
|---|---|---|---|
| `agent.cost.recorded` | Yes (explicit field allow-list, no prompts/free text) | Via `cost_events(org_id, idempotency_key)` | `org_id`, `cost_event_id`, `run_id`, `task_id`, `source`, `billing`, `provider`, `model`, `input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_write_tokens`, `reasoning_tokens`, `cost_microusd`, `cost_complete`, `actor` |
| `agent.budget.warning` | Yes | Once per `(org_id, budget_name, scope_id, period_key)` | `org_id`, `budget_name`, `scope_kind`, `scope_id`, `period_key`, `committed_microusd`, `limit_microusd`, `warn_pct`, `uncovered_unknown_runs`, `uncovered_unknown_microusd`, `actor` |
| `agent.budget.blocked` | Yes | Once per `(org_id, budget_name, scope_id, period_key)` | `org_id`, `budget_name`, `scope_kind`, `scope_id`, `period_key`, `committed_microusd`, `limit_microusd`, `effective_limit_microusd`, `reserve_microusd`, `gate`, `actor` |
| `agent.budget.run_stop` | Yes | Once per `(org_id, budget_name, run_id, period_key)` | `org_id`, `budget_name`, `run_id`, `period_key`, `committed_microusd`, `limit_microusd`, `effective_limit_microusd`, `halt_scope`, `actor` |
| `agent.budget.override_granted` | Yes | None (every approval is distinct) | `org_id`, `override_id`, `budget_name`, `scope_kind`, `scope_id`, `extra_microusd`, `approval_id`, `expires_at`, `actor` |
| `agent.budget.override_revoked` | Yes | None | `org_id`, `override_id`, `budget_name`, `scope_kind`, `scope_id`, `revoked_at`, `actor` |

Deduplicating warning/block/run-stop events per `period_key` prevents polling
executors from flooding the ledger while guaranteeing the first crossing in
each window is always auditable.

## 6. Budget Policy Surface (`policy.yaml`)

Budgets are declared beside tool policy rules in `policy.yaml` (versioned by
`config_revisions`, reloaded automatically on change, fail-closed on parse or
validation error). Two operational properties follow directly from
`policy_file` being one hub-wide setting (`docs/organization.md`):

- **Hub-operator managed:** Until per-tenant budget management lands in a
  hosted control plane, budgets are authored by the hub operator (including
  when using `org_id` selectors); a customer org cannot set or raise its own
  cap.
- **Hub-wide parse blast radius:** A malformed or invalid budget rule fails
  `Policy` loading and causes governed claims and dispatches to fail closed
  with `policy_unavailable` **across every organization on the hub**, matching
  how `policy.yaml` already fails closed.

```yaml
# Note: `policy.yaml` fails closed on an empty `rules:` list (`EMPTY_POLICY_DENY_ALL`),
# so include tool rules alongside `budgets:` when configuring a policy file.
version: 1
rules:
  - { name: allow-all, type: tool, tool: "*", action: allow }
budgets:
  - name: org-monthly-cap
    scope: org                           # org | agent | task
    org_id: default                      # optional; omit for every org (or "*" explicitly)
    period: month                        # day | month | lifetime (lifetime valid for task only)
    limit_usd: "500.00"
    warn_pct: 80                         # default 80 (1..=100)
    run_reserve_usd: "2.50"              # default 0
    action: block                        # block (default) | warn

  - name: builder-daily
    scope: agent
    org_id: default
    agents: ["builder-*"]                # required for scope: agent; never empty
    period: day
    limit_usd: "50.00"
    warn_pct: 80
    run_reserve_usd: "2.00"
    action: block

  - name: task-hard-cap
    scope: task
    period: lifetime                     # accumulates across the task's entire lifetime
    limit_usd: "25.00"
    warn_pct: 75
    run_reserve_usd: "1.00"
    action: block
```

### 6.1 Validation Rules (Fail Closed)

- Budget `name` must be unique within the file (`[a-zA-Z0-9_-]{1,64}`).
- `scope: agent` requires a non-empty `agents` list (exact labels, principal
  IDs, or glob patterns). `scope: org` and `scope: task` forbid `agents`.
- `period: lifetime` (`period_key = "total"`) is valid only for `scope: task`;
  `day` and `month` use UTC calendar boundaries (`YYYY-MM-DD`, `YYYY-MM`).
- `limit_usd` must be strictly positive (`limit_microusd > 0`);
  `run_reserve_usd` must be `>= 0` and `<= limit_usd`.
- `warn_pct` must be in `1..=100`.
- Unknown keys are rejected (`#[serde(deny_unknown_fields)]`).
- Any parse or validation error fails the entire `Policy` load, causing
  governed claims and dispatches to fail closed hub-wide with
  `policy_unavailable`.

### 6.2 Committed Spend Calculation

For a candidate action `(org_id, principal_id, agent_label, task_id)` and a
matching budget rule `B` in window `[period_start, period_end)`:

```text
recorded_known =
    SUM(cost_microusd) over cost_events matching (org_id, B.scope, window)
    belonging to finished runs (or standalone events with run_id IS NULL)
    where billing == 'api' AND cost_microusd IS NOT NULL

unknown_finished_runs =
    COUNT(DISTINCT COALESCE(run_id, 'event:' || id)) of finished runs
    (and standalone events with run_id IS NULL) in window matching (org_id, B.scope)
    with billing IN ('api', 'unknown') AND cost_complete == 0

open_run_exposure =
    SUM over active open runs matching (org_id, B.scope) (active lease or running dispatch):
      - if open run has billing in ('subscription', 'local') -> 0
      - else if open run has cost_complete == 0              -> open_known + B.run_reserve_microusd
      - else                                                 -> max(B.run_reserve_microusd, open_known)

active_override =
    SUM(extra_microusd) over budget_overrides matching (org_id, B.name, B.scope, scope_id)
    where revoked_at IS NULL AND expires_at > now

effective_limit = B.limit_microusd + active_override
committed       = recorded_known + (unknown_finished_runs * B.run_reserve_microusd) + open_run_exposure
```

Reserves are charged **per distinct run**, not per individual event or retry
attempt: a run with three unpriced attempts contributes
`sum(known_microusd) + 1 * B.run_reserve_microusd` (consistent with §3.2).
Standalone `cost_events` rows where `run_id IS NULL` count as single-event runs
via `COALESCE(run_id, 'event:' || id)`. Active open runs are partitioned into
`open_run_exposure` so partial `open_known` spend is never double-counted with
`recorded_known`.

When multiple budgets match (e.g., an `org` cap, an `agent` cap, and a `task`
cap), **every matching budget is evaluated**; the strictest outcome wins (any
`block` refusal blocks the action; warnings from all crossed budgets are
returned together).

## 7. Enforcement Gates and Operator Overrides

### 7.1 Hard-Stop Gate Placement

Budget evaluation runs inside the **same `BEGIN IMMEDIATE` write transaction**
as the guarded mutation, immediately after org-suspension and kill-switch
(`active_halt`) checks so simultaneous callers serialize cleanly against the
same remaining headroom:

| Gate | Location | Behaviour at `committed >= effective_limit` or `committed + reserve > effective_limit` |
|---|---|---|
| `task_claim` (new claim) | `crates/ua-tools/src/families/tasks/write.rs` | Under `block`: refuse with `UaError::denied("budget_exceeded", ...)` and structured budget details; under `warn`: admit with `budget_warnings` |
| `task_claim` (lease renewal by current holder) | `crates/ua-tools/src/families/tasks/write.rs` | Under `block`: **refuse** with `UaError::denied("budget_exceeded", ...)` once `committed >= effective_limit` (and raise a run-scoped halt via `ua_store::dispatch_halt` if an active run is attached, emitting `agent.budget.run_stop` once); under `warn`: admit with `budget_warnings` |
| `task_update(status="doing")` | `crates/ua-tools/src/families/tasks/write.rs` | Checked identically to a new claim when transitioning into `doing` |
| `dispatch_start` | `crates/ua-tools/src/families/dispatch/executor.rs` | Checked inside the launch transaction beside `active_halt`; refuses launching a new local or remote run under `block` |
| `node_dispatch` | `crates/ua-tools/src/families/node_queue/mod.rs` | Checked inside the enqueue transaction beside `active_halt`; refuses queueing work under `block` |
| `cost_record` (in-flight spend on active run) | `crates/ua-cost/` / `crates/ua-tools/` | Under `block`: when an active run (`run_id IS NOT NULL`) crosses `committed >= effective_limit`, atomically insert a run-scoped halt in `dispatch_run_halts` (`dispatch.v6.run_halt`, consulted via `active_run_halt`), emit `agent.budget.run_stop` once, and return `budget_stop: true`; under `warn`: emit `agent.budget.warning` once and return `budget_warnings` |

#### In-Flight Hard-Stop Enforcement

A `block` budget stops active work as well as new admissions; `run_stop` is
**never advisory-only**. Two concrete mechanisms enforce the cap atomically:

1. **Run-scoped halt via `ua_store::dispatch_halt` (`dispatch.v6.run_halt` + `active_run_halt`):**
   `dispatch_halts` (`dispatch.v5.kill_switch`) has `scope TEXT PRIMARY KEY`,
   a global/org `CHECK` constraint, and an immutable-scope trigger, so run
   halts must not be stuffed into `dispatch_halts` or returned by
   `active_halt(conn, org)` (otherwise `node_queue/claim.rs:174` and
   admission gates would refuse every other run in that organization).
   Instead, Slice S3 opens an additive schema part **`dispatch.v6.run_halt`**
   (pinned in `crates/ua-tools/tests/fixtures/schema_part_names.txt` beside
   `dispatch.v5.kill_switch`) adding a tenant-scoped `dispatch_run_halts`
   table `(org_id, run_id, reason, actor, created_at, cleared_at)` and splits
   the `ua_store::dispatch_halt` query API cleanly:
   - **Admissions consult global/org halts only:** `dispatch_start`,
     `node_dispatch`, and `node_queue/claim.rs` continue to call
     `active_halt(conn, org)` (global `*` or org `<org_id>` only) for new
     work and unrelated runs, so a run-scoped budget halt never blocks
     sibling runs in the same org.
   - **Queued-but-not-started items for the halted run:** Raising a run
     halt in `dispatch_run_halts` **cancels all queued-but-not-started
     items for that `(org_id, run_id)` in the same `BEGIN IMMEDIATE` write
     transaction** (and `node_queue/claim.rs` / executor launch checks
     `active_run_halt(conn, org, item.run_id)` for the specific candidate
     item's `run_id` before transitioning it to running), so a queued item
     belonging to a halted run can never start after the cap trips.
   - **Live execution & reaper consult global/org/that-run:**
     `dispatch/executor.rs`, `dispatch/reaper.rs`, `dispatch/halt.rs`, and
     in-flight node heartbeat cancellation call a dedicated
     `active_run_halt(conn, org, run_id)` (checking global `*`, org
     `<org_id>`, or an uncleared `dispatch_run_halts` row for `run_id`).
   When `cost_record` or a gate evaluation observes `committed >= effective_limit`
   on a `block` budget during an active run, the same `BEGIN IMMEDIATE`
   transaction inserts the `dispatch_run_halts` row and appends
   `agent.budget.run_stop` once; the row is marked cleared when the run
   reaches a terminal transition. No parallel halt subsystem is invented,
   and an executor-managed run cannot ignore the cap.
2. **Lease-renewal refusal (`budget_exceeded`):**
   `task_claim` lease renewals by the current holder are **refused** with
   `UaError::denied("budget_exceeded", ...)` once `committed >= effective_limit`
   on any matching `block` budget. Interactive or external harnesses running
   outside the dispatch supervisor therefore lose lease renewal immediately and
   cannot keep extending a lease past the cap.

Together, in-flight run-scoped halts and lease-renewal refusal close the
unbounded-renewal hole and make the `run_reserve_usd = 0` default safe for
`block` budgets (see §11.3).

### 7.2 Refusal Error Shape

Every `budget_exceeded` denial returns machine-readable details so harnesses,
executors, and UIs surface an actionable message without guessing:

```json
{
  "error": "denied",
  "reason_code": "budget_exceeded",
  "message": "budget \"builder-daily\" (agent scope, period 2026-12-12) exhausted: $50.00 / $50.00 committed (reserve $2.00)",
  "details": {
    "budget": "builder-daily",
    "scope": "agent",
    "period": "2026-12-12",
    "committed_microusd": 50000000,
    "limit_microusd": 50000000,
    "effective_limit_microusd": 50000000,
    "reserve_microusd": 2000000,
    "override_tool": "budget_override_request"
  }
}
```

### 7.3 Operator Override (Approval-Gated)

An operator increases headroom for an exhausted budget via a governed,
always-gated tool `budget_override_request`:

- Arguments: `{ budget_name, scope_kind, scope_id, extra_usd, expires_in_seconds (max 7d), reason }`.
- Always parks for human approval (`approvals` table, bound to exact canonical
  arguments and `org_id`).
- A human holding `Authority::Operator` (`crates/ua-org/src/authz.rs:40-73`,
  the human-only authority variant in `ua-org`, same org) approves via the
  Control Center passkey flow or CLI.
- Re-submitting with the approved pass atomically inserts `budget_overrides`
  and appends `agent.budget.override_granted` referencing `approval_id`.
- Overrides expire automatically at `expires_at` and may be revoked early via
  `budget_override_revoke` (`Authority::Operator`).

## 8. Governed Tool Surface (`crates/ua-cost/`)

| Tool | Mutating? | Authority / Profile | Purpose |
|---|---|---|---|
| `cost_record` | Yes | Verified agent, node, or human (`developer`, `coordinator`, `operator`) | Append a spend event with durable org-scoped `idempotency_key`; fenced to caller's own principal/run unless caller holds `Authority::Operator` (S1 has no executor authority; see §8.1); if a `block` budget is crossed on an active run, atomically raises a run-scoped halt via `ua_store::dispatch_halt` and emits `agent.budget.run_stop` once; returns `{ cost_event_id, ledger_ulid, duplicate, budget_warnings, budget_stop }` |
| `cost_rollup` | Read-only | `developer`, `coordinator`, `operator`, `research` | Aggregate `cost_events` in caller's org by `org`, `agent`, `task`, `provider`, `model`, or `billing` over `[since, until)` (default current UTC month); non-operators see only their own principal unless org-wide read is granted |
| `budget_status` | Read-only | `developer`, `lead`, `coordinator`, `operator`, `reviewer`, `research` | Return live `committed_microusd`, `limit_microusd`, `effective_limit_microusd`, `remaining_microusd`, `open_run_reserve_microusd`, `active_override_microusd`, `uncovered_unknown_runs`, `uncovered_unknown_microusd`, and `state` (`ok` \| `warning` \| `exhausted`) per matching budget |
| `budget_override_request` | Yes (always-gated) | Parked for human `Authority::Operator` | Request time-bounded extra headroom on a named budget; consumes one human approval receipt |
| `budget_override_revoke` | Yes | Human `Authority::Operator` | Revoke an active budget override early |

### 8.1 S1 Tool Shapes (as built)

`cost_record` (mutating; profiles `developer`, `lead`, `coordinator` and
`operator`; denied to `reviewer`, the read and review surface):

- Arguments: `idempotency_key` (required, 1-256 printable characters),
  `source` and `billing` (required, the §3.3 and §3.2 values), `run_id`,
  `session_id` (letters, digits and `. _ : -`, up to 128), `task_id` (a task
  of the caller's organization), `attempt` (default 1), `provider`, `model`
  (letters, digits and `. _ : @ / + -`, up to 128), `input_tokens`,
  `output_tokens`, `cache_read_tokens`, `cache_write_tokens`,
  `reasoning_tokens` (default 0, never negative), `cost_usd`, and
  `cost_complete` (default `true`).
- Money: `cost_usd` is the one money argument, a decimal string (`"0.0125"`,
  exact) or a finite non-negative JSON number (parsed by its shortest decimal
  form). It is stored as integer micro-USD, more than six decimals rounding
  up; a value that does not fit an `i64` of microdollars is refused. Omitted,
  the spend is unknown: on `api` or `unknown` billing the event is stored
  with `cost_complete = 0`, never as `$0`.
- Attribution: the verified caller's principal and label. A caller whose
  credential names no principal id (stdio, an unauthenticated local caller,
  the CLI) is recorded as `principal_kind` `user` when it is a verified
  person and `agent` otherwise, with its label as `principal_id`. Only an
  operator (`ua_org::authz`, `Authority::Operator` in the caller's
  organization) may pass `principal_kind`, `principal_id` and `agent_label`
  (all three) to attribute spend to another principal, or record
  `source: "manual_reconcile"`. In S1 that check is
  `Authz::holds(Operator, caller.org_id)`, which only the default
  organization's verified humans pass, so in any other organization even an
  `org_owner` person is not an operator here; per-organization operator
  authority (`require_org_operator`) is a follow-up before hosted billing.
- Run fence: a `run_id` belongs to the principal that first recorded under
  it in the organization. A report under a `run_id` that already has a row
  of a different principal in the same organization is refused with
  `run_fenced` (a conflict) and writes nothing, unless the caller is an
  operator (the same `Authz::holds(Operator, caller.org_id)` check). The
  refusal says only that the run is fenced, never which principal holds it.
  The fence is judged against the principal the row would be attributed to
  (the caller's own, or the one an operator names), and it is read inside
  the same write transaction as the insert, so two concurrent writers cannot
  both pass it. S1 has no executor authority: an executor reports as its own
  principal and is fenced like any other caller; only an operator may write
  into another principal's run (for example to reconcile it). A run id of
  another organization never fences this one. An identical replay of an
  already-recorded key still returns `duplicate: true`. Namespace run ids by
  principal (`<principal_id>:<run>`) to keep them yours.
- Reply: `{ok, cost_event_id, ledger_ulid, duplicate, budget_warnings: [],
  budget_stop: null}`. A replay with the identical payload returns the
  original ids with `duplicate: true`; a different payload is refused with
  `idempotency_conflict`; a run another principal holds is refused with
  `run_fenced`; a task of another organization is refused exactly like a
  missing one (`not_found`).

`cost_rollup` (read-only; also profile `research`):

- Arguments: `group_by` (`org` default, `agent`, `task`, `session`, `run`,
  `provider`, `model`, `billing`), `since` and `until` (RFC 3339, second
  precision, `[since, until)`; default the current UTC month).
- Scope: the caller's organization. A caller that is not an operator sees
  only its own principal's rows (`scope: "own"`); an operator sees the
  organization's (`scope: "org"`).
- Reply: `{ok, org_id, group_by, since, until, scope, groups: [...], totals}`.
  Each group (keyed by `key`; an `agent` group also names `principal_kind`,
  `principal_id` and its newest `agent_label`) and the totals carry `events`,
  `runs`, the five token counts, `priced_microusd` (the reported micro-USD of
  rows whose run is billed `api`, §6.2's `recorded_known`),
  `unknown_cost_runs`, `incomplete_runs` (runs that are `unknown_cost` or
  have any event recorded `cost_complete = 0`, whatever the billing),
  `cost_complete` (false when `incomplete_runs` is not 0) and `classes` (run
  counts per class; a `subscription` or `local` run still charges `$0` when
  incomplete). A run is its principal and its `run_id` together
  (`(principal_kind, principal_id, run_id)`): rows of two principals under
  one `run_id` (an operator's, or legacy or imported rows) are two runs,
  counted apart in `runs`, and one never changes the other's class or
  completeness, in an `own` or an `org` rollup alike; a `run` group keyed by
  that `run_id` holds both. A run's class is decided over its
  whole history (sticky `cost_complete = 0` and sticky `api`; its effective
  billing is the most chargeable one reported: `api`, `unknown`,
  `subscription`, `local`), `billing` groups each run by that effective
  billing, and a run counts once in each group it has rows in. Every figure
  is an integer and every sum is checked (`cost_overflow`).

### 8.2 S4 Parsers, Interactive Transcript Hook, and Read-Only Views (as built)

- **Executor & node-queue usage parsers (`ua-cost::usage`):**
  - Supervised dispatch runs whose harness name or `argv[0]` resolves to
    `claude`, `codex`, or `agy` stream-parse JSONL stdout line-by-line
    (surviving run-log truncation) and atomically record a
    `source: "executor_parsed"` spend row in the exit transaction.
  - Billing is resolved from the harness's configured `provider_account`
    (`provider_accounts.billing`), failing safe to `api` whenever stream or
    environment evidence indicates a metered API key (`ANTHROPIC_API_KEY`,
    `OPENAI_API_KEY`, `CODEX_API_KEY`, `OPENROUTER_API_KEY`, or a non-`"none"`
    Claude `apiKeySource`), and staying `unknown` otherwise.
  - Non-zero exits, timeouts, kills, and cut-short streams without a terminal
    result event record `cost_complete: false` (sticky).
  - Remote `node_receipt` preserves bounded `receipt.usage` (or parses
    `receipt.usage_output` / stream-JSON `receipt.text` for `claude`, `codex`,
    `agy`, `acp:claude`, `acp:codex`) and records `source: "executor_parsed"`
    atomically with the receipt, forcing `cost_complete: false` when
    `status != "finished"` or `truncated: true`.
- **Interactive transcript measurement & opt-in Stop/SessionEnd hook (`ua usage`):**
  - `ua usage measure` reads local Claude Code transcripts
    (`<projects>/<proj>/<session>.jsonl` plus `<session>/subagents/*.jsonl`,
    counting each assistant message once per message id and skipping
    `<synthetic>`) or Codex rollouts (`sessions/YYYY/MM/DD/rollout-*-<session>.jsonl`)
    over disjoint `[since, until)` windows; with `--report`, posts
    `cost_record` (`source: "harness_reported"`) over Streamable HTTP `/mcp`.
  - `ua usage hook` handles Claude Code `PostToolUse` (`task_claim` /
    `task_update`), `Stop`, and `SessionEnd` hook payloads on stdin with a
    locked, forward-only per-session cursor under `~/.cache/ua-usage-hook/`
    so `Stop` followed by `SessionEnd` never double-counts messages. Live hook
    installation in agent config files is operator-managed (red tier) and not
    written automatically.
- **Inline `task_update(run_usage)` convenience path (`#3249`):**
  - `task_update` accepts an optional `run_usage` object (`billing`, `provider`,
    `model`, token counts, `cost_usd`, `cost_complete`, optional `run_id` /
    `session_id` / `attempt` / `idempotency_key`) and records it atomically into
    `cost_events` (`source: "harness_reported"`) in the same write transaction
    without any schema change. Requires a profile and `policy.yaml` verdict that
    allow `cost_record` (`require_approval` rules on `cost_record` refuse and
    direct the caller to call `cost_record` itself), inherits the task's
    `current_run_id` only when the caller is the task's current claimant,
    honors the run fence and matching budgets, and returns `cost_event_id` and
    `cost_ledger_ulid` on the reply.
  - **Idempotency and double-counting caution:** retrying `task_update` with
    `run_usage` without an `idempotency_key` (on `task_update` or `run_usage`)
    records a second `cost_events` row. Do not combine `task_update(run_usage)`
    with `ua usage hook` or direct `cost_record` for the same run, or spend
    will be counted twice. `policy.yaml` `rate_limit` and `cooldown` rules on
    `cost_record` do not count inline `task_update(run_usage)` calls (which are
    logged under `task_update`).
- **Read-only `/api/costs` and `/ui/app/costs`:**
  - `GET /api/costs` accepts `group_by` (`org`, `agent`, `task`, `session`,
    `run`, `provider`, `model`, `billing`), `since`, and `until`, routing
    through `Registry::call("cost_rollup", ...)` so profiles, organization
    scoping, and `org` vs `own` visibility apply identically to MCP.
  - `/ui/app/costs` (with legacy `GET /ui/costs` redirecting `302 Found` to it)
    renders the same `cost_rollup` view in the Control Center with exact
    micro-USD formatting and a link to `/api/costs`.

## 9. Metered Billing and Warehouse Export Readiness

The hub's **local SQLite ledger (`cost_events` + hash-chained `event_log`) is
always the authoritative source of truth**. Self-hosted deployments operate
100% offline with zero cloud or GCP dependency.

Because `cost_events` are:

1. **Append-only and org-scoped** (`org_id`, `id` ULID) — the append-only rule
   in §4.3 (corrections append new events; rows are never updated or deleted)
   is a **product promise**, not merely a convention, so billing exports never
   drift from signed evidence;
2. **Integer microdollars** (`cost_microusd`, zero rounding ambiguity);
3. **Idempotency-keyed** (`UNIQUE(org_id, idempotency_key)`); and
4. **Hash-chained into `event_log`** (`agent.cost.recorded`, exported in signed
   evidence bundles),

operators running analytics or hosted billing can attach an optional export
collector targeting a **`ua_cost`** BigQuery/warehouse dataset sink (streaming
`(org_id, ledger_seq)` or importing signed period bundles) and/or submit Stripe
meter events using `ua-cost:<org_id>:<cost_event_id>` as the idempotency key.
Customers can independently verify their monthly invoice against their own
signed evidence bundle with `ua-verify`.

## 10. Implementation Slices

| Slice | Gate | Scope |
|---|---|---|
| **S0** (this doc) | Red tier (policy surface design review) | `docs/cost-ledger.md` design sign-off; zero code, zero schema slot |
| **S1** | Red tier (schema slot `cost.v1`) | `crates/ua-cost/` crate, additive `cost.v1` migration (`cost_events`, `budget_overrides`, pinned in `tests/fixtures/schema_part_names.txt`), `cost_record`, `cost_rollup`, `agent.cost.recorded` in `crates/ua-store/src/evidence_bundle/export_schema.rs`, two-org isolation (`*_tenant`), sticky-invariant & idempotency tests |
| **S2** | Red tier (policy surface) | `budgets:` block in `policy.yaml` (`ua-tools/src/policy.rs`), fail-closed parser, `budget_status` and `agent.budget.warning` (including `uncovered_unknown_runs` / `uncovered_unknown_microusd`), `budget_override_request` / `budget_override_revoke` with `Authority::Operator` approval-receipt tests |
| **S3** | Red tier (schema slot `dispatch.v6.run_halt` + claim/dispatch gates) | Additive `dispatch.v6.run_halt` schema part (`dispatch_run_halts`, pinned in `crates/ua-tools/tests/fixtures/schema_part_names.txt`) + `active_run_halt(conn, org, run_id)` query split (admissions consult global/org `active_halt` only; raising a run halt cancels that run's queued-but-not-started items in the same `BEGIN IMMEDIATE` transaction and `node_queue/claim.rs` / executor start checks `active_run_halt(conn, org, item.run_id)` for the candidate item; executor/reaper/in-flight heartbeat consult global/org/that-run `active_run_halt`); `BEGIN IMMEDIATE` hard-stop & warn gates in `task_claim`, `task_update`, `dispatch_start`, `node_dispatch`, and `cost_record`; `budget_exceeded` refusal on lease renewals past a `block` cap; concurrent `BEGIN IMMEDIATE` claim serialization tests and named regression test `run_halt_cancels_queued_items_and_blocks_claim_without_blocking_sibling_runs` proving a run halt cancels/blocks that run's queued items without blocking other runs in the same org |
| **S4** | Normal tier | Executor / node-queue usage parsers (Claude Code, Codex, Antigravity) reporting via `cost_record` with sticky `cost_complete` & billing detection; read-only `/api/costs` UI view |

## 11. Decisions (Approved 2026-12-15)

The operator approved all three as recommended on 2026-12-15:

1. **Strategy D2 (cost ledger scope):** Confirm cost ledger + budget
   hard-stops ship in `ua Core` / `ua Evidence` with `cost_events` as the
   authoritative local ledger and metering feed for optional `ua_cost`
   warehouse export / Q2 hosted billing. *(Recommended: yes.)*
2. **Budget storage in S2:** Keep S2 budgets in `policy.yaml` (hub-operator
   managed with optional `org_id` selector, inheriting `config_revisions`
   versioning and hub-wide fail-closed reload per §6), deferring per-tenant
   database-stored budget management to the Q2 hosted control plane.
   *(Recommended: yes — keeps one policy mechanism per Principle #3.)*
3. **Unknown-cost reserve default:** Default `run_reserve_usd` to `0` unless
   explicitly set on a budget rule (matching the Python hub so adopting
   `budgets:` does not unexpectedly block unpriced harnesses before the
   operator configures a reserve). This default is safe **only because**
   in-flight run-scoped halts (`ua_store::dispatch_halt`) and lease-renewal
   refusal (`budget_exceeded`) are enforced on `block` budgets (§7.1) —
   preventing live runs from spending unboundedly past `effective_limit` —
   paired with `uncovered_unknown_runs` / `uncovered_unknown_microusd`
   reporting in `budget_status` and `agent.budget.warning` so unpriced-harness
   blind spots are surfaced immediately. *(Recommended: yes.)*
