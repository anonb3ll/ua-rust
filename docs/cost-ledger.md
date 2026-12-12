# Cost Ledger and Budget Hard-Stops (Design)

> **Status.** Proposed design (task #3003, Slice S0). Review and operator
> sign-off on the policy surface are required before opening the `cost.v1`
> schema slot.

## 1. Purpose

Any operator running an AI fleet across multiple harnesses (Claude Code, Codex,
Cursor, Gemini CLI, Antigravity, Copilot, OpenCode, Hermes) needs one
authoritative answer to two questions:

1. **What did this organization, agent, or task spend?** (Tamper-evident,
   principal-attributed, org-scoped spend history across harness-reported,
   executor-parsed, and gateway-reported usage.)
2. **Stop before spend exceeds budget.** (Warn at a threshold and fail closed
   at the limit on new claims and dispatches, with operator overrides routed
   through the existing human approval gate.)

The same append-only, idempotency-keyed spend records serve as the metering
source for hosted billing, so customer invoices reconcile directly against
signed evidence bundles.

## 2. Alignment with Design Principles

Every choice below follows [design-principles.md](design-principles.md):

- **One call path (#1):** Recording spend, reading rollups, and requesting
  budget overrides all enter through the governed `Registry` call wrapper.
- **Authority from identity (#2):** Who may view another agent's spend or
  approve a budget override comes from `ua-org::authz`, never from a session
  profile.
- **One mechanism per concern (#3):** Budget overrides use the existing
  `approvals` queue and cryptographic approval receipts — never a second
  bypass table or magic flag.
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

Every recorded spend item and run summary belongs to exactly one mutually
exclusive cost class (carried forward from the Python-hub accounting design):

| Class | Meaning | Dollar budget charge |
|---|---|---|
| `priced` | Explicit `cost_microusd` reported, `cost_complete: true`, `billing: "api"` | Exact `cost_microusd` |
| `unknown_cost` | No USD reported or `cost_complete: false` (e.g., cut-short run, CLI prints tokens only, mixed retry with an unpriced attempt) | `known_microusd + run_reserve_microusd` |
| `subscription` | `billing: "subscription"` (native OAuth / seat-based subscription login) | `0` microusd; tokens tracked separately |
| `local` | `billing: "local"` (local model inference) | `0` microusd by definition |

Invariants:

1. **Sticky `cost_complete: false`:** Once any attempt of a run is recorded
   with unknown or incomplete pricing, `cost_complete` remains `false` across
   later heartbeats, retries, and finishes. Missing telemetry never turns into
   `$0`.
2. **Sticky `api` billing:** Across retries or replays of a single run, once
   any attempt is billed as `api`, a later report cannot reclassify that run as
   `subscription` or `local` to exempt prior API spend.
3. **No invented prices:** When a harness or transcript reports token counts
   without a dollar figure, the hub stores the tokens and classifies the event
   as `unknown_cost` (holding `run_reserve_microusd`). Optional operator-managed
   rate cards are out of scope for S1–S3; if added later they must be stamped
   `price_source: "catalog"` distinct from `"reported"`.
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
- `manual_reconcile`: operator-entered adjustment (requires operator authority)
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

### 4.2 `budget_overrides`

```sql
CREATE TABLE budget_overrides (
    id                 TEXT PRIMARY KEY,               -- ULID
    org_id             TEXT NOT NULL REFERENCES orgs(id),
    budget_name        TEXT NOT NULL,
    scope_kind         TEXT NOT NULL,                  -- 'org' | 'agent' | 'task'
    scope_id           TEXT NOT NULL,                  -- org_id | principal_id | task_id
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

### 4.3 Atomicity and Idempotency

- Inserting into `cost_events` and appending `agent.cost.recorded` to
  `event_log` execute inside a **single `BEGIN IMMEDIATE` transaction**.
- Replaying an existing `(org_id, idempotency_key)` returns the original
  `{ cost_event_id, ledger_ulid, duplicate: true }` without inserting a second
  row or appending a second ledger event.
- If a caller submits a different payload under an already-used
  `idempotency_key`, the hub refuses with `idempotency_conflict`.
- `cost_events` rows are append-only (no `UPDATE` or `DELETE` in normal
  operation). Corrections (e.g., settling an `unknown_cost` run or recording an
  incremental delta) append a new event referencing the same `run_id`; per-run
  rollups aggregate monotonically and preserve sticky `cost_complete = 0` and
  sticky `billing = 'api'`.

## 5. Ledger Channels and Bundle Export

All new channels leave `"actor"` absent in the writer payload so
`ledger::stamp_actor` stamps the verified principal `{org_id, kind, id}`
automatically (matching #2887 and #2995).

| Channel | Exported in bundle (`export_schema.rs`) | Deduplication | Key fields |
|---|---|---|---|
| `agent.cost.recorded` | Yes (explicit field allow-list, no prompts/free text) | Via `cost_events(org_id, idempotency_key)` | `org_id`, `cost_event_id`, `run_id`, `task_id`, `source`, `billing`, `provider`, `model`, `input_tokens`, `output_tokens`, `cache_read_tokens`, `cache_write_tokens`, `reasoning_tokens`, `cost_microusd`, `cost_complete`, `actor` |
| `agent.budget.warning` | Yes | Once per `(org_id, budget_name, scope_id, period_key)` | `org_id`, `budget_name`, `scope_kind`, `scope_id`, `period_key`, `committed_microusd`, `limit_microusd`, `warn_pct`, `actor` |
| `agent.budget.blocked` | Yes | Once per `(org_id, budget_name, scope_id, period_key)` | `org_id`, `budget_name`, `scope_kind`, `scope_id`, `period_key`, `committed_microusd`, `limit_microusd`, `reserve_microusd`, `gate`, `actor` |
| `agent.budget.run_stop` | Yes | Once per `(org_id, budget_name, run_id, period_key)` | `org_id`, `budget_name`, `run_id`, `period_key`, `committed_microusd`, `limit_microusd`, `actor` |
| `agent.budget.override_granted` | Yes | None (every approval is distinct) | `org_id`, `override_id`, `budget_name`, `scope_kind`, `scope_id`, `extra_microusd`, `approval_id`, `expires_at`, `actor` |

Deduplicating warning/block events per `(org_id, budget_name, scope_id,
period_key)` prevents polling executors from flooding the ledger while
guaranteeing the first crossing is always auditable.

## 6. Budget Policy Surface (`policy.yaml`)

Budgets are declared beside tool policy rules in `policy.yaml` (versioned by
`config_revisions`, reloaded automatically on change, fail-closed on parse or
validation error):

```yaml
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
- `period: lifetime` is valid only for `scope: task`; `day` and `month` use
  UTC calendar boundaries (`YYYY-MM-DD`, `YYYY-MM`).
- `limit_usd` must be strictly positive (`limit_microusd > 0`);
  `run_reserve_usd` must be `>= 0` and `<= limit_usd`.
- `warn_pct` must be in `1..=100`.
- Unknown keys are rejected (`#[serde(deny_unknown_fields)]`).
- Any parse or validation error fails the entire `Policy` load, causing
  governed claims and dispatches to fail closed with `policy_unavailable`.

### 6.2 Committed Spend Calculation

For a candidate action `(org_id, principal_id, agent_label, task_id)` and a
matching budget rule `B` in window `[period_start, period_end)`:

```text
recorded_known =
    SUM(cost_microusd) over cost_events matching (org_id, B.scope, window)
    where billing == 'api' AND cost_microusd IS NOT NULL

unknown_finished_runs =
    COUNT(DISTINCT run_id) of finished runs in window matching (org_id, B.scope)
    with billing == 'api' (or 'unknown') AND cost_complete == 0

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
| `task_claim` (lease renewal by current holder) | `crates/ua-tools/src/families/tasks/write.rs` | **Never refused** (holder needs its lease to finish cleanly); returns `budget_warnings` above `warn_pct` and `budget_stop: true` once `committed > effective_limit`, emitting `agent.budget.run_stop` once |
| `task_update(status="doing")` | `crates/ua-tools/src/families/tasks/write.rs` | Checked identically to a new claim when transitioning into `doing` |
| `dispatch_start` | `crates/ua-tools/src/families/dispatch/executor.rs` | Checked inside the launch transaction beside `active_halt`; refuses launching a new local or remote run under `block` |
| `node_dispatch` | `crates/ua-tools/src/families/node_queue/mod.rs` | Checked inside the enqueue transaction beside `active_halt`; refuses queueing work under `block` |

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
- A human holding `Authority::ApprovalResolver` (same org) approves via the
  Control Center passkey flow or CLI.
- Re-submitting with the approved pass atomically inserts `budget_overrides`
  and appends `agent.budget.override_granted` referencing `approval_id`.
- Overrides expire automatically at `expires_at` and may be revoked early via
  `budget_override_revoke` (operator authority).

## 8. Governed Tool Surface (`crates/ua-cost/`)

| Tool | Mutating? | Authority / Profile | Purpose |
|---|---|---|---|
| `cost_record` | Yes | Verified agent, node, or human (`developer`, `coordinator`, `operator`) | Append a spend event with durable `idempotency_key`; fenced to caller's own principal/run unless caller is an operator/executor; returns `{ cost_event_id, ledger_ulid, duplicate, budget_warnings, budget_stop }` |
| `cost_rollup` | Read-only | `developer`, `coordinator`, `operator`, `research` | Aggregate `cost_events` in caller's org by `org`, `agent`, `task`, `provider`, `model`, or `billing` over `[since, until)` (default current UTC month); non-operators see only their own principal unless org-wide read is granted |
| `budget_status` | Read-only | `developer`, `coordinator`, `operator`, `research` | Return live `committed_microusd`, `limit_microusd`, `effective_limit_microusd`, `remaining_microusd`, `open_run_reserve_microusd`, `active_override_microusd`, and `state` (`ok` \| `warning` \| `exhausted`) per matching budget |
| `budget_override_request` | Yes (always-gated) | Parked for human `ApprovalResolver` | Request time-bounded extra headroom on a named budget; consumes one human approval receipt |
| `budget_override_revoke` | Yes | Human operator | Revoke an active budget override early |

## 9. Metered Billing Readiness (Hosted Control Plane)

Because `cost_events` are:

1. **Append-only and org-scoped** (`org_id`, `id` ULID);
2. **Integer microdollars** (`cost_microusd`, zero rounding ambiguity);
3. **Idempotency-keyed** (`UNIQUE(org_id, idempotency_key)`); and
4. **Hash-chained into `event_log`** (`agent.cost.recorded`, exported in signed
   evidence bundles),

a hosted billing collector (`ua-cloud`) can stream `(org_id, ledger_seq)` or
export signed period bundles and submit Stripe meter events using
`ua-cost:<org_id>:<cost_event_id>` as the idempotency key. Customers can
independently verify their monthly invoice against their own signed evidence
bundle with `ua-verify`.

## 10. Implementation Slices

| Slice | Gate | Scope |
|---|---|---|
| **S0** (this doc) | Red tier (policy surface design review) | `docs/cost-ledger.md` design sign-off; zero code, zero schema slot |
| **S1** | Red tier (schema slot `cost.v1`) | `crates/ua-cost/` crate, `cost.v1` migration (`cost_events`, `budget_overrides`), `cost_record`, `cost_rollup`, `agent.cost.recorded` in `export_schema.rs`, two-org isolation & idempotency tests |
| **S2** | Red tier (policy surface) | `budgets:` block in `policy.yaml` (`ua-tools/src/policy.rs`), fail-closed parser, `budget_status`, `budget_override_request` / `budget_override_revoke` with approval-receipt tests |
| **S3** | Red tier (claim/dispatch gates) | `BEGIN IMMEDIATE` hard-stop & warn gates in `task_claim`, `task_update`, `dispatch_start`, and `node_dispatch`; renewal `budget_stop` advice; concurrent claim serialization tests |
| **S4** | Normal tier | Executor / node-queue usage parsers (Claude Code, Codex, Antigravity) reporting via `cost_record` with sticky `cost_complete` & billing detection; read-only `/api/costs` UI view |

## 11. Open Decisions for Sign-Off

Before S1 opens the `cost.v1` schema slot, confirm:

1. **Strategy D2 (cost ledger scope):** Confirm cost ledger + budget
   hard-stops ship in `ua Core` / `ua Evidence` with `cost_events` as the
   metering feed for Q2 hosted billing. *(Recommended: yes.)*
2. **Budget storage in S2:** Keep S2 budgets in `policy.yaml` (with optional
   `org_id` selector, inheriting `config_revisions` versioning and fail-closed
   reload), deferring per-tenant database-stored budget management to the Q2
   hosted control plane. *(Recommended: yes — keeps one policy mechanism per
   Principle #3.)*
3. **Unknown-cost reserve default:** Default `run_reserve_usd` to `0` unless
   explicitly set on a budget rule (matching the Python hub so adopting
   `budgets:` does not block unpriced harnesses unexpectedly until the operator
   sets a reserve). *(Recommended: yes.)*
