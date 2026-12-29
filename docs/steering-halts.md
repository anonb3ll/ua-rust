# Steering halt and cancellation rules (#3226)

**Status:** Slice 1 has landed (telemetry, schema, `dispatch.v7.output_activity`, `organization.v3.steering_halt`, `steering.v2.actions`, `agent.steering.halt` egress schema, and `warn`-only `silence_watchdog` / `duplicate_claim_guard` detectors with zero cancellations). Slice 2 (`enforce` mode automated cancellation / halt execution) has not landed yet and requires explicit owner scope approval before coding.

## 1. Purpose and boundary with v1 steering

Slice 4 v1 (`#3195`, [team-board-and-steering.md](team-board-and-steering.md#61-v1-scope-nudge-only)) shipped a nudge-only steering reactor in `crates/ua-server/src/steering.rs` with two rules (`idle_watchdog`, `publish_nudge`). Its narrow grant (`crates/ua-tools/src/families/steering.rs`) permits only `message_send` (`request`/`inform`) and `OBSERVED` `board_post` entries; it cannot cancel runs, cancel node items, or mutate task claims.

This design specifies the two deferred automated stop/halt rules:

1. **`silence_watchdog`** — detects a dispatched run whose worker has gone completely silent across process output, heartbeats, tool calls, workflow checkpoints, and board posts, warns first, and halts the run cleanly if silence persists past a grace window.
2. **`duplicate_claim_guard`** — detects overlapping live work on a single task (stale runs surviving a task-claim lease takeover, or duplicate open `node_dispatch` items on one task) and cancels only the deterministically chosen loser so two workers cannot corrupt the same worktree or task state.

Both rules stay **off by default per organization**, require explicit `org_owner` opt-in through human-approved `org_settings_update`, support a `warn` (dry-run) mode before `enforce` (halt), and reuse `#3194`'s three-phase stop-confirmation sequence ([team-board-and-steering.md](team-board-and-steering.md#5-slice-3-atomic-worker-generation-rotation-3194)) so no live slot is ever freed while cessation is `unknown`.

## 2. Safety boundaries (non-negotiable)

1. **Per-org opt-in, default-off, human-approved.** All new org settings (`steering_silence_watchdog`, `steering_silence_window_secs`, `steering_duplicate_claim_guard`, `steering_halt_mode`, `steering_max_halts_per_hour`) default to off / `warn`. Only `org_owner` (`holds_org_operator`) can change them via `.always_gated()` `org_settings_update`, appending `agent.org.settings`.
2. **Never widen `steering-reactor` into a general operator or cross-org actor.**
   - `steering-reactor` remains `ActorKind::System` bound to one `org_id` per call (`reactor_caller(org_id)`).
   - It never receives access to `dispatch_kill_switch`, `org_settings_update`, `task_update`, `task_claim`, or arbitrary `dispatch_cancel` / `node_item_cancel`.
   - Any stop invoked by `steering-reactor` is admitted **only** when, inside the same `BEGIN IMMEDIATE` write transaction:
     - the caller is `ActorKind::System` `steering-reactor` for that exact `org_id`,
     - the specific rule (`silence_watchdog` or `duplicate_claim_guard`) is enabled and `steering_halt_mode == 'enforce'` for `org_id`,
     - the org's hourly halt circuit breaker has remaining budget, and
     - the target run or node item still satisfies the rule's predicate at the exact `fence` / `ownership_generation` / `status` observed before the transaction (CAS re-check).
3. **Run-scoped halts only—never the kill switch.** Automated halts write only to `dispatch_run_halts` (`raise_run_halt`, `crates/ua-store/src/dispatch_halt.rs`), never to `dispatch_halts` (global or org kill switch). Halting one misbehaving run never blocks sibling runs in the organization.
4. **Strict three-phase stop-confirmation sequence.** Every automated halt follows the exact sequence established in `#3194` (`crates/ua-tools/src/families/dispatch/tools.rs`, `sessions_lifecycle.rs`, [dispatch-leases.md](dispatch-leases.md#7-cancellation)):
   - **Phase 1 (`BEGIN IMMEDIATE`):** CAS `request_cancellation_in_tx` (`termination_outcome = 'requested'`, `cancelled_by = 'steering-reactor'`, structured `failure_reason` / `failure_class`), `dispatch_halt::raise_run_halt`, and immediate credential revocation (`credential::revoke_for_run`).
   - **Phase 2 (post-commit):** re-read verifying `fence == intent_fence`; invoke `node_queue::cancel_for_run` (for `node:` runs) or `executor::terminate` (for local runs).
   - **Phase 3 (`BEGIN IMMEDIATE`):** `classify_termination` → `finalize_cancellation_with_class`. Clear `tasks.current_run_id` and `dispatch_run_halts` **only** when `cessation == "confirmed"`. When `cessation == "unknown"` (such as `"node_cancel_requested"`, `"not_ours"`, or `"kill_unconfirmed"`), keep the live slot locked (`idx_dispatch_runs_live_task`) until the node posts its final receipt or an operator reconciles it (`dispatch_retry_cancellation` / `dispatch_confirm_cancellation` / `node_item_reconcile`).
5. **Never force-release an active task claim.** Steering never calls `task_update(release_claim = true)` on an active claim and never clears a task's live slot before confirmed cessation.
6. **Blast-radius circuit breaker.** Each organization enforces `steering_max_halts_per_hour` (default `3`, range `1..=20`). When the rolling 1-hour count of non-warn halt attempts in `steering_actions` reaches the cap, subsequent triggers record `action = 'breaker_tripped'`, emit an operator-visible `agent.steering.halt` event, and do not halt additional work until the window slides.
7. **Self-trigger and retry-storm immunity.** Every halt event uses channel `agent.steering.halt` (automatically ignored by `steering::is_reactor_event` because `channel.starts_with("agent.steering.")`, plus `steering_reactor: true` and `actor = "steering-reactor"`). Every decision—including `warn`, `refused`, and `breaker_tripped`—is persisted in SQLite with a unique key so a failed or unconfirmed stop never loops on the 30-second poll tick.

## 3. Rule 1: `silence_watchdog`

### Why `dispatch_runs.updated_at` and `lease_expires_at` are not enough

Today, the hub supervisor renews `dispatch_runs.lease_expires_at` every `lease / 3` seconds (`crates/ua-tools/src/families/dispatch/executor.rs`), regardless of whether the child process has produced any output or called any tool. `LogSink` tracks byte counts in memory and writes `output_bytes` only on process exit. A wedged child process therefore looks "alive" to `lease_expires_at` until `spec.harness.timeout_s` expires.

### Composite liveness signal (preventing false positives)

A run is considered **active** at time `t` if **any** of the following timestamps advanced within `steering_silence_window_secs` (minimum `300s`, default `1800s`, maximum `86_400s`):

1. **Process output activity (`dispatch_runs.last_output_at`, new):** debounced timestamp stamped by `LogSink` / `executor::supervise` alongside lease renewal whenever `LogSink.total` increases (at most one DB update per renewal tick, zero extra writes on idle or hot streams).
2. **Hub tool activity:** `MAX(tool_calls.started_at)` for calls attributed to the run's session credential (`session_credentials.last_used_at`) or the run's `(principal_kind, principal_id)` since `run.started_at`.
3. **Session heartbeat:** `agent_sessions.last_heartbeat_at` for sessions bound to the run/task.
4. **Task & board activity:** `MAX(task_workflow.updated_at, non-system board_entries.created_at)` for the run's `task_id`.
5. **Remote node liveness (`node:` runs):** `node_dispatch.updated_at` / `node_heartbeat` timestamp and `session_credentials.last_used_at`. Because remote nodes do not stream raw stdout to the hub, a remote `node_dispatch` item that is actively sending `node_heartbeat` is **not** halted for stdout silence; `silence_watchdog` halts a remote item only when **both** tool/session activity and `node_heartbeat` have stalled past the silence window (acting as an earlier, warn-first bound inside long leases).

### Explicit exclusions (never killed as "silent")

- Sessions explicitly in `status = 'waiting'` (`agent_sessions.status = 'waiting'`) or tasks carrying a live `waiting_on` / future `declared_wait` (for example, waiting on human approval, CI shards, or a peer reply).
- Runs already carrying `termination_outcome IS NOT NULL` or an active `dispatch_run_halts` row.
- Runs whose age since `started_at` is less than `steering_silence_window_secs`.

### Two-stage escalation (`warn` → grace → `halt`)

1. **Stage 1 — Pre-halt warning:** When `now - last_activity_at >= steering_silence_window_secs`, the reactor records `action = 'warn'` in `steering_actions`, emits `agent.steering.halt`, and sends a single `message_send(act = "request", expects_reply = true)` warning naming the run, silence duration, and grace deadline.
2. **Stage 2 — Halt (only in `enforce` mode):** After a fixed grace window (`min(300s, steering_silence_window_secs / 3)`, minimum `60s`), if `last_activity_at` has **still** not advanced past the warning timestamp and the run is not excluded, the reactor executes the three-phase stop-confirmation sequence (§2.4) with `failure_class = 'steering_silence_timeout'` and records `action = 'halt_requested'` / `'cancelled'` (with `cessation`) in `steering_actions`.
3. In `warn` mode, Stage 2 is never executed; operators can observe real silence warnings before enabling `enforce`.

## 4. Rule 2: `duplicate_claim_guard`

### Where duplicate live work actually occurs

Auditing `tasks`, `dispatch_runs`, `node_dispatch`, `board_entries`, and `agent_sessions` shows four distinct overlap cases—and only the first two justify automated cancellation:

| Case | How it happens | Deterministic winner | Loser action (`enforce` mode) |
|---|---|---|---|
| **A. Stale run/item after task-claim takeover** | Worker A's `task_claim` lease expires while Worker A's `dispatch_runs` row or `node_dispatch` item is still live; Worker B takes over `tasks.claimed_by_id` (higher `ownership_generation`). Today `task_claim` does not inspect `dispatch_runs` or `node_dispatch`. | The active `tasks.claimed_by_id` holder at the current `ownership_generation`. | Cancel Worker A's stale `dispatch_runs` row (three-phase sequence) or stale `node_dispatch` item (`node_queue::cancel_item`). |
| **B. Multiple overlapping open `node_dispatch` items on one task** | `node_dispatch` has no unique index on `task_id` (`run_id IS NULL` standalone items can overlap each other or overlap a live `dispatch_runs` row). | 1. Item belonging to active `tasks.claimed_by_id` (or linked to the live `dispatch_runs` row); else 2. oldest `claimed_at` (tie-break `created_at`, then `item_id`). | Cancel only the **loser** item(s), never the winner. |
| **C. Overlapping Mission Gist Board `CLAIM` entries** | `board_entries` is append-only with no cross-principal uniqueness. | Authoritative `tasks.claimed_by_id` holder (if task-bound). | **Nudge only (`warn`)—never halt.** Untrusted `board_entries` posts must never become a griefing vector to kill another agent's legitimate run. |
| **D. Overlapping interactive `agent_sessions` on one `task_id`** | Two non-dispatched sessions declare the same `task_id` without a `dispatch_runs` row. | Active `tasks.claimed_by_id` holder. | **Nudge only (`warn`)—never halt** (the hub does not own interactive user/harness processes). |

### Preventing lease-race and rotation false positives

- **Rotation exemption:** Ignore any run/session participating in an in-flight `session_rotate` (session `exit_status = 'rotated'` or run already carrying `termination_outcome IS NOT NULL` / `cancel_requested = 1`).
- **Stabilization grace window:** Require the overlap condition to persist for at least `30s` (measured from `max(winner_claimed_at, loser_started_at)`) before taking a `halt` action so atomic handoffs and exiting processes settle without noisy cancellations.
- **CAS re-check in `BEGIN IMMEDIATE`:** Before writing `termination_outcome = 'requested'` or `cancel_requested = 1`, re-verify inside the write transaction that the winner still holds the task/slot, the loser is still live at the exact `fence` / `status`, and the loser is not the winner. Never cancel both sides.
- **Complementary prevention (optional follow-up):** `task_claim` takeover can also surface a warning field (`live_runs_still_active`) when taking over an expired claim whose prior owner still has a live `dispatch_runs` or `node_dispatch` row.

## 5. Schema, storage, and clear-export audit contract

### Schema additions (1 schema slot when approved)

1. **`organization.v3.steering_halt`** (`crates/ua-org/src/schema.rs`): adds 5 columns to `orgs`, all default off / conservative:
   - `steering_silence_watchdog INTEGER NOT NULL DEFAULT 0 CHECK (steering_silence_watchdog IN (0, 1))`
   - `steering_silence_window_secs INTEGER NOT NULL DEFAULT 1800 CHECK (steering_silence_window_secs BETWEEN 300 AND 86400)`
   - `steering_duplicate_claim_guard INTEGER NOT NULL DEFAULT 0 CHECK (steering_duplicate_claim_guard IN (0, 1))`
   - `steering_halt_mode TEXT NOT NULL DEFAULT 'warn' CHECK (steering_halt_mode IN ('warn', 'enforce'))`
   - `steering_max_halts_per_hour INTEGER NOT NULL DEFAULT 3 CHECK (steering_max_halts_per_hour BETWEEN 1 AND 20)`
2. **`dispatch.v7.output_activity`** (`crates/ua-tools/src/families/dispatch/mod.rs` or `crates/ua-store/`): adds nullable `last_output_at TEXT` to `dispatch_runs` (stamped debounced by `executor::supervise` whenever `LogSink.total` advances).
3. **`steering.v2.actions` + `organization.v1.steering_actions`** (`crates/ua-store/src/steering.rs`): keeps v1's closed `steering_nudges` table untouched and adds a dedicated tenant-scoped `steering_actions` table:
   - Columns: `(id, org_id, rule CHECK IN ('silence_watchdog', 'duplicate_claim_guard'), action CHECK IN ('warn', 'halt_requested', 'cancelled', 'refused', 'breaker_tripped'), target_kind CHECK IN ('dispatch_run', 'node_item', 'board_claim', 'session'), target_id, task_id, fence, winner_target_id, cessation CHECK (cessation IS NULL OR cessation IN ('requested', 'confirmed', 'unknown')), error_code, dedupe_key, created_at)`
   - `UNIQUE (org_id, rule, dedupe_key)` (dedupes across restarts and prevents 30-second retry loops)
   - Index `idx_steering_actions_org_hour (org_id, action, created_at)` (powers the hourly circuit breaker)
   - Tenant triggers via `ua_store::org::tenant_part("organization.v1.steering_actions", &["steering_actions"])`.

### Ledger channel & evidence export (`agent.steering.halt`)

Appended atomically in the affected `org_id` (`hash_v = 2`, never setting `"actor"` in caller payload) with a strict clear-export allow-list in `crates/ua-store/src/evidence_bundle/export_schema.rs` (zero free text, no prompts or board bodies):

- `org_id` (`Label`)
- `rule` (`Enum(&["silence_watchdog", "duplicate_claim_guard"])`)
- `action` (`Enum(&["warn", "halt_requested", "cancelled", "refused", "breaker_tripped"])`)
- `target_kind` (`Enum(&["dispatch_run", "node_item", "board_claim", "session"])`)
- `target_id` (`Id`)
- `task_id` (`Int`, optional)
- `fence` (`Int`, optional)
- `winner_target_id` (`Id`, optional)
- `cessation` (`Enum(&["requested", "confirmed", "unknown"])`, optional)
- `error_code` (`Label`, optional)
- `reactor_marker` (`Enum(&["steering_reactor"])`)
- `steering_reactor` (`Bool`)
- `actor` (`Actor`)

Registered in `crates/ua-store/src/evidence_bundle/mod.rs` (`has_ownership_arm`) beside `agent.steering.nudge`, and in `crates/ua-core/tests/it/org_guard.rs`.

## 6. Slice plan and red-tier owner gates

| Slice | Scope | Red-tier touchpoints |
|---|---|---|
| **Slice 0 (this PR)** | Design note `docs/steering-halts.md` | None (green tier) |
| **Slice 1 — Telemetry, schema & `warn` mode** | Add `dispatch_runs.last_output_at` (debounced `LogSink` stamp), `organization.v3.steering_halt` settings on `org_settings_update`, `steering.v2.actions` + `organization.v1.steering_actions`, `agent.steering.halt` clear export schema, and both rule detectors running in `warn`-only mode (zero cancellations yet). | Schema parts (`organization.v3.steering_halt`, `dispatch.v7.output_activity`, `steering.v2.actions`, `organization.v1.steering_actions`), `export_schema.rs` |
| **Slice 2 — Narrow `enforce` halt path & circuit breaker** | Wire the narrowly scoped `steering-reactor` stop path reusing `#3194`'s three-phase stop-confirmation sequence (`request_cancellation_in_tx` + `raise_run_halt` + credential revoke → post-commit `terminate` / `cancel_for_run` → `classify_termination` → `finalize_cancellation_with_class`), hourly halt circuit breaker, CAS re-checks, and optional live ledger subscription for `steering::handle_event`. | Safety boundary: automated cancellation authority for `steering-reactor` (`families/steering.rs`, `families/dispatch/`, `families/node_queue/`) |

Both Slice 1 and Slice 2 require explicit owner scope approval before implementation begins.

## 7. Acceptance and adversarial test matrix

1. **Default-off and `org_owner` approval gate:** a freshly created organization has both halt rules off and `steering_halt_mode = 'warn'`; non-`org_owner` callers cannot enable them; `org_owner` updates require human approval via `org_settings_update`.
2. **Two-organization isolation:** enabling `enforce` in `org-a` never inspects, warns, or halts runs/items in `default` or `org-b`; `steering_actions` and `agent.steering.halt` land strictly in `org-a`.
3. **Silence false-positive regressions:**
   - A local run producing periodic stdout (`last_output_at` advancing) with zero tool calls is **not** warned or halted.
   - A run making periodic `tool_calls` with zero stdout is **not** warned or halted.
   - A `waiting` session or task with a live `waiting_on` / `declared_wait` is **not** halted.
   - A remote `node_dispatch` item actively sending `node_heartbeat` is **not** halted for stdout silence.
4. **Silence two-stage escalation:** a genuinely wedged local run receives exactly one warning at `silence_window`, is still alive during grace, is halted after grace via the three-phase sequence (`dispatch_run_halts` raised, credentials revoked, process terminated, `cessation = 'confirmed'`), and does not re-trigger on the next 30-second tick.
5. **Duplicate-claim winner/loser & griefing immunity:**
   - Stale run surviving an expired `task_claim` takeover is cancelled after the `30s` stabilization window; the new `tasks.claimed_by_id` owner's work is untouched.
   - Two standalone open `node_dispatch` items on one task cancel only the newer loser, never both.
   - A rogue agent posting a `CLAIM` on `board_entries` for another agent's active task triggers `warn` only and **never** halts the authoritative `tasks.claimed_by_id` owner.
   - An in-flight `session_rotate` overlap is ignored without cancellation.
6. **Unconfirmed cessation & circuit breaker:**
   - Cancelling a `claimed` remote `node_dispatch` item leaves `termination_outcome = 'unknown'` and keeps the live slot locked until receipt/reconciliation.
   - Reaching `steering_max_halts_per_hour` records `breaker_tripped` and halts zero further runs in that hour.
   - `dispatch_halts` (global/org kill switch) is never written; sibling runs in the same org keep running.
7. **Repo guards:** `sql_guard`, `label_key_guard`, `org_guard`, `actor_key_guard`, `schema_part_names`, `org_classification`, and `evidence_bundle` export tests all stay green.
