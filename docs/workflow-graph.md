# Workflow graph runner (C3) — design amendment

Status: **C3a, C3b, C3c (Slices 1–3) + G4, and C3d implemented.**
Definitions validate dependencies at load time, execution runs on the
deterministic ready-set scheduler with per-step failure policy (`on_failure`),
persisted skips (`workflow_node_skips`), `when` predicates, bounded `repeat`
(§5b), and G4 state-changing step crash/lease-expiry safety (§5c, `#3208`,
graduated to [dispatch-leases.md](dispatch-leases.md#10-invariants)
**L40–L43**), all sharing one additive schema part
(`workflows.v4.graph_and_attempts`).

This document supersedes the framing of
the C3 row in [graph.md](graph.md#slices-and-gates) ("Dependency-driven workflow
graph runner replacing YAML workflow engine and LangGraph surface"). The
replacement is not accurate any more, and the correction changes what C3 is
worth building.

Owner: the CTO, track C (`#2717`). Gate: this document reviewed before code,
then one diff read per slice.

## 1. Why the old framing is wrong

The C3 row assumes two engines that need merging into one. There is one.

- `crates/ua-tools/src/families/workflows/engine.rs` (1,237 lines) is a durable
  step engine: a run is a row in `workflow_runs`, every step outcome is a row in
  `workflow_checkpoints`, a step either calls a tool through the governed
  [`Registry::call`] path or is a local step, and a step may carry an approval
  gate (`StepDef.gate`, `engine.rs:124-134`).
- `workflows/langgraph.rs` (679 lines) does **not** run LangGraph. Its `_run`
  and `_workflow_run` tools are built-in definitions (`research_definition`,
  `governed_definition`, `progress_definition`) on the same engine, keeping the
  original hub's argument names and result fields (`langgraph.rs:1-14`).
- Definitions are reviewed YAML: `name`, `description`, `inputs`, `steps`
  (`engine.rs:151-158`), with `{{ inputs.x }}` and `{{ steps.y.z }}`
  substitution, per-step `retries` (read-only tools only, ≤3), per-step `gate`,
  a content digest that a resumed run must still match, an organization-scoped
  lease so one executor holds a run, and checkpoint replay-on-resume
  (`engine.rs:1030-1125`).

So the honest question is not "replace two engines with a graph runner". It is
**"what can this engine not express today, and is that worth a schema slot and a
new execution model?"**

## 2. What the engine cannot express, and what that costs

Execution is a strict linear index loop over `def.steps`
(`engine.rs:1051-1090`): step *i* runs after step *i-1*, and validation even
refuses a reference to anything but a declared input or an **earlier** step
(`engine.rs:227-240`). Only three outcomes branch: approval-pending, denied and
failure — all of which stop the run.

That produces three concrete gaps against the product direction (planned,
parallel and bounded repeat work; the software factory as first reference
workflow):

1. **No fan-out and no fan-in.** Two independent checks cannot run from one
   gate and then be joined. Authors fake it by running them sequentially, which
   costs wall-clock and makes the report read as if one depended on the other.
2. **No conditional step.** A step that is meaningless when a branch is empty
   must still run, or the whole definition must be duplicated. There is no
   `when`.
3. **No skip semantics.** When a branch does not apply, the run either fails or
   lies (a no-op step recorded as `done`).

Parallel *execution* is a fourth gap, but it is the one I am explicitly **not**
taking in C3. See §6.

## 3. The model: `needs`, not a new language

A linear definition stays a list. A step may declare the steps it needs:

```yaml
steps:
  - name: plan
    tool: task_update
    args: { id: "{{ inputs.task }}", note: "plan" }
  - name: tests
    tool: run_cmd_check
    args: { command: "cargo nextest run -p ua-store" }
    needs: [plan]
  - name: docs
    tool: run_cmd_check
    args: { command: "scripts/vocab-check.sh" }
    needs: [plan]
  - name: review
    tool: run_cmd_check
    args: { command: "gh pr view {{ inputs.pr }} --json state" }
    needs: [tests, docs]          # fan-in
```

Rules, all enforced at load time, none requiring a new parser:

- **An omitted or empty `needs` uses the previous step.** The first step has
  no dependencies. Omitting the field on every step is
  exactly today's linear definition, and §7 keeps its digest unchanged.
- **`needs` may only name steps declared earlier in the list.** That is
  stricter than "no cycles" (a cycle cannot be expressed at all) and keeps the
  document order meaningful for reading and for §4. Each name may appear
  only once in a step’s dependency list.
- **Data flow follows `needs`.** A step may reference `{{ steps.x.* }}` only
  when `x` is in its transitive needs. In a linear workflow this includes
  every earlier step. In a graph this excludes unrelated branches.
- **Caps:** at most 64 steps, and the existing 256 KiB definition cap stands
  (`engine.rs:89`). 64 is the largest graph whose full run report stays readable
  in one tool result.
- **Names stay unique** and remain the resume key; `workflow_checkpoints` is
  already unique on `(run_id, seq)` and keyed by step name in the scope.

## 4. Execution semantics

One executor, deterministic order: at each tick the ready set is the steps
whose needs are all `done` and which have neither a `done` checkpoint nor a skip
record; the lowest definition index in the ready set runs. A DAG therefore
produces the same checkpoint sequence on every run of the same inputs, which
keeps the report diffable and resumable without a scheduler table.

Outcome handling extends the current single loop rather than replacing it:

| Outcome | Today | In C3 |
| --- | --- | --- |
| Step done | continue | continue; dependents become ready |
| Approval pending / denied | stop the run | unchanged, per step |
| Failure | stop the run | stop by default; `on_failure: continue` lets independent branches finish, and the run still ends `failed` |
| Need failed or skipped | cannot happen | dependent is **skipped**, recorded, not run — unless the dependent's `when` names that outcome (§5), which is the one override |

`on_failure` sits on the **failing step**. It says whether the run stops at
that step's failure (`stop`, the default) or lets independent branches finish
(`continue`). It is never declared on a dependent: a dependent's behaviour is
governed by `needs` propagation and by its own `when`, never by the failed
step's setting.

**One rule between §4 and §5.** Need-failure propagation is the default and
`when` is its only override. A dependent with no `when` and a failed or
skipped need is skipped (`reason = 'need_failed'` or `'need_skipped'`) and
never runs. A dependent whose `when` names that need's outcome is decided by
its `when`: `is: failed` runs it — the compensating step — and `is: done`
skips it with `reason = 'condition'`. There is no third case, so §5's
`rollback` example is reachable by construction instead of being dead text
under propagation.

`on_failure` is a one-word opt-in on a step, not a retry policy. Retries keep
today's rule: read-only tools only, ≤3, never on a refusal or an approval
(`engine.rs:189-225`).

**C3b execution detail (no schema slot).** The ready-set scheduler, fan-out and
`on_failure` ship without `workflow_node_skips`. `on_failure: continue` covers
both failure outcomes of a step — `failed` (read-only or local step error) and
`indeterminate` (a state-changing step that may have partially acted) — and the
run ends in that outcome's status carrying the first failure's error;
approval-pending and denied still stop the run per step. A dependent of a
failed step is never ready (a need must be `done`), so it does not run in C3b;
its recorded skip row and reason (`need_failed` / `need_skipped`) arrive with
C3c. The failed set is pass-local, so a resume retries a failed step once its
needs are `done`, exactly as a linear resume retries the failed step.

**C3b -> C3c resume interaction (`on_failure: continue`).** In C3b (no skip
table), `failed_this_pass` is pass-local so resuming a failed run retries the
failed step. Once C3c persists `workflow_node_skips` (`need_failed` /
`need_skipped`) and allows `when: { step: x, is: failed }` compensating steps
to run, retrying `x` after its dependents already persisted skips or ran a
compensating branch would violate the consistency invariant that stored skips
and checkpoints agree with `(definition, checkpoints)`. Therefore, in C3c:
- A failed step whose failure has **no** downstream persisted skip or `when`
  dependent execution — and whose latest `workflow_step_attempts` row was
  **not** reconciled as `failed` (§5c) — remains retryable on resume
  (preserving linear and C3b `on_failure: stop` resume semantics).
- Once a failed or `indeterminate` step with `on_failure: continue` has caused
  any downstream step to persist a skip row (`need_failed` / `need_skipped`) or
  execute via `when: { step: x, is: failed }` — or once an operator/owner
  reconciles a G4 attempt with `outcome = 'failed'` (§5c) — that failure is
  **terminal for that run** and takes precedence over §5c replay and
  reconciliation:
  - There is no Case A replay for that step on resume (even if the tool
    declares `idempotency_arg`).
  - `workflow_step_reconcile` accepts **only** `outcome = 'failed'` for that
    step (refusing `'done'` and `'not_run'` with `conflict`, so a step can
    never become `done` after its compensating step already ran).
  - An open `indeterminate` attempt on such a terminally-failed step does not
    stop remaining independent branches from finishing on resume; the engine
    initializes `final_status` (preserving `indeterminate` or `failed`) and
    `error` from the earliest pre-existing terminal failure so finishing
    remaining branches or compensating steps never flips the run back to
    `done`.
- Skip rows are persisted deterministically inside the tick loop as soon as a
  step becomes decidable (all direct `needs` have terminal states in
  `{done, failed, indeterminate, skipped}`), before selecting the next runnable
  step at lowest definition index.

**Unified checkpoint key & additive schema (`workflows.v4.graph_and_attempts`).**
C3c bounded repeat (§5b) and G4 crash/lease-expiry safety (§5c) both touch
workflow checkpoint state, so they are designed together on one shared schema
slot rather than migrating twice:

1. **Logical step-instance key:** **`(run_id, step_name, iteration)`**, where
   `iteration` is a 0-based integer (`0` for non-repeated steps; `0..N-1` for
   repeated steps). Existing `workflow_checkpoints` rows remain valid with
   `iteration = 0` via an additive `ALTER TABLE`.
2. **Physical execution-attempt key (G4):** **`(run_id, step_name, iteration,
   attempt)`** (1-based `attempt`) recorded in a new additive table
   `workflow_step_attempts`.

Why additive tables instead of rebuilding `workflow_checkpoints` or
`workflow_runs`? Both `workflows.v1` tables carry `CHECK` constraints that
SQLite cannot widen in place (`mod.rs:56-100`), `routines_tenant.rs` pins exact
trigger and index names on `workflow_checkpoints`, and invariant **L30**
([dispatch-leases.md](dispatch-leases.md#10-invariants)) asserts that an
executor which loses its lease mid-step writes **zero** rows to
`workflow_checkpoints`. Separating pre-execution attempt intent into
`workflow_step_attempts` preserves L30, avoids rebuilding either existing table,
and keeps `langgraph_checkpoints` and I5 `workflow_runs.owner_id` untouched.

All new schema parts, triggers, and repository queries live in
**`crates/ua-store/src/workflows.rs`** (`WorkflowsRead`, `WorkflowsWrite`,
`SqliteWorkflows`), adding **zero** new SQL sites in `ua-tools` and enabling
the existing `workflows/engine.rs` SQL baseline in `sql_guard.rs` to ratchet
down to `0`:

```sql
-- SchemaPart: workflows.v4.graph_and_attempts (in crates/ua-store/src/workflows.rs)

-- 1) Add 0-based iteration to existing checkpoints (existing rows default to 0; no rebuild).
ALTER TABLE workflow_checkpoints ADD COLUMN iteration INTEGER NOT NULL DEFAULT 0 CHECK (iteration >= 0);
CREATE INDEX IF NOT EXISTS idx_workflow_checkpoints_step_iter
    ON workflow_checkpoints(org_id, run_id, step_name, iteration, seq);

-- 2) C3c persisted skips, keyed by logical step instance (run_id, step_name, iteration).
CREATE TABLE IF NOT EXISTS workflow_node_skips (
    run_id     TEXT NOT NULL REFERENCES workflow_runs(run_id) ON DELETE CASCADE,
    org_id     TEXT NOT NULL,
    step_name  TEXT NOT NULL,
    iteration  INTEGER NOT NULL DEFAULT 0 CHECK (iteration >= 0),
    reason     TEXT NOT NULL CHECK (reason IN ('need_failed','need_skipped','condition','repeat_stop')),
    created_at TEXT NOT NULL,
    PRIMARY KEY (run_id, step_name, iteration)
);
CREATE INDEX IF NOT EXISTS idx_workflow_node_skips_org_run
    ON workflow_node_skips(org_id, run_id);

CREATE TRIGGER IF NOT EXISTS workflow_node_skips_same_org
BEFORE INSERT ON workflow_node_skips
WHEN NEW.org_id IS NOT (SELECT org_id FROM workflow_runs WHERE run_id = NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'a workflow skip must be in its run''s organization'); END;

CREATE TRIGGER IF NOT EXISTS workflow_node_skips_same_org_update
BEFORE UPDATE OF run_id ON workflow_node_skips
WHEN NEW.org_id IS NOT (SELECT org_id FROM workflow_runs WHERE run_id = NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'a workflow skip must be in its run''s organization'); END;

-- 3) G4 write-ahead attempt journal for state-changing crash & lease-expiry safety.
CREATE TABLE IF NOT EXISTS workflow_step_attempts (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id             TEXT NOT NULL,
    run_id             TEXT NOT NULL REFERENCES workflow_runs(run_id) ON DELETE CASCADE,
    step_name          TEXT NOT NULL,
    iteration          INTEGER NOT NULL DEFAULT 0 CHECK (iteration >= 0),
    attempt            INTEGER NOT NULL CHECK (attempt >= 1),
    tool               TEXT NOT NULL,
    state_changing     INTEGER NOT NULL CHECK (state_changing IN (0, 1)),
    lease_token        TEXT NOT NULL,
    idempotency_key    TEXT,
    args_digest        TEXT NOT NULL,
    status             TEXT NOT NULL CHECK (status IN (
                           'started','done','failed','pending-approval','denied',
                           'indeterminate','outcome_unknown','superseded','reconciled'
                       )),
    checkpoint_seq     INTEGER,
    reconciled_outcome TEXT CHECK (
                           reconciled_outcome IS NULL
                           OR reconciled_outcome IN ('done','failed','not_run')
                       ),
    reconciled_by      TEXT,
    reconciled_by_kind TEXT CHECK (reconciled_by_kind IS NULL OR reconciled_by_kind IN ('agent','user','node','system')),
    reconciled_by_id   TEXT,
    reconciled_note    TEXT,
    started_at         TEXT NOT NULL,
    settled_at         TEXT,
    UNIQUE (run_id, step_name, iteration, attempt),
    CHECK ((status = 'reconciled') = (reconciled_outcome IS NOT NULL)),
    CHECK ((reconciled_by_kind IS NULL) = (reconciled_by_id IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_workflow_step_attempts_org_run
    ON workflow_step_attempts(org_id, run_id, step_name, iteration, attempt);
CREATE UNIQUE INDEX IF NOT EXISTS idx_workflow_step_attempts_one_open
    ON workflow_step_attempts(run_id, step_name, iteration)
    WHERE status IN ('started', 'outcome_unknown', 'indeterminate');
CREATE INDEX IF NOT EXISTS idx_workflow_step_attempts_unresolved
    ON workflow_step_attempts(org_id, run_id, status)
    WHERE status IN ('started', 'outcome_unknown', 'indeterminate');

CREATE TRIGGER IF NOT EXISTS workflow_step_attempts_same_org
BEFORE INSERT ON workflow_step_attempts
WHEN NEW.org_id IS NOT (SELECT org_id FROM workflow_runs WHERE run_id = NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'a workflow step attempt must be in its run''s organization'); END;

CREATE TRIGGER IF NOT EXISTS workflow_step_attempts_same_org_update
BEFORE UPDATE OF run_id ON workflow_step_attempts
WHEN NEW.org_id IS NOT (SELECT org_id FROM workflow_runs WHERE run_id = NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'a workflow step attempt must be in its run''s organization'); END;
```

Paired with `organization.v1.workflows_v4` via
`ua_store::org::tenant_part("organization.v1.workflows_v4", &["workflow_node_skips", "workflow_step_attempts"])`,
which installs `_org_exists`, `_org_immutable`, `_org_no_move`, and
`_org_no_move_update` on both tables, and registered in
`org_classification.rs`'s `TENANT` list (plus its `pre` fixture list). Every
`INSERT` names `org_id` explicitly from the run's organization, never the
caller's. Additive, no table rebuild, no down-migration. **This single schema
slot serves both C3c and G4.**

**Why the table is still needed, given the run stores its definition.**
`workflow_runs` does store `definition TEXT NOT NULL` (`engine.rs:574`), so
"skipped" *can* be re-derived by walking the definition and the checkpoints.
Three things nonetheless make the row the right record:

1. **It records the decision, not a re-computation.** The row carries the
   reason and the time the skip was decided. A checkpoint exists only for a
   step that ran, so neither fact is stored anywhere else; re-derivation
   reconstructs *that* a step was skipped, never when the executor concluded
   it, and it makes the answer a function of the definition rather than a
   record of what happened.
2. **It keeps reads cheap and honest.** A report, a `doctor` read or an audit
   that lists many runs would otherwise load and deserialise every run's
   definition to answer "which steps did not run". One indexed table answers
   it directly, and it stays answerable if a later change refuses to resume a
   run whose definition no longer matches its digest.
3. **The derivation stays the consistency check.** C3c's test asserts the
   stored rows agree with `(definition, checkpoints)` rather than asserting
   the rows are unnecessary, so a divergence between the two is a failure
   instead of a silent second opinion.

**`next_step` is derived, not stored.** In the report it is the lowest
definition index among steps that are ready — every need `done`, no
checkpoint, no skip. When the ready set is empty and every step carries a
checkpoint or a skip, the run is terminal. It is computed from the same three
inputs the scheduler uses, so a stored copy could only drift from them.

## 5. Conditions (the part that can wait)

`when` is the one piece that tempts a scope explosion, so the amendment limits
it to a structured predicate with no expression language:

```yaml
- name: rollback
  when: { step: tests, is: failed }     # is: done | failed | skipped
  needs: [tests]
```

No comparisons, no arithmetic, no templated values in `when`. A step whose
`when` does not hold is recorded as skipped with `reason = 'condition'`. This
ships only with §4's skip table, i.e. in C3c — a workflow that branches on
failure is useful, but not useful enough to justify inventing an evaluator on
the first pass.

The rule that makes `rollback` reachable is §4's: a `when` that names a failed
need is the one override of failed-need propagation. Without it this section
would describe a step that propagation skips before its condition is ever
read, which is why the two sections now state one rule rather than two.

At load time (`Definition::validate`), `when.step` must name a direct member of
`self.needs(i)` and `when.is` must be one of `done`, `failed`, or `skipped`.
When `when.is == "failed"`, `Definition::validate` also requires `when.step` to
declare `on_failure: continue` (otherwise the run stops on `when.step`'s
failure and the compensating step would be unreachable dead text).
For `when` evaluation, a need whose terminal outcome is `indeterminate` counts
as `failed`, matching C3b's `on_failure: continue` rule. If any *other* direct
need (`!= when.step`) failed, is indeterminate, or was skipped, propagation
skips the step (`need_failed` / `need_skipped`) before `when` is evaluated.

## 5b. Bounded repeat (`repeat`)

Bounded repeat answers §10 Open Question 1 without introducing an expression
language or unbounded loops. A step may declare an optional `repeat` block:

```yaml
- name: audit_target
  tool: run_cmd_check
  needs: [discover]
  repeat:
    max_iterations: 16              # required, 1..=MAX_REPEAT_ITERATIONS (16)
    over: "{{ steps.discover.items }}"
    on_iteration_failure: stop      # stop (default, omitted from digest) | continue
  args:
    command: "cargo check -p {{ loop.item }}"
```

Or a bounded work-performing convergence loop without `over` (`repeat.until`
executes iterations back-to-back with **no wait, sleep, or backoff** between
iterations — waiting for external state is out of scope and belongs to
scheduled routines or wakes, not a busy-polling loop):

```yaml
- name: drain_triage
  tool: audit_triage_tasks
  needs: [prepare]
  repeat:
    max_iterations: 5
    until: { field: "created", equals: 0 }
    on_exhausted: fail              # fail (default, omitted from digest) | done
  args:
    min_severity: "high"
```

### Schema & Validation Rules (`Definition::validate`)

- `repeat` (`#[serde(deny_unknown_fields)]`, omitted from canonical digest when
  `None`):
  - `max_iterations`: required integer in `1..=MAX_REPEAT_ITERATIONS` (`16`).
    `0` and values `> 16` are refused at load time.
  - `over`: optional single `{{ ... }}` placeholder referencing a declared
    input or a transitive need. At execution time it must resolve to a JSON
    array; a non-array value or an array whose length exceeds `max_iterations`
    fails the step deterministically before running iteration `0`.
  - `until`: optional structured predicate `{ field, equals }`
    (`#[serde(deny_unknown_fields)]`), where `field` is a dotted path into the
    iteration's JSON output object and `equals` is exact JSON scalar equality
    (bool, string, number, or null — no expression language).
  - **Exactly one of `over` or `until` is required:** they are mutually
    exclusive and a bare `repeat: { max_iterations: N }` with neither is
    rejected at load time, so every repeated step has explicit fan-out or
    convergence semantics.
  - `on_iteration_failure`: optional `"stop"` (default, normalized to `None` in
    `Definition::digest()`) or `"continue"` (allowed only with `over`, so
    remaining items can finish while the step still resolves as `failed` and
    follows the step's own `on_failure` setting).
  - `on_exhausted`: optional `"fail"` (default, normalized to `None` in
    `Definition::digest()`) or `"done"` (allowed only with `until`). When
    `max_iterations` is reached without `until` matching, `"fail"` fails the
    step (blocking downstream dependents unless overridden by
    `when: { step: s, is: failed }` with `on_failure: continue`); `"done"`
    completes the step so a downstream step can inspect `{{ steps.s.last }}`.
- **Explicit idempotency keys in repeated steps:** If a repeated step
  (`step.repeat.is_some()`) calls a tool declaring `ToolDef::idempotency_arg`
  and supplies an explicit value for that argument in `step.args`,
  `Definition::validate` **refuses the definition at load time** unless that
  value contains `{{ loop.index }}`. A fixed author key would cause iteration
  `0` to run and every later iteration to replay iteration `0`'s stored result
  silently as `done` without doing work. Omitting the key lets §5c inject
  `wf:{run_id}:{step_name}:{iteration}`, which already varies per iteration.
- **Loop placeholders:** `{{ loop.index }}` (0-based integer), `{{ loop.item }}`
  (only when `repeat.over` is set), and `{{ loop.prev }}` (only when
  `repeat.over` is absent; `null` on `iteration == 0`) are permitted in
  `step.args` **only** when `step.repeat.is_some()`.
- **Static & dynamic DoS caps:**
  - `MAX_STEPS = 64` and `MAX_DEFINITION_BYTES = 256 KiB` stand.
  - `MAX_TOTAL_STEP_EXECUTIONS = 256`: enforced statically at load time as
    `sum(step.repeat.map_or(1, |r| r.max_iterations)) <= 256`.
  - `MAX_OUTPUT_BYTES = 1 MiB` per checkpoint stands, plus
    `MAX_RUN_OUTPUT_BYTES = 8 MiB` cumulative across all checkpoints of a run
    so run reports and scopes cannot exhaust memory.

### Execution, Scope, Approvals, and Resume

- **Iteration execution:** Iterations run sequentially `0, 1, ...` inside the
  single-executor loop, writing one `workflow_checkpoints` row per executed
  iteration with `iteration = k` (and `workflow_step_attempts` per §5c).
  - `pending-approval`, `denied`, `indeterminate`, and G4 `outcome_unknown`
    **always** halt the step and run immediately, even when
    `on_iteration_failure: continue` is set.
  - When `over` resolves to an empty array `[]`, no iteration runs; the step's
    terminal status is **`skipped`** via a `workflow_node_skips` row
    (`iteration = 0, reason = 'repeat_stop'`). Dependents without `when` are
    skipped via `need_skipped`; for dependents gated by
    `when: { step: s, is: skipped }`, the engine populates (and reconstructs
    from `workflow_node_skips` on resume)
    `scope["steps"][s] = { "iterations": [], "count": 0, "failed_iterations": [], "last": null }`.
  - When `until` matches on iteration `k` (`k < max_iterations`), the loop
    stops cleanly after iteration `k` and marks the step `done`. If
    `max_iterations` is reached without `until` matching, the step ends
    `failed` (`on_exhausted: fail`, the default) or `done` (`on_exhausted: done`).
- **Downstream scope shape:** Non-repeated steps keep the exact existing
  `as_scope_value(out)` shape (byte-for-byte linear/DAG parity). Repeated steps
  expose `{ "iterations": [out_or_null_0, ...], "count": N, "failed_iterations": [indices], "last": out_or_null_last }`
  to downstream dependents once the step reaches a terminal state (including
  `failed` under `on_iteration_failure: continue`, where failed iterations
  record `null` in `iterations` and their 0-based index in `failed_iterations`,
  so a `when: { step: s, is: failed }` compensating step can inspect both
  succeeded outputs and failed indices).
- **Per-iteration approval binding:** For non-repeated steps
  (`step.repeat.is_none()`), the `approvals::gate` payload stays
  `{ org_id, run_id, step, tool, args_sha256 }` (preserving in-flight
  approvals). For repeated steps (`step.repeat.is_some()`), the gate payload
  adds `"iteration": k`, so an approval granted for iteration `0` cannot be
  replayed to authorize iteration `1`.
- **Resume mid-repeat:** Loading checkpoints keyed by `(run_id, step_name,
  iteration)` builds the per-iteration terminal map (`done` / terminal `failed`
  for `on_iteration_failure: continue`), skipping every iteration that already
  has a terminal checkpoint (handling both contiguous prefixes and
  non-contiguous `done`/`failed` mixes under `on_iteration_failure: continue`)
  and resuming at the lowest unsettled iteration `k` (subject to §5c's attempt
  check).

## 5c. State-changing step crash and lease-expiry safety (G4, `#3208`)

Gap **G4** in [dispatch-leases.md](dispatch-leases.md#11-known-gaps) (now
closed and graduated to [dispatch-leases.md](dispatch-leases.md#10-invariants)
**L40–L43**): prior to C3c + G4 Slice 1 (`#513`), `workflows/engine.rs` wrote
nothing to SQLite before calling `registry().call(...)`. If the executor
crashed or lost its 600 s lease during a state-changing step,
`workflow_checkpoints` had no row, so the next resume executed the
state-changing tool a second time.

### Exhaustive `STEP_TOOLS` Classification (45 entries in `engine.rs:38-84`)

| Class | Tools (`STEP_TOOLS`) | Count | Recovery Rule Across Crash / Lease Expiry |
| --- | --- | ---: | --- |
| **Read-only** (`ToolDef::read_only = true`) | `agent_activity`, `check_anomalies`, `dash_list`, `dash_search`, `dash_view`, `delegate_list`, `fs_list`, `fs_read`, `fs_search`, `memory_get`, `memory_list`, `memory_search`, `metrics_snapshot`, `plan_get`, `plan_list`, `plan_resume`, `run_cmd_check`, `system_doctor`, `task_list`, `vault_list`, `vault_read`, `vault_search`, `web_fetch`, `web_search` | 24 | Safe to re-run (up to 3 retries; preserves **L31**; `memory_get`/`memory_search` access counters are best-effort metrics, not domain mutations) |
| **Mutating with native same-tx idempotency key** | `task_add`, `task_update`, `delegate`, `memory_save` | 4 | **Safe deterministic replay** using stable engine-derived key `wf:{run_id}:{step_name}:{iteration}` (after verifying `args_digest` matches) |
| **Mutating without native idempotency key** | `audit_triage_tasks`, `export_memory`, `export_tasks`, `fs_write`, `notify`, `plan_checkpoint`, `plan_create`, `plan_handoff`, `plan_step_claim`, `plan_step_retry`, `plan_update`, `python_lint_and_format`, `run_cmd`, `security_audit`, `vault_journal`, `vault_write` | 16 | **Fail closed (`outcome_unknown`)**: refuse automatic re-execution until reconciled via `workflow_step_reconcile` |
| **Stale unregistered entry** | `review_and_notify` (`engine.rs:69`) | 1 | Not registered in `ua-tools`; remove in Slice 1 cleanup |

### Declarative Idempotency Metadata (`ToolDef::idempotency_arg`)

Add `pub idempotency_arg: Option<&'static str>` (default `None`) to `ToolDef`
in `crates/ua-tools/src/registry.rs`. It may be set **only** on tools whose
idempotency check and key insert execute atomically in the same `WriteTx` as
the domain mutation (`task_add`, `task_update`, `delegate`, `memory_save` in
`STEP_TOOLS`; and if ever admitted later, `task_comment`, `node_dispatch` via
`launch_key`, `message_send` via `message_id`). A unit test verifies every
registered `idempotency_arg` matches a declared property in the tool's
`input_schema`.

When executing a state-changing step whose tool declares
`idempotency_arg = Some(arg_name)`:
1. Inject the key **after** `step.gate` hashes the substituted args for
   `approvals::gate` (`args_sha256`), so in-flight gated approvals stay valid
   across the upgrade.
2. If the step's substituted `args` already contain a **non-empty string** for
   `arg_name` (for example, `workflows/langgraph.rs` passes
   `"idempotency_key": "langgraph-{{ inputs.run_id }}-<hop>"`), preserve that
   explicit key verbatim; if the field is absent, `null`, or `""`, inject
   `wf:{run_id}:{step_name}:{iteration}` (charset `[A-Za-z0-9_:-]`, max length
   97 chars — satisfies every tool's key grammar, including `delegate`'s
   `1..=128` `[A-Za-z0-9._:-]` and `task_add`'s non-`handoff:` / `≤ 200` rule).
3. Compute `args_digest = sha256(canonical_json(final_args))` over the
   post-injection canonical arguments.
4. The key depends strictly on `(run_id, step_name, iteration)` — **never** on
   `lease_token` or `attempt`, so a resumed attempt repeats the key rather than
   the side effect ([dispatch-leases.md](dispatch-leases.md#5-delivery-guarantees)).

### Two-Transaction Lease-Fenced Step Protocol

For every state-changing step (`def.read_only == false`, `state_changing = 1`):

1. **Approval gate first:** `step.gate` (`approvals::gate`) runs **before** any
   `workflow_step_attempts` row is written. A pending or denied step gate never
   called the tool and therefore never creates an `outcome_unknown` blocker.
   If a crash happens *after* a one-time approval was consumed and *after*
   `Tx 1` wrote `started`, Case A replay parks a fresh approval rather than
   bypassing approval.
2. **Write-ahead start (`Tx 1`):** Inside a lease-fenced `WriteTx` verifying
   `workflow_runs(run_id, org_id, lease_token)` is still held by this executor,
   if replaying a prior Case A `'started'` or `'indeterminate'` attempt,
   transition that prior attempt to `status = 'superseded'`
   (`settled_at = now`) in the same transaction, then insert `(org_id, run_id,
   step_name, iteration, attempt, tool, state_changing=1, lease_token,
   idempotency_key, args_digest, status='started', started_at)` into
   `workflow_step_attempts`. The partial unique index
   `idx_workflow_step_attempts_one_open` guarantees at most one open
   (`started` / `outcome_unknown` / `indeterminate`) attempt per `(run_id,
   step_name, iteration)`.
   - If the lease check fails before `Tx 1`, abort immediately without running
     the tool (**L30**).
3. **Execute tool:** Call `registry().call(hub, caller, tool, final_args)`.
4. **Lease-fenced settle (`Tx 2`):** Verify `workflow_runs(run_id, org_id,
   lease_token)` is still held, renew `lease_expires_at`, update the attempt
   row (`status` to `done` / `failed` / `pending-approval` / `denied` /
   `indeterminate`, `checkpoint_seq = seq`, `settled_at`), insert the
   `workflow_checkpoints` row, and append `agent.workflow.step` in **one**
   `WriteTx`.
   - If another executor took over the lease during step 3, `Tx 2` aborts
     without inserting into `workflow_checkpoints` (**L30 preserved**), while
     the earlier `started` row in `workflow_step_attempts` warns the new holder.

### Resume Resolution of Unsettled `started`, `outcome_unknown`, and `indeterminate` Attempts

When a resuming executor acquires a valid lease and inspects `(step_name,
iteration)` with no terminal `done` checkpoint:

- **Terminal-failure precedence (C3c interaction):** If the step has already
  become terminal for the run because a downstream skip row (`need_failed` /
  `need_skipped`) or compensating step (`when: { step: x, is: failed }`) was
  recorded after it settled `indeterminate` under `on_failure: continue`, the
  terminal rule wins: skip Case A replay, do **not** block remaining
  independent branches from finishing on resume, and keep the run's terminal
  status as `indeterminate`.
- **Case A — Open `'started'` or `'indeterminate'` attempt on an idempotent tool (not already terminal):**
  If `tool.idempotency_arg.is_some()`, `attempt.idempotency_key.is_some()`, and
  the freshly substituted post-injection `args_digest` equals
  `attempt.args_digest`:
  in `Tx 1`, mark the prior `'started'` or `'indeterminate'` attempt `N` as
  `status = 'superseded'` (`settled_at = now`) and insert `attempt = N + 1`
  with the **same** `idempotency_key`, then replay `registry().call(...)`. The
  tool's same-tx `idempotency_keys` table guarantees at-most-once mutation. If
  `args_digest` differs (for example, inputs or upstream state shifted), fall
  through to Case B so a mismatched replay can never occur silently.
- **Case B — Open `'started'`, `'indeterminate'`, or `'outcome_unknown'` attempt on a non-idempotent tool (or mismatched `args_digest`):**
  - If the attempt is `'started'`, transition `started` → `outcome_unknown` in
    a lease-fenced `WriteTx` and write an `indeterminate` checkpoint with
    `error = "step_outcome_unknown: ..."`.
  - If the attempt is already settled as `'indeterminate'` (for example, a
    non-idempotent tool returned a non-policy/non-approval error or produced an
    output exceeding 1 MiB in `run_one`, `engine.rs:998-1037` — where in the
    oversized-output case the tool certainly ran) or `'outcome_unknown'`, keep
    the existing checkpoint and attempt status intact.
  - In all Case B branches, ensure `workflow_runs.status = 'indeterminate'`,
    release the lease, and return
    `Report { status: "indeterminate", code: Some("step_outcome_unknown"), ... }`
    (updating `workflows/langgraph.rs:263` so `"indeterminate"` forwards
    `report.code` rather than hardcoding `"run_error"`).
  - **Every subsequent `workflow_run(resume=true)` refuses to re-run that step
    until it is explicitly reconciled.** *Behaviour change:* this replaces
    today's advisory "verify out of band, then resume" behaviour for
    `indeterminate` state-changing steps (`engine.rs:998-1037`), which
    previously re-ran the tool on resume because `run_steps` skipped only
    `done` checkpoints.

**Pre-upgrade interrupted runs.** A workflow run interrupted *before* the
`workflows.v4.graph_and_attempts` migration has no row in
`workflow_step_attempts` for its in-flight step. On its first resume after the
upgrade, a step with no checkpoint and no attempt row is treated as not yet
started (so that pre-upgrade interruption is not retrospectively protected),
and every state-changing step started from that resume onward writes its
attempt row and is protected normally.

**Honest boundary on concurrent stale executors after lease expiry.** If
executor A hangs inside an already-dispatched non-idempotent tool call (such
as `run_cmd`, `fs_write`, `vault_write`, `notify`, or `plan_create`), lease
expiry does **not** terminate executor A's in-flight call. SQLite lease fencing
(`Tx 2`) guarantees executor A writes zero `workflow_checkpoints` rows (**L30**)
and cannot settle its attempt, and Case A tools still collide on their shared
`idempotency_key` inside SQLite, **but SQLite cannot cancel external side
effects of a live hung process**. Consistent with
[dispatch-leases.md](dispatch-leases.md#5-delivery-guarantees), an operator or
owner reconciling an attempt as `outcome = 'not_run'` must first verify the
prior executor process is gone before resuming.

### Explicit Reconciliation Tool (`workflow_step_reconcile`)

Mirroring `node_item_reconcile` (`node_queue/mod.rs:1549-1645`) and
`dispatch_confirm_cancellation` (`dispatch/tools.rs:1525-1580`), add one
reconciliation tool `workflow_step_reconcile` (family `"workflows"`, **never**
included in `STEP_TOOLS` so a workflow cannot self-reconcile):

- **Inputs (`#[serde(deny_unknown_fields)]`, no `org_id` arg):**
  - `run_id`: required run ID
  - `step_name`: required step name
  - `iteration`: optional 0-based `u32` (default `0`)
  - `outcome`: required `"done" | "failed" | "not_run"`
  - `note`: required non-empty human/operator explanation (`1..=500` chars)
  - `output`: optional JSON value (allowed **only** when `outcome == "done"`,
    validated `≤ MAX_OUTPUT_BYTES`; refused if supplied for `"failed"` or
    `"not_run"`)
- **Authorization & tenancy:**
  - Verified caller only (never anonymous); `caller.org_id` must match
    `run.org_id` (foreign org returns `not_found`, zero existence oracle).
  - Caller must be either the run's owner (matched via principal ID
    `owner_id`/`names_agent`, preventing label-reuse hijacking) OR an
    organization operator (`ua_org::authz::holds_org_operator`).
  - Refuses with `conflict` (`resume_in_flight`) if the run currently holds a
    live lease (`lease_expires_at > now`), refuses with `conflict`
    (`not_reconcilable`) if the target `(step_name, iteration)` has no
    `started`, `outcome_unknown`, or `indeterminate` attempt, and refuses with
    `conflict` if the step is already terminal for the run (a downstream skip
    or compensating step was recorded) and `outcome != "failed"`.
- **Atomic effect (one `WriteTx`):**
  - Clears any expired `lease_token` / `lease_expires_at` on `workflow_runs`.
  - Updates the open attempt row to `status = 'reconciled'`,
    `reconciled_outcome = outcome`, `reconciled_by`, `reconciled_by_kind`
    (`'agent' | 'user' | 'node' | 'system'`), `reconciled_by_id`,
    `reconciled_note`, `settled_at`, and `checkpoint_seq` (`seq` for `done` /
    `failed`, `NULL` for `not_run`).
  - Outcome transitions:
    - `done`: inserts a `done` checkpoint (with `output` if supplied), unblocks
      dependents on next `workflow_run(resume=true)`.
    - `failed`: inserts a `failed` checkpoint (carrying `reconciled_note`) and
      marks `(step_name, iteration)` **terminally failed for that run** (never
      retried on resume, distinct from `not_run`), so next resume applies
      `on_failure` / `when` / skip semantics.
    - `not_run`: records that the prior attempt never executed (no `done` or
      `failed` checkpoint); next `workflow_run(resume=true)` starts fresh
      attempt `N + 1`.
  - **Organization-scoped ledger events (`org_guard`):** When moving workflow
    writes into `crates/ua-store/src/workflows.rs` in Slice 1, all workflow
    ledger events (`agent.workflow.started`, `agent.workflow.step`,
    `agent.workflow.finished`, `agent.workflow.step_skipped`,
    `agent.workflow.step_reconciled`) write into the run's own `org_id`
    (`EventInput::new(&run.org_id, ...)`), registered in `org_guard.rs`'s
    `EVENT_ORG_ALLOWED` (matching `ua-store/src/steering.rs` and `routines.rs`).
    This retires `workflows/engine.rs` from `LEGACY_DEFAULT_EVENT_FILES` (which
    only shrinks) and keeps non-default org events isolated inside their own
    organization's ledger.
- **Profile placement (`crates/ua-core/src/profiles.json`, red tier in Slice 1):**
  - Add `"workflow_step_reconcile"` to `REVIEWER_DENIED_TOOLS` (matching
    `workflow_run`) and to `OPERATOR_ALLOWED_TOOLS` (matching
    `dispatch_confirm_cancellation`). Run owners on `developer` / `lead` /
    `coordinator` profiles may reconcile their own runs; narrow allow-listed
    profiles (`research`, `public`, `remote-assistant`,
    `remote-vault-curator`, `acp-session`) remain denied.


## 6. What C3 deliberately does not do

- **No parallel tool execution.** Every state-changing call is a write
  transaction against one SQLite writer, and the checkpoint sequence is the
  resume anchor. Running ready nodes concurrently would serialise on the writer
  anyway while making checkpoint order non-deterministic. Fan-out earns its
  value in *reading* (independent branches, clear reports, skip semantics); raw
  wall-clock parallelism is a later, bench-justified change to this design, not
  a first slice.
- **No per-run projection into the graph store.** The definition's DAG is
  digest-addressed, not a row. Writing a `workflow_node` per step per run would
  multiply write volume for a shape that only provenance (`G3`) needs, and G3
  must decide its own evidence model. When it does, the natural edge is
  `run --executes--> definition(external_id = definition_digest)`, recorded once
  per run, not per step.
- **No new step-execution authority.** Every workflow step still runs through
  `Registry::call` with the caller's own identity and profile; a DAG or bounded
  repeat changes ordering, never capability. Gates stay per step (bound to
  `iteration` on repeated steps) and bind the run's organization. The single
  new tool added by §5c (`workflow_step_reconcile`) is strictly for owner or
  org-operator resolution of `outcome_unknown` attempts and is excluded from
  `STEP_TOOLS`.
- **No change to `workflow_run` arguments.** `workflow_list` grows a `needs`
  map in each valid definition, keyed by step name. Its values are lists of
  direct dependencies, including the implicit edges of linear workflows.

## 7. Compatibility: the digest trap

`workflow_runs.definition_digest` must match on resume, and the digest is a
SHA-256 over the serialized `Definition` (`engine.rs:167-173`). Adding a field
to `StepDef` changes every digest, so **every in-flight run would fail to
resume after the upgrade** — exactly when an operator is most likely to need
resume.

Mitigation, required in C3a. The rule is general: **every field this amendment
adds is omitted from the canonical form at its default**, so a definition
written before the change serialises identically after it.

- `needs` — omitted when empty, i.e. the implicit linear default.
- `on_failure` — omitted when absent or `stop`, its default.
- `when` — omitted when absent.
- `repeat` — omitted when absent (`repeat.on_iteration_failure` normalized to
  `None` when `stop`, and `repeat.on_exhausted` normalized to `None` when
  `fail`, their defaults).

- A regression test pins a recorded digest for a representative linear fixture
  captured **before** the change, so any future field addition has to argue its
  way past that test. A second test round-trips a definition that sets each new
  field to a non-default value and asserts the digest *does* change, so the
  omission cannot silently swallow a real difference.

If a future change genuinely must alter the digest, the honest move is a
definition-version field and a resume-time refusal with a clear message, not a
silent mismatch.

## 8. Slices

| Slice | Content | Tier | Schema slot | Gate |
| --- | --- | --- | --- | --- |
| **C3a** *(landed #421)* | `needs` parsing, validation (earlier-only, data-flow-by-needs, caps), digest stability | green | no | parity tests: every existing definition loads and digests identically |
| **C3b** *(landed #440)* | ready-set scheduler, fan-out/fan-in, `on_failure`, failed-need propagation in memory | green | no | fan-out, fan-in, resume mid-DAG, linear parity |
| **C3c / G4 Slice 0** *(landed #509)* | Combined design for `workflows.v4.graph_and_attempts`, skips, `when`, bounded `repeat`, and G4 attempt safety + `workflow_step_reconcile` | green | no | CTO + maintainer design review before code |
| **C3c / G4 Slice 1** *(landed #513)* | `crates/ua-store/src/workflows.rs` (`workflows.v4.graph_and_attempts` + `organization.v1.workflows_v4`, migrating existing 11 `engine.rs` SQL sites to `ua-store` and retiring `engine.rs` from `LEGACY_DEFAULT_EVENT_FILES`), `ToolDef::idempotency_arg`, write-ahead attempts, idempotent replay, `outcome_unknown` blocker, `workflow_step_reconcile` (`profiles.json`), forward `report.code` in `langgraph.rs`, drop stale `review_and_notify` | **red** (schema + `profiles.json`) | **yes** | L30 preserved; new invariants **L40–L43**; `sql_guard` & `org_guard` ratcheted; two-org isolation; `org_classification` & `routines_tenant` green |
| **C3c Slice 2** *(landed #524)* | Persisted `workflow_node_skips` + `when` predicate + C3b->C3c resume-after-failure consistency + `report.skips` | green | no *(uses Slice 1 table)* | skip persistence, `when` override, consistency check, resume after skip, two-org isolation |
| **C3c Slice 3** *(PR #526)* | Bounded `repeat` (`max_iterations`, `over`, `until`, `on_iteration_failure`), `loop.*` substitution, per-iteration approval binding, static/output caps | green | no *(uses Slice 1 `iteration` column)* | fan-out & convergence loops, mid-repeat resume, per-iteration approval non-replay, digest stability, DoS caps |
| **C3d** *(this graduation, #3233)* | Graduate G4 out of `docs/dispatch-leases.md` §11 into §10 (**L40–L43**) and update §5; built-in `langgraph.rs` definitions audited and confirmed strictly linear (preserving implicit linear `needs` keeps shipped digests stable) | green | no | `langgraph_*` result parity unchanged; `vocab-check` & `docs-hygiene-check` clean |

Slice 1 (`#513`) took the single additive schema slot (`workflows.v4.graph_and_attempts`).
Slices 2 (`#524`), 3 (`#526`), and C3d (`#3233`) reuse Slice 1's schema with
zero further migrations.

## 9. Acceptance

- A linear definition produces the same checkpoint sequence, statuses and
  outputs as today, byte for byte in the report, and its digest is unchanged
  (`shipped_linear_digests_stay_resumable`); non-default `when` and `repeat`
  values alter the digest.
- A fan-out/fan-in definition: both branches run, the join sees both outputs,
  and the run report lists them in definition order regardless of completion
  interleaving.
- A failed need with `on_failure: continue` on an independent branch: that
  branch completes, the run ends `failed`, and the dependent is skipped (C3c
  Slice 2); stored `workflow_node_skips` agrees with `(definition, checkpoints)`.
- Bounded repeat (C3c Slice 3): `repeat.over` and `repeat.until` obey
  `max_iterations <= 16`, static total execution cap `<= 256`, and cumulative
  output cap `<= 8 MiB`; resuming mid-repeat does not replay completed
  iterations, an approval for iteration `0` cannot authorize iteration `1`, and
  a repeated step supplying an explicit `idempotency_arg` without
  `{{ loop.index }}` is refused at load time.
- G4 crash & lease-expiry safety (Slice 1, new invariants in
  `crates/ua-tools/tests/it/dispatch_leases.rs` & `workflows.rs`):
  - **L40:** A non-idempotent state-changing step interrupted by crash/lease
    expiry **or** settled `indeterminate` (tool error or >1 MiB output) blocks
    resume with `step_outcome_unknown` and never auto-replays.
  - **L41:** `workflow_step_reconcile` (`done` / `failed` / `not_run`) accepts
    `started`, `outcome_unknown`, and `indeterminate` attempts, enforces
    owner/org-operator authority, refuses live leases and foreign orgs, refuses
    `done` / `not_run` with `conflict` once a downstream skip or compensating
    step has made the step terminal (accepting only `failed`), and unblocks
    resume cleanly for all three outcomes.
  - **L42:** An idempotent state-changing tool (`task_add`, `task_update`,
    `delegate`, `memory_save`) interrupted before checkpointing or settled
    `indeterminate` auto-replays with the identical deterministic
    `wf:{run_id}:{step_name}:{iteration}` key (superseding the prior attempt
    and producing one effect, never two), falls back to `outcome_unknown` if
    `args_digest` changed, and skips Case A replay once a downstream skip or
    compensating step has made the step terminal (allowing remaining
    independent branches to finish while the run still ends `indeterminate`).
  - **L43:** Existing **L30** stays green (`workflow_checkpoints` count remains
    `0` for a lease-losing executor), while the taking-over executor observes
    the unsettled `started` attempt in `workflow_step_attempts`.
- Two organizations: a run's DAG, checkpoints, skips, attempts, and
  reconciliation never cross (`_same_org`, `_org_no_move`, `not_found` on
  foreign org, org-scoped `agent.workflow.*` events registered in
  `EVENT_ORG_ALLOWED` with `workflows/engine.rs` retired from
  `LEGACY_DEFAULT_EVENT_FILES`).
- `sql_guard` adds zero new SQL in `ua-tools` (and ratchets `workflows/engine.rs`
  down to `0`); `scripts/vocab-check.sh` clean; no new dependency.

## 10. Open questions

1. ~~**Bounded repeat work.**~~ — **settled in §5b & §4.** Single-step bounded
   repeat (`repeat.over` or `repeat.until`, `max_iterations <= 16`, static
   total executions `<= 256`) uses the unified checkpoint key `(run_id,
   step_name, iteration)`. Multi-step subgraph repeat remains out of scope
   (the same `(run_id, step_name, iteration)` key accommodates it later without
   another schema change if ever needed).
2. ~~Whether `when` is needed at all~~ — **settled: yes, in C3c.** §4 makes
   `when` the only override of failed-need propagation, so without it a
   compensating step cannot be expressed at all: `on_failure: continue` lets an
   *independent* branch finish, but it can never run a step that depends on the
   failure. C3c keeps both the skip table and `when`.
3. ~~**Sequencing.**~~ — **settled.** C3a (`#421`), C3b (`#440`), C3c/G4 Slice
   0 (`#509`), Slice 1 (`#513`), Slice 2 (`#524`), Slice 3 (`#526`), and C3d
   (`#3233`) complete the C3 + G4 plan with one additive schema part
   (`workflows.v4.graph_and_attempts`).
4. **Deferred to a later slice if needed:** adding native idempotency keys to
   additional mutating `STEP_TOOLS` (such as `vault_write`, `vault_journal`, or
   `notify`) so they can graduate from Case B (`outcome_unknown` +
   reconcile) to Case A (automatic deterministic replay) simply by declaring
   `ToolDef::idempotency_arg`.
