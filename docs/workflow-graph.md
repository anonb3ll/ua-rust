# Workflow graph runner (C3) — design amendment

Status: **C3a and C3b implemented.** Definitions validate dependencies at load
time, and execution runs on the deterministic ready-set scheduler with the
per-step failure policy (`on_failure`). Persisted skip rows and conditions
(`when`) below are C3c.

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

**Skip persistence.** Resume must distinguish "not reached" from "skipped", so a
skip has to be a row. The run status enum in `workflows.v1` and the checkpoint
status enum are both `CHECK` constraints
(`mod.rs:56-100`), and SQLite cannot widen a `CHECK` in place. Rather than
rebuild either table, C3 adds one small part:

```sql
-- workflows.v4.graph
CREATE TABLE workflow_node_skips (
    run_id TEXT NOT NULL REFERENCES workflow_runs(run_id) ON DELETE CASCADE,
    org_id TEXT NOT NULL,
    step_name TEXT NOT NULL,
    reason TEXT NOT NULL,          -- 'need_failed' | 'need_skipped' | 'condition'
    created_at TEXT NOT NULL,
    PRIMARY KEY (run_id, step_name)
);
```

plus the full tenant set, not only the same-organization reference check:
`workflow_node_skips_org_exists` and `workflow_node_skips_org_immutable` from
the `tenant_part` code path, and `workflow_node_skips_same_org` enforcing that
`org_id` equals the run's organization — the shape `workflow_checkpoints_same_org`
already uses. `org_id` is the run's organization, never the caller's.
Additive, no rebuild, no down-migration. **This part needs the single
schema slot**; §8 sequences it so C3 is not blocked behind the identity chain.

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
- **No new tools, no new authority.** Each step still runs through
  `Registry::call` with the caller's own identity and profile; a DAG changes
  ordering, never capability. Gates stay per step and bind the run's
  organization.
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

- A regression test pins a recorded digest for a representative linear fixture
  captured **before** the change, so any future field addition has to argue its
  way past that test. A second test round-trips a definition that sets each new
  field to a non-default value and asserts the digest *does* change, so the
  omission cannot silently swallow a real difference.

If a future change genuinely must alter the digest, the honest move is a
definition-version field and a resume-time refusal with a clear message, not a
silent mismatch.

## 8. Slices

| Slice | Content | Schema slot | Gate |
| --- | --- | --- | --- |
| **C3a** | `needs` parsing, validation (earlier-only, data-flow-by-needs, caps), digest stability | no | parity tests: every existing definition loads and digests identically |
| **C3b** | ready-set scheduler, fan-out/fan-in, `on_failure`, failed-need propagation in memory | no | fan-out, fan-in, resume mid-DAG, linear parity |
| **C3c** | `workflow_node_skips` + skip semantics + `when` | **yes** | skip persistence, resume after skip, two-org isolation |
| **C3d** | LangGraph definitions re-expressed with `needs` where they benefit | no | `langgraph_*` result parity unchanged |

C3a and C3b need no schema part and can land while the identity chain holds the
slot. C3c queues for the slot; if memory step 3 (`#2847`) also wants it, they
are ordered together, not side by side.

## 9. Acceptance

- A linear definition produces the same checkpoint sequence, statuses and
  outputs as today, byte for byte in the report, and its digest is unchanged.
- A fan-out/fan-in definition: both branches run, the join sees both outputs,
  and the run report lists them in definition order regardless of completion
  interleaving.
- A failed need with `on_failure: continue` on an independent branch: that
  branch completes, the run ends `failed`, and the dependent is skipped (C3c).
- Resume in the middle of a DAG: stop on approval in one branch, resume, and
  neither re-run the completed branch nor re-order the checkpoints.
- Two organizations: a run's DAG, checkpoints and skips never cross (reuses the
  existing `workflow_checkpoints_same_org` and the new skip trigger).
- `scripts/vocab-check.sh` clean; no new dependency.

## 10. Open questions

1. **Bounded repeat work.** The product direction names "planned, parallel and
   bounded repeat work" as a strength. Repeating a subgraph N times (a fan-out
   of variable width) is not in this amendment; it needs its own answer about
   bounded N and about checkpoint shape. Worth asking before C3c is written,
   because a repeat construct changes the checkpoint key.
2. ~~Whether `when` is needed at all~~ — **settled: yes, in C3c.** §4 makes
   `when` the only override of failed-need propagation, so without it a
   compensating step cannot be expressed at all: `on_failure: continue` lets an
   *independent* branch finish, but it can never run a step that depends on the
   failure. C3c keeps both the skip table and `when`.
3. **Sequencing.** C3b follows C3a. The two-organization proof (`#2792`)
   covers isolation and does not require a two-branch workflow first.
