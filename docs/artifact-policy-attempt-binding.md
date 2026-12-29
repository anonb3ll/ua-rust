# Tracing a released artifact to the policy in force and the exact run attempt

Design and synthetic acceptance test specification for hub task `#3397`
(closing the final two `not-built` verification rows in
[factory_scenario.txt](../crates/ua-server/tests/fixtures/factory_scenario.txt):67–69,
explained in [software-factory-status.md](software-factory-status.md):197–202).

**Status:** Slice 0 design specification incorporating CTO design review
rulings **R1–R8** and maintainer review notes (1–3). **Slice S1** (gateway
policy identity `#3416`, request-vs-consume policy binding, `ua doctor` drift
reporting, opt-in `ua.evidence.bundle.v5`, and offline `ua-verify`
`policy_trace` with `--require-proven-match`) is implemented in this branch;
**Slice S2** (run-attempt binding) remains separate and follows after S1 lands.
A scorecard row in `factory_scenario.txt` flips from `not-built` to `pass`
**only** in the change whose acceptance T-cases run and pass in CI at the exact
head (S1 gates `verify.trace-artifact-to-policy` on the policy column of T1,
T3, T5, T6, T7, T8, T9, and T10; `attempt_trace` arrives in S2).

## 1. Problem statement and existing gaps

The software factory verification scorecard currently passes 16 of 18 checks in
Step 5 (`Verify independently`) and leaves exactly two checks `not-built`:

| Check (`factory_scenario.txt`) | Current gap in `ua-rust` (`b33c9cb9`) |
| --- | --- |
| `verify.trace-artifact-to-policy` | `policy_authorizations` (`crates/ua-tools/src/families/github/authz.rs`) stores only a caller-supplied free-text label `policy_ref` (for example `"release-policy-1"`). Neither the registry's `tool_calls`, `approvals`, `policy_authorizations`, nor `git_merge_task` records the immutable `policy_digest` evaluated at decision and spend time. In `v1`–`v4` exports, `export.rs` fills artifact and approval `policy_revision` / `policy_digest` by matching `PolicyTimeline` at `recorded_at` — **time-based inference**, not a recorded fact. |
| `verify.trace-artifact-to-run-attempt` | `git_merge_task` (`crates/ua-tools/src/families/workspace/git.rs`) takes no run/attempt reference, and `deliverable_revisions`, `handoff_bindings`, `policy_authorizations`, `agent.git.merged`, and `agent.github.pr_merged` record no `(run_id, attempt, fence)`. In `v1`–`v4` exports, `snapshot.rs` (`artifact_runs`) fills `ArtifactIndexEntry.run_id` and `.attempt` by picking the *latest run at or before `recorded_at`* — **time-based inference**, not a recorded fact. When a task has two attempts (for example attempt 1 interrupted/fenced and attempt 2 producing the released head), an offline auditor cannot prove which attempt produced the artifact. |

Both gaps violate the core evidence invariant: **an auditor with only an
exported bundle, detached receipt (if granted), and independently pinned trust
material must never infer a policy or run-attempt link from task ID, timestamp,
or free-text labels.**

## 2. Design constraints and rulings (R1–R8)

1. **R1 — Bundle versioning (`v1`–`v4` frozen; `v5` opt-in).** Shipped `v1`,
   `v2`, `v3`, and `v4` evidence bundle formats and their pinned vectors are
   immutable byte-for-byte. Because `v1`–`v4` `ArtifactIndexEntry` rows already
   carry `policy_revision`, `run_id`, and `attempt` populated by time-based
   inference, changing their meaning in place would silently upgrade old
   bundles. Recorded policy and run-attempt bindings therefore live in a new
   opt-in bundle format **`v5`** (`--format v5`) with its own spec section and
   pinned vectors; default export remains `v3`. Any offline trace computed
   against a `v1`–`v4` bundle tops out at `hub-assertion` or `missing-legacy`
   and **never** reports `proven-match`.
2. **R2 — Hub bundle vs. organization bundle policy visibility.**
   `PolicyRevisionRecord.document` is intentionally withheld in `org` bundles
   because policy files can name identities; only `hub` bundles carry the full
   canonical policy `document`. Keep the policy document withheld in `org`
   bundles:
   - Offline `proven-match` for `policy_trace` (recomputing `sha256(document)`
     from exported bytes) is therefore provable **only on a `hub` bundle**.
   - On an `org` bundle (which carries `policy_document_sha256` without the
     raw `document`), `policy_trace` tops out at `hub-assertion`
     (`independently_verified: false`), preserving zero cross-org leakage.
   - Hub-global `config_revisions` satisfies `#3397` (policy rules contain no
     tenant secrets; `org` bundles carry digests only); org-scoped policy
     revisions remain a separate future task (**R8 / Q2**).
3. **R3 — Gateway-level evaluated policy recording (companion `#3416`) and
   drift semantics.** Record the evaluated policy identity once at the tool
   gateway rather than only on merges:
   - Inside the registry's reservation write (`policy::load` -> canonical
     `config_revisions::doc_sha` of the live policy mapping), match the
     evaluated digest against the latest captured `config_revisions` `policy`
     row when equal, and persist `(policy_digest, policy_revision,
     policy_binding_mode, matched_rule)` on `tool_calls` and on any approval
     request, carrying those fields forward at consume and merge.
   - **Drift does not fail closed by default** (hand-installed policy files are
     normal during operational windows). Always record `policy_digest` and
     explicitly label `policy_binding_mode` as one of:
     - `config_revision`: matches latest captured `config_revisions` `policy`
       row (`policy_revision = Some(rev)`).
     - `unregistered_drift`: `policy_file` is configured, but its live
       canonical digest differs from the latest captured revision (or no
       revision has been captured yet).
     - `unregistered_builtin`: no `policy_file` configured; built-in defaults
       evaluated.
   - Emit one ledger event per newly observed policy digest and surface
     uncaptured policy drift in `ua doctor`. An opt-in
     `require_captured_policy = true` config flag may refuse uncaptured drift
     when explicitly enabled.
4. **R4 — Approval policy binding at both request and consume.** Approvals and
   policy authorizations bind the evaluated `policy_digest` at request/record
   time **and** re-evaluate the live policy at consume/spend time. If the
   evaluated policy digest changed between request/record and consume/spend,
   refuse with `binding_changed` (`detail: "policy_changed"`) and require a
   fresh approval — matching the existing `config_revision_commit` rule.
   Record both request-time and spend-time digests without overwriting the
   request-time binding.
5. **R5 — Provenance-checked run-attempt citations (`binding_origin`).** An
   optional caller-supplied `run_id` argument alone is **not** provenance. A
   write (`deliverable_revise`, `policy_authorization_record`,
   `git_merge_task`) accepts an attempt binding only when one of four origins
   holds, recorded verbatim in `binding_origin`:
   - `run_credential`: the caller's verified credential is cryptographically
     bound to that exact `(run_id, fence, attempt)` (dispatch run credential or
     item session credential).
   - `live_run`: the cited `run_id` is the **live** attempt on that task at the
     write's ledger position (`dispatch_runs.state IN ('claimed', 'launched',
     'running')`), verified inside the write transaction.
   - `carried_from_revision`: carried forward from an already-frozen
     `deliverable_revisions` or `handoff_bindings` row at the exact `(org_id,
     task_id, head_sha)` rather than re-cited by the caller.
   - `operator_cited`: explicitly cited by a verified operator/owner when no
     live run credential applies; **caps `attempt_trace` at `hub-assertion`**
     (never `proven-match`).
   - Any other citation (for example citing an already-ended, fenced, or
     foreign attempt) is refused with `run_attempt_not_live`.
6. **R6 — Scope for workflow- and node-produced artifacts.** The software
   factory proof uses `dispatch_runs` (which also covers node-routed dispatch
   runs via `evidence_ref = node:<node>:<item>`, carrying `(run_id, attempt,
   fence)` and `agent.dispatch.transition` rows). Artifacts produced by a
   standalone `workflow_run` or a bare node work item without a parent
   `dispatch_runs` row carry no dispatch attempt binding in S2 and explicitly
   report `missing-legacy` (`unbound_non_dispatch_artifact`) rather than
   guessing; a future tagged attempt-reference union (`dispatch_run` /
   `workflow_run` / `node_item`) may extend this without changing `v5` dispatch
   semantics.
7. **R7 — Explicit labeling of inferred fields in `v1`–`v4`.** Document in
   `spec/evidence/SPEC.md` that `ArtifactIndexEntry.policy_revision`,
   `.run_id`, and `.attempt` in `v1`–`v4` bundles are **time-inferred** at
   export time (`PolicyTimeline` at `recorded_at` and `snapshot.rs`
   `artifact_runs` selecting latest run `<= recorded_at`). Verifying `v1`–`v4`
   never upgrades those inferred fields to `proven-match`.
8. **R8 — Four-state verifier output, merge observation, and CLI flags.**
   Every `policy_trace` and `attempt_trace` check resolves to **exactly one**
   of four closed enum values:
   - `proven-match`: independently corroborated from hash-verified ledger rows,
     signed checkpoint/envelope, and exported immutable documents
     (`independently_verified: true`).
   - `hub-assertion`: authenticated hub claim where a fact cannot be
     independently recomputed from clear exported bytes (for example `org`
     bundle withholding the policy document, `unregistered_drift`,
     `operator_cited` attempt, or forge-reported `agent.github.pr_merged` vs.
     hub-observed `agent.git.merged`). Always `independently_verified: false`.
   - `mismatch`: authenticated records disagree, a digest fails to recompute,
     an attempt/revision/policy/org does not match, or tampering occurred.
     Always exits `1` (`Refused`).
   - `missing-legacy`: required recorded binding fields are absent (historical
     records, free-text `policy_ref` only, non-dispatch unbound artifact, or
     any `v1`–`v4` time-inferred bundle — the single pinned answer for
     pre-`v5` bundles). Never a silent `proven-match`.

## 3. Immutable policy binding design (`verify.trace-artifact-to-policy`)

### 3.1 Gateway and approval recording

`crates/ua-tools/src/config_revisions.rs` maintains an append-only
`config_revisions` table (`UPDATE`/`DELETE` refused by SQLite triggers) storing
canonical JSON `document`, `document_sha256`, and `raw_sha256` alongside an
`agent.config.revision` ledger event in the same transaction.

To ground every governed call and merge release in the exact policy evaluated:

1. **Gateway capture (`#3416` + S1):** During the registry's policy evaluation
   and reservation write, compute `policy_digest = config_revisions::doc_sha`
   of the live evaluated policy mapping, compare with the latest
   `config_revisions` (`kind = 'policy'`) row to derive `(policy_revision,
   policy_binding_mode)` (`config_revision` / `unregistered_drift` /
   `unregistered_builtin`), and record `(policy_digest, policy_revision,
   policy_binding_mode, matched_rule)` on `tool_calls` and any newly parked
   `approvals` row. Append one `agent.policy.observed` ledger event per newly
   observed `unregistered_drift` policy-file digest (not for
   `unregistered_builtin`, whose digest is a build constant already on
   `tool_calls`; a hub configured with an uncaptured policy file writes that
   one event on its first call, so catch-up imports must finish before that).
   In `ua doctor` and `system_doctor`, a never-captured policy with
   `require_captured_policy = false` stays `Pass`/`LIVE` with a capture hint,
   a live file differing from a previously captured revision reports
   `Warn`/`DEGRADED`, and either state with `require_captured_policy = true`
   reports `Fail`/`MISCONFIGURED`.
2. **Authorization and merge binding:**
   - Add additive nullable columns to `policy_authorizations` (and `approvals`
     for the one-time merge approval path):
     - `policy_revision INTEGER`
     - `policy_document_sha256 TEXT CHECK (policy_document_sha256 IS NULL OR (length(policy_document_sha256) = 64 AND policy_document_sha256 NOT GLOB '*[^0-9a-f]*'))`
     - `policy_binding_mode TEXT CHECK (policy_binding_mode IS NULL OR policy_binding_mode IN ('config_revision', 'unregistered_drift', 'unregistered_builtin', 'legacy_label_only'))`
   - Emit `policy_revision`, `policy_document_sha256`, and
     `policy_binding_mode` in `agent.github.policy_authorization.recorded`,
     `agent.approval.requested`, `agent.approval.resolved`,
     `agent.github.policy_authorization.consumed`, and `agent.git.merged`.
   - At consume/spend (`git_merge_task` / `approvals::gate`), re-evaluate the
     live policy digest inside the write transaction (**R4**): if it differs
     from the request/record-time `policy_document_sha256`, retire the stale
     one-shot or reusable pass (and any stale pending cards under an older
     digest), park a fresh pending approval request under the live policy,
     append a deduplicated `agent.approval.refused` event carrying both
     digests (`binding_changed`, `detail: "policy_changed"`), and return
     `binding_changed` naming the new approval ID so the caller can recover
     without a manual revoke.
   - Keep `policy_ref` strictly as a human-readable label. A free-text
     `policy_ref` without `policy_document_sha256` (and any legacy approval
     row created before `policy_binding.v1` with `policy_digest = NULL`)
     classifies as `missing-legacy`, never `proven-match`.
   - At admission-to-gate handoff (`registry.rs` -> `approvals::gate`), the
     gate compares the live policy digest against the admission snapshot's
     digest inside the write transaction and fails closed with
     `binding_changed` (`detail: "policy_changed_during_admission"`) if the
     policy file changed in between.
   - Post-merge edits (`config_revision_manage commit` or `rollback` creating
     revision 2 after a merge authorized under revision 1) leave revision 1's
     immutable row, digest, and ledger chain intact.

### 3.2 Offline verification rules for `policy_trace`

| Condition | Result | `independently_verified` | Reason / Detail |
| --- | --- | --- | --- |
| **`v5` hub bundle:** hash-verified `agent.git.merged` (hub-observed merge) names `policy_authorization_id` (or `approval_id`), `policy_document_sha256`, and `policy_binding_mode = "config_revision"`; matching hash-verified `recorded` + `consumed` (or `requested` + `resolved` + `consumed`) events carry the exact same canonical `policy_document_sha256` (the canonical digest is the identity, so revision numbers may differ across decision and spend when a comment-only capture or rollback produces the identical canonical document); `PolicyTimeline` confirms a captured revision with that exact canonical digest was in force at both decision and spend with an unbroken `agent.config.revision` chain; and the clear `document` in `policy/revisions.json` independently recomputes to `policy_document_sha256` | `proven-match` | `true` | `verified` |
| All recorded digests match, **but** any of: (a) bundle is an **`org` bundle** (raw `document` intentionally withheld per R2), (b) any lifecycle step ran under `unregistered_drift` or `unregistered_builtin` (including an approval requested under `unregistered_drift` before the identical file was captured), (c) merge is forge-reported (`agent.github.pr_merged`), (d) a corroborating lifecycle or `agent.config.revision` event sits before an incremental/windowed bundle's starting sequence (`outside_bundle_window`), (e) a redacted hash-only stub precedes the merge (`redacted_corroborating_event`), or (f) bundle authorship is not verified (`bundle_authorship_unverified`) | `hub-assertion` | `false` | `org_bundle_policy_withheld` / `unregistered_drift` / `unregistered_builtin` / `forge_merge_assertion` / `outside_bundle_window` / `redacted_corroborating_event` / `bundle_authorship_unverified` |
| Any disagreement: recomputed `sha256(document) != policy_document_sha256`; recorded vs. consumed vs. merge digests differ; an `artifacts/index.json` entry carrying `recorded_policy_*` has no matching clear `agent.git.merged` row or disagrees with it (`artifact_policy_binding_mismatch`); a required corroborating event is missing inside a full-range unredacted bundle; a revision with a different digest was in force at decision/spend; authorization belongs to another task/head/org; or digest is malformed | `mismatch` | `false` | `exit_code = 1` (`policy_digest_mismatch` / `artifact_policy_binding_mismatch` / `policy_revision_not_in_force` / `policy_authorization_binding_mismatch`) |
| Historical release without `policy_document_sha256` (only free-text `policy_ref` / `legacy_label_only`), or any `v1`–`v4` bundle carrying time-inferred fields | `missing-legacy` | `false` | `legacy_label_only` / `missing_policy_binding` / `inferred_pre_v5_bundle` (`exit_code = 2` under `--require-proven-match`) |

## 4. Exact run-attempt binding design (`verify.trace-artifact-to-run-attempt`)

### 4.1 Recording the run-attempt chain

`dispatch_runs` (`crates/ua-tools/src/families/dispatch/mod.rs`) records
`(run_id, task_id, attempt, fence, org_id)` and appends hash-verified
`agent.dispatch.transition` rows (`dispatch_resume` increments both `attempt`
and `fence` by 1 at `dispatch/tools.rs:1869-1873`).

Bind `(run_id, attempt, fence, binding_origin)` when events happen, verified
inside the SQLite write transaction (never guessed from "latest run"):

1. **At deliverable revision (`deliverable_revise`):**
   - Resolve `(run_id, attempt, fence, binding_origin)` via R5:
     - Prefer caller's run-bound credential (`binding_origin = "run_credential"`).
     - Otherwise, if caller supplies `run_id`, require `dispatch_runs(org_id,
       run_id)` to match `task_id` AND be in a live state (`claimed`,
       `launched`, `running`) at the write (`binding_origin = "live_run"`),
       unless the caller is a verified operator explicitly citing a historical
       run (`binding_origin = "operator_cited"`). Refuse ended/old/foreign
       non-operator citations with `run_attempt_not_live`.
   - Persist `(run_id, attempt, fence, binding_origin)` on
     `deliverable_revisions` (additive schema part) and emit them in
     `agent.deliverable.revised`.
2. **At handoff seal (`session_handoff_seal`) and authorization
   (`policy_authorization_record`):**
   - `session_handoff_seal` freezes the verified revision's `(run_id, attempt,
     fence, binding_origin)` onto `handoff_bindings`.
   - `policy_authorization_record` carries forward `(run_id, attempt, fence)`
     from the unique matching deliverable revision at `(org_id, task_id,
     head_sha)` (`binding_origin = "carried_from_revision"`), or validates an
     explicit `run_id` under R5, storing and emitting the tuple on
     `policy_authorizations` and `agent.github.policy_authorization.recorded` /
     `.consumed`.
3. **At merge (`git_merge_task` and forge `close_merged`):**
   - `git_merge_task` (`agent.git.merged`, hub-observed merge) carries forward
     `(run_id, attempt, fence, binding_origin)` from the bound
     `policy_authorization` / frozen `handoff_binding` (or validates an
     explicit `run_id` under R5 and requires identical agreement with any
     authorization/handoff tuple — refusing disagreement with
     `run_attempt_mismatch`).
   - Forge `close_merged` (`agent.github.pr_merged`) carries forward the
     frozen `handoff_binding` tuple; because the hub did not observe the git
     merge itself, offline verification classifies forge merges as
     `hub-assertion` (`independently_verified: false`).
   - `v5` bundles carry explicit recorded `(run_id, attempt, fence,
     binding_origin)` fields on artifact entries (distinct from `v1`–`v4`
     time-inferred fields) corroborated against hash-verified
     `agent.dispatch.transition`, `agent.deliverable.revised`,
     `agent.github.policy_authorization.*`, and `agent.git.merged` rows.

### 4.2 Offline verification rules for `attempt_trace`

| Condition | Result | `independently_verified` | Reason / Detail |
| --- | --- | --- | --- |
| **`v5` bundle:** hash-verified `agent.git.merged` (hub-observed merge) names `(run_id, attempt, fence, binding_origin)` with `binding_origin IN ('run_credential', 'live_run', 'carried_from_revision')`; an earlier hash-verified bound `agent.deliverable.revised` (strictly preceding the merge and carrying the tuple) for `(org_id, task_id, reviewed_head)` names the identical `(run_id, attempt, fence)`; an earlier hash-verified `agent.dispatch.transition` (strictly preceding that bound revision) in the same org confirms `(run_id, task_id, attempt, fence)` ran for that task without a higher fence already superseding it before that revision; and any `policy_authorization` attempt tuple agrees identically | `proven-match` | `true` | `verified` |
| Tuple agrees across visible events with no contradiction, **but** any of: (a) `binding_origin == "operator_cited"` (R5, including with no bound revision), (b) a direct `live_run` / `run_credential` citation on an unbound or absent deliverable revision (anchored before the merge without the bound-revision prior-higher-fence check, while still refusing conflicting attempt/fence pairs, wrong task, and wrong org), (c) merge is forge-reported (`agent.github.pr_merged`), (d) corroborating row sits outside a windowed bundle or behind a prior redacted stub, or (e) bundle authorship is not verified | `hub-assertion` | `false` | `operator_cited_attempt` / `uncorroborated_revision_attempt` / `forge_merge_assertion` / `outside_bundle_window` / `redacted_corroborating_event` / `bundle_authorship_unverified` |
| Any disagreement: merge cites attempt 1 while a pre-merge deliverable revision cites attempt 2; `run_id` belongs to another task or org; `fence` disagrees with `agent.dispatch.transition` or was superseded before the revision; matching transition appears only after the revision in a full-range bundle; `reviewed_head` disagrees; or a ledger row is tampered | `mismatch` | `false` | `exit_code = 1` (`run_attempt_mismatch` / `attempt_fence_mismatch` / `attempt_task_mismatch` / `attempt_org_mismatch` / `artifact_mismatch`) |
| Historical merge/revision without recorded attempt binding, standalone non-dispatch workflow/node artifact without a parent `dispatch_runs` record (R6), a `v5` bundle containing artifacts with no merge row (`agent.git.merged` / `agent.github.pr_merged`), or any `v1`–`v4` bundle carrying time-inferred fields (R7) | `missing-legacy` | `false` | `missing_attempt_binding` / `unbound_non_dispatch_artifact` / `inferred_pre_v5_bundle` (`exit_code = 2` under `--require-proven-match`; release bundles verified with `--require-proven-match` are expected to carry a hash-verified hub merge row) |

*Note on `run_credential` reachability:* `SessionGrant::narrow` currently refuses `deliverable_revise`, `policy_authorization_record`, and `git_merge_task`, so `binding_origin = "run_credential"` is enforced in the resolver for forward compatibility when dispatch-scoped grants widen, while dispatched workflows today bind via `live_run` -> `carried_from_revision`.

## 5. Offline verifier output contract (`ua-verify`)

On `v5` release/handoff verification, `ua-verify` emits `policy_trace` and
`attempt_trace` by default without changing `v1`–`v3` output (**R8 / Q3**):

```json
{
  "policy_trace": {
    "result": "proven-match | hub-assertion | mismatch | missing-legacy",
    "reason": "verified | org_bundle_policy_withheld | unregistered_drift | policy_digest_mismatch | legacy_label_only | ...",
    "policy_revision": 1,
    "policy_document_sha256": "<64 lowercase hex>",
    "policy_binding_mode": "config_revision | unregistered_drift | unregistered_builtin | legacy_label_only",
    "independently_verified": true
  },
  "attempt_trace": {
    "result": "proven-match | hub-assertion | mismatch | missing-legacy",
    "reason": "verified | operator_cited_attempt | forge_merge_assertion | run_attempt_mismatch | missing_attempt_binding | ...",
    "run_id": "<opaque run_id>",
    "attempt": 2,
    "fence": 2,
    "binding_origin": "run_credential | live_run | carried_from_revision | operator_cited",
    "independently_verified": true
  }
}
```

CLI and exit semantics:
- `result` is always one of the four closed values (`proven-match`,
  `hub-assertion`, `mismatch`, `missing-legacy`); `independently_verified` is
  `true` **if and only if** `result == "proven-match"`.
- Any `mismatch` returns exit code `1` (`Refused`).
- Under `--require-proven-match` (used by strict auditors and CI acceptance
  gates), any `hub-assertion` or `missing-legacy` returns exit code `2`
  (Unverified) — never a silent `0`.
- All `reason` strings belong to a closed static vocabulary (no untrusted input
  echoed).

## 6. Synthetic acceptance test specification (T1–T12)

Every test uses disposable synthetic data and an independently pinned Ed25519
trust key (`ua-verify` reads only exported bundle files and trust material,
zero hub DB access):

| # | Exercise | Bundle class / format | Expected `policy_trace` | Expected `attempt_trace` | Expected exit (`--require-proven-match`) |
| --- | --- | --- | --- | --- | --- |
| T1 | **Happy path (two attempts + later policy edit):** Capture policy rev 1; task has attempt 1 (interrupted/fenced) and attempt 2 (live/credential-bound, produces `head_2`, sealed handoff, authorized under rev 1, merged via `git_merge_task`); commit policy rev 2 *after* merge; export **hub `v5` bundle** and verify offline. | `hub` `v5` | `proven-match` (`rev=1`, `sha256(rev1)`) | `proven-match` (`run_2`, `attempt=2`, `fence=2`) | `0` (`0`) |
| T2 | **Substitute attempt 1 for attempt 2:** Mutate `agent.git.merged` (or attempt binding) to cite `run_1` / `attempt=1` while `deliverable.revised` cites `run_2` / `attempt=2`. | `hub` `v5` | `proven-match` | `mismatch` (`run_attempt_mismatch`) | `1` (`1`) |
| T3 | **Tampered policy document or mid-approval policy edit (R4):** (a) Alter a rule in exported `policy_revisions.json` for rev 1 -> offline `mismatch`; (b) Edit policy to rev 2 *between* approval request and consume -> live hub refuses `binding_changed` (`detail: "policy_changed"`). | `hub` `v5` | `mismatch` (`policy_digest_mismatch`) / hub refusal `policy_changed` | `proven-match` | `1` (`1`) |
| T4 | **Wrong reviewed revision (`head_sha`):** Authorization binds `head_1`, merge cites `head_2` (or tampered `deliverable.revised` identity). | `hub` `v5` | `mismatch` (`policy_authorization_binding_mismatch`) | `mismatch` (`artifact_mismatch`) | `1` (`1`) |
| T5 | **Missing / dropped ledger row:** Drop `agent.config.revision`, `agent.dispatch.transition`, or `agent.github.policy_authorization.consumed` from exported events. | `hub` `v5` | `mismatch` (integrity failure) | `mismatch` (integrity failure) | `1` (`1`) |
| T6 | **Legacy / free-text `policy_ref` only & `v1`–`v4` inferred bundle (R1, R7):** Historical `policy_authorizations` with `policy_ref = "release-policy-1"` and `policy_document_sha256 = NULL`, historical merge without attempt metadata, and a pinned `v4` bundle carrying time-inferred fields. | `hub` `v5` (legacy rows) / `v4` | `missing-legacy` (`legacy_label_only` / `inferred_pre_v5_bundle`) | `missing-legacy` (`missing_attempt_binding` / `inferred_pre_v5_bundle`) | `0` with explicit non-proven status (`2` strict) |
| T7 | **Split — (a) Uncaptured policy drift (R3) with hub-observed merge vs. (b) forge-reported merge (R8):** (a) Hub-observed `git_merge_task` under `unregistered_drift` caps `policy_trace` at `hub-assertion` (`unregistered_drift`) while S2 `attempt_trace` can still prove an authenticated attempt; (b) forge `agent.github.pr_merged` caps both at `hub-assertion` (`forge_merge_assertion`). | `hub` `v5` | (a) `hub-assertion` (`unregistered_drift`); (b) `hub-assertion` (`forge_merge_assertion`) | (a) `proven-match` (in S2); (b) `hub-assertion` (`forge_merge_assertion`) | `0` (`2` strict) |
| T8 | **Two-organization isolation + `org` bundle cap (R2):** Run identical actor labels and task ordinals in org A and org B. (a) Export **hub `v5` bundle** -> org A release verifies `proven-match`; splicing org B's `run_id` or authorization into org A fails `mismatch`. (b) Export **org A `v5` bundle** -> policy document is withheld (`policy_trace = hub-assertion`), `attempt_trace = proven-match`, and zero org B identifiers/records appear anywhere in exported bytes. | `hub` `v5` + `org` `v5` | `hub`: `proven-match` (splice `mismatch`); `org`: `hub-assertion` (`org_bundle_policy_withheld`) | `proven-match` (splice `mismatch`) | `hub`: `0` (splice `1`); `org`: `0` (`2` strict for policy) |
| T9 | **Separate-machine offline verification:** Copy only the exported **hub `v5` bundle** directory and independent public trust file to a clean isolated directory (simulating a separate auditor host with zero hub DB/config) and run standalone `ua-verify --require-proven-match`. | `hub` `v5` | `proven-match` | `proven-match` | `0` (`0`) |
| T10 | **Backward compatibility (`v1`–`v4`):** All existing `spec_vectors`, `evidence_bundle`, and `v4_vectors` tests pass byte-for-byte unchanged. | `v1`–`v4` | Unchanged (`v1`–`v3` output untouched; `v4` frozen) | Unchanged | Existing suite green |
| T11 | **Cite ended / old attempt (R5):** Non-operator caller passes an already-finished or fenced attempt's `run_id` to `deliverable_revise` or `git_merge_task`. | Live hub write | N/A | Hub refuses `run_attempt_not_live` | Refused at write |
| T12 | **Operator-cited attempt (R5):** Verified operator cites a historical `run_id` directly (`binding_origin = "operator_cited"`). | `hub` `v5` | `proven-match` | `hub-assertion` (`operator_cited_attempt`, `independently_verified: false`) | `0` (`2` strict) |

## 7. Phased delivery plan and approval gates

| Slice | Scope | Tier & Gates |
| --- | --- | --- |
| **S0 (this PR)** | Design doc (`docs/artifact-policy-attempt-binding.md`) and synthetic acceptance test specification (T1–T12) incorporating CTO rulings R1–R8. Zero production code, schema, or scorecard changes. | **Green tier** (docs only; CTO review complete). |
| **S1 — Gateway & approval policy binding (with companion `#3416`)** | Record evaluated `(policy_digest, policy_revision, policy_binding_mode, matched_rule)` at gateway (`tool_calls`, `approvals`, `policy_authorizations`, `agent.git.merged`), enforce R4 request-vs-consume policy-change refusal (`binding_changed`, `detail: "policy_changed"`), emit new-digest observation event + `ua doctor` drift reporting, add `v5` bundle format & `ua-verify` `policy_trace` (keeping `v1`–`v4` frozen with `missing-legacy` for pre-`v5` inferred bundles), and flip `verify.trace-artifact-to-policy` to `pass` in `factory_scenario.txt` gating on the **policy column** of T1, T3, T5, T6, T7, T8, T9, and T10 passing in CI at the exact head (`attempt_trace` arrives in S2). | **Red tier** (authority + approvals + ledger + evidence): CTO read, maintainer read, and owner exact-head go. |
| **S2 — Run-attempt binding** | Enforce R5 provenance checks (`run_credential` / `live_run` / `carried_from_revision` / `operator_cited`; refuse stale citations with `run_attempt_not_live`), persist `(run_id, attempt, fence, binding_origin)` on `deliverable_revisions`, `handoff_bindings`, `policy_authorizations`, and merges, add `v5` `attempt_trace` in `ua-verify` (with `--require-proven-match`), document R6 non-dispatch unbound behavior and R7 `v1`–`v4` time-inference in `spec/evidence/SPEC.md` (alongside the two non-blocking §14.4 multi-pin doc notes from `#3411`), and flip `verify.trace-artifact-to-run-attempt` to `pass` in `factory_scenario.txt` only when T1, T2, T4, T5, T6, T8, T9, T11, T12 pass in CI at the exact head. | **Red tier** (ledger + evidence): CTO read, maintainer read, and owner exact-head go. |

## 8. Settled CTO rulings summary

All three design questions raised in the initial S0 draft are settled by the
CTO review on `#3397`:

1. **Drift on `policy_authorization_record` (Q1 -> R3):** Do not fail closed by
   default; always record the evaluated `policy_digest` and label
   `config_revision` / `unregistered_drift` / `unregistered_builtin`, capping
   unregistered drift at `hub-assertion`. `require_captured_policy = true` is
   opt-in only.
2. **Multi-org policy revision scope (Q2 -> R2 + R8):** Hub-global
   `config_revisions` is sufficient for `#3397`; `org` bundles continue to
   withhold `PolicyRevisionRecord.document` and cap `policy_trace` at
   `hub-assertion`, while `hub` bundles support `proven-match`.
3. **Standalone `ua-verify` output & CLI flags (Q3 -> R8):** Emit
   `policy_trace` and `attempt_trace` by default on `v5` release/handoff
   verification without altering `v1`–`v3` output, and add
   `--require-proven-match` (exit `2` for `hub-assertion`/`missing-legacy`,
   exit `1` for `mismatch`).
