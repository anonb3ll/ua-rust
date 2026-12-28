# Tracing a released artifact to the policy in force and the exact run attempt

Design and synthetic acceptance test specification for hub task `#3397`
(closing the final two `not-built` verification rows in
[factory_scenario.txt](../crates/ua-server/tests/fixtures/factory_scenario.txt):67–69,
explained in [software-factory-status.md](software-factory-status.md):197–202).

**Status:** Slice 0 design specification (no schema, ledger, approval, or
verifier code changes in this document). Implementation slices that change
authority, approvals, ledger events, or verifier semantics are **red tier**
and require CTO review and explicit owner approval on the exact revision before
landing.

## 1. Problem statement and existing gaps

The software factory verification scorecard currently passes 16 of 18 checks in
Step 5 (`Verify independently`) and leaves exactly two checks `not-built`:

| Check (`factory_scenario.txt`) | Current gap in `ua-rust` (`b33c9cb9`) |
| --- | --- |
| `verify.trace-artifact-to-policy` | `policy_authorizations` (`crates/ua-tools/src/families/github/authz.rs`) stores only a caller-supplied free-text label `policy_ref` (for example `"release-policy-1"`). Neither `policy_authorization_record`, `policy_authorization.consumed`, nor `git_merge_task` resolves `policy_ref` against an immutable `config_revisions` row or records the evaluated `policy_revision` and `policy_document_sha256` (and live-file drift state). Even for one-time `approvals`, `export.rs` currently attaches `policy_digest` only by matching `PolicyTimeline` by timestamp/index at export time rather than binding the immutable digest evaluated at decision and spend time. |
| `verify.trace-artifact-to-run-attempt` | `git_merge_task` (`crates/ua-tools/src/families/workspace/git.rs`) takes no run/attempt reference, and neither `agent.git.merged`, `agent.github.pr_merged`, `deliverable_revisions`, nor `policy_authorizations` records the exact `(run_id, attempt, fence)` of the `dispatch_runs` (or `workflow_runs`) attempt that produced the reviewed head and merge. When a task has two attempts (for example attempt 1 interrupted/retried and attempt 2 producing the released head), an offline auditor cannot distinguish which attempt produced the artifact. |

Both gaps violate the core evidence invariant: **an auditor with only an
exported bundle, detached receipt (if granted), and independently pinned trust
material must never infer a policy or run-attempt link from task ID, timestamp,
or free-text labels.**

## 2. Design constraints and non-negotiable invariants

1. **Full authenticated chain.** Bind the immutable policy digest actually
   evaluated + reviewed revision (`revision_id`, `head_sha`) + authorization /
   approval decision (`approval_id` or `policy_authorization_id`) + exact run
   attempt (`run_id`, `attempt`, `fence` where applicable) + merge
   (`merge_commit`, `merge_evidence`) + released artifact (`deliverable_id`,
   `revision`, content/commit identity).
2. **Preserved across retries and later policy edits.**
   - Two attempts on one task (for example `attempt=1` interrupted/fenced and
     `attempt=2` producing the reviewed commit) must remain distinguishable in
     exported records and offline verification; substituting attempt 1 for
     attempt 2 fails verification.
   - Editing or rolling back the policy file (`config_revision_manage commit`
     or `rollback`) *after* the decision or merge must never alter or break
     verification of the earlier release's bound policy digest.
3. **Four-state offline verifier result (never a silent pass).** Every policy
   binding check and every run-attempt binding check in `ua-verify` resolves to
   **exactly one** of four explicit outcomes:
   - `proven-match`: independently corroborated from hash-verified ledger rows,
     signed checkpoint/envelope, and immutable policy document digest (all
     fields agree across policy revision, authorization/approval, attempt,
     merge, and artifact).
   - `hub-assertion`: authenticated by a hub-signed statement or hub-recorded
     metadata where an underlying fact cannot be independently recomputed from
     clear exported rows (for example forge-reported merge, redacted private
     event, or runtime policy snapshot without an external witness). Must never
     be labeled `independently_verified: true`.
   - `mismatch`: two or more authenticated records disagree, a digest does not
     recompute, a referenced policy/attempt/head/org does not match, or
     tampering occurred. **Always exits non-zero (`exit_code = 1`, `Refused`).**
   - `missing-legacy`: required binding fields are absent because the records
     predate this schema (historical rows, free-text `policy_ref` without a
     bound policy revision/digest, or pre-binding merges without attempt
     metadata). **Never exits `0` as a silent pass** — reported explicitly as
     unverified (`exit_code = 2` when strict verification is requested, or
     explicit `Unverified` status in the verdict's `not_checked` / link status
     fields).
4. **Backward compatibility and tenant isolation.**
   - Shipped `v1`, `v2`, and `v3` evidence bundle semantics are immutable. All
     new bundle-level fields or optional statements are additive to `v4`
     (opt-in via `--format v4`, with strict 64-lowercase-hex digests and
     optional multi-pin Merkle checkpoints per `spec/evidence/SPEC.md` §14).
     Detached receipt extensions use a new versioned format identifier rather
     than mutating `ua.handoff.v1` or `ua.handoff.v2`.
   - Organization visibility fences stay unchanged: org A's export and offline
     verification never contain org B's policy revisions (when org-scoped),
     approvals, run IDs, attempt metadata, or actor labels. Free-text policy
     labels and unverified historical rows stay explicitly unverified.

## 3. Immutable policy binding design (`verify.trace-artifact-to-policy`)

### 3.1 What "policy in force" means

`crates/ua-tools/src/config_revisions.rs` already maintains an append-only
`config_revisions` table (SQLite triggers refuse `UPDATE` and `DELETE`) with:

- `kind = 'policy'` (canonical JSON `document`, `document_sha256`, `raw_sha256`)
- `kind = 'approval_rule'` (effective `require_approval` rules + `approval_tools`)
- `kind = 'profile'` (`{code_defaults, overlay}`)
- An `agent.config.revision` ledger event written in the same transaction as
  every `capture`, `commit`, or `rollback`.

Today, two gaps break offline traceability from a release to the policy in
force:

1. **Free-text `policy_ref` is ungrounded.** `policy_authorization_record`
   accepts any syntactically valid slug (`policy_ref`), never looks up the live
   `config_revisions` policy row, and never checks whether the on-disk policy
   file drifted from the latest committed revision.
2. **Decision-time vs. spend-time policy state is not persisted on the row or
   event.** `export.rs` infers `policy_revision` / `policy_digest` for
   `ApprovalReceipt` from `PolicyTimeline` at export time, and
   `policy_authorizations` has no `policy_revision` or `policy_document_sha256`
   columns at all.

### 3.2 Recording the evaluated policy digest

When recording a human authorization (`policy_authorization_record`) or
resolving/spending a merge gate (`approval_resolve` / `git_merge_task`):

1. **Resolve the live evaluated policy snapshot inside the hub.** Compute the
   canonical SHA-256 of the exact policy document evaluated for the call
   (`evaluated_policy_sha256`), and look up the latest `config_revisions` row
   where `kind = 'policy'`:
   - **Clean revision match:** `evaluated_policy_sha256 == latest.document_sha256`
     (no uncaptured file drift). Record:
     - `policy_revision = Some(latest.revision)`
     - `policy_document_sha256 = latest.document_sha256` (64 lowercase hex)
     - `policy_binding_mode = "config_revision"`
   - **Uncaptured live-file drift or no `config_revisions` row:** Refuse
     `policy_authorization_record` when `require_captured_policy` is enabled
     (or explicitly record `policy_revision = None`,
     `policy_document_sha256 = evaluated_policy_sha256`,
     `policy_binding_mode = "unregistered_drift"` — never silently claim a
     `config_revision` match when the live file drifted!). In the software
     factory acceptance path, the hub captures revision 1 before authorizing
     so `policy_binding_mode = "config_revision"` holds.
2. **Bind `policy_document_sha256` into the canonical authorization payload.**
   - Add nullable additive columns to `policy_authorizations` (new additive
     schema part, e.g. `policy_authorizations.v2.policy_binding`):
     - `policy_revision INTEGER`
     - `policy_document_sha256 TEXT CHECK (policy_document_sha256 IS NULL OR (length(policy_document_sha256) = 64 AND policy_document_sha256 NOT GLOB '*[^0-9a-f]*'))`
     - `policy_binding_mode TEXT CHECK (policy_binding_mode IS NULL OR policy_binding_mode IN ('config_revision', 'unregistered_drift', 'legacy_label_only'))`
   - Include `policy_revision`, `policy_document_sha256`, and
     `policy_binding_mode` in:
     - `agent.github.policy_authorization.recorded`
     - `agent.github.policy_authorization.consumed` (also recording
       `spend_policy_revision` and `spend_policy_document_sha256` evaluated at
       merge time so a post-authorization policy edit is visible — never
       silently overwritten!)
     - `agent.git.merged` (referencing the exact `policy_authorization_id` or
       `approval_id`, `policy_revision`, and `policy_document_sha256`)
   - Keep `policy_ref` as a human-readable label only. Free-text `policy_ref`
     without a matching `policy_document_sha256` and `config_revisions` record
     always classifies as `missing-legacy`, never `proven-match`.
3. **One-time approval path parity.** For `git_merge_task` authorized via a
   one-time `approvals` row (instead of `policy_authorization_id`), persist the
   evaluated `policy_revision` and `policy_document_sha256` in the
   `agent.approval.resolved` event and in `agent.git.merged` so both merge
   authorization paths produce identical offline proof strength.
4. **Post-release policy edits.** Because `config_revisions` is append-only
   and every revision's full canonical `document` and `document_sha256` are
   exported in the bundle's `policy_revisions.json` (and committed by
   `agent.config.revision` ledger events), editing or rolling back the policy
   to revision 2 after a merge authorized under revision 1 leaves revision 1's
   document, digest, and ledger chain completely intact.

### 3.3 Offline verification rules for policy binding

Given an exported organization bundle (`v4` opt-in; `v1`–`v3` untouched) and a
target release `(org_id, task_id, revision_id, reviewed_head, merge_commit)`:

| Condition | Result | Reason / Detail |
| --- | --- | --- |
| `agent.git.merged` (or `agent.github.pr_merged`) names `policy_authorization_id` (or `approval_id`) AND `policy_revision` + `policy_document_sha256`; the hash-verified `recorded` and `consumed` (or `resolved`) ledger events carry the exact same `policy_revision` and `policy_document_sha256`; `policy_revisions.json` contains `(kind="policy", revision=policy_revision)` whose independently recomputed canonical `sha256(document)` equals `policy_document_sha256`; and `PolicyTimeline` confirms `policy_revision` was in force at the decision's ledger index with an unbroken `agent.config.revision` chain | `proven-match` | Independently verified against exported immutable policy document and signed ledger chain. |
| All fields match, but `policy_binding_mode == "unregistered_drift"` (no `config_revisions` document in bundle) OR `agent.config.revision` chain is broken/unanchored, OR merge is forge-reported (`agent.github.pr_merged`) | `hub-assertion` | Hub recorded a policy digest/claim that cannot be independently tied to an exported `config_revisions` document or locally observed merge. `independently_verified: false`. |
| Any disagreement: `policy_document_sha256` does not equal recomputed `sha256(document)`; recorded vs. consumed vs. merge `policy_document_sha256` disagree; `policy_revision` was not yet in force at the decision index (or was already superseded before the decision); `policy_authorization_id` belongs to another task/head/org; or `policy_document_sha256` is malformed | `mismatch` | `exit_code = 1`, `Refused`. Names the exact disagreeing field/code (`policy_digest_mismatch`, `policy_revision_not_in_force`, `policy_authorization_binding_mismatch`). |
| Historical release predating policy binding (`policy_document_sha256` absent / `legacy_label_only` — only free-text `policy_ref` exists) or bundle is `v1`–`v3` without policy binding metadata | `missing-legacy` | Explicitly unverified (`exit_code = 2` in strict mode). Free-text `policy_ref` alone never passes. |

## 4. Exact run-attempt binding design (`verify.trace-artifact-to-run-attempt`)

### 4.1 What "exact run attempt" means

`dispatch_runs` (`crates/ua-tools/src/families/dispatch/mod.rs`) already assigns
every dispatched execution an immutable identity:

- `run_id` (UUID/opaque unique run identifier, scoped to `org_id`)
- `task_id` (the owning task)
- `attempt` (monotonically increasing positive integer per task, `1, 2, ...`)
- `fence` (monotonic fencing token incremented across leases/retries)
- `agent_label` / `principal_id`
- Hash-verified `agent.dispatch.transition` ledger rows recording every state
  change (`claimed` -> `launched` -> `running` -> `finished` / `failed` /
  `cancelled` / `expired`) with `(run_id, task_id, attempt, fence)`.

Today, a deliverable revision (`deliverable_revise`), handoff seal
(`session_handoff_seal`), and merge (`git_merge_task` / `agent.git.merged`) do
not bind `(run_id, attempt, fence)`, so two attempts on the same task (for
example attempt 1 interrupted and fenced, attempt 2 finishing and producing the
reviewed head) cannot be distinguished from the release evidence.

### 4.2 Recording the run-attempt chain when events happen

Bind the run attempt at three governed points — always verifying ownership,
organization, and task match inside the SQLite write transaction (never
guessing from the latest run on a task):

1. **At deliverable revision (`deliverable_revise`):**
   - Accept optional `run_id: Option<String>` (required in factory acceptance
     flow; optional for legacy manual callers).
   - When `run_id` is supplied, verify inside the write transaction:
     - `dispatch_runs` contains `(org_id, run_id)` with `task_id == deliverable.task_id`.
     - Load `(attempt, fence, agent_label)` from that exact `dispatch_runs` row.
     - Persist `(run_id, attempt, fence)` on `deliverable_revisions` (additive
       columns via new schema part `deliverables.vN.run_attempt`) and emit them
       in the `agent.deliverable.revised` ledger event.
     - Refuse with `run_attempt_mismatch` if `run_id` belongs to another org,
       another task, or does not exist.
2. **At handoff seal (`session_handoff_seal`) and policy authorization (`policy_authorization_record`):**
   - `session_handoff_seal` already validates `revision_id`. Freeze the
     revision's `(run_id, attempt, fence)` onto the `handoff_bindings` row (so
     a later attempt or revision cannot rewrite an earlier seal).
   - `policy_authorization_record` accepts optional `run_id: Option<String>`:
     when supplied (or derived from the unique matching deliverable revision at
     `(org_id, task_id, head_sha)`), verify `dispatch_runs(org_id, run_id)`
     matches `task_id`, store `(run_id, attempt, fence)` on
     `policy_authorizations`, and include them in
     `agent.github.policy_authorization.recorded` and `.consumed`.
3. **At merge (`git_merge_task` and forge `close_merged`):**
   - `git_merge_task` accepts optional `run_id: Option<String>`.
   - Inside the merge pre-check / `agent.git.merged` write transaction:
     - If `run_id` is supplied, verify `(org_id, run_id)` exists in
       `dispatch_runs` with `task_id == a.task_id`, and cross-check that if a
       `policy_authorization_id` or releasable `handoff_binding` carries a
       `run_id`, they agree **identically** on `(run_id, attempt, fence)`
       (refusing on mismatch with `run_attempt_mismatch`!).
     - If `run_id` is omitted on `git_merge_task` but the bound
       `policy_authorization` or frozen `handoff_binding` uniquely names
       `(run_id, attempt, fence)` for that `(org_id, task_id, head_sha)`,
       carry that exact verified tuple into `agent.git.merged` (never falling
       back to "latest run on task").
     - Emit `run_id`, `attempt`, `fence`, `policy_authorization_id` (or
       `approval_id`), `policy_revision`, and `policy_document_sha256` in
       `agent.git.merged` (and `agent.github.pr_merged` for forge merges when
       frozen via the bound `handoff_binding`).
   - Add an additive `run_attempts` section (or bind via clear
     `agent.dispatch.transition` rows) in `v4` bundles so `ua-verify` can
     verify that `(run_id, attempt, fence)` existed in the same organization
     for `task_id`, was not fenced out before producing the revision, and
     matches `agent.deliverable.revised`, `agent.github.policy_authorization.*`,
     and `agent.git.merged`.

### 4.3 Offline verification rules for run-attempt binding

| Condition | Result | Reason / Detail |
| --- | --- | --- |
| Hash-verified `agent.git.merged` names `(run_id, attempt, fence)`; hash-verified `agent.deliverable.revised` for `(revision_id, reviewed_head)` names the exact same `(run_id, attempt, fence)` and `task_id`; hash-verified `agent.dispatch.transition` rows in the same org confirm `(run_id, task_id, attempt, fence)` was launched/active for that task (and not a different attempt/fence); and if a `policy_authorization` names a run attempt, it matches identically | `proven-match` | Independently verified across signed ledger events and artifact index. Two attempts on the same task resolve uniquely to the winning attempt. |
| Merge is forge-reported (`agent.github.pr_merged`) carrying hub-frozen `(run_id, attempt, fence)` matching `agent.deliverable.revised` and `agent.dispatch.transition`, OR private attempt metadata is attested only via a hub-signed detached receipt | `hub-assertion` | Authenticated hub claim (`independently_verified: false`), clearly separated from local git-observed `proven-match`. |
| Any disagreement: merge names attempt 1 while deliverable revision names attempt 2; `run_id` belongs to a different task or organization; `fence` disagrees with `agent.dispatch.transition`; `reviewed_head` disagrees between revision, authorization, and merge; or a ledger row / digest is tampered | `mismatch` | `exit_code = 1`, `Refused`. Names the exact mismatch (`run_attempt_mismatch`, `attempt_fence_mismatch`, `attempt_task_mismatch`). |
| Historical merge or revision without `(run_id, attempt, fence)` metadata, or bundle is `v1`–`v3` lacking attempt records | `missing-legacy` | Explicitly unverified (`exit_code = 2` in strict mode). Never falls back to matching by `task_id` or timestamp alone. |

## 5. Offline verifier output contract (`ua-verify`)

Extend `ua-verify` with a dedicated, non-breaking provenance check structure
(returned by `ua-verify` in JSON output and consumed by `factory_scenario.rs`
and external auditors on a separate machine with independent trust material):

```json
{
  "policy_trace": {
    "result": "proven-match | hub-assertion | mismatch | missing-legacy",
    "reason": "verified | unregistered_drift | policy_digest_mismatch | policy_revision_not_in_force | legacy_label_only | ...",
    "policy_revision": 1,
    "policy_document_sha256": "<64 lowercase hex>",
    "independently_verified": true
  },
  "attempt_trace": {
    "result": "proven-match | hub-assertion | mismatch | missing-legacy",
    "reason": "verified | forge_merge_assertion | run_attempt_mismatch | missing_attempt_binding | ...",
    "run_id": "<opaque run_id>",
    "attempt": 2,
    "fence": 2,
    "independently_verified": true
  }
}
```

Rules:
- `result` is **always** one of the four closed enum values:
  `proven-match`, `hub-assertion`, `mismatch`, `missing-legacy`.
- `independently_verified` is `true` **if and only if** `result == "proven-match"`.
- A `mismatch` in either `policy_trace` or `attempt_trace` forces overall
  refusal (`exit_code = 1`).
- A `missing-legacy` in strict mode forces non-zero unverified exit
  (`exit_code = 2`) and appears in `not_checked` — never a silent `exit_code = 0`.
- All strings in `reason` come from a closed static vocabulary (never echoed
  from untrusted input), matching `crates/ua-verify/src/handoff.rs`.

## 6. Synthetic acceptance test specification

Every test below runs on disposable synthetic data with an independently pinned
Ed25519 trust key (offline `ua-verify` reads only exported bundle files and
trust material, zero hub DB access):

| # | Exercise | Expected `policy_trace` | Expected `attempt_trace` | Expected verifier exit |
| --- | --- | --- | --- | --- |
| T1 | **Happy path (two attempts + later policy edit):** Capture policy rev 1; task has attempt 1 (interrupted/fenced) and attempt 2 (produces `head_2`, sealed handoff, authorized under policy rev 1, merged via `git_merge_task`); then commit policy rev 2 *after* the merge; export org `v4` bundle and verify offline. | `proven-match` (`policy_revision = 1`, `policy_document_sha256 = sha256(rev1)`) | `proven-match` (`run_id = run_2`, `attempt = 2`, `fence = 2`) | `0` (both scorecard rows `pass`) |
| T2 | **Substitute attempt 1 for attempt 2:** Mutate `agent.git.merged` (or attempt binding) to cite `run_1` / `attempt = 1` while `deliverable.revised` cites `run_2` / `attempt = 2` (or attempt 1's fenced record). | `proven-match` | `mismatch` (`run_attempt_mismatch`) | `1` (Refused) |
| T3 | **Wrong policy digest / edited policy document:** Alter one rule in `policy_revisions.json` for rev 1 without matching `policy_document_sha256`, or cite rev 2 on a merge authorized under rev 1. | `mismatch` (`policy_digest_mismatch` / `policy_revision_not_in_force`) | `proven-match` | `1` (Refused) |
| T4 | **Wrong reviewed revision (`head_sha`):** Authorization binds `head_1`, merge cites `head_2` (or tampered `deliverable.revised` identity). | `mismatch` (`policy_authorization_binding_mismatch`) | `mismatch` (`artifact_mismatch`) | `1` (Refused) |
| T5 | **Missing / dropped ledger row (tampered bundle):** Drop `agent.config.revision` or `agent.dispatch.transition` or `agent.github.policy_authorization.consumed` from exported events. | `mismatch` (chain/manifest integrity failure) | `mismatch` (chain/manifest integrity failure) | `1` (Refused) |
| T6 | **Legacy / free-text `policy_ref` only:** Historical `policy_authorizations` row with `policy_ref = "release-policy-1"` and `policy_document_sha256 = NULL`, and historical `agent.git.merged` without `run_id`/`attempt`. | `missing-legacy` (`legacy_label_only`) | `missing-legacy` (`missing_attempt_binding`) | `2` (Unverified; never `0`) |
| T7 | **Uncaptured live policy file drift / forge-reported merge:** Merge under unregistered policy drift (`policy_binding_mode = "unregistered_drift"`) or forge-reported `agent.github.pr_merged`. | `hub-assertion` (`independently_verified: false`) | `hub-assertion` (`independently_verified: false`) | `0` with explicit `hub-assertion` (or `2` if `--require-proven-match`) |
| T8 | **Second organization isolation:** Run identical actor labels and task ordinals in org A and org B. Org A's bundle must contain zero org B policy revisions, run IDs, attempt numbers, or authorizations; splicing org B's `run_id` or authorization into org A fails with `mismatch`. | Org A `proven-match`; cross-org splice -> `mismatch` | Org A `proven-match`; cross-org splice -> `mismatch` | Org A `0`; splice `1` |
| T9 | **Separate-machine offline verification:** Copy only the exported bundle directory and independent public trust file to a clean temp directory (simulating an independent verifier host with no hub DB/config) and run the standalone `ua-verify` binary. | `proven-match` | `proven-match` | `0` |
| T10 | **Backward compatibility (`v1`–`v3`):** Existing 80 `spec_vectors`, 157 `evidence_bundle`, and `v4_vectors` tests pass identically with zero behavioral change to `v1`–`v3`. | `missing-legacy` on `v1`–`v3` if policy/attempt trace requested | `missing-legacy` on `v1`–`v3` if policy/attempt trace requested | Existing `v1`–`v3` checks unchanged |

## 7. Phased delivery plan and approval gates

| Slice | Scope | Tier & Gates |
| --- | --- | --- |
| **S0 (this PR)** | Design doc (`docs/artifact-policy-attempt-binding.md`) and synthetic acceptance test specification. Zero production code, schema, or scorecard changes. | **Green tier** (docs only; CTO review before S1). |
| **S1 — Policy binding** | Additive `policy_authorizations` columns (`policy_revision`, `policy_document_sha256`, `policy_binding_mode`), evaluate & bind immutable policy digest on `policy_authorization_record`, `.consumed`, `approval_resolve` (merge path), and `agent.git.merged`; export + `ua-verify` `policy_trace` four-state check; flip `verify.trace-artifact-to-policy` to `pass` in `factory_scenario.txt` only once T1, T3, T5, T6, T7, T8, T9 pass. | **Red tier** (approvals + ledger + evidence): requires CTO read, steward read, and owner exact-head go. |
| **S2 — Run-attempt binding** | Additive `(run_id, attempt, fence)` binding on `deliverable_revisions`, `handoff_bindings`, `policy_authorizations`, and `agent.git.merged` / `agent.github.pr_merged`; `ua-verify` `attempt_trace` four-state check; flip `verify.trace-artifact-to-run-attempt` to `pass` in `factory_scenario.txt` only once T1, T2, T4, T5, T6, T8, T9 pass. Fold `#3318` non-blocking `spec/evidence/SPEC.md` §14.4 refusal-order and pin-cost doc notes here. | **Red tier** (ledger + evidence): requires CTO read, steward read, and owner exact-head go. |

## 8. Open design questions for CTO review (`Desktop_Hermes`)

1. **Drift behavior on `policy_authorization_record`:** When the live policy
   file has uncaptured edits (differs from the latest `config_revisions`
   `policy` row), should `policy_authorization_record` **fail closed**
   (`policy_drift_uncaptured`, requiring `config_revision_manage capture` first)
   or record `policy_binding_mode = "unregistered_drift"` (which offline
   verifies only as `hub-assertion`)? **Recommendation:** fail closed on
   `policy_authorization_record` when `policy_file` is configured and drifted,
   and reserve `unregistered_drift` only for hubs running without a
   `policy_file` / without captured revisions.
2. **Policy revision scope in multi-org bundles:** `config_revisions` is
   currently hub-global (no `org_id` column). In `org` bundles, `export.rs`
   already exports `policy_revisions.json` filtered by the revision timeline.
   Confirm whether org-scoped policy revisions stay a separate future task or
   if the current hub-global `config_revisions` export satisfies org isolation
   for `#3397` (since policy files contain rules, not tenant secrets/data, and
   `export_schema` already scans `policy_revisions.json` with `PrivacyFilter`).
3. **Standalone `ua-verify` CLI flag vs. default output:** Should
   `policy_trace` and `attempt_trace` be emitted automatically on `ua-verify`
   when verifying a `v4` org bundle with a release target (or `ua-verify
   handoff`), with an opt-in `--require-proven-match` flag that turns
   `hub-assertion` / `missing-legacy` into exit code `2`? **Recommendation:**
   emit both trace objects on `v4` release/handoff verification by default
   (so `missing-legacy` and `hub-assertion` are always visible and never silent
   passes), and add `--require-proven-match` for strict auditors and CI gates.
