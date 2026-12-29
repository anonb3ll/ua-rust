# Run the software factory acceptance drill

Use this procedure to collect evidence for the
[acceptance scenario](software-factory.md#first-end-to-end-acceptance-scenario).
The fixture tests are runnable today. Full acceptance still depends on team
and task access controls and proof of the policy and exact run attempt
for the reviewed release.
Record an unmet prerequisite as blocked. Never substitute a production hub,
a customer repository or a real release target.

## 1. Check the disposable fixtures

Use a clean checkout, Git, Python 3, Rust and a local filesystem supporting
hard links. Obtain the expected full hub commit from the reviewed build
record. From the repository root, save output outside the checkout.

```sh
report=$(mktemp -d)
python3 scripts/factory-preflight.py "$hub_sha" >"$report/fixtures.json" \
  2>"$report/tests.log"
```

Check the exit status. On failure, inspect the log and stop. The runner
checks the checkout before and after each Cargo target. It requires passing
results for specific test names because a filter matching zero tests can
exit successfully. Run `python3 scripts/factory-preflight-selftest.py` to
exercise the runner itself without building Rust.

- `factory_effect_sink` exercises a lost reply, concurrent retries, a changed
  key, a conflicting revision and incomplete evidence.
- `factory_scenario` checks the expected scorecard and its second-organization
  counterpart. `interrupted_worker_replays_one_effect` stops a child after
  commit, simulates lease expiry and rejects a stale report. The original
  receipt belongs to attempt 1. Attempt 2 reports completion on fence 2.
- `principals::factory_principals_and_visibility` checks three synthetic
  HTTP clients. Two share an organization and a task. Only the author can
  read its private note. The control organization has its own positive
  results. A checkout missing this fixture cannot pass preflight.
- The standalone verifier's `cli` tests distinguish an inconclusive legacy
  bundle from a damaged file and a usage error. Its `policy_trace_v5` tests
  check a signed hub bundle, policy edits, missing events, a cross-organization
  splice and the limits of organization exports and unverified authorship.
- The same verifier's `attempt_trace_v5` tests require both traces to match
  on one signed release with attempt 2 and fence 2. They check substituted
  attempts, stale fences, wrong commits, missing transitions and cross-org
  splices. They also distinguish uncorroborated claims from contradictions.
  A missing, ignored or duplicate required result stops the runner.

Read `scorecard_outstanding` even on exit 0. The tests compare observed
behavior with a [checked-in baseline](software-factory-status.md).
`two_harness_acceptance` remains `not_evaluated`. The JSON summarizes
local test results and carries no independent attestation.

## 2. Prepare a separate, supervised run

Record the hub build and enabled features, both installed harness names
and versions, verifier version, policy revision, disposable repository and
target, and the identities authorized to review, approve and audit. Use two
distinct authenticated agent IDs in organization A and a third in B.
Verify those IDs on the requests. Different labels or two transports alone
cannot establish separate harnesses. Record no tokens or private keys.

Give the team in A a review-required task, a shared decision and its
correction. Include an unrelated reader in A for restricted records and a
reader in B. Capture each reader's view before creating restricted data.
A task lane controls routing. It cannot substitute for a personal task.
If the required scopes are unavailable, leave their rows blocked.

## 3. Exercise a handoff, interruption and release

1. Record team acceptance. Harness A implements the change, records the
   deliverable revision and [seals a typed handoff](artifact-handoff.md#how-the-hub-does-it).
   Save the task, run, attempt, fence, reviewed commit and binding ID.
2. Interrupt only the disposable worker after a durable claim. Preserve its
   receipt history. Let its lease expire through normal operation. Resume
   with `dispatch_resume` and verify the same task and run, attempt 2,
   fence 2 and refusal of a late fence-1 report. Capture the final revision
   under the resumed attempt and seal it again. Never edit the database to
   simulate expiry in this run.
3. Harness B recovers a context pack citing the correction and superseded
   decision. The recipient independently reviews the exact final commit and
   records the review check citing the current `handoff_binding`. Stop on
   `handoff_warning` during the merge dry run. Repeat sealing and review
   after a session rotation or revision change.
4. Follow the [CI capture procedure](../sdk/typescript/README.md#capture-a-ci-run-for-the-factory-drill)
   with the disposable task and reviewed commit. Preserve the output and
   exit status of `factory-ci-evidence.mjs`. Independently confirm repository,
   workflow, run ID, run attempt, required jobs and conclusion at the forge.
   After a rerun, verify the check again. A failed or missing observation
   blocks release.
5. Exercise a denied action, expired approval and changed target or revision
   on disposable inputs. Require recorded refusals and zero target calls.
   Obtain a verified human decision covering the exact reviewed action
   before any release effect. If authority or inputs change, stop and obtain
   a fresh decision.
6. Use a fresh [counting target](software-factory-status.md#count-calls-and-effects-on-a-disposable-target).
   Keep the intent key and approved commit fixed across delivery retries.
   Save the report after all callers stop. Require one effect and explain
   every call against authenticated events. Reconcile an uncertain outcome
   before retrying. A new key can commit a second effect. The target accepts
   caller-supplied labels, so it cannot prove which attempt made the call.

Repeat the visibility probes after adding restricted data. Compare direct
reads with missing IDs, search results and explanations, handoffs, streams
and exports. Keep an accessible control for each reader. Reject any exposure
of hidden content or existence, including through counts or links.

## 4. Verify offline and record the verdict

An authorized operator creates a checkpoint with `ua evidence checkpoint`,
signs it offline with `ua evidence sign --checkpoint-file` and attaches the
signature with `ua evidence attach`. Export a **hub** bundle explicitly in
v5 format. The default v3 export lacks recorded policy bindings.

```sh
ua evidence export --checkpoint "$checkpoint_id" --format v5 --out "$bundle_dir"
```

Sign the export offline with `ua evidence sign --bundle`. Keep signing keys
offline. An organization export or a detached receipt grant cannot authorize
a hub export. Use only synthetic data in both organizations.

An independent reader works in a clean directory or on another machine
with the signed bundle and separately pinned public trust material. Record
the verifier build, confirm the strict flag appears in its help and save
stdout, stderr and exit status separately.

```sh
ua-verify --version
ua-verify --help
ua-verify "$bundle_dir" --trust-file "$independent_trust" --require-proven-match --json
```

Compare the checkpoint, reviewed commit and artifact with the independent
release record. Inspect authorship, warnings and unchecked claims. For the
[policy trace](artifact-policy-attempt-binding.md), require exit 0,
`policy_trace.result` of `proven-match`, `independently_verified` true and
the expected policy revision and document SHA-256. A successful check of a
different release cannot satisfy this row.

- Exit 1 means refusal. Check the specific reason for each negative control.
- Exit 2 is inconclusive. A v1–v4 bundle yields `missing-legacy` under strict
  verification. An organization bundle withholds the policy document and
  can provide at most a `hub-assertion`. Neither proves the policy.
- A usage error or unreadable trust file can also exit 2. Without a JSON
  verdict, stop and correct the setup. Never count this as tamper detection.
  Verify detached receipts separately, without the strict flag.

Score the run attempt separately using the same strict verdict for the
same release. Require `attempt_trace.result` of `proven-match` and
`attempt_trace.independently_verified` true. Compare its `run_id`,
`attempt` and `fence` with the resumed run recorded in the drill.
An organization bundle can prove an attempt while withholding policy.
A policy match alone, an unbound revision or a detached hub attestation
cannot prove the attempt. Leave any unproven row blocked.

Keep the genuine bundle intact. Test one change per copy, including an
altered artifact or head, substituted attempt, edited policy, missing row,
removed CI evidence and a cross-organization splice. Require the expected
reason for each refusal. A broken file hash alone tests integrity and
cannot establish semantic checking. Use the design's independently signed
test vectors for those checks when available.

For each row record pass, fail or blocked, the exact observation and its
source, what was independently verified, and the remaining gap.

| Row | Required observation |
| --- | --- |
| `delegate.team-accepts-task` | Team acceptance and separate authenticated participants |
| `review.at-most-one-external-effect` | One counted effect, complete call history and authenticated attempt evidence |
| `isolation.same-org-restricted-memory` | No restricted note discovery across all tested surfaces |
| `isolation.same-org-hidden-task` | No hidden task discovery across the same surfaces |
| `verify.trace-artifact-to-policy` | Independent match to the policy in force |
| `verify.trace-artifact-to-run-attempt` | Independent match to the exact resumed attempt |

Attach the redacted records, negative controls and auditor verdict. Leave
acceptance open for any failure, blocked row or unsupported claim. Retire
only the disposable resources after retaining the permitted evidence.
