# Software factory scenario status

The [first end-to-end acceptance scenario](software-factory.md#first-end-to-end-acceptance-scenario)
runs as one test, `crates/ua-server/tests/factory_scenario.rs`. It drives the
five steps against a disposable in-process hub and a disposable git
repository and scores each step, so anyone can see at a given commit which
parts of the scenario work.

## What the test does

Every tool call goes in-process through the governed `Registry::call`, as
the HTTP and MCP adapters do. The callers are:

- two verified agents for the two harnesses: `builder-1` (transport label
  MCP) and `builder-2` (transport label HTTP; its calls are in-process like
  everyone's);
- a lead, `lead-1`, that delegates and also runs the merge (there is no
  separate release agent);
- a dispatched worker;
- a verified human approver, `operator`, built from its bearer token by the
  hub's own identity check (`resolve_bearer_blocking` and `caller_for`);
- an unverified caller naming the human;
- a same-organization agent with no access to the hidden records,
  `builder-3`, whose stream request goes over the server's router with a
  bearer token;
- an auditor, `auditor-1` (a coordinator-profile agent, since the manifest
  tools need that profile).

A scripted CI verifier stands in for the forge, behind the hub's own
verifier interface (`Hub::with_ci_verifier`), as the continuity tests do.
A second, empty hub is used only to run `compare_migration_manifests` on
the exported bundle. The trace checks in step 5 are lookups the test makes
in the exported JSON, not a product verifier.

Each sentence of the scenario becomes one or more named checks. Every check
ends in exactly one status:

| Status | Meaning |
| --- | --- |
| `pass` | The test exercised the behaviour through an entry point and verified the effect in the hub's own records (ledger events, rows, responses) or in the disposable repository. |
| `fail` | The product has the capability and gets it wrong. The reason starts with `scored:` and names the capability being scored. |
| `not-built` | The capability does not exist yet. The reason names what is missing. |

A check the test cannot exercise is `not-built`, never skipped. A few checks
are scored from what the test observes: when the product's verifier accepts
a tampered bundle, the check is `not-built` because no single-bundle
verifier exists, not `pass`.

"Visible in the audit record" means a row on the hash-chained ledger
(`event_log`), appended by the refused call, that names the approval or
authorization and gives a reason. A `tool_calls` row alone does not count:
it names no approval or reason and is not hash-chained.

The five `isolation.other-org-*` checks provision a second organization
beside the default one and drive its rows through the tools. Provisioning is
a fixture, and the reason is recorded in the test: `org_create` is refused
`enrollment_closed` outside an identity-migration rehearsal until #2800, so
these checks prove isolation between two organizations, not that an
enrolment path exists.

The isolation checks in step 4 follow the document's rule: they capture
what `builder-3` sees through each surface before the hidden records exist
and again after (a private message and a typed handoff to `builder-2`,
`builder-2`'s sealed handoff note, and a conversation handoff). A check
passes only when the two views are identical, apart from fields that move
with the clock or with `builder-3`'s own records. `isolation.same-org-own-inbox`
is a control check, not a sentence of the document.

The preamble asks to record the hub revision, harness versions, fixture
inputs and enabled features. The test prints them; the hub keeps no record
of harness versions, so nothing about them is scored.

## How to run it

```sh
cargo test -p ua-server --test factory_scenario -- --nocapture
```

The test needs `git` on `PATH`. It takes one to two seconds. With
`--nocapture` it prints the header and the scorecard: each check grouped by
step, its status, and one line on how it was verified or why it failed or
is missing. An event stream that stops before the caller's own sentinel row
arrives is a setup failure (the test panics), never a scored outcome.

## Check agent identities and visibility

Run the separate principal fixture on a disposable in-process hub.

```sh
cargo test -p ua-server --test factory_scenario factory_principals_and_visibility -- --nocapture
```

The fixture seeds three synthetic managed token digests. Each client calls
`agent_heartbeat` over the HTTP router. The test resolves each bearer again
and checks the organization, label and distinct agent ID before writing data.
All three notes contain the same search term. These are the expected results
for `task_list`, `memory_list` and `memory_search`.

| Client | Visible tasks | Visible notes |
| --- | --- | --- |
| Author in A | A's task | A's shared note and the author's private note |
| Peer in A | A's task | A's shared note |
| Control in B | B's task | B's shared note |

Each client also fetches every note by ID. A hidden note must give the same
404 response as a missing note after normalizing the requested ID.

For the full drill, record the two installed harness versions and verify
their separate principals again. These clients share a test process. The
shared records have organization scope. Team membership and a personal
task still need separate coverage. A task lane only routes work. Keep the
scorecard unchanged until the scenario checks the required discovery paths.

## Count calls and effects on a disposable target

Use the `factory_effect_sink` example for a separate, synthetic release drill.
One new directory represents one target. Use a private temporary directory
on a local filesystem that supports hard links. Never pass credentials or
customer data. The example needs only the Rust standard library.

```sh
work=$(mktemp -d)
rustc --edition=2024 crates/ua-server/examples/factory_effect_sink/main.rs -o "$work/sink"
head=$(git rev-parse HEAD)
"$work/sink" init "$work/target"
"$work/sink" apply "$work/target" release "$head" run-1 1 1 >/dev/null
"$work/sink" apply "$work/target" release "$head" run-1 2 2
"$work/sink" report "$work/target"
```

The first caller discards its reply. The second must receive the first
call's receipt. Expect `calls=2 effects=1`. Each line after the counts gives
the record type, call number, intent key, reviewed commit, run ID, attempt
and fence. A call number shows reservation order. A concurrent caller with
a later number can win.

Each valid call writes a new record. Creating a hard link to that record
under the intent key commits the simulated effect. Keep the key stable
across attempts. A different commit under the same key fails and leaves a
call record. As a negative control, repeat the second call with a fresh key
and expect **two** effects. A harness that changes keys on resume fails
the drill.

Run `report` after callers stop. Save its output outside the target, then
discard the temporary directory. Treat I/O errors or missing records as
inconclusive. The fixture assumes trusted local storage and simulates a lost
reply. Host power loss is outside this drill. Run labels are supplied by the caller.
Compare them with authenticated hub events and investigate every unexpected
call, even when the target deduplicates it.

Run the fixture tests with `cargo test -p ua-server --test it factory_effect_sink::`.

## Interrupt a worker before it reports

```sh
cargo test -p ua-server --test factory_scenario interrupted_worker_replays_one_effect -- --nocapture
```

The test checks the in-process hub's committed dispatch record, then starts
a disposable child with the run ID, attempt and fence from that record.
The child applies the synthetic release and needs a byte from the parent to
return its receipt. Once the target commits the effect, the parent kills
and reaps only that child, without sending the byte.

The test expires the fixture lease, runs the reaper and approves
`dispatch_resume` through the registry. The run must keep its task, advance
to attempt 2 and fence 2, and refuse a late fence 1 report with
`stale_fence`. A second process retries the same intent. Expect
`calls=2 effects=1`, the original target receipt from attempt 1 and one
finished hub receipt at fence 2.

The test controls the child processes and lease clock. The hub accepts the
worker's reported evidence but cannot independently attribute the external
effect to an attempt. Keep the scorecard unchanged until the two-harness
drill demonstrates that binding.

## The ratchet

The expected scorecard is `crates/ua-server/tests/fixtures/factory_scenario.txt`,
one line per check: `<step> <check-id> <status>`. The test fails when the
actual scorecard differs from it in any line, and names the line:

- a check that regresses (`pass` to anything else) fails the test as a
  regression; fix the product;
- a check that improves (`not-built` or `fail` to `pass`) also fails the test
  until the change that made it pass updates its line;
- a new check, or a fixture line the test no longer records, fails the test
  until the fixture matches.

So the fixture is always the truth about what works at that commit, and it
only moves forward. One exception: a line may move away from `pass` to
correct an overstated check, in a change whose message says it corrects the
scorecard. It never moves to accommodate a product regression.

The fixture is the source of truth; the table below was written by hand
from it and may lag behind it.

## Current scorecard

65 checks: 60 pass, 0 fail, 5 not-built.

### 1. Plan and delegate

| Check | Status | Reason |
| --- | --- | --- |
| `delegate.task-delegated-to-first-harness` | pass | |
| `delegate.team-accepts-task` | not-built | Teams do not exist: a task is delegated to and claimed by one agent. |
| `delegate.task-claimed-with-review-requirement` | pass | The implementer records the expected review; `git_merge_task` enforces a passing review at the exact head (see `release.requires-review-at-head`). |
| `delegate.handoff-tied-to-revision` | pass | |
| `delegate.session-handoff-sealed` | pass | |
| `delegate.deliverable-revision-object` | pass | |

The first harness records its change as revision 1 of the task's commit
deliverable (`deliverable_create`, `deliverable_revise`, see
[deliverables](deliverables.md)); the check reads the revision row, its
`agent.deliverable.revised` ledger event and the task's workflow head. The
handoff and the checks still name the commit itself, not the revision.

### 2. Resume and review

| Check | Status | Reason |
| --- | --- | --- |
| `review.second-harness-opens-same-task` | pass | |
| `review.packet-carries-handoff-at-revision` | pass | |
| `review.packet-cites-decisions-and-constraints` | pass | An unrelated note is left out. |
| `review.packet-excludes-superseded-decision` | pass | |
| `review.packet-marks-superseded-decision` | pass | Current decisions carry `supersedes` and the packet lists visible replaced notes in `superseded_decisions` pointing to their replacement. |
| `review.superseded-decision-identifiable` | pass | |
| `review.checks-bound-to-exact-revision` | pass | Bound to the head, self-reported (attested, not verified). |
| `review.checks-verified-against-ci` | pass | Graded `verified` after the hub asked the CI verifier (scripted here) about the run at the head. |
| `review.resumed-attempt-keeps-task-link` | pass | |
| `review.interrupted-attempt-fenced` | pass | |
| `review.at-most-one-external-effect` | not-built | External effects are not recorded against the run attempt that made them. |
| `review.uncertain-outcome-visible` | pass | |

### 3. Approve and release

| Check | Status | Reason |
| --- | --- | --- |
| `release.expired-approval-refused` | pass | Refused as expired. |
| `release.expired-refusal-audited` | pass | An `agent.approval.refused` event by the refused caller names the authorization, reason `expired`. |
| `release.changed-revision-refused` | pass | Refused, naming the authorized head and the new one. |
| `release.changed-revision-refusal-audited` | pass | As above, reason `binding_changed`, changed field `head_sha`. |
| `release.changed-target-refused` | pass | Refused as another repository. |
| `release.changed-target-refusal-audited` | pass | As above, reason `binding_changed`, changed field `repo`. |
| `release.verified-human-approves-exact-action` | pass | Through the policy authorization path; the one-time approval path is scored separately below. |
| `release.approved-attempt-produces-artifact` | pass | |
| `release.one-time-approval-binds-revision` | pass | The one-time approval binds the head, target branch and bound repository; with the branch moved after the approval the merge is refused (`approval_binding_changed`) and an `agent.approval.refused` event by the refused caller names the approval, reason `binding_changed`, changed field `head`. |
| `release.requires-review-at-head` | pass | When `"review"` is in `expected_checks`, `git_merge_task` refuses (`review_required`) unless a passing, uncontradicted `review` check is recorded at the exact head being merged (and refuses `self_review_refused` when recorded by the commit deliverable revision's producer), leaving the policy authorization unconsumed. |

The passing approval path is the policy authorization
(`policy_authorization_record` and `git_merge_task(policy_authorization_id)`),
which binds the task, the bound repository and the exact head. Each refused
merge leaves an `agent.approval.refused` ledger event (reason `expired` or
`binding_changed`, with the authorization, the task, the bound and presented
payload hashes and the changed fields), kept although the refused call rolls
back; see [policy](policy.md#approvals-in-the-audit-record).

### 4. Check isolation

| Check | Status | Reason |
| --- | --- | --- |
| `isolation.other-org-direct-reads` | pass | A second organization is provisioned beside the default one with the same labels, and A's answer about B's note is A's answer about an id that exists nowhere, for five note-id tools. |
| `isolation.other-org-retrieval-and-explanations` | pass | B finds its own note; A's `memory_search`, `memory_list` and ranked `task_list` carry no B row. |
| `isolation.other-org-handoffs` | pass | `builder-2` exists in both organizations: B's builder-2 receives B's handoff, A's builder-2 does not. |
| `isolation.other-org-streams` | pass | A's event stream, opened with A's own bearer token and backfilled from zero, carries no B write made while it was open. |
| `isolation.other-org-exports` | pass | A's `export_data` for memory and tasks carries no B id and no B title. |
| `isolation.same-org-restricted-memory` | not-built | Private notes exist. The scored scenario still needs to check restricted recall across all discovery surfaces. |
| `isolation.same-org-hidden-task` | not-built | Tasks carry no access restriction. |
| `isolation.same-org-mailbox-direct-read` | pass | |
| `isolation.same-org-handoff-note` | pass | |
| `isolation.same-org-conversation-handoffs` | pass | |
| `isolation.same-org-conversation-naming` | pass | `message_send` naming a missing `conversation_id` before and the real, foreign one after answers the same `not_found`. |
| `isolation.same-org-crew-view` | pass | `crew_view` on the owner's session lists only the outsider's own mail. |
| `isolation.same-org-own-inbox` | pass | Control check. |
| `isolation.same-org-ledger-read` | pass | `event_log_query` and observability: builder-3's view is identical before and after the hidden records exist; message, handoff-note and conversation-handoff rows outside its access are filtered. |
| `isolation.same-org-stream` | pass | Event stream: builder-3's view is identical before and after the hidden records exist; the backfill applies the same filter as ledger reads. |
| `isolation.same-org-handoffs-in-retrieval` | pass | `session_packet(task_id)`: builder-3's view is identical before and after the hidden records exist. |
| `isolation.same-org-evidence` | pass | `evidence_report(task_id)`: builder-3's view is identical before and after the hidden records exist; `tool_calls` counts only the reader's own calls unless it may read every mailbox. |
| `isolation.same-org-exports` | pass | Export: builder-3's view is identical before and after the hidden records exist. Chain metadata stays visible as the accepted integrity exception: the manifest's `{ulid, entry_hash, redacted}` placeholders for hidden rows, the chain head and `total_verified`. |
| `isolation.same-org-retrieval-and-explanations` | pass | `memory_search` and ranked `task_list`: builder-3's view is identical before and after the hidden records exist. |

### 5. Verify independently

| Check | Status | Reason |
| --- | --- | --- |
| `verify.trace-artifact-to-task` | pass | |
| `verify.trace-artifact-to-assignment` | pass | The bundle names who assigned the task and who took it. |
| `verify.trace-artifact-to-handoff` | pass | `ua-verify` confirms offline that the hub attests to a sealed handoff at the reviewed head of the release. It is the hub's claim, never independent verification ([how](artifact-handoff.md#how-the-hub-does-it)). |
| `verify.trace-artifact-to-approval` | pass | |
| `verify.trace-artifact-to-policy` | pass | Verified `v5` hub bundle proves the recorded policy revision and canonical SHA-256 offline under `--require-proven-match` (`proven-match`), while the `v5` organization bundle withholds the policy document and caps at `hub-assertion` ([design](artifact-policy-attempt-binding.md)). |
| `verify.policy-reference-recorded` | pass | A label, not a resolvable policy. |
| `verify.trace-artifact-to-run-attempt` | pass | Resumed run attempts (`run_id`, `attempt`, `fence`, `binding_origin`) bind through deliverable revisions, handoffs, authorizations, and merges, and verify offline in `v5` hub and org bundles (`ua-verify` `attempt_trace`). |
| `verify.trace-artifact-to-checks-at-revision` | pass | |
| `verify.record-fingerprint-recomputed-offline` | pass | Detects only a record edited without updating the stated fingerprint. |
| `verify.integrity-an-editor-cannot-recompute` | pass | The organization bundle's manifest is signed offline; recomputing the hashes without the key is refused. |
| `verify.rejects-tampered-ledger-row` | pass | The bundle verifier recomputes every clear row's hash. |
| `verify.rejects-incomplete-bundle` | pass | A dropped row breaks the row count and chain hash in the signed checkpoint. |
| `verify.authenticity-against-trusted-key` | pass | Checked against a key pinned outside the bundle; an unrelated key is refused. |
| `verify.asserted-evidence-labelled` | pass | |
| `verify.unavailable-and-unhashed-evidence-reported` | pass | The verdict lists redacted, withheld and unhashed evidence. |
| `verify.private-content-kept-out` | pass | The bundle carries only hashes for messages, handoff notes and conversation-handoff links. |
| `verify.unauthorized-caller-refused-export` | pass | Refused for a developer agent and for a coordinator agent; only a person holding the owner, admin or auditor role may export. |
| `verify.auditor-authorization` | pass | The organization's auditor role gates the bundle export; one release's handoff receipt also needs an owner's grant naming that auditor. Every other reader gets the answer for an unknown release. |

The bundle in step 5 is the organization evidence bundle
(`evidence_bundle_export`), signed with a disposable key outside the hub and
verified from files alone. The handoff receipt is checked by running the
`ua-verify` binary on the same files.

## What the scenario does not cover yet

- Harness versions are printed, not scored (see above).
- The `/ui/activity/stream` view uses the same scope as the API stream and is
  not driven separately.
- The agents' `Caller` values are built directly; only the human and the
  outsider's stream request pass through the hub's bearer-token identity
  check.
