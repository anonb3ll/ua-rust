# Proving which handoff reached release

[Factory step 5](software-factory.md#first-end-to-end-acceptance-scenario)
uses a minimal disclosure model (task #3103). A scoped auditor may learn
that a release had a sealed handoff. The hub attests to this fact. The
[offline verifier](../spec/evidence/HANDOFF.md) checks a detached assertion
against independent pins and any separately authorized supporting evidence.
It grants no access. [How to use it](#how-the-hub-does-it) describes the calls.

An auditor starts with a repository and release commit obtained independently.
They should be able to verify offline which task and reviewed revision led to
that commit, and that the builder sealed the **same** handoff the reviewer
used. They should learn neither the participants nor what they said.

## What the scenario proved before the binding

At `7f735c30a2453e91e64172e7d082cdc40173b584`, run:

```sh
cargo test --locked -p ua-server --test factory_scenario software_factory_scenario_scorecard -- --nocapture
cargo test --locked -p ua-tools --test it export_manifest::a_coordinator_outside_the_handoff
```

The second command requires this change. A green scorecard test means the
[fixture](../crates/ua-server/tests/fixtures/factory_scenario.txt) matched.
The trace still fails and auditor authorization remains unbuilt.

- In [the scenario](../crates/ua-server/tests/factory_scenario.rs), the builder
  sends a typed message, opens a session, seals a note, then records the
  deliverable revision. The message names a commit. The note names a session
  and task. Neither identifies the other.
- Step 5 searches a migration manifest for a message at the task and head,
  then for **any** seal on that task. A second attempt can supply that seal.
  Even unrestricted visibility would leave this false match possible.
- The [manifest regression](../crates/ua-tools/tests/it/export_manifest.rs)
  locates both events in the author's view. An unrelated coordinator gets
  just the ULID and stored hash of each with `redacted: true`. Preserve
  this behavior. The [evidence bundle](evidence-export.md#hash-only-stubs)
  has its own stub format and also withholds both payloads.

## How the hub does it

Everything runs through governed calls. Each step is refused, never guessed,
when a fact does not match.

1. **Bind.** The builder records the commit as a deliverable revision, sends
   the typed `handoff` message with the full `reviewed_head_sha`, then calls
   `session_handoff_seal` with `note_id`, `message_id` and `revision_id`. The
   reply carries `handoff_binding`, a random id. The builder passes it on.
2. **Cite.** The message's recipient records the passing `review` check with
   `handoff_binding`. A later review record without it drops the citation.
3. **Freeze.** `git_merge_task` stores the merge commit on the binding that
   review cites, in the merge event's transaction. If the seal was superseded
   meanwhile, the merge still happens and the release stays unlinked. An
   unlinked merge, and a `dry_run` that would be one, answers with
   `handoff_warning`. The text never says why. Use the dry run: a release
   cannot be linked after its merge. If storing the link fails, the merge
   event is kept and the release is unlinked.
4. **Grant.** An organization owner or admin calls `handoff_receipt_grant`
   for one auditor, one merge commit and one bundle's `manifest_digest`, for
   1-90 days. The reply is the claim to sign.
   `ua evidence sign --handoff-grant` signs it offline and
   `handoff_receipt_sign` stores the signature after checking it.
   `handoff_receipt_revoke` ends the grant.
5. **Read.** The auditor calls `handoff_receipt` and checks the answer with
   `ua-verify` against the target, which the owner sends separately.

The auditor learns that the hub asserts the release had a sealed, reviewed
handoff. The answer always says `independently_verified: false`. Every
refusal is the same `not_found`: no grant, an unsigned, expired or revoked
one, a revoked key, another role, another organization, or no such release.

A **rotated session** supersedes its sealed notes, so a binding made before
the rotation can no longer be reviewed or released. The successor session
seals again (the same message and revision will do), and the reviewer cites
the new id. A release frozen before the rotation keeps its binding.

Limits to know about:

- A binding is frozen by `git_merge_task` or by linking a pull request merged
  on the forge (below). A release from before this change, a pull request
  merged before the hub ran this code, and a merge the hub could not resolve
  to one task on the merge branch with a full head still have none.
- The hub never holds the signing key or the signed bundle, so it cannot
  check that `manifest_digest` is right. A wrong one fails in `ua-verify`.
- The target holds the task and deliverable positions of the moment of the
  grant. Deleting an older task after the export shifts live task positions,
  and offline `ua-verify` continues to fail closed (`artifact_mismatch`). To
  surface this at grant time without changing the bundle or receipt format,
  `handoff_receipt_grant` refuses (`handoff_task_deleted`) if the released task
  itself was deleted, and attaches `ordinal_warning` if an older task in the
  organization was deleted after the release (or a post-release checkpoint
  snapshot recorded a different ordinal) so the issuer knows to export a fresh
  organization evidence bundle if theirs predates the deletion.
- Binding and receipt events go to the organization's own ledger on
  `agent.lifecycle.handoff`, which bundles withhold. They name no note,
  message or participant beyond their writer.

## Bind the events when they happen

1. Open the builder session and record the deliverable revision **before**
   sending the handoff. Resolve its organization, bound repository, task,
   deliverable and revision in the hub. Require the full commit identity to
   agree with the workflow head and typed message. A shortened prefix is
   insufficient. Keep ordinary unbound messages usable.
2. Have the builder name the exact sent message and revision when sealing.
   In the seal transaction verify ownership of the session and draft, the
   authenticated sender, organization, task, repository and revision. Freeze
   the message and seal event references together under a fresh opaque
   binding ID. A retry of the same operation returns the same binding.
   A conflicting retry fails. Never infer a link from the latest note.
3. When the verified recipient reads the bound handoff message (`message_list`,
   `message_inbox`, or `session_packet`'s `prior_handoff`), include its current
   valid binding ID as `handoff_binding` on that message row, applying the same
   recipient, session-restriction, non-sender, non-producer, non-superseded, and
   organization checks as citing it. Omit `handoff_binding` completely for
   every other reader (sender, other agents, coordinators, another session
   when the message names one, unverified callers, and other organizations) so
   their views show no difference before and after the seal. Have the
   authenticated recipient cite that binding when recording review.
   Check recipient and any session restriction internally. Reject a superseded
   seal, a different principal or a changed revision. Record the binding on
   that review and select that exact review at merge. Recheck validity at
   release and freeze the selected references then. Later edits, renames or
   supersession cannot change the history of an earlier release.
4. Use the successful merge event for the scenario's release. Keep the
   resulting commit separate from the reviewed head. A merge alone cannot
   establish that a deliverable has status `released`. A distributed binary
   additionally needs the existing release proof and its content digest.

The hub resolves private references against authoritative organization-owned
records. Legacy events can sit in the default ledger for a different owner.
Neither ledger location nor matching actor labels establish ownership. Keep
the internal source references out of ordinary event reads and streams.
Missing or ambiguous provenance stays unprovable, including historical
pairs without a binding. Never join by time, matching bytes or task alone.

## What the auditor receives

Use a separate, versioned receipt for one release. Do not add an unlisted
file to a [v2 bundle](../spec/evidence/SPEC.md#22-file-schemas). The verifier
requires an explicit receipt and fails closed if it is absent.

- Require an explicit grant for this principal, organization, repository,
  task, release and time window. Recheck it at issuance and retrieval.
  Coordinator profile alone confers no grant. Denial reveals no existence,
  count or timing metadata about the handoff. Revocation stops new access.
  A previously downloaded copy remains readable.
- Sign a canonical, domain-separated statement covering the version, key ID,
  organization, authorized repository and task, scoped deliverable and
  revision IDs, full reviewed head, merge commit, binding ID, sealed and
  reviewed assertions, and the exact evidence manifest digest. Use the
  bundle's identifier space, including organization-local revision ordinals
  where applicable. Exclude private event IDs and hashes, global positions,
  participant and session identifiers, bodies, summaries and free text.
- Verify the signatures against independently pinned trust, the supplied
  release target, the exact manifest digest, scope, artifact revision and
  merge evidence. Require one consistent binding through seal, review and
  release. An auditor with only the narrow grant receives no wider bundle.
  Without independently available supporting evidence, report which links
  are unavailable. Never turn a missing link into a successful trace.

The signature authenticates the hub's assertion about the hidden events.
It cannot prove their contents, that the reviewer read the text, or that
every event was exported. Report this distinction in the verdict. If the
auditor must reconstruct private facts independently, this design is
insufficient. Keep the check open pending a different disclosure decision.

## Acceptance through governed calls

Run the same flow for two organizations with identical actor labels. Pin the
hub revision, fixture, expected repository and release, and verifier key.
Carry only exported bytes to a fresh offline verifier. No database lookup,
mailbox access or migration export may supply missing facts.

| Exercise | Required result |
| --- | --- |
| Two attempts on one task, different seals, same commit | Only the binding selected by review and release verifies. |
| Swap seal, recipient, task, repo, revision ID or full head before release | Governed write refuses each mismatch. Include two revisions with identical content. |
| Change the artifact, splice a valid receipt from another release, edit the binding, or drop the receipt | Offline verification cannot pass. Distinguish mismatches from unavailable evidence. |
| Untrusted signer, missing source rows, legacy seal or scope outside the window | Report the exact unverified link. No fallback to task-level matching. |
| Same-organization non-grantee, other organization, expired or revoked grant | Compare denied responses before and after private writes. No receipt or identifying metadata. |
| Authorized auditor | Exact release verifies with the stated trust limit. Search all output and diagnostics for private markers. Mailbox access stays denied. |

Keep the existing privacy checks. Update the scorecard and fixture only
when the product path passes these controls. Record independent results for
authorization and traceability. Coordinate organization-specific evidence
with the approval and deliverable event changes (#3106 and #3107) and the
[organization-scoped evidence export design](org-evidence-export.md) (#3155). Any
new grant, disclosure or policy requires owner approval before implementation.

## Pull requests merged on the forge (implemented, #3221)

Status: **implemented 2026-12-22.** The owner approved the policy changes
and answered the three questions below before the code was written; both
slices are in the same change, and the limits above reflect it.

### What is missing

Only `git_merge_task` calls `freeze_in_tx`
(`crates/ua-tools/src/families/workspace/git.rs:697`), and it saw the merge
itself. A pull request merged on GitHub arrives by three paths that all end in
`close_merged` (`crates/ua-tools/src/families/continuity/merged.rs:290`): the
signed webhook (`crates/ua-tools/src/families/github/webhook.rs:556`), the
poller (`crates/ua-tools/src/families/github/poll.rs:209`), and the on-demand
`queue_close_merged` (`merged.rs:555`). `MergedPr` (`merged.rs:81-96`) has the
merge commit but not the pull request's head commit, and the binding matches
on the full reviewed head. `close_merged` only looks at tasks that link the
pull request and holds back claimed, `waiting_review` and red-tier tasks, so a
link made there would depend on the task closing. Finally the offline check
requires a clear `agent.git.merged` row
(`crates/ua-verify/src/handoff.rs:210`), a channel that today means the hub
ran the merge.

### Proposal

**D1 — Pick by the binding, not by the pull-request link.** For the task D4
resolves, a merged pull request links the one unreleased binding for
(organization, that task, bound repository, full head commit) whose passing
`review` check at that head cites it and whose seal still stands: the
predicate `releasable` already carries
(`crates/ua-store/src/handoff_bindings.rs:372`), keyed by repository and head
instead of task, then required to name the same task. Zero matches, or more
than one, stays unlinked. Never match by time, branch, pull-request link or
task alone. The task's project must still be bound to the binding's
repository.

**D2 — The head commit on all three paths.** `MergedPr` gains `head_sha`
from `pull_request.head.sha` (webhook) and `head.sha` (`pulls/{n}`). A missing
or short head never links; closing is unchanged. The head must equal the
binding's `head_sha` exactly.

**D3 — Only the project's merge branch.** The same rule as close-on-merge
(`merged.rs:240-252`): the pull request's base branch must be the project's
configured merge branch or the repository default branch. Anything else stays
unlinked.

**D4 — The task comes from the pull-request link, never from the binding.**
A merged pull request resolves to the one task in a bound project of the
organization whose `evidence_ref` or `closes:` marker links that pull request
— close-on-merge's own link rule (`merged.rs:179-197`, `:211-214`) — but
ignoring task state and protection: claimed, `waiting_review`, red tier, open
children, branch and timing do not stop it. No such task, or more than one,
leaves the merge unlinked and without a merge row (D7), so the row can never
name a task that only a binding supplied. For the one resolved task, linking
runs on all three paths whatever the task's state. It is its own write beside
closing: a link never changes a close and a close never hides a link.
`dry_run` reports whether a merge would link and writes nothing.

**D5 — Squash and rebase count, as the forge reports them.** GitHub names a
merge commit for all three merge methods; with squash and rebase that commit
does not contain the reviewed head. The hub cannot prove ancestry without the
repository, and a stored binding pins ids only. So the hub links on the forge's
report and says so (D6); it does not claim the merge commit contains the
reviewed head.

**D6 — The receipt must say what the hub relied on.** A `ua.handoff.v1`
statement means the hub saw this merge. For a forge merge that is not true.
Add `ua.handoff.v2`: the same four members plus `merge_evidence`, `"git"` or
`"forge"`. A v2 `"forge"` receipt verifies only against a clear,
hash-verified `agent.github.pr_merged` row (D7); `"git"` and every existing v1
receipt still verify only against `agent.git.merged`. `spec/evidence/HANDOFF.md`
gains v2 and keeps v1; the verifier's `trust_limit` and verdict for `"forge"`
say in words that the hub relied on GitHub's report of the merge. No target
field changes: the binding fixes the class and `target_sha256` commits to the
scope. `handoff_receipt_grant` (`binding.rs:338`, `:394-406`) chooses the
format from the binding's `merge_evidence`.

**D7 — One new event, on a new channel, written for every merge.** For every
merged pull request that D3 and D4 resolve to one task, the merge's write
emits `agent.github.pr_merged` in the organization's ledger with typed payload
only: `task_id`, `repo`, `pr`, `head`, `merge_commit`, `base_ref`,
`merge_source` (`webhook`, `poll` or `queue`) — whether or not a handoff links.
The row depends only on the task's pull-request link and the merge branch,
never on a binding: linked and unlinked merges produce the same row shape and
presence, and a test pins that. The frozen link stays on the withheld
`agent.lifecycle.handoff` channel, as `git_merge_task` records it ("merging
alone gives no view of the handoff"). The egress allow-list
(`crates/ua-store/src/evidence_bundle/export_schema.rs:504`) exports the row in
clear with those typed fields, and the ownership table
(`crates/ua-store/src/evidence_bundle/mod.rs:446`, `:539`) gains its arm by
`task_id`, as `agent.git.merged` has. A forge release's offline check
therefore rests on the signed receipt plus this row, never on whether a row is
absent. Binding and grant events stay withheld. A new additive schema part
`handoff.bindings.v2` adds `merge_evidence` to `handoff_bindings`: `"forge"`
for a forge merge, `"git"` from `git_merge_task`; existing rows are NULL and
read as `"git"` (v1). No table rebuild.

**D8 — Repeated and late delivery.** A repeated webhook or poll over the same
merge is idempotent: an already released binding for (task, merge commit)
answers linked, with no second event and no error; two bindings for one merge
commit stay unlinked (the unique index at `handoff_bindings.rs:51`). A seal
superseded, rotated or re-cited before the hub processes the merge stays
unlinked — the rule today. Linking is decided when the merge is processed,
never retroactively. A failed freeze rolls back only itself.

**D9 — Where the unlinked warning goes.** No merger is waiting on a webhook.
The constant `UNLINKED_WARNING` text (`binding.rs:278`) — one text for every
cause, so it reveals nothing — goes to:

- the `queue_close_merged` result per pull request: `handoff_linked`, and the
  constant warning when false (the caller asked);
- the poller and webhook reports: the same bool, no ids;
- the task's claimant and `next_owner`, once, the way they hear the pull
  request merged (`notice_merged`, `merged.rs:483`), with the same constant on
  every unlinked release. That discloses whether this release linked: silence
  means it did. The merger already learns the same from `git_merge_task`, and
  the notice names no handoff, partner or reason; question 3 asks whether to
  accept that disclosure or send a neutral notice on every release instead;
- an organization owner or admin on the withheld `agent.lifecycle.handoff`
  channel, a row noting `unlinked` only when a cited binding existed for that
  head, the resolved task and the merge branch — the actionable case,
  invisible to everyone else and withheld from bundles.

### Slices

- **Slice A (hub):** D1–D4, the D7 column, event and egress entry, D8, D9.
- **Slice B (proof):** D6 statement v2, the verifier, `spec/evidence/HANDOFF.md`
  with v1 kept, vectors, and the limit bullet above.

Tests through governed calls cover webhook, poller and `queue_close_merged`:
linked, no citation, wrong head, wrong repo, wrong branch, two organizations
bound to one repo, redelivery, `git_merge_task` followed by the webhook, a task
held open still linking, an unlinked pull request, and the pin that linked and
unlinked merges give the same `agent.github.pr_merged` row shape. Offline,
`ua-verify` refuses a forge receipt carrying only `agent.git.merged`, and a v1
receipt backed by a forge row. Neither slice reveals a handoff to a reader who
could not already read it.

### Owner questions (answered 2026-12-22, recommendation first)

1. Approve the policy changes: linking by the binding rule for the one task
   the pull-request link resolves (D1, D4), the exportable
   `agent.github.pr_merged` row written for every such merge whether or not it
   links (D7), and `ua.handoff.v2` with `merge_evidence` (D6)? Yes — the merge
   row reveals nothing about a handoff, an auditor still needs an explicit
   grant for a receipt, and the receipt states its trust limit more plainly
   than v1 does.
2. Treat squash and rebase as linkable on the forge's report (D5)? Yes — the
   alternative excludes most merges this repository makes.
3. Tell the task's claimant and `next_owner` when a release is unlinked (D9)?
   Yes — with the identical constant text on every unlinked release. It does
   disclose that this release linked when no notice arrives (the same fact the
   merger gets) and nothing about who handed off or why; the alternative is a
   neutral line on every release.

Owner answers: (1) approve all three policy changes; (2) squash and rebase
are linkable on the forge's report; (3) the claimant and `next_owner` get the
constant warning on unlinked releases only.

Not in scope: merges processed before this ships, re-linking a superseded
seal, pull requests merged into another branch, and #3223.
