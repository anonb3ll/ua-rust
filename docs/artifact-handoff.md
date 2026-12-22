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
cargo test --locked -p ua-tools --test export_manifest a_coordinator_outside_the_handoff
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
- The [manifest regression](../crates/ua-tools/tests/export_manifest.rs)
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

- Only `git_merge_task` freezes a binding. A pull request merged on the forge
  has none, and neither has any release from before this change.
- The hub never holds the signing key or the signed bundle, so it cannot
  check that `manifest_digest` is right. A wrong one fails in `ua-verify`.
- The target holds the task and deliverable positions of the moment of the
  grant. Deleting an older task after the export makes the check fail closed.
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
3. Have the authenticated recipient cite that binding when recording review.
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
