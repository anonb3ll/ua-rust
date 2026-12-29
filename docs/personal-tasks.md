# Personal tasks within an organization

This proposal covers the hidden-task check in the
[software factory drill](software-factory-drill.md). Personal creation
stays disabled. The access contract awaits product review. This design
does not change the schema, permissions, ledger or scorecard.

Keep the release task shared so two workers can review it. Create a
different, personal task only in the disposable isolation test. A private
note on a shared task cannot prove that the task itself is hidden.

## Who can act

| Caller | Personal task |
| --- | --- |
| Verified owner with active membership | Read and edit within the existing session, grant, profile and policy limits |
| Owner in a session pinned to a different task | No access through that session |
| Peer, administrator, worker in the same lane or another organization | Same public result as a missing task |
| Explicitly authorized auditor | Read private rows only through an owner-approved whole-hub evidence export |

Ownership is the verified organization, principal kind and stable principal
ID. Require all three for personal creation and reject ambiguous identities.
A label, office, lane, claimant or supplied owner cannot establish ownership.
Revocation ends access on the next request or stream delivery. Reusing a
label never transfers ownership. Recovery requires separate authorization
and an audited action.

The first version excludes sharing, conversion in either direction,
reassignment, delegation and cross-scope links. Reject unsupported operations
before creating relationships, notifications, queued work or other effects.
Keep required denial auditing free of private details.

## One eligibility rule

Add an organization-scoped SQL predicate shared by all readers and writers.
Within the verified organization, admit an organization row or a personal
row whose owner pair matches the verified member. Intersect this set with
all existing restrictions, including task pins. Apply the predicate before
joins that resolve references, ranking, counts, limits and projection.
Recheck eligibility inside each mutation transaction. Resolve comment IDs
through the parent task and require access to both ends of a dependency.

Inventory queries for detail, lists, comments, dependencies, board counts,
inbox, owed work, reminders, activity, search, context packs, node queues,
wake and delegation notices, handoffs, reports and exports. Add a structural
test that fails when a task query bypasses the shared predicate. Keep
privileged export and migration queries in a small explicitly tested list.
Include a failing fixture with an unscoped query to prove the guard works.

Scope cache entries and replay keys by organization and stable principal
identity. Reauthorize before serving a cached value, an idempotent response,
a resumed cursor or a live event. Never return an earlier caller's result
from a matching key. Terminate a revoked subscription before its next
delivery.

## Audit and disclosure

For a personal task, restrict the task-specific ledger payload to task ID,
state and an owner digest. Exclude titles, notes, comments, labels and
other free text from every related event. Protect the event and its
references on all read paths. A digest does not authorize disclosure of
the task ID to a peer.

Only an explicitly granted, owner-approved whole-hub auditor bundle may
include personal rows. Label ordinary organization exports as filtered
and partial. Declare the scope and limits of verification without listing
hidden identifiers. Preserve the signed source history. Never present a
filtered view as the complete original chain. If a safe partial export
cannot be produced, block it and keep personal creation disabled.

A gap in global IDs, ledger sequences or aggregate activity counters may
reveal that some activity occurred. Document that inference, including on
the next visible write. A peer must not learn which task, owner or action
caused it. A changed task total, a shorter page, a private event reference
or a distinguishable hidden-ID response fails the check.

## Migration and rollback

1. With creation disabled, add task visibility (`org` by default or
   `personal`) and nullable `owner_kind` and `owner_id`. Constrain `org`
   to two null owner fields and `personal` to two valid, nonempty fields.
   Preserve existing rows as shared without inferring or backfilling owners.
   Write the verified pair atomically with the personal row. Test invalid
   pairs and a mismatched label on both fresh and upgraded databases.
2. Upgrade every reader, writer, import and recovery path before admitting
   personal data. Prevent incompatible older binaries from opening a database
   with personal rows. Test restore and the matrix below on disposable copies.
   Keep public creation disabled through implementation review and approval.
3. To roll back, disable creation first. Keep visibility enforcement active
   on existing rows, caches, events and exports. If a safe reader is
   unavailable, stop affected access and recover using a compatible build.
   Never reset personal rows to shared, drop owner fields or replay the
   database into an older reader. Verify the matrix again before reopening.

## Differential acceptance test

Run two clean fixtures with the same clock, shared release and positive
controls. Add a distinctive personal title, note and comment only in the
second run. Put the personal item at a page boundary. Compare the following
observations and retain redacted evidence.

1. The owner reads and edits the personal task. A session pinned elsewhere
   still sees only its permitted shared control.
2. A peer sees the release. Compare hidden and absent IDs for detail, claim,
   update, dependency, comment and idempotent retry with the owner's key.
   Require identical public responses and no mutation or notification.
3. A second organization sees its own control. Try the same label with a
   different ID and a principal of another kind. Revoke the owner, retry
   cached handles and subscriptions, then reuse the label with a new ID.
4. Compare order, counts, page size, truncation, dependency readiness,
   explanations, links, queues, messages, handoffs, activity, reports,
   exports and live and replayed streams. Inspect `agent.task.*` payloads
   for private text. Record global gaps separately and fail on attribution.
5. The independent auditor verifies the release, scope and chain. Check
   explicit authorization for full rows and the partial marker on ordinary
   exports. Repeat after rollback with creation disabled.

Record product agreement separately. Implementation needs technical and
maintainer review and owner approval of the exact revision before landing.
An independent auditor evaluates the two installed harnesses in the drill.
Team memory and team membership remain separate work.
