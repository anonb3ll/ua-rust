# Should a shared hub limit stored bytes?

**Decision for task #3455.** Defer enforcement and the schema change. Keep
the [fairness experiment](organization-limits.md) about requests, writes,
calls and subscribers. Run storage experiments separately. If the owner
chooses to proceed, test a durable counter per organization against an
independent inventory before considering a limit. Never sum an entire
organization on each write.

This document enables nothing. It defines what to measure and which
failures must stop growth. The small experiment below covers one SQLite
write pattern. It cannot establish a safe disk size or a customer quota.

## Cost of accounting

Run `python3 docs/evals/storage-inventory.py` from the checkout.
The [probe](evals/storage-inventory.py) uses fresh temporary databases
and no hub configuration. It tests each order of three strategies once.
Every trial starts with ten organizations of 1,000 rows each, 1,024
UTF-8 bytes per row including embedded zeros. It times a full inventory
after a checkpoint, then 200 single-row transactions alternating growth
and shrink within each organization. The two accounting paths read the
old length and enforce a ceiling. The baseline only replaces the row.

Local observation with Python 3.14.10 and SQLite 3.55.0, one writer, WAL,
`synchronous=NORMAL`, automatic checkpoints disabled for this short test.
Each column reports the median of six trials. Write p95 uses nearest rank
inside each trial. WAL size is the file length after the timed writes,
before any refusal or fault injection.

| Strategy | Inventory (ms) | Median write (µs) | Write p95 (µs) | WAL bytes |
| --- | ---: | ---: | ---: | ---: |
| No accounting | 18.11 | 68.23 | 108.12 | 3,703,912 |
| Sum this organization's rows on each write | 18.60 | 3,368.41 | 3,755.87 | 3,703,912 |
| Update one total in the same transaction | 18.69 | 71.83 | 125.75 | 4,527,912 |

All trials reconcile against independently computed totals. Both limits
refuse one byte over budget. An injected failure after the counter update
rolls back the charge. The counter adds 4,120 WAL bytes per transaction
in this layout. That cost and the p95 increase warrant a trial with
the real writer, audit rows and concurrent readers. Host load, page
layout and cache state affect timings. This test excludes fsync per
commit, concurrent writers, file reservations, hub traffic and recovery.

## What counts

Measure bytes held by the hub, grouped by the stored organization ID.
Resolve an indirect owner through a checked same-organization parent.
Never infer ownership from a label, the caller performing cleanup or a
filename. Report separate totals for reclaimable content, protected
history, pending reservations and shared physical overhead. An owner
may inspect only their own usage. Keep object names and payloads out
of metrics.

| Class | Count and release rule |
| --- | --- |
| Application payloads | Count stored UTF-8 bytes of text and serialized JSON, raw length of blobs, zero for null. Include task text, comments, notes and versions, message bodies, workflow state and retained copies. Count each stored copy once. Subtract the old value on replacement. A soft delete still occupies space. |
| Files and attachments | A [file revision](../crates/ua-deliverables/src/schema.rs) stores metadata. Its declared source size and a Git commit ID do not mean the hub holds the source. Count actual pending `deliverable_releases.payload` bytes until the transaction clears them. Track staged and published files on their own volume. Follow the [release protocol](deliverables.md) on retry. Never delete an approved output to satisfy a quota. |
| Retained results | Count [tool output](../crates/ua-store/src/tool_outputs.rs) content per handle and stream after redaction and truncation. Ignore `total_bytes` for charging. Include [MCP result and error JSON](../crates/ua-store/src/mcp_tasks.rs), stored receipts and retained run logs. Charge expired rows until purge commits. A single purge can remove rows for several organizations. |
| Protected history | Attribute [ledger](../crates/ua-store/src/ledger.rs) payloads, approval records and retained evidence separately. A message kept only in the ledger belongs here. If a separate body survives in `message_index.org_payload`, inventory that copy too. Preserve chain order, retention and access controls. Never prune the ledger, suppress a required event or relax an approval to free space. |
| Outstanding work | Hold the remaining upper bound for each accepted write, upload or background job until settlement. Count durable partial bytes once, reducing the remaining reservation by the same amount. Unknown outcomes stay reserved. |
| Physical capacity | Account for pages, indexes, search projections, WAL, temporary files, backups, local workspaces and shared caches on each actual volume. Measure free blocks independently. Logical shrink can leave the database file unchanged. |

Before implementing, classify **every** table and external writer against
the [organization inventory](organization.md), including imports, triggers,
maintenance, migrations and cascades. Define the counted columns and encoding
per version. Include variable metadata and test many tiny objects. Index
amplification and row overhead still need a physical budget. A missing
classification or ambiguous legacy owner blocks enforcement.

## Reserve, commit and recover

1. Derive the organization from verified authority. Inside the
   [serialized writer](../crates/ua-store/src/db.rs), read the old bytes
   and check the proposed growth with checked integer arithmetic. Require
   committed bytes plus outstanding reservations plus new growth to fit.
   Count protected history in committed use. Allow authorized recovery
   and mandatory audit writes from a separate bounded reserve even when
   an organization exceeds its limit. Never let an ordinary write claim
   that reserve.
2. For a single transaction, apply the mutation, actual net delta,
   idempotency result and required event together. Roll back all four on
   error. Handle every affected organization in the same transaction.
   Even a [read can retain output](../crates/ua-tools/src/families/workspace/outputs.rs).
   Budget that optional spill before persisting it. If it cannot fit,
   preserve the existing authorized response path without storing a copy.
3. For work outside SQLite, reserve a conservative maximum **before**
   accepting bytes or starting a process. Bind the reservation to the
   organization, operation key, input identity and generation. A repeated
   key with matching inputs returns the existing state. Refuse a changed
   input or stale generation. Require a new reservation before exceeding
   the bound. Refuse unbounded growth.
4. Stage to a private location. Verify length and identity. Persist the
   publication intent before making the file visible. Exchange the
   reservation for actual committed bytes in one transaction, without
   charging the same bytes twice. On interruption, reconcile the intent
   with the staged and published objects. Finish an already published
   matching operation once. On failure, fence the old writer and confirm
   cleanup before releasing capacity. A timeout alone proves neither.
   Quarantine uncertain or mismatched objects and keep their charge.
5. When over budget, refuse ordinary growth with the
   [storage response](organization-limits.md) and no automatic retry.
   Keep authorized reads, revocation, cancellation, cleanup and shrink
   available. Rate-limit repeated refusals and budget their required
   records. A lowered limit never deletes data.

## Startup, disk pressure and rollback

Start in measurement mode. Take a consistent snapshot with a writer
boundary and capture all later byte deltas from that boundary. A ledger
cursor by itself misses changes such as purges. Bound snapshot lifetime
and WAL growth. Reconcile external files and pending work, replay deltas
once, then compare totals under a final writer barrier. Abort on gaps,
overflow, unreadable files, unknown owners or inconsistent counts. Never
publish partial totals or start from zero. Discard an incomplete scan and
retry from a fresh boundary. If enforcement was requested, keep ordinary
growth closed until a valid inventory is established. In observation mode
report the fault and leave existing admission unchanged.

Independently require free space on **each** affected volume for pending
physical allocations, the new operation's worst case, WAL growth while
readers pin pages, temporary copies, backup or restore overlap and a
control reserve. Avoid counting already allocated blocks again. Measure
these peaks under concurrent load before choosing a floor. If free space
is unknown or below the floor, pause growth across the cell. Use existing
authorized retention cleanup, finish or reconcile abandoned work, resolve
pinned readers and checkpoint safely. Recheck actual free space before
reopening. If a mandatory audit write cannot commit, fail the action.

Before rollback, stop new reservations, drain or fence writers, settle
intents and compare totals. Preserve all committed data, audit records
and unresolved liabilities. Revert to observation only with the owner's
decision and physical safeguards intact. After a restore or any period
with writers unaware of accounting, rebuild and reconcile before trusting
the counters again.

## Evidence required for another decision

On a disposable hub, race two last-byte writes, verify one succeeds,
retry the winner and change its inputs. Crash before and after reservation,
publication and finalization. Exercise a failed upload, conflicting retry,
stale writer, mixed-organization purge, spill from a read, partial
inventory, full disk, rollback and restore. Keep a second organization
active as a control. Check authorization, no disclosure, ledger integrity
and exact reconciliation after each case. Compare disabled and observation
modes on the same workload for writer p95, throughput, peak WAL, minimum
free space, recovery time and startup cost. Require a separate schema
review and owner decision before implementation or rollout.
