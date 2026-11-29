# Cross-node memory sync

Status: **design, no code, revision 2.** This is the review gate for memory
sync. Revision 2 answers the first independent design review (see
[Review response](#review-response-round-1)). Code waits for two independent
reviews of this revision and for its dependencies: scoped recall
([memory.md](memory.md) §3, `memory.scope.v1`) and the organization keys
([organization.md](organization.md)). It builds on
[memory.md](memory.md) and does not change it. Where this design needs
something from the memory domain (a transaction-aware write path, an export
contract, `memory_forget`, a workbench entry), it says so, and that piece
lands as its own slice with the memory lane's review.

**Assumption: a stable node id.** Node identity is being designed separately
(the identity migration, organization.md §2 and §9). This document assumes
that every node has an immutable, hub-minted `node_id` (UUIDv7 text), that a
node name is only a mutable label, and that a forgotten node's id is never
reused. It does not design that identity. Where this text says `node_id`, it
means that id. Until it exists, nothing here is built.

## Goal

Memory written on one participant (a laptop node, a cloud agent's node, a
second hub) becomes visible on the others under the same scope rules, keeps
working through offline periods, and never crosses an organization or
visibility boundary.

Three rules from the charter hold throughout:

1. **A node never receives a note it could not read through the hub.** The
   hub decides what is sent, immediately before every response, from current
   authority. A node never supplies a filter that widens, and nothing the hub
   sends depends on data the node cannot see.
2. **No new transport.** Sync uses the node device plane that already exists:
   outbound calls only, under the node agent's credential plus a per-replica
   device credential issued over the same plane, with the registration's
   feature negotiation.
3. **Reviewed before code.** Two independent reviewers read this document
   before the first code slice opens.

What already exists, and what it is used for here:

| Piece | Where | Used for | Gap this design closes |
|---|---|---|---|
| Note revision, `sha256:` over every edited field | `ua-memory/src/note.rs` (`Note::revision`) | nothing sent to a node: it hashes raw links, so it would reveal hidden changes | replaced on the sync path by the view revision (D3) |
| `memory_get` output | `ua-memory/src/search.rs` (`compose`) | the reference the export is normalized against in tests | it carries counters, linked titles and the raw revision, so it is not the export (D3) |
| `expected_revision` compare-and-set, clobber guard, idempotency | `ua-memory/src/save.rs` | the rules a pushed save must meet | save opens its own write transaction; delete and restore have no compare-and-set (D7) |
| Soft delete as a tombstone; restore | `ua-memory/src/lifecycle.rs` | a deleted note leaves a replica | restore clears one pointer and retires nothing (D4) |
| Supersession and its scope rule | `memory.md` §3 | the conflict record | a target with a successor is refused, naming it (D4, D7) |
| Scoped eligibility filter | `note.rs::Filter`, `memory.md` §3 | the fence | none |
| Governed call path | `ua-tools/src/registry.rs` (`Registry::call`, private `admit`) | admission of every pushed operation | admission is private and not reusable inside another transaction (D7) |
| Node registration, heartbeat, ownership gate | `families/nodes.rs`, `node_queue::owned_node`, `governance::claim_block` | transport and part of the revocation gate | an agent token does not identify a device (D8) |
| Durable claim operations | `node_queue/claim.rs` (`node_claim_ops`) | the idempotency pattern for pushed operations | none |
| Backup restore | `ua-cli/src/ops/backup.rs` | the restore fence hooks in here | `--revoke-sessions` leaves agent tokens intact (D9) |
| AES-256-GCM through RustCrypto | `docs/stack.md`, managed secrets | key wrapping on the node | none |

There is no Rust node client today (`ua-cli` has no node mode). The node half
of this design needs one, and the slice plan adds it.

## Topology

```
                         home hub (one per organization)
              +-----------------------------------------------------+
              |  memory (authoritative)      memory_sync_feed       |
              |  memory_sync_replicas        memory_sync_pages      |
              |  memory_sync_exposure        memory_sync_ops        |
              |  scoped Filter (§3)          restore fence          |
              +-------^-------------------^---------------------^---+
                      | pull / ack / push  |                     |
                      | agent token +      |                     |
                      | replica credential |                     |
              +-------+------+    +-------+------+    +---------+----+
              | laptop node  |    | cloud node   |    | second hub   |
              | replica R1   |    | replica R2   |    | replicas R3, |
              | (one agent)  |    | (one agent)  |    | R4 (one per  |
              +--------------+    +--------------+    | principal)   |
                                                      +--------------+
```

Every organization has exactly one **home hub**: the hub whose database
holds that organization's `memory` rows. Every other participant holds a
**replica**: a local, encrypted copy of what one principal may read, plus an
outbox of writes that principal made locally. Replicas talk only to the home
hub, never to each other. A second hub that hosts agents of an organization
homed elsewhere is, for that organization, a node: it registers as one and
holds one replica per principal it hosts.

## Decisions

Each decision names the alternative it rejects and why.

### D1. The unit of sync is the note's exported view, not an operation log

**State down.** The hub keeps an ordered change feed per organization. A feed
row records only *that* a note changed, never *how*. A pull ships each changed
note once, as its current **export** for the replica's principal (D3). Three
edits made between two pulls arrive as one revision.

**Intent up.** A write made on a node is queued as an operation carrying the
arguments the agent gave the tool (`memory_save`, `memory_delete`,
`memory_restore`, `memory_feedback`) and the view revision it was based on.
The hub admits it exactly as it would admit that tool call (D7) and runs it
through the memory domain's own write path. The node never ships a finished
row for the hub to store.

History (`memory_versions`) is not replicated. A replica holds current
exports only, and the replica schema has no version capture (D11).

**Rejected: an operation log both ways.** Every replica would have to
re-validate every operation against hub state it does not hold (memberships,
verified humans, settings), and intermediate states would reach replicas even
after a narrowing made them unreadable.

**Rejected: a CRDT over note fields.** Notes are prose; a field merge of two
concurrent edits to `content` produces text neither author wrote, silently.

**Rejected: replicating `memory_versions`.** It multiplies what a stolen
device exposes, and the hub purges versions (consolidation invalidation,
forget) in ways every replica would have to mirror exactly.

### D2. A note's identity is the hub-minted id inside its organization

The canonical identity of a note anywhere is `(home hub, org_id, note_id)`,
where `note_id` is minted by the home hub (`save.rs::new_note_id`). A replica
never invents a canonical id.

A note created on an offline node gets a **provisional id** `local:<uuidv7>`
valid only inside that replica. The create operation carries it. The hub
mints the real id and records the binding in the same transaction as the
note and the operation receipt (D7). Later operations in the outbox that
name the provisional id are resolved against that committed binding.

A forgotten id stays spent: `new_note_id` also refuses an id present in
`memory_sync_forgotten` (D10), so a forgotten id never names a new note.

The home hub's identity is `meta.hub_id` (Open questions, 6). A replica is
bound to one hub id and refuses a hub that answers with another.

**Rejected: node-minted canonical ids.** `memory.id` is unique across the
whole hub, so a node-chosen id that collides with another organization's note
would be refused, telling the node that the id exists: an existence oracle
across the boundary (organization.md §7). A node could also choose ids on
purpose.

**Rejected: content-addressed ids.** Every edit would change identity and
break supersession, evidence refs and links.

### D3. One export contract, both directions, with a scoped edit token

The **export** of note `n` for principal `p` is a fixed list of fields,
defined once in `ua-memory` (`export::view(n, p)`), used by the pull, by the
push's compare-and-set and by the acceptance tests. It is not `memory_get`'s
output: that output carries access and recall counters, the titles of linked
notes and the raw revision (`search.rs::compose`), each of which can change
when only hidden data changes.

| Group | Fields | Rule |
|---|---|---|
| Identity and scope | `id`, `org_id`, `visibility`, `team_id`, `owner_type`, `owner`, `owner_verified` | as stored |
| Content | `title`, `content`, `tags`, `epistemic`, `valid_from`, `valid_to`, `expires_at`, `salience`, `confidence` | as stored |
| Authorship and time | `author`, `updated_by`, `created_at`, `updated_at` | as stored |
| Links | `superseded_by`, `supersedes`, `contradicts`, `memory:` refs in `evidence` | only ids of notes `p` can see; a hidden id is removed (a hidden `superseded_by` becomes `null`) |
| Other evidence refs | `task:`, `run:`, `session:` and other kinds | kept only where `p` could read the named object through the hub, else removed |
| Graph edges | `memory_links` rows `extends`, `derives`, accepted and proposed `contradicts` | only edges whose two endpoints and asserting note `p` can see, as `{dst, rel, asserted_by, proposed}` |
| Ranking inputs | `feedback_helpful`, `feedback_not_helpful`, `feedback_stale`, `feedback_wrong`, `upvoted_count` | as stored; refreshed under D6's counter rule |
| Derived | `human_confirmed` (boolean), `summary_sources` (visible source ids, in source order) | computed from scoped rows; never feedback events or their actors |
| Excluded | `access_count`, `recalled_count`, `last_accessed`, `last_recalled_at`, linked notes' titles, `confidence_posterior`, versions, `Note::revision`, `source_host` | never sent |

`view_revision(n, p)` is `sha256:` over the canonical JSON of the export. It
is the only revision a node ever sees, and it is the **edit token** a push
names as its base.

**Hidden-only changes.** A change that is invisible to `p` (a hidden note
superseding or contradicting `n`, a hidden evidence ref, a change in a hidden
link's target) leaves `view_revision(n, p)` unchanged, so it causes no pull
entry and does not stale a base. An edit from `p` is applied against `n`'s
current stored state: fields the operation sets are replaced; fields `p`
cannot see (hidden links and refs) are preserved exactly as stored; for list
fields (`contradicts`, `evidence`) the operation's list replaces only the
visible part, and the hidden part is kept.

**Rejected: shipping `memory_get` output with link fields redacted.** The
raw revision and the linked titles still change with hidden data, which is
the side channel scoped recall rules out (`memory.md` §1, isolation is a
differential test).

### D4. A conflicting edit becomes a supersession record, resolved against the visible head

A pushed edit names `base` (a view revision of its target, or `{op:
<op_id>}`, the committed result of an earlier operation of the same replica).

1. **Find the head.** From the target, follow `superseded_by` while the
   successor is visible to the pusher. The last note reached is the
   **visible head** `h`. A hidden successor ends the walk (to the pusher the
   note is current, `memory.md` §3).
2. **Base is current** (`target = h` and `view_revision(h) = base`): apply the
   edit to `h` (D3's field rules).
3. **Base is stale**, or the target is no longer the head: create a
   **conflict note** `c` in one transaction:
   - fields: start from `h`'s current stored content fields, overlay the
     fields the operation set; scope fields are always `h`'s (so the
     supersession scope rule of `memory.md` §3 holds);
   - `tags` gain `sync:conflict`; `evidence` gains `memory:<target>` and
     `memory:<h>`, and the receipt records the stale base;
   - if `h` has no stored successor, `c` supersedes `h`; if `h` has a hidden
     stored successor, `c` does not supersede (one pointer per note) and
     instead records a proposed `contradicts` toward `h`;
   - a `sync_conflict` workbench entry for `(h, c)`.
4. **Authority.** The pusher needs the authority it needs online: superseding
   another owner's note is refused as online (`not_owner`). The refusal never
   names a successor the pusher cannot see; it says `not_current` without an
   id. (The online tool's own message at `save.rs`, which names the
   successor, is fixed for scoped recall in the memory lane; the sync path
   never uses it.)

Three edits from one base therefore produce the chain `t ← c1 ← c2`, each
listed for review, nothing lost; the same holds when both edits come from one
principal on two nodes.

**Resolution is atomic.** `memory_conflict_resolve` with `keep: <id>` (a new
choice for `sync_conflict` entries, in the workbench slice) runs in one
transaction against the current visible chain: the kept note's
`superseded_by` is cleared; every other note of that conflict chain gets
`superseded_by = <kept>`; the workbench entry closes. `memory_restore` alone
does not resolve a conflict: it clears one pointer and leaves the replacement
current too.

**Appends.** An append that changes only `content` (appended text) commutes
and applies to the visible head without a base check, in hub arrival order.
An append that also sets any other field takes a base like any edit.
**Deletes, restores and feedback** take a base; a stale one is refused
`sync_conflict`.

**Rejected: last writer wins by timestamp.** It loses one edit silently, and
it trusts node clocks.

**Rejected: three-way text merge.** Merged prose is text nobody wrote.

**Rejected: both versions current, unlinked.** Default search would return
two near-identical notes with nothing saying which is newer.

### D5. The home hub's commit order is the only order; operations are contiguous

- **Feed order.** `memory_sync_feed.seq` is assigned inside the write
  transaction that changes the note. It orders the hub's work and never leaves
  the hub (D6).
- **Timestamps come from the hub.** `created_at` and `updated_at` of a pushed
  write are stamped from `Config.clock` inside the hub's transaction. The
  node's time travels as `client_at`, kept in the receipt for diagnosis only.
- **Each replica's operations are contiguous.** An operation carries
  `op_seq`. The hub keeps `next_op_seq` per device and principal and applies
  only `op_seq = next_op_seq`; it advances by one in the same transaction as
  the operation (D7). A lower `op_seq` is a replay (stored receipt, or
  `op_replayed`); a higher one is refused `op_gap` and nothing applies. The
  hub never sorts a batch, so a later batch cannot skip a missing
  predecessor.
- **A permanent refusal is an outcome.** It is recorded as that operation's
  receipt and the sequence advances, so one refused write does not block the
  outbox. A retryable failure (approval pending, rate limit, `not_current`
  being resolved) does not advance; the batch stops there.
- **The replica's clock.** Local eligibility (expiry, default `as_of`) uses
  `replica_now = max(hub_as_of_last_pull + boottime_elapsed, high_water)`,
  where `boottime_elapsed` is measured with a clock that keeps counting
  through suspend (`CLOCK_BOOTTIME` on Linux, `mach_continuous_time` on
  macOS), and `high_water` is the largest `replica_now` the node has
  persisted. After a reboot the elapsed baseline is gone: the replica uses
  `max(wall clock, high_water)`, sets `clock_unverified`, and D12's
  fail-closed rules apply until the next successful pull. A wall clock set
  back therefore never resurrects an expired note.

**Rejected: hybrid logical clocks or version vectors.** Only the home hub
accepts writes; a single sequence is enough, and every extra clock is a field
a node could lie in.

### D6. Delivery is tracked per page; the fence is applied before every response

**Server-side positions.** A replica never sees a feed sequence, a
fingerprint or an epoch. The hub keeps them in `memory_sync_replicas` and
`memory_sync_pages`. The node holds only opaque, replica-bound tokens.

**Pages.** A pull answers with at most one new page. A page has a random
128-bit `page_id`, is recorded in `memory_sync_pages` with the replica, the
authority epoch it was built under and its entries `(note_id, kind,
view_revision)`, and is `issued`, `acked` or `invalidated`.

**Exposure.** `memory_sync_exposure (replica_id, note_id)` is every note the
hub has ever *issued* to the replica, in any page, that has not since been
withdrawn by an *acked* remove or forget. It is written in the transaction
that issues the page, before the response leaves. Exposure is "may hold",
and it is never pruned while the replica exists.

**Building a page.** Immediately before each response (including after a
long-poll wait), inside one read of current state, the hub:

1. revalidates the caller (D8) and the restore fence (D9);
2. if the authority epoch changed since the replica's last acked page,
   marks every `issued` page of the replica `invalidated` and any staged
   snapshot generation void (D8);
3. computes entries from current authority only:
   - an **upsert** for each visible note whose export differs from what the
     last acked page recorded for it (or that no acked page holds);
   - a **remove** for each note in exposure that is no longer visible or no
     longer eligible (deleted, expired, outside the replica's tiers);
   - a **forget** for each note in exposure that is in
     `memory_sync_forgotten` (D10);
4. if there are entries, records and returns the page; if there are none,
   returns an empty answer whose shape and fields do not depend on hidden
   data (`{entries: [], more: false, as_of}`).

**A retry is rebuilt, never replayed.** A pull that repeats an unacknowledged
`page_id` gets that page again only if its replica, epoch and every entry
still hold under current authority. Otherwise the page is invalidated and a
new one is built. So a team removal or a tier downgrade between two attempts
never resends text the replica may no longer read.

**Acknowledgement.** `ack {page_id}` (also accepted inside the next pull) is
accepted only for an `issued`, non-invalidated page of the same replica, and
only for the oldest such page. On acceptance the hub records the page's
upserts as the replica's acked state and drops its removes and forgets from
exposure. A lost ack is harmless: the page stays `issued`, its notes stay in
exposure, and the next pull either re-delivers it or, if it was invalidated,
recomputes removals against exposure, which still contains every note the
lost page carried. An ack for an invalidated page is refused
`page_invalidated`; the node keeps its local state and pulls again, and the
next page, built under current authority against exposure, removes anything
the replica may no longer hold.

**Authority changes.** The epoch for an organization is bumped in the same
transaction as anything that can change a visible set or an export without a
feed row for the note itself: a team membership, an organization membership
or role, the organization's status, the principal's lifecycle, a policy file
reload, the organization's `memory_replicas` setting, and a change to any
note's scope or links (which can change other notes' exports). The epoch is
per organization, so a hidden note's scope change also bumps it; the cost is
a full comparison, whose result for a principal who cannot see that note is
empty, and an empty result is indistinguishable from no change.

**Expiry has no feed row.** A note's `expires_at` passes without a write. The
page builder also selects exposure notes with `expires_at` in `(last acked
page's as_of, now]` and removes them.

**Counter refresh.** A change only to the ranking-input counters writes a
feed row, but the page builder ships counter-only differences for a note at
most once per `memory_sync_counter_refresh_s` (default 3600) per replica.

**No change signal outside the page.** The heartbeat carries no memory hint.
A node long-polls `memory_sync_pull` (up to 30 seconds). The wait ends early
only when the page that would be built is non-empty; a hidden-only change
wakes the builder internally, finds nothing, and keeps waiting until the same
deadline, so neither the response nor its timing changes.

**Rejected: shipped set updated on issue.** A lost page would then be
recorded as held and never resent.

**Rejected: shipped set updated only on ack, with removals computed from it.**
A page applied by the node whose ack was lost would leave notes the hub never
asks the node to remove. Exposure closes that gap.

**Rejected: a global cursor with a fingerprint.** The global sequence advances
with other principals' and other organizations' writes, and the fingerprint
names a note id and a time, so the cursor itself would leak activity.

### D7. Pushed writes run through governed admission, in one transaction with their receipt

**Admission.** Each operation is admitted as a call of its own tool name
(`memory_save`, `memory_delete`, `memory_restore`, `memory_feedback`) by
`Registry::admit_for_sync`, a new public entry point that runs the same
checks `Registry::call` runs through its private `admit`: profile, grant,
policy file, approval gate and rate reservation, with the pusher's caller.
An operation that needs an approval returns `approval_required` with the
approval id and does not advance the sequence; the retry after approval
passes. Each admitted operation is recorded in `tool_calls` under its tool
name with `via = memory_sync_push`. There is no direct domain call that
skips this.

**Order of checks per operation**, so no answer depends on hidden data:

1. device and principal (D8) and the restore fence (D9);
2. `op_seq` against `next_op_seq` (D5);
3. a stored receipt for `(device, principal, op_id)`: it is replayed only if
   the payload hash matches (else `op_id_reused`, revealing nothing), and
   replayed through the current scope: ids and revisions in it the pusher
   can no longer see are removed;
4. admission (above);
5. every referenced id (target, `supersedes`, `contradicts`, `memory:` refs)
   resolved under the current scope; an invisible or forgotten id is the same
   `not_found` as a missing one;
6. the write.

**One transaction.** The memory lane adds a transaction-aware write path,
`ua_memory::tx::{save_in, delete_in, restore_in, feedback_in}`, each taking a
caller-supplied write transaction. Delete, restore and feedback gain a
compare-and-set on the view revision. The sync push opens one write
transaction per operation and commits together: the mutation, the feed row,
the receipt (with the payload hash and the outcome), the provisional-id
binding, the dependent-base resolution (`{op: <op_id>}` becomes that receipt's
committed view revision) and `next_op_seq + 1`. A crash before commit leaves
nothing; a crash after commit leaves the receipt, so the retry replays it.
Embedding vectors are not computed inside this transaction; the maintenance
backfill embeds pushed notes (`memory.md` §2).

**Receipts are keyed by device and principal**, `(org_id, node_id, agent_id,
op_id)`, not by replica, so they survive a replica being re-opened after a
restore (D9).

**Rejected: calling the tool through `Registry::call` per operation.** Each
call opens its own transaction, so the receipt and the sequence advance could
not commit with the mutation.

**Rejected: a dry verdict before a direct domain call.** Approval and rate
reservation are separate from a verdict, so the write would run without them.

### D8. Transport: the device plane, a replica credential, resumable pages

Five device-plane tools, registered like `node_claim` and reached only through
`Registry::call`, each with a route under `/api/node/memory/`:

| Tool (route) | What |
|---|---|
| `memory_sync_open` (`open`) | Enable a replica for `(node_id, agent_id)`. The first call parks a one-time human approval bound to the node id, the principal and the tiers the organization allows (D13). The approved retry returns `replica_id`, the **replica credential** (once), and `recovery_generation`. |
| `memory_sync_pull` (`pull`) | `{ack?, page_id?, snapshot?, wait_s?}`. One page under D6, or the next snapshot page. Returns `page_id`, entries, `more`, `as_of` and the principal context (D12). |
| `memory_sync_ack` (`ack`) | `{page_id}`, under D6. |
| `memory_sync_push` (`push`) | `{recovery_generation, ops: [{op_id, op_seq, kind, base, args, client_at}]}`, under D5 and D7. `mode: reconcile` asks for stored outcomes of `op_id`s without applying anything. |
| `memory_sync_status` (`status`) | Authenticated by the replica credential alone. Returns only `{state: active | revoked | fenced}` for that replica. |

**The replica credential.** `uar_` plus 32 random bytes, returned once and
stored as a SHA-256 hash, bound to `(org_id, replica_id, node_id, agent_id)`.
Every call except `status` needs both the agent's token and the replica
credential. The node keeps the credential in its keystore beside the wrapped
data key (D11). The agent token says who; the replica credential says which
device holds the replica. A revoked replica keeps its hash row with state
`revoked`, so `status` can tell a holder that it is revoked.

**Revalidation.** The full check runs inside the transaction (or the read)
that serves each call, after any long-poll wait and again inside every push
write: the node row exists with that `node_id`, is not retired and is owned by
`agent_id`; `governance::claim_block` passes for the agent; the token is valid;
the replica is active and its credential matches; the organization is active.
Any failure refuses the call and records the replica `revoked` with the
reason, except a token failure caught by the HTTP adapter before the handler
runs.

**Locking on the node.** Any `401` or `403` from a sync route locks the
replica at once: no local reads, no new local writes. The node then calls
`status` with the replica credential:

- `revoked`: destroy the replica (D11);
- `active` (the agent token is the problem) or `fenced`: stay locked; retry
  with backoff; unlock only after a successful authenticated pull;
- no answer: stay locked; the unlock lease (D11) bounds how long the files
  remain.

Revocation causes: retiring, forgetting or reassigning the node, retiring or
forgetting the agent, revoking its token, removing its membership, suspending
the organization, narrowing the organization setting to `off`, an operator's
`coordination_manage memory_replica_revoke`, and a restore (D9). A revoked
replica never resumes; a later enable is a new replica behind a new approval.

**Pages and sizes.** A page holds at most 200 entries and 256 KiB of export
text. A note larger than a page is sent **framed**: its export in parts
`{note_id, view_revision, part, of}` over consecutive pages, staged and
applied only when every part of that view revision has arrived; a page
invalidated mid-note discards the staged parts. Exports over
`memory_sync_max_note_bytes` (default 8 MiB) are sent as a stub (`id`,
scope, `title`, `too_large: true`); the full text is read online.

**Snapshots.** A full resync builds a new local generation:

1. the hub records the feed position `w0` at snapshot start and a
   `snapshot_id` bound to the replica and the current epoch;
2. it walks the visible set in `memory.seq` order with a keyset token, as
   ordinary pages marked with the snapshot id (each issue adds to exposure);
3. at the end of the walk it records `w1`, and catches up the feed from `w0`
   to `w1`, so every change during the walk is re-exported;
4. the generation becomes live on the node only when catch-up reaches `w1`;
   its state then equals the hub's at `w1`.

An authority change voids the snapshot id; the node discards the staged
generation (deleting its file and key) and starts again. A snapshot whose
size would pass `memory_sync_max_replica_bytes` (default 512 MiB) fails as a
whole with `replica_too_large`; the old generation, if any, and the outbox
are kept.

**Retention.** Feed rows are kept for `memory_sync_retention_days` (default
30). A replica whose last acked page is older needs a snapshot. Exposure,
forget rows and receipt high-water marks are kept for the replica's lifetime
(forget rows forever, D10).

**Feature negotiation.** `memory_sync_v1` in `hub_features` and
`node_features`; neither side syncs without both.

**Rejected: a separate sync protocol** (WebSocket, gRPC, gossip). Each needs
its own authentication and revocation, and usually an inbound port.

**Rejected: pages as node queue items.** An item needs a human approval to
queue and ends in a receipt; a memory page is not work.

**Rejected: database replication** (for example Litestream). It copies every
organization with no fence.

**Rejected: the agent token alone.** It identifies the agent, not the device:
`owned_node` checks that a *named* node belongs to the agent, so any holder of
the token could present any of that agent's node names.

### D9. A restore fences sync until authority and erasure are reapplied

A restored database can bring back active replicas, valid credentials, wider
scope, forgotten text and older receipt floors. `ua restore --revoke-sessions`
does not revoke agent tokens (`backup.rs`). So:

- **Recovery generation.** `meta.recovery_generation` starts at 1. The hub
  also writes `(recovery_generation, feed high-water seq)` to a small file
  outside the database, `<ua home>/sync-generation`, after each commit batch.
- **Detecting a restore.** `ua restore` increments the generation and sets
  `meta.sync_fenced = 1`. On start, `ua serve` also sets the fence if the
  database's generation or feed high-water is behind the file's (a raw copy
  over the live database).
- **While fenced**, every sync call except `status` answers `sync_fenced`;
  `status` answers `fenced`.
- **Unfencing** is `ua memory sync reconcile` on the hub host, which in one
  transaction:
  1. revokes every replica and every replica credential (reason `restore`),
     so nothing restored can sync without a new approval;
  2. reapplies the **erasure journal** (D10): every forget recorded after the
     backup is applied again, and its id marked spent;
  3. clears the fence and records a ledger event with counts only.
- **Pushes bind to the generation.** A push names `recovery_generation`; a
  mismatch is `sync_fenced`. A node with operations sent but unanswered marks
  them `uncertain`; after re-opening it first calls `push` with `mode:
  reconcile`. Receipts are keyed by device and principal (D7), so a push
  committed before the backup is found and not applied twice; one committed
  after the backup is absent and is applied once.

Authority rolled back by the restore itself (a membership or token the
restore brought back) is the restore's concern for the whole hub, not sync's;
sync only guarantees that nothing reaches a device again without a fresh
approval under the post-restore state and that forgotten text stays gone.

**Rejected: rotating a feed id only.** It repairs the pull position and
nothing else: restored replicas, credentials and forgotten text would all be
live again.

### D10. Deletes leave a replica; `forget` is terminal everywhere

- **Soft delete** (`memory_delete`). The hub keeps the tombstone; the note is
  no longer eligible, so pages remove it from exposure holders. The replica
  never holds tombstone text, which quotes the old title and content
  (`note::tombstone_block`). A restore makes it eligible again.
- **Forget** (`memory_forget`, a memory-domain tool, Open questions 4). For
  the note's owner or a human `org_admin` who can see it, always behind a
  one-time human approval. In one transaction it:
  1. writes `memory_sync_forgotten (org_id, note_id, forgotten_at)`;
  2. deletes the `memory` row, so `ON DELETE CASCADE` removes versions,
     vectors, chunks, entities and links, the FTS delete trigger removes the
     index entry, and the consolidation invalidation trigger purges any
     summary built from it (`memory.md` §4);
  3. deletes any version rows the capture trigger wrote earlier in the same
     transaction, so no clearing write leaves history behind;
  4. appends the id to the **erasure journal**, an append-only file outside
     the database (`<ua home>/erasure.journal`, ids only, fsynced before
     commit returns), which D9 replays after a restore;
  5. writes an id-only ledger event.
- **Terminal on every path.** Every id resolution in the memory domain
  (save targets and links, get, restore, feedback, idempotency replay,
  `new_note_id`) treats a forgotten id as `not_found`. Forget rows are never
  pruned.
- **Reaching every copy.** Pages send a forget to every replica whose
  exposure holds the id, and only to those (D6); exposure is not pruned, so a
  forget after an ack and after feed pruning still reaches it. A push that
  references a forgotten id gets `not_found` with `purge: [<id>]`, telling
  the node to remove it from its outbox and replica, so outbox copies are
  reconciled even when the replica never held the note.
- **On the replica.** Applying a forget deletes the row, its FTS entry, its
  vectors, its framed parts and staged generation copies, and outbox
  operations that name it; then runs FTS5 `optimize` (merging away deleted
  segment data), `PRAGMA secure_delete = ON` writes, and a WAL checkpoint
  with `TRUNCATE`. A staged generation that may hold it is discarded.

**What forget cannot promise.** It withdraws the note from the hub and from
every replica that syncs again. A node that never syncs again keeps what it
held until it is wiped; revocation and the unlock lease (D11) bound that. The
hash-chained ledger keeps the `title` and `tags` that `agent.memory.saved`
recorded for an `org` note before the forget (`save.rs`); forget cannot
rewrite a chained ledger. The `memory_forget` result states both limits.

**Rejected: shipping soft-delete tombstones.** They quote the deleted text.

**Rejected: sending forget ids to every replica.** It would reveal that a note
with that id existed to replicas that could never see it.

### D11. A replica is encrypted at rest and owned by one OS user

- **Files.** One database per replica generation,
  `<ua home>/replicas/<replica_id>/<generation>.db`, mode `0600`, directories
  `0700`. A replica is never `ATTACH`ed to a hub's own database, so a second
  hub's own organizations and `MemoryRepo` never reach it.
- **Replica schema.** The memory schema parts **without** version capture: the
  `memory` table, FTS and its triggers, the vector and chunk tables and the
  link and entity tables, plus replica metadata and the outbox. No
  `memory_versions` table exists on a replica.
- **Encryption.** Whole-file encryption (database, WAL and FTS) with SQLCipher
  and a per-generation random 256-bit key. There is no plaintext mode: with no
  key or no encryption support, the node refuses to enable sync and
  `system_doctor` reports `DEGRADED`.
- **Keys.** Each data key is stored only wrapped (AES-256-GCM, associated data
  `hub_id, org_id, agent_id, replica_id, generation`) by a key-encryption key
  in the operating system's keystore, created **non-synchronizable** so it is
  not copied to other devices or a cloud keychain. Where no keystore exists, a
  key file under `<ua home>/keys/` (mode `0600`) is accepted with
  `system_doctor` `DEGRADED`. Key files and replica files are excluded from
  `ua backup`. The key is never derived from the agent token.
- **Unlock lease.** After `memory_sync_unlock_lease_days` (default 30) without
  a successful pull, measured on D5's replica clock, the node refuses to open
  the replica. This is software-enforced: someone holding both the disk and
  the keystore can bypass it. It is not erasure.
- **Destroy.** On `revoked`, on disabling sync, on node forget, and on every
  discarded generation: delete the wrapped key first, then the file. Without
  the key, any copy of the file is unreadable.

**Rejected: field encryption with a plaintext index.** FTS5 needs plaintext
terms, and the index is most of what a stolen file reveals.

**Rejected: full-disk encryption alone.** Cloud VMs and shared build machines
often run unlocked and multi-user.

**Rejected: a key derived from the agent token.** Token theft would become data
theft, and rotation would lose the replica.

### D12. The vault and `context_pack` consume synced memory through the same code

**On the hub nothing changes.** A pushed write is an ordinary hub note once
applied.

**Principal context.** Each pull carries the context local filters need,
computed by the hub under current authority: `team_ids` of the principal, the
agent ids that hold seats in those teams (`team_agents`), the principal's
profile name, and for each item currently claimed by this node with a task,
that task's owning team (`task_teams`). It is part of the page and is
replaced, not merged, on each ack.

**`context_pack` on a node.** The replica runs the same `Filter`, ranker,
graph leg (over the shipped graph edges, D3) and pack builder, scoped to the
replica's principal and context. Parity with the hub holds **for equivalent
inputs**: the hub pack for the same principal, computed with the replica's
tier restriction (D13), the same vector identity (or lexical-only on both
sides when the node has none), the same counter snapshot and the same `as_of`.
The pack adds `replica_as_of` and `stale: true` when the last pull is older
than `memory_sync_stale_after_s` (default 300).

**Fail closed on injection.** Hook-delivered text (`memory.md` §6) is limited
to notes owned by a verified human or by an agent seated in the caller's team.
On a replica that second class needs `team_agents` and, for a task, its
`task_teams` entry. When either is missing, the pack is `stale`, or the clock
is `clock_unverified` (D5), the replica injects only verified-human-owned
notes, and lists the rest by id and title as escaped text.

**Session credentials offline.** A node serving an ACP session from the
replica applies `memory.md` §3's session-grant narrowing locally (notes with
that task's `task:` evidence ref, no overwrite or supersede), the
`acp-session` profile's tool list compiled into the binary, and ends the
session's local reads at the earliest of the credential's `expires_at` (known
from the mint), the item's receipt or cancel on the node, and replica lock.
Revocation of a session credential while the node is offline is not visible
until it reconnects; the credential's own expiry bounds it.

**Counters.** Access and recall counts from local reads stay local and are not
pushed (Open questions, 8).

**Vectors.** Not shipped in v1 (Open questions, 5). A replica embeds locally
when its node has the hub's vector identity; otherwise it is lexical-only.

**The vault.** The vault is hub-scoped and reached only in `'default'`
(`memory.md` §3). Synced notes reach it only through the hub, by the same
tools and rules. A node never writes replica notes into a local vault or any
other plaintext file. `[[wikilinks]]` stay text on a replica.

**Rejected: a separate offline ranker or pack builder.** Two implementations
drift, and every isolation test would be written twice.

### D13. Sync is off until an organization owner turns it on

- organization setting `memory_replicas`: `off` (column default, and the
  value for every organization including `'default'` at migration), `org`, or
  `all` (also `team` and the principal's own `private` notes); changed only
  through `org_settings_update` by an `org_owner`, ledgered, an authority
  change (D6);
- hub setting `memory_sync_enabled` (default `false`);
- a one-time human approval per replica at `memory_sync_open`, bound to the
  node id, the principal and the tier value when approved. Narrowing the
  setting shrinks every replica on its next page; widening needs a new
  approval per replica; `off` revokes.

## Data flow

```
 NODE (replica R, principal P)                     HOME HUB (org O)
 ----------------------------------                --------------------------------------
 agent saves locally
   -> outbox op {op_id, op_seq, base,
      args}; pending row (P only)
 push ------------------------------------------> memory_sync_push
                                                    device + principal + fence check
                                                    per op, one write tx:
                                                      op_seq == next? (else gap / replay)
                                                      stored receipt? -> replay via scope
                                                      admit_for_sync(tool, args)
                                                      resolve refs in scope (forgotten
                                                        -> not_found + purge)
                                                      visible head h, base current?
                                                        yes -> write h
                                                        no  -> conflict note c
                                                      receipt + binding + feed row
                                                        + next_op_seq + 1, commit
                                  <-------------- outcomes
 bind local: ids, drop pending,
 keep refusals for the agent

 pull {ack?} (long-poll) -----------------------> memory_sync_pull
                                                    [wait until page non-empty or deadline]
                                                    revalidate device, principal, fence
                                                    epoch changed? invalidate issued
                                                      pages, void snapshot
                                                    build page from current authority:
                                                      upserts (export differs from acked)
                                                      removes (exposure, not visible /
                                                        expired / outside tiers)
                                                      forgets (exposure, forgotten)
                                                    record page + exposure, then answer
                                  <-------------- {page_id, entries, more, as_of,
                                                   principal context}
 one local tx: apply page,
 secure-delete removed/forgotten
 ack {page_id} ---------------------------------> accept only oldest issued page of R
                                                  -> acked state; drop withdrawn from
                                                     exposure
 auth failure -> lock; status (replica cred) ---> {active | revoked | fenced}
```

## Schema

### Hub parts

Split by what each part depends on. Every table is a tenant table with
`org_id NOT NULL` and the generated organization triggers of the
organization doc; every replica-scoped table also gets a **parent fence**: a
trigger refusing a row whose `org_id` differs from its replica's.

**`memory.sync.v1`** (after `organization.v1` on `memory`):

```sql
CREATE TABLE IF NOT EXISTS memory_sync_feed (
    seq     INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id  TEXT NOT NULL,
    note_id TEXT NOT NULL,
    kind    TEXT NOT NULL CHECK (kind IN ('change','counters','forget')),
    at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS memory_sync_feed_org ON memory_sync_feed (org_id, seq);
CREATE TABLE IF NOT EXISTS memory_sync_authz (
    org_id TEXT PRIMARY KEY,
    epoch  INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS memory_sync_forgotten (
    org_id       TEXT NOT NULL,
    note_id      TEXT NOT NULL,
    forgotten_at TEXT NOT NULL,
    PRIMARY KEY (org_id, note_id)
);
-- feed triggers on memory for the columns that exist in memory.v1 and
-- organization.v1: AFTER INSERT; AFTER UPDATE when any exported content,
-- link or validity column changes ('change') or only a ranking counter
-- changes ('counters'); AFTER DELETE. Counter-only writes of access and
-- recall counts produce no row.
```

`meta.hub_id`, `meta.recovery_generation` and `meta.sync_fenced` are written
by the same part.

**`memory.sync.scope.v1`** (after `memory.scope.v1`): adds the scope columns
(`visibility`, `team_id`, `owner_type`, `owner`, `owner_verified`) to the feed
update trigger, and bumps `memory_sync_authz.epoch` on any change to a scope
or link column.

**`memory.sync.links.v1`** (after `memory.links.v1`): feed rows and epoch
bumps on `memory_links` changes (the exported graph edges).

**`memory.sync.feedback.v1`** (after `memory.episodes.v1`, which creates
`memory_feedback_events`): a feed row for the note on each insert, for
`human_confirmed`.

**`memory.sync.authz.v1`** (after `organization.v3` and the lifecycle
tables): epoch bumps on `team_members`, `org_memberships`, `orgs.status`,
`orgs.memory_replicas` and agent lifecycle rows; the policy reload bumps it in
code.

**`memory.sync.replicas.v1`** (after the stable node id):

```sql
CREATE TABLE IF NOT EXISTS memory_sync_replicas (
    replica_id       TEXT PRIMARY KEY,          -- hub-minted UUIDv7
    org_id           TEXT NOT NULL,
    node_id          TEXT NOT NULL,
    agent_id         TEXT NOT NULL,
    status           TEXT NOT NULL CHECK (status IN ('active','revoked')),
    tiers            TEXT NOT NULL CHECK (tiers IN ('org','all')),
    credential_sha   TEXT NOT NULL,
    approval_id      TEXT NOT NULL,
    feed_pos         INTEGER NOT NULL DEFAULT 0,  -- never sent
    acked_epoch      INTEGER NOT NULL DEFAULT 0,  -- never sent
    snapshot_id      TEXT,
    last_ack_at      TEXT,
    revoked_at       TEXT,
    revoked_reason   TEXT,
    created_at       TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS memory_sync_replicas_live
    ON memory_sync_replicas (org_id, node_id, agent_id) WHERE status = 'active';
CREATE TABLE IF NOT EXISTS memory_sync_pages (
    org_id      TEXT NOT NULL,
    replica_id  TEXT NOT NULL REFERENCES memory_sync_replicas(replica_id),
    page_id     TEXT NOT NULL,
    epoch       INTEGER NOT NULL,
    snapshot_id TEXT,
    entries     TEXT NOT NULL,                    -- [(note_id, kind, view_revision)]
    status      TEXT NOT NULL CHECK (status IN ('issued','acked','invalidated')),
    issued_at   TEXT NOT NULL,
    PRIMARY KEY (replica_id, page_id)
);
CREATE TABLE IF NOT EXISTS memory_sync_acked (
    org_id        TEXT NOT NULL,
    replica_id    TEXT NOT NULL REFERENCES memory_sync_replicas(replica_id),
    note_id       TEXT NOT NULL,
    view_revision TEXT NOT NULL,
    PRIMARY KEY (replica_id, note_id)
);
CREATE TABLE IF NOT EXISTS memory_sync_exposure (
    org_id     TEXT NOT NULL,
    replica_id TEXT NOT NULL REFERENCES memory_sync_replicas(replica_id),
    note_id    TEXT NOT NULL,
    PRIMARY KEY (replica_id, note_id)
);
CREATE TABLE IF NOT EXISTS memory_sync_ops (
    org_id       TEXT NOT NULL,
    node_id      TEXT NOT NULL,
    agent_id     TEXT NOT NULL,
    op_id        TEXT NOT NULL,
    op_seq       INTEGER NOT NULL,
    payload_sha  TEXT NOT NULL,
    local_id     TEXT,                            -- 'local:<uuidv7>' for a create
    note_id      TEXT,
    outcome_json TEXT NOT NULL,
    client_at    TEXT,                            -- diagnosis only
    applied_at   TEXT NOT NULL,
    PRIMARY KEY (org_id, node_id, agent_id, op_id),
    UNIQUE (org_id, node_id, agent_id, op_seq)
);
CREATE TABLE IF NOT EXISTS memory_sync_op_seq (
    org_id      TEXT NOT NULL,
    node_id     TEXT NOT NULL,
    agent_id    TEXT NOT NULL,
    next_op_seq INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (org_id, node_id, agent_id)
);
```

Receipt rows below `next_op_seq` may be pruned after the retention window;
`next_op_seq` itself is never lowered, so a pruned operation's replay is
`op_replayed`, never applied.

### Replica (node)

The replica schema of D11, plus `replica_meta` (hub id, replica id,
generation, `recovery_generation`, last acked page, `as_of`, `high_water`,
principal context) and `outbox (op_seq, op_id, kind, base, args, state
CHECK (state IN ('pending','sent','uncertain','refused')), outcome)`.

## Threat cases

| # | Threat | Defence | Acceptance |
|---|---|---|---|
| T1 | **A revoked node keeps asking**, including with a copied agent token. | Replica credential plus agent token on every call; full revalidation inside each serving transaction, after long polls and inside every push write; replica revoked on any failure; `status` tells a holder it is revoked; lock on any auth failure (D8). | 5, 6 |
| T2 | **A node of organization A asks for B's data**, by ids, a replica id or a token taken from B. | No request carries an organization; replica credential and token must both bind to the same replica; ids resolve only under the caller's scope with one `not_found` (D7, D8). | 9 |
| T3 | **Replay of old revisions or old operations.** | Contiguous `op_seq`, receipts bound to the payload hash, `op_replayed` below the floor (D5, D7); bases are view revisions checked against the visible head (D4); pages are rebuilt, not replayed (D6). | 3, 4 |
| T4 | **Retry after an authority change.** A team removal or tier downgrade between a page and its retry. | Epoch change invalidates issued pages; every response is built under current authority; removals come from exposure (D6). | 16 |
| T5 | **Clock skew, suspend and reboot.** | No node clock orders or stamps; replica clock from hub time plus a suspend-aware elapsed clock, with a persisted high-water mark; `clock_unverified` after reboot fails injection closed (D5, D12). | 12 |
| T6 | **Hidden activity through sync metadata**: cursors, fingerprints, page shape, long-poll timing, revisions. | Positions and epochs stay on the hub; opaque page ids; export and view revision exclude hidden data; empty answers are identical; long polls end early only for a non-empty page (D3, D6). | 8, 17 |
| T7 | **A note leaks through a link or an error.** | Export removes hidden link ids; refusals never name hidden notes (`not_current` without an id); receipts are replayed through current scope (D3, D4, D7). | 8 |
| T8 | **Sync bypasses tool policy.** | `admit_for_sync` runs profile, policy, approval and rate checks per operation, recorded as the tool (D7). | 18 |
| T9 | **A backup restore rolls back revocations, forgets or floors.** | Recovery generation and fence; reconcile revokes every replica and replays the erasure journal; receipts keyed by device and principal; uncertain operations reconciled (D9). | 11 |
| T10 | **A forgotten note survives or comes back.** | Terminal ids on every path; hard delete plus version scrub; exposure-based delivery after ack pruning; `purge` on push for outbox copies; erasure journal across restores; replica purge across FTS segments, WAL, staged generations and outbox (D10). | 7 |
| T11 | **A stolen device.** | Encrypted generations, non-synchronizable keystore keys, no plaintext copies, files excluded from backup (D11). | 13 |
| T12 | **A second hub reads a replica as its own data.** | Separate files, never attached (D11). | 10 |
| T13 | **Load abuse.** | At most two open long polls per node; page, framing and push caps; replica size cap; per-operation rate reservation (D7, D8). | 14 |

## Acceptance

The harness runs **two hubs and one node in one process**:

- **Hub H1** is the home of organizations A and B.
- **Hub H2** hosts agent `cloud-1` of A and agent `cloud-2` of B (one replica
  each) and has an organization of its own.
- **Node N** runs agent `laptop-1` of A with one replica.

Each participant has its own temporary home and injected clocks (wall and
elapsed). They talk through the real HTTP routes (the `axum` router called in
process) behind a seeded fault layer that can drop a request, drop an answer
after commit, delay, duplicate, reorder and partition.

1. **Propagation.** A note saved on N offline reaches H1 on reconnect and
   `cloud-1`'s replica within one sync interval (`memory_sync_interval_s`,
   default 60, the node's pull period); `cloud-2` never receives it.
2. **Conflict, three edits.** N, `cloud-1` and N again (two outbox
   operations) edit one note from the same base while partitioned. After
   reconnect: one edit is applied, the others form the chain `t ← c1 ← c2`,
   all texts readable, each listed for review; the same with one principal on
   two nodes; with a hidden successor on the target, the conflict note records
   a proposed contradiction and names no hidden id; `keep` resolves the chain
   atomically and leaves exactly one current note.
3. **Lost answers.** A push whose answer is dropped after commit, retried,
   creates one note; a lost pull answer is re-delivered or rebuilt; applying a
   page twice changes nothing; a lost ack leaves every carried note in
   exposure.
4. **Replay.** A stored operation replays its receipt; the same `op_id` with
   another payload is `op_id_reused`; an operation below the floor after
   receipt pruning is `op_replayed`; an `op_seq` gap applies nothing; an ack
   for another replica's page, an invalidated page or not the oldest issued
   page is refused.
5. **Revocation.** Each cause in D8 stops the next call; N locks on the first
   `401`/`403`, learns `revoked` from `status`, and destroys its files and
   keys; a revoked replica id never works again. Done when a revoked node
   stops receiving within one sync interval.
6. **Lock and lease.** With the agent token revoked at the adapter, N locks,
   `status` says `active`, N stays locked and serves nothing; with no hub
   reachable for longer than the lease, N refuses to open.
7. **Delete and forget.** A soft-deleted note leaves every replica and returns
   on restore, with no tombstone text on any replica. A forget: reaches every
   replica in exposure, including one whose ack and feed rows were pruned;
   reaches none outside exposure; leaves no text in the replica file, WAL, FTS
   segments, staged generation or outbox (scanned page by page with the key);
   leaves no hub version rows; makes every path answer `not_found`; a pending
   edit naming it gets `purge`; an id never names a new note.
8. **Scope and hidden-only invisibility.** Narrowing, widening, a team removal
   and a hidden successor behave as in D6 and D3. **Differential:** after
   quiescence each replica holds exactly the ids `memory_list` returns its
   principal, and each export equals the normalized `memory_get` output
   (counters, linked titles, posterior and raw revision removed, hidden links
   removed). Inserting, editing, superseding, contradicting, linking and
   forgetting hidden notes (B's, another owner's `private`, another team's
   `team`, notes sharing terms and entities) changes no page, entry, page
   count, view revision, empty-answer byte and no long-poll return time
   bucket that any replica observes.
9. **Cross organization.** `cloud-2` never receives an A note; a B id in a push
   from N is `not_found`, identical to a missing id; A's replica id or
   credential with B's token is refused without revealing the replica.
10. **Second hub isolation.** H2's own search and packs return none of the
    replica notes, and its replicas contain none of H2's own notes.
11. **Restore.** H1 restored from a backup taken (a) before a replica
    revocation, (b) before a forget, (c) before a committed push whose reply
    was lost, and (d) after that push: H1 starts fenced; every sync call is
    `sync_fenced`; reconcile revokes every replica and re-forgets the note;
    re-opened replicas resync; the forgotten text appears nowhere; the
    uncertain push is applied exactly once in (c) and found as already applied
    in (d); a raw database copy without `ua restore` is fenced too.
12. **Clock.** N two days ahead and behind changes no stored timestamp, order
    or conflict outcome; a suspend counts toward expiry and the lease; after a
    simulated reboot with the wall clock set back, an expired note stays
    expired and injection is fail-closed until a pull.
13. **Encryption and packs.** No title or content appears in replica bytes; a
    wrong key fails to open; no key refuses enablement with `DEGRADED`; the
    keystore entry is non-synchronizable; `ua backup` contains no replica or
    key file. `context_pack` on N equals H1's pack for `laptop-1` under
    equivalent inputs (D12); with `team_agents` missing or `stale`, injection
    falls back to verified-human-owned notes; an offline session read sees only
    its task's notes and stops at the credential's expiry.
14. **Limits, framing and snapshots.** A pull loop is held to its long-poll
    budget; an oversized push is refused before anything applies; a 1 MiB note
    arrives framed and is applied only when complete; a 9 MiB note arrives as a
    stub; a snapshot interrupted twice, and one voided by an authority change,
    never serves a partial generation; a snapshot over the size cap fails as a
    whole and keeps the old generation and the outbox; writes during a snapshot
    are present after catch-up.
15. **Convergence.** For random interleavings of writes on all three
    participants, partitions, authority changes and the faults above (a
    property test with a recorded seed), after a fault-free quiescent sync
    every replica equals H1's export for its principal, and every write is
    applied, recorded as a conflict, or refused with a recorded outcome.
16. **Retry after authority change.** A page carrying a `team` note is issued,
    its answer dropped; `laptop-1` is removed from the team; the retry carries
    no text of that note and a remove for it; the same for a tier downgrade
    from `all` to `org` and for a snapshot page.
17. **Long-poll and empty answers.** With only hidden changes occurring, a
    pull waits to its deadline and returns the same bytes as with no change.
18. **Admission.** With the policy file denying `memory_save` to `laptop-1`, a
    pushed save is refused like the tool; with `memory_save` in
    `approval_tools`, it returns `approval_required` and applies only after
    approval; a rate-limited push stops the batch without advancing the
    sequence; every applied operation has a `tool_calls` row under its tool.

## Slice plan

Each slice is one PR. Code starts only after this revision's two reviews.

| Slice | What | Depends on |
|---|---|---|
| S0 | This document, two independent reviews | none |
| S1 | `memory.sync.v1`: feed (memory.v1 and `org_id` columns only), `memory_sync_authz`, `memory_sync_forgotten`, `meta.hub_id`, retention. No tool. | `organization.v1` on `memory` |
| S2 | Restore fence: `meta.recovery_generation`, `meta.sync_fenced`, the out-of-database generation file, `ua restore` integration, `ua serve` detection, `ua memory sync reconcile` (revocation half; erasure half lands in S9) | S1 |
| S3 | Memory lane: transaction-aware write path (`ua_memory::tx`), compare-and-set for delete, restore and feedback, scoped refusals that name no hidden note | scoped recall (`memory.scope.v1`) |
| S4 | Memory lane: the export contract (`export::view`, `view_revision`) and its normalized differential test against `memory_get` | `memory.scope.v1`; graph edges after `memory.links.v1` |
| S5 | `memory.sync.scope.v1`, `memory.sync.links.v1`, `memory.sync.feedback.v1`, `memory.sync.authz.v1`: every epoch and feed trigger | S1, and each part after its watched tables (`memory.scope.v1`, `memory.links.v1`, `memory.episodes.v1`, `organization.v3`, lifecycle) |
| S6 | `memory.sync.replicas.v1`, `memory_sync_open` with approval and replica credential, `memory_sync_status`, the organization setting and hub setting, revocation hooks for every cause in D8, `coordination_manage memory_replica_revoke`, parent fences | S1, S2, the stable node id |
| S7 | `memory_sync_pull` and `memory_sync_ack`: pages, exposure, acked state, invalidation, expiry removal, counter refresh, framing, snapshots with catch-up, long-poll rule | S4, **all of** S5, S6 |
| S8 | `Registry::admit_for_sync` and `memory_sync_push`: contiguous sequence, receipts by device and principal, payload binding, dependent bases, D4 conflict notes, reconcile mode | S3, S4, S6 |
| S9 | `memory_forget` (memory lane): hard delete, version scrub, terminal ids on every path, erasure journal, reconcile's erasure half, `purge` on push | S1, S2, S3 |
| S10 | Rust node mode skeleton in `ua-cli`: registration, heartbeat, keystore access, feature negotiation (no memory) | the stable node id |
| S11 | Replica store: SQLCipher generations, key wrapping, non-synchronizable keystore entries, unlock lease, destroy, replica schema without version capture, replica clock; a workspace test that the SQLite feature selection does not change the hub's own database format | S10 |
| S12 | Node sync loop: outbox entry points (the node-local `memory_save` and friends write the outbox), pull, apply, ack, push, reconcile, lock and status handling, forget purge, generation swap | S7, S8, S9, S11 |
| S13 | Node-local reads: `memory_search`, `memory_get`, `memory_list`, `context_pack` over the replica with principal context, fail-closed injection, offline session narrowing | S12, `context_pack` (`memory.md` §6) |
| S14 | Workbench: `sync_conflict` entries and the atomic `keep` resolution | S8, the workbench (`memory.md` §4) |
| S15 | The two-hubs-one-node harness and fault layer: skeleton with S7, cases added by each later slice, full matrix and convergence property last | grows with S7-S14 |

Nothing that sends notes off the hub (S7, S12) is reachable before S6's
revocation hooks and S2's fence are in, and it stays behind
`memory_sync_enabled = false` and `memory_replicas = off`.

## Open questions

Each has a recommended answer; the reviewers confirm or change it.

1. **Default tiers.** `off` for every organization, including `'default'`.
2. **A second hub with many principals.** One replica per principal; a shared
   replica would move the fence off the home hub.
3. **Node clients.** Only the Rust `ua` binary in node mode (S10). Its
   prerequisites are that mode, SQLCipher with per-generation keys, the
   workspace feature test of S11, and destruction that covers keys (keystore
   entries non-synchronizable, key files excluded from backups). A node
   without `memory_sync_v1` keeps working online.
4. **`memory_forget`** lives in the memory family (S9) with the memory lane's
   review.
5. **Vectors are not shipped in v1.** Revisit with measurements of offline
   recall on lexical-only replicas.
6. **Hub identity.** `meta.hub_id`, minted once, carried through backup and
   restore; restores are told apart by `recovery_generation` and the fence
   (D9). If the identity work introduces a hub id, use it.
7. **Replica narrowing** (tags, recency) is not in v1; an over-cap snapshot
   fails as a whole and keeps the outbox.
8. **Offline access and recall counters stay local in v1.** The maintenance
   pass does not tolerate the gap: `memory_prune_candidates` selects
   `stale_unrecalled` notes on `recalled_count == 0` (`maintenance.rs`), so a
   note recalled only offline can be proposed for pruning. The proposal is
   report-only and deletes nothing, so the harm is a wrong candidate, not lost
   data; a later slice may push recall counts as a bounded, debounced
   operation if this shows up in practice.
9. **Automatic supersession on conflict**, with D4's head rule, atomic `keep`
   resolution and the base check on metadata-changing appends.
10. **Encryption library.** rusqlite's bundled SQLCipher with vendored crypto.
    Cargo unifies features across the workspace, so enabling it for the node
    changes the SQLite library of every binary that links `ua-store`; S11's
    test proves a keyless SQLCipher build reads and writes the hub's plain
    database unchanged, and the binary-size budget is measured before it is
    set. If that fails, the alternative is a separate node binary.

## Review response (round 1)

The first independent review (at `baca7c3e`) returned NOT READY with nine
blockers and three should-fix items. Every cited code fact was checked at
that head; the line numbers are off by a few lines in two places
(`save.rs` supersede refusal, `lifecycle.rs` restore) but the behaviour is as
described.

| Finding | Where it changed |
|---|---|
| B1 authorization between page attempts | D6 (pages, exposure, ack rules, invalidation, rebuild on retry), D8 (snapshot voiding); acceptance 3, 4, 16; T4 |
| B2 cursors and heartbeat leak | D6 (server-side positions, opaque page ids, no heartbeat hint, long-poll rule, identical empty answers); acceptance 8, 17; T6 |
| B3 projection vs compare-and-set | D3 (export contract, view revision as the edit token, hidden-only change rules); acceptance 8 compares normalized exports |
| B4 admission | D7 (`admit_for_sync`, order of checks, scoped receipt replay), D4 (refusal without hidden ids); acceptance 18; T7, T8 |
| B5 device identity | D8 (replica credential, revalidation points, lock and `status`); acceptance 5, 6; T1 |
| B6 shared transaction | D7 (`ua_memory::tx`, one transaction per operation, payload binding, dependent bases), D5 (contiguous sequence, no sorting) |
| B7 conflict chain | D4 (visible head, conflict note fields, hidden successor, atomic `keep`, append base check); acceptance 2 |
| B8 restore | D9 (generation, fence, reconcile, erasure journal, receipts by device); acceptance 11; T9 |
| B9 forget | D10 (hard delete, version scrub, terminal ids, exposure delivery, push `purge`, replica purge); D11 (no version capture on replicas); acceptance 7; T10 |
| Snapshots, expiry, oversized notes, lease | D8 (snapshot watermarks, framing, stubs), D6 (expiry removal, linked-export invalidation through the epoch), D5 (suspend-aware clock); acceptance 12, 14 |
| `context_pack` parity | D12 (principal context, parity for equivalent inputs, fail-closed injection, offline session rules), D3 (ranking inputs and graph edges exported); acceptance 13 |
| Schema dependencies | Schema (parts split by dependency, parent fences), Slice plan (re-split; S2 restore fence and S9 forget reconciliation added; S10 Rust node mode; S12 outbox entry points) |
| Q5 | Deferred in v1 |
| Q8 | The tolerance claim is removed and the prune-candidate effect stated |
| Q3, Q10 | Prerequisites added, including the workspace feature-unification test |

**One partial disagreement: the lease after a reboot.** The review asks for
online validation after a reboot. Requiring it for every read would break the
charter's "survives offline periods" for any laptop restarted while offline.
This revision keeps explicit reads available after a reboot, with the clock
clamped to the persisted high-water mark so it cannot move backwards, and
requires online validation only for automatic injection (D5, D12). The lease
still counts across the reboot, so an abandoned device stops serving at the
same deadline. If the reviewers prefer the stricter rule, it is one
configuration flag (`memory_sync_reboot_requires_pull`, default `false`).
