# Cross-node memory sync

Status: **design, no code, revision 3.** This is the review gate for memory
sync. Revision 2 answered the first independent design review, and revision 3
answers its re-check (see [Review response](#review-response)). Code waits
for the second independent review of this revision and for its dependencies:
scoped recall ([memory.md](memory.md) §3, `memory.scope.v1`) and the
organization keys ([organization.md](organization.md)). It builds on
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
   outbound calls only, under the node agent's credential, a device key the
   node registers, and a per-replica credential issued over the same plane.
3. **Reviewed before code.** Two independent reviewers read this document
   before the first code slice opens.

A fourth rule bounds what this design may leave open: **no limitation may
make any hub read path less safe than it is today.** Every residual risk is
confined to replica reads on a node, named in
[Known limitations](#known-limitations) with a safe default and the slice
whose tests cover it.

What already exists, and what it is used for here:

| Piece | Where | Used for | Gap this design closes |
|---|---|---|---|
| Note revision, `sha256:` over every edited field | `ua-memory/src/note.rs` (`Note::revision`) | nothing sent to a node: it hashes raw links and raw timestamps | replaced on the sync path by the view revision (D3) |
| `memory_get` output | `ua-memory/src/search.rs` (`compose`) | the reference the export is normalized against in tests | it carries counters, linked titles and the raw revision (D3) |
| Update and supersede writes | `ua-memory/src/save.rs` (the update `UPDATE` stamps `updated_at` on every save; the supersede `UPDATE` sets the target's `valid_to`) | the write path a push runs | both move raw fields when only hidden links change (D3) |
| `expected_revision` compare-and-set, clobber guard, idempotency | `ua-memory/src/save.rs` | the rules a pushed save must meet | save opens its own write transaction; delete and restore have no compare-and-set (D7) |
| Soft delete, restore | `ua-memory/src/lifecycle.rs` (restore clears `superseded_by` and `valid_to` together) | a deleted note leaves a replica; `keep` copies restore's validity repair (D4) | restore alone resolves nothing (D4) |
| Scoped eligibility filter, `as_of` predicate | `note.rs::Filter`, `Eligibility::filter` | the fence; `as_of` reads honour `valid_to` | none |
| Governed call path | `ua-tools/src/registry.rs` (`Registry::call`, private `admit`), `ua-tools/src/approvals.rs` (`gate_via` binds tool and exact args) | admission and approval of every pushed operation | admission is private and not reusable inside another transaction (D7) |
| Node registration, heartbeat, ownership gate | `families/nodes.rs`, `node_queue::owned_node`, `governance::claim_block` | transport and part of the revocation gate | an agent token does not identify a device (D8) |
| Durable claim operations | `node_queue/claim.rs` (`node_claim_ops`) | the idempotency pattern for pushed operations | none |
| Restore | `ua-store/src/backup.rs` (`revoke_active_sessions`, used by `ua restore --revoke-sessions`) | the restore fence hooks in here | it revokes sessions, OAuth, session credentials, passkeys, agent tokens and unused approval passes, not memberships or node retirements (D9) |
| Consolidation records | `memory.md` §4 (`memory_consolidations.summary_note_id REFERENCES memory(id)`, no delete action) | forget must clear it (D10) | a hard delete of a summary would fail the foreign key |
| Maintenance candidates | `ua-memory/src/maintenance.rs` (`prune_candidates`: `access_count == 0`; `recall_maintenance`: `recalled_count == 0`) | report-only lists | local reads are not counted on the hub (Open questions, 8) |
| AES-256-GCM, Ed25519 | `docs/stack.md`; `aes-gcm` and `ed25519-dalek` are already in `Cargo.lock` | key wrapping and the device key | none |
| Sync fail-safe guard | `ua-store/src/sync_guard.rs` (`[sync_guard]` config + policy `sync_guard:`) | refuse any bulk source replacement removing `> 10` items and `> 75%` of live items unless `force` (ledgered on `agent.sync.failsafe_overridden`) | none — reuse in any bulk replica/source replace slice |

There is no Rust node client today (`ua-cli` has no node mode). The node half
of this design needs one, and the slice plan adds it.

## Topology

```
                         home hub (one per organization)
              +-----------------------------------------------------+
              |  memory (authoritative)      memory_sync_feed       |
              |  memory_sync_replicas        memory_sync_pages      |
              |  memory_sync_exposure        memory_sync_ops        |
              |  scoped Filter (§3)          restore fence +        |
              |                              security journal       |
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
The hub plans the effective write, admits it exactly as it would admit that
tool call (D7) and runs it through the memory domain's own write path. The
node never ships a finished row for the hub to store.

History (`memory_versions`) is not replicated. A replica holds current
exports only, and the replica schema has no version capture (D11).

**Rejected: an operation log both ways.** Every replica would have to
re-validate every operation against hub state it does not hold, and
intermediate states would reach replicas even after a narrowing made them
unreadable.

**Rejected: a CRDT over note fields.** Notes are prose; a field merge of two
concurrent edits to `content` produces text neither author wrote, silently.

**Rejected: replicating `memory_versions`.** It multiplies what a stolen
device exposes, and the hub purges versions in ways every replica would have
to mirror exactly.

### D2. A note's identity is the hub-minted id inside its organization

The canonical identity of a note anywhere is `(home hub, org_id, note_id)`,
where `note_id` is minted by the home hub (`save.rs::new_note_id`). A replica
never invents a canonical id.

A note created on an offline node gets a **provisional id** `local:<uuidv7>`
valid only inside that replica. The create operation carries it. The hub
mints the real id and records the binding in the same transaction as the
note and the operation receipt (D7). Later operations name the provisional
id until the node has received and durably applied that binding (D7,
receipt retention).

A forgotten id stays spent: `new_note_id` also refuses an id present in
`memory_sync_forgotten` (D10).

The home hub's identity is `meta.hub_id` (Open questions, 6). A replica is
bound to one hub id and refuses a hub that answers with another.

**Rejected: node-minted canonical ids.** `memory.id` is unique across the
whole hub, so a node-chosen id that collides with another organization's note
would be refused: an existence oracle across the boundary (organization.md
§7).

**Rejected: content-addressed ids.** Every edit would change identity and
break supersession, evidence refs and links.

### D3. One export contract, both directions, with a scoped edit token

The **export** of note `n` for principal `p` is a fixed list of fields,
defined once in `ua-memory` (`export::view(n, p)`), used by the pull, by the
push's compare-and-set and by the acceptance tests. It is not `memory_get`'s
output.

| Group | Fields | Rule |
|---|---|---|
| Identity and scope | `id`, `org_id`, `visibility`, `team_id`, `owner_type`, `owner`, `owner_verified` | as stored |
| Content | `title`, `content`, `tags`, `epistemic`, `valid_from`, `expires_at`, `salience`, `confidence` | as stored |
| Validity end | `valid_to` | as stored, except a `valid_to` that a supersede wrote (`valid_to_source = 'supersede'`, added by the memory lane in S3) is exported only when that successor is visible to `p`; otherwise `null` |
| Authorship | `author`, `created_at` | as stored |
| View time | `view_updated_at` | see the derivation rule below; never derived from the raw `updated_at` |
| Links | `superseded_by`, `supersedes`, `contradicts`, `memory:` refs in `evidence` | only ids of notes `p` can see; a hidden id is removed (a hidden `superseded_by` becomes `null`) |
| Other evidence refs | `task:`, `run:`, `session:` and other kinds | kept only where `p` could read the named object through the hub |
| Graph edges | `memory_links` rows `extends`, `derives`, accepted and proposed `contradicts` | only edges whose two endpoints and asserting note `p` can see, as `{dst, rel, asserted_by, proposed}` |
| Ranking inputs | `feedback_helpful`, `feedback_not_helpful`, `feedback_stale`, `feedback_wrong`, `upvoted_count` | as stored; refreshed under D6's counter rule |
| Derived | `human_confirmed` (boolean), `summary_sources` (visible source ids, in source order) | computed from scoped rows; never feedback events or their actors |
| Excluded | `updated_at`, `updated_by`, `access_count`, `recalled_count`, `last_accessed`, `last_recalled_at`, linked notes' titles, `confidence_posterior`, versions, `Note::revision`, `source_host` | never sent |

**`view_revision(n, p)`** is `sha256:` over the canonical JSON of the export
**without** `view_updated_at` and without the ranking-input counters (which
are refreshed separately, D6). So it is computed over projected fields only:
a save that changes only hidden links moves the raw `updated_at` and
`updated_by` (`save.rs` stamps them on every update), and a supersede by a
hidden note writes the target's raw `valid_to`, but neither changes the
view revision. It is the only revision a node ever sees and the **edit token**
a push names as its base.

**`view_updated_at` derivation.** `view_updated_at` is set to the hub's clock
at the moment a page carrying a **changed** `view_revision` is built, and is
carried forward unchanged on a counter-only refresh (D6), on a re-send after
re-grant (acceptance 19), and in a snapshot page whose entry already matches
the replica's acked revision. It is never derived from `updated_at`. It is
stored per replica and note in `memory_sync_acked.view_updated_at` once the page
is acked, and in the page row's entries until then. S4's tests assert all four
cases.

**`valid_to_source` backfill.** S3 adds `valid_to_source` with the values
`supersede`, `resolution` and `explicit`, and backfills existing rows in the
same migration: a pre-migration row with a non-null `valid_to` **and** a
non-null `superseded_by` becomes `supersede`; every other row becomes
`explicit`. From then on the write path sets it: the supersede path writes
`supersede`, the `keep` resolution writes `resolution` (D4), and the workbench's
"both valid" choice and any other explicit write of `valid_to` write
`explicit`.

**Hidden-only changes.** A change invisible to `p` leaves `view_revision(n, p)`
unchanged, so it causes no pull entry and does not stale a base. An edit from
`p` is applied against `n`'s stored state: fields the operation sets are
replaced; fields `p` cannot see (hidden links and refs, a supersede-written
`valid_to` from a hidden successor) are preserved exactly as stored; for list
fields the operation's list replaces only the visible part.

**Rejected: shipping `memory_get` output with link fields redacted.** The raw
revision, `updated_at` and linked titles still change with hidden data.

### D4. A conflicting edit becomes a supersession record, resolved against the visible head

A pushed edit names `base` (a view revision of its target, or `{op:
<op_id>}`, the committed result of an earlier operation of the same device and
principal).

1. **Find the head.** From the target, follow `superseded_by` while the
   successor is visible to the pusher. The last note reached is the **visible
   head** `h`. A hidden successor ends the walk.
2. **Base is current** (`target = h` and `view_revision(h) = base`): the
   effective write is an update of `h` (D3's field rules).
3. **Base is stale**, or the target is no longer the head: the effective
   write is a **conflict note** `c`:
   - fields: `h`'s current stored content fields, overlaid with the fields the
     operation set; scope fields are always `h`'s;
   - `tags` gain `sync:conflict`; `evidence` gains `memory:<target>` and
     `memory:<h>`; the receipt records the stale base;
   - if `h` has no stored successor, `c` supersedes `h`; if `h` has a hidden
     stored successor, `c` records a proposed `contradicts` toward `h`
     instead;
   - a `sync_conflict` workbench entry for `(h, c)`.
4. **Admission binds the effective write.** The plan of steps 1-3 is made
   inside the push's write transaction, then admitted as the tool call it
   actually is (D7): an update of `h` is admitted as `memory_save {id: h,
   ...}`, a conflict note as `memory_save {supersedes: h, ...}` (or
   `contradicts`), so the policy decision and any approval
   (`approvals::gate_via`, which binds the tool and exact arguments) apply to
   the write that will happen, not to the operation as the node phrased it. If
   an approval is pending and the head moves before it is granted, the
   effective arguments differ, the old pass does not match, and a new approval
   is asked for.
5. **Authority.** Superseding another owner's note is refused as online
   (`not_owner`). A refusal never names a successor the pusher cannot see.

Three edits from one base produce the chain `t ← c1 ← c2`, each listed for
review, nothing lost; the same holds for one principal on two nodes.

**Resolution is atomic and repairs validity.** `memory_conflict_resolve` with
`keep: <id>` runs in one transaction against the current visible chain:

- the kept note gets `superseded_by = NULL` and `valid_to = NULL`, exactly as
  `memory_restore` repairs a restored note (`lifecycle.rs`);
- every other note of that conflict chain gets `superseded_by = <kept>` and
  the `valid_to` the supersede path computes (`save.rs::supersede_valid_to`
  from the kept note's `valid_from`, else the resolution time), with
  `valid_to_source = 'resolution'`;
- the workbench entry closes.

So an `as_of` read after resolution sees the kept note as valid from its own
`valid_from` onward and each displaced note as ended, never a kept note still
expired by an old bound. `memory_restore` alone does not resolve a conflict.

**Appends.** An append that changes only `content` commutes and applies to the
visible head without a base check, in hub arrival order. An append that also
sets any other field takes a base. **Deletes, restores and feedback** take a
base; a stale one is refused `sync_conflict`.

**Rejected: last writer wins by timestamp.** It loses one edit silently, and
it trusts node clocks.

**Rejected: three-way text merge.** Merged prose is text nobody wrote.

**Rejected: both versions current, unlinked.** Default search would return
two near-identical notes with nothing saying which is newer.

### D5. The home hub's commit order is the only order; operations are contiguous

- **Feed order.** `memory_sync_feed.seq` is assigned inside the write
  transaction that changes the note. It never leaves the hub (D6).
- **Timestamps come from the hub.** Stored timestamps of a pushed write come
  from `Config.clock` inside the hub's transaction. The node's time is kept as
  `client_at` in the receipt, for diagnosis only.
- **Each device's operations are contiguous.** An operation carries `op_seq`
  in the sequence space of the current `recovery_generation` (D9). The hub
  keeps `next_op_seq` per device and principal and applies only `op_seq =
  next_op_seq`, advancing it by one in the operation's transaction. A lower
  `op_seq` is a replay (stored receipt, or `op_replayed`); a higher one is
  refused `op_gap` and nothing applies. The hub never sorts a batch.
- **A permanent refusal is an outcome** and advances the sequence. A retryable
  failure (approval pending, rate limit) does not; the batch stops there.
- **The replica's clock.** `replica_now = max(hub_as_of_last_pull +
  boottime_elapsed, high_water)`, where `boottime_elapsed` counts through
  suspend (`CLOCK_BOOTTIME`, `mach_continuous_time`) and `high_water` is the
  largest `replica_now` the node has persisted. After a reboot the elapsed
  baseline is gone: the replica uses `max(wall clock, high_water)` and sets
  `clock_unverified` until the next successful pull (D12, and Known
  limitations L1).

**Rejected: hybrid logical clocks or version vectors.** Only the home hub
accepts writes; a single sequence is enough.

### D6. Delivery is tracked per page; the fence is applied before every response

**Server-side positions.** A replica never sees a feed sequence, a
fingerprint or an epoch. The node holds only opaque, replica-bound page ids.

**Authority digest.** For each replica the hub computes
`authority_digest = sha256` over the principal's authority inputs: its
lifecycle state, the organization's status, its membership and role, its
sorted `team_ids`, the seat lists of those teams (`team_seats`, D12), the
replica's tiers, the organization's `memory_replicas` setting, and the policy
verdict for the memory read tools. It changes only when *this principal's*
authority changes. It is never sent.

**The organization epoch is only a recheck trigger.** `memory_sync_authz.epoch`
is bumped by anything that may change some principal's visible set or some
export without a feed row for the note itself (memberships, roles, status,
lifecycle, policy reload, the `memory_replicas` setting, a scope or link
change of any note). A bump makes the next page build re-evaluate the
replica's authority digest and its exposure; it never invalidates anything
by itself. So a bump caused only by hidden changes leaves every outstanding
page, every snapshot and every answer exactly as they would have been.

**Pages.** A pull answers with at most one new page. A page has a random
128-bit `page_id`, is recorded in `memory_sync_pages` with the replica, the
authority digest it was built under and its entries `(note_id, kind,
view_revision)`, and is `issued`, `acked` or `invalidated`.

**Exposure.** `memory_sync_exposure (replica_id, note_id, state)` records every
note the hub has ever issued to the replica, in any page. It is written in the
transaction that issues the page, before the response leaves. Its `state` is
`held` (an upsert was issued) or `withdrawn` (an acked remove). **Rows are
never deleted while the replica exists**, so a later forget still reaches a
replica that removed the note but may keep a reference in its outbox (D10).

**A page is valid** while (a) the replica's current authority digest equals
the page's, and (b) every upsert entry's note is still visible to the
principal. A page that fails either is `invalidated`. Only a change to this
principal's authority or to the visibility of a note the page carries can
fail them, and both are changes the principal is entitled to observe.

**Building a page.** Immediately before each response (including after a
long-poll wait), inside one read of current state, the hub:

1. revalidates the caller (D8) and the restore fence (D9);
2. recomputes the authority digest if the epoch moved; invalidates the
   replica's `issued` pages and its snapshot that are no longer valid;
3. computes entries from current authority only:
   - an **upsert** for each visible note whose view revision differs from the
     replica's acked view revision for it, or that has no acked row;
   - a **remove** for each `held` exposure row whose note is no longer visible
     or eligible (deleted, expired, outside the replica's tiers);
   - a **forget** for each exposure row, `held` or `withdrawn`, whose note is
     in `memory_sync_forgotten` and whose forget the replica has not acked;
4. records and returns the page if it has entries; otherwise returns the empty
   answer `{entries: [], more: false, as_of}`.

**A retry is rebuilt unless still valid.** A pull repeating an unacked
`page_id` gets that page again only while it is valid; otherwise the page is
invalidated and a new one is built. A team removal or a tier downgrade between
two attempts therefore never resends text the replica may no longer read.

**Acknowledgement.** `ack {page_id}` (also accepted inside the next pull) is
accepted only for the replica's oldest `issued` page, and only if that page is
**still valid under current authority** (its digest equals the current
authority digest and its upserts are still visible), checked in the ack's own
transaction. On acceptance:

- upserts set the replica's acked view revision for each note
  (`memory_sync_acked`) and set exposure `held`;
- removes **delete** the note's acked row and set exposure `withdrawn`, so if
  the note becomes visible again, the upsert comparison has no acked revision
  to match and ships it;
- forgets delete the acked row and mark the exposure row `forget_acked`.

An ack that fails these checks is refused `page_invalidated`; the node keeps
its local state and pulls again, and the next page, built against exposure,
removes anything the replica may no longer hold. A lost ack is harmless: the
page stays `issued` and its notes are already in exposure.

**Expiry has no feed row.** The page builder also selects `held` exposure
notes whose `expires_at` lies in `(last acked page's as_of, now]` and removes
them.

**Counter refresh.** Counter-only differences for a note are shipped at most
once per `memory_sync_counter_refresh_s` (default 3600) per replica.

**No change signal outside the page.** The heartbeat carries no memory hint. A
node long-polls `memory_sync_pull` (up to 30 seconds), and the wait ends early
only when the page that would be built is non-empty.

**Rejected: invalidating pages on any epoch bump.** A hidden note's scope
change would void an outstanding page, which the replica could observe.

**Rejected: removals computed from acked state only.** A page applied by the
node whose ack was lost would leave notes the hub never asks it to remove.

**Rejected: a global cursor with a fingerprint.** It advances with other
principals' writes and names a note id and a time.

### D7. Pushed writes run through governed admission, in one transaction with their receipt

**Order of checks per operation**, all inside one write transaction, so no
answer depends on hidden data and nothing is decided on stale state:

1. device, principal and replica (D8) and the restore fence (D9);
2. `op_seq` against `next_op_seq` (D5);
3. a stored receipt for `(device, principal, op_id)`: replayed only if the
   payload hash matches (else `op_id_reused`), and replayed through the
   current scope;
4. every referenced id (target, `supersedes`, `contradicts`, `memory:` refs)
   resolved under the current scope. An invisible id, a missing id and a
   forgotten id all answer the same `not_found` with `purge: [<id>]`, so the
   node drops the reference and nothing distinguishes the three;
5. the plan of the effective write (D4 steps 1-3), against current state;
6. **admission of the effective write** by `Registry::admit_for_sync`, a new
   public entry point that runs, for the effective tool name and arguments,
   the same checks `Registry::call` runs through its private `admit`: profile,
   grant, policy file, approval gate (`gate_via` on the same transaction) and
   rate reservation. An operation that needs an approval returns
   `approval_required` and does not advance the sequence;
7. the write, through the memory lane's transaction-aware path
   (`ua_memory::tx::{save_in, delete_in, restore_in, feedback_in}`; delete,
   restore and feedback gain a compare-and-set on the view revision);
8. in the same commit: the feed row, the receipt (payload hash, outcome), the
   provisional-id binding, the resolution of an `{op}` base to that receipt's
   view revision, and `next_op_seq + 1`.

Each admitted operation is recorded in `tool_calls` under its effective tool
name with `via = memory_sync_push`. Embedding vectors are computed afterwards
by the maintenance backfill.

**Receipts are keyed by device and principal**, `(org_id, node_id, agent_id,
recovery_generation, op_id)` (D9).

**Receipt retention.** A dependent operation needs its predecessor's receipt
(for a provisional binding or an `{op}` base) until the node has applied that
outcome locally. Every push therefore carries `outcomes_applied_through`: the
highest `op_seq` whose outcome the node has received **and** durably applied
to every dependent operation in its outbox (rewriting `local:` ids and `{op}`
bases to concrete values). The hub prunes a receipt only when it is at or
below that watermark **and** older than `memory_sync_retention_days`. A node
that never reports a watermark keeps its receipts on the hub, bounded by the
outbox caps (D8).

**Rejected: calling the tool through `Registry::call` per operation.** Each
call opens its own transaction.

**Rejected: admitting the operation as the node phrased it.** D4 can turn it
into a write on a different note; policy and approval must see that write.

### D8. Transport: the device plane, a device key, a replica credential, resumable pages

Five device-plane tools, registered like `node_claim` and reached only through
`Registry::call`, each with a route under `/api/node/memory/`:

| Tool (route) | What |
|---|---|
| `memory_sync_open` (`open`) | Enable a replica for `(node_id, agent_id)` with a device proof (below). The first call parks a one-time human approval; the approved retry, with a fresh proof, returns `replica_id`, the **replica credential** (once) and `recovery_generation`. |
| `memory_sync_pull` (`pull`) | `{ack?, page_id?, wait_s?}`. One page under D6, or the next snapshot page. Returns `page_id`, entries, `more`, `as_of` and the principal context (D12). |
| `memory_sync_ack` (`ack`) | `{page_id}`, under D6. |
| `memory_sync_push` (`push`) | `{recovery_generation, outcomes_applied_through, ops: [{op_id, op_seq, kind, base, args, client_at}]}`, under D5 and D7. `mode: reconcile` returns stored outcomes and the hub's `next_op_seq` without applying anything. |
| `memory_sync_status` (`status`) | Authenticated by the replica credential alone. Returns only `{state: active \| revoked \| fenced}` for that replica. |

**The device key.** The Rust node (S8) creates an Ed25519 key pair when it
first registers and keeps the private key in the OS keystore,
non-synchronizable. `node_register` records the public key on the node row,
bound to `node_id`; it is immutable for that node, and a node that presents
another key is refused `device_key_mismatch` (a reinstalled device registers
as a new node).

**Device proof at open.** `memory_sync_open` first returns a random challenge.
The node answers with a signature by the device key over `(challenge, hub_id,
org_id, node_id, agent_id, tiers)`. The approval binds `node_id`, the device
key's fingerprint, the principal and the tiers. Redeeming the approval needs
a **fresh** challenge signed by the same key, so a holder of the agent token
on another machine cannot redeem an approval meant for this device. The
replica credential is then delivered only to the proven device.

**The replica credential.** `uar_` plus 32 random bytes, returned once,
stored as a SHA-256 hash, bound to `(org_id, replica_id, node_id, agent_id)`,
kept by the node in its keystore. Every call except `status` needs both the
agent's token and the replica credential. A revoked replica keeps its hash
row with state `revoked`, so `status` can tell a holder it is revoked.

**Revalidation** runs inside the transaction (or read) serving each call,
after any long-poll wait and again inside every push write: the node row with
that `node_id` exists, is not retired, is owned by `agent_id` and carries the
bound device key; `governance::claim_block` passes; the token is valid; the
replica is active and its credential matches; the organization is active. Any
failure refuses the call and records the replica `revoked`, except a token
failure caught by the HTTP adapter before the handler runs.

**Locking on the node.** Any `401` or `403` from a sync route locks the
replica at once: no local reads, no new local writes. The node then calls
`status`: `revoked` destroys the replica (D11); `active` or `fenced` keep it
locked until a successful authenticated pull; no answer keeps it locked, and
the unlock lease (D11) bounds how long the files remain.

Revocation causes: retiring, forgetting or reassigning the node, retiring or
forgetting the agent, revoking its token, removing its membership, suspending
the organization, narrowing `memory_replicas` to `off`, an operator's
`coordination_manage memory_replica_revoke`, and a restore (D9). Each is also
recorded in the security journal (D9). A revoked replica never resumes.

**Pages and sizes.** At most 200 entries and 256 KiB of export text per page.
A larger note is **framed**: `{note_id, view_revision, part, of}` over
consecutive pages, staged and applied only when every part has arrived; a page
invalidated mid-note discards the staged parts. Exports over
`memory_sync_max_note_bytes` (default 8 MiB) are sent as a stub (`id`, scope,
`title`, `too_large: true`).

**Snapshots.** A full resync builds a new local generation:

1. the hub records the feed position `w0` and a `snapshot_id` bound to the
   replica and its authority digest;
2. it walks the visible set in `memory.seq` order with a keyset token, as pages
   marked with the snapshot id (each issue adds to exposure);
3. at the end of the walk it records `w1` and catches up the feed from `w0` to
   `w1`;
4. the generation becomes live on the node when catch-up reaches `w1`.

Every entry is the note's export **at the moment its page was built**, which
may be newer than its state at `w1`; the generation is therefore not a
point-in-time copy. What holds is weaker and sufficient: when the generation
goes live, every note's export in it is at least as new as at `w1`, every note
visible at `w1` is present unless it has since left the visible set, and every
later change is in the feed after `w1`, so incremental pulls converge. A
change to the replica's authority digest voids the snapshot; the node discards
the staged generation (file and key) and starts again. A snapshot that would
pass `memory_sync_max_replica_bytes` (default 512 MiB) fails as a whole with
`replica_too_large`; the old generation and the outbox are kept.

**Retention.** Feed rows: `memory_sync_retention_days` (default 30); a replica
whose last ack is older needs a snapshot. Exposure rows: the replica's
lifetime. Forget rows: forever. Receipts: D7.

**Feature negotiation.** `memory_sync_v1` in `hub_features` and
`node_features`.

**Rejected: a separate sync protocol** (WebSocket, gRPC, gossip). Each needs
its own authentication and revocation, and usually an inbound port.

**Rejected: pages as node queue items.** An item needs a human approval to
queue and ends in a receipt; a page is not work.

**Rejected: database replication** (for example Litestream). It copies every
organization with no fence.

**Rejected: the agent token alone, or a node id in the approval alone.**
`owned_node` checks that a named node belongs to the agent, not which machine
is calling; only a key held on the device can show that.

### D9. A restore fences sync until authority and erasure are reapplied

A restored database can bring back active replicas, valid credentials,
memberships and tokens revoked after the backup, forgotten text and older
operation floors. `revoke_active_sessions` (`ua-store/src/backup.rs`) runs
only when the operator passes `--revoke-sessions`, and it does not cover
memberships or node retirements. So:

**The security journal.** An append-only file outside the database,
`<ua home>/security.journal`, ids only, holding every **authority-reducing**
decision: forgets (D10), agent token revocations, membership removals and
demotions, node and agent retirements and forgets, replica revocations and
organization suspensions. Each decision is written as `intent` (fsynced)
before the database transaction commits and `done` after it commits. The tool
returns success only after `done`. Widening decisions are not journaled:
rolling one back is the safe direction.

**The rollback marker.** `<ua home>/sync-generation` records
`(recovery_generation, ledger_head_seq, ledger_head_hash)`: the hash-chained
ledger's head, since every state change appends a ledger event in its own
transaction (AGENTS.md). It is rewritten and fsynced after each commit that
appends an authority-reducing ledger event, and at least every second
otherwise.

**When sync is fenced** (`meta.sync_fenced = 1`; every sync call except
`status` answers `sync_fenced`, `status` answers `fenced`):

- `ua restore` increments `recovery_generation` and sets the fence;
- at start, `ua serve` sets the fence if the database's ledger head is behind
  the marker's sequence, or its hash at that sequence differs (a raw copy, or
  any rollback that removed a ledgered write, including authority-only
  changes with no memory write);
- at start, `ua serve` sets the fence if the security journal and the
  database disagree: an `intent` without `done`, or a `done` whose effect is
  absent from the database;
- the marker file is missing while the database holds replica rows (Known
  limitations, L4).

**Unfencing** is `ua memory sync reconcile` on the hub host, which in one
transaction:

1. revokes every replica and replica credential (reason `restore`);
2. **reapplies every journal entry** whose effect is absent: re-forgets notes
   (D10), re-revokes agent tokens, re-removes or re-demotes memberships,
   re-retires nodes and agents, re-suspends organizations;
3. completes any `intent` without `done` (D10's crash case) and writes `done`;
4. rewrites the marker, clears the fence and records a ledger event with
   counts only.

The fence is cleared only when every journal entry's effect is present in the
database.

**Recovering a rolled-back operation sequence.** A restore can drop receipts
the node already discarded (backup before acked op 10, op 11 unanswered). So:

- the node keeps an **applied-operation log** of its own operations, in their
  original form (with `local:` ids and `{op}` bases), for
  `memory_sync_retention_days` after their outcome;
- after reconcile the node re-opens (new replica, new approval and device
  proof) and calls `push` with `mode: reconcile`, which returns the receipts
  the restored hub holds for `(device, principal)` and its `next_op_seq`;
- the node replays, in order, every logged or pending operation the restored
  hub has no receipt for, renumbered contiguously from `next_op_seq` in the
  new `recovery_generation`, keeping their op ids and original payloads so
  provisional ids are bound afresh;
- replayed edits whose bases belong to the lost history are stale and become
  conflict notes (D4), never overwrites; a replayed operation that names a
  forgotten id gets `not_found` with `purge` (D7), so a forget reapplied by
  reconcile is not undone;
- **the loss report is produced at reconcile time**, not on request.
  `ua memory sync reconcile` prints and ledgers (ids and counts only) the
  restore's cut point: the ledger head and the operation floors per device and
  principal that the restored database holds. Each node, on its first contact
  after the fence lifts, compares its applied-operation log with that floor
  and records the result in its post-restore status, shown by `ua node memory
  status` and in its next heartbeat's facts: operations it replays, and
  operations it can no longer replay because they aged out of the log, as
  `lost_in_restore` with their provisional or hub ids (Known limitations,
  L5).
- **Retention against backups.** A write is recoverable after a restore only
  if the node still logs it, that is, if it is younger than
  `memory_sync_retention_days`. An operator who keeps backups older than that
  can restore to a point before writes the nodes no longer log: those writes
  are reported as `lost_in_restore` by id, but their content is gone. So
  `memory_sync_retention_days` should be at least the age of the oldest backup
  the operator keeps; `system_doctor` reports `DEGRADED` when the oldest
  backup in the backup directory is older than the retention.

**Rejected: rotating a feed id only.** It repairs the pull position and
nothing else.

**Rejected: revoking all agent tokens on every restore.** It would stop every
agent and node of every organization; reapplying the journal revokes exactly
what was revoked before.

### D10. Deletes leave a replica; `forget` is terminal everywhere

- **Soft delete** (`memory_delete`). The hub keeps the tombstone; the note is
  no longer eligible, so pages remove it. The replica never holds tombstone
  text (`note::tombstone_block` quotes the old title and content). A restore
  makes it eligible again.
- **Forget** (`memory_forget`, a memory-domain tool, Open questions 4), for the
  note's owner or a human `org_admin` who can see it, always behind a one-time
  human approval.

**One durable decision.** The forget decision is the security journal's
`intent` record (D9), fsynced before the database transaction commits. Then,
in one transaction:

1. `memory_sync_forgotten (org_id, note_id, forgotten_at)` is written;
2. consolidation references are cleared: every `memory_consolidations` row
   whose `summary_note_id` is the note gets `summary_note_id = NULL`, `status =
   'invalidated'` and `resolved_at`; its sources get `live = 0`;
   `memory_invalidations.summary_note_id` equal to the note becomes `NULL`;
   `memory_consolidation_sources` rows naming the note are deleted (the
   consolidation invalidation trigger has already purged any summary built
   from it, `memory.md` §4). Without this, a hard delete of a summary note
   fails, because `summary_note_id REFERENCES memory(id)` has no delete action;
3. the `memory` row is deleted: `ON DELETE CASCADE` removes versions,
   vectors, chunks, entities, links and feedback events, and the FTS delete
   trigger removes the index entry;
4. an id-only ledger event is appended.

No version-scrub step is needed, and there is none. The only trigger on
`memory` that fires on `DELETE` is `memory_fts_ad` (`schema.rs:61`), which
writes the FTS delete and no version. Version capture,
`memory_versions_capture` (`schema.rs:90`, re-created by `memory.v2.org_scope`
at `schema.rs:160`), fires only `BEFORE UPDATE OF content, tags`, and the forget
transaction issues no update of the forgotten note's content or tags. (Step 2
can make the consolidation invalidation trigger purge a *summary* note in
place; that writes a version of the summary, which the same trigger body
deletes, `memory.md` §4.) S5 asserts that after a forget no `memory_versions`
row names the id, so a later trigger that does write on delete fails the test.

After commit the journal gets `done`. If the process dies between `intent` and
commit, start-up finds `intent` without `done`, fences sync, and reconcile
completes the forget (the decision was already durable and approved). If it
dies between commit and `done`, start-up finds the effect present and writes
`done`. Sync stays fenced until the journal and the database agree (D9).

**Terminal on every path.** Every id resolution in the memory domain treats a
forgotten id as `not_found`, exactly as a missing id, with the same code and
message. Forget rows are never pruned.

**Reaching every copy.** Pages send a forget to every replica whose exposure
holds the id, `held` or `withdrawn`, until the replica acks it; exposure is
never pruned, so a forget after a remove ack and after feed pruning still
reaches a replica that may keep the id in its outbox. A push that references
the id gets `not_found` with `purge` (D7), identical to an absent id, so
outbox copies are reconciled even on a replica that never held the note.

**On the replica.** A forget deletes the row, its FTS entry, its vectors, its
framed parts, staged generation copies and outbox operations that name it;
then runs FTS5 `optimize`, writes with `PRAGMA secure_delete = ON`, and a WAL
checkpoint with `TRUNCATE`. A staged generation that may hold it is
discarded.

**What forget cannot promise.** It withdraws the note from the hub and from
every replica that syncs again. A node that never syncs again keeps what it
held until it is wiped (L3). The hash-chained ledger keeps the `title` and
`tags` of a **`'default'`-organization** note only: `save.rs` routes the
`title`, `tags` and `revision` of `agent.memory.saved` through
`note::ledger_text` (`note.rs:639`), which returns the value for the default
organization and `null` for every other one. For a `'default'` note the
`memory_forget` result lists the ids of the ledger events that still carry its
title or tags; for any other organization's note it states that none do. The
ledger's content does not change in v1 (L6).

**Rejected: shipping soft-delete tombstones.** They quote the deleted text.

**Rejected: sending forget ids to every replica.** It would reveal the id to
replicas that never could see the note.

**Rejected: the journal written after commit.** A crash in between would leave
a committed forget that a later restore could not reapply.

### D11. A replica is encrypted at rest and owned by one OS user

- **Files.** One database per replica generation,
  `<ua home>/replicas/<replica_id>/<generation>.db`, mode `0600`, directories
  `0700`. A replica is never `ATTACH`ed to a hub's own database.
- **Replica schema.** The memory schema parts **without** version capture,
  plus replica metadata, the outbox and the applied-operation log. No
  `memory_versions` table exists on a replica.
- **Encryption.** Whole-file encryption (database, WAL and FTS) with SQLCipher
  and a per-generation random 256-bit key. There is no plaintext mode.
- **Keys.** Each data key is stored only wrapped (AES-256-GCM, associated data
  `hub_id, org_id, agent_id, replica_id, generation`) by a key-encryption key in
  the OS keystore, created non-synchronizable. Where no keystore exists, a key
  file under `<ua home>/keys/` (mode `0600`) is accepted with `system_doctor`
  `DEGRADED`. Key files and replica files are excluded from `ua backup`. The
  key is never derived from the agent token.
- **Unlock lease.** After `memory_sync_unlock_lease_days` (default 30) without
  a successful pull, measured on D5's replica clock, the node refuses to open
  the replica (L1, L2).
- **Destroy.** On `revoked`, on disabling sync, on node forget, and on every
  discarded generation: delete the wrapped key first, then the file.

**Rejected: field encryption with a plaintext index.** FTS5 needs plaintext.

**Rejected: full-disk encryption alone.** Cloud VMs and shared build machines
often run unlocked and multi-user.

**Rejected: a key derived from the agent token.** Token theft would become data
theft.

### D12. The vault and `context_pack` consume synced memory through the same code

**On the hub nothing changes.** A pushed write is an ordinary hub note once
applied.

**Principal context.** Each page carries, computed under current authority:
`team_ids`, **`team_seats`** (for each of those teams, the agent ids holding a
seat in that team), the principal's profile name, and **`task_teams`** (for
each item currently claimed by this node with a task, that task's owning team
id). It is replaced, not merged, on each ack.

**`context_pack` on a node.** The replica runs the same `Filter`, ranker,
graph leg (over the exported edges) and pack builder. Parity with the hub
holds **for equivalent inputs**: the same principal, tiers, vector identity
(or lexical-only on both), counter snapshot and `as_of`. The pack adds
`replica_as_of` and `stale: true` when the last pull is older than
`memory_sync_stale_after_s` (default 300). Because vectors are not shipped in
v1 (Open questions, 5), a replica without the hub's vector identity is
lexical-only, which is a difference in retrieval quality that "parity for
equivalent inputs" does not cover. So every node `context_pack` and
`memory_search` result carries `retrieval: "lexical_only"` (or `"hybrid"` when
the node embeds locally with the hub's identity), stated in the output the same
way `stale` is.

**Injection fails closed.** Hook-delivered text (`memory.md` §6) is limited to
notes owned by a verified human, or owned by an agent seated **in the specific
team that applies**: the task's owning team from `task_teams` when a task is
given, else one of the caller's teams in `team_seats`. On a replica:

- `clock_unverified` (D5), `stale`, or a missing `task_teams` entry for a
  given task: **nothing is injected**, not even verified-human-owned notes;
  matching notes are listed by id and title only, as escaped text;
- otherwise the rule above applies with the shipped seat lists.

**Session credentials offline.** A node serving an ACP session from the
replica applies `memory.md` §3's session-grant narrowing locally, the
`acp-session` profile's tool list compiled into the binary, and ends the
session's local reads at the earliest of the credential's `expires_at`, the
item's receipt or cancel on the node, replica lock, and a reboot (session
reads are refused while `clock_unverified`).

**Counters, vectors, vault.** Local access and recall counts stay local (Open
questions, 8). Vectors are not shipped in v1 (Open questions, 5). Synced notes
reach the vault only through the hub; a node never writes replica notes into
any plaintext file, and `[[wikilinks]]` stay text on a replica.

**Rejected: a separate offline ranker or pack builder.** Two implementations
drift.

**Rejected: a flat list of team agents.** It cannot show a seat on the task's
own team.

### D13. Sync is off until an organization owner turns it on

- organization setting `memory_replicas`: `off` (column default, and the value
  for every organization including `'default'` at migration), `org`, or `all`;
  changed only through `org_settings_update` by an `org_owner`, ledgered, an
  epoch bump (D6);
- hub setting `memory_sync_enabled` (default `false`);
- a one-time human approval per replica at `memory_sync_open`, bound to the
  node id, the device key, the principal and the tiers. Narrowing the setting
  shrinks every replica on its next page; widening needs a new approval per
  replica; `off` revokes.

## Data flow

```
 NODE (replica R, principal P)                     HOME HUB (org O)
 ----------------------------------                --------------------------------------
 agent saves locally
   -> outbox op {op_id, op_seq, base,
      args}; pending row (P only)
 push {gen, applied_through, ops} --------------> memory_sync_push
                                                    per op, one write tx:
                                                      device + key + replica + fence
                                                      op_seq == next? (gap / replay)
                                                      stored receipt -> replay via scope
                                                      refs in scope; else not_found+purge
                                                      plan: visible head h, base current?
                                                        update h | conflict note c
                                                      admit_for_sync(effective call)
                                                      write; receipt + binding + feed
                                                        + next_op_seq + 1; commit
                                  <-------------- outcomes
 rewrite local:/op bases, then
 raise applied_through

 pull {ack?} (long-poll) -----------------------> memory_sync_pull
                                                    [wait until page non-empty or deadline]
                                                    revalidate; fence
                                                    epoch moved? recompute digest;
                                                      invalidate only pages no longer valid
                                                    upserts / removes / forgets from
                                                      current authority + exposure
                                                    record page + exposure; answer
                                  <-------------- {page_id, entries, more, as_of,
                                                   principal context}
 apply page in one local tx
 ack {page_id} ---------------------------------> oldest issued page, still valid now?
                                                    upserts -> acked; removes -> drop
                                                    acked, exposure withdrawn
 auth failure -> lock; status (replica cred) ---> {active | revoked | fenced}
```

## Schema

### Hub parts

Split by what each part depends on. Every table is a tenant table with
`org_id NOT NULL` and the generated organization triggers; every
replica-scoped table also gets a **parent fence** refusing a row whose
`org_id` differs from its replica's.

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
-- organization.v1: AFTER INSERT; AFTER UPDATE when an exported column
-- changes ('change') or only a ranking counter changes ('counters');
-- AFTER DELETE. Access and recall counter writes produce no row.
```

The same part writes `meta.hub_id`.

**`memory.sync.fence.v1`** (after `memory.sync.v1`): `meta.recovery_generation`,
`meta.sync_fenced`. The marker file and the security journal are files, not
tables.

**`memory.sync.scope.v1`** (after `memory.scope.v1`): scope columns and
`valid_to_source` in the feed trigger; an epoch bump on any scope or link
column change.

**`memory.sync.links.v1`** (after `memory.links.v1`): feed rows and epoch
bumps on `memory_links` changes.

**`memory.sync.feedback.v1`** (after `memory.feedback.v1`): a feed row for the
note on each `memory_feedback_events` insert.

**`memory.sync.authz.v1`** (after `organization.v3` and the lifecycle
tables): epoch bumps on `team_members`, `org_memberships`, `orgs.status` and
agent lifecycle rows. (`orgs.memory_replicas` gets its bump in
`memory.sync.replicas.v1`, which adds the column.)

**`memory.sync.replicas.v1`** (after the stable node id and the node device
key):

```sql
ALTER TABLE orgs ADD COLUMN memory_replicas TEXT NOT NULL DEFAULT 'off'
    CHECK (memory_replicas IN ('off','org','all'));
-- plus the epoch-bump trigger on orgs.memory_replicas
CREATE TABLE IF NOT EXISTS memory_sync_replicas (
    replica_id       TEXT PRIMARY KEY,          -- hub-minted UUIDv7
    org_id           TEXT NOT NULL,
    node_id          TEXT NOT NULL,
    agent_id         TEXT NOT NULL,
    device_key_fp    TEXT NOT NULL,             -- bound at approval
    status           TEXT NOT NULL CHECK (status IN ('active','revoked')),
    tiers            TEXT NOT NULL CHECK (tiers IN ('org','all')),
    credential_sha   TEXT NOT NULL,
    approval_id      TEXT NOT NULL,
    recovery_generation INTEGER NOT NULL,
    feed_pos         INTEGER NOT NULL DEFAULT 0,  -- never sent
    authority_digest TEXT,                        -- never sent
    seen_epoch       INTEGER NOT NULL DEFAULT 0,  -- never sent
    snapshot_id      TEXT,
    last_ack_at      TEXT,
    revoked_at       TEXT,
    revoked_reason   TEXT,
    created_at       TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS memory_sync_replicas_live
    ON memory_sync_replicas (org_id, node_id, agent_id) WHERE status = 'active';
CREATE TABLE IF NOT EXISTS memory_sync_pages (
    org_id           TEXT NOT NULL,
    replica_id       TEXT NOT NULL REFERENCES memory_sync_replicas(replica_id),
    page_id          TEXT NOT NULL,
    authority_digest TEXT NOT NULL,
    snapshot_id      TEXT,
    entries          TEXT NOT NULL,           -- [(note_id, kind, view_revision)]
    status           TEXT NOT NULL CHECK (status IN ('issued','acked','invalidated')),
    issued_at        TEXT NOT NULL,
    PRIMARY KEY (replica_id, page_id)
);
CREATE TABLE IF NOT EXISTS memory_sync_acked (
    org_id          TEXT NOT NULL,
    replica_id      TEXT NOT NULL REFERENCES memory_sync_replicas(replica_id),
    note_id         TEXT NOT NULL,
    view_revision   TEXT NOT NULL,
    view_updated_at TEXT NOT NULL,
    PRIMARY KEY (replica_id, note_id)
);                                            -- deleted on an acked remove or forget
CREATE TABLE IF NOT EXISTS memory_sync_exposure (
    org_id     TEXT NOT NULL,
    replica_id TEXT NOT NULL REFERENCES memory_sync_replicas(replica_id),
    note_id    TEXT NOT NULL,
    state      TEXT NOT NULL CHECK (state IN ('held','withdrawn','forget_acked')),
    PRIMARY KEY (replica_id, note_id)
);                                            -- never deleted while the replica exists
CREATE TABLE IF NOT EXISTS memory_sync_ops (
    org_id       TEXT NOT NULL,
    node_id      TEXT NOT NULL,
    agent_id     TEXT NOT NULL,
    recovery_generation INTEGER NOT NULL,
    op_id        TEXT NOT NULL,
    op_seq       INTEGER NOT NULL,
    payload_sha  TEXT NOT NULL,
    local_id     TEXT,
    note_id      TEXT,
    outcome_json TEXT NOT NULL,
    client_at    TEXT,
    applied_at   TEXT NOT NULL,
    PRIMARY KEY (org_id, node_id, agent_id, recovery_generation, op_id),
    UNIQUE (org_id, node_id, agent_id, recovery_generation, op_seq)
);
CREATE TABLE IF NOT EXISTS memory_sync_op_seq (
    org_id              TEXT NOT NULL,
    node_id             TEXT NOT NULL,
    agent_id            TEXT NOT NULL,
    recovery_generation INTEGER NOT NULL,
    next_op_seq         INTEGER NOT NULL DEFAULT 1,
    applied_through     INTEGER NOT NULL DEFAULT 0,   -- the node's watermark (D7)
    PRIMARY KEY (org_id, node_id, agent_id, recovery_generation)
);
```

A receipt is pruned only at or below `applied_through` and past retention;
`next_op_seq` is never lowered within a generation.

### Replica (node)

The replica schema of D11, plus `replica_meta` (hub id, replica id,
generation, `recovery_generation`, last acked page, `as_of`, `high_water`,
`clock_unverified`, principal context), `outbox (op_seq, op_id, kind, base,
args, state CHECK (state IN ('pending','sent','uncertain','refused')),
outcome)` and `applied_ops (op_id, original_payload, outcome, applied_at)`.

## Threat cases

| # | Threat | Defence | Acceptance |
|---|---|---|---|
| T1 | **A revoked node keeps asking**, including with a copied agent token. | Device key, replica credential and token on every call; revalidation in each serving transaction; lock on any auth failure; `status` (D8). | 5, 6 |
| T2 | **A node of organization A asks for B's data.** | No organization in any request; credentials bind to one replica; one `not_found` for invisible, missing and forgotten ids (D7, D8). | 9 |
| T3 | **Replay of old revisions or operations.** | Contiguous `op_seq` per generation, payload-bound receipts, `op_replayed`; bases checked against the visible head; pages rebuilt unless valid (D4-D7). | 3, 4 |
| T4 | **Retry or ack after an authority change.** | Pages and acks valid only under the current authority digest with their upserts still visible (D6). | 16 |
| T5 | **Clock skew, suspend, reboot, power-off.** | Hub-stamped times; suspend-aware replica clock with high-water; `clock_unverified` stops injection and session reads (D5, D12). Power-off time is not provable (L1). | 12 |
| T6 | **Hidden activity through sync metadata**: positions, page validity, view revisions, raw timestamps, long-poll timing. | Server-side positions; the epoch only triggers rechecks; validity depends on the principal's own authority and visible notes; view revision over projected fields; `view_updated_at`; early return only for a non-empty page (D3, D6). | 8, 17, 19 |
| T7 | **A note leaks through a link, an error or a revision.** | Export removes hidden ids and hidden-successor `valid_to`; refusals name no hidden note; receipts replayed through scope (D3, D4, D7). | 8 |
| T8 | **Sync bypasses tool policy or an approval binds the wrong write.** | Effective write planned first, then admitted and approval-bound as that write (D4, D7). | 18 |
| T9 | **A restore or raw copy rolls back revocations, forgets, memberships, tokens or floors.** | Ledger-head marker, journal/database agreement check, fence, reconcile reapplying the security journal, operation recovery per generation (D9). | 11, 20 |
| T10 | **A forgotten note survives or returns.** | One durable decision; hard delete with consolidation references cleared (no version row survives, asserted in S5); terminal ids; exposure never pruned; `purge` identical for absent ids; replica purge (D10). | 7, 21, 22 |
| T11 | **A copied approval redeemed elsewhere.** | Approval bound to the device key; fresh device proof to redeem (D8). | 23 |
| T12 | **A stolen device.** | Encrypted generations, non-synchronizable keystore keys, no plaintext copies, excluded from backup (D11). | 13 |
| T13 | **A second hub reads a replica as its own data.** | Separate files, never attached (D11). | 10 |
| T14 | **Load abuse.** | Two open long polls per node; page, framing, push and replica caps; per-operation rate reservation; receipts bounded by outbox caps (D7, D8). | 14 |

## Acceptance

The harness runs **two hubs and one node in one process**:

- **Hub H1** is the home of organizations A and B.
- **Hub H2** hosts agent `cloud-1` of A and agent `cloud-2` of B (one replica
  each) and has an organization of its own.
- **Node N** runs agent `laptop-1` of A with one replica.

Each participant has its own temporary home and injected wall and elapsed
clocks. They talk through the real HTTP routes (the `axum` router called in
process) behind a seeded fault layer that can drop a request, drop an answer
after commit, delay, duplicate, reorder, partition and kill a process between
any two durable steps.

1. **Propagation.** A note saved on N offline reaches H1 on reconnect and
   `cloud-1`'s replica within one sync interval (`memory_sync_interval_s`,
   default 60); `cloud-2` never receives it.
2. **Conflict.** Three edits from one base (N twice, `cloud-1` once) form `t ←
   c1 ← c2`, all texts readable, each listed; the same with one principal on
   two nodes; with a hidden successor the conflict note records a proposed
   contradiction and names no hidden id; `keep` leaves exactly one current note,
   with `valid_to = NULL` on the kept note and ended bounds on the others, and
   an `as_of` read after resolution matches.
3. **Lost answers.** A push answer dropped after commit, retried, creates one
   note; a lost pull answer is re-delivered or rebuilt; a page applied twice
   changes nothing; a lost ack leaves every carried note in exposure.
4. **Replay.** Stored receipt replay; `op_id_reused`; `op_replayed` below the
   floor; `op_gap`; acks for another replica's page, an invalidated page or
   not the oldest page refused.
5. **Revocation.** Each cause in D8 stops the next call; N locks on the first
   `401`/`403`, learns `revoked` from `status` and destroys files and keys
   within one sync interval; a revoked replica never works again.
6. **Lock and lease.** With the token revoked at the adapter, N locks and
   serves nothing; past the lease without a pull, N refuses to open.
7. **Delete and forget.** Soft delete leaves every replica and returns on
   restore, no tombstone text anywhere. Forget reaches every exposure holder,
   including one that acked a remove of the note earlier and whose feed rows
   were pruned; reaches nobody else; leaves no text in replica file, WAL, FTS
   segments, staged generation or outbox; leaves no hub version rows; every
   path answers `not_found` identical to a missing id; a push naming it gets
   the same `not_found` and `purge` as a push naming an id that never existed.
8. **Scope and hidden-only invisibility.** Differential: after quiescence each
   replica holds exactly the ids `memory_list` returns its principal, and each
   export equals the normalized `memory_get` output (counters, linked titles,
   posterior, raw revision, `updated_at`, `updated_by` removed; hidden links and
   hidden-successor `valid_to` removed). Inserting, editing, superseding,
   contradicting, linking, re-scoping and forgetting hidden notes changes no
   page, entry, page id validity, ack outcome, snapshot, view revision,
   `view_updated_at`, empty-answer byte or long-poll return bucket that any
   replica observes.
9. **Cross organization.** `cloud-2` never receives an A note; a B id in N's
   push is the same `not_found`; A's replica credential with B's token is
   refused without revealing the replica.
10. **Second hub isolation.** H2's own search and packs return none of the
    replica notes, and its replicas contain none of H2's own notes.
11. **Restore.** H1 restored from a backup taken (a) before a replica
    revocation, (b) before a forget, (c) before a committed push whose reply
    was lost, (d) after that push, (e) before an agent token revocation and a
    membership removal with no memory write in between: H1 starts fenced in
    every case, including after a raw file copy; reconcile revokes every
    replica, re-forgets (b), re-revokes the token and re-removes the membership
    (e); the forgotten text appears nowhere; (c) is applied exactly once and
    (d) found as already applied.
12. **Clock.** Skew changes no stored time, order or outcome; suspend counts
    toward expiry and the lease; after a simulated reboot with the wall clock
    set back, an expired note stays expired, nothing is injected and session
    reads are refused until a pull.
13. **Encryption and packs.** No title or content in replica bytes; wrong key
    fails; no key refuses enablement; keystore entries non-synchronizable;
    `ua backup` holds no replica or key file. `context_pack` on N equals H1's
    under equivalent inputs; an agent-owned note is injected only when its
    owner holds a seat in the task's own team (or, without a task, in one of
    the caller's teams); a seat in another team of the caller does not count
    for a task; offline session reads see only the task's notes and stop at
    the credential's expiry.
14. **Limits, framing and snapshots.** Long-poll budget; oversized push refused
    before anything applies; a 1 MiB note arrives framed, applied when
    complete; a 9 MiB note arrives as a stub; snapshots interrupted, voided by
    an authority change of the principal, and over the cap behave as D8 says;
    writes during a snapshot are present after catch-up.
15. **Convergence.** For random interleavings of writes, partitions, authority
    changes, restores and the faults above (a property test with a recorded
    seed), after a fault-free quiescent sync every replica equals H1's export
    for its principal, and every write is applied, recorded as a conflict,
    refused with a recorded outcome, or reported `lost_in_restore`.
16. **Retry and ack after authority change.** A page carrying a `team` note is
    issued and its answer dropped; `laptop-1` is removed from the team; the
    retry carries no text of that note and a remove for it; an ack of the old
    page is refused; the same for a tier downgrade and for a snapshot page.
17. **Long poll.** With only hidden changes, a pull waits to its deadline and
    returns the same bytes as with no change.
18. **Admission.** A pushed save is refused as the tool would be under a
    denying policy; with `memory_save` in `approval_tools` it returns
    `approval_required`; when the head moves before approval, the old pass does
    not apply to the new effective write; rate limits stop the batch without
    advancing; every applied operation has a `tool_calls` row under its
    effective tool.
19. **Re-grant.** A note removed from N (ack accepted) and later made visible
    again is shipped again in full on the next page.
20. **Operation sequence after restore.** With a backup before acked op 10 and
    unanswered op 11, N re-opens, reconciles, replays 10 and 11 renumbered in
    the new generation from its applied-operation log, binds their provisional
    ids afresh, and loses neither; a replayed edit with a lost-history base
    becomes a conflict note; an op older than the log's retention is reported
    `lost_in_restore`.
21. **Forget crash consistency.** Killing H1 after the journal `intent` and
    before commit, and after commit before `done`: H1 starts fenced in the
    first case, reconcile completes the forget, and in both cases the journal
    and the database agree before sync resumes.
22. **Forgetting a summary.** Forgetting a consolidation summary note
    succeeds, clears `summary_note_id`, invalidates the consolidation and
    leaves its sources groupable.
23. **Device proof.** An approval for N's `memory_sync_open` cannot be redeemed
    with N's agent token from another device key; a reinstalled N with a new key
    is a new node.
24. **Dependent receipts.** With op 11 depending on op 10's provisional id and
    op 10's outcome lost, op 10's receipt is not pruned before N reports
    `outcomes_applied_through >= 10`, even past the retention window.

## Slice plan

Each slice is one PR, listed in an order where every prerequisite comes first.
Code starts only after the second review.

| # | Slice | Depends on |
|---|---|---|
| S0 | This document, two independent reviews | none |
| S1 | `memory.sync.v1`: feed (memory.v1 and `org_id` columns), `memory_sync_authz`, `memory_sync_forgotten`, `meta.hub_id`, feed retention. No tool. | `organization.v1` on `memory` |
| S2 | Restore fence and security journal: `memory.sync.fence.v1`, the marker file with the ledger head, the journal format (`intent`/`done`, ids only), start-up detection of rollback and of journal/database disagreement, `ua restore` integration. Writers for each decision kind hook in later slices. | S1 |
| S3 | Memory lane: transaction-aware write path (`ua_memory::tx`), compare-and-set for delete, restore and feedback, scoped refusals naming no hidden note, `valid_to_source` with its backfill (D3) | `memory.scope.v1` |
| S4 | Memory lane: export contract (`export::view`, `view_revision` over projected fields), the `view_updated_at` derivation with tests for all four cases (D3), and its normalized differential test against `memory_get` | S3, `memory.links.v1` |
| S5 | Memory lane: `memory_forget` (journal decision, consolidation references, hard delete, terminal ids, start-up completion, ledger event ids in the result); asserts no version row survives and no non-default title or tag is in the ledger | S1, S2, S3, `memory.consolidation.v1` |
| S6 | Memory lane: workbench `sync_conflict` entries and atomic `keep` with validity repair | S3, the workbench (`memory.md` §4) |
| S7 | Feed and epoch parts: `memory.sync.scope.v1`, `.links.v1`, `.feedback.v1`, `.authz.v1` | S1 and each part's watched tables |
| S8 | Rust node mode in `ua-cli`: registration with a device key (public key on the node row), heartbeat, keystore access, feature negotiation; the security-journal writers for node and agent retirement and token revocation | the stable node id, S2 |
| S9 | `memory.sync.replicas.v1`: the `memory_replicas` setting and its epoch trigger, `memory_sync_enabled`, `memory_sync_open` with device proof and approval, replica credential, `status`, revocation hooks for every D8 cause (journaled), operator revoke, parent fences | S2, S7, S8 |
| S10 | `ua memory sync reconcile`: revoke replicas, reapply the journal (forgets, tokens, memberships, retirements, suspensions), complete `intent`s, unfence | S2, S5, S9 |
| S11 | `memory_sync_pull` and `memory_sync_ack`: pages, authority digest, exposure, acked state, validity, expiry removal, counter refresh, framing, snapshots, long-poll rule | S4, S7, S9, S10 |
| S12 | `Registry::admit_for_sync` and `memory_sync_push`: per-generation sequence, receipts and retention watermark, payload binding, dependent bases, effective-write planning, conflict notes, reconcile mode | S3, S4, S6, S9, S10 |
| S13 | Replica store: SQLCipher generations, key wrapping, non-synchronizable keystore, unlock lease, destroy, replica schema without version capture, replica clock; a workspace test that the SQLite feature selection leaves the hub's plain database unchanged | S8 |
| S14 | Node sync loop: outbox entry points (node-local `memory_save` and friends), applied-operation log, pull/apply/ack, push with the watermark, restore recovery and renumbering, lock and `status`, forget purge, generation swap | S11, S12, S13 |
| S15 | Node-local reads: `memory_search`, `memory_get`, `memory_list`, `context_pack` over the replica; principal context; fail-closed injection; offline session narrowing | S14, `context_pack` (`memory.md` §6) |
| S16 | The two-hubs-one-node harness and fault layer: skeleton with S11, cases added by each later slice, full matrix and convergence property last | grows with S11-S15 |

Nothing that sends notes off the hub (S11, S14) is reachable before S9's
revocation hooks and S10's reconcile exist, and it stays behind
`memory_sync_enabled = false` and `memory_replicas = off`.

## Known limitations

Each limitation affects **only reads of a replica on a node**; none changes a
hub read path. Each has a safe default and the slice whose tests must cover
it.

| # | Limitation | Safe default | Covered by |
|---|---|---|---|
| L1 | **Power-off time cannot be proven.** After a reboot the elapsed-time baseline is gone; a wall clock that is wrong or pinned cannot be detected offline, so time spent powered off may not count toward expiry or the lease. | After a reboot: `clock_unverified`; `replica_now = max(wall clock, high_water)` never moves back; no injection; no session-credential reads; explicit agent reads only until the lease measured from `high_water`; `memory_sync_reboot_requires_pull` (default `false`) refuses all reads until a pull. | S13 (clock), S15 (read gating); acceptance 12 |
| L2 | **The lease can outlive authority.** A revocation made while a node is offline takes effect on that node only at its next contact or at lease expiry, and a session credential's own revocation is invisible offline. | Lease 30 days, configurable down to 1; offline session reads end at the credential's `expires_at` (at most the item's lease) and at reboot; the organization can set `memory_replicas = org` to keep `team` and `private` notes off devices. | S13, S15; acceptance 5, 6, 13 |
| L3 | **A device that never reconnects keeps what it held.** Forget and revocation reach a node only when it calls. | Encryption at rest, keystore-held keys, the lease, and cooperative destroy on `revoked`; the `memory_forget` result says so. | S13, S14; acceptance 6, 7 |
| L4 | **A restore onto a host without the marker file** cannot compare ledger heads. | If the marker is missing and the database holds any replica row, `ua serve` starts fenced; reconcile then revokes every replica and reapplies the journal if present. | S2, S10; acceptance 11 |
| L5 | **Writes older than the applied-operation log are lost in a restore** that predates them. | Log retention equals `memory_sync_retention_days`; the loss is reported at reconcile time (reconcile output with the cut point, and each node's post-restore status) as `lost_in_restore` with ids. Content of such writes is unrecoverable; keep `memory_sync_retention_days` at least the age of the oldest backup kept, and `system_doctor` reports `DEGRADED` when it is not (D9). | S10, S14; acceptance 20 |
| L6 | **Ledger text survives forget, for `'default'` only.** `agent.memory.saved` keeps the title and tags of a `'default'`-organization note; `note::ledger_text` (`note.rs:639`) writes `null` for every other organization. | The ledger's content does not change in v1; the `memory_forget` result lists the ids of the ledger events that still carry the title or tags. | S5 asserts that forgetting a non-default organization's note leaves no title or tag anywhere in the ledger |
| L7 | **A snapshot is not a point-in-time copy** (entries are as new as their page). | A generation goes live only after catch-up to `w1`, and incremental pulls converge; links to notes not yet present stay unresolved locally until they arrive. | S11, S14; acceptance 14, 15 |

## Open questions

Each has a recommended answer; the reviewers confirm or change it.

1. **Default tiers.** `off` for every organization, including `'default'`.
2. **A second hub with many principals.** One replica per principal.
3. **Node clients.** Only the Rust `ua` binary in node mode (S8), with
   SQLCipher per-generation keys, the workspace feature test of S13, and
   destruction that covers keys. A node without `memory_sync_v1` keeps working
   online.
4. **`memory_forget`** lives in the memory family (S5) with the memory lane's
   review.
5. **Vectors are not shipped in v1** (confirmed by the memory lane). Node
   pack and search output says `retrieval: "lexical_only"` (D12). Revisit
   only with measurements of offline recall on lexical-only replicas.
6. **Hub identity.** `meta.hub_id`, minted once; restores are told apart by
   `recovery_generation`, the marker and the fence (D9). If the identity work
   introduces a hub id, use it.
7. **Replica narrowing** is not in v1; an over-cap snapshot fails as a whole
   and keeps the outbox.
8. **Offline access and recall counters stay local in v1.** Two report-only
   maintenance predicates read them: `prune_candidates` (`maintenance.rs`,
   reason `decayed_unused`) selects on `access_count == 0`, and
   `recall_maintenance` (reason `stale_unrecalled`) on `recalled_count == 0`.
   A note read or recalled only offline can therefore appear in either list.
   Both delete nothing, so the harm is a wrong candidate; a later slice may push
   bounded, debounced counts if it shows up in practice.
9. **Automatic supersession on conflict**, with D4's head rule, admission of
   the effective write, and atomic `keep` with validity repair.
10. **Encryption library.** rusqlite's bundled SQLCipher with vendored crypto.
    Cargo unifies features across the workspace, so S13 proves a keyless
    SQLCipher build reads and writes the hub's plain database unchanged and
    measures the binary-size budget; if that fails, the node is a separate
    binary.

## Review response

### Round 1 (first review, at `baca7c3e`)

Nine blockers and three should-fix items. Every cited code fact was checked.

| Finding | Where it changed |
|---|---|
| B1 authorization between attempts | D6 |
| B2 cursors and heartbeat | D6 |
| B3 projection and compare-and-set | D3 |
| B4 admission | D7, D4 |
| B5 device identity | D8 |
| B6 shared transaction | D7, D5 |
| B7 conflict chain | D4 |
| B8 restore | D9 |
| B9 forget | D10, D11 |
| Should-fix items | D5, D6, D8, D12, Schema, Slice plan |

### Round 2 (re-check, at `fc86f8e4`)

Every cited fact was checked at that head. Corrections to the citations: the
restore session revocation is `revoke_active_sessions` in
`ua-store/src/backup.rs` (the CLI file has the flag only); the two maintenance
predicates are as the re-check says.

| Finding | Closed or limitation | Section |
|---|---|---|
| New 1: ack state kept after withdrawal | Closed: an acked remove or forget deletes the acked row | D6 (Acknowledgement), Schema; acceptance 19 |
| New 2: restore strands the outbox | Closed: applied-operation log, reconcile mode returns `next_op_seq`, replay renumbered per `recovery_generation`; residue is L5 | D9, D5, Schema; acceptance 20 |
| New 3: journal and database commit independently | Closed: the journal `intent` is the one durable decision, `done` after commit, start-up fences on disagreement, reconcile completes | D10, D9; acceptance 21 |
| New 4: `summary_note_id` blocks forget | Closed: cleared and the consolidation invalidated in the forget transaction | D10 step 2; acceptance 22 |
| B1: ack ignores the epoch | Closed: an ack is accepted only if the page is still valid under the current authority digest | D6 |
| B2: hidden-only bumps observable | Closed: the epoch only triggers a recheck; page validity depends on the principal's own authority digest and the visibility of notes the page carries | D6; acceptance 8, 17 |
| B3: revision over raw `updated_at`/`valid_to` | Closed: view revision over projected fields only; `view_updated_at` replaces `updated_at`; hidden-successor `valid_to` not exported (memory lane adds `valid_to_source`) | D3, S3 |
| B4: admission of the wrong target | Closed: the effective write is planned first, then admitted and approval-bound | D4 step 4, D7 |
| B5: approval not bound to a device | Closed: device key registered with the node; approval binds its fingerprint; redemption needs a fresh signed challenge | D8; acceptance 23 |
| B6: pruning strands dependents | Closed: receipts kept until the node's `outcomes_applied_through` passes them | D7; acceptance 24 |
| B7: `keep` leaves validity bounds | Closed: kept note gets `valid_to = NULL` as restore does; others get supersede bounds | D4; acceptance 2 |
| B8: authority-only rollback, memberships and tokens | Closed: ledger-head marker; security journal of authority-reducing decisions reapplied by reconcile; L4 for a missing marker | D9; acceptance 11 |
| B9: exposure dropped; `purge` distinguishes forgotten | Closed: exposure never deleted; `not_found` with `purge` for every unresolvable reference | D6, D7, D10; acceptance 7 |
| SF1: snapshot, power-off, lease | Snapshot claim corrected (closed); power-off and lease residue are L1, L2, L7 | D8, Known limitations |
| SF2: flat seat list; injection while unverified | Closed: `team_seats` per team and `task_teams`; nothing injected while `clock_unverified` | D12; acceptance 12, 13 |
| SF3: slice order | Closed: re-ordered so every prerequisite comes first; the `memory_replicas` trigger moves to the part that adds the column; reconcile after replicas; workbench before push | Slice plan, Schema |
| Q8 code facts | Closed: both predicates named | Open questions 8 |

### Round 3 (memory lane review, at `a073bb1d`, READY)

| Item | Change |
|---|---|
| L5 conditions | Loss report produced at reconcile time, in reconcile output and node post-restore status; retention against backup age stated, with a doctor check (D9, L5) |
| L6 correction | Scoped to `'default'` with the `ledger_text` rule; forget result lists event ids; S5 assertion for non-default organizations (D10, L6, S5) |
| Amendment 1 | `view_updated_at` derivation pinned (D3, S4) |
| Amendment 2 | `valid_to_source` backfill stated (D3, S3) |
| Amendment 3 | Version-scrub step dropped: only `memory_fts_ad` fires on delete; S5 asserts no version row survives (D10) |
| Q5 | `retrieval: "lexical_only"` in node output (D12, Open questions 5) |

The round-1 partial disagreement (reads after a reboot) is now L1: explicit
agent reads stay available offline after a reboot within the lease, nothing is
injected and session reads are refused, and the strict rule is one flag.
