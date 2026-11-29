# Cross-node memory sync

Status: **design, no code.** This is the review gate for memory sync. Code
waits for two independent design reviews and for its dependencies: scoped
recall ([memory.md](memory.md) §3, `memory.scope.v1`) and the organization
keys ([organization.md](organization.md)). It builds on
[memory.md](memory.md) and does not change it. Where this design needs
something from the memory domain (a projection, a `forget`, a workbench
entry), it says so, and that piece lands as its own slice with the memory
lane's review.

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
   hub decides what is shipped, at every pull, using the same scoped filter
   that serves `memory_get`. A node never supplies a filter that widens.
2. **No new transport.** Sync uses the node device plane that already exists:
   the node agent's credential, outbound calls only, the registration's
   feature negotiation and the heartbeat.
3. **Reviewed before code.** Two independent reviewers read this document
   before the first code slice opens.

What already exists and is reused:

| Piece | Where | Used for |
|---|---|---|
| Note revision (`sha256:` over every edited field) | `ua-memory/src/note.rs::Note::revision` | the compare-and-set base of a pushed edit |
| `expected_revision` compare-and-set, clobber guard, idempotency keys | `ua-memory/src/save.rs` | every pushed write goes through it |
| Soft delete as a tagged tombstone, restore | `ua-memory/src/lifecycle.rs` | a deleted note leaves a replica; a restored one returns |
| Supersession (`superseded_by`) and its scope rule | `memory.md` §3 | the conflict record |
| Shared eligibility filter and its scope argument | `note.rs::Filter`, `memory.md` §3 | the pull fence |
| Node registration, heartbeat, ownership gate, `hub_features` | `families/nodes.rs`, `node_queue::owned_node` | the transport and the revocation gate |
| Durable claim operations (`node_claim_ops`) | `node_queue/claim.rs` | the pattern for idempotent push operations |
| AES-256-GCM through RustCrypto | `docs/stack.md`, managed secrets | key wrapping on the node |

## Topology

```
                         home hub (one per organization)
              +---------------------------------------------------+
              |  memory (authoritative)   memory_sync_feed (seq)   |
              |  memory_sync_replicas     memory_sync_shipped      |
              |  memory_sync_ops          scoped Filter (§3)       |
              +-------^-------------------^-------------------^---+
                      |  pull / push      |  pull / push      |
                      |  (node agent      |  (node agent      |
                      |   credential)     |   credential)     |
              +-------+------+    +-------+------+    +-------+------+
              | laptop node  |    | cloud node   |    | second hub   |
              | replica R1   |    | replica R2   |    | replicas R3, |
              | (one agent)  |    | (one agent)  |    | R4 (one per  |
              +--------------+    +--------------+    | principal)   |
                                                      +--------------+
```

Every organization has exactly one **home hub**: the hub whose database
holds that organization's `memory` rows. Every other participant holds a
**replica**: a local, encrypted, read-mostly copy of what one principal may
read, plus an outbox of writes that principal made locally. Replicas talk only
to the home hub, never to each other. A second hub that hosts agents of an
organization homed elsewhere is, for that organization, a node: it registers
as one and holds one replica per principal it hosts.

## Decisions

Each decision names the alternative it rejects and why.

### D1. The unit of sync is the note revision, not an operation log

**Pull ships state.** The hub keeps an ordered change feed per organization
(`memory_sync_feed`, below). A row records only *that* a note changed, never
*how*. A pull reads the feed since the replica's cursor, keeps the newest
entry per note, and ships each changed note as one snapshot: its current
**projection** for the replica's principal (D5). Three edits made between two
pulls arrive as one revision.

**Push ships intent.** A write made on a node is queued as an operation that
carries the arguments the agent gave `memory_save` (or `memory_delete`,
`memory_restore`, `memory_feedback`) plus the revision it was based on. The
hub applies it by calling the same code path the tool uses, as the node's
principal, so every check the hub makes online (ownership, the clobber guard,
privileged fields, scope rules, idempotency) runs unchanged. The node never
ships a finished row for the hub to store.

So the protocol is asymmetric: state down, intent up. History
(`memory_versions`) is not replicated. A replica holds current projections
only, and `memory_get` with versions is answered by the hub when online.

**Rejected: replicating an operation log both ways.** An op log would make
every replica re-validate every operation in the same order as the hub, so
any check that depends on hub state (team membership, a verified human, an
organization setting) would have to be replicated too, and a replica that
gets it wrong admits a write the hub would refuse. It would also ship
intermediate states: a note narrowed from `org` to `private` would still
reach every replica as the `org` operation that preceded the narrowing, and a
purge (D6) would have to rewrite a log that replicas already hold.

**Rejected: a CRDT over note fields.** Notes are prose. A field-level merge
of two concurrent edits to `content` produces text neither author wrote, and
does so silently. The charter asks for the opposite: a visible record (D3).

**Rejected: replicating `memory_versions`.** Fifty versions per note
multiply what a stolen device exposes, and the consolidation purge
(`memory.md` §4) deletes versions on the hub, which a replica would then have
to mirror exactly. Versions stay on the hub.

### D2. A note's identity is the hub-minted id inside its organization

The canonical identity of a note anywhere is `(home hub, org_id, note_id)`,
where `note_id` is the id the home hub minted (today 12 hex characters,
checked unique in `save.rs::new_note_id`). A replica stores notes under that
key and never invents a canonical id.

A note created on an offline node gets a **provisional id** `local:<uuidv7>`,
minted by the node, valid only inside that replica. The operation that creates
it carries `(replica_id, op_id)`. When the hub applies the operation, it
mints the real id and records the binding in `memory_sync_ops`. A retried
operation returns the same id. The node then rewrites every local reference
to the provisional id (`memory:local:…` evidence refs, `supersedes`,
`contradicts` in later queued operations) to the real one. An operation that
names a provisional id the hub has not bound yet is refused
`unresolved_ref`; operations go in order (D4), so that happens only after a
lost answer, and a retry resolves it.

The home hub's identity is `meta.hub_id`, a UUIDv7 minted once when the
store is created and never changed (see Open questions, 6). A replica is
bound to one `hub_id` and refuses a hub that answers with another.

**Rejected: node-minted canonical ids.** `memory.id` is unique across the
whole hub, not per organization. If a node chose ids, an id that collides
with another organization's note would be refused, which tells the node that
the id exists somewhere: an existence oracle across the boundary
(organization.md §7, "Foreign and absent are indistinguishable"). A node could
also choose ids deliberately. Minting stays on the hub.

**Rejected: content-addressed ids.** Every edit would change a note's
identity, so supersession, evidence refs and links would break on each edit.

### D3. A conflicting edit becomes a supersession record, never a silent overwrite

Every pushed edit carries `base_revision`, the revision the node last saw.
The hub applies it as an ordinary update with `expected_revision =
base_revision`.

- **The base is current.** The edit applies. This is the common case.
- **The base is stale** (someone changed the note since the node last pulled).
  The hub does not overwrite and does not refuse silently. It saves the
  pushed content as a **new note** in the same scope (same `visibility`,
  `team_id` and owner rule as the target, so the supersession scope rule of
  `memory.md` §3 holds) that **supersedes** the current head, tagged
  `sync:conflict`, with an evidence ref naming the target and the stale
  base (`memory:<id>@<revision>`). The previous head stays readable through
  the supersession chain and `include_superseded`. Both versions survive, the
  chain records which arrived later, and the pair is listed in the
  contradiction workbench (`memory.md` §4) as a `sync_conflict` for a person
  or the owner to resolve: keep the new note, or restore the old one
  (`memory_restore` un-supersedes it).
- **The pusher may not supersede the target** (not its owner, a session
  grant, or the clobber guard would refuse an overwrite online). The edit is
  refused with the same error the tool gives online, and the node moves the
  operation to its local failed list for the agent to see. Nothing is lost on
  the node either: the pending text stays in the outbox until the agent
  discards it.

Appends (`memory_save` with `append = true`) commute, so they apply against
the current head without a base check, in hub arrival order. Deletes and
restores need a current base; a stale one is refused `sync_conflict`, because
deleting a note someone changed after you read it is not what the deleter
decided.

**Rejected: last writer wins by timestamp.** It loses one edit silently, and
it trusts node clocks (D4).

**Rejected: three-way text merge.** See D1: merged prose is text nobody
wrote.

**Rejected: keeping both versions current, unlinked.** Default search would
return two near-identical notes with nothing saying which is newer or that
they disagree.

### D4. The home hub's commit order is the only order

- **Feed order.** `memory_sync_feed.seq` is an `INTEGER PRIMARY KEY
  AUTOINCREMENT` assigned inside the write transaction that changes the note.
  Pulls are ordered by `seq`. No other clock orders anything.
- **Timestamps come from the hub.** `created_at` and `updated_at` of a pushed
  write are stamped from `Config.clock` inside the hub's write transaction,
  as every write is today. The node's own time travels as `client_at`, stored
  in the operation row for diagnosis only. It never orders, never decides a
  conflict and never sets a validity column.
- **One node's operations apply in its order.** Each operation carries a
  per-replica `op_seq`, strictly increasing. The hub applies a batch in
  `op_seq` order and stops at the first operation that fails for a reason a
  retry could fix (`unresolved_ref`, a transient error), returning the
  outcomes so far. A permanent refusal is recorded as that operation's
  outcome and the batch continues, so one bad write does not block the
  outbox forever.
- **The replica's clock is the hub's.** Eligibility on a replica (expiry,
  `as_of` defaults) is evaluated at `replica_now = hub_as_of_last_pull +
  monotonic time elapsed since that pull`, where `hub_as_of_last_pull` is the
  hub time stamped on the last successful pull. A node whose wall clock is
  wrong, or is set back, therefore neither resurrects an expired note nor
  hides a live one.

**Rejected: hybrid logical clocks or version vectors.** They order events
across several writers that each accept writes. In this topology only the
home hub accepts writes, so a single sequence is enough, and every extra
clock is another field a node could lie in.

### D5. What a replica may hold is computed by the hub on every pull

A replica belongs to exactly one **principal**: the agent whose credential
registered the node, identified by its immutable `agent_id`. Its ceiling is
what that principal could read through the hub at the moment of the pull:

1. **Tool authority.** The principal's profile and the policy file would
   allow it `memory_get` and `memory_search` (`Registry::call` decides; the
   pull asks the same gate with a dry check). If not, the pull ships nothing
   and every shipped note is revoked.
2. **Organization.** The principal's `org_id`, from its credential. There is
   no organization argument anywhere in the protocol. A suspended
   organization ships nothing (organization.md §4).
3. **Scope.** The `Filter` scope `(org_id, principal_type = agent, principal,
   team_ids)` of `memory.md` §3, evaluated by `MemoryRepo` exactly as for
   `memory_list`. `private` notes of other owners, other teams' `team` notes
   and other organizations' notes are never candidates.
4. **Projection.** Each shipped note is the principal's **view** of it, the
   same object `memory_get` would return to that principal: link fields
   (`superseded_by`, `contradicts`, `memory:` evidence refs) that name a note
   the principal cannot see are removed (`memory.md` §3, "Supersession never
   crosses scope"), and access, recall and feedback counters are left out.
   The projection also carries the derived values a local reader needs and
   could not compute from visible notes alone: `human_confirmed` (a boolean,
   never the feedback events or their actors) and `summary_sources` (the
   visible source ids of a consolidation summary). Its hash is the
   `view_revision`.

The hub records what it shipped in `memory_sync_shipped (replica_id,
note_id, view_revision)`. A pull then sends:

- an **upsert** for every feed entry since the cursor whose note is visible
  and whose `view_revision` differs from the shipped one;
- a **remove** for every feed entry whose note is shipped but no longer
  visible (narrowed, deleted, owner changed, superseded into a hidden note's
  scope, expired);
- after any **authority change** since the last pull, a full comparison of
  the shipped set with the visible set, sending removes and upserts for the
  difference.

An authority change is anything that can change the visible set or a
projection without a feed entry for the note itself: a team membership, an
organization membership or role, the organization's status, the principal's
lifecycle, a policy file reload, or a scope change of **any** note (which can
change other notes' projections through their links). Each of these bumps
`memory_sync_authz.epoch` for the organization in the same transaction (a
trigger on the authority tables, or one call in the write path for the policy
reload). A pull whose replica saw an older epoch does the full comparison.
Scope changes are rare, so the full comparison is rare; its cost is a scan of
the principal's visible ids.

**Session grants never own a replica.** A replica is bound only to the node
agent's own credential. A task-bound session credential on that node reads
through the hub when online. When the node serves a session offline from the
replica (D9), it applies the session-grant narrowing of `memory.md` §3
locally (only notes with that task's `task:` evidence ref). This exposes
nothing new: the node already holds the agent's token, which reads the whole
replica.

**The replica narrows, never widens.** A replica may ask for less (Open
questions, 7) but there is no request field that adds a note, an
organization, a team or a tier.

**Rejected: the node filters a broader feed.** Then the broader feed is on
the node, and rule 1 is broken by construction.

**Rejected: a per-replica materialized view maintained by triggers.**
Membership and policy changes do not touch memory rows, so triggers on
`memory` cannot keep it correct; the epoch plus a full comparison can.

### D6. Deletes leave a replica; `forget` purges everywhere it reached

Two different things, kept apart:

- **Soft delete** (`memory_delete`, today's tombstone with `DELETED_TAG`).
  On the hub the row stays and `memory_restore` can undo it. A deleted note
  is no longer eligible for default reads, so the pull sends a **remove** and
  the replica deletes its row. The replica never holds tombstone text. A
  restore makes the note eligible again and the next pull ships it.
- **Forget** (erasure). A new hub operation, `memory_forget`, for the note's
  owner or a human `org_admin` who can see the note, always behind a
  one-time human approval. In one transaction it replaces title, content and
  tags with nothing, deletes every stored version, vector and chunk, retires
  the note's links and entities, records an id-only row in
  `memory_sync_forgotten (org_id, note_id, forgotten_at)`, and appends a
  `forget` feed entry. The ledger event carries ids only.

  The pull sends a **forget** for that note to every replica whose shipped
  set held it, and only to those: a replica that never received the note
  never learns its id. A replica applies a forget by deleting the row, its
  FTS entries, its vectors and its outbox operations that name it, with
  `PRAGMA secure_delete = ON` and a WAL checkpoint (`TRUNCATE`), so freed
  pages are overwritten. A pending operation on the node that names a
  forgotten id gets the same `not_found` as a missing note and is dropped.

  Forget rows are kept for at least the feed retention window (D7), so a
  replica that was offline for any period it can still resume from learns of
  the forget; a replica offline for longer does a full resync, which drops
  every note not in the visible set.

**What forget cannot promise.** It withdraws a note from the hub and from
every replica that syncs again. A node that never syncs again keeps what it
already held until it is wiped. Revocation (D7) and encryption at rest (D8)
bound that exposure; they do not erase a disk the hub cannot reach. The
`memory_forget` result says so.

`memory_forget` is a memory-domain tool. This document defines what sync
needs from it; the tool itself lands as its own slice with the memory lane's
review (Open questions, 4).

**Rejected: shipping soft-delete tombstones to replicas.** The tombstone
quotes the old title and content (`note::tombstone_block`), so shipping it
would keep deleted text on every device.

**Rejected: sending forget ids to every replica.** It would reveal, to
replicas that could never see the note, that a note with that id existed.

### D7. Transfer is resumable over the node agent's credential, on the device plane

Four device-plane tools, registered like `node_claim` and reached only
through `Registry::call`, each with an HTTP route under `/api/node/`:

| Tool (route) | What |
|---|---|
| `memory_sync_open` (`POST /api/node/memory/open`) | Enable or resume a replica for `(node_id, agent_id)`. The first enable parks a one-time human approval bound to the node id, the principal and the tiers the organization allows (D10). Returns `replica_id`, `hub_id`, `feed_id` and the current `cursor`. |
| `memory_sync_pull` (`POST /api/node/memory/pull`) | `{replica_id, cursor, page_token?, wait_s?}`. Long-polls up to 30 seconds, like `node_claim`. Returns one page: upserts, removes and forgets in `seq` order, the next cursor, the hub time (`as_of`), the principal context the local filter needs (`team_ids`), and `more: bool`. |
| `memory_sync_ack` (`POST /api/node/memory/ack`) | `{replica_id, cursor}`. The node has committed every page up to the cursor. The hub advances `memory_sync_replicas.acked_cursor` and may prune its shipped-set bookkeeping behind it. |
| `memory_sync_push` (`POST /api/node/memory/push`) | `{replica_id, ops: [{op_id, op_seq, kind, base_revision?, args, client_at}]}`. Applies operations in order (D4) and returns one outcome per operation: the note id, the new revision, `conflict` with the supersession record (D3), or the refusal. |

**The cursor.** A cursor is `{feed_id, seq, fingerprint}`: the feed's id,
the last `seq` the replica committed, and that feed row's `(note_id, at)`.
The hub checks all three:

- another `feed_id`, or a fingerprint that does not match the row at `seq`
  (the hub was restored from a backup, or its database was replaced): the
  pull answers `resync_required` and the node starts a full resync;
- a `seq` below the oldest retained feed row: `cursor_expired`, then a full
  resync;
- a `seq` above the newest feed row: `resync_required` (the hub rolled back).

**Pages.** A page holds at most 200 notes and 256 KiB of projected text.
The page boundary is a pure function of the cursor and the feed, so a pull
repeated with the same cursor and page token returns the same page. A node
that lost an answer asks again with the same cursor; applying a page twice
changes nothing, because every entry is an idempotent upsert, remove or
forget keyed by note id and `view_revision`.

**Full resync.** A snapshot taken at feed position `S`: the hub walks the
visible set in `memory.seq` order with a keyset `page_token`, so it is
resumable across disconnects, then continues incrementally from `S`. The
replica writes a snapshot into a fresh generation and swaps it in only when
the snapshot completes, so a half-finished resync never serves reads.
Pending outbox operations survive a resync and are pushed afterwards, still
subject to D3.

**Push idempotency.** `memory_sync_ops (org_id, replica_id, op_id)` stores
each operation's outcome. A retried `op_id` returns the stored outcome
without applying it again. `memory_sync_replicas.op_floor` is the highest
`op_seq` the hub has acknowledged for that replica. Outcome rows below the
floor may be pruned after the retention window, and an operation at or below
the floor whose outcome row is gone is refused `op_replayed`, never applied
twice.

**The change signal.** A node's heartbeat already reaches the hub every 30
seconds. When a replica's principal has feed entries or an epoch change past
its acked cursor, the heartbeat answer carries `memory_changes: true`, and
the node pulls. A node with sync enabled pulls at least once per
`memory_sync_interval_s` (default 60) even without the hint. That interval is
"one sync interval" in the acceptance below.

**Revocation.** Every sync call passes the ownership gate every claim,
heartbeat and receipt passes today (`owned_node`): the node is registered,
not retired, owned by the calling agent; the agent is not paused, retired or
terminated; its token is valid; its organization is active. A failure
refuses the call and marks the replica `revoked` with the reason. The answer
`replica_revoked` tells a cooperating node to destroy its replica (D8).
Retiring, forgetting or reassigning the node, retiring or forgetting the
agent, revoking its token, removing its organization membership, suspending
the organization, or an operator's `coordination_manage
memory_replica_revoke` each revoke. A revoked replica never resumes: a later
enable is a new replica with a new id and a new approval.

**Feature negotiation.** The hub advertises `memory_sync_v1` in
`hub_features`; the node advertises it in `node_features`. Neither side
syncs without both.

**Retention.** Feed rows, forget rows and pruned operation outcomes are kept
for `memory_sync_retention_days` (default 30). That is also how long a node
may stay offline and still resume incrementally.

**Rejected: a separate sync protocol** (a WebSocket channel, gRPC, a gossip
mesh). Each needs its own authentication, its own revocation and usually an
inbound port on someone. The device plane already has all three properties
the sync needs: outbound-only, one credential, one ownership gate.

**Rejected: carrying pages as node queue items.** A queue item is a unit of
work that needs a human approval to queue, runs a backend and ends in a
receipt. A memory page is none of these; forcing it through `node_dispatch`
would mean an approval per page or an exemption in the queue's approval
rule. The sync reuses the queue's channel and its idempotency pattern
(`claim_op`), not its item table.

**Rejected: database-level replication** (for example Litestream, which the
operations doc already mentions for backups). It copies the whole database,
every organization included, with no fence.

### D8. A replica is encrypted at rest and owned by one OS user

- **One file per replica:** `<ua home>/replicas/<replica_id>.db`, mode
  `0600`, in a directory mode `0700`. A replica is never `ATTACH`ed to a
  hub's own database, so a second hub's own organizations and its own
  `MemoryRepo` never see it.
- **Whole-file encryption.** The replica database, its WAL and its FTS index
  are encrypted as a whole with a SQLCipher-compatible page cipher
  (AES-256), built behind a `replica-encryption` cargo feature that node
  builds enable. There is no plaintext mode: without the feature, or without
  a key, the node refuses to enable sync, and `system_doctor` reports the
  memory sync row `DEGRADED` with the reason.
- **Keys.** Each replica has its own random 256-bit data key. The data key is
  stored only wrapped (AES-256-GCM, associated data `hub_id, org_id,
  agent_id, replica_id`) by a key-encryption key held in the operating
  system's keystore (the platform keychain or secret service). Where no
  keystore exists, a key file in `<ua home>/keys/` with mode `0600` is
  accepted, and `system_doctor` reports it `DEGRADED`. The key is never
  derived from the agent token, so rotating the token does not lose the
  replica and stealing it does not unlock the file.
- **Unlock lease.** The node records the hub time of the last successful
  pull. After `memory_sync_unlock_lease_days` (default 30) without one, the
  node refuses to open the replica until it syncs again. This is enforced by
  the node software, not by cryptography: someone holding both the disk and
  the keystore can bypass it. It stops a revoked or abandoned node from
  serving stale memory forever; it is not erasure.
- **Destroy.** On `replica_revoked`, on disabling sync, or on node forget,
  the node deletes the wrapped key first, then the file. Deleting the key
  makes any copy of the file (a backup, an undeleted block) unreadable.

**Rejected: encrypting fields and keeping a plaintext index.** FTS5 needs
plaintext terms, and the index is most of what a stolen file would reveal.

**Rejected: relying on full-disk encryption alone.** Cloud VMs and shared
build machines often run unlocked and multi-user; a replica of private notes
needs a key of its own.

**Rejected: deriving the key from the agent token.** Token theft would
become data theft, and token rotation would lose the replica.

### D9. The vault and `context_pack` consume synced memory through the same code

**On the hub nothing changes.** A pushed write is an ordinary hub note once
applied. `context_pack`, the graph leg, consolidation and the vault see it
like any other.

**`context_pack` on a node.** The replica schema is the memory schema
(`ua-memory`'s own parts), so the node runs the same `Filter`, ranker,
graph leg (its link and entity rows are rebuilt locally by the same mirror
triggers from the shipped columns) and pack builder, scoped to the replica's
principal with the `team_ids` the last pull supplied. For the same hub state
and `as_of`, the pack built on a replica equals the pack the hub builds for
that principal (acceptance 13), with two additions:

- `replica_as_of`: the hub time of the last pull;
- `stale: true` when that is older than `memory_sync_stale_after_s` (default
  300), so an agent can tell an offline pack from a current one.

The injection rule of `memory.md` §6 is evaluated from shipped columns:
`owner_type`, `owner_verified` and `human_confirmed`. Notes still pending in
the outbox are included only for their own writer and are marked `pending:
true`. A pack read on a replica, like on the hub, counts no recall.

**Local search** on a replica uses the same ranker. Its lexical statistics
are computed over the replica's contents, which are exactly the principal's
visible set, so they equal the scoped statistics the hub computes for that
principal (`memory.md` §3). Access and recall counters from local reads stay
local and are not pushed (Open questions, 8).

**Vectors.** A replica embeds locally when its node has the hub's vector
identity (`memory.md` §2), else it is lexical-only offline. Shipping the
hub's vectors is an open question (5).

**The vault.** The vault is hub-scoped and reached only in `'default'`
(`memory.md` §3, `memory_promote` and `export_memory`). Synced notes reach
the vault only through the hub, by the same tools and rules. A node never
writes replica notes into a local vault or any other plaintext file: that
would be a copy outside the encrypted replica that no forget can reach.
`[[wikilinks]]` inside a note stay text on a replica; the vault graph they
point to is resolved by the hub when online. Notes the hub creates from vault
ingest are ordinary notes and sync like any other. Syncing the vault's files
themselves is a separate design, not this one.

**Rejected: a separate offline ranker or pack builder.** Two implementations
drift, and the isolation and determinism tests of `memory.md` would have to
be written twice.

### D10. Sync is off until an organization owner turns it on

Copying notes off the hub machine is a change of risk an organization
decides, like a remote embedder (`memory.md` §2):

- organization setting `memory_replicas`: `off` (the column default, and the
  value for every organization including `'default'` at migration), `org`
  (only `org`-visible notes leave the hub) or `all` (also `team` and the
  principal's own `private` notes); changed only through
  `org_settings_update` by an `org_owner`, ledgered;
- the hub setting `memory_sync_enabled` (default `false`);
- per replica, a one-time human approval at `memory_sync_open`, bound to the
  node id, the principal and the setting's value when approved. Narrowing
  the setting later shrinks every replica on its next pull (an authority
  change, D5); widening it needs a new approval per replica.

## Data flow

```
 NODE (replica R, principal P)                     HOME HUB (org O)
 --------------------------------                  --------------------------------------
 agent calls memory_save locally
   -> outbox op {op_id, op_seq,
      kind, base_revision, args}
   -> pending row in R (P only)
                                  push ----------> memory_sync_push (node agent token)
                                                     ownership gate (owned_node, lifecycle,
                                                       token, org active) --fail--> replica_revoked
                                                     for each op in op_seq order:
                                                       stored outcome? -> return it
                                                       op_seq <= floor, no row? -> op_replayed
                                                       memory_save path as P
                                                         base current -> update
                                                         base stale   -> new note supersedes
                                                                         head, sync:conflict
                                                       record outcome, bind local: id
                                                     same tx: memory row -> feed row (seq)
                                  <---------- outcomes (ids, revisions, conflicts)
 rewrite local: ids, drop pending,
 keep failed ops for the agent

 heartbeat ------------------------------------->  memory_changes: true?
                                  <-------------
 pull {cursor, page_token} ---------------------> memory_sync_pull
                                                     ownership gate
                                                     cursor check (feed_id, seq,
                                                       fingerprint) --bad--> resync_required
                                                     epoch changed? -> full compare
                                                     feed since cursor, newest per note
                                                     scoped Filter(O, agent P, team_ids)
                                                     project for P -> view_revision
                                                     diff vs memory_sync_shipped
                                  <---------- page {upserts, removes, forgets,
                                                    next cursor, as_of, team_ids}
 one local tx: apply page,
 advance cursor, secure-delete
 removed and forgotten rows
 ack {cursor} ----------------------------------> memory_sync_ack

 local reads (memory_search, memory_get,
 context_pack) over R with the same
 ua-memory code, scoped to P,
 now = as_of + monotonic elapsed
```

## Schema (hub side)

One schema part, `memory.sync.v1`, owned by this design. It adds tables and
triggers; it adds no column to `memory`. Every table is a tenant table with
`org_id NOT NULL` and the generated organization triggers of the
organization doc.

```sql
CREATE TABLE IF NOT EXISTS memory_sync_feed (
    seq     INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id  TEXT NOT NULL,
    note_id TEXT NOT NULL,
    kind    TEXT NOT NULL CHECK (kind IN ('change','forget')),
    at      TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS memory_sync_feed_org ON memory_sync_feed (org_id, seq);

-- every write path, including the consolidation purge trigger, is caught
CREATE TRIGGER IF NOT EXISTS memory_sync_feed_insert AFTER INSERT ON memory
BEGIN INSERT INTO memory_sync_feed (org_id, note_id, kind, at)
      VALUES (NEW.org_id, NEW.id, 'change', NEW.updated_at); END;
CREATE TRIGGER IF NOT EXISTS memory_sync_feed_update AFTER UPDATE ON memory
WHEN OLD.title IS NOT NEW.title OR OLD.content IS NOT NEW.content
  OR OLD.tags IS NOT NEW.tags OR OLD.superseded_by IS NOT NEW.superseded_by
  OR OLD.expires_at IS NOT NEW.expires_at OR OLD.valid_from IS NOT NEW.valid_from
  OR OLD.valid_to IS NOT NEW.valid_to OR OLD.salience IS NOT NEW.salience
  OR OLD.confidence IS NOT NEW.confidence OR OLD.evidence IS NOT NEW.evidence
  OR OLD.contradicts IS NOT NEW.contradicts OR OLD.epistemic IS NOT NEW.epistemic
  -- plus the scope columns of memory.scope.v1: visibility, team_id,
  -- owner_type, owner, owner_verified
BEGIN INSERT INTO memory_sync_feed (org_id, note_id, kind, at)
      VALUES (NEW.org_id, NEW.id, 'change', NEW.updated_at); END;
CREATE TRIGGER IF NOT EXISTS memory_sync_feed_delete AFTER DELETE ON memory
BEGIN INSERT INTO memory_sync_feed (org_id, note_id, kind, at)
      VALUES (OLD.org_id, OLD.id, 'change',
              strftime('%Y-%m-%dT%H:%M:%S+00:00','now')); END;

CREATE TABLE IF NOT EXISTS memory_sync_authz (
    org_id TEXT PRIMARY KEY,
    epoch  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS memory_sync_replicas (
    replica_id    TEXT PRIMARY KEY,          -- hub-minted UUIDv7
    org_id        TEXT NOT NULL,
    node_id       TEXT NOT NULL,             -- the stable node id (assumed)
    agent_id      TEXT NOT NULL,             -- the principal
    status        TEXT NOT NULL CHECK (status IN ('active','revoked')),
    tiers         TEXT NOT NULL CHECK (tiers IN ('org','all')),
    approval_id   TEXT NOT NULL,
    acked_seq     INTEGER NOT NULL DEFAULT 0,
    acked_epoch   INTEGER NOT NULL DEFAULT 0,
    op_floor      INTEGER NOT NULL DEFAULT 0,
    last_pull_at  TEXT,
    revoked_at    TEXT,
    revoked_reason TEXT,
    created_at    TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS memory_sync_replicas_live
    ON memory_sync_replicas (org_id, node_id, agent_id) WHERE status = 'active';

CREATE TABLE IF NOT EXISTS memory_sync_shipped (
    org_id        TEXT NOT NULL,
    replica_id    TEXT NOT NULL REFERENCES memory_sync_replicas(replica_id),
    note_id       TEXT NOT NULL,
    view_revision TEXT NOT NULL,
    PRIMARY KEY (replica_id, note_id)
);

CREATE TABLE IF NOT EXISTS memory_sync_ops (
    org_id       TEXT NOT NULL,
    replica_id   TEXT NOT NULL REFERENCES memory_sync_replicas(replica_id),
    op_id        TEXT NOT NULL,
    op_seq       INTEGER NOT NULL,
    kind         TEXT NOT NULL,
    local_id     TEXT,                       -- 'local:<uuidv7>' for a create
    note_id      TEXT,                       -- the hub id it bound or touched
    outcome_json TEXT NOT NULL,
    client_at    TEXT,                       -- diagnosis only
    applied_at   TEXT NOT NULL,
    PRIMARY KEY (replica_id, op_id),
    UNIQUE (replica_id, op_seq)
);

CREATE TABLE IF NOT EXISTS memory_sync_forgotten (
    org_id       TEXT NOT NULL,
    note_id      TEXT NOT NULL,
    forgotten_at TEXT NOT NULL,
    PRIMARY KEY (org_id, note_id)
);
```

Notes on the schema:

- The feed records that a note changed, never its content, so pruning it
  loses nothing a resync cannot rebuild.
- The update trigger lists the projected columns only, so a counter-only
  write (access, recall, feedback counts) produces no feed row and no pull
  traffic. `human_confirmed` changes come from `memory_feedback_events`
  inserts, which add one feed row for their note through a trigger on that
  table (`memory.md` §6).
- The delete trigger reads SQLite's wall clock because `OLD` has no later
  timestamp; `at` is a fingerprint and an age for retention, never an order.
- The authority-table triggers that bump `memory_sync_authz.epoch` (on
  `team_members`, `org_memberships`, `orgs.status`, the agent lifecycle
  table and any write of a memory scope column) land with the tables they
  watch; where a table does not exist yet, that trigger is part of the slice
  that makes sync reachable for it (slice S9).

## Threat cases

| # | Threat | Defence | Acceptance |
|---|---|---|---|
| T1 | **A revoked node keeps asking.** A retired or forgotten node, a retired agent, a revoked token, a removed membership, a suspended organization. | Every sync call passes `owned_node` and the lifecycle and organization checks before reading anything; the replica is marked `revoked` and the answer tells a cooperating node to destroy it. A revoked replica id never works again. What the node already held is bounded by the unlock lease and destroyed by a cooperating node (D8). | 5, 6 |
| T2 | **A node of organization A asks for B's data.** By sending B's note ids in a push, a cursor or `replica_id` taken from B, or a guessed id. | No request carries an organization; the principal's organization comes from the credential (organization.md §1). A `replica_id` that is not the caller's own is `not_found`; a note id outside the caller's visible set, in any organization, is the same `not_found` as a missing id; cursors are checked against the caller's own replica row, never looked up by value. Canonical ids are hub-minted, so a node cannot probe by choosing ids (D2). | 9 |
| T3 | **Replay of old revisions.** A node, or someone who captured its traffic, re-sends old push operations, an old page is re-delivered to a node, or a hub is restored from an old backup. | Pushed operations are idempotent by `op_id`, and below the floor without a stored outcome they are refused `op_replayed` (D7). An edit whose base is old becomes a conflict record, never an overwrite (D3), and the pusher needs the same authority it needs online. A node ignores a page whose cursor is not ahead of its own and whose `feed_id` differs. A restored hub changes `feed_id` (`ua restore` rotates it) or fails the cursor fingerprint, which forces a full resync, so the replica converges on the restored state instead of mixing two histories. | 3, 4, 11 |
| T4 | **Clock skew.** A node clock hours ahead or behind, or set back. | No node clock orders anything or sets a stored timestamp (D4). `client_at` is diagnosis only. Replica eligibility uses hub time plus monotonic elapsed time, so a rolled-back wall clock does not resurrect expired notes. The heartbeat's existing skew rule (`NODE_CLOCK_SKEW_S`) still governs liveness. | 12 |
| T5 | **A note leaks through a link.** A visible note's `superseded_by`, `contradicts` or evidence ref names a hidden note. | The projection removes links to notes the principal cannot see, and a scope change of any note is an authority change, so affected projections are re-shipped (D5). | 8 |
| T6 | **A side channel through sync metadata.** Counts, page sizes, forget ids or `view_revision`s that depend on hidden notes. | Pages are built from the visible set only; page boundaries depend only on visible entries; forgets go only to replicas that held the note (D6); `view_revision` is a hash of the projection, which contains nothing hidden. The differential isolation test of `memory.md` §1 gains a sync leg (A8). | 8 |
| T7 | **A stolen device.** | Whole-file encryption with a keystore-held key, mode `0600`, no plaintext copies anywhere else on the node (D8, D9). | 13 |
| T8 | **A second hub reads a replica as its own data.** | A replica is a separate file opened only by the replica runner for its principal; it is never attached to the hub's database or reached by the hub's `MemoryRepo` (D8). | 10 |
| T9 | **A forgotten note comes back.** A pending offline edit to it, or an offline node that never saw the forget. | A pending operation naming a forgotten id is `not_found` and dropped (D6). A node offline past retention must resync, which drops it. A new note with the same text written later is a new write by an authorized agent, not a resurrection; the forget result says so. | 7 |
| T10 | **Write amplification or denial of service.** A node pulling in a tight loop or pushing huge batches. | Pulls long-poll (at most two open per node, like wake polls), pages are capped, pushes are capped at 64 operations and 256 KiB per call with the same per-field limits as `memory_save`, and a replica's size is capped (`memory_sync_max_replica_bytes`, default 512 MiB; over it, `replica_too_large` and a `system_doctor` row). | 14 |

## Acceptance

The test harness runs **two hubs and one node in one process**:

- **Hub H1** is the home of organizations A and B.
- **Hub H2** is a second hub. It hosts agent `cloud-1` of A and agent
  `cloud-2` of B, so it holds two replicas of H1 data, one per principal, and
  it has an organization of its own whose memory must never mix with them.
- **Node N** runs agent `laptop-1` of A with one replica.

Each participant has its own temporary home and its own injected clock. They
talk through the real HTTP routes (`axum` router called in process) behind a
fault layer that can drop a request, drop an answer after the hub committed,
delay, duplicate or reorder calls, and partition any participant. A fault
schedule is seeded, so every failure reproduces.

1. **Propagation.** A note saved on N while N is offline appears on H1 when N
   reconnects and on H2's `cloud-1` replica within one sync interval after
   that; `cloud-2` never receives it.
2. **Conflict.** N and `cloud-1` both edit one note from the same base while
   partitioned from H1. After both reconnect, one edit is the note's current
   head and the other is a `sync:conflict` note in a supersession chain with
   it; both texts are readable; the pair is listed for review; nothing is
   lost; every replica converges on the same chain.
3. **Lost answers.** A push whose answer is dropped after commit, retried
   with the same `op_id`, creates one note; a pull whose answer is dropped,
   repeated with the same cursor, returns the same page; applying a page
   twice leaves the replica unchanged.
4. **Replay.** An old push operation re-sent returns its stored outcome; one
   at or below the floor whose outcome was pruned is refused `op_replayed`;
   an old page re-delivered to N is ignored.
5. **Revocation.** After N is retired, the next pull and push are refused,
   the replica is marked revoked and N destroys it; the same for retiring the
   agent, revoking its token, removing its membership and suspending A. A
   revoked replica id never works again, and re-enabling creates a new
   replica behind a new approval. Done when the revoked node stops receiving
   within one sync interval.
6. **Unlock lease.** A node that has not pulled for longer than the lease
   refuses to open its replica until it syncs.
7. **Delete and forget.** A soft-deleted note leaves every replica within one
   interval and returns on restore; the replica holds no tombstone text. A
   forgotten note leaves every replica that held it, its text is not found
   in the replica file or WAL after the checkpoint (scanned with the key, page
   by page), a replica that never held it receives no forget, a pending
   offline edit to it is dropped as `not_found`, and a node offline across the
   forget learns it on reconnect.
8. **Scope.** Narrowing an `org` note to another owner's `private` removes it
   from N within one interval; widening ships it; removing `laptop-1` from a
   team removes that team's notes; a note superseded by a note N cannot see
   is shipped with `superseded_by` empty. **Differential:** after quiescence,
   each replica's notes are exactly the ids `memory_list` returns to its
   principal on H1, and each projection equals `memory_get`'s output for that
   principal byte for byte; inserting hidden notes (B's, another owner's
   `private`, another team's `team`, notes sharing a visible note's terms)
   changes no page, no cursor, no `view_revision` and no count a replica
   receives.
9. **Cross organization.** `cloud-2` (B) never receives an A note; a push
   from N naming a B note id gets the same `not_found` as a missing id; a
   `replica_id` or cursor of A presented with B's credential is `not_found`.
10. **Second hub isolation.** H2's own memory search and `context_pack`
    return none of the replica notes it hosts, and its replicas contain none
    of H2's own notes.
11. **Hub restore.** H1 restored from an older backup answers
    `resync_required`; N and H2 converge on the restored state; their pending
    operations are pushed again and conflict-checked.
12. **Clock skew.** With N's clock two days ahead and then two days behind,
    stored timestamps, order and conflict outcomes are unchanged; an expired
    note stays expired on N after its wall clock is set back.
13. **Encryption and packs.** No title or content of a test note appears in
    the replica file or WAL bytes; a wrong key fails to open; with no key
    the node refuses to enable sync and `system_doctor` reports `DEGRADED`.
    `context_pack` on N equals the pack H1 builds for `laptop-1` for the same
    state and `as_of`, apart from `replica_as_of` and `stale`; a session
    credential's offline read on N sees only its task's notes.
14. **Limits and long offline.** A pull loop is held to its long-poll budget;
    an oversized push is refused before anything applies; a replica past its
    size cap gets `replica_too_large`; a node offline beyond retention gets
    `cursor_expired`, resyncs from a resumable snapshot (interrupted twice
    mid-snapshot), never serves a half-written snapshot, and then pushes its
    outbox.
15. **Convergence property.** For random interleavings of writes on all three
    participants, partitions and the faults above (a property test with a
    recorded seed), once every participant has synced with no faults, every
    replica equals H1's projection for its principal and no write is lost
    without a conflict record or an explicit refusal.

## Slice plan

Each slice is one PR. Code starts only after this document's two reviews.

| Slice | What | Depends on |
|---|---|---|
| S0 | This document, two independent reviews | none |
| S1 | `memory.sync.v1` feed table and triggers, `meta.hub_id`, `feed_id` (rotated by `ua restore`), feed retention in the maintenance pass. No tool. | organization keys on `memory` (`org_id`) |
| S2 | The principal **projection** in `MemoryRepo` (`project_for`, `view_revision`), with a test that it equals `memory_get`'s output for the same principal on every corpus note | scoped recall, `memory.scope.v1` |
| S3 | Replica registry (`memory_sync_replicas`), `memory_sync_open` with its approval, the organization setting `memory_replicas`, `memory_sync_enabled`, ledger events, revocation hooks on every path of T1, `coordination_manage memory_replica_revoke` | S1, the stable node id |
| S4 | `memory_sync_pull` and `memory_sync_ack`: cursor checks, pages, shipped set, authority epoch and its triggers on the tables that exist, full resync snapshot | S1, S2, S3 |
| S5 | `memory_sync_push`: operation idempotency and floor, provisional id binding, compare-and-set through the `memory_save` path, the D3 conflict record | S2, S3 |
| S6 | The replica store on the node: encrypted file (`replica-encryption` feature), key wrapping and keystore, unlock lease, destroy, the memory schema parts plus replica metadata, replica clock | none on the hub; built in parallel with S4 and S5 |
| S7 | The node sync loop: heartbeat hint, pull, apply, ack, outbox push, failed-operation list, resync swap, revoke handling; `ua node memory status` | S4, S5, S6 |
| S8 | `memory_forget` on the hub, the forget feed entries, replica purge with secure delete | S1 and the memory lane's review; replica half after S7 |
| S9 | Local read surface on the node: `memory_search`, `memory_get`, `memory_list` and `context_pack` over the replica, staleness markers, session-grant narrowing | S7, `context_pack` (`memory.md` §6) |
| S10 | `sync_conflict` entries in the contradiction workbench | S5, the workbench (`memory.md` §4) |
| S11 | The two-hubs-one-node harness with the fault layer. Its skeleton lands with S4; each later slice adds its acceptance cases; the full matrix and the convergence property land last | grows with S4-S10 |

S1 and S6 can start as soon as their own dependencies land; everything that
ships notes off the hub (S4, S7) stays behind `memory_sync_enabled = false`
and the organization setting until S3's revocation hooks are in.

## Open questions

Each has a recommended answer; the reviewers confirm or change it.

1. **Which tiers may leave the hub by default?** Recommended: `off` for every
   organization, including `'default'`, with `org` and `all` as explicit
   owner choices (D10). Copying private notes onto laptops is the larger risk
   and should never be the result of an upgrade.
2. **A second hub hosting many principals: one replica each, or one shared?**
   Recommended: one per principal. A shared replica would hold the union of
   several principals' views and rely on the second hub to separate them,
   which moves the fence off the home hub. The cost is duplicated
   `org`-visible notes, acceptable at this scale; deduplicating storage
   below the replica boundary can come later without changing the protocol.
3. **Which node clients get replicas?** Recommended: only the Rust `ua`
   binary in node mode in this design. A node client without
   `memory_sync_v1` in `node_features` keeps working online and gets no
   replica.
4. **Where does `memory_forget` live?** Recommended: in the memory family,
   specified by D6, landing as slice S8 with the memory lane's review, since
   it is a memory-domain write that applies with or without sync.
5. **Ship the hub's vectors?** Recommended: yes, opt-in, when the node
   advertises the same vector identity; the node checks each vector's
   `content_sha` against the shipped text and treats a mismatch as missing.
   Vectors carry the same visibility as the text they came from, so they add
   no new exposure; they save the node a model and its download.
6. **Hub identity.** Recommended: `meta.hub_id`, a UUIDv7 minted at store
   creation, never rewritten, carried through `ua backup` and `ua restore`,
   while `feed_id` rotates on restore. If the identity design (the stable
   node id work) introduces a hub id, use that one instead.
7. **May a replica narrow what it holds** (tags, recency), for small devices?
   Recommended: not in the first version. Ship the full visible set under the
   size cap; add narrowing later as a request field that can only remove
   candidates, with the statistics caveat that local ranking then differs
   from the hub's.
8. **Offline access and recall counters.** Recommended: not synced in the
   first version. They are not part of the revision, they would add a write
   per read, and `recall_maintenance`'s "never recalled" signal tolerates the
   gap. Revisit if the maintenance pass shows offline-heavy agents being
   mis-pruned.
9. **Automatic supersession on conflict, or both current until reviewed?**
   Recommended: automatic supersession in arrival order plus a workbench
   entry (D3). It gives the charter's supersession record, keeps default
   search to one current note, and the review can flip it with one restore.
10. **Encryption library.** Recommended: rusqlite's bundled SQLCipher build
    with vendored crypto behind the `replica-encryption` feature, with the
    binary-size budget measured before it is set, as for the embeddings
    feature (`memory.md` §2). If the build cost on some targets is too high,
    the alternative is a SQLite build with a multiple-ciphers extension; the
    file format choice is then recorded in this document.
