# Evidence export and the independent verifier

Status: S2 (checkpoint signing and key store), S3 (`ua evidence export`,
`hash_v = 2`, and offline `sign --bundle`), S4 (standalone offline
`ua evidence verify --bundle` and checked-in fixtures) and S6 (the signed git
anchor, see S6 below) are implemented. S5 (the verified `(kind, id)` pair,
recorded in the approval events at decision time) is specified in "The approval
receipt" and "S5: the verified pair lives in the ledger" below; its code lands
with #2852. The `/api/evidence/*` HTTP endpoint remains a later slice (HTTP
routes still return `501`). Scope: track G2 (#2716).

## What this decides

An organization must be able to hand an outside party a file that proves:

1. **Who approved what** — a named human approved this exact action,
   under this policy revision, at this point in the ledger.
2. **What an agent did** — the run, the attempt, the tool calls and the artifact
   revisions it produced or read.
3. **That the record is intact and was not edited afterwards** — verified
   offline, on a machine that has never talked to the hub.

This document fixes the bundle format, what is hashed, what a receipt binds, and
what `ua evidence verify` checks. It does not cover the provenance graph, SIEM
streaming, or retention; those are G3.

## Trust model

The verifier trusts exactly three things, and none of them is the hub:

| Trusted input | Why it is trusted | Where it comes from |
| --- | --- | --- |
| One or more Ed25519 public keys, by key id | The operator delivered them out of band | A file the verifier is given, never the bundle |
| A checkpoint the verifier already holds, or genesis | It was pinned when the export was first accepted | Operator or a prior verification |
| Its own recomputation | It is the verifier | The bundle plus the rules below |

Three claims are separate, and the output must keep them separate:

- **Integrity** — the bytes are what they were. Proven by recomputing each row's
  hash and, depending on the class, the ledger chain or the organization's
  running hash.
- **Authorship** — the holder of key `K` attested this checkpoint. Proven by the
  signature. The key is operator-held (`## Keys`), so this is not a claim that
  the hub process signed anything.
- **Completeness** — nothing was withheld from the stated range. Proven only
  *relative to a pinned checkpoint*, and the basis depends on the bundle class
  (next section): for a `hub` bundle, every global `seq` in the window appears
  exactly once and the chain from the end back to the pinned point is
  continuous; for an `org` bundle, that organization's rows occupy an absolute
  `org_seq` range `[pinned_count + 1 .. pinned_count + N]` whose running hash,
  cumulative count and the global window's bounding hashes are signed in the
  checkpoint — complete *relative to the hub's signed statement of the window*,
  not proof that the hub omitted nothing (see Bundle classes).
  Neither class can prove the hub did not end the range early; a verifier given
  a later pinned checkpoint can detect a shortened range, one that was not,
  cannot. The output says which case it is in.

This is the point of signing checkpoints rather than only hashing rows: anyone
with write access to the database can rewrite a row and recompute every
subsequent hash. A signature over a checkpoint is the only thing they cannot
recompute without the key. A bundle without a trusted signature proves
integrity, not authorship, and must say so.

## Bundle classes and what each can prove

`event_log` is one global chain and is never forked (`docs/organization.md`,
The ledger). An organization's export cannot carry the global `seq` of its
rows — the gaps would reveal hub-wide volume — and its rows are linked through
other organizations' rows, so it is not chain-continuous on its own. One
completeness rule therefore cannot serve both readers. A bundle declares its
class in `manifest.json`:

| Class | Rows | Sequence basis | Chain claim |
| --- | --- | --- | --- |
| `hub` | every row in the window | global `seq` | full: continuity back to the pinned checkpoint or genesis, no gaps, no duplicates |
| `org` | one organization's rows | `org_seq`, absolute from genesis in global `seq` order | each row's own hash, plus a per-organization running hash signed in the checkpoint; cross-organization linkage is reported as *not provable from this bundle* |

For an `org` bundle the checkpoint signs `{class: "org", org_id, window,
global_from_hash, global_head_hash, org_row_count, org_chain_hash, key_id,
signed_at}`:

- `org_seq` is **absolute** — the organization's cumulative row index from
  genesis — so a bundle covers `[pinned_count + 1, pinned_count + N]` and
  continuity across successive bundles is checkable against the pinned
  checkpoint's count instead of restarting at 1 in every file.
- `org_chain_hash` is the fold `H(prev_org_chain_hash || entry_hash)` over that
  organization's rows from genesis, seeded from the pinned checkpoint's value
  (empty at genesis). `org_row_count` is the cumulative count at the window's
  closing row, not the number of rows in this bundle.
- `global_from_hash` is the `entry_hash` of the global row the window starts
  after, and `global_head_hash` the `entry_hash` of its closing row. They pin
  where the window sits on the global chain by hash alone: the checkpoint
  carries **no global sequence number**, because two endpoints would be
  subtracted to recover the hub-wide row count for the window — the volume
  `docs/organization.md` keeps out of an organization's export. A holder of a
  hub checkpoint locates both hashes in the global chain itself.
- `window` is the export window's time bounds, not a sequence range.

The verifier recomputes each row's `entry_hash` under its `hash_v`, checks
`org_seq` runs from `pinned_count + 1` to `pinned_count + N` with no gap or
duplicate, refolds the running hash, and compares both against the signed
values. When a later hub checkpoint or a `hub` bundle is available it also
resolves `global_from_hash` and `global_head_hash` in the global chain and
confirms the window sits where the hub places it.

That proves the organization's own rows were neither edited, reordered nor
dropped *relative to the hub's signed statement of the window*. It cannot, by
itself, prove the hub included every row it held: `org_seq`, the fold, the
count and the window hashes are all produced by the same hub at export time, so
a row omitted mid-window yields a bundle that is internally consistent.
Detecting that omission needs the global chain — a `hub` bundle, or a verifier
that can resolve the signed hashes against a later hub checkpoint.
The verdict prints the class and this limitation, so a reader cannot mistake
the narrower claim for the wider one. In particular, an unpinned `org` bundle
starting at genesis (`global_from_hash = 0000…0000`) proves integrity and
authorship and refolds `org_chain_hash` against the signed checkpoint, so it
exits `0` with `completeness: "unverified"` until a `--hub-bundle` cross-check
or `--prev-checkpoint` is supplied; an incremental `org` bundle starting after
genesis without `--prev-checkpoint` cannot refold `org_chain_hash` at all and
exits `2` (`missing_pinned_checkpoint`).

`org`-class bundles map the entity ids the exporter writes in `approvals/`,
`artifacts/index.json` and `evidence/rows.jsonl` to dense per-organization
ordinals (`1, 2, …`, the id's position among the organization's rows in the
checkpoint's export snapshot, see Determinism), omit hub-global
`config_revisions.id`/`approval_id` from `policy/revisions.json` (and
`event_ulid`, except in a default-organization bundle, where it names the
bundle's own config row so a stubbed commit keeps its position),
and include only the policy revisions the bundle cites, with each revision's
digest but without its document (policy documents name identities across the
hub).

What an `org` bundle still exposes, because the ledger rows must hash:

- **Hub-wide ids in ledger payloads.** Each unredacted row in
  `ledger/events.jsonl` keeps the payload text recorded at write time, so its
  `task_id`, `approval_id`, `deliverable_id` and similar fields are the
  hub-wide autoincrement ids. The dense ordinals cover only the files the
  exporter writes; they do not hide hub-wide volume from a reader of the
  ledger rows.
- **Foreign row hashes and adjacency.** Every row's `prev_hash` is the
  `entry_hash` of the previous *global* row, which is often another
  organization's. A reader learns those foreign hashes and whether any foreign
  rows sit between two consecutive rows of this organization.
- **Other organizations' ORG-EVENT-DEFAULT rows (default organization only).**
  Until `org_guard` admits another organization's ledger, the hub writes
  remaining unconverted families (memory, graph, tokens, and pre-migration
  historical approval/deliverable rows) to the default organization's ledger.
  New `agent.approval.*` (#3106), `agent.deliverable.*` (#3107),
  `agent.github.policy_authorization.*` (#3155), `agent.task.workflow`
  (#3155), and client `sdk.*` (`evidence_append`, #3155) events are written to
  the affected row's own organization ledger and never enter a
  default-organization `org` bundle (not even as stubs). For remaining
  `ORG-EVENT-DEFAULT` rows and any pre-migration foreign rows in `default`, a
  default-organization `org` bundle stubs, as `cross_org_events`, every row the
  allow-list would export that is not provably the default organization's.

  Organizations may also export an unsigned `ua.evidence.bundle.v3` `org`
  bundle directly over MCP/HTTP via the read-only `evidence_bundle_export`
  tool (`#3155`, capped at 2 MiB inline). Access is gated by the handler's
  `require_org_operator(..., OrgRole::Auditor, &org)` authority check (verified
  humans holding `OrgOwner`, `OrgAdmin`, or `Auditor` in the caller's
  organization, or hub `Operator` in `default`; all agents are refused by the
  handler while preserving the `Developer ⊇ Reviewer` profile ladder). Client
  `sdk.*` rows remain stubbed whole in `ledger/events.jsonl`
  (`unlisted_payload`) while emitting a server-derived, metadata-only
  `client_asserted` provenance row in `evidence/rows.jsonl` carrying zero
  client payload text. In a `default` `org` bundle, emitting that metadata row
  requires the row's server-recorded `originator` to belong exclusively to
  `default` in the frozen snapshot (`sdk_originators`, compared
  case-insensitively on ASCII against foreign claims across `agents`,
  `org_memberships`, `agent_tokens`, `agent_sessions`, and `principal_names`);
  when a non-default organization holds the same org-local label, `default`'s
  `sdk.*` rows from that originator deterministically fail closed as bare
  `unlisted_payload` stubs with no `client_asserted` row in `default`'s `org`
  bundle, while non-default `org` bundles and `hub` bundles still emit
  `client_asserted` rows with each row's own `org_id` (see
  `docs/org-evidence-export.md`). One ownership rule decides, from
  recorded facts only and never from live tables:
  1. a payload `org_id` decides;
  2. hub-level configuration (policy revisions, the MCP registry, OAuth,
     evidence keys) is the default organization's, and an evidence
     checkpoint's rows are its checkpoint's organization's (a `hub` checkpoint
     is the default organization's; checkpoint owners are frozen in the
     snapshot), so another organization's checkpoint ids and timing never
     appear in clear;
  3. in the families whose writers neutralize another organization's row
     (approvals, tasks, tokens, sessions, session credentials), a
     non-`system` originator or a set caller label (`agent`, `agent_label`,
     `node`, `actor`, `requested_by`, `resolved_by`) proves the default
     organization's own row: the CLI's `ua init` and `ua token issue|revoke`
     rows, or a deleted task's completion by its agent;
  4. otherwise the row's approval, deliverable, task, token, session-credential
     or session ids (a delegation by its task's), matched against the default
     organization's ids frozen in the checkpoint's snapshot;
  5. an approval row with no labels and a neutral originator is another
     organization's (the hub always labels the default organization's).

  A row none of these attributes (a `system` row about an entity deleted
  before the checkpoint) is stubbed too, so `cross_org_events` means "another
  organization's row, or one whose owner the recorded facts cannot prove".
  Rows of other families are already stubbed by the allow-list. What remains
  visible is each stub's position, time and hash, so other organizations'
  activity volume and timing still show.
- **Per-organization approval events vs. pre-migration history.** Approval
  events (`agent.approval.*`) are written to the approval row's own
  organization with clear labels, originator, and verified `(kind, id)` pairs,
  so a non-default organization's `org` bundle exports and verifies its own
  approvals, receipts, separation of duties, and dense per-organization
  `approval_id` ordinals in `evidence/rows.jsonl` (mirroring `task_id`).
  Pre-migration approval events written before this change remain permanently
  in the append-only `default` ledger (Cases A and B in
  `docs/org-approval-events.md`): any approval whose requested or resolved
  event still sits in `default` is counted in `withheld.json` as
  `approvals_in_default_ledger`. In a pure pre-migration window (`withheld > 0`,
  no receipts), `verdict.approvals` is `unverified` and
  `verdict.separation_of_duties` is `not_applicable`; in a migration-spanning
  window (`withheld > 0`, with receipts), `verdict.approvals` is `unverified`
  and `verdict.separation_of_duties` still refuses any self-approval while
  capping a passing result at `hub-asserted`. Deliverable events
  (`agent.deliverable.*`) are likewise written to the deliverable's own
  organization ledger (#3107): when `withheld.classes.deliverables_in_default_ledger`
  is `0` (absent), a non-default `org` bundle verifies artifact bindings,
  release state, and index completeness (`artifact_index_incomplete`) by the
  same rules as `default` (`verified`, `hub-asserted` when run links or policy
  citations are unbound, or `not-applicable` when empty), and refuses forged
  `release_status: "not_provable_in_org_bundle"` (`broken_artifact_trace`).
  Only when pre-migration deliverable or approval rows sit in `default`
  (`deliverables_in_default_ledger > 0` or `approvals_in_default_ledger > 0`)
  does a non-default `org` bundle emit `release_status: "not_provable_in_org_bundle"`
  (never `"unreleased"`), and when `deliverables_in_default_ledger > 0`,
  `verdict.artifacts` remains `unverified`.

## Bundle layout

```text
bundle/
  manifest.json            # class, format version, window, counts, every hashed file with sha256
  manifest.sig             # Ed25519 signature over manifest.json's digest
  producer.json            # export time, host, tool version — reported, never hashed
  ledger/events.jsonl      # canonical JSON, one event per line, ascending seq (hub) or org_seq (org)
  ledger/checkpoint.json   # {class, seq|global_from_hash,global_head_hash,org_row_count,org_chain_hash, key_id, signed_at, signature}
  approvals/<id>.json      # one receipt per approval in range
  evidence/rows.jsonl      # evidence records and their labels
  policy/revisions.json    # the policy revisions the receipts cite
  artifacts/index.json     # artifact id, revision, revision_id, sha256, size, media type, release_status
  withheld.json            # classes deliberately left out, with counts
  anchor/commit            # optional (S6): the raw anchor commit object, present only with manifest.anchor
```

Rules that make the bundle verifiable:

- **Canonical JSON for bundle files** (sorted keys, integers only, RFC 3339 UTC,
  no floating point, no `null` vs absent ambiguity). This is the bundle encoder,
  defined here; it is **not** the ledger's row-hash encoder. Ledger rows are
  re-hashed with the encoder their `hash_v` names, because imported Python rows
  were hashed over a form that accepts floats and must keep verifying.
- **One ordering**: events by `seq` (class `hub`) or `org_seq` (class `org`),
  receipts by approval id, artifacts by id. No maps keyed by something the
  writer chooses.
- **Export metadata is outside the hashed set.** Export time, host and tool
  version live in `producer.json`, a separate file that is not listed in the
  manifest and not covered by the bundle digest. The verifier reports it and
  never treats it as evidence.
- **No content by default.** Artifacts are referenced by hash and size.
  Including bytes is opt-in per export and changes the bundle class.
- **Owner-only filesystem modes on Unix.** `ua evidence export` (and
  `export_bundle` / `export_bundle_anchored`) creates the bundle output
  directory, any missing parent directories, and every bundle subdirectory
  (`ledger/`, `approvals/`, `evidence/`, `policy/`, `artifacts/`,
  `computations/`, `anchor/`) with mode `0700`, tightening a pre-existing empty
  output directory to `0700` while refusing symlinks and non-empty directories.
  Every written bundle file — including `manifest.json`, `producer.json`,
  `withheld.json`, `ledger/events.jsonl`, `ledger/checkpoint.json`, receipts,
  indexes, anchor commits, and `manifest.sig` written offline by
  `ua evidence sign --bundle` (together with its temporary staging file prior
  to atomic install) — is created directly with mode `0600` (`O_CREAT | O_EXCL
  | O_NOFOLLOW`) rather than the process umask, so exported bundles outside the
  `0700` hub home are never briefly readable by other local accounts. On
  non-Unix platforms, platform default permissions apply.

### What an auditor can read: the egress allow-list

Decided with the owner in review round 3: egress is an **allow-list**, not a
deny-list. A deny-list over keys and text that clients choose cannot promise
"never carries secrets", and it also refused real hubs' own rows forever (a
task titled "Rotate Bearer tokens", a session credential's public id). So a
ledger row leaves the hub **in clear** only when all of these hold:

1. Its channel has an export rule in the checked-in table
   `crates/ua-store/src/evidence_bundle/export_schema.rs` (`CHANNEL_RULES`).
2. Every payload key is listed in that rule, and every value has the rule's
   type: integer, boolean, enum, ULID, id (`[A-Za-z0-9._:-]`, ≤ 128), hex
   digest, RFC 3339 timestamp, known-safe label (`[A-Za-z0-9._:@/+-]`, ≤ 200, no
   whitespace), or arrays of these. `null` is accepted for every type.
3. No free-text field holds text. Free-text fields (titles, notes, reasons)
   export only as `null` or `""`, which is what the hub writes for another
   organization's rows (`ledger_text`). A policy diff is hub-only text: in clear
   in an operator-only `hub` bundle, free text in an `org` bundle.
4. The row's envelope (originator, episode, causal parent, dedupe key) is a
   safe label or absent.
5. The backstop pattern scanner finds nothing in any string the row would
   carry (session credentials, PEM keys, `Bearer`/`Basic` credentials, URL
   userinfo, provider and platform token prefixes, AWS keys, JWTs).

The rules export the hub-authored rows an audit needs: approval requested,
resolved and consumed events; policy, profile and approval-rule revisions;
deliverable created, revised, release-authorized, released, release-cancelled
and tampered events; agent token issue, rotate and revoke; OAuth session
revocation and reuse detection; node session credential mint, revoke and
refusal; MCP server registry changes (secret names, never values); task
creation and completion ids; task assignment and claims (who delegated a task,
to whom, and which agent claimed it); session reaping; the evidence key store
and checkpoint events. Every other hub family is classified as a stub family,
and client payloads (`sdk.*`, `agent.log`) and unknown channels are never exported
in clear. `tests/it/evidence_bundle.rs`
(`every_hub_channel_is_classified_for_egress`) fails when the code emits a hub
channel literal the table does not classify.

**Assignment rows.** `agent.delegation.created` (`delegation_id`, `task_id`,
`from_agent`, `to_agent`, `deadline`, `callback`), `agent.delegation.claimed`
(`delegation_id`, `task_id`, `agent`, `claim_generation`) and
`agent.task.claimed` (`task_id`, `agent`, `lock_expires_at`, `renewal`,
`replaced_expired_claim`) export in clear. What the work was does not: a
task's title keeps its `agent.task.created` row a stub, no assignment row holds
the assignment text, and `agent.delegation.completed`, `failed`, `cancelled`,
`released` and `retried` stay stubs because they carry results or reasons. A
reader who holds a bundle therefore learns the agent labels and when each
claim was taken or renewed. A label that is not a known-safe label stubs its
row.

The reference verifier (`ua evidence verify`) checks a bundle against the
allow-list it was built with, so a build from before this rule that reads the
bundle's format refuses these rows (`unlisted_payload_in_clear`). Check such a
bundle with the same or a later `ua`, or with `ua-verify`, which applies no
allow-list.

**Free text is stubbed with its whole row, not digested field by field.**
`hash_v` 1 and 2 commit to the payload as one string. Replacing a title with
its digest would change those bytes, and the verifier could no longer recompute
the row's `entry_hash`, so the row would prove nothing. A row with free text
is therefore a hash-only stub. (A later hash form that commits to each
field's digest would allow field-level export.)

**Row contents never block an export.** Every row the rules do not export is
stubbed and counted; the scanner only ever stubs. The exporter still refuses
for its own reasons (a non-empty output directory, a checkpoint that does not
match the ledger, a snapshot bound to another checkpoint), never because of
what a row says. Exporter-built records follow the same rule: a receipt label
or policy actor that is not a safe label becomes `[redacted-label]`; a policy
document the scanner flags is dropped (its digest stays); an artifact entry
that is not typed is withheld and counted.

### Hash-only stubs

A stub keeps the chain-linking fields (`seq` or `org_seq`, `ulid`,
`created_at`, `prev_hash`, `entry_hash`, `org_id`, `hash_v`), sets
`redacted: true`, `redacted_class`, `channel: "[redacted]"` and `payload: ""`,
drops the envelope, and is counted in `withheld.json` and
`manifest.counts.redacted_events`. The classes:

| Class | Rows |
| --- | --- |
| `private_message_bodies` | `agent.message.*`, `agent.mailbox.*` |
| `private_records` | handoff channels, `private.*`, `*.private.*` |
| `unlisted_payload` | client payloads (`sdk.*`, `agent.log`), unknown channels, and listed rows with an unlisted key or a mistyped value |
| `free_text_payload` | listed rows that carry free text, and hub families stubbed whole |
| `scanner_withheld` | rows the backstop scanner flagged |
| `unparseable_payload` | payloads that are not strict JSON (`NaN`/`Infinity`, trailing text, duplicate keys, nesting past 128 levels, a string past 1 MiB) |
| `cross_org_events` | another organization's ORG-EVENT-DEFAULT rows (or rows whose owner cannot be told), in a default-organization `org` bundle only |

The verifier checks each stub's stripped fields, `hash_v` rules and chain
linkage, and never claims a stub was payload-hash-verified:
`verdict.redacted_events` lists them and `integrity.basis` reports per-row
coverage. It refuses any row in clear that the allow-list would have stubbed
(`unlisted_payload_in_clear`, or `forbidden_private_content` for restricted
channels and scanner hits).

**A stub is the exporter's assertion.** The hash form commits to the payload
and the channel together, so a stub cannot show which channel it hid. The
verifier bounds what a stub may claim and says what it cannot check:

- every stub must be counted in `withheld.json` under its class;
- `cross_org_events` appears only in a default-organization `org` bundle;
- with `--hub-bundle`, a stub whose row the verified hub bundle carries in
  clear is refused (`unjustified_redaction`) unless the org-class rules stub
  that row too (hub-only text), or it is a `cross_org_events` stub that the
  exporter's own ownership rule, applied to the hub row, does not prove the
  default organization's. The cross-check's facts are the hub row itself and
  what the hub bundle proves about entities that are never deleted
  (deliverables by their `org_id` rows, `hub` checkpoints); it infers nothing
  about tasks, tokens, credentials or sessions across rows, because the
  exporter could not know one deleted before the checkpoint. A stub the rule
  proves the default organization's (a labelled token row, a task row by its
  agent, a default deliverable's release) refuses. A stub whose owner the hub
  bundle cannot prove (a `system` session reap, an unlabelled credential
  refusal) is accepted on the hub's word, and `completeness` is then
  `hub-asserted`, with the count in its basis;
- whenever `redacted_events > 0`, the `completeness`, `approvals`,
  `separation_of_duties` and `artifacts` statuses drop from `verified` or
  `not-applicable` to `partial`, and their bases and the warnings say that
  receipts, releases, cross-links and separation of duties cover rows in clear
  only. A stubbed approval with its receipt dropped is not detectable from the
  bundle alone.

`partial` stays coarse for now: nearly every real bundle carries some
free-text stub (task titles, memory notes), so `partial` appears whether a
stub hides an approval or a task title. Narrowing it to the stubs that could
be a claim's own row is tracked in #174.

Operator-only `hub` bundles carry the full policy documents and their diffs,
which can name other organizations' identities; receipts in a hub bundle use
`[redacted-label]` for those organizations' labels, but policy text is
exported as written.

## What is hashed, and under which version

The ledger already versions its hash form (`docs/organization.md`, The ledger):

- `hash_v = 1` covers nine fields and is what imported and pre-tenancy rows use.
- `hash_v = 2` covers the same nine plus `org_id`.
- The verifier selects the form per row from `hash_v`, refuses any other value,
  and refuses a `hash_v = 1` row whose `seq` is after the first `hash_v = 2` row.

On top of that:

- `manifest.json` carries a `sha256` per hashed file. The bundle digest is the
  hash of the manifest with the `digest` field removed; `producer.json` is not
  in the manifest and therefore not covered.
- A receipt's digest is the hash of its canonical body. Receipts carry no
  signature of their own: their digests travel in the manifest, and the
  manifest is what the checkpoint signature covers. Authorship of a receipt is
  therefore "the holder of key `K` attested this checkpoint and the manifest it
  signs", not a per-receipt signature.
- A checkpoint's signature covers `{class, format, org_id, seq, hash, key_id,
  signed_at}` for class `hub` and `{class, format, org_id, window,
  global_from_hash, global_head_hash, org_row_count, org_chain_hash, key_id,
  signed_at}` for class `org`. `format` is the domain tag
  `ua.evidence.checkpoint.v1`, so a signature over a checkpoint cannot be
  replayed as a signature over a different object type.

## The approval receipt

One receipt per approval. The receipt is what makes an approval auditable
without replaying the whole hub.

| Field | Meaning | Bound to |
| --- | --- | --- |
| `receipt_id` | Deterministic: hash of the fields below | recomputed |
| `approval_id`, `org_id` | The row this receipt is about | the resolved event (by `ledger`) |
| `tool`, `action_digest` | The governed action and the hash of its canonical payload | the resolved event |
| `request_digest` | Hash of the request as the requester submitted it | hub-asserted |
| `policy_revision`, `policy_digest` | The policy in force when the decision was recorded | the verifier's policy timeline |
| `requester` | Identity label and kind | label: `agent.approval.requested` when in the bundle; kind hub-asserted |
| `resolver` | Identity label, kind, and transport (`ui`, `http`, `mcp`, `cli`, `slack`) | label and transport: the resolved event; kind hub-asserted |
| `requester_pair` | The requester's verified `{kind, id}` (format `v2` only; absent when not recorded) | `requested_by_kind` / `_id` of `agent.approval.requested` when in the bundle; else hub-asserted, read from that ledger event, never from the `approvals` row |
| `resolver_pair` | The resolver's verified `{kind, id}` (format `v2` only; absent when not recorded) | `resolved_by_kind` / `_id` of the resolved event this receipt binds |
| `requester_pair_source` | Where `requester_pair` (or its absence) was read: `bundle`, `ledger`, or `legacy_default` (format `v2`, omitted only on pre-migration Case A receipts whose resolved event sits in `default`) | `bundle`: the requested event is in the bundle and the pair is bound to it; `ledger`: it is not, and the pair is hub-asserted; `legacy_default`: split-transition Case B receipt in a non-default `org` bundle whose requested event sits in `default` (bounded by `approvals_in_default_ledger`) |
| `requester_pair_ref` | `{seq, head_hash}` of the `agent.approval.requested` ledger row a `ledger` pair was read from (`org_seq` in place of `seq` in an `org` bundle: the bundle's own organization's sequence, not a global one) | present exactly when the source is `ledger`; must lie before the bundle's window, or name a hash-only stub the bundle holds inside it by that stub's hash (a different hash is `receipt_event_mismatch`; a position inside the window the bundle holds no event at is `requester_pair_unavailable`) |
| `requested_id_source` | Which key of the `agent.approval.requested` event named the approval: `approval_id`, or `ref_id` for the imported `{kind: "approval", ref_id}` shape (`approval_id` wins when an event carries both; format `v2`, present on `bundle` and `ledger` receipts) | `bundle` source: recomputed from the requested event; `ledger` source: hub-asserted, and must be one of the two; absent on Case A and `legacy_default` Case B receipts |
| `resolver_is_requester` | Whether the resolver is the requester | recomputed from the two pairs when both are present (kind and id, never an id alone); else from clear labels; else the resolved event's own `resolver_is_requester`, which redaction does not touch and a later withdrawal cannot rewrite |
| `resolver_is_requester_source` | Which rule decided `resolver_is_requester`: `pair`, `label` or `snapshot` (format `v2`) | recomputed: `pair` iff both pairs are present; `label` when a pair is missing and both labels are in clear; `snapshot` otherwise |
| `decision` | `approved`, `denied` or `revoked` | the resolved event |
| `decided_at`, `expires_at` | Decision time and any one-time window | `decided_at` is exactly the resolved event's time; `expires_at` the event's |
| `ledger` | `{seq, hash}` (class `hub`) or `{org_seq, hash}` (class `org`) of the event that recorded the decision | the event |
| `run_id`, `attempt` | The execution the approval authorizes, if any | hub-asserted |
| `covers` | Artifact revisions (`id`, `sha256`) released under the approval | `agent.deliverable.released` events |

A receipt carries no free-text reason: reasons are not in the ledger and change
with a later resolution. Its fields come from the hash-verified resolved event or
from the approval's columns as they stood at the checkpoint. The resolver's
*label* is one of the latter, and a relay cancel rewrites `resolved_by` after the
fact, so the snapshot freezes the self-resolved list it computes at the
checkpoint instead of trusting the row on every export. That list takes the
decision's own `resolver_is_requester` fact from the resolved event where the
hub recorded one (#2880), so a rewrite after the fact cannot change it; the row
answers only for a decision recorded before that field existed.

The receipt's own `kind` fields are hub-asserted and speak their own vocabulary
(`human`, `agent`, `service`); nothing in the bundle checks them. The *verified*
pair — agent / node / user / system — is a different fact, recorded in the
`agent.approval.requested` and `agent.approval.resolved` events, and check 7 is
what reports it (S5 below). From bundle format `ua.evidence.bundle.v2` (#2889;
preserved unchanged in `ua.evidence.bundle.v3`)
the receipt also carries both pairs, so the receipt's own
`resolver_is_requester` is decided by them (see "Receipts carry the pairs"
below).

**The resolver's `kind`.** An approve's resolver is always `human`. A deny or
revoke whose `resolver_is_requester` is true is the requester withdrawing its
own request, and its resolver is `agent`; any other is `human`. Because
`resolver_is_requester` is decided by pair when both pairs are recorded, a
renamed agent that withdraws its own request under its new name is exported as
`agent`, and two principals that happen to share a label are not one resolver.

A receipt carries no signature of its own. Its digest is listed in the manifest,
which the operator's checkpoint signature covers, so a receipt's authorship is
the signer's attestation of the bundle, not a separate per-receipt key.

Binding rules the verifier enforces:

- The receipt is bound to the hash-verified `agent.approval.resolved` event it
  points at (the latest resolution of its approval in the bundle; a second
  receipt for the same event refuses). `action_digest`, `tool`, the normalized
  `decision`, `resolver.transport` and `expires_at` must equal the event's;
  `resolver.label` must equal the event's `resolved_by`. `decided_at` must be
  RFC 3339 and equal the event's `created_at` (an incremental bundle may not
  hold the request, so no looser bound would be provable). Where the
  bundle holds the requested event, `requester.label` must equal its
  `requested_by`. A changed payload needs a new approval; a receipt for a
  different payload is a refusal, not a warning.
- The verifier picks the policy revision in force itself, from a timeline. A
  revision whose `agent.config.revision` event the bundle carries in clear is
  ordered by that hash-verified event's position in the bundle (`seq` in a
  `hub` bundle, `org_seq` in an `org` bundle), never by its time: ledger
  timestamps have one-second resolution, and the gated policy commit
  (request, approve, consume, then the commit's config event) puts the new
  revision in the same second as the approval that authorized it. A row
  cites the latest bound revision whose config event precedes it in the
  bundle. A revision listed in `policy/revisions.json` whose config event the
  bundle carries only as a stub (a default-organization `org` bundle stubs
  every real commit, whose text `diff` is hub-only) is ordered by that stub's
  position, which its listed `event_ulid` names (a stub keeps its ULID), and
  is hub-asserted. A revision the bundle carries no event for counts from its
  listed `created_at` (at or before the row's time) and is hub-asserted;
  revisions are numbered in commit order, so the higher candidate wins. The
  exporter lists only revisions whose config event sits at or before the
  checkpoint's head (`seq`), never one committed after it in the head's
  second, so a fixed checkpoint's re-export never changes (a revision with no
  config event at all, a legacy row, counts by its `created_at`). An
  artifact whose `agent.deliverable.revised` event is outside the bundle is
  ordered by `recorded_at`, and a bound revision in the same second is then
  reported as not bound. The revision in force for the resolved event is the
  one the receipt must cite (or none, when none was). Every `kind = "policy"` config
  event in the bundle must have its revision listed with the same digest
  (`policy_revision_missing`, `policy_ledger_mismatch`), so the list cannot be
  shortened or its dates edited to move the choice. "No revision was in
  force" counts as proven only when the bundle is complete from genesis: a
  `hub` bundle from `seq` 1, with no unhashed legacy prefix and no stub (a
  stub's channel is not visible, so it could be a config event, for example
  one whose diff is free text). In such a bundle a listed policy revision
  with no config event is refused (`policy_revision_unbound`): only a
  revision committed before the ledger existed has none, and such a ledger
  starts with an unhashed legacy prefix. An `org` bundle never qualifies: its
  window folds hashed rows only, so a ledger that began before hashing shows
  it no legacy prefix, and its signed checkpoint does not commit to one (a
  non-default organization's config events sit in the default ledger in any
  case). Otherwise the policy citation, and separation of duties with it, is
  hub-asserted. By the same rule a bound citation counts as proven only when
  no stub lies between its revision's config event and the row: the stub
  could be a later commit (for example one whose diff the scanner withheld),
  so a receipt that skips it is hub-asserted. Every timestamp the verifier compares must be strict
  RFC 3339 (`YYYY-MM-DDTHH:MM:SS`, an optional fraction of up to nine digits,
  `Z` or `±HH:MM`, nothing after it).
- Only hash-verified rows (in clear and carrying an `entry_hash`) feed the
  policy timeline, the approval history, release state and artifact bindings.
  An unhashed legacy row is reported in `unhashed_legacy_prefix` and can only
  leave a claim hub-asserted, never verified.
- A one-time approval names the revisions it covers. A release at a different
  revision is refused even if the approval is still live.
- `resolver` must be a human. The *receipt's* resolver kind is the hub's word:
  the receipt's own `kind` vocabulary (`human`) is not something a bundle can
  check. Beside it, the resolved event records the resolver's verified
  `(kind, id)` from slice I7a on (a human carries none until memberships exist),
  and the separation-of-duties claim reads that pair there rather than from the
  receipt; an approval decided before that slice carries none. An approved
  receipt whose resolver is its requester is refused whatever the policy says:
  that is the hub's own invariant (`approval_resolve` refuses self-approval). A
  policy rule that names the tool is reported as an extra, never required.
- In a `hub` bundle another organization's requester and resolver labels are
  the fixed placeholder `[redacted-label]` (the ledger records `null` for
  them), their verified pairs are `null` in the events and check 7 reads them
  as not recorded (its case 4), with `resolver_is_requester` carrying the
  labels' separation-of-duties fact, and that organization's free-text `reason`
  is omitted. Those resolvers are reported as hub-asserted.

## S5: the verified pair lives in the ledger, not in a receipt field

Decision (2026-12-01): no receipt table and no new schema part. The verified
`(kind, id)` of each side of an approval goes into the ledger event that
already records that fact, and the receipt is read exactly as it is today.

**Where the pairs go.**

| Event | Fields | Source |
| --- | --- | --- |
| `agent.approval.requested` | `requested_by_kind`, `requested_by_id` | the requester's `Caller.principal_kind` / `principal_id` at request time |
| `agent.approval.resolved` | `resolved_by_kind`, `resolved_by_id` | the same pair from the resolver's credential |

Both come from the credential's own pair (slice I7a, condition D1) and never
from a tool argument. A caller whose credential names no principal writes
neither field: the pair is **absent**, never `null` and never a "not recorded"
sentinel, and an absent pair means only that it was not recorded — never that
a different principal acted.

**Egress.** Both pairs are on the export allow-list
(`crates/ua-store/src/evidence_bundle/export_schema.rs`), as a principal-kind
enum and an opaque id. `self_approved: Bool` is allow-listed on
`agent.approval.resolved` too (#3102, #3467): present when an `org_owner`
resolved its own request in its own non-default organization, or when a
verified hub owner in `default` resolved its own one-shot `dispatch_task`
request from a live Control Center browser session with
`approval_owner_dispatch_self_approve_enabled = true` and no policy
separation-of-duties rule for `dispatch_task`, and absent otherwise. That is
not cosmetic: the exporter stubs any row carrying an unlisted key, so a pair
left off the list would turn both approval events into hash-only stubs and
take every receipt with them. A `self_approved` receipt still carries
`resolver_is_requester: true`. The offline verifier (`ua-verify`, both Core
and Extended) accepts a requester-approved receipt only when all five hold:
`self_approved: true`, organization `"default"`, tool `"dispatch_task"`,
one-shot (no reusable pass grant or non-`once` scope), and the bundled policy
document names no separation-of-duties rule covering `dispatch_task` (including
glob/omitted-`tool` rules, failing closed on `unregistered_drift`, unmatched
non-builtin `policy_document_sha256`, duplicate policy revision numbers,
missing documents, or absent policy evidence); every other
requester-approved receipt remains `receipt_sod_violation`. Because a bundle
cannot prove hub-owner identity on its own, the verifier never grades such a
claim as independently verified and reports it as `approved by its requester
(hub owner, as recorded by the hub)` (`HubAsserted` in Extended). Older
verifiers refuse bundles containing such a receipt with
`receipt_sod_violation`. The field check accepts
`null`, so a **redacted** pair — another organization's — exports as `null`
rather than stubbing the row. An **unrecorded** pair is different: the writer
omits both keys, so it is absent from the payload altogether, and nothing
exports it as `null`.

**What lands now, and what waits for people.** The requester's pair is recorded
today, because an agent credential names an agent id. The resolver's is
recorded for a deny or revoke made by the requester (an agent). For a *human*
resolver it stays absent: people have no principal id until memberships (M1),
so `AuthIdentity::principal` is `None` and the resolved event carries no pair.
The wiring lands now and the resolver pair begins to appear with M1; until then
every approved receipt's resolver pair is reported not recorded, which is the truthful answer
and not a fabricated one. This is stated here because it changes what "the
approver's kind and id" can mean for #2852 today.

**Other organizations.** Both events sit in the default organization's ledger,
and `approvals::ledger_label` already writes another organization's requester
or resolver label as `null` there. The pairs follow the same rule: when the
approval's organization is not the default, `requested_by_kind` / `_id` and
`resolved_by_kind` / `_id` are emitted as **`null`**, exactly as the label is.
That `null` says "this ledger does not carry it", which is deliberately
different from an absent field's "not recorded". A `hub` bundle therefore holds
no other organization's pair, and check 7 takes case 4 for it — `hub-asserted`,
naming the side — rather than a comparison it did not make.

**Why the receipt did not change at first.** (Superseded by format `v2`,
below; kept as the reasoning for `v1`.) Every
receipt struct (`ApprovalReceipt`, `ReceiptActor`, `ReceiptResolver`, …) is
`deny_unknown_fields` (`crates/ua-store/src/evidence_bundle/mod.rs`), so a new
receipt field is refused by every verifier already deployed; bumping the bundle
format to carry it would be a second, avoidable cost. The pair does not need to
be in the receipt: the receipt is bound to the resolved event, and the pair is
in that event's hash-verified payload. The verifier reads it there. So an
export produces the same receipt bytes as today for the same checkpoint — a
pre-upgrade checkpoint re-exports byte-identical, and a post-upgrade one differs
only because its events differ.

**Separation of duties.** Check 7 compares `(kind, id)` when both pairs are
recorded, and never an id alone: an id is only meaningful with its kind, and
the kinds are separate namespaces (an agent id and a node id cannot be the same
principal). The comparison decides in this order:

1. **Both pairs recorded and equal** — refused, with `receipt_sod_violation`,
   whatever the labels say and whatever the policy says. A matching pair is
   self-approval in its strongest form.
2. **Both pairs recorded and different** — not a violation. The claim is
   `verified` only when the receipt's two labels are bound to hash-verified
   events *and* the policy in force is bound to its `agent.config.revision`
   event; with any of those unbound it is `hub-asserted`, and the basis names
   what is unbound. A pair comparison does not upgrade a claim on its own.
3. **Pairs different while the labels agree** — not a violation, because the
   pair is the identity and a label is a display name two principals can share.
   But the claim cannot be `verified`: two equal labels on an approve point at a
   hub defect, since the hub's own self-approval guard compares labels. The
   basis records the disagreement so it is visible, and the claim is
   `hub-asserted`.
4. **Either pair absent or `null`** — a pre-upgrade approval, a `hub` bundle
   that nulled another organization's pair, or a human resolver before M1. The
   check falls back to the labels it compares today and the best it can report
   is `hub-asserted`, with the basis naming the side that is not recorded. It
   is never `verified`, and never `pass`.
5. **No approve in clear in this bundle** — `not-applicable`.

The requester's pair is read from the `agent.approval.requested` event, so a
bundle that does not carry that event (an incremental or `org` bundle) cannot
compare by pair and takes case 4. That is expected, and it is why the same
checkpoint can be `verified` in a `hub` bundle and `hub-asserted` in a slice of
it.

**The relay's cancel path.** `relay::cancel` (the withdrawn-draft path) moves a
pending approval to `denied`, an approved one to `revoked`, rewrites the row's
`resolved_by`, and emits `relay.cancelled` — not `agent.approval.resolved`. So
a relay cancel is a withdrawal of a draft, not an approval decision about the
action, and it is excluded from receipts: the draft's approval keeps the receipt
of its last real decision, or has none if it never had one.

The pair in the event does not by itself make that row rewrite harmless: a
receipt whose labels are redacted could not otherwise tell who resolved the
approval, and check 7's last-approve read falls back to the receipt's flag.
#2880 fixed that at the decision rather than at the rewrite: `approval_resolve`
records `resolver_is_requester` in the `agent.approval.resolved` payload — a
fact, not a label, so the cross-organization redaction that nulls `resolved_by`
leaves it in place — and the snapshot's self-resolved list prefers it, then a
clear `resolved_by` label from the ledger event itself, falling back to
`approvals.resolved_by` only for a legacy redacted decision whose live row
still matches the checkpointed decision (matching status, `resolved_at` at or
before the cutoff, no post-decision `relay.cancelled` and no post-checkpoint
`agent.approval.resolved`). If a legacy redacted decision has no pre-existing frozen snapshot and its live
row was rewritten after the decision, the snapshot records that approval as
indeterminate rather than failing snapshot capture globally: fresh checkpoints
and export windows that do not emit a receipt for that approval still succeed,
while any export that needs its `resolver_is_requester` fact fails closed
(`conflict`) rather than trusting mutable row state. The snapshot also cuts the resolved-event scan by the checkpoint's ledger `seq` and
keeps every approval whose `agent.approval.resolved` event is at or before that
`seq`, even if a post-checkpoint withdrawal later moved `approvals.resolved_at`
past the cutoff (#2884). A withdrawal still rewrites the row, and the row is
still what the UI
shows; what the row can no longer do is change what a later checkpoint records.
Re-exporting an older checkpoint is unaffected: it serves the list it froze.

**The pre-strip digest needs nothing new.** The requested event already carries
`payload_sha256`, computed at request time from the payload as the requester
submitted it (`approvals.rs`, `canonical_sha256_of`), so the pre-strip digest is
a ledger fact today and the relay's later strip cannot change it. The receipt's
`request_digest` is a different value and stays hub-asserted: it covers the raw
payload, the requester label and the tool (`snapshot.rs`), so it cannot be
checked against the requested event without that payload in clear.

**What the code changes.** I7a (#213, landed) writes the pair onto the
`approvals` row. This slice adds the same values to the two event payloads, with
the nulling rule beside `ledger_label`, and teaches check 7 the comparison
above. No schema part, no migration, no change to the receipt's bytes: the
verifier reads the pair from events it already binds to.

## Receipts carry the pairs: bundle format `v2` (#2889)

S5 kept the pairs out of the receipt, and that left one decision on labels:
`resolver_is_requester`, which the exporter derived and the verifier recomputed
from the receipt's two labels. The hub decides "the resolver is the requester"
by pair (`approval_resolve`), so a renamed agent withdrawing its own request
under its new name was exported as a human decision, and until this change the
hub refused that withdrawal so it would wait for a person instead.

**What changed.**

- The manifest's `format` moved to `ua.evidence.bundle.v2` (and now
  `ua.evidence.bundle.v3` with `#3158` Slice 3b, which keeps all v2 receipt
  pair rules and adds `computations/definitions.json`). A `v2`/`v3` receipt may
  carry `requester_pair` and `resolver_pair`, each `{kind, id}`, copied from
  the approval events (`requested_by_kind` / `_id`, `resolved_by_kind` /
  `_id`) and never from the `approvals` row. A pair the event does not record
  (absent, or `null` for a pre-migration Case A approval in a `hub` ledger) is
  absent from the receipt; a pre-migration Case A receipt never carries one.
- Export and verify decide `resolver_is_requester` by the two pairs when both
  are present, comparing kind and id; otherwise by the labels when both are in
  clear, exactly as `v1`; otherwise by the resolved event's recorded fact
  through the checkpoint snapshot, as before. `approval_resolve` writes the
  event's own `resolver_is_requester` fact by the same rule.
- The requester pair comes from the `agent.approval.requested` event in the
  bundle when the bundle carries it. An incremental bundle that starts after
  the request reads it from that same hash-chained ledger event before the
  checkpoint; in such a bundle the requester pair is the hub's word and the
  approvals claim names it as hub-asserted. The receipt says which:
  `requester_pair_source` is `bundle`, `ledger`, or (for a split-transition
  Case B approval in a non-default `org` bundle whose request still sits in
  `default`) `legacy_default`. A `ledger` pair names
  its row in `requester_pair_ref` (`{seq, head_hash}` in a `hub` bundle,
  `{org_seq, head_hash}` in an `org` bundle, where `org_seq` is the bundle's
  own organization's sequence).
- A `ledger` ref may point inside the bundle's window only at a hash-only stub
  (egress redacts some requested events, such as the imported shape). The
  verifier does not take the stub's hash on trust: chain verification has
  already recomputed the next event's entry hash over the stub's
  `entry_hash`, up to the signed checkpoint, so the ref must equal that
  chain-bound hash.
- Requested events name their approval by `approval_id`, or, in the imported
  shape, by `{kind: "approval", ref_id: "<id>"}`. The receipt records which
  matched in `requested_id_source`, so the fallback is visible rather than
  implicit.
- Export fails closed when the requested event is in neither place: an
  approval whose resolved event is in its own organization's ledger and whose
  `agent.approval.requested` event is neither in the bundle nor in the
  hash-chained ledger before the checkpoint (nor, for a non-default `org`
  bundle, a pre-migration request in `default` yielding Case B
  `legacy_default`) stops the export with `requester_pair_unavailable` rather
  than decide `resolver_is_requester` by labels. A requested event that is
  found but records no pair (a pre-upgrade request) is not unavailable: the
  labels decide, as before.
- `resolver_is_requester_source` names the rule that decided
  `resolver_is_requester`: `pair`, `label` or `snapshot`. The resolver's
  `agent` / `human` kind follows `resolver_is_requester`, so with a pair
  missing a human whose label equals the requester's is reported as `agent`
  for a deny or revoke; the source makes that visible, and the approvals claim
  counts the receipts decided by label.
- With the receipt deciding by pair, `approval_resolve` no longer also requires
  the label the request recorded for a requester's own deny or revoke: the pair
  alone identifies the requester when the request recorded one.

**What the verifier checks for a `v2` receipt.** `resolver_pair` must equal the
bound resolved event's pair (both absent counts as equal); `requester_pair`
must equal the requested event's pair when the bundle carries that event; a
pre-migration Case A receipt (a non-default organization whose bound resolved
event sits in `default`) with a pair, a `requester_pair_source`, a
`requester_pair_ref`, or a `requested_id_source` is refused; and
`resolver_is_requester` must equal the recomputation above. Every non-Case-A
`v2` receipt must carry `requester_pair_source` (omitting it is always refused
with `receipt_event_mismatch`, even in a migration-spanning bundle): `bundle`
requires the requested event in the bundle and no ref; `ledger` requires a ref
and the requested event absent from the bundle, and the ref must carry the
bundle's own sequence (`seq` in `hub`, `org_seq` in `org`), lie at or before
the bundle's head, and, inside the bundle's event window, name a hash-only stub
by its hash (an event the bundle carries in clear must be the `bundle` source);
`legacy_default` is accepted only in a non-default `org` bundle when the
requested event is absent and `requester_pair`/`requester_pair_ref`/`requested_id_source`
are absent, and the total count of `legacy_default` receipts must not exceed
`withheld.classes["approvals_in_default_ledger"]`. `resolver_is_requester_source`
must equal the rule the pairs and labels present select. The approvals claim
counts the `ledger`-sourced requester pairs as hub-asserted, flags
split-transition `hub` receipts with a missing requester pair as `hub-asserted`
(`pair_missing_requester`), and lists how many receipts were decided by label
and by the checkpoint's recorded fact. A disagreement is
`receipt_event_mismatch` (exit `1`). An absent pair is "not recorded", never a
different principal. Pairs live inside the receipt body, so they are covered by
`receipt_id` and by the manifest digest like every other field.

**Older bundles still verify.** The verifier accepts
`ua.evidence.bundle.v1`, `ua.evidence.bundle.v2`, and `ua.evidence.bundle.v3`
(the current format written by the exporter). A `v1` bundle is checked
exactly as before: its receipts must carry no pair and none of
`requester_pair_source`, `requester_pair_ref` or `resolver_is_requester_source`
(a `v1` receipt with one is refused, `receipt_format_mismatch`), and its `resolver_is_requester` is
recomputed from the labels. A receipt without pairs serializes, and hashes to
its `receipt_id`, exactly as a `v1` receipt did, so the receipt bytes of a
pair-less approval do not change; the manifest's `format` does. A verifier
built before `v3` (`v0.1.x` and earlier) refuses a `v3` bundle fail-closed as
`invalid_manifest` (exit `1`) during manifest parsing, because `ManifestCounts`
uses `deny_unknown_fields` and rejects `counts.computation_definitions` before
format dispatch.
`ua evidence sign-bundle` signs any known format.

## What `ua evidence verify` checks

Exit codes: `0` verified, `1` refused (with a machine-readable reason and the
offending sequence or field), `2` cannot verify (missing input, unknown key,
unsupported version). A refusal is never downgraded to a warning.

1. **Format and filesystem safety.** Version known; `manifest.files` lists
   exactly the required files plus `approvals/<id>.json` with a positive
   canonical decimal id (`approvals/010.json`, `approvals/+10.json` and any
   other path refuse, `unexpected_bundle_file`); every listed file is present
   and parses strictly to its schema; unlisted files on disk are reported and
   never counted as evidence; symlinks anywhere in the bundle directory and
   non-regular files are refused (`exit 1`); per-file and total read sizes are
   capped before loading into memory. `manifest.window` must equal the first
   and last event times (`hub`) or the checkpoint's window (`org`).
2. **Manifest digest and per-file digests.**
3. **Checkpoint signature** against the pinned anchor. An unknown key id is `2`,
   never a pass; a key read from the same database is reported as
   `valid_in_store_only` and is not authorship. Then the **external anchor**
   (S6), when the manifest carries one: its class is read before any file
   rule, and the signed commit is checked as S6 describes. A field this
   verifier does not know is `2` only when every check that does not depend
   on it passes; a failure there is the refusal (`1`) it would be without
   the field, so an injected unknown field cannot turn a tamper into "cannot
   verify", whether or not `manifest.sig` is present, its key pinned, or the
   key revoked:
   - An unknown **anchor class** (or an anchor the verifier cannot check
     offline): the rest of the bundle is in a format the verifier knows, so
     every other check in this list runs and any refusal wins. Files the
     manifest lists outside the known layout are taken to belong to the
     anchor: their digests are checked, they are not parsed (only scanned
     as text, when they are UTF-8, for content a bundle must never carry),
     and a warning names each one (a path under `approvals/` is still
     refused, `unexpected_bundle_file`).
   - An unknown bundle **`format`** or **`artifact_content`** with a
     checkpoint in the known format: the ledger rows are in a schema the
     verifier does not know and are not read. The checks that run first are
     the manifest digest, the manifest paths and every listed file's digest;
     a `ledger/checkpoint.json` that is listed, present and strict JSON (else
     `1`: `missing_required_file`, `missing_file` or `invalid_checkpoint`);
     its fields, its agreement with the manifest and its digest; the
     checkpoint signature and `manifest.sig` under the pinned key the
     checkpoint names, refused or deferred exactly as in the main path; and
     the pinned `hub`/`org` head against the checkpoint (`shortened_range`,
     `pinned_checkpoint_mismatch`, `pinned_org_mismatch`, `org_window_gap`,
     and `org_chain_hash_mismatch` when the pinned count equals the
     checkpoint's). A pin cannot be checked against rows the verifier cannot
     read, so for these fields the pinned head is compared with the
     checkpoint only.
   - An unknown **checkpoint `format`**: the checkpoint's fields are not
     checked either. The manifest digest, paths and file digests are
     checked, and `manifest.sig` is checked under the key the checkpoint's
     `checkpoint.key_id` names, refused or deferred as in the main path.
     How the checkpoint is read depends on the bundle format. With a
     **known** bundle format (and `artifact_content`), `checkpoint.json`
     must still parse strictly as a checkpoint file of the known shape
     before its `format` is looked at, so a checkpoint whose `key_id` is
     missing or not a string (or that lacks another field of that shape, or
     carries a top-level field it does not have) is `invalid_checkpoint`
     (`1`), whatever the trust. With an **unknown** bundle `format` or
     `artifact_content`, only its `format` and `checkpoint.key_id` are read
     from the JSON, and a checkpoint that names no key (the field missing or
     not a string) names `""`, so with `--anchor-key` it is `key_mismatch`
     (`1`) and with a trust file an unknown key (`2`). **Neither the
     checkpoint signature nor any pinned `hub`/`org` head is checked: with a
     pin set, a bundle whose checkpoint format is unknown stays `2`** (cannot verify),
     never `0`. That is the owner's decision: refusing it would turn a
     genuine future-format bundle into a refusal for every pinned verifier.
4. **Row hashes and chain continuity.** Every unredacted row's `entry_hash` is
   recomputed under its `hash_v`; redacted hash-only stubs are checked for
   stripped fields, `hash_v` rules, and chain linkage, with per-row coverage
   reported in `integrity` and `redacted_events`. For class `hub`, continuity is
   checked from the checkpoint back to the pinned point or genesis. For class
   `org`, continuity is the signed running hash (check 5).
5. **Sequence basis.** Class `hub`: every global `seq` in the window appears
   once, in order, with no gap or duplicate. Class `org`: `org_seq` runs from
   `pinned_count + 1` to `pinned_count + N` with no gap or duplicate, the
   refolded `org_chain_hash` and the cumulative `org_row_count` equal the signed
   values, and — when a later hub checkpoint is available — the signed
   `global_from_hash` and `global_head_hash` resolve in the global chain with
   the bundle's rows between them. A mismatch is a refusal; an `org` bundle from
   genesis with no pinned checkpoint or hub cross-check exits `0` while
   reporting completeness as `unverified`, never as a pass; an incremental `org`
   bundle without a pinned checkpoint exits `2`.
6. **Downgrade refusal** — a `hash_v = 1` row after the first `hash_v = 2` row.
7. **Receipts** — digest matches the manifest, every field the resolved event
   records matches it (The approval receipt), a `v2` receipt's
   `requester_pair` / `resolver_pair` match the events that record them, its
   `requester_pair_source` and `requester_pair_ref` agree with where the
   requested event is, its `resolver_is_requester` matches the pairs when both
   are present (the labels otherwise) and `resolver_is_requester_source` names
   that rule, resolver is a human (by the hub's word), the policy
   cited is the one in force, `covers` matches the artifact index. Separation of duties runs over **every** approve in the
   bundle's approval history, not only the latest resolution: a self-approval
   later revoked is still refused. Policy revisions are matched on
   `(kind, revision)` (`kind = "policy"`); in `hub` bundles each revision's
   `document` is re-hashed against `document_sha256` and its `sod_tools` derived
   from it, and a `sod_tools` list without its document is refused. The
   `separation_of_duties` claim is `verified` only when every approve's
   resolver and requester labels and the policy in force are bound to
   hash-verified events in the bundle; otherwise it is `hub-asserted`, with the
   basis naming what is not bound. The `approvals` claim reports the receipts
   bound to their events, `hub-asserted` resolvers or partial legacy pairs, or
   `unverified` when `withheld.classes["approvals_in_default_ledger"] > 0`
   (pre-migration or migration-spanning non-default `org` bundles).
8. **Cross-links** — every unredacted approval event has a receipt and every
   receipt has an event; `ledger.seq`/`ledger.org_seq` and `ledger.hash` in the
   receipt resolve.
9. **Trace** — release state comes from the bundle's hash-verified
   `agent.deliverable.released` / `.release_cancelled` events and the full
   approval history: a revision is released when its latest release event is
   not cancelled and that release's approval's latest resolution approves it.
   The reported `release_status` must be exactly the state those rows give, in
   both directions: released → `released` (with the full trace artifact →
   task → run/attempt when the task was dispatched → policy revision →
   approval → `receipt.covers`; a release needs a claim and a review, not a
   dispatch run, so a run link is optional, and when present `run_id` pairs
   with a positive `attempt`; a missing link is hub-asserted, and a released
   entry with none is refused when its receipt names a run, a defence in
   depth only, since the hub links `approvals.run_id` only for dispatch
   approvals, never for a release);
   cancelled, or approval denied or revoked → `release_revoked`; a release
   whose approval resolution is not in the bundle → `release_not_in_bundle`
   (or `not_provable_in_org_bundle` in a non-default organization's `org`
   bundle); no release event → `unreleased` in a bundle complete from genesis
   (it holds every release event), otherwise `unreleased`,
   `release_not_in_bundle` (a live release the snapshot recorded) or
   `not_provable_in_org_bundle`. Releases and revised events are matched to
   an artifact by its `revision_id` (the hub's revision row id, which the
   ledger payloads carry, in every bundle that carries deliverable rows; a
   non-default organization's bundle carries ordinals instead, see below),
   never by content, so two
   deliverables with identical bytes stay apart; each release event must name
   the artifact's sha256 (and, in a `hub` bundle, its deliverable), a
   `revision_id` may appear in one entry only, and in an `org` bundle one
   organization-local deliverable id maps to one hub deliverable. A hidden
   release is `release_hidden`, a `released` claim the rows do not give is
   `release_not_bound`, and any other disagreement is
   `release_status_mismatch`. Only `released` carries an approval id. Every
   artifact's `policy_revision` must be the revision in force for its revised
   event, or absent when none was. When that event is outside the bundle the
   exporter still orders it by its ledger position (it knows every config
   event's); the verifier sees only `recorded_at`, a one-second time, and
   accepts the revision in force before that second or any revision recorded
   in it, as hub-asserted (the entry is unbound). Receipts and evidence rows
   are ordered by positions inside the bundle; a non-default organization's
   bundle carries no config rows (they sit in the default ledger) and lists
   no `event_ulid`, so its rows' citations are ordered by one-second time and
   are always hub-asserted: a same-second commit can be cited there. The
   position ordering is exact for `hub` and default-organization bundles. The artifact's `run_id` and `attempt` are frozen in
   the checkpoint's snapshot (`dispatch_runs` rows cascade away with their
   task). An artifact's `recorded_at` is its revised event's time, wherever
   that event sits, so consecutive bundles report the same time; the verifier
   requires it when the bundle holds the event (`broken_artifact_trace`
   otherwise). The exporter
   includes a revision when its revised event or another deliverable row
   naming it (release authorized, released, cancelled, tampered) sits in the
   bundle's window (a release made by an approval resolved in the
   window is one of them), by ledger `seq`, never by timestamps (a revision recorded after the head in the
   head's second stays out of every re-export; a revision row with no revised
   event, which no hub path writes, is never exported). A non-default
   organization's bundle carries none of the default ledger's deliverable
   rows, so its entries carry an organization-local `revision_id` (the
   revision's ordinal among that organization's revisions) instead of the
   hub-wide row id. The index must also be **complete**, not merely
   self-consistent: every hash-verified `agent.deliverable.revised`,
   `.release_authorized`, `.released`, `.release_cancelled` or `.tampered`
   row in the bundle's scope (each names a `revision_id`) whose
   `revision_id` has no `artifacts/index.json` entry refuses with
   `artifact_index_incomplete`, released or not, whatever `covers` says.
   Another organization's rows in a default-organization bundle are stubs,
   so they never demand an entry. Without that check a key
   holder could empty the index, shorten a receipt's `covers` and re-sign, and
   the bundle would verify at exit 0 as `not-applicable` ("no artifact in this
   bundle") while the ledger rows naming the deliverable sat in clear in the
   same bundle. The
   `artifacts` claim is `verified` when every entry is bound to a hash-verified
   `agent.deliverable.revised` event (revision, sha256, size, and in `hub`
   bundles the deliverable and task ids) and `hub-asserted` otherwise. It is
   also `hub-asserted`, with the count in its basis, when a released entry
   carries no run link (a dispatch run is not visible in the bundle), or when
   an artifact's policy citation cannot be proven: a citation is proven only
   when its revision is bound to a config event in the bundle with no stub
   between that event and the artifact's revised event, and "no policy" only
   in a `hub` bundle complete from genesis. A released entry with no run link
   is refused when its receipt names a run (defence in depth; on real data a
   release receipt names none). An authorize or tamper row names its
   revision's sha256: an entry with other bytes for that `revision_id` is
   refused (`release_not_bound`). A `hub` bundle complete from genesis that
   lists a policy revision with no config event is refused
   (`policy_revision_unbound`); `org` bundles never apply this rule, since
   they cannot see an unhashed legacy prefix. In a
   non-default organization's `org` bundle it is `unverified`, "not covered":
   that organization's deliverable rows sit in the default ledger, so the
   bundle cannot show which artifacts exist, and an empty index is never
   read as "no artifact".
   `evidence/rows.jsonl` is rebuilt from the evidence-channel events in clear
   (`evidence.*`, `agent.approval.*`, `agent.deliverable.*`); an extra, missing
   or altered row refuses (`evidence_row_mismatch`). In an `org` bundle a row's
   task ordinal is checked only for presence. Every lookup (policy
   revisions by `(kind, revision)`, the timeline, revised and release events
   by revision id) is indexed, so verification is linear in the bundle's
   size.
10. **Egress in clear** — a row in clear that the allow-list would stub is
    refused (`unlisted_payload_in_clear`; `forbidden_private_content` for a
    restricted channel or a scanner hit), and every other bundle file is
    scanned with the backstop (key and value patterns, nested JSON) and
    refused on a hit.
11. **Unhashed or legacy rows** — reported explicitly with their count and
    sequence range; never silently accepted as verified.
12. **Withheld classes** — `withheld.json` is scoped strictly to the
    checkpoint's window and organization class, read from the checkpoint's
    export snapshot (Determinism), must count every stub under its class, and
    is reported as part of the verdict, so a reader knows what the bundle
    deliberately does not contain. The table counts themselves are the hub's
    word.

The verdict reports `integrity`, `authorship`, `completeness`,
`separation_of_duties`, `approvals`, `artifacts` and `anchor`, each with a status
(`verified`, `refused`, `unverified`, `not-applicable`, `hub-asserted` for a
claim the bundle carries only on the exporting hub's word, or `partial` when
redacted stubs could hide what the claim is about) and its basis, so a
reader cannot mistake "hashes match" for "the hub is honest".

`ua evidence sign --bundle` runs every one of these checks except authorship
before it signs, and refuses to sign a bundle the verifier would refuse.

## Determinism

Re-exporting a checkpoint gives the same bytes. The ledger rows are immutable,
but `withheld.json` counts and `org` ordinals come from tables that later
deletes change (an expired-session purge, a deleted task). So the hub freezes
an export snapshot when it writes the checkpoint (`ua evidence checkpoint`), in
the append-only `evidence_export_snapshot` table: the timestamps of the
withheld tables' rows at or before the checkpoint's cutoff, the
`message_index` rows, and for an `org` checkpoint the organization's task,
approval and deliverable ids, which revisions had a live release, and which
resolved approvals were resolved by their requester (the ledger records `null`
labels for other organizations). Every export of that checkpoint counts and
maps from the snapshot; receipts and release state come from immutable ledger
rows, so a revoke or cancel after the checkpoint changes nothing. A checkpoint
written before snapshots existed freezes its snapshot on its first export.
Ordinals are stable per checkpoint; two checkpoints taken around a delete can
give one task different ordinals.

The snapshot table is append-only against every write path: `BEFORE UPDATE`
and `BEFORE DELETE` triggers, and a `BEFORE INSERT` trigger that refuses an
existing key (SQLite runs no `DELETE` trigger for `INSERT OR REPLACE` /
`REPLACE`, so without it a replace would swap the row) or a checkpoint that
does not exist. Each snapshot records its checkpoint's class, organization and
digest, and the exporter refuses a snapshot that does not match.
`evidence_key_store.v3.no_replace` adds the same `BEFORE INSERT` guard to
`evidence_checkpoint` and `evidence_key`, so a replace can no longer clear a
signed checkpoint's signature or swap a public key. All three tables are rowid
tables, so a `REPLACE` that names an existing `rowid` with a new key would also
evict the guarded row; `evidence_bundle_snapshot.v2.insert_guards` and
`evidence_key_store.v4.no_rowid_replace` refuse an insert whose `rowid`
already exists. The `*_immutable` update triggers compare every column but the
implicit `rowid`, so `UPDATE OR REPLACE ... SET rowid = <victim>` could move one
row onto another's rowid and the conflict resolution would delete the victim;
`evidence_bundle_snapshot.v3.no_rowid_update` and
`evidence_key_store.v5.no_rowid_update` add `BEFORE UPDATE` triggers that
refuse any change of `rowid` on all three tables, whatever
`recursive_triggers` is set to.

The schema parts, in order: `evidence_bundle_snapshot.v1` (the table and its
update and delete triggers, unchanged since it was first applied),
`evidence_key_store.v3.no_replace`, `evidence_bundle_snapshot.v2.insert_guards`
(key, rowid and checkpoint-exists guards),
`evidence_key_store.v4.no_rowid_replace`,
`evidence_bundle_snapshot.v3.no_rowid_update` and
`evidence_key_store.v5.no_rowid_update`. Snapshots are written in format
`ua.evidence.export_snapshot.v3`, which holds the checkpoint binding, the live
release revisions, the self-resolution facts, the frozen approval facts
(`request_digest`, `run_id`, `attempt`), the frozen artifact run facts
(`run_id`, `attempt` per revision), the per-approval default-ledger withheld
stamps (`seq`, `created_at` so incremental exports bound by `seq > start_seq`
rather than timestamp alone), and the organization's owned ids
(including its checkpoints). A `v1` or `v2` snapshot is refused with a clear
error naming what it lacks: the append-only table cannot re-capture it, so its
checkpoint needs a new checkpoint. A development database created by this
branch at 3afef4dc must be recreated, because the v1 part's text was edited
there and is now restored (the hub refuses to open it, with that message). A
database from d2d6763b or e3210c05 opens; only its older-format snapshots are
unexportable.

A planted row with `rowid = -1` in any of the three tables makes every later
normal insert match the rowid guard (a `BEFORE INSERT` trigger sees
`NEW.rowid = -1` before the row is assigned one), so key rotation,
checkpointing and snapshot capture are refused with an "immutable" message
until the row is removed. That is raw-SQL operator access, the same capability
as dropping a trigger; no hub path writes an explicit rowid.

A database writer with raw SQL can still insert a snapshot for a checkpoint
that has none yet, copying its binding. That is an operator capability like
dropping a trigger, not a path the hub offers: `ua evidence checkpoint`
freezes the snapshot in the checkpoint's own transaction.

## Keys

- Ed25519. The key id travels in the checkpoint; the public key never travels in
  the bundle.
- Rotation: old public keys stay in the verifier's trust file so old bundles
  still verify; a bundle signed by a key the verifier does not have is `2`.
- Revocation: a retired key stays in the store so older bundles verify, but a
  revoked key is refused outright and every checkpoint naming it no longer
  verifies. Revocation is authoritative at the trust anchor, not in the
  database: the verifier stops pinning the key, passes `--revoked-key-id`
  (repeatable), or lists the key id in `--trust-file` (`revoked_key_ids`), and
  a checkpoint or bundle signed by a key on that list exits `2` even if the
  database's `revoked_at` column was cleared. The store's `revoked_at` is
  advisory — it is a convenience for the hub's own CLI, and anyone who can
  write the database can clear it.
- Trust anchor: the key row sits in the same database as the checkpoint, so a
  verifier that trusts it is trusting the database it protects. `ua evidence
  verify` therefore takes `--anchor-key` and `--anchor-key-id` (or
  `--trust-file`, which holds rotated `keys` and `revoked_key_ids`) obtained
  out of band. Without a pinned anchor or trust file the verdict is
  `valid_in_store_only`, which is not authorship and exits `2`.
- Custody is operator-held (decided 2026-11-22): the hub never holds the signing
  key. It writes the checkpoint row and its JSON file (`checkpoint --out`), and
  the operator signs that checkpoint file offline with `sign --checkpoint-file`,
  which recomputes the digest locally and displays every field before signing,
  so the operator never signs an opaque digest handed over by a compromised hub.
  A hub-owned key would protect only against database editors, which the hash
  chain already covers.
- The offline commands (`key-generate`, `sign`) do not open or create a hub
  database. They read and write key and checkpoint files only, and zeroize seed
  buffers in memory on drop.

## What must never be in a bundle

Managed secret values, provider credentials, tokens, passkeys, session
credentials, message bodies, and any free text or client payload. The
allow-list exports only typed hub rows; everything else leaves as a hash-only
stub, and the verifier refuses a bundle that carries such a row in clear.
`withheld.json` names the classes and counts, so absence is visible rather than
silent.

## Testability

The format is testable without a hub:

- Fixtures in the repository: one good bundle of each class, one with a flipped
  byte, one with a dropped event, one with a reordered pair, one `org`-class
  bundle missing a row inside its own range, one signed by an unknown key, one
  with a receipt bound to a different payload, one containing a private record.
- Property tests: for any valid bundle, flipping one byte anywhere in a hashed
  file refuses; dropping or duplicating a sequence (global or `org_seq`)
  refuses; re-signing the checkpoint with a different key refuses.
- The producer's own `verify.json` is never trusted; the verifier recomputes.

## Slices and gates

| Slice | Content | Gate |
| --- | --- | --- |
| S1 | This document | Normal review |
| S2 | Checkpoint signing and the key store | Red tier — ledger semantics |
| S3 | `ua evidence export` and the bundle writer | Red tier — data egress |
| S4 | `ua evidence verify` CLI and fixtures | Ships with S3 |
| S5 | A receipt for every approval; the verified `(kind, id)` recorded in the approval events at decision time | Red tier — approval semantics |
| S6 | Anchor: the signed commit is recorded in the manifest and its signature verified (implemented, see S6 below) | Red tier |

S3 without S2 is not shippable: an unsigned bundle proves integrity only, and
shipping it would invite the wrong reading.

## Decisions (recorded 2026-11-22)

1. **Anchor: a signed git commit in a repository the organization controls.** No
   timestamp authority is added. The bundle records the anchor commit and the ref
   it sits on; the verifier checks that commit's signature against a pinned key
   and reads the time from the commit. The manifest's `anchor` object keeps a
   class field so an RFC 3161 token can be added later without a format change;
   an anchor class the verifier does not know is `2` (cannot verify), never a pass.
2. **Artifact content: hash-only by default.** Content inclusion is opt-in per
   export and recorded in the manifest class.
3. **Key custody: operator-held.** The signing key is held offline by the owner
   and never by the hub process. The hub assembles the bundle and writes the
   checkpoint digest; signing is a separate operator step over that digest. A
   hub-held key would only protect against database editors, which the hash chain
   already covers, and it would let a compromised hub forge an export.
4. **Two bundle classes, because tenancy and chain continuity conflict.** The
   ledger stays one global chain, but an organization's export carries no global
   `seq` and is not chain-continuous (`docs/organization.md`, The ledger). An
   `org` bundle therefore proves integrity, authorship and completeness over
   that organization's own `org_seq` range against a signed running hash and
   count; cross-organization linkage is reported as not provable from the
   bundle. A whole-hub `hub` bundle keeps global-`seq` chain continuity and is
   operator-only. Receipts carry no signature of their own — the manifest
   carries their digests and the checkpoint signature covers it. This replaces
   the earlier single whole-hub assumption (review, 2026-11-22).


## S2: the key store and checkpoint signing

Implemented in `crates/ua-store/src/evidence.rs` and the `ua evidence` CLI.
The hub never holds a private key: it writes a checkpoint row and its digest,
and the operator signs that digest offline.

- **Key store.** `evidence_key` holds public keys only — `key_id`, the
  algorithm (`ed25519`), the 32-byte public key as hex, when it was added, and
  optional retirement and revocation times. A retired key still verifies old
  bundles; it only stops new checkpoints naming it. A revoked key is refused
  outright and every checkpoint naming it stops verifying. There is no
  private-key column and no path that would add one.
- **Checkpoint rows.** `evidence_checkpoint` holds one row per checkpoint:
  its class, the class's signed fields, the digest, the key id, and the
  operator's signature once attached. `evidence_key_store.v2.checkpoint_checks`
  enforces per-class column invariants (`hub` rows carry `seq`/`hash` and
  `org_id IS NULL`; `org` rows carry the window/chain fields and a non-null
  `org_id` that exists in `orgs`) via `BEFORE INSERT` triggers alongside
  Rust-side validation in `checkpoint_write`. `checkpoint_write` also checks a
  `hub` checkpoint's `(seq, hash)` against `event_log` before inserting, so a
  wrong row cannot be stored permanently. A row is signed once; `attach`
  verifies the signature against the stored public key and recomputed digest
  before storing it so a typo or wrong key does not lock the row, and a second
  signature is refused so the row cannot hide which key attested it.
- **The digest.** The signed value is the raw 32-byte SHA-256 of one canonical
  JSON object holding exactly the class's fields with sorted keys and explicit
  `null`s, plus the domain tag `format: "ua.evidence.checkpoint.v1"` so a
  signature cannot be replayed over a different object type. The canonical
  encoding is the ledger's: `,`/`:` separators and non-ASCII escaped as
  `\uXXXX`. The signature is Ed25519 over the raw digest bytes, not over the
  hex text. A row whose stored fields no longer hash to the stored digest is
  reported as a digest mismatch, never as a pass.
- **The ledger anchor.** A `hub` checkpoint is checked against `event_log`:
  its `seq` must exist, its `hash` must equal that row's `entry_hash`, and the
  chain must verify through that `seq`. A made-up sequence or hash is refused at
  write time (`checkpoint_write`) and reported as a ledger mismatch on
  `verify`, never as a pass.
  - *DB-side consistency check:* `verify` also re-checks every earlier signed
    `hub` checkpoint (`seq <= checkpoint.seq`) still present in
    `evidence_checkpoint` — **always** recomputing its digest and comparing
    `event_log[prev_seq].entry_hash` (`ledger_mismatch`, exit `1`, on any
    mismatch), even when the signer is revoked. **Database state alone never
    relaxes a check:** only the verifier's own revocation list
    (`--revoked-key-id` or `--trust-file`'s `revoked_key_ids`) may skip an
    earlier checkpoint's *signature* check while keeping exit `0` (recording a
    `warnings` entry on `valid`). Pass `--revoked-key-id` only when you
    independently know that key was compromised, because anyone with database
    write access can set `evidence_key.revoked_at`. Because its signature check
    is skipped once revoked in the verifier's trust, a revoked key's
    checkpoints in `evidence_checkpoint` detect only a careless ledger rewrite
    (where `event_log` and the checkpoint row disagree); out-of-band pinning
    (`--prev-checkpoint` or `signed_checkpoints` in `--trust-file`) is the only
    protection for those `seq`s. When the verifier supplied
    a pinned key for `prev.key_id`, `verify` always checks the store key row
    and Ed25519 signature (`ledger_mismatch`, exit `1`, if the key row is
    missing/altered or the signature fails); if digest, `entry_hash`, and
    signature all verify against the supplied key, the witness is accepted
    despite `evidence_key.revoked_at` (with a `warnings` note, exit `0`). When
    no pinned key was supplied for `prev.key_id` and it is marked revoked in
    `evidence_key.revoked_at` (without verifier revocation) or missing from
    `evidence_key`, `verify` returns `witness_skipped` (exit `2`) after
    checking `entry_hash`. An earlier checkpoint signed by a non-revoked
    rotated-out key not present in the verifier's trust material still has its
    digest and `entry_hash` checked and adds a benign `warnings` entry on
    `valid` (exit `0`). Because an attacker with SQLite write access could drop
    triggers to delete an earlier row or clear its `signature`, the DB-side
    check alone is a consistency check rather than full tamper-evidence.
  - *Out-of-band tamper-evidence:* `verify` accepts records held outside the
    hub database via repeatable `--prev-checkpoint <file>` flags (pointing at
    local copies of previously signed checkpoint files) and/or a
    `signed_checkpoints` list of `{"checkpoint_id", "seq", "hash", "digest"}`
    entries in `--trust-file`. Every supplied record must match `event_log`,
    exist as a signed `hub` row in `evidence_checkpoint` with matching
    `(seq, hash, digest)`, and pass signature verification against the pinned
    key — pinned records always fail hard on any mismatch, including a revoked
    signer. Supplying out-of-band records closes history rewrites combined with
    checkpoint deletion or cleared signatures.
- **The trust anchor and revocation.** The key row is in the same database as
  the checkpoint, so a verifier that trusts it is trusting the database it
  protects. `verify` takes either a pinned key (`--anchor-key` and
  `--anchor-key-id`, both required together) or a local JSON `--trust-file`
  (`{"keys": [{"key_id": ..., "public_key": ...}], "revoked_key_ids": [...],
  "signed_checkpoints": [{"checkpoint_id": ..., "seq": ..., "hash": ...,
  "digest": ...}]}`; unknown fields on the file, any key entry, or any pinned
  checkpoint entry are refused),
  plus optional repeatable `--revoked-key-id` and `--prev-checkpoint` flags.
  Without a pinned key or trust file the verdict is `valid_in_store_only`,
  which is not authorship. Verifier-side revocations (`--revoked-key-id` and
  `revoked_key_ids`) are authoritative and return `key_revoked` (exit `2`) even
  if `revoked_at` in the database is cleared.
- **Confirming continuity before signing.** `ua evidence checkpoint --out
  <file>` writes the checkpoint's fields along with the hub's most recent
  previously signed checkpoint head (`previous_signed`). When signing offline,
  `ua evidence sign --key-file <key> --checkpoint-file <file>` recomputes the
  digest locally from the checkpoint fields (refusing if an embedded `digest`
  disagrees) and prints every field, the recomputed digest, and the previous
  signed checkpoint head to stderr before signing. Operators should keep a
  local copy of each checkpoint file they sign and pass
  `--prev-checkpoint <prev-file>` when signing the next one: `sign` checks
  offline progression against the local previous head (strictly higher `seq`
  for `hub`; matching `global_head_hash` → `global_from_hash` and
  non-decreasing `org_row_count` for `org`) and refuses if the hub's reported
  `previous_signed` disagrees with the operator's local copy. Because `sign`
  runs offline without the ledger, `--prev-checkpoint` on `sign` checks `seq`
  monotonicity and hub-reported `previous_signed` equality only — it does not
  by itself prove the hub did not rewrite `event_log` prior to the earlier
  `seq`. To get tamper-evident continuity across checkpoints on `verify`, pass
  your local copies with `--prev-checkpoint <file>` (repeatable) or record them
  under `signed_checkpoints` in `--trust-file`.
- **The commands and exit codes.** `ua evidence key-generate` writes a 0600
  seed file on the operator's machine and prints the public key; `key-add`,
  `key-retire` and `key-revoke` maintain the store; `checkpoint` writes a row
  and prints/writes its checkpoint JSON and digest (`--org` is refused on
  `hub`); `sign --checkpoint-file` recomputes the digest, displays the fields
  and previous head, and signs offline with the seed file; `attach` verifies
  and stores the signature; `verify` recomputes the digest, checks the ledger
  anchor (including the DB-side consistency check over earlier signed `hub`
  checkpoints and any out-of-band `--prev-checkpoint` / `signed_checkpoints`
  records) and verifies signatures against the pinned key or trust file.
  `verify` exit codes:

  | Exit code | Meaning | States / conditions |
  |---|---|---|
  | `0` | Verified | `valid` — including when `warnings` notes a non-revoked rotated-out earlier key not supplied in the verifier's trust (`signature not verified: no pinned key supplied`), a witness whose signature check was skipped by the verifier's own `--revoked-key-id` / `revoked_key_ids` (digest and `entry_hash` still checked), or a witness that verified against a verifier-supplied key despite DB `revoked_at` |
  | `1` | Refused | `digest_mismatch`, `ledger_mismatch` (including an earlier witness missing from `evidence_key` when the verifier supplied a pinned key for it), `invalid_signature`, `key_mismatch` |
  | `2` | Cannot verify | `unsigned`, `unknown_key`, `key_revoked`, `valid_in_store_only`, `witness_skipped` (an earlier witness with no supplied key whose signer is DB-revoked without verifier revocation or missing from `evidence_key`), `org_class_not_verifiable`, or any missing/invalid input, config, open/schema-fence, or database error |

  `key-generate` and `sign` are offline: they do not open or create a hub
  database. Key and checkpoint changes are appended to `event_log`
  (`evidence.key.added`, `evidence.key.retired`, `evidence.key.revoked`,
  `evidence.checkpoint.written`, `evidence.checkpoint.signed`).

## S6: the git anchor

Implemented in `crates/ua-store/src/evidence_bundle/anchor.rs`, the exporter
and verifier, and `ua evidence export|verify`. It carries out decision 1: the
external anchor is a signed git commit in a repository the organization
controls, with no timestamp authority.

**What the commit binds.** The anchor commit names the **checkpoint digest** in
a message trailer, on a line of its own:

```text
UA-Evidence-Checkpoint: <64-hex checkpoint digest>
```

**The trailer binds the checkpoint digest and nothing else: not the manifest,
not the manifest body with the anchor field left out, not any other bundle
file.** That is not circular because the checkpoint digest is fixed when the
checkpoint is written, before any export, and does not depend on the manifest,
which records the anchor and is written afterwards. So what the anchor dates
is the checkpoint: the ledger head a `hub` checkpoint signs, or the window,
running hash and count an `org` checkpoint signs. The other bundle files
(receipts, the artifact index, `withheld.json`) are tied to that checkpoint by
the manifest and `manifest.sig`, under the **checkpoint** key, not by the
anchor. The anchor adds no time claim about them beyond what their binding to
the checkpoint already gives.

The line counts only in the commit message's **trailer block**. That is the
final paragraph of the message as `git interpret-trailers` reads it (which
ends at a `---` divider line), when that paragraph is not the subject
paragraph and every line in it is a `Token: value` trailer, the token being
ASCII letters, digits and `-`. This is stricter than git, which also reads
continuation lines and a mixed final paragraph that is mostly trailers, so
every block accepted here is one git reads as trailers, and a final
paragraph that mixes the line with ordinary text, or a message that is only
the line, binds nothing. The `---` divider is `git interpret-trailers`'
default (patch and email) reading; git reads a stored commit's trailers
with no divider (`git log --format=%(trailers)`, `interpret-trailers
--no-divider`), so text after a `---` line can make git read no trailer
from a message accepted here, and a trailer after one is refused here
although git log reads it. The line must appear there exactly once, with a
64-character lowercase hex digest, and nowhere else in the message: a quoted
or pasted line in the body (a squash-merge body, a revert) never binds a
checkpoint, and its presence anywhere else refuses the anchor. The order of
work is: `ua evidence
checkpoint`, offline `sign --checkpoint-file`, `attach`, then the operator makes
the signed anchor commit in the organization's repository and pushes it, then
`ua evidence export`, then offline `sign --bundle`.

**How the commit is signed.** Git's SSH signing (`gpg.format = ssh`) with an
`ssh-ed25519` key, so the anchor uses the same Ed25519 scheme as the checkpoint
keys. The verifier checks the SSHSIG itself (namespace `git`, hash `sha512` or
`sha256`) over the commit object without its `gpgsig` header, which is what git
signs; it needs neither git nor `ssh-keygen`. A PGP or X.509 signature, another
key type, or another SSHSIG version is `2` (`unsupported_anchor_signature`),
never a pass. Verification is strict (`verify_strict`): a small-order key or
a non-canonical `S` is refused. The SSHSIG `reserved` field must be empty, as
OpenSSH requires, and the armor must be the canonical wrapping `ssh-keygen`
writes (base64 at 70 columns, no trailing whitespace), so neither the
verifier's answer nor the commit id can be varied without the key. The commit
must carry exactly one `gpgsig` header; any other `gpgsig*` header but
`gpgsig-sha256` is refused, and the committer time must be unsigned digits, as
git writes it. Only SHA-1 repositories are supported: a SHA-256 object format,
or a `gpgsig-sha256` header, is `2` (`unsupported_anchor_object_format`).
The exporter **refuses** a SHA-256 repository rather than recording its
anchor, because this verifier re-derives the commit id from `anchor/commit`
with SHA-1. A recorded SHA-256 anchor could not be checked by any current
verifier, and would sit in the bundle looking like evidence. The commit id
only locates the commit in the repository. The signature covers the commit
bytes themselves, so a SHA-1 id collision does not let anyone substitute a
differently signed commit.

**What the bundle carries.** `anchor/commit` holds the raw commit object
(`git cat-file commit <id>`), listed and hashed in the manifest like any other
file, so a verifier that has never seen the repository can recompute the commit
id. `manifest.json` gains an `anchor` object:

```json
{"class": "git_commit_ssh", "commit": "<40-hex id>", "object_format": "sha1", "ref": "refs/heads/evidence"}
```

`anchor` is optional. When it is absent it is left out of the digest body, so
an unanchored bundle has exactly the digest it had before S6 (the fixtures pin
this). `anchor/commit` is a bundle file only when `manifest.anchor` is set, and
`manifest.anchor` requires it. The commit is operator-authored text that leaves
the hub, so its author and committer identity and its message are exported in
clear. The exporter and verifier run the egress backstop over it, and refuse
the anchor (`forbidden_private_content`) rather than stub it. Use a role
identity for anchor commits.

**Export.** `ua evidence export --git-anchor-repo <dir> --git-anchor-ref <ref>`
resolves the ref read-only (`git rev-parse`, `git cat-file`) and refuses a
SHA-256 repository. It runs git with `GIT_DIR`, `GIT_WORK_TREE`,
`GIT_OBJECT_DIRECTORY`, `GIT_ALTERNATE_OBJECT_DIRECTORIES`, `GIT_INDEX_FILE`
and `GIT_NAMESPACE` removed from its environment, so a hook or wrapper cannot
point it at another repository. Before writing the bundle, it runs every
anchor check that
needs no pinned key, and refuses a commit that fails any of them. Those checks
are the object format, the commit id, a strict parse, the backstop, a signature
that verifies under the key it embeds, and the trailer naming this checkpoint.
(The checkpoint's export snapshot is frozen first, as for any export, so a
refused anchor still leaves the snapshot; no bundle file is written.)
`sign --bundle` accepts an anchored bundle whose git key is not yet pinned
(`anchor_key_not_pinned` is an authorship-only stop, like `unanchored`), and
shows the anchor before signing.

**Verify.** The git anchor key is pinned out of band, as an OpenSSH public key
line: `--git-anchor-key "ssh-ed25519 AAAA..."` (repeatable) or
`git_anchor_keys` in `--trust-file`. The flag is separate from `--anchor-key`,
which pins the **checkpoint** signing key (the older name). The checks:

| Condition | Result |
| --- | --- |
| no `manifest.anchor` | `anchor: not-applicable` ("no external anchor"): never a pass of the anchor claim; the exit code is whatever the other checks give |
| `anchor.class` not `git_commit_ssh` | `2`, `unknown_anchor_class`, only when every other check passes (read before any file rule; any other failure is its own `1`, check 3) |
| object format not `sha1`; PGP/X.509 signature; non-Ed25519 key | `2`, `unsupported_anchor_object_format` / `unsupported_anchor_signature` |
| `anchor/commit` does not hash to `anchor.commit` | `1`, `anchor_commit_mismatch` |
| malformed commit (including two `gpgsig` headers, an unknown `gpgsig*` header, a signed or negative committer time) | `1`, `invalid_anchor_commit` |
| no signature | `1`, `anchor_unsigned` |
| signature does not verify (including a small-order key or a non-canonical `S`), or another namespace | `1`, `anchor_signature_invalid` |
| non-empty SSHSIG `reserved`, or non-canonical armor | `1`, `invalid_anchor_signature` |
| no trailer, two trailers, a trailer line outside the trailer block (including a final paragraph that is the subject or mixes in other text), a digest that is not 64 lowercase hex, or another checkpoint's digest | `1`, `anchor_not_bound` |
| anchored, but no git anchor key pinned | `2`, `anchor_key_not_pinned`; `anchor: unverified` (the signature verifies under the key it embeds, which proves nothing about who signed) |
| signer is not a pinned key | `1`, `anchor_key_mismatch` |
| all of the above hold | `anchor: verified`, with `anchor_detail`. This is the only case that is `verified` |

`anchor_detail` reports the class, commit, ref, `anchored_at` (the committer
time, RFC 3339 UTC) and the committer's time zone. It also reports the signer's
`SHA256:` fingerprint (as `ssh-keygen -l` prints it), whether the signer was
pinned, and `same_key_as_checkpoint`.

The `--hub-bundle` cross-check for an `org` bundle verifies the hub bundle
with the same trust, git anchor pins included. An anchored hub bundle with no
`--git-anchor-key` therefore stops at `anchor_key_not_pinned`, and the `org`
verify cannot use it. That is fail-closed; pin the git anchor key to use it.

**What a verified anchor proves, and what it does not.** It proves that the
holder of the pinned git key signed a commit naming this checkpoint's digest,
and that the checkpoint in this bundle is the one that commit names. `anchored_at` is **the time
the anchor signer asserted**: the key holder writes the committer line, so it is
not independent evidence that the bundle existed before that time. Such
evidence comes only from the commit having been published where third parties
observed it, such as a pushed organization repository whose history others
hold. That is outside an offline verifier's reach, as is where the recorded
`ref` points: the ref is reported on the exporter's word. When the pinned git
key is the checkpoint signing key, the anchor adds nothing beyond authorship.

**`same_key_as_checkpoint`.** The anchor key is expected to be **a different
key from the checkpoint signing key**, held separately. With one key, a single
compromise forges both the checkpoint and its anchor: the attacker signs a
rewritten checkpoint, then a commit dating it. Reuse is therefore a finding
for the operator to fix, not a convenience. The verdict reports
`same_key_as_checkpoint: true`, says in the anchor claim's basis that the
anchor adds nothing beyond authorship, and adds a `warnings` entry. It does
not refuse, so a later change can make reuse a refusal without breaking the
bundles that exist. The field is absent when the verifier pinned no checkpoint
key to compare with.

**Older verifiers.** `BundleManifest` is `deny_unknown_fields`, so a verifier
built before S6 refuses an anchored bundle on parse (`invalid_manifest`, exit
`1`) instead of verifying it as unanchored. That is fail-closed by design, and
`a_verifier_that_does_not_know_a_manifest_field_refuses_the_bundle` pins it:
loosening the field rule would let an old verifier report an anchored bundle as
if its anchor were absent.

**Fixtures.** `anchored_hub` (exit `0` with `git_anchor_key.pub` pinned,
`2` without), `anchor_bad_signature` (exit `1`, `anchor_signature_invalid`)
and `anchor_unknown_class` (exit `2`, `unknown_anchor_class`), all derived from
`good_hub`. A CLI test makes a real SSH-signed commit with git and
`ssh-keygen` and verifies it; it skips where either tool is missing.

## Bundle format v4 (`ua.evidence.bundle.v4`, opt-in)

`ua.evidence.bundle.v3` remains the default export format. Operators and
auditors can opt into `ua.evidence.bundle.v4` per export:

- **CLI export:** `ua evidence export --checkpoint <id> --out <dir> --format v4 [--merkle]`
  (default `--format v3`; `--merkle` requires `--format v4` and is off by
  default).
- **MCP / HTTP org export:** `evidence_bundle_export` accepts optional
  `"format": "v4"` (default `"v3"`) and optional `"merkle": true` (requires
  `"format": "v4"`, default `false`).

What changes in `v4`:

1. **RFC 8785 JCS serialization (safe integers) & strict file digests:** Every
   structured bundle JSON file (`manifest.json` and every listed `.json` file),
   every listed `.jsonl` line (LF-only, no blank lines, trailing `\n` required
   on non-empty files), `manifest.digest`, and `receipt_id` is serialized and
   verified byte-for-byte under RFC 8785 JCS (UTF-16 code-unit key sorting;
   floats refused with `unsupported_json_float`; integers outside
   `[-(2^53 - 1), 2^53 - 1]` refused with `integer_out_of_safe_range`;
   non-canonical bytes refused with `bundle_not_canonical_jcs`). Every digest
   in `manifest.files` MUST be strictly 64 lowercase ASCII hex characters (no
   whitespace padding, no trimming, no uppercase hex; refused in both verifier
   and offline signer with `invalid_file_digest`; `v1`–`v3` unchanged). Opaque
   `anchor/commit` and unhashed informational `producer.json` are excluded from
   JCS enforcement. Immutable ledger row hashes (`entry_hash`) and
   `ua.evidence.checkpoint.v1` digests stay in the ledger hash form.
2. **Offline DSSE v1.0 + in-toto Statement v1 signing (`attestation.dsse.json`):**
   `ua evidence sign --key-file <seed> --bundle <dir>` detects `v4` manifests,
   verifies the bundle locally, builds a canonical JCS in-toto Statement v1
   (`predicateType: "https://anonb3ll.dev/evidence/bundle/v4"`) binding
   `manifest.json` plus every entry in `manifest.files` (including
   `ledger/merkle.json` when present) and mirroring manifest and checkpoint
   metadata, signs raw `PAE` bytes with RFC 8032 PureEdDSA
   (`keyid = checkpoint.key_id`), and writes `<bundle>/attestation.dsse.json`
   (or `--out`). Legacy `manifest.sig` is ignored for authorship in `v4`.
3. **Offline Ed25519 SPKI PEM export (`ua evidence key-export-pem`):**
   Exports a 32-byte Ed25519 public key (from `--key-file <seed>` or
   `--public-key <hex>`) as standard RFC 8410 SPKI PEM without opening or
   creating a hub database. The exported PEM and `attestation.dsse.json` are
   built to the DSSE v1.0, in-toto Statement v1, and RFC 8410 Ed25519 SPKI
   formats (not yet tested directly with the `cosign` binary).
4. **Opt-in RFC 6962 Merkle checkpoints (`ledger/merkle.json`, `ua.evidence.merkle.v1`):**
   When `--merkle` / `merkle: true` is passed on a `v4` export, the exporter
   commits each leaf to the exact exported JCS row bytes in `ledger/events.jsonl`
   (including redacted stubs in their exact exported JCS form while `entry_hash`
   preserves the ledger form), emits canonical JCS `ledger/merkle.json` with
   precomputed inclusion proofs for high-value events (approval resolutions,
   computation verdicts, deliverable releases), records `manifest.merkle`, and
   lists `ledger/merkle.json` in `manifest.files`. Both `ua-verify` and
   `ua evidence verify --bundle` accept optional verifier-pinned prior Merkle
   heads via `--pinned-merkle-size <N> --pinned-merkle-root <HEX>` or
   `pinned_merkle_heads` in `--trust-file`, refusing tampered roots
   (`merkle_root_mismatch`), inclusion proofs (`merkle_inclusion_invalid`),
   consistency proofs (`merkle_consistency_invalid`), metadata disagreements
   (`merkle_metadata_mismatch`), malformed files (`invalid_merkle_file`),
   mismatched or stripped pins (`pinned_merkle_mismatch`), and tree shrinkage
   (`shortened_merkle_tree`). When multiple pins are supplied across
   `--trust-file` and/or CLI flags, conflicting roots at any `tree_size` fail
   before verification (exit `2`) and every fitting pin
   (`pinned.tree_size <= tree_size`) is checked against the exported leaves,
   not only the largest. When a `v4` bundle has grown past an older pin
   (`0 < pinned.tree_size < tree_size`), the verifier recomputes the RFC 6962
   prefix root `MTH(D[0..pinned.tree_size])` directly over the exported leaves
   so honest re-exports verify without requiring an embedded
   `consistency_proof` (while any embedded `consistency_proof` is still
   verified). When a Merkle pin is supplied against a `v1`–`v3` bundle (which
   does not support `ledger/merkle.json`), the verifier lists
   `"merkle_consistency"` in `not_checked` and records a warning.
5. **Unified verification:** Both `ua-verify` (`--extended` or core) and
   `ua evidence verify --bundle` verify `v4` bundles across all Core and
   Extended checks (Checks 1–12, Check 10b attested computations, Merkle
   checkpoints, and detached handoff corroboration). `"merkle_consistency"` is
   removed from `not_checked` only when a verifier-pinned prior Merkle head was
   supplied and verified; `"external_transparency_log"` and
   `"rfc3161_timestamp"` always remain honestly in `not_checked`.
