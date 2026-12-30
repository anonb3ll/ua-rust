# ua evidence bundle specification

- **Version:** 1.0
- **Status:** published. It describes the bundles the reference exporter
  writes (`ua evidence export`), bundle formats
  `ua.evidence.bundle.v1`, `ua.evidence.bundle.v2`, `ua.evidence.bundle.v3`
  (default), and `ua.evidence.bundle.v4` (opt-in), and checkpoint format
  `ua.evidence.checkpoint.v1`.
- **Test vectors:** [`vectors/`](vectors/README.md).
- **Independent verifier:** `crates/ua-verify`, built from this document
  alone (§11).

An evidence bundle is a directory an organization hands to an auditor. It
holds a signed slice of the hub's tamper-evident ledger, the approval
receipts bound to it, and indexes of the policy and artifacts the ledger
cites. This document defines the bundle and the checks a verifier runs on
it, precisely enough that someone who does not trust the hub, its code or
its operator can verify a bundle with tools they wrote themselves.

What a bundle proves, and what it does not, is stated claim by claim in
§9.3. In short: a verified bundle shows that its rows are the ones a pinned
key signed, unchanged and in order, and that each approval receipt agrees
with the ledger event that recorded the decision. It does not show that the
hub recorded everything that happened, or that a time inside it is true.

## 1. Conventions and encodings

### 1.1 Terms

The key words MUST, MUST NOT, SHOULD, SHOULD NOT and MAY are to be read as
described in RFC 2119 and RFC 8174 when, and only when, they appear in
capitals.

- **Producer:** the software that writes a bundle (the reference exporter).
- **Verifier:** the software that checks one. A verifier that implements
  the core checks of this document is a *core verifier* (§11).
- **Trust:** what the verifier holds out of band, never read from the
  bundle: pinned checkpoint keys, revoked key ids, pinned checkpoints and
  pinned git anchor keys (§4.4).
- **Refuse** (exit `1`): the bundle is shown to be wrong. **Cannot verify**
  (exit `2`): the verifier cannot establish a claim (a missing key, an
  unknown format) but has not shown the bundle wrong. **Verified** (exit
  `0`): every core check passed.
- **Hex:** lowercase hexadecimal unless a rule says otherwise. A value
  compared *case-insensitively* matches in either case; one compared
  *trimmed* has leading and trailing ASCII whitespace removed first.
- **SHA-256(x):** the SHA-256 digest of the bytes `x`, written as 64 hex
  characters.

### 1.2 Bundle canonical JSON

Every JSON file in a bundle except `producer.json` is written in *bundle
canonical JSON*, and every digest over a bundle object (the manifest digest,
`receipt_id`) is SHA-256 of that object's bundle canonical JSON:

1. Object members are sorted by key, comparing the keys' UTF-8 bytes.
2. No whitespace between tokens.
3. Numbers are integers, written in decimal without a sign for
   non-negative values and without leading zeros. A producer MUST NOT write
   a floating-point number; a digest over an object holding one is
   undefined and a verifier MUST NOT compute it.
4. Strings use standard JSON escaping: `"` and `\` are escaped, control
   characters below U+0020 are written as `\b`, `\f`, `\n`, `\r`, `\t` or
   `\u00XX` (lowercase hex), and every other character, including non-ASCII,
   is written as its UTF-8 bytes. `/` is not escaped.
5. A JSON-lines file (`*.jsonl`) holds one canonical object per line, each
   line ending in `\n`.

A member that a schema marks optional is *absent* when it has no value; it
is not written as `null`. A member that a schema marks nullable is always
present and is `null` when it has no value. The two are distinct: a digest
over an object with `"x":null` differs from one over the object without `x`.

A digest is always computed over the object *as parsed to its schema and
written back out*, never over the bytes of the file. So the member set a
digest covers is fixed by the schema: every required and nullable member is
present (a nullable member the file omits is hashed as `null`, a defaulted
member such as `counts.redacted_events` as its default), and an optional
member is present only when the file has it. A producer MUST write every
required and nullable member; a verifier MUST compute digests over this
materialised form.

### 1.3 Ledger hash form

Row hashes (§5.2) and the checkpoint digest (§4.2) are computed over a
different encoding, the *ledger hash form*, which is what Python's
`json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)`
writes:

1. Members sorted by key; no whitespace; integers in decimal; `null` for a
   missing value.
2. Strings escape `"` as `\"`, `\` as `\\`, and U+0008, U+0009, U+000A,
   U+000C, U+000D as `\b`, `\t`, `\n`, `\f`, `\r`. Every other character
   below U+0020 or above U+007E is written as `\uXXXX` (four lowercase hex
   digits); a character above U+FFFF is written as its UTF-16 surrogate
   pair, two `\uXXXX` escapes. The output is pure ASCII.

The member set of each hashed object is fixed by §4.2 and §5.2. A verifier
MUST build the object from exactly those members, in that order, and MUST
NOT hash the bytes of the file it read.

### 1.4 Strict JSON

A verifier MUST parse every bundle file as *strict JSON*: an object with two
members of the same key, or any non-whitespace text after the value, is
invalid. Every file-level object below refuses members its schema does not
define (§2.2), with the exceptions §2.2 lists. A file that fails to parse is
refused with the reason given for it in §9.1.

### 1.5 Timestamps

A *strict RFC 3339 timestamp* is `YYYY-MM-DDTHH:MM:SS`, an optional `.`
followed by 1 to 9 digits, then `Z` or `+HH:MM` / `-HH:MM`, and nothing
else (`T` and `Z` MAY be lowercase); it MUST name a valid instant. Two
timestamps are *the same instant* when they parse to the same point in time,
whatever their offsets. To *normalize* a timestamp is to write that instant
in UTC as `YYYY-MM-DDTHH:MM:SSZ`, with a fraction only when it is non-zero
and without trailing zeros; a value that does not parse normalizes to
itself.

Producers write ledger times with a `+00:00` offset and bundle times with
`Z`. The encodings never rewrite a time, so a verifier compares times only
where this document says so, and then as instants or normalized text.

## 2. Bundle layout

### 2.1 Files

A bundle is a directory. Paths below are relative to it and use `/`.

| Path | Required | Content |
|---|---|---|
| `manifest.json` | yes | The manifest (§3). Not listed in itself. |
| `manifest.sig` | for authorship | Ed25519 signature over the manifest digest, hex (§4.3). Not listed. |
| `producer.json` | no | Who wrote the bundle. Not listed, not hashed, never evidence. |
| `ledger/events.jsonl` | yes | The ledger rows, in sequence order (§5). |
| `ledger/checkpoint.json` | yes | The signed checkpoint the rows end at (§4). |
| `policy/revisions.json` | yes | The policy revisions the rows cite. |
| `artifacts/index.json` | yes | Hash-only index of the artifacts the rows cite. |
| `computations/definitions.json` | v3 only | Canonical metric definitions referenced by exported computation receipts (`[]` when none). |
| `evidence/rows.jsonl` | yes | One summary row per evidence-bearing ledger event. |
| `withheld.json` | yes | Counts of what the producer withheld, by class. |
| `approvals/<id>.json` | per approval | One receipt per resolved approval in clear (§8). |
| `anchor/commit` | with an anchor | The raw git commit object of the anchor (§7). |

Rules:

1. A bundle MUST NOT contain a symlink, or any entry that is not a regular
   file or a directory, at any depth. A verifier MUST walk the directory
   without following links and refuse such an entry
   (`symlink_not_allowed`, `invalid_file_type`).
2. `manifest.files` lists every bundle file except `manifest.json`,
   `manifest.sig` and `producer.json`. Each key MUST be a relative path of
   non-empty segments, none `.` or `..`, with no leading `/` and no `\`
   (`invalid_manifest_path`).
3. `manifest.files` MUST list each required file (`missing_required_file`),
   and MUST NOT list any path other than the required files,
   `approvals/<id>.json` where `<id>` is a positive integer in canonical
   decimal (no sign, no leading zero), and `anchor/commit` when the manifest
   carries an anchor (`unexpected_bundle_file`). When an anchor's class is
   unknown (§7.1), files the verifier cannot attribute are digest-checked
   and otherwise ignored.
4. A file present on disk but not listed is not evidence. A verifier MUST
   ignore it and SHOULD warn.

### 2.2 File schemas

Every object below refuses unknown members, except the `checkpoint` object
inside `ledger/checkpoint.json` and every `window` object, which ignore
them (they are not bound by any digest; §13).

- **`ledger/events.jsonl`** rows: `seq` (integer, hub bundles) or `org_seq`
  (integer, org bundles), `ulid`, `channel`, `payload` (a string, itself
  usually JSON), `originator` (nullable), `episode_id` (nullable),
  `causal_parent_id` (nullable), `created_at`, `dedupe_key` (nullable),
  `prev_hash` (nullable), `entry_hash` (nullable), `org_id`, `hash_v`
  (integer), and optionally `redacted` (`true` only) and `redacted_class`.
- **`ledger/checkpoint.json`**: `format`, `checkpoint` (§4.1), `digest`,
  `signature` (nullable hex).
- **`withheld.json`**: `classes` (object of class name to count), `total`.
- **`approvals/<id>.json`**: §8.1.
- **`policy/revisions.json`** (array): `kind`, `revision`, `action`,
  `actor`, `document_sha256`, `raw_sha256`, `sod_tools` (an array of
  strings, possibly empty), `created_at`, and optionally `id`, `document`,
  `approval_id`, `event_ulid`.
- **`artifacts/index.json`** (array): `id`, `revision`, `revision_id`,
  `sha256`, `size`, `media_type`, `task_id`, `run_id` (nullable), `attempt`
  (nullable), `policy_revision` (nullable), `approval_id` (nullable),
  `release_status`, `recorded_at`.
- **`computations/definitions.json`** (array, format v3 only; forbidden in
  v1/v2 with `unexpected_bundle_file`): `semantic_model`,
  `semantic_model_version`, `metric`, `computation_sha256`, and optionally
  `org_id` (omitted for built-in catalog definitions, set for org-governed
  definitions), `published_at`, `published_by_pair` (`{kind, id}`; must be
  omitted when `unavailable_reason` is set),
  `stale_after`, `definition_canonical_json`, `unavailable_reason`
  (`version_not_in_catalog` | `withheld_by_egress` | `other_organization`,
  mutually exclusive with `definition_canonical_json`). Mutable `lifecycle`
  is omitted for deterministic re-export.
- **`evidence/rows.jsonl`**: `id`, `kind`, `org_id`, `task_id` (nullable),
  `run_id` (nullable), `attempt` (nullable), `policy_revision` (nullable),
  `approval_id` (nullable), `labels` (array of strings), `created_at`.
- **`producer.json`** (not hashed; read for the report only): `exported_at`,
  `host`, `tool_version`. A verifier MUST NOT refuse a bundle because
  `producer.json` does not parse; it SHOULD warn.

A core verifier parses `policy/revisions.json`, `artifacts/index.json`,
`evidence/rows.jsonl`, and (in v3) `computations/definitions.json` to these
shapes and checks their counts; their contents are checked only by the
extended checks (§10).

## 3. Manifest

### 3.1 Fields

`manifest.json` is an object with:

| Member | Value |
|---|---|
| `format` | `ua.evidence.bundle.v1`, `ua.evidence.bundle.v2`, or `ua.evidence.bundle.v3` |
| `class` | `hub` (the global ledger) or `org` (one organization's rows) |
| `org_id` | nullable; `null` for `hub`, the organization for `org` |
| `artifact_content` | `hash_only` |
| `window` | `{start, end}` (§3.6) |
| `counts` | `events`, `redacted_events`, `unhashed_legacy_prefix`, `approvals`, `evidence_rows`, `policy_revisions`, `artifacts`, `withheld_total`, and (format v3 only) `computation_definitions` |
| `files` | object: path to SHA-256 of the file's bytes |
| `digest` | the manifest digest (§3.3) |
| `anchor` | optional; the external anchor (§7) |

`counts.redacted_events` is defaulted: bundles written before redaction
existed omit it, and a verifier MUST read an absent `redacted_events` as 0.
It is still part of the digest (§3.3): the digest covers `"redacted_events":0`
whether or not the file spells it out. A producer MUST write it.

### 3.2 Format and content mode

1. A verifier MUST NOT verify a bundle whose `format` it does not know
   (`unsupported_format`, exit 2) or whose `artifact_content` is not
   `hash_only` (`unsupported_artifact_content`, exit 2).
2. Before reporting either, it MUST still run the checks that do not
   depend on the unknown field (§3.3, §2.1 rule 2, §3.4, §4.2, §4.3) and
   refuse on the first that fails, so an unknown format never hides a
   tampered bundle.

### 3.3 Manifest digest

The manifest digest is SHA-256 of the bundle canonical JSON of the manifest
as parsed to the schema of §3.1 and written back out (§1.2): every §3.1
member except `digest`, with `counts.redacted_events` present (0 when the
file omits it), `counts.computation_definitions` present only in format v3,
and `anchor` only when the file has one. The bytes of
`manifest.json` are not what is hashed. `digest` MUST equal it, trimmed and case-insensitively
(`manifest_digest_mismatch`).

### 3.4 File digests and limits

For every entry of `manifest.files` the file MUST exist
(`missing_file`), be a regular file (`invalid_file_type`) and hash to the
listed value, trimmed and case-insensitively (`file_digest_mismatch`). A
verifier SHOULD bound what it reads; the reference bounds each file at
64 MiB and the bundle at 256 MiB (`file_too_large`), and a directory at
depth 16 or 100,000 entries (`bundle_too_large`).

### 3.5 Counts

Each count MUST equal what the bundle holds (`count_mismatch`): `events`
the rows of `ledger/events.jsonl`; `policy_revisions`, `artifacts`, and (in
format v3) `computation_definitions` the array lengths; `evidence_rows` the
lines of `evidence/rows.jsonl`; `approvals` the number of receipts;
`redacted_events` the redacted rows; `unhashed_legacy_prefix` the rows
before the first hashed row (§5.4). `counts.computation_definitions` MUST
be present in format v3 and MUST be absent in formats v1 and v2
(`count_mismatch`). `withheld.json` `total` MUST equal the sum of its
`classes` and `counts.withheld_total` (`withheld_count_mismatch`).

### 3.6 Window

For a `hub` bundle, `manifest.window` MUST be the first and last row's
`created_at`; for an `org` bundle, the checkpoint's `window`. Both sides are
normalized (§1.5) before comparison (`manifest_window_mismatch`). An empty
`hub` bundle has no window rule (it is refused by §6.1).

## 4. Checkpoint

### 4.1 Fields

`ledger/checkpoint.json` `format` MUST be `ua.evidence.checkpoint.v1`. Its
`checkpoint` object has `checkpoint_id`, `class`, `org_id`, `seq`, `hash`,
`window`, `global_from_hash`, `global_head_hash`, `org_row_count`,
`org_chain_hash`, `key_id` and `signed_at`, every one present and the
inapplicable ones `null`. A verifier MUST refuse (`invalid_checkpoint_fields`)
unless:

- `checkpoint_id`, `key_id` and `signed_at` are non-empty;
- for `hub`: `org_id` is `null`, `seq` is at least 1, `hash` is non-empty,
  and `window`, `global_from_hash`, `global_head_hash`, `org_row_count` and
  `org_chain_hash` are `null`;
- for `org`: `org_id` is non-empty, `seq` and `hash` are `null`, `window`
  has non-empty `start` and `end`, `global_from_hash` and
  `global_head_hash` are non-empty, `org_row_count` is at least 0 and
  `org_chain_hash` is non-empty.

Its `class` and `org_id` MUST equal the manifest's
(`manifest_checkpoint_mismatch`).

A checkpoint whose `format` is unknown is `unsupported_checkpoint_format`
(exit 2); the verifier MUST first check `manifest.sig` (§4.3) and refuse if
it fails.

### 4.2 Checkpoint digest

The checkpoint digest is SHA-256 of the ledger hash form (§1.3) of an object
holding exactly these members, missing values as `null`:

- `hub`: `class`, `format`, `hash`, `key_id`, `org_id`, `seq`, `signed_at`.
- `org`: `class`, `format`, `global_from_hash`, `global_head_hash`,
  `key_id`, `org_chain_hash`, `org_id`, `org_row_count`, `signed_at`,
  `window` (an object `{end, start}`).

`format` is the string `ua.evidence.checkpoint.v1`, a domain tag.
`checkpoint_id` is *not* covered. The file's `digest` MUST equal it,
trimmed and case-insensitively (`checkpoint_digest_mismatch`).

### 4.3 Signatures

Both signatures are Ed25519 (RFC 8032) over the raw 32 bytes of a digest,
not its hex text, encoded as 128 hex characters (trimmed, case-insensitive). The
checkpoint signature covers the checkpoint digest; `manifest.sig` covers
the manifest digest. A verifier MUST verify with the strict rules
(`verify_strict`: canonical `S`, no small-order keys). The checkpoint's
`key_id` names the key for both.

In this order:

1. `key_id` revoked by trust: `key_revoked` (exit 2).
2. No checkpoint `signature`: `unsigned_checkpoint` (exit 2).
3. No `manifest.sig`: `unsigned_bundle` (exit 2).
4. A signature that is not 64 bytes of hex: `invalid_checkpoint_signature`
   or `invalid_manifest_signature` (exit 1).
5. A single explicitly pinned key whose id is not `key_id`: `key_mismatch`
   (exit 1). Otherwise a trust file without `key_id`: `unknown_key`
   (exit 2). No trust at all: `unanchored` (exit 2); the verifier still runs
   every integrity check.
6. Checkpoint signature does not verify: `invalid_checkpoint_signature`;
   then `manifest.sig` does not verify: `invalid_manifest_signature`
   (exit 1).

A "cannot verify" outcome here is held back (§9.2): the verifier continues,
so a later refusal still wins.

### 4.4 Trust

Trust is supplied by the auditor, from a source other than the bundle. A
trust file is a JSON object:

```json
{
  "keys": [{"key_id": "k-1", "public_key": "<64 hex: Ed25519 public key>"}],
  "revoked_key_ids": ["k-0"],
  "signed_checkpoints": [{"checkpoint_id": "cp-1", "seq": 9, "hash": "<64 hex>", "digest": "<64 hex>"}],
  "git_anchor_keys": ["ssh-ed25519 AAAA... comment"]
}
```

Every member is optional. `signed_checkpoints` pins earlier `hub`
checkpoints; the one with the highest `seq` is the *pinned hub head* (§6.1).
Two entries at one `seq` with different hashes cannot both be true, and a
verifier MUST refuse to proceed (exit 2).

## 5. Rows

### 5.1 Shape

Rows appear in sequence order. A row is *hashed* when `entry_hash` is not
`null`, and *in clear* when it is not redacted. Only rows that are hashed
and in clear are *hash-verified*; a claim about a row's content (§8) MAY
rest only on hash-verified rows.

### 5.2 Row hash

A hashed row in clear MUST have `entry_hash` equal, case-insensitively, to
SHA-256 of the ledger hash form of:

- `hash_v` 1: `causal_parent_id`, `channel`, `created_at`, `dedupe_key`,
  `episode_id`, `originator`, `payload`, `prev_hash`, `ulid`;
- `hash_v` 2: the same plus `org_id`, which MUST be non-empty
  (`invalid_org_id`),

with `prev_hash` replaced by the string `GENESIS` when it is `null`
(`row_hash_mismatch`). `payload` is hashed as the string it is, never
re-encoded.

### 5.3 Hash versions

A hashed row's `hash_v` MUST be 1 or 2 (`unsupported_hash_v`). Once a hashed
row with `hash_v` 2 appears, no later hashed row may use `hash_v` 1
(`hash_v_downgrade`). An unhashed row (§5.4) is covered by no hash, so its
`hash_v` carries no meaning and is not checked.

### 5.4 Legacy prefix

Rows written before the ledger hashed rows MAY open a bundle with
`entry_hash` `null`. They are the *unhashed legacy prefix*; no claim rests
on them. An unhashed row after a hashed row is refused
(`unhashed_row_after_hashed`).

## 6. Sequence and chain

### 6.1 Hub bundles

Every row of a `hub` bundle carries `seq` and no `org_seq`
(`invalid_sequence_field`).

1. `seq` values are unique (`sequence_duplicate`), ascending
   (`sequence_out_of_order`) and consecutive (`sequence_gap`).
2. Each hashed row's `prev_hash` equals the previous row's `entry_hash`
   (case-insensitive); the first hashed row after an unhashed one has
   `prev_hash` `GENESIS` (`chain_broken`).
3. The bundle is not empty, and its last row is the checkpoint head: its
   `seq` is the checkpoint's `seq` and its `entry_hash` the checkpoint's
   `hash` (`checkpoint_head_mismatch`).
4. Completeness (exit codes as given):
   - If a pinned hub head is past the checkpoint: `shortened_range` (1).
   - A bundle starting at `seq` 1 is complete from genesis: its first hashed
     row MUST link to `GENESIS` (`chain_broken`), and a pinned head inside
     it MUST match the row at that `seq` (`pinned_checkpoint_mismatch`).
   - A bundle starting at `seq` *n* > 1 is incremental. With a pinned head
     at *n*−1, the first row's `prev_hash` MUST be its hash (`chain_broken`);
     at a `seq` inside the bundle, the row there MUST carry its hash
     (`pinned_checkpoint_mismatch`); before *n*−1, `sequence_gap`. With no
     pin, or a pin inside the bundle, the bundle cannot be shown complete:
     `missing_pinned_checkpoint` (exit 2, held back).

A chain from genesis does not show that rows after the checkpoint were not
dropped: truncation after a signed head is undetectable without a later
pin.

### 6.2 Redacted stubs

A producer MAY replace a row with a *redacted stub* to withhold its
content. A stub MUST have `redacted` `true`, `channel` `[redacted]`,
`payload` `""`, `originator`, `episode_id`, `causal_parent_id` and
`dedupe_key` `null`, and a `redacted_class` from: `private_message_bodies`,
`private_records`, `cross_org_events` (only in an `org` bundle for org
`default`), `unparseable_payload`, `unlisted_payload`, `free_text_payload`,
`scanner_withheld`. A row in clear MUST NOT carry `redacted_class`. A hashed
stub's `entry_hash` MUST be 64 hex characters (`invalid_redacted_event` for
all of these).

A stub keeps `seq`/`org_seq`, `ulid`, `created_at`, `org_id`, `hash_v`,
`prev_hash` and `entry_hash`. Its hash cannot be recomputed; it is bound
only by chain linkage (the next row's `prev_hash`). Each stub class count
MUST be covered by `withheld.json` (`withheld_count_mismatch`). A verdict
over a bundle with stubs MUST report completeness, receipts and separation
of duties as `partial` (§9.3).

### 6.3 Org bundles

Every row carries `org_seq`, no `seq` (`org_scope_violation` for a `seq`,
`invalid_sequence_field` for no `org_seq`), and the bundle's `org_id`
(`org_scope_violation`). `org_seq` values are unique, ascending and
consecutive, as in §6.1.

The checkpoint commits to the organization's rows with a running hash.
Starting from the empty string, for each hashed row in order:
`acc = SHA-256(acc ‖ entry_hash)`, where `‖` concatenates the two values'
ASCII hex *text* (not their bytes). `org_row_count` is the number of the
organization's rows from its genesis to the head; when it is 0 the expected
`org_chain_hash` is SHA-256 of the empty string.

1. When `global_from_hash` is `GENESIS`, the rows MUST be `org_seq`
   1..=N in order (`sequence_gap`), N MUST equal `org_row_count`
   (`org_row_count_mismatch`), and the fold MUST equal `org_chain_hash`,
   case-insensitively (`org_chain_hash_mismatch`).
2. Otherwise the bundle is incremental: its last `org_seq` MUST equal
   `org_row_count` (`org_row_count_mismatch`), and refolding needs the
   previous checkpoint's `org_chain_hash`, so a core verifier reports
   `missing_pinned_checkpoint` (exit 2, held back).

An org bundle verified from genesis proves its rows are the ones the
checkpoint committed to. It does not prove the organization's rows were not
omitted from the global ledger; that needs the hub cross-check (§10).

## 7. External anchor

An anchor binds the checkpoint into a record the organization controls, so
the hub's own key is not the only signature. The one class is
`git_commit_ssh`: a git commit signed with an SSH Ed25519 key, carried raw
as `anchor/commit`.

### 7.1 Class

`manifest.anchor` MUST be an object with a string `class`
(`invalid_anchor`, exit 1). An unknown class is `unknown_anchor_class`
(exit 2): it never verifies, and it is reported after every other check
(§9.2). A `git_commit_ssh` anchor has exactly `class`, `commit` (40
lowercase hex), `object_format` (`sha1`; another value is
`unsupported_anchor_object_format`, exit 2) and `ref` (1 to 255 printable
ASCII characters, recorded on the producer's word) (`invalid_anchor`).

### 7.2 Commit

`anchor/commit` is at most 64 KiB (`invalid_anchor_commit`). Its git object
id, SHA-1 over `commit <length>\0` followed by the bytes, MUST equal
`anchor.commit` (`anchor_commit_mismatch`). It MUST parse as a commit:
headers, one blank line, message; exactly one `gpgsig` header whose
continuation lines start with one space; a `gpgsig-sha256` header is
`unsupported_anchor_object_format` (exit 2); other malformations are
`invalid_anchor_commit`.

### 7.3 Signature

The `gpgsig` value is an armored SSHSIG (`-----BEGIN SSH SIGNATURE-----`),
base64 wrapped at 70 columns. No signature is `anchor_unsigned`; a PGP or
X.509 signature, a non-Ed25519 key or a hash other than `sha512`/`sha256` is
`unsupported_anchor_signature` (exit 2); a malformed blob is
`invalid_anchor_signature`. The signature MUST use namespace `git` and
verify, under the public key it embeds, over the SSHSIG signed data for the
commit with its `gpgsig` header removed (`anchor_signature_invalid`).

### 7.4 Binding

The commit message's trailer block (its last paragraph, when that paragraph
is not the subject and every line is a `Token: value` trailer) MUST contain
`UA-Evidence-Checkpoint: <64 lowercase hex>` exactly once, and the message
nowhere else; malformations are `invalid_anchor_commit`. The digest MUST be
the bundle's checkpoint digest (`anchor_not_bound`).

### 7.5 Key

With no git anchor key in trust, the anchor is `anchor_key_not_pinned`
(exit 2, held back). A signer key not in trust is `anchor_key_mismatch`
(exit 1). A verified anchor proves that the holder of the pinned git key
signed a commit naming this checkpoint, at the committer time *they wrote*;
that time is not independent evidence. When the git key is the checkpoint
key the anchor adds nothing and a verifier SHOULD warn.

## 8. Receipts

### 8.1 Shape

`approvals/<id>.json` has `receipt_id`, `approval_id` (equal to `<id>`,
else `receipt_id_filename_mismatch`), `org_id`, `tool`, `action_digest`,
`request_digest`, `policy_revision` (nullable), `policy_digest` (nullable),
`requester` `{label, kind}`, `resolver` `{label, kind, transport
(nullable)}`, `resolver_is_requester`, `decision`, `decided_at`,
`expires_at` (nullable), `ledger` `{seq | org_seq, hash}`, `run_id`
(nullable), `attempt` (nullable), `covers` (array of `{id, revision,
sha256}`), and in formats v2 and v3 only the
optional `requester_pair`, `resolver_pair` (`{kind, id}`),
`requester_pair_source` (`bundle` | `ledger` | `legacy_default`),
`requester_pair_ref` (`{seq | org_seq, head_hash}`), `requested_id_source`
(`approval_id` | `ref_id`) and `resolver_is_requester_source` (`pair` |
`label` | `snapshot`). A label of a pre-migration non-default organization
approval in a `hub` bundle (whose bound resolved event sits in `default`) is
the placeholder `[redacted-label]`.

### 8.2 Receipt id

`receipt_id` is SHA-256 of the bundle canonical JSON of the receipt without
`receipt_id`, absent optional members left out (`receipt_id_mismatch`).

### 8.3 Binding to the ledger

Every hash-verified row on an `agent.approval.*` channel MUST have a
payload that is strict JSON (`invalid_approval_payload`): a verifier MUST
NOT skip an approval row it cannot read, because skipping a resolution would
also drop the receipt it obliges. Let the *resolved events* be the
hash-verified `agent.approval.resolved` rows. Each MUST carry an integer
`approval_id` in its payload (`cross_link_missing_receipt`). Both rules are
checked row by row, in ledger order, before any receipt is matched. Only the latest resolved event of each
approval is bound to a receipt: in a `hub` bundle the one whose
`approval_id` is the receipt's; in an `org` bundle the one at the receipt's
`ledger.org_seq`. A receipt with no such event is `cross_link_missing_event`;
two receipts binding one event are `cross_link_duplicate_receipt`. Then, for
the bound event `E` and its payload `P`:

1. An `org` bundle's receipts carry its `org_id` (`org_scope_violation`).
2. `ledger` names `E`'s position (only `seq` in a hub bundle, only
   `org_seq` in an org bundle) and `E.entry_hash`
   (`cross_link_hash_mismatch`).
3. `action_digest` equals `P.payload_sha256`, else `P.action_digest`
   (`receipt_action_digest_mismatch`; neither present:
   `receipt_action_digest_missing`).
4. `tool`, `decision` (`approve`/`deny`/`revoke` read as
   `approved`/`denied`/`revoked`), `resolver.transport` and `expires_at`
   (normalized) equal `P`'s (`receipt_event_mismatch`).
5. `decided_at` and `E.created_at` are strict RFC 3339 and the same instant
   (`receipt_decided_at_out_of_range`).
6. A placeholder label appears only in a `hub` bundle receipt of a
   pre-migration non-default organization approval whose bound resolved event
   has `org_id` `default` (`receipt_label_placeholder`).
7. `resolver.label` equals `P.resolved_by`, and `requester.label` the
   requested event's `requested_by`, when present; labels compare trimmed
   and ASCII case-insensitively (`receipt_event_mismatch`).
8. `decision` `approved` needs `resolver.kind` `human` and a non-empty label
   (`receipt_resolver_not_human`).

The *requested event* of an approval is the latest hash-verified
`agent.approval.requested` row naming it by `approval_id`, or by a decimal
`ref_id` when `kind` is `approval`.

### 8.4 Coverage

Every approval whose latest resolved event is hash-verified MUST have a
receipt (`cross_link_missing_receipt`).

### 8.5 Format 2 and 3 provenance

A format v1 bundle's receipts MUST NOT carry a v2/v3-only member
(`receipt_format_mismatch`). In formats v2 and v3 (`receipt_event_mismatch`
unless stated):

1. **Case A** — a receipt of an organization other than `default` whose
   bound resolved event `E` has `org_id` `default` (pre-migration
   ORG-EVENT-DEFAULT history): carries no pair, pair source, pair ref or
   `requested_id_source`.
2. `resolver_pair` equals `P`'s `resolved_by_kind`/`resolved_by_id`, or is
   absent when `P` does not record both.
3. For every v2 receipt outside Case A (every `default` receipt, and every
   non-default organization receipt whose bound resolved event `E` carries
   its own `org_id`), omitting `requester_pair_source` is
   `receipt_event_mismatch`:
   - **Case B** (`requester_pair_source` is `legacy_default`): permitted ONLY
     in an `org` bundle for an organization other than `default`, when no
     requested event for the approval is in the bundle, and
     `requester_pair`, `requester_pair_ref`, and `requested_id_source` are
     all absent. The total count of `legacy_default` receipts in the bundle
     MUST NOT exceed `withheld.classes["approvals_in_default_ledger"]` (else
     `receipt_event_mismatch`).
   - **Case C** (`requester_pair_source` is `bundle` or `ledger`):
     `requester_pair_source` is `bundle` exactly when the requested event is
     in the bundle; then `requester_pair_ref` is absent,
     `requested_id_source` names how that event names the approval, and
     `requester_pair` equals its `requested_by_kind`/`requested_by_id`. With
     `ledger`, `requester_pair_ref` is present, names only the bundle's own
     sequence (`seq` in a `hub` bundle, `org_seq` in an `org` bundle), does
     not lie past the head, and, inside the bundle's range, names a redacted
     stub with that `head_hash` (else `requester_pair_unavailable` when no
     row is there); `requested_id_source` is `approval_id` or `ref_id`.
4. `resolver_is_requester_source` is `pair` when both pairs are present,
   else `snapshot` when either label is the placeholder, else `label`.

### 8.6 `resolver_is_requester`

When both pairs are present it MUST equal their equality; otherwise, when
neither label is the placeholder, the labels' equality
(`receipt_event_mismatch`).

### 8.7 Separation of duties

No `approve` resolution in clear may be made by its requester
(`receipt_sod_violation`), for every resolved event of the approval, not
only the latest: by the events' pairs when both are recorded, else by the
labels (`resolved_by` against `requested_by`, or the receipt's requester
label), else, for the latest only, by the receipt's `resolver_is_requester`.

## 9. Verification

### 9.1 Order

A verifier runs the checks in this order and stops at the first refusal:

1. Bundle directory: present (`missing_bundle_dir`, exit 2), no symlink or
   special file (§2.1).
2. `manifest.json`: present (`missing_manifest`, exit 2), strict JSON to
   §3.1 (`invalid_manifest`). `producer.json` is read for the report only.
3. Format and content mode (§3.2).
4. Anchor class (§7.1).
5. Paths and file set (§2.1).
6. Manifest digest (§3.3), then file digests (§3.4).
7. Checkpoint: strict JSON (`invalid_checkpoint`), format, fields, scope,
   digest (§4.1, §4.2).
8. Signatures (§4.3).
9. Anchor commit, signature, binding and key (§7.2 to §7.5).
10. Parse `ledger/events.jsonl` (`invalid_event_json`),
    `policy/revisions.json` (`invalid_policy_revisions`),
    `artifacts/index.json` (`invalid_artifacts_index`),
    `evidence/rows.jsonl` (`invalid_evidence_rows`), in format v3
    `computations/definitions.json` (`invalid_computation_definitions`),
    `withheld.json` (`invalid_withheld`) and the receipts
    (`invalid_receipt_filename`, `invalid_receipt_json`,
    `receipt_id_filename_mismatch`), checking each count as it goes (§3.5).
11. Rows (§5, §6.2).
12. Window (§3.6).
13. Sequence and chain (§6.1 or §6.3).
14. Approval rows, then receipts (§8.3, §8.5, §8.6).
15. Coverage (§8.4).
16. Separation of duties (§8.7).
17. Held-back results (§9.2).

Two verifiers that follow this order report the same reason for the same
bundle; the vectors (§12) depend on it.

### 9.2 Exit codes and held-back results

| Exit | Meaning |
|---|---|
| `0` | Verified: every core check passed. |
| `1` | Refused: the bundle is shown wrong. |
| `2` | Cannot verify: a claim cannot be established. |

`key_revoked`, `unsigned_checkpoint`, `unsigned_bundle`, `unknown_key`,
`unanchored`, `anchor_key_not_pinned` and `missing_pinned_checkpoint` are
*held back*: the verifier records the first of them and keeps going. If a
later check refuses, the result is that refusal (exit 1). If nothing
refuses, the result is the held-back reason (exit 2), except that
`unknown_anchor_class` (§7.1), when present, is reported in preference to
any other. Every other exit-2 reason stops verification at once.

### 9.3 Verdict

A verdict carries `ok`, `exit_code`, `reason`, `detail` and `offending`
(which file, field or row), `class`, `org_id`, the recomputed
`bundle_digest`, and one status per claim: `verified`, `refused`,
`unverified`, `not-applicable` or `partial`.

| Claim | Verified means |
|---|---|
| `integrity` | Every listed file is as signed; every hashed row in clear recomputes; the chain links. |
| `authorship` | Both signatures verify under a pinned, unrevoked key. |
| `completeness` | Hub: every `seq` from genesis or a pinned head to the checkpoint, once, in order. Org: verified only with the hub cross-check (§10); a core verifier reports `unverified`. |
| `receipts` | Every receipt agrees with its hash-verified resolved event, and every such event has one. |
| `separation_of_duties` | No `approve` in clear was made by its requester. Grading the claim further is extended; a core verifier reports `unverified` when there is an approve, `not-applicable` otherwise. |
| `anchor` | §7.5. |

A core verifier MUST list the extended checks it did not run
(`not_checked`) and MUST NOT report them verified. Exit 0 from a core
verifier means the core checks passed, nothing more.

## 10. Extended checks

The reference verifier (`ua evidence verify`) runs further checks a core
verifier MAY run and MUST NOT claim to have run: policy revision digests,
`sod_tools`, the policy timeline and each row's citation
(`policy_revisions`, `policy_citation`); receipt `policy_revision`,
`policy_digest` and `covers` (`receipt_covers`); the artifact trace and
release status (`artifact_trace`); rebuilding `evidence/rows.jsonl` from
the ledger (`evidence_rows`); the egress allow-list and private-content
backstop over every file (`egress_allow_list`); the cross-check of an org
bundle against a verified hub bundle (`hub_cross_check`); an org
bundle's pinned previous checkpoint (`org_pinned_checkpoint`); and attested
computation definition hash binding and receipt-to-verdict linkage
(`computations`). They are defined by `docs/evidence-export.md`,
`docs/attested-computations.md`, and the reference code, not by this
version of the spec.

## 11. Conformance and the boundary rule

A *core verifier* implements §1 to §9 and reports results as §9 requires.
The reference verifier is a core verifier plus §10.

`crates/ua-verify` is held to a directional leaf boundary enforced by
`crates/ua-verify/tests/it/boundary.rs` with `cargo metadata`: `ua-verify`
depends on no workspace crate, no database, and no network stack (only on
JSON, hashing, Ed25519, base64, hex and time crates), so it ships and
verifies alone; `ua-store` delegates offline verification to `ua-verify`
so there is only one offline verifier. Standalone `ua-verify` defaults to
the core profile (§1–§9) and supports `--extended` for the open-schema §10
checks without hub-specific egress rules; `ua-store` invokes the extended
profile with its hub egress policy hook.

## 12. Test vectors

[`vectors/`](vectors/README.md) holds bundles and the result each must
produce. `valid-*` bundles verify (exit 0); every other bundle breaks
exactly one rule, named by its `rule`, and has been re-sealed (file
digests, counts, manifest digest, signatures and, where the change needs
it, the checkpoint) so that no other rule fails first. A conforming core
verifier MUST produce the documented `exit` and `reason` for every vector.
Both `ua-verify` and the reference verifier are tested against them. A
verifier that also runs extended checks (§10) interleaves them with the core
order, so on a vector whose broken rule cannot be reached without also
breaking an extended one it MAY report the extended refusal first; the exit
code MUST still match. The reference does this on one vector,
`resolved-payload-not-json`, where its egress rule refuses the unreadable
row in clear (`forbidden_private_content`) before receipts are checked.

## 13. Relation to `docs/evidence-export.md`

`docs/evidence-export.md` is the design document the exporter was built
from. Where it and the code differ, this spec follows the code:

1. An `org` checkpoint at genesis has `global_from_hash` `GENESIS`, not 64
   zeros.
2. `ledger/checkpoint.json` is `{format, checkpoint, digest, signature}`
   with every checkpoint member present (inapplicable ones `null`), not a
   flat object; `checkpoint_id` is outside the digest; the `checkpoint` and
   `window` objects ignore unknown members rather than refusing them.
3. With no trust, a bundle is `unanchored` (exit 2). `valid_in_store_only`
   is a result of the database checkpoint verifier only; a bundle verifier
   never reads a database.
4. An incremental `hub` bundle with no pinned checkpoint is
   `missing_pinned_checkpoint` (exit 2), as for `org` bundles.
5. Canonical JSON does not force a timestamp form: ledger times keep
   `+00:00`, bundle times use `Z`, and comparisons normalize. Bundle files
   use UTF-8 string escaping while row hashes and the checkpoint digest use
   the ASCII ledger hash form. Optional receipt members are absent, not
   `null`.
6. The org running hash concatenates hex text, and an empty organization's
   expected `org_chain_hash` is SHA-256 of the empty string.

## 14. Bundle format v4 (`ua.evidence.bundle.v4`)

`ua.evidence.bundle.v4` is an additive bundle format beside `v1`–`v3` (which
stay immutable). It upgrades bundle serialization to RFC 8785 JCS (for the
`v4` safe-integer schema) and replaces the bespoke raw-digest signature
(`manifest.sig`) with a standard DSSE v1.0 envelope (`attestation.dsse.json`)
wrapping an in-toto Statement v1.

### 14.1 Canonicalization (RFC 8785 JCS, safe integers)

- **Bundle files, `manifest.json`, `manifest.digest`, `receipt_id`, and in-toto
  Statement payload bytes** in `v4` use RFC 8785 JCS:
  1. Object members are sorted lexicographically by **UTF-16 code units**
     (`RFC 8785 §3.2.3`), not UTF-8 bytes (`U+1F600` sorts before `U+FB33`).
  2. No whitespace between tokens; strings follow `RFC 8785 §3.2.2.2`
     escaping (`\"`, `\\`, `\b`, `\t`, `\n`, `\f`, `\r`, `\u00xx` for other
     `U+0000..=U+001F`; `/` is unescaped).
  3. Numbers MUST be integers within IEEE 754 exact safe integer range
     `[-(2^53 - 1), 2^53 - 1]` (`[-9007199254740991, 9007199254740991]`).
     Floating-point numbers are refused with `unsupported_json_float` (exit
     `1`) and out-of-range integers with `integer_out_of_safe_range` (exit
     `1`).
  4. `manifest.json` and every listed structured `.json` file in
     `manifest.files` MUST equal its RFC 8785 safe-integer JCS bytes
     byte-for-byte (no pretty-printing, no non-canonical ASCII escapes such as
     `"\u0074otal"`, no trailing whitespace or newline); every listed
     structured `.jsonl` file MUST be empty or LF-only ending in a trailing
     `\n` (no `\r`, no blank lines, no missing final newline) with each line
     matching its RFC 8785 safe-integer JCS bytes byte-for-byte. Any
     non-canonical structured file refuses with `bundle_not_canonical_jcs`
     (exit `1`).
  5. **Explicit exclusions:** Opaque `anchor/commit` and unhashed informational
     `producer.json` (never listed in `manifest.files`) are excluded from JCS
     enforcement.
- **Ledger row hashes (`entry_hash` under `hash_v = 1 | 2`) and
  `ua.evidence.checkpoint.v1` digests** stay in the §1.3 ledger hash form
  inside `v4` bundles so immutable ledger history is unchanged.

### 14.2 `manifest.json` and layout

- `manifest.format` is `"ua.evidence.bundle.v4"`.
- `manifest.canonicalization` is REQUIRED and MUST be `"rfc8785-jcs"`
  (forbidden in `v1`–`v3`, refused with `invalid_manifest`).
- `manifest.merkle` is OPTIONAL in `v4` (forbidden in `v1`–`v3`, refused with
  `invalid_manifest`). When present, `manifest.files` MUST list
  `ledger/merkle.json` (`missing_required_file`, exit `1`); conversely,
  `ledger/merkle.json` MUST NOT appear in `manifest.files` unless
  `manifest.merkle` is present (`unexpected_bundle_file`, exit `1`).
- Every digest value in `manifest.files` MUST be strictly 64 lowercase ASCII
  hex characters (`[0-9a-f]{64}` — no whitespace padding, no trimming, no
  uppercase hex). Non-conforming `manifest.files` digests are refused by both
  the verifier and the offline signer (`invalid_file_digest`, exit `1`).
  Formats `v1`–`v3` keep their §3.4 trimmed, case-insensitive comparison
  unchanged.
- `manifest.counts.computation_definitions` and `computations/definitions.json`
  are REQUIRED, following the `v3` rules.
- `attestation.dsse.json` MUST NOT appear in `manifest.files`
  (`invalid_manifest_path`, exit `1`).
- `manifest.sig` is ignored for authorship in `v4` (a warning is emitted if
  present on disk, and it never substitutes for `attestation.dsse.json`).

### 14.3 `attestation.dsse.json` (DSSE v1.0 + in-toto Statement v1)

- `attestation.dsse.json` is a DSSE v1.0 envelope (`payloadType =
  "application/vnd.in-toto+json"`, canonical padded standard base64 `payload`,
  non-empty `signatures` with unique non-empty `keyid`s and 64-byte canonical
  padded standard base64 `sig`s).
- Signatures are RFC 8032 **PureEdDSA** over raw DSSE Pre-Authentication
  Encoding bytes `PAE(payloadType, decoded_payload_bytes)` — never
  `SHA-256(PAE)` — built to the DSSE v1.0, in-toto Statement v1, and RFC 8410
  Ed25519 SPKI PEM formats (not yet tested directly with the `cosign` binary).
- Decoded `payload` bytes MUST equal `JCS(parsed_statement)` byte-for-byte
  (`attestation_not_canonical_jcs`, exit `1`).
- Statement `_type` MUST be `"https://in-toto.io/Statement/v1"`
  (`invalid_attestation_statement`, exit `1`), and `predicateType` MUST be
  `"https://anonb3ll.dev/evidence/bundle/v4"` (`unsupported_predicate_type`,
  exit `2` held back if another non-empty URI carries a valid signature).
- `subject` MUST be sorted strictly by `name` and form an exact 1-to-1
  bijection with `("manifest.json", SHA-256(raw manifest.json bytes))` union
  `manifest.files` (`attestation_subject_mismatch`, exit `1`).
- Every field of `predicate` (`format`, `canonicalization`, `class`, `org_id`,
  `artifact_content`, `manifest_digest`, `window`, `counts`, `merkle`,
  `anchor`, and `checkpoint` summary) MUST match `manifest.json` and
  `ledger/checkpoint.json` (`attestation_predicate_mismatch`, exit `1`).
- Absence of `attestation.dsse.json` holds back `unsigned_bundle` (exit `2`),
  while later integrity/tamper checks still run so any exit `1` refusal wins.
- `verdict.not_checked` for `v4` bundles additionally lists
  `merkle_consistency`, `external_transparency_log`, and `rfc3161_timestamp`
  when those optional checks are not performed.
- Detached handoff corroboration (`HANDOFF.md`) accepts `v2`, `v3`, and `v4`
  `org` bundles.

### 14.4 Optional RFC 6962 Merkle checkpoint (`ledger/merkle.json`, `ua.evidence.merkle.v1`)

A `v4` bundle MAY include an opt-in RFC 6962 SHA-256 Merkle tree checkpoint
at `ledger/merkle.json` (emitted with `--merkle` / `merkle: true` on `v4`;
refused on `v1`–`v3` with `merkle_requires_v4`):

- **Leaf preimage:** Each leaf `d(i)` is the exact canonical RFC 8785 JCS row
  bytes of line `i` in `ledger/events.jsonl` (without trailing `\n`),
  including redacted stubs in their exact exported JCS form while
  `entry_hash` continues to preserve the §1.3 ledger hash form.
- **Hashing:** Domain-separated RFC 6962 §2.1 SHA-256 (`MTH({}) = SHA-256("")`,
  `leaf_hash(d) = SHA-256(0x00 || d)`, `node_hash(l, r) = SHA-256(0x01 || l || r)`).
- **Schema (`ua.evidence.merkle.v1`):** `format` (`"ua.evidence.merkle.v1"`),
  `algorithm` (`"rfc6962-sha256"`), `leaf_canonicalization` (`"rfc8785-jcs"`),
  `tree_size` (integer in JCS safe range), `root_hash` (64 lowercase hex),
  optional `epoch_id`, optional `inclusion_proofs` (`[{leaf_index, leaf_hash,
  proof_hashes, seq?, ulid?}]`), and optional `consistency_proof`
  (`{first_tree_size, first_root_hash, proof_hashes}`). Unknown fields are
  refused (`invalid_merkle_file`, exit `1`).
- **Verification & refusal codes (all exit `1`):**
  1. Malformed JSON / unknown field: `invalid_merkle_file`.
  2. Recomputed `MTH` or `tree_size` disagrees with `ledger/events.jsonl`:
     `merkle_root_mismatch`.
  3. Any `inclusion_proofs` entry fails RFC 6962 §2.1.1 verification or
     disagrees with the leaf's hash, `seq`, or `ulid`:
     `merkle_inclusion_invalid`.
  4. Present `consistency_proof` fails RFC 6962 §2.1.2 verification:
     `merkle_consistency_invalid` (or `shortened_merkle_tree` if
     `tree_size < first_tree_size`).
  5. `manifest.merkle` disagrees with `ledger/merkle.json` (`file`,
     `algorithm`, `leaf_canonicalization`, `tree_size`, `root_hash`,
     `epoch_id`), or `ledger/merkle.json` carries unsupported metadata:
     `merkle_metadata_mismatch`.
  6. Out-of-band verifier-pinned prior Merkle heads (`pinned_merkle_heads` in
     trust file and/or `--pinned-merkle-size` / `--pinned-merkle-root`):
     conflicting roots at the same `tree_size` fail before verification
     (exit `2`); otherwise the verifier checks every supplied pin against the
     bundle — refusing with `pinned_merkle_mismatch` when any pin with
     `pinned.tree_size <= tree_size` disagrees with the root (for
     `tree_size == pinned.tree_size`), `SHA-256("")` (for `pinned.tree_size == 0`),
     or the recomputed RFC 6962 prefix root `MTH(D[0..pinned.tree_size])` (for
     `0 < pinned.tree_size < tree_size`), or when a `v4` bundle omits
     `ledger/merkle.json` while any Merkle head is pinned, and refusing with
     `shortened_merkle_tree` when any pin has `tree_size < pinned.tree_size`.
     Because the verifier holds every exported leaf in `ledger/events.jsonl`,
     verifying `MTH(D[0..pinned.tree_size]) == pinned.root_hash` for each
     fitting pin proves append-only consistency against every pinned head even
     when `ledger/merkle.json` carries no embedded `consistency_proof` (while
     any embedded `consistency_proof` is still validated per item 4). If any
     Merkle pin is supplied when verifying a `v1`–`v3` bundle (which has no
     `ledger/merkle.json`), the verifier keeps `"merkle_consistency"` in
     `verdict.not_checked` and emits a warning instead of silently ignoring
     the pin.
- **Honest `not_checked`:** `"merkle_consistency"` is removed from
  `verdict.not_checked` ONLY when a verifier-pinned prior Merkle head was
  supplied and verified on a `v4` bundle. Without a pin, `"merkle_consistency"`
  stays in `not_checked` even if `ledger/merkle.json` includes a self-reported
  `consistency_proof`. `"external_transparency_log"` and `"rfc3161_timestamp"`
  remain in `not_checked`.

### 14.5 v4 test vectors

[`vectors/v4/`](vectors/v4/) holds pinned JCS, PAE, and SPKI PEM primitive
vectors (`primitives.json`), pinned RFC 6962 Merkle primitive vectors
(`merkle.json`), Merkle trust pins (`trust/`), plus deterministic `v4` bundle
vectors (`bundles/` and `expected.json`) signed with the published
`k-fixture-1` test seed (`0x42 * 32`).

## 15. Bundle format v5 (`ua.evidence.bundle.v5`), `policy_trace`, and `attempt_trace`

`ua.evidence.bundle.v5` is an additive opt-in bundle format beside `v1`–`v4`
(which stay immutable; default export remains `v3`). It inherits every `v4`
rule (RFC 8785 safe-integer JCS, strict 64-lowercase-hex `manifest.files`
digests, DSSE v1.0 + in-toto Statement v1 in `attestation.dsse.json`, and
optional RFC 6962 Merkle checkpoints in `ledger/merkle.json`) with:

- `manifest.format` = `"ua.evidence.bundle.v5"`.
- in-toto Statement `predicateType` = `"https://anonb3ll.dev/evidence/bundle/v5"`.
- **Explicit labeling of `v1`–`v4` time-inferred fields (R7):** In `v1`–`v4`
  bundles, `ArtifactIndexEntry.policy_revision`, `.run_id`, and `.attempt`
  (and `Receipt.policy_revision`) are populated by time-based inference at
  export time (`PolicyTimeline` at `recorded_at` and latest run `<= recorded_at`).
  `v1`–`v4` bundles MUST NOT carry `v5` `recorded_policy_*` or
  `recorded_run_*` (`recorded_run_id`, `recorded_attempt`, `recorded_fence`,
  `recorded_binding_origin`) fields on `artifacts/index.json`
  (`invalid_artifacts_index`, exit `1`). When checked for provenance
  (`--require-proven-match`), every `v1`–`v4` bundle resolves both
  `policy_trace` and `attempt_trace` to the single pinned answer
  `missing-legacy` (`inferred_pre_v5_bundle`, exit `2`) and is never upgraded
  to `proven-match`.
- **Recorded policy bindings in `v5`:** Clear `agent.git.merged`,
  `agent.github.policy_authorization.{recorded,consumed}`, and
  `agent.approval.{requested,resolved,consumed}` events carry recorded
  `policy_document_sha256`, optional `policy_revision`, and closed
  `policy_binding_mode` (`config_revision`, `unregistered_drift`,
  `unregistered_builtin`, `legacy_label_only`). Historical pre-S1 approval rows
  with `NULL` `policy_digest` remain spendable under `legacy_label_only` and
  resolve to `missing-legacy` offline rather than failing closed on upgrade.
  `artifacts/index.json` entries in `v5` MAY carry matching
  `recorded_policy_revision`, `recorded_policy_document_sha256`,
  `recorded_policy_binding_mode`, `recorded_policy_authorization_id`, and
  `recorded_approval_id` fields, which the verifier checks against
  `agent.git.merged`.
- **Recorded run-attempt bindings in `v5` (R5/R6):** Clear
  `agent.dispatch.transition`, `agent.deliverable.revised`,
  `agent.git.merged`, `agent.github.pr_merged`, and
  `agent.github.policy_authorization.{recorded,consumed}` events carry recorded
  run-attempt provenance (`run_id`, positive `attempt`, positive `fence`, and
  closed `binding_origin`: `run_credential`, `live_run`,
  `carried_from_revision`, or `operator_cited`). `artifacts/index.json` entries
  in `v5` MAY carry matching `recorded_run_id`, `recorded_attempt`,
  `recorded_fence`, and `recorded_binding_origin` fields populated from clear
  `agent.git.merged` / `agent.github.pr_merged` rows, which the verifier checks
  against the merge event.
- **Offline `policy_trace` (emitted by default on `v5`; `v1`–`v3` verdict JSON
  unchanged without `--require-proven-match`):** Resolves to a closed
  four-state enum. The canonical `policy_document_sha256` digest is the
  identity: revision numbers may differ across lifecycle events when the
  canonical policy document is identical (for example, a comment-only capture
  or a rollback to an identical policy document, or capturing an uncaptured
  policy between request and consume).
  - `proven-match` (`independently_verified: true`): `v5` `hub` bundle where
    `agent.git.merged` and its referenced authorization/approval events agree
    on `policy_document_sha256`, `PolicyTimeline` confirms a captured policy
    revision with that exact canonical digest was in force at both decision
    and spend (including when decision and spend carry different revision
    numbers whose canonical documents share the same digest), and the clear
    `document` in `policy/revisions.json` recomputes to
    `policy_document_sha256`.
  - `hub-assertion` (`independently_verified: false`): digests agree, but
    independent proof is unavailable because (a) the bundle is an `org` bundle
    withholding `PolicyRevisionRecord.document`
    (`org_bundle_policy_withheld`), (b) any lifecycle step ran under
    `unregistered_drift` or `unregistered_builtin` (including an approval
    requested under `unregistered_drift` before the identical policy file was
    captured), (c) the merge is forge-reported (`forge_merge_assertion`),
    (d) a corroborating lifecycle or `agent.config.revision` event sits
    outside an incremental/windowed bundle's range starting after genesis
    (`outside_bundle_window`), (e) a redacted hash-only stub precedes the
    merge so the verifier cannot distinguish a redacted corroborating event
    from an omitted one (`redacted_corroborating_event`), or (f) bundle
    authorship is not verified (unsigned or untrusted key,
    `bundle_authorship_unverified`; mismatches still refuse with exit `1`).
  - `mismatch` (`independently_verified: false`, always exits `1`): digest
    recomputation fails, recorded/consumed/merge digests disagree, an
    `artifacts/index.json` entry carrying `recorded_policy_*` fields has no
    matching clear `agent.git.merged` row or disagrees with it
    (`artifact_policy_binding_mismatch`, never softened), required
    corroborating ledger events are missing inside a full-range unredacted
    bundle, a revision with a different digest was in force at decision/spend,
    or a cross-org / wrong-head splice occurred.
  - `missing-legacy` (`independently_verified: false`): historical
    `legacy_label_only` / unbound merge, no released artifact, or a `v1`–`v4`
    time-inferred bundle (`inferred_pre_v5_bundle`).
- **Offline `attempt_trace` (emitted by default on `v5`; `v1`–`v3` verdict JSON
  unchanged without `--require-proven-match`):** Resolves to the same closed
  four-state enum. Unlike `policy_trace`, every corroborating row
  (`agent.dispatch.transition`, `agent.deliverable.revised`,
  `agent.git.merged`, and `agent.github.policy_authorization.{recorded,consumed}`)
  is organization-scoped, so both `hub` and `org` `v5` bundles can independently
  achieve `proven-match`.
  - `proven-match` (`independently_verified: true`): `v5` `hub` or `org` bundle
    with verified authorship where clear `agent.git.merged` carries a
    non-`operator_cited` `(run_id, attempt, fence, binding_origin)` tuple,
    corroborated in the same organization by an earlier bound
    `agent.deliverable.revised` (strictly preceding the merge and carrying the
    matching tuple) for the same `(task_id, head_sha)`, by an
    `agent.dispatch.transition` row strictly preceding that bound revision
    proving `(run_id, attempt, fence)` existed for `task_id` without a higher
    fence already superseding it before that revision, and by any referenced
    `agent.github.policy_authorization.{recorded,consumed}` rows agreeing on
    `(run_id, attempt, fence)` with non-`operator_cited` origin. When no bound
    pre-merge revision exists (unbound or absent revision), transition
    existence is checked before the merge (without applying the
    prior-higher-fence check against the merge) and the trace caps at
    `hub-assertion` while still refusing conflicting attempt/fence pairs,
    wrong task, and cross-org splices.
  - `hub-assertion` (`independently_verified: false`): records agree, but
    independent proof is unavailable because (a) any corroborating event used
    `binding_origin = "operator_cited"` (`operator_cited_attempt`, never
    upgraded by carry-forward, including when no prior revision exists), (b) a
    merge cited a live run (`live_run` or `run_credential`) against an unbound
    or absent deliverable revision (`uncorroborated_revision_attempt`, while
    still refusing any visible contradiction or mismatched revision tuple as
    `mismatch`), (c) the merge is forge-reported (`forge_merge_assertion`),
    (d) a corroborating revision or dispatch transition sits outside a windowed
    bundle (`outside_bundle_window`), (e) a redacted hash-only stub precedes
    the merge (`redacted_corroborating_event`), or (f) bundle authorship is not
    verified (`bundle_authorship_unverified`; mismatches still refuse with
    exit `1`).
  - `mismatch` (`independently_verified: false`, always exits `1`): closed
    reason set `artifact_attempt_binding_mismatch` (an `artifacts/index.json`
    entry carrying `recorded_run_*` fields has no matching merge or disagrees
    with it — never softened in windowed/redacted bundles),
    `artifact_attempt_contradiction` (an `artifacts/index.json` entry's
    `run_id` or `attempt` contradicts a hash-verified
    `agent.deliverable.revised` event for the same revision), `artifact_mismatch`
    (revision commit disagrees with merge `head`), `attempt_fence_mismatch`
    (cited fence disagrees or was already superseded by a higher fence before
    the revision), `attempt_org_mismatch` (cross-org splice),
    `attempt_task_mismatch` (dispatch run belongs to another task),
    `missing_dispatch_transition` / `missing_revision_event` (dropped
    corroborating ledger row inside a full-range unredacted bundle), or
    `run_attempt_mismatch` (disagreeing or malformed tuple across merge,
    authorization, and revision).
  - `missing-legacy` (`independently_verified: false`): unbound historical or
    non-dispatch merge, no released artifact, a `v5` bundle containing artifacts
    with no merge row (`unbound_non_dispatch_artifact` — release bundles
    verified under `--require-proven-match` are expected to carry a
    hash-verified hub merge row), or a `v1`–`v4` time-inferred bundle
    (`inferred_pre_v5_bundle`).
- **`--require-proven-match`:** Any `mismatch` on either `policy_trace` or
  `attempt_trace` exits `1` (`Refused`); otherwise exit `0` requires BOTH
  `policy_trace` AND `attempt_trace` to be `proven-match`. Any `hub-assertion`
  or `missing-legacy` on either trace (including `v1`–`v4` bundles and `org`
  `v5` bundles whose policy document is withheld) exits `2`
  (`proven_match_required`).
