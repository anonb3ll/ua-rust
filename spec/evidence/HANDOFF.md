# Detached proof of a sealed handoff

This experimental offline check supplements [core verification](SPEC.md).
The hub attests that the reviewed commit had a sealed handoff at merge.
No outside party verified the private exchange. Even a successful check
leaves `independently_verified` false.

Use this check only with an independently obtained release target and a
trusted hub key. Keep both outside the export. A receipt cannot supply
either one. This specification enables no issuer or auditor access.
The [binding design](../../docs/artifact-handoff.md) describes the
write-time checks and grants behind a receipt.

```sh
ua-verify --handoff-target target.json --handoff-receipt receipt.json \
  --trust-file trust.json --json
ua-verify bundle/ --handoff-target target.json --handoff-receipt receipt.json \
  --trust-file trust.json --json
```

Use the second form only if already authorized to hold the organization
bundle. A narrow handoff grant alone must never deliver that bundle.
The receipt is detached and adds no file or field to either bundle version.

## Inputs

Both detached files use strict JSON (§1.4) and are limited to 16 KiB each.
All listed members are required. Additional members are rejected. All
hashes, commit names, opaque IDs and signatures are nonzero lowercase hex.

The verifier's local target is an object containing these fields.

| Field | Value |
| --- | --- |
| `key_id`, `org_id`, `repository` | Exact nonempty strings without surrounding whitespace or control characters |
| `task_id`, `deliverable_id`, `revision`, `revision_id` | Positive signed 64-bit integers in the bundle's identifier space, including local ordinals where applicable |
| `reviewed_head`, `merge_commit` | Full 40-character Git commit names |
| `binding_id` | Opaque 128-bit value frozen at release for the one selected seal and review |
| `manifest_digest` | The 64-character recomputed v2 manifest digest (§3.3), independent of file formatting |

Obtain the binding and scope from the release record through a trusted
channel. Never choose a binding by task, timestamp or matching commit.
Without that pin, two attempts at the same commit are indistinguishable.

A receipt contains exactly `statement` and `signature`. A v1 statement has
four members; a v2 statement has a fifth, `merge_evidence`. The format string
separates this signature from other uses of the key. The target digest
commits to the entire scope without repeating its identifiers in the receipt.

| Member | Value |
| --- | --- |
| `format` | `ua.handoff.v1` (a merge the hub performed) or `ua.handoff.v2` |
| `target_sha256` | SHA-256 of the target encoded as bundle canonical JSON (§1.2) |
| `sealed`, `reviewed` | Both boolean true, referring to the same binding at merge |
| `merge_evidence` | `ua.handoff.v2` only: `"git"` or `"forge"`. A v1 statement is the `"git"` class. `"forge"` means the hub relied on the forge's report of the merge |

A v1 statement never carries `merge_evidence`; a v2 statement always does.

The 128-character Ed25519 signature covers the **raw 32 bytes** of SHA-256
of the statement's bundle canonical JSON. Verify strictly under the
target's independently pinned key. Honor revocation. In the absence of
an explicit anchor, require one unambiguous matching trust-file entry.

## Verdict

- Exit 2 means support is unavailable. A valid signature alone reports
  `hub_attestation: verified` with `missing_bundle`. An unsupported version,
  absent receipt, unknown key, missing artifact or withheld merge cannot
  complete the check.
- Exit 1 refuses malformed receipts, altered signatures, revoked keys,
  scope conflicts, failed integrity checks and contradictory records.
- Exit 0 (`hub_attested`) additionally requires a core-verified v2
  organization bundle with the pinned digest and organization. Exactly
  one artifact must match the deliverable, revision number, revision ID
  and task. A commit uses media type `application/vnd.ua.git-commit` and
  carries its full reviewed head in the index's `sha256` field. A v1
  statement, or a v2 statement with `merge_evidence: "git"`, requires exactly
  one clear, hash-verified v2 `agent.git.merged` event for the merge commit
  agreeing on task and reviewed head. A v2 statement with
  `merge_evidence: "forge"` instead requires exactly one clear, hash-verified
  v2 `agent.github.pr_merged` event agreeing on `merge_commit`, head and
  task; a forge receipt never completes against `agent.git.merged` alone, and
  a v1 or `"git"` receipt never completes against a forge row alone.
- The artifact index carries organization-local ordinals and event payloads
  carry the hub's own ids. If the bundle has a clear, hash-verified
  `agent.deliverable.revised` event for the pinned `revision_id`, that event
  must agree on revision number and commit, and the merge must name **its**
  task id. Without one, the merge must name the target's `task_id`.

The verdict carries `merge_evidence` (`git` or `forge`). For `forge` its
`trust_limit` says the hub relied on GitHub's report that the reviewed head
merged as this merge commit and did not observe the git merge.

The result confirms only the scoped assertion and the named supporting
records. The hub vouches for the repository binding and private facts.
There is no claim about readership, distributed binaries, release status,
approval provenance or completeness. Legacy approvals split across
organizations remain partial. Existing exports can withhold merge rows,
so a real trace can still be unavailable. No private data is needed to
exercise the [synthetic signed cases](../../crates/ua-verify/tests/it/handoff.rs).
