# Organization-Scoped Evidence Bundle Export (`#3155`)

Status: **shipped on `main`.** This document specifies the governed,
organization-scoped evidence bundle export path (`#3155`, Step 5 follow-up to
`#2792`) so Step 5 of the [software factory scenario](software-factory.md)
runs identically for every organization without using the hub-wide
`export_migration_manifest` (`default`-only).

The implementation below (per-org ledger migration for `github/authz.rs` and
`continuity/workflow.rs`, typed `export_schema.rs` rules, `.read_only()`
`evidence_bundle_export`, and Step 5 migration in `factory_scenario.rs`) has
landed on `main`; the sections below remain the contract and red-tier checklist
for those surfaces.

## 1. Motivation and boundary with `#3103`

Steps 1–4 of the software factory scorecard had 47/47 parity between `default`
and a second organization (`#442`), with Step 5 (`verify.*`, 17 checks in
`crates/ua-server/tests/factory_scenario.rs`) previously blocked on
`export_migration_manifest` (`org_unsupported` outside `default`). With
`#3155` landed, Step 5 uses `evidence_bundle_export` and
`two_org_software_factory_scorecard_parity` covers Steps 1–5 across both
organizations.

`#3155` and the `#3103` producer/binding slice ([artifact-handoff.md](artifact-handoff.md))
share the same bundle and egress layer. Sequencing `#3155` before `#3103`
Phase 2 avoids collisions and satisfies `#3103`'s offline verifier precondition
(`crates/ua-verify/src/handoff.rs` requires clear, hash-verified v2
`agent.git.merged` rows in an `org` bundle):

- **`#3155` (Phase 1 — this document):**
  1. Migrate `agent.github.policy_authorization.*` and `agent.task.workflow`
     from `ORG-EVENT-DEFAULT` to per-organization ledger partitions.
  2. Add strictly typed `export_schema.rs` allow-list entries for
     `agent.git.merged`, `agent.github.policy_authorization.{recorded,consumed}`,
     and `agent.task.workflow` (`check` / `verify` rows), plus non-secret
     trust provenance for stubbed `sdk.*` client evidence.
  3. Add a governed `.read_only()` MCP/HTTP tool (`evidence_bundle_export`)
     strictly scoped to the caller's organization, with offline signing and
     `ua-verify` offline verification.
  4. Migrate Step 5 of `factory_scenario.rs` from `export_migration_manifest`
     to `evidence_bundle_export` + offline signing + `verify_bundle_dir` and
     extend `two_org_software_factory_scorecard_parity` to Steps 1–5.
- **`#3103` (Phase 2 — separate):**
  - Write-time binding across handoff, seal, review, and release (`binding_id`),
    explicit per-release narrow auditor grant, and `ua.handoff.v1` detached
    receipt issuance/retrieval.
  - **Strict authority separation:** `OrgRole::Auditor` authorizes the
    organization-wide evidence bundle (`#3155`). `#3103`'s per-release handoff
    grant never grants the wider organization bundle, and `OrgRole::Auditor`
    does not substitute for `#3103`'s per-release grant.

## 2. Per-organization ledger migration (prerequisite for Step 5 parity)

Today `agent.git.merged` already writes to the caller's organization partition
(`crates/ua-tools/src/families/workspace/mod.rs`), while two event families
required by Step 5 remain in `org_guard::LEGACY_DEFAULT_EVENT_FILES` and write
to `DEFAULT_ORG` with `by = "system"` and nulled names for non-default
organizations:

1. **`crates/ua-tools/src/families/github/authz.rs` (4 emit sites):**
   - `agent.github.policy_authorization.recorded`
   - `agent.github.policy_authorization.revoked`
   - `agent.github.policy_authorization.consumed`
   - `agent.github.policy_authorization.restored`
   - Change each site to write `EventInput::new(org, ...)` with the acting
     caller's label (`by(who)` / `by(caller)`), drop `ledger(&org, ...)`
     nulling on `repo` and `policy_ref` (which now sit exclusively in `org`'s
     own ledger partition), move `github/authz.rs` out of
     `LEGACY_DEFAULT_EVENT_FILES` into `EVENT_ORG_ALLOWED`, update stale module
     comments, and add per-org isolation and redaction tests.
   - `revoked` and `restored` carry free-text `reason` and remain stubbed by
     `stub_family("agent.github")` in evidence exports.
2. **`crates/ua-tools/src/families/continuity/workflow.rs` (5 emit sites):**
   - `agent.task.workflow` (`kind`: `capsule`, `check`, `verify`,
     `review_ready_suppressed`, `review_ready`).
   - Change each site to write `EventInput::new(org, ...)` with the acting
     caller's label.
   - Drop `ledger_text(&org, ...)` nulling on check `name` (`workflow.rs:939`
     and `:1095`), and drop the explicit `if org == ua_core::DEFAULT_ORG {
     json!(expected) } else { Value::Null }` conditional on `review_ready`'s
     `checks` array (`workflow.rs:1194`), since all five events now live
     exclusively in `org`'s own ledger partition.
   - Move `continuity/workflow.rs` out of `LEGACY_DEFAULT_EVENT_FILES` into
     `EVENT_ORG_ALLOWED` and update/add workflow tenant isolation tests
     (including assertions that non-default `review_ready` events carry
     `checks` in `org`'s own partition and never appear in `default`'s ledger).

Pre-migration rows written to `DEFAULT_ORG` stay untouched and unverifiable in
non-default `org` bundles (matching the existing `withheld.json` policy).

## 3. Egress allow-list and redaction (`export_schema.rs`)

The row-whole rule (`crates/ua-store/src/evidence_bundle/export_schema.rs`)
stays intact: a ledger row is never edited field by field, and any row carrying
an unlisted key or a non-empty `FreeText` value is stubbed whole so its
`entry_hash` remains independently verifiable.

Restricted channels (`agent.message.*`, `agent.mailbox.*`,
`agent.lifecycle.handoff*`, `agent.conversation.handoff`, `private.*`) and
organization `policy/revisions.json` `document` / `sod_tools` remain withheld
and unchanged.

All four channels below accept the ledger's stamped `actor: Actor` field
(`{org_id, kind, id}`, stamped automatically by `ledger::append` under slice
I7e of `docs/identity-migration.md`, alongside `BundleLedgerEvent.originator`).

### New exact `Export` rules (strictly typed, zero free-text leakage)

| Channel | Allowed keys and `FieldType` | Notes |
|---|---|---|
| `agent.git.merged` | `task_id: Int`, `branch: Label`, `head: Hex`, `target: Label`, `commit_hash: Hex`, `cleanup_skipped: FreeText`, `branch_retained: FreeText`, `actor: Actor` | `workspace/git.rs:680-690` always serializes `cleanup_skipped` and `branch_retained` (even as `null`). Typing both as `FreeText` exports clean merges (`null`/`""`) in clear — including historical rows — while stubbing any merge with non-empty retention/cleanup text whole (`CLASS_FREE_TEXT_PAYLOAD`). Step 5 merges cleanly. |
| `agent.github.policy_authorization.recorded` | `authorization_id: Int`, `repo: Label`, `pr: Int`, `head_sha: Hex`, `task_id: Int`, `policy_ref: Label`, `expires_at: Timestamp`, `allow_in_flight: Bool`, `payload_sha256: Hex`, `actor: Actor` | Matches `github/authz.rs:301-308`. Requires `policy_ref` and `repo` to satisfy `FieldType::Label` (`[A-Za-z0-9._:@/+-]`, no whitespace); any free-text `policy_ref` stubs the row whole. |
| `agent.github.policy_authorization.consumed` | `authorization_id: Int`, `task_id: Int`, `head_sha: Hex`, `tool: Label`, `payload_sha256: Hex`, `actor: Actor` | Matches `github/authz.rs:566-571`. Binds spent standing-policy authorization to task, head, and merge tool. |
| `agent.task.workflow` | `kind: Enum(&["check", "verify"])`, `task_id: Int`, `name: Label`, `head_sha: Hex`, `outcome: Enum(&["pass", "fail"])`, `grade: Enum(&["attested", "verified", "unknown"])`, `verdict: Enum(&["verified", "mismatch", "insufficient", "unverifiable"])`, `actor: Actor` | Exact per-kind payload keys: `check` (`workflow.rs:939-940`) = `{kind, task_id, name, head_sha, outcome, grade}`; `verify` (`workflow.rs:1094-1097`, `ci.rs:84-99`) = `{kind, task_id, name, head_sha, grade, verdict}`. `capsule`, `review_ready`, and `review_ready_suppressed` carry other `kind` values and extra keys (`fields`, `checks`, `reason`) and automatically stub whole as `CLASS_UNLISTED_PAYLOAD`. |

All other `agent.git.*`, `agent.github.*` (including `revoked` and `restored`),
and `agent.task.*` channels remain covered by their existing `stub_family(...)`
rules.

### Client-asserted evidence (`sdk.*`) and `verify.asserted-evidence-labelled`

Client-written `sdk.*` channels (`evidence_append`) stay stubbed whole in
`ledger/events.jsonl` under `CLASS_UNLISTED_PAYLOAD` (`redacted: true`,
`redacted_class: "unlisted_payload"`, `channel: "[redacted]"`, `payload: ""`,
`originator: null`) so arbitrary client text never leaves the hub in clear and
no hash commitment changes.

To prove `verify.asserted-evidence-labelled` without exposing client payload
bytes, `collect_evidence_rows` in `crates/ua-store/src/evidence_bundle/export.rs`
emits a server-derived, metadata-only `EvidenceRow` in `evidence/rows.jsonl`
for redacted `sdk.*` ledger rows whose channel passes `FieldType::Label`:

- `id`: the ledger row's `ulid` (matches the stub entry in `ledger/events.jsonl`).
- `kind`: the validated `sdk.*` channel name (e.g. `"sdk.note"`).
- `org_id`: the bundle's organization id.
- `labels`: `["client_asserted", "untrusted"]` plus `"author:<label>"` when
  the ledger row has a validated `FieldType::Label` originator (server-derived,
  never from the untrusted client payload).
- `created_at`: the ledger row's timestamp.
- Zero payload text, zero user-controlled free text.
- **Default-partition ownership rule (`ORG-EVENT-DEFAULT`) and colliding
  org-local labels:** in an `org` bundle for `default`, a `sdk.*` row in the
  `default` ledger partition emits a `client_asserted` row only when its
  server-recorded `originator` is uniquely owned by `default` in the frozen
  export snapshot (`sdk_originators` — registered in `default` and in no other
  organization, matched case-insensitively on ASCII across `agents`,
  `org_memberships`, `agent_tokens`, `agent_sessions`, and `principal_names`).
  Because `sdk.*` payloads are client-written and never server-stamped, payload
  fields (`org_id`, `actor.org_id`, etc.) never decide ownership; foreign,
  ambiguous, or missing-originator `sdk.*` rows stay bare `unlisted_payload`
  hash stubs so pre-upgrade non-default `sdk.*` rows never leak into a
  `default` bundle. Under org-local agent labels, if both `default` and a
  non-default organization hold the same label (or ASCII case variant), any
  `default`-partition `sdk.*` row from that originator deterministically fails
  closed in `default`'s `org` bundle (no `client_asserted` row is emitted in
  `evidence/rows.jsonl`, while the `unlisted_payload` stub in
  `ledger/events.jsonl` keeps the chain intact). Non-default `org` bundles
  (whose `sdk.*` rows already live in their own `org_id` ledger partition) and
  `hub` bundles (which emit every organization's `sdk.*` metadata rows with
  their distinct `org_id`) are unaffected by label collisions.
- `verify.rs` cross-checks that every `client_asserted` row in
  `evidence/rows.jsonl` references an existing `redacted: true`,
  `redacted_class: "unlisted_payload"` row in `ledger/events.jsonl` with the
  same `ulid`, `org_id`, and `created_at`, and carries no free-text fields.

## 4. Governed `.read_only()` export tool (`evidence_bundle_export`)

### Tool contract

- **Name:** `evidence_bundle_export` (registered in
  `crates/ua-tools/src/families/evidence.rs`, family `"evidence"`, marked
  **`.read_only()`**). No `action` parameter (standalone tool; does not widen
  `export_data`).
  - Added to the pinned `READ_ONLY` set in
    `crates/ua-tools/tests/it/read_only_audit.rs`. `"export"` is not in
    `WRITE_VERBS` (`read_only_audit.rs:142-192`) and the tool has no `action`
    argument, so no `VERB_EXCEPTIONS` or `ACTION_EXCEPTIONS` entry is needed.
- **Arguments:**
  - `window_from: Option<String>` (RFC 3339 UTC; defaults to the first hashed
    row of the caller's organization).
  - `window_to: Option<String>` (RFC 3339 UTC; defaults to hub clock `now`).
  - `from_org_seq: Option<i64>` (optional lower bound within the org chain).
  - `key_id: Option<String>` (optional key identifier recorded in
    `ledger/checkpoint.json` for offline signing; defaults to `""` when
    omitted; validated as `FieldType::Label` when non-empty).
  - `checkpoint_id: Option<String>` (optional id of an existing stored
    checkpoint).
    - **Strict scoping & snapshot contract for `checkpoint_id`:** the stored
      checkpoint must have `class == CheckpointClass::Org` **and**
      `org_id == caller.org_id`. Any missing id, `hub`-class checkpoint id, or
      another organization's checkpoint id returns the same `not_found` error
      so existence never leaks across organizations. When the stored org
      checkpoint has a frozen `export_snapshot` row (`snapshot_load`), the
      read-only exporter reads that frozen snapshot (matching CLI
      `export_bundle`); when `checkpoint_id` is omitted (or has no frozen
      snapshot), the exporter derives an ephemeral org checkpoint via
      `compute_org_window_checkpoint` and live read-only `IdMapper` over a
      single read transaction.
- **Pure-read execution (no DB writes):**
  - Because `ua_org::authz::membership_gate` restricts `OrgRole::Auditor` to
    `.read_only()` tools, `evidence_bundle_export` opens a read transaction
    only (`db.read_async`), writes nothing to `evidence_checkpoint`,
    `export_snapshot`, or `event_log`, and never holds a signing key.
  - Builds the canonical `ua.evidence.bundle.v3` UTF-8 file map
    (`manifest.json` + all `required_bundle_files` + `approvals/*.json`) in
    memory (or a private scratch directory removed before return).
  - **Size cap:** Define a new named constant
    `INLINE_BUNDLE_MAX_BYTES: usize = 2 * 1024 * 1024` (2 MiB) in
    `crates/ua-store/src/evidence_bundle/export.rs` (consistent with MCP/HTTP
    inline JSON response limits such as `ua-tools/src/families/export.rs`'s
    2 MiB `INLINE_MAX_BYTES`, and well below the offline verifier's
    `MAX_BUNDLE_FILE_BYTES = 64 MiB` / `MAX_BUNDLE_TOTAL_BYTES = 256 MiB` at
    `verify.rs:64-66`). Exceeding `INLINE_BUNDLE_MAX_BYTES` fails closed with
    `UaError::invalid_code("bundle_too_large", ...)` instructing the caller to
    narrow `window_from`/`window_to` or use CLI `ua evidence export`.
  - **Return shape:**
    `{ "format": "ua.evidence.bundle.v3", "class": "org", "org_id": <org>, "manifest_digest": <sha256>, "bytes": <usize>, "files": { "<relpath>": "<utf8-content>", ... } }`.
    Every relative path is validated against the bundle path rules before
    returning.

### Authority and profile gating (Red Tier)

- **Handler gate:** Inside `evidence_bundle_export`, run
  `ua_org::authz::require_org_operator(c, cfg, &ctx.caller, OrgRole::Auditor, &ctx.caller.org_id)`:
  - Admits hub-level `Authority::Operator` (verified human in `default`) and
    verified person sessions holding `OrgOwner`, `OrgAdmin`, or `Auditor` in
    `ctx.caller.org_id`.
  - Refuses all agents (including `Coordinator`-profile agents: a profile
    never confers authority), `TeamLead`/`Member` person sessions, anonymous
    callers, and cross-organization callers.
- **Exact profile edits (`crates/ua-core/src/profiles.json`, matching `crates/ua-core/src/profiles.rs:161-168`):**
  - `OPERATOR_ALLOWED_TOOLS` (`Operator` is allow-list): **add** `"evidence_bundle_export"`.
  - `DEVELOPER_DENIED_TOOLS` (`Developer` is deny-list; `Lead` inherits `developer_denied`): **omit** `"evidence_bundle_export"` so the `Developer ⊇ Reviewer` profile-ladder invariant (`policy::overlay_allowed`) holds; every agent (including `Developer`, `Lead`, and `Coordinator`) is refused by the handler's `require_org_operator(..., OrgRole::Auditor, &org)` authority check.
  - `REVIEWER_DENIED_TOOLS` (`Reviewer` is deny-list): **omit** `"evidence_bundle_export"` so `OrgRole::Auditor` person sessions (restricted to `[Reviewer, Public]` by `crates/ua-org/src/people.rs:295`) can reach the handler; non-auditor `Reviewer` callers are refused by `require_org_operator`.
  - `PUBLIC_ALLOWED_TOOLS` (`Public` is allow-list): **omit** `"evidence_bundle_export"`.

### Offline signing and verification mechanism

The hub never holds an Ed25519 signing key. Note that `ua evidence sign --bundle`
(`run_sign_bundle` in `crates/ua-cli/src/ops/evidence.rs:952-1085`) validates
the bundle and writes `manifest.sig` only — it does **not** sign
`ledger/checkpoint.json` or rewrite `manifest.files`/`manifest.digest`, while
`verify_bundle_dir` (`verify.rs:631-638`) requires a signed
`ledger/checkpoint.json` alongside `manifest.sig` to grant
`authorship: verified`.

- **Operator workflow (existing CLI, unchanged):** Operators using stored
  checkpoints continue to use the two-step CLI workflow (`ua evidence checkpoint`
  → `ua evidence sign --checkpoint-file` → `ua evidence attach` →
  `ua evidence export` → `ua evidence sign --bundle`), or call
  `evidence_bundle_export(checkpoint_id=...)` on an already-attached signed
  org checkpoint and then run `ua evidence sign --bundle`. Extending
  `run_sign_bundle` with a single-shot `--sign-checkpoint` flag is out of
  scope for `#3155`.
- **Factory test harness (`crates/ua-server/tests/factory_scenario.rs`):**
  Uses a disposable Ed25519 test keypair generated strictly inside the offline
  verifier step (never passed into the hub; using `ed25519-dalek` in
  `ua-server`'s `[dev-dependencies]`):
  1. Materializes the unsigned `files` map from `evidence_bundle_export` into
     the auditor's scratch directory.
  2. Signs `ledger/checkpoint.json`'s canonical `checkpoint` payload with the
     disposable test key, writes the hex signature into
     `ledger/checkpoint.json`, updates `manifest.files["ledger/checkpoint.json"]`
     with the new SHA-256, and recomputes `manifest.digest` in `manifest.json`.
  3. Signs `manifest.digest` and writes `manifest.sig`.
  4. Runs `ua_store::evidence_bundle::verify_bundle_dir` against an
     out-of-band pinned `BundleVerifyTrust` containing only that test public
     key (never reading trust from the bundle or hub).

## 5. Software factory Step 5 migration and scorecard gate

In `crates/ua-server/tests/factory_scenario.rs`:

- Provision a real `OrgRole::Auditor` person session (`Reviewer` profile) in
  both `default` and `org-b` for Step 5 export (replacing the
  `Coordinator`-profile agent on Step 5; retain `builder-3` `Developer` and a
  non-auditor `Coordinator` agent as unauthorized caller controls).
- Switch `verify_independently` from `export_migration_manifest` +
  `compare_migration_manifests` to `evidence_bundle_export` → offline
  materialize & test-key sign → `verify_bundle_dir` on a fresh offline trust
  store with zero hub DB access.
- Update `verify.asserted-evidence-labelled` from reading the old
  migration-manifest `row["trust"]["level"]` / `row["trust"]["author"]` to
  asserting the `sdk.note` metadata row in `evidence/rows.jsonl` carries
  `labels` containing `"client_asserted"`, `"untrusted"`, and
  `"author:builder-1"`, while confirming `ledger/events.jsonl` holds the
  matching `ulid` as a `redacted: true`, `redacted_class: "unlisted_payload"`
  stub with zero client payload bytes and that `verify_bundle_dir` passes its
  cross-check.
- Extend `two_org_software_factory_scorecard_parity` from `run_steps_1_to_4`
  to **full Steps 1–5 (65 checks)** asserting exact line-for-line parity
  between `default` and `org-b`, while retaining the explicit control check
  that `export_migration_manifest` stays refused with `org_unsupported` for
  `org-b`.

### Expected Step 5 scorecard changes (`tests/fixtures/factory_scenario.txt`)

- **Unchanged `pass` (now proven in both `default` and `org-b`):**
  `verify.trace-artifact-to-task` (clear `agent.git.merged` + `artifacts/index.json`),
  `verify.trace-artifact-to-approval` (clear `agent.github.policy_authorization.{recorded,consumed}`),
  `verify.policy-reference-recorded` (`recorded.policy_ref == "release-policy-1"`),
  `verify.trace-artifact-to-checks-at-revision` (clear `agent.task.workflow` `tests`/`review` checks),
  `verify.record-fingerprint-recomputed-offline` (editing any file fails `manifest.json` SHA-256 verification),
  `verify.asserted-evidence-labelled` (`evidence/rows.jsonl` `sdk.note` metadata row with `client_asserted`, `untrusted`, `author:builder-1` + stubbed `ledger/events.jsonl`),
  `verify.private-content-kept-out` (zero `MARKERS` anywhere in exported bundle bytes; `message_list` denied),
  `verify.unauthorized-caller-refused-export` (`builder-3` `Developer` and non-auditor agent refused).
- **5 rows flipping from `not-built` → `pass` in both orgs (each explicitly asserted against pinned test key + `verify_bundle_dir`):**
  1. `verify.integrity-an-editor-cannot-recompute`: editing a bundle file AND recomputing `manifest.json` file hashes + `manifest.digest` without the signing key is rejected by `manifest.sig` (`authorship: refused`).
  2. `verify.rejects-tampered-ledger-row`: modifying `agent.git.merged` payload in `ledger/events.jsonl` is rejected (`integrity: refused`, hash mismatch).
  3. `verify.rejects-incomplete-bundle`: dropping `agent.github.policy_authorization.consumed` from `ledger/events.jsonl` is rejected (`completeness`/`integrity: refused`, org chain & row-count mismatch against signed checkpoint).
  4. `verify.authenticity-against-trusted-key`: signed bundle verifies (`authorship: verified`) against the pinned public key and is rejected against an unrelated key (`key_mismatch` / `unknown_key`).
  5. `verify.unavailable-and-unhashed-evidence-reported`: verifier verdict explicitly reports `redacted_events`, `withheld.json` counts, and `unhashed_legacy_prefix`.
- **Demarcated for `#3103` Phase 2 (unchanged in `#3155`; both rows pass since, see [artifact-handoff.md](artifact-handoff.md#how-the-hub-does-it)):**
  - `verify.trace-artifact-to-handoff` stays `fail` (private handoff/seal events remain withheld until `#3103` write-time binding + detached `ua.handoff.v1` receipt).
  - `verify.auditor-authorization` stays `not-built` (notes that org-wide `OrgRole::Auditor` now gates org bundle export, while per-release narrow auditor grants belong to `#3103`).
  - `verify.trace-artifact-to-policy` and `verify.trace-artifact-to-run-attempt` stay `not-built`.

## 6. Complete implementation file scope

- `crates/ua-tools/src/families/github/authz.rs` (4 per-org event migrations + comment update)
- `crates/ua-tools/src/families/continuity/workflow.rs` (5 per-org event migrations, dropping `ledger_text` nulling and `review_ready`'s `if org == DEFAULT_ORG` `checks` nulling)
- `crates/ua-core/tests/it/org_guard.rs` (move `github/authz.rs` and `continuity/workflow.rs` from `LEGACY_DEFAULT_EVENT_FILES` to `EVENT_ORG_ALLOWED`)
- `crates/ua-store/src/evidence_bundle/export_schema.rs` (4 typed `Export` channel rules, each accepting the ledger-stamped `actor: Actor` field)
- `crates/ua-store/src/evidence_bundle/export.rs` & `verify.rs` (read-only org-window bundle export helper with `INLINE_BUNDLE_MAX_BYTES = 2 MiB`, `checkpoint_id` class/org + frozen-snapshot handling, `sdk.*` metadata-only `EvidenceRow` + verifier cross-check)
- `crates/ua-tools/src/families/evidence.rs` (`evidence_bundle_export` `.read_only()` tool gated by `require_org_operator(..., OrgRole::Auditor, &caller.org_id)`)
- `crates/ua-core/src/profiles.json` (`OPERATOR_ALLOWED_TOOLS` addition; omitted from `DEVELOPER_DENIED_TOOLS`, `REVIEWER_DENIED_TOOLS`, and `PUBLIC_ALLOWED_TOOLS` so `Developer ⊇ Reviewer` holds and authority is enforced by the handler)
- `crates/ua-tools/tests/it/read_only_audit.rs` (add `"evidence_bundle_export"` to pinned `READ_ONLY` list; passes write-verb and no-`action` checks with zero exceptions)
- `crates/ua-org/src/authz.rs` (only if any helper signature adjustment is needed; `require_org_operator` + `OrgRole::Auditor` already exist)
- `crates/ua-server/Cargo.toml` (`ed25519-dalek` dev-dep if not already present), `crates/ua-server/tests/factory_scenario.rs`, `crates/ua-server/tests/fixtures/factory_scenario.txt`
- New/updated tests & docs: `crates/ua-store/tests/it/evidence_bundle.rs`, `crates/ua-tools/tests/it/evidence.rs`, workflow/github-authz tenant tests, `docs/organization.md`, `docs/evidence-export.md`.

## 7. Red-tier approval checklist (required before code)

Before writing implementation code for `#3155`, owner sign-off is required on:

1. **Authority & profile placement:** Adding `.read_only()` `evidence_bundle_export` to `OPERATOR_ALLOWED_TOOLS` in `profiles.json` (omitted from `DEVELOPER_DENIED_TOOLS` and `REVIEWER_DENIED_TOOLS` to preserve the `Developer ⊇ Reviewer` ladder, omitted from `PUBLIC_ALLOWED_TOOLS`), pinning it in `read_only_audit.rs`, and enforcing access via the handler authority check `require_org_operator(..., OrgRole::Auditor, &caller.org_id)` (verified humans holding `OrgOwner`/`OrgAdmin`/`Auditor` only; all agents refused).
2. **Export egress allow-list additions (`export_schema.rs`):** Exporting strictly typed fields of `agent.git.merged` (`cleanup_skipped`/`branch_retained` as `FreeText`), `agent.github.policy_authorization.{recorded,consumed}`, and `agent.task.workflow` (`kind` in `["check", "verify"]`, exact `verdict` Enum `verified|mismatch|insufficient|unverifiable`) in clear in v2 bundles (each accepting the ledger-stamped `actor: Actor` field), plus server-derived metadata-only `sdk.*` provenance rows in `evidence/rows.jsonl` (keeping `sdk.*` payloads stubbed in `ledger/events.jsonl`).
3. **Per-org event migration:** Moving `agent.github.policy_authorization.*` (4 sites) and `agent.task.workflow` (5 sites, including `review_ready.checks`) out of `DEFAULT_ORG` into each organization's own ledger partition.
4. **Offline signing custody preserved:** `evidence_bundle_export` returns an unsigned `ua.evidence.bundle.v3` bundle with zero hub signing key (capped at `INLINE_BUNDLE_MAX_BYTES = 2 MiB`); signing (`ledger/checkpoint.json` + `manifest.sig`) happens strictly offline.
