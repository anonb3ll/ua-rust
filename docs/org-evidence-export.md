# Organization-Scoped Evidence Bundle Export (Design — `#3155`)

Status: **design, no code.** This document specifies the governed,
organization-scoped evidence bundle export path (`#3155`, Step 5 follow-up to
`#2792`) so Step 5 of the [software factory scenario](software-factory.md)
runs identically for every organization without using the hub-wide
`export_migration_manifest` (`default`-only).

Implementation touches red-tier surfaces (export egress allow-list,
organization authority, profile lists, and bundle export). Code waits for
design review and explicit owner approval on the exact implementation head.

## 1. Motivation and boundary with `#3103`

Steps 1–4 of the software factory scorecard have 47/47 parity between
`default` and a second organization (`#442`, `two_org_software_factory_scorecard_parity`).
Step 5 (`verify.*`, 17 checks in `crates/ua-server/tests/factory_scenario.rs`)
is the sole remaining parity blocker because it currently calls
`export_migration_manifest`, which `crates/ua-tools/src/families/export.rs`
refuses outside `default` with `org_unsupported`.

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
     to `evidence_bundle_export` + offline signing + `ua-verify` and extend
     `two_org_software_factory_scorecard_parity` to Steps 1–5.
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
     caller's label, drop `ledger_text(&org, ...)` nulling on check `name` and
     expected `checks` (now isolated in `org`'s own partition), move
     `continuity/workflow.rs` out of `LEGACY_DEFAULT_EVENT_FILES` into
     `EVENT_ORG_ALLOWED`, and add per-org isolation tests.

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

### New exact `Export` rules (strictly typed, zero free-text leakage)

| Channel | Allowed keys and `FieldType` | Notes |
|---|---|---|
| `agent.git.merged` | `task_id: Int`, `branch: Label`, `head: Hex`, `target: Label`, `commit_hash: Hex`, `cleanup_skipped: FreeText`, `branch_retained: FreeText`, `actor: Actor` | `workspace/git.rs` always serializes `cleanup_skipped` and `branch_retained` (even as `null`). Typing both as `FreeText` exports clean merges (`null`/`""`) in clear — including historical rows — while stubbing any merge with non-empty retention/cleanup text whole (`CLASS_FREE_TEXT_PAYLOAD`). Step 5 merges cleanly. |
| `agent.github.policy_authorization.recorded` | `authorization_id: Int`, `repo: Label`, `pr: Int`, `head_sha: Hex`, `task_id: Int`, `policy_ref: Label`, `expires_at: Timestamp`, `allow_in_flight: Bool`, `payload_sha256: Hex`, `actor: Actor` | Requires `policy_ref` and `repo` to satisfy `FieldType::Label` (`[A-Za-z0-9._:@/+-]`, no whitespace); any free-text `policy_ref` stubs the row whole. |
| `agent.github.policy_authorization.consumed` | `authorization_id: Int`, `task_id: Int`, `head_sha: Hex`, `tool: Label`, `payload_sha256: Hex`, `actor: Actor` | Binds spent standing-policy authorization to task, head, and merge tool. |
| `agent.task.workflow` | `kind: Enum(&["check", "verify"])`, `task_id: Int`, `name: Label`, `head_sha: Hex`, `outcome: Enum(&["pass", "fail"])`, `grade: Enum(&["attested", "verified", "unknown"])`, `verdict: Enum(&["pass", "fail", "unknown"])`, `actor: Actor` | Exports `check` and `verify` rows whose keys match; `capsule`, `review_ready`, and `review_ready_suppressed` rows carry other `kind` values and extra keys (`fields`, `checks`, `reason`) and automatically stub whole as `unlisted_payload`. |

All other `agent.git.*`, `agent.github.*` (including `revoked` and `restored`),
and `agent.task.*` channels remain covered by their existing `stub_family(...)`
rules.

### Client-asserted evidence (`sdk.*`) and `verify.asserted-evidence-labelled`

Client-written `sdk.*` channels (`evidence_append`) stay stubbed whole in
`ledger/events.jsonl` under `CLASS_UNLISTED_PAYLOAD` (`redacted: true`,
`channel: "[redacted]"`, `payload: ""`) so arbitrary client text never leaves
the hub in clear and no hash commitment changes.

To prove `verify.asserted-evidence-labelled` without exposing client payload
bytes, `collect_evidence_rows` in `crates/ua-store/src/evidence_bundle/export.rs`
emits a server-derived, metadata-only `EvidenceRow` in `evidence/rows.jsonl`
for redacted `sdk.*` ledger rows whose channel passes `FieldType::Label`:

- `id`: the ledger row's `ulid` (matches the stub entry in `ledger/events.jsonl`).
- `kind`: the validated `sdk.*` channel name (e.g. `"sdk.note"`).
- `org_id`: the bundle's organization id.
- `labels`: `["client_asserted", "untrusted"]` plus `"author:<label>"` when
  the ledger row has a validated `FieldType::Label` originator (never from the
  untrusted client payload).
- `created_at`: the ledger row's timestamp.
- Zero payload text, zero user-controlled free text.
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
- **Arguments:**
  - `window_from: Option<String>` (RFC 3339 UTC; defaults to the first hashed
    row of the caller's organization).
  - `window_to: Option<String>` (RFC 3339 UTC; defaults to hub clock `now`).
  - `from_org_seq: Option<i64>` (optional lower bound within the org chain).
  - `key_id: Option<String>` (optional key identifier recorded in
    `ledger/checkpoint.json` for offline signing; defaults to `""` when
    omitted; validated as `FieldType::Label` when non-empty).
  - `checkpoint_id: Option<String>` (optional id of an existing stored
    organization checkpoint for `caller.org_id`; if provided, must exist and
    belong to `caller.org_id`, otherwise refused as `not_found`).
- **Pure-read execution (no DB writes):**
  - Because `ua_org::authz::membership_gate` restricts `OrgRole::Auditor` to
    `.read_only()` tools, `evidence_bundle_export` opens a read transaction
    only (`db.read_async`), writes nothing to `evidence_checkpoint`,
    `export_snapshot`, or `event_log`, and never holds a signing key.
  - When `checkpoint_id` is omitted, it derives an ephemeral organization
    checkpoint in memory via `compute_org_window_checkpoint` over a single
    read snapshot, builds the canonical `ua.evidence.bundle.v2` file map
    (`manifest.json` + all `REQUIRED_BUNDLE_FILES` + `approvals/*.json`) in
    memory (or a private scratch directory removed before return), and maps
    raw ids to dense organization-local ordinals via `IdMapper` over the live
    read snapshot.
  - **Size cap:** Total serialized bundle bytes are capped at
    `INLINE_MAX_BYTES` (2 MiB, matching `export.rs`). Exceeding the cap fails
    closed with `UaError::invalid_code("bundle_too_large", ...)` instructing
    the caller to narrow `window_from`/`window_to` or use CLI
    `ua evidence export`.
  - **Return shape:**
    `{ "format": "ua.evidence.bundle.v2", "class": "org", "org_id": <org>, "manifest_digest": <sha256>, "bytes": <usize>, "files": { "<relpath>": "<utf8-content>", ... } }`.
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
- **Profile placement (`crates/ua-core/src/profiles.json`):**
  - Keep `evidence_bundle_export` denied on `Developer` and `Lead` (and omit
    from `Public`).
  - Allow on `Reviewer` (since `crates/ua-org/src/people.rs` restricts
    `OrgRole::Auditor` person memberships to `[Reviewer, Public]`; non-auditor
    `Reviewer` callers are still refused by `require_org_operator`) and
    `Operator`.

### Offline signing and `ua-verify`

The hub never holds an Ed25519 signing key. After retrieving the unsigned
`files` map from `evidence_bundle_export` and materializing it on disk, the
offline signer (`ua evidence sign`, or the test harness in `factory_scenario.rs`)
signs with a separately pinned Ed25519 key:

1. Signs `ledger/checkpoint.json`'s canonical `checkpoint` payload and writes
   its hex signature into `ledger/checkpoint.json` (recomputing
   `manifest.json`'s file hash for `ledger/checkpoint.json` and
   `manifest.digest` — because `verify.rs:631-638` requires a signed
   checkpoint alongside `manifest.sig` for `authorship: verified`).
2. Writes `manifest.sig` over `manifest.digest`.
3. Runs `ua-verify` / `verify_bundle_dir` against an out-of-band pinned
   `BundleVerifyTrust` containing only that test/auditor public key (never
   reading trust from the bundle or hub).

## 5. Software factory Step 5 migration and scorecard gate

In `crates/ua-server/tests/factory_scenario.rs`:

- Provision a real `OrgRole::Auditor` person session (`Reviewer` profile) in
  both `default` and `org-b` (replacing the `Coordinator`-profile agent for
  Step 5 export; retain `builder-3` `Developer` as the unauthorized caller
  control, plus an unauthorized agent control).
- Switch `verify_independently` from `export_migration_manifest` +
  `compare_migration_manifests` to `evidence_bundle_export` → materialize
  bundle bytes → offline sign with a pinned disposable Ed25519 test key →
  verify with `ua_store::evidence_bundle::verify_bundle_dir` (and/or
  `ua-verify` crate) on a fresh offline trust store with zero hub DB access.
- Extend `two_org_software_factory_scorecard_parity` from `run_steps_1_to_4`
  to **full Steps 1–5 (64 checks)** asserting exact line-for-line parity
  between `default` and `org-b` (while retaining a targeted check that
  `export_migration_manifest` stays refused with `org_unsupported` for
  `org-b`).

### Expected Step 5 scorecard changes (`tests/fixtures/factory_scenario.txt`)

- **Unchanged `pass` (now proven in both `default` and `org-b`):**
  `verify.trace-artifact-to-task` (via clear `agent.git.merged` + `artifacts/index.json`),
  `verify.trace-artifact-to-approval` (via clear `agent.github.policy_authorization.{recorded,consumed}`),
  `verify.policy-reference-recorded` (via `recorded.policy_ref == "release-policy-1"`),
  `verify.trace-artifact-to-checks-at-revision` (via clear `agent.task.workflow` `tests`/`review` checks),
  `verify.record-fingerprint-recomputed-offline` (editing any file fails `manifest.json` SHA-256 verification),
  `verify.asserted-evidence-labelled` (via `evidence/rows.jsonl` `sdk.note` metadata row with `untrusted` + `author:builder-1` while `ledger/events.jsonl` stays stubbed),
  `verify.private-content-kept-out` (zero `MARKERS` anywhere in exported bundle bytes; `message_list` denied),
  `verify.unauthorized-caller-refused-export` (`builder-3` `Developer` and non-auditor agent refused).
- **5 rows flipping from `not-built` → `pass` in both orgs (each explicitly asserted against pinned test key + `verify_bundle_dir`):**
  1. `verify.integrity-an-editor-cannot-recompute`: editing a bundle file AND recomputing `manifest.json` file hashes + `manifest.digest` without the signing key is rejected by `manifest.sig` (`authorship: refused`).
  2. `verify.rejects-tampered-ledger-row`: modifying `agent.git.merged` payload in `ledger/events.jsonl` is rejected (`integrity: refused`, hash mismatch).
  3. `verify.rejects-incomplete-bundle`: dropping `agent.github.policy_authorization.consumed` from `ledger/events.jsonl` is rejected (`completeness`/`integrity: refused`, org chain & row-count mismatch against signed checkpoint).
  4. `verify.authenticity-against-trusted-key`: signed bundle verifies (`authorship: verified`) against the pinned public key and is rejected against an unrelated key (`key_mismatch` / `unknown_key`).
  5. `verify.unavailable-and-unhashed-evidence-reported`: verifier verdict explicitly reports `redacted_events`, `withheld.json` counts, and `unhashed_legacy_prefix`.
- **Demarcated for `#3103` Phase 2 (unchanged in `#3155`):**
  - `verify.trace-artifact-to-handoff` stays `fail` (private handoff/seal events remain withheld until `#3103` write-time binding + detached `ua.handoff.v1` receipt).
  - `verify.auditor-authorization` stays `not-built` (notes that org-wide `OrgRole::Auditor` now gates org bundle export, while per-release narrow auditor grants belong to `#3103`).
  - `verify.trace-artifact-to-policy` and `verify.trace-artifact-to-run-attempt` stay `not-built`.

## 6. Complete implementation file scope

- `crates/ua-tools/src/families/github/authz.rs` (4 per-org event migrations + comment update)
- `crates/ua-tools/src/families/continuity/workflow.rs` (5 per-org event migrations)
- `crates/ua-core/tests/org_guard.rs` (move `github/authz.rs` and `continuity/workflow.rs` from `LEGACY_DEFAULT_EVENT_FILES` to `EVENT_ORG_ALLOWED`)
- `crates/ua-store/src/evidence_bundle/export_schema.rs` (4 typed `Export` channel rules)
- `crates/ua-store/src/evidence_bundle/export.rs` & `verify.rs` (read-only org-window bundle export helper + `sdk.*` metadata-only `EvidenceRow` + verifier cross-check)
- `crates/ua-tools/src/families/evidence.rs` (`evidence_bundle_export` `.read_only()` tool gated by `require_org_operator(..., OrgRole::Auditor, ...)`)
- `crates/ua-core/src/profiles.json` (`evidence_bundle_export` profile placement)
- `crates/ua-org/src/authz.rs` (only if any helper signature adjustment is needed; `require_org_operator` + `OrgRole::Auditor` already exist)
- `crates/ua-server/Cargo.toml`, `crates/ua-server/tests/factory_scenario.rs`, `crates/ua-server/tests/fixtures/factory_scenario.txt`
- New/updated tests: `crates/ua-store/tests/evidence_bundle.rs`, `crates/ua-tools/tests/evidence.rs`, `crates/ua-tools/tests/github_authz_tenant.rs` (or existing tenant suites), `docs/organization.md`, `docs/evidence-export.md`.

## 7. Red-tier approval checklist (required before code)

Before writing implementation code for `#3155`, owner sign-off is required on:

1. **Authority & profile placement:** Allowing `.read_only()` `evidence_bundle_export` on `Reviewer` and `Operator` in `profiles.json` (denied on `Developer`/`Lead`), gated inside the handler by `require_org_operator(..., OrgRole::Auditor, &caller.org_id)` (verified humans holding `OrgOwner`/`OrgAdmin`/`Auditor` only; all agents refused).
2. **Export egress allow-list additions (`export_schema.rs`):** Exporting strictly typed fields of `agent.git.merged` (`cleanup_skipped`/`branch_retained` as `FreeText`), `agent.github.policy_authorization.{recorded,consumed}`, and `agent.task.workflow` (`kind` in `["check", "verify"]`) in clear in v2 bundles, plus server-derived metadata-only `sdk.*` provenance rows in `evidence/rows.jsonl` (keeping `sdk.*` payloads stubbed in `ledger/events.jsonl`).
3. **Per-org event migration:** Moving `agent.github.policy_authorization.*` and `agent.task.workflow` out of `DEFAULT_ORG` into each organization's own ledger partition.
4. **Offline signing custody preserved:** `evidence_bundle_export` returns an unsigned `ua.evidence.bundle.v2` bundle with zero hub signing key; signing (`ledger/checkpoint.json` + `manifest.sig`) happens offline.
