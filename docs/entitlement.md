# Offline-Verifiable Entitlement (`ua Evidence`)

Status: **Design (Slice S0)** — task `#3000`.
No code or schema changes ship in this PR. Implementation begins in Slice S1 once the maintainer decisions in §2 are recorded.

---

## 1. Goals and Non-Goals

### Goals
1. **Air-gapped / zero phone-home verification.** Regulated and self-hosted operators must be able to verify an entitlement completely offline using an Ed25519-signed licence file (`ua.entitlement.v1`) and a published vendor public key set. Zero outbound HTTP calls, zero licence servers, zero telemetry.
2. **Reuse the existing `edition` seam — with explicit `core` semantics.** Wire cleanly into `Config.edition` (`crates/ua-core/src/config.rs:219-220`, `Config::default().edition` at `crates/ua-core/src/config.rs:888`, `UA_EDITION`) and keep `edition = "full"` as the default so existing installs are unchanged until an operator opts into entitlement enforcement or a packaged distribution sets a different default.
   - **Intentional redefinition of `edition = "core"`:** On `main`, `crates/ua-core/src/config.rs:219` and `config.example.toml:7` currently describe `core` as *"hides ledger features"*. This design intentionally changes `edition = "core"` to mean **"core hub, internal hash-chained ledger, ledger reads/verifies (`event_log_*`, `state_sync_verify`), and read-only evidence (`evidence_report`, offline `verify`) stay always allowed; only paid Evidence writes and add-ons are gated."** Updating the `config.rs` doc comment and `config.example.toml` is part of Slice S2 (§6.1, §7).
3. **Graceful degradation to read-only evidence on expiry — never drops or locks the internal ledger or previously recorded evidence.**
   - Internal hash-chained ledger writes (`ua_store::ledger::append` on approvals, tasks, tool calls, policy revisions, auth events) **never** stop, drop hashes, or refuse writes on expiry (Principle #4: *What happened is provable*).
   - Existing `evidence_key`, `evidence_checkpoint`, `evidence_bundle_snapshot`, and prior `sdk.*` rows remain immutable, readable, and verifiable forever.
   - **Exact scope of expiry refusal:** Once expiry + grace elapses, new client-submitted `sdk.*` writes via `evidence_append` are refused (clients must buffer or renew), and new checkpoint/export operations (`ua evidence checkpoint`, `ua evidence attach`, `ua evidence export`) are refused — meaning post-expiry ledger tails continue to be hash-chained in SQLite, but are not newly checkpoint-anchored until renewed.
   - `ua evidence verify --bundle <dir>` runs strictly offline without loading `$UA_HOME` or `Config`, so third-party auditors never need a licence.
   - `event_log_query`, `event_log_verify`, `state_sync_verify`, `evidence_report`, `ua evidence verify --checkpoint`, `ua evidence key-list`, and incident-response `ua evidence key-revoke` / `key-retire` remain available even after expiry.
4. **Fail-closed signature & structure validation, loud at the process boundary.** Corrupt, tampered, truncated, wrong-format, weak-key, revoked-key, or unknown-field licence files never grant elevated capabilities; they log loudly (`WARN`/`ERROR` with `MISCONFIGURED` and structured reason) at `ua serve` startup, fail `ua doctor` with a non-zero exit code, and report `MISCONFIGURED` in `system_doctor`.
5. **Single verifier and single canonicalizer across both enforcement points.** One pure verifier (`ua_core::entitlement`) built on one workspace canonical JSON encoder (`ua_core::canonical`, re-exported by `ua-store`) is shared across `ua serve` startup, `ua doctor`, `system_doctor`, `capability_catalog`, the tool/HTTP/MCP chokepoint (`Registry::admit`, `crates/ua-tools/src/registry.rs:812`), and the direct CLI ops chokepoint (`crates/ua-cli/src/ops/evidence.rs` for `checkpoint`, `attach`, and `export`). Evaluation takes `ua_core::time::Clock` and the caller/target `org_id` so expiry transitions take effect deterministically on long-lived `ua serve` processes without restart and can be unit-tested without wall-clock sleeps.

### Non-Goals
- **Not DRM or anti-tampering obfuscation.** `ua-rust` is open-source Apache-2.0 (§2.1); the entitlement file is a procurement, support, and compliance-boundary contract for official signed builds, not a technical lock against a user who compiles a custom fork.
- **No phone-home revocation lists.** Revocation without network access is handled through bounded licence validity windows plus an optional compile-time revoked `key_id` list in official releases.
- **No per-seat hard lockouts that break active agent runs.** Seat counts (when present) are reported and audited in `system_doctor` / `ua doctor` (warn/degrade), never mid-run hard kills that interrupt active agent runs or drop ledger writes.
- **No changes to SQLite schema in S0 or S1.** Entitlement state is evaluated from the signed file on disk + `Config` + `Clock` + `org_id`, keeping the database free of licence-state lock-in.

---

## 2. Open Decisions for Maintainer Sign-Off (Before Slice S1)

### 2.1 ELI5: Apache-2.0 Source Code vs. Entitlement Gating

Right now, all of `ua-rust` is licensed under **Apache-2.0** (`LICENSE`, `NOTICE`, `Cargo.toml`). Apache-2.0 legally allows anyone to download the source code, delete any `if !entitled` check, recompile the binary, and run it for free.

That means an offline signed licence file inside an Apache-2.0 repo is a **commercial honesty and procurement contract**, not copy-protection DRM:
- It tells official signed binaries (and `system_doctor` / auditors) which commercial edition, compliance-pack entitlements, support tier, and hosted-service add-ons the organization has licensed.
- Regulated buyers pay because their legal, security, and procurement teams will not deploy modified unofficial forks for compliance evidence — they want vendor-signed, SBOM-backed releases, compliance pack updates, and support SLAs.

**Decision needed:**
- **Option A (Recommended):** Keep `ua-rust` 100% **Apache-2.0**. Treat the offline entitlement file as the clean commercial honesty / procurement gate for `ua Evidence` official binaries, support, compliance-pack updates, and hosted services. Zero contributor or adoption friction.
- **Option B:** Move commercial-only `ua Evidence` code behind a separate source-available/commercial licence boundary (`ee/` crate or separate repo) before shipping enforcement. Requires a `LICENSE`/`NOTICE` architecture decision first.
- **Option C:** Keep core `ua-rust` + current `ua evidence` commands permanently unencumbered under Apache-2.0, and apply the entitlement file only to newly added commercial packs/services (`compliance_pack_report` `#2998`, hosted anchor witness `#3001`, SIEM/retention add-ons).

### 2.2 Default Behavior When No Licence File Is Configured

Today `Config::default().edition` is `"full"` (`crates/ua-core/src/config.rs:888`) and nothing enforces `edition`. As noted in §1 Goal 2, Slice S2 also updates `crates/ua-core/src/config.rs:219` and `config.example.toml:7` so `edition = "core"` means read-only ledger & evidence rather than hiding ledger features.

**Decision needed:**
- **Option A (Recommended):** Keep `edition = "full"` as the default in source/dev builds so current installs are completely unchanged (`#3000` task note: *"Default stays `full` so current installs are unchanged"*). Entitlement verification activates when **either** `entitlement_file` (`UA_ENTITLEMENT_FILE`) is configured **or** `edition = "evidence"` is explicitly set (or when an official `ua Evidence` distribution sets `edition = "evidence"` in its packaged config). Setting `edition = "core"` explicitly disables paid Evidence writes (while keeping core ledger and read-only evidence live) with no licence file required.
- **Option B:** Change the default to `edition = "core"` on release builds so `ua Evidence` writes require a valid signed licence file out of the box (breaking for existing single-operator installs unless they set `UA_EDITION=full` or install a dev licence).

### 2.3 Signing-Key Custody & Rotation (Maintainer's Step)

- Vendor Ed25519 private signing key(s) stay strictly with the maintainer (offline / hardware-backed, never in git, CI, or hub config).
- Official binaries embed a small `VENDOR_TRUST_KEYS: &[(&str, &str)]` table of `(key_id, pubkey_hex)` pairs (supporting seamless rotation across key generations) plus an optional `REVOKED_VENDOR_KEYS: &[&str]` list.
- Test suites inject synthetic keys strictly via a Rust constructor parameter (`EntitlementVerifier::with_keys(...)`) — **never** an environment variable in release builds that could let anyone swap in a self-signed vendor key.

### 2.4 Exact Gated Surface & Standard Grace Window

Confirm the degradation table in §5, specifically:
1. Whether `ua evidence export` and `ua evidence attach` for *pre-existing* checkpoints created before `expires_at` remain allowed on expiry while *new* `ua evidence checkpoint` minting and `evidence_append` client ingestion are refused (default in §5: all three CLI write/export ops are refused once expired + grace).
2. Confirm the **standard default `grace_days`** minted by the vendor signer (**30 days** recommended vs. **14 days**). At verification time, the signed per-licence `grace_days` field (`0..=90`, §3.2) is always authoritative so individual contracts can override the default.

---

## 3. Signed Entitlement File Format (`ua.entitlement.v1`)

### 3.1 File Layout, Config I/O Rule & Permissions
- Stored as a single UTF-8 JSON file at `Config.entitlement_file` (or `UA_ENTITLEMENT_FILE`). Explicit config path only — no silent auto-discovery of `$UA_HOME/entitlement.json` so stale files never quietly alter posture.
- **Config loading under `ua-core`'s I/O boundary:** `AGENTS.md` limits `ua-core` to *"no I/O beyond reading config"*. Reading `Config.entitlement_file` is explicitly part of config loading alongside `config.toml`, using a `symlink_metadata` check that refuses symbolic links and directories (matching `reject_if_symlink`, defined in `crates/ua-cli/src/ops/mod.rs:35` and used in `crates/ua-cli/src/ops/evidence.rs:397`).
- Permissions `0644` or `0600` are both acceptable (the file contains no secret material — only public claims and a signature), though world-writable (`0o002`) files fail `ua doctor` (`Warn`/`Fail`) to guard against local tampering.
- Hard size cap: **64 KiB** (refuses oversized input before JSON parsing).

### 3.2 Schema (`#[serde(deny_unknown_fields)]`)

```json
{
  "format": "ua.entitlement.v1",
  "entitlement_id": "ent_01JXYZ...",
  "key_id": "ua-vendor-2026-01",
  "org": {
    "id": "org_01JXYZ...",
    "display_name": "Acme Corp"
  },
  "edition": "evidence",
  "features": [
    "evidence.checkpoint",
    "evidence.export",
    "evidence.client_append",
    "evidence.compliance_packs"
  ],
  "seats": {
    "agents": 50,
    "operators": 10
  },
  "issued_at": "2026-12-12T00:00:00Z",
  "not_before": "2026-12-12T00:00:00Z",
  "expires_at": "2027-12-12T00:00:00Z",
  "grace_days": 30,
  "signature": "<128 lowercase hex chars (64-byte Ed25519 signature)>"
}
```

Field rules:
- `format`: MUST equal `"ua.entitlement.v1"` (domain separation — cannot replay `ua.evidence.checkpoint.v1` or bundle manifests).
- `entitlement_id`: opaque safe identifier (`1..=128` chars of `[A-Za-z0-9._:-]`).
- `key_id`: safe label matching an entry in `VENDOR_TRUST_KEYS` (and not in `REVOKED_VENDOR_KEYS`).
- `org`: optional object `{ "id": "<org_id>", "display_name": "<optional label>" }`.
  - `org.id` is the organization's **immutable primary key** (`orgs.id`, `crates/ua-store/src/org.rs:40`; e.g., `"default"` per `crates/ua-core/src/org.rs:7-10` or a generated org ULID/UUID — **never** the mutable `orgs.slug` column at `crates/ua-store/src/org.rs:41`). It matches `Caller.org_id` (`crates/ua-core/src/identity.rs:71`) directly.
  - Omitted `org` (or `org.id` absent) = hub-wide licence applying to `DEFAULT_ORG` only; `Some(org_id)` = bound strictly to that `org_id` (§4.2).
- `edition`: enum `"core" | "evidence" | "enterprise"`.
  - **No implicit features from `edition`:** `edition` identifies the commercial tier for reporting and validation, and does **not** implicitly grant unlisted capabilities.
- `features`: sorted, deduplicated list of capability tokens (`evidence.checkpoint`, `evidence.export`, `evidence.client_append`, `evidence.compliance_packs`, etc.):
  - **Required for paid editions:** when `edition` is `"evidence"` or `"enterprise"`, `features` MUST be present and non-empty (an absent or empty `features` list fails validation as `Invalid`, so a buyer can never be surprised by an `edition = "evidence"` licence that silently gates every feature). When `edition` is `"core"`, `features` MUST be absent or empty (`[]`).
  - **Unknown feature tokens — ignore-and-report (forward-compatible, fail-closed):** any unrecognized feature token is **ignored** (never elevates privileges) and reported in `system_doctor` and `ua doctor` (e.g., `ignored unknown feature tokens: [...]`). A licence issued by a newer vendor signer therefore never bricks an older binary, and ignoring can only under-grant.
- `seats`: optional integer caps (`u32`, never floats). `None` = unmetered.
- `issued_at`, `not_before`, `expires_at`: strict RFC 3339 UTC timestamps (`jiff::Timestamp`, validated by the shared `is_strict_rfc3339` helper moved into `ua-core` from `crates/ua-store/src/evidence_bundle/mod.rs:330`). Require `not_before <= expires_at` and `issued_at <= expires_at`.
- `grace_days`: signed integer `0..=90`. Always authoritative at verification time (vendor signer defaults to the value confirmed in §2.4, recommended `30`).
- `signature`: 128 lowercase hex characters (64-byte Ed25519 signature).

### 3.3 Single Workspace Canonicalizer & Signature Verification

**Architectural rule — strictly one canonicalizer across the workspace:**
`ua-core` cannot depend on `ua-store`, because the crate dependency graph runs strictly one way (`ua-core` ← `ua-store` ← `ua-tools` ← `ua-server` / `ua-cli`). Rather than duplicating a second canonical-JSON encoder inside `ua-core`, Slice S1 moves the pure data-transformation and verification helpers **down into `ua-core`** and has `ua-store` re-export / delegate to them:
- `to_canonical_bytes`, `to_canonical_string`, and `sha256_hex` move from `crates/ua-store/src/evidence_bundle/canonical.rs:21,43,50` into `ua_core::canonical`, and `ua_store::evidence_bundle::canonical` re-exports them.
- `is_strict_rfc3339` moves from `crates/ua-store/src/evidence_bundle/mod.rs:330` into `ua_core::time` (or `ua_core::canonical`), and `ua_store::evidence_bundle` re-exports it.
- Shared Ed25519 signature verification (`verify_ed25519` + `verifying.is_weak()` rejection, currently at `crates/ua-store/src/evidence.rs:728,1515`) moves into `ua-core`, and `ua_store::evidence` delegates to it.

One canonicalizer, one set of test vectors, zero chance of canonicalization drift between evidence bundles and entitlements.

Verification steps:
1. Parse file with `#[serde(deny_unknown_fields)]` and reject any JSON floating-point number anywhere in the document (`n.is_i64() || n.is_u64()`).
2. Validate structural invariants (`format`, `entitlement_id`, `key_id`, `edition`/`features` non-emptiness rules, `grace_days <= 90`, strict RFC 3339 timestamps with `not_before <= expires_at` and `issued_at <= expires_at`).
3. Remove the `"signature"` field from the top-level JSON object and serialize the remaining object with `ua_core::canonical::to_canonical_bytes` (UTF-8-byte-sorted keys, compact JSON, no floats).
4. Compute `digest = SHA-256(b"ua.entitlement.v1\0" || canonical_bytes)` (explicit domain-separation prefix before the raw 32-byte digest).
5. Look up `key_id` in `VENDOR_TRUST_KEYS`, verify it is not in `REVOKED_VENDOR_KEYS`, parse the 32-byte public key, reject weak keys (`verifying.is_weak()`), and verify the 64-byte signature over the raw 32-byte `digest` using `ed25519_dalek::VerifyingKey::verify_strict`.

---

## 4. Verification State Machine, Org Binding & Clock Semantics

Evaluation is split cleanly into two layers — **hub-level licence verification** and **per-caller organization evaluation** — evaluated against `clock.now()` on every check (never permanently caching `Valid` past `expires_at` on a long-lived `ua serve`).

### 4.1 Hub-Level Licence Verification

`evaluate_hub(cfg: &Config, file: Option<&EntitlementFile>, clock: &Clock) -> HubEntitlement`

| State | Condition | Effective Capabilities (for matching org) | `system_doctor` / `ua doctor` / Process Boundary |
|---|---|---|---|
| **`UnrestrictedFull`** | `edition = "full"` and no `entitlement_file` configured | All features enabled (current default, preserves existing installs) | `LIVE` / `PASS` (`edition full (unlicensed dev/default)`) |
| **`Core`** | `edition = "core"` and no `entitlement_file` configured | Core hub + internal ledger + read-only evidence (`event_log_*`, `evidence_report`, offline verify); paid Evidence writes refused with `UaError::denied("entitlement_required", ...)` | `LIVE` / `PASS` (`edition core`) |
| **`Valid`** | Valid signature & schema, `not_before <= now < expires_at` | Declared `features` active for the matching org (§4.2) | `LIVE` / `PASS` (`edition <ed>, expires <date>, key <key_id>`); `WARN` if unknown feature tokens were ignored |
| **`GracePeriod`** | Valid signature & schema, `expires_at <= now < expires_at + grace_days` | Declared `features` still active for the matching org with loud warning | `DEGRADED` / `WARN` (`entitlement expired <date>; grace ends <date>`); logged at `ua serve` startup |
| **`ExpiredReadOnly`** | Valid signature & schema, `now >= expires_at + grace_days` | **Read-only evidence degradation (§5):** reads/verifies/core ledger stay 100% live; paid Evidence writes refused with `UaError::denied("entitlement_expired", ...)` | `DEGRADED` / `WARN` (`entitlement expired <date>; read-only evidence mode`); logged at `ua serve` startup |
| **`NotYetValid`** | Valid signature & schema, `now < not_before` | Fail-closed to read-only evidence (never elevates early); paid Evidence writes refused with `UaError::denied("entitlement_invalid", ...)` | `MISCONFIGURED` / `FAIL` (non-zero `ua doctor` exit); **loud `WARN`/`ERROR` at `ua serve` startup** |
| **`Invalid`** | Missing configured file, symlink/directory, size > 64 KiB, parse error, unknown field, float, missing/empty `features` on a paid edition, bad/revoked `key_id`, weak key, or invalid signature | Fail-closed to read-only evidence (never drops or locks ledger); paid Evidence writes refused with `UaError::denied("entitlement_invalid", ...)` | `MISCONFIGURED` / `FAIL` (non-zero `ua doctor` exit, structured error code, never leaking raw file contents); **loud `WARN`/`ERROR` at `ua serve` startup** |

**Loud failure at the process boundary:** Whenever a configured entitlement evaluates to `Invalid` or `NotYetValid`, `ua serve` MUST emit a `WARN`/`ERROR` startup log naming the `MISCONFIGURED` state and structured reason code (while still starting in read-only evidence mode so the hub and ledger remain available), `ua doctor` MUST report `FAIL` and exit non-zero, `system_doctor` MUST report `MISCONFIGURED`, and every refused operation MUST return the structured denial code (`entitlement_invalid`, `entitlement_expired`, or `entitlement_required`).

### 4.2 Per-Caller Organization Evaluation & Multi-Org Semantics

`evaluate_for_org(hub: &HubEntitlement, caller_org_id: Option<&str>) -> EffectiveEntitlement`

Every tool call passes `caller.org_id` (`crates/ua-core/src/identity.rs:71`), and every CLI evidence command passes its target `--org` (defaulting to `ua_core::DEFAULT_ORG = "default"`, `crates/ua-core/src/org.rs:7-10`). Org matching is **per-caller**, never a hub-wide `Invalid` state:

- **Hub-wide licence (`org.id` absent):** gates Evidence for the **default organization (`"default"`) only**. Calls from any non-default organization evaluate as `Core` (read-only evidence) and receive `UaError::denied("entitlement_required", ...)` on paid Evidence writes.
- **Org-bound licence (`org.id = Some(bound_id)`):** applies **only** when `caller_org_id == bound_id`. Calls from any other organization — including a second organization on the same hub, or `"default"` if the licence is bound to a non-default org — evaluate as `Core` and receive `UaError::denied("entitlement_required", ...)` on paid Evidence writes. **A call from another organization never puts the hub or the bound organization into `Invalid`.**
- **Example (two-org hub):** On a hub hosting Org A and Org B with a valid licence bound to Org A's immutable `org.id`, Org A's calls see `Valid` and keep `evidence_append` / checkpointing; Org B's calls see `Core` and receive `entitlement_required` on paid Evidence writes while Org B's core ledger and read-only evidence stay live.
- **Unlicensed modes (`UnrestrictedFull`, `Core`):** apply hub-wide (`UnrestrictedFull` leaves existing installs unchanged; `Core` places every organization in read-only evidence mode).
- **Second organization licensing (future slice):** Slices S1–S3 support one configured licence file (`Config.entitlement_file`). Licensing a second organization concurrently on the same hub (e.g., an entitlement directory keyed by `org.id`) is deferred to a follow-up slice; until then, non-matching organizations remain in `Core` read-only evidence mode.

### 4.3 Seat Count Reporting (Report-Only)

When `seats` is specified on a `Valid` or `GracePeriod` licence, `system_doctor` and `ua doctor` compare live counts for the licensed `org_id` against the licensed limits and emit `DEGRADED` / `WARN` with current vs. licensed counts if exceeded. Active runs and ledger writes are **never** interrupted.

Exact counting sources:
- **`seats.agents`:** distinct rows in `agents` for the licensed `org_id` that are currently active — liveness derived from `last_seen` matching `agent_list` (`crates/ua-tools/src/families/agents.rs:8-10`, i.e., `online` / `idle` / `stale`) or holding an open `agent_sessions` row, evaluated against `Clock`.
- **`seats.operators`:** active operator identities for the licensed `org_id` — configured `cfg.human_identities` (when `org_id == DEFAULT_ORG`) plus active `org_memberships` rows for that `org_id`.
- `ua doctor` reads SQLite strictly read-only when the database file exists and skips seat counts (without creating or migrating the DB) when the database has not been initialized yet; `system_doctor` always reports live counts from SQLite.

---

## 5. Concrete Degradation Matrix ("Read-Only Evidence, Never Ledger Loss")

| Surface | Enforcement Point | Type | `Valid` / `GracePeriod` / `UnrestrictedFull` | `ExpiredReadOnly` / `Invalid` / `NotYetValid` / `Core` / Other Org |
|---|---|---|---|---|
| Internal `ledger::append` (tasks, approvals, tool calls, config revisions, auth) | None (never gated) | Core audit write | Allowed | **ALWAYS ALLOWED** (Principle #4; hash chain never breaks) |
| `event_log_query`, `event_log_verify`, `state_sync_verify` | None (never gated) | Core ledger read/verify | Allowed | **ALWAYS ALLOWED** |
| `evidence_report` / `GET /api/evidence` | None (never gated) | Evidence read | Allowed | **ALWAYS ALLOWED** (read-only evidence) |
| `ua evidence verify --bundle <dir>` | None (never gated) | Offline auditor verify | Allowed | **ALWAYS ALLOWED** (opens neither DB nor `Config`) |
| `ua evidence verify --checkpoint <id>` | None (never gated) | Checkpoint read/verify | Allowed | **ALWAYS ALLOWED** |
| `ua evidence key-list` | None (never gated) | Key inspection | Allowed | **ALWAYS ALLOWED** |
| `ua evidence key-revoke`, `ua evidence key-retire` | None (never gated) | Incident response | Allowed | **ALWAYS ALLOWED** (security ratchet: compromised keys must always be revocable) |
| `ua evidence key-generate`, `ua evidence sign` | None (never gated) | Offline key/sign utilities | Allowed | **ALWAYS ALLOWED** (offline CLI tools) |
| `evidence_append` / `POST /api/evidence` | `Registry::admit` | Client `sdk.*` evidence ingestion | Allowed (if `evidence.client_append`) | **Refused** (`entitlement_expired` / `entitlement_required` / `entitlement_invalid`) |
| `ua evidence checkpoint` | CLI `ops::evidence` | Mint new signed-ready checkpoint & snapshot | Allowed (if `evidence.checkpoint`) | **Refused** (`entitlement_expired` / `entitlement_required` / `entitlement_invalid`) |
| `ua evidence attach` (`crates/ua-cli/src/ops/evidence.rs:137`) | CLI `ops::evidence` | Attach operator signature to checkpoint row | Allowed (if `evidence.checkpoint`) | **Refused** (`entitlement_expired` / `entitlement_required` / `entitlement_invalid`) *(open decision §2.4: optionally allow attaching signatures to pre-existing checkpoints created before `expires_at`)* |
| `ua evidence export` | CLI `ops::evidence` | Export new bundle directory | Allowed (if `evidence.export`) | **Refused** on new exports when expired *(open decision §2.4: optionally allow exporting pre-existing checkpoints created before `expires_at`)* |
| `compliance_pack_report` (`#2998`, feature `evidence.compliance_packs`) | `Registry::admit` | Paid Evidence compliance pack | Allowed (if `evidence.compliance_packs`) | **Refused** (`entitlement_expired` / `entitlement_required` / `entitlement_invalid`) |
| Hosted anchor witness (`#3001`) | Feature-gated service/tool | Paid Evidence add-on | Allowed (by feature token) | **Refused** (`entitlement_expired` / `entitlement_required` / `entitlement_invalid`) |

---

## 6. Codebase Integration Seams

1. **`crates/ua-core`** (single canonicalizer + shared Ed25519 verifier + pure entitlement engine + config):
   - **Move shared helpers down into `ua-core`:** relocate `to_canonical_bytes` / `to_canonical_string` / `sha256_hex` (`crates/ua-store/src/evidence_bundle/canonical.rs:21,43,50`), `is_strict_rfc3339` (`crates/ua-store/src/evidence_bundle/mod.rs:330`), and shared Ed25519 verification (`verify_ed25519` + `is_weak()`, `crates/ua-store/src/evidence.rs:728,1515`) into `ua-core`, and re-export / delegate from `ua-store` so the workspace has strictly one canonicalizer and one test-vector set.
   - Add `crates/ua-core/src/entitlement.rs` (data model, verifier, `HubEntitlement` + per-org `evaluate_for_org` state machine parameterized by `Clock`). Requires promoting `ed25519-dalek`, `sha2`, and `hex` into `crates/ua-core/Cargo.toml` (all three are already workspace dependencies in root `Cargo.toml:35-42`) — keeping the crate graph strictly one-way (`ua-core` ← `ua-store` ← `ua-tools` ← `ua-server` / `ua-cli`).
   - Reading `Config.entitlement_file` belongs to `ua-core`'s config-loading path (`AGENTS.md`: *"No I/O beyond reading config"*), using a `symlink_metadata` check matching `reject_if_symlink` (`crates/ua-cli/src/ops/mod.rs:35`).
   - Extend `Config` (`crates/ua-core/src/config.rs`):
     - Normalize and validate `cfg.edition` (`"full" | "core" | "evidence" | "enterprise"`) in `Config::normalized()`.
     - Update the `Config.edition` doc comment (`crates/ua-core/src/config.rs:219`) and `config.example.toml:7` to document the redefined `edition = "core"` semantics (read-only ledger & evidence always allowed; paid Evidence writes gated).
     - Add `pub entitlement_file: Option<PathBuf>` (`UA_ENTITLEMENT_FILE`, documented in `config.example.toml` so the `config_example` guard passes).
2. **`crates/ua-tools`** (Enforcement Point 1 + observability):
   - Hold a lightweight `EntitlementState` handle on `Hub` (`crates/ua-tools/src/hub.rs`), re-checking expiry against `Clock` and `caller.org_id` on every evaluation.
   - **Enforcement Point 1 — `Registry::admit` (`crates/ua-tools/src/registry.rs:812`):** add an optional required entitlement feature on `ToolDef` checked inside `Registry::admit` using `caller.org_id`. This covers `evidence_append` (`crates/ua-tools/src/families/evidence.rs`, `POST /api/evidence`), `compliance_pack_report` (`#2998`, `evidence.compliance_packs`), and future entitled tools in one tool-registry chokepoint.
   - **`system_doctor`** (`crates/ua-tools/src/families/observability.rs:2208`):
     - Keep the build-wide `edition` finding neutral for non-default orgs (per `docs/organization.md:1952`).
     - Expose detailed entitlement fields (`state`, `key_id`, `org_id`, `expires_at`, `grace_ends_at`, `features`, `ignored_unknown_features`, `seats`) only to default-org / operator callers — **never** leaking host file paths, raw licence contents, or customer display names to non-default orgs.
   - **`capability_catalog`** (`crates/ua-tools/src/families/capability.rs:311`): surface `edition` and non-sensitive caller-org entitlement status (`state`, active `features`).
3. **`crates/ua-cli` & `crates/ua-server`** (process boundary + Enforcement Point 2):
   - **`ua serve` startup:** log a loud `WARN`/`ERROR` startup message naming `MISCONFIGURED` and the structured reason code whenever a configured entitlement is `Invalid` or `NotYetValid` (and `WARN` for `GracePeriod` / `ExpiredReadOnly`), while still starting in read-only evidence mode.
   - **`ua doctor`** (`crates/ua-cli/src/ops/doctor.rs`): add an `entitlement` check verifying file permissions (non-world-writable, non-symlink), signature validity, ignored unknown feature tokens, expiry/grace window, and read-only seat headroom (when the DB exists, never opening/migrating a missing DB). Report `FAIL` (non-zero exit) for `Invalid` / `NotYetValid`, and `WARN` for `GracePeriod` / `ExpiredReadOnly` / ignored unknown feature tokens / seat overrun.
   - **Enforcement Point 2 — Direct CLI `ops::evidence` (`crates/ua-cli/src/ops/evidence.rs`):** because `ua evidence checkpoint`, `ua evidence attach` (`crates/ua-cli/src/ops/evidence.rs:137`), and `ua evidence export` write/export directly through `ops::evidence` rather than `Registry::call`, they explicitly evaluate the shared `ua_core::entitlement` evaluator for the target org before executing. Never gate `verify`, `key-list`, `key-revoke`, `key-retire`, `key-generate`, or `sign`. Both enforcement points (`Registry::admit` and CLI `ops::evidence`) are tested in Slice S3.
   - **Never modify `ua evidence verify --bundle`** to read `Config` or any entitlement file.

---

## 7. Delivery Slices

| Slice | Scope | Gate |
|---|---|---|
| **S0 (this PR)** | `docs/entitlement.md` design + maintainer decisions (§2) | Docs only |
| **S1** | Move `to_canonical_bytes`, `is_strict_rfc3339`, and shared Ed25519 verification (`verify_ed25519` + `is_weak`) down into `ua-core` (re-exported by `ua-store`); add `ua_core::entitlement` parser, verifier, `Clock`-driven + per-org state machine, and full unit/tamper/expiry/grace/multi-org/unknown-feature test suite | **Red tier** (promotes `ed25519-dalek`, `sha2`, `hex` into `ua-core` and moves shared trust-base crypto/canonicalization helpers) |
| **S2** | `Config.entitlement_file` + `edition` normalization, updating `crates/ua-core/src/config.rs:219` doc comment and `config.example.toml:7` for the redefined `edition = "core"` semantics, `ua serve` startup diagnostics, `system_doctor`, `ua doctor` (non-zero exit on `Invalid`), and `capability_catalog` reporting (with multi-org redaction and seat-reporting tests) | Normal |
| **S3** | Enforcement gates on **both** chokepoints — `Registry::admit` (`evidence_append`, `compliance_pack_report`) and CLI `ops::evidence` (`ua evidence checkpoint`, `attach`, `export`) — plus fail-at-parent-head expiry-degradation and multi-org integration tests proving zero ledger loss and read-only evidence continuity | **Red tier** (touches authority/enforcement boundary) |
| **S4** | Maintainer key-ceremony runbook + offline signing helper (`ua evidence` / standalone vendor signer) + embedded `VENDOR_TRUST_KEYS` once maintainer provisions signing key(s) | **Red tier** (signing-key custody is maintainer's step) |
