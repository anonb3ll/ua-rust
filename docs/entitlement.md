# Offline-Verifiable Entitlement (`ua Evidence`)

Status: **Design (Slice S0)** — task `#3000`.
No code or schema changes ship in this PR. Implementation begins in Slice S1 once the maintainer decisions in §2 are recorded.

---

## 1. Goals and Non-Goals

### Goals
1. **Air-gapped / zero phone-home verification.** Regulated and self-hosted operators must be able to verify an entitlement completely offline using an Ed25519-signed licence file (`ua.entitlement.v1`) and a published vendor public key set. Zero outbound HTTP calls, zero licence servers, zero telemetry.
2. **Reuse the existing `edition` seam.** Wire cleanly into `Config.edition` (`crates/ua-core/src/config.rs`, `UA_EDITION`) and keep `edition = "full"` as the default so existing installs are unchanged until an operator opts into entitlement enforcement or a packaged distribution sets a different default.
3. **Graceful degradation to read-only evidence on expiry — never data loss, never a locked ledger.**
   - Internal hash-chained ledger writes (`ua_store::ledger::append` on approvals, tasks, tool calls, policy revisions, auth events) **never** stop, drop hashes, or refuse writes on expiry (Principle #4: *What happened is provable*).
   - Existing `evidence_key`, `evidence_checkpoint`, and `evidence_bundle_snapshot` rows remain immutable, readable, and verifiable forever.
   - `ua evidence verify --bundle <dir>` runs strictly offline without loading `$UA_HOME` or `Config`, so third-party auditors never need a licence.
   - `event_log_query`, `event_log_verify`, `state_sync_verify`, `evidence_report`, `ua evidence verify --checkpoint`, `ua evidence key-list`, and incident-response `ua evidence key-revoke` remain available even after expiry.
4. **Fail-closed signature & structure validation.** Corrupt, tampered, truncated, wrong-format, weak-key, or unknown-field licence files never grant elevated capabilities; they report `MISCONFIGURED` / `DEGRADED` in `system_doctor` and `ua doctor`.
5. **Single verification mechanism.** One pure verifier (`ua_core::entitlement`) shared by `ua doctor`, `system_doctor`, `capability_catalog`, `Registry::call`, and `ua evidence`, evaluated against `ua_core::time::Clock` so expiry transitions take effect deterministically on long-lived `ua serve` processes without restart and can be unit-tested without wall-clock sleeps.

### Non-Goals
- **Not DRM or anti-tampering obfuscation.** `ua-rust` is open-source Apache-2.0 (§2.1); the entitlement file is a procurement, support, and compliance-boundary contract for official signed builds, not a technical lock against a user who compiles a custom fork.
- **No phone-home revocation lists.** Revocation without network access is handled through bounded licence validity windows plus an optional compile-time revoked `key_id` list in official releases.
- **No per-seat hard lockouts that break active agent runs.** Seat counts (when present) are reported and audited in `system_doctor` / `ua doctor` (warn/degrade), never mid-run hard kills that drop work or corrupt state.
- **No changes to SQLite schema in S0 or S1.** Entitlement state is evaluated from the signed file on disk + `Config` + `Clock`, keeping the database free of licence-state lock-in.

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
- **Option C:** Keep core `ua-rust` + current `ua evidence` commands permanently unencumbered under Apache-2.0, and apply the entitlement file only to newly added commercial packs/services (compliance packs `#2998`, hosted anchor witness `#3001`, SIEM/retention add-ons).

### 2.2 Default Behavior When No Licence File Is Configured

Today `Config::default().edition` is `"full"` (`crates/ua-core/src/config.rs:836`) and nothing enforces `edition`.

**Decision needed:**
- **Option A (Recommended):** Keep `edition = "full"` as the default in source/dev builds so current installs are completely unchanged (`#3000` task note: *"Default stays `full` so current installs are unchanged"*). Entitlement verification activates when **either** `entitlement_file` (`UA_ENTITLEMENT_FILE`) is configured **or** `edition = "evidence"` is explicitly set (or when an official `ua Evidence` distribution sets `edition = "evidence"` in its packaged config). Setting `edition = "core"` explicitly hides/disables paid Evidence writes with no licence file required.
- **Option B:** Change the default to `edition = "core"` on release builds so `ua Evidence` writes require a valid signed licence file out of the box (breaking for existing single-operator installs unless they set `UA_EDITION=full` or install a dev licence).

### 2.3 Signing-Key Custody & Rotation (Maintainer's Step)

- Vendor Ed25519 private signing key(s) stay strictly with the maintainer (offline / hardware-backed, never in git, CI, or hub config).
- Official binaries embed a small `VENDOR_TRUST_KEYS: &[(&str, &str)]` table of `(key_id, pubkey_hex)` pairs (supporting seamless rotation across key generations) plus an optional `REVOKED_VENDOR_KEYS: &[&str]` list.
- Test suites inject synthetic keys strictly via a Rust constructor parameter (`EntitlementVerifier::with_keys(...)`) — **never** an environment variable in release builds that could let anyone swap in a self-signed vendor key.

### 2.4 Exact Gated Surface & Grace Window

Confirm the table in §5 (especially whether `ua evidence export` for an *already-created* checkpoint stays readable on expiry while *new* `ua evidence checkpoint` minting and `evidence_append` client ingestion are gated, and confirm a **14-day** or **30-day** grace window after `expires_at` before transitioning from `DEGRADED` warning to read-only evidence).

---

## 3. Signed Entitlement File Format (`ua.entitlement.v1`)

### 3.1 File Layout & Permissions
- Stored as a single UTF-8 JSON file at `Config.entitlement_file` (or `UA_ENTITLEMENT_FILE`, default `$UA_HOME/entitlement.json` when present if auto-discovery is enabled — **Option: explicit config path only** so stale files never silently alter posture).
- Checked with `reject_if_symlink` on load (matching `crates/ua-cli/src/ops/evidence.rs`). Permissions `0644` or `0600` are both acceptable (it contains no secret material — only public claims and a signature), though world-writable (`0o002`) files fail `ua doctor` as `Warn`/`Fail` to guard against local tampering.
- Hard size cap: **64 KiB** (refuses oversized input before JSON parsing).

### 3.2 Schema (`#[serde(deny_unknown_fields)]`)

```json
{
  "format": "ua.entitlement.v1",
  "entitlement_id": "ent_01JXYZ...",
  "key_id": "ua-vendor-2026-01",
  "org": {
    "id": "acme",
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
- `org.id`: optional org slug (`None` = hub-wide single-tenant licence; `Some(slug)` = bound to that org slug when multi-org is active).
- `edition`: enum `"core" | "evidence" | "enterprise"`.
- `features`: sorted, deduplicated list of capability tokens from a closed allow-list (unknown feature tokens are rejected or ignored fail-closed; see §3.3).
- `seats`: optional integer caps (`u32`, never floats). `None` = unmetered.
- `issued_at`, `not_before`, `expires_at`: strict RFC 3339 UTC timestamps (`jiff::Timestamp`, matching `evidence_bundle::is_strict_rfc3339`). Require `not_before <= expires_at` and `issued_at <= expires_at`.
- `grace_days`: integer `0..=90` (default `30`).
- `signature`: 128 lowercase hex characters (64-byte Ed25519 signature).

### 3.3 Canonicalization & Signature Verification

Mirrors `crates/ua-store/src/evidence.rs` (`verify_ed25519`) and `crates/ua-store/src/evidence_bundle/canonical.rs`:
1. Parse file with `#[serde(deny_unknown_fields)]` and reject any JSON floating-point number anywhere in the document (`n.is_i64() || n.is_u64()`).
2. Remove the `"signature"` field from the top-level JSON object and serialize the remaining object with strict UTF-8-byte-sorted-key compact canonical JSON (`to_canonical_bytes`).
3. Compute `digest = SHA-256(b"ua.entitlement.v1\0" || canonical_bytes)` (explicit domain-separation prefix before the raw 32-byte digest).
4. Look up `key_id` in `VENDOR_TRUST_KEYS`, verify it is not in `REVOKED_VENDOR_KEYS`, parse the 32-byte public key, reject weak keys (`verifying.is_weak()`, matching `evidence.rs:728`), and verify the 64-byte signature over the 32-byte raw `digest` using `ed25519_dalek::VerifyingKey::verify_strict`.

---

## 4. Verification State Machine & Clock Semantics

Evaluation takes `(Config, Option<EntitlementFile>, &Clock)` and produces an `EntitlementStatus` on every check (or refreshes against `clock.now()` on read — never permanently caching `Valid` past `expires_at` on a long-lived `ua serve`):

| State | Condition | Effective Capabilities | `system_doctor` / `ua doctor` |
|---|---|---|---|
| **`UnrestrictedFull`** | `edition = "full"` and no `entitlement_file` configured | All features enabled (current default, preserves existing installs) | `LIVE` (`edition full (unlicensed dev/default)`) |
| **`Core`** | `edition = "core"` and no `entitlement_file` configured | Core hub + ledger + read-only evidence (`event_log_*`, `evidence_report`, offline verify) | `LIVE` (`edition core`) |
| **`Valid`** | Valid signature, `not_before <= now < expires_at`, org match (if bound) | Edition + declared `features` active | `LIVE` (`edition <ed>, expires <date>, key <key_id>`) |
| **`GracePeriod`** | Valid signature, `expires_at <= now < expires_at + grace_days` | Declared `features` still active with loud warning | `DEGRADED` (`entitlement expired <date>; grace ends <date>`) |
| **`ExpiredReadOnly`** | Valid signature, `now >= expires_at + grace_days` | **Read-only evidence degradation (§5):** reads/verifies/core ledger stay 100% live; paid Evidence writes refused with `UaError::denied("entitlement_expired", ...)` | `DEGRADED` (`entitlement expired <date>; read-only evidence mode`) |
| **`NotYetValid`** | Valid signature, `now < not_before` | Fail-closed to read-only evidence (never elevates early) | `MISCONFIGURED` |
| **`Invalid`** | Missing configured file, symlink, parse error, unknown field, bad/revoked `key_id`, invalid signature, or org mismatch | Fail-closed to read-only evidence (never data loss, never locks ledger) | `MISCONFIGURED` (with structured error code, never leaking raw file contents) |

**Seat count reporting:** When `seats` is specified and live active agents/operators exceed the count, `system_doctor` / `ua doctor` emit a `DEGRADED` warning with current vs licensed counts. Active runs and ledger writes are **never** interrupted.

---

## 5. Concrete Degradation Matrix ("Read-Only Evidence, Never Data Loss")

| Surface | Type | `Valid` / `GracePeriod` / `UnrestrictedFull` | `ExpiredReadOnly` / `Invalid` / `Core` |
|---|---|---|---|
| Internal `ledger::append` (tasks, approvals, tool calls, config revisions, auth) | Core audit write | Allowed | **ALWAYS ALLOWED** (Principle #4; hash chain never breaks) |
| `event_log_query`, `event_log_verify`, `state_sync_verify` | Core ledger read/verify | Allowed | **ALWAYS ALLOWED** |
| `evidence_report` / `GET /api/evidence` | Evidence read | Allowed | **ALWAYS ALLOWED** (read-only evidence) |
| `ua evidence verify --bundle <dir>` | Offline auditor verify | Allowed | **ALWAYS ALLOWED** (opens neither DB nor Config) |
| `ua evidence verify --checkpoint <id>` | Checkpoint read/verify | Allowed | **ALWAYS ALLOWED** |
| `ua evidence key-list` | Key inspection | Allowed | **ALWAYS ALLOWED** |
| `ua evidence key-revoke`, `ua evidence key-retire` | Incident response | Allowed | **ALWAYS ALLOWED** (security ratchet: compromised keys must always be revocable) |
| `ua evidence key-generate`, `ua evidence sign` | Offline key/sign utilities | Allowed | **ALWAYS ALLOWED** (offline CLI tools) |
| `evidence_append` / `POST /api/evidence` | Client `sdk.*` evidence ingestion | Allowed (if `evidence.client_append`) | **Refused** (`entitlement_expired` / `entitlement_required`) |
| `ua evidence checkpoint` | Mint new signed-ready checkpoint & snapshot | Allowed (if `evidence.checkpoint`) | **Refused** (`entitlement_expired` / `entitlement_required`) |
| `ua evidence export` | Export new bundle directory | Allowed (if `evidence.export`) | **Refused** on new exports when expired *(open decision §2.4: optionally allow exporting pre-existing checkpoints created before `expires_at`)* |
| Compliance pack reports (`#2998`), hosted anchor witness (`#3001`) | Paid Evidence add-ons | Allowed (by feature token) | **Refused** (`entitlement_expired` / `entitlement_required`) |

---

## 6. Codebase Integration Seams

1. **`crates/ua-core`** (pure verifier + config):
   - Add `crates/ua-core/src/entitlement.rs` (data model, strict no-float canonicalization, Ed25519 `verify_strict` + `is_weak()` rejection, `EntitlementStatus` state machine parameterized by `Clock`). Requires promoting `ed25519-dalek`, `sha2`, `hex` into `ua-core`'s dependencies (all three are already workspace dependencies in root `Cargo.toml:35-42`) — keeping the crate graph strictly one-way (`ua-core` ← `ua-store` ← `ua-tools` ← `ua-server` / `ua-cli`).
   - Extend `Config` (`crates/ua-core/src/config.rs`):
     - Normalize and validate `cfg.edition` (`"full" | "core" | "evidence" | "enterprise"`) in `Config::normalized()`.
     - Add `pub entitlement_file: Option<PathBuf>` (`UA_ENTITLEMENT_FILE`, documented in `config.example.toml` so `config_example` guard passes).
2. **`crates/ua-tools`** (runtime checks + observability):
   - Hold a lightweight `EntitlementState` handle on `Hub` (`crates/ua-tools/src/hub.rs`), re-checking expiry against `Clock` on every evaluation.
   - Gate `evidence_append` in `crates/ua-tools/src/families/evidence.rs` (and future compliance/entitled tools via a `ToolDef` feature requirement checked in `Registry::admit`, `crates/ua-tools/src/registry.rs`, so enforcement lives in one chokepoint).
   - **`system_doctor`** (`crates/ua-tools/src/families/observability.rs:2282`):
     - Keep the build-wide `edition` finding neutral for non-default orgs (per `docs/organization.md:1943-1944`), and expose detailed entitlement fields (`state`, `key_id`, `expires_at`, `grace_ends_at`, `features`, `seats`) only to default-org / operator callers — **never** leaking host file paths or customer display names to non-default orgs.
   - **`capability_catalog`** (`crates/ua-tools/src/families/capability.rs`): surface `edition` and non-sensitive entitlement status (`state`, active `features`).
3. **`crates/ua-cli`**:
   - **`ua doctor`** (`crates/ua-cli/src/ops/doctor.rs`): add an `entitlement` check verifying file permissions (non-world-writable, non-symlink), signature validity, expiry/grace window, and seat headroom without opening/migrating the DB.
   - **`ua evidence checkpoint` / `export`** (`crates/ua-cli/src/ops/evidence.rs`): evaluate `EntitlementState` before minting/exporting; never gate `verify`, `key-list`, `key-revoke`, `key-retire`, `key-generate`, or `sign`.
   - **Never modify `ua evidence verify --bundle`** to read `Config` or any entitlement file.

---

## 7. Delivery Slices

| Slice | Scope | Gate |
|---|---|---|
| **S0 (this PR)** | `docs/entitlement.md` design + maintainer decisions (§2) | Docs only |
| **S1** | `ua_core::entitlement` parser, canonicalizer, `verify_strict` + `is_weak` verifier, `Clock`-driven state machine, and full unit/tamper/expiry/grace test suite | Normal (or red if `ua-core` deps change) |
| **S2** | `Config.entitlement_file` + `edition` normalization, `config.example.toml`, `system_doctor`, `ua doctor`, `capability_catalog` reporting (with multi-org redaction tests) | Normal |
| **S3** | Enforcement gates on `evidence_append`, `ua evidence checkpoint` / `export` + fail-at-parent-head expiry-degradation integration tests proving zero ledger loss and read-only evidence continuity | Red tier (touches authority/enforcement boundary) |
| **S4** | Maintainer key-ceremony runbook + offline signing helper (`ua evidence` / standalone vendor signer) + embedded `VENDOR_TRUST_KEYS` once maintainer provisions signing key(s) | Red tier (signing-key custody is maintainer's step) |
