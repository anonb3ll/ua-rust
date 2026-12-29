# Offline entitlements for commercial add-ons

**Design only (S0, #3000).** The licensing decision is settled (§2.1, #3382).
Implementation remains on hold until the first paying self-hosted customer.
The file format, configuration and checks below are proposals.

## 1. Goals and non-goals

- **Preserve the existing hub.** Operators can continue recording, signing,
  exporting and verifying evidence without a licence file. No entitlement
  state interrupts ledger writes, changes stored evidence or stops active runs.
- **Verify add-ons offline.** Use a signed `ua.entitlement.v1` file and
  embedded public keys. Verification needs no licence server, network access
  or telemetry. Key revocation uses bounded validity windows and a list of
  revoked key IDs in official releases.
- **Limit failures to the affected add-on.** Report a bad file at startup and
  in diagnostics. Refuse the commercial operation if its entitlement is
  invalid, absent or past grace. Seat limits are advisory (§4.3).
- **Keep one verifier.** Evaluate the signed features against the current
  clock and organization at each commercial operation. Reuse the same logic
  in diagnostics. S0 and S1 require no SQLite schema changes.

The file records a commercial agreement. Copy protection, per-seat lockouts
and changes to the hub's authorization rules are outside this design.

---

## 2. Licensing decision and proposed defaults

### 2.1 Option C adopted on 2026-12-27

The core hub and all existing functionality, including every current
`ua evidence` command, stay free under Apache-2.0 permanently. Only newly
added commercial packs and services may require a licence file. This
decision supersedes the earlier recommendation to gate existing evidence
operations in official builds (option A).

For example, an operator can still evaluate built-in and custom packs with
`compliance_pack_report`. A future subscription might cover delivery of a
new commercial pack. Losing that subscription cannot disable the report
tool or prevent an audit of evidence already collected.

### 2.2 Installations without a licence file

Keep `edition = "full"` as the default. Existing installations need no
configuration change. Both `full` and `core` retain the existing hub, ledger
and evidence operations. No edition setting alone grants a commercial
add-on. Without a configured file, only a request for such an add-on
receives `entitlement_required`.

An explicitly configured but unreadable file is a configuration error
(§4.1). The hub still starts and serves existing operations.

### 2.3 Signing-Key Custody & Rotation (Maintainer's Step)

- Vendor Ed25519 private signing key(s) stay strictly with the maintainer (offline / hardware-backed, never in git, CI, or hub config).
- Official binaries embed a small `VENDOR_TRUST_KEYS: &[(&str, &str)]` table of `(key_id, pubkey_hex)` pairs (supporting seamless rotation across key generations) plus an optional `REVOKED_VENDOR_KEYS: &[&str]` list.
- Test suites inject synthetic keys strictly via a Rust constructor parameter (`EntitlementVerifier::with_keys(...)`) — **never** an environment variable in release builds that could let anyone swap in a self-signed vendor key.

### 2.4 Expiry and grace

The boundary in §5 applies equally to old and new evidence. After a licence
expires, an operator can create a new checkpoint, sign it, attach the
signature and export the bundle, even after the grace period ends.

Only the default grace period for future commercial add-ons remains open
here (30 days proposed, 14 days as an alternative). The verifier always uses
the signed `grace_days` value from §3.2. Zero means access to the add-on
ends at expiry.

---

## 3. Signed Entitlement File Format (`ua.entitlement.v1`)

### 3.1 File Layout, Config I/O Rule & Permissions
- Stored as a single UTF-8 JSON file at `Config.entitlement_file` (or `UA_ENTITLEMENT_FILE`). Explicit config path only — no silent auto-discovery of `$UA_HOME/entitlement.json` so stale files never quietly alter posture.
- **Config loading under `ua-core`'s I/O boundary:** `AGENTS.md` limits `ua-core` to *"no I/O beyond reading config"*. Reading `Config.entitlement_file` is explicitly part of config loading alongside `config.toml`, using a `symlink_metadata` check that refuses symbolic links and directories (see `reject_if_symlink` in `crates/ua-cli/src/ops/mod.rs`).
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
    "packs.subscription"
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
  - Omitted `org` (or `org.id` absent) = licence for `DEFAULT_ORG` only; `Some(org_id)` = bound strictly to that `org_id` (§4.2).
- `edition`: enum `"core" | "evidence" | "enterprise"`.
  - **No implicit features from `edition`:** `edition` identifies the commercial tier for reporting and validation, and does **not** implicitly grant unlisted capabilities.
- `features` lists only new commercial add-ons, sorted and deduplicated.
  `packs.subscription` illustrates a future pack delivery service. Existing
  tools and commands have no entitlement tokens.
  - The signed `"evidence"` and `"enterprise"` tiers require a non-empty list.
    For `"core"`, the list must be absent or empty.
  - Ignore unknown tokens and report them in both diagnostics. They grant
    no access and cannot restrict existing operations.
- `seats`: optional integer caps (`u32`, never floats). `None` = unmetered.
- `issued_at`, `not_before`, `expires_at`: strict RFC 3339 UTC timestamps (`jiff::Timestamp`, validated with `is_strict_rfc3339`). Require `not_before <= expires_at` and `issued_at <= expires_at`.
- `grace_days`: signed integer `0..=90`. The example uses the proposed default (§2.4).
- `signature`: 128 lowercase hex characters (64-byte Ed25519 signature).

### 3.3 Single Workspace Canonicalizer & Signature Verification

The entitlement proposal requires a single canonical encoder. The bundle
encoder now lives in `ua_verify::canonical`, with wrappers in
`ua_store::evidence_bundle::canonical`. Before S1, revisit how to reuse it
within the [verifier dependency rules](../crates/ua-verify/tests/it/boundary.rs).
The standalone verifier must remain independent of entitlement configuration.
Keep the strict timestamp and signature checks shared with the existing
evidence code and test them with common vectors.

Verification steps:
1. Parse file with `#[serde(deny_unknown_fields)]` and reject any JSON floating-point number anywhere in the document (`n.is_i64() || n.is_u64()`).
2. Validate structural invariants (`format`, `entitlement_id`, `key_id`, `edition`/`features` non-emptiness rules, `grace_days <= 90`, strict RFC 3339 timestamps with `not_before <= expires_at` and `issued_at <= expires_at`).
3. Remove the `"signature"` field from the top-level JSON object and serialize the remaining object with the shared canonical encoder (UTF-8-byte-sorted keys, compact JSON, no floats).
4. Compute `digest = SHA-256(b"ua.entitlement.v1\0" || canonical_bytes)` (explicit domain-separation prefix before the raw 32-byte digest).
5. Look up `key_id` in `VENDOR_TRUST_KEYS`, verify it is not in `REVOKED_VENDOR_KEYS`, parse the 32-byte public key, reject weak keys (`verifying.is_weak()`), and verify the 64-byte signature over the raw 32-byte `digest` using `ed25519_dalek::VerifyingKey::verify_strict`.

---

## 4. Verification State Machine, Org Binding & Clock Semantics

Evaluation is split cleanly into two layers — **hub-level licence verification** and **per-caller organization evaluation** — evaluated against `clock.now()` on every check (never permanently caching `Valid` past `expires_at` on a long-lived `ua serve`).

### 4.1 Hub-Level Licence Verification

`evaluate_hub(cfg: &Config, file: Option<&EntitlementFile>, clock: &Clock) -> HubEntitlement`

The table describes **only commercial add-ons**. The existing operations in
§5 work in every state, subject to their normal access and validation rules.

| State | Condition | Add-on access for the matching organization | `system_doctor` / `ua doctor` |
|---|---|---|---|
| `Core` | No file configured, including the default `full` installation | None | `LIVE` / `PASS` |
| `Valid` | Valid file and `not_before <= now < expires_at` | Listed, recognized features | `LIVE` / `PASS`, warn on unknown tokens |
| `GracePeriod` | Valid file and `expires_at <= now < expires_at + grace_days` | Same as `Valid` | `DEGRADED` / `WARN`, show grace end |
| `Expired` | Valid file and `now >= expires_at + grace_days` | None | `DEGRADED` / `WARN`, show expiry |
| `NotYetValid` | Valid file and `now < not_before` | None | `MISCONFIGURED` / `FAIL` |
| `Invalid` | Configured file missing, unreadable or rejected by §3 | None | `MISCONFIGURED` / `FAIL` |

At startup, `ua serve` warns about grace or expiry and logs a structured
reason for a misconfigured file without exposing its contents. A failed
check makes `ua doctor` exit non-zero. Neither condition prevents startup.

### 4.2 Organization scope

`evaluate_for_org(hub: &HubEntitlement, caller_org_id: Option<&str>) -> EffectiveEntitlement`

For a commercial operation, match the caller's verified organization to
the immutable `org.id` in the file. An omitted binding covers only
`DEFAULT_ORG` (`"default"`). An unrelated caller cannot change the hub's
verification state.

- Return `entitlement_required` for an unconfigured installation, a different
  organization or an unlisted feature.
- Return `entitlement_expired` after grace for a matching subscription.
- Return `entitlement_invalid` for an invalid or not-yet-valid file. Reject
  invalid files before using any claims for organization matching.

For example, if organization A subscribes to pack delivery, organization B
on the same hub cannot use A's subscription. Both can append evidence,
issue checkpoints and export their own bundles. The proposal supports one
file per hub. Concurrent subscriptions for multiple organizations are
outside its scope.

### 4.3 Seat Count Reporting (Report-Only)

When `seats` is specified on a `Valid` or `GracePeriod` licence, `system_doctor` and `ua doctor` compare live counts for the licensed `org_id` against the licensed limits and emit `DEGRADED` / `WARN` with current vs. licensed counts if exceeded. Active runs and ledger writes are **never** interrupted.

Exact counting sources:
- **`seats.agents`:** distinct rows in `agents` for the licensed `org_id` that are currently active — liveness derived from `last_seen` matching `agent_list` (`crates/ua-tools/src/families/agents.rs:8-10`, i.e., `online` / `idle` / `stale`) or holding an open `agent_sessions` row, evaluated against `Clock`.
- **`seats.operators`:** active operator identities for the licensed `org_id` — configured `cfg.human_identities` (when `org_id == DEFAULT_ORG`) plus active `org_memberships` rows for that `org_id`.
- `ua doctor` reads SQLite strictly read-only when the database file exists and skips seat counts (without creating or migrating the DB) when the database has not been initialized yet; `system_doctor` always reports live counts from SQLite.

---

## 5. What happens when an entitlement expires

“Unchanged” means no licence check. Authentication, organization boundaries,
policy, approvals, rate limits and signature validation still apply.

| Operation | Matching feature during validity or grace | Missing, invalid, not yet valid, past grace or out of scope |
|---|---|---|
| Internal `ledger::append`, `event_log_query`, `event_log_verify`, `state_sync_verify` | Unchanged | Unchanged |
| `evidence_report` (GET) and `evidence_append` (POST) at `/api/evidence` | Unchanged | Unchanged |
| `compliance_pack_report` for built-in and custom packs | Unchanged | Unchanged |
| `ua evidence checkpoint`, `ua evidence sign`, `ua evidence attach`, `ua evidence export` | Unchanged | Unchanged |
| `ua evidence verify` (checkpoint or bundle) and standalone `ua-verify` | Unchanged | Unchanged |
| `ua evidence` key operations (`key-add`, `key-list`, `key-generate`, `key-export-pem`, `key-retire`, `key-revoke`) | Unchanged | Unchanged |
| `ua evidence anchor` and `ua evidence verify-anchor` | Unchanged | Unchanged |
| Future commercial pack delivery or hosted witness service | Available for the listed feature | Refuse only the add-on (§4.2) |

A commercial witness may require a subscription for its endpoint. The
existing anchor client remains available with an operator's own sink.
Offline bundle verification never loads a licence file.

---

## 6. Proposed integration

1. **`crates/ua-core`**
   - Model hub and per-organization entitlement state with an injected `Clock`.
     Keep file I/O in configuration loading (§3.1).
   - Validate `cfg.edition` (`"full"`, `"core"`, `"evidence"` or `"enterprise"`).
     Document §2.2 in `Config.edition` and `config.example.toml`, replacing
     the old description of `core` as hiding ledger features.
   - Add an optional `Config.entitlement_file` path (`UA_ENTITLEMENT_FILE`)
     and document it in `config.example.toml`.
2. **`crates/ua-tools`**
   - Only a new commercial tool may declare a required feature on `ToolDef`.
     For such a tool, `Registry::admit` checks the feature against the clock
     and `caller.org_id` in addition to the normal authorization checks.
     Existing tools, including `evidence_append` and `compliance_pack_report`,
     declare no required feature.
   - Keep the build-wide `edition` finding neutral for non-default organizations.
     Limit detailed diagnostics (key ID, organization, expiry, grace, features,
     ignored tokens and seats) to authorized default-organization operators.
     Never disclose file paths, raw claims or customer names to other organizations.
   - In `capability_catalog`, show only the caller's effective state and active
     features alongside the edition.
3. **`crates/ua-cli` and `crates/ua-server`**
   - Implement the startup and diagnostic behavior in §4.1, including file
     permissions, and the read-only seat checks in §4.3.
   - Keep licence evaluation out of the existing `ua evidence` commands.
     In particular, `ua evidence verify --bundle` must continue to work
     without opening the hub database or reading `Config`.

---

## 7. Delivery slices (S1–S4 on hold)

| Slice | Scope | Gate |
|---|---|---|
| **S0** | `docs/entitlement.md` design + maintainer decisions (§2) | Docs only |
| **S1** | Reuse the verification helpers in §3.3. Test the parser, verifier, clock transitions, unknown features and organization binding. | **Red tier** (shared verification code) |
| **S2** | Add optional file configuration, document edition defaults, and test startup diagnostics, seat reporting and organization isolation. | Normal |
| **S3** | Check entitlements only for new commercial add-ons. Test the matrix in §5 across organizations and through expiry. | **Red tier** (authorization) |
| **S4** | Document key custody, provide a separate offline vendor signing helper and embed public trust keys once provisioned. | **Red tier** (maintainer manages signing keys) |

For S3, advance a test clock past grace and check that the subscribed
service refuses the next request. In the same organization, append a new
event, checkpoint it, sign, attach, export and verify the bundle. Repeat
without a file and with a malformed file. Verify ledger continuity and
confirm that a second organization cannot use the subscription.
