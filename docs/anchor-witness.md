# Hosted and Self-Hostable Ed25519 Anchor Witness

Status: **Slice S0 — Design Document** (task `#3001`). Implementation lands in
Slices S1–S3 after maintainer sign-off on the upfront infrastructure decisions
in [Section 2](#2-maintainer-decisions-required-before-locking-infrastructure).

## 1. Goals and Non-Goals

An organization using `ua` already gets a hash-chained SQLite ledger
(`event_log`), offline operator-signed checkpoints (`docs/evidence-export.md`,
S2), standalone offline bundle verification (`ua evidence verify`, S4), and
off-box range anchoring (`crates/ua-store/src/ledger_anchor.rs`,
`docs/operations.md`). However, a self-signed git commit (`git_commit_ssh`, S6)
proves only the time the customer's own key holder asserted — it does not prove
to an external auditor that the checkpoint existed before a given UTC time
independently of the customer.

The **anchor witness** closes that gap. It is both:

1. **The first paid hosted evidence product (D1-compatible)** — a small Cloud
   Run endpoint operated in GCP (`<project-id>`) that countersigns customer
   checkpoint digests and writes immutable WORM receipts into a GCS Bucket Lock
   bucket.
2. **Self-hostable from the exact same `ua` binary** — the witness HTTP route
   lives in the workspace behind an off-by-default Cargo feature (`witness`)
   and targets a pluggable `ReceiptStore` trait, so operators who prefer to run
   their own witness (backed by their own GCS bucket or a write-once local
   directory) get full wire-format and verifier parity with zero code drift.

### End-to-end flow

```text
Customer Hub                     Anchor Witness (Cloud Run / ua --features witness)       GCS WORM Bucket
------------                     --------------------------------------------------       ---------------
1. Operator signs checkpoint     2. Authenticate caller, enforce <= 16 KiB cap,
   offline (`ua evidence sign`);    check rate/object quota, validate strict JSON
   hub queues signed checkpoint     & optional registered checkpoint signature
        |                                        |
        |  POST /v1/anchors/witness              |
        |  (via ua-ingress LEDGER_ANCHOR) ------>|
        |                                        |  3. Put deterministic object
        |                                        |     v1/<tenant_hash>/<digest>.json
        |                                        |     with ifGenerationMatch=0
        |                                        |     (roles/storage.objectCreator ONLY)
        |                                        |--------------------------------------->|
        |                                        |<--- 200 OK (immutable generation) -----|
        |                                        |
        |                                        |  4. Countersign ua.evidence.witness_receipt.v1
        |                                        |     with witness Ed25519 key (binding
        |<--- 200 OK (signed receipt JSON) ------|     checkpoint_digest, witnessed_at, storage)
        |
5. Hub persists receipt in append-only
   `evidence_witness_receipt`; includes
   `anchor/receipt.json` in exported bundle
        |
        v
6. Auditor runs `ua evidence verify` / `ua-verify` strictly offline (zero network calls)
   against pinned `witness_keys` in `trust.json`
```

### Non-goals

- **Zero knowledge of ledger contents.** The witness never receives event
  payloads, approval receipts, artifact bytes, actor labels, or customer PII.
  It sees only opaque tenant identity, checkpoint hashes/sequence metadata, and
  customer checkpoint signatures. Because it never sees the checkpoint body or
  ledger, it also cannot verify that `(checkpoint_digest, checkpoint_seq,
  checkpoint_hash)` are mutually consistent; offline verification closes that
  gap via `anchor_not_bound` ([Section 3.2](#32-pre-write-verification-should-the-witness-verify-the-hub-signature)).
- **Not a transparency log or RFC 3161 TSA.** The witness does not maintain a
  public Merkle tree (RFC 6962) or issue ASN.1/X.509 RFC 3161 timestamps.
  `manifest.anchor.class` keeps room for additional anchor classes later
  without changing the bundle format.
- **Not a checkpoint custody service.** Customer checkpoint signing keys remain
  operator-held (`docs/evidence-export.md`, Keys). The witness adds an
  independent second party's countersignature and WORM storage record; it never
  replaces customer authorship.
- **Distinct from continuous range anchoring.** Off-box range anchoring
  (`crates/ua-store/src/ledger_anchor.rs`, `UA_LEDGER_ANCHOR_URL`) publishes
  unsigned contiguous ledger ranges automatically on the hub, whereas the
  witness countersigns operator-signed checkpoints (`evidence_checkpoint`). A
  hub may run either or both independently without sharing state
  ([Section 5.2](#52-hub-witness-submission-and-state-machine)).
- **Never blocks `ledger::append`.** Consistent with
  `crates/ua-store/src/ledger_anchor.rs`, witness outages or quota errors
  degrade `system_doctor` without ever blocking or failing local ledger writes.
- **No online checks during verification.** `ua evidence verify` and standalone
  `ua-verify` verify `witness_countersig_ed25519` strictly offline against
  out-of-band pinned keys in `trust.json`. Inspecting the GCS bucket's WORM
  object or retention lock is an optional out-of-band audit step, never a
  network call inside the verifier.

---

## 2. Maintainer Decisions Required Before Locking Infrastructure

The following three decisions must be explicitly confirmed by the maintainer
before Slice S3 deploys the hosted witness or locks any bucket retention
policy.

| # | Decision | Proposed default | Blocking slice |
| --- | --- | --- | --- |
| D-1 | Irreversible GCS Bucket Lock duration | 7 years (`2555` days / `220752000` s) | S3 (manual maintainer lock) |
| D-2 | Witness Ed25519 signing-key custody and rotation | `WitnessSigner` trait in S1; hosted S3 default **Cloud KMS `EC_SIGN_ED25519`** (`SOFTWARE` protection level, non-exportable key) or **Secret Manager 32-byte Ed25519 seed** (zeroized on drop); overlapping rotation via `witness_key_id` | S1 / S3 |
| D-3 | Caller authentication, anti-abuse, and Cloud Run quota bounds | Entitlement-bound per-tenant bearer token (or mTLS) + `<= 16 KiB` body cap + per-tenant rate limits & monthly object quotas pinned to `max-instances = 1` in v1 (or fail-closed shared durable counter store if scaled out) | S1 / S3 |

### D-1: 7-year GCS Bucket Lock confirmation

> **Status (2026-12-25): on hold. Do not lock any bucket.** The maintainer has
> not approved D-1. Until they lift this hold directly, every bucket's
> retention policy stays unlocked, and the lock step in Slice S3 must not be
> run, scripted or scheduled. The rest of this section describes the design
> only.

- **Proposal:** Set a `2555`-day (`220752000`-second, ~7-year) retention policy
  on `<witness-bucket>`. This meets or exceeds SOX Section
  802 (7 years), HIPAA documentation retention (6 years), and the EU AI Act
  Art. 19/26 automatically generated log floor (6 months), and provides a long
  retention window suitable for SOC 2 Type II audit periods (SOC 2 itself does
  not prescribe a fixed multi-year retention floor).
- **WARNING — Irreversible operation:** Applying GCS Bucket Lock
  (`gcloud storage buckets update gs://<witness-bucket> --lock-retention-policy`)
  is **permanent and irreversible**. Once locked:
  - The retention period can never be shortened or removed (it may only be
    extended).
  - No principal — not even a GCP Organization Admin or Project Owner — can
    delete or overwrite an object before its 7-year retention expires.
  - The bucket itself cannot be deleted while any locked object remains inside
    it.
- **Procedure:** Infrastructure provisioning in `ua-infra` configures the
  retention policy in an **unlocked** state during staging and smoke testing.
  Locking the bucket remains a manual maintainer action in Slice S3 only after
  caller auth, rate limits, and end-to-end verification are confirmed.

### D-2: Witness signing-key custody (Cloud KMS `EC_SIGN_ED25519` vs Secret Manager Ed25519 seed vs HSM)

`ua` uses Ed25519 (`ed25519-dalek` with `verify_strict` and small-order key
rejection) across checkpoint signing, bundle signing, and SSH git anchors.
Google Cloud KMS supports Ed25519 asymmetric signing directly via
**`EC_SIGN_ED25519`** (`ASYMMETRIC_SIGN` purpose, PureEdDSA over raw unhashed
`data`), so **both** Cloud KMS and Secret Manager preserve pure Ed25519 parity
with `ua-verify` without adding ECDSA or X.509/ASN.1 code paths. The real
decision is key non-exportability versus in-process signing simplicity:

| Option | Key non-exportability | HSM backing | Cost | Latency / cold start | Operational tradeoff |
| --- | --- | --- | --- | --- | --- |
| **A. Secret Manager Ed25519 seed + Cloud Run secret mount** | Private 32-byte seed resides in Cloud Run container memory while running (zeroized on drop via `zeroize`, mode `0400`, read-only container); a compromised container could exfiltrate the seed and forge backdated receipts until revoked. | Software-stored in Secret Manager (offline recovery copy encrypted under Cloud KMS). | Negligible (< $1/month for secret version + startup access). | ~50 µs/sig in-process; zero per-request RPC or external quota; minimal cold-start overhead. | Simplest S1/S3 runtime with identical code path to self-hosted key files; zero Cloud KMS dependency on the hot path. |
| **B. Cloud KMS `EC_SIGN_ED25519` (Recommended for hosted S3)** | **Non-exportable:** private key material never enters Cloud Run memory (`roles/cloudkms.signerVerifier` only); a compromised container cannot steal the seed for offline forgery, and Cloud Audit Logs record every sign call. | **`SOFTWARE` protection level only** in Cloud KMS (`EC_SIGN_ED25519` is not currently `HSM`-backed). | Very low: ~$0.06/active key version/month + $0.03 per 10,000 `AsymmetricSign` ops (< $1/month at v1 volume). | Adds one Cloud KMS `AsymmetricSign` RPC per receipt (~15–50 ms plus OAuth/TLS warm-up on cold start) and depends on KMS API quota. | Preserves pure Ed25519 parity (PureEdDSA `AsymmetricSign` takes the raw 32-byte `receipt_digest` as `data`); requires a Cloud KMS `WitnessSigner` adapter in S3 while self-hosters keep Option A's local key file. |
| **C. External Ed25519 HSM / PKCS#11 / enclave signer** | **Non-exportable** inside dedicated hardware. | Hardware-backed Ed25519 HSM / enclave. | Significantly higher fixed monthly cost. | Network/HSM round-trip latency + extra provisioning. | Overkill for Slices S1–S3; can be plugged in behind `WitnessSigner` later with zero wire or verifier change. |

- **Recommendation:** Define a small internal `WitnessSigner` trait in Slice S1
  (`key_id(&self) -> &str` and `sign_digest(&self, digest: &[u8; 32]) -> Result<[u8; 64], ...>`):
  - Self-hosted deployments and Slice S1 tests use an in-process Ed25519 key
    loaded from a `0400` seed file (zeroized on drop).
  - For the hosted Slice S3 Cloud Run service, **Option B (Cloud KMS
    `EC_SIGN_ED25519`, `SOFTWARE` protection level)** is proposed as the default
    because receipts stay in 7-year WORM storage and keeping the private key
    non-exportable outside container memory is worth one KMS RPC at ~$0.06/month
    + $0.03/10k signatures. If the maintainer prefers zero KMS RPC dependency
    and ~50 µs in-process signing, **Option A (Secret Manager mounted seed)**
    plugs into the same `WitnessSigner` trait with zero protocol change.
    **Maintainer to confirm Option B vs Option A before Slice S3.**
- **Key rotation and revocation:**
  - Each witness signing key has a stable `witness_key_id` (for example
    `witness-2026-01`) pinned out of band in customer `trust.json` under
    `witness_keys`.
  - Rotation publishes the new public key to customers before switching the
    active Cloud KMS key version (or Cloud Run secret version); old public keys
    stay in `trust.json` so historical bundles keep verifying.
  - Revocation is authoritative at the verifier (`revoked_witness_key_ids` in
    `trust.json`), matching `docs/evidence-export.md` (Keys).

### D-3: Caller authentication, anti-abuse, and Cloud Run quota bounds

Because every accepted request writes an immutable object that cannot be
deleted for 7 years once Bucket Lock is enabled, **unauthenticated or
unthrottled writes are a permanent storage-amplification and billing DoS
vector**.

Before opening the hosted endpoint or locking the bucket, the maintainer must
confirm the caller auth, scaling, and quota posture:

- **Authentication:** Every request to `POST /v1/anchors/witness` must carry a
  verified caller credential bound to an active tenant entitlement:
  - *Hosted baseline:* Per-tenant bearer token (`Authorization: Bearer <token>`,
    hashed at rest in the witness's tenant config/secret store using constant-time
    comparison) mapped server-side to an immutable `tenant_id`.
  - *Optional enterprise upgrade:* Mutual TLS (mTLS) client certificate pinned
    per tenant at the Cloud Run / load balancer edge.
- **Body size cap:** Hard request body limit of **16 KiB (`16_384` bytes)**
  enforced before JSON parsing (`413 Payload Too Large` above cap). A valid
  request is ~500 bytes.
- **Rate limits, object quotas, and Cloud Run instance count:** Per-tenant
  token-bucket rate limits (default e.g. 60 requests/hour, burst 10) and
  monthly object caps tied to the tenant's plan must be enforced **before**
  calling GCS. A single hub witnessing every 5 minutes writes at most ~8,928
  objects/month (~4.5 MiB/month); even 1,000 active hubs consume < 60 GiB over
  7 years if throttled, whereas an unthrottled loop could burn millions of
  Class A operations and terabytes of locked storage.
  - **Critical Cloud Run scaling rule:** An in-process token bucket or object
    counter lives in container memory, so horizontal autoscaling multiplies the
    effective rate limit (`max-instances * 60 req/h`) and the 7-year-locked
    object ceiling (`max-instances * 8,928 objects/month`).
  - **v1 hosted recommendation — pin `max-instances = 1`:** For Slice S3 v1,
    configure the Cloud Run service with **`max-instances = 1`** in `ua-infra`.
    A single Rust Cloud Run instance comfortably serves v1 volume (1,000 hubs
    witnessing every 5 minutes averages ~3.3 req/s), keeping the per-instance
    rate limiter and object ceiling exact and bounded with zero external store
    cost. (If hard monthly object caps must also survive container restarts or
    scale-to-zero, persist monthly quota counts in a durable store or pair
    `min-instances = 1` with durable quota accounting.)
  - **Scale-out path (`max-instances > 1`):** If hosted volume ever exceeds a
    single instance, **do not** raise `max-instances` above `1` until
    per-tenant rate-limit and monthly object quota counters are moved to a
    **shared durable counter store** (Firestore atomic transactions, Cloud SQL,
    or Memorystore Redis) configured with an explicit **fail-closed** failure
    mode: if the counter store is unreachable or errors, the witness **must
    refuse writes with `503 Service Unavailable`** rather than failing open
    into a 7-year locked WORM bucket.
- **Tenant isolation:** The witness derives
  `<tenant_hash> = HMAC-SHA256(witness_tenant_salt, authenticated_tenant_id)`
  (64 lowercase hex chars, using a witness-internal secret salt) from the
  **authenticated credential**, never from the request body. A compromised
  tenant token can only write under its own prefix, and an external party
  holding a bundle receipt cannot dictionary-guess `tenant_id` from
  `storage.object`.

---

## 3. Protocol and Receipt Format (`ua.evidence.witness_receipt.v1`)

### 3.1 Request: `POST /v1/anchors/witness`

- **Content-Type:** `application/json` (UTF-8). Requests with another media
  type return `415 Unsupported Media Type`.
- **Body cap:** `<= 16_384` bytes (16 KiB).
- **Strict deserialization:** `#[serde(deny_unknown_fields)]`, strict JSON
  (no duplicate keys, no floating-point numbers, nesting depth <= 16).
- **Zero-knowledge payload rule:** No free-text fields, no event payloads, no
  actor labels, no customer PII. Every field is a fixed-format hash, integer,
  or constrained identifier.

```json
{
  "format": "ua.evidence.witness_request.v1",
  "hub_id": "a94a8fe5ccb19ba61c4c0873d391e987982fbbd3e2a1b4c5d6e7f8091a2b3c4d",
  "org_id": null,
  "checkpoint_class": "hub",
  "checkpoint_digest": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
  "checkpoint_seq": 4201,
  "checkpoint_hash": "ef2d127de37b942baad06145e54b0c619a1f22327b2ebbcfbec78f5564afe39d",
  "checkpoint_key_id": "ops-2026-01",
  "checkpoint_signature": "<128-char lowercase hex Ed25519 signature>",
  "prev_receipt_digest": null
}
```

| Field | Type | Constraints | Notes |
| --- | --- | --- | --- |
| `format` | string | Must equal `"ua.evidence.witness_request.v1"` | Domain tag for wire evolution. |
| `hub_id` | string | 64-hex SHA-256 or `[A-Za-z0-9._:-]` (1–128 chars) | Opaque hub identifier (recommended: SHA-256 of hub id). Never used to authorize storage prefix. |
| `org_id` | string \| null | Absent/null for `hub` checkpoints; opaque slug/hash (1–128 chars) for `org` checkpoints | Matches `CheckpointClass`. |
| `checkpoint_class` | string | `"hub"` or `"org"` | Matches `docs/evidence-export.md`. |
| `checkpoint_digest` | string | Exactly 64 lowercase hex chars | SHA-256 digest of the canonical `ua.evidence.checkpoint.v1` object. |
| `checkpoint_seq` | integer (`i64`) | `>= 1` for `"hub"` (global `seq`); `>= 0` for `"org"` (`org_row_count`) | Non-negative integer; floats refused. |
| `checkpoint_hash` | string | Exactly 64 lowercase hex chars | `hash` for `"hub"` checkpoints; `global_head_hash` for `"org"` checkpoints. |
| `checkpoint_key_id` | string | `[A-Za-z0-9._:-]` (1–128 chars) | Customer's checkpoint signing key id. |
| `checkpoint_signature` | string | Exactly 128 lowercase hex chars | Customer's Ed25519 signature over raw 32-byte `checkpoint_digest`. |
| `prev_receipt_digest` | string \| null | Optional; if present, 64 lowercase hex chars | SHA-256 of the hub's previous `ua.evidence.witness_receipt.v1` canonical bytes for optional local chaining. |

### 3.2 Pre-write verification: should the witness verify the hub signature?

Before writing a WORM object to GCS, the witness always validates:

1. Caller authentication and per-tenant quota/rate limit.
2. Content-Type, 16 KiB body cap, strict no-float JSON, `deny_unknown_fields`.
3. Field syntax (`checkpoint_digest`, `checkpoint_hash`, `checkpoint_signature`
   hex lengths, `checkpoint_seq` bounds, `hub_id` / `org_id` / `checkpoint_key_id`
   safe-label character set, egress backstop check).

For `checkpoint_signature`, there are two possible policies:

- **Option 1 — Unconditional countersigning (stateless wrt customer keys):**
  The witness checks only that `checkpoint_signature` is syntactically 128
  lowercase hex chars and countersigns `(checkpoint_digest, checkpoint_seq,
  checkpoint_hash)` with its timestamp and GCS coordinates.
  - *Pros:* Zero customer public-key onboarding or key-rotation coordination
    with the witness service; customer can rotate offline keys freely without
    updating the witness.
  - *Cons:* An authenticated hub whose bearer token is misused could write
    WORM objects for unsigned or bogus digests (still capped by rate limits,
    and still caught offline by `ua-verify` because the bundle's checkpoint
    signature fails).
- **Option 2 — Mandatory hub pubkey verification before writing:**
  Every tenant must register its `checkpoint_key_id -> public_key` mapping with
  the witness; the witness checks `vk.verify_strict(&digest_bytes, &sig)` and
  rejects unregistered or invalid signatures with `422 Unprocessable Entity`
  before touching GCS.
  - *Pros:* Prevents wasting 7-year WORM storage on unauthenticated/malformed
    digests; provides immediate server-side feedback if a hub submits a broken
    signature.
  - *Cons:* Adds a key-registration lifecycle to hosted onboarding; a customer
    rotating its offline checkpoint key must register the new public key before
    anchoring.

**Recommendation (Hybrid — verify when registered, enforce per tenant policy):**
Allow each tenant record to carry an optional list of registered checkpoint
public keys (`registered_checkpoint_keys`) and a boolean
`require_registered_checkpoint_key` (default `false` in self-hosted mode for
zero-friction setup, configurable `true` for strict hosted tiers):

- If `checkpoint_key_id` is registered for the authenticated tenant, the
  witness **must** verify `checkpoint_signature` over the raw 32-byte
  `checkpoint_digest` using `ed25519_dalek::VerifyingKey::verify_strict` (after
  rejecting small-order keys via `is_weak()`), refusing mismatches with `422`
  before any GCS write.
- If `checkpoint_key_id` is not registered and `require_registered_checkpoint_key`
  is `true`, refuse with `422` (`checkpoint_key_unregistered`).
- In all accepted cases, the witness records `checkpoint_sig_verified: bool` in
  the stored GCS commitment and **always** binds `checkpoint_digest`,
  `checkpoint_seq`, `checkpoint_hash`, `prev_receipt_digest`, `witnessed_at`,
  and `storage` into the Ed25519-signed receipt. Offline verification in
  `ua-verify` never trusts `checkpoint_sig_verified` — it independently verifies
  both the customer's checkpoint signature and the witness's countersignature
  against pinned keys in `trust.json`.

**What the witness cannot verify:** Because the witness never receives the full
`ua.evidence.checkpoint.v1` JSON object or the customer's ledger, it **cannot**
verify that `checkpoint_digest`, `checkpoint_seq`, and `checkpoint_hash` are
mutually consistent or correspond to any real ledger row. An authenticated
malicious tenant can therefore obtain a valid witness countersignature over an
inconsistent `(checkpoint_digest, checkpoint_seq, checkpoint_hash)` triple. That
gap is closed strictly offline during bundle verification by `anchor_not_bound`
(exit `1`), which cross-checks the receipt fields against the recomputed
checkpoint inside the bundle — so the only damage is the tenant consuming its
own rate-limited storage quota.

### 3.3 Receipt format (`ua.evidence.witness_receipt.v1`)

The response from `POST /v1/anchors/witness` (HTTP `200 OK`) is a strict,
no-float canonical JSON document (`crates/ua-store/src/evidence_bundle/canonical.rs`
rules: object keys sorted by UTF-8 bytes at every depth, compact encoding,
integers only, no floats, canonical RFC 3339 UTC `Z` timestamps):

```json
{
  "checkpoint_digest": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
  "checkpoint_hash": "ef2d127de37b942baad06145e54b0c619a1f22327b2ebbcfbec78f5564afe39d",
  "checkpoint_seq": 4201,
  "format": "ua.evidence.witness_receipt.v1",
  "prev_receipt_digest": null,
  "signature": "<128-char lowercase hex Ed25519 signature>",
  "storage": {
    "bucket": "<witness-bucket>",
    "generation": "1765584000123456",
    "object": "v1/<tenant_hash>/4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a.json",
    "provider": "gcs"
  },
  "witness_id": "ua-witness-prod-us-central1",
  "witness_key_id": "witness-2026-01",
  "witnessed_at": "2026-12-12T22:56:57Z"
}
```

| Field | Type | Description |
| --- | --- | --- |
| `format` | string | Constant `"ua.evidence.witness_receipt.v1"`. |
| `witness_id` | string | Stable witness instance/service identifier (`[A-Za-z0-9._:-]`, 1–128 chars). |
| `witness_key_id` | string | Identifier of the witness Ed25519 key that produced `signature` (`[A-Za-z0-9._:-]`, 1–128 chars). |
| `witnessed_at` | string | Strict RFC 3339 UTC timestamp recorded by the witness before upload, normalized to canonical `Z` form on emit (`YYYY-MM-DDTHH:MM:SSZ`, matching `SPEC §1.5`). Verifiers accept both `Z` (including lowercase `t`/`z`) and `+00:00` on parse. |
| `checkpoint_digest` | string | 64-char lowercase hex SHA-256 checkpoint digest. |
| `checkpoint_seq` | integer (`i64`) | Bound checkpoint sequence (`seq` for `hub`, `org_row_count` for `org`). |
| `checkpoint_hash` | string | 64-char lowercase hex SHA-256 ledger hash (`hash` for `hub`, `global_head_hash` for `org`). |
| `prev_receipt_digest` | string \| null | `null` or 64-char lowercase hex SHA-256 of the hub's previous canonical `ua.evidence.witness_receipt.v1`, echoed from the request and bound under `signature` (and in the WORM commitment) for optional local receipt chaining. |
| `storage` | object | `{ "provider", "bucket", "object", "generation" }`. `provider` is `"gcs"`, `"local_dir"`, or `"memory"`. `generation` is encoded as a decimal/opaque string (matching the GCS JSON API's 64-bit `generation` string representation so non-Rust JSON parsers never lose precision above 2^53). |
| `signature` | string | 128-char lowercase hex Ed25519 signature over the domain-separated digest below. |

### 3.4 Domain separation and Ed25519 signing/verification

To prevent cross-protocol signature replay with `ua.evidence.checkpoint.v1` or
bundle manifests:

1. Construct the **signing body** as the receipt JSON object **without** the
   `signature` key.
2. Serialize the signing body with the bundle canonical JSON encoder
   (`to_canonical_bytes`: sorted UTF-8 object keys at every depth, compact,
   no floats) to produce `canonical_bytes`.
3. Compute the 32-byte domain-separated digest:
   ```text
   receipt_digest = SHA-256(b"ua.evidence.witness_receipt.v1\0" || canonical_bytes)
   ```
4. Sign the raw 32-byte `receipt_digest` with the witness's Ed25519 signing
   key; hex-encode the 64-byte signature in lowercase as `signature`.
5. Verifiers decode the pinned 32-byte Ed25519 public key into a
   `VerifyingKey`, reject weak/small-order keys (`vk.is_weak()`), recompute
   `receipt_digest` from the parsed receipt (without `signature`), and run
   `vk.verify_strict(&receipt_digest, &sig)`.

### 3.5 Sequencing GCS `generation` with WORM immutability

GCS assigns an object's `generation` server-side **during** object creation; a
client cannot know `generation` before uploading, and an `objectCreator`-only
service account cannot overwrite the object afterward. The witness resolves
this cleanly in one write without ever needing overwrite or read permissions:

1. **Before uploading to GCS**, the witness builds the immutable **WORM
   commitment object** containing `{ format: "ua.evidence.witness_commitment.v1",
   tenant_hash, hub_id, org_id, checkpoint_class, checkpoint_digest,
   checkpoint_seq, checkpoint_hash, checkpoint_key_id, checkpoint_signature,
   checkpoint_sig_verified, prev_receipt_digest, witness_id, witness_key_id,
   witnessed_at }` plus a pre-write `commitment_signature` over
   `SHA-256(b"ua.evidence.witness_commitment.v1\0" || canonical_commitment_bytes)`.
2. The witness uploads that object once to
   `v1/<tenant_hash>/<checkpoint_digest>.json` with `ifGenerationMatch=0`.
3. Only after GCS returns `200 OK` with the durable object metadata (including
   its immutable `generation`) does the witness sign and return
   `ua.evidence.witness_receipt.v1` binding `{ provider: "gcs", bucket, object,
   generation }`.

This guarantees two invariants simultaneously:
- The witness **never** emits a signed `ua.evidence.witness_receipt.v1` unless
  the WORM object was durably committed in GCS.
- The returned receipt cryptographically commits to the exact GCS `generation`
  assigned by Google Cloud Storage, with zero overwrite permissions required.

Because `witnessed_at` is fixed inside the WORM commitment object **before**
the GCS upload, `witnessed_at` will slightly precede GCS's server-assigned
`timeCreated` (typically by tens to hundreds of milliseconds of upload
latency). Auditors cross-checking GCS metadata out of band should expect
`witnessed_at <= timeCreated` within normal upload latency.

---

## 4. WORM Storage and Idempotency under `roles/storage.objectCreator`-Only IAM

### 4.1 Provisioned GCP resources (`ua-infra`)

| Resource | Name / configuration | Security property |
| --- | --- | --- |
| GCP project | `<project-id>` | Dedicated blast-radius isolation from application workloads |
| GCS bucket | `<witness-bucket>` (`us-central1`) | Uniform Bucket-Level Access (UBLA), Public Access Prevention (PAP) enforced, **Object Versioning disabled** (write-once objects; avoids noncurrent-version accumulation and Bucket Lock interactions — confirm flags in `ua-infra` before provisioning), 7-year retention policy (locked manually in S3) |
| Cloud Run service | `ua-witness` (`us-central1`) | **`max-instances = 1`** in v1 so per-instance rate limits and 7-year object quotas are exact and bounded (scale-out requires a fail-closed shared counter store per D-3) |
| Runtime service account | `<witness-sa>@<project-id>.iam.gserviceaccount.com` | Granted **`roles/storage.objectCreator` ONLY** on the bucket (plus `roles/cloudkms.signerVerifier` on the witness key if D-2 Option B is selected) |

With `roles/storage.objectCreator` ONLY, even a full compromise of the Cloud
Run witness container **cannot**:
- Delete any existing receipt object (`storage.objects.delete` absent, plus
  7-year Bucket Lock).
- Overwrite any existing receipt object: overwriting a live GCS object requires
  `storage.objects.delete` (absent from `roles/storage.objectCreator`) and is
  independently blocked by the 7-year Bucket Lock retention policy. (The
  `ifGenerationMatch=0` precondition is chosen by the caller and is an atomic
  concurrency/idempotency guard for honest writers, not a security control
  against a compromised container.)
- List or read any tenant's previously written receipts (`storage.objects.list`
  and `storage.objects.get` absent).

### 4.2 Deterministic object naming and write-once atomicity

Objects are addressed strictly by:

```text
v1/<tenant_hash>/<checkpoint_digest>.json
```

where:
- `<tenant_hash>` is `HMAC-SHA256(witness_tenant_salt, authenticated_tenant_id)`
  as 64 lowercase hex characters (keyed with a witness-internal secret salt so
  external auditors holding a bundle receipt cannot dictionary-guess
  `tenant_id` from `storage.object`; fixed-length hex prevents `/` or `..`
  injection).
- `<checkpoint_digest>` is the validated 64 lowercase hex SHA-256 digest of the
  checkpoint.

Every upload sets the GCS JSON API query parameter `ifGenerationMatch=0` (for
`LocalDirReceiptStore`, `OpenOptions::create_new(true)` + parent dir `fsync`).
GCS enforces `ifGenerationMatch=0` atomically on the server: the first writer
for `(tenant_hash, checkpoint_digest)` succeeds with `200 OK` and a unique
`generation`; any concurrent or subsequent write for the same key fails
atomically with `HTTP 412 Precondition Failed` without modifying the existing
object.

### 4.3 Handling `HTTP 412 Precondition Failed` without `objectViewer`

Because `<witness-sa>@<project-id>.iam.gserviceaccount.com` intentionally lacks
`roles/storage.objectViewer`, a retry after a network timeout (where GCS
committed the object on attempt 1, but the hub never received the HTTP `200`
response) hits `412 Precondition Failed` on attempt 2. The witness **cannot**
read the original `generation` or `witnessed_at` back from GCS.

Three designs exist for handling `412`:

| Approach | How it works | Tradeoff |
| --- | --- | --- |
| **A. Pure stateless `409 Conflict` (`already_witnessed`)** | On GCS `412`, witness immediately returns `409 Conflict` with `{"error": "already_witnessed", "bucket": "...", "object": "..."}`. | Simplest; zero extra state or IAM. Downside: if attempt 1 timed out *after* GCS write, the hub never obtains the signed receipt for that checkpoint digest and must recover via `--discard-pending` or mint a new checkpoint. |
| **B. Bounded per-instance receipt cache + `409 Conflict` fallback (Recommended)** | After GCS `200 OK` and signing, the witness caches the signed `ua.evidence.witness_receipt.v1` JSON keyed by `(tenant_hash, checkpoint_digest)` in a bounded in-memory LRU (and optionally a short-TTL private cache store if ever scaled past one instance). On GCS `412`, if the cache has the entry **and** `(checkpoint_seq, checkpoint_hash)` matches the request, return the **exact original** signed receipt with `200 OK`. If `(checkpoint_seq, checkpoint_hash)` conflicts, return `409 Conflict` (`checkpoint_conflict`). On cache miss, return `409 Conflict` (`already_witnessed`, naming `bucket` and `object`). | Preserves strict `roles/storage.objectCreator`-only IAM on the WORM bucket and makes warm retries on the same live instance idempotent (returning the exact same `witnessed_at`, `generation`, and `signature`) without ever minting a second receipt. **Explicit limit:** the in-memory LRU is per-instance and volatile — after a cold start, container restart, or LRU eviction, or on a cross-instance retry if `max-instances > 1` is ever configured without a shared cache, a retry returns `409 already_witnessed`. |
| **C. Grant `objectViewer` to the witness SA** | Witness reads the existing object on `412` and re-signs or returns it. | **Rejected.** Violates least privilege: a compromised Cloud Run instance could enumerate or exfiltrate every tenant's historical anchor objects. |

**Recommendation:** Implement **Approach B** paired with `max-instances = 1` in
v1 (D-3):
- Never grant `roles/storage.objectViewer` or `roles/storage.objectAdmin` to
  `<witness-sa>@<project-id>.iam.gserviceaccount.com`.
- Never re-sign a second receipt with a new `witnessed_at` or fabricated
  `generation` on `412` — doing so would create two divergent receipts for one
  WORM object and undermine audit reproducibility.
- Clients must persist every received `200 OK` receipt durably in
  `evidence_witness_receipt` before reporting completion so subsequent retries
  are unnecessary.
- On `409 Conflict` (`already_witnessed`) — which is the guaranteed fallback on
  cold start, cache eviction, or any cross-instance retry when `max-instances > 1`
  — the hub client stops retrying immediately (distinguishing permanent `409`
  from retryable `429`/`5xx`/timeout), marks the `evidence_witness_queue` entry
  `failed_permanent`, and points the operator to either import a receipt
  captured elsewhere (`ua evidence witness --import-receipt <file>`) or clear
  the stuck entry via the audited `ua evidence witness --discard-pending` path
  ([Section 5.2](#52-hub-witness-submission-and-state-machine)) and witness a
  fresh checkpoint.

---

## 5. Hub Client Integration and Offline Verification (`#2997` Spec Alignment)

### 5.1 Outbound transport and `ua-ingress` boundary

- **Hub -> Witness:** All hub outbound calls to the witness endpoint route
  exclusively through `ua_ingress::Outbound::pinned` under
  `ua_ingress::policy::LEDGER_ANCHOR` (`crates/ua-ingress/src/policy.rs`),
  confined to the single authorized consumer module
  `crates/ua-tools/src/families/ledger_anchor.rs` (enforced by
  `crates/ua-ingress/tests/it/ingress_guard.rs`).
- This inherits every `ua-ingress` invariant automatically:
  - `no_proxy` (environment proxy variables ignored).
  - `max_redirects = 0` (credentials never follow redirects).
  - Connect-time DNS classification and post-response peer IP verification
    under `Addresses::OperatorConfigured` (`crates/ua-ingress/src/policy.rs`):
    blocks cloud metadata endpoints (`169.254.169.254` and provider
    IPv4/IPv6/NAT64 equivalents), link-local, multicast, unspecified, and
    reserved ranges, while **intentionally allowing private-network and
    loopback addresses** so operators can target self-hosted witnesses on a LAN
    or localhost. (If a built-in default hosted witness URL is ever added later,
    it should use a stricter `Addresses::Public` + `Schemes::HttpsOnly` policy
    rather than `LEDGER_ANCHOR`.)
  - TLS required whenever credentials are attached via `Request::secret_header`
    (`OutboundError::CleartextSecret` refuses plain `http` to any non-loopback
    address).
- **Witness -> GCS / Cloud KMS (inside `GcsObjectStore` and optional KMS
  signer):** Outbound uploads from the hosted witness to
  `https://storage.googleapis.com` likewise route through a dedicated strict
  `ua-ingress` policy (`Schemes::HttpsOnly`,
  `Hosts::Exactly(&["storage.googleapis.com"])`, `Addresses::Public`,
  `max_redirects = 0`, OAuth2 bearer attached via `Request::secret_header`),
  never a raw `reqwest::Client`. If D-2 Option B (Cloud KMS `EC_SIGN_ED25519`)
  is selected in Slice S3, calls to `https://cloudkms.googleapis.com` use an
  equivalent `Schemes::HttpsOnly` + `Addresses::Public` + `Hosts::Exactly`
  policy. On Cloud Run, obtaining the short-lived OAuth2 access token for
  `<witness-sa>@<project-id>.iam.gserviceaccount.com` uses a pluggable
  `GcsTokenProvider` trait (so tests inject static/mock tokens and production
  Cloud Run isolates the GCE metadata token fetch in a dedicated adapter
  explicitly documented in `ingress_guard.rs` if kept in-process, or via an
  explicit credential source).

### 5.2 Hub witness submission and state machine

The hub's existing range-anchor state machine in
`crates/ua-store/src/ledger_anchor.rs` (`AnchorRecord`, `build_next_anchor`,
`claim_next_anchor`, single-row `ledger_anchor_state WHERE id = 1`,
`ledger_anchors`, and `spawn_anchorer`) **does not fit** witness submissions
and must **not** be shared with them:

- `ledger_anchor.rs` automatically builds unsigned contiguous ledger ranges
  `(from_seq, to_seq, count, first_prev_hash, first_hash, head_hash)` and
  publishes them to `UA_LEDGER_ANCHOR_URL` using one single-row
  `pending_record_json` slot (`WHERE id = 1`).
- A witness request (`ua.evidence.witness_request.v1`, Section 3.1) requires
  `checkpoint_digest` and a 128-hex `checkpoint_signature`. Because the hub
  never holds the checkpoint signing key (`docs/evidence-export.md`, Keys),
  that signature exists only after the operator creates a checkpoint
  (`ua evidence checkpoint`) and signs it offline
  (`ua evidence sign --checkpoint-file`).
- Sharing `ledger_anchor_state.pending_record_json` or `spawn_anchorer` between
  range anchoring and witnessing on a hub configured with both
  `UA_LEDGER_ANCHOR_URL` and `UA_WITNESS_URL` would either post invalid
  `AnchorRecord` payloads to the witness or overwrite/cross-replay one
  channel's in-flight retry record to the wrong endpoint.

Slice S2 therefore introduces a **dedicated witness client seam alongside range
anchoring**, mirroring `ledger_anchor.rs`'s lease-and-audit discipline in its
own tables:

1. **Triggers (signed checkpoints only):**
   - **Explicit CLI (primary):** `ua evidence witness --checkpoint-id <id>`
     (reading the signed row from `evidence_checkpoint` and requiring
     `signature IS NOT NULL`) or
     `ua evidence witness --checkpoint-file <path>` (reading an offline-signed
     checkpoint JSON file directly).
   - **Optional background worker:** If `UA_WITNESS_URL` is configured, a
     separate witness loop may scan `evidence_checkpoint WHERE signature IS NOT NULL`
     for signed checkpoints that do not yet have a row in
     `evidence_witness_receipt` (or a `failed_permanent`/`discarded` row in
     `evidence_witness_queue`). It never touches unsigned checkpoints and never
     reads or writes `ledger_anchor_state`.
2. **Per-checkpoint queue (`evidence_witness_queue`, keyed by
   `checkpoint_digest`):**
   - Holds `checkpoint_digest` (PRIMARY KEY), `checkpoint_id`, `request_json`
     (serialized `ua.evidence.witness_request.v1`, persisted verbatim before
     the first network call), `status` (`pending` | `witnessed` |
     `failed_permanent` | `discarded`), `claim_owner`, `claim_expires_at`,
     `attempts`, `last_http_status`, `last_error`, and `updated_at`.
   - Before each network attempt, the client acquires an exclusive
     `BEGIN IMMEDIATE` lease (`claim_owner`, `claim_expires_at`) on the row for
     that `checkpoint_digest`, mirroring `claim_next_anchor` without sharing
     `ledger_anchor_state`.
   - On transient failure (`timeout`, `429`, `5xx`), the exact `request_json`
     stays `pending` and is retried verbatim with backoff.
3. **Full append-only receipt persistence (`evidence_witness_receipt`):**
   - `crates/ua-tools/src/families/ledger_anchor.rs` truncates
     `ledger_anchors.sink_receipt` to 200 characters (`RECEIPT_CHARS = 200`)
     for generic range-sink short IDs. A signed `ua.evidence.witness_receipt.v1`
     JSON receipt is ~600–900 bytes and must be preserved byte-for-byte for
     bundle export.
   - Slice S2 adds an append-only `evidence_witness_receipt` table keyed by
     `checkpoint_digest` — protected by `BEFORE UPDATE`, `BEFORE DELETE`,
     `BEFORE INSERT` no-replace, and `rowid`-immutability triggers matching
     `evidence_checkpoint` (`crates/ua-store/src/evidence.rs`) — storing the
     full canonical signed receipt JSON verbatim alongside `checkpoint_id`,
     `witness_id`, `witness_key_id`, `witnessed_at`, and `receipt_sha256`.
   - On `200 OK`, the hub validates the receipt syntax and binding
     (`checkpoint_digest`, `checkpoint_seq`, `checkpoint_hash`), inserts it
     into `evidence_witness_receipt`, and marks the `evidence_witness_queue`
     row `witnessed` in the same write transaction.
4. **Permanent `4xx` recovery and diagnostics:**
   - On a permanent `4xx` response (`422` validation/signature error or `409
     already_witnessed` after cold start / cache eviction), the hub stops
     retrying that `checkpoint_digest`, sets `status = 'failed_permanent'` with
     `last_http_status` and `last_error`, and surfaces the degraded state in
     `system_doctor` without ever blocking `ledger::append`.
   - Operators recover via two explicit paths:
     - `ua evidence witness --import-receipt <file>` if the signed receipt was
       recovered out of band (validated before insertion into
       `evidence_witness_receipt`).
     - `ua evidence witness --discard-pending --checkpoint-digest <digest> --reason "<why>"`
       (mirroring `discard_pending_anchor` / `evidence.anchor.pending_discarded`),
       which transitions the queue row to `discarded` and atomically appends an
       audited `evidence.witness.pending_discarded` event to `event_log`.

### 5.3 Alignment with `#2997` (`spec/evidence/SPEC.md` §7 & `crates/ua-verify`)

Slice S2 extends the bundle anchor mechanism (`docs/evidence-export.md` S6,
`crates/ua-store/src/evidence_bundle/anchor.rs`, and the `spec/evidence/SPEC.md`
§7 + standalone `crates/ua-verify` crate introduced by `#349`) with a second
anchor class while preserving strict fail-closed behavior for all unknown
classes. (Until `#349` merges onto `main`, the shipped fail-closed
`unknown_anchor_class` rule lives in
`crates/ua-store/src/evidence_bundle/anchor.rs` in `parse_manifest_anchor`;
Slice S2 explicitly depends on `#349`.)

#### Bundle layout and manifest shape

- **Bundle file:** `anchor/receipt.json` (present if and only if
  `manifest.anchor.class == "witness_countersig_ed25519"`). Listed and SHA-256
  hashed in `manifest.json` alongside every other hashed bundle file.
- **`manifest.anchor` object (`#[serde(deny_unknown_fields)]`):**

```json
{
  "class": "witness_countersig_ed25519",
  "receipt_sha256": "<64-char lowercase hex SHA-256 of anchor/receipt.json>",
  "witness_id": "ua-witness-prod-us-central1",
  "witness_key_id": "witness-2026-01"
}
```

#### Trust file extension (`trust.json`)

Extend `--trust-file` (`TrustFile` in `crates/ua-store/src/evidence.rs` /
`BundleVerifyTrust`) with optional `#[serde(default)]` fields (keeping
`#[serde(deny_unknown_fields)]` on every struct):

```json
{
  "keys": [
    { "key_id": "ops-2026-01", "public_key": "<64-hex Ed25519 pubkey>" }
  ],
  "revoked_key_ids": [],
  "git_anchor_keys": [],
  "witness_keys": [
    {
      "witness_id": "ua-witness-prod-us-central1",
      "key_id": "witness-2026-01",
      "public_key": "<64-hex Ed25519 pubkey>"
    }
  ],
  "revoked_witness_key_ids": []
}
```

**Compatibility note (`deny_unknown_fields`):** Because `TrustFile` enforces
`#[serde(deny_unknown_fields)]`, existing trust files remain valid for Slice S2+
verifiers (the new fields default to empty), **but older verifiers built prior
to Slice S2 will refuse a trust file containing `witness_keys` or
`revoked_witness_key_ids`**. Operators must upgrade verifiers before adding
those keys to shared trust files (or pass `--witness-key` / `--witness-key-id`
on upgraded verifiers during rollout).

CLI flags `--witness-key <64-hex>` and `--witness-key-id <id>` (and optional
`--revoked-witness-key-id <id>`) mirror `--anchor-key` / `--anchor-key-id`.

#### Offline verification rules and exit codes

Verification runs strictly offline with zero network calls and preserves the
existing fail-closed rule for unknown anchor classes
(`crates/ua-store/src/evidence_bundle/anchor.rs`, `parse_manifest_anchor`, and
`ua-verify` after `#349`):

| Condition | Exit code | Reason / verdict |
| --- | --- | --- |
| No `manifest.anchor` | (other checks) | `anchor: not-applicable` ("no external anchor") |
| `manifest.anchor.class` is neither `git_commit_ssh` nor `witness_countersig_ed25519` | `2` | `unknown_anchor_class` (fail-closed preserved intact) |
| Missing `anchor/receipt.json`, or file > 16 KiB, or SHA-256 disagrees with `manifest.anchor.receipt_sha256` or `manifest.files` | `1` | `anchor_receipt_mismatch` |
| Malformed JSON, unknown field, float, wrong `format`, bad RFC 3339 UTC `witnessed_at`, or egress backstop hit | `1` | `invalid_anchor_receipt` |
| `receipt.witness_id != manifest.anchor.witness_id` or `receipt.witness_key_id != manifest.anchor.witness_key_id` | `1` | `anchor_receipt_mismatch` |
| `receipt.checkpoint_digest != checkpoint.digest`, or `receipt.checkpoint_hash != checkpoint.hash` (`global_head_hash` for `org`), or `receipt.checkpoint_seq != checkpoint.seq` (`org_row_count` for `org`) | `1` | `anchor_not_bound` |
| No `witness_keys` pinned in trust inputs | `2` | `anchor_key_not_pinned` (`anchor: unverified`) |
| `receipt.witness_key_id` listed in `revoked_witness_key_ids` | `2` | `anchor_key_revoked` |
| `witness_keys` pinned, but none matches `(witness_id, witness_key_id)` | `1` | `anchor_key_mismatch` |
| Pinned witness public key is invalid or fails `!vk.is_weak()`, or `vk.verify_strict(&receipt_digest, &sig)` fails | `1` | `anchor_signature_invalid` |
| All checks pass | `0` | `anchor: verified`, with `anchor_detail` reporting `class`, `witness_id`, `witness_key_id`, `witnessed_at`, `storage`, `key_pinned: true`, and `same_key_as_checkpoint` |

As with `git_commit_ssh`, if the pinned witness public key matches the pinned
checkpoint public key, the verdict sets `same_key_as_checkpoint: true` and
emits a warning stating that the witness adds nothing beyond authorship.

#### What a verified `witness_countersig_ed25519` anchor proves (and does not)

- **Proves offline:** The holder of the pinned `witness_key_id` (independent of
  the customer's checkpoint key) countersigned this exact checkpoint's
  `(checkpoint_digest, checkpoint_seq, checkpoint_hash)` — verified against the
  bundle's recomputed checkpoint so an inconsistent triple submitted to the
  witness is caught by `anchor_not_bound` — asserted `witnessed_at`, and
  recorded the WORM storage coordinates `storage`.
- **Does not prove offline:** That the referenced GCS object still exists or
  that Bucket Lock is enforced on `<witness-bucket>`. An
  auditor seeking WORM storage confirmation inspects the GCS bucket policy
  (`retentionPolicy.isLocked == true`) and object metadata (`generation`,
  `timeCreated`, expecting `witnessed_at <= timeCreated` within upload latency)
  out of band using the `storage` coordinates in the receipt.

---

## 6. Self-Hosted Parity and Delivery Slices

### 6.1 Feature flag and `ReceiptStore` abstraction

The witness server route (`POST /v1/anchors/witness`) compiles into the same
`ua` workspace binary behind an **off-by-default** Cargo feature flag
`witness`:

```toml
[features]
witness = [] # enables POST /v1/anchors/witness and ReceiptStore backends
```

Default builds of `ua` incur zero extra routes, config surface, or witness
dependencies. Self-hosters and the Cloud Run container image build with
`--features witness` and select a `ReceiptStore` backend:

```rust
#[async_trait]
pub trait ReceiptStore: Send + Sync {
    /// Atomically write the immutable commitment object once at `object_path`.
    /// Must fail with `StoreError::AlreadyExists` if the object already exists
    /// (enforced via `ifGenerationMatch=0` on GCS or `create_new(true)` on disk).
    async fn put_if_absent(
        &self,
        object_path: &str,
        body: &[u8],
    ) -> Result<StoredObjectMeta, StoreError>;
}
```

Three implementations cover every deployment and test tier:

1. **`GcsObjectStore`** — Uploads to `https://storage.googleapis.com/upload/storage/v1/b/<bucket>/o?uploadType=media&name=<object>&ifGenerationMatch=0`
   via `ua-ingress`, returning `{ provider: "gcs", bucket, object, generation }`.
   Maps GCS `412 Precondition Failed` to `StoreError::AlreadyExists`.
2. **`LocalDirReceiptStore`** — For self-hosters and local verification.
   Writes `<root>/v1/<tenant_hash>/<checkpoint_digest>.json` with
   `OpenOptions::create_new(true)` (atomic `O_CREAT | O_EXCL`), `sync_all()`,
   and parent-directory fsync. Returns `{ provider: "local_dir", bucket: <dir_label>,
   object, generation: <first 16 lowercase hex chars of SHA-256(commitment_bytes)> }`
   (deterministic and portable across filesystems, avoiding non-portable inode
   generations), mapping `ErrorKind::AlreadyExists` to `StoreError::AlreadyExists`.
3. **`MemoryReceiptStore`** — Deterministic in-memory fake bucket for unit,
   property, and HTTP integration tests (including fault injection for
   timeout-after-write and `412` idempotency tests).

### 6.2 Delivery slices

| Slice | Scope | Dependencies / gates |
| --- | --- | --- |
| **S0 (this PR)** | Design document (`docs/anchor-witness.md`) and upfront maintainer decision checklist (D-1, D-2, D-3). | Docs-only review; zero code changes. |
| **S1** | `ReceiptStore` trait (`GcsObjectStore`, `LocalDirReceiptStore`, `MemoryReceiptStore`), `witness` Cargo feature flag (off by default), `POST /v1/anchors/witness` route, auth + 16 KiB body cap + per-tenant rate limiting, Ed25519 countersigning (`WitnessSigner` trait + local seed signer), bounded per-instance receipt cache + `412 -> 200 / 409` handling, and end-to-end local fake-bucket integration tests. | Maintainer confirmation on D-2 / D-3; satisfies `#3001` implementation acceptance criteria. |
| **S2** | `witness_countersig_ed25519` anchor class in `ua-store`, `spec/evidence/SPEC.md` §7 update, standalone `crates/ua-verify` support + pinned `witness_keys` in `trust.json`, dedicated `evidence_witness_queue` and append-only `evidence_witness_receipt` tables, `ua evidence witness` (`--checkpoint-id`, `--checkpoint-file`, `--discard-pending`, `--import-receipt`) + `ua evidence export --witness-receipt`, and positive/negative test vectors. | Lands after `#349` (`ua-verify` / `spec/evidence/SPEC.md`) merges. |
| **S3** | Cloud Run deployment in `<project-id>` (`us-central1`, `max-instances = 1` in v1), Workload Identity Federation (WIF) deploy workflow, witness key provisioning (Cloud KMS `EC_SIGN_ED25519` adapter or Secret Manager seed per D-2), caller entitlement provisioning, staging smoke test, and the maintainer's manual, irreversible GCS Bucket Lock on `<witness-bucket>`. | Follow-up deploy task; requires maintainer confirmation on D-1, D-2, and D-3. |
