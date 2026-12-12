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
   Run endpoint operated in GCP (`ua-evidence`) that countersigns customer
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
1. Checkpoint head signed        2. Authenticate caller, enforce <= 16 KiB cap,
   offline or range anchored        validate strict JSON & optional hub sig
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
5. Hub stores receipt locally;
   includes anchor/receipt.json
   in exported evidence bundle
        |
        v
6. Auditor runs `ua evidence verify` / `ua-verify` strictly offline (zero network calls)
   against pinned `witness_keys` in `trust.json`
```

### Non-goals

- **Zero knowledge of ledger contents.** The witness never receives event
  payloads, approval receipts, artifact bytes, actor labels, or customer PII.
  It sees only opaque tenant identity, checkpoint hashes/sequence metadata, and
  optional checkpoint signatures.
- **Not a transparency log or RFC 3161 TSA.** The witness does not maintain a
  public Merkle tree (RFC 6962) or issue ASN.1/X.509 RFC 3161 timestamps.
  `manifest.anchor.class` keeps room for additional anchor classes later
  without changing the bundle format.
- **Not a checkpoint custody service.** Customer checkpoint signing keys remain
  operator-held (`docs/evidence-export.md`, Keys). The witness adds an
  independent second party's countersignature and WORM storage record; it never
  replaces customer authorship.
- **Never blocks `ledger::append`.** Consistent with
  `crates/ua-store/src/ledger_anchor.rs`, witness outages or quota errors
  degrade `system_doctor` (`ledger_anchor`) without ever blocking or failing
  local ledger writes.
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
| D-2 | Witness Ed25519 signing-key custody and rotation | Secret Manager-held 32-byte Ed25519 seed mounted into Cloud Run (zeroized on drop) + KMS-encrypted offline backup; overlapping rotation via `witness_key_id` | S1 / S3 |
| D-3 | Caller authentication and anti-abuse controls | Entitlement-bound per-tenant bearer token (or mTLS) + per-tenant rate limits + `<= 16 KiB` body cap | S1 / S3 |

### D-1: 7-year GCS Bucket Lock confirmation

- **Proposal:** Set a `2555`-day (`220752000`-second, ~7-year) retention policy
  on `ua-evidence-anchors-<project-number>`. This exceeds SOC 2 Type II, SOX
  Section 802 (7 years), HIPAA (6 years), and the EU AI Act Art. 19/26
  automatically generated log floor (6 months) with wide margin.
- **WARNING — Irreversible operation:** Applying GCS Bucket Lock
  (`gcloud storage buckets update gs://ua-evidence-anchors-<project-number> --lock-retention-policy`)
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

### D-2: Witness signing-key custody (KMS vs Secret Manager Ed25519 seed vs HSM)

`ua` uses Ed25519 (`ed25519-dalek` with `verify_strict` and small-order key
rejection) across checkpoint signing, bundle signing, and SSH git anchors.

| Option | Pros | Cons |
| --- | --- | --- |
| **A. Secret Manager Ed25519 seed + Cloud Run secret mount (Recommended for S1/S3)** | Exact Ed25519 parity with `ua-verify` (no X.509/ASN.1 or ECDSA code paths); simple zero-dependency signing inside `ua`; fast (~50 us/sig); seed buffer zeroized on drop via `zeroize`; offline backup encrypted under Cloud KMS. | Private seed resides in Cloud Run container memory while running (mitigated by read-only container, minimal IAM, no debug shell, and periodic key rotation). |
| **B. Cloud KMS asymmetric signing** | Private key material never enters Cloud Run memory; HSM-backed (`HSM` protection level) available. | GCP Cloud KMS asymmetric signing supports ECDSA (P-256/P-384) and RSA, not Ed25519; using it would force a second signature algorithm into `ua-verify` and break the pure-Ed25519 verifier invariant. |
| **C. External Ed25519 HSM / PKCS#11 / enclave signer** | Hardware-isolated Ed25519 key material. | Higher operational cost and latency than warranted for Slice S1–S3; can be introduced behind a `WitnessSigner` trait later with zero protocol change. |

- **Recommendation:** Define a small internal `WitnessSigner` trait in Slice S1
  (implementing `key_id(&self) -> &str` and `sign_digest(&self, digest: &[u8; 32]) -> Result<[u8; 64], ...>`),
  backed in Slice S3 by a Secret Manager-mounted 32-byte Ed25519 seed (mode
  `0400`, zeroized on drop) with a KMS-encrypted offline recovery copy.
- **Key rotation and revocation:**
  - Each witness signing key has a stable `witness_key_id` (for example
    `witness-2026-01`) pinned out of band in customer `trust.json` under
    `witness_keys`.
  - Rotation publishes the new public key to customers before switching the
    active Cloud Run secret version; old public keys stay in `trust.json` so
    historical bundles keep verifying.
  - Revocation is authoritative at the verifier (`revoked_witness_key_ids` in
    `trust.json`), matching `docs/evidence-export.md` (Keys).

### D-3: Caller authentication and anti-abuse

Because every accepted request writes an immutable object that cannot be
deleted for 7 years once Bucket Lock is enabled, **unauthenticated or
unthrottled writes are a permanent storage-amplification and billing DoS
vector**.

Before opening the hosted endpoint or locking the bucket, the maintainer must
confirm the caller auth and quota posture:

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
- **Rate limits & object quotas:** Per-tenant token-bucket rate limit (default
  e.g. 60 requests/hour, burst 10) and monthly object cap tied to the tenant's
  plan, enforced **before** calling GCS. A single hub anchoring every 5 minutes
  writes at most ~8,928 objects/month (~4.5 MiB/month); even 1,000 active hubs
  consume < 60 GiB over 7 years if throttled, whereas an unthrottled loop could
  burn millions of Class A operations and terabytes of locked storage.
- **Tenant isolation:** The witness derives `<tenant_hash> = sha256(authenticated_tenant_id)`
  from the **authenticated credential**, never from the request body, so a
  compromised tenant token can only write under its own prefix.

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
  `checkpoint_seq`, `checkpoint_hash`, `witnessed_at`, and `storage` into the
  Ed25519-signed receipt. Offline verification in `ua-verify` never trusts
  `checkpoint_sig_verified` — it independently verifies both the customer's
  checkpoint signature and the witness's countersignature against pinned keys
  in `trust.json`.

### 3.3 Receipt format (`ua.evidence.witness_receipt.v1`)

The response from `POST /v1/anchors/witness` (HTTP `200 OK`) is a strict,
no-float canonical JSON document (`crates/ua-store/src/evidence_bundle/canonical.rs`
rules: object keys sorted by UTF-8 bytes at every depth, compact encoding,
integers only, no floats, RFC 3339 UTC timestamps):

```json
{
  "checkpoint_digest": "4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a",
  "checkpoint_hash": "ef2d127de37b942baad06145e54b0c619a1f22327b2ebbcfbec78f5564afe39d",
  "checkpoint_seq": 4201,
  "format": "ua.evidence.witness_receipt.v1",
  "signature": "<128-char lowercase hex Ed25519 signature>",
  "storage": {
    "bucket": "ua-evidence-anchors-<project-number>",
    "generation": "1765584000123456",
    "object": "v1/<tenant_hash>/4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a.json",
    "provider": "gcs"
  },
  "witness_id": "ua-witness-prod-us-central1",
  "witness_key_id": "witness-2026-01",
  "witnessed_at": "2026-12-12T22:56:57+00:00"
}
```

| Field | Type | Description |
| --- | --- | --- |
| `format` | string | Constant `"ua.evidence.witness_receipt.v1"`. |
| `witness_id` | string | Stable witness instance/service identifier (`[A-Za-z0-9._:-]`, 1–128 chars). |
| `witness_key_id` | string | Identifier of the witness Ed25519 key that produced `signature` (`[A-Za-z0-9._:-]`, 1–128 chars). |
| `witnessed_at` | string | Strict RFC 3339 UTC timestamp (`+00:00` or `Z`, normalized to `+00:00` on emit) recorded by the witness at write time. |
| `checkpoint_digest` | string | 64-char lowercase hex SHA-256 checkpoint digest. |
| `checkpoint_seq` | integer (`i64`) | Bound checkpoint sequence (`seq` for `hub`, `org_row_count` for `org`). |
| `checkpoint_hash` | string | 64-char lowercase hex SHA-256 ledger hash (`hash` for `hub`, `global_head_hash` for `org`). |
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

---

## 4. WORM Storage and Idempotency under `roles/storage.objectCreator`-Only IAM

### 4.1 Provisioned GCP resources (`ua-infra`)

| Resource | Name / configuration | Security property |
| --- | --- | --- |
| GCP project | `ua-evidence` | Dedicated blast-radius isolation from application workloads |
| GCS bucket | `ua-evidence-anchors-<project-number>` (`us-central1`) | Uniform Bucket-Level Access (UBLA), Public Access Prevention (PAP) enforced, Object Versioning enabled, 7-year retention policy (locked manually in S3) |
| Runtime service account | `ua-witness@ua-evidence.iam.gserviceaccount.com` | Granted **`roles/storage.objectCreator` ONLY** on the bucket |

With `roles/storage.objectCreator` ONLY, even a full compromise of the Cloud
Run witness container **cannot**:
- Delete any existing receipt object (`storage.objects.delete` absent, plus
  7-year Bucket Lock).
- Overwrite any existing receipt object (`ifGenerationMatch=0` precondition +
  retention lock).
- List or read any tenant's previously written receipts (`storage.objects.list`
  and `storage.objects.get` absent).

### 4.2 Deterministic object naming and write-once atomicity

Objects are addressed strictly by:

```text
v1/<tenant_hash>/<checkpoint_digest>.json
```

where:
- `<tenant_hash>` is `SHA-256(authenticated_tenant_id)` as 64 lowercase hex
  characters (opaque, fixed-length, impossible to inject `/` or `..`).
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

Because `ua-witness@ua-evidence.iam.gserviceaccount.com` intentionally lacks
`roles/storage.objectViewer`, a retry after a network timeout (where GCS
committed the object on attempt 1, but the hub never received the HTTP `200`
response) hits `412 Precondition Failed` on attempt 2. The witness cannot read
the original `generation` or `witnessed_at` back from GCS.

Three designs exist for handling `412`:

| Approach | How it works | Tradeoff |
| --- | --- | --- |
| **A. Pure stateless `409 Conflict` (`already_witnessed`)** | On GCS `412`, witness immediately returns `409 Conflict` with `{"error": "already_witnessed", "bucket": "...", "object": "..."}`. | Simplest; zero extra state or IAM. Downside: if attempt 1 timed out *after* GCS write, the hub never obtains the signed receipt for that checkpoint digest and must either recover out-of-band or mint a new checkpoint. |
| **B. Bounded receipt cache + `409 Conflict` fallback (Recommended)** | After GCS `200 OK` and signing, the witness caches the signed `ua.evidence.witness_receipt.v1` JSON keyed by `(tenant_hash, checkpoint_digest)` in a bounded in-memory LRU (and optionally a short-TTL private cache store in S3, e.g., 24 h TTL). On GCS `412`, if the cache has the entry **and** `(checkpoint_seq, checkpoint_hash)` matches the request, return the **exact original** signed receipt with `200 OK`. If `(checkpoint_seq, checkpoint_hash)` conflicts, return `409 Conflict` (`checkpoint_conflict`). On cache miss (cold start or TTL expiry), return `409 Conflict` (`already_witnessed`, naming `bucket` and `object`). | Preserves strict `roles/storage.objectCreator`-only IAM on the WORM bucket while making 99.9% of client-timeout retries transparently idempotent and returning the exact same `witnessed_at`, `generation`, and `signature`. Never mints a conflicting second receipt for the same digest. |
| **C. Grant `objectViewer` to the witness SA** | Witness reads the existing object on `412` and re-signs or returns it. | **Rejected.** Violates least privilege: a compromised Cloud Run instance could enumerate or exfiltrate every tenant's historical anchor objects. |

**Recommendation:** Implement **Approach B**.
- Never grant `roles/storage.objectViewer` or `roles/storage.objectAdmin` to
  `ua-witness@ua-evidence.iam.gserviceaccount.com`.
- Never re-sign a second receipt with a new `witnessed_at` or fabricated
  `generation` on `412` — doing so would create two divergent receipts for one
  WORM object and undermine audit reproducibility.
- On `409 Conflict` (`already_witnessed`), the hub stops retrying that request
  (distinguishing permanent `409` from retryable `429`/`5xx`/timeout) and
  records a clear diagnostic in `ledger_anchor_state` so the operator can
  either import the receipt or advance cleanly.

---

## 5. Hub Client Integration and Offline Verification (`#2997` Spec Alignment)

### 5.1 Outbound transport and `ua-ingress` boundary

- **Hub -> Witness:** All hub outbound calls to the witness endpoint route
  exclusively through `ua_ingress::Outbound::pinned` under
  `ua_ingress::policy::LEDGER_ANCHOR` (`crates/ua-ingress/src/policy.rs`),
  confined to the single authorized consumer module
  `crates/ua-tools/src/families/ledger_anchor.rs` (enforced by
  `crates/ua-ingress/tests/ingress_guard.rs`).
- This inherits every `ua-ingress` invariant automatically:
  - `no_proxy` (environment proxy variables ignored).
  - `max_redirects = 0` (credentials never follow redirects).
  - Connect-time DNS classification and post-response peer IP verification
    blocking cloud metadata endpoints (`169.254.169.254` and provider
    IPv4/IPv6/NAT64 equivalents), multicast, unspecified, and reserved ranges.
  - TLS required whenever credentials are attached via `Request::secret_header`
    (`OutboundError::CleartextSecret` refuses plain `http` to any non-loopback
    address).
- **Witness -> GCS (inside `GcsObjectStore`):** Outbound uploads from the
  hosted witness to `https://storage.googleapis.com` likewise route through a
  dedicated strict `ua-ingress` policy (`Schemes::HttpsOnly`,
  `Hosts::Exactly(&["storage.googleapis.com"])`, `Addresses::Public`,
  `max_redirects = 0`, OAuth2 bearer attached via `Request::secret_header`),
  never a raw `reqwest::Client`. On Cloud Run, obtaining the short-lived OAuth2
  access token for `ua-witness@ua-evidence.iam.gserviceaccount.com` uses a
  pluggable `GcsTokenProvider` trait (so tests inject static/mock tokens and
  production Cloud Run isolates the GCE metadata token fetch in a dedicated
  adapter explicitly documented in `ingress_guard.rs` if kept in-process, or
  via an explicit credential source).

### 5.2 Hub anchor state machine (`ua_store::ledger_anchor`)

The hub reuses the atomic state machine in
`crates/ua-store/src/ledger_anchor.rs`:

1. `claim_next_anchor` acquires an exclusive `BEGIN IMMEDIATE` lease
   (`claim_owner`, `claim_expires_at`) on `ledger_anchor_state` and persists
   `pending_record_json` before any network call.
2. On retry after a transient failure (`timeout`, `429`, `5xx`), the hub
   resends the exact pending item verbatim.
3. On success (`200 OK`), `record_published_anchor` records the anchor in
   append-only `ledger_anchors` and resets `consecutive_failures` and
   `last_error`.
4. **Full receipt persistence:** `crates/ua-tools/src/families/ledger_anchor.rs`
   currently truncates `ledger_anchors.sink_receipt` to 200 characters for
   generic sink short IDs. A signed `ua.evidence.witness_receipt.v1` JSON
   receipt is ~600–900 bytes and must be preserved byte-for-byte for bundle
   export. Slice S2 therefore adds an append-only `evidence_witness_receipt`
   table (protected by `BEFORE UPDATE` / `BEFORE DELETE` / `no_replace`
   triggers matching `evidence_checkpoint`) keyed by `checkpoint_digest`, storing
   the full canonical signed receipt JSON alongside its `witness_id`,
   `witness_key_id`, `witnessed_at`, and `receipt_sha256`.
5. **Recovery:** If a pending anchor receives a permanent `4xx` rejection (e.g.
   `422` or `409 already_witnessed` after cache expiry), operators retain the
   existing audited recovery path: `ua evidence anchor --discard-pending --reason "<why>"`
   (`discard_pending_anchor`), which clears `pending_record_json` and atomically
   appends `evidence.anchor.pending_discarded` to `event_log`.

### 5.3 Alignment with `#2997` (`spec/evidence/SPEC.md` §7 & `crates/ua-verify`)

Slice S2 extends the bundle anchor mechanism (`docs/evidence-export.md` S6,
`crates/ua-store/src/evidence_bundle/anchor.rs`, `spec/evidence/SPEC.md` §7,
and the standalone `crates/ua-verify` crate introduced by `#349`) with a second
anchor class while preserving strict fail-closed behavior for all unknown
classes.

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

Extend `--trust-file` (`BundleVerifyTrust`) with optional additive fields
(keeping `#[serde(deny_unknown_fields)]` on every struct):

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

CLI flags `--witness-key <64-hex>` and `--witness-key-id <id>` (and optional
`--revoked-witness-key-id <id>`) mirror `--anchor-key` / `--anchor-key-id`.

#### Offline verification rules and exit codes

Verification runs strictly offline with zero network calls and preserves
`ua-verify`'s existing fail-closed rule for unknown anchor classes:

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
  `(checkpoint_digest, checkpoint_seq, checkpoint_hash)`, asserted
  `witnessed_at`, and recorded the WORM storage coordinates `storage`.
- **Does not prove offline:** That the referenced GCS object still exists or
  that Bucket Lock is enforced on `ua-evidence-anchors-<project-number>`. An
  auditor seeking WORM storage confirmation inspects the GCS bucket policy
  (`retentionPolicy.isLocked == true`) and object metadata (`generation`,
  `timeCreated`) out of band using the `storage` coordinates in the receipt.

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
   object, generation: <sha256_prefix_or_inode_gen> }`, mapping
   `ErrorKind::AlreadyExists` to `StoreError::AlreadyExists`.
3. **`MemoryReceiptStore`** — Deterministic in-memory fake bucket for unit,
   property, and HTTP integration tests (including fault injection for
   timeout-after-write and `412` idempotency tests).

### 6.2 Delivery slices

| Slice | Scope | Dependencies / gates |
| --- | --- | --- |
| **S0 (this PR)** | Design document (`docs/anchor-witness.md`) and upfront maintainer decision checklist (D-1, D-2, D-3). | Docs-only review; zero code changes. |
| **S1** | `ReceiptStore` trait (`GcsObjectStore`, `LocalDirReceiptStore`, `MemoryReceiptStore`), `witness` Cargo feature flag (off by default), `POST /v1/anchors/witness` route, auth + 16 KiB body cap + rate limiting, Ed25519 countersigning (`WitnessSigner`), bounded receipt cache + `412 -> 200 / 409` handling, and end-to-end local fake-bucket integration tests. | Maintainer confirmation on D-2 / D-3; satisfies `#3001` implementation acceptance criteria. |
| **S2** | `witness_countersig_ed25519` anchor class in `ua-store`, `spec/evidence/SPEC.md` §7 update, standalone `crates/ua-verify` support + pinned `witness_keys` in `trust.json`, append-only `evidence_witness_receipt` table + `ua evidence export --witness-receipt`, and positive/negative test vectors. | Lands after `#349` (`ua-verify` / `spec/evidence/SPEC.md`) merges. |
| **S3** | Cloud Run deployment in `ua-evidence` (`us-central1`), Workload Identity Federation (WIF) deploy workflow, maintainer witness key ceremony, caller entitlement provisioning, staging smoke test, and the maintainer's manual, irreversible GCS Bucket Lock on `ua-evidence-anchors-<project-number>`. | Follow-up deploy task; requires maintainer confirmation on D-1. |
