# Evidence Bundle Format v4 & Unified Offline Verifier Design

- **Status:** Approved Slice 0 architecture design (architecture review rulings folded into §3–§8; S1–S4 each require individual red-tier review and maintainer exact-head approval)
- **Baseline:** `ua-rust` commit `9cfe1427` (`spec/evidence/SPEC.md` v1.0)
- **Scope:** Additive bundle format `ua.evidence.bundle.v4` (DSSE v1.0 envelope, in-toto Statement v1, RFC 8785 JCS, optional RFC 6962 Merkle checkpoints per `draft-sharif-agent-audit-trail-09`, optional off-by-default Sigstore/Rekor & RFC 3161 anchor extensions) and single-verifier unification onto `crates/ua-verify`.
- **Classification:** Red tier (evidence format, cryptographic canonicalization, verification semantics, and crate boundary rules).

---

## 1. Non-Negotiable Constraints

1. **Strict immutability of shipped `v1`, `v2`, and `v3` formats.**
   `ua.evidence.bundle.v1`, `ua.evidence.bundle.v2`, `ua.evidence.bundle.v3`, and `ua.evidence.checkpoint.v1` MUST NOT change in byte layout, canonicalization, digest calculation, signature scheme, or verification rules. Format `ua.evidence.bundle.v4` is strictly additive beside `v1`–`v3`. All 80 existing test vectors in `spec/evidence/vectors/expected.json`, all 157 tests in `crates/ua-store/tests/it/evidence_bundle.rs`, and all 7 async tests in `crates/ua-tools/tests/it/computation_bundle_v3.rs` MUST continue to pass unchanged.
2. **Offline verifiability with zero database and zero network access.**
   Standalone bundle verification (`ua-verify` and `ua evidence verify --bundle`) MUST operate purely on a bundle directory plus verifier-supplied out-of-band trust inputs. It MUST NEVER open or create a SQLite database or make network calls.
3. **External transparency logs and TSAs are optional and off by default.**
   Sigstore/Rekor anchoring and RFC 3161 timestamping are strictly optional extensions, disabled by default. Offline verification of those receipts uses only verifier-pinned trust roots. Automated tests, CI suites, and documentation examples MUST make zero submissions to public Rekor, Fulcio, or any external network service (all tests use local synthetic offline fixtures).
4. **Single unified offline verifier.**
   Eliminate the ~5.6k-line / ~4.1k-line verifier duplication between `crates/ua-store/src/evidence_bundle/verify.rs` and `crates/ua-verify/src/`. Every offline bundle verification entry point (`ua-verify`, `ua evidence verify --bundle`, `ua evidence sign --bundle`, and compliance pack evaluation) MUST delegate to `ua-verify`. `ua-store` retains ONLY live hub-ledger comparisons against SQLite (`verify_checkpoint_with` and `verify_anchors`).
5. **Crate isolation & honest `NOT_CHECKED` reporting.**
   `crates/ua-verify` MUST depend on zero workspace crates (no `ua-store`, `ua-core`, `ua-tools`, `ua-server`, `rusqlite`, `reqwest`, or `tokio`) so it remains independently auditable and publishable. Every verdict MUST explicitly list in `not_checked` every check not performed in that run — both unexercised extended checks and inherent offline limits (such as live hub-ledger comparison and post-checkpoint truncation).
6. **Zero weakening of attested computation, tamper, and ordering invariants.**
   All hub-side `receipt -> verdict` linkage checks, definition hash bindings, tamper refusals, and sequence/ordering checks carried by `v1`–`v3` MUST apply with equal or stronger guarantees to `v4`.
7. **Standard ecosystem interoperability.**
   A signed `v4` bundle MUST be verifiable both by `ua-verify` and by standard `cosign` (`cosign verify-blob-attestation` in offline key mode) and `in-toto` / DSSE tooling using the same Ed25519 public key.
8. **Red-tier governance.**
   Changes to bundle format, canonicalization, verifier semantics, `crates/ua-verify/tests/it/boundary.rs`, and `spec/evidence/SPEC.md` require architecture review and explicit maintainer approval on the target revision before landing.

---

## 2. Current-State Inventory (Baseline `b89f7faa`)

### 2.1 Offline Verification & Bundle Modules

| File | Lines | Role & Key Symbols (`file:line`) | Duplication Status |
|---|---:|---|---|
| `crates/ua-store/src/evidence_bundle/verify.rs` | 5,661 | Reference offline verifier (zero SQLite). Runs Core Checks 1–8b + Extended Checks 9, 10, 10b, 11, 12 (`verify_bundle_dir_with_limits` at `:980`, Check 1 `:1053`, Check 2 `:1222`, Check 3 `:1267`, Check 3b `:1294`, Check 12 `:1487`, Check 10 `:1584`, Checks 4/6/11 `:1707`, Check 5 `:1962`, Check 9 `:2004`, Check 10b `:2022`, `verify_hub_chain` `:2192`, `verify_org_chain` `:2546`, `verify_receipts_and_cross_links` `:3160`, Check 7/8b `:3245`, Check 8a `:3862`, `verify_artifact_traces` `:4181`, `verify_evidence_rows` `:4689`, `verify_computations` `:4866`, `load_verified_hub_cross_check` `:922`). | **Duplicated core (~3k lines); to be replaced by thin adapter over `ua-verify`.** |
| `crates/ua-store/src/evidence_bundle/anchor.rs` | 1,012 | S6 `git_commit_ssh` anchor parser/verifier (`anchor_class` `:103` through `check_git_anchor` `:591`; RFC 3161 noted as unimplemented/reserved at `:22–24`). | **Verbatim duplicate of `ua-verify/src/anchor.rs`; to be deleted.** |
| `crates/ua-store/src/evidence_bundle/canonical.rs` | 129 | Bundle canonical JSON (`to_canonical_bytes` `:42`, UTF-8 byte key sort `:83`, floats refused `:62`), `sha256_hex`, `org_chain_fold`. | **Duplicate of `ua-verify/src/canonical.rs`; delegate to `ua-verify`.** |
| `crates/ua-store/src/evidence_bundle/mod.rs` | 1,445 | Format constants `BUNDLE_FORMAT_V1/V2/V3` (`:64–83`), `REQUIRED_BUNDLE_FILES[_V3]` (`:146–171`), `PolicyTimeline` (`:219–364`), `is_evidence_channel` (`:195–201`), bundle structs. | Model structs shared/duplicated with `ua-verify/src/model.rs`. |
| `crates/ua-store/src/evidence_bundle/export.rs` | 2,864 | Deterministic exporter (`compute_org_window_checkpoint` `:134`, `export_bundle` `:320`, `export_org_bundle_in_memory` `:371`, `export_bundle_anchored` `:514`, `assemble_bundle_files` `:606–965`, `collect_computation_definitions` `:2451`). | Exporter stays in `ua-store`; extended for additive `v4`. |
| `crates/ua-store/src/evidence_bundle/egress.rs` | 1,715 | Single egress filter & backstop secret/private scanner (`EgressFilter`, `WithheldReport`, `parse_strict_json`, `find_forbidden_in_*`). Depends on `unicode-normalization`. | Stays in `ua-store`; injected into `ua-verify` via `EgressPolicy` hook. |
| `crates/ua-store/src/evidence_bundle/export_schema.rs` | 1,581 | Hub channel egress allow-list (`CHANNEL_RULES`, `FieldType`, `Disposition::Export`). Guarded by `every_hub_channel_is_classified_for_egress`. | Stays in `ua-store`; avoids coupling `ua-verify` to hub channels. |
| `crates/ua-store/src/evidence_bundle/snapshot.rs` | 1,295 | Append-only `evidence_export_snapshot` SQLite freeze tables for deterministic re-export. | Stays in `ua-store` (SQLite). |
| **Subtotal `ua-store/src/evidence_bundle/`** | **15,702** | | |

### 2.2 Standalone Verifier Crate (`crates/ua-verify`)

| File | Lines | Role & Key Symbols (`file:line`) |
|---|---:|---|
| `crates/ua-verify/Cargo.toml` | 27 | Zero workspace deps; 8 normal deps (`serde`, `serde_json`, `sha2`, `sha1`, `hex`, `base64`, `ed25519-dalek`, `jiff`), 1 dev dep (`tempfile`). |
| `crates/ua-verify/src/lib.rs` | 30 | Public API (`verify_bundle`, `verify_bundle_with_limits`, `NOT_CHECKED`, `SPEC_VERSION = "1.0"`, `handoff`). |
| `crates/ua-verify/src/main.rs` | 139 | Standalone CLI (`ua-verify <bundle_dir>` and `--handoff-target`/`--handoff-receipt`). |
| `crates/ua-verify/src/model.rs` | 535 | Spec §2–§4 structs (`BUNDLE_FORMAT_V1/V2/V3` `:14–19`, `CHECKPOINT_FORMAT` `:23`, `Counts`, `Manifest`, `Event`, `Checkpoint`, `Receipt`). |
| `crates/ua-verify/src/canonical.rs` | 411 | Bundle canonical JSON (`write_canonical` `:39–75`), ledger hash form (`py_json_str` `:78`, `entry_hash` `:144`), strict JSON parser (`:184`), RFC 3339 helpers (`:275–350`). |
| `crates/ua-verify/src/anchor.rs` | 643 | S6 `git_commit_ssh` anchor verifier (`:104–591`; RFC 3161 noted at `:23–25`). |
| `crates/ua-verify/src/handoff.rs` | 255 | Detached `ua.handoff.v1`/`v2` verifier (`verify_handoff` `:116`; accepts `v2 \| v3` at `:172`). |
| `crates/ua-verify/src/verify.rs` | 2,104 | Spec §9 core verifier; `NOT_CHECKED` 9-entry constant (`:32–42`); `verify_bundle` (`:301`); `verify_bundle_with_limits` (`:306`). |
| `crates/ua-verify/tests/it/boundary.rs` | 62 | Enforces `ua_verify_depends_on_no_workspace_crate` (`:30–46`) and `no_workspace_crate_depends_on_ua_verify` (`:49–61`). |
| `crates/ua-verify/tests/{vectors,handoff,edges}.rs` | 2,252 | Vector conformance (`1,710` lines), handoff (`465` lines), edge cases (`77` lines). |
| **Subtotal `ua-verify/src/`** | **4,117** | **(6,431 lines including `tests/`)** |

### 2.3 Hub Live-Ledger, CLI, Tools, Specs, and Tests

| File | Lines | Role & Key Symbols (`file:line`) |
|---|---:|---|
| `crates/ua-store/src/evidence.rs` | 2,630 | `evidence_key` and `evidence_checkpoint` SQLite tables + immutability triggers (`:58–246`), `key_{add,retire,revoke}`, `checkpoint_{write,attach}`, live DB checkpoint verifier `verify_checkpoint_with` (`:1080`). |
| `crates/ua-store/src/ledger.rs` | 1,875 | Append-only `event_log` hash chain (`hash_v = 1` and `2`, `py_json_str`). |
| `crates/ua-store/src/ledger_anchor.rs` | 1,614 | Off-box hashes-only range anchor tables (`ledger_anchors`, `ledger_anchor_state`) and live DB range verifier `verify_anchors`. |
| `crates/ua-core/src/canonical.rs` | 140 | Hub internal canonical JSON; explicitly documents (`:8–10`) that it is **not** RFC 8785 JCS. |
| `crates/ua-cli/src/ops/evidence.rs` | 1,733 | CLI commands: `key-*`, `checkpoint`, `export` (`:423`), `sign` (`:458`, `run_sign_bundle` `:997`), `attach` (`:469`), `verify` (`:475`, `run_verify_bundle` `:671`), `anchor` (`:546`), `verify-anchor` (`:593`). |
| `crates/ua-tools/src/families/compliance_packs.rs` | 790 | Offline compliance evaluator; calls `verify_bundle_dir` at `:439`. Must be migrated with verifier unification. |
| `crates/ua-tools/src/families/evidence.rs` | — | MCP `evidence_bundle_export` (`:1254`). |
| `spec/evidence/SPEC.md` & `HANDOFF.md` | 799 / 100 | Open bundle spec v1.0 (`v1`–`v3`, `checkpoint.v1`, §11 boundary rule) and handoff spec. |
| `spec/evidence/vectors/expected.json` | 80 vecs | 12 exit-0 (`valid-*`), 59 exit-1 (refused), 9 exit-2 (cannot verify). |
| `docs/evidence-export.md` & `docs/attested-computations.md` | 1,490 / 301 | Design docs for Checks 1–12 and Check 10b (`v3` computations). |
| `crates/ua-store/tests/{evidence_bundle,spec_vectors}.rs` | 15,069 / 80 | 157 bundle/egress/SoD/anchor/snapshot tests + spec vector parity test (with 2 `EXTENDED_FIRST` overrides at `spec_vectors.rs:39–49`). |
| `crates/ua-tools/tests/it/computation_bundle_v3.rs` | 1,129 | 7 async end-to-end tests covering Check 10b (`receipt -> verdict`, definition tamper, ordering, redacted stubs, authentic failures). |

---

## 3. Format `ua.evidence.bundle.v4` Specification

### 3.1 Non-Circular Dependency DAG & Directory Layout

A `v4` bundle preserves the directory model of `v1`–`v3` while replacing the bespoke raw-digest signature (`manifest.sig`) with a standard DSSE v1.0 envelope (`attestation.dsse.json`) wrapping an in-toto Statement v1, upgrading bundle JSON serialization to RFC 8785 JCS, and supporting optional RFC 6962 Merkle checkpoints and anchors without circular hash dependencies:

```text
Layer 1 (Content files — hashed in manifest.files AND listed in in-toto subject):
  ledger/events.jsonl            # required; JCS canonical JSON per line (\n)
  ledger/checkpoint.json         # required; ua.evidence.checkpoint.v1 (unchanged)
  ledger/merkle.json             # optional; RFC 6962 MTH + proofs (ua.evidence.merkle.v1)
  approvals/<id>.json            # per resolved approval; JCS canonical JSON
  evidence/rows.jsonl            # required; JCS canonical JSON per line (\n)
  policy/revisions.json          # required; JCS canonical JSON
  artifacts/index.json           # required; JCS canonical JSON
  computations/definitions.json  # required; JCS canonical JSON ([] when none)
  withheld.json                  # required; JCS canonical JSON
  anchor/commit                  # optional; raw git commit object (git_commit_ssh, binds checkpoint.digest)
  anchor/tsa.tsr                 # optional; DER RFC 3161 TimeStampResp (rfc3161_tsa, binds checkpoint.digest)

Layer 2 (Manifest — JCS canonical JSON; hashed as primary subject in in-toto statement):
  manifest.json                  # required; format = "ua.evidence.bundle.v4"; NOT in manifest.files

Layer 3 (Authorship envelope — offline Ed25519 DSSE signature over Layer 1 + Layer 2):
  attestation.dsse.json          # required for authorship; replaces manifest.sig; NOT in manifest.files

Layer 4 (Post-signing transparency receipt & unhashed metadata — NOT in manifest.files):
  anchor/rekor.sigstore.json     # optional, off by default; offline Sigstore bundle for attestation.dsse.json
  producer.json                  # optional; informational only, never hashed, never evidence
```

**Strict layout rules for `v4`:**
- `manifest.sig` MUST NOT be listed in `manifest.files` and is ignored/warned if present on disk; authorship in `v4` is established solely by `attestation.dsse.json` (eliminating dual-signature confusion and algorithm downgrade). Absence of `attestation.dsse.json` produces `unsigned_bundle` (exit `2`, held back — identical to missing `manifest.sig` in `v1`–`v3`).
- `ledger/merkle.json` is permitted in `manifest.files` in `v4` **if and only if** `manifest.merkle` is present (and forbidden in `v1`–`v3` as `unexpected_bundle_file`).
- `anchor/tsa.tsr` is permitted in `manifest.files` in `v4` **if and only if** `manifest.anchor.class == "rfc3161_tsa"` (and forbidden in `v1`–`v3`).
- `anchor/rekor.sigstore.json` is a post-signing sidecar binding `attestation.dsse.json`; it MUST NOT appear in `manifest.files` (which would create a hash cycle). When present on disk and verification is requested with a pinned Sigstore trusted root, the verifier validates it against `attestation.dsse.json`.
- Symlink refusal, non-regular file refusal, depth cap (`16`), entry cap (`100,000`), per-file cap (`64 MiB`), and total bundle cap (`256 MiB`) are unchanged.

### 3.2 RFC 8785 JCS Canonicalization & Pinned Test Vectors

#### Scope Split (Critical Invariant)
- **`v1`, `v2`, `v3` bundle files** continue using `SPEC.md §1.2` bundle canonical JSON (UTF-8 byte sort). **Never modified.**
- **Ledger row hashes (`entry_hash` under `hash_v = 1 | 2`) and `ua.evidence.checkpoint.v1` digests** continue using `SPEC.md §1.3` ledger hash form (`ensure_ascii=True` Python-compatible JSON) inside `v4` bundles as well, because `event_log` rows and `evidence_checkpoint` rows are immutable ledger history.
- **`v4` bundle files, `v4` manifest digest, `v4` receipt IDs, `v4` in-toto Statement payload bytes, and `v4` RFC 6962 Merkle leaf preimages** use **RFC 8785 (JCS)**.

#### Normative RFC 8785 Rules & Why v1–v3 Canonical JSON Differs
1. **Object key ordering (RFC 8785 §3.2.3):** Keys MUST be sorted lexicographically by **UTF-16 code units** (unsigned 16-bit sequence from `str::encode_utf16()`), NOT UTF-8 bytes / Unicode scalar values.
   - *Concrete divergence from `v1`–`v3`:* `U+1F600` (UTF-16 surrogate pair `0xD83D 0xDE00`) sorts **before** `U+FB33` (`0xFB33`) under RFC 8785, whereas `v1`–`v3` UTF-8 byte sort places `U+FB33` before `U+1F600`.
2. **Whitespace & string escaping (RFC 8785 §3.2.2.2):** No whitespace between tokens. Escape `"` (`\"`), `\` (`\\`), `U+0008` (`\b`), `U+0009` (`\t`), `U+000A` (`\n`), `U+000C` (`\f`), `U+000D` (`\r`), and all other `U+0000..U+001F` as lowercase `\u00xx`. All other characters (`U+0020..U+10FFFF`, including `/`) emit as unescaped UTF-8.
3. **Numbers (RFC 8785 §3.2.2.3) + UA v4 Schema Constraint (Integer-Only JCS):**
   - `ua_verify::jcs` implements **RFC 8785 for the `v4` schema (safe integers; floats refused)** with zero new dependencies (no `ryu-js`, keeping `ALLOWED_NORMAL` pinned at the exact 8 crates).
   - **UA v4 bundle schema rule:** All numeric fields in `v4` manifests, receipts, checkpoints, Merkle metadata, and in-toto statements MUST be integers within the IEEE 754 safe integer range `[-(2^53 - 1), 2^53 - 1]` (`|n| <= 9007199254740991`). Any JSON floating-point number (including `-0.0`, fractional values, or scientific floats) is refused with a named reason (`unsupported_json_float`, exit `1`), preserving `SPEC.md §1.2` rule 3 while guaranteeing byte-identical RFC 8785 JCS across Rust, Go, JavaScript, and Python. Generic float serialization (`ryu-js`) will only be added later if generic JCS beyond `v4` schemas is needed.
4. **Strict JSON parsing & v4 file canonicality:** Duplicate object keys and trailing tokens remain refused (`SPEC.md §1.4`). Optional fields are omitted when absent; nullable fields are serialized as `null`. For `v4` bundles, `manifest.json` and every listed structured `.json`/`.jsonl` file in `manifest.files` MUST match its RFC 8785 safe-integer JCS bytes verbatim (with every non-empty `.jsonl` file LF-only and ending in a trailing `\n`, `bundle_not_canonical_jcs` / `integer_out_of_safe_range` / `unsupported_json_float`, exit `1`); opaque `anchor/commit` and unhashed informational `producer.json` are explicitly excluded from JCS enforcement.

#### Pinned Deterministic JCS Test Vectors
Every JCS implementation and verifier build MUST reproduce these exact UTF-8 outputs and SHA-256 digests (floats are refused with `unsupported_json_float` and excluded from the required vector set):

| Vector | Description | Canonical JCS Output (UTF-8) | SHA-256 (lowercase hex) |
|---|---|---|---|
| `jcs-utf16-order` | RFC 8785 §3.2.3 UTF-16 code-unit sort (`\r` < `1` < `\u0080` < `€` < `😀` < `\ufb33`) | `{"\r":"Carriage Return","1":"One","<U+0080>":"Control","€":"Euro Sign","😀":"Emoji: Grinning Face","דּ":"Hebrew Letter Dalet With Dagesh"}` | `63535070bbef204fe5f11dbf7cc0bb43e75c13a4fb5c98edc194f2452de010d1` |
| `jcs-nested-basic` | Nested object/array, unescaped `/`, zero, bool, null | `{"a":[1,true,null,"x/y"],"b":0,"z":{"k":"v"}}` | `eb7e8800efc3a4d8fd6a6182b91ea1adfad1bc0511e28090acb01d9881058238` |

### 3.3 `manifest.json` Schema (`v4`)

`manifest.json` extends the `v3` schema additively (strict `deny_unknown_fields`):

```json
{
  "anchor": { "class": "git_commit_ssh", "commit": "...", "object_format": "sha1", "ref": "..." },
  "artifact_content": "hash_only",
  "canonicalization": "rfc8785-jcs",
  "class": "hub",
  "counts": {
    "approvals": 1,
    "artifacts": 1,
    "computation_definitions": 0,
    "events": 14,
    "evidence_rows": 9,
    "policy_revisions": 2,
    "redacted_events": 0,
    "unhashed_legacy_prefix": 0,
    "withheld_total": 5
  },
  "digest": "<64 lowercase hex: SHA-256(JCS(manifest without digest))>",
  "files": {
    "approvals/10.json": "<sha256>",
    "artifacts/index.json": "<sha256>",
    "computations/definitions.json": "<sha256>",
    "evidence/rows.jsonl": "<sha256>",
    "ledger/checkpoint.json": "<sha256>",
    "ledger/events.jsonl": "<sha256>",
    "ledger/merkle.json": "<sha256>",
    "policy/revisions.json": "<sha256>",
    "withheld.json": "<sha256>"
  },
  "format": "ua.evidence.bundle.v4",
  "merkle": {
    "algorithm": "rfc6962-sha256",
    "file": "ledger/merkle.json",
    "leaf_canonicalization": "rfc8785-jcs",
    "root_hash": "<64 lowercase hex>",
    "tree_size": 14
  },
  "org_id": null,
  "window": {
    "end": "2026-11-29T12:29:04Z",
    "start": "2026-11-29T12:29:04Z"
  }
}
```

- `canonicalization`: required in `v4`, MUST be `"rfc8785-jcs"` (forbidden in `v1`–`v3`).
- `counts.computation_definitions`: required in `v4` (same rule as `v3`).
- `merkle`: optional in `v4` (omitted when Merkle checkpointing is not enabled; forbidden in `v1`–`v3`). When present, `manifest.files` MUST contain `"ledger/merkle.json"`.
- `digest`: `SHA-256(JCS(manifest without "digest"))` over the materialized struct (`anchor` and `merkle` omitted when absent).

### 3.4 in-toto Statement v1 & Typed `ua` Predicate

The signed payload inside `attestation.dsse.json` is the **RFC 8785 JCS** encoding of an in-toto Statement v1 (`https://in-toto.io/Statement/v1`):

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "predicate": {
    "anchor": { "...optional mirror of manifest.anchor..." },
    "artifact_content": "hash_only",
    "canonicalization": "rfc8785-jcs",
    "checkpoint": {
      "checkpoint_id": "cp-...",
      "class": "hub",
      "digest": "<64 hex: checkpoint.v1 digest>",
      "format": "ua.evidence.checkpoint.v1",
      "hash": "<64 hex or omitted for org>",
      "key_id": "k-1",
      "org_id": null,
      "seq": 14,
      "signed_at": "2026-11-29T12:29:04Z"
    },
    "class": "hub",
    "counts": {
      "approvals": 1,
      "artifacts": 1,
      "computation_definitions": 0,
      "events": 14,
      "evidence_rows": 9,
      "policy_revisions": 2,
      "redacted_events": 0,
      "unhashed_legacy_prefix": 0,
      "withheld_total": 5
    },
    "format": "ua.evidence.bundle.v4",
    "manifest_digest": "<64 hex: manifest.digest>",
    "merkle": {
      "algorithm": "rfc6962-sha256",
      "epoch_id": "<optional UUIDv4 / ULID>",
      "file": "ledger/merkle.json",
      "leaf_canonicalization": "rfc8785-jcs",
      "root_hash": "<64 hex>",
      "tree_size": 14
    },
    "org_id": null,
    "window": {
      "end": "2026-11-29T12:29:04Z",
      "start": "2026-11-29T12:29:04Z"
    }
  },
  "predicateType": "https://anonb3ll.dev/evidence/bundle/v4",
  "subject": [
    {
      "digest": { "sha256": "<SHA-256 of raw manifest.json bytes on disk>" },
      "name": "manifest.json"
    },
    {
      "digest": { "sha256": "<SHA-256 of approvals/10.json>" },
      "name": "approvals/10.json"
    }
  ]
}
```

**Binding invariants enforced by `ua-verify` on the Statement:**
1. `_type` MUST equal `"https://in-toto.io/Statement/v1"` (`invalid_attestation_statement`, exit `1`).
2. `predicateType` MUST equal `"https://anonb3ll.dev/evidence/bundle/v4"` (settled URI under the project's live site — immutable for `v4`; `unsupported_predicate_type` exit `2` if unknown URI with valid signature; `invalid_attestation_statement` exit `1` if malformed).
3. `subject` MUST contain:
   - Exact entry for `"manifest.json"` whose `digest.sha256` equals `SHA-256(raw manifest.json bytes)` (`attestation_subject_mismatch`, exit `1`).
   - Exact 1-to-1 bijection with every `(path, sha256)` entry in `manifest.files`, sorted by `name`, with no duplicate `name` and no unlisted entries (`attestation_subject_mismatch`, exit `1`).
4. Every field in `predicate` (`format`, `canonicalization`, `class`, `org_id`, `artifact_content`, `manifest_digest`, `window`, `counts`, `merkle`, `anchor`, and `checkpoint` summary) MUST match `manifest.json` and `ledger/checkpoint.json` identically (`attestation_predicate_mismatch`, exit `1`).
5. The raw decoded `payload` bytes MUST equal `JCS(parsed_statement)` byte-for-byte (`attestation_not_canonical_jcs`, exit `1`) — guaranteeing deterministic signing and eliminating non-canonical payload malleability.

### 3.5 DSSE Envelope, PAE Signing, `keyid`, and `cosign` / `in-toto` Interop

`attestation.dsse.json` is a standard **DSSE v1.0** envelope (written in JCS):

```json
{
  "payload": "<RFC 4648 standard base64 (with padding) of JCS(in-toto Statement v1)>",
  "payloadType": "application/vnd.in-toto+json",
  "signatures": [
    {
      "keyid": "<checkpoint.key_id>",
      "sig": "<RFC 4648 standard base64 (with padding) of 64-byte Ed25519 signature>"
    }
  ]
}
```

#### Pre-Authentication Encoding (PAE)
Per DSSE v1.0, the signed message bytes are:

```text
PAE(type, body) = "DSSEv1 " || dec(len(type)) || " " || type || " " || dec(len(body)) || " " || body
```

where `len(type)` and `len(body)` are ASCII decimal byte lengths (`type = "application/vnd.in-toto+json"`, `len(type) = 28`; `body` is the **decoded** UTF-8 JCS bytes of the in-toto Statement, NOT the base64 string).

- **Pinned PAE Test Vector:**
  - `type`: `application/vnd.in-toto+json` (28 bytes)
  - `body`: `{"_type":"https://in-toto.io/Statement/v1"}` (43 bytes)
  - `PAE`: `DSSEv1 28 application/vnd.in-toto+json 43 {"_type":"https://in-toto.io/Statement/v1"}`
  - `SHA-256(PAE)`: `57dd565335c70baa2e9fc48a46e80907434e3c6ea2342ef806dad983891349cd`

#### Ed25519 Signing Rule (PureEdDSA — Critical Interop Detail)
- **Unlike `v1`–`v3` `manifest.sig`** (which signs the raw 32-byte `SHA-256(manifest)`), **DSSE v1.0 with Ed25519 signs the raw `PAE(payloadType, body)` bytes directly using RFC 8032 PureEdDSA** (`ed25519_dalek::SigningKey::sign(&pae)` and strict verification `VerifyingKey::verify_strict(&pae, &sig)`). This is required for compatibility with `cosign`, `in-toto`, and `dsse` Go/Python/Rust libraries.
- `payload` and `signatures[i].sig` MUST decode cleanly under strict RFC 4648 standard Base64 (no embedded whitespace, canonical padding); decoded `sig` length MUST be 64 bytes (`invalid_manifest_signature`, exit `1`).
- `signatures` MUST be non-empty. Duplicate `keyid` entries in `signatures` are refused (`invalid_manifest_signature`, exit `1`).
- **Key identity (`keyid`) and trust matching:**
  - `ua evidence sign --bundle` sets `keyid = checkpoint.key_id`.
  - When `--anchor-key-id` / `--anchor-key` is pinned, the verifier requires an entry matching `checkpoint.key_id == anchor.key_id` (else `key_mismatch`, exit `1`) and verifies its PureEdDSA signature strictly over `PAE`.
  - When a `TrustFile` is supplied, the verifier looks up `checkpoint.key_id` in `signatures` and checks revocation (`key_revoked`, exit `2` held back), presence (`unknown_key`, exit `2` held back), and strict Ed25519 verification (`invalid_manifest_signature`, exit `1`).
  - Additional co-signatures (e.g. a witness or secondary auditor key) MAY appear in `signatures[]`; any co-signature whose `keyid` is in `revoked_key_ids` is reported, and any malformed base64/length in any entry refuses with `invalid_manifest_signature` (exit `1`).

#### `cosign` and `in-toto` Offline Interoperability
Because `ua` stores Ed25519 public keys as 64-char hex while `cosign` / OpenSSL expect SPKI PEM, the SPKI DER encoding of any 32-byte Ed25519 public key is a fixed 12-byte ASN.1 header (`30 2a 30 05 06 03 2b 65 70 03 21 00`, OID `1.3.101.112`) concatenated with the 32 raw public key bytes (zero ASN.1 crate dependency required).

`ua evidence key-export-pem` exports the pinned key as `operator.pub.pem`. `attestation.dsse.json` and `operator.pub.pem` are built to the DSSE v1.0, in-toto Statement v1, and RFC 8410 Ed25519 SPKI formats (verified by independent pure-Rust format tests; **not yet tested directly with the `cosign` binary**):

```sh
# Verify the manifest (or any individual listed file, e.g. ledger/events.jsonl) offline:
cosign verify-blob-attestation \
  --signature bundle/attestation.dsse.json \
  --key operator.pub.pem \
  --type https://anonb3ll.dev/evidence/bundle/v4 \
  --insecure-ignore-tlog \
  --insecure-ignore-sct \
  bundle/manifest.json
```

(The `--insecure-ignore-tlog --insecure-ignore-sct` flags explicitly instruct `cosign` to operate offline without querying public Rekor/Fulcio. When an optional off-by-default Sigstore bundle is present, `cosign verify-blob-attestation --bundle bundle/anchor/rekor.sigstore.json --trusted-root root.json ...` can verify offline against that root.)

---

## 4. RFC 6962 Merkle Checkpoints & Optional Anchors

### 4.1 RFC 6962 Merkle Tree Construction (`draft-sharif-agent-audit-trail-09`)

When Merkle checkpointing is enabled on a `v4` export, the exporter builds an RFC 6962 §2.1 binary Merkle hash tree over the ordered exported ledger rows `events[0..n]` (`ledger/events.jsonl`):

- **Leaf preimage `d(i)`:** Exact UTF-8 bytes of `JCS(events[i])` (the exported row object as written in `ledger/events.jsonl`, including redacted stubs in their exact exported form so every row in the window is committed in sequence order without altering `entry_hash`).
- **Domain-separated RFC 6962 §2.1 hashes:**
  - Empty tree (`n = 0`): `MTH({}) = SHA-256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855`
  - Single leaf (`n = 1`): `MTH({d(0)}) = SHA-256(0x00 || d(0))`
  - Internal node (`n > 1`), with `k` = largest power of two strictly less than `n` (`k = 1 << (63 - (n - 1).leading_zeros())`):
    `MTH(D[n]) = SHA-256(0x01 || MTH(D[0..k]) || MTH(D[k..n]))`

**Pinned RFC 6962 MTH Test Vectors** (leaves `d0 = "a"`, `d1 = "b"`, `d2 = "c"`, `d3 = "d"`):

| Tree Size `n` | `MTH(D[n])` (lowercase hex) |
|---:|---|
| `0` (`[]`) | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `1` (`[a]`) | `022a6979e6dab7aa5ae4c3e5e45f7e977112a7e63593820dbec1ec738a24f93c` |
| `2` (`[a, b]`) | `b137985ff484fb600db93107c77b0365c80d78f5b429ded0fd97361d077999eb` |
| `3` (`[a, b, c]`) | `36642e73c2540ab121e3a6bf9545b0a24982cd830eb13d3cd19de3ce6c021ec1` |
| `4` (`[a, b, c, d]`) | `33376a3bd63e9993708a84ddfe6c28ae58b83505dd1fed711bd924ec5a6239f0` |

### 4.2 `ledger/merkle.json` Format (`ua.evidence.merkle.v1`)

```json
{
  "algorithm": "rfc6962-sha256",
  "consistency_proof": {
    "first_root_hash": "<64 hex: prior tree root>",
    "first_tree_size": 8,
    "proof_hashes": ["<64 hex>", "..."]
  },
  "epoch_id": "<optional UUIDv4 / ULID aligned with draft-sharif-agent-audit-trail-09>",
  "format": "ua.evidence.merkle.v1",
  "inclusion_proofs": [
    {
      "leaf_hash": "<64 hex: SHA-256(0x00 || JCS(row))>",
      "leaf_index": 9,
      "proof_hashes": ["<64 hex>", "..."],
      "seq": 10,
      "ulid": "01..."
    }
  ],
  "leaf_canonicalization": "rfc8785-jcs",
  "root_hash": "<64 hex: MTH(D[tree_size])>",
  "tree_size": 14
}
```

- **Full-window recomputation:** `ua-verify` recomputes `MTH(D[events.len()])` from `ledger/events.jsonl` and verifies `tree_size == events.len()` and `root_hash == recomputed` (`merkle_root_mismatch`, exit `1`), plus agreement with `manifest.merkle` and `predicate.merkle` (`merkle_metadata_mismatch`, exit `1`).
- **Inclusion proofs (`PATH(m, D[n])`, RFC 6962 §2.1.1):** Optional array of precomputed audit paths for high-value events (e.g., approval resolutions and computation verdicts) enabling selective disclosure/lightweight auditing. Every listed inclusion proof is verified against `root_hash`, `tree_size`, and the corresponding row in `ledger/events.jsonl` (`merkle_inclusion_invalid`, exit `1`).
- **Consistency proof (`PROOF(m, D[n])`, RFC 6962 §2.1.2):** Optional append-only proof from a prior tree size `m <= n` to `n`. When `consistency_proof` is present, `ua-verify` verifies the RFC 6962 §2.1.2 consistency algorithm mathematically (`merkle_consistency_invalid`, exit `1`). When the verifier ALSO supplies a pinned prior Merkle head `(first_tree_size, first_root_hash)` in `TrustFile.pinned_merkle_heads`, `ua-verify` checks agreement (`pinned_merkle_mismatch`, exit `1`; `shortened_merkle_tree`, exit `1` if `tree_size < pinned.tree_size`). Without a verifier pin, `"merkle_consistency"` remains in `not_checked`.
- **Implementation footprint:** Pure Rust over `sha2` (~120 LOC); zero new crate dependencies in `ua-verify`.

### 4.3 Optional Anchor Extensions (Off by Default)

All external anchor mechanisms beyond the bundle's offline Ed25519 signature remain **optional and off by default**. Tests, CI, and examples MUST NEVER contact external networks.

| Anchor Mechanism | Location in Bundle | Default | Binds To | Offline Verification Input |
|---|---|---|---|---|
| `git_commit_ssh` (existing S6) | `anchor/commit` (in `manifest.files`) | Off | `checkpoint.digest` via `UA-Evidence-Checkpoint:` trailer | `TrustFile.git_anchor_keys` |
| `rfc3161_tsa` (optional v4 extension) | `anchor/tsa.tsr` (in `manifest.files`, max 64 KiB) | **Off** | `checkpoint.digest` (`MessageImprint` SHA-256) | `TrustFile.tsa_root_certs_pem` (verifier-pinned; absent -> `anchor_key_not_pinned`, exit `2` held back) |
| `sigstore_rekor` (optional v4 sidecar for hosted/paid tier) | `anchor/rekor.sigstore.json` (post-signing sidecar, NOT in `manifest.files`) | **Off** | `attestation.dsse.json` (PAE + signature in `dsseEnvelope` / `hashedrekord` / `intoto` log entry + inclusion proof + checkpoint SET/signed tree head) | `TrustFile.sigstore_trusted_root` (verifier-pinned Rekor public key / trusted root JSON; absent -> `"external_transparency_log"` stays in `not_checked`, never fails an otherwise valid offline bundle unless `--require-tlog` is explicitly passed) |

- **Strict no-network guarantee:** `ua-verify` has NO HTTP client (`reqwest` is forbidden by `tests/it/boundary.rs`). Any optional submission client (`ua evidence anchor-rekor` or hosted edition hook) lives outside `ua-verify` (in `ua-tools` / `ua-ingress`), is disabled unless explicitly configured by an operator, and is tested exclusively against local mock/in-memory fixtures — never public Rekor or public TSAs.

---

## 5. Verifier Unification Architecture

### 5.1 Root Cause of Current Duplication

At `b89f7faa`, `crates/ua-store/src/evidence_bundle/verify.rs` (5,661 lines) and `crates/ua-store/src/evidence_bundle/anchor.rs` (1,012 lines) are **100% offline with zero SQLite usage**, yet duplicate virtually all of `crates/ua-verify/src/` (4,117 lines). Every bundle format upgrade (`v2`, `v3`, and now `v4`) otherwise has to be implemented and kept in lockstep twice.

### 5.2 Unified Architecture: One Verifier (`ua-verify`) + Thin Store Adapter

```text
                        ┌──────────────────────────────────────────────┐
                        │               crates/ua-verify               │
                        │  (ZERO workspace deps; zero DB; zero net)    │
                        │                                              │
                        │  - canonical.rs (v1-v3 + ledger form + JCS)  │
                        │  - dsse.rs (DSSE v1.0 PAE + in-toto v1)      │
                        │  - merkle.rs (RFC 6962 MTH/PATH/PROOF)       │
                        │  - anchor.rs (git_commit_ssh + opt hooks)    │
                        │  - verify.rs (Unified Core + Extended engine)│
                        │  - handoff.rs (detached handoff v1/v2)       │
                        │  - pub trait EgressPolicy (optional hook)    │
                        └───────────────┬──────────────────────────────┘
                                        │ (direct library dep — Option A)
           ┌────────────────────────────┴────────────────────────────┐
           ▼                                                         ▼
┌──────────────────────────────┐                     ┌──────────────────────────────┐
│   Standalone `ua-verify`     │                     │   `crates/ua-store`          │
│   CLI binary                 │                     │   - evidence_bundle/verify.rs│
│   - Default: Core profile    │                     │     (~200-line adapter:      │
│   - `--extended`: Extended   │                     │      StoreEgressPolicy +     │
│     (egress stays in         │                     │      type shims)             │
│      not_checked)            │                     │   - evidence.rs (SQLite live │
└──────────────────────────────┘                     │     verify_checkpoint_with)  │
                                                     │   - ledger_anchor.rs (SQLite │
                                                     │     live verify_anchors)     │
                                                     └──────────────┬───────────────┘
                                                                    │
                                            ┌───────────────────────┴───────────────────────┐
                                            ▼                                               ▼
                             ┌──────────────────────────────┐              ┌──────────────────────────────┐
                             │ `ua-cli` (`ua evidence ...`) │              │ `ua-tools`                   │
                             │ - `verify --bundle` -> unify │              │ - `compliance_packs.rs`      │
                             │ - `sign --bundle`   -> unify │              │   `evaluate_bundle_for_org`  │
                             │ - `verify --checkpoint` -> DB│              │   -> unified verifier        │
                             └──────────────────────────────┘              └──────────────────────────────┘
```

#### How Extended Checks Unify Cleanly Without Coupling `ua-verify` to Hub Channels
Of the 9 extended checks currently in `ua-store/src/evidence_bundle/verify.rs`:
- **8 checks depend ONLY on the open bundle schemas** and move directly into `ua-verify` under `ConformanceProfile::Extended`:
  `policy_revisions`, `policy_citation`, `receipt_covers`, `artifact_trace`, `evidence_rows`, `hub_cross_check`, `org_pinned_checkpoint`, and `computations` (Check 10b).
- **1 check (`egress_allow_list`) depends on hub-specific channel rules** (`crates/ua-store/src/evidence_bundle/export_schema.rs`, guarded by `every_hub_channel_is_classified_for_egress`) and `unicode-normalization` (`egress.rs`). Rather than duplicating hub channel definitions into `ua-verify`, `ua-verify` defines a minimal zero-dependency trait:

```rust
pub trait EgressPolicy {
    fn check_ledger_row(&self, class: Class, event: &Event) -> Result<(), EgressRefusal>;
    fn scan_json_value(&self, file: &str, value: &serde_json::Value) -> Result<(), EgressRefusal>;
    fn scan_text(&self, file: &str, text: &str) -> Result<(), EgressRefusal>;
}
```

- When `egress_policy: None` (standalone `ua-verify` CLI): `"egress_allow_list"` remains in `verdict.not_checked`.
- When `egress_policy: Some(&StoreEgressPolicy)` (`ua evidence verify --bundle`, `ua evidence sign --bundle`, `compliance_packs`): egress checks run in exact Check 10 order and `"egress_allow_list"` is removed from `verdict.not_checked`.
- **Net code deletion:** `crates/ua-store/src/evidence_bundle/verify.rs` drops from **5,661 lines to ~200 lines**, `anchor.rs` (1,012 lines) is **deleted**, and `canonical.rs` (129 lines) becomes a re-export — eliminating **~6,500 lines of duplication**.

### 5.3 Addressing `crates/ua-verify/tests/it/boundary.rs`

`crates/ua-verify/tests/it/boundary.rs` currently enforces two assertions (`:30–61`):
1. `ua_verify_depends_on_no_workspace_crate`: `ua-verify` depends on no workspace crate and only an allow-listed set of pure encoding/crypto/time crates.
2. `no_workspace_crate_depends_on_ua_verify`: no workspace crate depends on `ua-verify`.

| Option | Boundary Change | Pros | Cons / Risks |
|---|---|---|---|
| **Option A (Recommended): Directional Leaf Boundary** | Keep `ua_verify_depends_on_no_workspace_crate` **100% strict**; replace `no_workspace_crate_depends_on_ua_verify` with an explicit allow-list `ALLOWED_WORKSPACE_DEPENDENTS = &["ua-store"]` (so `ua-cli` and `ua-tools` reach it via `ua-store`, or `&["ua-store", "ua-cli"]`). | `ua-verify` still builds, tests, and publishes standalone with zero workspace deps (`cargo build -p ua-verify` pulls zero hub/DB/net code). Single-binary `ua` distribution works offline/air-gapped with zero subprocess discovery risk. Works directly in `ua evidence sign --bundle` and `compliance_packs::evaluate_bundle_for_org`. Clean `EgressPolicy` injection. | Red-tier change to `tests/it/boundary.rs` and `spec/evidence/SPEC.md §11` (requires explicit maintainer approval). |
| **Option B (Alternative): Subprocess Delegation** | Keep `no_workspace_crate_depends_on_ua_verify` untouched; `ua evidence verify --bundle` spawns `ua-verify --extended --json`. | Zero Cargo dependency edge from `ua-store`/`ua-cli` to `ua-verify`. | Fragile in single-binary/air-gapped installs (requires `ua-verify` binary on `$PATH`). Cannot inject `StoreEgressPolicy` without duplicating `export_schema.rs` (1,581 lines + `unicode-normalization`) into `ua-verify`. Forces `compliance_packs` and `ua evidence sign --bundle` to either spawn subprocesses or keep a second verifier. |

**Approved Ruling (Option A):** Adopt **Option A** (Option B rejected) with `ua_verify_depends_on_no_workspace_crate` unchanged (`ALLOWED_NORMAL` strictly pinned) and `no_workspace_crate_depends_on_ua_verify` updated to `ALLOWED_WORKSPACE_DEPENDENTS = &["ua-store"]` (`ua-store` re-exports the unified API for `ua-cli` and `ua-tools`). Update `spec/evidence/SPEC.md §11` to state the exact invariant: *"`ua-verify` depends on no workspace crate, no database, and no network stack, so it ships and verifies alone; `ua-store` delegates offline verification to `ua-verify` so there is only one offline verifier."*

**Allowed dependency delta for `ua-verify/Cargo.toml` (`ALLOWED_NORMAL`):**
- Current 8 crates: `base64`, `ed25519-dalek`, `hex`, `jiff`, `serde`, `serde_json`, `sha1`, `sha2`.
- Needed for `v4`: **0 new crates** in default `ua-verify` (integer-only JCS refuses floats with `unsupported_json_float`; no `ryu-js`). Optional RFC 3161 verification in Slice 4 sits strictly behind a default-off Cargo feature (`rfc3161`) so the default `ua-verify` dependency graph never pulls an ASN.1/X.509 tree; if a narrow audited parser is not achievable, defer RFC 3161/Rekor verification and keep `not_checked` honest.

### 5.4 Honest `NOT_CHECKED` Matrix

`verdict.not_checked` is computed dynamically per run and is **never empty** for an offline verification:

| `not_checked` Entry | Standalone `ua-verify` (Core) | Standalone `ua-verify --extended` | `ua evidence verify --bundle` (Extended + `StoreEgressPolicy`) | Meaning |
|---|---|---|---|---|
| `policy_revisions` | **Listed** | Checked | Checked | Policy doc `document_sha256` & `sod_tools` derivation |
| `policy_citation` | **Listed** | Checked | Checked | `PolicyTimeline` citation binding per row/receipt |
| `receipt_covers` | **Listed** | Checked | Checked | Receipt `policy_revision`, `policy_digest`, `covers` |
| `artifact_trace` | **Listed** | Checked | Checked | Deliverable release state & `revision_id` completeness |
| `evidence_rows` | **Listed** | Checked | Checked | Rebuilding `evidence/rows.jsonl` from clear rows |
| `computations` | **Listed** | Checked | Checked | Check 10b receipt->verdict & definition hash binding |
| `egress_allow_list` | **Listed** | **Listed** | Checked (via `StoreEgressPolicy`) | Hub channel allow-list + secret backstop scanner |
| `hub_cross_check` | **Listed** (org) | Listed unless `--hub-bundle` | Listed unless `--hub-bundle` | Org `global_from_hash`/`global_head_hash` in hub chain |
| `org_pinned_checkpoint` | **Listed** (org) | Listed unless pinned org head | Listed unless pinned org head | Incremental org bundle continuity |
| `merkle_consistency` *(v4)* | Listed unless pinned Merkle head | Listed unless pinned Merkle head | Listed unless pinned Merkle head | RFC 6962 consistency against prior pinned tree head |
| `external_transparency_log` *(v4)* | Listed unless Rekor bundle + pinned root verified | Same | Same | Offline Sigstore/Rekor inclusion + checkpoint check |
| `rfc3161_timestamp` *(v4)* | Listed unless TSA token + pinned cert verified | Same | Same | Offline RFC 3161 trusted timestamp check |
| `hub_ledger_live_comparison` | **Always listed** | **Always listed** | **Always listed** | Live SQLite comparison (`ua evidence verify --checkpoint`) |
| `omission_after_checkpoint` | **Always listed** | **Always listed** | **Always listed** | Truncation after signed checkpoint without later pin |
| `wall_clock_time` | **Always listed** | **Always listed** | **Always listed** | Producer/signer-asserted timestamps |
| `sql_reexecution` | **Always listed** | **Always listed** | **Always listed** | Live SQL recompilation/re-execution of computations |

---

## 6. Test & Tamper Matrix

Every `v1`–`v3` invariant carries over to `v4` with zero weakening, plus new `v4` cryptographic and interoperability vectors.

### 6.1 Carry-Over Matrix (`v1`–`v3` -> `v4` Parity)

| Check | Invariant & Tamper Cases Carried Over to `v4` | Expected Exit & Reason |
|---|---|---|
| **Check 1** (Format & FS safety) | Symlinks at any depth, non-regular files, path traversal, size/depth/entry caps, unknown format/content gate (tamper still refuses behind unknown field), `manifest.window` mismatch, strict JSON duplicate keys / trailing text | Exit `1` (`symlink_not_allowed`, `invalid_file_type`, `file_too_large`, `invalid_manifest_path`, `unexpected_bundle_file`, `manifest_window_mismatch`); exit `2` (`unsupported_format`) |
| **Check 2** (Digests) | `manifest.digest` mismatch (JCS in `v4`), any file in `manifest.files` tampered, missing required file (`computations/definitions.json` required in `v3` & `v4`) | Exit `1` (`manifest_digest_mismatch`, `file_digest_mismatch`, `missing_required_file`) |
| **Check 3** (Signatures & Trust) | Revoked key, unsigned checkpoint, unsigned bundle (missing `attestation.dsse.json` in `v4`), malformed signature, pinned key mismatch, unknown key, unanchored; held-back exit-2 never hides later exit-1 refusal | Exit `1` (`invalid_checkpoint_signature`, `invalid_manifest_signature`, `key_mismatch`); exit `2` held back (`key_revoked`, `unsigned_checkpoint`, `unsigned_bundle`, `unknown_key`, `unanchored`) |
| **Check 3b** (Anchors) | `git_commit_ssh` commit mismatch, bad SSHSIG, missing/duplicate trailer, wrong checkpoint binding, unpinned/mismatched git key, unknown anchor class | Exit `1` (`anchor_commit_mismatch`, `anchor_signature_invalid`, `anchor_not_bound`, `anchor_key_mismatch`); exit `2` (`anchor_key_not_pinned`, `unknown_anchor_class`) |
| **Checks 4, 6, 11** (Rows, `hash_v`, legacy) | Row `entry_hash` recomputation (`hash_v = 1 | 2`), `hash_v` downgrade `2 -> 1`, unsupported `hash_v`, unhashed row after hashed, invalid redacted stub, empty `org_id` under `hash_v = 2` | Exit `1` (`row_hash_mismatch`, `hash_v_downgrade`, `unsupported_hash_v`, `unhashed_row_after_hashed`, `invalid_redacted_event`, `invalid_org_id`) |
| **Check 5** (Sequence & chain) | Hub `seq` gap/duplicate/out-of-order/broken `prev_hash`/head mismatch/shortened range/pinned mismatch; Org `org_seq`, `org_row_count`, `org_chain_hash`, foreign row, hub cross-check mid-window omission | Exit `1` (`sequence_gap`, `sequence_duplicate`, `sequence_out_of_order`, `chain_broken`, `checkpoint_head_mismatch`, `shortened_range`, `pinned_checkpoint_mismatch`, `org_chain_hash_mismatch`, `org_scope_violation`); exit `2` (`missing_pinned_checkpoint`) |
| **Checks 7, 8a, 8b** (Receipts & SoD) | Receipt ID mismatch (JCS in `v4`), filename/id mismatch, non-JSON approval payload, missing `approval_id`, missing receipt (`8a`), orphan/duplicate receipt (`8b`), action digest/decision/timestamp/label/pair provenance mismatch, self-approval even if later revoked (`receipt_sod_violation`) | Exit `1` (`receipt_id_mismatch`, `invalid_approval_payload`, `cross_link_missing_receipt`, `cross_link_missing_event`, `cross_link_duplicate_receipt`, `receipt_event_mismatch`, `receipt_sod_violation`, `receipt_resolver_not_human`) |
| **Check 9** (Artifact trace & evidence rows) | Policy revision `document_sha256` / `sod_tools`, `PolicyTimeline` position ordering, artifact `revision_id` completeness, hidden/unbound release, `evidence/rows.jsonl` exact rebuild | Exit `1` (`artifact_index_incomplete`, `release_hidden`, `release_not_bound`, `release_status_mismatch`, `broken_artifact_trace`, `evidence_row_mismatch`, `policy_revision_unbound`) |
| **Check 10 & 12** (Egress & withheld) | Unlisted payload in clear, forbidden secret/private content across all files, `withheld.json` class sum & stub coverage | Exit `1` (`unlisted_payload_in_clear`, `forbidden_private_content`, `withheld_count_mismatch`) |
| **Check 10b** (Attested computations `receipt -> verdict`) | Altered `definition_canonical_json`, missing definition, `unavailable_reason` without omission or retaining `published_by_pair`, `receipt_entry_hash` / `causal_parent_id` / `org_id` / digest mismatch, verdict preceding receipt (ordering), redacted in-window receipt stub, inconsistent verified verdict; authentic `agent.computation.failed` / unattested receipt keeps exit `0` with truthful `computations` claim & `computations_detail` | Exit `1` (`computation_definition_mismatch`, `computation_definition_missing`, `invalid_computation_definitions`, `computation_verdict_mismatch`, `computation_verdict_precedes_receipt`, `computation_receipt_redacted`, `computation_verdict_inconsistent`); authentic failure -> Exit `0` |

### 6.2 New `v4`-Specific Tamper & Interop Test Matrix

| Vector / Test Case | Mutation / Scenario | Expected Exit & Reason |
|---|---|---|
| `v4-valid-hub`, `v4-valid-org`, `v4-valid-hub-merkle`, `v4-valid-hub-v4-computation` | Clean `v4` hub/org bundles with DSSE + in-toto + JCS (+ optional Merkle + attested computations) | Exit `0` (`ok: true`) |
| `v4-jcs-utf16-key-order` | Bundle/statement containing keys `U+1F600` and `U+FB33` verified for exact RFC 8785 digest (fails if UTF-8 sort is used) | Exit `0` (valid) / Exit `1` (`attestation_not_canonical_jcs`) if sorted by UTF-8 |
| `v4-dsse-bad-payload-type` | `attestation.dsse.json` with `payloadType != "application/vnd.in-toto+json"` | Exit `1` (`invalid_attestation_envelope`) |
| `v4-dsse-pae-tamper` | Mutate 1 byte in `payload` or `signatures[0].sig`, or sign `SHA-256(PAE)` instead of raw `PAE` | Exit `1` (`invalid_manifest_signature`) |
| `v4-dsse-noncanonical-base64` | Unpadded or whitespace-containing base64 in `payload` or `sig` | Exit `1` (`invalid_attestation_envelope` / `invalid_manifest_signature`) |
| `v4-statement-subject-missing-file` | Valid DSSE sig, but `subject` omits one file from `manifest.files` or disagrees with `manifest.json` raw bytes | Exit `1` (`attestation_subject_mismatch`) |
| `v4-statement-predicate-mismatch` | Valid DSSE sig, but `predicate.counts` / `predicate.checkpoint.digest` / `predicate.manifest_digest` disagrees with `manifest.json` | Exit `1` (`attestation_predicate_mismatch`) |
| `v4-unsigned-missing-dsse` | `v4` bundle omitting `attestation.dsse.json` (even if a legacy `manifest.sig` is planted) | Exit `2` held back (`unsigned_bundle`); tamper still refuses exit `1` |
| `v4-merkle-root-mismatch` | Mutate `ledger/merkle.json` `root_hash` or alter one ledger row without updating Merkle root | Exit `1` (`merkle_root_mismatch`) |
| `v4-merkle-inclusion-tamper` | Flip one bit in `inclusion_proofs[0].proof_hashes[0]` or wrong `leaf_index` | Exit `1` (`merkle_inclusion_invalid`) |
| `v4-merkle-consistency-tamper` | Forged `consistency_proof` claiming append-only from a non-prefix tree | Exit `1` (`merkle_consistency_invalid`) |
| `v4-merkle-pinned-mismatch` | Valid self-consistent Merkle tree contradicting verifier's pinned prior Merkle root | Exit `1` (`pinned_merkle_mismatch` / `shortened_merkle_tree`) |
| `v4-rekor-offline-synthetic` | Synthetic offline Sigstore bundle verified against local test root key (zero network calls) | Exit `0` (valid) / Exit `1` (`anchor_signature_invalid`) on tampered inclusion proof |
| `v4-rfc3161-offline-synthetic` | Synthetic offline DER `TimeStampResp` verified against local test TSA CA (zero network calls) | Exit `0` (valid) / Exit `1` (`anchor_not_bound` / `anchor_signature_invalid`) on wrong digest/sig |
| `v4-spki-pem-pae-format` | Independent pure-Rust verification of RFC 8410 SPKI PEM, DSSE v1.0 PAE, PureEdDSA, and in-toto Statement v1 format (built to the DSSE v1.0 / in-toto v1 / RFC 8410 formats; direct `cosign` binary execution is not yet wired in CI) | Exit `0` |

---

## 7. Ordered, Independently Shippable PR Slices (S1–S4)

Each slice is independently shippable, keeps `main` green, leaves `v1`–`v3` unchanged, and has an isolated rollback path.

| Slice | Title & Scope | Exact Files Touched | Risk Tier | Verification & Rollback |
|---|---|---|---|---|
| **S0** *(this doc)* | Architecture design & slice plan (`docs/evidence-v4-design.md`) | `docs/evidence-v4-design.md` | Green (docs) | Architecture review sign-off before S1 opens. Rollback: revert doc commit. |
| **S1** | **Single-Verifier Unification (`v1`–`v3` only, zero format changes)**<br>- Add `ConformanceProfile::{Core, Extended}`, `EgressPolicy` trait, dynamic `NOT_CHECKED`, and the 8 open-schema extended checks (including Check 10b computations, `hub_cross_check`, `org_pinned_checkpoint`, `PolicyTimeline`, artifact trace, evidence rows) into `ua-verify`.<br>- Replace `ua-store/src/evidence_bundle/verify.rs` (5,661 lines) with ~200-line `StoreEgressPolicy` + adapter; delete `ua-store/src/evidence_bundle/anchor.rs` (1,012 lines); delegate `canonical.rs`.<br>- Migrate `ua-cli/src/ops/evidence.rs` (`run_verify_bundle`, `run_sign_bundle`) and `ua-tools/src/families/compliance_packs.rs`.<br>- Keep `evidence.rs` (`verify_checkpoint_with`) and `ledger_anchor.rs` (`verify_anchors`) in `ua-store`.<br>- Update `crates/ua-verify/tests/it/boundary.rs` (Option A directional leaf) & `spec/evidence/SPEC.md §11`. | `crates/ua-verify/src/{lib,verify,extended,model,main}.rs`<br>`crates/ua-verify/tests/it/boundary.rs`<br>`crates/ua-store/Cargo.toml`<br>`crates/ua-store/src/evidence_bundle/{mod,verify,canonical}.rs` (delete `anchor.rs`)<br>`crates/ua-cli/src/ops/evidence.rs`<br>`crates/ua-tools/src/families/compliance_packs.rs`<br>`spec/evidence/SPEC.md` | **Red** (verifier engine + `boundary.rs` + `SPEC.md`) | Verify: 80/80 spec vectors in `ua-verify` & `ua-store`, 157/157 `evidence_bundle.rs`, 7/7 `computation_bundle_v3.rs`, `compliance_packs.rs`, `boundary.rs`, `cargo build -p ua-verify` standalone.<br>Rollback: single-PR revert restores dual verifiers with zero DB/format impact. |
| **S2** | **RFC 8785 JCS (Safe-Integer Schema) + DSSE v1.0 + in-toto Statement v1 Primitives & Pinned Vectors**<br>- Add `ua-verify/src/jcs.rs` (UTF-16 key sort, safe-integer serialization, floats refused with `unsupported_json_float`, zero new crates / no `ryu-js`), `ua-verify/src/dsse.rs` (DSSE v1.0 envelope, shared PAE builder, strict PureEdDSA, in-toto Statement v1 + `ua` predicate, SPKI Ed25519 PEM encoder).<br>- Blocking invariant tests: shared PAE builder, `SHA-256(PAE)` and non-canonical payloads refused, duplicate `keyid` refused, `manifest.sig` ignored in `v4`, revoked co-signature reported.<br>- Zero changes to default exporter (`v3`) or `v1`–`v3` verification. | `crates/ua-verify/src/{lib,jcs,dsse}.rs`<br>`crates/ua-verify/tests/{jcs_vectors,dsse_vectors,boundary}.rs`<br>`spec/evidence/vectors/v4/` (primitive vectors) | **Red** (canonicalization & signing primitives; separate PR, owner exact-head go) | Verify: pinned SHA-256 JCS/PAE vectors, float refusal (`unsupported_json_float`), PureEdDSA cross-check, `boundary.rs` green (exact 8 crates).<br>Rollback: revert PR; unused by live `v1`–`v3` export/verify. |
| **S3** | **`ua.evidence.bundle.v4` Export, Offline DSSE Signing, and Unified Verification**<br>- Add `BUNDLE_FORMAT_V4 = "ua.evidence.bundle.v4"` and opt-in `--format v3\|v4` on `ua evidence export` (default stays `v3` through soak; default flip is a later separate PR with owner go).<br>- Update `ua evidence sign --bundle` to emit `attestation.dsse.json` for `v4` (and keep `manifest.sig` for `v1`–`v3`), plus `ua evidence key-export-pem`.<br>- Implement full `v4` verification in `ua-verify` (Core + Extended + `handoff.rs` accepting `v2\|v3\|v4`, keeping existing vectors and refusing unknown formats; `not_checked` non-empty is a tested invariant).<br>- Freeze `spec/evidence/vectors/v4/` + `SPEC.md` `v4` section + JCS/PAE/MTH pinned vectors.<br>- Port all Check 1–12 / 8a / 8b / 10b (`receipt -> verdict`, tamper, ordering) tests + offline `cosign` interop check to `v4`.<br>- Update `spec/evidence/SPEC.md` and `docs/evidence-export.md`. | `crates/ua-verify/src/{model,verify,handoff,main}.rs`<br>`crates/ua-store/src/evidence_bundle/{mod,export,verify}.rs`<br>`crates/ua-cli/src/ops/evidence.rs`<br>`crates/ua-tools/src/families/evidence.rs`<br>`crates/ua-store/tests/{evidence_bundle,spec_vectors}.rs`<br>`crates/ua-tools/tests/it/computation_bundle_v3.rs`<br>`crates/ua-verify/tests/{vectors,handoff}.rs`<br>`spec/evidence/vectors/v4/`, `spec/evidence/SPEC.md`, `docs/evidence-export.md` | **Red** (bundle format, offline signer, verifier; separate PR, owner exact-head go) | Verify: all `v1`–`v3` suites unchanged + full `v4` tamper/computation matrix + offline `cosign verify-blob-attestation` check.<br>Rollback: revert PR or switch `--format` back to `v3`; no SQLite schema changes. |
| **S4** | **Optional RFC 6962 Merkle Checkpoints & Optional Off-by-Default Rekor / RFC 3161 Extensions**<br>- Add `ua-verify/src/merkle.rs` (`MTH`, `PATH`, `PROOF` per RFC 6962 & `draft-sharif-agent-audit-trail-09`) and opt-in `--merkle` export flag writing `ledger/merkle.json` (not default; document that each leaf commits to exported row bytes including redacted stubs while `entry_hash` stays the ledger form).<br>- Gate optional offline `rfc3161_tsa` (`anchor/tsa.tsr` against pinned TSA root cert) behind a default-off `rfc3161` Cargo feature so default `ua-verify` carries no ASN.1/X.509 tree (defer if a narrow audited parser is not achievable, keeping `not_checked` honest).<br>- Add optional offline verification for `sigstore_rekor` (`anchor/rekor.sigstore.json` against verifier-pinned Sigstore trusted root, strictly offline, off by default) and optional disabled-by-default submission hook outside `ua-verify`, tested purely with local synthetic fixtures (zero external network calls). | `crates/ua-verify/Cargo.toml` (default-off `rfc3161` feature)<br>`crates/ua-verify/src/{merkle,anchor,verify,model}.rs`<br>`crates/ua-store/src/evidence_bundle/{export,mod}.rs`<br>`crates/ua-cli/src/ops/evidence.rs`<br>`crates/ua-verify/tests/{merkle_vectors,anchors_v4}.rs`<br>`spec/evidence/SPEC.md`, `docs/evidence-export.md` | **Red** (Merkle & anchor verification semantics; separate PR, owner exact-head go) | Verify: pinned RFC 6962 MTH/PATH/PROOF vectors, synthetic offline Rekor/RFC 3161 fixtures, zero outbound network calls in CI.<br>Rollback: revert PR; `ledger/merkle.json` and external anchors are optional in `v4`. |

---

## 8. Settled Architecture Rulings & Slice Conditions

1. **Boundary rule (Option A — Approved):** `ua_verify_depends_on_no_workspace_crate` stays strictly zero-workspace-deps (`ALLOWED_NORMAL` pinned at 8 crates); `no_workspace_crate_depends_on_ua_verify` becomes `ALLOWED_WORKSPACE_DEPENDENTS = &["ua-store"]`; `ua-store` re-exports the unified API for `ua-cli` and `ua-tools`; update `spec/evidence/SPEC.md §11`. Option B (subprocess) is rejected.
2. **S3 default export format (Settled):** Keep `v3` as the default in S3 with `--format v4` opt-in through soak. Flipping the default to `v4` is a separate later PR requiring explicit maintainer approval.
3. **RFC 8785 float handling (Settled):** Integer-only JCS in `ua-verify`, no `ryu-js` dependency now (`ALLOWED_NORMAL` remains the exact 8 crates). Refuse floats with a named reason (`unsupported_json_float`). Conformance claim is scoped to **RFC 8785 for the `v4` schema (safe integers; floats refused)**; float vectors are excluded from the required set.
4. **Predicate URI namespace (Settled):** `https://anonb3ll.dev/evidence/bundle/v4` (the project's live site), immutable for `v4` as part of the signed PAE bytes.
5. **RFC 6962 Merkle checkpoint default (Settled):** Opt-in (`--merkle`) in S4, not emitted by default. Document explicitly that Merkle leaves commit to the exported row bytes (including redacted stubs) while `entry_hash` preserves the ledger form.
6. **RFC 3161 feature gating (Settled):** Gate optional `rfc3161_tsa` verification behind a default-off `rfc3161` Cargo feature so default `ua-verify` never pulls an ASN.1/X.509 tree. If a narrow audited parser is not achievable, defer RFC 3161/Rekor verification and keep `not_checked` honest.
7. **Blocking slice invariants (S1–S4):**
   - **S1–S4 are each Red tier and MUST land as separate PRs** (never combined), each with independent architecture review and maintainer exact-head approval. S0 (this document) is green tier.
   - **S1** must be behavior-identical for `v1`–`v3` (80 spec vectors, 157 `evidence_bundle.rs` tests, 7 `computation_bundle_v3.rs` tests unchanged; `EgressPolicy::None` keeps `egress_allow_list` in `not_checked`; `StoreEgressPolicy` fails closed; non-empty `not_checked` is a tested invariant).
   - **S2/S3** DSSE & statement blocking tests: shared PAE builder, `SHA-256(PAE)` and non-canonical payload refused, duplicate `keyid` refused, `manifest.sig` ignored in `v4`, revoked co-signature reported, `handoff` accepts `v2|v3|v4` while keeping existing vectors and refusing unknown formats, and S3 freezes `spec/evidence/vectors/v4/` + `SPEC.md` `v4` section + pinned JCS/PAE/MTH vectors.
