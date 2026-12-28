//! DSSE v1.0 envelope, shared PAE builder, strict PureEdDSA verification,
//! in-toto Statement v1 (`ua` v4 predicate), and SPKI Ed25519 PEM helpers
//! (`docs/evidence-v4-design.md` §3.4–§3.5, Slice S2).
//!
//! Refusal-code discipline:
//! - Malformed DSSE JSON, unexpected `payloadType`, empty `signatures`, or
//!   non-canonical/invalid base64 in `envelope.payload` always refuse with
//!   **one** code: `"invalid_attestation_envelope"` (exit `1`).
//! - Invalid/non-canonical base64 in `signatures[i].sig`, signature length
//!   other than 64 bytes, empty or duplicate `keyid`, missing primary signer,
//!   or failed PureEdDSA verification refuse with
//!   `"invalid_manifest_signature"` (exit `1`).
//! - Signing and verification share [`dsse_pae`] so PAE framing can never
//!   diverge.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::canonical::{parse_strict, sha256_hex};
use crate::jcs::{JcsError, verify_canonical_jcs_bytes};
use crate::model::{CheckpointFile, Class, Counts, Manifest, Window};
use crate::verify::Trust;

/// Bundle format 4 identifier (`docs/evidence-v4-design.md` §3.3).
pub const BUNDLE_FORMAT_V4: &str = "ua.evidence.bundle.v4";
/// Bundle format 5 identifier (`docs/artifact-policy-attempt-binding.md` §2 R1):
/// extends `v4` (RFC 8785 JCS + DSSE/in-toto + optional Merkle) with recorded
/// policy and run-attempt bindings without changing `v1`–`v4`.
pub const BUNDLE_FORMAT_V5: &str = "ua.evidence.bundle.v5";
/// Canonicalization identifier carried by `v4`/`v5` manifests and predicates.
pub const CANONICALIZATION_RFC8785_JCS: &str = "rfc8785-jcs";
/// Authorship envelope filename in `v4`/`v5` bundles (replaces `manifest.sig`).
pub const ATTESTATION_DSSE_FILE: &str = "attestation.dsse.json";
/// Legacy `v1`–`v3` signature filename, explicitly ignored in `v4`/`v5`.
pub const LEGACY_MANIFEST_SIG_FILE: &str = "manifest.sig";
/// DSSE v1.0 payloadType for in-toto Statement v1 payloads.
pub const DSSE_PAYLOAD_TYPE_IN_TOTO: &str = "application/vnd.in-toto+json";
/// in-toto Statement v1 `_type` URI.
pub const IN_TOTO_STATEMENT_V1_TYPE: &str = "https://in-toto.io/Statement/v1";
/// Default `v4` in-toto `predicateType` URI (`docs/evidence-v4-design.md` §8 ruling 4).
pub const DEFAULT_UA_V4_PREDICATE_TYPE: &str = "https://anonb3ll.dev/evidence/bundle/v4";
/// Default `v5` in-toto `predicateType` URI (`docs/artifact-policy-attempt-binding.md` §2 R1).
pub const DEFAULT_UA_V5_PREDICATE_TYPE: &str = "https://anonb3ll.dev/evidence/bundle/v5";

/// Whether `format` uses RFC 8785 JCS canonicalization, DSSE/in-toto authorship,
/// strict lowercase SHA-256 digests, and optional RFC 6962 Merkle checkpoints
/// (`v4` and `v5`).
pub fn is_jcs_bundle_format(format: &str) -> bool {
    matches!(format, BUNDLE_FORMAT_V4 | BUNDLE_FORMAT_V5)
}

/// Default in-toto `predicateType` URI for a JCS bundle format (`v4` or `v5`).
pub fn default_predicate_type_for_format(format: &str) -> &'static str {
    if format == BUNDLE_FORMAT_V5 { DEFAULT_UA_V5_PREDICATE_TYPE } else { DEFAULT_UA_V4_PREDICATE_TYPE }
}

/// Fixed 12-byte ASN.1 DER SubjectPublicKeyInfo header for Ed25519
/// (OID `1.3.101.112`, RFC 8410 §4).
pub const ED25519_SPKI_PREFIX: [u8; 12] =
    [0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00];

const PEM_PUBLIC_KEY_BEGIN: &str = "-----BEGIN PUBLIC KEY-----";
const PEM_PUBLIC_KEY_END: &str = "-----END PUBLIC KEY-----";

/// One signature entry inside a DSSE v1.0 envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DsseSignature {
    pub keyid: String,
    pub sig: String,
}

/// DSSE v1.0 envelope (`attestation.dsse.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DsseEnvelope {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<DsseSignature>,
}

/// One subject entry in an in-toto Statement v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InTotoSubject {
    pub name: String,
    pub digest: BTreeMap<String, String>,
}

/// in-toto Statement v1 (`https://in-toto.io/Statement/v1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InTotoStatement<P = UaV4BundlePredicate> {
    #[serde(rename = "_type")]
    pub statement_type: String,
    pub subject: Vec<InTotoSubject>,
    #[serde(rename = "predicateType")]
    pub predicate_type: String,
    pub predicate: P,
}

/// Summary of `ledger/checkpoint.json` mirrored inside the `v4` predicate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UaV4CheckpointSummary {
    pub checkpoint_id: String,
    pub class: Class,
    pub digest: String,
    pub format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    pub key_id: String,
    pub org_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<i64>,
    pub signed_at: String,
}

/// Optional RFC 6962 Merkle metadata carried in `v4` manifests and predicates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UaV4MerkleRef {
    pub algorithm: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch_id: Option<String>,
    pub file: String,
    pub leaf_canonicalization: String,
    pub root_hash: String,
    pub tree_size: u64,
}

/// Typed `ua` evidence bundle v4 predicate inside the in-toto Statement v1.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UaV4BundlePredicate {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<Value>,
    pub artifact_content: String,
    pub canonicalization: String,
    pub checkpoint: UaV4CheckpointSummary,
    pub class: Class,
    pub counts: Counts,
    pub format: String,
    pub manifest_digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merkle: Option<UaV4MerkleRef>,
    pub org_id: Option<String>,
    pub window: Window,
}

/// Machine-readable DSSE / in-toto verification refusal or cannot-verify error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DsseFailure {
    /// `1` refused (tamper/malformed), `2` cannot verify (unknown predicate
    /// type or trust held back).
    pub exit_code: u8,
    pub reason: &'static str,
    pub detail: String,
}

impl DsseFailure {
    pub fn refuse(reason: &'static str, detail: impl Into<String>) -> Self {
        Self { exit_code: 1, reason, detail: detail.into() }
    }

    pub fn cannot_verify(reason: &'static str, detail: impl Into<String>) -> Self {
        Self { exit_code: 2, reason, detail: detail.into() }
    }
}

impl fmt::Display for DsseFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (exit {}): {}", self.reason, self.exit_code, self.detail)
    }
}

impl std::error::Error for DsseFailure {}

/// Authorship outcome from [`verify_dsse_envelope`].
///
/// Structural and signature-encoding refusals always return `Err(DsseFailure)`
/// with `exit_code == 1`. Trust-root holds (`unanchored`, `unknown_key`,
/// `key_revoked`) are returned in [`DsseAuthorship::HeldBack`] so the caller
/// can continue checking the decoded payload and surface any exit-1 tamper
/// ahead of a held-back exit-2.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DsseAuthorship {
    Verified { key_id: String },
    HeldBack { reason: &'static str, detail: String },
}

/// Result of verifying a DSSE v1.0 envelope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDsse {
    pub authorship: DsseAuthorship,
    pub payload_type: String,
    pub payload_bytes: Vec<u8>,
    pub revoked_cosigners: Vec<String>,
    /// Non-primary co-signer `keyid`s whose signatures were structurally
    /// well-formed (64-byte canonical base64) but not cryptographically
    /// verified against `trust`; always paired with a warning so callers never
    /// present them as verified signers.
    pub unverified_cosigners: Vec<String>,
    pub warnings: Vec<String>,
}

/// Authorship file selection for `v4` bundles.
///
/// `v4` bundles establish authorship exclusively through
/// `attestation.dsse.json`; a legacy `manifest.sig` on disk is ignored and
/// never substitutes for `attestation.dsse.json`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V4AuthorshipFile {
    AttestationDsse { ignored_legacy_manifest_sig: bool },
    Unsigned { ignored_legacy_manifest_sig: bool },
}

/// Select the authorship source for a `v4` bundle from the bundle's top-level
/// relative file paths.
pub fn v4_authorship_file(relative_files: &[&str]) -> V4AuthorshipFile {
    let has_dsse = relative_files.contains(&ATTESTATION_DSSE_FILE);
    let has_legacy_sig = relative_files.contains(&LEGACY_MANIFEST_SIG_FILE);
    if has_dsse {
        V4AuthorshipFile::AttestationDsse { ignored_legacy_manifest_sig: has_legacy_sig }
    } else {
        V4AuthorshipFile::Unsigned { ignored_legacy_manifest_sig: has_legacy_sig }
    }
}

/// Shared DSSE v1.0 Pre-Authentication Encoding (PAE) builder:
///
/// `PAE(type, body) = "DSSEv1 " || dec(len(type)) || " " || type || " " || dec(len(body)) || " " || body`
///
/// Both signing ([`sign_dsse_ed25519`]) and verification
/// ([`verify_dsse_envelope`]) call this single function.
pub fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let prefix = format!("DSSEv1 {} {} {} ", payload_type.len(), payload_type, payload.len());
    let mut out = Vec::with_capacity(prefix.len() + payload.len());
    out.extend_from_slice(prefix.as_bytes());
    out.extend_from_slice(payload);
    out
}

/// Strict canonical RFC 4648 standard base64 decode (with padding, no
/// whitespace, canonical trailing bits).
pub fn decode_strict_base64(raw: &str) -> Result<Vec<u8>, String> {
    if raw.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err("base64 value must not contain whitespace".into());
    }
    let decoded = STANDARD.decode(raw).map_err(|e| format!("invalid standard base64: {e}"))?;
    if STANDARD.encode(&decoded) != raw {
        return Err("base64 value is not canonically encoded".into());
    }
    Ok(decoded)
}

/// Sign `payload` under DSSE v1.0 using RFC 8032 PureEdDSA over raw
/// [`dsse_pae`] bytes (NOT `SHA-256(PAE)`).
pub fn sign_dsse_ed25519(
    signing_key: &SigningKey,
    key_id: &str,
    payload_type: &str,
    payload: &[u8],
) -> DsseEnvelope {
    let pae = dsse_pae(payload_type, payload);
    let sig = signing_key.sign(&pae);
    DsseEnvelope {
        payload_type: payload_type.to_string(),
        payload: STANDARD.encode(payload),
        signatures: vec![DsseSignature { keyid: key_id.to_string(), sig: STANDARD.encode(sig.to_bytes()) }],
    }
}

/// Append an additional PureEdDSA co-signature to an existing DSSE envelope
/// over the shared [`dsse_pae`] framing.
///
/// Refuses an empty `key_id` or a `key_id` already present in
/// `envelope.signatures` so signing cannot produce an envelope the verifier
/// will reject.
pub fn cosign_dsse_ed25519(
    envelope: &mut DsseEnvelope,
    signing_key: &SigningKey,
    key_id: &str,
) -> Result<(), DsseFailure> {
    if key_id.trim().is_empty() {
        return Err(DsseFailure::refuse(
            "invalid_manifest_signature",
            "DSSE signature keyid must not be empty",
        ));
    }
    if envelope.signatures.iter().any(|s| s.keyid == key_id) {
        return Err(DsseFailure::refuse(
            "invalid_manifest_signature",
            format!("duplicate keyid {key_id:?} in DSSE signatures"),
        ));
    }
    let payload_bytes = decode_strict_base64(&envelope.payload).map_err(|e| {
        DsseFailure::refuse("invalid_attestation_envelope", format!("invalid payload base64: {e}"))
    })?;
    let pae = dsse_pae(&envelope.payload_type, &payload_bytes);
    let sig = signing_key.sign(&pae);
    envelope
        .signatures
        .push(DsseSignature { keyid: key_id.to_string(), sig: STANDARD.encode(sig.to_bytes()) });
    Ok(())
}

/// Strict RFC 8032 PureEdDSA verification over arbitrary raw `message` bytes.
pub fn verify_ed25519_pure(
    public_key_hex: &str,
    message: &[u8],
    signature_bytes: &[u8; 64],
) -> Result<(), String> {
    let key: [u8; 32] = hex::decode(public_key_hex.trim())
        .map_err(|_| "public key must be hex")?
        .try_into()
        .map_err(|_| "public key must be 32 bytes")?;
    let vk = VerifyingKey::from_bytes(&key).map_err(|e| format!("not an Ed25519 public key: {e}"))?;
    vk.verify_strict(message, &Signature::from_bytes(signature_bytes))
        .map_err(|e| format!("signature does not verify: {e}"))
}

/// Verify a DSSE v1.0 envelope (`attestation.dsse.json`) against
/// `expected_key_id` (from `ledger/checkpoint.json`) and out-of-band `trust`.
///
/// Enforces:
/// - Strict JSON parsing (`deny_unknown_fields`, no duplicate keys/trailing
///   tokens).
/// - `payloadType == "application/vnd.in-toto+json"`.
/// - Canonical standard base64 on `payload` (single refusal code
///   `"invalid_attestation_envelope"`).
/// - Non-empty `signatures`, non-empty unique `keyid`s, canonical standard
///   base64 64-byte Ed25519 `sig`s across every entry (refusing with
///   `"invalid_manifest_signature"`).
/// - Revoked co-signer reporting in `revoked_cosigners` and `warnings`.
/// - Strict PureEdDSA verification over [`dsse_pae`] against `trust`.
pub fn verify_dsse_envelope(
    envelope_bytes: &[u8],
    expected_key_id: &str,
    trust: &Trust,
) -> Result<VerifiedDsse, DsseFailure> {
    let expected_key_id = expected_key_id.trim();
    let env: DsseEnvelope = parse_strict(envelope_bytes).map_err(|e| {
        DsseFailure::refuse("invalid_attestation_envelope", format!("invalid attestation.dsse.json: {e}"))
    })?;
    if env.payload_type != DSSE_PAYLOAD_TYPE_IN_TOTO {
        return Err(DsseFailure::refuse(
            "invalid_attestation_envelope",
            format!(
                "unsupported DSSE payloadType {:?}; expected {DSSE_PAYLOAD_TYPE_IN_TOTO:?}",
                env.payload_type
            ),
        ));
    }
    let payload_bytes = decode_strict_base64(&env.payload).map_err(|e| {
        DsseFailure::refuse("invalid_attestation_envelope", format!("invalid DSSE payload base64: {e}"))
    })?;
    if env.signatures.is_empty() {
        return Err(DsseFailure::refuse(
            "invalid_attestation_envelope",
            "DSSE envelope must contain at least one signature",
        ));
    }

    let mut seen_keyids: BTreeSet<&str> = BTreeSet::new();
    let mut primary_sig: Option<[u8; 64]> = None;
    let mut revoked_cosigners = Vec::new();
    let mut unverified_cosigners = Vec::new();
    let mut warnings = Vec::new();

    for entry in &env.signatures {
        if entry.keyid.trim().is_empty() {
            return Err(DsseFailure::refuse(
                "invalid_manifest_signature",
                "DSSE signature entry has an empty keyid",
            ));
        }
        if !seen_keyids.insert(entry.keyid.as_str()) {
            return Err(DsseFailure::refuse(
                "invalid_manifest_signature",
                format!("duplicate keyid {:?} in DSSE signatures", entry.keyid),
            ));
        }
        let sig_vec = decode_strict_base64(&entry.sig).map_err(|e| {
            DsseFailure::refuse(
                "invalid_manifest_signature",
                format!("invalid base64 in DSSE signature for keyid {:?}: {e}", entry.keyid),
            )
        })?;
        let sig_arr: [u8; 64] = sig_vec.try_into().map_err(|v: Vec<u8>| {
            DsseFailure::refuse(
                "invalid_manifest_signature",
                format!("DSSE signature for keyid {:?} must be 64 bytes, got {}", entry.keyid, v.len()),
            )
        })?;
        if entry.keyid == expected_key_id {
            primary_sig = Some(sig_arr);
        } else if trust.is_revoked(&entry.keyid) {
            revoked_cosigners.push(entry.keyid.clone());
            warnings.push(format!(
                "co-signature from revoked key {:?} present in {ATTESTATION_DSSE_FILE} (not verified)",
                entry.keyid
            ));
        } else {
            unverified_cosigners.push(entry.keyid.clone());
            warnings.push(format!(
                "additional co-signature for keyid {:?} present in {ATTESTATION_DSSE_FILE} was not verified",
                entry.keyid
            ));
        }
    }

    let pae = dsse_pae(&env.payload_type, &payload_bytes);

    // Match v1–v3 precedence (`verify.rs`): check revocation first (even when
    // the key is also pinned via `trust.anchor`), trim trusted-side key ids,
    // and treat a trust config with only `revoked_key_ids` (no anchor and no
    // keys) as `unanchored` for non-revoked keys.
    let authorship = if trust.is_revoked(expected_key_id) {
        if primary_sig.is_none() {
            return Err(DsseFailure::refuse(
                "invalid_manifest_signature",
                format!("DSSE envelope has no signature for checkpoint key_id {expected_key_id:?}"),
            ));
        }
        DsseAuthorship::HeldBack {
            reason: "key_revoked",
            detail: format!("signing key {expected_key_id:?} is revoked"),
        }
    } else if let Some(anchor) = &trust.anchor {
        if anchor.key_id.trim() != expected_key_id {
            return Err(DsseFailure::refuse(
                "key_mismatch",
                format!(
                    "pinned anchor key_id {:?} disagrees with checkpoint key_id {expected_key_id:?}",
                    anchor.key_id.trim()
                ),
            ));
        }
        let sig = primary_sig.ok_or_else(|| {
            DsseFailure::refuse(
                "invalid_manifest_signature",
                format!("DSSE envelope has no signature for checkpoint key_id {expected_key_id:?}"),
            )
        })?;
        verify_ed25519_pure(anchor.public_key.trim(), &pae, &sig).map_err(|e| {
            DsseFailure::refuse(
                "invalid_manifest_signature",
                format!("DSSE signature does not verify under pinned key {expected_key_id:?}: {e}"),
            )
        })?;
        DsseAuthorship::Verified { key_id: expected_key_id.to_string() }
    } else if !trust.keys.is_empty() {
        let sig = primary_sig.ok_or_else(|| {
            DsseFailure::refuse(
                "invalid_manifest_signature",
                format!("DSSE envelope has no signature for checkpoint key_id {expected_key_id:?}"),
            )
        })?;
        if let Some(k) = trust.keys.iter().find(|k| k.key_id.trim() == expected_key_id) {
            verify_ed25519_pure(k.public_key.trim(), &pae, &sig).map_err(|e| {
                DsseFailure::refuse(
                    "invalid_manifest_signature",
                    format!("DSSE signature does not verify under trusted key {expected_key_id:?}: {e}"),
                )
            })?;
            DsseAuthorship::Verified { key_id: expected_key_id.to_string() }
        } else {
            DsseAuthorship::HeldBack {
                reason: "unknown_key",
                detail: format!("signing key {expected_key_id:?} is not in verifier trust"),
            }
        }
    } else {
        if primary_sig.is_none() {
            return Err(DsseFailure::refuse(
                "invalid_manifest_signature",
                format!("DSSE envelope has no signature for checkpoint key_id {expected_key_id:?}"),
            ));
        }
        DsseAuthorship::HeldBack {
            reason: "unanchored",
            detail: "no pinned key or trust file: integrity only".into(),
        }
    };

    Ok(VerifiedDsse {
        authorship,
        payload_type: env.payload_type,
        payload_bytes,
        revoked_cosigners,
        unverified_cosigners,
        warnings,
    })
}

/// Strict 64-character lowercase ASCII hexadecimal SHA-256 digest predicate
/// (`ua.evidence.bundle.v4` `manifest.files` and in-toto `subject` digests:
/// no whitespace padding, no trimming, no uppercase hex).
pub fn is_strict_lower_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Parse and verify the decoded DSSE payload bytes as a canonical RFC 8785 JCS
/// in-toto Statement v1 carrying a [`UaV4BundlePredicate`].
///
/// This validates strict JSON syntax, exact RFC 8785 JCS canonical bytes,
/// `_type`, `predicateType`, typed deserialization, and sorted lowercase
/// SHA-256 `subject` entries. Callers verifying a full bundle MUST also call
/// [`verify_statement_binds_manifest`] (subject bijection against
/// `manifest.json` and `manifest.files`) and
/// [`verify_predicate_matches_bundle`] (`docs/evidence-v4-design.md` §3.4
/// rule 4, `attestation_predicate_mismatch`).
pub fn parse_and_verify_in_toto_statement(
    payload_bytes: &[u8],
    expected_predicate_type: &str,
) -> Result<InTotoStatement<UaV4BundlePredicate>, DsseFailure> {
    let val = verify_canonical_jcs_bytes(payload_bytes).map_err(|e| match e {
        JcsError::UnsupportedJsonFloat { .. }
        | JcsError::IntegerOutOfSafeRange { .. }
        | JcsError::NonCanonicalJcs => DsseFailure::refuse(e.code(), e.to_string()),
        JcsError::InvalidJson(msg) | JcsError::Serialization(msg) => {
            DsseFailure::refuse("invalid_attestation_statement", msg)
        }
    })?;

    let obj = val.as_object().ok_or_else(|| {
        DsseFailure::refuse("invalid_attestation_statement", "in-toto statement must be a JSON object")
    })?;
    let stmt_type = obj.get("_type").and_then(Value::as_str).ok_or_else(|| {
        DsseFailure::refuse("invalid_attestation_statement", "in-toto statement missing string _type")
    })?;
    if stmt_type != IN_TOTO_STATEMENT_V1_TYPE {
        return Err(DsseFailure::refuse(
            "invalid_attestation_statement",
            format!("unexpected in-toto _type {stmt_type:?}; expected {IN_TOTO_STATEMENT_V1_TYPE:?}"),
        ));
    }
    let pred_type = obj.get("predicateType").and_then(Value::as_str).ok_or_else(|| {
        DsseFailure::refuse("invalid_attestation_statement", "in-toto statement missing string predicateType")
    })?;
    if pred_type.trim().is_empty() {
        return Err(DsseFailure::refuse(
            "invalid_attestation_statement",
            "in-toto statement predicateType must not be empty",
        ));
    }
    if pred_type != expected_predicate_type {
        return Err(DsseFailure::cannot_verify(
            "unsupported_predicate_type",
            format!("unsupported predicateType {pred_type:?}; expected {expected_predicate_type:?}"),
        ));
    }

    let statement: InTotoStatement<UaV4BundlePredicate> = serde_json::from_value(val).map_err(|e| {
        DsseFailure::refuse("invalid_attestation_statement", format!("malformed in-toto statement: {e}"))
    })?;

    // Verify subjects are strictly sorted by `name` with no duplicates and valid sha256 digests.
    let mut prev_name: Option<&str> = None;
    for subj in &statement.subject {
        if subj.name.trim().is_empty() {
            return Err(DsseFailure::refuse(
                "attestation_subject_mismatch",
                "in-toto subject name must not be empty",
            ));
        }
        if let Some(prev) = prev_name
            && subj.name.as_str() <= prev
        {
            return Err(DsseFailure::refuse(
                "attestation_subject_mismatch",
                format!(
                    "in-toto subjects must be strictly sorted by name with no duplicates ({prev:?} vs {:?})",
                    subj.name
                ),
            ));
        }
        prev_name = Some(subj.name.as_str());
        if subj.digest.get("sha256").is_none_or(|d| !is_strict_lower_sha256_hex(d)) {
            return Err(DsseFailure::refuse(
                "attestation_subject_mismatch",
                format!("in-toto subject {:?} missing valid lowercase 64-hex sha256 digest", subj.name),
            ));
        }
    }

    Ok(statement)
}

/// Build the canonically sorted `subject` list for a `v4` bundle:
/// `"manifest.json"` (SHA-256 of raw `manifest.json` bytes) plus every entry
/// in `manifest_files`.
///
/// Enforces strict 64 lowercase ASCII hex digests on every `manifest_files`
/// entry (no whitespace padding, no trimming, no uppercase hex), refusing
/// non-conforming digests with `"invalid_file_digest"`.
pub fn build_v4_subjects(
    manifest_raw_bytes: &[u8],
    manifest_files: &BTreeMap<String, String>,
) -> Result<Vec<InTotoSubject>, DsseFailure> {
    let mut combined: BTreeMap<String, String> = BTreeMap::new();
    for (name, digest) in manifest_files {
        if !is_strict_lower_sha256_hex(digest) {
            return Err(DsseFailure::refuse(
                "invalid_file_digest",
                format!(
                    "v4 manifest.files[{name:?}] digest must be 64 lowercase hex characters (got {digest:?})"
                ),
            ));
        }
        combined.insert(name.clone(), digest.clone());
    }
    combined.insert("manifest.json".into(), sha256_hex(manifest_raw_bytes));
    Ok(combined
        .into_iter()
        .map(|(name, sha)| {
            let mut digest = BTreeMap::new();
            digest.insert("sha256".into(), sha);
            InTotoSubject { name, digest }
        })
        .collect())
}

/// Verify exact 1-to-1 bijection between `statement.subject` and
/// `("manifest.json", SHA-256(manifest_raw_bytes))` U `manifest_files`.
pub fn verify_statement_binds_manifest(
    statement: &InTotoStatement<UaV4BundlePredicate>,
    manifest_raw_bytes: &[u8],
    manifest_files: &BTreeMap<String, String>,
) -> Result<(), DsseFailure> {
    let expected = build_v4_subjects(manifest_raw_bytes, manifest_files)?;
    if statement.subject != expected {
        return Err(DsseFailure::refuse(
            "attestation_subject_mismatch",
            format!(
                "in-toto subject list ({} entries) disagrees with manifest.json and manifest.files ({} entries)",
                statement.subject.len(),
                expected.len()
            ),
        ));
    }
    Ok(())
}

/// Build the [`UaV4CheckpointSummary`] mirrored inside [`UaV4BundlePredicate`]
/// from a parsed [`CheckpointFile`].
pub fn build_v4_checkpoint_summary(cp_file: &CheckpointFile) -> UaV4CheckpointSummary {
    UaV4CheckpointSummary {
        checkpoint_id: cp_file.checkpoint.checkpoint_id.clone(),
        class: cp_file.checkpoint.class,
        digest: cp_file.digest.trim().to_ascii_lowercase(),
        format: cp_file.format.clone(),
        hash: cp_file.checkpoint.hash.as_deref().map(|h| h.trim().to_ascii_lowercase()),
        key_id: cp_file.checkpoint.key_id.clone(),
        org_id: cp_file.checkpoint.org_id.clone(),
        seq: cp_file.checkpoint.seq,
        signed_at: cp_file.checkpoint.signed_at.clone(),
    }
}

/// Build an in-toto Statement v1 carrying [`UaV4BundlePredicate`] from a `v4`
/// [`Manifest`], its raw bytes on disk, and its [`CheckpointFile`].
///
/// Refuses a manifest whose `format` is not [`BUNDLE_FORMAT_V4`] or whose
/// `canonicalization` is missing or not [`CANONICALIZATION_RFC8785_JCS`]
/// (never silently fills in `"rfc8785-jcs"`).
pub fn build_v4_statement(
    manifest: &Manifest,
    manifest_raw_bytes: &[u8],
    cp_file: &CheckpointFile,
    predicate_type: &str,
) -> Result<InTotoStatement<UaV4BundlePredicate>, DsseFailure> {
    if !is_jcs_bundle_format(&manifest.format) {
        return Err(DsseFailure::refuse(
            "invalid_manifest",
            format!(
                "v4/v5 attestation statement requires format {BUNDLE_FORMAT_V4:?} or {BUNDLE_FORMAT_V5:?}, got {:?}",
                manifest.format
            ),
        ));
    }
    let canonicalization = match manifest.canonicalization.as_deref() {
        Some(CANONICALIZATION_RFC8785_JCS) => CANONICALIZATION_RFC8785_JCS.to_string(),
        other => {
            return Err(DsseFailure::refuse(
                "invalid_manifest",
                format!(
                    "v4 manifest must set canonicalization to {CANONICALIZATION_RFC8785_JCS:?}, got {other:?}"
                ),
            ));
        }
    };
    Ok(InTotoStatement {
        statement_type: IN_TOTO_STATEMENT_V1_TYPE.into(),
        subject: build_v4_subjects(manifest_raw_bytes, &manifest.files)?,
        predicate_type: predicate_type.into(),
        predicate: UaV4BundlePredicate {
            anchor: manifest.anchor.clone(),
            artifact_content: manifest.artifact_content.clone(),
            canonicalization,
            checkpoint: build_v4_checkpoint_summary(cp_file),
            class: manifest.class,
            counts: manifest.counts.clone(),
            format: manifest.format.clone(),
            manifest_digest: manifest.digest.trim().to_ascii_lowercase(),
            merkle: manifest.merkle.clone(),
            org_id: manifest.org_id.clone(),
            window: manifest.window.clone(),
        },
    })
}

/// Enforce `docs/evidence-v4-design.md` §3.4 rule 4: every field in
/// `predicate` (`format`, `canonicalization`, `class`, `org_id`,
/// `artifact_content`, `manifest_digest`, `window`, `counts`, `merkle`,
/// `anchor`, and `checkpoint` summary) MUST match `manifest.json` and
/// `ledger/checkpoint.json` identically (`attestation_predicate_mismatch`,
/// exit `1`).
pub fn verify_predicate_matches_bundle(
    predicate: &UaV4BundlePredicate,
    manifest: &Manifest,
    cp_file: &CheckpointFile,
) -> Result<(), DsseFailure> {
    let mismatch = |field: &str, detail: String| {
        DsseFailure::refuse(
            "attestation_predicate_mismatch",
            format!("in-toto predicate.{field} disagrees with bundle: {detail}"),
        )
    };
    if !is_jcs_bundle_format(&predicate.format) || predicate.format != manifest.format {
        return Err(mismatch(
            "format",
            format!("predicate has {:?}, manifest has {:?}", predicate.format, manifest.format),
        ));
    }
    if predicate.canonicalization != CANONICALIZATION_RFC8785_JCS
        || manifest.canonicalization.as_deref() != Some(predicate.canonicalization.as_str())
    {
        return Err(mismatch(
            "canonicalization",
            format!(
                "predicate has {:?}, manifest has {:?}",
                predicate.canonicalization, manifest.canonicalization
            ),
        ));
    }
    if predicate.class != manifest.class {
        return Err(mismatch(
            "class",
            format!("predicate has {:?}, manifest has {:?}", predicate.class, manifest.class),
        ));
    }
    if predicate.org_id != manifest.org_id {
        return Err(mismatch(
            "org_id",
            format!("predicate has {:?}, manifest has {:?}", predicate.org_id, manifest.org_id),
        ));
    }
    if predicate.artifact_content != manifest.artifact_content {
        return Err(mismatch(
            "artifact_content",
            format!(
                "predicate has {:?}, manifest has {:?}",
                predicate.artifact_content, manifest.artifact_content
            ),
        ));
    }
    if !predicate.manifest_digest.trim().eq_ignore_ascii_case(manifest.digest.trim()) {
        return Err(mismatch(
            "manifest_digest",
            format!(
                "predicate has {:?}, manifest has {:?}",
                predicate.manifest_digest.trim(),
                manifest.digest.trim()
            ),
        ));
    }
    if predicate.window != manifest.window {
        return Err(mismatch(
            "window",
            format!("predicate has {:?}, manifest has {:?}", predicate.window, manifest.window),
        ));
    }
    if predicate.counts != manifest.counts {
        return Err(mismatch(
            "counts",
            format!("predicate has {:?}, manifest has {:?}", predicate.counts, manifest.counts),
        ));
    }
    if predicate.merkle != manifest.merkle {
        return Err(mismatch(
            "merkle",
            format!("predicate has {:?}, manifest has {:?}", predicate.merkle, manifest.merkle),
        ));
    }
    if predicate.anchor != manifest.anchor {
        return Err(mismatch(
            "anchor",
            format!("predicate has {:?}, manifest has {:?}", predicate.anchor, manifest.anchor),
        ));
    }

    let pcp = &predicate.checkpoint;
    let cp = &cp_file.checkpoint;
    if pcp.checkpoint_id != cp.checkpoint_id {
        return Err(mismatch(
            "checkpoint.checkpoint_id",
            format!("predicate has {:?}, checkpoint has {:?}", pcp.checkpoint_id, cp.checkpoint_id),
        ));
    }
    if pcp.class != cp.class {
        return Err(mismatch(
            "checkpoint.class",
            format!("predicate has {:?}, checkpoint has {:?}", pcp.class, cp.class),
        ));
    }
    if !pcp.digest.trim().eq_ignore_ascii_case(cp_file.digest.trim()) {
        return Err(mismatch(
            "checkpoint.digest",
            format!("predicate has {:?}, checkpoint has {:?}", pcp.digest.trim(), cp_file.digest.trim()),
        ));
    }
    if pcp.format != cp_file.format {
        return Err(mismatch(
            "checkpoint.format",
            format!("predicate has {:?}, checkpoint has {:?}", pcp.format, cp_file.format),
        ));
    }
    let hash_matches = match (&pcp.hash, &cp.hash) {
        (Some(a), Some(b)) => a.trim().eq_ignore_ascii_case(b.trim()),
        (None, None) => true,
        _ => false,
    };
    if !hash_matches {
        return Err(mismatch(
            "checkpoint.hash",
            format!("predicate has {:?}, checkpoint has {:?}", pcp.hash, cp.hash),
        ));
    }
    if pcp.key_id != cp.key_id {
        return Err(mismatch(
            "checkpoint.key_id",
            format!("predicate has {:?}, checkpoint has {:?}", pcp.key_id, cp.key_id),
        ));
    }
    if pcp.org_id != cp.org_id {
        return Err(mismatch(
            "checkpoint.org_id",
            format!("predicate has {:?}, checkpoint has {:?}", pcp.org_id, cp.org_id),
        ));
    }
    if pcp.seq != cp.seq {
        return Err(mismatch(
            "checkpoint.seq",
            format!("predicate has {:?}, checkpoint has {:?}", pcp.seq, cp.seq),
        ));
    }
    if pcp.signed_at != cp.signed_at {
        return Err(mismatch(
            "checkpoint.signed_at",
            format!("predicate has {:?}, checkpoint has {:?}", pcp.signed_at, cp.signed_at),
        ));
    }
    Ok(())
}

/// Encode a 32-byte Ed25519 public key (64 hex chars) as 44-byte ASN.1 DER
/// SubjectPublicKeyInfo (zero ASN.1 crate dependency).
pub fn ed25519_public_key_hex_to_spki_der(public_key_hex: &str) -> Result<[u8; 44], String> {
    let key: [u8; 32] = hex::decode(public_key_hex.trim())
        .map_err(|_| "public key must be hex")?
        .try_into()
        .map_err(|_| "public key must be 32 bytes")?;
    VerifyingKey::from_bytes(&key).map_err(|e| format!("not a valid Ed25519 public key: {e}"))?;
    let mut der = [0u8; 44];
    der[..12].copy_from_slice(&ED25519_SPKI_PREFIX);
    der[12..].copy_from_slice(&key);
    Ok(der)
}

/// Encode a 32-byte Ed25519 public key (64 hex chars) as RFC 8410 SPKI PEM
/// (standard format for OpenSSL and offline DSSE / in-toto tooling; not yet
/// tested directly with the `cosign` binary).
pub fn ed25519_public_key_hex_to_pem(public_key_hex: &str) -> Result<String, String> {
    let der = ed25519_public_key_hex_to_spki_der(public_key_hex)?;
    let b64 = STANDARD.encode(der);
    Ok(format!("{PEM_PUBLIC_KEY_BEGIN}\n{b64}\n{PEM_PUBLIC_KEY_END}\n"))
}

/// Decode an Ed25519 SPKI PEM public key back into 64 lowercase hex characters.
pub fn ed25519_spki_pem_to_public_key_hex(pem: &str) -> Result<String, String> {
    let lines: Vec<&str> = pem.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if lines.len() < 3
        || lines.first() != Some(&PEM_PUBLIC_KEY_BEGIN)
        || lines.last() != Some(&PEM_PUBLIC_KEY_END)
    {
        return Err(
            "PEM must begin with -----BEGIN PUBLIC KEY----- and end with -----END PUBLIC KEY-----".into()
        );
    }
    let body: String = lines[1..lines.len() - 1].concat();
    let der = decode_strict_base64(&body)?;
    if der.len() != 44 {
        return Err(format!("Ed25519 SPKI DER must be 44 bytes, got {}", der.len()));
    }
    if der[..12] != ED25519_SPKI_PREFIX {
        return Err("SPKI DER header is not an Ed25519 public key (OID 1.3.101.112)".into());
    }
    let raw: [u8; 32] = der[12..44].try_into().expect("slice is 32 bytes");
    VerifyingKey::from_bytes(&raw).map_err(|e| format!("not a valid Ed25519 public key: {e}"))?;
    Ok(hex::encode(raw))
}
