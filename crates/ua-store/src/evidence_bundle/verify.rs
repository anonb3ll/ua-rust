//! Standalone offline evidence bundle verifier (`docs/evidence-export.md`, S4).
//!
//! This module intentionally has **no database dependency**: it never opens,
//! creates, or queries SQLite. It trusts only:
//! 1. Verifier-supplied Ed25519 public keys (`TrustAnchor` / `TrustFile`) and
//!    authoritative revocation list (`revoked_key_ids`).
//! 2. An optional verifier-pinned checkpoint (or genesis) and optional hub
//!    chain cross-check.
//! 3. Its own recomputation over the files in `bundle_dir`.
//!
//! Hardening: refuses symlinks anywhere in `bundle_dir`, refuses non-regular
//! files, caps directory walk depth/entries, and caps per-file and total bytes
//! read before allocating memory.
//!
//! Exit codes:
//! - `0`: verified
//! - `1`: refused (integrity, signature, chain, receipt, trace, downgrade,
//!   symlink/size, or forbidden private/secret content violation — never
//!   downgraded to a warning)
//! - `2`: cannot verify (missing input, unsupported format, unanchored, unknown
//!   or revoked key, unsigned bundle/checkpoint, or incremental bundle missing
//!   its pinned checkpoint)

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use ua_core::UaResult;

use crate::evidence::{CHECKPOINT_FORMAT, Checkpoint, CheckpointClass, TrustAnchor, verify_ed25519};
use crate::ledger::{GENESIS_HASH, HASH_V1, HASH_V2, compute_entry_hash_for_version};

use super::anchor::{
    ANCHOR_COMMIT_FILE, AnchorFailure, AnchorReport, GitCommitAnchor, check_git_anchor,
    parse_manifest_anchor, parse_ssh_ed25519_public_key, ssh_fingerprint,
};
use super::canonical::{empty_org_chain_hash, org_chain_fold, sha256_hex};
use super::egress::{
    CLASS_APPROVALS_IN_DEFAULT_LEDGER, CLASS_CROSS_ORG_EVENTS, CLASS_DELIVERABLES_IN_DEFAULT_LEDGER,
    STUB_CLASSES, WithheldReport, find_forbidden_in_text, find_forbidden_in_value, ledger_row_stub_class,
    parse_strict_json, parse_strict_json_bytes,
};
use super::export_schema::{CLASS_FREE_TEXT_PAYLOAD, CLASS_UNLISTED_PAYLOAD};
use super::{
    ARTIFACT_CONTENT_HASH_ONLY, ApprovalHistory, ApprovalReceipt, ArtifactIndexEntry, BUNDLE_FORMAT,
    BUNDLE_FORMAT_V1, BUNDLE_FORMAT_V2, BUNDLE_FORMAT_V3, BundleCheckpointFile, BundleLedgerEvent,
    BundleManifest, COMPUTATION_DEFINITIONS_FILE, CONFIG_REVISION_CHANNEL, ComputationDefinitionRecord,
    DEF_UNAVAILABLE_OTHER_ORGANIZATION, DEF_UNAVAILABLE_REASONS, EvidenceRow, LABEL_PLACEHOLDER,
    PolicyRevisionRecord, PolicyTimeline, ProducerInfo, REDACTED_CHANNEL, RELEASE_NOT_IN_BUNDLE,
    RELEASE_NOT_PROVABLE_IN_ORG_BUNDLE, RELEASE_RELEASED, RELEASE_REVOKED, RELEASE_UNRELEASED,
    REQUESTED_ID_BY_APPROVAL_ID, REQUESTED_ID_BY_REF_ID, REQUESTER_PAIR_SOURCE_BUNDLE,
    REQUESTER_PAIR_SOURCE_LEDGER, REQUESTER_PAIR_SOURCE_LEGACY_DEFAULT, REQUESTER_PAIR_UNAVAILABLE,
    RESOLVER_IS_REQUESTER_BY_LABEL, RESOLVER_IS_REQUESTER_BY_SNAPSHOT, ReceiptPair, ReceiptPairRef,
    ReleaseEvent, ReleaseState, cmp_ts, derive_evidence_row, extract_sod_tools_from_doc, is_evidence_channel,
    is_known_bundle_format, labels_equal, normalize_decision, normalize_signature_hex, normalize_ts_utc,
    receipt_resolver_is_requester, receipt_resolver_is_requester_source, receipts_carry_pairs,
    release_events, release_state, requested_approval_id_and_source, required_bundle_files,
};
use crate::evidence::Window;
use ua_core::DEFAULT_ORG;

/// Default maximum size of any single file read from a bundle (64 MiB).
pub const MAX_BUNDLE_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Default maximum cumulative bytes read across an entire bundle (256 MiB).
pub const MAX_BUNDLE_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
/// Maximum directory depth walked inside a bundle directory.
const MAX_WALK_DEPTH: usize = 16;
/// Maximum directory entries inspected inside a bundle directory.
const MAX_WALK_ENTRIES: usize = 100_000;

/// Pinned prior `hub` checkpoint head held out of band by the verifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedHubHead {
    pub seq: i64,
    pub hash: String,
}

/// Pinned prior `org` checkpoint head held out of band by the verifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedOrgHead {
    pub org_id: String,
    pub global_head_hash: String,
    pub org_row_count: i64,
    pub org_chain_hash: String,
}

/// Out-of-band hub chain rows used to cross-check an `org` bundle's
/// `global_from_hash` and `global_head_hash` (check 5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubCrossCheck {
    pub events: Vec<BundleLedgerEvent>,
}

/// Out-of-band verifier trust inputs for [`verify_bundle_dir`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BundleVerifyTrust {
    /// One explicitly pinned key (`--anchor-key` + `--anchor-key-id`).
    pub anchor: Option<TrustAnchor>,
    /// Pinned keys from `--trust-file`, used when `anchor` is `None`.
    pub trust_keys: Vec<TrustAnchor>,
    /// Authoritative verifier-side list of revoked key ids.
    pub revoked_key_ids: Vec<String>,
    /// Optional out-of-band pinned `hub` checkpoint head.
    pub pinned_hub: Option<PinnedHubHead>,
    /// Optional out-of-band pinned `org` checkpoint head.
    pub pinned_org: Option<PinnedOrgHead>,
    /// Optional verified global hub events for cross-checking an `org` bundle.
    pub hub_cross_check: Option<HubCrossCheck>,
    /// Pinned git anchor keys (S6), OpenSSH `ssh-ed25519 AAAA...` lines
    /// (`--git-anchor-key`, or `git_anchor_keys` in `--trust-file`).
    pub git_anchor_keys: Vec<String>,
}

impl BundleVerifyTrust {
    pub fn from_anchor(anchor: TrustAnchor) -> Self {
        Self { anchor: Some(anchor), ..Self::default() }
    }

    fn is_revoked(&self, key_id: &str) -> bool {
        self.revoked_key_ids.iter().any(|id| id.trim() == key_id)
    }
}

/// Status of an individual verification claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClaimStatus {
    #[serde(rename = "verified")]
    Verified,
    #[serde(rename = "refused")]
    Refused,
    #[serde(rename = "unverified")]
    Unverified,
    #[serde(rename = "not-applicable")]
    NotApplicable,
    /// The bundle carries the claim only on the exporting hub's word: the
    /// verifier found nothing hash-verified to bind it to.
    #[serde(rename = "hub-asserted")]
    HubAsserted,
    /// The claim holds for the rows in clear, but the bundle carries
    /// redacted stubs the claim cannot see into (a stub could hide an
    /// approval, a release or a row of the window).
    #[serde(rename = "partial")]
    Partial,
}

/// One of the separate verification claims (`integrity`, `authorship`,
/// `completeness`, `separation_of_duties`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimReport {
    pub status: ClaimStatus,
    pub basis: String,
}

impl ClaimReport {
    fn new(status: ClaimStatus, basis: impl Into<String>) -> Self {
        Self { status, basis: basis.into() }
    }

    fn unchecked() -> Self {
        Self::new(ClaimStatus::Unverified, "not yet checked")
    }
}

/// Appended to receipt, cross-link and separation-of-duties bases whenever the
/// bundle carries redacted stubs.
const REDACTED_COVERAGE_NOTE: &str = "covers unredacted ledger rows only: each redacted hash-only stub is the \
     exporter's assertion that the row was private, and receipts, cross-links and separation of duties cannot be \
     checked against a row whose payload is withheld";

/// Unhashed legacy prefix reported explicitly (check 11).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyPrefixReport {
    pub count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seq: Option<i64>,
}

/// Redacted hash-only ledger rows reported explicitly (chain-linked only,
/// payload omitted and therefore not row-hash-verified).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedEventsReport {
    pub count: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seqs: Vec<i64>,
}

/// Summary of attested computation receipts and deterministic verdicts checked
/// offline (`docs/attested-computations.md` §5, `#3158` Slice 3b).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputationsReport {
    pub receipt_count: u64,
    pub verified_count: u64,
    pub failed_count: u64,
    pub unattested_count: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mismatch_codes: BTreeMap<String, u64>,
}

/// Complete machine-readable verdict from [`verify_bundle_dir`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BundleVerdict {
    pub ok: bool,
    pub exit_code: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offending: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class: Option<CheckpointClass>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bundle_digest: Option<String>,
    pub integrity: ClaimReport,
    pub authorship: ClaimReport,
    pub completeness: ClaimReport,
    pub separation_of_duties: ClaimReport,
    /// Approval receipts: bound to hash-verified ledger events, or not covered.
    #[serde(default = "ClaimReport::unchecked")]
    pub approvals: ClaimReport,
    /// `artifacts/index.json`: every entry is bound to a hash-verified
    /// `agent.deliverable.*` event (else hub-asserted), and every release row
    /// in the bundle's scope has an entry (`artifact_index_incomplete`
    /// otherwise).
    #[serde(default = "ClaimReport::unchecked")]
    pub artifacts: ClaimReport,
    /// The external anchor (S6): `not-applicable` when the bundle carries
    /// none, `verified` when its signed commit binds the checkpoint under a
    /// pinned key. A verified anchor proves the git key holder signed a
    /// commit naming this checkpoint; its time is the signer's assertion.
    #[serde(default = "ClaimReport::unchecked")]
    pub anchor: ClaimReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor_detail: Option<AnchorReport>,
    /// Attested computations (`docs/attested-computations.md` §5, `#3158`
    /// Slice 3b): receipt-to-verdict cryptographic linkage and v3 definition
    /// hash binding.
    #[serde(default = "ClaimReport::unchecked")]
    pub computations: ClaimReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub computations_detail: Option<ComputationsReport>,
    pub unhashed_legacy_prefix: LegacyPrefixReport,
    #[serde(default)]
    pub redacted_events: RedactedEventsReport,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withheld: Option<WithheldReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer: Option<ProducerInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl BundleVerdict {
    fn base() -> Self {
        Self {
            ok: false,
            exit_code: 2,
            reason: None,
            detail: None,
            offending: None,
            class: None,
            org_id: None,
            bundle_digest: None,
            integrity: ClaimReport::new(ClaimStatus::Unverified, "not yet checked"),
            authorship: ClaimReport::new(ClaimStatus::Unverified, "not yet checked"),
            completeness: ClaimReport::new(ClaimStatus::Unverified, "not yet checked"),
            separation_of_duties: ClaimReport::new(
                ClaimStatus::NotApplicable,
                "no separation-of-duties-governed approvals checked",
            ),
            approvals: ClaimReport::unchecked(),
            artifacts: ClaimReport::unchecked(),
            anchor: ClaimReport::unchecked(),
            anchor_detail: None,
            computations: ClaimReport::unchecked(),
            computations_detail: None,
            unhashed_legacy_prefix: LegacyPrefixReport::default(),
            redacted_events: RedactedEventsReport::default(),
            withheld: None,
            producer: None,
            warnings: Vec::new(),
        }
    }

    fn set_refuse(&mut self, reason: &str, detail: impl Into<String>, offending: Option<Value>) {
        self.ok = false;
        self.exit_code = 1;
        self.reason = Some(reason.to_string());
        self.detail = Some(detail.into());
        self.offending = offending;
    }

    fn refuse(mut self, reason: &str, detail: impl Into<String>, offending: Option<Value>) -> Self {
        self.set_refuse(reason, detail, offending);
        self
    }

    fn cannot_verify(mut self, reason: &str, detail: impl Into<String>, offending: Option<Value>) -> Self {
        self.ok = false;
        self.exit_code = 2;
        self.reason = Some(reason.to_string());
        self.detail = Some(detail.into());
        self.offending = offending;
        self
    }
}

/// The anchor claim's basis for a bundle that carries no anchor.
const NO_ANCHOR_BASIS: &str = "no external anchor: the bundle proves integrity and authorship as its class allows, \
     not that it existed before any time";

/// A verdict reason, its detail, and the offending field or file.
type Finding = (&'static str, String, Option<Value>);

type DeferredCannotVerify = Option<Finding>;

/// The claim a [`Refusal`] marks as refused.
#[derive(Debug, Clone, Copy)]
enum RefusedClaim {
    Integrity,
    Authorship,
    Completeness,
}

/// A refusal (exit 1) from a check shared by the main path and
/// [`unknown_field_gate`].
struct Refusal {
    claim: RefusedClaim,
    basis: String,
    finding: Finding,
}

impl Refusal {
    fn new(
        claim: RefusedClaim,
        basis: impl Into<String>,
        reason: &'static str,
        detail: impl Into<String>,
        offending: Option<Value>,
    ) -> Self {
        Self { claim, basis: basis.into(), finding: (reason, detail.into(), offending) }
    }

    fn integrity(reason: &'static str, detail: String, offending: Option<Value>) -> Self {
        Self::new(RefusedClaim::Integrity, detail.clone(), reason, detail, offending)
    }

    fn apply(self, mut verdict: BundleVerdict) -> BundleVerdict {
        let claim = ClaimReport::new(ClaimStatus::Refused, self.basis);
        match self.claim {
            RefusedClaim::Integrity => verdict.integrity = claim,
            RefusedClaim::Authorship => verdict.authorship = claim,
            RefusedClaim::Completeness => verdict.completeness = claim,
        }
        let (reason, detail, offending) = self.finding;
        verdict.refuse(reason, detail, offending)
    }
}

/// What a bundle with an unknown bundle `format` or `artifact_content` must
/// show before that field is honoured as "cannot verify" (exit 2): every
/// check that does not depend on it holds. Those checks are the manifest
/// digest, the manifest paths and every listed file's SHA-256, and a
/// `ledger/checkpoint.json` that is listed and strict JSON with a string
/// `format`. Then it depends on the checkpoint's own `format`:
///
/// - **Known**: the checkpoint's fields, its agreement with the manifest and
///   its digest; the checkpoint signature and `manifest.sig` under the key
///   the checkpoint names when the verifier pinned it; and the pinned
///   `hub`/`org` head against the checkpoint.
/// - **Unknown** as well: the checkpoint's fields are not read. Only
///   `manifest.sig` is checked, under the key `checkpoint.key_id` names (`""`
///   when it names none). Neither the checkpoint signature nor a pinned head
///   is checked, so a bundle with a pin set stays exit 2 unchecked (the
///   owner's decision, `docs/evidence-export.md`, check 3).
///
/// Each failure is the refusal (exit 1) the main path gives for it, so an
/// unknown field injected into a tampered bundle never turns "tampered" into
/// "upgrade your verifier". The ledger rows are not read: their schema
/// belongs to the format this verifier does not know. Returns the refusal,
/// or `Ok` to go on to "cannot verify".
fn unknown_field_gate(
    bundle_dir: &Path,
    manifest: &BundleManifest,
    trust: &BundleVerifyTrust,
    max_file_bytes: u64,
    total_read: &mut u64,
    max_total_bytes: u64,
) -> Result<(), Refusal> {
    let manifest_digest = check_manifest_digest(manifest)?;
    check_manifest_paths(manifest)?;
    let files = read_listed_files(bundle_dir, manifest, max_file_bytes, total_read, max_total_bytes)?;
    let cp_rel = "ledger/checkpoint.json";
    let Some(cp_bytes) = files.get(cp_rel) else {
        return Err(Refusal::new(
            RefusedClaim::Integrity,
            format!("required file {cp_rel:?} missing from manifest"),
            "missing_required_file",
            format!("required bundle file {cp_rel:?} is missing from manifest.files"),
            Some(json!({ "file": cp_rel })),
        ));
    };
    let cp_value = parse_strict_json_bytes(cp_bytes).map_err(invalid_checkpoint)?;
    let Some(cp_format) = cp_value.get("format").and_then(Value::as_str) else {
        return Err(invalid_checkpoint("missing string field `format`".into()));
    };
    if cp_format != CHECKPOINT_FORMAT {
        // A checkpoint format this verifier does not know either: only
        // manifest.sig can be checked, under the key the checkpoint names.
        // A checkpoint that names no key names "", which is never the key
        // pinned with --anchor-key (`key_mismatch`) and never in a trust
        // file (`unknown_key`). No pinned head is compared: the checkpoint's
        // fields are not read.
        let key_id =
            cp_value.get("checkpoint").and_then(|c| c.get("key_id")).and_then(Value::as_str).unwrap_or("");
        check_signatures(bundle_dir, trust, key_id, None, &manifest_digest, total_read, max_total_bytes)?;
        return Ok(());
    }
    let cp_file: BundleCheckpointFile = parse_strict(cp_bytes).map_err(invalid_checkpoint)?;
    let cp_digest = check_checkpoint(&cp_file, manifest)?;
    check_signatures(
        bundle_dir,
        trust,
        &cp_file.checkpoint.key_id,
        Some((&cp_file, &cp_digest)),
        &manifest_digest,
        total_read,
        max_total_bytes,
    )?;
    check_pins_against_checkpoint(&cp_file.checkpoint, trust)
}

fn invalid_checkpoint(e: String) -> Refusal {
    Refusal::new(
        RefusedClaim::Integrity,
        format!("invalid checkpoint.json: {e}"),
        "invalid_checkpoint",
        format!("invalid ledger/checkpoint.json: {e}"),
        Some(json!({ "file": "ledger/checkpoint.json" })),
    )
}

/// The manifest digest, recomputed and compared with the one it claims.
fn check_manifest_digest(manifest: &BundleManifest) -> Result<String, Refusal> {
    let digest = manifest.recompute_digest().map_err(|e| {
        Refusal::new(
            RefusedClaim::Integrity,
            format!("canonical encoding failed: {e}"),
            "manifest_canonical_error",
            format!("failed to recompute manifest digest: {e}"),
            Some(json!({ "file": "manifest.json" })),
        )
    })?;
    if !manifest.digest.trim().eq_ignore_ascii_case(&digest) {
        return Err(Refusal::new(
            RefusedClaim::Integrity,
            "manifest.json digest mismatch",
            "manifest_digest_mismatch",
            format!(
                "manifest.json claims digest {} but recomputed digest is {digest}",
                manifest.digest.trim()
            ),
            Some(json!({ "file": "manifest.json", "field": "digest" })),
        ));
    }
    Ok(digest)
}

/// Every `manifest.files` path is clean and relative, and none is a file the
/// manifest cannot hash (`manifest.json`, `manifest.sig`, `producer.json`).
fn check_manifest_paths(manifest: &BundleManifest) -> Result<(), Refusal> {
    for rel in manifest.files.keys() {
        if !is_safe_manifest_rel_path(rel)
            || matches!(rel.as_str(), "manifest.json" | "manifest.sig" | "producer.json")
        {
            return Err(Refusal::new(
                RefusedClaim::Integrity,
                format!("illegal path {rel:?} in manifest.files"),
                "invalid_manifest_path",
                format!("illegal path {rel:?} listed in manifest.files"),
                Some(json!({ "file": rel })),
            ));
        }
    }
    Ok(())
}

/// Read every file `manifest.files` lists and check its SHA-256. The paths
/// must have passed [`check_manifest_paths`].
fn read_listed_files(
    bundle_dir: &Path,
    manifest: &BundleManifest,
    max_file_bytes: u64,
    total_read: &mut u64,
    max_total_bytes: u64,
) -> Result<BTreeMap<String, Vec<u8>>, Refusal> {
    let mut file_bytes = BTreeMap::new();
    for (rel, expected_sha) in &manifest.files {
        let offending = Some(json!({ "file": rel }));
        let bytes =
            match read_bundle_file_checked(bundle_dir, rel, max_file_bytes, total_read, max_total_bytes) {
                Ok(b) => b,
                Err(SafeReadError::Symlink(msg)) => {
                    return Err(Refusal::integrity("symlink_not_allowed", msg, offending));
                }
                Err(SafeReadError::TooLarge(msg)) => {
                    return Err(Refusal::integrity("file_too_large", msg, offending));
                }
                Err(SafeReadError::NonRegular(msg)) => {
                    return Err(Refusal::integrity("invalid_file_type", msg, offending));
                }
                Err(SafeReadError::NotFound) | Err(SafeReadError::Io(_)) => {
                    return Err(Refusal::new(
                        RefusedClaim::Integrity,
                        format!("missing hashed file {rel:?}"),
                        "missing_file",
                        format!("hashed file {rel:?} listed in manifest.json is missing on disk"),
                        offending,
                    ));
                }
            };
        let actual_sha = sha256_hex(&bytes);
        if !actual_sha.eq_ignore_ascii_case(expected_sha.trim()) {
            return Err(Refusal::new(
                RefusedClaim::Integrity,
                format!("sha256 mismatch on hashed file {rel:?}"),
                "file_digest_mismatch",
                format!(
                    "hashed file {rel:?} sha256 mismatch (manifest {}, actual {actual_sha})",
                    expected_sha.trim()
                ),
                offending,
            ));
        }
        file_bytes.insert(rel.clone(), bytes);
    }
    Ok(file_bytes)
}

/// The checkpoint's fields, its agreement with the manifest, and its digest.
/// Returns the recomputed checkpoint digest.
fn check_checkpoint(cp_file: &BundleCheckpointFile, manifest: &BundleManifest) -> Result<String, Refusal> {
    let cp_offending = || Some(json!({ "file": "ledger/checkpoint.json" }));
    if let Err(e) = cp_file.checkpoint.validate_fields() {
        return Err(Refusal::new(
            RefusedClaim::Integrity,
            format!("invalid checkpoint fields: {e}"),
            "invalid_checkpoint_fields",
            format!("invalid checkpoint fields: {e}"),
            cp_offending(),
        ));
    }
    if cp_file.checkpoint.class != manifest.class || cp_file.checkpoint.org_id != manifest.org_id {
        return Err(Refusal::new(
            RefusedClaim::Integrity,
            "manifest class/org_id disagrees with checkpoint",
            "manifest_checkpoint_mismatch",
            "manifest class or org_id does not match ledger/checkpoint.json",
            cp_offending(),
        ));
    }
    let digest = cp_file.checkpoint.digest();
    if !cp_file.digest.trim().eq_ignore_ascii_case(&digest) {
        return Err(Refusal::new(
            RefusedClaim::Integrity,
            "checkpoint digest mismatch",
            "checkpoint_digest_mismatch",
            format!(
                "ledger/checkpoint.json claims digest {} but recomputed digest is {digest}",
                cp_file.digest.trim()
            ),
            Some(json!({ "file": "ledger/checkpoint.json", "field": "digest" })),
        ));
    }
    Ok(digest)
}

/// Check 3's outcome when nothing was refused.
enum Authorship {
    /// The signatures verify under the pinned key.
    Verified,
    /// Authorship cannot be established: exit 2 unless a later check refuses.
    Unverified { basis: String, finding: Finding },
}

fn unverified(
    basis: impl Into<String>,
    reason: &'static str,
    detail: impl Into<String>,
    offending: Value,
) -> Result<Authorship, Refusal> {
    Ok(Authorship::Unverified { basis: basis.into(), finding: (reason, detail.into(), Some(offending)) })
}

/// Check 3: the checkpoint signature and `manifest.sig` against the key the
/// verifier pinned for `key_id`. `checkpoint` is the parsed checkpoint with
/// its recomputed digest, or `None` when its format is one this verifier
/// does not know; only `manifest.sig` is checked then.
fn check_signatures(
    bundle_dir: &Path,
    trust: &BundleVerifyTrust,
    key_id: &str,
    checkpoint: Option<(&BundleCheckpointFile, &str)>,
    manifest_digest: &str,
    total_read: &mut u64,
    max_total_bytes: u64,
) -> Result<Authorship, Refusal> {
    let sig_file = || Some(json!({ "file": "manifest.sig" }));
    let manifest_sig_raw =
        match read_bundle_file_checked(bundle_dir, "manifest.sig", 4096, total_read, max_total_bytes) {
            Ok(b) => Some(String::from_utf8(b).map_err(|_| {
                Refusal::new(
                    RefusedClaim::Authorship,
                    "manifest.sig is not valid UTF-8",
                    "invalid_manifest_signature",
                    "manifest.sig is not valid UTF-8",
                    sig_file(),
                )
            })?),
            Err(SafeReadError::NotFound) => None,
            Err(SafeReadError::Symlink(msg)) => {
                return Err(Refusal::integrity("symlink_not_allowed", msg, sig_file()));
            }
            Err(SafeReadError::TooLarge(msg)) => {
                return Err(Refusal::integrity("file_too_large", msg, sig_file()));
            }
            Err(SafeReadError::NonRegular(msg)) | Err(SafeReadError::Io(msg)) => {
                return Err(Refusal::new(
                    RefusedClaim::Authorship,
                    msg.clone(),
                    "invalid_manifest_signature",
                    msg,
                    sig_file(),
                ));
            }
        };
    if trust.is_revoked(key_id) {
        return unverified(
            format!("key {key_id:?} is revoked by verifier trust"),
            "key_revoked",
            format!("signing key {key_id:?} is revoked by verifier trust"),
            json!({ "key_id": key_id }),
        );
    }
    if checkpoint.is_some_and(|(cp, _)| cp.signature.is_none()) {
        return unverified(
            "checkpoint is unsigned",
            "unsigned_checkpoint",
            "ledger/checkpoint.json carries no signature",
            json!({ "file": "ledger/checkpoint.json" }),
        );
    }
    let Some(manifest_sig_raw) = manifest_sig_raw else {
        return unverified(
            "manifest.sig is missing",
            "unsigned_bundle",
            "manifest.sig is missing; bundle proves integrity only, not authorship",
            json!({ "file": "manifest.sig" }),
        );
    };
    let cp_sig = match checkpoint {
        Some((cp, _)) => {
            Some(normalize_signature_hex(cp.signature.as_deref().unwrap_or("")).map_err(|e| {
                Refusal::new(
                    RefusedClaim::Authorship,
                    format!("invalid checkpoint signature: {e}"),
                    "invalid_checkpoint_signature",
                    format!("invalid checkpoint signature encoding: {e}"),
                    Some(json!({ "file": "ledger/checkpoint.json", "field": "signature" })),
                )
            })?)
        }
        None => None,
    };
    let manifest_sig = normalize_signature_hex(&manifest_sig_raw).map_err(|e| {
        Refusal::new(
            RefusedClaim::Authorship,
            format!("invalid manifest.sig: {e}"),
            "invalid_manifest_signature",
            format!("invalid manifest.sig encoding: {e}"),
            sig_file(),
        )
    })?;

    let pk = if let Some(anchor) = &trust.anchor {
        if anchor.key_id.trim() != key_id {
            return Err(Refusal::new(
                RefusedClaim::Authorship,
                format!("key_id mismatch: expected {:?}, found {:?}", anchor.key_id.trim(), key_id),
                "key_mismatch",
                format!(
                    "pinned anchor key_id {:?} does not match bundle key_id {:?}",
                    anchor.key_id.trim(),
                    key_id
                ),
                Some(json!({ "expected": anchor.key_id.trim(), "found": key_id })),
            ));
        }
        anchor.public_key.trim().to_ascii_lowercase()
    } else if !trust.trust_keys.is_empty() {
        match trust.trust_keys.iter().find(|k| k.key_id.trim() == key_id) {
            Some(k) => k.public_key.trim().to_ascii_lowercase(),
            None => {
                return unverified(
                    format!("key {key_id:?} is not present in verifier trust file"),
                    "unknown_key",
                    format!("signing key {key_id:?} is unknown to verifier trust"),
                    json!({ "key_id": key_id }),
                );
            }
        }
    } else {
        return unverified(
            "no out-of-band trust anchor or trust file supplied (integrity only, not authorship)",
            "unanchored",
            "no --anchor-key/--anchor-key-id or --trust-file supplied; cannot verify authorship",
            json!({ "key_id": key_id }),
        );
    };

    if let (Some((_, cp_digest)), Some(cp_sig)) = (checkpoint, cp_sig.as_deref())
        && verify_ed25519(&pk, cp_digest, cp_sig).is_err()
    {
        return Err(Refusal::new(
            RefusedClaim::Authorship,
            "checkpoint Ed25519 signature invalid",
            "invalid_checkpoint_signature",
            "ledger/checkpoint.json Ed25519 signature does not verify against pinned key",
            Some(json!({ "file": "ledger/checkpoint.json", "key_id": key_id })),
        ));
    }
    if verify_ed25519(&pk, manifest_digest, &manifest_sig).is_err() {
        return Err(Refusal::new(
            RefusedClaim::Authorship,
            "manifest.sig Ed25519 signature invalid",
            "invalid_manifest_signature",
            "manifest.sig Ed25519 signature does not verify against pinned key",
            Some(json!({ "file": "manifest.sig", "key_id": key_id })),
        ));
    }
    Ok(Authorship::Verified)
}

/// The pinned `hub`/`org` head checks that need only the checkpoint, for a
/// bundle whose rows this verifier cannot read. The main path makes them
/// against the rows as well (check 5), which this does not replace.
fn check_pins_against_checkpoint(cp: &Checkpoint, trust: &BundleVerifyTrust) -> Result<(), Refusal> {
    match cp.class {
        CheckpointClass::Hub => {
            let (Some(pin), Some(seq), Some(hash)) = (&trust.pinned_hub, cp.seq, cp.hash.as_deref()) else {
                return Ok(());
            };
            if pin.seq > seq {
                return Err(Refusal::new(
                    RefusedClaim::Completeness,
                    format!("bundle ends at seq {seq}, earlier than pinned seq {}", pin.seq),
                    "shortened_range",
                    format!("hub bundle ends at seq {seq}, before pinned checkpoint seq {}", pin.seq),
                    Some(json!({ "pinned_seq": pin.seq, "checkpoint_seq": seq })),
                ));
            }
            if pin.seq == seq && !pin.hash.eq_ignore_ascii_case(hash) {
                return Err(Refusal::new(
                    RefusedClaim::Completeness,
                    format!("pinned checkpoint mismatch at seq {}", pin.seq),
                    "pinned_checkpoint_mismatch",
                    format!(
                        "checkpoint hash at pinned seq {} does not match pinned checkpoint hash",
                        pin.seq
                    ),
                    Some(json!({ "seq": pin.seq })),
                ));
            }
        }
        CheckpointClass::Org => {
            let Some(pin) = &trust.pinned_org else {
                return Ok(());
            };
            let (Some(org), Some(from), Some(count), Some(chain)) = (
                cp.org_id.as_deref(),
                cp.global_from_hash.as_deref(),
                cp.org_row_count,
                cp.org_chain_hash.as_deref(),
            ) else {
                return Ok(());
            };
            if pin.org_id != org {
                return Err(Refusal::new(
                    RefusedClaim::Completeness,
                    "pinned org checkpoint org_id mismatch",
                    "pinned_org_mismatch",
                    format!("pinned org checkpoint is for {:?}, bundle is for {org:?}", pin.org_id),
                    Some(json!({ "expected_org_id": pin.org_id, "found_org_id": org })),
                ));
            }
            if pin.org_row_count > count {
                return Err(Refusal::new(
                    RefusedClaim::Completeness,
                    format!("org_row_count {count} regressed below pinned {}", pin.org_row_count),
                    "shortened_range",
                    format!("org checkpoint org_row_count {count} is less than pinned {}", pin.org_row_count),
                    Some(json!({ "pinned_org_row_count": pin.org_row_count, "org_row_count": count })),
                ));
            }
            if !pin.global_head_hash.eq_ignore_ascii_case(from) {
                return Err(Refusal::new(
                    RefusedClaim::Completeness,
                    "org checkpoint global_from_hash does not continue from pinned global_head_hash",
                    "org_window_gap",
                    format!(
                        "org checkpoint global_from_hash {from:?} does not match pinned global_head_hash {:?}",
                        pin.global_head_hash
                    ),
                    Some(json!({ "expected": pin.global_head_hash, "found": from })),
                ));
            }
            // A window with no rows after the pin: the running hash cannot move.
            let pinned_chain = if count == 0 { empty_org_chain_hash() } else { pin.org_chain_hash.clone() };
            if pin.org_row_count == count && !pinned_chain.eq_ignore_ascii_case(chain) {
                return Err(Refusal::new(
                    RefusedClaim::Completeness,
                    "org_chain_hash disagrees with the pinned checkpoint",
                    "org_chain_hash_mismatch",
                    format!(
                        "org checkpoint org_chain_hash {chain} disagrees with pinned {pinned_chain} at the same count"
                    ),
                    Some(json!({ "expected": pinned_chain, "found": chain })),
                ));
            }
        }
    }
    Ok(())
}

/// The checkpoint public key the verifier pinned for `key_id`, if any.
fn checkpoint_pinned_key(trust: &BundleVerifyTrust, key_id: &str) -> Option<[u8; 32]> {
    let hex_key = match &trust.anchor {
        Some(a) if a.key_id.trim() == key_id => Some(a.public_key.trim()),
        Some(_) => None,
        None => trust.trust_keys.iter().find(|k| k.key_id.trim() == key_id).map(|k| k.public_key.trim()),
    }?;
    hex::decode(hex_key).ok()?.try_into().ok()
}

enum SafeReadError {
    NotFound,
    Symlink(String),
    NonRegular(String),
    TooLarge(String),
    Io(String),
}

/// Safely read a relative file inside `root` without following any symlink at
/// any path component, refusing non-regular files, and enforcing per-file and
/// total byte limits before reading into memory.
fn read_bundle_file_checked(
    root: &Path,
    rel: &str,
    max_file_bytes: u64,
    total_read: &mut u64,
    max_total_bytes: u64,
) -> Result<Vec<u8>, SafeReadError> {
    let mut cur = PathBuf::from(root);
    for seg in rel.split('/') {
        cur.push(seg);
        let meta = match std::fs::symlink_metadata(&cur) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(SafeReadError::NotFound),
            Err(e) => return Err(SafeReadError::Io(format!("stat {rel:?}: {e}"))),
        };
        if meta.file_type().is_symlink() {
            return Err(SafeReadError::Symlink(format!("refusing symlink at {rel:?}")));
        }
    }
    let meta =
        std::fs::symlink_metadata(&cur).map_err(|e| SafeReadError::Io(format!("stat {rel:?}: {e}")))?;
    if meta.file_type().is_symlink() {
        return Err(SafeReadError::Symlink(format!("refusing symlink at {rel:?}")));
    }
    if !meta.file_type().is_file() {
        return Err(SafeReadError::NonRegular(format!("refusing non-regular file {rel:?}")));
    }
    if meta.len() > max_file_bytes {
        return Err(SafeReadError::TooLarge(format!(
            "file {rel:?} size {} exceeds limit {max_file_bytes} bytes",
            meta.len()
        )));
    }
    if total_read.saturating_add(meta.len()) > max_total_bytes {
        return Err(SafeReadError::TooLarge(format!(
            "bundle total size exceeds limit {max_total_bytes} bytes at {rel:?}"
        )));
    }
    let file = std::fs::File::open(&cur).map_err(|e| SafeReadError::Io(format!("opening {rel:?}: {e}")))?;
    let mut buf = Vec::with_capacity(meta.len().min(max_file_bytes) as usize);
    file.take(max_file_bytes.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| SafeReadError::Io(format!("reading {rel:?}: {e}")))?;
    if buf.len() as u64 > max_file_bytes {
        return Err(SafeReadError::TooLarge(format!("file {rel:?} exceeds limit {max_file_bytes} bytes")));
    }
    *total_read = total_read.saturating_add(buf.len() as u64);
    if *total_read > max_total_bytes {
        return Err(SafeReadError::TooLarge(format!(
            "bundle total size exceeds limit {max_total_bytes} bytes at {rel:?}"
        )));
    }
    Ok(buf)
}

/// Verify a `hub` bundle against `trust` and load its `ledger/events.jsonl`
/// for use as [`HubCrossCheck`] when verifying an `org` bundle.
pub fn load_verified_hub_cross_check(
    hub_bundle_dir: &Path,
    trust: &BundleVerifyTrust,
) -> UaResult<Result<HubCrossCheck, BundleVerdict>> {
    let hub_trust = BundleVerifyTrust {
        anchor: trust.anchor.clone(),
        trust_keys: trust.trust_keys.clone(),
        revoked_key_ids: trust.revoked_key_ids.clone(),
        pinned_hub: trust.pinned_hub.clone(),
        pinned_org: None,
        hub_cross_check: None,
        git_anchor_keys: trust.git_anchor_keys.clone(),
    };
    let verdict = verify_bundle_dir(hub_bundle_dir, &hub_trust)?;
    if !verdict.ok {
        return Ok(Err(verdict));
    }
    if verdict.class != Some(CheckpointClass::Hub) {
        return Ok(Err(BundleVerdict::base().cannot_verify(
            "invalid_hub_bundle",
            "hub cross-check bundle must be class \"hub\"",
            None,
        )));
    }
    let mut total_read = 0u64;
    let bytes = read_bundle_file_checked(
        hub_bundle_dir,
        "ledger/events.jsonl",
        MAX_BUNDLE_FILE_BYTES,
        &mut total_read,
        MAX_BUNDLE_TOTAL_BYTES,
    )
    .map_err(|e| {
        let msg = match e {
            SafeReadError::NotFound => "missing ledger/events.jsonl".into(),
            SafeReadError::Symlink(s)
            | SafeReadError::NonRegular(s)
            | SafeReadError::TooLarge(s)
            | SafeReadError::Io(s) => s,
        };
        ua_core::UaError::internal(format!("reading hub bundle events.jsonl: {msg}"))
    })?;
    let events = parse_jsonl::<BundleLedgerEvent>(&bytes)
        .map_err(|e| ua_core::UaError::internal(format!("parsing hub bundle events.jsonl: {e}")))?;
    Ok(Ok(HubCrossCheck { events }))
}

/// Verify an exported evidence bundle directory offline against `trust`.
///
/// Implements all 12 checks from `docs/evidence-export.md` and returns a
/// [`BundleVerdict`] with exit code `0` (verified), `1` (refused), or `2`
/// (cannot verify). Never touches any hub database or configuration.
pub fn verify_bundle_dir(bundle_dir: &Path, trust: &BundleVerifyTrust) -> UaResult<BundleVerdict> {
    verify_bundle_dir_with_limits(bundle_dir, trust, MAX_BUNDLE_FILE_BYTES, MAX_BUNDLE_TOTAL_BYTES)
}

/// Like [`verify_bundle_dir`], with caller-specified per-file and total byte
/// limits (useful for testing size caps without writing tens of megabytes).
pub fn verify_bundle_dir_with_limits(
    bundle_dir: &Path,
    trust: &BundleVerifyTrust,
    max_file_bytes: u64,
    max_total_bytes: u64,
) -> UaResult<BundleVerdict> {
    let mut verdict = BundleVerdict::base();

    let root_meta = match std::fs::symlink_metadata(bundle_dir) {
        Ok(m) => m,
        Err(_) => {
            return Ok(verdict.cannot_verify(
                "missing_bundle_dir",
                format!("bundle directory {} does not exist", bundle_dir.display()),
                Some(json!({ "path": bundle_dir.display().to_string() })),
            ));
        }
    };
    if root_meta.file_type().is_symlink() {
        verdict.integrity = ClaimReport::new(ClaimStatus::Refused, "bundle root is a symlink");
        return Ok(verdict.refuse(
            "symlink_not_allowed",
            format!("refusing bundle directory symlink {}", bundle_dir.display()),
            Some(json!({ "path": bundle_dir.display().to_string() })),
        ));
    }
    if !root_meta.file_type().is_dir() {
        return Ok(verdict.cannot_verify(
            "missing_bundle_dir",
            format!("bundle path {} is not a directory", bundle_dir.display()),
            Some(json!({ "path": bundle_dir.display().to_string() })),
        ));
    }

    // Walk bundle_dir without following symlinks: refuse any symlink or
    // runaway directory tree immediately before reading any file.
    let mut disk_files = BTreeSet::new();
    let mut walked_entries = 0usize;
    if let Err((reason, detail, offending)) =
        collect_relative_files_safe(bundle_dir, bundle_dir, 0, &mut walked_entries, &mut disk_files)
    {
        verdict.integrity = ClaimReport::new(ClaimStatus::Refused, detail.clone());
        return Ok(verdict.refuse(reason, detail, offending));
    }

    let mut total_read = 0u64;

    // Read unhashed producer.json (reported, never hashed, never treated as evidence).
    match read_bundle_file_checked(
        bundle_dir,
        "producer.json",
        max_file_bytes,
        &mut total_read,
        max_total_bytes,
    ) {
        Ok(bytes) => match serde_json::from_slice::<ProducerInfo>(&bytes) {
            Ok(p) => verdict.producer = Some(p),
            Err(_) => verdict.warnings.push("producer.json is present but unreadable (not hashed)".into()),
        },
        Err(SafeReadError::NotFound) => {}
        Err(SafeReadError::Symlink(msg)) => {
            verdict.integrity = ClaimReport::new(ClaimStatus::Refused, msg.clone());
            return Ok(verdict.refuse("symlink_not_allowed", msg, Some(json!({ "file": "producer.json" }))));
        }
        Err(SafeReadError::TooLarge(msg)) => {
            verdict.integrity = ClaimReport::new(ClaimStatus::Refused, msg.clone());
            return Ok(verdict.refuse("file_too_large", msg, Some(json!({ "file": "producer.json" }))));
        }
        Err(SafeReadError::NonRegular(msg)) | Err(SafeReadError::Io(msg)) => {
            verdict.warnings.push(format!("producer.json unreadable ({msg})"));
        }
    }

    // Check 1: format & manifest parsing.
    let manifest_bytes = match read_bundle_file_checked(
        bundle_dir,
        "manifest.json",
        max_file_bytes,
        &mut total_read,
        max_total_bytes,
    ) {
        Ok(b) => b,
        Err(SafeReadError::NotFound) => {
            return Ok(verdict.cannot_verify(
                "missing_manifest",
                "cannot read manifest.json: file not found",
                Some(json!({ "file": "manifest.json" })),
            ));
        }
        Err(SafeReadError::Symlink(msg)) => {
            verdict.integrity = ClaimReport::new(ClaimStatus::Refused, msg.clone());
            return Ok(verdict.refuse("symlink_not_allowed", msg, Some(json!({ "file": "manifest.json" }))));
        }
        Err(SafeReadError::TooLarge(msg)) => {
            verdict.integrity = ClaimReport::new(ClaimStatus::Refused, msg.clone());
            return Ok(verdict.refuse("file_too_large", msg, Some(json!({ "file": "manifest.json" }))));
        }
        Err(SafeReadError::NonRegular(msg)) => {
            verdict.integrity = ClaimReport::new(ClaimStatus::Refused, msg.clone());
            return Ok(verdict.refuse("invalid_manifest", msg, Some(json!({ "file": "manifest.json" }))));
        }
        Err(SafeReadError::Io(msg)) => {
            return Ok(verdict.cannot_verify(
                "missing_manifest",
                format!("cannot read manifest.json: {msg}"),
                Some(json!({ "file": "manifest.json" })),
            ));
        }
    };
    let manifest: BundleManifest = match parse_strict::<BundleManifest>(&manifest_bytes) {
        Ok(m) => m,
        Err(e) => {
            verdict.integrity = ClaimReport::new(ClaimStatus::Refused, format!("invalid manifest.json: {e}"));
            return Ok(verdict.refuse(
                "invalid_manifest",
                format!("invalid manifest.json: {e}"),
                Some(json!({ "file": "manifest.json" })),
            ));
        }
    };
    verdict = BundleVerdict { class: Some(manifest.class), org_id: manifest.org_id.clone(), ..verdict };

    // A bundle `format` or `artifact_content` this verifier does not know is
    // "cannot verify" only once every check that does not depend on it holds
    // (unknown_field_gate): an unknown field injected into a tampered bundle
    // stays a refusal.
    if !is_known_bundle_format(&manifest.format) {
        if let Err(r) =
            unknown_field_gate(bundle_dir, &manifest, trust, max_file_bytes, &mut total_read, max_total_bytes)
        {
            return Ok(r.apply(verdict));
        }
        return Ok(verdict.cannot_verify(
            "unsupported_format",
            format!(
                "unsupported bundle format {:?} (expected {:?}, {:?}, or {:?})",
                manifest.format, BUNDLE_FORMAT_V1, BUNDLE_FORMAT_V2, BUNDLE_FORMAT
            ),
            Some(json!({ "field": "format", "value": manifest.format })),
        ));
    }
    if manifest.artifact_content != ARTIFACT_CONTENT_HASH_ONLY {
        if let Err(r) =
            unknown_field_gate(bundle_dir, &manifest, trust, max_file_bytes, &mut total_read, max_total_bytes)
        {
            return Ok(r.apply(verdict));
        }
        return Ok(verdict.cannot_verify(
            "unsupported_artifact_content",
            format!(
                "unsupported artifact_content {:?} (expected {:?})",
                manifest.artifact_content, ARTIFACT_CONTENT_HASH_ONLY
            ),
            Some(json!({ "field": "artifact_content", "value": manifest.artifact_content })),
        ));
    }

    // The external anchor's class is read before any file rule: a class this
    // verifier does not know may bring files it does not know. Such an anchor
    // (or one it cannot check offline) is "cannot verify", never a pass, but
    // only once every other check has run: the rest of the bundle is in a
    // format this verifier knows, so any refusal there wins, and the anchor's
    // own files are digest-checked but not read.
    let mut anchor_cannot_verify: DeferredCannotVerify = None;
    let manifest_anchor: Option<GitCommitAnchor> = match &manifest.anchor {
        None => {
            verdict.anchor = ClaimReport::new(ClaimStatus::NotApplicable, NO_ANCHOR_BASIS);
            None
        }
        Some(v) => match parse_manifest_anchor(v) {
            Ok(a) => Some(a),
            Err(AnchorFailure::CannotVerify(reason, detail)) => {
                verdict.anchor = ClaimReport::new(ClaimStatus::Unverified, detail.clone());
                anchor_cannot_verify = Some((reason, detail, Some(json!({ "field": "anchor" }))));
                None
            }
            Err(AnchorFailure::Refuse(reason, detail)) => {
                verdict.anchor = ClaimReport::new(ClaimStatus::Refused, detail.clone());
                return Ok(verdict.refuse(reason, detail, Some(json!({ "field": "anchor" }))));
            }
        },
    };

    // Validate every manifest path is clean, relative, and never includes unhashed files.
    if let Err(r) = check_manifest_paths(&manifest) {
        return Ok(r.apply(verdict));
    }
    for rel in manifest.files.keys() {
        let anchor_file = manifest_anchor.is_some() && rel == ANCHOR_COMMIT_FILE;
        if anchor_file || is_allowed_bundle_file(rel, &manifest.format) {
            continue;
        }
        // `approvals/` is this format's own namespace, never an anchor's.
        if anchor_cannot_verify.is_some() && !rel.starts_with("approvals/") {
            verdict.warnings.push(format!(
                "file {rel:?} is digest-checked but not read: it belongs to an anchor this verifier cannot check"
            ));
            continue;
        }
        verdict.integrity =
            ClaimReport::new(ClaimStatus::Refused, format!("unexpected file {rel:?} in manifest.files"));
        return Ok(verdict.refuse(
            "unexpected_bundle_file",
            format!(
                "manifest.files lists {rel:?}; a bundle holds only the required files and approvals/<id>.json \
                 with a canonical decimal id"
            ),
            Some(json!({ "file": rel })),
        ));
    }
    for &req in required_bundle_files(&manifest.format) {
        if !manifest.files.contains_key(req) {
            verdict.integrity = ClaimReport::new(
                ClaimStatus::Refused,
                format!("required file {req:?} missing from manifest"),
            );
            return Ok(verdict.refuse(
                "missing_required_file",
                format!("required bundle file {req:?} is missing from manifest.files"),
                Some(json!({ "file": req })),
            ));
        }
    }

    if manifest_anchor.is_some() && !manifest.files.contains_key(ANCHOR_COMMIT_FILE) {
        verdict.anchor = ClaimReport::new(ClaimStatus::Refused, "anchor/commit missing from manifest");
        return Ok(verdict.refuse(
            "missing_required_file",
            format!("manifest.anchor is set but {ANCHOR_COMMIT_FILE:?} is missing from manifest.files"),
            Some(json!({ "file": ANCHOR_COMMIT_FILE })),
        ));
    }

    // Report any extra unmanifested files (never counted as evidence).
    for rel in &disk_files {
        if !matches!(rel.as_str(), "manifest.json" | "manifest.sig" | "producer.json")
            && !manifest.files.contains_key(rel)
        {
            verdict.warnings.push(format!("unmanifested file {rel:?} ignored (not counted as evidence)"));
        }
    }

    // Check 2: manifest digest and per-file SHA-256 digests.
    // The verdict reports the recomputed digest even when it disagrees.
    verdict.bundle_digest = manifest.recompute_digest().ok();
    let recomputed_manifest_digest = match check_manifest_digest(&manifest) {
        Ok(d) => d,
        Err(r) => return Ok(r.apply(verdict)),
    };

    let file_bytes =
        match read_listed_files(bundle_dir, &manifest, max_file_bytes, &mut total_read, max_total_bytes) {
            Ok(f) => f,
            Err(r) => return Ok(r.apply(verdict)),
        };

    // Parse checkpoint file.
    let cp_file: BundleCheckpointFile =
        match parse_strict::<BundleCheckpointFile>(&file_bytes["ledger/checkpoint.json"]) {
            Ok(c) => c,
            Err(e) => return Ok(invalid_checkpoint(e).apply(verdict)),
        };
    if cp_file.format != CHECKPOINT_FORMAT {
        // As for an unknown bundle format: the file digests hold, and with the
        // key the checkpoint names pinned, manifest.sig must verify.
        if let Err(r) = check_signatures(
            bundle_dir,
            trust,
            &cp_file.checkpoint.key_id,
            None,
            &recomputed_manifest_digest,
            &mut total_read,
            max_total_bytes,
        ) {
            return Ok(r.apply(verdict));
        }
        return Ok(verdict.cannot_verify(
            "unsupported_checkpoint_format",
            format!("unsupported checkpoint format {:?} (expected {:?})", cp_file.format, CHECKPOINT_FORMAT),
            Some(json!({ "file": "ledger/checkpoint.json", "field": "format" })),
        ));
    }
    let recomputed_cp_digest = match check_checkpoint(&cp_file, &manifest) {
        Ok(d) => d,
        Err(r) => return Ok(r.apply(verdict)),
    };

    // Check 3: Checkpoint & manifest signatures against out-of-band pinned trust.
    let mut deferred_cannot_verify: DeferredCannotVerify = None;
    let cp_key_id = cp_file.checkpoint.key_id.as_str();
    match check_signatures(
        bundle_dir,
        trust,
        cp_key_id,
        Some((&cp_file, &recomputed_cp_digest)),
        &recomputed_manifest_digest,
        &mut total_read,
        max_total_bytes,
    ) {
        Ok(Authorship::Verified) => {
            verdict.authorship = ClaimReport::new(
                ClaimStatus::Verified,
                format!(
                    "Ed25519 checkpoint and manifest signatures verified against pinned key {cp_key_id:?}"
                ),
            );
        }
        Ok(Authorship::Unverified { basis, finding }) => {
            verdict.authorship = ClaimReport::new(ClaimStatus::Unverified, basis);
            deferred_cannot_verify = Some(finding);
        }
        Err(r) => return Ok(r.apply(verdict)),
    }

    // Check 3b (S6): the external anchor. Every key-independent check first
    // (commit id, strict parse, backstop, a signature that verifies under the
    // key it embeds, the trailer naming this checkpoint), then the signer
    // against the verifier's pinned git anchor keys.
    if let Some(anchor) = &manifest_anchor {
        let commit = &file_bytes[ANCHOR_COMMIT_FILE];
        let checked = match check_git_anchor(anchor, commit, &recomputed_cp_digest) {
            Ok(c) => c,
            Err(AnchorFailure::CannotVerify(reason, detail)) => {
                verdict.anchor = ClaimReport::new(ClaimStatus::Unverified, detail.clone());
                return Ok(verdict.cannot_verify(
                    reason,
                    detail,
                    Some(json!({ "file": ANCHOR_COMMIT_FILE })),
                ));
            }
            Err(AnchorFailure::Refuse(reason, detail)) => {
                verdict.anchor = ClaimReport::new(ClaimStatus::Refused, detail.clone());
                return Ok(verdict.refuse(reason, detail, Some(json!({ "file": ANCHOR_COMMIT_FILE }))));
            }
        };
        let mut pinned: Vec<[u8; 32]> = Vec::new();
        for line in &trust.git_anchor_keys {
            match parse_ssh_ed25519_public_key(line) {
                Ok(k) => pinned.push(k),
                Err(e) => {
                    let detail = format!("invalid pinned git anchor key: {e}");
                    verdict.anchor = ClaimReport::new(ClaimStatus::Unverified, detail.clone());
                    return Ok(verdict.cannot_verify("invalid_git_anchor_key", detail, None));
                }
            }
        }
        let fingerprint = ssh_fingerprint(&checked.signer_key);
        let key_pinned = pinned.contains(&checked.signer_key);
        let same_key_as_checkpoint = checkpoint_pinned_key(trust, cp_key_id).map(|k| k == checked.signer_key);
        verdict.anchor_detail = Some(AnchorReport {
            class: anchor.class.clone(),
            commit: anchor.commit.clone(),
            ref_name: anchor.ref_name.clone(),
            anchored_at: checked.anchored_at.clone(),
            committer_tz: checked.committer_tz.clone(),
            signer_key: fingerprint.clone(),
            key_pinned,
            same_key_as_checkpoint,
        });
        if pinned.is_empty() {
            verdict.anchor = ClaimReport::new(
                ClaimStatus::Unverified,
                format!(
                    "anchor commit {} verifies under the key it embeds ({fingerprint}), but no git anchor key is \
                     pinned (--git-anchor-key or git_anchor_keys), so the signer is not established",
                    anchor.commit
                ),
            );
            if deferred_cannot_verify.is_none() {
                deferred_cannot_verify = Some((
                    "anchor_key_not_pinned",
                    "the bundle carries an anchor but no git anchor key is pinned".into(),
                    Some(json!({ "signer_key": fingerprint })),
                ));
            }
        } else if !key_pinned {
            verdict.anchor = ClaimReport::new(
                ClaimStatus::Refused,
                format!("anchor commit is signed by {fingerprint}, which is not a pinned git anchor key"),
            );
            return Ok(verdict.refuse(
                "anchor_key_mismatch",
                format!(
                    "anchor commit {} is signed by {fingerprint}, not by a pinned git anchor key",
                    anchor.commit
                ),
                Some(json!({ "file": ANCHOR_COMMIT_FILE, "signer_key": fingerprint })),
            ));
        } else {
            let mut basis = format!(
                "commit {} on ref {:?} (recorded by the exporter, not checked offline) is signed by pinned git \
                 anchor key {fingerprint} and names this checkpoint's digest; anchored_at {} is the time the anchor \
                 signer asserted in the committer line, not independent evidence that the bundle existed before \
                 it (that needs the commit to have been published where third parties observed it)",
                anchor.commit, anchor.ref_name, checked.anchored_at
            );
            if same_key_as_checkpoint == Some(true) {
                basis.push_str(
                    "; the git anchor key is the checkpoint signing key, so the anchor adds nothing beyond \
                     authorship",
                );
                verdict.warnings.push(
                    "the git anchor key is the checkpoint signing key: one key compromise forges both the \
                     checkpoint and its anchor; use a distinct anchor key"
                        .into(),
                );
            }
            verdict.anchor = ClaimReport::new(ClaimStatus::Verified, basis);
        }
    }

    // Parse remaining hashed files.
    let events = match parse_jsonl_strict::<BundleLedgerEvent>(&file_bytes["ledger/events.jsonl"]) {
        Ok(e) => e,
        Err(e) => {
            verdict.integrity = ClaimReport::new(ClaimStatus::Refused, format!("invalid events.jsonl: {e}"));
            return Ok(verdict.refuse(
                "invalid_event_json",
                format!("invalid ledger/events.jsonl: {e}"),
                Some(json!({ "file": "ledger/events.jsonl" })),
            ));
        }
    };
    if events.len() as u64 != manifest.counts.events {
        verdict.integrity = ClaimReport::new(ClaimStatus::Refused, "events count disagrees with manifest");
        return Ok(verdict.refuse(
            "count_mismatch",
            format!(
                "manifest counts.events ({}) does not match ledger/events.jsonl ({})",
                manifest.counts.events,
                events.len()
            ),
            Some(json!({ "field": "counts.events" })),
        ));
    }

    let policy_revisions: Vec<PolicyRevisionRecord> =
        match parse_strict::<Vec<PolicyRevisionRecord>>(&file_bytes["policy/revisions.json"]) {
            Ok(p) => p,
            Err(e) => {
                verdict.integrity =
                    ClaimReport::new(ClaimStatus::Refused, format!("invalid policy/revisions.json: {e}"));
                return Ok(verdict.refuse(
                    "invalid_policy_revisions",
                    format!("invalid policy/revisions.json: {e}"),
                    Some(json!({ "file": "policy/revisions.json" })),
                ));
            }
        };
    if policy_revisions.len() as u64 != manifest.counts.policy_revisions {
        verdict.integrity = ClaimReport::new(ClaimStatus::Refused, "policy_revisions count mismatch");
        return Ok(verdict.refuse(
            "count_mismatch",
            "manifest counts.policy_revisions disagrees with policy/revisions.json",
            Some(json!({ "field": "counts.policy_revisions" })),
        ));
    }

    // Verify policy revision uniqueness on (kind, revision) and derive/check
    // document SHA-256 and `sod_tools` independently from the hashed policy doc.
    if verify_policy_revisions(&mut verdict, &policy_revisions).is_err() {
        return Ok(verdict);
    }

    let artifacts: Vec<ArtifactIndexEntry> =
        match parse_strict::<Vec<ArtifactIndexEntry>>(&file_bytes["artifacts/index.json"]) {
            Ok(a) => a,
            Err(e) => {
                verdict.integrity =
                    ClaimReport::new(ClaimStatus::Refused, format!("invalid artifacts/index.json: {e}"));
                return Ok(verdict.refuse(
                    "invalid_artifacts_index",
                    format!("invalid artifacts/index.json: {e}"),
                    Some(json!({ "file": "artifacts/index.json" })),
                ));
            }
        };
    if artifacts.len() as u64 != manifest.counts.artifacts {
        verdict.integrity = ClaimReport::new(ClaimStatus::Refused, "artifacts count mismatch");
        return Ok(verdict.refuse(
            "count_mismatch",
            "manifest counts.artifacts disagrees with artifacts/index.json",
            Some(json!({ "field": "counts.artifacts" })),
        ));
    }

    let evidence_rows = match parse_jsonl_strict::<EvidenceRow>(&file_bytes["evidence/rows.jsonl"]) {
        Ok(r) => r,
        Err(e) => {
            verdict.integrity =
                ClaimReport::new(ClaimStatus::Refused, format!("invalid evidence/rows.jsonl: {e}"));
            return Ok(verdict.refuse(
                "invalid_evidence_rows",
                format!("invalid evidence/rows.jsonl: {e}"),
                Some(json!({ "file": "evidence/rows.jsonl" })),
            ));
        }
    };
    if evidence_rows.len() as u64 != manifest.counts.evidence_rows {
        verdict.integrity = ClaimReport::new(ClaimStatus::Refused, "evidence_rows count mismatch");
        return Ok(verdict.refuse(
            "count_mismatch",
            "manifest counts.evidence_rows disagrees with evidence/rows.jsonl",
            Some(json!({ "field": "counts.evidence_rows" })),
        ));
    }

    // Check 12: withheld.json.
    let withheld: WithheldReport = match parse_strict::<WithheldReport>(&file_bytes["withheld.json"]) {
        Ok(w) => w,
        Err(e) => {
            verdict.integrity = ClaimReport::new(ClaimStatus::Refused, format!("invalid withheld.json: {e}"));
            return Ok(verdict.refuse(
                "invalid_withheld",
                format!("invalid withheld.json: {e}"),
                Some(json!({ "file": "withheld.json" })),
            ));
        }
    };
    let Some(withheld_sum) = withheld.classes.values().try_fold(0u64, |acc, &n| acc.checked_add(n)) else {
        verdict.integrity = ClaimReport::new(ClaimStatus::Refused, "withheld.json class counts overflow u64");
        return Ok(verdict.refuse(
            "withheld_count_mismatch",
            "withheld.json class counts overflow u64",
            Some(json!({ "file": "withheld.json" })),
        ));
    };
    if withheld.total != withheld_sum || withheld.total != manifest.counts.withheld_total {
        verdict.integrity = ClaimReport::new(ClaimStatus::Refused, "withheld.json total mismatch");
        return Ok(verdict.refuse(
            "withheld_count_mismatch",
            format!(
                "withheld.json total ({}) disagrees with class sum ({withheld_sum}) or manifest ({})",
                withheld.total, manifest.counts.withheld_total
            ),
            Some(json!({ "file": "withheld.json" })),
        ));
    }
    verdict.withheld = Some(withheld.clone());

    // Load every approvals/<id>.json listed in manifest.files.
    let mut receipts: BTreeMap<i64, ApprovalReceipt> = BTreeMap::new();
    for (rel, bytes) in &file_bytes {
        if let Some(rest) = rel.strip_prefix("approvals/") {
            let Some(id_str) = rest.strip_suffix(".json") else {
                verdict.integrity =
                    ClaimReport::new(ClaimStatus::Refused, format!("unexpected file {rel:?}"));
                return Ok(verdict.refuse(
                    "invalid_receipt_filename",
                    format!("unexpected approval file name {rel:?}"),
                    Some(json!({ "file": rel })),
                ));
            };
            let file_id: i64 = match id_str.parse::<i64>() {
                Ok(n) if n > 0 && n.to_string() == id_str => n,
                _ => {
                    verdict.integrity =
                        ClaimReport::new(ClaimStatus::Refused, format!("invalid approval id in {rel:?}"));
                    return Ok(verdict.refuse(
                        "invalid_receipt_filename",
                        format!("non-integer approval id in {rel:?}"),
                        Some(json!({ "file": rel })),
                    ));
                }
            };
            let receipt: ApprovalReceipt = match parse_strict::<ApprovalReceipt>(bytes) {
                Ok(r) => r,
                Err(e) => {
                    verdict.integrity =
                        ClaimReport::new(ClaimStatus::Refused, format!("invalid receipt {rel:?}: {e}"));
                    return Ok(verdict.refuse(
                        "invalid_receipt_json",
                        format!("invalid receipt {rel:?}: {e}"),
                        Some(json!({ "file": rel })),
                    ));
                }
            };
            if receipt.approval_id != file_id {
                verdict.integrity = ClaimReport::new(
                    ClaimStatus::Refused,
                    format!("receipt approval_id mismatch in {rel:?}"),
                );
                return Ok(verdict.refuse(
                    "receipt_id_filename_mismatch",
                    format!("file {rel:?} carries approval_id {}", receipt.approval_id),
                    Some(json!({ "file": rel, "approval_id": receipt.approval_id })),
                ));
            }
            receipts.insert(file_id, receipt);
        }
    }
    if receipts.len() as u64 != manifest.counts.approvals {
        verdict.integrity = ClaimReport::new(ClaimStatus::Refused, "approvals count mismatch");
        return Ok(verdict.refuse(
            "count_mismatch",
            format!(
                "manifest counts.approvals ({}) disagrees with approval receipts ({})",
                manifest.counts.approvals,
                receipts.len()
            ),
            Some(json!({ "field": "counts.approvals" })),
        ));
    }

    // Check 10: every row in clear must be one the exporter's allow-list
    // exports in clear (`export_schema`): a listed hub channel, typed
    // fields, no free text, strict JSON, and nothing the backstop scanner
    // flags. A row it would stub is refused here.
    for ev in &events {
        let envelope = [
            ev.originator.as_deref(),
            ev.episode_id.as_deref(),
            ev.causal_parent_id.as_deref(),
            ev.dedupe_key.as_deref(),
        ];
        let found = if ev.redacted {
            find_forbidden_in_text(&ev.ulid).map(|v| (v.class, v.detail))
        } else {
            ledger_row_stub_class(manifest.class, &ev.channel, &ev.payload, &envelope)
                .or_else(|| find_forbidden_in_text(&ev.ulid).map(|v| (v.class, v.detail)))
        };
        if let Some((class, detail)) = found {
            let reason = if class == CLASS_UNLISTED_PAYLOAD || class == CLASS_FREE_TEXT_PAYLOAD {
                "unlisted_payload_in_clear"
            } else {
                "forbidden_private_content"
            };
            verdict.integrity =
                ClaimReport::new(ClaimStatus::Refused, format!("forbidden content: {detail}"));
            return Ok(verdict.refuse(
                reason,
                format!("ledger event in clear must be a hash-only stub ({class}): {detail}"),
                Some(json!({
                    "file": "ledger/events.jsonl",
                    "seq": ev.seq,
                    "org_seq": ev.org_seq,
                    "class": class
                })),
            ));
        }
    }
    for (rel, bytes) in &file_bytes {
        // anchor/commit is a raw git object, scanned as text in check 3b when
        // the anchor's class is known (else below, with the anchor's files).
        if rel == "ledger/events.jsonl"
            || rel == "withheld.json"
            || (rel == ANCHOR_COMMIT_FILE && manifest_anchor.is_some())
        {
            continue;
        }
        // A file of an anchor this verifier cannot check has no schema here:
        // it is scanned as text when it is UTF-8, never parsed.
        if anchor_cannot_verify.is_some() && !is_allowed_bundle_file(rel, &manifest.format) {
            if let Some(v) = std::str::from_utf8(bytes).ok().and_then(find_forbidden_in_text) {
                verdict.integrity =
                    ClaimReport::new(ClaimStatus::Refused, format!("forbidden content: {}", v.detail));
                return Ok(verdict.refuse(
                    "forbidden_private_content",
                    format!("{rel} contains forbidden content ({}): {}", v.class, v.detail),
                    Some(json!({ "file": rel, "class": v.class })),
                ));
            }
            continue;
        }
        let values: Vec<Value> = if rel.ends_with(".jsonl") {
            match std::str::from_utf8(bytes) {
                Ok(text) => {
                    let mut vals = Vec::new();
                    for line in text.lines().filter(|l| !l.trim().is_empty()) {
                        match parse_strict_json(line) {
                            Ok(v) => vals.push(v),
                            Err(e) => {
                                verdict.integrity = ClaimReport::new(
                                    ClaimStatus::Refused,
                                    format!("{rel} is not strict JSON"),
                                );
                                return Ok(verdict.refuse(
                                    "invalid_bundle_json",
                                    format!("{rel} line is not strict JSON: {e}"),
                                    Some(json!({ "file": rel })),
                                ));
                            }
                        }
                    }
                    vals
                }
                Err(_) => Vec::new(),
            }
        } else {
            match parse_strict_json_bytes(bytes) {
                Ok(v) => vec![v],
                Err(e) => {
                    verdict.integrity =
                        ClaimReport::new(ClaimStatus::Refused, format!("{rel} is not strict JSON"));
                    if rel == COMPUTATION_DEFINITIONS_FILE {
                        return Ok(verdict.refuse(
                            "invalid_computation_definitions",
                            format!("{rel} is not strict JSON: {e}"),
                            Some(json!({ "file": rel })),
                        ));
                    }
                    return Ok(verdict.refuse(
                        "invalid_bundle_json",
                        format!("{rel} is not strict JSON: {e}"),
                        Some(json!({ "file": rel })),
                    ));
                }
            }
        };
        for (idx, val) in values.iter().enumerate() {
            if let Some(v) = find_forbidden_in_value(val) {
                verdict.integrity =
                    ClaimReport::new(ClaimStatus::Refused, format!("forbidden content: {}", v.detail));
                return Ok(verdict.refuse(
                    "forbidden_private_content",
                    format!(
                        "{rel} record {} contains forbidden content ({}): {}",
                        idx + 1,
                        v.class,
                        v.detail
                    ),
                    Some(json!({ "file": rel, "line": idx + 1, "class": v.class })),
                ));
            }
        }
    }

    // Checks 4, 6, 11: Row hashes under hash_v, downgrade refusal, legacy
    // unhashed prefix, and redacted hash-only row validation.
    let mut seen_hashed = false;
    let mut seen_v2 = false;
    let mut legacy_prefix = LegacyPrefixReport::default();
    let mut redacted_report = RedactedEventsReport::default();
    let mut stub_classes: BTreeMap<String, u64> = BTreeMap::new();
    let mut payload_verified_rows = 0u64;

    for ev in &events {
        let pos = ev.seq.or(ev.org_seq);

        if ev.redacted {
            // `cross_org_events` stubs exist only in a default-organization
            // `org` bundle, where other organizations' ORG-EVENT-DEFAULT
            // approval rows sit in this organization's ledger.
            let cross_org_allowed =
                manifest.class == CheckpointClass::Org && manifest.org_id.as_deref() == Some(DEFAULT_ORG);
            let valid_class = ev.redacted_class.as_deref().is_some_and(|c| {
                STUB_CLASSES.contains(&c) && (c != CLASS_CROSS_ORG_EVENTS || cross_org_allowed)
            });
            let stripped = ev.channel == REDACTED_CHANNEL
                && ev.payload.is_empty()
                && ev.originator.is_none()
                && ev.episode_id.is_none()
                && ev.causal_parent_id.is_none()
                && ev.dedupe_key.is_none();
            if !valid_class || !stripped {
                verdict.integrity = ClaimReport::new(
                    ClaimStatus::Refused,
                    format!("malformed redacted ledger stub at {pos:?}"),
                );
                return Ok(verdict.refuse(
                    "invalid_redacted_event",
                    format!(
                        "redacted event at {pos:?} must strip channel/payload/parties and carry a valid redacted_class"
                    ),
                    Some(json!({ "seq": ev.seq, "org_seq": ev.org_seq })),
                ));
            }
            redacted_report.count += 1;
            if let Some(p) = pos {
                redacted_report.seqs.push(p);
            }
            if let Some(c) = ev.redacted_class.as_deref() {
                *stub_classes.entry(c.to_string()).or_insert(0u64) += 1;
            }
        } else if ev.redacted_class.is_some() {
            verdict.integrity = ClaimReport::new(
                ClaimStatus::Refused,
                format!("unredacted ledger row at {pos:?} carries redacted_class"),
            );
            return Ok(verdict.refuse(
                "invalid_redacted_event",
                format!("unredacted event at {pos:?} must not set redacted_class"),
                Some(json!({ "seq": ev.seq, "org_seq": ev.org_seq })),
            ));
        }

        let Some(entry_hash) = ev.entry_hash.as_deref() else {
            if seen_hashed {
                verdict.integrity = ClaimReport::new(ClaimStatus::Refused, "unhashed row after hashed rows");
                return Ok(verdict.refuse(
                    "unhashed_row_after_hashed",
                    format!("unhashed ledger row at {pos:?} appears after hashed rows"),
                    Some(json!({ "seq": ev.seq, "org_seq": ev.org_seq })),
                ));
            }
            legacy_prefix.count += 1;
            if legacy_prefix.first_seq.is_none() {
                legacy_prefix.first_seq = pos;
            }
            legacy_prefix.last_seq = pos;
            continue;
        };
        seen_hashed = true;

        if ev.hash_v != HASH_V1 && ev.hash_v != HASH_V2 {
            verdict.integrity =
                ClaimReport::new(ClaimStatus::Refused, format!("unsupported hash_v {}", ev.hash_v));
            return Ok(verdict.refuse(
                "unsupported_hash_v",
                format!("unsupported hash_v {} at {pos:?}", ev.hash_v),
                Some(json!({ "seq": ev.seq, "org_seq": ev.org_seq, "hash_v": ev.hash_v })),
            ));
        }
        if ev.hash_v == HASH_V2 {
            seen_v2 = true;
        } else if seen_v2 && ev.hash_v == HASH_V1 {
            verdict.integrity =
                ClaimReport::new(ClaimStatus::Refused, "hash_v downgraded from 2 to 1 inside ledger");
            return Ok(verdict.refuse(
                "hash_v_downgrade",
                format!("ledger row at {pos:?} uses hash_v = 1 after a hash_v = 2 row"),
                Some(json!({ "seq": ev.seq, "org_seq": ev.org_seq, "hash_v": ev.hash_v })),
            ));
        }

        if ev.redacted {
            if entry_hash.len() != 64 || !entry_hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                verdict.integrity = ClaimReport::new(
                    ClaimStatus::Refused,
                    format!("redacted ledger stub at {pos:?} has invalid entry_hash"),
                );
                return Ok(verdict.refuse(
                    "invalid_redacted_event",
                    format!("redacted event at {pos:?} entry_hash is not 64 hex chars"),
                    Some(json!({ "seq": ev.seq, "org_seq": ev.org_seq })),
                ));
            }
            // Payload is omitted; chain linkage to neighbors and checkpoint is verified in Check 5.
            continue;
        }

        let Some(expected_hash) = compute_entry_hash_for_version(
            ev.hash_v,
            ev.prev_hash.as_deref(),
            &ev.ulid,
            &ev.channel,
            &ev.payload,
            ev.originator.as_deref(),
            ev.episode_id.as_deref(),
            ev.causal_parent_id.as_deref(),
            &ev.created_at,
            ev.dedupe_key.as_deref(),
            Some(ev.org_id.as_str()),
        ) else {
            verdict.integrity = ClaimReport::new(
                ClaimStatus::Refused,
                format!("event at {pos:?} has invalid org_id for hash_v = {}", ev.hash_v),
            );
            return Ok(verdict.refuse(
                "invalid_org_id",
                format!("event at {pos:?} has invalid org_id {:?} for hash_v = {}", ev.org_id, ev.hash_v),
                Some(json!({ "seq": ev.seq, "org_seq": ev.org_seq, "hash_v": ev.hash_v })),
            ));
        };
        if !expected_hash.eq_ignore_ascii_case(entry_hash) {
            verdict.integrity =
                ClaimReport::new(ClaimStatus::Refused, format!("entry_hash mismatch at {pos:?}"));
            return Ok(verdict.refuse(
                "row_hash_mismatch",
                format!("entry_hash mismatch at {pos:?} under hash_v = {}", ev.hash_v),
                Some(json!({ "seq": ev.seq, "org_seq": ev.org_seq, "hash_v": ev.hash_v })),
            ));
        }
        payload_verified_rows += 1;
    }

    if legacy_prefix.count != manifest.counts.unhashed_legacy_prefix {
        verdict.integrity = ClaimReport::new(ClaimStatus::Refused, "unhashed_legacy_prefix count mismatch");
        return Ok(verdict.refuse(
            "count_mismatch",
            format!(
                "manifest counts.unhashed_legacy_prefix ({}) disagrees with events ({})",
                manifest.counts.unhashed_legacy_prefix, legacy_prefix.count
            ),
            Some(json!({ "field": "counts.unhashed_legacy_prefix" })),
        ));
    }
    if redacted_report.count != manifest.counts.redacted_events {
        verdict.integrity = ClaimReport::new(ClaimStatus::Refused, "redacted_events count mismatch");
        return Ok(verdict.refuse(
            "count_mismatch",
            format!(
                "manifest counts.redacted_events ({}) disagrees with events ({})",
                manifest.counts.redacted_events, redacted_report.count
            ),
            Some(json!({ "field": "counts.redacted_events" })),
        ));
    }
    // Every stub must be counted in withheld.json under its class: a stub is
    // the exporter's assertion, and the withheld report is where it is made.
    for (class, n) in &stub_classes {
        let counted = withheld.classes.get(class).copied().unwrap_or(0);
        if counted < *n {
            verdict.integrity = ClaimReport::new(
                ClaimStatus::Refused,
                format!("{n} {class:?} stub(s) but withheld.json counts {counted}"),
            );
            return Ok(verdict.refuse(
                "withheld_count_mismatch",
                format!("ledger/events.jsonl carries {n} redacted stub(s) of class {class:?}, withheld.json counts {counted}"),
                Some(json!({ "file": "withheld.json", "class": class })),
            ));
        }
    }
    verdict.unhashed_legacy_prefix = legacy_prefix;
    verdict.redacted_events = redacted_report;

    // The manifest window must be the window the ledger rows and checkpoint
    // state.
    let expected_window = match manifest.class {
        CheckpointClass::Hub => match (events.first(), events.last()) {
            (Some(first), Some(last)) => Some(Window {
                start: normalize_ts_utc(&first.created_at),
                end: normalize_ts_utc(&last.created_at),
            }),
            _ => None,
        },
        CheckpointClass::Org => cp_file
            .checkpoint
            .window
            .as_ref()
            .map(|w| Window { start: normalize_ts_utc(&w.start), end: normalize_ts_utc(&w.end) }),
    };
    if let Some(w) = expected_window
        && (normalize_ts_utc(&manifest.window.start) != w.start
            || normalize_ts_utc(&manifest.window.end) != w.end)
    {
        verdict.integrity =
            ClaimReport::new(ClaimStatus::Refused, "manifest window disagrees with the ledger");
        return Ok(verdict.refuse(
            "manifest_window_mismatch",
            format!(
                "manifest.window {}..{} does not match the bundle's ledger window {}..{}",
                manifest.window.start, manifest.window.end, w.start, w.end
            ),
            Some(json!({ "field": "window" })),
        ));
    }

    // evidence/rows.jsonl is rebuilt from the unredacted events; any extra,
    // missing or altered row refuses.
    let timeline = PolicyTimeline::build(&events, &policy_revisions);
    // "No policy was in force" (and "never released") is the verifier's
    // finding only when the bundle holds every config and release event that
    // could bear on it: it starts at genesis, carries no unhashed legacy
    // prefix and no stub (a stub could be a config event). Otherwise it is
    // the hub's word.
    let policy_absence_provable =
        super::bundle_complete_from_genesis(manifest.class, &events, verdict.unhashed_legacy_prefix.count);
    // A bundle complete from genesis carries every config event in clear, so
    // a listed policy revision with none is not the hub's record.
    if policy_absence_provable {
        let with_event: BTreeSet<i64> =
            super::config_policy_events(&events).into_iter().map(|(_, r, _)| r).collect();
        if let Some(p) =
            policy_revisions.iter().find(|p| p.kind == "policy" && !with_event.contains(&p.revision))
        {
            return Ok(verdict.refuse(
                "policy_revision_unbound",
                format!(
                    "policy/revisions.json lists policy revision {} with no agent.config.revision event, in a bundle \
                     that holds every event since genesis",
                    p.revision
                ),
                Some(json!({ "kind": "policy", "revision": p.revision })),
            ));
        }
    }
    if verify_evidence_rows(&mut verdict, manifest.class, &events, &timeline, &evidence_rows).is_err() {
        return Ok(verdict);
    }

    // Check 5: Sequence basis and class-specific chain continuity.
    let chain_ok = match manifest.class {
        CheckpointClass::Hub => verify_hub_chain(
            &mut verdict,
            &cp_file,
            &events,
            payload_verified_rows,
            trust,
            &mut deferred_cannot_verify,
        ),
        CheckpointClass::Org => verify_org_chain(
            &mut verdict,
            &cp_file,
            &events,
            payload_verified_rows,
            trust,
            &mut deferred_cannot_verify,
        ),
    };
    if chain_ok.is_err() {
        return Ok(verdict);
    }

    // Checks 7 & 8: Approval receipts and cross-links.
    if verify_receipts_and_cross_links(
        &mut verdict,
        manifest.class,
        manifest.org_id.as_deref(),
        receipts_carry_pairs(&manifest.format),
        &events,
        &receipts,
        &policy_revisions,
        &timeline,
        &artifacts,
        &withheld,
        policy_absence_provable,
    )
    .is_err()
    {
        return Ok(verdict);
    }

    // Check 9: Artifact trace (artifact -> task -> run/attempt -> policy revision -> approval).
    if verify_artifact_traces(
        &mut verdict,
        manifest.class,
        manifest.org_id.as_deref(),
        &events,
        &artifacts,
        &timeline,
        &receipts,
        &policy_revisions,
        &withheld,
        policy_absence_provable,
    )
    .is_err()
    {
        return Ok(verdict);
    }

    // Check 10b: Attested computations (definition hash binding in v3 +
    // receipt -> verdict linkage).
    if verify_computations(&mut verdict, &manifest, &file_bytes, &events).is_err() {
        return Ok(verdict);
    }

    if verdict.redacted_events.count > 0 {
        let n = verdict.redacted_events.count;
        verdict.warnings.push(format!(
            "{n} redacted hash-only stub(s): approval receipts, releases, cross-links and separation of duties \
             {REDACTED_COVERAGE_NOTE}"
        ));
        // A stub can hide an approval, a release or any row: no claim that
        // depends on row contents may read as complete. The status itself
        // drops to `partial`, not only the text.
        for claim in [
            &mut verdict.completeness,
            &mut verdict.approvals,
            &mut verdict.separation_of_duties,
            &mut verdict.artifacts,
            &mut verdict.computations,
        ] {
            if matches!(claim.status, ClaimStatus::Verified | ClaimStatus::NotApplicable) {
                claim.status = ClaimStatus::Partial;
            }
            claim.basis = format!("{}; {n} stub(s) in the bundle: {REDACTED_COVERAGE_NOTE}", claim.basis);
        }
    }

    // An anchor this verifier cannot check is the reason given once nothing
    // else refused: it is the one field this verifier could not evaluate.
    if anchor_cannot_verify.is_some() {
        deferred_cannot_verify = anchor_cannot_verify;
    }
    if let Some((reason, detail, offending)) = deferred_cannot_verify {
        return Ok(verdict.cannot_verify(reason, detail, offending));
    }

    verdict.ok = true;
    verdict.exit_code = 0;
    Ok(verdict)
}

fn verify_policy_revisions(
    verdict: &mut BundleVerdict,
    policy_revisions: &[PolicyRevisionRecord],
) -> Result<(), ()> {
    let mut seen: BTreeSet<(&str, i64)> = BTreeSet::new();
    for pol in policy_revisions {
        if !super::is_strict_rfc3339(&pol.created_at) {
            verdict.integrity =
                ClaimReport::new(ClaimStatus::Refused, "policy revision time is not RFC 3339");
            verdict.set_refuse(
                "invalid_timestamp",
                format!(
                    "policy/revisions.json ({:?}, rev {}) created_at {:?} is not strict RFC 3339",
                    pol.kind, pol.revision, pol.created_at
                ),
                Some(json!({ "kind": pol.kind, "revision": pol.revision })),
            );
            return Err(());
        }
        if !seen.insert((pol.kind.as_str(), pol.revision)) {
            verdict.integrity = ClaimReport::new(
                ClaimStatus::Refused,
                format!("duplicate policy revision ({:?}, rev {})", pol.kind, pol.revision),
            );
            verdict.set_refuse(
                "duplicate_policy_revision",
                format!(
                    "policy/revisions.json contains duplicate entry for kind {:?} revision {}",
                    pol.kind, pol.revision
                ),
                Some(json!({ "kind": pol.kind, "revision": pol.revision })),
            );
            return Err(());
        }
        if let Some(doc_str) = pol.document.as_deref() {
            let parsed: Value = match serde_json::from_str(doc_str) {
                Ok(v) => v,
                Err(e) => {
                    verdict.integrity = ClaimReport::new(
                        ClaimStatus::Refused,
                        format!("invalid JSON in policy document ({:?}, rev {})", pol.kind, pol.revision),
                    );
                    verdict.set_refuse(
                        "invalid_policy_document",
                        format!(
                            "policy/revisions.json ({:?}, rev {}) document is not valid JSON: {e}",
                            pol.kind, pol.revision
                        ),
                        Some(json!({ "kind": pol.kind, "revision": pol.revision })),
                    );
                    return Err(());
                }
            };
            let recomputed_sha = sha256_hex(ua_core::canonical::to_string(&parsed).as_bytes());
            if !recomputed_sha.eq_ignore_ascii_case(&pol.document_sha256) {
                verdict.integrity = ClaimReport::new(
                    ClaimStatus::Refused,
                    format!("policy document digest mismatch ({:?}, rev {})", pol.kind, pol.revision),
                );
                verdict.set_refuse(
                    "policy_document_digest_mismatch",
                    format!(
                        "policy/revisions.json ({:?}, rev {}) document SHA-256 ({recomputed_sha}) disagrees with document_sha256 ({})",
                        pol.kind, pol.revision, pol.document_sha256
                    ),
                    Some(json!({ "kind": pol.kind, "revision": pol.revision })),
                );
                return Err(());
            }
            let expected_sod = extract_sod_tools_from_doc(&parsed);
            let mut claimed_sod = pol.sod_tools.clone();
            claimed_sod.sort();
            claimed_sod.dedup();
            if claimed_sod != expected_sod {
                verdict.integrity = ClaimReport::new(
                    ClaimStatus::Refused,
                    format!(
                        "policy sod_tools disagrees with document ({:?}, rev {})",
                        pol.kind, pol.revision
                    ),
                );
                verdict.set_refuse(
                    "policy_sod_mismatch",
                    format!(
                        "policy/revisions.json ({:?}, rev {}) sod_tools ({claimed_sod:?}) does not match policy document ({expected_sod:?})",
                        pol.kind, pol.revision
                    ),
                    Some(json!({ "kind": pol.kind, "revision": pol.revision })),
                );
                return Err(());
            }
        } else if !pol.sod_tools.is_empty() {
            verdict.integrity = ClaimReport::new(
                ClaimStatus::Refused,
                format!(
                    "policy sod_tools claimed without backing document ({:?}, rev {})",
                    pol.kind, pol.revision
                ),
            );
            verdict.set_refuse(
                "policy_sod_unverifiable",
                format!(
                    "policy/revisions.json ({:?}, rev {}) claims sod_tools without including its hashed document",
                    pol.kind, pol.revision
                ),
                Some(json!({ "kind": pol.kind, "revision": pol.revision })),
            );
            return Err(());
        }
    }
    Ok(())
}

fn integrity_basis(chain_desc: &str, payload_verified: u64, redacted: u64) -> String {
    if redacted == 0 {
        format!(
            "manifest digest, all per-file SHA-256 digests, all {payload_verified} hashed row(s) payload-hash-verified under hash_v, and {chain_desc}"
        )
    } else {
        let total = payload_verified + redacted;
        format!(
            "manifest digest, all per-file SHA-256 digests, {payload_verified} of {total} hashed row(s) payload-hash-verified under hash_v; \
             {redacted} redacted hash-only row(s) chain-linked only (payload omitted and not row-hash-verified), and {chain_desc}"
        )
    }
}

fn verify_hub_chain(
    verdict: &mut BundleVerdict,
    cp_file: &BundleCheckpointFile,
    events: &[BundleLedgerEvent],
    payload_verified_rows: u64,
    trust: &BundleVerifyTrust,
    deferred: &mut DeferredCannotVerify,
) -> Result<(), ()> {
    let cp_seq = cp_file.checkpoint.seq.expect("validated hub checkpoint");
    let cp_hash = cp_file.checkpoint.hash.as_deref().expect("validated hub checkpoint");

    if events.is_empty() {
        verdict.integrity = ClaimReport::new(ClaimStatus::Refused, "hub bundle has no ledger events");
        verdict.completeness = ClaimReport::new(ClaimStatus::Refused, "hub bundle missing checkpoint row");
        verdict.set_refuse(
            "checkpoint_head_mismatch",
            format!("hub checkpoint expects seq {cp_seq} but ledger/events.jsonl is empty"),
            Some(json!({ "expected_seq": cp_seq })),
        );
        return Err(());
    }

    // First validate field presence, duplicates, and monotonic ordering so a
    // swapped pair like [1, 3, 2, 4] is diagnosed as `sequence_out_of_order`
    // rather than stopping early on the 1 -> 3 jump as `sequence_gap`.
    let mut seen_seqs = BTreeSet::new();
    for (idx, ev) in events.iter().enumerate() {
        let Some(seq) = ev.seq else {
            verdict.integrity = ClaimReport::new(ClaimStatus::Refused, "hub ledger event missing global seq");
            verdict.set_refuse(
                "invalid_sequence_field",
                format!("hub bundle event at index {idx} is missing global seq"),
                Some(json!({ "index": idx })),
            );
            return Err(());
        };
        if ev.org_seq.is_some() {
            verdict.integrity = ClaimReport::new(ClaimStatus::Refused, "hub ledger event carries org_seq");
            verdict.set_refuse(
                "invalid_sequence_field",
                format!("hub bundle event at seq {seq} must not carry org_seq"),
                Some(json!({ "seq": seq })),
            );
            return Err(());
        }
        if !seen_seqs.insert(seq) {
            verdict.integrity = ClaimReport::new(ClaimStatus::Refused, format!("duplicate seq {seq}"));
            verdict.completeness = ClaimReport::new(ClaimStatus::Refused, format!("duplicate seq {seq}"));
            verdict.set_refuse(
                "sequence_duplicate",
                format!("duplicate global seq {seq} in ledger/events.jsonl"),
                Some(json!({ "seq": seq })),
            );
            return Err(());
        }
        if idx > 0 {
            let prev_seq = events[idx - 1].seq.expect("checked");
            if seq < prev_seq {
                verdict.integrity = ClaimReport::new(
                    ClaimStatus::Refused,
                    format!("out-of-order seq {seq} after {prev_seq}"),
                );
                verdict.completeness = ClaimReport::new(
                    ClaimStatus::Refused,
                    format!("out-of-order seq {seq} after {prev_seq}"),
                );
                verdict.set_refuse(
                    "sequence_out_of_order",
                    format!("global seq {seq} appears after {prev_seq} in ledger/events.jsonl"),
                    Some(json!({ "seq": seq, "prev_seq": prev_seq })),
                );
                return Err(());
            }
        }
    }

    for idx in 1..events.len() {
        let prev = &events[idx - 1];
        let ev = &events[idx];
        let prev_seq = prev.seq.expect("checked");
        let seq = ev.seq.expect("checked");
        if seq != prev_seq + 1 {
            verdict.integrity =
                ClaimReport::new(ClaimStatus::Refused, format!("sequence gap between {prev_seq} and {seq}"));
            verdict.completeness =
                ClaimReport::new(ClaimStatus::Refused, format!("missing seq {}", prev_seq + 1));
            verdict.set_refuse(
                "sequence_gap",
                format!("missing global seq {} between {prev_seq} and {seq}", prev_seq + 1),
                Some(json!({ "expected_seq": prev_seq + 1, "found_seq": seq })),
            );
            return Err(());
        }
        if let Some(prev_eh) = prev.entry_hash.as_deref() {
            if !ev.prev_hash.as_deref().is_some_and(|p| p.eq_ignore_ascii_case(prev_eh)) {
                verdict.integrity =
                    ClaimReport::new(ClaimStatus::Refused, format!("broken chain link at seq {seq}"));
                verdict.set_refuse(
                    "chain_broken",
                    format!("event at seq {seq} prev_hash does not equal seq {prev_seq} entry_hash"),
                    Some(json!({ "seq": seq })),
                );
                return Err(());
            }
        } else if ev.entry_hash.is_some()
            && !ev.prev_hash.as_deref().is_some_and(|p| p.eq_ignore_ascii_case(GENESIS_HASH))
        {
            verdict.integrity = ClaimReport::new(
                ClaimStatus::Refused,
                format!("first hashed row at seq {seq} not linked to genesis"),
            );
            verdict.set_refuse(
                "chain_broken",
                format!("first hashed event at seq {seq} prev_hash does not equal genesis"),
                Some(json!({ "seq": seq })),
            );
            return Err(());
        }
    }

    let first = &events[0];
    let first_seq = first.seq.expect("checked");
    let last = events.last().expect("non-empty");
    let last_seq = last.seq.expect("checked");
    if last_seq != cp_seq || !last.entry_hash.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(cp_hash)) {
        verdict.integrity =
            ClaimReport::new(ClaimStatus::Refused, "ledger tail disagrees with hub checkpoint");
        verdict.completeness =
            ClaimReport::new(ClaimStatus::Refused, "ledger tail disagrees with hub checkpoint");
        verdict.set_refuse(
            "checkpoint_head_mismatch",
            format!("ledger tail (seq {last_seq}) does not match hub checkpoint (seq {cp_seq})"),
            Some(json!({ "expected_seq": cp_seq, "found_seq": last_seq })),
        );
        return Err(());
    }

    if first_seq == 1 {
        if let Some(first_hashed) = events.iter().find(|e| e.entry_hash.is_some())
            && !first_hashed.prev_hash.as_deref().is_some_and(|p| p.eq_ignore_ascii_case(GENESIS_HASH))
        {
            verdict.integrity =
                ClaimReport::new(ClaimStatus::Refused, "first hashed event not linked to genesis");
            verdict.set_refuse(
                "chain_broken",
                "first hashed event prev_hash does not equal genesis",
                Some(json!({ "seq": first_hashed.seq })),
            );
            return Err(());
        }
        if let Some(pin) = &trust.pinned_hub {
            if pin.seq > cp_seq {
                verdict.completeness = ClaimReport::new(
                    ClaimStatus::Refused,
                    format!("bundle ends at seq {cp_seq}, earlier than pinned seq {}", pin.seq),
                );
                verdict.set_refuse(
                    "shortened_range",
                    format!("hub bundle ends at seq {cp_seq}, before pinned checkpoint seq {}", pin.seq),
                    Some(json!({ "pinned_seq": pin.seq, "checkpoint_seq": cp_seq })),
                );
                return Err(());
            }
            let pinned_ev = events.iter().find(|e| e.seq == Some(pin.seq));
            if !pinned_ev
                .and_then(|e| e.entry_hash.as_deref())
                .is_some_and(|h| h.eq_ignore_ascii_case(&pin.hash))
            {
                verdict.completeness = ClaimReport::new(
                    ClaimStatus::Refused,
                    format!("pinned checkpoint mismatch at seq {}", pin.seq),
                );
                verdict.set_refuse(
                    "pinned_checkpoint_mismatch",
                    format!("event at pinned seq {} does not match pinned checkpoint hash", pin.seq),
                    Some(json!({ "seq": pin.seq })),
                );
                return Err(());
            }
        }
        verdict.completeness = ClaimReport::new(
            ClaimStatus::Verified,
            format!(
                "hub class: every global seq 1..={cp_seq} appears once in order with continuous hash chain from genesis \
                 (cannot detect truncation after seq {cp_seq} without a later pinned checkpoint)"
            ),
        );
    } else if let Some(pin) = &trust.pinned_hub {
        if pin.seq > cp_seq {
            verdict.completeness = ClaimReport::new(
                ClaimStatus::Refused,
                format!("bundle ends at seq {cp_seq}, earlier than pinned seq {}", pin.seq),
            );
            verdict.set_refuse(
                "shortened_range",
                format!("hub bundle ends at seq {cp_seq}, before pinned checkpoint seq {}", pin.seq),
                Some(json!({ "pinned_seq": pin.seq, "checkpoint_seq": cp_seq })),
            );
            return Err(());
        }
        if pin.seq < first_seq - 1 {
            verdict.completeness = ClaimReport::new(
                ClaimStatus::Refused,
                format!("gap between pinned seq {} and bundle start seq {first_seq}", pin.seq),
            );
            verdict.set_refuse(
                "sequence_gap",
                format!(
                    "missing global seq {} between pinned seq {} and bundle start {first_seq}",
                    pin.seq + 1,
                    pin.seq
                ),
                Some(json!({ "expected_seq": pin.seq + 1, "found_seq": first_seq })),
            );
            return Err(());
        }
        if pin.seq == first_seq - 1 {
            if !first.prev_hash.as_deref().is_some_and(|p| p.eq_ignore_ascii_case(&pin.hash)) {
                verdict.integrity = ClaimReport::new(
                    ClaimStatus::Refused,
                    "incremental hub bundle prev_hash disagrees with pinned checkpoint",
                );
                verdict.completeness = ClaimReport::new(
                    ClaimStatus::Refused,
                    "incremental hub bundle does not chain from pinned checkpoint",
                );
                verdict.set_refuse(
                    "chain_broken",
                    format!(
                        "first event seq {first_seq} prev_hash does not match pinned checkpoint seq {}",
                        pin.seq
                    ),
                    Some(json!({ "seq": first_seq, "pinned_seq": pin.seq })),
                );
                return Err(());
            }
            verdict.completeness = ClaimReport::new(
                ClaimStatus::Verified,
                format!(
                    "hub class: every global seq {first_seq}..={cp_seq} appears once in order, chained from pinned checkpoint seq {} \
                     (cannot detect truncation after seq {cp_seq} without a later pinned checkpoint)",
                    pin.seq
                ),
            );
        } else {
            let pinned_ev = events.iter().find(|e| e.seq == Some(pin.seq));
            if !pinned_ev
                .and_then(|e| e.entry_hash.as_deref())
                .is_some_and(|h| h.eq_ignore_ascii_case(&pin.hash))
            {
                verdict.completeness = ClaimReport::new(ClaimStatus::Refused, "pinned checkpoint mismatch");
                verdict.set_refuse(
                    "pinned_checkpoint_mismatch",
                    format!("event at pinned seq {} does not match pinned checkpoint hash", pin.seq),
                    Some(json!({ "seq": pin.seq })),
                );
                return Err(());
            }
            verdict.completeness = ClaimReport::new(
                ClaimStatus::Unverified,
                format!(
                    "incremental hub bundle starts at seq {first_seq} without a pinned checkpoint at seq {}",
                    first_seq - 1
                ),
            );
            if deferred.is_none() {
                *deferred = Some((
                    "missing_pinned_checkpoint",
                    format!(
                        "incremental hub bundle starts at seq {first_seq}; pass --prev-checkpoint for seq {}",
                        first_seq - 1
                    ),
                    Some(json!({ "first_seq": first_seq })),
                ));
            }
        }
    } else {
        verdict.completeness = ClaimReport::new(
            ClaimStatus::Unverified,
            format!(
                "incremental hub bundle starts at seq {first_seq} without a pinned checkpoint at seq {}",
                first_seq - 1
            ),
        );
        if deferred.is_none() {
            *deferred = Some((
                "missing_pinned_checkpoint",
                format!(
                    "incremental hub bundle starts at seq {first_seq}; pass --prev-checkpoint for seq {}",
                    first_seq - 1
                ),
                Some(json!({ "first_seq": first_seq })),
            ));
        }
    }

    verdict.integrity = ClaimReport::new(
        ClaimStatus::Verified,
        integrity_basis(
            "global chain continuity verified",
            payload_verified_rows,
            verdict.redacted_events.count,
        ),
    );
    Ok(())
}

/// Ownership facts the verified hub bundle proves, for the `--hub-bundle`
/// check of a default-organization bundle's `cross_org_events` stubs:
/// deliverables whose created/revised rows carry `org_id`, and `hub`
/// checkpoints. Deliverables and checkpoints are never deleted, so the
/// exporter's frozen snapshot knows every one the hub bundle proves. Nothing
/// else is inferred across rows: a task, token, credential or session may be
/// deleted before the org checkpoint, and the exporter could not know it.
struct HubBundleFacts {
    deliverable_org: HashMap<i64, bool>,
    hub_checkpoints: HashSet<String>,
}

impl HubBundleFacts {
    fn build(hub_events: &[BundleLedgerEvent]) -> Self {
        let mut deliverable_org = HashMap::new();
        let mut hub_checkpoints = HashSet::new();
        for h in hub_events.iter().filter(|h| super::is_hash_verified(h)) {
            let Ok(p) = parse_strict_json(&h.payload) else { continue };
            if h.channel.starts_with("agent.deliverable.")
                && let (Some(d), Some(o)) =
                    (p.get("deliverable_id").and_then(Value::as_i64), p.get("org_id").and_then(Value::as_str))
            {
                deliverable_org.entry(d).or_insert(o == DEFAULT_ORG);
            }
            if h.channel == "evidence.checkpoint.written"
                && p.get("class").and_then(Value::as_str) == Some("hub")
                && let Some(id) = p.get("checkpoint_id").and_then(Value::as_str)
            {
                hub_checkpoints.insert(id.to_string());
            }
        }
        Self { deliverable_org, hub_checkpoints }
    }
}

impl super::OwnerFacts for HubBundleFacts {
    fn entity(&self, kind: super::OwnedEntity, id: &str) -> Option<bool> {
        match kind {
            super::OwnedEntity::Deliverable => {
                id.parse::<i64>().ok().and_then(|d| self.deliverable_org.get(&d).copied())
            }
            super::OwnedEntity::Checkpoint => self.hub_checkpoints.contains(id).then_some(true),
            _ => None,
        }
    }
}

fn verify_org_chain(
    verdict: &mut BundleVerdict,
    cp_file: &BundleCheckpointFile,
    events: &[BundleLedgerEvent],
    payload_verified_rows: u64,
    trust: &BundleVerifyTrust,
    deferred: &mut DeferredCannotVerify,
) -> Result<(), ()> {
    let target_org = cp_file.checkpoint.org_id.as_deref().expect("validated org checkpoint");
    let global_from = cp_file.checkpoint.global_from_hash.as_deref().expect("validated org checkpoint");
    let global_head = cp_file.checkpoint.global_head_hash.as_deref().expect("validated org checkpoint");
    let expected_count = cp_file.checkpoint.org_row_count.expect("validated org checkpoint");
    let expected_chain = cp_file.checkpoint.org_chain_hash.as_deref().expect("validated org checkpoint");

    let mut seen_org_seqs = BTreeSet::new();
    for (idx, ev) in events.iter().enumerate() {
        if ev.seq.is_some() {
            verdict.integrity = ClaimReport::new(ClaimStatus::Refused, "org bundle leaks global seq");
            verdict.set_refuse(
                "org_scope_violation",
                format!("org bundle event at index {idx} must not carry global seq"),
                Some(json!({ "index": idx, "seq": ev.seq })),
            );
            return Err(());
        }
        let Some(cur_seq) = ev.org_seq else {
            verdict.integrity = ClaimReport::new(ClaimStatus::Refused, "org bundle event missing org_seq");
            verdict.set_refuse(
                "invalid_sequence_field",
                format!("org bundle event at index {idx} is missing org_seq"),
                Some(json!({ "index": idx })),
            );
            return Err(());
        };
        if ev.org_id != target_org {
            verdict.integrity = ClaimReport::new(ClaimStatus::Refused, "org bundle contains foreign org_id");
            verdict.set_refuse(
                "org_scope_violation",
                format!("org bundle for {target_org:?} contains row for {:?}", ev.org_id),
                Some(json!({ "org_seq": ev.org_seq, "expected_org_id": target_org, "found_org_id": ev.org_id })),
            );
            return Err(());
        }
        if !seen_org_seqs.insert(cur_seq) {
            verdict.integrity =
                ClaimReport::new(ClaimStatus::Refused, format!("duplicate org_seq {cur_seq}"));
            verdict.completeness =
                ClaimReport::new(ClaimStatus::Refused, format!("duplicate org_seq {cur_seq}"));
            verdict.set_refuse(
                "sequence_duplicate",
                format!("duplicate org_seq {cur_seq} in ledger/events.jsonl"),
                Some(json!({ "org_seq": cur_seq })),
            );
            return Err(());
        }
        if idx > 0 {
            let prev_seq = events[idx - 1].org_seq.expect("checked");
            if cur_seq < prev_seq {
                verdict.integrity = ClaimReport::new(
                    ClaimStatus::Refused,
                    format!("out-of-order org_seq {cur_seq} after {prev_seq}"),
                );
                verdict.completeness = ClaimReport::new(
                    ClaimStatus::Refused,
                    format!("out-of-order org_seq {cur_seq} after {prev_seq}"),
                );
                verdict.set_refuse(
                    "sequence_out_of_order",
                    format!("org_seq {cur_seq} appears after {prev_seq} in ledger/events.jsonl"),
                    Some(json!({ "org_seq": cur_seq, "prev_org_seq": prev_seq })),
                );
                return Err(());
            }
        }
    }
    for idx in 1..events.len() {
        let prev_seq = events[idx - 1].org_seq.expect("checked");
        let cur_seq = events[idx].org_seq.expect("checked");
        if cur_seq != prev_seq + 1 {
            verdict.integrity = ClaimReport::new(
                ClaimStatus::Refused,
                format!("org_seq gap between {prev_seq} and {cur_seq}"),
            );
            verdict.completeness =
                ClaimReport::new(ClaimStatus::Refused, format!("missing org_seq {}", prev_seq + 1));
            verdict.set_refuse(
                "sequence_gap",
                format!("missing org_seq {} between {prev_seq} and {cur_seq}", prev_seq + 1),
                Some(json!({ "expected_org_seq": prev_seq + 1, "found_org_seq": cur_seq })),
            );
            return Err(());
        }
    }

    if let Some(pin) = &trust.pinned_org {
        if pin.org_id != target_org {
            verdict.completeness =
                ClaimReport::new(ClaimStatus::Refused, "pinned org checkpoint org_id mismatch");
            verdict.set_refuse(
                "pinned_org_mismatch",
                format!("pinned org checkpoint is for {:?}, bundle is for {target_org:?}", pin.org_id),
                Some(json!({ "expected_org_id": pin.org_id, "found_org_id": target_org })),
            );
            return Err(());
        }
        if pin.org_row_count > expected_count {
            verdict.completeness = ClaimReport::new(
                ClaimStatus::Refused,
                format!("org_row_count {expected_count} regressed below pinned {}", pin.org_row_count),
            );
            verdict.set_refuse(
                "shortened_range",
                format!(
                    "org checkpoint org_row_count {expected_count} is less than pinned {}",
                    pin.org_row_count
                ),
                Some(json!({ "pinned_org_row_count": pin.org_row_count, "org_row_count": expected_count })),
            );
            return Err(());
        }
        if !pin.global_head_hash.eq_ignore_ascii_case(global_from) {
            verdict.completeness = ClaimReport::new(
                ClaimStatus::Refused,
                "org checkpoint global_from_hash does not continue from pinned global_head_hash",
            );
            verdict.set_refuse(
                "org_window_gap",
                format!(
                    "org checkpoint global_from_hash {global_from:?} does not match pinned global_head_hash {:?}",
                    pin.global_head_hash
                ),
                Some(json!({ "expected": pin.global_head_hash, "found": global_from })),
            );
            return Err(());
        }
    }

    let seed: Option<(i64, String)> = if let Some(pin) = &trust.pinned_org {
        let initial = if pin.org_row_count == 0 { String::new() } else { pin.org_chain_hash.clone() };
        Some((pin.org_row_count, initial))
    } else if global_from.eq_ignore_ascii_case(GENESIS_HASH) {
        Some((0, String::new()))
    } else {
        None
    };

    if let Some((base_count, mut chain)) = seed {
        for (idx, ev) in events.iter().enumerate() {
            let expected_seq = base_count + 1 + idx as i64;
            let actual_seq = ev.org_seq.expect("checked");
            if actual_seq != expected_seq {
                verdict.integrity = ClaimReport::new(
                    ClaimStatus::Refused,
                    format!("expected org_seq {expected_seq}, got {actual_seq}"),
                );
                verdict.completeness =
                    ClaimReport::new(ClaimStatus::Refused, format!("missing org_seq {expected_seq}"));
                verdict.set_refuse(
                    "sequence_gap",
                    format!(
                        "expected org_seq {expected_seq} in range {}..={expected_count}, found {actual_seq}",
                        base_count + 1
                    ),
                    Some(json!({ "expected_org_seq": expected_seq, "found_org_seq": actual_seq })),
                );
                return Err(());
            }
            if let Some(eh) = ev.entry_hash.as_deref() {
                chain = org_chain_fold(&chain, eh);
            }
        }
        let actual_total = base_count + events.len() as i64;
        if actual_total != expected_count {
            verdict.integrity = ClaimReport::new(
                ClaimStatus::Refused,
                format!(
                    "org_row_count mismatch: checkpoint claims {expected_count}, bundle reaches {actual_total}"
                ),
            );
            verdict.completeness = ClaimReport::new(
                ClaimStatus::Refused,
                format!("org_row_count mismatch: expected {expected_count}, got {actual_total}"),
            );
            verdict.set_refuse(
                "org_row_count_mismatch",
                format!(
                    "org checkpoint claims org_row_count {expected_count}, but bundle covers {actual_total}"
                ),
                Some(
                    json!({ "expected_org_row_count": expected_count, "actual_org_row_count": actual_total }),
                ),
            );
            return Err(());
        }
        let final_chain = if expected_count == 0 { empty_org_chain_hash() } else { chain };
        if !final_chain.eq_ignore_ascii_case(expected_chain) {
            verdict.integrity = ClaimReport::new(ClaimStatus::Refused, "refolded org_chain_hash mismatch");
            verdict.completeness = ClaimReport::new(ClaimStatus::Refused, "refolded org_chain_hash mismatch");
            verdict.set_refuse(
                "org_chain_hash_mismatch",
                format!(
                    "refolded org_chain_hash {final_chain} disagrees with signed checkpoint {expected_chain}"
                ),
                Some(json!({ "expected": expected_chain, "computed": final_chain })),
            );
            return Err(());
        }
    } else {
        if let Some(last) = events.last()
            && last.org_seq != Some(expected_count)
        {
            verdict.completeness = ClaimReport::new(
                ClaimStatus::Refused,
                format!(
                    "last org_seq {:?} disagrees with checkpoint org_row_count {expected_count}",
                    last.org_seq
                ),
            );
            verdict.set_refuse(
                "org_row_count_mismatch",
                format!(
                    "last event org_seq {:?} does not match checkpoint org_row_count {expected_count}",
                    last.org_seq
                ),
                Some(json!({ "expected_org_row_count": expected_count, "last_org_seq": last.org_seq })),
            );
            return Err(());
        }
        if deferred.is_none() {
            *deferred = Some((
                "missing_pinned_checkpoint",
                "incremental org bundle requires --prev-checkpoint to refold org_chain_hash from the prior window".into(),
                Some(json!({ "global_from_hash": global_from })),
            ));
        }
    }

    // Optional cross-check against a verified global hub chain.
    // `cross_org_events` stubs the hub bundle cannot attribute (accepted on
    // the hub's word).
    let mut unattributed = 0usize;
    if let Some(hub_cc) = &trust.hub_cross_check {
        let start_idx: usize = if global_from.eq_ignore_ascii_case(GENESIS_HASH) {
            0
        } else {
            let Some(pos) = hub_cc
                .events
                .iter()
                .position(|e| e.entry_hash.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(global_from)))
            else {
                verdict.completeness = ClaimReport::new(
                    ClaimStatus::Refused,
                    "global_from_hash not found in hub cross-check chain",
                );
                verdict.set_refuse(
                    "hub_cross_check_mismatch",
                    format!("org checkpoint global_from_hash {global_from:?} does not exist in hub chain"),
                    Some(json!({ "global_from_hash": global_from })),
                );
                return Err(());
            };
            pos + 1
        };
        let end_exclusive: usize = if global_head.eq_ignore_ascii_case(GENESIS_HASH) {
            0
        } else {
            let Some(pos) = hub_cc
                .events
                .iter()
                .position(|e| e.entry_hash.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(global_head)))
            else {
                verdict.completeness = ClaimReport::new(
                    ClaimStatus::Refused,
                    "global_head_hash not found in hub cross-check chain",
                );
                verdict.set_refuse(
                    "hub_cross_check_mismatch",
                    format!("org checkpoint global_head_hash {global_head:?} does not exist in hub chain"),
                    Some(json!({ "global_head_hash": global_head })),
                );
                return Err(());
            };
            pos + 1
        };
        if end_exclusive < start_idx {
            verdict.completeness = ClaimReport::new(
                ClaimStatus::Refused,
                "global_head_hash precedes global_from_hash in hub chain",
            );
            verdict.set_refuse(
                "hub_cross_check_mismatch",
                "org checkpoint global_head_hash precedes global_from_hash in hub chain",
                Some(json!({ "global_from_hash": global_from, "global_head_hash": global_head })),
            );
            return Err(());
        }
        let hub_org_hashes: Vec<&str> = hub_cc.events[start_idx..end_exclusive]
            .iter()
            .filter(|e| e.org_id == target_org)
            .filter_map(|e| e.entry_hash.as_deref())
            .collect();
        let bundle_hashes: Vec<&str> = events.iter().filter_map(|e| e.entry_hash.as_deref()).collect();
        if hub_org_hashes.len() != bundle_hashes.len()
            || !hub_org_hashes.iter().zip(bundle_hashes.iter()).all(|(a, b)| a.eq_ignore_ascii_case(b))
        {
            verdict.completeness = ClaimReport::new(
                ClaimStatus::Refused,
                "org bundle rows disagree with global hub chain in [global_from_hash..global_head_hash]",
            );
            verdict.set_refuse(
                "hub_cross_check_mismatch",
                format!(
                    "hub chain holds {} row(s) for org {target_org:?} in window, bundle holds {} (omission or tampering detected)",
                    hub_org_hashes.len(),
                    bundle_hashes.len()
                ),
                Some(json!({ "hub_rows": hub_org_hashes.len(), "bundle_rows": bundle_hashes.len() })),
            );
            return Err(());
        }
        // A stub is the exporter's assertion that its row is private. Where
        // the verified hub bundle carries the same row unredacted, the
        // assertion must hold. A `cross_org_events` stub is judged by the
        // exporter's own ownership rule (`row_owner`) over the hub row and
        // what the hub bundle proves: a row provably the default
        // organization's refuses; a row provably another organization's is
        // justified; a row whose owner the hub bundle cannot prove (a
        // `system` session reap, an unlabelled credential refusal) is
        // accepted on the hub's word and makes completeness hub-asserted.
        let hub_facts = HubBundleFacts::build(&hub_cc.events);
        let window: HashMap<String, &BundleLedgerEvent> = hub_cc.events[start_idx..end_exclusive]
            .iter()
            .filter_map(|h| h.entry_hash.as_deref().map(|x| (x.to_ascii_lowercase(), h)))
            .collect();
        for stub in events.iter().filter(|e| e.redacted) {
            let Some(eh) = stub.entry_hash.as_deref() else { continue };
            let Some(hub_row) = window.get(&eh.to_ascii_lowercase()).copied() else {
                continue;
            };
            if hub_row.redacted {
                continue;
            }
            let owner = parse_strict_json(&hub_row.payload).map_or(super::RowOwner::Unknown, |p| {
                super::row_owner(&hub_row.channel, &p, hub_row.originator.as_deref(), &hub_facts)
            });
            let cross_org = stub.redacted_class.as_deref() == Some(CLASS_CROSS_ORG_EVENTS);
            if cross_org && owner == super::RowOwner::Unknown {
                unattributed += 1;
            }
            // Any other stub is justified when the org-class egress rules
            // would stub the hub's row too (hub-only text such as a policy
            // diff is in clear only in the operator's hub bundle).
            let envelope = [
                hub_row.originator.as_deref(),
                hub_row.episode_id.as_deref(),
                hub_row.causal_parent_id.as_deref(),
                hub_row.dedupe_key.as_deref(),
            ];
            let org_rules_stub = stub.redacted_class.as_deref() != Some(CLASS_CROSS_ORG_EVENTS)
                && ledger_row_stub_class(CheckpointClass::Org, &hub_row.channel, &hub_row.payload, &envelope)
                    .is_some();
            let justified = (cross_org && owner != super::RowOwner::Default) || org_rules_stub;
            if !justified {
                verdict.integrity = ClaimReport::new(
                    ClaimStatus::Refused,
                    format!("redacted stub at org_seq {:?} is unredacted in the hub chain", stub.org_seq),
                );
                verdict.completeness =
                    ClaimReport::new(ClaimStatus::Refused, "a redaction stub hides a non-private row");
                verdict.set_refuse(
                    "unjustified_redaction",
                    format!(
                        "org bundle stubs the row at org_seq {:?} as {:?}, but the verified hub bundle carries it \
                         unredacted on non-restricted channel {:?}",
                        stub.org_seq, stub.redacted_class, hub_row.channel
                    ),
                    Some(json!({ "org_seq": stub.org_seq, "class": stub.redacted_class, "channel": hub_row.channel })),
                );
                return Err(());
            }
        }
    }

    verdict.integrity = ClaimReport::new(
        ClaimStatus::Verified,
        integrity_basis(
            "org_seq ordering and org_chain_hash verified",
            payload_verified_rows,
            verdict.redacted_events.count,
        ),
    );
    verdict.completeness = if trust.hub_cross_check.is_some() && unattributed > 0 {
        ClaimReport::new(
            ClaimStatus::HubAsserted,
            format!(
                "org class ({target_org}): org_seq and org_chain_hash verified and cross-checked against global hub chain \
                 between global_from_hash and global_head_hash; {unattributed} cross_org_events stub(s) hide rows the hub \
                 bundle cannot attribute to an organization, so that they are another organization's is the hub's word"
            ),
        )
    } else if trust.hub_cross_check.is_some() {
        ClaimReport::new(
            ClaimStatus::Verified,
            format!(
                "org class ({target_org}): org_seq and org_chain_hash verified and cross-checked against global hub chain \
                 between global_from_hash and global_head_hash"
            ),
        )
    } else if trust.pinned_org.is_some() {
        ClaimReport::new(
            ClaimStatus::Verified,
            format!(
                "org class ({target_org}): org_seq and refolded org_chain_hash match the hub's signed window statement \
                 from the pinned org checkpoint; cross-organization linkage and hub omission mid-window are not provable \
                 without a hub cross-check"
            ),
        )
    } else {
        ClaimReport::new(
            ClaimStatus::Unverified,
            format!(
                "org class ({target_org}) without a pinned checkpoint or hub cross-check: org_seq and org_chain_hash \
                 match the hub's signed window statement, but cross-organization linkage and hub omission are not provable \
                 from this bundle alone"
            ),
        )
    };
    Ok(())
}

/// Policy revisions whose `document_sha256` is bound to a hash-verified
/// `agent.config.revision` event in this bundle. Every `kind = "policy"`
/// config event in clear must have its revision listed with the same digest;
/// a missing or disagreeing entry refuses.
fn policy_ledger_bindings(
    verdict: &mut BundleVerdict,
    events: &[BundleLedgerEvent],
    policy_revisions: &[PolicyRevisionRecord],
) -> Result<BTreeSet<(String, i64)>, ()> {
    let mut bound = BTreeSet::new();
    let by_kind_rev: HashMap<(&str, i64), &PolicyRevisionRecord> =
        policy_revisions.iter().map(|r| ((r.kind.as_str(), r.revision), r)).collect();
    for ev in events.iter().filter(|e| super::is_hash_verified(e) && e.channel == CONFIG_REVISION_CHANNEL) {
        let Ok(p) = parse_strict_json(&ev.payload) else { continue };
        let (Some(kind), Some(rev), Some(sha)) = (
            p.get("kind").and_then(Value::as_str),
            p.get("revision").and_then(Value::as_i64),
            p.get("document_sha256").and_then(Value::as_str),
        ) else {
            continue;
        };
        if !super::is_strict_rfc3339(&ev.created_at) {
            verdict.integrity =
                ClaimReport::new(ClaimStatus::Refused, "config revision event time is not RFC 3339");
            verdict.set_refuse(
                "invalid_timestamp",
                format!(
                    "agent.config.revision ({kind:?}, rev {rev}) created_at {:?} is not RFC 3339",
                    ev.created_at
                ),
                Some(json!({ "kind": kind, "revision": rev })),
            );
            return Err(());
        }
        match by_kind_rev.get(&(kind, rev)) {
            Some(pol) if !pol.document_sha256.eq_ignore_ascii_case(sha) => {
                verdict.integrity = ClaimReport::new(
                    ClaimStatus::Refused,
                    format!("policy revision ({kind:?}, {rev}) digest disagrees with its ledger event"),
                );
                verdict.set_refuse(
                    "policy_ledger_mismatch",
                    format!(
                        "policy/revisions.json ({kind:?}, rev {rev}) document_sha256 {} disagrees with the \
                         agent.config.revision event's {sha}",
                        pol.document_sha256
                    ),
                    Some(json!({ "kind": kind, "revision": rev })),
                );
                return Err(());
            }
            Some(_) => {
                bound.insert((kind.to_string(), rev));
            }
            None if kind == "policy" => {
                verdict.integrity = ClaimReport::new(
                    ClaimStatus::Refused,
                    format!("policy revision {rev} has a ledger event but no policy/revisions.json entry"),
                );
                verdict.set_refuse(
                    "policy_revision_missing",
                    format!(
                        "the bundle carries the agent.config.revision event for policy revision {rev}, but \
                         policy/revisions.json does not list it"
                    ),
                    Some(json!({ "kind": kind, "revision": rev })),
                );
                return Err(());
            }
            None => {}
        }
    }
    Ok(bound)
}

fn refuse_receipt(
    verdict: &mut BundleVerdict,
    aid: i64,
    reason: &str,
    detail: String,
    field: &str,
) -> Result<(), ()> {
    verdict.integrity = ClaimReport::new(ClaimStatus::Refused, format!("receipt {aid}: {detail}"));
    verdict.set_refuse(
        reason,
        format!("approvals/{aid}.json: {detail}"),
        Some(json!({ "approval_id": aid, "field": field })),
    );
    Err(())
}

/// The first field of `receipt` that only format v2 defines, if any.
fn v2_only_receipt_field(receipt: &ApprovalReceipt) -> Option<&'static str> {
    [
        receipt.requester_pair.as_ref().map(|_| "requester_pair"),
        receipt.resolver_pair.as_ref().map(|_| "resolver_pair"),
        receipt.requester_pair_source.as_ref().map(|_| "requester_pair_source"),
        receipt.requester_pair_ref.as_ref().map(|_| "requester_pair_ref"),
        receipt.requested_id_source.as_ref().map(|_| "requested_id_source"),
        receipt.resolver_is_requester_source.as_ref().map(|_| "resolver_is_requester_source"),
    ]
    .into_iter()
    .flatten()
    .next()
}

/// Why a `requester_pair_ref` of a `ledger`-sourced pair is refused, if it is,
/// as `(refuse code, detail)`: it must carry the bundle's own sequence (`seq`
/// in a `hub` bundle, `org_seq` — the bundle organization's own sequence, not
/// a global one — in an `org` bundle), lie at or before the bundle's head,
/// and, inside the bundle's event window, name a hash-only stub the bundle
/// holds by that stub's hash (an event the bundle carries in clear is the
/// `bundle` source).
///
/// The stub's hash is not taken on trust: chain verification has already
/// recomputed the next event's entry hash over this stub's `entry_hash` as its
/// `prev_hash`, up to the signed checkpoint, so a stub hash that matches the
/// ref is bound to the chain. A ref whose hash differs from the stub at its
/// position is `receipt_event_mismatch`; a ref inside the window naming a
/// position the bundle holds no event at is `requester_pair_unavailable`.
fn ledger_pair_ref_violation(
    class: CheckpointClass,
    events: &[BundleLedgerEvent],
    pair_ref: &ReceiptPairRef,
) -> Option<(&'static str, String)> {
    let pos_of = |e: &BundleLedgerEvent| match class {
        CheckpointClass::Hub => e.seq,
        CheckpointClass::Org => e.org_seq,
    };
    let (pos, other) = match class {
        CheckpointClass::Hub => (pair_ref.seq, pair_ref.org_seq),
        CheckpointClass::Org => (pair_ref.org_seq, pair_ref.seq),
    };
    let field = if class == CheckpointClass::Hub { "seq" } else { "org_seq" };
    let mismatch = "receipt_event_mismatch";
    let Some(pos) = pos.filter(|_| other.is_none()) else {
        return Some((
            mismatch,
            format!("requester_pair_ref must carry only {field}, the bundle's own sequence"),
        ));
    };
    let first = events.iter().filter_map(pos_of).min();
    let last = events.iter().filter_map(pos_of).max();
    if last.is_some_and(|l| pos > l) {
        return Some((mismatch, format!("requester_pair_ref {field} {pos} lies after the bundle's head")));
    }
    if first.is_some_and(|f| pos >= f) {
        let Some(at) = events.iter().find(|e| pos_of(e) == Some(pos)) else {
            return Some((
                REQUESTER_PAIR_UNAVAILABLE,
                format!(
                    "requester_pair_ref {field} {pos} lies inside the bundle's event window, but the \
                     bundle holds no event at that position"
                ),
            ));
        };
        if !at.redacted {
            return Some((
                mismatch,
                format!(
                    "requester_pair_ref {field} {pos} lies inside the bundle's event window; the \
                     agent.approval.requested event there must be requester_pair_source \"bundle\""
                ),
            ));
        }
        if !at.entry_hash.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(&pair_ref.head_hash)) {
            return Some((
                mismatch,
                format!(
                    "requester_pair_ref {field} {pos} names head_hash {:?}, but the hash-only stub \
                     the bundle holds there has {:?}",
                    pair_ref.head_hash, at.entry_hash
                ),
            ));
        }
    }
    None
}

fn is_rfc3339(ts: &str) -> bool {
    super::is_strict_rfc3339(ts)
}

#[allow(clippy::too_many_arguments)]
fn verify_receipts_and_cross_links(
    verdict: &mut BundleVerdict,
    class: CheckpointClass,
    bundle_org_id: Option<&str>,
    pairs_in_receipts: bool,
    events: &[BundleLedgerEvent],
    receipts: &BTreeMap<i64, ApprovalReceipt>,
    policy_revisions: &[PolicyRevisionRecord],
    timeline: &PolicyTimeline,
    artifacts: &[ArtifactIndexEntry],
    withheld: &WithheldReport,
    policy_absence_provable: bool,
) -> Result<(), ()> {
    // Every hash-verified approval row must be readable, and every resolution
    // must name its approval: `ApprovalHistory::build` skips a row it cannot
    // read, which here would let an unreadable resolution go unreceipted.
    for ev in events {
        if !super::is_hash_verified(ev) || !ev.channel.starts_with("agent.approval.") {
            continue;
        }
        let at = Some(json!({ "seq": ev.seq, "org_seq": ev.org_seq }));
        let Ok(p) = parse_strict_json(&ev.payload) else {
            verdict.integrity =
                ClaimReport::new(ClaimStatus::Refused, "an approval row's payload is unreadable");
            verdict.set_refuse(
                "invalid_approval_payload",
                format!("{} event's payload is not strict JSON", ev.channel),
                at,
            );
            return Err(());
        };
        if ev.channel == "agent.approval.resolved" && p.get("approval_id").and_then(Value::as_i64).is_none() {
            verdict.integrity =
                ClaimReport::new(ClaimStatus::Refused, "agent.approval.resolved missing approval_id");
            verdict.set_refuse(
                "cross_link_missing_receipt",
                "agent.approval.resolved event carries no approval_id",
                at,
            );
            return Err(());
        }
    }
    let history = ApprovalHistory::build(events);
    // The latest resolution per raw approval id is the one a receipt binds.
    let latest: BTreeMap<i64, usize> =
        history.resolved.iter().filter_map(|(aid, idxs)| idxs.last().map(|i| (*aid, *i))).collect();
    let latest_by_org_seq: HashMap<i64, (i64, usize)> =
        latest.iter().filter_map(|(aid, idx)| events[*idx].org_seq.map(|os| (os, (*aid, *idx)))).collect();

    let bound_policies = policy_ledger_bindings(verdict, events, policy_revisions)?;
    // Stubs before each bundle position. A bound citation is proven only when
    // no stub lies between its config event and the row: a stub's channel is
    // not visible, so it could be a later commit (the rule
    // `policy_absence_provable` applies to "none in force").
    let stubs_before = stub_prefix(events);
    let unbroken = |rev: i64, row: usize| unbroken_citation(timeline, &stubs_before, rev, row);
    let policy_by_rev: HashMap<i64, &PolicyRevisionRecord> =
        policy_revisions.iter().filter(|p| p.kind == "policy").map(|p| (p.revision, p)).collect();
    let artifact_index: HashMap<(&str, i64), &ArtifactIndexEntry> =
        artifacts.iter().map(|a| ((a.id.as_str(), a.revision), a)).collect();

    let mut matched_raw: BTreeSet<i64> = BTreeSet::new();
    let mut receipt_for_raw: HashMap<i64, &ApprovalReceipt> = HashMap::new();
    let mut resolver_asserted = 0usize;
    // Receipts whose requester pair the bundle cannot bind: the request is
    // not in this bundle, so the pair is the hub's word.
    let mut requester_pair_asserted = 0usize;
    // Format v2 receipts whose `resolver_is_requester` a missing pair left to
    // the labels, or to the checkpoint's recorded fact (a redacted label).
    let mut decided_by_label = 0usize;
    let mut decided_by_snapshot = 0usize;
    // Receipts whose policy citation the bundle cannot prove: an unbound
    // revision, or "none in force" outside a bundle that starts at genesis.
    let mut policy_asserted = 0usize;
    let withheld_default = withheld.classes.get(CLASS_APPROVALS_IN_DEFAULT_LEDGER).copied().unwrap_or(0);
    // Split-transition Case B receipts in a non-default `org` bundle that
    // carry `requester_pair_source = "legacy_default"`. Bounded by
    // `withheld_default` so a tampered bundle cannot forge extra Case B
    // receipts beyond the checkpoint's withheld count.
    let mut legacy_default_receipts = 0usize;
    // Split-transition Case B receipts in a `hub` bundle: the org-ledger
    // resolved event carries a verified resolver pair, while the pre-migration
    // `DEFAULT_ORG` requested event nulled `requested_by_kind`/`_id`.
    let mut partial_legacy_pair_receipts = 0usize;

    // Check 7 & 8b: every receipt must resolve to an event and satisfy all bindings.
    for (&aid, receipt) in receipts {
        let matched = match class {
            CheckpointClass::Hub => latest.get(&aid).map(|idx| (aid, *idx)),
            CheckpointClass::Org => receipt.ledger.org_seq.and_then(|os| latest_by_org_seq.get(&os).copied()),
        };
        let Some((raw_aid, ev_idx)) = matched else {
            verdict.integrity =
                ClaimReport::new(ClaimStatus::Refused, format!("receipt {aid} has no matching ledger event"));
            verdict.set_refuse(
                "cross_link_missing_event",
                format!("approvals/{aid}.json has no matching agent.approval.resolved event in ledger/events.jsonl"),
                Some(json!({ "approval_id": aid })),
            );
            return Err(());
        };
        if !matched_raw.insert(raw_aid) {
            return refuse_receipt(
                verdict,
                aid,
                "cross_link_duplicate_receipt",
                "binds an approval event another receipt already binds".into(),
                "ledger",
            );
        }
        receipt_for_raw.insert(raw_aid, receipt);
        let ev = &events[ev_idx];
        let ev_payload = &history.payloads[&ev_idx];

        if let Some(expected_org) = bundle_org_id
            && receipt.org_id != expected_org
        {
            verdict.integrity =
                ClaimReport::new(ClaimStatus::Refused, "receipt org_id disagrees with bundle");
            verdict.set_refuse(
                "org_scope_violation",
                format!("receipt {aid} carries org_id {:?}, expected {expected_org:?}", receipt.org_id),
                Some(json!({ "approval_id": aid, "org_id": receipt.org_id })),
            );
            return Err(());
        }

        let recomputed_id = match receipt.compute_receipt_id() {
            Ok(id) => id,
            Err(e) => {
                return refuse_receipt(
                    verdict,
                    aid,
                    "receipt_id_mismatch",
                    format!("failed to recompute receipt_id: {e}"),
                    "receipt_id",
                );
            }
        };
        if !receipt.receipt_id.eq_ignore_ascii_case(&recomputed_id) {
            return refuse_receipt(
                verdict,
                aid,
                "receipt_id_mismatch",
                format!("claims receipt_id {} but recomputed {recomputed_id}", receipt.receipt_id),
                "receipt_id",
            );
        }

        let pointer_ok = match class {
            CheckpointClass::Hub => receipt.ledger.seq == ev.seq && receipt.ledger.org_seq.is_none(),
            CheckpointClass::Org => receipt.ledger.org_seq == ev.org_seq && receipt.ledger.seq.is_none(),
        };
        let hash_ok = ev.entry_hash.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(&receipt.ledger.hash));
        if !pointer_ok || !hash_ok {
            verdict.integrity =
                ClaimReport::new(ClaimStatus::Refused, format!("receipt {aid} ledger pointer mismatch"));
            verdict.set_refuse(
                "cross_link_hash_mismatch",
                format!("approvals/{aid}.json ledger reference does not match the resolved event in ledger/events.jsonl"),
                Some(json!({ "approval_id": aid, "seq": ev.seq, "org_seq": ev.org_seq })),
            );
            return Err(());
        }

        let ev_digest = ev_payload
            .get("payload_sha256")
            .or_else(|| ev_payload.get("action_digest"))
            .and_then(Value::as_str);
        match ev_digest {
            Some(d) if d.eq_ignore_ascii_case(&receipt.action_digest) => {}
            Some(d) => {
                return refuse_receipt(
                    verdict,
                    aid,
                    "receipt_action_digest_mismatch",
                    format!(
                        "action_digest ({}) does not match ledger event payload digest ({d})",
                        receipt.action_digest
                    ),
                    "action_digest",
                );
            }
            None => {
                return refuse_receipt(
                    verdict,
                    aid,
                    "receipt_action_digest_missing",
                    "agent.approval.resolved carries neither payload_sha256 nor action_digest".into(),
                    "action_digest",
                );
            }
        }

        let ev_tool = ev_payload.get("tool").and_then(Value::as_str);
        if ev_tool != Some(receipt.tool.as_str()) {
            return refuse_receipt(
                verdict,
                aid,
                "receipt_event_mismatch",
                format!("tool {:?} disagrees with the ledger event's {ev_tool:?}", receipt.tool),
                "tool",
            );
        }
        let ev_decision = ev_payload.get("decision").and_then(Value::as_str).map(normalize_decision);
        if ev_decision.as_deref() != Some(receipt.decision.as_str()) {
            return refuse_receipt(
                verdict,
                aid,
                "receipt_event_mismatch",
                format!("decision {:?} disagrees with the ledger event's {ev_decision:?}", receipt.decision),
                "decision",
            );
        }
        let ev_transport = ev_payload.get("transport").and_then(Value::as_str);
        if ev_transport != receipt.resolver.transport.as_deref() {
            return refuse_receipt(
                verdict,
                aid,
                "receipt_event_mismatch",
                format!(
                    "resolver transport {:?} disagrees with the ledger event's {ev_transport:?}",
                    receipt.resolver.transport
                ),
                "resolver.transport",
            );
        }
        let ev_expires = ev_payload.get("expires_at").and_then(Value::as_str).map(normalize_ts_utc);
        if ev_expires != receipt.expires_at.as_deref().map(normalize_ts_utc) {
            return refuse_receipt(
                verdict,
                aid,
                "receipt_event_mismatch",
                format!(
                    "expires_at {:?} disagrees with the ledger event's {ev_expires:?}",
                    receipt.expires_at
                ),
                "expires_at",
            );
        }
        // decided_at is the time of the hash-verified event that recorded the
        // decision, exactly: an incremental bundle may not hold the request,
        // so no looser bound is provable.
        if !is_rfc3339(&receipt.decided_at)
            || !is_rfc3339(&ev.created_at)
            || cmp_ts(&receipt.decided_at, &ev.created_at) != std::cmp::Ordering::Equal
        {
            return refuse_receipt(
                verdict,
                aid,
                "receipt_decided_at_out_of_range",
                format!(
                    "decided_at {:?} must be RFC 3339 and equal the time of the event that recorded the decision ({})",
                    receipt.decided_at, ev.created_at
                ),
                "decided_at",
            );
        }

        let legacy_resolved = receipt.org_id != DEFAULT_ORG && ev.org_id == DEFAULT_ORG;
        let placeholders =
            receipt.resolver.label == LABEL_PLACEHOLDER || receipt.requester.label == LABEL_PLACEHOLDER;
        if placeholders && (class != CheckpointClass::Hub || !legacy_resolved) {
            return refuse_receipt(
                verdict,
                aid,
                "receipt_label_placeholder",
                "carries a label placeholder outside a hub bundle's pre-migration non-default organization receipt"
                    .into(),
                "resolver",
            );
        }
        match ev_payload.get("resolved_by") {
            Some(Value::String(l)) => {
                if !labels_equal(l, &receipt.resolver.label) {
                    return refuse_receipt(
                        verdict,
                        aid,
                        "receipt_event_mismatch",
                        format!(
                            "resolver {:?} disagrees with the ledger event's resolved_by {l:?}",
                            receipt.resolver.label
                        ),
                        "resolver.label",
                    );
                }
            }
            None | Some(Value::Null) => resolver_asserted += 1,
            Some(other) => {
                return refuse_receipt(
                    verdict,
                    aid,
                    "receipt_event_mismatch",
                    format!("ledger event resolved_by is not a label: {other}"),
                    "resolver.label",
                );
            }
        }
        let requested_payload = history.requested.get(&raw_aid).and_then(|i| history.payloads.get(i));
        let requested_label = requested_payload.and_then(|p| p.get("requested_by")).and_then(Value::as_str);
        if let Some(l) = requested_label
            && !labels_equal(l, &receipt.requester.label)
        {
            return refuse_receipt(
                verdict,
                aid,
                "receipt_event_mismatch",
                format!(
                    "requester {:?} disagrees with the agent.approval.requested event's {l:?}",
                    receipt.requester.label
                ),
                "requester.label",
            );
        }
        // The verified pairs (#2889). A format v1 receipt carries none: its
        // `resolver_is_requester` is decided by the labels alone. A v2
        // receipt's pairs are bound to the events that record them: the
        // resolver's to the resolved event this receipt binds, the
        // requester's to the requested event when the bundle carries it
        // (else the hub's word). An absent pair must match an event that
        // records none (absent or `null`).
        if !pairs_in_receipts {
            if let Some(field) = v2_only_receipt_field(receipt) {
                return refuse_receipt(
                    verdict,
                    aid,
                    "receipt_format_mismatch",
                    format!("carries {field}, which bundle format {BUNDLE_FORMAT_V1:?} does not define"),
                    field,
                );
            }
        } else {
            if legacy_resolved
                && let Some(field) = [
                    receipt.requester_pair.as_ref().map(|_| "requester_pair"),
                    receipt.resolver_pair.as_ref().map(|_| "resolver_pair"),
                    receipt.requester_pair_source.as_ref().map(|_| "requester_pair_source"),
                    receipt.requester_pair_ref.as_ref().map(|_| "requester_pair_ref"),
                    receipt.requested_id_source.as_ref().map(|_| "requested_id_source"),
                ]
                .into_iter()
                .flatten()
                .next()
            {
                return refuse_receipt(
                    verdict,
                    aid,
                    "receipt_event_mismatch",
                    format!(
                        "carries {field} for a pre-migration non-default organization approval whose resolved \
                         event sits in the default organization's ledger (ORG-EVENT-DEFAULT)"
                    ),
                    field,
                );
            }
            let ev_resolver_pair = ReceiptPair::from_event(ev_payload, "resolved_by");
            if receipt.resolver_pair != ev_resolver_pair {
                return refuse_receipt(
                    verdict,
                    aid,
                    "receipt_event_mismatch",
                    format!(
                        "resolver_pair {:?} disagrees with the ledger event's {ev_resolver_pair:?}",
                        receipt.resolver_pair
                    ),
                    "resolver_pair",
                );
            }
            // Where the requester pair came from on non-legacy v2 receipts
            // (`!legacy_resolved`):
            // - Case B (`"legacy_default"`): permitted ONLY in a non-default
            //   `org` bundle when no requested event is in the bundle and the
            //   requester pair/ref/id_source fields are all absent; the total
            //   count of `"legacy_default"` receipts is bounded by
            //   `withheld.classes["approvals_in_default_ledger"]`.
            // - Case C (`"bundle"` / `"ledger"`): bound to the requested event
            //   in this bundle, or to a named ledger row before the bundle
            //   (`seq` in `hub`, `org_seq` in `org`).
            // Omitting `requester_pair_source` (`None`) on any `!legacy_resolved`
            // v2 receipt is always refused, even when `withheld_default > 0`.
            if !legacy_resolved {
                let source = receipt.requester_pair_source.as_deref();
                match (source, requested_payload) {
                    (Some(REQUESTER_PAIR_SOURCE_LEGACY_DEFAULT), req) => {
                        if class != CheckpointClass::Org || receipt.org_id == DEFAULT_ORG {
                            return refuse_receipt(
                                verdict,
                                aid,
                                "receipt_event_mismatch",
                                "requester_pair_source \"legacy_default\" is permitted only in a non-default \
                                 organization's org bundle"
                                    .into(),
                                "requester_pair_source",
                            );
                        }
                        if req.is_some() {
                            return refuse_receipt(
                                verdict,
                                aid,
                                "receipt_event_mismatch",
                                "requester_pair_source is \"legacy_default\" but the agent.approval.requested \
                                 event is in this bundle; the source must be \"bundle\""
                                    .into(),
                                "requester_pair_source",
                            );
                        }
                        if let Some(field) = [
                            receipt.requester_pair.as_ref().map(|_| "requester_pair"),
                            receipt.requester_pair_ref.as_ref().map(|_| "requester_pair_ref"),
                            receipt.requested_id_source.as_ref().map(|_| "requested_id_source"),
                        ]
                        .into_iter()
                        .flatten()
                        .next()
                        {
                            return refuse_receipt(
                                verdict,
                                aid,
                                "receipt_event_mismatch",
                                format!("carries {field} with requester_pair_source \"legacy_default\""),
                                field,
                            );
                        }
                        legacy_default_receipts += 1;
                    }
                    (Some(REQUESTER_PAIR_SOURCE_BUNDLE), Some(p)) => {
                        if receipt.requester_pair_ref.is_some() {
                            return refuse_receipt(
                                verdict,
                                aid,
                                "receipt_event_mismatch",
                                "carries requester_pair_ref with requester_pair_source \"bundle\"".into(),
                                "requester_pair_ref",
                            );
                        }
                        // Which key named the approval in the requested
                        // event, recomputed from the event itself.
                        let ev_id_source = requested_approval_id_and_source(p).map(|(_, s)| s);
                        if receipt.requested_id_source.as_deref() != ev_id_source {
                            return refuse_receipt(
                                verdict,
                                aid,
                                "receipt_event_mismatch",
                                format!(
                                    "requested_id_source {:?} disagrees with the agent.approval.requested \
                                     event, which names the approval by {ev_id_source:?}",
                                    receipt.requested_id_source
                                ),
                                "requested_id_source",
                            );
                        }
                        let ev_requester_pair = ReceiptPair::from_event(p, "requested_by");
                        if receipt.requester_pair != ev_requester_pair {
                            return refuse_receipt(
                                verdict,
                                aid,
                                "receipt_event_mismatch",
                                format!(
                                    "requester_pair {:?} disagrees with the agent.approval.requested event's \
                                     {ev_requester_pair:?}",
                                    receipt.requester_pair
                                ),
                                "requester_pair",
                            );
                        }
                        if receipt.org_id != DEFAULT_ORG
                            && receipt.requester_pair.is_none()
                            && receipt.resolver_pair.is_some()
                        {
                            partial_legacy_pair_receipts += 1;
                        }
                    }
                    (Some(REQUESTER_PAIR_SOURCE_BUNDLE), None) => {
                        return refuse_receipt(
                            verdict,
                            aid,
                            "receipt_event_mismatch",
                            "requester_pair_source is \"bundle\" but the agent.approval.requested event is \
                             not in this bundle"
                                .into(),
                            "requester_pair_source",
                        );
                    }
                    (Some(REQUESTER_PAIR_SOURCE_LEDGER), Some(_)) => {
                        return refuse_receipt(
                            verdict,
                            aid,
                            "receipt_event_mismatch",
                            "requester_pair_source is \"ledger\" but the agent.approval.requested event is \
                             in this bundle; the source must be \"bundle\""
                                .into(),
                            "requester_pair_source",
                        );
                    }
                    (Some(REQUESTER_PAIR_SOURCE_LEDGER), None) => {
                        let Some(pair_ref) = receipt.requester_pair_ref.as_ref() else {
                            return refuse_receipt(
                                verdict,
                                aid,
                                "receipt_event_mismatch",
                                "requester_pair_source is \"ledger\" without a requester_pair_ref naming the \
                                 agent.approval.requested row"
                                    .into(),
                                "requester_pair_ref",
                            );
                        };
                        if let Some((code, detail)) = ledger_pair_ref_violation(class, events, pair_ref) {
                            return refuse_receipt(verdict, aid, code, detail, "requester_pair_ref");
                        }
                        // The bundle cannot see the requested row here, so
                        // the key it was found by is the hub's word; it must
                        // still name one of the two shapes.
                        if !matches!(
                            receipt.requested_id_source.as_deref(),
                            Some(REQUESTED_ID_BY_APPROVAL_ID | REQUESTED_ID_BY_REF_ID)
                        ) {
                            return refuse_receipt(
                                verdict,
                                aid,
                                "receipt_event_mismatch",
                                format!(
                                    "requested_id_source {:?} is not \"approval_id\" or \"ref_id\"; format \
                                     {BUNDLE_FORMAT:?} requires one",
                                    receipt.requested_id_source
                                ),
                                "requested_id_source",
                            );
                        }
                        requester_pair_asserted += 1;
                        if receipt.org_id != DEFAULT_ORG
                            && receipt.requester_pair.is_none()
                            && receipt.resolver_pair.is_some()
                        {
                            partial_legacy_pair_receipts += 1;
                        }
                    }
                    (other, _) => {
                        return refuse_receipt(
                            verdict,
                            aid,
                            "receipt_event_mismatch",
                            format!(
                                "requester_pair_source {other:?} is not \"bundle\", \"ledger\", or \
                                 \"legacy_default\"; format {BUNDLE_FORMAT:?} requires one"
                            ),
                            "requester_pair_source",
                        );
                    }
                }
            }
            // Which arm decides `resolver_is_requester`, recomputed from the
            // pairs and labels present: `pair` iff both pairs are.
            let expected = receipt_resolver_is_requester_source(
                receipt.requester_pair.as_ref(),
                receipt.resolver_pair.as_ref(),
                &receipt.requester.label,
                &receipt.resolver.label,
            );
            if receipt.resolver_is_requester_source.as_deref() != Some(expected) {
                return refuse_receipt(
                    verdict,
                    aid,
                    "receipt_event_mismatch",
                    format!(
                        "resolver_is_requester_source {:?} disagrees with the pairs and labels present, which \
                         decide by {expected:?}",
                        receipt.resolver_is_requester_source
                    ),
                    "resolver_is_requester_source",
                );
            }
            match expected {
                RESOLVER_IS_REQUESTER_BY_LABEL => decided_by_label += 1,
                RESOLVER_IS_REQUESTER_BY_SNAPSHOT => decided_by_snapshot += 1,
                _ => {}
            }
        }
        // By pair when both are present (kind and id, never an id alone), by
        // the labels when both are in clear; the exporter's word otherwise.
        let both_pairs = receipt.requester_pair.is_some() && receipt.resolver_pair.is_some();
        if let Some(computed) = receipt_resolver_is_requester(
            receipt.requester_pair.as_ref(),
            receipt.resolver_pair.as_ref(),
            &receipt.requester.label,
            &receipt.resolver.label,
        ) && computed != receipt.resolver_is_requester
        {
            let detail = if both_pairs {
                format!(
                    "resolver_is_requester {} disagrees with the pairs (resolver {:?}, requester {:?})",
                    receipt.resolver_is_requester, receipt.resolver_pair, receipt.requester_pair
                )
            } else {
                format!(
                    "resolver_is_requester {} disagrees with the labels (resolver {:?}, requester {:?})",
                    receipt.resolver_is_requester, receipt.resolver.label, receipt.requester.label
                )
            };
            return refuse_receipt(verdict, aid, "receipt_event_mismatch", detail, "resolver_is_requester");
        }
        if receipt.decision == "approved"
            && (receipt.resolver.kind != "human" || receipt.resolver.label.trim().is_empty())
        {
            return refuse_receipt(
                verdict,
                aid,
                "receipt_resolver_not_human",
                format!(
                    "approved decision requires resolver kind=\"human\" with non-empty label, got kind={:?} label={:?}",
                    receipt.resolver.kind, receipt.resolver.label
                ),
                "resolver",
            );
        }

        // The policy in force when the decision was recorded, chosen by the
        // verifier from the hash-verified event time and config events.
        let in_force = timeline.in_force_at(Some(ev_idx), &ev.created_at);
        let citation_bound = match in_force {
            None => policy_absence_provable,
            Some((rev, bound)) => {
                bound && bound_policies.contains(&("policy".to_string(), rev)) && unbroken(rev, ev_idx)
            }
        };
        if !citation_bound {
            policy_asserted += 1;
        }
        if receipt.policy_revision != in_force.map(|(rev, _)| rev) {
            return refuse_receipt(
                verdict,
                aid,
                "receipt_policy_mismatch",
                format!(
                    "cites policy revision {:?}, but the revision in force when the decision was recorded is {:?}",
                    receipt.policy_revision,
                    in_force.map(|(rev, _)| rev)
                ),
                "policy_revision",
            );
        }
        let pol = in_force.and_then(|(rev, _)| policy_by_rev.get(&rev).copied());
        let digest_ok = match (pol, receipt.policy_digest.as_deref()) {
            (Some(p), Some(d)) => d.eq_ignore_ascii_case(&p.document_sha256),
            (None, None) => true,
            _ => false,
        };
        if !digest_ok {
            return refuse_receipt(
                verdict,
                aid,
                "receipt_policy_digest_mismatch",
                "policy_digest disagrees with the policy in force".into(),
                "policy_digest",
            );
        }

        for cov in &receipt.covers {
            let ok = artifact_index.get(&(cov.id.as_str(), cov.revision)).is_some_and(|a| {
                a.sha256.eq_ignore_ascii_case(&cov.sha256)
                    && a.release_status == RELEASE_RELEASED
                    && a.approval_id == Some(aid)
            });
            if !ok {
                return refuse_receipt(
                    verdict,
                    aid,
                    "receipt_covers_mismatch",
                    format!(
                        "covers ({}, rev {}, sha256 {}), which does not match a released artifact in artifacts/index.json",
                        cov.id, cov.revision, cov.sha256
                    ),
                    "covers",
                );
            }
        }
    }

    if (legacy_default_receipts as u64) > withheld_default {
        verdict.integrity = ClaimReport::new(
            ClaimStatus::Refused,
            format!(
                "{legacy_default_receipts} receipt(s) claim requester_pair_source \
                 {REQUESTER_PAIR_SOURCE_LEGACY_DEFAULT:?}, exceeding {CLASS_APPROVALS_IN_DEFAULT_LEDGER} \
                 ({withheld_default})"
            ),
        );
        verdict.set_refuse(
            "receipt_event_mismatch",
            format!(
                "{legacy_default_receipts} receipt(s) claim requester_pair_source \
                 {REQUESTER_PAIR_SOURCE_LEGACY_DEFAULT:?}, which exceeds \
                 withheld.classes[{CLASS_APPROVALS_IN_DEFAULT_LEDGER:?}] ({withheld_default})"
            ),
            Some(json!({
                "field": "requester_pair_source",
                "legacy_default_receipts": legacy_default_receipts,
                "withheld_default": withheld_default,
            })),
        );
        return Err(());
    }

    // Check 8a: every unredacted approval resolution must have a receipt.
    for (&raw_aid, &idx) in &latest {
        if !matched_raw.contains(&raw_aid) {
            let ev = &events[idx];
            verdict.integrity = ClaimReport::new(
                ClaimStatus::Refused,
                format!("missing approval receipt for approval {raw_aid}"),
            );
            verdict.set_refuse(
                "cross_link_missing_receipt",
                format!(
                    "agent.approval.resolved event for approval {raw_aid} has no matching approval receipt"
                ),
                Some(json!({ "approval_id": raw_aid, "seq": ev.seq, "org_seq": ev.org_seq })),
            );
            return Err(());
        }
    }

    // Separation of duties over every approve in the history, not only the
    // latest resolution: the hub refuses self-approval whatever the policy.
    let mut approves = 0usize;
    let mut approves_bound = 0usize;
    let mut approves_by_pair = 0usize;
    let mut pair_missing_resolver = 0usize;
    let mut pair_missing_requester = 0usize;
    let mut label_agreed_pair_differed = 0usize;
    let mut sod_policy_governed = 0usize;
    let mut asserted_notes: BTreeSet<&'static str> = BTreeSet::new();
    for (raw_aid, idxs) in &history.resolved {
        let receipt = receipt_for_raw.get(raw_aid).copied();
        let requested_label = history
            .requested
            .get(raw_aid)
            .and_then(|i| history.payloads[i].get("requested_by"))
            .and_then(Value::as_str);
        let requested_pair =
            history.requested.get(raw_aid).and_then(|i| pair_of(&history.payloads[i], "requested_by"));
        for idx in idxs {
            let p = &history.payloads[idx];
            if p.get("decision").and_then(Value::as_str).map(normalize_decision).as_deref()
                != Some("approved")
            {
                continue;
            }
            approves += 1;
            let resolver = p.get("resolved_by").and_then(Value::as_str);
            let requester = requested_label
                .or_else(|| receipt.map(|r| r.requester.label.as_str()).filter(|l| *l != LABEL_PLACEHOLDER));
            // The verified pairs, when this bundle carries them: the resolved
            // event's own pair and the requester's from the requested event. A
            // pair is compared whole and never as an id alone (the kinds are
            // separate namespaces), and a side that is absent or `null` means
            // not recorded, not "a different principal".
            let resolver_pair = pair_of(p, "resolved_by");
            let by_pair = match (resolver_pair, requested_pair) {
                (Some(a), Some(b)) => Some(a == b),
                _ => None,
            };
            let same = match by_pair {
                // A recorded pair decides, whatever the labels say: a label is
                // a display name, and two principals can hold the same one.
                Some(same) => same,
                // One side is not recorded (a pre-upgrade event, a `hub` bundle,
                // or a person before memberships exist): the labels are the only
                // comparison left, and they can refuse but never verify.
                None => match (resolver, requester) {
                    (Some(a), Some(b)) => labels_equal(a, b),
                    _ => receipt.is_some_and(|r| r.resolver_is_requester && idxs.last() == Some(idx)),
                },
            };
            if same {
                let aid = receipt.map_or(*raw_aid, |r| r.approval_id);
                verdict.separation_of_duties = ClaimReport::new(
                    ClaimStatus::Refused,
                    format!("approval {aid}: an approve was resolved by its requester"),
                );
                verdict.set_refuse(
                    "receipt_sod_violation",
                    format!(
                        "approval {aid} was approved by its own requester {:?} (separation of duties)",
                        resolver.unwrap_or("[redacted-label]")
                    ),
                    Some(json!({ "approval_id": aid, "field": "resolver" })),
                );
                return Err(());
            }
            let ev_time = &events[*idx].created_at;
            let in_force = timeline.in_force_at(Some(*idx), ev_time);
            let policy_bound = match in_force {
                None => policy_absence_provable,
                Some((rev, bound)) => {
                    bound && bound_policies.contains(&("policy".to_string(), rev)) && unbroken(rev, *idx)
                }
            };
            let tool = p.get("tool").and_then(Value::as_str).unwrap_or("");
            if in_force
                .and_then(|(rev, _)| policy_by_rev.get(&rev))
                .is_some_and(|r| r.sod_tools.iter().any(|t| t == tool))
            {
                sod_policy_governed += 1;
            }
            if resolver.is_none() {
                asserted_notes.insert("resolver label not recorded in the ledger (ORG-EVENT-DEFAULT)");
            }
            if requested_label.is_none() {
                asserted_notes
                    .insert("requester label not bound to an agent.approval.requested event in this bundle");
            }
            if !policy_bound {
                asserted_notes
                    .insert("policy in force not bound to an agent.config.revision event in this bundle");
            }
            if resolver.is_some() && requested_label.is_some() && policy_bound {
                approves_bound += 1;
            }
            match by_pair {
                Some(_) => approves_by_pair += 1,
                None => {
                    if resolver_pair.is_none() {
                        pair_missing_resolver += 1;
                    }
                    if requested_pair.is_none() {
                        pair_missing_requester += 1;
                    }
                }
            }
            if by_pair == Some(false) && resolver.zip(requester).is_some_and(|(a, b)| labels_equal(a, b)) {
                // The pairs name two principals and the labels name one. The
                // pair decides, but the disagreement is reported rather than
                // silently overruled: it is the case a shared display name
                // makes possible.
                label_agreed_pair_differed += 1;
            }
        }
    }

    verdict.approvals = if withheld_default > 0 && receipts.is_empty() {
        ClaimReport::new(
            ClaimStatus::Unverified,
            format!(
                "not covered: organization {:?} has {withheld_default} resolved approval(s) in the default \
                 organization's ledger (ORG-EVENT-DEFAULT), withheld as {CLASS_APPROVALS_IN_DEFAULT_LEDGER}; \
                 this org bundle carries none of its approvals",
                bundle_org_id.unwrap_or_default()
            ),
        )
    } else if withheld_default > 0 {
        ClaimReport::new(
            ClaimStatus::Unverified,
            format!(
                "incomplete: {} receipt(s) bound to hash-verified agent.approval.resolved events, but \
                 {withheld_default} approval(s) in this window still have request or resolution events in the \
                 default organization's ledger (withheld as {CLASS_APPROVALS_IN_DEFAULT_LEDGER})",
                receipts.len()
            ),
        )
    } else if receipts.is_empty() {
        ClaimReport::new(ClaimStatus::NotApplicable, "no approval resolution in clear in this bundle")
    } else {
        // `resolver kind` and `requester kind` stay hub-asserted on purpose: they
        // are the receipt's own fields, nothing in the bundle checks them, and
        // they use a different vocabulary from the events' verified pairs (the
        // receipt says human / agent / service, the pair says agent / node /
        // user / system). The pair comparison is reported by check 7, not here.
        let mut base = format!(
            "{} receipt(s) bound to hash-verified agent.approval.resolved events (tool, decision, transport, \
             expiry, action digest, decision time{}); hub-asserted: resolver kind, requester kind, \
             request_digest, run_id/attempt",
            receipts.len(),
            if resolver_asserted == 0 { ", resolver label" } else { "" }
        );
        if requester_pair_asserted > 0 {
            base.push_str(&format!(
                ", and the requester pair of {requester_pair_asserted} receipt(s) whose \
                 agent.approval.requested event is not in this bundle (requester_pair_source \"ledger\")"
            ));
        }
        if decided_by_label > 0 {
            base.push_str(&format!(
                "; resolver_is_requester decided by label for {decided_by_label} receipt(s) (a pair is \
                 missing; the resolver kind follows the labels)"
            ));
        }
        if decided_by_snapshot > 0 {
            base.push_str(&format!(
                "; resolver_is_requester decided by the checkpoint's recorded fact for {decided_by_snapshot} \
                 receipt(s) (a pair is missing and a label is redacted)"
            ));
        }
        if resolver_asserted > 0 || policy_asserted > 0 || partial_legacy_pair_receipts > 0 {
            let mut extra = Vec::new();
            if resolver_asserted > 0 || policy_asserted > 0 {
                extra.push(format!(
                    "{resolver_asserted} resolver label(s) the ledger does not record (ORG-EVENT-DEFAULT) and \
                     {policy_asserted} policy citation(s) the bundle cannot prove (an unbound revision, or no \
                     revision in force outside a bundle that starts at genesis)"
                ));
            }
            if partial_legacy_pair_receipts > 0 {
                extra.push(format!(
                    "{partial_legacy_pair_receipts} receipt(s) carry a verified resolver pair without a \
                     recorded requester pair from a pre-migration request (pair_missing_requester)"
                ));
            }
            ClaimReport::new(
                ClaimStatus::HubAsserted,
                format!("{base}; also hub-asserted: {}", extra.join("; ")),
            )
        } else {
            ClaimReport::new(ClaimStatus::Verified, base)
        }
    };

    verdict.separation_of_duties = if withheld_default > 0 && receipts.is_empty() {
        ClaimReport::new(ClaimStatus::NotApplicable, "no approvals of this organization are in an org bundle")
    } else if approves == 0 {
        ClaimReport::new(ClaimStatus::NotApplicable, "no approve resolution in clear in this bundle")
    } else if withheld_default == 0
        && approves_bound == approves
        && approves_by_pair == approves
        && label_agreed_pair_differed == 0
    {
        ClaimReport::new(
            ClaimStatus::Verified,
            format!(
                "{approves} approve resolution(s): the verified (kind, id) pairs differ (the hub invariant), both \
                 pairs recorded in hash-verified approval events, both labels bound and the policy in force bound \
                 to its agent.config.revision event; {sod_policy_governed} also named by a policy \
                 separation-of-duties rule"
            ),
        )
    } else {
        // Not verified: name every comparison this bundle could not make, so a
        // reader can tell "no violation" from "could not look".
        let mut missing: Vec<String> = Vec::new();
        if approves_by_pair > 0 {
            missing.push(format!("{approves_by_pair} of them compared by pair"));
        }
        if pair_missing_resolver > 0 {
            missing.push(format!("{pair_missing_resolver} without a recorded resolver pair"));
        }
        if pair_missing_requester > 0 {
            missing.push(format!("{pair_missing_requester} without a recorded requester pair"));
        }
        if approves_bound < approves {
            missing.push(format!("{} with a label or the policy unbound", approves - approves_bound));
        }
        if label_agreed_pair_differed > 0 {
            missing.push(format!(
                "{label_agreed_pair_differed} where the labels agree but the pairs name different principals; \
                 the pair decides and no violation is reported"
            ));
        }
        if withheld_default > 0 {
            missing.push(format!(
                "{withheld_default} pre-migration approval(s) in this window still reference the default \
                 organization's ledger ({CLASS_APPROVALS_IN_DEFAULT_LEDGER})"
            ));
        }
        missing.extend(asserted_notes.into_iter().map(str::to_string));
        ClaimReport::new(
            ClaimStatus::HubAsserted,
            format!(
                "{approves} approve resolution(s) show resolver != requester, not verified: {}",
                missing.join("; ")
            ),
        )
    };
    Ok(())
}

/// The verified `(kind, id)` pair on an approval event payload, or `None` when
/// it was not recorded.
///
/// Both halves are required: an id alone is not a pair, because the kinds are
/// separate namespaces and an agent id can never be a node id. An absent key (a
/// caller whose credential names no principal, or an event written before this
/// existed) and a `null` key (another organization's pair in a `hub` ledger)
/// both mean not recorded, and neither means "a different principal".
fn pair_of<'a>(payload: &'a Value, side: &str) -> Option<(&'a str, &'a str)> {
    let kind = payload.get(format!("{side}_kind"))?.as_str()?;
    let id = payload.get(format!("{side}_id"))?.as_str()?;
    Some((kind, id))
}

fn refuse_trace(
    verdict: &mut BundleVerdict,
    art: &ArtifactIndexEntry,
    reason: &str,
    field: &str,
    detail: String,
) -> Result<(), ()> {
    verdict.integrity = ClaimReport::new(ClaimStatus::Refused, format!("artifact {}: {detail}", art.id));
    verdict.set_refuse(
        reason,
        format!("artifact {} rev {}: {detail}", art.id, art.revision),
        Some(json!({ "artifact_id": art.id, "revision": art.revision, "field": field })),
    );
    Err(())
}

/// Stubs before each bundle position (`[i]` counts `events[..i]`).
fn stub_prefix(events: &[BundleLedgerEvent]) -> Vec<usize> {
    let mut out = Vec::with_capacity(events.len() + 1);
    out.push(0usize);
    for e in events {
        out.push(out.last().copied().unwrap_or(0) + usize::from(e.redacted));
    }
    out
}

/// Whether bound revision `rev`'s config event precedes `row` with no stub in
/// between: a stub's channel is not visible, so it could be a later commit.
fn unbroken_citation(timeline: &PolicyTimeline, stubs_before: &[usize], rev: i64, row: usize) -> bool {
    timeline.bound_position(rev).is_some_and(|q| q < row && stubs_before[row] == stubs_before[q + 1])
}

#[allow(clippy::too_many_arguments)]
fn verify_artifact_traces(
    verdict: &mut BundleVerdict,
    class: CheckpointClass,
    bundle_org_id: Option<&str>,
    events: &[BundleLedgerEvent],
    artifacts: &[ArtifactIndexEntry],
    timeline: &PolicyTimeline,
    receipts: &BTreeMap<i64, ApprovalReceipt>,
    policy_revisions: &[PolicyRevisionRecord],
    withheld: &WithheldReport,
    complete_from_genesis: bool,
) -> Result<(), ()> {
    let history = ApprovalHistory::build(events);
    // An artifact's policy citation is proven by the same rule as a
    // receipt's: bound to its config event, with no stub in between.
    let bound_policies = policy_ledger_bindings(verdict, events, policy_revisions)?;
    let stubs_before = stub_prefix(events);
    let mut policy_unbound = 0usize;
    // Authorize and tamper rows name a revision and its content.
    let mut content_rows: HashMap<i64, Vec<String>> = HashMap::new();
    for ev in events.iter().filter(|e| {
        super::is_hash_verified(e)
            && matches!(
                e.channel.as_str(),
                "agent.deliverable.release_authorized" | "agent.deliverable.tampered"
            )
    }) {
        let Ok(p) = parse_strict_json(&ev.payload) else { continue };
        if let (Some(rid), Some(sha)) =
            (p.get("revision_id").and_then(Value::as_i64), p.get("sha256").and_then(Value::as_str))
        {
            content_rows.entry(rid).or_default().push(sha.to_ascii_lowercase());
        }
    }
    // Deliverable revisions and releases recorded by hash-verified events,
    // keyed by the hub's revision row id (the id the ledger payloads carry, in
    // every bundle that carries deliverable rows), so two deliverables with
    // identical bytes never share a
    // release and every lookup is constant time.
    struct Revised {
        identity: String,
        rev_no: i64,
        deliverable_id: Option<i64>,
        task_id: Option<i64>,
        size: Option<i64>,
        created_at: String,
    }
    let mut revised: HashMap<i64, Revised> = HashMap::new();
    for ev in events.iter().filter(|e| super::is_hash_verified(e) && e.channel == "agent.deliverable.revised")
    {
        let Ok(p) = parse_strict_json(&ev.payload) else { continue };
        if let (Some(rid), Some(rev_no), Some(identity)) = (
            p.get("revision_id").and_then(Value::as_i64),
            p.get("rev_no").and_then(Value::as_i64),
            p.get("identity").and_then(Value::as_str),
        ) {
            revised.entry(rid).or_insert(Revised {
                identity: identity.to_ascii_lowercase(),
                rev_no,
                deliverable_id: p.get("deliverable_id").and_then(Value::as_i64),
                task_id: p.get("task_id").and_then(Value::as_i64),
                size: p.get("size_bytes").and_then(Value::as_i64),
                created_at: ev.created_at.clone(),
            });
        }
    }
    let revised_pos = super::revised_event_positions(events);
    let all_releases = release_events(events);
    let mut releases_by_rid: HashMap<i64, Vec<&ReleaseEvent>> = HashMap::new();
    for e in &all_releases {
        if let Some(rid) = e.revision_id {
            releases_by_rid.entry(rid).or_default().push(e);
        }
    }
    // An artifact entry per revision, and in an `org` bundle one hub
    // deliverable per organization-local deliverable id (and back).
    let mut seen_revisions: HashSet<i64> = HashSet::new();
    let mut local_to_hub: HashMap<i64, i64> = HashMap::new();
    let mut hub_to_local: HashMap<i64, i64> = HashMap::new();
    // The raw approval id each receipt binds, through its resolved event.
    let by_hash: HashMap<String, usize> = events
        .iter()
        .enumerate()
        .filter_map(|(i, e)| e.entry_hash.as_deref().map(|h| (h.to_ascii_lowercase(), i)))
        .collect();
    let receipt_raw: HashMap<i64, i64> = receipts
        .values()
        .filter_map(|r| {
            let idx = by_hash.get(&r.ledger.hash.to_ascii_lowercase())?;
            history
                .payloads
                .get(idx)?
                .get("approval_id")
                .and_then(Value::as_i64)
                .map(|raw| (r.approval_id, raw))
        })
        .collect();

    let mut unbound = 0usize;
    let mut released_without_run = 0usize;
    let is_non_default_org = class == CheckpointClass::Org && bundle_org_id.is_some_and(|o| o != DEFAULT_ORG);
    let legacy_deliverables =
        withheld.classes.get(CLASS_DELIVERABLES_IN_DEFAULT_LEDGER).copied().unwrap_or(0);
    let legacy_approvals = withheld.classes.get(CLASS_APPROVALS_IN_DEFAULT_LEDGER).copied().unwrap_or(0);
    let allow_not_provable = is_non_default_org && (legacy_deliverables > 0 || legacy_approvals > 0);

    for art in artifacts {
        if art.task_id <= 0 {
            return refuse_trace(
                verdict,
                art,
                "broken_artifact_trace",
                "task_id",
                format!("invalid task_id {}", art.task_id),
            );
        }
        if !is_rfc3339(&art.recorded_at) {
            return refuse_trace(
                verdict,
                art,
                "broken_artifact_trace",
                "recorded_at",
                "recorded_at is not RFC 3339".into(),
            );
        }
        if !seen_revisions.insert(art.revision_id) {
            return refuse_trace(
                verdict,
                art,
                "broken_artifact_trace",
                "revision_id",
                format!("revision_id {} appears in more than one artifact entry", art.revision_id),
            );
        }
        let pos = revised_pos.get(&art.revision_id).copied();
        let in_force = timeline.in_force_at(pos, &art.recorded_at).map(|(rev, _)| rev);
        // With no revised event in the bundle the citation is ordered by a
        // one-second time; a revision tied in that second is accepted (the
        // entry is unbound, so hub-asserted): the exporter broke the tie by
        // the ledger positions it knows.
        let tied =
            pos.is_none() && timeline.same_second_candidates(&art.recorded_at).contains(&art.policy_revision);
        let citation_bound = match (art.policy_revision, pos) {
            (None, _) => complete_from_genesis,
            (Some(rev), Some(p)) => {
                timeline.in_force_at(Some(p), &art.recorded_at) == Some((rev, true))
                    && bound_policies.contains(&("policy".to_string(), rev))
                    && unbroken_citation(timeline, &stubs_before, rev, p)
            }
            (Some(_), None) => false,
        };
        if !citation_bound {
            policy_unbound += 1;
        }
        if art.policy_revision != in_force && !tied {
            return refuse_trace(
                verdict,
                art,
                "broken_artifact_trace",
                "policy_revision",
                format!(
                    "cites policy revision {:?}, but the revision in force at recorded_at is {in_force:?}",
                    art.policy_revision
                ),
            );
        }
        let has_run = art.run_id.as_deref().is_some_and(|s| !s.trim().is_empty());
        let has_attempt = art.attempt.is_some_and(|a| a > 0);
        if has_run != has_attempt || art.attempt.is_some_and(|a| a <= 0) {
            return refuse_trace(
                verdict,
                art,
                "broken_artifact_trace",
                "run_id",
                "must pair run_id with positive attempt".into(),
            );
        }

        let numeric_id = art.id.strip_prefix("deliverable:").and_then(|n| n.parse::<i64>().ok());
        let sha = art.sha256.to_ascii_lowercase();
        let rev_ev = revised.get(&art.revision_id);
        // The revised event in the bundle is the revision's time of record.
        if let Some(r) = rev_ev
            && cmp_ts(&art.recorded_at, &r.created_at) != std::cmp::Ordering::Equal
        {
            return refuse_trace(
                verdict,
                art,
                "broken_artifact_trace",
                "recorded_at",
                format!(
                    "recorded_at {:?} is not its revised event's time {:?}",
                    art.recorded_at, r.created_at
                ),
            );
        }
        if class == CheckpointClass::Org
            && let (Some(local), Some(hub)) = (numeric_id, rev_ev.and_then(|r| r.deliverable_id))
            && (*local_to_hub.entry(local).or_insert(hub) != hub
                || *hub_to_local.entry(hub).or_insert(local) != local)
        {
            return refuse_trace(
                verdict,
                art,
                "broken_artifact_trace",
                "revision_id",
                format!(
                    "revision_id {} belongs to a hub deliverable another artifact entry maps differently",
                    art.revision_id
                ),
            );
        }
        let bound = rev_ev.is_some_and(|r| {
            r.identity == sha
                && r.rev_no == art.revision
                && r.size.is_none_or(|sz| sz == art.size)
                && (class != CheckpointClass::Hub
                    || (r.deliverable_id == numeric_id && r.task_id == Some(art.task_id)))
        });
        if !bound {
            unbound += 1;
        }

        // Release state from the hash-verified release and approval events of
        // this exact revision; each must name the artifact's content (and,
        // in a `hub` bundle, its deliverable).
        let matching: Vec<&ReleaseEvent> = releases_by_rid.get(&art.revision_id).cloned().unwrap_or_default();
        if let Some(bad) = matching
            .iter()
            .find(|e| e.sha256 != sha || (class == CheckpointClass::Hub && e.deliverable_id != numeric_id))
        {
            return refuse_trace(
                verdict,
                art,
                "release_not_bound",
                "revision_id",
                format!(
                    "the release event for revision_id {} names sha256 {} / deliverable {:?}, not this artifact",
                    art.revision_id, bad.sha256, bad.deliverable_id
                ),
            );
        }
        if let Some(bad) = content_rows.get(&art.revision_id).and_then(|v| v.iter().find(|s| **s != sha)) {
            return refuse_trace(
                verdict,
                art,
                "release_not_bound",
                "revision_id",
                format!(
                    "an authorize or tamper row for revision_id {} names sha256 {bad}, not this artifact",
                    art.revision_id
                ),
            );
        }
        let state = release_state(&matching, &history);

        // The reported status must be exactly the one the hash-verified rows
        // give, in both directions.
        let expected_ok = match state {
            // Released under raw approval `raw`: the artifact must say so and
            // cite the receipt bound to that approval's resolution.
            ReleaseState::Released(raw) => {
                art.release_status == RELEASE_RELEASED
                    && art.approval_id.and_then(|a| receipt_raw.get(&a)) == Some(&raw)
            }
            ReleaseState::Revoked => art.release_status == RELEASE_REVOKED,
            ReleaseState::ApprovalNotInBundle => {
                art.release_status == RELEASE_NOT_IN_BUNDLE
                    || (allow_not_provable && art.release_status == RELEASE_NOT_PROVABLE_IN_ORG_BUNDLE)
            }
            // A bundle complete from genesis holds every release event: no
            // event means never released.
            ReleaseState::NoEvent if complete_from_genesis => art.release_status == RELEASE_UNRELEASED,
            ReleaseState::NoEvent => matches!(
                art.release_status.as_str(),
                RELEASE_UNRELEASED | RELEASE_NOT_IN_BUNDLE | RELEASE_NOT_PROVABLE_IN_ORG_BUNDLE
            ),
        };
        if !expected_ok {
            let reason = match state {
                ReleaseState::Released(_) if art.release_status != RELEASE_RELEASED => "release_hidden",
                _ if art.release_status == RELEASE_RELEASED => "release_not_bound",
                _ => "release_status_mismatch",
            };
            return refuse_trace(
                verdict,
                art,
                reason,
                "release_status",
                format!(
                    "reports {:?}, but the bundle's hash-verified release and approval events give {state:?}",
                    art.release_status
                ),
            );
        }

        match art.release_status.as_str() {
            RELEASE_UNRELEASED
            | RELEASE_NOT_IN_BUNDLE
            | RELEASE_NOT_PROVABLE_IN_ORG_BUNDLE
            | RELEASE_REVOKED => {
                if art.approval_id.is_some() {
                    return refuse_trace(
                        verdict,
                        art,
                        "broken_artifact_trace",
                        "release_status",
                        format!("carries approval_id but release_status is {:?}", art.release_status),
                    );
                }
                if art.release_status == RELEASE_NOT_PROVABLE_IN_ORG_BUNDLE && !allow_not_provable {
                    return refuse_trace(
                        verdict,
                        art,
                        "broken_artifact_trace",
                        "release_status",
                        "not_provable_in_org_bundle is valid only in a non-default organization's org bundle \
                         with pre-migration default-ledger deliverable or approval events"
                            .into(),
                    );
                }
                continue;
            }
            RELEASE_RELEASED => {}
            other => {
                return refuse_trace(
                    verdict,
                    art,
                    "broken_artifact_trace",
                    "release_status",
                    format!("unknown release_status {other:?}"),
                );
            }
        }

        // Released artifacts must carry the complete trace:
        // artifact -> task -> run/attempt -> policy revision -> approval -> receipt.covers,
        // and a hash-verified release under an approval that still approves it.
        // The run link is optional: a release needs a claim and a review,
        // not a dispatch run, so a task worked in a session has none. When
        // present it pairs run_id with a positive attempt (checked above).
        if !has_run {
            released_without_run += 1;
        }
        let Some(aid) = art.approval_id else {
            return refuse_trace(
                verdict,
                art,
                "broken_artifact_trace",
                "approval_id",
                "released artifact is missing approval_id".into(),
            );
        };
        let Some(receipt) = receipts.get(&aid) else {
            return refuse_trace(
                verdict,
                art,
                "broken_artifact_trace",
                "approval_id",
                format!("cites approval {aid}, absent from approvals/"),
            );
        };
        // Defence in depth: the hub links `approvals.run_id` only for a
        // consumed dispatch approval (`link_approval_id`), never for a
        // release, so on real data a release receipt names no run and this
        // never fires. The missing link is closed by the hub-asserted note.
        if !has_run && receipt.run_id.is_some() {
            return refuse_trace(
                verdict,
                art,
                "broken_artifact_trace",
                "run_id",
                format!("carries no run link, but approvals/{aid}.json names run {:?}", receipt.run_id),
            );
        }
        let covered = receipt.covers.iter().any(|c| {
            c.id == art.id && c.revision == art.revision && c.sha256.eq_ignore_ascii_case(&art.sha256)
        });
        if !covered {
            return refuse_trace(
                verdict,
                art,
                "broken_artifact_trace",
                "approval_id",
                format!("approvals/{aid}.json does not cover sha256 {}", art.sha256),
            );
        }
    }

    // ADV-3 (round 6): the index must be COMPLETE with respect to the
    // hash-verified deliverable rows in this bundle's scope, not merely
    // self-consistent. Otherwise a key holder empties artifacts/index.json,
    // shortens a receipt's `covers`, re-signs, and still gets an exit-0
    // "no artifact in this bundle" verdict while the ledger rows that name
    // the deliverable sit in clear in the same bundle. A revised row and a
    // release row must each land on an index entry. Scope is the bundle's
    // own organization: a default-org bundle carries other organizations'
    // rows as cross-org stubs, and a hub bundle carries every organization's.
    let in_scope = |ev: &super::BundleLedgerEvent| match class {
        CheckpointClass::Hub => true,
        CheckpointClass::Org => bundle_org_id.is_some_and(|o| o == ev.org_id),
    };
    let mut required: Vec<i64> = Vec::new();
    for ev in events.iter() {
        if !super::is_hash_verified(ev) || !in_scope(ev) {
            continue;
        }
        if !matches!(
            ev.channel.as_str(),
            "agent.deliverable.revised"
                | "agent.deliverable.release_authorized"
                | "agent.deliverable.released"
                | "agent.deliverable.release_cancelled"
                | "agent.deliverable.tampered"
        ) {
            continue;
        }
        if let Ok(p) = parse_strict_json(&ev.payload)
            && let Some(rid) = p.get("revision_id").and_then(Value::as_i64)
        {
            required.push(rid);
        }
    }
    required.sort_unstable();
    required.dedup();
    let dropped: Vec<i64> = required.into_iter().filter(|rid| !seen_revisions.contains(rid)).collect();
    if !dropped.is_empty() {
        verdict.artifacts = ClaimReport::new(
            ClaimStatus::Refused,
            format!(
                "artifacts/index.json is incomplete: {} revision id(s) named by hash-verified \
                 deliverable rows in this bundle have no index entry",
                dropped.len()
            ),
        );
        verdict.set_refuse(
            "artifact_index_incomplete",
            format!(
                "artifacts/index.json has no entry for revision_id(s) {dropped:?}, which \
                 hash-verified agent.deliverable.revised, .release_authorized, .released, \
                 .release_cancelled or .tampered rows in this bundle name"
            ),
            Some(json!({ "file": "artifacts/index.json" })),
        );
        return Err(());
    }

    // A missing run link is the hub's word: the bundle cannot tell a task
    // that was never dispatched from a link that was removed.
    let mut notes = String::new();
    if released_without_run > 0 {
        notes += &format!(
            "; hub-asserted: {released_without_run} released artifact(s) carry no run link (a dispatch run is not \
             visible in the bundle)"
        );
    }
    if policy_unbound > 0 {
        notes += &format!("; hub-asserted: {policy_unbound} policy citation(s) the bundle cannot prove");
    }
    verdict.artifacts = if is_non_default_org && legacy_deliverables > 0 {
        // Pre-migration deliverable rows of this organization sit in the default
        // ledger (ORG-EVENT-DEFAULT), so this bundle cannot prove completeness
        // of the artifact index across those legacy rows.
        ClaimReport::new(
            ClaimStatus::Unverified,
            format!(
                "not covered: {legacy_deliverables} pre-migration deliverable revision(s) of this \
                 organization sit in the default ledger ({CLASS_DELIVERABLES_IN_DEFAULT_LEDGER}), so the \
                 index's {} entr{} cannot be checked for completeness",
                artifacts.len(),
                if artifacts.len() == 1 { "y" } else { "ies" }
            ),
        )
    } else if artifacts.is_empty() {
        ClaimReport::new(ClaimStatus::NotApplicable, "no artifact in this bundle")
    } else if unbound == 0 {
        ClaimReport::new(
            if notes.is_empty() { ClaimStatus::Verified } else { ClaimStatus::HubAsserted },
            format!(
                "{} artifact revision(s) bound to hash-verified agent.deliverable.revised events (revision, sha256, \
                 size{}) and release state bound to agent.deliverable.released and approval events",
                artifacts.len(),
                if class == CheckpointClass::Hub { ", deliverable and task ids" } else { "" }
            ) + &notes,
        )
    } else {
        ClaimReport::new(
            ClaimStatus::HubAsserted,
            format!(
                "{unbound} of {} artifact revision(s) are not bound to an agent.deliverable.revised event in this \
                 bundle (revision, sha256, size, ids); their index entries are hub-asserted",
                artifacts.len()
            ) + &notes,
        )
    };
    Ok(())
}

/// Rebuild `evidence/rows.jsonl` from the unredacted evidence-channel events
/// and refuse any extra, missing or altered row. In `org` bundles the
/// organization-local task and approval ordinals cannot be recomputed offline,
/// so a row may carry any positive ordinal (or none) where its event names a
/// task or approval, and must carry none where it does not.
///
/// Server-derived metadata-only `sdk.*` rows (`client_asserted`) correspond to
/// redacted `unlisted_payload` stubs in `ledger/events.jsonl`; each is
/// cross-checked against its stub (`ulid`, `org_id`, `created_at`) and must
/// carry only validated labels and zero payload/free-text fields (`#3155`).
fn verify_evidence_rows(
    verdict: &mut BundleVerdict,
    class: CheckpointClass,
    events: &[BundleLedgerEvent],
    timeline: &PolicyTimeline,
    rows: &[EvidenceRow],
) -> Result<(), ()> {
    let mut seen = BTreeSet::new();
    let mut expected = Vec::new();
    for (pos, ev) in events.iter().enumerate() {
        if ev.redacted || !is_evidence_channel(&ev.channel) || !seen.insert(ev.ulid.clone()) {
            continue;
        }
        let Ok(parsed) = parse_strict_json(&ev.payload) else { continue };
        expected.push(derive_evidence_row(pos, ev, &parsed, timeline));
    }
    let stub_by_ulid: HashMap<&str, &BundleLedgerEvent> = events
        .iter()
        .filter(|ev| {
            ev.redacted && ev.redacted_class.as_deref() == Some(super::export_schema::CLASS_UNLISTED_PAYLOAD)
        })
        .map(|ev| (ev.ulid.as_str(), ev))
        .collect();
    let refuse = |verdict: &mut BundleVerdict, idx: usize, detail: String| {
        verdict.integrity =
            ClaimReport::new(ClaimStatus::Refused, format!("evidence row {}: {detail}", idx + 1));
        verdict.set_refuse(
            "evidence_row_mismatch",
            format!("evidence/rows.jsonl row {}: {detail}", idx + 1),
            Some(json!({ "file": "evidence/rows.jsonl", "line": idx + 1 })),
        );
        Err(())
    };
    let mut unredacted_rows: Vec<(usize, &EvidenceRow)> = Vec::new();
    let mut seen_client_ulids: BTreeSet<&str> = BTreeSet::new();
    for (idx, row) in rows.iter().enumerate() {
        if row.kind.starts_with("sdk.") {
            if !seen_client_ulids.insert(row.id.as_str()) {
                return refuse(verdict, idx, format!("duplicate client_asserted evidence row {}", row.id));
            }
            if !super::export_schema::is_safe_label(&row.kind) {
                return refuse(
                    verdict,
                    idx,
                    format!("client_asserted kind {:?} is not a safe label", row.kind),
                );
            }
            if row.task_id.is_some()
                || row.run_id.is_some()
                || row.attempt.is_some()
                || row.policy_revision.is_some()
                || row.approval_id.is_some()
            {
                return refuse(
                    verdict,
                    idx,
                    format!("client_asserted row {} must not carry task/run/policy/approval fields", row.id),
                );
            }
            let labels_ok = match row.labels.as_slice() {
                [a, b] => a == "client_asserted" && b == "untrusted",
                [a, b, c] => {
                    a == "client_asserted"
                        && b == "untrusted"
                        && c.strip_prefix("author:").is_some_and(super::export_schema::is_safe_label)
                }
                _ => false,
            };
            if !labels_ok {
                return refuse(
                    verdict,
                    idx,
                    format!("client_asserted row {} has invalid labels {:?}", row.id, row.labels),
                );
            }
            let Some(stub) = stub_by_ulid.get(row.id.as_str()) else {
                return refuse(
                    verdict,
                    idx,
                    format!(
                        "client_asserted row {} does not reference a redacted unlisted_payload ledger stub",
                        row.id
                    ),
                );
            };
            if stub.org_id != row.org_id || normalize_ts_utc(&stub.created_at) != row.created_at {
                return refuse(
                    verdict,
                    idx,
                    format!("client_asserted row {} does not match ledger stub metadata", row.id),
                );
            }
        } else {
            unredacted_rows.push((idx, row));
        }
    }
    if unredacted_rows.len() != expected.len() {
        return refuse(
            verdict,
            unredacted_rows.len().min(expected.len()),
            format!(
                "{} row(s) present, {} unredacted evidence event(s) in the ledger",
                unredacted_rows.len(),
                expected.len()
            ),
        );
    }
    for ((idx, row), want) in unredacted_rows.into_iter().zip(expected.iter()) {
        let ids_ok = match class {
            CheckpointClass::Hub => row.task_id == want.task_id && row.approval_id == want.approval_id,
            CheckpointClass::Org => {
                let approval_ok = match want.approval_id {
                    None => row.approval_id.is_none(),
                    Some(_) => row.approval_id.is_none_or(|a| a > 0),
                };
                let task_ok = match want.task_id {
                    None => row.task_id.is_none(),
                    Some(_) => row.task_id.is_none_or(|t| t > 0),
                };
                approval_ok && task_ok
            }
        };
        let rest_ok = row.id == want.id
            && row.kind == want.kind
            && row.org_id == want.org_id
            && row.run_id == want.run_id
            && row.attempt == want.attempt
            && row.policy_revision == want.policy_revision
            && row.labels == want.labels
            && row.created_at == want.created_at;
        if !ids_ok || !rest_ok {
            return refuse(verdict, idx, format!("does not match the ledger event {}", want.id));
        }
    }
    Ok(())
}

/// A strict-JSON parse into `T` (duplicate keys, `NaN`, trailing text and
/// excess nesting refuse).
fn parse_strict<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    let v = parse_strict_json_bytes(bytes)?;
    serde_json::from_value(v).map_err(|e| e.to_string())
}

fn parse_jsonl_strict<T: DeserializeOwned>(bytes: &[u8]) -> Result<Vec<T>, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| format!("not valid UTF-8: {e}"))?;
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let v = parse_strict_json(line).map_err(|e| format!("line {}: {e}", idx + 1))?;
        let item: T = serde_json::from_value(v).map_err(|e| format!("line {}: {e}", idx + 1))?;
        out.push(item);
    }
    Ok(out)
}

/// Whether `rel` is one of the bundle's files for `format`: a required file,
/// or `approvals/<id>.json` with a positive canonical decimal id.
fn is_allowed_bundle_file(rel: &str, format: &str) -> bool {
    if required_bundle_files(format).contains(&rel) {
        return true;
    }
    rel.strip_prefix("approvals/")
        .and_then(|r| r.strip_suffix(".json"))
        .and_then(|id| id.parse::<i64>().ok().filter(|n| *n > 0 && n.to_string() == id))
        .is_some()
}

/// Check 10b (`docs/attested-computations.md` §5, `#3158` Slice 3b):
/// verify v3 `computations/definitions.json` + `counts.computation_definitions`
/// (and forbid `counts.computation_definitions` in v1/v2), then verify
/// hash-chained `agent.computation.{executed,verified,failed}` linkage.
/// Tampering refuses (`Err(())`, exit 1); authentic failed or unattested
/// computations stay `Ok(())` (exit 0) with `ClaimStatus::Unverified` and
/// warnings.
fn verify_computations(
    verdict: &mut BundleVerdict,
    manifest: &BundleManifest,
    file_bytes: &BTreeMap<String, Vec<u8>>,
    events: &[BundleLedgerEvent],
) -> Result<(), ()> {
    let is_v3 = manifest.format == BUNDLE_FORMAT_V3;
    let is_hex_64 = |s: &str| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit());

    let defs: Vec<ComputationDefinitionRecord> = if is_v3 {
        let Some(expected_count) = manifest.counts.computation_definitions else {
            verdict.integrity =
                ClaimReport::new(ClaimStatus::Refused, "v3 manifest missing counts.computation_definitions");
            verdict.computations = verdict.integrity.clone();
            verdict.set_refuse(
                "count_mismatch",
                "v3 manifest is missing counts.computation_definitions",
                Some(json!({ "field": "counts.computation_definitions" })),
            );
            return Err(());
        };
        let bytes = match file_bytes.get(COMPUTATION_DEFINITIONS_FILE) {
            Some(b) => b,
            None => {
                verdict.integrity = ClaimReport::new(
                    ClaimStatus::Refused,
                    format!("{COMPUTATION_DEFINITIONS_FILE} missing from v3 bundle"),
                );
                verdict.computations = verdict.integrity.clone();
                verdict.set_refuse(
                    "invalid_computation_definitions",
                    format!("{COMPUTATION_DEFINITIONS_FILE} missing from v3 bundle"),
                    Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE })),
                );
                return Err(());
            }
        };
        let parsed: Vec<ComputationDefinitionRecord> = match parse_strict(bytes) {
            Ok(d) => d,
            Err(e) => {
                verdict.integrity = ClaimReport::new(
                    ClaimStatus::Refused,
                    format!("invalid {COMPUTATION_DEFINITIONS_FILE}: {e}"),
                );
                verdict.computations = verdict.integrity.clone();
                verdict.set_refuse(
                    "invalid_computation_definitions",
                    format!("invalid {COMPUTATION_DEFINITIONS_FILE}: {e}"),
                    Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE })),
                );
                return Err(());
            }
        };
        if parsed.len() as u64 != expected_count {
            verdict.integrity =
                ClaimReport::new(ClaimStatus::Refused, "computation_definitions count mismatch");
            verdict.computations = verdict.integrity.clone();
            verdict.set_refuse(
                "count_mismatch",
                format!(
                    "manifest counts.computation_definitions ({expected_count}) disagrees with \
                     {COMPUTATION_DEFINITIONS_FILE} ({})",
                    parsed.len()
                ),
                Some(json!({ "field": "counts.computation_definitions" })),
            );
            return Err(());
        }
        let mut seen = BTreeSet::new();
        for d in &parsed {
            if d.semantic_model.trim().is_empty()
                || d.semantic_model_version.trim().is_empty()
                || d.metric.trim().is_empty()
                || !is_hex_64(&d.computation_sha256)
            {
                verdict.integrity = ClaimReport::new(
                    ClaimStatus::Refused,
                    "malformed entry in computations/definitions.json",
                );
                verdict.computations = verdict.integrity.clone();
                verdict.set_refuse(
                    "invalid_computation_definitions",
                    format!(
                        "{COMPUTATION_DEFINITIONS_FILE} entry for metric {:?} has missing field or non-hex computation_sha256",
                        d.metric
                    ),
                    Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE, "metric": d.metric })),
                );
                return Err(());
            }
            if manifest.class == CheckpointClass::Org
                && d.org_id.as_deref().is_some_and(|o| manifest.org_id.as_deref() != Some(o))
            {
                verdict.computations =
                    ClaimReport::new(ClaimStatus::Refused, "cross-org computation definition in org bundle");
                verdict.set_refuse(
                    "computation_definition_mismatch",
                    format!(
                        "{COMPUTATION_DEFINITIONS_FILE} carries org_id {:?} in an org bundle for {:?}",
                        d.org_id, manifest.org_id
                    ),
                    Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE, "metric": d.metric })),
                );
                return Err(());
            }
            for (field, ts) in
                [("published_at", d.published_at.as_deref()), ("stale_after", d.stale_after.as_deref())]
            {
                if let Some(ts) = ts
                    && !super::is_strict_rfc3339(ts)
                {
                    verdict.integrity = ClaimReport::new(
                        ClaimStatus::Refused,
                        format!("{COMPUTATION_DEFINITIONS_FILE} {field} is not strict RFC 3339"),
                    );
                    verdict.computations = verdict.integrity.clone();
                    verdict.set_refuse(
                        "invalid_computation_definitions",
                        format!("{COMPUTATION_DEFINITIONS_FILE} metric {:?} {field} {ts:?} is not strict RFC 3339", d.metric),
                        Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE, "metric": d.metric, "field": field })),
                    );
                    return Err(());
                }
            }
            let key = (
                d.org_id.as_deref(),
                d.semantic_model_version.as_str(),
                d.metric.as_str(),
                d.computation_sha256.to_ascii_lowercase(),
            );
            if !seen.insert(key) {
                verdict.integrity = ClaimReport::new(
                    ClaimStatus::Refused,
                    "duplicate entry in computations/definitions.json",
                );
                verdict.computations = verdict.integrity.clone();
                verdict.set_refuse(
                    "invalid_computation_definitions",
                    format!(
                        "{COMPUTATION_DEFINITIONS_FILE} contains duplicate entry for metric {:?} version {:?}",
                        d.metric, d.semantic_model_version
                    ),
                    Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE, "metric": d.metric })),
                );
                return Err(());
            }
            match (&d.definition_canonical_json, &d.unavailable_reason) {
                (Some(_), Some(_)) => {
                    verdict.computations = ClaimReport::new(
                        ClaimStatus::Refused,
                        "computation definition carries both definition_canonical_json and unavailable_reason",
                    );
                    verdict.set_refuse(
                        "invalid_computation_definitions",
                        format!(
                            "{COMPUTATION_DEFINITIONS_FILE} entry for metric {:?} carries both definition_canonical_json and unavailable_reason",
                            d.metric
                        ),
                        Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE, "metric": d.metric })),
                    );
                    return Err(());
                }
                (None, None) => {
                    verdict.computations = ClaimReport::new(
                        ClaimStatus::Refused,
                        "computation definition missing definition_canonical_json and unavailable_reason",
                    );
                    verdict.set_refuse(
                        "computation_definition_mismatch",
                        format!(
                            "{COMPUTATION_DEFINITIONS_FILE} entry for metric {:?} omits definition_canonical_json without an unavailable_reason",
                            d.metric
                        ),
                        Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE, "metric": d.metric })),
                    );
                    return Err(());
                }
                (None, Some(reason)) => {
                    if !DEF_UNAVAILABLE_REASONS.contains(&reason.as_str()) {
                        verdict.computations = ClaimReport::new(
                            ClaimStatus::Refused,
                            "computation definition has unknown unavailable_reason",
                        );
                        verdict.set_refuse(
                            "invalid_computation_definitions",
                            format!(
                                "{COMPUTATION_DEFINITIONS_FILE} entry for metric {:?} has unknown unavailable_reason {reason:?}",
                                d.metric
                            ),
                            Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE, "metric": d.metric })),
                        );
                        return Err(());
                    }
                    if d.published_by_pair.is_some() {
                        verdict.computations = ClaimReport::new(
                            ClaimStatus::Refused,
                            "unavailable computation definition must omit published_by_pair",
                        );
                        verdict.set_refuse(
                            "computation_definition_mismatch",
                            format!(
                                "{COMPUTATION_DEFINITIONS_FILE} entry for metric {:?} has unavailable_reason {reason:?} and must omit published_by_pair",
                                d.metric
                            ),
                            Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE, "metric": d.metric })),
                        );
                        return Err(());
                    }
                    if reason == DEF_UNAVAILABLE_OTHER_ORGANIZATION
                        && (manifest.class != CheckpointClass::Hub
                            || d.org_id.as_deref().is_none_or(|o| o == DEFAULT_ORG))
                    {
                        verdict.computations = ClaimReport::new(
                            ClaimStatus::Refused,
                            "invalid other_organization unavailable_reason on computation definition",
                        );
                        verdict.set_refuse(
                            "computation_definition_mismatch",
                            format!(
                                "{COMPUTATION_DEFINITIONS_FILE} entry for metric {:?} uses other_organization outside a hub bundle non-default org",
                                d.metric
                            ),
                            Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE, "metric": d.metric })),
                        );
                        return Err(());
                    }
                }
                (Some(canon), None) => {
                    if parse_strict_json(canon).is_err() {
                        verdict.computations = ClaimReport::new(
                            ClaimStatus::Refused,
                            "computation definition_canonical_json is not strict JSON",
                        );
                        verdict.set_refuse(
                            "computation_definition_mismatch",
                            format!(
                                "{COMPUTATION_DEFINITIONS_FILE} entry for metric {:?} definition_canonical_json is not strict JSON",
                                d.metric
                            ),
                            Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE, "metric": d.metric })),
                        );
                        return Err(());
                    }
                    let actual_sha = sha256_hex(canon.as_bytes());
                    if !actual_sha.eq_ignore_ascii_case(&d.computation_sha256) {
                        verdict.computations =
                            ClaimReport::new(ClaimStatus::Refused, "computation definition hash mismatch");
                        verdict.set_refuse(
                            "computation_definition_mismatch",
                            format!(
                                "{COMPUTATION_DEFINITIONS_FILE} entry for metric {:?} sha256 ({actual_sha}) disagrees with computation_sha256 ({})",
                                d.metric, d.computation_sha256
                            ),
                            Some(json!({ "file": COMPUTATION_DEFINITIONS_FILE, "metric": d.metric })),
                        );
                        return Err(());
                    }
                }
            }
        }
        parsed
    } else {
        if manifest.counts.computation_definitions.is_some() {
            verdict.integrity = ClaimReport::new(
                ClaimStatus::Refused,
                "v1/v2 manifest carries v3 counts.computation_definitions",
            );
            verdict.computations = verdict.integrity.clone();
            verdict.set_refuse(
                "count_mismatch",
                "manifest counts.computation_definitions is only valid in ua.evidence.bundle.v3",
                Some(json!({ "field": "counts.computation_definitions" })),
            );
            return Err(());
        }
        Vec::new()
    };

    struct ReceiptMeta {
        pos: usize,
        entry_hash: String,
        computation_id: String,
        computation_sha256: String,
        semantic_model: String,
        semantic_model_version: String,
        params_digest: String,
        compiled_sql_sha256: String,
        result_commitment: String,
        as_of: String,
        org_id: String,
    }

    let mut stub_ulids: HashSet<&str> = HashSet::new();
    let mut receipts: BTreeMap<String, ReceiptMeta> = BTreeMap::new();
    let mut latest_verdict: BTreeMap<String, (bool, Option<String>)> = BTreeMap::new();
    let mut out_of_window_verdicts: Vec<String> = Vec::new();
    let mut unavailable_defs: BTreeSet<(String, String)> = BTreeSet::new();

    for (pos, ev) in events.iter().enumerate() {
        if ev.redacted {
            stub_ulids.insert(ev.ulid.as_str());
            continue;
        }
        if ev.entry_hash.is_none() || ev.channel != "agent.computation.executed" {
            continue;
        }
        let parsed = match parse_strict_json(&ev.payload) {
            Ok(v) => v,
            Err(e) => {
                verdict.computations = ClaimReport::new(
                    ClaimStatus::Refused,
                    format!("invalid computation receipt payload: {e}"),
                );
                verdict.set_refuse(
                    "invalid_computation_payload",
                    format!("agent.computation.executed payload is not strict JSON: {e}"),
                    Some(json!({ "ulid": ev.ulid })),
                );
                return Err(());
            }
        };
        let req_str = |k: &str| parsed.get(k).and_then(Value::as_str);
        let (
            Some(computation_id),
            Some(computation_sha256),
            Some(semantic_model),
            Some(semantic_model_version),
            Some(metric),
            Some(params_digest),
            Some(compiled_sql_sha256),
            Some(result_commitment),
            Some(as_of),
            Some(org_id),
        ) = (
            req_str("computation_id"),
            req_str("computation_sha256"),
            req_str("semantic_model"),
            req_str("semantic_model_version"),
            req_str("metric"),
            req_str("params_digest"),
            req_str("compiled_sql_sha256"),
            req_str("result_commitment"),
            req_str("as_of"),
            req_str("org_id"),
        )
        else {
            verdict.computations =
                ClaimReport::new(ClaimStatus::Refused, "agent.computation.executed missing required fields");
            verdict.set_refuse(
                "invalid_computation_payload",
                "agent.computation.executed payload is missing required fields",
                Some(json!({ "ulid": ev.ulid })),
            );
            return Err(());
        };
        if ev.org_id != org_id {
            verdict.computations = ClaimReport::new(
                ClaimStatus::Refused,
                "computation receipt envelope org_id disagrees with payload org_id",
            );
            verdict.set_refuse(
                "computation_verdict_mismatch",
                format!(
                    "agent.computation.executed {} envelope org_id {:?} disagrees with payload org_id {:?}",
                    ev.ulid, ev.org_id, org_id
                ),
                Some(json!({ "ulid": ev.ulid })),
            );
            return Err(());
        }
        if is_v3 {
            let matched = defs.iter().find(|d| {
                d.semantic_model == semantic_model
                    && d.semantic_model_version == semantic_model_version
                    && d.metric == metric
                    && d.computation_sha256.eq_ignore_ascii_case(computation_sha256)
                    && (d.org_id.is_none() || d.org_id.as_deref() == Some(ev.org_id.as_str()))
            });
            let Some(def) = matched else {
                verdict.computations = ClaimReport::new(
                    ClaimStatus::Refused,
                    format!("computation definition missing for receipt {computation_id}"),
                );
                verdict.set_refuse(
                    "computation_definition_missing",
                    format!(
                        "receipt {computation_id} references ({semantic_model}, {semantic_model_version}, {metric}, {computation_sha256}) which is missing from {COMPUTATION_DEFINITIONS_FILE}"
                    ),
                    Some(json!({ "ulid": ev.ulid, "computation_id": computation_id })),
                );
                return Err(());
            };
            if let Some(ref reason) = def.unavailable_reason {
                unavailable_defs.insert((metric.to_string(), reason.clone()));
            }
        }
        receipts.insert(
            ev.ulid.clone(),
            ReceiptMeta {
                pos,
                entry_hash: ev.entry_hash.clone().unwrap_or_default(),
                computation_id: computation_id.to_string(),
                computation_sha256: computation_sha256.to_string(),
                semantic_model: semantic_model.to_string(),
                semantic_model_version: semantic_model_version.to_string(),
                params_digest: params_digest.to_string(),
                compiled_sql_sha256: compiled_sql_sha256.to_string(),
                result_commitment: result_commitment.to_string(),
                as_of: as_of.to_string(),
                org_id: org_id.to_string(),
            },
        );
    }

    for (pos, ev) in events.iter().enumerate() {
        if ev.redacted || ev.entry_hash.is_none() {
            continue;
        }
        if matches!(ev.channel.as_str(), "agent.computation.verified" | "agent.computation.failed") {
            let is_verified = ev.channel == "agent.computation.verified";
            let parsed = match parse_strict_json(&ev.payload) {
                Ok(v) => v,
                Err(e) => {
                    verdict.computations = ClaimReport::new(
                        ClaimStatus::Refused,
                        format!("invalid computation verdict payload: {e}"),
                    );
                    verdict.set_refuse(
                        "invalid_computation_payload",
                        format!("{} payload is not strict JSON: {e}", ev.channel),
                        Some(json!({ "ulid": ev.ulid })),
                    );
                    return Err(());
                }
            };
            let req_str = |k: &str| parsed.get(k).and_then(Value::as_str);
            let (
                Some(receipt_ulid),
                Some(receipt_entry_hash),
                Some(computation_id),
                Some(computation_sha256),
                Some(semantic_model),
                Some(semantic_model_version),
                Some(params_digest),
                Some(compiled_sql_sha256),
                Some(result_commitment),
                Some(as_of),
                Some(org_id),
            ) = (
                req_str("receipt_ulid"),
                req_str("receipt_entry_hash"),
                req_str("computation_id"),
                req_str("computation_sha256"),
                req_str("semantic_model"),
                req_str("semantic_model_version"),
                req_str("params_digest"),
                req_str("compiled_sql_sha256"),
                req_str("result_commitment"),
                req_str("as_of"),
                req_str("org_id"),
            )
            else {
                verdict.computations =
                    ClaimReport::new(ClaimStatus::Refused, format!("{} missing required fields", ev.channel));
                verdict.set_refuse(
                    "invalid_computation_payload",
                    format!("{} payload is missing required fields", ev.channel),
                    Some(json!({ "ulid": ev.ulid })),
                );
                return Err(());
            };
            if ev.causal_parent_id.as_deref() != Some(receipt_ulid) || ev.org_id != org_id {
                verdict.computations = ClaimReport::new(
                    ClaimStatus::Refused,
                    "computation verdict envelope disagrees with payload receipt_ulid or org_id",
                );
                verdict.set_refuse(
                    "computation_verdict_mismatch",
                    format!(
                        "{} {} envelope (causal_parent_id={:?}, org_id={:?}) disagrees with payload (receipt_ulid={:?}, org_id={:?})",
                        ev.channel, ev.ulid, ev.causal_parent_id, ev.org_id, receipt_ulid, org_id
                    ),
                    Some(json!({ "ulid": ev.ulid, "receipt_ulid": receipt_ulid })),
                );
                return Err(());
            }
            if is_verified {
                let recompiled = req_str("recompiled_sql_sha256");
                let recomputed = req_str("recomputed_result_commitment");
                if !recompiled.is_some_and(|s| s.eq_ignore_ascii_case(compiled_sql_sha256))
                    || recomputed != Some(result_commitment)
                {
                    verdict.computations = ClaimReport::new(
                        ClaimStatus::Refused,
                        "agent.computation.verified claims matching digests that disagree",
                    );
                    verdict.set_refuse(
                        "computation_verdict_inconsistent",
                        format!(
                            "agent.computation.verified {} recompiled_sql_sha256 or recomputed_result_commitment disagrees with receipt digests",
                            ev.ulid
                        ),
                        Some(json!({ "ulid": ev.ulid, "receipt_ulid": receipt_ulid })),
                    );
                    return Err(());
                }
            }
            if stub_ulids.contains(receipt_ulid) {
                verdict.computations = ClaimReport::new(
                    ClaimStatus::Refused,
                    "computation verdict references a redacted receipt stub",
                );
                verdict.set_refuse(
                    "computation_receipt_redacted",
                    format!(
                        "{} {} references receipt_ulid {receipt_ulid} which appears as a redacted stub in this bundle",
                        ev.channel, ev.ulid
                    ),
                    Some(json!({ "ulid": ev.ulid, "receipt_ulid": receipt_ulid })),
                );
                return Err(());
            }
            if let Some(r) = receipts.get(receipt_ulid) {
                if r.pos >= pos {
                    verdict.computations = ClaimReport::new(
                        ClaimStatus::Refused,
                        "computation verdict precedes its receipt in ledger order",
                    );
                    verdict.set_refuse(
                        "computation_verdict_precedes_receipt",
                        format!("{} {} precedes receipt {receipt_ulid} in ledger order", ev.channel, ev.ulid),
                        Some(json!({ "ulid": ev.ulid, "receipt_ulid": receipt_ulid })),
                    );
                    return Err(());
                }
                let fields_match = ev.org_id == r.org_id
                    && r.entry_hash.eq_ignore_ascii_case(receipt_entry_hash)
                    && computation_id == r.computation_id
                    && computation_sha256.eq_ignore_ascii_case(&r.computation_sha256)
                    && semantic_model == r.semantic_model
                    && semantic_model_version == r.semantic_model_version
                    && params_digest == r.params_digest
                    && compiled_sql_sha256.eq_ignore_ascii_case(&r.compiled_sql_sha256)
                    && result_commitment == r.result_commitment
                    && cmp_ts(as_of, &r.as_of) == std::cmp::Ordering::Equal;
                if !fields_match {
                    verdict.computations = ClaimReport::new(
                        ClaimStatus::Refused,
                        "computation verdict disagrees with its bound receipt",
                    );
                    verdict.set_refuse(
                        "computation_verdict_mismatch",
                        format!(
                            "{} {} disagrees with bound receipt {receipt_ulid} (entry_hash, digests, or metadata mismatch)",
                            ev.channel, ev.ulid
                        ),
                        Some(json!({ "ulid": ev.ulid, "receipt_ulid": receipt_ulid })),
                    );
                    return Err(());
                }
                let mismatch = if is_verified { None } else { req_str("mismatch_code").map(str::to_string) };
                latest_verdict.insert(receipt_ulid.to_string(), (is_verified, mismatch));
            } else {
                out_of_window_verdicts.push(receipt_ulid.to_string());
            }
        }
    }

    if receipts.is_empty() && out_of_window_verdicts.is_empty() {
        verdict.computations =
            ClaimReport::new(ClaimStatus::NotApplicable, "no attested computation receipts in bundle");
        verdict.computations_detail = None;
        return Ok(());
    }

    let mut report =
        ComputationsReport { receipt_count: receipts.len() as u64, ..ComputationsReport::default() };
    let mut failed_ids = Vec::new();
    let mut unattested_ids = Vec::new();

    for (ulid, r) in &receipts {
        match latest_verdict.get(ulid) {
            Some((true, _)) => report.verified_count += 1,
            Some((false, code)) => {
                report.failed_count += 1;
                let code_key = code.clone().unwrap_or_else(|| "unknown".into());
                *report.mismatch_codes.entry(code_key).or_insert(0) += 1;
                failed_ids.push(r.computation_id.clone());
            }
            None => {
                report.unattested_count += 1;
                unattested_ids.push(r.computation_id.clone());
            }
        }
    }

    if !failed_ids.is_empty() {
        verdict.warnings.push(format!(
            "authentic failed computation verdict(s) recorded in bundle: {}",
            failed_ids.join(", ")
        ));
    }
    if !unattested_ids.is_empty() {
        verdict.warnings.push(format!(
            "unattested computation receipt(s) with no verdict in bundle window: {}",
            unattested_ids.join(", ")
        ));
    }
    if !out_of_window_verdicts.is_empty() {
        verdict.warnings.push(format!(
            "computation verdict(s) reference out-of-window receipt(s) (hub-asserted): {}",
            out_of_window_verdicts.join(", ")
        ));
    }
    if !unavailable_defs.is_empty() {
        let items: Vec<String> = unavailable_defs.iter().map(|(m, r)| format!("{m} ({r})")).collect();
        verdict.warnings.push(format!(
            "computation definition canonical JSON omitted for {} metric(s): {}",
            items.len(),
            items.join(", ")
        ));
    }

    verdict.computations = if report.failed_count > 0
        || report.unattested_count > 0
        || !out_of_window_verdicts.is_empty()
    {
        ClaimReport::new(
            ClaimStatus::Unverified,
            format!(
                "{} receipt(s): {} verified, {} failed, {} unattested ({} out-of-window verdict(s))",
                report.receipt_count,
                report.verified_count,
                report.failed_count,
                report.unattested_count,
                out_of_window_verdicts.len()
            ),
        )
    } else if !unavailable_defs.is_empty() {
        ClaimReport::new(
            ClaimStatus::Partial,
            format!(
                "all {} computation receipt(s) bound to hash-verified passing verdicts; {} definition snapshot(s) omitted with closed-enum unavailable_reason",
                report.verified_count,
                unavailable_defs.len()
            ),
        )
    } else {
        ClaimReport::new(
            ClaimStatus::Verified,
            format!(
                "all {} computation receipt(s) bound to hash-verified passing verdicts{}",
                report.verified_count,
                if is_v3 { " and verified definitions" } else { "" }
            ),
        )
    };
    verdict.computations_detail = Some(report);
    Ok(())
}

fn parse_jsonl<T: DeserializeOwned>(bytes: &[u8]) -> Result<Vec<T>, String> {
    let text = std::str::from_utf8(bytes).map_err(|e| format!("not valid UTF-8: {e}"))?;
    let mut out = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let item: T = serde_json::from_str(line).map_err(|e| format!("line {}: {e}", idx + 1))?;
        out.push(item);
    }
    Ok(out)
}

fn is_safe_manifest_rel_path(rel: &str) -> bool {
    if rel.is_empty() || rel.starts_with('/') || rel.contains('\\') {
        return false;
    }
    rel.split('/').all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

/// Walk `dir` under `root` without ever following symlinks, refusing any
/// symlink or excessive depth/entry count.
fn collect_relative_files_safe(
    root: &Path,
    dir: &Path,
    depth: usize,
    entries_seen: &mut usize,
    out: &mut BTreeSet<String>,
) -> Result<(), (&'static str, String, Option<Value>)> {
    if depth > MAX_WALK_DEPTH {
        return Err((
            "bundle_too_large",
            format!("bundle directory depth exceeds maximum {MAX_WALK_DEPTH}"),
            None,
        ));
    }
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        *entries_seen += 1;
        if *entries_seen > MAX_WALK_ENTRIES {
            return Err((
                "bundle_too_large",
                format!("bundle directory entry count exceeds maximum {MAX_WALK_ENTRIES}"),
                None,
            ));
        }
        let path = entry.path();
        let norm = path
            .strip_prefix(root)
            .ok()
            .map(|rel| {
                rel.components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/")
            })
            .unwrap_or_else(|| path.display().to_string());
        let ft = match entry.file_type() {
            Ok(ft) => ft,
            Err(e) => {
                return Err((
                    "invalid_file_type",
                    format!("cannot inspect entry {norm:?}: {e}"),
                    Some(json!({ "file": norm })),
                ));
            }
        };
        if ft.is_symlink() {
            return Err((
                "symlink_not_allowed",
                format!("refusing symlink {norm:?} inside bundle directory"),
                Some(json!({ "file": norm })),
            ));
        }
        if ft.is_dir() {
            collect_relative_files_safe(root, &path, depth + 1, entries_seen, out)?;
        } else if ft.is_file() {
            out.insert(norm);
        } else {
            return Err((
                "invalid_file_type",
                format!("refusing non-regular file {norm:?} inside bundle directory"),
                Some(json!({ "file": norm })),
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(seq: i64, redacted: bool, hash: &str) -> BundleLedgerEvent {
        BundleLedgerEvent {
            seq: Some(seq),
            org_seq: None,
            ulid: format!("u{seq}"),
            channel: if redacted { REDACTED_CHANNEL } else { "agent.approval.requested" }.into(),
            payload: "{}".into(),
            originator: None,
            episode_id: None,
            causal_parent_id: None,
            created_at: "2026-11-20T00:00:00Z".into(),
            dedupe_key: None,
            prev_hash: None,
            entry_hash: Some(hash.into()),
            org_id: DEFAULT_ORG.into(),
            hash_v: 2,
            redacted,
            redacted_class: None,
        }
    }

    fn pair_ref(seq: i64, hash: &str) -> ReceiptPairRef {
        ReceiptPairRef { seq: Some(seq), org_seq: None, head_hash: hash.into() }
    }

    /// #2889 CTO condition: a ref into the window names a stub the bundle
    /// holds, by that stub's hash; anything else is refused.
    #[test]
    fn a_ref_into_the_window_must_name_a_held_stub_by_its_hash() {
        let events = [event(5, false, "aa"), event(6, true, "bb"), event(8, false, "dd")];
        let hub = CheckpointClass::Hub;
        assert_eq!(ledger_pair_ref_violation(hub, &events, &pair_ref(6, "BB")), None);
        assert_eq!(ledger_pair_ref_violation(hub, &events, &pair_ref(3, "zz")), None);
        let code = |r: &ReceiptPairRef| ledger_pair_ref_violation(hub, &events, r).map(|(c, _)| c);
        assert_eq!(code(&pair_ref(6, "cc")), Some("receipt_event_mismatch"));
        assert_eq!(code(&pair_ref(5, "aa")), Some("receipt_event_mismatch"));
        assert_eq!(code(&pair_ref(9, "ee")), Some("receipt_event_mismatch"));
        assert_eq!(code(&pair_ref(7, "cc")), Some(REQUESTER_PAIR_UNAVAILABLE));
    }
}
