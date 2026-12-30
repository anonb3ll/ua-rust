//! Unified offline evidence bundle verifier (`spec/evidence/SPEC.md` §9–§10,
//! `docs/evidence-export.md`, `docs/attested-computations.md`).
//!
//! Supports two conformance profiles:
//! - [`ConformanceProfile::Core`]: spec §1–§9 core checks (default for
//!   standalone `ua-verify`).
//! - [`ConformanceProfile::Extended`]: core checks plus the 8 open-schema §10
//!   extended checks, and optionally Check 10 (`egress_allow_list`) when the
//!   caller supplies an [`EgressPolicy`].
//!
//! Every verdict reports every unrun check and inherent offline limit in
//! `not_checked` (guaranteed non-empty).

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read as _;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::anchor::{
    AnchorFailure, GitCommitAnchor, check_git_anchor_with_egress, parse_manifest_anchor,
    parse_ssh_ed25519_public_key, ssh_fingerprint,
};
use crate::attempt_trace::{AttemptTraceReport, evaluate_attempt_trace};
use crate::canonical::{
    GENESIS, RowFields, empty_org_chain_hash, entry_hash, is_strict_rfc3339, normalize_ts_utc,
    org_chain_fold, parse_jsonl_strict, parse_strict, parse_strict_json, parse_strict_json_bytes,
    same_instant, sha256_hex,
};
use crate::dsse::{
    DsseAuthorship, V4AuthorshipFile, default_predicate_type_for_format, is_jcs_bundle_format,
    is_strict_lower_sha256_hex, parse_and_verify_in_toto_statement, v4_authorship_file, verify_dsse_envelope,
    verify_predicate_matches_bundle, verify_statement_binds_manifest,
};
use crate::extended::{
    DeferredFinding, OWNER_SELF_APPROVED_PHRASE, PolicyTimeline, bundle_complete_from_genesis,
    config_policy_events, integrity_basis_extended, labels_equal, normalize_decision,
    owner_dispatch_self_approval_permitted, reusable_approval_ids, verify_artifact_traces,
    verify_computations, verify_evidence_rows, verify_org_chain_extended, verify_policy_revisions,
    verify_receipts_and_cross_links_extended,
};
use crate::jcs::{BundleJcsFailure, verify_v4_bundle_file_jcs};
use crate::merkle::{MerkleError, verify_merkle_file_against_leaf_bytes};
use crate::model::*;
use crate::policy_trace::{PolicyTraceReport, TraceResult, evaluate_policy_trace};

/// Largest single file read.
pub const MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Largest total read.
pub const MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
const MAX_WALK_DEPTH: usize = 16;
const MAX_WALK_ENTRIES: usize = 100_000;

/// The extended checks (spec §10) the core profile does not run.
pub const NOT_CHECKED: &[&str] = &[
    "policy_revisions",
    "policy_citation",
    "receipt_covers",
    "artifact_trace",
    "evidence_rows",
    "egress_allow_list",
    "hub_cross_check",
    "org_pinned_checkpoint",
    "computations",
];

/// Inherent limits of any offline bundle verification. Always listed in
/// `verdict.not_checked` regardless of profile or trust inputs.
pub const INHERENT_NOT_CHECKED: &[&str] =
    &["hub_ledger_live_comparison", "omission_after_checkpoint", "wall_clock_time", "sql_reexecution"];

/// Optional `v4` verification surfaces not exercised in S3 (or when the
/// corresponding optional proof / pinned root is absent).
pub const V4_OPTIONAL_NOT_CHECKED: &[&str] =
    &["merkle_consistency", "external_transparency_log", "rfc3161_timestamp"];

const NO_ANCHOR_BASIS_EXTENDED: &str = "no external anchor: the bundle proves integrity and authorship as its class allows, \
     not that it existed before any time";

const REDACTED_COVERAGE_NOTE: &str = "covers unredacted ledger rows only: each redacted hash-only stub is the \
     exporter's assertion that the row was private, and receipts, cross-links and separation of duties cannot be \
     checked against a row whose payload is withheld";

/// Verification conformance level.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ConformanceProfile {
    /// Core conformance (`spec/evidence/SPEC.md` §1–§9).
    #[default]
    Core,
    /// Core + open-schema extended checks (`spec/evidence/SPEC.md` §10).
    Extended,
}

impl ConformanceProfile {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Core => "core",
            Self::Extended => "extended",
        }
    }

    pub fn is_extended(self) -> bool {
        matches!(self, Self::Extended)
    }
}

/// A refusal reported by an [`EgressPolicy`] implementation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressRefusal {
    /// Verdict refusal reason (`"forbidden_private_content"` or `"unlisted_payload_in_clear"`).
    pub reason: &'static str,
    /// Egress violation / withheld class.
    pub class: &'static str,
    /// Human-readable explanation.
    pub detail: String,
}

/// Optional hub-specific egress allow-list and secret/private content backstop
/// hook (Check 10).
///
/// `ua-verify` has no dependency on hub channel schemas or Unicode
/// normalization tables; callers such as `ua-store` inject their policy via
/// this trait. When `None` is supplied, `"egress_allow_list"` stays in
/// `verdict.not_checked`.
pub trait EgressPolicy {
    /// Check one ledger row (`ledger/events.jsonl`) under bundle `class`.
    /// Also called during `hub_cross_check` with `Class::Org` to test whether
    /// an org-class bundle would stub an unredacted hub row.
    fn check_ledger_row(&self, class: Class, event: &Event) -> Result<(), EgressRefusal>;

    /// Check one parsed JSON value from `file`.
    fn scan_json_value(&self, file: &str, value: &Value) -> Result<(), EgressRefusal>;

    /// Check raw UTF-8 text from `file` (e.g. `anchor/commit` or unknown anchor files).
    fn scan_text(&self, file: &str, text: &str) -> Result<(), EgressRefusal>;
}

/// Options controlling a verification run.
#[derive(Clone, Copy)]
pub struct VerifyOptions<'a> {
    pub profile: ConformanceProfile,
    pub egress_policy: Option<&'a dyn EgressPolicy>,
    pub max_file_bytes: u64,
    pub max_total_bytes: u64,
    /// When `true` (`--require-proven-match`), require `policy_trace.result == proven-match`;
    /// `hub-assertion` and `missing-legacy` (including `v1`–`v4` bundles) fail with exit `2`.
    pub require_proven_match: bool,
}

impl Default for VerifyOptions<'_> {
    fn default() -> Self {
        Self::core()
    }
}

impl<'a> VerifyOptions<'a> {
    /// Core profile with default byte limits and no egress policy.
    pub fn core() -> Self {
        Self {
            profile: ConformanceProfile::Core,
            egress_policy: None,
            max_file_bytes: MAX_FILE_BYTES,
            max_total_bytes: MAX_TOTAL_BYTES,
            require_proven_match: false,
        }
    }

    /// Extended profile with optional egress policy and default byte limits.
    pub fn extended(egress_policy: Option<&'a dyn EgressPolicy>) -> Self {
        Self {
            profile: ConformanceProfile::Extended,
            egress_policy,
            max_file_bytes: MAX_FILE_BYTES,
            max_total_bytes: MAX_TOTAL_BYTES,
            require_proven_match: false,
        }
    }

    /// Override per-file and total byte limits.
    pub fn with_limits(mut self, max_file_bytes: u64, max_total_bytes: u64) -> Self {
        self.max_file_bytes = max_file_bytes;
        self.max_total_bytes = max_total_bytes;
        self
    }

    /// Require `policy_trace == proven-match` (`--require-proven-match`).
    pub fn with_require_proven_match(mut self, require: bool) -> Self {
        self.require_proven_match = require;
        self
    }
}

/// A checkpoint key pinned out of band.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustKey {
    pub key_id: String,
    /// 32-byte Ed25519 public key, hex.
    pub public_key: String,
}

/// A previously signed `hub` checkpoint held outside the hub.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedCheckpoint {
    pub checkpoint_id: String,
    pub seq: i64,
    pub hash: String,
    pub digest: String,
}

/// The trust file (spec §4.4).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustFile {
    #[serde(default)]
    pub keys: Vec<TrustKey>,
    #[serde(default)]
    pub revoked_key_ids: Vec<String>,
    #[serde(default)]
    pub signed_checkpoints: Vec<PinnedCheckpoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub git_anchor_keys: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_merkle_heads: Vec<PinnedMerkleHead>,
}

/// A pinned `hub` head: the highest pinned `seq`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedHub {
    pub seq: i64,
    pub hash: String,
}

/// A pinned prior `org` checkpoint head held out of band by the verifier.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedOrg {
    pub org_id: String,
    pub global_head_hash: String,
    pub org_row_count: i64,
    pub org_chain_hash: String,
}

/// Out-of-band verified global hub chain rows used to cross-check an `org`
/// bundle's `global_from_hash` and `global_head_hash`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HubCrossCheck {
    pub events: Vec<Event>,
}

/// Everything the verifier trusts. None of it comes from the bundle.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Trust {
    /// One explicitly pinned key; when set, the trust file's keys are not used.
    pub anchor: Option<TrustKey>,
    pub keys: Vec<TrustKey>,
    pub revoked_key_ids: Vec<String>,
    pub pinned_hub: Option<PinnedHub>,
    /// Optional out-of-band pinned `org` checkpoint head (extended profile).
    pub pinned_org: Option<PinnedOrg>,
    /// Optional verified global hub events for cross-checking an `org` bundle (extended profile).
    pub hub_cross_check: Option<HubCrossCheck>,
    /// OpenSSH `ssh-ed25519 AAAA...` lines.
    pub git_anchor_keys: Vec<String>,
    /// Optional out-of-band pinned prior RFC 6962 Merkle tree heads (`v4` bundles).
    pub pinned_merkle_heads: Vec<PinnedMerkleHead>,
}

impl Trust {
    /// Trust from a trust file. Two pins at one `seq` (or one Merkle
    /// `tree_size`) with different hashes cannot both be true, so they are an
    /// error (exit 2).
    pub fn from_file(tf: TrustFile) -> Result<Self, String> {
        let mut pins: BTreeMap<i64, String> = BTreeMap::new();
        for p in &tf.signed_checkpoints {
            match pins.get(&p.seq) {
                Some(h) if !h.eq_ignore_ascii_case(&p.hash) => {
                    return Err(format!("conflicting signed_checkpoints at seq {}", p.seq));
                }
                Some(_) => {}
                None => {
                    pins.insert(p.seq, p.hash.clone());
                }
            }
        }
        let pinned_merkle_heads = crate::merkle::resolve_pinned_merkle_heads(&tf.pinned_merkle_heads)?;
        Ok(Self {
            anchor: None,
            keys: tf.keys,
            revoked_key_ids: tf.revoked_key_ids,
            pinned_hub: pins.into_iter().next_back().map(|(seq, hash)| PinnedHub { seq, hash }),
            pinned_org: None,
            hub_cross_check: None,
            git_anchor_keys: tf.git_anchor_keys,
            pinned_merkle_heads,
        })
    }

    pub(crate) fn is_revoked(&self, key_id: &str) -> bool {
        self.revoked_key_ids.iter().any(|k| k.trim() == key_id)
    }

    pub(crate) fn checkpoint_key(&self, key_id: &str) -> Option<[u8; 32]> {
        let hex_key = match &self.anchor {
            Some(a) if a.key_id.trim() == key_id => Some(a.public_key.trim()),
            Some(_) => None,
            None => self.keys.iter().find(|k| k.key_id.trim() == key_id).map(|k| k.public_key.trim()),
        }?;
        hex::decode(hex_key).ok()?.try_into().ok()
    }
}

/// A claim's status (spec §9.3 + extended `hub-asserted`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Status {
    #[serde(rename = "verified")]
    Verified,
    #[serde(rename = "refused")]
    Refused,
    #[serde(rename = "unverified")]
    Unverified,
    #[serde(rename = "not-applicable")]
    NotApplicable,
    #[serde(rename = "hub-asserted")]
    HubAsserted,
    #[serde(rename = "partial")]
    Partial,
}

/// One claim and why it has its status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Claim {
    pub status: Status,
    pub basis: String,
}

impl Claim {
    pub(crate) fn new(status: Status, basis: impl Into<String>) -> Self {
        Self { status, basis: basis.into() }
    }
    pub(crate) fn unchecked() -> Self {
        Self::new(Status::Unverified, "not checked")
    }
}

/// What a verified anchor established.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorDetail {
    pub class: String,
    pub commit: String,
    #[serde(rename = "ref")]
    pub ref_name: String,
    pub anchored_at: String,
    pub committer_tz: String,
    pub signer_key: String,
    pub key_pinned: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_key_as_checkpoint: Option<bool>,
}

/// Unhashed legacy prefix detail (count plus first/last sequence).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyPrefixReport {
    pub count: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seq: Option<i64>,
}

/// Redacted hash-only ledger rows detail (count plus sequence positions).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedactedEventsReport {
    pub count: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seqs: Vec<i64>,
}

/// Summary of attested computation receipts and deterministic verdicts checked
/// offline (`docs/attested-computations.md` §5).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ComputationsReport {
    pub receipt_count: u64,
    pub verified_count: u64,
    pub failed_count: u64,
    pub unattested_count: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub mismatch_codes: BTreeMap<String, u64>,
}

/// Compute the dynamic `not_checked` list for a verification run. Always
/// non-empty because every offline verification carries [`INHERENT_NOT_CHECKED`].
pub fn compute_not_checked(
    conformance: ConformanceProfile,
    has_egress: bool,
    class: Option<Class>,
    trust: &Trust,
) -> Vec<String> {
    compute_not_checked_for_format(conformance, has_egress, class, None, trust)
}

/// Like [`compute_not_checked`], also appending [`V4_OPTIONAL_NOT_CHECKED`]
/// when `format` is `Some("ua.evidence.bundle.v4")`.
pub fn compute_not_checked_for_format(
    conformance: ConformanceProfile,
    has_egress: bool,
    class: Option<Class>,
    format: Option<&str>,
    trust: &Trust,
) -> Vec<String> {
    let mut out = Vec::new();
    if conformance.is_extended() {
        if !has_egress {
            out.push("egress_allow_list".into());
        }
        if class != Some(Class::Hub) {
            if trust.hub_cross_check.is_none() {
                out.push("hub_cross_check".into());
            }
            if trust.pinned_org.is_none() {
                out.push("org_pinned_checkpoint".into());
            }
        }
    } else {
        out.extend(NOT_CHECKED.iter().map(|s| (*s).to_string()));
    }
    if format.is_some_and(is_jcs_bundle_format) {
        out.extend(V4_OPTIONAL_NOT_CHECKED.iter().map(|s| (*s).to_string()));
    } else if !trust.pinned_merkle_heads.is_empty() {
        out.push("merkle_consistency".into());
    }
    out.extend(INHERENT_NOT_CHECKED.iter().map(|s| (*s).to_string()));
    out
}

/// The verdict (spec §9.3 + optional extended claims).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Verdict {
    pub ok: bool,
    /// `0` verified, `1` refused, `2` cannot verify.
    pub exit_code: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub offending: Option<Value>,
    /// `"core"` or `"extended"`.
    pub conformance: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub class: Option<Class>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle_digest: Option<String>,
    pub integrity: Claim,
    pub authorship: Claim,
    pub completeness: Claim,
    pub receipts: Claim,
    pub separation_of_duties: Claim,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifacts: Option<Claim>,
    pub anchor: Claim,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub anchor_detail: Option<AnchorDetail>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub computations: Option<Claim>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub computations_detail: Option<ComputationsReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_trace: Option<PolicyTraceReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempt_trace: Option<AttemptTraceReport>,
    pub unhashed_legacy_prefix: u64,
    pub redacted_events: u64,
    #[serde(skip)]
    pub unhashed_legacy_prefix_detail: LegacyPrefixReport,
    #[serde(skip)]
    pub redacted_events_detail: RedactedEventsReport,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub withheld: Option<Withheld>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub producer: Option<Producer>,
    pub not_checked: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

impl Verdict {
    fn scope(&mut self, class: Class, org: Option<String>, not_checked: Vec<String>) {
        let rest = std::mem::replace(self, Verdict::base(ConformanceProfile::Core, false, &Trust::default()));
        *self = Verdict { class: Some(class), org_id: org, not_checked, ..rest };
    }

    pub(crate) fn set_refuse(&mut self, reason: &str, detail: impl Into<String>, offending: Option<Value>) {
        self.ok = false;
        self.exit_code = 1;
        self.reason = Some(reason.to_string());
        self.detail = Some(detail.into());
        self.offending = offending;
    }

    fn base(conformance: ConformanceProfile, has_egress: bool, trust: &Trust) -> Self {
        let extended = conformance.is_extended();
        Self {
            ok: false,
            exit_code: 2,
            reason: None,
            detail: None,
            offending: None,
            conformance: conformance.as_str().into(),
            class: None,
            org_id: None,
            bundle_digest: None,
            integrity: Claim::unchecked(),
            authorship: Claim::unchecked(),
            completeness: Claim::unchecked(),
            receipts: Claim::unchecked(),
            separation_of_duties: if extended {
                Claim::new(Status::NotApplicable, "no separation-of-duties-governed approvals checked")
            } else {
                Claim::unchecked()
            },
            artifacts: extended.then(Claim::unchecked),
            anchor: Claim::unchecked(),
            anchor_detail: None,
            computations: extended.then(Claim::unchecked),
            computations_detail: None,
            policy_trace: None,
            attempt_trace: None,
            unhashed_legacy_prefix: 0,
            redacted_events: 0,
            unhashed_legacy_prefix_detail: LegacyPrefixReport::default(),
            redacted_events_detail: RedactedEventsReport::default(),
            withheld: None,
            producer: None,
            not_checked: compute_not_checked(conformance, has_egress, None, trust),
            warnings: Vec::new(),
        }
    }
}

/// Which claim a refusal is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum On {
    Integrity,
    Authorship,
    Completeness,
    Receipts,
    Sod,
    Anchor,
}

/// A rule that stopped verification.
#[derive(Debug)]
struct Stop {
    exit: u8,
    on: On,
    also_integrity: bool,
    reason: String,
    detail: String,
    offending: Option<Value>,
}

fn refuse(on: On, reason: &str, detail: impl Into<String>, offending: Option<Value>) -> Stop {
    Stop { exit: 1, on, also_integrity: false, reason: reason.into(), detail: detail.into(), offending }
}

fn refuse_both(on: On, reason: &str, detail: impl Into<String>, offending: Option<Value>) -> Stop {
    Stop { exit: 1, on, also_integrity: true, reason: reason.into(), detail: detail.into(), offending }
}

fn cannot(reason: &str, detail: impl Into<String>, offending: Option<Value>) -> Stop {
    Stop {
        exit: 2,
        on: On::Integrity,
        also_integrity: false,
        reason: reason.into(),
        detail: detail.into(),
        offending,
    }
}

fn integrity(reason: &str, detail: impl Into<String>, offending: Option<Value>) -> Stop {
    refuse(On::Integrity, reason, detail, offending)
}

fn anchor_stop(f: AnchorFailure, file: bool) -> Stop {
    let offending =
        Some(if file { json!({ "file": ANCHOR_COMMIT_FILE }) } else { json!({ "field": "anchor" }) });
    match f {
        AnchorFailure::Refuse(r, d) => refuse(On::Anchor, r, d, offending),
        AnchorFailure::CannotVerify(r, d) => {
            Stop { exit: 2, on: On::Anchor, also_integrity: false, reason: r.into(), detail: d, offending }
        }
    }
}

type Step<T> = Result<T, Stop>;

/// Verify the bundle at `dir` against `trust` under the Core profile. Never panics on bundle input.
pub fn verify_bundle(dir: &Path, trust: &Trust) -> Verdict {
    verify_bundle_with_limits(dir, trust, MAX_FILE_BYTES, MAX_TOTAL_BYTES)
}

/// [`verify_bundle`] with explicit read limits (Core profile).
pub fn verify_bundle_with_limits(dir: &Path, trust: &Trust, max_file: u64, max_total: u64) -> Verdict {
    verify_bundle_with_options(dir, trust, &VerifyOptions::core().with_limits(max_file, max_total))
}

/// Verify the bundle at `dir` against `trust` with explicit [`VerifyOptions`]
/// (Core or Extended profile, optional [`EgressPolicy`], and byte limits).
pub fn verify_bundle_with_options(dir: &Path, trust: &Trust, opts: &VerifyOptions<'_>) -> Verdict {
    checked_bundle_with_options(dir, trust, opts).0
}

/// Verify a `hub` bundle against `trust` and `opts`, returning its verified
/// `ledger/events.jsonl` rows as [`HubCrossCheck`] for cross-checking an `org`
/// bundle. Never reopens the bundle directory after verification.
pub fn load_verified_hub_cross_check(
    hub_bundle_dir: &Path,
    trust: &Trust,
    opts: &VerifyOptions<'_>,
) -> Result<HubCrossCheck, Box<Verdict>> {
    let hub_trust = Trust {
        anchor: trust.anchor.clone(),
        keys: trust.keys.clone(),
        revoked_key_ids: trust.revoked_key_ids.clone(),
        pinned_hub: trust.pinned_hub.clone(),
        pinned_org: None,
        hub_cross_check: None,
        git_anchor_keys: trust.git_anchor_keys.clone(),
        pinned_merkle_heads: Vec::new(),
    };
    let (verdict, bundle) = checked_bundle_with_options(hub_bundle_dir, &hub_trust, opts);
    if !verdict.ok {
        return Err(Box::new(verdict));
    }
    if verdict.class != Some(Class::Hub) {
        let mut bad = Verdict::base(opts.profile, opts.egress_policy.is_some(), &hub_trust);
        bad.exit_code = 2;
        bad.reason = Some("invalid_hub_bundle".into());
        bad.detail = Some("hub cross-check bundle must be class \"hub\"".into());
        return Err(Box::new(bad));
    }
    let Some(bundle) = bundle else {
        return Err(Box::new(verdict));
    };
    Ok(HubCrossCheck { events: bundle.events })
}

/// Keep exactly the records whose hashes were checked. A supplemental check
/// must never reopen a path after authenticating the manifest.
pub(crate) struct CheckedBundle {
    pub manifest: Manifest,
    pub artifacts: Vec<ArtifactEntry>,
    pub events: Vec<Event>,
}

pub(crate) fn checked_bundle(
    dir: &Path,
    trust: &Trust,
    max_file: u64,
    max_total: u64,
) -> (Verdict, Option<CheckedBundle>) {
    checked_bundle_with_options(dir, trust, &VerifyOptions::core().with_limits(max_file, max_total))
}

pub(crate) fn checked_bundle_with_options(
    dir: &Path,
    trust: &Trust,
    opts: &VerifyOptions<'_>,
) -> (Verdict, Option<CheckedBundle>) {
    let mut run = Run {
        dir,
        trust,
        profile: opts.profile,
        egress: opts.egress_policy,
        max_file: opts.max_file_bytes,
        max_total: opts.max_total_bytes,
        require_proven_match: opts.require_proven_match,
        total: 0,
        v: Verdict::base(opts.profile, opts.egress_policy.is_some(), trust),
        deferred: None,
    };
    match run.go() {
        Ok(bundle) => {
            if let Some(d) = run.deferred.take() {
                (run.finish(d), None)
            } else {
                run.v.ok = true;
                run.v.exit_code = 0;
                (run.v, Some(bundle))
            }
        }
        Err(stop) => {
            if run.v.exit_code == 1 && run.v.reason.is_some() && stop.reason.is_empty() {
                (run.v, None)
            } else {
                (run.finish(stop), None)
            }
        }
    }
}

struct Run<'a> {
    dir: &'a Path,
    trust: &'a Trust,
    profile: ConformanceProfile,
    egress: Option<&'a dyn EgressPolicy>,
    max_file: u64,
    max_total: u64,
    require_proven_match: bool,
    total: u64,
    v: Verdict,
    /// The first "cannot verify" finding, reported only when nothing refuses.
    deferred: Option<Stop>,
}

enum ReadErr {
    NotFound,
    Symlink(String),
    NonRegular(String),
    TooLarge(String),
    Io(String),
}

fn already_refused() -> Stop {
    Stop {
        exit: 1,
        on: On::Integrity,
        also_integrity: false,
        reason: String::new(),
        detail: String::new(),
        offending: None,
    }
}

impl Run<'_> {
    fn is_extended(&self) -> bool {
        self.profile.is_extended()
    }

    fn finish(mut self, stop: Stop) -> Verdict {
        if stop.exit == 1 {
            let c = Claim::new(Status::Refused, stop.detail.clone());
            if stop.also_integrity && self.is_extended() {
                self.v.integrity = c.clone();
            }
            match stop.on {
                On::Integrity => self.v.integrity = c,
                On::Authorship => self.v.authorship = c,
                On::Completeness => self.v.completeness = c,
                On::Receipts => self.v.receipts = c,
                On::Sod => self.v.separation_of_duties = c,
                On::Anchor => self.v.anchor = c,
            }
        }
        self.v.ok = false;
        self.v.exit_code = stop.exit;
        self.v.reason = Some(stop.reason);
        self.v.detail = Some(stop.detail);
        self.v.offending = stop.offending;
        self.v
    }

    fn defer(&mut self, stop: Stop) {
        if self.deferred.is_none() {
            self.deferred = Some(stop);
        }
    }

    fn read(&mut self, rel: &str, max_file: u64) -> Result<Vec<u8>, ReadErr> {
        let mut cur = PathBuf::from(self.dir);
        for seg in rel.split('/') {
            cur.push(seg);
            match std::fs::symlink_metadata(&cur) {
                Ok(m) if m.file_type().is_symlink() => {
                    return Err(ReadErr::Symlink(format!("refusing symlink at {rel:?}")));
                }
                Ok(_) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(ReadErr::NotFound),
                Err(e) => return Err(ReadErr::Io(format!("stat {rel:?}: {e}"))),
            }
        }
        let meta = std::fs::symlink_metadata(&cur).map_err(|e| ReadErr::Io(format!("stat {rel:?}: {e}")))?;
        if !meta.file_type().is_file() {
            return Err(ReadErr::NonRegular(format!("refusing non-regular file {rel:?}")));
        }
        if meta.len() > max_file {
            return Err(ReadErr::TooLarge(format!("file {rel:?} exceeds {max_file} bytes")));
        }
        if self.total.saturating_add(meta.len()) > self.max_total {
            return Err(ReadErr::TooLarge(format!("bundle exceeds {} bytes at {rel:?}", self.max_total)));
        }
        let file = std::fs::File::open(&cur).map_err(|e| ReadErr::Io(format!("opening {rel:?}: {e}")))?;
        let mut buf = Vec::new();
        file.take(max_file.saturating_add(1))
            .read_to_end(&mut buf)
            .map_err(|e| ReadErr::Io(format!("reading {rel:?}: {e}")))?;
        if buf.len() as u64 > max_file {
            return Err(ReadErr::TooLarge(format!("file {rel:?} exceeds {max_file} bytes")));
        }
        self.total = self.total.saturating_add(buf.len() as u64);
        if self.total > self.max_total {
            return Err(ReadErr::TooLarge(format!("bundle exceeds {} bytes at {rel:?}", self.max_total)));
        }
        Ok(buf)
    }

    fn go(&mut self) -> Step<CheckedBundle> {
        // §9.1 step 1: the directory, walked without following symlinks.
        let root = std::fs::symlink_metadata(self.dir).map_err(|_| {
            cannot(
                "missing_bundle_dir",
                format!("bundle directory {} does not exist", self.dir.display()),
                None,
            )
        })?;
        if root.file_type().is_symlink() {
            return Err(integrity("symlink_not_allowed", "bundle root is a symlink", None));
        }
        if !root.file_type().is_dir() {
            return Err(cannot("missing_bundle_dir", "bundle path is not a directory", None));
        }
        let mut disk = BTreeSet::new();
        let mut seen = 0usize;
        walk(self.dir, self.dir, 0, &mut seen, &mut disk)?;

        // producer.json: reported, never evidence.
        let max_file = self.max_file;
        match self.read("producer.json", max_file) {
            Ok(b) => match serde_json::from_slice::<Producer>(&b) {
                Ok(p) => self.v.producer = Some(p),
                Err(_) => self.v.warnings.push("producer.json is present but unreadable (not hashed)".into()),
            },
            Err(ReadErr::NotFound) => {}
            Err(ReadErr::Symlink(m)) => {
                return Err(integrity("symlink_not_allowed", m, file("producer.json")));
            }
            Err(ReadErr::TooLarge(m)) => return Err(integrity("file_too_large", m, file("producer.json"))),
            Err(ReadErr::NonRegular(m) | ReadErr::Io(m)) => {
                self.v.warnings.push(format!("producer.json unreadable ({m})"));
            }
        }

        // Step 2: manifest.json.
        let manifest_bytes = match self.read("manifest.json", max_file) {
            Ok(b) => b,
            Err(ReadErr::NotFound) => {
                return Err(cannot("missing_manifest", "manifest.json not found", file("manifest.json")));
            }
            Err(ReadErr::Symlink(m)) => {
                return Err(integrity("symlink_not_allowed", m, file("manifest.json")));
            }
            Err(ReadErr::TooLarge(m)) => return Err(integrity("file_too_large", m, file("manifest.json"))),
            Err(ReadErr::NonRegular(m)) => {
                return Err(integrity("invalid_manifest", m, file("manifest.json")));
            }
            Err(ReadErr::Io(m)) => return Err(cannot("missing_manifest", m, file("manifest.json"))),
        };
        let manifest: Manifest = parse_strict(&manifest_bytes).map_err(|e| {
            integrity("invalid_manifest", format!("invalid manifest.json: {e}"), file("manifest.json"))
        })?;
        let nc = compute_not_checked_for_format(
            self.profile,
            self.egress.is_some(),
            Some(manifest.class),
            Some(manifest.format.as_str()),
            self.trust,
        );
        self.v.scope(manifest.class, manifest.org_id.clone(), nc);

        // Step 3: a format or content mode this verifier does not know.
        let known_format = matches!(
            manifest.format.as_str(),
            BUNDLE_FORMAT_V1 | BUNDLE_FORMAT_V2 | BUNDLE_FORMAT_V3 | BUNDLE_FORMAT_V4 | BUNDLE_FORMAT_V5
        );
        if !known_format || manifest.artifact_content != ARTIFACT_CONTENT_HASH_ONLY {
            self.format_independent_gate(&manifest, &manifest_bytes, &disk)?;
            return Err(if known_format {
                cannot(
                    "unsupported_artifact_content",
                    format!("unsupported artifact_content {:?}", manifest.artifact_content),
                    Some(json!({ "field": "artifact_content" })),
                )
            } else {
                cannot(
                    "unsupported_format",
                    format!("unsupported bundle format {:?}", manifest.format),
                    Some(json!({ "field": "format" })),
                )
            });
        }

        // Enforce v4/v5 vs v1–v3 manifest fields.
        let is_v4 = is_jcs_bundle_format(&manifest.format);
        if is_v4 {
            if manifest.canonicalization.as_deref() != Some(CANONICALIZATION_RFC8785_JCS) {
                return Err(integrity(
                    "invalid_manifest",
                    format!(
                        "{} manifest must set canonicalization to {CANONICALIZATION_RFC8785_JCS:?}, got {:?}",
                        manifest.format, manifest.canonicalization
                    ),
                    Some(json!({ "file": "manifest.json", "field": "canonicalization" })),
                ));
            }
        } else {
            if manifest.canonicalization.is_some() {
                return Err(integrity(
                    "invalid_manifest",
                    format!(
                        "manifest.canonicalization is only valid in {BUNDLE_FORMAT_V4} or {BUNDLE_FORMAT_V5}"
                    ),
                    Some(json!({ "file": "manifest.json", "field": "canonicalization" })),
                ));
            }
            if manifest.merkle.is_some() {
                return Err(integrity(
                    "invalid_manifest",
                    format!("manifest.merkle is only valid in {BUNDLE_FORMAT_V4} or {BUNDLE_FORMAT_V5}"),
                    Some(json!({ "file": "manifest.json", "field": "merkle" })),
                ));
            }
        }

        // Step 4: the anchor's class, before any file rule.
        let mut anchor_unknown: Option<Stop> = None;
        let anchor: Option<GitCommitAnchor> = match &manifest.anchor {
            None => {
                let basis = if self.is_extended() { NO_ANCHOR_BASIS_EXTENDED } else { "no external anchor" };
                self.v.anchor = Claim::new(Status::NotApplicable, basis);
                None
            }
            Some(a) => match parse_manifest_anchor(a) {
                Ok(a) => Some(a),
                Err(f @ AnchorFailure::CannotVerify(..)) => {
                    self.v.anchor = Claim::new(Status::Unverified, f.detail().to_string());
                    anchor_unknown = Some(anchor_stop(f, false));
                    None
                }
                Err(f) => return Err(anchor_stop(f, false)),
            },
        };

        // Step 5: manifest paths and the file set.
        check_paths(&manifest)?;
        let has_merkle = is_v4 && manifest.merkle.is_some();
        for rel in manifest.files.keys() {
            if (anchor.is_some() && rel == ANCHOR_COMMIT_FILE)
                || is_bundle_file(rel, &manifest.format, has_merkle)
            {
                continue;
            }
            if anchor_unknown.is_some() && !rel.starts_with("approvals/") && rel != MERKLE_FILE {
                self.v.warnings.push(format!(
                    "file {rel:?} is digest-checked but not read: it belongs to an anchor this verifier cannot check"
                ));
                continue;
            }
            return Err(integrity(
                "unexpected_bundle_file",
                format!("manifest.files lists {rel:?}, which is not a bundle file"),
                file(rel),
            ));
        }
        for req in required_files(&manifest.format) {
            if !manifest.files.contains_key(*req) {
                return Err(integrity(
                    "missing_required_file",
                    format!("required file {req:?} is missing from manifest.files"),
                    file(req),
                ));
            }
        }
        if anchor.is_some() && !manifest.files.contains_key(ANCHOR_COMMIT_FILE) {
            return Err(refuse(
                On::Anchor,
                "missing_required_file",
                "manifest.anchor is set but anchor/commit is not listed",
                file(ANCHOR_COMMIT_FILE),
            ));
        }
        if has_merkle && !manifest.files.contains_key(MERKLE_FILE) {
            return Err(integrity(
                "missing_required_file",
                "manifest.merkle is set but ledger/merkle.json is not listed",
                file(MERKLE_FILE),
            ));
        }
        for rel in &disk {
            if is_v4 {
                if rel == LEGACY_MANIFEST_SIG_FILE {
                    self.v.warnings.push(format!(
                        "legacy {LEGACY_MANIFEST_SIG_FILE:?} is ignored in {}; authorship is established solely by {ATTESTATION_DSSE_FILE}",
                        manifest.format
                    ));
                    continue;
                }
                if matches!(rel.as_str(), "manifest.json" | ATTESTATION_DSSE_FILE | "producer.json") {
                    continue;
                }
            } else if matches!(rel.as_str(), "manifest.json" | LEGACY_MANIFEST_SIG_FILE | "producer.json") {
                continue;
            }
            if !manifest.files.contains_key(rel) {
                self.v.warnings.push(format!("unmanifested file {rel:?} ignored (not evidence)"));
            }
        }

        // Step 6: the manifest digest, every file digest, and (for v4) strict
        // RFC 8785 safe-integer JCS canonicality of manifest.json and every
        // listed structured JSON/JSONL file (excluding opaque anchor/commit
        // and unhashed producer.json).
        self.v.bundle_digest = manifest.compute_digest().ok();
        let manifest_digest = check_manifest_digest(&manifest)?;
        if is_v4 {
            verify_v4_bundle_file_jcs("manifest.json", &manifest_bytes).map_err(bundle_jcs_stop)?;
        }
        let files = self.read_listed(&manifest)?;
        if is_v4 {
            check_v4_listed_files_jcs(&files, has_merkle, anchor_unknown.is_some())?;
        }

        // Step 7: the checkpoint.
        let cp_file: CheckpointFile =
            parse_strict(&files["ledger/checkpoint.json"]).map_err(invalid_checkpoint)?;
        if cp_file.format != CHECKPOINT_FORMAT {
            let sig_stop = if is_v4 {
                self.signatures_v4(&cp_file.checkpoint.key_id, None, &manifest, &manifest_bytes, &disk)?
            } else {
                self.signatures(&cp_file.checkpoint.key_id, None, &manifest_digest)?
            };
            if let Some(stop) = sig_stop {
                self.defer(stop);
            }
            return Err(cannot(
                "unsupported_checkpoint_format",
                format!("unsupported checkpoint format {:?}", cp_file.format),
                Some(json!({ "file": "ledger/checkpoint.json", "field": "format" })),
            ));
        }
        let cp_digest = check_checkpoint(&cp_file, &manifest)?;

        // Step 8: signatures.
        let key_id = cp_file.checkpoint.key_id.clone();
        let sig_stop = if is_v4 {
            self.signatures_v4(&key_id, Some((&cp_file, &cp_digest)), &manifest, &manifest_bytes, &disk)?
        } else {
            self.signatures(&key_id, Some((&cp_file, &cp_digest)), &manifest_digest)?
        };
        match sig_stop {
            None => {
                self.v.authorship = Claim::new(
                    Status::Verified,
                    if is_v4 {
                        format!(
                            "checkpoint and DSSE in-toto attestation signatures verify under pinned key {key_id:?}"
                        )
                    } else {
                        format!("checkpoint and manifest signatures verify under pinned key {key_id:?}")
                    },
                );
            }
            Some(stop) => {
                self.v.authorship = Claim::new(Status::Unverified, stop.detail.clone());
                self.defer(stop);
            }
        }

        // Step 9: the anchor.
        if let Some(a) = &anchor {
            self.check_anchor(a, &files[ANCHOR_COMMIT_FILE], &cp_digest, &key_id)?;
        }

        // Parse remaining hashed files.
        let events: Vec<Event> = parse_jsonl_strict(&files["ledger/events.jsonl"]).map_err(|e| {
            integrity(
                "invalid_event_json",
                format!("invalid ledger/events.jsonl: {e}"),
                file("ledger/events.jsonl"),
            )
        })?;
        count("events", manifest.counts.events, events.len())?;
        let revisions: Vec<PolicyRevision> = parse_strict(&files["policy/revisions.json"]).map_err(|e| {
            integrity(
                "invalid_policy_revisions",
                format!("invalid policy/revisions.json: {e}"),
                file("policy/revisions.json"),
            )
        })?;
        count("policy_revisions", manifest.counts.policy_revisions, revisions.len())?;
        if self.is_extended() && verify_policy_revisions(&mut self.v, &revisions).is_err() {
            return Err(already_refused());
        }
        let artifacts: Vec<ArtifactEntry> = parse_strict(&files["artifacts/index.json"]).map_err(|e| {
            integrity(
                "invalid_artifacts_index",
                format!("invalid artifacts/index.json: {e}"),
                file("artifacts/index.json"),
            )
        })?;
        count("artifacts", manifest.counts.artifacts, artifacts.len())?;
        if manifest.format != BUNDLE_FORMAT_V5
            && let Some(bad) = artifacts.iter().find(|a| a.has_v5_recorded_fields())
        {
            return Err(integrity(
                "invalid_artifacts_index",
                format!(
                    "artifacts/index.json entry {:?} carries v5-only recorded policy fields in {}",
                    bad.id, manifest.format
                ),
                file("artifacts/index.json"),
            ));
        }
        let rows: Vec<EvidenceRow> = parse_jsonl_strict(&files["evidence/rows.jsonl"]).map_err(|e| {
            integrity(
                "invalid_evidence_rows",
                format!("invalid evidence/rows.jsonl: {e}"),
                file("evidence/rows.jsonl"),
            )
        })?;
        count("evidence_rows", manifest.counts.evidence_rows, rows.len())?;

        // Core profile checks v3/v4 computations/definitions.json shape and
        // count here; Extended profile runs full Check 10b (`verify_computations`).
        if !self.is_extended() {
            if matches!(manifest.format.as_str(), BUNDLE_FORMAT_V3 | BUNDLE_FORMAT_V4 | BUNDLE_FORMAT_V5) {
                let expected = manifest.counts.computation_definitions.ok_or_else(|| {
                    integrity(
                        "count_mismatch",
                        format!("{} manifest is missing counts.computation_definitions", manifest.format),
                        Some(json!({ "field": "counts.computation_definitions" })),
                    )
                })?;
                let defs: Vec<ComputationDefinition> = parse_strict(&files[COMPUTATION_DEFINITIONS_FILE])
                    .map_err(|e| {
                        integrity(
                            "invalid_computation_definitions",
                            format!("invalid {COMPUTATION_DEFINITIONS_FILE}: {e}"),
                            file(COMPUTATION_DEFINITIONS_FILE),
                        )
                    })?;
                count("computation_definitions", expected, defs.len())?;
                for d in &defs {
                    if d.unavailable_reason.is_some() && d.published_by_pair.is_some() {
                        return Err(integrity(
                            "invalid_computation_definitions",
                            format!(
                                "invalid {COMPUTATION_DEFINITIONS_FILE}: unavailable definition for metric {:?} must omit published_by_pair",
                                d.metric
                            ),
                            file(COMPUTATION_DEFINITIONS_FILE),
                        ));
                    }
                }
            } else if manifest.counts.computation_definitions.is_some() {
                return Err(integrity(
                    "count_mismatch",
                    "manifest counts.computation_definitions is only valid in ua.evidence.bundle.v3",
                    Some(json!({ "field": "counts.computation_definitions" })),
                ));
            }
        }

        let withheld: Withheld = parse_strict(&files["withheld.json"]).map_err(|e| {
            integrity("invalid_withheld", format!("invalid withheld.json: {e}"), file("withheld.json"))
        })?;
        let sum = withheld.classes.values().try_fold(0u64, |a, &n| a.checked_add(n));
        if sum != Some(withheld.total) || withheld.total != manifest.counts.withheld_total {
            return Err(integrity(
                "withheld_count_mismatch",
                "withheld.json total disagrees with its class sum or with manifest.counts.withheld_total",
                file("withheld.json"),
            ));
        }
        self.v.withheld = Some(withheld.clone());
        let receipts = load_receipts(&files)?;
        count("approvals", manifest.counts.approvals, receipts.len())?;

        // Check 10 (optional EgressPolicy hook): allow-list + secret backstop
        // over ledger rows and every other listed file.
        if let Some(egress) = self.egress {
            self.check_egress(
                egress,
                &manifest,
                &events,
                &files,
                anchor.is_some(),
                anchor_unknown.is_some(),
            )?;
        }

        // Step 11: rows.
        let payload_verified = self.check_rows(&manifest, &events, &withheld)?;

        // Step 11b (v4): optional RFC 6962 Merkle checkpoint & pinned head verification.
        if is_v4 {
            self.check_merkle(&manifest, &files)?;
        } else if !self.trust.pinned_merkle_heads.is_empty() {
            self.v.warnings.push(format!(
                "pinned Merkle head was not checked because bundle format {:?} does not support ledger/merkle.json",
                manifest.format
            ));
        }

        // Step 12: the manifest window.
        let expected = match manifest.class {
            Class::Hub => {
                events.first().zip(events.last()).map(|(f, l)| (f.created_at.clone(), l.created_at.clone()))
            }
            Class::Org => cp_file.checkpoint.window.as_ref().map(|w| (w.start.clone(), w.end.clone())),
        };
        if let Some((s, e)) = expected
            && (normalize_ts_utc(&manifest.window.start) != normalize_ts_utc(&s)
                || normalize_ts_utc(&manifest.window.end) != normalize_ts_utc(&e))
        {
            return Err(integrity(
                "manifest_window_mismatch",
                "manifest.window does not match the bundle's ledger window",
                Some(json!({ "field": "window" })),
            ));
        }

        // Extended: policy timeline, genesis-completeness check, and evidence/rows.jsonl rebuild.
        let extended_timeline = if self.is_extended() {
            let timeline = PolicyTimeline::build(&events, &revisions);
            let policy_absence_provable =
                bundle_complete_from_genesis(manifest.class, &events, self.v.unhashed_legacy_prefix);
            if policy_absence_provable {
                let with_event: BTreeSet<i64> =
                    config_policy_events(&events).into_iter().map(|(_, r, _)| r).collect();
                if let Some(p) =
                    revisions.iter().find(|p| p.kind == "policy" && !with_event.contains(&p.revision))
                {
                    return Err(integrity(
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
            if verify_evidence_rows(&mut self.v, manifest.class, &events, &timeline, &rows).is_err() {
                return Err(already_refused());
            }
            Some((timeline, policy_absence_provable))
        } else {
            None
        };

        // Step 13: sequence basis and chain.
        match manifest.class {
            Class::Hub => {
                self.check_hub_chain(&cp_file.checkpoint, &events)?;
                let basis = if self.is_extended() {
                    integrity_basis_extended(
                        "global chain continuity verified",
                        payload_verified,
                        self.v.redacted_events,
                    )
                } else {
                    format!(
                        "{payload_verified} row(s) recomputed under their hash_v; {} redacted stub(s) chain-linked only",
                        self.v.redacted_events
                    )
                };
                self.v.integrity = Claim::new(Status::Verified, basis);
            }
            Class::Org => {
                if self.is_extended() {
                    let mut ext_deferred: DeferredFinding = None;
                    if verify_org_chain_extended(
                        &mut self.v,
                        &cp_file.checkpoint,
                        &events,
                        payload_verified,
                        self.trust,
                        self.egress,
                        &mut ext_deferred,
                    )
                    .is_err()
                    {
                        return Err(already_refused());
                    }
                    if let Some((r, d, o)) = ext_deferred {
                        self.defer(cannot(r, d, o));
                    }
                } else {
                    self.check_org_chain(&cp_file.checkpoint, &events)?;
                    let basis = format!(
                        "{payload_verified} row(s) recomputed under their hash_v; {} redacted stub(s) chain-linked only",
                        self.v.redacted_events
                    );
                    self.v.integrity = Claim::new(Status::Verified, basis);
                }
            }
        }

        // Steps 14-16 (+ extended Checks 9 & 10b): receipts, cross-links,
        // separation of duties, artifact traces, and attested computations.
        if let Some((timeline, policy_absence_provable)) = extended_timeline {
            if verify_receipts_and_cross_links_extended(
                &mut self.v,
                manifest.class,
                manifest.org_id.as_deref(),
                &manifest.format,
                &events,
                &receipts,
                &revisions,
                &timeline,
                &artifacts,
                &withheld,
                policy_absence_provable,
            )
            .is_err()
            {
                return Err(already_refused());
            }
            if verify_artifact_traces(
                &mut self.v,
                manifest.class,
                manifest.org_id.as_deref(),
                &events,
                &artifacts,
                &timeline,
                &receipts,
                &revisions,
                &withheld,
                policy_absence_provable,
            )
            .is_err()
            {
                return Err(already_refused());
            }
            if verify_computations(&mut self.v, &manifest, &files, &events).is_err() {
                return Err(already_refused());
            }
        } else {
            self.check_receipts(&manifest, &events, &receipts, &withheld, &revisions)?;
        }

        // Refuse semantic attempt/run_id contradictions across artifacts,
        // approval receipts, and hash-verified ledger events in both Core and
        // Extended profiles (strict and non-strict, and before `attempt_trace`
        // / `--require-proven-match`). Missing on either side is not a
        // contradiction (`#3475`).
        self.check_attempt_contradictions(&manifest, &events, &artifacts, &receipts)?;

        if self.v.redacted_events > 0 {
            if self.is_extended() {
                let n = self.v.redacted_events;
                self.v.warnings.push(format!(
                    "{n} redacted hash-only stub(s): approval receipts, releases, cross-links and separation of duties \
                     {REDACTED_COVERAGE_NOTE}"
                ));
                for c in [&mut self.v.completeness, &mut self.v.receipts, &mut self.v.separation_of_duties] {
                    if matches!(c.status, Status::Verified | Status::NotApplicable) {
                        c.status = Status::Partial;
                    }
                    c.basis = format!("{}; {n} stub(s) in the bundle: {REDACTED_COVERAGE_NOTE}", c.basis);
                }
                for c in [&mut self.v.artifacts, &mut self.v.computations].into_iter().flatten() {
                    if matches!(c.status, Status::Verified | Status::NotApplicable) {
                        c.status = Status::Partial;
                    }
                    c.basis = format!("{}; {n} stub(s) in the bundle: {REDACTED_COVERAGE_NOTE}", c.basis);
                }
            } else {
                for c in [&mut self.v.completeness, &mut self.v.receipts, &mut self.v.separation_of_duties] {
                    if matches!(c.status, Status::Verified | Status::NotApplicable) {
                        c.status = Status::Partial;
                        c.basis.push_str("; redacted stubs could hide rows this claim is about");
                    }
                }
            }
        }
        // Evaluate offline `policy_trace` and `attempt_trace` (emitted by
        // default on `v5`, and on `v1`–`v4` when `--require-proven-match` is
        // requested; `v1`–`v3` output is untouched otherwise).
        if manifest.format == BUNDLE_FORMAT_V5 || self.require_proven_match {
            let mut pt = evaluate_policy_trace(&manifest, &events, &revisions, &artifacts);
            if pt.result == TraceResult::ProvenMatch && self.v.authorship.status != Status::Verified {
                pt.result = TraceResult::HubAssertion;
                pt.reason = "bundle_authorship_unverified".to_string();
                pt.independently_verified = false;
            }
            let pt_result = pt.result;
            let pt_reason = pt.reason.clone();
            self.v.policy_trace = Some(pt);

            let mut at = evaluate_attempt_trace(&manifest, &events, &artifacts);
            if at.result == TraceResult::ProvenMatch && self.v.authorship.status != Status::Verified {
                at.result = TraceResult::HubAssertion;
                at.reason = "bundle_authorship_unverified".to_string();
                at.independently_verified = false;
            }
            let at_result = at.result;
            let at_reason = at.reason.clone();
            self.v.attempt_trace = Some(at);

            if pt_result == TraceResult::Mismatch {
                let policy_trace_reason = pt_reason.as_str();
                return Err(integrity(
                    policy_trace_reason,
                    format!("policy_trace mismatch ({pt_reason})"),
                    Some(json!({ "policy_trace": pt_reason })),
                ));
            }
            if at_result == TraceResult::Mismatch {
                let attempt_trace_reason = at_reason.as_str();
                return Err(integrity(
                    attempt_trace_reason,
                    format!("attempt_trace mismatch ({at_reason})"),
                    Some(json!({ "attempt_trace": at_reason })),
                ));
            }
            if self.require_proven_match
                && (pt_result != TraceResult::ProvenMatch || at_result != TraceResult::ProvenMatch)
            {
                self.defer(cannot(
                    "proven_match_required",
                    format!(
                        "--require-proven-match requires policy_trace=proven-match and \
                         attempt_trace=proven-match, got policy_trace={} ({pt_reason}), \
                         attempt_trace={} ({at_reason})",
                        pt_result.as_str(),
                        at_result.as_str()
                    ),
                    Some(json!({
                        "policy_trace": pt_result.as_str(),
                        "policy_reason": pt_reason,
                        "attempt_trace": at_result.as_str(),
                        "attempt_reason": at_reason,
                    })),
                ));
            }
        }

        if let Some(stop) = anchor_unknown {
            self.deferred = Some(stop);
        }
        Ok(CheckedBundle { manifest, artifacts, events })
    }

    fn check_egress(
        &self,
        egress: &dyn EgressPolicy,
        manifest: &Manifest,
        events: &[Event],
        files: &BTreeMap<String, Vec<u8>>,
        has_known_anchor: bool,
        has_unknown_anchor: bool,
    ) -> Step<()> {
        for ev in events {
            if let Err(r) = egress.check_ledger_row(manifest.class, ev) {
                return Err(integrity(
                    r.reason,
                    format!("ledger event in clear must be a hash-only stub ({}): {}", r.class, r.detail),
                    Some(json!({
                        "file": "ledger/events.jsonl",
                        "seq": ev.seq,
                        "org_seq": ev.org_seq,
                        "class": r.class
                    })),
                ));
            }
        }
        for (rel, bytes) in files {
            if rel == "ledger/events.jsonl"
                || rel == "withheld.json"
                || (rel == ANCHOR_COMMIT_FILE && has_known_anchor)
            {
                continue;
            }
            let has_merkle = is_jcs_bundle_format(&manifest.format) && manifest.merkle.is_some();
            if has_unknown_anchor && !is_bundle_file(rel, &manifest.format, has_merkle) {
                if let Ok(text) = std::str::from_utf8(bytes)
                    && let Err(r) = egress.scan_text(rel, text)
                {
                    return Err(integrity(
                        "forbidden_private_content",
                        format!("{rel} contains forbidden content ({}): {}", r.class, r.detail),
                        Some(json!({ "file": rel, "class": r.class })),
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
                                    return Err(integrity(
                                        "invalid_bundle_json",
                                        format!("{rel} line is not strict JSON: {e}"),
                                        file(rel),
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
                        let reason = if rel == COMPUTATION_DEFINITIONS_FILE {
                            "invalid_computation_definitions"
                        } else {
                            "invalid_bundle_json"
                        };
                        return Err(integrity(reason, format!("{rel} is not strict JSON: {e}"), file(rel)));
                    }
                }
            };
            for (idx, val) in values.iter().enumerate() {
                if let Err(r) = egress.scan_json_value(rel, val) {
                    return Err(integrity(
                        "forbidden_private_content",
                        format!(
                            "{rel} record {} contains forbidden content ({}): {}",
                            idx + 1,
                            r.class,
                            r.detail
                        ),
                        Some(json!({ "file": rel, "line": idx + 1, "class": r.class })),
                    ));
                }
            }
        }
        Ok(())
    }

    /// Step 3's gate: the rules that do not depend on the unknown field. Any
    /// failure is the refusal the main path gives for it.
    fn format_independent_gate(
        &mut self,
        manifest: &Manifest,
        manifest_bytes: &[u8],
        disk: &BTreeSet<String>,
    ) -> Step<()> {
        let manifest_digest = check_manifest_digest(manifest)?;
        if is_jcs_bundle_format(&manifest.format) {
            verify_v4_bundle_file_jcs("manifest.json", manifest_bytes).map_err(bundle_jcs_stop)?;
        }
        check_paths(manifest)?;
        let files = self.read_listed(manifest)?;
        if is_jcs_bundle_format(&manifest.format) {
            check_v4_listed_files_jcs(&files, manifest.merkle.is_some(), false)?;
        }
        let Some(cp_bytes) = files.get("ledger/checkpoint.json") else {
            return Err(integrity(
                "missing_required_file",
                "required file \"ledger/checkpoint.json\" is missing from manifest.files",
                file("ledger/checkpoint.json"),
            ));
        };
        let cp_value = parse_strict_json_bytes(cp_bytes).map_err(invalid_checkpoint)?;
        let Some(cp_format) = cp_value.get("format").and_then(Value::as_str) else {
            return Err(invalid_checkpoint("missing string field `format`".into()));
        };
        if cp_format != CHECKPOINT_FORMAT {
            let key_id = cp_value
                .get("checkpoint")
                .and_then(|c| c.get("key_id"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if is_jcs_bundle_format(&manifest.format) {
                self.signatures_v4(key_id, None, manifest, manifest_bytes, disk)?;
            } else {
                self.signatures(key_id, None, &manifest_digest)?;
            }
            return Ok(());
        }
        let cp_file: CheckpointFile = parse_strict(cp_bytes).map_err(invalid_checkpoint)?;
        let cp_digest = check_checkpoint(&cp_file, manifest)?;
        if is_jcs_bundle_format(&manifest.format) {
            self.signatures_v4(
                &cp_file.checkpoint.key_id,
                Some((&cp_file, &cp_digest)),
                manifest,
                manifest_bytes,
                disk,
            )?;
        } else {
            self.signatures(&cp_file.checkpoint.key_id, Some((&cp_file, &cp_digest)), &manifest_digest)?;
        }
        check_pins_against_checkpoint(&cp_file.checkpoint, self.trust)
    }

    fn read_listed(&mut self, manifest: &Manifest) -> Step<BTreeMap<String, Vec<u8>>> {
        let mut out = BTreeMap::new();
        let max_file = self.max_file;
        for (rel, expected) in &manifest.files {
            let bytes = match self.read(rel, max_file) {
                Ok(b) => b,
                Err(ReadErr::Symlink(m)) => return Err(integrity("symlink_not_allowed", m, file(rel))),
                Err(ReadErr::TooLarge(m)) => return Err(integrity("file_too_large", m, file(rel))),
                Err(ReadErr::NonRegular(m)) => return Err(integrity("invalid_file_type", m, file(rel))),
                Err(ReadErr::NotFound | ReadErr::Io(_)) => {
                    return Err(integrity(
                        "missing_file",
                        format!("listed file {rel:?} is missing"),
                        file(rel),
                    ));
                }
            };
            let actual = sha256_hex(&bytes);
            let matched = if is_jcs_bundle_format(&manifest.format) {
                if !is_strict_lower_sha256_hex(expected) {
                    return Err(integrity(
                        "invalid_file_digest",
                        format!(
                            "{rel:?} digest in manifest.files must be 64 lowercase hex characters (got {expected:?})"
                        ),
                        file(rel),
                    ));
                }
                actual == *expected
            } else {
                actual.eq_ignore_ascii_case(expected.trim())
            };
            if !matched {
                return Err(integrity(
                    "file_digest_mismatch",
                    format!("{rel:?} hashes to {actual}, manifest lists {}", expected.trim()),
                    file(rel),
                ));
            }
            out.insert(rel.clone(), bytes);
        }
        Ok(out)
    }

    /// Step 8. `Ok(None)` when authorship verifies, `Ok(Some(stop))` for a
    /// held-back "cannot verify", `Err` for a refusal.
    fn signatures(
        &mut self,
        key_id: &str,
        checkpoint: Option<(&CheckpointFile, &str)>,
        manifest_digest: &str,
    ) -> Step<Option<Stop>> {
        let sig_file = || file("manifest.sig");
        let manifest_sig = match self.read("manifest.sig", 4096) {
            Ok(b) => Some(String::from_utf8(b).map_err(|_| {
                refuse(On::Authorship, "invalid_manifest_signature", "manifest.sig is not UTF-8", sig_file())
            })?),
            Err(ReadErr::NotFound) => None,
            Err(ReadErr::Symlink(m)) => return Err(integrity("symlink_not_allowed", m, sig_file())),
            Err(ReadErr::TooLarge(m)) => return Err(integrity("file_too_large", m, sig_file())),
            Err(ReadErr::NonRegular(m) | ReadErr::Io(m)) => {
                return Err(refuse(On::Authorship, "invalid_manifest_signature", m, sig_file()));
            }
        };
        let key = json!({ "key_id": key_id });
        if self.trust.is_revoked(key_id) {
            return Ok(Some(cannot(
                "key_revoked",
                format!("key {key_id:?} is revoked by verifier trust"),
                Some(key),
            )));
        }
        if checkpoint.is_some_and(|(cp, _)| cp.signature.is_none()) {
            return Ok(Some(cannot(
                "unsigned_checkpoint",
                "ledger/checkpoint.json carries no signature",
                file("ledger/checkpoint.json"),
            )));
        }
        let Some(manifest_sig) = manifest_sig else {
            return Ok(Some(cannot("unsigned_bundle", "manifest.sig is missing", sig_file())));
        };
        let cp_sig = match checkpoint {
            Some((cp, _)) => Some(signature_hex(cp.signature.as_deref().unwrap_or("")).map_err(|e| {
                refuse(
                    On::Authorship,
                    "invalid_checkpoint_signature",
                    format!("checkpoint signature encoding: {e}"),
                    Some(json!({ "file": "ledger/checkpoint.json", "field": "signature" })),
                )
            })?),
            None => None,
        };
        let manifest_sig = signature_hex(&manifest_sig).map_err(|e| {
            refuse(
                On::Authorship,
                "invalid_manifest_signature",
                format!("manifest.sig encoding: {e}"),
                sig_file(),
            )
        })?;
        let pk = if let Some(a) = &self.trust.anchor {
            if a.key_id.trim() != key_id {
                return Err(refuse(
                    On::Authorship,
                    "key_mismatch",
                    format!("pinned key id {:?} does not match bundle key id {key_id:?}", a.key_id.trim()),
                    Some(json!({ "expected": a.key_id.trim(), "found": key_id })),
                ));
            }
            a.public_key.trim().to_ascii_lowercase()
        } else if !self.trust.keys.is_empty() {
            match self.trust.keys.iter().find(|k| k.key_id.trim() == key_id) {
                Some(k) => k.public_key.trim().to_ascii_lowercase(),
                None => {
                    return Ok(Some(cannot(
                        "unknown_key",
                        format!("signing key {key_id:?} is not in verifier trust"),
                        Some(key),
                    )));
                }
            }
        } else {
            return Ok(Some(cannot("unanchored", "no pinned key or trust file: integrity only", Some(key))));
        };
        if let (Some((_, cp_digest)), Some(cp_sig)) = (checkpoint, cp_sig.as_deref())
            && verify_ed25519(&pk, cp_digest, cp_sig).is_err()
        {
            return Err(refuse(
                On::Authorship,
                "invalid_checkpoint_signature",
                "checkpoint signature does not verify under the pinned key",
                Some(json!({ "file": "ledger/checkpoint.json", "key_id": key_id })),
            ));
        }
        if verify_ed25519(&pk, manifest_digest, &manifest_sig).is_err() {
            return Err(refuse(
                On::Authorship,
                "invalid_manifest_signature",
                "manifest.sig does not verify under the pinned key",
                Some(json!({ "file": "manifest.sig", "key_id": key_id })),
            ));
        }
        Ok(None)
    }

    /// Step 8 for `ua.evidence.bundle.v4`: verify `ledger/checkpoint.json`
    /// signature plus `attestation.dsse.json` (DSSE v1.0 PureEdDSA over raw
    /// PAE, canonical RFC 8785 JCS in-toto Statement v1, exact subject
    /// bijection, and predicate cross-check).
    ///
    /// Legacy `manifest.sig` is never consulted or substituted. Held-back
    /// exit-2 findings (`key_revoked`, `unsigned_checkpoint`, `unsigned_bundle`,
    /// `unknown_key`, `unanchored`, `unsupported_predicate_type`) are returned
    /// in `Ok(Some(stop))` so later integrity/tamper checks still run and can
    /// override exit 2 with exit 1.
    fn signatures_v4(
        &mut self,
        key_id: &str,
        checkpoint: Option<(&CheckpointFile, &str)>,
        manifest: &Manifest,
        manifest_bytes: &[u8],
        disk: &BTreeSet<String>,
    ) -> Step<Option<Stop>> {
        let key_id = key_id.trim();
        let key_offending = json!({ "key_id": key_id });
        let dsse_file = || file(ATTESTATION_DSSE_FILE);

        let top_level: Vec<&str> = disk.iter().map(String::as_str).collect();
        let dsse_bytes = match v4_authorship_file(&top_level) {
            V4AuthorshipFile::AttestationDsse { .. } => {
                let max_file = self.max_file;
                match self.read(ATTESTATION_DSSE_FILE, max_file) {
                    Ok(b) => Some(b),
                    Err(ReadErr::NotFound) => None,
                    Err(ReadErr::Symlink(m)) => {
                        return Err(integrity("symlink_not_allowed", m, dsse_file()));
                    }
                    Err(ReadErr::TooLarge(m)) => return Err(integrity("file_too_large", m, dsse_file())),
                    Err(ReadErr::NonRegular(m) | ReadErr::Io(m)) => {
                        return Err(refuse(On::Authorship, "invalid_attestation_envelope", m, dsse_file()));
                    }
                }
            }
            V4AuthorshipFile::Unsigned { .. } => None,
        };

        let Some(dsse_bytes) = dsse_bytes else {
            if self.trust.is_revoked(key_id) {
                return Ok(Some(cannot(
                    "key_revoked",
                    format!("key {key_id:?} is revoked by verifier trust"),
                    Some(key_offending),
                )));
            }
            if checkpoint.is_some_and(|(cp, _)| cp.signature.is_none()) {
                return Ok(Some(cannot(
                    "unsigned_checkpoint",
                    "ledger/checkpoint.json carries no signature",
                    file("ledger/checkpoint.json"),
                )));
            }
            if let Some((cp, cp_digest)) = checkpoint
                && let Some(raw_sig) = cp.signature.as_deref()
            {
                let cp_sig = signature_hex(raw_sig).map_err(|e| {
                    refuse(
                        On::Authorship,
                        "invalid_checkpoint_signature",
                        format!("checkpoint signature encoding: {e}"),
                        Some(json!({ "file": "ledger/checkpoint.json", "field": "signature" })),
                    )
                })?;
                if let Some(a) = &self.trust.anchor {
                    if a.key_id.trim() != key_id {
                        return Err(refuse(
                            On::Authorship,
                            "key_mismatch",
                            format!(
                                "pinned key id {:?} does not match bundle key id {key_id:?}",
                                a.key_id.trim()
                            ),
                            Some(json!({ "expected": a.key_id.trim(), "found": key_id })),
                        ));
                    }
                    if verify_ed25519(a.public_key.trim(), cp_digest, &cp_sig).is_err() {
                        return Err(refuse(
                            On::Authorship,
                            "invalid_checkpoint_signature",
                            "checkpoint signature does not verify under the pinned key",
                            Some(json!({ "file": "ledger/checkpoint.json", "key_id": key_id })),
                        ));
                    }
                } else if let Some(k) = self.trust.keys.iter().find(|k| k.key_id.trim() == key_id)
                    && verify_ed25519(k.public_key.trim(), cp_digest, &cp_sig).is_err()
                {
                    return Err(refuse(
                        On::Authorship,
                        "invalid_checkpoint_signature",
                        "checkpoint signature does not verify under the pinned key",
                        Some(json!({ "file": "ledger/checkpoint.json", "key_id": key_id })),
                    ));
                }
            }
            return Ok(Some(cannot(
                "unsigned_bundle",
                format!("{ATTESTATION_DSSE_FILE} is missing"),
                dsse_file(),
            )));
        };

        let verified = verify_dsse_envelope(&dsse_bytes, key_id, self.trust)
            .map_err(|f| refuse(On::Authorship, f.reason, f.detail, dsse_file()))?;
        self.v.warnings.extend(verified.warnings);

        let mut stmt_held_back: Option<Stop> = None;
        let expected_predicate = default_predicate_type_for_format(&manifest.format);
        match parse_and_verify_in_toto_statement(&verified.payload_bytes, expected_predicate) {
            Ok(stmt) => {
                verify_statement_binds_manifest(&stmt, manifest_bytes, &manifest.files)
                    .map_err(|f| refuse(On::Authorship, f.reason, f.detail, dsse_file()))?;
                if let Some((cp_file, _)) = checkpoint {
                    verify_predicate_matches_bundle(&stmt.predicate, manifest, cp_file)
                        .map_err(|f| refuse(On::Authorship, f.reason, f.detail, dsse_file()))?;
                }
            }
            Err(f) if f.exit_code == 2 => {
                stmt_held_back = Some(cannot(f.reason, f.detail, dsse_file()));
            }
            Err(f) => {
                return Err(refuse(On::Authorship, f.reason, f.detail, dsse_file()));
            }
        }

        // Verify `ledger/checkpoint.json` signature (unchanged `ua.evidence.checkpoint.v1`
        // ledger hash form) alongside the DSSE envelope.
        if let Some((cp, cp_digest)) = checkpoint
            && let Some(raw_sig) = cp.signature.as_deref()
        {
            let cp_sig = signature_hex(raw_sig).map_err(|e| {
                refuse(
                    On::Authorship,
                    "invalid_checkpoint_signature",
                    format!("checkpoint signature encoding: {e}"),
                    Some(json!({ "file": "ledger/checkpoint.json", "field": "signature" })),
                )
            })?;
            if let DsseAuthorship::Verified { .. } = &verified.authorship {
                let pk = if let Some(a) = &self.trust.anchor {
                    a.public_key.trim()
                } else {
                    self.trust
                        .keys
                        .iter()
                        .find(|k| k.key_id.trim() == key_id)
                        .map(|k| k.public_key.trim())
                        .unwrap_or("")
                };
                if verify_ed25519(pk, cp_digest, &cp_sig).is_err() {
                    return Err(refuse(
                        On::Authorship,
                        "invalid_checkpoint_signature",
                        "checkpoint signature does not verify under the pinned key",
                        Some(json!({ "file": "ledger/checkpoint.json", "key_id": key_id })),
                    ));
                }
            }
        }

        // Preserve v1–v3 held-back precedence: key_revoked -> unsigned_checkpoint
        // -> unknown_key / unanchored -> unsupported_predicate_type.
        if let DsseAuthorship::HeldBack { reason: "key_revoked", detail } = &verified.authorship {
            return Ok(Some(cannot("key_revoked", detail.clone(), Some(key_offending))));
        }
        if checkpoint.is_some_and(|(cp, _)| cp.signature.is_none()) {
            return Ok(Some(cannot(
                "unsigned_checkpoint",
                "ledger/checkpoint.json carries no signature",
                file("ledger/checkpoint.json"),
            )));
        }
        if let DsseAuthorship::HeldBack { reason, detail } = verified.authorship {
            return Ok(Some(cannot(reason, detail, Some(key_offending))));
        }
        if let Some(stop) = stmt_held_back {
            return Ok(Some(stop));
        }
        Ok(None)
    }

    fn check_anchor(
        &mut self,
        a: &GitCommitAnchor,
        commit: &[u8],
        cp_digest: &str,
        key_id: &str,
    ) -> Step<()> {
        let checked = check_git_anchor_with_egress(a, commit, cp_digest, self.egress)
            .map_err(|f| anchor_stop(f, true))?;
        let mut pinned = Vec::new();
        for line in &self.trust.git_anchor_keys {
            pinned.push(parse_ssh_ed25519_public_key(line).map_err(|e| {
                cannot("invalid_git_anchor_key", format!("invalid pinned git anchor key: {e}"), None)
            })?);
        }
        let fingerprint = ssh_fingerprint(&checked.signer_key);
        let key_pinned = pinned.contains(&checked.signer_key);
        let same = self.trust.checkpoint_key(key_id).map(|k| k == checked.signer_key);
        self.v.anchor_detail = Some(AnchorDetail {
            class: a.class.clone(),
            commit: a.commit.clone(),
            ref_name: a.ref_name.clone(),
            anchored_at: checked.anchored_at.clone(),
            committer_tz: checked.committer_tz.clone(),
            signer_key: fingerprint.clone(),
            key_pinned,
            same_key_as_checkpoint: same,
        });
        if pinned.is_empty() {
            self.v.anchor = Claim::new(
                Status::Unverified,
                format!(
                    "the commit verifies under the key it embeds ({fingerprint}); no git anchor key is pinned"
                ),
            );
            self.defer(cannot(
                "anchor_key_not_pinned",
                "the bundle carries an anchor but no git anchor key is pinned",
                Some(json!({ "signer_key": fingerprint })),
            ));
        } else if !key_pinned {
            return Err(refuse(
                On::Anchor,
                "anchor_key_mismatch",
                format!("anchor commit is signed by {fingerprint}, not a pinned git anchor key"),
                Some(json!({ "file": ANCHOR_COMMIT_FILE, "signer_key": fingerprint })),
            ));
        } else {
            let mut basis = format!(
                "commit {} on ref {:?} (recorded by the exporter, not checked offline) is signed by pinned git \
                 anchor key {fingerprint} and names this checkpoint's digest; anchored_at {} is the time the anchor \
                 signer asserted in the committer line, not independent evidence that the bundle existed before \
                 it (that needs the commit to have been published where third parties observed it)",
                a.commit, a.ref_name, checked.anchored_at
            );
            if same == Some(true) {
                basis.push_str(
                    "; the git anchor key is the checkpoint signing key, so the anchor adds nothing beyond \
                     authorship",
                );
                self.v.warnings.push(
                    "the git anchor key is the checkpoint signing key: one key compromise forges both the \
                     checkpoint and its anchor; use a distinct anchor key"
                        .into(),
                );
            }
            self.v.anchor = Claim::new(Status::Verified, basis);
        }
        Ok(())
    }

    /// Step 11: each row's shape, hash form and hash. Returns the number of
    /// rows whose hash was recomputed.
    fn check_rows(&mut self, manifest: &Manifest, events: &[Event], withheld: &Withheld) -> Step<u64> {
        let mut seen_hashed = false;
        let mut seen_v2 = false;
        let mut legacy = LegacyPrefixReport::default();
        let mut redacted = RedactedEventsReport::default();
        let mut stub_classes: BTreeMap<String, u64> = BTreeMap::new();
        let mut verified = 0u64;
        for ev in events {
            let pos = ev.pos();
            let at = Some(json!({ "seq": ev.seq, "org_seq": ev.org_seq }));
            if ev.redacted {
                let cross_org_ok =
                    manifest.class == Class::Org && manifest.org_id.as_deref() == Some(DEFAULT_ORG);
                let class_ok = ev.redacted_class.as_deref().is_some_and(|c| {
                    STUB_CLASSES.contains(&c) && (c != CLASS_CROSS_ORG_EVENTS || cross_org_ok)
                });
                let stripped = ev.channel == REDACTED_CHANNEL
                    && ev.payload.is_empty()
                    && ev.originator.is_none()
                    && ev.episode_id.is_none()
                    && ev.causal_parent_id.is_none()
                    && ev.dedupe_key.is_none();
                if !class_ok || !stripped {
                    return Err(integrity(
                        "invalid_redacted_event",
                        format!("redacted row at {pos:?} is not a well-formed stub"),
                        at,
                    ));
                }
                redacted.count += 1;
                if let Some(p) = pos {
                    redacted.seqs.push(p);
                }
                if let Some(c) = &ev.redacted_class {
                    *stub_classes.entry(c.clone()).or_insert(0) += 1;
                }
            } else if ev.redacted_class.is_some() {
                return Err(integrity(
                    "invalid_redacted_event",
                    "a row in clear must not set redacted_class",
                    at,
                ));
            }
            let Some(eh) = ev.entry_hash.as_deref() else {
                if seen_hashed {
                    return Err(integrity(
                        "unhashed_row_after_hashed",
                        format!("unhashed row at {pos:?} after hashed rows"),
                        at,
                    ));
                }
                legacy.count += 1;
                if legacy.first_seq.is_none() {
                    legacy.first_seq = pos;
                }
                legacy.last_seq = pos;
                continue;
            };
            seen_hashed = true;
            match ev.hash_v {
                2 => seen_v2 = true,
                1 if seen_v2 => {
                    return Err(integrity(
                        "hash_v_downgrade",
                        format!("row at {pos:?} uses hash_v 1 after a hash_v 2 row"),
                        at,
                    ));
                }
                1 => {}
                other => {
                    return Err(integrity("unsupported_hash_v", format!("unsupported hash_v {other}"), at));
                }
            }
            if ev.redacted {
                if eh.len() != 64 || !eh.bytes().all(|b| b.is_ascii_hexdigit()) {
                    return Err(integrity(
                        "invalid_redacted_event",
                        "a stub's entry_hash must be 64 hex",
                        at,
                    ));
                }
                continue;
            }
            let fields = RowFields {
                prev_hash: ev.prev_hash.as_deref(),
                ulid: &ev.ulid,
                channel: &ev.channel,
                payload: &ev.payload,
                originator: ev.originator.as_deref(),
                episode_id: ev.episode_id.as_deref(),
                causal_parent_id: ev.causal_parent_id.as_deref(),
                created_at: &ev.created_at,
                dedupe_key: ev.dedupe_key.as_deref(),
                org_id: &ev.org_id,
            };
            let Some(expected) = entry_hash(ev.hash_v, &fields) else {
                return Err(integrity("invalid_org_id", "a hash_v 2 row needs a non-empty org_id", at));
            };
            if !expected.eq_ignore_ascii_case(eh) {
                return Err(integrity(
                    "row_hash_mismatch",
                    format!("entry_hash mismatch at {pos:?} under hash_v {}", ev.hash_v),
                    at,
                ));
            }
            verified += 1;
        }
        count("unhashed_legacy_prefix", manifest.counts.unhashed_legacy_prefix, legacy.count as usize)?;
        count("redacted_events", manifest.counts.redacted_events, redacted.count as usize)?;
        for (class, n) in &stub_classes {
            if withheld.classes.get(class).copied().unwrap_or(0) < *n {
                return Err(integrity(
                    "withheld_count_mismatch",
                    format!("{n} stub(s) of class {class:?} are not all counted in withheld.json"),
                    Some(json!({ "file": "withheld.json", "class": class })),
                ));
            }
        }
        self.v.unhashed_legacy_prefix = legacy.count;
        self.v.redacted_events = redacted.count;
        self.v.unhashed_legacy_prefix_detail = legacy;
        self.v.redacted_events_detail = redacted;
        Ok(verified)
    }

    /// Step 11b (`ua.evidence.bundle.v4`): verify optional `ledger/merkle.json`
    /// (`ua.evidence.merkle.v1`) against the exact canonical JCS lines of
    /// `ledger/events.jsonl`, `manifest.merkle`, and any verifier-pinned prior
    /// Merkle head. Drops `"merkle_consistency"` from `verdict.not_checked`
    /// ONLY when a pinned prior Merkle head was supplied and verified.
    fn check_merkle(&mut self, manifest: &Manifest, files: &BTreeMap<String, Vec<u8>>) -> Step<()> {
        let Some(meta) = &manifest.merkle else {
            if !self.trust.pinned_merkle_heads.is_empty() {
                return Err(refuse(
                    On::Completeness,
                    "pinned_merkle_mismatch",
                    "verifier pinned a prior Merkle head, but this v4 bundle carries no ledger/merkle.json",
                    Some(json!({ "field": "merkle" })),
                ));
            }
            return Ok(());
        };

        let merkle_bytes = files.get(MERKLE_FILE).ok_or_else(|| {
            integrity(
                "missing_required_file",
                "manifest.merkle is set but ledger/merkle.json is not listed",
                file(MERKLE_FILE),
            )
        })?;
        let merkle_file: UaV4MerkleFile = parse_strict(merkle_bytes).map_err(|e| {
            integrity("invalid_merkle_file", format!("invalid {MERKLE_FILE}: {e}"), file(MERKLE_FILE))
        })?;

        let event_bytes = &files["ledger/events.jsonl"];
        let leaf_slices: Vec<&[u8]> = if event_bytes.is_empty() {
            Vec::new()
        } else {
            event_bytes.strip_suffix(b"\n").unwrap_or(event_bytes).split(|&b| b == b'\n').collect()
        };

        verify_merkle_file_against_leaf_bytes(&merkle_file, &leaf_slices, &self.trust.pinned_merkle_heads)
            .map_err(|err| {
                let on = match err {
                    MerkleError::PinnedMerkleMismatch(_) | MerkleError::ShortenedMerkleTree(_) => {
                        On::Completeness
                    }
                    _ => On::Integrity,
                };
                refuse(on, err.code(), err.to_string(), file(MERKLE_FILE))
            })?;

        if meta.file != MERKLE_FILE
            || meta.algorithm != merkle_file.algorithm
            || meta.leaf_canonicalization != merkle_file.leaf_canonicalization
            || meta.tree_size != merkle_file.tree_size
            || meta.root_hash != merkle_file.root_hash
            || meta.epoch_id != merkle_file.epoch_id
        {
            return Err(integrity(
                "merkle_metadata_mismatch",
                format!("manifest.merkle disagrees with {MERKLE_FILE}"),
                Some(json!({ "file": MERKLE_FILE, "field": "merkle" })),
            ));
        }

        if !self.trust.pinned_merkle_heads.is_empty() {
            self.v.not_checked.retain(|s| s != "merkle_consistency");
        }
        Ok(())
    }

    fn check_hub_chain(&mut self, cp: &Checkpoint, events: &[Event]) -> Step<()> {
        let cp_seq = cp.seq.unwrap_or_default();
        let cp_hash = cp.hash.as_deref().unwrap_or_default();
        if events.is_empty() {
            return Err(refuse_both(
                On::Completeness,
                "checkpoint_head_mismatch",
                format!("hub checkpoint names seq {cp_seq} but the bundle has no rows"),
                Some(json!({ "expected_seq": cp_seq })),
            ));
        }
        let mut seen = BTreeSet::new();
        let mut seqs = Vec::with_capacity(events.len());
        for (idx, ev) in events.iter().enumerate() {
            let Some(seq) = ev.seq else {
                return Err(integrity(
                    "invalid_sequence_field",
                    format!("row {idx} has no seq"),
                    Some(json!({ "index": idx })),
                ));
            };
            if ev.org_seq.is_some() {
                return Err(integrity(
                    "invalid_sequence_field",
                    "a hub row must not carry org_seq",
                    seq_at(seq),
                ));
            }
            if !seen.insert(seq) {
                return Err(refuse_both(
                    On::Completeness,
                    "sequence_duplicate",
                    format!("duplicate seq {seq}"),
                    seq_at(seq),
                ));
            }
            if let Some(&prev) = seqs.last()
                && seq < prev
            {
                return Err(refuse_both(
                    On::Completeness,
                    "sequence_out_of_order",
                    format!("seq {seq} after {prev}"),
                    Some(json!({ "seq": seq, "prev_seq": prev })),
                ));
            }
            seqs.push(seq);
        }
        for i in 1..events.len() {
            let (prev, ev) = (&events[i - 1], &events[i]);
            let (ps, s) = (seqs[i - 1], seqs[i]);
            if s != ps + 1 {
                return Err(refuse_both(
                    On::Completeness,
                    "sequence_gap",
                    format!("missing seq {} between {ps} and {s}", ps + 1),
                    Some(json!({ "expected_seq": ps + 1, "found_seq": s })),
                ));
            }
            match prev.entry_hash.as_deref() {
                Some(peh) => {
                    if !ev.prev_hash.as_deref().is_some_and(|p| p.eq_ignore_ascii_case(peh)) {
                        return Err(integrity(
                            "chain_broken",
                            format!("prev_hash of seq {s} is not the entry_hash of seq {ps}"),
                            seq_at(s),
                        ));
                    }
                }
                None => {
                    if ev.entry_hash.is_some()
                        && !ev.prev_hash.as_deref().is_some_and(|p| p.eq_ignore_ascii_case(GENESIS))
                    {
                        return Err(integrity(
                            "chain_broken",
                            format!("first hashed row seq {s} does not link to GENESIS"),
                            seq_at(s),
                        ));
                    }
                }
            }
        }
        let first = &events[0];
        let first_seq = seqs[0];
        let last = events.last().expect("non-empty");
        let last_seq = *seqs.last().expect("non-empty");
        if last_seq != cp_seq || !last.entry_hash.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(cp_hash))
        {
            return Err(refuse_both(
                On::Completeness,
                "checkpoint_head_mismatch",
                format!("the last row (seq {last_seq}) is not the checkpoint head (seq {cp_seq})"),
                Some(json!({ "expected_seq": cp_seq, "found_seq": last_seq })),
            ));
        }
        let pin = self.trust.pinned_hub.as_ref();
        if let Some(p) = pin
            && p.seq > cp_seq
        {
            return Err(refuse(
                On::Completeness,
                "shortened_range",
                format!("the bundle ends at seq {cp_seq}, before pinned seq {}", p.seq),
                Some(json!({ "pinned_seq": p.seq, "checkpoint_seq": cp_seq })),
            ));
        }
        let pin_matches = |p: &PinnedHub| {
            events
                .iter()
                .find(|e| e.seq == Some(p.seq))
                .and_then(|e| e.entry_hash.as_deref())
                .is_some_and(|h| h.eq_ignore_ascii_case(&p.hash))
        };
        let mismatch = |p: &PinnedHub| {
            refuse(
                On::Completeness,
                "pinned_checkpoint_mismatch",
                format!("the row at pinned seq {} does not have the pinned hash", p.seq),
                seq_at(p.seq),
            )
        };
        if first_seq == 1 {
            if let Some(fh) = events.iter().find(|e| e.entry_hash.is_some())
                && !fh.prev_hash.as_deref().is_some_and(|p| p.eq_ignore_ascii_case(GENESIS))
            {
                return Err(integrity("chain_broken", "the first hashed row does not link to GENESIS", None));
            }
            if let Some(p) = pin
                && !pin_matches(p)
            {
                return Err(mismatch(p));
            }
            self.v.completeness = Claim::new(
                Status::Verified,
                format!(
                    "every seq 1..={cp_seq} once, in order, chained from GENESIS (truncation after the head is not detectable)"
                ),
            );
        } else if let Some(p) = pin {
            if p.seq < first_seq - 1 {
                return Err(refuse(
                    On::Completeness,
                    "sequence_gap",
                    format!(
                        "missing seq {} between pinned seq {} and the first row {first_seq}",
                        p.seq + 1,
                        p.seq
                    ),
                    Some(json!({ "expected_seq": p.seq + 1, "found_seq": first_seq })),
                ));
            }
            if p.seq == first_seq - 1 {
                if !first.prev_hash.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(&p.hash)) {
                    return Err(refuse_both(
                        On::Completeness,
                        "chain_broken",
                        format!("the first row does not chain from pinned seq {}", p.seq),
                        Some(json!({ "seq": first_seq, "pinned_seq": p.seq })),
                    ));
                }
                self.v.completeness = Claim::new(
                    Status::Verified,
                    format!(
                        "every seq {first_seq}..={cp_seq} once, in order, chained from pinned seq {}",
                        p.seq
                    ),
                );
            } else {
                if !pin_matches(p) {
                    return Err(mismatch(p));
                }
                self.incremental_hub(first_seq);
            }
        } else {
            self.incremental_hub(first_seq);
        }
        Ok(())
    }

    fn incremental_hub(&mut self, first_seq: i64) {
        self.v.completeness = Claim::new(
            Status::Unverified,
            format!(
                "the bundle starts at seq {first_seq} with no pinned checkpoint at seq {}",
                first_seq - 1
            ),
        );
        self.defer(cannot(
            "missing_pinned_checkpoint",
            format!("pin the checkpoint at seq {} to verify an incremental hub bundle", first_seq - 1),
            Some(json!({ "first_seq": first_seq })),
        ));
    }

    fn check_org_chain(&mut self, cp: &Checkpoint, events: &[Event]) -> Step<()> {
        let org = cp.org_id.as_deref().unwrap_or_default();
        let from = cp.global_from_hash.as_deref().unwrap_or_default();
        let want_count = cp.org_row_count.unwrap_or_default();
        let want_chain = cp.org_chain_hash.as_deref().unwrap_or_default();
        let mut seen = BTreeSet::new();
        let mut seqs = Vec::with_capacity(events.len());
        for (idx, ev) in events.iter().enumerate() {
            if ev.seq.is_some() {
                return Err(integrity(
                    "org_scope_violation",
                    format!("org row {idx} carries a global seq"),
                    Some(json!({ "index": idx })),
                ));
            }
            let Some(s) = ev.org_seq else {
                return Err(integrity(
                    "invalid_sequence_field",
                    format!("org row {idx} has no org_seq"),
                    Some(json!({ "index": idx })),
                ));
            };
            if ev.org_id != org {
                return Err(integrity(
                    "org_scope_violation",
                    format!("an org bundle for {org:?} holds a row of {:?}", ev.org_id),
                    Some(json!({ "org_seq": s, "found_org_id": ev.org_id })),
                ));
            }
            if !seen.insert(s) {
                return Err(refuse(
                    On::Completeness,
                    "sequence_duplicate",
                    format!("duplicate org_seq {s}"),
                    Some(json!({ "org_seq": s })),
                ));
            }
            if let Some(&p) = seqs.last()
                && s < p
            {
                return Err(refuse(
                    On::Completeness,
                    "sequence_out_of_order",
                    format!("org_seq {s} after {p}"),
                    Some(json!({ "org_seq": s, "prev_org_seq": p })),
                ));
            }
            seqs.push(s);
        }
        for w in seqs.windows(2) {
            if w[1] != w[0] + 1 {
                return Err(refuse(
                    On::Completeness,
                    "sequence_gap",
                    format!("missing org_seq {} between {} and {}", w[0] + 1, w[0], w[1]),
                    Some(json!({ "expected_org_seq": w[0] + 1, "found_org_seq": w[1] })),
                ));
            }
        }
        if !from.eq_ignore_ascii_case(GENESIS) {
            if let Some(&l) = seqs.last()
                && l != want_count
            {
                return Err(refuse(
                    On::Completeness,
                    "org_row_count_mismatch",
                    format!("the last org_seq {l} is not the checkpoint's org_row_count {want_count}"),
                    Some(json!({ "expected_org_row_count": want_count, "last_org_seq": l })),
                ));
            }
            self.v.completeness = Claim::new(
                Status::Unverified,
                "an incremental org bundle needs its previous checkpoint pinned",
            );
            self.defer(cannot(
                "missing_pinned_checkpoint",
                "an incremental org bundle needs the previous checkpoint to refold org_chain_hash",
                Some(json!({ "global_from_hash": from })),
            ));
            return Ok(());
        }
        let mut chain = String::new();
        for (idx, (ev, &s)) in events.iter().zip(&seqs).enumerate() {
            let want = 1 + idx as i64;
            if s != want {
                return Err(refuse(
                    On::Completeness,
                    "sequence_gap",
                    format!("expected org_seq {want}, found {s}"),
                    Some(json!({ "expected_org_seq": want, "found_org_seq": s })),
                ));
            }
            if let Some(eh) = ev.entry_hash.as_deref() {
                chain = org_chain_fold(&chain, eh);
            }
        }
        let total = events.len() as i64;
        if total != want_count {
            return Err(refuse(
                On::Completeness,
                "org_row_count_mismatch",
                format!("the checkpoint claims org_row_count {want_count}, the bundle covers {total}"),
                Some(json!({ "expected_org_row_count": want_count, "actual_org_row_count": total })),
            ));
        }
        let fin = if want_count == 0 { sha256_hex(b"") } else { chain };
        if !fin.eq_ignore_ascii_case(want_chain) {
            return Err(refuse(
                On::Completeness,
                "org_chain_hash_mismatch",
                format!("refolded org_chain_hash {fin} disagrees with the signed {want_chain}"),
                Some(json!({ "expected": want_chain, "computed": fin })),
            ));
        }
        self.v.completeness = Claim::new(
            Status::Unverified,
            "org rows 1..=N refold to the signed org_chain_hash; completeness against the global chain needs a \
             hub cross-check (extended)",
        );
        Ok(())
    }

    /// Refuse present-vs-present `run_id` / `attempt` contradictions (`#3475`)
    /// across:
    /// 1. `artifacts/index.json` entries vs their hash-verified
    ///    `agent.deliverable.revised` event and v5 `recorded_*` bindings;
    /// 2. `approvals/<id>.json` receipts vs their hash-verified
    ///    `agent.dispatch.transition` event citing `approval_id`;
    /// 3. `approvals/<id>.json` receipts vs the `artifacts/index.json` entries
    ///    listed in `receipt.covers`.
    ///
    /// Missing on either side is never a contradiction (legacy/unbound bundles
    /// stay incomplete rather than failing with a tamper verdict).
    fn check_attempt_contradictions(
        &mut self,
        manifest: &Manifest,
        events: &[Event],
        artifacts: &[ArtifactEntry],
        receipts: &BTreeMap<i64, Receipt>,
    ) -> Step<()> {
        fn non_empty(s: Option<&str>) -> Option<&str> {
            s.map(str::trim).filter(|v| !v.is_empty())
        }
        let check_receipt_bindings = |aid: i64,
                                      source_label: &str,
                                      r_run: Option<&str>,
                                      r_att: Option<i64>,
                                      bindings: &[(Option<&str>, Option<i64>)]|
         -> Step<()> {
            if let Some(rr) = r_run {
                let mut seen_runs: Vec<&str> = bindings.iter().filter_map(|(r, _)| *r).collect();
                seen_runs.sort_unstable();
                seen_runs.dedup();
                if !seen_runs.is_empty() && !seen_runs.contains(&rr) {
                    return Err(refuse_both(
                        On::Receipts,
                        "receipt_attempt_contradiction",
                        format!(
                            "approvals/{aid}.json: run_id {rr:?} contradicts {source_label} run_id(s) \
                             {seen_runs:?}"
                        ),
                        Some(json!({
                            "approval_id": aid,
                            "source": source_label,
                            "field": "run_id",
                            "receipt_run_id": rr,
                            "observed_run_ids": seen_runs,
                        })),
                    ));
                }
            }
            if let Some(ra) = r_att {
                let mut seen_atts: Vec<i64> = bindings.iter().filter_map(|(_, a)| *a).collect();
                seen_atts.sort_unstable();
                seen_atts.dedup();
                if !seen_atts.is_empty() && !seen_atts.contains(&ra) {
                    return Err(refuse_both(
                        On::Receipts,
                        "receipt_attempt_contradiction",
                        format!(
                            "approvals/{aid}.json: attempt {ra} contradicts {source_label} attempt(s) \
                             {seen_atts:?}"
                        ),
                        Some(json!({
                            "approval_id": aid,
                            "source": source_label,
                            "field": "attempt",
                            "receipt_attempt": ra,
                            "observed_attempts": seen_atts,
                        })),
                    ));
                }
            }
            if let (Some(rr), Some(ra)) = (r_run, r_att) {
                let non_empty_bindings: Vec<(Option<&str>, Option<i64>)> =
                    bindings.iter().copied().filter(|(r, a)| r.is_some() || a.is_some()).collect();
                if !non_empty_bindings.is_empty()
                    && !non_empty_bindings
                        .iter()
                        .any(|(br, ba)| br.is_none_or(|x| x == rr) && ba.is_none_or(|x| x == ra))
                {
                    let observed: Vec<Value> = non_empty_bindings
                        .iter()
                        .map(|(br, ba)| json!({ "run_id": br, "attempt": ba }))
                        .collect();
                    return Err(refuse_both(
                        On::Receipts,
                        "receipt_attempt_contradiction",
                        format!(
                            "approvals/{aid}.json: (run_id={rr:?}, attempt={ra}) matches no compatible \
                             {source_label} binding ({observed:?})"
                        ),
                        Some(json!({
                            "approval_id": aid,
                            "source": source_label,
                            "field": "run_id_attempt_pair",
                            "receipt_run_id": rr,
                            "receipt_attempt": ra,
                            "observed_bindings": observed,
                        })),
                    ));
                }
            }
            Ok(())
        };
        let event_in_org = |ev_org: &str, row_org: &str| {
            ev_org == row_org || (row_org != DEFAULT_ORG && ev_org == DEFAULT_ORG)
        };

        struct EventBinding {
            org_id: String,
            run_id: Option<String>,
            attempt: Option<i64>,
        }

        struct ResolvedBinding {
            raw_aid: Option<i64>,
            run_id: Option<String>,
            attempt: Option<i64>,
        }

        let mut revised_by_id: HashMap<i64, Vec<EventBinding>> = HashMap::new();
        let mut transitions_by_aid: HashMap<i64, Vec<EventBinding>> = HashMap::new();
        let mut resolved_by_hash: HashMap<String, ResolvedBinding> = HashMap::new();

        for ev in events.iter().filter(|e| e.hash_verified()) {
            let Ok(p) = parse_strict_json(&ev.payload) else { continue };
            let ev_run = p
                .get("run_id")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string);
            let ev_att = p.get("attempt").and_then(Value::as_i64);
            match ev.channel.as_str() {
                "agent.deliverable.revised" => {
                    if let Some(rid) = p.get("revision_id").and_then(Value::as_i64) {
                        revised_by_id.entry(rid).or_default().push(EventBinding {
                            org_id: ev.org_id.clone(),
                            run_id: ev_run,
                            attempt: ev_att,
                        });
                    }
                }
                "agent.dispatch.transition" => {
                    if let Some(aid) = p.get("approval_id").and_then(Value::as_i64) {
                        transitions_by_aid.entry(aid).or_default().push(EventBinding {
                            org_id: ev.org_id.clone(),
                            run_id: ev_run,
                            attempt: ev_att,
                        });
                    }
                }
                "agent.approval.resolved" => {
                    if let Some(h) = ev.entry_hash.as_deref() {
                        let raw_aid = p.get("approval_id").and_then(Value::as_i64);
                        resolved_by_hash.insert(
                            h.to_ascii_lowercase(),
                            ResolvedBinding { raw_aid, run_id: ev_run, attempt: ev_att },
                        );
                    }
                }
                _ => {}
            }
        }

        let mut fail_artifact =
            |art: &ArtifactEntry, field: &str, detail: String, offending: Value| -> Stop {
                let full = format!("artifacts/index.json ({} rev {}): {detail}", art.id, art.revision);
                if let Some(c) = &mut self.v.artifacts {
                    *c = Claim::new(Status::Refused, full.clone());
                }
                refuse(
                    On::Integrity,
                    "artifact_attempt_contradiction",
                    full,
                    Some(json!({
                        "artifact_id": art.id,
                        "revision": art.revision,
                        "revision_id": art.revision_id,
                        "field": field,
                        "contradiction": offending,
                    })),
                )
            };

        for art in artifacts {
            let art_run = non_empty(art.run_id.as_deref());
            let art_att = art.attempt;
            let rec_run = non_empty(art.recorded_run_id.as_deref());
            let rec_att = art.recorded_attempt;

            // 1a. Artifact `run_id` / `attempt` vs its own v5 `recorded_*` binding.
            if let (Some(a), Some(r)) = (art_run, rec_run)
                && a != r
            {
                return Err(fail_artifact(
                    art,
                    "run_id",
                    format!("run_id {a:?} contradicts recorded_run_id {r:?}"),
                    json!({ "artifact_run_id": a, "recorded_run_id": r }),
                ));
            }
            if let (Some(a), Some(r)) = (art_att, rec_att)
                && a != r
            {
                return Err(fail_artifact(
                    art,
                    "attempt",
                    format!("attempt {a} contradicts recorded_attempt {r}"),
                    json!({ "artifact_attempt": a, "recorded_attempt": r }),
                ));
            }

            // 1b. Artifact vs ALL matching-org hash-verified
            // `agent.deliverable.revised` events (same coverage as exporter
            // and `attempt_trace`).
            if let Some(revs) = revised_by_id.get(&art.revision_id) {
                for rev in revs.iter().filter(|rev| match manifest.class {
                    Class::Hub => true,
                    Class::Org => manifest.org_id.as_deref().is_some_and(|o| event_in_org(&rev.org_id, o)),
                }) {
                    let ev_run = non_empty(rev.run_id.as_deref());
                    let ev_att = rev.attempt;
                    if let (Some(a), Some(e)) = (art_run, ev_run)
                        && a != e
                    {
                        return Err(fail_artifact(
                            art,
                            "run_id",
                            format!(
                                "run_id {a:?} contradicts hash-verified agent.deliverable.revised run_id {e:?}"
                            ),
                            json!({ "artifact_run_id": a, "event_run_id": e }),
                        ));
                    }
                    if let (Some(a), Some(e)) = (art_att, ev_att)
                        && a != e
                    {
                        return Err(fail_artifact(
                            art,
                            "attempt",
                            format!(
                                "attempt {a} contradicts hash-verified agent.deliverable.revised attempt {e}"
                            ),
                            json!({ "artifact_attempt": a, "event_attempt": e }),
                        ));
                    }
                    if let (Some(r), Some(e)) = (rec_run, ev_run)
                        && r != e
                    {
                        return Err(fail_artifact(
                            art,
                            "recorded_run_id",
                            format!(
                                "recorded_run_id {r:?} contradicts hash-verified agent.deliverable.revised run_id {e:?}"
                            ),
                            json!({ "recorded_run_id": r, "event_run_id": e }),
                        ));
                    }
                    if let (Some(r), Some(e)) = (rec_att, ev_att)
                        && r != e
                    {
                        return Err(fail_artifact(
                            art,
                            "recorded_attempt",
                            format!(
                                "recorded_attempt {r} contradicts hash-verified agent.deliverable.revised attempt {e}"
                            ),
                            json!({ "recorded_attempt": r, "event_attempt": e }),
                        ));
                    }
                }
            }
        }

        // Index artifacts by `(id, revision)` for covered-artifact cross-check.
        let artifact_by_key: HashMap<(&str, i64), &ArtifactEntry> =
            artifacts.iter().map(|a| ((a.id.as_str(), a.revision), a)).collect();

        for (&aid, r) in receipts {
            let r_run = non_empty(r.run_id.as_deref());
            let r_att = r.attempt;
            let resolved = resolved_by_hash.get(&r.ledger.hash.to_ascii_lowercase());
            let raw_aid = resolved
                .and_then(|res| res.raw_aid)
                .or_else(|| if manifest.class == Class::Hub { Some(aid) } else { None });

            // 2a. Receipt vs its own hash-verified `agent.approval.resolved` payload (when present).
            if let Some(res) = resolved {
                if let (Some(rr), Some(er)) = (r_run, non_empty(res.run_id.as_deref()))
                    && rr != er
                {
                    return Err(refuse_both(
                        On::Receipts,
                        "receipt_attempt_contradiction",
                        format!(
                            "approvals/{aid}.json: run_id {rr:?} contradicts hash-verified \
                             agent.approval.resolved run_id {er:?}"
                        ),
                        Some(json!({
                            "approval_id": aid,
                            "field": "run_id",
                            "receipt_run_id": rr,
                            "event_run_id": er,
                        })),
                    ));
                }
                if let (Some(ra), Some(ea)) = (r_att, res.attempt)
                    && ra != ea
                {
                    return Err(refuse_both(
                        On::Receipts,
                        "receipt_attempt_contradiction",
                        format!(
                            "approvals/{aid}.json: attempt {ra} contradicts hash-verified \
                             agent.approval.resolved attempt {ea}"
                        ),
                        Some(json!({
                            "approval_id": aid,
                            "field": "attempt",
                            "receipt_attempt": ra,
                            "event_attempt": ea,
                        })),
                    ));
                }
            }

            // 2b. Receipt vs hash-verified `agent.dispatch.transition` citing `approval_id`.
            // Membership + pair compatibility (`#3475` R5): a receipt matching any
            // observed transition binding passes, while a fabricated value (matching
            // none) or cross-pair splice `(A, 2)` beside `(A, 1)` and `(B, 2)` refuses.
            if let Some(raw) = raw_aid
                && let Some(trs) = transitions_by_aid.get(&raw)
            {
                let tr_bindings: Vec<(Option<&str>, Option<i64>)> = trs
                    .iter()
                    .filter(|t| event_in_org(&t.org_id, &r.org_id))
                    .map(|t| (non_empty(t.run_id.as_deref()), t.attempt))
                    .collect();
                check_receipt_bindings(
                    aid,
                    "hash-verified agent.dispatch.transition",
                    r_run,
                    r_att,
                    &tr_bindings,
                )?;
            }

            // 3. Receipt vs covered artifact(s) in `artifacts/index.json` (and their
            //    recorded/revised bindings). Membership + pair compatibility (`#3475` R5):
            //    a multi-cover receipt matching one covered artifact's binding passes,
            //    while a fabricated value or cross-artifact `(run_id, attempt)` splice refuses.
            let mut cov_bindings: Vec<(Option<&str>, Option<i64>)> = Vec::new();
            for cov in &r.covers {
                let Some(art) = artifact_by_key
                    .get(&(cov.id.as_str(), cov.revision))
                    .copied()
                    .filter(|a| a.sha256.eq_ignore_ascii_case(&cov.sha256))
                else {
                    continue;
                };
                let base_run =
                    non_empty(art.run_id.as_deref()).or_else(|| non_empty(art.recorded_run_id.as_deref()));
                let base_att = art.attempt.or(art.recorded_attempt);
                let matching_revs: Vec<&EventBinding> = revised_by_id
                    .get(&art.revision_id)
                    .map(|revs| revs.iter().filter(|rev| event_in_org(&rev.org_id, &r.org_id)).collect())
                    .unwrap_or_default();
                if matching_revs.is_empty() {
                    if base_run.is_some() || base_att.is_some() {
                        cov_bindings.push((base_run, base_att));
                    }
                } else {
                    for rev in matching_revs {
                        let eff_run = base_run.or_else(|| non_empty(rev.run_id.as_deref()));
                        let eff_att = base_att.or(rev.attempt);
                        if eff_run.is_some() || eff_att.is_some() {
                            cov_bindings.push((eff_run, eff_att));
                        }
                    }
                }
            }
            if !cov_bindings.is_empty() {
                check_receipt_bindings(aid, "covered artifact", r_run, r_att, &cov_bindings)?;
            }
        }
        Ok(())
    }

    fn check_receipts(
        &mut self,
        manifest: &Manifest,
        events: &[Event],
        receipts: &BTreeMap<i64, Receipt>,
        withheld: &Withheld,
        revisions: &[PolicyRevision],
    ) -> Step<()> {
        let class = manifest.class;
        let v2 = matches!(
            manifest.format.as_str(),
            BUNDLE_FORMAT_V2 | BUNDLE_FORMAT_V3 | BUNDLE_FORMAT_V4 | BUNDLE_FORMAT_V5
        );
        let mut payloads: HashMap<usize, Value> = HashMap::new();
        let mut resolved: BTreeMap<i64, Vec<usize>> = BTreeMap::new();
        let mut requested: BTreeMap<i64, usize> = BTreeMap::new();
        for (idx, ev) in events.iter().enumerate() {
            if !ev.hash_verified() || !ev.channel.starts_with("agent.approval.") {
                continue;
            }
            let Ok(p) = parse_strict_json(&ev.payload) else {
                return Err(integrity(
                    "invalid_approval_payload",
                    format!("{} event's payload is not strict JSON", ev.channel),
                    Some(json!({ "seq": ev.seq, "org_seq": ev.org_seq })),
                ));
            };
            match ev.channel.as_str() {
                "agent.approval.resolved" => {
                    let Some(aid) = p.get("approval_id").and_then(Value::as_i64) else {
                        return Err(integrity(
                            "cross_link_missing_receipt",
                            "agent.approval.resolved carries no approval_id",
                            Some(json!({ "seq": ev.seq, "org_seq": ev.org_seq })),
                        ));
                    };
                    resolved.entry(aid).or_default().push(idx);
                }
                "agent.approval.requested" => {
                    let Some((aid, _)) = requested_id(&p) else { continue };
                    requested.insert(aid, idx);
                }
                _ => continue,
            }
            payloads.insert(idx, p);
        }
        let latest: BTreeMap<i64, usize> =
            resolved.iter().filter_map(|(a, v)| v.last().map(|i| (*a, *i))).collect();
        let latest_by_org_seq: HashMap<i64, (i64, usize)> =
            latest.iter().filter_map(|(a, i)| events[*i].org_seq.map(|os| (os, (*a, *i)))).collect();

        let withheld_default = withheld.classes.get(CLASS_APPROVALS_IN_DEFAULT_LEDGER).copied().unwrap_or(0);
        let mut legacy_default_count = 0usize;
        let mut matched: BTreeSet<i64> = BTreeSet::new();
        let mut receipt_for: HashMap<i64, &Receipt> = HashMap::new();
        for (&aid, r) in receipts {
            let bad = |reason: &str, detail: String, field: &str| {
                refuse(
                    On::Receipts,
                    reason,
                    format!("approvals/{aid}.json: {detail}"),
                    Some(json!({ "approval_id": aid, "field": field })),
                )
            };
            let hit = match class {
                Class::Hub => latest.get(&aid).map(|i| (aid, *i)),
                Class::Org => r.ledger.org_seq.and_then(|os| latest_by_org_seq.get(&os).copied()),
            };
            let Some((raw, idx)) = hit else {
                return Err(refuse(
                    On::Receipts,
                    "cross_link_missing_event",
                    format!("approvals/{aid}.json has no agent.approval.resolved event in the bundle"),
                    Some(json!({ "approval_id": aid })),
                ));
            };
            if !matched.insert(raw) {
                return Err(bad(
                    "cross_link_duplicate_receipt",
                    "binds an event another receipt binds".into(),
                    "ledger",
                ));
            }
            receipt_for.insert(raw, r);
            let ev = &events[idx];
            let p = &payloads[&idx];
            if let Some(o) = manifest.org_id.as_deref()
                && r.org_id != o
            {
                return Err(refuse(
                    On::Receipts,
                    "org_scope_violation",
                    format!("receipt {aid} carries org_id {:?}, the bundle is {o:?}", r.org_id),
                    Some(json!({ "approval_id": aid, "org_id": r.org_id })),
                ));
            }
            let rid = r
                .compute_receipt_id_for_format(&manifest.format)
                .map_err(|e| bad("receipt_id_mismatch", e, "receipt_id"))?;
            if !r.receipt_id.eq_ignore_ascii_case(&rid) {
                return Err(bad("receipt_id_mismatch", format!("receipt_id is not {rid}"), "receipt_id"));
            }
            let pointer_ok = match class {
                Class::Hub => r.ledger.seq == ev.seq && r.ledger.org_seq.is_none(),
                Class::Org => r.ledger.org_seq == ev.org_seq && r.ledger.seq.is_none(),
            };
            let hash_ok = ev.entry_hash.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(&r.ledger.hash));
            if !pointer_ok || !hash_ok {
                return Err(refuse(
                    On::Receipts,
                    "cross_link_hash_mismatch",
                    format!("approvals/{aid}.json ledger reference does not name its resolved event"),
                    Some(json!({ "approval_id": aid, "seq": ev.seq, "org_seq": ev.org_seq })),
                ));
            }
            match p.get("payload_sha256").or_else(|| p.get("action_digest")).and_then(Value::as_str) {
                Some(d) if d.eq_ignore_ascii_case(&r.action_digest) => {}
                Some(d) => {
                    return Err(bad(
                        "receipt_action_digest_mismatch",
                        format!("action_digest is not the event's {d}"),
                        "action_digest",
                    ));
                }
                None => {
                    return Err(bad(
                        "receipt_action_digest_missing",
                        "the resolved event carries no payload_sha256 or action_digest".into(),
                        "action_digest",
                    ));
                }
            }
            let mismatch = |field: &str, detail: String| bad("receipt_event_mismatch", detail, field);
            if p.get("tool").and_then(Value::as_str) != Some(r.tool.as_str()) {
                return Err(mismatch("tool", "tool disagrees with the resolved event".into()));
            }
            if p.get("decision").and_then(Value::as_str).map(normalize_decision).as_deref()
                != Some(r.decision.as_str())
            {
                return Err(mismatch("decision", "decision disagrees with the resolved event".into()));
            }
            if p.get("transport").and_then(Value::as_str) != r.resolver.transport.as_deref() {
                return Err(mismatch(
                    "resolver.transport",
                    "transport disagrees with the resolved event".into(),
                ));
            }
            let ev_exp = p.get("expires_at").and_then(Value::as_str).map(normalize_ts_utc);
            if ev_exp != r.expires_at.as_deref().map(normalize_ts_utc) {
                return Err(mismatch("expires_at", "expires_at disagrees with the resolved event".into()));
            }
            if !is_strict_rfc3339(&r.decided_at)
                || !is_strict_rfc3339(&ev.created_at)
                || !same_instant(&r.decided_at, &ev.created_at)
            {
                return Err(bad(
                    "receipt_decided_at_out_of_range",
                    "decided_at must be RFC 3339 and equal the resolved event's created_at".into(),
                    "decided_at",
                ));
            }
            let legacy_resolved = r.org_id != DEFAULT_ORG && ev.org_id == DEFAULT_ORG;
            let placeholder = r.resolver.label == LABEL_PLACEHOLDER || r.requester.label == LABEL_PLACEHOLDER;
            if placeholder && (class != Class::Hub || !legacy_resolved) {
                return Err(bad(
                    "receipt_label_placeholder",
                    "a label placeholder appears outside a hub bundle's pre-migration non-default organization receipt"
                        .into(),
                    "resolver",
                ));
            }
            match p.get("resolved_by") {
                Some(Value::String(l)) if labels_equal(l, &r.resolver.label) => {}
                Some(Value::String(_)) => {
                    return Err(mismatch(
                        "resolver.label",
                        "resolver label disagrees with resolved_by".into(),
                    ));
                }
                None | Some(Value::Null) => {}
                Some(_) => return Err(mismatch("resolver.label", "resolved_by is not a label".into())),
            }
            let req_payload = requested.get(&raw).and_then(|i| payloads.get(i));
            if let Some(l) = req_payload.and_then(|q| q.get("requested_by")).and_then(Value::as_str)
                && !labels_equal(l, &r.requester.label)
            {
                return Err(mismatch(
                    "requester.label",
                    "requester label disagrees with requested_by".into(),
                ));
            }
            if !v2 {
                if let Some(field) = r.v2_only_field() {
                    return Err(bad(
                        "receipt_format_mismatch",
                        format!("carries {field}, which bundle format v1 does not define"),
                        field,
                    ));
                }
            } else {
                self.check_v2_receipt(class, events, r, ev, p, req_payload, &mut legacy_default_count, &bad)?;
            }
            if let Some(computed) = resolver_is_requester(r)
                && computed != r.resolver_is_requester
            {
                return Err(mismatch(
                    "resolver_is_requester",
                    "resolver_is_requester disagrees with the pairs or labels".into(),
                ));
            }
            if r.decision == "approved" && (r.resolver.kind != "human" || r.resolver.label.trim().is_empty())
            {
                return Err(bad(
                    "receipt_resolver_not_human",
                    "an approve needs resolver kind \"human\" with a label".into(),
                    "resolver",
                ));
            }
        }
        if (legacy_default_count as u64) > withheld_default {
            return Err(refuse(
                On::Receipts,
                "receipt_event_mismatch",
                format!(
                    "{legacy_default_count} receipt(s) claim requester_pair_source \"legacy_default\", \
                     exceeding withheld.classes[{CLASS_APPROVALS_IN_DEFAULT_LEDGER:?}] ({withheld_default})"
                ),
                Some(json!({
                    "field": "requester_pair_source",
                    "legacy_default_receipts": legacy_default_count,
                    "withheld_default": withheld_default,
                })),
            ));
        }
        for (raw, idx) in &latest {
            if !matched.contains(raw) {
                let ev = &events[*idx];
                return Err(refuse(
                    On::Receipts,
                    "cross_link_missing_receipt",
                    format!("approval {raw} has a resolved event but no receipt"),
                    Some(json!({ "approval_id": raw, "seq": ev.seq, "org_seq": ev.org_seq })),
                ));
            }
        }
        let reusable_ids = reusable_approval_ids(events);
        let timeline = PolicyTimeline::build(events, revisions);
        let mut approves = 0usize;
        let mut owner_self_approves = 0usize;
        for (raw, idxs) in &resolved {
            let r = receipt_for.get(raw).copied();
            let req = requested.get(raw).map(|i| &payloads[i]);
            let req_label = req.and_then(|q| q.get("requested_by")).and_then(Value::as_str);
            let req_pair = req.and_then(|q| ReceiptPair::from_event(q, "requested_by"));
            for idx in idxs {
                let p = &payloads[idx];
                if p.get("decision").and_then(Value::as_str).map(normalize_decision).as_deref()
                    != Some("approved")
                {
                    continue;
                }
                approves += 1;
                let resolver = p.get("resolved_by").and_then(Value::as_str);
                let requester = req_label
                    .or_else(|| r.map(|r| r.requester.label.as_str()).filter(|l| *l != LABEL_PLACEHOLDER));
                let same = match (ReceiptPair::from_event(p, "resolved_by"), &req_pair) {
                    (Some(a), Some(b)) => a == *b,
                    _ => match (resolver, requester) {
                        (Some(a), Some(b)) => labels_equal(a, b),
                        _ => r.is_some_and(|r| r.resolver_is_requester && idxs.last() == Some(idx)),
                    },
                };
                if same {
                    if owner_dispatch_self_approval_permitted(
                        &events[*idx],
                        *idx,
                        p,
                        *raw,
                        r,
                        manifest.org_id.as_deref(),
                        &reusable_ids,
                        revisions,
                        &timeline,
                    ) {
                        owner_self_approves += 1;
                    } else {
                        let aid = r.map_or(*raw, |r| r.approval_id);
                        return Err(refuse(
                            On::Sod,
                            "receipt_sod_violation",
                            format!("approval {aid} was approved by its own requester"),
                            Some(json!({ "approval_id": aid, "field": "resolver" })),
                        ));
                    }
                }
            }
        }
        self.v.receipts = if receipts.is_empty() {
            Claim::new(Status::NotApplicable, "no approval resolution in clear in this bundle")
        } else {
            Claim::new(
                Status::Verified,
                format!(
                    "{} receipt(s) bound to hash-verified resolved events (id, ledger reference, action digest, tool, \
                     decision, transport, expiry, decision time, labels{}); policy citation and covers are extended \
                     checks",
                    receipts.len(),
                    if v2 { ", pairs and their sources" } else { "" }
                ),
            )
        };
        self.v.separation_of_duties = if approves == 0 {
            Claim::new(Status::NotApplicable, "no approve resolution in clear in this bundle")
        } else if owner_self_approves > 0 {
            let independent = approves - owner_self_approves;
            let basis = if independent == 0 {
                format!(
                    "{approves} approve(s): {owner_self_approves} dispatch_task approval(s) \
                     {OWNER_SELF_APPROVED_PHRASE}; grading the claim (bound labels, pairs, policy) is \
                     an extended check"
                )
            } else {
                format!(
                    "{approves} approve(s): {independent} not resolved by its requester, \
                     {owner_self_approves} dispatch_task approval(s) {OWNER_SELF_APPROVED_PHRASE}; \
                     grading the claim (bound labels, pairs, policy) is an extended check"
                )
            };
            Claim::new(Status::Unverified, basis)
        } else {
            Claim::new(
                Status::Unverified,
                format!(
                    "{approves} approve(s): none resolved by its requester; grading the claim (bound labels, pairs, \
                     policy) is an extended check"
                ),
            )
        };
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn check_v2_receipt(
        &self,
        class: Class,
        events: &[Event],
        r: &Receipt,
        ev: &Event,
        p: &Value,
        req_payload: Option<&Value>,
        legacy_default_count: &mut usize,
        bad: &dyn Fn(&str, String, &str) -> Stop,
    ) -> Step<()> {
        let mismatch = |field: &str, detail: &str| bad("receipt_event_mismatch", detail.to_string(), field);
        let legacy_resolved = r.org_id != DEFAULT_ORG && ev.org_id == DEFAULT_ORG;
        if legacy_resolved
            && let Some(field) = [
                r.requester_pair.as_ref().map(|_| "requester_pair"),
                r.resolver_pair.as_ref().map(|_| "resolver_pair"),
                r.requester_pair_source.as_ref().map(|_| "requester_pair_source"),
                r.requester_pair_ref.as_ref().map(|_| "requester_pair_ref"),
                r.requested_id_source.as_ref().map(|_| "requested_id_source"),
            ]
            .into_iter()
            .flatten()
            .next()
        {
            return Err(mismatch(
                field,
                "a pre-migration non-default organization receipt carries pair provenance",
            ));
        }
        if r.resolver_pair != ReceiptPair::from_event(p, "resolved_by") {
            return Err(mismatch("resolver_pair", "resolver_pair disagrees with the resolved event"));
        }
        if !legacy_resolved {
            match (r.requester_pair_source.as_deref(), req_payload) {
                (Some("legacy_default"), req) => {
                    if class != Class::Org || r.org_id == DEFAULT_ORG {
                        return Err(mismatch(
                            "requester_pair_source",
                            "source \"legacy_default\" is permitted only in a non-default organization's org bundle",
                        ));
                    }
                    if req.is_some() {
                        return Err(mismatch(
                            "requester_pair_source",
                            "source \"legacy_default\" but the requested event is in the bundle",
                        ));
                    }
                    if let Some(field) = [
                        r.requester_pair.as_ref().map(|_| "requester_pair"),
                        r.requester_pair_ref.as_ref().map(|_| "requester_pair_ref"),
                        r.requested_id_source.as_ref().map(|_| "requested_id_source"),
                    ]
                    .into_iter()
                    .flatten()
                    .next()
                    {
                        return Err(mismatch(
                            field,
                            "a \"legacy_default\" source carries no requester pair or ref",
                        ));
                    }
                    *legacy_default_count += 1;
                }
                (Some("bundle"), Some(q)) => {
                    if r.requester_pair_ref.is_some() {
                        return Err(mismatch("requester_pair_ref", "a \"bundle\" source carries no ref"));
                    }
                    if r.requested_id_source.as_deref() != requested_id(q).map(|(_, s)| s) {
                        return Err(mismatch(
                            "requested_id_source",
                            "requested_id_source disagrees with the event",
                        ));
                    }
                    if r.requester_pair != ReceiptPair::from_event(q, "requested_by") {
                        return Err(mismatch(
                            "requester_pair",
                            "requester_pair disagrees with the requested event",
                        ));
                    }
                }
                (Some("bundle"), None) => {
                    return Err(mismatch(
                        "requester_pair_source",
                        "source \"bundle\" but no requested event in the bundle",
                    ));
                }
                (Some("ledger"), Some(_)) => {
                    return Err(mismatch(
                        "requester_pair_source",
                        "source \"ledger\" but the requested event is in the bundle",
                    ));
                }
                (Some("ledger"), None) => {
                    let Some(pr) = r.requester_pair_ref.as_ref() else {
                        return Err(mismatch(
                            "requester_pair_ref",
                            "source \"ledger\" needs a requester_pair_ref",
                        ));
                    };
                    if let Some((code, detail)) = pair_ref_violation(class, events, pr) {
                        return Err(bad(code, detail, "requester_pair_ref"));
                    }
                    if !matches!(r.requested_id_source.as_deref(), Some("approval_id" | "ref_id")) {
                        return Err(mismatch(
                            "requested_id_source",
                            "requested_id_source must be approval_id or ref_id",
                        ));
                    }
                }
                _ => {
                    return Err(mismatch(
                        "requester_pair_source",
                        "requester_pair_source must be bundle, ledger, or legacy_default",
                    ));
                }
            }
        }
        let expected = if r.requester_pair.is_some() && r.resolver_pair.is_some() {
            "pair"
        } else if r.requester.label == LABEL_PLACEHOLDER || r.resolver.label == LABEL_PLACEHOLDER {
            "snapshot"
        } else {
            "label"
        };
        if r.resolver_is_requester_source.as_deref() != Some(expected) {
            return Err(mismatch(
                "resolver_is_requester_source",
                "resolver_is_requester_source names the wrong rule",
            ));
        }
        Ok(())
    }
}

fn check_pins_against_checkpoint(cp: &Checkpoint, trust: &Trust) -> Step<()> {
    match cp.class {
        Class::Hub => {
            let (Some(pin), Some(seq), Some(hash)) = (&trust.pinned_hub, cp.seq, cp.hash.as_deref()) else {
                return Ok(());
            };
            if pin.seq > seq {
                return Err(refuse(
                    On::Completeness,
                    "shortened_range",
                    format!("hub bundle ends at seq {seq}, before pinned checkpoint seq {}", pin.seq),
                    Some(json!({ "pinned_seq": pin.seq, "checkpoint_seq": seq })),
                ));
            }
            if pin.seq == seq && !pin.hash.eq_ignore_ascii_case(hash) {
                return Err(refuse(
                    On::Completeness,
                    "pinned_checkpoint_mismatch",
                    format!(
                        "checkpoint hash at pinned seq {} does not match pinned checkpoint hash",
                        pin.seq
                    ),
                    seq_at(pin.seq),
                ));
            }
        }
        Class::Org => {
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
                return Err(refuse(
                    On::Completeness,
                    "pinned_org_mismatch",
                    format!("pinned org checkpoint is for {:?}, bundle is for {org:?}", pin.org_id),
                    Some(json!({ "expected_org_id": pin.org_id, "found_org_id": org })),
                ));
            }
            if pin.org_row_count > count {
                return Err(refuse(
                    On::Completeness,
                    "shortened_range",
                    format!("org checkpoint org_row_count {count} is less than pinned {}", pin.org_row_count),
                    Some(json!({ "pinned_org_row_count": pin.org_row_count, "org_row_count": count })),
                ));
            }
            if !pin.global_head_hash.eq_ignore_ascii_case(from) {
                return Err(refuse(
                    On::Completeness,
                    "org_window_gap",
                    format!(
                        "org checkpoint global_from_hash {from:?} does not match pinned global_head_hash {:?}",
                        pin.global_head_hash
                    ),
                    Some(json!({ "expected": pin.global_head_hash, "found": from })),
                ));
            }
            let pinned_chain = if count == 0 { empty_org_chain_hash() } else { pin.org_chain_hash.clone() };
            if pin.org_row_count == count && !pinned_chain.eq_ignore_ascii_case(chain) {
                return Err(refuse(
                    On::Completeness,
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

fn file(rel: &str) -> Option<Value> {
    Some(json!({ "file": rel }))
}

fn seq_at(seq: i64) -> Option<Value> {
    Some(json!({ "seq": seq }))
}

fn invalid_checkpoint(e: String) -> Stop {
    integrity(
        "invalid_checkpoint",
        format!("invalid ledger/checkpoint.json: {e}"),
        file("ledger/checkpoint.json"),
    )
}

fn count(name: &str, manifest: u64, actual: usize) -> Step<()> {
    if manifest != actual as u64 {
        return Err(integrity(
            "count_mismatch",
            format!("manifest counts.{name} ({manifest}) disagrees with the bundle ({actual})"),
            Some(json!({ "field": format!("counts.{name}") })),
        ));
    }
    Ok(())
}

fn bundle_jcs_stop(f: BundleJcsFailure) -> Stop {
    let offending = match f.line {
        Some(line) => Some(json!({ "file": f.file, "line": line })),
        None => Some(json!({ "file": f.file })),
    };
    integrity(f.reason, f.detail, offending)
}

fn check_v4_listed_files_jcs(
    files: &BTreeMap<String, Vec<u8>>,
    has_merkle: bool,
    has_unknown_anchor: bool,
) -> Step<()> {
    for (rel, bytes) in files {
        if has_unknown_anchor && !is_bundle_file(rel, BUNDLE_FORMAT_V4, has_merkle) {
            continue;
        }
        verify_v4_bundle_file_jcs(rel, bytes).map_err(bundle_jcs_stop)?;
    }
    Ok(())
}

fn check_manifest_digest(m: &Manifest) -> Step<String> {
    let d = m.compute_digest_typed().map_err(|(code, msg)| integrity(code, msg, file("manifest.json")))?;
    if !m.digest.trim().eq_ignore_ascii_case(&d) {
        return Err(integrity(
            "manifest_digest_mismatch",
            format!("manifest.json claims digest {} but recomputes to {d}", m.digest.trim()),
            Some(json!({ "file": "manifest.json", "field": "digest" })),
        ));
    }
    Ok(d)
}

fn check_checkpoint(cp: &CheckpointFile, m: &Manifest) -> Step<String> {
    cp.checkpoint.validate().map_err(|e| {
        integrity(
            "invalid_checkpoint_fields",
            format!("invalid checkpoint fields: {e}"),
            file("ledger/checkpoint.json"),
        )
    })?;
    if cp.checkpoint.class != m.class || cp.checkpoint.org_id != m.org_id {
        return Err(integrity(
            "manifest_checkpoint_mismatch",
            "manifest class or org_id does not match the checkpoint",
            file("ledger/checkpoint.json"),
        ));
    }
    let d = cp.checkpoint.digest();
    if !cp.digest.trim().eq_ignore_ascii_case(&d) {
        return Err(integrity(
            "checkpoint_digest_mismatch",
            format!("checkpoint claims digest {} but recomputes to {d}", cp.digest.trim()),
            Some(json!({ "file": "ledger/checkpoint.json", "field": "digest" })),
        ));
    }
    Ok(d)
}

fn safe_rel(rel: &str) -> bool {
    !rel.is_empty()
        && !rel.starts_with('/')
        && !rel.contains('\\')
        && rel.split('/').all(|s| !s.is_empty() && s != "." && s != "..")
}

fn check_paths(m: &Manifest) -> Step<()> {
    for rel in m.files.keys() {
        if !safe_rel(rel)
            || matches!(
                rel.as_str(),
                "manifest.json" | LEGACY_MANIFEST_SIG_FILE | ATTESTATION_DSSE_FILE | "producer.json"
            )
        {
            return Err(integrity(
                "invalid_manifest_path",
                format!("illegal path {rel:?} in manifest.files"),
                file(rel),
            ));
        }
    }
    Ok(())
}

/// A required file for `format`, `approvals/<id>.json` with a positive
/// canonical id, or `ledger/merkle.json` when `format` is `v4` and
/// `manifest.merkle` is present.
fn is_bundle_file(rel: &str, format: &str, has_merkle: bool) -> bool {
    required_files(format).contains(&rel)
        || receipt_file_id(rel).is_some()
        || (is_jcs_bundle_format(format) && has_merkle && rel == MERKLE_FILE)
}

fn receipt_file_id(rel: &str) -> Option<i64> {
    let id = rel.strip_prefix("approvals/")?.strip_suffix(".json")?;
    id.parse::<i64>().ok().filter(|n| *n > 0 && n.to_string() == id)
}

fn load_receipts(files: &BTreeMap<String, Vec<u8>>) -> Step<BTreeMap<i64, Receipt>> {
    let mut out = BTreeMap::new();
    for (rel, bytes) in files {
        if !rel.starts_with("approvals/") {
            continue;
        }
        let Some(id) = receipt_file_id(rel) else {
            return Err(integrity(
                "invalid_receipt_filename",
                format!("unexpected receipt file {rel:?}"),
                file(rel),
            ));
        };
        let r: Receipt = parse_strict(bytes).map_err(|e| {
            integrity("invalid_receipt_json", format!("invalid receipt {rel:?}: {e}"), file(rel))
        })?;
        if r.approval_id != id {
            return Err(integrity(
                "receipt_id_filename_mismatch",
                format!("{rel:?} carries approval_id {}", r.approval_id),
                Some(json!({ "file": rel, "approval_id": r.approval_id })),
            ));
        }
        out.insert(id, r);
    }
    Ok(out)
}

fn walk(root: &Path, dir: &Path, depth: usize, seen: &mut usize, out: &mut BTreeSet<String>) -> Step<()> {
    if depth > MAX_WALK_DEPTH {
        return Err(integrity("bundle_too_large", "bundle directory is nested too deep", None));
    }
    let Ok(entries) = std::fs::read_dir(dir) else { return Ok(()) };
    for entry in entries.flatten() {
        *seen += 1;
        if *seen > MAX_WALK_ENTRIES {
            return Err(integrity("bundle_too_large", "bundle directory has too many entries", None));
        }
        let path = entry.path();
        let rel = path
            .strip_prefix(root)
            .map(|r| {
                r.components()
                    .map(|c| c.as_os_str().to_string_lossy().into_owned())
                    .collect::<Vec<_>>()
                    .join("/")
            })
            .unwrap_or_else(|_| path.display().to_string());
        let ft = entry
            .file_type()
            .map_err(|e| integrity("invalid_file_type", format!("{rel}: {e}"), file(&rel)))?;
        if ft.is_symlink() {
            return Err(integrity("symlink_not_allowed", format!("refusing symlink {rel:?}"), file(&rel)));
        }
        if ft.is_dir() {
            walk(root, &path, depth + 1, seen, out)?;
        } else if ft.is_file() {
            out.insert(rel);
        } else {
            return Err(integrity(
                "invalid_file_type",
                format!("refusing non-regular file {rel:?}"),
                file(&rel),
            ));
        }
    }
    Ok(())
}

/// A 64-byte Ed25519 signature in hex (trimmed, any case), lowercased.
fn signature_hex(raw: &str) -> Result<String, String> {
    let norm = raw.trim().to_ascii_lowercase();
    let bytes = hex::decode(&norm).map_err(|_| "signature must be hex".to_string())?;
    if bytes.len() != 64 {
        return Err(format!("an Ed25519 signature is 64 bytes, got {}", bytes.len()));
    }
    Ok(norm)
}

/// Ed25519 `verify_strict` over the raw 32 digest bytes.
pub fn verify_ed25519(public_key_hex: &str, digest_hex: &str, signature_hex: &str) -> Result<(), String> {
    use ed25519_dalek::{Signature, VerifyingKey};
    let key: [u8; 32] = hex::decode(public_key_hex.trim())
        .map_err(|_| "public key must be hex")?
        .try_into()
        .map_err(|_| "public key must be 32 bytes")?;
    let digest: [u8; 32] = hex::decode(digest_hex.trim())
        .map_err(|_| "digest must be hex")?
        .try_into()
        .map_err(|_| "digest must be 32 bytes")?;
    let sig: [u8; 64] = hex::decode(signature_hex.trim())
        .map_err(|_| "signature must be hex")?
        .try_into()
        .map_err(|_| "signature must be 64 bytes")?;
    let vk = VerifyingKey::from_bytes(&key).map_err(|e| format!("not an Ed25519 public key: {e}"))?;
    vk.verify_strict(&digest, &Signature::from_bytes(&sig))
        .map_err(|e| format!("signature does not verify: {e}"))
}

fn requested_id(p: &Value) -> Option<(i64, &'static str)> {
    if let Some(a) = p.get("approval_id").and_then(Value::as_i64) {
        return Some((a, "approval_id"));
    }
    if p.get("kind").and_then(Value::as_str) != Some("approval") {
        return None;
    }
    let raw = p.get("ref_id").and_then(Value::as_str)?;
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok().map(|a| (a, "ref_id"))
}

fn resolver_is_requester(r: &Receipt) -> Option<bool> {
    if let (Some(a), Some(b)) = (&r.requester_pair, &r.resolver_pair) {
        return Some(a == b);
    }
    if r.requester.label == LABEL_PLACEHOLDER || r.resolver.label == LABEL_PLACEHOLDER {
        return None;
    }
    Some(labels_equal(&r.requester.label, &r.resolver.label))
}

fn pair_ref_violation(class: Class, events: &[Event], pr: &ReceiptPairRef) -> Option<(&'static str, String)> {
    let pos_of = |e: &Event| match class {
        Class::Hub => e.seq,
        Class::Org => e.org_seq,
    };
    let (pos, other) = match class {
        Class::Hub => (pr.seq, pr.org_seq),
        Class::Org => (pr.org_seq, pr.seq),
    };
    let mm = "receipt_event_mismatch";
    let Some(pos) = pos.filter(|_| other.is_none()) else {
        return Some((mm, "requester_pair_ref must carry only the bundle's own sequence".into()));
    };
    let first = events.iter().filter_map(pos_of).min();
    let last = events.iter().filter_map(pos_of).max();
    if last.is_some_and(|l| pos > l) {
        return Some((mm, format!("requester_pair_ref {pos} lies after the bundle's head")));
    }
    if first.is_some_and(|f| pos >= f) {
        let Some(at) = events.iter().find(|e| pos_of(e) == Some(pos)) else {
            return Some(("requester_pair_unavailable", format!("no row at requester_pair_ref {pos}")));
        };
        if !at.redacted {
            return Some((
                mm,
                format!("the row at requester_pair_ref {pos} is in clear; the source must be bundle"),
            ));
        }
        if !at.entry_hash.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(&pr.head_hash)) {
            return Some((mm, format!("requester_pair_ref {pos} names a hash the stub there does not have")));
        }
    }
    None
}
