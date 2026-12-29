//! The bundle files as the spec defines them (spec/evidence/SPEC.md, section
//! 2). Every file-level object refuses unknown members, as the spec requires;
//! the two exceptions the spec records (the `checkpoint` and `window` objects
//! inside `ledger/checkpoint.json`) ignore them, as the reference verifier
//! does.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::canonical::{PyField, py_object, sha256_hex, to_canonical_bytes};
pub use crate::dsse::{
    ATTESTATION_DSSE_FILE, BUNDLE_FORMAT_V4, BUNDLE_FORMAT_V5, CANONICALIZATION_RFC8785_JCS,
    DEFAULT_UA_V4_PREDICATE_TYPE, DEFAULT_UA_V5_PREDICATE_TYPE, LEGACY_MANIFEST_SIG_FILE, UaV4MerkleRef,
    default_predicate_type_for_format, is_jcs_bundle_format,
};
pub use crate::merkle::{
    MERKLE_ALGORITHM_RFC6962_SHA256, MERKLE_FILE, MERKLE_FILE_FORMAT, MERKLE_LEAF_CANONICALIZATION_JCS,
    PinnedMerkleHead, UaV4MerkleFile,
};

/// Bundle format 1: receipts carry no principal pairs.
pub const BUNDLE_FORMAT_V1: &str = "ua.evidence.bundle.v1";
/// Bundle format 2: receipts may carry principal pairs and their provenance.
pub const BUNDLE_FORMAT_V2: &str = "ua.evidence.bundle.v2";
/// Bundle format 3: adds `computations/definitions.json` and
/// `counts.computation_definitions` alongside all v2 receipt-pair rules.
pub const BUNDLE_FORMAT_V3: &str = "ua.evidence.bundle.v3";
/// Relative path of the computation definition snapshot file in v3 bundles.
pub const COMPUTATION_DEFINITIONS_FILE: &str = "computations/definitions.json";
/// The checkpoint domain tag, inside every signed checkpoint digest.
pub const CHECKPOINT_FORMAT: &str = "ua.evidence.checkpoint.v1";
/// The one `artifact_content` mode.
pub const ARTIFACT_CONTENT_HASH_ONLY: &str = "hash_only";
/// The default organization (`"default"`), which also holds pre-migration
/// approval events written before per-organization approval ledgers.
pub const DEFAULT_ORG: &str = "default";
/// Withheld class counting non-default organization approvals whose request
/// or resolution event sits in `DEFAULT_ORG`.
pub const CLASS_APPROVALS_IN_DEFAULT_LEDGER: &str = "approvals_in_default_ledger";
/// Withheld class counting pre-migration deliverable revisions of a non-default
/// organization whose ledger events sit in `DEFAULT_ORG`.
pub const CLASS_DELIVERABLES_IN_DEFAULT_LEDGER: &str = "deliverables_in_default_ledger";
/// Withheld class for cross-organization rows stubbed in a default-org bundle.
pub const CLASS_CROSS_ORG_EVENTS: &str = "cross_org_events";
/// Withheld class for unlisted/unclassified ledger payloads stubbed on export.
pub const CLASS_UNLISTED_PAYLOAD: &str = "unlisted_payload";
/// Channel of the hub's policy, profile and approval-rule revision events.
pub const CONFIG_REVISION_CHANNEL: &str = "agent.config.revision";
/// Channel of the ledger's actor-stamping boundary marker event.
pub const ACTOR_MARKER_CHANNEL: &str = "identity.actor.stamped_from";
/// Closed-enum `unavailable_reason` values on [`ComputationDefinition`].
pub const DEF_UNAVAILABLE_VERSION_NOT_IN_CATALOG: &str = "version_not_in_catalog";
pub const DEF_UNAVAILABLE_WITHHELD_BY_EGRESS: &str = "withheld_by_egress";
pub const DEF_UNAVAILABLE_OTHER_ORGANIZATION: &str = "other_organization";
pub const DEF_UNAVAILABLE_REASONS: &[&str] = &[
    DEF_UNAVAILABLE_VERSION_NOT_IN_CATALOG,
    DEF_UNAVAILABLE_WITHHELD_BY_EGRESS,
    DEF_UNAVAILABLE_OTHER_ORGANIZATION,
];
/// `artifacts/index.json` `release_status` values.
pub const RELEASE_RELEASED: &str = "released";
pub const RELEASE_UNRELEASED: &str = "unreleased";
pub const RELEASE_NOT_PROVABLE_IN_ORG_BUNDLE: &str = "not_provable_in_org_bundle";
pub const RELEASE_NOT_IN_BUNDLE: &str = "release_not_in_bundle";
pub const RELEASE_REVOKED: &str = "release_revoked";
/// `requester_pair_source` values (formats v2 and v3).
pub const REQUESTER_PAIR_SOURCE_BUNDLE: &str = "bundle";
pub const REQUESTER_PAIR_SOURCE_LEDGER: &str = "ledger";
pub const REQUESTER_PAIR_SOURCE_LEGACY_DEFAULT: &str = "legacy_default";
/// `requested_id_source` values (formats v2 and v3).
pub const REQUESTED_ID_BY_APPROVAL_ID: &str = "approval_id";
pub const REQUESTED_ID_BY_REF_ID: &str = "ref_id";
/// `resolver_is_requester_source` values (formats v2 and v3).
pub const RESOLVER_IS_REQUESTER_BY_PAIR: &str = "pair";
pub const RESOLVER_IS_REQUESTER_BY_LABEL: &str = "label";
pub const RESOLVER_IS_REQUESTER_BY_SNAPSHOT: &str = "snapshot";
/// Error code when a receipt's `agent.approval.requested` event is unavailable.
pub const REQUESTER_PAIR_UNAVAILABLE: &str = "requester_pair_unavailable";
/// A redacted stub's `channel`.
pub const REDACTED_CHANNEL: &str = "[redacted]";
/// Another organization's label in a `hub` bundle receipt.
pub const LABEL_PLACEHOLDER: &str = "[redacted-label]";

/// Files every v1/v2 bundle lists in `manifest.files`.
pub const REQUIRED_FILES: &[&str] = &[
    "artifacts/index.json",
    "evidence/rows.jsonl",
    "ledger/checkpoint.json",
    "ledger/events.jsonl",
    "policy/revisions.json",
    "withheld.json",
];

/// Files every v3 bundle lists in `manifest.files`.
pub const REQUIRED_FILES_V3: &[&str] = &[
    "artifacts/index.json",
    COMPUTATION_DEFINITIONS_FILE,
    "evidence/rows.jsonl",
    "ledger/checkpoint.json",
    "ledger/events.jsonl",
    "policy/revisions.json",
    "withheld.json",
];

/// Required hashed files for `format`.
pub fn required_files(format: &str) -> &'static [&'static str] {
    match format {
        BUNDLE_FORMAT_V3 | BUNDLE_FORMAT_V4 | BUNDLE_FORMAT_V5 => REQUIRED_FILES_V3,
        _ => REQUIRED_FILES,
    }
}

/// The raw anchor commit's path.
pub const ANCHOR_COMMIT_FILE: &str = "anchor/commit";

/// Redacted stub classes (`redacted_class`).
pub const STUB_CLASSES: &[&str] = &[
    "private_message_bodies",
    "private_records",
    "cross_org_events",
    "unparseable_payload",
    "unlisted_payload",
    "free_text_payload",
    "scanner_withheld",
];

/// The bundle and checkpoint class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Class {
    Hub,
    Org,
}

impl Class {
    pub fn as_str(self) -> &'static str {
        match self {
            Class::Hub => "hub",
            Class::Org => "org",
        }
    }
}

/// A time window (`manifest.window`, `checkpoint.window`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Window {
    pub start: String,
    pub end: String,
}

/// `manifest.counts`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Counts {
    pub events: u64,
    #[serde(default)]
    pub redacted_events: u64,
    pub unhashed_legacy_prefix: u64,
    pub approvals: u64,
    pub evidence_rows: u64,
    pub policy_revisions: u64,
    pub artifacts: u64,
    pub withheld_total: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub computation_definitions: Option<u64>,
}

/// `manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonicalization: Option<String>,
    pub class: Class,
    pub org_id: Option<String>,
    pub artifact_content: String,
    pub window: Window,
    pub counts: Counts,
    pub files: BTreeMap<String, String>,
    pub digest: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merkle: Option<UaV4MerkleRef>,
}

impl Manifest {
    /// The bundle digest (spec §3.3; RFC 8785 JCS for `v4`): canonical JSON
    /// of the manifest without `digest`, and without optional fields when they
    /// are absent.
    pub fn compute_digest(&self) -> Result<String, String> {
        self.compute_digest_typed().map_err(|(_, msg)| msg)
    }

    pub(crate) fn compute_digest_typed(&self) -> Result<String, (&'static str, String)> {
        let mut v = serde_json::to_value(self).map_err(|e| ("manifest_canonical_error", e.to_string()))?;
        let obj =
            v.as_object_mut().ok_or(("manifest_canonical_error", "manifest is not an object".to_string()))?;
        obj.remove("digest");
        if self.anchor.is_none() {
            obj.remove("anchor");
        }
        if self.canonicalization.is_none() {
            obj.remove("canonicalization");
        }
        if self.merkle.is_none() {
            obj.remove("merkle");
        }
        if is_jcs_bundle_format(&self.format) {
            let bytes = crate::jcs::to_jcs_value_bytes(&v).map_err(|e| (e.code(), e.to_string()))?;
            Ok(sha256_hex(&bytes))
        } else {
            let bytes = to_canonical_bytes(&v).map_err(|e| ("manifest_canonical_error", e))?;
            Ok(sha256_hex(&bytes))
        }
    }
}

/// One line of `ledger/events.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_seq: Option<i64>,
    pub ulid: String,
    pub channel: String,
    pub payload: String,
    pub originator: Option<String>,
    pub episode_id: Option<String>,
    pub causal_parent_id: Option<String>,
    pub created_at: String,
    pub dedupe_key: Option<String>,
    pub prev_hash: Option<String>,
    pub entry_hash: Option<String>,
    pub org_id: String,
    pub hash_v: i64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub redacted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redacted_class: Option<String>,
}

impl Event {
    /// The row's position in the bundle's sequence basis.
    pub fn pos(&self) -> Option<i64> {
        self.seq.or(self.org_seq)
    }

    /// In clear and hashed: the only rows a claim may rest on.
    pub fn hash_verified(&self) -> bool {
        !self.redacted && self.entry_hash.is_some()
    }
}

/// The checkpoint record inside `ledger/checkpoint.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub checkpoint_id: String,
    pub class: Class,
    pub org_id: Option<String>,
    pub seq: Option<i64>,
    pub hash: Option<String>,
    pub window: Option<Window>,
    pub global_from_hash: Option<String>,
    pub global_head_hash: Option<String>,
    pub org_row_count: Option<i64>,
    pub org_chain_hash: Option<String>,
    pub key_id: String,
    pub signed_at: String,
}

fn blank(s: Option<&str>) -> bool {
    s.is_none_or(|s| s.trim().is_empty())
}

impl Checkpoint {
    /// The per-class field rules (spec §4.1).
    pub fn validate(&self) -> Result<(), String> {
        if self.checkpoint_id.trim().is_empty() {
            return Err("checkpoint_id must not be empty".into());
        }
        if self.key_id.trim().is_empty() {
            return Err("key_id must not be empty".into());
        }
        if self.signed_at.trim().is_empty() {
            return Err("signed_at must not be empty".into());
        }
        match self.class {
            Class::Hub => {
                if self.org_id.is_some() {
                    return Err("a hub checkpoint must not carry org_id".into());
                }
                if !self.seq.is_some_and(|s| s >= 1) {
                    return Err("a hub checkpoint requires seq >= 1".into());
                }
                if blank(self.hash.as_deref()) {
                    return Err("a hub checkpoint requires a non-empty hash".into());
                }
                if self.window.is_some()
                    || self.global_from_hash.is_some()
                    || self.global_head_hash.is_some()
                    || self.org_row_count.is_some()
                    || self.org_chain_hash.is_some()
                {
                    return Err("a hub checkpoint must not carry org-class fields".into());
                }
            }
            Class::Org => {
                if blank(self.org_id.as_deref()) {
                    return Err("an org checkpoint requires a non-empty org_id".into());
                }
                if self.seq.is_some() || self.hash.is_some() {
                    return Err("an org checkpoint must not carry hub-class seq or hash".into());
                }
                let Some(w) = &self.window else {
                    return Err("an org checkpoint requires window start and end".into());
                };
                if w.start.trim().is_empty() || w.end.trim().is_empty() {
                    return Err("an org checkpoint window start and end must not be empty".into());
                }
                if blank(self.global_from_hash.as_deref()) || blank(self.global_head_hash.as_deref()) {
                    return Err("an org checkpoint requires global_from_hash and global_head_hash".into());
                }
                if !self.org_row_count.is_some_and(|n| n >= 0) {
                    return Err("an org checkpoint requires org_row_count >= 0".into());
                }
                if blank(self.org_chain_hash.as_deref()) {
                    return Err("an org checkpoint requires org_chain_hash".into());
                }
            }
        }
        Ok(())
    }

    /// The exact text whose SHA-256 is the checkpoint digest (spec §4.2).
    pub fn digest_input(&self) -> String {
        match self.class {
            Class::Hub => py_object(&[
                ("class", PyField::Str("hub")),
                ("format", PyField::Str(CHECKPOINT_FORMAT)),
                ("hash", PyField::Opt(self.hash.as_deref())),
                ("key_id", PyField::Str(&self.key_id)),
                ("org_id", PyField::Opt(self.org_id.as_deref())),
                ("seq", PyField::Int(self.seq)),
                ("signed_at", PyField::Str(&self.signed_at)),
            ]),
            Class::Org => {
                let window = match &self.window {
                    Some(w) => PyField::Raw(py_object(&[
                        ("end", PyField::Str(&w.end)),
                        ("start", PyField::Str(&w.start)),
                    ])),
                    None => PyField::Raw("null".into()),
                };
                py_object(&[
                    ("class", PyField::Str("org")),
                    ("format", PyField::Str(CHECKPOINT_FORMAT)),
                    ("global_from_hash", PyField::Opt(self.global_from_hash.as_deref())),
                    ("global_head_hash", PyField::Opt(self.global_head_hash.as_deref())),
                    ("key_id", PyField::Str(&self.key_id)),
                    ("org_chain_hash", PyField::Opt(self.org_chain_hash.as_deref())),
                    ("org_id", PyField::Opt(self.org_id.as_deref())),
                    ("org_row_count", PyField::Int(self.org_row_count)),
                    ("signed_at", PyField::Str(&self.signed_at)),
                    ("window", window),
                ])
            }
        }
    }

    /// The checkpoint digest: SHA-256 hex of [`Self::digest_input`].
    pub fn digest(&self) -> String {
        sha256_hex(self.digest_input().as_bytes())
    }
}

/// `ledger/checkpoint.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointFile {
    pub format: String,
    pub checkpoint: Checkpoint,
    pub digest: String,
    pub signature: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptActor {
    pub label: String,
    pub kind: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptResolver {
    pub label: String,
    pub kind: String,
    pub transport: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptPair {
    pub kind: String,
    pub id: String,
}

impl ReceiptPair {
    /// The pair an approval event records for `side` (`requested_by`,
    /// `resolved_by`): both keys strings, else not recorded.
    pub fn from_event(payload: &Value, side: &str) -> Option<Self> {
        let kind = payload.get(format!("{side}_kind"))?.as_str()?;
        let id = payload.get(format!("{side}_id"))?.as_str()?;
        Some(Self { kind: kind.to_string(), id: id.to_string() })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptPairRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_seq: Option<i64>,
    pub head_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptLedgerRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_seq: Option<i64>,
    pub hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoveredArtifact {
    pub id: String,
    pub revision: i64,
    pub sha256: String,
}

/// `approvals/<id>.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub receipt_id: String,
    pub approval_id: i64,
    pub org_id: String,
    pub tool: String,
    pub action_digest: String,
    pub request_digest: String,
    pub policy_revision: Option<i64>,
    pub policy_digest: Option<String>,
    pub requester: ReceiptActor,
    pub resolver: ReceiptResolver,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester_pair: Option<ReceiptPair>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolver_pair: Option<ReceiptPair>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester_pair_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_id_source: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester_pair_ref: Option<ReceiptPairRef>,
    pub resolver_is_requester: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolver_is_requester_source: Option<String>,
    pub decision: String,
    pub decided_at: String,
    pub expires_at: Option<String>,
    pub ledger: ReceiptLedgerRef,
    pub run_id: Option<String>,
    pub attempt: Option<i64>,
    pub covers: Vec<CoveredArtifact>,
}

impl Receipt {
    /// `receipt_id` (spec §8.2): canonical JSON of every member but
    /// `receipt_id`, absent optional members left out (`v1`–`v3` canonical
    /// form). Use [`Self::compute_receipt_id_for_format`] when verifying
    /// `ua.evidence.bundle.v4` bundles.
    pub fn compute_receipt_id(&self) -> Result<String, String> {
        self.compute_receipt_id_for_format(BUNDLE_FORMAT_V3)
    }

    /// `receipt_id` for `format`: RFC 8785 safe-integer JCS when `format` is
    /// [`BUNDLE_FORMAT_V4`], and legacy bundle canonical JSON for `v1`–`v3`.
    pub fn compute_receipt_id_for_format(&self, format: &str) -> Result<String, String> {
        let mut v = serde_json::to_value(self).map_err(|e| e.to_string())?;
        v.as_object_mut().ok_or("receipt is not an object")?.remove("receipt_id");
        if is_jcs_bundle_format(format) {
            let bytes = crate::jcs::to_jcs_value_bytes(&v).map_err(|e| e.to_string())?;
            Ok(sha256_hex(&bytes))
        } else {
            Ok(sha256_hex(&to_canonical_bytes(&v)?))
        }
    }

    /// The first member only bundle format 2 defines, if any.
    pub fn v2_only_field(&self) -> Option<&'static str> {
        [
            self.requester_pair.as_ref().map(|_| "requester_pair"),
            self.resolver_pair.as_ref().map(|_| "resolver_pair"),
            self.requester_pair_source.as_ref().map(|_| "requester_pair_source"),
            self.requester_pair_ref.as_ref().map(|_| "requester_pair_ref"),
            self.requested_id_source.as_ref().map(|_| "requested_id_source"),
            self.resolver_is_requester_source.as_ref().map(|_| "resolver_is_requester_source"),
        ]
        .into_iter()
        .flatten()
        .next()
    }
}

/// One `evidence/rows.jsonl` line (parsed for shape; contents are an
/// extended check).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRow {
    pub id: String,
    pub kind: String,
    pub org_id: String,
    pub task_id: Option<i64>,
    pub run_id: Option<String>,
    pub attempt: Option<i64>,
    pub policy_revision: Option<i64>,
    pub approval_id: Option<i64>,
    pub labels: Vec<String>,
    pub created_at: String,
}

/// One `policy/revisions.json` entry (parsed for shape).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRevision {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    pub kind: String,
    pub revision: i64,
    pub action: String,
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document: Option<String>,
    pub document_sha256: String,
    pub raw_sha256: String,
    pub sod_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_ulid: Option<String>,
    pub created_at: String,
}

/// One `artifacts/index.json` entry (parsed for shape).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactEntry {
    pub id: String,
    pub revision: i64,
    pub revision_id: i64,
    pub sha256: String,
    pub size: i64,
    pub media_type: String,
    pub task_id: i64,
    pub run_id: Option<String>,
    pub attempt: Option<i64>,
    pub policy_revision: Option<i64>,
    pub approval_id: Option<i64>,
    pub release_status: String,
    pub recorded_at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_policy_revision: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_policy_document_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_policy_binding_mode: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_policy_authorization_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_approval_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_run_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_attempt: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_fence: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_binding_origin: Option<String>,
}

impl ArtifactEntry {
    pub fn has_v5_recorded_policy_fields(&self) -> bool {
        self.recorded_policy_revision.is_some()
            || self.recorded_policy_document_sha256.is_some()
            || self.recorded_policy_binding_mode.is_some()
            || self.recorded_policy_authorization_id.is_some()
            || self.recorded_approval_id.is_some()
    }

    pub fn has_v5_recorded_attempt_fields(&self) -> bool {
        self.recorded_run_id.is_some()
            || self.recorded_attempt.is_some()
            || self.recorded_fence.is_some()
            || self.recorded_binding_origin.is_some()
    }

    pub fn has_v5_recorded_fields(&self) -> bool {
        self.has_v5_recorded_policy_fields() || self.has_v5_recorded_attempt_fields()
    }
}

/// One `computations/definitions.json` entry (`ua.evidence.bundle.v3`, parsed for shape).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputationDefinition {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_id: Option<String>,
    pub semantic_model: String,
    pub semantic_model_version: String,
    pub metric: String,
    pub computation_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_at: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub published_by_pair: Option<ReceiptPair>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stale_after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition_canonical_json: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
}

/// `withheld.json`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Withheld {
    pub classes: BTreeMap<String, u64>,
    pub total: u64,
}

/// `producer.json`: reported, never hashed, never evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Producer {
    pub exported_at: String,
    pub host: String,
    pub tool_version: String,
}
