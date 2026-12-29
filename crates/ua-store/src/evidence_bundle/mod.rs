//! Signed evidence bundle format, exporter, offline manifest signing, and
//! standalone offline verifier (`docs/evidence-export.md`, slices S3 + S4).
//!
//! Layout:
//! ```text
//! bundle/
//!   manifest.json            # format, class, window, counts, sha256 per hashed file, digest
//!   manifest.sig             # offline Ed25519 signature over manifest.json's digest
//!   producer.json            # export time, host, tool version — reported, never hashed
//!   ledger/events.jsonl      # canonical JSON, ascending seq (hub) or org_seq (org)
//!   ledger/checkpoint.json   # signed Checkpoint + digest + signature
//!   approvals/<id>.json      # deterministic receipt per approval in range
//!   evidence/rows.jsonl      # evidence records and labels
//!   policy/revisions.json    # policy revisions cited by receipts
//!   artifacts/index.json     # hash-only artifact index with trace links
//!   withheld.json            # withheld classes and counts
//! ```

pub mod canonical;
pub mod egress;
pub mod export;
pub mod export_schema;
pub mod snapshot;
pub mod verify;

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use ua_core::{UaError, UaResult};

use crate::evidence::{Checkpoint, CheckpointClass, Window};

pub use ua_verify::anchor::{
    ANCHOR_CLASS_GIT_COMMIT_SSH, ANCHOR_COMMIT_FILE, ANCHOR_OBJECT_FORMAT_SHA1, ANCHOR_TRAILER,
    AnchorFailure, CheckedAnchor, GitCommitAnchor, git_commit_id_sha1, parse_manifest_anchor,
    parse_ssh_ed25519_public_key, ssh_fingerprint,
};
pub use ua_verify::dsse::{
    self, ATTESTATION_DSSE_FILE, BUNDLE_FORMAT_V4, BUNDLE_FORMAT_V5, CANONICALIZATION_RFC8785_JCS,
    DEFAULT_UA_V4_PREDICATE_TYPE, DEFAULT_UA_V5_PREDICATE_TYPE, DSSE_PAYLOAD_TYPE_IN_TOTO, DsseEnvelope,
    DsseSignature, IN_TOTO_STATEMENT_V1_TYPE, InTotoStatement, InTotoSubject, LEGACY_MANIFEST_SIG_FILE,
    UaV4BundlePredicate, UaV4CheckpointSummary, UaV4MerkleRef, build_v4_subjects,
    default_predicate_type_for_format, dsse_pae, ed25519_public_key_hex_to_pem,
    ed25519_spki_pem_to_public_key_hex, is_jcs_bundle_format, is_strict_lower_sha256_hex, sign_dsse_ed25519,
};
pub use ua_verify::jcs::{
    self, BundleJcsFailure, JcsError, is_opaque_bundle_file, to_jcs_bytes, to_jcs_string, to_jcs_value_bytes,
    verify_v4_bundle_file_jcs,
};
pub use ua_verify::merkle::{
    self, MERKLE_ALGORITHM_RFC6962_SHA256, MERKLE_FILE, MERKLE_FILE_FORMAT, MERKLE_LEAF_CANONICALIZATION_JCS,
    MerkleConsistencyProofEntry, MerkleError, MerkleInclusionProofEntry, MerkleTree, PinnedMerkleHead,
    UaV4MerkleFile, resolve_pinned_merkle_heads,
};

/// Check a `git_commit_ssh` anchor with the hub's [`StoreEgressPolicy`]
/// backstop over the signed commit text (delegating to `ua-verify`).
pub fn check_git_anchor(
    anchor: &GitCommitAnchor,
    commit: &[u8],
    checkpoint_digest: &str,
) -> Result<CheckedAnchor, AnchorFailure> {
    ua_verify::anchor::check_git_anchor_with_egress(
        anchor,
        commit,
        checkpoint_digest,
        Some(&verify::StoreEgressPolicy),
    )
}
pub use canonical::{
    empty_org_chain_hash, org_chain_fold, sha256_hex, to_canonical_bytes, to_canonical_string,
};
pub use egress::{
    CLASS_APPROVALS_IN_DEFAULT_LEDGER, CLASS_AUTH_TOKENS, CLASS_CROSS_ORG_EVENTS,
    CLASS_DELIVERABLES_IN_DEFAULT_LEDGER, CLASS_MANAGED_SECRETS, CLASS_PASSKEYS, CLASS_PRIVATE_MESSAGES,
    CLASS_PRIVATE_RECORDS, CLASS_PROVIDER_CREDENTIALS, CLASS_SCANNER_WITHHELD, CLASS_SESSION_CREDENTIALS,
    CLASS_UNPARSEABLE_PAYLOAD, EgressFilter, EgressViolation, MAX_SCANNED_STRING_BYTES, STUB_CLASSES,
    WithheldReport, find_forbidden_in_ledger_event, find_forbidden_in_text, find_forbidden_in_value,
    is_restricted_channel, ledger_row_stub_class, parse_strict_json, restricted_channel_class,
};
pub use export::{
    BundleExportFormat, ExportAnchor, ExportBundleOptions, ExportBundleResult, INLINE_BUNDLE_MAX_BYTES,
    InlineOrgBundle, OrgBundleExportOptions, OrgWindowSummary, compute_org_window_checkpoint, export_bundle,
    export_bundle_anchored, export_org_bundle_in_memory,
};
pub use export_schema::{CHANNEL_RULES, CLASS_FREE_TEXT_PAYLOAD, CLASS_UNLISTED_PAYLOAD, rule_for};
pub use snapshot::{
    EXPORT_SNAPSHOT_GUARDS_PART, EXPORT_SNAPSHOT_PART, EXPORT_SNAPSHOT_ROWID_UPDATE_PART, ExportSnapshot,
    snapshot_checkpoint, snapshot_load,
};
pub use verify::{
    AnchorReport, AttemptTraceReport, BundleVerdict, BundleVerifyTrust, ClaimReport, ClaimStatus,
    ComputationsReport, HubCrossCheck, LegacyPrefixReport, MAX_BUNDLE_FILE_BYTES, MAX_BUNDLE_TOTAL_BYTES,
    PinnedHubHead, PinnedOrgHead, PolicyTraceReport, RedactedEventsReport, StoreEgressPolicy, TraceResult,
    load_verified_hub_cross_check, verify_bundle_dir, verify_bundle_dir_with_limits,
    verify_bundle_dir_with_options,
};

/// The first bundle format: receipts carry no principal pairs, and
/// `resolver_is_requester` is decided by the receipt's labels. Still verified.
pub const BUNDLE_FORMAT_V1: &str = "ua.evidence.bundle.v1";

/// The second bundle format (#2889): a receipt may carry the requester's and
/// the resolver's verified `(kind, id)` pairs (`requester_pair`,
/// `resolver_pair`), read from the approval events, and
/// `resolver_is_requester` is decided by those pairs when both are present.
pub const BUNDLE_FORMAT_V2: &str = "ua.evidence.bundle.v2";

/// The third bundle format (`#3158` Slice 3b): adds
/// `computations/definitions.json` (and `counts.computation_definitions`) for
/// offline verification of attested computation definitions alongside all v2
/// receipt-pair rules.
pub const BUNDLE_FORMAT_V3: &str = "ua.evidence.bundle.v3";

/// Current bundle manifest format version: what the exporter writes.
pub const BUNDLE_FORMAT: &str = BUNDLE_FORMAT_V3;

/// Whether this build can verify (and sign) a bundle of manifest `format`.
pub fn is_known_bundle_format(format: &str) -> bool {
    matches!(
        format,
        BUNDLE_FORMAT_V1 | BUNDLE_FORMAT_V2 | BUNDLE_FORMAT_V3 | BUNDLE_FORMAT_V4 | BUNDLE_FORMAT_V5
    )
}

/// Whether a receipt in a bundle of manifest `format` may carry principal
/// pairs (`requester_pair`, `resolver_pair`) and their provenance
/// (`requester_pair_source`, `requester_pair_ref`,
/// `resolver_is_requester_source`).
pub fn receipts_carry_pairs(format: &str) -> bool {
    matches!(format, BUNDLE_FORMAT_V2 | BUNDLE_FORMAT_V3 | BUNDLE_FORMAT_V4 | BUNDLE_FORMAT_V5)
}

/// Serialize a bundle JSON record according to `format`: RFC 8785 safe-integer
/// JCS for [`BUNDLE_FORMAT_V4`] and [`BUNDLE_FORMAT_V5`] (refusing floats with
/// `unsupported_json_float` and integers outside `[-(2^53 - 1), 2^53 - 1]` with
/// `integer_out_of_safe_range`), and legacy bundle canonical JSON for
/// `v1`–`v3`.
pub fn serialize_bundle_json<T: Serialize>(value: &T, format: &str) -> UaResult<Vec<u8>> {
    if is_jcs_bundle_format(format) {
        to_jcs_bytes(value).map_err(|e| UaError::invalid_code(e.code(), e.to_string()))
    } else {
        to_canonical_bytes(value)
    }
}

/// Build an in-toto Statement v1 carrying [`UaV4BundlePredicate`] from a `v4` or `v5`
/// [`BundleManifest`], its raw bytes on disk, and its [`BundleCheckpointFile`].
///
/// Refuses a manifest whose `format` is not [`BUNDLE_FORMAT_V4`] or [`BUNDLE_FORMAT_V5`]
/// or whose `canonicalization` is missing or not [`CANONICALIZATION_RFC8785_JCS`]
/// (never silently fills in `"rfc8785-jcs"`).
pub fn build_v4_attestation_statement(
    manifest: &BundleManifest,
    manifest_raw_bytes: &[u8],
    cp_file: &BundleCheckpointFile,
    predicate_type: &str,
) -> UaResult<InTotoStatement<UaV4BundlePredicate>> {
    if !is_jcs_bundle_format(&manifest.format) {
        return Err(UaError::invalid_code(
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
            return Err(UaError::invalid_code(
                "invalid_manifest",
                format!(
                    "v4 manifest must set canonicalization to {CANONICALIZATION_RFC8785_JCS:?}, got {other:?}"
                ),
            ));
        }
    };
    let to_class = |c: CheckpointClass| match c {
        CheckpointClass::Hub => ua_verify::model::Class::Hub,
        CheckpointClass::Org => ua_verify::model::Class::Org,
    };
    let subject = build_v4_subjects(manifest_raw_bytes, &manifest.files)
        .map_err(|e| UaError::invalid_code(e.reason, e.detail))?;
    let cp = &cp_file.checkpoint;
    Ok(InTotoStatement {
        statement_type: IN_TOTO_STATEMENT_V1_TYPE.to_string(),
        subject,
        predicate_type: predicate_type.to_string(),
        predicate: UaV4BundlePredicate {
            anchor: manifest.anchor.clone(),
            artifact_content: manifest.artifact_content.clone(),
            canonicalization,
            checkpoint: UaV4CheckpointSummary {
                checkpoint_id: cp.checkpoint_id.clone(),
                class: to_class(cp.class),
                digest: cp_file.digest.trim().to_ascii_lowercase(),
                format: cp_file.format.clone(),
                hash: cp.hash.as_deref().map(|h| h.trim().to_ascii_lowercase()),
                key_id: cp.key_id.clone(),
                org_id: cp.org_id.clone(),
                seq: cp.seq,
                signed_at: cp.signed_at.clone(),
            },
            class: to_class(manifest.class),
            counts: ua_verify::model::Counts {
                events: manifest.counts.events,
                redacted_events: manifest.counts.redacted_events,
                unhashed_legacy_prefix: manifest.counts.unhashed_legacy_prefix,
                approvals: manifest.counts.approvals,
                evidence_rows: manifest.counts.evidence_rows,
                policy_revisions: manifest.counts.policy_revisions,
                artifacts: manifest.counts.artifacts,
                withheld_total: manifest.counts.withheld_total,
                computation_definitions: manifest.counts.computation_definitions,
            },
            format: manifest.format.clone(),
            manifest_digest: manifest.digest.trim().to_ascii_lowercase(),
            merkle: manifest.merkle.clone(),
            org_id: manifest.org_id.clone(),
            window: ua_verify::model::Window {
                start: manifest.window.start.clone(),
                end: manifest.window.end.clone(),
            },
        },
    })
}

/// Relative path of the attested computation definition snapshot file in v3
/// bundles (`docs/attested-computations.md` §5, `#3158` Slice 3b).
pub const COMPUTATION_DEFINITIONS_FILE: &str = "computations/definitions.json";

/// Closed-enum `unavailable_reason` values on [`ComputationDefinitionRecord`]
/// when `definition_canonical_json` is honestly omitted (`#3158` Slice 3b).
pub const DEF_UNAVAILABLE_VERSION_NOT_IN_CATALOG: &str = "version_not_in_catalog";
pub const DEF_UNAVAILABLE_WITHHELD_BY_EGRESS: &str = "withheld_by_egress";
pub const DEF_UNAVAILABLE_OTHER_ORGANIZATION: &str = "other_organization";
pub const DEF_UNAVAILABLE_REASONS: &[&str] = &[
    DEF_UNAVAILABLE_VERSION_NOT_IN_CATALOG,
    DEF_UNAVAILABLE_WITHHELD_BY_EGRESS,
    DEF_UNAVAILABLE_OTHER_ORGANIZATION,
];

/// Default artifact content mode (hash-only per Decision 2).
pub const ARTIFACT_CONTENT_HASH_ONLY: &str = "hash_only";

/// Placeholder channel written on hash-only redacted ledger stubs.
pub const REDACTED_CHANNEL: &str = "[redacted]";

/// Placeholder written for another organization's requester or resolver label
/// in a `hub` bundle (the ledger records `null` for it, `ORG-EVENT-DEFAULT`).
pub const LABEL_PLACEHOLDER: &str = "[redacted-label]";

/// `artifacts/index.json` `release_status`: released by an approval whose
/// receipt is in this bundle.
pub const RELEASE_RELEASED: &str = "released";
/// `release_status`: no live release of this revision.
pub const RELEASE_UNRELEASED: &str = "unreleased";
/// `release_status`: the revision has a release, but its approval event sits
/// in the default organization's ledger (`ORG-EVENT-DEFAULT`), so this `org`
/// bundle cannot carry or prove it.
pub const RELEASE_NOT_PROVABLE_IN_ORG_BUNDLE: &str = "not_provable_in_org_bundle";
/// `release_status`: the revision has a live release whose approval event
/// falls outside this bundle's window.
pub const RELEASE_NOT_IN_BUNDLE: &str = "release_not_in_bundle";
/// `release_status`: the revision was released, but the release was
/// cancelled or its approval was denied or revoked.
pub const RELEASE_REVOKED: &str = "release_revoked";

/// Channel of the hub's policy, profile and approval-rule revision events.
pub const CONFIG_REVISION_CHANNEL: &str = "agent.config.revision";

/// Required hashed relative paths inside every v1/v2 bundle (in addition to
/// any `approvals/<id>.json` files).
pub const REQUIRED_BUNDLE_FILES: &[&str] = &[
    "artifacts/index.json",
    "evidence/rows.jsonl",
    "ledger/checkpoint.json",
    "ledger/events.jsonl",
    "policy/revisions.json",
    "withheld.json",
];

/// Required hashed relative paths inside every v3 bundle.
pub const REQUIRED_BUNDLE_FILES_V3: &[&str] = &[
    "artifacts/index.json",
    COMPUTATION_DEFINITIONS_FILE,
    "evidence/rows.jsonl",
    "ledger/checkpoint.json",
    "ledger/events.jsonl",
    "policy/revisions.json",
    "withheld.json",
];

/// Required hashed relative paths for a bundle of manifest `format`.
pub fn required_bundle_files(format: &str) -> &'static [&'static str] {
    if matches!(format, BUNDLE_FORMAT_V3 | BUNDLE_FORMAT_V4 | BUNDLE_FORMAT_V5) {
        REQUIRED_BUNDLE_FILES_V3
    } else {
        REQUIRED_BUNDLE_FILES
    }
}

fn is_none_ref(v: &&Option<Value>) -> bool {
    v.is_none()
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Whether two identity labels name the same identity (trimmed, ASCII
/// case-insensitive, as the hub matches labels).
pub fn labels_equal(a: &str, b: &str) -> bool {
    a.trim().eq_ignore_ascii_case(b.trim())
}

/// Normalize an approval decision (`approve` / `approved` -> `approved`, ...).
pub fn normalize_decision(raw: &str) -> String {
    match raw.trim() {
        "approve" | "approved" => "approved",
        "deny" | "denied" => "denied",
        "revoke" | "revoked" => "revoked",
        other => other,
    }
    .to_string()
}

/// Whether a ledger channel produces an `evidence/rows.jsonl` row.
pub fn is_evidence_channel(channel: &str) -> bool {
    channel.starts_with("evidence.")
        || channel.starts_with("agent.approval.")
        || channel.starts_with("agent.deliverable.")
        || channel.starts_with("agent.computation.")
        || channel.starts_with("sdk.")
}

/// The policy revisions a bundle knows, and which one was in force for a
/// given ledger row.
///
/// A revision whose `agent.config.revision` event is in the bundle in clear
/// is *bound*, and it is ordered by that hash-verified event's position in
/// the bundle (`seq` for `hub`, `org_seq` for `org`), never by its time:
/// ledger timestamps have one-second resolution, so a revision committed in
/// the same second as an approval but after it must not count as in force
/// for that approval. A revision listed in `policy/revisions.json` whose
/// config event the bundle carries only as a stub (an `org` bundle stubs
/// every real commit `diff`) is ordered by that stub's position, named by the
/// listed `event_ulid` (a stub keeps its ULID), and stays the hub's word (not
/// bound). A revision the bundle carries no event for is the hub's word,
/// ordered by its listed `created_at`. The exporter and the verifier build
/// the same timeline, so the revision a receipt, artifact or evidence row
/// cites is the verifier's choice, not the exporter's.
#[derive(Debug, Clone, Default)]
pub struct PolicyTimeline {
    /// `(bundle position, revision, instant in nanoseconds)` of each bound
    /// revision, sorted by position.
    bound: Vec<(usize, i64, i128)>,
    /// `(instant, revision)` of each bound revision, sorted, for a lookup
    /// that has no ledger position.
    bound_by_time: Vec<(i128, i64)>,
    /// `(bundle position, revision)` of each listed revision whose config
    /// event the bundle carries as a stub, sorted by position.
    positioned: Vec<(usize, i64)>,
    /// `(instant, revision)` of each listed revision the bundle carries no
    /// event for, sorted.
    listed: Vec<(i128, i64)>,
    /// `(instant, revision)` of every listed revision (positioned or not),
    /// sorted, for a lookup that has no ledger position.
    listed_by_time: Vec<(i128, i64)>,
}

/// An RFC 3339 instant as nanoseconds since the epoch, or `None` when `ts` is
/// not strict RFC 3339.
pub fn ts_nanos(ts: &str) -> Option<i128> {
    if !is_strict_rfc3339(ts) {
        return None;
    }
    ua_core::time::parse_ts(ts).map(|t| t.as_nanosecond())
}

const NANOS_PER_SEC: i128 = 1_000_000_000;

impl PolicyTimeline {
    pub fn build(events: &[BundleLedgerEvent], revisions: &[PolicyRevisionRecord]) -> Self {
        let mut t = Self::default();
        let mut bound_revs = BTreeSet::new();
        for (pos, rev, ts) in config_policy_events(events) {
            if bound_revs.insert(rev)
                && let Some(n) = ts_nanos(&ts)
            {
                t.bound.push((pos, rev, n));
                t.bound_by_time.push((n, rev));
            }
        }
        let ulid_pos: HashMap<&str, usize> =
            events.iter().enumerate().map(|(i, e)| (e.ulid.as_str(), i)).collect();
        for r in revisions.iter().filter(|r| r.kind == "policy") {
            if bound_revs.contains(&r.revision) {
                continue;
            }
            let Some(n) = ts_nanos(&r.created_at) else { continue };
            t.listed_by_time.push((n, r.revision));
            match r.event_ulid.as_deref().and_then(|u| ulid_pos.get(u)) {
                Some(&pos) => t.positioned.push((pos, r.revision)),
                None => t.listed.push((n, r.revision)),
            }
        }
        t.bound.sort_unstable();
        t.bound_by_time.sort_unstable();
        t.positioned.sort_unstable();
        t.listed.sort_unstable();
        t.listed_by_time.sort_unstable();
        t
    }

    /// The bundle position of a bound revision's config event.
    pub fn bound_position(&self, rev: i64) -> Option<usize> {
        self.bound.iter().find(|(_, r, _)| *r == rev).map(|(p, _, _)| *p)
    }

    /// The revisions a row with no ledger position, recorded at `ts`, may
    /// cite on the hub's word: the one in force at the end of the previous
    /// second, and every revision recorded in `ts`'s own second (time has
    /// one-second resolution, so their order against the row is not visible
    /// here; the exporter breaks the tie by ledger position).
    pub fn same_second_candidates(&self, ts: &str) -> Vec<Option<i64>> {
        let Some(at) = ts_nanos(ts) else { return Vec::new() };
        let sec = at.div_euclid(NANOS_PER_SEC) * NANOS_PER_SEC;
        let before =
            |list: &[(i128, i64)]| list.partition_point(|(n, _)| *n < sec).checked_sub(1).map(|i| list[i].1);
        let mut out = vec![before(&self.bound_by_time).max(before(&self.listed_by_time))];
        for list in [&self.bound_by_time, &self.listed_by_time] {
            out.extend(
                list.iter().filter(|(n, _)| *n >= sec && *n < sec + NANOS_PER_SEC).map(|(_, r)| Some(*r)),
            );
        }
        out
    }

    /// Whether the timeline holds any revision at all.
    pub fn is_empty(&self) -> bool {
        self.bound.is_empty() && self.listed_by_time.is_empty()
    }

    /// The revision in force for a row at bundle position `pos` (when the row
    /// is in the bundle) recorded at `ts`, and whether that citation is bound
    /// to a ledger event.
    ///
    /// - Bound revisions count only when their config event precedes the row
    ///   in the bundle. A row with no position (an artifact whose revised
    ///   event is outside the bundle) falls back to time, and a bound
    ///   revision in the same second is then reported as not bound.
    /// - Listed revisions whose config event the bundle carries as a stub
    ///   count only when that stub precedes the row; other listed revisions
    ///   count when listed at or before `ts`. Listed revisions are never
    ///   bound.
    ///
    /// Revisions are numbered in commit order, so the higher candidate wins.
    pub fn in_force_at(&self, pos: Option<usize>, ts: &str) -> Option<(i64, bool)> {
        let at = ts_nanos(ts)?;
        let bound = match pos {
            Some(p) => {
                let idx = self.bound.partition_point(|(q, _, _)| *q < p);
                idx.checked_sub(1).map(|i| (self.bound[i].1, true))
            }
            None => {
                let idx = self.bound_by_time.partition_point(|(n, _)| *n <= at);
                idx.checked_sub(1).map(|i| {
                    let (n, rev) = self.bound_by_time[i];
                    (rev, n.div_euclid(NANOS_PER_SEC) != at.div_euclid(NANOS_PER_SEC))
                })
            }
        };
        let listed = match pos {
            Some(p) => {
                let by_pos = self
                    .positioned
                    .partition_point(|(q, _)| *q < p)
                    .checked_sub(1)
                    .map(|i| self.positioned[i].1);
                let idx = self.listed.partition_point(|(n, _)| *n <= at);
                let by_time = idx.checked_sub(1).map(|i| self.listed[i].1);
                by_pos.max(by_time)
            }
            None => {
                let idx = self.listed_by_time.partition_point(|(n, _)| *n <= at);
                idx.checked_sub(1).map(|i| self.listed_by_time[i].1)
            }
        }
        .map(|rev| (rev, false));
        match (bound, listed) {
            (Some(b), Some(l)) => Some(if l.0 > b.0 { l } else { b }),
            (b, l) => b.or(l),
        }
    }
}

/// Whether `ts` is a strict RFC 3339 timestamp: `YYYY-MM-DDTHH:MM:SS`, an
/// optional fraction of 1 to 9 digits, then `Z` or `±HH:MM`, and nothing else
/// (no RFC 9557 `[...]` annotation, no chosen trailing text).
pub fn is_strict_rfc3339(ts: &str) -> bool {
    let b = ts.as_bytes();
    let digits = |r: std::ops::Range<usize>| b.get(r).is_some_and(|s| s.iter().all(u8::is_ascii_digit));
    if b.len() < 20 || b.len() > 35 {
        return false;
    }
    let head = digits(0..4)
        && b[4] == b'-'
        && digits(5..7)
        && b[7] == b'-'
        && digits(8..10)
        && (b[10] == b'T' || b[10] == b't')
        && digits(11..13)
        && b[13] == b':'
        && digits(14..16)
        && b[16] == b':'
        && digits(17..19);
    if !head {
        return false;
    }
    let mut i = 19;
    if b.get(i) == Some(&b'.') {
        let start = i + 1;
        i = start;
        while i < b.len() && b[i].is_ascii_digit() {
            i += 1;
        }
        if i == start || i - start > 9 {
            return false;
        }
    }
    let tz_ok = match &b[i..] {
        [b'Z'] | [b'z'] => true,
        [b'+' | b'-', h1, h2, b':', m1, m2] => [h1, h2, m1, m2].iter().all(|c| c.is_ascii_digit()),
        _ => false,
    };
    tz_ok && ua_core::time::parse_ts(ts).is_some()
}

/// Whether a bundle row is hash-verified: in clear and carrying an
/// `entry_hash`. Only such rows may make a claim `verified`; an unhashed
/// legacy row or a stub is never evidence.
pub fn is_hash_verified(ev: &BundleLedgerEvent) -> bool {
    !ev.redacted && ev.entry_hash.is_some()
}

/// Who owns a default-ledger row, as far as recorded facts prove it
/// (ORG-EVENT-DEFAULT: the hub writes most organizations' events to the
/// default organization's ledger).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowOwner {
    /// Provably the default organization's own row.
    Default,
    /// Provably another organization's row.
    Foreign,
    /// Neither the row nor the facts prove its owner.
    Unknown,
}

/// The entity kinds a row's owner can be looked up by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OwnedEntity {
    Approval,
    Deliverable,
    Task,
    Token,
    Credential,
    Session,
    Checkpoint,
}

/// Ownership facts beyond the row itself. The exporter answers from the
/// checkpoint's frozen snapshot; the `--hub-bundle` cross-check answers from
/// the verified hub bundle. Neither reads live tables.
pub trait OwnerFacts {
    /// `Some(true)`: the default organization's; `Some(false)`: another
    /// organization's; `None`: not known.
    fn entity(&self, kind: OwnedEntity, id: &str) -> Option<bool>;
}

/// Payload keys that carry a caller label. The hub writes them as `null` for
/// another organization's row (`ledger_text` / `ledger_label`), so a set
/// label proves the default organization's own row.
pub const OWNER_LABEL_KEYS: [&str; 6] =
    ["agent", "agent_label", "node", "actor", "requested_by", "resolved_by"];

/// Families whose writers record another organization's row with the neutral
/// originator `system` (or none) and `null` labels (`emit` in the agents,
/// tasks and node-queue families; `ledger_originator` for approvals).
pub fn neutral_originator_family(channel: &str) -> bool {
    channel.starts_with("agent.approval.")
        || channel.starts_with("agent.task.")
        || channel.starts_with("agent.token.")
        || channel.starts_with("agent.session.")
        || channel.starts_with("hub.session_credential.")
}

/// Whether [`row_owner`] has a rule for `channel`. Every channel the egress
/// allow-list exports in clear must (pinned by a test over the rule table);
/// a row of any other channel is of unknown owner.
pub fn has_ownership_arm(channel: &str) -> bool {
    channel == CONFIG_REVISION_CHANNEL
        || channel == "agent.policy.observed"
        || channel == crate::ledger::ACTOR_MARKER_CHANNEL
        || channel == "agent.mcp_server"
        || channel.starts_with("agent.oauth.")
        || channel.starts_with("evidence.key.")
        || channel.starts_with("evidence.checkpoint.")
        || channel.starts_with("agent.deliverable.")
        // `agent.board.posted`, `agent.cost.recorded`, `agent.budget.*`,
        // `agent.steering.*` and `agent.computation.*` always carry their
        // row's `org_id`, which decides (rule 1 of [`row_owner`]).
        || channel == "agent.board.posted"
        || channel == "agent.cost.recorded"
        || channel.starts_with("agent.budget.")
        || channel == "agent.steering.nudge"
        || channel == "agent.steering.halt"
        || channel.starts_with("agent.computation.")
        || channel == "agent.profile.revision"
        || channel == "agent.git.merged"
        || channel == "agent.github.pr_merged"
        || channel.starts_with("agent.github.policy_authorization.")
        || channel == "agent.dispatch.transition"
        || channel == "agent.delegation.created"
        || channel == "agent.delegation.claimed"
        || neutral_originator_family(channel)
}

fn id_text(v: &Value) -> Option<String> {
    v.as_str().map(str::to_string).or_else(|| v.as_i64().map(|n| n.to_string()))
}

/// Every id in `ids` resolved: all the default organization's → `Default`;
/// any another organization's → `Foreign`; otherwise `Unknown`.
fn owner_of_all(facts: &dyn OwnerFacts, kind: OwnedEntity, ids: Option<&Value>) -> RowOwner {
    let ids: Vec<Option<String>> = match ids {
        Some(Value::Array(a)) if !a.is_empty() => a.iter().map(id_text).collect(),
        Some(v @ (Value::String(_) | Value::Number(_))) => vec![id_text(v)],
        _ => return RowOwner::Unknown,
    };
    let mut all_default = true;
    for id in ids {
        match id.and_then(|id| facts.entity(kind, &id)) {
            Some(false) => return RowOwner::Foreign,
            Some(true) => {}
            None => all_default = false,
        }
    }
    if all_default { RowOwner::Default } else { RowOwner::Unknown }
}

/// The owner of an allow-listed default-ledger row, from the facts the row
/// records and, failing those, the entity facts. One rule for the exporter
/// and the `--hub-bundle` cross-check:
///
/// 1. A payload `org_id` decides.
/// 2. Hub-level configuration (policy revisions, the MCP registry, OAuth,
///    evidence keys, the ledger's stamping boundary) is the default
///    organization's; an evidence checkpoint's
///    rows are its checkpoint's organization's (a `hub` checkpoint is the
///    default organization's).
/// 3. In a family whose writers neutralize other organizations' rows, a
///    non-`system` originator or a set caller label proves the default
///    organization's row (the CLI's `ua init` and `ua token` rows, a deleted
///    task's completion by its agent).
/// 4. The row's approval, deliverable, task, token, credential or session
///    ids, looked up in `facts`.
/// 5. An approval row with no labels and a neutral originator is another
///    organization's: the hub always labels the default organization's.
/// 6. Otherwise the owner is unknown.
pub fn row_owner(
    channel: &str,
    payload: &Value,
    originator: Option<&str>,
    facts: &dyn OwnerFacts,
) -> RowOwner {
    use OwnedEntity as E;
    if let Some(o) = payload.get("org_id") {
        return match o.as_str() {
            Some(o) if o == ua_core::DEFAULT_ORG => RowOwner::Default,
            Some(_) => RowOwner::Foreign,
            None => RowOwner::Unknown,
        };
    }
    if channel == CONFIG_REVISION_CHANNEL
        || channel == "agent.policy.observed"
        || channel == crate::ledger::ACTOR_MARKER_CHANNEL
        || channel == "agent.mcp_server"
        || channel.starts_with("agent.oauth.")
        || channel.starts_with("evidence.key.")
    {
        return RowOwner::Default;
    }
    if channel.starts_with("evidence.checkpoint.") {
        if payload.get("class").and_then(Value::as_str) == Some("hub") {
            return RowOwner::Default;
        }
        return owner_of_all(facts, E::Checkpoint, payload.get("checkpoint_id"));
    }
    if !has_ownership_arm(channel) {
        return RowOwner::Unknown;
    }
    if neutral_originator_family(channel) {
        let labelled_originator = originator.is_some_and(|o| !o.trim().is_empty() && o != "system");
        let labelled_payload = OWNER_LABEL_KEYS
            .iter()
            .any(|k| payload.get(*k).and_then(Value::as_str).is_some_and(|l| !l.trim().is_empty()));
        if labelled_originator || labelled_payload {
            return RowOwner::Default;
        }
    }
    let by_id = match channel {
        c if c.starts_with("agent.approval.") => owner_of_all(facts, E::Approval, payload.get("approval_id")),
        c if c.starts_with("agent.deliverable.") => {
            owner_of_all(facts, E::Deliverable, payload.get("deliverable_id"))
        }
        c if c.starts_with("agent.task.") => owner_of_all(facts, E::Task, payload.get("task_id")),
        "agent.git.merged" | "agent.github.pr_merged" | "agent.dispatch.transition" => {
            owner_of_all(facts, E::Task, payload.get("task_id"))
        }
        // A delegation is always its task's organization's.
        "agent.delegation.created" | "agent.delegation.claimed" => {
            owner_of_all(facts, E::Task, payload.get("task_id"))
        }
        c if c.starts_with("agent.github.policy_authorization.") => {
            owner_of_all(facts, E::Task, payload.get("task_id"))
        }
        "agent.token.issued" => owner_of_all(facts, E::Token, payload.get("token_id")),
        "agent.token.rotated" => owner_of_all(facts, E::Token, payload.get("new_token_id")),
        "agent.token.revoked" => owner_of_all(facts, E::Token, payload.get("token_ids")),
        c if c.starts_with("hub.session_credential.") => {
            owner_of_all(facts, E::Credential, payload.get("credential_id"))
        }
        "agent.session.reaped" => owner_of_all(facts, E::Session, payload.get("session_ids")),
        _ => RowOwner::Unknown,
    };
    if by_id == RowOwner::Unknown && channel.starts_with("agent.approval.") {
        return RowOwner::Foreign;
    }
    by_id
}

/// Whether a bundle holds every row that could bear on its claims since the
/// ledger began: a `hub` bundle that starts at `seq` 1, carries no unhashed
/// legacy prefix, and has no stub (a stub's channel is not visible, so it
/// could be a config or release event). Only then is an absence ("no policy
/// in force", "never released", "no listed revision without a config event")
/// the verifier's finding rather than the hub's word.
///
/// An `org` bundle never qualifies. Its window is folded over hashed rows
/// only: unhashed legacy rows before the first hashed row (a ledger that
/// began before hashing) are invisible to it, and its signed checkpoint does
/// not commit to their count, so starting at the genesis hash does not prove
/// the bundle starts at the ledger's beginning. A non-default organization's
/// config, approval and release events sit in the default ledger
/// (ORG-EVENT-DEFAULT) in any case. The exporter and the verifier decide it
/// with this one function.
pub fn bundle_complete_from_genesis(
    class: CheckpointClass,
    events: &[BundleLedgerEvent],
    unhashed_legacy_rows: u64,
) -> bool {
    class == CheckpointClass::Hub
        && unhashed_legacy_rows == 0
        && !events.iter().any(|e| e.redacted)
        && events.first().and_then(|e| e.seq) == Some(1)
}

/// `(bundle position, revision, created_at)` of every hash-verified
/// `kind = "policy"` `agent.config.revision` event in `events`.
pub fn config_policy_events(events: &[BundleLedgerEvent]) -> Vec<(usize, i64, String)> {
    let mut out = Vec::new();
    for (pos, ev) in
        events.iter().enumerate().filter(|(_, e)| is_hash_verified(e) && e.channel == CONFIG_REVISION_CHANNEL)
    {
        let Ok(p) = parse_strict_json(&ev.payload) else { continue };
        if p.get("kind").and_then(Value::as_str) == Some("policy")
            && let Some(rev) = p.get("revision").and_then(Value::as_i64)
        {
            out.push((pos, rev, ev.created_at.clone()));
        }
    }
    out
}

/// Bundle position of the hash-verified `agent.deliverable.revised` event
/// recording each raw revision id. An artifact's policy citation is ordered
/// by that event, like every other row's.
pub fn revised_event_positions(events: &[BundleLedgerEvent]) -> HashMap<i64, usize> {
    let mut out = HashMap::new();
    for (pos, ev) in events
        .iter()
        .enumerate()
        .filter(|(_, e)| is_hash_verified(e) && e.channel == "agent.deliverable.revised")
    {
        let Ok(p) = parse_strict_json(&ev.payload) else { continue };
        if let Some(rid) = p.get("revision_id").and_then(Value::as_i64) {
            out.entry(rid).or_insert(pos);
        }
    }
    out
}

/// The approval id an `agent.approval.requested` payload names: `approval_id`
/// in this hub's events, or `ref_id` (a decimal string, with `kind:
/// "approval"`) in events imported from the previous hub. An imported request
/// records no `requested_by` pair, so its receipt decides by labels; without
/// this, every imported approval would read as having no request at all and
/// export would refuse it as `requester_pair_unavailable`.
pub fn requested_approval_id(payload: &Value) -> Option<i64> {
    requested_approval_id_and_source(payload).map(|(aid, _)| aid)
}

/// [`requested_approval_id`] and which key named it:
/// [`REQUESTED_ID_BY_APPROVAL_ID`] (preferred when a row carries both) or
/// [`REQUESTED_ID_BY_REF_ID`] (the imported shape).
pub fn requested_approval_id_and_source(payload: &Value) -> Option<(i64, &'static str)> {
    if let Some(aid) = payload.get("approval_id").and_then(Value::as_i64) {
        return Some((aid, REQUESTED_ID_BY_APPROVAL_ID));
    }
    if payload.get("kind").and_then(Value::as_str) != Some("approval") {
        return None;
    }
    let raw = payload.get("ref_id").and_then(Value::as_str)?;
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse().ok().map(|aid| (aid, REQUESTED_ID_BY_REF_ID))
}

/// `requested_id_source` when the requested event names its approval by
/// `approval_id` (this hub's events).
pub const REQUESTED_ID_BY_APPROVAL_ID: &str = "approval_id";

/// `requested_id_source` when the requested event names its approval by
/// `ref_id` with `kind: "approval"` (events imported from the previous hub):
/// a fallback, so the receipt says so.
pub const REQUESTED_ID_BY_REF_ID: &str = "ref_id";

/// The hash-verified approval history in a bundle's unredacted rows.
#[derive(Debug, Clone, Default)]
pub struct ApprovalHistory {
    /// Raw approval id -> indexes of its `agent.approval.resolved` events, in
    /// ledger order.
    pub resolved: BTreeMap<i64, Vec<usize>>,
    /// Raw approval id -> index of its (latest) `agent.approval.requested`.
    pub requested: BTreeMap<i64, usize>,
    /// Parsed payload per event index.
    pub payloads: BTreeMap<usize, Value>,
}

impl ApprovalHistory {
    pub fn build(events: &[BundleLedgerEvent]) -> Self {
        let mut h = Self::default();
        for (idx, ev) in events.iter().enumerate() {
            if !is_hash_verified(ev) || !ev.channel.starts_with("agent.approval.") {
                continue;
            }
            let Ok(p) = parse_strict_json(&ev.payload) else { continue };
            let aid = if ev.channel == "agent.approval.requested" {
                requested_approval_id(&p)
            } else {
                p.get("approval_id").and_then(Value::as_i64)
            };
            let Some(aid) = aid else { continue };
            match ev.channel.as_str() {
                "agent.approval.resolved" => h.resolved.entry(aid).or_default().push(idx),
                "agent.approval.requested" => {
                    h.requested.insert(aid, idx);
                }
                _ => continue,
            }
            h.payloads.insert(idx, p);
        }
        h
    }

    /// The decision of the latest resolution of `aid` in the bundle.
    pub fn latest_decision(&self, aid: i64) -> Option<String> {
        let idx = *self.resolved.get(&aid)?.last()?;
        self.payloads.get(&idx)?.get("decision").and_then(Value::as_str).map(normalize_decision)
    }
}

/// A release lifecycle event (`agent.deliverable.released` or
/// `.release_cancelled`) in a bundle's unredacted rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseEvent {
    pub idx: usize,
    pub cancelled: bool,
    pub revision_id: Option<i64>,
    pub deliverable_id: Option<i64>,
    pub sha256: String,
    pub approval_id: Option<i64>,
}

pub fn release_events(events: &[BundleLedgerEvent]) -> Vec<ReleaseEvent> {
    let mut out = Vec::new();
    for (idx, ev) in events.iter().enumerate() {
        let cancelled = match ev.channel.as_str() {
            "agent.deliverable.released" => false,
            "agent.deliverable.release_cancelled" => true,
            _ => continue,
        };
        if !is_hash_verified(ev) {
            continue;
        }
        let Ok(p) = parse_strict_json(&ev.payload) else { continue };
        out.push(ReleaseEvent {
            idx,
            cancelled,
            revision_id: p.get("revision_id").and_then(Value::as_i64),
            deliverable_id: p.get("deliverable_id").and_then(Value::as_i64),
            sha256: p.get("sha256").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase(),
            approval_id: p.get("approval_id").and_then(Value::as_i64),
        });
    }
    out
}

/// What the hash-verified rows say about one artifact revision's release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReleaseState {
    /// No release event for it in the bundle.
    NoEvent,
    /// Released under this raw approval id, whose latest resolution in the
    /// bundle approves it, with no later cancellation.
    Released(i64),
    /// A release event exists, but it was cancelled, or its approval's latest
    /// resolution is a deny or revoke.
    Revoked,
    /// A release event exists, but its approval's resolution is not in the
    /// bundle.
    ApprovalNotInBundle,
}

/// Derive the release state of the revision whose release events are
/// `matching` (in ledger order).
pub fn release_state(matching: &[&ReleaseEvent], history: &ApprovalHistory) -> ReleaseState {
    let Some(last_release) = matching.iter().rev().find(|e| !e.cancelled) else {
        return if matching.is_empty() { ReleaseState::NoEvent } else { ReleaseState::Revoked };
    };
    let cancelled_after = matching
        .iter()
        .any(|e| e.cancelled && e.idx > last_release.idx && e.approval_id == last_release.approval_id);
    if cancelled_after {
        return ReleaseState::Revoked;
    }
    let Some(aid) = last_release.approval_id else { return ReleaseState::ApprovalNotInBundle };
    match history.latest_decision(aid).as_deref() {
        Some("approved") => ReleaseState::Released(aid),
        Some(_) => ReleaseState::Revoked,
        None => ReleaseState::ApprovalNotInBundle,
    }
}

/// Derive the evidence row for an unredacted evidence-channel event from its
/// hash-verified fields. `task_id` and `approval_id` carry the payload's raw
/// hub ids; an `org` exporter maps them to dense ordinals (or `None`).
pub fn derive_evidence_row(
    pos: usize,
    ev: &BundleLedgerEvent,
    parsed: &Value,
    policies: &PolicyTimeline,
) -> EvidenceRow {
    let mut labels = vec![ev.channel.clone()];
    if ev.channel.starts_with("sdk.") {
        labels.push("client_asserted".into());
    }
    EvidenceRow {
        id: ev.ulid.clone(),
        kind: ev.channel.clone(),
        org_id: ev.org_id.clone(),
        task_id: parsed.get("task_id").and_then(Value::as_i64),
        run_id: parsed.get("run_id").and_then(Value::as_str).map(str::to_string),
        attempt: parsed.get("attempt").and_then(Value::as_i64),
        policy_revision: policies.in_force_at(Some(pos), &ev.created_at).map(|(rev, _)| rev),
        approval_id: parsed.get("approval_id").and_then(Value::as_i64),
        labels,
        created_at: normalize_ts_utc(&ev.created_at),
    }
}

/// Normalize any RFC 3339 timestamp (`Z`, `+00:00`, or an arbitrary offset) to
/// canonical RFC 3339 UTC (`YYYY-MM-DDTHH:MM:SSZ`, preserving subseconds if
/// non-zero). Returns `raw` unchanged if unparseable.
pub fn normalize_ts_utc(raw: &str) -> String {
    let Some(ts) = ua_core::time::parse_ts(raw.trim()) else {
        return raw.to_string();
    };
    let nanos = ts.subsec_nanosecond();
    if nanos == 0 {
        ts.strftime("%Y-%m-%dT%H:%M:%SZ").to_string()
    } else {
        let frac = format!("{nanos:09}");
        let trimmed = frac.trim_end_matches('0');
        format!("{}.{trimmed}Z", ts.strftime("%Y-%m-%dT%H:%M:%S"))
    }
}

/// Compare two timestamps by instant when both parse as RFC 3339 (so `…Z` and
/// `…+00:00` at the same instant compare `Equal`), falling back to lexical
/// comparison only if either fails to parse.
pub fn cmp_ts(a: &str, b: &str) -> Ordering {
    match (ua_core::time::parse_ts(a.trim()), ua_core::time::parse_ts(b.trim())) {
        (Some(ta), Some(tb)) => ta.cmp(&tb),
        _ => a.cmp(b),
    }
}

/// Extract the sorted list of tools requiring separation of duties from a
/// parsed `config_revisions.document` JSON value.
///
/// Separation of duties is read strictly from the policy document rather than
/// stamped by the exporter:
/// - Explicit top-level `sod_tools` string array (if present).
/// - Any rule in `rules` with `action == "require_approval"` and an explicit
///   separation-of-duties clause (`separation_of_duties: true`,
///   `require_distinct_approver: true`, or `different_approver: true`).
pub fn extract_sod_tools_from_doc(doc: &Value) -> Vec<String> {
    let mut tools = BTreeSet::new();
    let Some(obj) = doc.as_object() else {
        return Vec::new();
    };
    if let Some(arr) = obj.get("sod_tools").and_then(Value::as_array) {
        for item in arr {
            if let Some(s) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                tools.insert(s.to_string());
            }
        }
    }
    if let Some(rules) = obj.get("rules").and_then(Value::as_array) {
        for rule in rules {
            let Some(r) = rule.as_object() else { continue };
            if r.get("action").and_then(Value::as_str) != Some("require_approval") {
                continue;
            }
            let explicit_sod = r
                .get("separation_of_duties")
                .and_then(Value::as_bool)
                .or_else(|| r.get("require_distinct_approver").and_then(Value::as_bool))
                .or_else(|| r.get("different_approver").and_then(Value::as_bool));
            if explicit_sod == Some(true)
                && let Some(tool) =
                    r.get("tool").and_then(Value::as_str).map(str::trim).filter(|s| !s.is_empty())
            {
                tools.insert(tool.to_string());
            }
        }
    }
    tools.into_iter().collect()
}

/// Manifest counts for quick auditing and completeness cross-checks.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestCounts {
    pub events: u64,
    #[serde(default)]
    pub redacted_events: u64,
    pub unhashed_legacy_prefix: u64,
    pub approvals: u64,
    pub evidence_rows: u64,
    pub policy_revisions: u64,
    pub artifacts: u64,
    pub withheld_total: u64,
    /// Number of entries in `computations/definitions.json` (format
    /// [`BUNDLE_FORMAT_V3`] only; omitted on v1/v2 manifests so their digests
    /// stay byte-identical).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub computation_definitions: Option<u64>,
}

/// `manifest.json`: covers every hashed file in the bundle.
///
/// `digest` is the hex SHA-256 of the canonical JSON of this struct with the
/// `digest` field removed. `producer.json` is never listed in `files`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleManifest {
    pub format: String,
    /// Canonicalization scheme (`"rfc8785-jcs"` in [`BUNDLE_FORMAT_V4`]; omitted in `v1`–`v3`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub canonicalization: Option<String>,
    pub class: CheckpointClass,
    pub org_id: Option<String>,
    pub artifact_content: String,
    pub window: Window,
    pub counts: ManifestCounts,
    pub files: BTreeMap<String, String>,
    pub digest: String,
    /// The external anchor (S6), when the export recorded one. Absent from
    /// the digest body when `None`, so an unanchored bundle's digest is the
    /// one it had before anchors existed. A verifier built before S6 refuses
    /// an anchored manifest on parse (`deny_unknown_fields`): fail-closed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<Value>,
    /// Optional RFC 6962 Merkle metadata (`ua.evidence.bundle.v4` only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub merkle: Option<UaV4MerkleRef>,
}

#[derive(Serialize)]
struct ManifestWithoutDigest<'a> {
    #[serde(skip_serializing_if = "is_none_ref")]
    anchor: &'a Option<Value>,
    artifact_content: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    canonicalization: Option<&'a str>,
    class: CheckpointClass,
    counts: &'a ManifestCounts,
    files: &'a BTreeMap<String, String>,
    format: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    merkle: Option<&'a UaV4MerkleRef>,
    org_id: &'a Option<String>,
    window: &'a Window,
}

impl BundleManifest {
    /// Recompute the bundle digest: SHA-256 of canonical JSON with `digest`
    /// removed (RFC 8785 JCS for `v4`, legacy canonical JSON for `v1`–`v3`).
    pub fn recompute_digest(&self) -> UaResult<String> {
        let body = ManifestWithoutDigest {
            anchor: &self.anchor,
            artifact_content: &self.artifact_content,
            canonicalization: self.canonicalization.as_deref(),
            class: self.class,
            counts: &self.counts,
            files: &self.files,
            format: &self.format,
            merkle: self.merkle.as_ref(),
            org_id: &self.org_id,
            window: &self.window,
        };
        let bytes = serialize_bundle_json(&body, &self.format)?;
        Ok(sha256_hex(&bytes))
    }
}

/// `producer.json`: operational metadata, reported by the verifier, never
/// listed in `manifest.json` and never hashed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProducerInfo {
    pub exported_at: String,
    pub host: String,
    pub tool_version: String,
}

/// One line in `ledger/events.jsonl`.
///
/// - Class `hub` carries `seq` (global) and omits `org_seq`.
/// - Class `org` carries `org_seq` (absolute from genesis) and omits `seq`.
/// - For unredacted rows, `payload` stays the exact raw SQLite
///   `event_log.payload` text so the verifier recomputes `entry_hash`
///   byte-identically under `hash_v`.
/// - For withheld/redacted private rows (`redacted: true`), `channel` is
///   `"[redacted]"`, `payload` is `""`, `originator`/`episode_id`/
///   `causal_parent_id`/`dedupe_key` are `None`, and only chain metadata
///   (`prev_hash`, `entry_hash`, `hash_v`, `org_id`, `ulid`, `created_at`,
///   `redacted_class`) is kept so chain continuity holds while the verifier
///   reports per-row verification coverage explicitly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleLedgerEvent {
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
    #[serde(default, skip_serializing_if = "is_false")]
    pub redacted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub redacted_class: Option<String>,
}

/// `ledger/checkpoint.json`: the checkpoint record + digest + signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BundleCheckpointFile {
    pub format: String,
    pub checkpoint: Checkpoint,
    pub digest: String,
    pub signature: Option<String>,
}

/// Identity reference inside an approval receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptActor {
    pub label: String,
    /// `"human"`, `"agent"`, or `"service"`.
    pub kind: String,
}

/// Resolver reference inside an approval receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptResolver {
    pub label: String,
    pub kind: String,
    /// Transport adapter (`ui`, `http`, `mcp`, `cli`, `slack`, ...).
    pub transport: Option<String>,
}

/// A verified `(kind, id)` principal pair inside an approval receipt
/// (format [`BUNDLE_FORMAT_V2`]), copied from the approval event that records
/// it (`requested_by_kind` / `_id`, `resolved_by_kind` / `_id`). The kind is
/// the principal vocabulary (`agent`, `node`, `user`, ...), not the receipt
/// actor's `human` / `agent` / `service`. A pair is compared whole, never as
/// an id alone: the kinds are separate namespaces.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptPair {
    pub kind: String,
    pub id: String,
}

impl ReceiptPair {
    /// The pair on an approval event payload for `side` (`requested_by`,
    /// `resolved_by`), or `None` when it was not recorded: both keys must be
    /// strings, and an absent or `null` key means not recorded.
    pub fn from_event(payload: &Value, side: &str) -> Option<Self> {
        let kind = payload.get(format!("{side}_kind"))?.as_str()?;
        let id = payload.get(format!("{side}_id"))?.as_str()?;
        Some(Self { kind: kind.to_string(), id: id.to_string() })
    }
}

/// Where a format [`BUNDLE_FORMAT_V2`] receipt's requester pair was read
/// (`requester_pair_source`): the `agent.approval.requested` event in this
/// bundle.
pub const REQUESTER_PAIR_SOURCE_BUNDLE: &str = "bundle";

/// `requester_pair_source` when the requested event is not in the bundle: the
/// pair (or its absence) comes from that hash-chained ledger event before the
/// checkpoint, named by `requester_pair_ref`. Hub-asserted.
pub const REQUESTER_PAIR_SOURCE_LEDGER: &str = "ledger";

/// `requester_pair_source` for a migration-spanning non-default `org` bundle
/// receipt whose `agent.approval.resolved` event sits in the organization's own
/// ledger while its pre-migration `agent.approval.requested` event still sits
/// in `DEFAULT_ORG` (`docs/org-approval-events.md`, Case B). Hashed into
/// `receipt_id`; `requester_pair`, `requester_pair_ref`, and
/// `requested_id_source` are absent, and the count of such receipts in an `org`
/// bundle is bounded by `withheld.classes["approvals_in_default_ledger"]`.
pub const REQUESTER_PAIR_SOURCE_LEGACY_DEFAULT: &str = "legacy_default";

/// `resolver_is_requester_source` when both pairs decide it.
pub const RESOLVER_IS_REQUESTER_BY_PAIR: &str = "pair";

/// `resolver_is_requester_source` when a pair is missing and the two labels
/// (both in clear) decide it. The resolver's `kind` follows: a same-label
/// human's denial is reported as `agent`.
pub const RESOLVER_IS_REQUESTER_BY_LABEL: &str = "label";

/// `resolver_is_requester_source` when a pair is missing and a label is a
/// [`LABEL_PLACEHOLDER`]: the checkpoint's recorded fact decides it.
pub const RESOLVER_IS_REQUESTER_BY_SNAPSHOT: &str = "snapshot";

/// The export error code when a receipt's `agent.approval.requested` event is
/// neither in the bundle nor in the hash-chained ledger before the checkpoint.
/// Export fails closed rather than decide by labels.
pub const REQUESTER_PAIR_UNAVAILABLE: &str = "requester_pair_unavailable";

/// The `agent.approval.requested` ledger row a hub-asserted requester pair was
/// read from (`requester_pair_ref`, format [`BUNDLE_FORMAT_V2`]). The position
/// uses the bundle's own sequence: `seq` (global) in a `hub` bundle, `org_seq`
/// (organization-local) in an `org` bundle. `head_hash` is that row's
/// `entry_hash`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptPairRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_seq: Option<i64>,
    pub head_hash: String,
}

/// Which rule decides `resolver_is_requester` for a receipt: the
/// [`RESOLVER_IS_REQUESTER_BY_PAIR`], [`RESOLVER_IS_REQUESTER_BY_LABEL`] or
/// [`RESOLVER_IS_REQUESTER_BY_SNAPSHOT`] arm of
/// [`receipt_resolver_is_requester`].
pub fn receipt_resolver_is_requester_source(
    requester_pair: Option<&ReceiptPair>,
    resolver_pair: Option<&ReceiptPair>,
    requester_label: &str,
    resolver_label: &str,
) -> &'static str {
    if requester_pair.is_some() && resolver_pair.is_some() {
        RESOLVER_IS_REQUESTER_BY_PAIR
    } else if requester_label == LABEL_PLACEHOLDER || resolver_label == LABEL_PLACEHOLDER {
        RESOLVER_IS_REQUESTER_BY_SNAPSHOT
    } else {
        RESOLVER_IS_REQUESTER_BY_LABEL
    }
}

/// Whether the resolver is the requester, as a receipt decides it: by the
/// verified pairs when both are recorded (kind and id, never an id alone), by
/// the labels otherwise. `None` when neither can decide (no pair on one side
/// and a label that is a [`LABEL_PLACEHOLDER`]): the caller falls back to the
/// hub's recorded fact.
pub fn receipt_resolver_is_requester(
    requester_pair: Option<&ReceiptPair>,
    resolver_pair: Option<&ReceiptPair>,
    requester_label: &str,
    resolver_label: &str,
) -> Option<bool> {
    if let (Some(req), Some(res)) = (requester_pair, resolver_pair) {
        return Some(req == res);
    }
    if requester_label == LABEL_PLACEHOLDER || resolver_label == LABEL_PLACEHOLDER {
        return None;
    }
    Some(labels_equal(requester_label, resolver_label))
}

/// Ledger event pointer inside an approval receipt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptLedgerRef {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub seq: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub org_seq: Option<i64>,
    pub hash: String,
}

/// Artifact revision bound to a one-time approval.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoveredArtifact {
    pub id: String,
    pub revision: i64,
    pub sha256: String,
}

/// `approvals/<id>.json`: one deterministic receipt per approval in range
/// (`docs/evidence-export.md`, The approval receipt).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalReceipt {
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
    /// The requester's verified pair, from the `agent.approval.requested`
    /// event (format [`BUNDLE_FORMAT_V2`] only). Absent when not recorded: a
    /// pre-upgrade request, a caller with no principal, or another
    /// organization's approval in a `hub` bundle (its pair is `null` there).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester_pair: Option<ReceiptPair>,
    /// The resolver's verified pair, from the `agent.approval.resolved` event
    /// this receipt binds (format [`BUNDLE_FORMAT_V2`] only). Absent when not
    /// recorded, as for [`Self::requester_pair`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolver_pair: Option<ReceiptPair>,
    /// Where [`Self::requester_pair`] (or its absence) was read (format
    /// [`BUNDLE_FORMAT_V2`], the default organization's approvals only):
    /// [`REQUESTER_PAIR_SOURCE_BUNDLE`] or [`REQUESTER_PAIR_SOURCE_LEDGER`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester_pair_source: Option<String>,
    /// Which key of the `agent.approval.requested` event named this approval
    /// (format [`BUNDLE_FORMAT_V2`], the default organization's approvals
    /// only): [`REQUESTED_ID_BY_APPROVAL_ID`] or the imported
    /// [`REQUESTED_ID_BY_REF_ID`]. Recomputed by the verifier when the event is
    /// in the bundle; hub-asserted with a `ledger` source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requested_id_source: Option<String>,
    /// The ledger row a [`REQUESTER_PAIR_SOURCE_LEDGER`] pair was read from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requester_pair_ref: Option<ReceiptPairRef>,
    /// Whether the resolver is the requester. Recomputed from the two pairs
    /// when both are present, else from the labels when both are in clear;
    /// the exporter's word when a label is a [`LABEL_PLACEHOLDER`] and a pair
    /// is missing (another organization's labels in a `hub` bundle).
    pub resolver_is_requester: bool,
    /// Which rule decided [`Self::resolver_is_requester`] (format
    /// [`BUNDLE_FORMAT_V2`]): `pair`, `label` or `snapshot`, recomputed by the
    /// verifier from the pairs and labels present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolver_is_requester_source: Option<String>,
    /// `"approved"`, `"denied"`, or `"revoked"`. Free-text reasons are not
    /// carried: they are not in the ledger and change on a later resolution.
    pub decision: String,
    pub decided_at: String,
    pub expires_at: Option<String>,
    pub ledger: ReceiptLedgerRef,
    pub run_id: Option<String>,
    pub attempt: Option<i64>,
    pub covers: Vec<CoveredArtifact>,
}

#[derive(Serialize)]
struct ReceiptWithoutId<'a> {
    action_digest: &'a str,
    approval_id: i64,
    attempt: Option<i64>,
    covers: &'a [CoveredArtifact],
    decided_at: &'a str,
    decision: &'a str,
    expires_at: &'a Option<String>,
    ledger: &'a ReceiptLedgerRef,
    org_id: &'a str,
    policy_digest: &'a Option<String>,
    policy_revision: Option<i64>,
    request_digest: &'a str,
    requester: &'a ReceiptActor,
    // Left out when absent, so a receipt without pairs (every format v1
    // receipt) keeps the `receipt_id` it had before pairs existed.
    #[serde(skip_serializing_if = "is_none_pair")]
    requester_pair: &'a Option<ReceiptPair>,
    resolver: &'a ReceiptResolver,
    #[serde(skip_serializing_if = "is_none_pair")]
    resolver_pair: &'a Option<ReceiptPair>,
    #[serde(skip_serializing_if = "Option::is_none")]
    requested_id_source: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    requester_pair_ref: Option<&'a ReceiptPairRef>,
    #[serde(skip_serializing_if = "Option::is_none")]
    requester_pair_source: Option<&'a str>,
    resolver_is_requester: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    resolver_is_requester_source: Option<&'a str>,
    run_id: &'a Option<String>,
    tool: &'a str,
}

fn is_none_pair(v: &&Option<ReceiptPair>) -> bool {
    v.is_none()
}

impl ApprovalReceipt {
    /// Deterministic `receipt_id`: SHA-256 of the canonical JSON of every field
    /// except `receipt_id` (`v1`–`v3` canonical form).
    pub fn compute_receipt_id(&self) -> UaResult<String> {
        self.compute_receipt_id_for_format(BUNDLE_FORMAT_V3)
    }

    /// Deterministic `receipt_id` for `format`: RFC 8785 safe-integer JCS when
    /// `format` is [`BUNDLE_FORMAT_V4`], and legacy canonical JSON for `v1`–`v3`.
    pub fn compute_receipt_id_for_format(&self, format: &str) -> UaResult<String> {
        let body = ReceiptWithoutId {
            action_digest: &self.action_digest,
            approval_id: self.approval_id,
            attempt: self.attempt,
            covers: &self.covers,
            decided_at: &self.decided_at,
            decision: &self.decision,
            expires_at: &self.expires_at,
            ledger: &self.ledger,
            org_id: &self.org_id,
            policy_digest: &self.policy_digest,
            policy_revision: self.policy_revision,
            request_digest: &self.request_digest,
            requester: &self.requester,
            requester_pair: &self.requester_pair,
            resolver: &self.resolver,
            resolver_pair: &self.resolver_pair,
            requester_pair_ref: self.requester_pair_ref.as_ref(),
            requester_pair_source: self.requester_pair_source.as_deref(),
            requested_id_source: self.requested_id_source.as_deref(),
            resolver_is_requester: self.resolver_is_requester,
            resolver_is_requester_source: self.resolver_is_requester_source.as_deref(),
            run_id: &self.run_id,
            tool: &self.tool,
        };
        let bytes = serialize_bundle_json(&body, format)?;
        Ok(sha256_hex(&bytes))
    }
}

/// One line in `evidence/rows.jsonl`.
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

/// One entry in `policy/revisions.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyRevisionRecord {
    /// Hub-wide `config_revisions.id` (present in `hub` bundles, omitted in `org` bundles).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    pub kind: String,
    pub revision: i64,
    pub action: String,
    pub actor: String,
    /// Canonical policy document JSON string whose SHA-256 equals
    /// `document_sha256` and from which `sod_tools` is independently derived.
    /// Present in `hub` bundles only: policy documents name identities, so an
    /// `org` bundle carries the digest without the document.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document: Option<String>,
    pub document_sha256: String,
    pub raw_sha256: String,
    /// Tools under this policy revision whose approval rules require
    /// separation of duties (`resolver != requester`), derived from `document`.
    pub sod_tools: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_id: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_ulid: Option<String>,
    pub created_at: String,
}

/// One entry in `artifacts/index.json` (hash-only by default, with trace links).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactIndexEntry {
    pub id: String,
    pub revision: i64,
    /// The hub's revision row id: the `revision_id` the ledger's
    /// `agent.deliverable.revised` and release payloads carry, in every bundle
    /// that carries deliverable rows. A non-default organization's bundle
    /// carries none, so its entries carry the revision's ordinal among that
    /// organization's revisions instead. Releases are matched by it, never by
    /// content, so two deliverables with identical bytes stay apart.
    pub revision_id: i64,
    pub sha256: String,
    pub size: i64,
    pub media_type: String,
    pub task_id: i64,
    pub run_id: Option<String>,
    pub attempt: Option<i64>,
    pub policy_revision: Option<i64>,
    pub approval_id: Option<i64>,
    /// [`RELEASE_RELEASED`], [`RELEASE_UNRELEASED`], or
    /// [`RELEASE_NOT_PROVABLE_IN_ORG_BUNDLE`].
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

/// One entry in `computations/definitions.json` (`ua.evidence.bundle.v3`,
/// `docs/attested-computations.md` §5, task `#3158` Slice 3b).
///
/// Omits mutable `lifecycle` so re-exporting an older window after a
/// definition transitions (`published -> superseded | retired`) remains
/// deterministic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ComputationDefinitionRecord {
    /// Owning organization (`None` for built-in catalog definitions,
    /// `Some(org_id)` for org-governed custom definitions).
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
    /// Canonical JSON definition whose SHA-256 equals `computation_sha256`.
    /// Mutually exclusive with [`Self::unavailable_reason`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub definition_canonical_json: Option<String>,
    /// Closed-enum reason why `definition_canonical_json` is omitted
    /// (`version_not_in_catalog`, `withheld_by_egress`, or `other_organization`).
    /// Mutually exclusive with [`Self::definition_canonical_json`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<String>,
}

/// Validate that a hex signature is 64 bytes (128 hex chars) and return lowercase.
pub fn normalize_signature_hex(raw: &str) -> UaResult<String> {
    let norm = raw.trim().to_ascii_lowercase();
    let bytes = hex::decode(&norm).map_err(|_| UaError::invalid("signature must be hex-encoded"))?;
    if bytes.len() != 64 {
        return Err(UaError::invalid(format!("an Ed25519 signature is 64 bytes, got {}", bytes.len())));
    }
    Ok(norm)
}
