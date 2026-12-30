//! Evidence bundle exporter (`ua evidence export`) and `org` window checkpoint
//! derivation (`docs/evidence-export.md`, S3).
//!
//! All database reads happen here inside `ua-store`; the hub never holds a
//! signing key and never writes `manifest.sig` (signing is strictly offline
//! via `ua evidence sign --bundle`).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use rusqlite::{Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use ua_core::{DEFAULT_ORG, UaError, UaResult};

use crate::evidence::{
    CHECKPOINT_FORMAT, Checkpoint, CheckpointClass, Window, checkpoint_get, checkpoint_signature,
};
use crate::ledger::GENESIS_HASH;

use super::canonical::{empty_org_chain_hash, org_chain_fold, sha256_hex};
use super::egress::{
    CLASS_APPROVALS_IN_DEFAULT_LEDGER, CLASS_CROSS_ORG_EVENTS, CLASS_DELIVERABLES_IN_DEFAULT_LEDGER,
    CLASS_SCANNER_WITHHELD, EgressFilter, LedgerEgressAction, find_forbidden_in_text,
    find_forbidden_in_value, ledger_row_stub_class, parse_strict_json,
};
use super::export_schema::{CLASS_UNLISTED_PAYLOAD, is_safe_label};
use super::snapshot::{
    ApprovalTransitionBinding, ArtifactRecordedBinding, ExportSnapshot, RevisedEventBinding,
    RunTransitionPoint, SnapshotApprovalFacts, attempt_contradicted_by_transitions, column_exists,
    event_org_matches, in_time_window, record_approval_transition, request_digest,
    resolve_approval_transition_binding, resolve_artifact_recorded_binding, snapshot_capture, snapshot_load,
    table_exists,
};
use super::{
    ANCHOR_CLASS_GIT_COMMIT_SSH, ANCHOR_COMMIT_FILE, ANCHOR_OBJECT_FORMAT_SHA1, ARTIFACT_CONTENT_HASH_ONLY,
    ApprovalHistory, ApprovalReceipt, ArtifactIndexEntry, BUNDLE_FORMAT_V3, BUNDLE_FORMAT_V4,
    BUNDLE_FORMAT_V5, BundleCheckpointFile, BundleLedgerEvent, BundleManifest, CANONICALIZATION_RFC8785_JCS,
    COMPUTATION_DEFINITIONS_FILE, ComputationDefinitionRecord, CoveredArtifact,
    DEF_UNAVAILABLE_OTHER_ORGANIZATION, DEF_UNAVAILABLE_VERSION_NOT_IN_CATALOG,
    DEF_UNAVAILABLE_WITHHELD_BY_EGRESS, EvidenceRow, GitCommitAnchor, LABEL_PLACEHOLDER,
    MERKLE_ALGORITHM_RFC6962_SHA256, MERKLE_FILE, MERKLE_FILE_FORMAT, MERKLE_LEAF_CANONICALIZATION_JCS,
    ManifestCounts, MerkleInclusionProofEntry, PolicyRevisionRecord, PolicyTimeline, ProducerInfo,
    REDACTED_CHANNEL, RELEASE_NOT_IN_BUNDLE, RELEASE_NOT_PROVABLE_IN_ORG_BUNDLE, RELEASE_RELEASED,
    RELEASE_REVOKED, RELEASE_UNRELEASED, REQUESTED_ID_BY_APPROVAL_ID, REQUESTER_PAIR_SOURCE_BUNDLE,
    REQUESTER_PAIR_SOURCE_LEDGER, REQUESTER_PAIR_SOURCE_LEGACY_DEFAULT, REQUESTER_PAIR_UNAVAILABLE,
    ReceiptActor, ReceiptLedgerRef, ReceiptPair, ReceiptPairRef, ReceiptResolver, ReleaseEvent, ReleaseState,
    RowOwner, UaV4MerkleFile, UaV4MerkleRef, WithheldReport, bundle_complete_from_genesis, check_git_anchor,
    cmp_ts, config_policy_events, derive_evidence_row, extract_sod_tools_from_doc, git_commit_id_sha1,
    is_evidence_channel, is_strict_rfc3339, merkle, normalize_decision, normalize_ts_utc,
    receipt_resolver_is_requester, receipt_resolver_is_requester_source, release_events, release_state,
    requested_approval_id_and_source, revised_event_positions, row_owner, serialize_bundle_json,
};

/// Target bundle format for export (`v3` default; `v4` and `v5` opt-in).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BundleExportFormat {
    /// `ua.evidence.bundle.v3` (default).
    #[default]
    V3,
    /// `ua.evidence.bundle.v4` (opt-in RFC 8785 JCS + offline DSSE/in-toto signing).
    V4,
    /// `ua.evidence.bundle.v5` (opt-in RFC 8785 JCS + DSSE/in-toto + recorded policy/attempt bindings).
    V5,
}

impl BundleExportFormat {
    /// Full manifest format identifier (`ua.evidence.bundle.v3`, `v4`, or `v5`).
    pub fn as_manifest_format(self) -> &'static str {
        match self {
            Self::V3 => BUNDLE_FORMAT_V3,
            Self::V4 => BUNDLE_FORMAT_V4,
            Self::V5 => BUNDLE_FORMAT_V5,
        }
    }

    /// Short CLI/tool format name (`"v3"`, `"v4"`, or `"v5"`).
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V3 => "v3",
            Self::V4 => "v4",
            Self::V5 => "v5",
        }
    }

    /// Whether this format uses RFC 8785 JCS + DSSE/in-toto + optional Merkle (`v4` or `v5`).
    pub fn is_jcs(self) -> bool {
        matches!(self, Self::V4 | Self::V5)
    }

    /// Parse a CLI or tool format string (`"v3"`, `"v4"`, `"v5"`, or full manifest format URI).
    pub fn parse(raw: &str) -> UaResult<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "v3" | "ua.evidence.bundle.v3" => Ok(Self::V3),
            "v4" | "ua.evidence.bundle.v4" => Ok(Self::V4),
            "v5" | "ua.evidence.bundle.v5" => Ok(Self::V5),
            other => Err(UaError::invalid(format!(
                "unsupported bundle export format {other:?}; expected \"v3\", \"v4\", or \"v5\""
            ))),
        }
    }
}

/// Maximum total byte size of all UTF-8 files returned inline by
/// [`export_org_bundle_in_memory`] (`evidence_bundle_export` MCP/HTTP tool).
pub const INLINE_BUNDLE_MAX_BYTES: usize = 2 * 1024 * 1024;

/// Running byte budget enforced while streaming and staging an inline bundle
/// so oversized windows fail closed with `bundle_too_large` without buffering
/// the entire ledger or bundle in memory (#3164).
struct ByteBudget {
    limit: usize,
    used: usize,
}

impl ByteBudget {
    fn new(limit: usize) -> Self {
        Self { limit, used: 0 }
    }

    fn charge(&mut self, bytes: usize) -> UaResult<()> {
        self.used = self.used.saturating_add(bytes);
        if self.used > self.limit {
            return Err(bundle_too_large_error(self.limit));
        }
        Ok(())
    }
}

fn bundle_too_large_error(limit: usize) -> UaError {
    UaError::invalid_code(
        "bundle_too_large",
        format!(
            "evidence bundle exceeds the {limit}-byte inline limit; narrow \
             window_from/window_to or use CLI `ua evidence export`"
        ),
    )
}

/// Options for [`export_bundle`].
#[derive(Debug, Clone, Default)]
pub struct ExportBundleOptions {
    /// Existing checkpoint id in `evidence_checkpoint` whose range this bundle
    /// covers.
    pub checkpoint_id: String,
    /// Optional start sequence (exclusive) for incremental `hub` exports
    /// (e.g., the `seq` of a previously pinned checkpoint; `None` = genesis).
    pub from_seq: Option<i64>,
    /// Optional start `org_seq` (exclusive) for incremental `org` exports
    /// (the `org_row_count` of a previously pinned `org` checkpoint; `None` = 0).
    pub from_org_seq: Option<i64>,
    /// Export timestamp written into unhashed `producer.json`.
    pub exported_at: String,
    /// Host label written into unhashed `producer.json`.
    pub host: String,
    /// Tool version written into unhashed `producer.json`.
    pub tool_version: String,
    /// Target bundle format (`V3` default; `V4` opt-in).
    pub format: BundleExportFormat,
    /// Opt-in RFC 6962 SHA-256 Merkle tree checkpoint (`ledger/merkle.json`,
    /// `ua.evidence.merkle.v1`). Requires [`BundleExportFormat::V4`]; defaults
    /// to `false`.
    pub merkle: bool,
}

/// Summary returned by [`export_bundle`].
#[derive(Debug, Clone)]
pub struct ExportBundleResult {
    pub manifest: BundleManifest,
    pub withheld: WithheldReport,
}

/// Derived `org`-class checkpoint fields computed directly from `event_log`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrgWindowSummary {
    pub org_id: String,
    pub window: Window,
    pub global_from_hash: String,
    pub global_head_hash: String,
    pub org_row_count: i64,
    pub org_chain_hash: String,
    pub window_org_rows: i64,
}

/// Derive `org`-class checkpoint fields directly from `event_log` for `org_id`
/// over the time window `[window_start, window_end]` (or continuing from
/// `prev_global_head_hash` if supplied).
///
/// Compares timestamps by RFC 3339 instant (`Z` and `+00:00` compare equal) and
/// never exposes global `seq` numbers in the returned summary.
pub fn compute_org_window_checkpoint(
    conn: &Connection,
    org_id: &str,
    window_start: &str,
    window_end: &str,
    prev_global_head_hash: Option<&str>,
) -> UaResult<OrgWindowSummary> {
    compute_org_window_checkpoint_inner(
        conn,
        org_id,
        Some(window_start),
        window_end,
        prev_global_head_hash,
        None,
    )
}

fn compute_org_window_checkpoint_inner(
    conn: &Connection,
    org_id: &str,
    window_start: Option<&str>,
    window_end: &str,
    prev_global_head_hash: Option<&str>,
    from_org_seq: Option<i64>,
) -> UaResult<OrgWindowSummary> {
    if org_id.trim().is_empty() {
        return Err(UaError::invalid("org_id must not be empty"));
    }
    let exists: bool = conn
        .query_row("SELECT 1 FROM orgs WHERE id = ?1", [org_id], |_| Ok(true))
        .optional()?
        .unwrap_or(false);
    if !exists {
        return Err(UaError::not_found(format!("organization {org_id:?} does not exist")));
    }

    let mut stmt =
        conn.prepare("SELECT seq, created_at, entry_hash, org_id FROM event_log ORDER BY seq ASC")?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, Option<String>>(2)?,
            r.get::<_, String>(3)?,
        ))
    })?;

    let mut all_rows = Vec::new();
    for row in rows {
        all_rows.push(row?);
    }

    let resolved_start: String = match window_start {
        Some(s) => s.to_string(),
        None => all_rows
            .iter()
            .find(|(_, ts, eh, row_org)| {
                row_org == org_id && eh.is_some() && cmp_ts(ts, window_end) != Ordering::Greater
            })
            .map(|(_, ts, _, _)| ts.clone())
            .unwrap_or_else(|| window_end.to_string()),
    };
    if cmp_ts(&resolved_start, window_end) == Ordering::Greater {
        return Err(UaError::invalid("window_from must be <= window_to"));
    }

    let resolved_prev_hash: Option<String> = if let Some(p) = prev_global_head_hash {
        Some(p.to_string())
    } else if window_start.is_none() {
        match from_org_seq {
            None | Some(0) => Some(GENESIS_HASH.to_string()),
            Some(n) => {
                if n < 0 {
                    return Err(UaError::invalid("from_org_seq must be >= 0"));
                }
                let nth = all_rows
                    .iter()
                    .filter(|(_, _, eh, row_org)| row_org == org_id && eh.is_some())
                    .nth((n - 1) as usize);
                let Some((_, nth_ts, Some(h), _)) = nth else {
                    return Err(UaError::invalid(format!(
                        "from_org_seq ({n}) exceeds hashed event count for organization {org_id:?}"
                    )));
                };
                if cmp_ts(nth_ts, window_end) == Ordering::Greater {
                    return Err(UaError::invalid(format!(
                        "from_org_seq ({n}) falls after window_to ({window_end})"
                    )));
                }
                Some(h.clone())
            }
        }
    } else {
        None
    };

    let mut start_seq_exclusive: i64 = 0;
    let mut global_from_hash = GENESIS_HASH.to_string();
    let mut global_head_hash: Option<String> = None;
    let mut end_seq: i64 = 0;

    if let Some(prev_hash) = resolved_prev_hash.as_deref() {
        if prev_hash == GENESIS_HASH {
            start_seq_exclusive = 0;
            global_from_hash = GENESIS_HASH.to_string();
        } else {
            let found = all_rows
                .iter()
                .find(|(_, _, eh, _)| eh.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(prev_hash)));
            let Some((seq, prev_ts, Some(h), _)) = found else {
                return Err(UaError::not_found(format!(
                    "previous global_head_hash {prev_hash:?} not found in event_log"
                )));
            };
            if cmp_ts(prev_ts, window_end) == Ordering::Greater {
                return Err(UaError::invalid(format!(
                    "previous global_head_hash {prev_hash:?} falls after window_to ({window_end})"
                )));
            }
            start_seq_exclusive = *seq;
            global_from_hash = h.clone();
        }
    }

    for (seq, created_at, entry_hash, _) in &all_rows {
        let Some(eh) = entry_hash.as_deref() else { continue };
        if resolved_prev_hash.is_none() && cmp_ts(created_at, &resolved_start) == Ordering::Less {
            start_seq_exclusive = *seq;
            global_from_hash = eh.to_string();
        }
        if cmp_ts(created_at, window_end) != Ordering::Greater && *seq > start_seq_exclusive {
            end_seq = *seq;
            global_head_hash = Some(eh.to_string());
        }
    }

    // If no new global rows arrived inside the window, the window closes at global_from_hash.
    let closing_seq = if end_seq > 0 { end_seq } else { start_seq_exclusive };
    let closing_hash = global_head_hash.unwrap_or_else(|| global_from_hash.clone());

    let mut cumulative_count = 0i64;
    let mut window_org_rows = 0i64;
    let mut chain_hash = String::new();
    for (seq, _, entry_hash, row_org) in &all_rows {
        if *seq > closing_seq {
            break;
        }
        if row_org != org_id {
            continue;
        }
        let Some(eh) = entry_hash.as_deref() else { continue };
        chain_hash = org_chain_fold(&chain_hash, eh);
        cumulative_count += 1;
        if *seq > start_seq_exclusive {
            window_org_rows += 1;
        }
    }
    if cumulative_count == 0 {
        chain_hash = empty_org_chain_hash();
    }

    Ok(OrgWindowSummary {
        org_id: org_id.to_string(),
        window: Window { start: normalize_ts_utc(&resolved_start), end: normalize_ts_utc(window_end) },
        global_from_hash,
        global_head_hash: closing_hash,
        org_row_count: cumulative_count,
        org_chain_hash: chain_hash,
        window_org_rows,
    })
}

/// An anchor commit the operator made for the checkpoint (S6): the raw commit
/// object and the ref the exporter resolved it from.
#[derive(Debug, Clone)]
pub struct ExportAnchor {
    /// The raw commit object (`git cat-file commit <id>`).
    pub commit: Vec<u8>,
    /// The ref it was resolved from (`refs/heads/evidence`, ...).
    pub ref_name: String,
}

/// Assemble and write a deterministic, canonical evidence bundle into `out_dir`.
///
/// Refuses to write into an existing non-empty directory. Never writes
/// `manifest.sig` (offline operator signing only).
pub fn export_bundle(
    conn: &Connection,
    out_dir: &Path,
    opts: &ExportBundleOptions,
) -> UaResult<ExportBundleResult> {
    export_bundle_anchored(conn, out_dir, opts, None)
}

/// Options for [`export_org_bundle_in_memory`] (pure-read governed org bundle export).
#[derive(Debug, Clone, Default)]
pub struct OrgBundleExportOptions {
    /// Target organization id (caller's organization).
    pub org_id: String,
    /// Optional RFC 3339 UTC lower bound (defaults to the first hashed row of `org_id`).
    pub window_from: Option<String>,
    /// Optional RFC 3339 UTC upper bound (defaults to `exported_at`).
    pub window_to: Option<String>,
    /// Optional exclusive lower `org_seq` bound for incremental org exports.
    pub from_org_seq: Option<i64>,
    /// Optional key identifier recorded in `ledger/checkpoint.json` for offline signing.
    pub key_id: Option<String>,
    /// Optional id of an existing stored `org` checkpoint belonging to `org_id`.
    pub checkpoint_id: Option<String>,
    /// Export timestamp written into unhashed `producer.json` and used as default `window_to`.
    pub exported_at: String,
    /// Host label written into unhashed `producer.json`.
    pub host: String,
    /// Tool version written into unhashed `producer.json`.
    pub tool_version: String,
    /// Target bundle format (`V3` default; `V4` opt-in).
    pub format: BundleExportFormat,
    /// Opt-in RFC 6962 SHA-256 Merkle tree checkpoint (`ledger/merkle.json`,
    /// `ua.evidence.merkle.v1`). Requires [`BundleExportFormat::V4`]; defaults
    /// to `false`.
    pub merkle: bool,
}

/// Inline unsigned `ua.evidence.bundle.v2` bundle returned by [`export_org_bundle_in_memory`].
#[derive(Debug, Clone)]
pub struct InlineOrgBundle {
    pub manifest: BundleManifest,
    pub withheld: WithheldReport,
    pub total_bytes: usize,
    pub files: BTreeMap<String, String>,
}

struct AssembledBundle {
    manifest: BundleManifest,
    withheld: WithheldReport,
    files: BTreeMap<String, Vec<u8>>,
}

/// Pure-read, in-memory `org`-class evidence bundle export (`#3155`).
///
/// Writes nothing to the database or disk and never holds or uses a signing key.
/// Returns all canonical `ua.evidence.bundle.v2` files (capped at
/// [`INLINE_BUNDLE_MAX_BYTES`]) ready for offline signing and `verify_bundle_dir`.
pub fn export_org_bundle_in_memory(
    conn: &Connection,
    opts: &OrgBundleExportOptions,
) -> UaResult<InlineOrgBundle> {
    export_org_bundle_in_memory_with_limit(conn, opts, INLINE_BUNDLE_MAX_BYTES)
}

fn validate_merkle_export_option(format: BundleExportFormat, merkle: bool) -> UaResult<()> {
    if merkle && !format.is_jcs() {
        return Err(UaError::invalid_code(
            "merkle_requires_v4",
            "opt-in --merkle checkpoints are only supported for ua.evidence.bundle.v4 or v5 (pass --format v4 or --format v5)",
        ));
    }
    Ok(())
}

fn export_org_bundle_in_memory_with_limit(
    conn: &Connection,
    opts: &OrgBundleExportOptions,
    max_bytes: usize,
) -> UaResult<InlineOrgBundle> {
    validate_merkle_export_option(opts.format, opts.merkle)?;
    if opts.org_id.trim().is_empty() {
        return Err(UaError::invalid("org_id must not be empty"));
    }
    let exists: bool = conn
        .query_row("SELECT 1 FROM orgs WHERE id = ?1", [&opts.org_id], |_| Ok(true))
        .optional()?
        .unwrap_or(false);
    if !exists {
        return Err(UaError::not_found(format!("organization {:?} does not exist", opts.org_id)));
    }
    if let Some(ref k) = opts.key_id
        && !k.is_empty()
        && !is_safe_label(k)
    {
        return Err(UaError::invalid("key_id must be a safe label (1-200 chars of [A-Za-z0-9._:@/+-])"));
    }
    if let Some(n) = opts.from_org_seq
        && n < 0
    {
        return Err(UaError::invalid("from_org_seq must be non-negative"));
    }

    let (checkpoint, stored_digest, signature, snapshot) = if let Some(ref cp_id) = opts.checkpoint_id {
        if opts.window_from.is_some() || opts.window_to.is_some() {
            return Err(UaError::invalid("window_from and window_to cannot be combined with checkpoint_id"));
        }
        let not_found = || UaError::not_found(format!("no checkpoint {cp_id:?}"));
        let cp = checkpoint_get(conn, cp_id)?.ok_or_else(not_found)?;
        if cp.class != CheckpointClass::Org || cp.org_id.as_deref() != Some(opts.org_id.as_str()) {
            return Err(not_found());
        }
        let (stored_digest, signature) = checkpoint_signature(conn, cp_id)?.ok_or_else(not_found)?;
        if cp.digest() != stored_digest {
            return Err(UaError::conflict(format!(
                "checkpoint {cp_id:?} stored digest does not match its fields"
            )));
        }
        let snapshot = match snapshot_load(conn, cp_id)? {
            Some(s) if s.is_for(&cp) => s,
            Some(_) => {
                return Err(UaError::conflict(format!(
                    "export snapshot for {cp_id:?} was captured for a different checkpoint (class, \
                     organization or digest); refusing to export from it"
                )));
            }
            None => snapshot_capture(conn, &cp)?,
        };
        (cp, stored_digest, signature, snapshot)
    } else {
        if let Some(ref wf) = opts.window_from
            && !is_strict_rfc3339(wf.trim())
        {
            return Err(UaError::invalid(format!("window_from is not a strict RFC 3339 timestamp: {wf:?}")));
        }
        if let Some(ref wt) = opts.window_to
            && !is_strict_rfc3339(wt.trim())
        {
            return Err(UaError::invalid(format!("window_to is not a strict RFC 3339 timestamp: {wt:?}")));
        }
        let window_from = opts.window_from.as_deref().map(str::trim);
        let window_to = opts.window_to.as_deref().map(str::trim).unwrap_or(opts.exported_at.as_str());
        let summary = compute_org_window_checkpoint_inner(
            conn,
            &opts.org_id,
            window_from,
            window_to,
            None,
            opts.from_org_seq,
        )?;
        let cp = Checkpoint {
            class: CheckpointClass::Org,
            checkpoint_id: format!("ephemeral-{}", ulid::Ulid::generate()),
            signed_at: normalize_ts_utc(&opts.exported_at),
            key_id: opts.key_id.clone().unwrap_or_default(),
            seq: None,
            hash: None,
            org_id: Some(opts.org_id.clone()),
            window: Some(summary.window),
            global_from_hash: Some(summary.global_from_hash),
            global_head_hash: Some(summary.global_head_hash),
            org_row_count: Some(summary.org_row_count),
            org_chain_hash: Some(summary.org_chain_hash),
        };
        let digest = cp.digest();
        let snapshot = snapshot_capture(conn, &cp)?;
        (cp, digest, None, snapshot)
    };

    let assembled = assemble_bundle_files(
        conn,
        &checkpoint,
        stored_digest,
        signature,
        &snapshot,
        None,
        opts.from_org_seq,
        &opts.exported_at,
        &opts.host,
        &opts.tool_version,
        opts.format,
        opts.merkle,
        None,
        Some(max_bytes),
    )?;

    let mut total_bytes = 0usize;
    let mut files = BTreeMap::new();
    for (rel, bytes) in assembled.files {
        if rel.is_empty()
            || rel.starts_with('/')
            || rel.contains('\\')
            || rel.split('/').any(|s| s.is_empty() || s == "." || s == "..")
        {
            return Err(UaError::internal(format!("invalid bundle relative path: {rel:?}")));
        }
        total_bytes = total_bytes.saturating_add(bytes.len());
        if total_bytes > max_bytes {
            return Err(bundle_too_large_error(max_bytes));
        }
        let text = String::from_utf8(bytes)
            .map_err(|e| UaError::internal(format!("bundle file {rel:?} is not valid UTF-8: {e}")))?;
        files.insert(rel, text);
    }

    Ok(InlineOrgBundle { manifest: assembled.manifest, withheld: assembled.withheld, total_bytes, files })
}

/// [`export_bundle`] with an optional external anchor (S6). The anchor must
/// pass every check that needs no pinned key before anything is written: a
/// SHA-1 commit whose SSH signature verifies under the key it embeds, whose
/// message names this checkpoint's digest in its `UA-Evidence-Checkpoint`
/// trailer, and whose text the egress backstop passes. The commit is written
/// to `anchor/commit` and described in `manifest.anchor`.
pub fn export_bundle_anchored(
    conn: &Connection,
    out_dir: &Path,
    opts: &ExportBundleOptions,
    anchor: Option<&ExportAnchor>,
) -> UaResult<ExportBundleResult> {
    validate_merkle_export_option(opts.format, opts.merkle)?;
    match std::fs::symlink_metadata(out_dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(UaError::invalid(format!(
                    "refusing to export into symbolic link {}",
                    out_dir.display()
                )));
            }
            if !meta.is_dir() {
                return Err(UaError::conflict(format!(
                    "refusing to export into non-directory {}",
                    out_dir.display()
                )));
            }
            let mut entries = std::fs::read_dir(out_dir)
                .map_err(|e| UaError::internal(format!("reading {}: {e}", out_dir.display())))?;
            if entries.next().is_some() {
                return Err(UaError::conflict(format!(
                    "refusing to export into non-empty directory {}",
                    out_dir.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(UaError::internal(format!("inspecting {}: {e}", out_dir.display())));
        }
    }

    let checkpoint = checkpoint_get(conn, &opts.checkpoint_id)?
        .ok_or_else(|| UaError::not_found(format!("no checkpoint {:?}", opts.checkpoint_id)))?;
    let (stored_digest, signature) = checkpoint_signature(conn, &opts.checkpoint_id)?
        .ok_or_else(|| UaError::not_found(format!("no checkpoint {:?}", opts.checkpoint_id)))?;
    if checkpoint.digest() != stored_digest {
        return Err(UaError::conflict(format!(
            "checkpoint {:?} stored digest does not match its fields",
            opts.checkpoint_id
        )));
    }

    let snapshot = match snapshot_load(conn, &opts.checkpoint_id)? {
        Some(s) if s.is_for(&checkpoint) => s,
        Some(_) => {
            return Err(UaError::conflict(format!(
                "export snapshot for {:?} was captured for a different checkpoint (class, organization or \
                 digest); refusing to export from it",
                opts.checkpoint_id
            )));
        }
        None => snapshot_capture(conn, &checkpoint)?,
    };

    let assembled = assemble_bundle_files(
        conn,
        &checkpoint,
        stored_digest,
        signature,
        &snapshot,
        opts.from_seq,
        opts.from_org_seq,
        &opts.exported_at,
        &opts.host,
        &opts.tool_version,
        opts.format,
        opts.merkle,
        anchor,
        None,
    )?;

    crate::private_fs::create_private_dir_all(out_dir)
        .map_err(|e| UaError::internal(format!("creating {}: {e}", out_dir.display())))?;
    crate::private_fs::tighten_private(out_dir).map_err(|e| {
        UaError::internal(format!("setting private permissions on {}: {e}", out_dir.display()))
    })?;
    for (rel, bytes) in &assembled.files {
        let dest = out_dir.join(rel);
        if let Some(parent) = dest.parent() {
            crate::private_fs::create_private_dir_all(parent)
                .map_err(|e| UaError::internal(format!("creating {}: {e}", parent.display())))?;
        }
        crate::private_fs::write_private_file_new(&dest, bytes)
            .map_err(|e| UaError::internal(format!("writing {}: {e}", dest.display())))?;
    }

    Ok(ExportBundleResult { manifest: assembled.manifest, withheld: assembled.withheld })
}

#[allow(clippy::too_many_arguments)]
fn assemble_bundle_files(
    conn: &Connection,
    checkpoint: &Checkpoint,
    stored_digest: String,
    signature: Option<String>,
    snapshot: &ExportSnapshot,
    from_seq: Option<i64>,
    from_org_seq: Option<i64>,
    exported_at: &str,
    host: &str,
    tool_version: &str,
    export_format: BundleExportFormat,
    emit_merkle: bool,
    anchor: Option<&ExportAnchor>,
    max_bytes: Option<usize>,
) -> UaResult<AssembledBundle> {
    validate_merkle_export_option(export_format, emit_merkle)?;
    let format_str = export_format.as_manifest_format();
    let mut budget = max_bytes.map(ByteBudget::new);
    let anchor_record = match anchor {
        None => None,
        Some(a) => {
            let record = GitCommitAnchor {
                class: ANCHOR_CLASS_GIT_COMMIT_SSH.to_string(),
                commit: git_commit_id_sha1(&a.commit),
                object_format: ANCHOR_OBJECT_FORMAT_SHA1.to_string(),
                ref_name: a.ref_name.clone(),
            };
            check_git_anchor(&record, &a.commit, &stored_digest).map_err(|f| {
                UaError::invalid(format!(
                    "refusing to export with this anchor ({}): {}",
                    f.reason(),
                    f.detail()
                ))
            })?;
            Some((record, a.commit.clone()))
        }
    };

    let mut filter = EgressFilter::new();

    // 1. Collect ledger rows covered by the checkpoint. Restricted channels and
    //    cross-org ORG-EVENT-DEFAULT rows in org exports become hash-only stubs.
    let ledger_data = collect_ledger_events(
        conn,
        checkpoint,
        from_seq,
        from_org_seq,
        snapshot,
        format_str,
        &mut filter,
        budget.as_mut(),
    )?;

    // Withheld table counts and `org` ordinals come from the checkpoint's
    // frozen export snapshot (captured live when none was stored), so a
    // re-export after deletes stays byte-identical. Counts are scoped to the
    // bundle window and, for `org` bundles, to the organization.
    let mut has_legacy_deliverables = false;
    let mut has_legacy_approvals = false;
    for (class, n) in snapshot.withheld_in_window(
        ledger_data.start_excl_ts.as_deref(),
        &ledger_data.cutoff_ts,
        ledger_data.seq_bounds,
        &ledger_data.redacted_ulids,
    ) {
        if class == CLASS_DELIVERABLES_IN_DEFAULT_LEDGER && n > 0 {
            has_legacy_deliverables = true;
        }
        if class == CLASS_APPROVALS_IN_DEFAULT_LEDGER && n > 0 {
            has_legacy_approvals = true;
        }
        filter.record_withheld(&class, n);
    }

    // The approval and release history the bundle's own unredacted rows hold.
    // Receipts and release state come from these immutable rows, never from
    // live tables, so a revoke or cancel after the checkpoint changes nothing.
    let history = ApprovalHistory::build(&ledger_data.events);
    let releases = release_events(&ledger_data.events);
    let mut approval_event_refs: BTreeMap<i64, ApprovalEventRef> = BTreeMap::new();
    for (&aid, idxs) in &history.resolved {
        let Some(&idx) = idxs.last() else { continue };
        let ev = &ledger_data.events[idx];
        let Some(eh) = ev.entry_hash.as_deref() else { continue };
        approval_event_refs.insert(
            aid,
            ApprovalEventRef {
                idx,
                org_id: ev.org_id.clone(),
                ledger: ReceiptLedgerRef { seq: ev.seq, org_seq: ev.org_seq, hash: eh.to_string() },
                payload: history.payloads[&idx].clone(),
                created_at: ev.created_at.clone(),
                requested: history.requested.get(&aid).map(|i| history.payloads[i].clone()),
            },
        );
    }

    let id_mapper = IdMapper::new(checkpoint.class, checkpoint.org_id.as_deref(), snapshot);

    // 2. Load policy revisions up to the checkpoint cutoff (reading the actual
    //    policy `document` and deriving `sod_tools` from it — never hard-coded).
    //    The revision in force at any instant comes from the policy timeline:
    //    hash-verified `agent.config.revision` events first.
    let positions = ledger_positions(conn)?;
    let all_policy_revisions = load_policy_revisions_up_to(
        conn,
        &ledger_data.cutoff_ts,
        ledger_data.window_seqs.1,
        &positions,
        checkpoint.class,
        checkpoint.org_id.as_deref(),
        &mut filter,
    )?;
    let timeline = PolicyTimeline::build(&ledger_data.events, &all_policy_revisions);
    let revised_pos = revised_event_positions(&ledger_data.events);
    let complete_from_genesis = bundle_complete_from_genesis(
        checkpoint.class,
        &ledger_data.events,
        ledger_data.unhashed_legacy_prefix,
    );

    // 3. Collect window-scoped artifacts, approval receipts, and evidence rows.
    let mut recorded_merge_policies: HashMap<(i64, String), RecordedMergePolicy> = HashMap::new();
    let mut recorded_merge_attempts: HashMap<(i64, String), RecordedMergeAttempt> = HashMap::new();
    if export_format == BundleExportFormat::V5 {
        for (ev_pos, ev) in ledger_data.events.iter().enumerate() {
            if ev.redacted {
                continue;
            }
            if ev.channel == "agent.git.merged"
                && let Ok(p) = parse_strict_json(&ev.payload)
                && let (Some(tid), Some(head)) =
                    (p.get("task_id").and_then(Value::as_i64), p.get("head").and_then(Value::as_str))
            {
                let key = (tid, head.to_ascii_lowercase());
                let binding = RecordedMergePolicy {
                    merge_pos: ev_pos,
                    policy_revision: p.get("policy_revision").and_then(Value::as_i64),
                    policy_document_sha256: p
                        .get("policy_document_sha256")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    policy_binding_mode: p
                        .get("policy_binding_mode")
                        .and_then(Value::as_str)
                        .map(str::to_string),
                    policy_authorization_id: p.get("policy_authorization_id").and_then(Value::as_i64),
                    approval_id: p.get("approval_id").and_then(Value::as_i64),
                };
                recorded_merge_policies.insert(key.clone(), binding);
                if let Some(rid) = p.get("run_id").and_then(Value::as_str) {
                    recorded_merge_attempts.insert(
                        key,
                        RecordedMergeAttempt {
                            merge_pos: ev_pos,
                            run_id: Some(rid.to_string()),
                            attempt: p.get("attempt").and_then(Value::as_i64),
                            fence: p.get("fence").and_then(Value::as_i64),
                            binding_origin: p
                                .get("binding_origin")
                                .and_then(Value::as_str)
                                .map(str::to_string),
                        },
                    );
                }
            } else if ev.channel == "agent.github.pr_merged"
                && let Ok(p) = parse_strict_json(&ev.payload)
                && let (Some(tid), Some(head), Some(rid)) = (
                    p.get("task_id").and_then(Value::as_i64),
                    p.get("head").and_then(Value::as_str),
                    p.get("run_id").and_then(Value::as_str),
                )
            {
                let key = (tid, head.to_ascii_lowercase());
                recorded_merge_attempts.entry(key).or_insert(RecordedMergeAttempt {
                    merge_pos: ev_pos,
                    run_id: Some(rid.to_string()),
                    attempt: p.get("attempt").and_then(Value::as_i64),
                    fence: p.get("fence").and_then(Value::as_i64),
                    binding_origin: p.get("binding_origin").and_then(Value::as_str).map(str::to_string),
                });
            }
        }
    }
    // `#3475`: derive attempt bindings strictly from clear, hash-verified
    // events inside this bundle's exported window so exporter and verifier
    // share exact event and precedence parity (respecting both window lower
    // bound and redaction).
    let mut bundle_bindings = BundleAttemptBindings::default();
    for (ev_pos, ev) in ledger_data.events.iter().enumerate() {
        if ev.redacted || ev.entry_hash.is_none() {
            continue;
        }
        let Ok(p) = parse_strict_json(&ev.payload) else { continue };
        match ev.channel.as_str() {
            "agent.deliverable.revised" => {
                if let Some(rid) = p.get("revision_id").and_then(Value::as_i64) {
                    let run_id = p
                        .get("run_id")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_string);
                    let attempt = p.get("attempt").and_then(Value::as_i64).filter(|a| *a >= 1);
                    bundle_bindings.revised_bindings.entry(rid).or_default().push(RevisedEventBinding {
                        seq: ev_pos as i64,
                        org_id: ev.org_id.clone(),
                        run_id,
                        attempt,
                    });
                }
            }
            "agent.dispatch.transition" => {
                let run_id = p
                    .get("run_id")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                let attempt = p.get("attempt").and_then(Value::as_i64).filter(|a| *a >= 1);
                if let (Some(rid), Some(att)) = (run_id.as_ref(), attempt) {
                    bundle_bindings.run_transitions.entry(rid.clone()).or_default().push(
                        RunTransitionPoint {
                            seq: ev_pos as i64,
                            org_id: ev.org_id.clone(),
                            created_at: normalize_ts_utc(&ev.created_at),
                            attempt: att,
                        },
                    );
                }
                if let Some(aid) = p.get("approval_id").and_then(Value::as_i64) {
                    record_approval_transition(
                        &mut bundle_bindings.approval_transitions,
                        aid,
                        ev.org_id.clone(),
                        run_id,
                        attempt,
                    );
                }
            }
            _ => {}
        }
    }

    let (artifacts, covers_by_raw_approval) = collect_artifacts(
        conn,
        &ArtifactInputs {
            class: checkpoint.class,
            org_id: checkpoint.org_id.as_deref(),
            window_seqs: ledger_data.window_seqs,
            positions: &positions,
            bundle_bindings: &bundle_bindings,
            policy_revisions: &all_policy_revisions,
            history: &history,
            releases: &releases,
            receipts_for: &approval_event_refs,
            timeline: &timeline,
            revised_pos: &revised_pos,
            complete_from_genesis,
            has_legacy_deliverables,
            has_legacy_approvals,
            id_mapper: &id_mapper,
            snapshot,
            recorded_merge_policies: &recorded_merge_policies,
            recorded_merge_attempts: &recorded_merge_attempts,
        },
        &mut filter,
    )?;
    let approvals = collect_approval_receipts(
        conn,
        checkpoint.class,
        checkpoint.org_id.as_deref(),
        ledger_data.window_seqs.1,
        format_str,
        &approval_event_refs,
        &bundle_bindings,
        &timeline,
        &all_policy_revisions,
        &covers_by_raw_approval,
        &id_mapper,
        snapshot,
        &mut filter,
    )?;
    let evidence_rows = collect_evidence_rows(
        &ledger_data.events,
        &ledger_data.redacted_sdk,
        &timeline,
        &id_mapper,
        &mut filter,
    )?;
    let computation_definitions = collect_computation_definitions(
        conn,
        checkpoint.class,
        checkpoint.org_id.as_deref(),
        &ledger_data.events,
        &mut filter,
    )?;
    let config_revs: BTreeSet<i64> =
        config_policy_events(&ledger_data.events).into_iter().map(|(_, r, _)| r).collect();
    // `org` bundles carry the digest of each cited policy revision without its
    // document: policy documents name identities across the hub.

    // 4. Filter `policy/revisions.json` to the bundle's scope & window:
    //    - `org` class: only policy revisions actually cited by receipts,
    //      artifacts, or evidence rows in this bundle (no hub-wide revision history).
    //    - `hub` class: revisions created inside the bundle window plus any
    //      earlier revision (<= cutoff) cited by receipts, artifacts, or evidence.
    let mut cited_policy_revs: BTreeSet<i64> = BTreeSet::new();
    for r in &approvals {
        if let Some(rev) = r.policy_revision {
            cited_policy_revs.insert(rev);
        }
    }
    for a in &artifacts {
        if let Some(rev) = a.policy_revision {
            cited_policy_revs.insert(rev);
        }
    }
    for e in &evidence_rows {
        if let Some(rev) = e.policy_revision {
            cited_policy_revs.insert(rev);
        }
    }
    if export_format == BundleExportFormat::V5 {
        for ev in &ledger_data.events {
            if ev.redacted {
                continue;
            }
            if matches!(
                ev.channel.as_str(),
                "agent.git.merged"
                    | "agent.github.policy_authorization.recorded"
                    | "agent.github.policy_authorization.consumed"
                    | "agent.approval.requested"
                    | "agent.approval.resolved"
                    | "agent.approval.consumed"
            ) && let Ok(p) = parse_strict_json(&ev.payload)
                && let Some(rev) = p.get("policy_revision").and_then(Value::as_i64)
            {
                cited_policy_revs.insert(rev);
            }
        }
    }
    let policy_revisions: Vec<PolicyRevisionRecord> = all_policy_revisions
        .into_iter()
        .map(|mut p| {
            if checkpoint.class == CheckpointClass::Org {
                p.document = None;
                p.sod_tools = Vec::new();
            }
            p
        })
        .filter(|p| {
            // A revision whose config event the bundle carries in clear is
            // always listed, so the verifier can bind it.
            let cited = p.kind == "policy"
                && (cited_policy_revs.contains(&p.revision) || config_revs.contains(&p.revision));
            match checkpoint.class {
                CheckpointClass::Org => cited,
                CheckpointClass::Hub => {
                    cited
                        || in_time_window(
                            &p.created_at,
                            ledger_data.start_excl_ts.as_deref(),
                            &ledger_data.cutoff_ts,
                        )
                }
            }
        })
        .collect();

    let withheld = filter.into_report();

    // 5. Serialize every hashed file canonically and compute per-file SHA-256.
    //    When a running inline byte budget is active, every staged file and
    //    JSONL line is charged as it is built so oversized bundles abort early.
    let mut staged: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let charge_bytes = |budget: &mut Option<ByteBudget>, len: usize| -> UaResult<()> {
        if let Some(b) = budget.as_mut() {
            b.charge(len)?;
        }
        Ok(())
    };

    // ledger/events.jsonl (already serialized and charged row-by-row during collect_ledger_events)
    // Optional RFC 6962 Merkle tree (`ledger/merkle.json`, `ua.evidence.merkle.v1`):
    // each leaf commits to the exact exported JCS row bytes in `ledger/events.jsonl`
    // (including redacted stubs in their exported form, while `entry_hash` preserves
    // the ledger hash form).
    let merkle_ref = if emit_merkle {
        let leaf_slices: Vec<&[u8]> = if ledger_data.events_bytes.is_empty() {
            Vec::new()
        } else {
            ledger_data
                .events_bytes
                .strip_suffix(b"\n")
                .unwrap_or(&ledger_data.events_bytes)
                .split(|&b| b == b'\n')
                .collect()
        };
        if leaf_slices.len() != ledger_data.events.len() {
            return Err(UaError::internal(format!(
                "merkle leaf count ({}) disagrees with exported event count ({})",
                leaf_slices.len(),
                ledger_data.events.len()
            )));
        }
        let leaf_hashes: Vec<[u8; 32]> = leaf_slices.iter().map(|leaf| merkle::leaf_hash(leaf)).collect();
        let tree = merkle::MerkleTree::from_leaf_hashes(&leaf_hashes);
        let root_hash = hex::encode(tree.root());
        let tree_size =
            u64::try_from(tree.len()).map_err(|_| UaError::internal("merkle tree_size exceeds u64::MAX"))?;

        let mut inclusion_proofs = Vec::new();
        for (idx, ev) in ledger_data.events.iter().enumerate() {
            if !ev.redacted
                && matches!(
                    ev.channel.as_str(),
                    "agent.approval.resolved"
                        | "agent.computation.verified"
                        | "agent.computation.failed"
                        | "agent.deliverable.released"
                )
            {
                let proof = tree
                    .inclusion_proof(idx)
                    .map_err(|e| UaError::internal(format!("building merkle inclusion proof: {e}")))?;
                inclusion_proofs.push(MerkleInclusionProofEntry {
                    leaf_index: idx as u64,
                    leaf_hash: hex::encode(leaf_hashes[idx]),
                    proof_hashes: proof.iter().map(hex::encode).collect(),
                    seq: ev.seq,
                    ulid: Some(ev.ulid.clone()),
                });
            }
        }

        let merkle_file = UaV4MerkleFile {
            format: MERKLE_FILE_FORMAT.to_string(),
            algorithm: MERKLE_ALGORITHM_RFC6962_SHA256.to_string(),
            leaf_canonicalization: MERKLE_LEAF_CANONICALIZATION_JCS.to_string(),
            tree_size,
            root_hash: root_hash.clone(),
            epoch_id: None,
            inclusion_proofs,
            consistency_proof: None,
        };
        let merkle_bytes = serialize_bundle_json(&merkle_file, format_str)?;
        charge_bytes(&mut budget, merkle_bytes.len())?;
        staged.insert(MERKLE_FILE.into(), merkle_bytes);
        Some(UaV4MerkleRef {
            algorithm: MERKLE_ALGORITHM_RFC6962_SHA256.to_string(),
            epoch_id: None,
            file: MERKLE_FILE.to_string(),
            leaf_canonicalization: MERKLE_LEAF_CANONICALIZATION_JCS.to_string(),
            root_hash,
            tree_size,
        })
    } else {
        None
    };
    staged.insert("ledger/events.jsonl".into(), ledger_data.events_bytes);

    // ledger/checkpoint.json
    let cp_file = BundleCheckpointFile {
        format: CHECKPOINT_FORMAT.to_string(),
        checkpoint: checkpoint.clone(),
        digest: stored_digest,
        signature,
    };
    let cp_bytes = serialize_bundle_json(&cp_file, format_str)?;
    charge_bytes(&mut budget, cp_bytes.len())?;
    staged.insert("ledger/checkpoint.json".into(), cp_bytes);

    // approvals/<id>.json (sorted by approval_id via BTreeMap)
    for receipt in &approvals {
        let rel = format!("approvals/{}.json", receipt.approval_id);
        let bytes = serialize_bundle_json(receipt, format_str)?;
        charge_bytes(&mut budget, bytes.len())?;
        staged.insert(rel, bytes);
    }

    // evidence/rows.jsonl
    let mut ev_rows_bytes = Vec::new();
    for row in &evidence_rows {
        let line = serialize_bundle_json(row, format_str)?;
        charge_bytes(&mut budget, line.len().saturating_add(1))?;
        ev_rows_bytes.extend_from_slice(&line);
        ev_rows_bytes.push(b'\n');
    }
    staged.insert("evidence/rows.jsonl".into(), ev_rows_bytes);

    // policy/revisions.json
    let policy_bytes = serialize_bundle_json(&policy_revisions, format_str)?;
    charge_bytes(&mut budget, policy_bytes.len())?;
    staged.insert("policy/revisions.json".into(), policy_bytes);

    // artifacts/index.json
    let artifacts_bytes = serialize_bundle_json(&artifacts, format_str)?;
    charge_bytes(&mut budget, artifacts_bytes.len())?;
    staged.insert("artifacts/index.json".into(), artifacts_bytes);

    // computations/definitions.json (ua.evidence.bundle.v3/v4; always emitted, `[]` when empty)
    let comp_defs_bytes = serialize_bundle_json(&computation_definitions, format_str)?;
    charge_bytes(&mut budget, comp_defs_bytes.len())?;
    staged.insert(COMPUTATION_DEFINITIONS_FILE.into(), comp_defs_bytes);

    // withheld.json
    let withheld_bytes = serialize_bundle_json(&withheld, format_str)?;
    charge_bytes(&mut budget, withheld_bytes.len())?;
    staged.insert("withheld.json".into(), withheld_bytes);

    // anchor/commit (S6): the raw commit object, hashed like any bundle file.
    if let Some((_, commit)) = &anchor_record {
        charge_bytes(&mut budget, commit.len())?;
        staged.insert(ANCHOR_COMMIT_FILE.into(), commit.clone());
    }

    // Build manifest.json
    let mut file_hashes = BTreeMap::new();
    for (rel, bytes) in &staged {
        file_hashes.insert(rel.clone(), sha256_hex(bytes));
    }

    let counts = ManifestCounts {
        events: ledger_data.events.len() as u64,
        redacted_events: ledger_data.redacted_events,
        unhashed_legacy_prefix: ledger_data.unhashed_legacy_prefix,
        approvals: approvals.len() as u64,
        evidence_rows: evidence_rows.len() as u64,
        policy_revisions: policy_revisions.len() as u64,
        artifacts: artifacts.len() as u64,
        withheld_total: withheld.total,
        computation_definitions: Some(computation_definitions.len() as u64),
    };

    let mut manifest = BundleManifest {
        format: format_str.to_string(),
        canonicalization: export_format.is_jcs().then(|| CANONICALIZATION_RFC8785_JCS.to_string()),
        class: checkpoint.class,
        org_id: checkpoint.org_id.clone(),
        artifact_content: ARTIFACT_CONTENT_HASH_ONLY.to_string(),
        window: ledger_data.window,
        counts,
        files: file_hashes,
        digest: String::new(),
        anchor: match &anchor_record {
            Some((record, _)) => Some(
                serde_json::to_value(record)
                    .map_err(|e| UaError::internal(format!("encoding manifest.anchor: {e}")))?,
            ),
            None => None,
        },
        merkle: merkle_ref,
    };
    manifest.digest = manifest.recompute_digest()?;
    let manifest_bytes = serialize_bundle_json(&manifest, format_str)?;
    charge_bytes(&mut budget, manifest_bytes.len())?;

    let producer = ProducerInfo {
        exported_at: normalize_ts_utc(exported_at),
        host: host.to_string(),
        tool_version: tool_version.to_string(),
    };
    let producer_bytes = serde_json::to_vec_pretty(&producer)
        .map_err(|e| UaError::internal(format!("encoding producer.json: {e}")))?;
    charge_bytes(&mut budget, producer_bytes.len())?;

    staged.insert("manifest.json".into(), manifest_bytes);
    staged.insert("producer.json".into(), producer_bytes);

    Ok(AssembledBundle { manifest, withheld, files: staged })
}

type ArtifactCollection = (Vec<ArtifactIndexEntry>, BTreeMap<i64, Vec<CoveredArtifact>>);

/// Server-derived metadata for a redacted client `sdk.*` ledger row (#3155).
/// Zero payload text is retained; used only to emit a metadata-only
/// `client_asserted` row in `evidence/rows.jsonl`.
struct RedactedSdkMeta {
    pos: usize,
    ulid: String,
    channel: String,
    org_id: String,
    originator: Option<String>,
    created_at: String,
}

struct CollectedLedger {
    events: Vec<BundleLedgerEvent>,
    events_bytes: Vec<u8>,
    redacted_events: u64,
    unhashed_legacy_prefix: u64,
    window: Window,
    start_excl_ts: Option<String>,
    cutoff_ts: String,
    seq_bounds: Option<(i64, i64)>,
    /// The bundle's window in global ledger positions: `(exclusive start,
    /// inclusive head)`. Policy revisions and artifact revisions are scoped
    /// by where their ledger events sit, never by timestamps (one-second
    /// resolution: a write after the head can share the head's second).
    window_seqs: (i64, i64),
    redacted_ulids: BTreeSet<String>,
    redacted_sdk: Vec<RedactedSdkMeta>,
}

/// An approval's immutable columns: org, tool, payload, requester, run.
type ApprovalImmutables = (String, String, String, Option<String>, Option<String>);

struct ApprovalEventRef {
    /// The resolved event's position in the bundle.
    idx: usize,
    /// The resolved event's ledger `org_id` (distinguishes legacy `DEFAULT_ORG`
    /// rows from migrated per-org approval events).
    org_id: String,
    ledger: ReceiptLedgerRef,
    payload: Value,
    /// The resolved event's `created_at` (hash-verified): the decision time.
    created_at: String,
    /// The approval's `agent.approval.requested` payload, if in the bundle.
    requested: Option<Value>,
}

#[derive(Debug, Clone, Default)]
struct RecordedMergePolicy {
    merge_pos: usize,
    policy_revision: Option<i64>,
    policy_document_sha256: Option<String>,
    policy_binding_mode: Option<String>,
    policy_authorization_id: Option<i64>,
    approval_id: Option<i64>,
}

#[derive(Debug, Clone, Default)]
struct RecordedMergeAttempt {
    merge_pos: usize,
    run_id: Option<String>,
    attempt: Option<i64>,
    fence: Option<i64>,
    binding_origin: Option<String>,
}

struct ArtifactInputs<'a> {
    class: CheckpointClass,
    org_id: Option<&'a str>,
    /// The bundle's window in global ledger positions (exclusive start,
    /// inclusive head).
    window_seqs: (i64, i64),
    positions: &'a LedgerPositions,
    bundle_bindings: &'a BundleAttemptBindings,
    policy_revisions: &'a [PolicyRevisionRecord],
    history: &'a ApprovalHistory,
    releases: &'a [ReleaseEvent],
    receipts_for: &'a BTreeMap<i64, ApprovalEventRef>,
    timeline: &'a PolicyTimeline,
    /// Bundle position of each revision's hash-verified revised event.
    revised_pos: &'a HashMap<i64, usize>,
    /// `bundle_complete_from_genesis`: a revision with no release event was
    /// never released.
    complete_from_genesis: bool,
    has_legacy_deliverables: bool,
    has_legacy_approvals: bool,
    id_mapper: &'a IdMapper<'a>,
    snapshot: &'a ExportSnapshot,
    recorded_merge_policies: &'a HashMap<(i64, String), RecordedMergePolicy>,
    recorded_merge_attempts: &'a HashMap<(i64, String), RecordedMergeAttempt>,
}

/// Maps hub-wide autoincrement ids to dense per-organization ordinals
/// (`1, 2, ...`) from the checkpoint's export snapshot when exporting an
/// `org`-class bundle, so hub-wide gaps never reveal cross-org volume. `hub`
/// bundles keep raw ids.
struct IdMapper<'a> {
    org: Option<String>,
    snapshot: &'a ExportSnapshot,
}

impl<'a> IdMapper<'a> {
    fn new(class: CheckpointClass, org_id: Option<&str>, snapshot: &'a ExportSnapshot) -> Self {
        let org = match class {
            CheckpointClass::Org => org_id.map(str::to_string),
            CheckpointClass::Hub => None,
        };
        Self { org, snapshot }
    }

    fn is_org(&self) -> bool {
        self.org.is_some()
    }

    /// The ordinal of a task in this organization, or `None` when it is not
    /// one of the organization's tasks (another organization's event in the
    /// default ledger, or a task deleted before the snapshot).
    fn task_id(&self, raw: i64) -> Option<i64> {
        if self.org.is_none() {
            return Some(raw);
        }
        self.snapshot.task_ordinal(raw)
    }

    fn approval_id(&self, raw: i64) -> Option<i64> {
        if self.org.is_none() {
            return Some(raw);
        }
        self.snapshot.approval_ordinal(raw)
    }

    fn deliverable_id(&self, raw: i64) -> Option<i64> {
        if self.org.is_none() {
            return Some(raw);
        }
        self.snapshot.deliverable_ordinal(raw)
    }
}

/// Whether a `sdk.*` row in the `default` ledger partition provably belongs to
/// `default` rather than a legacy pre-upgrade non-default organization whose
/// `evidence_append` calls previously landed in `default`.
///
/// `sdk.*` payloads are client-written and never server-stamped
/// (`ledger::is_client_channel`), so payload fields (`actor.org_id`, `org_id`,
/// etc.) must NEVER decide ownership. A `default`-partition `sdk.*` row
/// qualifies only when its server-recorded `originator` is uniquely owned by
/// `default` in the frozen snapshot (`sdk_originators`); foreign, ambiguous, or
/// missing originators stay bare hash stubs so ORG-EVENT-DEFAULT is never
/// broken.
fn sdk_row_owned_by_default(orig: Option<&str>, snapshot: &ExportSnapshot) -> bool {
    orig.is_some_and(|label| snapshot.owns("sdk_originators", label))
}

#[allow(clippy::too_many_arguments)]
fn make_redacted_stub(
    seq: Option<i64>,
    org_seq: Option<i64>,
    ulid: String,
    created_at: String,
    prev_hash: Option<String>,
    entry_hash: Option<String>,
    org_id: String,
    hash_v: i64,
    redacted_class: &'static str,
) -> BundleLedgerEvent {
    BundleLedgerEvent {
        seq,
        org_seq,
        ulid,
        channel: REDACTED_CHANNEL.to_string(),
        payload: String::new(),
        originator: None,
        episode_id: None,
        causal_parent_id: None,
        created_at,
        dedupe_key: None,
        prev_hash,
        entry_hash,
        org_id,
        hash_v,
        redacted: true,
        redacted_class: Some(redacted_class.to_string()),
    }
}

type RawEventRow = (
    i64,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    String,
    i64,
);

/// Stream `event_log` rows through a single SQL read site (keeping the
/// `event_log_reader_guard` direct-read count unchanged while supporting
/// primary-key range streaming and point/hash lookups).
fn stream_event_log_rows<F>(
    conn: &Connection,
    org_col: &str,
    hv_col: &str,
    seq_min: i64,
    seq_max: i64,
    hash_filter: Option<&str>,
    mut on_row: F,
) -> UaResult<()>
where
    F: FnMut(RawEventRow) -> UaResult<bool>,
{
    let mut stmt = conn.prepare(&format!(
        "SELECT seq, ulid, channel, payload, originator, episode_id, causal_parent_id, created_at, \
                dedupe_key, prev_hash, entry_hash, {org_col}, {hv_col} \
         FROM event_log \
         WHERE seq >= ?1 AND seq <= ?2 AND (?3 IS NULL OR LOWER(entry_hash) = LOWER(?3)) \
         ORDER BY seq ASC"
    ))?;
    let rows = stmt.query_map(rusqlite::params![seq_min, seq_max, hash_filter], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, Option<String>>(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, Option<String>>(6)?,
            r.get::<_, String>(7)?,
            r.get::<_, Option<String>>(8)?,
            r.get::<_, Option<String>>(9)?,
            r.get::<_, Option<String>>(10)?,
            r.get::<_, String>(11)?,
            r.get::<_, i64>(12)?,
        ))
    })?;
    for row in rows {
        if !on_row(row?)? {
            break;
        }
    }
    Ok(())
}

fn find_event_seq_by_hash(
    conn: &Connection,
    org_col: &str,
    hv_col: &str,
    hash: &str,
) -> UaResult<Option<(i64, String)>> {
    let mut found = None;
    stream_event_log_rows(conn, org_col, hv_col, 0, i64::MAX, Some(hash), |row| {
        found = Some((row.0, row.7));
        Ok(false)
    })?;
    Ok(found)
}

fn push_serialized_event(
    out: &mut Vec<BundleLedgerEvent>,
    events_bytes: &mut Vec<u8>,
    budget: &mut Option<&mut ByteBudget>,
    format_str: &str,
    ev: BundleLedgerEvent,
) -> UaResult<()> {
    let line = serialize_bundle_json(&ev, format_str)?;
    if let Some(b) = budget.as_deref_mut() {
        b.charge(line.len().saturating_add(1))?;
    }
    events_bytes.extend_from_slice(&line);
    events_bytes.push(b'\n');
    out.push(ev);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn collect_ledger_events(
    conn: &Connection,
    checkpoint: &Checkpoint,
    from_seq: Option<i64>,
    from_org_seq: Option<i64>,
    snapshot: &ExportSnapshot,
    format_str: &str,
    filter: &mut EgressFilter,
    mut budget: Option<&mut ByteBudget>,
) -> UaResult<CollectedLedger> {
    let has_org: bool = conn
        .query_row("SELECT 1 FROM pragma_table_info('event_log') WHERE name = 'hash_v'", [], |_| Ok(true))
        .optional()?
        .unwrap_or(false);
    let (org_col, hv_col) = if has_org { ("org_id", "hash_v") } else { ("'default'", "1") };

    match checkpoint.class {
        CheckpointClass::Hub => {
            let max_seq = checkpoint.seq.ok_or_else(|| UaError::invalid("hub checkpoint has no seq"))?;
            let min_excl = from_seq.unwrap_or(0);
            let start_excl_ts = if min_excl > 0 {
                let mut found = None;
                stream_event_log_rows(conn, org_col, hv_col, min_excl, min_excl, None, |row| {
                    found = Some(normalize_ts_utc(&row.7));
                    Ok(false)
                })?;
                found
            } else {
                None
            };
            let mut out = Vec::new();
            let mut events_bytes = Vec::new();
            let mut redacted_events = 0u64;
            let mut redacted_ulids = BTreeSet::new();
            let mut redacted_sdk = Vec::new();
            let mut unhashed_prefix = 0u64;
            let mut seen_hashed = false;
            let mut first_ts: Option<String> = None;
            let mut last_ts: Option<String> = None;
            if max_seq > min_excl {
                stream_event_log_rows(
                    conn,
                    org_col,
                    hv_col,
                    min_excl.saturating_add(1),
                    max_seq,
                    None,
                    |(seq, ulid, channel, payload, orig, ep, cp, ts, dedupe, prev, entry, org_id, hash_v)| {
                        let action = filter.inspect_ledger_event(
                            checkpoint.class,
                            &channel,
                            &payload,
                            &[orig.as_deref(), ep.as_deref(), cp.as_deref(), dedupe.as_deref()],
                        );
                        if entry.is_none() && !seen_hashed {
                            unhashed_prefix += 1;
                        } else if entry.is_some() {
                            seen_hashed = true;
                        }
                        let norm_ts = normalize_ts_utc(&ts);
                        if first_ts.is_none() {
                            first_ts = Some(norm_ts.clone());
                        }
                        last_ts = Some(norm_ts);
                        match action {
                            LedgerEgressAction::Allow => {
                                push_serialized_event(
                                    &mut out,
                                    &mut events_bytes,
                                    &mut budget,
                                    format_str,
                                    BundleLedgerEvent {
                                        seq: Some(seq),
                                        org_seq: None,
                                        ulid,
                                        channel,
                                        payload,
                                        originator: orig,
                                        episode_id: ep,
                                        causal_parent_id: cp,
                                        created_at: ts,
                                        dedupe_key: dedupe,
                                        prev_hash: prev,
                                        entry_hash: entry,
                                        org_id,
                                        hash_v,
                                        redacted: false,
                                        redacted_class: None,
                                    },
                                )?;
                            }
                            LedgerEgressAction::RedactToHashOnly(class) => {
                                redacted_events += 1;
                                redacted_ulids.insert(ulid.clone());
                                if class == CLASS_UNLISTED_PAYLOAD
                                    && channel.starts_with("sdk.")
                                    && is_safe_label(&channel)
                                    && find_forbidden_in_text(&channel).is_none()
                                {
                                    redacted_sdk.push(RedactedSdkMeta {
                                        pos: out.len(),
                                        ulid: ulid.clone(),
                                        channel,
                                        org_id: org_id.clone(),
                                        originator: orig,
                                        created_at: ts.clone(),
                                    });
                                }
                                push_serialized_event(
                                    &mut out,
                                    &mut events_bytes,
                                    &mut budget,
                                    format_str,
                                    make_redacted_stub(
                                        Some(seq),
                                        None,
                                        ulid,
                                        ts,
                                        prev,
                                        entry,
                                        org_id,
                                        hash_v,
                                        class,
                                    ),
                                )?;
                            }
                        }
                        Ok(true)
                    },
                )?;
            }
            let cutoff_ts = last_ts.clone().unwrap_or_else(|| normalize_ts_utc(&checkpoint.signed_at));
            let window =
                Window { start: first_ts.unwrap_or_else(|| cutoff_ts.clone()), end: cutoff_ts.clone() };
            Ok(CollectedLedger {
                events: out,
                events_bytes,
                redacted_events,
                unhashed_legacy_prefix: unhashed_prefix,
                window,
                start_excl_ts,
                cutoff_ts,
                seq_bounds: Some((min_excl, max_seq)),
                window_seqs: (min_excl, max_seq),
                redacted_ulids,
                redacted_sdk,
            })
        }
        CheckpointClass::Org => {
            let target_org = checkpoint
                .org_id
                .as_deref()
                .ok_or_else(|| UaError::invalid("org checkpoint has no org_id"))?;
            let global_from = checkpoint
                .global_from_hash
                .as_deref()
                .ok_or_else(|| UaError::invalid("org checkpoint has no global_from_hash"))?;
            let global_head = checkpoint
                .global_head_hash
                .as_deref()
                .ok_or_else(|| UaError::invalid("org checkpoint has no global_head_hash"))?;
            let raw_window =
                checkpoint.window.clone().ok_or_else(|| UaError::invalid("org checkpoint has no window"))?;
            let window =
                Window { start: normalize_ts_utc(&raw_window.start), end: normalize_ts_utc(&raw_window.end) };

            let (start_seq_excl, start_excl_ts): (i64, Option<String>) = if global_from == GENESIS_HASH {
                (0, None)
            } else {
                let (seq, ts) =
                    find_event_seq_by_hash(conn, org_col, hv_col, global_from)?.ok_or_else(|| {
                        UaError::not_found(format!(
                            "org checkpoint global_from_hash {global_from:?} not found in event_log"
                        ))
                    })?;
                (seq, Some(normalize_ts_utc(&ts)))
            };
            let (end_seq, head_row_ts): (i64, Option<String>) = if global_head == GENESIS_HASH {
                (0, None)
            } else {
                let (seq, ts) =
                    find_event_seq_by_hash(conn, org_col, hv_col, global_head)?.ok_or_else(|| {
                        UaError::not_found(format!(
                            "org checkpoint global_head_hash {global_head:?} not found in event_log"
                        ))
                    })?;
                (seq, Some(normalize_ts_utc(&ts)))
            };
            if end_seq < start_seq_excl {
                return Err(UaError::invalid(
                    "org checkpoint global_head_hash precedes global_from_hash in event_log",
                ));
            }
            let cutoff_ts = head_row_ts.unwrap_or_else(|| window.end.clone());

            let mut out = Vec::new();
            let mut events_bytes = Vec::new();
            let mut redacted_events = 0u64;
            let mut redacted_ulids = BTreeSet::new();
            let mut redacted_sdk = Vec::new();
            let mut cumulative_org_seq = 0i64;
            let mut org_count_before_window = 0i64;
            let mut from_org_seq_checked = false;
            let mut chain_hash = String::new();
            stream_event_log_rows(
                conn,
                org_col,
                hv_col,
                0,
                end_seq,
                None,
                |(seq, ulid, channel, payload, orig, ep, cp, ts, dedupe, prev, entry, org_id, hash_v)| {
                    if org_id != target_org {
                        return Ok(true);
                    }
                    // `org_chain_hash` and `org_row_count` fold only hashed rows;
                    // unhashed legacy rows are not emitted in an `org` bundle, so
                    // `unhashed_legacy_prefix` is always 0 for `org` class.
                    let Some(eh) = entry.as_deref() else {
                        return Ok(true);
                    };
                    chain_hash = org_chain_fold(&chain_hash, eh);
                    cumulative_org_seq += 1;
                    if seq <= start_seq_excl {
                        org_count_before_window = cumulative_org_seq;
                        return Ok(true);
                    }
                    if !from_org_seq_checked {
                        from_org_seq_checked = true;
                        if let Some(min_excl) = from_org_seq
                            && min_excl != org_count_before_window
                        {
                            return Err(UaError::invalid(format!(
                                "from_org_seq ({min_excl}) does not match org row count before global_from_hash ({org_count_before_window})"
                            )));
                        }
                    }
                    if let Some(min_excl) = from_org_seq
                        && cumulative_org_seq <= min_excl
                    {
                        return Ok(true);
                    }
                    // Under ORG-EVENT-DEFAULT, the hub writes most events of every
                    // organization to the default ledger. In a default-organization
                    // bundle, any row the allow-list would export but that is not
                    // provably the default organization's (`row_owner`: payload
                    // `org_id`, writer-recorded labels and originator, then the
                    // frozen snapshot's ids) is a `cross_org_events` stub.
                    let envelope = [orig.as_deref(), ep.as_deref(), cp.as_deref(), dedupe.as_deref()];
                    let foreign = target_org == DEFAULT_ORG
                        && ledger_row_stub_class(checkpoint.class, &channel, &payload, &envelope).is_none()
                        && parse_strict_json(&payload).map_or(true, |p| {
                            row_owner(&channel, &p, orig.as_deref(), snapshot) != RowOwner::Default
                        });
                    let action = if foreign {
                        filter.record_withheld(CLASS_CROSS_ORG_EVENTS, 1);
                        LedgerEgressAction::RedactToHashOnly(CLASS_CROSS_ORG_EVENTS)
                    } else {
                        filter.inspect_ledger_event(checkpoint.class, &channel, &payload, &envelope)
                    };
                    match action {
                        LedgerEgressAction::Allow => {
                            push_serialized_event(
                                &mut out,
                                &mut events_bytes,
                                &mut budget,
                                format_str,
                                BundleLedgerEvent {
                                    seq: None,
                                    org_seq: Some(cumulative_org_seq),
                                    ulid,
                                    channel,
                                    payload,
                                    originator: orig,
                                    episode_id: ep,
                                    causal_parent_id: cp,
                                    created_at: ts,
                                    dedupe_key: dedupe,
                                    prev_hash: prev,
                                    entry_hash: entry,
                                    org_id,
                                    hash_v,
                                    redacted: false,
                                    redacted_class: None,
                                },
                            )?;
                        }
                        LedgerEgressAction::RedactToHashOnly(class) => {
                            redacted_events += 1;
                            redacted_ulids.insert(ulid.clone());
                            let sdk_owned = target_org != DEFAULT_ORG
                                || sdk_row_owned_by_default(orig.as_deref(), snapshot);
                            if sdk_owned
                                && class == CLASS_UNLISTED_PAYLOAD
                                && channel.starts_with("sdk.")
                                && is_safe_label(&channel)
                                && find_forbidden_in_text(&channel).is_none()
                            {
                                redacted_sdk.push(RedactedSdkMeta {
                                    pos: out.len(),
                                    ulid: ulid.clone(),
                                    channel,
                                    org_id: org_id.clone(),
                                    originator: orig,
                                    created_at: ts.clone(),
                                });
                            }
                            push_serialized_event(
                                &mut out,
                                &mut events_bytes,
                                &mut budget,
                                format_str,
                                make_redacted_stub(
                                    None,
                                    Some(cumulative_org_seq),
                                    ulid,
                                    ts,
                                    prev,
                                    entry,
                                    org_id,
                                    hash_v,
                                    class,
                                ),
                            )?;
                        }
                    }
                    Ok(true)
                },
            )?;
            if !from_org_seq_checked
                && let Some(min_excl) = from_org_seq
                && min_excl != org_count_before_window
            {
                return Err(UaError::invalid(format!(
                    "from_org_seq ({min_excl}) does not match org row count before global_from_hash ({org_count_before_window})"
                )));
            }
            let final_chain = if cumulative_org_seq == 0 { empty_org_chain_hash() } else { chain_hash };
            if checkpoint.org_row_count != Some(cumulative_org_seq) {
                return Err(UaError::conflict(format!(
                    "org checkpoint org_row_count ({:?}) does not match event_log count ({cumulative_org_seq})",
                    checkpoint.org_row_count
                )));
            }
            if !checkpoint.org_chain_hash.as_deref().is_some_and(|h| h.eq_ignore_ascii_case(&final_chain)) {
                return Err(UaError::conflict(format!(
                    "org checkpoint org_chain_hash ({:?}) does not match event_log fold ({final_chain})",
                    checkpoint.org_chain_hash
                )));
            }
            Ok(CollectedLedger {
                events: out,
                events_bytes,
                redacted_events,
                unhashed_legacy_prefix: 0,
                window,
                start_excl_ts,
                cutoff_ts,
                seq_bounds: Some((start_seq_excl, end_seq)),
                window_seqs: (start_seq_excl, end_seq),
                redacted_ulids,
                redacted_sdk,
            })
        }
    }
}

/// Where the ledger records each policy revision and deliverable revision, by
/// global `seq` (the whole ledger, so an event after the head is known too).
#[derive(Default)]
struct LedgerPositions {
    /// `(kind, revision)` -> `(seq, ulid)` of its first config event.
    config: HashMap<(String, i64), (i64, String)>,
    /// Revision id -> `(seq, created_at)` of its first
    /// `agent.deliverable.revised` event.
    revised: HashMap<i64, (i64, String)>,
    /// Revision id -> `seq`s of its other deliverable rows that name it:
    /// release authorized, released, release cancelled, tampered.
    releases: HashMap<i64, Vec<i64>>,
}

/// Clear, hash-verified attempt bindings derived strictly from this bundle's
/// exported `ledger/events.jsonl` window (`#3475`).
#[derive(Default)]
struct BundleAttemptBindings {
    /// Revision id -> hash-verified `agent.deliverable.revised` bindings in
    /// ascending bundle event order (`seq` holds the bundle event index).
    revised_bindings: BTreeMap<i64, Vec<RevisedEventBinding>>,
    /// Approval id -> unanimous hash-verified `agent.dispatch.transition`
    /// binding citing `approval_id`.
    approval_transitions: BTreeMap<i64, ApprovalTransitionBinding>,
    /// Run id -> hash-verified `agent.dispatch.transition` attempt points in
    /// ascending bundle event order (`seq` holds the bundle event index).
    run_transitions: BTreeMap<String, Vec<RunTransitionPoint>>,
}

fn ledger_positions(conn: &Connection) -> UaResult<LedgerPositions> {
    let mut out = LedgerPositions::default();
    let mut stmt = conn.prepare(
        "SELECT seq, ulid, channel, payload, created_at FROM event_log WHERE channel IN \
         ('agent.config.revision', 'agent.deliverable.revised', 'agent.deliverable.release_authorized', \
          'agent.deliverable.released', 'agent.deliverable.release_cancelled', 'agent.deliverable.tampered') \
         ORDER BY seq ASC",
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
        ))
    })?;
    for row in rows {
        let (seq, ulid, channel, payload, created_at) = row?;
        let Ok(p) = parse_strict_json(&payload) else { continue };
        match channel.as_str() {
            "agent.config.revision" => {
                if let (Some(kind), Some(rev)) =
                    (p.get("kind").and_then(Value::as_str), p.get("revision").and_then(Value::as_i64))
                {
                    out.config.entry((kind.to_string(), rev)).or_insert((seq, ulid));
                }
            }
            "agent.deliverable.revised" => {
                if let Some(rid) = p.get("revision_id").and_then(Value::as_i64) {
                    out.revised.entry(rid).or_insert((seq, created_at));
                }
            }
            _ => {
                if let Some(rid) = p.get("revision_id").and_then(Value::as_i64) {
                    out.releases.entry(rid).or_default().push(seq);
                }
            }
        }
    }
    Ok(out)
}

/// The policy revisions a bundle may know: those whose config event sits at
/// or before the checkpoint's head (`head_seq`), never one committed after
/// it, even in the head's second. A revision with no config event at all (a
/// legacy row) counts by its `created_at` (the hub's word).
#[allow(clippy::too_many_arguments)]
fn load_policy_revisions_up_to(
    conn: &Connection,
    cutoff_ts: &str,
    head_seq: i64,
    positions: &LedgerPositions,
    class: CheckpointClass,
    org_id: Option<&str>,
    filter: &mut EgressFilter,
) -> UaResult<Vec<PolicyRevisionRecord>> {
    if !table_exists(conn, "config_revisions")? {
        return Ok(Vec::new());
    }
    let has_doc = column_exists(conn, "config_revisions", "document")?;
    let doc_col = if has_doc { "document" } else { "NULL" };
    let mut stmt = conn.prepare(&format!(
        "SELECT id, kind, revision, action, actor, {doc_col}, document_sha256, raw_sha256, \
                approval_id, event_ulid, created_at \
         FROM config_revisions ORDER BY kind ASC, revision ASC"
    ))?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, i64>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, String>(3)?,
            r.get::<_, String>(4)?,
            r.get::<_, Option<String>>(5)?,
            r.get::<_, String>(6)?,
            r.get::<_, String>(7)?,
            r.get::<_, Option<i64>>(8)?,
            r.get::<_, Option<String>>(9)?,
            r.get::<_, String>(10)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (
            id,
            kind,
            revision,
            action,
            actor,
            doc_raw,
            document_sha256,
            raw_sha256,
            approval_id,
            event_ulid,
            created_at,
        ) = row?;
        let ledger_event = positions.config.get(&(kind.clone(), revision));
        match ledger_event {
            Some((seq, _)) if *seq > head_seq => continue,
            None if cmp_ts(&created_at, cutoff_ts) == Ordering::Greater => continue,
            _ => {}
        }
        // The config event a listed revision was recorded by, so the
        // verifier orders it by that row's position even when the row is a
        // stub (an `org` bundle stubs every real diff). A non-default
        // organization's bundle does not carry the default ledger's rows.
        let event_ulid = match class {
            CheckpointClass::Hub => event_ulid.or_else(|| ledger_event.map(|(_, u)| u.clone())),
            CheckpointClass::Org if org_id == Some(DEFAULT_ORG) => ledger_event.map(|(_, u)| u.clone()),
            CheckpointClass::Org => None,
        };
        let (document, sod_tools) = match doc_raw.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            Some(raw) => {
                let parsed: Value = serde_json::from_str(raw).map_err(|e| {
                    UaError::internal(format!("config_revisions ({kind}, rev {revision}) invalid JSON: {e}"))
                })?;
                let sod = extract_sod_tools_from_doc(&parsed);
                (Some(ua_core::canonical::to_string(&parsed)), sod)
            }
            None => (None, Vec::new()),
        };
        let is_hub = class == CheckpointClass::Hub;
        let mut rec = PolicyRevisionRecord {
            id: is_hub.then_some(id),
            kind,
            revision,
            action,
            actor,
            document,
            document_sha256,
            raw_sha256,
            sod_tools,
            approval_id: if is_hub { approval_id } else { None },
            event_ulid,
            created_at: normalize_ts_utc(&created_at),
        };
        // The backstop never blocks an export: a document it flags is dropped
        // (the digest stays), and an actor that is not a safe label is a
        // placeholder.
        let val = serde_json::to_value(&rec).map_err(|e| UaError::internal(e.to_string()))?;
        if find_forbidden_in_value(&val).is_some() {
            filter.record_withheld(CLASS_SCANNER_WITHHELD, 1);
            rec.document = None;
            rec.sod_tools = Vec::new();
        }
        if !is_safe_label(&rec.actor) || find_forbidden_in_text(&rec.actor).is_some() {
            rec.actor = LABEL_PLACEHOLDER.to_string();
        }
        out.push(rec);
    }
    Ok(out)
}

/// The policy revision in force at ledger position `seq`: the highest
/// revision whose config event precedes it (a legacy revision with no config
/// event counts by its `created_at`, at or before `ts`).
fn policy_before_seq(
    policies: &[PolicyRevisionRecord],
    positions: &LedgerPositions,
    seq: i64,
    ts: &str,
) -> Option<i64> {
    policies
        .iter()
        .filter(|p| p.kind == "policy")
        .filter(|p| match positions.config.get(&(p.kind.clone(), p.revision)) {
            Some((s, _)) => *s < seq,
            None => cmp_ts(&p.created_at, ts) != Ordering::Greater,
        })
        .map(|p| p.revision)
        .max()
}

/// A non-default organization's bundle carries none of the default ledger's
/// deliverable rows, so a hub-wide revision row id would only reveal the
/// hub's volume. It carries the revision's 1-based ordinal among that
/// organization's revisions instead. Revision rows are never deleted and ids
/// only grow, so the ordinal of an existing revision never changes.
fn local_revision_id(conn: &Connection, org: &str, rev_row_id: i64) -> UaResult<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM deliverable_revisions WHERE org_id = ?1 AND id <= ?2",
        rusqlite::params![org, rev_row_id],
        |r| r.get(0),
    )?)
}

struct RawArtifactRevision {
    rev_row_id: i64,
    deliverable_id: i64,
    raw_task_id: i64,
    row_org: String,
    kind: String,
    rev_no: i64,
    identity: String,
    recorded_at: String,
    col_run_id: Option<String>,
    col_attempt: Option<i64>,
}

fn collect_artifacts(
    conn: &Connection,
    inp: &ArtifactInputs<'_>,
    filter: &mut EgressFilter,
) -> UaResult<ArtifactCollection> {
    if !table_exists(conn, "deliverables")? || !table_exists(conn, "deliverable_revisions")? {
        return Ok((Vec::new(), BTreeMap::new()));
    }
    let has_files = table_exists(conn, "deliverable_files")?;
    let run_col = if column_exists(conn, "deliverable_revisions", "run_id")? { "r.run_id" } else { "NULL" };
    let att_col = if column_exists(conn, "deliverable_revisions", "attempt")? { "r.attempt" } else { "NULL" };
    let is_non_default_org =
        inp.class == CheckpointClass::Org && inp.org_id.is_some_and(|o| o != DEFAULT_ORG);
    let allow_not_provable = is_non_default_org && (inp.has_legacy_deliverables || inp.has_legacy_approvals);
    // A pre-migration non-default org bundle with zero in-org deliverable rows
    // carries organization-local ordinals (`local_revision_id`). Once the
    // organization writes migrated deliverable events to its own ledger, the
    // raw revision ids are already in its hash-verified payloads and the
    // verifier matches each index entry against them.
    let ordinal_revision_ids = is_non_default_org
        && inp.has_legacy_deliverables
        && inp.revised_pos.is_empty()
        && inp.releases.is_empty();

    let sql = match inp.org_id {
        Some(_) => format!(
            "SELECT r.id, d.id, d.task_id, d.org_id, d.kind, r.rev_no, r.identity, r.recorded_at, \
             {run_col}, {att_col} \
             FROM deliverable_revisions r \
             JOIN deliverables d ON d.id = r.deliverable_id AND d.org_id = r.org_id \
             WHERE r.org_id = ?1 \
             ORDER BY d.id ASC, r.rev_no ASC"
        ),
        None => format!(
            "SELECT r.id, d.id, d.task_id, d.org_id, d.kind, r.rev_no, r.identity, r.recorded_at, \
             {run_col}, {att_col} \
             FROM deliverable_revisions r \
             JOIN deliverables d ON d.id = r.deliverable_id \
             ORDER BY d.id ASC, r.rev_no ASC"
        ),
    };
    let mut stmt = conn.prepare(&sql)?;
    let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<RawArtifactRevision> {
        Ok(RawArtifactRevision {
            rev_row_id: r.get(0)?,
            deliverable_id: r.get(1)?,
            raw_task_id: r.get(2)?,
            row_org: r.get(3)?,
            kind: r.get(4)?,
            rev_no: r.get(5)?,
            identity: r.get(6)?,
            recorded_at: r.get(7)?,
            col_run_id: r.get(8)?,
            col_attempt: r.get(9)?,
        })
    };
    let raw_rows: Vec<RawArtifactRevision> = match inp.org_id {
        Some(org) => stmt.query_map([org], map_row)?.collect::<Result<_, _>>()?,
        None => stmt.query_map([], map_row)?.collect::<Result<_, _>>()?,
    };

    // Release events by revision id.
    let mut by_revision: BTreeMap<i64, Vec<&ReleaseEvent>> = BTreeMap::new();
    for e in inp.releases {
        if let Some(rid) = e.revision_id {
            by_revision.entry(rid).or_default().push(e);
        }
    }

    let mut out = Vec::new();
    let mut covers_by_raw_approval: BTreeMap<i64, Vec<CoveredArtifact>> = BTreeMap::new();
    for RawArtifactRevision {
        rev_row_id,
        deliverable_id,
        raw_task_id,
        row_org,
        kind,
        rev_no,
        identity,
        recorded_at,
        col_run_id,
        col_attempt,
    } in raw_rows
    {
        // Release state from the bundle's own release and approval events.
        let matching = by_revision.get(&rev_row_id).cloned().unwrap_or_default();
        let state = release_state(&matching, inp.history);
        let raw_approval_id = match state {
            ReleaseState::Released(aid) if inp.receipts_for.contains_key(&aid) => Some(aid),
            _ => None,
        };

        // A revision is in the bundle when its revised event, or another
        // deliverable row naming it (release authorized, released, cancelled,
        // tampered), sits in the window (a release this bundle's
        // approval made is one of them). Positions, never timestamps: a
        // revision recorded after the head, in the head's second, stays out
        // of every re-export.
        let (start, head) = inp.window_seqs;
        let in_window = |seq: &i64| *seq > start && *seq <= head;
        let revised_at = inp.positions.revised.get(&rev_row_id);
        let in_win = revised_at.is_some_and(|(seq, _)| in_window(seq))
            || inp.positions.releases.get(&rev_row_id).is_some_and(|v| v.iter().any(in_window));
        if !in_win {
            continue;
        }
        // The revised event is the revision's time of record, wherever it
        // sits, so consecutive bundles report the same time.
        let recorded_at = match revised_at {
            Some((_, ts)) => ts.clone(),
            None => recorded_at,
        };

        let size: i64 = if has_files {
            conn.query_row(
                "SELECT size_bytes FROM deliverable_files WHERE revision_id = ?1",
                [rev_row_id],
                |r| r.get(0),
            )
            .optional()?
            .unwrap_or(0)
        } else {
            0
        };

        let rev_pos_opt = inp.revised_pos.get(&rev_row_id).copied();
        let rec_policy = inp
            .recorded_merge_policies
            .get(&(raw_task_id, identity.to_ascii_lowercase()))
            .filter(|m| rev_pos_opt.is_none_or(|p| p < m.merge_pos));
        let rec_attempt = inp
            .recorded_merge_attempts
            .get(&(raw_task_id, identity.to_ascii_lowercase()))
            .filter(|m| rev_pos_opt.is_none_or(|p| p < m.merge_pos));

        // The dispatch run the artifact cites (`#3475`): prefer the immutable
        // revision binding from all clear in-window hash-verified
        // `agent.deliverable.revised` events and/or immutable
        // `deliverable_revisions` columns (which also heals pre-fix frozen
        // checkpoints without reading live `dispatch_runs`); fall back to the
        // frozen snapshot entry only when neither recorded a binding, and drop
        // any snapshot fallback contradicted by hash-verified
        // `agent.dispatch.transition` or merge (`rec_attempt`) events.
        //
        // Pairing invariant (`ua-verify/src/extended.rs:2968-2978`, pinned by
        // `ADV7-2`): `ArtifactIndexEntry` `run_id`/`attempt` is always
        // `(Some, Some(>=1))` or `(None, None)`. A contradicted or half pair
        // exports both null; the hash-verified `agent.deliverable.revised`
        // event in the bundle still carries what was recorded.
        let rev_evs: Vec<&RevisedEventBinding> = inp
            .bundle_bindings
            .revised_bindings
            .get(&rev_row_id)
            .map(|v| v.iter().filter(|e| event_org_matches(&e.org_id, &row_org)).collect())
            .unwrap_or_default();
        let (run_id, attempt) =
            match resolve_artifact_recorded_binding(&rev_evs, col_run_id.as_deref(), col_attempt) {
                ArtifactRecordedBinding::Recorded { run_id, attempt } => (run_id, attempt),
                ArtifactRecordedBinding::Unrecorded => match inp.snapshot.artifact_run(rev_row_id) {
                    Some(f) => match (f.run_id.as_deref(), f.attempt) {
                        (Some(rid), Some(att))
                            if att >= 1
                                && !rec_attempt
                                    .and_then(|a| a.run_id.as_deref())
                                    .is_some_and(|rr| rr != rid)
                                && !rec_attempt.and_then(|a| a.attempt).is_some_and(|ra| ra != att)
                                && !attempt_contradicted_by_transitions(
                                    &inp.bundle_bindings.run_transitions,
                                    rid,
                                    &row_org,
                                    rev_evs.first().map(|e| e.seq).or_else(|| rev_pos_opt.map(|p| p as i64)),
                                    &recorded_at,
                                    att,
                                ) =>
                        {
                            (Some(rid.to_string()), Some(att))
                        }
                        _ => (None, None),
                    },
                    None => (None, None),
                },
            };
        // Typed fields only: an identity that is not a safe label is withheld
        // (its revised and release rows fail the allow-list too, so the
        // verifier does not require the entry); a run id that is not one is
        // dropped from the entry.
        if !is_safe_label(&identity) {
            filter.record_withheld(super::export_schema::CLASS_UNLISTED_PAYLOAD, 1);
            continue;
        }
        let (run_id, attempt) = match run_id {
            Some(r) if !is_safe_label(&r) => (None, None),
            other => (other, attempt),
        };

        // Ordered by the revised event's position: in the bundle when it is
        // there, otherwise in the whole ledger (the exporter knows every
        // config event's position; the verifier then sees only a one-second
        // time and accepts a revision tied in that second).
        let policy_revision = match (inp.revised_pos.get(&rev_row_id), revised_at) {
            (Some(&i), _) => inp.timeline.in_force_at(Some(i), &recorded_at).map(|(rev, _)| rev),
            (None, Some((seq, _))) => {
                policy_before_seq(inp.policy_revisions, inp.positions, *seq, &recorded_at)
            }
            (None, None) => inp.timeline.in_force_at(None, &recorded_at).map(|(rev, _)| rev),
        };
        let media_type = if kind == "commit" {
            "application/vnd.ua.git-commit".to_string()
        } else {
            "application/octet-stream".to_string()
        };

        let mapped_deliv_id = inp.id_mapper.deliverable_id(deliverable_id).ok_or_else(|| {
            UaError::conflict(format!(
                "deliverable {deliverable_id} is missing from the checkpoint's export snapshot; cannot map it to an \
                 organization-local id"
            ))
        })?;
        let mapped_task_id = inp.id_mapper.task_id(raw_task_id).ok_or_else(|| {
            UaError::conflict(format!(
                "task {raw_task_id} of deliverable {deliverable_id} is missing from the checkpoint's export \
                 snapshot; cannot map it to an organization-local id"
            ))
        })?;
        let mapped_approval_id = match raw_approval_id {
            Some(aid) => Some(inp.id_mapper.approval_id(aid).ok_or_else(|| {
                UaError::conflict(format!(
                    "approval {aid} is missing from the checkpoint's export snapshot; cannot map it to an \
                     organization-local id"
                ))
            })?),
            None => None,
        };
        let release_status = match state {
            _ if mapped_approval_id.is_some() => RELEASE_RELEASED,
            ReleaseState::Revoked => RELEASE_REVOKED,
            ReleaseState::Released(_) | ReleaseState::ApprovalNotInBundle => RELEASE_NOT_IN_BUNDLE,
            // A bundle complete from genesis holds every release event, so a
            // revision with none was never released.
            ReleaseState::NoEvent
                if !inp.complete_from_genesis && inp.snapshot.has_live_release(rev_row_id) =>
            {
                if allow_not_provable {
                    RELEASE_NOT_PROVABLE_IN_ORG_BUNDLE
                } else {
                    RELEASE_NOT_IN_BUNDLE
                }
            }
            ReleaseState::NoEvent => RELEASE_UNRELEASED,
        };
        let artifact_id = format!("deliverable:{mapped_deliv_id}");

        let include_raw_auth_ids = inp.class == CheckpointClass::Hub;
        let entry = ArtifactIndexEntry {
            id: artifact_id.clone(),
            revision: rev_no,
            revision_id: if ordinal_revision_ids {
                local_revision_id(conn, inp.org_id.unwrap_or_default(), rev_row_id)?
            } else {
                rev_row_id
            },
            sha256: identity.clone(),
            size,
            media_type,
            task_id: mapped_task_id,
            run_id,
            attempt,
            policy_revision,
            approval_id: mapped_approval_id,
            release_status: release_status.to_string(),
            recorded_at: normalize_ts_utc(&recorded_at),
            recorded_policy_revision: rec_policy.and_then(|p| p.policy_revision),
            recorded_policy_document_sha256: rec_policy.and_then(|p| p.policy_document_sha256.clone()),
            recorded_policy_binding_mode: rec_policy.and_then(|p| p.policy_binding_mode.clone()),
            recorded_policy_authorization_id: if include_raw_auth_ids {
                rec_policy.and_then(|p| p.policy_authorization_id)
            } else {
                None
            },
            recorded_approval_id: if include_raw_auth_ids {
                rec_policy.and_then(|p| p.approval_id)
            } else {
                None
            },
            recorded_run_id: rec_attempt.and_then(|a| a.run_id.clone()),
            recorded_attempt: rec_attempt.and_then(|a| a.attempt),
            recorded_fence: rec_attempt.and_then(|a| a.fence),
            recorded_binding_origin: rec_attempt.and_then(|a| a.binding_origin.clone()),
        };
        let val = serde_json::to_value(&entry).map_err(|e| UaError::internal(e.to_string()))?;
        if find_forbidden_in_value(&val).is_some() {
            // The backstop withholds; it never blocks the export.
            filter.record_withheld(CLASS_SCANNER_WITHHELD, 1);
            continue;
        }
        if let Some(raw_aid) = raw_approval_id {
            covers_by_raw_approval.entry(raw_aid).or_default().push(CoveredArtifact {
                id: artifact_id,
                revision: rev_no,
                sha256: identity,
            });
        }
        out.push(entry);
    }
    Ok((out, covers_by_raw_approval))
}

/// A label as a receipt may carry it: a known-safe label the backstop scanner
/// passes, or [`LABEL_PLACEHOLDER`].
fn receipt_label(label: &str) -> String {
    if is_safe_label(label) && find_forbidden_in_text(label).is_none() {
        label.to_string()
    } else {
        LABEL_PLACEHOLDER.to_string()
    }
}

#[allow(clippy::too_many_arguments)]
fn collect_approval_receipts(
    conn: &Connection,
    class: CheckpointClass,
    org_id: Option<&str>,
    head_seq: i64,
    format_str: &str,
    approval_event_refs: &BTreeMap<i64, ApprovalEventRef>,
    bundle_bindings: &BundleAttemptBindings,
    timeline: &PolicyTimeline,
    policy_revisions: &[PolicyRevisionRecord],
    covers_by_raw_approval: &BTreeMap<i64, Vec<CoveredArtifact>>,
    id_mapper: &IdMapper<'_>,
    snapshot: &ExportSnapshot,
    filter: &mut EgressFilter,
) -> UaResult<Vec<ApprovalReceipt>> {
    if approval_event_refs.is_empty() || !table_exists(conn, "approvals")? {
        return Ok(Vec::new());
    }
    let has_org = column_exists(conn, "approvals", "org_id")?;
    let org_col = if has_org { "org_id" } else { "'default'" };

    let policy_by_rev: HashMap<i64, &PolicyRevisionRecord> =
        policy_revisions.iter().filter(|p| p.kind == "policy").map(|p| (p.revision, p)).collect();
    // The requester pairs of requests this bundle does not carry (an
    // incremental bundle that starts after the request), read from the
    // hash-chained ledger rather than the approvals row. In an `org` bundle,
    // scoped strictly to `org_id`; for non-default `org` bundles, we also check
    // (boolean presence only) whether a pre-migration request sits in
    // `DEFAULT_ORG` so Case B split-transition approvals degrade cleanly
    // without leaking any `DEFAULT_ORG` seq/hash/payload.
    let (prior_requested, legacy_requested_in_default) =
        if approval_event_refs.values().any(|r| r.requested.is_none()) {
            let target_org = match class {
                CheckpointClass::Org => org_id,
                CheckpointClass::Hub => None,
            };
            requested_events_up_to(conn, head_seq, target_org)?
        } else {
            (HashMap::new(), BTreeSet::new())
        };
    let mut out = Vec::new();
    for (&raw_aid, ev_ref) in approval_event_refs {
        let ev_payload = &ev_ref.payload;
        // Only the approval's immutable columns are read: who asked, for which
        // tool and payload, under which run. Everything that changes with a
        // later resolution comes from the hash-verified events.
        let row: Option<ApprovalImmutables> = conn
            .query_row(
                &format!(
                    "SELECT {org_col}, tool, payload, requested_by, run_id FROM approvals WHERE id = ?1"
                ),
                [raw_aid],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .optional()?;
        let Some((row_org, row_tool, payload_raw, requested_by, run_id)) = row else { continue };
        if let Some(expected_org) = org_id
            && row_org != expected_org
        {
            continue;
        }
        let tool =
            ev_payload.get("tool").and_then(Value::as_str).map(str::to_string).unwrap_or(row_tool.clone());
        let decision = normalize_decision(ev_payload.get("decision").and_then(Value::as_str).unwrap_or(""));
        let decided_at = normalize_ts_utc(&ev_ref.created_at);
        let expires_at = ev_payload.get("expires_at").and_then(Value::as_str).map(normalize_ts_utc);
        let action_digest = match ev_payload
            .get("payload_sha256")
            .or_else(|| ev_payload.get("action_digest"))
            .and_then(Value::as_str)
        {
            Some(d) if !d.is_empty() => d.to_string(),
            _ => {
                let parsed: Value =
                    serde_json::from_str(&payload_raw).unwrap_or_else(|_| Value::String(payload_raw.clone()));
                sha256_hex(ua_core::canonical::to_string(&parsed).as_bytes())
            }
        };

        // Legacy discriminator (`docs/org-approval-events.md` §2):
        // Case A: non-default approval whose resolved event sits in `DEFAULT_ORG`
        //   (pre-migration ORG-EVENT-DEFAULT row).
        // Case B: non-default `org` bundle whose resolved event is in `row_org`
        //   while its pre-migration requested event sits in `DEFAULT_ORG`.
        // Case C: all other approvals (all `default` approvals and all migrated
        //   per-org approvals).
        let legacy_resolved = row_org != DEFAULT_ORG && ev_ref.org_id == DEFAULT_ORG;
        let redact_for_hub = class == CheckpointClass::Hub && legacy_resolved;
        let ledger_requester = ev_ref
            .requested
            .as_ref()
            .and_then(|p| p.get("requested_by"))
            .and_then(Value::as_str)
            .map(str::to_string);
        let raw_req_label =
            ledger_requester.or(requested_by.clone()).unwrap_or_else(|| "unknown".to_string());
        let ledger_resolver = ev_payload.get("resolved_by").and_then(Value::as_str).map(str::to_string);
        let snapshot_self_resolved = || -> UaResult<bool> {
            if snapshot.self_resolved_indeterminate(raw_aid) {
                return Err(UaError::conflict(format!(
                    "approval {raw_aid} was resolved before the checkpoint without a ledger \
                     resolver_is_requester fact or resolved_by label, and its live approvals row \
                     cannot prove the historic resolver; refusing to export a receipt from mutable \
                     row state without a pre-existing frozen snapshot"
                )));
            }
            Ok(snapshot.self_resolved(raw_aid))
        };
        let (req_label, resolver_label) = if redact_for_hub {
            (LABEL_PLACEHOLDER.to_string(), LABEL_PLACEHOLDER.to_string())
        } else {
            (
                receipt_label(&raw_req_label),
                receipt_label(ledger_resolver.as_deref().unwrap_or(LABEL_PLACEHOLDER)),
            )
        };
        let (requester_pair, resolver_pair, requester_pair_source, requester_pair_ref, requested_id_source) =
            if legacy_resolved {
                // Case A: pre-migration ORG-EVENT-DEFAULT row.
                (None, None, None, None, None)
            } else if class == CheckpointClass::Org
                && row_org != DEFAULT_ORG
                && ev_ref.requested.is_none()
                && !prior_requested.contains_key(&raw_aid)
                && legacy_requested_in_default.contains(&raw_aid)
            {
                // Case B: requested pre-migration in DEFAULT_ORG, resolved
                // post-migration in row_org. Emit a receipt bound to the
                // org-ledger resolved event with positive `legacy_default`
                // marker so Check 8a passes without copying DEFAULT_ORG refs.
                (
                    None,
                    ReceiptPair::from_event(ev_payload, "resolved_by"),
                    Some(REQUESTER_PAIR_SOURCE_LEGACY_DEFAULT.to_string()),
                    None,
                    None,
                )
            } else {
                // Case C (plus Case B in a `hub` bundle where the global
                // ledger carries the pre-migration `DEFAULT_ORG` requested row).
                let (requester_pair, source, pair_ref, id_source) = match ev_ref.requested.as_ref() {
                    Some(p) => (
                        ReceiptPair::from_event(p, "requested_by"),
                        REQUESTER_PAIR_SOURCE_BUNDLE,
                        None,
                        requested_approval_id_and_source(p).map_or(REQUESTED_ID_BY_APPROVAL_ID, |(_, s)| s),
                    ),
                    None => {
                        let Some(row) = prior_requested.get(&raw_aid) else {
                            return Err(UaError::conflict_code(
                                REQUESTER_PAIR_UNAVAILABLE,
                                format!(
                                    "approval {raw_aid}: its agent.approval.requested event is neither in the \
                                     bundle nor in the hash-chained ledger before the checkpoint, so the \
                                     requester pair cannot be read; refusing to decide resolver_is_requester \
                                     by labels"
                                ),
                            ));
                        };
                        let pair_ref = match class {
                            CheckpointClass::Hub => ReceiptPairRef {
                                seq: Some(row.seq),
                                org_seq: None,
                                head_hash: row.entry_hash.clone(),
                            },
                            CheckpointClass::Org => ReceiptPairRef {
                                seq: None,
                                org_seq: Some(org_seq_of(conn, &row_org, row.seq)?),
                                head_hash: row.entry_hash.clone(),
                            },
                        };
                        (row.pair.clone(), REQUESTER_PAIR_SOURCE_LEDGER, Some(pair_ref), row.id_source)
                    }
                };
                (
                    requester_pair,
                    ReceiptPair::from_event(ev_payload, "resolved_by"),
                    Some(source.to_string()),
                    pair_ref,
                    Some(id_source.to_string()),
                )
            };
        // By pair when both sides carry one, by label otherwise (the rule of
        // every pre-upgrade receipt); the checkpoint's recorded fact when a
        // label is redacted and a pair is missing.
        let resolver_is_requester = match receipt_resolver_is_requester(
            requester_pair.as_ref(),
            resolver_pair.as_ref(),
            &req_label,
            &resolver_label,
        ) {
            Some(same) => same,
            None => snapshot_self_resolved()?,
        };
        // Which of the three arms decided it, so a label-decided receipt is
        // visible: its resolver kind follows the labels.
        let resolver_is_requester_source = receipt_resolver_is_requester_source(
            requester_pair.as_ref(),
            resolver_pair.as_ref(),
            &req_label,
            &resolver_label,
        );

        // `request_digest`, `run_id` and `attempt` come from the checkpoint's
        // frozen facts: relay strips `approvals.payload` and dispatch links
        // `approvals.run_id` after the resolution.
        let facts = match snapshot.approval_facts.get(&raw_aid) {
            Some(f) => f.clone(),
            None => SnapshotApprovalFacts {
                request_digest: request_digest(
                    redact_for_hub,
                    &row_tool,
                    &payload_raw,
                    requested_by.as_deref(),
                )?,
                run_id: run_id.clone(),
                attempt: None,
            },
        };
        let request_digest = facts.request_digest.clone();

        let resolver_transport = ev_payload.get("transport").and_then(Value::as_str).map(str::to_string);
        // The ledger records no resolver kind. The hub admits only a verified
        // human to approve, so an approval's resolver is reported as `human`
        // (hub-asserted); a requester denying or revoking their own call is
        // an `agent`, decided by the pairs when both are recorded (#2889), so
        // a renamed agent's withdrawal is still the agent's.
        let resolver_kind = if decision != "approved" && resolver_is_requester { "agent" } else { "human" };

        // `#3475`: reconcile frozen snapshot run/attempt with hash-verified
        // `agent.dispatch.transition` events (heals pre-fix frozen checkpoints
        // whose snapshot copied a later resumed `dispatch_runs.attempt` without
        // ever re-reading live `dispatch_runs`).
        let (raw_run_id, raw_attempt) = match bundle_bindings
            .approval_transitions
            .get(&raw_aid)
            .filter(|tr| event_org_matches(&tr.org_id, &row_org))
        {
            Some(tr) => resolve_approval_transition_binding(tr, facts.run_id.clone()),
            None => {
                let att = match (facts.run_id.as_deref(), facts.attempt) {
                    (Some(rid), Some(att))
                        if att >= 1
                            && !attempt_contradicted_by_transitions(
                                &bundle_bindings.run_transitions,
                                rid,
                                &row_org,
                                Some(ev_ref.idx as i64),
                                &decided_at,
                                att,
                            ) =>
                    {
                        Some(att)
                    }
                    _ => None,
                };
                (facts.run_id.clone(), att)
            }
        };
        let run_id = raw_run_id.filter(|r| is_safe_label(r) && find_forbidden_in_text(r).is_none());
        let attempt = if run_id.is_some() { raw_attempt } else { None };

        let policy_match = timeline
            .in_force_at(Some(ev_ref.idx), &ev_ref.created_at)
            .and_then(|(rev, _)| policy_by_rev.get(&rev).copied());
        let covers = covers_by_raw_approval.get(&raw_aid).cloned().unwrap_or_default();
        let mapped_aid = id_mapper.approval_id(raw_aid).ok_or_else(|| {
            UaError::conflict(format!(
                "approval {raw_aid} is missing from the checkpoint's export snapshot; cannot map it to an \
                 organization-local id"
            ))
        })?;

        let mut receipt = ApprovalReceipt {
            receipt_id: String::new(),
            approval_id: mapped_aid,
            org_id: row_org,
            tool,
            action_digest,
            request_digest,
            policy_revision: policy_match.map(|p| p.revision),
            policy_digest: policy_match.map(|p| p.document_sha256.clone()),
            requester: ReceiptActor { label: req_label, kind: "agent".to_string() },
            resolver: ReceiptResolver {
                label: resolver_label,
                kind: resolver_kind.to_string(),
                transport: resolver_transport,
            },
            requester_pair,
            resolver_pair,
            requester_pair_source,
            requested_id_source,
            requester_pair_ref,
            resolver_is_requester,
            resolver_is_requester_source: Some(resolver_is_requester_source.to_string()),
            decision,
            decided_at,
            expires_at,
            ledger: ev_ref.ledger.clone(),
            run_id,
            attempt,
            covers,
        };
        receipt.receipt_id = receipt.compute_receipt_id_for_format(format_str)?;
        let val = serde_json::to_value(&receipt).map_err(|e| UaError::internal(e.to_string()))?;
        filter.check_structured_record(&format!("approval receipt {mapped_aid}"), &val)?;
        out.push(receipt);
    }
    out.sort_by_key(|r| r.approval_id);
    Ok(out)
}

/// An approval's hash-verified `agent.approval.requested` ledger row: its
/// global position, `entry_hash` and recorded requester pair (`None` when it
/// records none).
struct RequestedRow {
    seq: i64,
    entry_hash: String,
    pair: Option<ReceiptPair>,
    /// Which key named the approval: `approval_id` or the imported `ref_id`.
    id_source: &'static str,
}

/// The `agent.approval.requested` row of every approval whose hash-verified
/// event is at or before global `head_seq`, keyed by raw approval id (the last
/// one when an approval has several). When `target_org` is `Some(org)` (`org`
/// bundles), only rows in `org`'s own ledger are returned in the map; for a
/// non-default `org`, the second return value records only the set of raw
/// approval ids whose pre-migration requested row sits in `DEFAULT_ORG` (used
/// as a boolean Case B detector without copying any `DEFAULT_ORG` seq/hash).
fn requested_events_up_to(
    conn: &Connection,
    head_seq: i64,
    target_org: Option<&str>,
) -> UaResult<(HashMap<i64, RequestedRow>, BTreeSet<i64>)> {
    let mut out = HashMap::new();
    let mut legacy_in_default = BTreeSet::new();
    if !table_exists(conn, "event_log")? {
        return Ok((out, legacy_in_default));
    }
    let has_org = column_exists(conn, "event_log", "org_id")?;
    let org_col = if has_org { "org_id" } else { "'default'" };
    let mut stmt = conn.prepare(&format!(
        "SELECT seq, {org_col}, entry_hash, payload FROM event_log WHERE channel = 'agent.approval.requested' \
         AND entry_hash IS NOT NULL AND seq <= ?1 ORDER BY seq ASC"
    ))?;
    let rows = stmt.query_map([head_seq], |r| {
        Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, String>(2)?, r.get::<_, String>(3)?))
    })?;
    for row in rows {
        let (seq, ev_org, entry_hash, payload) = row?;
        let Ok(payload) = parse_strict_json(&payload) else { continue };
        let Some((aid, id_source)) = requested_approval_id_and_source(&payload) else { continue };
        match target_org {
            Some(org) if ev_org != org => {
                if org != DEFAULT_ORG && ev_org == DEFAULT_ORG {
                    legacy_in_default.insert(aid);
                }
            }
            _ => {
                out.insert(
                    aid,
                    RequestedRow {
                        seq,
                        entry_hash,
                        pair: ReceiptPair::from_event(&payload, "requested_by"),
                        id_source,
                    },
                );
            }
        }
    }
    Ok((out, legacy_in_default))
}

/// The organization-local position (`org_seq`) of the global ledger row at
/// `seq`: the count of `org_id`'s hashed rows up to it, as an `org` bundle
/// numbers its events.
fn org_seq_of(conn: &Connection, org_id: &str, seq: i64) -> UaResult<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) FROM event_log WHERE org_id = ?1 AND entry_hash IS NOT NULL AND seq <= ?2",
        rusqlite::params![org_id, seq],
        |r| r.get(0),
    )?)
}

fn collect_evidence_rows(
    events: &[BundleLedgerEvent],
    redacted_sdk: &[RedactedSdkMeta],
    timeline: &PolicyTimeline,
    id_mapper: &IdMapper<'_>,
    filter: &mut EgressFilter,
) -> UaResult<Vec<EvidenceRow>> {
    let sdk_by_pos: HashMap<usize, &RedactedSdkMeta> = redacted_sdk.iter().map(|m| (m.pos, m)).collect();
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (pos, ev) in events.iter().enumerate() {
        if ev.redacted {
            if let Some(meta) = sdk_by_pos.get(&pos)
                && seen.insert(meta.ulid.clone())
            {
                let mut labels = vec!["client_asserted".to_string(), "untrusted".to_string()];
                if let Some(orig) = meta.originator.as_deref()
                    && is_safe_label(orig)
                    && find_forbidden_in_text(orig).is_none()
                {
                    labels.push(format!("author:{orig}"));
                }
                let row = EvidenceRow {
                    id: meta.ulid.clone(),
                    kind: meta.channel.clone(),
                    org_id: meta.org_id.clone(),
                    task_id: None,
                    run_id: None,
                    attempt: None,
                    policy_revision: None,
                    approval_id: None,
                    labels,
                    created_at: normalize_ts_utc(&meta.created_at),
                };
                let val = serde_json::to_value(&row).map_err(|e| UaError::internal(e.to_string()))?;
                if filter.allow_evidence_row(&val)? {
                    out.push(row);
                }
            }
            continue;
        }
        if !is_evidence_channel(&ev.channel) || !seen.insert(ev.ulid.clone()) {
            continue;
        }
        let Ok(parsed) = parse_strict_json(&ev.payload) else { continue };
        let mut row = derive_evidence_row(pos, ev, &parsed, timeline);
        if id_mapper.is_org() {
            // Dense organization-local ordinals (or none when not this
            // organization's row); raw hub ids never appear in `org` bundles.
            row.task_id = row.task_id.and_then(|tid| id_mapper.task_id(tid));
            row.approval_id = row.approval_id.and_then(|aid| id_mapper.approval_id(aid));
        }
        let val = serde_json::to_value(&row).map_err(|e| UaError::internal(e.to_string()))?;
        if filter.allow_evidence_row(&val)? {
            out.push(row);
        }
    }
    Ok(out)
}

/// Collect the deduplicated, deterministically sorted list of metric
/// definitions referenced by clear `agent.computation.executed` events in
/// `events` for `computations/definitions.json` (`ua.evidence.bundle.v3`,
/// `docs/attested-computations.md` §5, `#3158` Slice 3b).
///
/// Never skips an exported receipt's definition and never lets one
/// egress-flagged definition abort the whole bundle export:
/// - Another organization's custom definition in a `hub` bundle omits
///   `definition_canonical_json` and `published_by_pair` with
///   `unavailable_reason = "other_organization"`.
/// - A definition whose content matches the egress scanner records its
///   withheld class and omits `definition_canonical_json` / `published_by_pair`
///   with `unavailable_reason = "withheld_by_egress"`.
/// - An older catalog version no longer compiled into this build emits a
///   metadata entry from the receipt's own fields with
///   `unavailable_reason = "version_not_in_catalog"`.
fn collect_computation_definitions(
    conn: &Connection,
    class: CheckpointClass,
    target_org: Option<&str>,
    events: &[BundleLedgerEvent],
    filter: &mut EgressFilter,
) -> UaResult<Vec<ComputationDefinitionRecord>> {
    let has_metric_defs = table_exists(conn, "metric_definitions")?;
    let mut seen: BTreeSet<(Option<String>, String, String, String)> = BTreeSet::new();
    let mut out = Vec::new();

    for ev in events {
        if ev.redacted || ev.channel != "agent.computation.executed" {
            continue;
        }
        if class == CheckpointClass::Org && target_org.is_some_and(|o| o != ev.org_id) {
            continue;
        }
        let Ok(parsed) = parse_strict_json(&ev.payload) else {
            continue;
        };
        let (Some(semantic_model), Some(semantic_model_version), Some(metric), Some(comp_sha)) = (
            parsed.get("semantic_model").and_then(Value::as_str),
            parsed.get("semantic_model_version").and_then(Value::as_str),
            parsed.get("metric").and_then(Value::as_str),
            parsed.get("computation_sha256").and_then(Value::as_str),
        ) else {
            continue;
        };

        let is_foreign_hub_org = class == CheckpointClass::Hub && ev.org_id != DEFAULT_ORG;
        let mut resolved: Option<ComputationDefinitionRecord> = None;

        // 1. Check org-governed `metric_definitions` first (published/superseded/retired).
        if has_metric_defs
            && let Ok(Some(row)) = crate::metrics_store::resolve_org_definition(
                conn,
                &ev.org_id,
                metric,
                Some(semantic_model_version),
            )
            && row.lifecycle != "draft"
            && row.computation_sha256.eq_ignore_ascii_case(comp_sha)
        {
            if is_foreign_hub_org {
                // Hub bundles never carry another organization's custom filter
                // literals or published_by_pair (matching label redaction on
                // receipts); org bundles keep everything.
                resolved = Some(ComputationDefinitionRecord {
                    org_id: Some(row.org_id),
                    semantic_model: row.semantic_model,
                    semantic_model_version: row.semantic_model_version,
                    metric: row.name,
                    computation_sha256: row.computation_sha256.to_ascii_lowercase(),
                    published_at: row.published_at.as_deref().map(normalize_ts_utc),
                    published_by_pair: None,
                    stale_after: row.stale_after.as_deref().map(normalize_ts_utc),
                    definition_canonical_json: None,
                    unavailable_reason: Some(DEF_UNAVAILABLE_OTHER_ORGANIZATION.to_string()),
                });
            } else {
                let published_by_pair =
                    row.published_by_kind.zip(row.published_by_id).map(|(kind, id)| ReceiptPair { kind, id });
                resolved = Some(ComputationDefinitionRecord {
                    org_id: Some(row.org_id),
                    semantic_model: row.semantic_model,
                    semantic_model_version: row.semantic_model_version,
                    metric: row.name,
                    computation_sha256: row.computation_sha256.to_ascii_lowercase(),
                    published_at: row.published_at.as_deref().map(normalize_ts_utc),
                    published_by_pair,
                    stale_after: row.stale_after.as_deref().map(normalize_ts_utc),
                    definition_canonical_json: Some(row.definition_json),
                    unavailable_reason: None,
                });
            }
        }

        // 2. Fall back to the compiled built-in metric catalog (public hub definitions).
        if resolved.is_none()
            && let Ok(summary) = crate::metrics::resolve_metric(metric, Some(semantic_model_version))
            && let Some(canon) = crate::metrics::builtin_definition_canonical_json(metric)
        {
            let builtin_sha =
                summary.computation_sha256.strip_prefix("sha256:").unwrap_or(&summary.computation_sha256);
            if summary.semantic_model == semantic_model
                && builtin_sha.eq_ignore_ascii_case(comp_sha)
                && sha256_hex(canon.as_bytes()).eq_ignore_ascii_case(comp_sha)
            {
                resolved = Some(ComputationDefinitionRecord {
                    org_id: None,
                    semantic_model: summary.semantic_model.to_string(),
                    semantic_model_version: summary.semantic_model_version,
                    metric: summary.name.to_string(),
                    computation_sha256: builtin_sha.to_ascii_lowercase(),
                    published_at: None,
                    published_by_pair: None,
                    stale_after: None,
                    definition_canonical_json: Some(canon),
                    unavailable_reason: None,
                });
            }
        }

        // 3. Never skip an unresolved definition (e.g. an older built-in catalog
        // version no longer compiled in this build, or a non-default org custom
        // definition whose row is absent): emit an honest unavailable entry
        // built from the receipt's own fields.
        let mut rec = resolved.unwrap_or_else(|| {
            let (org_id, reason) = if is_foreign_hub_org && !crate::metrics::is_builtin_metric_name(metric) {
                (Some(ev.org_id.clone()), DEF_UNAVAILABLE_OTHER_ORGANIZATION)
            } else {
                (None, DEF_UNAVAILABLE_VERSION_NOT_IN_CATALOG)
            };
            ComputationDefinitionRecord {
                org_id,
                semantic_model: semantic_model.to_string(),
                semantic_model_version: semantic_model_version.to_string(),
                metric: metric.to_string(),
                computation_sha256: comp_sha.to_ascii_lowercase(),
                published_at: None,
                published_by_pair: None,
                stale_after: None,
                definition_canonical_json: None,
                unavailable_reason: Some(reason.to_string()),
            }
        });

        let key = (
            rec.org_id.clone(),
            rec.semantic_model_version.clone(),
            rec.metric.clone(),
            rec.computation_sha256.clone(),
        );
        if !seen.insert(key) {
            continue;
        }

        // Egress-check without letting one definition's filter literal abort
        // the entire bundle export: if the full record matches the scanner,
        // withhold its canonical JSON and pair and record the withheld class.
        let val = serde_json::to_value(&rec).map_err(|e| UaError::internal(e.to_string()))?;
        if let Some(violation) = find_forbidden_in_value(&val) {
            filter.record_withheld(violation.class, 1);
            rec.definition_canonical_json = None;
            rec.published_by_pair = None;
            rec.unavailable_reason = Some(DEF_UNAVAILABLE_WITHHELD_BY_EGRESS.to_string());
            let downgraded = serde_json::to_value(&rec).map_err(|e| UaError::internal(e.to_string()))?;
            filter.check_structured_record(COMPUTATION_DEFINITIONS_FILE, &downgraded)?;
        }
        out.push(rec);
    }

    out.sort_by(|a, b| {
        (
            a.org_id.as_deref().unwrap_or(""),
            a.semantic_model_version.as_str(),
            a.metric.as_str(),
            a.computation_sha256.as_str(),
        )
            .cmp(&(
                b.org_id.as_deref().unwrap_or(""),
                b.semantic_model_version.as_str(),
                b.metric.as_str(),
                b.computation_sha256.as_str(),
            ))
    });
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::Db;
    use crate::evidence::{CHECKPOINT_CHECKS_PART, KEY_STORE_PART};
    use crate::evidence_bundle::EXPORT_SNAPSHOT_PART;
    use crate::ledger::{self, EventInput, META_SCHEMA, SCHEMA};
    use crate::org::STORE_PART as ORG_PART;
    use serde_json::json;

    #[test]
    fn inline_bundle_byte_budget_matches_exact_boundary_and_aborts_ledger_scan_early() {
        let dir = tempfile::tempdir().unwrap();
        let parts: Vec<crate::schema::Part> = vec![
            SCHEMA.into(),
            META_SCHEMA.into(),
            ORG_PART.into(),
            KEY_STORE_PART.into(),
            CHECKPOINT_CHECKS_PART.into(),
            EXPORT_SNAPSHOT_PART.into(),
        ];
        let db = Db::open(&dir.path().join("hub.db"), &parts).unwrap();
        let last_hash = db
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (id, slug, display_name, created_at) \
                     VALUES ('acme', 'acme', 'Acme', '2026-11-20T00:00:00Z')",
                    [],
                )?;
                let mut head = String::new();
                for i in 1..=12 {
                    let ev = ledger::append(
                        tx,
                        EventInput::new(
                            "acme",
                            "agent.task.created",
                            json!({ "org_id": "acme", "task_id": i }),
                        )
                        .by("builder-1"),
                    )?
                    .expect("event inserted");
                    head = ev.entry_hash.expect("hashed");
                }
                Ok(head)
            })
            .unwrap();

        let opts = OrgBundleExportOptions {
            org_id: "acme".into(),
            window_from: None,
            window_to: None,
            from_org_seq: None,
            checkpoint_id: None,
            exported_at: "2026-11-25T12:00:00Z".into(),
            host: "test-host".into(),
            tool_version: "0.1.0-test".into(),
            key_id: None,
            format: BundleExportFormat::V3,
            merkle: false,
        };

        // Exact boundary: limit == total_bytes succeeds; limit == total_bytes - 1 fails with bundle_too_large.
        let full = db.read(|conn| export_org_bundle_in_memory(conn, &opts)).unwrap();
        let exact = db
            .read(|conn| export_org_bundle_in_memory_with_limit(conn, &opts, full.total_bytes))
            .expect("exact boundary should succeed");
        assert_eq!(exact.total_bytes, full.total_bytes);

        let over = db
            .read(|conn| export_org_bundle_in_memory_with_limit(conn, &opts, full.total_bytes - 1))
            .unwrap_err();
        assert_eq!(over.reason_code(), Some("bundle_too_large"), "unexpected error: {over}");

        // Early abort proof: build a checkpoint with a bogus org_row_count (999)
        // that would fail with Conflict if collect_ledger_events scanned the full
        // window. With a 512-byte budget it aborts mid-scan with bundle_too_large.
        let bogus_cp = Checkpoint {
            class: CheckpointClass::Org,
            checkpoint_id: "cp-early-abort".into(),
            signed_at: "2026-11-25T12:00:00Z".into(),
            key_id: String::new(),
            seq: None,
            hash: None,
            org_id: Some("acme".into()),
            window: Some(Window { start: "2026-01-01T00:00:00Z".into(), end: "2099-01-01T00:00:00Z".into() }),
            global_from_hash: Some(GENESIS_HASH.into()),
            global_head_hash: Some(last_hash),
            org_row_count: Some(999),
            org_chain_hash: Some("0".repeat(64)),
        };
        let snapshot = db.read(|conn| snapshot_capture(conn, &bogus_cp)).unwrap();

        let early_err = db
            .read(|conn| {
                let mut filter = EgressFilter::new();
                let mut budget = ByteBudget::new(512);
                collect_ledger_events(
                    conn,
                    &bogus_cp,
                    None,
                    None,
                    &snapshot,
                    BUNDLE_FORMAT_V3,
                    &mut filter,
                    Some(&mut budget),
                )
            })
            .err()
            .expect("tiny budget should fail early");
        assert_eq!(
            early_err.reason_code(),
            Some("bundle_too_large"),
            "expected early bundle_too_large before end-of-window count check, got: {early_err}"
        );

        let unbounded_err = db
            .read(|conn| {
                let mut filter = EgressFilter::new();
                collect_ledger_events(
                    conn,
                    &bogus_cp,
                    None,
                    None,
                    &snapshot,
                    BUNDLE_FORMAT_V3,
                    &mut filter,
                    None,
                )
            })
            .err()
            .expect("unbounded scan should hit count mismatch");
        assert!(
            unbounded_err.to_string().contains("org_row_count"),
            "expected org_row_count mismatch on unbounded scan, got: {unbounded_err}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn export_bundle_sets_owner_only_modes_and_refuses_symlinks() {
        use std::os::unix::fs::PermissionsExt;

        use crate::evidence::{checkpoint_write, key_add};
        use crate::evidence_bundle::snapshot_checkpoint;

        fn mode(p: &Path) -> u32 {
            std::fs::symlink_metadata(p).unwrap().permissions().mode() & 0o777
        }

        fn assert_tree_private(root: &Path) -> (usize, usize) {
            assert_eq!(mode(root), 0o700, "dir {} must be 0700", root.display());
            let mut dirs = 1usize;
            let mut files = 0usize;
            for entry in std::fs::read_dir(root).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                let ft = entry.file_type().unwrap();
                assert!(!ft.is_symlink(), "unexpected symlink {}", path.display());
                if ft.is_dir() {
                    let (d, f) = assert_tree_private(&path);
                    dirs += d;
                    files += f;
                } else {
                    assert_eq!(mode(&path), 0o600, "file {} must be 0600", path.display());
                    files += 1;
                }
            }
            (dirs, files)
        }

        let dir = tempfile::tempdir().unwrap();
        let parts: Vec<crate::schema::Part> = vec![
            SCHEMA.into(),
            META_SCHEMA.into(),
            ORG_PART.into(),
            KEY_STORE_PART.into(),
            CHECKPOINT_CHECKS_PART.into(),
            EXPORT_SNAPSHOT_PART.into(),
        ];
        let db = Db::open(&dir.path().join("hub/ua.db"), &parts).unwrap();
        let (head_seq, head_hash) = db
            .write(|tx| {
                key_add(tx, "k-mode-1", &"11".repeat(32), "2026-11-20T00:00:00Z", None)?;
                let ev = ledger::append(
                    tx,
                    EventInput::new(
                        DEFAULT_ORG,
                        "agent.task.created",
                        json!({ "task_id": 1, "title": "private title" }),
                    )
                    .by("builder-1"),
                )?
                .expect("event inserted");
                let seq = ev.seq;
                let hash = ev.entry_hash.expect("hashed");
                let cp = Checkpoint {
                    class: CheckpointClass::Hub,
                    checkpoint_id: "cp-mode-1".into(),
                    signed_at: "2026-11-20T00:01:00Z".into(),
                    key_id: "k-mode-1".into(),
                    seq: Some(seq),
                    hash: Some(hash.clone()),
                    org_id: None,
                    window: None,
                    global_from_hash: None,
                    global_head_hash: None,
                    org_row_count: None,
                    org_chain_hash: None,
                };
                checkpoint_write(tx, &cp, "2026-11-20T00:01:00Z")?;
                snapshot_checkpoint(tx, "cp-mode-1", "2026-11-20T00:01:00Z")?;
                Ok((seq, hash))
            })
            .unwrap();
        assert!(head_seq > 0 && !head_hash.is_empty());

        let opts = ExportBundleOptions {
            checkpoint_id: "cp-mode-1".into(),
            from_seq: None,
            from_org_seq: None,
            exported_at: "2026-11-20T00:02:00Z".into(),
            host: "test-host".into(),
            tool_version: "0.1.0-test".into(),
            format: BundleExportFormat::V3,
            merkle: false,
        };

        // 1. Fresh nested output path outside the hub directory.
        let nested_root = dir.path().join("outside/nested/bundle");
        db.read(|conn| export_bundle(conn, &nested_root, &opts)).unwrap();
        assert_eq!(mode(&dir.path().join("outside")), 0o700);
        assert_eq!(mode(&dir.path().join("outside/nested")), 0o700);
        let (dirs, files) = assert_tree_private(&nested_root);
        assert!(dirs >= 2, "expected bundle root plus subdirs, got {dirs}");
        assert!(files >= 5, "expected multiple bundle files, got {files}");

        // 2. Pre-existing empty directory with wider permissions is tightened to 0700.
        let existing_empty = dir.path().join("existing-empty");
        std::fs::create_dir(&existing_empty).unwrap();
        std::fs::set_permissions(&existing_empty, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(mode(&existing_empty), 0o755);
        db.read(|conn| export_bundle(conn, &existing_empty, &opts)).unwrap();
        let (dirs2, files2) = assert_tree_private(&existing_empty);
        assert_eq!((dirs2, files2), (dirs, files));

        // 3. Pre-existing non-empty directory is refused without changing its mode.
        let non_empty = dir.path().join("non-empty");
        std::fs::create_dir(&non_empty).unwrap();
        std::fs::set_permissions(&non_empty, std::fs::Permissions::from_mode(0o755)).unwrap();
        std::fs::write(non_empty.join("keep.txt"), b"keep").unwrap();
        let err = db.read(|conn| export_bundle(conn, &non_empty, &opts)).unwrap_err();
        assert!(err.to_string().contains("non-empty"), "unexpected error: {err}");
        assert_eq!(mode(&non_empty), 0o755);

        // 4. Symlink output path is refused without following or altering its target.
        let target = dir.path().join("symlink-target");
        std::fs::create_dir(&target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o755)).unwrap();
        let link = dir.path().join("bundle-link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let err = db.read(|conn| export_bundle(conn, &link, &opts)).unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "unexpected error: {err}");
        assert_eq!(mode(&target), 0o755);
        assert!(std::fs::read_dir(&target).unwrap().next().is_none());
    }
}
