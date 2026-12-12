//! Off-box ledger range anchors: schema, range builder, local receipt log,
//! doctor facts, and chain-vs-anchor range verifier.
//!
//! # Security properties
//!
//! 1. **Range anchors, not points.** Every [`AnchorRecord`] binds a contiguous
//!    range `(from_seq, to_seq, count, first_prev_hash, first_hash, head_hash)`
//!    linked to the preceding range's `head_hash` (or `"GENESIS"` for the first
//!    hashed row). Rewriting and re-anchoring an earlier range breaks both
//!    `first_prev_hash` continuity and `count` / hash recomputation.
//! 2. **Hashes only leave the box.** [`AnchorRecord`] carries only version,
//!    sequence bounds, event count, SHA-256 chain hashes, and UTC timestamp —
//!    never event payloads, actor labels, organization ids, or channel names.
//! 3. **Non-blocking degradation.** Anchor state lives in `ledger_anchors` and
//!    `ledger_anchor_state` (hub-scoped bookkeeping tables) and never blocks or
//!    fails `ledger::append`.
//! 4. **Full hash recomputation on verify.** [`verify_anchors`] recomputes the
//!    canonical SHA-256 entry hash (`hash_v = 1` or `2`) of every row inside
//!    each anchored range and checks `prev_hash` linkage, `count`, `first_hash`,
//!    `head_hash`, and inter-anchor contiguity, reporting any divergence with
//!    the exact `(from_seq, to_seq)` range.

use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ua_core::{UaError, UaResult};

use crate::db::WriteTx;
use crate::ledger::{self, EventInput, GENESIS_HASH, HASH_V1, HASH_V2};
use crate::schema::SchemaPart;

/// Wire format version for [`AnchorRecord`].
pub const ANCHOR_VERSION: u32 = 1;

/// Ledger channel recorded atomically when an operator discards a stuck
/// `pending_record_json` via [`discard_pending_anchor`].
pub const CHANNEL_PENDING_DISCARDED: &str = "evidence.anchor.pending_discarded";

const MAX_DISCARD_REASON_CHARS: usize = 500;

/// Schema part name registered in `ua_tools::schema_parts()`.
pub const SCHEMA_NAME: &str = "ledger.v2.anchors";

/// `ledger.v2.anchors`: hub-wide append-only log of published off-box range
/// anchors (`ledger_anchors`) and single-row operational health state
/// (`ledger_anchor_state`) read by `system_doctor` without network calls.
pub const SCHEMA: SchemaPart = SchemaPart {
    name: SCHEMA_NAME,
    sql: "
CREATE TABLE IF NOT EXISTS ledger_anchors (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    from_seq INTEGER NOT NULL CHECK (from_seq > 0),
    to_seq INTEGER NOT NULL CHECK (to_seq >= from_seq),
    count INTEGER NOT NULL CHECK (count > 0),
    first_prev_hash TEXT NOT NULL,
    first_hash TEXT NOT NULL,
    head_hash TEXT NOT NULL,
    anchored_at TEXT NOT NULL,
    sink_receipt TEXT,
    created_at TEXT NOT NULL,
    UNIQUE(from_seq, to_seq)
);
CREATE INDEX IF NOT EXISTS idx_ledger_anchors_to_seq ON ledger_anchors(to_seq DESC);
CREATE TRIGGER IF NOT EXISTS ledger_anchors_no_update
BEFORE UPDATE ON ledger_anchors
BEGIN
    SELECT RAISE(ABORT, 'ledger_anchors is append-only');
END;
CREATE TRIGGER IF NOT EXISTS ledger_anchors_no_delete
BEFORE DELETE ON ledger_anchors
BEGIN
    SELECT RAISE(ABORT, 'ledger_anchors is append-only');
END;

CREATE TABLE IF NOT EXISTS ledger_anchor_state (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    last_attempt_at TEXT,
    last_success_at TEXT,
    last_anchored_seq INTEGER NOT NULL DEFAULT 0,
    last_head_hash TEXT,
    last_http_status INTEGER,
    last_error TEXT,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    pending_record_json TEXT,
    claim_owner TEXT,
    claim_expires_at TEXT,
    updated_at TEXT NOT NULL
);
",
};

/// One hashes-only off-box anchor record covering `[from_seq, to_seq]`.
///
/// Only sequence numbers, row count, SHA-256 chain hashes, and UTC timestamp
/// are serialized. No event payloads, actor labels, org names, or channels
/// appear in this struct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AnchorRecord {
    pub version: u32,
    pub from_seq: i64,
    pub to_seq: i64,
    pub count: u64,
    pub first_prev_hash: String,
    pub first_hash: String,
    pub head_hash: String,
    pub anchored_at: String,
}

impl AnchorRecord {
    /// Whether two records cover the exact same cryptographic range (ignoring
    /// `anchored_at`, so idempotent retry duplicates are recognized).
    pub fn same_range_hashes(&self, other: &Self) -> bool {
        self.version == other.version
            && self.from_seq == other.from_seq
            && self.to_seq == other.to_seq
            && self.count == other.count
            && self.first_prev_hash == other.first_prev_hash
            && self.first_hash == other.first_hash
            && self.head_hash == other.head_hash
    }
}

/// Locally stored receipt of a published off-box anchor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAnchor {
    pub id: i64,
    #[serde(flatten)]
    pub record: AnchorRecord,
    pub sink_receipt: Option<String>,
    pub created_at: String,
}

/// Operational health state persisted in `ledger_anchor_state`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorState {
    pub last_attempt_at: Option<String>,
    pub last_success_at: Option<String>,
    pub last_anchored_seq: i64,
    pub last_head_hash: Option<String>,
    pub last_http_status: Option<i64>,
    pub last_error: Option<String>,
    pub consecutive_failures: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_record: Option<AnchorRecord>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_owner: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub claim_expires_at: Option<String>,
    pub updated_at: String,
}

/// Outcome of claiming the next anchor range to publish inside a `BEGIN IMMEDIATE`
/// transaction on `ledger_anchor_state`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnchorClaim {
    /// Claimed the exact [`AnchorRecord`] to POST (either a persisted in-flight
    /// record being retried verbatim, or a newly built range persisted as
    /// `pending_record_json` before returning).
    Claimed(AnchorRecord),
    /// Another publisher currently holds an unexpired claim lease on
    /// `ledger_anchor_state`.
    Busy { claim_owner: String, claim_expires_at: String },
    /// No pending record and no new hashed events beyond `last_anchored_seq`.
    UpToDate { last_anchored_seq: i64 },
}

/// Outcome of [`discard_pending_anchor`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum DiscardPendingOutcome {
    /// No `pending_record_json` was stored in `ledger_anchor_state`.
    NoPending,
    /// Another publisher currently holds an unexpired claim lease on
    /// `ledger_anchor_state`; nothing was cleared or ledgered.
    Busy { claim_owner: String, claim_expires_at: String },
    /// `pending_record_json` was cleared and `evidence.anchor.pending_discarded`
    /// was appended to `event_log` in the same transaction.
    Discarded {
        #[serde(skip_serializing_if = "Option::is_none")]
        record: Option<AnchorRecord>,
        #[serde(skip_serializing_if = "Option::is_none")]
        corrupt_raw_sha256: Option<String>,
        reason: String,
        event_seq: i64,
        event_ulid: String,
    },
}

/// Read-only database facts consumed by `system_doctor` (zero network calls).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorDoctorFacts {
    pub state: Option<AnchorState>,
    pub local_head_seq: Option<i64>,
    pub unanchored_events: u64,
    pub oldest_unanchored_at: Option<String>,
}

/// One detected divergence between an anchored range and the local ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorDivergence {
    pub from_seq: i64,
    pub to_seq: i64,
    pub code: String,
    pub detail: String,
}

/// Outcome of [`verify_anchors`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorVerifyReport {
    /// `"match"`, `"diverged"`, or `"no_anchors"`.
    pub status: String,
    pub ok: bool,
    pub anchors_checked: usize,
    pub ranges_matched: usize,
    pub verified_from_seq: Option<i64>,
    pub verified_to_seq: Option<i64>,
    pub verified_events: u64,
    pub local_head_seq: Option<i64>,
    pub local_head_hash: Option<String>,
    pub unanchored_tail_events: u64,
    pub divergences: Vec<AnchorDivergence>,
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_valid_prev_hash(s: &str) -> bool {
    s == GENESIS_HASH || is_sha256_hex(s)
}

fn table_exists(conn: &Connection, name: &str) -> UaResult<bool> {
    Ok(conn
        .query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1", [name], |_| Ok(true))
        .optional()?
        .unwrap_or(false))
}

/// Latest locally recorded off-box anchor, if any.
pub fn latest_local_anchor(conn: &Connection) -> UaResult<Option<StoredAnchor>> {
    if !table_exists(conn, "ledger_anchors")? {
        return Ok(None);
    }
    let row = conn
        .query_row(
            "SELECT id, from_seq, to_seq, count, first_prev_hash, first_hash, head_hash, anchored_at, \
             sink_receipt, created_at FROM ledger_anchors ORDER BY to_seq DESC, id DESC LIMIT 1",
            [],
            row_to_stored_anchor,
        )
        .optional()?;
    Ok(row)
}

/// All locally recorded off-box anchors, ordered oldest to newest.
pub fn list_local_anchors(conn: &Connection) -> UaResult<Vec<StoredAnchor>> {
    if !table_exists(conn, "ledger_anchors")? {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare(
        "SELECT id, from_seq, to_seq, count, first_prev_hash, first_hash, head_hash, anchored_at, \
         sink_receipt, created_at FROM ledger_anchors ORDER BY from_seq ASC, to_seq ASC, id ASC",
    )?;
    let rows = stmt.query_map([], row_to_stored_anchor)?.collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

fn row_to_stored_anchor(r: &rusqlite::Row<'_>) -> rusqlite::Result<StoredAnchor> {
    let count: i64 = r.get(3)?;
    Ok(StoredAnchor {
        id: r.get(0)?,
        record: AnchorRecord {
            version: ANCHOR_VERSION,
            from_seq: r.get(1)?,
            to_seq: r.get(2)?,
            count: u64::try_from(count).unwrap_or(0),
            first_prev_hash: r.get(4)?,
            first_hash: r.get(5)?,
            head_hash: r.get(6)?,
            anchored_at: r.get(7)?,
        },
        sink_receipt: r.get(8)?,
        created_at: r.get(9)?,
    })
}

/// Current operational health state from `ledger_anchor_state`, if any.
pub fn read_state(conn: &Connection) -> UaResult<Option<AnchorState>> {
    if !table_exists(conn, "ledger_anchor_state")? {
        return Ok(None);
    }
    let row = conn
        .query_row(
            "SELECT last_attempt_at, last_success_at, last_anchored_seq, last_head_hash, \
             last_http_status, last_error, consecutive_failures, pending_record_json, \
             claim_owner, claim_expires_at, updated_at \
             FROM ledger_anchor_state WHERE id = 1",
            [],
            |r| {
                let pending_raw: Option<String> = r.get(7)?;
                let pending_record = pending_raw
                    .as_deref()
                    .filter(|s| !s.trim().is_empty())
                    .and_then(|s| serde_json::from_str::<AnchorRecord>(s).ok());
                Ok(AnchorState {
                    last_attempt_at: r.get(0)?,
                    last_success_at: r.get(1)?,
                    last_anchored_seq: r.get(2)?,
                    last_head_hash: r.get(3)?,
                    last_http_status: r.get(4)?,
                    last_error: r.get(5)?,
                    consecutive_failures: r.get(6)?,
                    pending_record,
                    claim_owner: r.get(8)?,
                    claim_expires_at: r.get(9)?,
                    updated_at: r.get(10)?,
                })
            },
        )
        .optional()?;
    Ok(row)
}

/// Head `(seq, entry_hash)` of hashed rows in `event_log`.
pub fn local_ledger_head(conn: &Connection) -> UaResult<Option<(i64, String)>> {
    let row: Option<(i64, String)> = conn
        .query_row(
            "SELECT seq, entry_hash FROM event_log WHERE entry_hash IS NOT NULL ORDER BY seq DESC LIMIT 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    Ok(row)
}

/// Read-only facts for `system_doctor` (zero network calls).
pub fn doctor_facts(conn: &Connection) -> UaResult<AnchorDoctorFacts> {
    let state = read_state(conn)?;
    let last_anchored_seq = state.as_ref().map_or(0, |s| s.last_anchored_seq);
    let local_head_seq = local_ledger_head(conn)?.map(|(seq, _)| seq);
    let (unanchored_i64, oldest_unanchored_at): (i64, Option<String>) = conn.query_row(
        "SELECT COUNT(*), MIN(created_at) FROM event_log WHERE entry_hash IS NOT NULL AND seq > ?1",
        [last_anchored_seq],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(AnchorDoctorFacts {
        state,
        local_head_seq,
        unanchored_events: u64::try_from(unanchored_i64).unwrap_or(0),
        oldest_unanchored_at,
    })
}

/// Verified summary of one contiguous hashed range in `event_log`.
struct VerifiedRange {
    first_seq: i64,
    last_seq: i64,
    count: u64,
    first_prev_hash: String,
    first_hash: String,
    head_hash: String,
    ended_in_v2: bool,
}

enum RangeFailure {
    Empty,
    UnhashedRow { seq: i64 },
    ChainBroken { detail: String },
    PrevHashMismatch { detail: String },
}

fn prev_hashed_before(
    conn: &Connection,
    before_seq: i64,
    has_org_cols: bool,
) -> UaResult<Option<(i64, String, i64)>> {
    let hash_v_col = if has_org_cols { "hash_v" } else { "1" };
    let sql = format!(
        "SELECT seq, entry_hash, {hash_v_col} FROM event_log WHERE entry_hash IS NOT NULL AND seq < ?1 \
         ORDER BY seq DESC LIMIT 1"
    );
    let row = conn
        .query_row(&sql, [before_seq], |r| {
            let hv = match r.get::<_, rusqlite::types::Value>(2)? {
                rusqlite::types::Value::Integer(v) => v,
                _ => -1,
            };
            Ok((r.get(0)?, r.get(1)?, hv))
        })
        .optional()?;
    Ok(row)
}

fn count_hashed_between(conn: &Connection, after_seq: i64, before_seq: i64) -> UaResult<u64> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM event_log WHERE entry_hash IS NOT NULL AND seq > ?1 AND seq < ?2",
        params![after_seq, before_seq],
        |r| r.get(0),
    )?;
    Ok(u64::try_from(n).unwrap_or(0))
}

fn count_hashed_after(conn: &Connection, after_seq: i64) -> UaResult<u64> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM event_log WHERE entry_hash IS NOT NULL AND seq > ?1",
        [after_seq],
        |r| r.get(0),
    )?;
    Ok(u64::try_from(n).unwrap_or(0))
}

/// Recompute and link every row in `[from_seq, to_seq]` starting from
/// `expected_first_prev` and `prior_seen_v2`.
fn verify_range_rows(
    conn: &Connection,
    from_seq: i64,
    to_seq: i64,
    expected_first_prev: &str,
    prior_seen_v2: bool,
    has_org_cols: bool,
) -> UaResult<Result<VerifiedRange, RangeFailure>> {
    let (hash_v_col, org_id_col) = if has_org_cols { ("hash_v", "org_id") } else { ("1", "'default'") };
    let mut stmt = conn.prepare(&format!(
        "SELECT seq, ulid, channel, payload, originator, episode_id, causal_parent_id, created_at, dedupe_key, \
         prev_hash, entry_hash, {hash_v_col}, {org_id_col} \
         FROM event_log WHERE seq >= ?1 AND seq <= ?2 ORDER BY seq ASC"
    ))?;
    let mut rows = stmt.query(params![from_seq, to_seq])?;

    let mut expected_prev = expected_first_prev.to_string();
    let mut seen_v2 = prior_seen_v2;
    let mut count: u64 = 0;
    let mut first_seq: Option<i64> = None;
    let mut last_seq: Option<i64> = None;
    let mut first_prev_hash: Option<String> = None;
    let mut first_hash: Option<String> = None;
    let mut head_hash: Option<String> = None;

    while let Some(r) = rows.next()? {
        let seq: i64 = r.get(0)?;
        let entry: Option<String> = r.get(10)?;
        let Some(entry) = entry else {
            return Ok(Err(RangeFailure::UnhashedRow { seq }));
        };
        let form: rusqlite::types::Value = r.get(11)?;
        let hash_v = match form {
            rusqlite::types::Value::Integer(HASH_V1) => {
                if seen_v2 {
                    return Ok(Err(RangeFailure::ChainBroken {
                        detail: format!("hash_v downgrade at seq {seq}: hash_v = 1 after hash_v = 2"),
                    }));
                }
                HASH_V1
            }
            rusqlite::types::Value::Integer(HASH_V2) => {
                seen_v2 = true;
                HASH_V2
            }
            other => {
                return Ok(Err(RangeFailure::ChainBroken {
                    detail: format!("unknown hash_v {other:?} at seq {seq}"),
                }));
            }
        };
        let prev: Option<String> = r.get(9)?;
        if prev.as_deref() != Some(expected_prev.as_str()) {
            if count == 0 {
                return Ok(Err(RangeFailure::PrevHashMismatch {
                    detail: format!(
                        "seq {seq} prev_hash does not match expected chain linkage (expected {expected_prev})"
                    ),
                }));
            }
            return Ok(Err(RangeFailure::ChainBroken {
                detail: format!("seq {seq} prev_hash does not link to previous entry"),
            }));
        }
        let get = |i: usize| -> rusqlite::Result<Option<String>> { r.get(i) };
        let org_id = match r.get::<_, rusqlite::types::Value>(12)? {
            rusqlite::types::Value::Text(s) => Some(s),
            _ => None,
        };
        let Some(recomputed) = ledger::compute_entry_hash_for_version(
            hash_v,
            prev.as_deref(),
            &r.get::<_, String>(1)?,
            &r.get::<_, String>(2)?,
            &r.get::<_, String>(3)?,
            get(4)?.as_deref(),
            get(5)?.as_deref(),
            get(6)?.as_deref(),
            &r.get::<_, String>(7)?,
            get(8)?.as_deref(),
            org_id.as_deref(),
        ) else {
            return Ok(Err(RangeFailure::ChainBroken {
                detail: format!("seq {seq} hash_v = 2 row has missing or invalid org_id"),
            }));
        };
        if recomputed != entry {
            return Ok(Err(RangeFailure::ChainBroken {
                detail: format!("seq {seq} entry_hash does not match recomputed row contents"),
            }));
        }
        if count == 0 {
            first_seq = Some(seq);
            first_prev_hash = prev;
            first_hash = Some(entry.clone());
        }
        last_seq = Some(seq);
        head_hash = Some(entry.clone());
        expected_prev = entry;
        count += 1;
    }

    match (first_seq, last_seq, first_prev_hash, first_hash, head_hash) {
        (Some(fs), Some(ls), Some(fph), Some(fh), Some(hh)) => Ok(Ok(VerifiedRange {
            first_seq: fs,
            last_seq: ls,
            count,
            first_prev_hash: fph,
            first_hash: fh,
            head_hash: hh,
            ended_in_v2: seen_v2,
        })),
        _ => Ok(Err(RangeFailure::Empty)),
    }
}

/// Build the next hashes-only [`AnchorRecord`] covering every hashed event
/// after the latest locally recorded anchor (or from genesis if none exists).
///
/// Returns `Ok(None)` when the local ledger has no new hashed events beyond
/// the latest local anchor. Refuses to build an anchor if the local chain in
/// the new range fails hash verification or does not link to the prior anchor.
pub fn build_next_anchor(conn: &Connection, anchored_at: &str) -> UaResult<Option<AnchorRecord>> {
    let last_anchor = latest_local_anchor(conn)?;
    let after_seq = last_anchor.as_ref().map_or(0, |a| a.record.to_seq);
    let bounds: (Option<i64>, Option<i64>) = conn.query_row(
        "SELECT MIN(seq), MAX(seq) FROM event_log WHERE entry_hash IS NOT NULL AND seq > ?1",
        [after_seq],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let (Some(from_seq), Some(to_seq)) = bounds else {
        return Ok(None);
    };

    let has_org_cols = ledger::has_org_columns(conn)?;
    let expected_prev = match &last_anchor {
        Some(prev) => prev.record.head_hash.clone(),
        None => GENESIS_HASH.to_string(),
    };
    let prior_seen_v2 = match prev_hashed_before(conn, from_seq, has_org_cols)? {
        Some((_, prev_hash, hv)) => {
            if prev_hash != expected_prev {
                return Err(UaError::conflict(format!(
                    "local ledger head before seq {from_seq} diverged from last anchored head_hash; \
                     refusing to publish a new anchor"
                )));
            }
            hv == HASH_V2
        }
        None => {
            if last_anchor.is_some() {
                return Err(UaError::conflict(format!(
                    "local ledger is missing previously anchored rows through seq {after_seq}; \
                     refusing to publish a new anchor"
                )));
            }
            false
        }
    };

    match verify_range_rows(conn, from_seq, to_seq, &expected_prev, prior_seen_v2, has_org_cols)? {
        Ok(v) => Ok(Some(AnchorRecord {
            version: ANCHOR_VERSION,
            from_seq: v.first_seq,
            to_seq: v.last_seq,
            count: v.count,
            first_prev_hash: v.first_prev_hash,
            first_hash: v.first_hash,
            head_hash: v.head_hash,
            anchored_at: anchored_at.to_string(),
        })),
        Err(RangeFailure::Empty) => Ok(None),
        Err(RangeFailure::UnhashedRow { seq }) => Err(UaError::conflict(format!(
            "cannot anchor range ({from_seq}, {to_seq}): unhashed row at seq {seq}"
        ))),
        Err(RangeFailure::PrevHashMismatch { detail }) | Err(RangeFailure::ChainBroken { detail }) => {
            Err(UaError::conflict(format!("cannot anchor range ({from_seq}, {to_seq}): {detail}")))
        }
    }
}

fn lease_is_active(expires_at: &str, now: &str) -> bool {
    match (ua_core::time::parse_ts(expires_at), ua_core::time::parse_ts(now)) {
        (Some(exp), Some(cur)) => exp > cur,
        _ => expires_at > now,
    }
}

/// Atomically claim the next range to publish inside a `BEGIN IMMEDIATE`
/// [`WriteTx`] on `ledger_anchor_state`.
///
/// - If another publisher holds an unexpired claim lease, returns
///   [`AnchorClaim::Busy`] without building or mutating state so concurrent
///   processes (`ua evidence anchor` and `ua serve`) never publish overlapping
///   ranges.
/// - If `pending_record_json` holds an in-flight record from an earlier
///   unacknowledged attempt (timeout, 5xx after sink store, or crash),
///   refreshes the claim lease and returns that **exact** record verbatim so
///   the sink sees an idempotent retry rather than an overlapping `(k, n+m)`
///   range.
/// - Otherwise builds the next contiguous range via [`build_next_anchor`],
///   persists it to `pending_record_json` alongside the claim lease before
///   returning, or returns [`AnchorClaim::UpToDate`] when no new hashed events
///   exist.
pub fn claim_next_anchor(
    tx: &mut WriteTx<'_>,
    claim_owner: &str,
    now: &str,
    claim_expires_at: &str,
) -> UaResult<AnchorClaim> {
    let state_row: Option<(Option<String>, Option<String>, Option<String>)> = tx
        .query_row(
            "SELECT pending_record_json, claim_owner, claim_expires_at \
             FROM ledger_anchor_state WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;

    let mut had_state_row = false;
    if let Some((pending_raw, existing_owner, existing_expires)) = state_row {
        had_state_row = true;
        if let (Some(owner), Some(exp)) = (existing_owner, existing_expires)
            && owner != claim_owner
            && lease_is_active(&exp, now)
        {
            return Ok(AnchorClaim::Busy { claim_owner: owner, claim_expires_at: exp });
        }
        if let Some(raw) = pending_raw.as_deref().filter(|s| !s.trim().is_empty()) {
            let pending: AnchorRecord = serde_json::from_str(raw).map_err(|e| {
                UaError::internal(format!("corrupt pending_record_json in ledger_anchor_state: {e}"))
            })?;
            let already_recorded: Option<StoredAnchor> = tx
                .query_row(
                    "SELECT id, from_seq, to_seq, count, first_prev_hash, first_hash, head_hash, anchored_at, \
                     sink_receipt, created_at FROM ledger_anchors WHERE from_seq = ?1 AND to_seq = ?2",
                    params![pending.from_seq, pending.to_seq],
                    row_to_stored_anchor,
                )
                .optional()?;
            if !already_recorded.is_some_and(|a| a.record.same_range_hashes(&pending)) {
                tx.execute(
                    "UPDATE ledger_anchor_state \
                     SET claim_owner = ?1, claim_expires_at = ?2, updated_at = ?3 \
                     WHERE id = 1",
                    params![claim_owner, claim_expires_at, now],
                )?;
                return Ok(AnchorClaim::Claimed(pending));
            }
            // Pending record was already recorded in `ledger_anchors`; clear stale pointer.
            tx.execute(
                "UPDATE ledger_anchor_state SET pending_record_json = NULL, updated_at = ?1 WHERE id = 1",
                params![now],
            )?;
        }
    }

    let Some(next) = build_next_anchor(tx, now)? else {
        if had_state_row {
            tx.execute(
                "UPDATE ledger_anchor_state \
                 SET pending_record_json = NULL, claim_owner = NULL, claim_expires_at = NULL, \
                     last_error = NULL, consecutive_failures = 0, updated_at = ?1 \
                 WHERE id = 1",
                params![now],
            )?;
        }
        let last_anchored_seq = latest_local_anchor(tx)?.map_or(0, |a| a.record.to_seq);
        return Ok(AnchorClaim::UpToDate { last_anchored_seq });
    };

    let pending_json = serde_json::to_string(&next)
        .map_err(|e| UaError::internal(format!("failed to serialize pending anchor record: {e}")))?;
    tx.execute(
        "INSERT INTO ledger_anchor_state \
         (id, last_attempt_at, last_success_at, last_anchored_seq, last_head_hash, last_http_status, \
          last_error, consecutive_failures, pending_record_json, claim_owner, claim_expires_at, updated_at) \
         VALUES (1, NULL, NULL, 0, NULL, NULL, NULL, 0, ?1, ?2, ?3, ?4) \
         ON CONFLICT(id) DO UPDATE SET \
           pending_record_json = excluded.pending_record_json, \
           claim_owner = excluded.claim_owner, \
           claim_expires_at = excluded.claim_expires_at, \
           updated_at = excluded.updated_at",
        params![pending_json, claim_owner, claim_expires_at, now],
    )?;
    Ok(AnchorClaim::Claimed(next))
}

/// Persist a successfully published off-box anchor and update
/// `ledger_anchor_state` in one transaction.
///
/// Clears `pending_record_json` when it matches `record` and releases
/// `claim_owner`/`claim_expires_at` when `claim_owner` is `None` or matches the
/// stored owner, so a stale publisher waking after lease expiry can never wipe
/// a newer publisher's pending range or active claim.
pub fn record_published_anchor(
    tx: &mut WriteTx<'_>,
    record: &AnchorRecord,
    http_status: Option<u16>,
    sink_receipt: Option<&str>,
    now: &str,
    claim_owner: Option<&str>,
) -> UaResult<i64> {
    let count_i64 = i64::try_from(record.count).unwrap_or(i64::MAX);
    let existing: Option<StoredAnchor> = tx
        .query_row(
            "SELECT id, from_seq, to_seq, count, first_prev_hash, first_hash, head_hash, anchored_at, \
             sink_receipt, created_at FROM ledger_anchors WHERE from_seq = ?1 AND to_seq = ?2",
            params![record.from_seq, record.to_seq],
            row_to_stored_anchor,
        )
        .optional()?;
    let id = match existing {
        Some(prev) if prev.record.same_range_hashes(record) => prev.id,
        Some(_) => {
            return Err(UaError::conflict(format!(
                "conflicting local anchor already recorded for range ({}, {})",
                record.from_seq, record.to_seq
            )));
        }
        None => {
            tx.execute(
                "INSERT INTO ledger_anchors \
                 (from_seq, to_seq, count, first_prev_hash, first_hash, head_hash, anchored_at, \
                  sink_receipt, created_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    record.from_seq,
                    record.to_seq,
                    count_i64,
                    record.first_prev_hash,
                    record.first_hash,
                    record.head_hash,
                    record.anchored_at,
                    sink_receipt,
                    now
                ],
            )?;
            tx.last_insert_rowid()
        }
    };
    let current_state: Option<(Option<String>, Option<String>, Option<String>)> = tx
        .query_row(
            "SELECT pending_record_json, claim_owner, claim_expires_at \
             FROM ledger_anchor_state WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let (next_pending, next_owner, next_expires) = match current_state {
        Some((pending_raw, cur_owner, cur_exp)) => {
            let keep_pending = pending_raw.filter(|raw| {
                serde_json::from_str::<AnchorRecord>(raw)
                    .map(|p| !p.same_range_hashes(record))
                    .unwrap_or(false)
            });
            let release_claim = claim_owner.is_none() || cur_owner.as_deref() == claim_owner;
            let (o, e) = if release_claim { (None, None) } else { (cur_owner, cur_exp) };
            (keep_pending, o, e)
        }
        None => (None, None, None),
    };
    tx.execute(
        "INSERT INTO ledger_anchor_state \
         (id, last_attempt_at, last_success_at, last_anchored_seq, last_head_hash, last_http_status, \
          last_error, consecutive_failures, pending_record_json, claim_owner, claim_expires_at, updated_at) \
         VALUES (1, ?1, ?1, ?2, ?3, ?4, NULL, 0, ?5, ?6, ?7, ?1) \
         ON CONFLICT(id) DO UPDATE SET \
           last_attempt_at = excluded.last_attempt_at, \
           last_success_at = excluded.last_success_at, \
           last_anchored_seq = MAX(ledger_anchor_state.last_anchored_seq, excluded.last_anchored_seq), \
           last_head_hash = CASE \
             WHEN excluded.last_anchored_seq >= ledger_anchor_state.last_anchored_seq \
             THEN excluded.last_head_hash ELSE ledger_anchor_state.last_head_hash END, \
           last_http_status = excluded.last_http_status, \
           last_error = NULL, \
           consecutive_failures = 0, \
           pending_record_json = excluded.pending_record_json, \
           claim_owner = excluded.claim_owner, \
           claim_expires_at = excluded.claim_expires_at, \
           updated_at = excluded.updated_at",
        params![
            now,
            record.to_seq,
            record.head_hash,
            http_status.map(i64::from),
            next_pending,
            next_owner,
            next_expires,
        ],
    )?;
    Ok(id)
}

/// Record a failed anchor delivery attempt in `ledger_anchor_state`.
/// Preserves `last_success_at`, `last_anchored_seq`, and `pending_record_json`
/// (so the next retry resends the exact same in-flight range); releases
/// `claim_owner`/`claim_expires_at` only if `release_owner` matches the stored
/// owner. Never touches `event_log` or blocks ledger writes.
pub fn record_anchor_failure(
    tx: &mut WriteTx<'_>,
    http_status: Option<u16>,
    error: &str,
    now: &str,
    release_owner: Option<&str>,
) -> UaResult<()> {
    let clipped: String = error.chars().take(300).collect();
    tx.execute(
        "INSERT INTO ledger_anchor_state \
         (id, last_attempt_at, last_success_at, last_anchored_seq, last_head_hash, last_http_status, \
          last_error, consecutive_failures, pending_record_json, claim_owner, claim_expires_at, updated_at) \
         VALUES (1, ?1, NULL, 0, NULL, ?2, ?3, 1, NULL, NULL, NULL, ?1) \
         ON CONFLICT(id) DO UPDATE SET \
           last_attempt_at = excluded.last_attempt_at, \
           last_http_status = excluded.last_http_status, \
           last_error = excluded.last_error, \
           consecutive_failures = ledger_anchor_state.consecutive_failures + 1, \
           claim_owner = CASE \
             WHEN ?4 IS NOT NULL AND ledger_anchor_state.claim_owner = ?4 THEN NULL \
             ELSE ledger_anchor_state.claim_owner END, \
           claim_expires_at = CASE \
             WHEN ?4 IS NOT NULL AND ledger_anchor_state.claim_owner = ?4 THEN NULL \
             ELSE ledger_anchor_state.claim_expires_at END, \
           updated_at = excluded.updated_at",
        params![now, http_status.map(i64::from), clipped, release_owner],
    )?;
    Ok(())
}

/// Explicitly discard a stuck `pending_record_json` in `ledger_anchor_state`
/// (for example after a permanent 4xx rejection or sink migration) and append
/// an [`CHANNEL_PENDING_DISCARDED`] ledger event in the same transaction so
/// the next [`claim_next_anchor`] rebuilds a fresh contiguous range from
/// `last_anchored_seq + 1` through the new ledger head (including the discard
/// event itself).
///
/// Refuses without mutating anything while an unexpired claim lease is held
/// ([`DiscardPendingOutcome::Busy`]), and handles even corrupt unparseable
/// `pending_record_json` by recording its SHA-256 digest in `corrupt_raw_sha256`.
pub fn discard_pending_anchor(
    tx: &mut WriteTx<'_>,
    reason: &str,
    actor: &str,
    now: &str,
) -> UaResult<DiscardPendingOutcome> {
    let trimmed_reason = reason.trim();
    if trimmed_reason.is_empty() {
        return Err(UaError::invalid("reason is required when discarding a pending anchor record"));
    }
    if trimmed_reason.chars().count() > MAX_DISCARD_REASON_CHARS {
        return Err(UaError::invalid(format!(
            "reason must be at most {MAX_DISCARD_REASON_CHARS} characters"
        )));
    }
    if !table_exists(tx, "ledger_anchor_state")? {
        return Ok(DiscardPendingOutcome::NoPending);
    }
    let state_row: Option<(Option<String>, Option<String>, Option<String>)> = tx
        .query_row(
            "SELECT pending_record_json, claim_owner, claim_expires_at \
             FROM ledger_anchor_state WHERE id = 1",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((pending_raw, existing_owner, existing_expires)) = state_row else {
        return Ok(DiscardPendingOutcome::NoPending);
    };
    let Some(raw) = pending_raw.as_deref().filter(|s| !s.trim().is_empty()) else {
        return Ok(DiscardPendingOutcome::NoPending);
    };
    if let (Some(owner), Some(exp)) = (existing_owner, existing_expires)
        && lease_is_active(&exp, now)
    {
        return Ok(DiscardPendingOutcome::Busy { claim_owner: owner, claim_expires_at: exp });
    }

    let (record, corrupt_raw_sha256, payload) = match serde_json::from_str::<AnchorRecord>(raw) {
        Ok(rec) => {
            let payload = json!({
                "version": rec.version,
                "from_seq": rec.from_seq,
                "to_seq": rec.to_seq,
                "count": rec.count,
                "first_prev_hash": rec.first_prev_hash,
                "first_hash": rec.first_hash,
                "head_hash": rec.head_hash,
                "anchored_at": rec.anchored_at,
                "reason": trimmed_reason,
                "discarded_at": now,
            });
            (Some(rec), None, payload)
        }
        Err(_) => {
            let digest = hex::encode(Sha256::digest(raw.as_bytes()));
            let payload = json!({
                "corrupt_raw_sha256": digest,
                "reason": trimmed_reason,
                "discarded_at": now,
            });
            (None, Some(digest), payload)
        }
    };

    tx.execute(
        "UPDATE ledger_anchor_state \
         SET pending_record_json = NULL, claim_owner = NULL, claim_expires_at = NULL, \
             last_error = NULL, consecutive_failures = 0, updated_at = ?1 \
         WHERE id = 1",
        params![now],
    )?;

    let ev = ledger::append(
        tx,
        EventInput::new(ua_core::DEFAULT_ORG, CHANNEL_PENDING_DISCARDED, payload).by(actor),
    )?
    .ok_or_else(|| UaError::internal("failed to append evidence.anchor.pending_discarded event"))?;

    Ok(DiscardPendingOutcome::Discarded {
        record,
        corrupt_raw_sha256,
        reason: trimmed_reason.to_string(),
        event_seq: ev.seq,
        event_ulid: ev.ulid,
    })
}

/// One page returned by an off-box anchor sink `GET` endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorPage {
    pub anchors: Vec<AnchorRecord>,
    /// Optional explicit cursor (`after_seq`) for the next page.
    pub next_after_seq: Option<i64>,
    /// Optional boolean flag indicating additional pages follow.
    pub has_more: bool,
}

/// Parse one page of anchor records from JSON: accepts a JSON array of
/// [`AnchorRecord`], an object `{"anchors": [...], "next_after_seq"?: i64,
/// "has_more"?: bool}`, a single [`AnchorRecord`] object, or newline-delimited
/// JSON objects (NDJSON).
pub fn parse_anchors_page(raw: &str) -> UaResult<AnchorPage> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(AnchorPage { anchors: Vec::new(), next_after_seq: None, has_more: false });
    }
    if let Ok(value) = serde_json::from_str::<Value>(trimmed) {
        return match value {
            Value::Array(_) => {
                let anchors = serde_json::from_value::<Vec<AnchorRecord>>(value)
                    .map_err(|e| UaError::invalid(format!("invalid anchor array: {e}")))?;
                Ok(AnchorPage { anchors, next_after_seq: None, has_more: false })
            }
            Value::Object(ref map) if map.contains_key("anchors") => {
                let arr =
                    map.get("anchors").cloned().ok_or_else(|| UaError::invalid("missing anchors field"))?;
                let anchors = serde_json::from_value::<Vec<AnchorRecord>>(arr)
                    .map_err(|e| UaError::invalid(format!("invalid anchors array: {e}")))?;
                let next_after_seq = match map.get("next_after_seq") {
                    None | Some(Value::Null) => None,
                    Some(Value::Number(n)) => Some(
                        n.as_i64()
                            .ok_or_else(|| UaError::invalid("next_after_seq must be a signed integer"))?,
                    ),
                    Some(_) => return Err(UaError::invalid("next_after_seq must be an integer or null")),
                };
                let has_more = match map.get("has_more") {
                    None | Some(Value::Null) => false,
                    Some(Value::Bool(b)) => *b,
                    Some(_) => return Err(UaError::invalid("has_more must be a boolean")),
                };
                Ok(AnchorPage { anchors, next_after_seq, has_more })
            }
            Value::Object(_) => {
                let rec = serde_json::from_value::<AnchorRecord>(value)
                    .map_err(|e| UaError::invalid(format!("invalid anchor record: {e}")))?;
                Ok(AnchorPage { anchors: vec![rec], next_after_seq: None, has_more: false })
            }
            _ => Err(UaError::invalid("anchor input must be a JSON object, array, or NDJSON")),
        };
    }
    // Fallback: newline-delimited JSON (one AnchorRecord per non-empty line).
    let mut records = Vec::new();
    for (idx, line) in trimmed.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let rec = serde_json::from_str::<AnchorRecord>(line)
            .map_err(|e| UaError::invalid(format!("invalid NDJSON anchor on line {}: {e}", idx + 1)))?;
        records.push(rec);
    }
    Ok(AnchorPage { anchors: records, next_after_seq: None, has_more: false })
}

/// Parse anchor records from JSON: accepts a JSON array of [`AnchorRecord`],
/// an object `{"anchors": [...]}`, a single [`AnchorRecord`] object, or
/// newline-delimited JSON objects (NDJSON).
pub fn parse_anchors_json(raw: &str) -> UaResult<Vec<AnchorRecord>> {
    parse_anchors_page(raw).map(|p| p.anchors)
}

/// Verify one or more off-box [`AnchorRecord`]s against the local `event_log`.
///
/// Checks record shape, inter-anchor ordering/continuity/gaps, and recomputes
/// every row's SHA-256 hash inside each anchored `(from_seq, to_seq)` range.
/// Every mismatch is reported with the exact `(from_seq, to_seq)` range.
pub fn verify_anchors(conn: &Connection, anchors: &[AnchorRecord]) -> UaResult<AnchorVerifyReport> {
    let head = local_ledger_head(conn)?;
    let (local_head_seq, local_head_hash) = match head {
        Some((s, h)) => (Some(s), Some(h)),
        None => (None, None),
    };

    if anchors.is_empty() {
        let total_hashed = if local_head_seq.is_some() { count_hashed_after(conn, i64::MIN)? } else { 0 };
        let (status, ok) = if total_hashed == 0 { ("match", true) } else { ("no_anchors", false) };
        return Ok(AnchorVerifyReport {
            status: status.into(),
            ok,
            anchors_checked: 0,
            ranges_matched: 0,
            verified_from_seq: None,
            verified_to_seq: None,
            verified_events: 0,
            local_head_seq,
            local_head_hash,
            unanchored_tail_events: total_hashed,
            divergences: Vec::new(),
        });
    }

    let has_org_cols = ledger::has_org_columns(conn)?;
    let mut divergences = Vec::new();
    let mut anchors_checked: usize = 0;
    let mut ranges_matched: usize = 0;
    let mut verified_from_seq: Option<i64> = None;
    let mut verified_to_seq: Option<i64> = None;
    let mut verified_events: u64 = 0;
    let mut prev_anchor: Option<&AnchorRecord> = None;
    let mut last_verified_v2 = false;

    // Normalize arrival order by `(from_seq, to_seq)` so newest-first or
    // unsorted sinks do not trigger false `anchor_order_mismatch` failures,
    // while genuine overlaps, conflicting duplicates, gaps, and chain breaks
    // remain detected fail-closed.
    let mut ordered: Vec<&AnchorRecord> = anchors.iter().collect();
    ordered.sort_by_key(|a| (a.from_seq, a.to_seq));

    for anchor in ordered {
        // Idempotent retry duplicate of the immediately preceding anchor.
        if let Some(prev) = prev_anchor
            && prev.same_range_hashes(anchor)
        {
            continue;
        }
        anchors_checked += 1;

        // 1. Validate record shape.
        if anchor.version != ANCHOR_VERSION
            || anchor.from_seq <= 0
            || anchor.to_seq < anchor.from_seq
            || anchor.count == 0
            || !is_valid_prev_hash(&anchor.first_prev_hash)
            || !is_sha256_hex(&anchor.first_hash)
            || !is_sha256_hex(&anchor.head_hash)
        {
            divergences.push(AnchorDivergence {
                from_seq: anchor.from_seq,
                to_seq: anchor.to_seq,
                code: "invalid_anchor".into(),
                detail: format!(
                    "anchor ({}, {}) has invalid version, bounds, count, or hash format",
                    anchor.from_seq, anchor.to_seq
                ),
            });
            prev_anchor = Some(anchor);
            continue;
        }

        // 2. Inter-anchor ordering, linkage, and gap checks.
        let mut range_ok = true;
        let prior_seen_v2 = if let Some(prev) = prev_anchor {
            if anchor.from_seq <= prev.to_seq {
                divergences.push(AnchorDivergence {
                    from_seq: anchor.from_seq,
                    to_seq: anchor.to_seq,
                    code: "anchor_order_mismatch".into(),
                    detail: format!(
                        "anchor ({}, {}) overlaps or precedes previous anchor ({}, {})",
                        anchor.from_seq, anchor.to_seq, prev.from_seq, prev.to_seq
                    ),
                });
                range_ok = false;
            } else {
                if anchor.first_prev_hash != prev.head_hash {
                    divergences.push(AnchorDivergence {
                        from_seq: anchor.from_seq,
                        to_seq: anchor.to_seq,
                        code: "anchor_chain_mismatch".into(),
                        detail: format!(
                            "anchor ({}, {}) first_prev_hash does not match previous anchor ({}, {}) head_hash",
                            anchor.from_seq, anchor.to_seq, prev.from_seq, prev.to_seq
                        ),
                    });
                    range_ok = false;
                }
                let gap = count_hashed_between(conn, prev.to_seq, anchor.from_seq)?;
                if gap > 0 {
                    divergences.push(AnchorDivergence {
                        from_seq: prev.to_seq,
                        to_seq: anchor.from_seq,
                        code: "anchor_gap".into(),
                        detail: format!(
                            "{gap} hashed local event(s) fall between anchor ({}, {}) and ({}, {})",
                            prev.from_seq, prev.to_seq, anchor.from_seq, anchor.to_seq
                        ),
                    });
                    range_ok = false;
                }
            }
            last_verified_v2
        } else {
            // First anchor: verify linkage to genesis or the immediately preceding local hashed row.
            match prev_hashed_before(conn, anchor.from_seq, has_org_cols)? {
                None => {
                    if anchor.first_prev_hash != GENESIS_HASH {
                        divergences.push(AnchorDivergence {
                            from_seq: anchor.from_seq,
                            to_seq: anchor.to_seq,
                            code: "prev_hash_mismatch".into(),
                            detail: format!(
                                "anchor ({}, {}) expects a preceding hash, but no local hashed row precedes seq {}",
                                anchor.from_seq, anchor.to_seq, anchor.from_seq
                            ),
                        });
                        range_ok = false;
                    }
                    false
                }
                Some((prev_seq, prev_hash, hv)) => {
                    if anchor.first_prev_hash == GENESIS_HASH {
                        divergences.push(AnchorDivergence {
                            from_seq: anchor.from_seq,
                            to_seq: anchor.to_seq,
                            code: "prev_hash_mismatch".into(),
                            detail: format!(
                                "anchor ({}, {}) claims GENESIS, but local hashed row exists at seq {prev_seq}",
                                anchor.from_seq, anchor.to_seq
                            ),
                        });
                        range_ok = false;
                    } else if prev_hash != anchor.first_prev_hash {
                        divergences.push(AnchorDivergence {
                            from_seq: anchor.from_seq,
                            to_seq: anchor.to_seq,
                            code: "prev_hash_mismatch".into(),
                            detail: format!(
                                "local row at seq {prev_seq} does not match anchor ({}, {}) first_prev_hash",
                                anchor.from_seq, anchor.to_seq
                            ),
                        });
                        range_ok = false;
                    }
                    hv == HASH_V2
                }
            }
        };

        // 3. Recompute and verify every row inside [from_seq, to_seq].
        match verify_range_rows(
            conn,
            anchor.from_seq,
            anchor.to_seq,
            &anchor.first_prev_hash,
            prior_seen_v2,
            has_org_cols,
        )? {
            Err(RangeFailure::Empty) => {
                divergences.push(AnchorDivergence {
                    from_seq: anchor.from_seq,
                    to_seq: anchor.to_seq,
                    code: "ledger_truncated".into(),
                    detail: format!(
                        "local ledger has no rows in anchored range ({}, {})",
                        anchor.from_seq, anchor.to_seq
                    ),
                });
            }
            Err(RangeFailure::UnhashedRow { seq }) => {
                divergences.push(AnchorDivergence {
                    from_seq: anchor.from_seq,
                    to_seq: anchor.to_seq,
                    code: "unhashed_row".into(),
                    detail: format!(
                        "unhashed row at seq {seq} inside anchored range ({}, {})",
                        anchor.from_seq, anchor.to_seq
                    ),
                });
            }
            Err(RangeFailure::PrevHashMismatch { detail }) => {
                divergences.push(AnchorDivergence {
                    from_seq: anchor.from_seq,
                    to_seq: anchor.to_seq,
                    code: "prev_hash_mismatch".into(),
                    detail,
                });
            }
            Err(RangeFailure::ChainBroken { detail }) => {
                divergences.push(AnchorDivergence {
                    from_seq: anchor.from_seq,
                    to_seq: anchor.to_seq,
                    code: "chain_broken".into(),
                    detail,
                });
            }
            Ok(v) => {
                if v.first_seq != anchor.from_seq || v.last_seq != anchor.to_seq {
                    divergences.push(AnchorDivergence {
                        from_seq: anchor.from_seq,
                        to_seq: anchor.to_seq,
                        code: "ledger_truncated".into(),
                        detail: format!(
                            "local range bounds ({}, {}) do not match anchored bounds ({}, {})",
                            v.first_seq, v.last_seq, anchor.from_seq, anchor.to_seq
                        ),
                    });
                    range_ok = false;
                }
                if v.count != anchor.count {
                    divergences.push(AnchorDivergence {
                        from_seq: anchor.from_seq,
                        to_seq: anchor.to_seq,
                        code: "count_mismatch".into(),
                        detail: format!(
                            "local hashed row count {} in ({}, {}) does not match anchored count {}",
                            v.count, anchor.from_seq, anchor.to_seq, anchor.count
                        ),
                    });
                    range_ok = false;
                }
                if v.first_hash != anchor.first_hash {
                    divergences.push(AnchorDivergence {
                        from_seq: anchor.from_seq,
                        to_seq: anchor.to_seq,
                        code: "first_hash_mismatch".into(),
                        detail: format!(
                            "first entry_hash at seq {} does not match anchor ({}, {})",
                            anchor.from_seq, anchor.from_seq, anchor.to_seq
                        ),
                    });
                    range_ok = false;
                }
                if v.head_hash != anchor.head_hash {
                    divergences.push(AnchorDivergence {
                        from_seq: anchor.from_seq,
                        to_seq: anchor.to_seq,
                        code: "head_hash_mismatch".into(),
                        detail: format!(
                            "head_hash at seq {} does not match anchor ({}, {})",
                            anchor.to_seq, anchor.from_seq, anchor.to_seq
                        ),
                    });
                    range_ok = false;
                }
                if range_ok {
                    ranges_matched += 1;
                    verified_from_seq.get_or_insert(anchor.from_seq);
                    verified_to_seq = Some(anchor.to_seq);
                    verified_events += v.count;
                    last_verified_v2 = v.ended_in_v2;
                }
            }
        }
        prev_anchor = Some(anchor);
    }

    let highest_anchor_seq = anchors.iter().map(|a| a.to_seq).max().unwrap_or(0);
    let unanchored_tail_events = count_hashed_after(conn, highest_anchor_seq)?;
    let ok = divergences.is_empty();
    Ok(AnchorVerifyReport {
        status: if ok { "match" } else { "diverged" }.into(),
        ok,
        anchors_checked,
        ranges_matched,
        verified_from_seq,
        verified_to_seq,
        verified_events,
        local_head_seq,
        local_head_hash,
        unanchored_tail_events,
        divergences,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Db, EventInput, Part, org};
    use serde_json::json;

    fn test_db() -> Db {
        Db::open_in_memory(&[
            Part::from(ledger::SCHEMA),
            Part::from(ledger::META_SCHEMA),
            Part::from(org::STORE_PART),
            Part::from(SCHEMA),
        ])
        .unwrap()
    }

    fn append_events(db: &Db, n: usize, prefix: &str) {
        db.write(|tx| {
            for i in 0..n {
                ledger::append(
                    tx,
                    EventInput::new(
                        ua_core::DEFAULT_ORG,
                        format!("demo.event.{prefix}"),
                        json!({ "secret_payload": format!("sensitive-{prefix}-{i}"), "idx": i }),
                    )
                    .by("sensitive-actor-label"),
                )?;
            }
            Ok(())
        })
        .unwrap();
    }

    #[test]
    fn build_and_verify_contiguous_ranges_and_hashes_only_wire_format() {
        let db = test_db();
        append_events(&db, 3, "batch1");

        let a1 = db.read(|c| build_next_anchor(c, "2026-12-12T00:00:00+00:00")).unwrap().unwrap();
        assert_eq!(a1.version, ANCHOR_VERSION);
        assert_eq!(a1.from_seq, 1);
        assert_eq!(a1.to_seq, 4); // 3 test events + 1 identity.actor.stamped_from marker
        assert_eq!(a1.count, 4);
        assert_eq!(a1.first_prev_hash, GENESIS_HASH);

        // Verify nothing except hashes/bounds/count/timestamp serializes.
        let wire = serde_json::to_string(&a1).unwrap();
        for forbidden in [
            "secret_payload",
            "sensitive-batch1",
            "sensitive-actor-label",
            "demo.event",
            "default",
            "org_id",
            "channel",
            "originator",
            "payload",
        ] {
            assert!(!wire.contains(forbidden), "anchor wire JSON leaked {forbidden:?}: {wire}");
        }

        db.write(|tx| {
            record_published_anchor(tx, &a1, Some(201), Some("rcpt-1"), "2026-12-12T00:00:01+00:00", None)?;
            Ok(())
        })
        .unwrap();

        // No new events -> build_next_anchor returns None.
        assert!(db.read(|c| build_next_anchor(c, "2026-12-12T00:01:00+00:00")).unwrap().is_none());

        // Second range chains directly to a1.head_hash.
        append_events(&db, 2, "batch2");
        let a2 = db.read(|c| build_next_anchor(c, "2026-12-12T00:02:00+00:00")).unwrap().unwrap();
        assert_eq!(a2.from_seq, 5);
        assert_eq!(a2.to_seq, 6);
        assert_eq!(a2.count, 2);
        assert_eq!(a2.first_prev_hash, a1.head_hash);

        db.write(|tx| {
            record_published_anchor(tx, &a2, Some(200), Some("rcpt-2"), "2026-12-12T00:02:01+00:00", None)?;
            Ok(())
        })
        .unwrap();

        // Append one unanchored tail event.
        append_events(&db, 1, "tail");

        let report = db.read(|c| verify_anchors(c, &[a1.clone(), a2.clone()])).unwrap();
        assert!(report.ok, "{report:?}");
        assert_eq!(report.status, "match");
        assert_eq!(report.anchors_checked, 2);
        assert_eq!(report.ranges_matched, 2);
        assert_eq!(report.verified_from_seq, Some(1));
        assert_eq!(report.verified_to_seq, Some(6));
        assert_eq!(report.verified_events, 6);
        assert_eq!(report.unanchored_tail_events, 1);
        assert!(report.divergences.is_empty());

        // Idempotent duplicate of a2 and newest-first arrival order still verify cleanly.
        let mut a2_dup = a2.clone();
        a2_dup.anchored_at = "2026-12-12T00:02:05+00:00".into();
        let dup_report = db.read(|c| verify_anchors(c, &[a2.clone(), a1.clone(), a2_dup])).unwrap();
        assert!(dup_report.ok, "{dup_report:?}");
        assert_eq!(dup_report.anchors_checked, 2);
    }

    #[test]
    fn verify_detects_in_place_tamper_full_rewrite_and_range_gap() {
        let db = test_db();
        append_events(&db, 2, "r1");
        let a1 = db.read(|c| build_next_anchor(c, "2026-12-12T00:00:00+00:00")).unwrap().unwrap();
        db.write(|tx| {
            record_published_anchor(tx, &a1, Some(200), None, "2026-12-12T00:00:01+00:00", None)?;
            Ok(())
        })
        .unwrap();
        append_events(&db, 2, "r2");
        let a2 = db.read(|c| build_next_anchor(c, "2026-12-12T00:01:00+00:00")).unwrap().unwrap();

        // 1. Tamper payload in range 1 without updating hash -> caught with exact (from_seq, to_seq).
        db.write(|tx| {
            tx.execute_batch(
                "DROP TRIGGER event_log_no_update; \
                 UPDATE event_log SET payload = '{\"tampered\":true}' WHERE seq = 2;",
            )?;
            Ok(())
        })
        .unwrap();
        let report = db.read(|c| verify_anchors(c, &[a1.clone(), a2.clone()])).unwrap();
        assert!(!report.ok);
        assert_eq!(report.status, "diverged");
        assert!(
            report
                .divergences
                .iter()
                .any(|d| d.from_seq == a1.from_seq && d.to_seq == a1.to_seq && d.code == "chain_broken"),
            "{report:?}"
        );

        // 2. Full rewrite of range 1 (recomputing valid hashes) still diverges from off-box anchor a1!
        let db2 = test_db();
        append_events(&db2, 2, "rewritten");
        let r2 = db2.read(|c| verify_anchors(c, std::slice::from_ref(&a1))).unwrap();
        assert!(!r2.ok);
        assert!(
            r2.divergences.iter().any(|d| {
                d.from_seq == a1.from_seq
                    && d.to_seq == a1.to_seq
                    && (d.code == "first_hash_mismatch" || d.code == "head_hash_mismatch")
            }),
            "{r2:?}"
        );

        // 3. Rewriting range 2 with a broken chain link to a1 is caught as anchor_chain_mismatch.
        let mut bad_a2 = a2.clone();
        bad_a2.first_prev_hash = "0".repeat(64);
        let db3 = test_db();
        append_events(&db3, 2, "clean1");
        let c1 = db3.read(|c| build_next_anchor(c, "2026-12-12T00:00:00+00:00")).unwrap().unwrap();
        db3.write(|tx| {
            record_published_anchor(tx, &c1, Some(200), None, "2026-12-12T00:00:01+00:00", None)?;
            Ok(())
        })
        .unwrap();
        append_events(&db3, 2, "clean2");
        let mut c2 = db3.read(|c| build_next_anchor(c, "2026-12-12T00:01:00+00:00")).unwrap().unwrap();
        c2.first_prev_hash = "f".repeat(64);
        let r3 = db3.read(|c| verify_anchors(c, &[c1, c2.clone()])).unwrap();
        assert!(!r3.ok);
        assert!(
            r3.divergences.iter().any(|d| {
                d.from_seq == c2.from_seq && d.to_seq == c2.to_seq && d.code == "anchor_chain_mismatch"
            }),
            "{r3:?}"
        );
    }

    #[test]
    fn parse_anchors_accepts_array_wrapped_single_and_ndjson() {
        let rec = AnchorRecord {
            version: 1,
            from_seq: 1,
            to_seq: 5,
            count: 5,
            first_prev_hash: GENESIS_HASH.into(),
            first_hash: "a".repeat(64),
            head_hash: "b".repeat(64),
            anchored_at: "2026-12-12T00:00:00+00:00".into(),
        };
        let one = serde_json::to_string(&rec).unwrap();
        assert_eq!(parse_anchors_json(&one).unwrap(), vec![rec.clone()]);
        assert_eq!(parse_anchors_json(&format!("[{one}]")).unwrap(), vec![rec.clone()]);
        assert_eq!(parse_anchors_json(&format!("{{\"anchors\":[{one}]}}")).unwrap(), vec![rec.clone()]);
        assert_eq!(parse_anchors_json(&format!("{one}\n\n{one}\n")).unwrap(), vec![rec.clone(), rec.clone()]);
        let page =
            parse_anchors_page(&format!("{{\"anchors\":[{one}],\"next_after_seq\":5,\"has_more\":true}}"))
                .unwrap();
        assert_eq!(page, AnchorPage { anchors: vec![rec], next_after_seq: Some(5), has_more: true });
        assert!(parse_anchors_page("{\"anchors\":[],\"next_after_seq\":\"bad\"}").is_err());
        assert!(parse_anchors_page("{\"anchors\":[],\"has_more\":\"yes\"}").is_err());
    }

    #[test]
    fn discard_pending_anchor_handles_no_pending_active_lease_corrupt_json_and_rebuild() {
        let db = test_db();
        append_events(&db, 2, "seed");

        // 1. Empty/whitespace/oversized reason refused.
        let err_empty =
            db.write(|tx| discard_pending_anchor(tx, "   ", "cli", "2026-12-12T00:00:00+00:00")).unwrap_err();
        assert_eq!(err_empty.code(), "invalid_argument");
        let long_reason = "x".repeat(MAX_DISCARD_REASON_CHARS + 1);
        let err_long = db
            .write(|tx| discard_pending_anchor(tx, &long_reason, "cli", "2026-12-12T00:00:00+00:00"))
            .unwrap_err();
        assert_eq!(err_long.code(), "invalid_argument");

        // 2. No pending record -> NoPending with zero ledger writes.
        let before_seq = db.read(local_ledger_head).unwrap().unwrap().0;
        let none = db
            .write(|tx| discard_pending_anchor(tx, "nothing stuck", "cli", "2026-12-12T00:00:00+00:00"))
            .unwrap();
        assert_eq!(none, DiscardPendingOutcome::NoPending);
        assert_eq!(db.read(local_ledger_head).unwrap().unwrap().0, before_seq);

        // 3. Claim a pending record with an active lease -> Busy refuses discard.
        let claimed = db
            .write(|tx| {
                claim_next_anchor(tx, "worker-1", "2026-12-12T00:01:00+00:00", "2026-12-12T00:05:00+00:00")
            })
            .unwrap();
        let AnchorClaim::Claimed(pending_rec) = claimed else {
            panic!("expected Claimed, got {claimed:?}");
        };
        let busy = db
            .write(|tx| discard_pending_anchor(tx, "operator retry", "cli", "2026-12-12T00:02:00+00:00"))
            .unwrap();
        assert_eq!(
            busy,
            DiscardPendingOutcome::Busy {
                claim_owner: "worker-1".into(),
                claim_expires_at: "2026-12-12T00:05:00+00:00".into(),
            }
        );
        assert_eq!(db.read(read_state).unwrap().unwrap().pending_record, Some(pending_rec.clone()));

        // 4. After lease expiry, discard clears pending_record_json and atomically appends
        //    `evidence.anchor.pending_discarded`.
        let discarded = db
            .write(|tx| {
                discard_pending_anchor(tx, "sink returned permanent 422", "cli", "2026-12-12T00:06:00+00:00")
            })
            .unwrap();
        let DiscardPendingOutcome::Discarded { record, corrupt_raw_sha256, reason, event_seq, event_ulid } =
            discarded
        else {
            panic!("expected Discarded, got {discarded:?}");
        };
        assert_eq!(record, Some(pending_rec.clone()));
        assert_eq!(corrupt_raw_sha256, None);
        assert_eq!(reason, "sink returned permanent 422");
        assert!(event_seq > pending_rec.to_seq);
        assert!(!event_ulid.is_empty());

        let st = db.read(read_state).unwrap().unwrap();
        assert_eq!(st.pending_record, None);
        assert_eq!(st.claim_owner, None);
        assert_eq!(st.consecutive_failures, 0);

        // Next claim rebuilds from seq 1 through `event_seq` (including the discard event).
        let rebuilt = db
            .write(|tx| {
                claim_next_anchor(tx, "worker-2", "2026-12-12T00:07:00+00:00", "2026-12-12T00:10:00+00:00")
            })
            .unwrap();
        let AnchorClaim::Claimed(next_rec) = rebuilt else {
            panic!("expected rebuilt Claimed, got {rebuilt:?}");
        };
        assert_eq!(next_rec.from_seq, pending_rec.from_seq);
        assert_eq!(next_rec.to_seq, event_seq);

        // 5. Corrupt unparseable pending_record_json is still cleanly discarded with sha256 recorded.
        db.write(|tx| {
            tx.execute(
                "UPDATE ledger_anchor_state SET pending_record_json = '{not-json', \
                 claim_owner = NULL, claim_expires_at = NULL WHERE id = 1",
                [],
            )?;
            Ok(())
        })
        .unwrap();
        let corrupt = db
            .write(|tx| {
                discard_pending_anchor(tx, "recover corrupt pending json", "cli", "2026-12-12T00:11:00+00:00")
            })
            .unwrap();
        let DiscardPendingOutcome::Discarded { record, corrupt_raw_sha256, .. } = corrupt else {
            panic!("expected Discarded for corrupt json, got {corrupt:?}");
        };
        assert_eq!(record, None);
        assert_eq!(corrupt_raw_sha256, Some(hex::encode(Sha256::digest(b"{not-json"))));
    }
}
