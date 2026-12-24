//! Attested computation storage and ledger helpers (`docs/attested-computations.md`,
//! task `#3158` Slice 1).
//!
//! All SQL over `computation_receipts` and `agent.computation.*` ledger rows
//! lives in this module so `ua-tools` stays free of raw SQL (`sql_guard.rs`),
//! every ledger write lands in the receipt's own `org_id` partition
//! (`org_guard.rs`), and `result_salt` never leaves `computation_receipts`.

use jiff::Timestamp;
use rand::TryRngCore;
use rusqlite::{Connection, OptionalExtension, Row};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use ua_core::{UaError, UaResult};

use crate::db::WriteTx;
use crate::ledger::{self, Event, EventInput};
use crate::metrics::{
    CompiledOrgMetric, ExecutedOrgMetric, MetricQueryRequest, MetricScope, MetricWatermark,
    compile_metric_for_org, run_compiled_metric_for_org,
};
use crate::schema::{Procedure, SchemaPart};

pub const RUNTIME_SQLITE: &str = "sqlite";
pub const ATTESTER_VERSION_SQLITE: &str = "ua-sqlite-attester/1";

pub const CHANNEL_EXECUTED: &str = "agent.computation.executed";
pub const CHANNEL_VERIFIED: &str = "agent.computation.verified";
pub const CHANNEL_FAILED: &str = "agent.computation.failed";

pub const SCOPE_MODES: &[&str] = &["all", "note_reader", "own_calls", "own_principal", "org_only"];

pub const MISMATCH_CODES: &[&str] = &[
    "sql_mismatch",
    "definition_not_found",
    "dimension_not_allowed",
    "result_mismatch",
    "stale_definition",
    "scope_violation",
    "tampered_receipt",
];

pub const SCHEMA: SchemaPart = SchemaPart {
    name: "computation.v1",
    sql: "
CREATE TABLE IF NOT EXISTS computation_receipts (
    computation_id         TEXT PRIMARY KEY,
    org_id                 TEXT NOT NULL REFERENCES orgs(id),
    source_query_id        TEXT NOT NULL,
    receipt_seq            INTEGER NOT NULL,
    receipt_ulid           TEXT NOT NULL UNIQUE,
    receipt_entry_hash     TEXT NOT NULL,
    semantic_model         TEXT NOT NULL,
    semantic_model_version TEXT NOT NULL,
    computation_sha256     TEXT NOT NULL,
    metric                 TEXT NOT NULL,
    runtime                TEXT NOT NULL CHECK (runtime IN ('sqlite')),
    params_canonical_json  TEXT NOT NULL,
    params_digest          TEXT NOT NULL,
    compiled_sql           TEXT NOT NULL,
    compiled_sql_sha256    TEXT NOT NULL,
    result_salt            TEXT NOT NULL,
    result_json            TEXT NOT NULL,
    result_commitment      TEXT NOT NULL,
    as_of                  TEXT NOT NULL,
    watermark_table        TEXT,
    watermark_max_id       INTEGER,
    scope_mode             TEXT NOT NULL CHECK (scope_mode IN ('all', 'note_reader', 'own_calls', 'own_principal', 'org_only')),
    point_in_time          TEXT NOT NULL CHECK (point_in_time IN ('append_only', 'created_at_snapshot')),
    created_at             TEXT NOT NULL,
    CHECK ((watermark_table IS NULL) = (watermark_max_id IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_computation_receipts_org_created
    ON computation_receipts (org_id, created_at DESC, computation_id DESC);
CREATE INDEX IF NOT EXISTS idx_computation_receipts_org_metric
    ON computation_receipts (org_id, metric, created_at DESC);
",
};

pub const TENANT_PART: Procedure =
    crate::org::tenant_part("organization.v1.computation", &["computation_receipts"]);

/// Generate a fresh 128-bit OS-CSPRNG salt encoded as 32 lowercase hex chars.
/// Stored only in `computation_receipts.result_salt` — never in `event_log`
/// or exported bundles.
pub fn generate_result_salt() -> String {
    let mut bytes = [0u8; 16];
    rand::rngs::OsRng.try_fill_bytes(&mut bytes).expect("OS CSPRNG unavailable");
    hex::encode(bytes)
}

/// Compute the salted receipt/verdict commitment:
/// `sha256(result_salt || "\n" || ua_core::canonical::to_string(rows_value))`,
/// formatted as `"sha256:<64 hex>"`.
pub fn compute_result_commitment(result_salt: &str, rows_value: &Value) -> String {
    let canon = ua_core::canonical::to_string(rows_value);
    let mut h = Sha256::new();
    h.update(result_salt.as_bytes());
    h.update(b"\n");
    h.update(canon.as_bytes());
    format!("sha256:{}", hex::encode(h.finalize()))
}

/// Format an optional [`MetricWatermark`] into the ledger/API `{table, max_id_or_seq}` object.
pub fn watermark_to_json(wm: Option<&MetricWatermark>) -> Value {
    match wm {
        Some(w) => json!({ "table": w.table, "max_id_or_seq": w.max_id }),
        None => Value::Null,
    }
}

/// Stored computation receipt row (`computation_receipts`).
#[derive(Debug, Clone)]
pub struct StoredComputationReceipt {
    pub computation_id: String,
    pub org_id: String,
    pub source_query_id: String,
    pub receipt_seq: i64,
    pub receipt_ulid: String,
    pub receipt_entry_hash: String,
    pub semantic_model: String,
    pub semantic_model_version: String,
    pub computation_sha256: String,
    pub metric: String,
    pub runtime: String,
    pub params_canonical_json: String,
    pub params_digest: String,
    pub compiled_sql: String,
    pub compiled_sql_sha256: String,
    pub result_salt: String,
    pub result_json: String,
    pub result_commitment: String,
    pub as_of: String,
    pub watermark_table: Option<String>,
    pub watermark_max_id: Option<i64>,
    pub scope_mode: String,
    pub point_in_time: String,
    pub created_at: String,
}

impl StoredComputationReceipt {
    pub fn watermark(&self) -> Option<MetricWatermark> {
        match (&self.watermark_table, self.watermark_max_id) {
            (Some(table), Some(max_id)) => Some(MetricWatermark { table: table.clone(), max_id }),
            _ => None,
        }
    }
}

/// Input bundle for recording one `agent.computation.executed` event and its
/// `computation_receipts` row atomically inside a `BEGIN IMMEDIATE` transaction.
pub struct NewComputationReceipt<'a> {
    pub computation_id: &'a str,
    pub org_id: &'a str,
    pub source_query_id: &'a str,
    pub semantic_model: &'a str,
    pub semantic_model_version: &'a str,
    pub computation_sha256: &'a str,
    pub metric: &'a str,
    pub runtime: &'a str,
    pub params_canonical_json: &'a str,
    pub params_digest: &'a str,
    pub compiled_sql: &'a str,
    pub compiled_sql_sha256: &'a str,
    pub result_salt: &'a str,
    pub result_json: &'a str,
    pub result_commitment: &'a str,
    pub as_of: &'a str,
    pub watermark: Option<&'a MetricWatermark>,
    pub scope_mode: &'a str,
    pub point_in_time: &'a str,
    pub created_at: &'a str,
    pub originator: &'a str,
}

/// Structured input for appending an `agent.computation.verified` or
/// `agent.computation.failed` verdict event linked via `causal_parent_id`.
pub struct NewComputationVerdict<'a> {
    pub verdict_id: &'a str,
    pub org_id: &'a str,
    pub computation_id: &'a str,
    pub receipt_ulid: &'a str,
    pub receipt_entry_hash: &'a str,
    pub computation_sha256: &'a str,
    pub semantic_model: &'a str,
    pub semantic_model_version: &'a str,
    pub runtime: &'a str,
    pub attester_version: &'a str,
    pub params_digest: &'a str,
    pub compiled_sql_sha256: &'a str,
    pub recompiled_sql_sha256: Option<&'a str>,
    pub result_commitment: &'a str,
    pub recomputed_result_commitment: Option<&'a str>,
    pub mismatch_code: Option<&'a str>,
    pub as_of: &'a str,
    pub attested_at: &'a str,
    pub originator: &'a str,
}

/// Single org-scoped ledger append point for `agent.computation.*` events
/// (pinned by `crates/ua-core/tests/org_guard.rs`).
fn append_computation_event(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    channel: &'static str,
    payload: Value,
    originator: &str,
    causal_parent_id: Option<String>,
) -> UaResult<Event> {
    let mut input = EventInput::new(org_id, channel, payload).by(originator);
    input.causal_parent_id = causal_parent_id;
    ledger::append(tx, input)?
        .ok_or_else(|| UaError::internal("computation event was unexpectedly deduplicated"))
}

/// Atomically append `agent.computation.executed` to `org_id`'s ledger and
/// insert the corresponding `computation_receipts` row.
pub fn record_receipt(
    tx: &mut WriteTx<'_>,
    rec: &NewComputationReceipt<'_>,
) -> UaResult<StoredComputationReceipt> {
    let payload = json!({
        "computation_id": rec.computation_id,
        "computation_sha256": rec.computation_sha256,
        "semantic_model": rec.semantic_model,
        "semantic_model_version": rec.semantic_model_version,
        "runtime": rec.runtime,
        "metric": rec.metric,
        "params_digest": rec.params_digest,
        "compiled_sql_sha256": rec.compiled_sql_sha256,
        "result_commitment": rec.result_commitment,
        "as_of": rec.as_of,
        "watermark": watermark_to_json(rec.watermark),
        "source_query_id": rec.source_query_id,
        "scope_mode": rec.scope_mode,
        "org_id": rec.org_id,
    });
    let ev = append_computation_event(tx, rec.org_id, CHANNEL_EXECUTED, payload, rec.originator, None)?;
    let entry_hash = ev.entry_hash.clone().unwrap_or_default();
    let wm_table = rec.watermark.map(|w| w.table.as_str());
    let wm_max_id = rec.watermark.map(|w| w.max_id);

    tx.execute(
        "INSERT INTO computation_receipts (
            computation_id, org_id, source_query_id, receipt_seq, receipt_ulid, receipt_entry_hash,
            semantic_model, semantic_model_version, computation_sha256, metric, runtime,
            params_canonical_json, params_digest, compiled_sql, compiled_sql_sha256,
            result_salt, result_json, result_commitment, as_of,
            watermark_table, watermark_max_id, scope_mode, point_in_time, created_at
         ) VALUES (
            ?1, ?2, ?3, ?4, ?5, ?6,
            ?7, ?8, ?9, ?10, ?11,
            ?12, ?13, ?14, ?15,
            ?16, ?17, ?18, ?19,
            ?20, ?21, ?22, ?23, ?24
         )",
        rusqlite::params![
            rec.computation_id,
            rec.org_id,
            rec.source_query_id,
            ev.seq,
            ev.ulid,
            entry_hash,
            rec.semantic_model,
            rec.semantic_model_version,
            rec.computation_sha256,
            rec.metric,
            rec.runtime,
            rec.params_canonical_json,
            rec.params_digest,
            rec.compiled_sql,
            rec.compiled_sql_sha256,
            rec.result_salt,
            rec.result_json,
            rec.result_commitment,
            rec.as_of,
            wm_table,
            wm_max_id,
            rec.scope_mode,
            rec.point_in_time,
            rec.created_at,
        ],
    )?;

    Ok(StoredComputationReceipt {
        computation_id: rec.computation_id.to_string(),
        org_id: rec.org_id.to_string(),
        source_query_id: rec.source_query_id.to_string(),
        receipt_seq: ev.seq,
        receipt_ulid: ev.ulid,
        receipt_entry_hash: entry_hash,
        semantic_model: rec.semantic_model.to_string(),
        semantic_model_version: rec.semantic_model_version.to_string(),
        computation_sha256: rec.computation_sha256.to_string(),
        metric: rec.metric.to_string(),
        runtime: rec.runtime.to_string(),
        params_canonical_json: rec.params_canonical_json.to_string(),
        params_digest: rec.params_digest.to_string(),
        compiled_sql: rec.compiled_sql.to_string(),
        compiled_sql_sha256: rec.compiled_sql_sha256.to_string(),
        result_salt: rec.result_salt.to_string(),
        result_json: rec.result_json.to_string(),
        result_commitment: rec.result_commitment.to_string(),
        as_of: rec.as_of.to_string(),
        watermark_table: wm_table.map(str::to_string),
        watermark_max_id: wm_max_id,
        scope_mode: rec.scope_mode.to_string(),
        point_in_time: rec.point_in_time.to_string(),
        created_at: rec.created_at.to_string(),
    })
}

/// Append one `agent.computation.verified` or `agent.computation.failed` ledger
/// event linked to `receipt_ulid` via `causal_parent_id`.
pub fn record_verdict(tx: &mut WriteTx<'_>, v: &NewComputationVerdict<'_>) -> UaResult<Event> {
    let (channel, payload) = match v.mismatch_code {
        None => (
            CHANNEL_VERIFIED,
            json!({
                "verdict_id": v.verdict_id,
                "computation_id": v.computation_id,
                "receipt_ulid": v.receipt_ulid,
                "receipt_entry_hash": v.receipt_entry_hash,
                "computation_sha256": v.computation_sha256,
                "semantic_model": v.semantic_model,
                "semantic_model_version": v.semantic_model_version,
                "runtime": v.runtime,
                "attester_version": v.attester_version,
                "params_digest": v.params_digest,
                "compiled_sql_sha256": v.compiled_sql_sha256,
                "recompiled_sql_sha256": v.recompiled_sql_sha256,
                "result_commitment": v.result_commitment,
                "recomputed_result_commitment": v.recomputed_result_commitment,
                "as_of": v.as_of,
                "attested_at": v.attested_at,
                "org_id": v.org_id,
            }),
        ),
        Some(code) => (
            CHANNEL_FAILED,
            json!({
                "verdict_id": v.verdict_id,
                "computation_id": v.computation_id,
                "receipt_ulid": v.receipt_ulid,
                "receipt_entry_hash": v.receipt_entry_hash,
                "computation_sha256": v.computation_sha256,
                "semantic_model": v.semantic_model,
                "semantic_model_version": v.semantic_model_version,
                "runtime": v.runtime,
                "attester_version": v.attester_version,
                "params_digest": v.params_digest,
                "compiled_sql_sha256": v.compiled_sql_sha256,
                "recompiled_sql_sha256": v.recompiled_sql_sha256,
                "result_commitment": v.result_commitment,
                "recomputed_result_commitment": v.recomputed_result_commitment,
                "mismatch_code": code,
                "as_of": v.as_of,
                "attested_at": v.attested_at,
                "org_id": v.org_id,
            }),
        ),
    };
    append_computation_event(tx, v.org_id, channel, payload, v.originator, Some(v.receipt_ulid.to_string()))
}

fn receipt_from_row(r: &Row<'_>) -> rusqlite::Result<StoredComputationReceipt> {
    Ok(StoredComputationReceipt {
        computation_id: r.get(0)?,
        org_id: r.get(1)?,
        source_query_id: r.get(2)?,
        receipt_seq: r.get(3)?,
        receipt_ulid: r.get(4)?,
        receipt_entry_hash: r.get(5)?,
        semantic_model: r.get(6)?,
        semantic_model_version: r.get(7)?,
        computation_sha256: r.get(8)?,
        metric: r.get(9)?,
        runtime: r.get(10)?,
        params_canonical_json: r.get(11)?,
        params_digest: r.get(12)?,
        compiled_sql: r.get(13)?,
        compiled_sql_sha256: r.get(14)?,
        result_salt: r.get(15)?,
        result_json: r.get(16)?,
        result_commitment: r.get(17)?,
        as_of: r.get(18)?,
        watermark_table: r.get(19)?,
        watermark_max_id: r.get(20)?,
        scope_mode: r.get(21)?,
        point_in_time: r.get(22)?,
        created_at: r.get(23)?,
    })
}

const RECEIPT_COLUMNS: &str = "
    computation_id, org_id, source_query_id, receipt_seq, receipt_ulid, receipt_entry_hash,
    semantic_model, semantic_model_version, computation_sha256, metric, runtime,
    params_canonical_json, params_digest, compiled_sql, compiled_sql_sha256,
    result_salt, result_json, result_commitment, as_of,
    watermark_table, watermark_max_id, scope_mode, point_in_time, created_at
";

pub fn get_receipt(
    conn: &Connection,
    org_id: &str,
    computation_id: &str,
) -> UaResult<Option<StoredComputationReceipt>> {
    let sql = format!(
        "SELECT {RECEIPT_COLUMNS} FROM computation_receipts WHERE org_id = ?1 AND computation_id = ?2"
    );
    Ok(conn.query_row(&sql, (org_id, computation_id), receipt_from_row).optional()?)
}

pub fn list_receipts(
    conn: &Connection,
    org_id: &str,
    metric: Option<&str>,
    limit: usize,
) -> UaResult<Vec<StoredComputationReceipt>> {
    list_receipts_page(conn, org_id, metric, None, limit)
}

/// Keyset-paginated receipt listing ordered newest-first by
/// `(created_at DESC, computation_id DESC)`. `before` is the last seen
/// `(created_at, computation_id)` tuple from the previous page.
pub fn list_receipts_page(
    conn: &Connection,
    org_id: &str,
    metric: Option<&str>,
    before: Option<(&str, &str)>,
    limit: usize,
) -> UaResult<Vec<StoredComputationReceipt>> {
    let capped = limit.clamp(1, 500) as i64;
    match (metric, before) {
        (Some(m), None) => {
            let sql = format!(
                "SELECT {RECEIPT_COLUMNS} FROM computation_receipts \
                 WHERE org_id = ?1 AND metric = ?2 \
                 ORDER BY created_at DESC, computation_id DESC LIMIT ?3"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map((org_id, m, capped), receipt_from_row)?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        }
        (None, None) => {
            let sql = format!(
                "SELECT {RECEIPT_COLUMNS} FROM computation_receipts \
                 WHERE org_id = ?1 \
                 ORDER BY created_at DESC, computation_id DESC LIMIT ?2"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map((org_id, capped), receipt_from_row)?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        }
        (Some(m), Some((b_ts, b_id))) => {
            let sql = format!(
                "SELECT {RECEIPT_COLUMNS} FROM computation_receipts \
                 WHERE org_id = ?1 AND metric = ?2 \
                   AND (created_at < ?3 OR (created_at = ?3 AND computation_id < ?4)) \
                 ORDER BY created_at DESC, computation_id DESC LIMIT ?5"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map((org_id, m, b_ts, b_id, capped), receipt_from_row)?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        }
        (None, Some((b_ts, b_id))) => {
            let sql = format!(
                "SELECT {RECEIPT_COLUMNS} FROM computation_receipts \
                 WHERE org_id = ?1 \
                   AND (created_at < ?2 OR (created_at = ?2 AND computation_id < ?3)) \
                 ORDER BY created_at DESC, computation_id DESC LIMIT ?4"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map((org_id, b_ts, b_id, capped), receipt_from_row)?;
            Ok(rows.collect::<Result<Vec<_>, _>>()?)
        }
    }
}

fn event_from_row(r: &Row<'_>) -> rusqlite::Result<Event> {
    let payload_text: String = r.get(5)?;
    let payload = serde_json::from_str(&payload_text).unwrap_or(Value::Null);
    Ok(Event {
        seq: r.get(0)?,
        ulid: r.get(1)?,
        org_id: r.get(2)?,
        channel: r.get(3)?,
        created_at: r.get(4)?,
        payload,
        originator: r.get(6)?,
        episode_id: r.get(7)?,
        causal_parent_id: r.get(8)?,
        dedupe_key: r.get(9)?,
        prev_hash: r.get(10)?,
        entry_hash: r.get(11)?,
    })
}

/// Look up the authoritative `agent.computation.executed` ledger row in `org_id`.
pub fn get_receipt_event(conn: &Connection, org_id: &str, receipt_ulid: &str) -> UaResult<Option<Event>> {
    Ok(conn
        .query_row(
            "SELECT seq, ulid, org_id, channel, created_at, payload, originator, episode_id, \
                    causal_parent_id, dedupe_key, prev_hash, entry_hash \
             FROM event_log \
             WHERE org_id = ?1 AND ulid = ?2 AND channel = 'agent.computation.executed'",
            (org_id, receipt_ulid),
            event_from_row,
        )
        .optional()?)
}

/// List all `agent.computation.verified` / `agent.computation.failed` verdict
/// ledger rows linked to `receipt_ulid` within `org_id`, ordered oldest-first.
pub fn list_verdicts(conn: &Connection, org_id: &str, receipt_ulid: &str) -> UaResult<Vec<Event>> {
    let mut stmt = conn.prepare(
        "SELECT seq, ulid, org_id, channel, created_at, payload, originator, episode_id, \
                causal_parent_id, dedupe_key, prev_hash, entry_hash \
         FROM event_log \
         WHERE org_id = ?1 AND causal_parent_id = ?2 \
           AND channel IN ('agent.computation.verified', 'agent.computation.failed') \
         ORDER BY seq ASC",
    )?;
    let rows = stmt.query_map((org_id, receipt_ulid), event_from_row)?;
    Ok(rows.collect::<Result<Vec<_>, _>>()?)
}

/// Read-only storage surface passed to deterministic attesters (`#3158` §4).
/// Never accepts raw SQL strings from outside `ua-store`.
pub trait ComputationStore {
    fn compile_metric_plan(
        &self,
        req: &MetricQueryRequest,
        scope: &MetricScope,
        now: Timestamp,
    ) -> UaResult<CompiledOrgMetric>;
    fn execute_metric_plan(
        &self,
        req: &MetricQueryRequest,
        scope: &MetricScope,
        now: Timestamp,
    ) -> UaResult<ExecutedOrgMetric>;
    fn get_receipt(&self, org_id: &str, computation_id: &str) -> UaResult<Option<StoredComputationReceipt>>;
    fn get_receipt_event(&self, org_id: &str, receipt_ulid: &str) -> UaResult<Option<Event>>;
    fn list_verdicts(&self, org_id: &str, receipt_ulid: &str) -> UaResult<Vec<Event>>;
}

/// Borrowed SQLite implementation of [`ComputationStore`].
pub struct SqliteComputationStore<'a> {
    conn: &'a Connection,
}

impl<'a> SqliteComputationStore<'a> {
    pub fn new(conn: &'a Connection) -> Self {
        Self { conn }
    }
}

impl ComputationStore for SqliteComputationStore<'_> {
    fn compile_metric_plan(
        &self,
        req: &MetricQueryRequest,
        scope: &MetricScope,
        now: Timestamp,
    ) -> UaResult<CompiledOrgMetric> {
        compile_metric_for_org(self.conn, req, scope, now)
    }

    fn execute_metric_plan(
        &self,
        req: &MetricQueryRequest,
        scope: &MetricScope,
        now: Timestamp,
    ) -> UaResult<ExecutedOrgMetric> {
        let compiled = compile_metric_for_org(self.conn, req, scope, now)?;
        run_compiled_metric_for_org(self.conn, compiled)
    }

    fn get_receipt(&self, org_id: &str, computation_id: &str) -> UaResult<Option<StoredComputationReceipt>> {
        get_receipt(self.conn, org_id, computation_id)
    }

    fn get_receipt_event(&self, org_id: &str, receipt_ulid: &str) -> UaResult<Option<Event>> {
        get_receipt_event(self.conn, org_id, receipt_ulid)
    }

    fn list_verdicts(&self, org_id: &str, receipt_ulid: &str) -> UaResult<Vec<Event>> {
        list_verdicts(self.conn, org_id, receipt_ulid)
    }
}
