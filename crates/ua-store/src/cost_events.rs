//! Scoped reads and writes of the cost ledger (`docs/cost-ledger.md` §4,
//! schema part `cost.v1`, task #3077). Every SQL statement the `ua-cost`
//! domain and the `cost_*` tools need lives here, so the raw-SQL ratchet
//! (`tests/sql_guard.rs`) stays at its baseline.
//!
//! Every query names the caller's organization: a row of another
//! organization answers exactly like a missing one, and an idempotency key
//! is unique per organization (`UNIQUE (org_id, idempotency_key)`).
//!
//! `cost_events` is append-only: this module inserts rows and never updates
//! or deletes one (§4.3, §9).

use rusqlite::{Connection, OptionalExtension, Row, params};
use ua_core::UaResult;

use crate::WriteTx;

/// One `cost_events` row. Money is integer micro-USD (`$1.00` is
/// `1_000_000`); `cost_microusd` is `None` when the spend is unknown.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CostEventRow {
    /// The row's ULID.
    pub id: String,
    pub org_id: String,
    /// `agent`, `node`, `user` or `system`: the kind of [`Self::principal_id`].
    pub principal_kind: String,
    /// The stable id of the principal the spend is attributed to.
    pub principal_id: String,
    /// The principal's label when the row was written (informational).
    pub agent_label: String,
    pub run_id: Option<String>,
    pub task_id: Option<i64>,
    pub session_id: Option<String>,
    pub attempt: i64,
    pub idempotency_key: String,
    /// `executor_parsed`, `harness_reported`, `gateway_reported` or
    /// `manual_reconcile`.
    pub source: String,
    /// `api`, `subscription`, `local` or `unknown`.
    pub billing: String,
    pub provider: String,
    pub model: String,
    pub input_tokens: i64,
    pub output_tokens: i64,
    pub cache_read_tokens: i64,
    pub cache_write_tokens: i64,
    pub reasoning_tokens: i64,
    pub cost_microusd: Option<i64>,
    pub cost_complete: bool,
    /// RFC 3339 UTC, storage form (`ua_core::time::now`).
    pub recorded_at: String,
    /// The `event_log.ulid` of the paired `agent.cost.recorded` event.
    pub ledger_ulid: String,
}

/// The facts of one event of a run that decide the run's class: its
/// billing, whether it reported a dollar figure, and its completeness flag.
/// A run is keyed by its principal and its `run_id` together, so two
/// principals' runs under the same `run_id` never share a class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunEventFacts {
    pub principal_kind: String,
    pub principal_id: String,
    pub run_id: String,
    pub billing: String,
    pub has_cost: bool,
    pub cost_complete: bool,
}

const COLUMNS: &str = "id, org_id, principal_kind, principal_id, agent_label, run_id, task_id, session_id, attempt, \
     idempotency_key, source, billing, provider, model, input_tokens, output_tokens, cache_read_tokens, \
     cache_write_tokens, reasoning_tokens, cost_microusd, cost_complete, recorded_at, ledger_ulid";

fn row_of(r: &Row<'_>) -> rusqlite::Result<CostEventRow> {
    Ok(CostEventRow {
        id: r.get(0)?,
        org_id: r.get(1)?,
        principal_kind: r.get(2)?,
        principal_id: r.get(3)?,
        agent_label: r.get(4)?,
        run_id: r.get(5)?,
        task_id: r.get(6)?,
        session_id: r.get(7)?,
        attempt: r.get(8)?,
        idempotency_key: r.get(9)?,
        source: r.get(10)?,
        billing: r.get(11)?,
        provider: r.get(12)?,
        model: r.get(13)?,
        input_tokens: r.get(14)?,
        output_tokens: r.get(15)?,
        cache_read_tokens: r.get(16)?,
        cache_write_tokens: r.get(17)?,
        reasoning_tokens: r.get(18)?,
        cost_microusd: r.get(19)?,
        cost_complete: r.get::<_, i64>(20)? != 0,
        recorded_at: r.get(21)?,
        ledger_ulid: r.get(22)?,
    })
}

/// A fresh row id (a ULID).
pub fn new_id() -> String {
    ulid::Ulid::generate().to_string()
}

/// The row recorded under `key` in `org`, if any. Another organization's row
/// under the same key is never returned.
pub fn by_idempotency_key(conn: &Connection, org: &str, key: &str) -> UaResult<Option<CostEventRow>> {
    let sql = format!("SELECT {COLUMNS} FROM cost_events WHERE org_id = ?1 AND idempotency_key = ?2");
    Ok(conn.query_row(&sql, params![org, key], row_of).optional()?)
}

/// Whether task `task_id` exists in `org`. A task of another organization
/// answers `false`, exactly like a missing one.
pub fn task_exists(conn: &Connection, org: &str, task_id: i64) -> UaResult<bool> {
    Ok(conn
        .query_row("SELECT 1 FROM tasks WHERE id = ?1 AND org_id = ?2", params![task_id, org], |_| Ok(()))
        .optional()?
        .is_some())
}

/// Whether `run_id` already has a row in `org` attributed to a principal
/// other than `(kind, id)`: the run fence of `cost_record`
/// (`docs/cost-ledger.md` §8.1). Read inside the recording write
/// transaction, so it cannot race the insert.
pub fn run_held_by_other(conn: &Connection, org: &str, run_id: &str, kind: &str, id: &str) -> UaResult<bool> {
    Ok(conn
        .query_row(
            "SELECT 1 FROM cost_events WHERE org_id = ?1 AND run_id = ?2 \
             AND NOT (principal_kind = ?3 AND principal_id = ?4) LIMIT 1",
            params![org, run_id, kind, id],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// Insert one row. The caller has appended the paired ledger event in the
/// same transaction and passes its ULID in `row.ledger_ulid`. A second row
/// under the same `(org_id, idempotency_key)` fails on the UNIQUE index.
pub fn insert(tx: &mut WriteTx<'_>, row: &CostEventRow) -> UaResult<()> {
    tx.execute(
        "INSERT INTO cost_events (id, org_id, principal_kind, principal_id, agent_label, run_id, task_id, \
         session_id, attempt, idempotency_key, source, billing, provider, model, input_tokens, output_tokens, \
         cache_read_tokens, cache_write_tokens, reasoning_tokens, cost_microusd, cost_complete, recorded_at, \
         ledger_ulid) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, \
         ?22, ?23)",
        params![
            row.id,
            row.org_id,
            row.principal_kind,
            row.principal_id,
            row.agent_label,
            row.run_id,
            row.task_id,
            row.session_id,
            row.attempt,
            row.idempotency_key,
            row.source,
            row.billing,
            row.provider,
            row.model,
            row.input_tokens,
            row.output_tokens,
            row.cache_read_tokens,
            row.cache_write_tokens,
            row.reasoning_tokens,
            row.cost_microusd,
            i64::from(row.cost_complete),
            row.recorded_at,
            row.ledger_ulid,
        ],
    )?;
    Ok(())
}

/// The rows of `org` recorded in `[since, until)` (storage-form
/// timestamps), oldest first. With `principal = Some((kind, id))` only that
/// principal's rows.
pub fn window_rows(
    conn: &Connection,
    org: &str,
    since: &str,
    until: &str,
    principal: Option<(&str, &str)>,
) -> UaResult<Vec<CostEventRow>> {
    let (kind, id) = principal.unzip();
    let sql = format!(
        "SELECT {COLUMNS} FROM cost_events WHERE org_id = ?1 AND recorded_at >= ?2 AND recorded_at < ?3 \
         AND (?4 IS NULL OR (principal_kind = ?4 AND principal_id = ?5)) ORDER BY recorded_at, id"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![org, since, until, kind, id], row_of)?.collect::<Result<_, _>>()?;
    Ok(rows)
}

/// The class-deciding facts of every event of every run that has a row in
/// [`window_rows`] (same arguments), over the run's whole history in `org`:
/// a run's class is sticky (`docs/cost-ledger.md` §3.2), so an event outside
/// the window still decides it. A run is `(principal_kind, principal_id,
/// run_id)`: another principal's events under the same `run_id` are never
/// read as this run's, and runs of another organization are never read.
pub fn run_facts(
    conn: &Connection,
    org: &str,
    since: &str,
    until: &str,
    principal: Option<(&str, &str)>,
) -> UaResult<Vec<RunEventFacts>> {
    let (kind, id) = principal.unzip();
    let mut stmt = conn.prepare(
        "SELECT principal_kind, principal_id, run_id, billing, cost_microusd IS NOT NULL, cost_complete \
         FROM cost_events \
         WHERE org_id = ?1 AND run_id IS NOT NULL \
         AND (?4 IS NULL OR (principal_kind = ?4 AND principal_id = ?5)) \
         AND (principal_kind, principal_id, run_id) IN ( \
             SELECT principal_kind, principal_id, run_id FROM cost_events \
             WHERE org_id = ?1 AND run_id IS NOT NULL \
             AND recorded_at >= ?2 AND recorded_at < ?3 \
             AND (?4 IS NULL OR (principal_kind = ?4 AND principal_id = ?5))) \
         ORDER BY principal_kind, principal_id, run_id, recorded_at, id",
    )?;
    let rows = stmt
        .query_map(params![org, since, until, kind, id], |r| {
            Ok(RunEventFacts {
                principal_kind: r.get(0)?,
                principal_id: r.get(1)?,
                run_id: r.get(2)?,
                billing: r.get(3)?,
                has_cost: r.get::<_, i64>(4)? != 0,
                cost_complete: r.get::<_, i64>(5)? != 0,
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}
