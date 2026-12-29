//! Scoped reads and writes of the cost ledger (`docs/cost-ledger.md` §4,
//! schema part `cost.v1`, task #3077). Every SQL statement the `ua-cost`
//! domain and the `cost_*` tools need lives here, so the raw-SQL ratchet
//! (`tests/it/sql_guard.rs`) stays at its baseline.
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

/// Maximum `parent_id` recursion depth matching `tasks::MAX_DEPTH` safety bound.
const MAX_TASK_SUBTREE_DEPTH: i64 = 64;

/// `root_task_id` plus every descendant reachable via `tasks.parent_id` in
/// `org`, sorted ascending. Returns an empty `Vec` if `root_task_id` does not
/// exist in `org` (another organization's task answers identically to a missing
/// one). In minimal unit-test databases without a `tasks` table, returns
/// `vec![root_task_id]`.
pub fn task_subtree_ids(conn: &Connection, org: &str, root_task_id: i64) -> UaResult<Vec<i64>> {
    if !table_exists(conn, "tasks")? {
        return Ok(vec![root_task_id]);
    }
    let mut stmt = conn.prepare(
        "WITH RECURSIVE subtree(id, depth) AS ( \
             SELECT id, 0 FROM tasks WHERE org_id = ?1 AND id = ?2 \
             UNION ALL \
             SELECT t.id, s.depth + 1 FROM tasks t \
             JOIN subtree s ON t.parent_id = s.id \
             WHERE t.org_id = ?1 AND s.depth < ?3 \
         ) \
         SELECT DISTINCT id FROM subtree ORDER BY id",
    )?;
    let ids = stmt
        .query_map(params![org, root_task_id, MAX_TASK_SUBTREE_DEPTH], |r| r.get::<_, i64>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ids)
}

/// Topmost ancestor task id of `task_id` in `org` (following `tasks.parent_id`
/// upward within `org`), or `Some(task_id)` when it has no parent in `org`, or
/// `None` when `task_id` does not exist in `org`. In minimal unit-test
/// databases without a `tasks` table, returns `Ok(Some(task_id))`.
pub fn task_root_id(conn: &Connection, org: &str, task_id: i64) -> UaResult<Option<i64>> {
    if !table_exists(conn, "tasks")? {
        return Ok(Some(task_id));
    }
    let root = conn
        .query_row(
            "WITH RECURSIVE up(id, parent_id, depth) AS ( \
                 SELECT id, parent_id, 0 FROM tasks WHERE org_id = ?1 AND id = ?2 \
                 UNION ALL \
                 SELECT t.id, t.parent_id, u.depth + 1 FROM tasks t \
                 JOIN up u ON t.id = u.parent_id \
                 WHERE t.org_id = ?1 AND u.depth < ?3 \
             ) \
             SELECT id FROM up ORDER BY depth DESC LIMIT 1",
            params![org, task_id, MAX_TASK_SUBTREE_DEPTH],
            |r| r.get::<_, i64>(0),
        )
        .optional()?;
    Ok(root)
}

fn encode_task_ids(task_ids: Option<&[i64]>) -> UaResult<Option<String>> {
    task_ids.map(|ids| serde_json::to_string(ids).map_err(Into::into)).transpose()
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

/// One `budget_overrides` row (`docs/cost-ledger.md` §4.2, slice S2, task #3078).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BudgetOverrideRow {
    pub id: String,
    pub org_id: String,
    pub budget_name: String,
    pub scope_kind: String,
    pub scope_id: String,
    pub extra_microusd: i64,
    pub reason: String,
    pub approval_id: i64,
    pub granted_by_kind: String,
    pub granted_by_id: String,
    pub created_at: String,
    pub expires_at: String,
    pub revoked_at: Option<String>,
    pub ledger_ulid: String,
}

/// One active open run (`dispatch_runs`, active task lease, or open standalone
/// `node_dispatch` item) in an organization, used to compute `open_run_exposure`
/// (`docs/cost-ledger.md` §6.2) without double-counting against finished runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenRunRow {
    pub run_id: String,
    pub task_id: Option<i64>,
    pub agent_id: Option<String>,
    pub agent_label: String,
}

const OVERRIDE_COLUMNS: &str = "id, org_id, budget_name, scope_kind, scope_id, extra_microusd, reason, \
     approval_id, granted_by_kind, granted_by_id, created_at, expires_at, revoked_at, ledger_ulid";

fn override_row_of(r: &Row<'_>) -> rusqlite::Result<BudgetOverrideRow> {
    Ok(BudgetOverrideRow {
        id: r.get(0)?,
        org_id: r.get(1)?,
        budget_name: r.get(2)?,
        scope_kind: r.get(3)?,
        scope_id: r.get(4)?,
        extra_microusd: r.get(5)?,
        reason: r.get(6)?,
        approval_id: r.get(7)?,
        granted_by_kind: r.get(8)?,
        granted_by_id: r.get(9)?,
        created_at: r.get(10)?,
        expires_at: r.get(11)?,
        revoked_at: r.get(12)?,
        ledger_ulid: r.get(13)?,
    })
}

/// Insert one approved `budget_overrides` row in the same write transaction
/// that consumed the approval and appended `agent.budget.override_granted`.
pub fn insert_override(tx: &mut WriteTx<'_>, row: &BudgetOverrideRow) -> UaResult<()> {
    tx.execute(
        "INSERT INTO budget_overrides (id, org_id, budget_name, scope_kind, scope_id, extra_microusd, \
         reason, approval_id, granted_by_kind, granted_by_id, created_at, expires_at, revoked_at, ledger_ulid) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
        params![
            row.id,
            row.org_id,
            row.budget_name,
            row.scope_kind,
            row.scope_id,
            row.extra_microusd,
            row.reason,
            row.approval_id,
            row.granted_by_kind,
            row.granted_by_id,
            row.created_at,
            row.expires_at,
            row.revoked_at,
            row.ledger_ulid,
        ],
    )?;
    Ok(())
}

/// Read one `budget_overrides` row in `org`, or `Ok(None)` when missing or
/// belonging to another organization.
pub fn get_override(conn: &Connection, org: &str, id: &str) -> UaResult<Option<BudgetOverrideRow>> {
    let sql = format!("SELECT {OVERRIDE_COLUMNS} FROM budget_overrides WHERE org_id = ?1 AND id = ?2");
    Ok(conn.query_row(&sql, params![org, id], override_row_of).optional()?)
}

/// Mark an active `budget_overrides` row in `org` revoked at `revoked_at`.
/// Returns `true` when updated, `false` when the row was missing, in another
/// organization, or already revoked.
pub fn mark_override_revoked(tx: &mut WriteTx<'_>, org: &str, id: &str, revoked_at: &str) -> UaResult<bool> {
    let n = tx.execute(
        "UPDATE budget_overrides SET revoked_at = ?3 WHERE org_id = ?1 AND id = ?2 AND revoked_at IS NULL",
        params![org, id, revoked_at],
    )?;
    Ok(n > 0)
}

/// Every active (non-revoked, non-expired) override row for `(org, budget_name,
/// scope_kind, scope_id)` at `now`, in creation order. The caller checks for
/// integer overflow while summing `extra_microusd`.
pub fn active_overrides(
    conn: &Connection,
    org: &str,
    budget_name: &str,
    scope_kind: &str,
    scope_id: &str,
    now: &str,
) -> UaResult<Vec<BudgetOverrideRow>> {
    let sql = format!(
        "SELECT {OVERRIDE_COLUMNS} FROM budget_overrides \
         WHERE org_id = ?1 AND budget_name = ?2 AND scope_kind = ?3 AND scope_id = ?4 \
           AND revoked_at IS NULL AND expires_at > ?5 \
         ORDER BY created_at, id"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params![org, budget_name, scope_kind, scope_id, now], override_row_of)?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

/// The `cost_events` rows of `org` matching an optional window `[since, until)`
/// (omitted for `period: lifetime`) and optional task filter, oldest first.
pub fn budget_window_rows(
    conn: &Connection,
    org: &str,
    window: Option<(&str, &str)>,
    task_id: Option<i64>,
) -> UaResult<Vec<CostEventRow>> {
    budget_window_rows_for_tasks(conn, org, window, task_id.as_ref().map(std::slice::from_ref))
}

/// Like [`budget_window_rows`], filtering to any task in `task_ids` when
/// supplied (used for mission/epic subtree budgets).
pub fn budget_window_rows_for_tasks(
    conn: &Connection,
    org: &str,
    window: Option<(&str, &str)>,
    task_ids: Option<&[i64]>,
) -> UaResult<Vec<CostEventRow>> {
    let (since, until) = window.unzip();
    let task_ids_json = encode_task_ids(task_ids)?;
    let sql = format!(
        "SELECT {COLUMNS} FROM cost_events \
         WHERE org_id = ?1 \
           AND (?2 IS NULL OR recorded_at >= ?2) \
           AND (?3 IS NULL OR recorded_at < ?3) \
           AND (?4 IS NULL OR task_id IN (SELECT value FROM json_each(?4))) \
         ORDER BY recorded_at, id"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows =
        stmt.query_map(params![org, since, until, task_ids_json], row_of)?.collect::<Result<_, _>>()?;
    Ok(rows)
}

/// Class-deciding facts over the whole history of every run referenced by
/// [`budget_window_rows`] (preserving sticky `cost_complete = 0` and sticky
/// `api` billing across window boundaries).
pub fn budget_run_facts(
    conn: &Connection,
    org: &str,
    window: Option<(&str, &str)>,
    task_id: Option<i64>,
) -> UaResult<Vec<RunEventFacts>> {
    budget_run_facts_for_tasks(conn, org, window, task_id.as_ref().map(std::slice::from_ref))
}

/// Like [`budget_run_facts`], filtering to any task in `task_ids` when supplied.
pub fn budget_run_facts_for_tasks(
    conn: &Connection,
    org: &str,
    window: Option<(&str, &str)>,
    task_ids: Option<&[i64]>,
) -> UaResult<Vec<RunEventFacts>> {
    let (since, until) = window.unzip();
    let task_ids_json = encode_task_ids(task_ids)?;
    let mut stmt = conn.prepare(
        "SELECT principal_kind, principal_id, run_id, billing, cost_microusd IS NOT NULL, cost_complete \
         FROM cost_events \
         WHERE org_id = ?1 AND run_id IS NOT NULL \
           AND (principal_kind, principal_id, run_id) IN ( \
               SELECT principal_kind, principal_id, run_id FROM cost_events \
               WHERE org_id = ?1 AND run_id IS NOT NULL \
                 AND (?2 IS NULL OR recorded_at >= ?2) \
                 AND (?3 IS NULL OR recorded_at < ?3) \
                 AND (?4 IS NULL OR task_id IN (SELECT value FROM json_each(?4)))) \
         ORDER BY principal_kind, principal_id, run_id, recorded_at, id",
    )?;
    let rows = stmt
        .query_map(params![org, since, until, task_ids_json], |r| {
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

fn table_exists(conn: &Connection, table: &str) -> UaResult<bool> {
    Ok(conn
        .query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1", params![table], |_| {
            Ok(())
        })
        .optional()?
        .is_some())
}

fn table_has_column(conn: &Connection, table: &str, col: &str) -> UaResult<bool> {
    Ok(conn
        .query_row("SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2", params![table, col], |_| Ok(()))
        .optional()?
        .is_some())
}

/// Active open runs in `org` (`docs/cost-ledger.md` §6.2):
/// 1. Live `dispatch_runs` (`state IN ('claimed', 'launched', 'running')`),
/// 2. Active task leases (`tasks` with `status = 'doing'`, `claimed_by IS NOT NULL`,
///    and unexpired `lock_expires_at > now`) that do not already have a live
///    `dispatch_runs` row (avoiding double-counting), and
/// 3. Open standalone `node_dispatch` items (`status IN ('queued', 'claimed')`,
///    `run_id IS NULL`, `backend != 'acceptance'`).
///
/// Missing tables in minimal unit-test databases are skipped cleanly.
pub fn open_active_runs(
    conn: &Connection,
    org: &str,
    task_id: Option<i64>,
    now: &str,
) -> UaResult<Vec<OpenRunRow>> {
    open_active_runs_for_tasks(conn, org, task_id.as_ref().map(std::slice::from_ref), now)
}

/// Like [`open_active_runs`], filtering to any task in `task_ids` when supplied.
pub fn open_active_runs_for_tasks(
    conn: &Connection,
    org: &str,
    task_ids: Option<&[i64]>,
    now: &str,
) -> UaResult<Vec<OpenRunRow>> {
    let task_ids_json = encode_task_ids(task_ids)?;
    let mut out = Vec::new();
    let has_dispatch = table_exists(conn, "dispatch_runs")?;
    if has_dispatch {
        let mut stmt = conn.prepare(
            "SELECT run_id, task_id, agent_id, agent_label FROM dispatch_runs \
             WHERE org_id = ?1 AND state IN ('claimed', 'launched', 'running') \
               AND (?2 IS NULL OR task_id IN (SELECT value FROM json_each(?2))) \
             ORDER BY run_id",
        )?;
        for row in stmt.query_map(params![org, task_ids_json], |r| {
            Ok(OpenRunRow {
                run_id: r.get(0)?,
                task_id: r.get(1)?,
                agent_id: r.get(2)?,
                agent_label: r.get(3)?,
            })
        })? {
            out.push(row?);
        }
    }
    if table_exists(conn, "tasks")? && table_has_column(conn, "tasks", "claimed_by")? {
        let has_claimed_by_id = table_has_column(conn, "tasks", "claimed_by_id")?;
        let id_expr = if has_claimed_by_id { "t.claimed_by_id" } else { "NULL" };
        let not_in_dispatch = if has_dispatch {
            " AND NOT EXISTS (SELECT 1 FROM dispatch_runs r WHERE r.org_id = t.org_id AND r.task_id = t.id \
              AND r.state IN ('claimed', 'launched', 'running'))"
        } else {
            ""
        };
        let sql = format!(
            "SELECT t.id, {id_expr}, t.claimed_by FROM tasks t \
             WHERE t.org_id = ?1 AND t.status = 'doing' AND t.claimed_by IS NOT NULL \
               AND (t.lock_expires_at IS NULL OR t.lock_expires_at > ?3) \
               AND (?2 IS NULL OR t.id IN (SELECT value FROM json_each(?2))){not_in_dispatch} \
             ORDER BY t.id"
        );
        let mut stmt = conn.prepare(&sql)?;
        for row in stmt.query_map(params![org, task_ids_json, now], |r| {
            let tid: i64 = r.get(0)?;
            Ok(OpenRunRow {
                run_id: format!("task-lease:{tid}"),
                task_id: Some(tid),
                agent_id: r.get(1)?,
                agent_label: r.get(2)?,
            })
        })? {
            out.push(row?);
        }
    }
    if table_exists(conn, "node_dispatch")? {
        let has_agent_id = table_has_column(conn, "node_dispatch", "agent_id")?;
        let id_expr = if has_agent_id { "agent_id" } else { "NULL" };
        let sql = format!(
            "SELECT id, task_id, {id_expr}, agent FROM node_dispatch \
             WHERE org_id = ?1 AND status IN ('queued', 'claimed') \
               AND run_id IS NULL AND backend != 'acceptance' \
               AND (?2 IS NULL OR task_id IN (SELECT value FROM json_each(?2))) \
             ORDER BY created_at, rowid"
        );
        let mut stmt = conn.prepare(&sql)?;
        for row in stmt.query_map(params![org, task_ids_json], |r| {
            let id: String = r.get(0)?;
            Ok(OpenRunRow {
                run_id: format!("node-item:{id}"),
                task_id: r.get(1)?,
                agent_id: r.get(2)?,
                agent_label: r.get(3)?,
            })
        })? {
            out.push(row?);
        }
    }
    Ok(out)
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
    window_rows_for_tasks(conn, org, since, until, principal, None)
}

/// Like [`window_rows`], optionally restricting to rows whose `task_id` is in
/// `task_ids` (used for task and mission/subtree rollups).
pub fn window_rows_for_tasks(
    conn: &Connection,
    org: &str,
    since: &str,
    until: &str,
    principal: Option<(&str, &str)>,
    task_ids: Option<&[i64]>,
) -> UaResult<Vec<CostEventRow>> {
    let (kind, id) = principal.unzip();
    let task_ids_json = encode_task_ids(task_ids)?;
    let sql = format!(
        "SELECT {COLUMNS} FROM cost_events WHERE org_id = ?1 AND recorded_at >= ?2 AND recorded_at < ?3 \
         AND (?4 IS NULL OR (principal_kind = ?4 AND principal_id = ?5)) \
         AND (?6 IS NULL OR task_id IN (SELECT value FROM json_each(?6))) \
         ORDER BY recorded_at, id"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt
        .query_map(params![org, since, until, kind, id, task_ids_json], row_of)?
        .collect::<Result<_, _>>()?;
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
    run_facts_for_tasks(conn, org, since, until, principal, None)
}

/// Like [`run_facts`], optionally restricting to runs with a row whose
/// `task_id` is in `task_ids`.
pub fn run_facts_for_tasks(
    conn: &Connection,
    org: &str,
    since: &str,
    until: &str,
    principal: Option<(&str, &str)>,
    task_ids: Option<&[i64]>,
) -> UaResult<Vec<RunEventFacts>> {
    let (kind, id) = principal.unzip();
    let task_ids_json = encode_task_ids(task_ids)?;
    let mut stmt = conn.prepare(
        "SELECT principal_kind, principal_id, run_id, billing, cost_microusd IS NOT NULL, cost_complete \
         FROM cost_events \
         WHERE org_id = ?1 AND run_id IS NOT NULL \
         AND (?4 IS NULL OR (principal_kind = ?4 AND principal_id = ?5)) \
         AND (principal_kind, principal_id, run_id) IN ( \
             SELECT principal_kind, principal_id, run_id FROM cost_events \
             WHERE org_id = ?1 AND run_id IS NOT NULL \
             AND recorded_at >= ?2 AND recorded_at < ?3 \
             AND (?4 IS NULL OR (principal_kind = ?4 AND principal_id = ?5)) \
             AND (?6 IS NULL OR task_id IN (SELECT value FROM json_each(?6)))) \
         ORDER BY principal_kind, principal_id, run_id, recorded_at, id",
    )?;
    let rows = stmt
        .query_map(params![org, since, until, kind, id, task_ids_json], |r| {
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
