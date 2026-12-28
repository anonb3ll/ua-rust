//! Storage for durable workflow runs, checkpoints, skips, and state-changing
//! step execution attempts (`docs/workflow-graph.md`, C3c + G4, task #3224).
//!
//! All SQL for the workflow engine lives here so `ua-tools/src/families/workflows/engine.rs`
//! stays SQL-free (`sql_guard`), every query filters strictly on `org_id`, and
//! every workflow ledger event lands in its own run's organization partition.

use std::collections::BTreeMap;

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value, json};
use ua_core::{UaError, UaResult};

use crate::db::WriteTx;
use crate::ledger::{self, EventInput};
use crate::schema::{Procedure, SchemaPart};

/// `workflows.v4.graph_and_attempts`: single additive schema slot shared by
/// C3c (`iteration`, `workflow_node_skips`) and G4 (`workflow_step_attempts`).
pub const V4_SCHEMA: SchemaPart = SchemaPart {
    name: "workflows.v4.graph_and_attempts",
    sql: "
ALTER TABLE workflow_checkpoints ADD COLUMN iteration INTEGER NOT NULL DEFAULT 0 CHECK (iteration >= 0);
CREATE INDEX IF NOT EXISTS idx_workflow_checkpoints_step_iter
    ON workflow_checkpoints(org_id, run_id, step_name, iteration, seq);

CREATE TABLE IF NOT EXISTS workflow_node_skips (
    run_id     TEXT NOT NULL REFERENCES workflow_runs(run_id) ON DELETE CASCADE,
    org_id     TEXT NOT NULL,
    step_name  TEXT NOT NULL,
    iteration  INTEGER NOT NULL DEFAULT 0 CHECK (iteration >= 0),
    reason     TEXT NOT NULL CHECK (reason IN ('need_failed','need_skipped','condition','repeat_stop')),
    created_at TEXT NOT NULL,
    PRIMARY KEY (run_id, step_name, iteration)
);
CREATE INDEX IF NOT EXISTS idx_workflow_node_skips_org_run
    ON workflow_node_skips(org_id, run_id);

CREATE TRIGGER IF NOT EXISTS workflow_node_skips_same_org
BEFORE INSERT ON workflow_node_skips
WHEN NEW.org_id IS NOT (SELECT org_id FROM workflow_runs WHERE run_id = NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'a workflow skip must be in its run''s organization'); END;

CREATE TRIGGER IF NOT EXISTS workflow_node_skips_same_org_update
BEFORE UPDATE OF run_id ON workflow_node_skips
WHEN NEW.org_id IS NOT (SELECT org_id FROM workflow_runs WHERE run_id = NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'a workflow skip must be in its run''s organization'); END;

CREATE TABLE IF NOT EXISTS workflow_step_attempts (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id             TEXT NOT NULL,
    run_id             TEXT NOT NULL REFERENCES workflow_runs(run_id) ON DELETE CASCADE,
    step_name          TEXT NOT NULL,
    iteration          INTEGER NOT NULL DEFAULT 0 CHECK (iteration >= 0),
    attempt            INTEGER NOT NULL CHECK (attempt >= 1),
    tool               TEXT NOT NULL,
    state_changing     INTEGER NOT NULL CHECK (state_changing IN (0, 1)),
    lease_token        TEXT NOT NULL,
    idempotency_key    TEXT,
    args_digest        TEXT NOT NULL,
    status             TEXT NOT NULL CHECK (status IN (
                           'started','done','failed','pending-approval','denied',
                           'indeterminate','outcome_unknown','superseded','reconciled'
                       )),
    checkpoint_seq     INTEGER,
    reconciled_outcome TEXT CHECK (
                           reconciled_outcome IS NULL
                           OR reconciled_outcome IN ('done','failed','not_run')
                       ),
    reconciled_by      TEXT,
    reconciled_by_kind TEXT CHECK (reconciled_by_kind IS NULL OR reconciled_by_kind IN ('agent','user','node','system')),
    reconciled_by_id   TEXT,
    reconciled_note    TEXT,
    started_at         TEXT NOT NULL,
    settled_at         TEXT,
    UNIQUE (run_id, step_name, iteration, attempt),
    CHECK ((status = 'reconciled') = (reconciled_outcome IS NOT NULL)),
    CHECK ((reconciled_by_kind IS NULL) = (reconciled_by_id IS NULL))
);
CREATE INDEX IF NOT EXISTS idx_workflow_step_attempts_org_run
    ON workflow_step_attempts(org_id, run_id, step_name, iteration, attempt);
CREATE UNIQUE INDEX IF NOT EXISTS idx_workflow_step_attempts_one_open
    ON workflow_step_attempts(run_id, step_name, iteration)
    WHERE status IN ('started', 'outcome_unknown', 'indeterminate');
CREATE INDEX IF NOT EXISTS idx_workflow_step_attempts_unresolved
    ON workflow_step_attempts(org_id, run_id, status)
    WHERE status IN ('started', 'outcome_unknown', 'indeterminate');

CREATE TRIGGER IF NOT EXISTS workflow_step_attempts_same_org
BEFORE INSERT ON workflow_step_attempts
WHEN NEW.org_id IS NOT (SELECT org_id FROM workflow_runs WHERE run_id = NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'a workflow step attempt must be in its run''s organization'); END;

CREATE TRIGGER IF NOT EXISTS workflow_step_attempts_same_org_update
BEFORE UPDATE OF run_id ON workflow_step_attempts
WHEN NEW.org_id IS NOT (SELECT org_id FROM workflow_runs WHERE run_id = NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'a workflow step attempt must be in its run''s organization'); END;
",
};

/// `organization.v1.workflows_v4`: generated `_org_exists`, `_org_immutable`,
/// `_org_no_move`, and `_org_no_move_update` triggers on `workflow_node_skips`
/// and `workflow_step_attempts`.
pub const V4_TENANT_PART: Procedure = crate::org::tenant_part(
    "organization.v1.workflows_v4",
    &["workflow_node_skips", "workflow_step_attempts"],
);

/// A stored workflow run.
#[derive(Debug, Clone)]
pub struct RunRow {
    pub run_id: String,
    pub kind: String,
    pub name: String,
    pub definition_digest: String,
    pub definition: String,
    pub inputs: Map<String, Value>,
    pub task_id: Option<i64>,
    pub owner: String,
    /// Principal id of `owner` recorded by the `workflow_runs.owner>owner_id`
    /// trigger (slice I5), or `None` for legacy / human-owned runs.
    pub owner_id: Option<String>,
    pub owner_profile: String,
    pub status: String,
    pub lease_token: Option<String>,
    pub lease_expires_at: Option<String>,
    /// The run's organization: its starter's, or its routine's.
    pub org_id: String,
}

/// One stored step checkpoint.
#[derive(Debug, Clone)]
pub struct CheckpointRow {
    pub seq: i64,
    pub step_index: i64,
    pub step_name: String,
    pub iteration: i64,
    pub tool: Option<String>,
    pub status: String,
    pub attempts: i64,
    pub output: Option<Value>,
    pub output_digest: Option<String>,
    pub error: Option<String>,
    pub approval_id: Option<i64>,
}

/// One persisted skip record (`workflow_node_skips`, C3c).
#[derive(Debug, Clone)]
pub struct SkipRow {
    pub step_name: String,
    pub iteration: i64,
    pub reason: String,
    pub created_at: String,
}

/// One stored write-ahead step execution attempt (G4).
#[derive(Debug, Clone)]
pub struct AttemptRow {
    pub id: i64,
    pub org_id: String,
    pub run_id: String,
    pub step_name: String,
    pub iteration: i64,
    pub attempt: i64,
    pub tool: String,
    pub state_changing: bool,
    pub lease_token: String,
    pub idempotency_key: Option<String>,
    pub args_digest: String,
    pub status: String,
    pub checkpoint_seq: Option<i64>,
    pub reconciled_outcome: Option<String>,
    pub reconciled_by: Option<String>,
    pub reconciled_by_kind: Option<String>,
    pub reconciled_by_id: Option<String>,
    pub reconciled_note: Option<String>,
    pub started_at: String,
    pub settled_at: Option<String>,
}

/// Outcome of trying to take a workflow run lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AcquireLease {
    Held,
    Finished,
    Busy,
}

/// Input to [`create_run`].
pub struct NewRun<'a> {
    pub org_id: &'a str,
    pub run_id: &'a str,
    pub kind: &'a str,
    pub name: &'a str,
    pub definition_digest: &'a str,
    pub definition: &'a str,
    pub inputs_text: &'a str,
    pub inputs_sha256: &'a str,
    pub task_id: Option<i64>,
    pub owner: &'a str,
    pub owner_profile: &'a str,
}

/// Input to [`begin_step_attempt`] (write-ahead Tx 1).
pub struct BeginAttempt<'a> {
    pub org_id: &'a str,
    pub run_id: &'a str,
    pub lease_token: &'a str,
    pub lease_expires_at: &'a str,
    pub step_name: &'a str,
    pub iteration: i64,
    pub tool: &'a str,
    pub idempotency_key: Option<&'a str>,
    pub args_digest: &'a str,
    /// When Case A replays an open `'started'` or `'indeterminate'` attempt,
    /// transition that prior attempt to `'superseded'` in the same transaction.
    pub supersede_attempt_id: Option<i64>,
}

/// Input to [`settle_step`] (lease-fenced Tx 2).
pub struct SettleStep<'a> {
    pub org_id: &'a str,
    pub run_id: &'a str,
    pub lease_token: &'a str,
    pub lease_expires_at: &'a str,
    pub next_step: i64,
    pub step_index: i64,
    pub step_name: &'a str,
    pub iteration: i64,
    pub tool: Option<&'a str>,
    pub status: &'a str,
    pub attempts: i64,
    pub output: Option<&'a str>,
    pub output_digest: Option<&'a str>,
    pub error: Option<&'a str>,
    pub approval_id: Option<i64>,
    pub attempt_id: Option<i64>,
    pub originator: &'a str,
}

/// Input to [`mark_attempt_outcome_unknown`].
pub struct MarkOutcomeUnknown<'a> {
    pub org_id: &'a str,
    pub run_id: &'a str,
    pub lease_token: &'a str,
    pub lease_expires_at: &'a str,
    pub next_step: i64,
    pub step_index: i64,
    pub step_name: &'a str,
    pub iteration: i64,
    pub tool: &'a str,
    pub attempts: i64,
    pub attempt_id: i64,
    pub error: &'a str,
    pub originator: &'a str,
}

/// Input to [`record_skip`] (lease-fenced C3c skip persistence).
pub struct RecordSkip<'a> {
    pub org_id: &'a str,
    pub run_id: &'a str,
    pub lease_token: &'a str,
    pub lease_expires_at: &'a str,
    pub step_name: &'a str,
    pub iteration: i64,
    pub reason: &'a str,
    pub originator: &'a str,
}

/// Input to [`finish_run`].
pub struct FinishRun<'a> {
    pub org_id: &'a str,
    pub run_id: &'a str,
    pub lease_token: &'a str,
    pub status: &'a str,
    pub error: Option<&'a str>,
    pub originator: &'a str,
}

/// Input to [`reconcile_step_attempt`].
pub struct ReconcileInput<'a> {
    pub org_id: &'a str,
    pub run_id: &'a str,
    pub step_name: &'a str,
    pub iteration: i64,
    pub step_index: i64,
    pub outcome: &'a str,
    pub note: &'a str,
    pub output: Option<&'a str>,
    pub output_digest: Option<&'a str>,
    pub reconciled_by: &'a str,
    pub reconciled_by_kind: Option<&'a str>,
    pub reconciled_by_id: Option<&'a str>,
}

/// Committed result of [`reconcile_step_attempt`].
#[derive(Debug, Clone)]
pub struct ReconcileResult {
    pub run_id: String,
    pub step_name: String,
    pub iteration: i64,
    pub attempt: i64,
    pub previous_status: String,
    pub outcome: String,
    pub checkpoint_seq: Option<i64>,
}

/// Compare lease expiry against `now` by parsed instant (falling back to
/// lexicographical comparison if either timestamp does not parse).
pub fn lease_is_live(lease_token: Option<&str>, lease_expires_at: Option<&str>, now: &str) -> bool {
    if lease_token.is_none() {
        return false;
    }
    let Some(exp) = lease_expires_at else {
        return false;
    };
    match (exp.parse::<jiff::Timestamp>(), now.parse::<jiff::Timestamp>()) {
        (Ok(e), Ok(n)) => e > n,
        _ => exp > now,
    }
}

fn append_workflow_event(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    channel: &str,
    payload: Value,
    originator: &str,
) -> UaResult<()> {
    ledger::append(tx, EventInput::new(org_id, channel, payload).by(originator))?;
    Ok(())
}

/// Refuse an organization `orgs` does not hold or holds as suspended, before anything is written.
pub fn require_org(conn: &Connection, org_id: &str) -> UaResult<()> {
    crate::org::require_active_org(conn, org_id, "no workflow run was recorded")
}

/// Load a workflow run of `org_id` by id; another organization's run answers as
/// a missing one.
pub fn load_run(conn: &Connection, org_id: &str, run_id: &str) -> UaResult<Option<RunRow>> {
    Ok(conn
        .query_row(
            "SELECT run_id, kind, name, definition_digest, definition, inputs, task_id, owner, owner_id, \
             owner_profile, status, lease_token, lease_expires_at, org_id \
             FROM workflow_runs WHERE run_id = ?1 AND org_id = ?2",
            params![run_id, org_id],
            |r| {
                let inputs: String = r.get(5)?;
                Ok(RunRow {
                    run_id: r.get(0)?,
                    kind: r.get(1)?,
                    name: r.get(2)?,
                    definition_digest: r.get(3)?,
                    definition: r.get(4)?,
                    inputs: serde_json::from_str(&inputs).unwrap_or_default(),
                    task_id: r.get(6)?,
                    owner: r.get(7)?,
                    owner_id: r.get(8)?,
                    owner_profile: r.get(9)?,
                    status: r.get(10)?,
                    lease_token: r.get(11)?,
                    lease_expires_at: r.get(12)?,
                    org_id: r.get(13)?,
                })
            },
        )
        .optional()?)
}

/// Insert a new workflow run and emit `agent.workflow.started` in the run's
/// organization ledger partition.
pub fn create_run(tx: &mut WriteTx<'_>, run: &NewRun<'_>) -> UaResult<()> {
    require_org(tx, run.org_id)?;
    let now = ua_core::time::now();
    tx.execute(
        "INSERT INTO workflow_runs (org_id, run_id, kind, name, definition_digest, definition, inputs, \
         task_id, owner, owner_profile, status, next_step, created_at, updated_at) \
         VALUES (?11, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, 'running', 0, ?10, ?10)",
        params![
            run.run_id,
            run.kind,
            run.name,
            run.definition_digest,
            run.definition,
            run.inputs_text,
            run.task_id,
            run.owner,
            run.owner_profile,
            now,
            run.org_id,
        ],
    )?;
    append_workflow_event(
        tx,
        run.org_id,
        "agent.workflow.started",
        json!({
            "run_id": run.run_id,
            "kind": run.kind,
            "workflow": run.name,
            "task_id": run.task_id,
            "definition_digest": run.definition_digest,
            "inputs_sha256": run.inputs_sha256,
        }),
        run.owner,
    )?;
    Ok(())
}

/// Acquire the exclusive lease on `run_id` inside `org_id`.
pub fn acquire_lease(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    run_id: &str,
    lease_token: &str,
    lease_expires_at: &str,
) -> UaResult<AcquireLease> {
    require_org(tx, org_id)?;
    let (status, lease, expires): (String, Option<String>, Option<String>) = tx.query_row(
        "SELECT status, lease_token, lease_expires_at FROM workflow_runs WHERE run_id = ?1 AND org_id = ?2",
        params![run_id, org_id],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
    )?;
    if status == "done" {
        return Ok(AcquireLease::Finished);
    }
    let now = ua_core::time::now();
    if lease_is_live(lease.as_deref(), expires.as_deref(), &now) {
        return Ok(AcquireLease::Busy);
    }
    tx.execute(
        "UPDATE workflow_runs SET lease_token = ?2, lease_expires_at = ?3, status = 'running', \
         error = NULL, updated_at = ?4 WHERE run_id = ?1 AND org_id = ?5",
        params![run_id, lease_token, lease_expires_at, now, org_id],
    )?;
    Ok(AcquireLease::Held)
}

/// Best-effort lease release after an internal execution error.
pub fn release_lease_on_error(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    run_id: &str,
    lease_token: &str,
    error: &str,
) -> UaResult<()> {
    tx.execute(
        "UPDATE workflow_runs SET status = 'failed', error = ?3, lease_token = NULL, \
         lease_expires_at = NULL, updated_at = ?4 WHERE run_id = ?1 AND lease_token = ?2 \
         AND org_id = ?5",
        params![run_id, lease_token, error, ua_core::time::now(), org_id],
    )?;
    Ok(())
}

/// The newest checkpoint of each step (for `iteration = 0`).
pub fn latest_checkpoints(
    conn: &Connection,
    org_id: &str,
    run_id: &str,
) -> UaResult<BTreeMap<String, CheckpointRow>> {
    let mut out = BTreeMap::new();
    for ((name, iter), cp) in latest_checkpoints_by_iter(conn, org_id, run_id)? {
        if iter == 0 {
            out.insert(name, cp);
        }
    }
    Ok(out)
}

/// The newest checkpoint of each logical step instance `(step_name, iteration)`.
pub fn latest_checkpoints_by_iter(
    conn: &Connection,
    org_id: &str,
    run_id: &str,
) -> UaResult<BTreeMap<(String, i64), CheckpointRow>> {
    let mut stmt = conn.prepare(
        "SELECT seq, step_index, step_name, iteration, tool, status, attempts, output, output_digest, \
         error, approval_id \
         FROM workflow_checkpoints WHERE run_id = ?1 AND org_id = ?2 ORDER BY seq",
    )?;
    let rows = stmt.query_map(params![run_id, org_id], |r| {
        let output: Option<String> = r.get(7)?;
        Ok(CheckpointRow {
            seq: r.get(0)?,
            step_index: r.get(1)?,
            step_name: r.get(2)?,
            iteration: r.get(3)?,
            tool: r.get(4)?,
            status: r.get(5)?,
            attempts: r.get(6)?,
            output: output.and_then(|o| serde_json::from_str(&o).ok()),
            output_digest: r.get(8)?,
            error: r.get(9)?,
            approval_id: r.get(10)?,
        })
    })?;
    let mut out = BTreeMap::new();
    for cp in rows {
        let cp = cp?;
        out.insert((cp.step_name.clone(), cp.iteration), cp);
    }
    Ok(out)
}

/// Cumulative UTF-8 byte length of stored checkpoint outputs across `run_id`
/// inside `org_id` (enforces `MAX_RUN_OUTPUT_BYTES`, `docs/workflow-graph.md` §5b).
pub fn run_output_bytes(conn: &Connection, org_id: &str, run_id: &str) -> UaResult<usize> {
    let total: i64 = conn.query_row(
        "SELECT COALESCE(SUM(LENGTH(CAST(output AS BLOB))), 0) \
         FROM workflow_checkpoints WHERE org_id = ?1 AND run_id = ?2 AND output IS NOT NULL",
        params![org_id, run_id],
        |r| r.get(0),
    )?;
    Ok(usize::try_from(total.max(0)).unwrap_or(usize::MAX))
}

fn map_attempt(r: &rusqlite::Row<'_>) -> rusqlite::Result<AttemptRow> {
    Ok(AttemptRow {
        id: r.get(0)?,
        org_id: r.get(1)?,
        run_id: r.get(2)?,
        step_name: r.get(3)?,
        iteration: r.get(4)?,
        attempt: r.get(5)?,
        tool: r.get(6)?,
        state_changing: r.get::<_, i64>(7)? != 0,
        lease_token: r.get(8)?,
        idempotency_key: r.get(9)?,
        args_digest: r.get(10)?,
        status: r.get(11)?,
        checkpoint_seq: r.get(12)?,
        reconciled_outcome: r.get(13)?,
        reconciled_by: r.get(14)?,
        reconciled_by_kind: r.get(15)?,
        reconciled_by_id: r.get(16)?,
        reconciled_note: r.get(17)?,
        started_at: r.get(18)?,
        settled_at: r.get(19)?,
    })
}

const ATTEMPT_COLS: &str = "id, org_id, run_id, step_name, iteration, attempt, tool, state_changing, \
    lease_token, idempotency_key, args_digest, status, checkpoint_seq, reconciled_outcome, \
    reconciled_by, reconciled_by_kind, reconciled_by_id, reconciled_note, started_at, settled_at";

/// The open (`started`, `outcome_unknown`, or `indeterminate`) attempt for
/// `(org_id, run_id, step_name, iteration)`, if any. At most one exists by
/// `idx_workflow_step_attempts_one_open`.
pub fn open_attempt(
    conn: &Connection,
    org_id: &str,
    run_id: &str,
    step_name: &str,
    iteration: i64,
) -> UaResult<Option<AttemptRow>> {
    let sql = format!(
        "SELECT {ATTEMPT_COLS} FROM workflow_step_attempts \
         WHERE org_id = ?1 AND run_id = ?2 AND step_name = ?3 AND iteration = ?4 \
           AND status IN ('started', 'outcome_unknown', 'indeterminate')"
    );
    Ok(conn.query_row(&sql, params![org_id, run_id, step_name, iteration], map_attempt).optional()?)
}

/// All open (`started`, `outcome_unknown`, or `indeterminate`) attempts for
/// `(org_id, run_id, step_name)` across all iterations, ordered by iteration.
pub fn open_attempts_for_step(
    conn: &Connection,
    org_id: &str,
    run_id: &str,
    step_name: &str,
) -> UaResult<Vec<AttemptRow>> {
    let sql = format!(
        "SELECT {ATTEMPT_COLS} FROM workflow_step_attempts \
         WHERE org_id = ?1 AND run_id = ?2 AND step_name = ?3 \
           AND status IN ('started', 'outcome_unknown', 'indeterminate') \
         ORDER BY iteration, attempt"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows = stmt.query_map(params![org_id, run_id, step_name], map_attempt)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row?);
    }
    Ok(out)
}

/// Step instances `(step_name, iteration)` whose latest attempt was explicitly
/// reconciled as `failed` (terminal for the run, never retried on resume),
/// mapped to their reconciled note.
pub fn reconciled_failed_instances(
    conn: &Connection,
    org_id: &str,
    run_id: &str,
) -> UaResult<BTreeMap<(String, i64), String>> {
    let mut stmt = conn.prepare(
        "SELECT a.step_name, a.iteration, COALESCE(a.reconciled_note, 'reconciled as failed') \
         FROM workflow_step_attempts a \
         WHERE a.org_id = ?1 AND a.run_id = ?2 \
           AND a.attempt = ( \
               SELECT MAX(b.attempt) FROM workflow_step_attempts b \
               WHERE b.org_id = a.org_id AND b.run_id = a.run_id \
                 AND b.step_name = a.step_name AND b.iteration = a.iteration \
           ) \
           AND a.status = 'reconciled' AND a.reconciled_outcome = 'failed'",
    )?;
    let rows = stmt.query_map(params![org_id, run_id], |r| {
        Ok(((r.get::<_, String>(0)?, r.get::<_, i64>(1)?), r.get::<_, String>(2)?))
    })?;
    let mut out = BTreeMap::new();
    for row in rows {
        let (key, note) = row?;
        out.insert(key, note);
    }
    Ok(out)
}

/// Steps (`iteration = 0`) whose latest attempt was explicitly reconciled as
/// `failed` (terminal for the run, never retried on resume), mapped to their
/// reconciled note.
pub fn reconciled_failed_steps(
    conn: &Connection,
    org_id: &str,
    run_id: &str,
) -> UaResult<BTreeMap<String, String>> {
    Ok(reconciled_failed_instances(conn, org_id, run_id)?
        .into_iter()
        .filter(|((_, iter), _)| *iter == 0)
        .map(|((step, _), note)| (step, note))
        .collect())
}

/// All persisted skips for `(org_id, run_id)`, keyed by `(step_name, iteration)`.
pub fn list_skips(
    conn: &Connection,
    org_id: &str,
    run_id: &str,
) -> UaResult<BTreeMap<(String, i64), SkipRow>> {
    let mut stmt = conn.prepare(
        "SELECT step_name, iteration, reason, created_at \
         FROM workflow_node_skips WHERE org_id = ?1 AND run_id = ?2 \
         ORDER BY step_name, iteration",
    )?;
    let rows = stmt.query_map(params![org_id, run_id], |r| {
        Ok(SkipRow { step_name: r.get(0)?, iteration: r.get(1)?, reason: r.get(2)?, created_at: r.get(3)? })
    })?;
    let mut out = BTreeMap::new();
    for row in rows {
        let sk = row?;
        out.insert((sk.step_name.clone(), sk.iteration), sk);
    }
    Ok(out)
}

/// Lease-fenced skip persistence: renew the lease, insert into
/// `workflow_node_skips` (`OR IGNORE` for idempotency), and emit
/// `agent.workflow.step_skipped` in the run's organization ledger partition
/// when a new row is inserted. Returns `Ok(false)` when the lease was lost
/// without writing any skip row (L30).
pub fn record_skip(tx: &mut WriteTx<'_>, s: &RecordSkip<'_>) -> UaResult<bool> {
    let now = ua_core::time::now();
    let held = tx.execute(
        "UPDATE workflow_runs SET updated_at = ?3, lease_expires_at = ?4 \
         WHERE run_id = ?1 AND lease_token = ?2 AND org_id = ?5",
        params![s.run_id, s.lease_token, now, s.lease_expires_at, s.org_id],
    )?;
    if held == 0 {
        return Ok(false);
    }
    let inserted = tx.execute(
        "INSERT OR IGNORE INTO workflow_node_skips \
         (run_id, org_id, step_name, iteration, reason, created_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![s.run_id, s.org_id, s.step_name, s.iteration, s.reason, now],
    )?;
    if inserted > 0 {
        append_workflow_event(
            tx,
            s.org_id,
            "agent.workflow.step_skipped",
            json!({
                "run_id": s.run_id,
                "step": s.step_name,
                "iteration": s.iteration,
                "reason": s.reason,
            }),
            s.originator,
        )?;
    }
    Ok(true)
}

/// Whether any direct dependent in `dependents` already has a persisted
/// `need_failed`/`need_skipped`/`condition` skip row, a checkpoint, or an
/// attempt row in this run (making the upstream step's failure terminal for
/// the run per §4 & §5c).
pub fn has_downstream_skip_or_compensating(
    conn: &Connection,
    org_id: &str,
    run_id: &str,
    dependents: &[String],
) -> UaResult<bool> {
    for dep in dependents {
        let skipped: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM workflow_node_skips \
                 WHERE org_id = ?1 AND run_id = ?2 AND step_name = ?3 \
                   AND reason IN ('need_failed', 'need_skipped', 'condition') LIMIT 1",
                params![org_id, run_id, dep],
                |r| r.get(0),
            )
            .optional()?;
        if skipped.is_some() {
            return Ok(true);
        }
        let ran: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM workflow_checkpoints \
                 WHERE org_id = ?1 AND run_id = ?2 AND step_name = ?3 LIMIT 1",
                params![org_id, run_id, dep],
                |r| r.get(0),
            )
            .optional()?;
        if ran.is_some() {
            return Ok(true);
        }
        let attempted: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM workflow_step_attempts \
                 WHERE org_id = ?1 AND run_id = ?2 AND step_name = ?3 LIMIT 1",
                params![org_id, run_id, dep],
                |r| r.get(0),
            )
            .optional()?;
        if attempted.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Write-ahead Tx 1 for a state-changing step: verify lease, optionally
/// supersede a prior Case A open attempt, and insert a `'started'` row into
/// `workflow_step_attempts`. Returns `Ok(None)` when the lease was lost (L30).
pub fn begin_step_attempt(tx: &mut WriteTx<'_>, a: &BeginAttempt<'_>) -> UaResult<Option<i64>> {
    require_org(tx, a.org_id)?;
    let now = ua_core::time::now();
    let held = tx.execute(
        "UPDATE workflow_runs SET updated_at = ?3, lease_expires_at = ?4 \
         WHERE run_id = ?1 AND lease_token = ?2 AND org_id = ?5",
        params![a.run_id, a.lease_token, now, a.lease_expires_at, a.org_id],
    )?;
    if held == 0 {
        return Ok(None);
    }
    if let Some(prev_id) = a.supersede_attempt_id {
        let updated = tx.execute(
            "UPDATE workflow_step_attempts SET status = 'superseded', settled_at = ?1 \
             WHERE id = ?2 AND org_id = ?3 AND run_id = ?4 \
               AND status IN ('started', 'indeterminate')",
            params![now, prev_id, a.org_id, a.run_id],
        )?;
        if updated == 0 {
            return Err(UaError::conflict(
                "prior workflow step attempt changed state before replay could supersede it",
            ));
        }
    }
    let next_attempt: i64 = tx.query_row(
        "SELECT COALESCE(MAX(attempt), 0) + 1 FROM workflow_step_attempts \
         WHERE org_id = ?1 AND run_id = ?2 AND step_name = ?3 AND iteration = ?4",
        params![a.org_id, a.run_id, a.step_name, a.iteration],
        |r| r.get(0),
    )?;
    tx.execute(
        "INSERT INTO workflow_step_attempts \
         (org_id, run_id, step_name, iteration, attempt, tool, state_changing, lease_token, \
          idempotency_key, args_digest, status, started_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, 1, ?7, ?8, ?9, 'started', ?10)",
        params![
            a.org_id,
            a.run_id,
            a.step_name,
            a.iteration,
            next_attempt,
            a.tool,
            a.lease_token,
            a.idempotency_key,
            a.args_digest,
            now,
        ],
    )?;
    Ok(Some(tx.last_insert_rowid()))
}

/// Lease-fenced Tx 2: renew the lease, record the checkpoint (and settle any
/// write-ahead attempt row), and append `agent.workflow.step` in the run's
/// organization ledger partition. Returns `Ok(false)` when the lease was lost
/// without writing any checkpoint row (L30).
pub fn settle_step(tx: &mut WriteTx<'_>, s: &SettleStep<'_>) -> UaResult<bool> {
    let now = ua_core::time::now();
    let n = tx.execute(
        "UPDATE workflow_runs SET updated_at = ?3, lease_expires_at = ?4, next_step = ?5 \
         WHERE run_id = ?1 AND lease_token = ?2 AND org_id = ?6",
        params![s.run_id, s.lease_token, now, s.lease_expires_at, s.next_step, s.org_id],
    )?;
    if n == 0 {
        return Ok(false);
    }
    let seq: i64 = tx.query_row(
        "SELECT COALESCE(MAX(seq), 0) + 1 FROM workflow_checkpoints WHERE run_id = ?1 AND org_id = ?2",
        params![s.run_id, s.org_id],
        |r| r.get(0),
    )?;
    tx.execute(
        "INSERT INTO workflow_checkpoints (org_id, run_id, seq, step_index, step_name, iteration, tool, \
         status, attempts, output, output_digest, error, approval_id, created_at) \
         VALUES (?14, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)",
        params![
            s.run_id,
            seq,
            s.step_index,
            s.step_name,
            s.iteration,
            s.tool,
            s.status,
            s.attempts,
            s.output,
            s.output_digest,
            s.error,
            s.approval_id,
            now,
            s.org_id,
        ],
    )?;
    if let Some(attempt_id) = s.attempt_id {
        tx.execute(
            "UPDATE workflow_step_attempts SET status = ?1, checkpoint_seq = ?2, settled_at = ?3 \
             WHERE id = ?4 AND org_id = ?5 AND run_id = ?6",
            params![s.status, seq, now, attempt_id, s.org_id, s.run_id],
        )?;
    }
    append_workflow_event(
        tx,
        s.org_id,
        "agent.workflow.step",
        json!({
            "run_id": s.run_id,
            "step": s.step_name,
            "iteration": s.iteration,
            "tool": s.tool,
            "status": s.status,
            "attempts": s.attempts,
            "output_digest": s.output_digest,
            "approval_id": s.approval_id,
        }),
        s.originator,
    )?;
    Ok(true)
}

/// Lease-fenced Case B transition on resume: move an unsettled `'started'`
/// attempt to `'outcome_unknown'`, write an `'indeterminate'` checkpoint, and
/// append `agent.workflow.step` in the run's organization ledger partition.
/// Returns `Ok(false)` if the lease was lost (L30).
pub fn mark_attempt_outcome_unknown(tx: &mut WriteTx<'_>, m: &MarkOutcomeUnknown<'_>) -> UaResult<bool> {
    let now = ua_core::time::now();
    let n = tx.execute(
        "UPDATE workflow_runs SET updated_at = ?3, lease_expires_at = ?4, next_step = ?5 \
         WHERE run_id = ?1 AND lease_token = ?2 AND org_id = ?6",
        params![m.run_id, m.lease_token, now, m.lease_expires_at, m.next_step, m.org_id],
    )?;
    if n == 0 {
        return Ok(false);
    }
    let seq: i64 = tx.query_row(
        "SELECT COALESCE(MAX(seq), 0) + 1 FROM workflow_checkpoints WHERE run_id = ?1 AND org_id = ?2",
        params![m.run_id, m.org_id],
        |r| r.get(0),
    )?;
    tx.execute(
        "INSERT INTO workflow_checkpoints (org_id, run_id, seq, step_index, step_name, iteration, tool, \
         status, attempts, output, output_digest, error, approval_id, created_at) \
         VALUES (?10, ?1, ?2, ?3, ?4, ?5, ?6, 'indeterminate', ?7, NULL, NULL, ?8, NULL, ?9)",
        params![
            m.run_id,
            seq,
            m.step_index,
            m.step_name,
            m.iteration,
            m.tool,
            m.attempts,
            m.error,
            now,
            m.org_id,
        ],
    )?;
    tx.execute(
        "UPDATE workflow_step_attempts SET status = 'outcome_unknown', checkpoint_seq = ?1 \
         WHERE id = ?2 AND org_id = ?3 AND run_id = ?4 AND status = 'started'",
        params![seq, m.attempt_id, m.org_id, m.run_id],
    )?;
    append_workflow_event(
        tx,
        m.org_id,
        "agent.workflow.step",
        json!({
            "run_id": m.run_id,
            "step": m.step_name,
            "iteration": m.iteration,
            "tool": m.tool,
            "status": "indeterminate",
            "code": "step_outcome_unknown",
            "attempts": m.attempts,
            "output_digest": Value::Null,
            "approval_id": Value::Null,
        }),
        m.originator,
    )?;
    Ok(true)
}

/// Outcome of [`cancel_run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelWorkflowOutcome {
    /// Active (`running` or `pending-approval`) run transitioned to `failed`
    /// with its lease cleared and `agent.workflow.finished` ledgered.
    Cancelled,
    /// Run had already reached a terminal status (`done`, `failed`, `denied`,
    /// or `indeterminate`) and was not modified.
    AlreadyTerminal(String),
    /// No such run exists in `org_id`.
    NotFound,
}

/// Cancel an active (`running` or `pending-approval`) workflow run in `org_id`,
/// clearing any live lease so no in-flight executor can settle further steps,
/// and appending `agent.workflow.finished` in the run's organization ledger.
pub fn cancel_run(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    run_id: &str,
    originator: &str,
    reason: &str,
) -> UaResult<CancelWorkflowOutcome> {
    require_org(tx, org_id)?;
    let Some(run) = load_run(tx, org_id, run_id)? else {
        return Ok(CancelWorkflowOutcome::NotFound);
    };
    if !matches!(run.status.as_str(), "running" | "pending-approval") {
        return Ok(CancelWorkflowOutcome::AlreadyTerminal(run.status));
    }
    let now = ua_core::time::now();
    let updated = tx.execute(
        "UPDATE workflow_runs \
         SET status = 'failed', error = ?3, lease_token = NULL, lease_expires_at = NULL, updated_at = ?4 \
         WHERE run_id = ?1 AND org_id = ?2 AND status IN ('running', 'pending-approval')",
        params![run_id, org_id, reason, now],
    )?;
    if updated == 0 {
        let current = load_run(tx, org_id, run_id)?.map(|r| r.status).unwrap_or_else(|| "failed".into());
        return Ok(CancelWorkflowOutcome::AlreadyTerminal(current));
    }
    append_workflow_event(
        tx,
        org_id,
        "agent.workflow.finished",
        json!({
            "run_id": run_id,
            "status": "failed",
            "cancelled": true,
            "reason": reason,
        }),
        originator,
    )?;
    Ok(CancelWorkflowOutcome::Cancelled)
}

/// Release the lease, record the run's terminal/paused status, and append
/// `agent.workflow.finished` in the run's organization ledger partition.
pub fn finish_run(tx: &mut WriteTx<'_>, f: &FinishRun<'_>) -> UaResult<bool> {
    let now = ua_core::time::now();
    let n = tx.execute(
        "UPDATE workflow_runs SET status = ?3, error = ?4, lease_token = NULL, lease_expires_at = NULL, \
         updated_at = ?5, completed_at = CASE WHEN ?3 = 'done' THEN ?5 ELSE completed_at END \
         WHERE run_id = ?1 AND lease_token = ?2 AND org_id = ?6",
        params![f.run_id, f.lease_token, f.status, f.error, now, f.org_id],
    )?;
    if n == 0 {
        return Ok(false);
    }
    append_workflow_event(
        tx,
        f.org_id,
        "agent.workflow.finished",
        json!({ "run_id": f.run_id, "status": f.status }),
        f.originator,
    )?;
    Ok(true)
}

/// Atomically reconcile an open (`started`, `outcome_unknown`, or
/// `indeterminate`) step attempt (`workflow_step_reconcile`, §5c).
///
/// The caller must already have verified authorization, live-lease absence,
/// and terminal-failure precedence inside this same `WriteTx`.
pub fn reconcile_step_attempt(
    tx: &mut WriteTx<'_>,
    attempt: &AttemptRow,
    input: &ReconcileInput<'_>,
) -> UaResult<ReconcileResult> {
    require_org(tx, input.org_id)?;
    let now = ua_core::time::now();
    tx.execute(
        "UPDATE workflow_runs \
         SET lease_token = NULL, lease_expires_at = NULL, \
             status = CASE WHEN status = 'running' THEN 'indeterminate' ELSE status END, \
             updated_at = ?1 \
         WHERE run_id = ?2 AND org_id = ?3",
        params![now, input.run_id, input.org_id],
    )?;

    let checkpoint_seq = match input.outcome {
        "done" | "failed" => {
            let seq: i64 = tx.query_row(
                "SELECT COALESCE(MAX(seq), 0) + 1 FROM workflow_checkpoints WHERE run_id = ?1 AND org_id = ?2",
                params![input.run_id, input.org_id],
                |r| r.get(0),
            )?;
            let error = (input.outcome == "failed").then_some(input.note);
            tx.execute(
                "INSERT INTO workflow_checkpoints (org_id, run_id, seq, step_index, step_name, iteration, \
                 tool, status, attempts, output, output_digest, error, approval_id, created_at) \
                 VALUES (?13, ?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, NULL, ?12)",
                params![
                    input.run_id,
                    seq,
                    input.step_index,
                    input.step_name,
                    input.iteration,
                    attempt.tool,
                    input.outcome,
                    attempt.attempt,
                    input.output,
                    input.output_digest,
                    error,
                    now,
                    input.org_id,
                ],
            )?;
            Some(seq)
        }
        "not_run" => None,
        other => {
            return Err(UaError::invalid(format!(
                "outcome must be \"done\", \"failed\", or \"not_run\", got {other:?}"
            )));
        }
    };

    let updated = tx.execute(
        "UPDATE workflow_step_attempts \
         SET status = 'reconciled', checkpoint_seq = ?1, reconciled_outcome = ?2, \
             reconciled_by = ?3, reconciled_by_kind = ?4, reconciled_by_id = ?5, \
             reconciled_note = ?6, settled_at = ?7 \
         WHERE id = ?8 AND org_id = ?9 AND run_id = ?10 \
           AND status IN ('started', 'outcome_unknown', 'indeterminate')",
        params![
            checkpoint_seq,
            input.outcome,
            input.reconciled_by,
            input.reconciled_by_kind,
            input.reconciled_by_id,
            input.note,
            now,
            attempt.id,
            input.org_id,
            input.run_id,
        ],
    )?;
    if updated == 0 {
        return Err(UaError::conflict_code(
            "not_reconcilable",
            "workflow step attempt is no longer in an open reconcilable state",
        ));
    }

    append_workflow_event(
        tx,
        input.org_id,
        "agent.workflow.step_reconciled",
        json!({
            "run_id": input.run_id,
            "step": input.step_name,
            "iteration": input.iteration,
            "attempt": attempt.attempt,
            "previous_status": attempt.status,
            "outcome": input.outcome,
            "note": input.note,
            "checkpoint_seq": checkpoint_seq,
            "reconciled_by": input.reconciled_by,
            "reconciled_by_kind": input.reconciled_by_kind,
            "reconciled_by_id": input.reconciled_by_id,
        }),
        input.reconciled_by,
    )?;

    Ok(ReconcileResult {
        run_id: input.run_id.to_string(),
        step_name: input.step_name.to_string(),
        iteration: input.iteration,
        attempt: attempt.attempt,
        previous_status: attempt.status.clone(),
        outcome: input.outcome.to_string(),
        checkpoint_seq,
    })
}
