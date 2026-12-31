//! Dispatch: a task handed to an agent harness (a CLI coding agent run as a
//! child process), tracked as a run with a lease and a fence, and reported
//! back.
//!
//! Tools: `dispatch_task` (always gated), `dispatch_report_self`,
//! `dispatch_cancel`, `dispatch_resume` (always gated),
//! `dispatch_retry_cancellation`, `dispatch_confirm_cancellation`,
//! `dispatch_delivery_receipt` and `dispatch_delivery_receipts_list`.
//!
//! Every run state change goes through [`transition`], which checks the edge
//! against [`states::legal`] and writes it as a compare-and-swap on
//! `(run_id, state, fence, termination_outcome)`. The fence is the run's
//! generation: it starts at 1 and grows on every resume, so a report or a
//! supervisor from an earlier attempt can never move the current one.
//!
//! Cancellation keeps three claims apart, as in the original hub: intent
//! recorded (`termination_outcome = 'requested'`), a stop attempted, and
//! cessation confirmed (`confirmed`) or not (`unknown`). A run whose
//! cessation is not confirmed keeps its task's live slot and cannot be
//! resumed until an operator retries or confirms the cancellation.

pub mod credential;
pub mod executor;
pub mod halt;
mod procinfo;
pub mod reaper;
pub mod states;
mod tools;

use rusqlite::types::Value as Sql;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use ua_core::{UaError, UaResult};
use ua_org::authz::{Authority, Authz};
use ua_store::{SchemaPart, WriteTx};

pub use reaper::{reap_expired_leases, spawn_reaper, startup_sweep};
pub(crate) use tools::{
    NODE_PROMPT_MAX_NOTES_CHARS, StartInput, TaskArgs, cancel_run, node_prompt_text, node_route,
    request_cancellation_in_tx, resolve_start, stop_runs_of_suspended_org, validate_safe_posix_path,
};

use crate::registry::Registry;

pub const CHANNEL_TRANSITION: &str = "agent.dispatch.transition";

pub const SCHEMA: SchemaPart = SchemaPart {
    name: "dispatch.v1",
    sql: "
CREATE TABLE IF NOT EXISTS dispatch_runs (
    run_id TEXT PRIMARY KEY,
    task_id INTEGER NOT NULL REFERENCES tasks(id) ON DELETE CASCADE,
    delegation_id INTEGER,
    agent_label TEXT NOT NULL,
    harness TEXT,
    state TEXT NOT NULL CHECK (state IN (
        'claimed','launched','running','finished','failed','retryable',
        'blocked','denied','cancelled','expired')),
    actor TEXT NOT NULL,
    lease_owner TEXT,
    lease_expires_at TEXT,
    attempt INTEGER NOT NULL DEFAULT 1,
    fence INTEGER NOT NULL DEFAULT 1,
    failure_reason TEXT,
    failure_class TEXT,
    evidence_ref TEXT,
    termination_outcome TEXT CHECK (termination_outcome IS NULL
        OR termination_outcome IN ('requested','confirmed','unknown')),
    workdir TEXT,
    prompt TEXT,
    prompt_sha256 TEXT,
    pid INTEGER,
    log_path TEXT,
    exit_code INTEGER,
    exit_signal INTEGER,
    timed_out INTEGER NOT NULL DEFAULT 0,
    output_bytes INTEGER,
    output_truncated INTEGER NOT NULL DEFAULT 0,
    usage TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    started_at TEXT,
    ended_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_dispatch_runs_task ON dispatch_runs(task_id, created_at);
CREATE INDEX IF NOT EXISTS idx_dispatch_runs_state ON dispatch_runs(state);
-- One live slot per task: a live run, or a cancellation whose cessation is
-- not confirmed, holds it.
CREATE UNIQUE INDEX IF NOT EXISTS idx_dispatch_runs_live_task ON dispatch_runs(task_id)
    WHERE state IN ('claimed','launched','running')
       OR (state = 'cancelled' AND (termination_outcome IS NULL OR termination_outcome != 'confirmed'));

-- One row per recorded outcome of a run attempt: who reported what, with a
-- hash over the row so a receipt can be checked against its ledger event.
CREATE TABLE IF NOT EXISTS dispatch_receipts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL REFERENCES dispatch_runs(run_id) ON DELETE CASCADE,
    fence INTEGER NOT NULL,
    task_id INTEGER NOT NULL,
    agent_label TEXT NOT NULL,
    state TEXT NOT NULL,
    source TEXT NOT NULL,
    reported_by TEXT NOT NULL,
    evidence_ref TEXT,
    failure_reason TEXT,
    exit_code INTEGER,
    termination_outcome TEXT,
    event_ulid TEXT,
    receipt_hash TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_dispatch_receipts_run ON dispatch_receipts(run_id, id);
",
};

/// Process identity for orphan proof, who cancelled a run, and per-database
/// dispatch values.
///
/// `pgid` is the child's process group, `pid_start_time` its start time in
/// clock ticks since boot (`/proc/<pid>/stat` field 22, Linux only), and
/// `supervisor_pid` / `supervisor_start_time` the same for the hub process
/// that started it. Together they let a later hub process prove that a
/// still-running pid is the child it recorded (not a reused pid) and that
/// its supervisor is gone, before it signals the group.
pub const SCHEMA_V2: SchemaPart = SchemaPart {
    name: "dispatch.v2",
    sql: "
ALTER TABLE dispatch_runs ADD COLUMN pgid INTEGER;
ALTER TABLE dispatch_runs ADD COLUMN pid_start_time INTEGER;
ALTER TABLE dispatch_runs ADD COLUMN supervisor_pid INTEGER;
ALTER TABLE dispatch_runs ADD COLUMN supervisor_start_time INTEGER;
ALTER TABLE dispatch_runs ADD COLUMN cancelled_by TEXT;
-- Per-database values: `run_id_salt` makes derived run ids unique to this
-- database.
CREATE TABLE IF NOT EXISTS dispatch_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
",
};

/// The provider account a run's harness bills, recorded at dispatch so an
/// outcome can be observed against it.
pub const SCHEMA_V3: SchemaPart = SchemaPart {
    name: "dispatch.v3",
    sql: "
ALTER TABLE dispatch_runs ADD COLUMN provider_account TEXT;
CREATE INDEX IF NOT EXISTS idx_dispatch_runs_provider_account ON dispatch_runs(provider_account, created_at)
    WHERE provider_account IS NOT NULL;
",
};

pub fn schema_parts() -> Vec<SchemaPart> {
    vec![SCHEMA, SCHEMA_V2, SCHEMA_V3]
}

pub fn register(r: &mut Registry) {
    tools::register(r);
    halt::register(r);
}

// ---------------------------------------------------------------------------
// Runs
// ---------------------------------------------------------------------------

/// The fields of a run the state machine reads.
#[derive(Debug, Clone)]
pub(crate) struct Run {
    pub run_id: String,
    /// The run's organization: its task's, the dispatcher's.
    pub org_id: String,
    pub task_id: i64,
    pub agent_label: String,
    /// The run's agent id (`dispatch_runs.agent_id`, filled from the label
    /// when the run was written; slice I5b), `None` when not recorded.
    pub agent_id: Option<String>,
    pub harness: Option<String>,
    pub state: String,
    pub fence: i64,
    pub attempt: i64,
    pub termination_outcome: Option<String>,
    pub pid: Option<i64>,
    pub evidence_ref: Option<String>,
    pub failure_reason: Option<String>,
    pub failure_class: Option<String>,
    pub lease_expires_at: Option<String>,
    pub workdir: Option<String>,
    pub prompt: Option<String>,
    pub pgid: Option<i64>,
    pub pid_start_time: Option<i64>,
    pub supervisor_pid: Option<i64>,
    pub supervisor_start_time: Option<i64>,
}

const RUN_COLUMNS: &str = "run_id, task_id, agent_label, harness, state, fence, attempt, termination_outcome, \
                           pid, evidence_ref, failure_reason, failure_class, lease_expires_at, workdir, prompt, pgid, \
                           pid_start_time, supervisor_pid, supervisor_start_time, org_id, agent_id";

fn run_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Run> {
    Ok(Run {
        run_id: r.get(0)?,
        task_id: r.get(1)?,
        agent_label: r.get(2)?,
        harness: r.get(3)?,
        state: r.get(4)?,
        fence: r.get(5)?,
        attempt: r.get(6)?,
        termination_outcome: r.get(7)?,
        pid: r.get(8)?,
        evidence_ref: r.get(9)?,
        failure_reason: r.get(10)?,
        failure_class: r.get(11)?,
        lease_expires_at: r.get(12)?,
        workdir: r.get(13)?,
        prompt: r.get(14)?,
        pgid: r.get(15)?,
        pid_start_time: r.get(16)?,
        supervisor_pid: r.get(17)?,
        supervisor_start_time: r.get(18)?,
        org_id: r.get(19)?,
        agent_id: r.get(20)?,
    })
}

/// The run `run_id` of organization `org`. Another organization's run
/// answers exactly like a missing one.
pub(crate) fn load_run(conn: &Connection, org: &str, run_id: &str) -> UaResult<Option<Run>> {
    Ok(conn
        .query_row(
            &format!("SELECT {RUN_COLUMNS} FROM dispatch_runs WHERE run_id = ?1 AND org_id = ?2"),
            params![run_id, org],
            run_from_row,
        )
        .optional()?)
}

/// Runs matching `filter` in every organization: hub jobs only (the reaper,
/// the startup sweep), which act on each run in its own organization.
pub(crate) fn runs_where(conn: &Connection, filter: &str) -> UaResult<Vec<Run>> {
    let mut stmt = conn.prepare(&format!("SELECT {RUN_COLUMNS} FROM dispatch_runs WHERE {filter}"))?;
    let rows = stmt.query_map([], run_from_row)?.collect::<Result<_, _>>()?;
    Ok(rows)
}

/// The run row of organization `org` as a JSON object, without the prompt
/// text or the organization.
pub(crate) fn run_object(conn: &Connection, org: &str, run_id: &str) -> UaResult<Option<Map<String, Value>>> {
    let row = conn
        .query_row(
            "SELECT * FROM dispatch_runs WHERE run_id = ?1 AND org_id = ?2",
            params![run_id, org],
            crate::families::tasks::row_object,
        )
        .optional()?;
    Ok(row.map(|mut m| {
        m.remove("prompt");
        m.remove("org_id");
        crate::families::tasks::drop_reference_ids("dispatch_runs", &mut m);
        if let Some(Value::String(u)) = m.get("usage").cloned() {
            m.insert("usage".into(), serde_json::from_str(&u).unwrap_or(Value::String(u)));
        }
        m
    }))
}

/// The run that holds `task_id`'s live slot, if any. `org` is the task's
/// organization (a task's runs are all its own, `dispatch_runs_org_parent`).
pub(crate) fn live_run_for_task(conn: &Connection, org: &str, task_id: i64) -> UaResult<Option<String>> {
    Ok(conn
        .query_row(
            "SELECT run_id FROM dispatch_runs WHERE org_id = ?2 AND task_id = ?1 \
             AND (state IN ('claimed','launched','running') \
             OR (state = 'cancelled' AND (termination_outcome IS NULL OR termination_outcome != 'confirmed'))) \
             ORDER BY created_at DESC LIMIT 1",
            params![task_id, org],
            |r| r.get(0),
        )
        .optional()?)
}

/// Failure reason of a run whose lease lapsed while the hub could not tell
/// whether its process, or its node, had stopped.
pub(crate) const OUTCOME_UNKNOWN: &str = "lease_expired_outcome_unknown";

/// Whether `run` failed with an unknown outcome that nobody has resolved
/// since ([`confirm_stopped`]): its work may still be running.
pub(crate) fn outcome_unknown(run: &Run) -> bool {
    run.state == "failed"
        && run.failure_reason.as_deref() == Some(OUTCOME_UNKNOWN)
        && run.termination_outcome.as_deref() != Some("confirmed")
}

/// The node work item a routed run is bound to (`node:<node>:<item>`).
pub(crate) fn routed_item(run: &Run) -> Option<&str> {
    run.evidence_ref.as_deref()?.strip_prefix("node:")?.rsplit(':').next()
}

/// What to do about a run with an unknown outcome.
pub(crate) fn outcome_unknown_advice(run: &Run) -> String {
    match routed_item(run) {
        Some(item) => format!(
            "outcome_unknown: run {} lost its lease on its node and may still be running there. Check the node, \
             then the node's agent or an operator records what happened with \
             coordination_manage(action=\"node_item_reconcile\", item_id={item:?}). If the item is already \
             reconciled, an operator calls dispatch_confirm_cancellation on the run",
            run.run_id
        ),
        None => format!(
            "outcome_unknown: run {} lost its lease and its process may still be running. An operator calls \
             dispatch_retry_cancellation to stop it, or checks that it is gone and calls \
             dispatch_confirm_cancellation with a note",
            run.run_id
        ),
    }
}

/// What to do about an ended run whose recorded process still runs.
pub(crate) fn process_alive_advice(run: &Run) -> String {
    format!(
        "process_alive: run {} is {} but its process (pid {}) is still running. The hub that supervises it stops \
         it within two lease renewals; an operator can stop it now with dispatch_retry_cancellation",
        run.run_id,
        run.state,
        run.pid.map_or_else(|| "unknown".into(), |p| p.to_string())
    )
}

/// Why another process may still be working on `task_id` although no run
/// holds its live slot: an earlier run other than `except` whose outcome is
/// unknown, or that ended while its recorded process still runs. `None` when
/// a new attempt cannot overlap one.
pub(crate) fn unresolved_run_for_task(
    conn: &Connection,
    org: &str,
    task_id: i64,
    except: Option<&str>,
) -> UaResult<Option<String>> {
    for run_id in ua_store::dispatch_halt::ended_unconfirmed_run_ids(conn, org, task_id, except)? {
        let Some(run) = load_run(conn, org, &run_id)? else { continue };
        if outcome_unknown(&run) {
            return Ok(Some(outcome_unknown_advice(&run)));
        }
        if executor::recorded_process_alive(&run) {
            return Ok(Some(process_alive_advice(&run)));
        }
    }
    Ok(None)
}

/// Why the runs of `task_id` keep it from being dispatched: a live run (or
/// unconfirmed cancellation) holding its live slot, or an earlier ended run
/// whose outcome is unknown or whose recorded process still runs. `except_run`
/// skips that run id (for `dispatch_resume` and node-routed `dispatch_task`
/// inserting its own item).
pub(crate) fn task_runs_block(
    conn: &Connection,
    org: &str,
    task_id: i64,
    except_run: Option<&str>,
) -> UaResult<Option<String>> {
    if let Some(live) = live_run_for_task(conn, org, task_id)?
        && Some(live.as_str()) != except_run
    {
        return Ok(Some(format!("already_claimed: run {live} holds task {task_id}")));
    }
    unresolved_run_for_task(conn, org, task_id, except_run)
}

/// Refuse a task whose runs block it ([`task_runs_block`]).
pub(crate) fn check_task_runs_clear(
    conn: &Connection,
    org: &str,
    task_id: i64,
    except_run: Option<&str>,
) -> UaResult<()> {
    match task_runs_block(conn, org, task_id, except_run)? {
        Some(why) => Err(UaError::conflict(why)),
        None => Ok(()),
    }
}

/// Record that the work of an ended run has stopped, without changing its
/// state or failure reason: cessation `confirmed`, a ledger event and a
/// receipt. This is what lets the task be dispatched, or the run resumed,
/// after an unknown outcome.
pub(crate) fn confirm_stopped(
    tx: &mut WriteTx<'_>,
    run: &Run,
    actor: &str,
    source: &str,
    termination: &str,
    note: Option<&str>,
) -> UaResult<Value> {
    let seen = run.termination_outcome.as_deref();
    if !ua_store::dispatch_halt::confirm_run_stopped(
        tx,
        &run.org_id,
        &run.run_id,
        &run.state,
        run.fence,
        seen,
        &now(),
    )? {
        return Ok(refusal("state_race", &run.run_id, json!({ "state": run.state })));
    }
    let ulid = record_transition(
        tx,
        &run.org_id,
        &run.run_id,
        "cessation_confirmed",
        actor,
        json!({ "source": source, "termination": termination, "note": note }),
    )?;
    insert_receipt(tx, &run.org_id, &run.run_id, source, actor, ulid.as_deref())?;
    Ok(json!({
        "ok": true, "run_id": run.run_id, "state": run.state, "termination": termination,
        "cessation": "confirmed",
    }))
}

pub(crate) fn now() -> String {
    ua_core::time::now()
}

/// `now + seconds` in the storage form.
pub(crate) fn after_seconds(seconds: u64) -> String {
    let ts = jiff::Timestamp::now();
    let secs = i64::try_from(seconds).unwrap_or(i64::MAX / 2);
    let later = ts.checked_add(jiff::SignedDuration::from_secs(secs)).unwrap_or(ts);
    ua_core::time::format_ts(later)
}

/// A refusal reply: `{ok: false, reason, run_id, ...extra}`.
pub(crate) fn refusal(reason: &str, run_id: &str, extra: Value) -> Value {
    let mut out = json!({ "ok": false, "reason": reason, "run_id": run_id });
    if let (Some(o), Value::Object(e)) = (out.as_object_mut(), extra) {
        o.extend(e);
    }
    out
}

fn cap(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}

// ---------------------------------------------------------------------------
// Transitions
// ---------------------------------------------------------------------------

/// One guarded change to a run row.
pub(crate) struct Edge {
    /// Target state; `None` changes only columns (e.g. the cancel intent).
    pub to: Option<&'static str>,
    /// Column assignments (`column = value`). Column names are code constants.
    pub sets: Vec<(&'static str, Sql)>,
    /// Refuse while a cancellation is recorded on the row.
    pub require_unlocked: bool,
}

impl Edge {
    pub fn to(state: &'static str) -> Self {
        Self { to: Some(state), sets: Vec::new(), require_unlocked: true }
    }

    pub fn set(mut self, column: &'static str, value: impl Into<Sql>) -> Self {
        self.sets.push((column, value.into()));
        self
    }

    pub fn set_opt(self, column: &'static str, value: Option<String>) -> Self {
        match value {
            Some(v) => self.set(column, v),
            None => self,
        }
    }

    pub fn null(self, column: &'static str) -> Self {
        self.set(column, Sql::Null)
    }

    pub fn locked_ok(mut self) -> Self {
        self.require_unlocked = false;
        self
    }
}

/// Apply `edge` to `run` as a compare-and-swap. `Err(reason)` leaves the row
/// untouched: `invalid_transition`, `already_terminal`,
/// `cancellation_in_progress` or `state_race`.
pub(crate) fn transition(tx: &WriteTx<'_>, run: &Run, edge: Edge) -> UaResult<Result<(), &'static str>> {
    if let Some(to) = edge.to
        && !states::legal(&run.state, to)
    {
        return Ok(Err(if states::is_terminal(&run.state) {
            "already_terminal"
        } else {
            "invalid_transition"
        }));
    }
    if edge.require_unlocked && run.termination_outcome.is_some() {
        return Ok(Err("cancellation_in_progress"));
    }
    let mut sets = vec!["updated_at = ?".to_string()];
    let mut values: Vec<Sql> = vec![now().into()];
    if let Some(to) = edge.to {
        sets.push("state = ?".into());
        values.push(to.to_string().into());
    }
    for (col, v) in edge.sets {
        sets.push(format!("{col} = ?"));
        values.push(v);
    }
    let mut sql = format!(
        "UPDATE dispatch_runs SET {} WHERE run_id = ? AND org_id = ? AND state = ? AND fence = ?",
        sets.join(", ")
    );
    values.push(run.run_id.clone().into());
    values.push(run.org_id.clone().into());
    values.push(run.state.clone().into());
    values.push(run.fence.into());
    match &run.termination_outcome {
        None => sql.push_str(" AND termination_outcome IS NULL"),
        Some(t) => {
            sql.push_str(" AND termination_outcome = ?");
            values.push(t.clone().into());
        }
    }
    let n = tx.execute(&sql, rusqlite::params_from_iter(values))?;
    Ok(if n == 1 { Ok(()) } else { Err("state_race") })
}

/// Append an `agent.dispatch.transition` event for the run as it now is.
/// `label` is the state shown in the event (`resumed`, `cancel_requested`, ...).
///
/// `org` is the run's organization. Another organization's event keeps only
/// ids, states, fences and counts, under the `system` originator
/// (`node_queue::emit`): no agent, harness, actor, failure reason or
/// evidence reference (which can name a node).
pub(crate) fn record_transition(
    tx: &mut WriteTx<'_>,
    org: &str,
    run_id: &str,
    label: &str,
    actor: &str,
    extra: Value,
) -> UaResult<Option<String>> {
    let Some(run) = load_run(tx, org, run_id)? else { return Ok(None) };
    let mut payload = json!({
        "actor_label": actor,
        "run_id": run.run_id,
        "task_id": run.task_id,
        "agent_label": run.agent_label,
        "harness": run.harness,
        "state": label,
        "run_state": run.state,
        "fence": run.fence,
        "attempt": run.attempt,
        "retry_count": run.attempt - 1,
        "failure_reason": run.failure_reason,
        "evidence_ref": run.evidence_ref,
        "termination_outcome": run.termination_outcome,
        "timestamp": now(),
    });
    if let (Some(o), Value::Object(e)) = (payload.as_object_mut(), extra) {
        o.extend(e);
    }
    super::node_queue::emit(tx, org, CHANNEL_TRANSITION, payload, actor, None)
}

/// Store a receipt for the run's current (just written) outcome.
///
/// `org` is the run's organization, and the receipt's.
pub(crate) fn insert_receipt(
    tx: &WriteTx<'_>,
    org: &str,
    run_id: &str,
    source: &str,
    reported_by: &str,
    event_ulid: Option<&str>,
) -> UaResult<()> {
    // The hash covers the receipt's own fields (sorted keys), so a stored
    // receipt can be re-checked against the row and its ledger event. The
    // organization is not one of them, so the hash form is unchanged.
    let mut body = tx.query_row(
        "SELECT run_id, fence, task_id, agent_label, state, evidence_ref, failure_reason, exit_code, \
         termination_outcome FROM dispatch_runs WHERE run_id = ?1 AND org_id = ?2",
        params![run_id, org],
        crate::families::tasks::row_object,
    )?;
    let created_at = now();
    body.insert("source".into(), json!(source));
    body.insert("reported_by".into(), json!(reported_by));
    body.insert("event_ulid".into(), json!(event_ulid));
    body.insert("created_at".into(), json!(created_at));
    let hash = hex::encode(Sha256::digest(ua_core::canonical::to_string(&Value::Object(body)).as_bytes()));
    tx.execute(
        "INSERT INTO dispatch_receipts (org_id, run_id, fence, task_id, agent_label, state, source, reported_by, \
         evidence_ref, failure_reason, exit_code, termination_outcome, event_ulid, receipt_hash, created_at) \
         SELECT org_id, run_id, fence, task_id, agent_label, state, ?2, ?3, evidence_ref, failure_reason, exit_code, \
         termination_outcome, ?4, ?5, ?6 FROM dispatch_runs WHERE run_id = ?1 AND org_id = ?7",
        params![run_id, source, reported_by, event_ulid, hash, created_at, org],
    )?;
    Ok(())
}

/// Task bookkeeping after a run outcome: release the task's run pointer and,
/// on `finished`, close the task with the evidence.
///
/// A runner path (self-report, supervisor, reaper): it acts in the run's
/// organization, which is its task's (`dispatch_runs_org_parent`).
fn settle_task(tx: &WriteTx<'_>, run: &Run, state: &str, evidence: Option<&str>) -> UaResult<()> {
    let org = run.org_id.as_str();
    let revision = crate::families::tasks::next_revision(None);
    tx.execute(
        "UPDATE tasks SET current_run_id = NULL, current_run_agent = NULL \
         WHERE id = ?1 AND org_id = ?3 AND current_run_id = ?2",
        params![run.task_id, run.run_id, org],
    )?;
    if state == "finished" {
        let review_cfg = ua_store::task_review::get_run_review_config(tx, org, &run.run_id)?;
        if review_cfg.review_on_finish {
            let reviewer_label = review_cfg.reviewer_label.as_deref().ok_or_else(|| {
                UaError::internal(format!(
                    "review_on_finish run {} is missing reviewer_label; refusing to mark task {} done",
                    run.run_id, run.task_id
                ))
            })?;
            let note = format!(
                "[dispatch] run {} finished (fence {}, awaiting review): {}",
                run.run_id,
                run.fence,
                evidence.unwrap_or("no evidence")
            );
            ua_store::task_review::enter_waiting_review(
                tx,
                org,
                run.task_id,
                &run.run_id,
                reviewer_label,
                evidence,
                &note,
                &revision,
            )?;
            return Ok(());
        }
        let note = format!(
            "[dispatch] run {} finished (fence {}): {}",
            run.run_id,
            run.fence,
            evidence.unwrap_or("no evidence")
        );
        tx.execute(
            "UPDATE tasks SET status = 'done', completed_at = ?2, updated_at = ?2, \
             evidence_ref = COALESCE(evidence_ref, ?3), \
             notes = CASE WHEN notes IS NULL OR notes = '' THEN ?4 ELSE notes || char(10) || ?4 END \
             WHERE id = ?1 AND org_id = ?5 AND status NOT IN ('done','cancelled')",
            params![run.task_id, revision, evidence, note, org],
        )?;
    }
    Ok(())
}

/// Exit information from a supervised child.
#[derive(Debug, Clone, Default)]
pub(crate) struct ExitInfo {
    pub exit_code: Option<i64>,
    pub exit_signal: Option<i64>,
    pub timed_out: bool,
    pub output_bytes: i64,
    pub output_truncated: bool,
}

/// One outcome report (self-report, supervisor, reaper).
pub(crate) struct Outcome<'a> {
    /// The run's organization: the reporter's, or for a hub path the run
    /// row's.
    pub org: &'a str,
    pub run_id: &'a str,
    /// The reporter's fence; `None` accepts the run's current fence.
    pub fence: Option<i64>,
    pub state: &'static str,
    pub actor: &'a str,
    pub source: &'a str,
    pub evidence: Option<String>,
    pub failure_reason: Option<String>,
    pub failure_class: Option<String>,
    pub usage: Option<Value>,
    /// The harness-declared quota signal (`{source, line}`) behind a
    /// `provider_quota_exhausted` class; only the supervisor sets it.
    pub quota_signal: Option<Value>,
}

/// Record a terminal (or `retryable`) outcome on a live run. Refusals are
/// returned as `{ok: false, reason}`: `unknown_run`, `stale_fence`,
/// `already_terminal`, `cancellation_in_progress`, `superseded_run`,
/// `invalid_transition` or `state_race`.
pub(crate) fn record_outcome(tx: &mut WriteTx<'_>, o: Outcome<'_>) -> UaResult<Value> {
    let Some(run) = load_run(tx, o.org, o.run_id)? else {
        return Ok(refusal("unknown_run", o.run_id, json!({ "state": o.state })));
    };
    if let Some(f) = o.fence
        && f != run.fence
    {
        return Ok(refusal("stale_fence", o.run_id, json!({ "fence": f, "current_fence": run.fence })));
    }
    if states::is_terminal(&run.state) {
        return Ok(refusal("already_terminal", o.run_id, json!({ "state": run.state })));
    }
    if run.termination_outcome.is_some() {
        return Ok(refusal(
            "cancellation_in_progress",
            o.run_id,
            json!({ "state": run.state, "termination_outcome": run.termination_outcome }),
        ));
    }
    if let Some(live) = live_run_for_task(tx, o.org, run.task_id)?
        && live != run.run_id
    {
        return Ok(refusal("superseded_run", o.run_id, json!({ "state": run.state, "live_run_id": live })));
    }
    let reason = o.failure_reason.as_deref().map(|r| cap(r, 200));
    let class = match o.state {
        "finished" => None,
        // A reported reason quoting a provider usage limit is advisory: it is
        // recorded, and never rate-limits the account.
        _ if o.failure_class.is_none()
            && o.failure_reason.as_deref().is_some_and(super::provider_accounts::quota_signal) =>
        {
            Some(super::provider_accounts::QUOTA_REPORTED_CLASS.to_string())
        }
        _ => Some(o.failure_class.clone().unwrap_or_else(|| "error".into())),
    };
    let mut edge = Edge::to(o.state)
        .null("lease_expires_at")
        .set("ended_at", now())
        .set_opt("failure_reason", reason.clone())
        .set_opt("failure_class", class.clone())
        .set_opt("evidence_ref", o.evidence.clone());
    if let Some(u) = &o.usage {
        edge = edge.set("usage", u.to_string());
    }
    if let Err(reason) = transition(tx, &run, edge)? {
        return Ok(refusal(reason, o.run_id, json!({ "state": run.state })));
    }
    let ulid = record_transition(tx, o.org, o.run_id, o.state, o.actor, json!({ "source": o.source }))?;
    insert_receipt(tx, o.org, o.run_id, o.source, o.actor, ulid.as_deref())?;
    settle_task(tx, &run, o.state, o.evidence.as_deref())?;
    if states::is_terminal(o.state) {
        ua_store::dispatch_halt::clear_run_halt(tx, o.org, o.run_id, &now())?;
    }
    // Whatever the outcome, the run's credential ends with it.
    credential::revoke_for_run(
        tx,
        o.org,
        o.run_id,
        credential::outcome_reason(o.state, o.source),
        Some(o.actor),
    )?;
    super::provider_accounts::observe_outcome(
        tx,
        o.org,
        o.run_id,
        o.state,
        class.as_deref(),
        o.quota_signal.as_ref(),
        o.actor,
    )?;
    Ok(json!({
        "ok": true,
        "run_id": o.run_id,
        "state": o.state,
        "task_id": run.task_id,
        "fence": run.fence,
        "failure_reason": reason,
        "evidence_ref": o.evidence,
    }))
}

/// Write a child's exit information. Not a state change: it lands whatever
/// state the run reached, as long as the fence still matches.
pub(crate) fn record_exit(
    tx: &WriteTx<'_>,
    org: &str,
    run_id: &str,
    fence: i64,
    exit: &ExitInfo,
) -> UaResult<()> {
    tx.execute(
        "UPDATE dispatch_runs SET exit_code = ?3, exit_signal = ?4, timed_out = ?5, output_bytes = ?6, \
         output_truncated = ?7, ended_at = COALESCE(ended_at, ?8), updated_at = ?8 \
         WHERE run_id = ?1 AND fence = ?2 AND org_id = ?9",
        params![
            run_id,
            fence,
            exit.exit_code,
            exit.exit_signal,
            exit.timed_out,
            exit.output_bytes,
            exit.output_truncated,
            now(),
            org
        ],
    )?;
    Ok(())
}

/// Commit a cancellation outcome for `expected_fence`. `cessation` is
/// `confirmed` or `unknown`; `termination` is the raw result of the stop
/// attempt. Refuses with `stale_fence` if the run has moved to a newer fence
/// (for example after `dispatch_resume`). A run already cancelled at
/// `expected_fence` with confirmed cessation is reported as `already_finalized`.
#[cfg(test)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn finalize_cancellation(
    tx: &mut WriteTx<'_>,
    org: &str,
    run_id: &str,
    expected_fence: i64,
    actor: &str,
    source: &str,
    reason: &str,
    termination: &str,
    cessation: &'static str,
) -> UaResult<Value> {
    finalize_cancellation_with_class(
        tx,
        org,
        run_id,
        expected_fence,
        actor,
        source,
        reason,
        None,
        termination,
        cessation,
    )
}

/// Commit a cancellation outcome for `expected_fence`, optionally recording a
/// distinct `failure_class` (such as `"halt"` for the dispatch kill switch).
#[allow(clippy::too_many_arguments)]
pub(crate) fn finalize_cancellation_with_class(
    tx: &mut WriteTx<'_>,
    org: &str,
    run_id: &str,
    expected_fence: i64,
    actor: &str,
    source: &str,
    reason: &str,
    failure_class: Option<&str>,
    termination: &str,
    cessation: &'static str,
) -> UaResult<Value> {
    let Some(run) = load_run(tx, org, run_id)? else { return Ok(refusal("unknown_run", run_id, json!({}))) };
    if run.fence != expected_fence {
        return Ok(refusal(
            "stale_fence",
            run_id,
            json!({ "expected_fence": expected_fence, "fence": run.fence, "state": run.state }),
        ));
    }
    if run.state == "cancelled" && run.termination_outcome.as_deref() == Some("confirmed") {
        return Ok(json!({
            "ok": true, "run_id": run_id, "state": "cancelled", "termination": termination,
            "cessation": "confirmed", "already_finalized": true,
        }));
    }
    let is_halt = failure_class == Some(halt::CLASS_HALT);
    let mut edge = Edge::to("cancelled")
        .locked_ok()
        .set("failure_reason", cap(reason, 200))
        .set_opt("failure_class", failure_class.map(str::to_string))
        .set("termination_outcome", cessation.to_string())
        .set("ended_at", now());
    if cessation == "confirmed" {
        edge = edge.null("lease_expires_at");
    }
    if let Err(why) = transition(tx, &run, edge)? {
        return Ok(refusal(why, run_id, json!({ "state": run.state })));
    }
    let label = if is_halt { "halted" } else { "cancelled" };
    let mut extra = json!({ "termination": termination, "source": source });
    if let Some(fc) = failure_class {
        extra["failure_class"] = json!(fc);
    }
    let ulid = record_transition(tx, org, run_id, label, actor, extra)?;
    insert_receipt(tx, org, run_id, source, actor, ulid.as_deref())?;
    settle_task(tx, &run, "cancelled", None)?;
    if cessation == "confirmed" {
        ua_store::dispatch_halt::clear_run_halt(tx, org, run_id, &now())?;
    }
    let revoke_reason = if is_halt { halt::REASON_HALTED } else { "cancelled" };
    credential::revoke_for_run(tx, org, run_id, revoke_reason, Some(actor))?;
    let mut out = json!({
        "ok": true, "run_id": run_id, "state": "cancelled", "termination": termination, "cessation": cessation,
    });
    if is_halt {
        out["failure_reason"] = json!(cap(reason, 200));
        out["failure_class"] = json!(halt::CLASS_HALT);
    }
    Ok(out)
}

/// Map a stop attempt to the claim it supports.
pub(crate) fn classify_termination(termination: &str) -> &'static str {
    match termination {
        "killed" | "killed_orphan" | "already_gone" | "operator_confirmed" => "confirmed",
        _ => "unknown",
    }
}

/// Whether `caller` holds hub-wide operator authority (`DEFAULT_ORG`): used
/// for global / cross-org kill-switch scopes.
pub(crate) fn is_operator(cfg: &ua_core::Config, caller: &ua_core::Caller) -> bool {
    Authz::new(cfg).holds(caller, &[Authority::Operator], ua_core::DEFAULT_ORG)
}

/// Whether `caller` holds operator authority over its own organization (hub
/// operator in `DEFAULT_ORG`, or an active `org_owner` membership of
/// `caller.org_id` in another organization; never cross-org).
pub(crate) fn is_org_operator(
    c: &rusqlite::Connection,
    cfg: &ua_core::Config,
    caller: &ua_core::Caller,
) -> UaResult<bool> {
    ua_org::authz::holds_org_operator(c, cfg, caller, &caller.org_id)
}

/// Check that a verified caller is `agent` itself or an operator of its own
/// organization.
pub(crate) fn check_agent_or_operator(
    c: &rusqlite::Connection,
    cfg: &ua_core::Config,
    caller: &ua_core::Caller,
    tool: &str,
    agent: &str,
    agent_id: Option<&str>,
) -> UaResult<()> {
    if caller.kind == ua_core::ActorKind::Anonymous {
        return Err(UaError::denied(
            "unauthenticated",
            format!("{tool} requires an authenticated hub identity; anonymous callers cannot bind a run"),
        ));
    }
    // Refuse-only (slice I7c): the label must match, and when both the run
    // and the caller carry an agent id they must match too, so a rename can
    // only refuse a caller here, never admit one ([`same_agent`]).
    if !same_agent(caller, agent, agent_id) && !is_org_operator(c, cfg, caller)? {
        return Err(UaError::denied(
            "identity_mismatch",
            format!(
                "identity mismatch: verified as {:?}, which is neither agent {agent:?} nor an operator",
                caller.label
            ),
        ));
    }
    Ok(())
}

/// Whether `caller` is the agent `(label, id)` a run or a dispatch names.
/// The label must match, as before; when the row records an id and the
/// caller is a verified agent, the ids must match too. This only narrows the
/// label match: dispatch runs are still keyed by the label they recorded, so
/// after a rename by SQL the renamed agent is refused under its new label,
/// and the label's next holder is refused by its different id. Neither is
/// ever admitted (refuse-only; ruling 3 of the I7c read).
pub(crate) fn same_agent(caller: &ua_core::Caller, label: &str, id: Option<&str>) -> bool {
    !ua_org::authz::person(caller)
        && caller.label == label
        && match (id, caller.actor_agent_id(&caller.label)) {
            (Some(id), Some(caller_id)) => id == caller_id,
            _ => true,
        }
}

/// Check an identity-bound tool's caller: verified, and the run's agent.
pub(crate) fn check_run_owner(caller: &ua_core::Caller, tool: &str, run: &Run) -> UaResult<()> {
    if caller.kind == ua_core::ActorKind::Anonymous {
        return Err(UaError::denied(
            "unauthenticated",
            format!("{tool} requires an authenticated hub identity; anonymous callers cannot bind a run"),
        ));
    }
    // Refuse-only (slice I7c): see [`same_agent`].
    if !same_agent(caller, &run.agent_label, run.agent_id.as_deref()) {
        return Err(UaError::denied(
            "identity_mismatch",
            format!(
                "identity mismatch: verified as {:?} but run {} belongs to {:?}",
                caller.label, run.run_id, run.agent_label
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hub::Hub;
    use ua_core::Config;

    #[test]
    fn finalize_cancellation_refuses_stale_fence_and_preserves_resumed_run() {
        let dir = tempfile::tempdir().unwrap();
        let hub = Hub::open(Config::for_home(dir.path().join("home"))).unwrap();
        let org = ua_core::DEFAULT_ORG;
        let run_id = "run-fence-2942";
        let ts = now();

        // Seed task + resumed run at fence 2 (state = running).
        hub.db()
            .write(|tx| {
                tx.execute(
                    "INSERT INTO tasks (id, title, status, priority, created_at, updated_at, current_run_id, current_run_agent) \
                     VALUES (1, 'Fenced task', 'doing', 'med', ?1, ?1, ?2, 'worker-1')",
                    params![ts, run_id],
                )?;
                tx.execute(
                    "INSERT INTO dispatch_runs (run_id, task_id, agent_label, state, actor, fence, attempt, created_at, updated_at, org_id) \
                     VALUES (?1, 1, 'worker-1', 'running', 'operator', 2, 2, ?2, ?2, ?3)",
                    params![run_id, ts, org],
                )?;
                Ok(())
            })
            .unwrap();

        // A late cancellation from fence 1 must refuse with stale_fence and
        // leave fence 2 running and bound to the task.
        let stale = hub
            .db()
            .write(|tx| {
                finalize_cancellation(
                    tx,
                    org,
                    run_id,
                    1,
                    "lease-reaper",
                    "reaper",
                    "reconciled_cancellation",
                    "already_gone",
                    "confirmed",
                )
            })
            .unwrap();
        assert_eq!(stale["ok"], json!(false), "{stale}");
        assert_eq!(stale["reason"], json!("stale_fence"), "{stale}");
        assert_eq!(stale["expected_fence"], json!(1), "{stale}");
        assert_eq!(stale["fence"], json!(2), "{stale}");

        let (state, fence, task_run): (String, i64, Option<String>) = hub
            .db()
            .read(|c| {
                let (s, f): (String, i64) =
                    c.query_row("SELECT state, fence FROM dispatch_runs WHERE run_id = ?1", [run_id], |r| {
                        Ok((r.get(0)?, r.get(1)?))
                    })?;
                let tr: Option<String> =
                    c.query_row("SELECT current_run_id FROM tasks WHERE id = 1", [], |r| r.get(0))?;
                Ok((s, f, tr))
            })
            .unwrap();
        assert_eq!(state, "running");
        assert_eq!(fence, 2);
        assert_eq!(task_run.as_deref(), Some(run_id));

        // Matching fence 2 commits the cancellation cleanly.
        let ok = hub
            .db()
            .write(|tx| {
                finalize_cancellation(
                    tx,
                    org,
                    run_id,
                    2,
                    "operator",
                    "cancel",
                    "cancelled_by_test",
                    "already_gone",
                    "confirmed",
                )
            })
            .unwrap();
        assert_eq!(ok["ok"], json!(true), "{ok}");
        assert_eq!(ok["state"], json!("cancelled"), "{ok}");
    }
}
