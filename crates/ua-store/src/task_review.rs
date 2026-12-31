//! Storage support for `#3468` (A4: finished runs wait for owner accept or
//! send back).
//!
//! All SQL for the review-on-finish opt-in, pending-review state machine, and
//! task-level run counts lives here inside `ua-store` so callers outside
//! `ua-store` add zero direct SQL sites.
//!
//! ## Schema part & rollback / down note
//!
//! [`TASK_REVIEW_PART`] (`dispatch.v8.review_on_finish`) is strictly additive:
//! - `dispatch_runs.review_on_finish INTEGER NOT NULL DEFAULT 0`
//! - `dispatch_runs.reviewer_user_id TEXT`
//! - `dispatch_runs.reviewer_label TEXT`
//! - `tasks.waiting_review_run_id TEXT`
//! - `tasks.review_generation INTEGER NOT NULL DEFAULT 0`
//!
//! Earlier builds refuse a database containing an unknown schema part
//! (`crates/ua-cli/tests/schema_fence.rs`); rollback is pre-upgrade backup
//! restore. Because `dispatch_receipts` hashes select an explicit 9-column
//! projection from `dispatch_runs`, these additive columns do not alter any
//! pre-change receipt hash.

use std::collections::{BTreeSet, HashMap};

use rusqlite::{Connection, OptionalExtension, params};
use ua_core::{UaError, UaResult};

use crate::{SchemaPart, WriteTx};

/// Additive schema part for `#3468` (A4 review-on-finish).
pub const TASK_REVIEW_PART: SchemaPart = SchemaPart {
    name: "dispatch.v8.review_on_finish",
    sql: "
        ALTER TABLE dispatch_runs ADD COLUMN review_on_finish INTEGER NOT NULL DEFAULT 0;
        ALTER TABLE dispatch_runs ADD COLUMN reviewer_user_id TEXT;
        ALTER TABLE dispatch_runs ADD COLUMN reviewer_label TEXT;
        ALTER TABLE tasks ADD COLUMN waiting_review_run_id TEXT;
        ALTER TABLE tasks ADD COLUMN review_generation INTEGER NOT NULL DEFAULT 0;
    ",
};

/// Review-on-finish binding stored on a `dispatch_runs` row.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RunReviewConfig {
    pub review_on_finish: bool,
    pub reviewer_user_id: Option<String>,
    pub reviewer_label: Option<String>,
}

/// Summary of the finished run currently pending owner review on a task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingReviewRun {
    pub run_id: String,
    pub task_id: i64,
    pub agent_label: String,
    pub state: String,
    pub evidence_ref: Option<String>,
    pub reviewer_user_id: Option<String>,
    pub reviewer_label: Option<String>,
    pub attempt: i64,
    pub fence: i64,
    pub ended_at: Option<String>,
    pub task_run_index: i64,
    pub task_run_count: i64,
}

/// Snapshot of a task's review fields needed by atomic Accept / Send back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskReviewState {
    pub id: i64,
    pub status: String,
    pub notes: String,
    pub updated_at: Option<String>,
    pub waiting_review_run_id: Option<String>,
    pub review_generation: i64,
}

/// Outcome of an atomic Accept write on `tasks`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedReview {
    pub task_id: i64,
    pub run_id: String,
    pub from_status: String,
    pub review_generation: i64,
    pub completed_at: String,
}

/// Outcome of an atomic Send back write on `tasks`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SentBackReview {
    pub task_id: i64,
    pub run_id: String,
    pub agent_label: String,
    pub review_generation: i64,
}

/// Record the opt-in `review_on_finish` and verified human reviewer on a newly
/// created `dispatch_runs` row.
pub fn set_run_review_config(
    tx: &WriteTx<'_>,
    org_id: &str,
    run_id: &str,
    cfg: &RunReviewConfig,
) -> UaResult<()> {
    if !cfg.review_on_finish && cfg.reviewer_user_id.is_none() && cfg.reviewer_label.is_none() {
        return Ok(());
    }
    tx.execute(
        "UPDATE dispatch_runs SET review_on_finish = ?3, reviewer_user_id = ?4, reviewer_label = ?5 \
         WHERE run_id = ?1 AND org_id = ?2",
        params![run_id, org_id, i64::from(cfg.review_on_finish), cfg.reviewer_user_id, cfg.reviewer_label,],
    )?;
    Ok(())
}

/// Read the `review_on_finish` and reviewer columns of a `dispatch_runs` row.
pub fn get_run_review_config(conn: &Connection, org_id: &str, run_id: &str) -> UaResult<RunReviewConfig> {
    let row = conn
        .query_row(
            "SELECT review_on_finish, reviewer_user_id, reviewer_label \
             FROM dispatch_runs WHERE run_id = ?1 AND org_id = ?2",
            params![run_id, org_id],
            |r| {
                let flag: i64 = r.get(0)?;
                Ok(RunReviewConfig {
                    review_on_finish: flag != 0,
                    reviewer_user_id: r.get(1)?,
                    reviewer_label: r.get(2)?,
                })
            },
        )
        .optional()?;
    Ok(row.unwrap_or_default())
}

/// Batch read of [`RunReviewConfig`] for a list of `run_id`s in `org_id`.
pub fn run_review_configs(
    conn: &Connection,
    org_id: &str,
    run_ids: &[&str],
) -> UaResult<HashMap<String, RunReviewConfig>> {
    let mut out = HashMap::new();
    if run_ids.is_empty() {
        return Ok(out);
    }
    let ids_json = serde_json::to_string(run_ids).map_err(|e| UaError::internal(e.to_string()))?;
    let mut stmt = conn.prepare(
        "SELECT run_id, review_on_finish, reviewer_user_id, reviewer_label \
         FROM dispatch_runs \
         WHERE org_id = ?1 AND run_id IN (SELECT value FROM json_each(?2))",
    )?;
    let rows = stmt.query_map(params![org_id, ids_json], |r| {
        let run_id: String = r.get(0)?;
        let flag: i64 = r.get(1)?;
        Ok((
            run_id,
            RunReviewConfig {
                review_on_finish: flag != 0,
                reviewer_user_id: r.get(2)?,
                reviewer_label: r.get(3)?,
            },
        ))
    })?;
    for row in rows {
        let (rid, cfg) = row?;
        out.insert(rid, cfg);
    }
    Ok(out)
}

/// Clear any stale `waiting_review_run_id` on `task_id` when a new run is
/// dispatched (leaving `review_generation` monotonic).
pub fn clear_waiting_review_on_dispatch(tx: &WriteTx<'_>, org_id: &str, task_id: i64) -> UaResult<()> {
    tx.execute(
        "UPDATE tasks SET waiting_review_run_id = NULL \
         WHERE id = ?1 AND org_id = ?2 AND waiting_review_run_id IS NOT NULL",
        params![task_id, org_id],
    )?;
    Ok(())
}

/// Whether a task currently holds an active `review_on_finish` gate that bars
/// non-person callers from closing, deleting, changing review status/ownership,
/// or claiming a pending review (`#3468` R1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReviewHold {
    /// A finished `review_on_finish = 1` run is awaiting owner review
    /// (`tasks.status = 'waiting_review' AND tasks.waiting_review_run_id IS NOT NULL`).
    /// Manual `waiting_review` rows with no bound run are NOT `Pending`.
    Pending { run_id: String },
    /// A live `review_on_finish = 1` run is executing (`tasks.current_run_id`
    /// points at a `dispatch_runs` row with `review_on_finish = 1`).
    InFlight { run_id: String },
}

/// Check whether `task_id` in `org_id` currently has a pending finished-run
/// review (`Pending`) or a live `review_on_finish = 1` run (`InFlight`).
pub fn owner_review_state(conn: &Connection, org_id: &str, task_id: i64) -> UaResult<Option<ReviewHold>> {
    type HoldRow = (String, Option<String>, Option<String>, Option<i64>);
    let row: Option<HoldRow> = conn
        .query_row(
            "SELECT t.status, t.waiting_review_run_id, t.current_run_id, r.review_on_finish \
             FROM tasks t \
             LEFT JOIN dispatch_runs r ON r.org_id = t.org_id AND r.run_id = t.current_run_id \
             WHERE t.id = ?1 AND t.org_id = ?2",
            params![task_id, org_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((status, waiting_run_id, current_run_id, current_review_on_finish)) = row else {
        return Ok(None);
    };
    if status == "waiting_review"
        && let Some(run_id) = waiting_run_id
    {
        return Ok(Some(ReviewHold::Pending { run_id }));
    }
    if current_review_on_finish == Some(1)
        && let Some(run_id) = current_run_id
    {
        return Ok(Some(ReviewHold::InFlight { run_id }));
    }
    Ok(None)
}

/// Return the first `(task_id, ReviewHold)` among `task_ids` in `org_id`,
/// used to guard subtree operations such as `task_delete` (`#3468` R1).
pub fn owner_review_state_in_tasks(
    conn: &Connection,
    org_id: &str,
    task_ids: &[i64],
) -> UaResult<Option<(i64, ReviewHold)>> {
    for &task_id in task_ids {
        if let Some(hold) = owner_review_state(conn, org_id, task_id)? {
            return Ok(Some((task_id, hold)));
        }
    }
    Ok(None)
}

/// Transition a non-terminal task to `waiting_review` when a `review_on_finish`
/// run finishes cleanly: leaves `completed_at` untouched, clears `archived_at`
/// (so an archive during an in-flight run never hides the pending review from
/// `needs_you`), records `waiting_review_run_id`, bumps `review_generation` and
/// `ownership_generation`, sets `next_owner` to `reviewer_label` (never the
/// worker from A2), updates `evidence_ref` when `evidence` is present, appends
/// the awaiting-review note to `tasks.notes` (matching the non-review finish
/// path), and sets `waiting_on`. Returns the new `review_generation` if the
/// task row was updated.
#[allow(clippy::too_many_arguments)]
pub fn enter_waiting_review(
    tx: &WriteTx<'_>,
    org_id: &str,
    task_id: i64,
    run_id: &str,
    reviewer_label: &str,
    evidence: Option<&str>,
    note: &str,
    updated_at: &str,
) -> UaResult<Option<i64>> {
    let waiting_on = format!("review of finished run {run_id}");
    let changed = tx.execute(
        "UPDATE tasks SET \
            status = 'waiting_review', \
            archived_at = NULL, \
            updated_at = ?3, \
            waiting_review_run_id = ?4, \
            review_generation = review_generation + 1, \
            next_owner = ?5, \
            ownership_generation = ownership_generation + 1, \
            waiting_on = ?6, \
            evidence_ref = COALESCE(?7, evidence_ref), \
            notes = CASE WHEN notes IS NULL OR notes = '' THEN ?8 ELSE notes || char(10) || ?8 END \
         WHERE id = ?1 AND org_id = ?2 AND status NOT IN ('done', 'cancelled')",
        params![task_id, org_id, updated_at, run_id, reviewer_label, waiting_on, evidence, note],
    )?;
    if changed == 0 {
        return Ok(None);
    }
    let generation: i64 = tx.query_row(
        "SELECT review_generation FROM tasks WHERE id = ?1 AND org_id = ?2",
        params![task_id, org_id],
        |r| r.get(0),
    )?;
    Ok(Some(generation))
}

/// Compute `(task_run_index, task_run_count)` (1-based position of each
/// `dispatch_runs` row among all runs for its `task_id` in `org_id`, ordered
/// by `created_at ASC, rowid ASC`) for the requested `run_ids`.
pub fn task_run_counts(
    conn: &Connection,
    org_id: &str,
    run_ids: &[&str],
) -> UaResult<HashMap<String, (i64, i64)>> {
    let mut out = HashMap::new();
    if run_ids.is_empty() {
        return Ok(out);
    }
    let ids_json = serde_json::to_string(run_ids).map_err(|e| UaError::internal(e.to_string()))?;
    let mut task_stmt = conn.prepare(
        "SELECT DISTINCT task_id FROM dispatch_runs \
         WHERE org_id = ?1 AND run_id IN (SELECT value FROM json_each(?2))",
    )?;
    let task_ids: Vec<i64> =
        task_stmt.query_map(params![org_id, ids_json], |r| r.get(0))?.collect::<Result<_, _>>()?;
    if task_ids.is_empty() {
        return Ok(out);
    }
    let want: BTreeSet<&str> = run_ids.iter().copied().collect();
    let tasks_json = serde_json::to_string(&task_ids).map_err(|e| UaError::internal(e.to_string()))?;
    let mut run_stmt = conn.prepare(
        "SELECT task_id, run_id FROM dispatch_runs \
         WHERE org_id = ?1 AND task_id IN (SELECT value FROM json_each(?2)) \
         ORDER BY task_id ASC, created_at ASC, rowid ASC",
    )?;
    let mut by_task: HashMap<i64, Vec<String>> = HashMap::new();
    let rows = run_stmt
        .query_map(params![org_id, tasks_json], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
    for row in rows {
        let (tid, rid) = row?;
        by_task.entry(tid).or_default().push(rid);
    }
    for runs in by_task.values() {
        let total = runs.len() as i64;
        for (idx, rid) in runs.iter().enumerate() {
            if want.contains(rid.as_str()) {
                out.insert(rid.clone(), ((idx as i64) + 1, total));
            }
        }
    }
    Ok(out)
}

/// Fetch the finished run currently pending owner review (`run_id` from
/// `tasks.waiting_review_run_id`), together with its task-level rework index
/// and total run count (`run X of Y`).
pub fn pending_review_run(
    conn: &Connection,
    org_id: &str,
    run_id: &str,
) -> UaResult<Option<PendingReviewRun>> {
    let row = conn
        .query_row(
            "SELECT run_id, task_id, agent_label, state, evidence_ref, reviewer_user_id, reviewer_label, \
                    attempt, fence, ended_at \
             FROM dispatch_runs WHERE run_id = ?1 AND org_id = ?2",
            params![run_id, org_id],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Option<String>>(4)?,
                    r.get::<_, Option<String>>(5)?,
                    r.get::<_, Option<String>>(6)?,
                    r.get::<_, i64>(7)?,
                    r.get::<_, i64>(8)?,
                    r.get::<_, Option<String>>(9)?,
                ))
            },
        )
        .optional()?;
    let Some((
        rid,
        task_id,
        agent_label,
        state,
        evidence_ref,
        reviewer_user_id,
        reviewer_label,
        attempt,
        fence,
        ended_at,
    )) = row
    else {
        return Ok(None);
    };
    let counts = task_run_counts(conn, org_id, &[rid.as_str()])?;
    let (task_run_index, task_run_count) = counts.get(&rid).copied().unwrap_or((1, 1));
    Ok(Some(PendingReviewRun {
        run_id: rid,
        task_id,
        agent_label,
        state,
        evidence_ref,
        reviewer_user_id,
        reviewer_label,
        attempt,
        fence,
        ended_at,
        task_run_index,
        task_run_count,
    }))
}

/// Load a task's current review state in `org_id`.
pub fn load_task_review_state(
    conn: &Connection,
    org_id: &str,
    task_id: i64,
) -> UaResult<Option<TaskReviewState>> {
    let row = conn
        .query_row(
            "SELECT id, status, COALESCE(notes, ''), updated_at, waiting_review_run_id, review_generation \
             FROM tasks WHERE id = ?1 AND org_id = ?2",
            params![task_id, org_id],
            |r| {
                Ok(TaskReviewState {
                    id: r.get(0)?,
                    status: r.get(1)?,
                    notes: r.get(2)?,
                    updated_at: r.get(3)?,
                    waiting_review_run_id: r.get(4)?,
                    review_generation: r.get(5)?,
                })
            },
        )
        .optional()?;
    Ok(row)
}

/// Validate the exact `(task, run, review_generation)` preconditions shared by
/// Accept and Send back before executing the conditional write.
pub fn validate_pending_review(
    conn: &Connection,
    org_id: &str,
    task_id: i64,
    expected_run_id: &str,
    expected_generation: i64,
) -> UaResult<(TaskReviewState, PendingReviewRun)> {
    let task = load_task_review_state(conn, org_id, task_id)?
        .ok_or_else(|| UaError::not_found(format!("unknown task: {task_id}")))?;
    if task.status != "waiting_review" {
        return Err(UaError::conflict_code(
            "task_not_waiting_review",
            format!("task {task_id} is {:?}, not \"waiting_review\"", task.status),
        ));
    }
    let Some(pending_run_id) = task.waiting_review_run_id.as_deref() else {
        return Err(UaError::conflict_code(
            "review_run_mismatch",
            format!("task {task_id} has no pending review run bound"),
        ));
    };
    if pending_run_id != expected_run_id || task.review_generation != expected_generation {
        return Err(UaError::conflict_code(
            "stale_review_decision",
            format!(
                "stale review decision for task {task_id}: expected run {expected_run_id:?} gen \
                 {expected_generation}, current pending run is {pending_run_id:?} gen {}",
                task.review_generation
            ),
        ));
    }
    let run = pending_review_run(conn, org_id, expected_run_id)?.ok_or_else(|| {
        UaError::conflict_code(
            "review_run_mismatch",
            format!("run {expected_run_id:?} does not exist in organization"),
        )
    })?;
    if run.task_id != task_id {
        return Err(UaError::conflict_code(
            "review_run_mismatch",
            format!("run {expected_run_id:?} belongs to task {}, not task {task_id}", run.task_id),
        ));
    }
    if run.state != "finished" {
        return Err(UaError::conflict_code(
            "review_run_not_finished",
            format!("run {expected_run_id:?} is {:?}, not \"finished\"", run.state),
        ));
    }
    Ok((task, run))
}

/// Atomically apply an Accept decision (`waiting_review` -> `done`) bound to
/// `(expected_run_id, expected_generation)`.
pub fn apply_review_accept(
    tx: &WriteTx<'_>,
    org_id: &str,
    task_id: i64,
    expected_run_id: &str,
    expected_generation: i64,
    completed_at: &str,
    updated_at: &str,
) -> UaResult<AcceptedReview> {
    let changed = tx.execute(
        "UPDATE tasks SET \
            status = 'done', \
            completed_at = COALESCE(completed_at, ?5), \
            updated_at = ?6, \
            waiting_on = NULL, \
            waiting_review_run_id = NULL, \
            next_owner = NULL, \
            claimed_by = NULL, \
            claimed_by_id = NULL, \
            claimed_at = NULL, \
            lock_expires_at = NULL, \
            parked_at = NULL, \
            parked_by = NULL, \
            parked_reason = NULL, \
            folded_into = NULL, \
            ownership_generation = ownership_generation + (next_owner IS NOT NULL OR claimed_by IS NOT NULL), \
            review_generation = review_generation + 1 \
         WHERE id = ?1 AND org_id = ?2 \
           AND status = 'waiting_review' \
           AND waiting_review_run_id = ?3 \
           AND review_generation = ?4",
        params![task_id, org_id, expected_run_id, expected_generation, completed_at, updated_at],
    )?;
    if changed != 1 {
        return Err(UaError::conflict_code(
            "stale_review_decision",
            format!(
                "task {task_id} review state changed concurrently before accept applied \
                 (run {expected_run_id:?}, gen {expected_generation})"
            ),
        ));
    }
    Ok(AcceptedReview {
        task_id,
        run_id: expected_run_id.to_string(),
        from_status: "waiting_review".to_string(),
        review_generation: expected_generation + 1,
        completed_at: completed_at.to_string(),
    })
}

/// Atomically apply a Send back decision (`waiting_review` -> `open`) bound to
/// `(expected_run_id, expected_generation)`.
///
/// Clears `waiting_on`, `waiting_review_run_id`, and any stale claim; sets
/// `next_owner` to `agent_label`; bumps `review_generation`; never mutates
/// `tasks.notes` (preserving any frozen proposal contract block).
pub fn apply_review_send_back(
    tx: &WriteTx<'_>,
    org_id: &str,
    task_id: i64,
    expected_run_id: &str,
    expected_generation: i64,
    agent_label: &str,
    updated_at: &str,
) -> UaResult<SentBackReview> {
    let changed = tx.execute(
        "UPDATE tasks SET \
            status = 'open', \
            updated_at = ?5, \
            waiting_on = NULL, \
            waiting_review_run_id = NULL, \
            claimed_by = NULL, \
            claimed_by_id = NULL, \
            claimed_at = NULL, \
            lock_expires_at = NULL, \
            next_owner = ?6, \
            ownership_generation = ownership_generation + 1, \
            review_generation = review_generation + 1 \
         WHERE id = ?1 AND org_id = ?2 \
           AND status = 'waiting_review' \
           AND waiting_review_run_id = ?3 \
           AND review_generation = ?4",
        params![task_id, org_id, expected_run_id, expected_generation, updated_at, agent_label],
    )?;
    if changed != 1 {
        return Err(UaError::conflict_code(
            "stale_review_decision",
            format!(
                "task {task_id} review state changed concurrently before send back applied \
                 (run {expected_run_id:?}, gen {expected_generation})"
            ),
        ));
    }
    Ok(SentBackReview {
        task_id,
        run_id: expected_run_id.to_string(),
        agent_label: agent_label.to_string(),
        review_generation: expected_generation + 1,
    })
}
