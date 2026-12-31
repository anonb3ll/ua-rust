//! Tenant-scoped reads of task fields for other domains and for page-wide
//! task decoration (`docs/store.md`). Every query binds `org_id`, and a task
//! in another organization reads exactly like a missing one (`Ok(None)`, or
//! absent from a returned map).

use std::collections::HashMap;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::json;
use ua_core::UaResult;

/// The title of task `task_id` in `org_id`, or `Ok(None)` when it is absent
/// or belongs to another organization.
pub fn task_title(conn: &Connection, org_id: &str, task_id: i64) -> UaResult<Option<String>> {
    Ok(conn
        .query_row("SELECT title FROM tasks WHERE org_id = ?1 AND id = ?2", params![org_id, task_id], |r| {
            r.get(0)
        })
        .optional()?)
}

/// An unfinished task that may wait on a person.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WaitingTask {
    pub id: i64,
    pub title: String,
    pub status: String,
    pub next_owner: Option<String>,
    pub waiting_on: Option<String>,
    /// Whether its lane is `operator-only`.
    pub operator_only: bool,
    pub created_at: String,
    pub evidence_ref: Option<String>,
    pub waiting_review_run_id: Option<String>,
    pub review_generation: i64,
    pub reviewer_user_id: Option<String>,
    pub reviewer_label: Option<String>,
    pub pending_run_evidence_ref: Option<String>,
    pub pending_run_agent: Option<String>,
}

/// The tasks of `org_id` that name a next owner, are waiting on an explicit
/// review run, or are in the `operator-only` lane, and are not finished,
/// parked or archived, oldest first. The caller picks the owner's.
pub fn unfinished_with_owner_or_operator_lane(conn: &Connection, org_id: &str) -> UaResult<Vec<WaitingTask>> {
    let mut stmt = conn.prepare(
        "SELECT t.id, t.title, t.status, t.next_owner, t.waiting_on, \
                LOWER(TRIM(COALESCE(t.lane, ''))) = 'operator-only' AS operator_only, t.created_at, \
                t.evidence_ref, t.waiting_review_run_id, COALESCE(t.review_generation, 0), \
                r.reviewer_user_id, r.reviewer_label, r.evidence_ref, r.agent_label \
         FROM tasks t \
         LEFT JOIN dispatch_runs r \
           ON r.run_id = t.waiting_review_run_id AND r.org_id = t.org_id \
         WHERE t.org_id = ?1 AND t.status NOT IN ('done', 'cancelled') \
           AND t.archived_at IS NULL AND t.parked_at IS NULL \
           AND (t.next_owner IS NOT NULL OR t.waiting_review_run_id IS NOT NULL \
                OR LOWER(TRIM(COALESCE(t.lane, ''))) = 'operator-only') \
         ORDER BY t.created_at, t.id",
    )?;
    let rows = stmt
        .query_map([org_id], |r| {
            Ok(WaitingTask {
                id: r.get(0)?,
                title: r.get(1)?,
                status: r.get(2)?,
                next_owner: r.get(3)?,
                waiting_on: r.get(4)?,
                operator_only: r.get(5)?,
                created_at: r.get(6)?,
                evidence_ref: r.get(7)?,
                waiting_review_run_id: r.get(8)?,
                review_generation: r.get(9)?,
                reviewer_user_id: r.get(10)?,
                reviewer_label: r.get(11)?,
                pending_run_evidence_ref: r.get(12)?,
                pending_run_agent: r.get(13)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

/// A pending work proposal ("plan") waiting for a human decision in `needs_you`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingWorkProposal {
    pub id: String,
    pub title: String,
    pub goal: Option<String>,
    pub proposer: String,
    pub created_at: String,
    pub pending_items: i64,
    pub total_items: i64,
}

/// Pending work proposals of `org_id`, oldest first, limited to `limit`, with
/// the total count of pending proposals in `org_id`.
pub fn pending_work_proposals(
    conn: &Connection,
    org_id: &str,
    limit: i64,
) -> UaResult<(Vec<PendingWorkProposal>, i64)> {
    let total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM work_proposals WHERE org_id = ?1 AND status = 'pending'",
        [org_id],
        |r| r.get(0),
    )?;
    let mut stmt = conn.prepare(
        "SELECT p.id, p.title, p.goal, p.proposer, p.created_at, \
                (SELECT COUNT(*) FROM work_proposal_items i \
                 WHERE i.org_id = p.org_id AND i.proposal_id = p.id AND i.status = 'pending') AS pending_items, \
                (SELECT COUNT(*) FROM work_proposal_items i \
                 WHERE i.org_id = p.org_id AND i.proposal_id = p.id) AS total_items \
         FROM work_proposals p \
         WHERE p.org_id = ?1 AND p.status = 'pending' \
         ORDER BY p.created_at ASC, p.rowid ASC \
         LIMIT ?2",
    )?;
    let rows = stmt
        .query_map(params![org_id, limit], |r| {
            Ok(PendingWorkProposal {
                id: r.get(0)?,
                title: r.get(1)?,
                goal: r.get(2)?,
                proposer: r.get(3)?,
                created_at: r.get(4)?,
                pending_items: r.get(5)?,
                total_items: r.get(6)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok((rows, total))
}

/// [`task_parent_links`]'s query. `?1` is the organization, `?2` a JSON array
/// of task ids.
///
/// The unary `+` on `org_id` keeps SQLite from choosing an `org_id`-prefixed
/// index here. Without planner statistics it prefers any such index to a rowid
/// lookup per id, and then walks every task in the organization for a page of
/// a few rows (task #3040). With `+` the only plan is one rowid lookup per id
/// and per ancestor hop. The organization is still checked on every row.
pub const PARENT_LINKS_SQL: &str = "WITH RECURSIVE up(id, parent_id) AS (
    SELECT id, parent_id FROM tasks
    WHERE +org_id = ?1 AND id IN (SELECT value FROM json_each(?2))
    UNION
    SELECT t.id, t.parent_id FROM tasks t JOIN up ON t.id = up.parent_id
    WHERE +t.org_id = ?1
) SELECT id, parent_id FROM up";

/// [`task_updated_at`]'s query, with the same rowid-lookup shape (and the same
/// reason for `+org_id`) as [`PARENT_LINKS_SQL`].
pub const UPDATED_AT_SQL: &str =
    "SELECT id, updated_at FROM tasks WHERE +org_id = ?1 AND id IN (SELECT value FROM json_each(?2))";

/// Every task in `org_id` that `task_ids` reach by following `parent_id`
/// upwards (the tasks themselves and all their ancestors), mapped to its
/// stored `parent_id`, in one query. Each hop is bound to `org_id`: a parent
/// in another organization, or missing, is not a key of the map, so a caller
/// walking the map ends the chain there. `UNION` drops a repeated row, so a
/// stored cycle ends the recursion; detecting it is the caller's walk.
///
/// Runs on the caller's connection, inside whatever read transaction it
/// holds, so the result matches the snapshot the caller listed rows from.
pub fn task_parent_links(
    conn: &Connection,
    org_id: &str,
    task_ids: &[i64],
) -> UaResult<HashMap<i64, Option<i64>>> {
    if task_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let mut stmt = conn.prepare(PARENT_LINKS_SQL)?;
    let links = stmt
        .query_map(params![org_id, json!(task_ids).to_string()], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    Ok(links)
}

/// `updated_at` of each of `task_ids` in `org_id`, in one query: `Some` when
/// the column holds text, `None` when it holds anything else. A task that is
/// missing or in another organization is not a key of the map.
pub fn task_updated_at(
    conn: &Connection,
    org_id: &str,
    task_ids: &[i64],
) -> UaResult<HashMap<i64, Option<String>>> {
    if task_ids.is_empty() {
        return Ok(HashMap::new());
    }
    let mut stmt = conn.prepare(UPDATED_AT_SQL)?;
    let rows = stmt
        .query_map(params![org_id, json!(task_ids).to_string()], |r| {
            let updated_at = match r.get_ref(1)? {
                ValueRef::Text(t) => Some(String::from_utf8_lossy(t).into_owned()),
                _ => None,
            };
            Ok((r.get(0)?, updated_at))
        })?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

/// Summary of an active (`status = 'doing'`) task claimed by an agent, used by
/// compaction-resume (`SessionStart` with `source = compact | resume`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimedTaskSummary {
    pub id: i64,
    pub title: String,
    pub status: String,
    pub priority: String,
    pub project: String,
    pub branch: Option<String>,
    pub worktree_path: Option<String>,
    pub evidence_ref: Option<String>,
    pub notes: Option<String>,
    pub updated_at: String,
}

fn row_to_task_summary(r: &rusqlite::Row<'_>) -> rusqlite::Result<ClaimedTaskSummary> {
    Ok(ClaimedTaskSummary {
        id: r.get(0)?,
        title: r.get(1)?,
        status: r.get(2)?,
        priority: r.get(3)?,
        project: r.get(4)?,
        branch: r.get(5)?,
        worktree_path: r.get(6)?,
        evidence_ref: r.get(7)?,
        notes: r.get(8)?,
        updated_at: r.get(9)?,
    })
}

/// Real task summary for `task_id` in `org_id`, or `Ok(None)` when absent or
/// belonging to another organization.
pub fn task_summary_for_org(
    conn: &Connection,
    org_id: &str,
    task_id: i64,
) -> UaResult<Option<ClaimedTaskSummary>> {
    Ok(conn
        .query_row(
            "SELECT id, title, status, priority, project, branch, worktree_path, evidence_ref, \
                    notes, updated_at \
               FROM tasks \
              WHERE org_id = ?1 AND id = ?2",
            params![org_id, task_id],
            row_to_task_summary,
        )
        .optional()?)
}

/// The most recently updated unarchived `doing` task in `org_id` claimed by
/// `(agent_id, label)`. Queries `claimed_by_id = ?` directly when `agent_id` is
/// present (no row limit truncation), then falls back to scanning legacy rows
/// with `claimed_by_id IS NULL` in Rust so no label-keyed SQL predicate is used.
pub fn active_claimed_task_for_agent(
    conn: &Connection,
    org_id: &str,
    agent_id: Option<&str>,
    label: &str,
) -> UaResult<Option<ClaimedTaskSummary>> {
    if let Some(aid) = agent_id {
        let hit = conn
            .query_row(
                "SELECT id, title, status, priority, project, branch, worktree_path, evidence_ref, \
                        notes, updated_at \
                   FROM tasks \
                  WHERE org_id = ?1 AND status = 'doing' AND archived_at IS NULL \
                    AND claimed_by_id = ?2 \
                  ORDER BY updated_at DESC, id DESC LIMIT 1",
                params![org_id, aid],
                row_to_task_summary,
            )
            .optional()?;
        if hit.is_some() {
            return Ok(hit);
        }
    }
    let mut stmt = conn.prepare(
        "SELECT id, title, status, priority, project, branch, worktree_path, evidence_ref, \
                notes, updated_at, claimed_by \
           FROM tasks \
          WHERE org_id = ?1 AND status = 'doing' AND archived_at IS NULL \
            AND claimed_by_id IS NULL \
          ORDER BY updated_at DESC, id DESC",
    )?;
    let mut rows = stmt.query(params![org_id])?;
    while let Some(r) = rows.next()? {
        let claimed_by: Option<String> = r.get(10)?;
        if claimed_by.as_deref().is_some_and(|c| c.eq_ignore_ascii_case(label)) {
            return Ok(Some(row_to_task_summary(r)?));
        }
    }
    Ok(None)
}
