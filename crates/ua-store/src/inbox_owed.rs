//! Read-only SQLite queries for session-owed turn reports
//! (`POST /api/inbox/session/owed`).
//!
//! Every query keys on the immutable session id (`agent_sessions.id`) and
//! `org_id`, joining agent-owned rows by column comparison rather than binding
//! a principal label as a query parameter (`docs/store.md`, "Label-key ratchet").

use std::collections::BTreeSet;

use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, OptionalExtension, params, params_from_iter};
use serde::Serialize;
use serde_json::Value;
use ua_core::{DEFAULT_ORG, UaResult};

/// Maximum items returned per owed category (matching the Python hub).
pub const LIST_CAP: usize = 20;
/// Maximum unanswered `expects_reply` messages scanned per turn report.
const MAIL_SCAN_LIMIT: i64 = 200;
const CHUNK_SIZE: usize = 500;
const REVIEW_MARKER: &str = "[waiting-for: review]";
const HUMAN_LANES: [&str; 2] = ["operator-only", "interactive-only"];
const UNCLAIMABLE_LANES: [&str; 1] = ["tracking"];

/// The session metadata a turn-owed report needs.
#[derive(Debug, Clone)]
pub struct SessionInfo {
    pub id: String,
    pub agent: String,
    pub status: String,
    pub started_at: String,
    pub org_id: String,
}

/// An unanswered `expects_reply` message owed by the session.
#[derive(Debug, Clone, Serialize)]
pub struct OwedMessage {
    pub message_id: String,
    pub from_agent: String,
    pub act: String,
    pub task_id: Option<i64>,
}

/// A task owed as a next move or an unprotected `doing` claim.
#[derive(Debug, Clone, Serialize)]
pub struct OwedTask {
    pub id: i64,
    pub title: String,
}

/// Counts per owed class (uncapped totals).
#[derive(Debug, Clone, Serialize)]
pub struct OwedCounts {
    pub unanswered: usize,
    pub next_moves: usize,
    pub claims: usize,
}

/// Full report returned by `POST /api/inbox/session/owed`.
#[derive(Debug, Clone, Serialize)]
pub struct SessionOwedReport {
    pub unanswered: Vec<OwedMessage>,
    pub next_moves: Vec<OwedTask>,
    pub claims: Vec<OwedTask>,
    pub counts: OwedCounts,
    pub count: usize,
    pub other_open_sessions: i64,
    pub report_only: bool,
}

/// Look up one session row in `org_id` by its immutable session id.
pub fn load_session(conn: &Connection, org_id: &str, session_id: &str) -> UaResult<Option<SessionInfo>> {
    Ok(conn
        .query_row(
            "SELECT id, agent, status, started_at, org_id FROM agent_sessions WHERE id = ?1 AND org_id = ?2",
            params![session_id, org_id],
            |r| {
                Ok(SessionInfo {
                    id: r.get(0)?,
                    agent: r.get(1)?,
                    status: r.get(2)?,
                    started_at: r.get(3)?,
                    org_id: r.get(4)?,
                })
            },
        )
        .optional()?)
}

/// Compute the report for `session` as of `now_iso`. Read-only.
///
/// `human_labels` is the configured human-identity set (applied in the default
/// organization only, where human labels live).
pub fn owed_for_session(
    conn: &Connection,
    session: &SessionInfo,
    now_iso: &str,
    human_labels: &[String],
) -> UaResult<SessionOwedReport> {
    let unanswered_all = unanswered_messages(conn, session)?;
    let next_moves_all = next_move_tasks(conn, session)?;
    let claims_all = unprotected_claim_tasks(conn, session, now_iso, human_labels)?;
    let other_open_sessions = count_other_open_sessions(conn, session)?;

    let counts = OwedCounts {
        unanswered: unanswered_all.len(),
        next_moves: next_moves_all.len(),
        claims: claims_all.len(),
    };
    let count = counts.unanswered + counts.next_moves + counts.claims;

    Ok(SessionOwedReport {
        unanswered: unanswered_all.into_iter().take(LIST_CAP).collect(),
        next_moves: next_moves_all.into_iter().take(LIST_CAP).collect(),
        claims: claims_all.into_iter().take(LIST_CAP).collect(),
        counts,
        count,
        other_open_sessions,
        report_only: true,
    })
}

fn unanswered_messages(conn: &Connection, session: &SessionInfo) -> UaResult<Vec<OwedMessage>> {
    let mut stmt = conn.prepare(
        "SELECT i.message_id, i.sender, i.act, i.task_id, i.created_at, i.target_session, \
                COALESCE(i.read_at, r.read_at) AS eff_read_at \
         FROM agent_sessions s \
         JOIN active_message_index i ON i.org_id = s.org_id AND i.recipient = s.agent \
         LEFT JOIN message_reads r ON r.message_id = i.message_id AND r.session_id = s.id \
         WHERE s.id = ?1 AND s.org_id = ?2 \
           AND i.expects_reply = 1 \
           AND (i.target_session IS NULL OR i.target_session = s.id) \
           AND NOT EXISTS ( \
               SELECT 1 FROM active_message_index a \
               WHERE a.org_id = i.org_id \
                 AND a.reply_to = i.message_id \
                 AND a.sender = i.recipient \
                 AND a.recipient = i.sender \
           ) \
         ORDER BY i.event_seq DESC \
         LIMIT ?3",
    )?;
    struct Row {
        msg: OwedMessage,
        created_at: String,
        target_session: Option<String>,
        eff_read_at: Option<String>,
    }
    let mut rows: Vec<Row> = stmt
        .query_map(params![&session.id, &session.org_id, MAIL_SCAN_LIMIT], |r| {
            Ok(Row {
                msg: OwedMessage {
                    message_id: r.get(0)?,
                    from_agent: r.get(1)?,
                    act: r.get(2)?,
                    task_id: r.get(3)?,
                },
                created_at: r.get(4)?,
                target_session: r.get(5)?,
                eff_read_at: r.get(6)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    // Match the Python hub's oldest-first order over the newest-200 scan window.
    rows.reverse();
    Ok(rows
        .into_iter()
        .filter(|r| {
            r.created_at.as_str() >= session.started_at.as_str()
                && (r.target_session.as_deref() == Some(session.id.as_str()) || r.eff_read_at.is_some())
        })
        .map(|r| r.msg)
        .collect())
}

fn next_move_tasks(conn: &Connection, session: &SessionInfo) -> UaResult<Vec<OwedTask>> {
    let mut stmt = conn.prepare(
        "SELECT t.id, t.title \
         FROM agent_sessions s \
         JOIN tasks t ON t.org_id = s.org_id \
         WHERE s.id = ?1 AND s.org_id = ?2 \
           AND t.next_owner = s.agent \
           AND t.status IN ('open', 'doing', 'waiting_review', 'blocked') \
           AND t.archived_at IS NULL \
           AND (t.claimed_by IS NULL OR t.claimed_by != s.agent) \
         ORDER BY t.id",
    )?;
    let rows = stmt.query_map(params![&session.id, &session.org_id], |r| {
        Ok(OwedTask { id: r.get(0)?, title: r.get(1)? })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

fn canonical_lane(raw: Option<&str>) -> String {
    raw.unwrap_or("").trim().to_ascii_lowercase()
}

/// Live `[waiting-for: review]` marker in task notes (matching `tasks/list.rs`
/// and Python `task_notes.live_review_request_end`).
fn waiting_for_review(notes: Option<&str>) -> bool {
    let Some(notes) = notes else { return false };
    let mut stripped = notes.to_ascii_lowercase();
    for suffix in [" when done", " once shipped"] {
        stripped = stripped.replace(&format!("{REVIEW_MARKER}{suffix}"), "");
    }
    stripped.contains(REVIEW_MARKER)
}

fn unprotected_claim_tasks(
    conn: &Connection,
    session: &SessionInfo,
    now_iso: &str,
    human_labels: &[String],
) -> UaResult<Vec<OwedTask>> {
    struct Claimed {
        id: i64,
        title: String,
        lane: Option<String>,
        notes: Option<String>,
    }
    let mut stmt = conn.prepare(
        "SELECT t.id, t.title, t.lane, t.notes \
         FROM agent_sessions s \
         JOIN tasks t ON t.org_id = s.org_id AND t.claimed_by = s.agent \
         WHERE s.id = ?1 AND s.org_id = ?2 \
           AND t.status = 'doing' \
           AND t.archived_at IS NULL \
         ORDER BY t.id",
    )?;
    let tasks: Vec<Claimed> = stmt
        .query_map(params![&session.id, &session.org_id], |r| {
            Ok(Claimed { id: r.get(0)?, title: r.get(1)?, lane: r.get(2)?, notes: r.get(3)? })
        })?
        .collect::<Result<_, _>>()?;
    if tasks.is_empty() {
        return Ok(Vec::new());
    }

    // If the session's agent is a configured human in the default org, every
    // claim it holds classifies as `human_owner`, never `NONE`.
    let claimant_is_human = session.org_id == DEFAULT_ORG && human_labels.iter().any(|h| h == &session.agent);
    if claimant_is_human {
        return Ok(Vec::new());
    }

    let ids: Vec<i64> = tasks.iter().map(|t| t.id).collect();
    let covered = tasks_with_other_action_path(conn, &session.org_id, &ids, now_iso)?;

    Ok(tasks
        .into_iter()
        .filter(|t| {
            let lane = canonical_lane(t.lane.as_deref());
            !UNCLAIMABLE_LANES.contains(&lane.as_str())
                && !HUMAN_LANES.contains(&lane.as_str())
                && !waiting_for_review(t.notes.as_deref())
                && !covered.contains(&t.id)
        })
        .map(|t| OwedTask { id: t.id, title: t.title })
        .collect())
}

/// Task ids among `ids` that have another action path once the claim lease
/// expires: an open or retryable dispatch run, a queued or live-claimed node
/// item, a pending delegation, an unfinished prerequisite, or a pending
/// approval referencing the task.
fn tasks_with_other_action_path(
    conn: &Connection,
    org_id: &str,
    ids: &[i64],
    now_iso: &str,
) -> UaResult<BTreeSet<i64>> {
    let mut covered = BTreeSet::new();
    let wanted: BTreeSet<i64> = ids.iter().copied().collect();

    for chunk in ids.chunks(CHUNK_SIZE) {
        let marks = vec!["?"; chunk.len()].join(", ");

        // dispatch_runs: open ('claimed','launched','running') or queued ('retryable').
        {
            let sql = format!(
                "SELECT DISTINCT task_id FROM dispatch_runs \
                 WHERE org_id = ? AND task_id IN ({marks}) \
                   AND state IN ('claimed', 'launched', 'running', 'retryable')"
            );
            let args = std::iter::once(SqlValue::Text(org_id.to_string()))
                .chain(chunk.iter().map(|&id| SqlValue::Integer(id)));
            let mut stmt = conn.prepare(&sql)?;
            for row in stmt.query_map(params_from_iter(args), |r| r.get::<_, i64>(0))? {
                covered.insert(row?);
            }
        }

        // node_dispatch: queued, or claimed with a live lease and no receipt.
        {
            let sql = format!(
                "SELECT task_id, status, lease_expires_at FROM node_dispatch \
                 WHERE org_id = ? AND task_id IN ({marks}) \
                   AND status IN ('queued', 'claimed') AND receipt_json IS NULL"
            );
            let args = std::iter::once(SqlValue::Text(org_id.to_string()))
                .chain(chunk.iter().map(|&id| SqlValue::Integer(id)));
            let mut stmt = conn.prepare(&sql)?;
            for row in stmt.query_map(params_from_iter(args), |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, Option<String>>(2)?))
            })? {
                let (task_id, status, lease) = row?;
                if status == "queued" || lease.as_deref().is_some_and(|l| l > now_iso) {
                    covered.insert(task_id);
                }
            }
        }

        // delegations: pending delegation queued for the task.
        {
            let sql = format!(
                "SELECT DISTINCT task_id FROM delegations \
                 WHERE org_id = ? AND task_id IN ({marks}) AND status = 'pending'"
            );
            let args = std::iter::once(SqlValue::Text(org_id.to_string()))
                .chain(chunk.iter().map(|&id| SqlValue::Integer(id)));
            let mut stmt = conn.prepare(&sql)?;
            for row in stmt.query_map(params_from_iter(args), |r| r.get::<_, i64>(0))? {
                covered.insert(row?);
            }
        }

        // Unfinished prerequisites (graph_edges in default org, task_dependencies elsewhere).
        if org_id == DEFAULT_ORG {
            let sql = format!(
                "SELECT DISTINCT CAST(gn_src.external_id AS INTEGER) \
                 FROM graph_nodes gn_src \
                 JOIN graph_edges ge ON ge.org_id = gn_src.org_id AND ge.src_id = gn_src.id \
                     AND ge.kind = 'depends_on' AND ge.state = 'active' AND ge.valid_to IS NULL \
                 JOIN graph_nodes gn_dst ON gn_dst.org_id = ge.org_id AND gn_dst.id = ge.dst_id \
                     AND gn_dst.kind = 'task' \
                 JOIN tasks pre ON pre.id = CAST(gn_dst.external_id AS INTEGER) \
                     AND pre.org_id = gn_src.org_id \
                 WHERE gn_src.org_id = ? AND gn_src.kind = 'task' \
                   AND gn_src.external_id IN ({marks}) \
                   AND pre.status NOT IN ('done', 'cancelled')"
            );
            let args = std::iter::once(SqlValue::Text(org_id.to_string()))
                .chain(chunk.iter().map(|id| SqlValue::Text(id.to_string())));
            let mut stmt = conn.prepare(&sql)?;
            for row in stmt.query_map(params_from_iter(args), |r| r.get::<_, i64>(0))? {
                covered.insert(row?);
            }
        } else {
            let sql = format!(
                "SELECT DISTINCT d.task_id \
                 FROM task_dependencies d \
                 JOIN tasks pre ON pre.id = d.depends_on_task_id AND pre.org_id = d.org_id \
                 WHERE d.org_id = ? AND d.task_id IN ({marks}) \
                   AND pre.status NOT IN ('done', 'cancelled')"
            );
            let args = std::iter::once(SqlValue::Text(org_id.to_string()))
                .chain(chunk.iter().map(|&id| SqlValue::Integer(id)));
            let mut stmt = conn.prepare(&sql)?;
            for row in stmt.query_map(params_from_iter(args), |r| r.get::<_, i64>(0))? {
                covered.insert(row?);
            }
        }
    }

    // Pending approvals naming any of these tasks under `task_id` or `parent_task_id`.
    let mut stmt = conn.prepare("SELECT payload FROM approvals WHERE org_id = ?1 AND status = 'pending'")?;
    for row in stmt.query_map([org_id], |r| r.get::<_, Option<String>>(0))? {
        let Some(raw) = row? else { continue };
        let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&raw) else { continue };
        for key in ["task_id", "parent_task_id"] {
            let id = match obj.get(key) {
                Some(Value::Number(n)) => n.as_i64(),
                Some(Value::String(s)) => s.parse::<i64>().ok(),
                _ => None,
            };
            if let Some(tid) = id
                && wanted.contains(&tid)
            {
                covered.insert(tid);
            }
        }
    }

    Ok(covered)
}

fn count_other_open_sessions(conn: &Connection, session: &SessionInfo) -> UaResult<i64> {
    Ok(conn.query_row(
        "SELECT COUNT(*) \
         FROM agent_sessions s \
         JOIN agent_sessions o ON o.org_id = s.org_id AND o.agent = s.agent AND o.id != s.id \
         WHERE s.id = ?1 AND s.org_id = ?2 \
           AND o.status IN ('starting', 'running', 'waiting')",
        params![&session.id, &session.org_id],
        |r| r.get(0),
    )?)
}
