//! Repository traits and SQLite implementation for `agent_sessions`
//! maintenance reads (`docs/store.md`), and what a session says it is doing
//! (`docs/attention.md`, slice 1).

use rusqlite::{Connection, OptionalExtension, params, types::Value as SqlValue};
use serde_json::json;
use ua_core::UaResult;

use crate::WriteTx;
use crate::ledger::{self, EventInput};
use crate::schema::SchemaPart;

/// `agent_sessions.doing` and `doing_at`: one line the agent wrote about its
/// current step, and when it wrote it. NULL when it has said nothing.
pub const DOING_SCHEMA: SchemaPart = SchemaPart {
    name: "sessions.v3.doing",
    sql: "
ALTER TABLE agent_sessions ADD COLUMN doing TEXT;
ALTER TABLE agent_sessions ADD COLUMN doing_at TEXT;
",
};

/// Ledger channel for a changed task link or `doing` line. The event names
/// ids and which fields changed, never the line itself.
pub const CHANNEL_STATUS: &str = "agent.session.status";

/// What to change on one session; `None` leaves a field as it is.
#[derive(Debug, Clone, Copy, Default)]
pub struct StatusChange<'a> {
    pub task_id: Option<i64>,
    /// `Some("")` clears the line.
    pub doing: Option<&'a str>,
}

/// Whose session a row is and how it stands.
#[derive(Debug, Clone)]
pub struct SessionOwner {
    pub agent: String,
    pub status: String,
    pub exit_status: Option<String>,
}

/// The owner of session `id` of `org`; another organization's session reads
/// as missing.
pub fn owner(conn: &Connection, org: &str, id: &str) -> UaResult<Option<SessionOwner>> {
    Ok(conn
        .query_row(
            "SELECT agent, status, exit_status FROM agent_sessions WHERE org_id = ?1 AND id = ?2",
            params![org, id],
            |r| Ok(SessionOwner { agent: r.get(0)?, status: r.get(1)?, exit_status: r.get(2)? }),
        )
        .optional()?)
}

/// An open session of one agent: what an approver is shown about a requester.
#[derive(Debug, Clone)]
pub struct OpenSession {
    pub id: String,
    pub status: String,
    pub last_heartbeat_at: String,
    /// The task the session names, and that task's title when it is `org`'s.
    pub task_id: Option<i64>,
    pub task_title: Option<String>,
    pub doing: Option<String>,
    pub doing_at: Option<String>,
}

/// The sessions of `org` bound to agent `agent_id` that nobody ended, the last
/// seen first. Keyed on the id, never on the label: the next holder of a label
/// must not speak for the agent that asked.
pub fn open_of_agent(conn: &Connection, org: &str, agent_id: &str) -> UaResult<Vec<OpenSession>> {
    let mut stmt = conn.prepare(
        "SELECT s.id, s.status, s.last_heartbeat_at, s.task_id, t.title, s.doing, s.doing_at \
         FROM agent_sessions s LEFT JOIN tasks t ON t.id = s.task_id AND t.org_id = ?1 \
         WHERE s.org_id = ?1 AND s.agent_id = ?2 AND s.ended_at IS NULL \
         ORDER BY s.last_heartbeat_at DESC, s.id DESC",
    )?;
    let rows = stmt
        .query_map(params![org, agent_id], |r| {
            Ok(OpenSession {
                id: r.get(0)?,
                status: r.get(1)?,
                last_heartbeat_at: r.get(2)?,
                task_id: r.get(3)?,
                task_title: r.get(4)?,
                doing: r.get(5)?,
                doing_at: r.get(6)?,
            })
        })?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

/// Apply `change` to session `id` of organization `org` and append one
/// [`CHANNEL_STATUS`] event when a value changed. Repeating the same line
/// refreshes `doing_at` without an event. Moving from one task to another
/// without a new line clears the old one. Returns whether a value changed;
/// `false` also when `org` has no such session. The caller has checked that
/// the session is its own and that the task is in `org`.
pub fn set_status(
    tx: &mut WriteTx<'_>,
    org: &str,
    id: &str,
    change: StatusChange<'_>,
    source: &str,
    originator: &str,
) -> UaResult<bool> {
    let row: Option<(Option<i64>, Option<String>)> = tx
        .query_row(
            "SELECT task_id, doing FROM agent_sessions WHERE org_id = ?1 AND id = ?2",
            params![org, id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((old_task, old_doing)) = row else { return Ok(false) };
    let task_changed = change.task_id.is_some_and(|t| old_task != Some(t));
    // A line written for one task does not describe the next one.
    let doing = change.doing.or_else(|| (task_changed && old_task.is_some()).then_some(""));
    let new_doing = doing.map(|d| (!d.is_empty()).then_some(d));
    let doing_changed = new_doing.is_some_and(|d| old_doing.as_deref() != d);
    let now = ua_core::time::now();
    if let Some(task_id) = change.task_id.filter(|_| task_changed) {
        tx.execute(
            "UPDATE agent_sessions SET task_id = ?3 WHERE org_id = ?1 AND id = ?2",
            params![org, id, task_id],
        )?;
    }
    if let Some(doing) = new_doing {
        tx.execute(
            "UPDATE agent_sessions SET doing = ?3, doing_at = ?4 WHERE org_id = ?1 AND id = ?2",
            params![org, id, doing, doing.map(|_| &now)],
        )?;
    }
    if task_changed || doing_changed {
        let event = json!({
            "session_id": id,
            "task_id": change.task_id.or(old_task),
            "task_changed": task_changed,
            "doing_changed": doing_changed,
            "source": source,
        });
        ledger::append(tx, EventInput::new(org, CHANNEL_STATUS, event).by(originator))?;
    }
    Ok(task_changed || doing_changed)
}

/// Read-only queries over `agent_sessions`.
pub trait AgentSessionsRead {
    /// Whether any session across organizations with a status in `open_statuses`
    /// has `last_heartbeat_at < cutoff` and therefore needs reaping.
    ///
    /// Maintenance liveness probe matching `reap`'s cross-organization scope:
    /// returns only a boolean without exposing any session rows or tenant data.
    /// Callers pass `cutoff` explicitly; this repository never reads the system
    /// clock.
    fn has_reapable_agent_sessions(&mut self, open_statuses: &[&str], cutoff: &str) -> UaResult<bool>;
}

/// Thin read adapter over a pooled read-only SQLite connection.
pub struct SqliteAgentSessions<'a> {
    conn: &'a Connection,
}

impl<'a> SqliteAgentSessions<'a> {
    pub fn new(conn: &'a Connection) -> Self {
        Self { conn }
    }
}

fn has_reapable_sql(c: &Connection, open_statuses: &[&str], cutoff: &str) -> UaResult<bool> {
    if open_statuses.is_empty() {
        return Ok(false);
    }
    let placeholders = vec!["?"; open_statuses.len()].join(", ");
    let sql = format!(
        "SELECT EXISTS(SELECT 1 FROM agent_sessions WHERE status IN ({placeholders}) AND last_heartbeat_at < ?)"
    );
    let args = open_statuses
        .iter()
        .map(|&s| SqlValue::Text(s.to_string()))
        .chain(std::iter::once(SqlValue::Text(cutoff.to_string())));
    let found: i64 = c.query_row(&sql, rusqlite::params_from_iter(args), |r| r.get(0))?;
    Ok(found != 0)
}

impl AgentSessionsRead for SqliteAgentSessions<'_> {
    fn has_reapable_agent_sessions(&mut self, open_statuses: &[&str], cutoff: &str) -> UaResult<bool> {
        has_reapable_sql(self.conn, open_statuses, cutoff)
    }
}

impl AgentSessionsRead for WriteTx<'_> {
    fn has_reapable_agent_sessions(&mut self, open_statuses: &[&str], cutoff: &str) -> UaResult<bool> {
        has_reapable_sql(self, open_statuses, cutoff)
    }
}
