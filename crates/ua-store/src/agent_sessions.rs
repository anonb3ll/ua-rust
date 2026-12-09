//! Repository traits and SQLite implementation for `agent_sessions`
//! maintenance reads (`docs/store.md`).

use rusqlite::{Connection, types::Value as SqlValue};
use ua_core::UaResult;

use crate::WriteTx;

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
