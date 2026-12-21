//! The dispatch-run rows of `session_credentials` (`kind = 'dispatch'`): the
//! run-scoped credential the hub mints when it launches a local dispatch
//! harness that opts in (`pass_agent_token`).
//!
//! A dispatch row is bound to an organization, an agent (its label, and the
//! agent id the identity part fills from it), a task, a run and the run's
//! fence. Its node fields hold the empty value (`node = ''`, `item_id = ''`,
//! `attempt = 0`); the shape triggers of `session_credentials.v2.kind` refuse
//! any other mix, and refuse a row changing its kind or, for a dispatch row,
//! its binding. A node row can therefore never be read as a dispatch row, nor
//! the other way round.
//!
//! The table stores the SHA-256 of the value only. Nothing here sees a
//! value. The SQL lives here, as the raw-SQL ratchet asks of new SQL
//! (`docs/store.md`); the node rows' SQL predates it and stays in
//! `ua-tools`. No function here keys on a label: each keys on the
//! organization, a run id or a credential id. Timestamps come from the
//! caller.

use rusqlite::{Connection, params};

use ua_core::UaResult;

/// The values of a new dispatch credential row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewDispatchCredential<'a> {
    pub org_id: &'a str,
    /// Public handle, 16 hex characters.
    pub credential_id: &'a str,
    /// SHA-256 (hex) of the value. The value itself is never stored.
    pub token_sha256: &'a str,
    /// The run's agent, as the run records it.
    pub agent_label: &'a str,
    /// The run's agent id, when the run records one. `None` lets the
    /// identity fill trigger resolve it from the label.
    pub agent_id: Option<&'a str>,
    pub task_id: i64,
    pub run_id: &'a str,
    /// The run's fence at launch.
    pub fence: i64,
    /// The tool ceiling at mint, as a JSON array.
    pub tools_json: &'a str,
    pub issued_by: &'a str,
    pub issued_at: &'a str,
    /// The wall-clock deadline; the idle deadline is the same (a dispatch
    /// credential has no idle window).
    pub expires_at: &'a str,
}

/// Insert one dispatch credential row.
pub fn insert_dispatch_credential(c: &Connection, n: &NewDispatchCredential<'_>) -> UaResult<()> {
    c.execute(
        "INSERT INTO session_credentials (org_id, kind, credential_id, token_sha256, agent_label, agent_id, \
         node, item_id, attempt, task_id, run_id, fence, tools_json, issued_by, issued_at, idle_expires_at, \
         expires_at) \
         VALUES (?1, 'dispatch', ?2, ?3, ?4, ?5, '', '', 0, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?12)",
        params![
            n.org_id,
            n.credential_id,
            n.token_sha256,
            n.agent_label,
            n.agent_id,
            n.task_id,
            n.run_id,
            n.fence,
            n.tools_json,
            n.issued_by,
            n.issued_at,
            n.expires_at,
        ],
    )?;
    Ok(())
}

/// The active (not revoked) dispatch credentials of run `run_id` in
/// organization `org`, as `(credential_id, fence)`, oldest first.
pub fn active_dispatch_credentials(c: &Connection, org: &str, run_id: &str) -> UaResult<Vec<(String, i64)>> {
    let mut stmt = c.prepare(
        "SELECT credential_id, fence FROM session_credentials \
         WHERE org_id = ?1 AND kind = 'dispatch' AND run_id = ?2 AND revoked_at IS NULL \
         ORDER BY issued_at, credential_id",
    )?;
    let rows = stmt.query_map(params![org, run_id], |r| Ok((r.get(0)?, r.get(1)?)))?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Revoke dispatch credential `credential_id` of organization `org` at `ts`
/// for `reason`. Returns whether a row changed (false when it was already
/// revoked, or is not a dispatch credential of that organization).
pub fn revoke_dispatch_credential(
    c: &Connection,
    org: &str,
    credential_id: &str,
    ts: &str,
    reason: &str,
) -> UaResult<bool> {
    let n = c.execute(
        "UPDATE session_credentials SET revoked_at = ?3, revoke_reason = ?4 \
         WHERE org_id = ?1 AND credential_id = ?2 AND kind = 'dispatch' AND revoked_at IS NULL",
        params![org, credential_id, ts, reason],
    )?;
    Ok(n == 1)
}

/// Active session credential metadata bound to a `(org_id, task_id, agent_id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveTaskCredential {
    pub credential_id: String,
    pub kind: String,
    pub item_id: String,
    pub run_id: Option<String>,
}

/// Return all active (not revoked) session credentials in `org` bound to
/// `task_id` and `agent_id`, oldest first. Keys strictly on immutable ids.
pub fn active_credentials_for_task_agent(
    c: &Connection,
    org: &str,
    task_id: i64,
    agent_id: &str,
) -> UaResult<Vec<ActiveTaskCredential>> {
    let mut stmt = c.prepare(
        "SELECT credential_id, kind, item_id, run_id \
         FROM session_credentials \
         WHERE org_id = ?1 AND task_id = ?2 AND agent_id = ?3 AND revoked_at IS NULL \
         ORDER BY issued_at, credential_id",
    )?;
    let rows = stmt.query_map(params![org, task_id, agent_id], |r| {
        Ok(ActiveTaskCredential {
            credential_id: r.get(0)?,
            kind: r.get(1)?,
            item_id: r.get(2)?,
            run_id: r.get(3)?,
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

/// Revoke any active session credential (node or dispatch) `credential_id` in
/// `org` at `ts` for `reason`. Returns `true` if a row was revoked.
pub fn revoke_credential(
    c: &Connection,
    org: &str,
    credential_id: &str,
    ts: &str,
    reason: &str,
) -> UaResult<bool> {
    let n = c.execute(
        "UPDATE session_credentials SET revoked_at = ?3, revoke_reason = ?4 \
         WHERE org_id = ?1 AND credential_id = ?2 AND revoked_at IS NULL",
        params![org, credential_id, ts, reason],
    )?;
    Ok(n == 1)
}
