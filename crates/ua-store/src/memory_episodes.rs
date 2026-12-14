//! Scoped reads and writes for `memory_distill` episodes (`docs/memory.md`
//! §6, task #3054). All SQL for episode lookup, owner lookup and the
//! `episode_key` write lives here so the memory domain and tools reach it
//! through `ua-store` repositories.

use rusqlite::{Connection, OptionalExtension, params};
use ua_core::UaResult;

use crate::WriteTx;

/// The id of the episode note for `key` in `org`, if one exists.
pub fn episode_note_id_for_key(conn: &Connection, org: &str, key: &str) -> UaResult<Option<String>> {
    Ok(conn
        .query_row("SELECT id FROM memory WHERE org_id = ?1 AND episode_key = ?2", params![org, key], |r| {
            r.get::<_, String>(0)
        })
        .optional()?)
}

/// Stamp `episode_key` on the just-created note. The partial unique index
/// `(org_id, episode_key) WHERE episode_key IS NOT NULL` (`memory.episodes.v1`)
/// makes a second first call for the same key fail with a constraint error.
pub fn set_episode_key(tx: &mut WriteTx<'_>, org: &str, id: &str, key: &str) -> UaResult<()> {
    tx.execute("UPDATE memory SET episode_key = ?1 WHERE org_id = ?2 AND id = ?3", params![key, org, id])?;
    Ok(())
}

/// A session row's agent and task, for `memory_distill`'s ownership check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistillSession {
    pub agent: String,
    pub agent_id: Option<String>,
    pub task_id: Option<i64>,
}

/// The session `session_id` of `org` (another organization answers exactly
/// like a missing one).
pub fn session_for_distill(
    conn: &Connection,
    org: &str,
    session_id: &str,
) -> UaResult<Option<DistillSession>> {
    Ok(conn
        .query_row(
            "SELECT agent, agent_id, task_id FROM agent_sessions WHERE id = ?1 AND org_id = ?2",
            params![session_id, org],
            |r| Ok(DistillSession { agent: r.get(0)?, agent_id: r.get(1)?, task_id: r.get(2)? }),
        )
        .optional()?)
}
