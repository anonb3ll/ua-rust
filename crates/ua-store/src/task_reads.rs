//! Tenant-scoped reads of single task fields for other domains
//! (`docs/store.md`). Every query binds `org_id`, and a task in another
//! organization reads exactly like a missing one (`Ok(None)`).

use rusqlite::{Connection, OptionalExtension, params};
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
