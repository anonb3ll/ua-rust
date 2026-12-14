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
    let mut stmt = conn.prepare(
        "WITH RECURSIVE up(id, parent_id) AS (
            SELECT id, parent_id FROM tasks
            WHERE org_id = ?1 AND id IN (SELECT value FROM json_each(?2))
            UNION
            SELECT t.id, t.parent_id FROM tasks t JOIN up ON t.id = up.parent_id
            WHERE t.org_id = ?1
        ) SELECT id, parent_id FROM up",
    )?;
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
    let mut stmt = conn.prepare(
        "SELECT id, updated_at FROM tasks WHERE org_id = ?1 AND id IN (SELECT value FROM json_each(?2))",
    )?;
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
