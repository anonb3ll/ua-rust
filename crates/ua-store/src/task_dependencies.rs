//! Repository traits and SQLite implementation for task-scoped dependency
//! reads (`docs/store.md`).
//!
//! Every query binds `org_id` explicitly. The default organization stores
//! active task dependencies in `graph_nodes`/`graph_edges` (`kind = 'depends_on'`,
//! `state = 'active'`, `valid_to IS NULL`), while non-default organizations use
//! `task_dependencies`.

use std::collections::HashMap;

use rusqlite::{Connection, params, types::Value as SqlValue};
use ua_core::{DEFAULT_ORG, UaResult};

use crate::WriteTx;

/// Maximum task IDs per `IN (...)` chunk when aggregating outgoing dependency
/// counts for board views, staying well below SQLite's parameter limit.
const DEP_COUNT_CHUNK: usize = 400;

/// One active dependency edge between two tasks in an organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskDependencyEdge {
    pub id: i64,
    pub task_id: i64,
    pub depends_on_task_id: i64,
    pub created_by: String,
}

/// Tenant-scoped reads over task dependency edges.
pub trait TaskDependenciesRead {
    /// Outgoing (`task_id == id`) and incoming (`depends_on_task_id == id`)
    /// active dependency edges for `task_id` in `org_id`, ordered by `id` ascending.
    fn list_task_dependency_edges_for_task(
        &mut self,
        org_id: &str,
        task_id: i64,
    ) -> UaResult<Vec<TaskDependencyEdge>>;

    /// Exact outgoing dependency counts for each task ID in `task_ids` within
    /// `org_id`, queried in bounded chunks so counts never truncate past
    /// org-wide row caps.
    fn count_outgoing_task_dependencies(
        &mut self,
        org_id: &str,
        task_ids: &[i64],
    ) -> UaResult<HashMap<i64, i64>>;
}

/// Thin read adapter over a pooled read-only SQLite connection.
pub struct SqliteTaskDependencies<'a> {
    conn: &'a Connection,
}

impl<'a> SqliteTaskDependencies<'a> {
    pub fn new(conn: &'a Connection) -> Self {
        Self { conn }
    }
}

fn list_edges_for_task_sql(c: &Connection, org_id: &str, task_id: i64) -> UaResult<Vec<TaskDependencyEdge>> {
    let sql = if org_id == DEFAULT_ORG {
        "SELECT id, task_id, depends_on_task_id, created_by FROM ( \
             SELECT COALESCE(json_extract(e.meta_json, '$.dependency_id'), e.rowid) AS id, \
                    CAST(src.external_id AS INTEGER) AS task_id, \
                    CAST(dst.external_id AS INTEGER) AS depends_on_task_id, \
                    COALESCE(json_extract(e.meta_json, '$.legacy_created_by'), e.asserted_by) AS created_by \
             FROM graph_nodes src \
             JOIN graph_edges e ON e.org_id = src.org_id AND e.src_id = src.id \
             JOIN graph_nodes dst ON dst.org_id = e.org_id AND dst.id = e.dst_id AND dst.kind = 'task' \
             WHERE src.org_id = ?1 \
               AND src.kind = 'task' \
               AND src.external_id = CAST(?2 AS TEXT) \
               AND e.kind = 'depends_on' \
               AND e.state = 'active' \
               AND e.valid_to IS NULL \
             UNION ALL \
             SELECT COALESCE(json_extract(e.meta_json, '$.dependency_id'), e.rowid) AS id, \
                    CAST(src.external_id AS INTEGER) AS task_id, \
                    CAST(dst.external_id AS INTEGER) AS depends_on_task_id, \
                    COALESCE(json_extract(e.meta_json, '$.legacy_created_by'), e.asserted_by) AS created_by \
             FROM graph_nodes dst \
             JOIN graph_edges e ON e.org_id = dst.org_id AND e.dst_id = dst.id \
             JOIN graph_nodes src ON src.org_id = e.org_id AND src.id = e.src_id AND src.kind = 'task' \
             WHERE dst.org_id = ?1 \
               AND dst.kind = 'task' \
               AND dst.external_id = CAST(?2 AS TEXT) \
               AND e.kind = 'depends_on' \
               AND e.state = 'active' \
               AND e.valid_to IS NULL \
         ) ORDER BY id ASC"
    } else {
        "SELECT id, task_id, depends_on_task_id, created_by \
         FROM task_dependencies \
         WHERE org_id = ?1 AND (task_id = ?2 OR depends_on_task_id = ?2) \
         ORDER BY id ASC"
    };
    let mut stmt = c.prepare(sql)?;
    let rows = stmt.query_map(params![org_id, task_id], |r| {
        Ok(TaskDependencyEdge {
            id: r.get(0)?,
            task_id: r.get(1)?,
            depends_on_task_id: r.get(2)?,
            created_by: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
        })
    })?;
    Ok(rows.collect::<Result<_, _>>()?)
}

fn count_outgoing_sql(c: &Connection, org_id: &str, task_ids: &[i64]) -> UaResult<HashMap<i64, i64>> {
    let mut counts: HashMap<i64, i64> = HashMap::new();
    for chunk in task_ids.chunks(DEP_COUNT_CHUNK) {
        let placeholders = vec!["?"; chunk.len()].join(", ");
        if org_id == DEFAULT_ORG {
            let sql = format!(
                "SELECT CAST(src.external_id AS INTEGER) AS task_id, COUNT(*) AS cnt \
                 FROM graph_nodes src \
                 JOIN graph_edges e ON e.org_id = src.org_id AND e.src_id = src.id \
                 JOIN graph_nodes dst ON dst.org_id = e.org_id AND dst.id = e.dst_id AND dst.kind = 'task' \
                 WHERE src.org_id = ? \
                   AND src.kind = 'task' \
                   AND src.external_id IN ({placeholders}) \
                   AND e.kind = 'depends_on' \
                   AND e.state = 'active' \
                   AND e.valid_to IS NULL \
                 GROUP BY src.external_id"
            );
            let mut stmt = c.prepare(&sql)?;
            let args = std::iter::once(SqlValue::Text(org_id.to_string()))
                .chain(chunk.iter().map(|id| SqlValue::Text(id.to_string())));
            let rows = stmt.query_map(rusqlite::params_from_iter(args), |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
            })?;
            for row in rows {
                let (task_id, cnt) = row?;
                *counts.entry(task_id).or_default() += cnt;
            }
        } else {
            let sql = format!(
                "SELECT task_id, COUNT(*) AS cnt \
                 FROM task_dependencies \
                 WHERE org_id = ? AND task_id IN ({placeholders}) \
                 GROUP BY task_id"
            );
            let mut stmt = c.prepare(&sql)?;
            let args = std::iter::once(SqlValue::Text(org_id.to_string()))
                .chain(chunk.iter().map(|&id| SqlValue::Integer(id)));
            let rows = stmt.query_map(rusqlite::params_from_iter(args), |r| {
                Ok((r.get::<_, i64>(0)?, r.get::<_, i64>(1)?))
            })?;
            for row in rows {
                let (task_id, cnt) = row?;
                *counts.entry(task_id).or_default() += cnt;
            }
        }
    }
    Ok(counts)
}

impl TaskDependenciesRead for SqliteTaskDependencies<'_> {
    fn list_task_dependency_edges_for_task(
        &mut self,
        org_id: &str,
        task_id: i64,
    ) -> UaResult<Vec<TaskDependencyEdge>> {
        list_edges_for_task_sql(self.conn, org_id, task_id)
    }

    fn count_outgoing_task_dependencies(
        &mut self,
        org_id: &str,
        task_ids: &[i64],
    ) -> UaResult<HashMap<i64, i64>> {
        count_outgoing_sql(self.conn, org_id, task_ids)
    }
}

impl TaskDependenciesRead for WriteTx<'_> {
    fn list_task_dependency_edges_for_task(
        &mut self,
        org_id: &str,
        task_id: i64,
    ) -> UaResult<Vec<TaskDependencyEdge>> {
        list_edges_for_task_sql(self, org_id, task_id)
    }

    fn count_outgoing_task_dependencies(
        &mut self,
        org_id: &str,
        task_ids: &[i64],
    ) -> UaResult<HashMap<i64, i64>> {
        count_outgoing_sql(self, org_id, task_ids)
    }
}
