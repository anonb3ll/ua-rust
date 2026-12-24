//! Repository traits and SQLite implementation for task-scoped dependency
//! reads (`docs/store.md`).
//!
//! Every query binds `org_id` explicitly and enforces the caller's edge
//! `limit` in SQL (fetching `limit + 1` to report `truncated` without ever
//! exceeding the admitted bound). The default organization stores active task
//! dependencies in `graph_nodes`/`graph_edges` (`kind = 'depends_on'`,
//! `state = 'active'`, `valid_to IS NULL`), while non-default organizations
//! use `task_dependencies`.

use std::collections::HashMap;

use rusqlite::{Connection, params, types::Value as SqlValue};
use ua_core::UaResult;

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

/// Bounded result of listing one task's active dependency edges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskDependencyEdges {
    pub edges: Vec<TaskDependencyEdge>,
    pub truncated: bool,
}

/// Bounded result of counting outgoing active dependencies for a set of tasks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardDependencyCounts {
    pub counts: HashMap<i64, i64>,
    pub truncated: bool,
}

/// Tenant-scoped reads over task dependency edges.
pub trait TaskDependenciesRead {
    /// Outgoing (`task_id == id`) and incoming (`depends_on_task_id == id`)
    /// active dependency edges for `task_id` in `org_id`, ordered by `id`
    /// ascending and strictly bounded to at most `limit` edges.
    fn list_task_dependency_edges_for_task(
        &mut self,
        org_id: &str,
        task_id: i64,
        limit: i64,
    ) -> UaResult<TaskDependencyEdges>;

    /// Outgoing dependency counts for `task_ids` within `org_id`, queried in
    /// bounded chunks and strictly bounded to at most `limit` total edges
    /// across all chunks. Sets `truncated: true` if more than `limit` active
    /// outgoing edges exist among `task_ids`.
    fn count_outgoing_task_dependencies(
        &mut self,
        org_id: &str,
        task_ids: &[i64],
        limit: i64,
    ) -> UaResult<BoardDependencyCounts>;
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

fn list_edges_for_task_sql(
    c: &Connection,
    org_id: &str,
    task_id: i64,
    limit: i64,
) -> UaResult<TaskDependencyEdges> {
    if limit <= 0 {
        return Ok(TaskDependencyEdges { edges: Vec::new(), truncated: false });
    }
    let fetch_limit = limit.saturating_add(1);
    let sql = "SELECT id, task_id, depends_on_task_id, created_by FROM ( \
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
         ) ORDER BY id ASC LIMIT ?3";
    let mut stmt = c.prepare(sql)?;
    let mut edges: Vec<TaskDependencyEdge> = stmt
        .query_map(params![org_id, task_id, fetch_limit], |r| {
            Ok(TaskDependencyEdge {
                id: r.get(0)?,
                task_id: r.get(1)?,
                depends_on_task_id: r.get(2)?,
                created_by: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
            })
        })?
        .collect::<Result<_, _>>()?;
    let truncated = (edges.len() as i64) > limit;
    edges.truncate(limit as usize);
    Ok(TaskDependencyEdges { edges, truncated })
}

fn count_outgoing_sql(
    c: &Connection,
    org_id: &str,
    task_ids: &[i64],
    limit: i64,
) -> UaResult<BoardDependencyCounts> {
    if limit <= 0 || task_ids.is_empty() {
        return Ok(BoardDependencyCounts { counts: HashMap::new(), truncated: false });
    }
    let mut counts: HashMap<i64, i64> = HashMap::new();
    let mut remaining = limit;
    let mut truncated = false;
    for chunk in task_ids.chunks(DEP_COUNT_CHUNK) {
        let fetch_limit = remaining.saturating_add(1);
        let placeholders = vec!["?"; chunk.len()].join(", ");
        let rows_task_ids: Vec<i64> = {
            let sql = format!(
                "SELECT CAST(src.external_id AS INTEGER) AS task_id \
                 FROM graph_nodes src \
                 JOIN graph_edges e ON e.org_id = src.org_id AND e.src_id = src.id \
                 JOIN graph_nodes dst ON dst.org_id = e.org_id AND dst.id = e.dst_id AND dst.kind = 'task' \
                 WHERE src.org_id = ? \
                   AND src.kind = 'task' \
                   AND src.external_id IN ({placeholders}) \
                   AND e.kind = 'depends_on' \
                   AND e.state = 'active' \
                   AND e.valid_to IS NULL \
                 LIMIT ?"
            );
            let mut stmt = c.prepare(&sql)?;
            let args = std::iter::once(SqlValue::Text(org_id.to_string()))
                .chain(chunk.iter().map(|id| SqlValue::Text(id.to_string())))
                .chain(std::iter::once(SqlValue::Integer(fetch_limit)));
            stmt.query_map(rusqlite::params_from_iter(args), |r| r.get::<_, i64>(0))?
                .collect::<Result<_, _>>()?
        };

        for task_id in rows_task_ids {
            if remaining == 0 {
                truncated = true;
                return Ok(BoardDependencyCounts { counts, truncated });
            }
            *counts.entry(task_id).or_default() += 1;
            remaining -= 1;
        }
    }
    Ok(BoardDependencyCounts { counts, truncated })
}

impl TaskDependenciesRead for SqliteTaskDependencies<'_> {
    fn list_task_dependency_edges_for_task(
        &mut self,
        org_id: &str,
        task_id: i64,
        limit: i64,
    ) -> UaResult<TaskDependencyEdges> {
        list_edges_for_task_sql(self.conn, org_id, task_id, limit)
    }

    fn count_outgoing_task_dependencies(
        &mut self,
        org_id: &str,
        task_ids: &[i64],
        limit: i64,
    ) -> UaResult<BoardDependencyCounts> {
        count_outgoing_sql(self.conn, org_id, task_ids, limit)
    }
}

impl TaskDependenciesRead for WriteTx<'_> {
    fn list_task_dependency_edges_for_task(
        &mut self,
        org_id: &str,
        task_id: i64,
        limit: i64,
    ) -> UaResult<TaskDependencyEdges> {
        list_edges_for_task_sql(self, org_id, task_id, limit)
    }

    fn count_outgoing_task_dependencies(
        &mut self,
        org_id: &str,
        task_ids: &[i64],
        limit: i64,
    ) -> UaResult<BoardDependencyCounts> {
        count_outgoing_sql(self, org_id, task_ids, limit)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_conn() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(
            "CREATE TABLE graph_nodes (
                id TEXT PRIMARY KEY,
                org_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                external_id TEXT NOT NULL
            );
            CREATE TABLE graph_edges (
                id TEXT PRIMARY KEY,
                org_id TEXT NOT NULL,
                src_id TEXT NOT NULL,
                dst_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                state TEXT NOT NULL DEFAULT 'active',
                asserted_by TEXT NOT NULL,
                valid_to TEXT,
                meta_json TEXT
            );",
        )
        .unwrap();
        conn
    }

    fn seed_dep(conn: &Connection, dep_id: i64, org_id: &str, task_id: i64, depends_on_task_id: i64) {
        let src = format!("{org_id}:task:{task_id}");
        let dst = format!("{org_id}:task:{depends_on_task_id}");
        conn.execute(
            "INSERT OR IGNORE INTO graph_nodes (id, org_id, kind, external_id) VALUES (?1, ?2, 'task', ?3)",
            params![src, org_id, task_id.to_string()],
        )
        .unwrap();
        conn.execute(
            "INSERT OR IGNORE INTO graph_nodes (id, org_id, kind, external_id) VALUES (?1, ?2, 'task', ?3)",
            params![dst, org_id, depends_on_task_id.to_string()],
        )
        .unwrap();
        let edge_id = format!("edge:{dep_id}");
        let meta = format!(r#"{{"dependency_id":{dep_id}}}"#);
        conn.execute(
            "INSERT INTO graph_edges (id, org_id, src_id, dst_id, kind, state, asserted_by, valid_to, meta_json) \
             VALUES (?1, ?2, ?3, ?4, 'depends_on', 'active', 'builder-1', NULL, ?5)",
            params![edge_id, org_id, src, dst, meta],
        )
        .unwrap();
    }

    #[test]
    fn task_edges_and_board_counts_strictly_enforce_sql_limit_and_report_truncation() {
        let conn = test_conn();
        for (idx, (task_id, dep_id)) in [(10, 1), (10, 2), (10, 3), (20, 1)].into_iter().enumerate() {
            seed_dep(&conn, (idx + 1) as i64, "org-b", task_id, dep_id);
        }

        let mut repo = SqliteTaskDependencies::new(&conn);
        let bounded = repo.list_task_dependency_edges_for_task("org-b", 10, 2).unwrap();
        assert_eq!(bounded.edges.len(), 2);
        assert!(bounded.truncated);

        let full = repo.list_task_dependency_edges_for_task("org-b", 10, 3).unwrap();
        assert_eq!(full.edges.len(), 3);
        assert!(!full.truncated);

        let bounded_counts = repo.count_outgoing_task_dependencies("org-b", &[10, 20], 3).unwrap();
        let total_counted: i64 = bounded_counts.counts.values().sum();
        assert_eq!(total_counted, 3);
        assert!(bounded_counts.truncated);

        let full_counts = repo.count_outgoing_task_dependencies("org-b", &[10, 20], 4).unwrap();
        assert_eq!(full_counts.counts.get(&10).copied(), Some(3));
        assert_eq!(full_counts.counts.get(&20).copied(), Some(1));
        assert!(!full_counts.truncated);
    }

    #[test]
    fn non_default_org_queries_isolate_by_org_id() {
        let conn = test_conn();
        for (idx, (org_id, task_id, dep_id)) in
            [("org-b", 10, 1), ("org-b", 20, 10), ("org-c", 10, 2), ("org-c", 10, 3), ("org-c", 30, 10)]
                .into_iter()
                .enumerate()
        {
            seed_dep(&conn, (idx + 1) as i64, org_id, task_id, dep_id);
        }

        let mut repo = SqliteTaskDependencies::new(&conn);
        let org_b_edges = repo.list_task_dependency_edges_for_task("org-b", 10, 100).unwrap();
        assert!(!org_b_edges.truncated);
        assert_eq!(
            org_b_edges.edges.iter().map(|e| (e.task_id, e.depends_on_task_id)).collect::<Vec<_>>(),
            vec![(10, 1), (20, 10)]
        );

        let org_b_counts = repo.count_outgoing_task_dependencies("org-b", &[10, 20, 30], 100).unwrap();
        assert!(!org_b_counts.truncated);
        assert_eq!(org_b_counts.counts.get(&10).copied(), Some(1));
        assert_eq!(org_b_counts.counts.get(&20).copied(), Some(1));
        assert_eq!(org_b_counts.counts.get(&30).copied(), None);

        let org_c_counts = repo.count_outgoing_task_dependencies("org-c", &[10, 20, 30], 100).unwrap();
        assert!(!org_c_counts.truncated);
        assert_eq!(org_c_counts.counts.get(&10).copied(), Some(2));
        assert_eq!(org_c_counts.counts.get(&20).copied(), None);
        assert_eq!(org_c_counts.counts.get(&30).copied(), Some(1));
    }
}
