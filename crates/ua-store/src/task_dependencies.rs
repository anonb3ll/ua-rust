//! Repository traits and SQLite implementation for task-scoped dependency
//! reads (`docs/store.md`).
//!
//! Every query binds `org_id` explicitly and enforces the caller's edge
//! `limit` in SQL (fetching `limit + 1` to report `truncated` without ever
//! exceeding the admitted bound). Every organization stores active task
//! dependencies in `graph_nodes`/`graph_edges` (`kind = 'depends_on'`,
//! `state = 'active'`, `valid_to IS NULL`).

use std::collections::HashMap;

use rusqlite::{Connection, OptionalExtension, params, types::Value as SqlValue};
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

/// One active outgoing dependency row returned by `dependency_list`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskDependencyListRow {
    pub id: i64,
    pub task_id: i64,
    pub depends_on_task_id: i64,
    pub created_by: String,
    pub created_at: String,
}

/// Bounded result of listing active outgoing task dependencies for an
/// organization (optionally filtered to one `task_id`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskDependencyList {
    pub dependencies: Vec<TaskDependencyListRow>,
    pub truncated: bool,
}

/// Bounded result of counting outgoing active dependencies for a set of tasks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardDependencyCounts {
    pub counts: HashMap<i64, i64>,
    pub truncated: bool,
}

/// Map `graph_edges.asserted_by_kind` to the corresponding `principal_names.kind`.
fn principal_names_kind(asserted_by_kind: &str) -> Option<&'static str> {
    match asserted_by_kind {
        "agent" => Some("agent"),
        "node" => Some("node"),
        "person" => Some("user"),
        _ => None,
    }
}

fn has_principal_names_table(c: &Connection) -> UaResult<bool> {
    Ok(c.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'principal_names'",
        [],
        |_| Ok(true),
    )
    .optional()?
    .unwrap_or(false))
}

struct CreatorDisplayResolver<'a> {
    conn: &'a Connection,
    org_id: &'a str,
    has_principal_names: bool,
    cache: HashMap<(String, String), String>,
}

impl<'a> CreatorDisplayResolver<'a> {
    fn new(conn: &'a Connection, org_id: &'a str) -> UaResult<Self> {
        Ok(Self {
            conn,
            org_id,
            has_principal_names: has_principal_names_table(conn)?,
            cache: HashMap::new(),
        })
    }

    fn resolve(
        &mut self,
        legacy_created_by: Option<String>,
        asserted_by_kind: &str,
        asserted_by: String,
    ) -> UaResult<String> {
        if let Some(legacy) = legacy_created_by {
            return Ok(legacy);
        }
        if !self.has_principal_names {
            return Ok(asserted_by);
        }
        let Some(pn_kind) = principal_names_kind(asserted_by_kind) else {
            return Ok(asserted_by);
        };
        let key = (pn_kind.to_string(), asserted_by.clone());
        if let Some(cached) = self.cache.get(&key) {
            return Ok(cached.clone());
        }
        // Prefer the currently open interval (`to_at IS NULL`) so a renamed
        // principal displays its current name; fall back to the most recent closed
        // interval for forgotten/removed principals (keyed strictly by immutable
        // `id`, never reusing another principal's name), and finally to the raw id
        // when no `principal_names` row exists in `org_id`.
        let resolved: Option<String> = self
            .conn
            .query_row(
                "SELECT label FROM principal_names \
                 WHERE org_id = ?1 AND kind = ?2 AND id = ?3 \
                 ORDER BY (to_at IS NOT NULL) ASC, seq DESC \
                 LIMIT 1",
                params![self.org_id, pn_kind, &asserted_by],
                |r| r.get(0),
            )
            .optional()?;
        let display = resolved.unwrap_or(asserted_by);
        self.cache.insert(key, display.clone());
        Ok(display)
    }
}

/// Resolve a dependency edge's human-readable `created_by` display string:
/// preserves `legacy_created_by` verbatim on migrated rows, resolves immutable
/// principal ids (`agent`, `node`, `person` -> `principal_names.kind = 'user'`)
/// inside `org_id` (current name when active/renamed, last held name when
/// forgotten/removed), and safely falls back to `asserted_by` when unresolved.
pub fn resolve_creator_display(
    c: &Connection,
    org_id: &str,
    legacy_created_by: Option<&str>,
    asserted_by_kind: &str,
    asserted_by: &str,
) -> UaResult<String> {
    if let Some(legacy) = legacy_created_by {
        return Ok(legacy.to_string());
    }
    CreatorDisplayResolver::new(c, org_id)?.resolve(None, asserted_by_kind, asserted_by.to_string())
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

    /// Active outgoing dependency edges for `org_id`, optionally filtered to
    /// `task_id`, ordered by `id` ascending and strictly bounded to at most
    /// `limit` rows.
    fn list_outgoing_task_dependencies(
        &mut self,
        org_id: &str,
        task_id: Option<i64>,
        limit: i64,
    ) -> UaResult<TaskDependencyList>;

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
    let sql = "SELECT id, task_id, depends_on_task_id, legacy_created_by, asserted_by_kind, asserted_by FROM ( \
             SELECT COALESCE(json_extract(e.meta_json, '$.dependency_id'), e.rowid) AS id, \
                    CAST(src.external_id AS INTEGER) AS task_id, \
                    CAST(dst.external_id AS INTEGER) AS depends_on_task_id, \
                    json_extract(e.meta_json, '$.legacy_created_by') AS legacy_created_by, \
                    e.asserted_by_kind AS asserted_by_kind, \
                    e.asserted_by AS asserted_by \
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
                    json_extract(e.meta_json, '$.legacy_created_by') AS legacy_created_by, \
                    e.asserted_by_kind AS asserted_by_kind, \
                    e.asserted_by AS asserted_by \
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
    struct RawEdge {
        id: i64,
        task_id: i64,
        depends_on_task_id: i64,
        legacy_created_by: Option<String>,
        asserted_by_kind: String,
        asserted_by: String,
    }
    let mut stmt = c.prepare(sql)?;
    let mut raw_edges: Vec<RawEdge> = stmt
        .query_map(params![org_id, task_id, fetch_limit], |r| {
            Ok(RawEdge {
                id: r.get(0)?,
                task_id: r.get(1)?,
                depends_on_task_id: r.get(2)?,
                legacy_created_by: r.get(3)?,
                asserted_by_kind: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                asserted_by: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
            })
        })?
        .collect::<Result<_, _>>()?;
    let truncated = (raw_edges.len() as i64) > limit;
    raw_edges.truncate(limit as usize);
    let mut resolver = CreatorDisplayResolver::new(c, org_id)?;
    let mut edges = Vec::with_capacity(raw_edges.len());
    for raw in raw_edges {
        let created_by = resolver.resolve(raw.legacy_created_by, &raw.asserted_by_kind, raw.asserted_by)?;
        edges.push(TaskDependencyEdge {
            id: raw.id,
            task_id: raw.task_id,
            depends_on_task_id: raw.depends_on_task_id,
            created_by,
        });
    }
    Ok(TaskDependencyEdges { edges, truncated })
}

fn list_outgoing_sql(
    c: &Connection,
    org_id: &str,
    task_id: Option<i64>,
    limit: i64,
) -> UaResult<TaskDependencyList> {
    if limit <= 0 {
        return Ok(TaskDependencyList { dependencies: Vec::new(), truncated: false });
    }
    let fetch_limit = limit.saturating_add(1);
    struct RawRow {
        id: i64,
        task_id: i64,
        depends_on_task_id: i64,
        legacy_created_by: Option<String>,
        asserted_by_kind: String,
        asserted_by: String,
        created_at: String,
    }
    let mut stmt = c.prepare(
        "SELECT COALESCE(json_extract(e.meta_json, '$.dependency_id'), e.rowid) AS id, \
                CAST(src.external_id AS INTEGER) AS task_id, \
                CAST(dst.external_id AS INTEGER) AS depends_on_task_id, \
                json_extract(e.meta_json, '$.legacy_created_by') AS legacy_created_by, \
                e.asserted_by_kind AS asserted_by_kind, \
                e.asserted_by AS asserted_by, \
                COALESCE(json_extract(e.meta_json, '$.legacy_created_at'), e.valid_from) AS created_at \
         FROM graph_edges e \
         JOIN graph_nodes src ON src.org_id = e.org_id AND src.id = e.src_id AND src.kind = 'task' \
         JOIN graph_nodes dst ON dst.org_id = e.org_id AND dst.id = e.dst_id AND dst.kind = 'task' \
         WHERE e.org_id = ?3 \
           AND e.kind = 'depends_on' \
           AND e.state = 'active' \
           AND e.valid_to IS NULL \
           AND (?1 IS NULL OR src.external_id = CAST(?1 AS TEXT)) \
         ORDER BY id ASC \
         LIMIT ?2",
    )?;
    let mut raw_rows: Vec<RawRow> = stmt
        .query_map(params![task_id, fetch_limit, org_id], |r| {
            Ok(RawRow {
                id: r.get(0)?,
                task_id: r.get(1)?,
                depends_on_task_id: r.get(2)?,
                legacy_created_by: r.get(3)?,
                asserted_by_kind: r.get::<_, Option<String>>(4)?.unwrap_or_default(),
                asserted_by: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                created_at: r.get::<_, Option<String>>(6)?.unwrap_or_default(),
            })
        })?
        .collect::<Result<_, _>>()?;
    let truncated = (raw_rows.len() as i64) > limit;
    raw_rows.truncate(limit as usize);
    let mut resolver = CreatorDisplayResolver::new(c, org_id)?;
    let mut dependencies = Vec::with_capacity(raw_rows.len());
    for raw in raw_rows {
        let created_by = resolver.resolve(raw.legacy_created_by, &raw.asserted_by_kind, raw.asserted_by)?;
        dependencies.push(TaskDependencyListRow {
            id: raw.id,
            task_id: raw.task_id,
            depends_on_task_id: raw.depends_on_task_id,
            created_by,
            created_at: raw.created_at,
        });
    }
    Ok(TaskDependencyList { dependencies, truncated })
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

    fn list_outgoing_task_dependencies(
        &mut self,
        org_id: &str,
        task_id: Option<i64>,
        limit: i64,
    ) -> UaResult<TaskDependencyList> {
        list_outgoing_sql(self.conn, org_id, task_id, limit)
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

    fn list_outgoing_task_dependencies(
        &mut self,
        org_id: &str,
        task_id: Option<i64>,
        limit: i64,
    ) -> UaResult<TaskDependencyList> {
        list_outgoing_sql(self, org_id, task_id, limit)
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
                asserted_by_kind TEXT NOT NULL DEFAULT 'agent',
                valid_from TEXT NOT NULL DEFAULT '2026-01-01T00:00:00+00:00',
                valid_to TEXT,
                meta_json TEXT
            );
            CREATE TABLE principal_names (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                org_id TEXT NOT NULL,
                kind TEXT NOT NULL,
                id TEXT NOT NULL,
                label TEXT NOT NULL COLLATE NOCASE,
                from_at TEXT,
                to_at TEXT
            );",
        )
        .unwrap();
        conn
    }

    fn seed_dep_with_creator(
        conn: &Connection,
        dep_id: i64,
        org_id: &str,
        edge: (i64, i64),
        creator: (&str, &str),
        meta_json: &str,
    ) {
        let (task_id, depends_on_task_id) = edge;
        let (asserted_by, asserted_by_kind) = creator;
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
        conn.execute(
            "INSERT INTO graph_edges (id, org_id, src_id, dst_id, kind, state, asserted_by, asserted_by_kind, valid_to, meta_json) \
             VALUES (?1, ?2, ?3, ?4, 'depends_on', 'active', ?5, ?6, NULL, ?7)",
            params![edge_id, org_id, src, dst, asserted_by, asserted_by_kind, meta_json],
        )
        .unwrap();
    }

    fn seed_dep(conn: &Connection, dep_id: i64, org_id: &str, task_id: i64, depends_on_task_id: i64) {
        let meta = format!(r#"{{"dependency_id":{dep_id}}}"#);
        seed_dep_with_creator(
            conn,
            dep_id,
            org_id,
            (task_id, depends_on_task_id),
            ("builder-1", "agent"),
            &meta,
        );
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

    #[test]
    fn created_by_resolves_principal_names_with_rename_forget_legacy_and_fallback() {
        let conn = test_conn();
        // Active renamed agent: closed interval 'alpha-old', open interval 'alpha-now'.
        conn.execute(
            "INSERT INTO principal_names (org_id, kind, id, label, from_at, to_at) VALUES \
             ('org-b', 'agent', 'agent_01A', 'alpha-old', '2026-01-01T00:00:00+00:00', '2026-01-02T00:00:00+00:00'), \
             ('org-b', 'agent', 'agent_01A', 'alpha-now', '2026-01-02T00:00:00+00:00', NULL), \
             ('org-b', 'agent', 'agent_01F', 'gone-agent', '2026-01-01T00:00:00+00:00', '2026-01-03T00:00:00+00:00'), \
             ('org-b', 'agent', 'agent_02F', 'gone-agent', '2026-01-04T00:00:00+00:00', NULL), \
             ('org-b', 'node',  'node_01N',  'runner-1',  '2026-01-01T00:00:00+00:00', NULL), \
             ('org-b', 'user',  'usr_01U',   'member-old','2026-01-01T00:00:00+00:00', '2026-01-02T00:00:00+00:00'), \
             ('org-b', 'user',  'usr_01U',   'member-now','2026-01-02T00:00:00+00:00', NULL), \
             ('org-c', 'agent', 'agent_01X', 'other-org-secret', '2026-01-01T00:00:00+00:00', NULL)",
            [],
        )
        .unwrap();

        seed_dep_with_creator(&conn, 1, "org-b", (10, 1), ("agent_01A", "agent"), r#"{"dependency_id":1}"#);
        seed_dep_with_creator(&conn, 2, "org-b", (10, 2), ("agent_01F", "agent"), r#"{"dependency_id":2}"#);
        seed_dep_with_creator(&conn, 3, "org-b", (10, 3), ("node_01N", "node"), r#"{"dependency_id":3}"#);
        seed_dep_with_creator(&conn, 4, "org-b", (10, 4), ("usr_01U", "person"), r#"{"dependency_id":4}"#);
        seed_dep_with_creator(
            &conn,
            5,
            "org-b",
            (10, 5),
            ("system", "system"),
            r#"{"dependency_id":5,"legacy_created_by":"legacy-name"}"#,
        );
        // No row in org-b (even though org-c has agent_01X): must fall back to raw id, never leak org-c.
        seed_dep_with_creator(&conn, 6, "org-b", (10, 6), ("agent_01X", "agent"), r#"{"dependency_id":6}"#);
        seed_dep_with_creator(&conn, 7, "org-b", (20, 10), ("system", "system"), r#"{"dependency_id":7}"#);

        let mut repo = SqliteTaskDependencies::new(&conn);
        let for_task = repo.list_task_dependency_edges_for_task("org-b", 10, 100).unwrap();
        let by_id: Vec<(i64, &str)> = for_task.edges.iter().map(|e| (e.id, e.created_by.as_str())).collect();
        assert_eq!(
            by_id,
            vec![
                (1, "alpha-now"),
                (2, "gone-agent"),
                (3, "runner-1"),
                (4, "member-now"),
                (5, "legacy-name"),
                (6, "agent_01X"),
                (7, "system"),
            ]
        );

        let listed = repo.list_outgoing_task_dependencies("org-b", Some(10), 100).unwrap();
        assert!(!listed.truncated);
        let listed_by_id: Vec<(i64, &str)> =
            listed.dependencies.iter().map(|e| (e.id, e.created_by.as_str())).collect();
        assert_eq!(
            listed_by_id,
            vec![
                (1, "alpha-now"),
                (2, "gone-agent"),
                (3, "runner-1"),
                (4, "member-now"),
                (5, "legacy-name"),
                (6, "agent_01X"),
            ]
        );

        let bounded = repo.list_outgoing_task_dependencies("org-b", None, 2).unwrap();
        assert!(bounded.truncated);
        assert_eq!(bounded.dependencies.len(), 2);
    }
}
