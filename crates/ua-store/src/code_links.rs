//! Reads behind the links between code symbols and the tasks that changed
//! them (`docs/graph.md`, "Code symbols").
//!
//! The ledger holds what happened to each merge ([`merge_records`]); the graph
//! holds the links themselves. Writes are in `ua-graph` (`code_links`). Every
//! read names one organization.

use std::collections::BTreeMap;

use rusqlite::{Connection, params};
use serde::Serialize;
use serde_json::Value;
use ua_core::UaResult;

/// A merge was matched to a task and waits to be recorded.
pub const CHANNEL_QUEUED: &str = "agent.code.changes_queued";
/// A merge's links were written.
pub const CHANNEL_RECORDED: &str = "agent.code.changes_recorded";
/// A merge could not be recorded, with the reason.
pub const CHANNEL_SKIPPED: &str = "agent.code.changes_skipped";
/// A match was wrong: its links are closed and stay closed.
pub const CHANNEL_WITHDRAWN: &str = "agent.code.changes_withdrawn";

/// The `assertion_scope` prefix of a `changes` edge.
pub const SCOPE_PREFIX: &str = "commit:";

/// What the ledger says about one (task, merge commit) pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MergeState {
    Pending,
    Recorded,
    Skipped,
    Withdrawn,
}

/// One merge matched to one task, folded from its ledger events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MergeRecord {
    pub task_id: i64,
    pub commit: String,
    pub pr: Option<i64>,
    pub state: MergeState,
    /// Why the last attempt was skipped.
    pub reason: Option<String>,
    /// Attempts skipped since the merge was queued or last recorded.
    pub attempts: u32,
    /// When the state was last set.
    pub at: String,
    /// Links written, and how many of them name a whole file.
    pub symbols: i64,
    pub whole_file: i64,
}

/// Every matched merge of organization `org`, oldest first, optionally only
/// `task_id`'s.
pub fn merge_records(conn: &Connection, org: &str, task_id: Option<i64>) -> UaResult<Vec<MergeRecord>> {
    let mut stmt = conn.prepare_cached(
        "SELECT channel, payload, created_at FROM event_log \
         WHERE org_id = ?1 AND channel IN ('agent.code.changes_queued', 'agent.code.changes_recorded', \
               'agent.code.changes_skipped', 'agent.code.changes_withdrawn') \
           AND (?2 IS NULL OR json_extract(payload, '$.task_id') = ?2) \
         ORDER BY seq",
    )?;
    let mut rows = stmt.query(params![org, task_id])?;
    let mut order: Vec<(i64, String)> = Vec::new();
    let mut by_key: BTreeMap<(i64, String), MergeRecord> = BTreeMap::new();
    while let Some(row) = rows.next()? {
        let (channel, payload, at): (String, String, String) = (row.get(0)?, row.get(1)?, row.get(2)?);
        let payload: Value = serde_json::from_str(&payload).unwrap_or(Value::Null);
        let Some(task) = payload["task_id"].as_i64() else { continue };
        let Some(commit) = payload["commit"].as_str() else {
            // The task was deleted: every merge of it is withdrawn.
            if channel == CHANNEL_WITHDRAWN {
                for rec in by_key.values_mut().filter(|r| r.task_id == task) {
                    rec.state = MergeState::Withdrawn;
                }
            }
            continue;
        };
        let key = (task, commit.to_string());
        let rec = by_key.entry(key.clone()).or_insert_with(|| {
            order.push(key);
            MergeRecord {
                task_id: task,
                commit: commit.to_string(),
                pr: None,
                state: MergeState::Pending,
                reason: None,
                attempts: 0,
                at: at.clone(),
                symbols: 0,
                whole_file: 0,
            }
        });
        // A withdrawal is final: nothing after it changes the state.
        if rec.state == MergeState::Withdrawn {
            continue;
        }
        rec.at = at;
        match channel.as_str() {
            CHANNEL_QUEUED => rec.pr = payload["pr"].as_i64().or(rec.pr),
            CHANNEL_RECORDED => {
                rec.state = MergeState::Recorded;
                rec.reason = None;
                rec.attempts = 0;
                rec.symbols = payload["edges"].as_i64().unwrap_or(0);
                rec.whole_file = payload["whole_file"].as_i64().unwrap_or(0);
            }
            CHANNEL_SKIPPED => {
                rec.state = MergeState::Skipped;
                rec.reason = payload["reason"].as_str().map(str::to_string);
                rec.attempts += 1;
            }
            _ => rec.state = MergeState::Withdrawn,
        }
    }
    Ok(order.into_iter().filter_map(|k| by_key.remove(&k)).collect())
}

/// When `org`'s first merge was recorded: the date its history starts.
pub fn recording_since(conn: &Connection, org: &str) -> UaResult<Option<String>> {
    use rusqlite::OptionalExtension;
    Ok(conn
        .prepare_cached(
            "SELECT created_at FROM event_log \
             WHERE org_id = ?1 AND channel = 'agent.code.changes_recorded' ORDER BY seq LIMIT 1",
        )?
        .query_row([org], |r| r.get(0))
        .optional()?)
}

/// Whether task `task_id` still exists in `org`, and the repository its
/// project is bound to.
pub fn task_repo(conn: &Connection, org: &str, task_id: i64) -> UaResult<(bool, Option<String>)> {
    use rusqlite::OptionalExtension;
    let row: Option<Option<String>> = conn
        .query_row(
            "SELECT b.repo FROM tasks t \
             LEFT JOIN project_repo_bindings b ON b.org_id = t.org_id AND b.project = t.project \
             WHERE t.org_id = ?1 AND t.id = ?2",
            params![org, task_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok((row.is_some(), row.flatten().map(|r| r.to_ascii_lowercase())))
}

/// The live `changes` edges of task `task_id`, optionally only those of
/// `commit`.
pub fn live_change_edges(
    conn: &Connection,
    org: &str,
    task_id: i64,
    commit: Option<&str>,
) -> UaResult<Vec<String>> {
    let scope = commit.map(|c| format!("{SCOPE_PREFIX}{c}"));
    let mut stmt = conn.prepare_cached(
        "SELECT e.id FROM graph_edges e \
         JOIN graph_nodes n ON n.org_id = e.org_id AND n.id = e.src_id \
         WHERE n.org_id = ?1 AND n.kind = 'task' AND n.external_id = ?2 \
           AND e.kind = 'changes' AND e.valid_to IS NULL \
           AND (?3 IS NULL OR e.assertion_scope = ?3) ORDER BY e.id",
    )?;
    let rows = stmt.query_map(params![org, task_id.to_string(), scope], |r| r.get(0))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Whether any `changes` edge, live or closed, exists for (`task_id`,
/// `commit`).
pub fn has_change_edges(conn: &Connection, org: &str, task_id: i64, commit: &str) -> UaResult<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS (SELECT 1 FROM graph_edges e \
         JOIN graph_nodes n ON n.org_id = e.org_id AND n.id = e.src_id \
         WHERE n.org_id = ?1 AND n.kind = 'task' AND n.external_id = ?2 \
           AND e.kind = 'changes' AND e.assertion_scope = ?3)",
        params![org, task_id.to_string(), format!("{SCOPE_PREFIX}{commit}")],
        |r| r.get(0),
    )?)
}

/// A `code_symbol` node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymbolNode {
    pub id: String,
    pub meta: Value,
}

const SYMBOLS_BY_NAME: &str = "SELECT id, meta_json FROM graph_nodes \
     WHERE org_id = ?1 AND kind = 'code_symbol' \
       AND json_extract(meta_json, '$.name') = ?2 \
       AND (?3 IS NULL OR json_extract(meta_json, '$.path') = ?3) \
       AND visibility = 'org' AND archived_at IS NULL \
       AND (?4 IS NULL OR json_extract(meta_json, '$.repo') = ?4) \
     ORDER BY json_extract(meta_json, '$.path'), json_extract(meta_json, '$.qualified_name') LIMIT ?5";
const SYMBOLS_BY_PATH: &str = "SELECT id, meta_json FROM graph_nodes \
     WHERE org_id = ?1 AND kind = 'code_symbol' \
       AND ?2 IS NULL AND json_extract(meta_json, '$.path') = ?3 \
       AND visibility = 'org' AND archived_at IS NULL \
       AND (?4 IS NULL OR json_extract(meta_json, '$.repo') = ?4) \
     ORDER BY json_extract(meta_json, '$.path'), json_extract(meta_json, '$.qualified_name') LIMIT ?5";

/// Symbol nodes whose last name segment is `name`, whose path is `path`, or
/// both, in path and name order. At least one of the two must be given.
pub fn symbol_nodes(
    conn: &Connection,
    org: &str,
    name: Option<&str>,
    path: Option<&str>,
    repo: Option<&str>,
    limit: usize,
) -> UaResult<Vec<SymbolNode>> {
    if name.is_none() && path.is_none() {
        return Ok(Vec::new());
    }
    // Two statements, so each uses its own partial index.
    let mut stmt = if name.is_some() {
        conn.prepare_cached(SYMBOLS_BY_NAME)?
    } else {
        conn.prepare_cached(SYMBOLS_BY_PATH)?
    };
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let rows = stmt.query_map(params![org, name, path, repo, limit], |r| {
        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
    })?;
    rows.map(|r| {
        let (id, meta) = r?;
        Ok(SymbolNode { id, meta: serde_json::from_str(&meta)? })
    })
    .collect()
}

/// One live link between a task and a symbol node.
#[derive(Debug, Clone, PartialEq)]
pub struct LinkRow {
    pub task_id: i64,
    pub title: String,
    pub status: String,
    pub commit: String,
    pub symbol_node: String,
    pub meta: Value,
    pub edge_id: String,
    pub recorded_at: String,
}

/// Live links into any of `nodes`, newest commit first.
pub fn links_into(conn: &Connection, org: &str, nodes: &[String], limit: usize) -> UaResult<Vec<LinkRow>> {
    if nodes.is_empty() {
        return Ok(Vec::new());
    }
    let mut stmt = conn.prepare_cached(
        "SELECT t.id, t.title, t.status, e.assertion_scope, e.dst_id, e.meta_json, e.id, e.valid_from \
         FROM graph_edges e \
         JOIN graph_nodes n ON n.org_id = e.org_id AND n.id = e.src_id AND n.kind = 'task' \
         JOIN tasks t ON t.org_id = e.org_id AND t.id = CAST(n.external_id AS INTEGER) \
         WHERE e.org_id = ?1 AND e.dst_id IN (SELECT value FROM json_each(?2)) \
           AND e.kind = 'changes' AND e.valid_to IS NULL \
         ORDER BY json_extract(e.meta_json, '$.committed_at') DESC, t.id DESC, e.assertion_scope, e.id LIMIT ?3",
    )?;
    let limit = i64::try_from(limit).unwrap_or(i64::MAX);
    let ids = serde_json::to_string(nodes)?;
    let rows = stmt.query_map(params![org, ids, limit], |r| {
        Ok((
            LinkRow {
                task_id: r.get(0)?,
                title: r.get(1)?,
                status: r.get(2)?,
                commit: r.get::<_, String>(3)?.trim_start_matches(SCOPE_PREFIX).to_string(),
                symbol_node: r.get(4)?,
                meta: Value::Null,
                edge_id: r.get(6)?,
                recorded_at: r.get(7)?,
            },
            r.get::<_, String>(5)?,
        ))
    })?;
    rows.map(|r| {
        let (mut row, meta) = r?;
        row.meta = serde_json::from_str(&meta)?;
        Ok(row)
    })
    .collect()
}

/// Symbols removed (or added) by the merge `commit` of `task_id` that carry
/// the last name segment `name`: the other half of a move.
pub fn commit_symbols_named(
    conn: &Connection,
    org: &str,
    task_id: i64,
    commit: &str,
    name: &str,
    change: &str,
) -> UaResult<Vec<Value>> {
    let mut stmt = conn.prepare_cached(
        "SELECT s.meta_json FROM graph_nodes s \
         JOIN graph_edges e ON e.org_id = s.org_id AND e.dst_id = s.id \
         JOIN graph_nodes n ON n.org_id = e.org_id AND n.id = e.src_id \
         WHERE s.org_id = ?1 AND s.kind = 'code_symbol' AND json_extract(s.meta_json, '$.name') = ?4 \
           AND s.visibility = 'org' AND s.archived_at IS NULL \
           AND e.kind = 'changes' AND e.valid_to IS NULL AND e.assertion_scope = ?3 \
           AND n.kind = 'task' AND n.external_id = ?2 AND json_extract(e.meta_json, '$.change') = ?5 \
         ORDER BY s.id LIMIT 5",
    )?;
    let scope = format!("{SCOPE_PREFIX}{commit}");
    let rows =
        stmt.query_map(params![org, task_id.to_string(), scope, name, change], |r| r.get::<_, String>(0))?;
    rows.map(|r| Ok(serde_json::from_str(&r?)?)).collect()
}

/// One approval filed for a task: its id, tool and status, never its payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ApprovalRef {
    #[serde(skip)]
    pub task_id: i64,
    pub id: i64,
    pub tool: String,
    pub status: String,
}

/// The newest `limit` approvals whose payload names one of `task_ids`.
pub fn approvals_for_tasks(
    conn: &Connection,
    org: &str,
    task_ids: &[i64],
    limit: usize,
) -> UaResult<Vec<ApprovalRef>> {
    let mut stmt = conn.prepare_cached(
        "SELECT CAST(COALESCE(json_extract(payload, '$.task_id'), json_extract(payload, '$.parent_task_id')) \
                AS INTEGER) AS task, id, tool, status \
         FROM approvals WHERE org_id = ?1 AND json_valid(payload) \
           AND CAST(COALESCE(json_extract(payload, '$.task_id'), json_extract(payload, '$.parent_task_id')) \
                AS INTEGER) IN (SELECT value FROM json_each(?2)) \
         ORDER BY id DESC LIMIT ?3",
    )?;
    let rows = stmt.query_map(
        params![org, serde_json::to_string(task_ids)?, i64::try_from(limit).unwrap_or(i64::MAX)],
        |r| Ok(ApprovalRef { task_id: r.get(0)?, id: r.get(1)?, tool: r.get(2)?, status: r.get(3)? }),
    )?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}

/// Hands `each` the facts (edge or literal) with an open source whose episode
/// was derived from one of `origins`, given as `(node kind, external id)`, as
/// `(fact id, origin kind, origin id)` in fact order. Visibility is the
/// caller's to apply, fact by fact, before it counts or limits.
///
/// Returns whether every row was seen: `false` once `each` returns `false` or
/// `max_rows` rows were read with more behind them.
pub fn facts_derived_from(
    conn: &Connection,
    org: &str,
    origins: &[(&str, String)],
    max_rows: usize,
    mut each: impl FnMut(String, String, String) -> UaResult<bool>,
) -> UaResult<bool> {
    let keys: Vec<String> = origins.iter().map(|(k, id)| format!("{k}:{id}")).collect();
    let mut stmt = conn.prepare_cached(
        "SELECT DISTINCT COALESCE(s.edge_id, s.literal_id), o.kind, o.external_id \
         FROM graph_nodes o \
         JOIN graph_edges d ON d.org_id = o.org_id AND d.dst_id = o.id \
              AND d.kind = 'derived_from' AND d.valid_to IS NULL \
         JOIN graph_edge_sources s ON s.org_id = d.org_id AND s.episode_id = d.src_id AND s.closed_at IS NULL \
         WHERE o.org_id = ?1 \
           AND o.kind IN ('task', 'memory_note') \
           AND o.external_id IN (SELECT substr(value, instr(value, ':') + 1) FROM json_each(?2)) \
           AND (o.kind || ':' || o.external_id) IN (SELECT value FROM json_each(?2)) \
         ORDER BY 1, 2, 3 LIMIT ?3",
    )?;
    let limit = i64::try_from(max_rows.saturating_add(1)).unwrap_or(i64::MAX);
    let mut rows = stmt.query(params![org, serde_json::to_string(&keys)?, limit])?;
    let mut read = 0;
    while let Some(r) = rows.next()? {
        if read == max_rows || !each(r.get(0)?, r.get(1)?, r.get(2)?)? {
            return Ok(false);
        }
        read += 1;
    }
    Ok(true)
}

/// The goal each of `task_ids` serves, as `(task id, goal id, goal title)`.
pub fn goals_of_tasks(conn: &Connection, org: &str, task_ids: &[i64]) -> UaResult<Vec<(i64, i64, String)>> {
    let keys: Vec<String> = task_ids.iter().map(i64::to_string).collect();
    let mut stmt = conn.prepare_cached(
        "SELECT CAST(t.external_id AS INTEGER), g.id, g.title \
         FROM graph_nodes t \
         JOIN graph_edges e ON e.org_id = t.org_id AND e.src_id = t.id \
              AND e.kind = 'serves_goal' AND e.valid_to IS NULL \
         JOIN graph_nodes n ON n.org_id = e.org_id AND n.id = e.dst_id AND n.kind = 'goal' \
         JOIN goals g ON g.org_id = e.org_id AND g.id = CAST(n.external_id AS INTEGER) \
         WHERE t.org_id = ?1 AND t.kind = 'task' AND t.external_id IN (SELECT value FROM json_each(?2))",
    )?;
    let rows = stmt
        .query_map(params![org, serde_json::to_string(&keys)?], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
    Ok(rows.collect::<rusqlite::Result<_>>()?)
}
