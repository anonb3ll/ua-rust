//! Scoped reads and writes for the Mission Gist Board
//! (`docs/team-board-and-steering.md` §3, schema part `board.v1`, task #3192).
//!
//! All SQL for `board_entries` lives here so the raw-SQL ratchet
//! (`tests/it/sql_guard.rs`) stays at its baseline. Every query scopes strictly
//! to `org_id = ?1` and never filters on mutable principal labels
//! (`tests/it/label_key_guard.rs`).
//!
//! `board_entries` is append-only: `BEFORE UPDATE` and `BEFORE DELETE`
//! triggers abort any mutation so full history remains intact for boolean
//! grep and `G<n>` detail unfold.

use rusqlite::{Connection, OptionalExtension, Row, params};
use serde_json::{Map, Value, json};
use ua_core::{UaError, UaResult};

use crate::schema::{Procedure, SchemaPart};
use crate::{EventInput, WriteTx, ledger};

/// The schema part name for `board_entries`.
pub const SCHEMA_PART_NAME: &str = "board.v1";

/// The generated tenant-trigger part name for `board_entries`.
pub const TENANT_PART_NAME: &str = "organization.v1.board";

/// The ledger channel appended for every admitted board entry.
pub const CHANNEL_POSTED: &str = "agent.board.posted";

/// `board.v1`: one append-only, org-scoped table holding typed working-memory
/// gists for a task or mission board.
pub const SCHEMA: SchemaPart = SchemaPart {
    name: SCHEMA_PART_NAME,
    sql: "
CREATE TABLE IF NOT EXISTS board_entries (
    id              TEXT PRIMARY KEY,
    org_id          TEXT NOT NULL REFERENCES orgs(id),
    board_id        TEXT NOT NULL,
    entry_seq       INTEGER NOT NULL CHECK (entry_seq >= 1),
    task_id         INTEGER,
    principal_kind  TEXT NOT NULL CHECK (principal_kind IN ('agent','node','user','system')),
    principal_id    TEXT NOT NULL,
    agent_label     TEXT NOT NULL,
    entry_type      TEXT NOT NULL CHECK (entry_type IN (
        'FACT','OBSERVED','FAIL','CLAIM','PATCH_SUMMARY','SUGGESTION','ONBOARD','RETIRE'
    )),
    content         TEXT NOT NULL,
    detail          TEXT,
    work_label      TEXT,
    expires_at      TEXT,
    created_at      TEXT NOT NULL,
    ledger_ulid     TEXT NOT NULL,
    UNIQUE (org_id, board_id, entry_seq)
);
CREATE INDEX IF NOT EXISTS idx_board_entries_org_board_seq
    ON board_entries (org_id, board_id, entry_seq);
CREATE INDEX IF NOT EXISTS idx_board_entries_org_task
    ON board_entries (org_id, task_id, entry_seq)
    WHERE task_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_board_entries_org_board_type
    ON board_entries (org_id, board_id, entry_type, entry_seq);
CREATE TRIGGER IF NOT EXISTS board_entries_append_only_update
BEFORE UPDATE ON board_entries
BEGIN SELECT RAISE(ABORT, 'board_entries is append-only: post a newer gist instead'); END;
CREATE TRIGGER IF NOT EXISTS board_entries_append_only_delete
BEFORE DELETE ON board_entries
BEGIN SELECT RAISE(ABORT, 'board_entries is append-only: history is retained for grep and unfold'); END;
",
};

/// `organization.v1.board`: generated `board_entries_org_exists`,
/// `board_entries_org_immutable`, and no-move guards.
pub const TENANT_PART: Procedure = crate::org::tenant_part(TENANT_PART_NAME, &["board_entries"]);

/// One persisted `board_entries` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardEntryRow {
    pub id: String,
    pub org_id: String,
    pub board_id: String,
    pub entry_seq: i64,
    pub task_id: Option<i64>,
    pub principal_kind: String,
    pub principal_id: String,
    pub agent_label: String,
    pub entry_type: String,
    pub content: String,
    pub detail: Option<String>,
    pub work_label: Option<String>,
    pub expires_at: Option<String>,
    pub created_at: String,
    pub ledger_ulid: String,
}

/// Validated input for inserting a single board entry.
#[derive(Debug, Clone)]
pub struct NewBoardEntry<'a> {
    pub board_id: &'a str,
    pub task_id: Option<i64>,
    pub principal_kind: &'a str,
    pub principal_id: &'a str,
    pub agent_label: &'a str,
    pub entry_type: &'a str,
    pub content: &'a str,
    pub detail: Option<&'a str>,
    pub work_label: Option<&'a str>,
    pub expires_at: Option<&'a str>,
    pub created_at: &'a str,
}

/// Parsed boolean search expression for [`grep_entries`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrepExpr {
    Term(String),
    And(Vec<GrepExpr>),
    Or(Vec<GrepExpr>),
}

const COLUMNS: &str = "id, org_id, board_id, entry_seq, task_id, principal_kind, principal_id, \
     agent_label, entry_type, content, detail, work_label, expires_at, created_at, ledger_ulid";

fn row_of(r: &Row<'_>) -> rusqlite::Result<BoardEntryRow> {
    Ok(BoardEntryRow {
        id: r.get(0)?,
        org_id: r.get(1)?,
        board_id: r.get(2)?,
        entry_seq: r.get(3)?,
        task_id: r.get(4)?,
        principal_kind: r.get(5)?,
        principal_id: r.get(6)?,
        agent_label: r.get(7)?,
        entry_type: r.get(8)?,
        content: r.get(9)?,
        detail: r.get(10)?,
        work_label: r.get(11)?,
        expires_at: r.get(12)?,
        created_at: r.get(13)?,
        ledger_ulid: r.get(14)?,
    })
}

/// Whether `task_id` names a task belonging to `org`.
pub fn task_exists(conn: &Connection, org: &str, task_id: i64) -> UaResult<bool> {
    let found: Option<i64> = conn
        .query_row("SELECT 1 FROM tasks WHERE id = ?1 AND org_id = ?2", params![task_id, org], |r| r.get(0))
        .optional()?;
    Ok(found.is_some())
}

/// Append one board entry and its paired `agent.board.posted` ledger event in
/// the same write transaction.
///
/// The ledger payload carries only structured, non-free-text metadata so clear
/// evidence bundles never leak board content or detail.
pub fn insert_with_event(
    tx: &mut WriteTx<'_>,
    org: &str,
    originator: &str,
    input: &NewBoardEntry<'_>,
) -> UaResult<BoardEntryRow> {
    let next_seq: i64 = tx.query_row(
        "SELECT COALESCE(MAX(entry_seq), 0) + 1 FROM board_entries WHERE org_id = ?1 AND board_id = ?2",
        params![org, input.board_id],
        |r| r.get(0),
    )?;
    let id = ulid::Ulid::generate().to_string();
    let has_detail = input.detail.is_some();

    let mut payload = Map::new();
    payload.insert("org_id".into(), json!(org));
    payload.insert("board_id".into(), json!(input.board_id));
    payload.insert("entry_id".into(), json!(&id));
    payload.insert("entry_seq".into(), json!(next_seq));
    payload.insert("entry_type".into(), json!(input.entry_type));
    if let Some(tid) = input.task_id {
        payload.insert("task_id".into(), json!(tid));
    }
    payload.insert("has_detail".into(), json!(has_detail));

    let event =
        ledger::append(tx, EventInput::new(org, CHANNEL_POSTED, Value::Object(payload)).by(originator))?
            .ok_or_else(|| UaError::internal("agent.board.posted was not appended"))?;

    tx.execute(
        "INSERT INTO board_entries (
            id, org_id, board_id, entry_seq, task_id, principal_kind, principal_id,
            agent_label, entry_type, content, detail, work_label, expires_at,
            created_at, ledger_ulid
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
        params![
            id,
            org,
            input.board_id,
            next_seq,
            input.task_id,
            input.principal_kind,
            input.principal_id,
            input.agent_label,
            input.entry_type,
            input.content,
            input.detail,
            input.work_label,
            input.expires_at,
            input.created_at,
            event.ulid,
        ],
    )?;

    Ok(BoardEntryRow {
        id,
        org_id: org.to_string(),
        board_id: input.board_id.to_string(),
        entry_seq: next_seq,
        task_id: input.task_id,
        principal_kind: input.principal_kind.to_string(),
        principal_id: input.principal_id.to_string(),
        agent_label: input.agent_label.to_string(),
        entry_type: input.entry_type.to_string(),
        content: input.content.to_string(),
        detail: input.detail.map(str::to_string),
        work_label: input.work_label.map(str::to_string),
        expires_at: input.expires_at.map(str::to_string),
        created_at: input.created_at.to_string(),
        ledger_ulid: event.ulid,
    })
}

/// Return up to `limit` most recent entries for `(org, board_id)`, ordered
/// ascending by `entry_seq` so replay/folding sees chronological order.
pub fn recent_entries(
    conn: &Connection,
    org: &str,
    board_id: &str,
    limit: usize,
) -> UaResult<Vec<BoardEntryRow>> {
    let sql = format!(
        "SELECT {COLUMNS} FROM (
            SELECT {COLUMNS} FROM board_entries
            WHERE org_id = ?1 AND board_id = ?2
            ORDER BY entry_seq DESC
            LIMIT ?3
        ) ORDER BY entry_seq ASC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows =
        stmt.query_map(params![org, board_id, limit as i64], row_of)?.collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Fetch one board entry by `(org, board_id, entry_seq)`.
pub fn get_by_seq(
    conn: &Connection,
    org: &str,
    board_id: &str,
    entry_seq: i64,
) -> UaResult<Option<BoardEntryRow>> {
    let sql =
        format!("SELECT {COLUMNS} FROM board_entries WHERE org_id = ?1 AND board_id = ?2 AND entry_seq = ?3");
    Ok(conn.query_row(&sql, params![org, board_id, entry_seq], row_of).optional()?)
}

/// Default upper bound on rows scanned by one [`grep_entries`] call so a
/// long-lived board with large `detail` payloads cannot stall a reader.
pub const DEFAULT_MAX_GREP_SCAN: usize = 5_000;

/// Result of [`grep_entries`], including scan accounting for bounded reads.
#[derive(Debug, Clone)]
pub struct GrepResult {
    pub rows: Vec<BoardEntryRow>,
    pub scanned: usize,
    pub truncated: bool,
}

/// Pre-lowercased [`GrepExpr`] evaluated across `content` (and `detail` when
/// `include_detail` is enabled) so `&` matches terms spanning both fields.
enum LowerExpr {
    Term(String),
    And(Vec<LowerExpr>),
    Or(Vec<LowerExpr>),
}

impl LowerExpr {
    fn from_grep(expr: &GrepExpr) -> Self {
        match expr {
            GrepExpr::Term(t) => Self::Term(t.to_lowercase()),
            GrepExpr::And(parts) => Self::And(parts.iter().map(Self::from_grep).collect()),
            GrepExpr::Or(parts) => Self::Or(parts.iter().map(Self::from_grep).collect()),
        }
    }

    fn matches(&self, content_lower: &str, detail_lower: Option<&str>) -> bool {
        match self {
            Self::Term(needle) => {
                content_lower.contains(needle) || detail_lower.is_some_and(|d| d.contains(needle))
            }
            Self::And(parts) => parts.iter().all(|p| p.matches(content_lower, detail_lower)),
            Self::Or(parts) => parts.iter().any(|p| p.matches(content_lower, detail_lower)),
        }
    }
}

/// Boolean search over full board history in `org`.
///
/// Streams rows newest-first (`entry_seq DESC`) from the indexed static query
/// on `(org_id, board_id, entry_seq)` and evaluates the parsed boolean AST and
/// type filter without assembling dynamic SQL. When `include_detail` is true,
/// each leaf term matches against either `content` or `detail`, so `a & b`
/// matches across both fields. Stops once `limit` matches are collected or
/// `max_scan` rows have been inspected.
#[allow(clippy::too_many_arguments)]
pub fn grep_entries(
    conn: &Connection,
    org: &str,
    board_id: &str,
    expr: Option<&GrepExpr>,
    types: &[&str],
    include_detail: bool,
    limit: usize,
    max_scan: usize,
) -> UaResult<GrepResult> {
    let sql = format!(
        "SELECT {COLUMNS} FROM board_entries WHERE org_id = ?1 AND board_id = ?2 ORDER BY entry_seq DESC"
    );
    let mut stmt = conn.prepare(&sql)?;
    let mut rows = stmt.query(params![org, board_id])?;
    let lowered = expr.map(LowerExpr::from_grep);
    let mut out = Vec::new();
    let mut scanned = 0usize;
    let mut truncated = false;
    while let Some(r) = rows.next()? {
        if scanned >= max_scan {
            truncated = true;
            break;
        }
        scanned += 1;
        let row = row_of(r)?;
        if !types.is_empty() && !types.iter().any(|t| *t == row.entry_type) {
            continue;
        }
        if let Some(tree) = lowered.as_ref() {
            let content_lower = row.content.to_lowercase();
            let detail_lower =
                if include_detail { row.detail.as_deref().map(str::to_lowercase) } else { None };
            if !tree.matches(&content_lower, detail_lower.as_deref()) {
                continue;
            }
        }
        out.push(row);
        if out.len() >= limit {
            break;
        }
    }
    Ok(GrepResult { rows: out, scanned, truncated })
}
