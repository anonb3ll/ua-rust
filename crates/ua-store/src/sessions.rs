//! Worker generation lineage and atomic session rotation storage
//! (`docs/team-board-and-steering.md` §5, schema part `sessions.v2.lineage`,
//! task #3194).
//!
//! All new SQL for worker generation rotation lives here (`sql_guard`), keys
//! strictly on immutable ids and `org_id` (`label_key_guard`), and runs inside
//! the caller's `BEGIN IMMEDIATE` [`WriteTx`] so board retirement, handoff
//! sealing, generation lineage, item/run cancellation intent, credential
//! revocation, and the `agent.session.rotated` ledger row commit or roll back
//! atomically.

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value, json};
use ua_core::{UaError, UaResult};

use crate::db::WriteTx;
use crate::ledger::{self, EventInput};
use crate::schema::SchemaPart;

/// Schema part name for session generation lineage columns and org triggers.
pub const LINEAGE_SCHEMA_NAME: &str = "sessions.v2.lineage";

/// Ledger channel appended once per committed atomic session rotation.
pub const CHANNEL_ROTATED: &str = "agent.session.rotated";

/// `sessions.v2.lineage`: additive `parent_session_id` and `generation`
/// columns on `agent_sessions`, plus self-parent and cross-organization parent
/// triggers and an org-scoped parent index.
pub const LINEAGE_SCHEMA: SchemaPart = SchemaPart {
    name: LINEAGE_SCHEMA_NAME,
    sql: "
ALTER TABLE agent_sessions ADD COLUMN parent_session_id TEXT REFERENCES agent_sessions(id);
ALTER TABLE agent_sessions ADD COLUMN generation INTEGER NOT NULL DEFAULT 1 CHECK (generation >= 1);
CREATE INDEX IF NOT EXISTS idx_agent_sessions_parent
    ON agent_sessions(org_id, parent_session_id) WHERE parent_session_id IS NOT NULL;
CREATE TRIGGER IF NOT EXISTS agent_sessions_parent_not_self_insert
BEFORE INSERT ON agent_sessions
WHEN NEW.parent_session_id IS NOT NULL AND NEW.parent_session_id = NEW.id
BEGIN
    SELECT RAISE(ABORT, 'session cannot be its own parent');
END;
CREATE TRIGGER IF NOT EXISTS agent_sessions_parent_not_self_update
BEFORE UPDATE OF parent_session_id ON agent_sessions
WHEN NEW.parent_session_id IS NOT NULL AND NEW.parent_session_id = NEW.id
BEGIN
    SELECT RAISE(ABORT, 'session cannot be its own parent');
END;
CREATE TRIGGER IF NOT EXISTS agent_sessions_org_parent_session
BEFORE INSERT ON agent_sessions
WHEN NEW.parent_session_id IS NOT NULL
 AND EXISTS (SELECT 1 FROM agent_sessions WHERE id = NEW.parent_session_id AND org_id IS NOT NEW.org_id)
BEGIN
    SELECT RAISE(ABORT, 'parent_session_id belongs to another organization');
END;
CREATE TRIGGER IF NOT EXISTS agent_sessions_org_parent_session_update
BEFORE UPDATE OF parent_session_id ON agent_sessions
WHEN NEW.parent_session_id IS NOT NULL
 AND EXISTS (SELECT 1 FROM agent_sessions WHERE id = NEW.parent_session_id AND org_id IS NOT NEW.org_id)
BEGIN
    SELECT RAISE(ABORT, 'parent_session_id belongs to another organization');
END;
",
};

/// One `agent_sessions` row loaded for rotation or lineage lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRow {
    pub id: String,
    pub org_id: String,
    pub agent: String,
    pub agent_id: Option<String>,
    pub kind: String,
    pub status: String,
    pub task_id: Option<i64>,
    pub delegation_id: Option<i64>,
    pub worktree_path: Option<String>,
    pub branch: Option<String>,
    pub external_session_id: Option<String>,
    pub host: Option<String>,
    pub model: Option<String>,
    pub parent_session_id: Option<String>,
    pub generation: i64,
}

/// Parameters for inserting the successor (`generation = N + 1`) session row.
#[derive(Debug, Clone)]
pub struct NewRotatedSession<'a> {
    pub id: &'a str,
    pub org_id: &'a str,
    pub agent: &'a str,
    pub agent_id: Option<&'a str>,
    pub kind: &'a str,
    pub started_at: &'a str,
    pub task_id: Option<i64>,
    pub delegation_id: Option<i64>,
    pub worktree_path: Option<&'a str>,
    pub branch: Option<&'a str>,
    pub host: Option<&'a str>,
    pub model: Option<&'a str>,
    pub parent_session_id: &'a str,
    pub generation: i64,
}

/// Latest deliverable revision anchor for a task in an organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeliverableRef {
    pub deliverable_id: i64,
    pub revision_id: i64,
    pub rev_no: i64,
    pub identity: String,
}

/// One committed rotation pair for a task in an organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotatedLineage {
    pub old_session_id: String,
    pub new_session_id: String,
    pub old_generation: i64,
    pub new_generation: i64,
    pub rotated_at: Option<String>,
}

/// Node item binding loaded to validate rotation ownership before mutating.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeItemBinding {
    pub agent: String,
    pub agent_id: Option<String>,
    pub task_id: Option<i64>,
    pub run_id: Option<String>,
}

/// Outcome of cancelling a `node_dispatch` item inside a rotation transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CancelledNodeItem {
    pub item_id: String,
    pub node: String,
    pub agent: String,
    pub agent_id: Option<String>,
    pub task_id: Option<i64>,
    pub run_id: Option<String>,
    /// `"cancelled"` when a queued item moved straight to terminal, or the
    /// preserved status (`"claimed"` when `cancel_requested = 1` was set so
    /// the node's next heartbeat stops it).
    pub status: String,
    pub was_queued: bool,
    pub changed: bool,
}

/// Structured fields for the `agent.session.rotated` ledger event.
/// Contains ids, counts, and hex digests only — never free text or credentials.
#[derive(Debug, Clone)]
pub struct RotatedEvent<'a> {
    pub old_session_id: &'a str,
    pub new_session_id: &'a str,
    pub old_generation: i64,
    pub new_generation: i64,
    pub task_id: Option<i64>,
    pub handoff_note_id: Option<i64>,
    pub board_retire_seq: Option<i64>,
    pub workflow_head_sha: Option<&'a str>,
    pub deliverable_revision_id: Option<i64>,
    pub revoked_credential_count: i64,
    pub terminated_item_id: Option<&'a str>,
    pub terminated_run_id: Option<&'a str>,
}

/// Load session `session_id` within `org`, returning `None` if missing or in
/// another organization.
pub fn load_session(conn: &Connection, org: &str, session_id: &str) -> UaResult<Option<SessionRow>> {
    Ok(conn
        .query_row(
            "SELECT id, org_id, agent, agent_id, kind, status, task_id, delegation_id, \
                    worktree_path, branch, external_session_id, host, model, \
                    parent_session_id, generation \
             FROM agent_sessions WHERE id = ?1 AND org_id = ?2",
            params![session_id, org],
            |r| {
                Ok(SessionRow {
                    id: r.get(0)?,
                    org_id: r.get(1)?,
                    agent: r.get(2)?,
                    agent_id: r.get(3)?,
                    kind: r.get(4)?,
                    status: r.get(5)?,
                    task_id: r.get(6)?,
                    delegation_id: r.get(7)?,
                    worktree_path: r.get(8)?,
                    branch: r.get(9)?,
                    external_session_id: r.get(10)?,
                    host: r.get(11)?,
                    model: r.get(12)?,
                    parent_session_id: r.get(13)?,
                    generation: r.get(14)?,
                })
            },
        )
        .optional()?)
}

/// Close an active generation-N session as `completed` with `exit_status = 'rotated'`.
/// Returns `true` if the compare-and-swap closed an active row, `false` if it
/// was already terminal.
pub fn close_rotated_session(
    tx: &WriteTx<'_>,
    org: &str,
    session_id: &str,
    now: &str,
    summary: &str,
) -> UaResult<bool> {
    let n = tx.execute(
        "UPDATE agent_sessions \
         SET status = 'completed', ended_at = ?3, last_heartbeat_at = ?3, \
             exit_status = 'rotated', summary = COALESCE(summary, ?4) \
         WHERE id = ?1 AND org_id = ?2 AND status IN ('starting','running','waiting')",
        params![session_id, org, now, summary],
    )?;
    Ok(n == 1)
}

/// Insert the generation `N + 1` successor session row linked to `parent_session_id`.
pub fn insert_next_generation(tx: &WriteTx<'_>, n: &NewRotatedSession<'_>) -> UaResult<()> {
    tx.execute(
        "INSERT INTO agent_sessions ( \
            org_id, id, agent, agent_id, kind, status, started_at, last_heartbeat_at, \
            task_id, delegation_id, worktree_path, branch, host, model, \
            parent_session_id, generation, meta \
         ) VALUES (?1, ?2, ?3, ?4, ?5, 'starting', ?6, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, '{}')",
        params![
            n.org_id,
            n.id,
            n.agent,
            n.agent_id,
            n.kind,
            n.started_at,
            n.task_id,
            n.delegation_id,
            n.worktree_path,
            n.branch,
            n.host,
            n.model,
            n.parent_session_id,
            n.generation,
        ],
    )?;
    Ok(())
}

/// Return the task's current workflow `head_sha` in `org`, if set and non-empty.
pub fn latest_task_workflow_head(conn: &Connection, org: &str, task_id: i64) -> UaResult<Option<String>> {
    let raw: Option<String> = conn
        .query_row(
            "SELECT head_sha FROM task_workflow WHERE org_id = ?1 AND task_id = ?2",
            params![org, task_id],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    Ok(raw.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))
}

/// Return the latest recorded deliverable revision for `task_id` in `org`, if any.
pub fn latest_task_deliverable_revision(
    conn: &Connection,
    org: &str,
    task_id: i64,
) -> UaResult<Option<DeliverableRef>> {
    Ok(conn
        .query_row(
            "SELECT d.id, r.id, r.rev_no, r.identity \
             FROM deliverables d \
             JOIN deliverable_revisions r ON r.deliverable_id = d.id AND r.org_id = d.org_id \
             WHERE d.org_id = ?1 AND d.task_id = ?2 \
             ORDER BY r.recorded_at DESC, r.id DESC LIMIT 1",
            params![org, task_id],
            |r| {
                Ok(DeliverableRef {
                    deliverable_id: r.get(0)?,
                    revision_id: r.get(1)?,
                    rev_no: r.get(2)?,
                    identity: r.get(3)?,
                })
            },
        )
        .optional()?)
}

/// Whether `board_id` already has at least one entry in `org`.
pub fn board_has_entries(conn: &Connection, org: &str, board_id: &str) -> UaResult<bool> {
    let exists: i64 = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM board_entries WHERE org_id = ?1 AND board_id = ?2)",
        params![org, board_id],
        |r| r.get(0),
    )?;
    Ok(exists != 0)
}

/// Return recent rotated `(old_session, new_session)` pairs for `task_id` in
/// `org`, ordered newest-first by rotation time (`p.ended_at DESC`,
/// `c.started_at DESC`, `c.id DESC`). Callers filter through `recover_note`
/// so a task changing hands across agents never hides the newer agent's
/// handoff behind an earlier agent's higher generation count.
pub fn rotated_sessions_for_task(
    conn: &Connection,
    org: &str,
    task_id: i64,
    limit: usize,
) -> UaResult<Vec<RotatedLineage>> {
    let mut stmt = conn.prepare(
        "SELECT p.id, c.id, p.generation, c.generation, p.ended_at \
         FROM agent_sessions p \
         JOIN agent_sessions c ON c.parent_session_id = p.id AND c.org_id = p.org_id \
         WHERE p.org_id = ?1 AND p.task_id = ?2 \
         ORDER BY p.ended_at DESC, c.started_at DESC, c.id DESC \
         LIMIT ?3",
    )?;
    let rows = stmt
        .query_map(params![org, task_id, limit as i64], |r| {
            Ok(RotatedLineage {
                old_session_id: r.get(0)?,
                new_session_id: r.get(1)?,
                old_generation: r.get(2)?,
                new_generation: r.get(3)?,
                rotated_at: r.get(4)?,
            })
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Return the ids of any pending `draft` handoff notes on `session_id` in `org`.
pub fn pending_draft_note_ids(conn: &Connection, org: &str, session_id: &str) -> UaResult<Vec<i64>> {
    let mut stmt = conn.prepare(
        "SELECT id FROM session_handoff_notes \
         WHERE org_id = ?1 AND session_id = ?2 AND state = 'draft' ORDER BY id",
    )?;
    let ids = stmt.query_map(params![org, session_id], |r| r.get(0))?.collect::<Result<Vec<_>, _>>()?;
    Ok(ids)
}

/// Insert a new handoff note directly in `sealed` state for a rotation commit.
#[allow(clippy::too_many_arguments)]
pub fn insert_sealed_rotation_note(
    tx: &WriteTx<'_>,
    org: &str,
    session_id: &str,
    agent: &str,
    task_id: Option<i64>,
    done_json: &str,
    next_steps_json: &str,
    open_questions_json: &str,
    epoch: i64,
    supersedes: Option<i64>,
    now: &str,
) -> UaResult<i64> {
    tx.execute(
        "INSERT INTO session_handoff_notes ( \
            org_id, session_id, agent, task_id, done, next_steps, open_questions, \
            state, epoch, supersedes, created_at, updated_at, sealed_at \
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'sealed', ?8, ?9, ?10, ?10, ?10)",
        params![
            org,
            session_id,
            agent,
            task_id,
            done_json,
            next_steps_json,
            open_questions_json,
            epoch,
            supersedes,
            now,
        ],
    )?;
    Ok(tx.last_insert_rowid())
}

/// Load a `node_dispatch` item's `(agent, agent_id, task_id, run_id)` binding in `org`.
pub fn load_node_item_binding(
    conn: &Connection,
    org: &str,
    item_id: &str,
) -> UaResult<Option<NodeItemBinding>> {
    Ok(conn
        .query_row(
            "SELECT agent, agent_id, task_id, run_id FROM node_dispatch WHERE id = ?1 AND org_id = ?2",
            params![item_id, org],
            |r| {
                Ok(NodeItemBinding {
                    agent: r.get(0)?,
                    agent_id: r.get(1)?,
                    task_id: r.get(2)?,
                    run_id: r.get(3)?,
                })
            },
        )
        .optional()?)
}

/// Return all live (`queued` or `claimed`) `node_dispatch` items in `org` bound
/// to `task_id` and `agent_id`, oldest first. Keys strictly on immutable ids.
pub fn live_node_items_for_task_agent(
    conn: &Connection,
    org: &str,
    task_id: i64,
    agent_id: &str,
) -> UaResult<Vec<(String, Option<String>)>> {
    let mut stmt = conn.prepare(
        "SELECT id, run_id FROM node_dispatch \
         WHERE org_id = ?1 AND task_id = ?2 AND agent_id = ?3 AND status IN ('queued','claimed') \
         ORDER BY created_at, id",
    )?;
    let rows = stmt
        .query_map(params![org, task_id, agent_id], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Return all live (`claimed`, `launched`, `running`) `dispatch_runs` rows in
/// `org` bound to `task_id` and `agent_id`, oldest first. Keys strictly on
/// immutable ids.
pub fn live_dispatch_runs_for_task_agent(
    conn: &Connection,
    org: &str,
    task_id: i64,
    agent_id: &str,
) -> UaResult<Vec<String>> {
    let mut stmt = conn.prepare(
        "SELECT run_id FROM dispatch_runs \
         WHERE org_id = ?1 AND task_id = ?2 AND agent_id = ?3 \
           AND state IN ('claimed','launched','running') \
         ORDER BY created_at, run_id",
    )?;
    let rows =
        stmt.query_map(params![org, task_id, agent_id], |r| r.get(0))?.collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Cancel a `node_dispatch` item in `org` for session rotation:
/// - `queued`: transitions immediately to `status = 'cancelled'`,
///   `cancel_requested = 1`, `completed_at = now`, `lease_expires_at = NULL`.
/// - `claimed`: sets `cancel_requested = 1` and keeps `status = 'claimed'` so
///   the node's next heartbeat sees the item in its cancel list and stops the
///   running process (while `node_session_credential` already refuses to mint
///   for any item with `cancel_requested = 1`).
///
/// Returns `None` if `item_id` does not exist in `org`.
pub fn cancel_node_item_for_rotation(
    tx: &WriteTx<'_>,
    org: &str,
    item_id: &str,
    now: &str,
) -> UaResult<Option<CancelledNodeItem>> {
    struct NodeItemRow {
        node: String,
        agent: String,
        agent_id: Option<String>,
        task_id: Option<i64>,
        run_id: Option<String>,
        status: String,
        cancel_requested: bool,
    }
    let row: Option<NodeItemRow> = tx
        .query_row(
            "SELECT node, agent, agent_id, task_id, run_id, status, cancel_requested \
             FROM node_dispatch WHERE id = ?1 AND org_id = ?2",
            params![item_id, org],
            |r| {
                Ok(NodeItemRow {
                    node: r.get(0)?,
                    agent: r.get(1)?,
                    agent_id: r.get(2)?,
                    task_id: r.get(3)?,
                    run_id: r.get(4)?,
                    status: r.get(5)?,
                    cancel_requested: r.get::<_, i64>(6)? != 0,
                })
            },
        )
        .optional()?;
    let Some(row) = row else {
        return Ok(None);
    };
    let (new_status, was_queued, changed) = match row.status.as_str() {
        "queued" => {
            let n = tx.execute(
                "UPDATE node_dispatch \
                 SET status = 'cancelled', cancel_requested = 1, completed_at = ?3, \
                     lease_expires_at = NULL, updated_at = ?3 \
                 WHERE id = ?1 AND org_id = ?2 AND status = 'queued'",
                params![item_id, org, now],
            )?;
            ("cancelled".to_string(), true, n == 1)
        }
        "claimed" => {
            let changed = if !row.cancel_requested {
                let n = tx.execute(
                    "UPDATE node_dispatch \
                     SET cancel_requested = 1, updated_at = ?3 \
                     WHERE id = ?1 AND org_id = ?2 AND status = 'claimed'",
                    params![item_id, org, now],
                )?;
                n == 1
            } else {
                false
            };
            ("claimed".to_string(), false, changed)
        }
        other => (other.to_string(), false, false),
    };
    Ok(Some(CancelledNodeItem {
        item_id: item_id.to_string(),
        node: row.node,
        agent: row.agent,
        agent_id: row.agent_id,
        task_id: row.task_id,
        run_id: row.run_id,
        status: new_status,
        was_queued,
        changed,
    }))
}

/// Append the structured `agent.session.rotated` ledger row inside `tx` in
/// `org`'s ledger partition. Returns the ledger event ULID.
pub fn append_rotated_event(
    tx: &mut WriteTx<'_>,
    org: &str,
    originator: &str,
    ev: &RotatedEvent<'_>,
) -> UaResult<String> {
    let mut payload = Map::new();
    payload.insert("org_id".into(), json!(org));
    payload.insert("old_session_id".into(), json!(ev.old_session_id));
    payload.insert("new_session_id".into(), json!(ev.new_session_id));
    payload.insert("old_generation".into(), json!(ev.old_generation));
    payload.insert("new_generation".into(), json!(ev.new_generation));
    if let Some(tid) = ev.task_id {
        payload.insert("task_id".into(), json!(tid));
    }
    if let Some(nid) = ev.handoff_note_id {
        payload.insert("handoff_note_id".into(), json!(nid));
    }
    if let Some(seq) = ev.board_retire_seq {
        payload.insert("board_retire_seq".into(), json!(seq));
    }
    if let Some(sha) = ev.workflow_head_sha {
        payload.insert("workflow_head_sha".into(), json!(sha));
    }
    if let Some(rev_id) = ev.deliverable_revision_id {
        payload.insert("deliverable_revision_id".into(), json!(rev_id));
    }
    payload.insert("revoked_credential_count".into(), json!(ev.revoked_credential_count));
    if let Some(iid) = ev.terminated_item_id {
        payload.insert("terminated_item_id".into(), json!(iid));
    }
    if let Some(rid) = ev.terminated_run_id {
        payload.insert("terminated_run_id".into(), json!(rid));
    }
    let event = ledger::append(
        tx,
        EventInput {
            episode_id: Some(ev.old_session_id.to_string()),
            ..EventInput::new(org, CHANNEL_ROTATED, Value::Object(payload)).by(originator)
        },
    )?
    .ok_or_else(|| UaError::internal("agent.session.rotated was not appended"))?;
    Ok(event.ulid)
}
