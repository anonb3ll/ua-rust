//! Worker generation lineage and atomic session rotation storage
//! (`docs/team-board-and-steering.md` §5, schema part `sessions.v2.lineage`,
//! task #3194).
//!
//! All new SQL for worker generation rotation lives here (`sql_guard`), keys
//! strictly on immutable ids and `org_id` (`label_key_guard`), and runs inside
//! the caller's `BEGIN IMMEDIATE` [`WriteTx`] so board retirement, handoff
//! sealing, generation lineage, item/run termination, credential revocation,
//! and the `agent.session.rotated` ledger row commit or roll back atomically.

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

/// Latest committed rotation pair for a task in an organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RotatedLineage {
    pub old_session_id: String,
    pub new_session_id: String,
    pub old_generation: i64,
    pub new_generation: i64,
    pub rotated_at: Option<String>,
}

/// Outcome of terminating a `node_dispatch` item inside a rotation transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminatedNodeItem {
    pub item_id: String,
    pub node: String,
    pub agent: String,
    pub agent_id: Option<String>,
    pub task_id: Option<i64>,
    pub run_id: Option<String>,
    pub changed: bool,
}

/// Outcome of terminating a `dispatch_runs` row inside a rotation transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TerminatedDispatchRun {
    pub run_id: String,
    pub task_id: i64,
    pub agent_label: String,
    pub agent_id: Option<String>,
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

/// Return the latest rotated `(old_session, new_session)` pair for `task_id` in
/// `org`. Returns `None` when the task has no rotation lineage.
pub fn latest_rotated_session_for_task(
    conn: &Connection,
    org: &str,
    task_id: i64,
) -> UaResult<Option<RotatedLineage>> {
    Ok(conn
        .query_row(
            "SELECT p.id, c.id, p.generation, c.generation, p.ended_at \
             FROM agent_sessions p \
             JOIN agent_sessions c ON c.parent_session_id = p.id AND c.org_id = p.org_id \
             WHERE p.org_id = ?1 AND p.task_id = ?2 \
             ORDER BY c.generation DESC, c.started_at DESC, c.id DESC LIMIT 1",
            params![org, task_id],
            |r| {
                Ok(RotatedLineage {
                    old_session_id: r.get(0)?,
                    new_session_id: r.get(1)?,
                    old_generation: r.get(2)?,
                    new_generation: r.get(3)?,
                    rotated_at: r.get(4)?,
                })
            },
        )
        .optional()?)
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

/// Return the ids of any pending `sealed` or `assigned` handoff notes on
/// `session_id` in `org`.
pub fn pending_sealed_note_ids(conn: &Connection, org: &str, session_id: &str) -> UaResult<Vec<i64>> {
    let mut stmt = conn.prepare(
        "SELECT id FROM session_handoff_notes \
         WHERE org_id = ?1 AND session_id = ?2 AND state IN ('sealed','assigned') ORDER BY id",
    )?;
    let ids = stmt.query_map(params![org, session_id], |r| r.get(0))?.collect::<Result<Vec<_>, _>>()?;
    Ok(ids)
}

/// Discard a draft handoff note inside a rotation transaction.
pub fn discard_draft_note(tx: &WriteTx<'_>, org: &str, note_id: i64, now: &str) -> UaResult<bool> {
    let n = tx.execute(
        "UPDATE session_handoff_notes SET state = 'discarded', updated_at = ?3 \
         WHERE id = ?1 AND org_id = ?2 AND state = 'draft'",
        params![note_id, org, now],
    )?;
    Ok(n == 1)
}

/// Supersede a sealed or assigned handoff note inside a rotation transaction.
pub fn supersede_note(tx: &WriteTx<'_>, org: &str, note_id: i64, now: &str) -> UaResult<bool> {
    let n = tx.execute(
        "UPDATE session_handoff_notes SET state = 'superseded', updated_at = ?3 \
         WHERE id = ?1 AND org_id = ?2 AND state IN ('sealed','assigned')",
        params![note_id, org, now],
    )?;
    Ok(n == 1)
}

/// Seal an existing draft handoff note inside a rotation transaction.
pub fn seal_draft_note(tx: &WriteTx<'_>, org: &str, note_id: i64, now: &str) -> UaResult<bool> {
    let n = tx.execute(
        "UPDATE session_handoff_notes SET state = 'sealed', sealed_at = ?3, updated_at = ?3 \
         WHERE id = ?1 AND org_id = ?2 AND state = 'draft'",
        params![note_id, org, now],
    )?;
    Ok(n == 1)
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

/// Node item binding loaded to validate rotation ownership before mutating.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeItemBinding {
    pub agent: String,
    pub agent_id: Option<String>,
    pub task_id: Option<i64>,
}

/// Load a `node_dispatch` item's `(agent, agent_id, task_id)` binding in `org`.
pub fn load_node_item_binding(
    conn: &Connection,
    org: &str,
    item_id: &str,
) -> UaResult<Option<NodeItemBinding>> {
    Ok(conn
        .query_row(
            "SELECT agent, agent_id, task_id FROM node_dispatch WHERE id = ?1 AND org_id = ?2",
            params![item_id, org],
            |r| Ok(NodeItemBinding { agent: r.get(0)?, agent_id: r.get(1)?, task_id: r.get(2)? }),
        )
        .optional()?)
}

/// Load a `node_dispatch` item in `org` and transition it to terminal
/// `cancelled` (`cancel_requested = 1`, `completed_at = now`,
/// `lease_expires_at = NULL`) so `node_session_credential` can never re-mint
/// a credential for Gen N's item. Returns `None` if `item_id` does not exist
/// in `org`.
pub fn terminate_node_item_for_rotation(
    tx: &WriteTx<'_>,
    org: &str,
    item_id: &str,
    now: &str,
) -> UaResult<Option<TerminatedNodeItem>> {
    struct NodeItemRow {
        node: String,
        agent: String,
        agent_id: Option<String>,
        task_id: Option<i64>,
        run_id: Option<String>,
        status: String,
    }
    let row: Option<NodeItemRow> = tx
        .query_row(
            "SELECT node, agent, agent_id, task_id, run_id, status \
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
                })
            },
        )
        .optional()?;
    let Some(row) = row else {
        return Ok(None);
    };
    let changed = if matches!(row.status.as_str(), "queued" | "claimed") {
        let n = tx.execute(
            "UPDATE node_dispatch \
             SET status = 'cancelled', cancel_requested = 1, completed_at = ?3, \
                 lease_expires_at = NULL, updated_at = ?3 \
             WHERE id = ?1 AND org_id = ?2 AND status IN ('queued','claimed')",
            params![item_id, org, now],
        )?;
        n == 1
    } else {
        false
    };
    Ok(Some(TerminatedNodeItem {
        item_id: item_id.to_string(),
        node: row.node,
        agent: row.agent,
        agent_id: row.agent_id,
        task_id: row.task_id,
        run_id: row.run_id,
        changed,
    }))
}

/// Load a `dispatch_runs` row in `org`, transition any live state to terminal
/// `cancelled` (`termination_outcome = 'confirmed'`,
/// `failure_reason = 'session_rotated'`), and raise a run-scoped halt in
/// `dispatch_run_halts` so `dispatch::credential::mint_for_run` can never
/// re-mint a credential for Gen N's run and the task's live slot is freed for
/// Gen N+1. Returns `None` if `run_id` does not exist in `org`.
pub fn terminate_dispatch_run_for_rotation(
    tx: &WriteTx<'_>,
    org: &str,
    run_id: &str,
    actor: &str,
    now: &str,
) -> UaResult<Option<TerminatedDispatchRun>> {
    let row: Option<(i64, String, Option<String>, String)> = tx
        .query_row(
            "SELECT task_id, agent_label, agent_id, state \
             FROM dispatch_runs WHERE run_id = ?1 AND org_id = ?2",
            params![run_id, org],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((task_id, agent_label, agent_id, state)) = row else {
        return Ok(None);
    };
    let changed = if matches!(state.as_str(), "claimed" | "launched" | "running") {
        let n = tx.execute(
            "UPDATE dispatch_runs \
             SET state = 'cancelled', termination_outcome = 'confirmed', \
                 failure_reason = 'session_rotated', failure_class = 'rotation', \
                 cancelled_by = ?4, lease_expires_at = NULL, ended_at = ?3, updated_at = ?3 \
             WHERE run_id = ?1 AND org_id = ?2 AND state IN ('claimed','launched','running')",
            params![run_id, org, now, actor],
        )?;
        n == 1
    } else {
        false
    };
    let _ = crate::dispatch_halt::raise_run_halt(tx, org, run_id, "session_rotated", actor, now)?;
    Ok(Some(TerminatedDispatchRun { run_id: run_id.to_string(), task_id, agent_label, agent_id, changed }))
}

/// Append a rotation-triggered `agent.lifecycle.handoff` event in the affected
/// session's organization partition.
pub fn append_rotation_handoff_event(
    tx: &mut WriteTx<'_>,
    org: &str,
    session_id: &str,
    originator: &str,
    payload: Value,
) -> UaResult<()> {
    ledger::append(
        tx,
        EventInput {
            episode_id: Some(session_id.to_string()),
            ..EventInput::new(org, "agent.lifecycle.handoff", payload).by(originator)
        },
    )?;
    Ok(())
}

/// Append a `hub.session_credential.revoked` event in the affected credential's
/// organization partition during a rotation sweep.
pub fn append_rotation_credential_revoked_event(
    tx: &mut WriteTx<'_>,
    org: &str,
    originator: &str,
    credential_id: &str,
    kind: &str,
    reason: &str,
) -> UaResult<()> {
    ledger::append(
        tx,
        EventInput::new(
            org,
            "hub.session_credential.revoked",
            json!({
                "org_id": org,
                "credential_id": credential_id,
                "kind": kind,
                "reason": reason,
            }),
        )
        .by(originator),
    )?;
    Ok(())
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
