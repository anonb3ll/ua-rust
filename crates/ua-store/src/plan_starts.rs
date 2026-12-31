//! Storage for plan starts (`docs/plan-starts.md`, task `#3491`): the one-shot
//! `dispatch_task` approvals a hub owner writes with the same click that
//! approves a work proposal's items.
//!
//! A `plan_starts` row is the authority over its approval: the approval alone
//! is never enough. The row says which lead may spend it, for which worker,
//! task and exact payload, until when, and whether it is still unspent. It
//! moves forward only: `active` to `spent`, `stopped`, `expired` or `void`,
//! and `spent` to `stopped`.
//!
//! `state_reason` on a row that is still `active`, or `spent` with its node
//! item still queued, marks it: something it depends on changed, even if it
//! changed back. The next check ends the row for that reason. The
//! `plan_starts_task_closed` trigger marks for the task, [`mark_node`] for the
//! node.
//!
//! All SQL for the table lives here, and so does the SQL that writes and
//! retires its approvals.

use rusqlite::{Connection, OptionalExtension, Row, params};
use serde_json::{Value, json};
use ua_core::{UaError, UaResult};

use crate::{EventInput, Procedure, SchemaPart, WriteTx, ledger};

/// `governance.v7.plan_starts`: the verified agent id that filed a proposal,
/// and one row per approved start. Strictly additive.
pub const SCHEMA: SchemaPart = SchemaPart {
    name: "governance.v7.plan_starts",
    sql: "
ALTER TABLE work_proposals ADD COLUMN proposer_agent_id TEXT;
CREATE TABLE IF NOT EXISTS plan_starts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    org_id          TEXT NOT NULL REFERENCES orgs(id),
    proposal_id     TEXT NOT NULL,
    idx             INTEGER NOT NULL,
    task_id         INTEGER NOT NULL,
    approval_id     INTEGER NOT NULL UNIQUE,
    lead_agent_id   TEXT NOT NULL,
    lead_label      TEXT NOT NULL,
    worker_agent_id TEXT NOT NULL,
    worker_label    TEXT NOT NULL,
    owner_user_id   TEXT NOT NULL,
    owner_label     TEXT NOT NULL,
    node_id         TEXT NOT NULL,
    node            TEXT NOT NULL,
    cwd             TEXT NOT NULL,
    contract_digest TEXT NOT NULL,
    payload_sha256  TEXT NOT NULL
                    CHECK (length(payload_sha256) = 64 AND payload_sha256 NOT GLOB '*[^0-9a-f]*'),
    launch_digest   TEXT NOT NULL
                    CHECK (length(launch_digest) = 64 AND launch_digest NOT GLOB '*[^0-9a-f]*'),
    policy_digest   TEXT NOT NULL
                    CHECK (length(policy_digest) = 64 AND policy_digest NOT GLOB '*[^0-9a-f]*'),
    state           TEXT NOT NULL DEFAULT 'active'
                    CHECK (state IN ('active','spent','stopped','expired','void')),
    state_reason    TEXT,
    run_id          TEXT,
    created_at      TEXT NOT NULL,
    expires_at      TEXT NOT NULL,
    updated_at      TEXT NOT NULL,
    CHECK (state != 'spent' OR run_id IS NOT NULL),
    CHECK (lead_agent_id != worker_agent_id),
    UNIQUE (org_id, proposal_id, idx)
);
CREATE INDEX IF NOT EXISTS idx_plan_starts_task ON plan_starts (org_id, task_id, lead_agent_id);
CREATE UNIQUE INDEX IF NOT EXISTS idx_plan_starts_run ON plan_starts (org_id, run_id) WHERE run_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_plan_starts_active ON plan_starts (org_id, node_id) WHERE state = 'active';
CREATE TRIGGER IF NOT EXISTS plan_starts_org_parent
BEFORE INSERT ON plan_starts
WHEN NOT EXISTS (SELECT 1 FROM tasks WHERE id = NEW.task_id AND org_id = NEW.org_id)
  OR NOT EXISTS (SELECT 1 FROM work_proposals WHERE id = NEW.proposal_id AND org_id = NEW.org_id)
  OR NOT EXISTS (SELECT 1 FROM approvals WHERE id = NEW.approval_id AND org_id = NEW.org_id
                 AND tool = 'dispatch_task')
BEGIN SELECT RAISE(ABORT, 'a plan start names a task, proposal and dispatch approval of its own organization'); END;
CREATE TRIGGER IF NOT EXISTS plan_starts_forward_only
BEFORE UPDATE ON plan_starts
WHEN NOT (OLD.id IS NEW.id AND OLD.org_id IS NEW.org_id AND OLD.proposal_id IS NEW.proposal_id
    AND OLD.idx IS NEW.idx AND OLD.task_id IS NEW.task_id AND OLD.approval_id IS NEW.approval_id
    AND OLD.lead_agent_id IS NEW.lead_agent_id AND OLD.lead_label IS NEW.lead_label
    AND OLD.worker_agent_id IS NEW.worker_agent_id AND OLD.worker_label IS NEW.worker_label
    AND OLD.owner_user_id IS NEW.owner_user_id AND OLD.owner_label IS NEW.owner_label
    AND OLD.node_id IS NEW.node_id AND OLD.node IS NEW.node AND OLD.cwd IS NEW.cwd
    AND OLD.contract_digest IS NEW.contract_digest AND OLD.payload_sha256 IS NEW.payload_sha256
    AND OLD.launch_digest IS NEW.launch_digest AND OLD.policy_digest IS NEW.policy_digest
    AND OLD.created_at IS NEW.created_at AND OLD.expires_at IS NEW.expires_at)
  OR NOT (OLD.state = 'active' OR (OLD.state = 'spent' AND NEW.state IN ('spent','stopped')))
  OR (OLD.run_id IS NOT NULL AND OLD.run_id IS NOT NEW.run_id)
BEGIN SELECT RAISE(ABORT, 'a plan start never changes what it binds and moves forward only'); END;
CREATE TRIGGER IF NOT EXISTS plan_starts_task_closed
AFTER UPDATE OF status, parked_at ON tasks
WHEN NEW.status NOT IN ('open','doing') OR NEW.parked_at IS NOT NULL
BEGIN
    UPDATE plan_starts SET state_reason = COALESCE(state_reason, 'task_closed')
    WHERE org_id = NEW.org_id AND task_id = NEW.id AND (state = 'active' OR (state = 'spent' AND EXISTS (
        SELECT 1 FROM node_dispatch d
        WHERE d.org_id = plan_starts.org_id AND d.run_id = plan_starts.run_id AND d.status = 'queued')));
END;
CREATE TRIGGER IF NOT EXISTS plan_starts_no_delete
BEFORE DELETE ON plan_starts
BEGIN SELECT RAISE(ABORT, 'plan starts are never deleted'); END;
",
};

/// Generated organization triggers and no-move guards for `plan_starts`.
pub const TENANT_PART: Procedure = crate::org::tenant_part("organization.v1.plan_starts", &["plan_starts"]);

/// One `plan_starts` row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanStart {
    pub id: i64,
    pub org_id: String,
    pub proposal_id: String,
    pub idx: i64,
    pub task_id: i64,
    pub approval_id: i64,
    pub lead_agent_id: String,
    pub lead_label: String,
    pub worker_agent_id: String,
    pub worker_label: String,
    pub owner_user_id: String,
    pub owner_label: String,
    pub node_id: String,
    pub node: String,
    pub cwd: String,
    pub contract_digest: String,
    pub payload_sha256: String,
    pub launch_digest: String,
    pub policy_digest: String,
    pub state: String,
    pub state_reason: Option<String>,
    pub run_id: Option<String>,
    pub created_at: String,
    pub expires_at: String,
}

const COLUMNS: &str = "id, org_id, proposal_id, idx, task_id, approval_id, lead_agent_id, lead_label, \
                       worker_agent_id, worker_label, owner_user_id, owner_label, node_id, node, cwd, \
                       contract_digest, payload_sha256, launch_digest, policy_digest, state, state_reason, \
                       run_id, created_at, expires_at";

fn row(r: &Row<'_>) -> rusqlite::Result<PlanStart> {
    Ok(PlanStart {
        id: r.get(0)?,
        org_id: r.get(1)?,
        proposal_id: r.get(2)?,
        idx: r.get(3)?,
        task_id: r.get(4)?,
        approval_id: r.get(5)?,
        lead_agent_id: r.get(6)?,
        lead_label: r.get(7)?,
        worker_agent_id: r.get(8)?,
        worker_label: r.get(9)?,
        owner_user_id: r.get(10)?,
        owner_label: r.get(11)?,
        node_id: r.get(12)?,
        node: r.get(13)?,
        cwd: r.get(14)?,
        contract_digest: r.get(15)?,
        payload_sha256: r.get(16)?,
        launch_digest: r.get(17)?,
        policy_digest: r.get(18)?,
        state: r.get(19)?,
        state_reason: r.get(20)?,
        run_id: r.get(21)?,
        created_at: r.get(22)?,
        expires_at: r.get(23)?,
    })
}

/// A start to write: its approval's payload and what the row binds.
pub struct NewPlanStart<'a> {
    pub org_id: &'a str,
    pub proposal_id: &'a str,
    pub idx: i64,
    pub task_id: i64,
    pub lead: (&'a str, &'a str),
    pub worker: (&'a str, &'a str),
    pub owner: (&'a str, &'a str),
    pub node: (&'a str, &'a str),
    pub cwd: &'a str,
    pub contract_digest: &'a str,
    /// The canonical `dispatch_task` approval payload and its digest.
    pub payload: &'a str,
    pub payload_sha256: &'a str,
    pub launch_digest: &'a str,
    pub policy_digest: &'a str,
    pub transport: &'a str,
    pub now: &'a str,
    pub expires_at: &'a str,
}

/// Insert the start's `dispatch_task` approval as already approved: requested
/// by the lead (its agent id), resolved by the owner (their user id), with no
/// sign-in grant and no reusable-pass request. The caller stamps the policy
/// binding and appends the ledger events in the same transaction.
pub fn insert_approval(tx: &mut WriteTx<'_>, n: &NewPlanStart<'_>) -> UaResult<i64> {
    tx.execute(
        "INSERT INTO approvals (org_id, tool, payload, requested_by, status, created_at, updated_at, \
         requested_by_kind, requested_by_id, requested_by_unbound_human, reason, resolved_by, resolved_at, \
         resolved_transport, resolved_by_kind, resolved_by_id) \
         VALUES (?1, 'dispatch_task', ?2, ?3, 'approved', ?4, ?4, 'agent', ?5, 0, ?6, ?7, ?4, ?8, 'user', ?9)",
        params![
            n.org_id,
            n.payload,
            n.lead.0,
            n.now,
            n.lead.1,
            format!("plan {} item {}", n.proposal_id, n.idx),
            n.owner.0,
            n.transport,
            n.owner.1
        ],
    )?;
    Ok(tx.last_insert_rowid())
}

/// Insert the start itself, bound to `approval_id`.
pub fn insert(tx: &mut WriteTx<'_>, n: &NewPlanStart<'_>, approval_id: i64) -> UaResult<i64> {
    tx.execute(
        "INSERT INTO plan_starts (org_id, proposal_id, idx, task_id, approval_id, lead_agent_id, lead_label, \
         worker_agent_id, worker_label, owner_user_id, owner_label, node_id, node, cwd, contract_digest, \
         payload_sha256, launch_digest, policy_digest, created_at, expires_at, updated_at) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?19)",
        params![
            n.org_id,
            n.proposal_id,
            n.idx,
            n.task_id,
            approval_id,
            n.lead.1,
            n.lead.0,
            n.worker.1,
            n.worker.0,
            n.owner.1,
            n.owner.0,
            n.node.1,
            n.node.0,
            n.cwd,
            n.contract_digest,
            n.payload_sha256,
            n.launch_digest,
            n.policy_digest,
            n.now,
            n.expires_at
        ],
    )?;
    Ok(tx.last_insert_rowid())
}

/// The start of `task_id` that agent `lead_agent_id` may spend or once could.
pub fn for_lead(c: &Connection, org: &str, task_id: i64, lead_agent_id: &str) -> UaResult<Option<PlanStart>> {
    Ok(c.query_row(
        &format!(
            "SELECT {COLUMNS} FROM plan_starts WHERE org_id = ?1 AND task_id = ?2 AND lead_agent_id = ?3 \
             ORDER BY id DESC LIMIT 1"
        ),
        params![org, task_id, lead_agent_id],
        row,
    )
    .optional()?)
}

/// The start behind approval `approval_id`, if a plan wrote it.
pub fn for_approval(c: &Connection, org: &str, approval_id: i64) -> UaResult<Option<PlanStart>> {
    Ok(c.query_row(
        &format!("SELECT {COLUMNS} FROM plan_starts WHERE org_id = ?1 AND approval_id = ?2"),
        params![org, approval_id],
        row,
    )
    .optional()?)
}

/// The start that dispatched run `run_id`, if a plan did.
pub fn for_run(c: &Connection, org: &str, run_id: &str) -> UaResult<Option<PlanStart>> {
    Ok(c.query_row(
        &format!("SELECT {COLUMNS} FROM plan_starts WHERE org_id = ?1 AND run_id = ?2"),
        params![org, run_id],
        row,
    )
    .optional()?)
}

/// Every start of a proposal, by item.
pub fn for_proposal(c: &Connection, org: &str, proposal_id: &str) -> UaResult<Vec<PlanStart>> {
    let mut stmt = c.prepare(&format!(
        "SELECT {COLUMNS} FROM plan_starts WHERE org_id = ?1 AND proposal_id = ?2 ORDER BY idx"
    ))?;
    let rows = stmt.query_map(params![org, proposal_id], row)?.collect::<Result<_, _>>()?;
    Ok(rows)
}

/// Unspent starts of every organization, oldest first (the serve sweep).
pub fn active(c: &Connection) -> UaResult<Vec<PlanStart>> {
    let mut stmt = c.prepare(&format!(
        "SELECT {COLUMNS} FROM plan_starts WHERE state = 'active' ORDER BY id LIMIT 500"
    ))?;
    let rows = stmt.query_map([], row)?.collect::<Result<_, _>>()?;
    Ok(rows)
}

/// Unspent starts of one task.
pub fn active_for_task(c: &Connection, org: &str, task_id: i64) -> UaResult<Vec<PlanStart>> {
    let mut stmt = c.prepare(&format!(
        "SELECT {COLUMNS} FROM plan_starts WHERE org_id = ?1 AND task_id = ?2 AND state = 'active' ORDER BY id"
    ))?;
    let rows = stmt.query_map(params![org, task_id], row)?.collect::<Result<_, _>>()?;
    Ok(rows)
}

/// The verified agent id that filed proposal `id`, recorded at filing.
pub fn proposer_agent_id(c: &Connection, org: &str, id: &str) -> UaResult<Option<String>> {
    Ok(c.query_row(
        "SELECT proposer_agent_id FROM work_proposals WHERE org_id = ?1 AND id = ?2",
        params![org, id],
        |r| r.get(0),
    )
    .optional()?
    .flatten())
}

/// Record the verified agent id that filed proposal `id`, once.
pub fn set_proposer_agent_id(tx: &mut WriteTx<'_>, org: &str, id: &str, agent_id: &str) -> UaResult<()> {
    tx.execute(
        "UPDATE work_proposals SET proposer_agent_id = ?3 \
         WHERE org_id = ?1 AND id = ?2 AND proposer_agent_id IS NULL",
        params![org, id, agent_id],
    )?;
    Ok(())
}

/// The task facts an unspent start depends on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskFacts {
    pub status: String,
    pub parked: bool,
    pub claimed_by: Option<String>,
    pub next_owner: Option<String>,
    pub worktree_path: Option<String>,
    pub runs: i64,
}

/// The current facts of task `task_id`, or `None` when it is gone.
pub fn task_facts(c: &Connection, org: &str, task_id: i64) -> UaResult<Option<TaskFacts>> {
    Ok(c.query_row(
        "SELECT status, parked_at IS NOT NULL, claimed_by, next_owner, worktree_path, \
         (SELECT COUNT(*) FROM dispatch_runs d WHERE d.org_id = tasks.org_id AND d.task_id = tasks.id) \
         FROM tasks WHERE org_id = ?1 AND id = ?2",
        params![org, task_id],
        |r| {
            Ok(TaskFacts {
                status: r.get(0)?,
                parked: r.get(1)?,
                claimed_by: r.get(2)?,
                next_owner: r.get(3)?,
                worktree_path: r.get(4)?,
                runs: r.get(5)?,
            })
        },
    )
    .optional()?)
}

/// What an unspent start needs from its approval row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalFacts {
    pub status: String,
    pub payload: String,
}

/// The status and payload of a start's approval.
pub fn approval_facts(c: &Connection, org: &str, approval_id: i64) -> UaResult<Option<ApprovalFacts>> {
    Ok(c.query_row(
        "SELECT status, payload FROM approvals WHERE org_id = ?1 AND id = ?2",
        params![org, approval_id],
        |r| Ok(ApprovalFacts { status: r.get(0)?, payload: r.get(1)? }),
    )
    .optional()?)
}

/// Live work that a further start must wait for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Live {
    /// Live runs of the worker, whoever started them.
    pub worker: i64,
    /// Live runs this plan started.
    pub plan: i64,
    /// Open node items in the same folder on the same node.
    pub folder: i64,
}

/// Count the live work around `s`.
pub fn live_around(c: &Connection, s: &PlanStart) -> UaResult<Live> {
    let worker = c.query_row(
        "SELECT COUNT(*) FROM dispatch_runs WHERE org_id = ?1 AND agent_id = ?2 \
         AND state IN ('claimed','launched','running')",
        params![s.org_id, s.worker_agent_id],
        |r| r.get(0),
    )?;
    let plan = c.query_row(
        "SELECT COUNT(*) FROM plan_starts p JOIN dispatch_runs d ON d.org_id = p.org_id AND d.run_id = p.run_id \
         WHERE p.org_id = ?1 AND p.proposal_id = ?2 AND d.state IN ('claimed','launched','running')",
        params![s.org_id, s.proposal_id],
        |r| r.get(0),
    )?;
    let folder = c.query_row(
        "SELECT COUNT(*) FROM node_dispatch WHERE org_id = ?1 AND node_id = ?2 AND cwd = ?3 \
         AND status IN ('queued','claimed')",
        params![s.org_id, s.node_id, s.cwd],
        |r| r.get(0),
    )?;
    Ok(Live { worker, plan, folder })
}

/// Mark `s` spent by `run_id`. Refused when the row is no longer active.
pub fn mark_spent(tx: &mut WriteTx<'_>, s: &PlanStart, run_id: &str, now: &str) -> UaResult<()> {
    let n = tx.execute(
        "UPDATE plan_starts SET state = 'spent', run_id = ?3, updated_at = ?4 \
         WHERE org_id = ?1 AND id = ?2 AND state = 'active'",
        params![s.org_id, s.id, run_id, now],
    )?;
    if n != 1 {
        return Err(UaError::conflict(format!("plan start {} is no longer unspent", s.id)));
    }
    Ok(())
}

/// Move an unspent start to `state` for `reason`, ledgered as
/// `agent.work_proposal.start_ended`. Returns `false` when the row was not
/// unspent. The caller retires the approval in the same transaction.
pub fn settle(
    tx: &mut WriteTx<'_>,
    s: &PlanStart,
    state: &str,
    reason: &str,
    by: &str,
    now: &str,
) -> UaResult<bool> {
    let n = tx.execute(
        "UPDATE plan_starts SET state = ?3, state_reason = ?4, updated_at = ?5 \
         WHERE org_id = ?1 AND id = ?2 AND state = 'active'",
        params![s.org_id, s.id, state, reason, now],
    )?;
    if n != 1 {
        return Ok(false);
    }
    append_event(tx, &s.org_id, "start_ended", event(s, state, Some(reason)), by)?;
    Ok(true)
}

/// End an unspent start as `expired` or `void` and expire its approval with
/// it, so the approvals view never shows a pass that cannot be used.
pub fn end(
    tx: &mut WriteTx<'_>,
    s: &PlanStart,
    state: &str,
    reason: &str,
    by: &str,
    now: &str,
) -> UaResult<bool> {
    let ended = settle(tx, s, state, reason, by, now)?;
    if ended {
        tx.execute(
            "UPDATE approvals SET status = 'expired', updated_at = ?3 \
             WHERE org_id = ?1 AND id = ?2 AND status = 'approved'",
            params![s.org_id, s.approval_id, now],
        )?;
    }
    Ok(ended)
}

/// Who revoked a start's approval.
pub struct Revoker<'a> {
    pub label: &'a str,
    /// The verified `(kind, id)`, or neither when not recorded.
    pub pair: (Option<&'a str>, Option<&'a str>),
    pub transport: &'a str,
}

/// Revoke a start's unspent approval, as `approval_resolve` records it.
pub fn revoke_approval(
    tx: &mut WriteTx<'_>,
    s: &PlanStart,
    by: &Revoker<'_>,
    reason: &str,
    now: &str,
) -> UaResult<bool> {
    let n = tx.execute(
        "UPDATE approvals SET status = 'revoked', reason = ?3, resolved_by = ?4, resolved_at = ?5, updated_at = ?5, \
         resolved_transport = ?6, resolved_by_kind = ?7, resolved_by_id = ?8 \
         WHERE org_id = ?1 AND id = ?2 AND status = 'approved'",
        params![s.org_id, s.approval_id, reason, by.label, now, by.transport, by.pair.0, by.pair.1],
    )?;
    Ok(n == 1)
}

/// Mark every start on node `node_id` whose work has not begun: the node
/// changed, so the next check ends it.
pub fn mark_node(tx: &mut WriteTx<'_>, org: &str, node_id: &str, reason: &str) -> UaResult<usize> {
    Ok(tx.execute(
        "UPDATE plan_starts SET state_reason = COALESCE(state_reason, ?3) \
         WHERE org_id = ?1 AND node_id = ?2 AND (state = 'active' OR (state = 'spent' AND EXISTS ( \
           SELECT 1 FROM node_dispatch d WHERE d.org_id = plan_starts.org_id \
           AND d.run_id = plan_starts.run_id AND d.status = 'queued')))",
        params![org, node_id, reason],
    )?)
}

/// `(item index, task status)` of every item of a proposal that has a task.
pub fn task_statuses(c: &Connection, org: &str, proposal_id: &str) -> UaResult<Vec<(i64, String)>> {
    let mut stmt = c.prepare(
        "SELECT i.idx, t.status FROM work_proposal_items i JOIN tasks t ON t.org_id = i.org_id AND t.id = i.task_id \
         WHERE i.org_id = ?1 AND i.proposal_id = ?2 ORDER BY i.idx",
    )?;
    let rows = stmt
        .query_map(params![org, proposal_id], |r| Ok((r.get(0)?, r.get(1)?)))?
        .collect::<Result<_, _>>()?;
    Ok(rows)
}

/// `(item id, status)` of the node item that carries run `run_id`.
pub fn item_of_run(c: &Connection, org: &str, run_id: &str) -> UaResult<Option<(String, String)>> {
    Ok(c.query_row(
        "SELECT id, status FROM node_dispatch WHERE org_id = ?1 AND run_id = ?2 ORDER BY rowid DESC LIMIT 1",
        params![org, run_id],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )
    .optional()?)
}

/// Mark a spent start stopped, so its queued item can no longer be claimed,
/// ledgered as `agent.work_proposal.start_ended`. Returns `false`, and
/// records nothing, when the row was not spent.
pub fn stop_spent(tx: &mut WriteTx<'_>, s: &PlanStart, reason: &str, by: &str, now: &str) -> UaResult<bool> {
    let n = tx.execute(
        "UPDATE plan_starts SET state = 'stopped', state_reason = ?3, updated_at = ?4 \
         WHERE org_id = ?1 AND id = ?2 AND state = 'spent'",
        params![s.org_id, s.id, reason, now],
    )?;
    if n != 1 {
        return Ok(false);
    }
    append_event(tx, &s.org_id, "start_ended", event(s, "stopped", Some(reason)), by)?;
    Ok(true)
}

/// The run never began: a queued node item was cancelled, whoever did it.
pub const RUN_CANCELLED: &str = "run_cancelled";
/// The run never began: its queued node item waited too long.
pub const WAIT_EXPIRED: &str = "wait_expired";

/// End the start whose queued node item just ended without being claimed.
/// Every path that ends a queued item calls this in the same transaction, so
/// `stopped` with a `run_id` always means the run never began. Does nothing
/// for an item no plan started, or a start that has already ended.
pub fn end_unclaimed(
    tx: &mut WriteTx<'_>,
    org: &str,
    run_id: Option<&str>,
    reason: &str,
    by: &str,
    now: &str,
) -> UaResult<bool> {
    let Some(run_id) = run_id else { return Ok(false) };
    match for_run(tx, org, run_id)? {
        Some(s) => stop_spent(tx, &s, reason, by, now),
        None => Ok(false),
    }
}

/// Append `agent.work_proposal.<kind>` to the ledger of the starts' organization.
pub fn append_event(tx: &mut WriteTx<'_>, org: &str, kind: &str, payload: Value, by: &str) -> UaResult<()> {
    ledger::append(tx, EventInput::new(org, format!("agent.work_proposal.{kind}"), payload).by(by))?;
    Ok(())
}

/// The ledger payload of a start: ids, digests and states, never text.
pub fn event(s: &PlanStart, state: &str, reason: Option<&str>) -> Value {
    json!({
        "proposal_id": s.proposal_id,
        "index": s.idx,
        "task_id": s.task_id,
        "approval_id": s.approval_id,
        "lead_agent_id": s.lead_agent_id,
        "worker_agent_id": s.worker_agent_id,
        "node_id": s.node_id,
        "payload_sha256": s.payload_sha256,
        "run_id": s.run_id,
        "state": state,
        "reason": reason,
        "expires_at": s.expires_at,
    })
}
