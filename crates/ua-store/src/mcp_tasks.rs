//! SQLite storage for the MCP `2026-07-28` `io.modelcontextprotocol/tasks`
//! extension bridge (`docs/mcp-2026-07-28-design.md` §6, SEP-2663, task
//! `#3412`).
//!
//! Only non-secret cryptographic caller digests (`owner_key`,
//! `principal_digest`) are persisted — never cleartext principal labels,
//! bearer tokens, or raw secrets (`tests/it/label_key_guard.rs`). Every row is
//! tenant-scoped via `org_id REFERENCES orgs(id)` and protected by the
//! generated triggers in [`TENANT_PART`].

use jiff::SignedDuration;
use rusqlite::{Connection, OptionalExtension, Row, params};
use serde_json::{Value, json};
use ua_core::time::{format_ts, parse_ts};
use ua_core::{UaError, UaResult};

use crate::{Procedure, SchemaPart, WriteTx};

/// Default TTL (5 minutes, in milliseconds) for newly created `in_process` MCP tasks.
pub const DEFAULT_TTL_MS: u64 = 300_000;

/// Default TTL (1 hour, in milliseconds) for durable `dispatch_run` and
/// `workflow_run` MCP tasks, matching harness run defaults.
pub const DEFAULT_DURABLE_TTL_MS: u64 = 3_600_000;

/// Hard upper bound (1 hour, in milliseconds) on any MCP task TTL.
pub const MAX_TTL_MS: u64 = 3_600_000;

/// Suggested polling interval (milliseconds) advertised on MCP tasks.
pub const DEFAULT_POLL_INTERVAL_MS: u64 = 1_000;

/// Minimum polling interval (milliseconds) permitted on MCP tasks.
pub const MIN_POLL_INTERVAL_MS: u64 = 500;

/// Hard cap on stored `result_json` / `error_json` payload size (256 KiB).
pub const MAX_TASK_PAYLOAD_BYTES: usize = 256 * 1024;

/// Maximum concurrent active (`working` / `input_required`) tasks per caller
/// (`owner_key`) inside an organization.
pub const MAX_ACTIVE_PER_OWNER: usize = 16;

/// Maximum concurrent active tasks per organization.
pub const MAX_ACTIVE_PER_ORG: usize = 64;

/// Maximum concurrent active tasks hub-wide.
pub const MAX_ACTIVE_HUB: usize = 512;

/// Status message recorded by [`fail_interrupted_in_process_tasks`] on startup.
pub const RESTART_INTERRUPTED_MESSAGE: &str = "hub restarted while task was in progress";

/// Status message recorded when an active task exceeds its TTL.
pub const EXPIRED_TASK_MESSAGE: &str = "task expired: TTL elapsed before completion";

/// Status message recorded when a node-routed dispatch is cancelled without
/// confirmation from the node that the remote process has stopped.
pub const UNCONFIRMED_NODE_STOP_MESSAGE: &str = "cancelled; node has not confirmed the stop";

/// `mcp_tasks.v1`: tenant-scoped index for MCP `2026-07-28` SEP-2663 tasks.
pub const SCHEMA: SchemaPart = SchemaPart {
    name: "mcp_tasks.v1",
    sql: "
CREATE TABLE IF NOT EXISTS mcp_tasks (
    task_id          TEXT PRIMARY KEY,
    org_id           TEXT NOT NULL REFERENCES orgs(id),
    owner_key        TEXT NOT NULL
                     CHECK (length(owner_key) = 64 AND owner_key NOT GLOB '*[^0-9a-f]*'),
    principal_digest TEXT
                     CHECK (principal_digest IS NULL OR (length(principal_digest) = 64 AND principal_digest NOT GLOB '*[^0-9a-f]*')),
    tool_name        TEXT NOT NULL,
    backing_kind     TEXT NOT NULL
                     CHECK (backing_kind IN ('dispatch_run', 'workflow_run', 'in_process')),
    backing_id       TEXT,
    status           TEXT NOT NULL
                     CHECK (status IN ('working', 'input_required', 'completed', 'failed', 'cancelled')),
    status_message   TEXT,
    approval_id      INTEGER,
    created_at       TEXT NOT NULL,
    updated_at       TEXT NOT NULL,
    ttl_ms           INTEGER NOT NULL CHECK (ttl_ms > 0),
    expires_at       TEXT NOT NULL,
    result_json      TEXT,
    error_json       TEXT
);

CREATE INDEX IF NOT EXISTS idx_mcp_tasks_org_owner_status
    ON mcp_tasks(org_id, owner_key, status);
CREATE INDEX IF NOT EXISTS idx_mcp_tasks_org_status
    ON mcp_tasks(org_id, status);
CREATE INDEX IF NOT EXISTS idx_mcp_tasks_status_expires
    ON mcp_tasks(status, expires_at);
",
};

/// `organization.v1.tools.mcp_tasks`: generated org-existence,
/// org-immutability, and no-move triggers on `mcp_tasks`.
pub const TENANT_PART: Procedure = crate::org::tenant_part("organization.v1.tools.mcp_tasks", &["mcp_tasks"]);

/// Underlying execution primitive backing an MCP task row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpTaskBackingKind {
    DispatchRun,
    WorkflowRun,
    InProcess,
}

impl McpTaskBackingKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DispatchRun => "dispatch_run",
            Self::WorkflowRun => "workflow_run",
            Self::InProcess => "in_process",
        }
    }

    pub fn parse(raw: &str) -> UaResult<Self> {
        match raw {
            "dispatch_run" => Ok(Self::DispatchRun),
            "workflow_run" => Ok(Self::WorkflowRun),
            "in_process" => Ok(Self::InProcess),
            other => Err(UaError::internal(format!("unknown mcp_tasks backing_kind {other:?}"))),
        }
    }
}

/// Persisted lifecycle state of an MCP task row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpTaskStatus {
    Working,
    InputRequired,
    Completed,
    Failed,
    Cancelled,
}

impl McpTaskStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Working => "working",
            Self::InputRequired => "input_required",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Cancelled => "cancelled",
        }
    }

    pub const fn is_active(self) -> bool {
        matches!(self, Self::Working | Self::InputRequired)
    }

    pub const fn is_terminal(self) -> bool {
        !self.is_active()
    }

    pub fn parse(raw: &str) -> UaResult<Self> {
        match raw {
            "working" => Ok(Self::Working),
            "input_required" => Ok(Self::InputRequired),
            "completed" => Ok(Self::Completed),
            "failed" => Ok(Self::Failed),
            "cancelled" => Ok(Self::Cancelled),
            other => Err(UaError::internal(format!("unknown mcp_tasks status {other:?}"))),
        }
    }
}

/// One persisted row from `mcp_tasks`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpTaskRow {
    pub task_id: String,
    pub org_id: String,
    pub owner_key: String,
    pub principal_digest: Option<String>,
    pub tool_name: String,
    pub backing_kind: McpTaskBackingKind,
    pub backing_id: Option<String>,
    pub status: McpTaskStatus,
    pub status_message: Option<String>,
    pub approval_id: Option<i64>,
    pub created_at: String,
    pub updated_at: String,
    pub ttl_ms: u64,
    pub expires_at: String,
    pub result_json: Option<String>,
    pub error_json: Option<String>,
}

/// Parameters for inserting a newly created MCP task row.
pub struct NewMcpTask<'a> {
    pub task_id: &'a str,
    pub org_id: &'a str,
    pub owner_key: &'a str,
    pub principal_digest: Option<&'a str>,
    pub tool_name: &'a str,
    pub backing_kind: McpTaskBackingKind,
    pub backing_id: Option<&'a str>,
    pub status_message: Option<&'a str>,
    pub now: &'a str,
    pub ttl_ms: u64,
    pub expires_at: &'a str,
}

/// Concurrency limits enforced on active (`working` / `input_required`) tasks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskCapacityLimits {
    pub max_per_owner: usize,
    pub max_per_org: usize,
    pub max_hub: usize,
}

impl Default for TaskCapacityLimits {
    fn default() -> Self {
        Self { max_per_owner: MAX_ACTIVE_PER_OWNER, max_per_org: MAX_ACTIVE_PER_ORG, max_hub: MAX_ACTIVE_HUB }
    }
}

/// Outcome of [`insert_checked`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InsertTaskOutcome {
    Inserted(Box<McpTaskRow>),
    CapacityExceeded(&'static str),
}

/// Snapshot of a backing `dispatch_runs` row inside the caller's organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchRunSnapshot {
    pub state: String,
    pub failure_reason: Option<String>,
    pub evidence_ref: Option<String>,
    pub exit_code: Option<i64>,
    pub termination_outcome: Option<String>,
}

impl DispatchRunSnapshot {
    /// True while the backing dispatch run is still actively executing.
    pub fn is_live(&self) -> bool {
        matches!(self.state.as_str(), "claimed" | "launched" | "running")
    }
}

/// Snapshot of a backing `workflow_runs` row inside the caller's organization.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkflowRunSnapshot {
    pub name: String,
    pub status: String,
    pub error: Option<String>,
    pub lease_token: Option<String>,
    pub lease_expires_at: Option<String>,
    pub pending_approval_id: Option<i64>,
    pub pending_approval_status: Option<String>,
    pub pending_approval_decided_at: Option<String>,
}

impl WorkflowRunSnapshot {
    /// True while the backing workflow run is genuinely live:
    /// - `running`: ONLY while this process has an active worker for the task
    ///   OR the run's lease is live ([`crate::workflows::lease_is_live`]).
    ///   Checking both ensures a single long step that outlasts the 10-minute
    ///   lease stays live while an abandoned post-restart row with a lapsed
    ///   lease and no worker expires at TTL.
    /// - `pending-approval`:
    ///   - while this process has an active resume worker for the task;
    ///   - while the approval row in SQLite is still `pending`; OR
    ///   - while the approval row is `approved` and `now < decided_at + task_ttl_ms`
    ///     (combined with `is_expired(row.expires_at, now)`, an approved
    ///     workflow stays live until the later of `row.expires_at` and
    ///     `decided_at + task_ttl_ms`, so a late approval always gets a full
    ///     TTL resume window, and if left unresumed past that deadline it
    ///     expires with `run_id` in the error).
    pub fn is_live(&self, has_active_worker: bool, task_ttl_ms: u64, now: &str) -> bool {
        match self.status.as_str() {
            "running" => {
                has_active_worker
                    || crate::workflows::lease_is_live(
                        self.lease_token.as_deref(),
                        self.lease_expires_at.as_deref(),
                        now,
                    )
            }
            "pending-approval" => {
                if has_active_worker {
                    return true;
                }
                match self.pending_approval_status.as_deref() {
                    Some("pending") => true,
                    Some("approved") => self
                        .pending_approval_decided_at
                        .as_deref()
                        .is_some_and(|decided| !is_expired(&add_ms_to_ts(decided, task_ttl_ms), now)),
                    _ => false,
                }
            }
            _ => false,
        }
    }
}

/// Outcome of [`cancel_workflow_task_with_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelWorkflowTaskOutcome {
    /// Both the backing `workflow_runs` row (when present and active) and the
    /// `mcp_tasks` row transitioned atomically in a single transaction, with
    /// an attributed `mcp.task.cancelled` ledger event recorded.
    Cancelled,
    /// The `mcp_tasks` row was already terminal before this transaction ran.
    TaskAlreadyTerminal,
    /// The backing `workflow_runs` row had already reached a terminal state;
    /// neither row was modified so the caller should reconcile `mcp_tasks` to
    /// the backing run's true terminal state.
    WorkflowAlreadyTerminal(String),
}

const TASK_COLUMNS: &str = "task_id, org_id, owner_key, principal_digest, tool_name, \
    backing_kind, backing_id, status, status_message, approval_id, \
    created_at, updated_at, ttl_ms, expires_at, result_json, error_json";

fn row_to_task(r: &Row<'_>) -> rusqlite::Result<McpTaskRow> {
    let backing_raw: String = r.get(5)?;
    let status_raw: String = r.get(7)?;
    let ttl_i64: i64 = r.get(12)?;
    let backing_kind = McpTaskBackingKind::parse(&backing_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(5, rusqlite::types::Type::Text, Box::new(e))
    })?;
    let status = McpTaskStatus::parse(&status_raw).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(7, rusqlite::types::Type::Text, Box::new(e))
    })?;
    Ok(McpTaskRow {
        task_id: r.get(0)?,
        org_id: r.get(1)?,
        owner_key: r.get(2)?,
        principal_digest: r.get(3)?,
        tool_name: r.get(4)?,
        backing_kind,
        backing_id: r.get(6)?,
        status,
        status_message: r.get(8)?,
        approval_id: r.get(9)?,
        created_at: r.get(10)?,
        updated_at: r.get(11)?,
        ttl_ms: u64::try_from(ttl_i64).unwrap_or(DEFAULT_TTL_MS),
        expires_at: r.get(13)?,
        result_json: r.get(14)?,
        error_json: r.get(15)?,
    })
}

/// Default TTL (ms) for a task of `backing_kind`: 5 minutes for `in_process`,
/// 1 hour for durable `dispatch_run` and `workflow_run` tasks.
pub const fn default_ttl_for_backing(kind: McpTaskBackingKind) -> u64 {
    match kind {
        McpTaskBackingKind::InProcess => DEFAULT_TTL_MS,
        McpTaskBackingKind::DispatchRun | McpTaskBackingKind::WorkflowRun => DEFAULT_DURABLE_TTL_MS,
    }
}

/// Summary returned by [`expire_and_prune_tasks`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExpirePruneReport {
    /// Active task IDs that just transitioned from `working`/`input_required`
    /// to `failed` because their active TTL elapsed.
    pub expired_task_ids: Vec<String>,
    /// Number of expired terminal rows deleted past retention.
    pub pruned: u64,
}

impl ExpirePruneReport {
    /// Count of overdue active tasks transitioned to `failed`.
    pub fn expired_count(&self) -> u64 {
        self.expired_task_ids.len() as u64
    }
}

/// Whether `expires_at` is at or before `now` (comparing parsed timestamps when
/// possible, falling back to lexicographical order).
pub fn is_expired(expires_at: &str, now: &str) -> bool {
    match (parse_ts(expires_at), parse_ts(now)) {
        (Some(exp), Some(cur)) => exp <= cur,
        _ => expires_at <= now,
    }
}

/// Clamp `requested_ttl_ms` into `[1, MAX_TTL_MS]`, defaulting to
/// [`DEFAULT_TTL_MS`].
pub fn clamp_ttl_ms(requested_ttl_ms: Option<u64>) -> u64 {
    requested_ttl_ms.unwrap_or(DEFAULT_TTL_MS).clamp(1, MAX_TTL_MS)
}

/// Add `delta_ms` milliseconds to an RFC 3339 timestamp string `now`.
pub fn add_ms_to_ts(now: &str, delta_ms: u64) -> String {
    match parse_ts(now) {
        Some(ts) => {
            let ms = i64::try_from(delta_ms).unwrap_or(i64::MAX);
            format_ts(ts + SignedDuration::from_millis(ms))
        }
        None => now.to_string(),
    }
}

/// Enforce [`MAX_TASK_PAYLOAD_BYTES`] on a serialized `CallToolResult` JSON
/// string. Oversized payloads are replaced with a compact structured
/// `CallToolResult` error payload guaranteed to fit under the cap.
pub fn bound_result_json(raw: &str) -> String {
    if raw.len() <= MAX_TASK_PAYLOAD_BYTES {
        return raw.to_string();
    }
    let structured = json!({
        "ok": false,
        "error": "payload_too_large",
        "message": format!(
            "task result exceeded maximum payload size of {} bytes",
            MAX_TASK_PAYLOAD_BYTES
        ),
        "original_bytes": raw.len(),
        "max_bytes": MAX_TASK_PAYLOAD_BYTES,
    });
    let text = serde_json::to_string(&structured)
        .unwrap_or_else(|_| "{\"ok\":false,\"error\":\"payload_too_large\"}".to_string());
    let fallback = json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": structured,
        "isError": true,
    });
    serde_json::to_string(&fallback).unwrap_or_else(|_| "{\"content\":[],\"isError\":true}".to_string())
}

/// Enforce [`MAX_TASK_PAYLOAD_BYTES`] on a serialized JSON-RPC error object.
pub fn bound_error_json(raw: &str) -> String {
    if raw.len() <= MAX_TASK_PAYLOAD_BYTES {
        return raw.to_string();
    }
    let fallback = json!({
        "code": -32603,
        "message": format!(
            "task error payload exceeded maximum size of {} bytes",
            MAX_TASK_PAYLOAD_BYTES
        ),
        "data": {
            "error": "payload_too_large",
            "original_bytes": raw.len(),
            "max_bytes": MAX_TASK_PAYLOAD_BYTES,
        }
    });
    serde_json::to_string(&fallback)
        .unwrap_or_else(|_| "{\"code\":-32603,\"message\":\"task error payload too large\"}".to_string())
}

fn jsonrpc_internal_error_json(message: &str) -> String {
    serde_json::to_string(&json!({
        "code": -32603,
        "message": message,
    }))
    .unwrap_or_else(|_| "{\"code\":-32603,\"message\":\"internal error\"}".to_string())
}

/// Non-writing capacity peek for active tasks against `limits`.
///
/// Active tasks that are not yet expired, as well as durable backed tasks
/// (`dispatch_run` / `workflow_run` with a known `backing_id`, which stay
/// active while their backing run is live), count toward capacity.
pub fn check_capacity(
    conn: &Connection,
    org_id: &str,
    owner_key: &str,
    now: &str,
    limits: TaskCapacityLimits,
) -> UaResult<Result<(), &'static str>> {
    let owner_active: i64 = conn.query_row(
        "SELECT COUNT(*) FROM mcp_tasks \
         WHERE org_id = ?1 AND owner_key = ?2 \
           AND status IN ('working', 'input_required') \
           AND (expires_at > ?3 OR (backing_kind IN ('dispatch_run', 'workflow_run') AND backing_id IS NOT NULL))",
        params![org_id, owner_key, now],
        |r| r.get(0),
    )?;
    if owner_active >= i64::try_from(limits.max_per_owner).unwrap_or(i64::MAX) {
        return Ok(Err("owner"));
    }

    let org_active: i64 = conn.query_row(
        "SELECT COUNT(*) FROM mcp_tasks \
         WHERE org_id = ?1 AND status IN ('working', 'input_required') \
           AND (expires_at > ?2 OR (backing_kind IN ('dispatch_run', 'workflow_run') AND backing_id IS NOT NULL))",
        params![org_id, now],
        |r| r.get(0),
    )?;
    if org_active >= i64::try_from(limits.max_per_org).unwrap_or(i64::MAX) {
        return Ok(Err("org"));
    }

    let hub_active: i64 = conn.query_row(
        "SELECT COUNT(*) FROM mcp_tasks \
         WHERE status IN ('working', 'input_required') \
           AND (expires_at > ?1 OR (backing_kind IN ('dispatch_run', 'workflow_run') AND backing_id IS NOT NULL))",
        params![now],
        |r| r.get(0),
    )?;
    if hub_active >= i64::try_from(limits.max_hub).unwrap_or(i64::MAX) {
        return Ok(Err("hub"));
    }

    Ok(Ok(()))
}

/// Atomically expire overdue tasks, check active capacity caps (`owner`,
/// `org`, `hub`), verify the organization is active, and insert a new
/// `mcp_tasks` row.
pub fn insert_checked(
    tx: &mut WriteTx<'_>,
    new_task: &NewMcpTask<'_>,
    limits: TaskCapacityLimits,
) -> UaResult<InsertTaskOutcome> {
    Ok(insert_checked_returning_expired(tx, new_task, limits)?.0)
}

/// Same as [`insert_checked`], also returning the list of overdue active task
/// IDs expired during the pre-insert sweep so the runtime bridge can cancel
/// any active in-memory tokens immediately.
pub fn insert_checked_returning_expired(
    tx: &mut WriteTx<'_>,
    new_task: &NewMcpTask<'_>,
    limits: TaskCapacityLimits,
) -> UaResult<(InsertTaskOutcome, Vec<String>)> {
    crate::org::require_active_org(tx, new_task.org_id, "no MCP task created")?;

    // Sweep expired rows first so dead tasks never consume active slots.
    let report = expire_and_prune_tasks(tx, new_task.now)?;

    if let Err(scope) = check_capacity(tx, new_task.org_id, new_task.owner_key, new_task.now, limits)? {
        return Ok((InsertTaskOutcome::CapacityExceeded(scope), report.expired_task_ids));
    }

    let ttl_i64 = i64::try_from(new_task.ttl_ms.clamp(1, MAX_TTL_MS)).unwrap_or(DEFAULT_TTL_MS as i64);
    tx.execute(
        "INSERT INTO mcp_tasks ( \
            task_id, org_id, owner_key, principal_digest, tool_name, \
            backing_kind, backing_id, status, status_message, approval_id, \
            created_at, updated_at, ttl_ms, expires_at, result_json, error_json \
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'working', ?8, NULL, ?9, ?9, ?10, ?11, NULL, NULL)",
        params![
            new_task.task_id,
            new_task.org_id,
            new_task.owner_key,
            new_task.principal_digest,
            new_task.tool_name,
            new_task.backing_kind.as_str(),
            new_task.backing_id,
            new_task.status_message,
            new_task.now,
            ttl_i64,
            new_task.expires_at,
        ],
    )?;

    let row = get_by_id(tx, new_task.org_id, new_task.task_id)?
        .ok_or_else(|| UaError::internal("mcp task missing after insert"))?;
    Ok((InsertTaskOutcome::Inserted(Box::new(row)), report.expired_task_ids))
}

/// Delete an unspawned reserved `mcp_tasks` slot (for example when
/// `Registry::start_deferred` fails admission, arg validation, or approval
/// gating after reserving a capacity slot).
pub fn delete_reserved_task(tx: &mut WriteTx<'_>, org_id: &str, task_id: &str) -> UaResult<bool> {
    let n = tx.execute(
        "DELETE FROM mcp_tasks \
         WHERE org_id = ?1 AND task_id = ?2 AND status = 'working' AND backing_id IS NULL",
        params![org_id, task_id],
    )?;
    Ok(n == 1)
}

/// Look up one task strictly inside `org_id`.
pub fn get_by_id(conn: &Connection, org_id: &str, task_id: &str) -> UaResult<Option<McpTaskRow>> {
    let sql = format!("SELECT {TASK_COLUMNS} FROM mcp_tasks WHERE org_id = ?1 AND task_id = ?2");
    Ok(conn.query_row(&sql, params![org_id, task_id], row_to_task).optional()?)
}

/// Record the backing primitive (`dispatch_run` / `workflow_run`) id once
/// known, without changing terminal status.
pub fn set_backing(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    task_id: &str,
    backing_kind: McpTaskBackingKind,
    backing_id: &str,
    now: &str,
) -> UaResult<bool> {
    let n = tx.execute(
        "UPDATE mcp_tasks \
         SET backing_kind = ?3, backing_id = ?4, updated_at = ?5 \
         WHERE org_id = ?1 AND task_id = ?2",
        params![org_id, task_id, backing_kind.as_str(), backing_id, now],
    )?;
    Ok(n == 1)
}

/// Compare-and-set transition from `input_required` to `working` (e.g., when
/// resuming a human-approved workflow step), resetting `expires_at = now +
/// ttl_ms` so the resumed task starts with a fresh deadline. Returns
/// `Ok(true)` only when this call actually moved the row out of
/// `input_required` (`rows_changed == 1`).
pub fn cas_input_required_to_working(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    task_id: &str,
    status_message: Option<&str>,
    now: &str,
) -> UaResult<bool> {
    let Some(row) = get_by_id(tx, org_id, task_id)? else {
        return Ok(false);
    };
    if row.status != McpTaskStatus::InputRequired {
        return Ok(false);
    }
    let fresh_expires_at = add_ms_to_ts(now, row.ttl_ms);
    let n = tx.execute(
        "UPDATE mcp_tasks \
         SET status = 'working', approval_id = NULL, status_message = ?3, \
             updated_at = ?4, expires_at = ?5 \
         WHERE org_id = ?1 AND task_id = ?2 AND status = 'input_required'",
        params![org_id, task_id, status_message, now, fresh_expires_at],
    )?;
    Ok(n == 1)
}

/// Alias for [`cas_input_required_to_working`] (strictly requires
/// `status = 'input_required'`).
pub fn transition_working(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    task_id: &str,
    status_message: Option<&str>,
    now: &str,
) -> UaResult<bool> {
    cas_input_required_to_working(tx, org_id, task_id, status_message, now)
}

/// Transition an active task to `input_required`, storing `approval_id`.
pub fn transition_input_required(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    task_id: &str,
    approval_id: i64,
    status_message: Option<&str>,
    now: &str,
) -> UaResult<bool> {
    let n = tx.execute(
        "UPDATE mcp_tasks \
         SET status = 'input_required', approval_id = ?3, status_message = ?4, updated_at = ?5 \
         WHERE org_id = ?1 AND task_id = ?2 AND status IN ('working', 'input_required')",
        params![org_id, task_id, approval_id, status_message, now],
    )?;
    Ok(n == 1)
}

/// Transition an active task to terminal `completed`, enforcing
/// [`MAX_TASK_PAYLOAD_BYTES`] on `result_json` and starting its post-terminal
/// retention window (`now + ttl_ms`).
pub fn transition_completed(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    task_id: &str,
    result_json: &str,
    status_message: Option<&str>,
    now: &str,
) -> UaResult<bool> {
    let Some(row) = get_by_id(tx, org_id, task_id)? else {
        return Ok(false);
    };
    if row.status.is_terminal() {
        return Ok(false);
    }
    let bounded = bound_result_json(result_json);
    let retention_expires_at = add_ms_to_ts(now, row.ttl_ms);
    let n = tx.execute(
        "UPDATE mcp_tasks \
         SET status = 'completed', approval_id = NULL, result_json = ?3, error_json = NULL, \
             status_message = ?4, updated_at = ?5, expires_at = ?6 \
         WHERE org_id = ?1 AND task_id = ?2 AND status IN ('working', 'input_required')",
        params![org_id, task_id, bounded, status_message, now, retention_expires_at],
    )?;
    Ok(n == 1)
}

/// Transition an active task to terminal `failed`, enforcing
/// [`MAX_TASK_PAYLOAD_BYTES`] on `error_json` and starting its post-terminal
/// retention window (`now + ttl_ms`).
pub fn transition_failed(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    task_id: &str,
    error_json: &str,
    status_message: Option<&str>,
    now: &str,
) -> UaResult<bool> {
    let Some(row) = get_by_id(tx, org_id, task_id)? else {
        return Ok(false);
    };
    if row.status.is_terminal() {
        return Ok(false);
    }
    let bounded = bound_error_json(error_json);
    let retention_expires_at = add_ms_to_ts(now, row.ttl_ms);
    let n = tx.execute(
        "UPDATE mcp_tasks \
         SET status = 'failed', approval_id = NULL, result_json = NULL, error_json = ?3, \
             status_message = ?4, updated_at = ?5, expires_at = ?6 \
         WHERE org_id = ?1 AND task_id = ?2 AND status IN ('working', 'input_required')",
        params![org_id, task_id, bounded, status_message, now, retention_expires_at],
    )?;
    Ok(n == 1)
}

/// Atomically transition an active task to `failed` because its linked
/// approval row is unusable, guarded inside the same SQLite write transaction:
/// - When `require_input_required` is `true` (e.g. from `tasks/update`), the
///   `mcp_tasks` row MUST still be `status = 'input_required'` on that exact
///   `expected_approval_id`, so a concurrent `tasks/update` that already won
///   CAS to `working` is never overwritten.
/// - When the task is backed by a `workflow_run` (`backing_id = Some(rid)`),
///   the backing `workflow_runs` row MUST still be in `status =
///   'pending-approval'`, so a direct `workflow_run(run_id, resume=true)` that
///   already consumed the approval and moved the run to `running` or `done`
///   is never failed.
///
/// Returns `Ok(true)` only when this transaction transitioned the row to
/// `failed`.
#[allow(clippy::too_many_arguments)]
pub fn fail_if_approval_unusable(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    task_id: &str,
    expected_approval_id: Option<i64>,
    require_input_required: bool,
    error_json: &str,
    status_message: Option<&str>,
    now: &str,
) -> UaResult<bool> {
    let Some(row) = get_by_id(tx, org_id, task_id)? else {
        return Ok(false);
    };
    if require_input_required {
        if row.status != McpTaskStatus::InputRequired {
            return Ok(false);
        }
        if expected_approval_id.is_some() && row.approval_id != expected_approval_id {
            return Ok(false);
        }
    } else if row.status.is_terminal() {
        return Ok(false);
    }

    if row.backing_kind == McpTaskBackingKind::WorkflowRun
        && let Some(ref rid) = row.backing_id
    {
        let wf_status: Option<String> = tx
            .query_row(
                "SELECT status FROM workflow_runs WHERE org_id = ?1 AND run_id = ?2",
                params![org_id, rid],
                |r| r.get(0),
            )
            .optional()?;
        if wf_status.as_deref() != Some("pending-approval") {
            return Ok(false);
        }
    }

    let bounded = bound_error_json(error_json);
    let retention_expires_at = add_ms_to_ts(now, row.ttl_ms);
    let n = if require_input_required {
        tx.execute(
            "UPDATE mcp_tasks \
             SET status = 'failed', approval_id = NULL, result_json = NULL, error_json = ?3, \
                 status_message = ?4, updated_at = ?5, expires_at = ?6 \
             WHERE org_id = ?1 AND task_id = ?2 AND status = 'input_required' \
               AND (?7 IS NULL OR approval_id = ?7)",
            params![
                org_id,
                task_id,
                bounded,
                status_message,
                now,
                retention_expires_at,
                expected_approval_id
            ],
        )?
    } else {
        tx.execute(
            "UPDATE mcp_tasks \
             SET status = 'failed', approval_id = NULL, result_json = NULL, error_json = ?3, \
                 status_message = ?4, updated_at = ?5, expires_at = ?6 \
             WHERE org_id = ?1 AND task_id = ?2 AND status IN ('working', 'input_required')",
            params![org_id, task_id, bounded, status_message, now, retention_expires_at],
        )?
    };
    Ok(n == 1)
}

/// Org-scoped ledger channel recorded whenever an active MCP task is cancelled.
pub const CHANNEL_TASK_CANCELLED: &str = "mcp.task.cancelled";

/// Transition an active task to terminal `cancelled`, starting its
/// post-terminal retention window (`now + ttl_ms`), and atomically append an
/// org-scoped `mcp.task.cancelled` ledger event on the task row's organization.
///
/// When `record_event_if_already_cancelled` is `true` and the row is already
/// `cancelled` (for example when a reaper tick or `tasks/get` poll marked a
/// dispatch-backed task `cancelled` after this caller's own `dispatch_cancel`
/// won `ok: true` without `already_finalized`), leave the row untouched and
/// still append the attributed `mcp.task.cancelled` event. All other terminal
/// states (`completed`, `failed`) still return `Ok(false)` with no event.
#[allow(clippy::too_many_arguments)]
pub fn transition_cancelled_with_event(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    task_id: &str,
    status_message: Option<&str>,
    now: &str,
    actor_label: &str,
    operator_override: bool,
    record_event_if_already_cancelled: bool,
) -> UaResult<bool> {
    let Some(row) = get_by_id(tx, org_id, task_id)? else {
        return Ok(false);
    };
    let should_append_event = if row.status.is_terminal() {
        record_event_if_already_cancelled && row.status == McpTaskStatus::Cancelled
    } else {
        let retention_expires_at = add_ms_to_ts(now, row.ttl_ms);
        let n = tx.execute(
            "UPDATE mcp_tasks \
             SET status = 'cancelled', approval_id = NULL, result_json = NULL, error_json = NULL, \
                 status_message = ?3, updated_at = ?4, expires_at = ?5 \
             WHERE org_id = ?1 AND task_id = ?2 AND status IN ('working', 'input_required')",
            params![row.org_id, task_id, status_message, now, retention_expires_at],
        )?;
        n == 1
    };
    if should_append_event {
        let payload = json!({
            "task_id": row.task_id,
            "tool_name": row.tool_name,
            "backing_kind": row.backing_kind.as_str(),
            "backing_id": row.backing_id,
            "operator_override": operator_override,
            "actor_label": actor_label,
        });
        crate::ledger::append(
            tx,
            crate::EventInput::new(&row.org_id, CHANNEL_TASK_CANCELLED, payload).by(actor_label),
        )?;
        Ok(true)
    } else {
        Ok(false)
    }
}

/// Atomically cancel an active backing `workflow_runs` row (if `run_id` is
/// `Some`) AND transition the `mcp_tasks` row to `cancelled` with an
/// attributed org-scoped `mcp.task.cancelled` ledger event inside ONE single
/// SQLite write transaction.
///
/// Running both updates in a single transaction ensures a concurrent
/// `tasks/get` poll can never observe `workflow_runs.status = 'failed'` while
/// `mcp_tasks.status` is still active and misclassify the cancellation as
/// `failed`.
#[allow(clippy::too_many_arguments)]
pub fn cancel_workflow_task_with_event(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    task_id: &str,
    run_id: Option<&str>,
    status_message: Option<&str>,
    now: &str,
    actor_label: &str,
    operator_override: bool,
) -> UaResult<CancelWorkflowTaskOutcome> {
    let Some(row) = get_by_id(tx, org_id, task_id)? else {
        return Ok(CancelWorkflowTaskOutcome::TaskAlreadyTerminal);
    };
    if row.status.is_terminal() {
        return Ok(CancelWorkflowTaskOutcome::TaskAlreadyTerminal);
    }

    if let Some(rid) = run_id {
        match crate::workflows::cancel_run(tx, org_id, rid, actor_label, "cancelled via MCP tasks/cancel")? {
            crate::workflows::CancelWorkflowOutcome::Cancelled
            | crate::workflows::CancelWorkflowOutcome::NotFound => {}
            crate::workflows::CancelWorkflowOutcome::AlreadyTerminal(status) => {
                return Ok(CancelWorkflowTaskOutcome::WorkflowAlreadyTerminal(status));
            }
        }
    }

    let transitioned = transition_cancelled_with_event(
        tx,
        org_id,
        task_id,
        status_message,
        now,
        actor_label,
        operator_override,
        false,
    )?;
    if transitioned {
        Ok(CancelWorkflowTaskOutcome::Cancelled)
    } else {
        Ok(CancelWorkflowTaskOutcome::TaskAlreadyTerminal)
    }
}

/// Transition an active task to terminal `cancelled`, starting its
/// post-terminal retention window (`now + ttl_ms`).
pub fn transition_cancelled(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    task_id: &str,
    status_message: Option<&str>,
    now: &str,
) -> UaResult<bool> {
    let Some(row) = get_by_id(tx, org_id, task_id)? else {
        return Ok(false);
    };
    if row.status.is_terminal() {
        return Ok(false);
    }
    let retention_expires_at = add_ms_to_ts(now, row.ttl_ms);
    let n = tx.execute(
        "UPDATE mcp_tasks \
         SET status = 'cancelled', approval_id = NULL, result_json = NULL, error_json = NULL, \
             status_message = ?3, updated_at = ?4, expires_at = ?5 \
         WHERE org_id = ?1 AND task_id = ?2 AND status IN ('working', 'input_required')",
        params![org_id, task_id, status_message, now, retention_expires_at],
    )?;
    Ok(n == 1)
}

/// Startup sweep: mark any `in_process` task left in `working` state across a
/// hub restart — as well as any durable `dispatch_run` or `workflow_run` task
/// left `working` with `backing_id IS NULL` (interrupted before a backing run
/// ID was recorded) — as `failed` (`"hub restarted while task was in progress"`).
/// Durable tasks that already recorded a `backing_id` are left intact so they
/// remain observable/resumable across restarts.
pub fn fail_interrupted_in_process_tasks(tx: &mut WriteTx<'_>, now: &str) -> UaResult<u64> {
    let err_json = jsonrpc_internal_error_json(RESTART_INTERRUPTED_MESSAGE);
    let mut stmt = tx.prepare(
        "SELECT task_id, org_id, ttl_ms FROM mcp_tasks \
         WHERE status = 'working' \
           AND (backing_kind = 'in_process' \
                OR (backing_kind IN ('dispatch_run', 'workflow_run') AND backing_id IS NULL))",
    )?;
    let rows: Vec<(String, String, i64)> =
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?;
    drop(stmt);

    let mut updated = 0u64;
    for (task_id, org_id, ttl_i64) in rows {
        let ttl_ms = u64::try_from(ttl_i64).unwrap_or(DEFAULT_TTL_MS);
        let retention_expires_at = add_ms_to_ts(now, ttl_ms);
        let n = tx.execute(
            "UPDATE mcp_tasks \
             SET status = 'failed', status_message = ?3, error_json = ?4, \
                 updated_at = ?5, expires_at = ?6 \
             WHERE org_id = ?1 AND task_id = ?2 \
               AND status = 'working' \
               AND (backing_kind = 'in_process' \
                    OR (backing_kind IN ('dispatch_run', 'workflow_run') AND backing_id IS NULL))",
            params![org_id, task_id, RESTART_INTERRUPTED_MESSAGE, err_json, now, retention_expires_at],
        )?;
        updated += n as u64;
    }
    Ok(updated)
}

/// Delete a single terminal task whose post-terminal retention window has
/// elapsed (`expires_at <= now`).
pub fn delete_expired_terminal_task(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    task_id: &str,
    now: &str,
) -> UaResult<bool> {
    let n = tx.execute(
        "DELETE FROM mcp_tasks \
         WHERE org_id = ?1 AND task_id = ?2 \
           AND status IN ('completed', 'failed', 'cancelled') AND expires_at <= ?3",
        params![org_id, task_id, now],
    )?;
    Ok(n == 1)
}

/// Expire a single overdue active task (`working` / `input_required`) to
/// `failed` (`EXPIRED_TASK_MESSAGE`) with a fresh post-terminal retention
/// window (`now + ttl_ms`).
///
/// Re-checks live backing run state (`dispatch_runs` / `workflow_runs`,
/// including lease liveness and late approval resume windows) INSIDE the write
/// transaction so a concurrent resume, late approval, or backing run
/// completion between read reconciliation and this write can never be falsely
/// marked as expired.
///
/// For backed `workflow_run` tasks, the error message and structured error
/// data include `run_id` because the durable workflow run itself remains
/// resumable even after the MCP task wrapper expires.
pub fn expire_single_active_task(
    tx: &mut WriteTx<'_>,
    org_id: &str,
    task_id: &str,
    has_active_worker: bool,
    now: &str,
) -> UaResult<bool> {
    let Some(row) = get_by_id(tx, org_id, task_id)? else {
        return Ok(false);
    };
    if row.status.is_terminal() || !is_expired(&row.expires_at, now) {
        return Ok(false);
    }

    if let Some(ref rid) = row.backing_id {
        match row.backing_kind {
            McpTaskBackingKind::DispatchRun => {
                if lookup_dispatch_run_state(tx, org_id, rid)?.is_some() {
                    // Backing dispatch row exists (either live or already
                    // terminal and awaiting reconciliation); never overwrite
                    // it with TTL expiry.
                    return Ok(false);
                }
            }
            McpTaskBackingKind::WorkflowRun => {
                if let Some(snap) = lookup_workflow_run_state(tx, org_id, rid)?
                    && (snap.is_live(has_active_worker, row.ttl_ms, now)
                        || !matches!(snap.status.as_str(), "running" | "pending-approval"))
                {
                    return Ok(false);
                }
            }
            McpTaskBackingKind::InProcess => {}
        }
    }

    let (status_msg, err_json) = if row.backing_kind == McpTaskBackingKind::WorkflowRun
        && let Some(ref rid) = row.backing_id
    {
        let msg = format!("{EXPIRED_TASK_MESSAGE} (workflow run `{rid}` can still be resumed)");
        let err_json = serde_json::to_string(&json!({
            "code": -32603,
            "message": msg,
            "data": {
                "error": "task_expired",
                "run_id": rid,
            },
        }))
        .unwrap_or_else(|_| jsonrpc_internal_error_json(EXPIRED_TASK_MESSAGE));
        (msg, err_json)
    } else {
        (EXPIRED_TASK_MESSAGE.to_string(), jsonrpc_internal_error_json(EXPIRED_TASK_MESSAGE))
    };
    let retention_expires_at = add_ms_to_ts(now, row.ttl_ms);
    let n = tx.execute(
        "UPDATE mcp_tasks \
         SET status = 'failed', approval_id = NULL, status_message = ?3, error_json = ?4, \
             updated_at = ?5, expires_at = ?6 \
         WHERE org_id = ?1 AND task_id = ?2 \
           AND status IN ('working', 'input_required')",
        params![org_id, task_id, status_msg, err_json, now, retention_expires_at],
    )?;
    Ok(n == 1)
}

/// Maximum number of active backed tasks (`dispatch_run` / `workflow_run`)
/// inspected per background reaper tick. Bounding each tick caps SQLite
/// read/write work across organizations while a keyset cursor on `task_id`
/// ensures every active row is visited across consecutive ticks without
/// starvation.
pub const REAPER_BACKED_BATCH_LIMIT: usize = 64;

/// List up to `limit` active (`working` / `input_required`) rows backed by a
/// durable `dispatch_run` or `workflow_run` primitive strictly after
/// `after_task_id` (ordered by `task_id ASC`) so the reaper bounds work per
/// tick and advances a keyset cursor across all organizations without
/// starving later rows.
pub fn list_active_backed_tasks(
    conn: &Connection,
    after_task_id: Option<&str>,
    limit: usize,
) -> UaResult<Vec<McpTaskRow>> {
    if limit == 0 {
        return Ok(Vec::new());
    }
    let sql = format!(
        "SELECT {TASK_COLUMNS} FROM mcp_tasks \
         WHERE backing_kind IN ('dispatch_run', 'workflow_run') \
           AND backing_id IS NOT NULL \
           AND status IN ('working', 'input_required') \
           AND (?1 IS NULL OR task_id > ?1) \
         ORDER BY task_id ASC \
         LIMIT ?2"
    );
    let mut stmt = conn.prepare(&sql)?;
    let rows =
        stmt.query_map(params![after_task_id, limit as i64], row_to_task)?.collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Scope for admission-time capacity reconciliation when `insert_checked`
/// reports `CapacityExceeded(scope)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackedReconcileScope<'a> {
    /// Active backed tasks owned by `(org_id, owner_key)` (bounded by `max_per_owner`).
    Owner { org_id: &'a str, owner_key: &'a str },
    /// Active backed tasks inside `org_id` (bounded by `max_per_org`).
    Org { org_id: &'a str },
    /// All active backed tasks hub-wide (bounded by [`MAX_ACTIVE_HUB`]).
    Hub,
}

/// List active (`working` / `input_required`) backed tasks strictly within the
/// exhausted capacity `scope` for an admission retry, without touching the
/// background reaper cursor.
pub fn list_active_backed_tasks_for_scope(
    conn: &Connection,
    scope: BackedReconcileScope<'_>,
) -> UaResult<Vec<McpTaskRow>> {
    match scope {
        BackedReconcileScope::Owner { org_id, owner_key } => {
            let sql = format!(
                "SELECT {TASK_COLUMNS} FROM mcp_tasks \
                 WHERE org_id = ?1 AND owner_key = ?2 \
                   AND backing_kind IN ('dispatch_run', 'workflow_run') \
                   AND backing_id IS NOT NULL \
                   AND status IN ('working', 'input_required') \
                 ORDER BY task_id ASC"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows =
                stmt.query_map(params![org_id, owner_key], row_to_task)?.collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        }
        BackedReconcileScope::Org { org_id } => {
            let sql = format!(
                "SELECT {TASK_COLUMNS} FROM mcp_tasks \
                 WHERE org_id = ?1 \
                   AND backing_kind IN ('dispatch_run', 'workflow_run') \
                   AND backing_id IS NOT NULL \
                   AND status IN ('working', 'input_required') \
                 ORDER BY task_id ASC"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(params![org_id], row_to_task)?.collect::<Result<Vec<_>, _>>()?;
            Ok(rows)
        }
        BackedReconcileScope::Hub => list_active_backed_tasks(conn, None, MAX_ACTIVE_HUB),
    }
}

/// Expire overdue unbacked active tasks and prune terminal tasks past their
/// retention window. Returns an [`ExpirePruneReport`] listing the expired task
/// IDs and count of pruned terminal rows.
///
/// Order and durable-backing invariant:
/// 1. Terminal tasks whose retention window (`expires_at <= now`) elapsed are
///    deleted.
/// 2. Overdue active (`working` / `input_required`) rows with `backing_id IS
///    NULL` (`in_process` tasks and durable tasks that have not yet recorded a
///    backing run ID) transition to `failed` with a fresh post-terminal
///    retention window (`now + ttl_ms`).
/// 3. Active tasks with `backing_id IS NOT NULL` are intentionally skipped
///    here and left to `McpTaskBridge::reap_expired` and read reconciliation,
///    which own the single authoritative status mapping and active-worker
///    checks.
pub fn expire_and_prune_tasks(tx: &mut WriteTx<'_>, now: &str) -> UaResult<ExpirePruneReport> {
    let pruned = tx.execute(
        "DELETE FROM mcp_tasks \
         WHERE status IN ('completed', 'failed', 'cancelled') AND expires_at <= ?1",
        params![now],
    )? as u64;

    let err_json = jsonrpc_internal_error_json(EXPIRED_TASK_MESSAGE);
    let mut stmt = tx.prepare(
        "SELECT task_id, org_id, ttl_ms FROM mcp_tasks \
         WHERE status IN ('working', 'input_required') \
           AND backing_id IS NULL \
           AND expires_at <= ?1",
    )?;
    let overdue: Vec<(String, String, i64)> =
        stmt.query_map(params![now], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?.collect::<Result<_, _>>()?;
    drop(stmt);

    let mut expired_task_ids = Vec::new();
    for (task_id, org_id, ttl_i64) in overdue {
        let ttl_ms = u64::try_from(ttl_i64).unwrap_or(DEFAULT_TTL_MS);
        let retention_expires_at = add_ms_to_ts(now, ttl_ms);
        let n = tx.execute(
            "UPDATE mcp_tasks \
             SET status = 'failed', approval_id = NULL, status_message = ?3, error_json = ?4, \
                 updated_at = ?5, expires_at = ?6 \
             WHERE org_id = ?1 AND task_id = ?2 \
               AND status IN ('working', 'input_required') AND backing_id IS NULL AND expires_at <= ?5",
            params![org_id, task_id, EXPIRED_TASK_MESSAGE, err_json, now, retention_expires_at],
        )?;
        if n == 1 {
            expired_task_ids.push(task_id);
        }
    }

    Ok(ExpirePruneReport { expired_task_ids, pruned })
}

/// Read the live status of a backing `dispatch_runs` row strictly inside
/// `org_id`.
pub fn lookup_dispatch_run_state(
    conn: &Connection,
    org_id: &str,
    run_id: &str,
) -> UaResult<Option<DispatchRunSnapshot>> {
    Ok(conn
        .query_row(
            "SELECT state, failure_reason, evidence_ref, exit_code, termination_outcome \
             FROM dispatch_runs WHERE org_id = ?1 AND run_id = ?2",
            params![org_id, run_id],
            |r| {
                Ok(DispatchRunSnapshot {
                    state: r.get(0)?,
                    failure_reason: r.get(1)?,
                    evidence_ref: r.get(2)?,
                    exit_code: r.get(3)?,
                    termination_outcome: r.get(4)?,
                })
            },
        )
        .optional()?)
}

/// Read the live status, lease metadata, and pending approval status of a
/// backing `workflow_runs` row strictly inside `org_id`.
pub fn lookup_workflow_run_state(
    conn: &Connection,
    org_id: &str,
    run_id: &str,
) -> UaResult<Option<WorkflowRunSnapshot>> {
    let Some(mut snap) = conn
        .query_row(
            "SELECT name, status, error, lease_token, lease_expires_at \
             FROM workflow_runs WHERE org_id = ?1 AND run_id = ?2",
            params![org_id, run_id],
            |r| {
                Ok(WorkflowRunSnapshot {
                    name: r.get(0)?,
                    status: r.get(1)?,
                    error: r.get(2)?,
                    lease_token: r.get(3)?,
                    lease_expires_at: r.get(4)?,
                    pending_approval_id: None,
                    pending_approval_status: None,
                    pending_approval_decided_at: None,
                })
            },
        )
        .optional()?
    else {
        return Ok(None);
    };
    snap.pending_approval_id = conn
        .query_row(
            "SELECT approval_id FROM workflow_checkpoints \
             WHERE org_id = ?1 AND run_id = ?2 AND status = 'pending-approval' \
               AND approval_id IS NOT NULL \
             ORDER BY seq DESC LIMIT 1",
            params![org_id, run_id],
            |r| r.get(0),
        )
        .optional()?
        .flatten();
    if let Some(aid) = snap.pending_approval_id
        && let Some((st, decided_at)) = lookup_approval_decision(conn, org_id, aid)?
    {
        snap.pending_approval_status = Some(st);
        snap.pending_approval_decided_at = decided_at;
    }
    Ok(Some(snap))
}

/// Read the live status and decision timestamp (`COALESCE(resolved_at,
/// updated_at)`) of an approval row strictly inside `org_id`.
pub fn lookup_approval_decision(
    conn: &Connection,
    org_id: &str,
    approval_id: i64,
) -> UaResult<Option<(String, Option<String>)>> {
    Ok(conn
        .query_row(
            "SELECT status, COALESCE(resolved_at, updated_at) FROM approvals \
             WHERE org_id = ?1 AND id = ?2",
            params![org_id, approval_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}

/// Read the live status of an approval row strictly inside `org_id`.
pub fn lookup_approval_status(conn: &Connection, org_id: &str, approval_id: i64) -> UaResult<Option<String>> {
    Ok(lookup_approval_decision(conn, org_id, approval_id)?.map(|(s, _)| s))
}

/// Count all rows in `mcp_tasks`.
pub fn count_rows(conn: &Connection) -> UaResult<i64> {
    Ok(conn.query_row("SELECT COUNT(*) FROM mcp_tasks", [], |r| r.get(0))?)
}

/// Serialize a `CallToolResult`-like JSON value for persistence, enforcing
/// [`MAX_TASK_PAYLOAD_BYTES`].
pub fn serialize_bounded_result(val: &Value) -> String {
    let raw = serde_json::to_string(val).unwrap_or_else(|_| "{}".to_string());
    bound_result_json(&raw)
}

#[cfg(test)]
mod tests {
    use ua_core::DEFAULT_ORG;

    use super::*;
    use crate::Db;

    fn test_db() -> Db {
        let parts: Vec<crate::Part> = vec![
            crate::ledger::SCHEMA.into(),
            crate::org::STORE_PART.into(),
            SCHEMA.into(),
            TENANT_PART.into(),
        ];
        Db::open_in_memory(&parts).unwrap()
    }

    fn hex64(tag: u8) -> String {
        format!("{tag:02x}").repeat(32)
    }

    #[test]
    fn insert_lookup_transitions_and_org_isolation() {
        let db = test_db();
        let owner = hex64(0x11);
        let principal = hex64(0x22);
        let t0 = "2026-12-27T10:00:00+00:00";
        let exp = add_ms_to_ts(t0, DEFAULT_TTL_MS);

        let inserted = db
            .write(|tx| {
                insert_checked(
                    tx,
                    &NewMcpTask {
                        task_id: "task-1",
                        org_id: DEFAULT_ORG,
                        owner_key: &owner,
                        principal_digest: Some(&principal),
                        tool_name: "computation_execute",
                        backing_kind: McpTaskBackingKind::InProcess,
                        backing_id: None,
                        status_message: Some("queued"),
                        now: t0,
                        ttl_ms: DEFAULT_TTL_MS,
                        expires_at: &exp,
                    },
                    TaskCapacityLimits::default(),
                )
            })
            .unwrap();
        let InsertTaskOutcome::Inserted(row) = inserted else {
            panic!("expected Inserted");
        };
        assert_eq!(row.status, McpTaskStatus::Working);
        assert_eq!(row.ttl_ms, DEFAULT_TTL_MS);

        // Foreign org cannot read the task.
        assert!(db.read(|c| get_by_id(c, "org-other", "task-1")).unwrap().is_none());

        // Transition working -> input_required -> working -> completed.
        assert!(
            db.write(|tx| {
                transition_input_required(tx, DEFAULT_ORG, "task-1", 42, Some("awaiting approval"), t0)
            })
            .unwrap()
        );
        let row = db.read(|c| get_by_id(c, DEFAULT_ORG, "task-1")).unwrap().unwrap();
        assert_eq!(row.status, McpTaskStatus::InputRequired);
        assert_eq!(row.approval_id, Some(42));

        assert!(db.write(|tx| transition_working(tx, DEFAULT_ORG, "task-1", Some("resumed"), t0)).unwrap());
        assert!(
            db.write(|tx| {
                transition_completed(
                    tx,
                    DEFAULT_ORG,
                    "task-1",
                    "{\"content\":[],\"isError\":false}",
                    Some("done"),
                    "2026-12-27T10:01:00+00:00",
                )
            })
            .unwrap()
        );
        let done = db.read(|c| get_by_id(c, DEFAULT_ORG, "task-1")).unwrap().unwrap();
        assert_eq!(done.status, McpTaskStatus::Completed);
        assert_eq!(done.result_json.as_deref(), Some("{\"content\":[],\"isError\":false}"));

        // Once terminal, further transitions are rejected.
        assert!(
            !db.write(|tx| {
                transition_cancelled(tx, DEFAULT_ORG, "task-1", Some("too late"), "2026-12-27T10:02:00+00:00")
            })
            .unwrap()
        );
    }

    #[test]
    fn capacity_caps_enforced_per_owner_org_and_hub() {
        let db = test_db();
        let t0 = "2026-12-27T10:00:00+00:00";
        let exp = add_ms_to_ts(t0, DEFAULT_TTL_MS);
        db.write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES ('org-b', 'org-b', 'Org B', 'active', '[]', ?1)",
                params![t0],
            )?;
            Ok(())
        })
        .unwrap();

        let limits = TaskCapacityLimits { max_per_owner: 2, max_per_org: 3, max_hub: 4 };
        let o1 = hex64(0xa1);
        let o2 = hex64(0xa2);
        let o3 = hex64(0xa3);

        let insert = |id: &str, org: &str, owner: &str| {
            db.write(|tx| {
                insert_checked(
                    tx,
                    &NewMcpTask {
                        task_id: id,
                        org_id: org,
                        owner_key: owner,
                        principal_digest: None,
                        tool_name: "run_cmd",
                        backing_kind: McpTaskBackingKind::InProcess,
                        backing_id: None,
                        status_message: None,
                        now: t0,
                        ttl_ms: DEFAULT_TTL_MS,
                        expires_at: &exp,
                    },
                    limits,
                )
            })
            .unwrap()
        };

        assert!(matches!(insert("t1", DEFAULT_ORG, &o1), InsertTaskOutcome::Inserted(_)));
        assert!(matches!(insert("t2", DEFAULT_ORG, &o1), InsertTaskOutcome::Inserted(_)));
        assert_eq!(insert("t3", DEFAULT_ORG, &o1), InsertTaskOutcome::CapacityExceeded("owner"));

        assert!(matches!(insert("t4", DEFAULT_ORG, &o2), InsertTaskOutcome::Inserted(_)));
        assert_eq!(insert("t5", DEFAULT_ORG, &o2), InsertTaskOutcome::CapacityExceeded("org"));

        assert!(matches!(insert("t6", "org-b", &o3), InsertTaskOutcome::Inserted(_)));
        assert_eq!(insert("t7", "org-b", &o3), InsertTaskOutcome::CapacityExceeded("hub"));
    }

    #[test]
    fn startup_sweep_fails_in_process_and_unbacked_durable_tasks_only() {
        let db = test_db();
        let owner = hex64(0x33);
        let t0 = "2026-12-27T10:00:00+00:00";
        let exp = add_ms_to_ts(t0, DEFAULT_TTL_MS);

        db.write(|tx| {
            for (id, kind, backing_id) in [
                ("inproc-1", McpTaskBackingKind::InProcess, None),
                ("wf-unbacked", McpTaskBackingKind::WorkflowRun, None),
                ("disp-unbacked", McpTaskBackingKind::DispatchRun, None),
                ("wf-backed", McpTaskBackingKind::WorkflowRun, Some("wf-run-1")),
                ("disp-backed", McpTaskBackingKind::DispatchRun, Some("disp-run-1")),
            ] {
                insert_checked(
                    tx,
                    &NewMcpTask {
                        task_id: id,
                        org_id: DEFAULT_ORG,
                        owner_key: &owner,
                        principal_digest: None,
                        tool_name: "run_cmd",
                        backing_kind: kind,
                        backing_id,
                        status_message: None,
                        now: t0,
                        ttl_ms: DEFAULT_TTL_MS,
                        expires_at: &exp,
                    },
                    TaskCapacityLimits::default(),
                )?;
            }
            Ok(())
        })
        .unwrap();

        let swept =
            db.write(|tx| fail_interrupted_in_process_tasks(tx, "2026-12-27T10:01:00+00:00")).unwrap();
        assert_eq!(swept, 3);

        for id in ["inproc-1", "wf-unbacked", "disp-unbacked"] {
            let row = db.read(|c| get_by_id(c, DEFAULT_ORG, id)).unwrap().unwrap();
            assert_eq!(row.status, McpTaskStatus::Failed, "{id} should fail on startup sweep");
            assert_eq!(row.status_message.as_deref(), Some(RESTART_INTERRUPTED_MESSAGE));
            assert!(row.error_json.as_deref().unwrap().contains(RESTART_INTERRUPTED_MESSAGE));
        }

        let wf = db.read(|c| get_by_id(c, DEFAULT_ORG, "wf-backed")).unwrap().unwrap();
        assert_eq!(wf.status, McpTaskStatus::Working);
        let disp = db.read(|c| get_by_id(c, DEFAULT_ORG, "disp-backed")).unwrap().unwrap();
        assert_eq!(disp.status, McpTaskStatus::Working);
    }

    #[test]
    fn cancel_workflow_task_with_event_is_atomic_and_respects_terminal_runs() {
        let db = test_db();
        let owner = hex64(0x55);
        let t0 = "2026-12-27T10:00:00+00:00";
        let exp = add_ms_to_ts(t0, DEFAULT_DURABLE_TTL_MS);

        db.write(|tx| {
            tx.execute_batch(
                "CREATE TABLE workflow_runs ( \
                    run_id TEXT PRIMARY KEY, \
                    org_id TEXT NOT NULL, \
                    kind TEXT NOT NULL, \
                    name TEXT NOT NULL, \
                    definition_digest TEXT NOT NULL, \
                    definition TEXT NOT NULL, \
                    inputs TEXT NOT NULL DEFAULT '{}', \
                    task_id INTEGER, \
                    owner TEXT NOT NULL, \
                    owner_id TEXT, \
                    owner_profile TEXT NOT NULL, \
                    status TEXT NOT NULL, \
                    next_step INTEGER NOT NULL DEFAULT 0, \
                    error TEXT, \
                    lease_token TEXT, \
                    lease_expires_at TEXT, \
                    created_at TEXT NOT NULL, \
                    updated_at TEXT NOT NULL, \
                    completed_at TEXT \
                );",
            )?;
            crate::workflows::create_run(
                tx,
                &crate::workflows::NewRun {
                    org_id: DEFAULT_ORG,
                    run_id: "wf-atomic-1",
                    kind: "workflow",
                    name: "demo",
                    definition_digest: "d1",
                    definition: "{}",
                    inputs_text: "{}",
                    inputs_sha256: "i1",
                    task_id: None,
                    owner: "builder-1",
                    owner_profile: "developer",
                },
            )?;
            crate::workflows::acquire_lease(
                tx,
                DEFAULT_ORG,
                "wf-atomic-1",
                "lease-1",
                "2026-12-27T10:10:00+00:00",
            )?;
            insert_checked(
                tx,
                &NewMcpTask {
                    task_id: "task-wf-atomic-1",
                    org_id: DEFAULT_ORG,
                    owner_key: &owner,
                    principal_digest: None,
                    tool_name: "workflow_run",
                    backing_kind: McpTaskBackingKind::WorkflowRun,
                    backing_id: Some("wf-atomic-1"),
                    status_message: None,
                    now: t0,
                    ttl_ms: DEFAULT_DURABLE_TTL_MS,
                    expires_at: &exp,
                },
                TaskCapacityLimits::default(),
            )?;

            // Also seed a second already-done workflow.
            crate::workflows::create_run(
                tx,
                &crate::workflows::NewRun {
                    org_id: DEFAULT_ORG,
                    run_id: "wf-done-2",
                    kind: "workflow",
                    name: "demo",
                    definition_digest: "d1",
                    definition: "{}",
                    inputs_text: "{}",
                    inputs_sha256: "i1",
                    task_id: None,
                    owner: "builder-1",
                    owner_profile: "developer",
                },
            )?;
            crate::workflows::acquire_lease(
                tx,
                DEFAULT_ORG,
                "wf-done-2",
                "lease-2",
                "2026-12-27T10:10:00+00:00",
            )?;
            crate::workflows::finish_run(
                tx,
                &crate::workflows::FinishRun {
                    org_id: DEFAULT_ORG,
                    run_id: "wf-done-2",
                    lease_token: "lease-2",
                    status: "done",
                    error: None,
                    originator: "builder-1",
                },
            )?;
            insert_checked(
                tx,
                &NewMcpTask {
                    task_id: "task-wf-done-2",
                    org_id: DEFAULT_ORG,
                    owner_key: &owner,
                    principal_digest: None,
                    tool_name: "workflow_run",
                    backing_kind: McpTaskBackingKind::WorkflowRun,
                    backing_id: Some("wf-done-2"),
                    status_message: None,
                    now: t0,
                    ttl_ms: DEFAULT_DURABLE_TTL_MS,
                    expires_at: &exp,
                },
                TaskCapacityLimits::default(),
            )?;
            Ok(())
        })
        .unwrap();

        // 1. Active workflow: atomically cancels both workflow_runs and mcp_tasks + appends event.
        let outcome1 = db
            .write(|tx| {
                cancel_workflow_task_with_event(
                    tx,
                    DEFAULT_ORG,
                    "task-wf-atomic-1",
                    Some("wf-atomic-1"),
                    Some("task cancelled"),
                    "2026-12-27T10:00:30+00:00",
                    "builder-1",
                    false,
                )
            })
            .unwrap();
        assert_eq!(outcome1, CancelWorkflowTaskOutcome::Cancelled);

        let task1 = db.read(|c| get_by_id(c, DEFAULT_ORG, "task-wf-atomic-1")).unwrap().unwrap();
        assert_eq!(task1.status, McpTaskStatus::Cancelled);
        let wf1 = db.read(|c| crate::workflows::load_run(c, DEFAULT_ORG, "wf-atomic-1")).unwrap().unwrap();
        assert_eq!(wf1.status, "failed");
        assert!(wf1.lease_token.is_none());

        let cancel_events: i64 = db
            .read(|c| {
                Ok(c.query_row(
                    "SELECT COUNT(*) FROM event_log WHERE channel = ?1",
                    [CHANNEL_TASK_CANCELLED],
                    |r| r.get(0),
                )?)
            })
            .unwrap();
        assert_eq!(cancel_events, 1);

        // 2. Already-terminal workflow: refuses to cancel mcp_tasks and writes zero new cancel events.
        let outcome2 = db
            .write(|tx| {
                cancel_workflow_task_with_event(
                    tx,
                    DEFAULT_ORG,
                    "task-wf-done-2",
                    Some("wf-done-2"),
                    Some("task cancelled"),
                    "2026-12-27T10:00:30+00:00",
                    "builder-1",
                    false,
                )
            })
            .unwrap();
        assert_eq!(outcome2, CancelWorkflowTaskOutcome::WorkflowAlreadyTerminal("done".into()));
        let task2 = db.read(|c| get_by_id(c, DEFAULT_ORG, "task-wf-done-2")).unwrap().unwrap();
        assert_eq!(task2.status, McpTaskStatus::Working);
    }

    #[test]
    fn insert_checked_skips_backed_durable_tasks_and_expires_unbacked_overdue_tasks() {
        let db = test_db();
        let owner = hex64(0x66);
        let t0 = "2026-12-27T10:00:00+00:00";
        let exp = add_ms_to_ts(t0, 60_000);
        let t_past = "2026-12-27T10:05:00+00:00";
        let exp_new = add_ms_to_ts(t_past, 60_000);

        db.write(|tx| {
            for (tid, kind, rid) in [
                ("task-disp-backed", McpTaskBackingKind::DispatchRun, Some("disp-live")),
                ("task-wf-backed", McpTaskBackingKind::WorkflowRun, Some("wf-live")),
                ("task-unbacked", McpTaskBackingKind::InProcess, None),
            ] {
                insert_checked(
                    tx,
                    &NewMcpTask {
                        task_id: tid,
                        org_id: DEFAULT_ORG,
                        owner_key: &owner,
                        principal_digest: None,
                        tool_name: "dispatch_task",
                        backing_kind: kind,
                        backing_id: rid,
                        status_message: None,
                        now: t0,
                        ttl_ms: 60_000,
                        expires_at: &exp,
                    },
                    TaskCapacityLimits::default(),
                )?;
            }
            Ok(())
        })
        .unwrap();

        // Inserting a brand-new task AFTER `expires_at` has passed:
        // - Backed tasks (`backing_id IS NOT NULL`) are skipped by the insert
        //   sweep and left to `McpTaskBridge::reap_expired` and read
        //   reconciliation (never falsely expired in `ua-store`).
        // - Unbacked overdue tasks (`backing_id IS NULL`) expire cleanly.
        let (outcome, expired_ids) = db
            .write(|tx| {
                insert_checked_returning_expired(
                    tx,
                    &NewMcpTask {
                        task_id: "task-new",
                        org_id: DEFAULT_ORG,
                        owner_key: &owner,
                        principal_digest: None,
                        tool_name: "run_cmd",
                        backing_kind: McpTaskBackingKind::InProcess,
                        backing_id: None,
                        status_message: None,
                        now: t_past,
                        ttl_ms: 60_000,
                        expires_at: &exp_new,
                    },
                    TaskCapacityLimits::default(),
                )
            })
            .unwrap();
        assert!(matches!(outcome, InsertTaskOutcome::Inserted(_)));
        assert_eq!(expired_ids, vec!["task-unbacked".to_string()]);

        let disp = db.read(|c| get_by_id(c, DEFAULT_ORG, "task-disp-backed")).unwrap().unwrap();
        assert_eq!(disp.status, McpTaskStatus::Working);
        let wf = db.read(|c| get_by_id(c, DEFAULT_ORG, "task-wf-backed")).unwrap().unwrap();
        assert_eq!(wf.status, McpTaskStatus::Working);
        let unbacked = db.read(|c| get_by_id(c, DEFAULT_ORG, "task-unbacked")).unwrap().unwrap();
        assert_eq!(unbacked.status, McpTaskStatus::Failed);
    }

    #[test]
    fn expire_and_prune_transitions_overdue_active_then_prunes_after_retention() {
        let db = test_db();
        let owner = hex64(0x44);
        let t0 = "2026-12-27T10:00:00+00:00";
        let ttl_ms = 60_000;
        let exp = add_ms_to_ts(t0, ttl_ms);

        db.write(|tx| {
            insert_checked(
                tx,
                &NewMcpTask {
                    task_id: "exp-1",
                    org_id: DEFAULT_ORG,
                    owner_key: &owner,
                    principal_digest: None,
                    tool_name: "run_cmd",
                    backing_kind: McpTaskBackingKind::InProcess,
                    backing_id: None,
                    status_message: None,
                    now: t0,
                    ttl_ms,
                    expires_at: &exp,
                },
                TaskCapacityLimits::default(),
            )?;
            Ok(())
        })
        .unwrap();

        // At 10:01:05 (> 10:01:00): active task transitions to failed, retained until 10:02:05.
        let report1 = db.write(|tx| expire_and_prune_tasks(tx, "2026-12-27T10:01:05+00:00")).unwrap();
        assert_eq!((report1.expired_count(), report1.pruned), (1, 0));
        assert_eq!(report1.expired_task_ids, vec!["exp-1".to_string()]);
        let failed = db.read(|c| get_by_id(c, DEFAULT_ORG, "exp-1")).unwrap().unwrap();
        assert_eq!(failed.status, McpTaskStatus::Failed);
        assert_eq!(failed.status_message.as_deref(), Some(EXPIRED_TASK_MESSAGE));

        // At 10:02:06 (> 10:02:05): terminal task is pruned.
        let report2 = db.write(|tx| expire_and_prune_tasks(tx, "2026-12-27T10:02:06+00:00")).unwrap();
        assert_eq!((report2.expired_count(), report2.pruned), (0, 1));
        assert!(db.read(|c| get_by_id(c, DEFAULT_ORG, "exp-1")).unwrap().is_none());
    }

    #[test]
    fn payload_cap_enforces_256_kib_limit() {
        let ok = "x".repeat(MAX_TASK_PAYLOAD_BYTES);
        assert_eq!(bound_result_json(&ok).len(), MAX_TASK_PAYLOAD_BYTES);
        assert_eq!(bound_error_json(&ok).len(), MAX_TASK_PAYLOAD_BYTES);

        let oversized = "x".repeat(MAX_TASK_PAYLOAD_BYTES + 1);
        let bounded_res = bound_result_json(&oversized);
        assert!(bounded_res.len() < 1024);
        let parsed: Value = serde_json::from_str(&bounded_res).unwrap();
        assert_eq!(parsed["isError"], true);
        assert_eq!(parsed["structuredContent"]["error"], "payload_too_large");

        let bounded_err = bound_error_json(&oversized);
        assert!(bounded_err.len() < 1024);
        let parsed_err: Value = serde_json::from_str(&bounded_err).unwrap();
        assert_eq!(parsed_err["code"], -32603);
        assert_eq!(parsed_err["data"]["error"], "payload_too_large");
    }

    #[test]
    fn fail_if_approval_unusable_guards_running_workflow_and_input_required_cas() {
        let db = test_db();
        let owner = hex64(0x77);
        let t0 = "2026-12-27T10:00:00+00:00";
        let exp = add_ms_to_ts(t0, DEFAULT_DURABLE_TTL_MS);

        db.write(|tx| {
            tx.execute_batch(
                "CREATE TABLE workflow_runs ( \
                    run_id TEXT PRIMARY KEY, \
                    org_id TEXT NOT NULL, \
                    kind TEXT NOT NULL, \
                    name TEXT NOT NULL, \
                    definition_digest TEXT NOT NULL, \
                    definition TEXT NOT NULL, \
                    inputs TEXT NOT NULL DEFAULT '{}', \
                    task_id INTEGER, \
                    owner TEXT NOT NULL, \
                    owner_id TEXT, \
                    owner_profile TEXT NOT NULL, \
                    status TEXT NOT NULL, \
                    next_step INTEGER NOT NULL DEFAULT 0, \
                    error TEXT, \
                    lease_token TEXT, \
                    lease_expires_at TEXT, \
                    created_at TEXT NOT NULL, \
                    updated_at TEXT NOT NULL, \
                    completed_at TEXT \
                );",
            )?;
            crate::workflows::create_run(
                tx,
                &crate::workflows::NewRun {
                    org_id: DEFAULT_ORG,
                    run_id: "wf-guard-1",
                    kind: "workflow",
                    name: "demo",
                    definition_digest: "d1",
                    definition: "{}",
                    inputs_text: "{}",
                    inputs_sha256: "i1",
                    task_id: None,
                    owner: "builder-1",
                    owner_profile: "developer",
                },
            )?;
            // Workflow is `running` (e.g., direct `workflow_run(resume=true)` consumed approval).
            tx.execute("UPDATE workflow_runs SET status = 'running' WHERE run_id = 'wf-guard-1'", [])?;
            insert_checked(
                tx,
                &NewMcpTask {
                    task_id: "task-wf-guard",
                    org_id: DEFAULT_ORG,
                    owner_key: &owner,
                    principal_digest: None,
                    tool_name: "workflow_run",
                    backing_kind: McpTaskBackingKind::WorkflowRun,
                    backing_id: Some("wf-guard-1"),
                    status_message: None,
                    now: t0,
                    ttl_ms: DEFAULT_DURABLE_TTL_MS,
                    expires_at: &exp,
                },
                TaskCapacityLimits::default(),
            )?;
            transition_input_required(tx, DEFAULT_ORG, "task-wf-guard", 42, Some("awaiting"), t0)?;
            Ok(())
        })
        .unwrap();

        let err_json = "{\"code\":-32000,\"message\":\"approval #42 was already consumed\"}";

        // 1. Backing workflow is `running` (not `pending-approval`): MUST refuse to fail!
        let failed_running = db
            .write(|tx| {
                fail_if_approval_unusable(
                    tx,
                    DEFAULT_ORG,
                    "task-wf-guard",
                    Some(42),
                    true,
                    err_json,
                    Some("approval consumed"),
                    t0,
                )
            })
            .unwrap();
        assert!(!failed_running, "must not fail a task whose workflow run is executing");
        assert_eq!(
            db.read(|c| get_by_id(c, DEFAULT_ORG, "task-wf-guard")).unwrap().unwrap().status,
            McpTaskStatus::InputRequired
        );

        // 2. Workflow is `pending-approval`, but expected approval_id does NOT match: MUST refuse!
        db.write(|tx| {
            tx.execute(
                "UPDATE workflow_runs SET status = 'pending-approval' WHERE run_id = 'wf-guard-1'",
                [],
            )?;
            Ok(())
        })
        .unwrap();
        let failed_wrong_aid = db
            .write(|tx| {
                fail_if_approval_unusable(
                    tx,
                    DEFAULT_ORG,
                    "task-wf-guard",
                    Some(99),
                    true,
                    err_json,
                    Some("approval consumed"),
                    t0,
                )
            })
            .unwrap();
        assert!(!failed_wrong_aid, "must not fail when approval_id no longer matches");

        // 3. Task already transitioned to `working` (e.g. concurrent tasks/update won CAS): MUST refuse!
        db.write(|tx| cas_input_required_to_working(tx, DEFAULT_ORG, "task-wf-guard", Some("resuming"), t0))
            .unwrap();
        let failed_working = db
            .write(|tx| {
                fail_if_approval_unusable(
                    tx,
                    DEFAULT_ORG,
                    "task-wf-guard",
                    Some(42),
                    true,
                    err_json,
                    Some("approval consumed"),
                    t0,
                )
            })
            .unwrap();
        assert!(!failed_working, "must not fail a task that already moved out of input_required");

        // 4. Both `workflow_runs.status = 'pending-approval'` AND `mcp_tasks.status = 'input_required'`
        //    on the same `approval_id`: transitions cleanly to `failed`.
        db.write(|tx| transition_input_required(tx, DEFAULT_ORG, "task-wf-guard", 42, Some("awaiting"), t0))
            .unwrap();
        let failed_ok = db
            .write(|tx| {
                fail_if_approval_unusable(
                    tx,
                    DEFAULT_ORG,
                    "task-wf-guard",
                    Some(42),
                    true,
                    err_json,
                    Some("approval consumed"),
                    t0,
                )
            })
            .unwrap();
        assert!(failed_ok);
        assert_eq!(
            db.read(|c| get_by_id(c, DEFAULT_ORG, "task-wf-guard")).unwrap().unwrap().status,
            McpTaskStatus::Failed
        );
    }

    #[test]
    fn expire_single_active_task_rechecks_live_lease_and_late_approval_in_write_tx() {
        let db = test_db();
        let owner = hex64(0x88);
        let t0 = "2026-12-27T10:00:00+00:00";
        let exp = add_ms_to_ts(t0, DEFAULT_DURABLE_TTL_MS); // 11:00

        db.write(|tx| {
            tx.execute_batch(
                "CREATE TABLE workflow_runs ( \
                    run_id TEXT PRIMARY KEY, \
                    org_id TEXT NOT NULL, \
                    kind TEXT NOT NULL, \
                    name TEXT NOT NULL, \
                    definition_digest TEXT NOT NULL, \
                    definition TEXT NOT NULL, \
                    inputs TEXT NOT NULL DEFAULT '{}', \
                    task_id INTEGER, \
                    owner TEXT NOT NULL, \
                    owner_id TEXT, \
                    owner_profile TEXT NOT NULL, \
                    status TEXT NOT NULL, \
                    next_step INTEGER NOT NULL DEFAULT 0, \
                    error TEXT, \
                    lease_token TEXT, \
                    lease_expires_at TEXT, \
                    created_at TEXT NOT NULL, \
                    updated_at TEXT NOT NULL, \
                    completed_at TEXT \
                ); \
                CREATE TABLE workflow_checkpoints ( \
                    id INTEGER PRIMARY KEY AUTOINCREMENT, \
                    org_id TEXT NOT NULL, \
                    run_id TEXT NOT NULL, \
                    seq INTEGER NOT NULL, \
                    status TEXT NOT NULL, \
                    approval_id INTEGER \
                ); \
                CREATE TABLE approvals ( \
                    id INTEGER PRIMARY KEY AUTOINCREMENT, \
                    org_id TEXT NOT NULL, \
                    status TEXT NOT NULL, \
                    updated_at TEXT NOT NULL, \
                    resolved_at TEXT \
                );",
            )?;
            // 1. Running workflow whose lease was just renewed (`11:40 > 11:30`).
            crate::workflows::create_run(
                tx,
                &crate::workflows::NewRun {
                    org_id: DEFAULT_ORG,
                    run_id: "wf-renewed",
                    kind: "workflow",
                    name: "demo",
                    definition_digest: "d1",
                    definition: "{}",
                    inputs_text: "{}",
                    inputs_sha256: "i1",
                    task_id: None,
                    owner: "builder-1",
                    owner_profile: "developer",
                },
            )?;
            crate::workflows::acquire_lease(
                tx,
                DEFAULT_ORG,
                "wf-renewed",
                "lease-fresh",
                "2026-12-27T11:40:00+00:00",
            )?;
            insert_checked(
                tx,
                &NewMcpTask {
                    task_id: "task-renewed",
                    org_id: DEFAULT_ORG,
                    owner_key: &owner,
                    principal_digest: None,
                    tool_name: "workflow_run",
                    backing_kind: McpTaskBackingKind::WorkflowRun,
                    backing_id: Some("wf-renewed"),
                    status_message: None,
                    now: t0,
                    ttl_ms: DEFAULT_DURABLE_TTL_MS,
                    expires_at: &exp,
                },
                TaskCapacityLimits::default(),
            )?;

            // 2. Workflow that already finished (`done`) before the expiry write runs.
            crate::workflows::create_run(
                tx,
                &crate::workflows::NewRun {
                    org_id: DEFAULT_ORG,
                    run_id: "wf-just-done",
                    kind: "workflow",
                    name: "demo",
                    definition_digest: "d1",
                    definition: "{}",
                    inputs_text: "{}",
                    inputs_sha256: "i1",
                    task_id: None,
                    owner: "builder-1",
                    owner_profile: "developer",
                },
            )?;
            tx.execute("UPDATE workflow_runs SET status = 'done' WHERE run_id = 'wf-just-done'", [])?;
            insert_checked(
                tx,
                &NewMcpTask {
                    task_id: "task-just-done",
                    org_id: DEFAULT_ORG,
                    owner_key: &owner,
                    principal_digest: None,
                    tool_name: "workflow_run",
                    backing_kind: McpTaskBackingKind::WorkflowRun,
                    backing_id: Some("wf-just-done"),
                    status_message: None,
                    now: t0,
                    ttl_ms: DEFAULT_DURABLE_TTL_MS,
                    expires_at: &exp,
                },
                TaskCapacityLimits::default(),
            )?;

            // 3. Workflow approved LATE at `11:05` (original task TTL elapsed at `11:00`).
            tx.execute(
                "INSERT INTO approvals (org_id, status, updated_at, resolved_at) \
                 VALUES (?1, 'approved', '2026-12-27T11:05:00+00:00', '2026-12-27T11:05:00+00:00')",
                [DEFAULT_ORG],
            )?;
            let aid = tx.last_insert_rowid();
            crate::workflows::create_run(
                tx,
                &crate::workflows::NewRun {
                    org_id: DEFAULT_ORG,
                    run_id: "wf-late-approved",
                    kind: "workflow",
                    name: "demo",
                    definition_digest: "d1",
                    definition: "{}",
                    inputs_text: "{}",
                    inputs_sha256: "i1",
                    task_id: None,
                    owner: "builder-1",
                    owner_profile: "developer",
                },
            )?;
            tx.execute(
                "UPDATE workflow_runs SET status = 'pending-approval' WHERE run_id = 'wf-late-approved'",
                [],
            )?;
            tx.execute(
                "INSERT INTO workflow_checkpoints (org_id, run_id, seq, status, approval_id) \
                 VALUES (?1, 'wf-late-approved', 1, 'pending-approval', ?2)",
                params![DEFAULT_ORG, aid],
            )?;
            insert_checked(
                tx,
                &NewMcpTask {
                    task_id: "task-late-approved",
                    org_id: DEFAULT_ORG,
                    owner_key: &owner,
                    principal_digest: None,
                    tool_name: "workflow_run",
                    backing_kind: McpTaskBackingKind::WorkflowRun,
                    backing_id: Some("wf-late-approved"),
                    status_message: None,
                    now: t0,
                    ttl_ms: DEFAULT_DURABLE_TTL_MS,
                    expires_at: &exp,
                },
                TaskCapacityLimits::default(),
            )?;
            transition_input_required(tx, DEFAULT_ORG, "task-late-approved", aid, Some("awaiting"), t0)?;
            Ok(())
        })
        .unwrap();

        let t_1130 = "2026-12-27T11:30:00+00:00";

        // Renewed lease MUST NOT expire in write tx.
        assert!(
            !db.write(|tx| expire_single_active_task(tx, DEFAULT_ORG, "task-renewed", false, t_1130))
                .unwrap()
        );
        assert_eq!(
            db.read(|c| get_by_id(c, DEFAULT_ORG, "task-renewed")).unwrap().unwrap().status,
            McpTaskStatus::Working
        );

        // Finished run MUST NOT be overwritten as TTL-expired in write tx.
        assert!(
            !db.write(|tx| expire_single_active_task(tx, DEFAULT_ORG, "task-just-done", false, t_1130))
                .unwrap()
        );
        assert_eq!(
            db.read(|c| get_by_id(c, DEFAULT_ORG, "task-just-done")).unwrap().unwrap().status,
            McpTaskStatus::Working
        );

        // Late approval at 11:05 with 1h TTL stays live until 12:05 (NOT expired at 11:30).
        assert!(
            !db.write(|tx| expire_single_active_task(tx, DEFAULT_ORG, "task-late-approved", false, t_1130))
                .unwrap()
        );
        assert_eq!(
            db.read(|c| get_by_id(c, DEFAULT_ORG, "task-late-approved")).unwrap().unwrap().status,
            McpTaskStatus::InputRequired
        );

        // Once another full TTL elapses (`12:06 > 12:05`), it expires with `run_id`.
        let t_1206 = "2026-12-27T12:06:00+00:00";
        assert!(
            db.write(|tx| expire_single_active_task(tx, DEFAULT_ORG, "task-late-approved", false, t_1206))
                .unwrap()
        );
        let expired_row = db.read(|c| get_by_id(c, DEFAULT_ORG, "task-late-approved")).unwrap().unwrap();
        assert_eq!(expired_row.status, McpTaskStatus::Failed);
        assert!(expired_row.error_json.as_deref().unwrap().contains("wf-late-approved"));
    }

    #[test]
    fn transition_cancelled_with_event_records_attributed_event_when_already_cancelled_only_with_flag() {
        let db = test_db();
        let owner = hex64(0x9a);
        let t0 = "2026-12-27T10:00:00+00:00";
        let t1 = "2026-12-27T10:01:00+00:00";
        let t2 = "2026-12-27T10:02:00+00:00";
        let exp = add_ms_to_ts(t0, DEFAULT_DURABLE_TTL_MS);

        db.write(|tx| {
            for (tid, bid) in [("t-disp", "disp-1"), ("t-done", "disp-2"), ("t-fail", "disp-3")] {
                insert_checked(
                    tx,
                    &NewMcpTask {
                        task_id: tid,
                        org_id: DEFAULT_ORG,
                        owner_key: &owner,
                        principal_digest: None,
                        tool_name: "dispatch_task",
                        backing_kind: McpTaskBackingKind::DispatchRun,
                        backing_id: Some(bid),
                        status_message: Some("running"),
                        now: t0,
                        ttl_ms: DEFAULT_DURABLE_TTL_MS,
                        expires_at: &exp,
                    },
                    TaskCapacityLimits::default(),
                )?;
            }
            // Simulate a reaper tick or `tasks/get` poll transitioning the
            // dispatch task to `cancelled` without an audit event after
            // `dispatch_cancel` committed.
            assert!(transition_cancelled(tx, DEFAULT_ORG, "t-disp", Some("reaped cancelled"), t1)?);
            assert!(transition_completed(
                tx,
                DEFAULT_ORG,
                "t-done",
                "{\"content\":[],\"isError\":false}",
                Some("finished"),
                t1,
            )?);
            assert!(transition_failed(tx, DEFAULT_ORG, "t-fail", "{\"code\":-32000}", Some("boom"), t1)?);
            Ok(())
        })
        .unwrap();

        let count_cancel_events = || -> Vec<(String, String, Value)> {
            db.read(|c| {
                let mut stmt = c.prepare(
                    "SELECT org_id, originator, payload FROM event_log \
                     WHERE channel = ?1 ORDER BY seq ASC",
                )?;
                let rows = stmt
                    .query_map([CHANNEL_TASK_CANCELLED], |r| {
                        let org: String = r.get(0)?;
                        let actor: String = r.get(1)?;
                        let raw: String = r.get(2)?;
                        Ok((org, actor, serde_json::from_str::<Value>(&raw).unwrap()))
                    })?
                    .collect::<Result<Vec<_>, _>>()?;
                Ok(rows)
            })
            .unwrap()
        };

        let before = db.read(|c| get_by_id(c, DEFAULT_ORG, "t-disp")).unwrap().unwrap();
        assert_eq!(before.status, McpTaskStatus::Cancelled);
        assert!(count_cancel_events().is_empty());

        // Without the flag, an already-cancelled row writes no event and stays unchanged.
        assert!(
            !db.write(|tx| {
                transition_cancelled_with_event(
                    tx,
                    DEFAULT_ORG,
                    "t-disp",
                    Some("task cancelled"),
                    t2,
                    "operator-1",
                    true,
                    false,
                )
            })
            .unwrap()
        );
        assert!(count_cancel_events().is_empty());
        assert_eq!(db.read(|c| get_by_id(c, DEFAULT_ORG, "t-disp")).unwrap().unwrap(), before);

        // With the flag set (only when this caller's `dispatch_cancel` won `ok: true`
        // without `already_finalized`), append the attributed audit event while
        // leaving the already-cancelled row untouched.
        assert!(
            db.write(|tx| {
                transition_cancelled_with_event(
                    tx,
                    DEFAULT_ORG,
                    "t-disp",
                    Some("task cancelled"),
                    t2,
                    "operator-1",
                    true,
                    true,
                )
            })
            .unwrap()
        );
        assert_eq!(db.read(|c| get_by_id(c, DEFAULT_ORG, "t-disp")).unwrap().unwrap(), before);
        let events = count_cancel_events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].0, DEFAULT_ORG);
        assert_eq!(events[0].1, "operator-1");
        assert_eq!(events[0].2["task_id"], "t-disp");
        assert_eq!(events[0].2["backing_id"], "disp-1");
        assert_eq!(events[0].2["actor_label"], "operator-1");
        assert_eq!(events[0].2["operator_override"], true);

        // Other terminal states (`completed`, `failed`) still return early with
        // no event even when the flag is true.
        for tid in ["t-done", "t-fail"] {
            let snap = db.read(|c| get_by_id(c, DEFAULT_ORG, tid)).unwrap().unwrap();
            assert!(
                !db.write(|tx| {
                    transition_cancelled_with_event(
                        tx,
                        DEFAULT_ORG,
                        tid,
                        Some("task cancelled"),
                        t2,
                        "operator-1",
                        true,
                        true,
                    )
                })
                .unwrap()
            );
            assert_eq!(db.read(|c| get_by_id(c, DEFAULT_ORG, tid)).unwrap().unwrap(), snap);
        }
        assert_eq!(count_cancel_events().len(), 1);
    }

    #[test]
    fn list_active_backed_tasks_paginates_across_orgs_with_keyset_cursor() {
        let db = test_db();
        let owner = hex64(0x7c);
        let t0 = "2026-12-27T10:00:00+00:00";
        let exp = add_ms_to_ts(t0, DEFAULT_DURABLE_TTL_MS);

        db.write(|tx| {
            tx.execute(
                "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                 VALUES ('org-b', 'org-b', 'Org B', 'active', '[]', ?1)",
                params![t0],
            )?;
            for (tid, org, kind, bid) in [
                ("task-01", DEFAULT_ORG, McpTaskBackingKind::DispatchRun, Some("run-1")),
                ("task-02", "org-b", McpTaskBackingKind::WorkflowRun, Some("wf-2")),
                ("task-03", DEFAULT_ORG, McpTaskBackingKind::DispatchRun, Some("run-3")),
                ("task-04", "org-b", McpTaskBackingKind::DispatchRun, Some("run-4")),
                ("task-05", DEFAULT_ORG, McpTaskBackingKind::InProcess, None),
                ("task-06", DEFAULT_ORG, McpTaskBackingKind::DispatchRun, None),
            ] {
                insert_checked(
                    tx,
                    &NewMcpTask {
                        task_id: tid,
                        org_id: org,
                        owner_key: &owner,
                        principal_digest: None,
                        tool_name: "dispatch_task",
                        backing_kind: kind,
                        backing_id: bid,
                        status_message: None,
                        now: t0,
                        ttl_ms: DEFAULT_DURABLE_TTL_MS,
                        expires_at: &exp,
                    },
                    TaskCapacityLimits::default(),
                )?;
            }
            Ok(())
        })
        .unwrap();

        assert!(db.read(|c| list_active_backed_tasks(c, None, 0)).unwrap().is_empty());

        let page1 = db.read(|c| list_active_backed_tasks(c, None, 2)).unwrap();
        let ids1: Vec<&str> = page1.iter().map(|r| r.task_id.as_str()).collect();
        assert_eq!(ids1, vec!["task-01", "task-02"]);

        let page2 = db.read(|c| list_active_backed_tasks(c, Some("task-02"), 2)).unwrap();
        let ids2: Vec<&str> = page2.iter().map(|r| r.task_id.as_str()).collect();
        assert_eq!(ids2, vec!["task-03", "task-04"]);

        let page3 = db.read(|c| list_active_backed_tasks(c, Some("task-04"), 2)).unwrap();
        assert!(page3.is_empty());

        // Scoped admission queries return only rows matching the exhausted scope.
        let owner_rows = db
            .read(|c| {
                list_active_backed_tasks_for_scope(
                    c,
                    BackedReconcileScope::Owner { org_id: DEFAULT_ORG, owner_key: &owner },
                )
            })
            .unwrap();
        assert_eq!(
            owner_rows.iter().map(|r| r.task_id.as_str()).collect::<Vec<_>>(),
            vec!["task-01", "task-03"]
        );

        let org_b_rows = db
            .read(|c| list_active_backed_tasks_for_scope(c, BackedReconcileScope::Org { org_id: "org-b" }))
            .unwrap();
        assert_eq!(
            org_b_rows.iter().map(|r| r.task_id.as_str()).collect::<Vec<_>>(),
            vec!["task-02", "task-04"]
        );

        let hub_rows = db.read(|c| list_active_backed_tasks_for_scope(c, BackedReconcileScope::Hub)).unwrap();
        assert_eq!(
            hub_rows.iter().map(|r| r.task_id.as_str()).collect::<Vec<_>>(),
            vec!["task-01", "task-02", "task-03", "task-04"]
        );
    }
}
