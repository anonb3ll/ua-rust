//! Tenant-scoped MCP `2026-07-28` `io.modelcontextprotocol/tasks` extension
//! bridge (`docs/mcp-2026-07-28-design.md` §6, SEP-2663, task `#3412`).
//!
//! Security and operational invariants:
//! - Strictly off by default (`cfg.mcp_tasks_extension_enabled = false`) and
//!   only active on HTTP `MCP-Protocol-Version >= 2026-07-28`.
//! - Only tools explicitly opted in via `ToolDef::task_eligible = true` may
//!   materialize a task (`dispatch_task`, `workflow_run`,
//!   `langgraph_workflow_run`, `run_cmd`, `computation_execute`).
//! - Pre-execution admission and `approvals::gate` (`Registry::start_deferred`)
//!   run **before** allocating an `mcp_tasks` slot or spawning background work,
//!   so unapproved callers cannot exhaust active task quotas and existing
//!   MRTR / `structured_error` approval semantics stay intact.
//! - Every `tasks/get`, `tasks/update`, and `tasks/cancel` enforces `(org_id,
//!   CallerOwner::matches)` isolation (with same-org operator override on
//!   `tasks/cancel` only). Unknown, foreign-caller, and cross-org task IDs
//!   return an identical opaque `RESOURCE_NOT_FOUND` (`-32002`, upgraded by
//!   `rmcp` to `-32602` on `2026-07-28` per SEP-2164/SEP-2663) error carrying
//!   `{"error": "not_found"}`.
//! - `tasks/update` NEVER trusts client `inputResponses` as an approval
//!   decision; it only re-checks live SQLite approval state.
//! - Active task concurrency caps (16 per owner, 64 per org, 512 hub-wide),
//!   TTL bounds (default 5 min, max 1 h), poll interval (1 s, min 500 ms), and
//!   result/error payload caps (256 KiB) are strictly enforced.
//! - Durability: the `mcp_tasks` row is committed in SQLite before returning
//!   `CreateTaskResult`; on startup, any `in_process` task left `working`
//!   across a restart is marked `failed`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use rmcp::ErrorData;
use rmcp::model::{
    CallToolResult, CreateTaskResult, DetailedTask, ElicitRequest, ElicitRequestParams, ErrorCode,
    GetTaskResult, InputRequest, InputRequests, InputResponses, JsonObject, Task, TaskPayload, TaskStatus,
};
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::Instrument as _;
use ua_core::{Caller, CallerProvenance, UaError};
use ua_store::mcp_tasks::{
    self, DEFAULT_POLL_INTERVAL_MS, DEFAULT_TTL_MS, InsertTaskOutcome, MAX_TTL_MS, MIN_POLL_INTERVAL_MS,
    McpTaskBackingKind, McpTaskRow, McpTaskStatus, NewMcpTask, TaskCapacityLimits,
};
use ua_tools::grant::{self, SessionGrant};
use ua_tools::{Hub, Registry};

use crate::auth::AuthIdentity;
use crate::mcp_mrtr::{approval_request_key, approval_url};
use crate::mcp_sessions::CallerOwner;

/// Opaque error message returned for unknown, cross-org, or foreign-caller
/// task lookups.
pub const TASK_NOT_FOUND_MESSAGE: &str = "not_found";

/// JSON-RPC server error code returned when active task capacity limits are
/// exceeded before spawning work.
pub const RESOURCE_EXHAUSTED_CODE: ErrorCode = ErrorCode(-32000);

/// Context carried into [`McpTaskBridge::spawn_task`] from the authenticated
/// HTTP `2026-07-28` MCP request.
pub struct TaskSpawnRequest {
    pub identity: AuthIdentity,
    pub owner: CallerOwner,
    pub caller: Caller,
    pub grant: Option<Arc<SessionGrant>>,
    pub session_anchor: Option<String>,
    pub provenance: Option<CallerProvenance>,
    pub tool_name: String,
    pub args: Value,
}

/// Outcome of [`McpTaskBridge::spawn_task`].
pub enum TaskSpawnOutcome {
    /// Task durably committed in `mcp_tasks` and background execution spawned.
    Task(Box<CreateTaskResult>),
    /// Pre-execution admission, argument check, or approval gate returned
    /// synchronously before allocating any `mcp_tasks` slot.
    SyncResult(Result<Value, UaError>),
}

/// Tenant-scoped runtime bridge for MCP `2026-07-28` SEP-2663 tasks.
pub struct McpTaskBridge {
    hub: Hub,
    registry: Arc<Registry>,
    calls: TaskTracker,
    active_tokens: Arc<Mutex<HashMap<String, CancellationToken>>>,
    limits: TaskCapacityLimits,
    ttl_ms: u64,
    poll_interval_ms: u64,
}

impl McpTaskBridge {
    /// Construct a new bridge and run the once-per-startup sweep marking any
    /// interrupted `in_process` `working` tasks as `failed`.
    pub fn new(hub: Hub, registry: Arc<Registry>, calls: TaskTracker) -> Self {
        Self::with_limits(hub, registry, calls, TaskCapacityLimits::default(), DEFAULT_TTL_MS)
    }

    /// Construct a bridge with explicit capacity limits and TTL (for tests).
    pub fn with_limits(
        hub: Hub,
        registry: Arc<Registry>,
        calls: TaskTracker,
        limits: TaskCapacityLimits,
        ttl_ms: u64,
    ) -> Self {
        let now = hub.cfg().clock.now();
        match hub.db().write(|tx| mcp_tasks::fail_interrupted_in_process_tasks(tx, &now)) {
            Ok(0) => {}
            Ok(n) => {
                tracing::warn!(count = n, "marked interrupted in-process MCP tasks as failed on startup");
            }
            Err(e) => {
                tracing::warn!(error = %e, "could not sweep interrupted in-process MCP tasks on startup");
            }
        }
        Self {
            hub,
            registry,
            calls,
            active_tokens: Arc::new(Mutex::new(HashMap::new())),
            limits,
            ttl_ms: ttl_ms.clamp(1, MAX_TTL_MS),
            poll_interval_ms: DEFAULT_POLL_INTERVAL_MS.max(MIN_POLL_INTERVAL_MS),
        }
    }

    /// Return the configured active task capacity limits.
    pub fn limits(&self) -> TaskCapacityLimits {
        self.limits
    }

    /// Return the effective TTL (ms) assigned to newly created tasks.
    pub fn ttl_ms(&self) -> u64 {
        self.ttl_ms
    }

    /// Run pre-execution admission and approval gating via
    /// [`Registry::start_deferred`], durably commit an `mcp_tasks` row
    /// enforcing active concurrency caps, and spawn cooperative background
    /// execution.
    pub async fn spawn_task(&self, req: TaskSpawnRequest) -> Result<TaskSpawnOutcome, ErrorData> {
        let now = self.hub.cfg().clock.now();

        // Step 1: Non-allocating capacity peek before `start_deferred` so a
        // caller already at capacity never burns a one-shot approval pass.
        {
            let org = req.identity.org_id.clone();
            let owner_key = req.owner.owner_key.clone();
            let now_owned = now.clone();
            let limits = self.limits;
            let cap = self
                .hub
                .db()
                .read_async(move |c| mcp_tasks::check_capacity(c, &org, &owner_key, &now_owned, limits))
                .await
                .map_err(|e| ErrorData::internal_error(format!("task capacity check failed: {e}"), None))?;
            if let Err(scope) = cap {
                return Err(resource_exhausted_error(scope));
            }
        }

        // Step 2: Run admission, pre_gate, typed arg checks, and any
        // pre-execution `approvals::gate` synchronously BEFORE allocating an
        // `mcp_tasks` slot or spawning background work.
        let deferred = match ua_tools::approvals::with_caller_provenance(
            req.provenance.clone(),
            ua_tools::approvals::with_verified_session_anchor(
                req.session_anchor.clone(),
                grant::scope(req.grant.clone(), {
                    let registry = self.registry.clone();
                    let hub = self.hub.clone();
                    let caller = req.caller.clone();
                    let tool_name = req.tool_name.clone();
                    let args = req.args.clone();
                    async move { registry.start_deferred(&hub, &caller, &tool_name, args).await }
                }),
            ),
        )
        .await
        {
            Ok(d) => d,
            Err(err) => return Ok(TaskSpawnOutcome::SyncResult(Err(err))),
        };

        // Step 3: Commit the `mcp_tasks` row atomically BEFORE returning
        // `CreateTaskResult` (SEP-2663 durability guarantee).
        let backing_kind = backing_kind_for_tool(&req.tool_name);
        let task_id = format!("task_{}", uuid::Uuid::new_v4().simple());
        let commit_now = self.hub.cfg().clock.now();
        let ttl_ms = self.ttl_ms;
        let expires_at = mcp_tasks::add_ms_to_ts(&commit_now, ttl_ms);
        let limits = self.limits;

        let insert_outcome = {
            let task_id_owned = task_id.clone();
            let org_owned = req.identity.org_id.clone();
            let owner_key_owned = req.owner.owner_key.clone();
            let principal_owned = req.owner.principal_digest.clone();
            let tool_owned = req.tool_name.clone();
            let now_owned = commit_now.clone();
            let exp_owned = expires_at.clone();
            self.hub
                .db()
                .write_async(move |tx| {
                    mcp_tasks::insert_checked(
                        tx,
                        &NewMcpTask {
                            task_id: &task_id_owned,
                            org_id: &org_owned,
                            owner_key: &owner_key_owned,
                            principal_digest: principal_owned.as_deref(),
                            tool_name: &tool_owned,
                            backing_kind,
                            backing_id: None,
                            status_message: None,
                            now: &now_owned,
                            ttl_ms,
                            expires_at: &exp_owned,
                        },
                        limits,
                    )
                })
                .await
        };

        let row = match insert_outcome {
            Ok(InsertTaskOutcome::Inserted(row)) => row,
            Ok(InsertTaskOutcome::CapacityExceeded(scope)) => {
                deferred.abort().await;
                return Err(resource_exhausted_error(scope));
            }
            Err(e) => {
                deferred.abort().await;
                return Ok(TaskSpawnOutcome::SyncResult(Err(e)));
            }
        };

        // Step 4: Register cooperative cancellation token and spawn tracked
        // background execution.
        let cancel_token = CancellationToken::new();
        {
            let mut guard = self.active_tokens.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(task_id.clone(), cancel_token.clone());
        }

        let hub = self.hub.clone();
        let active_tokens = self.active_tokens.clone();
        let org_id = req.identity.org_id.clone();
        let tool_name = req.tool_name.clone();
        let task_id_bg = task_id.clone();
        let grant_bg = req.grant;
        let anchor_bg = req.session_anchor;
        let provenance_bg = req.provenance;
        let span = tracing::Span::current();

        let fut = async move {
            let work = ua_tools::approvals::with_caller_provenance(
                provenance_bg,
                ua_tools::approvals::with_verified_session_anchor(
                    anchor_bg,
                    grant::scope(grant_bg, deferred.finish()),
                ),
            );
            let outcome = tokio::select! {
                biased;
                _ = cancel_token.cancelled() => None,
                res = work => Some(res),
            };

            {
                let mut guard = active_tokens.lock().unwrap_or_else(|e| e.into_inner());
                guard.remove(&task_id_bg);
            }

            let done_now = hub.cfg().clock.now();
            match outcome {
                None => {
                    let _ = hub
                        .db()
                        .write_async(move |tx| {
                            mcp_tasks::transition_cancelled(
                                tx,
                                &org_id,
                                &task_id_bg,
                                Some("task cancelled"),
                                &done_now,
                            )
                        })
                        .await;
                }
                Some(Ok(value)) => {
                    persist_ok_outcome(
                        &hub,
                        &org_id,
                        &task_id_bg,
                        &tool_name,
                        backing_kind,
                        value,
                        &done_now,
                    )
                    .await;
                }
                Some(Err(UaError::ApprovalRequired { tool: gate_tool, approval_id })) => {
                    let has_url = approval_url(hub.cfg().public_url.as_deref(), approval_id).is_some();
                    if has_url {
                        let msg = format!("Human approval #{approval_id} is required for `{gate_tool}`");
                        let _ = hub
                            .db()
                            .write_async(move |tx| {
                                mcp_tasks::transition_input_required(
                                    tx,
                                    &org_id,
                                    &task_id_bg,
                                    approval_id,
                                    Some(&msg),
                                    &done_now,
                                )
                            })
                            .await;
                    } else {
                        let err_val = UaError::ApprovalRequired { tool: gate_tool, approval_id }.to_json();
                        let result_json =
                            serialize_call_tool_result(&CallToolResult::structured_error(err_val));
                        let _ = hub
                            .db()
                            .write_async(move |tx| {
                                mcp_tasks::transition_completed(
                                    tx,
                                    &org_id,
                                    &task_id_bg,
                                    &result_json,
                                    None,
                                    &done_now,
                                )
                            })
                            .await;
                    }
                }
                Some(Err(err)) => {
                    // Per SEP-2663, domain tool errors settle as `completed`
                    // with a `CallToolResult` carrying `isError: true`.
                    let result_json =
                        serialize_call_tool_result(&CallToolResult::structured_error(err.to_json()));
                    let _ = hub
                        .db()
                        .write_async(move |tx| {
                            mcp_tasks::transition_completed(
                                tx,
                                &org_id,
                                &task_id_bg,
                                &result_json,
                                None,
                                &done_now,
                            )
                        })
                        .await;
                }
            }
        };

        self.calls.spawn(fut.instrument(span));

        let task = Task::new(row.task_id, TaskStatus::Working, row.created_at, row.updated_at)
            .with_ttl_ms(row.ttl_ms)
            .with_poll_interval_ms(self.poll_interval_ms);
        Ok(TaskSpawnOutcome::Task(Box::new(CreateTaskResult::new(task))))
    }

    /// Handle SEP-2663 `tasks/get`.
    ///
    /// Enforces `(org_id, owner)` isolation, sweeps expired tasks, refreshes
    /// durable `dispatch_run` / `workflow_run` backing state, and returns a
    /// [`GetTaskResult`].
    pub async fn get_task(
        &self,
        identity: &AuthIdentity,
        owner: &CallerOwner,
        task_id: &str,
    ) -> Result<GetTaskResult, ErrorData> {
        let now = self.hub.cfg().clock.now();
        self.sweep_expired(&now).await?;

        let row = self.load_owned_row(&identity.org_id, owner, task_id).await?;
        let row = self.refresh_backing_state(row, &now).await?;
        let detailed = self.row_to_detailed_task(&row)?;
        Ok(GetTaskResult::new(detailed))
    }

    /// Handle SEP-2663 `tasks/update`.
    ///
    /// Strictly enforces `(org_id, owner)` isolation and the approval
    /// non-bypass rule: client-supplied `inputResponses` is NEVER trusted as an
    /// approval decision. Instead, live SQLite approval state is re-checked,
    /// and a backing `workflow_run` is resumed through `Registry::call` ONLY
    /// when an independent human has already approved the approval row.
    #[allow(clippy::too_many_arguments)]
    pub async fn update_task(
        &self,
        identity: &AuthIdentity,
        owner: &CallerOwner,
        caller: Caller,
        grant: Option<Arc<SessionGrant>>,
        session_anchor: Option<String>,
        provenance: Option<CallerProvenance>,
        task_id: &str,
        _input_responses: &InputResponses,
    ) -> Result<(), ErrorData> {
        let now = self.hub.cfg().clock.now();
        self.sweep_expired(&now).await?;

        let row = self.load_owned_row(&identity.org_id, owner, task_id).await?;
        if row.status != McpTaskStatus::InputRequired {
            tracing::Span::current().record("ua.mcp.task_status", row.status.as_str());
            return Ok(());
        }

        let Some(approval_id) = row.approval_id else {
            tracing::Span::current().record("ua.mcp.task_status", row.status.as_str());
            return Ok(());
        };

        let org_owned = identity.org_id.clone();
        let approval_status = self
            .hub
            .db()
            .read_async(move |c| mcp_tasks::lookup_approval_status(c, &org_owned, approval_id))
            .await
            .map_err(|e| ErrorData::internal_error(format!("approval lookup failed: {e}"), None))?;

        match approval_status.as_deref() {
            // Never trust client inputResponses — while SQLite says pending,
            // stay in `input_required` and return a clean ack.
            Some("pending") | None => {
                tracing::Span::current().record("ua.mcp.task_status", McpTaskStatus::InputRequired.as_str());
                Ok(())
            }
            Some("denied") => {
                let org_owned = identity.org_id.clone();
                let tid_owned = row.task_id.clone();
                let now_owned = now.clone();
                let err_json = serde_json::to_string(&json!({
                    "code": -32000,
                    "message": format!("approval #{approval_id} was denied"),
                    "data": { "error": "approval_denied", "approval_id": approval_id },
                }))
                .unwrap_or_else(|_| "{\"code\":-32000,\"message\":\"approval denied\"}".to_string());
                self.hub
                    .db()
                    .write_async(move |tx| {
                        mcp_tasks::transition_failed(
                            tx,
                            &org_owned,
                            &tid_owned,
                            &err_json,
                            Some("approval denied"),
                            &now_owned,
                        )
                    })
                    .await
                    .map_err(|e| ErrorData::internal_error(format!("task update failed: {e}"), None))?;
                tracing::Span::current().record("ua.mcp.task_status", McpTaskStatus::Failed.as_str());
                Ok(())
            }
            Some("approved") => {
                // Only resume durable `workflow_run` when SQLite confirms the
                // human approval row is already `approved`; resume re-enters
                // `Registry::call` -> `approvals::gate` to consume the pass.
                if row.backing_kind == McpTaskBackingKind::WorkflowRun
                    && row.tool_name == "workflow_run"
                    && let Some(run_id) = row.backing_id.clone()
                {
                    let org_lookup = identity.org_id.clone();
                    let rid_lookup = run_id.clone();
                    let wf_snap = self
                        .hub
                        .db()
                        .read_async(move |c| {
                            mcp_tasks::lookup_workflow_run_state(c, &org_lookup, &rid_lookup)
                        })
                        .await
                        .map_err(|e| {
                            ErrorData::internal_error(format!("workflow lookup failed: {e}"), None)
                        })?;
                    let Some(wf_snap) = wf_snap else {
                        tracing::Span::current().record("ua.mcp.task_status", row.status.as_str());
                        return Ok(());
                    };
                    let wf_name = wf_snap.name;
                    let org_owned = identity.org_id.clone();
                    let tid_owned = row.task_id.clone();
                    let now_owned = now.clone();
                    self.hub
                        .db()
                        .write_async(move |tx| {
                            mcp_tasks::transition_working(
                                tx,
                                &org_owned,
                                &tid_owned,
                                Some("resuming approved workflow"),
                                &now_owned,
                            )
                        })
                        .await
                        .map_err(|e| {
                            ErrorData::internal_error(format!("task resume update failed: {e}"), None)
                        })?;

                    let cancel_token = CancellationToken::new();
                    {
                        let mut guard = self.active_tokens.lock().unwrap_or_else(|e| e.into_inner());
                        guard.insert(row.task_id.clone(), cancel_token.clone());
                    }

                    let hub = self.hub.clone();
                    let registry = self.registry.clone();
                    let active_tokens = self.active_tokens.clone();
                    let org_bg = identity.org_id.clone();
                    let tid_bg = row.task_id.clone();
                    let span = tracing::Span::current();

                    self.calls.spawn(
                        async move {
                            let call = ua_tools::approvals::with_caller_provenance(
                                provenance,
                                ua_tools::approvals::with_verified_session_anchor(
                                    session_anchor,
                                    grant::scope(grant, async {
                                        registry
                                            .call(
                                                &hub,
                                                &caller,
                                                "workflow_run",
                                                json!({ "name": wf_name, "run_id": run_id, "resume": true }),
                                            )
                                            .await
                                    }),
                                ),
                            );
                            let outcome = tokio::select! {
                                biased;
                                _ = cancel_token.cancelled() => None,
                                res = call => Some(res),
                            };
                            {
                                let mut guard = active_tokens.lock().unwrap_or_else(|e| e.into_inner());
                                guard.remove(&tid_bg);
                            }
                            let done_now = hub.cfg().clock.now();
                            match outcome {
                                None => {
                                    let _ = hub
                                        .db()
                                        .write_async(move |tx| {
                                            mcp_tasks::transition_cancelled(
                                                tx,
                                                &org_bg,
                                                &tid_bg,
                                                Some("task cancelled"),
                                                &done_now,
                                            )
                                        })
                                        .await;
                                }
                                Some(Ok(value)) => {
                                    persist_ok_outcome(
                                        &hub,
                                        &org_bg,
                                        &tid_bg,
                                        "workflow_run",
                                        McpTaskBackingKind::WorkflowRun,
                                        value,
                                        &done_now,
                                    )
                                    .await;
                                }
                                Some(Err(e)) => {
                                    let result_json = serialize_call_tool_result(
                                        &CallToolResult::structured_error(e.to_json()),
                                    );
                                    let _ = hub
                                        .db()
                                        .write_async(move |tx| {
                                            mcp_tasks::transition_completed(
                                                tx,
                                                &org_bg,
                                                &tid_bg,
                                                &result_json,
                                                None,
                                                &done_now,
                                            )
                                        })
                                        .await;
                                }
                            }
                        }
                        .instrument(span),
                    );
                    tracing::Span::current().record("ua.mcp.task_status", McpTaskStatus::Working.as_str());
                } else {
                    tracing::Span::current().record("ua.mcp.task_status", row.status.as_str());
                }
                Ok(())
            }
            Some(_) => {
                tracing::Span::current().record("ua.mcp.task_status", row.status.as_str());
                Ok(())
            }
        }
    }

    /// Handle SEP-2663 `tasks/cancel`.
    ///
    /// Permits cancellation by the owning caller OR a same-org operator.
    /// Foreign callers and cross-org callers receive the identical opaque
    /// `not_found` error.
    #[allow(clippy::too_many_arguments)]
    pub async fn cancel_task(
        &self,
        identity: &AuthIdentity,
        owner: &CallerOwner,
        caller: Caller,
        grant: Option<Arc<SessionGrant>>,
        session_anchor: Option<String>,
        provenance: Option<CallerProvenance>,
        task_id: &str,
    ) -> Result<(), ErrorData> {
        let now = self.hub.cfg().clock.now();
        self.sweep_expired(&now).await?;

        let org_owned = identity.org_id.clone();
        let tid_owned = task_id.to_string();
        let row = self
            .hub
            .db()
            .read_async(move |c| mcp_tasks::get_by_id(c, &org_owned, &tid_owned))
            .await
            .map_err(|e| ErrorData::internal_error(format!("task lookup failed: {e}"), None))?
            .ok_or_else(task_not_found_error)?;

        let is_owner = owner.matches(&row.owner_key, &row.principal_digest);
        if !is_owner {
            let org_check = identity.org_id.clone();
            let caller_check = caller.clone();
            let hub_check = self.hub.clone();
            let is_org_operator = self
                .hub
                .db()
                .read_async(move |c| {
                    ua_tools::people::holds_org_operator(c, hub_check.cfg(), &caller_check, &org_check)
                })
                .await
                .unwrap_or(false);
            if !is_org_operator {
                return Err(task_not_found_error());
            }
        }

        if row.status.is_terminal() {
            tracing::Span::current().record("ua.mcp.task_status", row.status.as_str());
            return Ok(());
        }

        // 1. Trigger in-memory cooperative CancellationToken for any active
        //    background execution.
        let token = {
            let mut guard = self.active_tokens.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(&row.task_id)
        };
        if let Some(tok) = token {
            tok.cancel();
        }

        // 2. For `dispatch_run` backing, invoke governed `dispatch_cancel`
        //    under the caller's identity and session grant.
        if row.backing_kind == McpTaskBackingKind::DispatchRun
            && let Some(ref run_id) = row.backing_id
        {
            let run_id_val = run_id.clone();
            let _ = ua_tools::approvals::with_caller_provenance(
                provenance,
                ua_tools::approvals::with_verified_session_anchor(
                    session_anchor,
                    grant::scope(grant, {
                        let registry = self.registry.clone();
                        let hub = self.hub.clone();
                        let caller = caller.clone();
                        async move {
                            registry
                                .call(&hub, &caller, "dispatch_cancel", json!({ "run_id": run_id_val }))
                                .await
                        }
                    }),
                ),
            )
            .await;
        }

        // 3. Transition `mcp_tasks` row to `cancelled`.
        let org_owned = identity.org_id.clone();
        let tid_owned = row.task_id.clone();
        let now_owned = self.hub.cfg().clock.now();
        self.hub
            .db()
            .write_async(move |tx| {
                mcp_tasks::transition_cancelled(
                    tx,
                    &org_owned,
                    &tid_owned,
                    Some("task cancelled"),
                    &now_owned,
                )
            })
            .await
            .map_err(|e| ErrorData::internal_error(format!("task cancel failed: {e}"), None))?;
        tracing::Span::current().record("ua.mcp.task_status", McpTaskStatus::Cancelled.as_str());
        Ok(())
    }

    async fn sweep_expired(&self, now: &str) -> Result<(), ErrorData> {
        let now_owned = now.to_string();
        self.hub
            .db()
            .write_async(move |tx| mcp_tasks::expire_and_prune_tasks(tx, &now_owned))
            .await
            .map_err(|e| ErrorData::internal_error(format!("task expiry sweep failed: {e}"), None))?;
        Ok(())
    }

    async fn load_owned_row(
        &self,
        org_id: &str,
        owner: &CallerOwner,
        task_id: &str,
    ) -> Result<McpTaskRow, ErrorData> {
        let org_owned = org_id.to_string();
        let tid_owned = task_id.to_string();
        let row = self
            .hub
            .db()
            .read_async(move |c| mcp_tasks::get_by_id(c, &org_owned, &tid_owned))
            .await
            .map_err(|e| ErrorData::internal_error(format!("task lookup failed: {e}"), None))?
            .ok_or_else(task_not_found_error)?;

        if !owner.matches(&row.owner_key, &row.principal_digest) {
            return Err(task_not_found_error());
        }
        Ok(row)
    }

    async fn refresh_backing_state(&self, row: McpTaskRow, now: &str) -> Result<McpTaskRow, ErrorData> {
        if row.status.is_terminal() {
            return Ok(row);
        }
        let Some(ref backing_id) = row.backing_id else {
            return Ok(row);
        };

        match row.backing_kind {
            McpTaskBackingKind::InProcess => Ok(row),
            McpTaskBackingKind::DispatchRun => {
                let org_owned = row.org_id.clone();
                let run_id_owned = backing_id.clone();
                let snap = self
                    .hub
                    .db()
                    .read_async(move |c| mcp_tasks::lookup_dispatch_run_state(c, &org_owned, &run_id_owned))
                    .await
                    .map_err(|e| ErrorData::internal_error(format!("dispatch lookup failed: {e}"), None))?;
                let Some(snap) = snap else {
                    return Ok(row);
                };
                match snap.state.as_str() {
                    "claimed" | "launched" | "running" => Ok(row),
                    "finished" => {
                        let result_val = json!({
                            "ok": true,
                            "run_id": backing_id,
                            "state": snap.state,
                            "evidence_ref": snap.evidence_ref,
                            "exit_code": snap.exit_code,
                        });
                        let result_json = serialize_call_tool_result(&CallToolResult::structured(result_val));
                        let org_owned = row.org_id.clone();
                        let tid_owned = row.task_id.clone();
                        let now_owned = now.to_string();
                        self.hub
                            .db()
                            .write_async(move |tx| {
                                mcp_tasks::transition_completed(
                                    tx,
                                    &org_owned,
                                    &tid_owned,
                                    &result_json,
                                    Some("dispatch run finished"),
                                    &now_owned,
                                )
                            })
                            .await
                            .map_err(|e| ErrorData::internal_error(format!("task sync failed: {e}"), None))?;
                        self.reload_row(&row.org_id, &row.task_id).await
                    }
                    "cancelled" => {
                        let org_owned = row.org_id.clone();
                        let tid_owned = row.task_id.clone();
                        let now_owned = now.to_string();
                        self.hub
                            .db()
                            .write_async(move |tx| {
                                mcp_tasks::transition_cancelled(
                                    tx,
                                    &org_owned,
                                    &tid_owned,
                                    Some("dispatch run cancelled"),
                                    &now_owned,
                                )
                            })
                            .await
                            .map_err(|e| ErrorData::internal_error(format!("task sync failed: {e}"), None))?;
                        self.reload_row(&row.org_id, &row.task_id).await
                    }
                    other => {
                        let msg = snap
                            .failure_reason
                            .clone()
                            .unwrap_or_else(|| format!("dispatch run ended in state `{other}`"));
                        let err_json = serde_json::to_string(&json!({
                            "code": -32000,
                            "message": msg,
                            "data": { "run_id": backing_id, "state": other, "failure_reason": snap.failure_reason },
                        }))
                        .unwrap_or_else(|_| "{\"code\":-32000,\"message\":\"dispatch run failed\"}".to_string());
                        let org_owned = row.org_id.clone();
                        let tid_owned = row.task_id.clone();
                        let now_owned = now.to_string();
                        self.hub
                            .db()
                            .write_async(move |tx| {
                                mcp_tasks::transition_failed(
                                    tx,
                                    &org_owned,
                                    &tid_owned,
                                    &err_json,
                                    Some(&msg),
                                    &now_owned,
                                )
                            })
                            .await
                            .map_err(|e| ErrorData::internal_error(format!("task sync failed: {e}"), None))?;
                        self.reload_row(&row.org_id, &row.task_id).await
                    }
                }
            }
            McpTaskBackingKind::WorkflowRun => {
                let org_owned = row.org_id.clone();
                let run_id_owned = backing_id.clone();
                let snap = self
                    .hub
                    .db()
                    .read_async(move |c| mcp_tasks::lookup_workflow_run_state(c, &org_owned, &run_id_owned))
                    .await
                    .map_err(|e| ErrorData::internal_error(format!("workflow lookup failed: {e}"), None))?;
                let Some(snap) = snap else {
                    return Ok(row);
                };
                match snap.status.as_str() {
                    "running" => Ok(row),
                    "pending-approval" => {
                        if row.status != McpTaskStatus::InputRequired
                            && let Some(aid) = snap.pending_approval_id
                            && approval_url(self.hub.cfg().public_url.as_deref(), aid).is_some()
                        {
                            let org_owned = row.org_id.clone();
                            let tid_owned = row.task_id.clone();
                            let now_owned = now.to_string();
                            let msg = format!("Human approval #{aid} is required to continue workflow");
                            self.hub
                                .db()
                                .write_async(move |tx| {
                                    mcp_tasks::transition_input_required(
                                        tx,
                                        &org_owned,
                                        &tid_owned,
                                        aid,
                                        Some(&msg),
                                        &now_owned,
                                    )
                                })
                                .await
                                .map_err(|e| {
                                    ErrorData::internal_error(format!("task sync failed: {e}"), None)
                                })?;
                            return self.reload_row(&row.org_id, &row.task_id).await;
                        }
                        Ok(row)
                    }
                    "done" => {
                        let result_json = serialize_call_tool_result(&CallToolResult::structured(json!({
                            "run_id": backing_id,
                            "status": "done",
                        })));
                        let org_owned = row.org_id.clone();
                        let tid_owned = row.task_id.clone();
                        let now_owned = now.to_string();
                        self.hub
                            .db()
                            .write_async(move |tx| {
                                mcp_tasks::transition_completed(
                                    tx,
                                    &org_owned,
                                    &tid_owned,
                                    &result_json,
                                    Some("workflow completed"),
                                    &now_owned,
                                )
                            })
                            .await
                            .map_err(|e| ErrorData::internal_error(format!("task sync failed: {e}"), None))?;
                        self.reload_row(&row.org_id, &row.task_id).await
                    }
                    other => {
                        let msg = snap
                            .error
                            .clone()
                            .unwrap_or_else(|| format!("workflow run ended in status `{other}`"));
                        let err_json = serde_json::to_string(&json!({
                            "code": -32000,
                            "message": msg,
                            "data": { "run_id": backing_id, "status": other, "error": snap.error },
                        }))
                        .unwrap_or_else(|_| "{\"code\":-32000,\"message\":\"workflow failed\"}".to_string());
                        let org_owned = row.org_id.clone();
                        let tid_owned = row.task_id.clone();
                        let now_owned = now.to_string();
                        self.hub
                            .db()
                            .write_async(move |tx| {
                                mcp_tasks::transition_failed(
                                    tx,
                                    &org_owned,
                                    &tid_owned,
                                    &err_json,
                                    Some(&msg),
                                    &now_owned,
                                )
                            })
                            .await
                            .map_err(|e| ErrorData::internal_error(format!("task sync failed: {e}"), None))?;
                        self.reload_row(&row.org_id, &row.task_id).await
                    }
                }
            }
        }
    }

    async fn reload_row(&self, org_id: &str, task_id: &str) -> Result<McpTaskRow, ErrorData> {
        let org_owned = org_id.to_string();
        let tid_owned = task_id.to_string();
        self.hub
            .db()
            .read_async(move |c| mcp_tasks::get_by_id(c, &org_owned, &tid_owned))
            .await
            .map_err(|e| ErrorData::internal_error(format!("task reload failed: {e}"), None))?
            .ok_or_else(task_not_found_error)
    }

    fn row_to_detailed_task(&self, row: &McpTaskRow) -> Result<DetailedTask, ErrorData> {
        let mut base = Task::new(
            row.task_id.clone(),
            map_status(row.status),
            row.created_at.clone(),
            row.updated_at.clone(),
        )
        .with_ttl_ms(row.ttl_ms)
        .with_poll_interval_ms(self.poll_interval_ms);
        if let Some(ref msg) = row.status_message {
            base = base.with_status_message(msg.clone());
        }

        let payload = match row.status {
            McpTaskStatus::Working => TaskPayload::Working,
            McpTaskStatus::Cancelled => TaskPayload::Cancelled,
            McpTaskStatus::InputRequired => {
                if let Some(aid) = row.approval_id
                    && let Some(url) = approval_url(self.hub.cfg().public_url.as_deref(), aid)
                {
                    let key = approval_request_key(aid);
                    let mut requests = InputRequests::new();
                    requests.insert(
                        key.clone(),
                        InputRequest::Elicitation(ElicitRequest::new(
                            ElicitRequestParams::UrlElicitationParams {
                                meta: None,
                                message: format!(
                                    "Human approval #{aid} is required before `{}` can continue. \
                                     Open the approval URL to review and resolve it, then call tasks/update or poll tasks/get.",
                                    row.tool_name
                                ),
                                url,
                                elicitation_id: key,
                            },
                        )),
                    );
                    TaskPayload::InputRequired { input_requests: requests }
                } else {
                    // Fail closed to a structured error payload rather than
                    // emitting an invalid `input_required` without `inputRequests`.
                    let err_obj = serde_json::from_value(json!({
                        "code": -32000,
                        "message": "approval required but public_url is not configured",
                        "data": {
                            "error": "approval_required",
                            "approval_id": row.approval_id,
                            "tool": row.tool_name,
                        }
                    }))
                    .unwrap_or_default();
                    TaskPayload::Failed { error: err_obj }
                }
            }
            McpTaskStatus::Completed => {
                let obj: JsonObject = row
                    .result_json
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<JsonObject>(s).ok())
                    .unwrap_or_else(|| {
                        serde_json::from_value(json!({
                            "content": [],
                            "isError": false
                        }))
                        .unwrap_or_default()
                    });
                TaskPayload::Completed { result: obj }
            }
            McpTaskStatus::Failed => {
                let obj: JsonObject = row
                    .error_json
                    .as_deref()
                    .and_then(|s| serde_json::from_str::<JsonObject>(s).ok())
                    .unwrap_or_else(|| {
                        serde_json::from_value(json!({
                            "code": -32603,
                            "message": row.status_message.as_deref().unwrap_or("task failed"),
                        }))
                        .unwrap_or_default()
                    });
                TaskPayload::Failed { error: obj }
            }
        };

        Ok(DetailedTask::new(base, payload))
    }
}

fn backing_kind_for_tool(tool_name: &str) -> McpTaskBackingKind {
    match tool_name {
        "dispatch_task" => McpTaskBackingKind::DispatchRun,
        "workflow_run" | "langgraph_workflow_run" => McpTaskBackingKind::WorkflowRun,
        _ => McpTaskBackingKind::InProcess,
    }
}

fn map_status(status: McpTaskStatus) -> TaskStatus {
    match status {
        McpTaskStatus::Working => TaskStatus::Working,
        McpTaskStatus::InputRequired => TaskStatus::InputRequired,
        McpTaskStatus::Completed => TaskStatus::Completed,
        McpTaskStatus::Failed => TaskStatus::Failed,
        McpTaskStatus::Cancelled => TaskStatus::Cancelled,
    }
}

fn task_not_found_error() -> ErrorData {
    ErrorData::resource_not_found(TASK_NOT_FOUND_MESSAGE, Some(json!({ "error": "not_found" })))
}

fn resource_exhausted_error(scope: &'static str) -> ErrorData {
    ErrorData::new(
        RESOURCE_EXHAUSTED_CODE,
        "active task capacity exceeded",
        Some(json!({ "error": "resource_exhausted", "scope": scope })),
    )
}

fn serialize_call_tool_result(result: &CallToolResult) -> String {
    let val = serde_json::to_value(result).unwrap_or_else(|_| json!({ "content": [], "isError": true }));
    mcp_tasks::serialize_bounded_result(&val)
}

async fn persist_ok_outcome(
    hub: &Hub,
    org_id: &str,
    task_id: &str,
    tool_name: &str,
    backing_kind: McpTaskBackingKind,
    value: Value,
    now: &str,
) {
    match backing_kind {
        McpTaskBackingKind::DispatchRun => {
            if let Some(run_id) = value.get("run_id").and_then(Value::as_str) {
                let org_owned = org_id.to_string();
                let tid_owned = task_id.to_string();
                let rid_owned = run_id.to_string();
                let now_owned = now.to_string();
                let _ = hub
                    .db()
                    .write_async(move |tx| {
                        mcp_tasks::set_backing(
                            tx,
                            &org_owned,
                            &tid_owned,
                            McpTaskBackingKind::DispatchRun,
                            &rid_owned,
                            &now_owned,
                        )
                    })
                    .await;
                let state = value.get("state").and_then(Value::as_str).unwrap_or("");
                if matches!(state, "claimed" | "launched" | "running") {
                    // Stay `working`; subsequent `tasks/get` polls `dispatch_runs`.
                    return;
                }
            }
            let result_json = serialize_call_tool_result(&CallToolResult::structured(value));
            let org_owned = org_id.to_string();
            let tid_owned = task_id.to_string();
            let now_owned = now.to_string();
            let _ = hub
                .db()
                .write_async(move |tx| {
                    mcp_tasks::transition_completed(
                        tx,
                        &org_owned,
                        &tid_owned,
                        &result_json,
                        None,
                        &now_owned,
                    )
                })
                .await;
        }
        McpTaskBackingKind::WorkflowRun => {
            if let Some(run_id) = value.get("run_id").and_then(Value::as_str) {
                let org_owned = org_id.to_string();
                let tid_owned = task_id.to_string();
                let rid_owned = run_id.to_string();
                let now_owned = now.to_string();
                let _ = hub
                    .db()
                    .write_async(move |tx| {
                        mcp_tasks::set_backing(
                            tx,
                            &org_owned,
                            &tid_owned,
                            McpTaskBackingKind::WorkflowRun,
                            &rid_owned,
                            &now_owned,
                        )
                    })
                    .await;
            }
            let status_str = value.get("status").and_then(Value::as_str).unwrap_or("");
            let approval_id = value
                .get("approval_id")
                .and_then(Value::as_i64)
                .or_else(|| value.pointer("/interrupted_by/approval_id").and_then(Value::as_i64));
            if matches!(status_str, "pending-approval" | "interrupted")
                && let Some(aid) = approval_id
                && approval_url(hub.cfg().public_url.as_deref(), aid).is_some()
            {
                let msg = format!("Human approval #{aid} is required for `{tool_name}`");
                let org_owned = org_id.to_string();
                let tid_owned = task_id.to_string();
                let now_owned = now.to_string();
                let _ = hub
                    .db()
                    .write_async(move |tx| {
                        mcp_tasks::transition_input_required(
                            tx,
                            &org_owned,
                            &tid_owned,
                            aid,
                            Some(&msg),
                            &now_owned,
                        )
                    })
                    .await;
                return;
            }
            let result_json = serialize_call_tool_result(&CallToolResult::structured(value));
            let org_owned = org_id.to_string();
            let tid_owned = task_id.to_string();
            let now_owned = now.to_string();
            let _ = hub
                .db()
                .write_async(move |tx| {
                    mcp_tasks::transition_completed(
                        tx,
                        &org_owned,
                        &tid_owned,
                        &result_json,
                        None,
                        &now_owned,
                    )
                })
                .await;
        }
        McpTaskBackingKind::InProcess => {
            let result_json = serialize_call_tool_result(&CallToolResult::structured(value));
            let org_owned = org_id.to_string();
            let tid_owned = task_id.to_string();
            let now_owned = now.to_string();
            let _ = hub
                .db()
                .write_async(move |tx| {
                    mcp_tasks::transition_completed(
                        tx,
                        &org_owned,
                        &tid_owned,
                        &result_json,
                        None,
                        &now_owned,
                    )
                })
                .await;
        }
    }
}

#[cfg(test)]
mod tests {
    use ua_core::{ActorKind, Config, DEFAULT_ORG, PrincipalKind};

    use super::*;

    fn agent_identity(org: &str, label: &str, principal_id: Option<&str>) -> AuthIdentity {
        AuthIdentity {
            label: label.into(),
            kind: ActorKind::Agent,
            verified: true,
            grant: None,
            org_id: org.into(),
            principal: principal_id.map(|id| (PrincipalKind::Agent, id.into())),
            hub_bearer: true,
            transport: crate::uds::Transport::Tcp,
        }
    }

    #[tokio::test]
    async fn foreign_caller_and_cross_org_return_opaque_resource_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().to_path_buf());
        cfg.clock = ua_core::time::Clock::fixed("2026-12-27T10:00:00Z").unwrap();
        let hub = Hub::open(cfg).unwrap();
        let bridge =
            McpTaskBridge::new(hub.clone(), Arc::new(ua_tools::builtin_registry()), TaskTracker::new());

        let id_a = agent_identity(DEFAULT_ORG, "builder-1", Some("ag-1"));
        let owner_a = CallerOwner::from_identity(&id_a);
        let id_b = agent_identity(DEFAULT_ORG, "builder-2", Some("ag-2"));
        let owner_b = CallerOwner::from_identity(&id_b);
        let id_org_b = agent_identity("org-b", "builder-1", Some("ag-1"));
        let owner_org_b = CallerOwner::from_identity(&id_org_b);

        let now = "2026-12-27T10:00:00+00:00";
        let exp = mcp_tasks::add_ms_to_ts(now, DEFAULT_TTL_MS);
        hub.db()
            .write(|tx| {
                mcp_tasks::insert_checked(
                    tx,
                    &NewMcpTask {
                        task_id: "task-isolated",
                        org_id: DEFAULT_ORG,
                        owner_key: &owner_a.owner_key,
                        principal_digest: owner_a.principal_digest.as_deref(),
                        tool_name: "run_cmd",
                        backing_kind: McpTaskBackingKind::InProcess,
                        backing_id: None,
                        status_message: None,
                        now,
                        ttl_ms: DEFAULT_TTL_MS,
                        expires_at: &exp,
                    },
                    TaskCapacityLimits::default(),
                )?;
                Ok(())
            })
            .unwrap();

        // Owner reads cleanly.
        let ok = bridge.get_task(&id_a, &owner_a, "task-isolated").await.unwrap();
        assert_eq!(ok.task.status(), TaskStatus::Working);

        // Foreign caller, cross-org caller, and nonexistent task produce identical opaque -32002 error.
        let err_foreign = bridge.get_task(&id_b, &owner_b, "task-isolated").await.unwrap_err();
        let err_cross_org = bridge.get_task(&id_org_b, &owner_org_b, "task-isolated").await.unwrap_err();
        let err_missing = bridge.get_task(&id_a, &owner_a, "does-not-exist").await.unwrap_err();
        assert_eq!(err_foreign.code, ErrorCode::RESOURCE_NOT_FOUND);
        assert_eq!(err_foreign, err_cross_org);
        assert_eq!(err_foreign, err_missing);
    }

    #[tokio::test]
    async fn startup_sweep_marks_in_process_tasks_failed() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().to_path_buf());
        cfg.clock = ua_core::time::Clock::fixed("2026-12-27T10:00:00Z").unwrap();
        let hub = Hub::open(cfg).unwrap();
        let id = agent_identity(DEFAULT_ORG, "builder-1", None);
        let owner = CallerOwner::from_identity(&id);

        let now = "2026-12-27T10:00:00+00:00";
        let exp = mcp_tasks::add_ms_to_ts(now, DEFAULT_TTL_MS);
        hub.db()
            .write(|tx| {
                mcp_tasks::insert_checked(
                    tx,
                    &NewMcpTask {
                        task_id: "task-before-restart",
                        org_id: DEFAULT_ORG,
                        owner_key: &owner.owner_key,
                        principal_digest: owner.principal_digest.as_deref(),
                        tool_name: "run_cmd",
                        backing_kind: McpTaskBackingKind::InProcess,
                        backing_id: None,
                        status_message: None,
                        now,
                        ttl_ms: DEFAULT_TTL_MS,
                        expires_at: &exp,
                    },
                    TaskCapacityLimits::default(),
                )?;
                Ok(())
            })
            .unwrap();

        // Constructing a new bridge simulates hub restart and sweeps interrupted tasks.
        let bridge =
            McpTaskBridge::new(hub.clone(), Arc::new(ua_tools::builtin_registry()), TaskTracker::new());
        let res = bridge.get_task(&id, &owner, "task-before-restart").await.unwrap();
        assert_eq!(res.task.status(), TaskStatus::Failed);
        assert_eq!(res.task.task.status_message.as_deref(), Some(mcp_tasks::RESTART_INTERRUPTED_MESSAGE));
    }
}
