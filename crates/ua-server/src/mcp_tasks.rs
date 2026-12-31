//! Tenant-scoped MCP `2026-07-28` `io.modelcontextprotocol/tasks` extension
//! bridge (`docs/mcp-2026-07-28-design.md` §6, SEP-2663, task `#3412`).
//!
//! Security and operational invariants:
//! - Strictly off by default (`cfg.mcp_tasks_extension_enabled = false`) and
//!   only active on HTTP `MCP-Protocol-Version >= 2026-07-28`.
//! - Only tools explicitly opted in via `ToolDef::task_eligible = true` may
//!   materialize a task (`dispatch_task`, `workflow_run`,
//!   `langgraph_workflow_run`, `run_cmd`, `computation_execute`).
//! - Typed argument validation (`Registry::check_tool_args` + `prepare_call`)
//!   runs before allocating any `mcp_tasks` slot; capacity reservation runs
//!   atomically in SQLite (`insert_checked_returning_expired`) ahead of
//!   `Registry::start_deferred` so a lost capacity race never consumes a
//!   one-time approval pass, and any failed/unapproved `start_deferred`
//!   immediately deletes its reserved row via `ReservedTaskGuard`.
//! - Every `tasks/get`, `tasks/update`, and `tasks/cancel` enforces `(org_id,
//!   CallerOwner::matches)` isolation (with same-org operator override on
//!   `tasks/cancel` only). Unknown, foreign-caller, and cross-org task IDs
//!   return an identical opaque `RESOURCE_NOT_FOUND` (`-32002`, upgraded by
//!   `rmcp` to `-32602` on `2026-07-28` per SEP-2164/SEP-2663) error carrying
//!   `{"error": "not_found"}`.
//! - `tasks/update` NEVER trusts client `inputResponses` as an approval
//!   decision; it only re-checks live SQLite approval state and uses an atomic
//!   compare-and-set (`input_required` -> `working`) to prevent duplicate
//!   workflow resumes.
//! - `tasks/cancel` only transitions `mcp_tasks` to `cancelled` once the
//!   underlying work has actually stopped (aborting and awaiting in-process
//!   handlers even under policy reservations, checking governed
//!   `dispatch_cancel` results, and clearing active `workflow_runs` rows/leases)
//!   and records an attributed org-scoped `mcp.task.cancelled` ledger event.
//! - Active task concurrency caps (16 per owner, 64 per org, 512 hub-wide),
//!   TTL bounds (5 min default for `in_process`, 1 h default/max for durable
//!   `dispatch_run`/`workflow_run`), poll interval (1 s, min 500 ms), and
//!   result/error payload caps (256 KiB) are strictly enforced.
//! - Durability: the `mcp_tasks` row is committed in SQLite before returning
//!   `CreateTaskResult`; only the serving process (after acquiring the serve
//!   lock) runs [`McpTaskBridge::run_startup_sweep`] to mark interrupted
//!   `in_process` `working` tasks as `failed`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rmcp::ErrorData;
use rmcp::model::{
    CallToolResult, CreateTaskResult, DetailedTask, ElicitRequest, ElicitRequestParams, ErrorCode,
    GetTaskResult, InputRequest, InputRequests, InputResponses, JsonObject, Task, TaskPayload, TaskStatus,
};
use serde_json::{Value, json};
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::Instrument as _;
use ua_core::{Caller, CallerProvenance, UaError};
use ua_store::mcp_tasks::{
    self, BackedReconcileScope, CancelWorkflowTaskOutcome, DEFAULT_DURABLE_TTL_MS, DEFAULT_POLL_INTERVAL_MS,
    DEFAULT_TTL_MS, DispatchRunSnapshot, InsertTaskOutcome, MAX_TTL_MS, MIN_POLL_INTERVAL_MS,
    McpTaskBackingKind, McpTaskRow, McpTaskStatus, NewMcpTask, REAPER_BACKED_BATCH_LIMIT, TaskCapacityLimits,
};
use ua_tools::grant::{self, SessionGrant};
use ua_tools::{Hub, Registry};

use crate::auth::AuthIdentity;
use crate::limits;
use crate::mcp_mrtr::{approval_request_key, approval_url};
use crate::mcp_sessions::CallerOwner;

/// Opaque error message returned for unknown, cross-org, or foreign-caller
/// task lookups.
pub const TASK_NOT_FOUND_MESSAGE: &str = "not_found";

/// JSON-RPC server error code returned when active task capacity limits are
/// exceeded before spawning work.
pub const RESOURCE_EXHAUSTED_CODE: ErrorCode = ErrorCode(-32000);

/// Org-scoped ledger channel recorded whenever an active MCP task is cancelled.
pub const CHANNEL_TASK_CANCELLED: &str = mcp_tasks::CHANNEL_TASK_CANCELLED;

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
    /// synchronously before spawning background work (zero `mcp_tasks` rows retained).
    SyncResult(Result<Value, UaError>),
}

/// Handle tracking an in-flight background worker spawned by [`McpTaskBridge`].
#[derive(Clone)]
struct ActiveTaskHandle {
    cancel: CancellationToken,
    done_rx: watch::Receiver<bool>,
}

impl ActiveTaskHandle {
    async fn wait_stopped(&self) {
        let mut rx = self.done_rx.clone();
        let _ = rx.wait_for(|&done| done).await;
    }
}

/// Drop guard that removes an entry from `active_tasks` and notifies any
/// cancellation waiter as soon as the background worker exits (including on
/// panic or early return).
struct ActiveTaskCleanup {
    active_tasks: Arc<Mutex<HashMap<String, ActiveTaskHandle>>>,
    task_id: String,
    done_tx: watch::Sender<bool>,
}

impl Drop for ActiveTaskCleanup {
    fn drop(&mut self) {
        {
            let mut guard = self.active_tasks.lock().unwrap_or_else(|e| e.into_inner());
            guard.remove(&self.task_id);
        }
        let _ = self.done_tx.send(true);
    }
}

/// Drop guard ensuring a reserved `mcp_tasks` capacity slot is deleted if
/// `spawn_task` fails or is dropped before spawning background execution.
struct ReservedTaskGuard {
    hub: Hub,
    org_id: String,
    task_id: Option<String>,
}

impl ReservedTaskGuard {
    fn new(hub: Hub, org_id: String, task_id: String) -> Self {
        Self { hub, org_id, task_id: Some(task_id) }
    }

    fn disarm(&mut self) {
        self.task_id = None;
    }

    async fn release(mut self) {
        let Some(tid) = self.task_id.take() else { return };
        let org = self.org_id.clone();
        if let Err(err) =
            self.hub.db().write_async(move |tx| mcp_tasks::delete_reserved_task(tx, &org, &tid)).await
        {
            tracing::warn!(error = %err, "could not delete unspawned reserved mcp_tasks row");
        }
    }
}

impl Drop for ReservedTaskGuard {
    fn drop(&mut self) {
        let Some(tid) = self.task_id.take() else { return };
        let hub = self.hub.clone();
        let org = self.org_id.clone();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            handle.spawn(async move {
                if let Err(err) =
                    hub.db().write_async(move |tx| mcp_tasks::delete_reserved_task(tx, &org, &tid)).await
                {
                    tracing::warn!(error = %err, "could not delete dropped reserved mcp_tasks row");
                }
            });
        } else if let Err(err) = hub.db().write(|tx| mcp_tasks::delete_reserved_task(tx, &org, &tid)) {
            tracing::warn!(error = %err, "could not delete dropped reserved mcp_tasks row");
        }
    }
}

/// Tenant-scoped runtime bridge for MCP `2026-07-28` SEP-2663 tasks.
pub struct McpTaskBridge {
    hub: Hub,
    registry: Arc<Registry>,
    calls: TaskTracker,
    active_tasks: Arc<Mutex<HashMap<String, ActiveTaskHandle>>>,
    limits: TaskCapacityLimits,
    in_process_ttl_ms: u64,
    durable_ttl_ms: u64,
    poll_interval_ms: u64,
    reaper_cursor: Mutex<Option<String>>,
    reaper_backed_batch_limit: usize,
    #[cfg(test)]
    after_cancel_reconcile_hook: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
}

impl McpTaskBridge {
    /// Construct a new bridge with default capacity limits and TTLs (5 minutes
    /// for `in_process`, 1 hour for durable `dispatch_run`/`workflow_run`).
    ///
    /// Does **not** run the startup sweep automatically so short-lived CLI
    /// commands (`ua call`, `ua mcp`, etc.) never fail live tasks of a running
    /// `ua serve`. Call [`Self::run_startup_sweep`] once in `ua serve` after
    /// acquiring the serve lock.
    pub fn new(hub: Hub, registry: Arc<Registry>, calls: TaskTracker) -> Self {
        Self {
            hub,
            registry,
            calls,
            active_tasks: Arc::new(Mutex::new(HashMap::new())),
            limits: TaskCapacityLimits::default(),
            in_process_ttl_ms: DEFAULT_TTL_MS,
            durable_ttl_ms: DEFAULT_DURABLE_TTL_MS,
            poll_interval_ms: DEFAULT_POLL_INTERVAL_MS.max(MIN_POLL_INTERVAL_MS),
            reaper_cursor: Mutex::new(None),
            reaper_backed_batch_limit: REAPER_BACKED_BATCH_LIMIT,
            #[cfg(test)]
            after_cancel_reconcile_hook: Mutex::new(None),
        }
    }

    /// Construct a bridge with explicit capacity limits and uniform TTL (for tests).
    pub fn with_limits(
        hub: Hub,
        registry: Arc<Registry>,
        calls: TaskTracker,
        limits: TaskCapacityLimits,
        ttl_ms: u64,
    ) -> Self {
        let clamped = ttl_ms.clamp(1, MAX_TTL_MS);
        Self {
            hub,
            registry,
            calls,
            active_tasks: Arc::new(Mutex::new(HashMap::new())),
            limits,
            in_process_ttl_ms: clamped,
            durable_ttl_ms: clamped,
            poll_interval_ms: DEFAULT_POLL_INTERVAL_MS.max(MIN_POLL_INTERVAL_MS),
            reaper_cursor: Mutex::new(None),
            reaper_backed_batch_limit: REAPER_BACKED_BATCH_LIMIT,
            #[cfg(test)]
            after_cancel_reconcile_hook: Mutex::new(None),
        }
    }

    #[cfg(test)]
    fn with_reaper_backed_batch_limit(mut self, limit: usize) -> Self {
        self.reaper_backed_batch_limit = limit;
        self
    }

    /// Startup sweep: mark any `in_process` task left `working` across a hub
    /// restart as `failed`. Must only be called once by the serving process
    /// after acquiring the serve lock.
    pub fn run_startup_sweep(&self) -> u64 {
        let now = self.hub.cfg().clock.now();
        match self.hub.db().write(|tx| mcp_tasks::fail_interrupted_in_process_tasks(tx, &now)) {
            Ok(0) => 0,
            Ok(n) => {
                tracing::warn!(count = n, "marked interrupted in-process MCP tasks as failed on startup");
                n
            }
            Err(e) => {
                tracing::warn!(error = %e, "could not sweep interrupted in-process MCP tasks on startup");
                0
            }
        }
    }

    /// Reconcile a bounded batch (`<= reaper_backed_batch_limit`, default
    /// [`REAPER_BACKED_BATCH_LIMIT`]) of active backed tasks (`dispatch_run` /
    /// `workflow_run` with a known `backing_id`) against their backing runs,
    /// advancing a keyset cursor on `task_id` across consecutive ticks so work
    /// per tick stays bounded without starving later rows in any organization.
    /// Returns `(expired_backed, settled_backed)`.
    async fn reconcile_reapable_backed_tasks(&self, now: &str) -> (u64, u64) {
        let limit = self.reaper_backed_batch_limit;
        if limit == 0 {
            return (0, 0);
        }
        let cursor = self.reaper_cursor.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let cursor_for_read = cursor.clone();
        let mut backed = match self
            .hub
            .db()
            .read_async(move |c| mcp_tasks::list_active_backed_tasks(c, cursor_for_read.as_deref(), limit))
            .await
        {
            Ok(rows) => rows,
            Err(err) => {
                tracing::warn!(error = %err, "could not list active backed MCP tasks during reap");
                return (0, 0);
            }
        };
        // If our cursor sat past the last remaining active row, wrap once in
        // this tick so we don't waste a full reaper interval doing zero work.
        if backed.is_empty() && cursor.is_some() {
            backed = match self
                .hub
                .db()
                .read_async(move |c| mcp_tasks::list_active_backed_tasks(c, None, limit))
                .await
            {
                Ok(rows) => rows,
                Err(err) => {
                    tracing::warn!(error = %err, "could not wrap active backed MCP tasks during reap");
                    return (0, 0);
                }
            };
        }
        {
            let mut guard = self.reaper_cursor.lock().unwrap_or_else(|e| e.into_inner());
            if backed.len() >= limit {
                *guard = backed.last().map(|r| r.task_id.clone());
            } else {
                *guard = None;
            }
        }

        self.reconcile_backed_rows(backed, now).await
    }

    /// Admission-time capacity retry pass: reconcile active backed tasks
    /// strictly within the exhausted `scope` (`"owner"`, `"org"`, or `"hub"`),
    /// without reading or mutating [`Self::reaper_cursor`].
    async fn reconcile_backed_tasks_for_capacity(
        &self,
        scope: &str,
        org_id: &str,
        owner_key: &str,
        now: &str,
    ) -> (u64, u64) {
        let scope_owned = scope.to_string();
        let org_owned = org_id.to_string();
        let owner_owned = owner_key.to_string();
        let backed = match self
            .hub
            .db()
            .read_async(move |c| {
                let s = match scope_owned.as_str() {
                    "owner" => BackedReconcileScope::Owner { org_id: &org_owned, owner_key: &owner_owned },
                    "org" => BackedReconcileScope::Org { org_id: &org_owned },
                    _ => BackedReconcileScope::Hub,
                };
                mcp_tasks::list_active_backed_tasks_for_scope(c, s)
            })
            .await
        {
            Ok(rows) => rows,
            Err(err) => {
                tracing::warn!(error = %err, scope, "could not list scoped backed MCP tasks for capacity retry");
                return (0, 0);
            }
        };
        self.reconcile_backed_rows(backed, now).await
    }

    async fn reconcile_backed_rows(&self, backed: Vec<McpTaskRow>, now: &str) -> (u64, u64) {
        let mut expired_backed = 0u64;
        let mut settled_backed = 0u64;
        for row in backed {
            if self.has_active_worker(&row.task_id) {
                continue;
            }
            let was_active = row.status.is_active();
            let (refreshed, backing_is_live) = match self.refresh_backing_state_checked(row, now).await {
                Ok(pair) => pair,
                Err(err) => {
                    tracing::warn!(error = %err.message, "could not refresh overdue backed MCP task during reap");
                    continue;
                }
            };
            if was_active && refreshed.status.is_terminal() {
                settled_backed += 1;
                continue;
            }
            if refreshed.status.is_active()
                && !backing_is_live
                && mcp_tasks::is_expired(&refreshed.expires_at, now)
            {
                let org_owned = refreshed.org_id.clone();
                let tid_owned = refreshed.task_id.clone();
                let now_owned = now.to_string();
                let has_worker = self.has_active_worker(&refreshed.task_id);
                match self
                    .hub
                    .db()
                    .write_async(move |tx| {
                        mcp_tasks::expire_single_active_task(
                            tx, &org_owned, &tid_owned, has_worker, &now_owned,
                        )
                    })
                    .await
                {
                    Ok(true) => {
                        self.cancel_in_memory_tokens(std::slice::from_ref(&refreshed.task_id));
                        expired_backed += 1;
                    }
                    Ok(false) => {}
                    Err(err) => {
                        tracing::warn!(
                            task_id = %refreshed.task_id,
                            error = %err,
                            "could not expire overdue non-live backed MCP task during reap"
                        );
                    }
                }
            }
        }
        (expired_backed, settled_backed)
    }

    /// Background reaper tick: refresh overdue durable backing runs (and
    /// paused workflow approvals) before expiring non-live overdue tasks, stop
    /// active in-process tokens for any newly expired tasks, and prune expired
    /// terminal rows past retention. Runs regardless of
    /// `mcp_tasks_extension_enabled` so rows created before disabling the
    /// extension still get expired and pruned.
    pub async fn reap_expired(&self) -> (u64, u64) {
        let now = self.hub.cfg().clock.now();
        let (expired_backed, settled_backed) = self.reconcile_reapable_backed_tasks(&now).await;

        let now_sweep = now.clone();
        match self.hub.db().write_async(move |tx| mcp_tasks::expire_and_prune_tasks(tx, &now_sweep)).await {
            Ok(report) => {
                let expired = expired_backed + report.expired_count();
                self.cancel_in_memory_tokens(&report.expired_task_ids);
                if expired > 0 || settled_backed > 0 || report.pruned > 0 {
                    tracing::info!(expired, settled_backed, pruned = report.pruned, "MCP tasks reaper sweep");
                }
                (expired, report.pruned)
            }
            Err(err) => {
                tracing::warn!(error = %err, "MCP tasks expiry/prune sweep failed");
                (expired_backed, 0)
            }
        }
    }

    /// Spawn the background MCP task reaper loop alongside the dispatch reaper
    /// (unless `dispatch_reaper_interval_s` is 0). Runs regardless of
    /// `mcp_tasks_extension_enabled` and stops cleanly on `ct.cancelled()`.
    pub fn spawn_reaper(self: &Arc<Self>, ct: CancellationToken) -> Option<tokio::task::JoinHandle<()>> {
        let secs = self.hub.cfg().dispatch_reaper_interval();
        if secs == 0 {
            return None;
        }
        let bridge = Arc::clone(self);
        Some(tokio::spawn(async move {
            let period = Duration::from_secs(secs);
            let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    biased;
                    _ = ct.cancelled() => return,
                    _ = tick.tick() => {}
                }
                let _ = bridge.reap_expired().await;
            }
        }))
    }

    /// Return the configured active task capacity limits.
    pub fn limits(&self) -> TaskCapacityLimits {
        self.limits
    }

    /// Return the effective default TTL (ms) for `in_process` tasks.
    pub fn ttl_ms(&self) -> u64 {
        self.in_process_ttl_ms
    }

    /// Return the effective default TTL (ms) for tasks backed by `kind`.
    pub fn ttl_ms_for(&self, kind: McpTaskBackingKind) -> u64 {
        match kind {
            McpTaskBackingKind::InProcess => self.in_process_ttl_ms,
            McpTaskBackingKind::DispatchRun | McpTaskBackingKind::WorkflowRun => self.durable_ttl_ms,
        }
    }

    /// Validate typed arguments, reserve a capacity slot before any approval
    /// gate can consume a one-time pass, run pre-execution admission and
    /// approval gating via [`Registry::start_deferred`], and spawn cooperative
    /// background execution.
    pub async fn spawn_task(&self, req: TaskSpawnRequest) -> Result<TaskSpawnOutcome, ErrorData> {
        Box::pin(self.spawn_task_inner(req)).await
    }

    async fn start_deferred_scoped(
        &self,
        caller: Caller,
        grant: Option<Arc<SessionGrant>>,
        session_anchor: Option<String>,
        provenance: Option<CallerProvenance>,
        tool_name: String,
        args: Value,
    ) -> ua_core::UaResult<ua_tools::registry::DeferredCall> {
        let registry = self.registry.clone();
        let hub = self.hub.clone();
        Box::pin(ua_tools::approvals::with_caller_provenance(
            provenance,
            ua_tools::approvals::with_verified_session_anchor(
                session_anchor,
                grant::scope(
                    grant,
                    async move { registry.start_deferred(&hub, &caller, &tool_name, args).await },
                ),
            ),
        ))
        .await
    }

    async fn spawn_task_inner(&self, req: TaskSpawnRequest) -> Result<TaskSpawnOutcome, ErrorData> {
        // Step 1: Stateless typed argument pre-check BEFORE touching capacity
        // or inserting an `mcp_tasks` row. If arguments fail typed validation,
        // delegate directly to `start_deferred` so `admit` (org/profile/policy)
        // and `check_args` run in canonical order and record `tool_calls`
        // without ever creating an `mcp_tasks` row or burning an approval pass.
        if self.registry.check_tool_args(&req.tool_name, &req.args).is_err() {
            let res = self
                .start_deferred_scoped(
                    req.caller,
                    req.grant,
                    req.session_anchor,
                    req.provenance,
                    req.tool_name,
                    req.args,
                )
                .await;
            return match res {
                Err(err) => Ok(TaskSpawnOutcome::SyncResult(Err(err))),
                Ok(deferred) => {
                    deferred.abort().await;
                    Ok(TaskSpawnOutcome::SyncResult(Err(UaError::invalid("invalid tool arguments"))))
                }
            };
        }

        // Step 2: Atomically reserve a capacity slot in SQLite BEFORE
        // `start_deferred` so a caller losing a capacity race NEVER consumes a
        // one-time approval pass; `ReservedTaskGuard` deletes the slot if
        // `start_deferred` fails or parks an approval.
        let backing_kind = backing_kind_for_tool(&req.tool_name);
        let task_id = format!("task_{}", uuid::Uuid::new_v4().simple());
        let commit_now = self.hub.cfg().clock.now();
        let ttl_ms = self.ttl_ms_for(backing_kind);
        let expires_at = mcp_tasks::add_ms_to_ts(&commit_now, ttl_ms);
        let limits = self.limits;

        let try_insert = || {
            let task_id_owned = task_id.clone();
            let org_owned = req.identity.org_id.clone();
            let owner_key_owned = req.owner.owner_key.clone();
            let principal_owned = req.owner.principal_digest.clone();
            let tool_owned = req.tool_name.clone();
            let now_owned = commit_now.clone();
            let exp_owned = expires_at.clone();
            self.hub.db().write_async(move |tx| {
                mcp_tasks::insert_checked_returning_expired(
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
        };

        let row = match try_insert().await {
            Ok((InsertTaskOutcome::Inserted(row), expired_ids)) => {
                self.cancel_in_memory_tokens(&expired_ids);
                row
            }
            Ok((InsertTaskOutcome::CapacityExceeded(scope), expired_ids)) => {
                self.cancel_in_memory_tokens(&expired_ids);
                // `expire_and_prune_tasks` skips tasks with `backing_id IS NOT NULL`
                // so `ua-store` does not duplicate backing-state logic. Before
                // refusing on capacity, reconcile backed tasks within the
                // exhausted scope (`owner`, `org`, or `hub`) without touching
                // the background reaper cursor, so abandoned/finished runs
                // never falsely lock out a caller between reaper ticks.
                let (expired_backed, settled_backed) = self
                    .reconcile_backed_tasks_for_capacity(
                        scope,
                        &req.identity.org_id,
                        &req.owner.owner_key,
                        &commit_now,
                    )
                    .await;
                if expired_backed + settled_backed > 0 {
                    match try_insert().await {
                        Ok((InsertTaskOutcome::Inserted(row), retry_expired)) => {
                            self.cancel_in_memory_tokens(&retry_expired);
                            row
                        }
                        Ok((InsertTaskOutcome::CapacityExceeded(retry_scope), retry_expired)) => {
                            self.cancel_in_memory_tokens(&retry_expired);
                            return Err(resource_exhausted_error(retry_scope));
                        }
                        Err(e) => {
                            return Ok(TaskSpawnOutcome::SyncResult(Err(e)));
                        }
                    }
                } else {
                    return Err(resource_exhausted_error(scope));
                }
            }
            Err(e) => {
                return Ok(TaskSpawnOutcome::SyncResult(Err(e)));
            }
        };

        let mut reserved_guard =
            ReservedTaskGuard::new(self.hub.clone(), req.identity.org_id.clone(), task_id.clone());

        // Step 3: Run admission, pre_gate, typed arg checks, and any
        // pre-execution `approvals::gate` synchronously while holding the
        // reserved slot. If rejected or awaiting approval, delete the reserved
        // `mcp_tasks` row immediately so unapproved/denied callers retain zero
        // slots.
        let deferred = match self
            .start_deferred_scoped(
                req.caller.clone(),
                req.grant.clone(),
                req.session_anchor.clone(),
                req.provenance.clone(),
                req.tool_name.clone(),
                req.args.clone(),
            )
            .await
        {
            Ok(d) => d,
            Err(err) => {
                reserved_guard.release().await;
                return Ok(TaskSpawnOutcome::SyncResult(Err(err)));
            }
        };

        // Step 4: Register cooperative cancellation + completion handle and
        // spawn tracked background execution.
        let cancel_token = CancellationToken::new();
        let (done_tx, done_rx) = watch::channel(false);
        {
            let mut guard = self.active_tasks.lock().unwrap_or_else(|e| e.into_inner());
            guard.insert(task_id.clone(), ActiveTaskHandle { cancel: cancel_token.clone(), done_rx });
        }

        let hub = self.hub.clone();
        let active_tasks = self.active_tasks.clone();
        let org_id = req.identity.org_id.clone();
        let tool_name = req.tool_name.clone();
        let task_id_bg = task_id.clone();
        let grant_bg = req.grant;
        let anchor_bg = req.session_anchor;
        let provenance_bg = req.provenance;
        let span = tracing::Span::current();

        let fut = async move {
            let _cleanup = ActiveTaskCleanup { active_tasks, task_id: task_id_bg.clone(), done_tx };

            match backing_kind {
                McpTaskBackingKind::DispatchRun => {
                    // If cancellation already fired before `dispatch_task`
                    // started, abort cleanly without creating a `dispatch_runs`
                    // row; otherwise let `dispatch_task` complete its fast
                    // launch step so any created `run_id` is durably stored in
                    // `mcp_tasks.backing_id` before `cancel_task` runs
                    // `dispatch_cancel`.
                    if cancel_token.is_cancelled() {
                        deferred.abort().await;
                        return;
                    }
                    let outcome = ua_tools::approvals::with_caller_provenance(
                        provenance_bg,
                        ua_tools::approvals::with_verified_session_anchor(
                            anchor_bg,
                            grant::scope(grant_bg, Box::pin(deferred.finish())),
                        ),
                    )
                    .await;
                    let done_now = hub.cfg().clock.now();
                    match outcome {
                        Ok(value) => {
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
                        Err(err) => {
                            persist_tool_error(&hub, &org_id, &task_id_bg, err, &done_now).await;
                        }
                    }
                }
                McpTaskBackingKind::WorkflowRun => {
                    let (run_id_obs, mut run_id_rx) = ua_tools::families::workflows::RunIdObserver::channel();
                    let hub_watch = hub.clone();
                    let org_watch = org_id.clone();
                    let tid_watch = task_id_bg.clone();
                    let watch_fut = async move {
                        let mut persisted_run_id: Option<String> = None;
                        while run_id_rx.changed().await.is_ok() {
                            let next = run_id_rx.borrow_and_update().clone();
                            if let Some(rid) = next
                                && persisted_run_id.as_deref() != Some(rid.as_str())
                            {
                                let now_obs = hub_watch.cfg().clock.now();
                                let org_db = org_watch.clone();
                                let tid_db = tid_watch.clone();
                                let rid_db = rid.clone();
                                if let Err(err) = hub_watch
                                    .db()
                                    .write_async(move |tx| {
                                        mcp_tasks::set_backing(
                                            tx,
                                            &org_db,
                                            &tid_db,
                                            McpTaskBackingKind::WorkflowRun,
                                            &rid_db,
                                            &now_obs,
                                        )
                                    })
                                    .await
                                {
                                    tracing::warn!(
                                        task_id = %tid_watch,
                                        error = %err,
                                        "could not eagerly persist workflow backing_id"
                                    );
                                } else {
                                    persisted_run_id = Some(rid);
                                }
                            }
                        }
                        persisted_run_id
                    };

                    let run_fut = async move {
                        let obs_for_read = run_id_obs.clone();
                        let outcome = ua_tools::families::workflows::scope_run_id_observer(
                            Some(run_id_obs),
                            ua_tools::approvals::with_caller_provenance(
                                provenance_bg,
                                ua_tools::approvals::with_verified_session_anchor(
                                    anchor_bg,
                                    grant::scope(
                                        grant_bg,
                                        Box::pin(deferred.finish_cancellable(cancel_token)),
                                    ),
                                ),
                            ),
                        )
                        .await;
                        (outcome, obs_for_read.current())
                    };

                    let ((outcome, captured_run_id), persisted_run_id) = tokio::join!(run_fut, watch_fut);
                    let done_now = hub.cfg().clock.now();
                    match outcome {
                        None => {
                            if let Some(run_id) = captured_run_id.or(persisted_run_id) {
                                persist_workflow_backing_on_cancel(
                                    &hub,
                                    &org_id,
                                    &task_id_bg,
                                    &run_id,
                                    &done_now,
                                )
                                .await;
                            }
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
                        Some(Err(err)) => {
                            persist_tool_error(&hub, &org_id, &task_id_bg, err, &done_now).await;
                        }
                    }
                }
                McpTaskBackingKind::InProcess => {
                    let outcome = ua_tools::approvals::with_caller_provenance(
                        provenance_bg,
                        ua_tools::approvals::with_verified_session_anchor(
                            anchor_bg,
                            grant::scope(grant_bg, Box::pin(deferred.finish_cancellable(cancel_token))),
                        ),
                    )
                    .await;
                    let done_now = hub.cfg().clock.now();
                    match outcome {
                        None => {
                            // `finish_cancellable` already aborted & awaited
                            // the handler and recorded `tool_calls` as
                            // `'cancelled'`. `cancel_task` (or expiry) owns
                            // the `mcp_tasks` status transition.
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
                        Some(Err(err)) => {
                            // Including `ApprovalRequired`: non-workflow-resume
                            // tools settle as `completed` with structured error
                            // so the client receives `approval_id` and retries
                            // cleanly after approval rather than hanging in
                            // `input_required`.
                            persist_tool_error(&hub, &org_id, &task_id_bg, err, &done_now).await;
                        }
                    }
                }
            }
        };

        // The task's slot is held until its work and the outcome written below
        // it have ended. For `dispatch_task` that is the launch: the run it
        // starts is its own process, bounded by the dispatch limits.
        self.calls.spawn(limits::carried(fut.instrument(span)));
        reserved_guard.disarm();

        let task = Task::new(row.task_id, TaskStatus::Working, row.created_at, row.updated_at)
            .with_ttl_ms(row.ttl_ms)
            .with_poll_interval_ms(self.poll_interval_ms);
        Ok(TaskSpawnOutcome::Task(Box::new(CreateTaskResult::new(task))))
    }

    /// Handle SEP-2663 `tasks/get`.
    ///
    /// Enforces `(org_id, owner)` isolation, checks durable backing run state
    /// **before** expiring overdue tasks so finished runs polled late return
    /// their real terminal state, stops expired in-process workers immediately,
    /// and prunes expired terminal rows past retention.
    ///
    /// This upkeep may write, yet a `tasks/get` is charged as a read, also
    /// when the organization has no write left. It is bounded: it touches the
    /// one task that was asked for (and the lease of its run), writes only
    /// when that task's state has changed, and a task's state changes a fixed
    /// number of times.
    pub async fn get_task(
        &self,
        identity: &AuthIdentity,
        owner: &CallerOwner,
        task_id: &str,
    ) -> Result<GetTaskResult, ErrorData> {
        let now = self.hub.cfg().clock.now();
        let row = self.load_owned_row(&identity.org_id, owner, task_id).await?;
        let row = self.reconcile_row_for_read(row, &now).await?;
        let detailed = self.row_to_detailed_task(&row)?;
        Ok(GetTaskResult::new(detailed))
    }

    /// Handle SEP-2663 `tasks/update`.
    ///
    /// Strictly enforces `(org_id, owner)` isolation and the approval
    /// non-bypass rule: client-supplied `inputResponses` is NEVER trusted as an
    /// approval decision. Instead, live SQLite approval state is re-checked,
    /// and a backing `workflow_run` is resumed through `Registry::call` ONLY
    /// after an atomic compare-and-set (`input_required` -> `working`) succeeds
    /// and SQLite confirms an independent human already approved the row.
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
        input_responses: &InputResponses,
    ) -> Result<(), ErrorData> {
        Box::pin(self.update_task_inner(
            identity,
            owner,
            caller,
            grant,
            session_anchor,
            provenance,
            task_id,
            input_responses,
        ))
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn update_task_inner(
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
        let row = self.load_owned_row(&identity.org_id, owner, task_id).await?;
        let row = self.reconcile_row_for_read(row, &now).await?;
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
            Some("pending") => {
                tracing::Span::current().record("ua.mcp.task_status", McpTaskStatus::InputRequired.as_str());
                Ok(())
            }
            Some("approved") => {
                // Only resume durable `workflow_run` when SQLite confirms the
                // human approval row is already `approved` AND this caller wins
                // the atomic CAS (`input_required` -> `working`).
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

                    // Register the active resume handle BEFORE running the
                    // atomic CAS (`input_required` -> `working`) so concurrent
                    // `tasks/get` / `tasks/update` calls see the active worker
                    // immediately and cannot revert `working` back to
                    // `input_required` before `acquire_lease` runs, and so a
                    // concurrent `tasks/cancel` can observe and stop the resume.
                    // The RAII `ActiveTaskCleanup` removes the handle
                    // automatically if the CAS loses, errors, or is dropped.
                    let cancel_token = CancellationToken::new();
                    let (done_tx, done_rx) = watch::channel(false);
                    let registered = {
                        let mut guard = self.active_tasks.lock().unwrap_or_else(|e| e.into_inner());
                        match guard.entry(row.task_id.clone()) {
                            std::collections::hash_map::Entry::Vacant(e) => {
                                e.insert(ActiveTaskHandle { cancel: cancel_token.clone(), done_rx });
                                true
                            }
                            std::collections::hash_map::Entry::Occupied(_) => false,
                        }
                    };
                    if !registered {
                        tracing::Span::current()
                            .record("ua.mcp.task_status", McpTaskStatus::Working.as_str());
                        return Ok(());
                    }
                    let cleanup = ActiveTaskCleanup {
                        active_tasks: self.active_tasks.clone(),
                        task_id: row.task_id.clone(),
                        done_tx,
                    };

                    let org_owned = identity.org_id.clone();
                    let tid_owned = row.task_id.clone();
                    let now_owned = now.clone();
                    let won_cas = self
                        .hub
                        .db()
                        .write_async(move |tx| {
                            mcp_tasks::cas_input_required_to_working(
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
                    if !won_cas {
                        // Another concurrent `tasks/update` (or cancel/expiry)
                        // already transitioned this task out of `input_required`;
                        // dropping `cleanup` removes our pre-registered handle.
                        drop(cleanup);
                        tracing::Span::current()
                            .record("ua.mcp.task_status", McpTaskStatus::Working.as_str());
                        return Ok(());
                    }

                    let hub = self.hub.clone();
                    let registry = self.registry.clone();
                    let org_bg = identity.org_id.clone();
                    let tid_bg = row.task_id.clone();
                    let run_id_bg = run_id.clone();
                    let span = tracing::Span::current();

                    self.calls.spawn(limits::carried(
                        async move {
                            let _cleanup = cleanup;
                            let run_id_obs =
                                ua_tools::families::workflows::RunIdObserver::with_initial(run_id_bg.clone());
                            let prepared = ua_tools::approvals::with_caller_provenance(
                                provenance.clone(),
                                ua_tools::approvals::with_verified_session_anchor(
                                    session_anchor.clone(),
                                    grant::scope(grant.clone(), async {
                                        registry
                                            .start_deferred(
                                                &hub,
                                                &caller,
                                                "workflow_run",
                                                json!({ "name": wf_name, "run_id": run_id, "resume": true }),
                                            )
                                            .await
                                    }),
                                ),
                            )
                            .await;
                            let outcome = match prepared {
                                Ok(deferred) => {
                                    ua_tools::families::workflows::scope_run_id_observer(
                                        Some(run_id_obs),
                                        ua_tools::approvals::with_caller_provenance(
                                            provenance,
                                            ua_tools::approvals::with_verified_session_anchor(
                                                session_anchor,
                                                grant::scope(
                                                    grant,
                                                    Box::pin(deferred.finish_cancellable(cancel_token)),
                                                ),
                                            ),
                                        ),
                                    )
                                    .await
                                }
                                // The resume rides on the permit of this
                                // `tasks/update`, so only limits switched on
                                // since can refuse it. The approval is
                                // unspent: wait for the next update.
                                Err(e) if limits::is_refusal(&e) => {
                                    let now = hub.cfg().clock.now();
                                    put_back_for_input(&hub, &org_bg, &tid_bg, approval_id, &now).await;
                                    return;
                                }
                                Err(e) => Some(Err(e)),
                            };
                            let done_now = hub.cfg().clock.now();
                            match outcome {
                                None => {
                                    persist_workflow_backing_on_cancel(
                                        &hub, &org_bg, &tid_bg, &run_id_bg, &done_now,
                                    )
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
                                Some(Err(err)) => {
                                    persist_tool_error(&hub, &org_bg, &tid_bg, err, &done_now).await;
                                }
                            }
                        }
                        .instrument(span),
                    ));
                    tracing::Span::current().record("ua.mcp.task_status", McpTaskStatus::Working.as_str());
                } else {
                    tracing::Span::current().record("ua.mcp.task_status", row.status.as_str());
                }
                Ok(())
            }
            other => {
                // Any approval state that can no longer be used (`denied`,
                // `revoked`, `expired`, `consumed`, missing row, etc.) settles
                // the task as `failed` naming the state ONLY if inside the
                // write transaction the task is still `input_required` on this
                // same `approval_id` AND (for backed workflow runs) the run is
                // still `pending-approval`. Otherwise (e.g. direct
                // `workflow_run(resume=true)` or a concurrent `tasks/update`
                // already consumed the approval and moved the run on),
                // acknowledge cleanly without failing the executing task.
                let failed = fail_unusable_approval(
                    &self.hub,
                    &identity.org_id,
                    &row.task_id,
                    Some(approval_id),
                    Some(approval_id),
                    row.backing_id.as_deref(),
                    true,
                    other,
                    &now,
                )
                .await
                .map_err(|e| ErrorData::internal_error(format!("task update failed: {e}"), None))?;
                if failed {
                    tracing::Span::current().record("ua.mcp.task_status", McpTaskStatus::Failed.as_str());
                } else if let Ok(current) = self.reload_row(&identity.org_id, &row.task_id).await {
                    tracing::Span::current().record("ua.mcp.task_status", current.status.as_str());
                }
                Ok(())
            }
        }
    }

    /// Handle SEP-2663 `tasks/cancel`.
    ///
    /// Permits cancellation by the owning caller OR a same-org operator.
    /// Foreign callers and cross-org callers receive the identical opaque
    /// `not_found` error. Transitions `mcp_tasks` to `cancelled` **only** once
    /// the backing execution has actually stopped, and records an attributed
    /// org-scoped `mcp.task.cancelled` ledger event.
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
        Box::pin(self.cancel_task_inner(identity, owner, caller, grant, session_anchor, provenance, task_id))
            .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn cancel_task_inner(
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
        let operator_override = !is_owner;

        let row = self.reconcile_row_for_read(row, &now).await?;
        if row.status.is_terminal() {
            tracing::Span::current().record("ua.mcp.task_status", row.status.as_str());
            return Ok(());
        }

        #[cfg(test)]
        {
            let hook = self.after_cancel_reconcile_hook.lock().unwrap_or_else(|e| e.into_inner()).clone();
            if let Some((reached, release)) = hook {
                reached.notify_one();
                release.notified().await;
            }
        }

        // 1. Signal any active in-memory worker and WAIT for it to unwind/stop
        //    (and persist any newly created `backing_id` for `dispatch_run` /
        //    `workflow_run`) before touching the backing primitive or marking
        //    `mcp_tasks` cancelled. ALWAYS reload from SQLite after handle
        //    lookup (even if no handle was found) so a launch that persisted
        //    `backing_id` and exited between our initial read and the lock
        //    lookup is never missed.
        let maybe_handle = {
            let guard = self.active_tasks.lock().unwrap_or_else(|e| e.into_inner());
            guard.get(&row.task_id).cloned()
        };
        if let Some(handle) = maybe_handle {
            handle.cancel.cancel();
            handle.wait_stopped().await;
        }
        let row = self.reload_row(&identity.org_id, &row.task_id).await?;
        if row.status.is_terminal() {
            tracing::Span::current().record("ua.mcp.task_status", row.status.as_str());
            return Ok(());
        }

        // 2. Stop backing durable primitive and verify cancellation succeeded
        //    before marking `mcp_tasks` as `cancelled`.
        let mut cancel_status_message: &'static str = "task cancelled";
        // True ONLY when this call's own `dispatch_cancel` won `ok: true`
        // without `already_finalized` (exclusive CAS in `cancel_run_in` +
        // `finalize_cancellation_with_class`), so a concurrent reaper tick or
        // `tasks/get` poll that already marked the row `cancelled` without an
        // audit event cannot drop `mcp.task.cancelled`.
        let mut record_event_if_already_cancelled = false;
        match row.backing_kind {
            McpTaskBackingKind::InProcess => {}
            McpTaskBackingKind::DispatchRun => {
                if let Some(ref run_id) = row.backing_id {
                    let run_id_val = run_id.clone();
                    let cancel_res = ua_tools::approvals::with_caller_provenance(
                        provenance,
                        ua_tools::approvals::with_verified_session_anchor(
                            session_anchor,
                            grant::scope(grant, {
                                let registry = self.registry.clone();
                                let hub = self.hub.clone();
                                let caller = caller.clone();
                                async move {
                                    registry
                                        .call(
                                            &hub,
                                            &caller,
                                            "dispatch_cancel",
                                            json!({ "run_id": run_id_val }),
                                        )
                                        .await
                                }
                            }),
                        ),
                    )
                    .await;
                    match cancel_res {
                        Err(err) => {
                            // Do NOT mark `mcp_tasks` cancelled — keep it
                            // active so the caller can resolve (e.g. approve)
                            // and retry `tasks/cancel`.
                            return Err(cancel_refused_error(err));
                        }
                        Ok(val) => {
                            if val.get("ok") == Some(&json!(true)) {
                                if val.get("already_finalized") != Some(&json!(true)) {
                                    record_event_if_already_cancelled = true;
                                }
                                if val.get("cessation").and_then(Value::as_str) == Some("unknown") {
                                    cancel_status_message = mcp_tasks::UNCONFIRMED_NODE_STOP_MESSAGE;
                                }
                            } else {
                                let reason =
                                    val.get("reason").and_then(Value::as_str).unwrap_or("cancel_refused");
                                match reason {
                                    "already_finalized" => {
                                        if val.get("cessation").and_then(Value::as_str) == Some("unknown") {
                                            cancel_status_message = mcp_tasks::UNCONFIRMED_NODE_STOP_MESSAGE;
                                        }
                                    }
                                    "already_terminal" => {
                                        // Reconcile the task to the backing
                                        // run's true terminal state rather
                                        // than falsely marking it cancelled.
                                        let refresh_now = self.hub.cfg().clock.now();
                                        let refreshed = self.refresh_backing_state(row, &refresh_now).await?;
                                        tracing::Span::current()
                                            .record("ua.mcp.task_status", refreshed.status.as_str());
                                        return Ok(());
                                    }
                                    _ => {
                                        return Err(ErrorData::invalid_request(
                                            format!("dispatch cancellation did not complete: {reason}"),
                                            Some(val),
                                        ));
                                    }
                                }
                            }
                        }
                    }
                }
            }
            McpTaskBackingKind::WorkflowRun => {
                // Cancel the backing `workflow_runs` row AND transition
                // `mcp_tasks` + append `mcp.task.cancelled` atomically inside
                // ONE single SQLite transaction so a concurrent `tasks/get`
                // can never observe `workflow_runs.status = 'failed'` while
                // `mcp_tasks` is still active.
                let org_wf = identity.org_id.clone();
                let tid_wf = row.task_id.clone();
                let rid_wf = row.backing_id.clone();
                let actor_label = caller.label.clone();
                let now_owned = self.hub.cfg().clock.now();
                let outcome = ua_store::ledger::scope_grant_attribution(
                    crate::auth::oauth_context_for(identity),
                    ua_store::ledger::scope_actor(
                        ua_store::ledger::LedgerActor::of(&caller),
                        self.hub.db().write_async(move |tx| {
                            mcp_tasks::cancel_workflow_task_with_event(
                                tx,
                                &org_wf,
                                &tid_wf,
                                rid_wf.as_deref(),
                                Some("task cancelled"),
                                &now_owned,
                                &actor_label,
                                operator_override,
                            )
                        }),
                    ),
                )
                .await
                .map_err(|e| ErrorData::internal_error(format!("workflow cancellation failed: {e}"), None))?;
                match outcome {
                    CancelWorkflowTaskOutcome::Cancelled => {
                        tracing::Span::current()
                            .record("ua.mcp.task_status", McpTaskStatus::Cancelled.as_str());
                    }
                    CancelWorkflowTaskOutcome::TaskAlreadyTerminal => {
                        if let Ok(final_row) = self.reload_row(&identity.org_id, &row.task_id).await {
                            tracing::Span::current().record("ua.mcp.task_status", final_row.status.as_str());
                        }
                    }
                    CancelWorkflowTaskOutcome::WorkflowAlreadyTerminal(_) => {
                        let refresh_now = self.hub.cfg().clock.now();
                        let refreshed = self.refresh_backing_state(row, &refresh_now).await?;
                        tracing::Span::current().record("ua.mcp.task_status", refreshed.status.as_str());
                    }
                }
                return Ok(());
            }
        }

        // 3. Atomically transition `mcp_tasks` to `cancelled` and append an
        //    attributed org-scoped `mcp.task.cancelled` ledger event.
        let org_owned = identity.org_id.clone();
        let tid_owned = row.task_id.clone();
        let actor_label = caller.label.clone();
        let now_owned = self.hub.cfg().clock.now();
        let transitioned = ua_store::ledger::scope_grant_attribution(
            crate::auth::oauth_context_for(identity),
            ua_store::ledger::scope_actor(
                ua_store::ledger::LedgerActor::of(&caller),
                self.hub.db().write_async(move |tx| {
                    mcp_tasks::transition_cancelled_with_event(
                        tx,
                        &org_owned,
                        &tid_owned,
                        Some(cancel_status_message),
                        &now_owned,
                        &actor_label,
                        operator_override,
                        record_event_if_already_cancelled,
                    )
                }),
            ),
        )
        .await
        .map_err(|e| ErrorData::internal_error(format!("task cancel failed: {e}"), None))?;

        if transitioned {
            tracing::Span::current().record("ua.mcp.task_status", McpTaskStatus::Cancelled.as_str());
        } else if let Ok(final_row) = self.reload_row(&identity.org_id, &row.task_id).await {
            tracing::Span::current().record("ua.mcp.task_status", final_row.status.as_str());
        }
        Ok(())
    }

    fn has_active_worker(&self, task_id: &str) -> bool {
        let guard = self.active_tasks.lock().unwrap_or_else(|e| e.into_inner());
        guard.contains_key(task_id)
    }

    fn cancel_in_memory_tokens(&self, task_ids: &[String]) {
        if task_ids.is_empty() {
            return;
        }
        let handles: Vec<ActiveTaskHandle> = {
            let guard = self.active_tasks.lock().unwrap_or_else(|e| e.into_inner());
            task_ids.iter().filter_map(|id| guard.get(id).cloned()).collect()
        };
        for h in handles {
            h.cancel.cancel();
        }
    }

    async fn is_backing_run_live(&self, row: &McpTaskRow, now: &str) -> Result<bool, ErrorData> {
        let Some(ref backing_id) = row.backing_id else {
            return Ok(false);
        };
        match row.backing_kind {
            McpTaskBackingKind::InProcess => Ok(false),
            McpTaskBackingKind::DispatchRun => {
                let org_owned = row.org_id.clone();
                let rid_owned = backing_id.clone();
                let snap = self
                    .hub
                    .db()
                    .read_async(move |c| mcp_tasks::lookup_dispatch_run_state(c, &org_owned, &rid_owned))
                    .await
                    .map_err(|e| ErrorData::internal_error(format!("dispatch lookup failed: {e}"), None))?;
                Ok(snap.is_some_and(|s| s.is_live()))
            }
            McpTaskBackingKind::WorkflowRun => {
                let org_owned = row.org_id.clone();
                let rid_owned = backing_id.clone();
                let snap = self
                    .hub
                    .db()
                    .read_async(move |c| mcp_tasks::lookup_workflow_run_state(c, &org_owned, &rid_owned))
                    .await
                    .map_err(|e| ErrorData::internal_error(format!("workflow lookup failed: {e}"), None))?;
                let has_worker = self.has_active_worker(&row.task_id);
                Ok(snap.is_some_and(|s| s.is_live(has_worker, row.ttl_ms, now)))
            }
        }
    }

    /// Reconcile a single loaded row against terminal retention, durable
    /// backing state (checked BEFORE expiry, and never expiring while a backing
    /// run is genuinely live), and active TTL expiry (stopping expired
    /// in-process work immediately).
    async fn reconcile_row_for_read(&self, row: McpTaskRow, now: &str) -> Result<McpTaskRow, ErrorData> {
        if row.status.is_terminal() {
            if mcp_tasks::is_expired(&row.expires_at, now) {
                let org_owned = row.org_id.clone();
                let tid_owned = row.task_id.clone();
                let now_owned = now.to_string();
                if let Err(err) = self
                    .hub
                    .db()
                    .write_async(move |tx| {
                        mcp_tasks::delete_expired_terminal_task(tx, &org_owned, &tid_owned, &now_owned)
                    })
                    .await
                {
                    tracing::warn!(task_id = %row.task_id, error = %err, "could not prune expired terminal MCP task");
                }
                return Err(task_not_found_error());
            }
            return Ok(row);
        }

        // While a worker handle is active for this task (for example an
        // in-flight `tasks/update` workflow resume between CAS and
        // `acquire_lease`), skip refreshing from the backing row so we never
        // revert `working` back to a stale `input_required` state.
        let (row, backing_is_live) = if self.has_active_worker(&row.task_id) {
            let live = self.is_backing_run_live(&row, now).await?;
            (row, live)
        } else {
            self.refresh_backing_state_checked(row, now).await?
        };

        // Never expire a durable task while its backing run is genuinely live
        // (`dispatch_runs`: `claimed|launched|running`; `workflow_runs`:
        // `running` with active worker or live lease, or `pending-approval`
        // while `pending` or within the `approved` resume TTL window).
        // `expire_single_active_task` also re-checks backing liveness inside
        // the write transaction so a concurrent resume is never failed.
        if row.status.is_active() && !backing_is_live && mcp_tasks::is_expired(&row.expires_at, now) {
            let org_owned = row.org_id.clone();
            let tid_owned = row.task_id.clone();
            let now_owned = now.to_string();
            let has_worker = self.has_active_worker(&row.task_id);
            let expired = self
                .hub
                .db()
                .write_async(move |tx| {
                    mcp_tasks::expire_single_active_task(tx, &org_owned, &tid_owned, has_worker, &now_owned)
                })
                .await
                .map_err(|e| ErrorData::internal_error(format!("task expiry update failed: {e}"), None))?;
            if expired {
                self.cancel_in_memory_tokens(std::slice::from_ref(&row.task_id));
            }
            return self.reload_row(&row.org_id, &row.task_id).await;
        }
        Ok(row)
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
        Ok(self.refresh_backing_state_checked(row, now).await?.0)
    }

    async fn refresh_backing_state_checked(
        &self,
        row: McpTaskRow,
        now: &str,
    ) -> Result<(McpTaskRow, bool), ErrorData> {
        if row.status.is_terminal() {
            return Ok((row, false));
        }
        let Some(ref backing_id) = row.backing_id else {
            return Ok((row, false));
        };

        match row.backing_kind {
            McpTaskBackingKind::InProcess => Ok((row, false)),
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
                    return Ok((row, false));
                };
                if apply_dispatch_run_snapshot(&self.hub, &row.org_id, &row.task_id, backing_id, &snap, now)
                    .await?
                {
                    Ok((row, true))
                } else {
                    Ok((self.reload_row(&row.org_id, &row.task_id).await?, false))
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
                    return Ok((row, false));
                };
                let has_worker = self.has_active_worker(&row.task_id);
                let is_live = snap.is_live(has_worker, row.ttl_ms, now);

                // If a paused workflow's approval row can no longer be used
                // (`denied`, `revoked`, `expired`, `consumed`, or missing),
                // settle the MCP task immediately as `failed` (guarded in the
                // write transaction so a run that moved out of
                // `pending-approval` or a task that already moved out of
                // `input_required` is never failed).
                if snap.status == "pending-approval"
                    && let Some(aid) = snap.pending_approval_id.or(row.approval_id)
                    && !matches!(snap.pending_approval_status.as_deref(), Some("pending" | "approved"))
                {
                    let failed = fail_unusable_approval(
                        &self.hub,
                        &row.org_id,
                        &row.task_id,
                        Some(aid),
                        row.approval_id,
                        Some(backing_id.as_str()),
                        row.status == McpTaskStatus::InputRequired,
                        snap.pending_approval_status.as_deref(),
                        now,
                    )
                    .await
                    .map_err(|e| ErrorData::internal_error(format!("task sync failed: {e}"), None))?;
                    let reloaded = self.reload_row(&row.org_id, &row.task_id).await?;
                    return Ok((reloaded, !failed && is_live));
                }

                let transition = classify_workflow_outcome(
                    &row.tool_name,
                    Some(backing_id.as_str()),
                    &snap.status,
                    snap.error.as_deref(),
                    None,
                    snap.pending_approval_id,
                    self.hub.cfg().public_url.as_deref(),
                    None,
                );
                if matches!(transition, WorkflowTaskTransition::KeepWorking) {
                    // If the backing workflow resumed directly (e.g. via
                    // `workflow_run(run_id, resume=true)`) and is STILL LIVE
                    // while `mcp_tasks` still held `input_required`, move
                    // `mcp_tasks` back to `working`. If the run is NOT live
                    // (abandoned lapsed lease), leave the row unchanged so
                    // normal expiry handles it instead of granting a fresh TTL.
                    if row.status == McpTaskStatus::InputRequired && is_live {
                        let org_owned = row.org_id.clone();
                        let tid_owned = row.task_id.clone();
                        let now_owned = now.to_string();
                        self.hub
                            .db()
                            .write_async(move |tx| {
                                mcp_tasks::cas_input_required_to_working(
                                    tx,
                                    &org_owned,
                                    &tid_owned,
                                    Some("workflow resumed"),
                                    &now_owned,
                                )
                            })
                            .await
                            .map_err(|e| ErrorData::internal_error(format!("task sync failed: {e}"), None))?;
                        return Ok((self.reload_row(&row.org_id, &row.task_id).await?, is_live));
                    }
                    return Ok((row, is_live));
                }
                if let WorkflowTaskTransition::InputRequired { approval_id, .. } = &transition
                    && row.status == McpTaskStatus::InputRequired
                    && row.approval_id == Some(*approval_id)
                {
                    return Ok((row, is_live));
                }
                apply_workflow_transition(&self.hub, &row.org_id, &row.task_id, transition, now)
                    .await
                    .map_err(|e| ErrorData::internal_error(format!("task sync failed: {e}"), None))?;
                Ok((self.reload_row(&row.org_id, &row.task_id).await?, is_live))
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
                                     Open the approval URL to review and resolve it, then call tasks/update.",
                                    row.tool_name
                                ),
                                url,
                                elicitation_id: key,
                            },
                        )),
                    );
                    TaskPayload::InputRequired { input_requests: requests }
                } else {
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

/// Unified transition computed from a workflow report or `workflow_runs` row
/// so the direct completion path and the polled `refresh_backing_state` path
/// always map workflow statuses identically.
enum WorkflowTaskTransition {
    KeepWorking,
    InputRequired { approval_id: i64, status_message: String },
    Completed { result_json: String, status_message: Option<String> },
    Cancelled { status_message: String },
    Failed { error_json: String, status_message: String },
}

#[allow(clippy::too_many_arguments)]
fn classify_workflow_outcome(
    tool_name: &str,
    run_id: Option<&str>,
    status: &str,
    error: Option<&str>,
    code: Option<&str>,
    approval_id: Option<i64>,
    public_url: Option<&str>,
    direct_value: Option<Value>,
) -> WorkflowTaskTransition {
    match status {
        "running" => WorkflowTaskTransition::KeepWorking,
        "done" | "completed" => {
            let val = direct_value.unwrap_or_else(|| {
                json!({
                    "run_id": run_id,
                    "status": "done",
                })
            });
            let result_json = serialize_call_tool_result(&CallToolResult::structured(val));
            WorkflowTaskTransition::Completed {
                result_json,
                status_message: Some("workflow completed".to_string()),
            }
        }
        "pending-approval" | "interrupted" => {
            // Only durable `workflow_run` (which `tasks/update` can resume via
            // `workflow_run(name, run_id, resume=true)`) with a valid
            // `public_url` enters `input_required`. `langgraph_workflow_run`
            // and unconfigured `public_url` settle cleanly as `completed` with
            // a structured `approval_required` error so the caller receives
            // `approval_id` and `run_id` and retries without stranding.
            if tool_name == "workflow_run"
                && run_id.is_some()
                && let Some(aid) = approval_id
                && approval_url(public_url, aid).is_some()
            {
                return WorkflowTaskTransition::InputRequired {
                    approval_id: aid,
                    status_message: format!("Human approval #{aid} is required for `{tool_name}`"),
                };
            }
            let gate_tool = direct_value
                .as_ref()
                .and_then(|v| v.pointer("/interrupted_by/tool").and_then(Value::as_str))
                .unwrap_or(tool_name)
                .to_string();
            let mut err_val = match approval_id {
                Some(aid) => UaError::ApprovalRequired { tool: gate_tool, approval_id: aid }.to_json(),
                None => json!({
                    "ok": false,
                    "error": "approval_required",
                    "tool": gate_tool,
                    "status": "pending",
                    "message": error.unwrap_or("human approval is required before workflow can continue"),
                }),
            };
            if let Some(obj) = err_val.as_object_mut() {
                if let Some(rid) = run_id {
                    obj.insert("run_id".into(), json!(rid));
                }
                if let Some(val) = direct_value {
                    obj.insert("workflow_report".into(), val);
                }
            }
            let result_json = serialize_call_tool_result(&CallToolResult::structured_error(err_val));
            WorkflowTaskTransition::Completed { result_json, status_message: None }
        }
        "cancelled" => WorkflowTaskTransition::Cancelled { status_message: "workflow cancelled".to_string() },
        other => {
            let msg = error
                .map(str::to_string)
                .unwrap_or_else(|| format!("workflow run ended in status `{other}`"));
            let mut data = json!({
                "run_id": run_id,
                "status": other,
                "error": error,
            });
            if let Some(obj) = data.as_object_mut() {
                if let Some(c) = code {
                    obj.insert("code".into(), json!(c));
                }
                if let Some(val) = direct_value {
                    obj.insert("report".into(), val);
                }
            }
            let err_json = serde_json::to_string(&json!({
                "code": -32000,
                "message": msg,
                "data": data,
            }))
            .unwrap_or_else(|_| "{\"code\":-32000,\"message\":\"workflow failed\"}".to_string());
            WorkflowTaskTransition::Failed { error_json: err_json, status_message: msg }
        }
    }
}

async fn apply_workflow_transition(
    hub: &Hub,
    org_id: &str,
    task_id: &str,
    transition: WorkflowTaskTransition,
    now: &str,
) -> ua_core::UaResult<()> {
    let org_owned = org_id.to_string();
    let tid_owned = task_id.to_string();
    let now_owned = now.to_string();
    match transition {
        WorkflowTaskTransition::KeepWorking => Ok(()),
        WorkflowTaskTransition::InputRequired { approval_id, status_message } => {
            hub.db()
                .write_async(move |tx| {
                    mcp_tasks::transition_input_required(
                        tx,
                        &org_owned,
                        &tid_owned,
                        approval_id,
                        Some(&status_message),
                        &now_owned,
                    )?;
                    Ok(())
                })
                .await
        }
        WorkflowTaskTransition::Completed { result_json, status_message } => {
            hub.db()
                .write_async(move |tx| {
                    mcp_tasks::transition_completed(
                        tx,
                        &org_owned,
                        &tid_owned,
                        &result_json,
                        status_message.as_deref(),
                        &now_owned,
                    )?;
                    Ok(())
                })
                .await
        }
        WorkflowTaskTransition::Cancelled { status_message } => {
            hub.db()
                .write_async(move |tx| {
                    mcp_tasks::transition_cancelled(
                        tx,
                        &org_owned,
                        &tid_owned,
                        Some(&status_message),
                        &now_owned,
                    )?;
                    Ok(())
                })
                .await
        }
        WorkflowTaskTransition::Failed { error_json, status_message } => {
            hub.db()
                .write_async(move |tx| {
                    mcp_tasks::transition_failed(
                        tx,
                        &org_owned,
                        &tid_owned,
                        &error_json,
                        Some(&status_message),
                        &now_owned,
                    )?;
                    Ok(())
                })
                .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn fail_unusable_approval(
    hub: &Hub,
    org_id: &str,
    task_id: &str,
    reported_approval_id: Option<i64>,
    expected_task_approval_id: Option<i64>,
    run_id: Option<&str>,
    require_input_required: bool,
    approval_status: Option<&str>,
    now: &str,
) -> ua_core::UaResult<bool> {
    let (state_label, err_code, detail) = match approval_status {
        Some("denied") => ("denied", "approval_denied", "was denied"),
        Some("revoked") => ("revoked", "approval_revoked", "was revoked"),
        Some("expired") => ("expired", "approval_expired", "expired"),
        Some("consumed") => ("consumed", "approval_consumed", "was already consumed"),
        None => ("missing", "approval_missing", "is missing"),
        Some(other) => (other, "approval_unusable", "is no longer usable"),
    };
    let msg = match reported_approval_id {
        Some(aid) => format!("approval #{aid} {detail} (state: {state_label})"),
        None => format!("approval {detail} (state: {state_label})"),
    };
    let status_msg = format!("approval {state_label}");
    let mut data = json!({
        "error": err_code,
        "approval_state": state_label,
        "approval_id": reported_approval_id,
    });
    if let Some(rid) = run_id
        && let Some(obj) = data.as_object_mut()
    {
        obj.insert("run_id".into(), json!(rid));
    }
    let err_json = serde_json::to_string(&json!({
        "code": -32000,
        "message": msg,
        "data": data,
    }))
    .unwrap_or_else(|_| format!("{{\"code\":-32000,\"message\":\"approval {state_label}\"}}"));
    let org_owned = org_id.to_string();
    let tid_owned = task_id.to_string();
    let now_owned = now.to_string();
    hub.db()
        .write_async(move |tx| {
            mcp_tasks::fail_if_approval_unusable(
                tx,
                &org_owned,
                &tid_owned,
                expected_task_approval_id,
                require_input_required,
                &err_json,
                Some(&status_msg),
                &now_owned,
            )
        })
        .await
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

fn cancel_refused_error(err: UaError) -> ErrorData {
    let msg = format!("task cancellation could not complete: {err}");
    let data = Some(limits::error_json(&err));
    match err.code() {
        "not_found" => ErrorData::resource_not_found(msg, data),
        "invalid_argument" => ErrorData::invalid_params(msg, data),
        "unauthenticated" | "denied" | "conflict" | "approval_required" => {
            ErrorData::invalid_request(msg, data)
        }
        _ => ErrorData::internal_error(msg, data),
    }
}

fn serialize_call_tool_result(result: &CallToolResult) -> String {
    let val = serde_json::to_value(result).unwrap_or_else(|_| json!({ "content": [], "isError": true }));
    mcp_tasks::serialize_bounded_result(&val)
}

async fn persist_tool_error(hub: &Hub, org_id: &str, task_id: &str, err: UaError, now: &str) {
    // Per SEP-2663, domain tool errors (including in-handler `ApprovalRequired`
    // on non-workflow-resume tools) settle as `completed` with a
    // `CallToolResult` carrying `isError: true`.
    let result_json = serialize_call_tool_result(&CallToolResult::structured_error(limits::error_json(&err)));
    let org_owned = org_id.to_string();
    let tid_owned = task_id.to_string();
    let now_owned = now.to_string();
    if let Err(db_err) = hub
        .db()
        .write_async(move |tx| {
            mcp_tasks::transition_completed(tx, &org_owned, &tid_owned, &result_json, None, &now_owned)
        })
        .await
    {
        tracing::warn!(task_id = %task_id, error = %db_err, "could not persist MCP task tool error outcome");
    }
}

/// Undo the compare-and-set of a `tasks/update` whose resume never started.
async fn put_back_for_input(hub: &Hub, org_id: &str, task_id: &str, approval_id: i64, now: &str) {
    let (org, tid, now) = (org_id.to_string(), task_id.to_string(), now.to_string());
    let message = Some("approved; the resume was refused by the organization's budget");
    let put_back = hub.db().write_async(move |tx| {
        mcp_tasks::transition_input_required(tx, &org, &tid, approval_id, message, &now)
    });
    if let Err(err) = put_back.await {
        tracing::warn!(task_id = %task_id, error = %err, "could not put an unresumed MCP task back");
    }
}

async fn persist_workflow_backing_on_cancel(hub: &Hub, org_id: &str, task_id: &str, run_id: &str, now: &str) {
    let org_owned = org_id.to_string();
    let tid_owned = task_id.to_string();
    let rid_owned = run_id.to_string();
    let now_owned = now.to_string();
    let res = hub
        .db()
        .write_async(move |tx| {
            mcp_tasks::set_backing(
                tx,
                &org_owned,
                &tid_owned,
                McpTaskBackingKind::WorkflowRun,
                &rid_owned,
                &now_owned,
            )?;
            // If cancellation was triggered by TTL expiry (`status = 'failed'`),
            // release the backing `workflow_runs` lease immediately because no
            // `cancel_task` caller is waiting to clean it up.
            if let Some(row) = mcp_tasks::get_by_id(tx, &org_owned, &tid_owned)?
                && row.status == McpTaskStatus::Failed
            {
                let _ = ua_store::workflows::cancel_run(
                    tx,
                    &org_owned,
                    &rid_owned,
                    "system",
                    mcp_tasks::EXPIRED_TASK_MESSAGE,
                )?;
            }
            Ok(())
        })
        .await;
    if let Err(err) = res {
        tracing::warn!(task_id = %task_id, error = %err, "could not record cancelled workflow backing_id");
    }
}

/// Apply the authoritative `dispatch_runs` snapshot to an `mcp_tasks` row.
///
/// Returns `Ok(true)` when the backing dispatch run is still live
/// (`claimed`, `launched`, `running`) and the task stays `working`; otherwise
/// transitions the task to its matching terminal state (`finished` ->
/// `completed`, `cancelled` -> `cancelled`, any other state -> `failed`) and
/// returns `Ok(false)`.
async fn apply_dispatch_run_snapshot(
    hub: &Hub,
    org_id: &str,
    task_id: &str,
    backing_id: &str,
    snap: &DispatchRunSnapshot,
    now: &str,
) -> Result<bool, ErrorData> {
    match snap.state.as_str() {
        "claimed" | "launched" | "running" => Ok(true),
        "finished" => {
            let result_val = json!({
                "ok": true,
                "run_id": backing_id,
                "state": snap.state,
                "evidence_ref": snap.evidence_ref,
                "exit_code": snap.exit_code,
            });
            let result_json = serialize_call_tool_result(&CallToolResult::structured(result_val));
            let org_owned = org_id.to_string();
            let tid_owned = task_id.to_string();
            let now_owned = now.to_string();
            hub.db()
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
            Ok(false)
        }
        "cancelled" => {
            let msg = if snap.termination_outcome.as_deref() == Some("unknown") {
                mcp_tasks::UNCONFIRMED_NODE_STOP_MESSAGE
            } else {
                "dispatch run cancelled"
            };
            let org_owned = org_id.to_string();
            let tid_owned = task_id.to_string();
            let now_owned = now.to_string();
            hub.db()
                .write_async(move |tx| {
                    mcp_tasks::transition_cancelled(tx, &org_owned, &tid_owned, Some(msg), &now_owned)
                })
                .await
                .map_err(|e| ErrorData::internal_error(format!("task sync failed: {e}"), None))?;
            Ok(false)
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
            let org_owned = org_id.to_string();
            let tid_owned = task_id.to_string();
            let now_owned = now.to_string();
            hub.db()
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
            Ok(false)
        }
    }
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
                if let Err(err) = hub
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
                    .await
                {
                    tracing::warn!(task_id = %task_id, error = %err, "could not persist dispatch backing_id");
                }
                // Take the authoritative state strictly from the `dispatch_runs`
                // row, never trusting `dispatch_task`'s returned `state` field:
                // a live local run stays `working` until a poll or reaper
                // observes a terminal `dispatch_runs` state, and any terminal
                // row maps through the single authoritative transition helper.
                let org_lookup = org_id.to_string();
                let rid_lookup = run_id.to_string();
                match hub
                    .db()
                    .read_async(move |c| mcp_tasks::lookup_dispatch_run_state(c, &org_lookup, &rid_lookup))
                    .await
                {
                    Ok(Some(snap)) => {
                        if let Err(err) =
                            apply_dispatch_run_snapshot(hub, org_id, task_id, run_id, &snap, now).await
                        {
                            tracing::warn!(
                                task_id = %task_id,
                                error = %err.message,
                                "could not apply dispatch_runs snapshot in persist_ok_outcome"
                            );
                        }
                        return;
                    }
                    Ok(None) => {
                        // Backing row not visible yet: stay `working` rather
                        // than fabricating `completed`.
                        return;
                    }
                    Err(err) => {
                        tracing::warn!(
                            task_id = %task_id,
                            error = %err,
                            "could not read dispatch_runs state in persist_ok_outcome; leaving task working"
                        );
                        return;
                    }
                }
            }
            let result_json = serialize_call_tool_result(&CallToolResult::structured(value));
            let org_owned = org_id.to_string();
            let tid_owned = task_id.to_string();
            let now_owned = now.to_string();
            if let Err(err) = hub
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
                .await
            {
                tracing::warn!(task_id = %task_id, error = %err, "could not persist dispatch task completion");
            }
        }
        McpTaskBackingKind::WorkflowRun => {
            let run_id = value.get("run_id").and_then(Value::as_str).map(str::to_string);
            if let Some(ref rid) = run_id {
                let org_owned = org_id.to_string();
                let tid_owned = task_id.to_string();
                let rid_owned = rid.clone();
                let now_owned = now.to_string();
                if let Err(err) = hub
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
                    .await
                {
                    tracing::warn!(task_id = %task_id, error = %err, "could not persist workflow backing_id");
                }
            }
            let status_str = value.get("status").and_then(Value::as_str).unwrap_or("done").to_string();
            let error_str = value
                .get("error")
                .or_else(|| value.get("reason"))
                .and_then(Value::as_str)
                .map(str::to_string);
            let code_str = value.get("code").and_then(Value::as_str).map(str::to_string);
            let approval_id = value
                .get("approval_id")
                .and_then(Value::as_i64)
                .or_else(|| value.pointer("/interrupted_by/approval_id").and_then(Value::as_i64));
            let transition = classify_workflow_outcome(
                tool_name,
                run_id.as_deref(),
                &status_str,
                error_str.as_deref(),
                code_str.as_deref(),
                approval_id,
                hub.cfg().public_url.as_deref(),
                Some(value),
            );
            if let Err(err) = apply_workflow_transition(hub, org_id, task_id, transition, now).await {
                tracing::warn!(task_id = %task_id, error = %err, "could not persist workflow task outcome");
            }
        }
        McpTaskBackingKind::InProcess => {
            let result_json = serialize_call_tool_result(&CallToolResult::structured(value));
            let org_owned = org_id.to_string();
            let tid_owned = task_id.to_string();
            let now_owned = now.to_string();
            if let Err(err) = hub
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
                .await
            {
                tracing::warn!(task_id = %task_id, error = %err, "could not persist in-process task completion");
            }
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
            oauth_grant_id: None,
            oauth_client_id: None,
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
        let owner_a = CallerOwner::from_identity(&id_a).unwrap();
        let id_b = agent_identity(DEFAULT_ORG, "builder-2", Some("ag-2"));
        let owner_b = CallerOwner::from_identity(&id_b).unwrap();
        let id_org_b = agent_identity("org-b", "builder-1", Some("ag-1"));
        let owner_org_b = CallerOwner::from_identity(&id_org_b).unwrap();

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
    async fn constructing_second_app_state_leaves_working_in_process_task_intact_until_startup_sweep() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().to_path_buf());
        cfg.clock = ua_core::time::Clock::fixed("2026-12-27T10:00:00Z").unwrap();
        let hub = Hub::open(cfg.clone()).unwrap();
        let id = agent_identity(DEFAULT_ORG, "builder-1", None);
        let owner = CallerOwner::from_identity(&id).unwrap();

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

        // Constructing a second AppState (like `ua call` beside a live `ua serve`)
        // MUST NOT fail the live `working` in-process task.
        let second_state = crate::AppState::new(hub.clone(), Arc::new(ua_tools::builtin_registry()));
        let still_working = second_state.tasks.get_task(&id, &owner, "task-before-restart").await.unwrap();
        assert_eq!(still_working.task.status(), TaskStatus::Working);

        // Explicitly invoking `run_startup_sweep` (only called by `ua serve`
        // after acquiring the serve lock) transitions the interrupted task to `failed`.
        assert_eq!(second_state.tasks.run_startup_sweep(), 1);
        let res = second_state.tasks.get_task(&id, &owner, "task-before-restart").await.unwrap();
        assert_eq!(res.task.status(), TaskStatus::Failed);
        assert_eq!(res.task.task.status_message.as_deref(), Some(mcp_tasks::RESTART_INTERRUPTED_MESSAGE));
    }

    #[tokio::test]
    async fn default_ttls_give_durable_tasks_one_hour_and_in_process_five_minutes() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config::for_home(dir.path().to_path_buf());
        let hub = Hub::open(cfg).unwrap();
        let bridge = McpTaskBridge::new(hub, Arc::new(ua_tools::builtin_registry()), TaskTracker::new());
        assert_eq!(bridge.ttl_ms_for(McpTaskBackingKind::InProcess), DEFAULT_TTL_MS);
        assert_eq!(bridge.ttl_ms_for(McpTaskBackingKind::DispatchRun), DEFAULT_DURABLE_TTL_MS);
        assert_eq!(bridge.ttl_ms_for(McpTaskBackingKind::WorkflowRun), DEFAULT_DURABLE_TTL_MS);
    }

    #[tokio::test]
    async fn reap_expired_expires_overdue_cancels_active_token_and_prunes_even_when_disabled() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().to_path_buf());
        cfg.mcp_tasks_extension_enabled = false;
        cfg.clock = ua_core::time::Clock::fixed("2026-12-27T10:05:00Z").unwrap();
        let hub = Hub::open(cfg).unwrap();
        let bridge =
            McpTaskBridge::new(hub.clone(), Arc::new(ua_tools::builtin_registry()), TaskTracker::new());

        let id = agent_identity(DEFAULT_ORG, "builder-1", None);
        let owner = CallerOwner::from_identity(&id).unwrap();

        // Seed one overdue active task (`expires_at = 10:01:00`) and one
        // expired terminal task (`expires_at = 10:02:00`).
        hub.db()
            .write(|tx| {
                mcp_tasks::insert_checked(
                    tx,
                    &NewMcpTask {
                        task_id: "overdue-active",
                        org_id: DEFAULT_ORG,
                        owner_key: &owner.owner_key,
                        principal_digest: None,
                        tool_name: "run_cmd",
                        backing_kind: McpTaskBackingKind::InProcess,
                        backing_id: None,
                        status_message: None,
                        now: "2026-12-27T10:00:00+00:00",
                        ttl_ms: 60_000,
                        expires_at: "2026-12-27T10:01:00+00:00",
                    },
                    TaskCapacityLimits::default(),
                )?;
                mcp_tasks::insert_checked(
                    tx,
                    &NewMcpTask {
                        task_id: "expired-terminal",
                        org_id: DEFAULT_ORG,
                        owner_key: &owner.owner_key,
                        principal_digest: None,
                        tool_name: "run_cmd",
                        backing_kind: McpTaskBackingKind::InProcess,
                        backing_id: None,
                        status_message: None,
                        now: "2026-12-27T10:00:00+00:00",
                        ttl_ms: 60_000,
                        expires_at: "2026-12-27T10:01:00+00:00",
                    },
                    TaskCapacityLimits::default(),
                )?;
                mcp_tasks::transition_completed(
                    tx,
                    DEFAULT_ORG,
                    "expired-terminal",
                    "{\"content\":[],\"isError\":false}",
                    None,
                    "2026-12-27T10:01:00+00:00",
                )?;
                Ok(())
            })
            .unwrap();

        let cancel_token = CancellationToken::new();
        let (_done_tx, done_rx) = watch::channel(false);
        bridge
            .active_tasks
            .lock()
            .unwrap()
            .insert("overdue-active".into(), ActiveTaskHandle { cancel: cancel_token.clone(), done_rx });

        let (expired, pruned) = bridge.reap_expired().await;
        assert_eq!((expired, pruned), (1, 1));
        assert!(cancel_token.is_cancelled(), "reap_expired must fire active in-process CancellationToken");

        let active_row =
            hub.db().read(|c| mcp_tasks::get_by_id(c, DEFAULT_ORG, "overdue-active")).unwrap().unwrap();
        assert_eq!(active_row.status, McpTaskStatus::Failed);
        assert_eq!(active_row.status_message.as_deref(), Some(mcp_tasks::EXPIRED_TASK_MESSAGE));
        assert!(
            hub.db().read(|c| mcp_tasks::get_by_id(c, DEFAULT_ORG, "expired-terminal")).unwrap().is_none()
        );
    }

    #[tokio::test]
    async fn poll_and_second_update_during_resume_window_never_revert_or_double_resume() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().to_path_buf());
        cfg.public_url = Some("https://hub.example.com".into());
        cfg.clock = ua_core::time::Clock::fixed("2026-12-27T10:00:00Z").unwrap();
        let hub = Hub::open(cfg).unwrap();

        let resume_started = Arc::new(tokio::sync::Notify::new());
        let resume_release = Arc::new(tokio::sync::Notify::new());
        let resume_calls = Arc::new(AtomicUsize::new(0));

        let rs_h = resume_started.clone();
        let rr_h = resume_release.clone();
        let rc_h = resume_calls.clone();
        let mut reg = ua_tools::Registry::default();
        reg.add(
            ua_tools::tool("workflow_run", "simulated slow resume", move |ctx, args: Value| {
                let rs_h = rs_h.clone();
                let rr_h = rr_h.clone();
                let rc_h = rc_h.clone();
                async move {
                    rc_h.fetch_add(1, Ordering::SeqCst);
                    rs_h.notify_one();
                    // Hold before updating `workflow_runs` so SQLite STILL shows
                    // `status = 'pending-approval'` with `pending_approval_id`!
                    rr_h.notified().await;
                    let rid = args["run_id"].as_str().unwrap().to_string();
                    let rid_db = rid.clone();
                    ctx.hub
                        .db()
                        .write_async(move |tx| {
                            tx.execute(
                                "UPDATE workflow_runs SET status = 'done' WHERE run_id = ?1",
                                [rid_db],
                            )?;
                            Ok(())
                        })
                        .await?;
                    Ok(json!({ "run_id": rid, "status": "done" }))
                }
            })
            .task_eligible(),
        );

        let bridge = McpTaskBridge::new(hub.clone(), Arc::new(reg), TaskTracker::new());
        let id = agent_identity(DEFAULT_ORG, "builder-1", None);
        let owner = CallerOwner::from_identity(&id).unwrap();
        let caller = Caller {
            label: "builder-1".into(),
            kind: ActorKind::Agent,
            profile: ua_core::Profile::Developer,
            enforce_profile: false,
            session_key: None,
            transport: ua_core::identity::Transport::Http,
            org_id: DEFAULT_ORG.into(),
            principal_kind: None,
            principal_id: None,
            oauth: None,
        };

        let now = "2026-12-27T10:00:00+00:00";
        let exp = mcp_tasks::add_ms_to_ts(now, DEFAULT_DURABLE_TTL_MS);
        let approval_id: i64 = hub
            .db()
            .write(|tx| {
                tx.execute(
                    "INSERT INTO approvals (org_id, tool, payload, status, requested_by, created_at, updated_at) \
                     VALUES (?1, 'task_add', '{}', 'approved', 'builder-1', ?2, ?2)",
                    rusqlite::params![DEFAULT_ORG, now],
                )?;
                let aid = tx.last_insert_rowid();
                ua_store::workflows::create_run(
                    tx,
                    &ua_store::workflows::NewRun {
                        org_id: DEFAULT_ORG,
                        run_id: "wf-resume-window",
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
                    "UPDATE workflow_runs SET status = 'pending-approval' WHERE run_id = 'wf-resume-window'",
                    [],
                )?;
                tx.execute(
                    "INSERT INTO workflow_checkpoints (org_id, run_id, seq, step_index, step_name, iteration, tool, status, attempts, approval_id, created_at) \
                     VALUES (?1, 'wf-resume-window', 1, 0, 'step1', 0, 'task_add', 'pending-approval', 1, ?2, ?3)",
                    rusqlite::params![DEFAULT_ORG, aid, now],
                )?;
                mcp_tasks::insert_checked(
                    tx,
                    &NewMcpTask {
                        task_id: "task-resume-window",
                        org_id: DEFAULT_ORG,
                        owner_key: &owner.owner_key,
                        principal_digest: None,
                        tool_name: "workflow_run",
                        backing_kind: McpTaskBackingKind::WorkflowRun,
                        backing_id: Some("wf-resume-window"),
                        status_message: None,
                        now,
                        ttl_ms: DEFAULT_DURABLE_TTL_MS,
                        expires_at: &exp,
                    },
                    TaskCapacityLimits::default(),
                )?;
                mcp_tasks::transition_input_required(
                    tx,
                    DEFAULT_ORG,
                    "task-resume-window",
                    aid,
                    Some("awaiting approval"),
                    now,
                )?;
                Ok(aid)
            })
            .unwrap();
        assert!(approval_id > 0);

        // First `tasks/update` wins CAS and launches resume worker (paused BEFORE `acquire_lease`).
        bridge
            .update_task(
                &id,
                &owner,
                caller.clone(),
                None,
                None,
                None,
                "task-resume-window",
                &Default::default(),
            )
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(5), resume_started.notified()).await.unwrap();

        // While `workflow_runs.status` is STILL `pending-approval`:
        // 1. `tasks/get` MUST keep status `working` (NOT revert to `input_required`!).
        let mid_get = bridge.get_task(&id, &owner, "task-resume-window").await.unwrap();
        assert_eq!(
            mid_get.task.status(),
            TaskStatus::Working,
            "tasks/get during resume window must not revert working to input_required"
        );

        // 2. A second `tasks/update` MUST NOT revert or launch a second resume!
        bridge
            .update_task(&id, &owner, caller, None, None, None, "task-resume-window", &Default::default())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(resume_calls.load(Ordering::SeqCst), 1, "second tasks/update must not double-resume");

        // Release worker and verify clean completion.
        resume_release.notify_one();
        let mut final_status = TaskStatus::Working;
        for _ in 0..100 {
            let got = bridge.get_task(&id, &owner, "task-resume-window").await.unwrap();
            final_status = got.task.status();
            if final_status == TaskStatus::Completed {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert_eq!(final_status, TaskStatus::Completed);
        assert_eq!(resume_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn cancel_reloads_backing_id_even_when_worker_exited_before_handle_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().to_path_buf());
        cfg.clock = ua_core::time::Clock::fixed("2026-12-27T10:00:00Z").unwrap();
        let hub = Hub::open(cfg).unwrap();

        let cancelled_run = Arc::new(Mutex::new(None::<String>));
        let cr_h = cancelled_run.clone();
        let mut reg = ua_tools::Registry::default();
        reg.add(ua_tools::tool("dispatch_cancel", "mock dispatch cancel", move |_ctx, args: Value| {
            let cr_h = cr_h.clone();
            async move {
                let rid = args["run_id"].as_str().unwrap().to_string();
                *cr_h.lock().unwrap() = Some(rid.clone());
                Ok(json!({ "ok": true, "run_id": rid, "state": "cancelled", "cessation": "confirmed" }))
            }
        }));

        let bridge = Arc::new(McpTaskBridge::new(hub.clone(), Arc::new(reg), TaskTracker::new()));
        let id = agent_identity(DEFAULT_ORG, "builder-1", None);
        let owner = CallerOwner::from_identity(&id).unwrap();
        let caller = Caller {
            label: "builder-1".into(),
            kind: ActorKind::Agent,
            profile: ua_core::Profile::Developer,
            enforce_profile: false,
            session_key: None,
            transport: ua_core::identity::Transport::Http,
            org_id: DEFAULT_ORG.into(),
            principal_kind: None,
            principal_id: None,
            oauth: None,
        };

        let now = "2026-12-27T10:00:00+00:00";
        let exp = mcp_tasks::add_ms_to_ts(now, DEFAULT_DURABLE_TTL_MS);
        hub.db()
            .write(|tx| {
                mcp_tasks::insert_checked(
                    tx,
                    &NewMcpTask {
                        task_id: "task-cancel-reload",
                        org_id: DEFAULT_ORG,
                        owner_key: &owner.owner_key,
                        principal_digest: None,
                        tool_name: "dispatch_task",
                        backing_kind: McpTaskBackingKind::DispatchRun,
                        backing_id: None,
                        status_message: None,
                        now,
                        ttl_ms: DEFAULT_DURABLE_TTL_MS,
                        expires_at: &exp,
                    },
                    TaskCapacityLimits::default(),
                )?;
                Ok(())
            })
            .unwrap();

        // Pause `cancel_task_inner` right after its initial read/reconcile (which
        // saw `backing_id = None`) and BEFORE `active_tasks` lookup. While paused,
        // simulate the launch persisting `backing_id` and removing its handle (so
        // `active_tasks` has NO entry when `cancel_task_inner` resumes!).
        let reached = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        *bridge.after_cancel_reconcile_hook.lock().unwrap() = Some((reached.clone(), release.clone()));

        let bridge_bg = Arc::clone(&bridge);
        let id_bg = id.clone();
        let owner_bg = owner.clone();
        let cancel_handle = tokio::spawn(async move {
            bridge_bg.cancel_task(&id_bg, &owner_bg, caller, None, None, None, "task-cancel-reload").await
        });

        tokio::time::timeout(Duration::from_secs(5), reached.notified()).await.unwrap();
        hub.db()
            .write(|tx| {
                mcp_tasks::set_backing(
                    tx,
                    DEFAULT_ORG,
                    "task-cancel-reload",
                    McpTaskBackingKind::DispatchRun,
                    "run-late-backing-id",
                    now,
                )?;
                Ok(())
            })
            .unwrap();
        release.notify_one();

        cancel_handle.await.unwrap().unwrap();
        assert_eq!(
            cancelled_run.lock().unwrap().as_deref(),
            Some("run-late-backing-id"),
            "cancel_task must reload backing_id after handle lookup even when no handle was active"
        );
    }

    #[tokio::test]
    async fn node_dispatch_cancel_with_unknown_cessation_marks_cancelled_with_status_message() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().to_path_buf());
        cfg.clock = ua_core::time::Clock::fixed("2026-12-27T10:00:00Z").unwrap();
        let hub = Hub::open(cfg).unwrap();

        let mut reg = ua_tools::Registry::default();
        reg.add(ua_tools::tool(
            "dispatch_cancel",
            "mock node dispatch cancel",
            |_ctx, args: Value| async move {
                let rid = args["run_id"].as_str().unwrap().to_string();
                Ok(json!({
                    "ok": true,
                    "run_id": rid,
                    "state": "cancelled",
                    "termination": "node_cancel_requested",
                    "cessation": "unknown",
                }))
            },
        ));

        let bridge = McpTaskBridge::new(hub.clone(), Arc::new(reg), TaskTracker::new());
        let id = agent_identity(DEFAULT_ORG, "builder-1", None);
        let owner = CallerOwner::from_identity(&id).unwrap();
        let caller = Caller {
            label: "builder-1".into(),
            kind: ActorKind::Agent,
            profile: ua_core::Profile::Developer,
            enforce_profile: false,
            session_key: None,
            transport: ua_core::identity::Transport::Http,
            org_id: DEFAULT_ORG.into(),
            principal_kind: None,
            principal_id: None,
            oauth: None,
        };

        let now = "2026-12-27T10:00:00+00:00";
        let exp = mcp_tasks::add_ms_to_ts(now, DEFAULT_DURABLE_TTL_MS);
        hub.db()
            .write(|tx| {
                mcp_tasks::insert_checked(
                    tx,
                    &NewMcpTask {
                        task_id: "task-node-cancel",
                        org_id: DEFAULT_ORG,
                        owner_key: &owner.owner_key,
                        principal_digest: None,
                        tool_name: "dispatch_task",
                        backing_kind: McpTaskBackingKind::DispatchRun,
                        backing_id: Some("run-node-1"),
                        status_message: None,
                        now,
                        ttl_ms: DEFAULT_DURABLE_TTL_MS,
                        expires_at: &exp,
                    },
                    TaskCapacityLimits::default(),
                )?;
                Ok(())
            })
            .unwrap();

        bridge.cancel_task(&id, &owner, caller, None, None, None, "task-node-cancel").await.unwrap();

        let got = bridge.get_task(&id, &owner, "task-node-cancel").await.unwrap();
        assert_eq!(got.task.status(), TaskStatus::Cancelled);
        assert_eq!(got.task.task.status_message.as_deref(), Some(mcp_tasks::UNCONFIRMED_NODE_STOP_MESSAGE));
    }

    #[tokio::test]
    async fn overdue_running_workflow_with_lapsed_lease_stays_working_while_active_worker_runs() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().to_path_buf());
        cfg.clock = ua_core::time::Clock::fixed("2026-12-27T11:30:00Z").unwrap();
        let hub = Hub::open(cfg).unwrap();
        let bridge =
            McpTaskBridge::new(hub.clone(), Arc::new(ua_tools::builtin_registry()), TaskTracker::new());
        let id = agent_identity(DEFAULT_ORG, "builder-1", None);
        let owner = CallerOwner::from_identity(&id).unwrap();

        hub.db()
            .write(|tx| {
                ua_store::workflows::create_run(
                    tx,
                    &ua_store::workflows::NewRun {
                        org_id: DEFAULT_ORG,
                        run_id: "wf-long-step",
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
                // Lease lapsed at 10:10, task TTL lapsed at 11:00, now is 11:30.
                ua_store::workflows::acquire_lease(
                    tx,
                    DEFAULT_ORG,
                    "wf-long-step",
                    "lease-old",
                    "2026-12-27T10:10:00+00:00",
                )?;
                mcp_tasks::insert_checked(
                    tx,
                    &NewMcpTask {
                        task_id: "task-wf-long-step",
                        org_id: DEFAULT_ORG,
                        owner_key: &owner.owner_key,
                        principal_digest: None,
                        tool_name: "workflow_run",
                        backing_kind: McpTaskBackingKind::WorkflowRun,
                        backing_id: Some("wf-long-step"),
                        status_message: None,
                        now: "2026-12-27T10:00:00+00:00",
                        ttl_ms: DEFAULT_DURABLE_TTL_MS,
                        expires_at: "2026-12-27T11:00:00+00:00",
                    },
                    TaskCapacityLimits::default(),
                )?;
                Ok(())
            })
            .unwrap();

        // Register an active worker handle in this process (simulating a single
        // long step that outlasted both the 10-minute lease and 1-hour TTL).
        let cancel_token = CancellationToken::new();
        let (_done_tx, done_rx) = watch::channel(false);
        bridge
            .active_tasks
            .lock()
            .unwrap()
            .insert("task-wf-long-step".into(), ActiveTaskHandle { cancel: cancel_token, done_rx });

        let got = bridge.get_task(&id, &owner, "task-wf-long-step").await.unwrap();
        assert_eq!(got.task.status(), TaskStatus::Working, "active worker keeps long workflow step live");
        assert_eq!(bridge.reap_expired().await, (0, 0), "reaper must not expire active worker");

        // Once the active worker is gone (e.g. after a restart), the lapsed
        // lease + expired TTL ends the task with `run_id` in the error.
        bridge.active_tasks.lock().unwrap().remove("task-wf-long-step");
        let after = bridge.get_task(&id, &owner, "task-wf-long-step").await.unwrap();
        assert_eq!(after.task.status(), TaskStatus::Failed);
        assert!(
            after.task.task.status_message.as_deref().unwrap_or_default().contains("wf-long-step"),
            "expired workflow status_message must include run_id: {:?}",
            after.task.task.status_message
        );
    }

    #[tokio::test]
    async fn persist_ok_outcome_keeps_live_local_dispatch_working_until_dispatch_runs_is_terminal() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().to_path_buf());
        cfg.clock = ua_core::time::Clock::fixed("2026-12-27T10:00:00Z").unwrap();
        let hub = Hub::open(cfg).unwrap();
        let bridge =
            McpTaskBridge::new(hub.clone(), Arc::new(ua_tools::builtin_registry()), TaskTracker::new());

        let id = agent_identity(DEFAULT_ORG, "builder-1", Some("ag-1"));
        let owner = CallerOwner::from_identity(&id).unwrap();

        hub.db()
            .write(|tx| {
                tx.execute(
                    "INSERT INTO tasks (org_id, title, status, priority, created_at, updated_at) \
                     VALUES ('default', 'local live dispatch', 'doing', 'med', '2026-12-27T10:00:00+00:00', '2026-12-27T10:00:00+00:00')",
                    [],
                )?;
                let tid = tx.last_insert_rowid();
                tx.execute(
                    "INSERT INTO dispatch_runs (run_id, task_id, agent_label, state, actor, attempt, fence, created_at, updated_at, org_id) \
                     VALUES ('run-local-live', ?1, 'builder-1', 'running', 'builder-1', 1, 1, '2026-12-27T10:00:00+00:00', '2026-12-27T10:00:00+00:00', 'default')",
                    [tid],
                )?;
                tx.execute(
                    "INSERT INTO dispatch_runs (run_id, task_id, agent_label, state, failure_reason, actor, attempt, fence, created_at, updated_at, org_id) \
                     VALUES ('run-local-failed', ?1, 'builder-1', 'failed', 'spawn_failed: not found', 'builder-1', 2, 1, '2026-12-27T10:00:00+00:00', '2026-12-27T10:00:00+00:00', 'default')",
                    [tid],
                )?;
                for task_id in ["task-local-live", "task-local-failed"] {
                    mcp_tasks::insert_checked(
                        tx,
                        &NewMcpTask {
                            task_id,
                            org_id: DEFAULT_ORG,
                            owner_key: &owner.owner_key,
                            principal_digest: owner.principal_digest.as_deref(),
                            tool_name: "dispatch_task",
                            backing_kind: McpTaskBackingKind::DispatchRun,
                            backing_id: None,
                            status_message: None,
                            now: "2026-12-27T10:00:00+00:00",
                            ttl_ms: DEFAULT_DURABLE_TTL_MS,
                            expires_at: "2026-12-27T11:00:00+00:00",
                        },
                        TaskCapacityLimits::default(),
                    )?;
                }
                Ok(())
            })
            .unwrap();

        // 1. Even if `dispatch_task` returns a payload whose `state` is not in
        //    `claimed|launched|running` (or omitted), the live `dispatch_runs`
        //    row keeps the MCP task `working` until a poll sees a terminal row.
        persist_ok_outcome(
            &hub,
            DEFAULT_ORG,
            "task-local-live",
            "dispatch_task",
            McpTaskBackingKind::DispatchRun,
            json!({ "ok": true, "run_id": "run-local-live", "state": "finished" }),
            "2026-12-27T10:00:01+00:00",
        )
        .await;
        let row =
            hub.db().read(|c| mcp_tasks::get_by_id(c, DEFAULT_ORG, "task-local-live")).unwrap().unwrap();
        assert_eq!(row.backing_id.as_deref(), Some("run-local-live"));
        assert_eq!(row.status, McpTaskStatus::Working, "live dispatch_runs row must keep task working");
        let got = bridge.get_task(&id, &owner, "task-local-live").await.unwrap();
        assert_eq!(got.task.status(), TaskStatus::Working);

        // Once the backing `dispatch_runs` row actually finishes, the next
        // `tasks/get` poll transitions the task to `completed`.
        hub.db()
            .write(|tx| {
                tx.execute(
                    "UPDATE dispatch_runs SET state = 'finished', exit_code = 0 WHERE run_id = 'run-local-live'",
                    [],
                )?;
                Ok(())
            })
            .unwrap();
        let done = bridge.get_task(&id, &owner, "task-local-live").await.unwrap();
        assert_eq!(done.task.status(), TaskStatus::Completed);

        // 2. A dispatch run that already failed in `dispatch_runs` transitions
        //    to `failed` (not `completed`), carrying the authoritative failure_reason.
        persist_ok_outcome(
            &hub,
            DEFAULT_ORG,
            "task-local-failed",
            "dispatch_task",
            McpTaskBackingKind::DispatchRun,
            json!({ "ok": false, "run_id": "run-local-failed", "state": "failed" }),
            "2026-12-27T10:00:01+00:00",
        )
        .await;
        let failed = bridge.get_task(&id, &owner, "task-local-failed").await.unwrap();
        assert_eq!(failed.task.status(), TaskStatus::Failed);
        assert_eq!(failed.task.task.status_message.as_deref(), Some("spawn_failed: not found"),);
    }

    #[tokio::test]
    async fn reaper_bounds_backed_reconciliation_per_tick_and_advances_cursor_across_orgs() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().to_path_buf());
        cfg.clock = ua_core::time::Clock::fixed("2026-12-27T10:05:00Z").unwrap();
        let hub = Hub::open(cfg).unwrap();
        let bridge =
            McpTaskBridge::new(hub.clone(), Arc::new(ua_tools::builtin_registry()), TaskTracker::new())
                .with_reaper_backed_batch_limit(2);

        let owner_a =
            CallerOwner::from_identity(&agent_identity(DEFAULT_ORG, "builder-1", Some("ag-1"))).unwrap();
        let owner_b =
            CallerOwner::from_identity(&agent_identity("org-b", "builder-2", Some("ag-2"))).unwrap();

        hub.db()
            .write(|tx| {
                tx.execute(
                    "INSERT INTO orgs (id, slug, display_name, status, allowed_profiles, created_at) \
                     VALUES ('org-b', 'org-b', 'Org B', 'active', '[]', '2026-12-27T10:00:00+00:00')",
                    [],
                )?;
                tx.execute(
                    "INSERT INTO tasks (org_id, title, status, priority, created_at, updated_at) \
                     VALUES ('default', 'org-a task', 'doing', 'med', '2026-12-27T10:00:00+00:00', '2026-12-27T10:00:00+00:00')",
                    [],
                )?;
                let tid_a = tx.last_insert_rowid();
                tx.execute(
                    "INSERT INTO tasks (org_id, title, status, priority, created_at, updated_at) \
                     VALUES ('org-b', 'org-b task', 'doing', 'med', '2026-12-27T10:00:00+00:00', '2026-12-27T10:00:00+00:00')",
                    [],
                )?;
                let tid_b = tx.last_insert_rowid();

                // 5 active backed tasks across 2 orgs: first 2 stay live (`running`),
                // last 3 are already `finished` in `dispatch_runs`.
                let specs = [
                    ("t-01", DEFAULT_ORG, &owner_a, tid_a, "run-01", "running"),
                    ("t-02", "org-b", &owner_b, tid_b, "run-02", "running"),
                    ("t-03", DEFAULT_ORG, &owner_a, tid_a, "run-03", "finished"),
                    ("t-04", "org-b", &owner_b, tid_b, "run-04", "finished"),
                    ("t-05", DEFAULT_ORG, &owner_a, tid_a, "run-05", "finished"),
                ];
                for (i, (task_id, org, owner, hub_tid, run_id, state)) in specs.into_iter().enumerate() {
                    tx.execute(
                        "INSERT INTO dispatch_runs (run_id, task_id, agent_label, state, actor, attempt, fence, created_at, updated_at, org_id) \
                         VALUES (?1, ?2, 'builder-1', ?3, 'builder-1', ?4, 1, '2026-12-27T10:00:00+00:00', '2026-12-27T10:00:00+00:00', ?5)",
                        rusqlite::params![run_id, hub_tid, state, (i + 1) as i64, org],
                    )?;
                    mcp_tasks::insert_checked(
                        tx,
                        &NewMcpTask {
                            task_id,
                            org_id: org,
                            owner_key: &owner.owner_key,
                            principal_digest: owner.principal_digest.as_deref(),
                            tool_name: "dispatch_task",
                            backing_kind: McpTaskBackingKind::DispatchRun,
                            backing_id: Some(run_id),
                            status_message: None,
                            now: "2026-12-27T10:00:00+00:00",
                            ttl_ms: DEFAULT_DURABLE_TTL_MS,
                            expires_at: "2026-12-27T11:00:00+00:00",
                        },
                        TaskCapacityLimits::default(),
                    )?;
                }
                Ok(())
            })
            .unwrap();

        let status_of = |org: &str, tid: &str| {
            hub.db().read(|c| mcp_tasks::get_by_id(c, org, tid)).unwrap().unwrap().status
        };

        // Tick 1: bounded to 2 rows (`t-01`, `t-02`, both still live); `t-03..t-05` untouched!
        let _ = bridge.reap_expired().await;
        assert_eq!(status_of(DEFAULT_ORG, "t-01"), McpTaskStatus::Working);
        assert_eq!(status_of("org-b", "t-02"), McpTaskStatus::Working);
        assert_eq!(
            status_of(DEFAULT_ORG, "t-03"),
            McpTaskStatus::Working,
            "tick 1 must stay bounded to 2 rows"
        );
        assert_eq!(status_of("org-b", "t-04"), McpTaskStatus::Working, "tick 1 must stay bounded to 2 rows");
        assert_eq!(
            status_of(DEFAULT_ORG, "t-05"),
            McpTaskStatus::Working,
            "tick 1 must stay bounded to 2 rows"
        );

        // Tick 2: cursor advances past `t-02`, settles `t-03` and `t-04` across both orgs;
        // `t-05` remains untouched until Tick 3.
        let _ = bridge.reap_expired().await;
        assert_eq!(status_of(DEFAULT_ORG, "t-03"), McpTaskStatus::Completed);
        assert_eq!(status_of("org-b", "t-04"), McpTaskStatus::Completed);
        assert_eq!(
            status_of(DEFAULT_ORG, "t-05"),
            McpTaskStatus::Working,
            "tick 2 must stay bounded to 2 rows"
        );

        // Tick 3: cursor advances past `t-04`, settles `t-05` and wraps cursor to None.
        let _ = bridge.reap_expired().await;
        assert_eq!(status_of(DEFAULT_ORG, "t-05"), McpTaskStatus::Completed);
        assert_eq!(status_of(DEFAULT_ORG, "t-01"), McpTaskStatus::Working);
        assert_eq!(status_of("org-b", "t-02"), McpTaskStatus::Working);
    }

    #[tokio::test]
    async fn admission_capacity_retry_reconciles_exhausted_owner_past_reaper_page_without_moving_cursor() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config::for_home(dir.path().to_path_buf());
        cfg.clock = ua_core::time::Clock::fixed("2026-12-27T10:05:00Z").unwrap();
        let hub = Hub::open(cfg).unwrap();

        let mut reg = ua_tools::Registry::default();
        reg.add(
            ua_tools::tool("run_cmd", "instant test command", |_ctx, _args: Value| async {
                Ok(json!({ "ok": true }))
            })
            .task_eligible(),
        );

        let limits = TaskCapacityLimits { max_per_owner: 2, max_per_org: 64, max_hub: 512 };
        let bridge = McpTaskBridge::with_limits(
            hub.clone(),
            Arc::new(reg),
            TaskTracker::new(),
            limits,
            DEFAULT_DURABLE_TTL_MS,
        )
        .with_reaper_backed_batch_limit(2);

        let other_id = agent_identity(DEFAULT_ORG, "other-agent", Some("ag-other"));
        let other_owner = CallerOwner::from_identity(&other_id).unwrap();
        let target_id = agent_identity(DEFAULT_ORG, "target-agent", Some("ag-target"));
        let target_owner = CallerOwner::from_identity(&target_id).unwrap();

        hub.db()
            .write(|tx| {
                // 3 unrelated live (`running`) backed rows with earlier task IDs
                // (> 1 reaper page of size 2), plus 2 finished backed rows for
                // `target_owner` (putting `target_owner` at its `max_per_owner = 2` cap).
                let specs = [
                    ("a-01", &other_owner, "run-a-01", "running"),
                    ("a-02", &other_owner, "run-a-02", "running"),
                    ("a-03", &other_owner, "run-a-03", "running"),
                    ("z-01", &target_owner, "run-z-01", "finished"),
                    ("z-02", &target_owner, "run-z-02", "finished"),
                ];
                for (task_id, owner, run_id, state) in specs {
                    tx.execute(
                        "INSERT INTO tasks (org_id, title, status, priority, created_at, updated_at) \
                         VALUES ('default', ?1, 'doing', 'med', '2026-12-27T10:00:00+00:00', '2026-12-27T10:00:00+00:00')",
                        [task_id],
                    )?;
                    let hub_tid = tx.last_insert_rowid();
                    tx.execute(
                        "INSERT INTO dispatch_runs (run_id, task_id, agent_label, state, actor, attempt, fence, created_at, updated_at, org_id) \
                         VALUES (?1, ?2, 'builder-1', ?3, 'builder-1', 1, 1, '2026-12-27T10:00:00+00:00', '2026-12-27T10:00:00+00:00', 'default')",
                        rusqlite::params![run_id, hub_tid, state],
                    )?;
                    mcp_tasks::insert_checked(
                        tx,
                        &NewMcpTask {
                            task_id,
                            org_id: DEFAULT_ORG,
                            owner_key: &owner.owner_key,
                            principal_digest: owner.principal_digest.as_deref(),
                            tool_name: "dispatch_task",
                            backing_kind: McpTaskBackingKind::DispatchRun,
                            backing_id: Some(run_id),
                            status_message: None,
                            now: "2026-12-27T10:00:00+00:00",
                            ttl_ms: DEFAULT_DURABLE_TTL_MS,
                            expires_at: "2026-12-27T11:00:00+00:00",
                        },
                        TaskCapacityLimits { max_per_owner: 16, max_per_org: 64, max_hub: 512 },
                    )?;
                }
                Ok(())
            })
            .unwrap();

        // Seed a reaper cursor to prove admission retry neither relies on nor mutates it.
        *bridge.reaper_cursor.lock().unwrap() = Some("a-01".to_string());

        let target_caller = Caller {
            label: "target-agent".into(),
            kind: ActorKind::Agent,
            profile: ua_core::Profile::Developer,
            enforce_profile: false,
            session_key: None,
            transport: ua_core::identity::Transport::Http,
            org_id: DEFAULT_ORG.into(),
            principal_kind: Some(PrincipalKind::Agent),
            principal_id: Some("ag-target".into()),
            oauth: None,
        };

        let outcome = bridge
            .spawn_task(TaskSpawnRequest {
                identity: target_id.clone(),
                owner: target_owner.clone(),
                caller: target_caller,
                grant: None,
                session_anchor: None,
                provenance: None,
                tool_name: "run_cmd".into(),
                args: json!({}),
            })
            .await
            .expect("admission retry must reconcile target_owner's finished runs past the reaper page");

        assert!(matches!(outcome, TaskSpawnOutcome::Task(_)));
        assert_eq!(
            *bridge.reaper_cursor.lock().unwrap(),
            Some("a-01".to_string()),
            "admission capacity retry must not move the background reaper cursor"
        );
        let status_of =
            |tid: &str| hub.db().read(|c| mcp_tasks::get_by_id(c, DEFAULT_ORG, tid)).unwrap().unwrap().status;
        assert_eq!(status_of("z-01"), McpTaskStatus::Completed);
        assert_eq!(status_of("z-02"), McpTaskStatus::Completed);
        assert_eq!(status_of("a-01"), McpTaskStatus::Working);
        assert_eq!(status_of("a-02"), McpTaskStatus::Working);
        assert_eq!(status_of("a-03"), McpTaskStatus::Working);
    }
}
